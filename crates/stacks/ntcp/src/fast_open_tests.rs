extern crate std;
use crate::test_support::{ip_meta, seg_hdr};
use crate::*;
use core::net::SocketAddr;
use std::{vec, vec::Vec};

#[path = "fast_open_evidence_tests.rs"]
mod evidence;
#[path = "fast_open_partial_synack_tests.rs"]
mod partial_synack;
#[path = "fast_open_server_cookie_tests.rs"]
mod server_cookie;
#[path = "fast_open_client_policy_tests.rs"]
mod client_policy;

pub(super) fn addresses(v6: bool, port: u16) -> (SocketAddr, SocketAddr) {
    let (a, b) = if v6 {
        ("2001:db8::1", "2001:db8::2")
    } else {
        ("192.0.2.1", "192.0.2.2")
    };
    (
        SocketAddr::new(a.parse().unwrap(), port),
        SocketAddr::new(b.parse().unwrap(), 8080),
    )
}

pub(super) fn config(v6: bool) -> EndpointConfig {
    EndpointConfig {
        max_connections: 16,
        max_listeners: 2,
        connection: ConnectionConfig {
            mss: if v6 { 1220 } else { 536 },
            nagle: false,
            send_capacity: 8192,
            receive_capacity: 8192,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    }
}

pub(super) fn endpoint(key: u8, v6: bool) -> Endpoint {
    Endpoint::new(config(v6), [key; 32], 0, |_| true).unwrap()
}

pub(super) fn tfo_endpoint(
    key: u8,
    mss: u16,
    timestamps: bool,
    scale: u64,
    reserved: bool,
) -> (Endpoint, ActiveOpenOptions) {
    let cfg = EndpointConfig {
        max_connections: 32,
        max_listeners: 4,
        connection: ConnectionConfig {
            mss,
            timestamps,
            nagle: false,
            send_capacity: 8192,
            receive_capacity: 8192,
            timebase: CallerTimebase {
                units_per_second: 1_000_000 * scale,
                ..CallerTimebase::default()
            },
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let opts = ActiveOpenOptions::from(&cfg.connection);
    let mut ep = Endpoint::new(cfg, [key; 32], 0, |_| true).unwrap();
    ep.enable_fast_open().unwrap();
    if reserved {
        ep.enable_output_reservations().unwrap();
    }
    (ep, opts)
}

pub(super) fn tfo_listener(b: &mut Endpoint, remote: SocketAddr, limit: usize) -> ListenerId {
    let l = b.listen(remote, 16).unwrap();
    b.set_listener_fast_open(l, limit).unwrap();
    l
}

pub(super) fn packet(ep: &mut Endpoint, now: u64) -> (IpMetadata, Vec<u8>) {
    for _ in 0..32 {
        let mut bytes = [0; 2048];
        if let Some(tx) = ep.poll_transmit(now, &mut bytes, 16).unwrap().packet {
            return (tx.ip, bytes[..tx.len].to_vec());
        }
    }
    panic!("no packet");
}

pub(super) fn try_emit(
    ep: &mut Endpoint,
    now: u64,
    id: ConnectionId,
    reserved: bool,
) -> Option<(IpMetadata, Vec<u8>)> {
    let mut bytes = [0; 2048];
    if !reserved {
        let tx = ep.poll_transmit(now, &mut bytes, 64).unwrap().packet?;
        return Some((tx.ip, bytes[..tx.len].to_vec()));
    }
    let (poll, token) = ep
        .poll_reserved_transmit_for(now, id, &mut bytes, 64)
        .unwrap();
    let tx = poll.packet?;
    let p = (tx.ip, bytes[..tx.len].to_vec());
    assert!(ep.accept_transmit(now, token.unwrap()).unwrap());
    Some(p)
}

pub(super) fn emit(
    ep: &mut Endpoint,
    now: u64,
    id: ConnectionId,
    reserved: bool,
) -> (IpMetadata, Vec<u8>) {
    if !reserved {
        return packet(ep, now);
    }
    try_emit(ep, now, id, true).expect("no reserved packet")
}

pub(super) fn deliver(ep: &mut Endpoint, now: u64, p: &(IpMetadata, Vec<u8>)) {
    ep.input(now, p.0, &p.1).unwrap();
}

pub(super) fn drain(ep: &mut Endpoint, now: u64) {
    let mut bytes = [0; 2048];
    while ep.poll_transmit(now, &mut bytes, 64).unwrap().packet.is_some() {}
}

pub(super) fn parse(p: &(IpMetadata, Vec<u8>)) -> wire::Segment<'_> {
    wire::parse(p.0, &p.1).unwrap()
}

pub(super) fn repair_cache_checksum(ip: IpMetadata, bytes: &mut [u8]) {
    bytes[16..18].fill(0);
    let sum = wire::checksum(ip, bytes).unwrap();
    bytes[16..18].copy_from_slice(&sum.to_be_bytes());
}

// Construct checksum-correct hostile input without relaxing the output codec.
pub(super) fn raw_option_packet(
    ip: IpMetadata,
    header: wire::Header,
    raw: &[u8],
    payload: &[u8],
) -> (IpMetadata, Vec<u8>) {
    let pad = (4 - raw.len() % 4) % 4;
    let mut bytes = vec![0; 60 + payload.len()];
    let n = wire::encode(ip, header, &vec![1; pad + raw.len()], payload, &mut bytes).unwrap();
    bytes[20 + pad..20 + pad + raw.len()].copy_from_slice(raw);
    bytes.truncate(n);
    repair_cache_checksum(ip, &mut bytes);
    (ip, bytes)
}

// Build ingress bytes directly: the output encoder rightly rejects invalid FO lengths.
pub(super) fn cache_reply_ack(
    syn: &(IpMetadata, Vec<u8>),
    mss: u16,
    cookie: Option<&[u8]>,
    acked_data: Option<u32>,
) -> (IpMetadata, Vec<u8>) {
    let sent = parse(syn);
    let ip = ip_meta(syn.0.destination, syn.0.source);
    let mut opts = vec![2, 4, (mss >> 8) as u8, mss as u8];
    if let Some(c) = cookie {
        opts.extend_from_slice(&[34, (c.len() + 2) as u8]);
        opts.extend_from_slice(c);
    }
    let ack = sent
        .header
        .sequence
        .wrapping_add(1 + acked_data.unwrap_or(sent.payload.len() as u32));
    let hdr = seg_hdr(
        sent.header.destination_port,
        sent.header.source_port,
        123,
        ack,
        wire::SYN | wire::ACK,
        8192,
    );
    raw_option_packet(ip, hdr, &opts, &[])
}

pub(super) fn cache_reply(
    syn: &(IpMetadata, Vec<u8>),
    mss: u16,
    cookie: Option<&[u8]>,
) -> (IpMetadata, Vec<u8>) {
    cache_reply_ack(syn, mss, cookie, None)
}

pub(super) fn fo_opt(cookie: &[u8]) -> Vec<u8> {
    let mut o = vec![34, (cookie.len() + 2) as u8];
    o.extend_from_slice(cookie);
    o.resize(o.len().next_multiple_of(4), 1);
    o
}

pub(super) fn send_seg(
    ep: &mut Endpoint,
    now: u64,
    ip: IpMetadata,
    h: wire::Header,
    opts: &[u8],
    data: &[u8],
) {
    let mut bytes = [0; 256];
    let n = wire::encode(ip, h, opts, data, &mut bytes).unwrap();
    ep.input(now, ip, &bytes[..n]).unwrap();
}

pub(super) fn warm(v6: bool) -> (Endpoint, Endpoint, ListenerId) {
    warm_with_server(v6, endpoint(2, v6))
}

pub(super) fn warm_with_server(v6: bool, b: Endpoint) -> (Endpoint, Endpoint, ListenerId) {
    warm_pair(v6, endpoint(1, v6), b)
}

pub(super) fn warm_pair(
    v6: bool,
    mut a: Endpoint,
    mut b: Endpoint,
) -> (Endpoint, Endpoint, ListenerId) {
    let (local, remote) = addresses(v6, 40000);
    a.enable_fast_open().unwrap();
    b.enable_fast_open().unwrap();
    let listener = tfo_listener(&mut b, remote, 1);
    let (id, accepted) = a.connect_fast_open(0, local, remote, b"miss").unwrap();
    assert_eq!(accepted, 0);
    let p = packet(&mut a, 0);
    assert_eq!(parse(&p).options.fast_open, Some(wire::FastOpenCookie::request()));
    assert!(parse(&p).payload.is_empty());
    deliver(&mut b, 10, &p);
    assert!(b.accept(listener).is_err());
    let p = packet(&mut b, 20);
    assert_eq!(parse(&p).options.fast_open.unwrap().as_bytes().len(), 8);
    deliver(&mut a, 30, &p);
    assert!(a.has_fast_open_cookie(30, local.ip(), remote.ip()).unwrap());
    deliver(&mut b, 40, &packet(&mut a, 30));
    let child = b.accept(listener).unwrap();
    a.abort(id).unwrap();
    deliver(&mut b, 50, &packet(&mut a, 40));
    a.release(id).unwrap();
    b.release(child).unwrap();
    (a, b, listener)
}

pub(super) fn drive_stream(
    a: &mut Endpoint,
    b: &mut Endpoint,
    client: ConnectionId,
    child: ConnectionId,
    reserved: bool,
    start: u64,
    step: u64,
    steps: u64,
    target_len: usize,
) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = [0; 2048];
    if let Ok(n) = b.read(child, &mut buf) {
        got.extend_from_slice(&buf[..n]);
    }
    for i in 0..steps {
        let now = start + i * step;
        a.on_timeout(now, 64).unwrap();
        b.on_timeout(now, 64).unwrap();
        for _ in 0..4 {
            if let Some(p) = try_emit(a, now, client, reserved) {
                deliver(b, now, &p);
            }
            if let Some(tx) = b.poll_transmit(now, &mut buf, 64).unwrap().packet {
                a.input(now, tx.ip, &buf[..tx.len]).unwrap();
            }
        }
        while let Ok(n) = b.read(child, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        if got.len() >= target_len && a.transport_info(client).unwrap().send_used == 0 {
            break;
        }
    }
    got
}

fn connect_caps(
    a: &mut Endpoint,
    now: Instant,
    local: SocketAddr,
    remote: SocketAddr,
    initial: &[u8],
    send_capacity: usize,
    receive_capacity: usize,
) -> Result<(ConnectionId, usize), EndpointError> {
    let options = ActiveOpenOptions {
        send_capacity,
        receive_capacity,
        ..ActiveOpenOptions::from(&a.config.connection)
    };
    a.connect_fast_open_with_server_cookie(now, local, remote, initial, options, None)
}

fn early_server(
    v6: bool,
    early_response: bool,
    service: bool,
) -> (Endpoint, ListenerId, IpMetadata, wire::Header) {
    let (local, remote) = addresses(v6, 40001);
    let mut cfg = config(v6);
    cfg.connection.timestamps = false;
    cfg.connection.mss = 1460;
    cfg.connection.fast_open_early_response = early_response;
    let mut b = Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap();
    if service {
        b.enable_fast_open().unwrap();
    }
    let listener = b.listen(remote, 8).unwrap();
    if service {
        b.set_listener_fast_open(listener, 1).unwrap();
    }
    let ip = ip_meta(local.ip(), remote.ip());
    let hdr = seg_hdr(local.port(), remote.port(), 100, 0, wire::SYN, 8192);
    (b, listener, ip, hdr)
}

fn early_terminal_child(
    payload: &[u8],
) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header) {
    let (mut b, listener, ip, hdr) = early_server(false, false, true);
    let opts = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes());
    send_seg(&mut b, 0, ip, hdr, &opts, payload);
    let child = b.accept(listener).unwrap();
    assert_eq!(b.state(child).unwrap(), State::SynReceived);
    (b, listener, child, ip, hdr)
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
//= type=test
//= reason=Invalid incoming Kind 34 lengths discard credential metadata; an unframeable suffix stops traversal without guessing boundaries, preserving validated prefix options and DataOffset payload. Non-SYN credentials are ignored. Strict output, checksum/header and unrelated malformed-option rejection remain enforced.
//# Options with invalid Length values or without the SYN flag set MUST be ignored.
#[test]
fn malformed_fast_open_preserves_timestamp_validation_and_ordinary_stream() {
    for (v6, reserved) in [(false, false), (true, true)] {
        for suffix in [&[34][..], &[34, 0], &[34, 1], &[34, 6, 2, 4, 0], &[34, 255]] {
            let mut cfg = EndpointConfig::default();
            cfg.connection.timestamps = true;
            cfg.connection.sack = true;
            let (mut a, mut b, listener) =
                warm_with_server(v6, Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap());
            if reserved {
                b.enable_output_reservations().unwrap();
            }
            let (local, remote) = addresses(v6, 40001);
            a.connect_fast_open(100, local, remote, b"hello").unwrap();
            let orig = packet(&mut a, 100);
            let orig_syn = parse(&orig);
            let cookie = orig_syn.options.fast_open.unwrap();
            let mut raw = vec![2, 4, 2, 24, 3, 3, 2, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0];
            raw.extend_from_slice(&[34, (cookie.as_bytes().len() + 2) as u8]);
            raw.extend_from_slice(cookie.as_bytes());
            raw.extend_from_slice(suffix);
            let syn = raw_option_packet(orig.0, orig_syn.header, &raw, b"hello");
            let parsed = parse(&syn);
            assert!(parsed.options.fast_open.is_none() && parsed.options.sack_permitted);
            assert_eq!(parsed.payload, b"hello");
            deliver(&mut b, 110, &syn);
            assert!(b.accept(listener).is_err());
            let reply_pkt = if reserved {
                let mut bytes = [0; 2048];
                let (out, tok) = b.poll_reserved_transmit(120, &mut bytes, 64).unwrap();
                let tx = out.packet.unwrap();
                b.accept_transmit(120, tok.unwrap()).unwrap();
                (tx.ip, bytes[..tx.len].to_vec())
            } else {
                packet(&mut b, 120)
            };
            let reply = parse(&reply_pkt);
            assert_eq!(reply.header.acknowledgment, orig_syn.header.sequence.wrapping_add(1));
            assert!(reply.options.fast_open.is_none() && reply.options.window_scale.is_some());
            let (ts, echo) = reply.options.timestamps.unwrap();
            assert_eq!(echo, 7);
            let mut hdr = wire::Header {
                flags: wire::ACK,
                sequence: orig_syn.header.sequence.wrapping_add(1),
                acknowledgment: reply.header.sequence.wrapping_add(1),
                ..orig_syn.header
            };
            let mut raw = vec![8, 10, 0, 0, 0, 8];
            raw.extend_from_slice(&ts.to_be_bytes());
            raw.extend_from_slice(suffix);
            let ack = raw_option_packet(orig.0, hdr, &raw, b"hello");
            deliver(&mut b, 130, &ack);
            let child = b.accept(listener).unwrap();
            let mut data = [0; 32];
            assert_eq!(b.read(child, &mut data), Ok(5));
            assert_eq!(&data[..5], b"hello");
            deliver(&mut b, 131, &ack);
            assert_eq!(b.readable_bytes(child), Ok(0));
            // Valid prefix TS still enforces PAWS on damaged non-SYN TFO.
            hdr.sequence = hdr.sequence.wrapping_add(5);
            raw[5] = 6;
            deliver(&mut b, 140, &raw_option_packet(orig.0, hdr, &raw, b"next"));
            assert_eq!(b.readable_bytes(child), Ok(0));
            raw[5] = 9;
            deliver(&mut b, 150, &raw_option_packet(orig.0, hdr, &raw, b"next"));
            assert_eq!(b.read(child, &mut data), Ok(4));
            assert_eq!(&data[..4], b"next");
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//# 1. The client sends a SYN with a Fast Open option with an empty cookie field to request a cookie.
//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//# 2. The server generates a cookie and sends it through the Fast Open option of a SYN-ACK packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
//= type=test
//= reason=Verified erratum 4239 corrects published Length 0 to Length 2; assertions check corrected endpoint bytes.
//# 1. The client sends a SYN packet with a Fast Open option with a Length field of 0 (empty cookie
//# field).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
//= type=test
//# This SYN-ACK may contain a Fast Open option if the server currently supports TFO for this listener
//# port.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
//= type=test
//# We RECOMMEND both the client and the server to retransmit SYN and SYN-ACK packets without the cookie
//# options on timeouts.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# If the SYN-ACK timer fires, the server SHOULD retransmit a SYN-ACK segment with neither data nor
//# Fast Open options for compatibility reasons.
//= https://www.rfc-editor.org/rfc/rfc7413#section-9
//= type=test
//# Current and new implementations SHOULD use option (34).
#[test]
fn rfc7413_cookie_request_length_and_both_timeout_fallbacks() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6, 40000);
        let (mut a, mut b) = (endpoint(1, v6), endpoint(2, v6));
        a.enable_fast_open().unwrap();
        b.enable_fast_open().unwrap();
        let _listener = tfo_listener(&mut b, remote, 1);
        let (id, accepted) = a.connect_fast_open(0, local, remote, b"cold").unwrap();
        assert_eq!(accepted, 0);
        let req = packet(&mut a, 0);
        let syn = parse(&req);
        assert_eq!(syn.header.flags & wire::SYN, wire::SYN);
        assert!(syn.payload.is_empty());
        assert!(syn.raw_options.windows(2).any(|w| w == [34, 2])); // Erratum 4239
        assert_eq!(syn.options.fast_open, Some(wire::FastOpenCookie::request()));
        deliver(&mut b, 10, &req);
        let resp = packet(&mut b, 20);
        let first = parse(&resp);
        assert_eq!(first.header.flags & (wire::SYN | wire::ACK), wire::SYN | wire::ACK);
        assert!(first.raw_options.windows(2).any(|w| w == [34, 10]));
        assert_eq!(first.options.fast_open.unwrap().as_bytes().len(), 8);
        assert_eq!(first.header.acknowledgment, syn.header.sequence.wrapping_add(1));
        assert!(first.payload.is_empty());
        let s_dl = b.next_deadline().unwrap();
        b.on_timeout(s_dl, 64).unwrap();
        let s_retry = packet(&mut b, s_dl);
        let r = parse(&s_retry);
        assert_eq!((r.header.sequence, r.header.acknowledgment), (first.header.sequence, first.header.acknowledgment));
        assert!(r.options.fast_open.is_none() && r.payload.is_empty());
        let c_dl = a.next_deadline().unwrap();
        a.on_timeout(c_dl, 64).unwrap();
        let c_retry = packet(&mut a, c_dl);
        let r = parse(&c_retry);
        assert_eq!(r.header.sequence, syn.header.sequence);
        assert!(r.options.fast_open.is_none() && r.payload.is_empty());
        assert_eq!(a.state(id).unwrap(), State::SynSent);
    }
}

#[test]
fn rfc7413_negative_responses_keep_cookie_and_fast_open() {
    for v6 in [false, true] {
        for cause in 0..if v6 { 5 } else { 6 } {
            let mut client = config(v6);
            client.connection.pmtud = Some(PmtudConfig::new(1500));
            let (mut a, _, _) = warm_pair(
                v6,
                Endpoint::new(client, [1; 32], 0, |_| true).unwrap(),
                endpoint(2, v6),
            );
            let (local, remote) = addresses(v6, 40001);
            let tuple = Tuple { local, remote };
            let (id, accepted) = a.connect_fast_open(100, local, remote, &[42; 200]).unwrap();
            assert_eq!(accepted, 200);
            let syn = packet(&mut a, 100);
            let seq = parse(&syn).header.sequence;
            let failed_at = match cause {
                0 => {
                    deliver(&mut a, 110, &cache_reply_ack(&syn, 536, Some(&[9; 8]), Some(0)));
                    let retry = packet(&mut a, 110);
                    assert_eq!(parse(&retry).payload.len(), 200);
                    assert_eq!(a.acknowledged(id).unwrap(), 0);
                    110
                }
                1..=3 => {
                    let err = [
                        NetworkError::SoftUnreachable,
                        NetworkError::HardUnreachable,
                        NetworkError::TimeExceeded,
                    ][cause - 1];
                    assert!(a.network_error(110, tuple, seq, err).unwrap());
                    110
                }
                4 => {
                    let dl = a.next_deadline().unwrap();
                    a.on_timeout(dl, 64).unwrap();
                    let r = packet(&mut a, dl);
                    assert!(parse(&r).options.fast_open.is_none() && parse(&r).payload.is_empty());
                    dl
                }
                _ => {
                    assert!(a.pmtu_feedback(110, tuple, seq, syn.1.len() as u32 + 20, 20, 68).unwrap());
                    let r = packet(&mut a, 110);
                    assert_eq!(parse(&r).header.sequence, seq);
                    assert!(parse(&r).options.fast_open.is_none() && parse(&r).payload.is_empty());
                    110
                }
            };
            assert!(a.has_fast_open_cookie(failed_at, local.ip(), remote.ip()).unwrap());
            assert!(a.can_defer_fast_open(failed_at, local.ip(), remote).unwrap());
            let (next_local, _) = addresses(v6, 40002);
            let (_, accepted) = a.connect_fast_open(failed_at, next_local, remote, &[43; 200]).unwrap();
            assert_eq!(accepted, 200);
            let next = packet(&mut a, failed_at);
            let next = parse(&next);
            assert_eq!(next.payload, &[43; 200]);
            if cause == 0 {
                assert_eq!(next.options.fast_open, Some(wire::FastOpenCookie::new(&[9; 8]).unwrap()));
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-2
//= type=test
//# To enable applications to exchange data in a TCP handshake, TFO removes the constraint and allows
//# data in SYN packets to be delivered to the application.
//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//# 3. The client caches the cookie for future TCP Fast Open connections (see below).
//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//# 1. The client sends a SYN with data and the cookie in the Fast Open option.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
//= type=test
//# The Fast Open option is used to request or to send a Fast Open Cookie. When a cookie is not present
//# or is empty, the option is used by the client to request a cookie from the server. When the cookie
//# is present, the option is used to pass the cookie from the server to the client or from the client
//# back to the server (to perform a Fast Open).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
//= type=test
//# PendingFastOpenRequests: tracks the number of TFO connections in SYN-RCVD state.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 4. Buffer the data and notify the application. Set the FastOpened flag and increment
//# PendingFastOpenRequests.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 6. Advance to the SYN-RCVD state.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# Upon receiving an ACK acknowledging the SYN sequence, the server decrements PendingFastOpenRequests
//# and advances to the ESTABLISHED state. No special handling is required further.
#[test]
fn fast_open_positive_early_read_delayed_write_quota_survives_accept() {
    for v6 in [false, true] {
        let (mut a, mut b, listener) = warm(v6);
        let (local, remote) = addresses(v6, 40001);
        let (client, n) = a.connect_fast_open(100, local, remote, b"hello").unwrap();
        assert_eq!(n, 5);
        let syn = packet(&mut a, 100);
        deliver(&mut b, 110, &syn);
        let child = b.accept(listener).unwrap();
        assert_eq!(b.state(child).unwrap(), State::SynReceived);
        let mut out = [0; 64];
        assert_eq!(b.readable_bytes(child).unwrap(), 5);
        assert_eq!(b.read(child, &mut out).unwrap(), 5);
        assert_eq!(&out[..5], b"hello");
        assert_eq!(b.write(child, b"reply").unwrap(), 5);
        let resp = packet(&mut b, 120);
        assert!(parse(&resp).payload.is_empty());
        assert_eq!(parse(&resp).header.acknowledgment, parse(&syn).header.sequence.wrapping_add(6));
        let (local2, _) = addresses(v6, 40002);
        assert_eq!(a.connect_fast_open(130, local2, remote, b"quota").unwrap().1, 5);
        let second = packet(&mut a, 130);
        deliver(&mut b, 140, &second);
        let fb = packet(&mut b, 140);
        assert_eq!(parse(&fb).header.acknowledgment, parse(&second).header.sequence.wrapping_add(1));
        assert!(b.accept(listener).is_err());
        deliver(&mut a, 150, &resp);
        assert_eq!(a.acknowledged(client).unwrap(), 5);
        deliver(&mut b, 160, &packet(&mut a, 150));
        assert_eq!(b.state(child).unwrap(), State::Established);
        deliver(&mut a, 170, &packet(&mut b, 160));
        assert_eq!(a.read(client, &mut out).unwrap(), 5);
        assert_eq!(&out[..5], b"reply");
        let (local3, _) = addresses(v6, 40003);
        a.connect_fast_open(180, local3, remote, b"next").unwrap();
        deliver(&mut b, 190, &packet(&mut a, 180));
        assert!(b.accept(listener).is_ok());
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 1. Initialize and reset a local FastOpened flag. If FastOpenEnabled is false, go to step 5.
#[test]
fn fast_open_default_off_invalid_cookie_and_endpoint_opt_in() {
    for (service, enabled) in [(false, false), (true, false), (true, true)] {
        let (local, remote) = addresses(false, 40000);
        let mut b = endpoint(2, false);
        let listener = b.listen(remote, 8).unwrap();
        assert!(b.set_listener_fast_open(listener, 1).is_err());
        assert!(b.connect_fast_open(0, remote, local, b"x").is_err());
        if service {
            b.enable_fast_open().unwrap();
        }
        if enabled {
            b.set_listener_fast_open(listener, 1).unwrap();
        }
        let ip = ip_meta(local.ip(), remote.ip());
        let hdr = seg_hdr(local.port(), remote.port(), 100, 0, wire::SYN, 8192);
        send_seg(&mut b, 0, ip, hdr, &[34, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1], b"abc");
        assert!(b.accept(listener).is_err());
        let p = packet(&mut b, 10);
        let synack = parse(&p);
        assert_eq!(synack.header.acknowledgment, 101);
        assert_eq!(synack.options.fast_open.is_some(), enabled);
        let ack = wire::Header {
            sequence: 101,
            acknowledgment: synack.header.sequence.wrapping_add(1),
            flags: wire::ACK,
            ..hdr
        };
        let ts_opt = synack.options.timestamps.map(|(ts, _)| {
            let mut o = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0];
            o[8..].copy_from_slice(&ts.to_be_bytes());
            o
        });
        send_seg(&mut b, 20, ip, ack, ts_opt.as_ref().map_or(&[], |o| &o[..]), &[]);
        let child = b.accept(listener).unwrap();
        let mut buf = [0; 32];
        assert_eq!(b.read(child, &mut buf), Err(Error::WouldBlock.into()));
        send_seg(&mut b, 30, ip, ack, &[], b"abc");
        assert_eq!(b.read(child, &mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");
        send_seg(&mut b, 40, ip, ack, &[], b"abc");
        assert_eq!(b.read(child, &mut buf), Err(Error::WouldBlock.into()));
    }
}

#[test]
fn fast_open_reserved_output_fragmentation_and_early_child_protection() {
    for reject in [false, true] {
        let (mut a, mut b, listener) = warm(false);
        a.enable_output_reservations_with_gso(
            2,
            GsoLimits { max_bytes: 4096, max_segments: 8 },
        )
        .unwrap();
        let (local, remote) = addresses(false, 40001);
        let (client, n) = a.connect_fast_open(100, local, remote, &[9; 100]).unwrap();
        assert_eq!(n, 100);
        let mut bytes = [0; 2048];
        let (out, att) = a.poll_reserved_transmit_for(100, client, &mut bytes, 16).unwrap();
        let tx = out.packet.unwrap();
        let att = att.unwrap();
        assert!(a.transmit_segmentation(att).is_none());
        assert!(a.poll_reserved_transmit_for(110, client, &mut bytes, 16).is_err());
        assert_eq!(a.abort(client), Err(EndpointError::OutputReserved));
        let orig = bytes[..tx.len].to_vec();
        let (tx, att) = if reject {
            assert!(a.reject_unsubmitted(att).unwrap());
            assert!(!a.accept_transmit(120, att).unwrap());
            let (out, att) = a.poll_reserved_transmit_for(120, client, &mut bytes, 16).unwrap();
            let tx = out.packet.unwrap();
            assert_eq!(wire::parse(tx.ip, &bytes[..tx.len]).unwrap().payload, &[9; 100]);
            (tx, att.unwrap())
        } else {
            assert_eq!(&bytes[..tx.len], &orig);
            (tx, att)
        };
        assert!(a.accept_transmit(10_000, att).unwrap());
        b.input(10_010, tx.ip, &bytes[..tx.len]).unwrap();
        let child = b.accept(listener).unwrap();
        assert_eq!(b.readable_bytes(child).unwrap(), 100);
        deliver(&mut a, 30_000, &packet(&mut b, 10_020));
        assert_eq!(a.acknowledged(client).unwrap(), 100);
        assert_eq!(a.transport_info(client).unwrap().rtt_us, Some(20_000));
    }
    // Reserved SYN is indivisible after path shrink.
    let (mut a, _, _) = warm(false);
    let (local, remote) = addresses(false, 40001);
    a.connect_fast_open(100, local, remote, b"one handshake").unwrap();
    let mut bytes = [0; 2048];
    let tx = a.poll_transmit(100, &mut bytes, 64).unwrap().packet.unwrap();
    let mut res = crate::output_reservation::OutputReservation::new();
    let mut pool = crate::tx_pool::TxPool::heap_default();
    let att = res.token().unwrap();
    res.capture_bytes_for_test(&mut pool, &tx, &bytes, att);
    let tsval = wire::parse(tx.ip, &bytes[..tx.len])
        .unwrap()
        .options
        .timestamps
        .map_or(0, |(v, _)| v);
    assert_eq!(
        res.fragment(pool.arena(), tx.len - 1, &mut bytes, true, tsval),
        Err(EndpointError::ReservationMtuTooSmall)
    );
    let retry = res.fragment(pool.arena(), tx.len, &mut bytes, true, tsval).unwrap();
    assert_eq!(wire::parse(retry.ip, &bytes[..retry.len]).unwrap().payload, b"one handshake");
    // Early child reservation protects listener close, not accept.
    for payload in [&b""[..], &b"early"[..]] {
        let (mut a, mut b, listener) = warm(false);
        b.enable_output_reservations().unwrap();
        a.connect_fast_open(100, local, remote, payload).unwrap();
        deliver(&mut b, 110, &packet(&mut a, 100));
        let (out, att) = b.poll_reserved_transmit(120, &mut bytes, 64).unwrap();
        let child = out.packet.unwrap().connection.unwrap();
        let att = att.unwrap();
        assert_eq!(b.close_listener(listener), Err(EndpointError::OutputReserved));
        assert_eq!(b.accept(listener).unwrap(), child);
        assert!(b.reject_unsubmitted(att).unwrap());
        let (_, next) = b.poll_reserved_transmit_for(130, child, &mut bytes, 64).unwrap();
        assert!(!b.accept_transmit(140, att).unwrap());
        assert!(b.accept_transmit(140, next.unwrap()).unwrap());
        assert_eq!(b.readable_bytes(child).unwrap(), payload.len());
        b.close_listener(listener).unwrap();
        assert_eq!(b.state(child).unwrap(), State::SynReceived);
    }
}

#[test]
fn fast_open_mss_budget_expiry_duplicates_and_service_opt_in() {
    for v6 in [false, true] {
        let (mut a, mut b, listener) = warm(v6);
        let (local, remote) = addresses(v6, 40001);
        let (client, n) = a.connect_fast_open(100, local, remote, &vec![1; 4096]).unwrap();
        assert_eq!(n, if v6 { 1180 } else { 496 });
        let syn = packet(&mut a, 100);
        assert!(parse(&syn).raw_options.len() + n <= if v6 { 1220 } else { 536 });
        assert!(a.connect_fast_open(100, local, remote, b"dup").is_err());
        deliver(&mut b, 110, &syn);
        let child = b.accept(listener).unwrap();
        b.close_listener(listener).unwrap();
        b.on_timeout(120, 64).unwrap();
        assert_eq!(b.state(child).unwrap(), State::SynReceived);
        b.abort(child).unwrap();
        deliver(&mut a, 130, &packet(&mut b, 120));
        assert_eq!(a.state(client).unwrap(), State::Closed);
        let expired = 3_600_000_100;
        assert!(!a.has_fast_open_cookie(expired, local.ip(), remote.ip()).unwrap());
        let (l2, _) = addresses(v6, 40002);
        assert_eq!(a.connect_fast_open(expired, l2, remote, b"stale").unwrap().1, 0);
    }
    // Duplicate SYN, timeout, abort quota release, and listener generation reuse.
    let (mut a, mut b, listener) = warm(false);
    let (local, remote) = addresses(false, 40001);
    a.connect_fast_open(100, local, remote, b"once").unwrap();
    let syn = packet(&mut a, 100);
    deliver(&mut b, 110, &syn);
    let child = b.accept(listener).unwrap();
    let first = packet(&mut b, 120);
    deliver(&mut b, 130, &syn);
    let retry = packet(&mut b, 140);
    assert!(parse(&first).options.fast_open.is_some() && parse(&retry).options.fast_open.is_none());
    assert_eq!(b.readable_bytes(child).unwrap(), 4);
    let dl = b.next_deadline().unwrap();
    b.on_timeout(dl, 64).unwrap();
    assert!(parse(&packet(&mut b, dl)).options.fast_open.is_none());
    b.abort(child).unwrap();
    let (l2, _) = addresses(false, 40002);
    a.connect_fast_open(dl, l2, remote, b"next").unwrap();
    deliver(&mut b, dl, &packet(&mut a, dl));
    let next = b.accept(listener).unwrap();
    b.close_listener(listener).unwrap();
    drain(&mut b, dl);
    let repl = tfo_listener(&mut b, remote, 1);
    assert_ne!(repl, listener);
    let (l3, _) = addresses(false, 40003);
    a.connect_fast_open(dl, l3, remote, b"new").unwrap();
    deliver(&mut b, dl, &packet(&mut a, dl));
    assert!(b.accept(repl).is_ok());
    drain(&mut b, dl);
    assert_eq!(b.state(next).unwrap(), State::SynReceived);
    // Ordinary connect / disabled listener send no TFO option.
    b.set_listener_fast_open(repl, 0).unwrap();
    let (l4, _) = addresses(false, 40004);
    a.connect(dl + 1, l4, remote).unwrap();
    let syn = packet(&mut a, dl + 1);
    assert!(parse(&syn).options.fast_open.is_none());
    deliver(&mut b, dl + 2, &syn);
    assert!(parse(&packet(&mut b, dl + 3)).options.fast_open.is_none());
}

#[test]
fn fast_open_allocation_budget_and_explicit_capacities() {
    use crate::allocation_tests::fail_after;
    let charge = crate::fast_open::FastOpen::allocation_bytes();
    assert_eq!(charge, 64 * core::mem::size_of::<crate::fast_open::CachedPeer>());
    let (local, remote) = addresses(false, 40001);
    for budget in [0, charge - 1, charge] {
        let mut a = Endpoint::new(
            EndpointConfig { max_buffer_bytes: budget, ..EndpointConfig::default() },
            [1; 32], 0, |_| true,
        ).unwrap();
        if budget < charge {
            assert_eq!(a.enable_fast_open(), Err(EndpointError::Connection(Error::NoMemory)));
            assert_eq!(a.buffer_bytes(), 0);
        } else {
            assert_eq!(fail_after(0, || a.enable_fast_open()), Err(EndpointError::Connection(Error::NoMemory)));
            a.enable_fast_open().unwrap();
            assert_eq!(a.buffer_bytes(), charge);
            fail_after(0, || a.enable_fast_open()).unwrap(); // idempotent
            assert_eq!(a.connect(0, local, remote), Err(EndpointError::Connection(Error::NoMemory)));
        }
    }
    // Cache charge constrains subsequent connection admission.
    let conn = crate::connection::Connection::open_bytes(536).unwrap();
    for budget in [conn + charge - 1, conn + charge] {
        let mut cfg = EndpointConfig { max_buffer_bytes: budget, ..EndpointConfig::default() };
        cfg.connection.send_capacity = 64;
        cfg.connection.receive_capacity = 257;
        cfg.connection.mss = 536;
        let mut a = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
        a.enable_fast_open().unwrap();
        let res = connect_caps(&mut a, 0, local, remote, b"miss", 64, 257);
        assert_eq!(res.is_ok(), budget == conn + charge);
    }
    // Fallible TFO open is transactional (both default and explicit capacities).
    let mut ok = false;
    for failure in 0..32 {
        let (mut a, _, _) = warm(false);
        let before = a.buffer_bytes();
        match fail_after(failure, || connect_caps(&mut a, 100, local, remote, &[7; 128], 31, 257)) {
            Ok((id, 0)) => { assert_eq!(a.buffer_capacities(id).unwrap(), (31, 257)); }
            Ok((_, n)) => { assert_eq!(n, 31); ok = true; break; }
            Err(_) => {
                assert_eq!(a.buffer_bytes(), before);
                assert_eq!(connect_caps(&mut a, 100, local, remote, &[7; 128], 31, 257).unwrap().1, 31);
            }
        }
    }
    assert!(ok);
    // Explicit capacities bound initial data and reject invalid values transactionally.
    for v6 in [false, true] {
        let (mut a, mut b, listener) = warm(v6);
        let (local, remote) = addresses(v6, 40001);
        for (send, recv) in [(0, 257), (31, 0), (1 << 30, 257), (31, (65535 << 14) + 1)] {
            assert_eq!(
                connect_caps(&mut a, 100, local, remote, &[7; 64], send, recv),
                Err(EndpointError::Connection(Error::InvalidArgument))
            );
        }
        let (id, accepted) = connect_caps(&mut a, 100, local, remote, &[7; 4096], 17, 257).unwrap();
        assert_eq!(accepted, 17);
        assert_eq!(a.write(id, b"full"), Err(EndpointError::Connection(Error::WouldBlock)));
        let syn = packet(&mut a, 100);
        assert_eq!(parse(&syn).header.window, 257);
        deliver(&mut b, 110, &syn);
        let child = b.accept(listener).unwrap();
        assert_eq!(b.readable_bytes(child).unwrap(), 17);
        // Large nominal send_capacity (512 MiB) charges only actual SYN data ring page.
        let (l2, _) = addresses(v6, 40002);
        let before = a.buffer_bytes();
        let (_, n) = connect_caps(&mut a, 100, l2, remote, &[7; 128], 1 << 29, 257).unwrap();
        assert_eq!(n, 128);
        assert!(a.buffer_bytes() - before < 1 << 20);
    }
}

#[test]
fn fast_open_rejected_duplicate_syn_data_keeps_child() {
    for quota in [false, true] {
        let (mut b, listener, ip, hdr) = early_server(false, false, true);
        let cookie = if quota {
            crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0)
        } else {
            wire::FastOpenCookie::new(&[7; 8]).unwrap()
        };
        let opts = fo_opt(cookie.as_bytes());
        if quota {
            send_seg(&mut b, 0, ip, wire::Header { source_port: 39999, sequence: 50, ..hdr }, &opts, b"hold");
            let _ = b.accept(listener).unwrap();
            packet(&mut b, 0);
        }
        send_seg(&mut b, 10, ip, hdr, &opts, b"abc");
        let mut bytes = [0; 2048];
        let first = b.poll_transmit(20, &mut bytes, 64).unwrap().packet.unwrap();
        let child = first.connection.unwrap();
        let r1 = wire::parse(first.ip, &bytes[..first.len]).unwrap();
        assert_eq!(r1.header.acknowledgment, 101);
        let sseq = r1.header.sequence;
        send_seg(&mut b, 30, ip, hdr, &opts, b"abc");
        let second = b.poll_transmit(40, &mut bytes, 64).unwrap().packet.unwrap();
        assert_eq!(second.connection, Some(child));
        assert_eq!(wire::parse(second.ip, &bytes[..second.len]).unwrap().header.sequence, sseq);
        assert!(b.accept(listener).is_err());
        send_seg(
            &mut b, 50, ip,
            wire::Header { sequence: 101, acknowledgment: sseq.wrapping_add(1), flags: wire::ACK, ..hdr },
            &[], b"abc",
        );
        assert_eq!(b.accept(listener).unwrap(), child);
        assert_eq!(b.read(child, &mut bytes).unwrap(), 3);
        assert_eq!(&bytes[..3], b"abc");
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-5.1
//= type=test
//# For this reason, a TFO server needs to monitor the connections in SYN-RCVD being reset in addition
//# to imposing a reasonable max queue length. Implementations may combine the two, e.g., by continuing
//# to account for those connection requests that have just been reset against the listener's
//# PendingFastOpenRequests until a timeout period has passed.
#[test]
fn fast_open_early_terminal_reset_event_and_quota() {
    for flags in [wire::RST, wire::SYN] {
        let (mut b, listener, child, ip, hdr) = early_terminal_child(b"hello");
        let mut bytes = [0; 128];
        assert_eq!(b.read(child, &mut bytes).unwrap(), 5);
        while b.next_event().is_some() {}
        assert_eq!(parse(&packet(&mut b, 10)).header.acknowledgment, 106);
        // Nonexact RST challenges rather than terminates.
        send_seg(&mut b, 20, ip, wire::Header { sequence: 107, flags: wire::RST, ..hdr }, &[], &[]);
        assert_eq!(b.state(child).unwrap(), State::SynReceived);
        assert_eq!(parse(&packet(&mut b, 20)).header.flags, wire::ACK);
        send_seg(&mut b, 30, ip, wire::Header { sequence: 106, flags, ..hdr }, &[], &[]);
        assert_eq!(b.state(child).unwrap(), State::Closed);
        assert!(matches!(
            b.next_event(),
            Some(Event::Connection(id, ev)) if id == child && ev.closed == Some(CloseReason::Reset)
        ));
        let opts = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes());
        send_seg(&mut b, 40, ip, wire::Header { source_port: 40002, ..hdr }, &opts, b"next");
        if flags == wire::RST {
            assert!(b.accept(listener).is_err());
            assert_eq!(parse(&packet(&mut b, 40)).header.acknowledgment, 101);
            send_seg(&mut b, 60_000_030, ip, wire::Header { source_port: 40003, ..hdr }, &opts, b"next");
        }
        let next = b.accept(listener).unwrap();
        assert_ne!(next, child);
        assert_eq!(b.read(next, &mut bytes).unwrap(), 4);
    }
    // Terminal drain on reset/timeout vs local close discard.
    for timeout in [true, false] {
        let (mut b, _, child, ip, hdr) = early_terminal_child(b"abc");
        let mut bytes = [0; 16];
        assert_eq!(b.read(child, &mut bytes[..1]).unwrap(), 1);
        packet(&mut b, 10);
        while b.next_event().is_some() {}
        let reason = if timeout {
            b.on_timeout(400_000_000, 64).unwrap();
            CloseReason::TimedOut
        } else {
            send_seg(&mut b, 20, ip, wire::Header { sequence: 104, flags: wire::RST, ..hdr }, &[], &[]);
            CloseReason::Reset
        };
        assert_eq!(b.terminal_readable_bytes(child).unwrap(), 2);
        assert_eq!(b.peek_terminal(child, &mut bytes).unwrap(), 2);
        assert_eq!(b.read_terminal(child, &mut bytes).unwrap(), 2);
        assert_eq!(&bytes[..2], b"bc");
        assert_eq!(b.read_terminal(child, &mut bytes).unwrap(), 0);
        assert!(matches!(
            b.next_event(),
            Some(Event::Connection(id, ev)) if id == child && ev.closed == Some(reason)
        ));
    }
    let (mut b, _, child, _, _) = early_terminal_child(b"abc");
    packet(&mut b, 10);
    b.close(child).unwrap();
    assert_eq!(b.terminal_readable_bytes(child).unwrap(), 0);
    let rst = packet(&mut b, 20);
    assert_eq!(parse(&rst).header.flags & (wire::RST | wire::ACK), wire::RST | wire::ACK);
    assert_eq!(parse(&rst).header.acknowledgment, 104);
}

#[test]
fn fast_open_syn_push_is_explicit_for_both_families_and_output_paths() {
    for (v6, reserved) in [(false, false), (true, true)] {
        for mark in 0..5 {
            let (mut a, _, _) = warm(v6);
            if reserved {
                a.enable_output_reservations().unwrap();
            }
            let (local, remote) = addresses(v6, 40001);
            let (id, n) = a.connect_fast_open(100, local, remote, b"hello").unwrap();
            assert_eq!(n, 5);
            match mark {
                1..=3 => a.finish_send(id, 5, mark == 3, mark != 1, false).unwrap(),
                4 => assert_eq!(a.write_with_push(id, b"", true).unwrap(), 0),
                _ => {}
            }
            let syn = emit(&mut a, 100, id, reserved);
            let syn = parse(&syn);
            assert_eq!(syn.payload, b"hello");
            assert_eq!(syn.header.flags & wire::PSH != 0, matches!(mark, 1 | 2 | 4));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3
//= type=test
//# When caching cookies, we recommend that the client also cache the Maximum Segment Size (MSS)
//# advertised by the server. The client can cache the MSS advertised by the server in order to
//# determine the maximum amount of data that the client can fit in the SYN packet in subsequent TFO
//# connections.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 1. If the SYN-ACK has a Fast Open option, an MSS option, or both, update the corresponding cookie
//# and MSS information in the cookie cache.
#[test]
fn fast_open_validated_mss_without_cookie_replacement() {
    for (v6, explicit) in [(false, false), (true, true)] {
        for cookie in [
            Some(&[0x11, 0x22][..]),
            None,
            Some(&[][..]),
            Some(&[1; 3][..]),
            Some(&[1; 18][..]),
            Some(&[2; 16][..]),
        ] {
            let (mut a, _) = tfo_endpoint(1, 1460, true, 1, false);
            let mut expected_cookie = wire::FastOpenCookie::new(&[0; 4]).unwrap();
            for (round, expected) in [(0, 0), (1, 1000), (2, 900)] {
                let now = round * 10;
                let (local, remote) = addresses(v6, 40000 + round as u16);
                let (id, accepted) = if explicit {
                    connect_caps(&mut a, now, local, remote, &[7; 1000], 8192, 8192)
                } else {
                    a.connect_fast_open(now, local, remote, &[7; 1000])
                }
                .unwrap();
                assert_eq!(accepted, expected);
                let syn = packet(&mut a, now);
                if round != 0 {
                    assert_eq!(parse(&syn).options.fast_open, Some(expected_cookie));
                }
                let resp = cache_reply(
                    &syn,
                    if round == 1 { 940 } else { 1460 },
                    if round == 1 { cookie } else { Some(&[0; 4]) },
                );
                if round == 1 {
                    if let Some(c) = cookie
                        .and_then(|c| wire::FastOpenCookie::new(c).ok())
                        .filter(|c| !c.as_bytes().is_empty())
                    {
                        expected_cookie = c;
                    }
                }
                deliver(&mut a, now + 1, &resp);
                assert_eq!(a.transport_info(id).unwrap().send_used, 0);
                assert!(parse(&packet(&mut a, now + 1)).payload.is_empty());
            }
        }
    }
}

#[test]
fn fast_open_cache_learning_validation_and_mss_expiry() {
    // Reject invalid/non-SYNACK/established cache updates.
    for mode in 0..4 {
        let (mut a, _) = tfo_endpoint(1, 1460, true, 1, false);
        let (local, remote) = addresses(false, 40000);
        a.connect_fast_open(0, local, remote, &[]).unwrap();
        let syn = packet(&mut a, 0);
        deliver(&mut a, 1, &cache_reply(&syn, 1460, Some(&[0; 4])));
        packet(&mut a, 1);
        let (l1, _) = addresses(false, 40001);
        let (id, n) = a.connect_fast_open(2, l1, remote, &[7; 1000]).unwrap();
        assert_eq!(n, 1000);
        let syn = packet(&mut a, 2);
        let mut reply = cache_reply(&syn, 940, Some(&[2; 8]));
        match mode {
            0 => {
                let ack = parse(&reply).header.acknowledgment.wrapping_add(1);
                reply.1[8..12].copy_from_slice(&ack.to_be_bytes());
            }
            1 => reply.1[13] = wire::ACK,
            2 => reply.1[13] = wire::SYN,
            _ => {
                deliver(&mut a, 3, &cache_reply(&syn, 1460, None));
                packet(&mut a, 3);
                reply.1[13] = wire::ACK;
                reply.1[4..8].copy_from_slice(&124u32.to_be_bytes());
            }
        }
        repair_cache_checksum(reply.0, &mut reply.1);
        deliver(&mut a, 4, &reply);
        if mode < 2 {
            assert_eq!(a.state(id).unwrap(), State::SynSent);
        }
        drain(&mut a, 4);
        let (l2, _) = addresses(false, 40002);
        assert_eq!(a.connect_fast_open(5, l2, remote, &[7; 1000]).unwrap().1, 1000);
        assert_eq!(
            parse(&packet(&mut a, 5)).options.fast_open,
            Some(wire::FastOpenCookie::new(&[0; 4]).unwrap())
        );
    }
    // MSS-only learning neither creates nor extends credentials in either timebase.
    for (scale, warm_cache, at_expiry, cookie) in [
        (1, false, false, None),
        (1, true, false, Some(&[1, 2][..])),
        (1000, true, true, Some(&[][..])),
        (1000, true, false, None),
    ] {
        let (mut a, _) = tfo_endpoint(1, 1460, false, scale, false);
        let lifetime = a.config.connection.timebase.ticks_from_us(crate::fast_open::LIFETIME_US);
        let (local, remote) = addresses(false, 40000);
        if warm_cache {
            a.connect_fast_open(0, local, remote, &[]).unwrap();
            let syn = packet(&mut a, 0);
            deliver(&mut a, 1, &cache_reply(&syn, 1460, Some(&[0; 4])));
            packet(&mut a, 1);
        }
        let expiry = lifetime + 1;
        let now = if at_expiry { expiry } else { expiry - 1 };
        let (l1, _) = addresses(false, 40001);
        a.connect_fast_open(now - 1, l1, remote, &[]).unwrap();
        let syn = packet(&mut a, now - 1);
        deliver(&mut a, now, &cache_reply(&syn, 940, cookie));
        packet(&mut a, now);
        assert_eq!(a.has_fast_open_cookie(now, local.ip(), remote.ip()).unwrap(), warm_cache && !at_expiry);
        assert!(!a.has_fast_open_cookie(expiry, local.ip(), remote.ip()).unwrap());
        let (l2, _) = addresses(false, 40002);
        assert_eq!(a.connect_fast_open(expiry, l2, remote, &[7; 1000]).unwrap().1, 0);
        assert_eq!(parse(&packet(&mut a, expiry)).options.fast_open, Some(wire::FastOpenCookie::request()));
    }
}

#[test]
fn fast_open_disabled_listener_and_ordinary_syn_data_fallback() {
    for (v6, service, seq) in [(false, false, 0u32), (true, true, u32::MAX)] {
        let (local, remote) = addresses(v6, 40000);
        let valid = fo_opt(crate::fast_open::issue(&[2; 32], remote.ip(), local.ip(), 0).as_bytes());
        for (fo, recognized) in [
            (valid.as_slice(), true),
            (&[34, 2, 1, 1][..], true),
            (&[][..], false),
            (&[254, 4, 0xf9, 0x89][..], false),
            (&[34, 3, 0, 1][..], false),
            (&[34, 2, 34, 2][..], false),
        ] {
            let mut cfg = config(v6);
            cfg.connection.sack = true;
            cfg.connection.timestamps = true;
            let mut b = Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap();
            let listener = b.listen(remote, 8).unwrap();
            if service {
                b.enable_fast_open().unwrap();
            }
            let ip = ip_meta(local.ip(), remote.ip());
            let mut hdr = seg_hdr(
                local.port(), remote.port(), seq, 0,
                wire::SYN | if recognized { wire::FIN | wire::PSH | wire::URG } else { 0 },
                8192,
            );
            hdr.urgent_pointer = if recognized { 3 } else { 0 };
            let mut raw = vec![2, 4, 2, 24, 3, 3, 2, 1, 4, 2, 1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 1];
            raw.extend_from_slice(fo);
            let syn = raw_option_packet(ip, hdr, &raw, b"abc");
            assert_eq!(parse(&syn).options.fast_open.is_some(), recognized);
            deliver(&mut b, 0, &syn);
            assert!(b.accept(listener).is_err());
            let mut bytes = [0; 2048];
            let tx = b.poll_transmit(10, &mut bytes, 64).unwrap().packet.unwrap();
            let child = tx.connection.unwrap();
            let reply = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
            let next = seq.wrapping_add(1);
            assert_eq!(reply.header.acknowledgment, next);
            assert!(reply.options.fast_open.is_none() && reply.options.sack_permitted);
            let (ts, echo) = reply.options.timestamps.unwrap();
            assert_eq!(echo, 7);
            assert_eq!(b.urgent_remaining(child).unwrap(), 0);
            let ack = wire::Header {
                sequence: next, acknowledgment: reply.header.sequence.wrapping_add(1),
                flags: wire::ACK, urgent_pointer: 0, ..hdr
            };
            let mut ts_opt = [1, 1, 8, 10, 0, 0, 0, 8, 0, 0, 0, 0];
            ts_opt[8..].copy_from_slice(&ts.to_be_bytes());
            send_seg(&mut b, 20, ip, ack, &ts_opt, &[]);
            assert_eq!(b.accept(listener).unwrap(), child);
            assert_eq!(b.state(child).unwrap(), State::Established);
            if recognized {
                assert_eq!(b.read(child, &mut bytes), Err(Error::WouldBlock.into()));
                send_seg(&mut b, 30, ip, ack, &ts_opt, b"abc");
                assert_eq!(b.read(child, &mut bytes), Ok(3));
                assert_eq!(&bytes[..3], b"abc");
            } else {
                assert_eq!(b.read(child, &mut bytes), Ok(3));
                assert_eq!(&bytes[..3], b"abc");
            }
        }
    }
    // Ordinary & FOEXP SYN text with reserved output and retransmission.
    for (v6, reserved, opts, retx) in [
        (false, false, &[][..], false),
        (true, true, &[254, 4, 0xf9, 0x89][..], true),
    ] {
        let (local, remote) = addresses(v6, 40000);
        let mut ep = Endpoint::new(EndpointConfig::default(), [2; 32], 0, |_| true).unwrap();
        if reserved {
            ep.enable_output_reservations().unwrap();
        }
        let listener = ep.listen(remote, 4).unwrap();
        let ip = ip_meta(local.ip(), remote.ip());
        let hdr = seg_hdr(local.port(), remote.port(), 0, 0, wire::SYN, 8192);
        send_seg(&mut ep, 0, ip, hdr, opts, b"0123456789");
        let mut bytes = [0; 2048];
        let tx = if reserved {
            let (out, att) = ep.poll_reserved_transmit(1, &mut bytes, 64).unwrap();
            let orig = bytes[..out.packet.unwrap().len].to_vec();
            assert!(ep.reject_unsubmitted(att.unwrap()).unwrap());
            let (out, att) = ep.poll_reserved_transmit(1, &mut bytes, 64).unwrap();
            let tx = out.packet.unwrap();
            assert_eq!(&bytes[..tx.len], orig.as_slice());
            ep.accept_transmit(1, att.unwrap()).unwrap();
            tx
        } else {
            ep.poll_transmit(1, &mut bytes, 64).unwrap().packet.unwrap()
        };
        let child = tx.connection.unwrap();
        let reply = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
        assert_eq!(reply.header.acknowledgment, 1);
        let ack = wire::Header {
            sequence: 1, acknowledgment: reply.header.sequence.wrapping_add(1), flags: wire::ACK, ..hdr
        };
        let body = if retx { &b"XXXXXXXXXX"[..] } else { &b""[..] };
        send_seg(&mut ep, 2, ip, ack, &[], body);
        assert_eq!(ep.accept(listener).unwrap(), child);
        send_seg(&mut ep, 3, ip, ack, &[], body);
        assert_eq!(ep.read(child, &mut bytes), Ok(10));
        assert_eq!(&bytes[..10], b"0123456789");
    }
}

#[test]
fn clear_client_cache_and_reserved_or_local_deadlines_preserve_state() {
    // Clearing cache preserves reserved open, server keys, and live streams; cold clear stays off.
    for v6 in [false, true] {
        let mut cold = endpoint(1, v6);
        let b0 = cold.buffer_bytes();
        crate::allocation_tests::fail_after(0, || cold.clear_fast_open_client_cache());
        assert_eq!(cold.buffer_bytes(), b0);

        let (mut a, mut b, listener) = warm(v6);
        a.enable_output_reservations().unwrap();
        let (local, remote) = addresses(v6, 40001);
        let (client, _) = a.connect_fast_open(100, local, remote, b"held").unwrap();
        let mut bytes = [0; 2048];
        let (out, att) = a.poll_reserved_transmit(100, &mut bytes, 64).unwrap();
        let tx = out.packet.unwrap();
        let syn = (tx.ip, bytes[..tx.len].to_vec());
        let budget = a.buffer_bytes();
        crate::allocation_tests::fail_after(0, || a.clear_fast_open_client_cache());
        assert_eq!(a.buffer_bytes(), budget);
        assert!(!a.has_fast_open_cookie(100, local.ip(), remote.ip()).unwrap());
        assert!(a.is_output_reserved(client));
        assert!(a.accept_transmit(110, att.unwrap()).unwrap());
        b.clear_fast_open_client_cache();
        deliver(&mut b, 120, &syn);
        let child = b.accept(listener).unwrap();
        deliver(&mut a, 140, &packet(&mut b, 130));
        assert!(a.has_fast_open_cookie(140, local.ip(), remote.ip()).unwrap());
        deliver(&mut b, 160, &emit(&mut a, 140, client, true));
        a.clear_fast_open_client_cache();
        assert_eq!(b.read(child, &mut bytes).unwrap(), 4);
        assert_eq!(&bytes[..4], b"held");
        let (l2, _) = addresses(v6, 40002);
        assert_eq!(a.connect_fast_open(190, l2, remote, b"new").unwrap().1, 0);
    }
    // Reserved SYN timeout and local application deadlines keep Fast Open enabled.
    let (mut a, _, _) = warm(false);
    a.enable_output_reservations().unwrap();
    let (local, remote) = addresses(false, 40001);
    let (id, _) = a.connect_fast_open(100, local, remote, b"hello").unwrap();
    let mut bytes = [0; 2048];
    let (_, att) = a.poll_reserved_transmit_for(100, id, &mut bytes, 16).unwrap();
    assert!(a.reject_unsubmitted(att.unwrap()).unwrap());
    a.on_timeout(2_000_000, 64).unwrap();
    let (_, retry) = a.poll_reserved_transmit_for(2_000_000, id, &mut bytes, 16).unwrap();
    assert!(a.accept_transmit(3_000_000, retry.unwrap()).unwrap());
    let dl = a.next_deadline().unwrap();
    a.on_timeout(dl, 64).unwrap();
    assert!(a.can_defer_fast_open(dl, local.ip(), remote).unwrap());
    for scale in [1, 1000] {
        let (mut a, _) = tfo_endpoint(1, 1460, false, scale, false);
        let tb = a.config.connection.timebase;
        let (l0, remote) = addresses(false, 40000);
        a.connect_fast_open(0, l0, remote, &[]).unwrap();
        let syn = packet(&mut a, 0);
        deliver(&mut a, 1, &cache_reply(&syn, 536, Some(&[7; 8])));
        packet(&mut a, 1);
        let (l1, _) = addresses(false, 40001);
        let (id, _) = a.connect_fast_open(2, l1, remote, b"hello").unwrap();
        a.set_application_timeout(id, Some(100_000)).unwrap();
        packet(&mut a, 2);
        let now = 2 + tb.ticks_from_us(2_000_000);
        a.on_timeout(now, 64).unwrap();
        assert_eq!(a.state(id).unwrap(), State::Closed);
        let (l2, _) = addresses(false, 40002);
        assert_eq!(a.connect_fast_open(now, l2, remote, b"retry").unwrap().1, 5);
    }
}

// --- Folded from fast_open_cookie_timeout_tests.rs ---
#[test]
fn cookie_request_timeout_icmp_and_local_failures_keep_fast_open() {
    let initial = [0x55; 10_000];
    // Timeout / returned_cookie / family / timebase / reserved orthogonal sweep.
    for (v6, scale, reserved, timeout, returned_cookie) in [
        (false, 1, false, true, true),
        (true, 1000, true, true, false),
        (true, 1, true, false, true),
        (false, 1000, false, false, false),
    ] {
        let (mut a, _) = tfo_endpoint(1, 1460, false, scale, reserved);
        let (local, remote) = addresses(v6, 40000);
        let (id, n) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        assert_eq!(n, 0);
        let syn = emit(&mut a, 0, id, reserved);
        assert_eq!(parse(&syn).options.fast_open, Some(wire::FastOpenCookie::request()));
        let dl = a.next_deadline().unwrap();
        assert_eq!(dl, 1_000_000 * scale);
        let hs_at = if timeout {
            a.on_timeout(dl, 64).unwrap();
            let retry = emit(&mut a, dl, id, reserved);
            assert!(parse(&retry).options.fast_open.is_none() && parse(&retry).payload.is_empty());
            dl + 10_000 * scale
        } else {
            10_000 * scale
        };
        let cookie = returned_cookie.then_some(&[0xaa, 0xaa, 0xbb, 0xbb, 0xcc, 0xcc][..]);
        deliver(&mut a, hs_at, &cache_reply(&syn, 1240, cookie));
        emit(&mut a, hs_at, id, reserved);
        assert_eq!(a.has_fast_open_cookie(hs_at, local.ip(), remote.ip()).unwrap(), returned_cookie);
        let learned = if !returned_cookie { 0 } else if v6 { 1180 } else { 1200 };
        let (l1, _) = addresses(v6, 40001);
        let next_at = hs_at + 70_000 * scale;
        let (nid, nn) = a.connect_fast_open(next_at, l1, remote, &initial).unwrap();
        assert_eq!(nn, learned);
        assert!(parse(&emit(&mut a, next_at, nid, reserved)).options.fast_open.is_some());
    }
    // Fallback trace with real server + spurious late original SYN-ACK + partial/full/0 acked SYN data.
    for (v6, reserved) in [(false, false), (true, true)] {
        let (mut a, opts) = tfo_endpoint(1, 1460, false, 1, reserved);
        let mut b = endpoint(2, v6);
        b.enable_fast_open().unwrap();
        let (local, remote) = addresses(v6, 40000);
        let listener = tfo_listener(&mut b, remote, 4);
        let (id, _) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        let orig = emit(&mut a, 0, id, reserved);
        let timeout = a.next_deadline().unwrap();
        a.on_timeout(timeout, 64).unwrap();
        let retry = emit(&mut a, timeout, id, reserved);
        deliver(&mut b, timeout + 1, &retry);
        let reply = packet(&mut b, timeout + 2);
        assert!(parse(&reply).options.fast_open.is_none());
        deliver(&mut a, timeout + 3, &reply);
        deliver(&mut b, timeout + 4, &emit(&mut a, timeout + 3, id, reserved));
        let child = b.accept(listener).unwrap();
        a.write(id, b"fallback").unwrap();
        deliver(&mut b, timeout + 6, &emit(&mut a, timeout + 5, id, reserved));
        let mut buf = [0; 16];
        assert_eq!(b.read(child, &mut buf), Ok(8));
        deliver(&mut a, timeout + 7, &cache_reply(&orig, 940, Some(&[9; 8])));
        assert!(!a.has_fast_open_cookie(timeout + 7, local.ip(), remote.ip()).unwrap());
        // Supplied-cookie partial/zero/full SYN-ACK after timeout keeps Fast Open.
        for acked in [0u32, 2, 5] {
            let (mut c, _) = tfo_endpoint(1, 1460, false, 1, reserved);
            let (id, n) = c.connect_fast_open_with_server_cookie(
                0, local, remote, b"hello", opts, Some(wire::FastOpenCookie::new(&[7; 8]).unwrap()),
            ).unwrap();
            assert_eq!(n, 5);
            let syn = emit(&mut c, 0, id, reserved);
            let dl = c.next_deadline().unwrap();
            c.on_timeout(dl, 64).unwrap();
            let _ = emit(&mut c, dl, id, reserved);
            deliver(&mut c, dl + 1, &cache_reply_ack(&syn, 940, Some(&[9; 8]), Some(acked)));
            assert_eq!(c.acknowledged(id), Ok(u64::from(acked)));
            assert!(c.has_fast_open_cookie(dl + 1, local.ip(), remote.ip()).unwrap());
        }
    }
    // ICMP, retry limit, local output failures, and backpressured reserved retry.
    for cause in 0..4 {
        let (mut a, _) = tfo_endpoint(1, 1460, false, 1, true);
        let (local, remote) = addresses(cause % 2 == 1, 40000);
        let (id, _) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        if cause == 2 {
            a.set_handshake_retransmission_limit(id, core::num::NonZeroU8::new(1)).unwrap();
        }
        let mut tiny = [0xa5; 1];
        assert!(a.poll_reserved_transmit_for(0, id, &mut tiny, 64).is_err());
        let syn = emit(&mut a, 0, id, true);
        let seq = parse(&syn).header.sequence;
        let now = match cause {
            1 => {
                assert!(a.network_error(1, Tuple { local, remote }, seq, NetworkError::SoftUnreachable).unwrap());
                1
            }
            _ => {
                let first = a.next_deadline().unwrap();
                a.on_timeout(first, 64).unwrap();
                let mut bytes = [0; 2048];
                let (_, tok) = a.poll_reserved_transmit_for(first, id, &mut bytes, 16).unwrap();
                let tok = tok.unwrap();
                if cause == 0 {
                    // Held retry under local backpressure, then second RTO.
                    a.on_timeout(4_000_000, 64).unwrap();
                    assert!(a.accept_transmit(4_000_000, tok).unwrap());
                    let second = a.next_deadline().unwrap();
                    assert_eq!(second, 6_000_000);
                    a.on_timeout(second, 64).unwrap();
                    second
                } else {
                    a.accept_transmit(first, tok).unwrap();
                    if cause == 3 {
                        assert!(a.network_error(first + 1, Tuple { local, remote }, seq, NetworkError::SoftUnreachable).unwrap());
                        first + 1
                    } else {
                        let second = a.next_deadline().unwrap();
                        a.on_timeout(second, 64).unwrap();
                        assert_eq!(a.state(id).unwrap(), State::Closed);
                        second
                    }
                }
            }
        };
        assert!(a.can_defer_scoped_fast_open(
            now, local.ip(), remote, None, Some(wire::FastOpenCookie::request()), FastOpenClientPolicy::RequireCookie,
        ).unwrap());
    }
}

// --- Folded from fast_open_active_options_tests.rs ---
#[test]
fn fast_open_active_options_validation_bounds_and_mtu_reduction() {
    for v6 in [false, true] {
        let mut cfg = tfo_endpoint(3, 1460, false, 1, false).0.config.clone();
        cfg.connection.user_mss = Some(400);
        cfg.connection.pmtud = Some(PmtudConfig::new(1500));
        let mut ep = Endpoint::new(cfg.clone(), [3; 32], 0, |_| true).unwrap();
        ep.enable_fast_open().unwrap();
        let (local, remote) = addresses(v6, 49000);
        let defaults = ActiveOpenOptions::from(&cfg.connection);
        for invalid in [
            ActiveOpenOptions { user_mss: Some(0), ..defaults },
            ActiveOpenOptions { send_capacity: 0, ..defaults },
            ActiveOpenOptions { receive_capacity: 0, ..defaults },
        ] {
            assert_eq!(
                ep.connect_fast_open_with_server_cookie(100, local, remote, b"x", invalid, None),
                Err(EndpointError::Connection(Error::InvalidArgument))
            );
            assert_eq!(
                ep.connect_with_options(100, local, remote, invalid),
                Err(EndpointError::Connection(Error::InvalidArgument))
            );
        }
        // Failed opens did not advance endpoint clock; legacy open keeps default user_mss=400.
        let (id, _) = ep.connect_fast_open(0, local, remote, b"x").unwrap();
        assert_eq!(ep.transport_info(id).unwrap().advertised_mss, 400);
        let syn = packet(&mut ep, 0);
        deliver(&mut ep, 1, &cache_reply(&syn, 1460, Some(&[0xab, 0xcd, 0x12, 0x34])));
        packet(&mut ep, 1);
        // Per-open user_mss bounds SYN data & owns its copy without overwriting cached peer MSS.
        let (l1, _) = addresses(v6, 49001);
        let expected: Vec<u8> = (0..2000).map(|n| (n % 251) as u8).collect();
        let mut src = expected.clone();
        let (id, n) = ep.connect_fast_open_with_server_cookie(
            2, l1, remote, &src, ActiveOpenOptions { user_mss: Some(1040), ..defaults }, None,
        ).unwrap();
        assert_eq!(n, 1000);
        src.fill(0);
        let syn = packet(&mut ep, 2);
        assert_eq!(parse(&syn).payload, &expected[..1000]);
        deliver(&mut ep, 3, &cache_reply(&syn, 1340, None));
        packet(&mut ep, 3);
        assert_eq!(ep.transport_info(id).unwrap().advertised_mss, 1040);
        let (l2, _) = addresses(v6, 49002);
        let (_, n2) = ep.connect_fast_open_with_server_cookie(
            4, l2, remote, &expected, ActiveOpenOptions { user_mss: None, ..defaults }, None,
        ).unwrap();
        assert_eq!(n2, 1300);
        let _ = packet(&mut ep, 4);
        // Later first-hop MTU reduction retains owned tail for post-handshake transmission.
        let (l3, _) = addresses(v6, 49003);
        let (id, acc) = ep.connect_fast_open_with_server_cookie(
            5, l3, remote, &expected, ActiveOpenOptions { user_mss: Some(1440), ..defaults }, None,
        ).unwrap();
        assert_eq!(acc, 1300);
        let mtu = if v6 { 1280 } else { 800 };
        ep.set_first_hop_mtu(6, id, mtu).unwrap();
        let syn = packet(&mut ep, 6);
        let sent = parse(&syn).payload.len();
        assert!(sent > 0 && sent < acc);
        assert!(syn.1.len() + if v6 { 40 } else { 20 } <= mtu as usize);
        deliver(&mut ep, 7, &cache_reply(&syn, 1460, None));
        let mut tail = Vec::new();
        let mut buf = [0; 2048];
        while let Some(tx) = ep.poll_transmit(7, &mut buf, 16).unwrap().packet {
            tail.extend_from_slice(wire::parse(tx.ip, &buf[..tx.len]).unwrap().payload);
        }
        assert_eq!(tail, expected[sent..acc]);
    }
}

#[cfg(feature = "packet-test-controls")]
#[test]
fn packet_test_timestamp_default_controls_active_passive_and_time_wait_reuse() {
    for v6 in [false, true] {
        let (mut client, _) = tfo_endpoint(3, 1460, true, 1, false);
        let mut cfg = client.config.clone();
        cfg.reuse_time_wait = true;
        let mut server = Endpoint::new(cfg, [4; 32], 0, |_| true).unwrap();
        let (local, remote) = addresses(v6, 49200);
        let listener = server.listen(remote, 8).unwrap();
        // Active: toggling timestamp default keeps established TS & cached MSS.
        let (old, _) = client.connect_fast_open(0, local, remote, b"").unwrap();
        let syn = packet(&mut client, 0);
        let tsval = parse(&syn).options.timestamps.unwrap().0;
        let mut opts = vec![2, 4, (940u16 >> 8) as u8, 940u16 as u8, 34, 6, 0xab, 0xcd, 0x12, 0x34, 1, 1, 8, 10];
        opts.extend_from_slice(&2000u32.to_be_bytes());
        opts.extend_from_slice(&tsval.to_be_bytes());
        let syn_hdr = parse(&syn).header;
        let reply = raw_option_packet(
            ip_meta(remote.ip(), local.ip()),
            seg_hdr(remote.port(), local.port(), 123, syn_hdr.sequence.wrapping_add(1), wire::SYN | wire::ACK, 8192),
            &opts,
            &[],
        );
        deliver(&mut client, 1000, &reply);
        assert!(parse(&packet(&mut client, 1000)).options.timestamps.is_some());
        client.packet_test_timestamp_default(false);
        client.write(old, b"old").unwrap();
        assert!(parse(&packet(&mut client, 1001)).options.timestamps.is_some());
        let (l2, _) = addresses(v6, 49201);
        assert_eq!(client.connect_fast_open(1002, l2, remote, &[7; 2000]).unwrap().1, 900);
        assert!(parse(&packet(&mut client, 1002)).options.timestamps.is_none());
        client.packet_test_timestamp_default(true);
        // Passive + TIME-WAIT reuse follows current timestamp default.
        let (l3, _) = addresses(v6, 49300);
        server.packet_test_timestamp_default(false);
        let _ = client.connect(1003, l3, remote).unwrap();
        let syn = packet(&mut client, 1003);
        deliver(&mut server, 1004, &syn);
        assert!(parse(&packet(&mut server, 1004)).options.timestamps.is_none());
        server.packet_test_timestamp_default(true);
        let (l4, _) = addresses(v6, 49400);
        let cid = client.connect(1005, l4, remote).unwrap();
        let first_syn = packet(&mut client, 1005);
        let first = parse(&first_syn);
        deliver(&mut server, 1010, &first_syn);
        deliver(&mut client, 1020, &packet(&mut server, 1010));
        deliver(&mut server, 1030, &packet(&mut client, 1020));
        let child = server.accept(listener).unwrap();
        server.shutdown(child).unwrap();
        deliver(&mut client, 1100, &packet(&mut server, 1100));
        deliver(&mut server, 1110, &packet(&mut client, 1100));
        client.shutdown(cid).unwrap();
        deliver(&mut server, 1200, &packet(&mut client, 1200));
        deliver(&mut client, 1210, &packet(&mut server, 1200));
        assert_eq!(server.state(child), Ok(State::TimeWait));
        server.release(child).unwrap();
        let mut ts_opts = vec![1, 1, 8, 10];
        ts_opts.extend_from_slice(&first.options.timestamps.unwrap().0.wrapping_add(1000).to_be_bytes());
        ts_opts.extend_from_slice(&0u32.to_be_bytes());
        let reuse = raw_option_packet(
            first_syn.0,
            seg_hdr(l4.port(), remote.port(), first.header.sequence, 0, wire::SYN, 8192),
            &ts_opts,
            &[],
        );
        server.packet_test_timestamp_default(false);
        deliver(&mut server, 1300, &reuse);
        assert_eq!(server.time_wait_connections(), 1);
        assert_eq!(parse(&packet(&mut server, 1300)).header.flags, wire::ACK);
        server.packet_test_timestamp_default(true);
        deliver(&mut server, 1301, &reuse);
        assert_eq!(server.time_wait_connections(), 0);
        assert!(parse(&packet(&mut server, 1301)).options.timestamps.is_some());
    }
}

// --- Folded from fast_open_empty_syn_tests.rs ---
#[test]
fn fast_open_empty_syn_authorization_quota_terminal_and_listener_close() {
    for v6 in [false, true] {
        for early_response in [false, true] {
            let (mut ep, listener, ip, hdr) = early_server(v6, early_response, true);
            let opts = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes());
            send_seg(&mut ep, 0, ip, hdr, &opts, &[]);
            let child = ep.accept(listener).unwrap();
            assert_eq!(ep.state(child).unwrap(), State::SynReceived);
            assert_eq!(ep.readable_bytes(child).unwrap(), 0);
            let synack = packet(&mut ep, 1);
            assert_eq!(parse(&synack).header.acknowledgment, 101);
            assert!(!ep.transport_info(child).unwrap().syn_data_fully_acked);
            assert_eq!(ep.write(child, &[9; 100]).unwrap(), 100);
            if early_response {
                assert_eq!(parse(&packet(&mut ep, 2)).payload, &[9; 100]);
            } else {
                assert!(ep.poll_transmit(2, &mut [0; 2048], 32).unwrap().packet.is_none());
            }
            // Duplicate SYN & second client respect quota until final ACK.
            send_seg(&mut ep, 2, ip, hdr, &opts, &[]);
            let _ = packet(&mut ep, 2);
            send_seg(&mut ep, 3, ip, wire::Header { source_port: 40002, ..hdr }, &opts, &[]);
            let _ = packet(&mut ep, 3);
            assert!(ep.accept(listener).is_err());
            send_seg(
                &mut ep, 4, ip,
                wire::Header {
                    sequence: 101, acknowledgment: parse(&synack).header.sequence.wrapping_add(1),
                    flags: wire::ACK | wire::PSH, ..hdr
                },
                &[], b"peer",
            );
            assert_eq!(ep.state(child).unwrap(), State::Established);
            let mut buf = [0; 16];
            assert_eq!(ep.read(child, &mut buf).unwrap(), 4);
            send_seg(&mut ep, 5, ip, wire::Header { source_port: 40003, ..hdr }, &opts, &[]);
            assert_ne!(ep.accept(listener).unwrap(), child);
        }
    }
    // Unauthorized / disabled empty SYNs do not early-accept.
    for mode in 0..5 {
        let (mut ep, listener, ip, hdr) = early_server(mode % 2 == 1, true, mode != 4);
        let opts = match mode {
            0 => vec![],
            1 => vec![34, 2, 1, 1],
            2 => {
                let mut o = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes());
                o[2] ^= 1;
                o
            }
            _ => {
                if mode == 3 {
                    ep.set_listener_fast_open(listener, 0).unwrap();
                }
                fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes())
            }
        };
        send_seg(&mut ep, 0, ip, hdr, &opts, &[]);
        let _ = packet(&mut ep, 1);
        assert_eq!(ep.accept(listener), Err(Error::WouldBlock.into()));
    }
    // Terminal paths (RST cooldown vs abort/timeout release) and listener close generation reuse.
    for mode in 0..3 {
        let (mut ep, listener, ip, hdr) = early_server(false, false, true);
        let opts = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes());
        send_seg(&mut ep, 0, ip, hdr, &opts, &[]);
        let child = ep.accept(listener).unwrap();
        packet(&mut ep, 1);
        let now = match mode {
            0 => {
                send_seg(&mut ep, 2, ip, wire::Header { sequence: 102, flags: wire::RST, ..hdr }, &[], &[]);
                assert_eq!(ep.state(child).unwrap(), State::SynReceived);
                packet(&mut ep, 2);
                send_seg(&mut ep, 3, ip, wire::Header { sequence: 101, flags: wire::RST, ..hdr }, &[], &[]);
                4
            }
            1 => { ep.abort(child).unwrap(); packet(&mut ep, 3); 4 }
            _ => { ep.on_timeout(400_000_000, 64).unwrap(); 400_000_001 }
        };
        assert_eq!(ep.terminal_readable_bytes(child).unwrap(), 0);
        let opts2 = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, now / crate::fast_open::LIFETIME_US).as_bytes());
        send_seg(&mut ep, now, ip, wire::Header { source_port: 40002, ..hdr }, &opts2, &[]);
        if mode == 0 {
            assert!(ep.accept(listener).is_err());
            send_seg(&mut ep, 60_000_003, ip, wire::Header { source_port: 40003, ..hdr }, &opts2, &[]);
        }
        assert_ne!(ep.accept(listener).unwrap(), child);
    }
    for accepted in [false, true] {
        let (mut ep, listener, ip, hdr) = early_server(false, false, true);
        let opts = fo_opt(crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0).as_bytes());
        send_seg(&mut ep, 0, ip, hdr, &opts, &[]);
        let child = ep.connection_id(Tuple {
            local: SocketAddr::new(ip.destination, hdr.destination_port),
            remote: SocketAddr::new(ip.source, hdr.source_port),
        }).unwrap();
        packet(&mut ep, 1);
        if accepted {
            assert_eq!(ep.accept(listener).unwrap(), child);
        }
        ep.close_listener(listener).unwrap();
        drain(&mut ep, 2);
        assert_eq!(
            ep.state(child),
            if accepted { Ok(State::SynReceived) } else { Err(EndpointError::InvalidHandle) }
        );
        let repl = tfo_listener(&mut ep, SocketAddr::new(ip.destination, hdr.destination_port), 1);
        send_seg(&mut ep, 3, ip, wire::Header { source_port: 40002, ..hdr }, &opts, &[]);
        assert_ne!(ep.accept(repl).unwrap(), child);
    }
}
