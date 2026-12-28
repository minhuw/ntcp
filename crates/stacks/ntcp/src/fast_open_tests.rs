extern crate std;
use crate::test_support::{ip_meta, make_endpoint, seg_hdr};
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

pub(crate) type Pkt = (IpMetadata, Vec<u8>);
pub(crate) fn addresses(v6: bool, port: u16) -> (SocketAddr, SocketAddr) {
    let (a, b) = if v6 { ("2001:db8::1", "2001:db8::2") } else { ("192.0.2.1", "192.0.2.2") };
    (SocketAddr::new(a.parse().unwrap(), port), SocketAddr::new(b.parse().unwrap(), 8080))
}
pub(crate) fn config(v6: bool) -> EndpointConfig {
    EndpointConfig { max_connections: 16, max_listeners: 2, connection: ConnectionConfig { mss: if v6 { 1220 } else { 536 }, nagle: false, send_capacity: 8192, receive_capacity: 8192, ..Default::default() }, ..Default::default() }
}
pub(crate) fn endpoint(key: u8, v6: bool) -> Endpoint { make_endpoint(config(v6), key, 0) }
pub(crate) fn cookie(b: &[u8]) -> wire::FastOpenCookie { wire::FastOpenCookie::new(b).unwrap() }
pub(crate) fn req_cookie() -> wire::FastOpenCookie { wire::FastOpenCookie::request() }
pub(crate) fn tfo_endpoint(key: u8, mss: u16, timestamps: bool, scale: u64, reserved: bool) -> (Endpoint, ActiveOpenOptions) {
    let c = EndpointConfig { max_connections: 32, max_listeners: 4, connection: ConnectionConfig {
        mss, timestamps, nagle: false, send_capacity: 8192, receive_capacity: 8192,
        timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..Default::default()
    }, ..Default::default() };
    let (opts, mut ep) = (ActiveOpenOptions::from(&c.connection), make_endpoint(c, key, 0));
    ep.enable_fast_open().unwrap(); if reserved { ep.enable_output_reservations().unwrap(); } (ep, opts)
}
pub(crate) fn tfo_listener(b: &mut Endpoint, remote: SocketAddr, limit: usize) -> ListenerId { let l = b.listen(remote, 16).unwrap(); b.set_listener_fast_open(l, limit).unwrap(); l }
pub(crate) fn packet_conn(ep: &mut Endpoint, now: u64) -> (Pkt, Option<ConnectionId>) {
    for _ in 0..32 { let mut b = [0; 2048]; if let Some(tx) = ep.poll_transmit(now, &mut b, 16).unwrap().packet { return ((tx.ip, b[..tx.len].to_vec()), tx.connection); } }
    panic!("no packet");
}
pub(crate) fn packet(ep: &mut Endpoint, now: u64) -> Pkt { packet_conn(ep, now).0 }
pub(crate) fn res_poll(ep: &mut Endpoint, now: u64, id: Option<ConnectionId>) -> (Pkt, Option<ConnectionId>, TransmitAttempt) {
    let mut b = [0; 2048];
    let (out, tok) = match id { Some(c) => ep.poll_reserved_transmit_for(now, c, &mut b, 64), None => ep.poll_reserved_transmit(now, &mut b, 64) }.unwrap();
    let tx = out.packet.unwrap(); ((tx.ip, b[..tx.len].to_vec()), tx.connection, tok.unwrap())
}
pub(crate) fn res_reject_retry(ep: &mut Endpoint, now: u64, id: Option<ConnectionId>, accept_now: u64) -> (Pkt, Option<ConnectionId>) {
    let (first, _, tok) = res_poll(ep, now, id); assert!(ep.reject_unsubmitted(tok).unwrap());
    let (again, conn, next) = res_poll(ep, accept_now, id);
    assert!(first.1 == again.1 && !ep.accept_transmit(accept_now, tok).unwrap() && ep.accept_transmit(accept_now, next).unwrap());
    (again, conn)
}
pub(crate) fn try_emit(ep: &mut Endpoint, now: u64, id: ConnectionId, reserved: bool) -> Option<Pkt> {
    let mut b = [0; 2048];
    let (out, tok) = if reserved { ep.poll_reserved_transmit_for(now, id, &mut b, 64).unwrap() } else { (ep.poll_transmit(now, &mut b, 64).unwrap(), None) };
    let tx = out.packet?; if let Some(t) = tok { assert!(ep.accept_transmit(now, t).unwrap()); } Some((tx.ip, b[..tx.len].to_vec()))
}
pub(crate) fn emit(ep: &mut Endpoint, now: u64, id: ConnectionId, reserved: bool) -> Pkt { if !reserved { packet(ep, now) } else { try_emit(ep, now, id, true).expect("no reserved packet") } }
pub(crate) fn deliver(ep: &mut Endpoint, now: u64, p: &Pkt) { ep.input(now, p.0, &p.1).unwrap(); }
pub(crate) fn xfer(src: &mut Endpoint, dst: &mut Endpoint, tx_t: u64, rx_t: u64) -> Pkt { let p = packet(src, tx_t); deliver(dst, rx_t, &p); p }
pub(crate) fn fire_timeout(ep: &mut Endpoint) -> u64 { let dl = ep.next_deadline().unwrap(); ep.on_timeout(dl, 64).unwrap(); dl }
pub(crate) fn drain(ep: &mut Endpoint, now: u64) { while ep.poll_transmit(now, &mut [0; 2048], 64).unwrap().packet.is_some() {} }
pub(crate) fn parse(p: &Pkt) -> wire::Segment<'_> { wire::parse(p.0, &p.1).unwrap() }
pub(crate) fn has_cookie(ep: &Endpoint, now: u64, l: SocketAddr, r: SocketAddr) -> bool { ep.has_fast_open_cookie(now, l.ip(), r.ip()).unwrap() }
pub(crate) fn read_eq(ep: &mut Endpoint, id: ConnectionId, expected: &[u8]) { let mut b = vec![0; expected.len().max(64)]; assert_eq!((ep.read(id, &mut b), &b[..expected.len()]), (Ok(expected.len()), expected)); }
pub(crate) fn repair_cache_checksum(ip: IpMetadata, b: &mut [u8]) { b[16..18].fill(0); let sum = wire::checksum(ip, b).unwrap().to_be_bytes(); b[16..18].copy_from_slice(&sum); }
// Construct checksum-correct hostile input without relaxing the output codec.
pub(crate) fn raw_option_packet(ip: IpMetadata, header: wire::Header, raw: &[u8], payload: &[u8]) -> Pkt {
    let (pad, mut b) = ((4 - raw.len() % 4) % 4, vec![0; 60 + payload.len()]);
    let n = wire::encode(ip, header, &vec![1; pad + raw.len()], payload, &mut b).unwrap();
    b[20 + pad..20 + pad + raw.len()].copy_from_slice(raw); b.truncate(n); repair_cache_checksum(ip, &mut b); (ip, b)
}
// Build ingress bytes directly: the output encoder rightly rejects invalid FO lengths.
pub(crate) fn cache_reply_ack(syn: &Pkt, mss: u16, c: Option<&[u8]>, acked_data: Option<u32>) -> Pkt {
    let (s, mut o) = (parse(syn), vec![2, 4, (mss >> 8) as u8, mss as u8]);
    if let Some(c) = c { o.extend_from_slice(&[34, (c.len() + 2) as u8]); o.extend_from_slice(c); }
    let ack = s.header.sequence.wrapping_add(1 + acked_data.unwrap_or(s.payload.len() as u32));
    raw_option_packet(ip_meta(syn.0.destination, syn.0.source), seg_hdr(s.header.destination_port, s.header.source_port, 123, ack, wire::SYN | wire::ACK, 8192), &o, &[])
}
pub(crate) fn cache_reply(syn: &Pkt, mss: u16, c: Option<&[u8]>) -> Pkt { cache_reply_ack(syn, mss, c, None) }
pub(crate) fn fo_opt(c: &[u8]) -> Vec<u8> { let mut o = vec![34, (c.len() + 2) as u8]; o.extend_from_slice(c); o.resize(o.len().next_multiple_of(4), 1); o }
pub(crate) fn issued_fo(key: u8, ip: IpMetadata, epoch: u64) -> Vec<u8> { fo_opt(crate::fast_open::issue(&[key; 32], ip.destination, ip.source, epoch).as_bytes()) }
pub(crate) fn ts_opt(val: u32, echo: u32) -> [u8; 12] { let mut o = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0]; o[4..8].copy_from_slice(&val.to_be_bytes()); o[8..12].copy_from_slice(&echo.to_be_bytes()); o }
pub(crate) fn send_seg(ep: &mut Endpoint, now: u64, ip: IpMetadata, h: wire::Header, opts: &[u8], data: &[u8]) { let mut b = [0; 256]; let n = wire::encode(ip, h, opts, data, &mut b).unwrap(); ep.input(now, ip, &b[..n]).unwrap(); }
pub(crate) fn warm(v6: bool) -> (Endpoint, Endpoint, ListenerId) { warm_with_server(v6, endpoint(2, v6)) }
pub(crate) fn warm_with_server(v6: bool, b: Endpoint) -> (Endpoint, Endpoint, ListenerId) { warm_pair(v6, endpoint(1, v6), b) }
pub(crate) fn warm_pair(v6: bool, mut a: Endpoint, mut b: Endpoint) -> (Endpoint, Endpoint, ListenerId) {
    let (local, remote) = addresses(v6, 40000);
    a.enable_fast_open().unwrap(); b.enable_fast_open().unwrap();
    let l = tfo_listener(&mut b, remote, 1);
    let (id, acc) = a.connect_fast_open(0, local, remote, b"miss").unwrap();
    let p = xfer(&mut a, &mut b, 0, 10);
    assert_eq!((acc, parse(&p).options.fast_open, parse(&p).payload.is_empty(), b.accept(l).is_err()), (0, Some(req_cookie()), true, true));
    let sa = xfer(&mut b, &mut a, 20, 30);
    assert_eq!((parse(&sa).options.fast_open.unwrap().as_bytes().len(), has_cookie(&a, 30, local, remote)), (8, true));
    xfer(&mut a, &mut b, 30, 40); let child = b.accept(l).unwrap();
    a.abort(id).unwrap(); xfer(&mut a, &mut b, 40, 50); a.release(id).unwrap(); b.release(child).unwrap();
    (a, b, l)
}
pub(crate) fn drive_stream(a: &mut Endpoint, b: &mut Endpoint, client: ConnectionId, child: ConnectionId, reserved: bool, start: u64, step: u64, steps: u64, target_len: usize) -> Vec<u8> {
    let (mut got, mut buf) = (Vec::new(), [0; 2048]);
    if let Ok(n) = b.read(child, &mut buf) { got.extend_from_slice(&buf[..n]); }
    for i in 0..steps {
        let now = start + i * step;
        a.on_timeout(now, 64).unwrap(); b.on_timeout(now, 64).unwrap();
        for _ in 0..4 {
            if let Some(p) = try_emit(a, now, client, reserved) { deliver(b, now, &p); }
            if let Some(tx) = b.poll_transmit(now, &mut buf, 64).unwrap().packet { a.input(now, tx.ip, &buf[..tx.len]).unwrap(); }
        }
        while let Ok(n) = b.read(child, &mut buf) { got.extend_from_slice(&buf[..n]); }
        if got.len() >= target_len && a.transport_info(client).unwrap().send_used == 0 { break; }
    }
    got
}
fn connect_caps(a: &mut Endpoint, now: Instant, local: SocketAddr, remote: SocketAddr, initial: &[u8], send_capacity: usize, receive_capacity: usize) -> Result<(ConnectionId, usize), EndpointError> {
    a.connect_fast_open_with_server_cookie(now, local, remote, initial, ActiveOpenOptions { send_capacity, receive_capacity, ..ActiveOpenOptions::from(&a.config.connection) }, None)
}
fn learn_cache(a: &mut Endpoint, v6: bool, now: u64, port: u16, mss: u16, c: Option<&[u8]>) -> Pkt {
    let (l, r) = addresses(v6, port); a.connect_fast_open(now, l, r, &[]).unwrap();
    let syn = packet(a, now); deliver(a, now + 1, &cache_reply(&syn, mss, c)); packet(a, now + 1); syn
}
fn early_server(v6: bool, early_response: bool, service: bool) -> (Endpoint, ListenerId, IpMetadata, wire::Header) {
    let ((l, r), mut cfg) = (addresses(v6, 40001), config(v6));
    (cfg.connection.timestamps, cfg.connection.mss, cfg.connection.fast_open_early_response) = (false, 1460, early_response);
    let mut b = make_endpoint(cfg, 2, 0); if service { b.enable_fast_open().unwrap(); }
    let listener = b.listen(r, 8).unwrap(); if service { b.set_listener_fast_open(listener, 1).unwrap(); }
    (b, listener, ip_meta(l.ip(), r.ip()), seg_hdr(l.port(), r.port(), 100, 0, wire::SYN, 8192))
}
fn early_terminal_child(payload: &[u8]) -> (Endpoint, ListenerId, ConnectionId, IpMetadata, wire::Header) {
    let (mut b, l, ip, hdr) = early_server(false, false, true);
    send_seg(&mut b, 0, ip, hdr, &issued_fo(2, ip, 0), payload);
    let child = b.accept(l).unwrap(); assert_eq!(b.state(child).unwrap(), State::SynReceived); (b, l, child, ip, hdr)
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
            (cfg.connection.timestamps, cfg.connection.sack) = (true, true);
            let (mut a, mut b, l) = warm_with_server(v6, make_endpoint(cfg, 2, 0));
            if reserved { b.enable_output_reservations().unwrap(); }
            let (local, remote) = addresses(v6, 40001);
            a.connect_fast_open(100, local, remote, b"hello").unwrap();
            let orig = packet(&mut a, 100);
            let (osyn, c) = (parse(&orig), parse(&orig).options.fast_open.unwrap());
            let mut raw = vec![2, 4, 2, 24, 3, 3, 2, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 34, (c.as_bytes().len() + 2) as u8];
            raw.extend_from_slice(c.as_bytes()); raw.extend_from_slice(suffix);
            let syn = raw_option_packet(orig.0, osyn.header, &raw, b"hello");
            let p = parse(&syn);
            assert!(p.options.fast_open.is_none() && p.options.sack_permitted && p.payload == b"hello");
            deliver(&mut b, 110, &syn);
            assert!(b.accept(l).is_err());
            let reply_pkt = if reserved { let (p, _, t) = res_poll(&mut b, 120, None); b.accept_transmit(120, t).unwrap(); p } else { packet(&mut b, 120) };
            let reply = parse(&reply_pkt);
            let (ts, echo) = reply.options.timestamps.unwrap();
            assert_eq!((reply.header.acknowledgment, echo, reply.options.fast_open.is_none(), reply.options.window_scale.is_some()),
                (osyn.header.sequence.wrapping_add(1), 7, true, true));
            let mut hdr = wire::Header { flags: wire::ACK, sequence: osyn.header.sequence.wrapping_add(1), acknowledgment: reply.header.sequence.wrapping_add(1), ..osyn.header };
            let mut raw = vec![8, 10, 0, 0, 0, 8];
            raw.extend_from_slice(&ts.to_be_bytes()); raw.extend_from_slice(suffix);
            let ack = raw_option_packet(orig.0, hdr, &raw, b"hello");
            deliver(&mut b, 130, &ack);
            let child = b.accept(l).unwrap();
            read_eq(&mut b, child, b"hello");
            deliver(&mut b, 131, &ack);
            assert_eq!(b.readable_bytes(child), Ok(0));
            // Valid prefix TS still enforces PAWS on damaged non-SYN TFO.
            hdr.sequence = hdr.sequence.wrapping_add(5); raw[5] = 6;
            deliver(&mut b, 140, &raw_option_packet(orig.0, hdr, &raw, b"next"));
            assert_eq!(b.readable_bytes(child), Ok(0));
            raw[5] = 9;
            deliver(&mut b, 150, &raw_option_packet(orig.0, hdr, &raw, b"next"));
            read_eq(&mut b, child, b"next");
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
        let ((local, remote), mut a, mut b) = (addresses(v6, 40000), endpoint(1, v6), endpoint(2, v6));
        a.enable_fast_open().unwrap(); b.enable_fast_open().unwrap(); tfo_listener(&mut b, remote, 1);
        let (id, acc) = a.connect_fast_open(0, local, remote, b"cold").unwrap();
        let req = xfer(&mut a, &mut b, 0, 10);
        let syn = parse(&req);
        assert_eq!((acc, syn.header.flags & wire::SYN, syn.options.fast_open, syn.payload.is_empty(), syn.raw_options.windows(2).any(|w| w == [34, 2])),
            (0, wire::SYN, Some(req_cookie()), true, true)); // Erratum 4239
        let resp = packet(&mut b, 20);
        let first = parse(&resp);
        assert_eq!((first.header.flags & (wire::SYN | wire::ACK), first.header.acknowledgment, first.options.fast_open.unwrap().as_bytes().len(),
            first.payload.is_empty(), first.raw_options.windows(2).any(|w| w == [34, 10])),
            (wire::SYN | wire::ACK, syn.header.sequence.wrapping_add(1), 8, true, true));
        let (s_dl, c_dl) = (fire_timeout(&mut b), fire_timeout(&mut a));
        let (sr_p, cr_p) = (packet(&mut b, s_dl), packet(&mut a, c_dl));
        let (sr, cr) = (parse(&sr_p), parse(&cr_p));
        assert_eq!((sr.header.sequence, sr.header.acknowledgment, sr.options.fast_open.is_none(), sr.payload.is_empty()),
            (first.header.sequence, first.header.acknowledgment, true, true));
        assert_eq!((cr.header.sequence, cr.options.fast_open.is_none(), cr.payload.is_empty(), a.state(id).unwrap()),
            (syn.header.sequence, true, true, State::SynSent));
    }
}

#[test]
fn rfc7413_negative_responses_keep_cookie_and_fast_open() {
    for v6 in [false, true] {
        for cause in 0..if v6 { 5 } else { 6 } {
            let mut c = config(v6); c.connection.pmtud = Some(PmtudConfig::new(1500));
            let (mut a, _, _) = warm_pair(v6, make_endpoint(c, 1, 0), endpoint(2, v6));
            let (local, remote) = addresses(v6, 40001);
            let (tuple, (id, acc)) = (Tuple { local, remote }, a.connect_fast_open(100, local, remote, &[42; 200]).unwrap());
            let syn = packet(&mut a, 100);
            let seq = parse(&syn).header.sequence;
            assert_eq!(acc, 200);
            let at = match cause {
                0 => { deliver(&mut a, 110, &cache_reply_ack(&syn, 536, Some(&[9; 8]), Some(0))); assert_eq!((parse(&packet(&mut a, 110)).payload.len(), a.acknowledged(id).unwrap()), (200, 0)); 110 }
                1..=3 => { assert!(a.network_error(110, tuple, seq, [NetworkError::SoftUnreachable, NetworkError::HardUnreachable, NetworkError::TimeExceeded][cause - 1]).unwrap()); 110 }
                4 => { let dl = fire_timeout(&mut a); let r = packet(&mut a, dl); assert!(parse(&r).options.fast_open.is_none() && parse(&r).payload.is_empty()); dl }
                _ => {
                    assert!(a.pmtu_feedback(110, tuple, seq, syn.1.len() as u32 + 20, 20, 68).unwrap());
                    let r = packet(&mut a, 110);
                    assert!(parse(&r).header.sequence == seq && parse(&r).options.fast_open.is_none() && parse(&r).payload.is_empty());
                    110
                }
            };
            assert!(has_cookie(&a, at, local, remote) && a.can_defer_fast_open(at, local.ip(), remote).unwrap());
            assert_eq!(a.connect_fast_open(at, addresses(v6, 40002).0, remote, &[43; 200]).unwrap().1, 200);
            let next = packet(&mut a, at);
            let n = parse(&next);
            assert_eq!(n.payload, &[43; 200]);
            if cause == 0 { assert_eq!(n.options.fast_open, Some(cookie(&[9; 8]))); }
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
        let ((mut a, mut b, l), (local, remote)) = (warm(v6), addresses(v6, 40001));
        let (client, n) = a.connect_fast_open(100, local, remote, b"hello").unwrap();
        let syn = xfer(&mut a, &mut b, 100, 110);
        let child = b.accept(l).unwrap();
        assert_eq!((n, b.state(child).unwrap(), b.readable_bytes(child).unwrap()), (5, State::SynReceived, 5));
        read_eq(&mut b, child, b"hello");
        assert_eq!(b.write(child, b"reply").unwrap(), 5);
        let resp = packet(&mut b, 120);
        assert_eq!((parse(&resp).payload.is_empty(), parse(&resp).header.acknowledgment), (true, parse(&syn).header.sequence.wrapping_add(6)));
        assert_eq!(a.connect_fast_open(130, addresses(v6, 40002).0, remote, b"quota").unwrap().1, 5);
        let second = xfer(&mut a, &mut b, 130, 140);
        assert_eq!((parse(&packet(&mut b, 140)).header.acknowledgment, b.accept(l).is_err()), (parse(&second).header.sequence.wrapping_add(1), true));
        deliver(&mut a, 150, &resp);
        assert_eq!(a.acknowledged(client).unwrap(), 5);
        xfer(&mut a, &mut b, 150, 160);
        assert_eq!(b.state(child).unwrap(), State::Established);
        xfer(&mut b, &mut a, 160, 170);
        read_eq(&mut a, client, b"reply");
        a.connect_fast_open(180, addresses(v6, 40003).0, remote, b"next").unwrap();
        xfer(&mut a, &mut b, 180, 190);
        assert!(b.accept(l).is_ok());
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 1. Initialize and reset a local FastOpened flag. If FastOpenEnabled is false, go to step 5.
#[test]
fn fast_open_default_off_invalid_cookie_and_endpoint_opt_in() {
    for (service, enabled) in [(false, false), (true, false), (true, true)] {
        let ((local, remote), mut b) = (addresses(false, 40000), endpoint(2, false));
        let l = b.listen(remote, 8).unwrap();
        assert!(b.set_listener_fast_open(l, 1).is_err() && b.connect_fast_open(0, remote, local, b"x").is_err());
        if service { b.enable_fast_open().unwrap(); }
        if enabled { b.set_listener_fast_open(l, 1).unwrap(); }
        let (ip, hdr) = (ip_meta(local.ip(), remote.ip()), seg_hdr(local.port(), remote.port(), 100, 0, wire::SYN, 8192));
        send_seg(&mut b, 0, ip, hdr, &[34, 10, 1, 2, 3, 4, 5, 6, 7, 8, 1, 1], b"abc");
        let p = packet(&mut b, 10);
        let sa = parse(&p);
        assert_eq!((b.accept(l).is_err(), sa.header.acknowledgment, sa.options.fast_open.is_some()), (true, 101, enabled));
        let ack = wire::Header { sequence: 101, acknowledgment: sa.header.sequence.wrapping_add(1), flags: wire::ACK, ..hdr };
        let ts = sa.options.timestamps.map(|(t, _)| ts_opt(1, t));
        send_seg(&mut b, 20, ip, ack, ts.as_ref().map_or(&[], |o| &o[..]), &[]);
        let (child, mut buf) = (b.accept(l).unwrap(), [0; 32]);
        assert_eq!(b.read(child, &mut buf), Err(Error::WouldBlock.into()));
        send_seg(&mut b, 30, ip, ack, &[], b"abc"); read_eq(&mut b, child, b"abc");
        send_seg(&mut b, 40, ip, ack, &[], b"abc"); assert_eq!(b.read(child, &mut buf), Err(Error::WouldBlock.into()));
    }
}

#[test]
fn fast_open_reserved_output_fragmentation_and_early_child_protection() {
    let (local, remote) = addresses(false, 40001);
    for reject in [false, true] {
        let (mut a, mut b, l) = warm(false);
        a.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 4096, max_segments: 8 }).unwrap();
        let (client, n) = a.connect_fast_open(100, local, remote, &[9; 100]).unwrap();
        let (mut pkt, _, mut att) = res_poll(&mut a, 100, Some(client));
        assert!(a.transmit_segmentation(att).is_none() && a.poll_reserved_transmit_for(110, client, &mut [0; 2048], 16).is_err() && n == 100 && a.abort(client) == Err(EndpointError::OutputReserved));
        if reject { assert!(a.reject_unsubmitted(att).unwrap() && !a.accept_transmit(120, att).unwrap()); (pkt, _, att) = res_poll(&mut a, 120, Some(client)); assert_eq!(parse(&pkt).payload, &[9; 100]); }
        assert!(a.accept_transmit(10_000, att).unwrap()); deliver(&mut b, 10_010, &pkt);
        let child = b.accept(l).unwrap(); xfer(&mut b, &mut a, 10_020, 30_000);
        assert_eq!((b.readable_bytes(child).unwrap(), a.acknowledged(client).unwrap(), a.transport_info(client).unwrap().rtt_us), (100, 100, Some(20_000)));
    }
    let ((mut a, _, _), mut bytes) = (warm(false), [0; 2048]);
    a.connect_fast_open(100, local, remote, b"one handshake").unwrap();
    let tx = a.poll_transmit(100, &mut bytes, 64).unwrap().packet.unwrap();
    let (mut res, mut pool) = (crate::output_reservation::OutputReservation::new(), crate::tx_pool::TxPool::heap_default());
    let att = res.token().unwrap(); res.capture_bytes_for_test(&mut pool, &tx, &bytes, att);
    let tsval = wire::parse(tx.ip, &bytes[..tx.len]).unwrap().options.timestamps.map_or(0, |(v, _)| v);
    assert_eq!(res.fragment(pool.arena(), tx.len - 1, &mut bytes, true, tsval), Err(EndpointError::ReservationMtuTooSmall));
    let retry = res.fragment(pool.arena(), tx.len, &mut bytes, true, tsval).unwrap();
    assert_eq!(wire::parse(retry.ip, &bytes[..retry.len]).unwrap().payload, b"one handshake");
    for payload in [&b""[..], &b"early"[..]] {
        let (mut a, mut b, l) = warm(false); b.enable_output_reservations().unwrap();
        a.connect_fast_open(100, local, remote, payload).unwrap(); xfer(&mut a, &mut b, 100, 110);
        let (_, child, att) = res_poll(&mut b, 120, None); let child = child.unwrap();
        assert!(b.close_listener(l) == Err(EndpointError::OutputReserved) && b.accept(l).unwrap() == child && b.reject_unsubmitted(att).unwrap());
        let (_, _, next) = res_poll(&mut b, 130, Some(child));
        assert!(!b.accept_transmit(140, att).unwrap() && b.accept_transmit(140, next).unwrap());
        b.close_listener(l).unwrap(); assert_eq!((b.readable_bytes(child).unwrap(), b.state(child).unwrap()), (payload.len(), State::SynReceived));
    }
}

#[test]
fn fast_open_mss_budget_expiry_duplicates_and_service_opt_in() {
    for v6 in [false, true] {
        let ((mut a, mut b, l), (local, remote)) = (warm(v6), addresses(v6, 40001));
        let (client, n) = a.connect_fast_open(100, local, remote, &vec![1; 4096]).unwrap();
        let syn = packet(&mut a, 100);
        assert!(n == if v6 { 1180 } else { 496 } && parse(&syn).raw_options.len() + n <= if v6 { 1220 } else { 536 } && a.connect_fast_open(100, local, remote, b"dup").is_err());
        deliver(&mut b, 110, &syn); let child = b.accept(l).unwrap();
        b.close_listener(l).unwrap(); b.on_timeout(120, 64).unwrap(); assert_eq!(b.state(child).unwrap(), State::SynReceived);
        b.abort(child).unwrap(); xfer(&mut b, &mut a, 120, 130);
        let exp = 3_600_000_100;
        assert_eq!((a.state(client).unwrap(), has_cookie(&a, exp, local, remote), a.connect_fast_open(exp, addresses(v6, 40002).0, remote, b"stale").unwrap().1), (State::Closed, false, 0));
    }
    let ((mut a, mut b, l), (local, remote)) = (warm(false), addresses(false, 40001));
    a.connect_fast_open(100, local, remote, b"once").unwrap();
    let syn = xfer(&mut a, &mut b, 100, 110);
    let (child, first) = (b.accept(l).unwrap(), packet(&mut b, 120));
    deliver(&mut b, 130, &syn);
    let (retry, dl) = (packet(&mut b, 140), fire_timeout(&mut b));
    assert!(parse(&first).options.fast_open.is_some() && parse(&retry).options.fast_open.is_none() && parse(&packet(&mut b, dl)).options.fast_open.is_none() && b.readable_bytes(child).unwrap() == 4);
    b.abort(child).unwrap();
    a.connect_fast_open(dl, addresses(false, 40002).0, remote, b"next").unwrap(); xfer(&mut a, &mut b, dl, dl);
    let next = b.accept(l).unwrap(); b.close_listener(l).unwrap(); drain(&mut b, dl);
    let repl = tfo_listener(&mut b, remote, 1);
    a.connect_fast_open(dl, addresses(false, 40003).0, remote, b"new").unwrap(); xfer(&mut a, &mut b, dl, dl);
    assert!(repl != l && b.accept(repl).is_ok()); drain(&mut b, dl);
    b.set_listener_fast_open(repl, 0).unwrap(); a.connect(dl + 1, addresses(false, 40004).0, remote).unwrap();
    let syn = xfer(&mut a, &mut b, dl + 1, dl + 2);
    assert!(b.state(next).unwrap() == State::SynReceived && parse(&syn).options.fast_open.is_none() && parse(&packet(&mut b, dl + 3)).options.fast_open.is_none());
}

#[test]
fn fast_open_allocation_budget_and_explicit_capacities() {
    use crate::allocation_tests::fail_after;
    let (charge, (local, remote)) = (crate::fast_open::FastOpen::allocation_bytes(), addresses(false, 40001));
    assert_eq!(charge, 64 * core::mem::size_of::<crate::fast_open::CachedPeer>());
    for budget in [0, charge - 1, charge] {
        let mut a = make_endpoint(EndpointConfig { max_buffer_bytes: budget, ..Default::default() }, 1, 0);
        if budget < charge { assert_eq!((a.enable_fast_open(), a.buffer_bytes()), (Err(Error::NoMemory.into()), 0)); }
        else {
            assert_eq!(fail_after(0, || a.enable_fast_open()), Err(Error::NoMemory.into()));
            a.enable_fast_open().unwrap(); fail_after(0, || a.enable_fast_open()).unwrap();
            assert_eq!((a.buffer_bytes(), a.connect(0, local, remote)), (charge, Err(Error::NoMemory.into())));
        }
    }
    let conn = crate::connection::Connection::open_bytes(536).unwrap();
    let mut probe_cfg = EndpointConfig::default();
    probe_cfg.connection.mss = 536;
    let reserve = EndpointConfig::network_reserve() + probe_cfg.connection_reserve(0);
    for budget in [conn + charge + reserve - 1, conn + charge + reserve] {
        let mut cfg = EndpointConfig { max_buffer_bytes: budget, ..Default::default() };
        (cfg.connection.send_capacity, cfg.connection.receive_capacity, cfg.connection.mss) = (64, 257, 536);
        let mut a = make_endpoint(cfg, 1, 0); a.enable_fast_open().unwrap();
        assert_eq!(connect_caps(&mut a, 0, local, remote, b"miss", 64, 257).is_ok(), budget == conn + charge + reserve);
    }
    let mut ok = false;
    for f in 0..32 {
        let ((mut a, _, _), _) = (warm(false), ()); let before = a.buffer_bytes();
        match fail_after(f, || connect_caps(&mut a, 100, local, remote, &[7; 128], 31, 257)) {
            Ok((id, 0)) => assert_eq!(a.buffer_capacities(id).unwrap(), (31, 257)),
            Ok((_, n)) => { assert_eq!(n, 31); ok = true; break; }
            Err(_) => assert_eq!((a.buffer_bytes(), connect_caps(&mut a, 100, local, remote, &[7; 128], 31, 257).unwrap().1), (before, 31)),
        }
    }
    assert!(ok);
    for v6 in [false, true] {
        let ((mut a, mut b, l), (local, remote)) = (warm(v6), addresses(v6, 40001));
        for (s, r) in [(0, 257), (31, 0), (1 << 30, 257), (31, (65535 << 14) + 1)] { assert_eq!(connect_caps(&mut a, 100, local, remote, &[7; 64], s, r), Err(Error::InvalidArgument.into())); }
        let (id, acc) = connect_caps(&mut a, 100, local, remote, &[7; 4096], 17, 257).unwrap();
        assert_eq!((acc, a.write(id, b"full")), (17, Err(Error::WouldBlock.into())));
        let syn = xfer(&mut a, &mut b, 100, 110); let child = b.accept(l).unwrap(); let before = a.buffer_bytes();
        assert_eq!((parse(&syn).header.window, b.readable_bytes(child).unwrap(), connect_caps(&mut a, 100, addresses(v6, 40002).0, remote, &[7; 128], 1 << 29, 257).unwrap().1), (257, 17, 128));
        assert!(a.buffer_bytes() - before < 1 << 20);
    }
}

#[test]
fn fast_open_rejected_duplicate_syn_data_keeps_child() {
    for quota in [false, true] {
        let (mut b, l, ip, hdr) = early_server(false, false, true);
        let opts = if quota { issued_fo(2, ip, 0) } else { fo_opt(&[7; 8]) };
        if quota { send_seg(&mut b, 0, ip, wire::Header { source_port: 39999, sequence: 50, ..hdr }, &opts, b"hold"); b.accept(l).unwrap(); packet(&mut b, 0); }
        send_seg(&mut b, 10, ip, hdr, &opts, b"abc");
        let (p1, child) = packet_conn(&mut b, 20); let (child, sseq) = (child.unwrap(), parse(&p1).header.sequence);
        assert_eq!(parse(&p1).header.acknowledgment, 101);
        send_seg(&mut b, 30, ip, hdr, &opts, b"abc");
        let (p2, c2) = packet_conn(&mut b, 40);
        assert_eq!((c2, parse(&p2).header.sequence, b.accept(l).is_err()), (Some(child), sseq, true));
        send_seg(&mut b, 50, ip, wire::Header { sequence: 101, acknowledgment: sseq.wrapping_add(1), flags: wire::ACK, ..hdr }, &[], b"abc");
        assert_eq!(b.accept(l).unwrap(), child); read_eq(&mut b, child, b"abc");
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
        let (mut b, l, child, ip, hdr) = early_terminal_child(b"hello");
        read_eq(&mut b, child, b"hello");
        while b.next_event().is_some() {}
        assert_eq!(parse(&packet(&mut b, 10)).header.acknowledgment, 106);
        send_seg(&mut b, 20, ip, wire::Header { sequence: 107, flags: wire::RST, ..hdr }, &[], &[]);
        assert_eq!((b.state(child).unwrap(), parse(&packet(&mut b, 20)).header.flags), (State::SynReceived, wire::ACK));
        send_seg(&mut b, 30, ip, wire::Header { sequence: 106, flags, ..hdr }, &[], &[]);
        assert_eq!(b.state(child).unwrap(), State::Closed);
        assert!(matches!(b.next_event(), Some(Event::Connection(id, ev)) if id == child && ev.closed == Some(CloseReason::Reset)));
        let opts = issued_fo(2, ip, 0);
        send_seg(&mut b, 40, ip, wire::Header { source_port: 40002, ..hdr }, &opts, b"next");
        if flags == wire::RST {
            assert!(b.accept(l).is_err() && parse(&packet(&mut b, 40)).header.acknowledgment == 101);
            send_seg(&mut b, 60_000_030, ip, wire::Header { source_port: 40003, ..hdr }, &opts, b"next");
        }
        let next = b.accept(l).unwrap();
        assert_ne!(next, child); read_eq(&mut b, next, b"next");
    }
    for timeout in [true, false] {
        let ((mut b, _, child, ip, hdr), mut buf) = (early_terminal_child(b"abc"), [0; 16]);
        assert_eq!(b.read(child, &mut buf[..1]).unwrap(), 1);
        packet(&mut b, 10); while b.next_event().is_some() {}
        let reason = if timeout { b.on_timeout(400_000_000, 64).unwrap(); CloseReason::TimedOut }
            else { send_seg(&mut b, 20, ip, wire::Header { sequence: 104, flags: wire::RST, ..hdr }, &[], &[]); CloseReason::Reset };
        assert_eq!((b.terminal_readable_bytes(child).unwrap(), b.peek_terminal(child, &mut buf).unwrap(), b.read_terminal(child, &mut buf).unwrap()), (2, 2, 2));
        let got = [buf[0], buf[1]]; assert_eq!((&got[..], b.read_terminal(child, &mut buf).unwrap()), (&b"bc"[..], 0));
        assert!(matches!(b.next_event(), Some(Event::Connection(id, ev)) if id == child && ev.closed == Some(reason)));
    }
    let (mut b, _, child, _, _) = early_terminal_child(b"abc");
    packet(&mut b, 10); b.close(child).unwrap();
    let rst = packet(&mut b, 20);
    assert_eq!((b.terminal_readable_bytes(child).unwrap(), parse(&rst).header.flags & (wire::RST | wire::ACK), parse(&rst).header.acknowledgment), (0, wire::RST | wire::ACK, 104));
}

#[test]
fn fast_open_syn_push_is_explicit_for_both_families_and_output_paths() {
    for (v6, reserved) in [(false, false), (true, true)] {
        for mark in 0..5 {
            let ((mut a, _, _), (local, remote)) = (warm(v6), addresses(v6, 40001));
            if reserved { a.enable_output_reservations().unwrap(); }
            let (id, n) = a.connect_fast_open(100, local, remote, b"hello").unwrap();
            match mark {
                1..=3 => a.finish_send(id, 5, mark == 3, mark != 1, false).unwrap(),
                4 => assert_eq!(a.write_with_push(id, b"", true).unwrap(), 0),
                _ => {}
            }
            let syn = emit(&mut a, 100, id, reserved);
            let s = parse(&syn);
            assert_eq!((n, s.payload, s.header.flags & wire::PSH != 0), (5, &b"hello"[..], matches!(mark, 1 | 2 | 4)));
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
        for raw_c in [Some(&[0x11, 0x22][..]), None, Some(&[][..]), Some(&[1; 3][..]), Some(&[1; 18][..]), Some(&[2; 16][..])] {
            let ((mut a, _), mut expected_c) = (tfo_endpoint(1, 1460, true, 1, false), cookie(&[0; 4]));
            for (round, expected) in [(0, 0), (1, 1000), (2, 900)] {
                let (now, (local, remote)) = (round * 10, addresses(v6, 40000 + round as u16));
                let (id, acc) = if explicit { connect_caps(&mut a, now, local, remote, &[7; 1000], 8192, 8192) }
                    else { a.connect_fast_open(now, local, remote, &[7; 1000]) }.unwrap();
                let syn = packet(&mut a, now);
                assert_eq!(acc, expected);
                if round != 0 { assert_eq!(parse(&syn).options.fast_open, Some(expected_c)); }
                let resp = cache_reply(&syn, if round == 1 { 940 } else { 1460 }, if round == 1 { raw_c } else { Some(&[0; 4]) });
                if round == 1 {
                    if let Some(c) = raw_c.and_then(|c| wire::FastOpenCookie::new(c).ok()).filter(|c| !c.as_bytes().is_empty()) { expected_c = c; }
                }
                deliver(&mut a, now + 1, &resp);
                assert_eq!((a.transport_info(id).unwrap().send_used, parse(&packet(&mut a, now + 1)).payload.is_empty()), (0, true));
            }
        }
    }
}

#[test]
fn fast_open_cache_learning_validation_and_mss_expiry() {
    let (local, remote) = addresses(false, 40000);
    for mode in 0..4 {
        let (mut a, _) = tfo_endpoint(1, 1460, true, 1, false);
        learn_cache(&mut a, false, 0, 40000, 1460, Some(&[0; 4]));
        let (id, n) = a.connect_fast_open(2, addresses(false, 40001).0, remote, &[7; 1000]).unwrap();
        let syn = packet(&mut a, 2);
        let mut reply = cache_reply(&syn, 940, Some(&[2; 8]));
        match mode {
            0 => { let ack = parse(&reply).header.acknowledgment.wrapping_add(1).to_be_bytes(); reply.1[8..12].copy_from_slice(&ack); }
            1 => reply.1[13] = wire::ACK,
            2 => reply.1[13] = wire::SYN,
            _ => { deliver(&mut a, 3, &cache_reply(&syn, 1460, None)); packet(&mut a, 3); reply.1[13] = wire::ACK; reply.1[4..8].copy_from_slice(&124u32.to_be_bytes()); }
        }
        repair_cache_checksum(reply.0, &mut reply.1);
        deliver(&mut a, 4, &reply);
        if mode < 2 { assert_eq!(a.state(id).unwrap(), State::SynSent); }
        drain(&mut a, 4);
        assert_eq!((n, a.connect_fast_open(5, addresses(false, 40002).0, remote, &[7; 1000]).unwrap().1), (1000, 1000));
        assert_eq!(parse(&packet(&mut a, 5)).options.fast_open, Some(cookie(&[0; 4])));
    }
    for (scale, warm_c, at_exp, c) in [(1, false, false, None), (1, true, false, Some(&[1, 2][..])), (1000, true, true, Some(&[][..])), (1000, true, false, None)] {
        let (mut a, _) = tfo_endpoint(1, 1460, false, scale, false);
        let expiry = a.config.connection.timebase.ticks_from_us(crate::fast_open::LIFETIME_US) + 1;
        if warm_c { learn_cache(&mut a, false, 0, 40000, 1460, Some(&[0; 4])); }
        let now = if at_exp { expiry } else { expiry - 1 };
        learn_cache(&mut a, false, now - 1, 40001, 940, c);
        assert_eq!((has_cookie(&a, now, local, remote), has_cookie(&a, expiry, local, remote)), (warm_c && !at_exp, false));
        assert_eq!((a.connect_fast_open(expiry, addresses(false, 40002).0, remote, &[7; 1000]).unwrap().1, parse(&packet(&mut a, expiry)).options.fast_open), (0, Some(req_cookie())));
    }
}

#[test]
fn fast_open_disabled_listener_and_ordinary_syn_data_fallback() {
    for (v6, service, seq) in [(false, false, 0u32), (true, true, u32::MAX)] {
        let (local, remote) = addresses(v6, 40000);
        let (ip, valid) = (ip_meta(local.ip(), remote.ip()), issued_fo(2, ip_meta(local.ip(), remote.ip()), 0));
        for (fo, recognized) in [
            (valid.as_slice(), true), (&[34, 2, 1, 1][..], true), (&[][..], false),
            (&[254, 4, 0xf9, 0x89][..], false), (&[34, 3, 0, 1][..], false), (&[34, 2, 34, 2][..], false),
        ] {
            let mut cfg = config(v6); (cfg.connection.sack, cfg.connection.timestamps) = (true, true);
            let mut b = make_endpoint(cfg, 2, 0);
            let l = b.listen(remote, 8).unwrap();
            if service { b.enable_fast_open().unwrap(); }
            let mut hdr = seg_hdr(local.port(), remote.port(), seq, 0, wire::SYN | if recognized { wire::FIN | wire::PSH | wire::URG } else { 0 }, 8192);
            hdr.urgent_pointer = if recognized { 3 } else { 0 };
            let mut raw = vec![2, 4, 2, 24, 3, 3, 2, 1, 4, 2, 1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 1, 1];
            raw.extend_from_slice(fo);
            let syn = raw_option_packet(ip, hdr, &raw, b"abc");
            assert_eq!(parse(&syn).options.fast_open.is_some(), recognized);
            deliver(&mut b, 0, &syn);
            let (pkt, child) = packet_conn(&mut b, 10);
            let (child, reply, next) = (child.unwrap(), parse(&pkt), seq.wrapping_add(1));
            let (ts, echo) = reply.options.timestamps.unwrap();
            assert_eq!((b.accept(l).is_err(), reply.header.acknowledgment, echo, b.urgent_remaining(child).unwrap(),
                reply.options.fast_open.is_none(), reply.options.sack_permitted), (true, next, 7, 0, true, true));
            let (ack, tso) = (wire::Header { sequence: next, acknowledgment: reply.header.sequence.wrapping_add(1), flags: wire::ACK, urgent_pointer: 0, ..hdr }, ts_opt(8, ts));
            send_seg(&mut b, 20, ip, ack, &tso, &[]);
            assert_eq!((b.accept(l).unwrap(), b.state(child).unwrap()), (child, State::Established));
            if recognized { assert_eq!(b.read(child, &mut [0; 32]), Err(Error::WouldBlock.into())); send_seg(&mut b, 30, ip, ack, &tso, b"abc"); }
            read_eq(&mut b, child, b"abc");
        }
    }
    for (v6, reserved, opts, retx) in [(false, false, &[][..], false), (true, true, &[254, 4, 0xf9, 0x89][..], true)] {
        let ((local, remote), mut ep) = (addresses(v6, 40000), make_endpoint(EndpointConfig::default(), 2, 0));
        if reserved { ep.enable_output_reservations().unwrap(); }
        let (l, ip, hdr) = (ep.listen(remote, 4).unwrap(), ip_meta(local.ip(), remote.ip()), seg_hdr(local.port(), remote.port(), 0, 0, wire::SYN, 8192));
        send_seg(&mut ep, 0, ip, hdr, opts, b"0123456789");
        let (pkt, child) = if reserved { res_reject_retry(&mut ep, 1, None, 1) } else { packet_conn(&mut ep, 1) };
        let (child, reply) = (child.unwrap(), parse(&pkt));
        let (ack, body) = (wire::Header { sequence: 1, acknowledgment: reply.header.sequence.wrapping_add(1), flags: wire::ACK, ..hdr }, if retx { &b"XXXXXXXXXX"[..] } else { &b""[..] });
        assert_eq!(reply.header.acknowledgment, 1);
        send_seg(&mut ep, 2, ip, ack, &[], body);
        assert_eq!(ep.accept(l).unwrap(), child);
        send_seg(&mut ep, 3, ip, ack, &[], body);
        read_eq(&mut ep, child, b"0123456789");
    }
}

#[test]
fn clear_client_cache_and_reserved_or_local_deadlines_preserve_state() {
    for v6 in [false, true] {
        let mut cold = endpoint(1, v6); let b0 = cold.buffer_bytes();
        crate::allocation_tests::fail_after(0, || cold.clear_fast_open_client_cache());
        assert_eq!(cold.buffer_bytes(), b0);
        let ((mut a, mut b, l), (local, remote)) = (warm(v6), addresses(v6, 40001));
        a.enable_output_reservations().unwrap();
        let (client, _) = a.connect_fast_open(100, local, remote, b"held").unwrap();
        let ((syn, _, att), budget) = (res_poll(&mut a, 100, None), a.buffer_bytes());
        crate::allocation_tests::fail_after(0, || a.clear_fast_open_client_cache());
        assert_eq!((a.buffer_bytes(), has_cookie(&a, 100, local, remote), a.is_output_reserved(client)), (budget, false, true));
        assert!(a.accept_transmit(110, att).unwrap());
        b.clear_fast_open_client_cache(); deliver(&mut b, 120, &syn);
        let child = b.accept(l).unwrap();
        xfer(&mut b, &mut a, 130, 140);
        assert!(has_cookie(&a, 140, local, remote));
        deliver(&mut b, 160, &emit(&mut a, 140, client, true));
        a.clear_fast_open_client_cache(); read_eq(&mut b, child, b"held");
        assert_eq!(a.connect_fast_open(190, addresses(v6, 40002).0, remote, b"new").unwrap().1, 0);
    }
    let ((mut a, _, _), (local, remote)) = (warm(false), addresses(false, 40001));
    a.enable_output_reservations().unwrap();
    let (id, _) = a.connect_fast_open(100, local, remote, b"hello").unwrap();
    let (_, _, att) = res_poll(&mut a, 100, Some(id));
    assert!(a.reject_unsubmitted(att).unwrap());
    a.on_timeout(2_000_000, 64).unwrap();
    let (_, _, retry) = res_poll(&mut a, 2_000_000, Some(id));
    assert!(a.accept_transmit(3_000_000, retry).unwrap());
    let dl = fire_timeout(&mut a);
    assert!(a.can_defer_fast_open(dl, local.ip(), remote).unwrap());
    for scale in [1, 1000] {
        let (mut a, _) = tfo_endpoint(1, 1460, false, scale, false);
        learn_cache(&mut a, false, 0, 40000, 536, Some(&[7; 8]));
        let (id, _) = a.connect_fast_open(2, addresses(false, 40001).0, remote, b"hello").unwrap();
        a.set_application_timeout(id, Some(100_000)).unwrap(); packet(&mut a, 2);
        let now = 2 + a.config.connection.timebase.ticks_from_us(2_000_000);
        a.on_timeout(now, 64).unwrap();
        assert_eq!((a.state(id).unwrap(), a.connect_fast_open(now, addresses(false, 40002).0, remote, b"retry").unwrap().1), (State::Closed, 5));
    }
}

#[test]
fn cookie_request_timeout_icmp_and_local_failures_keep_fast_open() {
    let initial = [0x55; 10_000];
    for (v6, scale, res, timeout, ret_c) in [(false, 1, false, true, true), (true, 1000, true, true, false), (true, 1, true, false, true), (false, 1000, false, false, false)] {
        let ((mut a, _), (local, remote)) = (tfo_endpoint(1, 1460, false, scale, res), addresses(v6, 40000));
        let (id, n) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        let (syn, dl) = (emit(&mut a, 0, id, res), a.next_deadline().unwrap());
        assert_eq!((n, parse(&syn).options.fast_open, dl), (0, Some(req_cookie()), 1_000_000 * scale));
        let hs = if timeout {
            a.on_timeout(dl, 64).unwrap(); let r = emit(&mut a, dl, id, res);
            assert!(parse(&r).options.fast_open.is_none() && parse(&r).payload.is_empty()); dl + 10_000 * scale
        } else { 10_000 * scale };
        deliver(&mut a, hs, &cache_reply(&syn, 1240, ret_c.then_some(&[0xaa, 0xaa, 0xbb, 0xbb, 0xcc, 0xcc][..]))); emit(&mut a, hs, id, res);
        let (next_at, learned) = (hs + 70_000 * scale, if !ret_c { 0 } else if v6 { 1180 } else { 1200 });
        let (had, (nid, nn)) = (has_cookie(&a, hs, local, remote), a.connect_fast_open(next_at, addresses(v6, 40001).0, remote, &initial).unwrap());
        assert_eq!((had, nn, parse(&emit(&mut a, next_at, nid, res)).options.fast_open.is_some()), (ret_c, learned, true));
    }
    for (v6, res) in [(false, false), (true, true)] {
        let ((mut a, opts), mut b, (local, remote)) = (tfo_endpoint(1, 1460, false, 1, res), endpoint(2, v6), addresses(v6, 40000));
        b.enable_fast_open().unwrap(); let l = tfo_listener(&mut b, remote, 4);
        let (id, _) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        let (orig, t) = (emit(&mut a, 0, id, res), fire_timeout(&mut a));
        deliver(&mut b, t + 1, &emit(&mut a, t, id, res));
        assert!(parse(&xfer(&mut b, &mut a, t + 2, t + 3)).options.fast_open.is_none());
        deliver(&mut b, t + 4, &emit(&mut a, t + 3, id, res)); let child = b.accept(l).unwrap();
        a.write(id, b"fallback").unwrap(); deliver(&mut b, t + 6, &emit(&mut a, t + 5, id, res)); read_eq(&mut b, child, b"fallback");
        deliver(&mut a, t + 7, &cache_reply(&orig, 940, Some(&[9; 8]))); assert!(!has_cookie(&a, t + 7, local, remote));
        for acked in [0u32, 2, 5] {
            let (mut c, _) = tfo_endpoint(1, 1460, false, 1, res);
            let (id, n) = c.connect_fast_open_with_server_cookie(0, local, remote, b"hello", opts, Some(cookie(&[7; 8]))).unwrap();
            let (syn, dl) = (emit(&mut c, 0, id, res), fire_timeout(&mut c)); emit(&mut c, dl, id, res);
            deliver(&mut c, dl + 1, &cache_reply_ack(&syn, 940, Some(&[9; 8]), Some(acked)));
            assert_eq!((n, c.acknowledged(id), has_cookie(&c, dl + 1, local, remote)), (5, Ok(u64::from(acked)), true));
        }
    }
    for cause in 0..4 {
        let ((mut a, _), (local, remote)) = (tfo_endpoint(1, 1460, false, 1, true), addresses(cause % 2 == 1, 40000));
        let (id, _) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        if cause == 2 { a.set_handshake_retransmission_limit(id, core::num::NonZeroU8::new(1)).unwrap(); }
        assert!(a.poll_reserved_transmit_for(0, id, &mut [0xa5; 1], 64).is_err());
        let seq = parse(&emit(&mut a, 0, id, true)).header.sequence;
        let now = match cause {
            1 => { assert!(a.network_error(1, Tuple { local, remote }, seq, NetworkError::SoftUnreachable).unwrap()); 1 }
            _ => {
                let first = fire_timeout(&mut a); let (_, _, tok) = res_poll(&mut a, first, Some(id));
                match cause {
                    0 => { a.on_timeout(4_000_000, 64).unwrap(); assert!(a.accept_transmit(4_000_000, tok).unwrap()); let s = fire_timeout(&mut a); assert_eq!(s, 6_000_000); s }
                    3 => { a.accept_transmit(first, tok).unwrap(); assert!(a.network_error(first + 1, Tuple { local, remote }, seq, NetworkError::SoftUnreachable).unwrap()); first + 1 }
                    _ => { a.accept_transmit(first, tok).unwrap(); let s = fire_timeout(&mut a); assert_eq!(a.state(id).unwrap(), State::Closed); s }
                }
            }
        };
        assert!(a.can_defer_scoped_fast_open(now, local.ip(), remote, None, Some(req_cookie()), FastOpenClientPolicy::RequireCookie).unwrap());
    }
}

#[test]
fn fast_open_active_options_validation_bounds_and_mtu_reduction() {
    let expected: Vec<u8> = (0..2000).map(|n| (n % 251) as u8).collect();
    for v6 in [false, true] {
        let mut cfg = tfo_endpoint(3, 1460, false, 1, false).0.config.clone();
        (cfg.connection.user_mss, cfg.connection.pmtud) = (Some(400), Some(PmtudConfig::new(1500)));
        let (dfl, mut ep, (local, remote)) = (ActiveOpenOptions::from(&cfg.connection), make_endpoint(cfg, 3, 0), addresses(v6, 49000));
        ep.enable_fast_open().unwrap();
        for inv in [ActiveOpenOptions { user_mss: Some(0), ..dfl }, ActiveOpenOptions { send_capacity: 0, ..dfl }, ActiveOpenOptions { receive_capacity: 0, ..dfl }] {
            assert_eq!((ep.connect_fast_open_with_server_cookie(100, local, remote, b"x", inv, None), ep.connect_with_options(100, local, remote, inv)),
                (Err(Error::InvalidArgument.into()), Err(Error::InvalidArgument.into())));
        }
        let (id, _) = ep.connect_fast_open(0, local, remote, b"x").unwrap();
        let syn = packet(&mut ep, 0); deliver(&mut ep, 1, &cache_reply(&syn, 1460, Some(&[0xab, 0xcd, 0x12, 0x34]))); packet(&mut ep, 1);
        let mut src = expected.clone();
        let (id1, n) = ep.connect_fast_open_with_server_cookie(2, addresses(v6, 49001).0, remote, &src, ActiveOpenOptions { user_mss: Some(1040), ..dfl }, None).unwrap();
        src.fill(0); let syn = packet(&mut ep, 2);
        assert_eq!((ep.transport_info(id).unwrap().advertised_mss, n, parse(&syn).payload), (400, 1000, &expected[..1000]));
        deliver(&mut ep, 3, &cache_reply(&syn, 1340, None)); packet(&mut ep, 3);
        let n2 = ep.connect_fast_open_with_server_cookie(4, addresses(v6, 49002).0, remote, &expected, ActiveOpenOptions { user_mss: None, ..dfl }, None).unwrap().1;
        packet(&mut ep, 4);
        let (id2, acc) = ep.connect_fast_open_with_server_cookie(5, addresses(v6, 49003).0, remote, &expected, ActiveOpenOptions { user_mss: Some(1440), ..dfl }, None).unwrap();
        let mtu = if v6 { 1280 } else { 800 };
        ep.set_first_hop_mtu(6, id2, mtu).unwrap(); let syn = packet(&mut ep, 6); let sent = parse(&syn).payload.len();
        assert!(ep.transport_info(id1).unwrap().advertised_mss == 1040 && n2 == 1300 && acc == 1300 && sent > 0 && sent < acc && syn.1.len() + if v6 { 40 } else { 20 } <= mtu as usize);
        deliver(&mut ep, 7, &cache_reply(&syn, 1460, None));
        let (mut tail, mut buf) = (Vec::new(), [0; 2048]);
        while let Some(tx) = ep.poll_transmit(7, &mut buf, 16).unwrap().packet { tail.extend_from_slice(wire::parse(tx.ip, &buf[..tx.len]).unwrap().payload); }
        assert_eq!(tail, expected[sent..acc]);
    }
}

#[test]
fn timestamp_default_controls_active_passive_and_time_wait_reuse() {
    for v6 in [false, true] {
        let (mut client, _) = tfo_endpoint(3, 1460, true, 1, false);
        let mut cfg = client.config.clone(); cfg.reuse_time_wait = true;
        let (mut server, (local, remote)) = (make_endpoint(cfg, 4, 0), addresses(v6, 49200));
        let l = server.listen(remote, 8).unwrap();
        let (old, _) = client.connect_fast_open(0, local, remote, b"").unwrap();
        let syn = packet(&mut client, 0); let (sh, tsval) = (parse(&syn).header, parse(&syn).options.timestamps.unwrap().0);
        let mut opts = vec![2, 4, (940u16 >> 8) as u8, 940u16 as u8, 34, 6, 0xab, 0xcd, 0x12, 0x34]; opts.extend_from_slice(&ts_opt(2000, tsval));
        deliver(&mut client, 1000, &raw_option_packet(ip_meta(remote.ip(), local.ip()), seg_hdr(remote.port(), local.port(), 123, sh.sequence.wrapping_add(1), wire::SYN | wire::ACK, 8192), &opts, &[]));
        assert!(parse(&packet(&mut client, 1000)).options.timestamps.is_some());
        client.set_test_timestamp_default(false); client.write(old, b"old").unwrap();
        assert_eq!((parse(&packet(&mut client, 1001)).options.timestamps.is_some(), client.connect_fast_open(1002, addresses(v6, 49201).0, remote, &[7; 2000]).unwrap().1, parse(&packet(&mut client, 1002)).options.timestamps.is_none()), (true, 900, true));
        client.set_test_timestamp_default(true); server.set_test_timestamp_default(false);
        client.connect(1003, addresses(v6, 49300).0, remote).unwrap(); xfer(&mut client, &mut server, 1003, 1004);
        assert!(parse(&packet(&mut server, 1004)).options.timestamps.is_none());
        server.set_test_timestamp_default(true);
        let l4 = addresses(v6, 49400).0; let cid = client.connect(1005, l4, remote).unwrap();
        let first_syn = xfer(&mut client, &mut server, 1005, 1010);
        xfer(&mut server, &mut client, 1010, 1020); xfer(&mut client, &mut server, 1020, 1030);
        let child = server.accept(l).unwrap();
        server.shutdown(child).unwrap(); xfer(&mut server, &mut client, 1100, 1100); xfer(&mut client, &mut server, 1100, 1110);
        client.shutdown(cid).unwrap(); xfer(&mut client, &mut server, 1200, 1200); xfer(&mut server, &mut client, 1200, 1210);
        assert_eq!(server.state(child), Ok(State::TimeWait)); server.release(child).unwrap();
        let first = parse(&first_syn);
        let reuse = raw_option_packet(first_syn.0, seg_hdr(l4.port(), remote.port(), first.header.sequence, 0, wire::SYN, 8192), &ts_opt(first.options.timestamps.unwrap().0.wrapping_add(1000), 0), &[]);
        server.set_test_timestamp_default(false); deliver(&mut server, 1300, &reuse);
        assert_eq!((server.time_wait_connections(), parse(&packet(&mut server, 1300)).header.flags), (1, wire::ACK));
        server.set_test_timestamp_default(true); deliver(&mut server, 1301, &reuse);
        assert_eq!((server.time_wait_connections(), parse(&packet(&mut server, 1301)).options.timestamps.is_some()), (0, true));
    }
}

#[test]
fn fast_open_empty_syn_authorization_quota_terminal_and_listener_close() {
    for (v6, er) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut ep, l, ip, hdr) = early_server(v6, er, true); let opts = issued_fo(2, ip, 0);
        send_seg(&mut ep, 0, ip, hdr, &opts, &[]);
        let (child, synack) = (ep.accept(l).unwrap(), packet(&mut ep, 1));
        assert_eq!((ep.state(child).unwrap(), ep.readable_bytes(child).unwrap(), parse(&synack).header.acknowledgment,
            ep.transport_info(child).unwrap().syn_data_fully_acked, ep.write(child, &[9; 100]).unwrap()), (State::SynReceived, 0, 101, false, 100));
        if er { assert_eq!(parse(&packet(&mut ep, 2)).payload, &[9; 100]); } else { assert!(ep.poll_transmit(2, &mut [0; 2048], 32).unwrap().packet.is_none()); }
        send_seg(&mut ep, 2, ip, hdr, &opts, &[]); packet(&mut ep, 2);
        send_seg(&mut ep, 3, ip, wire::Header { source_port: 40002, ..hdr }, &opts, &[]); packet(&mut ep, 3);
        assert!(ep.accept(l).is_err());
        send_seg(&mut ep, 4, ip, wire::Header { sequence: 101, acknowledgment: parse(&synack).header.sequence.wrapping_add(1), flags: wire::ACK | wire::PSH, ..hdr }, &[], b"peer");
        assert_eq!(ep.state(child).unwrap(), State::Established); read_eq(&mut ep, child, b"peer");
        send_seg(&mut ep, 5, ip, wire::Header { source_port: 40003, ..hdr }, &opts, &[]); assert_ne!(ep.accept(l).unwrap(), child);
    }
    for mode in 0..5 {
        let (mut ep, l, ip, hdr) = early_server(mode % 2 == 1, true, mode != 4);
        let opts = match mode {
            0 => vec![], 1 => vec![34, 2, 1, 1], 2 => { let mut o = issued_fo(2, ip, 0); o[2] ^= 1; o }
            _ => { if mode == 3 { ep.set_listener_fast_open(l, 0).unwrap(); } issued_fo(2, ip, 0) }
        };
        send_seg(&mut ep, 0, ip, hdr, &opts, &[]); packet(&mut ep, 1); assert_eq!(ep.accept(l), Err(Error::WouldBlock.into()));
    }
    for mode in 0..3 {
        let (mut ep, l, ip, hdr) = early_server(false, false, true);
        send_seg(&mut ep, 0, ip, hdr, &issued_fo(2, ip, 0), &[]); let child = ep.accept(l).unwrap(); packet(&mut ep, 1);
        let now = match mode {
            0 => { send_seg(&mut ep, 2, ip, wire::Header { sequence: 102, flags: wire::RST, ..hdr }, &[], &[]); assert_eq!(ep.state(child).unwrap(), State::SynReceived); packet(&mut ep, 2); send_seg(&mut ep, 3, ip, wire::Header { sequence: 101, flags: wire::RST, ..hdr }, &[], &[]); 4 }
            1 => { ep.abort(child).unwrap(); packet(&mut ep, 3); 4 }
            _ => { ep.on_timeout(400_000_000, 64).unwrap(); 400_000_001 }
        };
        let opts2 = issued_fo(2, ip, now / crate::fast_open::LIFETIME_US);
        assert_eq!(ep.terminal_readable_bytes(child).unwrap(), 0);
        send_seg(&mut ep, now, ip, wire::Header { source_port: 40002, ..hdr }, &opts2, &[]);
        if mode == 0 { assert!(ep.accept(l).is_err()); send_seg(&mut ep, 60_000_003, ip, wire::Header { source_port: 40003, ..hdr }, &opts2, &[]); }
        assert_ne!(ep.accept(l).unwrap(), child);
    }
    for acc in [false, true] {
        let (mut ep, l, ip, hdr) = early_server(false, false, true); let opts = issued_fo(2, ip, 0);
        send_seg(&mut ep, 0, ip, hdr, &opts, &[]);
        let child = ep.connection_id(Tuple { local: SocketAddr::new(ip.destination, hdr.destination_port), remote: SocketAddr::new(ip.source, hdr.source_port) }).unwrap();
        packet(&mut ep, 1); if acc { assert_eq!(ep.accept(l).unwrap(), child); }
        ep.close_listener(l).unwrap(); drain(&mut ep, 2);
        assert_eq!(ep.state(child), if acc { Ok(State::SynReceived) } else { Err(EndpointError::InvalidHandle) });
        let repl = tfo_listener(&mut ep, SocketAddr::new(ip.destination, hdr.destination_port), 1);
        send_seg(&mut ep, 3, ip, wire::Header { source_port: 40002, ..hdr }, &opts, &[]); assert_ne!(ep.accept(repl).unwrap(), child);
    }
}

/// Data in the SYN is ordinary memory. A connection that opens with it leaves its own reserve whole.
#[test]
fn fast_open_data_leaves_the_reserve_alone() {
    let ((mut a, _, _), (local, remote)) = (warm(false), addresses(false, 40001));
    let open = crate::connection::Connection::open_bytes(usize::from(a.config.connection.mss)).unwrap();
    let reserve = EndpointConfig::network_reserve() + a.config.connection_reserve(0);
    // One octet too little for the chunk of the data.
    a.config.max_buffer_bytes = a.buffer_bytes() + open + reserve + a.tx_pool.growth_bytes(1200) - 1;
    let (_, accepted) = a.connect_fast_open(100, local, remote, &[7; 1200]).unwrap();
    assert_eq!(a.reserve_bytes(), reserve);
    assert!(a.buffer_bytes() + reserve <= a.config.max_buffer_bytes, "{accepted} octets out of the reserve");
}
