// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::parse_tcp;
use ntcp::wire::{self, FastOpenCookie};

fn make_owner(local: IpAddr, seed: u8, cfg: EndpointConfig, now: u64) -> Owner {
    let mut o = Owner::with_config(local, (local, if local.is_ipv4() { 32 } else { 128 }), [seed; 32], None, cfg).unwrap();
    o.test_now = Some(now);
    o
}
fn listener(o: &mut Owner, port: u16) -> u64 {
    let id = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    o.execute(id, Op::Bind(SocketAddr::new(o.local, port))).unwrap();
    id
}
fn listen_tfo(o: &mut Owner, port: u16, tfo: i32, backlog: i32) -> u64 {
    let id = listener(o, port);
    o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, tfo)).unwrap();
    o.execute(id, Op::Listen(backlog)).unwrap();
    id
}
fn lease(not_before: u64, issue_until: u64, accept_until: u64) -> ntcp::FastOpenKeyLease {
    ntcp::FastOpenKeyLease { not_before, issue_until, accept_until, units_per_second: 1_000_000 }
}
fn cfg_tfo(local: IpAddr, pol: FastOpenCookiePolicy, managed: bool, life_us: u64) -> SocketConfig {
    let mut cfg = SocketConfig::new("test", local);
    cfg.fast_open_cookie_policy = pol;
    cfg.fast_open_managed_keys = Some(managed);
    cfg.fast_open_cookie_lifetime = ntcp::FastOpenCookieLifetime::from_micros(life_us).unwrap();
    cfg
}
fn hostile_option_frame(owner: &Owner, ip: ntcp::IpMetadata, header: wire::Header, raw: &[u8], payload: &[u8]) -> Vec<u8> {
    let pad = (4 - raw.len() % 4) % 4;
    let mut tcp = vec![0; 60 + payload.len()];
    let n = wire::encode(ip, header, &vec![1; pad + raw.len()], payload, &mut tcp).unwrap();
    tcp.truncate(n);
    tcp[20 + pad..20 + pad + raw.len()].copy_from_slice(raw);
    tcp[16..18].fill(0);
    let sum = wire::checksum(ip, &tcp).unwrap();
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    let tx = ntcp::Transmit {
        tx_timestamp: None, connection: None, ipv4_options: Default::default(),
        ecn: 0, ip, len: n, hop_limit: 64, dscp: 0, mark: 0,
    };
    super::tests::ip_packet(owner, tx, &tcp)
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
//= type=test
//= reason=Invalid incoming Kind 34 lengths discard credential metadata; an unframeable suffix stops traversal without guessing boundaries, preserving validated prefix options and DataOffset payload. Non-SYN credentials are ignored. Strict output, checksum/header and unrelated malformed-option rejection remain enforced.
//# Options with invalid Length values or without the SYN flag set MUST be ignored.
#[test]
fn native_malformed_credentials_retain_framing_timestamps_and_stream() {
    for v6 in [false, true] {
        for suffix in [&[34][..], &[34, 0], &[34, 1], &[34, 6, 2, 4, 0], &[34, 255]] {
            let local: IpAddr = if v6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap();
            let mut cfg = SocketConfig::new("test", local).tcp;
            (cfg.connection.timestamps, cfg.connection.sack) = (true, true);
            let mut b = make_owner(local, 2, cfg, 0);
            let l = listen_tfo(&mut b, 8080, 4, 8);
            let ip = ntcp::IpMetadata { source: if v6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(), destination: local };
            let mut hdr = wire::Header { source_port: 40000, destination_port: 8080, sequence: 100, acknowledgment: 0, flags: wire::SYN, window: 8192, urgent_pointer: 0 };
            b.input_ip(&hostile_option_frame(&b, ip, hdr, &[34, 2], &[]), Default::default());
            let cookie = parse_tcp(&super::tests::poll_packet(&mut b).unwrap()).1.options.fast_open.unwrap();
            hdr.source_port = 40001;
            let mut raw = vec![2, 4, 2, 24, 3, 3, 2, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0, 34, (cookie.as_bytes().len() + 2) as u8];
            raw.extend_from_slice(cookie.as_bytes());
            raw.extend_from_slice(suffix);
            let syn = hostile_option_frame(&b, ip, hdr, &raw, b"hello");
            let mut corrupt = syn.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            b.input_ip(&corrupt, Default::default());
            assert!(super::tests::poll_packet(&mut b).is_none());
            for words in [4, 15] {
                let mut bad = hostile_option_frame(&b, ip, hdr, &[], &[]);
                let off = crate::ip::header_len(ip.source);
                bad[off + 12] = words << 4;
                bad[off + 16..off + 18].fill(0);
                let sum = wire::checksum(ip, &bad[off..]).unwrap();
                bad[off + 16..off + 18].copy_from_slice(&sum.to_be_bytes());
                b.input_ip(&bad, Default::default());
                assert!(super::tests::poll_packet(&mut b).is_none());
            }
            for malformed in [&[2, 0][..], &[8, 9, 0, 0, 0, 0, 0, 0, 0]] {
                b.input_ip(&hostile_option_frame(&b, ip, hdr, malformed, b"hello"), Default::default());
                assert!(super::tests::poll_packet(&mut b).is_none());
            }
            b.input_ip(&syn, Default::default());
            assert_eq!(b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN);
            let sa_bytes = super::tests::poll_packet(&mut b).unwrap();
            let sa = parse_tcp(&sa_bytes).1;
            assert!(sa.header.acknowledgment == 101 && sa.options.fast_open.is_none() && sa.options.sack_permitted && sa.options.window_scale.is_some());
            let (ts, echo) = sa.options.timestamps.unwrap();
            assert_eq!(echo, 7);
            let mut hdr = wire::Header { sequence: 101, acknowledgment: sa.header.sequence.wrapping_add(1), flags: wire::ACK, ..hdr };
            let mut raw = vec![8, 10, 0, 0, 0, 8];
            raw.extend_from_slice(&ts.to_be_bytes());
            raw.extend_from_slice(suffix);
            let ack = hostile_option_frame(&b, ip, hdr, &raw, b"hello");
            b.input_ip(&ack, Default::default());
            let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            assert_eq!(b.execute(child, Op::Read(32)).unwrap().bytes, b"hello");
            b.input_ip(&ack, Default::default());
            assert_eq!(b.execute(child, Op::Read(32)).unwrap_err(), EAGAIN);
            hdr.sequence = 106;
            raw[5] = 6;
            b.input_ip(&hostile_option_frame(&b, ip, hdr, &raw, b"next"), Default::default());
            assert_eq!(b.execute(child, Op::Read(32)).unwrap_err(), EAGAIN);
            raw[5] = 9;
            b.input_ip(&hostile_option_frame(&b, ip, hdr, &raw, b"next"), Default::default());
            assert_eq!(b.execute(child, Op::Read(32)).unwrap().bytes, b"next");
        }
    }
}

fn native_pair(v6: bool, reserved: bool) -> (Owner, Owner, u64, SocketAddr) {
    let (local, remote) = if v6 { ("2001:db8::1", "2001:db8::2") } else { ("192.0.2.1", "192.0.2.2") };
    let (local, remote): (IpAddr, IpAddr) = (local.parse().unwrap(), remote.parse().unwrap());
    let mut cfg = SocketConfig::new("test", local).tcp;
    (cfg.connection.mss, cfg.connection.timestamps, cfg.connection.nagle) = (1460, false, false);
    let mut a = make_owner(local, 1, cfg.clone(), 0);
    (cfg.connection.mss, cfg.connection.advertised_mss) = (940, Some(940));
    let mut b = make_owner(remote, 2, cfg, 0);
    if reserved { a.endpoint.enable_output_reservations().unwrap(); }
    let l = listen_tfo(&mut b, 8080, 8, 16);
    (a, b, l, SocketAddr::new(remote, 8080))
}
fn native_output(o: &mut Owner, reserved: bool) -> Option<Vec<u8>> {
    if !reserved { return super::tests::poll_packet(o); }
    let (mut buf, now) = ([0; 2048], o.now());
    let (out, tok) = o.endpoint.poll_reserved_transmit(now, &mut buf, 64).unwrap();
    let tx = out.packet?;
    o.endpoint.accept_transmit(now, tok.unwrap()).unwrap();
    Some(super::tests::ip_packet(o, tx, &buf[..tx.len]))
}
fn native_pump(a: &mut Owner, b: &mut Owner, reserved: bool) {
    for _ in 0..16 {
        let mut p = false;
        if let Some(f) = native_output(a, reserved) { b.input_ip(&f, Default::default()); p = true; }
        if let Some(f) = native_output(b, false) { a.input_ip(&f, Default::default()); p = true; }
        (a.events(), b.events());
        if !p { break; }
    }
}
fn cold(v6: bool) -> i32 { if v6 { 1280 - 40 - 20 - 40 } else { 1460 - 40 } }

fn run_cold_step(
    a: &mut Owner, b: &mut Owner, l: u64, remote: SocketAddr, reserved: bool, deferred: bool,
    data: &[u8], expected: i32, cold_req: bool, cookie: Option<FastOpenCookie>, app_prot: bool, strip_mss: bool,
) -> (Option<FastOpenCookie>, Option<u16>) {
    let sock = super::tests::new(a, SOCK_NONBLOCK);
    if let Some(c) = cookie { a.execute(sock, Op::SetFastOpenServerCookie(Some((remote, c)))).unwrap(); }
    if app_prot { a.execute(sock, Op::SetFastOpenClientPolicy(Some((remote, FastOpenClientPolicy::ApplicationProtected)))).unwrap(); }
    if deferred {
        a.execute(sock, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
        let r = a.execute(sock, Op::Connect(remote));
        if cold_req { assert_eq!(r.unwrap_err(), EINPROGRESS); } else { assert_eq!(r.unwrap().value, 0); }
    }
    let r = a.execute(sock, Op::SendTo(vec![(data.as_ptr() as usize, data.len())], if deferred { MSG_DONTWAIT } else { MSG_FASTOPEN }, Some(remote), None));
    if cold_req { assert_eq!(r.unwrap_err(), if deferred { EAGAIN } else { EINPROGRESS }); } else { assert_eq!(r.unwrap().value, expected); }
    let frame = native_output(a, reserved).unwrap();
    let (_, syn) = parse_tcp(&frame);
    assert_eq!(syn.payload, &data[..expected as usize]);
    let res = (syn.options.fast_open, syn.options.mss);
    b.input_ip(&frame, Default::default());
    let reply = native_output(b, false).unwrap();
    let reply = if strip_mss {
        let (ip, sa) = parse_tcp(&reply);
        let mut opts = sa.raw_options.to_vec();
        assert_eq!(&opts[..2], &[2, 4]);
        opts[..4].fill(1);
        hostile_option_frame(b, ip, sa.header, &opts, sa.payload)
    } else { reply };
    assert_eq!(parse_tcp(&reply).1.options.mss, if strip_mss { None } else { Some(940) });
    a.input_ip(&reply, Default::default());
    native_pump(a, b, reserved);
    let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    a.execute(sock, Op::Write(data[expected as usize..].to_vec())).unwrap();
    native_pump(a, b, reserved);
    assert_eq!((b.execute(child, Op::Read(2000)).unwrap().bytes.as_slice(), b.execute(child, Op::Read(1)).unwrap_err()), (data, EAGAIN));
    res
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option. The Fast Open option with the server cookie is included as the quote says; only the 536-byte default is not followed. Erratum 8015 remains Held for Document Update.
//# Otherwise, include the Fast Open option with the cookie of the server. Include any data up to the cached server MSS or default 536 bytes.
#[test]
fn native_cold_admission_is_independent_of_family_and_learns_real_mss() {
    let data = vec![7; 1600];
    for v6 in [false, true] {
        for reserved in [false, true] {
            for deferred in [false, true] {
                for mode in 0..5 {
                    let (mut a, mut b, l, remote) = native_pair(v6, reserved);
                    b.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap();
                    let cookie = match mode {
                        1 => Some(FastOpenCookie::request()), 2 => Some(FastOpenCookie::new(&[7; 4]).unwrap()),
                        3 => Some(FastOpenCookie::new(&[8; 16]).unwrap()), _ => None,
                    };
                    for attempt in 0..2 {
                        let exp = if mode == 0 { 0 } else if attempt == 0 { cold(v6) } else { 900 };
                        let (fo, mss) = run_cold_step(&mut a, &mut b, l, remote, reserved, deferred, &data, exp, mode == 0, cookie, mode == 4, false);
                        assert_eq!((mss, fo), (Some(if v6 { 1440 } else { 1460 }), if mode == 0 { Some(FastOpenCookie::request()) } else { cookie }));
                    }
                }
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option. The Fast Open option with the server cookie is included as the quote says; only the 536-byte default is not followed. Erratum 8015 remains Held for Document Update.
//# Otherwise, include the Fast Open option with the cookie of the server. Include any data up to the cached server MSS or default 536 bytes.
#[test]
fn native_cookie_without_advertised_mss_keeps_all_authorization_modes_cold() {
    let data = vec![7; 1600];
    for v6 in [false, true] {
        for reserved in [false, true] {
            for deferred in [false, true] {
                for mode in 0..3 {
                    let (mut a, mut b, l, remote) = native_pair(v6, reserved);
                    if mode != 0 { b.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap(); }
                    let cookie = (mode == 1).then(|| FastOpenCookie::new(&[7; 16]).unwrap());
                    for attempt in 0..3 {
                        let cold_req = mode == 0 && attempt == 0;
                        let exp = if cold_req { 0 } else if attempt < 2 { cold(v6) } else { 900 };
                        let (fo, _) = run_cold_step(&mut a, &mut b, l, remote, reserved, deferred, &data, exp, cold_req, cookie, mode == 2, attempt == 0);
                        assert_eq!(fo.is_some(), mode != 2);
                    }
                }
            }
        }
    }
}

#[test]
fn native_first_request_rto_keeps_fast_open_and_ordinary_stream() {
    for v6 in [false, true] {
        for reserved in [false, true] {
            for late in [false, true] {
                let (mut a, mut b, l, remote) = native_pair(v6, reserved);
                let sock = super::tests::new(&mut a, SOCK_NONBLOCK);
                assert_eq!(a.execute(sock, Op::SendTo(vec![(b"cold".as_ptr() as usize, 4)], MSG_FASTOPEN, Some(remote), None)).unwrap_err(), EINPROGRESS);
                let orig = native_output(&mut a, reserved).unwrap();
                assert_eq!(parse_tcp(&orig).1.options.fast_open, Some(FastOpenCookie::request()));
                let dl = a.endpoint.next_deadline().unwrap();
                (a.test_now, b.test_now) = (Some(dl), Some(dl));
                a.endpoint.on_timeout(dl, 64).unwrap();
                let retry = native_output(&mut a, reserved).unwrap();
                assert!(parse_tcp(&retry).1.options.fast_open.is_none() && parse_tcp(&retry).1.payload.is_empty());
                b.input_ip(if late { &orig } else { &retry }, Default::default());
                native_pump(&mut a, &mut b, reserved);
                let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                a.execute(sock, Op::Write(b"fallback".to_vec())).unwrap();
                native_pump(&mut a, &mut b, reserved);
                assert_eq!((b.execute(child, Op::Read(32)).unwrap().bytes.as_slice(), a.endpoint.has_fast_open_cookie(dl, a.local, remote.ip()).unwrap()), (&b"fallback"[..], late));
                let next = super::tests::new(&mut a, SOCK_NONBLOCK);
                a.execute(next, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
                let (conn, data) = (a.execute(next, Op::Connect(remote)), b"ordinary");
                if late {
                    assert_eq!(conn.unwrap().value, 0);
                    assert_eq!(a.execute(next, Op::Send(vec![(data.as_ptr() as usize, 8)], 0)).unwrap().value, 8);
                } else { assert_eq!(conn.unwrap_err(), EINPROGRESS); }
                let frame = native_output(&mut a, reserved).unwrap();
                let (_, syn) = parse_tcp(&frame);
                if late { assert!(syn.options.fast_open.is_some_and(|c| !c.as_bytes().is_empty()) && syn.payload == data); }
                else { assert!(syn.options.fast_open == Some(FastOpenCookie::request()) && syn.payload.is_empty()); }
                b.input_ip(&frame, Default::default());
                native_pump(&mut a, &mut b, reserved);
                let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                if !late { a.execute(next, Op::Write(data.to_vec())).unwrap(); native_pump(&mut a, &mut b, reserved); }
                assert_eq!(b.execute(child, Op::Read(32)).unwrap().bytes, data);
            }
        }
    }
}

#[cfg(feature = "tfo-linux-cookie")]
fn policy(byte: u8) -> FastOpenCookiePolicy { FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([byte; 16])) }
#[cfg(feature = "tfo-linux-cookie")]
pub(super) fn configure_key(owner: &mut Owner, byte: u8, lifetime: ntcp::FastOpenCookieLifetime) {
    let key = LinuxSipHash24Key::new([byte; 16]);
    if owner.external_fast_open_keys.iter().all(|k| k.key != key) {
        let lease = ntcp::FastOpenKeyLease::for_lifetime(owner.now(), lifetime, owner.defaults.connection.timebase, false).unwrap();
        owner.external_fast_open_keys.push(crate::ConfiguredFastOpenKey { key, lease });
    }
}
#[cfg(feature = "tfo-linux-cookie")]
fn set_lasting(o: &mut Owner, id: u64, byte: u8, life: ntcp::FastOpenCookieLifetime) -> Result<Reply> {
    configure_key(o, byte, life);
    o.execute(id, Op::SetFastOpenKey(LinuxSipHash24Key::new([byte; 16])))
}
#[cfg(feature = "tfo-linux-cookie")]
fn set(o: &mut Owner, id: u64, byte: u8) -> Result<Reply> { set_lasting(o, id, byte, Default::default()) }
#[cfg(feature = "tfo-linux-cookie")]
fn set_short(o: &mut Owner, id: u64, byte: u8) -> Result<Reply> { set_lasting(o, id, byte, ntcp::FastOpenCookieLifetime::from_micros(100).unwrap()) }
#[cfg(feature = "tfo-linux-cookie")]
fn syn(o: &mut Owner, port: u16, remote_port: u16) {
    let ip = ntcp::IpMetadata { source: "192.0.2.1".parse().unwrap(), destination: o.local };
    let hdr = wire::Header { source_port: remote_port, destination_port: port, sequence: 100, acknowledgment: 0, flags: wire::SYN, window: 8192, urgent_pointer: 0 };
    let mut buf = [0; 128];
    let n = wire::encode(ip, hdr, &[34, 2, 1, 1], &[], &mut buf).unwrap();
    o.input(o.now(), ip, 0, &buf[..n]).unwrap();
}
#[cfg(feature = "tfo-linux-cookie")]
fn response(o: &mut Owner) -> Option<FastOpenCookie> {
    let mut buf = [0; 2048];
    let tx = o.endpoint.poll_transmit(o.now(), &mut buf, 64).unwrap().packet.unwrap();
    wire::parse(tx.ip, &buf[..tx.len]).unwrap().options.fast_open
}

#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn typed_default_staging_rotation_isolation_and_failed_handles() {
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let mut cfg = SocketConfig::new("test", local);
    cfg.fast_open_cookie_policy = policy(1);
    cfg.fast_open_key_lease = Some(ntcp::FastOpenKeyLease::for_lifetime(0, Default::default(), cfg.tcp.connection.timebase, false).unwrap());
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    let budget = o.endpoint.buffer_bytes();
    o.apply_socket_config(&cfg).unwrap();
    let a = listener(&mut o, 8080);
    set(&mut o, a, 2).unwrap();
    o.execute(a, Op::Listen(8)).unwrap();
    assert_eq!(o.endpoint.buffer_bytes(), budget + o.endpoint.fast_open_key_registry_usage().1);
    syn(&mut o, 8080, 40000);
    assert_eq!(response(&mut o), None);
    o.execute(a, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 8)).unwrap();
    syn(&mut o, 8080, 40001);
    set(&mut o, a, 3).unwrap();
    let old = response(&mut o).unwrap();
    syn(&mut o, 8080, 40002);
    assert_ne!(old, response(&mut o).unwrap());
    set(&mut o, a, 2).unwrap();
    syn(&mut o, 8080, 40003);
    assert_eq!(response(&mut o), Some(old));

    let b = listen_tfo(&mut o, 8081, 8, 8);
    syn(&mut o, 8081, 40004);
    assert_ne!(response(&mut o).unwrap(), old);
    cfg.fast_open_cookie_policy = policy(2);
    o.apply_socket_config(&cfg).unwrap();
    syn(&mut o, 8081, 40005);
    assert_eq!(response(&mut o), Some(old));

    let (Handle::Listener(ha), Handle::Listener(hb)) = (o.sockets[&a].handle, o.sockets[&b].handle) else { panic!() };
    o.endpoint.close_listener(ha).unwrap();
    assert_eq!(set(&mut o, a, 9).unwrap_err(), EBADF);
    let retained = o.sockets[&a].fast_open_cookie_policy.clone();
    o.endpoint.set_listener_fast_open_cookie_policy(hb, retained).unwrap();
    syn(&mut o, 8081, 40006);
    assert_eq!((response(&mut o), set(&mut o, u64::MAX, 9).unwrap_err()), (Some(old), EBADF));

    let active = listener(&mut o, 8082);
    o.sockets.get_mut(&active).unwrap().deferred_peer = Some("192.0.2.1:80".parse().unwrap());
    assert_eq!(set(&mut o, active, 9).unwrap_err(), EINVAL);
    o.sockets.get_mut(&active).unwrap().deferred_peer = None;
    assert_eq!(o.execute(active, Op::Connect("192.0.2.1:80".parse().unwrap())).unwrap_err(), EINPROGRESS);
    assert_eq!(set(&mut o, active, 9).unwrap_err(), EINVAL);
    assert!(o.sockets[&active].fast_open_cookie_policy.is_none());
}

fn native_exchange(o: &mut Owner, socket: u64, port: u16, cookie: Option<FastOpenCookie>, early: bool) -> (Option<FastOpenCookie>, ConnectionId) {
    let now = o.now();
    let mut cfg = EndpointConfig::default();
    (cfg.connection.timestamps, cfg.connection.nagle) = (false, false);
    let mut cli = Endpoint::new(cfg, [1; 32], now, |_| true).unwrap();
    cli.enable_fast_open().unwrap();
    let local = SocketAddr::new(if o.local.is_ipv6() { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(), port);
    let (cid, adm) = cli.connect_fast_open_with_server_cookie(now, local, SocketAddr::new(o.local, 8080), b"hello", (&ntcp::ConnectionConfig::default()).into(), cookie).unwrap();
    let mut buf = [0; 2048];
    let tx = cli.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
    let seq = wire::parse(tx.ip, &buf[..tx.len]).unwrap().header.sequence;
    o.input(now, tx.ip, 0, &buf[..tx.len]).unwrap();
    let tx = o.endpoint.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
    let parsed = wire::parse(tx.ip, &buf[..tx.len]).unwrap();
    assert_eq!(parsed.header.acknowledgment, seq.wrapping_add(if early { 6 } else { 1 }));
    let issued = parsed.options.fast_open;
    let Handle::Listener(lid) = o.sockets[&socket].handle else { panic!() };
    let child = early.then(|| o.endpoint.accept(lid).unwrap());
    cli.input(now, tx.ip, &buf[..tx.len]).unwrap();
    let tx = cli.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
    o.input(now, tx.ip, 0, &buf[..tx.len]).unwrap();
    let child = child.unwrap_or_else(|| o.endpoint.accept(lid).unwrap());
    if adm == 0 {
        cli.write(cid, b"hello").unwrap();
        let tx = cli.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
        o.input(now, tx.ip, 0, &buf[..tx.len]).unwrap();
    }
    let mut data = [0; 5];
    assert_eq!((o.endpoint.read(child, &mut data), &data, cli.state(cid)), (Ok(5), b"hello", Ok(State::Established)));
    (issued, child)
}
fn ex(o: &mut Owner, id: u64, now: u64, port: u16, cookie: Option<FastOpenCookie>, early: bool) -> Option<FastOpenCookie> {
    o.test_now = Some(now);
    native_exchange(o, id, port, cookie, early).0
}

#[test]
fn unmanaged_hmac_lifetime_entropy_and_explicit_lease() {
    for local in ["192.168.0.1", "2001:db8::2"] {
        let local: IpAddr = local.parse().unwrap();
        let cfg = cfg_tfo(local, FastOpenCookiePolicy::HmacSha256, false, 1_000_000);
        let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
        o.fast_open_entropy = Some(VecDeque::from([Ok([7; 32])]));
        o.initialize_socket_config(&cfg).unwrap();
        let id = listen_tfo(&mut o, 8080, 16, 24);
        let cookie = ex(&mut o, id, 0, 40000, None, false).unwrap();
        for (port, now) in [(40001, 999_999), (40002, 1_000_000), (40003, 1_999_999)] { ex(&mut o, id, now, port, Some(cookie), true); }
        o.test_now = Some(2_000_000);
        o.apply_socket_config(&cfg).unwrap();
        let fresh = ex(&mut o, id, 2_000_000, 40004, Some(cookie), false).unwrap();
        assert_ne!(fresh, cookie);
        ex(&mut o, id, 2_000_000, 40005, Some(fresh), true);
        assert!(o.fast_open_keys.is_none() && o.fast_open_entropy.as_ref().unwrap().is_empty());
    }
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let cfg = cfg_tfo(local, FastOpenCookiePolicy::HmacSha256, false, 100);
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    let id = listen_tfo(&mut o, 8080, 16, 24);
    let (cookie, live) = native_exchange(&mut o, id, 40000, None, false);
    let cookie = cookie.unwrap();
    o.fast_open_entropy = Some(VecDeque::from([Err(EIO), Ok([7; 32])]));
    o.test_now = Some(1);
    assert_eq!(o.apply_socket_config(&cfg), Err(EIO));
    assert!(!o.fast_open_configured && o.endpoint.state(live) == Ok(State::Established));
    ex(&mut o, id, 1, 40001, Some(cookie), true);
    o.apply_socket_config(&cfg).unwrap();
    let fresh = ex(&mut o, id, 1, 40002, Some(cookie), false).unwrap();
    ex(&mut o, id, 1, 40003, Some(fresh), true);
    assert_eq!(o.endpoint.write(live, b"still live"), Ok(10));
    assert!(o.fast_open_keys.is_none() && o.fast_open_entropy.as_ref().unwrap().is_empty());

    let mut cfg = SocketConfig::new("test", local);
    cfg.fast_open_key_lease = Some(lease(0, 50, 100));
    assert_eq!(cfg.validate().unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    o.fast_open_entropy = Some(VecDeque::new());
    assert_eq!((o.apply_socket_config(&cfg), o.fast_open_keys.is_none()), (Err(EINVAL), true));
    cfg.fast_open_managed_keys = Some(false);
    assert!(!cfg.fast_open_keys_managed().unwrap());
    o.apply_socket_config(&cfg).unwrap();
    let id = listen_tfo(&mut o, 8080, 16, 24);
    let (cookie, live) = native_exchange(&mut o, id, 40000, None, false);
    let cookie = cookie.unwrap();
    assert!(ex(&mut o, id, 49, 40001, Some(cookie), true).is_some());
    assert_eq!((ex(&mut o, id, 50, 40002, Some(cookie), true), ex(&mut o, id, 100, 40003, Some(cookie), false)), (None, None));
    assert!(o.endpoint.state(live) == Ok(State::Established) && o.fast_open_entropy.as_ref().unwrap().is_empty());
}

#[test]
fn automatic_rotation_exhaustion_and_entropy_failures_preserve_live_flows() {
    let policies = [FastOpenCookiePolicy::HmacSha256, #[cfg(feature = "tfo-linux-cookie")] policy(99)];
    for local in ["192.168.0.1", "2001:db8::2"] {
        for selected in &policies {
            let local: IpAddr = local.parse().unwrap();
            let mut cfg = cfg_tfo(local, selected.clone(), true, 100);
            (cfg.tcp.max_connections, cfg.tcp.connection.timestamps) = (16, false);
            let open = |budget: usize| {
                let mut c = cfg.clone();
                c.tcp.max_buffer_bytes = budget;
                let mut o = make_owner(local, 42, c.tcp.clone(), 0);
                o.fast_open_entropy = Some(VecDeque::from([Ok([1; 32]), Ok([2; 32]), Ok([3; 32])]));
                o.apply_socket_config(&c).unwrap();
                let id = listen_tfo(&mut o, 8080, 16, 16);
                let (cookie, live) = native_exchange(&mut o, id, 40000, None, false);
                assert!(cookie.is_some());
                (o, live)
            };
            let budget = open(usize::MAX / 4).0.endpoint.buffer_bytes();
            let (mut o, live) = open(budget);
            let usage = o.endpoint.fast_open_key_registry_usage();
            o.test_now = Some(100);
            assert_eq!(o.rotate_fast_open_keys(100), Err(ENOMEM));
            assert_eq!((o.fast_open_keys.as_ref().unwrap().last_error, o.fast_open_keys.as_ref().unwrap().next_rotation), (Some(ENOMEM), 200));
            o.test_now = Some(200);
            assert_eq!(o.rotate_fast_open_keys(200), Err(ENOMEM));
            assert_eq!((o.endpoint.write(live, b"still live"), o.endpoint.state(live), o.endpoint.fast_open_key_registry_usage()), (Err(ntcp::Error::WouldBlock.into()), Ok(State::Established), usage));
            assert!(o.endpoint.buffer_bytes() <= budget);
            #[cfg(feature = "tfo-linux-cookie")]
            {
                let fresh = listener(&mut o, 8081);
                assert_eq!(set(&mut o, fresh, 55).unwrap_err(), ENOMEM);
                assert!(o.sockets[&fresh].fast_open_cookie_policy.is_none() && o.sockets[&fresh].fast_open_key_lease.is_none());
                if let FastOpenCookiePolicy::LinuxSipHash24(_) = cfg.fast_open_cookie_policy {
                    set(&mut o, fresh, 1).unwrap();
                    assert_eq!(o.endpoint.fast_open_key_registry_usage(), usage);
                }
            }
            assert!(o.fast_open_entropy.as_ref().unwrap().is_empty());
        }
    }
    for selected in policies {
        let local: IpAddr = "192.168.0.1".parse().unwrap();
        let cfg = cfg_tfo(local, selected, true, 100);
        let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
        o.fast_open_entropy = Some(VecDeque::from([Ok([1; 32]), Ok([2; 32]), Err(EIO), Err(EAGAIN), Ok([3; 32])]));
        o.apply_socket_config(&cfg).unwrap();
        let id = listen_tfo(&mut o, 8080, 16, 24);
        let (old, live) = native_exchange(&mut o, id, 40000, None, false);
        let old = old.unwrap();
        ex(&mut o, id, 0, 40001, Some(old), true);
        o.apply_socket_config(&cfg).unwrap();
        o.test_now = Some(100);
        o.rotate_fast_open_keys(100).unwrap();
        let fresh = ex(&mut o, id, 100, 40002, None, false).unwrap();
        assert_ne!(fresh, old);
        (ex(&mut o, id, 100, 40003, Some(old), true), ex(&mut o, id, 100, 40004, Some(fresh), true));
        o.test_now = Some(200);
        assert_eq!((o.rotate_fast_open_keys(200), o.fast_open_keys.as_ref().unwrap().last_error), (Err(EIO), Some(EIO)));
        assert_eq!((ex(&mut o, id, 200, 40005, Some(old), false), ex(&mut o, id, 200, 40006, Some(fresh), true)), (None, None));
        o.test_now = Some(300);
        assert_eq!((o.rotate_fast_open_keys(300), ex(&mut o, id, 300, 40007, Some(fresh), false)), (Err(EAGAIN), None));
        assert_eq!((o.endpoint.state(live), o.endpoint.write(live, b"still live")), (Ok(State::Established), Ok(10)));
        o.test_now = Some(400);
        o.rotate_fast_open_keys(400).unwrap();
        o.endpoint.poll_transmit(400, &mut [0; 2048], 64).unwrap();
        let newest = ex(&mut o, id, 400, 40008, None, false).unwrap();
        ex(&mut o, id, 400, 40009, Some(newest), true);
        assert!(o.fast_open_keys.as_ref().unwrap().last_error.is_none() && o.fast_open_entropy.as_ref().unwrap().is_empty());
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for cookie expiration is detailed in the "Security Considerations" section (Section 5). This can be done by either periodically changing the server key used to generate cookies or including a timestamp when generating the cookie.
#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn native_authority_rejects_prelisten_and_live_cycles_across_socket_generations() {
    for local in ["192.168.0.1", "2001:db8::2"] {
        for staged in [false, true] {
            for length in [2, 3] {
                let local: IpAddr = local.parse().unwrap();
                let cfg = SocketConfig::new("test", local).tcp;
                let mut r = make_owner(local, 42, cfg.clone(), 0);
                let rid = listener(&mut r, 8080);
                set(&mut r, rid, 7).unwrap();
                r.execute(rid, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 16)).unwrap();
                r.execute(rid, Op::Listen(24)).unwrap();
                let cookie = ex(&mut r, rid, 0, 39999, None, false).unwrap();
                let mut o = make_owner(local, 42, cfg, 0);
                let bind_reuse = |o: &mut Owner| {
                    let id = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
                    o.execute(id, Op::Set(SOL_SOCKET, SO_REUSEADDR, 1)).unwrap();
                    o.execute(id, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap();
                    set_short(o, id, 7).unwrap();
                    o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 16)).unwrap();
                    id
                };
                let mut id = bind_reuse(&mut o);
                assert_eq!(o.endpoint.fast_open_key_registry_usage().0, 2);
                if staged {
                    o.test_now = Some(50);
                    set_short(&mut o, id, 7).unwrap();
                    assert_eq!(o.sockets[&id].fast_open_key_lease.unwrap().accept_until, 100);
                } else {
                    o.execute(id, Op::Listen(24)).unwrap();
                    ex(&mut o, id, 0, 39999, Some(cookie), true);
                }
                o.test_now = Some(100);
                for byte in 8..8 + length - 1 { set_short(&mut o, id, byte).unwrap(); }
                o.test_now = Some(101);
                set_short(&mut o, id, 7).unwrap();
                let usage = o.endpoint.fast_open_key_registry_usage();
                if staged { o.execute(id, Op::Listen(24)).unwrap(); assert_eq!(o.endpoint.fast_open_key_registry_usage(), usage); }
                assert_eq!(ex(&mut o, id, 101, 40000, Some(cookie), false), None);
                set_short(&mut o, id, 11).unwrap();
                let fresh = ex(&mut o, id, 101, 40001, Some(cookie), false).unwrap();
                ex(&mut o, id, 101, 40002, Some(fresh), true);
                assert_eq!(ex(&mut o, id, 201, 40003, Some(fresh), false), None);
                o.execute(id, Op::Close).unwrap();
                o.endpoint.poll_transmit(201, &mut [0; 2048], 64).unwrap();
                id = bind_reuse(&mut o);
                o.execute(id, Op::Listen(24)).unwrap();
                assert_eq!(ex(&mut o, id, 201, 40004, Some(cookie), false), None);
            }
        }
    }
}

#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn socket_rotation_keeps_held_synack_and_budget_unchanged() {
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let mut o = make_owner(local, 42, SocketConfig::new("test", local).tcp, 0);
    let id = listener(&mut o, 8080);
    set(&mut o, id, 1).unwrap();
    o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 8)).unwrap();
    o.execute(id, Op::Listen(8)).unwrap();
    o.endpoint.enable_output_reservations().unwrap();
    syn(&mut o, 8080, 40000);
    let mut buf = [0; 2048];
    let (out, attempt) = o.endpoint.poll_reserved_transmit(0, &mut buf, 64).unwrap();
    let tx = out.packet.unwrap();
    let orig = buf[..tx.len].to_vec();
    let (budget, reg) = (o.endpoint.buffer_bytes(), o.endpoint.fast_open_key_registry_usage().1);
    set(&mut o, id, 2).unwrap();
    assert_eq!(o.endpoint.buffer_bytes() - o.endpoint.fast_open_key_registry_usage().1, budget - reg);
    assert!(o.endpoint.reject_unsubmitted(attempt.unwrap()).unwrap());
    let (out, retry) = o.endpoint.poll_reserved_transmit_for(0, tx.connection.unwrap(), &mut buf, 64).unwrap();
    let tx = out.packet.unwrap();
    let (first, next) = (wire::parse(tx.ip, &orig).unwrap(), wire::parse(tx.ip, &buf[..tx.len]).unwrap());
    assert_eq!((first.header, first.options, first.payload), (next.header, next.options, next.payload));
    assert!(o.endpoint.accept_transmit(0, retry.unwrap()).unwrap());
    syn(&mut o, 8080, 40001);
    let (out, attempt) = o.endpoint.poll_reserved_transmit(0, &mut buf, 64).unwrap();
    let tx = out.packet.unwrap();
    assert_ne!(wire::parse(tx.ip, &buf[..tx.len]).unwrap().options.fast_open, first.options.fast_open);
    assert!(o.endpoint.accept_transmit(0, attempt.unwrap()).unwrap());
}

// A restart on one boot: each owner is a new process's Endpoint over the same
// configuration. Simulated time models the logic; the transport clock itself
// is covered by ntcp-clock and the namespace cases.
//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Actual IPv4/IPv6 endpoints repeatedly reuse credentials before expiry, reject expired SYN data at admission and complete ordinary TCP byte delivery with fresh-cookie learning or no-cookie fallback. HMAC keeps current/previous epochs; LinuxSipHash24 keeps raw bytes under finite key leases. Raw epoch-independent codec vectors are not server acceptance evidence. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The rest of the connection proceeds like a normal TCP connection. The
//# client can repeat many Fast Open operations once it acquires a cookie
//# (until the cookie is expired by the server).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for
//# cookie expiration is detailed in the "Security Considerations" section
//# (Section 5). This can be done by either periodically changing the server
//# key used to generate cookies or including a timestamp when generating
//# the cookie.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid,
//# i.e., it has not expired and the cookie authenticates the client IP
//# address.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Repeated Fast Open, manual key revocation, finite HMAC epochs and LinuxSipHash24 key leases are exercised through actual endpoints in both IP families. Admission checks issue/accept deadlines without timer service; expired and invalid credentials complete ordinary TCP, fresh keys teach usable replacements, and same-key reinstalls cannot renew expired leases in the endpoint authority across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux epoch-independent codec tests are not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# Once the client obtains the cookie from the target server, it can
//# perform subsequent TFO connections until the cookie is expired by the
//# server.
#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn owners_in_sequence_keep_the_configured_deadlines() {
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let mut clock = ntcp_clock::TransportClock::new().unwrap();
    let boot_id = clock.characterization().boot_id;
    clock.sample().unwrap();
    let l = lease(10, 50, 100);
    let mut cfg = SocketConfig::new("test", local);
    (cfg.fast_open_cookie_policy, cfg.fast_open_key_lease, cfg.fast_open_key_boot_id) = (policy(7), Some(l), Some(boot_id));
    let start = |now| {
        cfg.check_fast_open_leases(boot_id, now).unwrap();
        let mut o = make_owner(local, 42, cfg.tcp.clone(), now);
        o.apply_socket_config(&cfg).unwrap();
        let id = listen_tfo(&mut o, 8080, 16, 24);
        (o, id)
    };
    let (mut first, id) = start(10);
    let cookie = ex(&mut first, id, 10, 40000, None, false).unwrap();
    drop(first);

    let (mut second, id) = start(40);
    second.test_now = Some(49);
    second.apply_socket_config(&cfg).unwrap(); // Reapply keeps original deadlines.
    ex(&mut second, id, 49, 40001, Some(cookie), true);
    assert_eq!(ex(&mut second, id, 49, 40007, None, false), Some(cookie));
    assert_eq!(ex(&mut second, id, 50, 40002, None, false), None);
    ex(&mut second, id, 50, 40008, Some(cookie), true);
    drop(second);

    let (mut third, id) = start(60);
    assert_eq!(ex(&mut third, id, 60, 40003, Some(cookie), true), None);
    set(&mut third, id, 7).unwrap();
    assert_eq!((third.sockets[&id].fast_open_key_lease, ex(&mut third, id, 60, 40004, None, false)), (Some(l), None));
    ex(&mut third, id, 99, 40005, Some(cookie), true);
    third.test_now = Some(100);
    third.apply_socket_config(&cfg).unwrap();
    assert_eq!(ex(&mut third, id, 100, 40006, Some(cookie), false), None);
    assert!(cfg.check_fast_open_leases(boot_id, 100).is_err());
    // Expired absolute reinstall still rejects cookies.
    let mut repl = make_owner(local, 42, cfg.tcp.clone(), 100);
    repl.apply_socket_config(&cfg).unwrap();
    let rid = listen_tfo(&mut repl, 8080, 16, 24);
    assert!(ex(&mut repl, rid, 100, 40009, Some(cookie), false).is_none() && repl.fast_open_keys.is_none());
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Actual IPv4/IPv6 endpoints repeatedly reuse credentials before expiry, reject expired SYN data at admission and complete ordinary TCP byte delivery with fresh-cookie learning or no-cookie fallback. HMAC keeps current/previous epochs; LinuxSipHash24 keeps raw bytes under finite key leases. Raw epoch-independent codec vectors are not server acceptance evidence. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The rest of the connection proceeds like a normal TCP connection. The
//# client can repeat many Fast Open operations once it acquires a cookie
//# (until the cookie is expired by the server).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for
//# cookie expiration is detailed in the "Security Considerations" section
//# (Section 5). This can be done by either periodically changing the server
//# key used to generate cookies or including a timestamp when generating
//# the cookie.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid,
//# i.e., it has not expired and the cookie authenticates the client IP
//# address.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Repeated Fast Open, manual key revocation, finite HMAC epochs and LinuxSipHash24 key leases are exercised through actual endpoints in both IP families. Admission checks issue/accept deadlines without timer service; expired and invalid credentials complete ordinary TCP, fresh keys teach usable replacements, and same-key reinstalls cannot renew expired leases in the endpoint authority across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux epoch-independent codec tests are not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# Once the client obtains the cookie from the target server, it can
//# perform subsequent TFO connections until the cookie is expired by the
//# server.
#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn setsockopt_selects_only_a_configured_key_under_its_lease() {
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let mut cfg = SocketConfig::new("test", local);
    (cfg.fast_open_cookie_policy, cfg.fast_open_key_lease) = (policy(1), Some(lease(0, 200, 200)));
    cfg.fast_open_keys = vec![
        crate::ConfiguredFastOpenKey { key: LinuxSipHash24Key::new([2; 16]), lease: lease(0, 50, 100) },
        crate::ConfiguredFastOpenKey { key: LinuxSipHash24Key::new([3; 16]), lease: lease(150, 300, 300) },
    ];
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    o.apply_socket_config(&cfg).unwrap();
    let key = |b| Op::SetFastOpenKey(LinuxSipHash24Key::new([b; 16]));
    let id = listener(&mut o, 8080);
    let usage = o.endpoint.fast_open_key_registry_usage();
    assert_eq!((o.execute(id, key(9)).unwrap_err(), o.endpoint.fast_open_key_registry_usage()), (EINVAL, usage));
    assert!(o.sockets[&id].fast_open_cookie_policy.is_none() && o.sockets[&id].fast_open_key_lease.is_none());
    o.execute(id, key(1)).unwrap();
    assert_eq!(o.sockets[&id].fast_open_key_lease, Some(lease(0, 200, 200)));
    o.test_now = Some(20);
    o.execute(id, key(2)).unwrap();
    assert_eq!(o.sockets[&id].fast_open_key_lease, Some(lease(0, 50, 100)));
    o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 16)).unwrap();
    o.execute(id, Op::Listen(24)).unwrap();
    let cookie = ex(&mut o, id, 20, 40000, None, false).unwrap();
    assert_eq!(o.execute(id, key(9)).unwrap_err(), EINVAL);
    ex(&mut o, id, 20, 40001, Some(cookie), true);
    assert_eq!(o.execute(id, key(3)).unwrap_err(), EINVAL);
    o.test_now = Some(150);
    o.execute(id, key(3)).unwrap();
    assert_eq!(o.sockets[&id].fast_open_key_lease, Some(lease(150, 300, 300)));
    assert_ne!(ex(&mut o, id, 150, 40002, Some(cookie), false).unwrap(), cookie);
    (cfg.fast_open_managed_keys, cfg.fast_open_key_lease) = (Some(true), None);
    o.fast_open_entropy = Some(VecDeque::from([Ok([7; 32])]));
    o.apply_socket_config(&cfg).unwrap();
    assert_eq!(o.execute(id, key(1)).unwrap_err(), EINVAL);
    o.execute(id, key(3)).unwrap();
}
