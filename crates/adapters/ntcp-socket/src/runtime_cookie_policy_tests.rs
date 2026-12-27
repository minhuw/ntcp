// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use ntcp::wire::{self, FastOpenCookie};

fn make_owner(local: IpAddr, seed: u8, cfg: EndpointConfig, now: u64) -> Owner { let mut o = Owner::with_config(local, (local, if local.is_ipv4() { 32 } else { 128 }), [seed; 32], None, cfg).unwrap(); o.test_now = Some(now); o }
fn listener(o: &mut Owner, port: u16) -> u64 { let id = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64; o.execute(id, Op::Bind(SocketAddr::new(o.local, port))).unwrap(); id }
fn listen_tfo(o: &mut Owner, port: u16, tfo: i32, backlog: i32) -> u64 { let id = listener(o, port); (o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, tfo)).unwrap(), o.execute(id, Op::Listen(backlog)).unwrap()); id }
fn lease(not_before: u64, issue_until: u64, accept_until: u64) -> ntcp::FastOpenKeyLease { ntcp::FastOpenKeyLease { not_before, issue_until, accept_until, units_per_second: 1_000_000 } }
fn cfg_tfo(local: IpAddr, pol: FastOpenCookiePolicy, managed: bool, life_us: u64) -> SocketConfig { let mut c = SocketConfig::new("test", local, 128 << 20); (c.fast_open_cookie_policy, c.fast_open_managed_keys, c.fast_open_cookie_lifetime) = (pol, Some(managed), ntcp::FastOpenCookieLifetime::from_micros(life_us).unwrap()); c }

#[cfg(feature = "tfo-linux-cookie")]
fn policy(byte: u8) -> FastOpenCookiePolicy { FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([byte; 16])) }
#[cfg(feature = "tfo-linux-cookie")]
pub(super) fn configure_key(owner: &mut Owner, byte: u8, lifetime: ntcp::FastOpenCookieLifetime) {
    let key = LinuxSipHash24Key::new([byte; 16]);
    if owner.external_fast_open_keys.iter().all(|k| k.key != key) { owner.external_fast_open_keys.push(crate::ConfiguredFastOpenKey { key, lease: ntcp::FastOpenKeyLease::for_lifetime(owner.now(), lifetime, owner.defaults.connection.timebase, false).unwrap() }); }
}
#[cfg(feature = "tfo-linux-cookie")]
fn set_key(o: &mut Owner, id: u64, byte: u8, life: ntcp::FastOpenCookieLifetime) -> Result<Reply> { configure_key(o, byte, life); o.execute(id, Op::SetFastOpenKey(LinuxSipHash24Key::new([byte; 16]))) }
#[cfg(feature = "tfo-linux-cookie")]
fn set(o: &mut Owner, id: u64, byte: u8) -> Result<Reply> { set_key(o, id, byte, Default::default()) }
#[cfg(feature = "tfo-linux-cookie")]
fn set_short(o: &mut Owner, id: u64, byte: u8) -> Result<Reply> { set_key(o, id, byte, ntcp::FastOpenCookieLifetime::from_micros(100).unwrap()) }
#[cfg(feature = "tfo-linux-cookie")]
fn syn(o: &mut Owner, port: u16, rport: u16) { let (ip, mut buf) = (ntcp::IpMetadata { source: "192.0.2.1".parse().unwrap(), destination: o.local }, [0; 128]); let n = wire::encode(ip, wire::Header { source_port: rport, destination_port: port, sequence: 100, acknowledgment: 0, flags: wire::SYN, ae: false, window: 8192, urgent_pointer: 0 }, &[34, 2, 1, 1], &[], &mut buf).unwrap(); o.input(o.now(), ip, 0, &buf[..n]).unwrap(); }
#[cfg(feature = "tfo-linux-cookie")]
fn response(o: &mut Owner) -> Option<FastOpenCookie> { let mut buf = [0; 2048]; let tx = o.endpoint.poll_transmit(o.now(), &mut buf, 64).unwrap().packet.unwrap(); wire::parse(tx.ip, &buf[..tx.len]).unwrap().options.fast_open }

fn native_exchange(o: &mut Owner, socket: u64, port: u16, cookie: Option<FastOpenCookie>, early: bool) -> (Option<FastOpenCookie>, ConnectionId) {
    let (now, mut cfg, mut buf) = (o.now(), EndpointConfig::default(), [0; 2048]);
    (cfg.connection.timestamps, cfg.connection.nagle) = (false, false);
    let mut cli = Endpoint::new(cfg, [1; 32], now, |_| true).unwrap();
    cli.enable_fast_open().unwrap();
    let local = SocketAddr::new(if o.local.is_ipv6() { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(), port);
    let (cid, adm) = cli.connect_fast_open_with_server_cookie(now, local, SocketAddr::new(o.local, 8080), b"hello", (&ntcp::ConnectionConfig::default()).into(), cookie).unwrap();
    let tx = cli.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
    let seq = wire::parse(tx.ip, &buf[..tx.len]).unwrap().header.sequence;
    o.input(now, tx.ip, 0, &buf[..tx.len]).unwrap();
    let tx = o.endpoint.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
    let parsed = wire::parse(tx.ip, &buf[..tx.len]).unwrap();
    let Handle::Listener(lid) = o.sockets[&socket].handle else { panic!() };
    let (issued, child) = (parsed.options.fast_open, early.then(|| o.endpoint.accept(lid).unwrap()));
    (assert_eq!(parsed.header.acknowledgment, seq.wrapping_add(if early { 6 } else { 1 })), cli.input(now, tx.ip, &buf[..tx.len]).unwrap());
    let tx = cli.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap();
    o.input(now, tx.ip, 0, &buf[..tx.len]).unwrap();
    let child = child.unwrap_or_else(|| o.endpoint.accept(lid).unwrap());
    if adm == 0 { cli.write(cid, b"hello").unwrap(); let tx = cli.poll_transmit(now, &mut buf, 64).unwrap().packet.unwrap(); o.input(now, tx.ip, 0, &buf[..tx.len]).unwrap(); }
    let mut data = [0; 5];
    assert_eq!((o.endpoint.read(child, &mut data), &data, cli.state(cid)), (Ok(5), b"hello", Ok(State::Established)));
    while o.endpoint.poll_transmit(now, &mut buf, 64).unwrap().packet.is_some() {}
    (issued, child)
}
fn ex(o: &mut Owner, id: u64, now: u64, port: u16, cookie: Option<FastOpenCookie>, early: bool) -> Option<FastOpenCookie> { o.test_now = Some(now); native_exchange(o, id, port, cookie, early).0 }

#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn typed_default_staging_rotation_isolation_and_failed_handles() {
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let mut cfg = SocketConfig::new("test", local, 128 << 20);
    (cfg.fast_open_cookie_policy, cfg.fast_open_key_lease) = (policy(1), Some(ntcp::FastOpenKeyLease::for_lifetime(0, Default::default(), cfg.tcp.connection.timebase, false).unwrap()));
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    let budget = o.endpoint.buffer_bytes();
    o.apply_socket_config(&cfg).unwrap();
    let a = listener(&mut o, 8080);
    (set(&mut o, a, 2).unwrap(), o.execute(a, Op::Listen(8)).unwrap(), assert_eq!(o.endpoint.buffer_bytes(), budget + o.endpoint.fast_open_key_registry_usage().1));
    (syn(&mut o, 8080, 40000), assert_eq!(response(&mut o), None), o.execute(a, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 8)).unwrap(), syn(&mut o, 8080, 40001), set(&mut o, a, 3).unwrap());
    let old = response(&mut o).unwrap();
    (syn(&mut o, 8080, 40002), assert_ne!(old, response(&mut o).unwrap()), set(&mut o, a, 2).unwrap(), syn(&mut o, 8080, 40003), assert_eq!(response(&mut o), Some(old)));
    let b = listen_tfo(&mut o, 8081, 8, 8);
    (syn(&mut o, 8081, 40004), assert_ne!(response(&mut o).unwrap(), old), cfg.fast_open_cookie_policy = policy(2), o.apply_socket_config(&cfg).unwrap(), syn(&mut o, 8081, 40005), assert_eq!(response(&mut o), Some(old)));
    let (Handle::Listener(ha), Handle::Listener(hb)) = (o.sockets[&a].handle, o.sockets[&b].handle) else { panic!() };
    (o.endpoint.close_listener(ha).unwrap(), assert_eq!(set(&mut o, a, 9).unwrap_err(), EBADF));
    let mut buf = [0; 2048];
    while o.endpoint.poll_transmit(o.now(), &mut buf, 64).unwrap().packet.is_some() {}
    let retained = o.sockets[&a].fast_open_cookie_policy.clone();
    (o.endpoint.set_listener_fast_open_cookie_policy(hb, retained).unwrap(), syn(&mut o, 8081, 40006), assert_eq!((response(&mut o), set(&mut o, u64::MAX, 9).unwrap_err()), (Some(old), EBADF)));
    let active = listener(&mut o, 8082);
    o.sockets.get_mut(&active).unwrap().deferred_peer = Some("192.0.2.1:80".parse().unwrap());
    (assert_eq!(set(&mut o, active, 9).unwrap_err(), EINVAL), o.sockets.get_mut(&active).unwrap().deferred_peer = None);
    assert!(o.execute(active, Op::Connect("192.0.2.1:80".parse().unwrap())).unwrap_err() == EINPROGRESS && set(&mut o, active, 9).unwrap_err() == EINVAL && o.sockets[&active].fast_open_cookie_policy.is_none());
}

#[test]
fn unmanaged_hmac_lifetime_entropy_and_explicit_lease() {
    for local in ["192.168.0.1", "2001:db8::2"] {
        let local: IpAddr = local.parse().unwrap();
        let cfg = cfg_tfo(local, FastOpenCookiePolicy::HmacSha256, false, 1_000_000);
        let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
        (o.fast_open_entropy = Some(VecDeque::from([Ok([7; 32])])), o.initialize_socket_config(&cfg).unwrap());
        let id = listen_tfo(&mut o, 8080, 16, 24);
        let cookie = ex(&mut o, id, 0, 40000, None, false).unwrap();
        for (port, now) in [(40001, 999_999), (40002, 1_000_000), (40003, 1_999_999)] { ex(&mut o, id, now, port, Some(cookie), true); }
        (o.test_now = Some(2_000_000), o.apply_socket_config(&cfg).unwrap());
        let fresh = ex(&mut o, id, 2_000_000, 40004, Some(cookie), false).unwrap();
        (assert!(fresh != cookie && o.fast_open_keys.is_none() && o.fast_open_entropy.as_ref().unwrap().is_empty()), ex(&mut o, id, 2_000_000, 40005, Some(fresh), true));
    }
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let cfg = cfg_tfo(local, FastOpenCookiePolicy::HmacSha256, false, 100);
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    let id = listen_tfo(&mut o, 8080, 16, 24);
    let (cookie, live) = native_exchange(&mut o, id, 40000, None, false);
    let cookie = cookie.unwrap();
    (o.fast_open_entropy, o.test_now) = (Some(VecDeque::from([Err(EIO), Ok([7; 32])])), Some(1));
    assert!(o.apply_socket_config(&cfg) == Err(EIO) && !o.fast_open_configured && o.endpoint.state(live) == Ok(State::Established));
    (ex(&mut o, id, 1, 40001, Some(cookie), true), o.apply_socket_config(&cfg).unwrap());
    let fresh = ex(&mut o, id, 1, 40002, Some(cookie), false).unwrap();
    (ex(&mut o, id, 1, 40003, Some(fresh), true), assert!(o.endpoint.write(live, b"still live") == Ok(10) && o.fast_open_entropy.as_ref().unwrap().is_empty()));

    let mut cfg = SocketConfig::new("test", local, 128 << 20);
    cfg.fast_open_key_lease = Some(lease(0, 50, 100));
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    o.fast_open_entropy = Some(VecDeque::new());
    (assert!(cfg.validate().is_err() && o.apply_socket_config(&cfg) == Err(EINVAL)), cfg.fast_open_managed_keys = Some(false), assert!(!cfg.fast_open_keys_managed().unwrap()), o.apply_socket_config(&cfg).unwrap());
    let id = listen_tfo(&mut o, 8080, 16, 24);
    let (cookie, live) = native_exchange(&mut o, id, 40000, None, false);
    let cookie = cookie.unwrap();
    assert!(ex(&mut o, id, 49, 40001, Some(cookie), true).is_some() && (ex(&mut o, id, 50, 40002, Some(cookie), true), ex(&mut o, id, 100, 40003, Some(cookie), false)) == (None, None) && o.endpoint.state(live) == Ok(State::Established) && o.fast_open_entropy.as_ref().unwrap().is_empty());
}

#[test]
fn automatic_rotation_exhaustion_and_entropy_failures_preserve_live_flows() {
    let policies = [FastOpenCookiePolicy::HmacSha256, #[cfg(feature = "tfo-linux-cookie")] policy(99)];
    for local in ["192.168.0.1", "2001:db8::2"] {
        let local: IpAddr = local.parse().unwrap();
        for selected in &policies {
            let mut cfg = cfg_tfo(local, selected.clone(), true, 100);
            (cfg.tcp.max_connections, cfg.tcp.connection.timestamps) = (16, false);
            let open = |budget: usize| {
                let mut c = cfg.clone();
                c.tcp.max_buffer_bytes = budget;
                let mut o = make_owner(local, 42, c.tcp.clone(), 0);
                (o.fast_open_entropy = Some(VecDeque::from([Ok([1; 32]), Ok([2; 32]), Ok([3; 32])])), o.apply_socket_config(&c).unwrap());
                let id = listen_tfo(&mut o, 8080, 16, 16);
                let (cookie, live) = native_exchange(&mut o, id, 40000, None, false);
                assert!(cookie.is_some());
                // Give both runs the same exact first segment lists, then fill the ordinary budget.
                let room = o.endpoint.buffer_room();
                o.endpoint.set_embedding_charge(room);
                o.endpoint.write_shared(live, ntcp_io::Payload::from_vec(vec![1]), false, false, None).unwrap();
                o.endpoint.set_embedding_charge(0);
                (o, live)
            };
            let probe = open(usize::MAX / 4).0;
            let budget = probe.endpoint.buffer_bytes() + probe.endpoint.reserve_bytes();
            let (mut o, live) = open(budget);
            let usage = o.endpoint.fast_open_key_registry_usage();
            (o.test_now = Some(100), assert_eq!((o.rotate_fast_open_keys(100), o.fast_open_keys.as_ref().unwrap().last_error, o.fast_open_keys.as_ref().unwrap().next_rotation), (Err(ENOMEM), Some(ENOMEM), 200)));
            (o.test_now = Some(200), assert_eq!(o.rotate_fast_open_keys(200), Err(ENOMEM)));
            assert!(o.endpoint.write(live, b"still live") == Err(ntcp::Error::WouldBlock.into()) && o.endpoint.state(live) == Ok(State::Established) && o.endpoint.fast_open_key_registry_usage() == usage && o.endpoint.buffer_bytes() <= budget);
            #[cfg(feature = "tfo-linux-cookie")]
            {
                let fresh = listener(&mut o, 8081);
                assert!(set(&mut o, fresh, 55).unwrap_err() == ENOMEM && o.sockets[&fresh].fast_open_cookie_policy.is_none());
                if let FastOpenCookiePolicy::LinuxSipHash24(_) = cfg.fast_open_cookie_policy { set(&mut o, fresh, 1).unwrap(); assert_eq!(o.endpoint.fast_open_key_registry_usage(), usage); }
            }
            assert!(o.fast_open_entropy.as_ref().unwrap().is_empty());
        }
    }
    for selected in policies {
        let local: IpAddr = "192.168.0.1".parse().unwrap();
        let cfg = cfg_tfo(local, selected, true, 100);
        let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
        (o.fast_open_entropy = Some(VecDeque::from([Ok([1; 32]), Ok([2; 32]), Err(EIO), Err(EAGAIN), Ok([3; 32])])), o.apply_socket_config(&cfg).unwrap());
        let id = listen_tfo(&mut o, 8080, 16, 24);
        let (old, live) = native_exchange(&mut o, id, 40000, None, false);
        let old = old.unwrap();
        (ex(&mut o, id, 0, 40001, Some(old), true), o.apply_socket_config(&cfg).unwrap(), o.test_now = Some(100), o.rotate_fast_open_keys(100).unwrap());
        let fresh = ex(&mut o, id, 100, 40002, None, false).unwrap();
        (assert_ne!(fresh, old), ex(&mut o, id, 100, 40003, Some(old), true), ex(&mut o, id, 100, 40004, Some(fresh), true), o.test_now = Some(200));
        assert_eq!((o.rotate_fast_open_keys(200), o.fast_open_keys.as_ref().unwrap().last_error, ex(&mut o, id, 200, 40005, Some(old), false), ex(&mut o, id, 200, 40006, Some(fresh), true)), (Err(EIO), Some(EIO), None, None));
        o.test_now = Some(300);
        assert_eq!((o.rotate_fast_open_keys(300), ex(&mut o, id, 300, 40007, Some(fresh), false), o.endpoint.write(live, b"still live")), (Err(EAGAIN), None, Ok(10)));
        (o.test_now = Some(400), o.rotate_fast_open_keys(400).unwrap(), o.endpoint.poll_transmit(400, &mut [0; 2048], 64).unwrap());
        let newest = ex(&mut o, id, 400, 40008, None, false).unwrap();
        (ex(&mut o, id, 400, 40009, Some(newest), true), assert!(o.fast_open_keys.as_ref().unwrap().last_error.is_none() && o.fast_open_entropy.as_ref().unwrap().is_empty()));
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
        let local: IpAddr = local.parse().unwrap();
        let cfg = SocketConfig::new("test", local, 128 << 20).tcp;
        let mut r = make_owner(local, 42, cfg.clone(), 0);
        let rid = listener(&mut r, 8080);
        (set(&mut r, rid, 7).unwrap(), r.execute(rid, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 16)).unwrap(), r.execute(rid, Op::Listen(24)).unwrap());
        let cookie = ex(&mut r, rid, 0, 39999, None, false).unwrap();
        for (staged, length) in [(false, 2), (false, 3), (true, 2), (true, 3)] {
            let mut o = make_owner(local, 42, cfg.clone(), 0);
            let bind_reuse = |o: &mut Owner| { let id = o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64; (o.execute(id, Op::Set(SOL_SOCKET, SO_REUSEADDR, 1)).unwrap(), o.execute(id, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap(), set_short(o, id, 7).unwrap(), o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 16)).unwrap()); id };
            let id = bind_reuse(&mut o);
            assert_eq!(o.endpoint.fast_open_key_registry_usage().0, 2);
            if staged { (o.test_now = Some(50), set_short(&mut o, id, 7).unwrap(), assert_eq!(o.sockets[&id].fast_open_key_lease.unwrap().accept_until, 100)); }
            else { (o.execute(id, Op::Listen(24)).unwrap(), ex(&mut o, id, 0, 39999, Some(cookie), true)); }
            o.test_now = Some(100);
            for byte in 8..8 + length - 1 { set_short(&mut o, id, byte).unwrap(); }
            (o.test_now = Some(101), set_short(&mut o, id, 7).unwrap());
            let usage = o.endpoint.fast_open_key_registry_usage();
            if staged { (o.execute(id, Op::Listen(24)).unwrap(), assert_eq!(o.endpoint.fast_open_key_registry_usage(), usage)); }
            (assert_eq!(ex(&mut o, id, 101, 40000, Some(cookie), false), None), set_short(&mut o, id, 11).unwrap());
            let fresh = ex(&mut o, id, 101, 40001, Some(cookie), false).unwrap();
            (ex(&mut o, id, 101, 40002, Some(fresh), true), assert_eq!(ex(&mut o, id, 201, 40003, Some(fresh), false), None), o.execute(id, Op::Close).unwrap(), o.endpoint.poll_transmit(201, &mut [0; 2048], 64).unwrap());
            let id = bind_reuse(&mut o);
            (o.execute(id, Op::Listen(24)).unwrap(), assert_eq!(ex(&mut o, id, 201, 40004, Some(cookie), false), None));
        }
    }
}

#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn socket_rotation_keeps_held_synack_and_budget_unchanged() {
    let local: IpAddr = "192.168.0.1".parse().unwrap();
    let mut o = make_owner(local, 42, SocketConfig::new("test", local, 128 << 20).tcp, 0);
    let (id, mut buf) = (listener(&mut o, 8080), [0; 2048]);
    (set(&mut o, id, 1).unwrap(), o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 8)).unwrap(), o.execute(id, Op::Listen(8)).unwrap(), o.endpoint.enable_output_reservations().unwrap(), syn(&mut o, 8080, 40000));
    let (out, attempt) = o.endpoint.poll_reserved_transmit(0, &mut buf, 64).unwrap();
    let (tx, (budget, reg)) = (out.packet.unwrap(), (o.endpoint.buffer_bytes(), o.endpoint.fast_open_key_registry_usage().1));
    let orig = buf[..tx.len].to_vec();
    (set(&mut o, id, 2).unwrap(), assert!(o.endpoint.buffer_bytes() - o.endpoint.fast_open_key_registry_usage().1 == budget - reg && o.endpoint.reject_unsubmitted(attempt.unwrap()).unwrap()));
    let (out, retry) = o.endpoint.poll_reserved_transmit_for(0, tx.connection.unwrap(), &mut buf, 64).unwrap();
    let tx = out.packet.unwrap();
    let (first, next) = (wire::parse(tx.ip, &orig).unwrap(), wire::parse(tx.ip, &buf[..tx.len]).unwrap());
    (assert!((first.header, first.options, first.payload) == (next.header, next.options, next.payload) && o.endpoint.accept_transmit(0, retry.unwrap()).unwrap()), syn(&mut o, 8080, 40001));
    let (out, attempt) = o.endpoint.poll_reserved_transmit(0, &mut buf, 64).unwrap();
    let tx = out.packet.unwrap();
    assert!(wire::parse(tx.ip, &buf[..tx.len]).unwrap().options.fast_open != first.options.fast_open && o.endpoint.accept_transmit(0, attempt.unwrap()).unwrap());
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
fn owners_in_sequence_keep_the_configured_deadlines() {
    let (local, mut clock, l): (IpAddr, _, _) = ("192.168.0.1".parse().unwrap(), ntcp_clock::TransportClock::new().unwrap(), lease(10, 50, 100));
    let (boot_id, mut cfg) = (clock.characterization().boot_id, SocketConfig::new("test", local, 128 << 20));
    (clock.sample().unwrap(), cfg.fast_open_cookie_policy = policy(7), cfg.fast_open_key_lease = Some(l), cfg.fast_open_key_boot_id = Some(boot_id));
    let start = |now| { cfg.check_fast_open_leases(boot_id, now).unwrap(); let mut o = make_owner(local, 42, cfg.tcp.clone(), now); o.apply_socket_config(&cfg).unwrap(); let id = listen_tfo(&mut o, 8080, 16, 24); (o, id) };
    let (mut first, id) = start(10);
    let cookie = ex(&mut first, id, 10, 40000, None, false).unwrap();
    drop(first);
    let (mut second, id) = start(40);
    (second.test_now = Some(49), second.apply_socket_config(&cfg).unwrap(), ex(&mut second, id, 49, 40001, Some(cookie), true));
    (assert_eq!((ex(&mut second, id, 49, 40007, None, false), ex(&mut second, id, 50, 40002, None, false)), (Some(cookie), None)), ex(&mut second, id, 50, 40008, Some(cookie), true), drop(second));
    let (mut third, id) = start(60);
    (assert_eq!(ex(&mut third, id, 60, 40003, Some(cookie), true), None), set(&mut third, id, 7).unwrap());
    assert_eq!((third.sockets[&id].fast_open_key_lease, ex(&mut third, id, 60, 40004, None, false)), (Some(l), None));
    (ex(&mut third, id, 99, 40005, Some(cookie), true), third.test_now = Some(100), third.apply_socket_config(&cfg).unwrap());
    assert!(ex(&mut third, id, 100, 40006, Some(cookie), false).is_none() && cfg.check_fast_open_leases(boot_id, 100).is_err());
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
    let mut cfg = SocketConfig::new("test", local, 128 << 20);
    (cfg.fast_open_cookie_policy, cfg.fast_open_key_lease, cfg.fast_open_keys) = (policy(1), Some(lease(0, 200, 200)), vec![
        crate::ConfiguredFastOpenKey { key: LinuxSipHash24Key::new([2; 16]), lease: lease(0, 50, 100) },
        crate::ConfiguredFastOpenKey { key: LinuxSipHash24Key::new([3; 16]), lease: lease(150, 300, 300) },
    ]);
    let mut o = make_owner(local, 42, cfg.tcp.clone(), 0);
    o.apply_socket_config(&cfg).unwrap();
    let (key, id, usage) = (|b| Op::SetFastOpenKey(LinuxSipHash24Key::new([b; 16])), listener(&mut o, 8080), o.endpoint.fast_open_key_registry_usage());
    assert!(o.execute(id, key(9)).unwrap_err() == EINVAL && o.endpoint.fast_open_key_registry_usage() == usage && o.sockets[&id].fast_open_cookie_policy.is_none());
    (o.execute(id, key(1)).unwrap(), assert_eq!(o.sockets[&id].fast_open_key_lease, Some(lease(0, 200, 200))), o.test_now = Some(20), o.execute(id, key(2)).unwrap(), assert_eq!(o.sockets[&id].fast_open_key_lease, Some(lease(0, 50, 100))));
    (o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 16)).unwrap(), o.execute(id, Op::Listen(24)).unwrap());
    let cookie = ex(&mut o, id, 20, 40000, None, false).unwrap();
    (assert_eq!((o.execute(id, key(9)).unwrap_err(), o.execute(id, key(3)).unwrap_err()), (EINVAL, EINVAL)), ex(&mut o, id, 20, 40001, Some(cookie), true), o.test_now = Some(150), o.execute(id, key(3)).unwrap());
    assert!(o.sockets[&id].fast_open_key_lease == Some(lease(150, 300, 300)) && ex(&mut o, id, 150, 40002, Some(cookie), false).unwrap() != cookie);
    (cfg.fast_open_managed_keys, cfg.fast_open_key_lease, o.fast_open_entropy) = (Some(true), None, Some(VecDeque::from([Ok([7; 32])])));
    (o.apply_socket_config(&cfg).unwrap(), assert_eq!(o.execute(id, key(1)).unwrap_err(), EINVAL), o.execute(id, key(3)).unwrap());
}
