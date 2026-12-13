use super::*;
use crate::wire::FastOpenCookie;

fn peer(key: u8) -> (Endpoint, ActiveOpenOptions) { tfo_endpoint(key, 1460, false, 1, false) }
fn lt(us: u64) -> FastOpenCookieLifetime { FastOpenCookieLifetime::from_micros(us).unwrap() }
fn lease(not_before: u64, issue_until: u64, accept_until: u64) -> FastOpenKeyLease { FastOpenKeyLease { not_before, issue_until, accept_until, units_per_second: 1_000_000 } }
fn hkey(b: u8) -> FastOpenServerKey { FastOpenServerKey::HmacSha256([b; 32]) }
#[cfg(feature = "tfo-linux-cookie")] fn lpol(b: u8) -> FastOpenCookiePolicy { FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([b; 16])) }
#[cfg(feature = "tfo-linux-cookie")] fn lkey(b: u8) -> FastOpenServerKey { FastOpenServerKey::LinuxSipHash24(LinuxSipHash24Key::new([b; 16])) }
fn policies() -> Vec<FastOpenCookiePolicy> { vec![FastOpenCookiePolicy::HmacSha256, #[cfg(feature = "tfo-linux-cookie")] lpol(7)] }
fn skey(p: &FastOpenCookiePolicy, b: u8) -> FastOpenServerKey { match p { FastOpenCookiePolicy::HmacSha256 => hkey(b), #[cfg(feature = "tfo-linux-cookie")] FastOpenCookiePolicy::LinuxSipHash24(_) => lkey(b) } }
fn set_pol(s: &mut Endpoint, l: ListenerId, scoped: bool, p: FastOpenCookiePolicy) { if scoped { s.set_listener_fast_open_cookie_policy(l, Some(p)).unwrap(); } else { s.set_fast_open_cookie_policy(p); } }
fn install(s: &mut Endpoint, l: ListenerId, scoped: bool, now: u64, k: FastOpenServerKey, ls: FastOpenKeyLease, rot: bool) {
    if scoped { s.install_listener_fast_open_key(now, l, k, ls, rot).unwrap(); } else { s.install_fast_open_key(now, k, ls, rot).unwrap(); }
}
fn srv(v6: bool, scale: u64, limit: usize) -> (Endpoint, ListenerId, SocketAddr) {
    let ((mut s, _), (_, r)) = (tfo_endpoint(2, 1460, false, scale, false), addresses(v6, 40000));
    let l = tfo_listener(&mut s, r, limit); (s, l, r)
}
fn learn(b: &mut Endpoint, l: ListenerId, v6: bool, now: u64, port: u16) -> (Endpoint, FastOpenCookie) {
    let ((mut a, _), (local, remote)) = (peer(1), addresses(v6, port));
    let (id, n) = a.connect_fast_open(now, local, remote, b"cold").unwrap();
    xfer(&mut a, b, now, now); let reply = xfer(b, &mut a, now, now); xfer(&mut a, b, now, now);
    let child = b.accept(l).unwrap();
    assert_eq!((n, a.state(id), b.state(child)), (0, Ok(State::Established), Ok(State::Established)));
    (a, parse(&reply).options.fast_open.unwrap())
}
fn open_client(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, local: SocketAddr, remote: SocketAddr, now: u64, c: Option<FastOpenCookie>, early: bool) -> Option<FastOpenCookie> {
    let (id, n) = a.connect_fast_open_with_server_cookie(now, local, remote, b"early", ActiveOpenOptions::from(&ConnectionConfig::default()), c).unwrap();
    let syn = xfer(a, b, now, now); let reply = packet(b, now); let r = parse(&reply);
    assert_eq!((n, r.header.acknowledgment), (5, parse(&syn).header.sequence.wrapping_add(if early { 6 } else { 1 })));
    let child = if early { Some(b.accept(l).unwrap()) } else { assert!(b.accept(l).is_err()); None };
    deliver(a, now, &reply); xfer(a, b, now, now);
    let child = child.unwrap_or_else(|| b.accept(l).unwrap()); read_eq(b, child, b"early");
    assert_eq!((a.state(id), b.state(child), a.transport_info(id).unwrap().syn_data_acked), (Ok(State::Established), Ok(State::Established), early));
    r.options.fast_open
}
fn open_to(s: &mut Endpoint, l: ListenerId, v6: bool, now: u64, port: u16, remote: SocketAddr, c: FastOpenCookie, early: bool) -> Option<FastOpenCookie> { open_client(&mut peer(1).0, s, l, addresses(v6, port).0, remote, now, Some(c), early) }
fn open(s: &mut Endpoint, l: ListenerId, v6: bool, now: u64, port: u16, c: FastOpenCookie, early: bool) -> Option<FastOpenCookie> { open_to(s, l, v6, now, port, addresses(v6, port).1, c, early) }
fn send_early_from(key: u8, s: &mut Endpoint, v6: bool, port: u16, remote: SocketAddr, now: u64, c: FastOpenCookie) -> Endpoint {
    let (mut ep, opts) = peer(key);
    ep.connect_fast_open_with_server_cookie(now, addresses(v6, port).0, remote, b"early", opts, Some(c)).unwrap();
    xfer(&mut ep, s, now, now); ep
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//# To gradually invalidate cookies over time, the server can implement key rotation to generate and verify cookies using multiple keys. This approach is useful for large-scale servers to retain Fast Open rolling key updates. We do not specify a particular mechanism because the implementation is server specific.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for cookie expiration is detailed in the "Security Considerations" section (Section 5). This can be done by either periodically changing the server key used to generate cookies or including a timestamp when generating the cookie.
//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Actual IPv4/IPv6 endpoints repeatedly reuse credentials before expiry, reject expired SYN data at admission and complete ordinary TCP byte delivery with fresh-cookie learning or no-cookie fallback. HMAC keeps current/previous epochs; LinuxSipHash24 keeps raw bytes under finite key leases. Raw epoch-independent codec vectors are not server acceptance evidence. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The rest of the connection proceeds like a normal TCP connection. The client can repeat many Fast Open operations once it acquires a cookie (until the cookie is expired by the server).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Server-selected HMAC/SipHash authenticate addresses; admission now enforces finite HMAC epochs and LinuxSipHash24 key leases, and protected services independently bypass cookies. Raw Linux epoch-independent validation preserves bytes and is not server admission. The full imported property set remains TODO: T6 now supplies release actual-path measurements with source/executable provenance, scoped admission/issuance counts, raw rounds and observer controls in integration/rfc_host/check_mac_cost.py; HMAC overlap remains substantial and the complete relative-cost assessment awaits independent review/T23 disposition. External raw keys keep their original boot-named leases across restarts; only that assessment remains.
//# The server is in charge of cookie generation and authentication. The cookie SHOULD be a MAC tag with the following properties. We use "SHOULD" because, in some cases, the cookie may be trivially generated as discussed in Section 7.3.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid, i.e., it has not expired and the cookie authenticates the client IP address.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
//= type=test
//= reason=Real request/SYN-ACK exchanges issue usable cookies only within issuance deadlines; finite HMAC epochs and LinuxSipHash24 leases govern admission independently of raw epoch-independent encoding. T6 now measures actual release SYN/SYN-ACK admission/issuance and remaining processing in integration/rfc_host/check_mac_cost.py, retaining raw rounds, multiplicities, source/executable provenance and observer controls; HMAC overlap remains substantial and full relative-cost assessment awaits independent review/T23 disposition. External raw keys keep their original boot-named leases across restarts; the whole clause remains TODO only for that assessment.
//# 2. The server responds with a SYN-ACK based on the procedures in the "Server Cookie Handling" section (Section 4.1.2).
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Repeated Fast Open, manual key revocation, finite HMAC epochs and LinuxSipHash24 key leases are exercised through actual endpoints in both IP families. Admission checks issue/accept deadlines without timer service; expired and invalid credentials complete ordinary TCP, fresh keys teach usable replacements, and same-key reinstalls cannot renew expired leases in the endpoint authority across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux epoch-independent codec tests are not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# Once the client obtains the cookie from the target server, it can perform subsequent TFO connections until the cookie is expired by the server.
#[test]
fn timed_credentials_enforce_issue_accept_retirement_and_no_renewal_in_both_timebases() {
    for (v6, scale, scoped) in [(false, 1, false), (true, 1000, true), (false, 1000, true), (true, 1, false)] {
        let (u, dur) = (1_000_000 * scale, lt(1_000_000));
        for pol in policies() {
            let (mut s, l, _) = srv(v6, scale, 4); let tb = s.config.connection.timebase;
            if scoped { s.set_listener_fast_open_cookie_lifetime(l, dur).unwrap(); } else { s.set_fast_open_cookie_lifetime(dur); }
            let mk = |t| FastOpenKeyLease::for_lifetime(t, dur, tb, true).unwrap();
            install(&mut s, l, scoped, 0, skey(&pol, 7), mk(0), false);
            let (_, old) = learn(&mut s, l, v6, 0, 40000);
            open(&mut s, l, v6, u - 1, 40001, old, true); assert_eq!(open(&mut s, l, v6, u, 40002, old, true), None);
            install(&mut s, l, scoped, u, skey(&pol, 8), mk(u), true);
            let fresh = open(&mut s, l, v6, u, 40003, old, true).unwrap_or_else(|| learn(&mut s, l, v6, u, 40004).1);
            assert_ne!(old, fresh); open(&mut s, l, v6, u + 1, 40005, fresh, true);
            assert_eq!(open(&mut s, l, v6, u + 1, 40006, cookie(&[0x55; 8]), false), Some(fresh));
            open(&mut s, l, v6, 2 * u - 1, 40007, old, true);
            assert_eq!((open(&mut s, l, v6, 2 * u, 40008, old, false), open(&mut s, l, v6, 3 * u, 40009, fresh, false)), (None, None));
            install(&mut s, l, scoped, 3 * u, skey(&pol, 8), mk(3 * u), false); assert_eq!(open(&mut s, l, v6, 3 * u, 40010, fresh, false), None);
            install(&mut s, l, scoped, 3 * u, skey(&pol, 9), mk(3 * u), false);
            let repl = open(&mut s, l, v6, 3 * u, 40011, fresh, false).unwrap(); open(&mut s, l, v6, 3 * u, 40012, repl, true);
        }
    }
}

#[test]
fn default_leases_inheritance_and_policy_round_trips() {
    let lf = crate::fast_open::LIFETIME_US;
    for v6 in [false, true] {
        let (mut s, l, _) = srv(v6, 1, 4); let (_, old) = learn(&mut s, l, v6, lf - 1, 40000);
        open(&mut s, l, v6, 2 * lf - 1, 40001, old, true);
        let fresh = open(&mut s, l, v6, 2 * lf, 40002, old, false).unwrap(); open(&mut s, l, v6, 2 * lf + 1, 40003, fresh, true);
    }
    for pol in policies() {
        let (mut s, l, _) = srv(false, 1, 4); s.install_fast_open_key(0, skey(&pol, 7), lease(0, 50, 100), false).unwrap();
        let (_, c) = learn(&mut s, l, false, 0, 40000); s.set_fast_open_cookie_lifetime(lt(100));
        for (p, t, port, early) in [(None, 50, 40001, true), (Some(pol.clone()), 50, 40002, true), (None, 100, 40003, false), (Some(pol), 100, 40004, false)] {
            if port != 40001 { s.set_listener_fast_open_cookie_policy(l, p).unwrap(); }
            assert_eq!(open(&mut s, l, false, t, port, c, early), None);
        }
    }
    let (mut s, l, _) = srv(false, 1, 4); let (_, old) = learn(&mut s, l, false, lf / 2, 40000); let now = 3 * lf / 4;
    s.install_fast_open_key(now, hkey(7), FastOpenKeyLease::for_lifetime(now, Default::default(), Default::default(), true).unwrap(), true).unwrap();
    let fresh = open(&mut s, l, false, lf, 40001, old, true).unwrap(); open(&mut s, l, false, 2 * lf - 1, 40002, old, true);
    assert_eq!(open(&mut s, l, false, 2 * lf, 40003, old, false), None); open(&mut s, l, false, 2 * lf, 40004, fresh, true);
    #[cfg(feature = "tfo-linux-cookie")]
    {
        let (mut s, l, _) = srv(true, 1, 4); s.set_fast_open_cookie_policy(lpol(7));
        let (_, c) = learn(&mut s, l, true, 0, 40000); open(&mut s, l, true, lf - 1, 40001, c, true); open(&mut s, l, true, lf, 40002, c, false);
        for (v6, scoped, explicit, sw, td, tr) in [(false, false, false, 50, false, false), (false, true, true, 50, true, false), (true, false, true, 100, false, true), (true, true, false, 100, true, true)] {
            let ((mut s, l, _), dur) = (srv(v6, 1, 4), lt(100)); s.set_fast_open_cookie_lifetime(dur);
            if explicit { install(&mut s, l, scoped, 0, lkey(7), lease(0, 50, 100), false); } else { set_pol(&mut s, l, scoped, lpol(7)); }
            let (_, c) = learn(&mut s, l, v6, 0, 40000); open(&mut s, l, v6, sw, 40001, c, sw < 100);
            let later = FastOpenKeyLease::for_lifetime(sw, dur, Default::default(), true).unwrap();
            if td { install(&mut s, l, scoped, sw, hkey(2), later, sw == 100); } else { set_pol(&mut s, l, scoped, FastOpenCookiePolicy::HmacSha256); }
            if tr { install(&mut s, l, scoped, sw, lkey(7), later, false); } else { set_pol(&mut s, l, scoped, lpol(7)); }
            if sw < 100 { assert_eq!(open(&mut s, l, v6, 50, 40002, cookie(&[0x55; 8]), false), (!explicit).then_some(c)); open(&mut s, l, v6, 99, 40003, c, true); }
            assert_eq!(open(&mut s, l, v6, 100, 40004, c, false), None);
            install(&mut s, l, scoped, 101, lkey(8), FastOpenKeyLease::for_lifetime(101, dur, Default::default(), true).unwrap(), false);
            let fresh = open(&mut s, l, v6, 101, 40005, c, false).unwrap(); assert_ne!(fresh, c); open(&mut s, l, v6, 101, 40006, fresh, true);
        }
        let (mut s, l, _) = srv(false, 1, 4); s.install_fast_open_key(0, hkey(7), lease(0, 10, 20), false).unwrap();
        let (_, c) = learn(&mut s, l, false, 0, 40000); s.install_fast_open_key(1, lkey(8), lease(1, 30, 40), true).unwrap();
        s.set_fast_open_hmac_key([7; 32]); open(&mut s, l, false, 1, 40001, c, true); s.set_fast_open_hmac_key([9; 32]);
        let fresh = open(&mut s, l, false, 2, 40002, c, false).unwrap(); open(&mut s, l, false, 2, 40003, fresh, true);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for cookie expiration is detailed in the "Security Considerations" section (Section 5). This can be done by either periodically changing the server key used to generate cookies or including a timestamp when generating the cookie.
#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn credential_authority_rejects_arbitrary_key_cycles_on_actual_traffic() {
    for (v6, scoped, len, timed) in [(false, false, 2u8, false), (true, true, 3, true), (false, true, 3, false), (true, false, 2, true)] {
        let ((mut s, l, _), dur) = (srv(v6, 1, 4), lt(100)); s.set_fast_open_cookie_lifetime(dur);
        let ls = |t| FastOpenKeyLease::for_lifetime(t, dur, Default::default(), false).unwrap();
        install(&mut s, l, scoped, 0, lkey(7), ls(0), false); let (_, c) = learn(&mut s, l, v6, 0, 40000);
        open(&mut s, l, v6, 99, 40001, c, true);
        for b in 8..8 + len - 1 { install(&mut s, l, scoped, 100, lkey(b), ls(100), false); set_pol(&mut s, l, scoped, FastOpenCookiePolicy::HmacSha256); }
        open(&mut s, l, v6, 101, 40002, c, false);
        if timed { install(&mut s, l, scoped, 101, lkey(7), ls(101), false); } else { set_pol(&mut s, l, scoped, lpol(7)); }
        let usage = s.fast_open_key_registry_usage();
        assert_eq!((open(&mut s, l, v6, 101, 40003, c, false), s.fast_open_key_registry_usage()), (None, usage));
        install(&mut s, l, scoped, 101, lkey(11), ls(101), false); let fresh = open(&mut s, l, v6, 101, 40004, c, false).unwrap();
        open(&mut s, l, v6, 200, 40005, fresh, true); assert_eq!(open(&mut s, l, v6, 201, 40006, fresh, false), None);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for cookie expiration is detailed in the "Security Considerations" section (Section 5). This can be done by either periodically changing the server key used to generate cookies or including a timestamp when generating the cookie.
#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn credential_authority_survives_distinct_default_clear_close_and_cross_listener_reuse() {
    for v6 in [false, true] {
        let (mut s, mut l, remote) = srv(v6, 1, 4);
        s.set_fast_open_cookie_lifetime(lt(100)); s.set_listener_fast_open_cookie_policy(l, Some(lpol(7))).unwrap();
        let (_, c) = learn(&mut s, l, v6, 0, 40000); open(&mut s, l, v6, 99, 40001, c, true);
        assert_eq!(open(&mut s, l, v6, 100, 40002, c, false), None);
        s.set_listener_fast_open_cookie_policy(l, None).unwrap(); s.set_listener_fast_open_cookie_policy(l, Some(lpol(7))).unwrap();
        let usage = s.fast_open_key_registry_usage();
        assert_eq!(open(&mut s, l, v6, 101, 40003, c, false), None);
        s.close_listener(l).unwrap(); drain(&mut s, 101); l = tfo_listener(&mut s, remote, 4);
        s.set_listener_fast_open_cookie_policy(l, Some(lpol(7))).unwrap();
        let other_r = SocketAddr::new(remote.ip(), remote.port() + 1); let other = tfo_listener(&mut s, other_r, 4);
        s.set_listener_fast_open_cookie_policy(other, Some(lpol(7))).unwrap();
        assert_eq!((open(&mut s, l, v6, 101, 40004, c, false), open_to(&mut s, other, v6, 101, 40005, other_r, c, false)), (None, None));
        s.clear_fast_open_client_cache(); assert_eq!(s.fast_open_key_registry_usage(), usage);
        s.set_listener_fast_open_cookie_policy(other, Some(lpol(8))).unwrap();
        let fresh = open_to(&mut s, other, v6, 101, 40006, other_r, c, false).unwrap();
        open_to(&mut s, other, v6, 200, 40007, other_r, fresh, true); assert_eq!(open_to(&mut s, other, v6, 201, 40008, other_r, fresh, false), None);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid, i.e., it has not expired and the cookie authenticates the client IP address.
#[test]
fn global_credential_tightening_reaches_all_listener_selections_and_preserves_children() {
    for v6 in [false, true] {
        for pol in policies() {
            let ((mut s, l, remote), ls, key) = (srv(v6, 1, 4), lease(0, 100, 100), skey(&pol, 7));
            s.install_fast_open_key(0, key.clone(), ls, false).unwrap();
            let (_, c) = learn(&mut s, l, v6, 0, 40000);
            let other_r = SocketAddr::new(remote.ip(), remote.port() + 1); let other = tfo_listener(&mut s, other_r, 4);
            s.install_listener_fast_open_key(0, other, key.clone(), ls, false).unwrap();
            open_to(&mut s, other, v6, 49, 40001, other_r, c, true);
            let mut hc = send_early_from(1, &mut s, v6, 40010, remote, 49, c);
            s.enable_output_reservations().unwrap();
            let ((held, _, tok), usage) = (res_poll(&mut s, 49, None), s.fast_open_key_registry_usage());
            s.install_fast_open_key(50, key, lease(0, 50, 50), false).unwrap();
            assert!(s.accept_transmit(50, tok).unwrap()); let child = s.accept(l).unwrap();
            assert_eq!(s.read(child, &mut [0; 5]), Ok(5)); deliver(&mut hc, 50, &held); xfer(&mut hc, &mut s, 50, 50);
            assert_eq!((s.state(child), open(&mut s, l, v6, 50, 40002, c, false), open_to(&mut s, other, v6, 50, 40003, other_r, c, false), s.fast_open_key_registry_usage()),
                (Ok(State::Established), None, None, usage));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for cookie expiration is detailed in the "Security Considerations" section (Section 5). This can be done by either periodically changing the server key used to generate cookies or including a timestamp when generating the cookie.
#[test]
fn hmac_long_cycles_keep_original_epoch_mapping_across_listeners() {
    for v6 in [false, true] {
        let (mut s, l, remote) = srv(v6, 1, 4);
        s.set_fast_open_cookie_lifetime(lt(100)); s.try_set_fast_open_hmac_key([7; 32]).unwrap();
        let (_, c) = learn(&mut s, l, v6, 0, 40000); open(&mut s, l, v6, 199, 40001, c, true);
        s.try_set_fast_open_hmac_key([8; 32]).unwrap();
        #[cfg(feature = "tfo-linux-cookie")] s.set_fast_open_cookie_policy(lpol(8));
        s.try_set_fast_open_hmac_key([9; 32]).unwrap(); s.set_fast_open_cookie_lifetime(lt(10_000));
        s.try_set_fast_open_hmac_key([7; 32]).unwrap(); s.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256);
        let usage = s.fast_open_key_registry_usage();
        let fresh = open(&mut s, l, v6, 200, 40002, c, false).unwrap();
        assert_eq!(fresh, crate::fast_open::issue(&[7; 32], remote.ip(), addresses(v6, 40000).0.ip(), 2));
        s.set_listener_fast_open_cookie_policy(l, Some(FastOpenCookiePolicy::HmacSha256)).unwrap();
        open(&mut s, l, v6, 399, 40003, fresh, true); open(&mut s, l, v6, 400, 40004, fresh, false);
        assert_eq!(s.fast_open_key_registry_usage(), usage);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid, i.e., it has not expired and the cookie authenticates the client IP address.
#[test]
fn bounded_registry_legacy_failure_blocks_explicit_listeners_and_preserves_tcp_progress() {
    for v6 in [false, true] {
        let ((mut s, l, remote), ls) = (srv(v6, 1, 4), lease(0, 100, 100));
        s.install_fast_open_key(0, hkey(7), ls, false).unwrap(); s.set_listener_fast_open_cookie_lifetime(l, Default::default()).unwrap();
        let ((_, c), usage) = (learn(&mut s, l, v6, 0, 40000), s.fast_open_key_registry_usage());
        s.set_max_buffer_bytes(s.buffer_bytes()); assert_eq!(s.try_set_fast_open_hmac_key([8; 32]), Err(Error::NoMemory.into()));
        s.set_max_buffer_bytes(usize::MAX); open(&mut s, l, v6, 49, 40001, c, true);
        s.set_max_buffer_bytes(s.buffer_bytes()); s.set_fast_open_hmac_key([8; 32]); s.set_max_buffer_bytes(usize::MAX);
        assert_eq!((s.fast_open_cookie_error(), s.fast_open_hmac_key_error(), s.listener_fast_open_cookie_error(l).unwrap(), open(&mut s, l, v6, 50, 40002, c, false)),
            (Some(Error::NoMemory), Some(Error::NoMemory), Some(Error::NoMemory), None));
        s.install_fast_open_key(50, hkey(2), ls, false).unwrap();
        let def_c = crate::fast_open::issue(&[2; 32], remote.ip(), addresses(v6, 40000).0.ip(), 0);
        assert_eq!(open(&mut s, l, v6, 50, 40003, def_c, false), None);
        s.set_listener_fast_open_cookie_policy(l, None).unwrap(); open(&mut s, l, v6, 50, 40004, def_c, true);
        assert_eq!(s.fast_open_key_registry_usage(), usage);
        #[cfg(feature = "tfo-linux-cookie")] {
            s.set_max_buffer_bytes(s.buffer_bytes()); s.set_fast_open_cookie_policy(lpol(9)); s.set_max_buffer_bytes(usize::MAX);
            assert_eq!((s.fast_open_cookie_error(), open(&mut s, l, v6, 51, 40005, def_c, false)), (Some(Error::NoMemory), None));
        }
    }
}

#[test]
fn timed_key_validation_and_reserved_rotation_checks() {
    let dfl = FastOpenCookieLifetime::default();
    assert!(FastOpenCookieLifetime::from_micros(0).is_err() && FastOpenCookieLifetime::from_micros(u64::MAX).is_err()
        && FastOpenKeyLease::for_lifetime(0, dfl, CallerTimebase { units_per_second: 0, ..Default::default() }, true).is_err());
    for units in [1_000_000u64, 1_000_000_000] {
        let tb = CallerTimebase { units_per_second: units, ..Default::default() };
        assert!(FastOpenKeyLease::for_lifetime(u64::MAX, dfl, tb, false).is_err());
        let mut cfg = EndpointConfig::default(); (cfg.connection.timestamps, cfg.connection.timebase) = (false, tb);
        let (mut ep, valid) = (make_endpoint(cfg, 2, 10), FastOpenKeyLease::for_lifetime(10, dfl, tb, true).unwrap());
        for bad in [FastOpenKeyLease { units_per_second: 123, ..valid }, FastOpenKeyLease { not_before: 11, ..valid },
            FastOpenKeyLease { issue_until: 10, ..valid }, FastOpenKeyLease { accept_until: valid.issue_until - 1, ..valid }] {
            assert!(ep.install_fast_open_key(10, hkey(7), bad, false).is_err());
        }
        assert_eq!(ep.install_fast_open_key(9, hkey(7), valid, false), Err(Error::TimeWentBackwards.into()));
        ep.install_fast_open_key(10, hkey(7), valid, false).unwrap(); ep.install_fast_open_key(11, hkey(8), valid, true).unwrap();
        assert!(ep.install_fast_open_key(11, hkey(7), valid, true).is_err());
    }
    for pol in policies() {
        let (mut s, l, remote) = srv(false, 1, 1); s.install_fast_open_key(0, skey(&pol, 7), lease(0, 10, 20), false).unwrap();
        let (_, old) = learn(&mut s, l, false, 0, 40000);
        let mut c = send_early_from(1, &mut s, false, 40001, remote, 0, old);
        s.enable_output_reservations().unwrap(); let (orig, _, att) = res_poll(&mut s, 0, None);
        s.install_fast_open_key(1, skey(&pol, 8), lease(1, 30, 40), true).unwrap();
        assert!(s.accept_transmit(20, att).unwrap()); let child = s.accept(l).unwrap();
        assert_eq!(s.read(child, &mut [0; 5]), Ok(5)); deliver(&mut c, 20, &orig); xfer(&mut c, &mut s, 20, 20);
        assert!(open(&mut s, l, false, 20, 40002, old, false).is_some());
        let (linux, (mut b, l, _)) = (!matches!(pol, FastOpenCookiePolicy::HmacSha256), srv(false, 1, 2));
        b.set_fast_open_cookie_policy(pol); let (_, old) = learn(&mut b, l, false, 0, 40000);
        if !linux { b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); }
        b.set_fast_open_hmac_key([9; 32]);
        if linux { open(&mut b, l, false, 0, 40001, old, true); } else { b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::RequireCookie).unwrap(); }
        b.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256); assert_ne!(learn(&mut b, l, false, 0, 40002).1, old);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
//= type=test
//# The cookie is a MAC tag generated by the server and is opaque to the client; the client simply caches the cookie and passes it back on subsequent SYN packets to open new connections.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//# 4. A server may encode other information in the cookie and accept more than one valid cookie per client at any given time. But this is server-implementation dependent and transparent to the client.
#[test]
fn issued_cookies_are_opaque_for_learned_and_supplied_clients_and_adjacent_epochs() {
    let lf = crate::fast_open::LIFETIME_US;
    for (v6, pol) in [false, true].into_iter().flat_map(|v6| policies().into_iter().map(move |p| (v6, p))) {
        let (mut b, l, _) = srv(v6, 1, 4); b.set_fast_open_cookie_lifetime(lt(2 * lf)); b.set_fast_open_cookie_policy(pol.clone());
        let ((old_c, prev), (cur_c, curr), now) = (learn(&mut b, l, v6, lf - 10, 40000), learn(&mut b, l, v6, lf + 10, 40001), lf + 12345);
        if matches!(pol, FastOpenCookiePolicy::HmacSha256) { assert_ne!(prev, curr); }
        for (i, (mut learned, c)) in [(old_c, prev), (cur_c, curr)].into_iter().enumerate() {
            for supplied in [false, true] {
                let ((local, remote), (mut explicit, _)) = (addresses(v6, 41000 + (i * 2 + usize::from(supplied)) as u16), peer(3));
                let ep = if supplied { &mut explicit } else { assert!(has_cookie(&learned, now, local, remote)); &mut learned };
                open_client(ep, &mut b, l, local, remote, now, supplied.then_some(c), true);
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
//= type=test
//# The server can expire the cookie at any time to enhance security.
#[test]
fn arbitrary_revocation_rejects_both_hmac_epochs_and_linux_keys_on_new_requests() {
    let lf = crate::fast_open::LIFETIME_US;
    for (v6, pol) in [false, true].into_iter().flat_map(|v6| policies().into_iter().map(move |p| (v6, p))) {
        for scoped in [false, true] {
            let (mut b, l, remote) = srv(v6, 1, 4); b.set_fast_open_cookie_lifetime(lt(2 * lf)); set_pol(&mut b, l, scoped, pol.clone());
            let ((mut prev_c, prev), (mut cur_c, curr)) = (learn(&mut b, l, v6, lf - 10, 40000), learn(&mut b, l, v6, lf + 10, 40001));
            let (now, (peer_addr, a_rem)) = (lf + 12345, addresses(v6, 40002));
            b.connect_fast_open(now, SocketAddr::new(a_rem.ip(), 42000), peer_addr, &[]).unwrap();
            let out = packet(&mut b, now); deliver(&mut b, now, &cache_reply(&out, 940, Some(&[91; 8]))); packet(&mut b, now);
            b.try_set_fast_open_hmac_key([9; 32]).unwrap();
            #[cfg(feature = "tfo-linux-cookie")]
            if matches!(pol, FastOpenCookiePolicy::LinuxSipHash24(_)) {
                if scoped { b.set_listener_fast_open_cookie_policy(l, Some(lpol(9))).unwrap(); } else { b.try_set_fast_open_cookie_policy(lpol(9)).unwrap(); }
            }
            let f1 = open_client(&mut prev_c, &mut b, l, addresses(v6, 41000).0, remote, now, Some(prev), false).unwrap();
            let f2 = open_client(&mut cur_c, &mut b, l, addresses(v6, 41001).0, remote, now, Some(curr), false).unwrap();
            assert!(f1 == f2 && f1 != curr); b.set_fast_open_hmac_key([9; 32]); open(&mut b, l, v6, now, 41002, f1, true);
            let n = b.connect_fast_open(now, SocketAddr::new(a_rem.ip(), 42001), peer_addr, &[0; 1000]).unwrap().1;
            assert_eq!((n, parse(&packet(&mut b, now)).options.fast_open), (900, Some(cookie(&[91; 8]))));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
//= type=test
//# The server can expire the cookie at any time to enhance security.
#[test]
fn hmac_revocation_preserves_snapshotted_responses_children_and_quota() {
    for (v6, scoped) in [(false, false), (true, true)] {
        let (mut b, l, remote) = srv(v6, 1, 1);
        if scoped { b.set_listener_fast_open_cookie_policy(l, Some(FastOpenCookiePolicy::HmacSha256)).unwrap(); }
        let (_, old) = learn(&mut b, l, v6, 0, 40000);
        let mut a = send_early_from(1, &mut b, v6, 40001, remote, 0, old);
        b.enable_output_reservations().unwrap(); b.try_set_fast_open_hmac_key([9; 32]).unwrap();
        let (first, child, tok) = res_poll(&mut b, 0, None); let child = child.unwrap();
        assert_eq!(parse(&first).options.fast_open, Some(old));
        b.try_set_fast_open_hmac_key([10; 32]).unwrap();
        assert!(b.accept(l) == Ok(child) && b.reject_unsubmitted(tok).unwrap());
        let (held, _, retry) = res_poll(&mut b, 0, Some(child));
        assert!(b.accept_transmit(0, retry).unwrap() && b.read(child, &mut [0; 5]) == Ok(5));
        send_early_from(3, &mut b, v6, 40002, remote, 0, old);
        let fresh = parse(&packet(&mut b, 0)).options.fast_open.unwrap(); assert_ne!(fresh, old);
        send_early_from(4, &mut b, v6, 40003, remote, 0, fresh); packet(&mut b, 0); assert!(b.accept(l).is_err());
        deliver(&mut a, 0, &held); xfer(&mut a, &mut b, 0, 0); open(&mut b, l, v6, 0, 40004, fresh, true);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
//= type=test
//# 3. If the SYN-ACK has a Fast Open option with a cookie, the client replaces the cookie and other information as described in the "Client Cookie Handling" section (Section 4.1.3). Otherwise, if the SYN-ACK is first seen and not a (spurious) retransmission, the client MAY remove the server information from the cookie cache. If the SYN-ACK is a spurious retransmission, the client does nothing to the cookie cache for the reasons below.
#[test]
fn spurious_synacks_cannot_revert_parallel_cookie_mss_or_extend_lifetimes() {
    for (v6, neg) in [(false, false), (true, true)] {
        let ((mut a, opts), (local, remote)) = (peer(1), addresses(v6, 40000));
        a.connect_fast_open(0, local, remote, &[]).unwrap(); let old_syn = packet(&mut a, 0);
        let initial = cache_reply(&old_syn, 1460, Some(&[1; 8])); deliver(&mut a, 10, &initial); drain(&mut a, 10);
        a.connect_fast_open(20, addresses(v6, 40001).0, remote, &[]).unwrap();
        let syn = packet(&mut a, 20); deliver(&mut a, 30, &cache_reply(&syn, 940, Some(&[2; 8]))); drain(&mut a, 30);
        if neg {
            let (id, _) = a.connect_fast_open(40, addresses(v6, 40002).0, remote, b"rejected").unwrap();
            let syn = packet(&mut a, 40); deliver(&mut a, 50, &cache_reply_ack(&syn, 940, None, Some(0))); drain(&mut a, 50);
            assert_eq!(a.state(id), Ok(State::Established));
        }
        for r in [initial, cache_reply(&old_syn, 700, Some(&[3; 16])), cache_reply(&old_syn, 600, None), cache_reply(&old_syn, 500, Some(&[])), cache_reply(&old_syn, 400, Some(&[4; 3]))] {
            deliver(&mut a, 100, &r); drain(&mut a, 100);
        }
        let (n, exp, mss_exp) = (a.connect_fast_open(101, addresses(v6, 40003).0, remote, &[7; 1000]).unwrap().1, 30 + crate::fast_open::LIFETIME_US, if neg { 50 } else { 30 } + crate::fast_open::LIFETIME_US);
        assert_eq!((n, parse(&packet(&mut a, 101)).options.fast_open, has_cookie(&a, exp - 1, local, remote), has_cookie(&a, exp, local, remote),
            a.connect_fast_open_with_server_cookie(mss_exp, addresses(v6, 40004).0, remote, &[8; 1000], opts, Some(cookie(&[2; 8]))).unwrap().1),
            (900, Some(cookie(&[2; 8])), true, false, 1000));
    }
}
