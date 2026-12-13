use super::*;
use crate::wire::FastOpenCookie;

fn peer(key: u8) -> (Endpoint, ActiveOpenOptions) {
    tfo_endpoint(key, 1460, false, 1, false)
}

fn policies() -> Vec<FastOpenCookiePolicy> {
    vec![
        FastOpenCookiePolicy::HmacSha256,
        #[cfg(feature = "tfo-linux-cookie")]
        FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([7; 16])),
    ]
}

fn server_key(policy: &FastOpenCookiePolicy, byte: u8) -> FastOpenServerKey {
    match policy {
        FastOpenCookiePolicy::HmacSha256 => FastOpenServerKey::HmacSha256([byte; 32]),
        #[cfg(feature = "tfo-linux-cookie")]
        FastOpenCookiePolicy::LinuxSipHash24(_) => {
            FastOpenServerKey::LinuxSipHash24(LinuxSipHash24Key::new([byte; 16]))
        }
    }
}

fn set_policy(s: &mut Endpoint, listener: ListenerId, scoped: bool, policy: FastOpenCookiePolicy) {
    if scoped {
        s.set_listener_fast_open_cookie_policy(listener, Some(policy)).unwrap();
    } else {
        s.set_fast_open_cookie_policy(policy);
    }
}

fn timed_install(
    s: &mut Endpoint,
    listener: ListenerId,
    scoped: bool,
    now: u64,
    key: FastOpenServerKey,
    lease: FastOpenKeyLease,
    rotate: bool,
) {
    if scoped {
        s.install_listener_fast_open_key(now, listener, key, lease, rotate).unwrap();
    } else {
        s.install_fast_open_key(now, key, lease, rotate).unwrap();
    }
}

fn learn(b: &mut Endpoint, listener: ListenerId, v6: bool, now: u64, port: u16) -> (Endpoint, FastOpenCookie) {
    let (mut a, _) = peer(1);
    let (local, remote) = addresses(v6, port);
    let (id, n) = a.connect_fast_open(now, local, remote, b"cold").unwrap();
    assert_eq!(n, 0);
    deliver(b, now, &packet(&mut a, now));
    let reply = packet(b, now);
    let cookie = parse(&reply).options.fast_open.unwrap();
    deliver(&mut a, now, &reply);
    deliver(b, now, &packet(&mut a, now));
    let child = b.accept(listener).unwrap();
    assert_eq!((a.state(id), b.state(child)), (Ok(State::Established), Ok(State::Established)));
    (a, cookie)
}

fn open_client(
    a: &mut Endpoint,
    b: &mut Endpoint,
    listener: ListenerId,
    local: SocketAddr,
    remote: SocketAddr,
    now: u64,
    cookie: Option<FastOpenCookie>,
    early: bool,
) -> Option<FastOpenCookie> {
    let opts = ActiveOpenOptions::from(&ConnectionConfig::default());
    let (id, n) = a.connect_fast_open_with_server_cookie(now, local, remote, b"early", opts, cookie).unwrap();
    assert_eq!(n, 5);
    let syn = packet(a, now);
    let seq = parse(&syn).header.sequence;
    deliver(b, now, &syn);
    let reply = packet(b, now);
    let r = parse(&reply);
    assert_eq!(r.header.acknowledgment, seq.wrapping_add(if early { 6 } else { 1 }));
    let resp = r.options.fast_open;
    let child = if early {
        Some(b.accept(listener).unwrap())
    } else {
        assert!(b.accept(listener).is_err());
        None
    };
    deliver(a, now, &reply);
    deliver(b, now, &packet(a, now));
    let child = child.unwrap_or_else(|| b.accept(listener).unwrap());
    let mut data = [0; 5];
    assert_eq!(b.read(child, &mut data), Ok(5));
    assert_eq!(&data, b"early");
    assert_eq!((a.state(id), b.state(child)), (Ok(State::Established), Ok(State::Established)));
    assert_eq!(a.transport_info(id).unwrap().syn_data_acked, early);
    resp
}

fn lifecycle_open_to(
    s: &mut Endpoint,
    l: ListenerId,
    v6: bool,
    now: u64,
    port: u16,
    remote: SocketAddr,
    cookie: FastOpenCookie,
    early: bool,
) -> Option<FastOpenCookie> {
    let (mut c, _) = peer(1);
    let (local, _) = addresses(v6, port);
    open_client(&mut c, s, l, local, remote, now, Some(cookie), early)
}

fn lifecycle_open(
    s: &mut Endpoint,
    l: ListenerId,
    v6: bool,
    now: u64,
    port: u16,
    cookie: FastOpenCookie,
    early: bool,
) -> Option<FastOpenCookie> {
    let (_, remote) = addresses(v6, port);
    lifecycle_open_to(s, l, v6, now, port, remote, cookie, early)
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
        let units = 1_000_000 * scale;
        for policy in policies() {
            let (mut s, _) = tfo_endpoint(2, 1460, false, scale, false);
            let tb = s.config.connection.timebase;
            let (_, remote) = addresses(v6, 40000);
            let listener = tfo_listener(&mut s, remote, 4);
            let dur = FastOpenCookieLifetime::from_micros(1_000_000).unwrap();
            if scoped {
                s.set_listener_fast_open_cookie_lifetime(listener, dur).unwrap();
            } else {
                s.set_fast_open_cookie_lifetime(dur);
            }
            let lease = FastOpenKeyLease::for_lifetime(0, dur, tb, true).unwrap();
            timed_install(&mut s, listener, scoped, 0, server_key(&policy, 7), lease, false);
            let (_, old) = learn(&mut s, listener, v6, 0, 40000);
            lifecycle_open(&mut s, listener, v6, units - 1, 40001, old, true);
            assert_eq!(lifecycle_open(&mut s, listener, v6, units, 40002, old, true), None);
            let next = FastOpenKeyLease::for_lifetime(units, dur, tb, true).unwrap();
            timed_install(&mut s, listener, scoped, units, server_key(&policy, 8), next, true);
            let fresh = lifecycle_open(&mut s, listener, v6, units, 40003, old, true)
                .unwrap_or_else(|| learn(&mut s, listener, v6, units, 40004).1);
            assert_ne!(old, fresh);
            lifecycle_open(&mut s, listener, v6, units + 1, 40005, fresh, true);
            let bad = FastOpenCookie::new(&[0x55; 8]).unwrap();
            assert_eq!(lifecycle_open(&mut s, listener, v6, units + 1, 40006, bad, false), Some(fresh));
            lifecycle_open(&mut s, listener, v6, 2 * units - 1, 40007, old, true);
            assert_eq!(lifecycle_open(&mut s, listener, v6, 2 * units, 40008, old, false), None);
            assert_eq!(lifecycle_open(&mut s, listener, v6, 3 * units, 40009, fresh, false), None);
            // Same-key reinstall with later deadlines cannot revive expired key.
            let later = FastOpenKeyLease::for_lifetime(3 * units, dur, tb, true).unwrap();
            timed_install(&mut s, listener, scoped, 3 * units, server_key(&policy, 8), later, false);
            assert_eq!(lifecycle_open(&mut s, listener, v6, 3 * units, 40010, fresh, false), None);
            timed_install(&mut s, listener, scoped, 3 * units, server_key(&policy, 9), later, false);
            let repl = lifecycle_open(&mut s, listener, v6, 3 * units, 40011, fresh, false).unwrap();
            lifecycle_open(&mut s, listener, v6, 3 * units, 40012, repl, true);
        }
    }
}

#[test]
fn default_leases_inheritance_and_policy_round_trips() {
    let lifetime = crate::fast_open::LIFETIME_US;
    // HMAC current + previous epochs & constructor rotation.
    for v6 in [false, true] {
        let (mut s, _) = peer(2);
        let (_, remote) = addresses(v6, 40000);
        let l = tfo_listener(&mut s, remote, 4);
        let (_, old) = learn(&mut s, l, v6, lifetime - 1, 40000);
        lifecycle_open(&mut s, l, v6, 2 * lifetime - 1, 40001, old, true);
        let fresh = lifecycle_open(&mut s, l, v6, 2 * lifetime, 40002, old, false).unwrap();
        lifecycle_open(&mut s, l, v6, 2 * lifetime + 1, 40003, fresh, true);
    }
    // Inherited override preserves deadlines.
    for policy in policies() {
        let (mut s, _) = peer(2);
        let (_, remote) = addresses(false, 40000);
        let l = tfo_listener(&mut s, remote, 4);
        let lease = FastOpenKeyLease { not_before: 0, issue_until: 50, accept_until: 100, units_per_second: 1_000_000 };
        s.install_fast_open_key(0, server_key(&policy, 7), lease, false).unwrap();
        let (_, cookie) = learn(&mut s, l, false, 0, 40000);
        s.set_fast_open_cookie_lifetime(FastOpenCookieLifetime::from_micros(100).unwrap());
        assert_eq!(lifecycle_open(&mut s, l, false, 50, 40001, cookie, true), None);
        s.set_listener_fast_open_cookie_policy(l, Some(policy.clone())).unwrap();
        assert_eq!(lifecycle_open(&mut s, l, false, 50, 40002, cookie, true), None);
        s.set_listener_fast_open_cookie_policy(l, None).unwrap();
        assert_eq!(lifecycle_open(&mut s, l, false, 100, 40003, cookie, false), None);
        s.set_listener_fast_open_cookie_policy(l, Some(policy)).unwrap();
        assert_eq!(lifecycle_open(&mut s, l, false, 100, 40004, cookie, false), None);
    }
    // Constructor HMAC rotation keeps current+previous epochs until 2*lifetime.
    let (mut s, _) = peer(2);
    let (_, remote) = addresses(false, 40000);
    let l = tfo_listener(&mut s, remote, 4);
    let (_, old) = learn(&mut s, l, false, lifetime / 2, 40000);
    let now = 3 * lifetime / 4;
    let lease = FastOpenKeyLease::for_lifetime(now, Default::default(), Default::default(), true).unwrap();
    s.install_fast_open_key(now, FastOpenServerKey::HmacSha256([7; 32]), lease, true).unwrap();
    let fresh = lifecycle_open(&mut s, l, false, lifetime, 40001, old, true).unwrap();
    lifecycle_open(&mut s, l, false, 2 * lifetime - 1, 40002, old, true);
    assert_eq!(lifecycle_open(&mut s, l, false, 2 * lifetime, 40003, old, false), None);
    lifecycle_open(&mut s, l, false, 2 * lifetime, 40004, fresh, true);

    // Linux default lease & policy round trips (orthogonal cases instead of 64-way Cartesian product).
    #[cfg(feature = "tfo-linux-cookie")]
    {
        let (mut s, _) = peer(2);
        s.set_fast_open_cookie_policy(FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([7; 16])));
        let l = tfo_listener(&mut s, addresses(true, 40000).1, 4);
        let (_, c) = learn(&mut s, l, true, 0, 40000);
        lifecycle_open(&mut s, l, true, lifetime - 1, 40001, c, true);
        lifecycle_open(&mut s, l, true, lifetime, 40002, c, false);

        // HMAC & Linux policy round trips preserve expired leases & original epoch durations.
        for (v6, scoped, explicit, switch_at, timed_dep, timed_ret) in [
            (false, false, false, 50, false, false),
            (false, true, true, 50, true, false),
            (true, false, true, 100, false, true),
            (true, true, false, 100, true, true),
        ] {
            let (mut s, _) = peer(2);
            let l = tfo_listener(&mut s, addresses(v6, 40000).1, 4);
            let dur = FastOpenCookieLifetime::from_micros(100).unwrap();
            s.set_fast_open_cookie_lifetime(dur);
            let raw = FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([7; 16]));
            if explicit {
                let lease = FastOpenKeyLease { not_before: 0, issue_until: 50, accept_until: 100, units_per_second: 1_000_000 };
                timed_install(&mut s, l, scoped, 0, server_key(&raw, 7), lease, false);
            } else {
                set_policy(&mut s, l, scoped, raw.clone());
            }
            let (_, cookie) = learn(&mut s, l, v6, 0, 40000);
            lifecycle_open(&mut s, l, v6, switch_at, 40001, cookie, switch_at < 100);
            let later = FastOpenKeyLease::for_lifetime(switch_at, dur, Default::default(), true).unwrap();
            if timed_dep {
                timed_install(&mut s, l, scoped, switch_at, FastOpenServerKey::HmacSha256([2; 32]), later, switch_at == 100);
            } else {
                set_policy(&mut s, l, scoped, FastOpenCookiePolicy::HmacSha256);
            }
            if timed_ret {
                timed_install(&mut s, l, scoped, switch_at, server_key(&raw, 7), later, false);
            } else {
                set_policy(&mut s, l, scoped, raw);
            }
            if switch_at < 100 {
                let bad = FastOpenCookie::new(&[0x55; 8]).unwrap();
                assert_eq!(lifecycle_open(&mut s, l, v6, 50, 40002, bad, false), (!explicit).then_some(cookie));
                lifecycle_open(&mut s, l, v6, 99, 40003, cookie, true);
            }
            assert_eq!(lifecycle_open(&mut s, l, v6, 100, 40004, cookie, false), None);
            timed_install(&mut s, l, scoped, 101, FastOpenServerKey::LinuxSipHash24(LinuxSipHash24Key::new([8; 16])),
                FastOpenKeyLease::for_lifetime(101, dur, Default::default(), true).unwrap(), false);
            let fresh = lifecycle_open(&mut s, l, v6, 101, 40005, cookie, false).unwrap();
            assert_ne!(fresh, cookie);
            lifecycle_open(&mut s, l, v6, 101, 40006, fresh, true);
        }
        // HMAC policy round trip keeps expired lease & retiring-under-Linux idempotence.
        let (mut s, _) = peer(2);
        let l = tfo_listener(&mut s, addresses(false, 40000).1, 4);
        let lease = FastOpenKeyLease { not_before: 0, issue_until: 10, accept_until: 20, units_per_second: 1_000_000 };
        s.install_fast_open_key(0, FastOpenServerKey::HmacSha256([7; 32]), lease, false).unwrap();
        let (_, c) = learn(&mut s, l, false, 0, 40000);
        s.install_fast_open_key(1, FastOpenServerKey::LinuxSipHash24(LinuxSipHash24Key::new([8; 16])),
            FastOpenKeyLease { not_before: 1, issue_until: 30, accept_until: 40, ..lease }, true).unwrap();
        s.set_fast_open_hmac_key([7; 32]);
        lifecycle_open(&mut s, l, false, 1, 40001, c, true);
        s.set_fast_open_hmac_key([9; 32]);
        let fresh = lifecycle_open(&mut s, l, false, 2, 40002, c, false).unwrap();
        lifecycle_open(&mut s, l, false, 2, 40003, fresh, true);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# 5. The cookie expires after a certain amount of time. The reason for cookie expiration is detailed in the "Security Considerations" section (Section 5). This can be done by either periodically changing the server key used to generate cookies or including a timestamp when generating the cookie.
#[cfg(feature = "tfo-linux-cookie")]
#[test]
fn credential_authority_rejects_arbitrary_key_cycles_on_actual_traffic() {
    for (v6, scoped, length, timed) in [
        (false, false, 2u8, false),
        (true, true, 3, true),
        (false, true, 3, false),
        (true, false, 2, true),
    ] {
        let (mut s, _) = peer(2);
        let dur = FastOpenCookieLifetime::from_micros(100).unwrap();
        s.set_fast_open_cookie_lifetime(dur);
        let l = tfo_listener(&mut s, addresses(v6, 40000).1, 4);
        let raw = |b| FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([b; 16]));
        let lease = |now| FastOpenKeyLease::for_lifetime(now, dur, Default::default(), false).unwrap();
        timed_install(&mut s, l, scoped, 0, server_key(&raw(7), 7), lease(0), false);
        let (_, cookie) = learn(&mut s, l, v6, 0, 40000);
        lifecycle_open(&mut s, l, v6, 99, 40001, cookie, true);
        for byte in 8..8 + length - 1 {
            timed_install(&mut s, l, scoped, 100, server_key(&raw(byte), byte), lease(100), false);
            set_policy(&mut s, l, scoped, FastOpenCookiePolicy::HmacSha256);
        }
        lifecycle_open(&mut s, l, v6, 101, 40002, cookie, false);
        if timed {
            timed_install(&mut s, l, scoped, 101, server_key(&raw(7), 7), lease(101), false);
        } else {
            set_policy(&mut s, l, scoped, raw(7));
        }
        let usage = s.fast_open_key_registry_usage();
        assert_eq!(lifecycle_open(&mut s, l, v6, 101, 40003, cookie, false), None);
        assert_eq!(s.fast_open_key_registry_usage(), usage);
        timed_install(&mut s, l, scoped, 101, server_key(&raw(11), 11), lease(101), false);
        let fresh = lifecycle_open(&mut s, l, v6, 101, 40004, cookie, false).unwrap();
        lifecycle_open(&mut s, l, v6, 200, 40005, fresh, true);
        assert_eq!(lifecycle_open(&mut s, l, v6, 201, 40006, fresh, false), None);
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
        let (mut s, _) = peer(2);
        s.set_fast_open_cookie_lifetime(FastOpenCookieLifetime::from_micros(100).unwrap());
        let (_, remote) = addresses(v6, 40000);
        let mut l = tfo_listener(&mut s, remote, 4);
        let raw = FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([7; 16]));
        s.set_listener_fast_open_cookie_policy(l, Some(raw.clone())).unwrap();
        let (_, cookie) = learn(&mut s, l, v6, 0, 40000);
        lifecycle_open(&mut s, l, v6, 99, 40001, cookie, true);
        assert_eq!(lifecycle_open(&mut s, l, v6, 100, 40002, cookie, false), None);
        s.set_listener_fast_open_cookie_policy(l, None).unwrap();
        s.set_listener_fast_open_cookie_policy(l, Some(raw.clone())).unwrap();
        assert_eq!(lifecycle_open(&mut s, l, v6, 101, 40003, cookie, false), None);
        let usage = s.fast_open_key_registry_usage();
        s.close_listener(l).unwrap();
        drain(&mut s, 101);
        l = tfo_listener(&mut s, remote, 4);
        s.set_listener_fast_open_cookie_policy(l, Some(raw.clone())).unwrap();
        assert_eq!(lifecycle_open(&mut s, l, v6, 101, 40004, cookie, false), None);
        let other_remote = SocketAddr::new(remote.ip(), remote.port() + 1);
        let other = tfo_listener(&mut s, other_remote, 4);
        s.set_listener_fast_open_cookie_policy(other, Some(raw)).unwrap();
        assert_eq!(lifecycle_open_to(&mut s, other, v6, 101, 40005, other_remote, cookie, false), None);
        s.clear_fast_open_client_cache();
        assert_eq!(s.fast_open_key_registry_usage(), usage);
        s.set_listener_fast_open_cookie_policy(other, Some(FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([8; 16])))).unwrap();
        let fresh = lifecycle_open_to(&mut s, other, v6, 101, 40006, other_remote, cookie, false).unwrap();
        lifecycle_open_to(&mut s, other, v6, 200, 40007, other_remote, fresh, true);
        assert_eq!(lifecycle_open_to(&mut s, other, v6, 201, 40008, other_remote, fresh, false), None);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
//= type=test
//= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
//# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid, i.e., it has not expired and the cookie authenticates the client IP address.
#[test]
fn global_credential_tightening_reaches_all_listener_selections_and_preserves_children() {
    for v6 in [false, true] {
        for policy in policies() {
            let (mut s, _) = peer(2);
            let (_, remote) = addresses(v6, 40000);
            let l = tfo_listener(&mut s, remote, 4);
            let lease = FastOpenKeyLease { not_before: 0, issue_until: 100, accept_until: 100, units_per_second: 1_000_000 };
            let key = server_key(&policy, 7);
            s.install_fast_open_key(0, key.clone(), lease, false).unwrap();
            let (_, cookie) = learn(&mut s, l, v6, 0, 40000);
            let other_remote = SocketAddr::new(remote.ip(), remote.port() + 1);
            let other = tfo_listener(&mut s, other_remote, 4);
            s.install_listener_fast_open_key(0, other, key.clone(), lease, false).unwrap();
            lifecycle_open_to(&mut s, other, v6, 49, 40001, other_remote, cookie, true);
            let (mut held_c, opts) = peer(1);
            let (local, _) = addresses(v6, 40010);
            held_c.connect_fast_open_with_server_cookie(49, local, remote, b"early", opts, Some(cookie)).unwrap();
            deliver(&mut s, 49, &packet(&mut held_c, 49));
            s.enable_output_reservations().unwrap();
            let mut held = [0; 2048];
            let (out, tok) = s.poll_reserved_transmit(49, &mut held, 64).unwrap();
            let tx = out.packet.unwrap();
            let snap = held[..tx.len].to_vec();
            let usage = s.fast_open_key_registry_usage();
            s.install_fast_open_key(50, key, FastOpenKeyLease { issue_until: 50, accept_until: 50, ..lease }, false).unwrap();
            assert!(s.accept_transmit(50, tok.unwrap()).unwrap());
            let child = s.accept(l).unwrap();
            assert_eq!(s.read(child, &mut [0; 5]), Ok(5));
            deliver(&mut held_c, 50, &(tx.ip, snap));
            deliver(&mut s, 50, &packet(&mut held_c, 50));
            assert_eq!(s.state(child), Ok(State::Established));
            assert_eq!(lifecycle_open(&mut s, l, v6, 50, 40002, cookie, false), None);
            assert_eq!(lifecycle_open_to(&mut s, other, v6, 50, 40003, other_remote, cookie, false), None);
            assert_eq!(s.fast_open_key_registry_usage(), usage);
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
        let (mut s, _) = peer(2);
        s.set_fast_open_cookie_lifetime(FastOpenCookieLifetime::from_micros(100).unwrap());
        s.try_set_fast_open_hmac_key([7; 32]).unwrap();
        let (_, remote) = addresses(v6, 40000);
        let l = tfo_listener(&mut s, remote, 4);
        let (_, cookie) = learn(&mut s, l, v6, 0, 40000);
        lifecycle_open(&mut s, l, v6, 199, 40001, cookie, true);
        s.try_set_fast_open_hmac_key([8; 32]).unwrap();
        #[cfg(feature = "tfo-linux-cookie")]
        s.set_fast_open_cookie_policy(FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([8; 16])));
        s.try_set_fast_open_hmac_key([9; 32]).unwrap();
        s.set_fast_open_cookie_lifetime(FastOpenCookieLifetime::from_micros(10_000).unwrap());
        s.try_set_fast_open_hmac_key([7; 32]).unwrap();
        s.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256);
        let usage = s.fast_open_key_registry_usage();
        let fresh = lifecycle_open(&mut s, l, v6, 200, 40002, cookie, false).unwrap();
        assert_eq!(fresh, crate::fast_open::issue(&[7; 32], remote.ip(), addresses(v6, 40000).0.ip(), 2));
        s.set_listener_fast_open_cookie_policy(l, Some(FastOpenCookiePolicy::HmacSha256)).unwrap();
        lifecycle_open(&mut s, l, v6, 399, 40003, fresh, true);
        lifecycle_open(&mut s, l, v6, 400, 40004, fresh, false);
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
        let (mut s, _) = peer(2);
        let lease = FastOpenKeyLease { not_before: 0, issue_until: 100, accept_until: 100, units_per_second: 1_000_000 };
        s.install_fast_open_key(0, FastOpenServerKey::HmacSha256([7; 32]), lease, false).unwrap();
        let (_, remote) = addresses(v6, 40000);
        let l = tfo_listener(&mut s, remote, 4);
        s.set_listener_fast_open_cookie_lifetime(l, Default::default()).unwrap();
        let (_, cookie) = learn(&mut s, l, v6, 0, 40000);
        let usage = s.fast_open_key_registry_usage();
        let pin = |s: &mut Endpoint| s.set_max_buffer_bytes(s.buffer_bytes());
        let unpin = |s: &mut Endpoint| s.set_max_buffer_bytes(usize::MAX);
        pin(&mut s);
        assert_eq!(s.try_set_fast_open_hmac_key([8; 32]), Err(Error::NoMemory.into()));
        unpin(&mut s);
        lifecycle_open(&mut s, l, v6, 49, 40001, cookie, true);
        pin(&mut s);
        s.set_fast_open_hmac_key([8; 32]);
        unpin(&mut s);
        assert_eq!(s.fast_open_cookie_error(), Some(Error::NoMemory));
        assert_eq!(s.fast_open_hmac_key_error(), Some(Error::NoMemory));
        assert_eq!(s.listener_fast_open_cookie_error(l).unwrap(), Some(Error::NoMemory));
        assert_eq!(lifecycle_open(&mut s, l, v6, 50, 40002, cookie, false), None);
        s.install_fast_open_key(50, FastOpenServerKey::HmacSha256([2; 32]), lease, false).unwrap();
        let def_cookie = crate::fast_open::issue(&[2; 32], remote.ip(), addresses(v6, 40000).0.ip(), 0);
        assert_eq!(lifecycle_open(&mut s, l, v6, 50, 40003, def_cookie, false), None);
        s.set_listener_fast_open_cookie_policy(l, None).unwrap();
        lifecycle_open(&mut s, l, v6, 50, 40004, def_cookie, true);
        assert_eq!(s.fast_open_key_registry_usage(), usage);
        #[cfg(feature = "tfo-linux-cookie")]
        {
            pin(&mut s);
            s.set_fast_open_cookie_policy(FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([9; 16])));
            unpin(&mut s);
            assert_eq!(s.fast_open_cookie_error(), Some(Error::NoMemory));
            assert_eq!(lifecycle_open(&mut s, l, v6, 51, 40005, def_cookie, false), None);
        }
    }
}

#[test]
fn timed_key_validation_and_reserved_rotation_checks() {
    assert!(FastOpenCookieLifetime::from_micros(0).is_err());
    assert!(FastOpenCookieLifetime::from_micros(u64::MAX).is_err());
    let lt = FastOpenCookieLifetime::default();
    assert!(FastOpenKeyLease::for_lifetime(0, lt, CallerTimebase { units_per_second: 0, ..Default::default() }, true).is_err());
    for units in [1_000_000u64, 1_000_000_000] {
        let tb = CallerTimebase { units_per_second: units, ..Default::default() };
        assert!(FastOpenKeyLease::for_lifetime(u64::MAX, lt, tb, false).is_err());
        let mut cfg = EndpointConfig::default();
        cfg.connection.timestamps = false;
        cfg.connection.timebase = tb;
        let mut ep = Endpoint::new(cfg, [2; 32], 10, |_| true).unwrap();
        let valid = FastOpenKeyLease::for_lifetime(10, lt, tb, true).unwrap();
        for bad in [
            FastOpenKeyLease { units_per_second: 123, ..valid },
            FastOpenKeyLease { not_before: 11, ..valid },
            FastOpenKeyLease { issue_until: 10, ..valid },
            FastOpenKeyLease { accept_until: valid.issue_until - 1, ..valid },
        ] {
            assert!(ep.install_fast_open_key(10, FastOpenServerKey::HmacSha256([7; 32]), bad, false).is_err());
        }
        assert_eq!(ep.install_fast_open_key(9, FastOpenServerKey::HmacSha256([7; 32]), valid, false), Err(EndpointError::Connection(Error::TimeWentBackwards)));
        ep.install_fast_open_key(10, FastOpenServerKey::HmacSha256([7; 32]), valid, false).unwrap();
        ep.install_fast_open_key(11, FastOpenServerKey::HmacSha256([8; 32]), valid, true).unwrap();
        assert!(ep.install_fast_open_key(11, FastOpenServerKey::HmacSha256([7; 32]), valid, true).is_err());
    }
    // Timed rotation preserves reserved SYN-ACK & deferred HMAC change while protected/Linux selected.
    for policy in policies() {
        let (mut s, _) = peer(2);
        let (_, remote) = addresses(false, 40000);
        let l = tfo_listener(&mut s, remote, 1);
        let lease = FastOpenKeyLease { not_before: 0, issue_until: 10, accept_until: 20, units_per_second: 1_000_000 };
        s.install_fast_open_key(0, server_key(&policy, 7), lease, false).unwrap();
        let (_, old) = learn(&mut s, l, false, 0, 40000);
        let (mut c, opts) = peer(1);
        let (local, _) = addresses(false, 40001);
        c.connect_fast_open_with_server_cookie(0, local, remote, b"early", opts, Some(old)).unwrap();
        deliver(&mut s, 0, &packet(&mut c, 0));
        s.enable_output_reservations().unwrap();
        let mut bytes = [0; 2048];
        let (out, att) = s.poll_reserved_transmit(0, &mut bytes, 64).unwrap();
        let tx = out.packet.unwrap();
        let orig = bytes[..tx.len].to_vec();
        s.install_fast_open_key(1, server_key(&policy, 8), FastOpenKeyLease { not_before: 1, issue_until: 30, accept_until: 40, ..lease }, true).unwrap();
        assert!(s.accept_transmit(20, att.unwrap()).unwrap());
        let child = s.accept(l).unwrap();
        assert_eq!(s.read(child, &mut [0; 5]), Ok(5));
        deliver(&mut c, 20, &(tx.ip, orig));
        deliver(&mut s, 20, &packet(&mut c, 20));
        assert!(lifecycle_open(&mut s, l, false, 20, 40002, old, false).is_some());
    }
    for policy in policies() {
        let linux = !matches!(policy, FastOpenCookiePolicy::HmacSha256);
        let (mut b, _) = peer(2);
        b.set_fast_open_cookie_policy(policy);
        let (_, remote) = addresses(false, 40000);
        let l = tfo_listener(&mut b, remote, 2);
        let (_, old) = learn(&mut b, l, false, 0, 40000);
        if !linux {
            b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        }
        b.set_fast_open_hmac_key([9; 32]);
        if linux {
            lifecycle_open(&mut b, l, false, 0, 40001, old, true);
        } else {
            b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::RequireCookie).unwrap();
        }
        b.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256);
        let (_, fresh) = learn(&mut b, l, false, 0, 40002);
        assert_ne!(fresh, old);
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
    let lifetime = crate::fast_open::LIFETIME_US;
    for v6 in [false, true] {
        for policy in policies() {
            let (mut b, _) = peer(2);
            b.set_fast_open_cookie_lifetime(FastOpenCookieLifetime::from_micros(2 * lifetime).unwrap());
            b.set_fast_open_cookie_policy(policy.clone());
            let (_, remote) = addresses(v6, 40000);
            let l = tfo_listener(&mut b, remote, 4);
            let (old_c, prev) = learn(&mut b, l, v6, lifetime - 10, 40000);
            let (cur_c, curr) = learn(&mut b, l, v6, lifetime + 10, 40001);
            if matches!(policy, FastOpenCookiePolicy::HmacSha256) {
                assert_ne!(prev, curr);
            }
            let now = lifetime + 12345;
            for (i, (mut learned, cookie)) in [(old_c, prev), (cur_c, curr)].into_iter().enumerate() {
                for supplied in [false, true] {
                    let (local, remote) = addresses(v6, 41000 + (i * 2 + usize::from(supplied)) as u16);
                    let (mut explicit, _) = peer(3);
                    let c = if supplied { &mut explicit } else { &mut learned };
                    if !supplied {
                        assert!(c.has_fast_open_cookie(now, local.ip(), remote.ip()).unwrap());
                    }
                    open_client(c, &mut b, l, local, remote, now, supplied.then_some(cookie), true);
                }
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
//= type=test
//# The server can expire the cookie at any time to enhance security.
#[test]
fn arbitrary_revocation_rejects_both_hmac_epochs_and_linux_keys_on_new_requests() {
    let lifetime = crate::fast_open::LIFETIME_US;
    for v6 in [false, true] {
        for policy in policies() {
            for scoped in [false, true] {
                let (mut b, _) = peer(2);
                b.set_fast_open_cookie_lifetime(FastOpenCookieLifetime::from_micros(2 * lifetime).unwrap());
                let (_, remote) = addresses(v6, 40000);
                let l = tfo_listener(&mut b, remote, 4);
                set_policy(&mut b, l, scoped, policy.clone());
                let (mut prev_c, prev) = learn(&mut b, l, v6, lifetime - 10, 40000);
                let (mut cur_c, curr) = learn(&mut b, l, v6, lifetime + 10, 40001);
                let now = lifetime + 12345;
                // Server's own active cache survives server key change.
                let (peer_addr, a_rem) = addresses(v6, 40002);
                let a_loc = SocketAddr::new(a_rem.ip(), 42000);
                b.connect_fast_open(now, a_loc, peer_addr, &[]).unwrap();
                let out = packet(&mut b, now);
                deliver(&mut b, now, &cache_reply(&out, 940, Some(&[91; 8])));
                packet(&mut b, now);
                b.try_set_fast_open_hmac_key([9; 32]).unwrap();
                #[cfg(feature = "tfo-linux-cookie")]
                if matches!(policy, FastOpenCookiePolicy::LinuxSipHash24(_)) {
                    let repl = FastOpenCookiePolicy::LinuxSipHash24(LinuxSipHash24Key::new([9; 16]));
                    if scoped {
                        b.set_listener_fast_open_cookie_policy(l, Some(repl)).unwrap();
                    } else {
                        b.try_set_fast_open_cookie_policy(repl).unwrap();
                    }
                }
                let f1 = open_client(&mut prev_c, &mut b, l, addresses(v6, 41000).0, remote, now, Some(prev), false).unwrap();
                let f2 = open_client(&mut cur_c, &mut b, l, addresses(v6, 41001).0, remote, now, Some(curr), false).unwrap();
                assert_eq!(f1, f2);
                assert_ne!(f1, curr);
                b.set_fast_open_hmac_key([9; 32]);
                lifecycle_open(&mut b, l, v6, now, 41002, f1, true);
                let (_, n) = b.connect_fast_open(now, SocketAddr::new(a_rem.ip(), 42001), peer_addr, &[0; 1000]).unwrap();
                assert_eq!(n, 900);
                assert_eq!(parse(&packet(&mut b, now)).options.fast_open, Some(FastOpenCookie::new(&[91; 8]).unwrap()));
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
//= type=test
//# The server can expire the cookie at any time to enhance security.
#[test]
fn hmac_revocation_preserves_snapshotted_responses_children_and_quota() {
    for (v6, scoped) in [(false, false), (true, true)] {
        let (mut b, _) = peer(2);
        let (_, remote) = addresses(v6, 40000);
        let l = tfo_listener(&mut b, remote, 1);
        if scoped {
            b.set_listener_fast_open_cookie_policy(l, Some(FastOpenCookiePolicy::HmacSha256)).unwrap();
        }
        let (_, old) = learn(&mut b, l, v6, 0, 40000);
        let (mut a, opts) = peer(1);
        a.connect_fast_open_with_server_cookie(0, addresses(v6, 40001).0, remote, b"early", opts, Some(old)).unwrap();
        deliver(&mut b, 0, &packet(&mut a, 0));
        b.enable_output_reservations().unwrap();
        b.try_set_fast_open_hmac_key([9; 32]).unwrap();
        let mut bytes = [0; 2048];
        let (out, tok) = b.poll_reserved_transmit(0, &mut bytes, 64).unwrap();
        let tx = out.packet.unwrap();
        let child = tx.connection.unwrap();
        let first = bytes[..tx.len].to_vec();
        assert_eq!(wire::parse(tx.ip, &first).unwrap().options.fast_open, Some(old));
        b.try_set_fast_open_hmac_key([10; 32]).unwrap();
        assert_eq!(b.accept(l), Ok(child));
        assert!(b.reject_unsubmitted(tok.unwrap()).unwrap());
        let (out, retry) = b.poll_reserved_transmit_for(0, child, &mut bytes, 64).unwrap();
        let tx = out.packet.unwrap();
        let held = (tx.ip, bytes[..tx.len].to_vec());
        assert!(b.accept_transmit(0, retry.unwrap()).unwrap());
        assert_eq!(b.read(child, &mut [0; 5]), Ok(5));
        // Fresh request gets replacement cookie; quota still held until child completes.
        let (mut c, _) = peer(3);
        c.connect_fast_open_with_server_cookie(0, addresses(v6, 40002).0, remote, b"early", opts, Some(old)).unwrap();
        deliver(&mut b, 0, &packet(&mut c, 0));
        let fresh = parse(&packet(&mut b, 0)).options.fast_open.unwrap();
        assert_ne!(fresh, old);
        let (mut d, _) = peer(4);
        d.connect_fast_open_with_server_cookie(0, addresses(v6, 40003).0, remote, b"early", opts, Some(fresh)).unwrap();
        deliver(&mut b, 0, &packet(&mut d, 0));
        let _ = packet(&mut b, 0);
        assert!(b.accept(l).is_err());
        deliver(&mut a, 0, &held);
        deliver(&mut b, 0, &packet(&mut a, 0));
        lifecycle_open(&mut b, l, v6, 0, 40004, fresh, true);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
//= type=test
//# 3. If the SYN-ACK has a Fast Open option with a cookie, the client replaces the cookie and other information as described in the "Client Cookie Handling" section (Section 4.1.3). Otherwise, if the SYN-ACK is first seen and not a (spurious) retransmission, the client MAY remove the server information from the cookie cache. If the SYN-ACK is a spurious retransmission, the client does nothing to the cookie cache for the reasons below.
#[test]
fn spurious_synacks_cannot_revert_parallel_cookie_mss_or_extend_lifetimes() {
    for (v6, negative) in [(false, false), (true, true)] {
        let (mut a, opts) = peer(1);
        let (local, remote) = addresses(v6, 40000);
        a.connect_fast_open(0, local, remote, &[]).unwrap();
        let old_syn = packet(&mut a, 0);
        let initial = cache_reply(&old_syn, 1460, Some(&[1; 8]));
        deliver(&mut a, 10, &initial);
        drain(&mut a, 10);
        a.connect_fast_open(20, addresses(v6, 40001).0, remote, &[]).unwrap();
        let par_syn = packet(&mut a, 20);
        deliver(&mut a, 30, &cache_reply(&par_syn, 940, Some(&[2; 8])));
        drain(&mut a, 30);
        if negative {
            let (id, _) = a.connect_fast_open(40, addresses(v6, 40002).0, remote, b"rejected").unwrap();
            let syn = packet(&mut a, 40);
            deliver(&mut a, 50, &cache_reply_ack(&syn, 940, None, Some(0)));
            drain(&mut a, 50);
            assert_eq!(a.state(id), Ok(State::Established));
        }
        for reply in [
            initial,
            cache_reply(&old_syn, 700, Some(&[3; 16])),
            cache_reply(&old_syn, 600, None),
            cache_reply(&old_syn, 500, Some(&[])),
            cache_reply(&old_syn, 400, Some(&[4; 3])),
        ] {
            deliver(&mut a, 100, &reply);
            drain(&mut a, 100);
        }
        let (_, n) = a.connect_fast_open(101, addresses(v6, 40003).0, remote, &[7; 1000]).unwrap();
        assert_eq!(n, 900);
        assert_eq!(parse(&packet(&mut a, 101)).options.fast_open, Some(FastOpenCookie::new(&[2; 8]).unwrap()));
        let expiry = 30 + crate::fast_open::LIFETIME_US;
        assert!(a.has_fast_open_cookie(expiry - 1, local.ip(), remote.ip()).unwrap());
        assert!(!a.has_fast_open_cookie(expiry, local.ip(), remote.ip()).unwrap());
        let mss_exp = if negative { 50 } else { 30 } + crate::fast_open::LIFETIME_US;
        let (_, n) = a.connect_fast_open_with_server_cookie(
            mss_exp, addresses(v6, 40004).0, remote, &[8; 1000], opts, Some(FastOpenCookie::new(&[2; 8]).unwrap()),
        ).unwrap();
        assert_eq!(n, 1000);
    }
}
