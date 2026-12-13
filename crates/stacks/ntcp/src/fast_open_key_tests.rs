use super::*;
use crate::test_support::{make_endpoint, Rng};
use crate::{CallerTimebase, FastOpenCookieLifetime as Lt, FastOpenKeyLease as Lease, FastOpenServerKey as Key};
use alloc::vec;

fn ep0(seed: u8) -> Endpoint { let mut c = EndpointConfig::default(); c.connection.timestamps = false; make_endpoint(c, seed, 0) }
fn lease(now: u64, us: u64, rot: bool) -> Lease { Lease::for_lifetime(now, Lt::from_micros(us).unwrap(), CallerTimebase::default(), rot).unwrap() }

#[test]
fn administrative_sequences_preserve_authoritative_identity_and_nonincreasing_bounds() {
    let (addr, keys) = ("192.0.2.1:8080".parse::<SocketAddr>().unwrap(), [Key::HmacSha256([7; 32]), Key::HmacSha256([8; 32]),
        #[cfg(feature = "tfo-linux-cookie")] Key::LinuxSipHash24(crate::LinuxSipHash24Key::new([7; 16])),
        #[cfg(feature = "tfo-linux-cookie")] Key::LinuxSipHash24(crate::LinuxSipHash24Key::new([8; 16]))]);
    for seed in 0..4u64 {
        let ((mut ep, mut rng), mut seen) = ((ep0(42), Rng::new(seed + 1)), vec![None::<(u64, Instant, Lease)>; keys.len()]);
        let mut l = ep.listen(addr, 8).unwrap();
        for now in 0..64u64 {
            let (r, ls) = (rng.next_u64(), lease(now, 100 + now, false));
            let key = keys[(r >> 32) as usize % keys.len()].clone();
            ep.set_fast_open_cookie_lifetime(Lt::from_micros(100 + now).unwrap());
            match r % 7 {
                0 => ep.install_fast_open_key(now, key, ls, false).unwrap(),
                1 => ep.install_listener_fast_open_key(now, l, key, ls, false).unwrap(),
                2 => ep.register_fast_open_key(now, key, ls).unwrap(),
                3 => ep.set_listener_fast_open_cookie_policy(l, None).unwrap(),
                4 => { ep.close_listener(l).unwrap(); ep.cleanup_one(); l = ep.listen(addr, 8).unwrap(); }
                5 => ep.clear_fast_open_client_cache(),
                _ => { let b = (ep.fast_open_key_registry_usage(), ep.now); assert!(ep.install_fast_open_key(now, key, Lease { units_per_second: 123, ..ls }, false).is_err() && (ep.fast_open_key_registry_usage(), ep.now) == b); }
            }
            for (i, k) in keys.iter().enumerate() {
                if let Some((e, reg, Some(cur))) = ep.fast_open_credentials.constraints(k) {
                    if let Some((oe, or, old)) = seen[i] { assert!((e, reg) == (oe, or) && cur.issue_until <= old.issue_until && cur.accept_until <= old.accept_until && cur.not_before >= old.not_before); }
                    seen[i] = Some((e, reg, cur));
                } else { assert!(seen[i].is_none()); }
            }
            assert_eq!((ep.fast_open_key_registry_usage().0, ep.buffer_bytes()), (1 + seen.iter().filter(|e| e.is_some()).count(), ep.fast_open_key_registry_usage().1));
        }
    }
}

#[test]
fn registry_capacity_and_allocation_failure_are_atomic_and_legacy_revocation_blocks() {
    let (mut ep, addr, old, ls) = (ep0(42), "192.0.2.1:8080".parse::<SocketAddr>().unwrap(), Key::HmacSha256([42; 32]), lease(1, 100, false));
    let l = ep.listen(addr, 8).unwrap(); ep.set_listener_fast_open_cookie_lifetime(l, Lt::default()).unwrap();
    crate::allocation_tests::fail_after(0, || assert_eq!(ep.install_fast_open_key(1, Key::HmacSha256([7; 32]), ls, true), Err(Error::NoMemory.into())));
    ep.config.max_buffer_bytes = 0;
    assert_eq!((ep.now, ep.fast_open_key_registry_usage(), ep.try_set_fast_open_hmac_key([7; 32]), ep.fast_open_cookie_error()), (0, (1, 0), Err(Error::NoMemory.into()), None));
    ep.set_fast_open_hmac_key([7; 32]);
    let (remote, ctx) = ("192.0.2.2".parse().unwrap(), ep.listeners[l.slot].as_ref().unwrap().fast_open_cookie_policy.as_ref().unwrap());
    let c = crate::fast_open::issue(&[42; 32], addr.ip(), remote, 0);
    assert!(ep.fast_open_cookie_error() == Some(Error::NoMemory) && ep.listener_fast_open_cookie_error(l).unwrap() == Some(Error::NoMemory)
        && !ctx.valid(&ep.fast_open_credentials, 1, addr.ip(), remote, c) && ctx.issue(&ep.fast_open_credentials, 1, addr.ip(), remote).is_none()
        && ep.set_listener_fast_open_cookie_policy(l, Some(FastOpenCookiePolicy::HmacSha256)) == Err(Error::NoMemory.into()));
    crate::allocation_tests::fail_after(0, || ep.try_set_fast_open_hmac_key([42; 32]).unwrap());
    assert_eq!(ep.fast_open_cookie_error(), None);
    ep.config.max_buffer_bytes = usize::MAX; ep.install_fast_open_key(1, Key::HmacSha256([7; 32]), ls, false).unwrap();
    ep.config.max_buffer_bytes = ep.buffer_bytes();
    let (before, bad_l) = (ep.fast_open_key_registry_usage(), ListenerId { slot: l.slot, generation: l.generation + 1 });
    assert_eq!((ep.install_listener_fast_open_key(2, bad_l, old.clone(), ls, false), ep.install_fast_open_key(2, Key::HmacSha256([8; 32]), ls, true),
        ep.fast_open_key_registry_usage(), ep.now), (Err(EndpointError::InvalidHandle), Err(Error::NoMemory.into()), before, 1));
    ep.install_fast_open_key(2, old, ls, false).unwrap(); assert_eq!(ep.fast_open_key_registry_usage(), before);
}

#[test]
fn hmac_cookie_key_is_independent_of_tcp_identity_and_scoped_hashes() {
    use core::hash::Hasher;
    for v6 in [false, true] {
        let (mut ep, t) = (make_endpoint(EndpointConfig::default(), 42, 0), Tuple { local: if v6 { "[2001:db8::1]:8080" } else { "192.0.2.1:8080" }.parse().unwrap(), remote: if v6 { "[2001:db8::2]:40000" } else { "192.0.2.2:40000" }.parse().unwrap() });
        let s = crate::ScopedTuple::unscoped(t);
        let (id0, h0, ts0, isn0) = (ep.digest(b"ntcp initial sequence", s), ep.hash(s), ep.timestamp_offset(s), ep.isn(s));
        ep.try_set_fast_open_hmac_key([9; 32]).unwrap();
        ep.install_fast_open_key(0, Key::HmacSha256([99; 32]), Lease::for_lifetime(0, Default::default(), CallerTimebase::default(), true).unwrap(), true).unwrap();
        assert_eq!((ep.digest(b"ntcp initial sequence", s), ep.hash(s), ep.timestamp_offset(s), ep.isn(s)), (id0, h0, ts0, isn0.wrapping_add(1)));
        #[cfg(feature = "tfo-linux-cookie")] {
            let lp = FastOpenCookiePolicy::LinuxSipHash24(crate::LinuxSipHash24Key::new([7; 16]));
            ep.set_fast_open_cookie_policy(lp.clone()); ep.set_fast_open_hmac_key([10; 32]);
            assert_eq!(ep.fast_open_cookie_policy.issue(&ep.fast_open_credentials, 0, t.local.ip(), t.remote.ip()), lp.issue(&[42; 32], t.local.ip(), t.remote.ip(), 0));
        }
        ep.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256);
        assert_eq!(ep.fast_open_hmac_key, if cfg!(feature = "tfo-linux-cookie") { [10; 32] } else { [99; 32] });
    }
    let (ep, mut rng) = (make_endpoint(EndpointConfig::default(), 5, 0), Rng::new(0x9e37_79b9));
    let per_field = |s| { let mut h = siphasher::sip::SipHasher13::new_with_key(&ep.lookup_key); encode_tuple(s, |b| h.write(b)); h.finish() as usize };
    let (tuple, zones) = (Tuple { local: "[fe80::1]:1000".parse().unwrap(), remote: "[fe80::2]:8080".parse().unwrap() }, crate::fast_open_policy_tests::zones());
    let unscoped = crate::ScopedTuple::unscoped(tuple);
    let (base_d, digests, hashes) = (ep.digest(b"ntcp initial sequence", unscoped), zones.map(|z| ep.digest(b"ntcp initial sequence", crate::ScopedTuple::new(tuple, Some(z)).unwrap())), zones.map(|z| ep.hash(crate::ScopedTuple::new(tuple, Some(z)).unwrap())));
    for i in 0..3 {
        assert!(digests[i] != base_d && hashes[i] != ep.hash(unscoped) && hashes[i] == per_field(crate::ScopedTuple::new(tuple, Some(zones[i])).unwrap()));
        for j in (i + 1)..3 { assert!(digests[i] != digests[j] && hashes[i] != hashes[j]); }
    }
    for round in 0..64 {
        let (a, b, c, d) = (rng.next_u64() as u32, rng.next_u64() as u32, rng.next_u64() as u16, rng.next_u64() as u16);
        let t = if round % 2 == 0 { Tuple { local: SocketAddr::new(IpAddr::V4(a.into()), c), remote: SocketAddr::new(IpAddr::V4(b.into()), d) } } else {
            let v6 = |x: u32, y: u32| { let mut o = [0; 16]; o[..4].copy_from_slice(&x.to_be_bytes()); o[12..].copy_from_slice(&y.to_be_bytes()); IpAddr::V6(o.into()) };
            Tuple { local: SocketAddr::new(v6(a, b), c), remote: SocketAddr::new(v6(b, a), d) }
        };
        assert_eq!(ep.hash(crate::ScopedTuple::unscoped(t)), per_field(crate::ScopedTuple::unscoped(t)));
    }
}
