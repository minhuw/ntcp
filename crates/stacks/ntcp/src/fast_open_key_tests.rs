use super::*;
use crate::test_support::Rng;
use crate::{CallerTimebase, FastOpenCookieLifetime, FastOpenKeyLease, FastOpenServerKey};
use alloc::vec;

#[test]
fn administrative_sequences_preserve_authoritative_identity_and_nonincreasing_bounds() {
    let addr: SocketAddr = "192.0.2.1:8080".parse().unwrap();
    for seed in 0..4u64 {
        let mut cfg = EndpointConfig::default();
        cfg.connection.timestamps = false;
        let mut ep = Endpoint::new(cfg, [42; 32], 0, |_| true).unwrap();
        let mut l = ep.listen(addr, 8).unwrap();
        let keys = [
            FastOpenServerKey::HmacSha256([7; 32]),
            FastOpenServerKey::HmacSha256([8; 32]),
            #[cfg(feature = "tfo-linux-cookie")]
            FastOpenServerKey::LinuxSipHash24(crate::LinuxSipHash24Key::new([7; 16])),
            #[cfg(feature = "tfo-linux-cookie")]
            FastOpenServerKey::LinuxSipHash24(crate::LinuxSipHash24Key::new([8; 16])),
        ];
        let mut seen: Vec<Option<(u64, Instant, Option<FastOpenKeyLease>)>> = vec![None; keys.len()];
        let mut rng = Rng::new(seed + 1);
        for now in 0..64u64 {
            let r = rng.next_u64();
            let key = keys[(r >> 32) as usize % keys.len()].clone();
            let lt = FastOpenCookieLifetime::from_micros(100 + now).unwrap();
            ep.set_fast_open_cookie_lifetime(lt);
            let lease = FastOpenKeyLease::for_lifetime(now, lt, CallerTimebase::default(), false).unwrap();
            match r % 7 {
                0 => ep.install_fast_open_key(now, key, lease, false).unwrap(),
                1 => ep.install_listener_fast_open_key(now, l, key, lease, false).unwrap(),
                2 => ep.register_fast_open_key(now, key, lease).unwrap(),
                3 => ep.set_listener_fast_open_cookie_policy(l, None).unwrap(),
                4 => {
                    ep.close_listener(l).unwrap();
                    ep.cleanup_one();
                    l = ep.listen(addr, 8).unwrap();
                }
                5 => ep.clear_fast_open_client_cache(),
                _ => {
                    let before = (ep.fast_open_key_registry_usage(), ep.now);
                    let bad = FastOpenKeyLease { units_per_second: 123, ..lease };
                    assert!(ep.install_fast_open_key(now, key, bad, false).is_err());
                    assert_eq!((ep.fast_open_key_registry_usage(), ep.now), before);
                }
            }
            for (i, k) in keys.iter().enumerate() {
                if let Some((epoch, reg, Some(cur))) = ep.fast_open_credentials.constraints(k) {
                    if let Some((oe, or, Some(old))) = seen[i] {
                        assert_eq!((epoch, reg), (oe, or));
                        assert!(cur.issue_until <= old.issue_until && cur.accept_until <= old.accept_until && cur.not_before >= old.not_before);
                    }
                    seen[i] = Some((epoch, reg, Some(cur)));
                } else {
                    assert!(seen[i].is_none());
                }
            }
            assert_eq!(ep.fast_open_key_registry_usage().0, 1 + seen.iter().filter(|e| e.is_some()).count());
            assert_eq!(ep.buffer_bytes(), ep.fast_open_key_registry_usage().1);
        }
    }
}

#[test]
fn registry_capacity_and_allocation_failure_are_atomic_and_legacy_revocation_blocks() {
    let mut cfg = EndpointConfig::default();
    cfg.connection.timestamps = false;
    let mut ep = Endpoint::new(cfg, [42; 32], 0, |_| true).unwrap();
    let addr: SocketAddr = "192.0.2.1:8080".parse().unwrap();
    let l = ep.listen(addr, 8).unwrap();
    ep.set_listener_fast_open_cookie_lifetime(l, FastOpenCookieLifetime::default()).unwrap();
    let old = FastOpenServerKey::HmacSha256([42; 32]);
    let lease = FastOpenKeyLease::for_lifetime(
        1, FastOpenCookieLifetime::from_micros(100).unwrap(), CallerTimebase::default(), false,
    ).unwrap();
    crate::allocation_tests::fail_after(0, || {
        assert_eq!(ep.install_fast_open_key(1, FastOpenServerKey::HmacSha256([7; 32]), lease, true), Err(Error::NoMemory.into()));
    });
    assert_eq!((ep.now, ep.fast_open_key_registry_usage()), (0, (1, 0)));
    ep.config.max_buffer_bytes = 0;
    assert_eq!(ep.try_set_fast_open_hmac_key([7; 32]), Err(Error::NoMemory.into()));
    assert_eq!(ep.fast_open_cookie_error(), None);
    ep.set_fast_open_hmac_key([7; 32]);
    assert_eq!(ep.fast_open_cookie_error(), Some(Error::NoMemory));
    assert_eq!(ep.listener_fast_open_cookie_error(l).unwrap(), Some(Error::NoMemory));
    let remote = "192.0.2.2".parse().unwrap();
    let c = crate::fast_open::issue(&[42; 32], addr.ip(), remote, 0);
    let ctx = ep.listeners[l.slot].as_ref().unwrap().fast_open_cookie_policy.as_ref().unwrap();
    assert!(!ctx.valid(&ep.fast_open_credentials, 1, addr.ip(), remote, c));
    assert_eq!(ctx.issue(&ep.fast_open_credentials, 1, addr.ip(), remote), None);
    assert_eq!(ep.set_listener_fast_open_cookie_policy(l, Some(FastOpenCookiePolicy::HmacSha256)), Err(Error::NoMemory.into()));
    crate::allocation_tests::fail_after(0, || ep.try_set_fast_open_hmac_key([42; 32]).unwrap());
    assert_eq!(ep.fast_open_cookie_error(), None);
    ep.config.max_buffer_bytes = usize::MAX;
    ep.install_fast_open_key(1, FastOpenServerKey::HmacSha256([7; 32]), lease, false).unwrap();
    ep.config.max_buffer_bytes = ep.buffer_bytes();
    let before = ep.fast_open_key_registry_usage();
    let bad_l = ListenerId { slot: l.slot, generation: l.generation + 1 };
    assert_eq!(ep.install_listener_fast_open_key(2, bad_l, old.clone(), lease, false), Err(EndpointError::InvalidHandle));
    assert_eq!(ep.install_fast_open_key(2, FastOpenServerKey::HmacSha256([8; 32]), lease, true), Err(Error::NoMemory.into()));
    assert_eq!((ep.fast_open_key_registry_usage(), ep.now), (before, 1));
    ep.install_fast_open_key(2, old, lease, false).unwrap();
    assert_eq!(ep.fast_open_key_registry_usage(), before);
}

#[test]
fn hmac_cookie_key_is_independent_of_tcp_identity_and_scoped_hashes() {
    use core::hash::Hasher;
    for v6 in [false, true] {
        let mut ep = Endpoint::new(EndpointConfig::default(), [42; 32], 0, |_| true).unwrap();
        let tuple = Tuple {
            local: if v6 { "[2001:db8::1]:8080" } else { "192.0.2.1:8080" }.parse().unwrap(),
            remote: if v6 { "[2001:db8::2]:40000" } else { "192.0.2.2:40000" }.parse().unwrap(),
        };
        let scoped = crate::ScopedTuple::unscoped(tuple);
        let (id0, h0, ts0, isn0) = (
            ep.digest(b"ntcp initial sequence", scoped),
            ep.hash(scoped),
            ep.timestamp_offset(scoped),
            ep.isn(scoped),
        );
        ep.try_set_fast_open_hmac_key([9; 32]).unwrap();
        let lease = FastOpenKeyLease::for_lifetime(0, Default::default(), CallerTimebase::default(), true).unwrap();
        ep.install_fast_open_key(0, FastOpenServerKey::HmacSha256([99; 32]), lease, true).unwrap();
        assert_eq!(ep.digest(b"ntcp initial sequence", scoped), id0);
        assert_eq!((ep.hash(scoped), ep.timestamp_offset(scoped), ep.isn(scoped)), (h0, ts0, isn0.wrapping_add(1)));
        #[cfg(feature = "tfo-linux-cookie")]
        {
            let lp = FastOpenCookiePolicy::LinuxSipHash24(crate::LinuxSipHash24Key::new([7; 16]));
            ep.set_fast_open_cookie_policy(lp.clone());
            ep.set_fast_open_hmac_key([10; 32]);
            assert_eq!(
                ep.fast_open_cookie_policy.issue(&ep.fast_open_credentials, 0, tuple.local.ip(), tuple.remote.ip()),
                lp.issue(&[42; 32], tuple.local.ip(), tuple.remote.ip(), 0)
            );
        }
        ep.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256);
        assert_eq!(ep.fast_open_hmac_key, if cfg!(feature = "tfo-linux-cookie") { [10; 32] } else { [99; 32] });
    }
    // Scoped tuple digests & lookup hash separate zones and match per-field SipHash.
    let ep = Endpoint::new(EndpointConfig::default(), [5; 32], 0, |_| true).unwrap();
    let per_field = |s: crate::ScopedTuple| {
        let mut h = siphasher::sip::SipHasher13::new_with_key(&ep.lookup_key);
        encode_tuple(s, |b| h.write(b));
        h.finish() as usize
    };
    let tuple = Tuple { local: "[fe80::1]:1000".parse().unwrap(), remote: "[fe80::2]:8080".parse().unwrap() };
    let unscoped = crate::ScopedTuple::unscoped(tuple);
    let base_d = ep.digest(b"ntcp initial sequence", unscoped);
    let zones = crate::fast_open_policy_tests::zones();
    let digests = zones.map(|z| ep.digest(b"ntcp initial sequence", crate::ScopedTuple::new(tuple, Some(z)).unwrap()));
    let hashes = zones.map(|z| ep.hash(crate::ScopedTuple::new(tuple, Some(z)).unwrap()));
    for i in 0..3 {
        assert_ne!(digests[i], base_d);
        assert_ne!(hashes[i], ep.hash(unscoped));
        assert_eq!(hashes[i], per_field(crate::ScopedTuple::new(tuple, Some(zones[i])).unwrap()));
        for j in (i + 1)..3 {
            assert_ne!(digests[i], digests[j]);
            assert_ne!(hashes[i], hashes[j]);
        }
    }
    let mut rng = Rng::new(0x9e37_79b9);
    for round in 0..64 {
        let (a, b, c, d) = (rng.next_u64() as u32, rng.next_u64() as u32, rng.next_u64() as u16, rng.next_u64() as u16);
        let t = if round % 2 == 0 {
            Tuple { local: SocketAddr::new(IpAddr::V4(a.into()), c), remote: SocketAddr::new(IpAddr::V4(b.into()), d) }
        } else {
            let v6 = |x: u32, y: u32| {
                let mut o = [0; 16];
                o[..4].copy_from_slice(&x.to_be_bytes());
                o[12..].copy_from_slice(&y.to_be_bytes());
                IpAddr::V6(o.into())
            };
            Tuple { local: SocketAddr::new(v6(a, b), c), remote: SocketAddr::new(v6(b, a), d) }
        };
        let s = crate::ScopedTuple::unscoped(t);
        assert_eq!(ep.hash(s), per_field(s));
    }
}
