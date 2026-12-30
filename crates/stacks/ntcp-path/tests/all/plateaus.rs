use ntcp_path::{ContextId, Error, Ipv4Plateaus, Limits, PathService};

#[test]
fn canonical_validation_thresholds_and_legacy_fallback() {
    assert_eq!(Ipv4Plateaus::RFC1191.as_slice(), &[65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68]);
    assert_eq!((Ipv4Plateaus::HISTORICAL, Ipv4Plateaus::default(), Ipv4Plateaus::CAPACITY), (Ipv4Plateaus::RFC1191, Ipv4Plateaus::RFC1191, 16));
    assert_eq!(Ipv4Plateaus::CONTEMPORARY.as_slice(), &[65535, 9001, 8896, 8500, 1500, 1492, 1460, 576, 68]);
    for invalid in [&[][..], &[1500], &[67], &[65536, 68], &[1500, 1500, 68], &[68, 1500, 68], &[1500, 69]] {
        assert_eq!(Ipv4Plateaus::new(invalid), Err(Error::InvalidArgument));
    }
    let full = [65535, 32000, 18000, 10000, 9001, 8896, 8500, 4500, 2000, 1500, 1492, 1460, 1000, 576, 296, 68];
    assert_eq!(Ipv4Plateaus::new(&full).unwrap().as_slice(), full);
    assert_eq!(Ipv4Plateaus::new(&[65535, 32000, 18000, 10000, 9001, 8896, 8500, 4500, 2000, 1500, 1492, 1460, 1000, 576, 296, 100, 68]), Err(Error::InvalidArgument));

    let t = Ipv4Plateaus::CONTEMPORARY;
    for (b, e) in [(65536, 65535), (65535, 9001), (9002, 9001), (9001, 8896), (8896, 8500), (8500, 1500), (1501, 1500), (1500, 1492), (1493, 1492), (1492, 1460), (1461, 1460), (1460, 576), (577, 576), (576, 68), (69, 68), (68, 68), (0, 68)] {
        assert_eq!(t.next_lower(b), e, "bound {b}");
    }
    let mut b = 65536;
    for &e in t.as_slice() { assert_eq!(t.next_lower(b), e); b = e; }
    assert_eq!(t.next_lower(b), 68);

    for (cur, q, hdr, sent, exp) in [
        (1500, 1500, 20, 1500, Ok(1460)), (1500, 1500, 60, 1500, Ok(576)), (1500, 1493, 60, 1500, Ok(1492)),
        (9001, 9001, 20, 9001, Ok(8896)), (9001, 8896, 60, 8500, Ok(1500)), (68, 68, 60, 68, Ok(68)), (1500, 68, 20, 68, Ok(68)),
        (67, 1500, 20, 1500, Err(Error::InvalidArgument)), (1500, 1500, 5, 1500, Err(Error::InvalidArgument)),
        (1500, 1500, 24, 65536, Err(Error::InvalidArgument)), (1500, 1500, 61, 1500, Err(Error::InvalidArgument)),
        (1500, 1500, 21, 1500, Err(Error::InvalidArgument)), (1500, 19, 20, 1500, Err(Error::InvalidArgument)),
    ] {
        assert_eq!(t.legacy_fallback(cur, q, hdr, sent), exp);
    }
    assert_eq!((Ipv4Plateaus::RFC1191.legacy_fallback(1500, 1500, 20, 1500), Ipv4Plateaus::RFC1191.legacy_fallback(1500, 1492, 20, 1500)), (Ok(1006), Ok(1006)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-7
//= type=test
//= reason=T7 canonical bounded16 IPv4 policy selects nine contemporary values from AWS EC2 and Google VPC MTU documentation, RFC2516 PPPoE and RFC791 wire/fallback/floor limits. PathService defaults to this compact policy and atomically replaces validated tables at runtime without source changes; public tests exercise historical/custom/contemporary replacement and fallback. The low-level ntcp adapter preserves historical defaults and Error compatibility. The Host owner also replaces the table at runtime through Host::admin_set_ipv4_plateaus (the Administration capability, the same validated PathService replacement), which the ntcp-pathctl utility's plateaus command reaches through the opt-in local control socket of the native runtime and tun_echo, the counterpart of the suggested ioctl (ntcp-path-control tests/control.rs).
//# We do not expect that the values in the table, especially for higher MTU levels, are going to be valid forever. The values given here are an implementation suggestion, NOT a specification or requirement. Implementors should use up-to-date references to pick a set of plateaus; it is important that the table not contain too many entries or the process of searching for a PMTU might waste Internet resources. Implementors should also make it convenient for customers without source code to update the table values in their systems (for example, the table in a BSD-derived Unix kernel could be changed using a new "ioctl" command).
fn live_service_selects_and_replaces_bounded_policy_without_forwarding_changes() {
    let mut s = PathService::new(ContextId::new(99), Limits { links: 0, sources: 0, source_owners: 0, routes: 0, paths: 2, clients: 2 }, [1; 16]).unwrap();
    assert_eq!((s.ipv4_plateaus(), s.ipv4_plateaus().next_lower(1500)), (Ipv4Plateaus::CONTEMPORARY, 1492));
    let usage = s.usage();
    for table in [Ipv4Plateaus::RFC1191, Ipv4Plateaus::new(&[1500, 1400, 68]).unwrap(), Ipv4Plateaus::CONTEMPORARY] {
        let rev = s.revision();
        s.set_ipv4_plateaus(table).unwrap();
        assert_eq!((s.ipv4_plateaus(), s.revision(), s.usage()), (table, rev + 1, usage));
        s.set_ipv4_plateaus(table).unwrap();
        assert_eq!(s.revision(), rev + 1);
    }
    assert_eq!(s.ipv4_plateaus().legacy_fallback(1500, 1500, 20, 1500), Ok(1460));
}
