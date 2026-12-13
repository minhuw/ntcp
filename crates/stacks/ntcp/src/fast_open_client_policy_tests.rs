use super::*;

fn client(v6: bool, advertised_mss: Option<u16>) -> Endpoint {
    let cfg = EndpointConfig {
        max_connections: 16,
        connection: ConnectionConfig {
            mss: 1460,
            timestamps: false,
            send_capacity: 8192,
            receive_capacity: 8192,
            send_ip_payload_limit: if v6 { 1500 } else { 1480 },
            advertised_mss,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let mut a = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
    a.enable_fast_open().unwrap();
    a
}

fn opts(user_mss: Option<u16>) -> ActiveOpenOptions {
    ActiveOpenOptions {
        send_capacity: 8192,
        receive_capacity: 8192,
        user_mss,
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
//= type=test
//= reason=Explicit protected-service client policy sends an option-free SYN with actual bounded data; required-cookie default and explicitly agreed zero-cookie exchange remain distinct in both families. This tests a deliberate omitted-option alternative, not ordinary section4.2 credential acquisition.
//# cookies are not necessary if the server has application-level protection or is immune to these attacks.
fn explicit_client_policy_separates_wire_option_and_cold_mss() {
    for v6 in [false, true] {
        for mode in 0..3 {
            for (user_mss, bytes) in [(None, 0), (None, 5000), (Some(512), 1000)] {
                let mut a = client(v6, None);
                let (local, remote) = addresses(v6, 40000);
                let data = vec![7; bytes];
                let (id, n) = if mode == 2 {
                    a.connect_fast_open_with_server_cookie(
                        0, local, remote, &data, opts(user_mss), Some(wire::FastOpenCookie::request()),
                    )
                } else {
                    let policy = if mode == 1 {
                        FastOpenClientPolicy::ApplicationProtected
                    } else {
                        FastOpenClientPolicy::RequireCookie
                    };
                    a.connect_fast_open_with_policy(0, local, remote, &data, opts(user_mss), policy)
                }
                .unwrap();
                let bound = usize::from(user_mss.unwrap_or(if v6 { 1220 } else { 1460 })).saturating_sub(40);
                assert_eq!(n, if mode == 0 { 0 } else { bytes.min(bound) });
                let syn = packet(&mut a, 0);
                let syn = parse(&syn);
                assert_eq!(syn.payload, &data[..n]);
                assert_eq!(syn.options.fast_open.is_some(), mode != 1);
                assert!(!a.transport_info(id).unwrap().syn_data_acked);
            }
        }
        // Cold SYN data fits offered advmss less option space.
        for (adv, exp) in [(None, if v6 { 1180 } else { 1420 }), (Some(800), 760)] {
            let mut a = client(v6, adv);
            let (local, remote) = addresses(v6, 40000);
            let (_, n) = a.connect_fast_open_with_policy(
                0, local, remote, &[7; 4000], opts(None), FastOpenClientPolicy::ApplicationProtected,
            ).unwrap();
            assert_eq!(n, exp);
            let syn = packet(&mut a, 0);
            assert_eq!(parse(&syn).options.mss, Some(adv.unwrap_or(1460)));
        }
    }
}

#[test]
fn optionless_handshake_learns_mss_timeout_and_real_server_delivery() {
    for v6 in [false, true] {
        // Learns MSS without caching unsolicited cookies, and preserves prior cached cookies.
        let mut a = client(v6, None);
        let (_, remote) = addresses(v6, 40000);
        for (i, mss, exp) in [(0u16, 940, 1000), (1, 1460, 900), (2, 1460, 1000)] {
            let (local, _) = addresses(v6, 40000 + i);
            let (id, n) = a.connect_fast_open_with_policy(
                u64::from(i) * 10, local, remote, &[7; 1000], opts(None),
                FastOpenClientPolicy::ApplicationProtected,
            ).unwrap();
            assert_eq!(n, exp);
            let syn = packet(&mut a, u64::from(i) * 10);
            assert!(parse(&syn).options.fast_open.is_none());
            deliver(&mut a, u64::from(i) * 10 + 1, &cache_reply(&syn, mss, Some(&[1, 2, 3, 4])));
            assert!(a.transport_info(id).unwrap().syn_data_acked);
            packet(&mut a, u64::from(i) * 10 + 1);
            assert!(!a.has_fast_open_cookie(u64::from(i) * 10 + 1, local.ip(), remote.ip()).unwrap());
        }
        let (l1, _) = addresses(v6, 40010);
        assert_eq!(a.connect_fast_open_with_policy(30, l1, remote, &[7; 1000], opts(None), FastOpenClientPolicy::RequireCookie).unwrap().1, 0);
        let syn = packet(&mut a, 30);
        deliver(&mut a, 31, &cache_reply(&syn, 1460, Some(&[5; 4])));
        packet(&mut a, 31);
        let (l2, _) = addresses(v6, 40011);
        a.connect_fast_open_with_policy(40, l2, remote, &[7; 1000], opts(None), FastOpenClientPolicy::ApplicationProtected).unwrap();
        let syn = packet(&mut a, 40);
        deliver(&mut a, 41, &cache_reply(&syn, 940, Some(&[9; 4])));
        packet(&mut a, 41);
        let (l3, _) = addresses(v6, 40012);
        assert_eq!(a.connect_fast_open(50, l3, remote, &[7; 1000]).unwrap().1, 900);
        let syn = packet(&mut a, 50);
        assert_eq!(parse(&syn).options.fast_open, Some(wire::FastOpenCookie::new(&[5; 4]).unwrap()));

        // Timeout retries plain SYN and keeps Fast Open enabled.
        let mut a = client(v6, None);
        let (local, remote) = addresses(v6, 40000);
        a.connect_fast_open_with_policy(0, local, remote, &[7; 1000], opts(None), FastOpenClientPolicy::ApplicationProtected).unwrap();
        let first = packet(&mut a, 0);
        let dl = a.next_deadline().unwrap();
        a.on_timeout(dl, 64).unwrap();
        let retry = packet(&mut a, dl);
        assert_eq!(parse(&retry).header.sequence, parse(&first).header.sequence);
        assert!(parse(&retry).payload.is_empty() && parse(&retry).options.fast_open.is_none());
        let (l2, _) = addresses(v6, 40001);
        assert!(a.can_defer_scoped_fast_open(dl, l2.ip(), remote, None, None, FastOpenClientPolicy::ApplicationProtected).unwrap());
        assert_ne!(a.connect_fast_open_with_policy(dl, l2, remote, &[7; 1000], opts(None), FastOpenClientPolicy::ApplicationProtected).unwrap().1, 0);

        // Protected client + reserved reject/replay + real protected server deliver once.
        let mut a = client(v6, None);
        let mut b = client(v6, None);
        let listener = tfo_listener(&mut b, remote, 2);
        b.set_listener_fast_open_early_data_policy(listener, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        a.enable_output_reservations().unwrap();
        let (cid, n) = a.connect_fast_open_with_policy(0, local, remote, &[7; 1000], opts(None), FastOpenClientPolicy::ApplicationProtected).unwrap();
        let mut bytes = [0; 2048];
        let (out, att) = a.poll_reserved_transmit(0, &mut bytes, 64).unwrap();
        let first = bytes[..out.packet.unwrap().len].to_vec();
        assert!(a.reject_unsubmitted(att.unwrap()).unwrap());
        let (again, tok) = a.poll_reserved_transmit(1, &mut bytes, 64).unwrap();
        let tx = again.packet.unwrap();
        let replay = bytes[..tx.len].to_vec();
        assert_eq!(first, replay);
        a.accept_transmit(1, tok.unwrap()).unwrap();
        let syn = (tx.ip, replay);
        deliver(&mut b, 10, &syn);
        let child = b.accept(listener).unwrap();
        deliver(&mut b, 11, &syn);
        assert_eq!(b.readable_bytes(child).unwrap(), n);
        deliver(&mut a, 30, &packet(&mut b, 20));
        assert!(a.transport_info(cid).unwrap().syn_data_acked);
        deliver(&mut b, 40, &emit(&mut a, 30, cid, true));
        assert_eq!(b.read(child, &mut bytes).unwrap(), n);
        assert_eq!(&bytes[..n], &[7; 1000][..n]);
    }
}
