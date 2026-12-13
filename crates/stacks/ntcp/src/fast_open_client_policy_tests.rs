use super::*;

const PROT: FastOpenClientPolicy = FastOpenClientPolicy::ApplicationProtected;
const REQ: FastOpenClientPolicy = FastOpenClientPolicy::RequireCookie;

fn client(v6: bool, advertised_mss: Option<u16>) -> Endpoint {
    let c = EndpointConfig { max_connections: 16, connection: ConnectionConfig {
        mss: 1460, timestamps: false, send_capacity: 8192, receive_capacity: 8192,
        send_ip_payload_limit: if v6 { 1500 } else { 1480 }, advertised_mss, ..Default::default()
    }, ..Default::default() };
    let mut a = make_endpoint(c, 1, 0); a.enable_fast_open().unwrap(); a
}
fn opts(user_mss: Option<u16>) -> ActiveOpenOptions { ActiveOpenOptions { send_capacity: 8192, receive_capacity: 8192, user_mss } }
fn open_p(a: &mut Endpoint, t: u64, v6: bool, port: u16, data: &[u8], pol: FastOpenClientPolicy) -> (ConnectionId, usize) {
    let (l, r) = addresses(v6, port); a.connect_fast_open_with_policy(t, l, r, data, opts(None), pol).unwrap()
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
                let (mut a, (local, remote), data) = (client(v6, None), addresses(v6, 40000), vec![7; bytes]);
                let (id, n) = if mode == 2 {
                    a.connect_fast_open_with_server_cookie(0, local, remote, &data, opts(user_mss), Some(req_cookie()))
                } else {
                    a.connect_fast_open_with_policy(0, local, remote, &data, opts(user_mss), if mode == 1 { PROT } else { REQ })
                }.unwrap();
                let bound = usize::from(user_mss.unwrap_or(if v6 { 1220 } else { 1460 })).saturating_sub(40);
                let syn = packet(&mut a, 0);
                let s = parse(&syn);
                assert_eq!((n, s.payload, s.options.fast_open.is_some(), a.transport_info(id).unwrap().syn_data_acked),
                    (if mode == 0 { 0 } else { bytes.min(bound) }, &data[..n], mode != 1, false));
            }
        }
        for (adv, exp) in [(None, if v6 { 1180 } else { 1420 }), (Some(800), 760)] {
            let (mut a, (local, remote)) = (client(v6, adv), addresses(v6, 40000));
            let n = a.connect_fast_open_with_policy(0, local, remote, &[7; 4000], opts(None), PROT).unwrap().1;
            assert_eq!((n, parse(&packet(&mut a, 0)).options.mss), (exp, Some(adv.unwrap_or(1460))));
        }
    }
}

#[test]
fn optionless_handshake_learns_mss_timeout_and_real_server_delivery() {
    for v6 in [false, true] {
        let (mut a, (local, remote)) = (client(v6, None), addresses(v6, 40000));
        for (i, mss, exp) in [(0u16, 940, 1000), (1, 1460, 900), (2, 1460, 1000)] {
            let (t, (id, n)) = (u64::from(i) * 10, open_p(&mut a, u64::from(i) * 10, v6, 40000 + i, &[7; 1000], PROT));
            let syn = packet(&mut a, t); deliver(&mut a, t + 1, &cache_reply(&syn, mss, Some(&[1, 2, 3, 4]))); packet(&mut a, t + 1);
            assert_eq!((n, parse(&syn).options.fast_open.is_none(), a.transport_info(id).unwrap().syn_data_acked, has_cookie(&a, t + 1, local, remote)), (exp, true, true, false));
        }
        for (t, port, pol, mss, c, exp) in [(30, 40010, REQ, 1460, &[5; 4][..], Some(0)), (40, 40011, PROT, 940, &[9; 4][..], None)] {
            let n = open_p(&mut a, t, v6, port, &[7; 1000], pol).1; if let Some(e) = exp { assert_eq!(n, e); }
            let syn = packet(&mut a, t); deliver(&mut a, t + 1, &cache_reply(&syn, mss, Some(c))); packet(&mut a, t + 1);
        }
        assert_eq!((a.connect_fast_open(50, addresses(v6, 40012).0, remote, &[7; 1000]).unwrap().1, parse(&packet(&mut a, 50)).options.fast_open), (900, Some(cookie(&[5; 4]))));
        let mut a = client(v6, None); open_p(&mut a, 0, v6, 40000, &[7; 1000], PROT);
        let (first, dl) = (packet(&mut a, 0), fire_timeout(&mut a)); let (retry, l2) = (packet(&mut a, dl), addresses(v6, 40001).0);
        assert!(parse(&retry).header.sequence == parse(&first).header.sequence && parse(&retry).payload.is_empty() && parse(&retry).options.fast_open.is_none()
            && a.can_defer_scoped_fast_open(dl, l2.ip(), remote, None, None, PROT).unwrap() && open_p(&mut a, dl, v6, 40001, &[7; 1000], PROT).1 != 0);
        let (mut a, mut b) = (client(v6, None), client(v6, None)); let l = tfo_listener(&mut b, remote, 2);
        b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); a.enable_output_reservations().unwrap();
        let (cid, n) = open_p(&mut a, 0, v6, 40000, &[7; 1000], PROT); let (syn, _) = res_reject_retry(&mut a, 0, None, 1);
        deliver(&mut b, 10, &syn); let child = b.accept(l).unwrap(); deliver(&mut b, 11, &syn);
        assert_eq!(b.readable_bytes(child).unwrap(), n); xfer(&mut b, &mut a, 20, 30);
        assert!(a.transport_info(cid).unwrap().syn_data_acked); deliver(&mut b, 40, &emit(&mut a, 30, cid, true)); read_eq(&mut b, child, &[7; 1000][..n]);
    }
}
