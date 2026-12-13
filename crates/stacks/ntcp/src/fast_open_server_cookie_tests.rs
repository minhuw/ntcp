// SPDX-License-Identifier: MIT
use super::*;

fn client() -> (Endpoint, ActiveOpenOptions) { tfo_endpoint(1, 1460, false, 1, false) }
fn cold(v6: bool) -> usize { if v6 { 1220 - 40 } else { 1460 - 40 } }
fn open_sc(a: &mut Endpoint, now: u64, v6: bool, port: u16, data: &[u8], opts: ActiveOpenOptions, c: wire::FastOpenCookie) -> (ConnectionId, usize) {
    let (l, r) = addresses(v6, port); a.connect_fast_open_with_server_cookie(now, l, r, data, opts, Some(c)).unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3
//= type=test
//= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option.
//# Without a cached server MSS, the amount of data in the SYN packet is limited to the default MSS of 536 bytes for IPv4 [RFC1122] and 1220 bytes for IPv6 [RFC2460].
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option. The Fast Open option with the server cookie is included as the quote says; only the 536-byte default is not followed. Erratum 8015 remains Held for Document Update.
//# Otherwise, include the Fast Open option with the cookie of the server. Include any data up to the cached server MSS or default 536 bytes.
#[test]
fn supplied_cookie_cold_limits_options_and_real_mss_learning() {
    for v6 in [false, true] {
        for token in [&[][..], &[7; 4][..], &[9; 16][..]] {
            let ((mut a, opts), c, (local, remote)) = (client(), cookie(token), addresses(v6, 49000));
            assert!(a.can_defer_scoped_fast_open(0, local.ip(), remote, None, Some(c), FastOpenClientPolicy::RequireCookie).unwrap());
            let (id, n) = open_sc(&mut a, 0, v6, 49000, &[7; 1600], opts, c); let syn = packet(&mut a, 0);
            assert_eq!((n, parse(&syn).options.fast_open, parse(&syn).payload), (cold(v6), Some(c), &[7; 1600][..n]));
            deliver(&mut a, 10, &cache_reply(&syn, 940, None)); packet(&mut a, 10);
            let n2 = open_sc(&mut a, 20, v6, 49001, &[8; 1600], opts, c).1;
            assert_eq!((a.transport_info(id).unwrap().syn_data_acked, has_cookie(&a, 20, local, remote), n2, parse(&packet(&mut a, 20)).payload, a.connect_fast_open(20, addresses(v6, 49002).0, remote, b"no agreement").unwrap().1),
                (true, false, 900, &[8; 900][..], 0));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3
//= type=test
//= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option.
//# Without a cached server MSS, the amount of data in the SYN packet is limited to the default MSS of 536 bytes for IPv4 [RFC1122] and 1220 bytes for IPv6 [RFC2460].
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Deliberate Linux-style deviation (c167): without a cached server MSS, SYN data is sized for the MSS this end offers (Linux's advmss: route/receive limit, user MSS, advertised-MSS cap), bounded by the path, less the whole 40-byte option space, as Linux 6.12 tcp_send_syn_data does (mss_clamp = advmss unless tcp_fastopen_cache_get supplies the cached MSS; space = __tcp_mtu_to_mss(pmtu) - MAX_TCP_OPTION_SPACE). On a 1500-byte path that is 1420 bytes for IPv4 and 1400 for IPv6 (1180 for IPv6 without path MTU discovery), not 496. A SYN-ACK acknowledging only part of the data gets the rest retransmitted after establishment (tcp_rcv_fastopen_synack). A cached server MSS still bounds the data, and the peer MSS defaults 536/1220 still apply to a SYN-ACK without an MSS option. The Fast Open option with the server cookie is included as the quote says; only the 536-byte default is not followed. Erratum 8015 remains Held for Document Update.
//# Otherwise, include the Fast Open option with the cookie of the server. Include any data up to the cached server MSS or default 536 bytes.
#[test]
fn absent_synack_mss_keeps_cookie_supplied_and_protected_admission_cold() {
    let data: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
    for (v6, res) in [(false, false), (true, true)] {
        for mode in 0..3 {
            let ((mut a, opts), (mut b, _), (_, remote)) = (tfo_endpoint(1, 1460, false, 1, res), tfo_endpoint(2, 940, false, 1, false), addresses(v6, 49800));
            let l = tfo_listener(&mut b, remote, 4);
            if mode != 0 { b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); }
            for r in 0..3u64 {
                let (now, local) = (r * 4_000_000, addresses(v6, 49800 + r as u16).0);
                let (id, n) = match mode {
                    0 => a.connect_fast_open(now, local, remote, &data),
                    1 => a.connect_fast_open_with_server_cookie(now, local, remote, &data, opts, Some(cookie(&[7; 16]))),
                    _ => a.connect_fast_open_with_policy(now, local, remote, &data, opts, FastOpenClientPolicy::ApplicationProtected),
                }.unwrap();
                let syn = emit(&mut a, now, id, res); deliver(&mut b, now + 1, &syn);
                assert_eq!((n, parse(&syn).payload), (if mode == 0 && r == 0 { 0 } else if r < 2 { cold(v6) } else { 900 }, &data[..n]));
                let mut reply = packet(&mut b, now + 2);
                if r == 0 { assert_eq!(&reply.1[20..22], &[2, 4]); reply.1[20..24].fill(1); repair_cache_checksum(reply.0, &mut reply.1); }
                deliver(&mut a, now + 3, &reply); deliver(&mut b, now + 4, &emit(&mut a, now + 3, id, res));
                let child = b.accept(l).unwrap(); a.write(id, &data[n..]).unwrap();
                let stream = emit(&mut a, now + 5, id, res); if v6 && r == 0 { assert!(parse(&stream).payload.len() > 496); }
                deliver(&mut b, now + 5, &stream);
                assert_eq!(drive_stream(&mut a, &mut b, id, child, res, now + 10, 200_000, 16, data.len()), data);
            }
        }
    }
}

#[test]
fn supplied_cookie_resource_bounds_reserved_and_transfer() {
    for (mss, user_mss, path, cap, exp) in [(360, None, 1500, 8192, 320), (1460, Some(100), 1500, 8192, 60), (1460, None, 300, 8192, 240), (1460, None, 1500, 31, 31), (1460, Some(20), 1500, 8192, 0)] {
        let mut cfg = EndpointConfig::default(); (cfg.connection.mss, cfg.connection.timestamps, cfg.connection.send_ip_payload_limit) = (mss, false, path);
        let opts = ActiveOpenOptions { user_mss, send_capacity: cap, ..ActiveOpenOptions::from(&cfg.connection) };
        let (mut a, (_, remote)) = (make_endpoint(cfg, 1, 0), addresses(false, 49700)); a.enable_fast_open().unwrap();
        let n = open_sc(&mut a, 0, false, 49700, &[7; 1600], opts, cookie(&[7; 16])).1;
        let syn = packet(&mut a, 0); deliver(&mut a, 1, &cache_reply(&syn, 940, None)); packet(&mut a, 1);
        assert_eq!((n, a.connect_fast_open_with_policy(20, addresses(false, 49701).0, remote, &[7; 1600], opts, FastOpenClientPolicy::ApplicationProtected).unwrap().1), (exp, exp));
    }
    let ((mut a, dfl), (local, remote), zero) = (client(), addresses(false, 49300), req_cookie());
    assert_eq!(a.connect_fast_open_with_server_cookie(20, local, remote, b"x", ActiveOpenOptions { user_mss: Some(0), ..dfl }, Some(zero)), Err(Error::InvalidArgument.into()));
    for abandon in [false, true] {
        let (mut a, opts) = client(); a.enable_output_reservations().unwrap();
        let (id, _) = open_sc(&mut a, 0, false, 49300, b"hello", opts, zero);
        if abandon { let (_, _, att) = res_poll(&mut a, 0, Some(id)); a.abandon_transmit(att).unwrap(); assert!(!a.accept_transmit(0, att).unwrap()); }
        else { let (syn, _) = res_reject_retry(&mut a, 0, Some(id), 0); deliver(&mut a, 10, &cache_reply(&syn, 1460, None)); assert!(a.transport_info(id).unwrap().syn_data_acked); }
    }
    for v6 in [false, true] {
        let ((local, remote), (mut boot, _), (mut b, _), (mut a, opts)) = (addresses(v6, 49500), client(), tfo_endpoint(2, 1460, false, 1, false), client());
        let l = tfo_listener(&mut b, remote, 4); boot.connect_fast_open(0, local, remote, &[]).unwrap(); xfer(&mut boot, &mut b, 0, 10);
        let acc = open_sc(&mut a, 0, v6, 49501, &[3; 1600], opts, parse(&packet(&mut b, 20)).options.fast_open.unwrap()).1;
        xfer(&mut a, &mut b, 0, 50); let child = b.accept(l).unwrap(); assert_eq!(acc, cold(v6)); read_eq(&mut b, child, &[3; 1600][..acc]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Supplied cookies use the existing first-SYN-only data/option selection; actual timer retry drops both, as Linux's tcp_send_syn_data (cookie.len = -1 for SYN retries, data in its own skb), and records no service failure.
//# To deal with network or servers dropping SYN packets with payload or unknown options, when the SYN timer fires, the client SHOULD retransmit a SYN packet without data and Fast Open options.
#[test]
fn supplied_cookie_timeout_retries_without_option_or_data_and_keeps_fast_open() {
    for v6 in [false, true] {
        let ((mut a, opts), (local, remote), zero) = (client(), addresses(v6, 49200), req_cookie());
        let (id, n) = open_sc(&mut a, 0, v6, 49200, b"hello", opts, zero);
        assert_eq!((n, parse(&packet(&mut a, 0)).payload), (5, &b"hello"[..]));
        a.on_timeout(1_000_000, 64).unwrap(); let retry = packet(&mut a, 1_000_000);
        assert!(parse(&retry).payload.is_empty() && parse(&retry).options.fast_open.is_none()
            && a.can_defer_scoped_fast_open(1_000_000, local.ip(), remote, None, Some(zero), FastOpenClientPolicy::RequireCookie).unwrap());
        deliver(&mut a, 1_000_010, &cache_reply(&retry, 1460, None));
        let p1 = packet(&mut a, 1_000_010); let n2 = open_sc(&mut a, 1_000_020, v6, 49201, b"later", opts, zero).1; let p2 = packet(&mut a, 1_000_020);
        assert_eq!((a.transport_info(id).unwrap().syn_data_acked, parse(&p1).payload, n2, parse(&p2).options.fast_open, parse(&p2).payload),
            (false, &b"hello"[..], 5, Some(zero), &b"later"[..]));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
//= type=test
//= reason=Only an explicit server-provided/agreed zero cookie is admitted through the supplied-cookie API; default misses still request a cookie. The protected server and client opt in independently.
//# For such applications the server may choose to generate a trivial or even a zero-length cookie to improve performance by avoiding the cookie generation and verification.
#[test]
fn supplied_zero_cookie_interoperates_with_protected_server_and_delivers_once() {
    for v6 in [false, true] {
        let ((mut a, opts), (_, remote), mut b) = (client(), addresses(v6, 49400), endpoint(2, v6));
        b.enable_fast_open().unwrap(); let l = tfo_listener(&mut b, remote, 1);
        b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        let (id, n) = open_sc(&mut a, 0, v6, 49400, b"request", opts, req_cookie());
        let syn = xfer(&mut a, &mut b, 0, 10); let child = b.accept(l).unwrap();
        assert_eq!((n, b.state(child)), (7, Ok(State::SynReceived))); read_eq(&mut b, child, b"request");
        deliver(&mut b, 10, &syn); assert_eq!(b.readable_bytes(child), Ok(0));
        xfer(&mut b, &mut a, 20, 30); xfer(&mut a, &mut b, 30, 40);
        assert_eq!((a.acknowledged(id).unwrap(), b.state(child)), (7, Ok(State::Established)));
    }
}
