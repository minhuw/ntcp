// SPDX-License-Identifier: MIT
use super::*;

fn client() -> (Endpoint, ActiveOpenOptions) {
    tfo_endpoint(1, 1460, false, 1, false)
}

fn cold(v6: bool) -> usize {
    if v6 { 1220 - 40 } else { 1460 - 40 }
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
            let (mut a, options) = client();
            let cookie = wire::FastOpenCookie::new(token).unwrap();
            let (local, remote) = addresses(v6, 49000);
            assert!(a.can_defer_scoped_fast_open(0, local.ip(), remote, None, Some(cookie), FastOpenClientPolicy::RequireCookie).unwrap());
            let (id, n) = a.connect_fast_open_with_server_cookie(0, local, remote, &[7; 1600], options, Some(cookie)).unwrap();
            assert_eq!(n, cold(v6));
            let syn = packet(&mut a, 0);
            assert_eq!(parse(&syn).options.fast_open, Some(cookie));
            assert_eq!(parse(&syn).payload, &[7; 1600][..n]);
            deliver(&mut a, 10, &cache_reply(&syn, 940, None));
            assert!(a.transport_info(id).unwrap().syn_data_acked);
            packet(&mut a, 10);
            assert!(!a.has_fast_open_cookie(10, local.ip(), remote.ip()).unwrap());
            let (mut next, _) = addresses(v6, 49001);
            let (_, n) = a.connect_fast_open_with_server_cookie(20, next, remote, &[8; 1600], options, Some(cookie)).unwrap();
            assert_eq!(n, 900);
            assert_eq!(parse(&packet(&mut a, 20)).payload, &[8; 900]);
            next.set_port(49002);
            assert_eq!(a.connect_fast_open(20, next, remote, b"no agreement").unwrap().1, 0);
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
    for (v6, reserved) in [(false, false), (true, true)] {
        for mode in 0..3 {
            let (mut a, options) = tfo_endpoint(1, 1460, false, 1, reserved);
            let (_, remote) = addresses(v6, 49800);
            let (mut b, _) = tfo_endpoint(2, 940, false, 1, false);
            let listener = tfo_listener(&mut b, remote, 4);
            if mode != 0 {
                b.set_listener_fast_open_early_data_policy(listener, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
            }
            for round in 0..3u64 {
                let now = round * 4_000_000;
                let (local, _) = addresses(v6, 49800 + round as u16);
                let (id, n) = match mode {
                    0 => a.connect_fast_open(now, local, remote, &data),
                    1 => a.connect_fast_open_with_server_cookie(now, local, remote, &data, options, Some(wire::FastOpenCookie::new(&[7; 16]).unwrap())),
                    _ => a.connect_fast_open_with_policy(now, local, remote, &data, options, FastOpenClientPolicy::ApplicationProtected),
                }.unwrap();
                assert_eq!(n, if mode == 0 && round == 0 { 0 } else if round < 2 { cold(v6) } else { 900 });
                let syn = emit(&mut a, now, id, reserved);
                assert_eq!(parse(&syn).payload, &data[..n]);
                deliver(&mut b, now + 1, &syn);
                let mut reply = packet(&mut b, now + 2);
                if round == 0 {
                    assert_eq!(&reply.1[20..22], &[2, 4]);
                    reply.1[20..24].fill(1);
                    repair_cache_checksum(reply.0, &mut reply.1);
                }
                deliver(&mut a, now + 3, &reply);
                deliver(&mut b, now + 4, &emit(&mut a, now + 3, id, reserved));
                let child = b.accept(listener).unwrap();
                a.write(id, &data[n..]).unwrap();
                let stream = emit(&mut a, now + 5, id, reserved);
                if v6 && round == 0 {
                    assert!(parse(&stream).payload.len() > 496);
                }
                deliver(&mut b, now + 5, &stream);
                let got = drive_stream(&mut a, &mut b, id, child, reserved, now + 10, 200_000, 16, data.len());
                assert_eq!(got, data);
            }
        }
    }
}

#[test]
fn supplied_cookie_resource_bounds_reserved_and_transfer() {
    // Resource / path bounds for cold & learned admission.
    for (mss, user_mss, path, cap, exp) in [
        (360, None, 1500, 8192, 320),
        (1460, Some(100), 1500, 8192, 60),
        (1460, None, 300, 8192, 240),
        (1460, None, 1500, 31, 31),
        (1460, Some(20), 1500, 8192, 0),
    ] {
        let mut cfg = EndpointConfig::default();
        cfg.connection.mss = mss;
        cfg.connection.timestamps = false;
        cfg.connection.send_ip_payload_limit = path;
        let opts = ActiveOpenOptions { user_mss, send_capacity: cap, ..ActiveOpenOptions::from(&cfg.connection) };
        let mut a = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
        a.enable_fast_open().unwrap();
        let (local, remote) = addresses(false, 49700);
        let (_, n) = a.connect_fast_open_with_server_cookie(
            0, local, remote, &[7; 1600], opts, Some(wire::FastOpenCookie::new(&[7; 16]).unwrap()),
        ).unwrap();
        assert_eq!(n, exp);
        let syn = packet(&mut a, 0);
        deliver(&mut a, 1, &cache_reply(&syn, 940, None));
        packet(&mut a, 1);
        let (l2, _) = addresses(false, 49701);
        assert_eq!(a.connect_fast_open_with_policy(20, l2, remote, &[7; 1600], opts, FastOpenClientPolicy::ApplicationProtected).unwrap().1, exp);
    }
    // Invalid options are transactional; reserved reject/abandon preserve truthful progress.
    let (mut a, defaults) = client();
    a.enable_output_reservations().unwrap();
    let (local, remote) = addresses(false, 49300);
    let zero = wire::FastOpenCookie::request();
    assert_eq!(
        a.connect_fast_open_with_server_cookie(20, local, remote, b"x", ActiveOpenOptions { user_mss: Some(0), ..defaults }, Some(zero)),
        Err(EndpointError::Connection(Error::InvalidArgument))
    );
    for abandon in [false, true] {
        let (mut a, opts) = client();
        a.enable_output_reservations().unwrap();
        let (id, _) = a.connect_fast_open_with_server_cookie(0, local, remote, b"hello", opts, Some(zero)).unwrap();
        let mut bytes = [0; 2048];
        let (out, att) = a.poll_reserved_transmit_for(0, id, &mut bytes, 64).unwrap();
        let tx = out.packet.unwrap();
        let syn = (tx.ip, bytes[..tx.len].to_vec());
        let att = att.unwrap();
        if abandon {
            a.abandon_transmit(att).unwrap();
            assert!(!a.accept_transmit(0, att).unwrap());
        } else {
            a.reject_unsubmitted(att).unwrap();
            let (out, retry) = a.poll_reserved_transmit_for(0, id, &mut bytes, 64).unwrap();
            assert_eq!(&bytes[..out.packet.unwrap().len], syn.1.as_slice());
            a.accept_transmit(0, retry.unwrap()).unwrap();
            deliver(&mut a, 10, &cache_reply(&syn, 1460, None));
            assert!(a.transport_info(id).unwrap().syn_data_acked);
        }
    }
    // Real server cookie transferred to a cold client context.
    for v6 in [false, true] {
        let (local, remote) = addresses(v6, 49500);
        let (mut boot, _) = tfo_endpoint(1, 1460, false, 1, false);
        let (mut b, _) = tfo_endpoint(2, 1460, false, 1, false);
        let listener = tfo_listener(&mut b, remote, 4);
        boot.connect_fast_open(0, local, remote, &[]).unwrap();
        deliver(&mut b, 10, &packet(&mut boot, 0));
        let resp = packet(&mut b, 20);
        let obtained = parse(&resp).options.fast_open.unwrap();
        let (mut a, opts) = client();
        let (l2, _) = addresses(v6, 49501);
        let (_, acc) = a.connect_fast_open_with_server_cookie(0, l2, remote, &[3; 1600], opts, Some(obtained)).unwrap();
        assert_eq!(acc, cold(v6));
        deliver(&mut b, 50, &packet(&mut a, 0));
        let child = b.accept(listener).unwrap();
        let mut got = [0; 1600];
        assert_eq!(b.read(child, &mut got), Ok(acc));
        assert_eq!(&got[..acc], &[3; 1600][..acc]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Supplied cookies use the existing first-SYN-only data/option selection; actual timer retry drops both, as Linux's tcp_send_syn_data (cookie.len = -1 for SYN retries, data in its own skb), and records no service failure.
//# To deal with network or servers dropping SYN packets with payload or unknown options, when the SYN timer fires, the client SHOULD retransmit a SYN packet without data and Fast Open options.
#[test]
fn supplied_cookie_timeout_retries_without_option_or_data_and_keeps_fast_open() {
    for v6 in [false, true] {
        let (mut a, options) = client();
        let (local, remote) = addresses(v6, 49200);
        let zero = wire::FastOpenCookie::request();
        let (id, n) = a.connect_fast_open_with_server_cookie(0, local, remote, b"hello", options, Some(zero)).unwrap();
        assert_eq!(n, 5);
        assert_eq!(parse(&packet(&mut a, 0)).payload, b"hello");
        a.on_timeout(1_000_000, 64).unwrap();
        let retry = packet(&mut a, 1_000_000);
        assert!(parse(&retry).payload.is_empty() && parse(&retry).options.fast_open.is_none());
        assert!(a.can_defer_scoped_fast_open(1_000_000, local.ip(), remote, None, Some(zero), FastOpenClientPolicy::RequireCookie).unwrap());
        deliver(&mut a, 1_000_010, &cache_reply(&retry, 1460, None));
        assert!(!a.transport_info(id).unwrap().syn_data_acked);
        assert_eq!(parse(&packet(&mut a, 1_000_010)).payload, b"hello");
        let (next, _) = addresses(v6, 49201);
        assert_eq!(a.connect_fast_open_with_server_cookie(1_000_020, next, remote, b"later", options, Some(zero)).unwrap().1, 5);
        let p = packet(&mut a, 1_000_020);
        assert_eq!((parse(&p).options.fast_open, parse(&p).payload), (Some(zero), &b"later"[..]));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
//= type=test
//= reason=Only an explicit server-provided/agreed zero cookie is admitted through the supplied-cookie API; default misses still request a cookie. The protected server and client opt in independently.
//# For such applications the server may choose to generate a trivial or even a zero-length cookie to improve performance by avoiding the cookie generation and verification.
#[test]
fn supplied_zero_cookie_interoperates_with_protected_server_and_delivers_once() {
    for v6 in [false, true] {
        let (mut a, options) = client();
        let (local, remote) = addresses(v6, 49400);
        let mut b = endpoint(2, v6);
        b.enable_fast_open().unwrap();
        let listener = tfo_listener(&mut b, remote, 1);
        b.set_listener_fast_open_early_data_policy(listener, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        let (id, n) = a.connect_fast_open_with_server_cookie(
            0, local, remote, b"request", options, Some(wire::FastOpenCookie::request()),
        ).unwrap();
        assert_eq!(n, 7);
        let syn = packet(&mut a, 0);
        deliver(&mut b, 10, &syn);
        let child = b.accept(listener).unwrap();
        assert_eq!(b.state(child), Ok(State::SynReceived));
        let mut bytes = [0; 32];
        assert_eq!(b.read(child, &mut bytes), Ok(7));
        assert_eq!(&bytes[..7], b"request");
        deliver(&mut b, 10, &syn);
        assert_eq!(b.readable_bytes(child), Ok(0));
        deliver(&mut a, 30, &packet(&mut b, 20));
        assert_eq!(a.acknowledged(id).unwrap(), 7);
        deliver(&mut b, 40, &packet(&mut a, 30));
        assert_eq!(b.state(child), Ok(State::Established));
    }
}
