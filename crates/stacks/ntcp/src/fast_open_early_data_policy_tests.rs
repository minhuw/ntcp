use super::*;
use std::{format, vec};

fn server() -> Endpoint {
    Endpoint::new(
        EndpointConfig {
            max_connections: 32,
            max_listeners: 4,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 8192,
                receive_capacity: 8192,
                nagle: false,
                timestamps: false,
                ..Default::default()
            },
            ..Default::default()
        },
        [42; 32],
        0,
        |_| true,
    )
    .unwrap()
}

fn pair(v6: bool, port: u16) -> (SocketAddr, SocketAddr) {
    if v6 {
        (format!("[2001:db8::1]:{port}").parse().unwrap(), "[2001:db8::2]:40000".parse().unwrap())
    } else {
        (format!("192.168.0.1:{port}").parse().unwrap(), "192.0.2.1:40000".parse().unwrap())
    }
}

fn inject_flags(
    ep: &mut Endpoint,
    local: SocketAddr,
    remote: SocketAddr,
    token: &str,
    payload: &[u8],
    flags: u8,
) -> ConnectionId {
    let ip = ip_meta(remote.ip(), local.ip());
    let valid = crate::fast_open::issue(&[42; 32], local.ip(), remote.ip(), 0);
    let raw = match token {
        "absent" => vec![],
        "empty" => vec![34, 2, 1, 1],
        "valid" => {
            let mut v = vec![34, 10];
            v.extend_from_slice(valid.as_bytes());
            v.extend([1, 1]);
            v
        }
        "invalid" => {
            let mut v = vec![34, 10];
            v.extend_from_slice(&[0x7b; 8]);
            v.extend([1, 1]);
            v
        }
        "malformed" => vec![34, 3, 0, 1],
        "duplicate" => vec![34, 2, 34, 2],
        "experimental" => vec![254, 4, 0xf9, 0x89],
        _ => panic!(),
    };
    let mut outbound = raw.clone();
    let mut off = 0;
    while off < outbound.len() {
        match outbound[off] {
            0 => break,
            1 => off += 1,
            _ => {
                if outbound[off] == 34 {
                    outbound[off] = 253;
                }
                off += usize::from(outbound[off + 1]);
            }
        }
    }
    let mut bytes = vec![0; 128];
    let n = wire::encode(
        ip,
        seg_hdr(remote.port(), local.port(), 100, 0, flags, 8192),
        &outbound,
        payload,
        &mut bytes,
    )
    .unwrap();
    bytes[20..20 + raw.len()].copy_from_slice(&raw);
    bytes[16..18].fill(0);
    let csum = wire::checksum(ip, &bytes[..n]).unwrap();
    bytes[16..18].copy_from_slice(&csum.to_be_bytes());
    ep.input(0, ip, &bytes[..n]).unwrap();
    ep.connection_id(Tuple { local, remote }).unwrap()
}

fn inject(ep: &mut Endpoint, local: SocketAddr, remote: SocketAddr, token: &str, payload: &[u8]) -> ConnectionId {
    inject_flags(ep, local, remote, token, payload, wire::SYN)
}

fn reply(ep: &mut Endpoint) -> (ConnectionId, u32, Option<FastOpenCookie>) {
    let (child, cookie, ack) = response(ep);
    (child, ack, cookie)
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-2
//= type=test
//= reason=Default per-listener RequireCookie and independent disabled service/listener state are exercised; choosing protected policy never enables TFO.
//# TCP implementations MUST NOT use TFO by default, but only use TFO if requested explicitly by the application on a per-service-port basis.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
//= type=test
//= reason=Service and listener enablement remain independent of early-data authorization; disabled listeners keep ordinary handshake and no cookie response.
//# FastOpenEnabled: default is off. It MUST be turned on explicitly by the application. When this flag is off, the server does not perform any TFO-related operations and MUST ignore all cookie options.
//= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
//= type=test
//= reason=ApplicationProtected is an explicit host assertion of independent application defenses, not a proof of application security; tests show authorization replaces MAC checks only for this opt-in. Omitted-option wire behavior is a Linux-compatible choice.
//# cookies are not necessary if the server has application-level protection or is immune to these attacks.
#[test]
fn cookie_less_authorization_matrix_ipv4_ipv6() {
    let mut cells = 0;
    for v6 in [false, true] {
        for protected in [false, true] {
            for enabled in [false, true] {
                for token in ["absent", "empty", "valid", "invalid", "malformed", "duplicate", "experimental"] {
                    for data in [b"".as_slice(), b"early".as_slice()] {
                        let mut ep = server();
                        ep.enable_fast_open().unwrap();
                        let (local, remote) = pair(v6, 8080);
                        let l = ep.listen(local, 8).unwrap();
                        if enabled {
                            ep.set_listener_fast_open(l, 2).unwrap();
                        }
                        if protected {
                            ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
                        }
                        let id = inject(&mut ep, local, remote, token, data);
                        let (_, ack, resp_cookie) = reply(&mut ep);
                        let app = protected && (matches!(token, "empty" | "valid" | "invalid") || !data.is_empty());
                        let early = enabled && (token == "valid" || app);
                        assert_eq!(ack, 101 + if early { data.len() as u32 } else { 0 });
                        assert_eq!(ep.readable_bytes(id).unwrap(), if early { data.len() } else { 0 });
                        assert_eq!(ep.transport_info(id).unwrap().syn_data_acked, early && !data.is_empty());
                        assert_eq!(ep.accept(l).is_ok(), early);
                        assert_eq!(resp_cookie.is_some(), enabled && !protected && matches!(token, "empty" | "valid" | "invalid"));
                        cells += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cells, 112);
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
//= type=test
//= reason=Application-protected admissions reuse pending plus reset-debt quota; accepting/reading and a reset do not create new admission credit.
//# If this variable goes over a preset system limit, the server MUST disable TFO for all new connection requests until PendingFastOpenRequests drops below the system limit.
#[test]
fn cookieless_accept_and_read_do_not_release_pending_quota_or_reset_debt() {
    for v6 in [false, true] {
        let mut ep = server();
        ep.enable_fast_open().unwrap();
        let (local, mut remote) = pair(v6, 8080);
        let l = ep.listen(local, 8).unwrap();
        ep.set_listener_fast_open(l, 1).unwrap();
        ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        let first = inject(&mut ep, local, remote, "absent", b"early");
        reply(&mut ep);
        assert_eq!(ep.accept(l), Ok(first));
        assert_eq!(ep.read(first, &mut [0; 5]), Ok(5));
        remote.set_port(40001);
        let second = inject(&mut ep, local, remote, "absent", b"early");
        assert_eq!(reply(&mut ep).1, 101);
        assert_eq!(ep.readable_bytes(second), Ok(0));
        passive_reset(&mut ep, local, SocketAddr::new(remote.ip(), 40000), 106);
        assert_eq!(ep.state(first), Ok(State::Closed));
        ep.release(first).unwrap();
        remote.set_port(40002);
        let third = inject(&mut ep, local, remote, "absent", b"early");
        assert_eq!(reply(&mut ep).1, 101);
        assert_eq!(ep.readable_bytes(third), Ok(0));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
//= type=test
//# If the server believes it's under a DoS attack through other defense mechanisms, it can switch to regular Fast Open for listener sockets.
#[test]
fn live_protected_switch_authenticates_new_requests_for_both_cookie_policies() {
    for v6 in [false, true] {
        for policy in [
            FastOpenCookiePolicy::HmacSha256,
            #[cfg(feature = "tfo-linux-cookie")]
            super::linux::policy(),
        ] {
            let mut ep = server();
            ep.enable_fast_open().unwrap();
            ep.set_fast_open_cookie_policy(policy.clone());
            let (a, mut remote) = pair(v6, 8080);
            let (b, _) = pair(v6, 8081);
            let l = ep.listen(a, 16).unwrap();
            let neighbor = ep.listen(b, 8).unwrap();
            ep.set_listener_fast_open(l, 2).unwrap();
            ep.set_listener_fast_open(neighbor, 2).unwrap();
            send_syn(&mut ep, a, remote, Some(FastOpenCookie::request()), b"");
            let cookie = response(&mut ep).1.unwrap();
            for id in [l, neighbor] {
                ep.set_listener_fast_open_early_data_policy(id, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
            }
            remote.set_port(40001);
            send_syn(&mut ep, a, remote, None, b"early");
            ep.enable_output_reservations().unwrap();
            let mut bytes = [0; 2048];
            let (out, att) = ep.poll_reserved_transmit(0, &mut bytes, 64).unwrap();
            let tx = out.packet.unwrap();
            let child = tx.connection.unwrap();
            let orig = bytes[..tx.len].to_vec();
            let before = ep.buffer_bytes();
            ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::RequireCookie).unwrap();
            ep.set_fast_open_hmac_key([42; 32]);
            assert_eq!(ep.buffer_bytes(), before);
            assert_eq!(wire::parse(tx.ip, &orig).unwrap().header.acknowledgment, 106);
            assert!(ep.accept_transmit(0, att.unwrap()).unwrap());
            assert_eq!(ep.accept(l), Ok(child));
            assert_eq!(ep.read(child, &mut [0; 5]), Ok(5));
            let refresh_valid = matches!(policy, FastOpenCookiePolicy::HmacSha256);
            for (i, incoming) in [
                None,
                Some(FastOpenCookie::new(&[0x7b; 8]).unwrap()),
                Some(FastOpenCookie::request()),
                Some(cookie),
                Some(cookie),
            ].into_iter().enumerate() {
                remote.set_port(40100 + i as u16);
                send_syn(&mut ep, a, remote, incoming, b"early");
                let (id, resp_cookie, ack) = response(&mut ep);
                let admitted = i == 3;
                assert_eq!(ack, if admitted { 106 } else { 101 });
                assert_eq!(resp_cookie, (incoming.is_some() && (i < 3 || refresh_valid)).then_some(cookie));
                assert_eq!(ep.accept(l).is_ok(), admitted);
                if admitted {
                    assert_eq!(ep.read(id, &mut [0; 5]), Ok(5));
                }
            }
            remote.set_port(40200);
            send_syn(&mut ep, b, remote, None, b"early");
            let (id, c, ack) = response(&mut ep);
            assert_eq!((c, ack), (None, 106));
            assert_eq!(ep.accept(neighbor), Ok(id));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Server policy selection does not change the ordinary active-open path: cold client accepts zero initial data and sends a cookie request.
//# To open a TFO connection, the client MUST have obtained a cookie from the server:
#[test]
fn protected_server_policy_does_not_enable_cookieless_client_open() {
    let mut ep = server();
    ep.enable_fast_open().unwrap();
    let (local, remote) = pair(false, 8080);
    let l = ep.listen(local, 8).unwrap();
    ep.set_listener_fast_open(l, 1).unwrap();
    ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
    assert_eq!(ep.connect_fast_open(0, local, remote, b"client data").unwrap().1, 0);
    let mut bytes = [0; 2048];
    let tx = ep.poll_transmit(0, &mut bytes, 64).unwrap().packet.unwrap();
    let syn = wire::parse(tx.ip, &bytes[..tx.len]).unwrap();
    assert_eq!(syn.options.fast_open, Some(FastOpenCookie::request()));
    assert!(syn.payload.is_empty());
}

#[test]
fn cookieless_isolation_retransmit_syn_fin_reserved_and_setter_guards() {
    // Setter does not enable service or allocate.
    let mut ep = server();
    let (a, mut remote) = pair(false, 8080);
    let l = ep.listen(a, 8).unwrap();
    let before = ep.buffer_bytes();
    crate::allocation_tests::fail_after(0, || {
        ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap()
    });
    assert_eq!(ep.buffer_bytes(), before);
    assert!(ep.set_listener_fast_open(l, 1).is_err());
    ep.close_listener(l).unwrap();
    drain_ep(&mut ep, 0);
    assert_eq!(ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected), Err(EndpointError::InvalidHandle));

    // Retransmitted SYN does not redeliver, revocation is future-only, and SYN|FIN consumes quota.
    let mut ep = server();
    ep.enable_fast_open().unwrap();
    let l = ep.listen(a, 8).unwrap();
    ep.set_listener_fast_open(l, 1).unwrap();
    ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
    let id = inject(&mut ep, a, remote, "absent", b"early");
    reply(&mut ep);
    assert_eq!(ep.accept(l), Ok(id));
    assert_eq!(ep.read(id, &mut [0; 5]), Ok(5));
    assert_eq!(inject(&mut ep, a, remote, "absent", b"early"), id);
    assert_eq!(reply(&mut ep).1, 106);
    assert_eq!(ep.readable_bytes(id), Ok(0));
    ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::RequireCookie).unwrap();
    assert_eq!(inject(&mut ep, a, remote, "absent", b"early"), id);
    assert_eq!(reply(&mut ep).1, 106);

    // Reserved reject/abandon transactional metrics + SYN|FIN quota.
    for abandon in [false, true] {
        let mut ep = server();
        ep.enable_fast_open().unwrap();
        ep.enable_output_reservations().unwrap();
        let l = ep.listen(a, 8).unwrap();
        ep.set_listener_fast_open(l, 1).unwrap();
        ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        let id = inject(&mut ep, a, remote, "absent", b"early");
        let mut bytes = [0; 2048];
        let (_, att) = ep.poll_reserved_transmit_for(0, id, &mut bytes, 64).unwrap();
        ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::RequireCookie).unwrap();
        assert!(!ep.transport_info(id).unwrap().syn_data_acked);
        if abandon {
            assert!(ep.abandon_transmit(att.unwrap()).unwrap());
            assert!(!ep.transport_info(id).unwrap().syn_data_acked);
        } else {
            assert!(ep.reject_unsubmitted(att.unwrap()).unwrap());
            let (_, retry) = ep.poll_reserved_transmit_for(0, id, &mut bytes, 64).unwrap();
            ep.accept_transmit(0, retry.unwrap()).unwrap();
            assert!(ep.transport_info(id).unwrap().syn_data_acked);
        }
    }
    let mut ep = server();
    ep.enable_fast_open().unwrap();
    let l = ep.listen(a, 8).unwrap();
    ep.set_listener_fast_open(l, 1).unwrap();
    ep.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
    let id = inject_flags(&mut ep, a, remote, "absent", b"", wire::SYN | wire::FIN);
    assert_eq!(reply(&mut ep).1, 102);
    assert_eq!(ep.accept(l), Ok(id));
    assert_eq!(ep.read(id, &mut [0; 1]), Ok(0));
    remote.set_port(40001);
    let blocked = inject(&mut ep, a, remote, "absent", b"early");
    assert_eq!(reply(&mut ep).1, 101);
    assert_eq!(ep.readable_bytes(blocked), Ok(0));
}
