use super::*;
use crate::fast_open_tests::{deliver, raw_option_packet};
use std::{format, vec};

const PROT: FastOpenEarlyDataPolicy = FastOpenEarlyDataPolicy::ApplicationProtected;
const REQ: FastOpenEarlyDataPolicy = FastOpenEarlyDataPolicy::RequireCookie;

fn server() -> Endpoint {
    let mut cfg = EndpointConfig { max_connections: 32, max_listeners: 4, ..Default::default() };
    cfg.connection = ConnectionConfig { mss: 1460, send_capacity: 8192, receive_capacity: 8192, nagle: false, timestamps: false, ..Default::default() };
    make_endpoint(cfg, 42, 0)
}
fn pair(v6: bool, port: u16) -> (SocketAddr, SocketAddr) {
    if v6 { (format!("[2001:db8::1]:{port}").parse().unwrap(), "[2001:db8::2]:40000".parse().unwrap()) }
    else { (format!("192.168.0.1:{port}").parse().unwrap(), "192.0.2.1:40000".parse().unwrap()) }
}
fn prot_ep(v6: bool, lim: usize, reserved: bool) -> (Endpoint, ListenerId, SocketAddr, SocketAddr) {
    let (mut ep, (local, remote)) = (server(), pair(v6, 8080));
    ep.enable_fast_open().unwrap();
    if reserved { ep.enable_output_reservations().unwrap(); }
    let l = ep.listen(local, 8).unwrap();
    ep.set_listener_fast_open(l, lim).unwrap();
    ep.set_listener_fast_open_early_data_policy(l, PROT).unwrap();
    (ep, l, local, remote)
}
fn inject_flags(ep: &mut Endpoint, local: SocketAddr, remote: SocketAddr, token: &str, payload: &[u8], flags: u8) -> ConnectionId {
    let ip = ip_meta(remote.ip(), local.ip());
    let raw = match token {
        "absent" => vec![], "empty" => vec![34, 2, 1, 1], "malformed" => vec![34, 3, 0, 1],
        "duplicate" => vec![34, 2, 34, 2], "experimental" => vec![254, 4, 0xf9, 0x89],
        "valid" => fo_opt(crate::fast_open::issue(&[42; 32], local.ip(), remote.ip(), 0).as_bytes()),
        "invalid" => fo_opt(&[0x7b; 8]),
        _ => panic!(),
    };
    deliver(ep, 0, &raw_option_packet(ip, seg_hdr(remote.port(), local.port(), 100, 0, flags, 8192), &raw, payload));
    ep.connection_id(Tuple { local, remote }).unwrap()
}
fn inject(ep: &mut Endpoint, local: SocketAddr, remote: SocketAddr, token: &str, payload: &[u8]) -> ConnectionId {
    inject_flags(ep, local, remote, token, payload, wire::SYN)
}
fn reply(ep: &mut Endpoint) -> (ConnectionId, u32, Option<FastOpenCookie>) { let (c, ck, a) = response(ep); (c, a, ck) }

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
    for (v6, prot, enabled) in [(false, false, false), (false, false, true), (false, true, false), (false, true, true),
        (true, false, false), (true, false, true), (true, true, false), (true, true, true)] {
        for token in ["absent", "empty", "valid", "invalid", "malformed", "duplicate", "experimental"] {
            for data in [b"".as_slice(), b"early".as_slice()] {
                let (mut ep, (local, remote)) = (server(), pair(v6, 8080));
                ep.enable_fast_open().unwrap();
                let l = ep.listen(local, 8).unwrap();
                if enabled { ep.set_listener_fast_open(l, 2).unwrap(); }
                if prot { ep.set_listener_fast_open_early_data_policy(l, PROT).unwrap(); }
                let (id, (_, ack, rc)) = (inject(&mut ep, local, remote, token, data), reply(&mut ep));
                let early = enabled && (token == "valid" || (prot && (matches!(token, "empty" | "valid" | "invalid") || !data.is_empty())));
                assert_eq!((ack, ep.readable_bytes(id).unwrap(), ep.transport_info(id).unwrap().syn_data_acked, ep.accept(l).is_ok(), rc.is_some()),
                    (101 + if early { data.len() as u32 } else { 0 }, if early { data.len() } else { 0 }, early && !data.is_empty(), early,
                        enabled && !prot && matches!(token, "empty" | "valid" | "invalid")));
                cells += 1;
            }
        }
    }
    assert_eq!(cells, 112);
}

// An early accept has the data of the SYN to tell of, also while the SYN-ACK waits for the device. Until the handshake is
// complete a refresh of the connection takes the longer way, unlike in
// `a_connection_whose_output_is_reserved_reports_its_events_at_once`.
#[test]
fn an_early_accept_reports_its_data_while_the_syn_ack_is_reserved() {
    let (mut ep, l, local, remote) = prot_ep(false, 1, true);
    let id = inject(&mut ep, local, remote, "absent", b"early");
    assert!(ep.poll_reserved_transmit(0, &mut [0; 2048], 64).unwrap().1.is_some() && ep.is_output_reserved(id));
    while ep.next_event().is_some() {}
    assert_eq!(ep.accept(l), Ok(id));
    assert!(matches!(ep.next_event(), Some(Event::Connection(of, e)) if of == id && e.readable));
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
//= type=test
//= reason=Application-protected admissions reuse pending plus reset-debt quota; accepting/reading and a reset do not create new admission credit.
//# If this variable goes over a preset system limit, the server MUST disable TFO for all new connection requests until PendingFastOpenRequests drops below the system limit.
#[test]
fn cookieless_accept_and_read_do_not_release_pending_quota_or_reset_debt() {
    for v6 in [false, true] {
        let (mut ep, l, local, mut remote) = prot_ep(v6, 1, false);
        let first = inject(&mut ep, local, remote, "absent", b"early"); reply(&mut ep);
        assert_eq!((ep.accept(l), ep.read(first, &mut [0; 5])), (Ok(first), Ok(5)));
        remote.set_port(40001);
        let second = inject(&mut ep, local, remote, "absent", b"early");
        assert_eq!((reply(&mut ep).1, ep.readable_bytes(second)), (101, Ok(0)));
        passive_reset(&mut ep, local, SocketAddr::new(remote.ip(), 40000), 106);
        assert_eq!(ep.state(first), Ok(State::Closed)); ep.release(first).unwrap();
        remote.set_port(40002);
        let third = inject(&mut ep, local, remote, "absent", b"early");
        assert_eq!((reply(&mut ep).1, ep.readable_bytes(third)), (101, Ok(0)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
//= type=test
//# If the server believes it's under a DoS attack through other defense mechanisms, it can switch to regular Fast Open for listener sockets.
#[test]
fn live_protected_switch_authenticates_new_requests_for_both_cookie_policies() {
    for v6 in [false, true] {
        for pol in [FastOpenCookiePolicy::HmacSha256, #[cfg(feature = "tfo-linux-cookie")] super::linux::policy()] {
            let (mut ep, (a, mut remote), (b, _)) = (server(), pair(v6, 8080), pair(v6, 8081));
            ep.enable_fast_open().unwrap(); ep.set_fast_open_cookie_policy(pol.clone());
            let (l, neighbor) = (ep.listen(a, 16).unwrap(), ep.listen(b, 8).unwrap());
            for id in [l, neighbor] { ep.set_listener_fast_open(id, 2).unwrap(); }
            send_syn(&mut ep, a, remote, Some(req_cookie()), b"");
            let c = response(&mut ep).1.unwrap();
            for id in [l, neighbor] { ep.set_listener_fast_open_early_data_policy(id, PROT).unwrap(); }
            remote.set_port(40001); send_syn(&mut ep, a, remote, None, b"early");
            ep.enable_output_reservations().unwrap();
            let ((orig, child, att), before) = (res_poll(&mut ep, 0, None), ep.buffer_bytes());
            let child = child.unwrap();
            ep.set_listener_fast_open_early_data_policy(l, REQ).unwrap(); ep.set_fast_open_hmac_key([42; 32]);
            assert_eq!((ep.buffer_bytes(), parse(&orig).header.acknowledgment, ep.accept_transmit(0, att).unwrap(), ep.accept(l), ep.read(child, &mut [0; 5])),
                (before, 106, true, Ok(child), Ok(5)));
            let refresh_valid = matches!(pol, FastOpenCookiePolicy::HmacSha256);
            for (i, inc) in [None, Some(mk_cookie(&[0x7b; 8])), Some(req_cookie()), Some(c), Some(c)].into_iter().enumerate() {
                remote.set_port(40100 + i as u16); send_syn(&mut ep, a, remote, inc, b"early");
                let ((id, rc, ack), admitted) = (response(&mut ep), i == 3);
                assert_eq!((ack, rc, ep.accept(l).is_ok()), (if admitted { 106 } else { 101 }, (inc.is_some() && (i < 3 || refresh_valid)).then_some(c), admitted));
                if admitted { assert_eq!(ep.read(id, &mut [0; 5]), Ok(5)); }
            }
            remote.set_port(40200); send_syn(&mut ep, b, remote, None, b"early");
            let (id, rc, ack) = response(&mut ep);
            assert_eq!((rc, ack, ep.accept(neighbor)), (None, 106, Ok(id)));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Server policy selection does not change the ordinary active-open path: cold client accepts zero initial data and sends a cookie request.
//# To open a TFO connection, the client MUST have obtained a cookie from the server:
#[test]
fn protected_server_policy_does_not_enable_cookieless_client_open() {
    let (mut ep, _, local, remote) = prot_ep(false, 1, false);
    assert_eq!(ep.connect_fast_open(0, local, remote, b"client data").unwrap().1, 0);
    let syn = crate::fast_open_tests::packet(&mut ep, 0);
    assert_eq!((parse(&syn).options.fast_open, parse(&syn).payload.is_empty()), (Some(req_cookie()), true));
}

#[test]
fn cookieless_isolation_retransmit_syn_fin_reserved_and_setter_guards() {
    let (mut ep, (a, _)) = (server(), pair(false, 8080));
    let (l, before) = (ep.listen(a, 8).unwrap(), ep.buffer_bytes());
    crate::allocation_tests::fail_after(0, || ep.set_listener_fast_open_early_data_policy(l, PROT).unwrap());
    assert!(ep.buffer_bytes() == before && ep.set_listener_fast_open(l, 1).is_err());
    ep.close_listener(l).unwrap(); drain_ep(&mut ep, 0);
    assert_eq!(ep.set_listener_fast_open_early_data_policy(l, PROT), Err(EndpointError::InvalidHandle));
    let (mut ep, l, a, remote) = prot_ep(false, 1, false);
    let id = inject(&mut ep, a, remote, "absent", b"early"); reply(&mut ep);
    assert_eq!((ep.accept(l), ep.read(id, &mut [0; 5]), inject(&mut ep, a, remote, "absent", b"early"), reply(&mut ep).1, ep.readable_bytes(id)),
        (Ok(id), Ok(5), id, 106, Ok(0)));
    ep.set_listener_fast_open_early_data_policy(l, REQ).unwrap();
    assert_eq!((inject(&mut ep, a, remote, "absent", b"early"), reply(&mut ep).1), (id, 106));
    for abandon in [false, true] {
        let (mut ep, l, a, remote) = prot_ep(false, 1, true);
        let id = inject(&mut ep, a, remote, "absent", b"early");
        let (_, _, att) = res_poll(&mut ep, 0, Some(id));
        ep.set_listener_fast_open_early_data_policy(l, REQ).unwrap();
        assert!(!ep.transport_info(id).unwrap().syn_data_acked);
        if abandon { assert!(ep.abandon_transmit(att).unwrap() && !ep.transport_info(id).unwrap().syn_data_acked); }
        else {
            assert!(ep.reject_unsubmitted(att).unwrap());
            let (_, _, retry) = res_poll(&mut ep, 0, Some(id));
            ep.accept_transmit(0, retry).unwrap();
            assert!(ep.transport_info(id).unwrap().syn_data_acked);
        }
    }
    let (mut ep, l, a, mut remote) = prot_ep(false, 1, false);
    let id = inject_flags(&mut ep, a, remote, "absent", b"", wire::SYN | wire::FIN);
    assert_eq!((reply(&mut ep).1, ep.accept(l), ep.read(id, &mut [0; 1])), (102, Ok(id), Ok(0)));
    remote.set_port(40001);
    let blocked = inject(&mut ep, a, remote, "absent", b"early");
    assert_eq!((reply(&mut ep).1, ep.readable_bytes(blocked)), (101, Ok(0)));
}
