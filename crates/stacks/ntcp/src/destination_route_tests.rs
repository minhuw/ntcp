use crate::test_support::{addr4, v4, v6};
use crate::*;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

fn endpoint(limit: usize) -> Endpoint {
    Endpoint::new(
        EndpointConfig {
            max_connections: 8, max_route_policies: limit,
            connection: ConnectionConfig {
                pmtud: Some(PmtudConfig::new(1500)), initial_window: InitialWindow::Iw10,
                timestamps: false, nagle: false, delayed_ack_us: 0, ..Default::default()
            },
            ..Default::default()
        },
        [1; 32], 0, |_| true,
    ).unwrap()
}

fn policy(mtu: u32, mss: u16, low: u32) -> RoutePolicy {
    RoutePolicy { mtu: Some(mtu), advertised_mss: Some(mss), initial_search_low: Some(low), ..Default::default() }
}

fn transmit(e: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) {
    let mut b = [0; 2048];
    let p = e.poll_transmit(now, &mut b, 64).unwrap().packet.unwrap();
    (p, b[..p.len].to_vec())
}

fn ips(ipv4: bool) -> (IpAddr, IpAddr, IpAddr, IpAddr) {
    if ipv4 { (v4(1), v4(2), v4(3), v4(4)) } else { (v6(1), v6(2), v6(3), v6(4)) }
}

#[test]
fn destination_policy_active_passive_atomic_update_and_validation() {
    for ipv4 in [true, false] {
        let (local, peer, other, _) = ips(ipv4);
        let (mtu, low) = if ipv4 { (640, 552) } else { (1280, 1280) };
        let mut e = endpoint(4);
        e.set_destination_route(0, peer, Some(policy(mtu, 600, low))).unwrap();
        e.set_destination_route(0, other, Some(policy(1400, 900, 1300))).unwrap();
        let active = e.connect(0, SocketAddr::new(local, 40000), SocketAddr::new(peer, 8080)).unwrap();
        let (p, b) = transmit(&mut e, 0);
        assert_eq!((wire::parse(p.ip, &b).unwrap().options.mss, e.path_mtu_info(active).unwrap().unwrap().current_mtu), (Some(600), mtu));
        let listener = e.listen(SocketAddr::new(local, 8080), 4).unwrap();
        let ip = IpMetadata { source: other, destination: local };
        let mut buf = [0; 128];
        let n = wire::encode(ip, wire::Header {
            source_port: 40001, destination_port: 8080, sequence: 100, acknowledgment: 0,
            flags: wire::SYN, window: 50000, urgent_pointer: 0,
        }, &[2, 4, 5, 180], &[], &mut buf).unwrap();
        e.input(1, ip, &buf[..n]).unwrap();
        let (p, b) = transmit(&mut e, 1);
        let synack = wire::parse(p.ip, &b).unwrap();
        assert_eq!(synack.options.mss, Some(900));
        let n = wire::encode(ip, wire::Header {
            source_port: 40001, destination_port: 8080, sequence: 101,
            acknowledgment: synack.header.sequence.wrapping_add(1), flags: wire::ACK, window: 50000, urgent_pointer: 0,
        }, &[], &[], &mut buf).unwrap();
        e.input(2, ip, &buf[..n]).unwrap();
        let accepted = e.accept(listener).unwrap();
        let info = e.path_mtu_info(accepted).unwrap().unwrap();
        assert_eq!((info.current_mtu, info.search_low, info.search_high), (1400, 1300, 1400));
    }

    // Atomic update across held/unheld connections and future opens.
    let mut e = endpoint(4);
    let peer = v4(2);
    let orig = policy(640, 600, 552);
    e.set_destination_route(0, peer, Some(orig)).unwrap();
    let one = e.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let two = e.connect(0, addr4(1, 40001), addr4(2, 8080)).unwrap();
    let other = e.connect(0, addr4(1, 40002), addr4(3, 8080)).unwrap();
    e.enable_output_reservations().unwrap();
    let (_, token) = e.poll_reserved_transmit_for(0, two, &mut [0; 2048], 64).unwrap();
    let before = (e.path_mtu_info(one).unwrap(), e.path_mtu_info(two).unwrap(), e.path_mtu_info(other).unwrap(), e.next_deadline());
    assert_eq!(e.set_destination_route(1000, peer, Some(policy(1500, 1460, 552))), Err(EndpointError::OutputReserved));
    assert_eq!((e.destination_route(peer), e.path_mtu_info(one).unwrap(), e.path_mtu_info(two).unwrap(), e.path_mtu_info(other).unwrap(), e.next_deadline()), (Some(orig), before.0, before.1, before.2, before.3));
    assert!(e.accept_transmit(1, token.unwrap()).unwrap());
    crate::allocation_tests::fail_after(0, || e.set_destination_route(2, peer, Some(policy(1500, 1460, 552)))).unwrap();
    assert_eq!((e.path_mtu_info(one).unwrap().unwrap().route_mtu, e.path_mtu_info(two).unwrap().unwrap().route_mtu, e.path_mtu_info(other).unwrap(), e.transport_info(one).unwrap().advertised_mss), (Some(1500), Some(1500), before.2, 600));
    let next = e.connect(3, addr4(1, 40003), addr4(2, 8080)).unwrap();
    assert_eq!(e.transport_info(next).unwrap().advertised_mss, 1460);
    e.set_destination_route(4, peer, None).unwrap();
    assert_eq!((e.destination_route(peer), e.path_mtu_info(one).unwrap().unwrap().route_mtu), (None, None));

    // Validation, capacity, allocation failure, and tighter defaults intersection.
    let mut e = endpoint(1);
    assert!(crate::allocation_tests::fail_after(0, || e.set_destination_route(1000, peer, Some(orig))).is_err());
    assert_eq!(e.destination_route(peer), None);
    e.set_destination_route(1, peer, Some(orig)).unwrap();
    assert_eq!(e.set_destination_route(1000, v4(3), Some(orig)), Err(EndpointError::LimitReached));
    assert!(e.set_destination_route(1000, peer, Some(policy(500, 0, 552))).is_err());
    assert_eq!(e.destination_route(peer), Some(orig));
    e.set_destination_route(2, peer, None).unwrap();
    e.set_destination_route(3, v4(3), Some(policy(1280, 900, 1024))).unwrap();
    let mut defaults = ConnectionConfig { advertised_mss: Some(500), pmtud: Some(PmtudConfig::new(1500)), ..Default::default() };
    defaults.pmtud.as_mut().unwrap().route_mtu = Some(1280);
    assert!(policy(1500, 1460, 1024).validate(&defaults, true).is_ok());
    let mut e = Endpoint::new(EndpointConfig { connection: defaults, ..Default::default() }, [1; 32], 0, |_| true).unwrap();
    e.set_destination_route(0, peer, Some(policy(1500, 1460, 1024))).unwrap();
    let id = e.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    assert_eq!((e.path_mtu_info(id).unwrap().unwrap().current_mtu, e.transport_info(id).unwrap().advertised_mss), (1280, 500));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=TCP actor: endpoint protocol defaults plus bounded destination policies independently select initial effective MTU/search bounds for active and passive peers in IPv4/IPv6. Connectionless-protocol defaults are outside this TCP implementation; the shared IP-layer path cache (ntcp-path PathService) and OS route lookup are not claimed by this test.
//# Implementations MAY use different heuristics to select the initial effective Path MTU for each protocol. Connectionless protocols and protocols that do not support PLPMTUD SHOULD have their own default value for the initial effective Path MTU, which can be set to a more conservative (smaller) value than the initial value used by TCP and other protocols that are well suited to PLPMTUD. There SHOULD be per-protocol and per-route limits on the initial effective Path MTU (eff_pmtu) and the upper searching limit (search_high). See Section 7.2 for further discussion.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
//= type=test
//= reason=Real destination lookup supplies independent initial effective/low/high values before construction; unrelated peer defaults and invalid-update atomicity are observed through public Endpoint APIs. Native parser and IO-preservation tests provide the application configuration path.
//# There SHOULD be per-protocol and per-route configuration options to override initial values for eff_pmtu and other PLPMTUD state variables.
fn destination_initial_effective_and_search_bounds_are_independent() {
    for ipv4 in [true, false] {
        let (local, one, two, other) = ips(ipv4);
        let mut e = endpoint(4);
        e.set_destination_route(0, one, Some(RoutePolicy {
            mtu: Some(1400), initial_mtu: Some(1320), initial_search_low: Some(1280), initial_search_high: Some(1380), ..Default::default()
        })).unwrap();
        e.set_destination_route(0, two, Some(RoutePolicy {
            mtu: Some(1500), initial_mtu: Some(1400), initial_search_low: Some(1300), initial_search_high: Some(1450), ..Default::default()
        })).unwrap();
        for (i, remote, expected) in [
            (0, one, (1320, 1280, 1380)),
            (1, two, (1400, 1300, 1450)),
            (2, other, (1500, if ipv4 { 1024 } else { 1280 }, 1500)),
        ] {
            let id = e.connect(1, SocketAddr::new(local, 40000 + i), SocketAddr::new(remote, 8080)).unwrap();
            let info = e.path_mtu_info(id).unwrap().unwrap();
            assert_eq!((info.current_mtu, info.search_low, info.search_high), expected);
        }
    }
}
