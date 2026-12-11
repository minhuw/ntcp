use super::common::Side;
use super::*;
use core::net::Ipv4Addr;
use ntcp::{ExpectedTimestamps, Ipv4RegistrationError, RegisteredOption, SourceRoute, TimestampRequest};

fn expected(rr: u8, ts: u8) -> ExpectedRegistrations<'static> {
    ExpectedRegistrations { record_route: Some(rr), timestamp: Some(ExpectedTimestamps::Count(ts)) }
}

fn direct_request() -> OutgoingIpv4Options {
    OutgoingIpv4Options {
        source_route: Some(SourceRoute::new(&[], false).unwrap()),
        record_route_slots: Some(3),
        timestamp: Some(TimestampRequest::Times(3)),
    }
}

fn planned(cfg: &EndpointConfig, tuple: Tuple, req: OutgoingIpv4Options, exp: &ExpectedRegistrations<'_>) -> ManagedOpenOptions {
    let mut open = options(cfg, 24);
    open.ipv4_options = req;
    open.registration = Some(Ipv4RegistrationPlan::new(tuple.local.ip(), tuple.remote.ip(), req, exp).unwrap());
    open
}

fn resources(p: &Side) -> (usize, usize, path::Usage) { (p.0.binding_count(), p.0.lease_count(), p.0.paths().usage()) }

fn assert_planned_area(frame: &[u8]) {
    let (ip, hdr, _, _) = ntcp_ip::quote_header(frame).unwrap();
    let IpAddr::V4(origin) = ip.source else { panic!() };
    assert_eq!((hdr, ntcp_ip::checksum(&frame[..hdr])), (52, 0));
    assert_eq!((&frame[20..23], &frame[23..27], &frame[27..35]), (&[7u8, 15, 8][..], &origin.octets()[..], &[0u8; 8][..]));
    assert_eq!((&frame[35..39], &frame[39..43], &frame[43..52]), (&[68u8, 16, 9, 0][..], &123u32.to_be_bytes()[..], &[0u8; 9][..]));
}

fn exchange(a: &mut Side, b: &mut Side, now: &mut u64) {
    for _ in 0..256 {
        *now += 10;
        let mut work = false;
        if let Some(f) = emit(&mut a.0, &mut a.1, *now) { assert_planned_area(&f); input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 12); work = true; }
        if let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 24); work = true; }
        if !work { return; }
    }
    panic!("planned exchange did not quiesce");
}

fn planned_pair(cfg: &EndpointConfig, now: &mut u64) -> (Side, Side, ConnectionId, ConnectionId) {
    let (local, remote) = addresses(false);
    let (mut a, mut b) = (managed(local, 171, cfg.clone()), managed(remote, 172, cfg.clone()));
    let listener = b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, planned(cfg, Tuple { local, remote }, direct_request(), &expected(2, 2)), &mut a.0).unwrap();
    exchange(&mut a, &mut b, now);
    let child = b.1.accept(listener).unwrap();
    assert_eq!(a.1.state(id).unwrap(), State::Established);
    (a, b, id, child)
}

fn read_all(p: &mut Side, id: ConnectionId, len: usize) -> Vec<u8> {
    let mut b = vec![0; len + 1];
    assert_eq!(p.1.read(id, &mut b).unwrap(), len);
    b.truncate(len);
    b
}

#[test]
fn planned_opens_validate_before_allocation_and_keep_route_on_pmtu_change() {
    use Ipv4RegistrationError::*;
    let mut cfg = config(10);
    cfg.ipv4_options_enabled = true;
    let (local, remote) = addresses(false);
    let mut a = managed(local, 161, cfg.clone());
    a.1.enable_fast_open().unwrap();
    let direct = direct_request();
    let plan = |req, exp: &ExpectedRegistrations<'_>| Ipv4RegistrationPlan::new(local.ip(), remote.ip(), req, exp).unwrap();
    let hops = [Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(192, 0, 2, 10)];
    let suffix = [hops[0], Ipv4Addr::new(192, 0, 2, 11)];
    let routed = |h: &[Ipv4Addr], strict| OutgoingIpv4Options { source_route: Some(SourceRoute::new(h, strict).unwrap()), record_route_slots: Some(4), timestamp: None };
    let rr_only = ExpectedRegistrations { record_route: Some(4), timestamp: None };

    let mut rejected = vec![
        (OutgoingIpv4Options { timestamp: None, ..direct }, None, MissingExpectation { option: RegisteredOption::RecordRoute }),
        (OutgoingIpv4Options { record_route_slots: None, ..direct }, None, MissingExpectation { option: RegisteredOption::Timestamp }),
        (OutgoingIpv4Options { timestamp: Some(TimestampRequest::Times(4)), ..direct }, Some(plan(direct, &expected(2, 2))), PlanMismatch),
        (direct, Some(Ipv4RegistrationPlan::new(local.ip(), "192.0.2.3".parse().unwrap(), direct, &expected(2, 2)).unwrap()), PlanMismatch),
    ];
    for strict in [false, true] {
        let stated = Some(plan(routed(&hops, strict), &rr_only));
        rejected.push((routed(&suffix, strict), stated, PlanMismatch));
        rejected.push((routed(&hops, !strict), stated, PlanMismatch));
    }
    let before = resources(&a);
    for (req, reg, err) in rejected {
        let mut open = options(&cfg, 24);
        (open.ipv4_options, open.registration) = (req, reg);
        let refused = Err(ManagedError::Endpoint(EndpointError::Registration(err)));
        assert_eq!(a.1.connect_with_path_provider(1, local, remote, open, &mut a.0), refused);
        assert_eq!(a.1.connect_fast_open_with_path_provider(1, local, remote, &[1; 10], open, None, FastOpenClientPolicy::ApplicationProtected, &mut a.0).map(|(id, _)| id), refused);
        assert_eq!((resources(&a), a.1.connection_id(Tuple { local, remote }).is_none(), selected(&mut a.1, 1).is_none()), (before, true, true));
    }

    let (local6, remote6) = addresses(true);
    let mut v6 = managed(local6, 163, cfg.clone());
    v6.1.enable_fast_open().unwrap();
    let mut open = options(&cfg, 24);
    (open.ipv4_options, open.registration) = (direct, Some(plan(direct, &expected(2, 2))));
    let before6 = resources(&v6);
    let refused = Err(ManagedError::Endpoint(EndpointError::Registration(WrongFamily)));
    assert_eq!(v6.1.connect_with_path_provider(0, local6, remote6, open, &mut v6.0), refused);
    assert_eq!(v6.1.connect_fast_open_with_path_provider(0, local6, remote6, &[1; 10], open, None, FastOpenClientPolicy::ApplicationProtected, &mut v6.0).map(|(id, _)| id), refused);
    assert_eq!(resources(&v6), before6);

    let (IpAddr::V4(origin), IpAddr::V4(final_peer)) = (local.ip(), remote.ip()) else { panic!() };
    let visits = [origin, final_peer];
    let addressed = OutgoingIpv4Options { timestamp: Some(TimestampRequest::AddressTimes(2)), ..direct };
    let prespecified = OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [origin, final_peer, origin, final_peer], len: 2 }), ..direct };
    let presp_exp = ExpectedRegistrations { record_route: Some(2), timestamp: Some(ExpectedTimestamps::Prespecified(&visits)) };
    let mut port = 2000;
    for (req, stated) in [(direct, expected(2, 2)), (addressed, expected(2, 2)), (prespecified, presp_exp), (routed(&hops, false), rr_only), (routed(&hops, true), rr_only)] {
        for fo in [false, true] {
            port += 1;
            let loc = SocketAddr::new(local.ip(), port);
            let open = planned(&cfg, Tuple { local: loc, remote }, req, &stated);
            let id = if fo {
                a.1.connect_fast_open_with_path_provider(1, loc, remote, &[1; 10], open, None, FastOpenClientPolicy::ApplicationProtected, &mut a.0).unwrap().0
            } else {
                a.1.connect_with_path_provider(1, loc, remote, open, &mut a.0).unwrap()
            };
            let (bind, reg) = (a.0.binding(id).unwrap(), a.0.registration(id).unwrap());
            assert_eq!((reg.authorized, reg.plan), (bind.snapshot.key(), open.registration.unwrap()));
            let (att, pkt, frame) = selected(&mut a.1, 1).unwrap();
            let (ip, hdr, _, _) = ntcp_ip::quote_header(&frame).unwrap();
            assert_eq!((pkt.connection, pkt.ipv4_options, ip.destination, hdr), (Some(id), req, remote.ip(), 20 + reg.plan.option_octets()));
            assert_eq!(&frame[16..20], &req.source_route.unwrap().hops().first().copied().unwrap_or(final_peer).octets());
            let ctx = a.0.egress_context(&mut a.1, att).unwrap();
            a.0.validate_egress(&mut a.1, ctx, &frame, 0).unwrap();
            assert!(a.1.accept_transmit(1, att).unwrap());
        }
    }

    // PMTU-only changes preserve authorized route.
    let mut cfg2 = config(2);
    cfg2.ipv4_options_enabled = true;
    let mut now = 0;
    let (mut a, mut b, id, child) = planned_pair(&cfg2, &mut now);
    let auth = a.0.registration(id).unwrap().authorized;
    let path = a.0.binding(id).unwrap().snapshot.path();
    a.0.set_link_mtu(a.2.link(), 1600).unwrap();
    a.0.trusted_decrease(now, path, 1100).unwrap();
    a.0.service_changes(&mut a.1, now).unwrap();
    let payload: Vec<u8> = (0..6000).map(|i| i as u8).collect();
    a.1.write(id, &payload).unwrap();
    exchange(&mut a, &mut b, &mut now);
    let bind = a.0.binding(id).unwrap();
    assert_eq!((bind.snapshot.pmtu_estimate(), bind.snapshot.key(), a.0.registration(id).unwrap().authorized), (Ok(1100), auth, auth));
    assert_eq!(read_all(&mut b, child, payload.len()), payload);
}

#[test]
fn route_replacement_and_removal_hold_output_until_revalidation() {
    use Ipv4RegistrationError::InsufficientRecords;
    let mut cfg = config(2);
    cfg.ipv4_options_enabled = true;
    let mut now = 0;
    let (mut a, mut b, id, child) = planned_pair(&cfg, &mut now);
    let auth = a.0.registration(id).unwrap().authorized;
    let payload: Vec<u8> = (0..4000).map(|i| (i * 7) as u8).collect();
    a.1.write(id, &payload).unwrap();
    now += 10;
    let prefix = emit(&mut a.0, &mut a.1, now).unwrap();
    assert_planned_area(&prefix);
    input(&mut b.0, &mut b.1, b.2, now + 1, &prefix, 12);
    let prog = a.1.send_progress(id).unwrap();
    let (att, pkt, frame) = selected(&mut a.1, now + 2).unwrap();
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();

    let route = auth.route();
    let repl = a.0.replace_route(route, a.0.paths().route(route).unwrap()).unwrap();
    let mut submitted = false;
    let refused = a.0.submit(&mut a.1, now + 3, tkt, ctx, &frame, 0, |_| { submitted = true; BackendOutcome::Submitted }).unwrap_err();
    assert_eq!((refused.error, submitted, a.1.send_progress(id).unwrap(), a.1.transmit_attempt_packet(att)), (Error::StaleRoute, false, prog, Some(pkt)));
    let cand = a.0.binding(id).unwrap().snapshot.key();
    assert!(cand.route() == repl && cand != auth && a.0.registration(id).unwrap().authorized == auth);

    for (stated, option) in [(expected(4, 3), RegisteredOption::RecordRoute), (expected(3, 4), RegisteredOption::Timestamp)] {
        assert_eq!(a.0.revalidate_registration(&mut a.1, id, cand, &stated), Err(Error::Endpoint(EndpointError::Registration(InsufficientRecords { option, expected: 4, available: 3 }))));
    }
    assert_eq!((a.0.registration(id).unwrap().authorized, a.0.egress_context(&mut a.1, att).err(), a.0.revalidate_registration(&mut a.1, id, auth, &expected(3, 3))), (auth, Some(Error::StaleRoute), Err(Error::StaleRoute)));
    a.0.revalidate_registration(&mut a.1, id, cand, &expected(3, 3)).unwrap();
    let reg = a.0.registration(id).unwrap();
    assert_eq!((reg.authorized, reg.plan.options()), (cand, &direct_request()));

    assert!(a.1.reject_unsubmitted(att).unwrap() && a.1.send_progress(id).unwrap() == prog);
    let (next, _, frame) = selected(&mut a.1, now + 4).unwrap();
    assert_planned_area(&frame);
    let ctx = a.0.egress_context(&mut a.1, next).unwrap();
    assert!(a.0.submit(&mut a.1, now + 4, refused.ticket, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    input(&mut b.0, &mut b.1, b.2, now + 5, &frame, 12);
    now += 10;
    exchange(&mut a, &mut b, &mut now);
    assert_eq!(read_all(&mut b, child, payload.len()), payload);

    // Route removal holds with StaleRoute until restored and revalidated.
    now = 0;
    let (mut a, mut b, id, child) = planned_pair(&cfg, &mut now);
    let auth = a.0.registration(id).unwrap().authorized;
    let route = a.0.paths().route(auth.route()).unwrap();
    a.0.remove_route(auth.route()).unwrap();
    a.1.write(id, b"held").unwrap();
    now += 10;
    let (att, _, frame) = selected(&mut a.1, now).unwrap();
    assert_eq!((a.0.egress_context(&mut a.1, att).err(), a.0.revalidate_registration(&mut a.1, id, auth, &expected(2, 2))), (Some(Error::StaleRoute), Err(Error::StaleRoute)));
    let restored = a.0.add_route(route).unwrap();
    assert_eq!(a.0.egress_context(&mut a.1, att).err(), Some(Error::StaleRoute));
    let cand = a.0.binding(id).unwrap().snapshot.key();
    assert!(cand.route() == restored && cand != auth);
    a.0.revalidate_registration(&mut a.1, id, cand, &expected(2, 2)).unwrap();
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    assert!(a.0.submit(&mut a.1, now, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 12);
    exchange(&mut a, &mut b, &mut now);
    assert_eq!(read_all(&mut b, child, 4), b"held");
}
