use super::common::{Side, path_of, read_all, submit_ok, svc};
use super::*;
use core::net::Ipv4Addr;
use ntcp::{ExpectedTimestamps, Ipv4RegistrationError, RegisteredOption, SourceRoute, TimestampRequest};

fn exp(rr: u8, ts: u8) -> ExpectedRegistrations<'static> { ExpectedRegistrations { record_route: Some(rr), timestamp: Some(ExpectedTimestamps::Count(ts)) } }
fn direct_req() -> OutgoingIpv4Options { OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[], false).unwrap()), record_route_slots: Some(3), timestamp: Some(TimestampRequest::Times(3)) } }
fn planned(cfg: &EndpointConfig, t: Tuple, req: OutgoingIpv4Options, e: &ExpectedRegistrations<'_>) -> ManagedOpenOptions {
    let mut o = options(cfg, 24);
    (o.ipv4_options, o.registration) = (req, Some(Ipv4RegistrationPlan::new(t.local.ip(), t.remote.ip(), req, e).unwrap())); o
}
fn res(p: &Side) -> (usize, usize, path::Usage) { (p.0.binding_count(), p.0.lease_count(), p.0.paths().usage()) }
fn assert_planned(f: &[u8]) {
    let (ip, hdr, _, _) = ntcp_ip::quote_header(f).unwrap();
    let IpAddr::V4(o) = ip.source else { panic!() };
    assert_eq!((hdr, ntcp_ip::checksum(&f[..hdr]), &f[20..23], &f[23..27], &f[27..35], &f[35..39], &f[39..43], &f[43..52]),
        (52, 0, &[7u8, 15, 8][..], &o.octets()[..], &[0u8; 8][..], &[68u8, 16, 9, 0][..], &123u32.to_be_bytes()[..], &[0u8; 9][..]));
}
fn exchange(a: &mut Side, b: &mut Side, now: &mut u64) {
    for _ in 0..256 {
        *now += 10; let mut work = false;
        if let Some(f) = emit(&mut a.0, &mut a.1, *now) { assert_planned(&f); input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 12); work = true; }
        if let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 24); work = true; }
        if !work { return; }
    }
    panic!("planned exchange did not quiesce");
}
fn planned_pair(cfg: &EndpointConfig, now: &mut u64) -> (Side, Side, ConnectionId, ConnectionId) {
    let (local, remote) = addresses(false);
    let (mut a, mut b) = (managed(local, 171, cfg.clone()), managed(remote, 172, cfg.clone()));
    let l = b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, planned(cfg, Tuple { local, remote }, direct_req(), &exp(2, 2)), &mut a.0).unwrap();
    exchange(&mut a, &mut b, now);
    let child = b.1.accept(l).unwrap(); assert_eq!(a.1.state(id).unwrap(), State::Established);
    (a, b, id, child)
}

#[test]
fn planned_opens_validate_before_allocation_and_keep_route_on_pmtu_change() {
    use Ipv4RegistrationError::*;
    let (mut cfg, (local, remote)) = (config(10), addresses(false)); cfg.ipv4_options_enabled = true;
    let mut a = managed(local, 161, cfg.clone()); a.1.enable_fast_open().unwrap();
    let direct = direct_req();
    let plan = |req, e: &ExpectedRegistrations<'_>| Ipv4RegistrationPlan::new(local.ip(), remote.ip(), req, e).unwrap();
    let (hops, suffix) = ([Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(192, 0, 2, 10)], [Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(192, 0, 2, 11)]);
    let routed = |h: &[Ipv4Addr], s| OutgoingIpv4Options { source_route: Some(SourceRoute::new(h, s).unwrap()), record_route_slots: Some(4), timestamp: None };
    let rr_only = ExpectedRegistrations { record_route: Some(4), timestamp: None };
    let mut rej = vec![
        (OutgoingIpv4Options { timestamp: None, ..direct }, None, MissingExpectation { option: RegisteredOption::RecordRoute }),
        (OutgoingIpv4Options { record_route_slots: None, ..direct }, None, MissingExpectation { option: RegisteredOption::Timestamp }),
        (OutgoingIpv4Options { timestamp: Some(TimestampRequest::Times(4)), ..direct }, Some(plan(direct, &exp(2, 2))), PlanMismatch),
        (direct, Some(Ipv4RegistrationPlan::new(local.ip(), "192.0.2.3".parse().unwrap(), direct, &exp(2, 2)).unwrap()), PlanMismatch),
    ];
    for s in [false, true] { let st = Some(plan(routed(&hops, s), &rr_only)); rej.extend([(routed(&suffix, s), st, PlanMismatch), (routed(&hops, !s), st, PlanMismatch)]); }
    let before = res(&a);
    for (req, reg, err) in rej {
        let (mut o, refused) = (options(&cfg, 24), Err(ManagedError::Endpoint(EndpointError::Registration(err))));
        (o.ipv4_options, o.registration) = (req, reg);
        assert!(a.1.connect_with_path_provider(1, local, remote, o, &mut a.0) == refused && a.1.connect_fast_open_with_path_provider(1, local, remote, &[1; 10], o, None, FastOpenClientPolicy::ApplicationProtected, &mut a.0).map(|(id, _)| id) == refused && res(&a) == before && a.1.connection_id(Tuple { local, remote }).is_none() && selected(&mut a.1, 1).is_none());
    }

    let (local6, remote6) = addresses(true);
    let mut v6 = managed(local6, 163, cfg.clone()); v6.1.enable_fast_open().unwrap();
    let (mut o, before6, refused) = (options(&cfg, 24), res(&v6), Err(ManagedError::Endpoint(EndpointError::Registration(WrongFamily))));
    (o.ipv4_options, o.registration) = (direct, Some(plan(direct, &exp(2, 2))));
    assert!(v6.1.connect_with_path_provider(0, local6, remote6, o, &mut v6.0) == refused && v6.1.connect_fast_open_with_path_provider(0, local6, remote6, &[1; 10], o, None, FastOpenClientPolicy::ApplicationProtected, &mut v6.0).map(|(id, _)| id) == refused && res(&v6) == before6);

    let (IpAddr::V4(origin), IpAddr::V4(peer)) = (local.ip(), remote.ip()) else { panic!() };
    let (visits, mut port) = ([origin, peer], 2000);
    for (req, stated) in [(direct, exp(2, 2)), (OutgoingIpv4Options { timestamp: Some(TimestampRequest::AddressTimes(2)), ..direct }, exp(2, 2)), (OutgoingIpv4Options { timestamp: Some(TimestampRequest::Prespecified { addresses: [origin, peer, origin, peer], len: 2 }), ..direct }, ExpectedRegistrations { record_route: Some(2), timestamp: Some(ExpectedTimestamps::Prespecified(&visits)) }), (routed(&hops, false), rr_only), (routed(&hops, true), rr_only)] {
        for fo in [false, true] {
            port += 1; let loc = SocketAddr::new(local.ip(), port);
            let o = planned(&cfg, Tuple { local: loc, remote }, req, &stated);
            let id = if fo { a.1.connect_fast_open_with_path_provider(1, loc, remote, &[1; 10], o, None, FastOpenClientPolicy::ApplicationProtected, &mut a.0).unwrap().0 } else { a.1.connect_with_path_provider(1, loc, remote, o, &mut a.0).unwrap() };
            let ((bind, reg), (att, pkt, f)) = ((a.0.binding(id).unwrap(), a.0.registration(id).unwrap()), selected(&mut a.1, 1).unwrap());
            let (ip, hdr, _, _) = ntcp_ip::quote_header(&f).unwrap();
            assert_eq!((reg.authorized, reg.plan, pkt.connection, pkt.ipv4_options, ip.destination, hdr, &f[16..20]), (bind.snapshot.key(), o.registration.unwrap(), Some(id), req, remote.ip(), 20 + reg.plan.option_octets(), &req.source_route.unwrap().hops().first().copied().unwrap_or(peer).octets()[..]));
            let ctx = a.0.egress_context(&mut a.1, att).unwrap(); a.0.validate_egress(&mut a.1, ctx, &f, 0).unwrap(); assert!(a.1.accept_transmit(1, att).unwrap());
        }
    }

    let (mut cfg2, mut now) = (config(2), 0); cfg2.ipv4_options_enabled = true;
    let (mut a, mut b, id, child) = planned_pair(&cfg2, &mut now);
    let (auth, path) = (a.0.registration(id).unwrap().authorized, path_of(&a, id));
    a.0.set_link_mtu(a.2.link(), 1600).unwrap(); a.0.trusted_decrease(now, path, 1100).unwrap(); svc(&mut a, now);
    let pay: Vec<u8> = (0..6000).map(|i| i as u8).collect(); a.1.write(id, &pay).unwrap(); exchange(&mut a, &mut b, &mut now);
    let bind = a.0.binding(id).unwrap();
    assert_eq!((bind.snapshot.pmtu_estimate(), bind.snapshot.key(), a.0.registration(id).unwrap().authorized, read_all(&mut b, child)), (Ok(1100), auth, auth, pay));
}

#[test]
fn route_replacement_and_removal_hold_output_until_revalidation() {
    use Ipv4RegistrationError::InsufficientRecords;
    let (mut cfg, mut now) = (config(2), 0); cfg.ipv4_options_enabled = true;
    let (mut a, mut b, id, child) = planned_pair(&cfg, &mut now);
    let (auth, pay) = (a.0.registration(id).unwrap().authorized, (0..4000).map(|i| (i * 7) as u8).collect::<Vec<_>>());
    a.1.write(id, &pay).unwrap(); now += 10;
    let prefix = emit(&mut a.0, &mut a.1, now).unwrap(); assert_planned(&prefix); input(&mut b.0, &mut b.1, b.2, now + 1, &prefix, 12);
    let (prog, (att, pkt, frame)) = (a.1.send_progress(id).unwrap(), selected(&mut a.1, now + 2).unwrap());
    let ctx = a.0.egress_context(&mut a.1, att).unwrap(); let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();

    let repl = a.0.replace_route(auth.route(), a.0.paths().route(auth.route()).unwrap()).unwrap();
    let mut sub = false;
    let refused = a.0.submit(&mut a.1, now + 3, tkt, ctx, &frame, 0, |_| { sub = true; BackendOutcome::Submitted }).unwrap_err();
    let cand = a.0.binding(id).unwrap().snapshot.key();
    assert!((refused.error, sub, a.1.send_progress(id).unwrap(), a.1.transmit_attempt_packet(att)) == (Error::StaleRoute, false, prog, Some(pkt)) && cand.route() == repl && cand != auth && a.0.registration(id).unwrap().authorized == auth);
    for (st, opt) in [(exp(4, 3), RegisteredOption::RecordRoute), (exp(3, 4), RegisteredOption::Timestamp)] {
        assert_eq!(a.0.revalidate_registration(&mut a.1, id, cand, &st), Err(Error::Endpoint(EndpointError::Registration(InsufficientRecords { option: opt, expected: 4, available: 3 }))));
    }
    assert_eq!((a.0.registration(id).unwrap().authorized, a.0.egress_context(&mut a.1, att).err(), a.0.revalidate_registration(&mut a.1, id, auth, &exp(3, 3))), (auth, Some(Error::StaleRoute), Err(Error::StaleRoute)));
    a.0.revalidate_registration(&mut a.1, id, cand, &exp(3, 3)).unwrap();
    let reg = a.0.registration(id).unwrap();
    assert!((reg.authorized, reg.plan.options()) == (cand, &direct_req()) && a.1.reject_unsubmitted(att).unwrap() && a.1.send_progress(id).unwrap() == prog);
    let (next, _, frame) = selected(&mut a.1, now + 4).unwrap(); assert_planned(&frame);
    let ctx = a.0.egress_context(&mut a.1, next).unwrap();
    assert!(a.0.submit(&mut a.1, now + 4, refused.ticket, ctx, &frame, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
    input(&mut b.0, &mut b.1, b.2, now + 5, &frame, 12); now += 10; exchange(&mut a, &mut b, &mut now);
    assert_eq!(read_all(&mut b, child), pay);

    now = 0; let (mut a, mut b, id, child) = planned_pair(&cfg, &mut now);
    let auth = a.0.registration(id).unwrap().authorized; let route = a.0.paths().route(auth.route()).unwrap();
    a.0.remove_route(auth.route()).unwrap(); a.1.write(id, b"held").unwrap(); now += 10;
    let (att, _, frame) = selected(&mut a.1, now).unwrap();
    assert_eq!((a.0.egress_context(&mut a.1, att).err(), a.0.revalidate_registration(&mut a.1, id, auth, &exp(2, 2))), (Some(Error::StaleRoute), Err(Error::StaleRoute)));
    let restored = a.0.add_route(route).unwrap();
    assert_eq!(a.0.egress_context(&mut a.1, att).err(), Some(Error::StaleRoute));
    let cand = a.0.binding(id).unwrap().snapshot.key();
    assert!(cand.route() == restored && cand != auth);
    a.0.revalidate_registration(&mut a.1, id, cand, &exp(2, 2)).unwrap();
    submit_ok(&mut a, now, att, &frame, 0); input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 12); exchange(&mut a, &mut b, &mut now);
    assert_eq!(read_all(&mut b, child), b"held");
}
