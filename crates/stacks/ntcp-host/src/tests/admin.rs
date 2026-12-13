use super::common::{
    STD_UDP, Side, admin_set_path, admin_set_route, admin_set_route_policy, apol, gso_cfg,
    learned_of, make_udp_side, nb_host, open_udp, p_snap, pair, pair_with, path_of,
    plain_v4_recv_caps, ptb_in, pump_with, read_all, route_of, snap_of, svc, unscoped,
};
use super::*;
use path::{AdminChange, AdminPolicy, AdminTarget, EffectivePolicy, EstimateProvenance, PolicySource};

const UP: u32 = 1450;
fn low(v6: bool) -> u32 { if v6 { 1400 } else { 1200 } }
fn udp_side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side { make_udp_side(local, id, cfg, STD_UDP) }
fn set_est(a: &mut Side, now: Instant, p: path::PathId, e: Option<u32>) -> Result<u64, Error> { admin_set_path(a, now, p, apol(false, e)) }
fn set_dis(a: &mut Side, r: path::RouteId, dis: bool, now: u64) { admin_set_route(a, now, r, apol(dis, None)); }
fn pump_within(a: &mut Side, b: &mut Side, now: &mut u64, limit: usize) { pump_with(a, b, now, |f| { assert!(f.len() <= limit, "{} > {limit}", f.len()); true }); }
fn expire(a: &mut Side, now: u64) { while a.1.next_deadline().is_some_and(|d| d <= now) { a.1.on_timeout(now, 32).unwrap(); } }
fn submit_next(a: &mut Side, now: u64) -> (Vec<u8>, Option<ntcp::DiscoveryIntent>) {
    let (att, _, mut f) = selected(&mut a.1, now).unwrap();
    let (intent, ctx) = (a.1.transmit_discovery_intent(att), a.0.egress_context(&mut a.1, att).unwrap());
    if a.0.clears_dont_fragment(ctx) { a.0.lease_df_clear(now, &mut f).unwrap(); }
    let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    assert!(a.0.submit(&mut a.1, now, t, ctx, &f, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
    (f, intent)
}
fn lowered_by_ptb(v6: bool, id: u64) -> (Side, Side, ConnectionId, u64) {
    let (mut a, mut b, tcp, _, mut now) = pair(v6, id, &config(2));
    a.1.write(tcp, &[1; 1400]).unwrap();
    let q = emit(&mut a.0, &mut a.1, now + 10).unwrap();
    assert_eq!(ptb_in(&mut a, now + 11, &q, low(v6)).1, Some(path::EstimateChange::Decreased));
    now += 12; assert_eq!(svc(&mut a, now).failed, 0);
    pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
    (a, b, tcp, now)
}
fn client(a: &Side, cap: &Administration, tcp: ConnectionId) -> ClientReport {
    let cs: Vec<_> = a.0.admin_clients(cap, &a.1, path_of(a, tcp)).unwrap().collect();
    assert!(cs.len() == 1 && cs[0].client == AdminClient::Tcp(tcp)); cs[0]
}
fn three(a: &Side, cap: &Administration, tcp: ConnectionId) -> (Option<u32>, u32, Option<u32>) {
    let adm = a.0.admin_path(cap, path_of(a, tcp)).unwrap();
    (adm.effective.estimate.map(|e| e.value), adm.accepted.unwrap().value, client(a, cap, tcp).usable_ip_packet)
}

#[test]
fn capability_binding_queries_and_estimate_comparison_rules() {
    let (cfg, (local, _)) = (config(2), addresses(false));
    let (mut a, mut b) = (managed(local, 9100, cfg.clone()), managed(local, 9100, cfg));
    let (foreign, owner) = (b.0.administration(), a.0.administration());
    let route = a.0.admin_routes(&owner).unwrap().next().unwrap().route;
    let ch = AdminChange { target: AdminTarget::Route(route), expected: 0, policy: apol(true, None) };
    assert_eq!((a.0.admin_routes(&foreign).err(), a.0.admin_paths(&foreign).err(), a.0.admin_ipv4_plateaus(&foreign), a.0.admin_validate(&foreign, 0, ch)),
        (Some(Error::Unauthorized), Some(Error::Unauthorized), Err(Error::Unauthorized), Err(Error::Unauthorized)));
    let rb = b.0.admin_routes(&foreign).unwrap().next().unwrap().route;
    let (cb, cand) = (b.0.admin_validate(&foreign, 0, AdminChange { target: AdminTarget::Route(rb), ..ch }).unwrap(), a.0.admin_validate(&owner, 0, ch).unwrap());
    assert_eq!((a.0.admin_apply(&owner, &mut a.1, cb), a.0.admin_apply(&foreign, &mut a.1, cand), a.0.paths().admin_revision()), (Err(Error::Unauthorized), Err(Error::Unauthorized), 0));
    assert_eq!((a.0.admin_apply(&owner, &mut a.1, cand), a.0.admin_apply(&owner, &mut a.1, cand), a.0.admin_validate(&owner, 0, ch)),
        (Ok(1), Err(Error::Path(path::Error::StaleGeneration)), Err(Error::Path(path::Error::StaleGeneration))));

    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut a, _b, tcp, _, now) = pair_with(udp_side(local, 9200 + u64::from(v6), &cfg), managed(remote, 9300 + u64::from(v6), cfg.clone()), &cfg, 0, local, remote);
        a.1.set_user_mss(tcp, Some(1000)).unwrap();
        let flow = open_udp(&mut a, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), 0);
        let (cap, path, route, hold) = (a.0.administration(), path_of(&a, tcp), route_of(&a, tcp), 600 * a.1.caller_timebase().units_per_second);
        assert_eq!(a.0.admin_select_route(&cap, path::IpPrefix::new((if v6 { "::" } else { "0.0.0.0" }).parse().unwrap(), 0).unwrap()), Ok(route));
        let (snap, rev) = (snap_of(&a, tcp), a.0.paths().revision());
        for (target, policy) in [(AdminTarget::Path(path), apol(false, Some(1500))), (AdminTarget::Route(route), apol(true, None))] {
            let cand = a.0.admin_validate(&cap, 0, AdminChange { target, expected: 0, policy }).unwrap();
            let aff: Vec<_> = a.0.admin_affected(&cap, &cand).unwrap().collect();
            assert!(aff.len() == 1 && aff[0].path == path && aff[0].candidate != aff[0].current);
            a.0.admin_apply(&cap, &mut a.1, cand).unwrap();
        }
        let (del, rep, cs) = (p_snap(&a, path), a.0.admin_path(&cap, path).unwrap(), a.0.admin_clients(&cap, &a.1, path).unwrap().collect::<Vec<_>>());
        assert_eq!((a.0.paths().revision(), del.learned_mtu(), del.ip_packet_budget().unwrap(), snap_of(&a, tcp), rep.effective, rep.accepted.unwrap().provenance),
            (rev + 2, snap.learned_mtu(), if v6 { 1280 } else { 1500 }, del, EffectivePolicy { discovery_disabled: Some(PolicySource::Route), estimate: Some(path::AdministrativeEstimate { value: 1500, source: PolicySource::Path }) }, EstimateProvenance::Unlearned));
        assert_eq!((cs.len(), cs[0].client, cs[0].transport.unwrap().user_mss, cs[0].usable_ip_packet, cs[1].client), (2, AdminClient::Tcp(tcp), Some(1000), Some(if v6 { 1280 } else { 1500 }), AdminClient::Udp(flow)));

        admin_set_route(&mut a, now, route, AdminPolicy::default());
        assert_eq!(a.0.admin_validate(&cap, u64::MAX - 1, AdminChange { target: AdminTarget::Path(path), expected: a.0.admin_path(&cap, path).unwrap().generation, policy: apol(false, Some(low(v6))) }), Err(Error::Path(path::Error::Exhausted)));
        let at = now + 100;
        set_est(&mut a, at, path, Some(low(v6))).unwrap();
        let (fresh, rev) = (p_snap(&a, path), a.0.paths().revision());
        let eq_c = a.0.admin_validate(&cap, at + 50, AdminChange { target: AdminTarget::Path(path), expected: a.0.admin_path(&cap, path).unwrap().generation, policy: apol(false, Some(low(v6))) }).unwrap();
        assert!(fresh.learned_mtu() == Some(low(v6)) && fresh.retry_not_before() == at + hold && snap_of(&a, tcp) == fresh && eq_c.plan().is_noop() && a.0.admin_apply(&cap, &mut a.1, eq_c).is_ok() && a.0.paths().revision() == rev);
        set_est(&mut a, at + 60, path, Some(1500)).unwrap();
        assert_eq!((learned_of(&a, path), p_snap(&a, path).administrative_estimate()), (Some(low(v6)), Some(1500)));
        set_est(&mut a, at + 70, path, None).unwrap();
        assert_eq!((learned_of(&a, path), p_snap(&a, path).retry_not_before()), (Some(low(v6)), at + hold));
    }
}

#[test]
fn targeted_probes_downward_caps_and_policy_revision_invalidation() {
    use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch};
    for v6 in [false, true] {
        for clip in [false, true] {
            let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9700 + 4 * u64::from(v6) + 2 * u64::from(clip));
            let (cap, path, hold) = (a.0.administration(), path_of(&a, tcp), snap_of(&a, tcp).retry_not_before());
            if clip { a.1.set_user_mss(tcp, Some(1350)).unwrap(); }
            set_est(&mut a, now, path, Some(UP)).unwrap();
            assert_eq!(three(&a, &cap, tcp), (Some(UP), low(v6), Some(low(v6))));
            a.1.write(tcp, &[2; 6000]).unwrap(); pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
            assert_eq!(client(&a, &cap, tcp).search, Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::Hold) }));
            now = hold; expire(&mut a, now); svc(&mut a, now);
            a.1.write(tcp, &[3; 20000]).unwrap();
            let ((probe, intent), size) = (submit_next(&mut a, now), if clip { 1350 + if v6 { 60 } else { 40 } } else { UP });
            assert_eq!((probe.len() as u32, intent.unwrap().ip_packet_len(), client(&a, &cap, tcp).search), (size, size, Some(AdministrativeSearch::Attempted { target: UP, size, clipped: clip.then_some(AdministrativeClip::Transport) })));
            input(&mut b.0, &mut b.1, b.2, now + 1, &probe, 0);
            input(&mut a.0, &mut a.1, a.2, now + 3, &emit(&mut b.0, &mut b.1, now + 2).unwrap(), 0);
            now += 4;
            assert_eq!((svc(&mut a, now).raised, three(&a, &cap, tcp)), (1, (Some(UP), size, Some(size))));
            pump_within(&mut a, &mut b, &mut now, size as usize);
            assert_eq!(a.1.path_mtu_info(tcp).unwrap().unwrap().search_high, UP);
        }
        // Failed targeted probe stays capped; downward set invalidates in-flight probe & persists across aging.
        let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9720 + u64::from(v6) * 2);
        let path = path_of(&a, tcp);
        set_est(&mut a, now, path, Some(UP)).unwrap();
        now = snap_of(&a, tcp).retry_not_before(); expire(&mut a, now);
        a.1.write(tcp, &[3; 20000]).unwrap();
        assert_eq!(submit_next(&mut a, now).0.len() as u32, UP);
        for _ in 0..8 {
            pump_within(&mut a, &mut b, &mut now, UP as usize - 1);
            if a.1.send_progress(tcp).unwrap().acknowledged == a.1.send_progress(tcp).unwrap().queued_end { break; }
            now = now.max(a.1.next_deadline().unwrap()); a.1.on_timeout(now, 32).unwrap();
        }
        assert_eq!((svc(&mut a, now).raised, a.1.path_mtu_info(tcp).unwrap().unwrap().search_high), (0, UP - 1));
        for v in [None, Some(UP)] { set_est(&mut a, now, path, v).unwrap(); assert_eq!(a.1.path_mtu_info(tcp).unwrap().unwrap().search_high, UP - 1); }

        let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9730 + u64::from(v6) * 2);
        let (cap, path, down) = (a.0.administration(), path_of(&a, tcp), if v6 { 1300 } else { 1100 });
        set_est(&mut a, now, path, Some(UP)).unwrap();
        now = snap_of(&a, tcp).retry_not_before(); expire(&mut a, now);
        a.1.write(tcp, &[3; 20000]).unwrap();
        let (probe, _) = submit_next(&mut a, now);
        set_est(&mut a, now + 1, path, Some(down)).unwrap();
        input(&mut b.0, &mut b.1, b.2, now + 2, &probe, 0);
        pump_within(&mut a, &mut b, &mut now, down as usize);
        assert_eq!((svc(&mut a, now).raised, three(&a, &cap, tcp)), (0, (Some(down), down, Some(down))));
        now = now.max(snap_of(&a, tcp).retry_not_before()) + 3600 * a.1.caller_timebase().units_per_second;
        expire(&mut a, now); svc(&mut a, now); a.1.write(tcp, &[4; 8000]).unwrap();
        pump_within(&mut a, &mut b, &mut now, down as usize);
        assert_eq!(learned_of(&a, path), Some(down));

        // Policy revision invalidates ordinary, disabled-sent, and probe results across disable/re-enable.
        for (probe, while_dis) in [(false, false), (true, false), (false, true)] {
            let (cfg, (local, remote), id) = (config(2), addresses(v6), 9740 + 8 * u64::from(v6) + 4 * u64::from(probe) + 2 * u64::from(while_dis));
            let (mut a, mut b, tcp, _, mut now) = pair_with(managed_identified(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()), &cfg, 0, local, remote);
            if probe { a.1.write(tcp, &[1; 500]).unwrap(); pump(&mut a, &mut b, &mut now); a.1.write(tcp, &[2; 20000]).unwrap(); } else { a.1.write(tcp, &[2; 1448]).unwrap(); }
            let (route, path, before) = (route_of(&a, tcp), path_of(&a, tcp), a.1.path_mtu_info(tcp).unwrap().unwrap());
            now += 10; if while_dis { set_dis(&mut a, route, true, now); }
            let (frame, intent) = submit_next(&mut a, now);
            assert!(intent.is_some() == probe && (!while_dis || (frame.len() <= if v6 { 1280 } else { 576 } && (v6 || frame[6] & 0x40 == 0))));
            input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 0);
            if !while_dis { set_dis(&mut a, route, true, now + 1); }
            set_dis(&mut a, route, false, now + 1);
            input(&mut a.0, &mut a.1, a.2, now + 3, &emit(&mut b.0, &mut b.1, now + 2).unwrap(), 0);
            assert_eq!((a.1.path_mtu_info(tcp).unwrap().unwrap().search_low, svc(&mut a, now + 4).raised, learned_of(&a, path)), (before.search_low, 0, None));
        }
    }
    let (mut a, _b, tcp, _, now) = pair(true, 9990, &config(2));
    let (cap, before) = (a.0.administration(), a.0.binding(tcp).unwrap());
    a.0.set_link_mtu(before.snapshot.key().link(), 1400).unwrap();
    a.0.admin_set_ipv4_plateaus(&cap, &mut a.1, path::Ipv4Plateaus::new(&[1400, 1000, 576, 68]).unwrap()).unwrap();
    assert!(a.0.paths().is_dirty(before.client).unwrap() && snap_of(&a, tcp) == before.snapshot && (svc(&mut a, now).applied, snap_of(&a, tcp).first_hop_mtu()) == (1, 1400));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The owner's discovery-disable flag on a path, or on the route it resolves through, set through Host::administration and by the ntcp-pathctl utility (8201-080), caps that path's IPv6 packet budget at the IPv6 minimum link MTU of 1280 octets (PathSnapshot::ip_packet_budget), counting every IP header and any Fragment header; the uncapped network estimate is still the one compared with administrative values, and an administrative value above 1280 stays cached. Every packet the Host sends on the path obeys it: Host::admin_apply applies the budget to existing TCP connections in the same transaction (reservation-safe budget application keeps submitted prefixes) and future connections are created under it, the submission barrier refuses a larger packet, each physical software-GSO segment is cut to it, UDP Refuse admits only datagrams that fit whole, Fragment mode and Echo replies cut packets to at most 1280 octets, and Host::udp_send's payload limit follows the same budget. Connections created with PMTUD disabled enforce the same ceiling on their own (8201-004); the path flag is the separate administrative control. Tests: ntcp-host src/tests/admin.rs (existing and future TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, and every physical GSO segment of an aggregate held across the disable and of new aggregates, at most 1280 octets), emitter.rs discovery_disable_caps_ipv6_flows_at_1280_and_refuses_probes and ingress.rs echo_replies_on_a_discovery_disabled_ipv6_route_are_at_most_1280; the integration/rfc_host admin and native-admin cases capture every IPv6 packet of tun_echo and the native runtime (existing and new TCP connections, control segments and UDP source fragments) at most 1280 octets after ntcp-pathctl disables discovery on a path or route, with stream and datagram hashes intact, while a neighbor destination keeps 1500-octet packets.
//# The former can be accomplished by associating a flag with the path; when a packet is sent on a path with this flag set, the IP layer does not send packets larger than the IPv6 minimum link MTU.
fn ipv6_discovery_disable_caps_existing_and_future_tcp_at_1280() {
    let (cfg, (local, remote)) = (config(6), addresses(true));
    let (mut a, mut b) = (managed(local, 9960, cfg.clone()), managed(remote, 9961, cfg.clone()));
    let (lb, la, mut now) = (b.1.listen(remote, 4).unwrap(), a.1.listen(SocketAddr::new(local.ip(), 2000), 4).unwrap(), 0);
    let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    pump(&mut a, &mut b, &mut now);
    let peer = b.1.accept(lb).unwrap();
    a.1.write(tcp, &[1; 500]).unwrap(); pump(&mut a, &mut b, &mut now);
    a.1.write(tcp, &[2; 30000]).unwrap(); now += 10;
    assert!(emit(&mut a.0, &mut a.1, now).unwrap().len() > 1280);
    let (route, path) = (route_of(&a, tcp), path_of(&a, tcp));
    set_dis(&mut a, route, true, now);
    assert_eq!(a.1.managed_path(tcp).unwrap().ordinary_ip_budget, 1280);
    for _ in 0..8 { pump_within(&mut a, &mut b, &mut now, 1280); expire(&mut a, now); }
    assert_eq!(a.1.send_progress(tcp).unwrap().acknowledged, a.1.send_progress(tcp).unwrap().queued_end);
    let second = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1001), remote, options(&cfg, 0), &mut a.0).unwrap();
    pump_within(&mut a, &mut b, &mut now, 1280); b.1.accept(lb).unwrap();
    a.1.write(second, &[3; 10000]).unwrap();
    for _ in 0..4 { pump_within(&mut a, &mut b, &mut now, 1280); expire(&mut a, now); }
    assert_eq!((a.1.send_progress(second).unwrap().acknowledged, svc(&mut a, now).raised), (a.1.send_progress(second).unwrap().queued_end, 0));
    a.1.close(tcp).unwrap(); b.1.close(peer).unwrap(); pump_within(&mut a, &mut b, &mut now, 1280);
    a.1.abort(second).unwrap(); pump_within(&mut a, &mut b, &mut now, 1280);
    b.1.connect_with_path_provider(now + 10, SocketAddr::new(remote.ip(), 9000), SocketAddr::new(local.ip(), 2000), options(&cfg, 0), &mut b.0).unwrap();
    pump_within(&mut a, &mut b, &mut now, 1280); assert!(a.1.accept(la).is_ok());
    b.1.connect_with_path_provider(now + 20, SocketAddr::new(remote.ip(), 9001), SocketAddr::new(local.ip(), 4444), options(&cfg, 0), &mut b.0).unwrap();
    input(&mut a.0, &mut a.1, a.2, now + 31, &emit(&mut b.0, &mut b.1, now + 30).unwrap(), 0);
    let (att, pkt, f) = selected(&mut a.1, now + 32).unwrap();
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    assert!(pkt.connection.is_none() && f[53] & 0x04 != 0 && f.len() <= 1280 && a.0.egress_snapshot(&ctx).unwrap().ip_packet_budget() == Ok(1280));
    set_dis(&mut a, route, false, now + 33);
    assert_eq!((learned_of(&a, path), p_snap(&a, path).ip_packet_budget(), a.1.managed_path(tcp).unwrap().ordinary_ip_budget), (None, Ok(1500), 1500));

    // Software GSO held across IPv6 disable resplits <= 1280.
    let gcfg = gso_cfg(4);
    let (mut a, mut b, tcp, child, mut now) = pair_with(managed_configured(local, 9810, gcfg.clone(), true, None), managed(remote, 9811, gcfg.clone()), &gcfg, 0, local, remote);
    let pay: Vec<u8> = (0..12000).map(|i| (i * 7) as u8).collect();
    a.1.write(tcp, &pay[..6000]).unwrap();
    let (first, _) = submit_next(&mut a, now + 10);
    assert!(first.len() > 1280 && a.1.is_output_reserved(tcp));
    input(&mut b.0, &mut b.1, b.2, now + 11, &first, 0);
    let (held, _, f) = selected(&mut a.1, now + 12).unwrap();
    let (ctx, route) = (a.0.egress_context(&mut a.1, held).unwrap(), route_of(&a, tcp));
    let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    set_dis(&mut a, route, true, now + 13);
    let r = a.0.submit(&mut a.1, now + 14, t, ctx, &f, 0, |_| panic!()).unwrap_err();
    assert!(r.error == Error::Obsolete && a.1.reject_unsubmitted(held).unwrap());
    a.0.cancel_submission(r.ticket); now += 20;
    while a.1.is_output_reserved(tcp) { let (f, _) = submit_next(&mut a, now); assert!(f.len() <= 1280); input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0); }
    pump_within(&mut a, &mut b, &mut now, 1280);
    a.1.write(tcp, &pay[6000..]).unwrap(); pump_within(&mut a, &mut b, &mut now, 1280);
    assert_eq!(read_all(&mut b, child), pay);
}

#[test]
fn atomic_restriction_plateaus_aging_stateless_leases_and_dst_cache_clear() {
    let (mut cfg, (local, remote)) = (config(3), addresses(false)); cfg.ipv4_options_enabled = true;
    let (mut a, _b, plain, _, now) = pair_with(udp_side(local, 9970, &cfg), managed(remote, 9971, cfg.clone()), &cfg, 0, local, remote);
    let flow = open_udp(&mut a, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), 0);
    a.0.udp_path_limits(&a.1, flow, None).unwrap();
    let mut rec = options(&cfg, 0);
    (rec.ipv4_options.source_route, rec.ipv4_options.record_route_slots) = (Some(ntcp::SourceRoute::new(&[], false).unwrap()), Some(7));
    rec.registration = Some(ntcp::Ipv4RegistrationPlan::new(local.ip(), remote.ip(), rec.ipv4_options, &ExpectedRegistrations { record_route: Some(2), timestamp: None }).unwrap());
    let routed = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1001), remote, rec, &mut a.0).unwrap();
    let (cap, route, before) = (a.0.administration(), route_of(&a, plain), (a.0.paths().revision(), a.0.paths().admin_revision(), a.0.binding(plain).unwrap(), a.0.binding(routed).unwrap()));
    let cand = a.0.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected: 0, policy: apol(false, Some(68)) }).unwrap();
    assert_eq!(a.0.admin_apply(&cap, &mut a.1, cand), Err(Error::Endpoint(EndpointError::Connection(ntcp::Error::InvalidArgument))));
    assert_eq!((a.0.paths().revision(), a.0.paths().admin_revision(), a.0.binding(plain).unwrap(), a.0.binding(routed).unwrap()), before);
    admin_set_route_policy(&mut a, now, route, 0, apol(false, Some(576)));
    let table = path::Ipv4Plateaus::new(&[1400, 1000, 576, 68]).unwrap();
    a.0.admin_set_ipv4_plateaus(&cap, &mut a.1, table).unwrap();
    assert!(a.0.udp_path_change(flow).unwrap().unwrap().max_payload == 548 && (a.0.admin_ipv4_plateaus(&cap), snap_of(&a, plain).ipv4_plateaus()) == (Ok(table), Some(table)));
    assert!(a.0.admin_set_search_aging(&cap, &mut a.1, now, ntcp::SearchAging::Seconds(299)).is_err());
    a.0.admin_set_search_aging(&cap, &mut a.1, now, ntcp::SearchAging::Seconds(1800)).unwrap();
    let second = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1002), remote, options(&cfg, 0), &mut a.0).unwrap();
    svc(&mut a, now);
    assert_eq!((a.1.pmtud_policy(plain).unwrap().unwrap().search_aging, a.1.pmtud_policy(second).unwrap().unwrap().search_aging), (ntcp::SearchAging::Seconds(1800), ntcp::SearchAging::Seconds(1800)));

    // Held stateless lease never blocks restriction and is refused at submission.
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let a0 = if v6 { managed(local, 9992, cfg.clone()) } else { super::source_routes::routed(local, 9990, cfg.clone()) };
        let (mut a, mut b, tcp, _, mut now) = pair_with(a0, managed(remote, 9991, cfg.clone()), &cfg, 0, local, remote);
        b.1.connect_with_path_provider(now + 10, SocketAddr::new(remote.ip(), 9000), SocketAddr::new(local.ip(), 4444), options(&cfg, 0), &mut b.0).unwrap();
        let syn = emit(&mut b.0, &mut b.1, now + 20).unwrap();
        if v6 { input(&mut a.0, &mut a.1, a.2, now + 21, &syn, 0); } else { super::source_routes::receive(&mut a, now + 21, &syn, &[1, 2, 3, 4, 5, 6, 7, 8]); }
        let (att, pkt, f) = selected(&mut a.1, now + 22).unwrap();
        let (ctx, cap, route) = (a.0.egress_context(&mut a.1, att).unwrap(), a.0.administration(), route_of(&a, tcp));
        let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert!(pkt.connection.is_none() && a.0.admin_clients(&cap, &a.1, ctx.stamp().path()).unwrap().any(|c| c.client == AdminClient::OutputLease(att)));
        admin_set_route_policy(&mut a, now + 23, route, 0, if v6 { apol(true, Some(1300)) } else { apol(false, Some(f.len() as u32 - 1)) });
        let r = a.0.submit(&mut a.1, now + 24, t, ctx, &f, 0, |_| panic!()).unwrap_err();
        assert!(r.error == Error::Obsolete && a.1.reject_unsubmitted(att).unwrap());
        a.0.cancel_submission(r.ticket); a.0.collect(&a.1).unwrap();
        assert_eq!(a.0.ledger.pending_count(), 0);
        a.1.write(tcp, &[5; 300]).unwrap(); now += 30;
        let bgt = snap_of(&a, tcp).ip_packet_budget().unwrap() as usize;
        pump_within(&mut a, &mut b, &mut now, bgt);
    }

    // admin_apply rebind clears cached dst and neighbor, repopulated on next attempt.
    use core::net::Ipv4Addr;
    let (cfg1, own_mac, gw_mac) = (config(1), [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 0xfe]);
    let (lip, gw, rip) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 254), Ipv4Addr::new(198, 51, 100, 9));
    let mut host = nb_host(9250, &cfg1, 1, NeighborLimits::default(), NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 }, false, IcmpOutputLimits::default());
    let link = host.register_neighbor_port(InterfaceKey(1), 1500, plain_v4_recv_caps(), NdPort::new(own_mac)).unwrap().link();
    host.add_neighbor_address(link, lip).unwrap();
    let route = host.add_route(path::Route { destination: path::IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::Gateway(unscoped(IpAddr::V4(gw))), metric: 10 }).unwrap();
    host.add_static_neighbor(link, IpAddr::V4(gw), gw_mac, 0).unwrap();
    let mut ep = Endpoint::new(cfg1.clone(), [92; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap();
    let tcp = ep.connect_with_path_provider(0, SocketAddr::new(IpAddr::V4(lip), 4000), SocketAddr::new(IpAddr::V4(rip), 80), options(&cfg1, 0), &mut host).unwrap();
    let att = selected(&mut ep, 10).unwrap().0;
    let eg = host.egress_context(&mut ep, att).unwrap();
    assert_eq!((host.resolve_neighbor(eg, Owner::Tcp(tcp), 10), host.dst_held(&ep, tcp), host.neighbor_cached(eg, Owner::Tcp(tcp))), (Ok(NeighborHop::Resolved(gw_mac)), true, Some(gw_mac)));
    let cap = host.administration();
    let cand = host.admin_validate(&cap, 20, AdminChange { target: AdminTarget::Route(route), expected: 0, policy: apol(false, Some(1200)) }).unwrap();
    host.admin_apply(&cap, &mut ep, cand).unwrap();
    assert!(!host.dst_held(&ep, tcp) && host.neighbor_cached(eg, Owner::Tcp(tcp)).is_none() && ep.reject_unsubmitted(att).unwrap());
    let next_att = selected(&mut ep, 30).unwrap().0;
    let next_eg = host.egress_context(&mut ep, next_att).unwrap();
    assert_eq!((host.resolve_neighbor(next_eg, Owner::Tcp(tcp), 30), host.dst_held(&ep, tcp), host.neighbor_cached(next_eg, Owner::Tcp(tcp))), (Ok(NeighborHop::Resolved(gw_mac)), true, Some(gw_mac)));
}
