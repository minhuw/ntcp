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

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//# The TCP layer must track the PMTU for the destination of a connection; it should not send datagrams that would be larger than this. A simple implementation could ask the IP layer for this value (using the GET_MAXSIZES interface described in [1]) each time it created a new segment, but this could be inefficient. Moreover, TCP implementations that follow the "slow-start" congestion-avoidance algorithm [4] typically calculate and cache several other values derived from the PMTU. It may be simpler to receive asynchronous notification when the PMTU changes, so that these variables may be updated.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=PMTUD is configured per connection at creation; the owner's per-route and per-path discovery-disable flag is enforced through Host::administration (on IPv4 by leaving DF clear under the RFC 1122 sending limit) and set by the ntcp-pathctl utility. T13 supplies the mechanisms those controls build on: the Host IdentifierAllocator (every non-atomic IPv4 datagram the Host originates, fragmented or DF-clear, carries a leased Identification), the fragmenting datagram emitter and Host UDP Probe mode; it adds no administrative control. The administrative model exists: PathService stores owner policy (discovery disable and an administrative PMTU estimate) per forwarding route and per exact resolved path under compare-and-set generations and keeps a route's administrative restriction (the lowest value its estimate imposed on a path) across idle path eviction and upward sets until the route's estimate is cleared, and its outstanding administrative hold across clears as well, and installs later paths of the route under them, so reacquisition never promotes a deferred upward value; Host::administration issues a Host-instance-bound capability for query (the administrative estimate, the accepted network estimate with its provenance, each client's usable size, TCP transport ceilings, and the TCP and Echo adjunct search diagnostic), read-only candidate validation and apply. Each estimate operation compares with the path's accepted network estimate: a downward value lowers it at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same administration transaction and caps the search and confirmed growth while set; an equal value is a no-op; an upward value changes no accepted estimate, hold, search lower bound, current size or confirmed bound and defines a search transition: it caps TCP PLPMTUD and the Host Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it (clipped by the first-hop, transport and negative-evidence bounds; the deferral or clip is reported), so the accepted estimate grows only through an acknowledged or echoed unfragmented probe and PathService::confirm_delivery, and a failed targeted probe is not reopened by later revisions; clearing removes the cap for live and later paths and keeps every hold, while a live path incarnation keeps the accepted estimate a restriction lowered (no older larger value is restored), which relaxes only through confirmed delivery there. Size proof follows the final submitted bytes: a TCP record raises max_acked or search_low or reaches confirm_delivery only when its submitted packet was unfragmentable (IPv4 DF set, certified from Host::submit's physical receipt for managed output), so DF-clear IP_PMTUDISC_DONT output proves no size. Every change is one serialized Host::admin_apply transaction: it validates read-only every TCP binding on each affected path (complete option-bearing headers plus one payload octet), failing with nothing changed, then stores the policy and applies each binding's new snapshot, each UDP flow's change notification and the Echo adjunct state at once; best-effort output never blocks a change: a held stateless output lease is revalidated by the submission barrier and a queued ICMP message is sized at emission, exactly as after a trusted PTB decrease (one that no longer fits is refused or counted unsent), so a remote peer cannot hold the owner's restriction off; the IPv4 plateau table and RFC 4821 search aging (existing TCP connections at once, future ones before their first output) are administered through the same capability. The discovery-disable flag is enforced on existing and future users: no TCP PLPMTUD probe, Echo adjunct probe or UDP Probe-mode datagram (refused with DiscoveryDisabled) leaves a flagged path and the submission barrier refuses any packet above its ordinary budget; TCP stops size-search changes (probe success, implicit growth, isolated-loss narrowing, verification and black-hole fallback) while loss recovery continues; each change invalidates outstanding TCP and adjunct size results selected under the previous policy; and on IPv6 the path's packet budget is at most 1280 octets, which every physical packet of existing and newly created users obeys (Host tests: TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, each physical software-GSO segment of an aggregate held across the disable and of new aggregates, UDP Refuse and Fragment, and Echo replies). On IPv4 the flag leaves DF clear on the packets of the route or path whatever the upper layer requests (RFC 1191 section 6.6, the user's recorded decision B): TCP segments including control segments and connections created with PLPMTUD, whole UDP datagrams of Host::udp_send and Host::udp_send_datagram and Host source fragments of UDP Fragment mode and Echo replies (MF, offsets and the datagram's one Identification kept, every rewritten header checksum recomputed), each DF-clear datagram carrying an Identification leased from the Host allocator (the RFC 6864 ceiling holds output instead of reusing a value); its sending limit is the RFC 1122 section 3.3.3 EMTU_S: the owner's administrative value when set (never above the accepted estimate), otherwise at most 576 octets through a gateway or forwarder and the accepted estimate within the link MTU on-link, the packet budget existing and future TCP, UDP Refuse and Fragment, Echo replies and udp_datagram_limits use. The TCP submission barrier (Host::submit) refuses a DF-set IPv4 packet on such a path; Host::clears_dont_fragment and Host::lease_df_clear apply the rewrite at each physical submission in the native runtime (a route disable dominates the socket's IP_MTU_DISCOVER) and tun_echo, and DF-clear deliveries prove no size (Host tests in ntcp-host src/tests/ipv4_policy.rs, PathService tests of the on-link, gateway and forwarder limits). T12 stage 6 adds the system utility: the ntcp-path-control crate's opt-in local control socket (an absolute pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized on the accepted descriptor by its kernel SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with fixed-width fields, frame and page bounds derived from the largest encoded messages, bounded peer slots, per-pass work, frame-completion, reply-drain and idle deadlines, and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing), served from the owner loop of the native runtime (control.socket, control.allow_uids, separate from route.*; native descriptors and direct system calls on the owner thread, before the held-output early continue) and of tun_echo (NTCP_CONTROL_SOCKET), through the Host-bound administration capability, and the ntcp-pathctl utility: paginated route and path queries carrying a listing revision (generations, policy, the cached administrative estimate, the accepted estimate with provenance, the shared packet budget, holds and revisions, and per client the usable size, transport ceilings and deferred growth with its reason), discovery disable and enable and administrative estimate set and clear on a route or an exact path under compare-and-set generations, the IPv4 plateau table and search aging (real utility process round trips in ntcp-path-control tests/control.rs, the native runtime and tun_echo tests). Namespace evidence (integration/rfc_host admin and native-admin cases, both families): after a discovery disable set with ntcp-pathctl, captured IPv6 packets of existing and new TCP connections and UDP replies are at most 1280 octets and IPv4 packets carry DF clear with a distinct leased Identification within the 576-octet Forwarder limit, with stream and datagram hashes intact and a neighbor destination unaffected; re-enabling restores DF and the full size. Host::udp_send, the T9 whole-datagram API that tun_echo's Refuse-mode UDP echo replies use, leaves its IPv4 datagrams on such a route DF clear with a leased Identification as well, holding a datagram on identifier backpressure (UdpSendError::Backpressure) and refusing one above the sending limit with its payload limit (ntcp-host test disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams); the integration/rfc_host admin refuse case captures tun_echo's Refuse-mode replies after ntcp-pathctl disables discovery on its IPv4 path: DF clear, distinct nonzero Identifications and at most 576 octets, a larger reply refused locally with the 548-octet payload limit, while the neighbor destination keeps DF and re-enabling restores it. Route isolation of the IPv4 policy is shown in-process: ntcp-host test disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments disables one of two routes sharing a link and next hop, whose fragments leave DF clear while the other route keeps DF on its fragments; on the wire, the integration/rfc_host icmp route-isolation case gives the datagram_drive Host a second route (the same link and Forwarder next hop, selected by DSCP): after the owner disables discovery on its default route, that route's source fragments leave DF clear with one nonzero leased Identification per datagram and at most 576 octets, while the neighboring enabled route keeps DF on its fragments and the peer reassembles both. Re-enabling restores probing without stale size proof (integration/rfc_host admin reenable case, both families, tun_echo's Host Echo adjunct, no fragmented traffic before the disable): while the path is disabled its fragmented UDP replies create adjunct demand, yet no Echo Request leaves toward it; right after ntcp-pathctl re-enables discovery, and before any adjunct reply, the utility reports the accepted estimate with its provenance and the adjunct's usable size at their pre-disable values, so the DF-clear TCP and fragment deliveries made while disabled proved nothing; then an unfragmented Echo Request with DF set, above the connectionless effective size, leaves, and after its real Echo Reply only the adjunct's usable size grows (PathService answers NotLarger on the unlearned path).
//# - Specify that PMTU Discovery not be done on a given route.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=The ntcp-pathctl utility's estimate command (or set with estimate=OCTETS) sets or clears the owner's administrative PMTU estimate on a forwarding route, applied to every path resolved through it now and after idle eviction and reacquisition, or on an exact resolved path, under compare-and-set generations, bounded by the first hop and the family minimum; simultaneous route and path values intersect. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. The value is compared with the path's accepted network estimate, never with an earlier administrative request or a transport-clipped size: a lower value lowers the accepted estimate at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same transaction and caps search and confirmed growth while set; an identical value is a no-op; a higher value is cached as the administrative estimate and changes no accepted estimate, hold, search bound or current size: it caps TCP PLPMTUD and the Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it, so the route's PMTU grows to it only through an acknowledged or echoed unfragmented probe (PathService::confirm_delivery), and a failed targeted probe is not reopened; reacquisition through the route never promotes a deferred upward value. Clearing removes the cap and keeps every hold. Queries report the cached administrative estimate, the accepted estimate with its provenance and each client's usable size and transport ceilings separately. On a discovery-disabled IPv4 route the value is the RFC 1122 section 3.3.3 sending limit (actual knowledge, never above the accepted estimate). Endpoint::set_destination_route, set_route_mtu and lower_mss remain separate transport ceilings. Tests: ntcp-host src/tests/admin.rs (both families, deterministic caller time: downward fanout and hold arithmetic, equal no-op, an upward value deferred through the hold and then grown by a targeted probe exactly to the value, a failed targeted probe not reopened) and ipv4_policy.rs (a disabled route with a value sends at most it), ntcp-path tests/administration.rs (route and path precedence, eviction and reacquisition without promotion, single and bulk replacement) and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin case shows a downward set shrinking tun_echo's packets at once, an upward value recorded while the accepted estimate and packet sizes stay unchanged, and a disabled IPv4 path with a value of 1000 sending at most 1000 octets.
//# - Change the PMTU value associated with a given route.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//# A packetization layer (e.g., TCP) must use the PMTU for the path(s) in use by a connection; it should not send segments that would result in packets larger than the PMTU, except to probe during PMTU Discovery (this probe packet must not be fragmented to the PMTU). A simple implementation could ask the IP layer for this value each time it created a new segment, but this could be inefficient. An implementation typically caches other values derived from the PMTU. It may be simpler to receive asynchronous notification when the PMTU changes, so that these variables may be also updated.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The ntcp-pathctl utility's estimate command (or set with estimate=OCTETS) sets or clears the owner's administrative PMTU estimate on an exact resolved path or a forwarding route under compare-and-set generations, bounded by the first hop and the family minimum. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. The value is compared with the path's accepted network estimate, never with an earlier administrative request or a transport-clipped size: a lower value lowers the accepted estimate at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same transaction and caps search and confirmed growth while set; an identical value is a no-op; a higher value is cached as the administrative estimate and changes no accepted estimate, hold, search bound or current size: it caps TCP PLPMTUD and the Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it, so the path's PMTU grows to it only through an acknowledged or echoed unfragmented probe (PathService::confirm_delivery), and a failed targeted probe is not reopened. Clearing removes the cap and keeps every hold. Queries report the cached administrative estimate, the accepted estimate with its provenance and each client's usable size and transport ceilings separately. On a discovery-disabled IPv6 path the 1280-octet budget applies whatever the value (8201-082); a larger value stays cached. Tests: ntcp-host src/tests/admin.rs (both families, deterministic caller time: downward fanout and hold arithmetic, equal no-op, an upward value deferred through the hold and then grown by a targeted probe exactly to the value, a failed targeted probe not reopened), ntcp-path tests/administration.rs (route and path precedence, idle eviction without promotion, replacement) and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin case shows a downward set shrinking IPv6 packets at once and an upward set growing nothing.
//# - Change the PMTU value associated with a given path.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The owner's discovery-disable flag on a path, or on the route it resolves through, set through Host::administration and by the ntcp-pathctl utility (8201-080), caps that path's IPv6 packet budget at the IPv6 minimum link MTU of 1280 octets (PathSnapshot::ip_packet_budget), counting every IP header and any Fragment header; the uncapped network estimate is still the one compared with administrative values, and an administrative value above 1280 stays cached. Every packet the Host sends on the path obeys it: Host::admin_apply applies the budget to existing TCP connections in the same transaction (reservation-safe budget application keeps submitted prefixes) and future connections are created under it, the submission barrier refuses a larger packet, each physical software-GSO segment is cut to it, UDP Refuse admits only datagrams that fit whole, Fragment mode and Echo replies cut packets to at most 1280 octets, and Host::udp_send's payload limit follows the same budget. Connections created with PMTUD disabled enforce the same ceiling on their own (8201-004); the path flag is the separate administrative control. Tests: ntcp-host src/tests/admin.rs (existing and future TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, and every physical GSO segment of an aggregate held across the disable and of new aggregates, at most 1280 octets), emitter.rs discovery_disable_caps_ipv6_flows_at_1280_and_refuses_probes and ingress.rs echo_replies_on_a_discovery_disabled_ipv6_route_are_at_most_1280; the integration/rfc_host admin and native-admin cases capture every IPv6 packet of tun_echo and the native runtime (existing and new TCP connections, control segments and UDP source fragments) at most 1280 octets after ntcp-pathctl disables discovery on a path or route, with stream and datagram hashes intact, while a neighbor destination keeps 1500-octet packets.
//# The former can be accomplished by associating a flag with the path; when a packet is sent on a path with this flag set, the IP layer does not send packets larger than the IPv6 minimum link MTU.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//# When transmitting non-probes, the Packetization Layer SHOULD create packets of a size less than or equal to eff_pmtu.
#[test]
fn held_scalar_segments_and_probes_rejected_after_admin_lower_or_disable() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));

        // 1. Held scalar non-probe segment rejected after admin_apply lowers PMTU, both via
        //    prepare_connected_submission and via freshly granted egress_context + submit.
        let (mut a, mut b, tcp, _, mut now) = pair_with(
            managed_identified(local, 9400 + u64::from(v6) * 2, cfg.clone()),
            managed(remote, 9401 + u64::from(v6) * 2, cfg.clone()),
            &cfg, 0, local, remote,
        );
        a.1.write(tcp, &[0x11; 1400]).unwrap();
        let (att, _, frame) = selected(&mut a.1, now + 10).unwrap();
        let target = low(v6);
        assert!(frame.len() > target as usize && a.1.transmit_discovery_intent(att).is_none());
        let route = route_of(&a, tcp);
        admin_set_route(&mut a, now + 11, route, apol(false, Some(target)));
        assert!(a.0.prepare_connected_submission(&mut a.1, att, now + 12, &frame, 0, false).unwrap().is_none());
        let fresh_ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let tkt = a.0.submission_ticket(&mut a.1, fresh_ctx).unwrap();
        let mut calls = 0usize;
        let err = a.0.submit(&mut a.1, now + 12, tkt, fresh_ctx, &frame, 0, |_| {
            calls += 1;
            BackendOutcome::Submitted
        }).unwrap_err();
        assert_eq!((err.error, calls), (Error::Obsolete, 0));
        a.0.cancel_submission(err.ticket);
        assert!(a.1.reject_unsubmitted(att).unwrap());
        now += 20;
        pump_within(&mut a, &mut b, &mut now, target as usize);
        assert_eq!(a.1.send_progress(tcp).unwrap().acknowledged, a.1.send_progress(tcp).unwrap().queued_end);

        // 2. Held scalar non-probe segment rejected after admin_apply disables discovery (even
        //    after DF is cleared on IPv4 and with a freshly granted post-disable EgressContext).
        let (mut a, mut b, tcp, _, mut now) = pair_with(
            managed_identified(local, 9410 + u64::from(v6) * 2, cfg.clone()),
            managed(remote, 9411 + u64::from(v6) * 2, cfg.clone()),
            &cfg, 0, local, remote,
        );
        a.1.write(tcp, &[0x22; 1400]).unwrap();
        let (att, _, mut frame) = selected(&mut a.1, now + 10).unwrap();
        let dis_limit = if v6 { 1280 } else { 576 };
        assert!(frame.len() > dis_limit);
        let route = route_of(&a, tcp);
        admin_set_route(&mut a, now + 11, route, apol(true, None));
        if !v6 {
            a.0.lease_df_clear(now + 12, &mut frame).unwrap();
        }
        assert!(a.0.prepare_connected_submission(&mut a.1, att, now + 12, &frame, 0, false).unwrap().is_none());
        let fresh_ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let tkt = a.0.submission_ticket(&mut a.1, fresh_ctx).unwrap();
        let mut calls = 0usize;
        let err = a.0.submit(&mut a.1, now + 12, tkt, fresh_ctx, &frame, 0, |_| {
            calls += 1;
            BackendOutcome::Submitted
        }).unwrap_err();
        assert_eq!((err.error, calls), (Error::Obsolete, 0));
        a.0.cancel_submission(err.ticket);
        assert!(a.1.reject_unsubmitted(att).unwrap());
        now += 20;
        pump_within(&mut a, &mut b, &mut now, dis_limit);
        assert_eq!(a.1.send_progress(tcp).unwrap().acknowledged, a.1.send_progress(tcp).unwrap().queued_end);

        // 3. Legitimate PLPMTUD probe above eff_pmtu passes prepare_connected_submission when
        //    discovery is enabled, while held probes are rejected once discovery is disabled or
        //    PMTU is administratively lowered.
        for disable in [false, true] {
            let base_id = 9420 + u64::from(v6) * 8 + u64::from(disable) * 4;
            let (mut a, mut b, tcp, _, mut now) = pair_with(
                managed_identified(local, base_id, cfg.clone()),
                managed(remote, base_id + 1, cfg.clone()),
                &cfg, 0, local, remote,
            );
            a.1.write(tcp, &[0x33; 1400]).unwrap();
            let q = emit(&mut a.0, &mut a.1, now + 10).unwrap();
            assert_eq!(ptb_in(&mut a, now + 11, &q, low(v6)).1, Some(path::EstimateChange::Decreased));
            now += 12;
            svc(&mut a, now);
            pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
            // Deliver fresh data at low(v6) so search_low advances from initial_search_low (1280
            // on IPv6) up to low(v6) before aging reopens search_high to 1500.
            a.1.write(tcp, &[0x34; 4000]).unwrap();
            pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
            now = now.max(snap_of(&a, tcp).retry_not_before()) + 601 * cfg.connection.timebase.units_per_second;
            expire(&mut a, now);
            svc(&mut a, now);
            a.1.write(tcp, &[0x44; 20000]).unwrap();
            let (att, _, mut probe) = selected(&mut a.1, now).unwrap();
            assert!(a.1.transmit_discovery_intent(att).is_some() && probe.len() > low(v6) as usize);
            if !disable {
                // First verify a legitimate probe above eff_pmtu succeeds while enabled.
                let sub = a.0.prepare_connected_submission(&mut a.1, att, now, &probe, 0, false).unwrap();
                assert!(sub.is_some());
                drop(sub);
                // Now lower PMTU administratively while the probe is still held -> must be rejected.
                let lower = if v6 { 1280 } else { 1100 };
                let path = path_of(&a, tcp);
                admin_set_path(&mut a, now + 1, path, apol(false, Some(lower))).unwrap();
            } else {
                let route = route_of(&a, tcp);
                admin_set_route(&mut a, now + 1, route, apol(true, None));
                if !v6 {
                    a.0.lease_df_clear(now + 2, &mut probe).unwrap();
                }
            }
            assert!(a.0.prepare_connected_submission(&mut a.1, att, now + 2, &probe, 0, false).unwrap().is_none());
            let fresh_ctx = a.0.egress_context(&mut a.1, att).unwrap();
            let tkt = a.0.submission_ticket(&mut a.1, fresh_ctx).unwrap();
            let mut calls = 0usize;
            let err = a.0.submit(&mut a.1, now + 2, tkt, fresh_ctx, &probe, 0, |_| {
                calls += 1;
                BackendOutcome::Submitted
            }).unwrap_err();
            assert_eq!((err.error, calls), (Error::Obsolete, 0));
            a.0.cancel_submission(err.ticket);
            assert!(a.1.reject_unsubmitted(att).unwrap());
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.4
//= type=test
//# The TCP layer must track the PMTU for the destination of a connection; it should not send datagrams that would be larger than this. A simple implementation could ask the IP layer for this value (using the GET_MAXSIZES interface described in [1]) each time it created a new segment, but this could be inefficient. Moreover, TCP implementations that follow the "slow-start" congestion-avoidance algorithm [4] typically calculate and cache several other values derived from the PMTU. It may be simpler to receive asynchronous notification when the PMTU changes, so that these variables may be updated.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.6
//= type=test
//= reason=The ntcp-pathctl utility's estimate command (or set with estimate=OCTETS) sets or clears the owner's administrative PMTU estimate on a forwarding route, applied to every path resolved through it now and after idle eviction and reacquisition, or on an exact resolved path, under compare-and-set generations, bounded by the first hop and the family minimum; simultaneous route and path values intersect. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. The value is compared with the path's accepted network estimate, never with an earlier administrative request or a transport-clipped size: a lower value lowers the accepted estimate at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same transaction and caps search and confirmed growth while set; an identical value is a no-op; a higher value is cached as the administrative estimate and changes no accepted estimate, hold, search bound or current size: it caps TCP PLPMTUD and the Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it, so the route's PMTU grows to it only through an acknowledged or echoed unfragmented probe (PathService::confirm_delivery), and a failed targeted probe is not reopened; reacquisition through the route never promotes a deferred upward value. Clearing removes the cap and keeps every hold. Queries report the cached administrative estimate, the accepted estimate with its provenance and each client's usable size and transport ceilings separately. On a discovery-disabled IPv4 route the value is the RFC 1122 section 3.3.3 sending limit (actual knowledge, never above the accepted estimate). Endpoint::set_destination_route, set_route_mtu and lower_mss remain separate transport ceilings. Tests: ntcp-host src/tests/admin.rs (both families, deterministic caller time: downward fanout and hold arithmetic, equal no-op, an upward value deferred through the hold and then grown by a targeted probe exactly to the value, a failed targeted probe not reopened) and ipv4_policy.rs (a disabled route with a value sends at most it), ntcp-path tests/administration.rs (route and path precedence, eviction and reacquisition without promotion, single and bulk replacement) and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin case shows a downward set shrinking tun_echo's packets at once, an upward value recorded while the accepted estimate and packet sizes stay unchanged, and a disabled IPv4 path with a value of 1000 sending at most 1000 octets.
//# - Change the PMTU value associated with a given route.

//= https://www.rfc-editor.org/rfc/rfc8201#section-1
//= type=test
//# Nodes not implementing Path MTU Discovery must use the IPv6 minimum link MTU defined in [RFC8200] as the maximum packet size. In most cases, this will result in the use of smaller packets than necessary, because most paths have a PMTU greater than the IPv6 minimum link MTU. A node sending packets much smaller than the Path MTU allows is wasting network resources and probably getting suboptimal throughput.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
//= type=test
//= reason=Host path budgets subtract the complete IPv6 header H of the selected path, the 40-octet base header plus, on an owner-configured Segment Routing route of n segments, its 8 + 16(n + 1)-octet Segment Routing Header (Host::header_plan, PathSnapshot::ip_header_len), from the largest IP packet that can be sent: TCP takes H before construction and admission for its MSS, T16's segment quantum and send space, PLPMTUD probes, exact-range repair and retransmission in scalar, shared, reserved and software GSO output, and an indivisible header that no longer fits fails admission. Host UDP flows report MMS_S as the path budget less H and limit Refuse and Probe payloads to EMTU_S - H - 8. When source fragmentation is selected (Host::udp_send_datagram's Fragment mode and the Host's Echo Replies, where a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) EMTU_S is the receiver's reassembly guarantee (1500 octets for IPv6) or a capability the application states from upper-layer or deployment knowledge, and the Host creates fragments each limited by the connectionless effective size (never above the PMTU) that repeat the unfragmentable part (base header and Segment Routing Header) before the Fragment header; Refuse and Probe modes and TCP keep EMTU_S at the PMTU (TCP never source-fragments). Host::reassembly_capacity states this Host's own EMTU_R and MMS_R, and every managed TCP factory advertises the MSS Host::receive_ip_capability derives from EMTU_R, the largest IPv6 link and the wire limit independently of the send PMTU (T16, 1191-024). Host segment_routes tests (TCP, UDP Refuse/Probe/Fragment, Echo and ICMP errors with exact chains and checksums over the final destination), the native and tun_echo placement tests and the integration/rfc_host srh cases verify it, per embedding: tun_echo's transit-ptb case repairs a transit router's real Packet Too Big quoting its submitted SRH packets and makes TCP progress through a Linux SRv6 endpoint, and the native runtime's endpoint case makes TCP progress through Linux's own SR endpoint processing to the final destination.
//# MMS_S is a transport message size calculated by subtracting the size of the IPv6 header (including IPv6 extension headers) from the largest IP packet that can be sent, EMTU_S. MMS_S is limited by a combination of factors, including the PMTU, support for packet fragmentation and reassembly, and the packet reassembly limit (see "Fragment Header", Section 4.5 of [RFC8200]). When source fragmentation is available, EMTU_S is set to EMTU_R, as indicated by the receiver using an upper-layer protocol or based on protocol requirements (1500 octets for IPv6). When a message larger than PMTU is to be transmitted, the source creates fragments, each limited by PMTU. When source fragmentation is not desired, EMTU_S is set to PMTU, and the upper-layer protocol is expected to either perform its own fragmentation and reassembly or otherwise limit the size of its messages accordingly.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The ntcp-pathctl utility's estimate command (or set with estimate=OCTETS) sets or clears the owner's administrative PMTU estimate on an exact resolved path or a forwarding route under compare-and-set generations, bounded by the first hop and the family minimum. The ntcp-pathctl utility (crates/adapters/ntcp-path-control, src/bin/ntcp-pathctl.rs) talks to an opt-in local control server that the native runtime (control.socket, control.allow_uids, separate from route.*) and tun_echo (NTCP_CONTROL_SOCKET) serve on their owner loops: an absolute-pathname Unix stream socket of mode 0600 in a private 0700 directory owned by the owner; every request, queries included, authorized by the kernel's SO_PEERCRED uid against an allow-list defaulting to the owner's effective uid, without a root bypass and failing closed; a versioned length-prefixed binary protocol with bounded frames, pages, peer slots and deadlines and explicit statuses for malformed, oversized, unknown-version, unknown-opcode, unauthorized and stale requests, which change nothing. The server acts through the Host-instance-bound Administration capability (Host::administration), and every route or path policy change is one serialized Host::admin_apply transaction that validates every affected TCP binding read-only, failing with nothing changed, and then applies the policy to the existing users of each affected path at once; future users are created under it. The value is compared with the path's accepted network estimate, never with an earlier administrative request or a transport-clipped size: a lower value lowers the accepted estimate at once with a fresh negative revision and a hold of max(old, now + 600 seconds), notifies every client of the path in the same transaction and caps search and confirmed growth while set; an identical value is a no-op; a higher value is cached as the administrative estimate and changes no accepted estimate, hold, search bound or current size: it caps TCP PLPMTUD and the Echo adjunct search, and once per value the first probe the existing hold, cooldown, loss-recovery, data/window and adjunct-demand rules allow targets it, so the path's PMTU grows to it only through an acknowledged or echoed unfragmented probe (PathService::confirm_delivery), and a failed targeted probe is not reopened. Clearing removes the cap and keeps every hold. Queries report the cached administrative estimate, the accepted estimate with its provenance and each client's usable size and transport ceilings separately. On a discovery-disabled IPv6 path the 1280-octet budget applies whatever the value (8201-082); a larger value stays cached. Tests: ntcp-host src/tests/admin.rs (both families, deterministic caller time: downward fanout and hold arithmetic, equal no-op, an upward value deferred through the hold and then grown by a targeted probe exactly to the value, a failed targeted probe not reopened), ntcp-path tests/administration.rs (route and path precedence, idle eviction without promotion, replacement) and the utility round trips in ntcp-path-control tests/control.rs; the integration/rfc_host admin case shows a downward set shrinking IPv6 packets at once and an upward set growing nothing.
//# - Change the PMTU value associated with a given path.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The owner's discovery-disable flag on a path, or on the route it resolves through, set through Host::administration and by the ntcp-pathctl utility (8201-080), caps that path's IPv6 packet budget at the IPv6 minimum link MTU of 1280 octets (PathSnapshot::ip_packet_budget), counting every IP header and any Fragment header; the uncapped network estimate is still the one compared with administrative values, and an administrative value above 1280 stays cached. Every packet the Host sends on the path obeys it: Host::admin_apply applies the budget to existing TCP connections in the same transaction (reservation-safe budget application keeps submitted prefixes) and future connections are created under it, the submission barrier refuses a larger packet, each physical software-GSO segment is cut to it, UDP Refuse admits only datagrams that fit whole, Fragment mode and Echo replies cut packets to at most 1280 octets, and Host::udp_send's payload limit follows the same budget. Connections created with PMTUD disabled enforce the same ceiling on their own (8201-004); the path flag is the separate administrative control. Tests: ntcp-host src/tests/admin.rs (existing and future TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, and every physical GSO segment of an aggregate held across the disable and of new aggregates, at most 1280 octets), emitter.rs discovery_disable_caps_ipv6_flows_at_1280_and_refuses_probes and ingress.rs echo_replies_on_a_discovery_disabled_ipv6_route_are_at_most_1280; the integration/rfc_host admin and native-admin cases capture every IPv6 packet of tun_echo and the native runtime (existing and new TCP connections, control segments and UDP source fragments) at most 1280 octets after ntcp-pathctl disables discovery on a path or route, with stream and datagram hashes intact, while a neighbor destination keeps 1500-octet packets.
//# The former can be accomplished by associating a flag with the path; when a packet is sent on a path with this flag set, the IP layer does not send packets larger than the IPv6 minimum link MTU.
#[test]
fn stateless_replies_honor_managed_pmtu_discovery_disable_and_disabled_pmtud() {
    use core::net::Ipv6Addr;

    // 1. Option-bearing IPv4 stateless RST (60B IP + 20B TCP = 80B) refused when route PMTU is
    //    administratively lowered to 72B, and emitted (with timestamps stripped) at 80B.
    let (mut cfg, (local, remote)) = (config(3), addresses(false));
    cfg.ipv4_options_enabled = true;
    let mut a = super::source_routes::routed(local, 9450, cfg.clone());
    let mut b = managed(remote, 9451, cfg.clone());
    let cap = a.0.administration();
    let route = a.0.admin_routes(&cap).unwrap().next().unwrap().route;
    admin_set_route(&mut a, 5, route, apol(false, Some(72)));
    b.1.connect_with_path_provider(10, SocketAddr::new(remote.ip(), 9000), SocketAddr::new(local.ip(), 4444), options(&cfg, 0), &mut b.0).unwrap();
    let syn = emit(&mut b.0, &mut b.1, 11).unwrap();
    super::source_routes::receive(&mut a, 12, &syn, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut tcp = [0u8; 2048];
    let (poll, att) = a.1.poll_reserved_transmit_with_path_provider(13, &mut tcp, 32, &mut a.0).unwrap();
    assert!(poll.packet.is_none() && att.is_none() && a.1.oversized_control_replies() == 1);

    admin_set_route(&mut a, 14, route, apol(false, Some(76)));
    super::source_routes::receive(&mut a, 15, &syn, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let (poll, att) = a.1.poll_reserved_transmit_with_path_provider(16, &mut tcp, 32, &mut a.0).unwrap();
    let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
    let mut frame = vec![0u8; 20 + pkt.len + 40];
    frame[20..20 + pkt.len].copy_from_slice(&tcp[..pkt.len]);
    let ip_len = ntcp_ip::encode(&mut frame, pkt, 123).unwrap();
    frame.truncate(ip_len);
    assert_eq!(ip_len, 76);
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    assert_eq!(a.0.submit(&mut a.1, 16, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted), Ok(Submission::Submitted));

    // 2. Large-SRH IPv6 stateless RST (80 segments -> H = 1344B, RST = 1364B > 1280B on 1500B link)
    //    must be dropped under: (a) discovery_disabled, (b) admin PMTU = 1280, and (c) pmtud == None;
    //    a 60-segment SRH (H = 1024B, RST = 1044B <= 1280B) still succeeds.
    let (local6, remote6) = addresses(true);
    let make_syn6 = |id: u64, from: SocketAddr, to: SocketAddr| {
        let mut p = managed(from, id, config(2));
        p.1.connect_with_path_provider(0, from, to, options(&config(2), 0), &mut p.0).unwrap();
        emit(&mut p.0, &mut p.1, 1).unwrap()
    };
    let syn6 = make_syn6(9460, remote6, SocketAddr::new(local6.ip(), 4444));
    let segs = |n: u16| -> Vec<Ipv6Addr> { (1..=n).map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0x9, i, 0, 0, 0, 1)).collect() };
    for mode in 0..3u8 {
        let mut cfg6 = config(4);
        if mode == 2 {
            cfg6.connection.pmtud = None;
        }
        let mut s = managed_limited(local6, 9470 + u64::from(mode), cfg6, false, None, None, |mut p, l| {
            p.routes += 2;
            (p, l, 1)
        });
        s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions;
        let sr = s.0.add_segment_route(
            path::Route {
                destination: path::IpPrefix::new(remote6.ip(), 128).unwrap(),
                source: None, dscp: None, link: s.2.link(),
                next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
            },
            &segs(80),
        ).unwrap();
        match mode {
            0 => admin_set_route(&mut s, 5, sr, apol(true, None)),
            1 => admin_set_route(&mut s, 5, sr, apol(false, Some(1280))),
            _ => {}
        }
        input(&mut s.0, &mut s.1, s.2, 10, &syn6, 0);
        let (poll, att) = s.1.poll_reserved_transmit_with_path_provider(11, &mut tcp, 32, &mut s.0).unwrap();
        assert!(poll.packet.is_none() && att.is_none() && s.1.oversized_control_replies() == 1);

        // Replacing with a 60-segment SRH (H = 1024B, total = 1044B <= 1280B) succeeds.
        s.0.remove_route(sr).unwrap();
        let sr60 = s.0.add_segment_route(
            path::Route {
                destination: path::IpPrefix::new(remote6.ip(), 128).unwrap(),
                source: None, dscp: None, link: s.2.link(),
                next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
            },
            &segs(60),
        ).unwrap();
        match mode {
            0 => admin_set_route(&mut s, 12, sr60, apol(true, None)),
            1 => admin_set_route(&mut s, 12, sr60, apol(false, Some(1280))),
            _ => {}
        }
        input(&mut s.0, &mut s.1, s.2, 13, &syn6, 0);
        let (poll, att) = s.1.poll_reserved_transmit_with_path_provider(14, &mut tcp, 32, &mut s.0).unwrap();
        let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
        let ctx = s.0.egress_context(&mut s.1, att).unwrap();
        let plan = s.0.header_plan(s.0.egress_snapshot(&ctx).unwrap().key()).unwrap();
        let mut f = vec![0u8; plan.len + pkt.len];
        f[plan.len..].copy_from_slice(&tcp[..pkt.len]);
        let ip_len = ntcp_ip6::encode_tcp_routed(&mut f, pkt, plan.segments, pkt.len).unwrap();
        assert!(ip_len == 1024 + pkt.len && ip_len <= 1280);
        let tkt = s.0.submission_ticket(&mut s.1, ctx).unwrap();
        assert_eq!(s.0.submit(&mut s.1, 14, tkt, ctx, &f, 0, |_| BackendOutcome::Submitted), Ok(Submission::Submitted));
    }
}
