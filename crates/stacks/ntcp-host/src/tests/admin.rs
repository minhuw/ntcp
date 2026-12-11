use super::common::{
    STD_UDP, Side, admin_set_route_policy, half_entropy, make_udp_side, plain_v4_recv_caps,
    router_ptb, tcp_report, unscoped,
};
use super::*;
use path::{
    AdminChange, AdminPolicy, AdminTarget, EffectivePolicy, EstimateProvenance, PolicySource,
};

const UP: u32 = 1450;
fn low(v6: bool) -> u32 { if v6 { 1400 } else { 1200 } }
fn udp_side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side { make_udp_side(local, id, cfg, STD_UDP) }

pub(super) fn set_estimate(side: &mut Side, cap: &Administration, now: Instant, path: path::PathId, estimate: Option<u32>) -> Result<u64, Error> {
    let expected = side.0.admin_path(cap, path)?.generation;
    let cand = side.0.admin_validate(cap, now, AdminChange {
        target: AdminTarget::Path(path), expected, policy: AdminPolicy { discovery_disabled: false, estimate },
    })?;
    side.0.admin_apply(cap, &mut side.1, cand)
}

fn set_route_disabled(a: &mut Side, cap: &Administration, route: path::RouteId, disabled: bool, now: u64) {
    let expected = a.0.admin_routes(cap).unwrap().find(|r| r.route == route).unwrap().generation;
    admin_set_route_policy(a, now, route, expected, AdminPolicy { discovery_disabled: disabled, estimate: None });
}

fn pump_within(a: &mut Side, b: &mut Side, now: &mut u64, limit: usize) {
    for _ in 0..512 {
        *now += 10;
        let mut work = false;
        if let Some(f) = emit(&mut a.0, &mut a.1, *now) {
            assert!(f.len() <= limit, "{} > {limit}", f.len());
            input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 0);
            work = true;
        }
        if let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) {
            input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 0);
            work = true;
        }
        if !work { return; }
    }
    panic!("wire exchange did not quiesce");
}

fn lowered_by_ptb(v6: bool, id: u64) -> (Side, Side, ConnectionId, u64) {
    let (cfg, (local, remote)) = (config(2), addresses(v6));
    let (mut a, mut b) = (managed(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()));
    let listener = b.1.listen(remote, 2).unwrap();
    let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    b.1.accept(listener).unwrap();
    a.1.write(tcp, &[1; 1400]).unwrap();
    now += 10;
    let quoted = emit(&mut a.0, &mut a.1, now).unwrap();
    let (_, pub_) = tcp_report(a.0.input_icmp(&mut a.1, a.2, now + 1, &router_ptb(&quoted, low(v6)), None).unwrap());
    assert_eq!(pub_, Some(path::EstimateChange::Decreased));
    now += 2;
    assert_eq!(a.0.service_changes(&mut a.1, now).unwrap().failed, 0);
    pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
    let p = a.1.send_progress(tcp).unwrap();
    assert_eq!(p.acknowledged, p.queued_end);
    (a, b, tcp, now)
}

#[derive(Debug, PartialEq)]
struct Network { accepted: path::AcceptedEstimate, learned: Option<u32>, hold: u64, negative: u64, search_low: u32, current_mtu: u32 }
fn network(a: &Side, cap: &Administration, tcp: ConnectionId) -> Network {
    let path = a.0.binding(tcp).unwrap().snapshot.path();
    let (s, i) = (a.0.paths().path_snapshot(path).unwrap(), a.1.path_mtu_info(tcp).unwrap().unwrap());
    Network { accepted: a.0.admin_path(cap, path).unwrap().accepted.unwrap(), learned: s.learned_mtu(), hold: s.retry_not_before(), negative: s.negative_revision(), search_low: i.search_low, current_mtu: i.current_mtu }
}
fn client(a: &Side, cap: &Administration, tcp: ConnectionId) -> ClientReport {
    let cs: Vec<_> = a.0.admin_clients(cap, &a.1, a.0.binding(tcp).unwrap().snapshot.path()).unwrap().collect();
    assert!(cs.len() == 1 && cs[0].client == AdminClient::Tcp(tcp));
    cs[0]
}
fn three_values(a: &Side, cap: &Administration, tcp: ConnectionId) -> (Option<u32>, u32, Option<u32>) {
    let adm = a.0.admin_path(cap, a.0.binding(tcp).unwrap().snapshot.path()).unwrap();
    (adm.effective.estimate.map(|e| e.value), adm.accepted.unwrap().value, client(a, cap, tcp).usable_ip_packet)
}
fn expire(a: &mut Side, now: u64) { while a.1.next_deadline().is_some_and(|d| d <= now) { a.1.on_timeout(now, 32).unwrap(); } }
fn submit_next(a: &mut Side, now: u64) -> (Vec<u8>, Option<ntcp::DiscoveryIntent>) {
    let (att, _, mut f) = selected(&mut a.1, now).unwrap();
    let intent = a.1.transmit_discovery_intent(att);
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    if a.0.clears_dont_fragment(ctx) { a.0.lease_df_clear(now, &mut f).unwrap(); }
    let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    assert!(a.0.submit(&mut a.1, now, t, ctx, &f, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    (f, intent)
}

#[test]
fn capability_is_bound_to_the_issuing_host_instance() {
    let (cfg, (local, _)) = (config(2), addresses(false));
    let (mut a, mut b) = (managed(local, 9100, cfg.clone()), managed(local, 9100, cfg));
    let (foreign, owner) = (b.0.administration(), a.0.administration());
    let route = a.0.admin_routes(&owner).unwrap().next().unwrap().route;
    let change = AdminChange { target: AdminTarget::Route(route), expected: 0, policy: AdminPolicy { discovery_disabled: true, estimate: None } };
    assert_eq!((a.0.admin_routes(&foreign).err(), a.0.admin_paths(&foreign).err(), a.0.admin_ipv4_plateaus(&foreign), a.0.admin_validate(&foreign, 0, change)),
        (Some(Error::Unauthorized), Some(Error::Unauthorized), Err(Error::Unauthorized), Err(Error::Unauthorized)));
    let rb = b.0.admin_routes(&foreign).unwrap().next().unwrap().route;
    let cb = b.0.admin_validate(&foreign, 0, AdminChange { target: AdminTarget::Route(rb), ..change }).unwrap();
    assert_eq!(a.0.admin_apply(&owner, &mut a.1, cb), Err(Error::Unauthorized));
    let cand = a.0.admin_validate(&owner, 0, change).unwrap();
    assert_eq!((a.0.admin_apply(&foreign, &mut a.1, cand), a.0.paths().admin_revision()), (Err(Error::Unauthorized), 0));
    assert_eq!(a.0.admin_apply(&owner, &mut a.1, cand), Ok(1));
    assert_eq!(a.0.admin_routes(&owner).unwrap().next().unwrap().policy, change.policy);
    assert_eq!((a.0.admin_apply(&owner, &mut a.1, cand), a.0.admin_validate(&owner, 0, change)),
        (Err(Error::Path(path::Error::StaleGeneration)), Err(Error::Path(path::Error::StaleGeneration))));
}

#[test]
fn query_reports_three_values_and_clients_and_policy_alone_changes_no_estimate() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut a, mut b) = (udp_side(local, 9200 + u64::from(v6), &cfg), managed(remote, 9300 + u64::from(v6), cfg.clone()));
        let listener = b.1.listen(remote, 2).unwrap();
        let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(listener).unwrap();
        a.1.set_user_mss(tcp, Some(1000)).unwrap();
        let flow = a.0.udp_open(&a.1, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
        let cap = a.0.administration();
        let (path, route) = (a.0.binding(tcp).unwrap().snapshot.path(), a.0.binding(tcp).unwrap().snapshot.key().route());
        assert_eq!(a.0.admin_select_route(&cap, path::IpPrefix::new((if v6 { "::" } else { "0.0.0.0" }).parse().unwrap(), 0).unwrap()), Ok(route));
        let (snap, rev) = (a.0.binding(tcp).unwrap().snapshot, a.0.paths().revision());
        for (target, policy) in [
            (AdminTarget::Path(path), AdminPolicy { discovery_disabled: false, estimate: Some(1500) }),
            (AdminTarget::Route(route), AdminPolicy { discovery_disabled: true, estimate: None }),
        ] {
            let cand = a.0.admin_validate(&cap, 0, AdminChange { target, expected: 0, policy }).unwrap();
            let aff: Vec<_> = a.0.admin_affected(&cap, &cand).unwrap().collect();
            assert!(aff.len() == 1 && aff[0].path == path && aff[0].candidate != aff[0].current && a.0.admin_path(&cap, path).unwrap().effective == aff[0].current);
            a.0.admin_apply(&cap, &mut a.1, cand).unwrap();
            assert_eq!(a.0.admin_path(&cap, path).unwrap().effective, aff[0].candidate);
        }
        let del = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!((a.0.paths().revision(), del.learned_mtu(), del.retry_not_before(), del.negative_revision(), del.administrative_estimate(), del.discovery_disabled()),
            (rev + 2, snap.learned_mtu(), snap.retry_not_before(), snap.negative_revision(), Some(1500), true));
        assert_eq!((del.ip_packet_budget().unwrap(), a.0.binding(tcp).unwrap().snapshot, a.0.service_changes(&mut a.1, now).unwrap()),
            (if v6 { 1280 } else { 1500 }, del, ServiceReport::default()));
        let rep = a.0.admin_path(&cap, path).unwrap();
        assert_eq!(rep.effective, EffectivePolicy { discovery_disabled: Some(PolicySource::Route), estimate: Some(path::AdministrativeEstimate { value: 1500, source: PolicySource::Path }) });
        assert_eq!((rep.accepted.unwrap().value, rep.accepted.unwrap().provenance), (1500, EstimateProvenance::Unlearned));
        let cs: Vec<_> = a.0.admin_clients(&cap, &a.1, path).unwrap().collect();
        assert_eq!((cs.len(), cs[0].client, cs[0].transport.unwrap().user_mss, cs[0].usable_ip_packet, cs[1].client),
            (2, AdminClient::Tcp(tcp), Some(1000), Some(if v6 { 1280 } else { 1500 }), AdminClient::Udp(flow)));
        set_estimate(&mut a, &cap, now, path, Some(1300)).unwrap();
        assert_eq!((a.0.admin_path(&cap, path).unwrap().accepted.unwrap().value, a.0.binding(tcp).unwrap().snapshot.learned_mtu()), (1300, Some(1300)));
    }
}

#[test]
fn administrative_estimate_operations_compare_with_the_accepted_estimate() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut a, mut b) = (managed(local, 9400 + u64::from(v6), cfg.clone()), managed(remote, 9500 + u64::from(v6), cfg.clone()));
        let listener = b.1.listen(remote, 2).unwrap();
        let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(listener).unwrap();
        let (cap, hold) = (a.0.administration(), 600 * a.1.caller_timebase().units_per_second);
        let (path, low) = (a.0.binding(tcp).unwrap().snapshot.path(), low(v6));
        let before_rev = a.0.paths().revision();
        assert_eq!(a.0.admin_validate(&cap, u64::MAX - 1, AdminChange { target: AdminTarget::Path(path), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(low) } }), Err(Error::Path(path::Error::Exhausted)));
        assert_eq!(a.0.paths().revision(), before_rev);
        let (at, snap) = (now + 100, a.0.binding(tcp).unwrap().snapshot);
        set_estimate(&mut a, &cap, at, path, Some(low)).unwrap();
        let fresh = a.0.paths().path_snapshot(path).unwrap();
        assert!(fresh.learned_mtu() == Some(low) && fresh.retry_not_before() == at + hold && fresh.negative_revision() > snap.negative_revision() && a.0.binding(tcp).unwrap().snapshot == fresh);
        // Equal: noop, no revision/hold change.
        let rev = a.0.paths().revision();
        let expected = a.0.admin_path(&cap, path).unwrap().generation;
        let cand = a.0.admin_validate(&cap, at + 50, AdminChange { target: AdminTarget::Path(path), expected, policy: AdminPolicy { discovery_disabled: false, estimate: Some(low) } }).unwrap();
        assert!(cand.plan().is_noop());
        a.0.admin_apply(&cap, &mut a.1, cand).unwrap();
        let route = a.0.binding(tcp).unwrap().snapshot.key().route();
        let rgen = a.0.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
        admin_set_route_policy(&mut a, at + 50, route, rgen, AdminPolicy { discovery_disabled: false, estimate: Some(low) });
        assert_eq!((a.0.paths().revision(), a.0.paths().path_snapshot(path).unwrap().retry_not_before()), (rev, at + hold));
        // Upward: cached only, no hold change.
        let rgen = a.0.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
        admin_set_route_policy(&mut a, at + 60, route, rgen, AdminPolicy::default());
        set_estimate(&mut a, &cap, at + 60, path, Some(1500)).unwrap();
        let fresh = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!((fresh.learned_mtu(), fresh.retry_not_before(), a.0.paths().revision(), fresh.administrative_estimate()), (Some(low), at + hold, rev + 1, Some(1500)));
        let neg = fresh.negative_revision();
        assert_eq!(a.0.paths.confirm_delivery(path, low + 20, neg, at + hold - 1, at + hold), Ok(path::DeliveryConfirmation::Held));
        assert_eq!(a.0.paths.confirm_delivery(path, low + 20, neg, at + hold, at + hold - 1), Ok(path::DeliveryConfirmation::Held));
        set_estimate(&mut a, &cap, at + hold, path, Some(low + 10)).unwrap();
        assert_eq!(a.0.paths.confirm_delivery(path, low + 20, neg, at + hold, at + hold), Ok(path::DeliveryConfirmation::ExceedsAdministrative));
        assert_eq!(a.0.paths.confirm_delivery(path, low + 10, neg, at + hold, at + hold), Ok(path::DeliveryConfirmation::Raised));
        // Clear keeps learned value and hold.
        set_estimate(&mut a, &cap, at + hold + 1, path, None).unwrap();
        let cl = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!((cl.learned_mtu(), cl.retry_not_before(), cl.administrative_estimate()), (Some(low + 10), at + hold, None));
        // Second downward set preserves max(old, now + hold).
        let late = at + hold + 2;
        a.0.trusted_decrease(late, path, low + 5).unwrap();
        set_estimate(&mut a, &cap, late - hold / 2, path, Some(low)).unwrap();
        assert_eq!((a.0.paths().path_snapshot(path).unwrap().learned_mtu(), a.0.paths().path_snapshot(path).unwrap().retry_not_before()), (Some(low), late + hold));
    }
}

#[test]
fn upward_set_inside_hold_defers_then_the_targeted_probe_grows_only_to_the_value() {
    use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch};
    for v6 in [false, true] {
        for clip in [false, true] {
            let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9700 + 4 * u64::from(v6) + 2 * u64::from(clip));
            let (low, cap, path) = (low(v6), a.0.administration(), a.0.binding(tcp).unwrap().snapshot.path());
            if clip { a.1.set_user_mss(tcp, Some(1350)).unwrap(); }
            let before = network(&a, &cap, tcp);
            let hold = before.hold;
            set_estimate(&mut a, &cap, now, path, Some(UP)).unwrap();
            assert_eq!((a.0.service_changes(&mut a.1, now).unwrap(), network(&a, &cap, tcp), three_values(&a, &cap, tcp)), (ServiceReport::default(), before, (Some(UP), low, Some(low))));
            a.1.write(tcp, &[2; 6000]).unwrap();
            pump_within(&mut a, &mut b, &mut now, low as usize);
            assert!(now < hold && a.0.service_changes(&mut a.1, now).unwrap().raised == 0);
            assert_eq!(client(&a, &cap, tcp).search, Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::Hold) }));
            now = hold;
            expire(&mut a, now);
            a.0.service_changes(&mut a.1, now).unwrap();
            a.1.write(tcp, &[3; 20000]).unwrap();
            let (probe, intent) = submit_next(&mut a, now);
            let size = if clip { 1350 + if v6 { 60 } else { 40 } } else { UP };
            assert_eq!((probe.len() as u32, intent.unwrap().ip_packet_len()), (size, size));
            assert_eq!(client(&a, &cap, tcp).search, Some(AdministrativeSearch::Attempted { target: UP, size, clipped: clip.then_some(AdministrativeClip::Transport) }));
            input(&mut b.0, &mut b.1, b.2, now + 1, &probe, 0);
            let ack = emit(&mut b.0, &mut b.1, now + 2).unwrap();
            input(&mut a.0, &mut a.1, a.2, now + 3, &ack, 0);
            now += 4;
            assert_eq!(a.0.service_changes(&mut a.1, now).unwrap().raised, 1);
            let grown = network(&a, &cap, tcp);
            assert_eq!((grown.learned, grown.accepted.value, grown.hold, grown.search_low), (Some(size), size, hold, size));
            pump_within(&mut a, &mut b, &mut now, size as usize);
            assert_eq!((a.1.path_mtu_info(tcp).unwrap().unwrap().search_high, three_values(&a, &cap, tcp)), (UP, (Some(UP), size, Some(size))));
        }
    }
}

#[test]
fn failed_and_superseded_targeted_probes_and_downward_caps() {
    for v6 in [false, true] {
        // Failed targeted probe is not reopened by clear+re-set.
        let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9720 + u64::from(v6) * 2);
        let (cap, path) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot.path());
        set_estimate(&mut a, &cap, now, path, Some(UP)).unwrap();
        a.1.write(tcp, &[2; 3000]).unwrap();
        pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
        now = a.0.paths().path_snapshot(path).unwrap().retry_not_before();
        expire(&mut a, now);
        a.1.write(tcp, &[3; 20000]).unwrap();
        assert_eq!(submit_next(&mut a, now).0.len() as u32, UP);
        pump_within(&mut a, &mut b, &mut now, UP as usize - 1);
        for _ in 0..8 {
            let p = a.1.send_progress(tcp).unwrap();
            if p.acknowledged == p.queued_end { break; }
            now = now.max(a.1.next_deadline().unwrap());
            a.1.on_timeout(now, 32).unwrap();
            pump_within(&mut a, &mut b, &mut now, UP as usize - 1);
        }
        assert_eq!((a.0.service_changes(&mut a.1, now).unwrap().raised, a.1.path_mtu_info(tcp).unwrap().unwrap().search_high), (0, UP - 1));
        for v in [None, Some(UP)] {
            set_estimate(&mut a, &cap, now, path, v).unwrap();
            assert_eq!(a.1.path_mtu_info(tcp).unwrap().unwrap().search_high, UP - 1);
        }

        // Downward set while probe is in flight invalidates probe ACK.
        let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9730 + u64::from(v6) * 2);
        let (cap, path, down) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot.path(), if v6 { 1300 } else { 1100 });
        set_estimate(&mut a, &cap, now, path, Some(UP)).unwrap();
        a.1.write(tcp, &[2; 3000]).unwrap();
        pump_within(&mut a, &mut b, &mut now, low(v6) as usize);
        now = a.0.paths().path_snapshot(path).unwrap().retry_not_before();
        expire(&mut a, now);
        a.1.write(tcp, &[3; 20000]).unwrap();
        let (probe, _) = submit_next(&mut a, now);
        now += 1;
        set_estimate(&mut a, &cap, now, path, Some(down)).unwrap();
        input(&mut b.0, &mut b.1, b.2, now + 1, &probe, 0);
        pump_within(&mut a, &mut b, &mut now, down as usize);
        assert_eq!((a.0.service_changes(&mut a.1, now).unwrap().raised, three_values(&a, &cap, tcp)), (0, (Some(down), down, Some(down))));
        now = now.max(a.0.paths().path_snapshot(path).unwrap().retry_not_before());
        expire(&mut a, now);
        a.1.write(tcp, &[4; 20000]).unwrap();
        pump_within(&mut a, &mut b, &mut now, down as usize);
        assert_eq!(a.0.paths().path_snapshot(path).unwrap().learned_mtu(), Some(down));

        // Downward set below working size caps persistently across aging intervals.
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut a, mut b) = (managed(local, 9760 + u64::from(v6) * 2, cfg.clone()), managed(remote, 9761 + u64::from(v6) * 2, cfg.clone()));
        let listener = b.1.listen(remote, 2).unwrap();
        let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(listener).unwrap();
        a.1.write(tcp, &[1; 8000]).unwrap();
        pump(&mut a, &mut b, &mut now);
        let (cap, path) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot.path());
        set_estimate(&mut a, &cap, now, path, Some(down)).unwrap();
        assert_eq!(a.1.path_mtu_info(tcp).unwrap().unwrap().search_high, down);
        now = now.max(a.0.paths().path_snapshot(path).unwrap().retry_not_before());
        for _ in 0..3 {
            expire(&mut a, now);
            a.0.service_changes(&mut a.1, now).unwrap();
            a.1.write(tcp, &[2; 8000]).unwrap();
            pump_within(&mut a, &mut b, &mut now, down as usize);
            now += 3600 * a.1.caller_timebase().units_per_second;
        }
        assert_eq!(a.0.paths().path_snapshot(path).unwrap().learned_mtu(), Some(down));
    }
}

#[test]
fn policy_revision_and_disable_invalidate_outstanding_results() {
    // Deferred topology dirtiness left to service_changes when admin updates unrelated policy.
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let (mut a, mut b) = (managed(local, 9990, cfg.clone()), managed(remote, 9991, cfg.clone()));
    b.1.listen(remote, 2).unwrap();
    let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    let (cap, before) = (a.0.administration(), a.0.binding(tcp).unwrap());
    a.0.set_link_mtu(before.snapshot.key().link(), 1400).unwrap();
    a.0.admin_set_ipv4_plateaus(&cap, &mut a.1, path::Ipv4Plateaus::new(&[1400, 1000, 576, 68]).unwrap()).unwrap();
    assert!(a.0.paths().is_dirty(before.client).unwrap() && a.0.binding(tcp).unwrap().snapshot == before.snapshot);
    assert_eq!((a.0.service_changes(&mut a.1, now).unwrap().applied, a.0.binding(tcp).unwrap().snapshot.first_hop_mtu()), (1, 1400));

    // Policy revision invalidates ordinary & probe results across disable/re-enable.
    for v6 in [false, true] {
        for (probe, while_disabled) in [(false, false), (true, false), (false, true)] {
            let (cfg, (local, remote)) = (config(2), addresses(v6));
            let id = 9740 + 8 * u64::from(v6) + 4 * u64::from(probe) + 2 * u64::from(while_disabled);
            let (mut a, mut b) = (managed_identified(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()));
            let listener = b.1.listen(remote, 2).unwrap();
            let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
            let mut now = 0;
            pump(&mut a, &mut b, &mut now);
            b.1.accept(listener).unwrap();
            if probe { a.1.write(tcp, &[1; 500]).unwrap(); pump(&mut a, &mut b, &mut now); a.1.write(tcp, &[2; 20000]).unwrap(); }
            else { a.1.write(tcp, &[2; 1448]).unwrap(); }
            let (cap, snap, before) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot, a.1.path_mtu_info(tcp).unwrap().unwrap());
            let (route, path) = (snap.key().route(), snap.path());
            now += 10;
            if while_disabled { set_route_disabled(&mut a, &cap, route, true, now); }
            let (frame, intent) = submit_next(&mut a, now);
            assert_eq!(intent.is_some(), probe);
            if while_disabled { assert!(frame.len() <= if v6 { 1280 } else { 576 } && (v6 || frame[6] & 0x40 == 0)); }
            input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 0);
            if !while_disabled { set_route_disabled(&mut a, &cap, route, true, now + 1); }
            set_route_disabled(&mut a, &cap, route, false, now + 1);
            let ack = emit(&mut b.0, &mut b.1, now + 2).unwrap();
            input(&mut a.0, &mut a.1, a.2, now + 3, &ack, 0);
            assert_eq!((a.1.path_mtu_info(tcp).unwrap().unwrap().search_low, a.0.service_changes(&mut a.1, now + 4).unwrap().raised, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (before.search_low, 0, None));
        }
        // Probe submitted before disable and ACKed after it publishes nothing even on re-enable.
        let (mut a, mut b, tcp, mut now) = lowered_by_ptb(v6, 9760 + 2 * u64::from(v6));
        let (cap, snap) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot);
        let (path, route) = (snap.path(), snap.key().route());
        set_estimate(&mut a, &cap, now, path, Some(UP)).unwrap();
        now = a.0.paths().path_snapshot(path).unwrap().retry_not_before();
        expire(&mut a, now);
        a.1.write(tcp, &[3; 20000]).unwrap();
        let (probe, _) = submit_next(&mut a, now);
        now += 1;
        set_route_disabled(&mut a, &cap, route, true, now);
        let (before, rev, info, prog) = (network(&a, &cap, tcp), a.0.paths().revision(), a.1.transport_info(tcp).unwrap(), a.1.send_progress(tcp).unwrap());
        input(&mut b.0, &mut b.1, b.2, now + 1, &probe, 0);
        let ack = emit(&mut b.0, &mut b.1, now + 2).unwrap();
        input(&mut a.0, &mut a.1, a.2, now + 3, &ack, 0);
        assert_eq!((a.0.service_changes(&mut a.1, now + 4).unwrap().raised, network(&a, &cap, tcp), a.0.paths().revision()), (0, before, rev));
        assert!(a.1.send_progress(tcp).unwrap().acknowledged > prog.acknowledged && a.1.transport_info(tcp).unwrap().delivered_segments > info.delivered_segments);
        set_route_disabled(&mut a, &cap, route, false, now + 4);
        assert_eq!((a.0.service_changes(&mut a.1, now + 4).unwrap().raised, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (0, Some(low(v6))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.6
//= type=test
//= reason=The owner's discovery-disable flag on a path, or on the route it resolves through, set through Host::administration and by the ntcp-pathctl utility (8201-080), caps that path's IPv6 packet budget at the IPv6 minimum link MTU of 1280 octets (PathSnapshot::ip_packet_budget), counting every IP header and any Fragment header; the uncapped network estimate is still the one compared with administrative values, and an administrative value above 1280 stays cached. Every packet the Host sends on the path obeys it: Host::admin_apply applies the budget to existing TCP connections in the same transaction (reservation-safe budget application keeps submitted prefixes) and future connections are created under it, the submission barrier refuses a larger packet, each physical software-GSO segment is cut to it, UDP Refuse admits only datagrams that fit whole, Fragment mode and Echo replies cut packets to at most 1280 octets, and Host::udp_send's payload limit follows the same budget. Connections created with PMTUD disabled enforce the same ceiling on their own (8201-004); the path flag is the separate administrative control. Tests: ntcp-host src/tests/admin.rs (existing and future TCP output and retransmissions, SYN, SYN-ACK, FIN and RST control segments and stateless resets, and every physical GSO segment of an aggregate held across the disable and of new aggregates, at most 1280 octets), emitter.rs discovery_disable_caps_ipv6_flows_at_1280_and_refuses_probes and ingress.rs echo_replies_on_a_discovery_disabled_ipv6_route_are_at_most_1280; the integration/rfc_host admin and native-admin cases capture every IPv6 packet of tun_echo and the native runtime (existing and new TCP connections, control segments and UDP source fragments) at most 1280 octets after ntcp-pathctl disables discovery on a path or route, with stream and datagram hashes intact, while a neighbor destination keeps 1500-octet packets.
//# The former can be accomplished by associating a flag with the path; when a packet is sent on a path with this flag set, the IP layer does not send packets larger than the IPv6 minimum link MTU.
fn ipv6_discovery_disable_caps_existing_and_future_tcp_at_1280() {
    let (cfg, (local, remote)) = (config(3), addresses(true));
    let (mut a, mut b) = (managed(local, 9960, cfg.clone()), managed(remote, 9961, cfg.clone()));
    let listener = b.1.listen(remote, 3).unwrap();
    let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    b.1.accept(listener).unwrap();
    a.1.write(tcp, &[1; 500]).unwrap();
    pump(&mut a, &mut b, &mut now);
    a.1.write(tcp, &[2; 30000]).unwrap();
    now += 10;
    assert!(emit(&mut a.0, &mut a.1, now).unwrap().len() > 1280);
    let (cap, snap) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot);
    let (route, path) = (snap.key().route(), snap.path());
    set_route_disabled(&mut a, &cap, route, true, now);
    assert_eq!(a.1.managed_path(tcp).unwrap().ordinary_ip_budget, 1280);
    for _ in 0..8 { pump_within(&mut a, &mut b, &mut now, 1280); expire(&mut a, now); }
    pump_within(&mut a, &mut b, &mut now, 1280);
    assert_eq!(a.1.send_progress(tcp).unwrap().acknowledged, a.1.send_progress(tcp).unwrap().queued_end);
    let second = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), local.port() + 1), remote, options(&cfg, 0), &mut a.0).unwrap();
    pump_within(&mut a, &mut b, &mut now, 1280);
    b.1.accept(listener).unwrap();
    a.1.write(second, &[3; 20000]).unwrap();
    for _ in 0..4 { pump_within(&mut a, &mut b, &mut now, 1280); expire(&mut a, now); }
    assert_eq!((a.1.send_progress(second).unwrap().acknowledged, a.0.service_changes(&mut a.1, now).unwrap().raised), (a.1.send_progress(second).unwrap().queued_end, 0));
    set_route_disabled(&mut a, &cap, route, false, now);
    let s = a.0.paths().path_snapshot(path).unwrap();
    assert_eq!((s.learned_mtu(), s.ip_packet_budget().unwrap(), a.1.managed_path(tcp).unwrap().ordinary_ip_budget), (None, 1500, 1500));
}

#[test]
fn atomic_restriction_plateaus_aging_and_stateless_leases() {
    // Unrepresentable route restriction fails atomically with nothing changed.
    let mut cfg = config(3);
    cfg.ipv4_options_enabled = true;
    let (local, remote) = addresses(false);
    let (mut a, mut b) = (udp_side(local, 9970, &cfg), managed(remote, 9971, cfg.clone()));
    let listener = b.1.listen(remote, 3).unwrap();
    let plain = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    b.1.accept(listener).unwrap();
    let flow = a.0.udp_open(&a.1, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
    a.0.udp_path_limits(&a.1, flow, None).unwrap();
    let mut rec = options(&cfg, 0);
    rec.ipv4_options.source_route = Some(ntcp::SourceRoute::new(&[], false).unwrap());
    rec.ipv4_options.record_route_slots = Some(7);
    rec.registration = Some(ntcp::Ipv4RegistrationPlan::new(local.ip(), remote.ip(), rec.ipv4_options, &ExpectedRegistrations { record_route: Some(2), timestamp: None }).unwrap());
    let routed = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), local.port() + 1), remote, rec, &mut a.0).unwrap();
    assert_eq!(a.1.managed_path(routed).unwrap().ip_header_len, 52);
    let (cap, route, path) = (a.0.administration(), a.0.binding(plain).unwrap().snapshot.key().route(), a.0.binding(plain).unwrap().snapshot.path());
    let before = (a.0.paths().revision(), a.0.paths().admin_revision(), a.0.paths().path_snapshot(path).unwrap(), a.0.binding(plain).unwrap(), a.0.binding(routed).unwrap());
    let cand = a.0.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(68) } }).unwrap();
    assert_eq!(a.0.admin_apply(&cap, &mut a.1, cand), Err(Error::Endpoint(EndpointError::Connection(ntcp::Error::InvalidArgument))));
    assert_eq!((a.0.paths().revision(), a.0.paths().admin_revision(), a.0.paths().path_snapshot(path).unwrap(), a.0.binding(plain).unwrap(), a.0.binding(routed).unwrap()), before);
    admin_set_route_policy(&mut a, now, route, 0, AdminPolicy { discovery_disabled: false, estimate: Some(576) });
    assert_eq!(a.0.udp_path_change(flow).unwrap().unwrap().max_payload, 576 - 28);

    // Plateau table & search aging reach existing and future connections.
    use ntcp::SearchAging;
    let (mut a, mut b) = (managed(local, 9980, config(3)), managed(remote, 9981, config(3)));
    let listener = b.1.listen(remote, 3).unwrap();
    let tcp = a.1.connect_with_path_provider(0, local, remote, options(&config(3), 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    b.1.accept(listener).unwrap();
    let (cap, foreign) = (a.0.administration(), b.0.administration());
    let table = path::Ipv4Plateaus::new(&[1400, 1000, 576, 68]).unwrap();
    assert_eq!(a.0.admin_set_ipv4_plateaus(&foreign, &mut a.1, table), Err(Error::Unauthorized));
    a.0.admin_set_ipv4_plateaus(&cap, &mut a.1, table).unwrap();
    assert_eq!((a.0.admin_ipv4_plateaus(&cap), a.0.binding(tcp).unwrap().snapshot.ipv4_plateaus()), (Ok(table), Some(table)));
    assert!(a.0.admin_set_search_aging(&cap, &mut a.1, now, SearchAging::Seconds(299)).is_err());
    a.0.admin_set_search_aging(&cap, &mut a.1, now, SearchAging::Seconds(1800)).unwrap();
    assert_eq!(a.1.pmtud_policy(tcp).unwrap().unwrap().search_aging, SearchAging::Seconds(1800));
    let second = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), local.port() + 1), remote, options(&config(3), 0), &mut a.0).unwrap();
    a.0.service_changes(&mut a.1, now).unwrap();
    assert_eq!(a.1.pmtud_policy(second).unwrap().unwrap().search_aging, SearchAging::Seconds(1800));
    a.0.admin_set_search_aging(&cap, &mut a.1, now, SearchAging::Infinity).unwrap();
    assert_eq!(a.1.pmtud_policy(tcp).unwrap().unwrap().search_aging, SearchAging::Infinity);

    // Held stateless lease never blocks restriction and is refused at submission.
    for v6 in [false, true] {
        let mut cfg = config(3);
        cfg.ipv4_options_enabled = true;
        let (local, remote) = addresses(v6);
        let id = 9990 + 2 * u64::from(v6);
        let mut a = if v6 { managed(local, id, cfg.clone()) } else { super::source_routes::routed(local, id, cfg.clone()) };
        let mut b = managed(remote, id + 1, cfg.clone());
        let listener = b.1.listen(remote, 3).unwrap();
        let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(listener).unwrap();
        b.1.connect_with_path_provider(now + 10, SocketAddr::new(remote.ip(), 9000), SocketAddr::new(local.ip(), 4444), options(&cfg, 0), &mut b.0).unwrap();
        let syn = emit(&mut b.0, &mut b.1, now + 20).unwrap();
        if v6 { input(&mut a.0, &mut a.1, a.2, now + 21, &syn, 0); } else { super::source_routes::receive(&mut a, now + 21, &syn, &[1, 2, 3, 4, 5, 6, 7, 8]); }
        let (att, pkt, frame) = selected(&mut a.1, now + 22).unwrap();
        assert!(pkt.connection.is_none());
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        let (cap, route, path) = (a.0.administration(), a.0.binding(tcp).unwrap().snapshot.key().route(), a.0.binding(tcp).unwrap().snapshot.path());
        assert!(a.0.admin_clients(&cap, &a.1, ctx.stamp().path()).unwrap().any(|c| c.client == AdminClient::OutputLease(att)));
        let policy = if v6 { AdminPolicy { discovery_disabled: true, estimate: Some(1300) } } else { AdminPolicy { discovery_disabled: false, estimate: Some(frame.len() as u32 - 1) } };
        admin_set_route_policy(&mut a, now + 23, route, 0, policy);
        let ref_ = a.0.submit(&mut a.1, now + 24, ticket, ctx, &frame, 0, |_| panic!("stale reset")).unwrap_err();
        assert!(ref_.error == Error::Obsolete && a.1.reject_unsubmitted(att).unwrap());
        a.0.cancel_submission(ref_.ticket);
        a.0.collect(&a.1).unwrap();
        assert_eq!(a.0.ledger.pending_count(), 0);
        a.1.write(tcp, &[5; 300]).unwrap();
        let budget = a.0.paths().path_snapshot(path).unwrap().ip_packet_budget().unwrap() as usize;
        now += 30;
        pump_within(&mut a, &mut b, &mut now, budget);
    }
}

#[test]
fn ipv6_disabled_path_control_segments_gso_and_rebind_cache_clear() {
    // Control segments (FIN, RST, SYN, SYN-ACK, stateless RST) <= 1280.
    let (cfg, (local, remote)) = (config(6), addresses(true));
    let (mut a, mut b) = (managed(local, 9800, cfg.clone()), managed(remote, 9801, cfg.clone()));
    let listener = b.1.listen(remote, 4).unwrap();
    let served = SocketAddr::new(local.ip(), 2000);
    a.1.listen(served, 4).unwrap();
    let existing = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    let peer = b.1.accept(listener).unwrap();
    let aborted = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1001), remote, options(&cfg, 0), &mut a.0).unwrap();
    pump(&mut a, &mut b, &mut now);
    b.1.accept(listener).unwrap();
    let (cap, route) = (a.0.administration(), a.0.binding(existing).unwrap().snapshot.key().route());
    set_route_disabled(&mut a, &cap, route, true, now);
    let exch = |a: &mut Side, b: &mut Side, now: &mut u64| -> Vec<u8> {
        let mut flags = Vec::new();
        for _ in 0..512 {
            *now += 10;
            let mut work = false;
            if let Some(f) = emit(&mut a.0, &mut a.1, *now) { assert!(f.len() <= 1280); flags.push(f[53]); input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 0); work = true; }
            if let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 0); work = true; }
            if !work { return flags; }
        }
        panic!()
    };
    a.1.close(existing).unwrap();
    b.1.close(peer).unwrap();
    assert!(exch(&mut a, &mut b, &mut now).iter().any(|f| f & 0x01 != 0));
    a.1.abort(aborted).unwrap();
    assert!(exch(&mut a, &mut b, &mut now).iter().any(|f| f & 0x04 != 0));
    let fresh = a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), 1002), remote, options(&cfg, 0), &mut a.0).unwrap();
    assert!(exch(&mut a, &mut b, &mut now).iter().any(|&f| f & 0x12 == 0x02));
    b.1.accept(listener).unwrap();
    a.1.abort(fresh).unwrap();
    assert!(exch(&mut a, &mut b, &mut now).iter().any(|f| f & 0x04 != 0));
    b.1.connect_with_path_provider(now + 10, SocketAddr::new(remote.ip(), 9000), served, options(&cfg, 0), &mut b.0).unwrap();
    assert!(exch(&mut a, &mut b, &mut now).iter().any(|&f| f & 0x12 == 0x12));
    b.1.connect_with_path_provider(now + 20, SocketAddr::new(remote.ip(), 9001), SocketAddr::new(local.ip(), 4444), options(&cfg, 0), &mut b.0).unwrap();
    let syn = emit(&mut b.0, &mut b.1, now + 30).unwrap();
    input(&mut a.0, &mut a.1, a.2, now + 31, &syn, 0);
    let (att, pkt, frame) = selected(&mut a.1, now + 32).unwrap();
    assert!(pkt.connection.is_none() && frame[53] & 0x04 != 0 && frame.len() <= 1280);
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    assert_eq!(a.0.egress_snapshot(&ctx).unwrap().ip_packet_budget().unwrap(), 1280);

    // Software GSO held across IPv6 disable resplits <= 1280.
    let mut gcfg = config(4);
    gcfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    let (mut a, mut b) = (managed_configured(local, 9810, gcfg.clone(), true, None), managed(remote, 9811, gcfg.clone()));
    let listener = b.1.listen(remote, 1).unwrap();
    let tcp = a.1.connect_with_path_provider(0, local, remote, options(&gcfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    let child = b.1.accept(listener).unwrap();
    let payload: Vec<u8> = (0..12000).map(|i| (i * 7) as u8).collect();
    a.1.write(tcp, &payload[..6000]).unwrap();
    now += 10;
    let (first, _) = submit_next(&mut a, now);
    assert!(first.len() > 1280 && a.1.is_output_reserved(tcp));
    input(&mut b.0, &mut b.1, b.2, now + 1, &first, 0);
    let (held, _, frame) = selected(&mut a.1, now + 2).unwrap();
    let (ctx, cap, route) = (a.0.egress_context(&mut a.1, held).unwrap(), a.0.administration(), a.0.binding(tcp).unwrap().snapshot.key().route());
    let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    set_route_disabled(&mut a, &cap, route, true, now + 3);
    let ref_ = a.0.submit(&mut a.1, now + 4, ticket, ctx, &frame, 0, |_| panic!()).unwrap_err();
    assert!(ref_.error == Error::Obsolete && a.1.reject_unsubmitted(held).unwrap());
    a.0.cancel_submission(ref_.ticket);
    now += 10;
    while a.1.is_output_reserved(tcp) {
        let (f, _) = submit_next(&mut a, now);
        assert!(f.len() <= 1280);
        input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0);
    }
    pump_within(&mut a, &mut b, &mut now, 1280);
    a.1.write(tcp, &payload[6000..]).unwrap();
    now += 10;
    let mut segs = 0;
    loop {
        let (f, _) = submit_next(&mut a, now);
        assert!(f.len() <= 1280);
        input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0);
        segs += 1;
        if !a.1.is_output_reserved(tcp) { break; }
    }
    assert!(segs > 1);
    pump_within(&mut a, &mut b, &mut now, 1280);
    let mut bytes = vec![0; payload.len() + 1];
    assert_eq!(b.1.read(child, &mut bytes).unwrap(), payload.len());
    assert_eq!(&bytes[..payload.len()], &payload[..]);

    // admin_apply rebind clears cached dst and neighbor, repopulated on fresh attempt.
    use core::net::Ipv4Addr;
    let (cfg, own_mac, gw_mac) = (config(1), [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 0xfe]);
    let (local_ip, gw_ip, remote_ip) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 254), Ipv4Addr::new(198, 51, 100, 9));
    let (paths, mut lim) = managed_limits(&cfg, 1, 1, 1, 2, 0).unwrap();
    lim.ipv4_neighbors = NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 };
    let mut host = Host::new(ContextId::new(9250), paths, lim, cfg.connection.timebase, [9; 16]).unwrap();
    host.set_entropy(half_entropy());
    let mut recv = plain_v4_recv_caps();
    recv.ipv4 = Ipv4Receive::Enabled { interpretation: false, source_routes: false };
    let link = host.register_neighbor_port(InterfaceKey(1), 1500, recv, NdPort::new(own_mac)).unwrap().link();
    host.add_neighbor_address(link, local_ip).unwrap();
    let route = host.add_route(path::Route {
        destination: path::IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
        source: None, dscp: None, link, next_hop: path::NextHop::Gateway(unscoped(IpAddr::V4(gw_ip))), metric: 10,
    }).unwrap();
    host.add_static_neighbor(link, IpAddr::V4(gw_ip), gw_mac, 0).unwrap();
    let mut ep = Endpoint::new(cfg.clone(), [92; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();
    ep.enable_output_reservations_with_capacity(1).unwrap();
    let tcp = ep.connect_with_path_provider(0, SocketAddr::new(IpAddr::V4(local_ip), 4000), SocketAddr::new(IpAddr::V4(remote_ip), 80), options(&cfg, 0), &mut host).unwrap();
    let (att, _, _) = selected(&mut ep, 10).unwrap();
    let eg = host.egress_context(&mut ep, att).unwrap();
    assert_eq!((host.resolve_neighbor(eg, Owner::Tcp(tcp), 10), host.dst_held(&ep, tcp), host.neighbor_cached(eg, Owner::Tcp(tcp))), (Ok(NeighborHop::Resolved(gw_mac)), true, Some(gw_mac)));
    let cap = host.administration();
    let cand = host.admin_validate(&cap, 20, AdminChange { target: AdminTarget::Route(route), expected: 0, policy: AdminPolicy { discovery_disabled: false, estimate: Some(1200) } }).unwrap();
    host.admin_apply(&cap, &mut ep, cand).unwrap();
    assert!(!host.dst_held(&ep, tcp) && host.neighbor_cached(eg, Owner::Tcp(tcp)).is_none());
    assert!(ep.reject_unsubmitted(att).unwrap());
    let (next_att, _, _) = selected(&mut ep, 30).unwrap();
    let next_eg = host.egress_context(&mut ep, next_att).unwrap();
    assert_eq!((host.resolve_neighbor(next_eg, Owner::Tcp(tcp), 30), host.dst_held(&ep, tcp), host.neighbor_cached(next_eg, Owner::Tcp(tcp))), (Ok(NeighborHop::Resolved(gw_mac)), true, Some(gw_mac)));
}
