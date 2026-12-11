extern crate std;
pub(crate) mod common;
mod adjunct;
mod arp;
mod admin;
mod admission;
mod black_hole_reset;
mod correlation;
mod destination;
mod discovery;
mod dispatch;
mod egress_dst;
mod emitter;
mod extensions;
mod fanout;
mod fragment_icmp;
mod frame_input;
mod ingress;
mod ipv4_policy;
mod neighbor;
mod probe_receipts;
mod reassembly;
mod redirect;
mod scoped;
mod segment_routes;
mod receive_capability;
mod registration;
mod repair;
mod source_routes;
mod submission;
use super::*;
use crate::reassembly::DESCRIPTOR;
use core::net::SocketAddr;
use ntcp::{
    ActiveOpenOptions, ConnectionConfig, FastOpenClientPolicy, FastOpenEarlyDataPolicy,
    InitialWindow, ManagedOpenOptions, OutgoingIpv4Options, PmtudConfig, State, Tuple,
};
use std::{vec, vec::Vec};

fn config(count: usize) -> EndpointConfig {
    EndpointConfig {
        max_connections: count,
        max_listeners: 2,
        connection: ConnectionConfig {
            mss: 1460, send_capacity: 65536, receive_capacity: 65536,
            initial_window: InitialWindow::Iw10, nagle: false, delayed_ack_us: 0,
            timestamps: true, pmtud: Some(PmtudConfig::new(1500)), ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    }
}
fn addresses(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 { ("[2001:db8::1]:1000".parse().unwrap(), "[2001:db8::2]:8080".parse().unwrap()) }
    else { ("192.0.2.1:1000".parse().unwrap(), "192.0.2.2:8080".parse().unwrap()) }
}
fn managed(local: SocketAddr, identity: u64, cfg: EndpointConfig) -> (Host, Endpoint, IngressContext) {
    managed_configured(local, identity, cfg, false, None)
}
fn managed_identified(local: SocketAddr, identity: u64, cfg: EndpointConfig) -> (Host, Endpoint, IngressContext) {
    let mut side = managed_limited(local, identity, cfg, false, None, None, |p, mut l| {
        l.datagrams.identifiers = IdentifierLimits { lifetime_seconds: DEFAULT_LIFETIME_SECONDS, ipv4_tuples: 2, ipv6_leases: 2 };
        (p, l, 1)
    });
    side.0.set_entropy(std::boxed::Box::new(|out: &mut [u8]| { out.fill(0x5a); Ok(()) }));
    side.0.start_identifiers(Continuity::Fresh).unwrap();
    side
}
fn managed_configured(local: SocketAddr, identity: u64, cfg: EndpointConfig, gso: bool, path_capacity: Option<usize>) -> (Host, Endpoint, IngressContext) {
    managed_route_policy(local, identity, cfg, gso, path_capacity, None)
}
fn managed_route_policy(local: SocketAddr, identity: u64, cfg: EndpointConfig, gso: bool, path_capacity: Option<usize>, denied_hop: Option<IpAddr>) -> (Host, Endpoint, IngressContext) {
    managed_with(local, identity, cfg, gso, path_capacity, denied_hop, |_| 1)
}
fn managed_with(local: SocketAddr, identity: u64, cfg: EndpointConfig, gso: bool, path_capacity: Option<usize>, denied_hop: Option<IpAddr>, ledger: impl FnOnce(&mut LedgerLimits) -> usize) -> (Host, Endpoint, IngressContext) {
    managed_limited(local, identity, cfg, gso, path_capacity, denied_hop, |p, mut l| {
        let reservations = ledger(&mut l.ledger);
        (p, l, reservations)
    })
}
fn managed_limited(local: SocketAddr, identity: u64, cfg: EndpointConfig, gso: bool, path_capacity: Option<usize>, denied_hop: Option<IpAddr>, adjust: impl FnOnce(path::Limits, Limits) -> (path::Limits, Limits, usize)) -> (Host, Endpoint, IngressContext) {
    let (paths, limits) = managed_limits(&cfg, 1, 1, 1, 4, 1).unwrap();
    let (mut paths, limits, reservations) = adjust(paths, limits);
    if let Some(cap) = path_capacity { paths.paths = cap; }
    let mut host = Host::new(ContextId::new(identity), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
    let context = host.register_link(InterfaceKey(1), 1500, common::std_recv_caps(), Forwarding::Forwarder(ForwarderId(9))).unwrap();
    host.register_source(common::unscoped(local.ip()), context.link()).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new(if local.is_ipv4() { "0.0.0.0" } else { "::" }.parse().unwrap(), 0).unwrap(),
        source: None, dscp: None, link: context.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
    }).unwrap();
    let mut endpoint = Endpoint::new(cfg, [identity as u8; 32], 0, move |req| match req {
        ntcp::AddressValidation::Bind { local: a } | ntcp::AddressValidation::Open { local: a, .. }
        | ntcp::AddressValidation::Incoming { destination: a, .. } => a == local.ip(),
        ntcp::AddressValidation::Route { source, hop, .. } => source == local.ip() && Some(hop) != denied_hop,
    }).unwrap();
    host.attach(&mut endpoint).unwrap();
    if gso { endpoint.enable_output_reservations_with_gso(1, ntcp::GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap(); }
    else { endpoint.enable_output_reservations_with_capacity(reservations).unwrap(); }
    (host, endpoint, context)
}
fn options(cfg: &EndpointConfig, dscp: u8) -> ManagedOpenOptions {
    ManagedOpenOptions { transport: ActiveOpenOptions::from(&cfg.connection), dscp, ipv4_options: OutgoingIpv4Options::default(), registration: None, receive_authority: None }
}
fn learn(host: &mut Host, local: SocketAddr, remote: SocketAddr, dscp: u8, mtu: u32) -> PathSnapshot {
    let req = host.request(local.ip(), remote.ip(), None, Dscp::new(dscp).unwrap()).unwrap();
    let (client, snap) = host.paths.acquire(req).unwrap();
    host.trusted_decrease(0, snap.path(), mtu).unwrap();
    let snap = host.paths().snapshot(client).unwrap();
    host.paths.release(client).unwrap();
    snap
}
fn selected(endpoint: &mut Endpoint, now: u64) -> Option<(TransmitAttempt, Transmit, Vec<u8>)> {
    let mut tcp = [0; 2048];
    let (poll, token) = endpoint.poll_reserved_transmit(now, &mut tcp, 32).unwrap();
    let pkt = poll.packet?;
    let base = if pkt.ip.source.is_ipv4() { 20 } else { 40 };
    let mut frame = vec![0; 2108];
    frame[base..base + pkt.len].copy_from_slice(&tcp[..pkt.len]);
    let n = if pkt.ip.source.is_ipv4() { ntcp_ip::encode(&mut frame, pkt, 123).unwrap() } else { ntcp_ip6::encode(&mut frame, pkt).unwrap() };
    frame.truncate(n);
    Some((token.unwrap(), pkt, frame))
}
fn emit(host: &mut Host, endpoint: &mut Endpoint, now: u64) -> Option<Vec<u8>> {
    let (att, _, mut frame) = selected(endpoint, now)?;
    let ctx = host.egress_context(endpoint, att).unwrap();
    if host.clears_dont_fragment(ctx) { host.lease_df_clear(now, &mut frame).unwrap(); }
    let ticket = host.submission_ticket(endpoint, ctx).unwrap();
    assert!(host.submit(endpoint, now, ticket, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    host.collect(endpoint).unwrap();
    Some(frame)
}
fn input(host: &mut Host, endpoint: &mut Endpoint, context: IngressContext, now: u64, frame: &[u8], dscp: u8) {
    host.input_ip(endpoint, context, now, frame, RxPacketMetadata::default(), dscp, None).unwrap();
}
fn pump(a: &mut (Host, Endpoint, IngressContext), b: &mut (Host, Endpoint, IngressContext), now: &mut u64) {
    for _ in 0..256 {
        *now += 10;
        let mut work = false;
        while let Some(f) = emit(&mut a.0, &mut a.1, *now) { input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 12); work = true; }
        while let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 24); work = true; }
        if !work { return; }
    }
    panic!("wire exchange did not quiesce");
}

#[test]
fn first_syn_and_hidden_synack_use_outgoing_path_before_construction_both_families() {
    for v6 in [false, true] {
        for tfo in [false, true] {
            let (cfg, (local, remote)) = (config(4), addresses(v6));
            let (mut a, mut b) = (managed(local, 11, cfg.clone()), managed(remote, 12, cfg.clone()));
            let mtu = if v6 { 1280 } else { 1100 };
            learn(&mut a.0, local, remote, 24, mtu);
            learn(&mut b.0, remote, local, 12, mtu);
            let listener = b.1.listen(remote, 4).unwrap();
            if tfo {
                a.1.enable_fast_open().unwrap(); b.1.enable_fast_open().unwrap();
                b.1.set_listener_fast_open(listener, 4).unwrap();
                b.1.set_listener_fast_open_early_data_policy(listener, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
            }
            let id = if tfo {
                let (id, adm) = a.1.connect_fast_open_with_path_provider(0, local, remote, &[7; 2000], options(&cfg, 24), None, FastOpenClientPolicy::ApplicationProtected, &mut a.0).unwrap();
                assert_eq!(adm as u32, mtu - if v6 { 100 } else { 80 });
                id
            } else { a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap() };
            let info = a.1.transport_info(id).unwrap();
            assert_eq!((info.mss, info.cwnd), (mtu - if v6 { 60 } else { 40 }, 10 * info.mss));
            let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
            assert!(syn.len() <= mtu as usize);
            input(&mut b.0, &mut b.1, b.2, 2, &syn, 12);
            let child = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
            assert_eq!((b.1.state(child).unwrap(), b.0.binding(child).unwrap().snapshot.key().dscp().value(), b.1.received_dscp(child).unwrap()), (State::SynReceived, 12, Some(24)));
            let bi = b.1.transport_info(child).unwrap();
            assert_eq!(bi.mss, mtu - if v6 { 72 } else { 52 });
            assert_eq!(bi.cwnd, if tfo { bi.mss * if bi.mss > 2190 { 2 } else if bi.mss > 1095 { 3 } else { 4 } } else { 10 * bi.mss });
            let synack = emit(&mut b.0, &mut b.1, 3).unwrap();
            assert!(synack.len() <= mtu as usize);
            input(&mut a.0, &mut a.1, a.2, 4, &synack, 24);
            let mut now = 10;
            pump(&mut a, &mut b, &mut now);
            assert_eq!((b.1.accept(listener).unwrap(), a.1.state(id).unwrap()), (child, State::Established));
            if tfo { assert!(b.1.read(child, &mut [0; 2000]).unwrap() > 0); }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
//= type=test
//= reason=Host acquires canonical IP path authority before TCP construction, and native/TUN factories use that budget before first output. Physical submission validates current path authority and complete IP size; transport MSS, buffers and local discovery remain independent. Dual-family first-SYN/hidden-SYNACK and framed-stream tests exercise the handoff. Generic validated ICMP publication and cross-protocol fanout are separate T9/T10 obligations.
//# Some TCP implementations send an MSS option only if the destination host is on a non-connected network. However, in general the TCP layer may not have the appropriate information to make this decision, so it is preferable to leave to the IP layer the task of determining a suitable MTU for the Internet path.
//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//= reason=Managed factories acquire per-host records from configured network/default routes before TCP construction, initializing unlearned budgets from the physical first hop. Trusted decreases change only per-host learned estimates, preserving forwarding routes and independent first-hop facts. Dual-family two-Endpoint tests exercise both route selections, first SYN/hidden child and later decreases without forwarding-route mutation. Generic ICMP publication remains the separate 1191-057 obligation.
//# When the first packet is sent to a host for which no per-host route exists, a route is chosen either from the set of per-network routes, or from the set of default routes. The PMTU fields in these route entries should be initialized to be the MTU of the associated first-hop data link, and must never be changed by the PMTU Discovery process. (PMTU Discovery only creates or changes entries for per-host routes). Until a Datagram Too Big message is received, the PMTU associated with the initially-chosen route is presumed to be accurate.
#[test]
fn first_packet_uses_network_or_default_first_hop_without_mutating_forwarding_routes() {
    for v6 in [false, true] {
        for network_route in [false, true] {
            let (cfg, (local, remote)) = (config(2), addresses(v6));
            let (mut a, mut b) = (managed(local, 901, cfg.clone()), managed(remote, 902, cfg.clone()));
            let explicit = network_route.then(|| {
                a.0.add_route(path::Route {
                    destination: path::IpPrefix::new(if v6 { "2001:db8::" } else { "192.0.2.0" }.parse().unwrap(), if v6 { 64 } else { 24 }).unwrap(),
                    source: None, dscp: None, link: a.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
                }).unwrap()
            });
            let listener = b.1.listen(remote, 2).unwrap();
            let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
            let init = a.0.binding(id).unwrap().snapshot;
            assert_eq!((init.learned_mtu(), init.first_hop_mtu(), init.ip_packet_budget()), (None, 1500, Ok(1500)));
            let rid = init.key().route();
            if let Some(exp) = explicit { assert_eq!(rid, exp); }
            let route = a.0.paths().route(rid).unwrap();
            assert_eq!(route.destination.length(), if network_route { if v6 { 64 } else { 24 } } else { 0 });
            let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
            input(&mut b.0, &mut b.1, b.2, 2, &syn, 12);
            let child = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
            assert_eq!((b.0.binding(child).unwrap().snapshot.first_hop_mtu(), b.0.binding(child).unwrap().snapshot.learned_mtu()), (1500, None));
            let dec = if v6 { 1280 } else { 1100 };
            a.0.trusted_decrease(3, init.path(), dec).unwrap();
            a.0.refresh(&mut a.1, id).unwrap();
            let latest = a.0.binding(id).unwrap().snapshot;
            assert_eq!((latest.learned_mtu(), latest.first_hop_mtu(), a.0.paths().route(rid).unwrap()), (Some(dec), 1500, route));
            let synack = emit(&mut b.0, &mut b.1, 4).unwrap();
            input(&mut a.0, &mut a.1, a.2, 5, &synack, 24);
            let mut now = 10;
            pump(&mut a, &mut b, &mut now);
            assert_eq!((b.1.accept(listener).unwrap(), a.1.state(id).unwrap()), (child, State::Established));
        }
    }
}

#[test]
fn shared_decrease_probe_gate_and_stamp_rebuild() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (mut a, mut b) = (managed(local, 21, cfg.clone()), managed(remote, 22, cfg.clone()));
        let listener = b.1.listen(remote, 4).unwrap();
        let first = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
        let second = a.1.connect_with_path_provider(0, SocketAddr::new(local.ip(), local.port() + 1), remote, options(&cfg, 24), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let children = [b.1.accept(listener).unwrap(), b.1.accept(listener).unwrap()];
        a.1.write(first, &[1; 1400]).unwrap();
        let (held, _, bytes) = selected(&mut a.1, now + 10).unwrap();
        let hctx = a.0.egress_context(&mut a.1, held).unwrap();
        let (before, path, mtu) = (a.1.transport_info(second).unwrap(), a.0.binding(first).unwrap().snapshot.path(), if v6 { 1280 } else { 1100 });
        a.0.trusted_decrease(now + 11, path, mtu).unwrap();
        a.0.service_changes(&mut a.1, now + 11).unwrap();
        assert_eq!((a.1.transport_info(second).unwrap().mss, a.1.transport_info(second).unwrap().lost, a.0.validate_egress(&mut a.1, hctx, &bytes, 0)), (mtu - if v6 { 72 } else { 52 }, before.lost, Err(Error::Obsolete)));
        assert!(a.1.reject_unsubmitted(held).unwrap());
        now += 20;
        while a.1.is_output_reserved(first) { let f = emit(&mut a.0, &mut a.1, now).unwrap(); assert!(f.len() <= mtu as usize); input(&mut b.0, &mut b.1, b.2, now + 1, &f, 12); }
        now += 10;
        pump(&mut a, &mut b, &mut now);
        a.1.write(second, &[2; 1400]).unwrap();
        pump(&mut a, &mut b, &mut now);
        for c in children { assert_eq!(b.1.read(c, &mut [0; 2000]).unwrap(), 1400); }
        let snap = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!(a.0.trusted_decrease(now, path, mtu).unwrap(), path::EstimateChange::Unchanged);
        let unch = a.0.paths().path_snapshot(path).unwrap();
        assert!(unch.learned_mtu() == snap.learned_mtu() && unch.negative_revision() == snap.negative_revision() && unch.retry_not_before() > snap.retry_not_before());
        a.0.set_link_mtu(a.2.link(), 1600).unwrap();
        a.0.service_changes(&mut a.1, now).unwrap();
        assert_eq!(a.0.binding(first).unwrap().snapshot.learned_mtu(), Some(mtu));

        // Probe attempt gated by negative revision + stamp change rebuild keeps options & updates TSval.
        let (mut a, mut b) = (managed(local, 51, cfg.clone()), managed(remote, 52, cfg.clone()));
        b.1.listen(remote, 4).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let path = a.0.binding(id).unwrap().snapshot.path();
        let mtu = if v6 { 1350 } else { 1100 };
        a.0.trusted_decrease(now, path, mtu).unwrap();
        a.0.service_changes(&mut a.1, now).unwrap();
        let hold = a.0.binding(id).unwrap().snapshot.retry_not_before();
        a.1.write(id, &[7; 20000]).unwrap();
        let (att, pkt, frame) = selected(&mut a.1, hold).unwrap();
        assert!(a.1.transmit_discovery_intent(att).unwrap().ip_packet_len() as usize == frame.len() && frame.len() > mtu as usize);
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        a.0.trusted_decrease(hold + 1, path, if v6 { 1280 } else { 1050 }).unwrap();
        let ref_ = a.0.submit(&mut a.1, hold + 1, t, ctx, &frame, 0, |_| panic!()).unwrap_err();
        assert!(ref_.error == Error::Obsolete && a.1.transmit_attempt_packet(att) == Some(pkt) && a.1.reject_unsubmitted(att).unwrap());
        let (next, _, smaller) = selected(&mut a.1, hold + 2).unwrap();
        let nctx = a.0.egress_context(&mut a.1, next).unwrap();
        assert!(a.0.submit(&mut a.1, hold + 2, ref_.ticket, nctx, &smaller, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted && smaller.len() <= if v6 { 1280 } else { 1050 });

        let (mut a, mut b) = (managed(local, 93, cfg.clone()), managed(remote, 94, cfg.clone()));
        let l = b.1.listen(remote, 4).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(l).unwrap();
        a.1.write(id, &[3; 200]).unwrap();
        let (held, _, frame) = selected(&mut a.1, now + 10).unwrap();
        let ctx = a.0.egress_context(&mut a.1, held).unwrap();
        a.0.trusted_decrease(now + 11, a.0.binding(id).unwrap().snapshot.path(), 1280).unwrap();
        assert_eq!(a.0.validate_egress(&mut a.1, ctx, &frame, 0), Err(Error::Obsolete));
        a.1.reject_unsubmitted(held).unwrap();
        let (att, _, rebuilt) = selected(&mut a.1, now + 5_010).unwrap();
        let base = if v6 { 40 } else { 20 };
        let (h, r) = (&frame[base..], &rebuilt[base..]);
        let ts = |t: &[u8]| u32::from_be_bytes(t[24..28].try_into().unwrap());
        assert!(h[20..24] == [1, 1, 8, 10] && (1..=10).contains(&ts(r).wrapping_sub(ts(h))));
        let mut exp = h.to_vec();
        exp[24..28].copy_from_slice(&r[24..28]);
        exp[16..18].copy_from_slice(&r[16..18]);
        assert_eq!(r, &exp[..]);
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        a.0.validate_egress(&mut a.1, ctx, &rebuilt, 0).unwrap();
        assert!(a.1.accept_transmit(now + 5_010, att).unwrap());
    }
}

#[test]
fn binding_lifecycle_rollbacks_collection_and_time_wait_reuse() {
    let (cfg1, (local, remote)) = (config(1), addresses(false));
    let (mut h, mut ep, _) = managed(local, 31, cfg1.clone());
    assert!(ep.connect(0, local, remote).is_err());
    for _ in 0..8 {
        let mut bad = options(&cfg1, 0); bad.transport.send_capacity = 0;
        assert!(ep.connect_with_path_provider(0, local, remote, bad, &mut h).is_err() && h.binding_count() == 0);
        let p = h.prepare(ntcp::PathFactoryRequest { tuple: Tuple { local, remote }, zone: None, role: ntcp::FactoryRole::Active, listener: None, dscp: Dscp::new(0).unwrap(), ipv4_options: OutgoingIpv4Options::default(), registration: None }).unwrap();
        h.cancel(p.path);
    }
    let id = ep.connect_with_path_provider(0, local, remote, options(&cfg1, 0), &mut h).unwrap();
    assert!(ep.connect_with_path_provider(0, SocketAddr::new(local.ip(), 1001), remote, options(&cfg1, 0), &mut h).is_err());
    ep.abort(id).unwrap();
    while emit(&mut h, &mut ep, 1).is_some() {}
    ep.release(id).unwrap();
    for t in 2..10 { ep.poll_transmit(t, &mut [0; 2048], 32).unwrap(); h.collect(&ep).unwrap(); }
    assert_eq!((h.binding_count(), h.paths().usage().clients), (0, 0));

    // Collection visits only reclaimed slots until ring overflows.
    let cfg = config(8);
    let (mut a, mut b) = (managed(local, 121, cfg.clone()), managed(remote, 122, cfg.clone()));
    let listener = b.1.listen(remote, 8).unwrap();
    let (mut now, mut cs, mut ss) = (0, Vec::new(), Vec::new());
    for port in 2000..2006 {
        cs.push(a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), port), remote, options(&cfg, 12), &mut a.0).unwrap());
        pump(&mut a, &mut b, &mut now);
        ss.push(b.1.accept(listener).unwrap());
    }
    let ended = |a: &mut (Host, Endpoint, IngressContext), id, live| {
        a.0.collect(&a.1).unwrap();
        assert!(!a.1.connection_exists(id) && a.0.binding(id).is_err() && a.0.binding_count() == live && a.0.collect_visits == a.1.reclaimed());
    };
    a.1.shutdown(cs[0]).unwrap(); pump(&mut a, &mut b, &mut now); b.1.shutdown(ss[0]).unwrap(); pump(&mut a, &mut b, &mut now);
    a.1.release(cs[0]).unwrap(); ended(&mut a, cs[0], 5);
    b.1.shutdown(ss[1]).unwrap(); pump(&mut a, &mut b, &mut now); a.1.shutdown(cs[1]).unwrap(); pump(&mut a, &mut b, &mut now);
    a.1.release(cs[1]).unwrap(); ended(&mut a, cs[1], 4);
    a.1.abort(cs[2]).unwrap(); pump(&mut a, &mut b, &mut now); a.1.release(cs[2]).unwrap(); ended(&mut a, cs[2], 3);
    let from = SocketAddr::new(local.ip(), 2010);
    let c1 = a.1.connect_with_path_provider(now, from, remote, options(&cfg, 12), &mut a.0).unwrap();
    a.1.cancel_unsubmitted_open(c1).unwrap();
    let c2 = a.1.connect_with_path_provider(now, from, remote, options(&cfg, 12), &mut a.0).unwrap();
    a.1.cancel_unsubmitted_open(c2).unwrap();
    ended(&mut a, c2, 3);
    let reclaimed = a.1.reclaimed();
    for _ in 0..3 * cfg.max_connections {
        let id = a.1.connect_with_path_provider(now, from, remote, options(&cfg, 12), &mut a.0).unwrap();
        a.1.cancel_unsubmitted_open(id).unwrap();
    }
    a.0.collect(&a.1).unwrap();
    assert_eq!((a.0.binding_count(), a.0.collect_visits), (3, reclaimed + 4));

    // TIME-WAIT binding survival across factory rollback and success.
    for (cap, rel) in [(1, false), (2, false), (1, true), (2, true)] {
        let mut tcfg = config(cap);
        (tcfg.reuse_time_wait, tcfg.connection.timestamps) = (true, false);
        let (mut a, mut b) = (managed(local, 111, tcfg.clone()), managed(remote, 112, tcfg.clone()));
        let l = a.1.listen(local, cap).unwrap();
        let peer = b.1.connect_with_path_provider(0, remote, local, options(&tcfg, 12), &mut b.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let old = a.1.accept(l).unwrap();
        a.1.shutdown(old).unwrap(); pump(&mut a, &mut b, &mut now); b.1.shutdown(peer).unwrap(); pump(&mut a, &mut b, &mut now);
        if rel { a.1.release(old).unwrap(); }
        b.1.release(peer).unwrap(); a.0.collect(&a.1).unwrap(); b.0.collect(&b.1).unwrap();
        let retained = (!rel).then(|| a.0.binding(old).unwrap());
        now += 1_000_000;
        b.1.connect_with_path_provider(now, remote, local, options(&tcfg, 12), &mut b.0).unwrap();
        let syn = emit(&mut b.0, &mut b.1, now + 1).unwrap();
        input(&mut a.0, &mut a.1, a.2, now + 2, &syn, 24);
        assert_eq!(a.0.binding(old).ok(), retained);
        let cur = a.1.connection_id(Tuple { local, remote }).unwrap();
        if cap == 1 && !rel { assert_eq!((cur, a.0.binding_count()), (old, 1)); }
        else { assert!(cur != old && a.0.binding_count() == 1 + usize::from(!rel)); pump(&mut a, &mut b, &mut now); assert_eq!(a.1.accept(l).unwrap(), cur); }
    }
}

#[test]
fn ingress_ownership_stateless_leases_dscp_rebind_source_routes_and_revocation() {
    let (cfg, (local, remote)) = (config(2), addresses(false));
    // Ingress local-owner check & cache invalidation across source removal/re-registration.
    for v6 in [false, true] {
        let (l, r) = addresses(v6);
        let (mut h, mut ep, ctx) = managed(l, 43, cfg.clone());
        let (mut ph, mut pe, _) = managed(r, 44, cfg.clone());
        pe.connect_with_path_provider(0, r, l, options(&cfg, 0), &mut ph).unwrap();
        let frame = emit(&mut ph, &mut pe, 1).unwrap();
        assert!(h.decode_ingress(ctx, &frame).is_ok() && h.decode_ingress(ctx, &frame).is_ok());
        let src = h.paths().local_source(common::unscoped(l.ip()), ctx.link()).unwrap();
        h.remove_source_owner(src, ctx.link()).unwrap();
        assert!(h.decode_ingress(ctx, &frame).is_err() && h.input_ip(&mut ep, ctx, 2, &frame, RxPacketMetadata::default(), 0, None).is_err());
        h.register_source(common::unscoped(l.ip()), ctx.link()).unwrap();
        assert!(h.decode_ingress(ctx, &frame).is_ok());
        h.remove_link(ctx).unwrap();
        assert!(h.decode_ingress(ctx, &frame).is_err());
    }

    // Stateless reply held across route replacement or link MTU change is refused.
    for replace_route in [true, false] {
        let (mut a, mut b) = (managed(local, 61, cfg.clone()), managed(remote, 62, cfg.clone()));
        a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
        input(&mut b.0, &mut b.1, b.2, 2, &syn, 0);
        let (att, pkt, frame) = selected(&mut b.1, 3).unwrap();
        assert!(pkt.connection.is_none());
        let held = b.0.egress_context(&mut b.1, att).unwrap();
        let old = *b.0.egress_snapshot(&held).unwrap();
        let t = b.0.submission_ticket(&mut b.1, held).unwrap();
        if replace_route { let r = b.0.paths().route(old.key().route()).unwrap(); b.0.replace_route(old.key().route(), r).unwrap(); }
        else { b.0.set_link_mtu(b.2.link(), 1600).unwrap(); }
        let ref_ = b.0.submit(&mut b.1, 4, t, held, &frame, 0, |_| panic!()).unwrap_err();
        assert!(ref_.error == Error::Obsolete && b.1.reject_unsubmitted(att).unwrap());
        b.0.cancel_submission(ref_.ticket);
        b.0.collect(&b.1).unwrap();
        assert_eq!((b.0.lease_count(), b.0.paths().usage().clients, b.0.ledger.pending_count()), (0, 0, 0));
    }

    // Atomic DSCP rebind under full path capacity & class isolation.
    let (mut h, mut ep, _) = managed_configured(local, 71, config(4), false, Some(1));
    let id = ep.connect_with_path_provider(0, local, remote, options(&config(4), 24), &mut h).unwrap();
    let before = h.binding(id).unwrap();
    assert_eq!(h.rebind_dscp(&mut ep, id, 12), Err(Error::Path(path::Error::Capacity)));
    assert!(h.binding(id).unwrap() == before && ep.set_dscp(id, 12).is_err());

    let (mut h, mut ep, _) = managed(local, 72, config(4));
    let f1 = ep.connect_with_path_provider(0, local, remote, options(&config(4), 24), &mut h).unwrap();
    let f2 = ep.connect_with_path_provider(0, SocketAddr::new(local.ip(), 1001), remote, options(&config(4), 12), &mut h).unwrap();
    let other = ep.managed_path(f2).unwrap();
    h.trusted_decrease(0, h.binding(f1).unwrap().snapshot.path(), 1100).unwrap();
    h.service_changes(&mut ep, 0).unwrap();
    assert_eq!(ep.managed_path(f2).unwrap(), other);
    h.rebind_dscp(&mut ep, f1, 12).unwrap();
    assert_eq!(h.binding(f1).unwrap().snapshot.path(), h.binding(f2).unwrap().snapshot.path());

    // Originating source route retains final peer and forwarding hop.
    let mut scfg = config(2); scfg.ipv4_options_enabled = true;
    let (mut h, mut ep, _) = managed(local, 121, scfg.clone());
    let hop = "192.0.2.254".parse().unwrap();
    let mut opt = options(&scfg, 24);
    opt.ipv4_options.source_route = Some(ntcp::SourceRoute::new(&[hop], false).unwrap());
    let id = ep.connect_with_path_provider(0, local, remote, opt, &mut h).unwrap();
    let b = h.binding(id).unwrap();
    assert_eq!((b.snapshot.key().destination().address(), b.snapshot.key().forwarding_destination().address()), (remote.ip(), IpAddr::V4(hop)));
    let (att, _, frame) = selected(&mut ep, 1).unwrap();
    assert_eq!((ntcp_ip::quote_header(&frame).unwrap().0.destination, &frame[16..20]), (remote.ip(), &hop.octets()[..]));
    let ctx = h.egress_context(&mut ep, att).unwrap();
    h.validate_egress(&mut ep, ctx, &frame, 0).unwrap();

    // Revoked source pauses held output; only live re-registered generation resumes.
    let (mut h, mut ep, ing) = managed(local, 131, cfg.clone());
    let id = ep.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut h).unwrap();
    let (att, _, frame) = selected(&mut ep, 1).unwrap();
    let ctx = h.egress_context(&mut ep, att).unwrap();
    let src = h.egress_snapshot(&ctx).unwrap().key().source();
    h.remove_source_owner(src, ing.link()).unwrap();
    assert!(h.validate_egress(&mut ep, ctx, &frame, 0).is_err() && h.paths().is_dirty(ctx.client()).unwrap());
    let rep = h.register_source(common::unscoped(local.ip()), ing.link()).unwrap();
    let cur = h.egress_context(&mut ep, att).unwrap();
    let live = *h.egress_snapshot(&cur).unwrap();
    assert!(rep != src && cur.stamp().path() != ctx.stamp().path() && live.key().source() == rep && ep.managed_path(id).unwrap().binding.client == cur.client());
    assert_eq!(h.validate_egress(&mut ep, ctx, &frame, 0), Err(Error::Obsolete));
    h.validate_egress(&mut ep, cur, &frame, 0).unwrap();
    assert!(ep.accept_transmit(2, att).unwrap() && h.paths().path_pins(ctx.stamp().path()).unwrap() == 0);
}

#[test]
fn software_gso_and_shared_payload_barriers_preserve_prefix_through_decrease() {
    for v6 in [false, true] {
        let mut cfg = config(4);
        cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
        let (local, remote) = addresses(v6);
        let mtu = if v6 { 1280 } else { 1100 };
        // Software GSO.
        let (mut a, mut b) = (managed_configured(local, 81, cfg.clone(), true, None), managed(remote, 82, cfg.clone()));
        let l = b.1.listen(remote, 4).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let child = b.1.accept(l).unwrap();
        let payload: Vec<u8> = (0..6000).map(|i| i as u8).collect();
        a.1.write(id, &payload).unwrap();
        let (first, _, frame) = selected(&mut a.1, now + 10).unwrap();
        assert!(a.1.transmit_segmentation(first).unwrap().payload_len > a.1.transmit_segmentation(first).unwrap().segment_payload_len);
        let ctx = a.0.egress_context(&mut a.1, first).unwrap();
        a.0.validate_egress(&mut a.1, ctx, &frame, 0).unwrap();
        assert!(a.1.accept_transmit(now + 10, first).unwrap());
        input(&mut b.0, &mut b.1, b.2, now + 11, &frame, 12);
        let prog = a.1.send_progress(id).unwrap();
        let (held, _, frame) = selected(&mut a.1, now + 12).unwrap();
        let hctx = a.0.egress_context(&mut a.1, held).unwrap();
        a.0.trusted_decrease(now + 13, a.0.binding(id).unwrap().snapshot.path(), mtu).unwrap();
        assert_eq!((a.0.validate_egress(&mut a.1, hctx, &frame, 0), a.1.send_progress(id).unwrap()), (Err(Error::Obsolete), prog));
        a.1.reject_unsubmitted(held).unwrap();
        now += 20;
        while a.1.is_output_reserved(id) { let f = emit(&mut a.0, &mut a.1, now).unwrap(); assert!(f.len() <= mtu as usize); input(&mut b.0, &mut b.1, b.2, now + 1, &f, 12); }
        pump(&mut a, &mut b, &mut now);
        let mut bytes = vec![0; payload.len()];
        assert_eq!((b.1.read(child, &mut bytes).unwrap(), bytes), (payload.len(), payload));

        // Shared payload barrier counts external payload once & splits obsolete output.
        let (mut a, mut b) = (managed(local, 91, cfg.clone()), managed(remote, 92, cfg.clone()));
        let l = b.1.listen(remote, 4).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let child = b.1.accept(l).unwrap();
        a.1.enable_shared_output(4).unwrap();
        a.1.write_shared(id, ntcp::Payload::from_vec(vec![7; 4000]), false, true, None).unwrap();
        let (att, frame, ext, _) = fanout::reserve(&mut a, id, now + 10, fanout::Held::ZeroCopy).unwrap();
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        a.0.validate_egress(&mut a.1, ctx, &frame, ext).unwrap();
        assert_eq!(a.0.validate_egress(&mut a.1, ctx, &frame, ext * 2), Err(Error::Obsolete));
        a.0.trusted_decrease(now + 11, a.0.binding(id).unwrap().snapshot.path(), mtu).unwrap();
        assert_eq!(a.0.validate_egress(&mut a.1, ctx, &frame, ext), Err(Error::Obsolete));
        a.1.reject_unsubmitted(att).unwrap();
        now += 20;
        while a.1.is_output_reserved(id) {
            let (att, f, e, wire) = fanout::reserve(&mut a, id, now, fanout::Held::ZeroCopy).unwrap();
            let c = a.0.egress_context(&mut a.1, att).unwrap();
            a.0.validate_egress(&mut a.1, c, &f, e).unwrap();
            assert!(wire.len() <= mtu as usize && a.1.accept_transmit(now, att).unwrap());
            input(&mut b.0, &mut b.1, b.2, now + 1, &wire, 12);
        }
        pump(&mut a, &mut b, &mut now);
        let mut bytes = [0; 4000];
        assert_eq!((b.1.read(child, &mut bytes).unwrap(), bytes), (4000, [7; 4000]));
    }
}
