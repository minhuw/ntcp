extern crate std;
pub(crate) mod common;
mod adjunct; mod admin; mod admission; mod arp; mod black_hole_reset; mod correlation;
mod destination; mod discovery; mod dispatch; mod egress_dst; mod emitter; mod extensions;
mod fanout; mod fragment_icmp; mod frame_input; mod ingress; mod ipv4_policy; mod neighbor;
mod probe_receipts; mod reassembly; mod receive_capability; mod redirect; mod registration;
mod repair; mod scoped; mod segment_routes; mod source_routes; mod stateright_udp; mod submission; mod udp;
use super::*;
use crate::reassembly::DESCRIPTOR;
use core::net::SocketAddr;
use ntcp::{ActiveOpenOptions, ConnectionConfig, FastOpenClientPolicy, FastOpenEarlyDataPolicy, InitialWindow, ManagedOpenOptions, OutgoingIpv4Options, PmtudConfig, State, Tuple};
use std::{vec, vec::Vec};

fn config(count: usize) -> EndpointConfig {
    EndpointConfig {
        max_connections: count, max_listeners: 2,
        connection: ConnectionConfig { mss: 1460, send_capacity: 65536, receive_capacity: 65536, initial_window: InitialWindow::Iw10, nagle: false, delayed_ack_us: 0, timestamps: true, pmtud: Some(PmtudConfig::new(1500)), ..ConnectionConfig::default() },
        ..EndpointConfig::default()
    }
}
fn addresses(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 { ("[2001:db8::1]:1000".parse().unwrap(), "[2001:db8::2]:8080".parse().unwrap()) }
    else { ("192.0.2.1:1000".parse().unwrap(), "192.0.2.2:8080".parse().unwrap()) }
}
fn managed(local: SocketAddr, id: u64, cfg: EndpointConfig) -> common::Side { managed_configured(local, id, cfg, false, None) }
fn managed_configured(local: SocketAddr, id: u64, cfg: EndpointConfig, gso: bool, path_cap: Option<usize>) -> common::Side {
    managed_limited(local, id, cfg, gso, path_cap, None, |p, l| (p, l, 1))
}
fn managed_identified(local: SocketAddr, id: u64, cfg: EndpointConfig) -> common::Side {
    let mut s = managed_limited(local, id, cfg, false, None, None, |p, mut l| { l.datagrams.identifiers = IdentifierLimits { lifetime_seconds: DEFAULT_LIFETIME_SECONDS, ipv4_tuples: 2, ipv6_leases: 2 }; (p, l, 1) });
    s.0.set_entropy(std::boxed::Box::new(|out: &mut [u8]| { out.fill(0x5a); Ok(()) }));
    s.0.start_identifiers(Continuity::Fresh).unwrap();
    s
}
fn managed_limited(local: SocketAddr, id: u64, cfg: EndpointConfig, gso: bool, path_cap: Option<usize>, denied_hop: Option<IpAddr>, adjust: impl FnOnce(path::Limits, Limits) -> (path::Limits, Limits, usize)) -> common::Side {
    let (paths, limits) = managed_limits(&cfg, 1, 1, 1, 4, 1).unwrap();
    let (mut paths, limits, res) = adjust(paths, limits);
    if let Some(c) = path_cap { paths.paths = c; }
    let mut host = Host::new(ContextId::new(id), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
    let ctx = host.register_link(InterfaceKey(1), 1500, common::std_recv_caps(), Forwarding::Forwarder(ForwarderId(9))).unwrap();
    host.register_source(common::unscoped(local.ip()), ctx.link()).unwrap();
    host.add_route(path::Route { destination: path::IpPrefix::new(if local.is_ipv4() { "0.0.0.0" } else { "::" }.parse().unwrap(), 0).unwrap(), source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 }).unwrap();
    let mut ep = Endpoint::new(cfg, [id as u8; 32], 0, move |r| match r {
        ntcp::AddressValidation::Bind { local: a } | ntcp::AddressValidation::Open { local: a, .. } | ntcp::AddressValidation::Incoming { destination: a, .. } => a == local.ip(),
        ntcp::AddressValidation::Route { source, hop, .. } => source == local.ip() && Some(hop) != denied_hop,
    }).unwrap();
    host.attach(&mut ep).unwrap();
    if gso { ep.enable_output_reservations_with_gso(1, ntcp::GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap(); } else { ep.enable_output_reservations_with_capacity(res).unwrap(); }
    (host, ep, ctx)
}
fn options(cfg: &EndpointConfig, dscp: u8) -> ManagedOpenOptions {
    ManagedOpenOptions { transport: ActiveOpenOptions::from(&cfg.connection), dscp, ipv4_options: OutgoingIpv4Options::default(), registration: None, receive_authority: None }
}
fn learn(host: &mut Host, local: SocketAddr, remote: SocketAddr, dscp: u8, mtu: u32) -> PathSnapshot {
    let (cl, snap) = host.paths.acquire(host.request(local.ip(), remote.ip(), None, Dscp::new(dscp).unwrap()).unwrap()).unwrap();
    host.trusted_decrease(0, snap.path(), mtu).unwrap();
    let snap = host.paths().snapshot(cl).unwrap();
    host.paths.release(cl).unwrap(); snap
}
fn selected(ep: &mut Endpoint, now: u64) -> Option<(TransmitAttempt, Transmit, Vec<u8>)> {
    let mut tcp = [0; 2048];
    let (poll, tok) = ep.poll_reserved_transmit(now, &mut tcp, 32).unwrap();
    let pkt = poll.packet?;
    let (base, mut frame) = (if pkt.ip.source.is_ipv4() { 20 } else { 40 }, vec![0; 2108]);
    frame[base..base + pkt.len].copy_from_slice(&tcp[..pkt.len]);
    let n = if pkt.ip.source.is_ipv4() { ntcp_ip::encode(&mut frame, pkt, 123).unwrap() } else { ntcp_ip6::encode(&mut frame, pkt).unwrap() };
    frame.truncate(n); Some((tok.unwrap(), pkt, frame))
}
fn emit(host: &mut Host, ep: &mut Endpoint, now: u64) -> Option<Vec<u8>> {
    let (att, _, mut frame) = selected(ep, now)?;
    let ctx = host.egress_context(ep, att).unwrap();
    if host.clears_dont_fragment(ctx) { host.lease_df_clear(now, &mut frame).unwrap(); }
    let t = host.submission_ticket(ep, ctx).unwrap();
    assert!(host.submit(ep, now, t, ctx, &frame, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
    host.collect(ep).unwrap(); Some(frame)
}
fn input(host: &mut Host, ep: &mut Endpoint, ctx: IngressContext, now: u64, frame: &[u8], dscp: u8) {
    host.input_ip(ep, ctx, now, frame, RxPacketMetadata::default(), dscp, None).unwrap();
}
fn pump(a: &mut common::Side, b: &mut common::Side, now: &mut u64) {
    for _ in 0..256 {
        *now += 10; let mut work = false;
        while let Some(f) = emit(&mut a.0, &mut a.1, *now) { input(&mut b.0, &mut b.1, b.2, *now + 1, &f, 12); work = true; }
        while let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { input(&mut a.0, &mut a.1, a.2, *now + 3, &f, 24); work = true; }
        if !work { *now += 4; return; }
    }
    panic!("wire exchange did not quiesce");
}

#[test]
fn first_syn_and_hidden_synack_use_outgoing_path_before_construction_both_families() {
    for (v6, tfo) in [(false, false), (false, true), (true, false), (true, true)] {
        let (cfg, (local, remote), mtu) = (config(4), addresses(v6), if v6 { 1280 } else { 1100 });
        let (mut a, mut b) = (managed(local, 11, cfg.clone()), managed(remote, 12, cfg.clone()));
        learn(&mut a.0, local, remote, 24, mtu); learn(&mut b.0, remote, local, 12, mtu);
        let l = b.1.listen(remote, 4).unwrap();
        if tfo { a.1.enable_fast_open().unwrap(); b.1.enable_fast_open().unwrap(); b.1.set_listener_fast_open(l, 4).unwrap(); b.1.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); }
        let id = if tfo { let (id, adm) = a.1.connect_fast_open_with_path_provider(0, local, remote, &[7; 2000], options(&cfg, 24), None, FastOpenClientPolicy::ApplicationProtected, &mut a.0).unwrap(); assert_eq!(adm as u32, mtu - if v6 { 100 } else { 80 }); id }
            else { a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap() };
        let info = a.1.transport_info(id).unwrap();
        let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
        assert!((info.mss, info.cwnd) == (mtu - if v6 { 60 } else { 40 }, 10 * info.mss) && syn.len() <= mtu as usize);
        input(&mut b.0, &mut b.1, b.2, 2, &syn, 12);
        let child = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
        let bi = b.1.transport_info(child).unwrap();
        assert_eq!((b.1.state(child).unwrap(), b.0.binding(child).unwrap().snapshot.key().dscp().value(), b.1.received_dscp(child).unwrap(), bi.mss, bi.cwnd),
            (State::SynReceived, 12, Some(24), mtu - if v6 { 72 } else { 52 }, if tfo { bi.mss * if bi.mss > 2190 { 2 } else if bi.mss > 1095 { 3 } else { 4 } } else { 10 * bi.mss }));
        let synack = emit(&mut b.0, &mut b.1, 3).unwrap();
        assert!(synack.len() <= mtu as usize);
        input(&mut a.0, &mut a.1, a.2, 4, &synack, 24);
        let mut now = 10; pump(&mut a, &mut b, &mut now);
        assert!((b.1.accept(l).unwrap(), a.1.state(id).unwrap()) == (child, State::Established) && (!tfo || b.1.read(child, &mut [0; 2000]).unwrap() > 0));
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
    for (v6, net) in [(false, false), (false, true), (true, false), (true, true)] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut a, mut b) = (managed(local, 901, cfg.clone()), managed(remote, 902, cfg.clone()));
        let explicit = net.then(|| common::add_fwd_route(&mut a, if v6 { "2001:db8::" } else { "192.0.2.0" }.parse().unwrap(), if v6 { 64 } else { 24 }, 9));
        let l = b.1.listen(remote, 2).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap();
        let init = common::snap_of(&a, id);
        let (rid, route) = (init.key().route(), a.0.paths().route(init.key().route()).unwrap());
        assert_eq!((init.learned_mtu(), init.first_hop_mtu(), init.ip_packet_budget(), route.destination.length()), (None, 1500, Ok(1500), if net { if v6 { 64 } else { 24 } } else { 0 }));
        if let Some(exp) = explicit { assert_eq!(rid, exp); }
        input(&mut b.0, &mut b.1, b.2, 2, &emit(&mut a.0, &mut a.1, 1).unwrap(), 12);
        let child = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
        let dec = if v6 { 1280 } else { 1100 };
        a.0.trusted_decrease(3, init.path(), dec).unwrap(); a.0.refresh(&mut a.1, id).unwrap();
        let latest = common::snap_of(&a, id);
        assert_eq!((common::snap_of(&b, child).first_hop_mtu(), common::snap_of(&b, child).learned_mtu(), latest.learned_mtu(), latest.first_hop_mtu(), a.0.paths().route(rid).unwrap()), (1500, None, Some(dec), 1500, route));
        let mut now = 10; pump(&mut a, &mut b, &mut now);
        assert_eq!((b.1.accept(l).unwrap(), a.1.state(id).unwrap()), (child, State::Established));
    }
}

#[test]
fn stamp_rebuild_dscp_capacity_and_ingress_ownership() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (mut a, _b, id, _, now) = common::pair(v6, 93, &cfg);
        a.1.write(id, &[3; 200]).unwrap();
        let (held, _, frame) = selected(&mut a.1, now + 10).unwrap();
        let ctx = a.0.egress_context(&mut a.1, held).unwrap();
        a.0.trusted_decrease(now + 11, common::path_of(&a, id), 1280).unwrap();
        assert!(a.0.validate_egress(&mut a.1, ctx, &frame, 0) == Err(Error::Obsolete) && a.1.reject_unsubmitted(held).unwrap());
        let (att, _, rebuilt) = selected(&mut a.1, now + 5_010).unwrap();
        let (h, r) = (&frame[common::ip_header_len(&frame)..], &rebuilt[common::ip_header_len(&rebuilt)..]);
        let ts = |t: &[u8]| u32::from_be_bytes(t[24..28].try_into().unwrap());
        let mut exp = h.to_vec(); exp[24..28].copy_from_slice(&r[24..28]); exp[16..18].copy_from_slice(&r[16..18]);
        assert!(h[20..24] == [1, 1, 8, 10] && (1..=10).contains(&ts(r).wrapping_sub(ts(h))) && r == &exp[..]);
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        assert!(a.0.validate_egress(&mut a.1, ctx, &rebuilt, 0).is_ok() && a.1.accept_transmit(now + 5_010, att).unwrap());

        let (mut h, mut ep, ctx) = managed(local, 43, cfg.clone());
        let (mut ph, mut pe, _) = managed(remote, 44, cfg.clone());
        pe.connect_with_path_provider(0, remote, local, options(&cfg, 0), &mut ph).unwrap();
        let syn = emit(&mut ph, &mut pe, 1).unwrap();
        assert!(h.decode_ingress(ctx, &syn).is_ok() && h.decode_ingress(ctx, &syn).is_ok());
        let src = h.paths().local_source(common::unscoped(local.ip()), ctx.link()).unwrap();
        h.remove_source_owner(src, ctx.link()).unwrap();
        assert!(h.decode_ingress(ctx, &syn).is_err() && h.input_ip(&mut ep, ctx, 2, &syn, RxPacketMetadata::default(), 0, None).is_err());
        h.register_source(common::unscoped(local.ip()), ctx.link()).unwrap();
        assert!(h.decode_ingress(ctx, &syn).is_ok());
        h.remove_link(ctx).unwrap();
        assert!(h.decode_ingress(ctx, &syn).is_err());
    }
    let (local, remote) = addresses(false);
    let (mut h, mut ep, _) = managed_configured(local, 71, config(4), false, Some(1));
    let id = ep.connect_with_path_provider(0, local, remote, options(&config(4), 24), &mut h).unwrap();
    let before = h.binding(id).unwrap();
    assert!(h.rebind_dscp(&mut ep, id, 12) == Err(Error::Path(path::Error::Capacity)) && h.binding(id).unwrap() == before && ep.set_dscp(id, 12).is_err());
    let (mut h, mut ep, _) = managed(local, 72, config(4));
    let f1 = ep.connect_with_path_provider(0, local, remote, options(&config(4), 24), &mut h).unwrap();
    let f2 = ep.connect_with_path_provider(0, SocketAddr::new(local.ip(), 1001), remote, options(&config(4), 12), &mut h).unwrap();
    let other = ep.managed_path(f2).unwrap();
    h.trusted_decrease(0, h.binding(f1).unwrap().snapshot.path(), 1100).unwrap();
    h.service_changes(&mut ep, 0).unwrap();
    assert_eq!(ep.managed_path(f2).unwrap(), other);
    h.rebind_dscp(&mut ep, f1, 12).unwrap();
    assert_eq!(h.binding(f1).unwrap().snapshot.path(), h.binding(f2).unwrap().snapshot.path());

    // Rebinding DSCP to a path whose packet budget cannot carry headers + 1 byte returns Err without panic or mutation.
    let mut cfg = config(4);
    cfg.ipv4_options_enabled = true;
    let (mut h, mut ep, _) = managed_limited(local, 73, cfg.clone(), false, None, None, |mut p, l| {
        p.links = 2; p.source_owners = 2; p.routes = 2; (p, l, 2)
    });
    let tiny = h.register_link(
        InterfaceKey(99),
        68,
        ReceiveCapabilities { max_ip_packet: 68, ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false }, ipv6: Ipv6Receive::Disabled, gro: false },
        Forwarding::Forwarder(ForwarderId(2)),
    ).unwrap();
    h.register_source(common::unscoped(local.ip()), tiny.link()).unwrap();
    h.add_route(path::Route {
        destination: path::IpPrefix::new(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), 0).unwrap(),
        source: None,
        dscp: Some(Dscp::new(46).unwrap()),
        link: tiny.link(),
        next_hop: path::NextHop::Forwarder(ForwarderId(2)),
        metric: 0,
    }).unwrap();
    let mut opts = options(&cfg, 0);
    (opts.ipv4_options.source_route, opts.ipv4_options.record_route_slots) = (Some(ntcp::SourceRoute::new(&[], false).unwrap()), Some(7));
    opts.registration = Some(ntcp::Ipv4RegistrationPlan::new(local.ip(), remote.ip(), opts.ipv4_options, &ExpectedRegistrations { record_route: Some(2), timestamp: None }).unwrap());
    let id = ep.connect_with_path_provider(0, local, remote, opts, &mut h).unwrap();
    let (before_b, before_ep, before_rev) = (h.binding(id).unwrap(), ep.managed_path(id).unwrap(), h.paths().revision());
    assert_eq!(h.rebind_dscp(&mut ep, id, 46), Err(Error::Endpoint(EndpointError::Connection(ntcp::Error::InvalidArgument))));
    assert_eq!((h.binding(id).unwrap(), ep.managed_path(id).unwrap(), h.paths().revision()), (before_b, before_ep, before_rev));
}

#[test]
fn binding_lifecycle_rollbacks_collection_and_time_wait_reuse() {
    let (cfg1, (local, remote)) = (config(1), addresses(false));
    let (mut h, mut ep, _) = managed(local, 31, cfg1.clone());
    assert!(ep.connect(0, local, remote).is_err());
    for _ in 0..4 {
        let mut bad = options(&cfg1, 0); bad.transport.send_capacity = 0;
        assert!(ep.connect_with_path_provider(0, local, remote, bad, &mut h).is_err() && h.binding_count() == 0);
        let p = h.prepare(ntcp::PathFactoryRequest { tuple: Tuple { local, remote }, zone: None, role: ntcp::FactoryRole::Active, listener: None, dscp: Dscp::new(0).unwrap(), ipv4_options: OutgoingIpv4Options::default(), registration: None }).unwrap();
        h.cancel(p.path);
    }
    let id = ep.connect_with_path_provider(0, local, remote, options(&cfg1, 0), &mut h).unwrap();
    assert!(ep.connect_with_path_provider(0, SocketAddr::new(local.ip(), 1001), remote, options(&cfg1, 0), &mut h).is_err());
    ep.abort(id).unwrap(); while emit(&mut h, &mut ep, 1).is_some() {} ep.release(id).unwrap(); h.collect(&ep).unwrap();
    assert_eq!((h.binding_count(), h.paths().usage().clients), (0, 0));

    let cfg = config(8);
    let (mut a, mut b) = (managed(local, 121, cfg.clone()), managed(remote, 122, cfg.clone()));
    let (l, mut now) = (b.1.listen(remote, 8).unwrap(), 0);
    let (mut cs, mut ss) = (Vec::new(), Vec::new());
    for p in 2000..2004 { cs.push(a.1.connect_with_path_provider(now, SocketAddr::new(local.ip(), p), remote, options(&cfg, 12), &mut a.0).unwrap()); pump(&mut a, &mut b, &mut now); ss.push(b.1.accept(l).unwrap()); }
    let ended = |a: &mut common::Side, id, live| { a.0.collect(&a.1).unwrap(); assert!(!a.1.connection_exists(id) && a.0.binding(id).is_err() && a.0.binding_count() == live && a.0.collect_visits == a.1.reclaimed()); };
    a.1.shutdown(cs[0]).unwrap(); pump(&mut a, &mut b, &mut now); b.1.shutdown(ss[0]).unwrap(); pump(&mut a, &mut b, &mut now); a.1.release(cs[0]).unwrap(); ended(&mut a, cs[0], 3);
    a.1.abort(cs[1]).unwrap(); pump(&mut a, &mut b, &mut now); a.1.release(cs[1]).unwrap(); ended(&mut a, cs[1], 2);
    let (from, reclaimed) = (SocketAddr::new(local.ip(), 2010), a.1.reclaimed());
    for _ in 0..3 * cfg.max_connections { let id = a.1.connect_with_path_provider(now, from, remote, options(&cfg, 12), &mut a.0).unwrap(); a.1.cancel_unsubmitted_open(id).unwrap(); }
    a.0.collect(&a.1).unwrap();
    assert_eq!((a.0.binding_count(), a.0.collect_visits), (2, reclaimed + 3));

    for (cap, rel) in [(1, false), (2, false), (1, true), (2, true)] {
        let mut tcfg = config(cap); (tcfg.reuse_time_wait, tcfg.connection.timestamps) = (true, false);
        let (mut a, mut b) = (managed(local, 111, tcfg.clone()), managed(remote, 112, tcfg.clone()));
        let (l, mut now) = (a.1.listen(local, cap).unwrap(), 0);
        let peer = b.1.connect_with_path_provider(0, remote, local, options(&tcfg, 12), &mut b.0).unwrap();
        pump(&mut a, &mut b, &mut now);
        let old = a.1.accept(l).unwrap();
        a.1.shutdown(old).unwrap(); pump(&mut a, &mut b, &mut now); b.1.shutdown(peer).unwrap(); pump(&mut a, &mut b, &mut now);
        if rel { a.1.release(old).unwrap(); }
        b.1.release(peer).unwrap(); a.0.collect(&a.1).unwrap(); b.0.collect(&b.1).unwrap();
        let retained = (!rel).then(|| a.0.binding(old).unwrap());
        now += 1_000_000;
        b.1.connect_with_path_provider(now, remote, local, options(&tcfg, 12), &mut b.0).unwrap();
        input(&mut a.0, &mut a.1, a.2, now + 2, &emit(&mut b.0, &mut b.1, now + 1).unwrap(), 24);
        let cur = a.1.connection_id(Tuple { local, remote }).unwrap();
        assert_eq!(a.0.binding(old).ok(), retained);
        if cap == 1 && !rel { assert_eq!((cur, a.0.binding_count()), (old, 1)); }
        else { assert!(cur != old && a.0.binding_count() == 1 + usize::from(!rel)); pump(&mut a, &mut b, &mut now); assert_eq!(a.1.accept(l).unwrap(), cur); }
    }
}
