use super::common::{UDP_OPTS, apol, ip_meta, router_ptb, tcp_report};
use super::*;
use ntcp::ScopedTuple;

type Peer = (Host, Endpoint, Vec<IngressContext>);
const LOCAL: &str = "[fe80::1]:1000";
const REMOTE: &str = "[fe80::2]:8080";
fn tuple() -> Tuple { Tuple { local: LOCAL.parse().unwrap(), remote: REMOTE.parse().unwrap() } }
fn reverse() -> Tuple { Tuple { local: REMOTE.parse().unwrap(), remote: LOCAL.parse().unwrap() } }
fn st(t: Tuple, z: LinkId) -> ScopedTuple { ScopedTuple::new(t, Some(z)).unwrap() }
fn v6_caps() -> ReceiveCapabilities { ReceiveCapabilities { max_ip_packet: 65575, ipv4: Ipv4Receive::Disabled, ipv6: Ipv6Receive::BaseHeader, gro: false } }

fn add_link(host: &mut Host, iface: u64, fwd: u64, ip: IpAddr, add_route: bool) -> IngressContext {
    let (f, ctx) = (ForwarderId(fwd), host.register_link(InterfaceKey(iface), 1500, v6_caps(), Forwarding::Forwarder(ForwarderId(fwd))).unwrap());
    host.register_source(ScopedAddress::new(ip, Some(ctx.link())).unwrap(), ctx.link()).unwrap();
    if add_route { host.add_route(path::Route { destination: path::IpPrefix::new("fe80::".parse().unwrap(), 64).unwrap(), source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::Forwarder(f), metric: 0 }).unwrap(); }
    ctx
}
fn scoped_side(addr: &str, links: usize, id: u64, cfg: &EndpointConfig, flows: usize) -> Peer {
    let (p, l) = managed_limits(cfg, links, links, links, 4, 1).unwrap();
    let (p, l) = managed_udp_limits(p, l, UdpLimits { flows, receive_datagrams: 2, max_payload: 2000, events: 2, evicted_signatures: 1, probe_receipts: 1 }).unwrap();
    let mut host = Host::new(ContextId::new(id), p, l, cfg.connection.timebase, [1; 16]).unwrap();
    let ip = addr.parse::<SocketAddr>().unwrap().ip();
    let ctxs = (0..links).map(|i| add_link(&mut host, 1 + i as u64, 9 + i as u64, ip, true)).collect();
    let mut ep = Endpoint::new(cfg.clone(), [id as u8; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, ctxs)
}
fn emit_on(s: &mut Peer, now: u64) -> Option<(LinkId, Vec<u8>)> {
    let (att, _, frame) = selected(&mut s.1, now)?;
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let t = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    assert!(s.0.submit(&mut s.1, now, t, ctx, &frame, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
    s.0.collect(&s.1).unwrap(); Some((ctx.link, frame))
}
fn deliver(s: &mut Peer, ctx: IngressContext, now: u64, f: &[u8]) { s.0.input_ip(&mut s.1, ctx, now, f, RxPacketMetadata::default(), 0, None).unwrap(); }
fn pump_rec(a: &mut Peer, peers: &mut [Peer], now: &mut u64, sent: &mut Vec<(LinkId, u64, Vec<u8>)>) {
    for _ in 0..256 {
        *now += 10; let mut work = false;
        if let Some((lk, f)) = emit_on(a, *now) {
            let i = a.2.iter().position(|c| c.link() == lk).unwrap();
            let pc = peers[i].2[0]; deliver(&mut peers[i], pc, *now + 1, &f); sent.push((lk, *now, f)); work = true;
        }
        for (i, p) in peers.iter_mut().enumerate() { if let Some((_, f)) = emit_on(p, *now + 2) { deliver(a, a.2[i], *now + 3, &f); work = true; } }
        if !work { return; }
    }
    panic!("wire exchange did not quiesce");
}
fn pump_links(a: &mut Peer, peers: &mut [Peer], now: &mut u64) { pump_rec(a, peers, now, &mut Vec::new()); }
fn peers(cfg: &EndpointConfig, id: u64) -> Vec<Peer> {
    (0..2).map(|i| { let mut p = scoped_side(REMOTE, 1, id + i, cfg, 0); p.1.listen_scoped(REMOTE.parse().unwrap(), Some(p.2[0].link()), 1).unwrap(); p }).collect()
}
fn two_scoped(cfg: &EndpointConfig, id: u64) -> (Peer, Vec<Peer>, [ConnectionId; 2], u64) {
    let (mut a, mut b, mut now) = (scoped_side(LOCAL, 2, id, cfg, 0), peers(cfg, id + 10), 0);
    let ids = [0, 1].map(|i| a.1.connect_scoped_with_path_provider(0, st(tuple(), a.2[i].link()), options(cfg, 0), &mut a.0).unwrap());
    pump_links(&mut a, &mut b, &mut now); (a, b, ids, now)
}
fn udp_out(s: &mut Peer, now: u64, flow: UdpFlowId, pl: &[u8]) -> (LinkId, Vec<u8>) {
    let (mut pkt, mut sent) = (vec![0; 2048], None);
    assert!(matches!(s.0.udp_send(&s.1, now, flow, None, pl, &mut pkt, |e, b| { sent = Some((e.link, b.to_vec())); BackendOutcome::Submitted }), Ok(UdpSent::Submitted(_))));
    sent.unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc4007#section-6
//= type=test
//# This is accomplished by assigning, within the node, a distinct "zone index"
//# to each zone of the same scope to which that node is attached, and by
//# allowing all internal uses of an address to be qualified by a zone index.
#[test]
fn scoped_tcp_connections_and_listeners_isolate_links() {
    let cfg = config(4);
    let (mut a, b, ids, _) = two_scoped(&cfg, 7100);
    assert_ne!((ids[0], a.0.binding(ids[0]).unwrap().snapshot.path()), (ids[1], a.0.binding(ids[1]).unwrap().snapshot.path()));
    for (i, id) in ids.into_iter().enumerate() {
        let (z, key) = (a.2[i].link(), a.0.binding(id).unwrap().snapshot.key());
        let child = b[i].1.scoped_connection_id(st(reverse(), b[i].2[0].link())).unwrap();
        assert_eq!((a.1.state(id), a.1.scoped_connection_id(st(tuple(), z)), key.link(), key.destination().zone(), b[i].1.state(child)), (Ok(State::Established), Some(id), z, Some(z), Ok(State::Established)));
    }
    assert!(a.1.connect_scoped_with_path_provider(1_000, st(tuple(), a.2[0].link()), options(&cfg, 0), &mut a.0) == Err(ManagedError::Endpoint(EndpointError::AddressInUse)) && ScopedTuple::new(tuple(), None).is_none() && ScopedTuple::new(Tuple { local: addresses(true).0, remote: addresses(true).1 }, Some(a.2[0].link())).is_none());

    let connect_two = |base: u64| -> Vec<Peer> { (0..2).map(|i| { let mut c = scoped_side(LOCAL, 1, base + i, &cfg, 0); c.1.connect_scoped_with_path_provider(0, st(tuple(), c.2[0].link()), options(&cfg, 0), &mut c.0).unwrap(); c }).collect() };
    for wc_mode in [true, false] {
        let mut srv = scoped_side(REMOTE, 2, 7300 + 30 * u64::from(!wc_mode), &cfg, 0);
        let ls = if wc_mode {
            assert_eq!((srv.1.listen_scoped(REMOTE.parse().unwrap(), None, 1), srv.1.listen_scoped("[::]:9090".parse().unwrap(), Some(srv.2[0].link()), 1)), (Err(EndpointError::InvalidAddress), Err(EndpointError::InvalidAddress)));
            [srv.1.listen("[::]:8080".parse().unwrap(), 2).unwrap(), srv.1.listen_scoped(REMOTE.parse().unwrap(), Some(srv.2[1].link()), 2).unwrap()]
        } else {
            let ls = [0, 1].map(|i| srv.1.listen_scoped(REMOTE.parse().unwrap(), Some(srv.2[i].link()), 2).unwrap());
            assert_eq!(srv.1.listen_scoped(REMOTE.parse().unwrap(), Some(srv.2[1].link()), 2), Err(EndpointError::AddressInUse)); ls
        };
        let (mut cs, mut now) = (connect_two(7310 + 30 * u64::from(!wc_mode)), 0);
        pump_links(&mut srv, &mut cs, &mut now);
        for (i, l) in ls.into_iter().enumerate() {
            let (child, z) = (srv.1.accept(l).unwrap(), srv.2[i].link());
            assert_eq!((srv.1.retained_scoped_tuple(child).unwrap(), srv.0.binding(child).unwrap().snapshot.key().link(), srv.1.accept(l)), (st(reverse(), z), z, Err(EndpointError::Connection(ntcp::Error::WouldBlock))));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Each IPv6 link keeps its own Path MTU information. PathService keys learned estimates by context, source, destination with its zone, routing DSCP, link, next hop and route generation, and a link-local destination carries an authoritative LinkId zone (context, slot, generation) with which Host::prepare selects and acquires the path on exactly that link before TCP construction. T18 carries this scoped tuple through Endpoint and Host factories, listeners (an exact address and zone beats the wildcard; wildcard children carry the arrival link), TIME-WAIT, digests, Fast Open and MSS caches, Host UDP flows and zone-constrained ICMP correlation; the native runtime resolves sin6_scope_id through its interface-index-to-live-link map over a bounded collection of configured ports, each with its own link, addresses and routes, and IPv6 Ethernet ports resolve next hops by bounded host Neighbor Discovery. Host tests (ntcp-host src/tests/scoped.rs) keep identical link-local pairs on two links as separate connections and UDP flows, and a PTB correlated with one link's submission lowers only that link's estimate; the native two-port test neighbor_discovery_ports_keep_path_mtu_per_link probes each connection up to its own link MTU (1500 and 1400), and a checksummed PTB quoting a packet definitely submitted on one port lowers only that port's estimate and packet sizes while the other port's estimate and both first-hop MTUs stay unchanged; the integration/rfc_host scoped two-link case (one native runtime owning two veth links of MTU 1500 and 1400 to one Linux peer namespace, identical link-local pairs, captured DAD and NS/NA, hashed TCP streams on both links) shows a checksummed, harness-injected PTB quoting a captured packet on link A lowering only A's learned PMTU and packet sizes while link B keeps 1400-octet packets and both first-hop MTUs stay unchanged, and later connections start at their own link's value.
//# Ideally, a PMTU value should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path. For nodes with multiple interfaces, Path MTU information should be maintained for each IPv6 link.
#[test]
fn ptb_lowers_only_the_link_whose_submission_it_quotes() {
    let (mut a, _b, ids, now) = two_scoped(&config(4), 7200);
    for id in ids { a.1.write(id, &[7; 1400]).unwrap(); }
    let ((link, first), (other, _)) = (emit_on(&mut a, now + 10).unwrap(), emit_on(&mut a, now + 11).unwrap());
    let (owner, sib) = if link == a.2[0].link() { (ids[0], ids[1]) } else { (ids[1], ids[0]) };
    let (arr, wrong, rep) = (a.0.ingress_context(link).unwrap(), a.0.ingress_context(other).unwrap(), router_ptb(&first, 1280));
    let learned = |a: &Peer, id| a.0.paths().path_snapshot(a.0.binding(id).unwrap().snapshot.path()).unwrap().learned_mtu();
    assert_eq!((a.0.input_icmp(&mut a.1, wrong, now + 12, &rep, None), learned(&a, owner)), (Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow))), None));
    let (r, pub_) = tcp_report(a.0.input_icmp(&mut a.1, arr, now + 13, &rep, None).unwrap());
    assert!(matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, learned(&a, owner), learned(&a, sib)) == (Some(path::EstimateChange::Decreased), Some(1280), None));
    for id in ids { assert_eq!(a.0.binding(id).unwrap().snapshot.first_hop_mtu(), 1500); }
}

#[test]
fn scoped_link_source_admin_discard_tfo_tw_resets_and_udp() {
    let (cfg, local, remote): (_, SocketAddr, SocketAddr) = (config(6), LOCAL.parse().unwrap(), REMOTE.parse().unwrap());
    let open_u = |a: &mut Peer, port, z| a.0.udp_open_scoped(&a.1, SocketAddr::new(local.ip(), port), Some(remote), Some(z), UDP_OPTS).unwrap();
    // Discarded history on one link leaves other link's PTB attributable.
    let mut a = (7250..).step_by(20).take(64).map(|id| scoped_side(LOCAL, 2, id, &cfg, 2))
        .find(|a| a.0.ledger.discard_class(local, remote, Some(a.2[0].link())) != a.0.ledger.discard_class(local, remote, Some(a.2[1].link()))).unwrap();
    let ((kept, other), mut now, mut sent) = ((a.2[0], a.2[1]), 0, Vec::new());
    for port in core::iter::once(1000).chain(3000..3100) {
        if a.0.ledger.discards() != 0 { break; }
        now += 10; let f = open_u(&mut a, port, other.link()); sent.push(udp_out(&mut a, now, f, &[5; 1400]).1); a.0.udp_close(f).unwrap();
    }
    assert_eq!((a.0.ledger.discards(), a.0.ledger.correlate_in(now, &super::correlation::quoted_key(&sent[0]), Some(other.link())).matches), (1, 0));
    now += 10; let f = open_u(&mut a, 1000, kept.link());
    let frame = udp_out(&mut a, now, f, &[5; 1400]).1;
    let corr = a.0.ledger.correlate_in(now, &super::correlation::quoted_key(&frame), Some(kept.link()));
    assert!(!corr.summarized && matches!(a.0.input_icmp(&mut a.1, kept, now + 1, &router_ptb(&frame, 1280), None), Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { owner, published: Some(path::EstimateChange::Decreased), .. })) if owner == corr.owner.map(|r| r.evidence.owner)));
    a.0.udp_close(f).unwrap();
    let again = open_u(&mut a, 1000, other.link());
    let k = super::correlation::quoted_key(&udp_out(&mut a, now + 10, again, &[5; 1400]).1);
    assert!(a.0.ledger.correlate_in(now + 10, &k, Some(other.link())).owner.is_none() && a.0.ledger.correlate_in(10 + a.0.ledger.limits().feedback_horizon, &k, Some(other.link())).owner.is_some());

    // Link removal/replacement, source withdrawal/re-registration & admin fanout isolate zones.
    let (mut a, mut b, ids, now) = two_scoped(&cfg, 7400);
    a.1.write(ids[0], &[3; 100]).unwrap();
    let (sent, stale) = (emit_on(&mut a, now + 10).unwrap().1, a.2[0]);
    let pid = b[0].1.scoped_connection_id(st(reverse(), b[0].2[0].link())).unwrap();
    b[0].1.write(pid, &[4; 10]).unwrap();
    let data = emit_on(&mut b[0], now + 11).unwrap().1;
    a.0.remove_link(stale).unwrap(); a.1.write(ids[0], &[6; 10]).unwrap();
    let att = selected(&mut a.1, now + 11).unwrap().0;
    assert!(a.0.egress_context(&mut a.1, att).is_err() && a.0.input_ip(&mut a.1, stale, now + 12, &data, RxPacketMetadata::default(), 0, None).is_err() && a.0.input_icmp(&mut a.1, stale, now + 12, &router_ptb(&sent, 1280), None).is_err());
    let repl = add_link(&mut a.0, 1, 9, local.ip(), false);
    assert!(a.0.input_icmp(&mut a.1, repl, now + 13, &router_ptb(&sent, 1280), None) == Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated))) && a.0.refresh(&mut a.1, ids[0]).is_err() && a.0.refresh(&mut a.1, ids[1]).unwrap().snapshot.key().link() == a.2[1].link());

    let (mut a, _b, ids, _) = two_scoped(&cfg, 7450);
    let ((kept, other), old_src) = ((a.2[0], a.2[1]), a.0.binding(ids[0]).unwrap().snapshot.key().source());
    a.0.remove_source_owner(old_src, kept.link()).unwrap();
    assert_eq!((a.0.refresh(&mut a.1, ids[0]).map(|_| ()), a.0.refresh(&mut a.1, ids[1]).unwrap().snapshot.key().link()), (Err(Error::Path(path::Error::SourceNotOwned)), other.link()));
    let new_src = a.0.register_source(ScopedAddress::new(local.ip(), Some(kept.link())).unwrap(), kept.link()).unwrap();
    assert_eq!(a.0.refresh(&mut a.1, ids[0]).unwrap().snapshot.key().source(), new_src);
    let (mut a, _b, ids, now) = two_scoped(&cfg, 7950);
    let (cap, p0, mss0, mss1) = (a.0.administration(), a.0.binding(ids[0]).unwrap().snapshot.path(), a.1.transport_ceilings(ids[0]).unwrap().effective_mss, a.1.transport_ceilings(ids[1]).unwrap().effective_mss);
    let expected = a.0.admin_path(&cap, p0).unwrap().generation;
    let cand = a.0.admin_validate(&cap, now, path::AdminChange { target: path::AdminTarget::Path(p0), expected, policy: apol(false, Some(1400)) }).unwrap();
    a.0.admin_apply(&cap, &mut a.1, cand).unwrap();
    assert_eq!((a.1.transport_ceilings(ids[0]).unwrap().effective_mss, a.1.transport_ceilings(ids[1]).unwrap().effective_mss), (mss0 - 100, mss1));

    // Scoped Fast Open, TIME-WAIT reuse, stateless resets & scoped UDP.
    let (mut a, mut b, mut now) = (scoped_side(LOCAL, 2, 7500, &cfg, 0), peers(&cfg, 7510), 0);
    a.1.enable_fast_open().unwrap();
    for p in &mut b { p.1.enable_fast_open().unwrap(); let l = p.1.matching_scoped_listener(remote, Some(p.2[0].link())).unwrap(); p.1.set_listener_fast_open(l, 4).unwrap(); }
    let tfo = |a: &mut Peer, port: u16, idx: usize, t: u64| a.1.connect_fast_open_scoped_with_path_provider(t, st(Tuple { local: SocketAddr::new(local.ip(), port), remote }, a.2[idx].link()), &[9; 100], options(&cfg, 0), None, FastOpenClientPolicy::RequireCookie, &mut a.0).unwrap().1;
    assert_eq!(tfo(&mut a, 1000, 0, 0), 0); pump_links(&mut a, &mut b, &mut now);
    assert_eq!((tfo(&mut a, 1001, 0, now + 10), tfo(&mut a, 1001, 1, now + 10)), (100, 0));

    let mut tcfg = config(6); tcfg.reuse_time_wait = true;
    let mut srv = scoped_side(REMOTE, 2, 7600, &tcfg, 0);
    let wc = srv.1.listen("[::]:8080".parse().unwrap(), 4).unwrap();
    let mk_c = |id| { let mut c = scoped_side(LOCAL, 1, id, &tcfg, 0); c.1.connect_scoped_with_path_provider(0, st(tuple(), c.2[0].link()), options(&tcfg, 0), &mut c.0).unwrap(); c };
    let (mut cs, mut now, mut sent) = (vec![mk_c(7610), scoped_side(LOCAL, 1, 7611, &tcfg, 0)], 0, Vec::new());
    pump_rec(&mut srv, &mut cs, &mut now, &mut sent);
    let (old, cid) = (srv.1.accept(wc).unwrap(), cs[0].1.scoped_connection_id(st(tuple(), cs[0].2[0].link())).unwrap());
    srv.1.close(old).unwrap(); pump_rec(&mut srv, &mut cs, &mut now, &mut sent);
    cs[0].1.close(cid).unwrap(); pump_rec(&mut srv, &mut cs, &mut now, &mut sent);
    let offs = |s: &[(LinkId, u64, Vec<u8>)], lk| -> Vec<u32> { s.iter().filter(|(l, ..)| *l == lk).map(|(_, t, f)| ntcp::wire::parse(ip_meta(remote.ip(), local.ip()), &f[40..]).unwrap().options.timestamps.unwrap().0.wrapping_sub((t / 1000) as u32)).collect() };
    let o1 = offs(&sent, srv.2[0].link());
    cs[1] = mk_c(7612); sent.clear(); pump_rec(&mut srv, &mut cs, &mut now, &mut sent);
    let (beside, o2) = (srv.1.accept(wc).unwrap(), offs(&sent, srv.2[1].link()));
    assert_eq!(srv.1.state(old), Ok(State::TimeWait));
    cs[0] = mk_c(7610); now += 1_000_000; sent.clear(); pump_rec(&mut srv, &mut cs, &mut now, &mut sent);
    let (reused, o3) = (srv.1.accept(wc).unwrap(), offs(&sent, srv.2[0].link()));
    assert!(o2[0] != o1[0] && reused != old && reused != beside && o3[0] == o1[0]);

    let mut c = scoped_side(LOCAL, 1, 7700, &cfg, 0);
    c.1.connect_scoped_with_path_provider(0, st(tuple(), c.2[0].link()), options(&cfg, 0), &mut c.0).unwrap();
    let (syn, mut srv) = (emit_on(&mut c, 1).unwrap().1, scoped_side(REMOTE, 2, 7710, &cfg, 0));
    let w32 = |b: &[u8], at| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
    for (idx, t) in [(1, 10), (0, 20)] {
        let arr = srv.2[idx]; deliver(&mut srv, arr, t, &syn);
        let (lk, f) = emit_on(&mut srv, t + 1).unwrap();
        assert_eq!((lk, f[6], &f[8..24], &f[24..40], &f[40..42], &f[42..44], f[53], w32(&f, 44), w32(&f, 48)), (arr.link(), 6, &syn[24..40], &syn[8..24], &syn[42..44], &syn[40..42], ntcp::wire::RST | ntcp::wire::ACK, 0, w32(&syn, 44).wrapping_add(1)));
    }
    let stale = srv.2[1]; deliver(&mut srv, stale, 30, &syn); srv.0.remove_link(stale).unwrap();
    let repl = add_link(&mut srv.0, 2, 10, remote.ip(), true);
    let att = selected(&mut srv.1, 31).unwrap().0;
    assert_eq!((srv.1.transmit_attempt_zone(att), srv.0.egress_context(&mut srv.1, att).map(|c| c.link), srv.1.undeliverable_control_replies()), (Some(Some(stale.link())), Err(Error::Obsolete), 1));
    srv.1.reject_unsubmitted(att).unwrap(); deliver(&mut srv, repl, 32, &syn); assert_eq!(emit_on(&mut srv, 33).unwrap().0, repl.link());

    let mut a = scoped_side(LOCAL, 2, 8100, &cfg, 4);
    let zones = [a.2[0].link(), a.2[1].link()];
    assert_eq!(a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS), Err(Error::Endpoint(EndpointError::InvalidAddress)));
    let flows = zones.map(|z| a.0.udp_open_scoped(&a.1, local, Some(remote), Some(z), UDP_OPTS).unwrap());
    assert_eq!(a.0.udp_open_scoped(&a.1, local, Some(remote), Some(zones[0]), UDP_OPTS), Err(Error::Endpoint(EndpointError::AddressInUse)));
    let mut ps: Vec<_> = (0..2).map(|i| { let mut p = scoped_side(REMOTE, 1, 8110 + i, &cfg, 1); let f = p.0.udp_open_scoped(&p.1, remote, Some(local), Some(p.2[0].link()), UDP_OPTS).unwrap(); (p, f) }).collect();
    let mut buf = [0; 64];
    for (i, fl) in flows.into_iter().enumerate() {
        let ((lk, f), pc) = (udp_out(&mut a, 10, fl, &[i as u8; 8]), ps[i].0.2[0]);
        deliver(&mut ps[i].0, pc, 11, &f);
        let pf = ps[i].1;
        assert_eq!((lk, ps[i].0.0.udp_receive(pf, &mut buf).unwrap()), (zones[i], Some((local, 8))));
    }
    let frames = flows.map(|f| udp_out(&mut a, 40, f, &[7; 1400]).1);
    a.0.input_icmp(&mut a.1, a.2[0], 50, &router_ptb(&frames[0], 1280), None).unwrap();
    let ul = |a: &mut Peer, f| { let p = a.0.udp_path_limits(&a.1, f, None).unwrap().path; a.0.paths().path_snapshot(p).unwrap().learned_mtu() };
    assert!((ul(&mut a, flows[0]), ul(&mut a, flows[1]), a.0.udp_event(flows[1]).unwrap()) == (Some(1280), None, None) && matches!(a.0.udp_event(flows[0]).unwrap(), Some(UdpEvent::PacketTooBig { mtu: Some(1280), .. })));
    let stale = a.2[1]; let fl = open_u(&mut a, 1001, stale.link());
    a.0.remove_link(stale).unwrap();
    let repl = add_link(&mut a.0, 2, 10, local.ip(), true);
    assert!(a.0.udp_send(&a.1, 60, fl, None, b"x", &mut vec![0; 256], |_, _| panic!()).is_err());
    let fresh = open_u(&mut a, 1002, repl.link());
    assert_eq!(udp_out(&mut a, 61, fresh, b"x").0, repl.link());
}
