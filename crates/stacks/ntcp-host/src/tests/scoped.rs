use super::common::{ip_meta, router_ptb, tcp_report};
use super::*;
use ntcp::ScopedTuple;

type Peer = (Host, Endpoint, Vec<IngressContext>);

const LOCAL: &str = "[fe80::1]:1000";
const REMOTE: &str = "[fe80::2]:8080";
const UDP_OPTS: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };

fn v6_caps() -> ReceiveCapabilities {
    ReceiveCapabilities {
        max_ip_packet: 65575,
        ipv4: Ipv4Receive::Disabled,
        ipv6: Ipv6Receive::BaseHeader,
        gro: false,
    }
}

fn add_scoped_link(host: &mut Host, iface: u64, fwd: u64, ip: IpAddr, add_route: bool) -> IngressContext {
    let forwarder = ForwarderId(fwd);
    let ctx = host.register_link(InterfaceKey(iface), 1500, v6_caps(), Forwarding::Forwarder(forwarder)).unwrap();
    host.register_source(ScopedAddress::new(ip, Some(ctx.link())).unwrap(), ctx.link()).unwrap();
    if add_route {
        host.add_route(path::Route {
            destination: path::IpPrefix::new("fe80::".parse().unwrap(), 64).unwrap(),
            source: None,
            dscp: None,
            link: ctx.link(),
            next_hop: path::NextHop::Forwarder(forwarder),
            metric: 0,
        })
        .unwrap();
    }
    ctx
}

fn scoped_side(address: &str, links: usize, identity: u64, cfg: &EndpointConfig, flows: usize) -> Peer {
    let (paths, limits) = managed_limits(cfg, links, links, links, 4, 1).unwrap();
    let (paths, limits) = managed_udp_limits(
        paths,
        limits,
        UdpLimits { flows, receive_datagrams: 2, max_payload: 2000, events: 2, evicted_signatures: 1, probe_receipts: 1 },
    )
    .unwrap();
    let mut host = Host::new(ContextId::new(identity), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
    let addr: SocketAddr = address.parse().unwrap();
    let contexts = (0..links).map(|i| add_scoped_link(&mut host, 1 + i as u64, 9 + i as u64, addr.ip(), true)).collect();
    let mut endpoint = Endpoint::new(cfg.clone(), [identity as u8; 32], 0, |_| true).unwrap();
    host.attach(&mut endpoint).unwrap();
    endpoint.enable_output_reservations_with_capacity(1).unwrap();
    (host, endpoint, contexts)
}

fn emit_on(side: &mut Peer, now: u64) -> Option<(LinkId, Vec<u8>)> {
    let (attempt, _, frame) = selected(&mut side.1, now)?;
    let ctx = side.0.egress_context(&mut side.1, attempt).unwrap();
    let ticket = side.0.submission_ticket(&mut side.1, ctx).unwrap();
    assert!(side.0.submit(&mut side.1, now, ticket, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    side.0.collect(&side.1).unwrap();
    Some((ctx.link, frame))
}

fn deliver(side: &mut Peer, ctx: IngressContext, now: u64, frame: &[u8]) {
    side.0.input_ip(&mut side.1, ctx, now, frame, RxPacketMetadata::default(), 0, None).unwrap();
}

fn pump_recorded(a: &mut Peer, peers: &mut [Peer], now: &mut u64, sent: &mut Vec<(LinkId, u64, Vec<u8>)>) {
    for _ in 0..256 {
        *now += 10;
        let mut work = false;
        if let Some((link, frame)) = emit_on(a, *now) {
            let idx = a.2.iter().position(|c| c.link() == link).unwrap();
            let peer = &mut peers[idx];
            let ctx = peer.2[0];
            deliver(peer, ctx, *now + 1, &frame);
            sent.push((link, *now, frame));
            work = true;
        }
        for (idx, peer) in peers.iter_mut().enumerate() {
            if let Some((_, frame)) = emit_on(peer, *now + 2) {
                deliver(a, a.2[idx], *now + 3, &frame);
                work = true;
            }
        }
        if !work {
            return;
        }
    }
    panic!("wire exchange did not quiesce");
}

fn pump_links(a: &mut Peer, peers: &mut [Peer], now: &mut u64) {
    pump_recorded(a, peers, now, &mut Vec::new());
}

fn tuple() -> Tuple {
    Tuple { local: LOCAL.parse().unwrap(), remote: REMOTE.parse().unwrap() }
}

fn reverse() -> Tuple {
    Tuple { local: REMOTE.parse().unwrap(), remote: LOCAL.parse().unwrap() }
}

fn peers(cfg: &EndpointConfig, identity: u64) -> Vec<Peer> {
    (0..2)
        .map(|i| {
            let mut p = scoped_side(REMOTE, 1, identity + i, cfg, 0);
            p.1.listen_scoped(REMOTE.parse().unwrap(), Some(p.2[0].link()), 1).unwrap();
            p
        })
        .collect()
}

fn two_scoped_connections(cfg: &EndpointConfig, identity: u64) -> (Peer, Vec<Peer>, [ConnectionId; 2], u64) {
    let mut a = scoped_side(LOCAL, 2, identity, cfg, 0);
    let mut b = peers(cfg, identity + 10);
    let mut ids = [None; 2];
    for (i, id) in ids.iter_mut().enumerate() {
        let scoped = ScopedTuple::new(tuple(), Some(a.2[i].link())).unwrap();
        *id = Some(a.1.connect_scoped_with_path_provider(0, scoped, options(cfg, 0), &mut a.0).unwrap());
    }
    let mut now = 0;
    pump_links(&mut a, &mut b, &mut now);
    (a, b, ids.map(Option::unwrap), now)
}

fn udp_out(side: &mut Peer, now: u64, flow: UdpFlowId, payload: &[u8]) -> (LinkId, Vec<u8>) {
    let mut pkt = vec![0; 2048];
    let mut sent = None;
    let res = side.0.udp_send(&side.1, now, flow, None, payload, &mut pkt, |egress, bytes| {
        sent = Some((egress.link, bytes.to_vec()));
        BackendOutcome::Submitted
    });
    assert!(matches!(res, Ok(UdpSent::Submitted(_))), "{res:?}");
    sent.unwrap()
}

fn assert_reset_for(syn: &[u8], frame: &[u8]) {
    let word = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
    assert_eq!(frame[6], 6);
    assert_eq!((&frame[8..24], &frame[24..40]), (&syn[24..40], &syn[8..24]));
    assert_eq!((&frame[40..42], &frame[42..44]), (&syn[42..44], &syn[40..42]));
    assert_eq!(frame[53], ntcp::wire::RST | ntcp::wire::ACK);
    assert_eq!((word(frame, 44), word(frame, 48)), (0, word(syn, 44).wrapping_add(1)));
}

#[test]
fn scoped_tcp_connections_and_listeners_isolate_links() {
    let cfg = config(4);
    let (mut a, b, ids, _) = two_scoped_connections(&cfg, 7100);
    assert_ne!(ids[0], ids[1]);
    for (i, id) in ids.into_iter().enumerate() {
        let zone = a.2[i].link();
        assert_eq!(a.1.state(id), Ok(State::Established));
        assert_eq!(a.1.scoped_connection_id(ScopedTuple::new(tuple(), Some(zone)).unwrap()), Some(id));
        assert_eq!(a.1.retained_scoped_tuple(id).unwrap().zone(), Some(zone));
        let key = a.0.binding(id).unwrap().snapshot.key();
        assert_eq!((key.link(), key.destination().zone()), (zone, Some(zone)));
        let child = b[i].1.scoped_connection_id(ScopedTuple::new(reverse(), Some(b[i].2[0].link())).unwrap()).unwrap();
        assert_eq!(b[i].1.state(child), Ok(State::Established));
    }
    assert_ne!(a.0.binding(ids[0]).unwrap().snapshot.path(), a.0.binding(ids[1]).unwrap().snapshot.path());
    assert_eq!(a.1.connection_id(tuple()), None);
    let scoped = ScopedTuple::new(tuple(), Some(a.2[0].link())).unwrap();
    assert_eq!(
        a.1.connect_scoped_with_path_provider(1_000, scoped, options(&cfg, 0), &mut a.0),
        Err(ManagedError::Endpoint(EndpointError::AddressInUse))
    );
    assert!(ScopedTuple::new(tuple(), None).is_none());
    let (local, remote) = addresses(true);
    assert!(ScopedTuple::new(Tuple { local, remote }, Some(a.2[0].link())).is_none());

    // Wildcard vs exact scoped listener, and two identical exact listeners on separate links.
    let mut server = scoped_side(REMOTE, 2, 7300, &cfg, 0);
    let wildcard = server.1.listen("[::]:8080".parse().unwrap(), 2).unwrap();
    let exact = server.1.listen_scoped(REMOTE.parse().unwrap(), Some(server.2[1].link()), 2).unwrap();
    assert_eq!(server.1.listen_scoped(REMOTE.parse().unwrap(), None, 1), Err(EndpointError::InvalidAddress));
    assert_eq!(server.1.listen_scoped("[::]:9090".parse().unwrap(), Some(server.2[0].link()), 1), Err(EndpointError::InvalidAddress));
    let connect_two = |id_base: u64| -> Vec<Peer> {
        (0..2u64)
            .map(|i| {
                let mut c = scoped_side(LOCAL, 1, id_base + i, &cfg, 0);
                let z = c.2[0].link();
                c.1.connect_scoped_with_path_provider(0, ScopedTuple::new(tuple(), Some(z)).unwrap(), options(&cfg, 0), &mut c.0).unwrap();
                c
            })
            .collect()
    };
    let mut clients = connect_two(7310);
    let mut now = 0;
    pump_links(&mut server, &mut clients, &mut now);
    let (first, second) = (server.1.accept(wildcard).unwrap(), server.1.accept(exact).unwrap());
    assert_eq!(server.1.accept(wildcard), Err(EndpointError::Connection(ntcp::Error::WouldBlock)));
    for (child, i) in [(first, 0), (second, 1)] {
        let z = server.2[i].link();
        assert_eq!(server.1.retained_scoped_tuple(child).unwrap(), ScopedTuple::new(reverse(), Some(z)).unwrap());
        assert_eq!(server.0.binding(child).unwrap().snapshot.key().link(), z);
    }

    let mut srv2 = scoped_side(REMOTE, 2, 7330, &cfg, 0);
    let listeners: Vec<_> = (0..2).map(|i| srv2.1.listen_scoped(REMOTE.parse().unwrap(), Some(srv2.2[i].link()), 2).unwrap()).collect();
    assert_eq!(srv2.1.listen_scoped(REMOTE.parse().unwrap(), Some(srv2.2[1].link()), 2), Err(EndpointError::AddressInUse));
    let mut clients = connect_two(7340);
    now = 0;
    pump_links(&mut srv2, &mut clients, &mut now);
    for (i, &l) in listeners.iter().enumerate() {
        let child = srv2.1.accept(l).unwrap();
        let z = srv2.2[i].link();
        assert_eq!(srv2.1.retained_scoped_tuple(child).unwrap(), ScopedTuple::new(reverse(), Some(z)).unwrap());
        assert_eq!(srv2.0.binding(child).unwrap().snapshot.key().link(), z);
        assert_eq!(srv2.1.accept(l), Err(EndpointError::Connection(ntcp::Error::WouldBlock)));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Each IPv6 link keeps its own Path MTU information. PathService keys learned estimates by context, source, destination with its zone, routing DSCP, link, next hop and route generation, and a link-local destination carries an authoritative LinkId zone (context, slot, generation) with which Host::prepare selects and acquires the path on exactly that link before TCP construction. T18 carries this scoped tuple through Endpoint and Host factories, listeners (an exact address and zone beats the wildcard; wildcard children carry the arrival link), TIME-WAIT, digests, Fast Open and MSS caches, Host UDP flows and zone-constrained ICMP correlation; the native runtime resolves sin6_scope_id through its interface-index-to-live-link map over a bounded collection of configured ports, each with its own link, addresses and routes, and IPv6 Ethernet ports resolve next hops by bounded host Neighbor Discovery. Host tests (ntcp-host src/tests/scoped.rs) keep identical link-local pairs on two links as separate connections and UDP flows, and a PTB correlated with one link's submission lowers only that link's estimate; the native two-port test neighbor_discovery_ports_keep_path_mtu_per_link probes each connection up to its own link MTU (1500 and 1400), and a checksummed PTB quoting a packet definitely submitted on one port lowers only that port's estimate and packet sizes while the other port's estimate and both first-hop MTUs stay unchanged; the integration/rfc_host scoped two-link case (one native runtime owning two veth links of MTU 1500 and 1400 to one Linux peer namespace, identical link-local pairs, captured DAD and NS/NA, hashed TCP streams on both links) shows a checksummed, harness-injected PTB quoting a captured packet on link A lowering only A's learned PMTU and packet sizes while link B keeps 1400-octet packets and both first-hop MTUs stay unchanged, and later connections start at their own link's value.
//# Ideally, a PMTU value should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path. For nodes with multiple interfaces, Path MTU information should be maintained for each IPv6 link.
#[test]
fn ptb_lowers_only_the_link_whose_submission_it_quotes() {
    let cfg = config(4);
    let (mut a, _b, ids, now) = two_scoped_connections(&cfg, 7200);
    for id in ids {
        a.1.write(id, &[7; 1400]).unwrap();
    }
    let (link, first) = emit_on(&mut a, now + 10).unwrap();
    let (other, _) = emit_on(&mut a, now + 11).unwrap();
    assert_ne!(link, other);
    let (owner, sibling) = if link == a.2[0].link() { (ids[0], ids[1]) } else { (ids[1], ids[0]) };
    let (arrival, wrong) = (a.0.ingress_context(link).unwrap(), a.0.ingress_context(other).unwrap());
    let report = router_ptb(&first, 1280);
    assert_eq!(
        a.0.input_icmp(&mut a.1, wrong, now + 12, &report, None),
        Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow)))
    );
    let learned = |a: &Peer, id| a.0.paths().path_snapshot(a.0.binding(id).unwrap().snapshot.path()).unwrap().learned_mtu();
    assert_eq!(learned(&a, owner), None);
    let (rep, published) = tcp_report(a.0.input_icmp(&mut a.1, arrival, now + 13, &report, None).unwrap());
    assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
    assert_eq!((published, learned(&a, owner), learned(&a, sibling)), (Some(path::EstimateChange::Decreased), Some(1280), None));
    for id in ids {
        assert_eq!(a.0.binding(id).unwrap().snapshot.first_hop_mtu(), 1500);
    }
}

#[test]
fn discarded_history_of_one_link_leaves_the_other_links_ptb_attributable() {
    let cfg = config(4);
    let (local, remote): (SocketAddr, SocketAddr) = (LOCAL.parse().unwrap(), REMOTE.parse().unwrap());
    let mut a = (7250..)
        .step_by(20)
        .take(64)
        .map(|id| scoped_side(LOCAL, 2, id, &cfg, 2))
        .find(|a| a.0.ledger.discard_class(local, remote, Some(a.2[0].link())) != a.0.ledger.discard_class(local, remote, Some(a.2[1].link())))
        .expect("an identity separating the links' classes");
    let (kept, other) = (a.2[0], a.2[1]);
    let open = |a: &mut Peer, port: u16, zone| a.0.udp_open_scoped(&a.1, SocketAddr::new(local.ip(), port), Some(remote), Some(zone), UDP_OPTS).unwrap();
    let (mut now, mut sent) = (0, Vec::new());
    for port in core::iter::once(1000).chain(3000..3100) {
        if a.0.ledger.discards() != 0 {
            break;
        }
        now += 10;
        let flow = open(&mut a, port, other.link());
        let (link, frame) = udp_out(&mut a, now, flow, &[5; 1400]);
        assert_eq!(link, other.link());
        sent.push(frame);
        a.0.udp_close(flow).unwrap();
    }
    assert_eq!(a.0.ledger.discards(), 1);
    assert_eq!(a.0.ledger.correlate_in(now, &super::correlation::quoted_key(&sent[0]), Some(other.link())).matches, 0);
    now += 10;
    let flow = open(&mut a, 1000, kept.link());
    let (link, frame) = udp_out(&mut a, now, flow, &[5; 1400]);
    assert_eq!((link, &frame), (kept.link(), &sent[0]));
    let key = super::correlation::quoted_key(&frame);
    let corr = a.0.ledger.correlate_in(now, &key, Some(kept.link()));
    assert!(!corr.summarized && corr.owner.is_some());
    let owner = corr.owner.map(|r| r.evidence.owner);
    assert!(matches!(
        a.0.input_icmp(&mut a.1, kept, now + 1, &router_ptb(&frame, 1280), None),
        Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { owner: advised, published: Some(path::EstimateChange::Decreased), .. })) if advised == owner
    ));
    assert!(matches!(a.0.udp_event(flow).unwrap(), Some(UdpEvent::PacketTooBig { .. })));
    a.0.udp_close(flow).unwrap();
    now += 10;
    let again = open(&mut a, 1000, other.link());
    let (link, frame) = udp_out(&mut a, now, again, &[5; 1400]);
    assert_eq!(link, other.link());
    let key = super::correlation::quoted_key(&frame);
    let corr = a.0.ledger.correlate_in(now, &key, Some(other.link()));
    assert_eq!((corr.matches, corr.owner), (1, None));
    assert!(a.0.ledger.correlate_in(10 + a.0.ledger.limits().feedback_horizon, &key, Some(other.link())).owner.is_some());
}

#[test]
fn scoped_link_source_replacement_and_admin_fanout() {
    let cfg = config(4);
    // Removed and replaced link rejects stale ingress, feedback, egress, and opens.
    let (mut a, mut b, ids, now) = two_scoped_connections(&cfg, 7400);
    a.1.write(ids[0], &[3; 100]).unwrap();
    let (link, sent) = emit_on(&mut a, now + 10).unwrap();
    assert_eq!(link, a.2[0].link());
    let stale = a.2[0];
    let peer_id = b[0].1.scoped_connection_id(ScopedTuple::new(reverse(), Some(b[0].2[0].link())).unwrap()).unwrap();
    b[0].1.write(peer_id, &[4; 10]).unwrap();
    let (_, data) = emit_on(&mut b[0], now + 11).unwrap();
    a.0.remove_link(stale).unwrap();
    a.1.write(ids[0], &[6; 10]).unwrap();
    let (attempt, packet, _) = selected(&mut a.1, now + 11).unwrap();
    assert_eq!(packet.connection, Some(ids[0]));
    assert!(a.0.egress_context(&mut a.1, attempt).is_err());
    assert!(a.0.input_ip(&mut a.1, stale, now + 12, &data, RxPacketMetadata::default(), 0, None).is_err());
    assert!(a.0.input_icmp(&mut a.1, stale, now + 12, &router_ptb(&sent, 1280), None).is_err());
    let repl = add_scoped_link(&mut a.0, 1, 9, "fe80::1".parse().unwrap(), false);
    assert_ne!(repl.link(), stale.link());
    assert_eq!(
        a.0.input_icmp(&mut a.1, repl, now + 13, &router_ptb(&sent, 1280), None),
        Ok(IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated)))
    );
    let before = a.1.state(ids[0]);
    let _ = a.0.input_ip(&mut a.1, repl, now + 14, &data, RxPacketMetadata::default(), 0, None);
    assert_eq!(a.1.state(ids[0]), before);
    assert_eq!(a.1.scoped_connection_id(ScopedTuple::new(tuple(), Some(repl.link())).unwrap()), None);
    let stale_open = ScopedTuple::new(Tuple { local: "[fe80::1]:1001".parse().unwrap(), remote: REMOTE.parse().unwrap() }, Some(stale.link())).unwrap();
    assert!(a.1.connect_scoped_with_path_provider(now + 15, stale_open, options(&cfg, 0), &mut a.0).is_err());
    assert!(a.0.refresh(&mut a.1, ids[0]).is_err());
    assert_eq!(a.0.refresh(&mut a.1, ids[1]).unwrap().snapshot.key().link(), a.2[1].link());

    // Source withdrawal and re-registration on a live link isolates zones.
    let (mut a, mut b, ids, now) = two_scoped_connections(&cfg, 7450);
    let (kept, other) = (a.2[0], a.2[1]);
    let data: Vec<_> = b.iter_mut().map(|p| {
        let id = p.1.scoped_connection_id(ScopedTuple::new(reverse(), Some(p.2[0].link())).unwrap()).unwrap();
        p.1.write(id, &[4; 10]).unwrap();
        emit_on(p, now + 10).unwrap().1
    }).collect();
    let scoped_ip = |l: LinkId| ScopedAddress::new("fe80::1".parse().unwrap(), Some(l)).unwrap();
    let old = a.0.paths().local_source(scoped_ip(kept.link()), kept.link()).unwrap();
    assert_eq!(a.0.binding(ids[0]).unwrap().snapshot.key().source(), old);
    a.0.remove_source_owner(old, kept.link()).unwrap();
    assert_eq!(a.0.refresh(&mut a.1, ids[0]).map(|_| ()), Err(Error::Path(path::Error::SourceNotOwned)));
    assert!(a.0.input_ip(&mut a.1, kept, now + 11, &data[0], RxPacketMetadata::default(), 0, None).is_err());
    a.1.write(ids[0], &[6; 10]).unwrap();
    let (attempt, packet, _) = selected(&mut a.1, now + 12).unwrap();
    assert_eq!(packet.connection, Some(ids[0]));
    assert!(a.0.egress_context(&mut a.1, attempt).is_err());
    assert!(a.1.reject_unsubmitted(attempt).unwrap());
    let open = |a: &mut Peer, port: u16, t: u64| {
        let s = ScopedTuple::new(Tuple { local: SocketAddr::new("fe80::1".parse().unwrap(), port), remote: REMOTE.parse().unwrap() }, Some(kept.link())).unwrap();
        a.1.connect_scoped_with_path_provider(t, s, options(&cfg, 0), &mut a.0)
    };
    assert_eq!(open(&mut a, 1001, now + 13), Err(ManagedError::Provider(Error::Path(path::Error::SourceNotOwned))));
    assert_eq!(a.0.refresh(&mut a.1, ids[1]).unwrap().snapshot.key().link(), other.link());
    assert_eq!(a.0.input_ip(&mut a.1, other, now + 14, &data[1], RxPacketMetadata::default(), 0, None), Ok(ntcp::InputDisposition::Processed));
    let new = a.0.register_source(scoped_ip(kept.link()), kept.link()).unwrap();
    assert_ne!(new, old);
    let rebound = a.0.refresh(&mut a.1, ids[0]).unwrap();
    assert_eq!((rebound.snapshot.key().source(), rebound.snapshot.key().link()), (new, kept.link()));
    let id = open(&mut a, 1002, now + 15).unwrap();
    assert_eq!((a.0.binding(id).unwrap().snapshot.key().source(), a.0.binding(ids[1]).unwrap().snapshot.key().link()), (new, other.link()));

    // Admin downward estimate fans out immediately to only the targeted zone.
    let (mut a, _b, ids, now) = two_scoped_connections(&cfg, 7950);
    let budget = |a: &Peer, id| a.0.binding(id).unwrap().snapshot.ip_packet_budget();
    let before = ids.map(|id| a.1.transport_ceilings(id).unwrap().effective_mss);
    assert_eq!(budget(&a, ids[0]), Ok(1500));
    let cap = a.0.administration();
    let path = a.0.binding(ids[0]).unwrap().snapshot.path();
    let expected = a.0.admin_path(&cap, path).unwrap().generation;
    let cand = a.0.admin_validate(&cap, now, path::AdminChange {
        target: path::AdminTarget::Path(path),
        expected,
        policy: path::AdminPolicy { discovery_disabled: false, estimate: Some(1400) },
    }).unwrap();
    a.0.admin_apply(&cap, &mut a.1, cand).unwrap();
    assert!(!a.0.paths().is_dirty(a.0.binding(ids[0]).unwrap().client).unwrap());
    assert_eq!((budget(&a, ids[0]), a.1.transport_ceilings(ids[0]).unwrap().effective_mss), (Ok(1400), before[0] - 100));
    assert_eq!((budget(&a, ids[1]), a.1.transport_ceilings(ids[1]).unwrap().effective_mss), (Ok(1500), before[1]));
}

#[test]
fn scoped_fast_open_and_time_wait_isolate_links() {
    let cfg = config(6);
    let mut a = scoped_side(LOCAL, 2, 7500, &cfg, 0);
    a.1.enable_fast_open().unwrap();
    let mut b = peers(&cfg, 7510);
    for peer in &mut b {
        peer.1.enable_fast_open().unwrap();
        let l = peer.1.matching_scoped_listener(REMOTE.parse().unwrap(), Some(peer.2[0].link())).unwrap();
        peer.1.set_listener_fast_open(l, 4).unwrap();
    }
    let open = |a: &mut Peer, port: u16, idx: usize, now: u64| {
        let t = Tuple { local: SocketAddr::new("fe80::1".parse().unwrap(), port), remote: REMOTE.parse().unwrap() };
        a.1.connect_fast_open_scoped_with_path_provider(now, ScopedTuple::new(t, Some(a.2[idx].link())).unwrap(), &[9; 100], options(&cfg, 0), None, FastOpenClientPolicy::RequireCookie, &mut a.0).unwrap()
    };
    assert_eq!(open(&mut a, 1000, 0, 0).1, 0);
    let mut now = 0;
    pump_links(&mut a, &mut b, &mut now);
    assert_eq!((open(&mut a, 1001, 0, now + 10).1, open(&mut a, 1001, 1, now + 10).1), (100, 0));
    assert!(!a.1.has_fast_open_cookie(now + 10, "fe80::1".parse().unwrap(), "fe80::2".parse().unwrap()).unwrap());

    // TIME-WAIT reuse stays within its scoped identity and preserves timestamp offsets.
    let mut cfg = config(6);
    cfg.reuse_time_wait = true;
    let mut server = scoped_side(REMOTE, 2, 7600, &cfg, 0);
    let wildcard = server.1.listen("[::]:8080".parse().unwrap(), 4).unwrap();
    let client = |identity| {
        let mut c = scoped_side(LOCAL, 1, identity, &cfg, 0);
        c.1.connect_scoped_with_path_provider(0, ScopedTuple::new(tuple(), Some(c.2[0].link())).unwrap(), options(&cfg, 0), &mut c.0).unwrap();
        c
    };
    let zoned = |s: &Peer, i: usize| ScopedTuple::new(reverse(), Some(s.2[i].link())).unwrap();
    let offsets = |sent: &[(LinkId, u64, Vec<u8>)], link: LinkId| -> Vec<u32> {
        let ip = ip_meta(REMOTE.parse::<SocketAddr>().unwrap().ip(), LOCAL.parse::<SocketAddr>().unwrap().ip());
        sent.iter()
            .filter(|(l, ..)| *l == link)
            .map(|(_, t, f)| ntcp::wire::parse(ip, &f[40..]).unwrap().options.timestamps.unwrap().0.wrapping_sub((t / 1000) as u32))
            .collect()
    };
    let mut clients = vec![client(7610), scoped_side(LOCAL, 1, 7611, &cfg, 0)];
    let (mut now, mut sent) = (0, Vec::new());
    pump_recorded(&mut server, &mut clients, &mut now, &mut sent);
    let old = server.1.accept(wildcard).unwrap();
    let cid = clients[0].1.scoped_connection_id(ScopedTuple::new(tuple(), Some(clients[0].2[0].link())).unwrap()).unwrap();
    server.1.close(old).unwrap();
    pump_recorded(&mut server, &mut clients, &mut now, &mut sent);
    clients[0].1.close(cid).unwrap();
    pump_recorded(&mut server, &mut clients, &mut now, &mut sent);
    assert_eq!(server.1.state(old), Ok(State::TimeWait));
    let first = offsets(&sent, server.2[0].link());
    assert!(first.len() >= 3 && first.iter().all(|&o| o == first[0]));

    clients[1] = client(7612);
    sent.clear();
    pump_recorded(&mut server, &mut clients, &mut now, &mut sent);
    let beside = server.1.accept(wildcard).unwrap();
    let second = offsets(&sent, server.2[1].link());
    assert!(!second.is_empty() && second.iter().all(|&o| o == second[0]) && second[0] != first[0]);
    assert_eq!((server.1.retained_scoped_tuple(beside).unwrap(), server.1.state(old), server.1.scoped_connection_id(zoned(&server, 0))), (zoned(&server, 1), Ok(State::TimeWait), Some(old)));

    clients[0] = client(7610);
    now += 1_000_000;
    sent.clear();
    pump_recorded(&mut server, &mut clients, &mut now, &mut sent);
    let reused = server.1.accept(wildcard).unwrap();
    let third = offsets(&sent, server.2[0].link());
    assert!(!third.is_empty() && third.iter().all(|&o| o == first[0]) && reused != old);
    assert_eq!((server.1.scoped_connection_id(zoned(&server, 0)), server.1.scoped_connection_id(zoned(&server, 1))), (Some(reused), Some(beside)));
}

#[test]
fn stateless_resets_respect_arrival_zone_and_link_lifecycle() {
    let cfg = config(4);
    let make_syn = |id| {
        let mut c = scoped_side(LOCAL, 1, id, &cfg, 0);
        c.1.connect_scoped_with_path_provider(0, ScopedTuple::new(tuple(), Some(c.2[0].link())).unwrap(), options(&cfg, 0), &mut c.0).unwrap();
        emit_on(&mut c, 1).unwrap().1
    };
    let syn = make_syn(7700);
    let mut server = scoped_side(REMOTE, 2, 7710, &cfg, 0);
    for (idx, now) in [(1, 10), (0, 20)] {
        let arrival = server.2[idx];
        deliver(&mut server, arrival, now, &syn);
        let (attempt, pkt, _) = selected(&mut server.1, now + 1).unwrap();
        assert_eq!((pkt.connection, server.1.transmit_attempt_zone(attempt)), (None, Some(Some(arrival.link()))));
        server.1.reject_unsubmitted(attempt).unwrap();
        deliver(&mut server, arrival, now + 2, &syn);
        let (link, frame) = emit_on(&mut server, now + 3).unwrap();
        assert_eq!(link, arrival.link());
        assert_reset_for(&syn, &frame);
        assert!(emit_on(&mut server, now + 4).is_none());
    }
    assert_eq!(server.1.undeliverable_control_replies(), 0);

    // Queued reset dropped and counted once when link is replaced.
    let mut server = scoped_side(REMOTE, 2, 7810, &cfg, 0);
    let stale = server.2[1];
    deliver(&mut server, stale, 10, &syn);
    server.0.remove_link(stale).unwrap();
    let repl = add_scoped_link(&mut server.0, 2, 10, "fe80::2".parse().unwrap(), true);
    assert_ne!(repl.link(), stale.link());
    let (attempt, pkt, _) = selected(&mut server.1, 11).unwrap();
    assert_eq!((pkt.connection, server.1.transmit_attempt_zone(attempt)), (None, Some(Some(stale.link()))));
    for _ in 0..2 {
        assert_eq!(server.0.egress_context(&mut server.1, attempt).map(|c| c.link), Err(Error::Obsolete));
    }
    assert_eq!((server.1.undeliverable_control_replies(), server.1.oversized_control_replies()), (1, 0));
    assert!(server.1.reject_unsubmitted(attempt).unwrap());
    assert!(selected(&mut server.1, 12).is_none());
    server.0.collect(&server.1).unwrap();
    assert_eq!((server.0.lease_count(), server.1.undeliverable_control_replies()), (0, 1));
    deliver(&mut server, repl, 13, &syn);
    let (link, frame) = emit_on(&mut server, 14).unwrap();
    assert_eq!(link, repl.link());
    assert_reset_for(&syn, &frame);

    // Unscoped stateless reset carries zone None and matches unmanaged Endpoint bytes.
    let (local, remote) = addresses(true);
    let (mut a, mut b) = (managed(local, 7900, cfg.clone()), managed(remote, 7901, cfg.clone()));
    a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
    input(&mut b.0, &mut b.1, b.2, 2, &syn, 0);
    let (attempt, _, _) = selected(&mut b.1, 3).unwrap();
    assert_eq!(b.1.transmit_attempt_zone(attempt), Some(None));
    b.1.reject_unsubmitted(attempt).unwrap();
    input(&mut b.0, &mut b.1, b.2, 4, &syn, 0);
    let frame = emit(&mut b.0, &mut b.1, 5).unwrap();
    assert_reset_for(&syn, &frame);
    let mut raw = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
    raw.input(4, ip_meta(local.ip(), remote.ip()), &syn[40..]).unwrap();
    let mut tcp = [0; 256];
    let pkt = raw.poll_transmit(5, &mut tcp, 16).unwrap().packet.unwrap();
    assert_eq!((&frame[40..], b.1.undeliverable_control_replies()), (&tcp[..pkt.len], 0));
}

#[test]
fn scoped_udp_flows_ptb_and_link_replacement_isolate_links() {
    let cfg = config(4);
    let (local, remote): (SocketAddr, SocketAddr) = (LOCAL.parse().unwrap(), REMOTE.parse().unwrap());
    let mut a = scoped_side(LOCAL, 2, 8100, &cfg, 3);
    let zones = [a.2[0].link(), a.2[1].link()];
    assert_eq!(a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS), Err(Error::Endpoint(EndpointError::InvalidAddress)));
    let (global, peer_g) = addresses(true);
    assert_eq!(a.0.udp_open_scoped(&a.1, global, Some(peer_g), Some(zones[0]), UDP_OPTS), Err(Error::Endpoint(EndpointError::InvalidAddress)));
    let flows = zones.map(|z| a.0.udp_open_scoped(&a.1, local, Some(remote), Some(z), UDP_OPTS).unwrap());
    assert_ne!(flows[0], flows[1]);
    assert_eq!(a.0.udp_open_scoped(&a.1, local, Some(remote), Some(zones[0]), UDP_OPTS), Err(Error::Endpoint(EndpointError::AddressInUse)));

    let mut peers: Vec<_> = (0..2)
        .map(|i| {
            let mut p = scoped_side(REMOTE, 1, 8110 + i, &cfg, 1);
            let f = p.0.udp_open_scoped(&p.1, remote, Some(local), Some(p.2[0].link()), UDP_OPTS).unwrap();
            (p, f)
        })
        .collect();
    let mut buf = [0; 64];
    for (i, flow) in flows.into_iter().enumerate() {
        let fpath = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
        let key = a.0.paths().path_snapshot(fpath).unwrap().key();
        assert_eq!((key.link(), key.destination().zone()), (zones[i], Some(zones[i])));
        let (link, frame) = udp_out(&mut a, 10, flow, &[i as u8; 8]);
        assert_eq!(link, zones[i]);
        let (p, pf) = &mut peers[i];
        let pctx = p.2[0];
        deliver(p, pctx, 11, &frame);
        assert_eq!(p.0.udp_receive(*pf, &mut buf).unwrap(), Some((local, 8)));
        assert_eq!(&buf[..8], &[i as u8; 8]);
    }
    assert_ne!(a.0.udp_path_limits(&a.1, flows[0], None).unwrap().path, a.0.udp_path_limits(&a.1, flows[1], None).unwrap().path);
    for i in [1, 0] {
        let pf = peers[i].1;
        let (_, frame) = udp_out(&mut peers[i].0, 20, pf, b"same bytes");
        let arr = a.2[i];
        deliver(&mut a, arr, 21, &frame);
        assert_eq!(a.0.udp_receive(flows[1 - i], &mut buf).unwrap(), None);
        assert_eq!(a.0.udp_receive(flows[i], &mut buf).unwrap(), Some((remote, 10)));
    }
    // Unconnected link-local flow receives and answers only on its link.
    let (p, pf) = &mut peers[1];
    p.0.udp_close(*pf).unwrap();
    let svc: SocketAddr = "[fe80::1]:1001".parse().unwrap();
    let wc = a.0.udp_open_scoped(&a.1, svc, None, Some(zones[0]), UDP_OPTS).unwrap();
    let to_svc = p.0.udp_open_scoped(&p.1, remote, Some(svc), Some(p.2[0].link()), UDP_OPTS).unwrap();
    let (_, frame) = udp_out(p, 30, to_svc, b"other link");
    let (c0, c1) = (a.2[0], a.2[1]);
    deliver(&mut a, c1, 31, &frame);
    assert_eq!(a.0.udp_receive(wc, &mut buf).unwrap(), None);
    deliver(&mut a, c0, 32, &frame);
    assert_eq!(a.0.udp_receive(wc, &mut buf).unwrap(), Some((remote, 10)));
    let (mut pkt, mut sent_link) = (vec![0; 256], None);
    a.0.udp_send(&a.1, 33, wc, Some(remote), b"reply", &mut pkt, |e, _| { sent_link = Some(e.link); BackendOutcome::Submitted }).unwrap();
    assert_eq!(sent_link, Some(zones[0]));

    // PTB for link-local UDP lowers only the reporting link's flow.
    let frames = flows.map(|f| udp_out(&mut a, 40, f, &[7; 1400]).1);
    assert_eq!(frames[0], frames[1]);
    a.0.input_icmp(&mut a.1, a.2[0], 50, &router_ptb(&frames[0], 1280), None).unwrap();
    let learned = |a: &mut Peer, f| { let p = a.0.udp_path_limits(&a.1, f, None).unwrap().path; a.0.paths().path_snapshot(p).unwrap().learned_mtu() };
    assert_eq!((learned(&mut a, flows[0]), learned(&mut a, flows[1])), (Some(1280), None));
    assert_eq!(a.0.udp_event(flows[0]).unwrap(), Some(UdpEvent::PacketTooBig { remote, mtu: Some(1280), dropped_len: 1448 }));
    assert_eq!((a.0.udp_event(flows[1]).unwrap(), a.0.udp_path_limits(&a.1, flows[1], None).unwrap().max_payload), (None, 1500 - 48));
    assert_eq!(udp_out(&mut a, 60, flows[1], &[7; 1400]).0, zones[1]);

    // Flows on a removed/replaced link are refused; fresh opens bind to the replacement.
    let mut a = scoped_side(LOCAL, 2, 8300, &cfg, 2);
    let stale = a.2[1];
    let flow = a.0.udp_open_scoped(&a.1, local, None, Some(stale.link()), UDP_OPTS).unwrap();
    a.0.remove_link(stale).unwrap();
    let repl = add_scoped_link(&mut a.0, 2, 10, local.ip(), true);
    let mut pkt = vec![0; 256];
    assert!(a.0.udp_send(&a.1, 10, flow, Some(remote), b"x", &mut pkt, |_, _| panic!("stale flow submits nothing")).is_err());
    assert_eq!(a.0.udp_open_scoped(&a.1, local, Some(remote), Some(stale.link()), UDP_OPTS), Err(Error::Path(path::Error::SourceNotOwned)));
    let fresh = a.0.udp_open_scoped(&a.1, local, Some(remote), Some(repl.link()), UDP_OPTS).unwrap();
    assert_eq!(udp_out(&mut a, 11, fresh, b"x").0, repl.link());
}
