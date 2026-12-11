use super::common::{
    SECOND, Side, half_entropy, input_plain, ip_meta, make_endpoint, router_ptb, unscoped,
};
use super::*;
use core::net::Ipv6Addr;
use ntcp_icmp::{NeighborAdvertisement, NeighborSolicitation};

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 0xb];

fn own() -> Ipv6Addr { "fe80::1".parse().unwrap() }
fn peer() -> Ipv6Addr { "fe80::a".parse().unwrap() }
fn v6_of(a: SocketAddr) -> Ipv6Addr { let IpAddr::V6(v) = a.ip() else { panic!() }; v }
fn recv_caps() -> ReceiveCapabilities { ReceiveCapabilities { max_ip_packet: 1500, ipv4: Ipv4Receive::Disabled, ipv6: Ipv6Receive::Extensions, gro: false } }

fn nd_host_with(port: NdPort) -> (Host, LinkId) {
    let cfg = config(1);
    let (paths, mut lim) = managed_limits(&cfg, 1, 2, 2, 2, 0).unwrap();
    lim.neighbors = NeighborLimits { entries: 2, pending_packets: 2, addresses: 2, answers: 2 };
    let mut host = Host::new(ContextId::new(41), paths, lim, cfg.connection.timebase, [1; 16]).unwrap();
    assert_eq!(host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), port).map(|_| ()), Err(Error::Entropy));
    host.set_entropy(half_entropy());
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), port).unwrap();
    (host, ctx.link())
}
fn nd_host(dad: u8) -> (Host, LinkId) { nd_host_with(NdPort { dad_transmits: dad, ..NdPort::new(OWN) }) }

fn packet(src: Ipv6Addr, dst: Ipv6Addr, hl: u8, msg: &[u8], atomic: bool) -> Vec<u8> {
    let extra = if atomic { 8 } else { 0 };
    let mut out = vec![0; 40 + extra + msg.len()];
    out[40 + extra..].copy_from_slice(msg);
    if atomic {
        (out[0], out[6], out[7]) = (0x60, 44, hl);
        out[4..6].copy_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
        out[8..24].copy_from_slice(&src.octets());
        out[24..40].copy_from_slice(&dst.octets());
        out[40..48].copy_from_slice(&[58, 0, 0, 0, 0, 0, 0, 7]);
    } else {
        ntcp_ip6::encode_datagram(&mut out, ntcp_ip6::Header { ip: ip_meta(IpAddr::V6(src), IpAddr::V6(dst)), hop_limit: hl, dscp: 0, ecn: 0 }, 58, msg.len()).unwrap();
    }
    out
}

fn ns_frame(src: Ipv6Addr, target: Ipv6Addr, sll: Option<[u8; 6]>) -> Vec<u8> {
    let group = ntcp_ethernet::solicited_node(target);
    let mut m = [0; 32];
    let n = ntcp_icmp::encode_solicitation(ip_meta(IpAddr::V6(src), IpAddr::V6(group)), NeighborSolicitation { target, source_link_layer: sll }, &mut m).unwrap();
    packet(src, group, 255, &m[..n], false)
}

fn na_frame(src: Ipv6Addr, dst: Ipv6Addr, na: NeighborAdvertisement) -> Vec<u8> {
    let mut m = [0; 32];
    let n = ntcp_icmp::encode_advertisement(ip_meta(IpAddr::V6(src), IpAddr::V6(dst)), na, &mut m).unwrap();
    packet(src, dst, 255, &m[..n], false)
}

fn nd_input(host: &mut Host, link: LinkId, now: Instant, f: &[u8]) -> Result<bool, Error> {
    let ctx = host.ingress_context(link).unwrap();
    host.receive(ctx, now, f, false, &mut [0; 1500]).map(|r| matches!(r, Received::Neighbor))
}

fn nd_output(host: &mut Host, link: LinkId, now: Instant) -> Option<([u8; 6], IpMetadata, ntcp_icmp::NeighborMessage, NeighborTicket)> {
    let mut out = [0; 128];
    let tx = host.neighbor_output(link, now, &mut out).unwrap()?;
    assert_eq!(out[7], 255);
    let p = ntcp_ip6::parse(&out[..tx.len]).unwrap();
    Some((tx.destination, p.ip, ntcp_icmp::decode_neighbor(p.ip, 255, p.payload).unwrap(), tx.ticket))
}

fn owned(host: &Host, link: LinkId) -> bool {
    host.paths().local_source(ScopedAddress::new(IpAddr::V6(own()), Some(link)).unwrap(), link).is_ok()
}

fn on_link_side_with(cfg: &EndpointConfig, local: SocketAddr, out: IcmpOutputLimits) -> Side {
    let (paths, lim) = managed_limits(cfg, 1, 2, 2, 2, 0).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, out).unwrap();
    lim.neighbors = NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 };
    let mut host = Host::new(ContextId::new(43), paths, lim, cfg.connection.timebase, [1; 16]).unwrap();
    host.set_entropy(half_entropy());
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, ReceiveCapabilities { max_ip_packet: 65575, ..recv_caps() }, NdPort { dad_transmits: 0, ..NdPort::new(OWN) }).unwrap();
    host.add_neighbor_address(ctx.link(), v6_of(local)).unwrap();
    host.add_route(path::Route { destination: path::IpPrefix::new("2001:db8::".parse().unwrap(), 64).unwrap(), source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::OnLink, metric: 0 }).unwrap();
    let mut ep = make_endpoint(cfg.clone(), 43, local.ip());
    host.attach(&mut ep).unwrap();
    ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, ctx)
}

fn emit_resolved(a: &mut Side, now: u64, held: &mut Option<Vec<u8>>) -> Option<([u8; 6], Vec<u8>)> {
    let (att, pkt, frame) = match held.take() {
        Some(f) => {
            let Some(NeighborWake::Retry { attempt, .. }) = a.0.neighbor_wake() else { *held = Some(f); return None; };
            (attempt, a.1.transmit_attempt_packet(attempt).unwrap(), f)
        }
        None => selected(&mut a.1, now)?,
    };
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    let NeighborHop::Resolved(mac) = a.0.resolve_neighbor(ctx, Owner::Tcp(pkt.connection.unwrap()), now).unwrap() else {
        *held = Some(frame);
        return None;
    };
    let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    assert!(a.0.submit(&mut a.1, now, t, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    a.0.collect(&a.1).unwrap();
    Some((mac, frame))
}

fn resolving() -> (Side, ConnectionId, Option<Vec<u8>>, Ipv6Addr) {
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let mut a = on_link_side_with(&cfg, local, IcmpOutputLimits::default());
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut held = None;
    assert!(emit_resolved(&mut a, 1, &mut held).is_none());
    (a, id, held, v6_of(remote))
}

#[test]
fn dad_lifecycle_duplicates_unknown_spacing_and_loopback() {
    // DAD publishes only after final submitted probe; blocked/unknown probes never complete it.
    let (mut h, link) = nd_host(1);
    assert_eq!(h.register_source(ScopedAddress::new(IpAddr::V6(own()), Some(link)).unwrap(), link), Err(Error::Unsupported));
    assert_eq!((h.add_neighbor_address(link, own()), owned(&h, link)), (Ok(AddressState::Tentative), false));
    assert!(nd_output(&mut h, link, 10 * SECOND).is_none());
    h.neighbor_membership_ready(link, own(), 0).unwrap();
    assert!(nd_output(&mut h, link, SECOND / 2 - 1).is_none());
    let (mac, ip, msg, t) = nd_output(&mut h, link, SECOND / 2).unwrap();
    assert_eq!((mac, ip.source, msg), ([0x33, 0x33, 0xff, 0, 0, 1], IpAddr::V6(Ipv6Addr::UNSPECIFIED), ntcp_icmp::NeighborMessage::Solicitation(NeighborSolicitation { target: own(), source_link_layer: None })));
    h.complete_neighbor_output(t, BackendOutcome::WouldBlock, SECOND / 2).unwrap();
    assert_eq!(h.service_neighbors(10 * SECOND).assigned, 0);
    // Unknown spaces by RetransTimer but doesn't count.
    let (.., t) = nd_output(&mut h, link, SECOND).unwrap();
    h.complete_neighbor_output(t, BackendOutcome::Unknown, SECOND).unwrap();
    assert!(nd_output(&mut h, link, 2 * SECOND - 1).is_none() && h.service_neighbors(2 * SECOND).assigned == 0);
    let (.., t) = nd_output(&mut h, link, 2 * SECOND).unwrap();
    h.complete_neighbor_output(t, BackendOutcome::Submitted, 2 * SECOND).unwrap();
    assert_eq!((h.service_neighbors(3 * SECOND - 1).assigned, h.service_neighbors(3 * SECOND).assigned, owned(&h, link)), (0, 1, true));

    // Tentative addresses ignore resolution NS, fail on peer DAD probe or NA claim.
    let (mut h, link) = nd_host(1);
    h.add_neighbor_address(link, own()).unwrap();
    h.neighbor_membership_ready(link, own(), 0).unwrap();
    assert_eq!((nd_input(&mut h, link, 0, &ns_frame(peer(), own(), Some(PEER))), h.neighbor(link, peer())), (Ok(true), None));
    assert_eq!(nd_input(&mut h, link, 0, &ns_frame(Ipv6Addr::UNSPECIFIED, own(), None)), Ok(true));
    assert_eq!((h.neighbor_address_state(link, own()), h.service_neighbors(10 * SECOND).duplicates, h.service_neighbors(10 * SECOND).duplicates, owned(&h, link)), (Some(AddressState::Duplicate), 1, 0, false));

    let (mut h, link) = nd_host(1);
    h.add_neighbor_address(link, own()).unwrap();
    let claim = na_frame(peer(), ntcp_ethernet::IPV6_ALL_NODES, NeighborAdvertisement { router: false, solicited: false, override_: true, target: own(), target_link_layer: Some(PEER) });
    assert_eq!((nd_input(&mut h, link, 0, &claim), h.neighbor_address_state(link, own()), h.service_neighbors(0).duplicates), (Ok(true), Some(AddressState::Duplicate), 1));

    // Multicast loopback expects own Unknown DAD probe once, fails on second.
    let (mut h, link) = nd_host_with(NdPort { loops_back_multicast: true, ..NdPort::new(OWN) });
    h.add_neighbor_address(link, own()).unwrap();
    h.neighbor_membership_ready(link, own(), 0).unwrap();
    let (.., t) = nd_output(&mut h, link, SECOND / 2).unwrap();
    h.complete_neighbor_output(t, BackendOutcome::Unknown, SECOND / 2).unwrap();
    let probe = ns_frame(Ipv6Addr::UNSPECIFIED, own(), None);
    assert_eq!((nd_input(&mut h, link, SECOND / 2, &probe), h.neighbor_address_state(link, own())), (Ok(true), Some(AddressState::Tentative)));
    assert_eq!((nd_input(&mut h, link, SECOND / 2, &probe), h.neighbor_address_state(link, own())), (Ok(true), Some(AddressState::Duplicate)));
}

#[test]
fn assigned_answers_bounded_queue_and_validation() {
    let (mut h, link) = nd_host(0);
    assert_eq!(h.add_neighbor_address(link, own()), Ok(AddressState::Assigned));
    let group = ntcp_ethernet::solicited_node(own());
    let mut m = [0; 32];
    let n = ntcp_icmp::encode_solicitation(ip_meta(IpAddr::V6(peer()), IpAddr::V6(group)), NeighborSolicitation { target: own(), source_link_layer: Some(PEER) }, &mut m).unwrap();
    assert_eq!(nd_input(&mut h, link, 0, &packet(peer(), group, 254, &m[..n], false)), Err(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(nd_input(&mut h, link, 0, &packet(peer(), group, 255, &m[..n], true)), Err(Error::Codec(ntcp_ip::Error::FragmentationUnsupported)));
    assert_eq!(nd_input(&mut h, link, 0, &ns_frame(peer(), "fe80::77".parse().unwrap(), Some(PEER))), Err(Error::Path(path::Error::NoRoute)));
    assert_eq!(nd_input(&mut h, link, 0, &packet(peer(), group, 255, &m[..n], false)), Ok(true));
    assert_eq!(h.neighbor(link, peer()), Some((NeighborState::Stale, Some(PEER), false)));
    let (mac, ip, msg, t) = nd_output(&mut h, link, 0).unwrap();
    assert_eq!((mac, ip.destination, msg), (PEER, IpAddr::V6(peer()), ntcp_icmp::NeighborMessage::Advertisement(NeighborAdvertisement { router: false, solicited: true, override_: true, target: own(), target_link_layer: Some(OWN) })));
    h.complete_neighbor_output(t, BackendOutcome::Submitted, 0).unwrap();

    // Peer DAD probe for assigned address -> unsolicited all-nodes NA.
    assert_eq!(nd_input(&mut h, link, 0, &ns_frame(Ipv6Addr::UNSPECIFIED, own(), None)), Ok(true));
    let (mac, ip, msg, t) = nd_output(&mut h, link, 0).unwrap();
    assert_eq!((mac, ip.destination), ([0x33, 0x33, 0, 0, 0, 1], IpAddr::V6(ntcp_ethernet::IPV6_ALL_NODES)));
    assert!(matches!(msg, ntcp_icmp::NeighborMessage::Advertisement(NeighborAdvertisement { solicited: false, .. })));
    h.complete_neighbor_output(t, BackendOutcome::Submitted, 0).unwrap();

    // Bounded answer queue (2 slots): WouldBlock retries, Unknown/NotSubmitted drop slot.
    let sols: [Ipv6Addr; 3] = [peer(), "fe80::b".parse().unwrap(), "fe80::c".parse().unwrap()];
    for s in sols { assert_eq!(nd_input(&mut h, link, 0, &ns_frame(s, own(), Some(PEER))), Ok(true)); }
    let (_, ip, _, t) = nd_output(&mut h, link, 0).unwrap();
    assert_eq!(ip.destination, IpAddr::V6(sols[0]));
    h.complete_neighbor_output(t, BackendOutcome::WouldBlock, 0).unwrap();
    let (_, ip, _, t) = nd_output(&mut h, link, 0).unwrap();
    assert_eq!(ip.destination, IpAddr::V6(sols[0]));
    h.complete_neighbor_output(t, BackendOutcome::Unknown, 0).unwrap();
    let (_, ip, _, t) = nd_output(&mut h, link, 0).unwrap();
    assert_eq!(ip.destination, IpAddr::V6(sols[1]));
    h.complete_neighbor_output(t, BackendOutcome::NotSubmitted, 0).unwrap();
    assert!(nd_output(&mut h, link, 0).is_none());
    assert_eq!(nd_input(&mut h, link, 1, &ns_frame(sols[2], own(), Some(PEER))), Ok(true));
    let (mac, ip, _, _) = nd_output(&mut h, link, 1).unwrap();
    assert_eq!((mac, ip.destination), (PEER, IpAddr::V6(sols[2])));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-3
//= type=test
//= reason=No same-link bypass: PathService::select resolves an on-link route's next hop to the destination itself and keys, estimates and correlates that path exactly as a gateway path, so on-link destinations get the same shared estimate, Packet Too Big processing and PLPMTUD; the Host resolves the next hop by bounded host Neighbor Discovery (Host::resolve_neighbor holds output until an NS/NA exchange maps it), which changes no Path MTU state. Host test on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud: an on-link route is resolved by NS/NA before the SYN leaves and a downstream PTB correlated with a definitely submitted data segment lowers the path estimate to 1280 while the 1500 first-hop fact stays; core wire test ipv6_same_prefix_proxy_wire_path_does_not_bypass_downstream_ptb: 1500-to-1280 feedback, bounded repair and real receiver progress for a same-/64 peer. Namespace evidence (T19, AC-22; integration/rfc_host nd-proxy cases): the native runtime selects a destination inside its /64 through its on-link route, and a Linux router answers its Neighbor Solicitation for that destination, which lies behind it, as an NDP proxy (proxy_ndp with ip -6 neigh add proxy); no native segment precedes the solicited proxy NA and every segment carries the router's MAC with the destination's IPv6 address. After the router's downstream link falls from 1500 to 1280 its kernel-generated PTB (MTU 1280, valid checksum, Icmp6OutPktTooBigs rising by the PTBs captured) quotes a captured native packet larger than 1280, the dropped range is repaired in packets of at most 1280 octets, complete bidirectional hashed streams reach EOF with the native runtime as client and as server, the 1500-octet first-hop MTU stays, and existing and new sockets report 1280 through IPV6_MTU. The black-hole variant (the router's outgoing PTBs dropped by an owned nft rule) still delivers the stream through connection-local PLPMTUD fallback without a shared-estimate change, and the gateway variant shows the same PTB processing through an io.gateway route resolved by NS/NA.
//# Note that Path MTU Discovery must be performed even in cases where a node "thinks" a destination is attached to the same link as itself, as it might have a PMTU lower than the link MTU. In a situation such as when a neighboring router acts as proxy [ND] for some destination, the destination can appear to be directly connected, but it is in fact more than one hop away.
fn on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud() {
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let (mut a, mut b) = (on_link_side_with(&cfg, local, IcmpOutputLimits::default()), managed(remote, 44, cfg.clone()));
    let (link, target, own_addr) = (a.2.link(), v6_of(remote), v6_of(local));
    let listener = b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut held = None;
    assert!(emit_resolved(&mut a, 1, &mut held).is_none() && a.0.neighbor(link, target).map(|n| n.0) == Some(NeighborState::Incomplete));
    let (mac, ip, msg, t) = nd_output(&mut a.0, link, 1).unwrap();
    let group = ntcp_ethernet::solicited_node(target);
    assert_eq!((Some(mac), ip.source, ip.destination, msg), (ntcp_ethernet::ipv6_multicast_mac(group), local.ip(), IpAddr::V6(group), ntcp_icmp::NeighborMessage::Solicitation(NeighborSolicitation { target, source_link_layer: Some(OWN) })));
    a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 1).unwrap();
    assert!(emit_resolved(&mut a, 2, &mut held).is_none());
    assert_eq!(nd_input(&mut a.0, link, 3, &na_frame(target, own_addr, NeighborAdvertisement { router: false, solicited: true, override_: true, target, target_link_layer: Some(PEER) })), Ok(true));
    assert_eq!(a.0.neighbor(link, target), Some((NeighborState::Reachable, Some(PEER), false)));
    let (mut now, mut data) = (10, None);
    for _ in 0..64 {
        now += 10;
        let mut work = false;
        if let Some((m, f)) = emit_resolved(&mut a, now, &mut held) {
            assert_eq!(m, PEER);
            if f.len() > 1300 { data = Some(f); break; }
            input_plain(&mut b, now + 1, &f).unwrap();
            work = true;
        }
        if let Some(f) = emit(&mut b.0, &mut b.1, now + 2) { input_plain(&mut a, now + 3, &f).unwrap(); work = true; }
        if a.1.state(id) == Ok(State::Established) && data.is_none() && !work { a.1.write(id, &[7; 1400]).unwrap(); }
        else if !work { break; }
    }
    assert!(b.1.accept(listener).is_ok());
    let data = data.unwrap();
    assert!(matches!(a.0.input_icmp(&mut a.1, a.2, now, &router_ptb(&data, 1280), None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Tcp { report: TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. }), .. })));
    let snap = a.0.binding(id).unwrap().snapshot;
    assert_eq!((a.0.paths().path_snapshot(snap.path()).unwrap().learned_mtu(), snap.first_hop_mtu(), snap.key().next_hop()), (Some(1280), 1500, ResolvedNextHop::Address(unscoped(remote.ip()))));
    let later = now + 30 * SECOND;
    a.0.service_neighbors(later);
    assert_eq!(a.0.neighbor(link, target).map(|n| n.0), Some(NeighborState::Stale));
    input_plain(&mut b, later, &data).unwrap();
    let ack = emit(&mut b.0, &mut b.1, later + 1).unwrap();
    input_plain(&mut a, later + 2, &ack).unwrap();
    a.0.collect(&a.1).unwrap();
    assert_eq!(a.0.neighbor(link, target).map(|n| n.0), Some(NeighborState::Stale));
    a.1.write(id, &[8]).unwrap();
    assert_eq!((emit_resolved(&mut a, later + 3, &mut held).unwrap().0, a.0.neighbor(link, target).map(|n| n.0)), (PEER, Some(NeighborState::Reachable)));
}

#[test]
fn resolution_spacing_state_transitions_and_neighbor_cache_invalidation() {
    // Unknown solicitations spaced & counted; WouldBlock/NotSubmitted don't consume.
    let (mut a, id, _held, target) = resolving();
    let mut now = 1;
    for attempt in 0..3 {
        let (.., t) = nd_output(&mut a.0, a.2.link(), now).unwrap();
        if attempt == 1 {
            a.0.complete_neighbor_output(t, BackendOutcome::WouldBlock, now).unwrap();
            let (.., t) = nd_output(&mut a.0, a.2.link(), now).unwrap();
            a.0.complete_neighbor_output(t, BackendOutcome::NotSubmitted, now).unwrap();
            let (.., t) = nd_output(&mut a.0, a.2.link(), now).unwrap();
            a.0.complete_neighbor_output(t, BackendOutcome::Unknown, now).unwrap();
        } else { a.0.complete_neighbor_output(t, BackendOutcome::Unknown, now).unwrap(); }
        assert!(nd_output(&mut a.0, a.2.link(), now + SECOND - 1).is_none());
        now += SECOND;
    }
    a.0.service_neighbors(now);
    assert!(a.0.neighbor(a.2.link(), target).is_none());
    assert!(matches!(a.0.neighbor_wake(), Some(NeighborWake::Unreachable { owner: Owner::Tcp(o), advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable), .. }) if o == id));

    // NS SLLA creates/updates STALE; NA without TLLA leaves Incomplete; Override=0 vs 1.
    let (mut a, _id, mut held, target) = resolving();
    let (link, own_addr, all_nodes) = (a.2.link(), "2001:db8::1".parse::<Ipv6Addr>().unwrap(), ntcp_ethernet::IPV6_ALL_NODES);
    let na = |s, o, ll| NeighborAdvertisement { router: false, solicited: s, override_: o, target, target_link_layer: ll };
    assert_eq!((nd_input(&mut a.0, link, 2, &na_frame(target, own_addr, na(true, true, None))), emit_resolved(&mut a, 3, &mut held)), (Ok(true), None));
    assert_eq!(nd_input(&mut a.0, link, 4, &na_frame(target, own_addr, na(true, false, Some(PEER)))), Ok(true));
    assert_eq!(emit_resolved(&mut a, 5, &mut held).unwrap().0, PEER);
    assert_eq!(nd_input(&mut a.0, link, 6, &na_frame(target, all_nodes, na(false, false, Some(OTHER)))), Ok(true));
    assert_eq!(a.0.neighbor(link, target), Some((NeighborState::Stale, Some(PEER), false)));
    assert_eq!(nd_input(&mut a.0, link, 7, &na_frame(target, all_nodes, na(false, true, Some(OTHER)))), Ok(true));
    assert_eq!(a.0.neighbor(link, target), Some((NeighborState::Stale, Some(OTHER), false)));

    // Connection caches Reachable neighbor until overriding NA, expiry, or link removal.
    let (mut a, _id, mut held, target) = resolving();
    let link = a.2.link();
    nd_input(&mut a.0, link, 4, &na_frame(target, own_addr, na(true, true, Some(PEER)))).unwrap();
    assert_eq!(emit_resolved(&mut a, 5, &mut held).unwrap().0, PEER);
    let now = 2 * SECOND;
    a.1.on_timeout(now, 32).unwrap();
    let (att, pkt, _) = selected(&mut a.1, now).unwrap();
    let (ctx, owner) = (a.0.egress_context(&mut a.1, att).unwrap(), Owner::Tcp(pkt.connection.unwrap()));
    assert_eq!((a.0.neighbor_cached(ctx, owner), a.0.resolve_neighbor(ctx, owner, now)), (Some(PEER), Ok(NeighborHop::Resolved(PEER))));
    nd_input(&mut a.0, link, now, &na_frame(target, all_nodes, na(false, true, Some(OTHER)))).unwrap();
    assert_eq!((a.0.neighbor_cached(ctx, owner), a.0.resolve_neighbor(ctx, owner, now)), (None, Ok(NeighborHop::Resolved(OTHER))));
    nd_input(&mut a.0, link, now, &na_frame(target, own_addr, na(true, true, Some(OTHER)))).unwrap();
    assert_eq!((a.0.resolve_neighbor(ctx, owner, now), a.0.neighbor_cached(ctx, owner)), (Ok(NeighborHop::Resolved(OTHER)), Some(OTHER)));
    let exp = a.0.next_neighbor_deadline().unwrap();
    a.0.service_neighbors(exp);
    assert_eq!((a.0.neighbor(link, target).map(|n| n.0), a.0.neighbor_cached(ctx, owner)), (Some(NeighborState::Stale), None));
    a.0.remove_link(a.2).unwrap();
    assert!(a.0.neighbor_cached(ctx, owner).is_none() && a.0.resolve_neighbor(ctx, owner, exp).is_err());
}

#[test]
fn icmp_output_neighbor_resolution_and_progress_only_service_pass() {
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let out_lim = IcmpOutputLimits { messages: 2, message_bytes: 1280, hop_limit: 64 };
    let own_addr = v6_of(local);
    let echo_req = |src: Ipv6Addr, seq| {
        let mut m = [0; 16];
        let n = ntcp_icmp::encode_echo(ip_meta(IpAddr::V6(src), IpAddr::V6(own_addr)), ntcp_icmp::EchoKind::Request, 7, seq, &mut m, 8).unwrap();
        packet(src, own_addr, 64, &m[..n], false)
    };
    let icmp_drain = |a: &mut Side, t| {
        let mut sent = None;
        let _ = a.0.icmp_output(t, &mut vec![0; 4096], |e, b| { sent = Some((e.link_layer, ntcp_ip6::parse(b).unwrap().ip.destination)); BackendOutcome::Submitted });
        sent
    };

    // Unresolved peer held without blocking cached peer; NA releases held reply.
    let mut a = on_link_side_with(&cfg, local, out_lim);
    let (link, unres, cached): (LinkId, Ipv6Addr, Ipv6Addr) = (a.2.link(), "2001:db8::2".parse().unwrap(), "2001:db8::3".parse().unwrap());
    input_plain(&mut a, 1, &echo_req(unres, 1)).unwrap();
    nd_input(&mut a.0, link, 1, &ns_frame(cached, own_addr, Some(OTHER))).unwrap();
    let (.., t) = nd_output(&mut a.0, link, 1).unwrap();
    a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 1).unwrap();
    input_plain(&mut a, 1, &echo_req(cached, 2)).unwrap();
    assert_eq!((icmp_drain(&mut a, 2), a.0.neighbor(link, cached).map(|n| n.0), a.0.icmp_output_pending()), (Some((Some(OTHER), IpAddr::V6(cached))), Some(NeighborState::Delay), 1));
    assert_eq!(icmp_drain(&mut a, 3), None);
    let (.., t) = nd_output(&mut a.0, link, 3).unwrap();
    a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 3).unwrap();
    nd_input(&mut a.0, link, 4, &na_frame(unres, own_addr, NeighborAdvertisement { router: false, solicited: true, override_: true, target: unres, target_link_layer: Some(PEER) })).unwrap();
    assert_eq!((icmp_drain(&mut a, 5), a.0.icmp_output_pending(), a.0.icmp_output_counters().unsent), (Some((Some(PEER), IpAddr::V6(unres))), 0, 0));

    // Failed resolution discards held ICMP output and counts unsent.
    let mut a = on_link_side_with(&cfg, local, out_lim);
    let link = a.2.link();
    input_plain(&mut a, 1, &echo_req(unres, 1)).unwrap();
    assert_eq!(icmp_drain(&mut a, 1), None);
    let mut now = 1;
    for _ in 0..3 {
        let (.., t) = nd_output(&mut a.0, link, now).unwrap();
        a.0.complete_neighbor_output(t, BackendOutcome::Submitted, now).unwrap();
        now += SECOND;
        a.0.service_neighbors(now);
    }
    assert_eq!((a.0.neighbor(link, unres), a.0.icmp_output_pending(), a.0.icmp_output_counters().unsent), (None, 0, 1));

    // Progress-only service_changes publishes probe raise & confirms neighbor on next TX; idle pass is noop.
    let (mut a, mut b) = (on_link_side_with(&cfg, local, IcmpOutputLimits::default()), managed(remote, 45, cfg.clone()));
    let (link, target) = (a.2.link(), v6_of(remote));
    let listener = b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut held = None;
    assert!(emit_resolved(&mut a, 1, &mut held).is_none());
    let (.., t) = nd_output(&mut a.0, link, 1).unwrap();
    a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 1).unwrap();
    nd_input(&mut a.0, link, 2, &na_frame(target, own_addr, NeighborAdvertisement { router: false, solicited: true, override_: true, target, target_link_layer: Some(PEER) })).unwrap();
    let mut now = 10;
    for _ in 0..32 {
        now += 10;
        let mut work = false;
        if let Some((_, p)) = emit_resolved(&mut a, now, &mut held) { input_plain(&mut b, now + 1, &p).unwrap(); work = true; }
        if let Some(p) = emit(&mut b.0, &mut b.1, now + 2) { input_plain(&mut a, now + 3, &p).unwrap(); work = true; }
        if !work { break; }
    }
    assert!(b.1.accept(listener).is_ok());
    let path = a.0.binding(id).unwrap().snapshot.path();
    a.0.trusted_decrease(now, path, 1280).unwrap();
    a.0.service_changes(&mut a.1, now).unwrap();
    now = now.max(a.0.paths().path_snapshot(path).unwrap().retry_not_before()) + 601 * SECOND;
    a.0.service_neighbors(now);
    while a.1.next_deadline().is_some_and(|d| d <= now) { a.1.on_timeout(now, 32).unwrap(); }
    a.0.service_changes(&mut a.1, now).unwrap();
    a.1.write(id, &[9; 6000]).unwrap();
    let (_, probe) = emit_resolved(&mut a, now, &mut held).unwrap();
    input_plain(&mut b, now + 1, &probe).unwrap();
    let ack = emit(&mut b.0, &mut b.1, now + 2).unwrap();
    let p = ntcp_ip6::parse(&ack).unwrap();
    a.1.input_with_path_provider(now + 3, link, p.ip, p.traffic_class, ntcp::Ipv4Options::default(), p.payload, RxPacketMetadata::default(), 0, &mut a.0).unwrap();
    assert!(!a.0.output_changes_pending() && a.1.progress_pending());
    assert_eq!(a.0.service_changes(&mut a.1, now + 4).unwrap().raised, 1);
    assert!(a.0.paths().path_snapshot(path).unwrap().learned_mtu().unwrap() > 1280);
    let _ = a.0.service_changes(&mut a.1, now + 5).unwrap();
    assert_eq!(a.0.service_changes(&mut a.1, now + 6).unwrap(), ServiceReport::default());
    assert_eq!((emit_resolved(&mut a, now + 7, &mut held).unwrap().0, a.0.neighbor(link, target).map(|n| n.0)), (PEER, Some(NeighborState::Reachable)));
}
