use super::common::{
    SECOND, Side, echo_packet, half_entropy, icmp_in, input_plain, ip_meta, make_endpoint,
    na_frame, nb_host, nd_in, nd_out, nd_packet, nd_recv_caps, ns_frame, p_snap, path_of,
    raw_frag6, router_ptb, snap_of, submit_ok, svc, unscoped, v6_addr,
};
use super::*;
use core::net::Ipv6Addr;
use ntcp_icmp::{NeighborAdvertisement, NeighborSolicitation};

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 0xa];
const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 0xb];
const NLIM: NeighborLimits = NeighborLimits { entries: 2, pending_packets: 2, addresses: 2, answers: 2 };
fn own() -> Ipv6Addr { "fe80::1".parse().unwrap() }
fn peer() -> Ipv6Addr { "fe80::a".parse().unwrap() }

fn nd_host_with(port: NdPort) -> (Host, LinkId) {
    let cfg = config(1);
    let (p, mut l) = managed_limits(&cfg, 1, 2, 2, 2, 0).unwrap();
    l.neighbors = NLIM;
    let mut h = Host::new(ContextId::new(41), p, l, cfg.connection.timebase, [1; 16]).unwrap();
    assert_eq!(h.register_neighbor_port(InterfaceKey(1), 1500, nd_recv_caps(1500), port).map(|_| ()), Err(Error::Entropy));
    h.set_entropy(half_entropy());
    let link = h.register_neighbor_port(InterfaceKey(1), 1500, nd_recv_caps(1500), port).unwrap().link();
    (h, link)
}
fn on_link_side(cfg: &EndpointConfig, local: SocketAddr, out: IcmpOutputLimits) -> Side {
    let mut h = nb_host(43, cfg, 1, NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 }, NeighborLimits::default(), false, out);
    let ctx = h.register_neighbor_port(InterfaceKey(1), 1500, nd_recv_caps(65575), NdPort { dad_transmits: 0, ..NdPort::new(OWN) }).unwrap();
    h.add_neighbor_address(ctx.link(), v6_addr(local.ip())).unwrap();
    h.add_route(path::Route { destination: path::IpPrefix::new("2001:db8::".parse().unwrap(), 64).unwrap(), source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::OnLink, metric: 0 }).unwrap();
    let mut ep = make_endpoint(cfg.clone(), 43, local.ip());
    h.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap();
    (h, ep, ctx)
}
fn emit_res(a: &mut Side, now: u64, held: &mut Option<Vec<u8>>) -> Option<([u8; 6], Vec<u8>)> {
    let (att, pkt, frame) = match held.take() {
        Some(f) => { let Some(NeighborWake::Retry { attempt, .. }) = a.0.neighbor_wake() else { *held = Some(f); return None }; (attempt, a.1.transmit_attempt_packet(attempt).unwrap(), f) }
        None => selected(&mut a.1, now)?,
    };
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    let NeighborHop::Resolved(mac) = a.0.resolve_neighbor(ctx, Owner::Tcp(pkt.connection.unwrap()), now).unwrap() else { *held = Some(frame); return None };
    submit_ok(a, now, att, &frame, 0); a.0.collect(&a.1).unwrap(); Some((mac, frame))
}

//= https://www.rfc-editor.org/rfc/rfc6980#section-5
//= type=test
//# Nodes MUST NOT employ IPv6 fragmentation for sending any of the
//# following Neighbor Discovery and SEcure Neighbor Discovery messages:
//#
//# o Neighbor Solicitation
//# o Neighbor Advertisement
//# o Router Solicitation
//# o Router Advertisement
//# o Redirect
//# o Certification Path Solicitation
//= https://www.rfc-editor.org/rfc/rfc6980#section-5
//= type=test
//# Nodes MUST silently ignore the following Neighbor Discovery and SEcure
//# Neighbor Discovery messages if the packets carrying them include an IPv6
//# Fragmentation Header:
//#
//# o Neighbor Solicitation
//# o Neighbor Advertisement
//# o Router Solicitation
//# o Router Advertisement
//# o Redirect
//# o Certification Path Solicitation
//= https://www.rfc-editor.org/rfc/rfc4862#section-5.4
//= type=test
//# Duplicate Address Detection MUST be performed on all unicast addresses
//# prior to assigning them to an interface, regardless of whether they are
//# obtained through stateless autoconfiguration, DHCPv6, or manual
//# configuration, with the following exceptions:
//#
//# - An interface whose DupAddrDetectTransmits variable is set to zero does
//#   not perform Duplicate Address Detection.
//= https://www.rfc-editor.org/rfc/rfc4862#section-5.4.2
//= type=test
//# To check an address, a node sends DupAddrDetectTransmits Neighbor
//# Solicitations, each separated by RetransTimer milliseconds. The
//# solicitation's Target Address is set to the address being checked, the IP
//# source is set to the unspecified address, and the IP destination is set
//# to the solicited-node multicast address of the target address.
//= https://www.rfc-editor.org/rfc/rfc4862#section-5.4.3
//= type=test
//# In all cases, a node MUST NOT respond to a Neighbor Solicitation for a
//# tentative address. If the source address of the Neighbor Solicitation is
//# the unspecified address, the solicitation is from a node performing
//# Duplicate Address Detection. If the solicitation is from another node,
//# the tentative address is a duplicate and should not be used (by either
//# node).
#[test]
fn dad_answers_validation_and_resolution_cache() {
    let (mut h, link) = nd_host_with(NdPort { dad_transmits: 1, ..NdPort::new(OWN) });
    let owned = |h: &Host| h.paths().local_source(ScopedAddress::new(IpAddr::V6(own()), Some(link)).unwrap(), link).is_ok();
    assert_eq!((h.register_source(ScopedAddress::new(IpAddr::V6(own()), Some(link)).unwrap(), link), h.add_neighbor_address(link, own()), owned(&h)), (Err(Error::Unsupported), Ok(AddressState::Tentative), false));
    h.neighbor_membership_ready(link, own(), 0).unwrap();
    assert!(nd_out(&mut h, link, SECOND / 2 - 1).is_none());
    let (mac, ip, _, t) = nd_out(&mut h, link, SECOND / 2).unwrap();
    assert_eq!((mac, ip.source), ([0x33, 0x33, 0xff, 0, 0, 1], IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    h.complete_neighbor_output(t, BackendOutcome::WouldBlock, SECOND / 2).unwrap();
    let (.., t) = nd_out(&mut h, link, SECOND).unwrap(); h.complete_neighbor_output(t, BackendOutcome::Unknown, SECOND).unwrap();
    assert!(nd_out(&mut h, link, 2 * SECOND - 1).is_none() && h.service_neighbors(2 * SECOND).assigned == 0);
    let (.., t) = nd_out(&mut h, link, 2 * SECOND).unwrap(); h.complete_neighbor_output(t, BackendOutcome::Submitted, 2 * SECOND).unwrap();
    assert_eq!((h.service_neighbors(3 * SECOND - 1).assigned, h.service_neighbors(3 * SECOND).assigned, owned(&h)), (0, 1, true));

    let (mut h, link) = nd_host_with(NdPort { loops_back_multicast: true, ..NdPort::new(OWN) });
    h.add_neighbor_address(link, own()).unwrap(); h.neighbor_membership_ready(link, own(), 0).unwrap();
    let (.., t) = nd_out(&mut h, link, SECOND / 2).unwrap(); h.complete_neighbor_output(t, BackendOutcome::Unknown, SECOND / 2).unwrap();
    let probe = ns_frame(Ipv6Addr::UNSPECIFIED, own(), None);
    assert_eq!((nd_in(&mut h, link, SECOND / 2, &probe), h.neighbor_address_state(link, own()), nd_in(&mut h, link, SECOND / 2, &probe), h.neighbor_address_state(link, own()), h.service_neighbors(SECOND).duplicates), (Ok(true), Some(AddressState::Tentative), Ok(true), Some(AddressState::Duplicate), 1));

    // Assigned validation (HL!=255, atomic frag, unknown target), NA answers & bounded 2-slot queue.
    let (mut h, link) = nd_host_with(NdPort { dad_transmits: 0, ..NdPort::new(OWN) });
    assert_eq!(h.add_neighbor_address(link, own()), Ok(AddressState::Assigned));
    let (group, mut m) = (ntcp_ethernet::solicited_node(own()), [0; 32]);
    let n = ntcp_icmp::encode_solicitation(ip_meta(IpAddr::V6(peer()), IpAddr::V6(group)), NeighborSolicitation { target: own(), source_link_layer: Some(PEER) }, &mut m).unwrap();
    assert_eq!((nd_in(&mut h, link, 0, &nd_packet(peer(), group, 254, &m[..n])), nd_in(&mut h, link, 0, &raw_frag6(ip_meta(IpAddr::V6(peer()), IpAddr::V6(group)), 58, 7, 0, false, &m[..n])), nd_in(&mut h, link, 0, &ns_frame(peer(), "fe80::77".parse().unwrap(), Some(PEER))), nd_in(&mut h, link, 0, &nd_packet(peer(), group, 255, &m[..n]))),
        (Err(Error::Codec(ntcp_ip::Error::Invalid)), Err(Error::Codec(ntcp_ip::Error::FragmentationUnsupported)), Err(Error::Path(path::Error::NoRoute)), Ok(true)));
    let (mac, ip, msg, t) = nd_out(&mut h, link, 0).unwrap();
    assert_eq!((mac, ip.destination, msg), (PEER, IpAddr::V6(peer()), ntcp_icmp::NeighborMessage::Advertisement(NeighborAdvertisement { router: false, solicited: true, override_: true, target: own(), target_link_layer: Some(OWN) })));
    h.complete_neighbor_output(t, BackendOutcome::Submitted, 0).unwrap();
    for s in [peer(), "fe80::b".parse().unwrap(), "fe80::c".parse().unwrap()] { assert_eq!(nd_in(&mut h, link, 0, &ns_frame(s, own(), Some(PEER))), Ok(true)); }
    for out_k in [BackendOutcome::WouldBlock, BackendOutcome::Unknown, BackendOutcome::NotSubmitted] { let (.., t) = nd_out(&mut h, link, 0).unwrap(); h.complete_neighbor_output(t, out_k, 0).unwrap(); }
    assert!(nd_out(&mut h, link, 0).is_none());

    // Host resolution spacing, SoftUnreachable wake, and connection neighbor cache invalidation.
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let (mut a, target, own6) = (on_link_side(&cfg, local, IcmpOutputLimits::default()), v6_addr(remote.ip()), v6_addr(local.ip()));
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let (mut held, mut now) = (None, 1); assert!(emit_res(&mut a, 1, &mut held).is_none());
    for _ in 0..3 { let (.., t) = nd_out(&mut a.0, a.2.link(), now).unwrap(); a.0.complete_neighbor_output(t, BackendOutcome::Unknown, now).unwrap(); assert!(nd_out(&mut a.0, a.2.link(), now + SECOND - 1).is_none()); now += SECOND; }
    a.0.service_neighbors(now);
    assert!(matches!(a.0.neighbor_wake(), Some(NeighborWake::Unreachable { owner: Owner::Tcp(o), advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable), .. }) if o == id));

    let mut a = on_link_side(&cfg, local, IcmpOutputLimits::default());
    let link = a.2.link(); a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut held = None; assert!(emit_res(&mut a, 1, &mut held).is_none());
    let na = |s, o, ll| NeighborAdvertisement { router: false, solicited: s, override_: o, target, target_link_layer: ll };
    nd_in(&mut a.0, link, 4, &na_frame(target, own6, na(true, true, Some(PEER)))).unwrap();
    assert_eq!(emit_res(&mut a, 5, &mut held).unwrap().0, PEER);
    a.1.on_timeout(2 * SECOND, 32).unwrap();
    let (att, pkt, _) = selected(&mut a.1, 2 * SECOND).unwrap();
    let (ctx, owner) = (a.0.egress_context(&mut a.1, att).unwrap(), Owner::Tcp(pkt.connection.unwrap()));
    assert_eq!(a.0.neighbor_cached(ctx, owner), Some(PEER));
    nd_in(&mut a.0, link, 2 * SECOND, &na_frame(target, ntcp_ethernet::IPV6_ALL_NODES, na(false, true, Some(OTHER)))).unwrap();
    assert_eq!((a.0.neighbor_cached(ctx, owner), a.0.resolve_neighbor(ctx, owner, 2 * SECOND)), (None, Ok(NeighborHop::Resolved(OTHER))));
    nd_in(&mut a.0, link, 2 * SECOND, &na_frame(target, own6, na(true, true, Some(OTHER)))).unwrap();
    assert_eq!((a.0.resolve_neighbor(ctx, owner, 2 * SECOND), a.0.neighbor_cached(ctx, owner)), (Ok(NeighborHop::Resolved(OTHER)), Some(OTHER)));
    let exp = a.0.next_neighbor_deadline().unwrap(); a.0.service_neighbors(exp);
    assert_eq!(a.0.neighbor_cached(ctx, owner), None);
    a.0.remove_link(a.2).unwrap(); assert!(a.0.resolve_neighbor(ctx, owner, exp).is_err());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-3
//= type=test
//= reason=No same-link bypass: PathService::select resolves an on-link route's next hop to the destination itself and keys, estimates and correlates that path exactly as a gateway path, so on-link destinations get the same shared estimate, Packet Too Big processing and PLPMTUD; the Host resolves the next hop by bounded host Neighbor Discovery (Host::resolve_neighbor holds output until an NS/NA exchange maps it), which changes no Path MTU state. Host test on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud: an on-link route is resolved by NS/NA before the SYN leaves and a downstream PTB correlated with a definitely submitted data segment lowers the path estimate to 1280 while the 1500 first-hop fact stays; core wire test ipv6_same_prefix_proxy_wire_path_does_not_bypass_downstream_ptb: 1500-to-1280 feedback, bounded repair and real receiver progress for a same-/64 peer. Namespace evidence (T19, AC-22; integration/rfc_host nd-proxy cases): the native runtime selects a destination inside its /64 through its on-link route, and a Linux router answers its Neighbor Solicitation for that destination, which lies behind it, as an NDP proxy (proxy_ndp with ip -6 neigh add proxy); no native segment precedes the solicited proxy NA and every segment carries the router's MAC with the destination's IPv6 address. After the router's downstream link falls from 1500 to 1280 its kernel-generated PTB (MTU 1280, valid checksum, Icmp6OutPktTooBigs rising by the PTBs captured) quotes a captured native packet larger than 1280, the dropped range is repaired in packets of at most 1280 octets, complete bidirectional hashed streams reach EOF with the native runtime as client and as server, the 1500-octet first-hop MTU stays, and existing and new sockets report 1280 through IPV6_MTU. The black-hole variant (the router's outgoing PTBs dropped by an owned nft rule) still delivers the stream through connection-local PLPMTUD fallback without a shared-estimate change, and the gateway variant shows the same PTB processing through an io.gateway route resolved by NS/NA.
//# Note that Path MTU Discovery must be performed even in cases where a node "thinks" a destination is attached to the same link as itself, as it might have a PMTU lower than the link MTU. In a situation such as when a neighboring router acts as proxy [ND] for some destination, the destination can appear to be directly connected, but it is in fact more than one hop away.
//= https://www.rfc-editor.org/rfc/rfc4861#section-7.3.1
//= type=test
//# Positive confirmation can be gathered in two ways: hints from upper-layer
//# protocols that indicate a connection is making "forward progress", or
//# receipt of a Neighbor Advertisement message that is a response to a
//# Neighbor Solicitation message.
fn on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud() {
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let (target, own6) = (v6_addr(remote.ip()), v6_addr(local.ip()));
    let est = |id_b: u64, with_data: bool| {
        let (mut a, mut b) = (on_link_side(&cfg, local, IcmpOutputLimits::default()), managed(remote, id_b, cfg.clone()));
        let (link, l, mut held) = (a.2.link(), b.1.listen(remote, 1).unwrap(), None);
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        assert!(emit_res(&mut a, 1, &mut held).is_none() && a.0.neighbor(link, target).map(|n| n.0) == Some(NeighborState::Incomplete));
        let ((mac, ip, _, t), group) = (nd_out(&mut a.0, link, 1).unwrap(), ntcp_ethernet::solicited_node(target));
        assert_eq!((Some(mac), ip.source, ip.destination), (ntcp_ethernet::ipv6_multicast_mac(group), local.ip(), IpAddr::V6(group)));
        a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 1).unwrap();
        nd_in(&mut a.0, link, 3, &na_frame(target, own6, NeighborAdvertisement { router: false, solicited: true, override_: true, target, target_link_layer: Some(PEER) })).unwrap();
        let (mut now, mut data) = (10, None);
        for _ in 0..64 {
            now += 10; let mut work = false;
            if let Some((m, f)) = emit_res(&mut a, now, &mut held) { assert_eq!(m, PEER); if with_data && f.len() > 1300 { data = Some(f); break; } input_plain(&mut b, now + 1, &f).unwrap(); work = true; }
            if let Some(f) = emit(&mut b.0, &mut b.1, now + 2) { input_plain(&mut a, now + 3, &f).unwrap(); work = true; }
            if with_data && a.1.state(id) == Ok(State::Established) && data.is_none() && !work { a.1.write(id, &[7; 1400]).unwrap(); } else if !work { break; }
        }
        assert!(b.1.accept(l).is_ok()); (a, b, id, now + 4, held, data)
    };
    let (mut a, _b, id, now, _, data) = est(44, true);
    assert!(matches!(icmp_in(&mut a, now, &router_ptb(&data.unwrap(), 1280)), IcmpDispatch::Completed(IcmpOutcome::Tcp { report: TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. }), .. })));
    let snap = snap_of(&a, id);
    assert_eq!((p_snap(&a, snap.path()).learned_mtu(), snap.first_hop_mtu(), snap.key().next_hop()), (Some(1280), 1500, ResolvedNextHop::Address(unscoped(remote.ip()))));

    let (mut a, mut b, id, mut now, mut held, _) = est(45, false);
    let (link, path) = (a.2.link(), path_of(&a, id));
    a.0.trusted_decrease(now, path, 1280).unwrap(); svc(&mut a, now);
    now = now.max(p_snap(&a, path).retry_not_before()) + 601 * SECOND;
    a.0.service_neighbors(now); while a.1.next_deadline().is_some_and(|d| d <= now) { a.1.on_timeout(now, 32).unwrap(); } svc(&mut a, now);
    assert_eq!(a.0.neighbor(link, target).map(|n| n.0), Some(NeighborState::Stale));
    a.1.write(id, &[9; 6000]).unwrap();
    let (_, probe) = emit_res(&mut a, now + 1, &mut held).unwrap();
    input_plain(&mut b, now + 2, &probe).unwrap();
    let ack = emit(&mut b.0, &mut b.1, now + 3).unwrap();
    let p = ntcp_ip6::parse(&ack).unwrap();
    a.1.input_with_path_provider(now + 4, link, p.ip, p.traffic_class, ntcp::Ipv4Options::default(), p.payload, RxPacketMetadata::default(), 0, &mut a.0).unwrap();
    assert!(!a.0.output_changes_pending() && a.1.progress_pending() && svc(&mut a, now + 5).raised == 1 && p_snap(&a, path).learned_mtu().unwrap() > 1280);
    let _ = svc(&mut a, now + 6);
    assert_eq!((svc(&mut a, now + 7), emit_res(&mut a, now + 8, &mut held).unwrap().0, a.0.neighbor(link, target).map(|n| n.0)), (ServiceReport::default(), PEER, Some(NeighborState::Reachable)));
}

#[test]
fn icmp_output_neighbor_resolution_and_failure() {
    let ((cfg, (local, _)), out_lim) = ((config(2), addresses(true)), IcmpOutputLimits { messages: 2, message_bytes: 1280, hop_limit: 64 });
    let (own6, unres, cached): (Ipv6Addr, Ipv6Addr, Ipv6Addr) = (v6_addr(local.ip()), "2001:db8::2".parse().unwrap(), "2001:db8::3".parse().unwrap());
    let req = |src: Ipv6Addr, seq| echo_packet(ip_meta(IpAddr::V6(src), local.ip()), ntcp_icmp::EchoKind::Request, 7, seq, &[0; 8]);
    let drain = |a: &mut Side, t| { let mut s = None; let _ = a.0.icmp_output(t, &mut vec![0; 4096], |e, b| { s = Some((e.link_layer, ntcp_ip6::parse(b).unwrap().ip.destination)); BackendOutcome::Submitted }); s };

    let mut a = on_link_side(&cfg, local, out_lim);
    let link = a.2.link();
    input_plain(&mut a, 1, &req(unres, 1)).unwrap();
    nd_in(&mut a.0, link, 1, &ns_frame(cached, own6, Some(OTHER))).unwrap();
    let (.., t) = nd_out(&mut a.0, link, 1).unwrap(); a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 1).unwrap();
    input_plain(&mut a, 1, &req(cached, 2)).unwrap();
    assert_eq!((drain(&mut a, 2), a.0.icmp_output_pending(), drain(&mut a, 3)), (Some((Some(OTHER), IpAddr::V6(cached))), 1, None));
    let (.., t) = nd_out(&mut a.0, link, 3).unwrap(); a.0.complete_neighbor_output(t, BackendOutcome::Submitted, 3).unwrap();
    nd_in(&mut a.0, link, 4, &na_frame(unres, own6, NeighborAdvertisement { router: false, solicited: true, override_: true, target: unres, target_link_layer: Some(PEER) })).unwrap();
    assert_eq!((drain(&mut a, 5), a.0.icmp_output_pending(), a.0.icmp_output_counters().unsent), (Some((Some(PEER), IpAddr::V6(unres))), 0, 0));

    let mut a = on_link_side(&cfg, local, out_lim);
    let (link, mut now) = (a.2.link(), 1);
    input_plain(&mut a, 1, &req(unres, 1)).unwrap(); assert_eq!(drain(&mut a, 1), None);
    for _ in 0..3 { let (.., t) = nd_out(&mut a.0, link, now).unwrap(); a.0.complete_neighbor_output(t, BackendOutcome::Submitted, now).unwrap(); now += SECOND; a.0.service_neighbors(now); }
    assert_eq!((a.0.neighbor(link, unres), a.0.icmp_output_pending(), a.0.icmp_output_counters().unsent), (None, 0, 1));
}

//= https://www.rfc-editor.org/rfc/rfc4291#section-2.5.2
//= type=test
//# The address 0:0:0:0:0:0:0:0 is called the unspecified address. It must
//# never be assigned to any node. It indicates the absence of an address.
#[test]
fn unspecified_ipv6_address_cannot_be_assigned_to_host() {
    // Neighbor-enabled link: Host::add_neighbor_address rejects `::` with DAD off or on,
    // registering neither a neighbor address nor a local source, and emitting no DAD probe.
    for dad_transmits in [0, 1] {
        let (mut h, link) = nd_host_with(NdPort { dad_transmits, ..NdPort::new(OWN) });
        assert_eq!(
            h.add_neighbor_address(link, Ipv6Addr::UNSPECIFIED),
            Err(Error::Path(path::Error::InvalidArgument))
        );
        assert_eq!(h.neighbor_address_state(link, Ipv6Addr::UNSPECIFIED), None);
        assert!(h.paths().sources().next().is_none());
        assert!(nd_out(&mut h, link, SECOND).is_none());
    }

    // Non-neighbor link: ScopedAddress rejects `::` (unscoped and link-scoped), preventing
    // Host::register_source from ever assigning `::` to a node, while a unicast source succeeds.
    let cfg = config(1);
    let (p, l) = managed_limits(&cfg, 1, 2, 2, 2, 0).unwrap();
    let mut plain = Host::new(ContextId::new(42), p, l, cfg.connection.timebase, [2; 16]).unwrap();
    let link = plain
        .register_link(InterfaceKey(1), 1500, nd_recv_caps(1500), Forwarding::Forwarder(ForwarderId(1)))
        .unwrap()
        .link();
    assert_eq!(ScopedAddress::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), None), Err(path::Error::InvalidArgument));
    assert_eq!(ScopedAddress::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), Some(link)), Err(path::Error::InvalidArgument));
    plain.register_source(unscoped(IpAddr::V6("2001:db8::1".parse().unwrap())), link).unwrap();
    assert_eq!(plain.paths().sources().count(), 1);
    assert!(!crate::reassembly::admissible_source(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
}
