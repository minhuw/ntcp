use super::common::{SECOND, Side, half_entropy, make_endpoint, unscoped};
use super::*;
use alloc::boxed::Box;
use core::net::Ipv4Addr;
use ntcp_arp::{Arp, Operation};

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GATEWAY_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

fn recv_caps() -> ReceiveCapabilities {
    ReceiveCapabilities {
        max_ip_packet: 1500,
        ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false },
        ipv6: Ipv6Receive::Disabled,
        gro: false,
    }
}

fn ipv4_limits() -> NeighborLimits {
    NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 }
}

fn arp_host(cfg: &EndpointConfig, ipv4: NeighborLimits) -> Host {
    let (paths, mut limits) = managed_limits(cfg, 1, 1, 1, 2, 0).unwrap();
    limits.ipv4_neighbors = ipv4;
    let mut host = Host::new(ContextId::new(51), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
    host.set_entropy(half_entropy());
    host
}

fn side() -> Side {
    let cfg = config(1);
    let mut host = arp_host(&cfg, ipv4_limits());
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), NdPort::new(OWN)).unwrap();
    let link = ctx.link();
    assert_eq!(host.register_source(unscoped(IpAddr::V4(LOCAL)), link), Err(Error::Unsupported));
    assert_eq!(host.add_neighbor_address(link, LOCAL), Ok(AddressState::Assigned));
    for (prefix, len, next_hop) in [
        (Ipv4Addr::UNSPECIFIED, 0, path::NextHop::Gateway(unscoped(IpAddr::V4(GATEWAY)))),
        (Ipv4Addr::new(192, 0, 2, 0), 24, path::NextHop::OnLink),
    ] {
        host.add_route(path::Route {
            destination: path::IpPrefix::new(IpAddr::V4(prefix), len).unwrap(),
            source: None, dscp: None, link, next_hop, metric: 0,
        }).unwrap();
    }
    let mut ep = make_endpoint(cfg, 51, IpAddr::V4(LOCAL));
    host.attach(&mut ep).unwrap();
    ep.enable_output_reservations_with_capacity(1).unwrap();
    (host, ep, ctx)
}

fn connect(s: &mut Side, remote: &str) -> ConnectionId {
    let cfg = config(1);
    s.1.connect_with_path_provider(0, "192.0.2.1:1000".parse().unwrap(), remote.parse().unwrap(), options(&cfg, 0), &mut s.0).unwrap()
}

fn arp_out(host: &mut Host, link: LinkId, now: u64) -> Option<([u8; 6], Arp, NeighborTicket)> {
    let mut out = [0; 64];
    let tx = host.neighbor_output(link, now, &mut out).unwrap()?;
    assert_eq!((tx.ethertype, tx.len), (ntcp_ethernet::ETHERTYPE_ARP, ntcp_arp::ARP_LEN));
    Some((tx.destination, ntcp_arp::parse(&out[..tx.len]).unwrap(), tx.ticket))
}

fn body(arp: Arp) -> [u8; 28] {
    let mut out = [0; 28];
    ntcp_arp::encode(&mut out, &arp).unwrap();
    out
}

fn request_for(own: Ipv4Addr) -> Arp {
    Arp { operation: Operation::Request, sender_mac: OWN, sender_ip: own, target_mac: [0; 6], target_ip: GATEWAY }
}

fn gw_reply(mac: [u8; 6]) -> [u8; 28] {
    body(Arp { operation: Operation::Reply, sender_mac: mac, sender_ip: GATEWAY, target_mac: OWN, target_ip: LOCAL })
}

#[test]
fn arp_resolution_replies_and_failure() {
    // Held SYN released by gateway reply.
    let mut s = side();
    let link = s.2.link();
    connect(&mut s, "198.51.100.7:80");
    let (attempt, pkt, frame) = selected(&mut s.1, 0).unwrap();
    let ctx = s.0.egress_context(&mut s.1, attempt).unwrap();
    let owner = Owner::Tcp(pkt.connection.unwrap());
    assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
    assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
    assert_eq!((s.0.neighbor_wake(), s.0.next_neighbor_deadline()), (None, Some(0)));
    let (dst, arp, tkt) = arp_out(&mut s.0, link, 0).unwrap();
    assert_eq!((dst, arp), (ntcp_ethernet::BROADCAST, request_for(LOCAL)));
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 0).unwrap();
    assert_eq!((arp_out(&mut s.0, link, 0).is_none(), s.0.next_neighbor_deadline(), s.0.arp_counters().requests_sent), (true, Some(SECOND), 1));
    s.0.receive_arp(s.2, SECOND / 2, &gw_reply(GATEWAY_MAC)).unwrap();
    assert_eq!((s.0.neighbor_wake(), s.0.neighbor_wake()), (Some(NeighborWake::Retry { owner, attempt }), None));
    assert_eq!(s.0.resolve_neighbor(ctx, owner, SECOND / 2), Ok(NeighborHop::Resolved(GATEWAY_MAC)));
    let stkt = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    assert!(s.0.submit(&mut s.1, SECOND / 2, stkt, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    assert_eq!((s.0.ipv4_neighbor(link, GATEWAY), s.0.next_neighbor_deadline()), (Some((ArpState::Reachable, Some(GATEWAY_MAC))), Some(SECOND / 2 + 30 * SECOND)));

    // Incoming ARP requests: only port address answered; padded accepted, truncated rejected.
    let mut s = side();
    let link = s.2.link();
    let (peer, peer_mac) = (Ipv4Addr::new(192, 0, 2, 9), [2, 0, 0, 0, 0, 9]);
    let req = |target| Arp { operation: Operation::Request, sender_mac: peer_mac, sender_ip: peer, target_mac: [0; 6], target_ip: target };
    s.0.receive_arp(s.2, 0, &body(req(Ipv4Addr::new(192, 0, 2, 3)))).unwrap();
    assert!(arp_out(&mut s.0, link, 0).is_none());
    let mut padded = [0; 46];
    padded[..28].copy_from_slice(&body(req(LOCAL)));
    s.0.receive_arp(s.2, 0, &padded).unwrap();
    let (dst, arp, tkt) = arp_out(&mut s.0, link, 0).unwrap();
    assert_eq!((dst, arp), (peer_mac, Arp { operation: Operation::Reply, sender_mac: OWN, sender_ip: LOCAL, target_mac: peer_mac, target_ip: peer }));
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 0).unwrap();
    assert_eq!((arp_out(&mut s.0, link, 0).is_none(), s.0.arp_counters().replies_sent, s.0.ipv4_neighbor(link, peer)), (true, 1, Some((ArpState::Stale, Some(peer_mac)))));
    assert_eq!(s.0.receive_arp(s.2, 0, &[0; 27]), Err(Error::Codec(ntcp_ip::Error::Truncated)));

    // Unanswered requests produce SoftUnreachable advice after 3 attempts.
    let mut s = side();
    let link = s.2.link();
    connect(&mut s, "192.0.2.77:80");
    let (attempt, pkt, _) = selected(&mut s.1, 0).unwrap();
    let ctx = s.0.egress_context(&mut s.1, attempt).unwrap();
    let owner = Owner::Tcp(pkt.connection.unwrap());
    assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
    for sec in 0..3 {
        let now = sec * SECOND;
        s.0.service_neighbors(now);
        let (dst, arp, tkt) = arp_out(&mut s.0, link, now).unwrap();
        assert_eq!((dst, arp.target_ip), (ntcp_ethernet::BROADCAST, Ipv4Addr::new(192, 0, 2, 77)));
        s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, now).unwrap();
        assert!(s.0.neighbor_wake().is_none());
    }
    assert_eq!(s.0.next_neighbor_deadline(), Some(3 * SECOND));
    s.0.service_neighbors(3 * SECOND - 1);
    assert!(s.0.neighbor_wake().is_none());
    s.0.service_neighbors(3 * SECOND);
    assert_eq!(s.0.neighbor_wake(), Some(NeighborWake::Unreachable { owner, attempt, advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable) }));
    assert_eq!((arp_out(&mut s.0, link, 3 * SECOND).is_none(), s.0.next_neighbor_deadline(), s.0.arp_counters().resolution_failures, s.0.arp_counters().requests_sent), (true, None, 1, 3));
}

#[derive(Default)]
struct Installed { link: Option<LinkId>, locals: Vec<Ipv4Addr>, received: Vec<Arp> }
impl Ipv4NeighborTable for Installed {
    fn has_link(&self, link: LinkId) -> bool { self.link == Some(link) }
    fn add_link(&mut self, link: LinkId, mac: [u8; 6], _: Option<&mut Entropy>) -> Result<(), Error> { assert_eq!(mac, OWN); self.link = Some(link); Ok(()) }
    fn remove_link(&mut self, _: LinkId) { self.link = None; }
    fn add_local(&mut self, _: LinkId, addr: Ipv4Addr) -> Result<(), Error> { self.locals.push(addr); Ok(()) }
    fn remove_local(&mut self, _: LinkId, addr: Ipv4Addr) { self.locals.retain(|a| *a != addr); }
    fn add_permanent(&mut self, _: LinkId, _: Ipv4Addr, _: [u8; 6], _: u64) -> Result<(), Error> { Err(Error::Capacity) }
    fn resolve(&mut self, _: LinkId, _: Ipv4Addr, _: u64, _: NeighborHold) -> Result<Option<[u8; 6]>, Error> { Ok(Some(GATEWAY_MAC)) }
    fn next_wake(&mut self, _: &dyn Fn(&NeighborHold) -> bool) -> Option<(NeighborHold, bool)> { None }
    fn receive(&mut self, _: LinkId, arp: &Arp, _: u64, _: Option<&mut Entropy>) -> Result<(), Error> { self.received.push(*arp); Ok(()) }
    fn output(&mut self, _: LinkId, _: u64, _: &mut [u8]) -> Result<Option<([u8; 6], usize, ntcp_arp::ControlToken)>, Error> { Ok(None) }
    fn complete(&mut self, _: ntcp_arp::ControlToken, _: ntcp_arp::ControlOutcome, _: u64) {}
    fn service(&mut self, _: u64, _: &mut dyn FnMut(LinkId, Ipv4Addr)) {}
    fn next_deadline(&self) -> Option<u64> { Some(7) }
    fn confirm(&mut self, _: LinkId, _: Ipv4Addr, _: u64, _: u64, _: Option<&mut Entropy>) -> Result<bool, Error> { Ok(false) }
    fn counters(&self) -> ArpCounters { ArpCounters { requests_sent: 3, ..ArpCounters::default() } }
}

#[test]
fn arp_storage_static_installed_table_and_deadline_cache() {
    let cfg = config(1);
    let mut host = arp_host(&cfg, NeighborLimits::default());
    assert_eq!(host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), NdPort::new(OWN)).map(|_| ()), Err(Error::Capacity));

    // ND storage without ARP storage still refuses IPv4 neighbor calls.
    let (paths, mut limits) = managed_limits(&cfg, 1, 1, 1, 2, 0).unwrap();
    limits.neighbors = NeighborLimits { entries: 1, ..ipv4_limits() };
    let mut host = Host::new(ContextId::new(52), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
    host.set_entropy(half_entropy());
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), NdPort::new(OWN)).unwrap();
    assert_eq!(host.add_neighbor_address(ctx.link(), LOCAL), Err(Error::InvalidContext));
    assert_eq!(host.receive_arp(ctx, 0, &body(request_for(GATEWAY))), Err(Error::Unsupported));
    assert!(host.neighbor_output(ctx.link(), 0, &mut [0; 64]).unwrap().is_none());

    // Duplicate local address and static neighbor handling.
    let mut host = arp_host(&cfg, ipv4_limits());
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), NdPort::new(OWN)).unwrap();
    let link = ctx.link();
    assert_eq!(host.add_neighbor_address(link, LOCAL), Ok(AddressState::Assigned));
    assert_eq!(host.add_neighbor_address(link, LOCAL), Err(Error::Path(path::Error::Duplicate)));
    assert_eq!(host.add_static_neighbor(link, IpAddr::V6("fe80::1".parse().unwrap()), GATEWAY_MAC, 0), Err(Error::Unsupported));
    assert_eq!(host.add_static_neighbor(link, IpAddr::V4(LOCAL), GATEWAY_MAC, 0), Err(Error::Unsupported));
    host.add_static_neighbor(link, IpAddr::V4(GATEWAY), GATEWAY_MAC, 0).unwrap();
    let mut spoof = request_for(GATEWAY);
    spoof.sender_mac = [2, 0, 0, 0, 0, 0x77];
    host.receive_arp(ctx, 0, &body(spoof)).unwrap();
    assert_eq!((host.ipv4_neighbor(link, GATEWAY), host.next_neighbor_deadline()), (Some((ArpState::Permanent, Some(GATEWAY_MAC))), None));

    // Installed custom table serves IPv4 calls without built-in ARP storage.
    let mut host = arp_host(&cfg, NeighborLimits::default());
    host.set_ipv4_neighbor_table(Box::new(Installed::default())).unwrap();
    let ctx = host.register_neighbor_port(InterfaceKey(1), 1500, recv_caps(), NdPort::new(OWN)).unwrap();
    let link = ctx.link();
    assert_eq!(host.add_neighbor_address(link, LOCAL), Ok(AddressState::Assigned));
    assert_eq!(host.register_source(unscoped(IpAddr::V4(LOCAL)), link), Err(Error::Unsupported));
    assert_eq!(host.add_static_neighbor(link, IpAddr::V4(GATEWAY), GATEWAY_MAC, 0), Err(Error::Capacity));
    let req = request_for(Ipv4Addr::new(192, 0, 2, 9));
    host.receive_arp(ctx, 0, &body(req)).unwrap();
    assert_eq!((host.next_neighbor_deadline(), host.arp_counters().requests_sent, arp_out(&mut host, link, 0).is_none()), (Some(7), 3, true));
    let tbl = (host.ipv4_neighbor_table_mut().unwrap() as &mut dyn core::any::Any).downcast_mut::<Installed>().unwrap();
    assert_eq!((tbl.locals.as_slice(), tbl.received.as_slice()), (&[LOCAL][..], &[req][..]));
    assert_eq!(host.set_ipv4_neighbor_table(Box::new(Installed::default())), Err(Error::InvalidContext));
    assert!(side().0.ipv4_neighbor_table_mut().is_none());

    // Default cached_resolution() returns None; table_mut() clears deadline cache only on own branch.
    let mut s = side();
    let link = s.2.link();
    s.0.add_static_neighbor(link, IpAddr::V4(GATEWAY), GATEWAY_MAC, 0).unwrap();
    assert_eq!(s.0.ipv4_neighbors.table().cached_resolution(link, GATEWAY, 0), None);
    let _ = s.0.ipv4_neighbors.next_deadline();
    assert!(s.0.ipv4_neighbors.has_cached_deadline());
    let _ = s.0.ipv4_neighbors.table_mut();
    assert!(!s.0.ipv4_neighbors.has_cached_deadline());
    let _ = s.0.ipv4_neighbors.next_deadline();
    assert!(s.0.ipv4_neighbors.has_cached_deadline());
    s.0.ipv4_neighbors.install(Box::new(Installed::default()));
    assert_eq!(s.0.ipv4_neighbors.table().cached_resolution(link, GATEWAY, 0), None);
    let _ = s.0.ipv4_neighbors.table_mut();
    assert!(s.0.ipv4_neighbors.has_cached_deadline());
}

#[test]
fn a_connection_keeps_a_connected_next_hop_until_its_entry_changes() {
    const NEW: [u8; 6] = [2, 0, 0, 0, 0, 0xfd];
    const PERMANENT: [u8; 6] = [2, 0, 0, 0, 0, 0xfc];
    let mut s = side();
    let link = s.2.link();
    connect(&mut s, "198.51.100.7:80");
    let (attempt, pkt, _) = selected(&mut s.1, 0).unwrap();
    let ctx = s.0.egress_context(&mut s.1, attempt).unwrap();
    let owner = Owner::Tcp(pkt.connection.unwrap());
    assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
    let (_, _, tkt) = arp_out(&mut s.0, link, 0).unwrap();
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 0).unwrap();
    s.0.receive_arp(s.2, SECOND / 2, &gw_reply(GATEWAY_MAC)).unwrap();
    assert!(s.0.neighbor_wake().is_some() && s.0.neighbor_cached(ctx, owner).is_none());
    for now in [SECOND / 2, SECOND] {
        assert_eq!(s.0.resolve_neighbor(ctx, owner, now), Ok(NeighborHop::Resolved(GATEWAY_MAC)));
        assert_eq!(s.0.neighbor_cached(ctx, owner), Some(GATEWAY_MAC));
    }
    s.0.receive_arp(s.2, 2 * SECOND, &gw_reply(NEW)).unwrap();
    assert_eq!((s.0.neighbor_cached(ctx, owner), s.0.resolve_neighbor(ctx, owner, 2 * SECOND)), (None, Ok(NeighborHop::Resolved(NEW))));
    assert_eq!((s.0.ipv4_neighbor(link, GATEWAY), s.0.neighbor_cached(ctx, owner)), (Some((ArpState::Delay, Some(NEW))), None));
    s.0.service_neighbors(7 * SECOND);
    let (dst, _, tkt) = arp_out(&mut s.0, link, 7 * SECOND).unwrap();
    assert_eq!(dst, NEW);
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 7 * SECOND).unwrap();
    s.0.receive_arp(s.2, 7 * SECOND, &gw_reply(NEW)).unwrap();
    assert_eq!((s.0.ipv4_neighbor(link, GATEWAY), s.0.resolve_neighbor(ctx, owner, 7 * SECOND), s.0.neighbor_cached(ctx, owner)), (Some((ArpState::Reachable, Some(NEW))), Ok(NeighborHop::Resolved(NEW)), Some(NEW)));
    let expiry = s.0.next_neighbor_deadline().unwrap();
    s.0.service_neighbors(expiry);
    assert_eq!((s.0.neighbor_cached(ctx, owner), s.0.resolve_neighbor(ctx, owner, expiry), s.0.ipv4_neighbor(link, GATEWAY)), (None, Ok(NeighborHop::Resolved(NEW)), Some((ArpState::Delay, Some(NEW)))));
    for mac in [PERMANENT, GATEWAY_MAC] {
        s.0.add_static_neighbor(link, IpAddr::V4(GATEWAY), mac, expiry).unwrap();
        assert_eq!((s.0.neighbor_cached(ctx, owner), s.0.resolve_neighbor(ctx, owner, expiry), s.0.neighbor_cached(ctx, owner)), (None, Ok(NeighborHop::Resolved(mac)), Some(mac)));
    }
    s.0.remove_link(s.2).unwrap();
    assert!(s.0.neighbor_cached(ctx, owner).is_none() && s.0.resolve_neighbor(ctx, owner, expiry).is_err());
}
