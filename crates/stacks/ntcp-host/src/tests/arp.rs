use super::common::{SECOND, Side, make_endpoint, nb_host, plain_v4_recv_caps, submit_ok, unscoped};
use super::*;
use alloc::boxed::Box;
use core::net::Ipv4Addr;
use ntcp_arp::{Arp, Operation};

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GW_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const GW: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);
const V4_LIM: NeighborLimits = NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 };

fn caps() -> ReceiveCapabilities { ReceiveCapabilities { ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false }, ..plain_v4_recv_caps() } }
fn arp_host(cfg: &EndpointConfig, ipv4: NeighborLimits) -> Host { nb_host(51, cfg, 1, NeighborLimits::default(), ipv4, false, IcmpOutputLimits::default()) }
fn side() -> Side {
    let (cfg, mut h) = (config(1), arp_host(&config(1), V4_LIM));
    let ctx = h.register_neighbor_port(InterfaceKey(1), 1500, caps(), NdPort::new(OWN)).unwrap();
    let link = ctx.link();
    assert_eq!((h.register_source(unscoped(IpAddr::V4(LOCAL)), link), h.add_neighbor_address(link, LOCAL)), (Err(Error::Unsupported), Ok(AddressState::Assigned)));
    for (p, l, nh) in [(Ipv4Addr::UNSPECIFIED, 0, path::NextHop::Gateway(unscoped(IpAddr::V4(GW)))), (Ipv4Addr::new(192, 0, 2, 0), 24, path::NextHop::OnLink)] {
        h.add_route(path::Route { destination: path::IpPrefix::new(IpAddr::V4(p), l).unwrap(), source: None, dscp: None, link, next_hop: nh, metric: 0 }).unwrap();
    }
    let mut ep = make_endpoint(cfg, 51, IpAddr::V4(LOCAL));
    h.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap(); (h, ep, ctx)
}
fn open_syn(s: &mut Side, remote: &str) -> (TransmitAttempt, EgressContext, Owner, Vec<u8>) {
    s.1.connect_with_path_provider(0, "192.0.2.1:1000".parse().unwrap(), remote.parse().unwrap(), options(&config(1), 0), &mut s.0).unwrap();
    let (att, pkt, frame) = selected(&mut s.1, 0).unwrap();
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    (att, ctx, Owner::Tcp(pkt.connection.unwrap()), frame)
}
fn arp_out(h: &mut Host, link: LinkId, now: u64) -> Option<([u8; 6], Arp, NeighborTicket)> {
    let mut out = [0; 64]; let tx = h.neighbor_output(link, now, &mut out).unwrap()?;
    assert_eq!((tx.ethertype, tx.len), (ntcp_ethernet::ETHERTYPE_ARP, ntcp_arp::ARP_LEN));
    Some((tx.destination, ntcp_arp::parse(&out[..tx.len]).unwrap(), tx.ticket))
}
fn body(arp: Arp) -> [u8; 28] { let mut out = [0; 28]; ntcp_arp::encode(&mut out, &arp).unwrap(); out }
fn req_for(own: Ipv4Addr) -> Arp { Arp { operation: Operation::Request, sender_mac: OWN, sender_ip: own, target_mac: [0; 6], target_ip: GW } }
fn gw_reply(mac: [u8; 6]) -> [u8; 28] { body(Arp { operation: Operation::Reply, sender_mac: mac, sender_ip: GW, target_mac: OWN, target_ip: LOCAL }) }

#[test]
fn arp_resolution_replies_and_failure() {
    let mut s = side(); let link = s.2.link();
    let (att, ctx, owner, frame) = open_syn(&mut s, "198.51.100.7:80");
    assert_eq!((s.0.resolve_neighbor(ctx, owner, 0), s.0.resolve_neighbor(ctx, owner, 0), s.0.neighbor_wake(), s.0.next_neighbor_deadline()), (Ok(NeighborHop::Held), Ok(NeighborHop::Held), None, Some(0)));
    let (dst, arp, tkt) = arp_out(&mut s.0, link, 0).unwrap();
    assert_eq!((dst, arp), (ntcp_ethernet::BROADCAST, req_for(LOCAL)));
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 0).unwrap();
    assert_eq!((arp_out(&mut s.0, link, 0).is_none(), s.0.next_neighbor_deadline(), s.0.arp_counters().requests_sent), (true, Some(SECOND), 1));
    s.0.receive_arp(s.2, SECOND / 2, &gw_reply(GW_MAC)).unwrap();
    assert_eq!((s.0.neighbor_wake(), s.0.neighbor_wake(), s.0.resolve_neighbor(ctx, owner, SECOND / 2)), (Some(NeighborWake::Retry { owner, attempt: att }), None, Ok(NeighborHop::Resolved(GW_MAC))));
    submit_ok(&mut s, SECOND / 2, att, &frame, 0);
    assert_eq!((s.0.ipv4_neighbor(link, GW), s.0.next_neighbor_deadline()), (Some((ArpState::Reachable, Some(GW_MAC))), Some(SECOND / 2 + 30 * SECOND)));

    let (mut s, peer, pmac) = (side(), Ipv4Addr::new(192, 0, 2, 9), [2, 0, 0, 0, 0, 9]);
    let link = s.2.link();
    let req = |target| Arp { operation: Operation::Request, sender_mac: pmac, sender_ip: peer, target_mac: [0; 6], target_ip: target };
    s.0.receive_arp(s.2, 0, &body(req(Ipv4Addr::new(192, 0, 2, 3)))).unwrap(); assert!(arp_out(&mut s.0, link, 0).is_none());
    let mut padded = [0; 46]; padded[..28].copy_from_slice(&body(req(LOCAL))); s.0.receive_arp(s.2, 0, &padded).unwrap();
    let (dst, arp, tkt) = arp_out(&mut s.0, link, 0).unwrap();
    assert_eq!((dst, arp), (pmac, Arp { operation: Operation::Reply, sender_mac: OWN, sender_ip: LOCAL, target_mac: pmac, target_ip: peer }));
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 0).unwrap();
    assert_eq!((arp_out(&mut s.0, link, 0).is_none(), s.0.arp_counters().replies_sent, s.0.ipv4_neighbor(link, peer), s.0.receive_arp(s.2, 0, &[0; 27])), (true, 1, Some((ArpState::Stale, Some(pmac))), Err(Error::Codec(ntcp_ip::Error::Truncated))));

    let mut s = side(); let link = s.2.link();
    let (att, ctx, owner, _) = open_syn(&mut s, "192.0.2.77:80");
    assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
    for sec in 0..3 {
        let now = sec * SECOND; s.0.service_neighbors(now);
        let (dst, arp, tkt) = arp_out(&mut s.0, link, now).unwrap();
        assert_eq!((dst, arp.target_ip), (ntcp_ethernet::BROADCAST, Ipv4Addr::new(192, 0, 2, 77)));
        s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, now).unwrap(); assert!(s.0.neighbor_wake().is_none());
    }
    assert_eq!(s.0.next_neighbor_deadline(), Some(3 * SECOND));
    s.0.service_neighbors(3 * SECOND - 1); assert!(s.0.neighbor_wake().is_none());
    s.0.service_neighbors(3 * SECOND);
    assert_eq!((s.0.neighbor_wake(), arp_out(&mut s.0, link, 3 * SECOND).is_none(), s.0.next_neighbor_deadline(), s.0.arp_counters().resolution_failures, s.0.arp_counters().requests_sent),
        (Some(NeighborWake::Unreachable { owner, attempt: att, advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable) }), true, None, 1, 3));
}

#[test]
fn keepalive_times_out_when_the_gateway_stops_answering_arp() {
    let outcomes = [(None, 9, 735), (Some(100 * SECOND), 2, 210)].map(|(timeout, probes, end)| {
        let mut s = side();
        let link = s.2.link();
        let remote = "198.51.100.7:80";
        let mut peer = managed(remote.parse().unwrap(), 52, config(1));
        peer.1.listen(remote.parse().unwrap(), 1).unwrap();
        let (syn, ctx, owner, frame) = open_syn(&mut s, remote);
        let Owner::Tcp(id) = owner else { unreachable!() };
        assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
        let ticket = arp_out(&mut s.0, link, 0).unwrap().2;
        s.0.complete_neighbor_output(ticket, BackendOutcome::Submitted, 0).unwrap();
        s.0.receive_arp(s.2, 1, &gw_reply(GW_MAC)).unwrap();
        assert_eq!(s.0.neighbor_wake(), Some(NeighborWake::Retry { owner, attempt: syn }));
        submit_ok(&mut s, 1, syn, &frame, 0);
        input(&mut peer.0, &mut peer.1, peer.2, 2, &frame, 0);
        let mut now = 2;
        pump(&mut s, &mut peer, &mut now);
        assert_eq!(s.1.state(id), Ok(State::Established));
        s.1.set_application_timeout(id, timeout).unwrap();
        s.1.set_keepalive(id, Some(ntcp::KeepaliveConfig {
            idle_us: 60 * SECOND, interval_us: 75 * SECOND, probes: 9, send_garbage: false,
        })).unwrap();
        let start = s.1.latest_clock();
        for n in 0..probes {
            let at = start + (60 + n * 75) * SECOND;
            assert_eq!(s.1.next_deadline(), Some(at));
            s.1.on_timeout(at, 16).unwrap();
            s.0.service_neighbors(at);
            let (attempt, _, frame) = selected(&mut s.1, at).unwrap();
            let ctx = s.0.egress_context(&mut s.1, attempt).unwrap();
            if n == 0 {
                assert_eq!(s.0.ipv4_neighbor(link, GW), Some((ArpState::Stale, Some(GW_MAC))));
                assert_eq!(s.0.resolve_neighbor(ctx, owner, at), Ok(NeighborHop::Resolved(GW_MAC)));
                submit_ok(&mut s, at, attempt, &frame, 0);
            } else {
                assert_eq!(s.0.resolve_neighbor(ctx, owner, at), Ok(NeighborHop::Held));
            }
            // Let unicast revalidation and then each fresh ARP lookup fail without a reply.
            while let Some(due) = s.0.next_neighbor_deadline() {
                s.0.service_neighbors(due);
                if let Some((_, _, ticket)) = arp_out(&mut s.0, link, due) {
                    s.0.complete_neighbor_output(ticket, BackendOutcome::Submitted, due).unwrap();
                }
                now = due;
            }
            assert_eq!(s.0.ipv4_neighbor(link, GW), None);
            if n != 0 {
                let Some(NeighborWake::Unreachable { attempt: held, owner: who, advice: Advice::NetworkError(error) }) = s.0.neighbor_wake() else { panic!("expected failed ARP lookup") };
                assert_eq!((held, who), (attempt, owner));
                assert!(s.1.discard_unsubmitted(now, held, Some(error), ntcp::DropReason::NeighFailed).unwrap());
            }
        }
        assert_eq!(s.1.drop_counts()[ntcp::DropReason::NeighFailed], probes - 1);
        assert_eq!(s.1.next_deadline(), Some(start + end * SECOND));
        s.1.on_timeout(start + end * SECOND, 16).unwrap();
        s.1.close_reason(id).unwrap()
    });
    assert_eq!(outcomes, [Some(ntcp::CloseReason::TimedOut); 2]);
}

#[derive(Default)]
struct Installed { link: Option<LinkId>, locals: Vec<Ipv4Addr>, received: Vec<Arp> }
impl Ipv4NeighborTable for Installed {
    fn has_link(&self, l: LinkId) -> bool { self.link == Some(l) }
    fn add_link(&mut self, l: LinkId, mac: [u8; 6], _: Option<&mut Entropy>) -> Result<(), Error> { assert_eq!(mac, OWN); self.link = Some(l); Ok(()) }
    fn remove_link(&mut self, _: LinkId) { self.link = None; }
    fn add_local(&mut self, _: LinkId, a: Ipv4Addr) -> Result<(), Error> { self.locals.push(a); Ok(()) }
    fn remove_local(&mut self, _: LinkId, a: Ipv4Addr) { self.locals.retain(|x| *x != a); }
    fn add_permanent(&mut self, _: LinkId, _: Ipv4Addr, _: [u8; 6], _: u64) -> Result<(), Error> { Err(Error::Capacity) }
    fn resolve(&mut self, _: LinkId, _: Ipv4Addr, _: u64, _: NeighborHold) -> Result<Option<[u8; 6]>, Error> { Ok(Some(GW_MAC)) }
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
    assert_eq!(arp_host(&cfg, NeighborLimits::default()).register_neighbor_port(InterfaceKey(1), 1500, caps(), NdPort::new(OWN)).map(|_| ()), Err(Error::Capacity));

    let mut h = nb_host(52, &cfg, 1, NeighborLimits { entries: 1, ..V4_LIM }, NeighborLimits::default(), false, IcmpOutputLimits::default());
    let ctx = h.register_neighbor_port(InterfaceKey(1), 1500, caps(), NdPort::new(OWN)).unwrap();
    assert_eq!((h.add_neighbor_address(ctx.link(), LOCAL), h.receive_arp(ctx, 0, &body(req_for(GW))), h.neighbor_output(ctx.link(), 0, &mut [0; 64]).unwrap().is_none()), (Err(Error::InvalidContext), Err(Error::Unsupported), true));

    let mut h = arp_host(&cfg, V4_LIM);
    let ctx = h.register_neighbor_port(InterfaceKey(1), 1500, caps(), NdPort::new(OWN)).unwrap(); let link = ctx.link();
    assert_eq!((h.add_neighbor_address(link, LOCAL), h.add_neighbor_address(link, LOCAL), h.add_static_neighbor(link, IpAddr::V6("fe80::1".parse().unwrap()), GW_MAC, 0), h.add_static_neighbor(link, IpAddr::V4(LOCAL), GW_MAC, 0)),
        (Ok(AddressState::Assigned), Err(Error::Path(path::Error::Duplicate)), Err(Error::Unsupported), Err(Error::Unsupported)));
    h.add_static_neighbor(link, IpAddr::V4(GW), GW_MAC, 0).unwrap();
    h.receive_arp(ctx, 0, &body(Arp { sender_mac: [2, 0, 0, 0, 0, 0x77], ..req_for(GW) })).unwrap();
    assert_eq!((h.ipv4_neighbor(link, GW), h.next_neighbor_deadline()), (Some((ArpState::Permanent, Some(GW_MAC))), None));

    let mut h = arp_host(&cfg, NeighborLimits::default());
    h.set_ipv4_neighbor_table(Box::new(Installed::default())).unwrap();
    let ctx = h.register_neighbor_port(InterfaceKey(1), 1500, caps(), NdPort::new(OWN)).unwrap(); let link = ctx.link();
    assert_eq!((h.add_neighbor_address(link, LOCAL), h.register_source(unscoped(IpAddr::V4(LOCAL)), link), h.add_static_neighbor(link, IpAddr::V4(GW), GW_MAC, 0)), (Ok(AddressState::Assigned), Err(Error::Unsupported), Err(Error::Capacity)));
    let req = req_for(Ipv4Addr::new(192, 0, 2, 9)); h.receive_arp(ctx, 0, &body(req)).unwrap();
    assert_eq!((h.next_neighbor_deadline(), h.arp_counters().requests_sent, arp_out(&mut h, link, 0).is_none()), (Some(7), 3, true));
    let tbl = (h.ipv4_neighbor_table_mut().unwrap() as &mut dyn core::any::Any).downcast_mut::<Installed>().unwrap();
    assert_eq!((tbl.locals.as_slice(), tbl.received.as_slice()), (&[LOCAL][..], &[req][..]));
    assert!(h.set_ipv4_neighbor_table(Box::new(Installed::default())) == Err(Error::InvalidContext) && side().0.ipv4_neighbor_table_mut().is_none());

    let mut s = side(); let link = s.2.link();
    s.0.add_static_neighbor(link, IpAddr::V4(GW), GW_MAC, 0).unwrap();
    assert_eq!(s.0.ipv4_neighbors.table().cached_resolution(link, GW, 0), None);
    let _ = s.0.ipv4_neighbors.next_deadline(); assert!(s.0.ipv4_neighbors.has_cached_deadline());
    let _ = s.0.ipv4_neighbors.table_mut(); assert!(!s.0.ipv4_neighbors.has_cached_deadline());
    let _ = s.0.ipv4_neighbors.next_deadline(); s.0.ipv4_neighbors.install(Box::new(Installed::default()));
    assert_eq!(s.0.ipv4_neighbors.table().cached_resolution(link, GW, 0), None);
    let _ = s.0.ipv4_neighbors.table_mut(); assert!(s.0.ipv4_neighbors.has_cached_deadline());
}

#[test]
fn a_connection_keeps_a_connected_next_hop_until_its_entry_changes() {
    const NEW: [u8; 6] = [2, 0, 0, 0, 0, 0xfd];
    const PERM: [u8; 6] = [2, 0, 0, 0, 0, 0xfc];
    let mut s = side(); let link = s.2.link();
    let (_, ctx, owner, _) = open_syn(&mut s, "198.51.100.7:80");
    assert_eq!(s.0.resolve_neighbor(ctx, owner, 0), Ok(NeighborHop::Held));
    let tkt = arp_out(&mut s.0, link, 0).unwrap().2; s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 0).unwrap();
    s.0.receive_arp(s.2, SECOND / 2, &gw_reply(GW_MAC)).unwrap();
    assert!(s.0.neighbor_wake().is_some() && s.0.neighbor_cached(ctx, owner).is_none());
    for now in [SECOND / 2, SECOND] { assert_eq!((s.0.resolve_neighbor(ctx, owner, now), s.0.neighbor_cached(ctx, owner)), (Ok(NeighborHop::Resolved(GW_MAC)), Some(GW_MAC))); }
    s.0.receive_arp(s.2, 2 * SECOND, &gw_reply(NEW)).unwrap();
    assert_eq!((s.0.neighbor_cached(ctx, owner), s.0.resolve_neighbor(ctx, owner, 2 * SECOND), s.0.ipv4_neighbor(link, GW), s.0.neighbor_cached(ctx, owner)), (None, Ok(NeighborHop::Resolved(NEW)), Some((ArpState::Delay, Some(NEW))), None));
    s.0.service_neighbors(7 * SECOND);
    let (dst, _, tkt) = arp_out(&mut s.0, link, 7 * SECOND).unwrap(); assert_eq!(dst, NEW);
    s.0.complete_neighbor_output(tkt, BackendOutcome::Submitted, 7 * SECOND).unwrap();
    s.0.receive_arp(s.2, 7 * SECOND, &gw_reply(NEW)).unwrap();
    assert_eq!((s.0.ipv4_neighbor(link, GW), s.0.resolve_neighbor(ctx, owner, 7 * SECOND), s.0.neighbor_cached(ctx, owner)), (Some((ArpState::Reachable, Some(NEW))), Ok(NeighborHop::Resolved(NEW)), Some(NEW)));
    let exp = s.0.next_neighbor_deadline().unwrap(); s.0.service_neighbors(exp);
    assert_eq!((s.0.neighbor_cached(ctx, owner), s.0.resolve_neighbor(ctx, owner, exp), s.0.ipv4_neighbor(link, GW)), (None, Ok(NeighborHop::Resolved(NEW)), Some((ArpState::Delay, Some(NEW)))));
    for mac in [PERM, GW_MAC] {
        s.0.add_static_neighbor(link, IpAddr::V4(GW), mac, exp).unwrap();
        assert_eq!((s.0.neighbor_cached(ctx, owner), s.0.resolve_neighbor(ctx, owner, exp), s.0.neighbor_cached(ctx, owner)), (None, Ok(NeighborHop::Resolved(mac)), Some(mac)));
    }
    s.0.remove_link(s.2).unwrap(); assert!(s.0.neighbor_cached(ctx, owner).is_none() && s.0.resolve_neighbor(ctx, owner, exp).is_err());
}
