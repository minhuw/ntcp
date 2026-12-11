use super::common::{Side, input_plain, ip_header_len, make_endpoint, router_icmp, router_ptb, seal_ipv4, send_ok, tcp_report, unscoped};
use super::*;
use core::net::Ipv6Addr;
use ntcp::Event;

const UNCORRELATED: IcmpDispatch = IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated));
const OUT_OF_WINDOW: IcmpDispatch = IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow));

fn connected(v6: bool, cfg: &EndpointConfig, id: u64) -> (Side, Side, ConnectionId) {
    let (local, remote) = addresses(v6);
    let (mut a, mut b) = (managed(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()));
    b.1.listen(remote, 1).unwrap();
    let cid = a.1.connect_with_path_provider(0, local, remote, options(cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    (a, b, cid)
}

fn forged(frame: &[u8], mtu: u32, mutate: impl FnOnce(&mut Vec<u8>, usize)) -> Vec<u8> {
    let mut copy = frame.to_vec();
    mutate(&mut copy, ip_header_len(frame));
    seal_ipv4(&mut copy);
    router_ptb(&copy, mtu)
}

fn dispatch(s: &mut Side, now: u64, rep: &[u8]) -> IcmpDispatch {
    s.0.input_icmp(&mut s.1, s.2, now, rep, None).unwrap()
}

fn smaller(v6: bool) -> u32 { if v6 { 1280 } else { 1100 } }
fn learned(s: &Side, id: ConnectionId) -> Option<u32> { s.0.paths().path_snapshot(s.0.binding(id).unwrap().snapshot.path()).unwrap().learned_mtu() }
fn current_mtu(s: &Side, id: ConnectionId) -> u32 { s.1.path_mtu_info(id).unwrap().unwrap().current_mtu }
fn drain_events(ep: &mut Endpoint) -> Vec<Event> { std::iter::from_fn(|| ep.next_event()).collect() }

fn quote_key(frame: &[u8]) -> QuoteKey {
    let q = ntcp_icmp::decode_icmp(&router_ptb(frame, 1280)).unwrap().quoted;
    QuoteKey {
        source: q.ip.source,
        destination: q.ip.destination,
        header_len: u32::from(q.ip_header_len),
        packet_len: q.ip_packet_len,
        protocol: 6,
        transport: QuotedSelector::Tcp { source_port: q.source_port, destination_port: q.destination_port, sequence: q.sequence },
    }
}

#[test]
fn router_ptb_forgeries_deferral_unchanged_and_rebind() {
    for v6 in [false, true] {
        let cfg = config(2);
        let (local, remote) = addresses(v6);
        let mtu = smaller(v6);
        // Forgeries, out-of-window drops, protocol check, valid PTB, and in-window quotes.
        let (mut a, _b, id) = connected(v6, &cfg, 2000);
        a.1.write(id, &[1; 1400]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        assert_eq!(orig.len(), 1452 + if v6 { 20 } else { 0 });
        let rep = router_ptb(&orig, mtu);
        assert_ne!(ntcp_icmp::decode_icmp(&rep).unwrap().outer.source, remote.ip());
        let before = (current_mtu(&a, id), learned(&a, id));
        for f in [
            forged(&orig, mtu, |b, _| b[if v6 { 39 } else { 19 }] ^= 1),
            forged(&orig, mtu, |b, h| b[h + 1] ^= 1),
            forged(&orig, mtu, |b, h| b[h + 3] ^= 1),
        ] {
            assert_eq!(dispatch(&mut a, 101, &f), UNCORRELATED);
        }
        let drops = a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow];
        assert_eq!(dispatch(&mut a, 101, &forged(&orig, mtu, |b, h| b[h + 4] ^= 0x80)), OUT_OF_WINDOW);
        assert_eq!(a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow], drops + 1);
        let key = quote_key(&orig);
        assert!(a.0.tcp_quote(&a.1, &key, None).is_some() && a.0.tcp_quote(&a.1, &QuoteKey { protocol: 17, ..key }, None).is_none());
        let mut other = managed(local, 2100, cfg.clone());
        assert_eq!((dispatch(&mut other, 101, &rep), current_mtu(&a, id), learned(&a, id)), (UNCORRELATED, before.0, before.1));
        let (r, pub_) = tcp_report(dispatch(&mut a, 102, &rep));
        assert!(matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
        assert_eq!((pub_, current_mtu(&a, id), learned(&a, id)), (Some(path::EstimateChange::Decreased), mtu, Some(mtu)));
        for f in [
            forged(&orig, mtu, |b, _| { let at = if v6 { 4 } else { 2 }; let len = u16::from_be_bytes([b[at], b[at + 1]]) - 4; b[at..at + 2].copy_from_slice(&len.to_be_bytes()); }),
            forged(&orig, mtu, |b, h| { let seq = u32::from_be_bytes(b[h + 4..h + 8].try_into().unwrap()); b[h + 4..h + 8].copy_from_slice(&seq.wrapping_add(1).to_be_bytes()); }),
        ] {
            assert_ne!(tcp_report(dispatch(&mut a, 103, &f)).0, TcpReport::PacketTooBig(PmtuFeedback::Rejected));
        }
        assert!(send_ok(&mut a, 104).unwrap().len() <= mtu as usize);

        // Deferred TCP report (below proven delivery) does not publish to shared cache.
        let (mut a, mut b, id) = connected(v6, &cfg, 2010);
        a.1.write(id, &[2; 1400]).unwrap();
        let delivered = send_ok(&mut a, 100).unwrap();
        input(&mut b.0, &mut b.1, b.2, 101, &delivered, 0);
        let ack = emit(&mut b.0, &mut b.1, 102).unwrap();
        input(&mut a.0, &mut a.1, a.2, 103, &ack, 0);
        a.1.write(id, &[3; 1400]).unwrap();
        let out = send_ok(&mut a, 104).unwrap();
        let before = current_mtu(&a, id);
        assert_eq!(tcp_report(dispatch(&mut a, 105, &router_ptb(&out, mtu))), (TcpReport::PacketTooBig(PmtuFeedback::Deferred), None));
        assert_eq!((learned(&a, id), current_mtu(&a, id)), (None, before));
        a.0.refresh(&mut a.1, id).unwrap();
        assert_eq!(current_mtu(&a, id), before);

        // Unchanged estimate drop advice restarts hold without side effects; impossible rejected.
        let (mut a, _b, id) = connected(v6, &cfg, 2020);
        a.1.write(id, &[4; 1400]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        assert!(matches!(tcp_report(dispatch(&mut a, 101, &router_ptb(&orig, mtu))).0, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
        let mut now = 102;
        while send_ok(&mut a, now).is_some() { now += 1; }
        drain_events(&mut a.1);
        let snap = a.0.binding(id).unwrap().snapshot;
        let before = (a.1.path_mtu_info(id).unwrap(), a.1.next_deadline(), a.1.send_progress(id).unwrap());
        let units = cfg.connection.timebase.units_per_second;
        for cand in [mtu, mtu + 50] {
            now += 1;
            assert_eq!(tcp_report(dispatch(&mut a, now, &router_ptb(&orig, cand))), (TcpReport::PacketTooBig(PmtuFeedback::Unchanged), Some(path::EstimateChange::Unchanged)));
            let sh = a.0.paths().path_snapshot(snap.path()).unwrap();
            assert_eq!((sh.learned_mtu(), sh.negative_revision(), sh.retry_not_before()), (snap.learned_mtu(), snap.negative_revision(), now + 600 * units));
        }
        let mut impossible = vec![orig.len() as u32];
        if v6 { impossible.push(1279); }
        for cand in impossible {
            assert_eq!(tcp_report(dispatch(&mut a, now, &router_ptb(&orig, cand))).0, TcpReport::PacketTooBig(PmtuFeedback::Rejected));
        }
        assert_eq!((a.1.path_mtu_info(id).unwrap(), a.1.next_deadline(), a.1.send_progress(id).unwrap()), before);
        assert!(selected(&mut a.1, now).is_none() && drain_events(&mut a.1).is_empty());

        // PTB after path change applies to current path, never old path.
        let (mut a, _b, id) = connected(v6, &cfg, 2030);
        a.1.write(id, &[5; 1400]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        let old = a.0.binding(id).unwrap().snapshot.path();
        a.0.rebind_dscp(&mut a.1, id, 8).unwrap();
        assert_ne!(a.0.binding(id).unwrap().snapshot.path(), old);
        let (r, pub_) = tcp_report(dispatch(&mut a, 101, &router_ptb(&orig, mtu)));
        assert!(matches!(r, TcpReport::PacketTooBig(_)) && r != TcpReport::PacketTooBig(PmtuFeedback::Rejected));
        assert_eq!((pub_, learned(&a, id)), (Some(path::EstimateChange::Decreased), Some(mtu)));
        a.0.refresh(&mut a.1, id).unwrap();
        assert!(current_mtu(&a, id) <= mtu);
        if let Ok(s) = a.0.paths().path_snapshot(old) { assert_eq!(s.learned_mtu(), None); }
    }
}

#[test]
fn correlated_errors_source_quench_and_reserved_replay() {
    for v6 in [false, true] {
        let cfg = config(2);
        let (local, remote) = addresses(v6);
        let mtu = smaller(v6);
        // Soft unreachable, out-of-window discard, and IPv4 Source Quench discard.
        let (mut a, _b, id) = connected(v6, &cfg, 2040);
        a.1.write(id, &[6; 500]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        drain_events(&mut a.1);
        let unreach = if v6 { (1, 0) } else { (3, 1) };
        let mut wrong = orig.clone();
        let wh = ip_header_len(&wrong);
        wrong[wh + 4] ^= 0x80;
        seal_ipv4(&mut wrong);
        assert_eq!(dispatch(&mut a, 101, &router_icmp(&wrong, unreach, 0)), OUT_OF_WINDOW);
        assert!(drain_events(&mut a.1).is_empty());
        assert_eq!(tcp_report(dispatch(&mut a, 102, &router_icmp(&orig, unreach, 0))), (TcpReport::NetworkError { error: NetworkError::SoftUnreachable, accepted: true }, None));
        assert!(drain_events(&mut a.1).iter().any(|e| matches!(e, Event::Connection(c, ev) if *c == id && ev.network_error == Some(NetworkError::SoftUnreachable))));
        assert_eq!(a.1.state(id).unwrap(), State::Established);
        if !v6 {
            let quench = router_icmp(&orig, (4, 0), 0);
            assert_eq!(dispatch(&mut a, 103, &quench), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::SourceQuench)));
            assert_eq!(input_plain(&mut a, 103, &quench), Ok(ntcp::InputDisposition::Dropped));
            assert!(drain_events(&mut a.1).is_empty());
        }

        // Reserved owner defers; replay applies after submission, and becomes stale after release.
        let (mut a, _b, id) = connected(v6, &cfg, 2050);
        a.1.write(id, &[7; 2800]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        let (held, _, frame) = selected(&mut a.1, 101).unwrap();
        assert!(a.1.is_output_reserved(id));
        let rep = router_ptb(&orig, mtu);
        let before = (current_mtu(&a, id), learned(&a, id));
        let IcmpDispatch::Deferred(def) = dispatch(&mut a, 102, &rep) else { panic!("defer") };
        assert_eq!((def.owner(), def.context()), (id, a.2));
        assert_eq!(input_plain(&mut a, 102, &rep), Err(Error::Endpoint(EndpointError::OutputReserved)));
        assert_eq!((current_mtu(&a, id), learned(&a, id)), before);
        assert!(matches!(a.0.replay_icmp(&mut a.1, def, 103).unwrap(), IcmpDispatch::Deferred(_)));
        let ctx = a.0.egress_context(&mut a.1, held).unwrap();
        let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert!(a.0.submit(&mut a.1, 103, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
        assert!(!a.1.is_output_reserved(id));
        let (r, pub_) = tcp_report(a.0.replay_icmp(&mut a.1, def, 104).unwrap());
        assert!(matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, learned(&a, id)) == (Some(path::EstimateChange::Decreased), Some(mtu)));
        a.1.abort(id).unwrap();
        a.1.release(id).unwrap();
        assert_eq!(a.0.replay_icmp(&mut a.1, def, 105).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Stale)));
        a.0.collect(&a.1).unwrap();
        assert_eq!(dispatch(&mut a, 106, &rep), UNCORRELATED);

        // Deferred report never applies to a later connection reusing the same slot.
        let (mut a, _b, id) = connected(v6, &cfg, 2060);
        a.1.write(id, &[7; 2800]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        let (held, _, frame) = selected(&mut a.1, 101).unwrap();
        let IcmpDispatch::Deferred(def) = dispatch(&mut a, 102, &router_ptb(&orig, mtu)) else { panic!("defer") };
        let ctx = a.0.egress_context(&mut a.1, held).unwrap();
        let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        a.0.submit(&mut a.1, 103, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap();
        a.1.abort(id).unwrap();
        a.1.release(id).unwrap();
        a.0.collect(&a.1).unwrap();
        while send_ok(&mut a, 104).is_some() {}
        let other = a.1.connect_with_path_provider(104, SocketAddr::new(local.ip(), local.port() + 1), remote, options(&cfg, 0), &mut a.0).unwrap();
        assert_ne!(other, id);
        let syn = send_ok(&mut a, 104).unwrap();
        drain_events(&mut a.1);
        let before = (current_mtu(&a, other), learned(&a, other));
        assert_eq!(a.0.replay_icmp(&mut a.1, def, 105).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Stale)));
        assert_eq!((a.1.state(other).unwrap(), current_mtu(&a, other), learned(&a, other)), (State::SynSent, before.0, before.1));
        assert!(drain_events(&mut a.1).is_empty() && selected(&mut a.1, 105).is_none());
        let port_unreach = if v6 { (1, 4) } else { (3, 3) };
        assert!(matches!(dispatch(&mut a, 106, &router_icmp(&syn, port_unreach, 0)), IcmpDispatch::Completed(IcmpOutcome::Tcp { owner, .. }) if owner == other));
    }
}

#[test]
fn asymmetric_arrival_admits_unscoped_errors_only() {
    for v6 in [false, true] {
        let cfg = config(2);
        let (local, remote) = addresses(v6);
        let (mut paths, limits) = managed_limits(&cfg, 2, 2, 2, 4, 1).unwrap();
        paths.paths += 1;
        let mut host = Host::new(ContextId::new(2060), paths, limits, cfg.connection.timebase, [1; 16]).unwrap();
        let caps = ReceiveCapabilities { max_ip_packet: 65575, ipv4: Ipv4Receive::Enabled { interpretation: true, source_routes: false }, ipv6: Ipv6Receive::BaseHeader, gro: false };
        let first = host.register_link(InterfaceKey(1), 1500, caps, Forwarding::Forwarder(ForwarderId(9))).unwrap();
        let second = host.register_link(InterfaceKey(2), 1500, caps, Forwarding::Forwarder(ForwarderId(10))).unwrap();
        host.register_source(unscoped(local.ip()), first.link()).unwrap();
        if v6 {
            host.register_source(ScopedAddress::new("fe80::1".parse().unwrap(), Some(first.link())).unwrap(), first.link()).unwrap();
        }
        host.add_route(path::Route {
            destination: path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0).unwrap(),
            source: None,
            dscp: None,
            link: first.link(),
            next_hop: path::NextHop::Forwarder(ForwarderId(9)),
            metric: 0,
        }).unwrap();
        let mut ep = make_endpoint(cfg.clone(), 2060, local.ip());
        host.attach(&mut ep).unwrap();
        ep.enable_output_reservations_with_capacity(1).unwrap();
        let mut a = (host, ep, first);
        let mut b = managed(remote, 2061, cfg.clone());
        b.1.listen(remote, 1).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        a.1.write(id, &[8; 1400]).unwrap();
        let orig = send_ok(&mut a, now + 10).unwrap();
        let peer_id = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
        b.1.write(peer_id, &[1; 10]).unwrap();
        let data = emit(&mut b.0, &mut b.1, now + 11).unwrap();
        assert_eq!(a.0.input_ip(&mut a.1, second, now + 12, &data, RxPacketMetadata::default(), 0, None), Err(Error::Path(path::Error::NoRoute)));
        let (r, pub_) = tcp_report(a.0.input_icmp(&mut a.1, second, now + 13, &router_ptb(&orig, smaller(v6)), None).unwrap());
        assert!(matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
        assert_eq!((pub_, a.0.binding(id).unwrap().snapshot.key().link()), (Some(path::EstimateChange::Decreased), a.2.link()));
        if v6 {
            let mut scoped = orig;
            scoped[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
            let rep = router_ptb(&scoped, 1280);
            assert_eq!(a.0.input_icmp(&mut a.1, second, now + 14, &rep, None), Err(Error::Path(path::Error::NoRoute)));
            assert_eq!(a.0.input_icmp(&mut a.1, a.2, now + 14, &rep, None).unwrap(), UNCORRELATED);
        }
    }
}
