use super::common::{
    STD_UDP, Side, abort_rel, connect_p, icmp_in, input_plain, ip_header_len, learned_of,
    make_endpoint, make_udp_side, mtu_of, open_udp, p_snap, pair, path_of, ptb_in, pump_with,
    read_all, router_icmp, router_ptb, seal_ipv4, send_ok, snap_of, std_recv_caps, submit_ok, svc,
    tcp_report, u_path, udp_dgram_sub, unscoped,
};
use super::*;
use core::net::Ipv6Addr;
use ntcp::Event;

const UNCORR: IcmpDispatch = IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated));
const OOW: IcmpDispatch = IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow));

fn forged(f: &[u8], mtu: u32, m: impl FnOnce(&mut Vec<u8>, usize)) -> Vec<u8> { let mut c = f.to_vec(); m(&mut c, ip_header_len(f)); seal_ipv4(&mut c); router_ptb(&c, mtu) }
fn smaller(v6: bool) -> u32 { if v6 { 1280 } else { 1100 } }
fn learned(s: &Side, id: ConnectionId) -> Option<u32> { learned_of(s, path_of(s, id)) }
fn drain_ev(ep: &mut Endpoint) -> Vec<Event> { std::iter::from_fn(|| ep.next_event()).collect() }
fn quote_key(f: &[u8]) -> QuoteKey {
    let q = ntcp_icmp::decode_icmp(&router_ptb(f, 1280)).unwrap().quoted;
    QuoteKey { source: q.ip.source, destination: q.ip.destination, header_len: u32::from(q.ip_header_len), packet_len: q.ip_packet_len, protocol: 6, transport: QuotedSelector::Tcp { source_port: q.source_port, destination_port: q.destination_port, sequence: q.sequence } }
}

#[test]
fn router_ptb_forgeries_deferral_unchanged_and_rebind() {
    for v6 in [false, true] {
        let (cfg, (local, remote), mtu) = (config(2), addresses(v6), smaller(v6));
        let (mut a, _, id, _, _) = pair(v6, 2000, &cfg);
        a.1.write(id, &[1; 1400]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        let (rep, before) = (router_ptb(&orig, mtu), (mtu_of(&a, id), learned(&a, id)));
        assert!(orig.len() == 1452 + if v6 { 20 } else { 0 } && ntcp_icmp::decode_icmp(&rep).unwrap().outer.source != remote.ip());
        for f in [forged(&orig, mtu, |b, _| b[if v6 { 39 } else { 19 }] ^= 1), forged(&orig, mtu, |b, h| b[h + 1] ^= 1), forged(&orig, mtu, |b, h| b[h + 3] ^= 1)] { assert_eq!(icmp_in(&mut a, 101, &f), UNCORR); }
        let (drops, key) = (a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow], quote_key(&orig));
        assert!(icmp_in(&mut a, 101, &forged(&orig, mtu, |b, h| b[h + 4] ^= 0x80)) == OOW && a.0.drop_counts()[ntcp::DropReason::IcmpOutOfWindow] == drops + 1 && a.0.tcp_quote(&a.1, &key, None).is_some() && a.0.tcp_quote(&a.1, &QuoteKey { protocol: 17, ..key }, None).is_none());
        assert_eq!((icmp_in(&mut managed(local, 2100, cfg.clone()), 101, &rep), mtu_of(&a, id), learned(&a, id)), (UNCORR, before.0, before.1));
        let (r, pub_) = tcp_report(icmp_in(&mut a, 102, &rep));
        assert!(matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, mtu_of(&a, id), learned(&a, id)) == (Some(path::EstimateChange::Decreased), mtu, Some(mtu)));
        for f in [forged(&orig, mtu, |b, _| { let at = if v6 { 4 } else { 2 }; let len = u16::from_be_bytes([b[at], b[at + 1]]) - 4; b[at..at + 2].copy_from_slice(&len.to_be_bytes()); }), forged(&orig, mtu, |b, h| { let seq = u32::from_be_bytes(b[h + 4..h + 8].try_into().unwrap()); b[h + 4..h + 8].copy_from_slice(&seq.wrapping_add(1).to_be_bytes()); })] {
            assert_ne!(tcp_report(icmp_in(&mut a, 103, &f)).0, TcpReport::PacketTooBig(PmtuFeedback::Rejected));
        }
        assert!(send_ok(&mut a, 104).unwrap().len() <= mtu as usize);

        let (mut a, mut b, id, _, _) = pair(v6, 2010, &cfg);
        a.1.write(id, &[2; 1400]).unwrap();
        input(&mut b.0, &mut b.1, b.2, 101, &send_ok(&mut a, 100).unwrap(), 0);
        input(&mut a.0, &mut a.1, a.2, 103, &emit(&mut b.0, &mut b.1, 102).unwrap(), 0);
        a.1.write(id, &[3; 1400]).unwrap();
        let (out, before) = (send_ok(&mut a, 104).unwrap(), mtu_of(&a, id));
        assert_eq!((ptb_in(&mut a, 105, &out, mtu), learned(&a, id), mtu_of(&a, id)), ((TcpReport::PacketTooBig(PmtuFeedback::Deferred), None), None, before));
        a.0.refresh(&mut a.1, id).unwrap(); assert_eq!(mtu_of(&a, id), before);

        let (mut a, _, id, _, _) = pair(v6, 2020, &cfg);
        a.1.write(id, &[4; 1400]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap();
        assert!(matches!(ptb_in(&mut a, 101, &orig, mtu).0, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
        let mut now = 102; while send_ok(&mut a, now).is_some() { now += 1; } drain_ev(&mut a.1);
        let (snap, before, units) = (a.0.binding(id).unwrap().snapshot, (a.1.path_mtu_info(id).unwrap(), a.1.next_deadline(), a.1.send_progress(id).unwrap()), cfg.connection.timebase.units_per_second);
        for cand in [mtu, mtu + 50] {
            now += 1;
            assert_eq!(ptb_in(&mut a, now, &orig, cand), (TcpReport::PacketTooBig(PmtuFeedback::Unchanged), Some(path::EstimateChange::Unchanged)));
            let sh = p_snap(&a, snap.path());
            assert_eq!((sh.learned_mtu(), sh.negative_revision(), sh.retry_not_before()), (snap.learned_mtu(), snap.negative_revision(), now + 600 * units));
        }
        for cand in [orig.len() as u32].into_iter().chain(v6.then_some(1279)) { assert_eq!(ptb_in(&mut a, now, &orig, cand).0, TcpReport::PacketTooBig(PmtuFeedback::Rejected)); }
        assert!((a.1.path_mtu_info(id).unwrap(), a.1.next_deadline(), a.1.send_progress(id).unwrap()) == before && selected(&mut a.1, now).is_none() && drain_ev(&mut a.1).is_empty());

        let (mut a, _, id, _, _) = pair(v6, 2030, &cfg);
        a.1.write(id, &[5; 1400]).unwrap();
        let (orig, old) = (send_ok(&mut a, 100).unwrap(), path_of(&a, id));
        a.0.rebind_dscp(&mut a.1, id, 8).unwrap(); assert_ne!(path_of(&a, id), old);
        let (r, pub_) = ptb_in(&mut a, 101, &orig, mtu);
        assert!(matches!(r, TcpReport::PacketTooBig(_)) && r != TcpReport::PacketTooBig(PmtuFeedback::Rejected) && (pub_, learned(&a, id)) == (Some(path::EstimateChange::Decreased), Some(mtu)));
        a.0.refresh(&mut a.1, id).unwrap(); assert!(mtu_of(&a, id) <= mtu);
        if let Ok(s) = a.0.paths().path_snapshot(old) { assert_eq!(s.learned_mtu(), None); }
    }
}

//= https://www.rfc-editor.org/rfc/rfc6633#section-3
//= type=test
//# A host MUST NOT send ICMP Source Quench messages. If a Source Quench
//# message is received, the IP layer MAY silently discard it.
//= https://www.rfc-editor.org/rfc/rfc6633#section-3
//= type=test
//# TCP MUST silently discard any received ICMP Source Quench messages.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//# This applies to ICMPv6 in addition to IPv4 ICMP.
#[test]
fn correlated_errors_source_quench_and_reserved_replay() {
    for v6 in [false, true] {
        let (cfg, (local, remote), mtu) = (config(2), addresses(v6), smaller(v6));
        let (mut a, _, id, _, _) = pair(v6, 2040, &cfg);
        a.1.write(id, &[6; 500]).unwrap();
        let orig = send_ok(&mut a, 100).unwrap(); drain_ev(&mut a.1);
        let (unreach, mut wrong) = (if v6 { (1, 0) } else { (3, 1) }, orig.clone());
        let wh = ip_header_len(&wrong); wrong[wh + 4] ^= 0x80; seal_ipv4(&mut wrong);
        assert!(icmp_in(&mut a, 101, &router_icmp(&wrong, unreach, 0)) == OOW && drain_ev(&mut a.1).is_empty());
        assert_eq!(tcp_report(icmp_in(&mut a, 102, &router_icmp(&orig, unreach, 0))), (TcpReport::NetworkError { error: NetworkError::SoftUnreachable, accepted: true }, None));
        assert!(drain_ev(&mut a.1).iter().any(|e| matches!(e, Event::Connection(c, ev) if *c == id && ev.network_error == Some(NetworkError::SoftUnreachable))) && a.1.state(id).unwrap() == State::Established);
        if !v6 { let q = router_icmp(&orig, (4, 0), 0); assert_eq!((icmp_in(&mut a, 103, &q), input_plain(&mut a, 103, &q), drain_ev(&mut a.1).is_empty()), (IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::SourceQuench)), Ok(ntcp::InputDisposition::Dropped), true)); }

        let (mut a, _, id, _, _) = pair(v6, 2050, &cfg);
        a.1.write(id, &[7; 2800]).unwrap();
        let (orig, (held, _, frame)) = (send_ok(&mut a, 100).unwrap(), selected(&mut a.1, 101).unwrap());
        let (rep, before) = (router_ptb(&orig, mtu), (mtu_of(&a, id), learned(&a, id)));
        let IcmpDispatch::Deferred(def) = icmp_in(&mut a, 102, &rep) else { panic!("defer") };
        assert!(a.1.is_output_reserved(id) && (def.owner(), def.context()) == (id, a.2) && input_plain(&mut a, 102, &rep) == Err(Error::Endpoint(EndpointError::OutputReserved)) && (mtu_of(&a, id), learned(&a, id)) == before && matches!(a.0.replay_icmp(&mut a.1, def, 103).unwrap(), IcmpDispatch::Deferred(_)));
        submit_ok(&mut a, 103, held, &frame, 0);
        let (r, pub_) = tcp_report(a.0.replay_icmp(&mut a.1, def, 104).unwrap());
        assert!(!a.1.is_output_reserved(id) && matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, learned(&a, id)) == (Some(path::EstimateChange::Decreased), Some(mtu)));
        a.1.abort(id).unwrap(); a.1.release(id).unwrap();
        assert_eq!(a.0.replay_icmp(&mut a.1, def, 105).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Stale)));
        a.0.collect(&a.1).unwrap(); assert_eq!(icmp_in(&mut a, 106, &rep), UNCORR);

        let (mut a, _, id, _, _) = pair(v6, 2060, &cfg);
        a.1.write(id, &[7; 2800]).unwrap();
        let (orig, (held, _, frame)) = (send_ok(&mut a, 100).unwrap(), selected(&mut a.1, 101).unwrap());
        let IcmpDispatch::Deferred(def) = icmp_in(&mut a, 102, &router_ptb(&orig, mtu)) else { panic!("defer") };
        submit_ok(&mut a, 103, held, &frame, 0); abort_rel(&mut a, id, 104);
        let other = a.1.connect_with_path_provider(104, SocketAddr::new(local.ip(), local.port() + 1), remote, options(&cfg, 0), &mut a.0).unwrap();
        let syn = send_ok(&mut a, 104).unwrap(); drain_ev(&mut a.1);
        let before = (mtu_of(&a, other), learned(&a, other));
        assert!(other != id && a.0.replay_icmp(&mut a.1, def, 105).unwrap() == IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Stale)) && (a.1.state(other).unwrap(), mtu_of(&a, other), learned(&a, other)) == (State::SynSent, before.0, before.1) && drain_ev(&mut a.1).is_empty() && selected(&mut a.1, 105).is_none());
        assert!(matches!(icmp_in(&mut a, 106, &router_icmp(&syn, if v6 { (1, 4) } else { (3, 3) }, 0)), IcmpDispatch::Completed(IcmpOutcome::Tcp { owner, .. }) if owner == other));
    }
}

#[test]
fn asymmetric_arrival_admits_unscoped_errors_only() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut paths, lim) = managed_limits(&cfg, 2, 2, 2, 4, 1).unwrap(); paths.paths += 1;
        let mut host = Host::new(ContextId::new(2060), paths, lim, cfg.connection.timebase, [1; 16]).unwrap();
        let caps = ReceiveCapabilities { gro: false, ..std_recv_caps() };
        let (first, second) = (host.register_link(InterfaceKey(1), 1500, caps, Forwarding::Forwarder(ForwarderId(9))).unwrap(), host.register_link(InterfaceKey(2), 1500, caps, Forwarding::Forwarder(ForwarderId(10))).unwrap());
        host.register_source(unscoped(local.ip()), first.link()).unwrap();
        if v6 { host.register_source(ScopedAddress::new("fe80::1".parse().unwrap(), Some(first.link())).unwrap(), first.link()).unwrap(); }
        host.add_route(path::Route { destination: path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0).unwrap(), source: None, dscp: None, link: first.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 }).unwrap();
        let mut ep = make_endpoint(cfg.clone(), 2060, local.ip());
        host.attach(&mut ep).unwrap(); ep.enable_output_reservations_with_capacity(1).unwrap();
        let (mut a, mut b) = ((host, ep, first), managed(remote, 2061, cfg.clone()));
        b.1.listen(remote, 1).unwrap();
        let (id, mut now) = (a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap(), 0);
        pump(&mut a, &mut b, &mut now); a.1.write(id, &[8; 1400]).unwrap();
        let (orig, pid) = (send_ok(&mut a, now + 10).unwrap(), b.1.connection_id(Tuple { local: remote, remote: local }).unwrap());
        b.1.write(pid, &[1; 10]).unwrap();
        let data = emit(&mut b.0, &mut b.1, now + 11).unwrap();
        assert_eq!(a.0.input_ip(&mut a.1, second, now + 12, &data, RxPacketMetadata::default(), 0, None), Err(Error::Path(path::Error::NoRoute)));
        let (r, pub_) = tcp_report(a.0.input_icmp(&mut a.1, second, now + 13, &router_ptb(&orig, smaller(v6)), None).unwrap());
        assert!(matches!(r, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && (pub_, a.0.binding(id).unwrap().snapshot.key().link()) == (Some(path::EstimateChange::Decreased), a.2.link()));
        if v6 {
            let mut scoped = orig; scoped[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
            let rep = router_ptb(&scoped, 1280);
            assert_eq!((a.0.input_icmp(&mut a.1, second, now + 14, &rep, None), a.0.input_icmp(&mut a.1, a.2, now + 14, &rep, None).unwrap()), (Err(Error::Path(path::Error::NoRoute)), UNCORR));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8085#section-5.2
//= type=test
//# Applications SHOULD appropriately validate the payload of ICMP messages
//# to ensure these are received in response to transmitted traffic (i.e., a
//# reported error condition that corresponds to a UDP datagram actually sent
//# by the application).
#[test]
fn udp_icmp_quotation_validation() {
    for v6 in [false, true] {
        let (cfg, (local, remote), mtu) = (config(2), addresses(v6), smaller(v6));
        let mut a = make_udp_side(local, 2070 + u64::from(v6), &cfg, STD_UDP);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let bystander = open_udp(&mut a, SocketAddr::new(local.ip(), local.port() + 1), Some(remote), 0);
        let path = u_path(&mut a, flow);

        let (report, sent) = udp_dgram_sub(&mut a, 100, flow, None, None, &[0x5a; 1400]);
        assert!(report.is_ok() && sent.len() == 1);
        let orig = &sent[0];
        let owner = a
            .0
            .ledger
            .records()
            .find(|r| r.committed_at == 100 && matches!(r.evidence.transport, Selector::Udp { .. }))
            .unwrap()
            .evidence
            .owner;
        let unreach_kind = if v6 { (1, 0) } else { (3, 1) };
        let mutate = |m: fn(&mut Vec<u8>, usize, bool)| {
            let mut c = orig.to_vec();
            let h = ip_header_len(&c);
            m(&mut c, h, v6);
            seal_ipv4(&mut c);
            c
        };
        let bad_quotes = [
            // Destination IP mismatch.
            mutate(|b, _, v6| b[if v6 { 39 } else { 19 }] ^= 1),
            // UDP source port mismatch.
            mutate(|b, h, _| b[h + 1] ^= 1),
            // UDP destination port mismatch.
            mutate(|b, h, _| b[h + 3] ^= 1),
            // UDP length mismatch (still within quoted IP payload length).
            mutate(|b, h, _| {
                let ulen = u16::from_be_bytes([b[h + 4], b[h + 5]]) - 8;
                b[h + 4..h + 6].copy_from_slice(&ulen.to_be_bytes());
            }),
            // UDP checksum mismatch.
            mutate(|b, h, _| b[h + 7] ^= 1),
            // Consistent IP + UDP length mismatch (smaller than transmitted datagram).
            mutate(|b, h, v6| {
                let at = if v6 { 4 } else { 2 };
                let len = u16::from_be_bytes([b[at], b[at + 1]]) - 8;
                b[at..at + 2].copy_from_slice(&len.to_be_bytes());
                let ulen = u16::from_be_bytes([b[h + 4], b[h + 5]]) - 8;
                b[h + 4..h + 6].copy_from_slice(&ulen.to_be_bytes());
            }),
        ];
        for bad in &bad_quotes {
            assert_eq!(icmp_in(&mut a, 101, &router_ptb(bad, mtu)), UNCORR);
            assert_eq!(icmp_in(&mut a, 101, &router_icmp(bad, unreach_kind, 0)), UNCORR);
        }
        // Self-inconsistent quote (UDP length exceeds IP payload length) is rejected at decode.
        let bad_len = mutate(|b, h, _| {
            let ulen = u16::from_be_bytes([b[h + 4], b[h + 5]]) + 8;
            b[h + 4..h + 6].copy_from_slice(&ulen.to_be_bytes());
        });
        assert_eq!(
            a.0.input_icmp(&mut a.1, a.2, 101, &router_ptb(&bad_len, mtu), None),
            Err(Error::Codec(ntcp_ip::Error::Quote))
        );
        assert_eq!((learned_of(&a, path), a.0.udp_event(flow).unwrap(), a.0.udp_event(bystander).unwrap()), (None, None, None));

        // A host that never transmitted this UDP datagram rejects even a well-formed ICMP quotation.
        let mut stranger = make_udp_side(local, 2080 + u64::from(v6), &cfg, STD_UDP);
        let stranger_flow = open_udp(&mut stranger, local, Some(remote), 0);
        assert_eq!(icmp_in(&mut stranger, 101, &router_ptb(orig, mtu)), UNCORR);
        assert_eq!(icmp_in(&mut stranger, 101, &router_icmp(orig, unreach_kind, 0)), UNCORR);
        assert_eq!(stranger.0.udp_event(stranger_flow).unwrap(), None);

        // Authentic ICMP Destination Unreachable quoting the transmitted UDP datagram notifies only the sending flow.
        assert_eq!(
            icmp_in(&mut a, 102, &router_icmp(orig, unreach_kind, 0)),
            IcmpDispatch::Completed(IcmpOutcome::Advice {
                owner: Some(owner),
                advice: Advice::NetworkError(NetworkError::SoftUnreachable),
                published: None,
            })
        );
        assert_eq!(
            (a.0.udp_event(flow).unwrap(), a.0.udp_event(bystander).unwrap()),
            (Some(UdpEvent::NetworkError { remote, error: NetworkError::SoftUnreachable }), None)
        );

        // Authentic ICMP Packet Too Big quoting the transmitted UDP datagram notifies the flow and lowers shared PMTU.
        assert_eq!(
            icmp_in(&mut a, 103, &router_ptb(orig, mtu)),
            IcmpDispatch::Completed(IcmpOutcome::Advice {
                owner: Some(owner),
                advice: Advice::PacketTooBig { mtu: Some(mtu), dropped_len: orig.len() as u32 },
                published: Some(path::EstimateChange::Decreased),
            })
        );
        assert_eq!(
            (learned_of(&a, path), a.0.udp_event(flow).unwrap(), a.0.udp_event(bystander).unwrap()),
            (Some(mtu), Some(UdpEvent::PacketTooBig { remote, mtu: Some(mtu), dropped_len: orig.len() as u32 }), None)
        );
    }
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-5
//= type=test
//# Note: routers based on implementations derived from 4.2BSD Unix send an incorrect value for the Total Length of the original IP datagram. The value sent by these routers is the sum of the original Total Length and the original Header Length (expressed in octets). Since it is impossible for the host receiving such a Datagram Too Big message to know if it sent by one of these routers, the host must be conservative and assume that it is. If the Total Length field returned is not less than the current PMTU estimate, it must be reduced by 4 times the value of the returned Header Length field.

//= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
//= type=test
//# It is important to understand that the notification of the packetization layer instances using the path about the change in the PMTU is distinct from the notification of a specific instance that a packet has been dropped. The latter should be done as soon as practical (i.e., asynchronously from the point of view of the packetization layer instance), while the former may be delayed until a packetization layer instance wants to create a packet. Retransmission should be done for only for those packets that are known to be dropped, as indicated by a Datagram Too Big message.
#[test]
fn ipv4_zero_mtu_42bsd_retried_and_evicted_span_and_compliant_probe_attribution() {
    let tcp_span = |f: &[u8]| -> (u32, usize) {
        let h = ip_header_len(f);
        let seq = u32::from_be_bytes(f[h + 4..h + 8].try_into().unwrap());
        let th = usize::from(f[h + 12] >> 4) * 4;
        (seq, f.len() - h - th)
    };
    let bsd42_ptb = |f: &[u8]| -> Vec<u8> {
        let h = ip_header_len(f);
        let mut q = f.to_vec();
        let inflated = (f.len() + h) as u16;
        q[2..4].copy_from_slice(&inflated.to_be_bytes());
        seal_ipv4(&mut q);
        router_ptb(&q, 0)
    };

    // 1. 4.2BSD zero-MTU PTB quoting a RETRIED segment must adjust both ip_packet_len and
    //    segment.end so note_ptb_drop never overshoots into the next undropped segment.
    let mut reno_cfg = config(2);
    reno_cfg.connection.sack = false;
    reno_cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    let (mut a, mut b, id, _, now) = pair(false, 2210, &reno_cfg);
    a.1.write(id, &[0x11; 5 * 1448]).unwrap();
    let seg0 = send_ok(&mut a, now + 10).unwrap();
    let seg1 = send_ok(&mut a, now + 10).unwrap();
    let seg2 = send_ok(&mut a, now + 10).unwrap();
    let seg3 = send_ok(&mut a, now + 10).unwrap();
    let seg4 = send_ok(&mut a, now + 10).unwrap();
    let (start0, len0) = tcp_span(&seg0);
    let end0 = start0.wrapping_add(len0 as u32);
    assert_eq!((seg0.len(), len0, tcp_span(&seg1).0), (1500, 1448, end0));
    // Trigger NewReno fast retransmit of seg0 (retry == true in pmtud.sent, no RTO and no SACK
    // so seg1 remains eligible for note_ptb_drop if segment.end overshoots). Four OOO segments
    // are needed because the first post-handshake ACK updates the scaled receive window before
    // three consecutive duplicate ACKs arrive.
    for (i, seg) in [seg1, seg2, seg3, seg4].iter().enumerate() {
        input(&mut b.0, &mut b.1, b.2, now + 11 + i as u64, seg, 0);
        while let Some(ack) = emit(&mut b.0, &mut b.1, now + 12 + i as u64) {
            input(&mut a.0, &mut a.1, a.2, now + 13 + i as u64, &ack, 0);
        }
    }
    let retried0 = send_ok(&mut a, now + 20).unwrap();
    assert_eq!(tcp_span(&retried0), (start0, len0));
    let (rep, pub_) = tcp_report(icmp_in(&mut a, now + 21, &bsd42_ptb(&retried0)));
    assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu }) if mtu < 1500));
    assert_eq!(pub_, Some(path::EstimateChange::Decreased));
    while let Some(r) = send_ok(&mut a, now + 22) {
        let (s, l) = tcp_span(&r);
        assert!(
            s.wrapping_sub(start0) < len0 as u32 && s.wrapping_add(l as u32).wrapping_sub(start0) <= len0 as u32,
            "4.2BSD retried quote overshot into seg1: start={s} len={l} end0={end0}",
        );
    }

    // 2. 4.2BSD zero-MTU PTB quoting a RING-EVICTED (>64 segments in flight) segment must also
    //    adjust both ip_packet_len and segment.end without overshooting into seg1.
    let mut cfg = config(2);
    cfg.connection.sack = true;
    cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    let (mut a, mut b, id, _, now) = pair(false, 2220, &cfg);
    a.1.write(id, &[0x22; 1448]).unwrap();
    let seg0 = send_ok(&mut a, now + 10).unwrap();
    let (start0, len0) = tcp_span(&seg0);
    assert_eq!((seg0.len(), len0), (1500, 1448));
    // Push 65 additional 150B segments in flight (total 1448 + 9750 = 11198B <= IW10 14480B),
    // evicting seg0 from the 64-slot pmtud.sent ring.
    for i in 0..65u64 {
        a.1.write(id, &[0x23; 150]).unwrap();
        let f = send_ok(&mut a, now + 11 + i).unwrap();
        if i == 0 {
            assert_eq!(tcp_span(&f).0, start0.wrapping_add(len0 as u32));
        }
    }
    let (rep, pub_) = tcp_report(icmp_in(&mut a, now + 100, &bsd42_ptb(&seg0)));
    assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu }) if mtu < 1500));
    assert_eq!(pub_, Some(path::EstimateChange::Decreased));
    let mut repaired = 0usize;
    let first = send_ok(&mut a, now + 101).unwrap();
    let (s1, l1) = tcp_span(&first);
    assert!(s1 == start0 && l1 < len0 && send_ok(&mut a, now + 101).is_none());
    repaired += l1;
    // Deliver the first PTB repair prefix and feed back b's ACK to release the remaining suffix.
    input(&mut b.0, &mut b.1, b.2, now + 102, &first, 0);
    while let Some(ack) = emit(&mut b.0, &mut b.1, now + 103) {
        input(&mut a.0, &mut a.1, a.2, now + 104, &ack, 0);
    }
    while let Some(r) = send_ok(&mut a, now + 105) {
        let (s, l) = tcp_span(&r);
        assert!(
            s.wrapping_sub(start0) < len0 as u32 && s.wrapping_add(l as u32).wrapping_sub(start0) <= len0 as u32,
            "4.2BSD ring-evicted quote overshot into seg1: start={s} len={l}",
        );
        repaired += l;
    }
    assert_eq!(repaired, len0);

    // 3. Compliant non-4.2BSD RFC 792 zero-MTU PTB quoting an upward PLPMTUD probe
    //    (key.packet_len == probe.size >= pmtu_estimate) must preserve probe attribution rather
    //    than corrupting ip_packet_len and wiping self.probe.
    let (mut a, mut b, id, _, mut now) = pair(false, 2230, &cfg);
    a.1.write(id, &[0x33; 1448]).unwrap();
    let orig = send_ok(&mut a, now + 10).unwrap();
    assert!(matches!(ptb_in(&mut a, now + 11, &orig, 1200).0, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })));
    svc(&mut a, now + 11);
    now += 12;
    pump(&mut a, &mut b, &mut now);
    a.1.write(id, &[0x34; 8000]).unwrap();
    pump(&mut a, &mut b, &mut now);
    now = now.max(snap_of(&a, id).retry_not_before()) + 601 * cfg.connection.timebase.units_per_second;
    while a.1.next_deadline().is_some_and(|d| d <= now) {
        a.1.on_timeout(now, 32).unwrap();
    }
    svc(&mut a, now);
    a.1.write(id, &[0x35; 20000]).unwrap();
    let (att, _, probe) = selected(&mut a.1, now).unwrap();
    assert!(a.1.transmit_discovery_intent(att).is_some() && probe.len() > 1200);
    submit_ok(&mut a, now, att, &probe, 0);
    // Send 3 trailing segments while the probe is in-flight (do not deliver them yet).
    let mut trailing = Vec::new();
    for i in 0..3u64 {
        let tr = send_ok(&mut a, now + 1 + i).unwrap();
        assert!(tr.len() <= 1200);
        trailing.push(tr);
    }
    let before_ssthresh = a.1.transport_info(id).unwrap().ssthresh;
    // Deliver a compliant non-4.2BSD zero-MTU PTB quoting the live probe: probe attribution must
    // survive (size_result_valid cleared, self.probe preserved), so isolated probe loss does not
    // halve ssthresh once the trailing segments' dupACKs and split repairs complete.
    let (rep, _) = ptb_in(&mut a, now + 4, &probe, 0);
    assert_ne!(rep, TcpReport::PacketTooBig(PmtuFeedback::Rejected));
    for (i, tr) in trailing.iter().enumerate() {
        input(&mut b.0, &mut b.1, b.2, now + 5 + i as u64, tr, 0);
        while let Some(ack) = emit(&mut b.0, &mut b.1, now + 6 + i as u64) {
            input(&mut a.0, &mut a.1, a.2, now + 7 + i as u64, &ack, 0);
        }
    }
    now += 20;
    pump(&mut a, &mut b, &mut now);
    assert_eq!((a.1.transport_info(id).unwrap().ssthresh, svc(&mut a, now).raised), (before_ssthresh, 0));
}

//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//# A host MUST never reduce its estimate of the Path MTU below 68 octets.

//= https://www.rfc-editor.org/rfc/rfc1191#section-8
//= type=test
//# In the first attack, the false message indicates a PMTU much smaller than reality. This should not entirely stop data flow, since the victim host should never set its PMTU estimate below the absolute minimum, but at 8 octets of IP data per datagram, progress could be slow.
#[test]
fn ipv4_sub_68_nonzero_ptb_clamps_to_68_and_makes_progress() {
    for (idx, sub_mtu) in [1u32, 40, 67].into_iter().enumerate() {
        let cfg = config(2);
        let (mut a, mut b, id, child, mut now) = pair(false, 2260 + idx as u64 * 2, &cfg);
        let payload: Vec<u8> = (0..256).map(|i| (i as u8).wrapping_mul(3)).collect();
        a.1.write(id, &payload).unwrap();
        let orig = send_ok(&mut a, now + 10).unwrap();
        assert!(orig.len() > 68);
        let (rep, pub_) = ptb_in(&mut a, now + 11, &orig, sub_mtu);
        assert_eq!(
            (rep, pub_, mtu_of(&a, id), learned(&a, id)),
            (TcpReport::PacketTooBig(PmtuFeedback::Decreased { mtu: 68 }), Some(path::EstimateChange::Decreased), 68, Some(68)),
        );
        // Repair packet at 68B must reject any subsequent sub-68 PTB without lowering below 68.
        let repair = send_ok(&mut a, now + 12).unwrap();
        assert_eq!(repair.len(), 68);
        assert_eq!(ptb_in(&mut a, now + 13, &repair, sub_mtu), (TcpReport::PacketTooBig(PmtuFeedback::Rejected), None));
        assert_eq!((mtu_of(&a, id), learned(&a, id)), (68, Some(68)));
        input(&mut b.0, &mut b.1, b.2, now + 14, &repair, 0);
        now += 15;
        pump_with(&mut a, &mut b, &mut now, |f| {
            assert!(f.len() <= 68, "IPv4 packet {} exceeded clamped 68B floor", f.len());
            true
        });
        assert_eq!((read_all(&mut b, child), mtu_of(&a, id), learned(&a, id)), (payload, 68, Some(68)));
    }

    // Non-TCP Host UDP datagram path also clamps non-zero sub-68 IPv4 PTB to 68 via report_mtu.
    let (cfg, (local, remote)) = (config(2), addresses(false));
    let mut a = make_udp_side(local, 2270, &cfg, STD_UDP);
    let flow = open_udp(&mut a, local, Some(remote), 0);
    let path = u_path(&mut a, flow);
    let (rep, sent) = udp_dgram_sub(&mut a, 100, flow, None, None, &[0x44; 200]);
    assert!(rep.is_ok() && sent.len() == 1);
    assert!(matches!(
        icmp_in(&mut a, 101, &router_ptb(&sent[0], 40)),
        IcmpDispatch::Completed(IcmpOutcome::Advice {
            advice: Advice::PacketTooBig { mtu: Some(68), .. },
            published: Some(path::EstimateChange::Decreased),
            ..
        })
    ));
    assert_eq!(learned_of(&a, path), Some(68));
}

//= https://www.rfc-editor.org/rfc/rfc5927#section-5.2
//= type=test
//= reason=Dual-family IPv4 and IPv6 2-connection Host test proves validated non-PTB ICMPv4/ICMPv6 errors (SoftUnreachable, TimeExceeded, ParameterProblem, HardUnreachable) quoting connection A notify only A (published: None) and leave sibling connection B to the same peer Established with unchanged transport state, zero events, and continued data delivery.
//# Additionally, they do not extrapolate ICMP errors across TCP connections. This policy is based on the premise that TCP should be as robust as possible. Aborting the connection would be to ignore the valuable feature of the Internet -- that for many internal failures, it reconstructs its function without any disruption of the endpoints [RFC0816].
#[test]
fn non_ptb_icmp_errors_isolate_sibling_connections_both_families() {
    for v6 in [false, true] {
        let cases: &[((u8, u8), NetworkError, bool)] = if v6 {
            &[
                ((1, 0), NetworkError::SoftUnreachable, false),
                ((1, 1), NetworkError::SoftUnreachable, false),
                ((1, 3), NetworkError::SoftUnreachable, false),
                ((3, 0), NetworkError::TimeExceeded, false),
                ((4, 0), NetworkError::ParameterProblem, false),
                ((1, 2), NetworkError::HardUnreachable, true),
                ((1, 4), NetworkError::HardUnreachable, true),
            ]
        } else {
            &[
                ((3, 0), NetworkError::SoftUnreachable, false),
                ((3, 1), NetworkError::SoftUnreachable, false),
                ((11, 0), NetworkError::TimeExceeded, false),
                ((12, 0), NetworkError::ParameterProblem, false),
                ((3, 2), NetworkError::HardUnreachable, true),
                ((3, 3), NetworkError::HardUnreachable, true),
            ]
        };
        for (idx, &(kind, expected, hard)) in cases.iter().enumerate() {
            let cfg = config(4);
            let (mut a, mut b, fa, _, mut now) = pair(v6, 2280 + u64::from(v6) * 20 + idx as u64 * 2, &cfg);
            let fb = connect_p(&mut a, &cfg, now, 1001, 0);
            pump(&mut a, &mut b, &mut now);
            let child_b = b.1.connection_id(Tuple {
                local: addresses(v6).1,
                remote: SocketAddr::new(addresses(v6).0.ip(), 1001),
            }).unwrap();
            assert_eq!(path_of(&a, fa), path_of(&a, fb));
            a.1.write(fa, &[0x61; 400]).unwrap();
            a.1.write(fb, &[0x62; 400]).unwrap();
            let (mut orig_a, mut orig_b) = (None, None);
            while let Some(f) = send_ok(&mut a, now + 10) {
                let h = ip_header_len(&f);
                let sport = u16::from_be_bytes([f[h], f[h + 1]]);
                if sport == 1000 { orig_a = Some(f); } else if sport == 1001 { orig_b = Some(f); }
            }
            let (orig_a, orig_b) = (orig_a.unwrap(), orig_b.unwrap());
            let before_b = a.1.transport_info(fb).unwrap();
            drain_ev(&mut a.1);

            let (rep, pub_) = tcp_report(icmp_in(&mut a, now + 11, &router_icmp(&orig_a, kind, 0)));
            assert_eq!((rep, pub_), (TcpReport::NetworkError { error: expected, accepted: true }, None));
            let evs = drain_ev(&mut a.1);
            assert!(evs.iter().any(|e| matches!(e, Event::Connection(c, ev) if *c == fa && ev.network_error == Some(expected))));
            assert!(!evs.iter().any(|e| matches!(e, Event::Connection(c, _) if *c == fb)));
            let after_b = a.1.transport_info(fb).unwrap();
            let mut expected_b = before_b;
            expected_b.busy_time_us = after_b.busy_time_us;
            assert!(after_b.busy_time_us >= before_b.busy_time_us);
            assert_eq!(
                (a.1.state(fa).unwrap(), a.1.state(fb).unwrap(), after_b, learned(&a, fb)),
                (if hard { State::Closed } else { State::Established }, State::Established, expected_b, None),
            );
            // Sibling connection B continues delivering data to the same peer uninterrupted.
            input(&mut b.0, &mut b.1, b.2, now + 12, &orig_b, 0);
            now += 13;
            pump(&mut a, &mut b, &mut now);
            assert_eq!(read_all(&mut b, child_b), vec![0x62; 400]);
        }
    }
}
