use super::common::{
    MDL, SECOND as S, STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, Side, admin_set_path, apol,
    drain_icmp_frames, drain_icmp_one as drain, echo_packet, fragment_packet, icmp_in, input_plain,
    ip_meta, learned_of, make_full_side, open_udp, p_snap, router_ptb as ptb, std_datagrams, svc,
    u_path, udp_dgram_sub, v4_addr, with_ipv4_options,
};
use super::*;
use std::boxed::Box;

const TIMEOUT: u64 = 3 * S;
const UP: u32 = 1450;
const LEARNED: u32 = 1300;
const FRAG: UdpSend = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };

fn side_with(local: SocketAddr, id: u64, d: DatagramLimits) -> Side { make_full_side(local, id, config(2), d, STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY) }
fn side(local: SocketAddr, id: u64, paths: usize) -> Side { side_with(local, id, std_datagrams(1024, false, paths)) }
fn send(a: &mut Side, now: u64, flow: UdpFlowId, r: Option<SocketAddr>) -> Vec<Vec<u8>> {
    let (rep, sent) = udp_dgram_sub(a, now, flow, r, Some(FRAG), &[0x6b; 3000]);
    assert!(rep.unwrap().fragments > 1); sent
}
fn eff(a: &mut Side, flow: UdpFlowId) -> u32 { a.0.udp_datagram_limits(&a.1, flow, None, Some(FRAG)).unwrap().effective_size }
fn init(v6: bool) -> u32 { if v6 { 1280 } else { 1024 } }
fn outcome(d: IcmpDispatch) -> ProbeOutcome { match d { IcmpDispatch::Completed(IcmpOutcome::Probe(o)) => o, o => panic!("{o:?}") } }
struct Probe { ip: IpMetadata, id: u16, seq: u16, data: Vec<u8>, len: usize }
fn probe(pkt: &[u8]) -> Probe {
    let (ip, proto, pay) = if pkt[0] >> 4 == 4 { let p = ntcp_ip::parse_fragment(pkt, false).unwrap(); assert!(p.fragmentation.is_complete() && p.fragmentation.dont_fragment); (p.ip, p.protocol, p.payload) }
        else { let p = ntcp_ip6::parse_fragment(pkt).unwrap(); assert!(p.fragment.is_none()); (p.ip, p.protocol, p.payload) };
    let e = ntcp_icmp::decode_echo(ip, pay).unwrap();
    assert!(proto == if ip.source.is_ipv4() { 1 } else { 58 } && e.kind == ntcp_icmp::EchoKind::Request);
    Probe { ip, id: e.identifier, seq: e.sequence, data: e.data.to_vec(), len: pkt.len() }
}
fn reply(p: &Probe, id: u16, data: &[u8], src: IpAddr) -> Vec<u8> { echo_packet(ip_meta(src, p.ip.source), ntcp_icmp::EchoKind::Reply, id, p.seq, data) }
fn exact(p: &Probe) -> Vec<u8> { reply(p, p.id, &p.data, p.ip.destination) }
fn adj_rep(a: &Side, cap: &Administration, path: path::PathId) -> ClientReport { a.0.admin_clients(cap, &a.1, path).unwrap().find(|c| c.client == AdminClient::Adjunct).unwrap() }
fn learned_side(v6: bool, id: u64) -> (Side, UdpFlowId, path::PathId, u64) {
    let (local, remote) = addresses(v6);
    let mut a = side(local, id, 1);
    let (flow, snap) = (open_udp(&mut a, local, Some(remote), 0), learn(&mut a.0, local, remote, 0, LEARNED));
    send(&mut a, MDL, flow, None); (a, flow, snap.path(), snap.retry_not_before())
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-10.3
//= type=test
//= reason=IP fragmentation is a packetization layer under unmodified applications here (Host UDP Fragment mode, Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes)), and it relies on Path MTU sharing plus an adjunct: fragments are cut to E, bounded by the shared PathService ordinary budget, which correlated PTBs about fragments and probes lower for every client; the Host-owned ICMP Echo adjunct (crates/stacks/ntcp-host/src/adjunct.rs) probes each path with fragmentation demand using unfragmented Echo Requests (DF on IPv4) carrying an unpredictable identifier, sequence and data nonce, sized by an RFC 4821 section 7.3 search between E (exclusive) and min(first-hop MTU, largest fragmented datagram). Only an exact, timely Echo Reply to a definitely submitted probe raises the path's confirmed lower bound and, under a learned ceiling below it, is offered to PathService::confirm_delivery (NotLarger on an unlearned path); silence and other errors lower only the search's upper bound, and a correlated PTB for a probe is an ordinary trusted decrease. Echo is used despite the preference for forward-only methods because every host implements the responder, the Host verifies its own nonce, and an exact reply proves forward delivery of the unfragmented request; a reply reassembled from fragments proves the same, so the return path limits the result only where the responder cannot deliver its reply at all (the search then stops lower, which is safe). Host tests cover the converging search, silence, forged, stale, mismatched and reassembled replies, a PTB for a probe and publication only under PathService rules; the integration/rfc_host fragment case raises IPv4 E only after a real Echo Reply and draws a real router PTB for a probe above 1280, and adjunct-silence shows that unanswered probes lower nothing.
//# To support IP fragmentation as a Packetization Layer under an unmodified application, an implementation SHOULD rely on the Path MTU sharing described in Section 5.2 plus an adjunct protocol to probe the Path MTU. There are a number of protocols that might be used for the purpose, such as ICMP ECHO and ECHO REPLY, or "traceroute" style UDP datagrams that trigger ICMP messages. Use of ICMP ECHO and ECHO REPLY will probe both forward and return paths, so the sender will only be able to take advantage of the minimum of the two. Other methods that probe only the forward path are preferred if available.
fn retained_demand_drives_a_converging_search_that_raises_e_only_on_replies() {
    for v6 in [false, true] {
        let ((local, remote), t0) = (addresses(v6), MDL + 1);
        let mut a = side(local, 401, 2);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        assert!(!a.0.adjunct_due(MDL) && send(&mut a, t0, flow, None)[0].len() == if v6 { 1280 } else { 1020 });
        let (path, mut now, mut sizes) = (u_path(&mut a, flow), t0, Vec::new());
        while let Some(pkt) = drain(&mut a, now) {
            let p = probe(&pkt);
            assert!(p.ip == ip_meta(local.ip(), remote.ip()) && p.data.len() >= 16 && a.0.adjunct_outstanding() == 1 && drain(&mut a, now).is_none());
            sizes.push(p.len); now += S / 10;
            assert_eq!((outcome(icmp_in(&mut a, now, &exact(&p))), eff(&mut a, flow), a.0.adjunct_confirmed(path)), (ProbeOutcome::Confirmed { size: p.len as u32, published: Some(path::DeliveryConfirmation::NotLarger) }, p.len as u32, p.len as u32));
        }
        assert!(sizes == if v6 { &[1390, 1445, 1473, 1487, 1494][..] } else { &[1262, 1381, 1441, 1471, 1486, 1493][..] } && a.0.adjunct_counters().converged == 1 && learned_of(&a, path).is_none() && send(&mut a, now, flow, None)[0].len() == if v6 { 1488 } else { 1492 });
    }
}

#[test]
fn silence_forgeries_ptbs_publication_bounds_and_source_routed_isolation() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 402, 1);
        let (flow, mut now, mut sizes) = (open_udp(&mut a, local, Some(remote), 0), MDL, Vec::new());
        let path = u_path(&mut a, flow); send(&mut a, MDL, flow, None);
        loop {
            if let Some(pkt) = drain(&mut a, now) { sizes.push(probe(&pkt).len); assert_eq!((eff(&mut a, flow), learned_of(&a, path)), (init(v6), None)); }
            else if let Some(at) = a.0.next_adjunct_deadline().filter(|&at| at > now) { now = at; } else { break; }
        }
        assert!(sizes.windows(2).all(|w| w[1] < w[0]) && a.0.adjunct_counters().converged == 1);
        send(&mut a, now + 10 * S, flow, None);
        assert!(drain(&mut a, now + 600 * S - 1).is_none() && probe(&drain(&mut a, now + 600 * S).unwrap()).len == sizes[0]);

        // Forged/stale/uncertain replies rejected; fragmented exact reply certifies; probe PTB lowers path.
        let mut a = side(local, 403, 1);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let path = u_path(&mut a, flow); send(&mut a, MDL, flow, None);
        let p = probe(&drain(&mut a, MDL + 1).unwrap());
        let (mut alt, mut short, other) = (p.data.clone(), p.data.clone(), (if v6 { "2001:db8::9" } else { "192.0.2.9" }).parse().unwrap());
        (*alt.last_mut().unwrap() ^= 1, short.pop());
        for f in [reply(&p, p.id ^ 1, &p.data, remote.ip()), reply(&p, p.id, &alt, remote.ip()), reply(&p, p.id, &short, remote.ip()), reply(&p, p.id, &p.data, other)] {
            assert_eq!(outcome(icmp_in(&mut a, MDL + 1, &f)), ProbeOutcome::Unmatched);
        }
        assert_eq!(outcome(icmp_in(&mut a, MDL + 1 + TIMEOUT, &exact(&p))), ProbeOutcome::Unmatched);
        let later = MDL + 2 + TIMEOUT;
        let q = probe(&drain(&mut a, later).unwrap());
        let whole = exact(&q);
        for pc in fragment_packet(&whole, 77, 600) { input_plain(&mut a, later + 1, &pc).unwrap(); }
        assert_eq!((eff(&mut a, flow), outcome(icmp_in(&mut a, later + 2, &whole))), (q.len as u32, ProbeOutcome::Unmatched));
        let pkt = drain(&mut a, later + 3).unwrap();
        let (pr, mtu, mut foreign) = (probe(&pkt), if v6 { 1350 } else { 1200 }, pkt.clone());
        foreign[if v6 { 44 } else { 24 }] ^= 0xff;
        assert_eq!((icmp_in(&mut a, later + 3, &ptb(&foreign, mtu)), outcome(icmp_in(&mut a, later + 4, &ptb(&pkt, mtu)))), (IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated)), ProbeOutcome::TooBig { size: pr.len as u32, mtu: Some(mtu), published: Some(path::EstimateChange::Decreased) }));
        let hold = p_snap(&a, path).retry_not_before();
        assert!(drain(&mut a, hold - 1).is_none());
        let mut now = hold;
        while let Some(pkt) = drain(&mut a, now) { now += 1; assert!(matches!(outcome(icmp_in(&mut a, now, &exact(&probe(&pkt)))), ProbeOutcome::Confirmed { .. })); }
        assert!(learned_of(&a, path).unwrap() >= mtu);

        let (mut b, mut frame) = (side(local, 404, 1), None);
        let bf = open_udp(&mut b, local, Some(remote), 0); send(&mut b, MDL, bf, None);
        assert_eq!(b.0.icmp_output(MDL + 1, &mut vec![0; 8192], |_, d| { frame = Some(d.to_vec()); BackendOutcome::Unknown }).unwrap(), Some(BackendOutcome::Unknown));
        assert_eq!((outcome(icmp_in(&mut b, MDL + 2, &exact(&probe(&frame.unwrap())))), eff(&mut b, bf)), (ProbeOutcome::Unmatched, init(v6)));

        // 1-slot adjunct table drops while outstanding & LRU-replaces after reply.
        let second: SocketAddr = (if v6 { "[2001:db8::3]:8080" } else { "192.0.2.3:8080" }).parse().unwrap();
        let mut a = side(local, 408, 1);
        let u = open_udp(&mut a, local, None, 0);
        send(&mut a, MDL, u, Some(remote));
        let p = probe(&drain(&mut a, MDL).unwrap());
        send(&mut a, MDL + 1, u, Some(second));
        assert_eq!((a.0.adjunct_counters().demand_dropped, drain(&mut a, MDL + 1)), (1, None));
        icmp_in(&mut a, MDL + 2, &exact(&p)); send(&mut a, MDL + 3, u, Some(second));
        assert_eq!(probe(&drain(&mut a, MDL + 3).unwrap()).ip.destination, second.ip());
    }
    // Outer IPv4 options, config validation, entropy failure retry, and source-routed Echo Reply isolation.
    let (local, remote) = addresses(false);
    const OUTER: [u8; 20] = [7, 7, 4, 0, 0, 0, 0, 68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut a = side(local, 407, 1);
    let flow = open_udp(&mut a, local, Some(remote), 0); send(&mut a, MDL, flow, None);
    let p = probe(&drain(&mut a, MDL + 1).unwrap());
    assert!(matches!(outcome(icmp_in(&mut a, MDL + 1, &with_ipv4_options(&exact(&p), &OUTER))), ProbeOutcome::Confirmed { size, .. } if size as usize == p.len));
    let pkt = drain(&mut a, MDL + 1 + S / 10).unwrap();
    assert_eq!(outcome(icmp_in(&mut a, MDL + 2 + S / 10, &with_ipv4_options(&ptb(&pkt, 1200), &OUTER))), ProbeOutcome::TooBig { size: probe(&pkt).len as u32, mtu: Some(1200), published: Some(path::EstimateChange::Decreased) });

    let mut bad = std_datagrams(1024, false, 1); bad.adjunct.restart_seconds = 299;
    assert_eq!(bad.validate(), Err(Error::Capacity));
    let mut a = side(local, 409, 1);
    let flow = open_udp(&mut a, local, Some(remote), 0); send(&mut a, MDL, flow, None);
    a.0.set_entropy(Box::new(|_| Err(EntropyError)));
    assert_eq!((a.0.icmp_output(MDL, &mut vec![0; 8192], |_, _| panic!()), a.0.adjunct_counters().not_sent, a.0.next_adjunct_deadline()), (Ok(Some(BackendOutcome::NotSubmitted)), 1, Some(MDL + TIMEOUT)));

    let (mut a, hop, peer) = (side_with(local, 411, std_datagrams(1024, true, 1)), [203, 0, 113, 9], v4_addr(remote.ip()).octets());
    a.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    let in_echo = |a: &mut Side, t, hops: &[[u8; 4]], data: &[u8]| {
        let mut p = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 9, 9, data);
        if !hops.is_empty() { let l = 3 + 4 * hops.len(); let mut o = vec![131, l as u8, l as u8 + 1]; o.extend(hops.iter().flatten()); o.resize(l.div_ceil(4) * 4, 0); p = with_ipv4_options(&p, &o); }
        assert_eq!(input_plain(a, t, &p), Ok(ntcp::InputDisposition::Processed));
    };
    let mut now = MDL + 1;
    in_echo(&mut a, now, &[hop], &[1; 1400]); assert!(drain_icmp_frames(&mut a, now).unwrap().unwrap().len() > 1 && a.0.adjunct_paths() == 0);
    in_echo(&mut a, now, &[], &[2; 1400]); assert!(drain_icmp_frames(&mut a, now).unwrap().unwrap().len() > 1);
    while let Some(pkt) = drain(&mut a, now) { now += S / 10; icmp_in(&mut a, now, &exact(&probe(&pkt))); }
    in_echo(&mut a, now, &[], &[3; 1072]); assert_eq!(drain_icmp_frames(&mut a, now).unwrap().unwrap().len(), 1);
    in_echo(&mut a, now, &[hop, peer], &[4; 1072]); assert!(drain_icmp_frames(&mut a, now).unwrap().unwrap().iter().all(|f| f.len() <= 1024));
}

#[test]
fn administrative_search_transitions_and_discovery_disable_policy() {
    use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch};
    for v6 in [false, true] {
        let (mut a, _, path, hold) = learned_side(v6, 430 + u64::from(v6));
        let cap = a.0.administration();
        admin_set_path(&mut a, MDL + 1, path, apol(false, Some(UP))).unwrap();
        assert!(drain(&mut a, hold - 1).is_none() && adj_rep(&a, &cap, path).search == Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::Hold) }));
        let p = probe(&drain(&mut a, hold).unwrap());
        assert_eq!((p.len as u32, adj_rep(&a, &cap, path).search, outcome(icmp_in(&mut a, hold + 1, &exact(&p))), learned_of(&a, path)), (UP, Some(AdministrativeSearch::Attempted { target: UP, size: UP, clipped: None }), ProbeOutcome::Confirmed { size: UP, published: Some(path::DeliveryConfirmation::Raised) }, Some(UP)));

        let (mut a, flow, path, hold) = learned_side(v6, 440 + u64::from(v6));
        let cap = a.0.administration();
        admin_set_path(&mut a, MDL + 1, path, apol(false, Some(UP))).unwrap();
        assert_eq!(probe(&drain(&mut a, hold).unwrap()).len as u32, UP);
        let mut now = hold + TIMEOUT; svc(&mut a, now);
        for v in [None, Some(UP)] { admin_set_path(&mut a, now, path, apol(false, v)).unwrap(); }
        let mut first = true;
        while let Some(pkt) = drain(&mut a, now) {
            let pr = probe(&pkt);
            if first { assert_eq!((pr.len as u32, adj_rep(&a, &cap, path).search), (UP - 1, Some(AdministrativeSearch::Attempted { target: UP, size: UP - 1, clipped: Some(AdministrativeClip::SearchHigh) }))); first = false; }
            if pr.len as u32 <= 1400 { now += 1; icmp_in(&mut a, now, &exact(&pr)); } else { now += TIMEOUT; svc(&mut a, now); }
        }
        let conv = now;
        for v in [None, Some(UP)] { admin_set_path(&mut a, now, path, apol(false, v)).unwrap(); }
        assert_eq!((drain(&mut a, now), adj_rep(&a, &cap, path).search), (None, Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::DataOrWindow) })));
        send(&mut a, now + 1, flow, None); svc(&mut a, now + 2);
        assert_eq!((adj_rep(&a, &cap, path).search, a.0.next_adjunct_deadline()), (Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::Cooldown) }), Some(conv + 600 * S)));

        let (local, remote) = addresses(v6);
        let mut a = side(local, 450 + u64::from(v6), 1);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let path = u_path(&mut a, flow); send(&mut a, MDL, flow, None);
        let (pkt, mtu) = (drain(&mut a, MDL).unwrap(), if v6 { 1350 } else { 1200 });
        admin_set_path(&mut a, MDL + 1, path, apol(true, None)).unwrap();
        assert_eq!(outcome(icmp_in(&mut a, MDL + 2, &ptb(&pkt, mtu))), ProbeOutcome::TooBig { size: probe(&pkt).len as u32, mtu: Some(mtu), published: Some(path::EstimateChange::Decreased) });
        let h2 = p_snap(&a, path).retry_not_before();
        assert!(drain(&mut a, h2).is_none());
        admin_set_path(&mut a, h2, path, apol(false, None)).unwrap();
        let p2 = probe(&drain(&mut a, h2).unwrap());
        admin_set_path(&mut a, h2 + 1, path, apol(true, None)).unwrap(); admin_set_path(&mut a, h2 + 1, path, apol(false, None)).unwrap();
        assert_eq!((outcome(icmp_in(&mut a, h2 + 2, &exact(&p2))), a.0.adjunct_due(h2 + 2)), (ProbeOutcome::Unmatched, true));
    }
}
