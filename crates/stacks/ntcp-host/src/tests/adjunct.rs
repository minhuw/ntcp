use super::common::{
    MDL, SECOND as S, STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, Side, drain_icmp_one as drain,
    echo_packet, fragment_packet, input_plain, ip_meta, make_full_side, router_ptb as ptb,
    with_ipv4_options,
};
use super::*;
use std::boxed::Box;

const TIMEOUT: u64 = 3 * S;
const UP: u32 = 1450;
const LEARNED: u32 = 1300;
const FRAG: UdpSend = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };

fn limits(paths: usize) -> DatagramLimits {
    DatagramLimits {
        max_fragments: 8,
        identifiers: IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 4, ipv6_leases: 512 },
        connectionless: ConnectionlessSizing::default(),
        peer_reassembly_ipv4: None,
        peer_reassembly_ipv6: None,
        adjunct: AdjunctLimits { paths, ..AdjunctLimits::default() },
    }
}

fn side_with(local: SocketAddr, id: u64, datagrams: DatagramLimits) -> Side {
    make_full_side(local, id, config(2), datagrams, STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY)
}
fn side(local: SocketAddr, id: u64, paths: usize) -> Side { side_with(local, id, limits(paths)) }
fn open(a: &mut Side, local: SocketAddr, remote: Option<SocketAddr>) -> UdpFlowId {
    a.0.udp_open(&a.1, local, remote, UdpOptions { dscp: 0, hop_limit: 64 }).unwrap()
}
fn send(a: &mut Side, now: u64, flow: UdpFlowId, remote: Option<SocketAddr>) -> Vec<Vec<u8>> {
    let (mut pkt, mut sent) = (vec![0; 8192], Vec::new());
    let rep = a.0.udp_send_datagram(&a.1, now, flow, remote, Some(FRAG), &[0x6b; 3000], &mut pkt, |_, b| {
        sent.push(b.to_vec()); BackendOutcome::Submitted
    }).unwrap();
    assert!(rep.fragments > 1);
    sent
}
fn effective(a: &mut Side, flow: UdpFlowId) -> u32 { a.0.udp_datagram_limits(&a.1, flow, None, Some(FRAG)).unwrap().effective_size }
fn initial(v6: bool) -> u32 { if v6 { 1280 } else { 1024 } }
fn icmp_in(a: &mut Side, now: u64, f: &[u8]) -> IcmpDispatch { a.0.input_icmp(&mut a.1, a.2, now, f, None).unwrap() }
fn outcome(d: IcmpDispatch) -> ProbeOutcome { match d { IcmpDispatch::Completed(IcmpOutcome::Probe(o)) => o, o => panic!("{o:?}") } }

struct Probe { ip: IpMetadata, id: u16, seq: u16, data: Vec<u8>, len: usize }
fn probe(pkt: &[u8]) -> Probe {
    let (ip, proto, payload) = if pkt[0] >> 4 == 4 {
        let p = ntcp_ip::parse_fragment(pkt, false).unwrap();
        assert!(p.fragmentation.is_complete() && p.fragmentation.dont_fragment);
        (p.ip, p.protocol, p.payload)
    } else {
        let p = ntcp_ip6::parse_fragment(pkt).unwrap();
        assert!(p.fragment.is_none());
        (p.ip, p.protocol, p.payload)
    };
    assert_eq!(proto, if ip.source.is_ipv4() { 1 } else { 58 });
    let e = ntcp_icmp::decode_echo(ip, payload).unwrap();
    assert_eq!(e.kind, ntcp_icmp::EchoKind::Request);
    Probe { ip, id: e.identifier, seq: e.sequence, data: e.data.to_vec(), len: pkt.len() }
}
fn reply(p: &Probe, id: u16, data: &[u8], src: IpAddr) -> Vec<u8> {
    echo_packet(ip_meta(src, p.ip.source), ntcp_icmp::EchoKind::Reply, id, p.seq, data)
}
fn exact(p: &Probe) -> Vec<u8> { reply(p, p.id, &p.data, p.ip.destination) }

fn set_path_disabled(a: &mut Side, cap: &Administration, path: path::PathId, now: u64, disabled: bool) {
    let expected = a.0.admin_path(cap, path).unwrap().generation;
    let cand = a.0.admin_validate(cap, now, path::AdminChange {
        target: path::AdminTarget::Path(path), expected, policy: path::AdminPolicy { discovery_disabled: disabled, estimate: None },
    }).unwrap();
    a.0.admin_apply(cap, &mut a.1, cand).unwrap();
}
fn adjunct_report(a: &Side, cap: &Administration, path: path::PathId) -> ClientReport {
    a.0.admin_clients(cap, &a.1, path).unwrap().find(|c| c.client == AdminClient::Adjunct).unwrap()
}
fn learned_side(v6: bool, id: u64) -> (Side, UdpFlowId, path::PathId, u64) {
    let (local, remote) = addresses(v6);
    let mut a = side(local, id, 1);
    let flow = open(&mut a, local, Some(remote));
    let snap = learn(&mut a.0, local, remote, 0, LEARNED);
    let hold = snap.retry_not_before();
    send(&mut a, MDL, flow, None);
    (a, flow, snap.path(), hold)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-10.3
//= type=test
//= reason=IP fragmentation is a packetization layer under unmodified applications here (Host UDP Fragment mode, Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes)), and it relies on Path MTU sharing plus an adjunct: fragments are cut to E, bounded by the shared PathService ordinary budget, which correlated PTBs about fragments and probes lower for every client; the Host-owned ICMP Echo adjunct (crates/stacks/ntcp-host/src/adjunct.rs) probes each path with fragmentation demand using unfragmented Echo Requests (DF on IPv4) carrying an unpredictable identifier, sequence and data nonce, sized by an RFC 4821 section 7.3 search between E (exclusive) and min(first-hop MTU, largest fragmented datagram). Only an exact, timely Echo Reply to a definitely submitted probe raises the path's confirmed lower bound and, under a learned ceiling below it, is offered to PathService::confirm_delivery (NotLarger on an unlearned path); silence and other errors lower only the search's upper bound, and a correlated PTB for a probe is an ordinary trusted decrease. Echo is used despite the preference for forward-only methods because every host implements the responder, the Host verifies its own nonce, and an exact reply proves forward delivery of the unfragmented request; a reply reassembled from fragments proves the same, so the return path limits the result only where the responder cannot deliver its reply at all (the search then stops lower, which is safe). Host tests cover the converging search, silence, forged, stale, mismatched and reassembled replies, a PTB for a probe and publication only under PathService rules; the integration/rfc_host fragment case raises IPv4 E only after a real Echo Reply and draws a real router PTB for a probe above 1280, and adjunct-silence shows that unanswered probes lower nothing.
//# To support IP fragmentation as a Packetization Layer under an unmodified application, an implementation SHOULD rely on the Path MTU sharing described in Section 5.2 plus an adjunct protocol to probe the Path MTU. There are a number of protocols that might be used for the purpose, such as ICMP ECHO and ECHO REPLY, or "traceroute" style UDP datagrams that trigger ICMP messages. Use of ICMP ECHO and ECHO REPLY will probe both forward and return paths, so the sender will only be able to take advantage of the minimum of the two. Other methods that probe only the forward path are preferred if available.
fn retained_demand_drives_a_converging_search_that_raises_e_only_on_replies() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 401, 2);
        let flow = open(&mut a, local, Some(remote));
        let t0 = MDL + 1;
        assert!(!a.0.adjunct_due(MDL) && send(&mut a, t0, flow, None)[0].len() == if v6 { 1280 } else { 1020 });
        assert_eq!((a.0.next_adjunct_deadline(), a.0.adjunct_due(t0)), (Some(t0), true));
        let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
        let (mut now, mut sizes) = (t0, Vec::new());
        while let Some(pkt) = drain(&mut a, now) {
            let p = probe(&pkt);
            assert!(p.ip == ip_meta(local.ip(), remote.ip()) && p.data.len() >= 16 && a.0.adjunct_outstanding() == 1 && drain(&mut a, now).is_none());
            sizes.push(p.len);
            now += S / 10;
            assert_eq!(outcome(icmp_in(&mut a, now, &exact(&p))), ProbeOutcome::Confirmed { size: p.len as u32, published: Some(path::DeliveryConfirmation::NotLarger) });
            assert_eq!((effective(&mut a, flow), a.0.adjunct_confirmed(path)), (p.len as u32, p.len as u32));
        }
        assert_eq!(sizes, if v6 { &[1390, 1445, 1473, 1487, 1494][..] } else { &[1262, 1381, 1441, 1471, 1486, 1493][..] });
        assert!(a.0.adjunct_counters().converged == 1 && !a.0.adjunct_due(now + 3600 * S) && a.0.paths().path_snapshot(path).unwrap().learned_mtu().is_none());
        assert_eq!(send(&mut a, now, flow, None)[0].len(), if v6 { 1488 } else { 1492 });
    }
}

#[test]
fn silence_reply_validation_ptbs_and_outer_options() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        // Silence lowers only search_high; restart waits 600s + fresh demand.
        let mut a = side(local, 402, 1);
        let flow = open(&mut a, local, Some(remote));
        let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
        send(&mut a, MDL, flow, None);
        let (mut now, mut sizes) = (MDL, Vec::new());
        loop {
            if let Some(pkt) = drain(&mut a, now) {
                sizes.push(probe(&pkt).len);
                assert_eq!((effective(&mut a, flow), a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (initial(v6), None));
            } else if let Some(at) = a.0.next_adjunct_deadline().filter(|&at| at > now) {
                assert!(!a.0.adjunct_due(at - 1));
                now = at;
            } else { break; }
        }
        assert!(sizes.windows(2).all(|w| w[1] < w[0]) && a.0.adjunct_counters().converged == 1);
        let conv = now;
        send(&mut a, conv + 10 * S, flow, None);
        assert!(drain(&mut a, conv + 600 * S - 1).is_none() && probe(&drain(&mut a, conv + 600 * S).unwrap()).len == sizes[0]);

        // Forged/stale/uncertain replies rejected; fragmented exact reply certifies delivery.
        let mut a = side(local, 403, 1);
        let flow = open(&mut a, local, Some(remote));
        send(&mut a, MDL, flow, None);
        let now = MDL + 1;
        let p = probe(&drain(&mut a, now).unwrap());
        let other: IpAddr = (if v6 { "2001:db8::9" } else { "192.0.2.9" }).parse().unwrap();
        let (mut alt, mut short) = (p.data.clone(), p.data.clone());
        *alt.last_mut().unwrap() ^= 1; short.pop();
        for forged in [reply(&p, p.id ^ 1, &p.data, remote.ip()), reply(&p, p.id, &alt, remote.ip()), reply(&p, p.id, &short, remote.ip()), reply(&p, p.id, &p.data, other)] {
            assert_eq!(outcome(icmp_in(&mut a, now, &forged)), ProbeOutcome::Unmatched);
        }
        assert_eq!(outcome(icmp_in(&mut a, now + TIMEOUT, &exact(&p))), ProbeOutcome::Unmatched);
        let later = now + TIMEOUT + 1;
        let q = probe(&drain(&mut a, later).unwrap());
        let whole = exact(&q);
        for piece in fragment_packet(&whole, 77, 600) { input_plain(&mut a, later + 1, &piece).unwrap(); }
        assert_eq!((effective(&mut a, flow), outcome(icmp_in(&mut a, later + 2, &whole))), (q.len as u32, ProbeOutcome::Unmatched));

        let mut b = side(local, 404, 1);
        let bf = open(&mut b, local, Some(remote));
        send(&mut b, MDL, bf, None);
        let mut frame = None;
        assert_eq!(b.0.icmp_output(MDL + 1, &mut vec![0; 8192], |_, d| { frame = Some(d.to_vec()); BackendOutcome::Unknown }).unwrap(), Some(BackendOutcome::Unknown));
        assert_eq!((outcome(icmp_in(&mut b, MDL + 2, &exact(&probe(&frame.unwrap())))), effective(&mut b, bf)), (ProbeOutcome::Unmatched, initial(v6)));

        // Probe PTB is an ordinary trusted decrease; foreign quote discarded.
        let mut a = side(local, 405, 1);
        let flow = open(&mut a, local, Some(remote));
        let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
        send(&mut a, MDL, flow, None);
        let pkt = drain(&mut a, MDL + 1).unwrap();
        let (p, mtu) = (probe(&pkt), if v6 { 1350 } else { 1200 });
        let mut foreign = pkt.clone(); foreign[if v6 { 44 } else { 24 }] ^= 0xff;
        assert_eq!(icmp_in(&mut a, MDL + 1, &ptb(&foreign, mtu)), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated)));
        assert_eq!(outcome(icmp_in(&mut a, MDL + 2, &ptb(&pkt, mtu))), ProbeOutcome::TooBig { size: p.len as u32, mtu: Some(mtu), published: Some(path::EstimateChange::Decreased) });
        let hold = a.0.paths().path_snapshot(path).unwrap().retry_not_before();
        let q = probe(&drain(&mut a, hold).unwrap());
        assert!(q.len as u32 > initial(v6) && q.len as u32 <= mtu);
    }

    // Outer IPv4 options on Echo Reply and PTB still match their probes.
    const OUTER: [u8; 20] = [7, 7, 4, 0, 0, 0, 0, 68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let (local, remote) = addresses(false);
    let mut a = side(local, 407, 1);
    let flow = open(&mut a, local, Some(remote));
    send(&mut a, MDL, flow, None);
    let p = probe(&drain(&mut a, MDL + 1).unwrap());
    assert!(matches!(outcome(icmp_in(&mut a, MDL + 1, &with_ipv4_options(&exact(&p), &OUTER))), ProbeOutcome::Confirmed { size, .. } if size as usize == p.len));
    let pkt = drain(&mut a, MDL + 1 + S / 10).unwrap();
    assert_eq!(outcome(icmp_in(&mut a, MDL + 2 + S / 10, &with_ipv4_options(&ptb(&pkt, 1200), &OUTER))),
        ProbeOutcome::TooBig { size: probe(&pkt).len as u32, mtu: Some(1200), published: Some(path::EstimateChange::Decreased) });
}

#[test]
fn path_publication_bounds_entropy_and_source_routed_isolation() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        // Published only past hold under learned ceiling.
        let mut a = side(local, 406, 1);
        let flow = open(&mut a, local, Some(remote));
        let snap = learn(&mut a.0, local, remote, 0, 1280);
        let hold = snap.retry_not_before();
        send(&mut a, MDL, flow, None);
        assert!(drain(&mut a, hold - 1).is_none());
        let (mut now, mut pubs) = (hold, Vec::new());
        while let Some(pkt) = drain(&mut a, now) {
            now += 1;
            let ProbeOutcome::Confirmed { size, published: r } = outcome(icmp_in(&mut a, now, &exact(&probe(&pkt)))) else { panic!() };
            assert_eq!(r.unwrap(), if size <= 1280 { path::DeliveryConfirmation::NotLarger } else { path::DeliveryConfirmation::Raised });
            pubs.push(size);
        }
        assert_eq!(a.0.paths().path_snapshot(snap.path()).unwrap().learned_mtu(), pubs.into_iter().max());

        // Bounded adjunct table (1 slot): drops while outstanding, LRU replaces once answered.
        let second: SocketAddr = (if v6 { "[2001:db8::3]:8080" } else { "192.0.2.3:8080" }).parse().unwrap();
        let mut a = side(local, 408, 1);
        let flow = open(&mut a, local, None);
        send(&mut a, MDL, flow, Some(remote));
        let p = probe(&drain(&mut a, MDL).unwrap());
        send(&mut a, MDL + 1, flow, Some(second));
        assert_eq!((a.0.adjunct_counters().demand_dropped, drain(&mut a, MDL + 1)), (1, None));
        icmp_in(&mut a, MDL + 2, &exact(&p));
        send(&mut a, MDL + 3, flow, Some(second));
        assert_eq!(probe(&drain(&mut a, MDL + 3).unwrap()).ip.destination, second.ip());
    }
    // Config validation + entropy failure retry.
    let (paths, mut l) = managed_limits(&config(2), 1, 1, 1, 4, 1).unwrap();
    l.datagrams = limits(1);
    assert!(matches!(Host::new(ContextId::new(9), paths, l, config(2).connection.timebase, [1; 16]), Err(Error::Capacity)));
    l.datagrams.adjunct.restart_seconds = 299;
    assert_eq!(l.datagrams.validate(), Err(Error::Capacity));

    let (local, remote) = addresses(false);
    let mut a = side(local, 409, 1);
    let flow = open(&mut a, local, Some(remote));
    send(&mut a, MDL, flow, None);
    a.0.set_entropy(Box::new(|_| Err(EntropyError)));
    assert_eq!(a.0.icmp_output(MDL, &mut vec![0; 8192], |_, _| panic!()), Ok(Some(BackendOutcome::NotSubmitted)));
    assert_eq!((a.0.adjunct_counters().not_sent, a.0.next_adjunct_deadline()), (1, Some(MDL + TIMEOUT)));

    // IPv4 fragments grow to 1276 under learned 1280 ceiling.
    let mut a = side(local, 407, 1);
    let flow = open(&mut a, local, Some(remote));
    let snap = learn(&mut a.0, local, remote, 0, 1280);
    send(&mut a, MDL, flow, None);
    let mut now = snap.retry_not_before();
    while let Some(pkt) = drain(&mut a, now) {
        let p = probe(&pkt); now += 1;
        if p.len <= 1280 { icmp_in(&mut a, now, &exact(&p)); }
        else { icmp_in(&mut a, now, &ptb(&pkt, 1280)); now = now.max(a.0.paths().path_snapshot(snap.path()).unwrap().retry_not_before()); }
    }
    assert!(effective(&mut a, flow) >= 1276 && send(&mut a, now, flow, None)[0].len() == 1276);

    // Source-routed Echo Replies neither feed nor use the adjunct.
    let IpAddr::V4(peer) = remote.ip() else { unreachable!() };
    let hop = [203, 0, 113, 9];
    let mut a = side_with(local, 411, DatagramLimits { peer_reassembly_ipv4: Some(4096), ..limits(1) });
    a.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    let drain_all = |a: &mut Side, t| {
        let mut fs = Vec::new();
        assert_eq!(a.0.icmp_output(t, &mut vec![0; 8192], |_, b| { fs.push(b.to_vec()); BackendOutcome::Submitted }).unwrap(), Some(BackendOutcome::Submitted));
        fs
    };
    let in_echo = |a: &mut Side, t, hops: &[[u8; 4]], data: &[u8]| {
        let mut pkt = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 9, 9, data);
        if !hops.is_empty() {
            let len = 3 + 4 * hops.len();
            let mut opt = vec![131, len as u8, len as u8 + 1];
            opt.extend(hops.iter().flatten());
            opt.resize(len.div_ceil(4) * 4, 0);
            pkt = with_ipv4_options(&pkt, &opt);
        }
        assert_eq!(input_plain(a, t, &pkt), Ok(ntcp::InputDisposition::Processed));
    };
    let mut now = MDL + 1;
    for hops in [&[hop][..], &[hop, peer.octets()]] {
        in_echo(&mut a, now, hops, &[1; 1400]);
        assert!(drain_all(&mut a, now).len() > 1 && a.0.adjunct_paths() == 0);
    }
    in_echo(&mut a, now, &[], &[2; 1400]);
    assert!(drain_all(&mut a, now).len() > 1);
    while let Some(pkt) = drain(&mut a, now) { now += S / 10; icmp_in(&mut a, now, &exact(&probe(&pkt))); }
    in_echo(&mut a, now, &[], &[3; 1072]);
    assert_eq!(drain_all(&mut a, now).len(), 1);
    let cap = a.0.administration();
    let path = a.0.admin_paths(&cap).unwrap().map(|p| p.snapshot.path()).find(|&p| a.0.adjunct_confirmed(p) > 1024).unwrap();
    for hops in [&[hop, peer.octets()][..], &[hop]] {
        in_echo(&mut a, now, hops, &[4; 1072]);
        let rep = a.0.admin_clients(&cap, &a.1, path).unwrap().find(|c| matches!(c.client, AdminClient::Echo { .. })).unwrap();
        if hops.len() == 2 { assert_eq!((rep.client, rep.usable_ip_packet), (AdminClient::Echo { queued: 1 }, Some(1024))); }
        else { assert_eq!(rep.client, AdminClient::Echo { queued: 0 }); }
        assert!(drain_all(&mut a, now).iter().all(|f| f.len() <= 1024));
    }
}

#[test]
fn administrative_search_transitions_and_discovery_disable_policy() {
    use ntcp::{AdministrativeClip, AdministrativeDeferral, AdministrativeSearch};
    for v6 in [false, true] {
        // Upward set waits for hold, then targeted probe raises to UP and no further.
        let (mut a, _flow, path, hold) = learned_side(v6, 430 + u64::from(v6));
        let cap = a.0.administration();
        super::admin::set_estimate(&mut a, &cap, MDL + 1, path, Some(UP)).unwrap();
        assert!(drain(&mut a, hold - 1).is_none() && adjunct_report(&a, &cap, path).search == Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::Hold) }));
        let p = probe(&drain(&mut a, hold).unwrap());
        assert_eq!((p.len as u32, adjunct_report(&a, &cap, path).search), (UP, Some(AdministrativeSearch::Attempted { target: UP, size: UP, clipped: None })));
        assert_eq!(outcome(icmp_in(&mut a, hold + 1, &exact(&p))), ProbeOutcome::Confirmed { size: UP, published: Some(path::DeliveryConfirmation::Raised) });
        let mut now = hold + 2;
        while let Some(pkt) = drain(&mut a, now) { let pr = probe(&pkt); assert!(pr.len as u32 <= UP); now += 1; icmp_in(&mut a, now, &exact(&pr)); }
        assert_eq!((a.0.adjunct_counters().converged, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (1, Some(UP)));

        // Failed targeted probe is not reopened by clear+re-set; converged waits for demand + cooldown.
        let (mut a, flow, path, hold) = learned_side(v6, 440 + u64::from(v6));
        let cap = a.0.administration();
        super::admin::set_estimate(&mut a, &cap, MDL + 1, path, Some(UP)).unwrap();
        assert_eq!(probe(&drain(&mut a, hold).unwrap()).len as u32, UP);
        let mut now = hold + TIMEOUT;
        a.0.service_changes(&mut a.1, now).unwrap();
        for v in [None, Some(UP)] { super::admin::set_estimate(&mut a, &cap, now, path, v).unwrap(); }
        let mut sizes = Vec::new();
        while let Some(pkt) = drain(&mut a, now) {
            let pr = probe(&pkt);
            if sizes.is_empty() { assert_eq!((pr.len as u32, adjunct_report(&a, &cap, path).search), (UP - 1, Some(AdministrativeSearch::Attempted { target: UP, size: UP - 1, clipped: Some(AdministrativeClip::SearchHigh) }))); }
            sizes.push(pr.len as u32);
            if pr.len as u32 <= 1400 { now += 1; icmp_in(&mut a, now, &exact(&pr)); }
            else { now += TIMEOUT; a.0.service_changes(&mut a.1, now).unwrap(); }
        }
        let conv = now;
        assert!(sizes.iter().all(|&s| s < UP) && a.0.adjunct_confirmed(path) > LEARNED && a.0.adjunct_confirmed(path) <= 1400);
        for v in [None, Some(UP)] { super::admin::set_estimate(&mut a, &cap, now, path, v).unwrap(); }
        assert_eq!(drain(&mut a, now), None);
        assert_eq!(adjunct_report(&a, &cap, path).search, Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::DataOrWindow) }));
        send(&mut a, now + 1, flow, None);
        a.0.service_changes(&mut a.1, now + 2).unwrap();
        assert_eq!((adjunct_report(&a, &cap, path).search, a.0.next_adjunct_deadline()), (Some(AdministrativeSearch::Pending { target: UP, deferred: Some(AdministrativeDeferral::Cooldown) }), Some(conv + 600 * S)));

        // Policy revision voids in-flight reply; PTB sent before disable still lowers; disable stops probing.
        let (local, remote) = addresses(v6);
        let mut a = side(local, 450 + u64::from(v6), 1);
        let flow = open(&mut a, local, Some(remote));
        let (path, cap) = (a.0.udp_path_limits(&a.1, flow, None).unwrap().path, a.0.administration());
        send(&mut a, MDL, flow, None);
        let p = probe(&drain(&mut a, MDL).unwrap());
        set_path_disabled(&mut a, &cap, path, MDL + 1, true);
        set_path_disabled(&mut a, &cap, path, MDL + 1, false);
        assert_eq!((outcome(icmp_in(&mut a, MDL + 2, &exact(&p))), a.0.adjunct_confirmed(path), a.0.adjunct_due(MDL + 2)), (ProbeOutcome::Unmatched, 0, true));

        let mut a = side(local, 455 + u64::from(v6), 1);
        let flow = open(&mut a, local, Some(remote));
        let (path, cap) = (a.0.udp_path_limits(&a.1, flow, None).unwrap().path, a.0.administration());
        send(&mut a, MDL, flow, None);
        let pkt = drain(&mut a, MDL).unwrap();
        set_path_disabled(&mut a, &cap, path, MDL + 1, true);
        let mtu = if v6 { 1350 } else { 1200 };
        assert_eq!(outcome(icmp_in(&mut a, MDL + 2, &ptb(&pkt, mtu))), ProbeOutcome::TooBig { size: probe(&pkt).len as u32, mtu: Some(mtu), published: Some(path::EstimateChange::Decreased) });
        let hold = a.0.paths().path_snapshot(path).unwrap().retry_not_before();
        assert!(drain(&mut a, hold).is_none());
        set_path_disabled(&mut a, &cap, path, hold, false);
        assert!(drain(&mut a, hold).is_some());
    }
}
