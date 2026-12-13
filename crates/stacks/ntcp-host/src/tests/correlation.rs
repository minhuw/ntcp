use super::common::ip_header_len;
use super::*;
use crate::ledger::Ledger;
use path::PathId;

const H: u64 = 400;

fn limits(datagram_evidence: usize) -> LedgerLimits {
    LedgerLimits { owners: 3, history_per_owner: 3, concurrent_attempts: 4, datagram_evidence, feedback_horizon: H }
}

fn fixture() -> (LinkId, [PathId; 2]) {
    let cfg = config(2);
    let (local, remote) = addresses(false);
    let (mut host, mut ep, ing) = managed(local, 1200, cfg.clone());
    let a = ep.connect_with_path_provider(0, local, SocketAddr::new(remote.ip(), 8080), options(&cfg, 0), &mut host).unwrap();
    let b = ep.connect_with_path_provider(0, local, SocketAddr::new(remote.ip(), 8081), options(&cfg, 46), &mut host).unwrap();
    let (pa, pb) = (host.binding(a).unwrap().snapshot.path(), host.binding(b).unwrap().snapshot.path());
    assert_ne!(pa, pb);
    (ing.link(), [pa, pb])
}

fn v4(n: u8) -> IpAddr { IpAddr::V4(core::net::Ipv4Addr::new(192, 0, 2, n)) }

fn key(e: &Evidence) -> QuoteKey {
    QuoteKey {
        source: e.source, destination: e.destination, header_len: e.header_len, packet_len: e.packet_len, protocol: e.protocol,
        transport: match e.transport {
            Selector::Tcp { source_port, destination_port, start, .. } => QuotedSelector::Tcp { source_port, destination_port, sequence: start },
            Selector::Udp { source_port, destination_port, length, checksum } => QuotedSelector::Udp { source_port, destination_port, length, checksum },
            Selector::UdpFirstFragment { source_port, destination_port, length, checksum } => QuotedSelector::UdpFirstFragment { source_port, destination_port, length, checksum },
            Selector::Fragment { offset, more, prefix, .. } => QuotedSelector::Fragment { offset, more, prefix },
            Selector::Other => QuotedSelector::Other,
        },
    }
}

fn commit(ledger: &mut Ledger, e: Evidence, now: u64) -> bool {
    let Ok(idx) = ledger.admit(e.owner) else { return false };
    let Ok(tkt) = ledger.reserve_group(idx, &[e]) else { return false };
    assert_eq!(ledger.seal(tkt, now, false), 1);
    true
}

fn datagram(link: LinkId, generation: u64, path: PathId, length: u16, checksum: u16) -> Evidence {
    Evidence {
        link, path, owner: Owner::Datagram { flow: 0, generation }, source: v4(1), destination: v4(2), dscp: 0,
        header_len: 20, packet_len: 20 + u32::from(length), protocol: 17,
        transport: Selector::Udp { source_port: 5000, destination_port: 7, length, checksum },
    }
}

#[test]
fn lossy_history_is_zoned_and_only_denies() {
    let (link, paths_id) = fixture();
    // Folded link-local history denies only within its own zone.
    let mut ps = PathService::new(ContextId::new(9), path::Limits { links: 2, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 }, [1; 16]).unwrap();
    let (la, lb) = (ps.register_link(InterfaceKey(1), 1500).unwrap(), ps.register_link(InterfaceKey(2), 1500).unwrap());
    let sent = |l, flow| Evidence {
        link: l, path: paths_id[0], owner: Owner::Datagram { flow, generation: 1 },
        source: "fe80::1".parse().unwrap(), destination: "fe80::2".parse().unwrap(), dscp: 0, header_len: 40, packet_len: 1048, protocol: 17,
        transport: Selector::Udp { source_port: 1000, destination_port: 8080, length: 1008, checksum: 0x1234 },
    };
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let released = sent(lb, 1);
    assert!(commit(&mut ledger, released, 1));
    let idx = ledger.owner_index(released.owner).unwrap();
    assert!(ledger.release_owner(idx, 2));
    let live = sent(la, 0);
    assert!(commit(&mut ledger, live, 3));
    let q = key(&live);
    let on_a = ledger.correlate_in(4, &q, Some(la));
    assert_eq!((on_a.matches, on_a.summarized, on_a.path, on_a.owner.map(|r| r.evidence.owner)), (1, false, Some(paths_id[0]), Some(live.owner)));
    let on_b = ledger.correlate_in(4, &q, Some(lb));
    assert_eq!((on_b.matches, on_b.summarized, on_b.path, on_b.owner), (0, true, None, None));

    // Exact match agreeing with summary allows path-level action only; summary alone proves nothing.
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let p = paths_id[0];
    assert!(commit(&mut ledger, datagram(link, 1, p, 1308, 0x1111), 1) && commit(&mut ledger, datagram(link, 1, p, 1408, 0x2222), 2));
    let idx = ledger.owner_index(datagram(link, 1, p, 0, 0).owner).unwrap();
    assert!(ledger.release_owner(idx, 3));
    let lossy = ledger.correlate(4, &key(&datagram(link, 0, p, 1358, 0x1234)));
    assert_eq!((lossy.matches, lossy.summarized, lossy.path, lossy.owner), (0, true, None, None));
    let next = datagram(link, 2, p, 1408, 0x2222);
    assert!(commit(&mut ledger, next, 5));
    let both = ledger.correlate(6, &key(&next));
    assert_eq!((both.matches, both.summarized, both.path, both.owner), (1, true, Some(p), None));
    let after = ledger.correlate(2 + H, &key(&next));
    assert_eq!((after.matches, after.summarized, after.path, after.owner.map(|r| r.evidence.owner)), (1, false, Some(p), Some(next.owner)));

    // Exact match with summary on another path allows no path action; `either` withdraws agreement.
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let old = datagram(link, 1, paths_id[0], 1408, 0x2222);
    assert!(commit(&mut ledger, old, 1));
    let idx = ledger.owner_index(old.owner).unwrap();
    assert!(ledger.release_owner(idx, 2));
    let next = datagram(link, 2, paths_id[1], 1408, 0x2222);
    assert!(commit(&mut ledger, next, 3));
    let c = ledger.correlate(4, &key(&next));
    assert_eq!((c.matches, c.summarized, c.path, c.owner), (1, true, None, None));
    assert!(commit(&mut ledger, datagram(link, 2, paths_id[1], 1000, 0x3333), 5));
    let fresh = ledger.correlate(6, &key(&datagram(link, 2, paths_id[1], 1000, 0x3333)));
    assert_eq!(fresh.path, Some(paths_id[1]));
    let mut alias = key(&datagram(link, 2, paths_id[1], 1000, 0x3333));
    (alias.packet_len, alias.transport) = (key(&old).packet_len, key(&old).transport);
    let combined = fresh.either(ledger.correlate(6, &alias));
    assert_eq!((combined.path, combined.owner), (None, None));
}

#[test]
fn noisy_udp_flow_cannot_starve_other_owners_and_eviction_respects_order() {
    let (link, paths_id) = fixture();
    let p = paths_id[0];
    let mut ledger = Ledger::new(LedgerLimits {
        owners: 3, history_per_owner: 1, concurrent_attempts: 2, datagram_evidence: 3, feedback_horizon: H,
    }).unwrap();
    let mk = |flow, generation, len, csum| Evidence {
        link, path: p, owner: Owner::Datagram { flow, generation }, source: v4(1), destination: v4(2), dscp: 0,
        header_len: 20, packet_len: 20 + u32::from(len), protocol: 17,
        transport: Selector::Udp { source_port: 5000 + flow as u16, destination_port: 7, length: len, checksum: csum },
    };
    // Quiet flow B releases an evicted datagram into datagram_evidence.
    let quiet = mk(1, 1, 1200, 0x1111);
    assert!(commit(&mut ledger, quiet, 5));
    let idx_b = ledger.owner_index(quiet.owner).unwrap();
    assert!(ledger.release_owner(idx_b, 6));
    // Noisy flow A floods many datagrams: it may only evict its own excess slots, never quiet flow B.
    for i in 0..10u16 {
        assert!(commit(&mut ledger, mk(0, 1, 1000 + i, 0x2000 + i), 10 + u64::from(i)));
    }
    let q_quiet = ledger.correlate(25, &key(&quiet));
    assert_eq!((q_quiet.matches, q_quiet.path), (1, Some(p)));

    // Eviction order: burying an older entry must not evict a newer same-priority entry.
    let mut ledger = Ledger::new(LedgerLimits {
        owners: 3, history_per_owner: 1, concurrent_attempts: 2, datagram_evidence: 1, feedback_horizon: H,
    }).unwrap();
    let older = mk(1, 1, 1100, 0x1001);
    let newer = mk(2, 1, 1200, 0x1002);
    assert!(commit(&mut ledger, older, 10));
    assert!(commit(&mut ledger, newer, 20));
    let idx_new = ledger.owner_index(newer.owner).unwrap();
    assert!(ledger.release_owner(idx_new, 21));
    let idx_old = ledger.owner_index(older.owner).unwrap();
    assert!(ledger.release_owner(idx_old, 22));
    // Newer entry remains an exact signature; older entry folded to tombstone.
    assert_eq!(ledger.correlate(25, &key(&newer)).matches, 1);
    let c_old = ledger.correlate(25, &key(&older));
    assert_eq!((c_old.matches, c_old.summarized, c_old.path), (0, true, None));
}

#[test]
fn udp_port_reuse_across_dscp_paths_is_ambiguous_in_v4_and_v6() {
    for v6 in [false, true] {
        for evicted_signatures in [0usize, 1] {
            let (local, remote) = addresses(v6);
            let udp = UdpLimits { flows: 2, receive_datagrams: 1, max_payload: 2000, events: 2, evicted_signatures, probe_receipts: 1 };
            let mut a = common::make_side_ex(local, 8800 + u64::from(v6) * 10 + evicted_signatures as u64, config(2), common::std_datagrams(1500, false, 0), udp, IcmpOutputLimits::default(), ReassemblyLimits::default(), true);
            let bind = SocketAddr::new(local.ip(), 5000);
            let payload = [0x3cu8; 1400];
            let f1 = common::open_udp(&mut a, bind, Some(remote), 0);
            let mut buf = [0u8; 2048];
            let mut f1_frame = Vec::new();
            a.0.udp_send(&a.1, 10, f1, None, &payload, &mut buf, |_, b| { f1_frame.extend_from_slice(b); BackendOutcome::Submitted }).unwrap();
            a.0.udp_close(f1).unwrap();

            let f2 = common::open_udp(&mut a, bind, Some(remote), 46);
            let mut f2_frame = Vec::new();
            a.0.udp_send(&a.1, 20, f2, None, &payload, &mut buf, |_, b| { f2_frame.extend_from_slice(b); BackendOutcome::Submitted }).unwrap();
            let before = a.0.udp_path_limits(&a.1, f2, None).unwrap();
            let ptb = common::router_ptb(&f2_frame, 1280);
            assert_eq!(common::icmp_in(&mut a, 21, &ptb), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Ambiguous)));
            let after = a.0.udp_path_limits(&a.1, f2, None).unwrap();
            assert_eq!((after.mms_s, after.max_payload, a.0.udp_event(f2).unwrap()), (before.mms_s, before.max_payload, None));
        }
    }
}

pub(super) fn quoted_key(frame: &[u8]) -> QuoteKey {
    let h = ip_header_len(frame);
    let word = |at: usize| u16::from_be_bytes([frame[at], frame[at + 1]]);
    let (source, destination, packet_len, protocol) = if frame[0] >> 4 == 6 {
        let a = |at: usize| IpAddr::from(<[u8; 16]>::try_from(&frame[at..at + 16]).unwrap());
        (a(8), a(24), 40 + u32::from(word(4)), frame[6])
    } else {
        let a = |at: usize| IpAddr::from(<[u8; 4]>::try_from(&frame[at..at + 4]).unwrap());
        (a(12), a(16), u32::from(word(2)), frame[9])
    };
    QuoteKey {
        source, destination, header_len: h as u32, packet_len, protocol,
        transport: QuotedSelector::Udp { source_port: word(h), destination_port: word(h + 2), length: word(h + 4), checksum: word(h + 6) },
    }
}
