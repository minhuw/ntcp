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
fn ring_correlation_is_zoned_ownerless_after_release_and_checks_path_agreement() {
    let (link, paths_id) = fixture();
    // Released link-local history stays isolated to its own zone and ownerless.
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
    assert_eq!((on_a.matches, on_a.path, on_a.owner.map(|r| r.evidence.owner)), (1, Some(paths_id[0]), Some(live.owner)));
    let on_b = ledger.correlate_in(4, &q, Some(lb));
    assert_eq!((on_b.matches, on_b.path, on_b.owner), (1, Some(paths_id[0]), None));

    // Released + live on same path denies owner attribution while preserving path; expiry restores owner.
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let p = paths_id[0];
    let old = datagram(link, 1, p, 1408, 0x2222);
    assert!(commit(&mut ledger, old, 1));
    let idx = ledger.owner_index(old.owner).unwrap();
    assert!(ledger.release_owner(idx, 2));
    assert_eq!(ledger.correlate(3, &key(&datagram(link, 0, p, 1358, 0x1234))).matches, 0);
    let next = datagram(link, 2, p, 1408, 0x2222);
    assert!(commit(&mut ledger, next, 5));
    let both = ledger.correlate(6, &key(&next));
    assert_eq!((both.matches, both.path, both.owner), (2, Some(p), None));
    let after = ledger.correlate(1 + H, &key(&next));
    assert_eq!((after.matches, after.path, after.owner.map(|r| r.evidence.owner)), (1, Some(p), Some(next.owner)));

    // Different paths disagree (path: None); `either` withdraws path/owner agreement.
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let old = datagram(link, 1, paths_id[0], 1408, 0x2222);
    assert!(commit(&mut ledger, old, 1));
    let idx = ledger.owner_index(old.owner).unwrap();
    assert!(ledger.release_owner(idx, 2));
    let next = datagram(link, 2, paths_id[1], 1408, 0x2222);
    assert!(commit(&mut ledger, next, 3));
    let c = ledger.correlate(4, &key(&next));
    assert_eq!((c.matches, c.path, c.owner), (2, None, None));
    assert!(commit(&mut ledger, datagram(link, 2, paths_id[1], 1000, 0x3333), 5));
    let fresh = ledger.correlate(6, &key(&datagram(link, 2, paths_id[1], 1000, 0x3333)));
    assert_eq!(fresh.path, Some(paths_id[1]));
    let mut alias = key(&datagram(link, 2, paths_id[1], 1000, 0x3333));
    (alias.packet_len, alias.transport) = (key(&old).packet_len, key(&old).transport);
    let combined = fresh.either(ledger.correlate(6, &alias));
    assert_eq!((combined.path, combined.owner), (None, None));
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
