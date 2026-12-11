// Correlation semantics: exact evidence is the only positive evidence, lossy
// history (summaries, merged covers, discarded summaries) only denies.
use super::*;
use crate::ledger::Ledger;
use path::PathId;

const H: u64 = 400;

// Three owner records: the randomized model's maximum of concurrent owners
// (the stateless lane and two datagram flows; connections record nothing),
// so no model submission is refused for capacity.
fn limits(datagram_evidence: usize) -> LedgerLimits {
    LedgerLimits {
        owners: 3,
        history_per_owner: 3,
        concurrent_attempts: 4,
        datagram_evidence,
        feedback_horizon: H,
    }
}

struct Fixture {
    link: LinkId,
    paths: [PathId; 2],
}

// Real path incarnations (two DSCP classes).
fn fixture() -> Fixture {
    let cfg = config(2);
    let (local, remote) = addresses(false);
    let (mut host, mut endpoint, ingress) = managed(local, 1200, cfg.clone());
    let connect = |host: &mut Host, endpoint: &mut Endpoint, port: u16, dscp| {
        endpoint
            .connect_with_path_provider(
                0,
                local,
                SocketAddr::new(remote.ip(), port),
                options(&cfg, dscp),
                host,
            )
            .unwrap_or_else(|e| panic!("port {port}: {e:?}"))
    };
    let a = connect(&mut host, &mut endpoint, 8080, 0);
    let b = connect(&mut host, &mut endpoint, 8081, 46);
    let (pa, pb) = (
        host.binding(a).unwrap().snapshot,
        host.binding(b).unwrap().snapshot,
    );
    assert_ne!(pa.path(), pb.path());
    Fixture {
        link: ingress.link(),
        paths: [pa.path(), pb.path()],
    }
}

fn v4(n: u8) -> IpAddr {
    IpAddr::V4(core::net::Ipv4Addr::new(192, 0, 2, n))
}

fn evidence(
    f: &Fixture,
    owner: Owner,
    path: PathId,
    packet_len: u32,
    transport: Selector,
) -> Evidence {
    let (destination, protocol) = match transport {
        Selector::Udp { .. } | Selector::UdpFirstFragment { .. } | Selector::Fragment { .. } => {
            (v4(2), 17)
        }
        _ => (v4(2), 6),
    };
    Evidence {
        link: f.link,
        path,
        owner,
        source: v4(1),
        destination,
        dscp: 0,
        header_len: 20,
        packet_len,
        protocol,
        transport,
    }
}

fn key(e: &Evidence) -> QuoteKey {
    QuoteKey {
        source: e.source,
        destination: e.destination,
        header_len: e.header_len,
        packet_len: e.packet_len,
        protocol: e.protocol,
        transport: match e.transport {
            Selector::Tcp {
                source_port,
                destination_port,
                start,
                ..
            } => QuotedSelector::Tcp {
                source_port,
                destination_port,
                sequence: start,
            },
            Selector::Udp {
                source_port,
                destination_port,
                length,
                checksum,
            } => QuotedSelector::Udp {
                source_port,
                destination_port,
                length,
                checksum,
            },
            Selector::UdpFirstFragment {
                source_port,
                destination_port,
                length,
                checksum,
            } => QuotedSelector::UdpFirstFragment {
                source_port,
                destination_port,
                length,
                checksum,
            },
            // A router's quote of a later fragment: its position, MF and the
            // leading data octets, never ports.
            Selector::Fragment {
                offset,
                more,
                prefix,
                ..
            } => QuotedSelector::Fragment {
                offset,
                more,
                prefix,
            },
            Selector::Other => QuotedSelector::Other,
        },
    }
}

fn commit(ledger: &mut Ledger, e: Evidence, now: u64) -> bool {
    let Ok(index) = ledger.admit(e.owner) else {
        return false;
    };
    let Ok(ticket) = ledger.reserve_group(index, &[e]) else {
        return false;
    };
    assert_eq!(ledger.seal(ticket, now, false), 1);
    true
}

fn datagram(f: &Fixture, generation: u64, path: PathId, length: u16, checksum: u16) -> Evidence {
    evidence(
        f,
        Owner::Datagram {
            flow: 0,
            generation,
        },
        path,
        20 + u32::from(length),
        Selector::Udp {
            source_port: 5000,
            destination_port: 7,
            length,
            checksum,
        },
    )
}

// Lossy history is zoned (RFC 4007 section 6: a link-local address pair is
// unique only on its link). A released flow generation on link B folds into
// a tombstone that denies only quotes arriving on B; the identical
// link-local four-tuple and datagram live on link A stays exact,
// attributable evidence. Four-tuple keys ignore zones, so the tombstone's
// own zone check is what separates them.
#[test]
fn folded_link_local_history_denies_only_its_own_zone() {
    let f = fixture();
    let mut paths = PathService::new(
        ContextId::new(9),
        path::Limits {
            links: 2,
            sources: 1,
            source_owners: 1,
            routes: 1,
            paths: 1,
            clients: 1,
        },
        [1; 16],
    )
    .unwrap();
    let a = paths.register_link(InterfaceKey(1), 1500).unwrap();
    let b = paths.register_link(InterfaceKey(2), 1500).unwrap();
    let sent = |link, flow| Evidence {
        link,
        path: f.paths[0],
        owner: Owner::Datagram {
            flow,
            generation: 1,
        },
        source: "fe80::1".parse().unwrap(),
        destination: "fe80::2".parse().unwrap(),
        dscp: 0,
        header_len: 40,
        packet_len: 40 + 8 + 1000,
        protocol: 17,
        transport: Selector::Udp {
            source_port: 1000,
            destination_port: 8080,
            length: 1008,
            checksum: 0x1234,
        },
    };
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let released = sent(b, 1);
    assert!(commit(&mut ledger, released, 1));
    let index = ledger.owner_index(released.owner).unwrap();
    assert!(ledger.release_owner(index, 2));
    let live = sent(a, 0);
    assert!(commit(&mut ledger, live, 3));
    let quote = key(&live);
    let on_a = ledger.correlate_in(4, &quote, Some(a));
    assert_eq!((on_a.matches, on_a.summarized), (1, false));
    assert_eq!(on_a.path, Some(f.paths[0]));
    assert_eq!(on_a.owner.map(|r| r.evidence.owner), Some(live.owner));
    let on_b = ledger.correlate_in(4, &quote, Some(b));
    assert_eq!(
        (on_b.matches, on_b.summarized, on_b.path, on_b.owner),
        (0, true, None, None),
        "link B's own history denies"
    );
}

// An exact match agreeing with lossy history keeps path-level action but
// loses owner attribution; lossy history alone is no evidence at all, even
// when its widened cover admits a never-sent length and checksum.
#[test]
fn exact_match_with_agreeing_summary_allows_path_action_only() {
    let f = fixture();
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let p = f.paths[0];
    assert!(commit(&mut ledger, datagram(&f, 1, p, 1308, 0x1111), 1));
    assert!(commit(&mut ledger, datagram(&f, 1, p, 1408, 0x2222), 2));
    let index = ledger.owner_index(datagram(&f, 1, p, 0, 0).owner).unwrap();
    assert!(ledger.release_owner(index, 3));
    let forged = key(&datagram(&f, 0, p, 1358, 0x1234));
    let lossy = ledger.correlate(4, &forged);
    assert_eq!(
        (lossy.matches, lossy.summarized, lossy.path, lossy.owner),
        (0, true, None, None),
        "a widened summary admits the forged quote but proves nothing"
    );
    let next = datagram(&f, 2, p, 1408, 0x2222);
    assert!(commit(&mut ledger, next, 5));
    let both = ledger.correlate(6, &key(&next));
    assert_eq!((both.matches, both.summarized), (1, true));
    assert_eq!(both.path, Some(p), "path-level action allowed");
    assert_eq!(both.owner, None, "owner advice denied");
}

#[test]
fn exact_match_with_summary_on_another_path_allows_no_path_action() {
    let f = fixture();
    let mut ledger = Ledger::new(limits(0)).unwrap();
    let old = datagram(&f, 1, f.paths[0], 1408, 0x2222);
    assert!(commit(&mut ledger, old, 1));
    let index = ledger.owner_index(old.owner).unwrap();
    assert!(ledger.release_owner(index, 2));
    let next = datagram(&f, 2, f.paths[1], 1408, 0x2222);
    assert!(commit(&mut ledger, next, 3));
    let c = ledger.correlate(4, &key(&next));
    assert_eq!(
        (c.matches, c.summarized, c.path, c.owner),
        (1, true, None, None)
    );
    // The zero-MTU alternative readings combine the same way: hits under
    // the other reading withdraw this reading's path agreement.
    let alone = commit(&mut ledger, datagram(&f, 2, f.paths[1], 1000, 0x3333), 5);
    assert!(alone);
    let fresh = ledger.correlate(6, &key(&datagram(&f, 2, f.paths[1], 1000, 0x3333)));
    assert_eq!(fresh.path, Some(f.paths[1]));
    let mut alias = key(&datagram(&f, 2, f.paths[1], 1000, 0x3333));
    alias.packet_len = key(&old).packet_len;
    alias.transport = key(&old).transport;
    let combined = fresh.either(ledger.correlate(6, &alias));
    assert_eq!((combined.path, combined.owner), (None, None));
}

pub(super) fn quoted_key(frame: &[u8]) -> QuoteKey {
    let h = super::dispatch::header(frame);
    let word = |at: usize| u16::from_be_bytes([frame[at], frame[at + 1]]);
    let (source, destination, packet_len, protocol): (IpAddr, IpAddr, u32, u8) =
        if frame[0] >> 4 == 6 {
            let address =
                |at: usize| IpAddr::from(<[u8; 16]>::try_from(&frame[at..at + 16]).unwrap());
            (address(8), address(24), 40 + u32::from(word(4)), frame[6])
        } else {
            let address =
                |at: usize| IpAddr::from(<[u8; 4]>::try_from(&frame[at..at + 4]).unwrap());
            (address(12), address(16), u32::from(word(2)), frame[9])
        };
    QuoteKey {
        source,
        destination,
        header_len: h as u32,
        packet_len,
        protocol,
        transport: QuotedSelector::Udp {
            source_port: word(h),
            destination_port: word(h + 2),
            length: word(h + 4),
            checksum: word(h + 6),
        },
    }
}
