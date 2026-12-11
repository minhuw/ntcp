use super::common::{MDL, Side, ip_datagram, ip_meta, seal_ipv4, send_ok, test_entropy};
use super::*;

const UNCORRELATED: IcmpDispatch = IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated));

fn side(local: SocketAddr, id: u64, signatures: usize) -> Side {
    let mut s = managed_limited(local, id, config(2), false, None, None, |p, mut l| {
        l.datagrams = DatagramLimits {
            max_fragments: 8,
            identifiers: IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 4, ipv6_leases: 16 },
            connectionless: ConnectionlessSizing { ipv4: 1500, ipv6: 1500 },
            peer_reassembly_ipv4: None,
            peer_reassembly_ipv6: None,
            adjunct: AdjunctLimits::default(),
        };
        let udp = UdpLimits { flows: 3, receive_datagrams: 1, max_payload: 8000, events: 2, evicted_signatures: signatures, probe_receipts: 2 };
        let (p, l) = managed_udp_limits(p, l, udp).unwrap();
        (p, l, 1)
    });
    s.0.set_entropy(test_entropy(0x31));
    s.0.start_identifiers(Continuity::Fresh).unwrap();
    s
}

fn open(a: &mut Side, port: u16, remote: SocketAddr) -> UdpFlowId {
    let (local, _) = addresses(remote.is_ipv6());
    a.0.udp_open(&a.1, SocketAddr::new(local.ip(), port), Some(remote), UdpOptions { dscp: 0, hop_limit: 64 }).unwrap()
}

fn send(a: &mut Side, now: u64, flow: UdpFlowId, payload: &[u8]) -> (Owner, Vec<Vec<u8>>) {
    let (mut pkt, mut sent) = (vec![0; 16384], Vec::new());
    let rep = a.0.udp_send_datagram(&a.1, MDL + now, flow, None, Some(UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(8000) }), payload, &mut pkt, |_, b| {
        sent.push(b.to_vec());
        BackendOutcome::Submitted
    }).unwrap();
    assert_eq!((rep.submitted, sent.len()), (3, 3));
    let owner = a.0.ledger.records().find(|r| r.committed_at == MDL + now && matches!(r.evidence.transport, Selector::UdpFirstFragment { .. })).unwrap().evidence.owner;
    (owner, sent)
}

fn report(pkt: &[u8], kind: (u8, u8), value: u32) -> Vec<u8> {
    let v6 = pkt[0] >> 4 == 6;
    let quote = &pkt[..if v6 { pkt.len().min(1232) } else { 28 }];
    let dst = if v6 { IpAddr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap()) } else { IpAddr::from(<[u8; 4]>::try_from(&pkt[12..16]).unwrap()) };
    let outer = ip_meta(if v6 { "2001:db8::fe" } else { "192.0.2.254" }.parse().unwrap(), dst);
    let mut msg = vec![0; 8 + quote.len()];
    (msg[0], msg[1]) = kind;
    msg[4..8].copy_from_slice(&value.to_be_bytes());
    msg[8..].copy_from_slice(quote);
    let sum = if v6 { ntcp_icmp::icmpv6_checksum(outer, &msg).unwrap() } else { ntcp_icmp::checksum(&msg) };
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    ip_datagram(outer, if v6 { 58 } else { 1 }, &msg)
}

fn ptb(pkt: &[u8], mtu: u32) -> Vec<u8> { report(pkt, if pkt[0] >> 4 == 6 { (2, 0) } else { (3, 4) }, mtu) }
fn unreach(pkt: &[u8]) -> Vec<u8> { report(pkt, if pkt[0] >> 4 == 6 { (1, 3) } else { (3, 1) }, 0) }
fn dispatch(a: &mut Side, now: u64, rep: &[u8]) -> IcmpDispatch { a.0.input_icmp(&mut a.1, a.2, MDL + now, rep, None).unwrap() }

fn advice(owner: Option<Owner>, mtu: u32, dropped: &[u8], pub_: bool) -> IcmpDispatch {
    IcmpDispatch::Completed(IcmpOutcome::Advice {
        owner,
        advice: Advice::PacketTooBig { mtu: Some(mtu), dropped_len: dropped.len() as u32 },
        published: pub_.then_some(path::EstimateChange::Decreased),
    })
}

fn payload() -> Vec<u8> { (0..3500u32).map(|i| (i * 7 + 3) as u8).collect() }
fn data_at(pkt: &[u8]) -> usize { if pkt[0] >> 4 == 6 { 48 } else { 20 } }

#[test]
fn fragment_ptb_correlation_aliasing_and_evicted_history() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 9100 + u64::from(v6), 1);
        let flow = open(&mut a, 5000, remote);
        let (owner, sent) = send(&mut a, 1, flow, &payload());

        // First fragment correlates by UDP selector; near-misses of later fragment do not.
        assert_eq!(dispatch(&mut a, 2, &ptb(&sent[0], 1400)), advice(Some(owner), 1400, &sent[0], true));
        assert_eq!(a.0.udp_event(flow).unwrap(), Some(UdpEvent::PacketTooBig { remote, mtu: Some(1400), dropped_len: sent[0].len() as u32 }));
        let mut moved = sent[1].clone();
        let at = if v6 { 42 } else { 6 };
        let off_word = u16::from_be_bytes([moved[at], moved[at + 1]]) + 8;
        moved[at..at + 2].copy_from_slice(&off_word.to_be_bytes());
        seal_ipv4(&mut moved);
        assert_eq!(dispatch(&mut a, 3, &ptb(&moved, 1300)), UNCORRELATED);
        let mut changed = sent[1].clone();
        let ch_at = data_at(&changed) + 5;
        changed[ch_at] ^= 1;
        seal_ipv4(&mut changed);
        assert_eq!(dispatch(&mut a, 3, &ptb(&changed, 1300)), UNCORRELATED);
        if !v6 {
            let mut short = ptb(&sent[1], 1300);
            short.truncate(short.len() - 1);
            let slen = short.len() as u16;
            short[2..4].copy_from_slice(&slen.to_be_bytes());
            seal_ipv4(&mut short);
            short[22..24].fill(0);
            let sum = ntcp_icmp::checksum(&short[20..]);
            short[22..24].copy_from_slice(&sum.to_be_bytes());
            assert!(!matches!(a.0.input_icmp(&mut a.1, a.2, MDL + 3, &short, None), Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { .. }))));
        }
        assert_eq!(a.0.udp_event(flow).unwrap(), None);

        // Identification is not compared; later fragment correlates under another ID and unreach reaches owner.
        let mut renum = sent[1].clone();
        if v6 { renum[44..48].copy_from_slice(&0x1234u32.to_be_bytes()); } else { renum[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); seal_ipv4(&mut renum); }
        assert_eq!(dispatch(&mut a, 4, &ptb(&renum, 1300)), advice(Some(owner), 1300, &sent[1], true));
        assert_eq!(a.0.udp_event(flow).unwrap(), Some(UdpEvent::PacketTooBig { remote, mtu: Some(1300), dropped_len: sent[1].len() as u32 }));
        assert_eq!(dispatch(&mut a, 5, &unreach(&sent[2])), IcmpDispatch::Completed(IcmpOutcome::Advice { owner: Some(owner), advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable), published: None }));

        // Aliased later fragments across two flows allow only path-level PTB, discard unreach, keep unique first fragments.
        let mut a = side(local, 9200 + u64::from(v6), 1);
        let (first, second) = (open(&mut a, 5000, remote), open(&mut a, 5001, remote));
        let (first_owner, one) = send(&mut a, 1, first, &payload());
        let (_, two) = send(&mut a, 2, second, &payload());
        assert!(one[1] != two[1] && one[1][data_at(&one[1])..] == two[1][data_at(&two[1])..]);
        assert_eq!(dispatch(&mut a, 3, &ptb(&two[1], 1400)), advice(None, 1400, &two[1], true));
        assert_eq!((a.0.udp_event(first).unwrap(), a.0.udp_event(second).unwrap()), (None, None));
        assert_eq!(dispatch(&mut a, 4, &unreach(&one[2])), IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Ambiguous)));
        assert_eq!(dispatch(&mut a, 5, &ptb(&one[0], 1300)), advice(Some(first_owner), 1300, &one[0], true));

        // Closed flow exact signature stays ownerless until feedback horizon; portless summary preserves ambiguity.
        let mut a = side(local, 9300 + u64::from(v6), 1);
        let closed = open(&mut a, 5000, remote);
        let (_, sent) = send(&mut a, 1, closed, &payload());
        let _other = open(&mut a, 5001, remote);
        a.0.udp_close(closed).unwrap();
        assert!(matches!(dispatch(&mut a, 2, &ptb(&sent[1], 1400)), IcmpDispatch::Completed(IcmpOutcome::Advice { owner: None, .. })));
        let horizon = a.0.ledger.limits().feedback_horizon;
        assert_eq!(dispatch(&mut a, 2 + horizon, &ptb(&sent[2], 1300)), UNCORRELATED);

        let mut b = side(local, 9400 + u64::from(v6), 0);
        let closed = open(&mut b, 5000, remote);
        let (_, old) = send(&mut b, 1, closed, &payload());
        let live = open(&mut b, 5001, remote);
        b.0.udp_close(closed).unwrap();
        assert_eq!(dispatch(&mut b, 2, &ptb(&old[1], 1400)), UNCORRELATED);
        let (live_owner, new) = send(&mut b, 3, live, &payload());
        let q = ntcp_icmp::decode_icmp_quote(&ptb(&new[1], 1400)).unwrap().quoted;
        let f = q.fragment.unwrap();
        let key = QuoteKey {
            source: q.ip.source, destination: q.ip.destination, header_len: u32::from(q.ip_header_len),
            packet_len: q.ip_packet_len, protocol: q.protocol,
            transport: QuotedSelector::Fragment { offset: f.offset, more: f.more_fragments, prefix: FragmentPrefix::new(f.data()) },
        };
        let c = b.0.correlate(MDL + 4, &key);
        assert_eq!((c.matches, c.summarized, c.owner), (1, true, None));
        assert_eq!(dispatch(&mut b, 4, &ptb(&new[1], 1400)), advice(None, 1400, &new[1], true));
        assert_eq!(b.0.udp_event(live).unwrap(), None);
        assert_eq!(dispatch(&mut b, 5, &ptb(&new[0], 1300)), advice(Some(live_owner), 1300, &new[0], true));
    }
}

#[test]
fn fragment_quotes_never_reach_tcp() {
    for v6 in [false, true] {
        let cfg = config(2);
        let (local, remote) = addresses(v6);
        let (mut a, mut b) = (side(local, 9500 + u64::from(v6), 1), managed(remote, 9600 + u64::from(v6), cfg.clone()));
        b.1.listen(remote, 1).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        a.1.write(id, &[1; 1400]).unwrap();
        let seg = send_ok(&mut a, now + 1).unwrap();
        let before = a.1.path_mtu_info(id).unwrap().unwrap().current_mtu;
        let frag = if v6 {
            let mut f = seg[..40].to_vec();
            f[6] = 44;
            let plen = u16::from_be_bytes([f[4], f[5]]) + 8;
            f[4..6].copy_from_slice(&plen.to_be_bytes());
            f.extend_from_slice(&[6, 0, 0, 1, 0, 0, 0, 9]);
            f.extend_from_slice(&seg[40..]);
            f
        } else {
            let mut f = seg;
            f[6] |= 0x20;
            seal_ipv4(&mut f);
            f
        };
        assert_eq!(a.0.input_icmp(&mut a.1, a.2, now + 2, &ptb(&frag, if v6 { 1280 } else { 1100 }), None).unwrap(), UNCORRELATED);
        assert_eq!(a.1.path_mtu_info(id).unwrap().unwrap().current_mtu, before);
        let flow = open(&mut a, 5000, remote);
        let (owner, sent) = send(&mut a, now + 3, flow, &payload());
        assert_eq!(dispatch(&mut a, now + 4, &ptb(&sent[1], 1400)), advice(Some(owner), 1400, &sent[1], true));
        assert_eq!(a.1.path_mtu_info(id).unwrap().unwrap().current_mtu, before);
    }
}
