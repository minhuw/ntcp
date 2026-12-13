use super::common::{
    MDL, STD_UDP, Side, icmp_in, make_side_ex, mtu_of, open_udp, pair_with, router_icmp_q,
    seal_ipv4, send_ok, std_datagrams, udp_dgram_sub,
};
use super::*;

const UNCORR: IcmpDispatch = IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Uncorrelated));

fn side(local: SocketAddr, id: u64, sigs: usize) -> Side {
    let mut dg = std_datagrams(1500, false, 0); dg.connectionless.ipv6 = 1500;
    make_side_ex(local, id, config(2), dg, UdpLimits { max_payload: 8000, evicted_signatures: sigs, ..STD_UDP }, IcmpOutputLimits::default(), ReassemblyLimits::default(), true)
}
fn open(a: &mut Side, port: u16, r: SocketAddr) -> UdpFlowId { open_udp(a, SocketAddr::new(addresses(r.is_ipv6()).0.ip(), port), Some(r), 0) }
fn send(a: &mut Side, now: u64, flow: UdpFlowId, pay: &[u8]) -> (Owner, Vec<Vec<u8>>) {
    let (rep, sent) = udp_dgram_sub(a, MDL + now, flow, None, Some(UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(8000) }), pay);
    assert_eq!((rep.unwrap().submitted, sent.len()), (3, 3));
    (a.0.ledger.records().find(|r| r.committed_at == MDL + now && matches!(r.evidence.transport, Selector::UdpFirstFragment { .. })).unwrap().evidence.owner, sent)
}
fn ptb(p: &[u8], mtu: u32) -> Vec<u8> { router_icmp_q(p, if p[0] >> 4 == 6 { (2, 0) } else { (3, 4) }, mtu, if p[0] >> 4 == 6 { 1232 } else { 28 }) }
fn unreach(p: &[u8]) -> Vec<u8> { router_icmp_q(p, if p[0] >> 4 == 6 { (1, 3) } else { (3, 1) }, 0, if p[0] >> 4 == 6 { 1232 } else { 28 }) }
fn advice(owner: Option<Owner>, mtu: u32, dropped: &[u8], pub_: bool) -> IcmpDispatch {
    IcmpDispatch::Completed(IcmpOutcome::Advice { owner, advice: Advice::PacketTooBig { mtu: Some(mtu), dropped_len: dropped.len() as u32 }, published: pub_.then_some(path::EstimateChange::Decreased) })
}
fn payload() -> Vec<u8> { (0..3500u32).map(|i| (i * 7 + 3) as u8).collect() }
fn data_at(p: &[u8]) -> usize { if p[0] >> 4 == 6 { 48 } else { 20 } }

#[test]
fn fragment_ptb_correlation_aliasing_and_evicted_history() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 9100 + u64::from(v6), 1);
        let flow = open(&mut a, 5000, remote); let (owner, sent) = send(&mut a, 1, flow, &payload());

        assert_eq!((icmp_in(&mut a, MDL + 2, &ptb(&sent[0], 1400)), a.0.udp_event(flow).unwrap()), (advice(Some(owner), 1400, &sent[0], true), Some(UdpEvent::PacketTooBig { remote, mtu: Some(1400), dropped_len: sent[0].len() as u32 })));
        let (mut moved, mut changed, at) = (sent[1].clone(), sent[1].clone(), if v6 { 42 } else { 6 });
        let ow = u16::from_be_bytes([moved[at], moved[at + 1]]) + 8; moved[at..at + 2].copy_from_slice(&ow.to_be_bytes());
        let ca = data_at(&changed) + 5; changed[ca] ^= 1;
        for mut bad in [moved, changed] { seal_ipv4(&mut bad); assert_eq!(icmp_in(&mut a, MDL + 3, &ptb(&bad, 1300)), UNCORR); }
        if !v6 {
            let mut sh = ptb(&sent[1], 1300); sh.truncate(sh.len() - 1);
            let sl = sh.len() as u16; sh[2..4].copy_from_slice(&sl.to_be_bytes()); seal_ipv4(&mut sh);
            sh[22..24].fill(0); let sum = ntcp_icmp::checksum(&sh[20..]); sh[22..24].copy_from_slice(&sum.to_be_bytes());
            assert!(!matches!(a.0.input_icmp(&mut a.1, a.2, MDL + 3, &sh, None), Ok(IcmpDispatch::Completed(IcmpOutcome::Advice { .. }))));
        }
        let mut renum = sent[1].clone();
        if v6 { renum[44..48].copy_from_slice(&0x1234u32.to_be_bytes()); } else { renum[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); seal_ipv4(&mut renum); }
        assert_eq!((a.0.udp_event(flow).unwrap(), icmp_in(&mut a, MDL + 4, &ptb(&renum, 1300)), a.0.udp_event(flow).unwrap(), icmp_in(&mut a, MDL + 5, &unreach(&sent[2]))),
            (None, advice(Some(owner), 1300, &sent[1], true), Some(UdpEvent::PacketTooBig { remote, mtu: Some(1300), dropped_len: sent[1].len() as u32 }), IcmpDispatch::Completed(IcmpOutcome::Advice { owner: Some(owner), advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable), published: None })));

        let mut a = side(local, 9200 + u64::from(v6), 1);
        let (f1, f2) = (open(&mut a, 5000, remote), open(&mut a, 5001, remote));
        let ((o1, one), (_, two)) = (send(&mut a, 1, f1, &payload()), send(&mut a, 2, f2, &payload()));
        assert!(one[1] != two[1] && one[1][data_at(&one[1])..] == two[1][data_at(&two[1])..]);
        assert_eq!((icmp_in(&mut a, MDL + 3, &ptb(&two[1], 1400)), a.0.udp_event(f1).unwrap(), a.0.udp_event(f2).unwrap(), icmp_in(&mut a, MDL + 4, &unreach(&one[2])), icmp_in(&mut a, MDL + 5, &ptb(&one[0], 1300))),
            (advice(None, 1400, &two[1], true), None, None, IcmpDispatch::Completed(IcmpOutcome::Discarded(IcmpDiscard::Ambiguous)), advice(Some(o1), 1300, &one[0], true)));

        let mut a = side(local, 9300 + u64::from(v6), 1);
        let closed = open(&mut a, 5000, remote); let (_, sent) = send(&mut a, 1, closed, &payload());
        let _other = open(&mut a, 5001, remote); a.0.udp_close(closed).unwrap();
        let hor = a.0.ledger.limits().feedback_horizon;
        assert!(matches!(icmp_in(&mut a, MDL + 2, &ptb(&sent[1], 1400)), IcmpDispatch::Completed(IcmpOutcome::Advice { owner: None, .. })) && icmp_in(&mut a, MDL + 2 + hor, &ptb(&sent[2], 1300)) == UNCORR);

        let mut b = side(local, 9400 + u64::from(v6), 0);
        let closed = open(&mut b, 5000, remote); let (_, old) = send(&mut b, 1, closed, &payload());
        let live = open(&mut b, 5001, remote); b.0.udp_close(closed).unwrap();
        assert_eq!(icmp_in(&mut b, MDL + 2, &ptb(&old[1], 1400)), UNCORR);
        let (live_o, new) = send(&mut b, 3, live, &payload());
        let q = ntcp_icmp::decode_icmp_quote(&ptb(&new[1], 1400)).unwrap().quoted; let f = q.fragment.unwrap();
        let c = b.0.correlate(MDL + 4, &QuoteKey { source: q.ip.source, destination: q.ip.destination, header_len: u32::from(q.ip_header_len), packet_len: q.ip_packet_len, protocol: q.protocol, transport: QuotedSelector::Fragment { offset: f.offset, more: f.more_fragments, prefix: FragmentPrefix::new(f.data()) } });
        assert_eq!((c.matches, c.summarized, c.owner, icmp_in(&mut b, MDL + 4, &ptb(&new[1], 1400)), b.0.udp_event(live).unwrap(), icmp_in(&mut b, MDL + 5, &ptb(&new[0], 1300))),
            (1, true, None, advice(None, 1400, &new[1], true), None, advice(Some(live_o), 1300, &new[0], true)));
    }
}

#[test]
fn fragment_quotes_never_reach_tcp() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let (mut a, _, id, _, now) = pair_with(side(local, 9500 + u64::from(v6), 1), managed(remote, 9600 + u64::from(v6), cfg.clone()), &cfg, 0, local, remote);
        a.1.write(id, &[1; 1400]).unwrap();
        let (seg, before) = (send_ok(&mut a, now + 1).unwrap(), mtu_of(&a, id));
        let frag = if v6 {
            let mut f = seg[..40].to_vec(); f[6] = 44;
            let pl = u16::from_be_bytes([f[4], f[5]]) + 8; f[4..6].copy_from_slice(&pl.to_be_bytes());
            f.extend_from_slice(&[6, 0, 0, 1, 0, 0, 0, 9]); f.extend_from_slice(&seg[40..]); f
        } else { let mut f = seg; f[6] |= 0x20; seal_ipv4(&mut f); f };
        assert_eq!((icmp_in(&mut a, now + 2, &ptb(&frag, if v6 { 1280 } else { 1100 })), mtu_of(&a, id)), (UNCORR, before));
        let flow = open(&mut a, 5000, remote); let (owner, sent) = send(&mut a, now + 3, flow, &payload());
        assert_eq!((icmp_in(&mut a, MDL + now + 4, &ptb(&sent[1], 1400)), mtu_of(&a, id)), (advice(Some(owner), 1400, &sent[1], true), before));
    }
}
