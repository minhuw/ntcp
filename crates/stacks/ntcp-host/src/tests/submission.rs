use super::common::{
    Side, abort_rel, admin_set_route_policy, apol, gso_cfg, ip_meta, pair, pair_with, path_of,
    read_all, route_of, seal_ipv4, send_ok as send, submit_att, submit_ok,
};
use super::*;

fn quote(frame: &[u8]) -> QuoteKey {
    let (ip, h, total, protocol) = if frame[0] >> 4 == 4 { ntcp_ip::quote_header(frame).unwrap() } else { ntcp_ip6::quote_header(frame).unwrap() };
    let t = &frame[h..];
    QuoteKey { source: ip.source, destination: ip.destination, header_len: h as u32, packet_len: total as u32, protocol,
        transport: QuotedSelector::Tcp { source_port: u16::from_be_bytes([t[0], t[1]]), destination_port: u16::from_be_bytes([t[2], t[3]]), sequence: u32::from_be_bytes([t[4], t[5], t[6], t[7]]) } }
}
fn seq(f: &[u8]) -> u32 { match quote(f).transport { QuotedSelector::Tcp { sequence, .. } => sequence, _ => unreachable!() } }
fn recs(h: &Host) -> Vec<Record> { h.ledger.records().collect() }
fn span(s: &Side, f: &[u8]) -> Option<(ConnectionId, u32, u32)> { s.0.tcp_quote(&s.1, &quote(f), None)?.ok().map(|(o, s, _)| (o, s.start, s.end)) }
fn att_with(s: &mut Side, now: u64, out: BackendOutcome) -> Option<(TransmitAttempt, Vec<u8>, Submission)> {
    let (att, _, f) = selected(&mut s.1, now)?;
    let res = submit_att(s, now, att, &f, 0, out).unwrap(); Some((att, f, res))
}
fn refused_side(v6: bool, cfg: &EndpointConfig, id: u64) -> (Side, Vec<u8>) {
    let (local, remote) = addresses(v6);
    let (mut a, mut b) = (managed(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()));
    a.1.connect_with_path_provider(0, local, remote, options(cfg, 0), &mut a.0).unwrap();
    let syn = send(&mut a, 1).unwrap();
    input(&mut b.0, &mut b.1, b.2, 2, &syn, 0); (b, syn)
}

#[test]
fn connection_stateless_retries_outcomes_and_size_proof() {
    let cfg = config(2);
    for v6 in [false, true] {
        // Connected & stateless lanes: WouldBlock retries, single ticket, send-window/ledger correlation, obsolete refusal.
        let (mut a, mut b, id, child, _) = pair(v6, 1000, &cfg);
        a.1.write(id, &[5; 1000]).unwrap();
        let (att, _, f) = selected(&mut a.1, 100).unwrap();
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let (mut t, mut calls) = (a.0.submission_ticket(&mut a.1, ctx).unwrap(), 0);
        for r in 0..2 { let Submission::Blocked(nt) = a.0.submit(&mut a.1, 101 + r, t, ctx, &f, 0, |_| { calls += 1; BackendOutcome::WouldBlock }).unwrap() else { panic!() }; t = nt; }
        assert!(a.0.submit(&mut a.1, 110, t, ctx, &f, 0, |_| { calls += 1; BackendOutcome::Submitted }) == Ok(Submission::Submitted) && calls == 3 && recs(&a.0).is_empty() && span(&a, &f) == Some((id, seq(&f), seq(&f).wrapping_add(1000))));
        input(&mut b.0, &mut b.1, b.2, 112, &f, 0); assert_eq!(b.1.read(child, &mut [0; 2000]).unwrap(), 1000);
        a.1.write(id, &[6; 1400]).unwrap();
        let (next, _, f) = selected(&mut a.1, 120).unwrap();
        let ctx = a.0.egress_context(&mut a.1, next).unwrap();
        let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        a.0.trusted_decrease(121, path_of(&a, id), if v6 { 1280 } else { 1100 }).unwrap();
        let r = a.0.submit(&mut a.1, 122, t, ctx, &f, 0, |_| panic!()).unwrap_err();
        assert!(r.error == Error::Obsolete && a.1.reject_unsubmitted(next).unwrap()); a.0.cancel_submission(r.ticket);

        let (mut b, syn) = refused_side(v6, &cfg, 1004);
        let (att, pkt, f) = selected(&mut b.1, 3).unwrap();
        let ctx = b.0.egress_context(&mut b.1, att).unwrap();
        assert!(pkt.connection.is_none() && b.0.egress_context(&mut b.1, att).is_ok() && b.0.ledger.pending_count() == 1);
        let t = b.0.submission_ticket(&mut b.1, ctx).unwrap();
        assert_eq!(b.0.submission_ticket(&mut b.1, ctx), Err(Error::InvalidContext));
        let Submission::Blocked(t) = b.0.submit(&mut b.1, 4, t, ctx, &f, 0, |_| BackendOutcome::WouldBlock).unwrap() else { panic!() };
        assert!(b.0.submit(&mut b.1, 10, t, ctx, &f, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
        let s = recs(&b.0);
        assert!(s.len() == 1 && !s[0].possibly_submitted && s[0].evidence.owner == Owner::Stateless && b.0.correlate(11, &quote(&f)).unique == Some(s[0]));
        b.0.collect(&b.1).unwrap(); input(&mut b.0, &mut b.1, b.2, 20, &syn, 0);
        let (next, _, f) = selected(&mut b.1, 21).unwrap();
        let ctx = b.0.egress_context(&mut b.1, next).unwrap();
        let t = b.0.submission_ticket(&mut b.1, ctx).unwrap();
        b.0.trusted_decrease(22, ctx.stamp().path(), if v6 { 1280 } else { 1100 }).unwrap();
        let r = b.0.submit(&mut b.1, 23, t, ctx, &f, 0, |_| panic!()).unwrap_err();
        assert!(r.error == Error::Obsolete && b.1.reject_unsubmitted(next).unwrap()); b.0.cancel_submission(r.ticket);

        // Only definitely submitted unfragmentable bytes prove size.
        for case in 0..3u64 {
            if v6 && case == 1 { continue; }
            let (mut a, mut b, id, child, _) = pair(v6, 2000 + case, &cfg);
            let before = a.1.path_mtu_info(id).unwrap().unwrap().search_low;
            a.1.write(id, &[9; 1448]).unwrap();
            let (mut now, (att, _, mut f)) = (100, selected(&mut a.1, 100).unwrap());
            if case == 1 { f[4..6].copy_from_slice(&7u16.to_be_bytes()); f[6] &= !0x40; seal_ipv4(&mut f); }
            let res = submit_att(&mut a, now, att, &f, 0, if case == 2 { BackendOutcome::Unknown } else { BackendOutcome::Submitted }).unwrap();
            if case == 2 { assert!(res == Submission::PossiblySubmitted && a.1.accept_transmit(now, att).unwrap()); } else { assert_eq!(res, Submission::Submitted); }
            input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0); pump(&mut b, &mut a, &mut now);
            assert_eq!((b.1.read(child, &mut [0; 2048]).unwrap(), a.1.path_mtu_info(id).unwrap().unwrap().search_low), (1448, if case == 0 { 1500 } else { before }));
        }
    }
    // Unknown, Rejected, NotSubmitted outcomes and horizon expiry.
    let (mut a, _b, id, _, _) = pair(false, 1010, &cfg);
    a.1.write(id, &[1; 500]).unwrap();
    let (att, _, res) = att_with(&mut a, 100, BackendOutcome::Unknown).unwrap();
    assert!(res == Submission::PossiblySubmitted && a.1.is_output_reserved(id) && recs(&a.0).is_empty());
    a.1.abandon_transmit(att).unwrap(); a.0.collect(&a.1).unwrap();

    let (mut b, syn) = refused_side(false, &cfg, 1012);
    let (att, f, res) = att_with(&mut b, 3, BackendOutcome::Unknown).unwrap();
    assert!(res == Submission::PossiblySubmitted && recs(&b.0)[0].possibly_submitted && b.0.correlate(4, &quote(&f)).unique.is_some());
    b.1.abandon_transmit(att).unwrap(); b.0.collect(&b.1).unwrap();

    let (mut b, _) = refused_side(false, &cfg, 1030);
    let (att, _, Submission::Rejected(tkt)) = att_with(&mut b, 3, BackendOutcome::Rejected).unwrap() else { panic!() };
    b.1.reject_unsubmitted(att).unwrap(); b.0.collect(&b.1).unwrap(); input(&mut b.0, &mut b.1, b.2, 4, &syn, 0);
    let (next, _, f) = selected(&mut b.1, 5).unwrap();
    let ctx = b.0.egress_context(&mut b.1, next).unwrap();
    let r = b.0.submit(&mut b.1, 6, tkt, ctx, &f, 0, |_| panic!()).unwrap_err();
    assert_eq!(r.error, Error::Obsolete); b.0.cancel_submission(r.ticket);

    let (mut a, mut b, id, child, _) = pair(false, 1032, &cfg);
    a.1.write(id, &[3; 1200]).unwrap();
    let (att, _, Submission::Rejected(tkt)) = att_with(&mut a, 100, BackendOutcome::Rejected).unwrap() else { panic!() };
    a.1.reject_unsubmitted(att).unwrap();
    let (next, _, f) = selected(&mut a.1, 101).unwrap();
    let ctx = a.0.egress_context(&mut a.1, next).unwrap();
    assert!(a.0.submit(&mut a.1, 102, tkt, ctx, &f, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
    input(&mut b.0, &mut b.1, b.2, 103, &f, 0); let mut now = 110; pump(&mut a, &mut b, &mut now);
    assert_eq!(b.1.read(child, &mut [0; 2000]).unwrap(), 1200);

    let (mut b, syn) = refused_side(false, &cfg, 1040);
    let (att, _, res) = att_with(&mut b, 3, BackendOutcome::NotSubmitted).unwrap();
    assert!(res == Submission::Cancelled && recs(&b.0).is_empty() && b.1.reject_unsubmitted(att).unwrap());
    b.0.collect(&b.1).unwrap(); input(&mut b.0, &mut b.1, b.2, 5, &syn, 0);
    let (f, h) = (send(&mut b, 6).unwrap(), b.0.ledger.limits().feedback_horizon);
    assert!(b.0.correlate(6 + h - 1, &quote(&f)).unique.is_some() && b.0.correlate(6 + h, &quote(&f)).matches == 0);
    b.0.expire_submissions(6 + h); assert!(recs(&b.0).is_empty());
}

#[test]
fn sequence_wrap_ledger_isolation_and_datagram_summary_blinding() {
    let (cfg, (local, remote)) = (config(1), addresses(false));
    let mut probe = managed(local, 1070, cfg.clone());
    probe.1.connect_with_path_provider(4, local, remote, options(&cfg, 0), &mut probe.0).unwrap();
    let open = u64::from(0u32.wrapping_sub(1500).wrapping_sub(seq(&send(&mut probe, 5).unwrap()).wrapping_sub(1))) * 4;
    let (mut a, mut b) = (managed(local, 1070, cfg.clone()), managed(remote, 1071, cfg.clone()));
    let l = b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(open, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let syn = send(&mut a, open).unwrap();
    assert_eq!(span(&a, &syn).map(|(o, ..)| o), Some(id));
    input(&mut b.0, &mut b.1, b.2, open + 1, &syn, 0);
    let mut now = open + 2; pump(&mut a, &mut b, &mut now);
    let child = b.1.accept(l).unwrap();
    assert_eq!(span(&a, &syn), None);
    a.1.write(id, &[2; 4000]).unwrap();
    let mut fs = Vec::new(); while let Some(f) = send(&mut a, now) { fs.push(f); now += 1; }
    assert!(fs.iter().any(|f| { let (_, s, e) = span(&a, f).unwrap(); s > e }));
    for (i, f) in fs.iter().enumerate() {
        input(&mut b.0, &mut b.1, b.2, now, f, 0);
        input(&mut a.0, &mut a.1, a.2, now + 2, &send(&mut b, now + 1).unwrap(), 0);
        for (k, fr) in fs.iter().enumerate() { assert_eq!(span(&a, fr).is_some(), k > i); }
        now += 10;
    }
    assert_eq!(b.1.read(child, &mut [0; 5000]).unwrap(), 4000);
    a.1.write(id, &[7; 500]).unwrap();
    let lost = send(&mut a, now).unwrap(); abort_rel(&mut a, id, now);
    let rep = a.1.connect_with_path_provider(now + 10, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let f = send(&mut a, now + 11).unwrap();
    assert_eq!((span(&a, &lost), span(&a, &f).map(|(o, ..)| o)), (None, Some(rep)));

    // Connections consume no ledger capacity; datagram group, eviction, and summary blinding.
    let one = |p, mut l: Limits| { l.ledger.owners = 1; l.ledger.concurrent_attempts = 1; (p, l, 2) };
    let mut a = managed_limited(local, 1080, config(2), false, None, None, one);
    for p in [0, 1] { a.1.connect_with_path_provider(0, SocketAddr::new(local.ip(), local.port() + p), remote, options(&config(2), 0), &mut a.0).unwrap(); }
    let ((o1, _, f1), (o2, _, f2)) = (selected(&mut a.1, 1).unwrap(), selected(&mut a.1, 1).unwrap());
    for (att, fr) in [(o1, &f1), (o2, &f2)] { submit_ok(&mut a, 2, att, fr, 0); }
    let mut b = managed_limited(remote, 1081, config(2), false, None, None, one);
    input(&mut b.0, &mut b.1, b.2, 3, &f1, 0); send(&mut b, 4).unwrap(); assert_eq!(recs(&b.0).len(), 1);

    let ev = |lk, p, fl, g, port, len| Evidence { link: lk, path: p, owner: Owner::Datagram { flow: fl, generation: g }, source: local.ip(), destination: remote.ip(), dscp: 0, header_len: 20, packet_len: 20 + u32::from(len), protocol: 17, transport: Selector::Udp { source_port: port, destination_port: 7, length: len, checksum: 0x4242 } };
    let qk = |port, len| QuoteKey { source: local.ip(), destination: remote.ip(), header_len: 20, packet_len: 20 + u32::from(len), protocol: 17, transport: QuotedSelector::Udp { source_port: port, destination_port: 7, length: len, checksum: 0x4242 } };
    let (mut h, mut ep, ing) = managed_limited(local, 1090, config(2), false, None, None, |p, mut l| { l.ledger.owners = 2; l.ledger.history_per_owner = 1; l.ledger.concurrent_attempts = 2; (p, l, 1) });
    let id = ep.connect_with_path_provider(0, local, remote, options(&config(2), 0), &mut h).unwrap();
    let (path, hor) = (h.binding(id).unwrap().snapshot.path(), h.ledger.limits().feedback_horizon);
    let seal = |h: &mut Host, o, es: &[Evidence], at| { let i = h.ledger.admit(o).unwrap(); let t = h.ledger.reserve_group(i, es).unwrap(); (i, h.ledger.seal(t, at, false)) };
    let (o1, n) = seal(&mut h, Owner::Datagram { flow: 0, generation: 1 }, &[ev(ing.link(), path, 0, 1, 5000, 100), ev(ing.link(), path, 0, 1, 5000, 200)], 10);
    assert!(n == 2 && h.ledger.correlate(11, &qk(5000, 200)).unique.is_some() && h.ledger.release_owner(o1, 11));
    let (o2, _) = seal(&mut h, Owner::Datagram { flow: 0, generation: 2 }, &[ev(ing.link(), path, 0, 2, 5000, 200)], 20);
    let both = h.ledger.correlate(21, &qk(5000, 200));
    assert_eq!((both.matches, both.summarized, both.unique, both.path, h.ledger.correlate(10 + hor, &qk(5000, 200)).unique.map(|r| r.evidence.owner), h.ledger.correlate(20 + hor, &qk(5000, 200)).matches), (1, true, None, Some(path), Some(Owner::Datagram { flow: 0, generation: 2 }), 0));
    h.ledger.release_owner(o2, 20 + hor);
    for fl in 0..4 { let e = ev(ing.link(), path, fl, fl as u64 + 1, 6000 + fl as u16, 108); let (i, _) = seal(&mut h, e.owner, &[e], 10 + fl as u64); h.ledger.release_owner(i, 10 + fl as u64); }
    let reuse = ev(ing.link(), path, 100, 101, 6000, 108);
    let (ol, _) = seal(&mut h, Owner::Datagram { flow: 101, generation: 102 }, &[ev(ing.link(), path, 101, 102, 7000, 108)], 50);
    h.ledger.release_owner(ol, 50);
    seal(&mut h, reuse.owner, &[reuse], 60);
    let bl = h.ledger.correlate(61, &qk(6000, 108));
    assert_eq!((bl.matches, bl.summarized, bl.owner, bl.path, h.ledger.correlate(10 + hor, &qk(6000, 108)).owner.map(|r| r.evidence.owner)), (1, true, None, None, Some(reuse.owner)));
}

#[test]
fn groups_and_gso_header_validation_and_encapsulation() {
    let v4_hdr = ntcp::IpHeader { ip: ip_meta("192.0.2.1".parse().unwrap(), "198.51.100.2".parse().unwrap()), hop_limit: 64, dscp: 18, ecn: 0, flow_label: 0 };
    let mut buf = [0xaa; 40];
    assert_eq!((write_tcp_gso_ip_header(&mut buf[..20], v4_hdr, 3000), buf[0], buf[1], u16::from_be_bytes([buf[2], buf[3]])), (Ok(20), 0x45, 72, 3020));
    assert!(write_tcp_gso_ip_header(&mut buf[..19], v4_hdr, 3000).is_err() && write_tcp_gso_ip_header(&mut buf[..20], v4_hdr, 0).is_err() && write_tcp_gso_ip_header(&mut buf[..20], ntcp::IpHeader { hop_limit: 0, ..v4_hdr }, 100).is_err());
    let v6_hdr = ntcp::IpHeader { ip: ip_meta("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()), hop_limit: 0, dscp: 18, ecn: 0, flow_label: 0x1_2345 };
    assert_eq!((write_tcp_gso_ip_header(&mut buf[..40], v6_hdr, 3000), buf[7]), (Ok(40), 0));

    for v6 in [false, true] {
        let (cfg, (local, remote)) = (gso_cfg(4), addresses(v6));
        let (mut a, mut b, id, child, mut now) = pair_with(managed_configured(local, 1030, cfg.clone(), true, None), managed(remote, 1031, cfg.clone()), &cfg, 0, local, remote);
        let glim = ntcp::TransmitGroupLimits { max_bytes: usize::MAX, max_segments: usize::MAX, allow_psh: false, allow_cwr: false, allow_options: true };
        let pay: Vec<u8> = (0..16000).map(|i| (i * 3) as u8).collect();
        a.1.write(id, &pay).unwrap(); now += 10;
        let att = selected(&mut a.1, now).unwrap().0;
        let (ctx, g) = (a.0.egress_context(&mut a.1, att).unwrap(), a.1.prepare_transmit_group(att, glim).unwrap().unwrap());
        let v = a.1.transmit_group(g).unwrap();
        let (plen, sz, cnt, hdr, pkt, opts) = (v.payload_len, v.segment_payload_len, v.segment_count, v.header, v.packet, v.options.to_vec());
        let gdata = a.1.with_transmit_group_parts(g, |ps| ps.iter().flat_map(|p| p.bytes()).copied().collect::<Vec<_>>()).unwrap();
        let mut hbuf = [0u8; 144];
        let rlen = encode_tcp_gso_header(&mut hbuf, 0, &a.1.transmit_group(g).unwrap()).unwrap();
        assert!(matches!(a.0.submit_group_parts(&mut a.1, now, ctx, g, &hbuf[..rlen], plen, |_, _| BackendOutcome::WouldBlock), Ok(Submission::Blocked(_))));
        assert!(a.0.submit_group_parts(&mut a.1, now + 1, ctx, g, &hbuf[..rlen], plen, |_, ps| { assert_eq!(ps.iter().map(|p| p.bytes().len()).sum::<usize>(), plen); BackendOutcome::Submitted }) == Ok(Submission::Submitted));
        for k in 0..cnt {
            let mut h = hdr; h.sequence = h.sequence.wrapping_add((k * sz) as u32);
            if k + 1 != cnt { h.flags &= !ntcp::wire::PSH; } if k != 0 { h.flags &= !ntcp::wire::CWR; }
            let mut out = vec![0; 2048];
            let (n, base) = (ntcp::wire::encode(pkt.ip, h, &opts, &gdata[k * sz..(k + 1) * sz], &mut out).unwrap(), if v6 { 40 } else { 20 });
            let mut f = vec![0; base + n]; f[base..].copy_from_slice(&out[..n]);
            let t = Transmit { len: n, ..pkt };
            if v6 { ntcp_ip6::encode(&mut f, t).unwrap(); } else { ntcp_ip::encode(&mut f, t, 0).unwrap(); }
            input(&mut b.0, &mut b.1, b.2, now + 2, &f, 0);
        }
        let att = selected(&mut a.1, now + 10).unwrap().0;
        let (ctx, g2) = (a.0.egress_context(&mut a.1, att).unwrap(), a.1.prepare_transmit_group(att, glim).unwrap().unwrap());
        let (p2, r2, mtu) = (a.1.transmit_group(g2).unwrap().payload_len, encode_tcp_gso_header(&mut hbuf, 0, &a.1.transmit_group(g2).unwrap()).unwrap(), if v6 { 1280 } else { 1100 });
        a.0.trusted_decrease(now + 11, path_of(&a, id), mtu).unwrap();
        assert!(a.0.submit_group_parts(&mut a.1, now + 12, ctx, g2, &hbuf[..r2], p2, |_, _| panic!()) == Err(Error::Obsolete) && a.1.reject_unsubmitted_group(g2).unwrap());
        now += 20;
        while a.1.is_output_reserved(id) { let f = send(&mut a, now).unwrap(); assert!(f.len() <= mtu as usize); input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0); }
        for _ in 0..8 { now += 10; pump(&mut a, &mut b, &mut now); }
        assert_eq!(read_all(&mut b, child), pay);

        let (mut a, _b, id, _, now) = pair_with(managed_configured(local, 1052, cfg.clone(), true, None), managed(remote, 1053, cfg.clone()), &cfg, 0, local, remote);
        a.0.refresh(&mut a.1, id).unwrap();
        let (ip_len, mut pfx) = (if v6 { 40 } else { 20 }, vec![0u8; 14 + if v6 { 40 } else { 20 }]);
        let desc = TcpGsoDescriptor { owner: id, header: ntcp::IpHeader { ip: ip_meta(local.ip(), remote.ip()), hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 }, aggregate_tcp_len: 32 + 4 * 1400, tcp_header_len: 32, segment_payload_len: 1400 };
        let g = a.0.encapsulate_connected_tcp_gso(now + 1, desc, &mut pfx, 14, false, |_| true, |_| None).unwrap();
        assert!(g.ip_header_len == ip_len && g.segment_ip_len as usize == ip_len + 1432 && g.receipt.dont_fragment && (v6 || &pfx[24..26] == &[0, 0]));
        assert!(a.0.encapsulate_connected_tcp_gso(now + 2, TcpGsoDescriptor { segment_payload_len: 1480, ..desc }, &mut pfx, 14, false, |_| true, |_| None).is_none());
        if !v6 {
            let r = route_of(&a, id); admin_set_route_policy(&mut a, now + 3, r, 0, apol(true, None));
            a.0.refresh(&mut a.1, id).unwrap();
            assert!(a.0.encapsulate_connected_tcp_gso(now + 3, desc, &mut pfx, 14, false, |_| true, |_| None).is_none());
        }
    }
}

#[test]
fn ipv6_managed_tcp_fresh_and_gso_carry_constant_flow_label() {
    let wire_fl = |ip: &[u8]| (u32::from(ip[1] & 0x0f) << 16) | (u32::from(ip[2]) << 8) | u32::from(ip[3]);
    let (cfg, (local, remote)) = (gso_cfg(4), addresses(true));
    let (mut a, _b, id, _child, now) = pair_with(
        managed_configured(local, 1060, cfg.clone(), true, None),
        managed(remote, 1061, cfg.clone()),
        &cfg,
        0,
        local,
        remote,
    );
    a.0.refresh(&mut a.1, id).unwrap();

    // 1) Host::submit_fresh_tcp path via ConnectedIpHeader::fields()
    a.1.write(id, &[0x42u8; 512]).unwrap();
    let mut buf = [0u8; 2048];
    let mut fresh_fl = None;
    let res = a.1.offer_fresh_transmit(now + 10, id, &mut buf, 14 + 40, false, |fresh| {
        let fl = fresh.plain_encapsulation().unwrap().0.flow_label();
        assert!((1..=0x000F_FFFF).contains(&fl));
        match a.0.submit_fresh_tcp(fresh, now + 10, 14, 0, false, |pkt| {
            let wire = wire_fl(&pkt.header[14..]);
            assert_eq!(wire, fl);
            fresh_fl = Some(wire);
            BackendOutcome::Submitted
        }) {
            Some(FreshSubmission::Submitted(r)) => Some(r),
            _ => None,
        }
    });
    assert!(res.is_ok());
    let fl = fresh_fl.expect("fresh IPv6 TCP packet submitted");

    // 2) encode_tcp_gso_header via TransmitGroupView carries the same flow label
    let glim = ntcp::TransmitGroupLimits { max_bytes: usize::MAX, max_segments: usize::MAX, allow_psh: false, allow_cwr: false, allow_options: true };
    a.1.write(id, &[0x55u8; 8000]).unwrap();
    let att = selected(&mut a.1, now + 20).unwrap().0;
    let g = a.1.prepare_transmit_group(att, glim).unwrap().unwrap();
    let view = a.1.transmit_group(g).unwrap();
    assert_eq!(view.packet.flow_label, fl);
    let mut hbuf = [0u8; 144];
    let rlen = encode_tcp_gso_header(&mut hbuf, 14, &view).unwrap();
    assert!(rlen >= 60 && wire_fl(&hbuf[14..]) == fl);

    // 3) Host::encapsulate_connected_tcp_gso with ConnectedIpHeader fields carries the same flow label
    let mut pfx = [0u8; 14 + 40];
    let desc = TcpGsoDescriptor {
        owner: id,
        header: ntcp::IpHeader { ip: ip_meta(local.ip(), remote.ip()), hop_limit: 64, dscp: 0, ecn: 0, flow_label: fl },
        aggregate_tcp_len: 32 + 4 * 1400,
        tcp_header_len: 32,
        segment_payload_len: 1400,
    };
    assert!(a.0.encapsulate_connected_tcp_gso(now + 21, desc, &mut pfx, 14, false, |_| true, |_| None).is_some());
    assert_eq!(wire_fl(&pfx[14..]), fl);

    // 4) Out-of-range flow_label (> 0xFFFFF) is rejected by write_tcp_gso_ip_header
    let bad = ntcp::IpHeader { flow_label: 0x0010_0000, ..desc.header };
    assert!(write_tcp_gso_ip_header(&mut pfx[14..], bad, 1432).is_err());
}

#[test]
fn stateless_syn_cookie_synack_clamps_mss_to_host_receive_capability() {
    // Clamped MSS (1060 v4, 1300 v6) quantizes down to SYN_COOKIE_RCV_MSSTAB_V4/V6 entries.
    for (v6, recv_max, expected_mss) in [(false, 1100u32, 1000u16), (true, 1360u32, 1220u16)] {
        let (local, remote) = addresses(v6);
        let mut srv_cfg = config(4);
        srv_cfg.syn_cookies = ntcp::SynCookies::Always;
        srv_cfg.connection.mss = 4096;
        srv_cfg.connection.receive_ip_payload_limit = 65515;
        srv_cfg.connection.send_ip_payload_limit = 65515;
        srv_cfg.connection.pmtud = Some(PmtudConfig::new(1500));

        let (paths, limits) = managed_limits(&srv_cfg, 1, 1, 1, 4, 1).unwrap();
        let mut srv_host = Host::new(ContextId::new(1100 + u64::from(v6)), paths, limits, srv_cfg.connection.timebase, [1; 16]).unwrap();
        let recv_caps = ReceiveCapabilities {
            max_ip_packet: recv_max as usize,
            ipv4: if v6 { Ipv4Receive::Disabled } else { Ipv4Receive::Enabled { interpretation: true, source_routes: false } },
            ipv6: if v6 { Ipv6Receive::BaseHeader } else { Ipv6Receive::Disabled },
            gro: false,
        };
        let srv_ctx = srv_host.register_link(InterfaceKey(1), 1500, recv_caps, Forwarding::Forwarder(ForwarderId(9))).unwrap();
        srv_host.register_source(common::unscoped(remote.ip()), srv_ctx.link()).unwrap();
        srv_host.add_route(path::Route {
            destination: path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0).unwrap(),
            source: None, dscp: None, link: srv_ctx.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
        }).unwrap();
        let mut srv_ep = common::make_endpoint(srv_cfg.clone(), 1100 + u64::from(v6), remote.ip());
        srv_host.attach(&mut srv_ep).unwrap();
        srv_ep.enable_output_reservations_with_capacity(2).unwrap();
        let listener = srv_ep.listen(remote, 4).unwrap();

        let cap = <Host as ntcp::PathProvider>::receive_capability(&srv_host, v6).unwrap();
        assert_eq!(cap.ip_packet(), recv_max);

        let mut cli_cfg = config(4);
        cli_cfg.connection.mss = 4096;
        cli_cfg.connection.send_ip_payload_limit = 65515;
        let mut cli = managed(local, 1110 + u64::from(v6), cli_cfg.clone());
        cli.1.connect_with_path_provider(0, local, remote, options(&cli_cfg, 0), &mut cli.0).unwrap();
        let syn = send(&mut cli, 1).unwrap();

        input(&mut srv_host, &mut srv_ep, srv_ctx, 2, &syn, 0);
        assert!(
            srv_ep.connection_id(ntcp::Tuple { local: remote, remote: local }).is_none(),
            "stateless SYN cookie must not allocate TCB on SYN"
        );

        let synack = emit(&mut srv_host, &mut srv_ep, 3).expect("stateless SYN-ACK");
        let (ip, payload) = if v6 {
            let p = ntcp_ip6::parse(&synack).unwrap();
            (p.ip, p.payload)
        } else {
            let p = ntcp_ip::parse(&synack, false).unwrap();
            (p.ip, p.payload)
        };
        let seg = ntcp::wire::parse(ip, payload).unwrap();
        assert_eq!(seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
        assert_eq!(seg.options.mss, Some(expected_mss));

        // Completing the 3WHS via the cookie materializes the child on the listener.
        input(&mut cli.0, &mut cli.1, cli.2, 4, &synack, 0);
        let ack = send(&mut cli, 5).unwrap();
        input(&mut srv_host, &mut srv_ep, srv_ctx, 6, &ack, 0);
        assert!(srv_ep.accept(listener).is_ok());
    }
}
