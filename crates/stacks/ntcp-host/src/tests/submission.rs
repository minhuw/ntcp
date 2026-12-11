use super::common::{Side, admin_set_route_policy, ip_meta, seal_ipv4, send_ok as send};
use super::*;

fn quote(frame: &[u8]) -> QuoteKey {
    let (ip, h, total, protocol) = if frame[0] >> 4 == 4 { ntcp_ip::quote_header(frame).unwrap() } else { ntcp_ip6::quote_header(frame).unwrap() };
    let t = &frame[h..];
    QuoteKey {
        source: ip.source, destination: ip.destination, header_len: h as u32, packet_len: total as u32, protocol,
        transport: QuotedSelector::Tcp {
            source_port: u16::from_be_bytes([t[0], t[1]]), destination_port: u16::from_be_bytes([t[2], t[3]]),
            sequence: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        },
    }
}
fn sequence(f: &[u8]) -> u32 { match quote(f).transport { QuotedSelector::Tcp { sequence, .. } => sequence, _ => unreachable!() } }
fn records(h: &Host) -> Vec<Record> { h.ledger.records().collect() }
fn quoted_span(s: &Side, f: &[u8]) -> Option<(ConnectionId, u32, u32)> {
    s.0.tcp_quote(&s.1, &quote(f), None)?.ok().map(|(o, seg, _)| (o, seg.start, seg.end))
}

fn attempt_with(s: &mut Side, now: u64, out: BackendOutcome) -> Option<(TransmitAttempt, Vec<u8>, Submission)> {
    let (att, _, frame) = selected(&mut s.1, now)?;
    let ctx = s.0.egress_context(&mut s.1, att).unwrap();
    let t = s.0.submission_ticket(&mut s.1, ctx).unwrap();
    let mut calls = 0;
    let res = s.0.submit(&mut s.1, now, t, ctx, &frame, 0, |_| { calls += 1; out }).unwrap();
    assert_eq!(calls, 1);
    Some((att, frame, res))
}

fn connected(v6: bool, cfg: &EndpointConfig, id: u64) -> (Side, Side, ConnectionId, ConnectionId) {
    let (local, remote) = addresses(v6);
    let (mut a, mut b) = (managed(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()));
    let l = b.1.listen(remote, 1).unwrap();
    let cid = a.1.connect_with_path_provider(0, local, remote, options(cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    assert!(a.0.ledger.records().count() == 0 && b.0.ledger.records().count() == 0);
    let child = b.1.accept(l).unwrap();
    (a, b, cid, child)
}

fn refused(v6: bool, cfg: &EndpointConfig, id: u64) -> (Side, Vec<u8>) {
    let (local, remote) = addresses(v6);
    let (mut a, mut b) = (managed(local, id, cfg.clone()), managed(remote, id + 1, cfg.clone()));
    a.1.connect_with_path_provider(0, local, remote, options(cfg, 0), &mut a.0).unwrap();
    let syn = send(&mut a, 1).unwrap();
    input(&mut b.0, &mut b.1, b.2, 2, &syn, 0);
    (b, syn)
}

#[test]
fn connection_and_stateless_retries_blocking_and_refusals() {
    for v6 in [false, true] {
        let cfg = config(2);
        // Connected lane: blocked retries, no ledger evidence, send-window correlation, obsolete refusal.
        let (mut a, mut b, id, child) = connected(v6, &cfg, 1000);
        a.1.write(id, &[5; 1000]).unwrap();
        let (att, _, frame) = selected(&mut a.1, 100).unwrap();
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let mut ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        let mut calls = 0;
        for r in 0..3 {
            let Submission::Blocked(t) = a.0.submit(&mut a.1, 101 + r, ticket, ctx, &frame, 0, |_| { calls += 1; BackendOutcome::WouldBlock }).unwrap() else { panic!() };
            ticket = t;
        }
        assert!(a.0.submit(&mut a.1, 110, ticket, ctx, &frame, 0, |_| { calls += 1; BackendOutcome::Submitted }).unwrap() == Submission::Submitted && calls == 4);
        assert_eq!((a.0.ledger.pending_count(), records(&a.0).len()), (0, 0));
        let start = sequence(&frame);
        assert_eq!(quoted_span(&a, &frame), Some((id, start, start.wrapping_add(1000))));
        input(&mut b.0, &mut b.1, b.2, 112, &frame, 0);
        assert_eq!(b.1.read(child, &mut [0; 2000]).unwrap(), 1000);

        a.1.write(id, &[6; 1400]).unwrap();
        let (next, _, frame) = selected(&mut a.1, 120).unwrap();
        let ctx = a.0.egress_context(&mut a.1, next).unwrap();
        let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        let path = a.0.binding(id).unwrap().snapshot.path();
        a.0.trusted_decrease(121, path, if v6 { 1280 } else { 1100 }).unwrap();
        let ref_ = a.0.submit(&mut a.1, 122, t, ctx, &frame, 0, |_| panic!()).unwrap_err();
        assert!(ref_.error == Error::Obsolete && a.1.reject_unsubmitted(next).unwrap());
        a.0.cancel_submission(ref_.ticket);

        // Stateless lane: idempotent reservation, single ticket, sealed once, obsolete refusal.
        let (mut b, syn) = refused(v6, &cfg, 1004);
        let (att, pkt, frame) = selected(&mut b.1, 3).unwrap();
        assert_eq!(pkt.connection, None);
        let ctx = b.0.egress_context(&mut b.1, att).unwrap();
        for _ in 0..3 { b.0.egress_context(&mut b.1, att).unwrap(); b.0.validate_egress(&mut b.1, ctx, &frame, 0).unwrap(); }
        assert_eq!(b.0.ledger.pending_count(), 1);
        let mut ticket = b.0.submission_ticket(&mut b.1, ctx).unwrap();
        assert_eq!(b.0.submission_ticket(&mut b.1, ctx), Err(Error::InvalidContext));
        for r in 0..2 {
            let Submission::Blocked(t) = b.0.submit(&mut b.1, 4 + r, ticket, ctx, &frame, 0, |_| BackendOutcome::WouldBlock).unwrap() else { panic!() };
            ticket = t;
        }
        assert!(b.0.submit(&mut b.1, 10, ticket, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
        let sealed = records(&b.0);
        assert!(sealed.len() == 1 && !sealed[0].possibly_submitted && sealed[0].evidence.owner == Owner::Stateless);
        assert_eq!(b.0.correlate(11, &quote(&frame)).unique, Some(sealed[0]));
        b.0.collect(&b.1).unwrap();
        input(&mut b.0, &mut b.1, b.2, 20, &syn, 0);
        let (next, _, frame) = selected(&mut b.1, 21).unwrap();
        let ctx = b.0.egress_context(&mut b.1, next).unwrap();
        let t = b.0.submission_ticket(&mut b.1, ctx).unwrap();
        b.0.trusted_decrease(22, ctx.stamp().path(), if v6 { 1280 } else { 1100 }).unwrap();
        let ref_ = b.0.submit(&mut b.1, 23, t, ctx, &frame, 0, |_| panic!()).unwrap_err();
        assert_eq!(ref_.error, Error::Obsolete);
        b.1.reject_unsubmitted(next).unwrap();
        b.0.cancel_submission(ref_.ticket);
        assert_eq!((b.0.ledger.pending_count(), records(&b.0).len()), (0, 1));
    }
}

#[test]
fn unknown_rejected_not_submitted_and_partial_gso_outcomes() {
    let cfg = config(2);
    // Unknown outcome: quarantine kept, only stateless records possibly_submitted evidence.
    let (mut a, _b, id, _) = connected(false, &cfg, 1010);
    a.1.write(id, &[1; 500]).unwrap();
    let (att, _, res) = attempt_with(&mut a, 100, BackendOutcome::Unknown).unwrap();
    assert!(res == Submission::PossiblySubmitted && a.1.is_output_reserved(id) && records(&a.0).is_empty());
    let ctx = a.0.egress_context(&mut a.1, att).unwrap();
    let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    a.1.abandon_transmit(att).unwrap();
    a.0.cancel_submission(t);
    a.0.collect(&a.1).unwrap();

    let (mut b, syn) = refused(false, &cfg, 1012);
    let (att, frame, res) = attempt_with(&mut b, 3, BackendOutcome::Unknown).unwrap();
    assert!(res == Submission::PossiblySubmitted && records(&b.0)[0].possibly_submitted && b.0.correlate(4, &quote(&frame)).unique.is_some());
    let ctx = b.0.egress_context(&mut b.1, att).unwrap();
    let t = b.0.submission_ticket(&mut b.1, ctx).unwrap();
    b.1.abandon_transmit(att).unwrap();
    b.0.cancel_submission(t);
    b.0.collect(&b.1).unwrap();
    assert_eq!((records(&b.0).len(), b.0.ledger.pending_count()), (1, 0));

    // Rejected ticket reused on connected replacement; reclaimed on withdrawn stateless reply.
    let (mut b, _) = refused(false, &cfg, 1030);
    let (att, _, Submission::Rejected(ticket)) = attempt_with(&mut b, 3, BackendOutcome::Rejected).unwrap() else { panic!() };
    b.1.reject_unsubmitted(att).unwrap();
    b.0.collect(&b.1).unwrap();
    input(&mut b.0, &mut b.1, b.2, 4, &syn, 0);
    let (next, _, frame) = selected(&mut b.1, 5).unwrap();
    let ctx = b.0.egress_context(&mut b.1, next).unwrap();
    let ref_ = b.0.submit(&mut b.1, 6, ticket, ctx, &frame, 0, |_| panic!()).unwrap_err();
    assert_eq!(ref_.error, Error::Obsolete);
    b.0.cancel_submission(ref_.ticket);

    let (mut a, mut b, id, child) = connected(false, &cfg, 1032);
    a.1.write(id, &[3; 1200]).unwrap();
    let (att, _, Submission::Rejected(ticket)) = attempt_with(&mut a, 100, BackendOutcome::Rejected).unwrap() else { panic!() };
    a.1.reject_unsubmitted(att).unwrap();
    let (next, _, frame) = selected(&mut a.1, 101).unwrap();
    let ctx = a.0.egress_context(&mut a.1, next).unwrap();
    assert!(a.0.submit(&mut a.1, 102, ticket, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    input(&mut b.0, &mut b.1, b.2, 103, &frame, 0);
    let mut now = 110;
    pump(&mut a, &mut b, &mut now);
    assert_eq!(b.1.read(child, &mut [0; 2000]).unwrap(), 1200);

    // NotSubmitted cancels cleanly; stateless evidence expires at feedback_horizon.
    let (mut b, syn) = refused(false, &cfg, 1040);
    let (att, frame, res) = attempt_with(&mut b, 3, BackendOutcome::NotSubmitted).unwrap();
    assert!(res == Submission::Cancelled && records(&b.0).is_empty() && b.1.reject_unsubmitted(att).unwrap());
    b.0.collect(&b.1).unwrap();
    assert_eq!(b.0.correlate(4, &quote(&frame)).matches, 0);
    input(&mut b.0, &mut b.1, b.2, 5, &syn, 0);
    let frame = send(&mut b, 6).unwrap();
    let horizon = b.0.ledger.limits().feedback_horizon;
    assert!(b.0.correlate(6 + horizon - 1, &quote(&frame)).unique.is_some() && b.0.correlate(6 + horizon, &quote(&frame)).matches == 0);
    b.0.expire_submissions(6 + horizon);
    assert!(records(&b.0).is_empty());

    // Partial software GSO refusal repacketizes within new MTU without ledger evidence.
    for v6 in [false, true] {
        let mut gcfg = config(4);
        gcfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
        let (local, remote) = addresses(v6);
        let (mut a, mut b) = (managed_configured(local, 1020, gcfg.clone(), true, None), managed(remote, 1021, gcfg.clone()));
        let l = b.1.listen(remote, 1).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&gcfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let child = b.1.accept(l).unwrap();
        let payload: Vec<u8> = (0..6000).map(|i| i as u8).collect();
        a.1.write(id, &payload).unwrap();
        now += 10;
        let first = send(&mut a, now).unwrap();
        input(&mut b.0, &mut b.1, b.2, now + 1, &first, 0);
        let (held, _, frame) = selected(&mut a.1, now + 2).unwrap();
        let ctx = a.0.egress_context(&mut a.1, held).unwrap();
        let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        let mtu = if v6 { 1280 } else { 1100 };
        a.0.trusted_decrease(now + 3, a.0.binding(id).unwrap().snapshot.path(), mtu).unwrap();
        let ref_ = a.0.submit(&mut a.1, now + 4, t, ctx, &frame, 0, |_| panic!()).unwrap_err();
        a.1.reject_unsubmitted(held).unwrap();
        a.0.cancel_submission(ref_.ticket);
        now += 20;
        while a.1.is_output_reserved(id) {
            let f = send(&mut a, now).unwrap();
            assert!(f.len() <= mtu as usize);
            input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0);
        }
        pump(&mut a, &mut b, &mut now);
        let mut bytes = vec![0; payload.len()];
        assert_eq!((b.1.read(child, &mut bytes).unwrap(), bytes), (payload.len(), payload));
    }
}

#[test]
fn sequence_wrap_generation_reuse_and_ledger_isolation() {
    // Send-window quote correlation across 2^32 wrap and generation reuse.
    let (cfg, (local, remote)) = (config(1), addresses(false));
    let mut probe = managed(local, 1070, cfg.clone());
    probe.1.connect_with_path_provider(4, local, remote, options(&cfg, 0), &mut probe.0).unwrap();
    let base = sequence(&send(&mut probe, 5).unwrap()).wrapping_sub(1);
    let target = 0u32.wrapping_sub(1500);
    let open = u64::from(target.wrapping_sub(base)) * 4;
    let (mut a, mut b) = (managed(local, 1070, cfg.clone()), managed(remote, 1071, cfg.clone()));
    let l = b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(open, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let syn = send(&mut a, open).unwrap();
    assert_eq!((sequence(&syn), quoted_span(&a, &syn).map(|(o, ..)| o)), (target, Some(id)));
    input(&mut b.0, &mut b.1, b.2, open + 1, &syn, 0);
    let mut now = open + 2;
    pump(&mut a, &mut b, &mut now);
    let child = b.1.accept(l).unwrap();
    assert_eq!(quoted_span(&a, &syn), None);
    a.1.write(id, &[2; 4000]).unwrap();
    let mut frames = Vec::new();
    while let Some(f) = send(&mut a, now) { frames.push(f); now += 1; }
    assert!(frames.iter().any(|f| { let (_, s, e) = quoted_span(&a, f).unwrap(); s > e }));
    for (i, f) in frames.iter().enumerate() {
        input(&mut b.0, &mut b.1, b.2, now, f, 0);
        let ack = send(&mut b, now + 1).unwrap();
        input(&mut a.0, &mut a.1, a.2, now + 2, &ack, 0);
        for (k, fr) in frames.iter().enumerate() { assert_eq!(quoted_span(&a, fr).is_some(), k > i); }
        now += 10;
    }
    assert_eq!(b.1.read(child, &mut [0; 5000]).unwrap(), 4000);
    a.1.write(id, &[7; 500]).unwrap();
    let lost = send(&mut a, now).unwrap();
    a.1.abort(id).unwrap();
    while emit(&mut a.0, &mut a.1, now).is_some() {}
    a.1.release(id).unwrap();
    a.0.collect(&a.1).unwrap();
    let rep = a.1.connect_with_path_provider(now + 10, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let syn2 = send(&mut a, now + 11).unwrap();
    assert_eq!((quoted_span(&a, &lost), quoted_span(&a, &syn2).map(|(o, ..)| o)), (None, Some(rep)));

    // Connections need no ledger capacity; stateless still records within 1-slot limit.
    let one_each = |l: &mut LedgerLimits| { l.owners = 1; l.concurrent_attempts = 1; 2 };
    let mut a = managed_with(local, 1080, config(2), false, None, None, one_each);
    a.1.connect_with_path_provider(0, local, remote, options(&config(2), 0), &mut a.0).unwrap();
    a.1.connect_with_path_provider(0, SocketAddr::new(local.ip(), local.port() + 1), remote, options(&config(2), 0), &mut a.0).unwrap();
    let ((o1, _, f1), (o2, _, f2)) = (selected(&mut a.1, 1).unwrap(), selected(&mut a.1, 1).unwrap());
    for (att, fr) in [(o1, &f1), (o2, &f2)] {
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert!(a.0.submit(&mut a.1, 2, t, ctx, fr, 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted);
    }
    let mut b = managed_with(remote, 1081, config(2), false, None, None, one_each);
    input(&mut b.0, &mut b.1, b.2, 3, &f1, 0);
    send(&mut b, 4).unwrap();
    assert_eq!(records(&b.0).len(), 1);
}

#[test]
fn datagram_ledger_group_eviction_and_summary_blinding() {
    let (local, remote) = addresses(false);
    let make_ev = |link, path, flow, gen_, port, len| Evidence {
        link, path, owner: Owner::Datagram { flow, generation: gen_ },
        source: local.ip(), destination: remote.ip(), dscp: 0, header_len: 20, packet_len: 20 + u32::from(len), protocol: 17,
        transport: Selector::Udp { source_port: port, destination_port: 7, length: len, checksum: 0x4242 },
    };
    let make_qk = |port, len| QuoteKey {
        source: local.ip(), destination: remote.ip(), header_len: 20, packet_len: 20 + u32::from(len), protocol: 17,
        transport: QuotedSelector::Udp { source_port: port, destination_port: 7, length: len, checksum: 0x4242 },
    };

    // Group reservation + identical datagram across flow generation + horizon.
    let (mut h, mut ep, ing) = managed_with(local, 1090, config(2), false, None, None, |l| { l.concurrent_attempts = 2; 1 });
    let id = ep.connect_with_path_provider(0, local, remote, options(&config(2), 0), &mut h).unwrap();
    let path = h.binding(id).unwrap().snapshot.path();
    let owner = h.ledger.admit(Owner::Datagram { flow: 0, generation: 1 }).unwrap();
    let t = h.ledger.reserve_group(owner, &[make_ev(ing.link(), path, 0, 1, 5000, 100), make_ev(ing.link(), path, 0, 1, 5000, 200)]).unwrap();
    assert_eq!(h.ledger.seal(t, 10, false), 2);
    assert!(h.ledger.correlate(11, &make_qk(5000, 200)).unique.is_some() && h.ledger.release_owner(owner, 11));
    let o2 = h.ledger.admit(Owner::Datagram { flow: 0, generation: 2 }).unwrap();
    let t2 = h.ledger.reserve_group(o2, &[make_ev(ing.link(), path, 0, 2, 5000, 200)]).unwrap();
    h.ledger.seal(t2, 20, false);
    let both = h.ledger.correlate(21, &make_qk(5000, 200));
    let horizon = h.ledger.limits().feedback_horizon;
    assert_eq!((both.matches, both.summarized, both.unique, both.path), (1, true, None, Some(path)));
    assert_eq!(h.ledger.correlate(10 + horizon, &make_qk(5000, 200)).unique.map(|r| r.evidence.owner), Some(Owner::Datagram { flow: 0, generation: 2 }));
    assert_eq!(h.ledger.correlate(20 + horizon, &make_qk(5000, 200)).matches, 0);

    // Other owners' evictions never shadow live quote; discarded summary blinds key until horizon.
    let (mut h, mut ep, ing) = managed_with(local, 1100, config(2), false, None, None, |l| { l.owners = 3; l.history_per_owner = 1; 1 });
    let id = ep.connect_with_path_provider(0, local, remote, options(&config(2), 0), &mut h).unwrap();
    let path = h.binding(id).unwrap().snapshot.path();
    let mut commit = |e: Evidence, at| { let i = h.ledger.admit(e.owner).unwrap(); let t = h.ledger.reserve_group(i, &[e]).unwrap(); h.ledger.seal(t, at, false); };
    commit(make_ev(ing.link(), path, 0, 1, 5000, 100), 10);
    commit(make_ev(ing.link(), path, 0, 1, 5000, 108), 11);
    commit(make_ev(ing.link(), path, 1, 1, 5001, 100), 12);
    commit(make_ev(ing.link(), path, 1, 1, 5001, 108), 13);
    assert_eq!(h.ledger.correlate(20, &make_qk(5000, 108)).owner.map(|r| r.evidence.owner), Some(Owner::Datagram { flow: 0, generation: 1 }));
    assert_eq!((h.ledger.correlate(20, &make_qk(5000, 100)).summarized, h.ledger.correlate(20, &make_qk(5000, 100)).owner), (true, None));

    let (mut h, mut ep, ing) = managed_with(local, 1110, config(2), false, None, None, |l| { l.owners = 2; 1 });
    let id = ep.connect_with_path_provider(0, local, remote, options(&config(2), 0), &mut h).unwrap();
    let path = h.binding(id).unwrap().snapshot.path();
    let slots = 2 * h.ledger.limits().owners;
    for fl in 0..slots {
        let e = make_ev(ing.link(), path, fl, fl as u64 + 1, 6000 + fl as u16, 108);
        let i = h.ledger.admit(e.owner).unwrap();
        let t = h.ledger.reserve_group(i, &[e]).unwrap();
        h.ledger.seal(t, 10 + fl as u64, false);
        h.ledger.release_owner(i, 10 + fl as u64);
    }
    let reuse = make_ev(ing.link(), path, 100, 101, 6000, 108);
    let idx = h.ledger.admit(reuse.owner).unwrap();
    let last = make_ev(ing.link(), path, 101, 102, 7000, 108);
    let o = h.ledger.admit(last.owner).unwrap();
    let t = h.ledger.reserve_group(o, &[last]).unwrap();
    h.ledger.seal(t, 50, false);
    h.ledger.release_owner(o, 50);
    let t = h.ledger.reserve_group(idx, &[reuse]).unwrap();
    h.ledger.seal(t, 60, false);
    let blinded = h.ledger.correlate(61, &make_qk(6000, 108));
    assert_eq!((blinded.matches, blinded.summarized, blinded.owner, blinded.path), (1, true, None, None));
    assert_eq!(h.ledger.correlate(10 + h.ledger.limits().feedback_horizon, &make_qk(6000, 108)).owner.map(|r| r.evidence.owner), Some(reuse.owner));
}

#[test]
fn only_definitely_submitted_unfragmentable_bytes_prove_size() {
    for v6 in [false, true] {
        for case in 0..3u64 {
            if v6 && case == 1 { continue; }
            let (mut a, mut b, id, child) = connected(v6, &config(2), 2000 + case);
            let before = a.1.path_mtu_info(id).unwrap().unwrap();
            a.1.write(id, &[9; 1448]).unwrap();
            let mut now = 100;
            let (att, _, mut frame) = selected(&mut a.1, now).unwrap();
            if case == 1 { frame[4..6].copy_from_slice(&7u16.to_be_bytes()); frame[6] &= !0x40; seal_ipv4(&mut frame); }
            let ctx = a.0.egress_context(&mut a.1, att).unwrap();
            let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            let res = a.0.submit(&mut a.1, now, t, ctx, &frame, 0, |_| if case == 2 { BackendOutcome::Unknown } else { BackendOutcome::Submitted }).unwrap();
            if case == 2 { assert!(res == Submission::PossiblySubmitted && a.1.accept_transmit(now, att).unwrap()); } else { assert_eq!(res, Submission::Submitted); }
            input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 0);
            pump(&mut b, &mut a, &mut now);
            assert_eq!(b.1.read(child, &mut [0; 2048]).unwrap(), 1448);
            let after = a.1.path_mtu_info(id).unwrap().unwrap();
            assert_eq!(after.search_low, if case == 0 { 1500 } else { before.search_low });
        }
    }
}

#[test]
fn groups_and_gso_header_validation_and_encapsulation() {
    // write_tcp_gso_ip_header field and bounds validation.
    let v4_hdr = ntcp::IpHeader { ip: ip_meta("192.0.2.1".parse().unwrap(), "198.51.100.2".parse().unwrap()), hop_limit: 64, dscp: 18, ecn: 0 };
    let mut buf = [0xaa; 40];
    assert_eq!(write_tcp_gso_ip_header(&mut buf[..20], v4_hdr, 3000), Ok(20));
    assert_eq!((buf[0], buf[1], u16::from_be_bytes([buf[2], buf[3]]), &buf[4..12]), (0x45, 72, 3020, &[0, 0, 0x40, 0, 64, 6, 0, 0][..]));
    assert!(write_tcp_gso_ip_header(&mut buf[..19], v4_hdr, 3000).is_err() && write_tcp_gso_ip_header(&mut buf[..20], v4_hdr, 0).is_err());
    assert!(write_tcp_gso_ip_header(&mut buf[..20], v4_hdr, 65516).is_err() && write_tcp_gso_ip_header(&mut buf[..20], ntcp::IpHeader { hop_limit: 0, ..v4_hdr }, 100).is_err());
    assert_eq!(write_tcp_gso_ip_header(&mut buf, ntcp::IpHeader { ip: ip_meta("192.0.2.1".parse().unwrap(), "2001:db8::2".parse().unwrap()), ..v4_hdr }, 100), Err(Error::Codec(ntcp_ip::Error::Version)));

    // submit_group_parts retries/obsolete refusal + encapsulate_connected_tcp_gso checks.
    for v6 in [false, true] {
        let mut cfg = config(4);
        cfg.connection.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
        let (local, remote) = addresses(v6);
        let (mut a, mut b) = (managed_configured(local, 1030, cfg.clone(), true, None), managed(remote, 1031, cfg.clone()));
        let l = b.1.listen(remote, 1).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        let child = b.1.accept(l).unwrap();
        let glim = ntcp::TransmitGroupLimits { max_bytes: usize::MAX, max_segments: usize::MAX, allow_psh: false, allow_cwr: false, allow_options: true };
        let payload: Vec<u8> = (0..16000).map(|i| (i * 3) as u8).collect();
        a.1.write(id, &payload).unwrap();
        now += 10;
        let (att, _, _) = selected(&mut a.1, now).unwrap();
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let group = a.1.prepare_transmit_group(att, glim).unwrap().unwrap();
        let view = a.1.transmit_group(group).unwrap();
        let (v_payload_len, v_sz, v_count, v_hdr, v_pkt, v_opts) = (view.payload_len, view.segment_payload_len, view.segment_count, view.header, view.packet, view.options.to_vec());
        let gdata = a.1.with_transmit_group_parts(group, |ps| ps.iter().flat_map(|p| p.bytes()).copied().collect::<Vec<_>>()).unwrap();
        let mut hbuf = [0u8; 144];
        let rlen = encode_tcp_gso_header(&mut hbuf, 0, &a.1.transmit_group(group).unwrap()).unwrap();
        assert!(matches!(a.0.submit_group_parts(&mut a.1, now, ctx, group, &hbuf[..rlen], v_payload_len, |_, _| BackendOutcome::WouldBlock).unwrap(), Submission::Blocked(_)));
        assert!(a.0.submit_group_parts(&mut a.1, now + 1, ctx, group, &hbuf[..rlen], v_payload_len, |_, ps| { assert_eq!(ps.iter().map(|p| p.bytes().len()).sum::<usize>(), v_payload_len); BackendOutcome::Submitted }).unwrap() == Submission::Submitted);
        // Deliver cut segments to peer.
        for k in 0..v_count {
            let mut h = v_hdr;
            h.sequence = h.sequence.wrapping_add((k * v_sz) as u32);
            if k + 1 != v_count { h.flags &= !ntcp::wire::PSH; }
            if k != 0 { h.flags &= !ntcp::wire::CWR; }
            let mut out = vec![0; 2048];
            let n = ntcp::wire::encode(v_pkt.ip, h, &v_opts, &gdata[k * v_sz..(k + 1) * v_sz], &mut out).unwrap();
            let base = if v6 { 40 } else { 20 };
            let mut f = vec![0; base + n];
            f[base..].copy_from_slice(&out[..n]);
            let pkt = Transmit { len: n, ..v_pkt };
            if v6 { ntcp_ip6::encode(&mut f, pkt).unwrap(); } else { ntcp_ip::encode(&mut f, pkt, 0).unwrap(); }
            input(&mut b.0, &mut b.1, b.2, now + 2, &f, 0);
        }
        // Obsolete group rejected before backend call.
        let (att, _, _) = selected(&mut a.1, now + 10).unwrap();
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        let g2 = a.1.prepare_transmit_group(att, glim).unwrap().unwrap();
        let v2_payload_len = a.1.transmit_group(g2).unwrap().payload_len;
        let r2 = encode_tcp_gso_header(&mut hbuf, 0, &a.1.transmit_group(g2).unwrap()).unwrap();
        let mtu = if v6 { 1280 } else { 1100 };
        a.0.trusted_decrease(now + 11, a.0.binding(id).unwrap().snapshot.path(), mtu).unwrap();
        assert_eq!(a.0.submit_group_parts(&mut a.1, now + 12, ctx, g2, &hbuf[..r2], v2_payload_len, |_, _| panic!()), Err(Error::Obsolete));
        assert!(a.1.reject_unsubmitted_group(g2).unwrap());
        now += 20;
        while a.1.is_output_reserved(id) { let f = send(&mut a, now).unwrap(); assert!(f.len() <= mtu as usize); input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0); }
        for _ in 0..10 { now += 10; pump(&mut a, &mut b, &mut now); }
        let mut bytes = vec![0; payload.len()];
        assert_eq!((b.1.read(child, &mut bytes).unwrap(), bytes), (payload.len(), payload));

        // encapsulate_connected_tcp_gso MTU + DF-clear gating.
        let (mut a, mut b) = (managed_configured(local, 1052, cfg.clone(), true, None), managed(remote, 1053, cfg.clone()));
        b.1.listen(remote, 1).unwrap();
        let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        a.0.refresh(&mut a.1, id).unwrap();
        let ip_len = if v6 { 40 } else { 20 };
        let mut pfx = vec![0u8; 14 + ip_len];
        let desc = TcpGsoDescriptor { owner: id, header: ntcp::IpHeader { ip: ip_meta(local.ip(), remote.ip()), hop_limit: 64, dscp: 0, ecn: 0 }, aggregate_tcp_len: 32 + 4 * 1400, tcp_header_len: 32, segment_payload_len: 1400 };
        let g = a.0.encapsulate_connected_tcp_gso(now + 1, desc, &mut pfx, 14, false, |_| true, |_| None).unwrap();
        assert!(g.ip_header_len == ip_len && g.segment_ip_len as usize == ip_len + 1432 && g.receipt.dont_fragment);
        if !v6 { assert_eq!(&pfx[24..26], &[0, 0]); }
        assert!(a.0.encapsulate_connected_tcp_gso(now + 2, TcpGsoDescriptor { segment_payload_len: 1480, ..desc }, &mut pfx, 14, false, |_| true, |_| None).is_none());
        if !v6 {
            let route = a.0.binding(id).unwrap().snapshot.key().route();
            admin_set_route_policy(&mut a, now + 3, route, 0, path::AdminPolicy { discovery_disabled: true, estimate: None });
            a.0.refresh(&mut a.1, id).unwrap();
            assert!(a.0.encapsulate_connected_tcp_gso(now + 3, desc, &mut pfx, 14, false, |_| true, |_| None).is_none());
        }
    }
}
