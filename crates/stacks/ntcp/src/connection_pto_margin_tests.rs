use super::*;

fn sampled(margin_us: u64, peer_delay: u64, units: u64, iss: u32) -> (Connection, Connection) {
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, tlp: true, tlp_timer_margin_us: margin_us, peer_max_ack_delay_us: peer_delay,
        initial_window: InitialWindow::Iw10, rto_min_us: 200_000, timebase: CallerTimebase { units_per_second: units, ..Default::default() }, ..config(16_384, 1000) };
    let (t, mut a) = (cfg.timebase, Connection::active(tuple(), cfg.clone(), iss, 0).unwrap()); let syn = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap(); let sa = packet(&mut b, 0);
    a.input(t.ticks_from_us(100), &wire::parse(ip(b.tuple()), &sa).unwrap()).unwrap(); deliver(&mut a, &mut b, t.ticks_from_us(100));
    assert_eq!(a.rtt.srtt(), Some(t.ticks_from_us(100))); (a, b)
}
fn flight_payload() -> [u8; 4_000] {
    core::array::from_fn(|i| (i % 251) as u8)
}
fn flight(a: &mut Connection, b: &mut Connection, drop_tail: bool) {
    let t = a.config.timebase; a.write(&flight_payload()).unwrap();
    for i in 0..4 { let d = packet(a, t.ticks_from_us(200)); if !drop_tail || i != 3 { b.input(t.ticks_from_us(300), &wire::parse(ip(a.tuple()), &d).unwrap()).unwrap(); } }
    assert_eq!(a.flight(), 4000);
}
fn no_tx(a: &mut Connection, now: Instant) { assert_eq!(a.transmit(now, &mut [0; 2048]), Ok(None)); }

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=Real wire handshake/data/feedback at microsecond and nanosecond caller units, including sequence wrap: zero selects the baseline, default2ms and5ms suppress a probe before ordinary feedback. A lost tail with dropped earlier ACKs is repaired exactly once at the configured deadline; an arbitrarily large margin still cannot postpone the original RTO.
//# If Now() + PTO > TCP_RTO_expiration():
//# PTO = TCP_RTO_expiration() - Now()

//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//# Finally, if the time at which an RTO would fire (here denoted as
//# "TCP_RTO_expiration()") is sooner than the computed time for the PTO,
//# then the sender schedules a TLP to be sent at that RTO time.
#[test]
fn pto_margin_ack_loss_and_rto_cap_wire() {
    assert_eq!(ConnectionConfig::default().tlp_timer_margin_us, 2000); let mut bytes = [0; 2048];
    for (units, iss) in [(1_000_000, 0), (1_000_000_000, u32::MAX - 1999)] {
        for (margin, exp_us) in [(0, 400), (2000, 2400), (5000, 5400)] {
            let (mut a, mut b) = sampled(margin, 0, units, iss); let t = a.config.timebase; flight(&mut a, &mut b, false);
            let (orig_rto, cwnd) = (a.rto_deadline, a.congestion.cwnd()); assert_eq!(a.tlp_deadline, Some(t.ticks_from_us(exp_us)));
            a.timeout(t.ticks_from_us(499)).unwrap(); let out = a.transmit(t.ticks_from_us(499), &mut bytes).unwrap();
            if margin == 0 { let d = wire::parse(ip(a.tuple()), &bytes[..out.unwrap()]).unwrap(); assert!(d.header.sequence == iss.wrapping_add(3001) && d.payload.len() == 1000 && a.tlp_end.is_some()); }
            else { assert!(out.is_none() && a.rto_deadline == orig_rto && a.tlp_end.is_none()); }
            assert!(a.congestion.cwnd() == cwnd && a.prr.is_none()); b.immediate_ack(); deliver(&mut b, &mut a, t.ticks_from_us(500));
            assert!(a.transport_info().unacked == 0 && a.loss_timer.is_none()); a.timeout(t.ticks_from_us(6000)).unwrap(); no_tx(&mut a, t.ticks_from_us(6000));

            let (mut a, mut b) = sampled(margin, 0, units, iss); flight(&mut a, &mut b, true); b.immediate_ack(); packet(&mut b, t.ticks_from_us(300));
            let exp = t.ticks_from_us(exp_us); a.timeout(exp - 1).unwrap(); no_tx(&mut a, exp - 1);
            a.timeout(exp).unwrap(); let (cwnd, raw) = (a.congestion.cwnd(), packet(&mut a, exp)); let d = wire::parse(ip(a.tuple()), &raw).unwrap();
            assert_eq!((d.header.sequence, d.payload.len(), a.congestion.cwnd(), a.congestion.in_recovery(), a.prr.is_none(), a.loss_timer),
                (iss.wrapping_add(3001), 1000, cwnd, false, true, a.rto_deadline.map(|r| (LossTimer::Rto, r))));
            a.timeout(exp + 1).unwrap(); no_tx(&mut a, exp + 1); b.input(exp, &d).unwrap(); b.immediate_ack(); deliver(&mut b, &mut a, exp + t.ticks_from_us(100));
            assert!(a.transport_info().unacked == 0 && a.loss_timer.is_none());
        }
        for margin in [200_000, u64::MAX] {
            let (mut a, mut b) = sampled(margin, 0, units, iss); let t = a.config.timebase; flight(&mut a, &mut b, true); let rto = a.rto_deadline.unwrap();
            assert_eq!(a.tlp_deadline, Some(rto)); a.timeout(rto - 1).unwrap(); assert!(!a.tlp_pending && !a.retx_pending); no_tx(&mut a, rto - 1);
            a.timeout(rto).unwrap(); assert_eq!(wire::parse(ip(a.tuple()), &packet(&mut a, rto)).unwrap().payload.len(), 1000);
            assert_eq!((a.rto_deadline, t.us_from_ticks(rto)), (Some(rto.saturating_add(a.rto())), 200_300));
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8985#section-7.2
//= type=test
//= reason=With0/2ms/MAX multi-packet margin, a sampled single packet still uses exactly2*SRTT+configured10ms peer delay. Short packets preserve the separate ACK floor; removing SRTT preserves the one-second fallback and original RTO cap in both caller units.
//# Third, when the FlightSize is one segment, the sender MAY inflate the
//# PTO by TLP.max_ack_delay to accommodate a potentially delayed
//# acknowledgment and reduce the risk of spurious retransmissions.
fn pto_margin_preserves_single_short_unsampled_and_oversized_budgets() {
    for units in [1_000_000, 1_000_000_000] {
        for margin in [0, 2000, u64::MAX] {
            let (mut a, _) = sampled(margin, 10_000, units, 0); let t = a.config.timebase;
            a.write(&[42; 1000]).unwrap(); packet(&mut a, t.ticks_from_us(200)); assert_eq!(a.tlp_deadline, Some(t.ticks_from_us(10_400)));
            a.rtt = RttEstimator::with_timebase(1_000_000, t); a.schedule_tlp(); assert_eq!(a.tlp_deadline, a.rto_deadline);
            a.rto_deadline = Some(t.ticks_from_us(2_000_000)); a.schedule_tlp(); assert_eq!(a.tlp_deadline, Some(t.ticks_from_us(1_000_200)));
        }
        for margin in [0, 2000] {
            let (mut a, _) = sampled(margin, 10_000, units, 0);
            let t = a.config.timebase;
            a.set_nagle(false);
            a.write(&[42; 500]).unwrap();
            packet(&mut a, t.ticks_from_us(200));
            // Single short packet uses `2 * SRTT + peer_max_ack_delay`.
            assert_eq!(a.tlp_deadline, Some(t.ticks_from_us(10_400)));
            a.write(&[43; 500]).unwrap();
            packet(&mut a, t.ticks_from_us(201));
            // Multi-packet flight uses `2 * SRTT + margin` without a
            // short-packet peer-delay floor (Linux `tcp_output.c:2864-2911`).
            assert_eq!(a.tlp_deadline, Some(t.ticks_from_us(201 + 200 + margin)));
        }
        for delay in [u64::MAX / 1000 + 1, u64::MAX] {
            let (mut a, _) = sampled(0, delay, units, 0);
            let t = a.config.timebase;
            a.set_nagle(false);
            // Single short segment applies oversized peer delay -> capped at RTO.
            a.write(&[42; 500]).unwrap();
            packet(&mut a, t.ticks_from_us(200));
            assert_eq!(a.tlp_deadline, Some(a.rto_deadline.unwrap()));
            // Multi-segment flight uses `2 * SRTT + margin` (0), unaffected by peer delay.
            a.write(&[42; 500]).unwrap();
            packet(&mut a, t.ticks_from_us(201));
            assert_eq!(a.tlp_deadline, Some(t.ticks_from_us(401)));
        }
    }
}

#[test]
fn closing_and_reopening_without_ack_progress_keeps_the_original_probe_deadline() {
    let (mut a, mut b) = sampled(2_000, 0, 1_000_000, 0);
    flight(&mut a, &mut b, true);
    let (pto, rto) = (a.tlp_deadline.unwrap(), a.rto_deadline.unwrap());
    assert!(pto < rto);

    ack_una(&mut a, 300, 0);
    assert_eq!((a.snd_wnd, a.tlp_deadline), (0, Some(pto)));
    assert_eq!(a.next_deadline(), Some(rto));
    no_tx(&mut a, 300);
    ack_una(&mut a, 400, 8_000);
    assert_eq!((a.tlp_deadline, a.next_deadline()), (Some(pto), Some(pto)));
    no_tx(&mut a, 400);

    ack_una(&mut a, pto - 1, 0);
    a.timeout(pto).unwrap();
    no_tx(&mut a, pto);
    assert_eq!(a.next_deadline(), Some(rto));
}

// Only the ACK of the first two segments gets back. It closes the window at 300 us.
// The third arrived too, but the fourth was lost. Both RTT samples are 100 us.
fn closed_by_advancing_ack() -> (Connection, Connection, Instant, Instant) {
    let margin = 2_000;
    let (mut a, mut b) = sampled(margin, 0, 1_000_000, 0);
    flight(&mut a, &mut b, true);
    ack_b_off(&mut a, 300, 2_000, 0);
    let (pto, rto) = (300 + 2 * 100 + margin, 300 + a.rto());
    assert_eq!((a.snd_wnd, a.tlp_deadline), (0, Some(pto)));
    assert_eq!(a.next_deadline(), Some(rto));
    no_tx(&mut a, 300);
    (a, b, pto, rto)
}

#[test]
fn reopening_keeps_the_probe_deadline_set_by_the_advancing_ack() {
    let (mut a, mut b, pto, _) = closed_by_advancing_ack();
    for (at, window) in [(400, 4_000), (600, 8_000), (pto - 1, 12_000)] {
        ack_una(&mut a, at, window);
        assert_eq!(a.next_deadline(), Some(pto));
        no_tx(&mut a, at);
    }
    a.timeout(pto - 1).unwrap();
    assert!(!a.tlp_pending && !a.retx_pending);
    no_tx(&mut a, pto - 1);
    a.timeout(pto).unwrap();
    let probe = tx(&mut a, pto);
    assert_eq!((probe.seq(), probe.len()), (3_001, 1_000));
    assert_eq!(probe.p.as_slice(), &flight_payload()[3_000..]);
    no_tx(&mut a, pto);
    in_pkt(&mut b, pto, &probe);
    read_eq(&mut b, &flight_payload());
    assert_eq!(b.read(&mut [0; 1]), Err(Error::WouldBlock));
    a.timeout(pto + 1).unwrap();
    ack_una(&mut a, pto + 1, 16_000);
    no_tx(&mut a, pto + 1);
    assert_eq!(a.next_deadline(), Some(pto + a.rto()));
    assert_eq!((a.loss_events.loss_probes, a.loss_events.timeouts), (1, 0));

    assert_eq!(del_p(&mut b, &mut a, pto + 2).ack(), 4_001);
    assert_eq!((a.acknowledged(), a.transport_info().unacked, a.next_deadline()), (4_000, 0, None));
    no_tx(&mut a, pto + 2);
}

#[test]
fn closing_an_open_window_at_or_after_pto_discards_the_probe() {
    for late in [0, 1] {
        let (mut a, _, pto, rto) = closed_by_advancing_ack();
        ack_una(&mut a, 400, 4_000);
        assert!(a.snd_wnd != 0 && a.persist_interval == 0);
        assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto)));
        // The closing ACK arrives before the sender services the due PTO.
        let close = pto + late;
        ack_una(&mut a, close, 0);
        assert_eq!((a.snd_wnd, a.tlp_deadline, a.tlp_pending), (0, None, false));
        assert_eq!(a.next_deadline(), Some(rto));
        no_tx(&mut a, close);
        reopen_and_expect_head(a, close + 1, rto);
    }
}

#[test]
fn reopening_at_probe_expiry_keeps_the_head_timeout() {
    let (a, _, pto, rto) = closed_by_advancing_ack();
    // The window update reaches the sender before any timer pass at the PTO.
    reopen_and_expect_head(a, pto, rto);
}

#[test]
fn reopening_after_probe_expiry_keeps_the_head_timeout() {
    let (mut a, _, pto, rto) = closed_by_advancing_ack();
    a.timeout(pto).unwrap();
    no_tx(&mut a, pto);
    reopen_and_expect_head(a, pto + 1, rto);
}

#[test]
fn closing_before_submission_cancels_a_pending_tail_probe() {
    let (mut a, _, pto, _) = closed_by_advancing_ack();
    ack_una(&mut a, 400, 4_000);
    assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto)));
    let rto = pto + a.rto();
    a.timeout(pto).unwrap();
    assert!(a.tlp_pending && a.tlp_end.is_none());
    assert_eq!(a.loss_timer, Some((LossTimer::Rto, rto)));
    ack_una(&mut a, pto + 1, 0);
    assert_eq!((a.snd_wnd, a.tlp_pending, a.tlp_deadline), (0, false, None));
    assert_eq!(a.loss_timer, Some((LossTimer::Rto, rto)));
    no_tx(&mut a, pto + 1);
    reopen_and_expect_head(a, pto + 2, rto);
}

fn reopen_and_expect_head(mut a: Connection, open: Instant, rto: Instant) {
    ack_una(&mut a, open, 4_000);
    assert!(a.snd_wnd != 0 && !a.tlp_pending && a.tlp_deadline.is_none());
    assert_eq!(a.loss_timer, Some((LossTimer::Rto, rto)));
    assert_eq!(a.next_deadline(), Some(rto));
    no_tx(&mut a, open);
    a.timeout(rto - 1).unwrap();
    no_tx(&mut a, rto - 1);
    assert_eq!((a.loss_events.loss_probes, a.loss_events.timeouts), (0, 0));
    a.timeout(rto).unwrap();
    let head = tx(&mut a, rto);
    assert_eq!((head.seq(), head.p.as_slice()), (2_001, &flight_payload()[2_000..3_000]));
    assert_eq!((a.loss_events.loss_probes, a.loss_events.timeouts), (0, 1));
}

#[test]
fn a_closed_window_probes_the_head_byte_or_lone_fin_at_rto() {
    for (fin, payload) in [(false, &b"x"[..]), (true, &b""[..])] {
        let (mut a, _) = sampled(2_000, 0, 1_000_000, 0);
        if fin { a.shutdown().unwrap(); } else { a.write(b"xy").unwrap(); }
        let sent = tx(&mut a, 200);
        let (pto, rto, interval) = (400, 200 + a.rto(), a.rto());
        assert_eq!((sent.seq(), sent.flags() & FIN != 0, sent.len()), (1, fin, if fin { 0 } else { 2 }));
        assert_eq!(a.loss_timer, Some((LossTimer::Pto, pto)));
        ack_una(&mut a, 300, 0);
        assert_eq!((a.snd_wnd, a.tlp_deadline), (0, (!fin).then_some(pto)));
        assert_eq!(a.next_deadline(), Some(rto));
        a.timeout(rto - 1).unwrap();
        no_tx(&mut a, rto - 1);
        // With a flight, the RTO drives persist. Only data keeps a dormant PTO until then.
        assert_eq!(a.loss_timer, Some((LossTimer::Rto, rto)));
        assert_eq!(a.tlp_deadline, (!fin).then_some(pto));
        a.timeout(rto).unwrap();
        assert!(a.probe_pending && !a.tlp_pending && a.tlp_deadline.is_none() && a.loss_timer.is_none());
        let probe = tx(&mut a, rto);
        assert_eq!((probe.seq(), probe.flags() & FIN != 0, probe.p.as_slice()), (1, fin, payload));
        assert_eq!((a.loss_events.loss_probes, a.loss_events.timeouts), (0, 0));
        assert_eq!(a.loss_timer, Some((LossTimer::Rto, rto + 2 * interval)));
        no_tx(&mut a, rto);
    }
}
