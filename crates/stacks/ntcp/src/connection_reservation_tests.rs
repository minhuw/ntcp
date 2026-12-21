use super::*;
use crate::connection::test_support::commit_reserved;

fn gso_select_out(a: &mut Connection, now: Instant, max_bytes: usize, bytes: &mut [u8]) -> Option<crate::connection::SelectedOutput> {
    a.with_local_tx(|c, pool| {
        c.transmit_selected_with_gso_in(pool, now, bytes, usize::MAX, true, true, Some(crate::GsoLimits { max_bytes, max_segments: 4 }))
    }).unwrap()
}

fn gso_select(a: &mut Connection, now: Instant, max_bytes: usize, bytes: &mut [u8]) -> Option<usize> {
    gso_select_out(a, now, max_bytes, bytes).map(|s| s.total_len)
}

fn capture_gso(a: &mut Connection, sel: crate::connection::SelectedOutput, bytes: &[u8], ecn: u8) -> (crate::output_reservation::OutputReservation, crate::output_reservation::Departure) {
    let mut res = crate::output_reservation::OutputReservation::new();
    res.parts = Vec::with_capacity(crate::output_reservation::RESERVATION_INITIAL_PARTS);
    let dep = a.last_departure.unwrap();
    let tok = res.token().unwrap();
    let hdr_len = usize::from(bytes[12] >> 4) * 4;
    a.with_local_tx(|c, pool| {
        let tx = crate::Transmit {
            connection: None, tx_timestamp: None, ipv4_options: Default::default(), ecn,
            ip: ip(tuple()), len: sel.total_len, hop_limit: 64, dscp: 0, flow_label: 0, mark: 0,
        };
        res.capture_parts(pool, &tx, &bytes[..hdr_len], &[], sel.payload_len, tok, |pool, parts| {
            c.dup_send_tx_parts(pool, sel.payload_offset, sel.payload_len, parts);
        });
    });
    res.current.as_mut().unwrap().departure = Some(dep);
    (res, dep)
}

#[test]
fn reserved_nonhead_sack_retry_pmtu_rejection_and_departure_timers() {
    use crate::output_reservation::OutputReservation;
    // Nonhead SACK retry with exhausted PRR credit survives lower_mss & zero-alloc fragmentation.
    for iss in [0, u32::MAX - 4999] {
        let mut a = rack_flight(iss);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        packet(&mut a, 200_000);
        strict_ack(&mut a, 200_001, 1000, &[(7000, 10_000)]);
        let (mut bytes, mut last) = ([0; 2048], 0);
        for _ in 0..20 {
            let Some(n) = a.transmit_selected(200_001, &mut bytes, true).unwrap() else { break; };
            last = n;
            if a.prr.unwrap().credit() == 0 { break; }
        }
        assert_eq!(a.prr.unwrap().credit(), 0);
        let seg = wire::parse(ip(tuple()), &bytes[..last]).unwrap();
        let (sequence, payload) = (seg.header.sequence, seg.payload.to_vec());
        assert!(Seq(sequence) != a.snd_una && !payload.is_empty());
        let mut res = OutputReservation::new();
        let tok = res.token().unwrap();
        let mut scratch = crate::tx_pool::TxPool::heap_default();
        let tx = crate::Transmit { connection: None, tx_timestamp: None, ipv4_options: Default::default(), ecn: 0, ip: ip(tuple()), len: last, hop_limit: 64, dscp: 0, flow_label: 0, mark: 0 };
        res.capture_bytes_for_test(&mut scratch, &tx, &bytes, tok);
        a.lower_mss(64).unwrap();
        let counters = a.prr.unwrap().counters();
        let rec = a.sack_recovery.map(|r| (r.high_rxt, r.rescue_rxt, r.pipe));
        let bounds = (a.snd_nxt, a.snd_una, a.send_base, a.send.len());
        assert_eq!(a.transmit(200_001, &mut [0; 2048]).unwrap(), None);
        let (mut total, mut dep) = (0, a.last_departure.unwrap());
        crate::allocation_tests::fail_after(0, || loop {
            let p = res.fragment(scratch.arena(), 84, &mut bytes, true, a.timestamp_value(400_000)).unwrap();
            let s = wire::parse(p.ip, &bytes[..p.len]).unwrap();
            assert!(s.header.sequence == sequence.wrapping_add(total as u32) && s.payload == &payload[total..total + s.payload.len()]);
            let count = s.payload.len();
            let r = res.current.as_mut().unwrap();
            a.accept_reserved_output(400_000 + total as u64, &mut dep, total, count, r.finished).unwrap();
            total += count;
            if r.finished { break; }
            r.offset += r.emitted_bytes;
            r.sacks += r.emitted_sacks;
        });
        assert!(total == payload.len() && a.prr.unwrap().credit() == 0 && a.prr.unwrap().counters() == counters);
        assert!(a.sack_recovery.map(|r| (r.high_rxt, r.rescue_rxt, r.pipe)) == rec && (a.snd_nxt, a.snd_una, a.send_base, a.send.len()) == bounds);
    }

    // Rejection withdraws only latest PMTU output, not older sequence attempts behind pure ACK.
    let (mut a, _) = pair(ConnectionConfig { pmtud: Some(crate::PmtudConfig::new(1500)), nagle: false, ..config(1024, 128) }, 100);
    a.write(b"local rejection").unwrap();
    packet(&mut a, 40);
    let (range, info, counters) = (a.last_pmtu_output.unwrap(), a.path_mtu_info(), (a.snd_nxt, a.congestion.cwnd(), a.congestion.ssthresh()));
    a.reject_reserved_output();
    assert!(a.last_pmtu_output.is_none() && !a.pmtud.as_mut().unwrap().reject_latest(range.0, range.1) && a.path_mtu_info() == info);
    assert_eq!((a.snd_nxt, a.congestion.cwnd(), a.congestion.ssthresh()), counters);
    a.write(b"another output").unwrap();
    packet(&mut a, 41);
    let range = a.last_pmtu_output.unwrap();
    a.ack_pending = true;
    packet(&mut a, 42);
    assert!(a.last_pmtu_output.is_none());
    a.reject_reserved_output();
    assert!(a.pmtud.as_mut().unwrap().reject_latest(range.0, range.1));

    // Departure preserves older flight & fragment ages across wrap; control departures own their timers.
    let cfg = ConnectionConfig { nagle: false, tlp: false, ..config(1024, 100) };
    for iss in [100, u32::MAX - 50] {
        let (mut a, _) = pair(cfg.clone(), iss);
        a.write(&[1; 200]).unwrap();
        packet(&mut a, 40);
        let (dl, head) = (a.rto_deadline, a.rack.head_transmission(a.snd_una));
        a.transmit_selected(41, &mut [0; 2048], true).unwrap().unwrap();
        let mut d = a.last_departure.unwrap();
        let late = dl.unwrap() + 1;
        assert!(!d.rto);
        a.accept_reserved_output(late, &mut d, 0, 100, true).unwrap();
        assert!(a.rto_deadline == dl && a.rack.head_transmission(a.snd_una) == head);
        a.timeout(late).unwrap();
        assert_eq!(a.consecutive_timeouts, 1);

        let (mut a, _) = pair(cfg.clone(), iss);
        a.write(&[1; 100]).unwrap();
        a.shutdown().unwrap();
        a.transmit_selected(40, &mut [0; 2048], true).unwrap().unwrap();
        let (mut d, start, cnt) = (a.last_departure.unwrap(), a.snd_una, (a.snd_nxt, a.rack.counts().retransmitted));
        a.accept_reserved_output(2_000_000, &mut d, 0, 31, false).unwrap();
        let dl = a.rto_deadline;
        assert_eq!(a.rack.head_transmission(start), Some((start.wrapping_add(31), 2_000_000)));
        a.accept_reserved_output(2_100_000, &mut d, 31, 69, true).unwrap();
        assert!(a.rto_deadline == dl && a.fin_sent_at == Some(2_100_000) && (a.snd_nxt, a.rack.counts().retransmitted) == cnt && a.sample.is_none());
        assert_eq!(a.rack.head_transmission(start.wrapping_add(31)), Some((start.wrapping_add(100), 2_100_000)));
        let cwnd = a.congestion.cwnd();
        a.timeout(2_100_000).unwrap();
        assert_eq!(a.congestion.cwnd(), cwnd);
        a.timeout(dl.unwrap()).unwrap();
        assert_eq!(a.consecutive_timeouts, 1);
    }

    let mut a = Connection::active(tuple(), cfg.clone(), 100, 0).unwrap();
    a.transmit_selected(0, &mut [0; 2048], true).unwrap().unwrap();
    let mut d = a.last_departure.unwrap();
    assert!(d.syn && d.rto);
    a.accept_reserved_output(2_000_000, &mut d, 0, 0, true).unwrap();
    a.timeout(2_000_000).unwrap();
    assert_eq!((a.rto_deadline, a.syn_retransmissions, a.sample, a.sample_departure), (Some(2_000_000 + a.rto()), 0, Some((Seq(101), 0)), Some(2_000_000)));

    let (mut a, _) = pair(cfg.clone(), 100);
    a.shutdown().unwrap();
    a.transmit_selected(40, &mut [0; 2048], true).unwrap().unwrap();
    let mut d = a.last_departure.unwrap();
    assert!(d.fin && d.rto);
    a.accept_reserved_output(2_000_000, &mut d, 0, 0, true).unwrap();
    a.timeout(2_000_000).unwrap();
    assert_eq!((a.fin_sent_at, a.rto_deadline, a.consecutive_timeouts), (Some(2_000_000), Some(2_000_000 + a.rto()), 0));

    let (mut a, _) = pair(cfg, 100);
    a.write(&[1; 100]).unwrap();
    a.snd_wnd = 0;
    a.probe_pending = true;
    a.persist_interval = a.rto();
    a.transmit_selected(40, &mut [0; 2048], true).unwrap().unwrap();
    let (mut d, interval) = (a.last_departure.unwrap(), a.persist_interval);
    assert!(d.persist && d.bypass && !d.rto);
    a.accept_reserved_output(2_000_000, &mut d, 0, 0, true).unwrap();
    assert_eq!((a.persist_interval, a.persist_unanswered_since, a.rto_deadline.or(a.persist_deadline)),
        (interval, Some(2_000_000), Some(2_000_000 + interval)));
}

#[test]
fn reserved_probe_pacing_tlp_fresh_rtt_nonhead_rto_and_stale_history() {
    // Probe pacing preserves prior debt; options-only fragment costs nothing.
    for general in [false, true] {
        let cfg = ConnectionConfig {
            sack: true, rack: true, tlp: true, nagle: false, prr: !general, prr_pacing: true,
            pacing: general.then_some(PacingConfig { initial_window_burst: false, max_burst_segments: 1, ..Default::default() }),
            ..config(1024, 100)
        };
        let (mut a, _) = pair(cfg, 100);
        a.write(&[1; 200]).unwrap();
        packet(&mut a, 40);
        let prev = (a.pacer, a.pacing_deadline);
        assert!(a.pacing_deadline.is_some_and(|at| at > 40));
        a.tlp_pending = true;
        a.tlp_fresh_rtt = true;
        a.transmit_selected(40, &mut [0; 2048], true).unwrap().unwrap();
        let mut d = a.last_departure.unwrap();
        let sel = (a.snd_nxt, a.tlp_end, a.tlp_flight, a.rack.counts().retransmitted);
        assert!(d.bypass && d.rto && !d.tlp && (a.pacer, a.pacing_deadline) == prev && a.reserved_pacing_deadline(40, &d).is_none());
        a.accept_reserved_output(40, &mut d, 0, 0, false).unwrap();
        assert!((a.pacer, a.pacing_deadline) == prev && d.rto);
        let mut exp_pacer = a.pacer;
        if let Some(iv) = d.interval { exp_pacer.sent(40, 100, iv); }
        a.accept_reserved_output(40, &mut d, 0, 100, true).unwrap();
        assert_eq!(a.pacer, exp_pacer);
        if let Some((rtt, cwnd)) = d.legacy_rate {
            assert_eq!(a.pacing_deadline, Some(prev.1.unwrap() + (100 * rtt as u128).div_ceil(cwnd as u128).max(1) as u64));
        }
        assert!((a.snd_nxt, a.tlp_end, a.tlp_flight, a.rack.counts().retransmitted) == sel && a.tlp_deadline.is_none());
    }

    // TLP departure owns RTO restart; overdue older flight keeps its own RTO.
    let cfg = ConnectionConfig { sack: true, rack: true, tlp: true, nagle: false, ..config(1024, 100) };
    let (mut a, _) = pair(cfg.clone(), 100);
    a.write(&[1; 100]).unwrap();
    packet(&mut a, 40);
    a.tlp_pending = true;
    a.tlp_fresh_rtt = true;
    a.transmit_selected(50, &mut [0; 2048], true).unwrap().unwrap();
    let (mut d, sel) = (a.last_departure.unwrap(), (a.tlp_end, a.tlp_flight, a.rack.counts().retransmitted));
    a.accept_reserved_output(2_000_000, &mut d, 0, 100, true).unwrap();
    a.timeout(2_000_000).unwrap();
    assert!(a.rto_deadline == Some(2_000_000 + a.rto()) && (a.tlp_end, a.tlp_flight, a.rack.counts().retransmitted) == sel && a.tlp_deadline.is_none() && a.consecutive_timeouts == 0);

    let (mut a, _) = pair(cfg, 100);
    a.write(&[1; 200]).unwrap();
    packet(&mut a, 40);
    let dl = a.rto_deadline.unwrap();
    a.transmit_selected(41, &mut [0; 2048], true).unwrap().unwrap();
    let mut d = a.last_departure.unwrap();
    assert!(d.tlp && !d.rto);
    a.accept_reserved_output(dl + 1, &mut d, 0, 100, true).unwrap();
    assert_eq!((a.rto_deadline, a.loss_timer), (Some(dl), Some((LossTimer::Rto, dl))));
    a.timeout(dl + 1).unwrap();
    assert_eq!(a.consecutive_timeouts, 1);

    // Fresh RTT uses departure time, not selection time.
    let (mut a, _) = pair(ConnectionConfig { timestamps: true, sack: true, rack: true, ..config(1024, 100) }, 100);
    a.write(&[1; 100]).unwrap();
    a.transmit_selected(40, &mut [0; 2048], true).unwrap().unwrap();
    let echo = a.timestamp_value(40);
    commit_reserved(&mut a, 2_000_000);
    assert!(a.sample.is_none());
    let mut exp = a.rtt.clone();
    exp.sample(100);
    let (next, end) = (a.receive.next(), a.snd_nxt);
    timestamp_input(&mut a, 2_000_100, next, end, ACK, Some((2000, echo)), b"");
    assert_eq!((a.rack.ack_sample, a.rtt.srtt(), a.rtt.variance(), a.rtt.rto()), (Some(100), exp.srtt(), exp.variance(), exp.rto()));

    // Nonhead retry preserves advancing-ACK RTO restart; timeout head retry owns new anchor.
    for delay in [0, 50_000, 1_000_000] {
        let mut a = rack_flight(0);
        strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
        packet(&mut a, 200_000);
        strict_ack(&mut a, 200_001, 1000, &[(7000, 10_000)]);
        while a.prr.unwrap().credit() != 0 { packet(&mut a, 200_001); }
        strict_ack(&mut a, 300_000, 2000, &[(7000, 10_000)]);
        let (dl, head) = (a.rto_deadline.unwrap(), a.rack.head_transmission(a.snd_una).unwrap());
        let mut bytes = [0; 2048];
        a.transmit_selected(300_000, &mut bytes, true).unwrap().unwrap();
        let mut d = a.last_departure.unwrap();
        let count = d.payload;
        assert!(Seq(d.start) != a.snd_una && d.rto && !d.rto_head);
        a.accept_reserved_output(300_000 + delay, &mut d, 0, count, true).unwrap();
        assert!(a.rack.head_transmission(a.snd_una) == Some(head) && a.rto_deadline == Some(dl));
        if a.now < dl { a.timeout(dl - 1).unwrap(); assert_eq!(a.consecutive_timeouts, 0); }
        a.timeout(a.now.max(dl)).unwrap();
        assert_eq!(a.consecutive_timeouts, 1);
        a.transmit_selected(a.now, &mut bytes, true).unwrap().unwrap();
        let mut d = a.last_departure.unwrap();
        let (count, now) = (d.payload, a.now + 50_000);
        assert!(d.rto && d.rto_head);
        a.accept_reserved_output(now, &mut d, 0, count, true).unwrap();
        assert_eq!(a.rto_deadline, Some(now + a.rto()));
        a.timeout(now).unwrap();
        assert_eq!(a.consecutive_timeouts, 1);
        a.timeout(a.rto_deadline.unwrap()).unwrap();
        assert_eq!(a.consecutive_timeouts, 2);
    }

    // Stale history discards evidence without dropping departure RTO obligation.
    let cfg = ConnectionConfig {
        timestamps: true, timestamp_granularity: TimestampGranularity::Microseconds,
        user_timeout_us: 10_000_000_000, pmtud: Some(crate::PmtudConfig::new(1500)),
        sack: true, rack: true, tlp: false, ..config(1024, 100)
    };
    let (mut a, _) = pair(cfg, 100);
    a.write(&[1; 100]).unwrap();
    a.transmit_selected(40, &mut [0; 2048], true).unwrap().unwrap();
    let mut d = a.last_departure.unwrap();
    assert!(a.reserved_ledger.is_some());
    a.set_reserved_first_hop_mtu(40 + (1 << 30), 1400).unwrap();
    assert!(a.rack.valid());
    let now = 40 + (1 << 31);
    a.set_reserved_first_hop_mtu(now, 1400).unwrap();
    assert!(!a.rack.valid() && a.reserved_ledger.is_none() && a.sample.is_none() && a.last_timestamp_sent_at.is_none());
    a.accept_reserved_output(now, &mut d, 0, 40, false).unwrap();
    let dl = a.rto_deadline;
    let rem = d.payload - 40;
    a.accept_reserved_output(now + 1, &mut d, 40, rem, true).unwrap();
    assert!(!a.rack.valid() && a.rto_deadline == dl);
    a.timeout(now + 1).unwrap();
    assert_eq!(a.consecutive_timeouts, 0);
    a.timeout(dl.unwrap()).unwrap();
    assert_eq!(a.consecutive_timeouts, 1);
}

#[test]
fn gso_wrap_eor_cwr_credit_bounds_fallbacks_and_preflight() {
    // Wrap, EOR boundary, CWR on first segment, PSH on last, per-segment RACK times, zero-alloc.
    for iss in [100, u32::MAX - 150] {
        let cfg = ConnectionConfig { nagle: false, sack: true, rack: true, ecn: true, initial_window: InitialWindow::Iw10, ..config(4096, 100) };
        let (mut a, _) = pair(cfg, iss);
        a.write_with_options(&[3; 300], false, true).unwrap();
        a.write(&[4; 100]).unwrap();
        a.ecn_cwr_pending = true;
        let mut bytes = [0; 2048];
        let sel = crate::allocation_tests::fail_after(0, || gso_select_out(&mut a, 40, 1000, &mut bytes).unwrap());
        let (mut res, mut dep) = capture_gso(&mut a, sel, &bytes, 2);
        let s = dep.segmentation.unwrap();
        let start = Seq(dep.start);
        assert!(s.payload_len == 300 && s.segment_payload_len == 100 && a.snd_nxt == start.wrapping_add(300));
        crate::allocation_tests::fail_after(0, || {
            for seg in 0..3 {
                let tsval = a.timestamp_value(50);
                let p = a.with_local_tx(|_, pool| res.fragment(pool.arena(), 120, &mut bytes, true, tsval).unwrap());
                let parsed = wire::parse(p.ip, &bytes[..p.len]).unwrap();
                assert!(parsed.header.sequence == start.wrapping_add(seg * 100).0 && (parsed.header.flags & CWR != 0) == (seg == 0) && (parsed.header.flags & PSH != 0) == (seg == 2));
                let r = res.current.as_mut().unwrap();
                a.accept_reserved_output(50 + seg as u64, &mut dep, r.offset, r.emitted_bytes, r.finished).unwrap();
                assert_eq!(a.rack.head_transmission(start.wrapping_add(seg * 100)), Some((start.wrapping_add((seg + 1) * 100), 50 + seg as u64)));
                r.offset += r.emitted_bytes;
            }
        });
        a.with_local_tx(|_, pool| res.clear(pool));
        assert!(a.snd_nxt == start.wrapping_add(300) && a.rack.counts().retransmitted == 0 && a.rack.counts().lost == 0);
        assert_eq!(a.rack.head_transmission(start), Some((start.wrapping_add(100), 50)));
    }

    // Window, byte limit, cwnd, Minshall Nagle, and CORK bounds.
    let mut bytes = [0; 2048];
    for (window, byte_limit, expected) in [(250, 1000, 200), (1000, 250, 200), (1000, 1000, 400)] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, ..config(4096, 100) }, 0);
        a.snd_wnd = window;
        a.write(&[1; 1000]).unwrap();
        gso_select(&mut a, 40, byte_limit, &mut bytes).unwrap();
        assert_eq!((a.last_departure.unwrap().segmentation.unwrap().payload_len, a.flight() as usize), (expected, expected));
    }
    let (mut a, _) = pair(config(4096, 100), 0);
    let cwnd = a.congestion.cwnd() as usize;
    a.write(&[1; 2000]).unwrap();
    a.transmit_selected_with_gso(40, &mut bytes, true, Some(crate::GsoLimits { max_bytes: 2000, max_segments: 20 })).unwrap().unwrap();
    assert_eq!(a.last_departure.unwrap().payload, cwnd / 100 * 100);

    for (cork, nagle_waits, expected) in [(false, false, 250), (true, false, 200), (false, true, 200)] {
        let (mut a, _) = pair(config(4096, 100), 0);
        a.set_cork(cork);
        if nagle_waits {
            a.write(&[1; 50]).unwrap();
            gso_select(&mut a, 40, 2000, &mut bytes).unwrap();
            assert_eq!(a.last_departure.unwrap().payload, 50);
        }
        let (start, sml) = (a.snd_nxt, a.snd_sml);
        a.write(&[1; 250]).unwrap();
        gso_select(&mut a, 40, 2000, &mut bytes).unwrap();
        assert_eq!(a.last_departure.unwrap().segmentation.unwrap().payload_len, expected);
        assert_eq!(a.snd_sml, if expected == 250 { start.wrapping_add(250) } else { sml });
        assert_eq!(gso_select(&mut a, 41, 2000, &mut bytes), None);
    }

    // Conservative scalar fallbacks: URG, retx, probe, TLP, burst=1 pacing, prr_pacing, TX ts, PUSH, SACK recovery, PMTU probe, TS budget.
    for case in [1, 2, 3, 4, 6, 7] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Reno, ..config(4096, 100) }, 0);
        a.write(&[1; 1000]).unwrap();
        match case {
            1 => a.snd_up = Some(a.snd_nxt.wrapping_add(900)),
            2 => a.retx_pending = true,
            3 => a.probe_pending = true,
            4 => a.tlp_pending = true,
            6 => a.config.pacing = Some(crate::PacingConfig { max_burst_segments: 1, ..Default::default() }),
            7 => { a.config.prr = true; a.config.prr_pacing = true; }
            _ => unreachable!(),
        }
        if gso_select(&mut a, 40, 1000, &mut bytes).is_some() {
            assert!(a.last_departure.unwrap().segmentation.is_none() && a.last_departure.unwrap().payload <= 100);
        }
    }
    for target in [999, 450, 50] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Reno, ..config(4096, 100) }, 0);
        a.write(&[1; 1000]).unwrap();
        a.tx_timestamps.resize(1, usize::MAX).unwrap();
        a.has_tx_timestamps = true;
        a.tx_timestamps.insert(crate::TxTimestampRequest { cookie: 1, software_transmit: true, ..Default::default() }, target);
        let (seg, mut groups) = (target / 100 * 100, 0);
        loop {
            gso_select(&mut a, 40, 1000, &mut bytes).unwrap();
            let (dep, range) = (a.last_departure.unwrap(), a.last_output_range.unwrap());
            if range.end <= seg { groups += usize::from(dep.segmentation.is_some()); continue; }
            assert!(dep.segmentation.is_none() && dep.payload == 100 && range.start == seg);
            break;
        }
        assert_eq!(groups != 0, seg >= 200);
    }
    let (mut a, _) = pair(config(4096, 100), 0);
    a.write(&[1; 100]).unwrap();
    a.write(&[2; 300]).unwrap();
    gso_select(&mut a, 40, 1000, &mut bytes);
    assert_eq!(a.last_departure.unwrap().segmentation, None);

    let mut a = rack_flight(0);
    strict_ack(&mut a, 200_000, 0, &[(7000, 10_000)]);
    gso_select(&mut a, 200_000, 4000, &mut bytes).unwrap();
    assert_eq!(a.last_departure.unwrap().segmentation, None);

    let (mut a, _) = pair(ConnectionConfig { sack: true, ..config(4096, 100) }, 0);
    let (next, ack) = (a.receive.next(), a.snd_una);
    inject(&mut a, 35, next.wrapping_add(10), ack, ACK, 4096, b"gap");
    a.write(&[1; 1000]).unwrap();
    let n = gso_select(&mut a, 40, 1000, &mut bytes).unwrap();
    let parsed = wire::parse(ip(tuple()), &bytes[..n]).unwrap();
    assert!(parsed.options.sack_blocks.iter().any(Option::is_some) && a.last_departure.unwrap().segmentation.unwrap().tcp_header_len == 20 + parsed.raw_options.len());

    let (mut a, _) = pair(ConnectionConfig { timestamps: true, timestamp_bytes_per_tick: 220, initial_window: InitialWindow::Iw10, ..config(4096, 100) }, 0);
    a.write(&[1; 1000]).unwrap();
    let before = (a.snd_nxt, a.timestamp_bytes, a.rack.counts().unacked, a.send.len());
    assert_eq!(a.transmit_selected_with_gso(40, &mut [0; 31], true, Some(crate::GsoLimits { max_bytes: 1000, max_segments: 4 })), Err(Error::OutputTooSmall));
    assert_eq!((a.snd_nxt, a.timestamp_bytes, a.rack.counts().unacked, a.send.len()), before);
    gso_select(&mut a, 40, 1000, &mut bytes).unwrap();
    assert!(a.last_departure.unwrap().segmentation.unwrap().payload_len == 176 && a.timestamp_bytes <= 220);

    // Preflight & same submit time keep RACK spans and first timer across wrap.
    let (mut a, _) = pair(ConnectionConfig { nagle: false, sack: true, rack: true, initial_window: InitialWindow::Iw10, ..config(4096, 100) }, u32::MAX - 150);
    a.write(&[3; 400]).unwrap();
    gso_select(&mut a, 40, 1000, &mut bytes).unwrap();
    let (mut dep, nxt) = (a.last_departure.unwrap(), a.snd_nxt);
    let start = Seq(dep.start);
    crate::allocation_tests::fail_after(0, || {
        for n in 0..3 { a.accept_reserved_output(50, &mut dep, n * 100, 100, false).unwrap(); }
    });
    let timer = a.rto_deadline;
    assert!(timer == Some(50 + a.rto()) && !dep.rto && a.snd_nxt == nxt);
    for n in 0..3 {
        let (l, r) = (start.wrapping_add(n * 100), start.wrapping_add((n + 1) * 100));
        assert_eq!(crate::rack::tests::original_packet(&a.rack, l), Some((l, r, 50, false)));
        assert_eq!(a.rack.head_transmission(l), Some((r, 50)));
    }
    a.accept_reserved_output(70, &mut dep, 300, 100, true).unwrap();
    assert!(a.rto_deadline == timer && a.snd_nxt == nxt && a.rack.head_transmission(start.wrapping_add(300)) == Some((start.wrapping_add(400), 70)));
}

#[test]
fn actual_group_flush_admission_push_mtu_prr_singleton_and_rtt() {
    let mut bytes = [0; 2048];
    // Admission sizing follows queued/storage/window/cwnd/2, never mutating send PUSH marks.
    for (queued, storage, window, tail) in [(2500, 8000, 16000, 500), (4500, 8000, 16000, 0), (7500, 2500, 16000, 0), (7500, 8000, 2500, 0)] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, output_group_flush: true, ..config(16384, 1000) }, u32::MAX - 1500);
        a.snd_wnd = window;
        a.write(&vec![7; queued]).unwrap();
        let expected = (queued / 1000).min(storage / 1000).min(window as usize / 1000).min(4).min((a.congestion.cwnd() as usize / 1000 / 2).max(1)) * 1000 + tail;
        let n = crate::allocation_tests::fail_after(0, || gso_select(&mut a, 40, storage, &mut bytes)).unwrap();
        let s = a.last_departure.unwrap().segmentation.unwrap();
        assert!(s.payload_len == expected && s.terminal_flags & PSH != 0 && wire::parse(ip(tuple()), &bytes[..n]).unwrap().header.flags & PSH == 0);
        assert!(!a.send.pushed(0, queued - 1) && a.send.pushed(queued - 1, 1) && a.flight() <= a.snd_wnd.min(a.congestion.cwnd()));
    }

    // Preserves no-push vs push; failed encoding leaves marks untouched.
    for push in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, output_group_flush: true, ..config(16384, 1000) }, 0);
        a.write_with_push(&[3; 4000], push).unwrap();
        let before = (a.snd_nxt, a.flight(), a.rack.counts().unacked);
        assert_eq!(a.transmit_selected_with_gso(40, &mut [], true, Some(crate::GsoLimits { max_bytes: 8000, max_segments: 8 })), Err(Error::OutputTooSmall));
        assert_eq!((a.snd_nxt, a.flight(), a.rack.counts().unacked), before);
        gso_select(&mut a, 40, 8000, &mut bytes).unwrap();
        let s = a.last_departure.unwrap().segmentation.unwrap();
        assert!(s.payload_len == 4000 && (s.terminal_flags & PSH != 0) == push && !a.send.pushed(0, 3999) && a.send.pushed(3999, 1) == push);
    }

    // Tracks final accepted fragment through MTU shrink.
    let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, output_group_flush: true, ..config(16384, 1000) }, u32::MAX - 1500);
    a.write(&[9; 7000]).unwrap();
    let sel = gso_select_out(&mut a, 40, 8000, &mut bytes).unwrap();
    let (mut res, mut dep) = capture_gso(&mut a, sel, &bytes, 0);
    let total = dep.segmentation.unwrap().payload_len;
    assert_eq!(total, 4000);
    let mut accepted = 0;
    crate::allocation_tests::fail_after(0, || while accepted < total {
        let tsval = a.timestamp_value(50);
        let p = a.with_local_tx(|_, pool| res.fragment(pool.arena(), if accepted < 2000 { 1020 } else { 520 }, &mut bytes, true, tsval).unwrap());
        let seg = wire::parse(p.ip, &bytes[..p.len]).unwrap();
        assert!(seg.header.sequence == dep.start.wrapping_add(accepted as u32) && (seg.header.flags & PSH != 0) == (accepted + seg.payload.len() == total));
        let r = res.current.as_mut().unwrap();
        a.accept_reserved_output(50 + accepted as u64, &mut dep, r.offset, r.emitted_bytes, r.finished).unwrap();
        accepted += seg.payload.len();
        r.offset += r.emitted_bytes;
    });
    a.with_local_tx(|_, pool| res.clear(pool));
    assert!(a.rack.counts().unacked == 1 && a.rack.packet_counts().unacked == 6 && !a.send.pushed(0, 6999) && a.send.pushed(6999, 1));

    // PRR new-data group charges credit once per segment; repair stays scalar.
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, congestion_algorithm: CongestionAlgorithm::Cubic, cubic_hystart: true, initial_window: InitialWindow::Iw10, output_group_flush: true, ..config(65536, 1000) };
    let mut a = Connection::active(tuple(), cfg.clone(), u32::MAX - 4999, 0).unwrap();
    let syn = packet(&mut a, 0);
    let mut peer = Connection::passive(reverse(tuple()), cfg, 900, 0, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
    deliver(&mut peer, &mut a, 100_000);
    deliver(&mut a, &mut peer, 100_000);
    a.write(&[0x55; 10000]).unwrap();
    for _ in 0..10 { packet(&mut a, 100_000); }
    a.write(&[7; 10000]).unwrap();
    rack_sack(&mut a, 190_000, 0, &[]);
    for (i, end) in (5000..=12000).step_by(1000).enumerate() {
        let now = 200_000 + i as u64 * 2_000;
        strict_ack(&mut a, now, 0, &[(4000, end)]);
        assert!(a.transmit(now, &mut bytes).unwrap().is_some());
    }
    strict_ack(&mut a, 224_000, 1000, &[(4000, 12000)]);
    let (before, next) = (a.prr.unwrap(), a.snd_nxt);
    assert!(before.credit() >= 2);
    gso_select(&mut a, 224_000, 8000, &mut bytes).unwrap();
    let mut d = a.last_departure.unwrap();
    let s = d.segmentation.unwrap();
    let segs = s.payload_len.div_ceil(s.segment_payload_len) as u32;
    assert!(Seq(d.start) == next && s.payload_len >= 2000 && segs <= before.credit() && s.terminal_flags & PSH != 0);
    let sel_prr = a.prr.unwrap();
    assert!(sel_prr.counters() == (before.counters().0, before.counters().1, before.counters().2 + u64::from(segs)) && sel_prr.credit() == before.credit() - segs);
    for off in (0..s.payload_len).step_by(s.segment_payload_len) {
        a.accept_reserved_output(224_100 + off as u64, &mut d, off, s.segment_payload_len, off + s.segment_payload_len == s.payload_len).unwrap();
        assert_eq!(a.prr.unwrap().counters(), sel_prr.counters());
    }
    assert!(!a.send.pushed(next.distance_from(a.send_base) as usize, s.payload_len) && a.snd_nxt == next.wrapping_add(s.payload_len as u32));

    let mut a = rack_flight(0);
    a.config.output_group_flush = true;
    strict_ack(&mut a, 200_000, 0, &[(7000, 10000)]);
    gso_select(&mut a, 200_000, 8000, &mut bytes).unwrap();
    assert!(!a.last_departure.unwrap().fresh_data && Seq(a.last_departure.unwrap().start) == a.snd_una && a.last_departure.unwrap().segmentation.is_none());

    // Singleton distinguishes startup vs reduced window; RTT adapts group size without enabling pacing.
    for reduced in [false, true] {
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, output_group_flush: true, ..config(16384, 1000) }, 0);
        if reduced {
            assert!(a.congestion.on_sack_recovery(a.snd_una, 10000, a.snd_nxt));
            a.congestion.complete_prr();
            a.congestion.cancel_sack_recovery();
        } else {
            a.congestion.limit_restart(7000);
        }
        a.write(&[7; 10000]).unwrap();
        for exp in [3000, 3000, 1000] {
            let n = gso_select(&mut a, 50, 8000, &mut bytes).unwrap();
            let mut d = a.last_departure.unwrap();
            assert_eq!(d.payload, exp);
            if exp > 1000 { assert_ne!(d.segmentation.unwrap().terminal_flags & PSH, 0); }
            else { assert!(d.segmentation.is_none() && (wire::parse(ip(tuple()), &bytes[..n]).unwrap().header.flags & PSH != 0) == !reduced); }
            for off in (0..exp).step_by(1000) { a.accept_reserved_output(50, &mut d, off, 1000, off + 1000 == exp).unwrap(); }
        }
        assert!(a.flight() == 7000 && !a.send.pushed(0, 6999) && a.send.pushed(6999, 1) == !reduced && a.send.pushed(9999, 1));
    }

    for (scale, rtt_us, expected) in [(1u64, 100, 4000), (1000, 100_000, 2000)] {
        let tb = CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() };
        let (mut a, _) = pair(ConnectionConfig { initial_window: InitialWindow::Iw10, output_group_flush: true, timebase: tb, ..config(16384, 1000) }, 0);
        a.rtt = RttEstimator::with_timebase(a.config.rto_min_us, tb);
        a.rtt.sample(tb.ticks_from_us(rtt_us));
        a.write(&[7; 7000]).unwrap();
        gso_select(&mut a, 40, 8000, &mut bytes).unwrap();
        assert!(!a.pacing_enabled() && a.last_departure.unwrap().segmentation.unwrap().payload_len == expected && !a.send.pushed(0, 6999) && a.send.pushed(6999, 1));
    }
}

#[test]
fn fresh_local_rejection_recovery_ecn_pause_and_post_pmtu_probe_gso() {
    let mut bytes = [0; 2048];
    // Fresh local rejection restores sequence/push, denies ACK of unsent bytes, and honors app deadline.
    for (scale, iss) in [(1u64, 0u32), (1000, u32::MAX - 50)] {
        let mut cfg = config(4096, 100);
        cfg.timebase.units_per_second = 1_000_000 * scale;
        let (mut a, _) = pair(cfg, iss);
        a.local_refusals = true;
        a.set_application_timeout(Some(3_000_000)).unwrap();
        a.write_with_push(&[7; 250], true).unwrap();
        let (una, cwnd) = (a.snd_una, a.congestion.cwnd());
        a.transmit_selected(40, &mut bytes, true).unwrap().unwrap();
        assert!(a.snd_nxt == una.wrapping_add(100) && a.transport_info().unacked == 0 && !a.send.pushed(0, 249));
        assert!(a.cancel_reserved_resource(50).unwrap());
        assert!(a.snd_nxt == una && a.rack.counts().unacked == 0 && a.notsent_bytes() == 250 && a.congestion.cwnd() == cwnd && a.rto_deadline.is_none());
        let next = a.receive.next();
        inject(&mut a, 60, next, una.wrapping_add(100), ACK, 4096, &[]);
        assert!(a.snd_una == una && a.send.len() == 250);
        let retry = a.local_resource.unwrap().retry_at.unwrap();
        assert!(a.transmit_selected(retry - 1, &mut bytes, true).unwrap().is_none());
        a.timeout(retry).unwrap();
        assert!(a.resource_probes == 1 && a.application_deadline() == Some(retry + 3_000_000 * scale));
        // RFC 9293 §3.5.2: unacceptable future ACK at t=60 emits an empty challenge ACK first.
        let ch_len = a.transmit_selected(retry, &mut bytes, true).unwrap().unwrap();
        let mut ch_dep = a.last_departure.unwrap();
        assert_eq!((ch_len, ch_dep.payload), (20, 0));
        a.accept_reserved_output(retry, &mut ch_dep, 0, 0, true).unwrap();
        a.transmit_selected(retry, &mut bytes, true).unwrap().unwrap();
        let mut dep = a.last_departure.unwrap();
        assert_eq!(Seq(dep.start), una);
        a.accept_reserved_output(retry, &mut dep, 0, 50, false).unwrap();
        assert!(a.transport_info().unacked == 1 && !a.cancel_reserved_resource(retry).unwrap());
        a.accept_reserved_output(retry, &mut dep, 50, 50, true).unwrap();
        assert!(a.local_resource.is_none() && a.transport_info().unacked == 2);
        inject(&mut a, retry + 10, next, una.wrapping_add(100), ACK, 4096, &[]);
        assert!(a.snd_una == una.wrapping_add(100) && a.send.len() == 150 && a.resource_probes == 0 && a.consecutive_timeouts == 0 && a.send.pushed(149, 1));
    }

    let (mut a, _) = pair(config(4096, 100), 0);
    a.local_refusals = true;
    a.set_application_timeout(Some(100)).unwrap();
    a.write(&[7; 250]).unwrap();
    a.transmit_selected(40, &mut bytes, true).unwrap().unwrap();
    assert!(a.cancel_reserved_resource(200).unwrap());
    assert!(a.state == State::Closed && a.reason == Some(CloseReason::TimedOut) && a.local_resource.is_none() && a.notsent_bytes() == 250 && a.transport_info().unacked == 0);

    // GSO in PRR recovery respects cwnd/credit boundaries.
    let cfg = ConnectionConfig { nagle: false, sack: true, rack: true, initial_window: InitialWindow::Iw10, ..config(4096, 100) };
    let (mut a, _) = pair(cfg.clone(), 0);
    a.write(&[1; 1000]).unwrap();
    let mut prr = Prr::new(10);
    prr.acknowledge(10, 20, 6, false);
    a.prr = Some(prr);
    a.congestion.prr_window(200);
    gso_select(&mut a, 40, 4000, &mut bytes).unwrap();
    let s = a.last_departure.unwrap().segmentation.unwrap();
    assert!(s.payload_len == 200 && s.terminal_flags & PSH != 0);
    gso_select(&mut a, 40, 4000, &mut bytes).unwrap();
    assert_eq!(a.last_departure.unwrap().segmentation.unwrap().payload_len, 400);

    let (mut a, _) = pair(cfg.clone(), 0);
    a.write(&[1; 450]).unwrap();
    let mut prr = Prr::new(10);
    prr.acknowledge(10, 20, 4, false);
    a.prr = Some(prr);
    a.sack_recovery = Some(SackRecovery { recovery_point: a.snd_nxt, high_rxt: a.snd_una, rescue_rxt: None, entry_pending: false, pipe: 0 });
    gso_select(&mut a, 40, 4000, &mut bytes).unwrap();
    assert!(a.last_departure.unwrap().segmentation.unwrap().payload_len == 400 && a.transmit(40, &mut bytes).unwrap().is_none());

    // GSO withheld before ECN pause deadline, emitted at deadline.
    let (mut a, _) = pair(ConnectionConfig { nagle: false, initial_window: InitialWindow::Iw10, ..config(4096, 100) }, 0);
    a.write(&[1; 450]).unwrap();
    a.ecn_pause = Some(40);
    a.rare_timers.set(true);
    assert_eq!(gso_select(&mut a, 39, 4000, &mut bytes), None);
    a.transmit_selected_with_gso(40, &mut bytes, true, Some(crate::GsoLimits { max_bytes: 4000, max_segments: 16 })).unwrap().unwrap();
    assert_eq!((a.last_departure.unwrap().segmentation.unwrap().payload_len, a.ecn_pause), (450, Some(40)));

    // PMTU probe stays scalar while trailing segments group behind it.
    let (mut a, _) = pair(ConnectionConfig { nagle: false, pmtud: Some(crate::PmtudConfig::new(1500)), initial_window: InitialWindow::Iw10, ..config(8192, 1000) }, 0);
    a.write(&[1; 6000]).unwrap();
    let n = gso_select(&mut a, 40, 6000, &mut bytes).unwrap();
    assert_eq!(a.last_departure.unwrap().segmentation, None);
    commit_reserved(&mut a, 40);
    let size = a.pmtud.as_ref().unwrap().probe.unwrap().size;
    assert_eq!(size, n as u32 + 20);
    gso_select(&mut a, 40, 6000, &mut bytes).unwrap();
    let s = a.last_departure.unwrap().segmentation.unwrap();
    assert!(s.payload_len / s.segment_payload_len >= 3 && s.tcp_header_len + s.segment_payload_len + 20 < size as usize && a.pmtud.as_ref().unwrap().probe.is_some());
}
