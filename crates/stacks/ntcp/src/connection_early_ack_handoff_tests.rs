use super::*;
use crate::test_support::make_seg;

fn cfg(units: u64, timestamps: bool, rack: bool) -> ConnectionConfig {
    let mut c = ConnectionConfig { nagle: false, timestamps, sack: true, rack, prr: true, rto_min_us: 1, pmtud: Some(crate::PmtudConfig::new(1500)), ..config(8192, if timestamps { 1012 } else { 1000 }) };
    c.timebase.units_per_second = units; c
}
fn ticks(a: &Connection, us: u64) -> u64 { a.config.timebase.ticks_from_us(us) }
fn ack(a: &mut Connection, us: u64, off: u32, blocks: &[(u32, u32)]) {
    let (now, base, mut opts) = (ticks(a, us), a.iss.wrapping_add(1), wire::Options::default());
    if a.timestamps { opts.timestamps = Some((a.timestamp_value(now), a.timestamp_value(ticks(a, 20_000)))); }
    for (s, &(l, r)) in opts.sack_blocks.iter_mut().zip(blocks) { *s = Some((base.wrapping_add(l).0, base.wrapping_add(r).0)); }
    a.input(now, &make_seg(a.tuple.remote.port(), a.tuple.local.port(), a.receive.next().0, base.wrapping_add(off).0, ACK, 8192, opts, &[])).unwrap();
}
fn response(cfg: ConnectionConfig, iss: u32, pending: bool, fin: bool) -> Connection {
    let syn = make_seg(tuple().remote.port(), tuple().local.port(), 900, 0, SYN, 8192,
        wire::Options { mss: Some(cfg.mss), sack_permitted: cfg.sack, timestamps: cfg.timestamps.then_some((0, 0)), ..Default::default() }, b"request");
    let mut a = Connection::passive_with_receive(tuple(), cfg, iss, 0, &syn, true, Default::default(), Default::default()).unwrap();
    let t = ticks(&a, 20_000); packet(&mut a, t); assert!(a.syn_committed && a.fast_open_early && !a.syn_delivered && a.mss == 1000);
    if pending { (a.state, a.handshake_complete, a.snd_una) = (State::Established, true, a.iss.wrapping_add(1)); } else { ack(&mut a, 30_000, 0, &[]); }
    for (n, us) in [(500, 40_000), (500, 50_000), (1000, 60_000), (1000, 70_000), (if fin { 999 } else { 1000 }, 80_000)] {
        a.write(&vec![42; n]).unwrap(); if fin && us == 80_000 { a.shutdown().unwrap(); }
        let t = ticks(&a, us); let raw = packet(&mut a, t); let s = wire::parse(ip(a.tuple()), &raw).unwrap();
        assert!(s.payload.len() == n && (s.header.flags & FIN != 0) == (fin && us == 80_000));
    }
    if pending { (a.handshake_complete, a.state, a.snd_una) = (false, if fin { State::FinWait1 } else { State::SynReceived }, a.iss); }
    assert_eq!(a.data_flight(), if fin { 3999 } else { 4000 }); a.take_events(); a
}

#[test]
fn early_ack_handoff_delivery_partial_sack_rejection_fin_and_timers() {
    for (units, iss, ts, pending) in [(1_000_000, 100, false, false), (1_000_000, 100, true, true), (1_000_000_000, u32::MAX - 1000, false, true), (1_000_000_000, u32::MAX - 1000, true, false)] {
        let mut a = response(cfg(units, ts, false), iss, pending, false); ack(&mut a, 200_000, 500, &[(1000, 4000)]);
        assert!(a.state() == State::Established && a.syn_delivered && a.sack_recovery.is_some());
        assert_eq!((a.acknowledged, a.send.len(), a.prr.unwrap().counters(), a.rack.delivered_segments, a.transport_info().delivered_segments, a.take_events().acknowledged), (500, 3500, (5, 4, 0), 4, 5, Some(500)));
        ack(&mut a, 210_000, 500, &[(1000, 4000)]); assert_eq!((a.prr.unwrap().counters(), a.rack.delivered_segments, a.take_events().acknowledged), ((5, 4, 0), 4, None));
        ack(&mut a, 220_000, 4000, &[]); assert!(a.prr.is_none() && a.acknowledged == 4000 && a.rack.delivered_segments == 5 && a.send.len() == 0);
    }
    for (units, iss, rack) in [(1_000_000, 100, false), (1_000_000_000, u32::MAX - 1000, true)] {
        for off in [0, 250, 500, 4000] {
            let mut a = response(cfg(units, true, rack), iss, true, false); let cwnd = a.congestion.cwnd(); ack(&mut a, 200_000, off, &[(3000, 4000)]);
            assert!(a.state() == State::Established && a.syn_delivered && a.snd_una == a.iss.wrapping_add(1 + off));
            assert_eq!((a.acknowledged, a.data_flight(), a.send.len(), a.rack.delivered_segments, a.rtt.srtt(), a.rtt.variance()),
                (u64::from(off), 4000 - off, 4000 - off as usize, if off == 4000 { 5 } else { 1 + u64::from(off == 500) }, Some(ticks(&a, 180_000)), ticks(&a, 90_000)));
            if off < 500 { assert_eq!(a.rack.head_transmission(a.snd_una), Some((a.iss.wrapping_add(501), ticks(&a, 40_000)))); }
            if off == 4000 { assert_eq!(a.pmtud.as_ref().unwrap().info.search_low, 1052); }
            if off == 0 { assert!(a.congestion.cwnd() <= cwnd && a.take_events().acknowledged.is_none()); } else { assert_eq!(a.take_events().acknowledged, Some(u64::from(off))); }
            let snap = (a.rack.delivered_segments, a.rto_deadline, a.pmtud.as_ref().unwrap().info); ack(&mut a, 210_000, off, &[(3000, 4000)]);
            assert_eq!(((a.rack.delivered_segments, a.rto_deadline, a.pmtud.as_ref().unwrap().info), a.take_events().acknowledged), (snap, None));
        }
    }
    for iss in [100, u32::MAX - 1000] {
        for off in [4001, u32::MAX - 8193] {
            let mut a = response(cfg(1_000_000, true, true), iss, true, false);
            let before = (a.snd_una, a.snd_nxt, a.send_base, a.send.len(), a.rto_deadline, a.sample, a.ts_recent, a.ts_latest); ack(&mut a, 200_000, off, &[(1000, 4000)]);
            assert!(a.handshake_pending() && !a.syn_delivered && a.acknowledged == 0 && a.rtt.srtt().is_none() && a.rack.delivered_segments == 0 && a.scoreboard.ranges().is_empty() && a.prr.is_none()
                && (a.snd_una, a.snd_nxt, a.send_base, a.send.len(), a.rto_deadline, a.sample, a.ts_recent, a.ts_latest) == before);
        }
        for blk in [(4000, 5000), (3000, 3000), (3000, 2000)] {
            let mut a = response(cfg(1_000_000, false, false), iss, true, false); ack(&mut a, 200_000, 500, &[blk]);
            assert!(a.acknowledged == 500 && a.scoreboard.ranges().is_empty() && a.rack.delivered_segments == 1 && a.prr.is_none());
        }
        for sack in [false, true] {
            for off in [0, 500, 4000] {
                let mut c = cfg(1_000_000, false, false); c.sack = sack; let mut a = response(c, iss, true, false); let cwnd = a.congestion.cwnd(); ack(&mut a, 200_000, off, &[]);
                assert_eq!((a.congestion.cwnd(), a.acknowledged, a.rtt.srtt(), a.rtt.variance(), a.rack.delivered_segments),
                    (cwnd + off.min(1000), u64::from(off), Some(180_000), 90_000, if off == 4000 { 5 } else { u64::from(off == 500) }));
            }
        }
        for off in [0, 500, 3999, 4000] {
            let mut a = response(cfg(1_000_000, false, false), iss, true, true); ack(&mut a, 200_000, off, &[]);
            assert!(a.handshake_complete() && !a.fin_delivered && a.fin_sequence == Some(a.iss.wrapping_add(4000))
                && (a.state(), a.acknowledged, a.send.len(), a.rack.delivered_segments) == (if off == 4000 { State::FinWait2 } else { State::FinWait1 }, u64::from(off.min(3999)), 3999 - off.min(3999) as usize, if off >= 3999 { 5 } else { u64::from(off == 500) }));
        }
        let mut c = cfg(1_000_000, false, false); c.fast_open_early_response = true;
        let mut peer = Connection::active(reverse(tuple()), c.clone(), 900, 0).unwrap(); let syn_raw = packet(&mut peer, 0);
        let mut a = Connection::passive_with_receive(tuple(), c, iss, 0, &wire::parse(ip(peer.tuple()), &syn_raw).unwrap(), true, Default::default(), Default::default()).unwrap();
        a.shutdown().unwrap(); packet(&mut a, 20); packet(&mut a, 30); let cwnd = a.congestion.cwnd(); ack(&mut a, 200_000, 1, &[]);
        assert!(a.state() == State::FinWait2 && a.syn_delivered && a.fin_delivered && a.acknowledged == 0 && a.congestion.cwnd() == cwnd);
    }
    for (units, rack) in [(1_000_000, false), (1_000_000_000, true)] {
        for off in [0, 500, 4000] {
            let mut a = response(cfg(units, true, rack), u32::MAX - 1000, true, false); let d = a.rto_deadline.unwrap(); a.timeout(d).unwrap();
            let raw = packet(&mut a, d); let retry = wire::parse(ip(a.tuple()), &raw).unwrap();
            assert!(retry.header.flags & (SYN | ACK) == SYN | ACK && retry.payload.is_empty() && a.sample.is_none() && a.syn_timed_out);
            ack(&mut a, 1_200_000, off, &[(3000, 4000)]);
            assert!(a.syn_delivered && a.syn_timed_out && a.rtt.srtt().is_none() && a.rto() >= ticks(&a, 3_000_000) && (a.rto_deadline, a.acknowledged) == ((off < 4000).then(|| a.now + a.rto()), u64::from(off)));
        }
        for bad_echo in [false, true] {
            let mut a = response(cfg(units, true, true), u32::MAX - 1000, true, false); if bad_echo { a.sample = Some((a.iss.wrapping_add(1), ticks(&a, 21_000))); }
            a.tx_timestamps.resize(2, usize::MAX).unwrap();
            for (cookie, target) in [(1, 499), (2, 3999)] { a.tx_timestamps.insert(TxTimestampRequest { cookie, acknowledged: true, ..Default::default() }, target); }
            ack(&mut a, 200_000, 500, &[(3000, 4000)]);
            assert_eq!((a.rtt.srtt(), a.rtt.variance()), if bad_echo { (None, 0) } else { (Some(ticks(&a, 180_000)), ticks(&a, 90_000)) });
            let ev = a.tx_timestamps.next().unwrap();
            assert_eq!((ev.cookie, ev.target, ev.stage, ev.outcome), (1, 499, TxTimestampStage::Acknowledged, crate::TxTimestampOutcome::Recorded { value: ticks(&a, 200_000), clock: TxTimestampClock::CallerTicks(a.config.timebase) }));
            ack(&mut a, 210_000, 500, &[(3000, 4000)]); assert!(a.tx_timestamps.next().is_none());
            ack(&mut a, 220_000, 4000, &[]); let ev = a.tx_timestamps.next().unwrap(); assert_eq!((ev.cookie, ev.target, ev.stage), (2, 3999, TxTimestampStage::Acknowledged));
            ack(&mut a, 230_000, 4000, &[]); assert!(a.tx_timestamps.next().is_none());
        }
        let mut a = response(cfg(units, true, true), u32::MAX - 1000, true, false); a.sample = Some((a.iss.wrapping_add(1), ticks(&a, 21_000)));
        ack(&mut a, 200_000, 0, &[(3000, 4000)]); assert!(a.rtt.srtt().is_none() && a.syn_delivered && a.acknowledged == 0 && a.send.len() == 4000 && a.rack.delivered_segments == 1 && a.sample.is_none());
    }
}
