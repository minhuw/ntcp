use super::pmtud_policy::{base_cfg, family_pair, pmtud_state, warmup_pair};
use super::*;
use alloc::format;

fn fam(ipv4: bool) -> (u16, u32) { if ipv4 { (20, 1024) } else { (40, 1280) } }
fn isolated_config(mode: u8, prr: bool, cubic: bool, paced: bool) -> ConnectionConfig {
    ConnectionConfig { rack: mode == 2, prr, prr_pacing: paced, pacing: paced.then_some(PacingConfig::default()), congestion_algorithm: if cubic { crate::CongestionAlgorithm::Cubic } else { crate::CongestionAlgorithm::Reno }, ecn: true, ..base_cfg(Some(1500), false, mode != 0) }
}
fn paced_packet(a: &mut Connection, now: &mut u64) -> Vec<u8> {
    let mut out = vec![0; 2000];
    for _ in 0..10 {
        if let Some(len) = a.transmit(*now, &mut out).unwrap() { out.truncate(len); return out; }
        *now = (*now).max(a.pacing_deadline.expect("pacing deadline")); a.timeout(*now).unwrap();
    }
    panic!("pacing did not release output");
}
fn real_ack(a: &mut Connection, b: &mut Connection, bytes: &[u8], now: u64, ce: bool) {
    b.input_with_traffic_class(now, if ce { 3 } else { 0 }, &wire::parse(ip(a.tuple), bytes).unwrap()).unwrap(); deliver(b, a, now);
}
fn ack_all(a: &mut Connection, b: &mut Connection, pkts: &[Vec<u8>], now: u64) { for bytes in pkts { real_ack(a, b, bytes, now, false); } }
fn original_probe_ptb(a: &mut Connection, bytes: &[u8], now: u64, ip_h: u16, mtu: u32) {
    let seq = wire::parse(ip(a.tuple), bytes).unwrap().header.sequence;
    assert!(a.pmtu_feedback(now, seq, bytes.len() as u32 + u32::from(ip_h), ip_h, mtu).unwrap());
}
fn send_probe_and_tail(a: &mut Connection, now: &mut u64, bytes: usize, trail: usize, paced: bool) -> (Vec<u8>, crate::pmtud::Probe, Vec<Vec<u8>>) {
    a.write(&vec![7; bytes]).unwrap();
    let orig = if paced { paced_packet(a, now) } else { packet(a, *now) };
    let probe = a.pmtud.as_ref().unwrap().probe.unwrap();
    if !paced { *now += 1; }
    (orig, probe, (0..trail).map(|_| if paced { paced_packet(a, now) } else { packet(a, *now) }).collect())
}
fn enter_recovery(a: &mut Connection, b: &mut Connection, trailing: &[Vec<u8>], now: &mut u64, skip: Option<usize>, ce_at: Option<usize>) {
    for (n, bytes) in trailing.iter().enumerate() { if skip != Some(n) { real_ack(a, b, bytes, *now, ce_at == Some(n)); } }
    if !a.congestion.in_recovery() { *now = a.rack.deadline.expect("RACK loss detection"); a.timeout(*now).unwrap(); }
    assert!(a.congestion.in_recovery());
}
fn drain_recovery(a: &mut Connection, b: &mut Connection, now: &mut u64, cap: Option<(usize, u32)>, mut on_step: impl FnMut(&Connection, usize), done: impl Fn(&Connection) -> bool) {
    for _ in 0..64 {
        *now += 1; let mut out = [0; 2000];
        let Some(len) = a.transmit(*now, &mut out).unwrap() else { *now = a.next_deadline().expect("outstanding gap needs a timer"); a.timeout(*now).unwrap(); continue; };
        if let Some((ip_h, m)) = cap { assert!(len + ip_h <= m as usize); }
        on_step(a, len); real_ack(a, b, &out[..len], *now, false);
        if done(a) { return; }
    }
    panic!("recovery did not complete");
}
fn ending_repair(a: &mut Connection, b: &mut Connection, now: &mut u64, probe_end: Seq, inc_first: bool) -> Vec<u8> {
    loop {
        if inc_first { *now += 1; }
        let bytes = packet(a, *now); let seg = wire::parse(ip(a.tuple), &bytes).unwrap();
        let end = Seq(seg.header.sequence).wrapping_add(seg.payload.len() as u32);
        if end == probe_end { return bytes; }
        assert!(probe_end.after(end)); real_ack(a, b, &bytes, *now, false);
        if !inc_first { *now += 1; }
    }
}
fn scaled_cwnd(window: u32, old_mss: usize, new_mss: usize) -> u32 { (u64::from(window) * new_mss as u64 / old_mss as u64) as u32 }

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Finite original-probe proof survives exact matching PTB while its size result is invalidated. Receiver-driven IPv4/IPv6 traces cover PTB before/after loss, decreasing quotes, wrap, split repairs and finite extended-tail delivery followed by recovery/PRR exit. Normal repair admission, MSS rescaling and PRR remain active; additional original loss, ECE, repair-copy loss, timeout and non-probe PTB commit normal congestion response. Replenishment resumes ACK growth; encoding failure and reservation rejection preserve conservative state.
//# Normal congestion control algorithms MUST remain in effect under all conditions
//# except when only an isolated probe packet is detected as lost. In this case
//# alone, the normal congestion (window or data rate) reduction SHOULD be
//# suppressed. If any other data loss is detected, standard congestion control MUST
//# take place.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
//= type=test
//= reason=Only actual probe repair followed by finite extended-tail cumulative delivery and recovery/PRR exit can suppress the logical congestion response. Dual-family real receiver matrices cover exact matching PTB before/after loss, decreasing ceilings, wrap, PRR, Reno/CUBIC and pacing; other loss, ECE, repair-copy loss and RTO retain normal response. Without PTB the isolated result narrows search_high to probe-1; with matching PTB its invalidated size result cannot undo the accepted ceiling, even on an unexpected original ACK. Independent MSS scaling remains active.
//# When only the probe is lost, it is treated as an indication that the Path MTU is
//# smaller than the probe size. In this case alone, the loss SHOULD NOT be
//# interpreted as congestion signal.

//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Reviewed 76800de plus a4b9a0c: isolated suppression waits for finite cumulative proof and recovery exit; pmtu_cooldown uses the unsuppressed logical window, not transient PRR admission, with one RTT per packet plus a strict extra interval/tick and an RTO floor. Real receiver matrix checks no target before the deadline and a target at it; dedicated arithmetic test distinguishes logical14600 from admission1000. Mandatory failure cooldown is independent of configurable periodic aging.
//# Suppressed congestion control MUST be rate limited such that it occurs less
//# frequently than the worst-case loss rate for TCP congestion control at a
//# comparable data rate over the same path (i.e., less than the "TCP-friendly" loss
//# rate [tcp-friendly]). This SHOULD be enforced by requiring a minimum headway
//# between a suppressed congestion adjustment (due to a failed probe) and the next
//# attempted probe, which is equal to one round-trip time for each packet permitted
//# by the congestion window. This is discussed further in Section 7.6.2.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
//= type=test
//= reason=Isolated suppression with or without matching PTB waits for finite cumulative proof and recovery/PRR exit. pmtu_cooldown uses the unsuppressed logical window with one RTT per packet, a strict extra interval/tick and an RTO floor; the arithmetic test distinguishes logical14600 from admission1000. Receiver matrices assert exclusion before the deadline and admission at expiry. Matching PTB additionally retains its mandatory600-second hold through original, split-repair and trailing ACKs; periodic aging cannot disable failure headway.
//# A probe failure event is the one situation under which the Packetization Layer
//# SHOULD ignore loss as a congestion signal. Because there is some small risk that
//# suppressing congestion control might have unanticipated consequences (even for
//# one isolated loss), it is REQUIRED that probe failure events be less frequent
//# than the normal period for losses under standard congestion control.
//# Specifically, after a probe failure event and suppressed congestion control,
//# PLPMTUD MUST NOT probe again until an interval that is larger than the expected
//# interval between congestion control events. See Section 4 for details. The
//# simplest estimate of the interval to the next congestion event is the same
//# number of round trips as the current congestion window in packets.

//= https://www.rfc-editor.org/rfc/rfc4821#section-2
//= type=test
//= reason=Isolated original-probe loss with or without exact matching PTB suppresses only the logical congestion response after finite cumulative delivery and recovery/PRR exit. Dual-family receiver traces assert conservative split repairs, unchanged threshold, independently MSS-scaled window and mandatory headway; all other loss and timeout responses remain active. Literal unchanged-cwnd conflicts at1191-082/8201-076 remain TODO.
//# The isolated loss of a probe packet (with or without an ICMP Packet Too Big message) is treated as an indication of an MTU limit, and not as a congestion indicator. In this case alone, the Packetization Protocol is permitted to retransmit any missing data without adjusting the congestion window.
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=Implemented operative behavior: a PTB indicating a lost PMTU probe is not a congestion notification. Probe attribution invalidates the probe size for Unchanged, Deferred, Decreased and older-incarnation reports alike while finite isolated-probe proof survives, a congestion-loss response is suppressed only after receiver delivery and recovery exit, and neither the PTB nor its exact-range repair reduces cwnd or ssthresh, enters or extends recovery or starts PRR. Accepted lower PMTU still calls refresh_path_mss and Congestion::set_mss, rescaling the byte congestion window when MSS decreases; the dual-family receiver matrix asserts that ratio. Remaining (T23, AC-27): only the standards decision whether that RFC 5681/RFC 4821 MSS-decrease rescaling conflicts with "the congestion window may not change"; required MSS rescaling is preserved.
//# A loss caused by a PMTU probe indicated by the reception of a Packet Too Big message must not be considered as a congestion notification, and hence the congestion window may not change.
fn isolated_probe_cc_real_receiver_recovery_matrix() {
    for (mode, prr, cubic, paced, ipv4, ptb_timing, second_hole) in [
        (0, false, false, false, true, 0, false), (0, true, true, true, true, 0, true), (0, false, true, false, false, 1, false),
        (0, true, false, true, false, 2, true), (1, false, false, true, true, 0, false), (1, true, true, false, true, 1, false),
        (1, false, true, false, true, 2, false), (1, true, false, false, false, 2, false), (1, false, false, false, true, 2, true),
        (2, false, true, true, true, 0, false), (2, true, false, false, true, 0, true), (2, true, true, false, false, 1, false),
        (2, false, false, false, true, 2, false), (2, true, true, true, false, 2, false), (2, false, true, false, false, 2, true),
    ] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), warmup_pair(isolated_config(mode, prr, cubic, paced), ipv4, u32::MAX - 4000), 40);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 20_000, 8, paced);
        let (window, threshold, old_mss, trailing_end) = (a.congestion.cwnd(), a.congestion.ssthresh(), a.mss, a.snd_nxt);
        assert!(trailing_end.after(probe.trailing_end));
        if ptb_timing == 1 {
            original_probe_ptb(&mut a, &original, now, ip_h, probe.size - 1); original_probe_ptb(&mut a, &original, now + 1, ip_h, low);
            assert_eq!(a.congestion.ssthresh(), threshold); now += 1;
        }
        now += 100; enter_recovery(&mut a, &mut b, &trailing, &mut now, second_hole.then_some(5), None);
        if ptb_timing == 2 { original_probe_ptb(&mut a, &original, now, ip_h, probe.size - 1); original_probe_ptb(&mut a, &original, now + 1, ip_h, low); now += 1; }
        let ptb_dl = (ptb_timing != 0).then(|| a.pmtud.as_ref().unwrap().deadline.unwrap());
        if !second_hole || mode == 0 {
            assert_eq!((a.congestion.pending_probe_response(), a.congestion.unsuppressed_cwnd(), a.congestion.ssthresh()),
                (Some(probe.start), scaled_cwnd(window, old_mss, a.mss), threshold));
        }
        let initial_prr = a.prr.map(|p| p.counters()); assert_eq!(initial_prr.is_some(), prr);
        if ptb_timing != 0 {
            let before = format!("{:?}{:?}{:?}", a.pmtud, a.congestion, a.prr);
            for reserved in [false, true] {
                assert!(a.transmit_selected(now, &mut [0; 19], reserved) == Err(Error::OutputTooSmall) && format!("{:?}{:?}{:?}", a.pmtud, a.congestion, a.prr) == before);
            }
        }
        let (mut sent, mut concluding) = (0u64, None);
        for _ in 0..20 {
            now += 1;
            let bytes = if ptb_timing == 2 && !paced {
                let mut buf = vec![0; 2000]; let len = a.transmit_selected(now, &mut buf, true).unwrap().unwrap();
                let plen = wire::parse(ip(a.tuple), &buf[..len]).unwrap().payload.len();
                let mut dep = a.last_departure.unwrap(); a.accept_reserved_output(now, &mut dep, 0, plen, true).unwrap();
                buf.truncate(len); buf
            } else { paced_packet(&mut a, &mut now) };
            let seg = wire::parse(ip(a.tuple), &bytes).unwrap();
            if !second_hole { assert!(seg.payload.len() as u32 <= probe.end.distance_from(Seq(seg.header.sequence)) && trailing_end.after(a.snd_una) && a.congestion.pending_probe_response() == Some(probe.start)); }
            assert!(bytes.len() as u32 + u32::from(ip_h) <= low);
            sent += u64::from(!seg.payload.is_empty());
            if let Some(p) = a.prr { assert!((p.counters().0, p.counters().2) == (initial_prr.unwrap().0, sent) && (a.sack_send || p.counters().1 <= u64::from(p.counters().0))); }
            let active = a.prr.map(|p| p.counters());
            real_ack(&mut a, &mut b, &bytes, now, false);
            if active.is_some() && a.prr.is_none() { concluding = active; }
            if a.pmtud.as_ref().unwrap().probe.is_none() { break; }
        }
        assert!(a.pmtud.as_ref().unwrap().probe.is_none() && a.congestion.pending_probe_response().is_none());
        if second_hole { assert!(a.congestion.ssthresh() < threshold && a.congestion.cwnd() < window); }
        else {
            assert!(a.snd_una == trailing_end && a.congestion.cwnd() == scaled_cwnd(window, old_mss, a.mss) && a.congestion.ssthresh() == threshold && a.prr.is_none());
            if prr { assert_eq!(concluding.unwrap().2, sent); }
            let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
            assert!(dl - now > (u64::from(window) / old_mss as u64) * a.rtt.srtt().unwrap());
            let p = a.pmtud.as_mut().unwrap();
            if let Some(pd) = ptb_dl { assert!(dl >= pd && p.info.current_mtu == low && p.info.search_low <= low && p.info.search_high == low); }
            p.tick(dl - 1); assert!(p.target().is_none()); p.tick(dl); assert!(p.target().is_some());
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//# Before sending a probe, the flow MUST meet at least the following conditions:
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//# o It has no outstanding probes or losses.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//# o If the last probe failed or was inconclusive, then the probe timeout has expired (see Section 7.6.2).
//= https://www.rfc-editor.org/rfc/rfc4821#section-2
//= type=test
//# The most likely (and least serious) probe failure is due to the link experiencing congestion-related losses while probing. In this case, it is appropriate to retry a probe of the same size as soon as the Packetization Layer has fully adapted to the congestion and recovered from the losses. In other cases, additional losses or timeouts indicate problems with the link or Packetization Layer. In these situations, it is desirable to use longer delays depending on the severity of the error.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.4
//= type=test
//# The presence of other losses near the loss of the probe may indicate that the probe was lost due to congestion rather than due to an MTU limitation. In this case, the state variables eff_pmtu, search_low, and search_high SHOULD NOT be updated, and the same-sized probe SHOULD be attempted again as soon as the probing preconditions are met (i.e., once the packetization layer has no outstanding unrecovered losses). At this point, it is particularly appropriate to re-probe since the flow's congestion window will be at its lowest point, minimizing the probability of congestive losses.
//= https://www.rfc-editor.org/rfc/rfc4821#section-2
//= type=test
//= reason=Timeout/additional-loss completion supplies no failed-size ceiling and marks the outcome non-isolated, retaining normal congestion recovery. Receiver-driven IPv4/IPv6 NewReno/SACK/RACK with PRR on/off assert reduced window/threshold, one-MSS RTO response, unchanged bounds, repair-only output, cooldown exclusion and same-sized re-probing with available credit. Exact deadline tests retain the fivefold timeout hold and longer PTB holds; independent delivery, PTB, verification and black-hole evidence remain operative.
//# If there is a timeout or additional packets are lost during the probing process,
//# the probe is considered to be inconclusive (e.g., the lost probe does not
//# necessarily indicate that the probe exceeded the Path MTU). Furthermore, the
//# losses are treated like any other congestion indication: window or rate
//# adjustments are mandatory per the relevant congestion control standards
//# [RFC2914]. Probing can resume after a delay that is determined by the nature
//# of the detected failure.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6
//= type=test
//= reason=Categorized processing retains success/verification evidence at137/138, isolated loss with or without matching PTB at139/142, timeout congestion response and fivefold cooldown at143, and multiple-loss unchanged bounds plus same-sized re-probing at144. The real-probe success/failed-encode test, verification lifecycle, recovery/disqualifier matrices and probe_admission_real_loss_recovery_and_cooldown_output execute these outcomes. Independent PTB ceilings survive original or repair ACKs; timeout alone supplies no failed-size bound.
//# When a probe has completed, the result SHOULD be processed as follows, categorized by the probe's result type.
fn probe_admission_real_loss_recovery_and_cooldown_output() {
    for (ipv4, mode, prr, failure) in [
        (true, 0, false, 0), (true, 0, true, 1), (false, 0, false, 2), (false, 0, true, 3),
        (true, 1, true, 0), (false, 1, false, 1), (true, 1, false, 2), (false, 1, true, 3),
        (false, 2, false, 0), (true, 2, true, 1), (false, 2, true, 2), (true, 2, false, 3),
    ] {
        let ((ip_h16, low), second_hole) = (fam(ipv4), failure == 1);
        let (ip_h, header, mut cfg) = (usize::from(ip_h16), u32::from(ip_h16) + 20, isolated_config(mode, prr, false, false));
        cfg.pmtud.as_mut().unwrap().initial_mtu = Some(low);
        let ((mut a, mut b), mut now) = (warmup_pair(cfg, ipv4, u32::MAX - 4000), 40);
        let (first, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 30_000, 8, false);
        assert!(first.len() + ip_h == probe.size as usize && probe.size > low && trailing.iter().all(|t| t.len() + ip_h <= low as usize));
        let (before, window, threshold) = (a.path_mtu_info().unwrap(), a.congestion.cwnd(), a.congestion.ssthresh());
        now = 140; enter_recovery(&mut a, &mut b, &trailing, &mut now, second_hole.then_some(5), None);
        let timeout_dl = (failure >= 2).then(|| {
            if failure == 2 { assert!(packet(&mut a, now + 1).len() + ip_h <= low as usize); }
            now = a.rto_deadline.unwrap(); a.timeout(now).unwrap();
            let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
            assert!(a.consecutive_timeouts == 1 && dl >= now + 5 * a.rto() && a.congestion.cwnd() == a.mss as u32 && a.congestion.ssthresh() < threshold && a.congestion.pending_probe_response().is_none());
            dl
        });
        drain_recovery(&mut a, &mut b, &mut now, Some((ip_h, low)), |a, _| {
            if failure != 0 { assert_eq!(a.path_mtu_info().unwrap(), before); }
            if timeout_dl.is_some() { assert!(a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() < threshold); }
        }, |a| a.pmtud.as_ref().unwrap().probe.is_none());
        let info = a.path_mtu_info().unwrap();
        assert!(!a.congestion.in_recovery() && a.prr.is_none() && a.flight() == 0 && (info.current_mtu, info.search_low) == (before.current_mtu, before.search_low));
        if failure != 0 { assert!(info.search_high == before.search_high && a.congestion.cwnd() < window && a.congestion.ssthresh() < threshold); }
        if second_hole { assert!(a.pmtud.as_ref().unwrap().deadline.is_none()); }
        else {
            if failure == 0 { assert_eq!(info.search_high, probe.size - 1); }
            let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
            if let Some(tdl) = timeout_dl { assert!(dl >= tdl); }
            let needed = ((info.search_low + info.search_high).div_ceil(2) - header) + 3 * a.mss as u32;
            while a.congestion.cwnd() < needed {
                now += 1; let bytes = packet(&mut a, now);
                assert!(now < dl - 1 && bytes.len() + ip_h <= low as usize && a.pmtud.as_ref().unwrap().probe.is_none());
                real_ack(&mut a, &mut b, &bytes, now, false);
            }
            a.timeout(dl - 1).unwrap(); let bytes = packet(&mut a, dl - 1);
            assert!(bytes.len() + ip_h <= low as usize && a.pmtud.as_ref().unwrap().probe.is_none());
            real_ack(&mut a, &mut b, &bytes, dl - 1, false); a.timeout(dl).unwrap(); now = dl - 1;
        }
        let mut next = None;
        for _ in 0..32 {
            now += 1; let room = a.snd_wnd.min(a.congestion.cwnd()).saturating_sub(a.flight());
            let bytes = packet(&mut a, now);
            if let Some(p) = a.pmtud.as_ref().unwrap().probe { assert_eq!(bytes.len() + ip_h, p.size as usize); next = Some(p); break; }
            if failure != 0 { assert!(room < probe.size - header + 3 * a.mss as u32); }
            assert!(second_hole && bytes.len() + ip_h <= low as usize);
            real_ack(&mut a, &mut b, &bytes, now, false);
        }
        let next = next.expect("probe must resume");
        assert!(next.size > low && (failure == 0 || (a.path_mtu_info().unwrap(), next.size) == (before, probe.size)));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.4
//= type=test
//# o It has no outstanding probes or losses.
fn probe_admission_ordinary_loss_without_active_probe() {
    for (mode, prr, rto) in [(0, false, false), (0, true, true), (1, true, false), (1, false, true), (2, false, false), (2, true, true)] {
        let mut cfg = isolated_config(mode, prr, false, false); cfg.pmtud.as_mut().unwrap().initial_mtu = Some(1024);
        let (mut a, mut b) = warmup_pair(cfg, true, 0);
        let flight: Vec<_> = (0..8).map(|_| { a.write(&[8; 984]).unwrap(); let b = packet(&mut a, 40); assert!(b.len() + 20 == 1024 && a.pmtud.as_ref().unwrap().probe.is_none()); b }).collect();
        let mut now = 140;
        if rto { now = a.rto_deadline.unwrap(); a.timeout(now).unwrap(); assert_eq!(a.consecutive_timeouts, 1); }
        else { enter_recovery(&mut a, &mut b, &flight[1..], &mut now, None, None); }
        assert!(a.pmtud.as_ref().unwrap().target().is_some());
        a.write(&[9; 30_000]).unwrap(); let recovery_end = a.snd_nxt;
        drain_recovery(&mut a, &mut b, &mut now, Some((20, 1024)), |a, _| assert!(a.pmtud.as_ref().unwrap().probe.is_none()), |a| a.snd_una.at_or_after(recovery_end));
        assert!(!a.congestion.in_recovery() && a.sack_recovery.is_none() && a.sack_post_rto.is_none() && a.prr.is_none() && a.consecutive_timeouts == 0);
        assert!((0..32).any(|_| {
            now += 1; let bytes = packet(&mut a, now);
            if let Some(p) = a.pmtud.as_ref().unwrap().probe { assert!(bytes.len() + 20 == p.size as usize && p.size > 1024); return true; }
            real_ack(&mut a, &mut b, &bytes, now, false); false
        }));
    }
}
//= https://www.rfc-editor.org/rfc/rfc4821#section-6.1
//= type=test
//= reason=Real receiver NewReno/SACK/RACK traces in both families across serial wrap contrast leading-original delivery before DupThresh/RACK settling, actual leading-plus-probe loss, late leading delivery after detection, and reorder without probe loss. Table-driven detector-boundary schedules through real receiver Endpoints (pmtud_detector_boundary_tests.rs; both families, serial wrap, PRR off and on, reproducible seeds) add NewReno two versus three eligible duplicate ACKs, RFC 6675 IsLost two versus three discontiguous SACKed ranges and exactly 2*SMSS versus one byte more above the candidate, and RACK at the settling deadline - 1, = and + 1 with ACK-before-timer and timer-before-ACK orderings at equality, observed reordering and the three-SACK transition. At each boundary they lose the decisive or leading-progress ACK, batch genuine receiver ACKs at one tick, reorder leading and trailing originals and lose a repair copy, asserting the provisional classification before finite tail proof, the final isolated, other-loss or timeout outcome, MTU bounds, congestion commitment, packets within the MTU bound and complete delivery, including controls where ACK loss leaves insufficient evidence and recovery waits for a timer; seeded schedules never report an isolated probe loss when another original or a repair copy was lost. Finite tail/recovery proof gates isolation; other detected loss commits congestion response with unchanged MTU bounds and eventual stream progress. Existing trailing-hole, repair-copy, ECN, matching-PTB and inconclusive-RTO controls remain complementary. With PRR, byte-granular repair can end a NewReno isolated probe loss at the RTO, or leave the probe's tail as the RFC 6675 rescue retransmission, which commits the response: more conservative outcomes, with packet-aware recovery left to T22. Full timing/reordering robustness beyond these detector conditions remains unestablished: a finite-time ambiguity, not a missing detector function; sufficiently late leading originals are conservatively treated as other loss, not magically identified as reorder. Counterexample, for the T23 disposition: Drop the probe and withhold its leading original until after the selected loss detector fires. Through that decision, the sender's observations are identical to a run in which both packets were lost. Later delivery of the leading original cannot make the earlier decision distinguish those runs. Losing its progress ACK extends the ambiguity. Retain the whole timely/robust loss-reporting advice as TODO for that evidence/interpretation boundary.
//# It is important that the Packetization Layer has a timely and robust mechanism for detecting and reporting losses. PLPMTUD makes MTU adjustments on the basis of detected losses. Any delays or inaccuracy in loss notification is likely to result in incorrect MTU decisions or slow convergence. It is important that the mechanism can robustly distinguish between the isolated loss of just a probe and other losses in the probe's leading and trailing windows.
#[test]
fn isolated_probe_cc_reordered_leading_receiver_delivery_and_loss() {
    for (ipv4, iss, mode, prr, outcome) in [
        (true, 0, 0, false, 0), (false, u32::MAX - 4000, 0, true, 1), (true, u32::MAX - 4000, 0, true, 2), (false, 0, 0, false, 3),
        (false, u32::MAX - 4000, 1, false, 0), (true, 0, 1, true, 1), (false, 0, 1, true, 2), (true, u32::MAX - 4000, 1, false, 3),
        (true, u32::MAX - 4000, 2, true, 0), (false, 0, 2, false, 1), (true, 0, 2, false, 2), (false, u32::MAX - 4000, 2, true, 3),
    ] {
        let ((ip_h16, low), mut cfg) = (fam(ipv4), isolated_config(mode, prr, false, false));
        let ip_h = usize::from(ip_h16); cfg.pmtud.as_mut().unwrap().initial_mtu = Some(low);
        let (mut a, mut b) = family_pair(cfg, ipv4, iss);
        let (warmup, leading_data, payload) = (vec![0x11; low as usize - ip_h - 20], vec![0x31; 800], vec![0x72; 20_000]);
        a.write(&warmup).unwrap(); deliver(&mut a, &mut b, 32); deliver(&mut b, &mut a, 1033);
        a.write(&leading_data).unwrap(); let leading = packet(&mut a, 1039); assert!(a.pmtud.as_ref().unwrap().probe.is_none());
        a.write(&payload).unwrap();
        let (original, probe) = (packet(&mut a, 1040), a.pmtud.as_ref().unwrap().probe.unwrap());
        let (before, mut window, threshold) = (a.path_mtu_info().unwrap(), a.congestion.cwnd(), a.congestion.ssthresh());
        let (trailing, tail_end, mut now): (Vec<_>, _, _) = ((0..8).map(|_| packet(&mut a, 1041)).collect(), a.snd_nxt, 1140);
        assert!(probe.size > low && tail_end.after(probe.trailing_end) && (iss == 0 || tail_end.0 < probe.start.0));
        b.input(now, &wire::parse(ip(a.tuple), &trailing[0]).unwrap()).unwrap();
        let ack_b = deliver(&mut b, &mut a, now); let ack_seg = wire::parse(ip(b.tuple), &ack_b).unwrap();
        assert!((ack_seg.header.acknowledgment, ack_seg.options.sack_blocks[0].is_some()) == (probe.start.0.wrapping_sub(800), mode != 0)
            && !a.congestion.in_recovery() && a.path_mtu_info().unwrap() == before && a.rack.deadline.is_none_or(|d| d > now));
        if outcome == 0 || outcome == 2 { real_ack(&mut a, &mut b, &leading, now, false); assert!(!a.congestion.in_recovery() && a.snd_una == probe.start); window = a.congestion.cwnd(); }
        if outcome == 2 { real_ack(&mut a, &mut b, &original, now, false); assert!(!a.congestion.in_recovery()); }
        for n in [2, 1, 4, 3, 6, 5, 7] { real_ack(&mut a, &mut b, &trailing[n], now, false); }
        if outcome != 2 {
            if !a.congestion.in_recovery() { now = a.rack.deadline.expect("RACK deadline"); a.timeout(now).unwrap(); }
            assert!(a.congestion.in_recovery() && a.path_mtu_info().unwrap() == before);
            if outcome == 0 { assert_eq!((a.congestion.pending_probe_response(), a.congestion.ssthresh()), (Some(probe.start), threshold)); }
            else {
                assert!(a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() < threshold);
                if outcome == 3 { real_ack(&mut a, &mut b, &leading, now, false); assert!(a.congestion.pending_probe_response().is_none()); }
            }
            drain_recovery(&mut a, &mut b, &mut now, Some((ip_h, low)), |a, _| {
                if outcome == 0 && tail_end.after(a.snd_una) { assert_eq!((a.congestion.pending_probe_response(), a.path_mtu_info().unwrap()), (Some(probe.start), before)); }
            }, |a| a.pmtud.as_ref().unwrap().probe.is_none());
        }
        let after = a.path_mtu_info().unwrap();
        assert!(a.pmtud.as_ref().unwrap().probe.is_none() && !a.congestion.in_recovery() && a.prr.is_none() && a.congestion.pending_probe_response().is_none() && a.snd_una.at_or_after(tail_end));
        if outcome == 0 {
            let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
            assert!((after.current_mtu, after.search_high, a.congestion.ssthresh(), a.congestion.cwnd()) == (before.current_mtu, probe.size - 1, threshold, window)
                && dl - now > (u64::from(window) / a.mss as u64) * a.rtt.srtt().unwrap() && a.pmtud.as_ref().unwrap().target().is_none());
        } else if outcome == 2 { assert_eq!((after.current_mtu, a.congestion.ssthresh()), (probe.size, threshold)); }
        else { assert!(after == before && a.congestion.ssthresh() < threshold && a.congestion.cwnd() < window); }
        let total = (warmup.len() + leading_data.len() + payload.len()) as u64;
        while a.acknowledged() < total { now += 1; let bytes = packet(&mut a, now); real_ack(&mut a, &mut b, &bytes, now, false); }
        let (mut received, expected): (_, Vec<u8>) = (vec![0; 30_000], warmup.into_iter().chain(leading_data).chain(payload).collect());
        let n = b.read(&mut received).unwrap(); assert_eq!(&received[..n], &expected);
        if outcome == 0 { let dl = a.pmtud.as_ref().unwrap().deadline.unwrap(); a.timeout(dl - 1).unwrap(); assert!(a.pmtud.as_ref().unwrap().target().is_none()); }
    }
}

#[derive(Clone, Copy, Debug)]
enum Disqualifier { Leading, Timeout, Ecn, Implicit }

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Finite original-probe proof survives exact matching PTB while its size result is invalidated. Receiver-driven IPv4/IPv6 traces cover PTB before/after loss, decreasing quotes, wrap, split repairs and finite extended-tail delivery followed by recovery/PRR exit. Normal repair admission, MSS rescaling and PRR remain active; additional original loss, ECE, repair-copy loss, timeout and non-probe PTB commit normal congestion response. Replenishment resumes ACK growth; encoding failure and reservation rejection preserve conservative state.
//# Normal congestion control algorithms MUST remain in effect under all conditions
//# except when only an isolated probe packet is detected as lost. In this case
//# alone, the normal congestion (window or data rate) reduction SHOULD be
//# suppressed. If any other data loss is detected, standard congestion control MUST
//# take place.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.3
//= type=test
//= reason=Reviewed 76800de: real receiver disqualifier matrix drops a probe repair and fires actual TCP RTO, asserting one-MSS cwnd, reduced threshold and committed response throughout cumulative repair. Non-SACK NewReno as well as SACK/RACK, PRR and Reno/CUBIC are exercised. Pmtud::timeout applies five times cooldown; exact deadline unit test and integrated timeout trace prove later inconclusive retry loss cannot erase it. The repair after the timeout is T19's non-SACK go-back-N after RTO: the timed-out flight is resent in order from SND.UNA under slow start, each cumulative ACK releasing the next segments below the timeout's data boundary instead of one segment per backed-off RTO; a SACK connection whose receiver reported no SACKed range after the RTO uses the same in-order selection.
//# If the loss was detected with a timeout and repaired with go-back-n
//# retransmission, then congestion window reduction will be necessary. The
//# relatively high price of a failed probe in this case may merit a longer time
//# interval until the next probe. A time interval that is five times the
//# non-timeout failure case (Section 7.6.2) is RECOMMENDED.

fn isolated_probe_cc_real_receiver_disqualifiers() {
    use Disqualifier::*;
    for (mode, prr, cubic, ipv4, with_ptb, cause) in [
        (0, false, false, true, false, Leading), (0, true, true, false, true, Timeout), (0, false, true, true, true, Ecn), (0, true, false, true, false, Implicit),
        (1, true, false, true, true, Leading), (1, false, true, true, false, Timeout), (1, true, true, false, true, Ecn), (1, false, false, false, true, Implicit),
        (2, false, true, false, true, Leading), (2, true, false, true, true, Timeout), (2, false, false, true, false, Ecn), (2, true, true, true, true, Implicit),
    ] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), warmup_pair(isolated_config(mode, prr, cubic, false), ipv4, 0), 140);
        if matches!(cause, Leading) { a.write(b"l").unwrap(); packet(&mut a, 39); }
        if matches!(cause, Implicit) { a.pmtud.as_mut().unwrap().deadline = Some(100_000_000); }
        a.write(&[7; 20_000]).unwrap();
        let (original, probe, old_threshold) = (packet(&mut a, 40), a.pmtud.as_ref().unwrap().probe, a.congestion.ssthresh());
        assert_eq!(probe.is_none(), matches!(cause, Implicit));
        let trailing: Vec<_> = (0..8).map(|_| packet(&mut a, 41)).collect();
        if with_ptb { original_probe_ptb(&mut a, &original, 42, ip_h, low); }
        enter_recovery(&mut a, &mut b, &trailing, &mut now, None, matches!(cause, Ecn).then_some(5));
        let timeout_delay = matches!(cause, Timeout).then(|| {
            assert_eq!(a.congestion.pending_probe_response(), Some(probe.unwrap().start));
            packet(&mut a, now + 1); now = a.rto_deadline.unwrap(); a.timeout(now).unwrap();
            let delay = a.pmtud.as_ref().unwrap().deadline.unwrap();
            assert!(a.consecutive_timeouts == 1 && a.congestion.cwnd() == a.mss as u32 && delay > now + 5 * a.rtt.srtt().unwrap()); delay
        });
        let committed = a.congestion.ssthresh();
        assert!(a.congestion.pending_probe_response().is_none() && committed < old_threshold);
        drain_recovery(&mut a, &mut b, &mut now, None, |a, _| assert!(a.congestion.pending_probe_response().is_none()), |a| probe.is_none() || a.pmtud.as_ref().unwrap().probe.is_none());
        assert!(a.pmtud.as_ref().unwrap().probe.is_none() && a.congestion.ssthresh() < old_threshold
            && (matches!(cause, Timeout) || a.congestion.ssthresh() <= committed)
            && timeout_delay.is_none_or(|d| a.pmtud.as_ref().unwrap().deadline.is_some_and(|x| x >= d)));
    }
}

#[test]
fn isolated_probe_cc_commit_and_cancellation_invariants() {
    for (cubic, sack, event) in [(false, false, 0), (true, true, 0), (false, true, 1), (true, false, 2), (false, true, 3), (true, true, 4)] {
        let make = || crate::recovery::Congestion::new(1460, RecoveryAlgorithm::NewReno, InitialWindow::Iw10, Seq(0)).with_congestion(if cubic { crate::CongestionAlgorithm::Cubic } else { crate::CongestionAlgorithm::Reno }, CallerTimebase::default());
        let (mut ord, mut def, start, end) = (make(), make(), Seq(2), Seq(12_002));
        if sack { assert!(ord.on_sack_recovery(start, 12_000, end) && def.on_sack_recovery_with_probe(start, 12_000, end, Some(start))); }
        else { for _ in 0..3 { ord.on_duplicate_ack(start, 12_000, end, false); def.on_duplicate_ack_with_probe(start, 12_000, end, false, Some(start)); } }
        assert_eq!((ord.cwnd(), ord.ssthresh(), def.unsuppressed_cwnd(), def.ssthresh()), (def.cwnd(), def.recovery_target(), 14_600, 0x7fff_ffff));
        ord.prr_window(7000); def.prr_window(7000); ord.set_path_mss(984); def.set_path_mss(984);
        let admission = def.cwnd();
        assert_eq!((ord.cwnd(), ord.ssthresh(), def.unsuppressed_cwnd()), (admission, def.recovery_target(), 9840));
        ord.set_path_mss(1460); def.set_path_mss(1460); assert_eq!((def.cwnd(), def.unsuppressed_cwnd()), (admission, 9840));
        match event {
            0 => def.commit_probe_response(),
            1 => { ord.on_ecn(start, 8000, end); def.on_ecn(start, 8000, end); }
            2 => { ord.on_tlp_repair(start, 8000, end); def.on_tlp_repair(start, 8000, end); }
            3 => { ord.retransmission_lost(8000); def.retransmission_lost(8000); }
            _ => { ord.on_timeout(8000, end); def.on_timeout(8000, end); }
        }
        let committed = (def.cwnd(), def.ssthresh());
        assert!(def.pending_probe_response().is_none() && (ord.cwnd(), ord.ssthresh()) == committed);
        def.suppress_probe_response(start); assert_eq!((def.cwnd(), def.ssthresh()), committed);
    }
    for cancel in 0..3 {
        let (mut a, _) = pair(isolated_config(1, true, true, false), 0);
        a.pmtud.as_mut().unwrap().info.current_mtu = 1024; a.refresh_path_mss();
        let (start, end) = (a.snd_nxt, a.snd_nxt.wrapping_add(1222));
        a.pmtud.as_mut().unwrap().start_probe(start, 1222, 3000, 1262); a.pmtud.as_mut().unwrap().sent(start, end, 1262, 20, false);
        assert!(a.congestion.on_sack_recovery_with_probe(start, 8000, end.wrapping_add(3000), Some(start)));
        let (target, old_mss) = (a.congestion.recovery_target(), a.mss);
        match cancel { 0 => a.lower_mss(1100).unwrap(), 1 => { a.last_pmtu_output = Some((start, end)); a.reject_reserved_output(); } _ => a.terminal(CloseReason::Aborted) }
        assert!(a.pmtud.as_ref().unwrap().probe.is_none() && (a.mss, a.congestion.pending_probe_response(), a.congestion.ssthresh()) == (old_mss, None, target));
        a.congestion.suppress_probe_response(start); a.resolve_probe_response(); assert_eq!(a.congestion.ssthresh(), target);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
//= type=test
//= reason=Only actual probe repair followed by finite extended-tail cumulative delivery and recovery/PRR exit can suppress the logical congestion response. Dual-family real receiver matrices cover exact matching PTB before/after loss, decreasing ceilings, wrap, PRR, Reno/CUBIC and pacing; other loss, ECE, repair-copy loss and RTO retain normal response. Without PTB the isolated result narrows search_high to probe-1; with matching PTB its invalidated size result cannot undo the accepted ceiling, even on an unexpected original ACK. Independent MSS scaling remains active.
//# When only the probe is lost, it is treated as an indication that the Path MTU is
//# smaller than the probe size. In this case alone, the loss SHOULD NOT be
//# interpreted as congestion signal.

fn isolated_probe_cc_terminal_proof_once_and_only_after_extended_tail() {
    for (start, disq) in [(Seq(100), 0), (Seq(u32::MAX - 500), 0), (Seq(100), 1), (Seq(u32::MAX - 500), 2), (Seq(100), 3)] {
        let mut p = pmtud_state(true);
        p.start_probe(start, 1200, 3000, 1240);
        p.sent(start, start.wrapping_add(1200), 1240, 20, false);
        p.sent(start.wrapping_add(4200), start.wrapping_add(6000), 1840, 20, false);
        p.loss(start, false);
        p.sent(start.wrapping_add(6000), start.wrapping_add(7200), 1240, 20, false);
        p.sent(start, start.wrapping_add(984), 1024, 20, true);
        match disq { 1 => p.loss(start.wrapping_add(5000), false), 2 => p.timeout(1, start, 1, 1000), 3 => p.sent(start, start.wrapping_add(984), 1024, 20, true), _ => {} }
        p.ack(start.wrapping_add(4200), 10, 1000, 1000);
        assert!(p.take_probe_outcome(start.wrapping_add(6000)).is_none() && p.probe.is_some());
        p.ack(start.wrapping_add(6000), 11, 1000, 1000);
        assert!(p.take_probe_outcome(start.wrapping_add(5999)).is_none());
        let o = p.take_probe_outcome(start.wrapping_add(6000)).unwrap();
        assert!((o.start, o.isolated) == (start, disq == 0) && p.take_probe_outcome(start.wrapping_add(6000)).is_none() && p.probe.is_none());
    }
    for cause in 0..3 {
        let (mut p, start) = (pmtud_state(true), Seq(u32::MAX - 500));
        let (end, tail) = (start.wrapping_add(1200), start.wrapping_add(4200));
        p.start_probe(start, 1200, 3000, 1240);
        p.sent(start, end, 1240, 20, false);
        match cause { 0 => p.loss(start, false), 1 => p.timeout(1, start, 1, 1000), _ => p.sent(start, end, 1240, 20, true) }
        p.sent(end, tail.wrapping_add(1200), 4240, 20, false);
        assert_eq!(p.probe.unwrap().trailing_end, tail);
        if cause != 2 { p.sent(start, end, 1240, 20, true); }
        p.ack(end, 2, 1000, 1000);
        assert!(p.probe.is_some() && p.take_probe_outcome(end).is_none());
        p.ack(tail, 3, 1000, 1000);
        assert!(p.take_probe_outcome(tail).unwrap().isolated == (cause != 1) && p.take_probe_outcome(tail).is_none());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Reviewed 76800de plus a4b9a0c: isolated suppression waits for finite cumulative proof and recovery exit; pmtu_cooldown uses the unsuppressed logical window, not transient PRR admission, with one RTT per packet plus a strict extra interval/tick and an RTO floor. Real receiver matrix checks no target before the deadline and a target at it; dedicated arithmetic test distinguishes logical14600 from admission1000. Mandatory failure cooldown is independent of configurable periodic aging.
//# Suppressed congestion control MUST be rate limited such that it occurs less
//# frequently than the worst-case loss rate for TCP congestion control at a
//# comparable data rate over the same path (i.e., less than the "TCP-friendly" loss
//# rate [tcp-friendly]). This SHOULD be enforced by requiring a minimum headway
//# between a suppressed congestion adjustment (due to a failed probe) and the next
//# attempted probe, which is equal to one round-trip time for each packet permitted
//# by the congestion window. This is discussed further in Section 7.6.2.

//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
//= type=test
//= reason=Isolated suppression with or without matching PTB waits for finite cumulative proof and recovery/PRR exit. pmtu_cooldown uses the unsuppressed logical window with one RTT per packet, a strict extra interval/tick and an RTO floor; the arithmetic test distinguishes logical14600 from admission1000. Receiver matrices assert exclusion before the deadline and admission at expiry. Matching PTB additionally retains its mandatory600-second hold through original, split-repair and trailing ACKs; periodic aging cannot disable failure headway.
//# A probe failure event is the one situation under which the Packetization Layer
//# SHOULD ignore loss as a congestion signal. Because there is some small risk that
//# suppressing congestion control might have unanticipated consequences (even for
//# one isolated loss), it is REQUIRED that probe failure events be less frequent
//# than the normal period for losses under standard congestion control.
//# Specifically, after a probe failure event and suppressed congestion control,
//# PLPMTUD MUST NOT probe again until an interval that is larger than the expected
//# interval between congestion control events. See Section 4 for details. The
//# simplest estimate of the interval to the next congestion event is the same
//# number of round trips as the current congestion window in packets.

fn isolated_probe_cc_headway_uses_logical_not_prr_admission_window() {
    let (mut a, _) = pair(isolated_config(1, true, false, false), 0);
    a.rtt = crate::recovery::RttEstimator::new(1);
    a.rtt.sample(1000);
    assert!(a.congestion.on_sack_recovery_with_probe(Seq(2), 12_000, Seq(12_002), Some(Seq(2))));
    a.congestion.prr_window(1000);
    assert_eq!((a.congestion.unsuppressed_cwnd(), a.pmtu_cooldown()), (14_600, 11_001));
    assert!(a.pmtu_cooldown() > 10 * a.rtt.srtt().unwrap());
}

#[test]
fn isolated_probe_cc_rack_lost_retry_commits_without_resetting_prr() {
    for (prr, cubic, ipv4, with_ptb) in [(false, false, true, false), (true, false, true, true), (false, true, false, true), (true, true, false, true)] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), warmup_pair(isolated_config(2, prr, cubic, false), ipv4, u32::MAX - 4000), 40);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 20_000, 8, false);
        if with_ptb { original_probe_ptb(&mut a, &original, 42, ip_h, low); }
        ack_all(&mut a, &mut b, &trailing, 140);
        assert_eq!(a.congestion.pending_probe_response(), Some(probe.start));
        let (first, second) = (packet(&mut a, 200), packet(&mut a, 201));
        let (fseg, sseg) = (wire::parse(ip(a.tuple), &first).unwrap(), wire::parse(ip(a.tuple), &second).unwrap());
        assert_eq!((fseg.header.sequence, sseg.header.sequence, sseg.header.sequence.wrapping_add(sseg.payload.len() as u32)),
            (probe.start.0, probe.start.wrapping_add(fseg.payload.len() as u32).0, probe.end.0));
        let (target, counters) = (a.congestion.recovery_target(), a.prr.map(|p| p.counters()));
        real_ack(&mut a, &mut b, &second, 401, false);
        if a.congestion.pending_probe_response().is_some() { a.timeout(a.rack.deadline.unwrap()).unwrap(); }
        assert!(a.congestion.pending_probe_response().is_none() && a.pmtud.as_ref().unwrap().eligible_probe_loss().is_none() && a.snd_una == probe.start && a.rack.lowest_lost(a.mss as u32).is_some());
        if prr { let (b0, a0) = (counters.unwrap(), a.prr.unwrap().counters()); assert_eq!((a0.0, a0.1, a0.2, a.congestion.ssthresh()), (b0.0, b0.1 + 1, b0.2, target)); }
        else { assert!(a.congestion.ssthresh() < target); }
        let (committed, mut now) = (a.congestion.ssthresh(), a.now);
        a.congestion.suppress_probe_response(probe.start); assert_eq!(a.congestion.ssthresh(), committed);
        drain_recovery(&mut a, &mut b, &mut now, None, |a, _| assert!(a.congestion.pending_probe_response().is_none()), |a| a.pmtud.as_ref().unwrap().probe.is_none());
        assert!(a.snd_una.at_or_after(probe.trailing_end) && a.congestion.ssthresh() <= committed);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Finite original-probe proof survives exact matching PTB while its size result is invalidated. Receiver-driven IPv4/IPv6 traces cover PTB before/after loss, decreasing quotes, wrap, split repairs and finite extended-tail delivery followed by recovery/PRR exit. Normal repair admission, MSS rescaling and PRR remain active; additional original loss, ECE, repair-copy loss, timeout and non-probe PTB commit normal congestion response. Replenishment resumes ACK growth; encoding failure and reservation rejection preserve conservative state.
//# Normal congestion control algorithms MUST remain in effect under all conditions
//# except when only an isolated probe packet is detected as lost. In this case
//# alone, the normal congestion (window or data rate) reduction SHOULD be
//# suppressed. If any other data loss is detected, standard congestion control MUST
//# take place.

fn isolated_probe_cc_replenishment_does_not_extend_recovery_proof() {
    for (mode, prr, cubic, ipv4, with_ptb) in [(0, false, false, true, false), (0, true, true, false, true), (1, false, true, true, true), (1, true, false, false, true), (2, false, false, true, true), (2, true, true, true, false)] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), warmup_pair(isolated_config(mode, prr, cubic, false), ipv4, u32::MAX - 4000), 40);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 60_000, 8, false);
        let (window, threshold, old_mss, proof_end, hold_tail) = (a.congestion.cwnd(), a.congestion.ssthresh(), a.mss, a.snd_nxt, with_ptb && mode == 1);
        if with_ptb { original_probe_ptb(&mut a, &original, 42, ip_h, low); }
        now = 140; enter_recovery(&mut a, &mut b, &trailing, &mut now, hold_tail.then_some(7), None);
        assert_eq!(a.congestion.pending_probe_response(), Some(probe.start));
        let repair = ending_repair(&mut a, &mut b, &mut now, probe.end, true);
        now += 1; let outstanding = packet(&mut a, now);
        assert_eq!(wire::parse(ip(a.tuple), &outstanding).unwrap().header.sequence, proof_end.0);
        real_ack(&mut a, &mut b, &repair, now, false);
        if hold_tail {
            assert!(proof_end.after(a.snd_una) && a.pmtud.as_ref().unwrap().probe.is_some() && (a.congestion.pending_probe_response(), a.congestion.ssthresh()) == (Some(probe.start), threshold));
            real_ack(&mut a, &mut b, &trailing[7], now, false);
        }
        assert!(a.snd_una == proof_end && !a.congestion.in_recovery() && a.prr.is_none() && a.flight() > 0);
        let (mut drain, mut out_q) = ([0; 65_536], alloc::collections::VecDeque::from([outstanding]));
        b.read(&mut drain).unwrap();
        for _ in 0..8 {
            now += 1; let mut fresh = vec![0; 2000];
            while let Some(len) = a.transmit(now, &mut fresh).unwrap() { out_q.push_back(fresh[..len].to_vec()); }
            real_ack(&mut a, &mut b, &out_q.pop_front().unwrap(), now, false);
            assert!(a.flight() > 0 && !out_q.is_empty()); b.read(&mut drain).unwrap(); a.write(&[7; 1460]).unwrap();
        }
        let p = a.cold.pmtud.as_mut().unwrap();
        assert!(p.probe.is_none() && p.take_probe_outcome(a.snd_una).is_none() && p.deadline.is_some()
            && a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() == threshold && a.congestion.cwnd() > scaled_cwnd(window, old_mss, a.mss));
    }
}

#[test]
fn isolated_probe_ptb_edge_cases_fresh_loss_original_ack_reserved_and_deferred() {
    for (ipv4, prr, cubic) in [(true, false, false), (false, true, true)] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), warmup_pair(isolated_config(2, prr, cubic, false), ipv4, u32::MAX - 4000), 40);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 60_000, 8, false);
        let (threshold, proof_end) = (a.congestion.ssthresh(), a.snd_nxt);
        original_probe_ptb(&mut a, &original, 42, ip_h, low);
        let (accepted, hold) = (a.path_mtu_info(), a.pmtud.as_ref().unwrap().deadline);
        ack_all(&mut a, &mut b, &trailing, 140); now = 200;
        let repair = ending_repair(&mut a, &mut b, &mut now, probe.end, false); now += 1;
        let lost_end = proof_end.wrapping_add(wire::parse(ip(a.tuple), &packet(&mut a, now)).unwrap().payload.len() as u32);
        now += 10; let fresh = packet(&mut a, now); let fresh_seg = wire::parse(ip(a.tuple), &fresh).unwrap();
        let fresh_end = lost_end.wrapping_add(fresh_seg.payload.len() as u32); now += 100;
        b.input(now, &fresh_seg).unwrap(); b.input(now, &wire::parse(ip(a.tuple), &repair).unwrap()).unwrap();
        let ack_bytes = packet(&mut b, now); let ack = wire::parse(ip(b.tuple), &ack_bytes).unwrap();
        assert_eq!((Seq(ack.header.acknowledgment), ack.options.sack_blocks[0]), (proof_end, Some((lost_end.0, fresh_end.0))));
        a.input(now, &ack).unwrap(); let committed = a.congestion.ssthresh();
        assert!(a.snd_una == proof_end && a.pmtud.as_ref().unwrap().probe.is_none() && a.congestion.in_recovery() && a.congestion.pending_probe_response().is_none() && committed < threshold);
        drain_recovery(&mut a, &mut b, &mut now, None, |a, _| assert!(a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() == committed), |a| a.snd_una == fresh_end);
        assert!(!a.congestion.in_recovery() && a.prr.is_none() && a.congestion.cwnd() <= committed && a.path_mtu_info() == accepted && a.pmtud.as_ref().unwrap().deadline == hold
            && b.read(&mut [0; 65_536]).unwrap() == 1 + fresh_end.distance_from(probe.start) as usize);
    }
    for (ipv4, iss) in [(true, 0), (false, u32::MAX - 4000)] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), warmup_pair(isolated_config(1, true, false, false), ipv4, iss), 40);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 20_000, 8, false);
        let (window, threshold, mss, before) = (a.congestion.cwnd(), a.congestion.ssthresh(), a.mss, format!("{:?}", a.pmtud));
        for (seq, size, h) in [(probe.start.0.wrapping_add(1), probe.size, ip_h), (probe.end.0, probe.size, ip_h), (probe.start.0, probe.size - 1, ip_h), (probe.start.0, probe.size, ip_h + 4)] {
            assert!(!a.pmtu_feedback(42, seq, size, h, low).unwrap() && format!("{:?}", a.pmtud) == before);
        }
        original_probe_ptb(&mut a, &original, 43, ip_h, probe.size - 1); original_probe_ptb(&mut a, &original, 44, ip_h, low);
        let (accepted, dl) = (a.path_mtu_info(), a.pmtud.as_ref().unwrap().deadline);
        assert!(a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() == threshold);
        real_ack(&mut a, &mut b, &original, 45, false);
        assert!(a.path_mtu_info() == accepted && a.pmtud.as_ref().unwrap().probe.is_none());
        for bytes in &trailing { real_ack(&mut a, &mut b, bytes, 46, false); assert_eq!((a.path_mtu_info(), a.pmtud.as_ref().unwrap().deadline), (accepted, dl)); }
        assert!(a.flight() == 0 && a.congestion.cwnd() >= scaled_cwnd(window, mss, a.mss) && !a.pmtu_feedback(47, probe.start.0, probe.size, ip_h, low - 1).unwrap());
        let p = a.cold.pmtud.as_mut().unwrap(); p.tick(dl.unwrap() - 1);
        assert!(p.target().is_none() && p.info.current_mtu == low && p.info.search_high == low);
    }
    for (ipv4, cancel) in [(true, false), (true, true), (false, false), (false, true)] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), family_pair(isolated_config(2, true, true, false), ipv4, u32::MAX - 4000), 70);
        a.write(b"x").unwrap(); deliver(&mut a, &mut b, 32); deliver(&mut b, &mut a, 60);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 20_000, if cancel { 3 } else { 8 }, false);
        original_probe_ptb(&mut a, &original, 72, ip_h, low);
        let at = if cancel {
            real_ack(&mut a, &mut b, &trailing[0], 170, false); let at = a.rack.deadline.expect("RACK settling");
            a.timeout(at).unwrap(); assert!(a.prr.unwrap().timer_repair()); at
        } else { ack_all(&mut a, &mut b, &trailing, 170); 171 };
        let (info, dl, edges, target, mut buf) = (a.path_mtu_info(), a.pmtud.as_ref().unwrap().deadline, (a.snd_una, a.snd_nxt), a.congestion.recovery_target(), [0; 2000]);
        let len = a.transmit_selected(at, &mut buf, true).unwrap().unwrap();
        let (plen, mut dep, counters) = (wire::parse(ip(a.tuple), &buf[..len]).unwrap().payload.len(), a.last_departure.unwrap(), a.prr.unwrap().counters());
        if cancel { assert!(a.cancel_reserved_repair()); } else { assert!(!a.cancel_reserved_repair()); a.reject_reserved_output(); }
        assert!((a.prr.unwrap().counters(), (a.snd_una, a.snd_nxt), a.path_mtu_info(), a.pmtud.as_ref().unwrap().deadline) == (counters, edges, info, dl)
            && a.pmtud.as_ref().unwrap().probe.is_none() && a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() == target);
        if cancel { ack_all(&mut a, &mut b, &trailing[1..], at); }
        else { a.accept_reserved_output(at, &mut dep, 0, plen, true).unwrap(); real_ack(&mut a, &mut b, &buf[..len], at, false); }
        let mut now = at;
        drain_recovery(&mut a, &mut b, &mut now, None, |a, _| assert!(a.congestion.pending_probe_response().is_none()), |a| a.snd_una.at_or_after(probe.trailing_end));
        assert!(a.prr.is_none() && a.congestion.ssthresh() == target);
    }
    for (ipv4, mode) in [(true, 0u8), (false, 0), (true, 1), (false, 1), (true, 2), (false, 2)] {
        let ((ip_h, low), (mut a, mut b), mut now) = (fam(ipv4), family_pair(isolated_config(1, true, false, false), ipv4, u32::MAX - 4000), 40);
        let proven = low + 40; a.write(&vec![6; proven as usize - usize::from(ip_h) - 20]).unwrap();
        let bytes = packet(&mut a, 32); assert_eq!(bytes.len() as u32 + u32::from(ip_h), proven);
        real_ack(&mut a, &mut b, &bytes, 33, false);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 20_000, 8, false);
        let (proof_end, before, threshold) = (a.snd_nxt, a.path_mtu_info(), a.congestion.ssthresh());
        original_probe_ptb(&mut a, &original, 42, ip_h, low);
        let hold = a.pmtud.as_ref().unwrap().deadline.unwrap(); assert_eq!(a.path_mtu_info(), before);
        if mode == 0 {
            real_ack(&mut a, &mut b, &original, 43, false); ack_all(&mut a, &mut b, &trailing, 44); a.timeout(hold).unwrap();
            assert!(a.snd_una.at_or_after(proof_end) && a.path_mtu_info().unwrap().current_mtu == 1500 && a.congestion.ssthresh() == threshold);
        } else {
            ack_all(&mut a, &mut b, &trailing, 140); assert_eq!(a.congestion.pending_probe_response(), Some(probe.start));
            let mut now = 141;
            if mode == 1 {
                original_probe_ptb(&mut a, &trailing[0], 141, ip_h, low);
                assert!(a.path_mtu_info() == before && a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() < threshold);
            } else {
                now = a.rto_deadline.unwrap(); a.timeout(now).unwrap();
                assert!(a.consecutive_timeouts == 1 && a.path_mtu_info().unwrap().current_mtu == low && a.congestion.cwnd() == a.mss as u32 && a.congestion.pending_probe_response().is_none());
            }
            drain_recovery(&mut a, &mut b, &mut now, (mode == 2).then_some((usize::from(ip_h), low)), |a, _| assert!(a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() < threshold), |a| a.snd_una.at_or_after(proof_end));
            assert!(a.path_mtu_info().unwrap().current_mtu == if mode == 1 { 1500 } else { low } && a.pmtud.as_ref().unwrap().deadline.unwrap() >= hold);
        }
    }
    for (ipv4, quote_repair) in [(true, false), (true, true), (false, false), (false, true)] {
        let ((ip_h, low, ceiling), mut cfg) = (if ipv4 { (20u16, 1100u32, 1000u32) } else { (40, 1320, 1280) }, isolated_config(1, true, false, false));
        cfg.pmtud.as_mut().unwrap().initial_search_low = Some(low);
        let ((mut a, mut b), mut now) = (warmup_pair(cfg, ipv4, u32::MAX - 4000), 40);
        let (original, probe, trailing) = send_probe_and_tail(&mut a, &mut now, 20_000, 8, false);
        let (threshold, proof_end) = (a.congestion.ssthresh(), a.snd_nxt);
        original_probe_ptb(&mut a, &original, 42, ip_h, probe.size - 1); ack_all(&mut a, &mut b, &trailing, 140);
        let quote = if quote_repair { packet(&mut a, 141) } else { trailing[0].clone() };
        original_probe_ptb(&mut a, &quote, 142, ip_h, ceiling);
        assert!(a.path_mtu_info().unwrap().current_mtu == ceiling && a.pmtud.as_ref().unwrap().probe.is_none() && a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() < threshold);
        let mut now = 142;
        drain_recovery(&mut a, &mut b, &mut now, Some((usize::from(ip_h), ceiling)), |a, _| assert!(a.congestion.pending_probe_response().is_none() && a.congestion.ssthresh() < threshold), |a| a.snd_una.at_or_after(proof_end));
        assert!(!a.congestion.in_recovery() && a.prr.is_none() && a.path_mtu_info().unwrap().current_mtu == ceiling);
    }
}
