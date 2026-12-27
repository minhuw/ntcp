use super::*;
use alloc::{collections::BTreeMap, vec, vec::Vec};

fn out_all(c: &mut Connection, now: Instant) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    loop {
        let mut buf = vec![0; 65_535];
        match c.transmit(now, &mut buf).unwrap() {
            Some(n) => {
                buf.truncate(n);
                v.push(buf);
            }
            None => break,
        }
        assert!(v.len() < 4096, "runaway output");
    }
    v
}

fn tlp_pair(owd: Instant, b_delayed_ack_us: u64, timestamps: bool) -> (Connection, Connection) {
    let raw_mss = if timestamps { 1460 } else { 1448 };
    let a_cfg = ConnectionConfig {
        sack: true,
        rack: true,
        prr: true,
        tlp: true,
        timestamps,
        rto_min_us: 200_000,
        initial_window: InitialWindow::Iw10,
        congestion_algorithm: CongestionAlgorithm::Cubic,
        ..config(1 << 20, raw_mss)
    };
    assert_eq!(a_cfg.tlp_timer_margin_us, 2_000);
    assert_eq!(a_cfg.peer_max_ack_delay_us, 499_999);
    let b_cfg = ConnectionConfig {
        delayed_ack_us: b_delayed_ack_us,
        adaptive_ack: false,
        ..a_cfg.clone()
    };
    let mut a = Connection::active(tuple(), a_cfg, 0, 0).unwrap();
    let syn_bytes = packet(&mut a, 0);
    let syn = wire::parse(ip(tuple()), &syn_bytes).unwrap();
    let mut b = Connection::passive(reverse(tuple()), b_cfg, 900, 0, &syn).unwrap();
    let synack = packet(&mut b, owd);
    a.input(2 * owd, &wire::parse(ip(b.tuple()), &synack).unwrap())
        .unwrap();
    let ack3 = packet(&mut a, 2 * owd);
    b.input(3 * owd, &wire::parse(ip(a.tuple()), &ack3).unwrap())
        .unwrap();
    assert_eq!(a.mss, 1448);
    assert!(a.sack_receive && a.sack_send);
    assert_eq!(a.rtt.srtt(), Some(2 * owd));
    (a, b)
}

#[test]
fn multi_segment_short_tail_and_single_segment_delayed_ack_bounds() {
    const OWD: Instant = 50;
    const DELAYED_ACK_US: u64 = 40_000;

    // 1a. Multi-segment flight ending in a short segment (500 + 472 B = 2 segs)
    // against a 40 ms delayed-ACK peer: PTO fires at exact 2*SRTT + 2 ms and
    // draws AT MOST 1 spurious probe per flight (no probe storm, DSACK prevents
    // any ssthresh/cwnd cut), both when peer replies with DSACK immediately
    // and when the ACK is held all the way to 40 ms.
    for hold_probe_ack_until_40ms in [false, true] {
        let (mut a, mut b) = tlp_pair(OWD, DELAYED_ACK_US, true);
        a.set_nagle(false);
        let t0: Instant = 10_000;
        let una0 = a.snd_una;
        a.write(&[0x5Au8; 500]).unwrap();
        let seg0 = packet(&mut a, t0);
        a.write(&[0x5Bu8; 472]).unwrap();
        let seg1 = packet(&mut a, t0);
        assert_eq!(wire::parse(ip(a.tuple()), &seg0).unwrap().payload.len(), 500);
        assert_eq!(wire::parse(ip(a.tuple()), &seg1).unwrap().payload.len(), 472);
        let ssthresh_before = a.congestion.ssthresh();
        let cwnd_before = a.congestion.cwnd();
        let expected_pto = t0 + 2 * (2 * OWD) + 2_000; // 2*SRTT + 2 ms = +2_200 us
        assert_eq!(a.tlp_deadline, Some(expected_pto));

        let mut wire_q: Vec<(Instant, bool, Vec<u8>)> =
            vec![(t0 + OWD, true, seg0), (t0 + OWD, true, seg1)];
        let end = una0.wrapping_add((500 + 472) as u32);
        let mut now = t0;
        let mut first_probe_at = None;
        for _ in 0..20_000 {
            let next = [
                wire_q.iter().map(|e| e.0).min(),
                a.next_deadline(),
                b.next_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(next) = next else { break };
            if next > t0 + 500_000 {
                break;
            }
            now = next.max(now);
            let mut i = 0;
            while i < wire_q.len() {
                if wire_q[i].0 > now {
                    i += 1;
                    continue;
                }
                let (_, to_b, p) = wire_q.remove(i);
                if to_b {
                    b.input(now, &wire::parse(ip(a.tuple()), &p).unwrap())
                        .unwrap();
                } else {
                    a.input(now, &wire::parse(ip(b.tuple()), &p).unwrap())
                        .unwrap();
                }
            }
            if a.next_deadline().is_some_and(|d| d <= now) {
                a.timeout(now).unwrap();
            }
            if b.next_deadline().is_some_and(|d| d <= now) {
                b.timeout(now).unwrap();
            }
            for p in out_all(&mut a, now) {
                if !wire::parse(ip(a.tuple()), &p).unwrap().payload.is_empty()
                    && first_probe_at.is_none()
                {
                    first_probe_at = Some(now);
                }
                wire_q.push((now + OWD, true, p));
            }
            for p in out_all(&mut b, now) {
                let parsed = wire::parse(ip(b.tuple()), &p).unwrap();
                let is_dsack = parsed.carries_sack();
                let deliver_at = if !is_dsack || hold_probe_ack_until_40ms {
                    (now + OWD).max(t0 + DELAYED_ACK_US + OWD)
                } else {
                    now + OWD
                };
                wire_q.push((deliver_at, false, p));
            }
            if a.snd_una == end {
                break;
            }
        }
        assert_eq!(a.snd_una, end, "delayed-ACK multi-seg flight must complete");
        assert_eq!(first_probe_at, Some(expected_pto));
        assert_eq!(
            a.cold.loss_events.loss_probes, 1,
            "at most 1 spurious probe per flight (hold={hold_probe_ack_until_40ms})"
        );
        assert_eq!(a.cold.loss_events.timeouts, 0);
        assert_eq!(a.cold.loss_events.loss_probe_recoveries, 0);
        assert!(a.cold.loss_events.dsack_received >= 1);
        assert_eq!(a.congestion.ssthresh(), ssthresh_before);
        assert!(
            a.congestion.cwnd() >= cwnd_before,
            "spurious TLP with DSACK must not cut cwnd"
        );
    }

    // 1b. 3-segment burst ending in 472 B (2*1448 + 472 B) against 40 ms
    // delayed-ACK peer: peer ACKs first 2 full-MSS segs immediately, leaving
    // FlightSize == 1 (472 B) which switches to the single-segment PTO capped
    // at the RTO. No spurious probe should fire.
    {
        let (mut a, mut b) = tlp_pair(OWD, DELAYED_ACK_US, true);
        a.set_nagle(false);
        let t0: Instant = 10_000;
        let una0 = a.snd_una;
        let len = 2 * a.mss + 472;
        a.write(&vec![0x6Bu8; len]).unwrap();
        let burst = out_all(&mut a, t0);
        assert_eq!(burst.len(), 3);
        let mut wire_q: Vec<(Instant, bool, Vec<u8>)> = burst
            .into_iter()
            .map(|p| (t0 + OWD, true, p))
            .collect();
        let end = una0.wrapping_add(len as u32);
        let mut now = t0;
        for _ in 0..20_000 {
            let next = [
                wire_q.iter().map(|e| e.0).min(),
                a.next_deadline(),
                b.next_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(next) = next else { break };
            if next > t0 + 500_000 {
                break;
            }
            now = next.max(now);
            let mut i = 0;
            while i < wire_q.len() {
                if wire_q[i].0 > now {
                    i += 1;
                    continue;
                }
                let (_, to_b, p) = wire_q.remove(i);
                if to_b {
                    b.input(now, &wire::parse(ip(a.tuple()), &p).unwrap())
                        .unwrap();
                } else {
                    a.input(now, &wire::parse(ip(b.tuple()), &p).unwrap())
                        .unwrap();
                }
            }
            if a.next_deadline().is_some_and(|d| d <= now) {
                a.timeout(now).unwrap();
            }
            if b.next_deadline().is_some_and(|d| d <= now) {
                b.timeout(now).unwrap();
            }
            for p in out_all(&mut a, now) {
                wire_q.push((now + OWD, true, p));
            }
            for p in out_all(&mut b, now) {
                wire_q.push((now + OWD, false, p));
            }
            if a.snd_una == end {
                break;
            }
        }
        assert_eq!(a.snd_una, end);
        assert_eq!(a.cold.loss_events.loss_probes, 0);
        assert_eq!(a.cold.loss_events.timeouts, 0);
        assert_eq!(a.cold.loss_events.retransmitted_segments, 0);
    }

    // 1c. Single-segment (FlightSize == 1) delayed-ACK control (both short 472 B
    // and full-MSS 1448 B): PTO retains peer_max_ack_delay (capped by the RTO)
    // -> 0 spurious probes under 40 ms delayed ACK.
    for payload_len in [472usize, 1448usize] {
        let (mut a, mut b) = tlp_pair(OWD, DELAYED_ACK_US, true);
        a.set_nagle(false);
        let t0: Instant = 10_000;
        let una0 = a.snd_una;
        a.write(&vec![0x7Cu8; payload_len]).unwrap();
        let burst = out_all(&mut a, t0);
        assert_eq!(burst.len(), 1);
        assert_eq!(
            a.tlp_deadline, a.rto_deadline,
            "FlightSize==1 must retain single-segment peer_max_ack_delay (capped at RTO)"
        );
        let mut wire_q: Vec<(Instant, bool, Vec<u8>)> = burst
            .into_iter()
            .map(|p| (t0 + OWD, true, p))
            .collect();
        let end = una0.wrapping_add(payload_len as u32);
        let mut now = t0;
        for _ in 0..20_000 {
            let next = [
                wire_q.iter().map(|e| e.0).min(),
                a.next_deadline(),
                b.next_deadline(),
            ]
            .into_iter()
            .flatten()
            .min();
            let Some(next) = next else { break };
            if next > t0 + 500_000 {
                break;
            }
            now = next.max(now);
            let mut i = 0;
            while i < wire_q.len() {
                if wire_q[i].0 > now {
                    i += 1;
                    continue;
                }
                let (_, to_b, p) = wire_q.remove(i);
                if to_b {
                    b.input(now, &wire::parse(ip(a.tuple()), &p).unwrap())
                        .unwrap();
                } else {
                    a.input(now, &wire::parse(ip(b.tuple()), &p).unwrap())
                        .unwrap();
                }
            }
            if a.next_deadline().is_some_and(|d| d <= now) {
                a.timeout(now).unwrap();
            }
            if b.next_deadline().is_some_and(|d| d <= now) {
                b.timeout(now).unwrap();
            }
            for p in out_all(&mut a, now) {
                wire_q.push((now + OWD, true, p));
            }
            for p in out_all(&mut b, now) {
                wire_q.push((now + OWD, false, p));
            }
            if a.snd_una == end {
                break;
            }
        }
        assert_eq!(a.snd_una, end);
        assert_eq!(
            a.cold.loss_events.loss_probes, 0,
            "FlightSize==1 ({payload_len} B) must draw 0 spurious probes under 40 ms delayed ACK"
        );
        assert_eq!(a.cold.loss_events.timeouts, 0);
        assert_eq!(a.cold.loss_events.retransmitted_segments, 0);
    }
}

#[test]
fn sack_peer_short_tail_multi_segment_loss_repaired_by_tlp_in_two_and_half_ms() {
    const OWD: Instant = 50;

    // Matches TLP-REARM.md §4 (c62_tail_test): 10-segment burst ending in a
    // 472 B short segment (vs full-MSS control), losing its last 1 or 2 segments
    // against a SACK-sending peer. With timestamps the peer's ACK for the probe still
    // echoes a segment from before the hole (RFC 7323 §4.3).
    for (short, tail_len, timestamps) in [(false, 1448usize, false), (true, 472, false), (false, 1448, true), (true, 472, true)] {
        for drop_last in [1usize, 2usize] {
            let (mut a, mut b) = tlp_pair(OWD, 0, timestamps);
            a.set_nagle(false);
            let mss = a.mss;
            assert_eq!(mss, 1448);
            let len = if short { 9 * mss + tail_len } else { 10 * mss };
            let t0: Instant = 10_000;
            let una0 = a.snd_una;
            a.write(&vec![0x33u8; len]).unwrap();
            let burst = out_all(&mut a, t0);
            assert_eq!(burst.len(), 10);
            assert_eq!(
                wire::parse(ip(a.tuple()), &burst[9]).unwrap().payload.len(),
                tail_len
            );
            let mut wire_q: Vec<(Instant, bool, Vec<u8>)> = burst[..10 - drop_last]
                .iter()
                .cloned()
                .map(|p| (t0 + OWD, true, p))
                .collect();
            let end = una0.wrapping_add(len as u32);
            let mut now = t0;
            let mut done = None;
            for _ in 0..20_000 {
                let next = [
                    wire_q.iter().map(|e| e.0).min(),
                    a.next_deadline(),
                    b.next_deadline(),
                ]
                .into_iter()
                .flatten()
                .min();
                let Some(next) = next else { break };
                if next > t0 + 2_000_000 {
                    break;
                }
                now = next.max(now);
                let mut i = 0;
                while i < wire_q.len() {
                    if wire_q[i].0 > now {
                        i += 1;
                        continue;
                    }
                    let (_, to_b, p) = wire_q.remove(i);
                    if to_b {
                        b.input(now, &wire::parse(ip(a.tuple()), &p).unwrap())
                            .unwrap();
                        b.immediate_ack();
                    } else {
                        a.input(now, &wire::parse(ip(b.tuple()), &p).unwrap())
                            .unwrap();
                    }
                }
                if a.next_deadline().is_some_and(|d| d <= now) {
                    a.timeout(now).unwrap();
                }
                if b.next_deadline().is_some_and(|d| d <= now) {
                    b.timeout(now).unwrap();
                }
                for p in out_all(&mut a, now) {
                    wire_q.push((now + OWD, true, p));
                }
                for p in out_all(&mut b, now) {
                    wire_q.push((now + OWD, false, p));
                }
                if a.snd_una == end {
                    done = Some(now);
                    break;
                }
            }
            let repair_us = done.expect("tail must be repaired") - t0;
            assert_eq!(
                a.cold.loss_events.loss_probes, 1,
                "short={short} drop_last={drop_last} repair_us={repair_us} timeouts={}",
                a.cold.loss_events.timeouts
            );
            assert_eq!(
                a.cold.loss_events.timeouts, 0,
                "short={short} drop_last={drop_last} repair_us={repair_us} probes={}",
                a.cold.loss_events.loss_probes
            );
            if drop_last == 2 {
                // Multi-segment tail loss (including 472 B short tail):
                // ACK at +100 us arms PTO at +2300 us -> TLP + SACK -> RACK
                // repairs penultimate seg -> all ACKed at +2500 us (~2.5 ms).
                assert_eq!(
                    repair_us, 2_500,
                    "short={short} drop_last=2 must repair via TLP in ~2.5 ms before the RTO"
                );
            } else {
                // Single-segment tail loss (FlightSize == 1): stays capped at RTO.
                assert_eq!(
                    repair_us, 200_300,
                    "short={short} drop_last=1 must retain single-segment PTO capped at RTO"
                );
            }
        }
    }
}

/// Minimal scripted peer matching mTCP's negotiated-but-silent SACK behavior
/// (`sack_permitted = true` in SYN-ACK, never emits SACK blocks on OOO dup ACKs)
/// and the non-negotiated SACK control (`sack_permitted = false`).
struct ScriptedSilentSackPeer {
    peer_tuple: Tuple,
    snd_nxt: u32,
    irs: u32,
    rcv_nxt: u32,
    rcvd: u64,
    ooo: BTreeMap<u64, u64>,
    ts_recent: u32,
    wscale: u8,
    rcvbuf: u32,
}

impl ScriptedSilentSackPeer {
    fn handshake(sender: &mut Connection, owd: Instant, sack_perm: bool) -> Self {
        let syn_bytes = packet(sender, 0);
        let syn = wire::parse(ip(sender.tuple()), &syn_bytes).unwrap();
        assert!(syn.options.sack_permitted);
        let irs = syn.header.sequence;
        let iss = 900_000u32;
        let ts_recent = syn.options.timestamps.map_or(0, |t| t.0);
        let peer_tuple = reverse(sender.tuple());
        let wscale = 7u8;
        let rcvbuf = 1_048_576u32;

        let mut opts = Vec::new();
        opts.extend_from_slice(&[2, 4, (1460u16 >> 8) as u8, (1460u16 & 0xff) as u8]);
        if sack_perm {
            opts.extend_from_slice(&[4, 2]);
        }
        opts.extend_from_slice(&[8, 10]);
        opts.extend_from_slice(&((owd / 1_000) as u32).to_be_bytes());
        opts.extend_from_slice(&ts_recent.to_be_bytes());
        opts.extend_from_slice(&[1, 3, 3, wscale]);
        while opts.len() % 4 != 0 {
            opts.push(1);
        }
        let mut synack_buf = [0u8; 128];
        let n = wire::encode(
            ip(peer_tuple),
            Header {
                source_port: peer_tuple.local.port(),
                destination_port: peer_tuple.remote.port(),
                sequence: iss,
                acknowledgment: irs.wrapping_add(1),
                flags: SYN | ACK,
                ae: false, window: 65_535,
                urgent_pointer: 0,
            },
            &opts,
            &[],
            &mut synack_buf,
        )
        .unwrap();
        sender
            .input(
                2 * owd,
                &wire::parse(ip(peer_tuple), &synack_buf[..n]).unwrap(),
            )
            .unwrap();
        let _ack3 = out_all(sender, 2 * owd);
        assert!(sender.sack_receive);
        assert_eq!(sender.sack_send, sack_perm);

        Self {
            peer_tuple,
            snd_nxt: iss.wrapping_add(1),
            irs,
            rcv_nxt: irs.wrapping_add(1),
            rcvd: 0,
            ooo: BTreeMap::new(),
            ts_recent,
            wscale,
            rcvbuf,
        }
    }

    fn on_segment(&mut self, now: Instant, raw: &[u8]) -> Option<Vec<u8>> {
        let seg = wire::parse(ip(reverse(self.peer_tuple)), raw).unwrap();
        if let Some((tsval, _)) = seg.options.timestamps
            && tsval.wrapping_sub(self.ts_recent) < (1u32 << 31)
        {
            self.ts_recent = tsval;
        }
        if seg.payload.is_empty() {
            return None;
        }
        let rel = u64::from(seg.header.sequence.wrapping_sub(self.irs.wrapping_add(1)));
        let end = rel + seg.payload.len() as u64;
        let is_in_order = rel <= self.rcvd && end > self.rcvd;
        if is_in_order {
            self.rcvd = end;
            while let Some((&s, &e)) = self.ooo.iter().next() {
                if s <= self.rcvd {
                    self.ooo.remove(&s);
                    if e > self.rcvd {
                        self.rcvd = e;
                    }
                } else {
                    break;
                }
            }
            self.rcv_nxt = self.irs.wrapping_add(1).wrapping_add(self.rcvd as u32);
        } else if rel > self.rcvd {
            let entry = self.ooo.entry(rel).or_insert(end);
            if end > *entry {
                *entry = end;
            }
        }
        // Emit a plain ACK with timestamps and NO SACK option blocks.
        let mut opts = [1u8, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        opts[4..8].copy_from_slice(&((now / 1_000) as u32).to_be_bytes());
        opts[8..12].copy_from_slice(&self.ts_recent.to_be_bytes());
        let mut out = [0u8; 96];
        let n = wire::encode(
            ip(self.peer_tuple),
            Header {
                source_port: self.peer_tuple.local.port(),
                destination_port: self.peer_tuple.remote.port(),
                sequence: self.snd_nxt,
                acknowledgment: self.rcv_nxt,
                flags: ACK,
                ae: false, window: (self.rcvbuf >> self.wscale).min(65_535) as u16,
                urgent_pointer: 0,
            },
            &opts,
            &[],
            &mut out,
        )
        .unwrap();
        let frame = out[..n].to_vec();
        debug_assert!(!wire::parse(ip(self.peer_tuple), &frame).unwrap().carries_sack());
        Some(frame)
    }
}

fn grow_cwnd_to(
    a: &mut Connection,
    peer: &mut ScriptedSilentSackPeer,
    owd: Instant,
    now: &mut Instant,
    target_cwnd: u32,
) {
    let mut rounds = 0usize;
    while a.congestion.cwnd() < target_cwnd {
        rounds += 1;
        assert!(
            rounds < 5_000,
            "cwnd warmup stalled at {} < {target_cwnd} (ssthresh={})",
            a.congestion.cwnd(),
            a.congestion.ssthresh()
        );
        // Send a full cwnd so CUBIC is cwnd-limited and grows every RTT.
        let chunk = (a.congestion.cwnd() as usize).min(a.config.send_capacity);
        a.write(&vec![0x11u8; chunk]).unwrap();
        let segs = out_all(a, *now);
        assert!(!segs.is_empty());
        let mut last_ack = None;
        for s in segs {
            if let Some(ack_pkt) = peer.on_segment(*now + owd, &s) {
                last_ack = Some(ack_pkt);
            }
        }
        *now += 2 * owd;
        if let Some(ack_pkt) = last_ack {
            a.input(*now, &wire::parse(ip(peer.peer_tuple), &ack_pkt).unwrap())
                .unwrap();
        }
        *now += 50;
    }
    assert_eq!(a.flight(), 0);
}

#[test]
fn negotiated_but_silent_sack_stays_open_no_ssthresh_compounding_and_non_sack_newreno_control() {
    // Each IO is 72 + 24 + 65536 = 65_632 B = 45 * 1448 + 472 B (short tail).
    const IO_LEN: usize = 72 + 24 + 65_536;

    // Part A: Negotiated-but-silent SACK across 10 us, 250 us, and 1 ms OWD.
    // Use 2 IOs (131_264 B, 92 segments ending in 472 B) across 4 consecutive
    // losses per OWD so debug-mode O(N^2) Rack::verify stays fast while
    // exercising identical multi-segment short-tail PTO + TLP + RTO dynamics.
    for (owd, max_stall_us) in [(10u64, 203_320u64), (250, 204_100), (1_000, 208_500)] {
        let ios = 2usize;
        let burst_bytes = ios * IO_LEN;
        let expected_ssthresh = ((burst_bytes as u64) * 7 / 10) as u32;
        let cfg = ConnectionConfig {
            sack: true,
            rack: true,
            prr: true,
            tlp: true,
            timestamps: true,
            rto_min_us: 200_000,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            ..config(1 << 20, 1460)
        };
        let mut a = Connection::active(tuple(), cfg, 10_000, 0).unwrap();
        let mut peer = ScriptedSilentSackPeer::handshake(&mut a, owd, true);
        assert_eq!(a.mss, 1448);
        a.set_nagle(false);
        let mut now = 2 * owd + 1_000;

        // Run 4 consecutive loss episodes:
        //  - 0 Reno / SACK recovery entries on 3+ block-less dup ACKs
        //  - 0 pre-RTO cwnd/ssthresh cut
        //  - exactly 1 TLP probe per loss
        //  - head-loss stall at most 203.32 / 204.1 / 208.5 ms (always below 2 * RTO)
        //  - post-RTO ssthresh stays constant (zero 0.7x compounding)
        for episode in 0..4usize {
            grow_cwnd_to(&mut a, &mut peer, owd, &mut now, burst_bytes as u32 + 16_384);

            let una0 = a.snd_una;
            let end_target = una0.wrapping_add(burst_bytes as u32);
            let probes_before = a.cold.loss_events.loss_probes;
            let timeouts_before = a.cold.loss_events.timeouts;
            let cwnd_before = a.congestion.cwnd();
            let ssthresh_before = a.congestion.ssthresh();

            let mut burst = Vec::new();
            for _ in 0..ios {
                a.write(&vec![0x44u8; IO_LEN]).unwrap();
                burst.extend(out_all(&mut a, now));
            }
            assert_eq!(a.flight(), burst_bytes as u32);
            assert_eq!(
                wire::parse(ip(a.tuple()), burst.last().unwrap())
                    .unwrap()
                    .payload
                    .len(),
                472,
                "final segment of each 65_632 B IO must be 472 B short tail"
            );
            let drop_t = now;
            let rto_us = a.rto();
            // Drop segment #0 on episodes 0..3 (matching dc_run's head-of-period
            // drop so PTO is armed at drop_t and full flight hits RTO), and
            // drop segment #20 mid-window on episode 3 (allowing +1 RTT for
            // the advancing ACK of segs 0..19 that re-arms PTO).
            let drop_idx = if episode == 3 { 20usize } else { 0usize };
            let mut wire_q: Vec<(Instant, bool, Vec<u8>)> = Vec::new();
            for (i, seg) in burst.into_iter().enumerate() {
                if i == drop_idx {
                    continue;
                }
                wire_q.push((now + owd, true, seg));
            }
            let mut checked_dupacks = false;
            let mut rto_at = None;
            let mut done_at = None;
            let mut post_rto_ssthresh = None;

            for _ in 0..50_000 {
                let next = [wire_q.iter().map(|e| e.0).min(), a.next_deadline()]
                    .into_iter()
                    .flatten()
                    .min();
                let Some(next) = next else { break };
                if next > drop_t + 1_000_000 {
                    break;
                }
                now = next.max(now);
                let mut i = 0;
                let mut dupacks_this_tick = 0usize;
                while i < wire_q.len() {
                    if wire_q[i].0 > now {
                        i += 1;
                        continue;
                    }
                    let (_, to_peer, pkt) = wire_q.remove(i);
                    if to_peer {
                        if let Some(ack_pkt) = peer.on_segment(now, &pkt) {
                            wire_q.push((now + owd, false, ack_pkt));
                        }
                    } else {
                        let parsed = wire::parse(ip(peer.peer_tuple), &pkt).unwrap();
                        assert!(!parsed.carries_sack(), "peer must never send SACK blocks");
                        let old_una = a.snd_una;
                        a.input(now, &parsed).unwrap();
                        if a.snd_una == old_una && a.flight() != 0 {
                            dupacks_this_tick += 1;
                        }
                    }
                }
                // After receiving 3+ block-less dup ACKs (before RTO), verify
                // sender stayed in Open with cwnd/ssthresh untouched & TLP unblocked.
                if dupacks_this_tick >= 3 && rto_at.is_none() && !checked_dupacks {
                    checked_dupacks = true;
                    assert_eq!(a.cold.loss_events.reno_recoveries, 0);
                    assert_eq!(a.cold.loss_events.sack_recoveries, 0);
                    assert!(!a.congestion.in_recovery());
                    assert!(a.prr.is_none());
                    assert_eq!(a.duplicate_acks, 0);
                    assert_eq!(a.congestion.ssthresh(), ssthresh_before);
                    assert!(
                        a.congestion.cwnd() >= cwnd_before,
                        "block-less dup ACKs must not cut cwnd"
                    );
                    assert!(
                        a.tlp_deadline.is_some(),
                        "TLP must stay unblocked in Open"
                    );
                }
                if a.next_deadline().is_some_and(|d| d <= now) {
                    let t_before = a.cold.loss_events.timeouts;
                    a.timeout(now).unwrap();
                    if a.cold.loss_events.timeouts > t_before && rto_at.is_none() {
                        rto_at = Some(now);
                        post_rto_ssthresh = Some(a.congestion.ssthresh());
                    }
                }
                for seg in out_all(&mut a, now) {
                    wire_q.push((now + owd, true, seg));
                }
                if a.snd_una == end_target {
                    done_at = Some(now);
                    break;
                }
            }

            assert!(checked_dupacks, "must have observed >=3 block-less dup ACKs");
            assert_eq!(a.snd_una, end_target, "episode {episode} must recover");
            assert_eq!(a.cold.loss_events.reno_recoveries, 0);
            assert_eq!(a.cold.loss_events.sack_recoveries, 0);
            assert_eq!(a.cold.loss_events.timeouts, timeouts_before + 1);
            let probes_this_ep = a.cold.loss_events.loss_probes - probes_before;
            assert_eq!(
                probes_this_ep, 1,
                "exactly 1 TLP probe per loss episode"
            );
            let stall_us = rto_at.expect("RTO must repair hole") - drop_t;
            let recovery_us = done_at.expect("episode must reach end_target") - drop_t;
            assert_eq!(rto_us, 200_000 + 2 * owd, "owd={owd} ep={episode}: expected RTT plus 200 ms");
            let bound = if drop_idx == 0 {
                max_stall_us
            } else {
                // Mid-window drop receives an advancing ACK for segs 0..drop_idx
                // at drop_t + 1 RTT, which re-arms PTO by +1 RTT.
                max_stall_us + 2 * owd
            };
            assert!(
                stall_us <= bound,
                "owd={owd} ep={episode} drop={drop_idx}: stall {stall_us} us exceeded {bound} us"
            );
            assert!(
                stall_us < 2 * rto_us,
                "owd={owd} ep={episode} drop={drop_idx}: stall {stall_us} us must stay < 2*RTO ({} us)",
                2 * rto_us
            );
            assert!(
                recovery_us <= bound + 2 * owd,
                "owd={owd} ep={episode} drop={drop_idx}: full recovery {recovery_us} us exceeded {} us",
                bound + 2 * owd
            );
            assert!(
                recovery_us < 2 * rto_us,
                "owd={owd} ep={episode} drop={drop_idx}: full recovery {recovery_us} us must stay < 2*RTO ({} us)",
                2 * rto_us
            );
            let expected_ep_ssthresh = if drop_idx == 0 {
                expected_ssthresh
            } else {
                (((burst_bytes - drop_idx * a.mss) as u64) * 7 / 10) as u32
            };
            assert_eq!(
                post_rto_ssthresh,
                Some(expected_ep_ssthresh),
                "owd={owd} ep={episode}: post-RTO ssthresh must NOT compound across TLP + consecutive losses"
            );
            now += 1_000;
        }
    }

    // Part A2: Exact 8-IO (525_056 B) app-limited flight at 10 us OWD across
    // 2 consecutive TLP + RTO episodes verifies ssthresh stays exactly 367_539 B
    // (not 257_277 B as with the old TLP-retransmit -> retransmitted_end bug).
    {
        const OWD: Instant = 10;
        const BURST_BYTES: usize = 8 * IO_LEN; // 525_056 B -> 0.7 * 525_056 = 367_539 B
        const EXPECTED_SSTHRESH: u32 = 367_539;
        let cfg = ConnectionConfig {
            sack: true,
            rack: true,
            prr: true,
            tlp: true,
            timestamps: true,
            rto_min_us: 200_000,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            ..config(1 << 20, 1460)
        };
        let mut a = Connection::active(tuple(), cfg, 30_000, 0).unwrap();
        let mut peer = ScriptedSilentSackPeer::handshake(&mut a, OWD, true);
        a.set_nagle(false);
        let mut now = 2 * OWD + 1_000;
        for ep in 0..2usize {
            grow_cwnd_to(&mut a, &mut peer, OWD, &mut now, BURST_BYTES as u32 + 16_384);
            let end_target = a.snd_una.wrapping_add(BURST_BYTES as u32);
            let mut burst = Vec::new();
            for _ in 0..8 {
                a.write(&vec![0x55u8; IO_LEN]).unwrap();
                burst.extend(out_all(&mut a, now));
            }
            assert_eq!(a.flight(), BURST_BYTES as u32);
            let drop_t = now;
            let rto_us = a.rto();
            let probes_before = a.cold.loss_events.loss_probes;
            let timeouts_before = a.cold.loss_events.timeouts;
            let mut wire_q: Vec<(Instant, bool, Vec<u8>)> = burst
                .into_iter()
                .skip(1)
                .map(|seg| (now + OWD, true, seg))
                .collect();
            let mut rto_at = None;
            let mut done_at = None;
            let mut post_rto = None;
            for _ in 0..50_000 {
                let next = [wire_q.iter().map(|e| e.0).min(), a.next_deadline()]
                    .into_iter()
                    .flatten()
                    .min();
                let Some(next) = next else { break };
                if next > drop_t + 1_000_000 {
                    break;
                }
                now = next.max(now);
                let mut i = 0;
                while i < wire_q.len() {
                    if wire_q[i].0 > now {
                        i += 1;
                        continue;
                    }
                    let (_, to_peer, pkt) = wire_q.remove(i);
                    if to_peer {
                        if let Some(ack_pkt) = peer.on_segment(now, &pkt) {
                            wire_q.push((now + OWD, false, ack_pkt));
                        }
                    } else {
                        a.input(now, &wire::parse(ip(peer.peer_tuple), &pkt).unwrap())
                            .unwrap();
                    }
                }
                if a.next_deadline().is_some_and(|d| d <= now) {
                    let t_before = a.cold.loss_events.timeouts;
                    a.timeout(now).unwrap();
                    if a.cold.loss_events.timeouts > t_before && post_rto.is_none() {
                        rto_at = Some(now);
                        post_rto = Some(a.congestion.ssthresh());
                    }
                }
                for seg in out_all(&mut a, now) {
                    wire_q.push((now + OWD, true, seg));
                }
                if a.snd_una == end_target {
                    done_at = Some(now);
                    break;
                }
            }
            assert_eq!(a.snd_una, end_target);
            assert_eq!(a.cold.loss_events.timeouts, timeouts_before + 1);
            assert_eq!(a.cold.loss_events.loss_probes, probes_before + 1);
            let stall_us = rto_at.expect("8-IO episode must repair via RTO") - drop_t;
            let recovery_us = done_at.expect("8-IO episode must reach end_target") - drop_t;
            assert_eq!(rto_us, 200_000 + 2 * OWD, "ep={ep}: expected RTT plus 200 ms");
            assert!(
                stall_us <= 203_320,
                "ep={ep}: 8-IO stall {stall_us} us exceeded 203_320 us"
            );
            assert!(
                stall_us < 2 * rto_us,
                "ep={ep}: 8-IO stall {stall_us} us must stay < 2*RTO ({} us)",
                2 * rto_us
            );
            assert!(
                recovery_us <= 203_320,
                "ep={ep}: 8-IO full recovery {recovery_us} us exceeded 203_320 us"
            );
            assert!(
                recovery_us < 2 * rto_us,
                "ep={ep}: 8-IO recovery {recovery_us} us must stay < 2*RTO ({} us)",
                2 * rto_us
            );
            assert_eq!(
                post_rto,
                Some(EXPECTED_SSTHRESH),
                "ep={ep}: 8-IO post-RTO ssthresh must stay at 367_539 B"
            );
            now += 1_000;
        }
    }

    // Part B: Non-negotiated SACK control (`sack_perm == false`): 3 dup ACKs
    // MUST still trigger NewReno fast recovery and repair in ~1 RTT (< 200 us).
    {
        const OWD: Instant = 10;
        let cfg = ConnectionConfig {
            sack: true,
            rack: true,
            prr: true,
            tlp: true,
            timestamps: true,
            rto_min_us: 200_000,
            initial_window: InitialWindow::Iw10,
            congestion_algorithm: CongestionAlgorithm::Cubic,
            ..config(1 << 20, 1460)
        };
        let mut a = Connection::active(tuple(), cfg, 20_000, 0).unwrap();
        let mut peer = ScriptedSilentSackPeer::handshake(&mut a, OWD, false);
        assert!(a.sack_receive && !a.sack_send);
        a.set_nagle(false);
        let mut now = 2 * OWD + 1_000;

        // Prime past NewReno initial-recover guard.
        a.write(&vec![0x11u8; a.mss]).unwrap();
        for s in out_all(&mut a, now) {
            if let Some(ack_pkt) = peer.on_segment(now + OWD, &s) {
                a.input(
                    now + 2 * OWD,
                    &wire::parse(ip(peer.peer_tuple), &ack_pkt).unwrap(),
                )
                .unwrap();
            }
        }
        now += 2 * OWD + 100;

        let len = 8 * a.mss;
        let end_target = a.snd_una.wrapping_add(len as u32);
        a.write(&vec![0x88u8; len]).unwrap();
        let burst = out_all(&mut a, now);
        assert_eq!(burst.len(), 8);
        let drop_t = now;
        let mut wire_q: Vec<(Instant, bool, Vec<u8>)> = burst
            .into_iter()
            .enumerate()
            .filter(|(i, _)| *i != 1) // drop segment #1
            .map(|(_, seg)| (now + OWD, true, seg))
            .collect();
        let mut done = None;
        for _ in 0..10_000 {
            let next = [wire_q.iter().map(|e| e.0).min(), a.next_deadline()]
                .into_iter()
                .flatten()
                .min();
            let Some(next) = next else { break };
            if next > drop_t + 100_000 {
                break;
            }
            now = next.max(now);
            let mut i = 0;
            while i < wire_q.len() {
                if wire_q[i].0 > now {
                    i += 1;
                    continue;
                }
                let (_, to_peer, pkt) = wire_q.remove(i);
                if to_peer {
                    if let Some(ack_pkt) = peer.on_segment(now, &pkt) {
                        wire_q.push((now + OWD, false, ack_pkt));
                    }
                } else {
                    a.input(now, &wire::parse(ip(peer.peer_tuple), &pkt).unwrap())
                        .unwrap();
                }
            }
            if a.next_deadline().is_some_and(|d| d <= now) {
                a.timeout(now).unwrap();
            }
            for seg in out_all(&mut a, now) {
                wire_q.push((now + OWD, true, seg));
            }
            if a.snd_una == end_target {
                done = Some(now);
                break;
            }
        }
        let repair_us = done.expect("NewReno control must repair cleanly") - drop_t;
        assert_eq!(a.cold.loss_events.reno_recoveries, 1);
        assert_eq!(a.cold.loss_events.timeouts, 0);
        assert_eq!(a.cold.loss_events.loss_probes, 0);
        assert!(
            repair_us <= 200,
            "non-negotiated SACK control must repair in ~1 RTT (<= 200 us), took {repair_us} us"
        );
    }
}
