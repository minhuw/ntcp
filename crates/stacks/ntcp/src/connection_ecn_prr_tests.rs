use super::*;
use crate::connection::test_support::{commit_reserved, drain_wire, upstream_config};
use alloc::format;

fn ecn_sender(sack: bool, rack: bool, iss: u32, bytes: usize) -> Connection {
    let cfg = ConnectionConfig { ecn: true, nagle: false, initial_window: InitialWindow::Iw10, congestion_algorithm: CongestionAlgorithm::Cubic, sack, rack, prr: true, ..config(32_000, 1000) };
    let (mut a, _) = pair(cfg, iss); a.write(&vec![1; bytes]).unwrap(); for _ in 0..bytes.div_ceil(1000) { packet(&mut a, 40); } a
}
fn eack(a: &mut Connection, now: u64, edge: Seq, ece: bool, blocks: &[(u32, u32)]) { let n = a.receive.next(); inject_sack(a, now, n, edge, ACK | if ece { ECE } else { 0 }, 32_000, &[], blocks); }
fn eack_nxt(a: &mut Connection, now: u64, ece: bool) { let nxt = a.snd_nxt; eack(a, now, nxt, ece, &[]); }
fn emit_meta(a: &mut Connection, now: u64) -> (Header, usize) { let r = packet(a, now); let s = wire::parse(ip(a.tuple()), &r).unwrap(); (s.header, s.payload.len()) }
fn profile() -> ConnectionConfig { ConnectionConfig { coalesce_read_window_updates: false, ..upstream_config() } }
fn out(a: &mut Connection, now: u64) -> Vec<(u64, u32, usize)> { drain_wire(a, now, 65535, 32).into_iter().map(|(s, n, _)| (now, s, n)).collect() }
fn drain_d(a: &mut Connection, now: u64) -> Vec<(u32, usize, bool)> { drain_wire(a, now, 2048, 64).into_iter().filter(|&(_, n, _)| n != 0).collect() }
fn advance(a: &mut Connection, now: u64) -> Vec<(u64, u32, usize)> {
    let mut sent = Vec::new();
    for _ in 0..1024 { let Some(d) = a.next_deadline().filter(|&d| d <= now) else { break }; assert!(d >= a.now); a.timeout(d).unwrap(); sent.extend(out(a, d)); assert!(a.next_deadline().is_none_or(|n| n > d)); }
    sent.extend(out(a, now)); sent
}
fn syn_bytes(flags: u8, options: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 64];
    let n = wire::encode(ip(reverse(tuple())), Header { source_port: tuple().remote.port(), destination_port: tuple().local.port(), sequence: 0, acknowledgment: 0, flags, ae: false, window: 32792, urgent_pointer: 0 }, options, &[], &mut b).unwrap();
    b.truncate(n); b
}
fn p_open(cfg: ConnectionConfig, iss: u32, syn_at: u64, ack_at: u64, mss: u16, sack: bool, ws: u8, ack_wnd: u16) -> Connection {
    let mut opts = vec![2, 4]; opts.extend_from_slice(&mss.to_be_bytes()); if sack { opts.extend_from_slice(&[4, 2, 1, 1]); } opts.extend_from_slice(&[1, 3, 3, ws]);
    let raw = syn_bytes(SYN, &opts); let mut a = Connection::passive(tuple(), cfg, iss, syn_at, &wire::parse(ip(reverse(tuple())), &raw).unwrap()).unwrap();
    out(&mut a, syn_at); inject(&mut a, ack_at, Seq(1), Seq(iss.wrapping_add(1)), ACK, ack_wnd, &[]);
    assert_eq!((a.state(), a.mss, a.timestamps, a.sack_send), (State::Established, usize::from(mss), false, sack)); a
}
fn g_ack(a: &mut Connection, now: u64, cum: u32, sacks: &[(u32, u32)]) -> Vec<(u32, usize, bool)> {
    let mut ready = Vec::new();
    for _ in 0..64 { let Some(d) = a.next_deadline().filter(|&d| d <= now) else { break }; a.timeout(d).unwrap(); ready.extend(drain_d(a, d)); }
    inject_sack(a, now, Seq(1), Seq(cum), ACK, if a.mss == 1460 { 257 } else { 320 }, &[], sacks); ready.extend(drain_d(a, now)); ready
}
fn pending_rollback(a: &mut Connection, base_mss: u32) -> u64 {
    let hdr = u32::from(a.ip_header_len) + 20; let mtu = a.mss as u32 + hdr;
    let mut p = crate::pmtud::Pmtud::new(crate::PmtudConfig::new(mtu), mtu, true, 600_000_000).unwrap();
    p.info.current_mtu = base_mss + hdr; let start = Seq(a.snd_una.0.wrapping_sub(a.mss as u32));
    p.start_probe(start, a.mss as u32, 0, mtu); p.sent(start, a.snd_una, mtu, 20, false); p.ack(a.snd_una, 40, 1000, a.rto());
    p.sent(a.snd_una, a.snd_nxt, mtu, 20, false); p.sent(a.snd_una, a.snd_nxt, mtu, 20, true); a.pmtud = Some(p); 40 + 2 * a.rto()
}
fn timer_sender(scale: u64, iss: u32) -> Connection {
    let cfg = ConnectionConfig { sack: true, rack: true, prr: true, initial_window: InitialWindow::Iw10, timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() }, ..config(65_536, 1000) };
    let mut a = Connection::active(tuple(), cfg.clone(), iss, 0).unwrap(); let syn_raw = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &wire::parse(ip(tuple()), &syn_raw).unwrap()).unwrap();
    deliver(&mut b, &mut a, 100_000 * scale); deliver(&mut a, &mut b, 100_000 * scale); a.write(&[0x55; 10_000]).unwrap();
    for _ in 0..10 { packet(&mut a, 100_000 * scale); } rack_sack(&mut a, 200_000 * scale, 0, &[(7000, 8000)]); assert_eq!(a.next_deadline(), Some(225_000 * scale));
    a.timeout(225_000 * scale - 1).unwrap(); assert!(a.prr.is_none()); a.timeout(225_000 * scale).unwrap();
    assert_eq!((a.rack.counts().lost, a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.rack.pipe(), a.congestion.cwnd(), a.congestion.recovery_target()), (7, (9, 0, 0), 1, 2000, 3000, 5000)); a
}
fn established_ca(iss: u32) -> (Connection, u64) {
    let mut a = p_open(ConnectionConfig { send_capacity: 500_000, coalesce_read_window_updates: true, output_group_flush: true, tlp: false, ..profile() }, iss, 0, 100_000, 1000, true, 10, 514);
    let base = Seq(iss).wrapping_add(1); a.write(&vec![7; 400_000]).unwrap(); out(&mut a, 100_000); let mut now = 100_000;
    for step in 1..=200 { now += 100_000; advance(&mut a, now - 1); inject(&mut a, now, Seq(1), base.wrapping_add(step * 2000), ACK, 514, &[]); assert!(!a.congestion.in_recovery() && a.prr.is_none()); out(&mut a, now); }
    assert!(a.flight() == 0 && a.congestion.startup_state().is_none() && a.congestion.cwnd() > a.congestion.ssthresh() && a.congestion.ssthresh() > a.restart_window()); (a, now)
}
fn local_sender() -> Connection {
    let mut cfg = upstream_config(); (cfg.abort_with_ack, cfg.output_group_flush) = (true, true);
    let mut a = p_open(cfg, 0, 0, 20_000, 1000, true, 7, 320); a.write(&[7; 10_000]).unwrap(); out(&mut a, 20_000);
    for blocks in [&[(9001, 10001)][..], &[(3001, 4001), (9001, 10001)][..]] { inject_sack(&mut a, 40_000, Seq(1), Seq(1), ACK, 320, &[], blocks); assert!(out(&mut a, 40_000).is_empty()); }
    inject(&mut a, 40_000, Seq(1), Seq(10001), ACK, 320, &[]);
    assert!((a.rack.counts().sacked, a.transport_info().reordering_events, a.transport_info().min_rtt_us) == (0, 2, Some(20_000)) && advance(&mut a, 60_000).is_empty());
    a.write(&[8; 2000]).unwrap(); out(&mut a, 65_000); inject_sack(&mut a, 85_000, Seq(1), Seq(10001), ACK, 320, &[], &[(11001, 12001)]);
    let d = a.next_deadline().unwrap(); assert!(d > 85_000 && d <= 105_000); a.timeout(d).unwrap();
    assert!(a.congestion.in_recovery() && a.rack.counts().lost == 1 && a.rack.counts().retransmitted == 0); a
}
fn no_tx(a: &mut Connection, now: u64) { assert_eq!(a.transmit(now, &mut [0; 1500]), Ok(None)); }

#[test]
fn ecn_prr_mss_repair_waits_for_credit_with_and_without_sack() {
    assert_eq!(core::mem::size_of::<Prr>(), 32);
    for sack in [false, true] {
        let mut a = ecn_sender(sack, false, 0, 10_000);
        let base = a.snd_una;
        a.write(&[2; 8000]).unwrap();
        for i in 1..=3 {
            eack(&mut a, 50 + i, base.wrapping_add(i as u32 * 1000), i == 1, &[]);
            assert_eq!(drain_d(&mut a, 50 + i).len(), 1);
        }
        a.lower_mss(900).unwrap();
        // A duplicate or a new SACK delivers one packet. Credit is ceil(4 * 7 / 10) - 3 = 0.
        let blocks = [(s_u(base, 4000), s_u(base, 5000))];
        eack(&mut a, 60, base.wrapping_add(3000), false, if sack { &blocks } else { &[] });
        assert!(a.retx_pending && a.congestion.ecn_prr_end().is_some() && !a.congestion.in_recovery());
        assert_eq!(a.prr.unwrap().counters(), (10, 4, 3));
        no_tx(&mut a, 60);
    }
}

#[test]
fn ecn_echo_in_loss_recovery_allows_new_data_when_prr_finishes() {
    for sack in [true, false] {
        let mut a = ecn_sender(sack, false, 0, 4000);
        let (base, end) = (a.snd_una, a.snd_nxt);
        // The first segment is missing. Each of the next three draws a duplicate ACK.
        for i in 2..=4 {
            let blocks = [(s_u(base, 1000), s_u(base, i * 1000))];
            eack(&mut a, 50, base, false, if sack { &blocks } else { &[] });
        }
        assert_eq!(a.sack_recovery.is_some(), sack);
        assert_eq!(prr_packet(&mut a, 50), (base.0, 1000));
        a.write(&[2; 1000]).unwrap();
        no_tx(&mut a, 50);
        assert!(a.congestion.in_recovery() && a.congestion.recovery_target() > 1000);
        assert_eq!((a.congestion.cwnd(), a.prr.unwrap().credit()), (1000, 0));

        eack(&mut a, 60, end, true, &[]);
        assert!(a.prr.is_none() && a.flight() == 0);
        assert_eq!(out(&mut a, 60), [(60, end.0, 1000)], "sack={sack}");
    }
}

#[test]
fn ecn_echo_in_loss_recovery_waits_one_rto_at_a_one_segment_target() {
    let cfg = ConnectionConfig {
        ecn: true, prr: true, pmtud: Some(crate::PmtudConfig::new(1500)), ..config(32_000, 1000)
    };
    let (mut a, _) = pair(cfg, 0);
    a.set_user_mss(Some(500)).unwrap();
    send_n(&mut a, 40, 1, 2000, 4);
    let (base, end) = (a.snd_una, a.snd_nxt);
    for _ in 0..3 { eack(&mut a, 50, base, false, &[]); }
    assert_eq!(prr_packet(&mut a, 50), (base.0, 500));
    // Raising the path MSS preserves the byte target. Two old segments now fit in one.
    a.set_user_mss(None).unwrap();
    assert!(a.congestion.in_recovery() && a.prr.is_some());
    assert_eq!((a.congestion.recovery_target(), a.mss), (1000, 1000));
    a.write(&[2; 1000]).unwrap();
    eack(&mut a, 60, end, true, &[]);
    let due = 60 + a.rto();
    assert_eq!(a.ecn_pause, Some(due));
    no_tx(&mut a, due - 1);
    a.timeout(due).unwrap();
    assert_eq!(out(&mut a, due), [(due, end.0, 1000)]);
}

//= https://www.rfc-editor.org/rfc/rfc9438#section-4.6
//= type=test
//= reason=Real short-flight and receiver-limited ACKs do not grow the next ECN basis; an enlarged validated window is reduced by actual idle restart before its next ECN response. Complements Cubic clock/limited-end tests.
//# Implementations
//# that use _cwnd_ MUST use other measures to prevent _cwnd_ from
//# growing when the volume of bytes in flight is smaller than
//# _cwnd_.

//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//# After the source TCP reduces its congestion window in response to a CE packet, incoming acknowledgments that continue to arrive can "clock out" outgoing packets as allowed by the reduced congestion window.
#[test]
fn cubic_ecn_prr_lifecycle_limits_loss_exit_pacing_and_pmtu() {
    for (sack, rack, iss) in [(false, false, 0), (true, false, u32::MAX - 1999), (true, true, 0), (true, true, u32::MAX - 1999)] {
        let mut a = ecn_sender(sack, rack, iss, 4000); let (base, end) = (a.snd_una, a.snd_nxt); eack(&mut a, 50, base.wrapping_add(1000), true, &[]);
        assert_eq!((a.congestion.ssthresh(), a.congestion.unsuppressed_cwnd(), a.congestion.cwnd(), a.congestion.ecn_prr_end(), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (7000, 7000, 5000, Some(end), (4, 1, 0), 2));
        a.write(&[2; 8000]).unwrap(); assert!(a.transmit(51, &mut [0; 20]) == Err(Error::OutputTooSmall) && a.prr.unwrap().credit() == 2);
        for i in 0..2 { let (h, len) = emit_meta(&mut a, 52); assert_eq!((h.sequence, len, h.flags & CWR != 0), (end.wrapping_add(i * 1000).0, 1000, i == 0)); }
        assert!(a.prr.unwrap().counters() == (4, 1, 2) && a.congestion.ecn_prr_end() == Some(end)); no_tx(&mut a, 52);
        eack(&mut a, 60, base.wrapping_add(2000), true, &[]); assert_eq!((a.congestion.unsuppressed_cwnd(), a.prr.unwrap().counters(), a.congestion.cwnd()), (7000, (4, 2, 2), 6000));
        eack(&mut a, 70, base.wrapping_add(3000), false, &[]); assert_eq!((a.congestion.unsuppressed_cwnd(), a.prr.unwrap().counters()), (7000, (4, 3, 2)));
        eack(&mut a, 80, end, true, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == 7000);
        for _ in 0..5 { packet(&mut a, 81); } assert_eq!(a.data_flight(), 7000); no_tx(&mut a, 81);
        eack(&mut a, 90, end.wrapping_add(1000), true, &[]); assert_eq!((a.congestion.ssthresh(), a.congestion.unsuppressed_cwnd()), (4900, 4900));
    }
    for (rack, iss) in [(false, 0), (true, u32::MAX - 1999)] {
        let mut a = ecn_sender(true, rack, iss, 4000); let (base, end) = (a.snd_una, a.snd_nxt);
        eack(&mut a, 50, base, false, &[(base.wrapping_add(3000).0, end.0)]); assert!(a.prr.is_none());
        eack(&mut a, 51, base.wrapping_add(1000), true, &[(base.wrapping_add(2000).0, end.0)]);
        let (before, cr) = (a.prr.unwrap().counters(), a.prr.unwrap().credit()); assert_eq!(before, (3, 2, 0));
        eack(&mut a, 52, base.wrapping_add(1000), true, &[(base.wrapping_add(2000).0, end.0)]); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), (before, cr));
        eack(&mut a, 53, base.wrapping_add(3000), false, &[]); assert_eq!(a.prr.unwrap().counters(), (3, 3, 0));
        eack(&mut a, 54, end, true, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == a.congestion.ssthresh());
    }
    for sack in [false, true] {
        let mut a = ecn_sender(sack, false, 0, 8000); let base = a.snd_una; eack(&mut a, 50, base.wrapping_add(1000), true, &[]);
        let b = [(base.wrapping_add(4000).0, base.wrapping_add(8000).0)]; for _ in 0..3 { eack(&mut a, 60, base.wrapping_add(1000), true, if sack { &b } else { &[] }); }
        assert!(a.congestion.in_recovery() && a.congestion.ecn_prr_end().is_none() && a.congestion.ssthresh() == 7000);
        let (h, _) = emit_meta(&mut a, 61); assert!(h.sequence == base.wrapping_add(1000).0 && h.flags & CWR == 0 && a.ecn_cwr_pending);
        let prev = a.prr.unwrap().counters().0; eack(&mut a, 62, base.wrapping_add(2000), true, &[]); assert_eq!((a.congestion.ssthresh(), a.prr.unwrap().counters().0), (7000, prev));
    }
    let inc = ip(reverse(tuple())); let syn = syn_bytes(SYN | ECE | CWR, &[2, 4, 3, 232, 1, 1, 4, 2, 1, 3, 3, 7]);
    let mut a = Connection::passive(tuple(), ConnectionConfig { ecn: true, ..upstream_config() }, 0, 100_000, &wire::parse(inc, &syn).unwrap()).unwrap();
    let sa_raw = packet(&mut a, 100_000); let sa = wire::parse(ip(tuple()), &sa_raw).unwrap();
    assert_eq!((sa.header.flags, sa.options.mss, sa.options.window_scale, sa.options.sack_permitted), (SYN | ACK | ECE, Some(1460), Some(8), true));
    let mut raw = [0; 40]; let n = wire::encode(inc, Header { source_port: tuple().remote.port(), destination_port: tuple().local.port(), sequence: 1, acknowledgment: 1, flags: ACK, ae: false, window: 320, urgent_pointer: 0 }, &[], &[], &mut raw).unwrap();
    a.input_with_traffic_class(200_000, 1, &wire::parse(inc, &raw[..n]).unwrap()).unwrap();
    assert!(a.state() == State::Established && a.ecn_send() && a.ecn_feedback() && a.mss == 1000 && a.ack_ato == 40_000);
    a.write(&[1; 4000]).unwrap(); for _ in 0..4 { packet(&mut a, 200_000); } inject(&mut a, 300_000, Seq(1), Seq(1001), ACK | ECE, 320, &[]);
    assert_eq!((a.prr.unwrap().credit(), a.transport_info().cwnd, a.transport_info_at(305_000).ecn_response), (2, 5000, true));
    let mut unsafe_eq = Prr::new(4); unsafe_eq.acknowledge(1, 3, 7, false); assert_eq!(unsafe_eq.credit(), 1);

    for bytes in [1, 500, 1000] { let mut a = ecn_sender(true, true, u32::MAX - 200, bytes); eack_nxt(&mut a, 50, true); assert!(a.prr.is_none() && a.ecn_cwr_pending && a.congestion.cwnd() == 7000 && a.congestion.ssthresh() == 7000); }
    for fin in [false, true] {
        let mut a = ecn_sender(true, true, 0, 4000); let base = a.snd_una; if fin { a.shutdown().unwrap(); packet(&mut a, 41); } let end = a.snd_nxt;
        eack(&mut a, 50, base.wrapping_add(1000), true, &[]); assert_eq!(a.congestion.ecn_prr_end(), Some(end));
        if fin { eack(&mut a, 60, base.wrapping_add(4000), true, &[]); assert_eq!(a.prr.unwrap().counters(), (4, 4, 0)); eack(&mut a, 70, end, true, &[]); assert!(a.prr.is_none() && a.state() == State::FinWait2 && a.congestion.cwnd() == a.congestion.ssthresh()); }
        else { let th = a.congestion.ssthresh(); a.timeout(a.rto_deadline.unwrap()).unwrap(); assert!(a.prr.is_none() && a.congestion.ecn_prr_end().is_none() && a.congestion.cwnd() == 1000 && a.congestion.ssthresh() == th); }
    }
    let mut a = ecn_sender(true, true, 0, 4000); let (edge, next) = (a.snd_una.wrapping_add(1000), a.receive.next());
    eack(&mut a, 50, edge, true, &[]); inject(&mut a, 60, next, edge, ACK, 0, &[]); assert!(a.prr.is_none() && a.congestion.ecn_prr_end().is_none() && a.congestion.cwnd() == 7000);

    let mut a = ecn_sender(true, true, 0, 8000); let base = a.snd_una; eack(&mut a, 100_000, base.wrapping_add(1000), true, &[]);
    let end = a.congestion.ecn_prr_end(); eack(&mut a, 100_001, base.wrapping_add(1000), true, &[(base.wrapping_add(7000).0, base.wrapping_add(8000).0)]);
    let d = a.rack.deadline.unwrap(); assert_eq!(a.congestion.ecn_prr_end(), end); a.timeout(d).unwrap();
    assert!(a.sack_recovery.is_some() && a.congestion.ecn_prr_end().is_none() && a.prr.unwrap().counters() == (6, 0, 0) && a.prr.unwrap().credit() == 0); no_tx(&mut a, d);

    for active in [false, true] {
        let mut a = ecn_sender(true, true, 0, 4000); let base = a.snd_una; if active { eack(&mut a, 50, base.wrapping_add(1000), true, &[]); }
        a.scoreboard = Scoreboard::with_capacity(1).unwrap();
        eack(&mut a, 60, base.wrapping_add(1000), true, &[(base.wrapping_add(2000).0, base.wrapping_add(2001).0), (base.wrapping_add(3000).0, base.wrapping_add(3001).0)]);
        assert!(a.sack_fallback.is_some() && a.prr.is_none() && a.congestion.ecn_prr_end().is_none() && a.congestion.cwnd() == 7000);
    }
    for mode in 0..3 {
        let mut a = ecn_sender(true, true, 0, if mode == 0 { 1000 } else { 10_000 });
        // A flight as large as cwnd grows it, even if the ACK announces less than cwnd (mode 1).
        let (n, nxt) = (a.receive.next(), a.snd_nxt); inject(&mut a, 100_000, n, nxt, ACK, if mode == 1 { 1000 } else { 32_000 }, &[]);
        assert_eq!(a.congestion.cwnd() > 10_000, mode != 0);
        a.write(&[2; 1000]).unwrap(); let idle = 100_000 + a.rto(); packet(&mut a, idle); assert_eq!(a.congestion.cwnd(), 10_000); eack_nxt(&mut a, idle + 100, true); assert_eq!(a.congestion.cwnd(), 7000);
    }
    for (sack, rb) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut a = ecn_sender(sack, false, 0, 10_000); let base = a.snd_una; eack(&mut a, 50, base.wrapping_add(1000), false, &[]);
        let (end, blks) = (a.snd_nxt, [(base.wrapping_add(7000).0, a.snd_nxt.0)]); for _ in 0..3 { eack(&mut a, 60, base.wrapping_add(1000), false, if sack { &blks } else { &[] }); }
        let lt = a.congestion.ssthresh(); a.write(&[2; 5000]).unwrap(); packet(&mut a, 61); eack(&mut a, 70, base.wrapping_add(7000), false, &[]);
        for _ in 0..3 { packet(&mut a, 71); } let now = if rb { pending_rollback(&mut a, 500) } else { 80 };
        eack(&mut a, now, end.wrapping_add(1000), true, &[]); let tgt = (lt * 7 / 10) / if rb { 2 } else { 1 };
        assert!(!a.congestion.in_recovery() && a.congestion.ecn_prr_end().is_some() && (a.congestion.ssthresh(), a.congestion.unsuppressed_cwnd(), a.prr.unwrap().counters().1) == (tgt, tgt, if sack { 1 } else { 4 }));
        eack_nxt(&mut a, now + 1, true); assert!(a.prr.is_none() && a.congestion.cwnd() == tgt);
    }
    for rb in [false, true] {
        let mut a = ecn_sender(true, false, 0, 4000); let base = a.snd_una; eack(&mut a, 50, base.wrapping_add(1000), false, &[]);
        for del in [3333, 3666, 4000] { eack(&mut a, 60, base.wrapping_add(1000), false, &[(base.wrapping_add(3000).0, base.wrapping_add(del).0)]); }
        a.write(&[2; 2000]).unwrap(); packet(&mut a, 61); eack(&mut a, 70, base.wrapping_add(3000), false, &[]);
        for _ in 0..2 { packet(&mut a, 71); } let now = if rb { pending_rollback(&mut a, 500) } else { 80 }; eack(&mut a, now, base.wrapping_add(5000), true, &[]);
        assert!(!a.congestion.in_recovery() && a.prr.is_none() && a.congestion.ecn_prr_end().is_none() && (a.congestion.cwnd(), a.congestion.ssthresh()) == if rb { (735, 1000) } else { (1470, 2000) });
    }
    let (mut a, mut bytes) = (ecn_sender(true, true, 0, 4000), [0; 1500]); let base = a.snd_una; eack(&mut a, 100_000, base.wrapping_add(1000), true, &[]);
    a.config.prr_pacing = true; a.write(&[2; 4000]).unwrap(); let n = a.transmit_selected(100_001, &mut bytes, true).unwrap().unwrap();
    let seg = wire::parse(ip(a.tuple()), &bytes[..n]).unwrap(); assert_eq!((seg.header.sequence, seg.payload.len(), a.prr.unwrap().counters()), (base.wrapping_add(4000).0, 1000, (4, 1, 1)));
    let mut dep = a.last_departure.unwrap(); a.accept_reserved_output(100_002, &mut dep, 0, 500, false).unwrap(); a.accept_reserved_output(100_003, &mut dep, 500, 500, true).unwrap();
    let due = a.pacing_deadline.unwrap(); assert_eq!(a.prr.unwrap().counters(), (4, 1, 1)); no_tx(&mut a, due - 1); packet(&mut a, due); a.lower_mss(500).unwrap();
    assert_eq!((a.prr.unwrap().counters(), a.congestion.unsuppressed_cwnd(), a.congestion.cwnd(), a.congestion.ssthresh()), ((4, 1, 2), 3500, 2500, 3500));
    eack(&mut a, due + 1, base.wrapping_add(4000), true, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == 3500);

    let (mut a, mut now) = (ecn_sender(true, true, 0, 1000), 50);
    while a.congestion.unsuppressed_cwnd() > 1000 { eack_nxt(&mut a, now, true); a.write(&[2; 1000]).unwrap(); packet(&mut a, now + 10); now += 20; }
    let base = a.snd_una; eack(&mut a, now, base.wrapping_add(500), true, &[]); let pause = a.ecn_pause.unwrap();
    assert_eq!((a.congestion.ssthresh(), a.congestion.cwnd(), a.prr.is_none()), (2000, 1000, true)); a.write(&[3; 1000]).unwrap(); no_tx(&mut a, now);
    eack(&mut a, now + 1, base.wrapping_add(1000), true, &[]); eack(&mut a, now + 2, base.wrapping_add(1000), true, &[]);
    assert!(a.congestion.cwnd() == 1000 && a.ecn_pause == Some(pause)); no_tx(&mut a, pause - 1); a.timeout(pause).unwrap(); assert_eq!(emit_meta(&mut a, pause).1, 1000);

    let mut a = ecn_sender(true, true, u32::MAX - 2000, 4000); let (base, next) = (a.snd_una, a.receive.next());
    inject(&mut a, 45, next, base, ACK | FIN, 32_000, &[]); a.shutdown().unwrap(); packet(&mut a, 46); assert_eq!(a.state(), State::LastAck);
    eack(&mut a, 50, base.wrapping_add(1000), true, &[]); assert!(a.prr.is_some()); eack_nxt(&mut a, 60, true); assert!(a.state() == State::Closed && a.prr.is_none());

    for ending in [false, true] {
        let mut a = ecn_sender(true, false, 0, 4000); let (base, end, now) = (a.snd_una, a.snd_nxt, pending_rollback(&mut a, 500));
        eack(&mut a, now, if ending { end } else { base.wrapping_add(1000) }, true, &[]); assert_eq!((a.mss, a.path_mtu_info().unwrap().current_mtu, a.congestion.ssthresh()), (500, 540, 3500));
        if !ending {
            assert_eq!((a.congestion.cwnd(), a.prr.unwrap().counters(), a.prr.unwrap().credit()), (2500, (4, 1, 0), 2)); a.write(&[2; 2000]).unwrap();
            for i in 0..2 { let (h, len) = emit_meta(&mut a, now + 1); assert_eq!((h.sequence, len, h.flags & CWR != 0), (end.wrapping_add(i * 500).0, 500, i == 0)); }
            eack(&mut a, now + 2, end, true, &[]);
        }
        assert!(a.prr.is_none() && a.congestion.cwnd() == 3500);
    }
    for (basis, ending) in [(1000, false), (2000, true)] {
        let mut a = ecn_sender(true, false, 0, 1000); a.congestion.prr_window(basis); let (base, end, now) = (a.snd_una, a.snd_nxt, pending_rollback(&mut a, 500));
        eack(&mut a, now, if ending { end } else { base.wrapping_add(500) }, true, &[]); let t = (basis * 7 / 10).max(1000) / 2;
        assert!(a.mss == 500 && a.congestion.cwnd() == t && a.congestion.ssthresh() == 1000 && a.prr.is_none());
        if !ending { eack(&mut a, now + 1, end, true, &[]); assert_eq!(a.congestion.cwnd(), t); }
    }
    let mut a = ecn_sender(true, false, 0, 1000); a.set_path_mss(500); a.congestion.prr_window(2000);
    let mut p = crate::pmtud::Pmtud::new(crate::PmtudConfig::new(1040), 1040, true, 600_000_000).unwrap(); p.info.current_mtu = 540; a.pmtud = Some(p);
    let mid = a.snd_una.wrapping_add(250); eack(&mut a, 50, mid, true, &[]); a.set_path_mss(1000); assert!(a.prr.is_some() && a.congestion.unsuppressed_cwnd() == 1400);
    a.set_path_mss(500); assert!(a.prr.is_none() && a.congestion.cwnd() == 700 && a.congestion.ssthresh() == 1000); eack_nxt(&mut a, 60, true); assert_eq!(a.congestion.cwnd(), 700);
    for basis in [1000, 6000] {
        let mut a = ecn_sender(true, false, 0, 1000); a.set_path_mss(500); a.congestion.prr_window(basis);
        let mut p = crate::pmtud::Pmtud::new(crate::PmtudConfig::new(1040), 1040, true, 600_000_000).unwrap();
        p.info.current_mtu = 540; p.start_probe(a.snd_una, 1000, 0, 1040); p.sent(a.snd_una, a.snd_nxt, 1040, 20, false); a.pmtud = Some(p);
        eack_nxt(&mut a, 50, true); assert!(a.mss == 1000 && a.congestion.cwnd() == basis * 7 / 10 && a.congestion.ssthresh() == (basis * 7 / 10).max(1000) && a.prr.is_none());
    }
    let mut a = ecn_sender(true, false, 0, 2000); a.congestion.prr_window(3000); let base = a.snd_una; eack(&mut a, 50, base.wrapping_add(1000), true, &[]);
    assert!(a.prr.is_some()); a.write(&[2; 1000]).unwrap(); packet(&mut a, 51); eack(&mut a, 60, base.wrapping_add(2500), true, &[]);
    assert!(a.congestion.cwnd() == 1470 && a.congestion.ssthresh() == 2000 && a.prr.is_none()); eack_nxt(&mut a, 61, true); assert_eq!(a.congestion.cwnd(), 1470);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9438#section-4.10
//= type=test
//= reason=Real400k stream finishes HyStart without synthetic cwnd. After idle beyond RTO a10k restart window below retained threshold grows to11k on a2k ACK, in scalar/reserved output and wrap. Failed encode and cancelled reservation cannot commit the transition.
//# When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow
//# start algorithm.
//= https://www.rfc-editor.org/rfc/rfc9406#section-4.3
//= type=test
//= reason=Completed initial startup stays completed across idle: growth uses standard one-MSS-per-ACK SS and no new HyStart engine. Non-idle control retains ordinary CA growth.
//# An implementation SHOULD use HyStart++ only for the initial slow
//# start (when the ssthresh is at its initial value of arbitrarily high
//# per [RFC5681]) and fall back to using standard slow start for the
//# remainder of the connection lifetime.
fn limited_transmit_timer_repair_heuristics_idle_restart_and_local_rack() {
    let base_cfg = || ConnectionConfig { ecn: false, ..upstream_config() };
    for (sack, hs, queued, dup) in [(false, false, 10000, 2u32), (false, true, 15000, 2), (true, false, 15000, 1), (true, true, 15000, 2), (true, true, 10000, 0)] {
        let mut a = p_open(ConnectionConfig { cubic_hystart: hs, ..base_cfg() }, 0, 100_000, 200_000, 1000, sack, 7, 320);
        a.write(&vec![0x55; queued]).unwrap(); assert_eq!((drain_d(&mut a, 200_000).len(), a.congestion.cwnd()), (10, 10000));
        for i in 0..dup { let s = [(1001, 2001 + i * 1000)]; assert_eq!((g_ack(&mut a, 310_000 + u64::from(i) * 10_000, 1, if sack { &s } else { &[] }).len(), a.congestion.cwnd(), a.snd_una), (usize::from(queued > 10000), 10000, Seq(1))); }
        let (lim, sent) = (a.limited_sent, g_ack(&mut a, 330_000, 3001, &[]));
        assert_eq!((a.snd_una, a.send.len(), a.congestion.cwnd()), (Seq(3001), queued - 3000, if hs { 13000 - dup * 1000 } else { 11000 }));
        if queued == 15000 && dup == 2 { assert_eq!((lim, sent, g_ack(&mut a, 350_000, 5001, &[])), (2000, vec![(12001, 1000, false), (13001, 1000, true)], vec![(14001, 1000, true)])); }
    }
    let mut a = p_open(base_cfg(), 0, 100_000, 200_000, 1000, true, 7, 320); a.write(&vec![0x55; 15000]).unwrap(); drain_d(&mut a, 200_000);
    assert!(g_ack(&mut a, 310_000, 1, &[(1001, 2001)]) == [(10001, 1000, false)] && g_ack(&mut a, 320_000, 1, &[(1001, 2001)]).is_empty() && a.limited_sent == 1000);
    assert_eq!((g_ack(&mut a, 330_000, 3001, &[]).iter().map(|p| p.1).sum::<usize>(), a.congestion.cwnd(), a.snd_nxt), (4000, 12000, Seq(15001)));

    for sack in [false, true] {
        let mut a = p_open(base_cfg(), u32::MAX - 499, 100_000, 200_000, 1000, sack, 7, 320); let base = a.snd_una; a.write(&vec![0x55; 15000]).unwrap(); drain_d(&mut a, 200_000);
        for i in 0..2u32 { let b = [(base.wrapping_add(1000).0, base.wrapping_add(2000 + i * 1000).0)]; assert_eq!(g_ack(&mut a, 310_000 + u64::from(i) * 10_000, base.0, if sack { &b } else { &[] }), [(base.wrapping_add(10000 + i * 1000).0, 1000, false)]); }
        assert_eq!((a.growth_dupack_bytes, g_ack(&mut a, 330_000, base.wrapping_add(3000).0, &[]), a.congestion.cwnd(), a.growth_dupack_bytes),
            (if sack { 0 } else { 2000 }, vec![(base.wrapping_add(12000).0, 1000, false), (base.wrapping_add(13000).0, 1000, true)], 11000, 0));
    }
    for step in [3000u32, 1] {
        let mut a = p_open(base_cfg(), 0, 100_000, 200_000, 1000, false, 7, 320); a.write(&vec![0x55; 10000]).unwrap(); drain_d(&mut a, 200_000);
        for t in [310_000, 320_000] { g_ack(&mut a, t, 1, &[]); }
        for bytes in (step..=3000).step_by(step as usize) { g_ack(&mut a, 330_000, 1 + bytes, &[]); assert_eq!((a.growth_dupack_bytes, a.congestion.cwnd()), (2000u32.saturating_sub(bytes), 10000 + bytes.saturating_sub(2000))); }
    }
    let mut a = p_open(ConnectionConfig { rack: false, prr: false, tlp: false, ..base_cfg() }, 0, 100_000, 200_000, 1000, true, 7, 320);
    a.write(&vec![0x55; 10000]).unwrap(); drain_d(&mut a, 200_000); g_ack(&mut a, 330_000, 9001, &[]); assert_eq!(a.congestion.cwnd(), 19000);
    a.write(&vec![0x66; 2000]).unwrap(); drain_d(&mut a, 330_000); assert_eq!(a.congestion.growth_prefix(Seq(9001), 3000), 1000);
    g_ack(&mut a, 340_000, 9001, &[(10001, 12001)]); g_ack(&mut a, 350_000, 12001, &[]); assert_eq!(a.congestion.cwnd(), 20000);

    let mut a = p_open(base_cfg(), 0, 100_000, 200_000, 1000, false, 7, 320); a.write(&vec![0x55; 10000]).unwrap(); drain_d(&mut a, 200_000);
    inject(&mut a, 310_000, Seq(1), Seq(1), ACK, 319, &[]); inject(&mut a, 320_000, Seq(1), Seq(1), ACK, 319, b"x"); assert_eq!(a.growth_dupack_bytes, 0);
    let next = a.receive.next(); inject(&mut a, 330_000, next, Seq(3001), ACK, 319, &[]); assert_eq!((a.congestion.cwnd(), a.acknowledged), (13000, 3000));

    for end in 0..3 {
        let mut a = p_open(base_cfg(), 0, 100_000, 200_000, 1000, false, 7, 320); a.write(&vec![0x55; 15000]).unwrap(); drain_d(&mut a, 200_000);
        g_ack(&mut a, 310_000, 1, &[]); g_ack(&mut a, 320_000, 1, &[]);
        match end { 0 => for _ in 0..8 { let d = a.next_deadline().unwrap(); a.timeout(d).unwrap(); drain_d(&mut a, d); if a.consecutive_timeouts != 0 { break; } } 1 => { g_ack(&mut a, 330_000, 1, &[]); assert!(a.prr.is_some()); } _ => a.terminal(CloseReason::Reset) }
        assert_eq!(a.growth_dupack_bytes, 0);
    }
    let mut a = p_open(base_cfg(), 0, 100_000, 200_000, 1460, false, 7, 257); a.write(&vec![0x55; 5840]).unwrap(); drain_d(&mut a, 200_000);
    for _ in 0..2 { g_ack(&mut a, 300_000, 1, &[]); } inject(&mut a, 300_000, Seq(1), Seq(1), ACK, 257, &[]);
    assert_eq!((a.prr.unwrap().counters(), a.congestion.recovery_target(), a.prr.unwrap().non_sack_pipe(a.prr_in_flight()), a.prr.unwrap().credit(), drain_d(&mut a, 300_000)), ((4, 1, 0), 10220, 0, 1, vec![(1, 1460, false)]));
    assert!(g_ack(&mut a, 400_000, 5841, &[]).is_empty() && a.prr.is_none() && a.congestion.cwnd() == 10220);

    for (case, sack, shift) in [("fr-4pkt", false, false), ("fr-4pkt-fack", true, false), ("sack-shift-7-3-4", true, true), ("sack-shift-7-5-6", true, true)] {
        let (syn_at, mss) = (if sack { 0 } else { 100_000 }, if sack { 1000 } else { 1460 });
        let (write_at, ack_at, wnd) = (syn_at + 100_000, syn_at + 200_000, if shift { 1024 } else if sack { 320 } else { 257 });
        let mut a = p_open(profile(), 0, syn_at, write_at, mss, sack, 7, wnd); a.write(&vec![0x55; if shift { 10000 } else if sack { 4000 } else { 5840 }]).unwrap(); out(&mut a, write_at);
        let (first, mut em) = (if shift { vec![(7001, 8001)] } else if sack { vec![(3001, 4001)] } else { vec![] }, Vec::new());
        for dup in 1..=if sack { 1 } else { 3 } {
            inject_sack(&mut a, ack_at, Seq(1), Seq(1), ACK, if shift { 257 } else { wnd }, &[], &first);
            let sent = out(&mut a, ack_at); if sack || dup < 3 { assert!(sent.is_empty()); } else { assert_eq!(sent, [(ack_at, 1, 1460)]); } em.extend(sent);
        }
        let mut evs: Vec<(u64, Vec<(u32, u32)>)> = [25_000, 27_000, 30_000, 40_000, 100_000, 200_000].into_iter().map(|d| (ack_at + d, vec![])).collect();
        if shift {
            let low3 = case.contains("7-3-4");
            let seq = if low3 { [vec![(3001, 4001), (7001, 8001)], vec![(3001, 5001), (7001, 8001)], vec![(3001, 5001), (7001, 9001)], vec![(3001, 5001), (7001, 10001)]] }
            else { [vec![(5001, 6001), (7001, 8001)], vec![(5001, 8001)], vec![(5001, 9001)], vec![(5001, 10001)]] };
            for (i, b) in seq.into_iter().enumerate() { evs.push((ack_at + 27_000 + if low3 { (i as u64 + 1) * 2000 } else { 0 }, b)); }
        }
        evs.sort_by_key(|e| e.0);
        for (now, blocks) in evs {
            em.extend(advance(&mut a, now));
            if sack && now == ack_at + 25_000 { assert_eq!((a.rack.counts().lost, a.prr.unwrap().counters(), a.prr.unwrap().credit()), (if shift { 7 } else { 3 }, (if shift { 9 } else { 3 }, 0, 1), 0)); }
            if !blocks.is_empty() { inject_sack(&mut a, now, Seq(1), Seq(1), ACK, 257, &[], &blocks); em.extend(out(&mut a, now)); }
        }
        assert_eq!(*em.iter().find(|(_, _, n)| *n != 0).unwrap(), (ack_at + if sack { 25_000 } else { 0 }, 1, a.mss));
    }
    for (scale, iss) in [(1, 0), (1000, u32::MAX - 4999)] {
        let (mut a, now) = (timer_sender(scale, iss), 225_000 * scale); assert_eq!(a.transmit(now, &mut [0; 20]), Err(Error::OutputTooSmall));
        a.snd_wnd = 0; no_tx(&mut a, now); a.snd_wnd = 65_535; strict_ack(&mut a, now + scale, 0, &[(7000, 8000)]); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((9, 0, 0), 1));
        a.send_ip_payload_limit = 270; let (h, len) = emit_meta(&mut a, now + scale); assert_eq!((h.sequence, len, a.prr.unwrap().counters(), a.prr.unwrap().credit()), (iss.wrapping_add(1), 250, (9, 0, 1), 0));
        a.write(&[0x66; 1000]).unwrap(); for i in 2..4 { a.timeout(now + i * scale).unwrap(); strict_ack(&mut a, now + i * scale, 0, &[(7000, 8000)]); no_tx(&mut a, now + i * scale); }
        strict_ack(&mut a, now + 5 * scale, 10_000, &[]); assert!(a.prr.is_none() && a.congestion.cwnd() == 5000);
        let mut a = timer_sender(scale, iss); a.terminal(CloseReason::Reset); assert!(a.prr.is_none());
        let mut a = timer_sender(scale, iss); a.timeout(a.rto_deadline.unwrap()).unwrap(); assert!(a.prr.is_none());
        let (mut a, mut bytes) = (timer_sender(scale, 0), [0; 1500]); assert_eq!(a.transmit_selected(now, &mut [0; 20], true), Err(Error::OutputTooSmall));
        a.transmit_selected(now, &mut bytes, true).unwrap().unwrap(); a.reject_reserved_output(); assert_eq!(a.prr.unwrap().counters(), (9, 0, 0));
        let mut d = a.last_departure.unwrap(); assert_eq!(a.accept_reserved_output(now - 1, &mut d, 0, 250, false), Err(Error::TimeWentBackwards));
        a.accept_reserved_output(now + scale, &mut d, 0, 250, false).unwrap(); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit()), ((9, 0, 1), 0));
        a.reject_reserved_output(); a.accept_reserved_output(now + 2 * scale, &mut d, 250, 750, true).unwrap();
        assert_eq!(a.prr.unwrap().counters(), (9, 0, 1)); no_tx(&mut a, now + 2 * scale);
    }
    let mut a = rack_flight(0); rack_sack(&mut a, 200_000, 0, &[(1000, 2000)]); a.timeout(225_000).unwrap();
    assert!(a.prr_in_flight() >= a.prr_target() && prr_packet(&mut a, 225_000) == (1, 1000)); no_tx(&mut a, 225_000);
    let mut a = timer_sender(1, 0); a.config.prr_pacing = true; a.pacing_deadline = Some(226_000); a.rare_timers.set(true);
    no_tx(&mut a, 225_000); assert_eq!(prr_packet(&mut a, 226_000), (1, 1000));
    a.rack.deadline = Some(227_000); a.loss_timer = Some((LossTimer::Rack, 227_000)); a.timeout(227_000).unwrap(); assert!(!a.start_sack_recovery() && a.prr.unwrap().credit() == 0);

    for iss in [0u32, u32::MAX] {
        for policy in [RecoveryAlgorithm::NewReno, RecoveryAlgorithm::Reno] {
            let mut a = p_open(ConnectionConfig { recovery_algorithm: policy, ..profile() }, iss, 100_000, 200_000, 1460, false, 7, 257);
            let base = Seq(iss).wrapping_add(1); a.write(&vec![0x55; 4 * 1460]).unwrap(); out(&mut a, 200_000);
            for dup in 1..=3 { inject(&mut a, 300_000, Seq(1), base, ACK, 257, &[]); if dup < 3 { assert!(!a.congestion.in_recovery() && out(&mut a, 300_000).is_empty()); } }
            assert!(a.congestion.in_fast_recovery() && a.prr.unwrap().counters() == (4, 1, 0) && out(&mut a, 300_000).into_iter().find(|p| p.2 != 0) == Some((300_000, base.0, 1460)) && a.prr.unwrap().credit() == 0);
        }
        let cfg = ConnectionConfig { sack: false, rack: false, tlp: false, prr: true, congestion_algorithm: CongestionAlgorithm::Cubic, initial_window: InitialWindow::Iw10, ..config(32_000, 1000) };
        let (a, b) = pair(cfg.clone(), iss);
        for mut a in [a, b] {
            let (base, seq, hist) = (a.snd_una, a.receive.next(), Some((a.iss, a.iss.wrapping_add(1)))); a.write(&[1; 4000]).unwrap(); out(&mut a, 40);
            for (edge, wnd) in [(base.wrapping_add(u32::MAX), 32_000), (a.snd_nxt.wrapping_add(1), 32_000), (base, 31_999), (base, 32_000)] { inject(&mut a, 50, seq, edge, ACK, wnd, &[]); assert!(a.congestion.ack_history() == hist && a.duplicate_acks == 0); out(&mut a, 50); }
            for _ in 0..3 { inject(&mut a, 60, seq, base, ACK, 32_000, &[]); } assert!(a.transmit(60, &mut [0; 20]) == Err(Error::OutputTooSmall) && out(&mut a, 60) == [(60, base.0, 1000)]);
            let bd = a.snd_nxt; inject(&mut a, 70, seq, bd, ACK, 32_000, &[]); a.write(&[2; 4000]).unwrap(); out(&mut a, 80);
            for _ in 0..3 { inject(&mut a, 90, seq, bd, ACK, 32_000, &[]); } assert!(!a.congestion.in_fast_recovery() && !a.retx_pending);
        }
        let (mut a, _) = pair(cfg.clone(), iss); let (base, seq) = (a.snd_una, a.receive.next()); a.write(&[1; 4000]).unwrap(); out(&mut a, 40);
        let (bd, d) = (a.snd_nxt, a.rto_deadline.unwrap()); a.timeout(d).unwrap(); out(&mut a, d); a.congestion.prr_window(10_000);
        for _ in 0..3 { inject(&mut a, d + 1, seq, base, ACK, 32_000, &[]); } assert!(!a.congestion.in_fast_recovery());
        inject(&mut a, d + 2, seq, bd, ACK, 32_000, &[]); a.write(&[2; 4000]).unwrap(); a.congestion.prr_window(10_000); out(&mut a, d + 3);
        for _ in 0..3 { inject(&mut a, d + 4, seq, bd, ACK, 32_000, &[]); } assert!(!a.congestion.in_fast_recovery());
        for passive in [false, true] {
            let mut a = if passive { let mut p = Connection::active(reverse(tuple()), cfg.clone(), 900, 0).unwrap(); let s = packet(&mut p, 0); Connection::passive(tuple(), cfg.clone(), iss, 0, &wire::parse(ip(reverse(tuple())), &s).unwrap()).unwrap() } else { Connection::active(tuple(), cfg.clone(), iss, 0).unwrap() };
            packet(&mut a, 0); let d = a.rto_deadline.unwrap(); a.timeout(d).unwrap(); packet(&mut a, d); let base = Seq(iss).wrapping_add(1);
            inject(&mut a, d + 1, Seq(if passive { 901 } else { 900 }), base, if passive { ACK } else { SYN | ACK }, 32_000, &[]);
            if !passive { packet(&mut a, d + 1); } a.write(&vec![1; 4 * a.mss]).unwrap(); out(&mut a, d + 2); let seq = a.receive.next();
            for _ in 0..3 { inject(&mut a, d + 3, seq, base, ACK, 32_000, &[]); } assert!(!a.congestion.in_fast_recovery() && out(&mut a, d + 3).is_empty());
        }
    }
    for with_old in [false, true] {
        let mut a = p_open(profile(), 0, 0, 10_000, 1000, true, 8, 320); a.write(&[0x55; 10_000]).unwrap(); out(&mut a, 10_000); let mut reps = Vec::new();
        for b in [&[(1001, 2001)][..], &[(1001, 3001)][..], &[(1001, 3001), (8001, 9001)][..]] { inject_sack(&mut a, 20_000, Seq(1), Seq(1), ACK, 320, &[], b); reps.extend(out(&mut a, 20_000)); }
        assert!((reps, a.prr.unwrap().counters(), a.rack.counts().lost) == (vec![(20_000, 1, 1000)], (8, 1, 1), 6) && advance(&mut a, 32_000).is_empty());
        inject_sack(&mut a, 32_000, Seq(1), Seq(4001), ACK, 320, &[], &[(8001, 9001)]);
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.rack.pipe(), a.rack.counts().lost, out(&mut a, 32_000)), ((8, 3, 1), 2, 0, 5, vec![(32_000, 4001, 1000), (32_000, 5001, 1000)]));
        if with_old {
            a.write(&[0x66; 10_000]).unwrap(); assert!(advance(&mut a, 34_000).is_empty()); let (una, wnd) = (a.snd_una, (a.snd_wnd, a.wl1, a.wl2));
            inject_sack(&mut a, 34_000, Seq(1), Seq(3001), ACK, 320, &[], &[(5001, 7001)]);
            assert_eq!((a.snd_una, (a.snd_wnd, a.wl1, a.wl2), out(&mut a, 34_000), a.prr.unwrap().counters()), (una, wnd, vec![(34_000, 7001, 1000), (34_000, 9001, 1000)], (8, 5, 5)));
            inject_sack(&mut a, 34_000, Seq(1), Seq(3001), ACK, 320, &[], &[(5001, 7001)]); assert!(out(&mut a, 34_000).is_empty());
        }
        let rto = a.rto_deadline.unwrap(); assert_eq!((rto, advance(&mut a, rto - 1).is_empty(), advance(&mut a, rto)), (if with_old { 244_000 } else { 242_000 }, true, vec![(rto, 4001, 1000)]));
    }
    for paced in [false, true] {
        let mut a = p_open(ConnectionConfig { send_capacity: 100_000, coalesce_read_window_updates: true, output_group_flush: true, tlp: false, pacing: paced.then(PacingConfig::default), ..profile() }, 0, 0, 100_000, 1000, true, 10, 514);
        a.write(&vec![7; 100_000]).unwrap(); out(&mut a, 100_000);
        for step in 1..=15 {
            let now = 100_000 + step * 100_000; advance(&mut a, now - 1); inject(&mut a, now, Seq(1), Seq(1 + step as u32 * 2000), ACK, 514, &[]);
            if step == 13 { assert!(a.congestion.cwnd() == 36_000 && a.congestion.startup_state().unwrap().1.is_some()); }
            if step >= 14 { assert_eq!(a.congestion.cwnd(), 36_000 + (step as u32 - 13) * 500); } out(&mut a, now);
        }
        assert_eq!(a.congestion.cwnd(), 37_000);
    }
    for (iss, res) in [(0, false), (u32::MAX - 5000, true)] {
        let (mut a, now) = established_ca(iss); let (at, th, win, base) = (now + 2 * a.rto(), a.congestion.ssthresh(), a.restart_window(), a.snd_nxt);
        advance(&mut a, at - 1); a.write(&vec![8; 160_000]).unwrap(); let before = format!("{:?}", a.congestion);
        assert!(a.transmit(at, &mut [0; 19]) == Err(Error::OutputTooSmall) && format!("{:?}", a.congestion) == before); let mut total = 0;
        if res {
            let mut bytes = [0; 2048]; let n = a.transmit_selected(at, &mut bytes, true).unwrap().unwrap(); let seg = wire::parse(ip(a.tuple()), &bytes[..n]).unwrap();
            assert_eq!((Seq(seg.header.sequence), seg.payload), (base, &[8; 1000][..])); total += seg.payload.len(); commit_reserved(&mut a, at);
        }
        total += drain_wire(&mut a, at, 2048, 1024).iter().map(|p| p.1).sum::<usize>();
        assert_eq!((total, a.congestion.cwnd(), a.congestion.ssthresh()), (win as usize, win, th));
        inject(&mut a, at + 100_000, Seq(1), base.wrapping_add(2000), ACK, 514, &[]);
        assert!(a.congestion.cwnd() == win + 1000 && a.congestion.ssthresh() == th && a.congestion.startup_state().is_none());
    }
    let (mut a, now) = established_ca(0); a.local_refusals = true; let at = now + 2 * a.rto();
    advance(&mut a, at - 1); a.write(&[8; 20_000]).unwrap(); let (before, edges) = (format!("{:?}", a.congestion), (a.snd_nxt, a.snd_una, a.last_sent));
    a.transmit_selected(at, &mut [0; 2048], true).unwrap().unwrap();
    assert!(a.congestion.cwnd() == a.restart_window() && a.cancel_reserved_resource(at).unwrap() && (format!("{:?}", a.congestion), (a.snd_nxt, a.snd_una, a.last_sent)) == (before, edges));

    let (mut a, now) = established_ca(0); let (at, before, base) = (now + a.rto().checked_sub(now - a.last_sent).unwrap() / 2, a.congestion.cwnd(), a.snd_nxt);
    advance(&mut a, at - 1); a.write(&vec![8; 160_000]).unwrap(); assert!(drain_wire(&mut a, at, 2048, 1024).iter().map(|p| p.1).sum::<usize>() > a.restart_window() as usize);
    inject(&mut a, at + 100_000, Seq(1), base.wrapping_add(2000), ACK, 514, &[]); assert!(a.congestion.cwnd() > before && a.congestion.cwnd() < before + 1000);

    for mode in [0, 1, 2] {
        let mut a = local_sender(); let (now, before, mut bytes) = (a.now, a.prr.unwrap().counters(), [0; 2048]);
        if mode == 0 {
            assert_eq!(a.transmit_selected(now, &mut [0; 20], true), Err(Error::OutputTooSmall));
            inject_sack(&mut a, 115_000, Seq(1), Seq(10001), ACK, 320, &[9; 1000], &[(11001, 12001)]);
            assert!(a.receive_used == 1000 && a.prr.unwrap().counters() == before && a.rack.counts().retransmitted == 0);
        } else {
            let n = a.transmit_selected(now, &mut bytes, true).unwrap().unwrap(); let seg = wire::parse(ip(tuple()), &bytes[..n]).unwrap();
            assert!((seg.header.sequence, seg.payload.len()) == (10001, 1000) && a.prr.unwrap().timer_repair() && a.rack.counts().retransmitted == 1);
            if mode == 1 { a.abandon_reserved_output(); assert_eq!(a.state(), State::Closed); } else {
                a.reject_reserved_output(); assert_eq!((a.prr.unwrap().counters(), a.rack.counts().retransmitted), (before, 1));
                commit_reserved(&mut a, 110_000); assert!(a.prr.unwrap().counters().2 == before.2 + 1 && !a.prr.unwrap().timer_repair());
                inject_sack(&mut a, 115_000, Seq(1), Seq(10001), ACK, 320, &[9; 1000], &[(11001, 12001)]); assert_eq!((a.receive_used, a.prr.unwrap().counters().2), (1000, before.2 + 1));
            }
        }
    }
    let mut a = local_sender(); a.transmit_selected(a.now, &mut [0; 2048], true).unwrap().unwrap(); let mut dep = a.last_departure.unwrap();
    a.accept_reserved_output(100_000, &mut dep, 0, 500, false).unwrap(); assert!(!a.cancel_reserved_repair() && a.prr.unwrap().counters().2 == 1 && a.transport_info().retransmitted == 1);
    a.accept_reserved_output(110_000, &mut dep, 500, 500, true).unwrap(); assert!(!a.cancel_reserved_repair() && a.prr.unwrap().counters().2 == 1 && !a.prr.unwrap().timer_repair());

    let mut a = local_sender(); let (before, tgt, mut exp, mut bytes) = (a.prr.unwrap().counters(), a.congestion.recovery_target(), None, [0; 2048]);
    for _ in 0..2 { inject_sack(&mut a, 91_000, Seq(1001), Seq(10001), ACK, 320, &[9; 1000], &[(11001, 12001)]); }
    for at in [91_000, 92_000] {
        let n = a.transmit_selected(at, &mut bytes, true).unwrap().unwrap(); let seg = wire::parse(ip(tuple()), &bytes[..n]).unwrap();
        let view = (seg.header.sequence, seg.header.acknowledgment, seg.raw_options.to_vec(), seg.payload.to_vec());
        if let Some(ref e) = exp { assert_eq!(&view, e); } else { exp = Some(view); }
        assert!(a.cancel_reserved_repair() && a.receive.has_pending_report());
        assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.congestion.cwnd(), a.transport_info().retransmitted, a.rack.original_retry_span(Seq(10001), Seq(11001)).unwrap().successful_retries), (before, 1, 1000, 0, 0));
    }
    inject_sack(&mut a, 94_000, Seq(1), Seq(10001), ACK, 320, &[8; 1000], &[(11001, 12001)]);
    let n = a.transmit_selected(95_000, &mut bytes, true).unwrap().unwrap(); assert_eq!(wire::parse(ip(tuple()), &bytes[..n]).unwrap().header.acknowledgment, 2001);
    commit_reserved(&mut a, 96_000); assert_eq!((a.prr.unwrap().counters(), a.prr.unwrap().credit(), a.transport_info().retransmitted), ((1, 0, 1), 0, 1));
    inject(&mut a, 100_000, Seq(2001), Seq(12001), ACK, 320, &[]); assert!(!a.congestion.in_recovery() && a.prr.is_none() && a.congestion.cwnd() == tgt);

    for scale in [1, 1000] {
        let mut cfg = profile(); cfg.timebase.units_per_second = 1_000_000 * scale;
        let mut a = Connection::active(tuple(), cfg, 0, 0).unwrap(); assert_eq!((a.transport_info().min_rtt_us, a.transport_info().reordering_events), (None, 0));
        a.rack.sample(20_000 * scale, 0); assert!(a.update_rtt(80_000 * scale));
        assert_eq!((a.transport_info().min_rtt_us, a.transport_info().rtt_us, a.transport_info_at(500_000_000 * scale).min_rtt_us), (Some(20_000), Some(80_000), Some(20_000)));
        a.rack.sample(40_000 * scale, 500_000_000 * scale); a.rack.reordering_events = 7; a.terminal(CloseReason::TimedOut);
        assert_eq!((a.transport_info().state, a.transport_info().min_rtt_us, a.transport_info().reordering_events), (State::Closed, Some(40_000), 7));
        let mut fresh = Connection::active(tuple(), a.config.clone(), 0, 0).unwrap(); fresh.rack.sample(0, 0); assert_eq!(fresh.transport_info().min_rtt_us, Some(0));
    }
}
