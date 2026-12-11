use super::*;
use crate::connection::test_support::select_and_commit;
use alloc::format;

fn warmed(algorithm: CongestionAlgorithm, ecn: bool, iss: u32, policy: InitialWindow) -> Connection {
    let cfg = ConnectionConfig {
        initial_window: policy,
        congestion_algorithm: algorithm,
        rto_min_us: 200_000,
        ecn,
        nagle: false,
        ..config(131_072, 1000)
    };
    let (mut a, mut b) = pair(cfg, iss);
    assert_eq!(a.transport_info().ecn_negotiated, ecn);
    let initial = a.initial_window() as usize;
    a.write(&vec![1; initial]).unwrap();
    let (mut sent, mut out) = (0, [0; 65535]);
    while let Some(n) = a.transmit(100_000, &mut out).unwrap() {
        let seg = wire::parse(ip(a.tuple()), &out[..n]).unwrap();
        sent += seg.payload.len();
        b.input(100_000, &seg).unwrap();
    }
    assert_eq!(sent, initial);
    b.immediate_ack();
    deliver(&mut b, &mut a, 200_000);
    assert!(a.flight() == 0 && a.congestion.cwnd() > a.restart_window());
    a
}

fn input_ack(a: &mut Connection, now: Instant, window: u16) {
    let (next, una) = (a.receive.next(), a.snd_una);
    inject(a, now, next, una, ACK, window, &[]);
}

fn queue_closed(a: &mut Connection, bytes: usize) -> Instant {
    input_ack(a, 200_001, 0);
    a.write(&vec![2; bytes]).unwrap();
    a.persist_deadline.unwrap()
}

fn emit_segment(a: &mut Connection, now: Instant, reserved: bool) -> Option<(Header, usize, u8)> {
    let mut out = [0; 65535];
    let n = select_and_commit(a, now, &mut out, reserved)?;
    let seg = wire::parse(ip(a.tuple()), &out[..n]).unwrap();
    Some((seg.header, seg.payload.len(), a.last_output_ecn))
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Reno/CUBIC and both restart-window policies, with/without ECN, wrap and scalar/reserved output: empty persist controls preserve the prior cwnd/epoch; the first actual new-data departure performs idle reduction and carries CWR. Failed encoding cannot consume it.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
//= type=test
//= reason=Empty persist control and repeated closed-window feedback remain Not-ECT and CWR-free; the first actual data after reopening has independently checked ECN signaling.
//# Therefore, the TCP data sender MUST NOT set either an ECT codepoint or the CWR bit on window probe packets.
fn persist_restart_feedback_survives_probe_ack_and_failed_output() {
    for (alg, ecn, policy, reserved, iss) in [
        (CongestionAlgorithm::Reno, false, InitialWindow::Rfc5681, false, 100),
        (CongestionAlgorithm::Reno, true, InitialWindow::Iw10, true, u32::MAX - 5000),
        (CongestionAlgorithm::Cubic, false, InitialWindow::Iw10, true, 100),
        (CongestionAlgorithm::Cubic, true, InitialWindow::Rfc5681, false, u32::MAX - 5000),
        (CongestionAlgorithm::Cubic, true, InitialWindow::Iw10, true, u32::MAX - 5000),
    ] {
        let mut a = warmed(alg, ecn, iss, policy);
        let d = queue_closed(&mut a, 20_000);
        a.timeout(d).unwrap();
        let snap = |c: &Connection| (c.congestion.cwnd(), c.ecn_cwr_pending, format!("{:?}", c.iw_epoch), c.last_sent);
        let before = snap(&a);
        assert_eq!(a.transmit(d, &mut [0; 19]), Err(Error::OutputTooSmall));
        let probe = emit_segment(&mut a, d, reserved).unwrap();
        assert_eq!((probe.1, probe.0.flags & CWR, probe.2, Seq(probe.0.sequence)), (0, 0, 0, a.snd_una.wrapping_add(u32::MAX)));
        assert_eq!(snap(&a), before);
        input_ack(&mut a, d + 1, 0);
        input_ack(&mut a, d + 2, 32768);
        assert!(a.flight() == 0 && a.persist_deadline.is_none() && a.transmit(d + 2, &mut [0; 19]) == Err(Error::OutputTooSmall));
        assert_eq!(snap(&a), before);
        let base = a.snd_nxt;
        let first = emit_segment(&mut a, d + 2, reserved).unwrap();
        assert_eq!((a.congestion.cwnd(), first.0.flags & CWR != 0, first.2, a.ecn_cwr_pending),
            (a.restart_window(), ecn, if ecn { 2 } else { 0 }, false));
        let mut bytes = first.1;
        while let Some((hdr, count, _)) = emit_segment(&mut a, d + 2, reserved) {
            assert_eq!(hdr.flags & CWR, 0);
            bytes += count;
        }
        if policy == InitialWindow::Iw10 {
            let e = a.iw_epoch.unwrap();
            assert_eq!((e.start, e.fresh_start, e.bytes), (base, Some(base), bytes as u32));
        }
    }
}

#[test]
fn persist_restart_loss_threshold_and_repeated_empty_probes() {
    for reserved in [false, true] {
        for size in [4096, 4097] {
            let mut a = warmed(CongestionAlgorithm::Cubic, true, u32::MAX - 5000, InitialWindow::Iw10);
            let (d, prior) = (queue_closed(&mut a, size), format!("{:?}", a.iw_epoch));
            a.timeout(d).unwrap();
            assert_eq!((emit_segment(&mut a, d, reserved).unwrap().1, format!("{:?}", a.iw_epoch)), (0, prior));
            input_ack(&mut a, d + 1, 32768);
            let mut sent = 0;
            while let Some((_, c, _)) = emit_segment(&mut a, d + 1, reserved) { sent += c; }
            assert_eq!((sent, a.iw_epoch.unwrap().bytes), (size, size as u32));
            a.timeout(a.rto_deadline.unwrap()).unwrap();
            assert_eq!(a.iw_fallback, size > 4096);
        }

        let mut a = warmed(CongestionAlgorithm::Cubic, true, 100, InitialWindow::Iw10);
        let mut d = queue_closed(&mut a, 20_000);
        let snap = |c: &Connection| (c.congestion.cwnd(), c.snd_nxt, c.last_sent, format!("{:?}", c.iw_epoch));
        let before = snap(&a);
        for _ in 0..3 {
            a.timeout(d).unwrap();
            let p = emit_segment(&mut a, d, reserved).unwrap();
            assert_eq!((p.1, p.2, p.0.flags & CWR), (0, 0, 0));
            input_ack(&mut a, d + 1, 0);
            assert!(snap(&a) == before && !a.ecn_cwr_pending);
            d = a.persist_deadline.unwrap();
        }
    }
}
