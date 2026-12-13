use super::*;
use crate::connection::test_support::select_and_commit;
use alloc::format;

fn warmed(alg: CongestionAlgorithm, ecn: bool, iss: u32, policy: InitialWindow) -> Connection {
    let (mut a, mut b) = pair(ConnectionConfig { initial_window: policy, congestion_algorithm: alg, rto_min_us: 200_000, ecn, nagle: false, ..config(131_072, 1000) }, iss);
    assert_eq!(a.transport_info().ecn_negotiated, ecn);
    let (init, mut sent, mut out) = (a.initial_window() as usize, 0, [0; 65535]); a.write(&vec![1; init]).unwrap();
    while let Some(n) = a.transmit(100_000, &mut out).unwrap() { let s = wire::parse(ip(a.tuple()), &out[..n]).unwrap(); sent += s.payload.len(); b.input(100_000, &s).unwrap(); }
    assert_eq!(sent, init); b.immediate_ack(); deliver(&mut b, &mut a, 200_000); assert!(a.flight() == 0 && a.congestion.cwnd() > a.restart_window()); a
}
fn ack_w(a: &mut Connection, now: Instant, w: u16) { let (n, u) = (a.receive.next(), a.snd_una); inject(a, now, n, u, ACK, w, &[]); }
fn queue_closed(a: &mut Connection, bytes: usize) -> Instant { ack_w(a, 200_001, 0); a.write(&vec![2; bytes]).unwrap(); a.persist_deadline.unwrap() }
fn emit(a: &mut Connection, now: Instant, res: bool) -> Option<(Header, usize, u8)> {
    let mut out = [0; 65535]; let n = select_and_commit(a, now, &mut out, res)?; let s = wire::parse(ip(a.tuple()), &out[..n]).unwrap(); Some((s.header, s.payload.len(), a.last_output_ecn))
}
fn snap(c: &Connection) -> (u32, bool, Seq, Instant, alloc::string::String) { (c.congestion.cwnd(), c.ecn_cwr_pending, c.snd_nxt, c.last_sent, format!("{:?}", c.iw_epoch)) }

#[test]
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.2
//= type=test
//= reason=Reno/CUBIC and both restart-window policies, with/without ECN, wrap and scalar/reserved output: empty persist controls preserve the prior cwnd/epoch; the first actual new-data departure performs idle reduction and carries CWR. Failed encoding cannot consume it.
//# When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets the CWR flag in the TCP header of the first new data packet sent after the window reduction.
//= https://www.rfc-editor.org/rfc/rfc3168#section-6.1.6
//= type=test
//= reason=Empty persist control and repeated closed-window feedback remain Not-ECT and CWR-free; the first actual data after reopening has independently checked ECN signaling.
//# Therefore, the TCP data sender MUST NOT set either an ECT codepoint or the CWR bit on window probe packets.
fn persist_restart_feedback_threshold_and_repeated_probes() {
    use {CongestionAlgorithm::*, InitialWindow::*};
    for (alg, ecn, policy, res, iss) in [(Reno, false, Rfc5681, false, 100), (Reno, true, Iw10, true, u32::MAX - 5000),
        (Cubic, false, Iw10, true, 100), (Cubic, true, Rfc5681, false, u32::MAX - 5000), (Cubic, true, Iw10, true, u32::MAX - 5000)] {
        let mut a = warmed(alg, ecn, iss, policy); let d = queue_closed(&mut a, 20_000); a.timeout(d).unwrap(); let before = snap(&a);
        assert_eq!(a.transmit(d, &mut [0; 19]), Err(Error::OutputTooSmall)); let p = emit(&mut a, d, res).unwrap();
        assert_eq!((p.1, p.0.flags & CWR, p.2, Seq(p.0.sequence), snap(&a)), (0, 0, 0, a.snd_una.wrapping_add(u32::MAX), before.clone()));
        ack_w(&mut a, d + 1, 0); ack_w(&mut a, d + 2, 32768);
        assert!(a.flight() == 0 && a.persist_deadline.is_none() && a.transmit(d + 2, &mut [0; 19]) == Err(Error::OutputTooSmall) && snap(&a) == before);
        let (base, first) = (a.snd_nxt, emit(&mut a, d + 2, res).unwrap());
        assert_eq!((a.congestion.cwnd(), first.0.flags & CWR != 0, first.2, a.ecn_cwr_pending), (a.restart_window(), ecn, if ecn { 2 } else { 0 }, false));
        let mut bytes = first.1; while let Some((hdr, c, _)) = emit(&mut a, d + 2, res) { assert_eq!(hdr.flags & CWR, 0); bytes += c; }
        if policy == Iw10 { let e = a.iw_epoch.unwrap(); assert_eq!((e.start, e.fresh_start, e.bytes), (base, Some(base), bytes as u32)); }
    }
    for res in [false, true] {
        for size in [4096, 4097] {
            let mut a = warmed(Cubic, true, u32::MAX - 5000, Iw10); let (d, prior) = (queue_closed(&mut a, size), format!("{:?}", a.iw_epoch));
            a.timeout(d).unwrap(); assert_eq!((emit(&mut a, d, res).unwrap().1, format!("{:?}", a.iw_epoch)), (0, prior));
            ack_w(&mut a, d + 1, 32768); let mut sent = 0; while let Some((_, c, _)) = emit(&mut a, d + 1, res) { sent += c; }
            assert_eq!((sent, a.iw_epoch.unwrap().bytes), (size, size as u32)); a.timeout(a.rto_deadline.unwrap()).unwrap(); assert_eq!(a.iw_fallback, size > 4096);
        }
        let mut a = warmed(Cubic, true, 100, Iw10); let (mut d, before) = (queue_closed(&mut a, 20_000), snap(&a));
        for _ in 0..3 {
            a.timeout(d).unwrap(); let p = emit(&mut a, d, res).unwrap(); assert_eq!((p.1, p.2, p.0.flags & CWR), (0, 0, 0));
            ack_w(&mut a, d + 1, 0); assert!(snap(&a) == before && !a.ecn_cwr_pending); d = a.persist_deadline.unwrap();
        }
    }
}
