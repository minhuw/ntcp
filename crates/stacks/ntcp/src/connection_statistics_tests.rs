use super::*;
use crate::connection::test_support::commit_reserved;
use crate::test_support::make_seg;

fn client(v6: bool, timestamps: bool, size: usize) -> Connection {
    let t = if v6 { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } } else { tuple() };
    let mut a = Connection::active(t, ConnectionConfig { timestamps, sack: true, ecn: true, nagle: false, ..config(8192, 1000) }, u32::MAX - 100, 0).unwrap();
    let mut c = crate::fast_open::FastOpen::new().unwrap();
    c.learn(0, t.local.ip(), t.remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1000));
    a.prepare_fast_open(c.get(0, 100, t.local.ip(), t.remote.ip()), &vec![42; size]).unwrap(); a
}
fn out(a: &mut Connection, sel: u64, acc: u64, res: bool) -> (Header, usize) {
    let mut b = [0; 2048];
    let n = if res { let n = a.transmit_selected(sel, &mut b, true).unwrap().unwrap(); commit_reserved(a, acc); n } else { a.transmit(acc, &mut b).unwrap().unwrap() };
    let s = wire::parse(ip(a.tuple), &b[..n]).unwrap(); (s.header, s.payload.len())
}
fn ts_ack(a: &mut Connection, now: u64, ack: Seq, ts: Option<(u32, u32)>) { let n = a.receive.next(); timestamp_input(a, now, n, ack, ACK, ts, b""); }
fn synack(a: &mut Connection, now: u64, bytes: u32, echo: Option<u32>) {
    a.input(now, &make_seg(a.tuple.remote.port(), a.tuple.local.port(), 999, a.iss.wrapping_add(1 + bytes).0, SYN | ACK | ECE, 8192,
        wire::Options { mss: Some(1000), timestamps: echo.map(|e| (30, e)), sack_permitted: true, window_scale: Some(3), ..Default::default() }, &[])).unwrap();
}
fn fire_sel(a: &mut Connection, res: bool) -> (Instant, Header, usize) {
    let (t, mut b) = (a.next_deadline().unwrap(), [0; 2048]); a.timeout(t).unwrap();
    let n = a.transmit_selected(t, &mut b, res).unwrap().unwrap(); let s = wire::parse(ip(a.tuple), &b[..n]).unwrap(); (t, s.header, s.payload.len())
}
fn fin_conn(sack: bool) -> Connection { pair(ConnectionConfig { sack, tlp: false, nagle: false, ..config(8192, 1000) }, 0).0 }
fn dlv(a: &Connection) -> u64 { a.transport_info().delivered_segments }

//= https://www.rfc-editor.org/rfc/rfc7323#section-2.3
//= type=test
//= reason=Asserts both asymmetric negotiated window shifts (send_window_scale=3, receive_window_scale=0) and zero-shift fallback when peer omits WSopt.
//# o  Upon receiving a <SYN> segment with a Window Scale option
//#    containing shift.cnt = S, a TCP MUST set Snd.Wind.Shift to S and
//#    MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both
//#    Snd.Wind.Shift and Rcv.Wind.Shift to zero.

//= https://www.rfc-editor.org/rfc/rfc7323#section-7
//= type=test
//= reason=Verifies TransportInfo::timestamps_negotiated exposes whether Timestamps/PAWS protection was negotiated across both negotiated and unnegotiated handshakes.
//# Implementations that depend on PAWS could provide a mechanism for the
//# application to determine whether or not PAWS is in use on the
//# connection and choose to terminate the connection if that protection
//# doesn't exist.
#[test]
fn statistics_syn_options_timeout_karn_data_and_fin_credit() {
    for (v6, res, ts) in [(false, false, false), (false, true, true), (true, false, true), (true, true, false)] {
        for (size, acked) in [(0, 0), (700, 0), (700, 1), (700, 700)] {
            for stale in [false, true] {
                let mut a = client(v6, ts, size);
                assert!(a.transmit(0, &mut [0; 19]) == Err(Error::OutputTooSmall) && a.syn_payload_sent == 0 && dlv(&a) == 0);
                out(&mut a, 1000, 10_000, res); let echo = a.timestamp_value(if res { 1000 } else { 10_000 }).wrapping_add(u32::from(stale));
                synack(&mut a, 30_000, acked, ts.then_some(echo)); let i = a.transport_info();
                if ts && stale {
                    assert!(i.state == State::SynSent && i.rtt_us.is_none() && i.delivered_segments == 0 && !i.timestamps_negotiated);
                    synack(&mut a, 30_001, acked, Some(echo)); assert!(dlv(&a) == 0 && !a.handshake_complete()); continue;
                }
                assert_eq!((i.state, i.rtt_us, i.rttvar_us, i.timestamps_negotiated, i.send_window_scale, i.receive_window_scale, i.syn_data_acked, i.delivered_segments, i.delivered_segments_valid),
                    (State::Established, Some(20_000), 10_000, ts, 3, 0, acked != 0, 1, true));
                assert!(i.sack_negotiated && i.window_scaling_negotiated && i.ecn_negotiated && !i.ecn_response);
                synack(&mut a, 30_001, acked, ts.then_some(echo)); assert_eq!((dlv(&a), a.transport_info().syn_data_acked), (1, acked != 0));
            }
        }
        for orig in [false, true] {
            let mut a = client(v6, ts, 700); out(&mut a, 0, 0, res); let t = a.next_deadline().unwrap(); a.timeout(t).unwrap(); out(&mut a, t, t + 2000, res);
            let echo = a.timestamp_value(if orig { 0 } else if res { t } else { t + 2000 }); synack(&mut a, t + 10_000, 0, ts.then_some(echo));
            assert!(a.rtt.srtt().is_none() && !a.transport_info().syn_data_acked && dlv(&a) == 1);
            out(&mut a, t + 10_000, t + 20_000, res); let end = a.snd_nxt; ts_ack(&mut a, t + 30_000, end, ts.then_some((40, echo)));
            assert!(dlv(&a) == 2 && a.transport_info().delivered_segments_valid && !a.transport_info().syn_data_acked);
            assert_eq!(a.rtt.srtt(), (ts && echo != 0).then_some(u64::from(a.timestamp_value(t + 30_000).wrapping_sub(echo).max(1)) * 1000));
        }
    }
    for res in [false, true] {
        let mut a = client(false, false, 700); out(&mut a, 0, 0, res); synack(&mut a, 1000, 1, None); let end = a.snd_nxt; ts_ack(&mut a, 2000, end, None);
        assert!(dlv(&a) == 1 && a.transport_info().syn_data_acked);
        for acked in [1, 700] {
            let mut a = client(false, true, 700); out(&mut a, 0, 0, res); let t = a.next_deadline().unwrap(); a.timeout(t).unwrap(); out(&mut a, t, t + 2000, res);
            let echo = a.timestamp_value(0); synack(&mut a, t + 10_000, acked, Some(echo)); assert!(a.rtt.srtt().is_none() && a.transport_info().syn_data_acked && dlv(&a) == 1);
        }
    }
    for size in [0, 700] {
        let mut a = client(false, true, size); out(&mut a, 0, 0, true); synack(&mut a, 1000, size as u32 + 1, Some(0)); assert!(a.state() == State::SynSent && dlv(&a) == 0);
        synack(&mut a, 2000, size as u32, None); assert!(a.rtt.srtt() == Some(2000) && !a.transport_info().timestamps_negotiated);
    }
    let mut a = Connection::active(tuple(), config(8192, 1000), 0, 0).unwrap(); assert_eq!(a.prepare_fast_open(None, b"not in SYN").unwrap(), 0);
    a.write(b"queued, not transmitted").unwrap(); out(&mut a, 0, 0, true); synack(&mut a, 1000, 0, None);
    assert!(!a.transport_info().syn_data_acked && a.syn_payload_sent == 0 && dlv(&a) == 1);

    let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: true, sack: true, ecn: true, ..config(65_536, 1000) }, 0, 0).unwrap();
    out(&mut a, 0, 0, false); assert!(a.local_scale > 0); timestamp_input(&mut a, 1000, Seq(100), Seq(1), SYN | ACK, None, b""); let i = a.transport_info();
    assert!(!i.timestamps_negotiated && !i.sack_negotiated && !i.window_scaling_negotiated && !i.ecn_negotiated && (i.send_window_scale, i.receive_window_scale) == (0, 0));

    let mut a = client(false, true, 0); let syn_raw = packet(&mut a, 0);
    let mut b = Connection::passive(reverse(a.tuple), a.config.clone(), 0, 0, &wire::parse(ip(a.tuple), &syn_raw).unwrap()).unwrap();
    out(&mut b, 0, 10_000, true); ts_ack(&mut b, 20_000, Seq(1), None); assert!(b.state() == State::SynReceived && b.rtt.srtt().is_none() && dlv(&b) == 0);
    let echo = b.timestamp_value(0); ts_ack(&mut b, 30_000, Seq(1), Some((30, echo))); assert_eq!((b.rtt.srtt(), b.rtt.variance(), dlv(&b)), (Some(20_000), 10_000, 1));

    for (sack, res, iss) in [(false, false, 0), (true, true, u32::MAX - 500), (true, false, 0)] {
        let (mut a, _) = pair(ConnectionConfig { sack, nagle: false, ..config(8192, 1000) }, iss);
        a.write(&[0; 2000]).unwrap(); out(&mut a, 100, 100, res); out(&mut a, 100, 100, res); assert_eq!(dlv(&a), 1);
        if sack { rack_sack(&mut a, 200, 0, &[(1000, 2000)]); rack_sack(&mut a, 201, 0, &[(1000, 2000)]); assert_eq!(dlv(&a), 2); }
        rack_sack(&mut a, 300, 500, &[]); assert_eq!(dlv(&a), if sack { 2 } else { 1 });
        rack_sack(&mut a, 400, 2000, &[]); rack_sack(&mut a, 401, 2000, &[(0, 1000)]); assert!(dlv(&a) == 3 && a.transport_info().delivered_segments_valid);
    }
    for (res, data) in [(false, false), (true, true)] {
        let (mut a, _) = pair(config(8192, 1000), 0); if data { a.write(b"FIN payload").unwrap(); }
        a.shutdown().unwrap(); out(&mut a, 100, 200, res); let end = a.snd_nxt; ts_ack(&mut a, 300, end, None); ts_ack(&mut a, 400, end, None);
        assert!(dlv(&a) == 2 && a.transport_info().delivered_segments_valid);
    }
    for (res, prefix) in [(false, 0), (true, 0), (true, 40), (true, 100)] {
        let mut a = fin_conn(false); a.write(&[0; 100]).unwrap(); out(&mut a, 100, 100, res); a.shutdown().unwrap();
        let (h, len) = out(&mut a, 100, 100, res); assert!(len == 0 && h.flags & FIN != 0 && a.fin_needs_separate_credit);
        let t = a.next_deadline().unwrap(); a.timeout(t).unwrap(); assert_eq!(a.transmit_selected(t, &mut [0; 19], res), Err(Error::OutputTooSmall));
        let mut b = [0; 2048]; let n = a.transmit_selected(t, &mut b, res).unwrap().unwrap(); let p = wire::parse(ip(a.tuple), &b[..n]).unwrap();
        assert!(p.payload.len() == 100 && p.header.flags & FIN != 0);
        if res {
            a.reject_reserved_output(); assert!(a.fin_needs_separate_credit); let mut d = a.last_departure.unwrap();
            if prefix != 0 { a.accept_reserved_output(t + 50, &mut d, 0, prefix, false).unwrap(); assert!(a.fin_needs_separate_credit); }
            assert_eq!(a.accept_reserved_output(t + 100, &mut d, prefix, 101, true), Err(Error::InvalidArgument));
            a.accept_reserved_output(t + 100, &mut d, prefix, 100 - prefix, true).unwrap();
        }
        let end = a.snd_nxt; ts_ack(&mut a, t + 200, end, None);
        assert!(a.fin_needs_separate_credit == (prefix == 100) && dlv(&a) == 2 + u64::from(prefix != 0) && a.transport_info().delivered_segments_valid);
    }
    for res in [false, true] {
        for combined in [false, true] {
            let mut a = fin_conn(true); a.write(&[0; 100]).unwrap(); if !combined { out(&mut a, 100, 100, res); }
            a.shutdown().unwrap(); out(&mut a, 100, 100, res); rack_sack(&mut a, 200, 0, &[(0, 100)]); assert_eq!(dlv(&a), 2);
            let (t, h, len) = fire_sel(&mut a, res); assert!(len == 100 && h.flags & FIN != 0);
            if res { a.reject_reserved_output(); commit_reserved(&mut a, t + 100); }
            let end = a.snd_nxt; ts_ack(&mut a, t + 200, end, None); assert!(dlv(&a) == if combined { 2 } else { 3 } && a.transport_info().ledger_valid);
        }
        let mut a = fin_conn(false); a.write(&[0; 100]).unwrap(); a.shutdown().unwrap();
        let (h, len) = out(&mut a, 100, 100, res); assert!(len == 100 && h.flags & FIN != 0 && !a.fin_needs_separate_credit);
        let fin_seq = a.fin_sequence.unwrap(); ts_ack(&mut a, 200, fin_seq, None);
        let (t, h, len) = fire_sel(&mut a, res); assert!(len == 0 && h.flags & FIN != 0);
        if res { a.reject_reserved_output(); commit_reserved(&mut a, t + 100); }
        assert!(a.fin_needs_separate_credit); ts_ack(&mut a, t + 200, fin_seq.wrapping_add(1), None); assert!(dlv(&a) == 3 && a.transport_info().delivered_segments_valid);
    }
}
