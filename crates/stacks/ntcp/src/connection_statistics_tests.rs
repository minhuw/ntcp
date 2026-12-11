use super::*;
use crate::connection::test_support::commit_reserved;
use crate::test_support::make_seg;

fn client(v6: bool, timestamps: bool, size: usize) -> Connection {
    let t = if v6 { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } } else { tuple() };
    let mut a = Connection::active(t, ConnectionConfig { timestamps, sack: true, ecn: true, nagle: false, ..config(8192, 1000) }, u32::MAX - 100, 0).unwrap();
    let mut cache = crate::fast_open::FastOpen::new().unwrap();
    cache.learn(0, t.local.ip(), t.remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1000));
    a.prepare_fast_open(cache.get(0, 100, t.local.ip(), t.remote.ip()), &vec![42; size]).unwrap();
    a
}

fn output(a: &mut Connection, selected: u64, accepted: u64, reserved: bool) -> (Header, usize) {
    let mut bytes = [0; 2048];
    let n = if reserved {
        let n = a.transmit_selected(selected, &mut bytes, true).unwrap().unwrap();
        commit_reserved(a, accepted);
        n
    } else {
        a.transmit(accepted, &mut bytes).unwrap().unwrap()
    };
    let seg = wire::parse(ip(a.tuple), &bytes[..n]).unwrap();
    (seg.header, seg.payload.len())
}

fn ts_ack(a: &mut Connection, now: u64, ack: Seq, ts: Option<(u32, u32)>) {
    let next = a.receive.next();
    timestamp_input(a, now, next, ack, ACK, ts, b"");
}

fn synack(a: &mut Connection, now: u64, bytes: u32, echo: Option<u32>) {
    let seg = make_seg(
        a.tuple.remote.port(), a.tuple.local.port(), 999, a.iss.wrapping_add(1 + bytes).0, SYN | ACK | ECE, 8192,
        wire::Options { mss: Some(1000), timestamps: echo.map(|e| (30, e)), sack_permitted: true, window_scale: Some(3), ..Default::default() },
        &[],
    );
    a.input(now, &seg).unwrap();
}

#[test]
fn statistics_syn_rtt_options_timeout_karn_and_partial_ack() {
    for (v6, reserved, timestamps) in [(false, false, false), (false, true, true), (true, false, true), (true, true, false)] {
        for (size, acked) in [(0, 0), (700, 0), (700, 1), (700, 700)] {
            for stale in [false, true] {
                let mut a = client(v6, timestamps, size);
                assert!(a.transmit(0, &mut [0; 19]) == Err(Error::OutputTooSmall) && a.syn_payload_sent == 0 && a.transport_info().delivered_segments == 0);
                output(&mut a, 1000, 10_000, reserved);
                let echo = a.timestamp_value(if reserved { 1000 } else { 10_000 }).wrapping_add(u32::from(stale));
                synack(&mut a, 30_000, acked, timestamps.then_some(echo));
                let info = a.transport_info();
                if timestamps && stale {
                    assert!(info.state == State::SynSent && info.rtt_us.is_none() && info.delivered_segments == 0 && !info.timestamps_negotiated);
                    synack(&mut a, 30_001, acked, Some(echo));
                    assert!(a.transport_info().delivered_segments == 0 && !a.handshake_complete());
                    continue;
                }
                assert_eq!((info.state, info.rtt_us, info.rttvar_us, info.timestamps_negotiated), (State::Established, Some(20_000), 10_000, timestamps));
                assert!(info.sack_negotiated && info.window_scaling_negotiated && info.ecn_negotiated && !info.ecn_response);
                assert_eq!((info.send_window_scale, info.receive_window_scale, info.syn_data_acked, info.delivered_segments, info.delivered_segments_valid), (3, 0, acked != 0, 1, true));
                synack(&mut a, 30_001, acked, timestamps.then_some(echo));
                assert_eq!((a.transport_info().delivered_segments, a.transport_info().syn_data_acked), (1, acked != 0));
            }
        }
        for original_echo in [false, true] {
            let mut a = client(v6, timestamps, 700);
            output(&mut a, 0, 0, reserved);
            let t = a.next_deadline().unwrap(); a.timeout(t).unwrap();
            output(&mut a, t, t + 2000, reserved);
            let echo = a.timestamp_value(if original_echo { 0 } else if reserved { t } else { t + 2000 });
            synack(&mut a, t + 10_000, 0, timestamps.then_some(echo));
            assert!(a.rtt.srtt().is_none() && !a.transport_info().syn_data_acked && a.transport_info().delivered_segments == 1);
            output(&mut a, t + 10_000, t + 20_000, reserved);
            let end = a.snd_nxt;
            ts_ack(&mut a, t + 30_000, end, timestamps.then_some((40, echo)));
            assert!(a.transport_info().delivered_segments == 2 && a.transport_info().delivered_segments_valid && !a.transport_info().syn_data_acked);
            let elapsed = a.timestamp_value(t + 30_000).wrapping_sub(echo);
            assert_eq!(a.rtt.srtt(), (timestamps && echo != 0).then_some(u64::from(elapsed.max(1)) * 1000));
        }
    }

    for reserved in [false, true] {
        let mut a = client(false, false, 700);
        output(&mut a, 0, 0, reserved); synack(&mut a, 1000, 1, None);
        let end = a.snd_nxt; ts_ack(&mut a, 2000, end, None);
        assert!(a.transport_info().delivered_segments == 1 && a.transport_info().syn_data_acked);

        for acked in [1, 700] {
            let mut a = client(false, true, 700);
            output(&mut a, 0, 0, reserved);
            let t = a.next_deadline().unwrap(); a.timeout(t).unwrap(); output(&mut a, t, t + 2000, reserved);
            let echo = a.timestamp_value(0);
            synack(&mut a, t + 10_000, acked, Some(echo));
            assert!(a.rtt.srtt().is_none() && a.transport_info().syn_data_acked && a.transport_info().delivered_segments == 1);
        }
    }
}

#[test]
fn statistics_invalid_ack_negotiation_passive_ts_and_data_paths() {
    for size in [0, 700] {
        let mut a = client(false, true, size);
        output(&mut a, 0, 0, true); synack(&mut a, 1000, size as u32 + 1, Some(0));
        assert!(a.state() == State::SynSent && a.transport_info().delivered_segments == 0);
        synack(&mut a, 2000, size as u32, None);
        assert!(a.rtt.srtt() == Some(2000) && !a.transport_info().timestamps_negotiated);
    }
    let mut a = Connection::active(tuple(), config(8192, 1000), 0, 0).unwrap();
    assert_eq!(a.prepare_fast_open(None, b"not in SYN").unwrap(), 0);
    a.write(b"queued, not transmitted").unwrap(); output(&mut a, 0, 0, true); synack(&mut a, 1000, 0, None);
    assert!(!a.transport_info().syn_data_acked && a.syn_payload_sent == 0 && a.transport_info().delivered_segments == 1);

    let mut a = Connection::active(tuple(), ConnectionConfig { timestamps: true, sack: true, ecn: true, ..config(65_536, 1000) }, 0, 0).unwrap();
    output(&mut a, 0, 0, false); assert!(a.local_scale > 0);
    timestamp_input(&mut a, 1000, Seq(100), Seq(1), SYN | ACK, None, b"");
    let info = a.transport_info();
    assert!(!info.timestamps_negotiated && !info.sack_negotiated && !info.window_scaling_negotiated && !info.ecn_negotiated && (info.send_window_scale, info.receive_window_scale) == (0, 0));

    let mut a = client(false, true, 0);
    let syn_raw = packet(&mut a, 0);
    let syn = wire::parse(ip(a.tuple), &syn_raw).unwrap();
    let mut b = Connection::passive(reverse(a.tuple), a.config.clone(), 0, 0, &syn).unwrap();
    output(&mut b, 0, 10_000, true);
    ts_ack(&mut b, 20_000, Seq(1), None);
    assert!(b.state() == State::SynReceived && b.rtt.srtt().is_none() && b.transport_info().delivered_segments == 0);
    let echo = b.timestamp_value(0);
    ts_ack(&mut b, 30_000, Seq(1), Some((30, echo)));
    assert_eq!((b.rtt.srtt(), b.rtt.variance(), b.transport_info().delivered_segments), (Some(20_000), 10_000, 1));

    for (sack, reserved, iss) in [(false, false, 0), (true, true, u32::MAX - 500), (true, false, 0)] {
        let (mut a, _) = pair(ConnectionConfig { sack, nagle: false, ..config(8192, 1000) }, iss);
        a.write(&[0; 2000]).unwrap(); output(&mut a, 100, 100, reserved); output(&mut a, 100, 100, reserved);
        assert_eq!(a.transport_info().delivered_segments, 1);
        if sack { rack_sack(&mut a, 200, 0, &[(1000, 2000)]); rack_sack(&mut a, 201, 0, &[(1000, 2000)]); assert_eq!(a.transport_info().delivered_segments, 2); }
        rack_sack(&mut a, 300, 500, &[]); assert_eq!(a.transport_info().delivered_segments, if sack { 2 } else { 1 });
        rack_sack(&mut a, 400, 2000, &[]); rack_sack(&mut a, 401, 2000, &[(0, 1000)]);
        assert!(a.transport_info().delivered_segments == 3 && a.transport_info().delivered_segments_valid);
    }
}

#[test]
fn statistics_fin_standalone_replacement_and_payload_credit() {
    for (reserved, data) in [(false, false), (true, true)] {
        let (mut a, _) = pair(config(8192, 1000), 0);
        if data { a.write(b"FIN payload").unwrap(); }
        a.shutdown().unwrap(); output(&mut a, 100, 200, reserved);
        let end = a.snd_nxt; ts_ack(&mut a, 300, end, None); ts_ack(&mut a, 400, end, None);
        assert!(a.transport_info().delivered_segments == 2 && a.transport_info().delivered_segments_valid);
    }

    for (reserved, prefix) in [(false, 0), (true, 0), (true, 40), (true, 100)] {
        let (mut a, _) = pair(ConnectionConfig { sack: false, tlp: false, nagle: false, ..config(8192, 1000) }, 0);
        a.write(&[0; 100]).unwrap(); output(&mut a, 100, 100, reserved); a.shutdown().unwrap();
        let (h, len) = output(&mut a, 100, 100, reserved);
        assert!(len == 0 && h.flags & FIN != 0 && a.fin_needs_separate_credit);
        let t = a.next_deadline().unwrap(); a.timeout(t).unwrap();
        assert_eq!(a.transmit_selected(t, &mut [0; 19], reserved), Err(Error::OutputTooSmall));
        let mut bytes = [0; 2048];
        let n = a.transmit_selected(t, &mut bytes, reserved).unwrap().unwrap();
        let pkt = wire::parse(ip(a.tuple), &bytes[..n]).unwrap();
        assert!(pkt.payload.len() == 100 && pkt.header.flags & FIN != 0);
        if reserved {
            a.reject_reserved_output(); assert!(a.fin_needs_separate_credit);
            let mut d = a.last_departure.unwrap();
            if prefix != 0 { a.accept_reserved_output(t + 50, &mut d, 0, prefix, false).unwrap(); assert!(a.fin_needs_separate_credit); }
            assert_eq!(a.accept_reserved_output(t + 100, &mut d, prefix, 101, true), Err(Error::InvalidArgument));
            a.accept_reserved_output(t + 100, &mut d, prefix, 100 - prefix, true).unwrap();
        }
        assert_eq!(a.fin_needs_separate_credit, prefix == 100);
        let end = a.snd_nxt; ts_ack(&mut a, t + 200, end, None);
        assert!(a.transport_info().delivered_segments == 2 + u64::from(prefix != 0) && a.transport_info().delivered_segments_valid);
    }

    for reserved in [false, true] {
        for combined in [false, true] {
            let (mut a, _) = pair(ConnectionConfig { sack: true, tlp: false, nagle: false, ..config(8192, 1000) }, 0);
            a.write(&[0; 100]).unwrap();
            if !combined { output(&mut a, 100, 100, reserved); }
            a.shutdown().unwrap(); output(&mut a, 100, 100, reserved);
            rack_sack(&mut a, 200, 0, &[(0, 100)]); assert_eq!(a.transport_info().delivered_segments, 2);
            let t = a.next_deadline().unwrap(); a.timeout(t).unwrap();
            let mut bytes = [0; 2048];
            let n = a.transmit_selected(t, &mut bytes, reserved).unwrap().unwrap();
            let pkt = wire::parse(ip(a.tuple), &bytes[..n]).unwrap();
            assert!(pkt.payload.len() == 100 && pkt.header.flags & FIN != 0);
            if reserved { a.reject_reserved_output(); commit_reserved(&mut a, t + 100); }
            let end = a.snd_nxt; ts_ack(&mut a, t + 200, end, None);
            assert!(a.transport_info().delivered_segments == if combined { 2 } else { 3 } && a.transport_info().ledger_valid);
        }

        let (mut a, _) = pair(ConnectionConfig { sack: false, tlp: false, nagle: false, ..config(8192, 1000) }, 0);
        a.write(&[0; 100]).unwrap(); a.shutdown().unwrap();
        let (h, len) = output(&mut a, 100, 100, reserved);
        assert!(len == 100 && h.flags & FIN != 0 && !a.fin_needs_separate_credit);
        let fin_seq = a.fin_sequence.unwrap(); ts_ack(&mut a, 200, fin_seq, None);
        let t = a.next_deadline().unwrap(); a.timeout(t).unwrap();
        let mut bytes = [0; 2048];
        let n = a.transmit_selected(t, &mut bytes, reserved).unwrap().unwrap();
        let pkt = wire::parse(ip(a.tuple), &bytes[..n]).unwrap();
        assert!(pkt.payload.is_empty() && pkt.header.flags & FIN != 0);
        if reserved { a.reject_reserved_output(); commit_reserved(&mut a, t + 100); }
        assert!(a.fin_needs_separate_credit);
        ts_ack(&mut a, t + 200, fin_seq.wrapping_add(1), None);
        assert!(a.transport_info().delivered_segments == 3 && a.transport_info().delivered_segments_valid);
    }
}
