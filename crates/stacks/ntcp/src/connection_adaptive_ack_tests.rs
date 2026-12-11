use super::*;
use crate::connection::test_support::select_and_commit;
use crate::test_support::make_seg;

fn adaptive_config() -> ConnectionConfig {
    ConnectionConfig { adaptive_ack: true, ..config(8192, 1000) }
}

fn data(c: &mut Connection, now: Instant, payload: &[u8]) {
    let (next, ack) = (c.receive.next(), c.snd_nxt);
    inject(c, now, next, ack, ACK, 8192, payload);
}

fn selected(c: &mut Connection, now: Instant) -> Departure {
    c.transmit_selected(now, &mut [0; 2048], true).unwrap().expect("selected output");
    c.last_departure.take().unwrap()
}

fn emit(c: &mut Connection, now: Instant, reserved: bool) -> (Header, usize) {
    let mut out = [0; 2048];
    let n = select_and_commit(c, now, &mut out, reserved).unwrap();
    let seg = wire::parse(ip(tuple()), &out[..n]).unwrap();
    (seg.header, seg.payload.len())
}

#[test]
fn startup_response_fin_wait_and_reserved_commit_semantics() {
    for (units, fin) in [(1_000_000, false), (1_000_000_000, true)] {
        let mut cfg = adaptive_config();
        cfg.timebase.units_per_second = units;
        let ticks = |us| cfg.timebase.ticks_from_us(us);
        let (mut a, _) = pair(cfg.clone(), 100);
        assert_eq!(a.ack_ato, ticks(40_000));
        for (i, exp) in [(0, 3), (1, 2)] {
            data(&mut a, ticks(100 + i), b"request");
            assert!(a.ack_pending);
            packet(&mut a, ticks(100 + i));
            assert_eq!(a.ack_quick, exp);
        }
        a.read(&mut [0; 32]).unwrap(); a.write(b"response").unwrap();
        assert!(a.transmit(ticks(102), &mut [0; 19]) == Err(Error::OutputTooSmall) && !a.ack_interactive);
        packet(&mut a, ticks(102)); assert!(a.ack_interactive);
        data(&mut a, ticks(103), b"last");
        let dl = ticks(40_103);
        assert!(!a.ack_pending && a.ack_deadline == Some(dl) && a.transmit(ticks(104), &mut [0; 2048]) == Ok(None));
        if fin {
            a.read(&mut [0; 32]).unwrap(); a.close().unwrap();
            let (h, len) = emit(&mut a, ticks(105), false);
            assert!(h.flags & (ACK | FIN) == ACK | FIN && len == 0 && a.ack_deadline.is_none());
        } else {
            a.timeout(dl).unwrap();
            assert!(a.ack_pending && !a.ack_interactive && a.ack_quick == 4);
            packet(&mut a, dl); assert_eq!(a.ack_quick, 3);
        }
    }

    for (payload, close) in [(&b""[..], true), (&b""[..], false), (&b"last"[..], true)] {
        let (mut a, _) = pair(adaptive_config(), 100);
        data(&mut a, 100, b"request"); packet(&mut a, 100); a.read(&mut [0; 32]).unwrap();
        let (next, ack) = (a.receive.next(), a.snd_nxt);
        inject(&mut a, 200, next, ack, ACK | FIN, 8192, payload);
        let dl = 200 + a.ack_ato;
        assert!(a.state == State::CloseWait && a.ack_interactive && !a.ack_pending && a.ack_deadline == Some(dl) && a.transmit(201, &mut [0; 2048]) == Ok(None));
        if close {
            a.read(&mut [0; 32]).unwrap(); a.close().unwrap();
            let (h, _) = emit(&mut a, 202, false);
            assert!(h.flags & (ACK | FIN) == ACK | FIN && Seq(h.acknowledgment) == a.receive.next() && a.ack_deadline.is_none());
        } else {
            a.timeout(dl).unwrap();
            let (h, _) = emit(&mut a, dl, false);
            assert!(h.flags & (ACK | FIN) == ACK && Seq(h.acknowledgment) == a.receive.next());
        }
    }
    let (mut a, _) = pair(adaptive_config(), 100);
    let (next, ack) = (a.receive.next(), a.snd_nxt);
    inject(&mut a, 200, next, ack, ACK | FIN, 8192, b"");
    assert!(a.state == State::CloseWait && a.ack_pending && a.ack_deadline.is_none());

    // Reserved commit counts once at acceptance time; pure FIN is not a response.
    for late in [false, true] {
        let (mut a, _) = pair(adaptive_config(), 100);
        data(&mut a, 100, b"request");
        assert_eq!(a.transmit(101, &mut [0; 19]), Err(Error::OutputTooSmall));
        let mut ack = selected(&mut a, 101);
        assert!(ack.data_ack && a.ack_quick == 4 && !a.ack_pending && a.ack_deadline.is_none());
        a.accept_reserved_output(102, &mut ack, 0, 0, false).unwrap();
        a.accept_reserved_output(103, &mut ack, 0, 0, true).unwrap();
        a.write(&[7; 100]).unwrap();
        let mut reply = selected(&mut a, 104);
        let at = if late { 40_100 } else { 105 };
        a.accept_reserved_output(at, &mut reply, 0, 40, false).unwrap();
        assert_eq!(a.ack_interactive, !late);
        a.accept_reserved_output(at + 1, &mut reply, 40, 60, true).unwrap();
        assert_eq!(a.ack_quick, 3);
    }
    let (mut a, _) = pair(adaptive_config(), 100);
    data(&mut a, 100, b"request"); a.read(&mut [0; 32]).unwrap(); a.close().unwrap();
    let mut fin = selected(&mut a, 101);
    assert!(fin.fin && fin.data_ack && !fin.fresh_data && a.ack_quick == 4);
    a.accept_reserved_output(102, &mut fin, 0, 0, true).unwrap();
    assert!(!a.ack_interactive && a.ack_quick == 3);
}

#[test]
fn mandatory_feedback_paws_ecn_reopen_and_frontier_training() {
    for case in 0..7 {
        let (mut a, _) = pair(adaptive_config(), 100);
        data(&mut a, 35, b"seed"); a.read(&mut [0; 4]).unwrap(); a.write(b"request").unwrap(); packet(&mut a, 40);
        let next = a.receive.next();
        match case {
            0 => { data(&mut a, 100, b"a"); assert_eq!(a.ack_deadline, Some(40_100)); data(&mut a, 101, b"b"); }
            1 => data(&mut a, 100, &[1; 2000]),
            2 => inject(&mut a, 100, next.wrapping_add(2), Seq(108), ACK, 8192, b"x"),
            3 => { inject(&mut a, 100, next.wrapping_add(2), Seq(108), ACK, 8192, b"x"); packet(&mut a, 100); data(&mut a, 101, b"ab"); }
            4 => inject(&mut a, 100, next.wrapping_add(1), Seq(108), ACK | FIN, 8192, b""),
            5 => data(&mut a, 100, &[1; 8192]),
            _ => {
                data(&mut a, 100, b"a");
                let (h, n) = (a.ack_receive, a.receive.next());
                inject(&mut a, 101, n.wrapping_add(u32::MAX), Seq(108), ACK, 8192, b"a");
                assert_eq!(a.ack_receive, h);
            }
        }
        assert!(a.ack_pending && a.ack_deadline.is_none(), "case {case}");
    }

    let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, ..adaptive_config() }, 100);
    b.write(b"seed").unwrap(); deliver(&mut b, &mut a, 35); a.write(b"request").unwrap(); packet(&mut a, 40);
    let mut seg = make_seg(tuple().remote.port(), tuple().local.port(), a.receive.next().0, a.snd_nxt.0, ACK, 8192, wire::Options { timestamps: Some((100, 0)), ..Default::default() }, b"x");
    a.input(100, &seg).unwrap();
    let h = a.ack_receive;
    seg.header.sequence += 1; seg.options.timestamps = Some((99, 0)); a.input(101, &seg).unwrap();
    assert!(a.ack_receive == h && (a.ack_pending || a.ack_deadline == Some(40_100)));
    seg.options.timestamps = Some((101, 0)); seg.header.acknowledgment = a.snd_nxt.wrapping_add(100).0; a.input(102, &seg).unwrap();
    assert!(a.ack_receive == h && a.receive.next().0 == seg.header.sequence);

    let (mut a, mut b) = pair(ConnectionConfig { ecn: true, ..adaptive_config() }, 100);
    b.write(b"seed").unwrap(); deliver(&mut b, &mut a, 35); a.read(&mut [0; 4]).unwrap(); a.write(b"request").unwrap(); deliver(&mut a, &mut b, 40);
    b.write(b"response").unwrap();
    let raw = packet(&mut b, 41);
    a.input_with_traffic_class(41, 3, &wire::parse(ip(reverse(tuple())), &raw).unwrap()).unwrap();
    assert!(a.ack_pending && a.ack_deadline.is_none() && emit(&mut a, 42, false).0.flags & ECE != 0);
    data(&mut a, 43, &[1; 8184]); assert_eq!(a.receive_window(), 0); packet(&mut a, 43);
    a.read(&mut [0; 8192]).unwrap(); assert!(a.ack_pending); packet(&mut a, 44);
    let (next, ack) = (a.receive.next(), a.snd_nxt);
    inject(&mut a, 45, next, ack, RST | ACK, 8192, b"");
    assert!(a.close_reason() == Some(CloseReason::Reset) && a.ack_receive.is_none() && !a.ack_interactive);

    let (mut a, _) = pair(adaptive_config(), 100);
    data(&mut a, 100, b"a"); packet(&mut a, 100); data(&mut a, 30_100, b"b"); packet(&mut a, 30_100);
    let (h, next, ack, used) = (a.ack_receive, a.receive.next(), a.snd_nxt, a.receive_used);
    inject(&mut a, 60_100, next.wrapping_add(2), ack, ACK, 8192, b"e");
    assert_eq!((a.receive_used, a.receive.next(), a.ack_pending, a.ack_receive, a.ack_ato), (used + 1, next, true, h, 50_000));
    packet(&mut a, 60_100);
    a.write(b"independent").unwrap();
    let mut dep = selected(&mut a, 90_101);
    a.accept_reserved_output(90_102, &mut dep, 0, b"independent".len(), true).unwrap();
    assert!(!a.ack_interactive);
    let ack = a.snd_nxt;
    inject(&mut a, 100_100, next.wrapping_add(u32::MAX), ack, ACK, 8192, b"bcd");
    assert_eq!((a.receive.next(), a.ack_receive, a.ack_ato), (next.wrapping_add(3), Some((100_100, true)), 50_000));
    packet(&mut a, 100_100);
    inject(&mut a, 130_100, next.wrapping_add(2), ack, ACK, 8192, b"ef");
    assert_eq!((a.receive.next(), a.ack_receive, a.ack_ato), (next.wrapping_add(4), Some((130_100, true)), 55_000));
}

#[test]
fn spacing_config_ato_boundary_and_quick_budget() {
    for max in [1, 20_000, 40_000, 499_999] {
        let (mut a, _) = pair(ConnectionConfig { delayed_ack_us: max, ..adaptive_config() }, 100);
        let min = max.min(ACK_TIMEOUT_FLOOR_US);
        data(&mut a, 100, b"x"); assert_eq!(a.ack_ato, min); packet(&mut a, 100);
        a.ack_ato = max; data(&mut a, 101, b"x"); assert_eq!(a.ack_ato, (max / 2 + min / 2).clamp(min, max)); packet(&mut a, 101);
        a.write(b"reply").unwrap(); packet(&mut a, 101);
        a.ack_ato = max; data(&mut a, 102 + max * 3 / 4, b"x"); assert!((min..=max).contains(&a.ack_ato));
        let dl = a.ack_deadline.unwrap(); a.timeout(dl).unwrap(); packet(&mut a, dl);
        a.ack_interactive = true; let idle = a.now + a.rto() + 1; data(&mut a, idle, b"x");
        assert!(!a.ack_interactive && a.ack_quick == a.adaptive_quick_budget() && a.ack_pending);
        a.terminal(CloseReason::Reset); assert!(a.ack_receive.is_none() && !a.ack_interactive && a.ack_ato == min);
    }

    assert!(!ConnectionConfig::default().adaptive_ack);
    for adaptive in [false, true] {
        for max in [0, 1, 499_999, 500_000, u64::MAX] {
            let cfg = ConnectionConfig { adaptive_ack: adaptive, delayed_ack_us: max, ..adaptive_config() };
            assert_eq!(Connection::active(tuple(), cfg, 100, 0).is_ok(), max < 500_000 && (!adaptive || max != 0));
        }
    }
    for delay in [0, 200_000] {
        let (mut a, _) = pair(ConnectionConfig { delayed_ack_us: delay, ..config(8192, 1000) }, 100);
        data(&mut a, 100, b"x");
        assert_eq!((a.ack_pending, a.ack_deadline), (delay == 0, (delay != 0).then_some(200_100)));
    }

    let (mut a, _) = pair(adaptive_config(), 100);
    data(&mut a, 35, b"seed"); a.write(b"request").unwrap(); packet(&mut a, 40); data(&mut a, 100, b"x");
    let first = a.ack_deadline;
    a.now = 30_100; a.adaptive_receive(); assert_eq!((a.ack_ato, a.ack_deadline), (50_000, first));
    a.now += a.rto() + 1; a.adaptive_receive(); assert_eq!((a.ack_deadline, a.ack_quick, a.ack_interactive), (first, 4, false));

    for (units, reserved, ack_first) in [(1_000_000, false, false), (1_000_000_000, true, true), (1_000_000, true, false)] {
        for offset in [-1i64, 0, 1] {
            let mut cfg = adaptive_config(); cfg.timebase.units_per_second = units;
            let (recv, ato) = (cfg.timebase.ticks_from_us(100), cfg.timebase.ticks_from_us(40_000));
            let dep_at = (recv + ato).checked_add_signed(offset).unwrap();
            let (mut a, _) = pair(cfg, 100);
            data(&mut a, recv, b"request");
            if ack_first { packet(&mut a, recv); }
            let quick = a.ack_quick;
            a.write(b"response").unwrap();
            assert_eq!(a.transmit_selected(recv - 1, &mut [0; 2048], reserved), Err(Error::TimeWentBackwards));
            assert_eq!(a.transmit_selected(dep_at, &mut [0; 19], reserved), Err(Error::OutputTooSmall));
            if reserved {
                let mut d = selected(&mut a, recv + 1);
                assert_eq!(a.accept_reserved_output(recv, &mut d, 0, 8, true), Err(Error::TimeWentBackwards));
                a.accept_reserved_output(dep_at, &mut d, 0, 8, true).unwrap();
            } else {
                assert_eq!(emit(&mut a, dep_at, false).1, 8);
            }
            assert_eq!((a.now, a.ack_quick, a.ack_interactive), (dep_at, quick - u8::from(!ack_first), offset < 0));
            data(&mut a, dep_at + 1, b"next");
            assert_eq!((a.ack_pending, a.ack_deadline.is_some()), (offset >= 0, offset < 0));
        }
    }

    let (mut a, _) = pair(adaptive_config(), 100);
    a.snd_wnd = 1;
    for (w, exp) in [(0, 2), (1999, 2), (2000, 1), (3999, 1), (4000, 2), (31_999, 15), (32_000, 16), ((1 << 31) - 1, 16)] {
        a.advertised_edge = a.receive.next().wrapping_add(w); assert_eq!(a.adaptive_quick_budget(), exp);
    }
    for (limit, w, exp) in [(520, 3000, 3), (u16::MAX, 131_030, 1)] {
        let (mut a, _) = pair(ConnectionConfig { mss: 65495, receive_ip_payload_limit: limit, ..adaptive_config() }, 100);
        a.advertised_edge = a.receive.next().wrapping_add(w); assert_eq!(a.adaptive_quick_budget(), exp);
    }
    for (cap, exp) in [(1, 2), (2000, 2), (2001, 1), (4001, 2), (64001, 16)] {
        let (mut a, _) = pair(ConnectionConfig { receive_capacity: cap, ..adaptive_config() }, 100);
        data(&mut a, 100, b"x"); assert_eq!(a.ack_quick, exp);
        a.terminal(CloseReason::Reset); assert_eq!(a.ack_quick, 0);
    }
    let (mut a, _) = pair(adaptive_config(), 100);
    for i in 0..4 { data(&mut a, 100 + i, b"x"); assert_eq!(a.ack_quick, 4 - i as u8); packet(&mut a, 100 + i); }
    data(&mut a, 104, b"x"); assert!(!a.ack_pending && a.ack_deadline == Some(40_104));
    a.timeout(40_104).unwrap(); assert_eq!(a.ack_quick, 4); packet(&mut a, 40_104);
    data(&mut a, 40_105, b"next"); a.write(b"reply").unwrap(); packet(&mut a, 40_106); assert!(a.ack_interactive);
    let (idle, next, una) = (a.now + a.rto() + 1, a.receive.next(), a.snd_una);
    inject(&mut a, idle, next, una, ACK, 8192, b"x");
    assert!(!a.ack_interactive && a.ack_quick == a.adaptive_quick_budget() && a.ack_pending);
}

#[test]
fn fast_open_handshake_request_epoll_and_staged_syn_ack_history() {
    for (units, syn_bytes, total, reserved) in [(1_000_000, 1000u16, 1000usize, false), (1_000_000_000, 900, 1900, true)] {
        let mut cfg = ConnectionConfig { mss: 1460, send_ip_payload_limit: 1500, receive_ip_payload_limit: 1500, ..adaptive_config() };
        cfg.timebase.units_per_second = units;
        let tb = cfg.timebase;
        let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap();
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(syn_bytes + 40));
        a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), &vec![42; total]).unwrap();
        assert!(emit(&mut a, 0, reserved).1 == syn_bytes as usize && !a.ack_interactive && a.ack_receive.is_none());
        let synack = make_seg(tuple().remote.port(), tuple().local.port(), 900, 101 + syn_bytes as u32, SYN | ACK, 8192, wire::Options { mss: Some(1000), ..Default::default() }, &[]);
        a.input(tb.ticks_from_us(100), &synack).unwrap();
        assert_eq!(a.ack_receive, Some((tb.ticks_from_us(100), false)));
        if total > syn_bytes as usize { a.write(&vec![42; total - syn_bytes as usize]).unwrap(); }
        assert!(emit(&mut a, tb.ticks_from_us(101), reserved).1 == total - syn_bytes as usize && !a.ack_interactive);
        data(&mut a, tb.ticks_from_us(200), &[9; 500]);
        assert!(a.ack_pending && a.ack_deadline.is_none());
        a.read(&mut [0; 500]).unwrap(); a.close().unwrap();
        assert_eq!(emit(&mut a, tb.ticks_from_us(201), false).0.flags & (FIN | ACK), FIN | ACK);
    }

    for (units, reserved) in [(1_000_000, false), (1_000_000_000, true)] {
        let mut cfg = ConnectionConfig { mss: 1460, nagle: false, ..adaptive_config() };
        cfg.timebase.units_per_second = units;
        let tb = cfg.timebase;
        let (mut a, _) = pair(cfg.clone(), 100);
        assert_eq!((a.ack_receive, a.ack_quick), (Some((20, false)), 0));
        a.write(&[7; 517]).unwrap();
        assert!(emit(&mut a, tb.ticks_from_us(30), reserved).1 == 517 && !a.ack_interactive);
        data(&mut a, tb.ticks_from_us(100_030), &[9; 143]);
        let quick = a.ack_quick;
        emit(&mut a, tb.ticks_from_us(100_030), reserved);
        assert_eq!(a.ack_quick, quick - 1);
        a.write(b"real reply").unwrap(); packet(&mut a, tb.ticks_from_us(100_031));
        data(&mut a, tb.ticks_from_us(100_032), b"next");
        assert!(a.ack_interactive && !a.ack_pending && a.ack_deadline == Some(tb.ticks_from_us(140_032)));

        cfg.receive_capacity = 131_072;
        let (mut a, _) = pair(cfg, 100);
        let mut quick = 16;
        for (at, len) in [(100, 4000), (101, 6000), (102, 2000)] {
            if len == 2000 { assert_eq!(a.read(&mut [0; 1000]), Ok(1000)); }
            let next = a.receive.next();
            inject(&mut a, tb.ticks_from_us(at), next, Seq(101), ACK, 257, &vec![1; len]);
            assert!(a.ack_pending && a.ack_quick == quick);
            emit(&mut a, tb.ticks_from_us(at), reserved);
            quick -= 1; assert_eq!(a.ack_quick, quick);
        }
    }

    for (auth, reserved) in [(false, false), (true, true)] {
        let cfg = ConnectionConfig { fast_open_early_response: true, ..adaptive_config() };
        let syn = make_seg(tuple().remote.port(), tuple().local.port(), 900, 0, SYN, 8192, wire::Options::default(), b"request");
        let mut a = Connection::passive_with_receive(tuple(), cfg, 100, 0, &syn, auth, RxTimestamps::default(), RxPacketTimestamps::default()).unwrap();
        a.write(b"reply").unwrap(); emit(&mut a, 10, reserved);
        assert_eq!((a.ack_quick, a.ack_receive), (0, None));
        if auth { emit(&mut a, 20, reserved); assert!(!a.ack_interactive); }
        let nxt = a.snd_nxt;
        inject(&mut a, 30, Seq(908), nxt, ACK, 8192, b"");
        if !auth { emit(&mut a, 31, reserved); }
        assert!(a.state == State::Established && !a.ack_interactive && a.ack_quick == 0);
        data(&mut a, 40, b"new stream data");
        assert_eq!((a.ack_receive, a.ack_quick, a.ack_pending), (Some((40, true)), a.adaptive_quick_budget(), true));
    }
}
