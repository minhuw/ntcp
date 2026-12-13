use super::*;
use crate::connection::test_support::select_and_commit;
use crate::test_support::make_seg;

fn acfg() -> ConnectionConfig { ConnectionConfig { adaptive_ack: true, ..config(8192, 1000) } }
fn apair() -> Connection { pair(acfg(), 100).0 }
fn data(c: &mut Connection, now: Instant, d: &[u8]) { let (n, a) = (c.receive.next(), c.snd_nxt); inject(c, now, n, a, ACK, 8192, d); }
fn inj(c: &mut Connection, now: Instant, off: u32, flags: u8, d: &[u8]) { let (n, a) = (c.receive.next().wrapping_add(off), c.snd_nxt); inject(c, now, n, a, flags, 8192, d); }
fn sel(c: &mut Connection, now: Instant) -> Departure { c.transmit_selected(now, &mut [0; 2048], true).unwrap().unwrap(); c.last_departure.take().unwrap() }
fn emit(c: &mut Connection, now: Instant, res: bool) -> (Header, usize) {
    let mut o = [0; 2048]; let n = select_and_commit(c, now, &mut o, res).unwrap(); let s = wire::parse(ip(tuple()), &o[..n]).unwrap(); (s.header, s.payload.len())
}

#[test]
fn adaptive_ack_lifecycle_mandatory_spacing_budget_and_fast_open() {
    for (units, fin) in [(1_000_000, false), (1_000_000_000, true)] {
        let mut cfg = acfg(); cfg.timebase.units_per_second = units; let t = |us| cfg.timebase.ticks_from_us(us);
        let (mut a, _) = pair(cfg.clone(), 100); assert_eq!(a.ack_ato, t(40_000));
        for (i, exp) in [(0, 3), (1, 2)] { data(&mut a, t(100 + i), b"request"); assert!(a.ack_pending); packet(&mut a, t(100 + i)); assert_eq!(a.ack_quick, exp); }
        a.read(&mut [0; 32]).unwrap(); a.write(b"response").unwrap(); assert!(a.transmit(t(102), &mut [0; 19]) == Err(Error::OutputTooSmall) && !a.ack_interactive);
        packet(&mut a, t(102)); assert!(a.ack_interactive); data(&mut a, t(103), b"last"); let dl = t(40_103);
        assert!(!a.ack_pending && a.ack_deadline == Some(dl) && a.transmit(t(104), &mut [0; 2048]) == Ok(None));
        if fin { a.read(&mut [0; 32]).unwrap(); a.close().unwrap(); let (h, len) = emit(&mut a, t(105), false); assert!(h.flags & (ACK | FIN) == ACK | FIN && len == 0 && a.ack_deadline.is_none()); }
        else { a.timeout(dl).unwrap(); assert!(a.ack_pending && !a.ack_interactive && a.ack_quick == 4); packet(&mut a, dl); assert_eq!(a.ack_quick, 3); }
    }
    for (payload, close) in [(&b""[..], true), (&b""[..], false), (&b"last"[..], true)] {
        let mut a = apair(); data(&mut a, 100, b"request"); packet(&mut a, 100); a.read(&mut [0; 32]).unwrap();
        inj(&mut a, 200, 0, ACK | FIN, payload); let dl = 200 + a.ack_ato;
        assert!(a.state == State::CloseWait && a.ack_interactive && !a.ack_pending && a.ack_deadline == Some(dl) && a.transmit(201, &mut [0; 2048]) == Ok(None));
        if close { a.read(&mut [0; 32]).unwrap(); a.close().unwrap(); let (h, _) = emit(&mut a, 202, false); assert!(h.flags & (ACK | FIN) == ACK | FIN && Seq(h.acknowledgment) == a.receive.next() && a.ack_deadline.is_none()); }
        else { a.timeout(dl).unwrap(); let (h, _) = emit(&mut a, dl, false); assert!(h.flags & (ACK | FIN) == ACK && Seq(h.acknowledgment) == a.receive.next()); }
    }
    let mut a = apair(); inj(&mut a, 200, 0, ACK | FIN, b""); assert!(a.state == State::CloseWait && a.ack_pending && a.ack_deadline.is_none());
    for late in [false, true] {
        let mut a = apair(); data(&mut a, 100, b"request"); assert_eq!(a.transmit(101, &mut [0; 19]), Err(Error::OutputTooSmall));
        let mut ack = sel(&mut a, 101); assert!(ack.data_ack && a.ack_quick == 4 && !a.ack_pending && a.ack_deadline.is_none());
        a.accept_reserved_output(102, &mut ack, 0, 0, false).unwrap(); a.accept_reserved_output(103, &mut ack, 0, 0, true).unwrap();
        a.write(&[7; 100]).unwrap(); let (mut reply, at) = (sel(&mut a, 104), if late { 40_100 } else { 105 });
        a.accept_reserved_output(at, &mut reply, 0, 40, false).unwrap(); assert_eq!(a.ack_interactive, !late);
        a.accept_reserved_output(at + 1, &mut reply, 40, 60, true).unwrap(); assert_eq!(a.ack_quick, 3);
    }
    let mut a = apair(); data(&mut a, 100, b"request"); a.read(&mut [0; 32]).unwrap(); a.close().unwrap();
    let mut fin = sel(&mut a, 101); assert!(fin.fin && fin.data_ack && !fin.fresh_data && a.ack_quick == 4);
    a.accept_reserved_output(102, &mut fin, 0, 0, true).unwrap(); assert!(!a.ack_interactive && a.ack_quick == 3);
    for case in 0..7 {
        let mut a = apair(); data(&mut a, 35, b"seed"); a.read(&mut [0; 4]).unwrap(); a.write(b"request").unwrap(); packet(&mut a, 40);
        match case {
            0 => { data(&mut a, 100, b"a"); assert_eq!(a.ack_deadline, Some(40_100)); data(&mut a, 101, b"b"); }
            1 => data(&mut a, 100, &[1; 2000]), 2 => inj(&mut a, 100, 2, ACK, b"x"),
            3 => { inj(&mut a, 100, 2, ACK, b"x"); packet(&mut a, 100); data(&mut a, 101, b"ab"); }
            4 => inj(&mut a, 100, 1, ACK | FIN, b""), 5 => data(&mut a, 100, &[1; 8192]),
            _ => { data(&mut a, 100, b"a"); let h = a.ack_receive; inj(&mut a, 101, u32::MAX, ACK, b"a"); assert_eq!(a.ack_receive, h); }
        }
        assert!(a.ack_pending && a.ack_deadline.is_none(), "case {case}");
    }
    let (mut a, mut b) = pair(ConnectionConfig { timestamps: true, ..acfg() }, 100); b.write(b"seed").unwrap(); deliver(&mut b, &mut a, 35); a.write(b"request").unwrap(); packet(&mut a, 40);
    let mut seg = make_seg(tuple().remote.port(), tuple().local.port(), a.receive.next().0, a.snd_nxt.0, ACK, 8192, wire::Options { timestamps: Some((100, 0)), ..Default::default() }, b"x");
    a.input(100, &seg).unwrap(); let h = a.ack_receive; seg.header.sequence += 1; seg.options.timestamps = Some((99, 0)); a.input(101, &seg).unwrap();
    assert!(a.ack_receive == h && (a.ack_pending || a.ack_deadline == Some(40_100)));
    seg.options.timestamps = Some((101, 0)); seg.header.acknowledgment = a.snd_nxt.wrapping_add(100).0; a.input(102, &seg).unwrap();
    assert!(a.ack_receive == h && a.receive.next().0 == seg.header.sequence);

    let (mut a, mut b) = pair(ConnectionConfig { ecn: true, ..acfg() }, 100);
    b.write(b"seed").unwrap(); deliver(&mut b, &mut a, 35); a.read(&mut [0; 4]).unwrap(); a.write(b"request").unwrap(); deliver(&mut a, &mut b, 40);
    b.write(b"response").unwrap(); let raw = packet(&mut b, 41); a.input_with_traffic_class(41, 3, &wire::parse(ip(reverse(tuple())), &raw).unwrap()).unwrap();
    assert!(a.ack_pending && a.ack_deadline.is_none() && emit(&mut a, 42, false).0.flags & ECE != 0);
    data(&mut a, 43, &[1; 8184]); assert_eq!(a.receive_window(), 0); packet(&mut a, 43); a.read(&mut [0; 8192]).unwrap(); assert!(a.ack_pending); packet(&mut a, 44);
    inj(&mut a, 45, 0, RST | ACK, b""); assert!(a.close_reason() == Some(CloseReason::Reset) && a.ack_receive.is_none() && !a.ack_interactive);

    let mut a = apair(); data(&mut a, 100, b"a"); packet(&mut a, 100); data(&mut a, 30_100, b"b"); packet(&mut a, 30_100);
    let (h, next, used) = (a.ack_receive, a.receive.next(), a.receive_used); inj(&mut a, 60_100, 2, ACK, b"e");
    assert_eq!((a.receive_used, a.receive.next(), a.ack_pending, a.ack_receive, a.ack_ato), (used + 1, next, true, h, 50_000));
    packet(&mut a, 60_100); a.write(b"independent").unwrap(); let mut dep = sel(&mut a, 90_101); a.accept_reserved_output(90_102, &mut dep, 0, b"independent".len(), true).unwrap(); assert!(!a.ack_interactive);
    inj(&mut a, 100_100, u32::MAX, ACK, b"bcd"); assert_eq!((a.receive.next(), a.ack_receive, a.ack_ato), (next.wrapping_add(3), Some((100_100, true)), 50_000));
    packet(&mut a, 100_100); let nxt = a.snd_nxt; inject(&mut a, 130_100, next.wrapping_add(2), nxt, ACK, 8192, b"ef");
    assert_eq!((a.receive.next(), a.ack_receive, a.ack_ato), (next.wrapping_add(4), Some((130_100, true)), 55_000));

    for max in [1, 20_000, 40_000, 499_999] {
        let (mut a, _) = pair(ConnectionConfig { delayed_ack_us: max, ..acfg() }, 100); let min = max.min(ACK_TIMEOUT_FLOOR_US);
        data(&mut a, 100, b"x"); assert_eq!(a.ack_ato, min); packet(&mut a, 100);
        a.ack_ato = max; data(&mut a, 101, b"x"); assert_eq!(a.ack_ato, (max / 2 + min / 2).clamp(min, max)); packet(&mut a, 101);
        a.write(b"reply").unwrap(); packet(&mut a, 101); a.ack_ato = max; data(&mut a, 102 + max * 3 / 4, b"x"); assert!((min..=max).contains(&a.ack_ato));
        let dl = a.ack_deadline.unwrap(); a.timeout(dl).unwrap(); packet(&mut a, dl); a.ack_interactive = true; let idle = a.now + a.rto() + 1; data(&mut a, idle, b"x");
        assert!(!a.ack_interactive && a.ack_quick == a.adaptive_quick_budget() && a.ack_pending);
        a.terminal(CloseReason::Reset); assert!(a.ack_receive.is_none() && !a.ack_interactive && a.ack_ato == min);
    }
    assert!(!ConnectionConfig::default().adaptive_ack);
    for adaptive in [false, true] { for max in [0, 1, 499_999, 500_000, u64::MAX] { assert_eq!(Connection::active(tuple(), ConnectionConfig { adaptive_ack: adaptive, delayed_ack_us: max, ..acfg() }, 100, 0).is_ok(), max < 500_000 && (!adaptive || max != 0)); } }
    for delay in [0, 200_000] { let (mut a, _) = pair(ConnectionConfig { delayed_ack_us: delay, ..config(8192, 1000) }, 100); data(&mut a, 100, b"x"); assert_eq!((a.ack_pending, a.ack_deadline), (delay == 0, (delay != 0).then_some(200_100))); }
    let mut a = apair(); data(&mut a, 35, b"seed"); a.write(b"request").unwrap(); packet(&mut a, 40); data(&mut a, 100, b"x"); let first = a.ack_deadline;
    a.now = 30_100; a.adaptive_receive(); assert_eq!((a.ack_ato, a.ack_deadline), (50_000, first));
    a.now += a.rto() + 1; a.adaptive_receive(); assert_eq!((a.ack_deadline, a.ack_quick, a.ack_interactive), (first, 4, false));

    for (units, res, ack_first) in [(1_000_000, false, false), (1_000_000_000, true, true), (1_000_000, true, false)] {
        for off in [-1i64, 0, 1] {
            let mut cfg = acfg(); cfg.timebase.units_per_second = units;
            let (recv, ato) = (cfg.timebase.ticks_from_us(100), cfg.timebase.ticks_from_us(40_000)); let dep_at = (recv + ato).checked_add_signed(off).unwrap();
            let (mut a, _) = pair(cfg, 100); data(&mut a, recv, b"request"); if ack_first { packet(&mut a, recv); } let quick = a.ack_quick; a.write(b"response").unwrap();
            assert!(a.transmit_selected(recv - 1, &mut [0; 2048], res) == Err(Error::TimeWentBackwards) && a.transmit_selected(dep_at, &mut [0; 19], res) == Err(Error::OutputTooSmall));
            if res { let mut d = sel(&mut a, recv + 1); assert_eq!(a.accept_reserved_output(recv, &mut d, 0, 8, true), Err(Error::TimeWentBackwards)); a.accept_reserved_output(dep_at, &mut d, 0, 8, true).unwrap(); }
            else { assert_eq!(emit(&mut a, dep_at, false).1, 8); }
            assert_eq!((a.now, a.ack_quick, a.ack_interactive), (dep_at, quick - u8::from(!ack_first), off < 0));
            data(&mut a, dep_at + 1, b"next"); assert_eq!((a.ack_pending, a.ack_deadline.is_some()), (off >= 0, off < 0));
        }
    }
    let mut a = apair(); a.snd_wnd = 1;
    for (w, exp) in [(0, 2), (1999, 2), (2000, 1), (3999, 1), (4000, 2), (31_999, 15), (32_000, 16), ((1 << 31) - 1, 16)] { a.advertised_edge = a.receive.next().wrapping_add(w); assert_eq!(a.adaptive_quick_budget(), exp); }
    for (limit, w, exp) in [(520, 3000, 3), (u16::MAX, 131_030, 1)] { let (mut a, _) = pair(ConnectionConfig { mss: 65495, receive_ip_payload_limit: limit, ..acfg() }, 100); a.advertised_edge = a.receive.next().wrapping_add(w); assert_eq!(a.adaptive_quick_budget(), exp); }
    for (cap, exp) in [(1, 2), (2000, 2), (2001, 1), (4001, 2), (64001, 16)] { let (mut a, _) = pair(ConnectionConfig { receive_capacity: cap, ..acfg() }, 100); data(&mut a, 100, b"x"); assert_eq!(a.ack_quick, exp); a.terminal(CloseReason::Reset); assert_eq!(a.ack_quick, 0); }
    let mut a = apair(); for i in 0..4 { data(&mut a, 100 + i, b"x"); assert_eq!(a.ack_quick, 4 - i as u8); packet(&mut a, 100 + i); }
    data(&mut a, 104, b"x"); assert!(!a.ack_pending && a.ack_deadline == Some(40_104)); a.timeout(40_104).unwrap(); assert_eq!(a.ack_quick, 4); packet(&mut a, 40_104);
    data(&mut a, 40_105, b"next"); a.write(b"reply").unwrap(); packet(&mut a, 40_106); assert!(a.ack_interactive);
    let (idle, next, una) = (a.now + a.rto() + 1, a.receive.next(), a.snd_una); inject(&mut a, idle, next, una, ACK, 8192, b"x");
    assert!(!a.ack_interactive && a.ack_quick == a.adaptive_quick_budget() && a.ack_pending);

    for (units, syn_b, total, res) in [(1_000_000, 1000u16, 1000usize, false), (1_000_000_000, 900, 1900, true)] {
        let mut cfg = ConnectionConfig { mss: 1460, send_ip_payload_limit: 1500, receive_ip_payload_limit: 1500, ..acfg() }; cfg.timebase.units_per_second = units; let tb = cfg.timebase;
        let mut a = Connection::active(tuple(), cfg, 100, 0).unwrap(); let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(syn_b + 40));
        a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), &vec![42; total]).unwrap();
        assert!(emit(&mut a, 0, res).1 == syn_b as usize && !a.ack_interactive && a.ack_receive.is_none());
        a.input(tb.ticks_from_us(100), &make_seg(tuple().remote.port(), tuple().local.port(), 900, 101 + syn_b as u32, SYN | ACK, 8192, wire::Options { mss: Some(1000), ..Default::default() }, &[])).unwrap();
        assert_eq!(a.ack_receive, Some((tb.ticks_from_us(100), false))); if total > syn_b as usize { a.write(&vec![42; total - syn_b as usize]).unwrap(); }
        assert!(emit(&mut a, tb.ticks_from_us(101), res).1 == total - syn_b as usize && !a.ack_interactive);
        data(&mut a, tb.ticks_from_us(200), &[9; 500]); assert!(a.ack_pending && a.ack_deadline.is_none());
        a.read(&mut [0; 500]).unwrap(); a.close().unwrap(); assert_eq!(emit(&mut a, tb.ticks_from_us(201), false).0.flags & (FIN | ACK), FIN | ACK);
    }
    for (units, res) in [(1_000_000, false), (1_000_000_000, true)] {
        let mut cfg = ConnectionConfig { mss: 1460, nagle: false, ..acfg() }; cfg.timebase.units_per_second = units; let tb = cfg.timebase;
        let (mut a, _) = pair(cfg.clone(), 100); assert_eq!((a.ack_receive, a.ack_quick), (Some((20, false)), 0));
        a.write(&[7; 517]).unwrap(); assert!(emit(&mut a, tb.ticks_from_us(30), res).1 == 517 && !a.ack_interactive);
        data(&mut a, tb.ticks_from_us(100_030), &[9; 143]); let q = a.ack_quick; emit(&mut a, tb.ticks_from_us(100_030), res); assert_eq!(a.ack_quick, q - 1);
        a.write(b"real reply").unwrap(); packet(&mut a, tb.ticks_from_us(100_031)); data(&mut a, tb.ticks_from_us(100_032), b"next");
        assert!(a.ack_interactive && !a.ack_pending && a.ack_deadline == Some(tb.ticks_from_us(140_032)));
        cfg.receive_capacity = 131_072; let (mut a, _) = pair(cfg, 100); let mut q = 16;
        for (at, len) in [(100, 4000), (101, 6000), (102, 2000)] {
            if len == 2000 { assert_eq!(a.read(&mut [0; 1000]), Ok(1000)); }
            let next = a.receive.next(); inject(&mut a, tb.ticks_from_us(at), next, Seq(101), ACK, 257, &vec![1; len]);
            assert!(a.ack_pending && a.ack_quick == q); emit(&mut a, tb.ticks_from_us(at), res); q -= 1; assert_eq!(a.ack_quick, q);
        }
    }
    for (auth, res) in [(false, false), (true, true)] {
        let syn = make_seg(tuple().remote.port(), tuple().local.port(), 900, 0, SYN, 8192, wire::Options::default(), b"request");
        let mut a = Connection::passive_with_receive(tuple(), ConnectionConfig { fast_open_early_response: true, ..acfg() }, 100, 0, &syn, auth, Default::default(), Default::default()).unwrap();
        a.write(b"reply").unwrap(); emit(&mut a, 10, res); assert_eq!((a.ack_quick, a.ack_receive), (0, None));
        if auth { emit(&mut a, 20, res); assert!(!a.ack_interactive); }
        let nxt = a.snd_nxt; inject(&mut a, 30, Seq(908), nxt, ACK, 8192, b""); if !auth { emit(&mut a, 31, res); }
        assert!(a.state == State::Established && !a.ack_interactive && a.ack_quick == 0);
        data(&mut a, 40, b"new stream data"); assert_eq!((a.ack_receive, a.ack_quick, a.ack_pending), (Some((40, true)), a.adaptive_quick_budget(), true));
    }
}
