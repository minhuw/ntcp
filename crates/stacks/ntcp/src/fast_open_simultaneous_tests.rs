extern crate std;
use super::*;
use crate::fast_open_tests::{fo_opt, parse, repair_cache_checksum, res_poll, tfo_listener, ts_opt, Pkt as Packet};
use crate::test_support::{make_endpoint, seg_hdr};
use crate::{CallerTimebase, FastOpenClientPolicy, InitialWindow, wire::FastOpenCookie};
use std::{vec, vec::Vec};

fn poll(e: &mut Endpoint, now: u64, res: bool) -> Option<Packet> {
    let mut b = [0; 4096];
    let (out, t) = if res { e.poll_reserved_transmit(now, &mut b, 128).unwrap() } else { (e.poll_transmit(now, &mut b, 128).unwrap(), None) };
    let tx = out.packet?; if let Some(t) = t { assert!(e.accept_transmit(now, t).unwrap()); } Some((tx.ip, b[..tx.len].to_vec()))
}
fn packet(e: &mut Endpoint, now: u64, res: bool) -> Packet { poll(e, now, res).expect("physical packet") }
fn deliver(e: &mut Endpoint, now: u64, p: &Packet) { assert_eq!(e.input(now, p.0, &p.1).unwrap(), InputDisposition::Processed); }
fn rewrite(p: &Packet, h: wire::Header, opts: &[u8], data: &[u8]) -> Packet { let mut b = vec![0; 60 + data.len()]; let n = wire::encode(p.0, h, opts, data, &mut b).unwrap(); b.truncate(n); (p.0, b) }
fn pump(a: &mut Endpoint, b: &mut Endpoint, now: u64, res: bool) {
    for _ in 0..128 { match (poll(a, now, res), poll(b, now, res)) { (None, None) => return, (x, y) => { if let Some(p) = x { deliver(b, now, &p); } if let Some(p) = y { deliver(a, now, &p); } } } }
    panic!("exchange did not quiesce");
}
fn endpoint(key: u8, nano: bool, res: bool) -> Endpoint {
    let cfg = EndpointConfig { max_connections: 32, max_listeners: 4, connection: crate::ConnectionConfig {
        mss: 1460, initial_window: InitialWindow::Iw10, send_capacity: 8192, receive_capacity: 2048, nagle: false, delayed_ack_us: 0,
        timebase: CallerTimebase { units_per_second: if nano { 1_000_000_000 } else { 1_000_000 }, ..Default::default() }, ..Default::default()
    }, ..Default::default() };
    let mut e = make_endpoint(cfg, key, 0); e.enable_fast_open().unwrap(); if res { e.enable_output_reservations().unwrap(); } e
}
fn warm(c: &mut Endpoint, s: &mut Endpoint, l: SocketAddr, r: SocketAddr, lis: ListenerId, res: bool) -> FastOpenCookie {
    assert_eq!(c.connect_fast_open(0, l, r, &[]).unwrap().1, 0); deliver(s, 0, &packet(c, 0, res));
    let reply = packet(s, 0, res); deliver(c, 0, &reply); deliver(s, 0, &packet(c, 0, res)); s.accept(lis).unwrap();
    parse(&reply).options.fast_open.unwrap()
}
fn fo_ts_opts(prefix: &[u8], c: &[u8], ts: Option<(u32, u32)>) -> Vec<u8> {
    let mut raw = prefix.to_vec(); raw.extend_from_slice(&fo_opt(c)); if let Some((v, e)) = ts { raw.extend_from_slice(&ts_opt(v, e)); } raw
}

struct Peers { a: Endpoint, b: Endpoint, la: ListenerId, lb: ListenerId, aa: SocketAddr, ba: SocketAddr, ca: FastOpenCookie, cb: FastOpenCookie, reserved: bool }
impl Peers {
    fn new(v6: bool, linux: bool, reserved: bool, nano: bool) -> Self {
        let (mut a, mut b) = (endpoint(11, nano, reserved), endpoint(29, nano, reserved));
        #[cfg(feature = "tfo-linux-cookie")]
        if linux {
            a.set_fast_open_cookie_policy(crate::FastOpenCookiePolicy::LinuxSipHash24(crate::LinuxSipHash24Key::new([17; 16])));
            b.set_fast_open_cookie_policy(crate::FastOpenCookiePolicy::LinuxSipHash24(crate::LinuxSipHash24Key::new([31; 16])));
        }
        let _ = linux;
        let aa = SocketAddr::new(if v6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap(), 42000);
        let ba = SocketAddr::new(if v6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap(), 42001);
        let (la, lb) = (tfo_listener(&mut a, SocketAddr::new(aa.ip(), 9000), 4), tfo_listener(&mut b, SocketAddr::new(ba.ip(), 9001), 4));
        let cb = warm(&mut a, &mut b, SocketAddr::new(aa.ip(), 41000), SocketAddr::new(ba.ip(), 9001), lb, reserved);
        let ca = warm(&mut b, &mut a, SocketAddr::new(ba.ip(), 41001), SocketAddr::new(aa.ip(), 9000), la, reserved);
        assert_ne!(ca, cb);
        Self { a, b, la, lb, aa, ba, ca, cb, reserved }
    }
    fn open_opts(&mut self, now: u64, sel_a: bool, sel_b: bool, peer_opts: ActiveOpenOptions) -> (ConnectionId, ConnectionId) {
        let opts = ActiveOpenOptions::from(&self.a.config.connection);
        for (e, local, remote) in [(&mut self.a, self.aa, self.ba), (&mut self.b, self.ba, self.aa)] {
            let tag = e.digest(b"ntcp initial sequence", crate::ScopedTuple::unscoped(Tuple { local, remote }));
            let unit = e.config.connection.timebase.ticks_from_us(4);
            let ticks = (now / unit).saturating_sub(e.last_isn_time / unit).max(1);
            e.isn_clock = (u32::MAX - 4).wrapping_sub(u32::from_be_bytes(tag[..4].try_into().unwrap())).wrapping_sub(ticks as u32);
        }
        let (a, na) = self.a.connect_fast_open_with_receive_authority(now, self.aa, self.ba, b"from-A", opts, Some(self.cb), FastOpenClientPolicy::RequireCookie, sel_a.then_some(self.la)).unwrap();
        let (b, nb) = self.b.connect_fast_open_with_receive_authority(now, self.ba, self.aa, b"from-B", peer_opts, Some(self.ca), FastOpenClientPolicy::RequireCookie, sel_b.then_some(self.lb)).unwrap();
        assert_eq!((na, nb), (6, 6));
        for (e, id, sel) in [(&self.a, a, sel_a), (&self.b, b, sel_b)] { let i = e.transport_info(id).unwrap(); assert_eq!(i.cwnd, i.mss * if sel { 3 } else { 10 }); }
        (a, b)
    }
    fn open(&mut self, now: u64, sa: bool, sb: bool) -> (ConnectionId, ConnectionId) { self.open_opts(now, sa, sb, ActiveOpenOptions::from(&self.b.config.connection)) }
    fn cross(&mut self, ids: (ConnectionId, ConnectionId), now: u64) -> (Packet, Packet) {
        let (sa, sb) = (packet(&mut self.a, now, self.reserved), packet(&mut self.b, now, self.reserved));
        deliver(&mut self.b, now, &sa); deliver(&mut self.a, now, &sb);
        for (e, id, l) in [(&self.a, ids.0, self.la), (&self.b, ids.1, self.lb)] {
            assert_eq!((e.state(id), e.slot(id).unwrap().connection.handshake_complete(), e.listener_queue_info(l)), (Ok(State::SynReceived), false, Ok((0, 16))));
        }
        (sa, sb)
    }
    fn fill_quota(&mut self, on_a: bool, now: u64) {
        let (c, s, l, cip, sip, port, ck) = if on_a { (&mut self.b, &mut self.a, self.la, self.ba.ip(), self.aa.ip(), 9000, self.ca) }
            else { (&mut self.a, &mut self.b, self.lb, self.aa.ip(), self.ba.ip(), 9001, self.cb) };
        s.set_listener_fast_open(l, 1).unwrap();
        c.connect_fast_open_with_server_cookie(now, SocketAddr::new(cip, 43000), SocketAddr::new(sip, port), &[], ActiveOpenOptions::from(&c.config.connection), Some(ck)).unwrap();
        deliver(s, now, &packet(c, now, self.reserved)); s.accept(l).unwrap(); packet(s, now, self.reserved);
    }
    fn cached(&self, on_a: bool, now: u64) -> FastOpenCookie {
        let (e, l, r) = if on_a { (&self.a, self.aa.ip(), self.ba.ip()) } else { (&self.b, self.ba.ip(), self.aa.ip()) };
        e.fast_open.as_ref().unwrap().get(now, e.fast_open_lifetime(), l, r).unwrap().cookie
    }
    fn drain_both(&mut self, ids: (ConnectionId, ConnectionId), now: u64, mut ga: Vec<u8>, mut gb: Vec<u8>, len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut buf = [0; 2048];
        for _ in 0..32 {
            if let Ok(n) = self.a.read(ids.0, &mut buf) { ga.extend_from_slice(&buf[..n]); }
            if let Ok(n) = self.b.read(ids.1, &mut buf) { gb.extend_from_slice(&buf[..n]); }
            if ga.len() == len && gb.len() == len { break; }
            pump(&mut self.a, &mut self.b, now, self.reserved);
        }
        (ga, gb)
    }
    fn complete(&mut self, ids: (ConnectionId, ConnectionId), now: u64, at_a: Vec<u8>, at_b: Vec<u8>) {
        pump(&mut self.a, &mut self.b, now, self.reserved);
        assert_eq!((self.a.state(ids.0), self.b.state(ids.1)), (Ok(State::Established), Ok(State::Established)));
        let (ga, gb) = self.drain_both(ids, now, at_a, at_b, 6);
        assert_eq!((ga.as_slice(), gb.as_slice()), (b"from-B".as_slice(), b"from-A".as_slice()));
        let (ma, mb): (Vec<_>, Vec<_>) = ((0..3000).map(|i| (i % 251) as u8).collect(), (0..3000).map(|i| (i % 239) as u8).collect());
        assert_eq!((self.a.write(ids.0, &ma), self.b.write(ids.1, &mb)), (Ok(ma.len()), Ok(mb.len())));
        assert_eq!(self.drain_both(ids, now, Vec::new(), Vec::new(), ma.len()), (mb, ma));
        pump(&mut self.a, &mut self.b, now, self.reserved);
        assert_eq!((self.a.transport_info(ids.0).unwrap().unacked, self.b.transport_info(ids.1).unwrap().unacked), (0, 0));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Explicit live local ListenerId selection authorizes only the first acceptable crossing SYN using current finite listener credentials, protected policy and shared pending/reset-debt limits. Active identity, RFC5681 construction, early reads and frozen rejection remain independent of outgoing cookies; local SYN-ACK cookies require actual departure and never train client request provenance. Two actual Endpoint listeners issue asymmetric credentials, and core/native PacketIo and public-fd tests complete both streams through fallback, expiry, wrap, duplicates, loss and reserved output without false connect completion.
//# A special case is simultaneous open where the SYN receiver is a client in SYN-SENT state. The protocol remains the same because [RFC793] already supports both data in the SYN and simultaneous open.
fn simultaneous_independent_authorities_complete_both_streams() {
    for (v6, reserved, nano) in [(false, false, false), (true, true, true), (true, false, false), (false, true, true)] {
        for linux in [false, cfg!(feature = "tfo-linux-cookie")] {
            let mut p = Peers::new(v6, linux, reserved, nano);
            let ids = p.open(100, true, true);
            let (sa, sb) = p.cross(ids, 100);
            let (mut early_a, mut early_b) = ([0; 2], [0; 3]);
            assert_eq!((p.a.peek(ids.0, &mut early_a), p.a.read(ids.0, &mut early_a), p.b.read(ids.1, &mut early_b)), (Ok(2), Ok(2), Ok(3)));
            for (e, id, l) in [(&mut p.a, ids.0, p.la), (&mut p.b, ids.1, p.lb)] {
                let ev = e.slot_mut(id).unwrap().connection.take_events();
                assert!(e.slot(id).unwrap().fast_open_owner == Some(l) && ev.readable && !ev.connected && e.accept(l).is_err());
            }
            deliver(&mut p.a, 100, &sb); deliver(&mut p.b, 100, &sa);
            assert_eq!((p.a.readable_bytes(ids.0), p.b.readable_bytes(ids.1)), (Ok(4), Ok(3)));
            let (ra, rb) = (packet(&mut p.a, 100, reserved), packet(&mut p.b, 100, reserved));
            for (r, exp) in [(&ra, p.ca), (&rb, p.cb)] {
                let s = parse(r);
                assert_eq!((s.header.flags & (SYN | ACK), s.options.fast_open), (SYN | ACK, (!linux).then_some(exp)));
            }
            assert_eq!(p.cached(true, 100), p.cb);
            deliver(&mut p.a, 100, &rb); deliver(&mut p.b, 100, &ra);
            p.complete(ids, 100, early_a.to_vec(), early_b.to_vec());
        }
    }
}

#[test]
fn simultaneous_plain_final_ack_and_zero_window_repair() {
    for (v6, res, acc_b) in [(false, false, 0usize), (true, true, 4), (false, true, 6)] {
        let (now, mut p) = (100, Peers::new(v6, false, res, false));
        (p.a.config.connection.timestamps, p.b.config.connection.timestamps) = (true, true);
        if acc_b == 0 { p.fill_quota(false, now); }
        let ids = p.open_opts(now, true, true, ActiveOpenOptions { receive_capacity: if acc_b == 4 { 4 } else { 2048 }, ..ActiveOpenOptions::from(&p.b.config.connection) });
        let (sa, _) = p.cross(ids, now); let (iss, mut prefix) = (parse(&sa).header.sequence, [0; 2]);
        assert_eq!((p.a.readable_bytes(ids.0), p.b.readable_bytes(ids.1), p.a.read(ids.0, &mut prefix)), (Ok(6), Ok(acc_b), Ok(2)));
        deliver(&mut p.b, now, &packet(&mut p.a, now, res));
        let final_ack = packet(&mut p.b, now, res); let s = parse(&final_ack);
        assert_eq!((p.b.state(ids.1), s.header.flags & (SYN | ACK), s.header.acknowledgment), (Ok(State::Established), ACK, iss.wrapping_add(1 + acc_b as u32)));
        for bad in 0..4 {
            let (mut h, mut raw) = (s.header, s.raw_options.to_vec());
            match bad { 0 => h.sequence = h.sequence.wrapping_sub(1), 1 => h.acknowledgment = iss.wrapping_add(8), 2 => h.acknowledgment = iss, _ => { let (v, e) = s.options.timestamps.unwrap(); raw = ts_opt(v.wrapping_sub(1), e).to_vec(); } }
            deliver(&mut p.a, now, &rewrite(&final_ack, h, &raw, &[]));
            assert_eq!(p.a.state(ids.0), Ok(State::SynReceived)); while poll(&mut p.a, now, res).is_some() {}
        }
        deliver(&mut p.a, now, &final_ack);
        let (at_a, at_b) = p.drain_both(ids, now, prefix.to_vec(), Vec::new(), 6);
        assert_eq!((p.a.state(ids.0), at_a.as_slice(), at_b.as_slice(), p.a.can_defer_scoped_fast_open(now, p.aa.ip(), p.ba, None, Some(p.cb), FastOpenClientPolicy::RequireCookie).unwrap()),
            (Ok(State::Established), b"from-B".as_slice(), b"from-A".as_slice(), true));
    }
    let mut p = Peers::new(false, false, true, false);
    let (opts, da, db) = (ActiveOpenOptions { receive_capacity: 128, ..ActiveOpenOptions::from(&p.a.config.connection) }, vec![17; 400], vec![29; 400]);
    let (a, _) = p.a.connect_fast_open_with_receive_authority(100, p.aa, p.ba, &da, opts, None, FastOpenClientPolicy::RequireCookie, Some(p.la)).unwrap();
    let (b, _) = p.b.connect_fast_open_with_receive_authority(100, p.ba, p.aa, &db, opts, None, FastOpenClientPolicy::RequireCookie, Some(p.lb)).unwrap();
    p.cross((a, b), 100);
    let (ra, rb) = (packet(&mut p.a, 100, true), packet(&mut p.b, 100, true));
    assert_eq!((parse(&ra).header.window, parse(&rb).header.window), (0, 0));
    deliver(&mut p.a, 100, &rb); deliver(&mut p.b, 100, &ra);
    for e in [&mut p.a, &mut p.b] { assert!(parse(&packet(e, 100, true)).payload.is_empty() && poll(e, 100, true).is_none()); }
    assert_eq!(p.drain_both((a, b), 100, Vec::new(), Vec::new(), 400), (db, da));
}

#[test]
fn simultaneous_rejection_matrix_and_protected_policies() {
    for mode in ["none", "disabled", "revoked", "expired", "wrong-codec", "outgoing-only", "quota", "stale", "malformed"] {
        let (mut p, now) = (Peers::new(false, false, mode == "quota", false), if mode == "expired" { crate::fast_open::LIFETIME_US * 2 } else { 100 });
        if mode == "quota" { p.fill_quota(true, now); }
        let ids = p.open(now, mode != "none", true);
        if mode == "disabled" { p.a.set_listener_fast_open(p.la, 0).unwrap(); }
        if mode == "revoked" { p.a.set_fast_open_hmac_key([88; 32]); }
        if mode == "stale" { p.a.close_listener(p.la).unwrap(); p.a.cleanup_one(); tfo_listener(&mut p.a, SocketAddr::new(p.aa.ip(), 9000), 4); }
        let (sa, mut sb) = (packet(&mut p.a, now, p.reserved), packet(&mut p.b, now, p.reserved));
        if ["wrong-codec", "outgoing-only", "malformed"].contains(&mode) {
            let s = parse(&sb);
            sb = rewrite(&sb, s.header, &fo_ts_opts(&[2, 4, 5, 180], if mode == "outgoing-only" { p.cb.as_bytes() } else { &[1, 2, 3, 4] }, s.options.timestamps), s.payload);
            if mode == "malformed" { let at = sb.1.iter().enumerate().skip(20).find(|(_, x)| **x == 34).unwrap().0; sb.1[at + 1] = 1; repair_cache_checksum(sb.0, &mut sb.1); }
        }
        deliver(&mut p.a, now, &sb); deliver(&mut p.b, now, &sa);
        assert_eq!((p.a.readable_bytes(ids.0), p.b.readable_bytes(ids.1)), (Ok(0), Ok(if mode == "expired" { 0 } else { 6 })), "{mode}");
        if mode != "none" && mode != "stale" { p.a.set_listener_fast_open(p.la, 4).unwrap(); p.a.set_listener_fast_open_early_data_policy(p.la, crate::FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); }
        let o = parse(&sb); deliver(&mut p.a, now, &rewrite(&sb, o.header, &fo_ts_opts(&[], p.ca.as_bytes(), o.options.timestamps), b"forged"));
        assert_eq!(p.a.readable_bytes(ids.0), Ok(0)); p.complete(ids, now, vec![], vec![]);
    }
    for mask in [0u8, 1, 2, 3] {
        let mut p = Peers::new(false, false, mask == 3, false);
        for (e, l, prot) in [(&mut p.a, p.la, mask & 1 != 0), (&mut p.b, p.lb, mask & 2 != 0)] {
            if prot { e.set_listener_fast_open_early_data_policy(l, crate::FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); }
        }
        let (opts, pol) = (ActiveOpenOptions::from(&p.a.config.connection), |x| if x { FastOpenClientPolicy::ApplicationProtected } else { FastOpenClientPolicy::RequireCookie });
        let (a, _) = p.a.connect_fast_open_with_receive_authority(100, p.aa, p.ba, b"from-A", opts, None, pol(mask & 2 != 0), Some(p.la)).unwrap();
        let (b, _) = p.b.connect_fast_open_with_receive_authority(100, p.ba, p.aa, b"from-B", opts, None, pol(mask & 1 != 0), Some(p.lb)).unwrap();
        p.cross((a, b), 100); assert_eq!((p.a.readable_bytes(a), p.b.readable_bytes(b)), (Ok(6), Ok(6))); p.complete((a, b), 100, vec![], vec![]);
    }
}

#[test]
fn simultaneous_rto_reserved_response_revocation_and_replacement_cache() {
    for res in [false, true] {
        let mut p = Peers::new(false, false, res, false); let ids = p.open(100, true, true);
        deliver(&mut p.a, 100, &packet(&mut p.b, 100, res)); let ra = packet(&mut p.a, 100, res);
        let dl = p.a.next_deadline().unwrap(); p.a.on_timeout(dl, 128).unwrap();
        assert!(parse(&ra).options.fast_open == Some(p.ca) && parse(&packet(&mut p.a, dl, res)).options.fast_open.is_none()
            && p.a.can_defer_scoped_fast_open(dl, p.aa.ip(), p.ba, None, Some(p.cb), FastOpenClientPolicy::RequireCookie).unwrap());
        deliver(&mut p.b, dl, &ra); p.complete(ids, dl, vec![], vec![]);
    }
    let mut p = Peers::new(false, false, true, false); let ids = p.open(100, true, true);
    let (sa, sb) = (packet(&mut p.a, 100, true), packet(&mut p.b, 100, true)); deliver(&mut p.b, 100, &sa);
    let (_, _, tok) = res_poll(&mut p.b, 100, Some(ids.1));
    assert_eq!(p.b.input(100, sa.0, &sa.1), Err(EndpointError::OutputReserved)); p.b.reject_unsubmitted(tok).unwrap();
    let (resp, _, tok) = res_poll(&mut p.b, 100, Some(ids.1));
    p.b.set_fast_open_hmac_key([99; 32]); p.b.close_listener(p.lb).unwrap(); assert!(p.b.accept_transmit(100, tok).unwrap());
    deliver(&mut p.a, 100, &sb); deliver(&mut p.a, 100, &resp); p.complete(ids, 100, vec![], vec![]);
    let mut p = Peers::new(false, false, false, false); let ids = p.open(100, true, true);
    let (sa, sb) = (packet(&mut p.a, 100, false), packet(&mut p.b, 100, false));
    p.a.set_fast_open_hmac_key([71; 32]); p.b.set_fast_open_hmac_key([89; 32]);
    deliver(&mut p.a, 100, &sb); deliver(&mut p.b, 100, &sa);
    let (ra, rb) = (packet(&mut p.a, 100, false), packet(&mut p.b, 100, false));
    let (fa, fb, s) = (parse(&ra).options.fast_open.unwrap(), parse(&rb).options.fast_open.unwrap(), parse(&rb));
    deliver(&mut p.a, 100, &rewrite(&rb, wire::Header { sequence: s.header.sequence.wrapping_add(1), ..s.header }, s.raw_options, &[]));
    deliver(&mut p.a, 100, &rewrite(&rb, wire::Header { acknowledgment: s.header.acknowledgment.wrapping_add(10000), ..s.header }, s.raw_options, &[]));
    assert_eq!(p.cached(true, 100), p.cb); deliver(&mut p.a, 100, &rb); deliver(&mut p.b, 100, &ra);
    assert_eq!((p.cached(true, 100), p.cached(false, 100)), (fb, fa)); p.complete(ids, 100, vec![], vec![]);
    let mut p = Peers::new(false, false, true, false); let ids = p.open(100, true, true);
    assert!(p.a.poll_reserved_transmit_for(100, ids.0, &mut [0; 1], 128).is_err());
    let ((_, _, tok), sb) = (res_poll(&mut p.a, 100, Some(ids.0)), packet(&mut p.b, 100, true));
    assert_eq!(p.a.input(100, sb.0, &sb.1), Err(EndpointError::OutputReserved));
    p.a.reject_unsubmitted(tok).unwrap(); assert!(p.a.abandon_transmit(tok).unwrap() && p.a.state(ids.0) == Ok(State::Closed));
}

#[test]
fn simultaneous_reset_debt_ordinary_open_controls_and_metadata() {
    let mut p = Peers::new(false, false, false, false); p.a.set_listener_fast_open(p.la, 1).unwrap();
    let ids = p.open(100, true, true); let (_, sb) = p.cross(ids, 100);
    let (s, next) = (parse(&sb), parse(&sb).header.sequence.wrapping_add(7));
    deliver(&mut p.a, 100, &rewrite(&sb, seg_hdr(s.header.source_port, s.header.destination_port, next.wrapping_add(1), 0, RST, 0), &[], &[]));
    assert_eq!((p.a.state(ids.0), p.a.read(ids.0, &mut [0; 6])), (Ok(State::SynReceived), Ok(6)));
    deliver(&mut p.a, 100, &rewrite(&sb, seg_hdr(s.header.source_port, s.header.destination_port, next, 0, RST, 0), &[], &[]));
    assert_eq!(p.a.listener(p.la).unwrap().reset_debt, 1); packet(&mut p.b, 100, false);
    p.b.connect_fast_open_with_server_cookie(100, SocketAddr::new(p.ba.ip(), 43000), SocketAddr::new(p.aa.ip(), 9000), b"blocked", ActiveOpenOptions::from(&p.b.config.connection), Some(p.ca)).unwrap();
    deliver(&mut p.a, 100, &packet(&mut p.b, 100, false)); let exp = p.a.listener(p.la).unwrap().reset_debt_expiry.unwrap();
    assert!(p.a.accept(p.la).is_err() && p.a.listeners[p.la.slot].as_mut().unwrap().reset_debt(exp) == 0);
    p.a.close_listener(p.la).unwrap(); while p.a.listeners[p.la.slot].is_some() { p.a.cleanup_one(); }
    let wc = p.a.listen("0.0.0.0:9009".parse().unwrap(), 4).unwrap();
    assert!(p.a.validate_fast_open_receive_authority(p.la, p.aa.ip()).is_err() && p.a.validate_fast_open_receive_authority(wc, p.aa.ip()).is_ok() && p.a.validate_fast_open_receive_authority(wc, "2001:db8::1".parse().unwrap()).is_err());
    for (ord, fin) in [(true, true), (false, true), (false, false)] {
        let mut p = Peers::new(false, false, false, false); let opts = ActiveOpenOptions::from(&p.a.config.connection);
        let (a, _b) = if ord { (p.a.connect_with_receive_authority(100, p.aa, p.ba, opts, Some(p.la)).unwrap(), p.b.connect_with_receive_authority(100, p.ba, p.aa, opts, None).unwrap()) } else { p.open(100, true, true) };
        let ((sa, sb), mut out) = ((packet(&mut p.a, 100, false), packet(&mut p.b, 100, false)), [0; 8]); let s = parse(&sb);
        let flagged = rewrite(&sb, wire::Header { flags: s.header.flags | wire::PSH | wire::URG | if fin { wire::FIN } else { 0 }, urgent_pointer: 4, ..s.header }, s.raw_options, if ord { b"abc" } else { b"from-B" });
        while p.a.next_event().is_some() {} deliver(&mut p.a, 100, &flagged);
        if ord {
            assert_eq!(p.a.readable_bytes(a), Ok(0)); packet(&mut p.a, 100, false); deliver(&mut p.b, 100, &sa); deliver(&mut p.a, 100, &packet(&mut p.b, 100, false));
            assert!(p.a.slot(a).unwrap().connection.handshake_complete() && (p.a.read(a, &mut out), p.a.read(a, &mut out)) == (Ok(3), Ok(0)));
        } else {
            let (mut pushed, mut hc, mut urg) = (false, false, None);
            while let Some(Event::Connection(_, ev)) = p.a.next_event() { assert!(!ev.connected); pushed |= ev.pushed; hc |= ev.half_closed; urg = urg.or(ev.urgent); }
            assert!(pushed && hc == fin && urg == Some(3) && p.a.read(a, &mut out) == Ok(3) && &out[..3] == b"fro");
            assert_eq!((p.a.urgent_remaining(a), p.a.read(a, &mut out[3..]), &out[..6]), (Ok(0), Ok(3), &b"from-B"[..]));
            if fin { assert_eq!(p.a.read(a, &mut out), Ok(0)); }
        }
    }
    let mut p = Peers::new(false, false, true, true);
    let opts = ActiveOpenOptions { receive_capacity: 4, ..ActiveOpenOptions::from(&p.a.config.connection) };
    let (a, _) = p.a.connect_fast_open_with_receive_authority(100, p.aa, p.ba, b"from-A", opts, None, FastOpenClientPolicy::RequireCookie, Some(p.la)).unwrap();
    p.b.connect_fast_open_with_receive_authority(100, p.ba, p.aa, b"from-B", opts, None, FastOpenClientPolicy::RequireCookie, Some(p.lb)).unwrap();
    p.a.set_rx_timestamp_capacity(a, 8).unwrap(); let (sa, sb) = (packet(&mut p.a, 100, true), packet(&mut p.b, 100, true));
    let stamp = crate::RxTimestamp { value: 123, clock: crate::TimestampClock::RealtimeNanoseconds };
    p.a.input_with_metadata(100, sb.0, 0, Ipv4Options::default(), &sb.1, crate::RxPacketMetadata { timestamps: crate::RxPacketTimestamps { software: Some(stamp), ..Default::default() }, ..Default::default() }).unwrap();
    assert_eq!((p.a.readable_bytes(a), p.a.peek_rx_timestamps(a, 2).unwrap().unwrap().timestamps.software), (Ok(4), Some(stamp)));
    deliver(&mut p.b, 100, &sa); p.a.close_listener(p.la).unwrap(); p.a.cleanup_one();
    assert_eq!(p.a.state(a), Ok(State::SynReceived)); p.a.abort(a).unwrap(); assert!(p.a.slot(a).unwrap().fast_open_owner.is_none());
}

#[test]
fn a_crossing_opener_takes_an_ack_though_the_peers_syn_ack_was_lost() {
    let (now, mut a, mut b) = (100, endpoint(11, false, true), endpoint(29, false, false));
    let (aa, ba): (SocketAddr, SocketAddr) = ("192.0.2.1:42000".parse().unwrap(), "192.0.2.2:42001".parse().unwrap());
    let (ia, ib) = (a.connect(now, aa, ba).unwrap(), b.connect(now, ba, aa).unwrap());
    let (sa, sb) = (packet(&mut a, now, true), packet(&mut b, now, false));
    deliver(&mut a, now, &sb); deliver(&mut b, now, &sa);
    assert_eq!((a.state(ia), b.state(ib)), (Ok(State::SynReceived), Ok(State::SynReceived)));
    assert_eq!(parse(&packet(&mut b, now, false)).header.flags & (SYN | ACK), SYN | ACK); // lost
    let (mut out, mut reply) = ([0; 128], None);
    let sent = a.offer_fresh_transmit(now, ia, &mut out, 0, true, |f| {
        reply = Some((f.packet().ip, f.header_frame().to_vec()));
        Some(crate::test_support::receipt_for(20, f.header_len(), true))
    });
    assert!(matches!(sent, Ok(crate::FreshPoll::Submitted { .. })));
    let reply = reply.unwrap(); assert_eq!(parse(&reply).header.flags & (SYN | ACK), SYN | ACK);
    deliver(&mut b, now, &reply);
    let (_, ack) = packet(&mut b, now, false); assert_eq!((b.state(ib), ack[13] & (SYN | ACK)), (Ok(State::Established), ACK));
    // By the route that finds the connection without a look at its state.
    let taken = a.input_ipv4_tcp_with_hash(now, [192, 0, 2, 2].into(), [192, 0, 2, 1].into(), 0, 0, &ack, None, Default::default());
    assert_eq!((taken, a.state(ia)), (Ok(InputDisposition::Processed), Ok(State::Established)));
}
