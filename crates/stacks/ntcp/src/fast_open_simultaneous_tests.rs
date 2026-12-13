extern crate std;

use super::*;
use crate::test_support::seg_hdr;
use crate::{CallerTimebase, FastOpenClientPolicy, InitialWindow, wire::FastOpenCookie};
use std::{vec, vec::Vec};

type Packet = (IpMetadata, Vec<u8>);

fn poll(e: &mut Endpoint, now: u64, reserved: bool) -> Option<Packet> {
    let mut bytes = [0; 4096];
    let (out, ticket) = if reserved {
        e.poll_reserved_transmit(now, &mut bytes, 128).unwrap()
    } else {
        (e.poll_transmit(now, &mut bytes, 128).unwrap(), None)
    };
    let tx = out.packet?;
    if let Some(t) = ticket {
        assert!(e.accept_transmit(now, t).unwrap());
    }
    Some((tx.ip, bytes[..tx.len].to_vec()))
}

fn packet(e: &mut Endpoint, now: u64, reserved: bool) -> Packet {
    poll(e, now, reserved).expect("physical packet")
}

fn parse(p: &Packet) -> wire::Segment<'_> {
    wire::parse(p.0, &p.1).unwrap()
}

fn deliver(e: &mut Endpoint, now: u64, p: &Packet) {
    assert_eq!(e.input(now, p.0, &p.1).unwrap(), InputDisposition::Processed);
}

fn rewrite(p: &Packet, header: wire::Header, options: &[u8], payload: &[u8]) -> Packet {
    let mut bytes = vec![0; 60 + payload.len()];
    let n = wire::encode(p.0, header, options, payload, &mut bytes).unwrap();
    bytes.truncate(n);
    (p.0, bytes)
}

fn pump(a: &mut Endpoint, b: &mut Endpoint, now: u64, reserved: bool) {
    for _ in 0..128 {
        let (x, y) = (poll(a, now, reserved), poll(b, now, reserved));
        if x.is_none() && y.is_none() {
            return;
        }
        if let Some(p) = x { deliver(b, now, &p); }
        if let Some(p) = y { deliver(a, now, &p); }
    }
    panic!("exchange did not quiesce");
}

fn endpoint(key: u8, nano: bool, reserved: bool) -> Endpoint {
    let mut e = Endpoint::new(
        EndpointConfig {
            max_connections: 32,
            max_listeners: 4,
            connection: crate::ConnectionConfig {
                mss: 1460,
                initial_window: InitialWindow::Iw10,
                timebase: CallerTimebase {
                    units_per_second: if nano { 1_000_000_000 } else { 1_000_000 },
                    ..Default::default()
                },
                send_capacity: 8192,
                receive_capacity: 2048,
                nagle: false,
                delayed_ack_us: 0,
                ..Default::default()
            },
            ..Default::default()
        },
        [key; 32],
        0,
        |_| true,
    )
    .unwrap();
    e.enable_fast_open().unwrap();
    if reserved {
        e.enable_output_reservations().unwrap();
    }
    e
}

fn warm(
    client: &mut Endpoint,
    server: &mut Endpoint,
    local: SocketAddr,
    remote: SocketAddr,
    listener: ListenerId,
    reserved: bool,
) -> FastOpenCookie {
    assert_eq!(client.connect_fast_open(0, local, remote, &[]).unwrap().1, 0);
    let syn = packet(client, 0, reserved);
    deliver(server, 0, &syn);
    let reply = packet(server, 0, reserved);
    let cookie = parse(&reply).options.fast_open.unwrap();
    deliver(client, 0, &reply);
    deliver(server, 0, &packet(client, 0, reserved));
    let _ = server.accept(listener).unwrap();
    cookie
}

struct Peers {
    a: Endpoint,
    b: Endpoint,
    la: ListenerId,
    lb: ListenerId,
    aa: SocketAddr,
    ba: SocketAddr,
    ca: FastOpenCookie,
    cb: FastOpenCookie,
    reserved: bool,
}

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
        let la = a.listen(SocketAddr::new(aa.ip(), 9000), 16).unwrap();
        let lb = b.listen(SocketAddr::new(ba.ip(), 9001), 16).unwrap();
        a.set_listener_fast_open(la, 4).unwrap();
        b.set_listener_fast_open(lb, 4).unwrap();
        let cb = warm(&mut a, &mut b, SocketAddr::new(aa.ip(), 41000), SocketAddr::new(ba.ip(), 9001), lb, reserved);
        let ca = warm(&mut b, &mut a, SocketAddr::new(ba.ip(), 41001), SocketAddr::new(aa.ip(), 9000), la, reserved);
        assert_ne!(ca, cb);
        Self { a, b, la, lb, aa, ba, ca, cb, reserved }
    }

    fn open_opts(&mut self, now: u64, select_a: bool, select_b: bool, peer_opts: ActiveOpenOptions) -> (ConnectionId, ConnectionId) {
        let opts = ActiveOpenOptions::from(&self.a.config.connection);
        for (e, local, remote) in [(&mut self.a, self.aa, self.ba), (&mut self.b, self.ba, self.aa)] {
            let tag = e.digest(b"ntcp initial sequence", crate::ScopedTuple::unscoped(Tuple { local, remote }));
            let unit = e.config.connection.timebase.ticks_from_us(4);
            let ticks = (now / unit).saturating_sub(e.last_isn_time / unit).max(1);
            e.isn_clock = (u32::MAX - 4)
                .wrapping_sub(u32::from_be_bytes(tag[..4].try_into().unwrap()))
                .wrapping_sub(ticks as u32);
        }
        let (a, na) = self.a.connect_fast_open_with_receive_authority(
            now, self.aa, self.ba, b"from-A", opts, Some(self.cb),
            FastOpenClientPolicy::RequireCookie, select_a.then_some(self.la),
        ).unwrap();
        let (b, nb) = self.b.connect_fast_open_with_receive_authority(
            now, self.ba, self.aa, b"from-B", peer_opts, Some(self.ca),
            FastOpenClientPolicy::RequireCookie, select_b.then_some(self.lb),
        ).unwrap();
        assert_eq!((na, nb), (6, 6));
        for (e, id, sel) in [(&self.a, a, select_a), (&self.b, b, select_b)] {
            let info = e.transport_info(id).unwrap();
            assert_eq!(info.cwnd, info.mss * if sel { 3 } else { 10 });
        }
        (a, b)
    }

    fn open(&mut self, now: u64, select_a: bool, select_b: bool) -> (ConnectionId, ConnectionId) {
        let o = ActiveOpenOptions::from(&self.b.config.connection);
        self.open_opts(now, select_a, select_b, o)
    }

    fn cross(&mut self, ids: (ConnectionId, ConnectionId), now: u64) -> (Packet, Packet) {
        let (sa, sb) = (packet(&mut self.a, now, self.reserved), packet(&mut self.b, now, self.reserved));
        deliver(&mut self.b, now, &sa);
        deliver(&mut self.a, now, &sb);
        for (e, id, l) in [(&self.a, ids.0, self.la), (&self.b, ids.1, self.lb)] {
            assert_eq!(e.state(id), Ok(State::SynReceived));
            assert!(!e.slot(id).unwrap().connection.handshake_complete());
            assert_eq!(e.listener_queue_info(l), Ok((0, 16)));
        }
        (sa, sb)
    }

    fn complete(&mut self, ids: (ConnectionId, ConnectionId), now: u64, mut at_a: Vec<u8>, mut at_b: Vec<u8>) {
        pump(&mut self.a, &mut self.b, now, self.reserved);
        assert_eq!((self.a.state(ids.0), self.b.state(ids.1)), (Ok(State::Established), Ok(State::Established)));
        let mut buf = [0; 2048];
        if let Ok(n) = self.a.read(ids.0, &mut buf) { at_a.extend_from_slice(&buf[..n]); }
        if let Ok(n) = self.b.read(ids.1, &mut buf) { at_b.extend_from_slice(&buf[..n]); }
        assert_eq!((at_a.as_slice(), at_b.as_slice()), (b"from-B".as_slice(), b"from-A".as_slice()));
        let more_a: Vec<_> = (0..3000).map(|i| (i % 251) as u8).collect();
        let more_b: Vec<_> = (0..3000).map(|i| (i % 239) as u8).collect();
        assert_eq!(self.a.write(ids.0, &more_a), Ok(more_a.len()));
        assert_eq!(self.b.write(ids.1, &more_b), Ok(more_b.len()));
        let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
        for _ in 0..32 {
            pump(&mut self.a, &mut self.b, now, self.reserved);
            if let Ok(n) = self.a.read(ids.0, &mut buf) { got_a.extend_from_slice(&buf[..n]); }
            if let Ok(n) = self.b.read(ids.1, &mut buf) { got_b.extend_from_slice(&buf[..n]); }
            if got_a.len() == more_b.len() && got_b.len() == more_a.len() { break; }
        }
        assert_eq!((got_a, got_b), (more_b, more_a));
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
            assert_eq!(p.a.peek(ids.0, &mut early_a), Ok(2));
            assert_eq!(p.a.read(ids.0, &mut early_a), Ok(2));
            assert_eq!(p.b.read(ids.1, &mut early_b), Ok(3));
            for (e, id, l) in [(&mut p.a, ids.0, p.la), (&mut p.b, ids.1, p.lb)] {
                assert_eq!(e.slot(id).unwrap().fast_open_owner, Some(l));
                let ev = e.slot_mut(id).unwrap().connection.take_events();
                assert!(ev.readable && !ev.connected);
                assert!(e.accept(l).is_err());
            }
            deliver(&mut p.a, 100, &sb);
            deliver(&mut p.b, 100, &sa);
            assert_eq!((p.a.readable_bytes(ids.0), p.b.readable_bytes(ids.1)), (Ok(4), Ok(3)));
            let (ra, rb) = (packet(&mut p.a, 100, reserved), packet(&mut p.b, 100, reserved));
            for (r, exp) in [(&ra, p.ca), (&rb, p.cb)] {
                let s = parse(r);
                assert_eq!(s.header.flags & (SYN | ACK), SYN | ACK);
                assert_eq!(s.options.fast_open, if linux { None } else { Some(exp) });
            }
            assert_eq!(p.a.fast_open.as_ref().unwrap().get(100, p.a.fast_open_lifetime(), p.aa.ip(), p.ba.ip()).unwrap().cookie, p.cb);
            deliver(&mut p.a, 100, &rb);
            deliver(&mut p.b, 100, &ra);
            p.complete(ids, 100, early_a.to_vec(), early_b.to_vec());
        }
    }
}

#[test]
fn simultaneous_plain_final_ack_and_zero_window_repair() {
    for (v6, reserved, acc_b) in [(false, false, 0usize), (true, true, 4), (false, true, 6)] {
        let now = 100;
        let mut p = Peers::new(v6, false, reserved, false);
        p.a.config.connection.timestamps = true;
        p.b.config.connection.timestamps = true;
        if acc_b == 0 {
            p.b.set_listener_fast_open(p.lb, 1).unwrap();
            let opts = ActiveOpenOptions::from(&p.a.config.connection);
            p.a.connect_fast_open_with_server_cookie(now, SocketAddr::new(p.aa.ip(), 43000), SocketAddr::new(p.ba.ip(), 9001), &[], opts, Some(p.cb)).unwrap();
            deliver(&mut p.b, now, &packet(&mut p.a, now, reserved));
            let _ = p.b.accept(p.lb).unwrap();
            let _ = packet(&mut p.b, now, reserved);
        }
        let opts = ActiveOpenOptions { receive_capacity: if acc_b == 4 { 4 } else { 2048 }, ..ActiveOpenOptions::from(&p.b.config.connection) };
        let ids = p.open_opts(now, true, true, opts);
        let (sa, _) = p.cross(ids, now);
        let iss = parse(&sa).header.sequence;
        assert_eq!((p.a.readable_bytes(ids.0), p.b.readable_bytes(ids.1)), (Ok(6), Ok(acc_b)));
        let mut prefix = [0; 2];
        assert_eq!(p.a.read(ids.0, &mut prefix), Ok(2));
        let ra = packet(&mut p.a, now, reserved);
        deliver(&mut p.b, now, &ra);
        assert_eq!(p.b.state(ids.1), Ok(State::Established));
        let final_ack = packet(&mut p.b, now, reserved);
        let s = parse(&final_ack);
        assert_eq!(s.header.flags & (SYN | ACK), ACK);
        assert_eq!(s.header.acknowledgment, iss.wrapping_add(1 + acc_b as u32));
        // Invalid final ACKs keep SynReceived.
        for bad_kind in 0..4 {
            let mut h = s.header;
            let mut opts_raw = s.raw_options.to_vec();
            match bad_kind {
                0 => h.sequence = h.sequence.wrapping_sub(1),
                1 => h.acknowledgment = iss.wrapping_add(8),
                2 => h.acknowledgment = iss,
                _ => {
                    let (v, e) = s.options.timestamps.unwrap();
                    opts_raw = vec![1, 1, 8, 10];
                    opts_raw.extend_from_slice(&v.wrapping_sub(1).to_be_bytes());
                    opts_raw.extend_from_slice(&e.to_be_bytes());
                }
            }
            deliver(&mut p.a, now, &rewrite(&final_ack, h, &opts_raw, &[]));
            assert_eq!(p.a.state(ids.0), Ok(State::SynReceived));
            while poll(&mut p.a, now, reserved).is_some() {}
        }
        deliver(&mut p.a, now, &final_ack);
        assert_eq!(p.a.state(ids.0), Ok(State::Established));
        let (mut at_a, mut at_b, mut buf) = (prefix.to_vec(), Vec::new(), [0; 16]);
        for _ in 0..16 {
            if let Ok(n) = p.a.read(ids.0, &mut buf) { at_a.extend_from_slice(&buf[..n]); }
            if let Ok(n) = p.b.read(ids.1, &mut buf) { at_b.extend_from_slice(&buf[..n]); }
            pump(&mut p.a, &mut p.b, now, reserved);
            if at_a.len() == 6 && at_b.len() == 6 { break; }
        }
        assert_eq!((at_a.as_slice(), at_b.as_slice()), (b"from-B".as_slice(), b"from-A".as_slice()));
        assert!(p.a.can_defer_scoped_fast_open(now, p.aa.ip(), p.ba, None, Some(p.cb), FastOpenClientPolicy::RequireCookie).unwrap());
    }
    // Zero-window SYN-ACK blocks repair until real reads reopen space.
    let mut p = Peers::new(false, false, true, false);
    let opts = ActiveOpenOptions { receive_capacity: 128, ..ActiveOpenOptions::from(&p.a.config.connection) };
    let (data_a, data_b) = (vec![17; 400], vec![29; 400]);
    let (a, _) = p.a.connect_fast_open_with_receive_authority(100, p.aa, p.ba, &data_a, opts, None, FastOpenClientPolicy::RequireCookie, Some(p.la)).unwrap();
    let (b, _) = p.b.connect_fast_open_with_receive_authority(100, p.ba, p.aa, &data_b, opts, None, FastOpenClientPolicy::RequireCookie, Some(p.lb)).unwrap();
    let _ = p.cross((a, b), 100);
    let (ra, rb) = (packet(&mut p.a, 100, true), packet(&mut p.b, 100, true));
    assert_eq!((parse(&ra).header.window, parse(&rb).header.window), (0, 0));
    deliver(&mut p.a, 100, &rb);
    deliver(&mut p.b, 100, &ra);
    for e in [&mut p.a, &mut p.b] {
        assert!(parse(&packet(e, 100, true)).payload.is_empty());
        assert!(poll(e, 100, true).is_none());
    }
    let (mut ga, mut gb, mut buf) = (Vec::new(), Vec::new(), [0; 128]);
    for _ in 0..16 {
        if let Ok(n) = p.a.read(a, &mut buf) { ga.extend_from_slice(&buf[..n]); }
        if let Ok(n) = p.b.read(b, &mut buf) { gb.extend_from_slice(&buf[..n]); }
        pump(&mut p.a, &mut p.b, 100, true);
        if ga.len() == 400 && gb.len() == 400 { break; }
    }
    assert_eq!((ga, gb), (data_b, data_a));
}

#[test]
fn simultaneous_rejection_matrix_and_protected_policies() {
    for mode in ["none", "disabled", "revoked", "expired", "wrong-codec", "outgoing-only", "quota", "stale", "malformed"] {
        let mut p = Peers::new(false, false, mode == "quota", false);
        let now = if mode == "expired" { crate::fast_open::LIFETIME_US * 2 } else { 100 };
        if mode == "quota" {
            p.a.set_listener_fast_open(p.la, 1).unwrap();
            let opts = ActiveOpenOptions::from(&p.b.config.connection);
            p.b.connect_fast_open_with_server_cookie(now, SocketAddr::new(p.ba.ip(), 43000), SocketAddr::new(p.aa.ip(), 9000), &[], opts, Some(p.ca)).unwrap();
            deliver(&mut p.a, now, &packet(&mut p.b, now, p.reserved));
            let _ = p.a.accept(p.la).unwrap();
            let _ = packet(&mut p.a, now, p.reserved);
        }
        let ids = p.open(now, mode != "none", true);
        if mode == "disabled" { p.a.set_listener_fast_open(p.la, 0).unwrap(); }
        if mode == "revoked" { p.a.set_fast_open_hmac_key([88; 32]); }
        if mode == "stale" {
            p.a.close_listener(p.la).unwrap();
            p.a.cleanup_one();
            let repl = p.a.listen(SocketAddr::new(p.aa.ip(), 9000), 16).unwrap();
            p.a.set_listener_fast_open(repl, 4).unwrap();
        }
        let sa = packet(&mut p.a, now, p.reserved);
        let mut sb = packet(&mut p.b, now, p.reserved);
        if ["wrong-codec", "outgoing-only", "malformed"].contains(&mode) {
            let syn = parse(&sb);
            let cookie = if mode == "outgoing-only" { p.cb.as_bytes() } else { &[1, 2, 3, 4] };
            let mut raw = vec![2, 4, 5, 180, 34, (cookie.len() + 2) as u8];
            raw.extend_from_slice(cookie);
            raw.resize(raw.len().next_multiple_of(4), 1);
            if let Some((v, e)) = syn.options.timestamps {
                raw.extend_from_slice(&[1, 1, 8, 10]);
                raw.extend_from_slice(&v.to_be_bytes());
                raw.extend_from_slice(&e.to_be_bytes());
            }
            sb = rewrite(&sb, syn.header, &raw, syn.payload);
            if mode == "malformed" {
                let at = sb.1.iter().enumerate().skip(20).find(|(_, x)| **x == 34).unwrap().0;
                sb.1[at + 1] = 1;
                sb.1[16..18].fill(0);
                let sum = wire::checksum(sb.0, &sb.1).unwrap();
                sb.1[16..18].copy_from_slice(&sum.to_be_bytes());
            }
        }
        deliver(&mut p.a, now, &sb);
        deliver(&mut p.b, now, &sa);
        assert_eq!(p.a.readable_bytes(ids.0), Ok(0), "{mode}");
        assert_eq!(p.b.readable_bytes(ids.1), Ok(if mode == "expired" { 0 } else { 6 }), "{mode}");
        if mode != "none" && mode != "stale" {
            p.a.set_listener_fast_open(p.la, 4).unwrap();
            p.a.set_listener_fast_open_early_data_policy(p.la, crate::FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
        }
        let orig = parse(&sb);
        let mut raw = vec![34, (p.ca.as_bytes().len() + 2) as u8];
        raw.extend_from_slice(p.ca.as_bytes());
        raw.resize(raw.len().next_multiple_of(4), 1);
        if let Some((v, e)) = orig.options.timestamps {
            raw.extend_from_slice(&[1, 1, 8, 10]);
            raw.extend_from_slice(&v.to_be_bytes());
            raw.extend_from_slice(&e.to_be_bytes());
        }
        deliver(&mut p.a, now, &rewrite(&sb, orig.header, &raw, b"forged"));
        assert_eq!(p.a.readable_bytes(ids.0), Ok(0));
        p.complete(ids, now, vec![], vec![]);
    }
    // Mixed/protected policies are independent.
    for mask in [0u8, 1, 2, 3] {
        let mut p = Peers::new(false, false, mask == 3, false);
        for (e, l, prot) in [(&mut p.a, p.la, mask & 1 != 0), (&mut p.b, p.lb, mask & 2 != 0)] {
            if prot {
                e.set_listener_fast_open_early_data_policy(l, crate::FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
            }
        }
        let opts = ActiveOpenOptions::from(&p.a.config.connection);
        let pol = |x| if x { FastOpenClientPolicy::ApplicationProtected } else { FastOpenClientPolicy::RequireCookie };
        let (a, _) = p.a.connect_fast_open_with_receive_authority(100, p.aa, p.ba, b"from-A", opts, None, pol(mask & 2 != 0), Some(p.la)).unwrap();
        let (b, _) = p.b.connect_fast_open_with_receive_authority(100, p.ba, p.aa, b"from-B", opts, None, pol(mask & 1 != 0), Some(p.lb)).unwrap();
        p.cross((a, b), 100);
        assert_eq!((p.a.readable_bytes(a), p.b.readable_bytes(b)), (Ok(6), Ok(6)));
        p.complete((a, b), 100, vec![], vec![]);
    }
}

#[test]
fn simultaneous_rto_reserved_response_revocation_and_replacement_cache() {
    // Peer SYN before own SYN -> local cookie response; RTO retry drops cookie; response-only RTO keeps Fast Open.
    for reserved in [false, true] {
        let mut p = Peers::new(false, false, reserved, false);
        let ids = p.open(100, true, true);
        deliver(&mut p.a, 100, &packet(&mut p.b, 100, reserved));
        let ra = packet(&mut p.a, 100, reserved);
        assert_eq!(parse(&ra).options.fast_open, Some(p.ca));
        let dl = p.a.next_deadline().unwrap();
        p.a.on_timeout(dl, 128).unwrap();
        assert!(p.a.can_defer_scoped_fast_open(dl, p.aa.ip(), p.ba, None, Some(p.cb), FastOpenClientPolicy::RequireCookie).unwrap());
        assert!(parse(&packet(&mut p.a, dl, reserved)).options.fast_open.is_none());
        deliver(&mut p.b, dl, &ra);
        p.complete(ids, dl, vec![], vec![]);
    }
    // Held response survives revocation/close; original reservation blocks ingress & abandon closes.
    let mut p = Peers::new(false, false, true, false);
    let ids = p.open(100, true, true);
    let (sa, sb) = (packet(&mut p.a, 100, true), packet(&mut p.b, 100, true));
    deliver(&mut p.b, 100, &sa);
    let mut bytes = [0; 4096];
    let (_, tok) = p.b.poll_reserved_transmit_for(100, ids.1, &mut bytes, 128).unwrap();
    assert_eq!(p.b.input(100, sa.0, &sa.1), Err(EndpointError::OutputReserved));
    p.b.reject_unsubmitted(tok.unwrap()).unwrap();
    let (out, tok) = p.b.poll_reserved_transmit_for(100, ids.1, &mut bytes, 128).unwrap();
    let tx = out.packet.unwrap();
    let resp = (tx.ip, bytes[..tx.len].to_vec());
    p.b.set_fast_open_hmac_key([99; 32]);
    p.b.close_listener(p.lb).unwrap();
    assert!(p.b.accept_transmit(100, tok.unwrap()).unwrap());
    deliver(&mut p.a, 100, &sb);
    deliver(&mut p.a, 100, &resp);
    p.complete(ids, 100, vec![], vec![]);

    // Replacement cookie learning requires valid SYN-ACK IRS & ACK bounds.
    let mut p = Peers::new(false, false, false, false);
    let ids = p.open(100, true, true);
    let (sa, sb) = (packet(&mut p.a, 100, false), packet(&mut p.b, 100, false));
    p.a.set_fast_open_hmac_key([71; 32]);
    p.b.set_fast_open_hmac_key([89; 32]);
    deliver(&mut p.a, 100, &sb);
    deliver(&mut p.b, 100, &sa);
    let (ra, rb) = (packet(&mut p.a, 100, false), packet(&mut p.b, 100, false));
    let (fresh_a, fresh_b) = (parse(&ra).options.fast_open.unwrap(), parse(&rb).options.fast_open.unwrap());
    let s = parse(&rb);
    deliver(&mut p.a, 100, &rewrite(&rb, wire::Header { sequence: s.header.sequence.wrapping_add(1), ..s.header }, s.raw_options, &[]));
    deliver(&mut p.a, 100, &rewrite(&rb, wire::Header { acknowledgment: s.header.acknowledgment.wrapping_add(10000), ..s.header }, s.raw_options, &[]));
    assert_eq!(p.a.fast_open.as_ref().unwrap().get(100, p.a.fast_open_lifetime(), p.aa.ip(), p.ba.ip()).unwrap().cookie, p.cb);
    deliver(&mut p.a, 100, &rb);
    deliver(&mut p.b, 100, &ra);
    assert_eq!(p.a.fast_open.as_ref().unwrap().get(100, p.a.fast_open_lifetime(), p.aa.ip(), p.ba.ip()).unwrap().cookie, fresh_b);
    assert_eq!(p.b.fast_open.as_ref().unwrap().get(100, p.b.fast_open_lifetime(), p.ba.ip(), p.aa.ip()).unwrap().cookie, fresh_a);
    p.complete(ids, 100, vec![], vec![]);

    // Original SYN reservation blocks ingress; abandon terminates cleanly.
    let mut p = Peers::new(false, false, true, false);
    let ids = p.open(100, true, true);
    assert!(p.a.poll_reserved_transmit_for(100, ids.0, &mut [0; 1], 128).is_err());
    let (_, tok) = p.a.poll_reserved_transmit_for(100, ids.0, &mut bytes, 128).unwrap();
    let sb = packet(&mut p.b, 100, true);
    assert_eq!(p.a.input(100, sb.0, &sb.1), Err(EndpointError::OutputReserved));
    p.a.reject_unsubmitted(tok.unwrap()).unwrap();
    assert!(p.a.abandon_transmit(tok.unwrap()).unwrap());
    assert_eq!(p.a.state(ids.0), Ok(State::Closed));
}

#[test]
fn simultaneous_reset_debt_ordinary_open_controls_and_metadata() {
    // Active reset debt shares quota with passive requests and clears on listener generation change.
    let mut p = Peers::new(false, false, false, false);
    p.a.set_listener_fast_open(p.la, 1).unwrap();
    let ids = p.open(100, true, true);
    let (_, sb) = p.cross(ids, 100);
    let s = parse(&sb);
    let next = s.header.sequence.wrapping_add(7);
    deliver(&mut p.a, 100, &rewrite(&sb, seg_hdr(s.header.source_port, s.header.destination_port, next.wrapping_add(1), 0, RST, 0), &[], &[]));
    assert_eq!(p.a.state(ids.0), Ok(State::SynReceived));
    assert_eq!(p.a.read(ids.0, &mut [0; 6]), Ok(6));
    deliver(&mut p.a, 100, &rewrite(&sb, seg_hdr(s.header.source_port, s.header.destination_port, next, 0, RST, 0), &[], &[]));
    assert_eq!(p.a.listener(p.la).unwrap().reset_debt, 1);
    let _ = packet(&mut p.b, 100, false);
    let opts = ActiveOpenOptions::from(&p.b.config.connection);
    p.b.connect_fast_open_with_server_cookie(100, SocketAddr::new(p.ba.ip(), 43000), SocketAddr::new(p.aa.ip(), 9000), b"blocked", opts, Some(p.ca)).unwrap();
    deliver(&mut p.a, 100, &packet(&mut p.b, 100, false));
    assert!(p.a.accept(p.la).is_err());
    let exp = p.a.listener(p.la).unwrap().reset_debt_expiry.unwrap();
    assert_eq!(p.a.listeners[p.la.slot].as_mut().unwrap().reset_debt(exp), 0);
    p.a.close_listener(p.la).unwrap();
    while p.a.listeners[p.la.slot].is_some() { p.a.cleanup_one(); }
    assert!(p.a.validate_fast_open_receive_authority(p.la, p.aa.ip()).is_err());
    let wc = p.a.listen("0.0.0.0:9009".parse().unwrap(), 4).unwrap();
    assert!(p.a.validate_fast_open_receive_authority(wc, p.aa.ip()).is_ok());
    assert!(p.a.validate_fast_open_receive_authority(wc, "2001:db8::1".parse().unwrap()).is_err());

    // Ordinary selected open defers non-TFO SYN text+controls until establishment; authorized FIN is readable early.
    for (ordinary_syn, fin) in [(true, true), (false, true), (false, false)] {
        let mut p = Peers::new(false, false, false, false);
        let opts = ActiveOpenOptions::from(&p.a.config.connection);
        let (a, b) = if ordinary_syn {
            (
                p.a.connect_with_receive_authority(100, p.aa, p.ba, opts, Some(p.la)).unwrap(),
                p.b.connect_with_receive_authority(100, p.ba, p.aa, opts, None).unwrap(),
            )
        } else {
            p.open(100, true, true)
        };
        let (sa, sb) = (packet(&mut p.a, 100, false), packet(&mut p.b, 100, false));
        let s = parse(&sb);
        let flagged = rewrite(
            &sb,
            wire::Header { flags: s.header.flags | wire::PSH | wire::URG | if fin { wire::FIN } else { 0 }, urgent_pointer: 4, ..s.header },
            s.raw_options,
            if ordinary_syn { b"abc" } else { b"from-B" },
        );
        while p.a.next_event().is_some() {}
        deliver(&mut p.a, 100, &flagged);
        if ordinary_syn {
            assert_eq!(p.a.readable_bytes(a), Ok(0));
            let _ = packet(&mut p.a, 100, false);
            deliver(&mut p.b, 100, &sa);
            deliver(&mut p.a, 100, &packet(&mut p.b, 100, false));
            assert!(p.a.slot(a).unwrap().connection.handshake_complete());
            let mut out = [0; 8];
            assert_eq!(p.a.read(a, &mut out), Ok(3));
            assert_eq!(p.a.read(a, &mut out), Ok(0));
            let _ = b;
        } else {
            let (mut pushed, mut half_closed, mut urgent) = (false, false, None);
            while let Some(Event::Connection(_, ev)) = p.a.next_event() {
                assert!(!ev.connected);
                pushed |= ev.pushed;
                half_closed |= ev.half_closed;
                urgent = urgent.or(ev.urgent);
            }
            assert!(pushed && half_closed == fin && urgent == Some(3));
            let mut out = [0; 8];
            assert_eq!(p.a.read(a, &mut out), Ok(6));
            if fin {
                assert_eq!(p.a.read(a, &mut out), Ok(0));
            }
        }
    }

    // Clipped prefix with RX timestamps + timeout/abort preserve active ownership.
    let mut p = Peers::new(false, false, true, true);
    let opts = ActiveOpenOptions { receive_capacity: 4, ..ActiveOpenOptions::from(&p.a.config.connection) };
    let (a, _) = p.a.connect_fast_open_with_receive_authority(100, p.aa, p.ba, b"from-A", opts, None, FastOpenClientPolicy::RequireCookie, Some(p.la)).unwrap();
    let (_b, _) = p.b.connect_fast_open_with_receive_authority(100, p.ba, p.aa, b"from-B", opts, None, FastOpenClientPolicy::RequireCookie, Some(p.lb)).unwrap();
    p.a.set_rx_timestamp_capacity(a, 8).unwrap();
    let (sa, sb) = (packet(&mut p.a, 100, true), packet(&mut p.b, 100, true));
    let stamp = crate::RxTimestamp { value: 123, clock: crate::TimestampClock::RealtimeNanoseconds };
    let meta = crate::RxPacketMetadata { timestamps: crate::RxPacketTimestamps { software: Some(stamp), ..Default::default() }, ..Default::default() };
    p.a.input_with_metadata(100, sb.0, 0, Ipv4Options::default(), &sb.1, meta).unwrap();
    assert_eq!(p.a.readable_bytes(a), Ok(4));
    assert_eq!(p.a.peek_rx_timestamps(a, 2).unwrap().unwrap().timestamps.software, Some(stamp));
    deliver(&mut p.b, 100, &sa);
    p.a.close_listener(p.la).unwrap();
    p.a.cleanup_one();
    assert_eq!(p.a.state(a), Ok(State::SynReceived));
    p.a.abort(a).unwrap();
    assert!(p.a.slot(a).unwrap().fast_open_owner.is_none());
}
