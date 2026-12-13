use super::*;
use crate::connection::test_support::select_and_commit;
use crate::test_support::make_seg;
use crate::{ConnectionId, Endpoint, EndpointConfig, GsoLimits, ListenerId};

fn cfg(units: u64) -> ConnectionConfig {
    let mut c = ConnectionConfig { fast_open_early_response: true, initial_window: InitialWindow::Iw10, nagle: false, sack: true, rack: true, tlp: true, prr: true, prr_pacing: false, ..config(16_384, 1000) };
    c.timebase.units_per_second = units; c
}
fn opening(c: ConnectionConfig, iss: u32, auth: bool, request: &[u8]) -> (Connection, Connection, Vec<u8>) {
    let mut peer = Connection::active(reverse(tuple()), c.clone(), 900, 0).unwrap();
    let mut cache = crate::fast_open::FastOpen::new().unwrap();
    cache.learn(0, peer.tuple.local.ip(), peer.tuple.remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1000));
    assert_eq!(peer.prepare_fast_open(cache.get(0, 100, peer.tuple.local.ip(), peer.tuple.remote.ip()), request).unwrap(), request.len());
    let bytes = packet(&mut peer, 0);
    let server = Connection::passive_with_receive(tuple(), c, iss, 0, &wire::parse(ip(peer.tuple()), &bytes).unwrap(), auth, Default::default(), Default::default()).unwrap();
    (peer, server, bytes)
}
fn emit_us(a: &mut Connection, us: u64, res: bool) -> Vec<u8> {
    let (now, mut out) = (a.config.timebase.ticks_from_us(us), vec![0; 65535]);
    let n = select_and_commit(a, now, &mut out, res).expect("packet"); out.truncate(n); out
}
fn ack(a: &mut Connection, us: u64, count: u32, sacks: &[(u32, u32)]) {
    let (now, base, mut opts) = (a.config.timebase.ticks_from_us(us), a.iss.wrapping_add(1), wire::Options::default());
    if a.timestamps { opts.timestamps = Some((a.timestamp_value(now), a.timestamp_value(a.config.timebase.ticks_from_us(20_000)))); }
    for (e, &(l, r)) in opts.sack_blocks.iter_mut().zip(sacks) { *e = Some((base.wrapping_add(l).0, base.wrapping_add(r).0)); }
    a.input(now, &make_seg(a.tuple.remote.port(), a.tuple.local.port(), a.receive.next().0, base.wrapping_add(count).0, ACK, 16_384, opts, &[])).unwrap();
}
fn pub_tuple(v6: bool) -> Tuple { if v6 { Tuple { local: "[2001:db8::1]:8080".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } } else { tuple() } }
fn pub_pkt(a: &mut Endpoint, now: u64, res: bool) -> (IpMetadata, Vec<u8>) {
    let mut bytes = [0; 4096];
    let tx = if res {
        let (out, att) = a.poll_reserved_transmit(now, &mut bytes, 64).unwrap(); let att = att.unwrap();
        assert!(a.transmit_segmentation(att).is_none() && a.accept_transmit(now, att).unwrap()); out.packet.unwrap()
    } else { a.poll_transmit(now, &mut bytes, 64).unwrap().packet.unwrap() };
    (tx.ip, bytes[..tx.len].to_vec())
}
fn xfer(from: &mut Endpoint, to: &mut Endpoint, now: u64, res: bool) { let p = pub_pkt(from, now, res); to.input(now, p.0, &p.1).unwrap(); }
fn pub_pair(early: bool, units: u64, v6: bool, linux: bool) -> (Endpoint, Endpoint, ListenerId) {
    let t = pub_tuple(v6);
    let make = |key, early| {
        let mut c = cfg(units); c.fast_open_early_response = early; c.pmtud = Some(crate::PmtudConfig::new(1500));
        Endpoint::new(EndpointConfig { max_connections: 16, max_listeners: 2, connection: c, ..Default::default() }, [key; 32], 0, |_| true).unwrap()
    };
    let (mut a, mut b) = (make(1, false), make(2, early));
    a.enable_fast_open().unwrap(); b.enable_fast_open().unwrap();
    #[cfg(feature = "tfo-linux-cookie")]
    if linux { b.set_fast_open_cookie_policy(crate::FastOpenCookiePolicy::LinuxSipHash24(crate::LinuxSipHash24Key::new([17; 16]))); }
    let _ = linux; let l = b.listen(t.local, 8).unwrap(); b.set_listener_fast_open(l, 2).unwrap();
    let (id, n) = a.connect_fast_open(0, t.remote, t.local, b"miss").unwrap(); assert_eq!(n, 0);
    xfer(&mut a, &mut b, 0, false); xfer(&mut b, &mut a, 1, false); xfer(&mut a, &mut b, 2, false);
    let child = b.accept(l).unwrap(); a.abort(id).unwrap(); xfer(&mut a, &mut b, 3, false);
    a.release(id).unwrap(); b.release(child).unwrap(); (a, b, l)
}
fn pub_open(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, now: u64) -> (ConnectionId, ConnectionId) {
    let (c, n) = a.connect_fast_open(now, core::net::SocketAddr::new(tuple().remote.ip(), 2001), tuple().local, b"request").unwrap();
    assert_eq!(n, 7); xfer(a, b, now, false); (c, b.accept(l).unwrap())
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//# If the server accepts the data in the SYN packet, it may send the response data before the handshake
//# finishes.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
//= type=test
//# The server keeps a FastOpened flag per connection to mark if a connection has successfully performed
//# a TFO.
//= https://www.rfc-editor.org/rfc/rfc7413#section-5.2
//= type=test
//= reason=Default withholding is asserted alongside explicit opt-in early response; rejected erratum 6239 is not applied.
//# The best defense is for the server not to respond with data until the handshake finishes.
#[test]
fn early_response_actual_gate_and_committed_synack() {
    assert!(!ConnectionConfig::default().fast_open_early_response);
    for (enabled, auth, req, res) in [(false, true, &b"request"[..], false), (true, false, b"request", true), (true, true, b"", false), (true, true, b"request", true)] {
        let mut c = cfg(1_000_000); (c.fast_open_early_response, c.nagle) = (enabled, true);
        let (_, mut a, _) = opening(c, u32::MAX - 2, auth, req); a.write(b"reply").unwrap();
        assert!(a.transmit(10_000, &mut [0; 19]) == Err(Error::OutputTooSmall) && !a.early_response_eligible());
        if res {
            a.transmit_selected(10_000, &mut [0; 2048], true).unwrap().unwrap(); assert!(!a.early_response_eligible());
            a.reject_reserved_output(); let mut d = a.last_departure.unwrap(); a.accept_reserved_output(20_000, &mut d, 0, 0, true).unwrap();
        } else {
            let b = emit_us(&mut a, 20_000, false); let sa = wire::parse(ip(a.tuple()), &b).unwrap();
            assert!(sa.header.flags & (SYN | ACK) == SYN | ACK && sa.payload.is_empty());
        }
        let (allowed, anchor, mut out) = (enabled && auth, a.rto_deadline, [0; 2048]);
        assert_eq!(a.early_response_eligible(), allowed);
        let r = a.transmit(30_000, &mut out).unwrap(); assert_eq!(r.is_some(), allowed);
        if let Some(n) = r { let d = wire::parse(ip(a.tuple()), &out[..n]).unwrap(); assert_eq!((d.header.flags & SYN, d.payload), (0, &b"reply"[..])); }
        assert!(a.rto_deadline == anchor && a.handshake_pending());
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Authorized passive children and explicitly selected active receive contexts select Rfc5681 before controller construction and negotiated effective-MSS recalculation, independently of ordinary IW10 and growth/recovery selection. Controller, public Endpoint and native Egress tests assert piecewise boundaries, physical output limits, authorization, transactional output and complete streams.
//# If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the initial congestion window for sending more data packets.
#[test]
fn early_response_rfc5681_controller_matrix_and_ordinary_controls() {
    let ctls = [(CongestionAlgorithm::Reno, RecoveryAlgorithm::Reno, false, false, false), (CongestionAlgorithm::Reno, RecoveryAlgorithm::NewReno, true, false, true),
        (CongestionAlgorithm::Cubic, RecoveryAlgorithm::Reno, true, false, false), (CongestionAlgorithm::Cubic, RecoveryAlgorithm::NewReno, true, true, true)];
    for (idx, (adv, ts, eff, segs)) in [(1095, false, 1095, 4), (1096, false, 1096, 3), (2190, false, 2190, 3), (2191, false, 2191, 2),
        (1107, true, 1095, 4), (1108, true, 1096, 3), (2202, true, 2190, 3), (2203, true, 2191, 2)].into_iter().enumerate() {
        let ((g, r, sack, rack, prr), res) = (ctls[idx % 4], idx % 2 == 1);
        let units = if res { 1_000_000_000 } else { 1_000_000 };
        let mut c = cfg(units); (c.mss, c.timestamps, c.congestion_algorithm, c.recovery_algorithm, c.sack, c.rack, c.prr, c.tlp) = (adv, ts, g, r, sack, rack, prr, rack);
        let (peer, mut early, _) = opening(c.clone(), u32::MAX - 100, true, b"request"); let expected = eff * segs;
        assert_eq!((peer.config.initial_window, early.initial_window, early.transport_info().mss, early.transport_info().cwnd), (InitialWindow::Iw10, InitialWindow::Rfc5681, eff, expected));
        early.write(&[71; 12000]).unwrap(); emit_us(&mut early, 20_000, res);
        let mut sent = 0;
        for _ in 0..segs { let b = emit_us(&mut early, 30_000, res); let l = wire::parse(ip(early.tuple()), &b).unwrap().payload.len(); assert_eq!(l, eff as usize); sent += l as u32; }
        assert!(sent == expected && early.transmit(early.now, &mut [0; 4096]) == Ok(None));
        ack(&mut early, 100_000, 0, &[]); assert_eq!(early.congestion.cwnd(), expected);
        ack(&mut early, 200_000, expected, &[]); assert!(early.congestion.cwnd() > expected);
        let (_, mut ord, _) = opening(c, 100, false, b""); assert!(ord.congestion.cwnd() > expected);
        emit_us(&mut ord, 20_000, res); ack(&mut ord, 100_000, 0, &[]); ord.write(&[72; 16000]).unwrap();
        let mut ord_sent = 0;
        while let Some(n) = select_and_commit(&mut ord, units / 5, &mut [0; 4096], res) { ord_sent += n - 20 - if ts { 12 } else { 0 }; }
        assert!(ord_sent as u32 > expected);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Authorized passive children and explicitly selected active receive contexts select Rfc5681 before controller construction and negotiated effective-MSS recalculation, independently of ordinary IW10 and growth/recovery selection. Controller, public Endpoint and native Egress tests assert piecewise boundaries, physical output limits, authorization, transactional output and complete streams.
//# If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the initial congestion window for sending more data packets.
#[test]
fn early_response_public_iw10_wire_witness() {
    let response = vec![73; 10000];
    for (v6, linux, prot, empty, res) in [(false, false, false, false, false), (true, false, true, false, true), (false, false, false, true, true),
        #[cfg(feature = "tfo-linux-cookie")] (true, true, false, true, false)] {
        let (mut a, mut b, l) = pub_pair(true, 1_000_000, v6, linux);
        if prot { b.set_listener_fast_open_early_data_policy(l, crate::FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); b.set_fast_open_hmac_key([99; 32]); }
        if res { b.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 16384, max_segments: 16 }).unwrap(); }
        let t = pub_tuple(v6);
        let (client, n) = a.connect_fast_open(100, core::net::SocketAddr::new(t.remote.ip(), 2001), t.local, if empty { b"" } else { b"request" }).unwrap();
        assert_eq!(n, if empty { 0 } else { 7 }); xfer(&mut a, &mut b, 100, false); let child = b.accept(l).unwrap();
        assert_eq!(b.write(child, &response).unwrap(), response.len()); xfer(&mut b, &mut a, 200, res);
        assert_eq!(b.transport_info(child).unwrap().cwnd, 4000);
        let (mut sent, mut recv, mut bytes, mut got) = (0usize, Vec::new(), [0; 4096], [0; 4096]);
        for i in 0..16 {
            let pkt = if res {
                let (out, att) = b.poll_reserved_transmit(300, &mut bytes, 64).unwrap();
                if let Some(att) = att {
                    if i == 1 {
                        let sel = bytes[..out.packet.unwrap().len].to_vec(); assert!(b.reject_unsubmitted(att).unwrap());
                        let (next, tok) = b.poll_reserved_transmit(300, &mut bytes, 64).unwrap();
                        assert!(&bytes[..next.packet.unwrap().len] == &sel && b.accept_transmit(300, tok.unwrap()).unwrap());
                    } else { assert!(b.accept_transmit(300, att).unwrap()); }
                }
                out.packet
            } else { b.poll_transmit(300, &mut bytes, 64).unwrap().packet };
            let Some(pkt) = pkt else { break };
            let len = wire::parse(pkt.ip, &bytes[..pkt.len]).unwrap().payload.len(); assert_eq!(len, 1000);
            sent += len; a.input(300, pkt.ip, &bytes[..pkt.len]).unwrap();
            let n = a.read(client, &mut got[..2048]).unwrap(); recv.extend_from_slice(&got[..n]);
        }
        assert_eq!((sent, b.state(child).unwrap()), (4000, State::SynReceived));
        xfer(&mut a, &mut b, 400, false); assert_eq!(b.state(child).unwrap(), State::Established);
        for now in 401..450 {
            if let Some(pkt) = b.poll_transmit(now, &mut bytes, 64).unwrap().packet {
                a.input(now, pkt.ip, &bytes[..pkt.len]).unwrap();
                if let Ok(n) = a.read(client, &mut got) { recv.extend_from_slice(&got[..n]); }
            }
            if let Some(pkt) = a.poll_transmit(now, &mut bytes, 64).unwrap().packet { b.input(now, pkt.ip, &bytes[..pkt.len]).unwrap(); }
            if recv.len() == response.len() { break; }
        }
        assert_eq!(recv, response);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# If the SYN-ACK timer fires, the server SHOULD retransmit a SYN-ACK segment with neither data nor
//# Fast Open options for compatibility reasons.
#[test]
fn early_response_actual_syn_retry_anchor_and_ack_handoff() {
    for (units, res, iss, acked) in [(1_000_000, false, 100, 0u32), (1_000_000_000, true, u32::MAX - 1000, 500), (1_000_000, true, u32::MAX - 1000, 4000)] {
        let mut c = cfg(units); (c.timestamps, c.mss, c.rto_min_us) = (true, 1012, 1);
        let (_, mut a, syn) = opening(c, iss, true, b"request");
        let cookie = wire::FastOpenCookie::new(&[8; 8]).unwrap(); a.passive_fast_open(Some(cookie), true); a.write(&[42; 4000]).unwrap();
        let fb = emit_us(&mut a, 20_000, res); let first = wire::parse(ip(a.tuple()), &fb).unwrap();
        assert!(first.options.fast_open == Some(cookie) && first.payload.is_empty());
        let anchor = a.rto_deadline.unwrap(); for us in [40_000, 50_000, 60_000, 70_000] { emit_us(&mut a, us, res); }
        let head = a.rack.head_transmission(a.iss.wrapping_add(1));
        a.input(a.config.timebase.ticks_from_us(80_000), &wire::parse(ip(reverse(tuple())), &syn).unwrap()).unwrap();
        assert!(a.rto_deadline == Some(anchor) && wire::parse(ip(a.tuple()), &emit_us(&mut a, 90_000, res)).unwrap().payload.is_empty());
        let dl = a.rto_deadline.unwrap(); a.timeout(dl).unwrap();
        let us = a.config.timebase.us_from_ticks(dl); let rb = emit_us(&mut a, us, res); let retry = wire::parse(ip(a.tuple()), &rb).unwrap();
        assert_eq!((retry.header.flags & (SYN | ACK), retry.header.sequence, retry.header.acknowledgment, retry.payload.is_empty(), retry.options.fast_open, a.rack.head_transmission(a.iss.wrapping_add(1))),
            (SYN | ACK, first.header.sequence, first.header.acknowledgment, true, None, head));
        assert!(a.sack_post_rto.is_none() && a.sample.is_none()); a.write(b"x").unwrap(); assert_eq!(a.transmit(a.now, &mut [0; 2048]), Ok(None));
        ack(&mut a, 2_200_000, acked, &[(3000, 4000)]);
        assert!(a.handshake_complete() && a.acknowledged == u64::from(acked) && a.rtt.srtt().is_none() && a.rto() >= a.config.timebase.ticks_from_us(3_000_000));
    }
}

#[test]
fn early_response_window_prr_fin_pmtu_cork_ts_and_public_fallbacks() {
    for (window, res, iss) in [(1u32, false, 100), (700, true, u32::MAX - 100), (1700, false, u32::MAX - 100)] {
        let (_, mut a, _) = opening(cfg(1_000_000), iss, true, b"request"); a.snd_wnd = window; a.write(&[42; 4000]).unwrap();
        emit_us(&mut a, 20_000, res); let (una, anchor, mut sent, mut bytes) = (a.snd_una, a.rto_deadline, 0, [0; 2048]);
        for now in [300_000, 600_000, 900_000] {
            a.timeout(now).unwrap(); let Some(n) = a.transmit_selected(now, &mut bytes, res).unwrap() else { continue };
            let len = wire::parse(ip(a.tuple()), &bytes[..n]).unwrap().payload.len();
            if res { let mut d = a.last_departure.unwrap(); a.accept_reserved_output(now, &mut d, 0, len, true).unwrap(); }
            sent += len as u32;
        }
        assert_eq!((sent, a.flight(), a.snd_nxt, a.rto_deadline), (window - 1, window, una.wrapping_add(window), anchor));
    }
    let mut c = cfg(1_000_000); (c.rack, c.tlp) = (false, false);
    let (_, mut a, _) = opening(c, u32::MAX - 1000, true, b"request"); emit_us(&mut a, 20_000, false);
    for (n, us) in [(500, 40_000), (500, 50_000), (1000, 60_000), (1000, 70_000), (1000, 80_000)] { a.write(&vec![42; n]).unwrap(); emit_us(&mut a, us, false); }
    a.shutdown().unwrap(); assert_eq!(a.fin_sequence, None); ack(&mut a, 200_000, 500, &[(1000, 4000)]); assert_eq!(a.prr.unwrap().counters(), (5, 4, 0));
    ack(&mut a, 210_000, 4000, &[]); let fb = emit_us(&mut a, 220_000, false); let fin = wire::parse(ip(a.tuple()), &fb).unwrap();
    assert!(fin.header.flags & FIN != 0 && fin.payload.is_empty()); ack(&mut a, 230_000, 4001, &[]); assert_eq!(a.state, State::FinWait2);

    let (_, _, syn_bytes) = opening(cfg(1_000_000), 100, true, b"request");
    let mut syn = wire::parse(ip(reverse(tuple())), &syn_bytes).unwrap(); syn.header.flags |= FIN;
    let mut a = Connection::passive_with_receive(tuple(), cfg(1_000_000), 100, 0, &syn, true, Default::default(), Default::default()).unwrap();
    assert_eq!(a.read(&mut [0; 32]).unwrap(), 7); a.close().unwrap(); emit_us(&mut a, 20_000, false);
    assert!(wire::parse(ip(a.tuple()), &emit_us(&mut a, 30_000, false)).unwrap().header.flags & FIN != 0);
    ack(&mut a, 40_000, 1, &[]); assert!(a.state == State::TimeWait && wire::parse(ip(a.tuple()), &emit_us(&mut a, 40_000, false)).unwrap().header.flags == ACK);

    let mut c = cfg(1_000_000_000); c.pmtud = Some(crate::PmtudConfig::new(1500)); c.pacing = Some(crate::PacingConfig { max_burst_segments: 1, ..Default::default() });
    let (_, mut a, _) = opening(c, 100, true, b"request"); a.write(&[42; 6000]).unwrap(); emit_us(&mut a, 20_000, false); emit_us(&mut a, 40_000, false);
    let pace = a.general_pacing_deadline(a.now).unwrap(); a.set_first_hop_mtu(a.now, 540).unwrap(); assert_eq!(a.mss, 500);
    a.timeout(pace).unwrap(); let us = a.config.timebase.us_from_ticks(pace); let rb = emit_us(&mut a, us, false); let retry = wire::parse(ip(a.tuple()), &rb).unwrap();
    assert!(retry.header.flags & SYN != 0 && retry.payload.is_empty());

    let (_, mut a, _) = opening(cfg(1_000_000), 100, true, b"request"); a.write_with_options(b"queued", true, false).unwrap();
    emit_us(&mut a, 20_000, true); a.timeout(a.cork_deadline.unwrap()).unwrap();
    assert_eq!(wire::parse(ip(a.tuple()), &emit_us(&mut a, 220_000, true)).unwrap().payload, b"queued");

    let mut c = cfg(1_000_000); c.timestamps = true; let (_, mut a, _) = opening(c, 100, true, b"r");
    a.config.timestamp_bytes_per_tick = 1; a.write(b"abc").unwrap(); emit_us(&mut a, 20_000, true);
    assert_eq!(a.transmit(a.now, &mut [0; 2048]), Err(Error::TimestampBudgetExceeded));
    a.timeout(a.next_deadline().unwrap()).unwrap(); assert_eq!(wire::parse(ip(a.tuple()), &emit_us(&mut a, 21_000, true)).unwrap().payload, b"a");

    for (units, res, early) in [(1_000_000, false, false), (1_000_000_000, true, true)] {
        let (mut a, mut b, l) = pub_pair(early, units, false, false);
        if res { b.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap(); }
        let t = |us| us * (units / 1_000_000); let (client, child) = pub_open(&mut a, &mut b, l, t(100));
        assert_eq!(b.read(child, &mut [0; 32]).unwrap(), 7); b.write(child, b"early reply").unwrap(); xfer(&mut b, &mut a, t(200), res);
        if early { xfer(&mut b, &mut a, t(300), res); assert_eq!(a.read(client, &mut [0; 32]).unwrap(), 11); }
        else { assert!(b.poll_transmit(t(300), &mut [0; 2048], 64).unwrap().packet.is_none()); }
        xfer(&mut a, &mut b, t(400), false); assert_eq!(b.acknowledged(child).unwrap(), if early { 11 } else { 0 });
    }
    let (mut a, mut b, l) = pub_pair(true, 1_000_000, false, false);
    b.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap();
    let (client, child) = pub_open(&mut a, &mut b, l, 100); b.write(child, &[42; 10000]).unwrap(); xfer(&mut b, &mut a, 200, true);
    let mut bytes = [0; 2048]; let (out, tok) = b.poll_reserved_transmit(300, &mut bytes, 64).unwrap(); let tok = tok.unwrap();
    assert_eq!(b.transmit_segmentation(tok).unwrap().payload_len, 4000); b.accept_transmit(300, tok).unwrap();
    a.input(300, out.packet.unwrap().ip, &bytes[..out.packet.unwrap().len]).unwrap();
    assert!(a.read(client, &mut bytes).unwrap() == 1000 && b.abandon_transmit(tok).unwrap() && b.close_reason(child).unwrap() == Some(CloseReason::Aborted));

    for mode in 0..7 {
        let (mut a, mut b, l) = pub_pair(true, 1_000_000, false, false); b.set_listener_fast_open(l, 1).unwrap();
        if matches!(mode, 3 | 4) {
            let (client, child) = pub_open(&mut a, &mut b, l, 100); let sa = pub_pkt(&mut b, 200, false);
            b.write(child, b"first").unwrap(); pub_pkt(&mut b, 210, false);
            if mode == 4 { a.input(220, sa.0, &sa.1).unwrap(); a.abort(client).unwrap(); xfer(&mut a, &mut b, 230, false); b.release(child).unwrap(); }
        }
        a.connect_fast_open(300, core::net::SocketAddr::new(tuple().remote.ip(), 2002), tuple().local, b"second").unwrap();
        let syn = pub_pkt(&mut a, 300, false); let parsed = wire::parse(syn.0, &syn.1).unwrap();
        let mut opts = parsed.raw_options.to_vec(); let pos = opts.windows(2).position(|w| w == [34, 10]).unwrap();
        match mode { 0 => opts[pos + 2] ^= 1, 1 => opts[pos..pos + 10].fill(1), 2 => b.set_listener_fast_open(l, 0).unwrap(), 5 => { opts[pos + 1] = 2; opts[pos + 2..pos + 10].fill(1); } _ => {} }
        let len = wire::encode(syn.0, parsed.header, &opts, if mode == 1 { &[] } else { parsed.payload }, &mut bytes).unwrap();
        let at = if mode == 6 { 2 * crate::fast_open::LIFETIME_US } else { 310 };
        b.input(at, syn.0, &bytes[..len]).unwrap(); assert!(b.accept(l).is_err(), "mode={mode}");
        let child = b.poll_transmit(at + 10, &mut bytes, 64).unwrap().packet.unwrap().connection.unwrap();
        assert_eq!(b.transport_info(child).unwrap().cwnd, 10000); b.write(child, b"wait").unwrap();
        assert!(b.poll_transmit(at + 20, &mut bytes, 64).unwrap().packet.is_none());
    }
}
