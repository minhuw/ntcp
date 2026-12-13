use super::*;
use crate::connection::test_support::select_and_commit;
use crate::test_support::make_seg;
use crate::{ConnectionId, Endpoint, EndpointConfig, GsoLimits, ListenerId};

fn cfg(units: u64) -> ConnectionConfig {
    let mut c = ConnectionConfig {
        fast_open_early_response: true,
        initial_window: InitialWindow::Iw10,
        nagle: false,
        sack: true,
        rack: true,
        tlp: true,
        prr: true,
        prr_pacing: false,
        ..config(16_384, 1000)
    };
    c.timebase.units_per_second = units;
    c
}

fn opening(c: ConnectionConfig, iss: u32, auth: bool, request: &[u8]) -> (Connection, Connection, Vec<u8>) {
    let mut peer = Connection::active(reverse(tuple()), c.clone(), 900, 0).unwrap();
    let mut cache = crate::fast_open::FastOpen::new().unwrap();
    cache.learn(0, peer.tuple.local.ip(), peer.tuple.remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1000));
    assert_eq!(peer.prepare_fast_open(cache.get(0, 100, peer.tuple.local.ip(), peer.tuple.remote.ip()), request).unwrap(), request.len());
    let bytes = packet(&mut peer, 0);
    let syn = wire::parse(ip(peer.tuple()), &bytes).unwrap();
    let server = Connection::passive_with_receive(tuple(), c, iss, 0, &syn, auth, Default::default(), Default::default()).unwrap();
    (peer, server, bytes)
}

fn emit_at_us(a: &mut Connection, us: u64, reserved: bool) -> Vec<u8> {
    let now = a.config.timebase.ticks_from_us(us);
    let mut out = vec![0; 65535];
    let n = select_and_commit(a, now, &mut out, reserved).expect("packet");
    out.truncate(n);
    out
}

fn acknowledge(a: &mut Connection, us: u64, count: u32, sacks: &[(u32, u32)]) {
    let now = a.config.timebase.ticks_from_us(us);
    let base = a.iss.wrapping_add(1);
    let mut options = wire::Options::default();
    if a.timestamps {
        options.timestamps = Some((a.timestamp_value(now), a.timestamp_value(a.config.timebase.ticks_from_us(20_000))));
    }
    for (entry, &(l, r)) in options.sack_blocks.iter_mut().zip(sacks) {
        *entry = Some((base.wrapping_add(l).0, base.wrapping_add(r).0));
    }
    let seg = make_seg(
        a.tuple.remote.port(), a.tuple.local.port(),
        a.receive.next().0, base.wrapping_add(count).0, ACK, 16_384, options, &[],
    );
    a.input(now, &seg).unwrap();
}

fn public_tuple(v6: bool) -> Tuple {
    if v6 {
        Tuple { local: "[2001:db8::1]:8080".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() }
    } else {
        tuple()
    }
}

fn public_packet(a: &mut Endpoint, now: u64, reserved: bool) -> (IpMetadata, Vec<u8>) {
    let mut bytes = [0; 4096];
    let tx = if reserved {
        let (out, att) = a.poll_reserved_transmit(now, &mut bytes, 64).unwrap();
        let att = att.unwrap();
        assert_eq!(a.transmit_segmentation(att), None);
        assert!(a.accept_transmit(now, att).unwrap());
        out.packet.unwrap()
    } else {
        a.poll_transmit(now, &mut bytes, 64).unwrap().packet.unwrap()
    };
    (tx.ip, bytes[..tx.len].to_vec())
}

fn public_pair_policy(early: bool, units: u64, v6: bool, linux: bool) -> (Endpoint, Endpoint, ListenerId) {
    let t = public_tuple(v6);
    let make = |key, early| {
        let mut c = cfg(units);
        c.fast_open_early_response = early;
        c.pmtud = Some(crate::PmtudConfig::new(1500));
        Endpoint::new(
            EndpointConfig { max_connections: 16, max_listeners: 2, connection: c, ..Default::default() },
            [key; 32], 0, |_| true,
        ).unwrap()
    };
    let (mut a, mut b) = (make(1, false), make(2, early));
    a.enable_fast_open().unwrap();
    b.enable_fast_open().unwrap();
    #[cfg(feature = "tfo-linux-cookie")]
    if linux {
        b.set_fast_open_cookie_policy(crate::FastOpenCookiePolicy::LinuxSipHash24(crate::LinuxSipHash24Key::new([17; 16])));
    }
    let _ = linux;
    let listener = b.listen(t.local, 8).unwrap();
    b.set_listener_fast_open(listener, 2).unwrap();
    let (id, n) = a.connect_fast_open(0, t.remote, t.local, b"miss").unwrap();
    assert_eq!(n, 0);
    let p = public_packet(&mut a, 0, false); b.input(0, p.0, &p.1).unwrap();
    let p = public_packet(&mut b, 1, false); a.input(1, p.0, &p.1).unwrap();
    let p = public_packet(&mut a, 2, false); b.input(2, p.0, &p.1).unwrap();
    let child = b.accept(listener).unwrap();
    a.abort(id).unwrap();
    let p = public_packet(&mut a, 3, false); b.input(3, p.0, &p.1).unwrap();
    a.release(id).unwrap();
    b.release(child).unwrap();
    (a, b, listener)
}

fn public_open(a: &mut Endpoint, b: &mut Endpoint, listener: ListenerId, now: u64) -> (ConnectionId, ConnectionId) {
    let local = core::net::SocketAddr::new(tuple().remote.ip(), 2001);
    let (client, n) = a.connect_fast_open(now, local, tuple().local, b"request").unwrap();
    assert_eq!(n, 7);
    let p = public_packet(a, now, false);
    b.input(now, p.0, &p.1).unwrap();
    (client, b.accept(listener).unwrap())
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
    for (enabled, auth, request, reserved) in [
        (false, true, b"request".as_slice(), false),
        (true, false, b"request".as_slice(), true),
        (true, true, b"".as_slice(), false),
        (true, true, b"request".as_slice(), true),
    ] {
        let mut c = cfg(1_000_000);
        c.fast_open_early_response = enabled;
        c.nagle = true;
        let (_, mut a, _) = opening(c, u32::MAX - 2, auth, request);
        a.write(b"reply").unwrap();
        assert_eq!(a.transmit(10_000, &mut [0; 19]), Err(Error::OutputTooSmall));
        assert!(!a.early_response_eligible());
        if reserved {
            a.transmit_selected(10_000, &mut [0; 2048], true).unwrap().unwrap();
            assert!(!a.early_response_eligible());
            a.reject_reserved_output();
            let mut d = a.last_departure.unwrap();
            a.accept_reserved_output(20_000, &mut d, 0, 0, true).unwrap();
        } else {
            let sbytes = emit_at_us(&mut a, 20_000, false);
            let synack = wire::parse(ip(a.tuple()), &sbytes).unwrap();
            assert!(synack.header.flags & (SYN | ACK) == SYN | ACK && synack.payload.is_empty());
        }
        let allowed = enabled && auth;
        assert_eq!(a.early_response_eligible(), allowed);
        let anchor = a.rto_deadline;
        let mut out = [0; 2048];
        let res = a.transmit(30_000, &mut out).unwrap();
        assert_eq!(res.is_some(), allowed);
        if let Some(n) = res {
            let data = wire::parse(ip(a.tuple()), &out[..n]).unwrap();
            assert_eq!((data.header.flags & SYN, data.payload), (0, &b"reply"[..]));
        }
        assert_eq!(a.rto_deadline, anchor);
        assert!(a.handshake_pending());
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Authorized passive children and explicitly selected active receive contexts select Rfc5681 before controller construction and negotiated effective-MSS recalculation, independently of ordinary IW10 and growth/recovery selection. Controller, public Endpoint and native Egress tests assert piecewise boundaries, physical output limits, authorization, transactional output and complete streams.
//# If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the initial congestion window for sending more data packets.
#[test]
fn early_response_rfc5681_controller_matrix_and_ordinary_controls() {
    let controllers = [
        (CongestionAlgorithm::Reno, RecoveryAlgorithm::Reno, false, false, false),
        (CongestionAlgorithm::Reno, RecoveryAlgorithm::NewReno, true, false, true),
        (CongestionAlgorithm::Cubic, RecoveryAlgorithm::Reno, true, false, false),
        (CongestionAlgorithm::Cubic, RecoveryAlgorithm::NewReno, true, true, true),
    ];
    for (idx, (advertised, timestamps, effective, segments)) in [
        (1095, false, 1095, 4), (1096, false, 1096, 3), (2190, false, 2190, 3), (2191, false, 2191, 2),
        (1107, true, 1095, 4),  (1108, true, 1096, 3),  (2202, true, 2190, 3),  (2203, true, 2191, 2),
    ].into_iter().enumerate() {
        let (growth, recovery, sack, rack, prr) = controllers[idx % controllers.len()];
        let reserved = idx % 2 == 1;
        let units = if reserved { 1_000_000_000 } else { 1_000_000 };
        let mut c = cfg(units);
        c.mss = advertised;
        c.timestamps = timestamps;
        c.congestion_algorithm = growth;
        c.recovery_algorithm = recovery;
        c.sack = sack;
        c.rack = rack;
        c.prr = prr;
        c.tlp = rack;
        let (peer, mut early, _) = opening(c.clone(), u32::MAX - 100, true, b"request");
        assert_eq!((peer.config.initial_window, early.initial_window), (InitialWindow::Iw10, InitialWindow::Rfc5681));
        let expected = effective * segments;
        assert_eq!((early.transport_info().mss, early.transport_info().cwnd), (effective, expected));
        early.write(&[71; 12000]).unwrap();
        emit_at_us(&mut early, 20_000, reserved);
        let mut sent = 0;
        for _ in 0..segments {
            let pbytes = emit_at_us(&mut early, 30_000, reserved);
            let p = wire::parse(ip(early.tuple()), &pbytes).unwrap();
            assert_eq!(p.payload.len(), effective as usize);
            sent += p.payload.len() as u32;
        }
        assert_eq!(sent, expected);
        assert_eq!(early.transmit(early.now, &mut [0; 4096]), Ok(None));
        acknowledge(&mut early, 100_000, 0, &[]);
        assert_eq!(early.congestion.cwnd(), expected);
        acknowledge(&mut early, 200_000, expected, &[]);
        assert!(early.congestion.cwnd() > expected);
        // Ordinary passive open retains IW10.
        let (_, mut ord, _) = opening(c.clone(), 100, false, b"");
        assert!(ord.congestion.cwnd() > expected);
        emit_at_us(&mut ord, 20_000, reserved);
        acknowledge(&mut ord, 100_000, 0, &[]);
        ord.write(&[72; 16000]).unwrap();
        let mut ord_sent = 0;
        while let Some(n) = select_and_commit(&mut ord, units / 5, &mut [0; 4096], reserved) {
            ord_sent += n - 20 - if timestamps { 12 } else { 0 };
        }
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
    for (v6, linux, protected, empty, reserved) in [
        (false, false, false, false, false),
        (true, false, true, false, true),
        (false, false, false, true, true),
        #[cfg(feature = "tfo-linux-cookie")]
        (true, true, false, true, false),
    ] {
        let (mut a, mut b, listener) = public_pair_policy(true, 1_000_000, v6, linux);
        if protected {
            b.set_listener_fast_open_early_data_policy(listener, crate::FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();
            b.set_fast_open_hmac_key([99; 32]);
        }
        if reserved {
            b.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 16384, max_segments: 16 }).unwrap();
        }
        let t = public_tuple(v6);
        let (client, n) = a.connect_fast_open(
            100, core::net::SocketAddr::new(t.remote.ip(), 2001), t.local, if empty { b"" } else { b"request" },
        ).unwrap();
        assert_eq!(n, if empty { 0 } else { 7 });
        let syn = public_packet(&mut a, 100, false);
        b.input(100, syn.0, &syn.1).unwrap();
        let child = b.accept(listener).unwrap();
        assert_eq!(b.write(child, &response).unwrap(), response.len());
        let synack = public_packet(&mut b, 200, reserved);
        a.input(200, synack.0, &synack.1).unwrap();
        assert_eq!(b.transport_info(child).unwrap().cwnd, 4000);
        let (mut sent, mut received) = (0usize, Vec::new());
        for i in 0..16 {
            let mut bytes = [0; 4096];
            let pkt = if reserved {
                let (out, att) = b.poll_reserved_transmit(300, &mut bytes, 64).unwrap();
                if let Some(att) = att {
                    if i == 1 {
                        let sel = bytes[..out.packet.unwrap().len].to_vec();
                        assert!(b.reject_unsubmitted(att).unwrap());
                        let (next, tok) = b.poll_reserved_transmit(300, &mut bytes, 64).unwrap();
                        assert_eq!(&bytes[..next.packet.unwrap().len], &sel);
                        assert!(b.accept_transmit(300, tok.unwrap()).unwrap());
                    } else {
                        assert!(b.accept_transmit(300, att).unwrap());
                    }
                }
                out.packet
            } else {
                b.poll_transmit(300, &mut bytes, 64).unwrap().packet
            };
            let Some(pkt) = pkt else { break };
            let data = wire::parse(pkt.ip, &bytes[..pkt.len]).unwrap();
            assert_eq!(data.payload.len(), 1000);
            sent += data.payload.len();
            a.input(300, pkt.ip, &bytes[..pkt.len]).unwrap();
            let mut got = [0; 2048];
            let n = a.read(client, &mut got).unwrap();
            received.extend_from_slice(&got[..n]);
        }
        assert_eq!((sent, b.state(child).unwrap()), (4000, State::SynReceived));
        let ack = public_packet(&mut a, 400, false);
        b.input(400, ack.0, &ack.1).unwrap();
        assert_eq!(b.state(child).unwrap(), State::Established);
        for now in 401..450 {
            let mut bytes = [0; 4096];
            if let Some(pkt) = b.poll_transmit(now, &mut bytes, 64).unwrap().packet {
                a.input(now, pkt.ip, &bytes[..pkt.len]).unwrap();
                let mut got = [0; 4096];
                if let Ok(n) = a.read(client, &mut got) { received.extend_from_slice(&got[..n]); }
            }
            if let Some(pkt) = a.poll_transmit(now, &mut bytes, 64).unwrap().packet {
                b.input(now, pkt.ip, &bytes[..pkt.len]).unwrap();
            }
            if received.len() == response.len() { break; }
        }
        assert_eq!(received, response);
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# If the SYN-ACK timer fires, the server SHOULD retransmit a SYN-ACK segment with neither data nor
//# Fast Open options for compatibility reasons.
#[test]
fn early_response_actual_syn_retry_anchor_and_ack_handoff() {
    for (units, reserved, iss, acked) in [
        (1_000_000, false, 100, 0u32),
        (1_000_000_000, true, u32::MAX - 1000, 500),
        (1_000_000, true, u32::MAX - 1000, 4000),
    ] {
        let mut c = cfg(units);
        c.timestamps = true;
        c.mss = 1012;
        c.rto_min_us = 1;
        let (_, mut a, syn) = opening(c, iss, true, b"request");
        let cookie = wire::FastOpenCookie::new(&[8; 8]).unwrap();
        a.passive_fast_open(Some(cookie), true);
        a.write(&[42; 4000]).unwrap();
        let fbytes = emit_at_us(&mut a, 20_000, reserved);
        let first = wire::parse(ip(a.tuple()), &fbytes).unwrap();
        assert_eq!(first.options.fast_open, Some(cookie));
        assert!(first.payload.is_empty());
        let anchor = a.rto_deadline.unwrap();
        for us in [40_000, 50_000, 60_000, 70_000] {
            emit_at_us(&mut a, us, reserved);
        }
        let head = a.rack.head_transmission(a.iss.wrapping_add(1));
        a.input(a.config.timebase.ticks_from_us(80_000), &wire::parse(ip(reverse(tuple())), &syn).unwrap()).unwrap();
        assert_eq!(a.rto_deadline, Some(anchor));
        assert!(wire::parse(ip(a.tuple()), &emit_at_us(&mut a, 90_000, reserved)).unwrap().payload.is_empty());
        let dl = a.rto_deadline.unwrap();
        a.timeout(dl).unwrap();
        let dl_us = a.config.timebase.us_from_ticks(dl);
        let rbytes = emit_at_us(&mut a, dl_us, reserved);
        let retry = wire::parse(ip(a.tuple()), &rbytes).unwrap();
        assert_eq!((retry.header.flags & (SYN | ACK), retry.header.sequence, retry.header.acknowledgment), (SYN | ACK, first.header.sequence, first.header.acknowledgment));
        assert!(retry.payload.is_empty() && retry.options.fast_open.is_none());
        assert_eq!(a.rack.head_transmission(a.iss.wrapping_add(1)), head);
        assert!(a.sack_post_rto.is_none() && a.sample.is_none());
        a.write(b"x").unwrap();
        assert_eq!(a.transmit(a.now, &mut [0; 2048]), Ok(None));
        acknowledge(&mut a, 2_200_000, acked, &[(3000, 4000)]);
        assert!(a.handshake_complete() && a.acknowledged == u64::from(acked) && a.rtt.srtt().is_none());
        assert!(a.rto() >= a.config.timebase.ticks_from_us(3_000_000));
    }
}

#[test]
fn early_response_window_gso_prr_pmtu_cork_and_fin_semantics() {
    // Window boundary (1, 700, 1700) + bounded GSO + PMTU shrink + pacing + cork + TS budget.
    for (window, reserved, iss) in [(1u32, false, 100), (700, true, u32::MAX - 100), (1700, false, u32::MAX - 100)] {
        let (_, mut a, _) = opening(cfg(1_000_000), iss, true, b"request");
        a.snd_wnd = window;
        a.write(&[42; 4000]).unwrap();
        emit_at_us(&mut a, 20_000, reserved);
        let (una, anchor) = (a.snd_una, a.rto_deadline);
        let mut sent = 0;
        for now in [300_000, 600_000, 900_000] {
            a.timeout(now).unwrap();
            let mut bytes = [0; 2048];
            let Some(n) = a.transmit_selected(now, &mut bytes, reserved).unwrap() else { continue };
            let data = wire::parse(ip(a.tuple()), &bytes[..n]).unwrap();
            if reserved {
                let mut d = a.last_departure.unwrap();
                a.accept_reserved_output(now, &mut d, 0, data.payload.len(), true).unwrap();
            }
            sent += data.payload.len() as u32;
        }
        assert_eq!((sent, a.flight(), a.snd_nxt, a.rto_deadline), (window - 1, window, una.wrapping_add(window), anchor));
    }
    // Partial SACK PRR + FIN wait + early close + peer SYN|FIN into TIME-WAIT.
    let mut c = cfg(1_000_000);
    c.rack = false;
    c.tlp = false;
    let (_, mut a, _) = opening(c, u32::MAX - 1000, true, b"request");
    emit_at_us(&mut a, 20_000, false);
    for (n, us) in [(500, 40_000), (500, 50_000), (1000, 60_000), (1000, 70_000), (1000, 80_000)] {
        a.write(&vec![42; n]).unwrap();
        emit_at_us(&mut a, us, false);
    }
    a.shutdown().unwrap();
    assert_eq!(a.fin_sequence, None);
    acknowledge(&mut a, 200_000, 500, &[(1000, 4000)]);
    assert_eq!(a.prr.unwrap().counters(), (5, 4, 0));
    acknowledge(&mut a, 210_000, 4000, &[]);
    let fbytes = emit_at_us(&mut a, 220_000, false);
    let fin = wire::parse(ip(a.tuple()), &fbytes).unwrap();
    assert!(fin.header.flags & FIN != 0 && fin.payload.is_empty());
    acknowledge(&mut a, 230_000, 4001, &[]);
    assert_eq!(a.state, State::FinWait2);

    // Peer SYN|FIN + early close -> TIME-WAIT with single ACK; split ACK history records single advance.
    let (_, _, syn_bytes) = opening(cfg(1_000_000), 100, true, b"request");
    let mut syn = wire::parse(ip(reverse(tuple())), &syn_bytes).unwrap();
    syn.header.flags |= FIN;
    let mut a = Connection::passive_with_receive(tuple(), cfg(1_000_000), 100, 0, &syn, true, Default::default(), Default::default()).unwrap();
    assert_eq!(a.read(&mut [0; 32]).unwrap(), 7);
    a.close().unwrap();
    emit_at_us(&mut a, 20_000, false);
    assert!(wire::parse(ip(a.tuple()), &emit_at_us(&mut a, 30_000, false)).unwrap().header.flags & FIN != 0);
    acknowledge(&mut a, 40_000, 1, &[]);
    assert_eq!(a.state, State::TimeWait);
    assert_eq!(wire::parse(ip(a.tuple()), &emit_at_us(&mut a, 40_000, false)).unwrap().header.flags, ACK);

    // PMTU shrink + pacing + cork + timestamp budget keep SYN-ACK anchor.
    let mut c = cfg(1_000_000_000);
    c.pmtud = Some(crate::PmtudConfig::new(1500));
    c.pacing = Some(crate::PacingConfig { max_burst_segments: 1, ..Default::default() });
    let (_, mut a, _) = opening(c, 100, true, b"request");
    a.write(&[42; 6000]).unwrap();
    emit_at_us(&mut a, 20_000, false);
    emit_at_us(&mut a, 40_000, false);
    let pace = a.general_pacing_deadline(a.now).unwrap();
    a.set_first_hop_mtu(a.now, 540).unwrap();
    assert_eq!(a.mss, 500);
    a.timeout(pace).unwrap();
    let pace_us = a.config.timebase.us_from_ticks(pace);
    let rbytes = emit_at_us(&mut a, pace_us, false);
    let retry = wire::parse(ip(a.tuple()), &rbytes).unwrap();
    assert!(retry.header.flags & SYN != 0 && retry.payload.is_empty());

    let (_, mut a, _) = opening(cfg(1_000_000), 100, true, b"request");
    a.write_with_options(b"queued", true, false).unwrap();
    emit_at_us(&mut a, 20_000, true);
    let end = a.cork_deadline.unwrap();
    a.timeout(end).unwrap();
    assert_eq!(wire::parse(ip(a.tuple()), &emit_at_us(&mut a, 220_000, true)).unwrap().payload, b"queued");

    let mut c = cfg(1_000_000);
    c.timestamps = true;
    let (_, mut a, _) = opening(c, 100, true, b"r");
    a.config.timestamp_bytes_per_tick = 1;
    a.write(b"abc").unwrap();
    emit_at_us(&mut a, 20_000, true);
    assert_eq!(a.transmit(a.now, &mut [0; 2048]), Err(Error::TimestampBudgetExceeded));
    a.timeout(a.next_deadline().unwrap()).unwrap();
    assert_eq!(wire::parse(ip(a.tuple()), &emit_at_us(&mut a, 21_000, true)).unwrap().payload, b"a");
}

#[test]
fn early_response_public_fallbacks_abandon_and_tight_window() {
    // Public direct/reserved before final ACK (early off vs on, both timebases).
    for (units, reserved, early) in [(1_000_000, false, false), (1_000_000_000, true, true)] {
        let (mut a, mut b, l) = public_pair_policy(early, units, false, false);
        if reserved {
            b.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap();
        }
        let t = |us| us * (units / 1_000_000);
        let (client, child) = public_open(&mut a, &mut b, l, t(100));
        assert_eq!(b.read(child, &mut [0; 32]).unwrap(), 7);
        b.write(child, b"early reply").unwrap();
        let synack = public_packet(&mut b, t(200), reserved);
        a.input(t(200), synack.0, &synack.1).unwrap();
        if early {
            let data = public_packet(&mut b, t(300), reserved);
            a.input(t(300), data.0, &data.1).unwrap();
            let mut got = [0; 32];
            assert_eq!(a.read(client, &mut got).unwrap(), 11);
        } else {
            assert!(b.poll_transmit(t(300), &mut [0; 2048], 64).unwrap().packet.is_none());
        }
        let ack = public_packet(&mut a, t(400), false);
        b.input(t(400), ack.0, &ack.1).unwrap();
        assert_eq!(b.acknowledged(child).unwrap(), if early { 11 } else { 0 });
    }

    // Tight peer window + first-hop MTU cap + partially committed GSO group abandon.
    let (mut a, mut b, l) = public_pair_policy(true, 1_000_000, false, false);
    b.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 8192, max_segments: 8 }).unwrap();
    let (client, child) = public_open(&mut a, &mut b, l, 100);
    b.write(child, &[42; 10000]).unwrap();
    let synack = public_packet(&mut b, 200, true);
    a.input(200, synack.0, &synack.1).unwrap();
    let mut bytes = [0; 2048];
    let (out, tok) = b.poll_reserved_transmit(300, &mut bytes, 64).unwrap();
    let tok = tok.unwrap();
    assert_eq!(b.transmit_segmentation(tok).unwrap().payload_len, 4000);
    b.accept_transmit(300, tok).unwrap();
    a.input(300, out.packet.unwrap().ip, &bytes[..out.packet.unwrap().len]).unwrap();
    assert_eq!(a.read(client, &mut bytes).unwrap(), 1000);
    assert!(b.abandon_transmit(tok).unwrap());
    assert_eq!(b.close_reason(child).unwrap(), Some(CloseReason::Aborted));

    // Auth fallbacks (bad cookie, no cookie, disabled listener, quota, reset debt, request-only, expired) withhold early data.
    for mode in 0..7 {
        let (mut a, mut b, l) = public_pair_policy(true, 1_000_000, false, false);
        b.set_listener_fast_open(l, 1).unwrap();
        if matches!(mode, 3 | 4) {
            let (client, child) = public_open(&mut a, &mut b, l, 100);
            let sa = public_packet(&mut b, 200, false);
            b.write(child, b"first").unwrap();
            public_packet(&mut b, 210, false);
            if mode == 4 {
                a.input(220, sa.0, &sa.1).unwrap();
                a.abort(client).unwrap();
                let rst = public_packet(&mut a, 230, false);
                b.input(230, rst.0, &rst.1).unwrap();
                b.release(child).unwrap();
            }
        }
        let local = core::net::SocketAddr::new(tuple().remote.ip(), 2002);
        a.connect_fast_open(300, local, tuple().local, b"second").unwrap();
        let syn = public_packet(&mut a, 300, false);
        let parsed = wire::parse(syn.0, &syn.1).unwrap();
        let mut opts = parsed.raw_options.to_vec();
        let pos = opts.windows(2).position(|w| w == [34, 10]).unwrap();
        match mode {
            0 => opts[pos + 2] ^= 1,
            1 => opts[pos..pos + 10].fill(1),
            2 => b.set_listener_fast_open(l, 0).unwrap(),
            5 => { opts[pos + 1] = 2; opts[pos + 2..pos + 10].fill(1); }
            _ => {}
        }
        let len = wire::encode(syn.0, parsed.header, &opts, if mode == 1 { &[] } else { parsed.payload }, &mut bytes).unwrap();
        let at = if mode == 6 { 2 * crate::fast_open::LIFETIME_US } else { 310 };
        b.input(at, syn.0, &bytes[..len]).unwrap();
        assert!(b.accept(l).is_err(), "mode={mode}");
        let out = b.poll_transmit(at + 10, &mut bytes, 64).unwrap().packet.unwrap();
        let child = out.connection.unwrap();
        assert_eq!(b.transport_info(child).unwrap().cwnd, 10000);
        b.write(child, b"wait").unwrap();
        assert!(b.poll_transmit(at + 20, &mut bytes, 64).unwrap().packet.is_none());
    }
}
