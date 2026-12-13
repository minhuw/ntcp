use super::*;
use crate::connection::test_support::{commit_reserved, select_and_commit};
use crate::test_support::make_seg;

fn client(iss: u32, size: usize) -> Connection {
    let mut cfg = config(8192, 536);
    cfg.timestamps = true;
    cfg.sack = true;
    let mut a = Connection::active(tuple(), cfg, iss, 0).unwrap();
    let mut cache = crate::fast_open::FastOpen::new().unwrap();
    cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(536));
    let cached = cache.get(0, 100, tuple().local.ip(), tuple().remote.ip());
    assert_eq!(a.prepare_fast_open(cached, &vec![42; size]).unwrap(), size);
    a
}

fn synack_with_payload(a: &mut Connection, acked: u32, now: u64, payload: &[u8]) {
    let opts = wire::Options {
        mss: Some(536),
        sack_permitted: true,
        timestamps: Some((0, a.timestamp_value(0))),
        fast_open: Some(wire::FastOpenCookie::new(&[8; 8]).unwrap()),
        ..Default::default()
    };
    let seg = make_seg(
        tuple().remote.port(), tuple().local.port(),
        999, a.iss.wrapping_add(1 + acked).0, SYN | ACK, 8192, opts, payload,
    );
    a.input(now, &seg).unwrap();
}

fn synack(a: &mut Connection, acked: u32, now: u64) {
    synack_with_payload(a, acked, now, &[]);
}

fn selected_packet(a: &mut Connection, now: &mut u64, reserved: bool) -> Option<Vec<u8>> {
    let mut bytes = vec![0; 2048];
    let len = a.transmit_selected(*now, &mut bytes, reserved).unwrap()?;
    if reserved {
        commit_reserved(a, *now + 10);
    }
    *now += 100;
    bytes.truncate(len);
    Some(bytes)
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
//# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not
//# acknowledged, the client retransmits the data in the ACK packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 1. Send a SYN packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 2. Advance to SYN-SENT state and update SND.NXT to include the data accordingly.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 2. Send an ACK packet. Set acknowledgment number to RCV.NXT and include the data after SND.UNA if
//# data is available.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# 3. Advance to the ESTABLISHED state.
#[test]
fn syn_data_ack_bounds_wrap_partial_retry_and_flush() {
    for iss in [100, u32::MAX - 4] {
        for acked in [0, 3, 12] {
            let mut a = client(iss, 12);
            assert_eq!(a.transmit(0, &mut [0; 19]), Err(Error::OutputTooSmall));
            let bytes = packet(&mut a, 0);
            let syn = wire::parse(ip(tuple()), &bytes).unwrap();
            assert_eq!((syn.header.sequence, syn.header.flags & (SYN | ACK | PSH), syn.payload), (iss, SYN, &[42; 12][..]));
            assert_eq!((a.flight(), a.state(), a.snd_nxt, a.data_flight()), (13, State::SynSent, Seq(iss.wrapping_add(13)), 12));
            assert_eq!(a.last_output_range, Some(TxStreamRange { start: 0, end: 12 }));
            assert_eq!(a.flush().unwrap(), 0);
            synack_with_payload(&mut a, acked, 1000, b"response");
            let mut resp = [0; 8];
            assert_eq!(a.read(&mut resp), Ok(8));
            assert_eq!(&resp, b"response");
            assert_eq!(a.congestion.ack_history(), Some((Seq(iss), Seq(iss).wrapping_add(1 + acked))));
            assert_eq!((a.state(), a.transport_info().syn_data_fully_acked, a.acknowledged), (State::Established, acked == 12, acked as u64));
            let rbytes = packet(&mut a, 1000);
            let repair = wire::parse(ip(tuple()), &rbytes).unwrap();
            assert_eq!((repair.header.flags & (SYN | ACK), repair.header.acknowledgment), (ACK, 1008));
            assert_eq!(repair.payload.len(), 12 - acked as usize);
            assert_eq!(repair.header.flags & PSH != 0, acked != 12);
            if acked != 12 {
                assert_eq!(repair.header.sequence, iss.wrapping_add(1 + acked));
                assert!(a.sample.is_none());
            }
        }
        // Over-ACK rejected.
        let mut a = client(iss, 12);
        packet(&mut a, 0);
        synack(&mut a, 13, 1000);
        assert_eq!((a.state(), a.acknowledged, a.send.len()), (State::SynSent, 0, 12));
        assert!(a.fast_open_learned.is_none());
    }
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-7.1
//= type=test
//# The TFO protocol deals with this problem by falling back to the regular TCP handshake and
//# retransmitting the SYN without data or cookie options after the initial SYN timeout.
#[test]
fn timeout_bare_syn_retains_data_and_karn() {
    let mut a = client(u32::MAX - 2, 12);
    packet(&mut a, 0);
    let dl = a.next_deadline().unwrap();
    a.timeout(dl).unwrap();
    let bytes = packet(&mut a, dl);
    let syn = wire::parse(ip(tuple()), &bytes).unwrap();
    assert!(syn.header.flags & SYN != 0 && syn.payload.is_empty() && syn.options.fast_open.is_none());
    assert_eq!(a.send.len(), 12);
    assert!(a.sample.is_none());
    synack(&mut a, 0, dl + 1000);
    let rbytes = packet(&mut a, dl + 1000);
    let repair = wire::parse(ip(tuple()), &rbytes).unwrap();
    assert_eq!((repair.payload, repair.header.flags & PSH != 0), (&[42; 12][..], true));
    // Reserved SYN exact range & acceptance RTT.
    let mut b = client(100, 12);
    b.transmit_selected(0, &mut [0; 2048], true).unwrap().unwrap();
    let mut d = b.last_departure.unwrap();
    assert!(d.syn && d.stream && d.start == 100);
    b.accept_reserved_output(10_000, &mut d, 0, 12, true).unwrap();
    assert_eq!(b.rack.head_transmission(Seq(101)).unwrap().0, Seq(113));
    synack(&mut b, 12, 30_000);
    assert_eq!((b.rtt.srtt(), b.acknowledged), (Some(20_000), 12));
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//# a. If the SYN packet does not have enough option space for the Fast Open option, abort TFO and fall
//# back to the regular 3WHS.
#[test]
fn option_lengths_small_path_and_timestamp_credit() {
    for len in [4, 8, 12, 16] {
        let mut a = client(100, 0);
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[1; 16][..len]).unwrap(), Some(536));
        a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), &[1; 496]).unwrap();
        let bytes = packet(&mut a, 0);
        let syn = wire::parse(ip(tuple()), &bytes).unwrap();
        assert_eq!(syn.options.fast_open.unwrap().as_bytes().len(), len);
        assert!(syn.options.sack_permitted && syn.raw_options.len() + syn.payload.len() <= 536);
    }
    let mut a = client(100, 12);
    a.config.timestamp_bytes_per_tick = 1;
    assert!(wire::parse(ip(tuple()), &packet(&mut a, 0)).unwrap().payload.is_empty());
    assert_eq!((a.send.len(), a.snd_nxt), (12, Seq(101)));
    let mut a = client(100, 12);
    a.send_ip_payload_limit = 44;
    let bytes = packet(&mut a, 0);
    let syn = wire::parse(ip(tuple()), &bytes).unwrap();
    assert!(syn.payload.is_empty() && syn.options.fast_open.is_none() && bytes.len() <= 44);
    synack(&mut a, 0, 1000);
    let abytes = packet(&mut a, 1000);
    let ack = wire::parse(ip(tuple()), &abytes).unwrap();
    assert_eq!((ack.header.flags & (SYN | ACK), ack.payload), (ACK, &[42; 12][..]));
}

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
//# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not
//# acknowledged, the client retransmits the data in the ACK packet.
fn repair_obeys_negotiated_window(reserved: bool) {
    for iss in [100, u32::MAX - 100] {
        for acked in [0, 13] {
            let mut a = client(iss, 496);
            let mut now = 0;
            selected_packet(&mut a, &mut now, reserved).unwrap();
            let seg = make_seg(
                tuple().remote.port(), tuple().local.port(), 999, iss.wrapping_add(1 + acked), SYN | ACK, 8192,
                wire::Options { mss: Some(64), timestamps: Some((0, a.timestamp_value(0))), sack_permitted: true, ..Default::default() },
                &[],
            );
            a.input(1000, &seg).unwrap();
            assert_eq!((a.mss, a.congestion.cwnd()), (52, 208));
            now = 2000;
            let mut sent = 0;
            while let Some(bytes) = selected_packet(&mut a, &mut now, reserved) {
                let p = wire::parse(ip(tuple()), &bytes).unwrap();
                assert_eq!(p.header.sequence, iss.wrapping_add(1 + acked + sent));
                sent += p.payload.len() as u32;
            }
            assert_eq!(sent, 208);
            assert_eq!(a.fast_open_retry, Some((Seq(iss.wrapping_add(1 + acked + 208)), Seq(iss.wrapping_add(497)))));
            let seq = a.receive.next();
            let ack = a.snd_una.wrapping_add(52);
            inject_sack(&mut a, now, seq, ack, ACK, 8192, &[], &[]);
            now += 100;
            let credit = a.congestion.cwnd().saturating_sub(156);
            let mut resumed = 0;
            while let Some(bytes) = selected_packet(&mut a, &mut now, reserved) {
                resumed += wire::parse(ip(tuple()), &bytes).unwrap().payload.len() as u32;
            }
            assert_eq!(resumed, credit.min(496 - acked - 208));
            assert!(a.sample.is_none());
        }
    }
}

#[test]
fn scalar_fast_open_repair_stops_at_negotiated_cwnd() {
    repair_obeys_negotiated_window(false);
}

#[test]
fn reserved_fast_open_repair_stops_at_negotiated_cwnd() {
    repair_obeys_negotiated_window(true);
}

#[test]
fn deferred_tfo_push_flush_clipping_and_simultaneous_open() {
    // Flush clears automatic push on replacement; clipped SYN keeps retained push clean.
    for retained in [0, 6] {
        let mut a = client(u32::MAX - 4, 12);
        if retained != 0 {
            a.config.timestamp_bytes_per_tick = 7;
            assert_eq!(wire::parse(ip(tuple()), &packet(&mut a, 0)).unwrap().payload.len(), retained);
            a.config.timestamp_bytes_per_tick = 1 << 20;
        }
        assert_eq!(a.flush(), Ok(12 - retained));
        assert_eq!(a.write_with_push(b"replacement!", false), Ok(12));
        if retained == 0 {
            assert_eq!(wire::parse(ip(tuple()), &packet(&mut a, 0)).unwrap().header.flags & PSH, 0);
        }
        synack(&mut a, 0, 1000);
        assert!(!a.send.pushed(0, a.send.len()));
        assert_eq!(wire::parse(ip(tuple()), &packet(&mut a, 1000)).unwrap().header.flags & PSH, 0);
    }
    // Deferred TFO push stays at original SYN end across ack, later writes, EOR, clipping, resize, and simultaneous open.
    for (reserved, acked) in [(false, 0u32), (true, 3), (false, 12)] {
        let mut a = client(100, 12);
        a.nagle = false;
        a.write_with_push(b"later", false).unwrap();
        let mut now = 0;
        assert_eq!(wire::parse(ip(tuple()), &selected_packet(&mut a, &mut now, reserved).unwrap()).unwrap().header.flags & PSH, 0);
        synack(&mut a, acked, 1000);
        let rem = 12 - acked as usize;
        assert_eq!(a.send.pushed(0, rem), rem != 0);
        assert!(!a.send.pushed(rem, a.send.len() - rem));
        now = 2000;
        let obytes = selected_packet(&mut a, &mut now, reserved).unwrap();
        let out = wire::parse(ip(tuple()), &obytes).unwrap();
        assert_eq!((out.header.flags & PSH != 0, out.payload.len()), (rem != 0, rem));
    }
    for clipped in [false, true] {
        let mut a = client(u32::MAX - 4, 12);
        a.nagle = false;
        a.finish_send(12, true, true, false);
        if clipped { a.config.timestamp_bytes_per_tick = 7; }
        assert_eq!(wire::parse(ip(tuple()), &packet(&mut a, 0)).unwrap().payload.len(), if clipped { 6 } else { 12 });
        a.config.timestamp_bytes_per_tick = 1 << 20;
        a.write_with_push(b"later", false).unwrap();
        a.snd_wnd = 13;
        assert_eq!(a.flush(), Ok(5));
        a.write_with_push(b"after", false).unwrap();
        a.set_buffer_capacities(8, 8192, usize::MAX).unwrap();
        synack(&mut a, 3, 1000);
        assert!(a.send.pushed(8, 1) && !a.send.pushed(9, 5));
        let rbytes = packet(&mut a, 1000);
        let r = wire::parse(ip(tuple()), &rbytes).unwrap();
        assert_eq!(r.header.flags & PSH != 0, !clipped);
        if clipped {
            assert_ne!(wire::parse(ip(tuple()), &packet(&mut a, 2000)).unwrap().header.flags & PSH, 0);
        }
    }
    // Simultaneous open & terminal cleanup of deferred_tfo_push.
    let mut a = client(u32::MAX - 4, 12);
    packet(&mut a, 0);
    a.input(100, &make_seg(tuple().remote.port(), tuple().local.port(), 999, 0, SYN, 8192, Default::default(), &[])).unwrap();
    packet(&mut a, 200);
    synack(&mut a, 3, 1000);
    assert!(!a.deferred_tfo_push && a.send.pushed(0, a.send.len()));
    let mut b = client(100, 12);
    b.terminal(CloseReason::Reset);
    assert!(!b.deferred_tfo_push && !client(100, 0).deferred_tfo_push);
}

#[test]
fn passive_syn_data_guards_and_crossing_syn_dsack() {
    // Rejected SYN data guards (TS/reset/conflicting SYN) and ordinary hidden SYN data on terminal reset.
    for (seq, flags, ts, state, retry) in [
        (100, SYN, Some((10, 0)), State::SynReceived, true),
        (100, SYN, Some((9, 0)), State::SynReceived, false),
        (100, SYN, None, State::SynReceived, false),
        (102, SYN, Some((10, 0)), State::Closed, false),
        (101, SYN | RST, None, State::Closed, false),
    ] {
        let mut cfg = config(8192, 536);
        cfg.timestamps = true;
        let init = make_seg(tuple().local.port(), tuple().remote.port(), 100, 0, SYN, 8192, wire::Options { timestamps: Some((10, 0)), ..Default::default() }, &[]);
        let mut b = Connection::passive(reverse(tuple()), cfg, 900, 0, &init).unwrap();
        packet(&mut b, 10);
        let dup = make_seg(tuple().local.port(), tuple().remote.port(), seq, 0, flags, 8192, wire::Options { timestamps: ts, ..Default::default() }, b"abc");
        b.input(20, &dup).unwrap();
        assert_eq!((b.state, b.syn_pending, b.receive_used), (state, retry, 0));
    }
    let init = make_seg(tuple().local.port(), tuple().remote.port(), 100, 0, SYN, 8192, Default::default(), b"abc");
    let mut b = Connection::passive(reverse(tuple()), config(8192, 536), 900, 0, &init).unwrap();
    packet(&mut b, 10);
    b.input(20, &make_seg(tuple().local.port(), tuple().remote.port(), 101, 0, RST, 8192, Default::default(), &[])).unwrap();
    assert_eq!((b.state(), b.terminal_readable_bytes()), (State::Closed, 0));

    // Passive syn_data_acked latch & empty SYN server-first gate.
    for (payload, early) in [(b"".as_slice(), true), (b"early".as_slice(), false), (b"early".as_slice(), true)] {
        let mut a = client(u32::MAX, 5);
        let bytes = packet(&mut a, 0);
        let mut syn = wire::parse(ip(tuple()), &bytes).unwrap();
        syn.payload = payload;
        let mut cfg = config(8192, 536);
        cfg.fast_open_early_response = true;
        let mut b = Connection::passive_with_receive(reverse(tuple()), cfg, 900, 0, &syn, early, Default::default(), Default::default()).unwrap();
        b.passive_fast_open(None, early);
        assert!(!b.transport_info().syn_data_acked);
        let rbytes = packet(&mut b, 0);
        let r = wire::parse(ip(reverse(tuple())), &rbytes).unwrap();
        assert_eq!(r.header.acknowledgment, u32::MAX.wrapping_add(1 + if early { payload.len() as u32 } else { 0 }));
        assert_eq!(b.transport_info().syn_data_acked, early && !payload.is_empty());
        if payload.is_empty() {
            b.write(b"hi").unwrap();
            assert_eq!(b.transmit(1, &mut [0; 2048]).unwrap().is_some(), early);
        }
    }

    // Simultaneous open rejects recognized TFO SYN data until retransmitted, and emits SYN DSACK only on validated completion.
    let mut a = client(u32::MAX - 4, 496);
    let mut b = Connection::active(reverse(tuple()), a.config.clone(), 900, 0).unwrap();
    let (a_syn, b_syn) = (packet(&mut a, 0), packet(&mut b, 0));
    a.input(10, &wire::parse(ip(b.tuple()), &b_syn).unwrap()).unwrap();
    b.input(10, &wire::parse(ip(a.tuple()), &a_syn).unwrap()).unwrap();
    assert_eq!(b.receive_used, 0);
    let (a_sa, b_sa) = (packet(&mut a, 20), packet(&mut b, 20));
    assert_eq!(wire::parse(ip(b.tuple()), &b_sa).unwrap().header.acknowledgment, (u32::MAX - 4).wrapping_add(1));
    a.input(30, &wire::parse(ip(b.tuple()), &b_sa).unwrap()).unwrap();
    b.input(30, &wire::parse(ip(a.tuple()), &a_sa).unwrap()).unwrap();
    let rbytes = packet(&mut a, 40);
    let retry = wire::parse(ip(a.tuple()), &rbytes).unwrap();
    assert_eq!(retry.payload, &[42; 496]);
    b.input(50, &retry).unwrap();
    assert_eq!(b.read(&mut [0; 512]), Ok(496));

    // Crossing SYN DSACK trace, invalid completions, and payload preservation.
    for (irs, sack, fast_open) in [(1234, true, true), (u32::MAX, false, true), (u32::MAX, true, false)] {
        let setup = || {
            let mut cfg = config(8192, 1460);
            cfg.delayed_ack_us = 0;
            cfg.sack = sack;
            cfg.timestamps = true;
            let mut a = Connection::active(tuple(), cfg, 0, 0).unwrap();
            let mut cache = crate::fast_open::FastOpen::new().unwrap();
            cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[0xab, 0xcd, 0x12, 0x34]).unwrap(), Some(1460));
            a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), &[42; 1000]).unwrap();
            packet(&mut a, 0);
            let mut peer = make_seg(
                tuple().remote.port(), tuple().local.port(), irs, 0, SYN, 14600,
                wire::Options {
                    mss: Some(1040), window_scale: Some(6), sack_permitted: sack, timestamps: Some((7, 0)),
                    fast_open: fast_open.then(|| wire::FastOpenCookie::new(&[0x87, 0x65, 0x43, 0x21]).unwrap()),
                    ..Default::default()
                },
                &[43; 500],
            );
            a.input(5_000, &peer).unwrap();
            assert_eq!(a.receive_used, if fast_open { 0 } else { 500 });
            packet(&mut a, 5_000);
            peer.header.flags = SYN | ACK;
            peer.header.acknowledgment = 1001;
            peer.payload = if fast_open { &[] } else { &[43; 500] };
            (a, peer)
        };
        // Invalid completion variants stay SynReceived.
        for (seq, ack, flags, ts) in [
            (irs.wrapping_add(1), 1001, SYN | ACK, Some((7, 0))),
            (irs, 1002, SYN | ACK, Some((7, 0))),
            (irs, 1001, SYN | ACK, Some((6, 0))),
        ] {
            let (mut a, mut bad) = setup();
            bad.header.sequence = seq;
            bad.header.acknowledgment = ack;
            bad.header.flags = flags;
            bad.options.timestamps = ts;
            a.input(50_000, &bad).unwrap();
            assert_eq!(a.state(), State::SynReceived);
        }
        let (mut a, peer) = setup();
        a.sack_omit = true;
        a.input(50_000, &peer).unwrap();
        assert_eq!(a.state(), State::Established);
        let rbytes = packet(&mut a, 50_000);
        let reply = wire::parse(ip(tuple()), &rbytes).unwrap();
        let expected_dsack = if !sack {
            None
        } else if fast_open {
            Some((irs, irs.wrapping_add(1)))
        } else {
            Some((0, 500))
        };
        assert_eq!(reply.options.sack_blocks[0], expected_dsack);
    }
}

#[test]
fn syn_timeout_icmp_ptb_pending_writer_and_resegmentation() {
    // Timed-out SYN-ACK rearms residual TFO with data-phase floor; 2-retry budget keeps exponential wait.
    for (reserved, acked) in [(false, 0u32), (true, 3)] {
        let mut a = client(100, 12);
        let mut bytes = [0; 2048];
        for now in [0, 1_000_000] {
            if now != 0 { a.timeout(now).unwrap(); }
            let n = a.transmit_selected(now, &mut bytes, reserved).unwrap().unwrap();
            let syn = wire::parse(ip(tuple()), &bytes[..n]).unwrap();
            assert_eq!(syn.payload.len(), if now == 0 { 12 } else { 0 });
            if reserved {
                let mut d = a.last_departure.unwrap();
                a.accept_reserved_output(now, &mut d, 0, syn.payload.len(), true).unwrap();
            }
        }
        synack(&mut a, acked, 1_100_000);
        assert_eq!((a.rto_deadline, a.rto(), a.rtt.srtt()), (Some(4_100_000), 3_000_000, None));
    }
    let mut a = client(100, 12);
    a.set_handshake_retransmission_limit(core::num::NonZeroU8::new(2));
    for (retry, now) in [(0, 0), (1, 1_000_000), (2, 3_000_000)] {
        if retry != 0 { a.timeout(now).unwrap(); }
        packet(&mut a, now);
        assert_eq!(a.committed_syn_retransmissions, retry);
    }
    a.timeout(7_000_000).unwrap();
    assert_eq!(a.reason, Some(CloseReason::TimedOut));

    // ICMP & RST validation + PTB on SYN-data retries bare SYN without stream PTB repair.
    let mut a = client(100, 12);
    packet(&mut a, 0);
    assert!(!a.network_error(1, 99, NetworkError::SoftUnreachable).unwrap());
    assert!(!a.network_error(2, 114, NetworkError::SoftUnreachable).unwrap());
    assert!(a.network_error(3, 100, NetworkError::SoftUnreachable).unwrap());
    for ack in [100, 101, 113, 114] {
        let mut c = client(100, 12);
        packet(&mut c, 0);
        c.input(1, &make_seg(tuple().remote.port(), tuple().local.port(), 99, ack, RST | ACK, 0, Default::default(), &[])).unwrap();
        assert_eq!(c.state() == State::Closed, (101..=113).contains(&ack));
    }
    use crate::{CorrelatedPmtu, CorrelatedSegment, PmtuFeedback};
    for current in [false, true] {
        let tpl = client(100, 200);
        let mut cfg = tpl.config.clone();
        cfg.pmtud = Some(crate::PmtudConfig::new(1500));
        let mut c = Connection::active(tuple(), cfg, 100, 0).unwrap();
        c.fast_open = tpl.fast_open;
        c.fast_open_initial = 200;
        c.write(&[42; 200]).unwrap();
        let bytes = packet(&mut c, 0);
        let size = bytes.len() as u32 + 20;
        assert!(!c.pmtu_feedback(0, 99, size, 20, 68).unwrap());
        let fb = c.correlated_pmtu_feedback(
            1,
            CorrelatedPmtu {
                segment: CorrelatedSegment { start: 100, end: 301, ip_packet_len: size, ip_header_len: 20 },
                quoted_packet_len: size, candidate_mtu: 68, current_path: current,
                path_estimate: current.then(|| c.path_mtu_info().unwrap().current_mtu),
            },
            None,
        ).unwrap().feedback;
        assert_eq!(matches!(fb, PmtuFeedback::Decreased { .. }), current);
        assert!(c.ptb_idle());
        let rbytes = packet(&mut c, 2);
        let retry = wire::parse(ip(tuple()), &rbytes).unwrap();
        assert!(retry.header.flags & SYN != 0 && retry.payload.is_empty());
    }

    // Pending writer adaptive ACK init + partial SYN-ACK resegmentation ledger.
    for (units, pending, tail, idle) in [
        (1_000_000, true, true, false),
        (1_000_000_000, true, true, true),
        (1_000_000, false, false, false),
    ] {
        let mut c = client(100, 12);
        c.config.adaptive_ack = true;
        c.config.timestamps = false;
        c.config.timebase.units_per_second = units;
        let ticks = |us| us * (units / 1_000_000);
        c.ack_ato = ticks(40_000);
        c.set_fast_open_write_pending(pending).unwrap();
        packet(&mut c, 0);
        synack(&mut c, 12, ticks(200));
        assert_eq!((c.ack_engine_initialized, c.fast_open_write_pending), (pending, false));
        if tail {
            c.write(b"fresh").unwrap();
            c.transmit_selected(ticks(201), &mut [0; 2048], true).unwrap().unwrap();
            let mut d = c.last_departure.take().unwrap();
            c.accept_reserved_output(ticks(202), &mut d, 0, 5, true).unwrap();
            assert_eq!(c.ack_interactive, pending);
        } else {
            packet(&mut c, ticks(201));
        }
        let next = c.receive.next();
        let ack = if idle { c.snd_una } else { c.snd_nxt };
        let arrival = if idle { ticks(200) + c.rto() + 1 } else { ticks(300) };
        inject(&mut c, arrival, next, ack, ACK, 8192, b"response");
        assert_eq!(c.ack_pending, !(pending && tail && !idle));
        c.terminal(CloseReason::Reset);
        assert_eq!(c.set_fast_open_write_pending(true), Err(Error::InvalidState));
    }

    // Partial SYN-ACK resegmentation counts original identity in both scalar and reserved paths.
    for reserved in [false, true] {
        let mut c = config(16384, 1460);
        c.timestamps = false;
        c.sack = true;
        c.rack = true;
        let iss = u32::MAX - 500;
        let mut a = Connection::active(tuple(), c, iss, 0).unwrap();
        let mut cache = crate::fast_open::FastOpen::new().unwrap();
        cache.learn(0, tuple().local.ip(), tuple().remote.ip(), wire::FastOpenCookie::new(&[7; 8]).unwrap(), Some(1460));
        assert_eq!(a.prepare_fast_open(cache.get(0, 100, tuple().local.ip(), tuple().remote.ip()), &[42; 1420]).unwrap(), 1420);
        let mut buf = vec![0; 4096];
        select_and_commit(&mut a, 0, &mut buf, reserved).unwrap();
        let resp = make_seg(
            tuple().remote.port(), tuple().local.port(), 999, iss.wrapping_add(101), SYN | ACK, 65535,
            wire::Options { mss: Some(1000), sack_permitted: true, ..Default::default() }, &[],
        );
        a.input(10_000, &resp).unwrap();
        for len in [1000, 320] {
            let n = select_and_commit(&mut a, 10_000, &mut buf, reserved).unwrap();
            assert_eq!(wire::parse(ip(tuple()), &buf[..n]).unwrap().payload.len(), len);
        }
        let info = a.transport_info();
        assert_eq!((info.unacked, info.retransmitted, info.ledger_valid), (2, 2, true));
        inject(&mut a, 20_000, Seq(1000), Seq(iss.wrapping_add(1421)), ACK, 65535, &[]);
        assert_eq!((a.acknowledged, a.transport_info().unacked), (1420, 0));
    }
}
