mod common;

use common::*;
use ntcp_io::{ClockDescriptor, ClockDomain, PacketLayer, TimestampUnit};
use ntcp_native::*;
use std::{
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn group_cfg(addr: IpAddr, ethernet: bool, side: u8, send_cap: usize) -> NetworkConfig {
    let mut c = base_config(addr);
    c.tcp.connection.send_capacity = send_cap;
    c.tcp.connection.send_capacity_max = 0;
    c.tcp.connection.receive_capacity = 4096;
    c.tx_timestamp_phases = 4;
    c.rx_timestamp_ranges = 4;
    if ethernet {
        c.link = Link::Ethernet {
            local_mac: [2, 0, 0, 0, 0, side],
            next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 3 - side]),
        };
    }
    c
}

fn make_pair_addrs(ip_a: IpAddr, ip_b: IpAddr, ethernet: bool, send_cap: usize) -> (Pair, ConnId, ConnId) {
    let layer = if ethernet { PacketLayer::Ethernet } else { PacketLayer::Ip };
    let (wc, ws) = Wire::pair(layer);
    let (wc, ws) = (wc.with_max_packet_len(65589), ws.with_max_packet_len(65589));
    let (to_client, to_server) = (wc.incoming(), ws.incoming());
    let (client_ctrl, server_ctrl) = (wc.ctrl(), ws.ctrl());
    let mut a = Network::new(group_cfg(ip_a, ethernet, 1, send_cap), wc, [1; 32], 0).unwrap();
    let mut b = Network::new(group_cfg(ip_b, ethernet, 2, 256), ws, [2; 32], 0).unwrap();
    let listener = b.listen(PORT, 4).unwrap();
    let server_addr = SocketAddr::new(ip_b, PORT);
    let client = a.connect(server_addr).unwrap();
    assert!(matches!(a.try_write(client, b"early", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::Connecting))));
    assert!(matches!(a.try_read(client, &mut [0; 8]), Err(Error::WouldBlock(BlockReason::Connecting))));
    let mut now = 0;
    let server = loop {
        now += 100;
        a.drive(now, BUDGET).unwrap();
        b.drive(now, BUDGET).unwrap();
        if let Ok(s) = b.accept(listener) {
            break s;
        }
        assert!(now < 100_000, "handshake did not finish");
    };
    let pair = Pair {
        client: a,
        server: b,
        listener,
        client_ctrl,
        server_ctrl,
        to_client,
        to_server,
        now,
        step_us: 10_000,
        budget: BUDGET,
        server_addr,
    };
    (pair, client, server)
}

fn make_pair(ipv6: bool, ethernet: bool) -> (Pair, ConnId, ConnId) {
    let (a, b): (IpAddr, IpAddr) = if ipv6 {
        ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap())
    } else {
        ("10.73.0.1".parse().unwrap(), "10.73.0.2".parse().unwrap())
    };
    make_pair_addrs(a, b, ethernet, 256)
}

#[test]
fn ipv4_ipv6_and_ethernet_streams_preserve_partial_write_ranges() {
    for ipv6 in [false, true] {
        for ethernet in [false, true] {
            let (mut pair, client, server) = make_pair(ipv6, ethernet);
            let data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            let (mut sent, mut read_cursor, mut received, mut partial) = (0, 0u64, Vec::new(), false);
            let mut out = [0; 113];
            for _ in 0..10_000 {
                if sent < data.len()
                    && let Ok(r) = pair.client.try_write(client, &data[sent..], WriteOptions::default())
                {
                    assert!(r.accepted > 0);
                    assert_eq!(r.range, TxStreamRange { start: sent as u64, end: (sent + r.accepted) as u64 });
                    partial |= r.accepted < data.len() - sent;
                    sent += r.accepted;
                }
                pair.step();
                while let Ok(ReadOutcome::Data { len, range, .. }) = pair.server.try_read(server, &mut out) {
                    assert_eq!(range, TxStreamRange { start: read_cursor, end: read_cursor + len as u64 });
                    read_cursor += len as u64;
                    received.extend_from_slice(&out[..len]);
                }
                if received.len() == data.len() {
                    break;
                }
            }
            assert!(partial && received == data && sent == data.len());
            assert_eq!(pair.client.try_read(client, &mut []).unwrap(), ReadOutcome::EmptyBuffer);
            assert!(drain_events(&mut pair.client).contains(&Event::Connected(client)));
            assert!(matches!(pair.client.try_write(server, b"x", WriteOptions::default()), Err(Error::InvalidHandle)));
        }
    }
}

#[test]
fn backend_backpressure_retains_input_and_abort_withdraws_unsent_frame() {
    let (mut pair, client, server) = make_pair(false, false);
    pair.client_ctrl.set_blocked(true);
    assert_eq!(pair.client.try_write(client, b"client payload", WriteOptions::default()).unwrap().accepted, 14);
    pair.client.drive(pair.now, BUDGET).unwrap();
    assert_eq!(pair.client.try_write(client, b" suffix", WriteOptions::default()).unwrap().accepted, 7);
    pair.server.try_write(server, b"server payload", WriteOptions::default()).unwrap();
    for _ in 0..100 {
        pair.step();
        if pair.client.counters().retained_input > 0 {
            break;
        }
    }
    assert!(pair.client.counters().retained_input > 0);
    pair.client_ctrl.set_blocked(false);
    let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
    for _ in 0..100 {
        pair.step();
        from_b.extend(read_all(&mut pair.client, client));
        from_a.extend(read_all(&mut pair.server, server));
        if from_a.len() == 21 && from_b.len() == 14 {
            break;
        }
    }
    assert_eq!((&from_a[..], &from_b[..]), (&b"client payload suffix"[..], &b"server payload"[..]));
    assert!(pair.client.counters().backend_backpressure > 0 && pair.client.counters().retained_input == 0);

    // Abort withdraws a certainly unsubmitted frame without transmitting its data.
    let (mut pair, client, server) = make_pair(false, false);
    pair.client_ctrl.set_blocked(true);
    pair.client.try_write(client, b"withdrawn", WriteOptions::default()).unwrap();
    assert!(pair.client.drive(pair.now, BUDGET).unwrap().tx_blocked);
    pair.client.abort(client).unwrap();
    pair.client_ctrl.set_blocked(false);
    let mut reset = false;
    for _ in 0..100 {
        pair.step();
        match pair.server.try_read(server, &mut [0; 64]) {
            Err(Error::ConnectionClosed(Some(CloseReason::Reset))) => {
                reset = true;
                break;
            }
            Err(e) if e.is_would_block() => {}
            other => panic!("withdrawn data reached peer: {other:?}"),
        }
    }
    assert!(reset && pair.client.counters().retained_input == 0);
}

#[test]
fn tx_timestamp_capacity_staged_drain_close_retention_and_hw_rejection() {
    let (mut pair, client, _) = make_pair(false, false);
    let hw_opts = WriteOptions {
        timestamps: TxTimestampRequest { hardware_transmit: true, ..Default::default() },
    };
    let before = pair.client.send_progress(client).unwrap();
    assert!(matches!(pair.client.try_write(client, b"hw", hw_opts), Err(Error::Unsupported(_))));
    assert_eq!(pair.client.send_progress(client).unwrap(), before);
    assert!(!pair.client.timestamp_capabilities().hardware_transmit);

    let opts = WriteOptions {
        timestamps: TxTimestampRequest { cookie: 41, scheduled: true, acknowledged: true, ..Default::default() },
    };
    pair.client.try_write(client, b"one", opts).unwrap();
    pair.client.try_write(client, b"two", opts).unwrap();
    let before = pair.client.send_progress(client).unwrap();
    assert!(matches!(pair.client.try_write(client, b"three", opts), Err(Error::WouldBlock(BlockReason::TimestampCapacity))));
    assert_eq!(pair.client.send_progress(client).unwrap(), before);
    pair.steps(100);
    assert!(pair.client.drain_timestamps(&mut []).more);
    assert!(matches!(pair.client.try_write(client, b"three", opts), Err(Error::WouldBlock(BlockReason::TimestampCapacity))));
    let events = drain_timestamps(&mut pair.client, client);
    assert_eq!(events.len(), 4);
    assert!(events.iter().all(|e| e.observation.cookie == 41 && matches!(e.observation.outcome, TxTimestampOutcome::Recorded { .. })));
    assert_eq!(events.iter().filter(|e| e.observation.stage == TxTimestampStage::Acknowledged).count(), 2);
    assert!(pair.client.try_write(client, b"three", opts).is_ok());

    // Close keeps handle until all timestamp obligations are drained.
    let (mut pair, client, _) = make_pair(false, false);
    pair.client.try_write(client, b"tracked", opts).unwrap();
    pair.steps(100);
    assert!(pair.client.drain_timestamps(&mut []).more);
    pair.client.abort(client).unwrap();
    for _ in 0..100 {
        pair.step_draining();
    }
    pair.now += pair.client.config().tcp.connection.time_wait_us;
    for _ in 0..10 {
        pair.step_draining();
    }
    assert!(pair.client.connection_info(client).unwrap().application_closed);
    let mut out = [TimestampEvent {
        connection: client,
        observation: TxTimestampEvent {
            cookie: 0,
            target: 0,
            stage: TxTimestampStage::Scheduled,
            source: TxTimestampSource::Software,
            outcome: TxTimestampOutcome::Cancelled,
        },
    }; 1];
    assert_eq!(pair.client.drain_timestamps(&mut out), DrainReport { written: 1, more: true });
    assert_eq!((out[0].connection, out[0].observation.cookie), (client, 41));
    pair.step();
    assert!(pair.client.connection_info(client).is_ok());
    assert_eq!(pair.client.drain_timestamps(&mut out), DrainReport { written: 1, more: false });
    for _ in 0..10 {
        pair.step();
        if matches!(pair.client.connection_info(client), Err(Error::InvalidHandle)) {
            break;
        }
    }
    assert!(matches!(pair.client.connection_info(client), Err(Error::InvalidHandle)));
}

#[test]
fn drive_error_contracts_uncertain_submit_and_ambiguous_jump() {
    // 1. Zero budget & backwards time do not touch backend.
    let (mut pair, client, _) = make_pair(false, false);
    pair.client.try_write(client, b"pending", WriteOptions::default()).unwrap();
    let calls = pair.client_ctrl.tx_calls();
    let rep = pair.client.drive(pair.now, WorkBudget::new(0, 0, 0, 0)).unwrap();
    assert_eq!((rep.received, rep.transmitted, pair.client_ctrl.tx_calls()), (0, 0, calls));
    assert!(matches!(pair.client.drive(pair.now - 1, BUDGET), Err(Error::TimeWentBackwards)));
    assert_eq!(pair.client_ctrl.tx_calls(), calls);

    // 2. Uncertain submission stops network, cancels timestamps, does not retry.
    let opts = WriteOptions {
        timestamps: TxTimestampRequest { cookie: 99, scheduled: true, acknowledged: true, ..Default::default() },
    };
    pair.client.try_write(client, b"uncertain", opts).unwrap();
    pair.client_ctrl.set_tx_mode(TxMode::FailAfterSubmit);
    assert!(matches!(pair.client.drive(pair.now, BUDGET), Err(Error::Backend(_))));
    let calls = pair.client_ctrl.tx_calls();
    assert!(pair.client.is_stopped() && pair.client.failure().is_some());
    assert!(matches!(pair.client.drive(pair.now + 1, BUDGET), Err(Error::Stopped)));
    assert!(matches!(pair.client.try_write(client, b"retry", WriteOptions::default()), Err(Error::Stopped)));
    assert_eq!(pair.client_ctrl.tx_calls(), calls);
    assert!(drain_events(&mut pair.client).contains(&Event::NetworkStopped));
    let ts = drain_timestamps(&mut pair.client, client);
    assert!(ts.len() == 2 && ts.iter().any(|e| e.observation.outcome == TxTimestampOutcome::Cancelled));

    // 3. Ambiguous time jump stops network.
    let (mut pair, _, _) = make_pair(false, false);
    let ticks_per_ms = pair.client.config().tcp.connection.timebase.units_per_second / 1000;
    let jump = pair.now + ticks_per_ms * (1 << 32);
    assert!(matches!(
        pair.client.drive(jump, BUDGET),
        Err(Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::AmbiguousTimeJump)))
    ));
    assert!(pair.client.is_stopped() && matches!(pair.client.drive(jump, BUDGET), Err(Error::Stopped)));
}

#[test]
fn write_shutdown_half_close_idempotency_and_shared_payload_admission() {
    let (mut pair, client, server) = make_pair(false, false);
    pair.client.try_write(client, b"request", WriteOptions::default()).unwrap();
    pair.client.shutdown_write(client).unwrap();
    pair.client.shutdown_write(client).unwrap();
    let (mut req, mut eof, mut out) = (Vec::new(), false, [0; 128]);
    for _ in 0..100 {
        pair.step();
        match pair.server.try_read(server, &mut out) {
            Ok(ReadOutcome::Data { len, .. }) => req.extend_from_slice(&out[..len]),
            Ok(ReadOutcome::Eof) => {
                eof = true;
                break;
            }
            Err(e) if e.is_would_block() => {}
            other => panic!("read: {other:?}"),
        }
    }
    assert!(eof && req == b"request");
    pair.client.shutdown_write(client).unwrap();
    pair.server.try_write(server, b"response", WriteOptions::default()).unwrap();
    let mut resp = Vec::new();
    for _ in 0..100 {
        pair.step();
        resp.extend(read_all(&mut pair.client, client));
        if resp.len() == 8 {
            break;
        }
    }
    assert_eq!(resp, b"response");

    // Shared admission release on ACK.
    let (mut pair, client, server) = make_pair(false, false);
    let released = Arc::new(AtomicUsize::new(0));
    let cb = released.clone();
    let orig = pattern(1024);
    let mut payload = Payload::from_vec(orig.clone()).with_release(move || {
        cb.fetch_add(1, Ordering::SeqCst);
    });
    let r = pair.client.try_write_shared(client, &mut payload).unwrap();
    assert!(r.accepted > 0 && r.accepted < orig.len() && payload.as_slice() == &orig[r.accepted..]);
    drop(payload);
    assert_eq!(released.load(Ordering::SeqCst), 0);
    let mut got = Vec::new();
    for _ in 0..100 {
        pair.step();
        got.extend(read_all(&mut pair.server, server));
        if released.load(Ordering::SeqCst) == 1 {
            break;
        }
    }
    assert_eq!((got, released.load(Ordering::SeqCst)), (orig[..r.accepted].to_vec(), 1));

    // Shared admission refuses non-contiguous spans past MAX_SHARED_SEGMENTS.
    let (ip_a, ip_b) = ("10.73.0.1".parse().unwrap(), "10.73.0.2".parse().unwrap());
    let (mut pair, client, _) = make_pair_addrs(ip_a, ip_b, false, 4096);
    let max = ntcp::Endpoint::MAX_SHARED_SEGMENTS;
    let base = Payload::from_vec(vec![3; 2 * max + 2]);
    for n in 0..max {
        let mut p = base.slice(2 * n..2 * n + 1).unwrap();
        assert_eq!(pair.client.try_write_shared(client, &mut p).unwrap().accepted, 1);
    }
    let mut extra = base.slice(2 * max..2 * max + 1).unwrap();
    assert!(matches!(
        pair.client.try_write_shared(client, &mut extra),
        Err(Error::Tcp(ntcp::EndpointError::Connection(ntcp::Error::InvalidArgument)))
    ));
    let mut cont = base.slice(2 * max - 1..2 * max).unwrap();
    assert_eq!(pair.client.try_write_shared(client, &mut cont).unwrap().accepted, 1);
}

#[test]
fn scalar_read_and_rx_hardware_clock_metadata() {
    let (mut pair, client, server) = make_pair(false, false);
    let mut out = [0; 32];
    assert!(matches!(pair.server.try_read_len(server, &mut out), Err(Error::WouldBlock(BlockReason::Receive))));
    assert!(matches!(pair.server.try_read_len(client, &mut []), Err(Error::InvalidHandle)));
    let clock = ClockDescriptor { domain: ClockDomain::Device(17), unit: TimestampUnit::RawTicks { identity: 23 } };
    pair.server_ctrl.set_rx_hw_clock(Some(clock));
    pair.client.try_write(client, b"abcd", WriteOptions::default()).unwrap();
    pair.client.shutdown_write(client).unwrap();
    pair.steps(2);
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    assert_eq!(pair.server.try_read_len(server, &mut []).unwrap(), 0);
    assert!(drain_events(&mut pair.server).is_empty());
    assert_eq!((pair.server.try_read_len(server, &mut out[..1]).unwrap(), out[0]), (1, b'a'));
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    let ReadOutcome::Data { len, range, last_byte_timestamps: Some(stamp) } =
        pair.server.try_read(server, &mut out[..1]).unwrap() else { panic!("expected stamped byte") };
    assert_eq!((len, out[0], range.start, range.end, stamp.start, stamp.end), (1, b'b', 1, 2, 1, 2));
    assert_eq!(pair.server.backend_clock(stamp.timestamps.hardware.unwrap().clock), Some(clock));
    assert_eq!((pair.server.try_read_len(server, &mut out).unwrap(), &out[..2]), (2, &b"cd"[..]));
    assert_eq!(pair.server.rx_timestamp_status(server).unwrap().retained_ranges, 0);
    assert!(drain_events(&mut pair.server).contains(&Event::Readable(server)));
    assert_eq!(pair.server.try_read_len(server, &mut out).unwrap(), 0);
    assert_eq!(pair.server.try_read(server, &mut out).unwrap(), ReadOutcome::Eof);

    // Calibration identity capacity loss after 2 clock epochs.
    let (mut pair, client, server) = make_pair(false, false);
    pair.client.set_nodelay(client, true).unwrap();
    for epoch in 0..3 {
        let desc = ClockDescriptor { domain: ClockDomain::Device(17), unit: TimestampUnit::RawTicks { identity: 23 + epoch } };
        pair.server_ctrl.set_rx_hw_clock(Some(desc));
        pair.client.try_write(client, b"data", WriteOptions::default()).unwrap();
        let mut obs = None;
        for _ in 0..100 {
            pair.step();
            if let Ok(ReadOutcome::Data { len, range, last_byte_timestamps }) = pair.server.try_read(server, &mut out) {
                obs = Some((len, range, last_byte_timestamps));
                break;
            }
        }
        let (len, range, meta) = obs.expect("data arrived");
        assert_eq!((len, &out[..len], range), (4, &b"data"[..], TxStreamRange { start: epoch * 4, end: epoch * 4 + 4 }));
        let hw = meta.and_then(|m| m.timestamps.hardware);
        if epoch < 2 {
            assert_eq!(pair.server.backend_clock(hw.unwrap().clock), Some(desc));
        } else {
            assert!(hw.is_none() && pair.server.counters().timestamp_metadata_lost > 0);
        }
    }
}

#[test]
fn lifecycle_handles_scheduling_link_local_and_listener_events() {
    // 1. Abort retires generation; stale handle refused on reuse.
    let (mut pair, old, _) = make_pair(false, false);
    drain_events(&mut pair.client);
    drain_events(&mut pair.server);
    pair.client.abort(old).unwrap();
    for _ in 0..100 {
        pair.step_draining();
        if matches!(pair.client.connection_info(old), Err(Error::InvalidHandle)) {
            break;
        }
    }
    assert!(matches!(pair.client.connection_info(old), Err(Error::InvalidHandle)));
    let next = pair.client.connect(pair.server_addr).unwrap();
    assert_ne!(next, old);
    assert!(matches!(pair.client.try_write(old, b"stale", WriteOptions::default()), Err(Error::InvalidHandle)));
    let _ = pair.accept();
    assert_eq!(pair.client.connection_info(next).unwrap().state, State::Established);

    // 2. One drive reaches busy conn behind idle conns, and Acceptable re-arms while queue non-empty.
    let (mut pair, c0, _) = make_pair(false, false);
    drain_events(&mut pair.server);
    let mut conns = vec![c0];
    for _ in 0..2 {
        conns.push(pair.client.connect(pair.server_addr).unwrap());
    }
    pair.steps(10);
    assert_eq!(drain_events(&mut pair.server).iter().filter(|&&e| e == Event::Acceptable(pair.listener)).count(), 1);
    pair.server.accept(pair.listener).unwrap();
    assert_eq!(drain_events(&mut pair.server).iter().filter(|&&e| e == Event::Acceptable(pair.listener)).count(), 1);
    pair.server.accept(pair.listener).unwrap();
    assert_eq!(drain_events(&mut pair.server).iter().filter(|&&e| e == Event::Acceptable(pair.listener)).count(), 0);
    assert!(pair.server.accept(pair.listener).unwrap_err().is_would_block());
    let (busy, idle) = conns.split_last().unwrap();
    for &id in idle {
        pair.client.set_nodelay(id, true).unwrap();
    }
    pair.client.try_write(*busy, b"hello", WriteOptions::default()).unwrap();
    assert_eq!(pair.client.drive(pair.now + 1, BUDGET).unwrap().transmitted, 1);

    // 3. connection_info tracks FinWait1 -> FinWait2 -> TimeWait without events; Closed holds handle.
    let (mut pair, client, server) = make_pair(false, false);
    drain_events(&mut pair.client);
    drain_events(&mut pair.server);
    pair.client.close(client).unwrap();
    pair.now += 10_000;
    pair.client.drive(pair.now, BUDGET).unwrap();
    assert_eq!(pair.client.connection_info(client).unwrap().state, State::FinWait1);
    for _ in 0..30 {
        pair.step();
        if pair.client.connection_info(client).unwrap().state != State::FinWait1 {
            break;
        }
    }
    assert_eq!(pair.client.connection_info(client).unwrap().state, State::FinWait2);
    assert!(matches!(pair.server.try_read(server, &mut [0; 8]), Ok(ReadOutcome::Eof)));
    pair.server.close(server).unwrap();
    pair.steps(2);
    assert_eq!(pair.client.connection_info(client).unwrap().state, State::TimeWait);
    pair.steps(3);
    assert!(pair.client.connection_info(client).is_ok());
    assert!(drain_events(&mut pair.client).iter().any(|e| matches!(e, Event::Closed { connection, .. } if *connection == client)));

    // 4. Link-local IPv6 rejects scoped connect and preserves held input under backpressure.
    for ethernet in [false, true] {
        let (mut pair, client, server) = make_pair_addrs("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap(), ethernet, 256);
        let scoped = SocketAddrV6::new("fe80::2".parse().unwrap(), PORT, 0, 7);
        assert!(matches!(pair.client.connect(scoped.into()), Err(Error::Unsupported(_))));
        pair.client_ctrl.set_blocked(true);
        pair.client.try_write(client, b"outbound", WriteOptions::default()).unwrap();
        pair.client.drive(pair.now, BUDGET).unwrap();
        pair.server.try_write(server, b"inbound", WriteOptions::default()).unwrap();
        for _ in 0..100 {
            pair.step();
            if pair.client.counters().retained_input != 0 {
                break;
            }
        }
        assert!(pair.client.counters().retained_input != 0);
        pair.client_ctrl.set_blocked(false);
        let mut got = Vec::new();
        for _ in 0..100 {
            pair.step();
            got.extend(read_all(&mut pair.client, client));
            if got.len() == 7 && pair.client.counters().retained_input == 0 {
                break;
            }
        }
        assert_eq!((&got[..], pair.client.counters().retained_input), (&b"inbound"[..], 0));
    }
}

#[test]
fn buffer_budget_and_memory_cap_for_tcp_init_mem() {
    let addr: IpAddr = "10.73.0.1".parse().unwrap();
    let peer = SocketAddr::new("10.73.0.2".parse().unwrap(), PORT);
    let plain = group_cfg(addr, false, 1, 256);
    let wire = Wire::ip(Queue::default(), Queue::default());
    let budget = plain.buffer_budget(3, &wire).unwrap();
    let icmp_slots = ntcp_host::IcmpOutputLimits {
        messages: plain.icmp_output_messages,
        message_bytes: 1480,
        hop_limit: 64,
    }
    .queue_bytes();
    let reservations = plain.buffer_budget(0, &wire).map(|n| n - icmp_slots);
    assert_eq!(reservations, plain.tcp.output_reservations_charge(9, 1480, None));
    assert_eq!(plain.tcp.output_reservations_charge(9, usize::MAX, None), reservations);
    let admitted = |cap: usize| {
        let mut c = group_cfg(addr, false, 1, 256);
        c.tcp.max_buffer_bytes = cap;
        let mut net = Network::new(c, Wire::ip(Queue::default(), Queue::default()), [1; 32], 0).unwrap();
        let n = (0..9).take_while(|_| net.connect(peer).is_ok()).count();
        (n, net.connect(peer).unwrap_err(), net.counters())
    };
    let (n, err, c) = admitted(budget);
    assert!(n == 3 && matches!(err, Error::NoMemory) && c.memory_refused_opens == 2 && c.buffer_bytes == budget && c.memory_pressure);
    let (n, err, _) = admitted(budget - 1);
    assert!(n == 2 && matches!(err, Error::NoMemory));
    let (n, err, c) = admitted(usize::MAX);
    assert!(n == 8 && matches!(err, Error::Capacity) && c.memory_refused_opens == 0 && !c.memory_pressure);

    const GIB: usize = 1 << 30;
    assert_eq!(NetworkConfig::memory_cap_for(64 * GIB), (3 * GIB, 4 * GIB, 6 * GIB));
    assert_eq!(NetworkConfig::memory_cap_for(1_000_000_000), (11442 * 4096, 15258 * 4096, 22884 * 4096));
    assert_eq!(NetworkConfig::memory_cap_for(0), (96 * 4096, 128 * 4096, 192 * 4096));
    let (low, pressure, max) = NetworkConfig::memory_cap_for(16 * GIB);
    let mut cfg = group_cfg(addr, false, 1, 256);
    cfg.tcp.max_buffer_bytes = max;
    cfg.tcp.buffer_pressure_bytes = Some(pressure);
    cfg.tcp.buffer_low_bytes = Some(low);
    assert_eq!((cfg.tcp.buffer_memory().low, cfg.tcp.buffer_memory().pressure, cfg.tcp.buffer_memory().high), (low, pressure, max));
    assert!(Network::new(cfg, Wire::ip(Queue::default(), Queue::default()), [1; 32], 0).is_ok());
}

#[test]
fn event_driven_exchanges_complete_under_backpressure_and_partial_reads() {
    const EXCHANGES: usize = 100;
    const SIZE: usize = 48;
    let (mut pair, c0, s0) = make_pair(false, false);
    let mut clients = vec![c0];
    for _ in 0..3 {
        clients.push(pair.client.connect(pair.server_addr).unwrap());
    }
    let mut servers = vec![s0];
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % bound as u64) as usize
    };
    let (mut done, mut awaited, mut unwritten) = (vec![0; 4], vec![0; 4], vec![true; 4]);
    let (mut echo, mut buf) = (Vec::<usize>::new(), [0; SIZE]);
    for _ in 0..20_000 {
        if done.iter().all(|&n| n == EXCHANGES) {
            return;
        }
        pair.client_ctrl.set_blocked(random(3) == 0);
        pair.server_ctrl.set_blocked(random(3) == 0);
        pair.step();
        for ev in drain_events(&mut pair.server) {
            match ev {
                Event::Acceptable(_) => while let Ok(s) = pair.server.accept(pair.listener) { servers.push(s); },
                Event::Readable(id) | Event::Writable(id) => {
                    let i = servers.iter().position(|&s| s == id).unwrap();
                    echo.resize(servers.len(), 0);
                    if matches!(ev, Event::Readable(_))
                        && let Ok(ReadOutcome::Data { len, .. }) = pair.server.try_read(id, &mut buf[..1 + random(SIZE)])
                    {
                        echo[i] += len;
                    }
                    if echo[i] != 0 {
                        match pair.server.try_write(id, &buf[..echo[i]], WriteOptions::default()) {
                            Ok(r) => echo[i] -= r.accepted,
                            Err(e) => assert!(e.is_would_block(), "{e:?}"),
                        }
                    }
                }
                _ => {}
            }
        }
        for ev in drain_events(&mut pair.client) {
            let (Event::Connected(id) | Event::Readable(id) | Event::Writable(id)) = ev else { continue };
            let i = clients.iter().position(|&c| c == id).unwrap();
            if matches!(ev, Event::Readable(_))
                && let Ok(ReadOutcome::Data { len, .. }) = pair.client.try_read(id, &mut buf[..1 + random(SIZE)])
            {
                awaited[i] -= len;
                if awaited[i] == 0 {
                    done[i] += 1;
                    unwritten[i] = done[i] < EXCHANGES;
                }
            }
            if unwritten[i] && awaited[i] == 0 {
                match pair.client.try_write(id, &[7; SIZE], WriteOptions::default()) {
                    Ok(r) => {
                        assert_eq!(r.accepted, SIZE);
                        unwritten[i] = false;
                        awaited[i] = SIZE;
                    }
                    Err(e) => assert!(e.is_would_block(), "{e:?}"),
                }
            }
        }
    }
    panic!("exchanges stalled: {done:?}");
}

#[test]
fn listen_overflows_drops_and_retransmission_counters() {
    // 1. Full SYN queue (backlog 0) and full slot table (max_connections 2).
    for full_syn in [true, false] {
        let mut pair = Pair::build(
            false,
            false,
            |_| {},
            |c| if !full_syn { c.tcp.max_connections = 2; },
            |w| w,
            |w| w,
        );
        pair.server.close_listener(pair.listener).unwrap();
        pair.step();
        pair.step_us = 10_000;
        let listener = pair.server.listen(PORT, if full_syn { 0 } else { 2 }).unwrap();
        let mut accepted = Vec::new();
        if !full_syn {
            pair.client.connect(pair.server_addr).unwrap();
            pair.steps(10);
            accepted.push(pair.server.accept(listener).unwrap());
        }
        let first = pair.client.connect(pair.server_addr).unwrap();
        let second = pair.client.connect(pair.server_addr).unwrap();
        pair.step();
        let c = pair.server.counters();
        assert_eq!((c.listen_overflows, c.listen_drops), (0, 1));
        if !full_syn {
            assert!(matches!(pair.server.connect(SocketAddr::from(([10, 75, 0, 1], PORT))), Err(Error::Capacity)));
        }
        for _ in 0..150 {
            pair.step();
            accepted.extend(pair.server.accept(listener));
        }
        assert_eq!((pair.client.connection_info(first).unwrap().state, accepted.len()), (State::Established, 2));
        let c = pair.server.counters();
        if full_syn {
            assert_eq!((pair.client.connection_info(second).unwrap().state, c.listen_overflows, c.listen_drops), (State::Established, 0, 1));
        } else {
            assert_eq!((pair.client.connection_info(second).unwrap().state, c.listen_overflows, c.listen_drops), (State::SynSent, 0, 2));
        }
    }

    // 2. Accept queue overflow (backlog 1 -> capacity 2) holds 3rd handshake until accept.
    let mut pair = Pair::new();
    pair.server.close_listener(pair.listener).unwrap();
    pair.step();
    pair.step_us = 10_000;
    let listener = pair.server.listen(PORT, 1).unwrap();
    let first = pair.client.connect(pair.server_addr).unwrap();
    pair.steps(10);
    let second = pair.client.connect(pair.server_addr).unwrap();
    let third = pair.client.connect(pair.server_addr).unwrap();
    pair.steps(10);
    for id in [first, second, third] {
        assert_eq!(pair.client.connection_info(id).unwrap().state, State::Established);
    }
    assert_eq!((pair.server.counters().listen_overflows, pair.server.counters().listen_drops), (1, 1));
    let mut accepted = vec![pair.server.accept(listener).unwrap(), pair.server.accept(listener).unwrap()];
    assert!(matches!(pair.server.accept(listener), Err(Error::WouldBlock(_))));
    for _ in 0..150 {
        pair.step();
        accepted.extend(pair.server.accept(listener));
    }
    assert_eq!((accepted.len(), pair.server.counters().listen_overflows, pair.server.counters().listen_drops), (3, 1, 1));

    // 3. Real loss reports TLP and SACK recovery counters.
    let (mut pair, client, server) = make_pair_addrs("10.73.0.1".parse().unwrap(), "10.73.0.2".parse().unwrap(), false, 8192);
    pair.step_us = MS;
    let mut received = 0;
    let mut drop_and_deliver = |pair: &mut Pair, len: usize| {
        assert_eq!(pair.client.try_write(client, &vec![7; len], WriteOptions::default()).unwrap().accepted, len);
        pair.now += MS;
        pair.client.drive(pair.now, BUDGET).unwrap();
        assert!(pair.to_server.remove(0).is_some());
        let target = received + len;
        for _ in 0..10_000 {
            pair.step();
            received += read_all(&mut pair.server, server).len();
            if received == target {
                return;
            }
        }
        panic!("stalled at {received}/{target}");
    };
    drop_and_deliver(&mut pair, 200);
    let c = pair.client.counters();
    assert_eq!((c.retransmitted_segments, c.loss_probes, c.timeouts, c.sack_recoveries), (1, 1, 0, 0));
    drop_and_deliver(&mut pair, 4000);
    let c = pair.client.counters();
    assert_eq!((c.retransmitted_segments, c.timeout_retransmitted_segments, c.loss_probes, c.timeouts, c.sack_recoveries, c.reno_recoveries), (2, 0, 1, 0, 1, 0));
    assert_eq!(pair.server.counters().retransmitted_segments, 0);
}
