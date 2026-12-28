extern crate std;

use alloc::{format, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::{
    ActiveOpenOptions, ConnectionId, DropReason, Endpoint, EndpointConfig, Error,
    FastOpenClientPolicy, FastOpenCookiePolicy, FastOpenEarlyDataPolicy, InputDisposition,
    IpMetadata, Ipv4Options, ManagedError, PathFactoryRequest, PathProvider, PreparedFactory,
    RxPacketMetadata, State, SynCookies,
    seq::Seq,
    test_support::{
        SimpleProvider, addr4, addr6, drain_endpoint, drain_endpoint_sized, encode_seg,
        exchange_endpoints, make_endpoint, seg_hdr,
    },
    wire::{self, ACK, CWR, ECE, FIN, Options, PSH, RST, SYN},
};

fn cookie_cfg(mode: SynCookies, timestamps: bool, ecn: bool, sack: bool) -> EndpointConfig {
    let mut cfg = EndpointConfig {
        max_connections: 16,
        max_listeners: 4,
        max_control_packets: 64,
        syn_cookies: mode,
        ..EndpointConfig::default()
    };
    cfg.connection.timestamps = timestamps;
    cfg.connection.sack = sack;
    cfg.connection.rack = sack;
    cfg.connection.ecn = ecn;
    cfg.connection.ecn_initiate = false;
    cfg.connection.nagle = false;
    cfg.connection.delayed_ack_us = 0;
    cfg.connection.receive_capacity = 65536;
    cfg.connection.receive_capacity_max = 1 << 20;
    cfg
}

fn client_cfg(timestamps: bool, ecn: bool, accecn: bool, sack: bool) -> EndpointConfig {
    let mut cfg = EndpointConfig {
        max_connections: 16,
        max_listeners: 4,
        max_control_packets: 64,
        ..EndpointConfig::default()
    };
    cfg.connection.timestamps = timestamps;
    cfg.connection.sack = sack;
    cfg.connection.rack = sack;
    cfg.connection.ecn = ecn;
    cfg.connection.ecn_initiate = ecn;
    cfg.connection.accecn = accecn;
    cfg.connection.nagle = false;
    cfg.connection.delayed_ack_us = 0;
    cfg.connection.receive_capacity = 65536;
    cfg.connection.receive_capacity_max = 1 << 20;
    cfg
}

fn read_all(ep: &mut Endpoint, id: ConnectionId) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match ep.read(id, &mut buf) {
            Ok(0) | Err(crate::EndpointError::Connection(Error::WouldBlock)) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => panic!("unexpected read error: {e:?}"),
        }
    }
    out
}

#[test]
fn a_changed_backlog_reports_the_syn_queue_state_it_changes() {
    let server_addr = addr4(2, 8080);
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Overflow, true, true, true), 11, 0);
    let mut cli = make_endpoint(client_cfg(true, true, false, true), 22, 0);
    let listener = srv.listen(server_addr, 4).unwrap();
    for port in [40001, 40002] { cli.connect(0, addr4(1, port), server_addr).unwrap(); }
    for (tx, bytes) in &drain_endpoint(&mut cli, 0) {
        assert_eq!(srv.input(10, tx.ip, bytes).unwrap(), InputDisposition::Processed);
    }
    while srv.next_listener_cookie_update().is_some() {}
    // Two half-open children: more than a backlog of one takes, two still take them.
    for (backlog, update) in [(3, None), (1, Some(true)), (0, None), (2, Some(false)), (2, None)] {
        srv.set_listener_backlog(listener, backlog).unwrap();
        assert_eq!(srv.next_listener_cookie_update(), update.map(|full| (listener, 8080, full)), "backlog {backlog}");
        assert_eq!(srv.listener_syn_queue_full(listener), Ok(backlog < 2));
    }
}

#[test]
fn overflow_triggers_only_on_syn_queue_and_never_on_accept_queue_full() {
    let server_addr = addr4(2, 8080);
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Overflow, true, true, true), 11, 0);
    let mut cli = make_endpoint(client_cfg(true, true, false, true), 22, 0);
    // backlog = 1 -> SYN queue holds backlog + 1 = 2 SYN-RCVD children;
    // accept queue holds backlog + 1 = 2 pending established children.
    let listener = srv.listen(server_addr, 1).unwrap();

    // 1st and 2nd SYNs fit in SYN queue -> normal stateful SYN-RCVD children.
    let c1 = cli.connect(0, addr4(1, 40001), server_addr).unwrap();
    let c2 = cli.connect(0, addr4(1, 40002), server_addr).unwrap();
    let syns12 = drain_endpoint(&mut cli, 0);
    assert_eq!(syns12.len(), 2);
    for (tx, bytes) in &syns12 {
        assert_eq!(srv.input(10, tx.ip, bytes).unwrap(), InputDisposition::Processed);
    }
    let synacks12 = drain_endpoint(&mut srv, 10);
    assert_eq!(synacks12.len(), 2);
    assert!(
        synacks12.iter().all(|(tx, _)| tx.connection.is_some()),
        "normal SYNs under Overflow must use stateful SYN-RCVD slots"
    );
    let buf_before_cookie = srv.buffer_bytes();

    // 3rd SYN overflows SYN queue (2 > backlog=1) -> stateless SYN cookie!
    let c3 = cli.connect(20, addr4(1, 40003), server_addr).unwrap();
    let syn3 = drain_endpoint(&mut cli, 20);
    assert_eq!(syn3.len(), 1);
    assert_eq!(
        srv.input(30, syn3[0].0.ip, &syn3[0].1).unwrap(),
        InputDisposition::Processed
    );
    assert_eq!(
        srv.buffer_bytes(),
        buf_before_cookie,
        "issuing a SYN cookie must not allocate connection buffers"
    );
    assert_eq!(srv.listen_drops(), 0);
    assert_eq!(srv.listen_overflows(), 0);

    let synack3 = drain_endpoint(&mut srv, 30);
    assert_eq!(synack3.len(), 1);
    assert!(
        synack3[0].0.connection.is_none(),
        "overflow SYN-ACK must be stateless"
    );
    let parsed3 = wire::parse(synack3[0].0.ip, &synack3[0].1).unwrap();
    assert_eq!(parsed3.header.flags & (SYN | ACK), SYN | ACK);

    // Complete 3rd client's handshake (cookie ACK materializes directly in Established).
    cli.input(40, synack3[0].0.ip, &synack3[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 40);
    assert_eq!(ack3.len(), 1);
    assert_eq!(
        srv.input(50, ack3[0].0.ip, &ack3[0].1).unwrap(),
        InputDisposition::Processed
    );
    let s3 = srv.accept(listener).unwrap();
    assert_eq!(srv.state(s3), Ok(State::Established));
    assert_eq!(cli.state(c3), Ok(State::Established));
    srv.write(s3, b"cookie-ok").unwrap();
    exchange_endpoints(&mut srv, &mut cli, 60);
    assert_eq!(read_all(&mut cli, c3), b"cookie-ok");

    // Now complete c1 and c2 WITHOUT calling accept() so accept_queue becomes full (len == 2 > backlog=1).
    for (tx, bytes) in &synacks12 {
        cli.input(70, tx.ip, bytes).unwrap();
    }
    let acks12 = drain_endpoint(&mut cli, 70);
    for (tx, bytes) in &acks12 {
        srv.input(80, tx.ip, bytes).unwrap();
    }
    assert_eq!(cli.state(c1), Ok(State::Established));
    assert_eq!(cli.state(c2), Ok(State::Established));

    // A 4th SYN while accept_queue is full MUST NOT mint a SYN cookie (matches Linux).
    let _c4 = cli.connect(90, addr4(1, 40004), server_addr).unwrap();
    let syn4 = drain_endpoint(&mut cli, 90);
    assert_eq!(syn4.len(), 1);
    let before_ovf = srv.listen_overflows();
    let before_drops = srv.drop_counts().get(DropReason::TcpListenOverflow);
    assert_eq!(
        srv.input(100, syn4[0].0.ip, &syn4[0].1).unwrap(),
        InputDisposition::Dropped
    );
    assert!(drain_endpoint(&mut srv, 100).is_empty(), "must not emit cookie SYN-ACK when accept queue is full");
    assert_eq!(srv.listen_overflows(), before_ovf + 1);
    assert_eq!(srv.drop_counts().get(DropReason::TcpListenOverflow), before_drops + 1);

    // Same invariant in Always mode: accept queue full NEVER mints a cookie,
    // AND a valid cookie ACK arriving while accept queue is full drops without overflowing or RSTing.
    let mut srv_always = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 33, 0);
    let mut cli2 = make_endpoint(client_cfg(true, false, false, true), 44, 0);
    let l2 = srv_always.listen(server_addr, 0).unwrap(); // backlog = 0 -> accept queue holds 1

    // Mint cookies for two clients while accept queue is empty.
    let a = cli2.connect(0, addr4(1, 41001), server_addr).unwrap();
    let b = cli2.connect(0, addr4(1, 41002), server_addr).unwrap();
    let syns_ab = drain_endpoint(&mut cli2, 0);
    for (tx, bytes) in &syns_ab {
        assert_eq!(srv_always.input(10, tx.ip, bytes).unwrap(), InputDisposition::Processed);
    }
    let synacks_ab = drain_endpoint(&mut srv_always, 10);
    assert_eq!(synacks_ab.len(), 2);
    assert!(synacks_ab.iter().all(|(tx, _)| tx.connection.is_none()));

    // First client finishes 3WHS -> fills accept queue (pending.len() == 1 > backlog=0).
    cli2.input(20, synacks_ab[0].0.ip, &synacks_ab[0].1).unwrap();
    let ack_a = drain_endpoint(&mut cli2, 20);
    assert_eq!(srv_always.input(30, ack_a[0].0.ip, &ack_a[0].1).unwrap(), InputDisposition::Processed);
    assert_eq!(cli2.state(a), Ok(State::Established));

    // New SYN while accept queue is full -> dropped, no SYN-ACK.
    let _c = cli2.connect(40, addr4(1, 41003), server_addr).unwrap();
    let syn_c = drain_endpoint(&mut cli2, 40);
    assert_eq!(srv_always.input(50, syn_c[0].0.ip, &syn_c[0].1).unwrap(), InputDisposition::Dropped);
    assert!(drain_endpoint(&mut srv_always, 50).is_empty());

    // Second client's valid cookie ACK arrives while accept queue is full -> dropped cleanly (no RST, no overflow).
    cli2.input(60, synacks_ab[1].0.ip, &synacks_ab[1].1).unwrap();
    let ack_b = drain_endpoint(&mut cli2, 60);
    assert_eq!(srv_always.input(70, ack_b[0].0.ip, &ack_b[0].1).unwrap(), InputDisposition::Dropped);
    assert!(drain_endpoint(&mut srv_always, 70).is_empty(), "valid cookie ACK on full accept queue must drop, not RST");
    assert_eq!(cli2.state(b), Ok(State::Established));
    let _sa = srv_always.accept(l2).unwrap();
    assert_eq!(srv_always.accept(l2), Err(Error::WouldBlock.into()));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
//= type=test
//# If the SYN was not spoofed, then the acknowledgement number (along with several other fields) in the ACK that completes the handshake can be used to reconstruct the state to be put into the TCB.
//= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
//= type=test
//# Since the Timestamp value is echoed back in the Timestamp Echo field of the ACK packet, any state stored in the Timestamp option can be restored similarly to the way that it is from the sequence number / acknowledgement in a basic SYN cookie.
fn always_mode_roundtrip_v4_v6_ts_options_and_piggybacked_ack() {
    for &ipv6 in &[false, true] {
        for &timestamps in &[true, false] {
            let (client_addr, server_addr) = if ipv6 {
                (addr6(1, 42000), addr6(2, 8080))
            } else {
                (addr4(1, 42000), addr4(2, 8080))
            };
            let mut scfg = cookie_cfg(SynCookies::Always, timestamps, true, true);
            let mut ccfg = client_cfg(timestamps, true, false, true);
            if ipv6 {
                scfg.connection.mss = 1440;
                ccfg.connection.mss = 1440;
            }
            let mut srv = make_endpoint(scfg, 51, 10_000);
            let mut cli = make_endpoint(ccfg, 52, 10_000);
            let listener = srv.listen(server_addr, 4).unwrap();
            srv.set_listener_hop_limit(listener, 42).unwrap();

            let cid = cli.connect(10_000, client_addr, server_addr).unwrap();
            let syn_pkts = drain_endpoint(&mut cli, 10_000);
            assert_eq!(syn_pkts.len(), 1);
            let syn_seg = wire::parse(syn_pkts[0].0.ip, &syn_pkts[0].1).unwrap();
            let client_ws = syn_seg.options.window_scale.unwrap();
            assert!(client_ws > 0);

            // Server issues stateless cookie SYN-ACK carrying listener hop_limit.
            assert_eq!(
                srv.input(11_000, syn_pkts[0].0.ip, &syn_pkts[0].1).unwrap(),
                InputDisposition::Processed
            );
            assert_eq!(srv.buffer_bytes(), 0);
            let synack_pkts = drain_endpoint(&mut srv, 11_000);
            assert_eq!(synack_pkts.len(), 1);
            let (synack_tx, synack_bytes) = &synack_pkts[0];
            assert!(synack_tx.connection.is_none());
            assert_eq!(synack_tx.hop_limit, 42);
            assert_eq!(synack_tx.ecn, 0);
            let synack_seg = wire::parse(synack_tx.ip, synack_bytes).unwrap();
            assert_eq!(synack_seg.header.flags & (SYN | ACK), SYN | ACK);
            assert!(!synack_seg.header.ae);
            assert!(synack_seg.options.mss.is_some());

            if timestamps {
                assert_eq!(synack_seg.header.flags & (ECE | CWR), ECE);
                assert!(synack_seg.options.sack_permitted);
                assert!(synack_seg.options.window_scale.is_some());
                let (tsval, tsecr) = synack_seg.options.timestamps.expect("SYN-ACK TSopt");
                assert_eq!(tsecr, syn_seg.options.timestamps.unwrap().0);
                assert_eq!((tsval & 0x0F) as u8, client_ws);
                assert_ne!(tsval & 0x10, 0, "SACK bit encoded in TSval");
                assert_ne!(tsval & 0x20, 0, "ECN bit encoded in TSval");
                assert_eq!(
                    ((tsval >> 6) & 0x0F) as u8,
                    synack_seg.options.window_scale.unwrap(),
                    "rcv_wscale encoded in TSval bits 6..=9"
                );
            } else {
                assert_eq!(synack_seg.header.flags & (ECE | CWR), 0);
                assert!(!synack_seg.options.sack_permitted);
                assert_eq!(synack_seg.options.window_scale, None);
                assert_eq!(synack_seg.options.timestamps, None);
            }

            // Deliver SYN-ACK to client and queue data BEFORE polling so 3rd-leg ACK piggybacks data!
            cli.input(12_000, synack_tx.ip, synack_bytes).unwrap();
            assert_eq!(cli.state(cid), Ok(State::Established));
            cli.write(cid, b"piggybacked-hello").unwrap();
            let ack_pkts = drain_endpoint(&mut cli, 12_000);
            assert!(!ack_pkts.is_empty());
            // Verify first packet is the 3rd-leg ACK carrying piggybacked payload.
            let first_seg = wire::parse(ack_pkts[0].0.ip, &ack_pkts[0].1).unwrap();
            assert_eq!(first_seg.header.flags & (SYN | ACK | RST), ACK);
            assert_eq!(first_seg.payload, b"piggybacked-hello");

            for (tx, bytes) in &ack_pkts {
                assert_eq!(srv.input(13_000, tx.ip, bytes).unwrap(), InputDisposition::Processed);
            }
            let sid = srv.accept(listener).unwrap();
            assert_eq!(srv.state(sid), Ok(State::Established));
            assert_eq!(srv.hop_limit(sid), Ok(42));
            assert_eq!(read_all(&mut srv, sid), b"piggybacked-hello");

            // Check server reply data carries ECT(0) iff timestamps & ECN were negotiated.
            srv.write(sid, b"server-reply-payload").unwrap();
            let srv_pkts = drain_endpoint(&mut srv, 15_000);
            let data_pkt = srv_pkts
                .iter()
                .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
                .expect("server data segment");
            assert_eq!(data_pkt.0.hop_limit, 42);
            if timestamps {
                assert_eq!(data_pkt.0.ecn, 2, "Classic ECN ECT(0) active when TS+ECN negotiated");
            } else {
                assert_eq!(data_pkt.0.ecn, 0, "ECN disabled when TS not negotiated");
            }
            for (tx, bytes) in &srv_pkts {
                cli.input(16_000, tx.ip, bytes).unwrap();
            }
            assert_eq!(read_all(&mut cli, cid), b"server-reply-payload");
            exchange_endpoints(&mut cli, &mut srv, 17_000);

            // Verify SACK negotiation on the materialized server by injecting an out-of-order segment.
            let next_client_seq = first_seg.header.sequence.wrapping_add(first_seg.payload.len() as u32);
            let srv_snd_nxt = synack_seg.header.sequence.wrapping_add(1 + b"server-reply-payload".len() as u32);
            let ooo_opts = if timestamps {
                Options {
                    timestamps: Some((first_seg.options.timestamps.unwrap().0.wrapping_add(50), data_pkt.0.len as u32)),
                    ..Options::default()
                }
            } else {
                Options::default()
            };
            let ooo_bytes = encode_seg(
                ack_pkts[0].0.ip,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    next_client_seq.wrapping_add(100),
                    srv_snd_nxt,
                    ACK,
                    1024,
                ),
                ooo_opts,
                b"ooo-bytes",
            );
            srv.input(18_000, ack_pkts[0].0.ip, &ooo_bytes).unwrap();
            let ooo_acks = drain_endpoint(&mut srv, 18_000);
            assert!(!ooo_acks.is_empty());
            let ooo_ack_seg = wire::parse(ooo_acks[0].0.ip, &ooo_acks[0].1).unwrap();
            assert_eq!(
                ooo_ack_seg.options.sack_blocks[0].is_some(),
                timestamps,
                "SACK blocks emitted iff SACK survived cookie TSval"
            );
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
//= type=test
//= reason=Verifies the generalized 3-bit/8-entry MAC-authenticated MSS tables starting at 1 across IPv4 and IPv6 so selected_mss <= peer_mss always holds per RFC 9293 section 3.7.1.
//# For example, an encoding of the Maximum Segment Size (MSS) advertised on the SYN has been accommodated by using 2 sequence number bits to represent 4 predefined common MSS values.
fn cookie_msstab_quantization_no_wscale_and_piggybacked_fin() {
    // 1) IPv4 and IPv6 msstab quantization: strictly <= peer_mss (RFC 9293 §3.7.1),
    //    never rounding UP above peer's advertised MSS (e.g. IPv4 400 -> 256, IPv6 1000 -> 1000).
    for (ipv6, cases) in [
        (
            false,
            &[
                (Some(1u16), 1u16),
                (Some(48), 1),
                (Some(64), 64),
                (Some(255), 64),
                (Some(256), 256),
                (Some(400), 256),
                (Some(535), 256),
                (Some(536), 536),
                (None, 536),
                (Some(1299), 536),
                (Some(1300), 1300),
                (Some(1439), 1300),
                (Some(1440), 1440),
                (Some(1459), 1440),
                (Some(1460), 1460),
                (Some(8959), 1460),
                (Some(8960), 8960),
                (Some(9000), 8960),
            ][..],
        ),
        (
            true,
            &[
                (Some(1u16), 1u16),
                (Some(255), 1),
                (Some(256), 256),
                (Some(500), 256),
                (Some(536), 536),
                (Some(1000), 1000),
                (Some(1219), 1000),
                (Some(1220), 1220),
                (None, 1220),
                (Some(1419), 1220),
                (Some(1420), 1420),
                (Some(1439), 1420),
                (Some(1440), 1440),
                (Some(8939), 1440),
                (Some(8940), 8940),
                (Some(9200), 8940),
            ][..],
        ),
    ] {
        let mut scfg = cookie_cfg(SynCookies::Always, false, false, false);
        scfg.connection.mss = 9000;
        scfg.connection.send_ip_payload_limit = 9020;
        scfg.connection.receive_ip_payload_limit = 9020;
        if ipv6 {
            scfg.connection.pmtud = Some(crate::PmtudConfig::new(9000));
        }
        let server_addr = if ipv6 { addr6(2, 8080) } else { addr4(2, 8080) };
        let mut srv = make_endpoint(scfg, 61, 0);
        let listener = srv.listen(server_addr, 16).unwrap();

        let mut now = 100u64;
        for (i, &(offered, expected_mss)) in cases.iter().enumerate() {
            if let Some(m) = offered {
                assert!(
                    expected_mss <= m,
                    "SYN cookie MSS MUST NOT inflate above peer MSS: ipv6={ipv6} offered={m} expected={expected_mss}"
                );
            }
            let client_addr = if ipv6 {
                addr6(1, 45000 + i as u16)
            } else {
                addr4(1, 45000 + i as u16)
            };
            let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
            let syn = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), 1000 + i as u32 * 100, 0, SYN, 65535),
                Options { mss: offered, ..Options::default() },
                &[],
            );
            srv.input(now, ip_c2s, &syn).unwrap();
            let synack = drain_endpoint(&mut srv, now);
            assert_eq!(synack.len(), 1);
            let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
            now += 100;
            let ack = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    sa.header.acknowledgment,
                    sa.header.sequence.wrapping_add(1),
                    ACK,
                    65535,
                ),
                Options::default(),
                &[],
            );
            srv.input(now, ip_c2s, &ack).unwrap();
            let sid = srv.accept(listener).unwrap();
            // Write > expected_mss bytes and check first emitted segment payload length.
            let bulk = vec![0xABu8; usize::from(expected_mss) + 500];
            srv.write(sid, &bulk).unwrap();
            now += 100;
            let tx = drain_endpoint_sized(&mut srv, now, 16_384);
            let first = wire::parse(tx[0].0.ip, &tx[0].1).unwrap();
            assert_eq!(
                first.payload.len(),
                usize::from(expected_mss),
                "ipv6={ipv6} offered={offered:?} expected={expected_mss}"
            );
            if let Some(m) = offered {
                assert!(first.payload.len() <= usize::from(m));
            }
            srv.abort(sid).unwrap();
            let _ = drain_endpoint_sized(&mut srv, now, 16_384);
            srv.release(sid).unwrap();
            now += 100;
        }
    }

    // 2) Peer with Timestamps but NO Window Scale -> TSval low nibble == 15 -> unscaled window;
    //    plus piggybacked data + FIN on 3rd-leg ACK enters CloseWait with data readable.
    let server_addr = addr4(2, 8081);
    let client_addr = addr4(1, 46001);
    let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 62, 0);
    let listener = srv.listen(server_addr, 4).unwrap();
    let syn = encode_seg(
        ip_c2s,
        seg_hdr(client_addr.port(), server_addr.port(), 7000, 0, SYN, 32000),
        Options { mss: Some(1460), timestamps: Some((1234, 0)), sack_permitted: true, ..Options::default() },
        &[],
    );
    srv.input(1000, ip_c2s, &syn).unwrap();
    let synack = drain_endpoint(&mut srv, 1000);
    let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
    assert_eq!(sa.options.window_scale, None);
    let (cookie_ts, _) = sa.options.timestamps.unwrap();
    assert_eq!(cookie_ts & 0x0F, 15, "disabled wscale must encode as 15");

    let ack_fin = encode_seg(
        ip_c2s,
        seg_hdr(
            client_addr.port(),
            server_addr.port(),
            7001,
            sa.header.sequence.wrapping_add(1),
            ACK | PSH | FIN,
            4096,
        ),
        Options { timestamps: Some((1235, cookie_ts)), ..Options::default() },
        b"one-shot-fin",
    );
    srv.input(2000, ip_c2s, &ack_fin).unwrap();
    let sid = srv.accept(listener).unwrap();
    assert_eq!(srv.state(sid), Ok(State::CloseWait));
    assert_eq!(read_all(&mut srv, sid), b"one-shot-fin");
    let mut dummy = [0u8; 8];
    assert_eq!(srv.read(sid, &mut dummy), Ok(0), "FIN must produce EOF");
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
//= type=test
//# A common consideration is that to prevent replay, some time-dependent random bits must be embedded in the sequence number.
fn invalid_tampered_and_expired_cookies_emit_rst_without_allocating() {
    let server_addr = addr4(2, 8080);
    let client_addr = addr4(1, 43000);
    let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, true, true), 71, 0);
    let listener = srv.listen(server_addr, 4).unwrap();

    let client_isn = 0x1020_3040u32;
    let syn = encode_seg(
        ip_c2s,
        seg_hdr(client_addr.port(), server_addr.port(), client_isn, 0, SYN, 65535),
        Options { mss: Some(1460), timestamps: Some((500, 0)), window_scale: Some(7), sack_permitted: true, ..Options::default() },
        &[],
    );
    srv.input(1_000, ip_c2s, &syn).unwrap();
    let synack = drain_endpoint(&mut srv, 1_000);
    assert_eq!(synack.len(), 1);
    let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
    let valid_cookie = sa.header.sequence;
    let cookie_ts = sa.options.timestamps.unwrap().0;

    // Helper: feed an invalid ACK and verify RST emitted + zero slots allocated.
    let mut assert_rejected = |now: u64, ip: IpMetadata, sport: u16, seq: u32, ack: u32, flags: u8| {
        let seg = encode_seg(
            ip,
            seg_hdr(sport, server_addr.port(), seq, ack, flags, 65535),
            Options { timestamps: Some((501, cookie_ts)), ..Options::default() },
            &[],
        );
        srv.input(now, ip, &seg).unwrap();
        let pkts = drain_endpoint(&mut srv, now);
        assert_eq!(pkts.len(), 1, "rejected cookie must emit RST");
        let rst = wire::parse(pkts[0].0.ip, &pkts[0].1).unwrap();
        assert_eq!(rst.header.flags & RST, RST);
        assert_eq!(rst.header.sequence, ack);
        assert_eq!(srv.buffer_bytes(), 0);
        assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));
    };

    // 1) Wrong ACK (cookie + 2 instead of cookie + 1)
    assert_rejected(2_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(2), ACK);
    // 2) Wrong SEQ
    assert_rejected(2_000, ip_c2s, client_addr.port(), client_isn + 2, valid_cookie.wrapping_add(1), ACK);
    // 3) Correlated delta attack (seq + delta, ack + delta) — blocked because client_isn is hashed!
    assert_rejected(2_000, ip_c2s, client_addr.port(), client_isn + 101, valid_cookie.wrapping_add(101), ACK);
    // 4) Different client port
    assert_rejected(2_000, ip_c2s, client_addr.port() + 1, client_isn + 1, valid_cookie.wrapping_add(1), ACK);
    // 5) Different client IP
    let other_ip = IpMetadata { source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)), destination: server_addr.ip() };
    assert_rejected(2_000, other_ip, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), ACK);
    // 6) Stray SYN|ACK carrying valid cookie numbers must still RST
    assert_rejected(2_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), SYN | ACK);

    // 7) Expiry boundary: cookie minted in minute 0 (t=1_000us) expires at minute 2 (t=120_000_000us).
    assert_rejected(120_000_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), ACK);

    // 7b) 16-minute and 256-minute periodic hash wrap protection: cookie minted in minute 0
    //     MUST NOT become valid again when 4-bit wire_count wraps mod 16 (or mod 256)!
    let min_us: u64 = 60_000_000;
    assert_rejected(16 * min_us + 1_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), ACK);
    assert_rejected(17 * min_us + 1_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), ACK);
    assert_rejected(256 * min_us + 1_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), ACK);
    assert_rejected(257 * min_us + 1_000, ip_c2s, client_addr.port(), client_isn + 1, valid_cookie.wrapping_add(1), ACK);

    // 8) Freshness within < 2 minutes (age 1) and across 4-bit & 8-bit minute wrap (15->16 and 255->256):
    for &wrap_min in &[15u64, 255u64] {
        let wrap_start = wrap_min * min_us + 500_000;
        let mut srv_wrap = make_endpoint(cookie_cfg(SynCookies::Always, false, false, false), 72, wrap_start);
        let lw = srv_wrap.listen(server_addr, 4).unwrap();
        srv_wrap.input(wrap_start, ip_c2s, &syn).unwrap();
        let wrap_pkts = drain_endpoint(&mut srv_wrap, wrap_start);
        let sa_wrap = wire::parse(wrap_pkts[0].0.ip, &wrap_pkts[0].1).unwrap();
        let ack_wrap = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), client_isn + 1, sa_wrap.header.sequence.wrapping_add(1), ACK, 65535),
            Options::default(),
            &[],
        );
        // wrap_min + 1 (age 1 < 2): MUST succeed!
        let t_age1 = (wrap_min + 1) * min_us + 59_000_000;
        assert_eq!(srv_wrap.input(t_age1, ip_c2s, &ack_wrap).unwrap(), InputDisposition::Processed);
        assert!(srv_wrap.accept(lw).is_ok());

        // Mint another at wrap_min and test at wrap_min + 2 (age 2 >= 2): MUST expire & RST!
        let mut srv_wrap2 = make_endpoint(cookie_cfg(SynCookies::Always, false, false, false), 72, wrap_start);
        let lw2 = srv_wrap2.listen(server_addr, 4).unwrap();
        srv_wrap2.input(wrap_start, ip_c2s, &syn).unwrap();
        let wrap2_pkts = drain_endpoint(&mut srv_wrap2, wrap_start);
        let sa_wrap2 = wire::parse(wrap2_pkts[0].0.ip, &wrap2_pkts[0].1).unwrap();
        let ack_wrap2 = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), client_isn + 1, sa_wrap2.header.sequence.wrapping_add(1), ACK, 65535),
            Options::default(),
            &[],
        );
        let t_age2 = (wrap_min + 2) * min_us;
        srv_wrap2.input(t_age2, ip_c2s, &ack_wrap2).unwrap();
        let rst = drain_endpoint(&mut srv_wrap2, t_age2);
        assert_eq!(rst.len(), 1);
        assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);
        assert_eq!(srv_wrap2.accept(lw2), Err(Error::WouldBlock.into()));
    }
}

//= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
//= type=test
//# Similarly to SYN caches, SYN cookies do not handle application data piggybacked on the SYN segment.

//= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
//= type=test
//# If the TCP Client has set
//# itself into Classic ECN feedback mode, it MUST comply with
//# [RFC3168].
#[test]
fn tfo_declined_accecn_fallback_time_wait_reuse_flow_label_and_paws() {
    // 1) TFO SYN payload MUST be declined on stateless cookie SYN-ACK; data retransmitted cleanly.
    {
        let (c_addr, s_addr) = (addr4(1, 47001), addr4(2, 8080));
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 81, 0);
        srv.enable_fast_open().unwrap();
        let cli_cfg = client_cfg(true, false, false, true);
        let cli_opts = ActiveOpenOptions::from(&cli_cfg.connection);
        let mut cli = make_endpoint(cli_cfg, 82, 0);
        cli.enable_fast_open().unwrap();
        srv.set_fast_open_cookie_policy(FastOpenCookiePolicy::HmacSha256);
        let listener = srv.listen(s_addr, 4).unwrap();
        srv.set_listener_fast_open(listener, 4).unwrap();
        srv.set_listener_fast_open_early_data_policy(listener, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap();

        let (cid, accepted_len) = cli
            .connect_fast_open_with_policy(
                0,
                c_addr,
                s_addr,
                b"early-tfo-data",
                cli_opts,
                FastOpenClientPolicy::ApplicationProtected,
            )
            .unwrap();
        assert_eq!(accepted_len, b"early-tfo-data".len());
        let syn_pkts = drain_endpoint(&mut cli, 0);
        let syn_seg = wire::parse(syn_pkts[0].0.ip, &syn_pkts[0].1).unwrap();
        assert_eq!(syn_seg.payload, b"early-tfo-data");

        srv.input(10, syn_pkts[0].0.ip, &syn_pkts[0].1).unwrap();
        let synack_pkts = drain_endpoint(&mut srv, 10);
        assert_eq!(synack_pkts.len(), 1);
        assert!(synack_pkts[0].0.connection.is_none());
        let sa = wire::parse(synack_pkts[0].0.ip, &synack_pkts[0].1).unwrap();
        assert_eq!(
            sa.header.acknowledgment,
            syn_seg.header.sequence.wrapping_add(1),
            "cookie SYN-ACK must acknowledge only SYN (+1), declining TFO early data"
        );
        assert_eq!(sa.options.fast_open, None, "cookie SYN-ACK must omit TFO option");

        // Deliver SYN-ACK to client -> client retransmits early data in/after 3rd-leg ACK!
        cli.input(20, synack_pkts[0].0.ip, &synack_pkts[0].1).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 30);
        let sid = srv.accept(listener).unwrap();
        assert_eq!(read_all(&mut srv, sid), b"early-tfo-data");
        assert_eq!(cli.state(cid), Ok(State::Established));
    }

    // 2) AccECN falls back cleanly to Classic ECN (with TS) or off (without TS) under SYN cookies.
    for &timestamps in &[true, false] {
        let (c_addr, s_addr) = (addr4(1, 47010), addr4(2, 8080));
        let mut scfg = cookie_cfg(SynCookies::Always, timestamps, true, true);
        scfg.connection.accecn = true;
        let mut srv = make_endpoint(scfg, 83, 0);
        let mut cli = make_endpoint(client_cfg(timestamps, true, true, true), 84, 0);
        let listener = srv.listen(s_addr, 4).unwrap();

        let cid = cli.connect(0, c_addr, s_addr).unwrap();
        let syn_pkts = drain_endpoint(&mut cli, 0);
        let syn_seg = wire::parse(syn_pkts[0].0.ip, &syn_pkts[0].1).unwrap();
        assert_eq!(syn_seg.header.ace(), 0b111, "client sends AccECN SYN");

        srv.input(10, syn_pkts[0].0.ip, &syn_pkts[0].1).unwrap();
        let synack_pkts = drain_endpoint(&mut srv, 10);
        let sa = wire::parse(synack_pkts[0].0.ip, &synack_pkts[0].1).unwrap();
        assert_eq!(
            sa.header.ace(),
            if timestamps { 0b001 } else { 0b000 },
            "cookie SYN-ACK must fall back to Classic ECN (001) or off (000)"
        );
        assert_eq!(sa.options.accecn, None);

        cli.input(20, synack_pkts[0].0.ip, &synack_pkts[0].1).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 30);
        let sid = srv.accept(listener).unwrap();

        // Both sides are in non-AccECN mode; with TS, Classic ECN ECT(0) + CE->ECE works!
        srv.write(sid, b"classic-ecn-data").unwrap();
        let data_pkts = drain_endpoint(&mut srv, 40);
        let dp = data_pkts.iter().find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty()).unwrap();
        assert_eq!(dp.0.ecn, if timestamps { 2 } else { 0 });
        // Mark CE (3) on the way to client; client replies with ECE iff Classic ECN negotiated.
        cli.input_with_traffic_class(50, dp.0.ip, 3, &dp.1).unwrap();
        let cli_acks = drain_endpoint(&mut cli, 50);
        let ack_seg = wire::parse(cli_acks[0].0.ip, &cli_acks[0].1).unwrap();
        assert!(!ack_seg.header.ae);
        assert_eq!(ack_seg.header.flags & ECE != 0, timestamps);
        assert_eq!(read_all(&mut cli, cid), b"classic-ecn-data");
    }

    // 3) TIME-WAIT reuse (RFC 6191) still takes the stateful reuse path even under SynCookies::Always.
    {
        let (c_addr, s_addr) = (addr4(1, 47020), addr4(2, 8080));
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
        scfg.reuse_time_wait = true;
        let mut srv = make_endpoint(scfg, 85, 0);
        let mut cli = make_endpoint(client_cfg(true, false, false, true), 86, 0);
        let listener = srv.listen(s_addr, 4).unwrap();

        let cid1 = cli.connect(0, c_addr, s_addr).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 1_000);
        let sid1 = srv.accept(listener).unwrap();
        // Server closes first -> enters TIME-WAIT.
        srv.close(sid1).unwrap();
        exchange_endpoints(&mut srv, &mut cli, 2_000);
        cli.close(cid1).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 3_000);
        assert_eq!(srv.time_wait_connections(), 1);

        // Reopen same 4-tuple at later time (fresher TSval) -> RFC 6191 stateful reuse, NOT cookie!
        let cid2 = cli.connect(10_000, c_addr, s_addr).unwrap();
        let syn2 = drain_endpoint(&mut cli, 10_000);
        srv.input(11_000, syn2[0].0.ip, &syn2[0].1).unwrap();
        let synack2 = drain_endpoint(&mut srv, 11_000);
        assert_eq!(synack2.len(), 1);
        assert!(
            synack2[0].0.connection.is_some(),
            "TIME-WAIT reuse must stay on RFC 6191 stateful path, not SYN cookie"
        );
        assert_eq!(srv.time_wait_connections(), 0);
        cli.input(12_000, synack2[0].0.ip, &synack2[0].1).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 13_000);
        let sid2 = srv.accept(listener).unwrap();
        assert_eq!((cli.state(cid2), srv.state(sid2)), (Ok(State::Established), Ok(State::Established)));
    }

    // 4) IPv6 RFC 6437 Flow Label constancy & PAWS-safe monotonic TSval across handshake + established + TIME-WAIT.
    {
        let (c_addr, s_addr) = (addr6(1, 47030), addr6(2, 8080));
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
        scfg.connection.mss = 1440;
        let mut ccfg = client_cfg(true, false, false, true);
        ccfg.connection.mss = 1440;
        let mut srv = make_endpoint(scfg, 87, 10_000_000);
        let mut cli = make_endpoint(ccfg, 88, 10_000_000);
        let listener = srv.listen(s_addr, 4).unwrap();

        let cid = cli.connect(10_000_000, c_addr, s_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 10_000_000);
        srv.input(10_000_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 10_000_000);
        assert_eq!(synack.len(), 1);
        let cookie_fl = synack[0].0.flow_label;
        assert!(cookie_fl >= 1 && cookie_fl <= 0x000F_FFFF, "non-zero 20-bit IPv6 flow label");
        let cookie_tsval = wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.timestamps.unwrap().0;

        // Deliver SYN-ACK and send 3rd-leg ACK 50ms later.
        cli.input(10_050_000, synack[0].0.ip, &synack[0].1).unwrap();
        let ack3 = drain_endpoint(&mut cli, 10_050_000);
        srv.input(10_050_000, ack3[0].0.ip, &ack3[0].1).unwrap();
        let sid = srv.accept(listener).unwrap();

        // Emit three server segments at t = +0ms, +1ms, +50ms after 3rd-leg ACK and verify:
        // (a) identical RFC 6437 flow label as cookie SYN-ACK;
        // (b) monotonic PAWS-safe TSval >= cookie_tsval accepted by client with 0 PAWS drops!
        let mut prev_ts = cookie_tsval;
        for (idx, &t) in [10_050_000u64, 10_055_000, 10_100_000].iter().enumerate() {
            srv.write(sid, b"seg").unwrap();
            let pkts = drain_endpoint(&mut srv, t);
            assert_eq!(pkts.len(), 1);
            assert_eq!(pkts[0].0.flow_label, cookie_fl, "established segment must keep cookie flow label");
            let ts = wire::parse(pkts[0].0.ip, &pkts[0].1).unwrap().options.timestamps.unwrap().0;
            assert!(Seq(ts).at_or_after(Seq(prev_ts)), "TSval must be monotonic (idx={idx})");
            if idx > 0 {
                assert!(Seq(ts).after(Seq(prev_ts)), "TSval must strictly advance across ticks");
            }
            prev_ts = ts;
            cli.input(t + 1_000, pkts[0].0.ip, &pkts[0].1).unwrap();
            let ack = drain_endpoint(&mut cli, t + 1_000);
            for (tx, b) in &ack {
                srv.input(t + 2_000, tx.ip, b).unwrap();
            }
        }
        assert_eq!(cli.drop_counts().get(DropReason::TcpRfc7323Paws), 0);
        assert_eq!(read_all(&mut cli, cid), b"segsegseg");

        // Close from server -> FIN and TIME-WAIT ACK also keep identical flow label!
        srv.close(sid).unwrap();
        let fin_pkts = drain_endpoint(&mut srv, 10_200_000);
        assert!(fin_pkts.iter().all(|(tx, _)| tx.flow_label == cookie_fl));
        for (tx, b) in &fin_pkts {
            cli.input(10_201_000, tx.ip, b).unwrap();
        }
        cli.close(cid).unwrap();
        let cfin_pkts = drain_endpoint(&mut cli, 10_202_000);
        for (tx, b) in &cfin_pkts {
            srv.input(10_203_000, tx.ip, b).unwrap();
        }
        let tw_acks = drain_endpoint(&mut srv, 10_203_000);
        assert!(!tw_acks.is_empty());
        assert!(tw_acks.iter().all(|(tx, _)| tx.flow_label == cookie_fl));
    }
}

struct CountingProvider {
    inner: SimpleProvider,
    prepares: usize,
    commits: usize,
    cancels: usize,
    fail_prepare: bool,
    last_dscp: Option<u8>,
    receive_cap_override: Option<crate::ReceiveIpCapability>,
}

impl PathProvider for CountingProvider {
    type Error = ntcp_path::Error;

    fn prepare(&mut self, request: PathFactoryRequest) -> Result<PreparedFactory, Self::Error> {
        self.prepares += 1;
        self.last_dscp = Some(request.dscp.value());
        if self.fail_prepare {
            return Err(ntcp_path::Error::NoRoute);
        }
        let mut prepared = self.inner.prepare(request)?;
        if let Some(cap) = self.receive_cap_override {
            prepared.receive = cap;
        }
        Ok(prepared)
    }

    fn commit(&mut self, prepared: crate::PreparedPath, owner: ConnectionId) {
        self.commits += 1;
        self.inner.commit(prepared, owner);
    }

    fn cancel(&mut self, prepared: crate::PreparedPath) {
        self.cancels += 1;
        self.inner.cancel(prepared);
    }

    fn receive_capability(&self, ipv6: bool) -> Option<crate::ReceiveIpCapability> {
        self.receive_cap_override.or_else(|| self.inner.receive_capability(ipv6))
    }
}

#[test]
fn managed_path_factory_prepare_and_commit_on_syn_cookie() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);
    let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 48001);
    let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

    let mut provider = CountingProvider {
        inner: SimpleProvider::new(1, server_ip),
        prepares: 0,
        commits: 0,
        cancels: 0,
        fail_prepare: false,
        last_dscp: None,
        receive_cap_override: None,
    };
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, true, true), 91, 0);
    srv.enable_managed_paths(provider.inner.service.context()).unwrap();
    srv.enable_output_reservations().unwrap();
    let listener = srv.listen(server_addr, 4).unwrap();

    let mut cli = make_endpoint(client_cfg(true, true, false, true), 92, 0);
    let cid = cli.connect(0, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 0);
    assert_eq!(syn.len(), 1);

    // 1) SYN under SynCookies::Always must NOT invoke PathFactory::prepare!
    assert_eq!(
        srv.input_with_path_provider(
            10,
            provider.inner.link,
            syn[0].0.ip,
            0,
            Ipv4Options::default(),
            &syn[0].1,
            RxPacketMetadata::default(),
            0,
            &mut provider,
        )
        .unwrap(),
        InputDisposition::Processed
    );
    assert_eq!((provider.prepares, provider.commits, provider.cancels), (0, 0, 0));

    let mut out = [0u8; 2048];
    let (polled, attempt) = srv
        .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider)
        .unwrap();
    let synack_tx = polled.packet.expect("stateless cookie SYN-ACK");
    assert!(synack_tx.connection.is_none());
    let synack_bytes = out[..synack_tx.len].to_vec();
    srv.accept_transmit(10, attempt.unwrap()).unwrap();

    // 2) Invalid bare ACK must NOT invoke PathFactory::prepare and emits RST.
    let bad_ack = encode_seg(
        syn[0].0.ip,
        seg_hdr(client_addr.port(), server_addr.port(), 123, 456, ACK, 65535),
        Options::default(),
        &[],
    );
    srv.input_with_path_provider(
        20,
        provider.inner.link,
        syn[0].0.ip,
        0,
        Ipv4Options::default(),
        &bad_ack,
        RxPacketMetadata::default(),
        0,
        &mut provider,
    )
    .unwrap();
    assert_eq!((provider.prepares, provider.commits, provider.cancels), (0, 0, 0));
    let (polled_rst, att_rst) = srv
        .poll_reserved_transmit_with_path_provider(20, &mut out, 32, &mut provider)
        .unwrap();
    let rst_tx = polled_rst.packet.expect("RST on invalid cookie");
    assert_eq!(wire::parse(rst_tx.ip, &out[..rst_tx.len]).unwrap().header.flags & RST, RST);
    srv.accept_transmit(20, att_rst.unwrap()).unwrap();

    // 3) Valid 3rd-leg ACK with piggybacked payload triggers PathFactory::prepare + commit!
    cli.input(30, synack_tx.ip, &synack_bytes).unwrap();
    cli.write(cid, b"managed-cookie-data").unwrap();
    let ack3 = drain_endpoint(&mut cli, 30);
    assert!(!ack3.is_empty());

    // First verify provider prepare failure drops cleanly without leaking slots.
    provider.fail_prepare = true;
    let err = srv.input_with_path_provider(
        40,
        provider.inner.link,
        ack3[0].0.ip,
        0,
        Ipv4Options::default(),
        &ack3[0].1,
        RxPacketMetadata::default(),
        0,
        &mut provider,
    );
    assert!(matches!(err, Err(ManagedError::Provider(ntcp_path::Error::NoRoute))));
    assert_eq!((provider.prepares, provider.commits, provider.cancels), (1, 0, 0));
    assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));
    assert_eq!(srv.drop_counts().get(DropReason::IpOutnoroutes), 1);

    // Now allow prepare to succeed -> materializes Established child with committed PreparedPath!
    provider.fail_prepare = false;
    for (tx, bytes) in &ack3 {
        assert_eq!(
            srv.input_with_path_provider(
                50,
                provider.inner.link,
                tx.ip,
                0,
                Ipv4Options::default(),
                bytes,
                RxPacketMetadata::default(),
                0,
                &mut provider,
            )
            .unwrap(),
            InputDisposition::Processed
        );
    }
    assert_eq!((provider.prepares, provider.commits, provider.cancels), (2, 1, 0));
    let sid = srv.accept(listener).unwrap();
    assert_eq!(srv.state(sid), Ok(State::Established));
    assert!(srv.managed_path(sid).is_ok());
    assert_eq!(read_all(&mut srv, sid), b"managed-cookie-data");

    // Verify server can write back over the committed managed path.
    srv.write(sid, b"managed-reply").unwrap();
    let (polled_reply, att_reply) = srv
        .poll_reserved_transmit_with_path_provider(60, &mut out, 32, &mut provider)
        .unwrap();
    let reply_tx = polled_reply.packet.expect("managed reply");
    assert_eq!(reply_tx.connection, Some(sid));
    let reply_bytes = out[..reply_tx.len].to_vec();
    srv.accept_transmit(60, att_reply.unwrap()).unwrap();
    cli.input(70, reply_tx.ip, &reply_bytes).unwrap();
    assert_eq!(read_all(&mut cli, cid), b"managed-reply");
}

#[test]
fn stateless_syn_ack_respects_managed_receive_capability() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);
    let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 48101);
    let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

    let inner = SimpleProvider::new(1, server_ip);
    let ctx = inner.service.context();
    let cap_1280_v4 = crate::ReceiveIpCapability::new(ctx, false, 1280).unwrap();
    assert_eq!(cap_1280_v4.mss(), 1240);
    let mut provider = CountingProvider {
        inner,
        prepares: 0,
        commits: 0,
        cancels: 0,
        fail_prepare: false,
        last_dscp: None,
        receive_cap_override: Some(cap_1280_v4),
    };
    let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
    // Deliberately huge endpoint config MSS (like Linux/native managed configs):
    // stateless SYN-ACK MUST use provider's 1240-byte receive capability instead!
    scfg.connection.mss = 65495;
    scfg.connection.receive_ip_payload_limit = 65515;
    let mut srv = make_endpoint(scfg, 93, 0);
    srv.enable_managed_paths(ctx).unwrap();
    srv.enable_output_reservations().unwrap();
    let listener = srv.listen(server_addr, 4).unwrap();

    let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
    let syn = encode_seg(
        ip_c2s,
        seg_hdr(client_addr.port(), server_addr.port(), 1000, 0, SYN, 65535),
        Options { mss: Some(1460), ..Options::default() },
        &[],
    );
    assert_eq!(
        srv.input_with_path_provider(
            10, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &syn,
            RxPacketMetadata::default(), 0, &mut provider,
        )
        .unwrap(),
        InputDisposition::Processed
    );
    assert_eq!(provider.prepares, 0, "stateless cookie SYN must not call prepare()");
    let mut out = [0u8; 2048];
    let (polled, attempt) = srv
        .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider)
        .unwrap();
    let sa_tx = polled.packet.expect("stateless SYN-ACK");
    let sa = wire::parse(sa_tx.ip, &out[..sa_tx.len]).unwrap();
    assert_eq!(sa.options.mss, Some(1240), "SYN-ACK must advertise provider receive capability MSS");
    srv.accept_transmit(10, attempt.unwrap()).unwrap();

    // Tighter listener user_mss intersects with provider receive capability.
    srv.set_listener_user_mss(listener, Some(1000)).unwrap();
    let syn2 = encode_seg(
        ip_c2s,
        seg_hdr(client_addr.port() + 1, server_addr.port(), 2000, 0, SYN, 65535),
        Options { mss: Some(1460), ..Options::default() },
        &[],
    );
    srv.input_with_path_provider(
        20, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &syn2,
        RxPacketMetadata::default(), 0, &mut provider,
    )
    .unwrap();
    let (polled2, attempt2) = srv
        .poll_reserved_transmit_with_path_provider(20, &mut out, 32, &mut provider)
        .unwrap();
    let sa2 = wire::parse(polled2.packet.unwrap().ip, &out[..polled2.packet.unwrap().len]).unwrap();
    assert_eq!(sa2.options.mss, Some(1000));
    srv.accept_transmit(20, attempt2.unwrap()).unwrap();

    // Wrong-family capability from provider is rejected with InvalidArgument.
    provider.receive_cap_override = Some(crate::ReceiveIpCapability::new(ctx, true, 1280).unwrap());
    let err = srv.input_with_path_provider(
        30, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &syn2,
        RxPacketMetadata::default(), 0, &mut provider,
    );
    assert_eq!(err, Err(ManagedError::Endpoint(Error::InvalidArgument.into())));
}

#[test]
fn stateless_syn_ack_carries_listener_dscp_mark_and_ipv6_zero_hop_limit() {
    // 1) Unmanaged IPv4 + IPv6: listener DSCP, mark, and IPv6 hop_limit == 0 propagate to
    //    both stateless cookie SYN-ACKs and materialized children.
    for &ipv6 in &[false, true] {
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 48201), addr6(2, 8080))
        } else {
            (addr4(1, 48201), addr4(2, 8080))
        };
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
        let mut ccfg = client_cfg(true, false, false, true);
        if ipv6 {
            scfg.connection.mss = 1440;
            ccfg.connection.mss = 1440;
        }
        let mut srv = make_endpoint(scfg, 94, 1_000);
        let mut cli = make_endpoint(ccfg, 95, 1_000);
        let listener = srv.listen(server_addr, 4).unwrap();
        assert_eq!(srv.set_listener_dscp(listener, 64), Err(Error::InvalidArgument.into()));
        srv.set_listener_dscp(listener, 26).unwrap();
        srv.set_listener_mark(listener, 0x1234_5678).unwrap();
        if ipv6 {
            srv.set_listener_hop_limit(listener, 0).unwrap();
        } else {
            assert_eq!(srv.set_listener_hop_limit(listener, 0), Err(Error::InvalidArgument.into()));
            srv.set_listener_hop_limit(listener, 55).unwrap();
        }

        let cid = cli.connect(1_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 1_000);
        srv.input(2_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 2_000);
        assert_eq!(synack.len(), 1);
        assert!(synack[0].0.connection.is_none());
        assert_eq!(synack[0].0.dscp, 26);
        assert_eq!(synack[0].0.mark, 0x1234_5678);
        assert_eq!(synack[0].0.hop_limit, if ipv6 { 0 } else { 55 });

        cli.input(3_000, synack[0].0.ip, &synack[0].1).unwrap();
        let ack3 = drain_endpoint(&mut cli, 3_000);
        srv.input(4_000, ack3[0].0.ip, &ack3[0].1).unwrap();
        let sid = srv.accept(listener).unwrap();
        assert_eq!(srv.mark(sid), Ok(0x1234_5678));
        assert_eq!(srv.hop_limit(sid), Ok(if ipv6 { 0 } else { 55 }));
        srv.write(sid, b"policy-ok").unwrap();
        let reply = drain_endpoint(&mut srv, 5_000);
        assert_eq!(reply[0].0.dscp, 26);
        assert_eq!(reply[0].0.mark, 0x1234_5678);
        assert_eq!(reply[0].0.hop_limit, if ipv6 { 0 } else { 55 });
        cli.input(6_000, reply[0].0.ip, &reply[0].1).unwrap();
        assert_eq!(read_all(&mut cli, cid), b"policy-ok");
    }

    // 2) Managed endpoint: listener DSCP overrides outgoing_dscp on both stateless SYN-ACK and PathFactoryRequest.
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);
    let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 48202);
    let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);
    let mut provider = CountingProvider {
        inner: SimpleProvider::new(1, server_ip),
        prepares: 0,
        commits: 0,
        cancels: 0,
        fail_prepare: false,
        last_dscp: None,
        receive_cap_override: None,
    };
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 96, 0);
    srv.enable_managed_paths(provider.inner.service.context()).unwrap();
    srv.enable_output_reservations().unwrap();
    let listener = srv.listen(server_addr, 4).unwrap();
    srv.set_listener_dscp(listener, 18).unwrap();
    srv.set_listener_mark(listener, 0xCAFE_BABE).unwrap();

    let mut cli = make_endpoint(client_cfg(true, false, false, true), 97, 0);
    let _cid = cli.connect(0, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 0);
    srv.input_with_path_provider(
        10, provider.inner.link, syn[0].0.ip, 0, Ipv4Options::default(), &syn[0].1,
        RxPacketMetadata::default(), 0, &mut provider,
    )
    .unwrap();
    let mut out = [0u8; 2048];
    let (polled, attempt) = srv
        .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider)
        .unwrap();
    let sa_tx = polled.packet.unwrap();
    assert_eq!((sa_tx.dscp, sa_tx.mark), (18, 0xCAFE_BABE));
    let sa_bytes = out[..sa_tx.len].to_vec();
    srv.accept_transmit(10, attempt.unwrap()).unwrap();

    cli.input(20, sa_tx.ip, &sa_bytes).unwrap();
    let ack3 = drain_endpoint(&mut cli, 20);
    srv.input_with_path_provider(
        30, provider.inner.link, ack3[0].0.ip, 0, Ipv4Options::default(), &ack3[0].1,
        RxPacketMetadata::default(), 0, &mut provider,
    )
    .unwrap();
    assert_eq!(provider.last_dscp, Some(18));
    let sid = srv.accept(listener).unwrap();
    assert_eq!(srv.mark(sid), Ok(0xCAFE_BABE));
    assert_eq!(srv.received_link(sid), Ok(Some(provider.inner.link)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
//= type=test
//= reason=Verifies local rcv_wscale encoded in TSval survives listener receive-buffer grow/shrink between stateless cookie SYN-ACK and 3rd-leg ACK materialization.
//# Since the Timestamp value is echoed back in the Timestamp Echo field of the ACK packet, any state stored in the Timestamp option can be restored similarly to the way that it is from the sequence number / acknowledgement in a basic SYN cookie.
fn listener_rcvbuf_change_after_cookie_syn_ack_preserves_rcv_wscale() {
    for &(before_buf, after_buf, expected_ws) in &[
        (32_768usize, 1usize << 20, 0u8), // grow: 32 KiB (ws=0) -> 1 MiB (would be ws=5)
        (1usize << 20, 32_768usize, 5u8), // shrink: 1 MiB (ws=5) -> 32 KiB (would be ws=0)
    ] {
        let client_addr = addr4(1, 48300 + u16::from(expected_ws));
        let server_addr = addr4(2, 8080);
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 98, 0);
        let mut cli = make_endpoint(client_cfg(true, false, false, true), 99, 0);
        let listener = srv.listen(server_addr, 4).unwrap();
        srv.set_listener_receive_buffer(listener, before_buf).unwrap();

        let cid = cli.connect(0, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 0);
        srv.input(10, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 10);
        assert_eq!(synack.len(), 1);
        let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
        assert_eq!(sa.options.window_scale, Some(expected_ws));

        // Change listener's receive buffer BEFORE 3rd-leg ACK arrives!
        srv.set_listener_receive_buffer(listener, after_buf).unwrap();

        cli.input(20, synack[0].0.ip, &synack[0].1).unwrap();
        cli.write(cid, b"after-rcvbuf-change").unwrap();
        let ack_pkts = drain_endpoint(&mut cli, 20);
        for (tx, bytes) in &ack_pkts {
            srv.input(30, tx.ip, bytes).unwrap();
        }
        let sid = srv.accept(listener).unwrap();
        assert_eq!(
            srv.transport_info(sid).unwrap().receive_window_scale,
            expected_ws,
            "materialized child rcv_wscale must match cookie SYN-ACK even after listener rcvbuf change ({before_buf} -> {after_buf})"
        );
        assert_eq!(srv.buffer_capacities(sid).unwrap().1, after_buf);
        assert_eq!(read_all(&mut srv, sid), b"after-rcvbuf-change");

        // Verify wire ACK emitted by server uses expected_ws accurately (client receives exact scaled window).
        let srv_acks = drain_endpoint(&mut srv, 40);
        assert!(!srv_acks.is_empty());
        let wire_ack = wire::parse(srv_acks[0].0.ip, &srv_acks[0].1).unwrap();
        let advertised = usize::from(wire_ack.header.window) << expected_ws;
        if before_buf > after_buf {
            // Shrunk to 32 KiB while keeping ws=5: advertised window must NOT exceed 65535 (initial syn_window)
            // and must stay consistent with ws=5!
            assert!(advertised <= 65536, "shrunk window advertised {advertised} with ws={expected_ws}");
        } else {
            // Grown to 1 MiB while keeping ws=0: advertised window capped at 65535 << 0!
            assert!(advertised <= 65535, "grown window advertised {advertised} with ws={expected_ws}");
        }
        for (tx, bytes) in &srv_acks {
            cli.input(50, tx.ip, bytes).unwrap();
        }
        // Further data transfer succeeds cleanly with consistent window scaling!
        cli.write(cid, b"-more-data").unwrap();
        exchange_endpoints(&mut cli, &mut srv, 60);
        assert_eq!(read_all(&mut srv, sid), b"-more-data");
    }
}

#[test]
fn closed_and_replaced_listener_rejects_stale_syn_cookie_with_rst() {
    for &ipv6 in &[false, true] {
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 48400), addr6(2, 8080))
        } else {
            (addr4(1, 48400), addr4(2, 8080))
        };
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
        let mut ccfg = client_cfg(true, false, false, true);
        if ipv6 {
            scfg.connection.mss = 1440;
            ccfg.connection.mss = 1440;
        }
        let mut srv = make_endpoint(scfg, 101, 0);
        let mut cli = make_endpoint(ccfg.clone(), 102, 0);
        let l1 = srv.listen(server_addr, 4).unwrap();

        let _c1 = cli.connect(0, client_addr, server_addr).unwrap();
        let syn1 = drain_endpoint(&mut cli, 0);
        assert_eq!(srv.input(10, syn1[0].0.ip, &syn1[0].1).unwrap(), InputDisposition::Processed);
        let synack1 = drain_endpoint(&mut srv, 10);
        assert_eq!(synack1.len(), 1);
        assert!(synack1[0].0.connection.is_none());

        // Close l1 and drain cleanup so the exact same address/slot is replaced by l2.
        srv.close_listener(l1).unwrap();
        let _ = drain_endpoint(&mut srv, 15);
        let l2 = srv.listen(server_addr, 4).unwrap();
        assert_ne!(l1, l2);

        // Client completes 3WHS using the stale cookie SYN-ACK minted by l1.
        cli.input(20, synack1[0].0.ip, &synack1[0].1).unwrap();
        let ack1 = drain_endpoint(&mut cli, 20);
        assert_eq!(ack1.len(), 1);

        // Replacement listener l2 MUST reject the stale cookie ACK with RST and never accept it.
        let before_flags_drop = srv.drop_counts().get(DropReason::TcpFlags);
        assert_eq!(srv.input(30, ack1[0].0.ip, &ack1[0].1).unwrap(), InputDisposition::Processed);
        let rst = drain_endpoint(&mut srv, 30);
        assert_eq!(rst.len(), 1, "stale cookie ACK on replaced listener must emit RST");
        assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);
        assert_eq!(srv.drop_counts().get(DropReason::TcpFlags), before_flags_drop + 1);
        assert_eq!(srv.buffer_bytes(), 0);
        assert_eq!(srv.accept(l2), Err(Error::WouldBlock.into()));

        // A fresh handshake against l2 succeeds cleanly.
        let mut cli2 = make_endpoint(ccfg, 103, 0);
        let fresh_client = if ipv6 { addr6(1, 48401) } else { addr4(1, 48401) };
        let c2 = cli2.connect(40, fresh_client, server_addr).unwrap();
        exchange_endpoints(&mut cli2, &mut srv, 50);
        let s2 = srv.accept(l2).unwrap();
        assert_eq!((cli2.state(c2), srv.state(s2)), (Ok(State::Established), Ok(State::Established)));
    }
}

#[test]
fn shrunk_listener_rcvbuf_below_wscale_unit_avoids_permanent_zero_window() {
    let client_addr = addr4(1, 48500);
    let server_addr = addr4(2, 8080);
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 104, 0);
    let mut cli = make_endpoint(client_cfg(true, false, false, true), 105, 0);
    let listener = srv.listen(server_addr, 4).unwrap();
    // 1 MiB -> rcv_wscale = 5 (unit = 32 bytes), SYN-ACK advertises window = 65535.
    srv.set_listener_receive_buffer(listener, 1usize << 20).unwrap();

    let cid = cli.connect(0, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 0);
    srv.input(10, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut srv, 10);
    assert_eq!(synack.len(), 1);
    let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
    assert_eq!(sa.options.window_scale, Some(5));

    // Shrink listener rcvbuf to 16B (< 1 << 5 = 32B) before 3rd-leg ACK arrives.
    srv.set_listener_receive_buffer(listener, 16).unwrap();

    cli.input(20, synack[0].0.ip, &synack[0].1).unwrap();
    let ack = drain_endpoint(&mut cli, 20);
    for (tx, bytes) in &ack {
        srv.input(30, tx.ip, bytes).unwrap();
    }
    let sid = srv.accept(listener).unwrap();
    assert_eq!(srv.transport_info(sid).unwrap().receive_window_scale, 5);
    assert!(
        srv.buffer_capacities(sid).unwrap().1 >= (1usize << 5),
        "post-ACK receive capacity must be floored to at least 1 << rcv_wscale"
    );

    // Exhaust the entire initial 65535-byte SYN-ACK window, advancing timers for sender SWS
    // as the remaining window narrows below MSS, and draining on the server after each exchange.
    let mut now = 40u64;
    let fill = vec![0x7Au8; 65_535];
    let mut written = 0usize;
    let mut received = Vec::new();
    for _ in 0..256 {
        if written < fill.len() {
            let end = (written + 1024).min(fill.len());
            if let Ok(n) = cli.write(cid, &fill[written..end]) {
                written += n;
            }
        }
        now += 1_000;
        exchange_endpoints(&mut cli, &mut srv, now);
        received.extend_from_slice(&read_all(&mut srv, sid));
        if received.len() == fill.len() {
            break;
        }
        if let Some(due) = cli.next_deadline() {
            now = now.max(due);
            cli.on_timeout(now, 64).unwrap();
            srv.on_timeout(now, 64).unwrap();
        }
    }
    assert_eq!(received.len(), fill.len());

    // After consuming the initial 65535B window and reading all buffered data, server must
    // advertise a NON-ZERO scaled window (1 << 5 = 32B), NEVER permanent zero window!
    now += 1_000;
    let post_read = drain_endpoint(&mut srv, now);
    for (tx, bytes) in &post_read {
        cli.input(now + 100, tx.ip, bytes).unwrap();
    }
    // Send follow-up payloads after initial window exhaustion — would deadlock if window were permanently 0!
    for msg in [&b"nonzero-after-shrink"[..], &b"second-32-byte-window-transfer!!"[..]] {
        cli.write(cid, msg).unwrap();
        let mut got = Vec::new();
        for _ in 0..16 {
            now += 1_000;
            exchange_endpoints(&mut cli, &mut srv, now);
            got.extend_from_slice(&read_all(&mut srv, sid));
            if got.len() == msg.len() {
                break;
            }
            if let Some(due) = cli.next_deadline() {
                now = now.max(due);
                cli.on_timeout(now, 64).unwrap();
                srv.on_timeout(now, 64).unwrap();
            }
        }
        assert_eq!(got, msg);
    }

    // Verify server's wire ACK advertised a nonzero scaled window field (>= 1).
    let ack_check = {
        cli.write(cid, b"probe-win").unwrap();
        if let Some(due) = cli.next_deadline() {
            now = now.max(due);
            cli.on_timeout(now, 64).unwrap();
            srv.on_timeout(now, 64).unwrap();
        }
        let segs = drain_endpoint(&mut cli, now + 100);
        assert!(!segs.is_empty());
        for (tx, bytes) in &segs {
            srv.input(now + 200, tx.ip, bytes).unwrap();
        }
        let _ = read_all(&mut srv, sid);
        drain_endpoint(&mut srv, now + 300)
    };
    assert!(!ack_check.is_empty());
    let last_ack = wire::parse(ack_check.last().unwrap().0.ip, &ack_check.last().unwrap().1).unwrap();
    assert!(
        last_ack.header.window >= 1,
        "child with shrunk rcvbuf=16 and ws=5 must still advertise nonzero window, got {}",
        last_ack.header.window
    );
}

#[test]
fn shrunk_listener_rcvbuf_preserves_full_3rd_leg_piggybacked_payload() {
    for &(timestamps, before_buf, after_buf, expected_ws) in &[
        (true, 32_768usize, 256usize, 0u8),
        (true, 1usize << 20, 256usize, 5u8),
        (false, 32_768usize, 256usize, 0u8),
    ] {
        let client_addr = addr4(1, 48600 + u16::from(expected_ws) + if timestamps { 10 } else { 0 });
        let server_addr = addr4(2, 8080);
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, timestamps, false, true), 106, 0);
        let mut cli = make_endpoint(client_cfg(timestamps, false, false, true), 107, 0);
        let listener = srv.listen(server_addr, 4).unwrap();
        srv.set_listener_receive_buffer(listener, before_buf).unwrap();

        let cid = cli.connect(0, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 0);
        srv.input(10, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 10);
        assert_eq!(synack.len(), 1);

        // Shrink listener rcvbuf well below the 3rd-leg piggybacked payload before ACK arrives.
        srv.set_listener_receive_buffer(listener, after_buf).unwrap();

        cli.input(20, synack[0].0.ip, &synack[0].1).unwrap();
        let payload: Vec<u8> = (0..1400).map(|i| (i % 251) as u8).collect();
        cli.write(cid, &payload).unwrap();
        let ack_pkts = drain_endpoint(&mut cli, 20);
        let first_seg = wire::parse(ack_pkts[0].0.ip, &ack_pkts[0].1).unwrap();
        assert_eq!(first_seg.payload.len(), payload.len(), "3rd-leg ACK carries full 1400B payload");

        for (tx, bytes) in &ack_pkts {
            assert_eq!(srv.input(30, tx.ip, bytes).unwrap(), InputDisposition::Processed);
        }
        let sid = srv.accept(listener).unwrap();
        assert_eq!(
            srv.drop_counts().get(DropReason::TcpOverWindow),
            0,
            "3rd-leg payload within SYN-ACK window must not be truncated (ts={timestamps}, {before_buf}->{after_buf})"
        );
        assert_eq!(read_all(&mut srv, sid), payload);
        assert_eq!(srv.buffer_capacities(sid).unwrap().1, after_buf);
        if timestamps {
            assert_eq!(srv.transport_info(sid).unwrap().receive_window_scale, expected_ws);
        }
    }
}

#[test]
fn overflow_mode_delayed_cookie_ack_supersedes_retried_stateful_syn_rcvd() {
    // 1) Unmanaged IPv4 and IPv6 (verifying RFC 6437 flow label matches original cookie SYN-ACK!).
    for &ipv6 in &[false, true] {
        let (client_addr, server_addr, filler_addr) = if ipv6 {
            (addr6(1, 48701), addr6(2, 8080), addr6(1, 48799))
        } else {
            (addr4(1, 48701), addr4(2, 8080), addr4(1, 48799))
        };
        let mut scfg = cookie_cfg(SynCookies::Overflow, true, false, true);
        let mut ccfg = client_cfg(true, false, false, true);
        if ipv6 {
            scfg.connection.mss = 1440;
            ccfg.connection.mss = 1440;
        }
        let mut srv = make_endpoint(scfg, 108, 1_000_000);
        // backlog = 0 -> 1 SYN-RCVD child fills the SYN queue (children - pending > 0).
        let listener = srv.listen(server_addr, 0).unwrap();

        // Fill SYN queue with a filler half-open SYN.
        let filler_ip = IpMetadata { source: filler_addr.ip(), destination: server_addr.ip() };
        let filler_syn = encode_seg(
            filler_ip,
            seg_hdr(filler_addr.port(), server_addr.port(), 9_000, 0, SYN, 65535),
            Options { mss: Some(1440), ..Options::default() },
            &[],
        );
        srv.input(1_000_000, filler_ip, &filler_syn).unwrap();
        let _ = drain_endpoint(&mut srv, 1_000_000);
        assert!(srv.listener_syn_queue_full(listener).unwrap());

        // Client sends SYN1 while SYN queue is full -> receives stateless cookie SYN-ACK1!
        let mut cli = make_endpoint(ccfg, 109, 1_000_000);
        let cid = cli.connect(1_000_000, client_addr, server_addr).unwrap();
        let syn1 = drain_endpoint(&mut cli, 1_000_000);
        assert_eq!(syn1.len(), 1);
        srv.input(1_001_000, syn1[0].0.ip, &syn1[0].1).unwrap();
        let synack1 = drain_endpoint(&mut srv, 1_001_000);
        assert_eq!(synack1.len(), 1);
        assert!(synack1[0].0.connection.is_none(), "SYN1 must receive stateless cookie SYN-ACK");
        let cookie_fl = synack1[0].0.flow_label;
        let cookie_isn = wire::parse(synack1[0].0.ip, &synack1[0].1).unwrap().header.sequence;

        // Filler SYN-RCVD gets reset -> SYN queue drains!
        let filler_rst = encode_seg(
            filler_ip,
            seg_hdr(filler_addr.port(), server_addr.port(), 9_001, 0, RST, 0),
            Options::default(),
            &[],
        );
        srv.input(1_002_000, filler_ip, &filler_rst).unwrap();
        let _ = drain_endpoint(&mut srv, 1_002_000);
        assert!(!srv.listener_syn_queue_full(listener).unwrap());

        // Client's retried SYN2 arrives now that SYN queue is non-full -> allocates stateful SYN-RCVD!
        srv.input(1_003_000, syn1[0].0.ip, &syn1[0].1).unwrap();
        let synack2 = drain_endpoint(&mut srv, 1_003_000);
        assert_eq!(synack2.len(), 1);
        let stateful_id = synack2[0].0.connection.expect("SYN2 must allocate stateful SYN-RCVD slot");
        assert_eq!(srv.state(stateful_id), Ok(State::SynReceived));
        let stateful_isn = wire::parse(synack2[0].0.ip, &synack2[0].1).unwrap().header.sequence;
        assert_ne!(stateful_isn, cookie_isn);

        // Delayed 3rd-leg ACK (with piggybacked payload) for SYN-ACK1's cookie arrives!
        cli.input(1_004_000, synack1[0].0.ip, &synack1[0].1).unwrap();
        cli.write(cid, b"delayed-cookie-wins").unwrap();
        let ack1 = drain_endpoint(&mut cli, 1_004_000);
        assert!(!ack1.is_empty());

        for (tx, bytes) in &ack1 {
            assert_eq!(srv.input(1_005_000, tx.ip, bytes).unwrap(), InputDisposition::Processed);
        }
        // Old stateful SYN-RCVD slot was superseded cleanly; cookie child accepted!
        assert!(!srv.connection_exists(stateful_id), "superseded SYN-RCVD slot must be reclaimed");
        let sid = srv.accept(listener).expect("delayed cookie ACK must supersede SYN-RCVD");
        assert_ne!(sid, stateful_id);
        assert_eq!(srv.state(sid), Ok(State::Established));
        assert_eq!(read_all(&mut srv, sid), b"delayed-cookie-wins");

        // Server reply preserves the cookie's exact ISN (+1) and IPv6 RFC 6437 Flow Label!
        srv.write(sid, b"cookie-reply").unwrap();
        let reply = drain_endpoint(&mut srv, 1_006_000);
        let data_pkt = reply
            .iter()
            .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
            .expect("server data segment");
        let parsed = wire::parse(data_pkt.0.ip, &data_pkt.1).unwrap();
        assert_eq!(parsed.header.sequence, cookie_isn.wrapping_add(1));
        if ipv6 {
            assert_eq!(data_pkt.0.flow_label, cookie_fl, "superseded IPv6 cookie child must keep cookie flow label");
        }
        for (tx, bytes) in &reply {
            cli.input(1_007_000, tx.ip, bytes).unwrap();
        }
        assert_eq!(read_all(&mut cli, cid), b"cookie-reply");
    }

    // 2) Managed path provider variant (input_with_path_provider): supersedes stateful SYN-RCVD cleanly.
    {
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 48750);
        let filler_addr = SocketAddr::new(IpAddr::V4(client_ip), 48751);
        let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

        let mut provider = CountingProvider {
            inner: SimpleProvider::new(1, server_ip),
            prepares: 0,
            commits: 0,
            cancels: 0,
            fail_prepare: false,
            last_dscp: None,
            receive_cap_override: None,
        };
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 110, 0);
        srv.enable_managed_paths(provider.inner.service.context()).unwrap();
        srv.enable_output_reservations().unwrap();
        let listener = srv.listen(server_addr, 0).unwrap();

        let poll_res = |srv: &mut Endpoint, provider: &mut CountingProvider, now: u64| -> Vec<(crate::Transmit, Vec<u8>)> {
            let mut out = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let (polled, att) = srv.poll_reserved_transmit_with_path_provider(now, &mut buf, 32, provider).unwrap();
                let Some(pkt) = polled.packet else { break };
                out.push((pkt, buf[..pkt.len].to_vec()));
                srv.accept_transmit(now, att.unwrap()).unwrap();
            }
            out
        };

        // Fill SYN queue.
        let ip_c2s = IpMetadata { source: IpAddr::V4(client_ip), destination: IpAddr::V4(server_ip) };
        let filler_syn = encode_seg(
            ip_c2s,
            seg_hdr(filler_addr.port(), server_addr.port(), 1_000, 0, SYN, 65535),
            Options { mss: Some(1460), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            10, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &filler_syn,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 10);

        // SYN1 -> stateless cookie SYN-ACK1.
        let mut cli = make_endpoint(client_cfg(true, false, false, true), 111, 0);
        let cid = cli.connect(20, client_addr, server_addr).unwrap();
        let syn1 = drain_endpoint(&mut cli, 20);
        srv.input_with_path_provider(
            30, provider.inner.link, syn1[0].0.ip, 0, Ipv4Options::default(), &syn1[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let synack1 = poll_res(&mut srv, &mut provider, 30);
        assert_eq!(synack1.len(), 1);
        assert!(synack1[0].0.connection.is_none());

        // Drain filler SYN-RCVD.
        let filler_rst = encode_seg(
            ip_c2s,
            seg_hdr(filler_addr.port(), server_addr.port(), 1_001, 0, RST, 0),
            Options::default(),
            &[],
        );
        srv.input_with_path_provider(
            40, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &filler_rst,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 40);

        // Retried SYN2 -> stateful SYN-RCVD with managed path.
        srv.input_with_path_provider(
            50, provider.inner.link, syn1[0].0.ip, 0, Ipv4Options::default(), &syn1[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let synack2 = poll_res(&mut srv, &mut provider, 50);
        assert!(synack2[0].0.connection.is_some());

        // Delayed cookie ACK for SYN-ACK1 -> supersedes stateful SYN-RCVD with a fresh committed managed path!
        cli.input(60, synack1[0].0.ip, &synack1[0].1).unwrap();
        cli.write(cid, b"managed-supersede").unwrap();
        let ack1 = drain_endpoint(&mut cli, 60);
        let commits_before = provider.commits;
        for (tx, bytes) in &ack1 {
            srv.input_with_path_provider(
                70, provider.inner.link, tx.ip, 0, Ipv4Options::default(), bytes,
                RxPacketMetadata::default(), 0, &mut provider,
            ).unwrap();
        }
        assert_eq!(provider.commits, commits_before + 1);
        let sid = srv.accept(listener).unwrap();
        assert_eq!(srv.state(sid), Ok(State::Established));
        assert!(srv.managed_path(sid).is_ok());
        assert_eq!(read_all(&mut srv, sid), b"managed-supersede");
    }
}

#[test]
fn overflow_cookie_supersede_rejects_mismatched_client_isn() {
    // 1) Unmanaged IPv4 + IPv6, testing both far/out-of-window and near/in-window ISN1 vs ISN2.
    for &ipv6 in &[false, true] {
        for &(isn1, isn2) in &[(100_000u32, 900_000u32), (500_010u32, 500_000u32)] {
            let (client_addr, server_addr, filler_addr) = if ipv6 {
                (addr6(1, 48801), addr6(2, 8080), addr6(1, 48899))
            } else {
                (addr4(1, 48801), addr4(2, 8080), addr4(1, 48899))
            };
            let mut scfg = cookie_cfg(SynCookies::Overflow, true, false, true);
            if ipv6 {
                scfg.connection.mss = 1440;
            }
            let mut srv = make_endpoint(scfg, 120, 1_000_000);
            let listener = srv.listen(server_addr, 0).unwrap();

            // Fill SYN queue with a filler half-open SYN.
            let filler_ip = IpMetadata { source: filler_addr.ip(), destination: server_addr.ip() };
            let filler_syn = encode_seg(
                filler_ip,
                seg_hdr(filler_addr.port(), server_addr.port(), 9_000, 0, SYN, 65535),
                Options { mss: Some(1440), ..Options::default() },
                &[],
            );
            srv.input(1_000_000, filler_ip, &filler_syn).unwrap();
            let _ = drain_endpoint(&mut srv, 1_000_000);
            assert!(srv.listener_syn_queue_full(listener).unwrap());

            // Client 1 gets a stateless SYN cookie with ISN1 while SYN queue is full.
            let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
            let syn1 = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), isn1, 0, SYN, 65535),
                Options {
                    mss: Some(1440),
                    timestamps: Some((100, 0)),
                    window_scale: Some(7),
                    sack_permitted: true,
                    ..Options::default()
                },
                &[],
            );
            srv.input(1_001_000, ip_c2s, &syn1).unwrap();
            let synack1 = drain_endpoint(&mut srv, 1_001_000);
            assert_eq!(synack1.len(), 1);
            assert!(synack1[0].0.connection.is_none());
            let sa1 = wire::parse(synack1[0].0.ip, &synack1[0].1).unwrap();
            let cookie1 = sa1.header.sequence;
            let cookie1_ts = sa1.options.timestamps.unwrap().0;

            // SYN queue drains.
            let filler_rst = encode_seg(
                filler_ip,
                seg_hdr(filler_addr.port(), server_addr.port(), 9_001, 0, RST, 0),
                Options::default(),
                &[],
            );
            srv.input(1_002_000, filler_ip, &filler_rst).unwrap();
            let _ = drain_endpoint(&mut srv, 1_002_000);
            assert!(!srv.listener_syn_queue_full(listener).unwrap());

            // Client 2 opens the EXACT SAME 4-tuple with a different ISN2 -> stateful SYN_RCVD.
            let syn2 = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), isn2, 0, SYN, 65535),
                Options {
                    mss: Some(1440),
                    timestamps: Some((200, 0)),
                    window_scale: Some(7),
                    sack_permitted: true,
                    ..Options::default()
                },
                &[],
            );
            srv.input(1_003_000, ip_c2s, &syn2).unwrap();
            let synack2 = drain_endpoint(&mut srv, 1_003_000);
            assert_eq!(synack2.len(), 1);
            let stateful_id = synack2[0].0.connection.expect("Client 2 must get stateful SYN-RCVD");
            assert_eq!(srv.state(stateful_id), Ok(State::SynReceived));
            let sa2 = wire::parse(synack2[0].0.ip, &synack2[0].1).unwrap();
            let stateful_isn = sa2.header.sequence;
            let stateful_ts = sa2.options.timestamps.unwrap().0;

            // Delayed valid cookie ACK from Client 1 (ISN1 != ISN2) arrives -> MUST NOT supersede Client 2!
            let stale_cookie_ack = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    isn1.wrapping_add(1),
                    cookie1.wrapping_add(1),
                    ACK | PSH,
                    65535,
                ),
                Options { timestamps: Some((105, cookie1_ts)), ..Options::default() },
                b"stale-client1-data",
            );
            srv.input(1_004_000, ip_c2s, &stale_cookie_ack).unwrap();
            let _ = drain_endpoint(&mut srv, 1_004_000);

            assert!(
                srv.connection_exists(stateful_id),
                "Client 2's SYN-RCVD slot must survive Client 1's delayed cookie ACK"
            );
            assert_eq!(srv.state(stateful_id), Ok(State::SynReceived));
            assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));

            // Client 2 completes its own 3WHS cleanly!
            let ack2 = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    isn2.wrapping_add(1),
                    stateful_isn.wrapping_add(1),
                    ACK | PSH,
                    65535,
                ),
                Options { timestamps: Some((205, stateful_ts)), ..Options::default() },
                b"client2-survives",
            );
            assert_eq!(srv.input(1_005_000, ip_c2s, &ack2).unwrap(), InputDisposition::Processed);
            let sid = srv.accept(listener).expect("Client 2 must complete handshake intact");
            assert_eq!(sid, stateful_id);
            assert_eq!(srv.state(sid), Ok(State::Established));
            assert_eq!(read_all(&mut srv, sid), b"client2-survives");

            srv.write(sid, b"client2-reply").unwrap();
            let reply = drain_endpoint(&mut srv, 1_006_000);
            let data_pkt = reply
                .iter()
                .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
                .expect("server reply to Client 2");
            let parsed = wire::parse(data_pkt.0.ip, &data_pkt.1).unwrap();
            assert_eq!(parsed.header.sequence, stateful_isn.wrapping_add(1));
            assert_eq!(parsed.payload, b"client2-reply");
        }
    }

    // 2) Managed path provider variant: mismatched-ISN cookie ACK must not invoke prepare() or clobber SYN-RCVD.
    {
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 48850);
        let filler_addr = SocketAddr::new(IpAddr::V4(client_ip), 48851);
        let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

        let mut provider = CountingProvider {
            inner: SimpleProvider::new(1, server_ip),
            prepares: 0,
            commits: 0,
            cancels: 0,
            fail_prepare: false,
            last_dscp: None,
            receive_cap_override: None,
        };
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 121, 0);
        srv.enable_managed_paths(provider.inner.service.context()).unwrap();
        srv.enable_output_reservations().unwrap();
        let listener = srv.listen(server_addr, 0).unwrap();

        let poll_res = |srv: &mut Endpoint, provider: &mut CountingProvider, now: u64| -> Vec<(crate::Transmit, Vec<u8>)> {
            let mut out = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let (polled, att) = srv.poll_reserved_transmit_with_path_provider(now, &mut buf, 32, provider).unwrap();
                let Some(pkt) = polled.packet else { break };
                out.push((pkt, buf[..pkt.len].to_vec()));
                srv.accept_transmit(now, att.unwrap()).unwrap();
            }
            out
        };

        let ip_c2s = IpMetadata { source: IpAddr::V4(client_ip), destination: IpAddr::V4(server_ip) };
        let filler_syn = encode_seg(
            ip_c2s,
            seg_hdr(filler_addr.port(), server_addr.port(), 1_000, 0, SYN, 65535),
            Options { mss: Some(1460), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            10, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &filler_syn,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 10);

        // Client 1 gets cookie with ISN1 = 10_000.
        let syn1 = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 10_000, 0, SYN, 65535),
            Options { mss: Some(1460), timestamps: Some((50, 0)), window_scale: Some(7), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            20, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &syn1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let synack1 = poll_res(&mut srv, &mut provider, 20);
        assert!(synack1[0].0.connection.is_none());
        let sa1 = wire::parse(synack1[0].0.ip, &synack1[0].1).unwrap();

        // Drain filler.
        let filler_rst = encode_seg(
            ip_c2s,
            seg_hdr(filler_addr.port(), server_addr.port(), 1_001, 0, RST, 0),
            Options::default(),
            &[],
        );
        srv.input_with_path_provider(
            30, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &filler_rst,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 30);

        // Client 2 opens same 4-tuple with ISN2 = 77_000 -> stateful SYN-RCVD.
        let syn2 = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 77_000, 0, SYN, 65535),
            Options { mss: Some(1460), timestamps: Some((60, 0)), window_scale: Some(7), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            40, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &syn2,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let synack2 = poll_res(&mut srv, &mut provider, 40);
        let stateful_id = synack2[0].0.connection.expect("Client 2 stateful SYN-RCVD");
        let sa2 = wire::parse(synack2[0].0.ip, &synack2[0].1).unwrap();

        // Delayed cookie ACK from Client 1 arrives -> must not call prepare() or overwrite Client 2.
        let prepares_before = provider.prepares;
        let stale_ack = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 10_001, sa1.header.sequence.wrapping_add(1), ACK, 65535),
            Options { timestamps: Some((55, sa1.options.timestamps.unwrap().0)), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            50, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &stale_ack,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 50);
        assert_eq!(provider.prepares, prepares_before, "mismatched-ISN cookie ACK must not invoke prepare()");
        assert_eq!(srv.state(stateful_id), Ok(State::SynReceived));

        // Client 2 completes handshake cleanly.
        let ack2 = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 77_001, sa2.header.sequence.wrapping_add(1), ACK | PSH, 65535),
            Options { timestamps: Some((65, sa2.options.timestamps.unwrap().0)), ..Options::default() },
            b"managed-c2",
        );
        srv.input_with_path_provider(
            60, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &ack2,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let sid = srv.accept(listener).unwrap();
        assert_eq!(sid, stateful_id);
        assert_eq!(read_all(&mut srv, sid), b"managed-c2");
    }
}

#[test]
fn cookie_syn_window_isolated_per_cookie_and_never_inflated() {
    // 1) Client A handshakes at 65,535 B -> app shrinks listener rcvbuf to 256 B ->
    //    Client B handshakes (gets 256 B SYN-ACK) -> Client B's restored connection MUST
    //    advertise <= 256 B (NEVER 65,535 B!), both with and without Timestamps.
    for &timestamps in &[true, false] {
        let server_addr = addr4(2, 8080);
        let client_a = addr4(1, 49001);
        let client_b = addr4(1, 49002);
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, timestamps, false, true), 122, 0);
        let mut cli = make_endpoint(client_cfg(timestamps, false, false, true), 123, 0);
        let listener = srv.listen(server_addr, 8).unwrap();
        srv.set_listener_receive_buffer(listener, 65_536).unwrap();

        // Client A completes handshake at 65,535 B window.
        let ca = cli.connect(0, client_a, server_addr).unwrap();
        let syn_a = drain_endpoint(&mut cli, 0);
        srv.input(10, syn_a[0].0.ip, &syn_a[0].1).unwrap();
        let synack_a = drain_endpoint(&mut srv, 10);
        assert_eq!(wire::parse(synack_a[0].0.ip, &synack_a[0].1).unwrap().header.window, 65_535);
        cli.input(20, synack_a[0].0.ip, &synack_a[0].1).unwrap();
        let ack_a = drain_endpoint(&mut cli, 20);
        for (tx, b) in &ack_a {
            srv.input(30, tx.ip, b).unwrap();
        }
        let sa_id = srv.accept(listener).unwrap();
        assert_eq!((cli.state(ca), srv.state(sa_id)), (Ok(State::Established), Ok(State::Established)));

        // Shrink listener rcvbuf to 256 B before Client B connects (same minute!).
        srv.set_listener_receive_buffer(listener, 256).unwrap();

        let cb = cli.connect(40, client_b, server_addr).unwrap();
        let syn_b = drain_endpoint(&mut cli, 40);
        srv.input(50, syn_b[0].0.ip, &syn_b[0].1).unwrap();
        let synack_b = drain_endpoint(&mut srv, 50);
        let sa_b = wire::parse(synack_b[0].0.ip, &synack_b[0].1).unwrap();
        assert_eq!(sa_b.header.window, 256, "Client B SYN-ACK must advertise 256 B");

        cli.input(60, synack_b[0].0.ip, &synack_b[0].1).unwrap();
        cli.write(cb, b"hello-client-b").unwrap();
        let ack_b = drain_endpoint(&mut cli, 60);
        let first_b = wire::parse(ack_b[0].0.ip, &ack_b[0].1).unwrap();
        for (tx, b) in &ack_b {
            srv.input(70, tx.ip, b).unwrap();
        }
        let sb_id = srv.accept(listener).unwrap();
        assert_eq!(srv.buffer_capacities(sb_id).unwrap().1, 256);
        assert_eq!(read_all(&mut srv, sb_id), b"hello-client-b");

        let srv_acks_b = drain_endpoint(&mut srv, 80);
        assert!(!srv_acks_b.is_empty());
        let wire_ack_b = wire::parse(srv_acks_b[0].0.ip, &srv_acks_b[0].1).unwrap();
        let scale_b = srv.transport_info(sb_id).unwrap().receive_window_scale;
        let advertised_b = usize::from(wire_ack_b.header.window) << scale_b;
        assert!(
            advertised_b <= 256,
            "Client B must advertise <= 256 B (ts={timestamps}), got {advertised_b}"
        );

        // Injecting a segment starting beyond Client B's 256 B window MUST trigger TcpOverWindow
        // (proving advertised_edge did not inherit Client A's 65,535 B window), and a straddling
        // 512 B segment at RCV.NXT must be trimmed to <= 256 B.
        let over_seq = first_b.header.sequence.wrapping_add(first_b.payload.len() as u32);
        let over_opts = if timestamps {
            Options {
                timestamps: Some((first_b.options.timestamps.unwrap().0.wrapping_add(1), wire_ack_b.options.timestamps.unwrap().0)),
                ..Options::default()
            }
        } else {
            Options::default()
        };
        let beyond_seg = encode_seg(
            ack_b[0].0.ip,
            seg_hdr(
                client_b.port(),
                server_addr.port(),
                over_seq.wrapping_add(256),
                sa_b.header.sequence.wrapping_add(1),
                ACK | PSH,
                65535,
            ),
            over_opts,
            b"past-256-edge",
        );
        let over_before = srv.drop_counts().get(DropReason::TcpInvalidSequence);
        srv.input(90, ack_b[0].0.ip, &beyond_seg).unwrap();
        assert!(
            srv.drop_counts().get(DropReason::TcpInvalidSequence) > over_before,
            "Client B must reject segment starting beyond 256 B window (ts={timestamps})"
        );
        let straddle_seg = encode_seg(
            ack_b[0].0.ip,
            seg_hdr(
                client_b.port(),
                server_addr.port(),
                over_seq,
                sa_b.header.sequence.wrapping_add(1),
                ACK | PSH,
                65535,
            ),
            over_opts,
            &[0x42u8; 512],
        );
        srv.input(95, ack_b[0].0.ip, &straddle_seg).unwrap();
        let accepted_b = read_all(&mut srv, sb_id);
        assert!(
            accepted_b.len() <= 256,
            "Client B must trim 512 B segment to <= 256 B (ts={timestamps}), accepted {}",
            accepted_b.len()
        );
    }

    // 2) Continuous cookie issuance at 256 B NEVER extends Client A's old 65,535 B window,
    //    and Client A's old cookie expires after MAX_SYN_COOKIE_AGE minutes.
    {
        let server_addr = addr4(2, 8081);
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, true), 124, 0);
        let listener = srv.listen(server_addr, 16).unwrap();
        srv.set_listener_receive_buffer(listener, 65_536).unwrap();

        let client_a = addr4(1, 49100);
        let ip_a = IpMetadata { source: client_a.ip(), destination: server_addr.ip() };
        let syn_a = encode_seg(
            ip_a,
            seg_hdr(client_a.port(), server_addr.port(), 1_000, 0, SYN, 65535),
            Options { mss: Some(1460), timestamps: Some((10, 0)), window_scale: Some(7), ..Options::default() },
            &[],
        );
        srv.input(1_000, ip_a, &syn_a).unwrap();
        let synack_a = drain_endpoint(&mut srv, 1_000);
        let sa_a = wire::parse(synack_a[0].0.ip, &synack_a[0].1).unwrap();
        assert_eq!(sa_a.header.window, 65_535);

        srv.set_listener_receive_buffer(listener, 256).unwrap();

        let sec_us: u64 = 1_000_000;
        for i in 0..5u64 {
            let t = (i + 1) * 30 * sec_us;
            let cb_addr = addr4(1, 49101 + i as u16);
            let mut cli_b = make_endpoint(client_cfg(true, false, false, true), 125 + i as u8, t);
            let cb = cli_b.connect(t, cb_addr, server_addr).unwrap();
            let syn_b = drain_endpoint(&mut cli_b, t);
            srv.input(t + 100, syn_b[0].0.ip, &syn_b[0].1).unwrap();
            let synack_b = drain_endpoint(&mut srv, t + 100);
            let sa_b = wire::parse(synack_b[0].0.ip, &synack_b[0].1).unwrap();
            assert_eq!(sa_b.header.window, 256);

            cli_b.input(t + 200, synack_b[0].0.ip, &synack_b[0].1).unwrap();
            cli_b.write(cb, b"small-win").unwrap();
            let ack_b = drain_endpoint(&mut cli_b, t + 200);
            for (tx, b) in &ack_b {
                srv.input(t + 300, tx.ip, b).unwrap();
            }
            let sb = srv.accept(listener).unwrap();
            let srv_ack = drain_endpoint(&mut srv, t + 400);
            let parsed = wire::parse(srv_ack[0].0.ip, &srv_ack[0].1).unwrap();
            let scale = srv.transport_info(sb).unwrap().receive_window_scale;
            let adv = usize::from(parsed.header.window) << scale;
            assert!(adv <= 256, "continuous cookie #{i} must advertise <= 256 B, got {adv}");
            srv.abort(sb).unwrap();
            let _ = drain_endpoint(&mut srv, t + 500);
            srv.release(sb).unwrap();
        }

        // At t = 150s (minute 2, past 2-minute expiry), Client A's cookie is expired & RST'd.
        let ack_a = encode_seg(
            ip_a,
            seg_hdr(client_a.port(), server_addr.port(), 1_001, sa_a.header.sequence.wrapping_add(1), ACK, 65535),
            Options { timestamps: Some((20, sa_a.options.timestamps.unwrap().0)), ..Options::default() },
            &[],
        );
        srv.input(150 * sec_us + 1_000, ip_a, &ack_a).unwrap();
        let rst = drain_endpoint(&mut srv, 150 * sec_us + 1_000);
        assert_eq!(rst.len(), 1);
        assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);
        assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));
    }

    // 3) No temporary receive_capacity inflation when cookie rcv_wscale > window_scale(current_rcv_max):
    //    autotuned listener starts with small initial receive_capacity=256 and max=1MiB (ws=5),
    //    then locks rcvbuf=256 before 3rd-leg ACK arrives -> must advertise <= 256 B, NEVER 65,535 B!
    {
        let server_addr = addr4(2, 8082);
        let client_addr = addr4(1, 49200);
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
        scfg.connection.receive_capacity = 256;
        scfg.connection.receive_capacity_min = 256;
        scfg.connection.receive_capacity_max = 1usize << 20;
        let mut srv = make_endpoint(scfg, 130, 0);
        let mut cli = make_endpoint(client_cfg(true, false, false, true), 131, 0);
        let listener = srv.listen(server_addr, 4).unwrap();

        let cid = cli.connect(0, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 0);
        srv.input(10, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 10);
        let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
        assert_eq!(sa.header.window, 256, "SYN-ACK advertises initial 256 B window");
        assert_eq!(sa.options.window_scale, Some(5), "SYN-ACK advertises ws=5 from receive_capacity_max");

        // Lock listener rcvbuf to 256 B before 3rd-leg ACK arrives (triggers scale-mismatch path).
        srv.set_listener_receive_buffer(listener, 256).unwrap();

        cli.input(20, synack[0].0.ip, &synack[0].1).unwrap();
        cli.write(cid, &[0x55u8; 32]).unwrap();
        let ack = drain_endpoint(&mut cli, 20);
        let first = wire::parse(ack[0].0.ip, &ack[0].1).unwrap();
        for (tx, b) in &ack {
            srv.input(30, tx.ip, b).unwrap();
        }
        let sid = srv.accept(listener).unwrap();
        assert_eq!(srv.transport_info(sid).unwrap().receive_window_scale, 5);
        assert_eq!(srv.buffer_capacities(sid).unwrap().1, 256);
        assert_eq!(read_all(&mut srv, sid), vec![0x55u8; 32]);

        let srv_acks = drain_endpoint(&mut srv, 40);
        assert!(!srv_acks.is_empty());
        let wire_ack = wire::parse(srv_acks[0].0.ip, &srv_acks[0].1).unwrap();
        let advertised = usize::from(wire_ack.header.window) << 5;
        assert!(
            advertised <= 256,
            "scale-mismatch path must never inflate receive_capacity to 65535; advertised {advertised}"
        );

        // Verify advertised_edge itself was not inflated to 65535: a segment starting past
        // 256 B must trigger TcpOverWindow and a 512 B segment at RCV.NXT trims to <= 256 B.
        let ts_opts = Options {
            timestamps: Some((first.options.timestamps.unwrap().0.wrapping_add(1), wire_ack.options.timestamps.unwrap().0)),
            ..Options::default()
        };
        let beyond_seg = encode_seg(
            ack[0].0.ip,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                first.header.sequence.wrapping_add(32 + 256),
                sa.header.sequence.wrapping_add(1),
                ACK | PSH,
                65535,
            ),
            ts_opts,
            b"past-256-edge",
        );
        let over_before = srv.drop_counts().get(DropReason::TcpInvalidSequence);
        srv.input(50, ack[0].0.ip, &beyond_seg).unwrap();
        assert!(
            srv.drop_counts().get(DropReason::TcpInvalidSequence) > over_before,
            "advertised_edge must stay <= 256 B rather than being inflated to 65535 B"
        );
        let straddle_seg = encode_seg(
            ack[0].0.ip,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                first.header.sequence.wrapping_add(32),
                sa.header.sequence.wrapping_add(1),
                ACK | PSH,
                65535,
            ),
            ts_opts,
            &[0x66u8; 512],
        );
        srv.input(55, ack[0].0.ip, &straddle_seg).unwrap();
        let accepted_c = read_all(&mut srv, sid);
        assert!(
            accepted_c.len() <= 256,
            "straddling 512 B segment must be trimmed to <= 256 B, accepted {}",
            accepted_c.len()
        );
    }
}

#[test]
fn overflow_cookie_supersede_succeeds_when_connection_table_is_full() {
    // 1) Unmanaged with max_connections = 1: single SYN-RCVD fills the entire connection table;
    //    valid matching-ISN cookie ACK must supersede it without failing TcpConnectionLimit.
    {
        let client_addr = addr4(1, 49301);
        let filler_addr = addr4(1, 49399);
        let server_addr = addr4(2, 8080);

        let mut scfg = cookie_cfg(SynCookies::Overflow, true, false, true);
        scfg.max_connections = 1;
        let mut srv = make_endpoint(scfg, 132, 1_000_000);
        let listener = srv.listen(server_addr, 0).unwrap();

        // Fill slot 0 (table 1/1 full and SYN queue full).
        let filler_ip = IpMetadata { source: filler_addr.ip(), destination: server_addr.ip() };
        let filler_syn = encode_seg(
            filler_ip,
            seg_hdr(filler_addr.port(), server_addr.port(), 9_000, 0, SYN, 65535),
            Options { mss: Some(1460), ..Options::default() },
            &[],
        );
        srv.input(1_000_000, filler_ip, &filler_syn).unwrap();
        let _ = drain_endpoint(&mut srv, 1_000_000);

        // Client sends SYN1 while SYN queue is full -> receives stateless cookie SYN-ACK1.
        let mut cli = make_endpoint(client_cfg(true, false, false, true), 133, 1_000_000);
        let cid = cli.connect(1_000_000, client_addr, server_addr).unwrap();
        let syn1 = drain_endpoint(&mut cli, 1_000_000);
        srv.input(1_001_000, syn1[0].0.ip, &syn1[0].1).unwrap();
        let synack1 = drain_endpoint(&mut srv, 1_001_000);
        assert_eq!(synack1.len(), 1);
        assert!(synack1[0].0.connection.is_none());
        let cookie_isn = wire::parse(synack1[0].0.ip, &synack1[0].1).unwrap().header.sequence;

        // Filler resets -> frees slot 0.
        let filler_rst = encode_seg(
            filler_ip,
            seg_hdr(filler_addr.port(), server_addr.port(), 9_001, 0, RST, 0),
            Options::default(),
            &[],
        );
        srv.input(1_002_000, filler_ip, &filler_rst).unwrap();
        let _ = drain_endpoint(&mut srv, 1_002_000);

        // Client's retried SYN1 (same ISN) allocates stateful SYN-RCVD in slot 0 -> table 1/1 FULL!
        srv.input(1_003_000, syn1[0].0.ip, &syn1[0].1).unwrap();
        let synack2 = drain_endpoint(&mut srv, 1_003_000);
        let stateful_id = synack2[0].0.connection.expect("SYN2 fills sole connection slot");
        assert_eq!(srv.state(stateful_id), Ok(State::SynReceived));

        // Delayed matching-ISN cookie ACK arrives while connection table is 1/1 full -> MUST supersede!
        cli.input(1_004_000, synack1[0].0.ip, &synack1[0].1).unwrap();
        cli.write(cid, b"full-table-supersede").unwrap();
        let ack1 = drain_endpoint(&mut cli, 1_004_000);
        for (tx, b) in &ack1 {
            assert_eq!(srv.input(1_005_000, tx.ip, b).unwrap(), InputDisposition::Processed);
        }
        assert_eq!(srv.drop_counts().get(DropReason::TcpConnectionLimit), 0);
        assert!(!srv.connection_exists(stateful_id));
        let sid = srv.accept(listener).expect("cookie supersede must work with max_connections=1");
        assert_ne!(sid, stateful_id);
        assert_eq!(srv.state(sid), Ok(State::Established));
        assert_eq!(read_all(&mut srv, sid), b"full-table-supersede");

        srv.write(sid, b"full-table-reply").unwrap();
        let reply = drain_endpoint(&mut srv, 1_006_000);
        let dp = reply
            .iter()
            .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
            .expect("server reply");
        assert_eq!(wire::parse(dp.0.ip, &dp.1).unwrap().header.sequence, cookie_isn.wrapping_add(1));
        for (tx, b) in &reply {
            cli.input(1_007_000, tx.ip, b).unwrap();
        }
        assert_eq!(read_all(&mut cli, cid), b"full-table-reply");
    }

    // 2) Managed with max_connections = 1: prepare failure keeps old SYN-RCVD intact;
    //    subsequent retry supersedes and commits cleanly on the full table.
    {
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 49350);
        let filler_addr = SocketAddr::new(IpAddr::V4(client_ip), 49351);
        let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

        let mut provider = CountingProvider {
            inner: SimpleProvider::new(1, server_ip),
            prepares: 0,
            commits: 0,
            cancels: 0,
            fail_prepare: false,
            last_dscp: None,
            receive_cap_override: None,
        };
        let mut scfg = cookie_cfg(SynCookies::Overflow, true, false, true);
        scfg.max_connections = 1;
        let mut srv = make_endpoint(scfg, 134, 0);
        srv.enable_managed_paths(provider.inner.service.context()).unwrap();
        srv.enable_output_reservations().unwrap();
        let listener = srv.listen(server_addr, 0).unwrap();

        let poll_res = |srv: &mut Endpoint, provider: &mut CountingProvider, now: u64| -> Vec<(crate::Transmit, Vec<u8>)> {
            let mut out = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let (polled, att) = srv.poll_reserved_transmit_with_path_provider(now, &mut buf, 32, provider).unwrap();
                let Some(pkt) = polled.packet else { break };
                out.push((pkt, buf[..pkt.len].to_vec()));
                srv.accept_transmit(now, att.unwrap()).unwrap();
            }
            out
        };

        let ip_c2s = IpMetadata { source: IpAddr::V4(client_ip), destination: IpAddr::V4(server_ip) };
        let filler_syn = encode_seg(
            ip_c2s,
            seg_hdr(filler_addr.port(), server_addr.port(), 1_000, 0, SYN, 65535),
            Options { mss: Some(1460), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            10, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &filler_syn,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 10);

        let mut cli = make_endpoint(client_cfg(true, false, false, true), 135, 0);
        let cid = cli.connect(20, client_addr, server_addr).unwrap();
        let syn1 = drain_endpoint(&mut cli, 20);
        srv.input_with_path_provider(
            30, provider.inner.link, syn1[0].0.ip, 0, Ipv4Options::default(), &syn1[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let synack1 = poll_res(&mut srv, &mut provider, 30);
        assert!(synack1[0].0.connection.is_none());

        let filler_rst = encode_seg(
            ip_c2s,
            seg_hdr(filler_addr.port(), server_addr.port(), 1_001, 0, RST, 0),
            Options::default(),
            &[],
        );
        srv.input_with_path_provider(
            40, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &filler_rst,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let _ = poll_res(&mut srv, &mut provider, 40);

        // Retried SYN fills sole slot with stateful SYN-RCVD.
        srv.input_with_path_provider(
            50, provider.inner.link, syn1[0].0.ip, 0, Ipv4Options::default(), &syn1[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        ).unwrap();
        let synack2 = poll_res(&mut srv, &mut provider, 50);
        let stateful_id = synack2[0].0.connection.expect("stateful SYN-RCVD in sole slot");

        cli.input(60, synack1[0].0.ip, &synack1[0].1).unwrap();
        cli.write(cid, b"managed-full-table").unwrap();
        let ack1 = drain_endpoint(&mut cli, 60);

        // If PathFactory::prepare fails, the existing SYN-RCVD slot MUST stay untouched!
        provider.fail_prepare = true;
        let err = srv.input_with_path_provider(
            70, provider.inner.link, ack1[0].0.ip, 0, Ipv4Options::default(), &ack1[0].1,
            RxPacketMetadata::default(), 0, &mut provider,
        );
        assert!(matches!(err, Err(ManagedError::Provider(ntcp_path::Error::NoRoute))));
        assert!(srv.connection_exists(stateful_id));
        assert_eq!(srv.state(stateful_id), Ok(State::SynReceived));

        // Now prepare succeeds -> supersedes on full 1/1 table and commits cleanly!
        provider.fail_prepare = false;
        let commits_before = provider.commits;
        for (tx, b) in &ack1 {
            assert_eq!(
                srv.input_with_path_provider(
                    80, provider.inner.link, tx.ip, 0, Ipv4Options::default(), b,
                    RxPacketMetadata::default(), 0, &mut provider,
                ).unwrap(),
                InputDisposition::Processed
            );
        }
        assert_eq!(provider.commits, commits_before + 1);
        assert!(!srv.connection_exists(stateful_id));
        let sid = srv.accept(listener).unwrap();
        assert_eq!(srv.state(sid), Ok(State::Established));
        assert!(srv.managed_path(sid).is_ok());
        assert_eq!(read_all(&mut srv, sid), b"managed-full-table");
    }
}

struct NoneCapProvider {
    inner: SimpleProvider,
    prepares: usize,
}

impl PathProvider for NoneCapProvider {
    type Error = ntcp_path::Error;

    fn prepare(&mut self, request: PathFactoryRequest) -> Result<PreparedFactory, Self::Error> {
        self.prepares += 1;
        self.inner.prepare(request)
    }

    fn commit(&mut self, prepared: crate::PreparedPath, owner: ConnectionId) {
        self.inner.commit(prepared, owner);
    }

    fn cancel(&mut self, prepared: crate::PreparedPath) {
        self.inner.cancel(prepared);
    }

    // Intentionally inherit default `receive_capability() -> None`.
}

#[test]
fn managed_cookie_requires_receive_capability_and_respects_sub_576_mtu() {
    // 1) When `provider.receive_capability(ipv6)` is `None` (no capability stated for the family),
    //    stateless managed cookies MUST NOT guess 536/1220 or fall back to unmanaged config MSS,
    //    and MUST NOT call `prepare()`. They refuse cleanly (drop + listen_drops + IpOutnoroutes).
    for &ipv6 in &[false, true] {
        let modes: &[SynCookies] = if ipv6 {
            &[SynCookies::Always]
        } else {
            &[SynCookies::Always, SynCookies::Overflow]
        };
        for &mode in modes {
            let server_v4 = Ipv4Addr::new(10, 0, 0, 2);
            let (client_addr, filler_addr, server_addr) = if ipv6 {
                (addr6(1, 49401), addr6(1, 49402), addr6(2, 8080))
            } else {
                (
                    addr4(1, 49401),
                    addr4(1, 49402),
                    SocketAddr::new(IpAddr::V4(server_v4), 8080),
                )
            };

            let mut provider = NoneCapProvider {
                inner: SimpleProvider::new(1, server_v4),
                prepares: 0,
            };
            let mut scfg = cookie_cfg(mode, true, false, true);
            scfg.connection.mss = if ipv6 { 65515 } else { 65495 };
            scfg.connection.send_ip_payload_limit = if ipv6 { 65535 } else { 65515 };
            scfg.connection.receive_ip_payload_limit = if ipv6 { 65535 } else { 65515 };
            let mut srv = make_endpoint(scfg, 140, 0);
            srv.enable_managed_paths(provider.inner.service.context()).unwrap();
            srv.enable_output_reservations().unwrap();
            let _listener = srv.listen(server_addr, 0).unwrap();

            let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
            if mode == SynCookies::Overflow {
                // Under Overflow while SYN queue is non-full, normal stateful SYN uses `prepare()`.
                let filler_syn = encode_seg(
                    ip_c2s,
                    seg_hdr(filler_addr.port(), server_addr.port(), 1000, 0, SYN, 65535),
                    Options { mss: Some(1460), ..Options::default() },
                    &[],
                );
                assert_eq!(
                    srv.input_with_path_provider(
                        5,
                        provider.inner.link,
                        ip_c2s,
                        0,
                        Ipv4Options::default(),
                        &filler_syn,
                        RxPacketMetadata::default(),
                        0,
                        &mut provider,
                    )
                    .unwrap(),
                    InputDisposition::Processed
                );
                assert_eq!(provider.prepares, 1);
                let mut out = [0u8; 2048];
                let (polled, att) = srv
                    .poll_reserved_transmit_with_path_provider(5, &mut out, 32, &mut provider)
                    .unwrap();
                assert!(polled.packet.unwrap().connection.is_some());
                srv.accept_transmit(5, att.unwrap()).unwrap();
            }

            let prepares_before = provider.prepares;
            let drops_before = srv.listen_drops();
            let noroutes_before = srv.drop_counts().get(DropReason::IpOutnoroutes);
            let syn = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), 2000, 0, SYN, 65535),
                Options { mss: Some(1460), ..Options::default() },
                &[],
            );
            assert_eq!(
                srv.input_with_path_provider(
                    10,
                    provider.inner.link,
                    ip_c2s,
                    0,
                    Ipv4Options::default(),
                    &syn,
                    RxPacketMetadata::default(),
                    0,
                    &mut provider,
                )
                .unwrap(),
                InputDisposition::Dropped
            );
            assert_eq!(
                provider.prepares, prepares_before,
                "stateless cookie refusal must not invoke prepare() (ipv6={ipv6}, mode={mode:?})"
            );
            assert_eq!(srv.listen_drops(), drops_before + 1);
            assert_eq!(srv.drop_counts().get(DropReason::IpOutnoroutes), noroutes_before + 1);

            let mut out = [0u8; 2048];
            let (polled, _) = srv
                .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider)
                .unwrap();
            assert!(
                polled.packet.is_none(),
                "must not emit stateless SYN-ACK when managed receive_capability is None"
            );
        }
    }

    // 2) Legitimate sub-576 IPv4 (256 B -> capability MSS 216) and sub-1280 IPv6 (600 B -> capability MSS 540)
    //    managed receive capabilities quantize down to authenticated receive-MSS table entries (1 / 536)
    //    BEFORE writing the wire SYN-ACK MSS option, never inflating to 536 / 1220 / 65495 and keeping
    //    wire SYN-ACK MSS == reconstructed child `advertised_mss` / `received_mss`.
    for &(ipv6, ip_packet, cap_mss, expected_mss) in &[
        (false, 256u32, 216u16, 1u16),
        (true, 600u32, 540u16, 536u16),
    ] {
        let server_v4 = Ipv4Addr::new(10, 0, 0, 2);
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 49410), addr6(2, 8080))
        } else {
            (addr4(1, 49410), SocketAddr::new(IpAddr::V4(server_v4), 8080))
        };
        let inner = SimpleProvider::new(1, server_v4);
        let ctx = inner.service.context();
        let small_cap = crate::ReceiveIpCapability::new(ctx, ipv6, ip_packet).unwrap();
        assert_eq!(small_cap.mss(), cap_mss);
        assert!(expected_mss <= cap_mss);
        let mut provider = CountingProvider {
            inner,
            prepares: 0,
            commits: 0,
            cancels: 0,
            fail_prepare: false,
            last_dscp: None,
            receive_cap_override: Some(small_cap),
        };
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
        scfg.connection.mss = if ipv6 { 65515 } else { 65495 };
        scfg.connection.send_ip_payload_limit = if ipv6 { 65535 } else { 65515 };
        scfg.connection.receive_ip_payload_limit = if ipv6 { 65535 } else { 65515 };
        let mut srv = make_endpoint(scfg, 141, 0);
        srv.enable_managed_paths(ctx).unwrap();
        srv.enable_output_reservations().unwrap();
        let listener = srv.listen(server_addr, 4).unwrap();

        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
        let syn = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 3000, 0, SYN, 65535),
            Options { mss: Some(1460), timestamps: Some((100, 0)), ..Options::default() },
            &[],
        );
        assert_eq!(
            srv.input_with_path_provider(
                10,
                provider.inner.link,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &syn,
                RxPacketMetadata::default(),
                0,
                &mut provider,
            )
            .unwrap(),
            InputDisposition::Processed
        );
        assert_eq!(provider.prepares, 0);
        let mut out = [0u8; 2048];
        let (polled, att) = srv
            .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider)
            .unwrap();
        let sa_tx = polled.packet.expect("stateless SYN-ACK");
        assert!(sa_tx.connection.is_none());
        let sa = wire::parse(sa_tx.ip, &out[..sa_tx.len]).unwrap();
        assert_eq!(sa.options.mss, Some(expected_mss));
        srv.accept_transmit(10, att.unwrap()).unwrap();

        if !ipv6 {
            let ack = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    3001,
                    sa.header.sequence.wrapping_add(1),
                    ACK,
                    65535,
                ),
                Options {
                    timestamps: Some((105, sa.options.timestamps.unwrap().0)),
                    ..Options::default()
                },
                &[],
            );
            assert_eq!(
                srv.input_with_path_provider(
                    20,
                    provider.inner.link,
                    ip_c2s,
                    0,
                    Ipv4Options::default(),
                    &ack,
                    RxPacketMetadata::default(),
                    0,
                    &mut provider,
                )
                .unwrap(),
                InputDisposition::Processed
            );
            let sid = srv.accept(listener).unwrap();
            assert_eq!(srv.state(sid), Ok(State::Established));
            assert_eq!(srv.transport_info(sid).unwrap().received_mss, u32::from(expected_mss));
        }
    }
}

#[test]
fn cross_worker_shared_cookie_time_enables_overflow_supersede_and_enforces_expiry() {
    use alloc::sync::Arc;
    use core::sync::atomic::AtomicU64;

    let server_addr = addr4(2, 8080);
    let client_addr = addr4(1, 49501);
    let filler_addr = addr4(1, 49599);

    let mut srv_a = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 150, 1_000_000);
    let mut srv_b = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 151, 1_000_000);
    let shared_keys = srv_a.syn_cookie_keys();
    srv_b.set_syn_cookie_keys(shared_keys);

    let shared_cookie_time = Arc::new(AtomicU64::new(0));
    let shared_epoch = 77u64;

    // Worker A listens first (backlog=0 -> 1 SYN-RCVD fills SYN queue).
    let la = srv_a.listen(server_addr, 0).unwrap();
    srv_a.set_listener_cookie_epoch(la, shared_epoch).unwrap();
    srv_a.set_listener_shared_cookie_time(la, shared_cookie_time.clone()).unwrap();

    // Fill Worker A's SYN queue so the next SYN overflows to a stateless cookie.
    let filler_ip = IpMetadata { source: filler_addr.ip(), destination: server_addr.ip() };
    let filler_syn = encode_seg(
        filler_ip,
        seg_hdr(filler_addr.port(), server_addr.port(), 9_000, 0, SYN, 65535),
        Options { mss: Some(1460), ..Options::default() },
        &[],
    );
    srv_a.input(1_000_000, filler_ip, &filler_syn).unwrap();
    let _ = drain_endpoint(&mut srv_a, 1_000_000);
    assert!(srv_a.listener_syn_queue_full(la).unwrap());

    // Client sends SYN1 -> Worker A issues stateless cookie SYN-ACK1 and updates shared timestamp.
    let mut cli = make_endpoint(client_cfg(true, false, false, true), 152, 1_000_000);
    let cid = cli.connect(1_000_000, client_addr, server_addr).unwrap();
    let syn1 = drain_endpoint(&mut cli, 1_000_000);
    srv_a.input(1_001_000, syn1[0].0.ip, &syn1[0].1).unwrap();
    let synack1 = drain_endpoint(&mut srv_a, 1_001_000);
    assert_eq!(synack1.len(), 1);
    assert!(synack1[0].0.connection.is_none());
    let cookie_isn = wire::parse(synack1[0].0.ip, &synack1[0].1).unwrap().header.sequence;

    // Worker B joins the listener group LATER (never issued a cookie locally!).
    let lb = srv_b.listen(server_addr, 4).unwrap();
    srv_b.set_listener_cookie_epoch(lb, shared_epoch).unwrap();
    srv_b.set_listener_shared_cookie_time(lb, shared_cookie_time.clone()).unwrap();

    // Client's retried SYN (same ISN) arrives at Worker B -> creates stateful SYN_RCVD!
    srv_b.input(1_002_000, syn1[0].0.ip, &syn1[0].1).unwrap();
    let synack_b = drain_endpoint(&mut srv_b, 1_002_000);
    assert_eq!(synack_b.len(), 1);
    let stateful_b = synack_b[0].0.connection.expect("Worker B allocates stateful SYN_RCVD");
    assert_eq!(srv_b.state(stateful_b), Ok(State::SynReceived));

    // Client's delayed 3rd-leg cookie ACK (for Worker A's SYN-ACK1) arrives at Worker B -> MUST supersede!
    cli.input(1_003_000, synack1[0].0.ip, &synack1[0].1).unwrap();
    cli.write(cid, b"cross-worker-supersede").unwrap();
    let ack1 = drain_endpoint(&mut cli, 1_003_000);
    for (tx, b) in &ack1 {
        assert_eq!(srv_b.input(1_004_000, tx.ip, b).unwrap(), InputDisposition::Processed);
    }
    assert!(!srv_b.connection_exists(stateful_b), "superseded SYN_RCVD on Worker B must be reclaimed");
    let sid = srv_b.accept(lb).expect("Worker B must supersede using shared cookie timestamp");
    assert_eq!(srv_b.state(sid), Ok(State::Established));
    assert_eq!(read_all(&mut srv_b, sid), b"cross-worker-supersede");

    srv_b.write(sid, b"worker-b-reply").unwrap();
    let reply = drain_endpoint(&mut srv_b, 1_005_000);
    let dp = reply
        .iter()
        .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
        .expect("Worker B data reply");
    assert_eq!(wire::parse(dp.0.ip, &dp.1).unwrap().header.sequence, cookie_isn.wrapping_add(1));
    for (tx, b) in &reply {
        cli.input(1_006_000, tx.ip, b).unwrap();
    }
    assert_eq!(read_all(&mut cli, cid), b"worker-b-reply");

    // Security boundary: Worker C sharing keys & epoch with a FRESH (unissued) shared timestamp
    // MUST NOT allow cookie supersede of its SYN_RCVD slot!
    let mut srv_c = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 153, 1_000_000);
    srv_c.set_syn_cookie_keys(shared_keys);
    let lc = srv_c.listen(server_addr, 4).unwrap();
    srv_c.set_listener_cookie_epoch(lc, shared_epoch).unwrap();
    srv_c.set_listener_shared_cookie_time(lc, Arc::new(AtomicU64::new(0))).unwrap();

    srv_c.input(1_002_000, syn1[0].0.ip, &syn1[0].1).unwrap();
    let synack_c = drain_endpoint(&mut srv_c, 1_002_000);
    let stateful_c = synack_c[0].0.connection.unwrap();
    for (tx, b) in &ack1 {
        srv_c.input(1_004_000, tx.ip, b).unwrap();
    }
    assert!(
        srv_c.connection_exists(stateful_c) && srv_c.state(stateful_c) == Ok(State::SynReceived),
        "worker without recent cookie issuance must reject supersede"
    );
    assert_eq!(srv_c.accept(lc), Err(Error::WouldBlock.into()));

    // Expiry boundary: after >= 120s without a new cookie, Worker B must NOT supersede either!
    let late = 1_001_000 + 120_000_000;
    let mut srv_d = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 154, late);
    srv_d.set_syn_cookie_keys(shared_keys);
    let ld = srv_d.listen(server_addr, 4).unwrap();
    srv_d.set_listener_cookie_epoch(ld, shared_epoch).unwrap();
    srv_d.set_listener_shared_cookie_time(ld, shared_cookie_time).unwrap();
    srv_d.input(late, syn1[0].0.ip, &syn1[0].1).unwrap();
    let synack_d = drain_endpoint(&mut srv_d, late);
    let stateful_d = synack_d[0].0.connection.unwrap();
    for (tx, b) in &ack1 {
        srv_d.input(late + 1_000, tx.ip, b).unwrap();
    }
    assert_eq!(srv_d.state(stateful_d), Ok(State::SynReceived));
    assert_eq!(srv_d.accept(ld), Err(Error::WouldBlock.into()));
}

#[test]
fn cross_worker_mismatched_timestamps_wscale_sack_ecn_and_tsecr_tamper_rejected() {
    let server_addr = addr4(2, 8080);

    // --- Subcase A: Worker A (TS=true, SACK=true, ECN=true, rcv_wscale=5) ->
    //                Worker B (TS=false, SACK=false, ECN=false, rcv_wscale=0) ---
    {
        let client_addr = addr4(1, 49601);
        let mut cfg_a = cookie_cfg(SynCookies::Always, true, true, true);
        cfg_a.connection.receive_capacity = 65_536;
        cfg_a.connection.receive_capacity_max = 1usize << 20; // ws=5
        let mut cfg_b = cookie_cfg(SynCookies::Always, false, false, false);
        cfg_b.connection.receive_capacity = 32_768;
        cfg_b.connection.receive_capacity_max = 32_768; // ws=0

        let mut srv_a = make_endpoint(cfg_a, 160, 10_000);
        let mut srv_b = make_endpoint(cfg_b, 161, 10_000);
        let keys = srv_a.syn_cookie_keys();
        srv_b.set_syn_cookie_keys(keys);
        let la = srv_a.listen(server_addr, 4).unwrap();
        let lb = srv_b.listen(server_addr, 4).unwrap();
        srv_a.set_listener_cookie_epoch(la, 99).unwrap();
        srv_b.set_listener_cookie_epoch(lb, 99).unwrap();

        let mut cli = make_endpoint(client_cfg(true, true, false, true), 162, 10_000);
        let cid = cli.connect(10_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 10_000);
        let syn_seg = wire::parse(syn[0].0.ip, &syn[0].1).unwrap();
        let cli_ws = syn_seg.options.window_scale.unwrap();
        assert!(cli_ws > 0);

        srv_a.input(11_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv_a, 11_000);
        assert_eq!(synack.len(), 1);
        let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
        assert_eq!(sa.options.window_scale, Some(5));
        assert!(sa.options.timestamps.is_some());
        assert!(sa.options.sack_permitted);
        assert_eq!(sa.header.flags & ECE, ECE);

        // Client receives A's SYN-ACK and sends 3rd-leg ACK + payload to Worker B!
        cli.input(12_000, synack[0].0.ip, &synack[0].1).unwrap();
        cli.write(cid, b"mismatch-ts-on-to-off").unwrap();
        let ack_pkts = drain_endpoint(&mut cli, 12_000);
        let first_ack = wire::parse(ack_pkts[0].0.ip, &ack_pkts[0].1).unwrap();
        for (tx, b) in &ack_pkts {
            assert_eq!(srv_b.input(13_000, tx.ip, b).unwrap(), InputDisposition::Processed);
        }
        let sid = srv_b.accept(lb).expect("Worker B must accept cookie from Worker A");
        assert_eq!(srv_b.state(sid), Ok(State::Established));
        assert_eq!(read_all(&mut srv_b, sid), b"mismatch-ts-on-to-off");
        assert_eq!(
            srv_b.transport_info(sid).unwrap().receive_window_scale,
            5,
            "Worker B must preserve Worker A's negotiated rcv_wscale=5"
        );

        // Worker B sends reply -> MUST carry TSopt (PAWS-safe), ECT(0), and be accepted by client!
        srv_b.write(sid, b"reply-with-ts-ecn-ws").unwrap();
        let srv_pkts = drain_endpoint(&mut srv_b, 15_000);
        let data_pkt = srv_pkts
            .iter()
            .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
            .expect("Worker B data segment");
        let parsed_data = wire::parse(data_pkt.0.ip, &data_pkt.1).unwrap();
        let (srv_tsval, _) = parsed_data.options.timestamps.expect("Worker B must preserve TSopt");
        assert!(Seq(srv_tsval).at_or_after(Seq(sa.options.timestamps.unwrap().0)));
        assert_eq!(data_pkt.0.ecn, 2, "Worker B must preserve Classic ECN ECT(0)");
        for (tx, b) in &srv_pkts {
            cli.input(16_000, tx.ip, b).unwrap();
        }
        assert_eq!(cli.drop_counts().get(DropReason::TcpRfc7323Paws), 0);
        assert_eq!(read_all(&mut cli, cid), b"reply-with-ts-ecn-ws");

        // Verify SACK survived on Worker B by injecting an out-of-order segment.
        let ooo_seq = first_ack.header.sequence.wrapping_add(first_ack.payload.len() as u32 + 100);
        let ooo = encode_seg(
            ack_pkts[0].0.ip,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                ooo_seq,
                sa.header.sequence.wrapping_add(1 + b"reply-with-ts-ecn-ws".len() as u32),
                ACK,
                1024,
            ),
            Options {
                timestamps: Some((first_ack.options.timestamps.unwrap().0.wrapping_add(10), srv_tsval)),
                ..Options::default()
            },
            b"ooo-check",
        );
        srv_b.input(17_000, ack_pkts[0].0.ip, &ooo).unwrap();
        let ooo_acks = drain_endpoint(&mut srv_b, 17_000);
        assert!(!ooo_acks.is_empty());
        let ooo_ack_seg = wire::parse(ooo_acks[0].0.ip, &ooo_acks[0].1).unwrap();
        assert!(ooo_ack_seg.options.sack_blocks[0].is_some(), "Worker B must preserve SACK");
        assert!(ooo_ack_seg.options.timestamps.is_some());
    }

    // --- Subcase B: Worker A (TS=false, SACK=false, ECN=false, rcv_wscale=0) ->
    //                Worker B (TS=true, SACK=true, ECN=true, rcv_wscale=5) ---
    {
        let client_addr = addr4(1, 49602);
        let mut cfg_a = cookie_cfg(SynCookies::Always, false, false, false);
        cfg_a.connection.receive_capacity = 32_768;
        cfg_a.connection.receive_capacity_max = 32_768;
        let mut cfg_b = cookie_cfg(SynCookies::Always, true, true, true);
        cfg_b.connection.receive_capacity = 65_536;
        cfg_b.connection.receive_capacity_max = 1usize << 20;

        let mut srv_a = make_endpoint(cfg_a, 163, 10_000);
        let mut srv_b = make_endpoint(cfg_b, 164, 10_000);
        let keys = srv_a.syn_cookie_keys();
        srv_b.set_syn_cookie_keys(keys);
        let la = srv_a.listen(server_addr, 4).unwrap();
        let lb = srv_b.listen(server_addr, 4).unwrap();
        srv_a.set_listener_cookie_epoch(la, 101).unwrap();
        srv_b.set_listener_cookie_epoch(lb, 101).unwrap();

        let mut cli = make_endpoint(client_cfg(true, true, false, true), 165, 10_000);
        let cid = cli.connect(10_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 10_000);
        srv_a.input(11_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv_a, 11_000);
        let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
        assert_eq!(sa.options.timestamps, None);
        assert_eq!(sa.options.window_scale, None);

        // Forged TSopt attached to a no-TS cookie ACK MUST be rejected with RST!
        let forged_ts_ack = encode_seg(
            syn[0].0.ip,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                wire::parse(syn[0].0.ip, &syn[0].1).unwrap().header.sequence.wrapping_add(1),
                sa.header.sequence.wrapping_add(1),
                ACK,
                65535,
            ),
            Options { timestamps: Some((999, 0x0177)), ..Options::default() },
            &[],
        );
        srv_b.input(12_000, syn[0].0.ip, &forged_ts_ack).unwrap();
        let rst = drain_endpoint(&mut srv_b, 12_000);
        assert_eq!(rst.len(), 1);
        assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);
        assert_eq!(srv_b.accept(lb), Err(Error::WouldBlock.into()));

        // Genuine no-TS 3rd-leg ACK succeeds on Worker B without enabling TS/WS/SACK/ECN!
        cli.input(12_000, synack[0].0.ip, &synack[0].1).unwrap();
        cli.write(cid, b"no-ts-to-ts-worker").unwrap();
        let ack_pkts = drain_endpoint(&mut cli, 12_000);
        for (tx, b) in &ack_pkts {
            assert_eq!(srv_b.input(13_000, tx.ip, b).unwrap(), InputDisposition::Processed);
        }
        let sid = srv_b.accept(lb).unwrap();
        assert_eq!(read_all(&mut srv_b, sid), b"no-ts-to-ts-worker");
        assert_eq!(srv_b.transport_info(sid).unwrap().receive_window_scale, 0);
        srv_b.write(sid, b"plain-reply").unwrap();
        let srv_pkts = drain_endpoint(&mut srv_b, 14_000);
        let dp = srv_pkts
            .iter()
            .find(|(tx, b)| !wire::parse(tx.ip, b).unwrap().payload.is_empty())
            .unwrap();
        assert_eq!(dp.0.ecn, 0);
        assert_eq!(wire::parse(dp.0.ip, &dp.1).unwrap().options.timestamps, None);
        for (tx, b) in &srv_pkts {
            cli.input(15_000, tx.ip, b).unwrap();
        }
        assert_eq!(read_all(&mut cli, cid), b"plain-reply");
    }

    // --- Subcase C: Tampering with TSecr option bits or stripping TSopt is rejected with RST ---
    {
        let client_addr = addr4(1, 49603);
        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, true, true), 166, 10_000);
        let listener = srv.listen(server_addr, 4).unwrap();
        let syn = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 50_000, 0, SYN, 65535),
            Options {
                mss: Some(1460),
                timestamps: Some((700, 0)),
                window_scale: Some(7),
                sack_permitted: true,
                ..Options::default()
            },
            &[],
        );
        srv.input(10_000, ip_c2s, &syn).unwrap();
        let synack = drain_endpoint(&mut srv, 10_000);
        let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
        let cookie_ts = sa.options.timestamps.unwrap().0;

        // 1) Stripped TSopt -> MAC fails -> RST!
        let stripped = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 50_001, sa.header.sequence.wrapping_add(1), ACK, 65535),
            Options::default(),
            &[],
        );
        srv.input(11_000, ip_c2s, &stripped).unwrap();
        let rst1 = drain_endpoint(&mut srv, 11_000);
        assert_eq!(rst1.len(), 1);
        assert_eq!(wire::parse(rst1[0].0.ip, &rst1[0].1).unwrap().header.flags & RST, RST);

        // 2) Flipped option bit in TSecr (e.g. wscale / SACK / ECN bit) -> MAC fails -> RST!
        for bit in [0u32, 4, 5, 6] {
            let tampered = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    50_001,
                    sa.header.sequence.wrapping_add(1),
                    ACK,
                    65535,
                ),
                Options { timestamps: Some((701, cookie_ts ^ (1 << bit))), ..Options::default() },
                &[],
            );
            srv.input(12_000, ip_c2s, &tampered).unwrap();
            let rst = drain_endpoint(&mut srv, 12_000);
            assert_eq!(rst.len(), 1, "tampered TSecr bit {bit} must emit RST");
            assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);
        }
        assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));
    }
}

#[test]
fn cookie_child_inherits_advertised_receive_mss() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);
    let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 49701);
    let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

    let mut provider = CountingProvider {
        inner: SimpleProvider::new(1, server_ip),
        prepares: 0,
        commits: 0,
        cancels: 0,
        fail_prepare: false,
        last_dscp: None,
        receive_cap_override: None,
    };
    let ctx = provider.inner.service.context();
    let mut scfg = cookie_cfg(SynCookies::Always, true, false, true);
    scfg.connection.mss = 1460;
    let mut srv = make_endpoint(scfg, 170, 0);
    srv.enable_managed_paths(ctx).unwrap();
    srv.enable_output_reservations().unwrap();
    let listener = srv.listen(server_addr, 4).unwrap();
    // Listener advertises a 536B receive MSS despite the 1460B provider/endpoint default.
    srv.set_listener_user_mss(listener, Some(536)).unwrap();

    let mut cli = make_endpoint(client_cfg(true, false, false, true), 171, 0);
    let _cid = cli.connect(0, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 0);
    assert_eq!(syn.len(), 1);

    assert_eq!(
        srv.input_with_path_provider(
            10,
            provider.inner.link,
            syn[0].0.ip,
            0,
            Ipv4Options::default(),
            &syn[0].1,
            RxPacketMetadata::default(),
            0,
            &mut provider,
        )
        .unwrap(),
        InputDisposition::Processed
    );
    let mut out = [0u8; 2048];
    let (polled, attempt) = srv
        .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider)
        .unwrap();
    let sa_tx = polled.packet.expect("stateless SYN-ACK");
    let sa_bytes = out[..sa_tx.len].to_vec();
    let sa = wire::parse(sa_tx.ip, &sa_bytes).unwrap();
    assert_eq!(sa.options.mss, Some(536));
    srv.accept_transmit(10, attempt.unwrap()).unwrap();

    cli.input(20, sa_tx.ip, &sa_bytes).unwrap();
    let ack3 = drain_endpoint(&mut cli, 20);
    assert!(!ack3.is_empty());
    for (tx, bytes) in &ack3 {
        srv.input_with_path_provider(
            30,
            provider.inner.link,
            tx.ip,
            0,
            Ipv4Options::default(),
            bytes,
            RxPacketMetadata::default(),
            0,
            &mut provider,
        )
        .unwrap();
    }
    let sid = srv.accept(listener).unwrap();
    let info = srv.transport_info(sid).unwrap();
    assert_eq!(
        info.advertised_mss, 536,
        "materialized cookie child must inherit advertised receive MSS 536 instead of 1460"
    );
    assert_eq!(info.received_mss, 536);
}

#[test]
fn ipv4_options_enabled_does_not_double_deduct_cookie_send_budget() {
    for &mode in &[SynCookies::Always, SynCookies::Overflow] {
        let server_addr = addr4(2, 8080);
        let client_addr = addr4(1, 49801);
        let mut scfg = cookie_cfg(mode, true, false, false);
        scfg.ipv4_options_enabled = true;
        scfg.connection.send_ip_payload_limit = 80;
        let mut srv = make_endpoint(scfg, 180, 1_000);
        // backlog = 0 -> 1 stateful SYN-RCVD fills the SYN queue under Overflow.
        let listener = srv.listen(server_addr, 0).unwrap();

        let mut ccfg = client_cfg(true, false, false, false);
        ccfg.connection.send_ip_payload_limit = 80;
        let mut cli = make_endpoint(ccfg, 181, 1_000);

        if mode == SynCookies::Overflow {
            let filler_addr = addr4(1, 49800);
            let filler_ip = IpMetadata { source: filler_addr.ip(), destination: server_addr.ip() };
            let filler_syn = encode_seg(
                filler_ip,
                seg_hdr(filler_addr.port(), server_addr.port(), 9000, 0, SYN, 65535),
                Options { mss: Some(1460), timestamps: Some((100, 0)), ..Options::default() },
                &[],
            );
            assert_eq!(srv.input(1_000, filler_ip, &filler_syn).unwrap(), InputDisposition::Processed);
            let filler_sa = drain_endpoint(&mut srv, 1_000);
            assert_eq!(filler_sa.len(), 1);
            assert!(filler_sa[0].0.connection.is_some(), "filler SYN occupies stateful SYN-RCVD slot");
        }

        let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 2_000);
        assert_eq!(syn.len(), 1);
        assert_eq!(srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap(), InputDisposition::Processed);
        let synack = drain_endpoint(&mut srv, 3_000);
        assert_eq!(synack.len(), 1, "mode={mode:?} must emit stateless cookie SYN-ACK");
        assert!(
            synack[0].0.connection.is_none(),
            "mode={mode:?} must use stateless SYN cookie path"
        );
        let sa = wire::parse(synack[0].0.ip, &synack[0].1).unwrap();
        assert_eq!(sa.header.flags & (SYN | ACK), SYN | ACK);
        assert!(sa.options.timestamps.is_some());

        cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
        assert_eq!(cli.state(cid), Ok(State::Established));
        let ack3 = drain_endpoint(&mut cli, 4_000);
        assert_eq!(ack3.len(), 1);
        assert_eq!(srv.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap(), InputDisposition::Processed);
        let after_ack = drain_endpoint(&mut srv, 5_000);
        assert!(
            after_ack
                .iter()
                .all(|(tx, b)| wire::parse(tx.ip, b).unwrap().header.flags & RST == 0),
            "mode={mode:?} must not RST valid cookie ACK with ipv4_options_enabled=true and send_ip_payload_limit=80"
        );

        let sid = srv.accept(listener).expect("mode must accept materialized cookie child");
        assert_eq!(srv.state(sid), Ok(State::Established));

        // Bidirectional data exchange (small segments respecting the 40-byte post-IPv4-options TCP budget).
        cli.write(cid, b"ipv4-opt-cookie-req").unwrap();
        exchange_endpoints(&mut cli, &mut srv, 6_000);
        assert_eq!(read_all(&mut srv, sid), b"ipv4-opt-cookie-req");

        srv.write(sid, b"ipv4-opt-cookie-resp").unwrap();
        exchange_endpoints(&mut srv, &mut cli, 7_000);
        assert_eq!(read_all(&mut cli, cid), b"ipv4-opt-cookie-resp");
        assert_eq!(cli.state(cid), Ok(State::Established));
        assert_eq!(srv.state(sid), Ok(State::Established));
    }

    // Cross-worker budget boundary with ipv4_options_enabled=true:
    // Issuer (TS=true, sack=false, limit=80 -> 40B post-options) mints a TS cookie;
    // verifier A (TS=false, sack=false, limit=76 -> 36B < 40B) rejects with RST;
    // verifier B (TS=false, sack=false, limit=80 -> 40B >= 40B) accepts cleanly.
    let server_addr = addr4(2, 8081);
    let client_addr = addr4(1, 49802);
    let mut issuer_cfg = cookie_cfg(SynCookies::Always, true, false, false);
    issuer_cfg.ipv4_options_enabled = true;
    issuer_cfg.connection.send_ip_payload_limit = 80;
    let mut issuer = make_endpoint(issuer_cfg, 182, 1_000);
    let l_issuer = issuer.listen(server_addr, 4).unwrap();
    issuer.set_listener_cookie_epoch(l_issuer, 77).unwrap();
    let shared_keys = issuer.syn_cookie_keys();

    let mut cli = make_endpoint(client_cfg(true, false, false, false), 183, 1_000);
    let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 2_000);
    issuer.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut issuer, 3_000);
    cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 4_000);

    // Verifier A: post-options budget = 76 - 40 = 36 < 40 (min for TS=true) -> must RST.
    let mut too_small_cfg = cookie_cfg(SynCookies::Always, false, false, false);
    too_small_cfg.ipv4_options_enabled = true;
    too_small_cfg.connection.send_ip_payload_limit = 76;
    let mut verifier_small = make_endpoint(too_small_cfg, 184, 1_000);
    verifier_small.set_syn_cookie_keys(shared_keys);
    let l_small = verifier_small.listen(server_addr, 4).unwrap();
    verifier_small.set_listener_cookie_epoch(l_small, 77).unwrap();
    verifier_small.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let rst = drain_endpoint(&mut verifier_small, 5_000);
    assert_eq!(rst.len(), 1);
    assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);
    assert_eq!(verifier_small.accept(l_small), Err(Error::WouldBlock.into()));

    // Verifier B: post-options budget = 80 - 40 = 40 >= 40 -> must accept and exchange data.
    let mut exact_cfg = cookie_cfg(SynCookies::Always, false, false, false);
    exact_cfg.ipv4_options_enabled = true;
    exact_cfg.connection.send_ip_payload_limit = 80;
    let mut verifier_ok = make_endpoint(exact_cfg, 185, 1_000);
    verifier_ok.set_syn_cookie_keys(shared_keys);
    let l_ok = verifier_ok.listen(server_addr, 4).unwrap();
    verifier_ok.set_listener_cookie_epoch(l_ok, 77).unwrap();
    verifier_ok.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let sid = verifier_ok.accept(l_ok).expect("exact 80-byte IPv4-options budget must accept TS cookie");
    verifier_ok.write(sid, b"ok").unwrap();
    exchange_endpoints(&mut verifier_ok, &mut cli, 6_000);
    assert_eq!(read_all(&mut cli, cid), b"ok");
}

#[test]
fn connection_owns_tuple_distinguishes_closed_in_accept_queue_from_live_mapping() {
    let client_addr = addr4(1, 51_500);
    let server_addr = addr4(2, 8080);
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, false, false, false), 190, 1_000);
    let listener = srv.listen(server_addr, 4).unwrap();
    let mut cli = make_endpoint(client_cfg(false, false, false, false), 191, 1_000);

    let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    exchange_endpoints(&mut cli, &mut srv, 3_000);
    let tuple = crate::Tuple { local: server_addr, remote: client_addr };
    let sid = srv.connection_id(tuple).expect("established child in accept queue");
    assert!(srv.connection_exists(sid));
    assert!(srv.connection_owns_tuple(sid));

    // Peer resets the child while it is still sitting unaccepted in the accept queue.
    cli.abort(cid).unwrap();
    let rst = drain_endpoint(&mut cli, 4_000);
    assert_eq!(rst.len(), 1);
    srv.input(4_000, rst[0].0.ip, &rst[0].1).unwrap();

    // Child still exists (sitting in accept queue) so `connection_exists` is true,
    // but its 4-tuple mapping was removed so `connection_owns_tuple` is false.
    assert!(srv.connection_exists(sid));
    assert!(!srv.connection_owns_tuple(sid));
    assert_eq!(srv.connection_id(tuple), None);

    let accepted = srv.accept(listener).unwrap();
    assert_eq!(accepted, sid);
    assert_eq!(srv.state(accepted), Ok(State::Closed));
    srv.release(accepted).unwrap();
    let _ = drain_endpoint(&mut srv, 5_000);
    assert!(!srv.connection_exists(accepted));
    assert!(!srv.connection_owns_tuple(accepted));
}

#[test]
fn duplicate_cookie_ack_after_rst_cannot_replay_into_second_accept() {
    let client_addr = addr4(1, 52_100);
    let server_addr = addr4(2, 8080);
    let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 192, 1_000);
    let listener = srv.listen(server_addr, 4).unwrap();
    let mut cli = make_endpoint(client_cfg(true, false, false, false), 193, 1_000);

    let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 2_000);
    srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut srv, 3_000);
    cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 4_000);
    assert_eq!(ack3.len(), 1);

    // 1) First cookie ACK establishes child in accept queue (unaccepted).
    srv.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let sid = srv.connection_id(crate::Tuple { local: server_addr, remote: client_addr }).unwrap();
    assert_eq!(srv.state(sid), Ok(State::Established));

    // 2) Client RST unmaps closed-in-accept-queue child.
    cli.abort(cid).unwrap();
    let rst = drain_endpoint(&mut cli, 6_000);
    srv.input(6_000, rst[0].0.ip, &rst[0].1).unwrap();
    assert_eq!(srv.state(sid), Ok(State::Closed));
    assert!(!srv.connection_owns_tuple(sid));

    // 3) Duplicate of the exact same cookie ACK arrives via fresh RX -> MUST NOT open a second child!
    srv.input(7_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let reply = drain_endpoint(&mut srv, 7_000);
    assert_eq!(reply.len(), 1);
    assert_eq!(wire::parse(reply[0].0.ip, &reply[0].1).unwrap().header.flags & RST, RST);

    // Accept queue contains ONLY the original Closed/Reset child.
    let first = srv.accept(listener).unwrap();
    assert_eq!(first, sid);
    assert_eq!(srv.state(first), Ok(State::Closed));
    assert_eq!(srv.close_reason(first), Ok(Some(crate::CloseReason::Reset)));
    assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));

    // 4) Even after releasing the first child, replaying the exact same cookie ACK still fails!
    srv.release(first).unwrap();
    let _ = drain_endpoint(&mut srv, 8_000);
    srv.input(9_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let reply2 = drain_endpoint(&mut srv, 9_000);
    assert_eq!(reply2.len(), 1);
    assert_eq!(wire::parse(reply2[0].0.ip, &reply2[0].1).unwrap().header.flags & RST, RST);
    assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));

    // 5) A brand-new reconnect on the same 4-tuple (new ISN) succeeds cleanly!
    cli.release(cid).unwrap();
    let cid2 = cli.connect(10_000, client_addr, server_addr).unwrap();
    exchange_endpoints(&mut cli, &mut srv, 11_000);
    let sid2 = srv.accept(listener).expect("legitimate reconnect must succeed");
    assert_eq!(srv.state(sid2), Ok(State::Established));
    assert_eq!(cli.state(cid2), Ok(State::Established));
}

#[test]
fn cross_worker_ts_cookie_respects_active_reservation_packet_bytes_cap() {
    let server_addr = addr4(2, 8082);
    let client_addr = addr4(1, 52_200);

    // Issuer has TS=true, SACK=false and mints a TS cookie SYN-ACK.
    let mut issuer_cfg = cookie_cfg(SynCookies::Always, true, false, false);
    issuer_cfg.connection.send_ip_payload_limit = 1480;
    let mut issuer = make_endpoint(issuer_cfg, 194, 1_000);
    let l_issuer = issuer.listen(server_addr, 4).unwrap();
    issuer.set_listener_cookie_epoch(l_issuer, 88).unwrap();
    let shared_keys = issuer.syn_cookie_keys();

    let mut cli = make_endpoint(client_cfg(true, false, false, false), 195, 1_000);
    let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 2_000);
    issuer.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut issuer, 3_000);
    cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 4_000);

    // Verifier A: TS=false, SACK=false, send_ip_payload_limit=1480, but active output
    // reservation packet_bytes cap is 28B (< 40B required for TS pure ACK) -> MUST reject with RST!
    let mut small_res_cfg = cookie_cfg(SynCookies::Always, false, false, false);
    small_res_cfg.connection.send_ip_payload_limit = 1480;
    let mut verifier_small = make_endpoint(small_res_cfg, 196, 1_000);
    verifier_small.set_syn_cookie_keys(shared_keys);
    verifier_small
        .enable_output_reservations_with_packet_bytes(2, 28, None)
        .unwrap();
    let l_small = verifier_small.listen(server_addr, 4).unwrap();
    verifier_small.set_listener_cookie_epoch(l_small, 88).unwrap();
    verifier_small.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let mut out = [0u8; 256];
    let (polled, attempt) = verifier_small.poll_reserved_transmit(5_000, &mut out, 8).unwrap();
    let rst_tx = polled.packet.expect("verifier with 28B reservation cap must emit RST");
    assert_eq!(wire::parse(rst_tx.ip, &out[..rst_tx.len]).unwrap().header.flags & RST, RST);
    assert!(verifier_small.accept_transmit(5_000, attempt.unwrap()).unwrap());
    assert_eq!(verifier_small.accept(l_small), Err(Error::WouldBlock.into()));

    // Verifier B: packet_bytes cap = 40B (exact minimum for TS=true, SACK=false) -> accepts cleanly!
    let mut ok_res_cfg = cookie_cfg(SynCookies::Always, false, false, false);
    ok_res_cfg.connection.send_ip_payload_limit = 1480;
    let mut verifier_ok = make_endpoint(ok_res_cfg, 197, 1_000);
    verifier_ok.set_syn_cookie_keys(shared_keys);
    verifier_ok
        .enable_output_reservations_with_packet_bytes(2, 40, None)
        .unwrap();
    let l_ok = verifier_ok.listen(server_addr, 4).unwrap();
    verifier_ok.set_listener_cookie_epoch(l_ok, 88).unwrap();
    verifier_ok.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let sid = verifier_ok.accept(l_ok).expect("40B reservation cap accepts TS cookie");
    verifier_ok.write(sid, b"ok").unwrap();
    let (polled_data, att_data) = verifier_ok.poll_reserved_transmit(6_000, &mut out, 8).unwrap();
    let data_tx = polled_data.packet.expect("TS segment fits in 40B reservation");
    assert!(wire::parse(data_tx.ip, &out[..data_tx.len]).unwrap().options.timestamps.is_some());
    assert!(verifier_ok.accept_transmit(6_000, att_data.unwrap()).unwrap());

    // Verifier C: opens TS cookie BEFORE enabling reservations -> enabling 28B cap must fail!
    let mut late_cfg = cookie_cfg(SynCookies::Always, false, false, false);
    late_cfg.connection.send_ip_payload_limit = 1480;
    let mut verifier_late = make_endpoint(late_cfg, 198, 1_000);
    verifier_late.set_syn_cookie_keys(shared_keys);
    let l_late = verifier_late.listen(server_addr, 4).unwrap();
    verifier_late.set_listener_cookie_epoch(l_late, 88).unwrap();
    verifier_late.input(5_000, ack3[0].0.ip, &ack3[0].1).unwrap();
    let _sid_late = verifier_late.accept(l_late).unwrap();
    assert_eq!(
        verifier_late.enable_output_reservations_with_packet_bytes(2, 28, None),
        Err(Error::InvalidArgument.into())
    );
    let _ = cid;
}

#[test]
fn cookie_child_preserves_advertised_rcv_mss_across_listener_user_mss_mutation() {
    let server_addr = addr4(2, 8083);

    // Subcase 1: SYN-ACK issued with user_mss=Some(536), then listener mutated to None (1460) before ACK.
    {
        let client_addr = addr4(1, 52_301);
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, false);
        scfg.connection.mss = 1460;
        let mut srv = make_endpoint(scfg, 199, 1_000);
        let listener = srv.listen(server_addr, 4).unwrap();
        srv.set_listener_user_mss(listener, Some(536)).unwrap();

        let mut cli = make_endpoint(client_cfg(true, false, false, false), 200, 1_000);
        let _cid = cli.connect(2_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 2_000);
        srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 3_000);
        assert_eq!(wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss, Some(536));

        // Mutate listener MSS upward AFTER SYN-ACK was already sent!
        srv.set_listener_user_mss(listener, None).unwrap();

        cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
        let ack3 = drain_endpoint(&mut cli, 4_000);
        for (tx, b) in &ack3 {
            srv.input(5_000, tx.ip, b).unwrap();
        }
        let sid = srv.accept(listener).expect("cookie ACK must still validate after listener MSS raise");
        let info = srv.transport_info(sid).unwrap();
        assert_eq!(
            (info.advertised_mss, info.received_mss),
            (536, 536),
            "cookie child must preserve the 536B MSS advertised on SYN-ACK, not mutated 1460B"
        );
    }

    // Subcase 2: SYN-ACK issued with user_mss=None (1460), then listener mutated to Some(536) before ACK.
    {
        let client_addr = addr4(1, 52_302);
        let mut scfg = cookie_cfg(SynCookies::Always, true, false, false);
        scfg.connection.mss = 1460;
        let mut srv = make_endpoint(scfg, 201, 1_000);
        let listener = srv.listen(server_addr, 4).unwrap();

        let mut cli = make_endpoint(client_cfg(true, false, false, false), 202, 1_000);
        let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 2_000);
        srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv, 3_000);
        assert_eq!(wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss, Some(1460));

        // Mutate listener MSS downward AFTER SYN-ACK was already sent!
        srv.set_listener_user_mss(listener, Some(536)).unwrap();

        cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
        let ack3 = drain_endpoint(&mut cli, 4_000);
        for (tx, b) in &ack3 {
            srv.input(5_000, tx.ip, b).unwrap();
        }
        let sid = srv.accept(listener).expect("cookie ACK must still validate after listener MSS lower");
        let info = srv.transport_info(sid).unwrap();
        assert_eq!(
            info.advertised_mss, 1460,
            "cookie child must preserve the 1460B MSS advertised on SYN-ACK, not mutated 536B"
        );
        // Send a 1000B segment from client: `received_mss` must rise above 536 to 1000 (not capped at 536).
        cli.write(cid, &[0x5a; 1000]).unwrap();
        let data = drain_endpoint(&mut cli, 6_000);
        for (tx, b) in &data {
            srv.input(7_000, tx.ip, b).unwrap();
        }
        assert_eq!(srv.transport_info(sid).unwrap().received_mss, 1000);
    }
}

#[test]
fn cross_worker_shared_cookie_keys_preserve_ipv6_flow_label() {
    let client_addr = addr6(1, 52_400);
    let server_addr = addr6(2, 8084);

    // Distinct endpoint secrets (different `lookup_key`s), shared `syn_cookie_keys` + epoch.
    let mut srv_a = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 203, 1_000);
    let mut srv_b = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 204, 1_000);
    srv_b.set_syn_cookie_keys(srv_a.syn_cookie_keys());
    let la = srv_a.listen(server_addr, 4).unwrap();
    let lb = srv_b.listen(server_addr, 4).unwrap();
    srv_a.set_listener_cookie_epoch(la, 55).unwrap();
    srv_b.set_listener_cookie_epoch(lb, 55).unwrap();

    let mut cli = make_endpoint(client_cfg(true, false, false, false), 205, 1_000);
    let _cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 2_000);

    // Worker A issues stateless IPv6 SYN-ACK.
    srv_a.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut srv_a, 3_000);
    assert_eq!(synack.len(), 1);
    let synack_fl = synack[0].0.flow_label;
    assert_ne!(synack_fl, 0);

    // Worker B accepts client's 3rd-leg ACK and emits data -> MUST keep identical IPv6 Flow Label!
    cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 4_000);
    for (tx, b) in &ack3 {
        srv_b.input(5_000, tx.ip, b).unwrap();
    }
    let sid = srv_b.accept(lb).expect("Worker B accepts IPv6 cookie from Worker A");
    srv_b.write(sid, b"v6-flow-label-match").unwrap();
    let data = drain_endpoint(&mut srv_b, 6_000);
    assert!(!data.is_empty());
    assert_eq!(
        data[0].0.flow_label, synack_fl,
        "cross-worker IPv6 cookie handshake sharing cookie keys must keep identical Flow Label"
    );
}

#[test]
fn small_receive_ip_payload_limit_without_pmtud_never_underflows_cookie_mss() {
    // receive_ip_payload_limit < 21 (without PMTUD) must be rejected cleanly at config validation.
    for bad in [0u16, 10, 19, 20] {
        let mut cfg = cookie_cfg(SynCookies::Always, false, false, false);
        cfg.connection.pmtud = None;
        cfg.connection.receive_ip_payload_limit = bad;
        assert_eq!(
            Endpoint::new(cfg, [206; 32], 0, |_| true).err(),
            Some(Error::InvalidArgument.into()),
            "receive_ip_payload_limit={bad} must be rejected without underflow"
        );
    }

    // Boundary: receive_ip_payload_limit == 21 (without PMTUD) succeeds with advertised MSS == 1.
    let client_addr = addr4(1, 52_500);
    let server_addr = addr4(2, 8085);
    let mut scfg = cookie_cfg(SynCookies::Always, false, false, false);
    scfg.connection.pmtud = None;
    scfg.connection.receive_ip_payload_limit = 21;
    let mut srv = make_endpoint(scfg, 207, 1_000);
    let listener = srv.listen(server_addr, 4).unwrap();

    let mut cli = make_endpoint(client_cfg(false, false, false, false), 208, 1_000);
    let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 2_000);
    srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut srv, 3_000);
    assert_eq!(wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss, Some(1));
    cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 4_000);
    for (tx, b) in &ack3 {
        srv.input(5_000, tx.ip, b).unwrap();
    }
    let sid = srv.accept(listener).unwrap();
    assert_eq!(srv.state(sid), Ok(State::Established));
    assert_eq!(cli.state(cid), Ok(State::Established));
}

#[test]
fn cross_endpoint_cookie_survives_listener_user_mss_reset_and_preserves_advertised_mss() {
    for &timestamps in &[true, false] {
        let server_addr = addr4(2, 8086);
        let client_addr = addr4(1, 52_600 + u16::from(timestamps));

        let mut cfg_a = cookie_cfg(SynCookies::Always, timestamps, false, false);
        cfg_a.connection.mss = 1460;
        let mut cfg_b = cookie_cfg(SynCookies::Always, timestamps, false, false);
        cfg_b.connection.mss = 1460;

        let mut srv_a = make_endpoint(cfg_a, 210, 1_000);
        let mut srv_b = make_endpoint(cfg_b, 211, 1_000);
        srv_b.set_syn_cookie_keys(srv_a.syn_cookie_keys());

        let la = srv_a.listen(server_addr, 4).unwrap();
        let lb = srv_b.listen(server_addr, 4).unwrap();
        srv_a.set_listener_cookie_epoch(la, 77).unwrap();
        srv_b.set_listener_cookie_epoch(lb, 77).unwrap();
        srv_a.set_listener_user_mss(la, Some(536)).unwrap();
        srv_b.set_listener_user_mss(lb, Some(536)).unwrap();

        let mut cli = make_endpoint(client_cfg(timestamps, false, false, false), 212, 1_000);
        let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 2_000);

        // Endpoint A emits stateless SYN-ACK with MSS = 536.
        srv_a.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
        let synack = drain_endpoint(&mut srv_a, 3_000);
        assert_eq!(synack.len(), 1);
        assert_eq!(wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss, Some(536));

        // Reset BOTH listeners' user_mss back to default (None) before final ACK arrives on Endpoint B.
        srv_a.set_listener_user_mss(la, None).unwrap();
        srv_b.set_listener_user_mss(lb, None).unwrap();

        cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
        cli.write(cid, b"cross-ep-mss-reset").unwrap();
        let ack3 = drain_endpoint(&mut cli, 4_000);
        for (tx, b) in &ack3 {
            assert_eq!(srv_b.input(5_000, tx.ip, b).unwrap(), InputDisposition::Processed);
        }
        let sid = srv_b
            .accept(lb)
            .expect("Endpoint B must accept cross-endpoint cookie after both listeners reset user_mss");
        let info = srv_b.transport_info(sid).unwrap();
        assert_eq!(
            (info.advertised_mss, info.received_mss),
            (536, 536),
            "cross-endpoint cookie child must preserve advertised_mss=536 and received_mss=536 (ts={timestamps})"
        );
        assert_eq!(read_all(&mut srv_b, sid), b"cross-ep-mss-reset");

        srv_b.write(sid, b"reply-ok").unwrap();
        exchange_endpoints(&mut srv_b, &mut cli, 6_000);
        assert_eq!(read_all(&mut cli, cid), b"reply-ok");
    }
}

#[test]
fn cookie_child_preserves_advertised_mss_across_destination_route_policy_changes() {
    for &timestamps in &[true, false] {
        // Subcase 1: Route policy advertised_mss = 536 set at SYN-ACK, removed before final ACK.
        {
            let server_addr = addr4(2, 8087);
            let client_addr = addr4(1, 52_700 + u16::from(timestamps));
            let mut scfg = cookie_cfg(SynCookies::Always, timestamps, false, false);
            scfg.connection.mss = 1460;
            let mut srv = make_endpoint(scfg, 213, 1_000);
            let listener = srv.listen(server_addr, 4).unwrap();
            srv.set_destination_route(
                1_000,
                client_addr.ip(),
                Some(crate::RoutePolicy { advertised_mss: Some(536), ..Default::default() }),
            )
            .unwrap();

            let mut cli = make_endpoint(client_cfg(timestamps, false, false, false), 214, 1_000);
            let _cid = cli.connect(2_000, client_addr, server_addr).unwrap();
            let syn = drain_endpoint(&mut cli, 2_000);
            srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
            let synack = drain_endpoint(&mut srv, 3_000);
            assert_eq!(wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss, Some(536));

            // Remove destination route policy before final ACK arrives!
            srv.set_destination_route(3_500, client_addr.ip(), None).unwrap();

            cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
            let ack3 = drain_endpoint(&mut cli, 4_000);
            for (tx, b) in &ack3 {
                assert_eq!(srv.input(5_000, tx.ip, b).unwrap(), InputDisposition::Processed);
            }
            let sid = srv.accept(listener).unwrap();
            let info = srv.transport_info(sid).unwrap();
            assert_eq!(
                (info.advertised_mss, info.received_mss),
                (536, 536),
                "removing route advertised_mss before ACK must keep advertised_mss=536 and received_mss=536 (ts={timestamps})"
            );
        }

        // Subcase 2: No route policy at SYN-ACK (1460), route policy advertised_mss = 536 added before final ACK.
        {
            let server_addr = addr4(2, 8088);
            let client_addr = addr4(1, 52_710 + u16::from(timestamps));
            let mut scfg = cookie_cfg(SynCookies::Always, timestamps, false, false);
            scfg.connection.mss = 1460;
            let mut srv = make_endpoint(scfg, 215, 1_000);
            let listener = srv.listen(server_addr, 4).unwrap();

            let mut cli = make_endpoint(client_cfg(timestamps, false, false, false), 216, 1_000);
            let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
            let syn = drain_endpoint(&mut cli, 2_000);
            srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
            let synack = drain_endpoint(&mut srv, 3_000);
            assert_eq!(wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss, Some(1460));

            srv.set_destination_route(
                3_500,
                client_addr.ip(),
                Some(crate::RoutePolicy { advertised_mss: Some(536), ..Default::default() }),
            )
            .unwrap();

            cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
            let ack3 = drain_endpoint(&mut cli, 4_000);
            for (tx, b) in &ack3 {
                assert_eq!(srv.input(5_000, tx.ip, b).unwrap(), InputDisposition::Processed);
            }
            let sid = srv.accept(listener).unwrap();
            assert_eq!(srv.transport_info(sid).unwrap().advertised_mss, 1460);
            cli.write(cid, &[0x61; 1000]).unwrap();
            let data = drain_endpoint(&mut cli, 6_000);
            for (tx, b) in &data {
                srv.input(7_000, tx.ip, b).unwrap();
            }
            assert_eq!(srv.transport_info(sid).unwrap().received_mss, 1000);
        }

        // Subcase 3: Non-table policy MSS (700) quantizes strictly down to <= 700 (536) on wire and matches child.
        {
            let server_addr = addr4(2, 8089);
            let client_addr = addr4(1, 52_720 + u16::from(timestamps));
            let mut scfg = cookie_cfg(SynCookies::Always, timestamps, false, false);
            scfg.connection.mss = 1460;
            let mut srv = make_endpoint(scfg, 217, 1_000);
            let listener = srv.listen(server_addr, 4).unwrap();
            srv.set_listener_user_mss(listener, Some(700)).unwrap();

            let mut cli = make_endpoint(client_cfg(timestamps, false, false, false), 218, 1_000);
            let _cid = cli.connect(2_000, client_addr, server_addr).unwrap();
            let syn = drain_endpoint(&mut cli, 2_000);
            srv.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
            let synack = drain_endpoint(&mut srv, 3_000);
            let wire_mss = wire::parse(synack[0].0.ip, &synack[0].1).unwrap().options.mss.unwrap();
            assert!(wire_mss <= 700 && wire_mss == 536);

            srv.set_listener_user_mss(listener, None).unwrap();
            cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
            let ack3 = drain_endpoint(&mut cli, 4_000);
            for (tx, b) in &ack3 {
                srv.input(5_000, tx.ip, b).unwrap();
            }
            let sid = srv.accept(listener).unwrap();
            let info = srv.transport_info(sid).unwrap();
            assert_eq!((info.advertised_mss, info.received_mss), (536, 536));
        }
    }
}

#[test]
fn compressed_ts_time_wait_enforces_minimum_send_budget_on_reservation_enable() {
    let server_addr = addr4(2, 8090);
    let client_addr = addr4(1, 52_800);

    // Issuer has TS=true, SACK=false; verifier has TS=false, SACK=false and compressed TIME-WAIT enabled.
    let mut issuer_cfg = cookie_cfg(SynCookies::Always, true, false, false);
    issuer_cfg.connection.send_ip_payload_limit = 1480;
    let mut issuer = make_endpoint(issuer_cfg, 220, 1_000);
    let l_issuer = issuer.listen(server_addr, 4).unwrap();
    issuer.set_listener_cookie_epoch(l_issuer, 91).unwrap();
    let shared_keys = issuer.syn_cookie_keys();

    let mut verifier_cfg = cookie_cfg(SynCookies::Always, false, false, false);
    verifier_cfg.max_time_wait = 16;
    verifier_cfg.connection.send_ip_payload_limit = 1480;
    verifier_cfg.connection.time_wait_us = 10_000_000;
    let mut verifier = make_endpoint(verifier_cfg.clone(), 221, 1_000);
    verifier.set_syn_cookie_keys(shared_keys);
    let l_ver = verifier.listen(server_addr, 4).unwrap();
    verifier.set_listener_cookie_epoch(l_ver, 91).unwrap();

    let mut cli = make_endpoint(client_cfg(true, false, false, false), 222, 1_000);
    let cid = cli.connect(2_000, client_addr, server_addr).unwrap();
    let syn = drain_endpoint(&mut cli, 2_000);
    issuer.input(3_000, syn[0].0.ip, &syn[0].1).unwrap();
    let synack = drain_endpoint(&mut issuer, 3_000);
    cli.input(4_000, synack[0].0.ip, &synack[0].1).unwrap();
    let ack3 = drain_endpoint(&mut cli, 4_000);
    for (tx, b) in &ack3 {
        verifier.input(5_000, tx.ip, b).unwrap();
    }
    let sid = verifier.accept(l_ver).unwrap();
    assert!(verifier.transport_info(sid).unwrap().timestamps_negotiated);

    // Server closes first -> client sends FIN -> server enters TIME-WAIT (holding the FIN packet to retransmit).
    verifier.close(sid).unwrap();
    let srv_fin = drain_endpoint(&mut verifier, 6_000);
    for (tx, b) in &srv_fin {
        cli.input(7_000, tx.ip, b).unwrap();
    }
    cli.close(cid).unwrap();
    let cli_fin = drain_endpoint(&mut cli, 8_000);
    assert!(!cli_fin.is_empty());
    // Feed client FIN to server -> server enters TIME-WAIT and emits ACK, but drop server's ACK so client stays LastAck!
    for (tx, b) in &cli_fin {
        verifier.input(9_000, tx.ip, b).unwrap();
    }
    let _dropped_ack = drain_endpoint(&mut verifier, 9_000);
    assert_eq!(verifier.state(sid), Ok(State::TimeWait));
    assert_eq!(cli.state(cid), Ok(State::LastAck));

    // Unreleased TS TIME-WAIT rejects 28B reservation.
    assert_eq!(
        verifier.enable_output_reservations_with_packet_bytes(2, 28, None),
        Err(Error::InvalidArgument.into())
    );

    // Release child into compressed TIME-WAIT table!
    verifier.release(sid).unwrap();
    assert!(!verifier.connection_exists(sid));
    assert_eq!(verifier.time_wait_connections(), 1);

    // Compressed TS TIME-WAIT MUST still reject 28B and 31B reservations with InvalidArgument!
    assert_eq!(
        verifier.enable_output_reservations_with_packet_bytes(2, 28, None),
        Err(Error::InvalidArgument.into())
    );
    assert_eq!(
        verifier.enable_output_reservations_with_packet_bytes(2, 31, None),
        Err(Error::InvalidArgument.into())
    );

    // 40B reservation succeeds cleanly, and retransmitted peer FIN receives a valid 32B TS ACK!
    verifier.enable_output_reservations_with_packet_bytes(2, 40, None).unwrap();
    for (tx, b) in &cli_fin {
        verifier.input(10_000, tx.ip, b).unwrap();
    }
    let mut out = [0u8; 256];
    let (polled, attempt) = verifier.poll_reserved_transmit(10_000, &mut out, 8).unwrap();
    let ack_tx = polled.packet.expect("compressed TS TIME-WAIT must emit 32B TS ACK");
    assert_eq!(ack_tx.len, 32);
    let parsed_ack = wire::parse(ack_tx.ip, &out[..ack_tx.len]).unwrap();
    assert!(parsed_ack.options.timestamps.is_some());
    assert!(verifier.accept_transmit(10_000, attempt.unwrap()).unwrap());

    // Deliver ACK to client -> client exits LastAck cleanly to Closed!
    cli.input(11_000, ack_tx.ip, &out[..ack_tx.len]).unwrap();
    assert_eq!(cli.state(cid), Ok(State::Closed));

    // Separate verifier verifies that once compressed TS TIME-WAIT expires, 28B reservation succeeds again.
    let mut verifier2 = make_endpoint(verifier_cfg, 223, 1_000);
    verifier2.set_syn_cookie_keys(shared_keys);
    let l_ver2 = verifier2.listen(server_addr, 4).unwrap();
    verifier2.set_listener_cookie_epoch(l_ver2, 91).unwrap();
    for (tx, b) in &ack3 {
        verifier2.input(5_000, tx.ip, b).unwrap();
    }
    let sid2 = verifier2.accept(l_ver2).unwrap();
    verifier2.close(sid2).unwrap();
    let _ = drain_endpoint(&mut verifier2, 6_000);
    for (tx, b) in &cli_fin {
        verifier2.input(9_000, tx.ip, b).unwrap();
    }
    let _ = drain_endpoint(&mut verifier2, 9_000);
    verifier2.release(sid2).unwrap();
    assert_eq!(verifier2.time_wait_connections(), 1);
    assert_eq!(
        verifier2.enable_output_reservations_with_packet_bytes(2, 28, None),
        Err(Error::InvalidArgument.into())
    );
    // Advance past 2MSL -> compressed TS TIME-WAIT expires -> tw_ts_connections drops back to 0!
    verifier2.on_timeout(12_000_000, 32).unwrap();
    assert_eq!(verifier2.time_wait_connections(), 0);
    verifier2.enable_output_reservations_with_packet_bytes(2, 28, None).unwrap();
}

#[test]
fn pending_and_consumed_cookie_replay_protection_survives_fifo_eviction_and_managed_admission() {
    // 1) Unaccepted closed cookie child in `listener.pending` MUST block replay even after
    //    `consumed_cookies` FIFO rotates past its capacity (> 64 subsequent cookies).
    {
        let server_addr = addr4(2, 8091);
        let mut scfg = cookie_cfg(SynCookies::Always, false, false, false);
        scfg.max_connections = 64; // consumed_cookies_cap = 64
        let mut srv = make_endpoint(scfg, 224, 1_000);
        let listener = srv.listen(server_addr, 64).unwrap();

        let target_client = addr4(1, 53_000);
        let target_ip = IpMetadata { source: target_client.ip(), destination: server_addr.ip() };
        let syn0 = encode_seg(
            target_ip,
            seg_hdr(target_client.port(), server_addr.port(), 10_000, 0, SYN, 65535),
            Options { mss: Some(1460), ..Options::default() },
            &[],
        );
        srv.input(1_000, target_ip, &syn0).unwrap();
        let sa0_pkts = drain_endpoint(&mut srv, 1_000);
        let sa0 = wire::parse(sa0_pkts[0].0.ip, &sa0_pkts[0].1).unwrap();
        let ack0 = encode_seg(
            target_ip,
            seg_hdr(target_client.port(), server_addr.port(), 10_001, sa0.header.sequence.wrapping_add(1), ACK, 65535),
            Options::default(),
            &[],
        );
        srv.input(2_000, target_ip, &ack0).unwrap();
        let sid0 = srv.connection_id(crate::Tuple { local: server_addr, remote: target_client }).unwrap();
        // Peer resets child #0 while it stays unaccepted in `listener.pending`, unmapping its tuple.
        let rst0 = encode_seg(
            target_ip,
            seg_hdr(target_client.port(), server_addr.port(), 10_001, sa0.header.sequence.wrapping_add(1), RST, 0),
            Options::default(),
            &[],
        );
        srv.input(3_000, target_ip, &rst0).unwrap();
        assert_eq!(srv.state(sid0), Ok(State::Closed));
        assert!(!srv.connection_owns_tuple(sid0));

        // Open, accept, abort, and release 70 other cookie children (> consumed_cookies_cap=64)
        // so child #0 is evicted from the bounded `consumed_cookies` FIFO!
        for i in 0..70u16 {
            let ca = addr4(1, 53_100 + i);
            let ip = IpMetadata { source: ca.ip(), destination: server_addr.ip() };
            let syn = encode_seg(
                ip,
                seg_hdr(ca.port(), server_addr.port(), 20_000 + u32::from(i) * 10, 0, SYN, 65535),
                Options { mss: Some(1460), ..Options::default() },
                &[],
            );
            let t = 4_000 + u64::from(i) * 100;
            srv.input(t, ip, &syn).unwrap();
            let sa_pkts = drain_endpoint(&mut srv, t);
            let sa = wire::parse(sa_pkts[0].0.ip, &sa_pkts[0].1).unwrap();
            let ack = encode_seg(
                ip,
                seg_hdr(ca.port(), server_addr.port(), 20_001 + u32::from(i) * 10, sa.header.sequence.wrapping_add(1), ACK, 65535),
                Options::default(),
                &[],
            );
            srv.input(t + 10, ip, &ack).unwrap();
            // Abort and release each newer child directly so `sid0` remains at the head of `pending`.
            let cid_i = srv.connection_id(crate::Tuple { local: server_addr, remote: ca }).unwrap();
            srv.abort(cid_i).unwrap();
            let _ = drain_endpoint(&mut srv, t + 20);
            srv.release(cid_i).unwrap();
            let _ = drain_endpoint(&mut srv, t + 30);
        }

        // Replay child #0's exact cookie ACK: MUST STILL be rejected with RST because child #0 is
        // still indexed in `pending_cookie_buckets`!
        srv.input(20_000, target_ip, &ack0).unwrap();
        let rst = drain_endpoint(&mut srv, 20_000);
        assert_eq!(rst.len(), 1);
        assert_eq!(wire::parse(rst[0].0.ip, &rst[0].1).unwrap().header.flags & RST, RST);

        assert_eq!(srv.accept(listener), Ok(sid0));
        assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));
    }

    // 2) Managed path admission: duplicate cookie replay MUST be rejected without calling PathProvider::prepare().
    {
        let client_ip = Ipv4Addr::new(10, 0, 0, 1);
        let server_ip = Ipv4Addr::new(10, 0, 0, 2);
        let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 53_500);
        let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);

        let mut provider = CountingProvider {
            inner: SimpleProvider::new(1, server_ip),
            prepares: 0,
            commits: 0,
            cancels: 0,
            fail_prepare: false,
            last_dscp: None,
            receive_cap_override: None,
        };
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, false, false, false), 225, 0);
        srv.enable_managed_paths(provider.inner.service.context()).unwrap();
        srv.enable_output_reservations().unwrap();
        let listener = srv.listen(server_addr, 4).unwrap();

        let ip_c2s = IpMetadata { source: IpAddr::V4(client_ip), destination: IpAddr::V4(server_ip) };
        let syn = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 40_000, 0, SYN, 65535),
            Options { mss: Some(1460), ..Options::default() },
            &[],
        );
        srv.input_with_path_provider(
            10, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &syn,
            RxPacketMetadata::default(), 0, &mut provider,
        )
        .unwrap();
        let mut out = [0u8; 2048];
        let (polled, att) = srv.poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut provider).unwrap();
        let sa = wire::parse(polled.packet.unwrap().ip, &out[..polled.packet.unwrap().len]).unwrap();
        srv.accept_transmit(10, att.unwrap()).unwrap();

        let ack = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 40_001, sa.header.sequence.wrapping_add(1), ACK, 65535),
            Options::default(),
            &[],
        );
        srv.input_with_path_provider(
            20, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &ack,
            RxPacketMetadata::default(), 0, &mut provider,
        )
        .unwrap();
        assert_eq!((provider.prepares, provider.commits), (1, 1));
        let sid = srv.accept(listener).unwrap();
        srv.abort(sid).unwrap();
        while let (p, Some(a)) = srv.poll_reserved_transmit_with_path_provider(25, &mut out, 32, &mut provider).unwrap() {
            let _ = p;
            srv.accept_transmit(25, a).unwrap();
        }
        srv.release(sid).unwrap();

        // Replay the exact same cookie ACK -> MUST emit RST and MUST NOT invoke prepare()!
        srv.input_with_path_provider(
            30, provider.inner.link, ip_c2s, 0, Ipv4Options::default(), &ack,
            RxPacketMetadata::default(), 0, &mut provider,
        )
        .unwrap();
        assert_eq!(provider.prepares, 1, "consumed cookie replay must not call PathProvider::prepare()");
        let (polled_rst, att_rst) = srv.poll_reserved_transmit_with_path_provider(30, &mut out, 32, &mut provider).unwrap();
        let rst = polled_rst.packet.expect("consumed cookie replay emits RST");
        assert_eq!(wire::parse(rst.ip, &out[..rst.len]).unwrap().header.flags & RST, RST);
        srv.accept_transmit(30, att_rst.unwrap()).unwrap();
        assert_eq!(srv.accept(listener), Err(Error::WouldBlock.into()));
    }
}

/// Managed `PathProvider` supporting both IPv4 and IPv6 (with optional 3-segment
/// 56-byte IPv6 Segment Routing Header extension headers) for cookie-vs-stateful
/// equivalence verification.
struct MatrixPathProvider {
    service: ntcp_path::PathService,
    link: ntcp_path::LinkId,
    source: ntcp_path::SourceId,
    ipv6: bool,
    receive_ip_mtu: u16,
}

impl MatrixPathProvider {
    fn new(context: u64, local: IpAddr, ext_hdr_56b: bool, receive_ip_mtu: u16) -> Self {
        use core::net::Ipv6Addr;
        use ntcp_path::{
            ContextId, InterfaceKey, IpPrefix, Limits, NextHop, PathService, Route, ScopedAddress,
        };
        let ipv6 = local.is_ipv6();
        let mut service = PathService::new(
            ContextId::new(context),
            Limits {
                links: 2,
                sources: 2,
                source_owners: 2,
                routes: 4,
                paths: 8,
                clients: 16,
            },
            [context as u8; 16],
        )
        .unwrap();
        let link = service.register_link(InterfaceKey(1), 1500).unwrap();
        let source = service
            .register_source(ScopedAddress::new(local, None).unwrap(), link)
            .unwrap();
        let route = Route {
            destination: IpPrefix::new(
                if ipv6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) },
                0,
            )
            .unwrap(),
            source: None,
            dscp: None,
            link,
            next_hop: NextHop::OnLink,
            metric: 0,
        };
        if ipv6 && ext_hdr_56b {
            // 2 intermediate segments + destination = 3 SRH addresses -> 8B SRH base + 3*16B = 56B IPv6 extension header (ip_header_len = 96).
            let segs = [
                "2001:db8:1::1".parse::<Ipv6Addr>().unwrap(),
                "2001:db8:2::1".parse::<Ipv6Addr>().unwrap(),
            ];
            service.add_segment_route(route, &segs).unwrap();
        } else {
            service.add_route(route).unwrap();
        }
        Self { service, link, source, ipv6, receive_ip_mtu }
    }
}

impl PathProvider for MatrixPathProvider {
    type Error = ntcp_path::Error;

    fn prepare(&mut self, request: PathFactoryRequest) -> Result<PreparedFactory, Self::Error> {
        let req = ntcp_path::PathRequest {
            source: self.source,
            destination: ntcp_path::ScopedAddress::new(request.tuple.remote.ip(), request.zone)
                .unwrap(),
            dscp: request.dscp,
        };
        let dst = request
            .ipv4_options
            .source_route
            .and_then(|r| r.hops().first().copied())
            .map(IpAddr::V4)
            .unwrap_or(request.tuple.remote.ip());
        let via = ntcp_path::ScopedAddress::new(dst, request.zone).unwrap();
        let resolved = self.service.resolve_via(req, via)?;
        let (client, snapshot) = self.service.acquire_resolved(req, via, resolved)?;
        Ok(PreparedFactory {
            path: crate::PreparedPath { client, snapshot },
            receive: crate::ReceiveIpCapability::new(
                self.service.context(),
                self.ipv6,
                u32::from(self.receive_ip_mtu),
            )
            .unwrap(),
        })
    }

    fn commit(&mut self, _prepared: crate::PreparedPath, _owner: ConnectionId) {}

    fn cancel(&mut self, prepared: crate::PreparedPath) {
        let _ = self.service.release(prepared.client);
    }

    fn receive_capability(&self, ipv6: bool) -> Option<crate::ReceiveIpCapability> {
        (ipv6 == self.ipv6).then(|| {
            crate::ReceiveIpCapability::new(
                self.service.context(),
                self.ipv6,
                u32::from(self.receive_ip_mtu),
            )
            .unwrap()
        })
    }
}

#[test]
fn syn_cookie_cartesian_equivalence_matrix_with_stateful_handshake() {
    // Exhaustive Cartesian product comparing cookie_child vs stateful_child across:
    //   {IPv4, IPv6+56B ext} x {PMTUD off, on} x {user_mss None, 536, 1000}
    //   x {route_policy None, 536, 1400} x {TS off, on} x {same, cross endpoint}
    // = 144 configurations asserting exact equality on:
    //   (send_mss, advertised_mss, received_mss, cwnd, send_capacity).
    let run_handshake = |mode: SynCookies,
                         ipv6_ext56: bool,
                         pmtud_on: bool,
                         user_mss: Option<u16>,
                         route_adv: Option<u16>,
                         timestamps: bool,
                         cross_endpoint: bool,
                         initial_window: crate::InitialWindow|
     -> (u32, u32, u32, u32, usize) {
        let (client_addr, server_addr) = if ipv6_ext56 {
            (addr6(1, 54_001), addr6(2, 8080))
        } else {
            (addr4(1, 54_001), addr4(2, 8080))
        };
        let make_srv_cfg = || {
            let mut cfg = cookie_cfg(mode, timestamps, false, false);
            cfg.connection.initial_window = initial_window;
            cfg.connection.send_capacity = 4096;
            cfg.connection.send_capacity_max = 65536;
            cfg.connection.pmtud = pmtud_on.then(|| crate::PmtudConfig::new(1500));
            cfg
        };
        let cookie_keys = [[0x5a; 16], [0xa5; 16]];
        let mut prov_a = MatrixPathProvider::new(10, server_addr.ip(), ipv6_ext56, 1500);
        let mut srv_a = make_endpoint(make_srv_cfg(), 230, 0);
        srv_a.enable_managed_paths(prov_a.service.context()).unwrap();
        srv_a.enable_output_reservations().unwrap();
        if mode != SynCookies::Off {
            srv_a.set_syn_cookie_keys(cookie_keys);
        }
        let la = srv_a.listen(server_addr, 4).unwrap();
        if let Some(u) = user_mss {
            srv_a.set_listener_user_mss(la, Some(u)).unwrap();
        }
        if let Some(adv) = route_adv {
            srv_a
                .set_destination_route(
                    0,
                    client_addr.ip(),
                    Some(crate::RoutePolicy {
                        advertised_mss: Some(adv),
                        ..crate::RoutePolicy::default()
                    }),
                )
                .unwrap();
        }

        let mut prov_b = MatrixPathProvider::new(11, server_addr.ip(), ipv6_ext56, 1500);
        let mut srv_b = make_endpoint(make_srv_cfg(), 231, 0);
        srv_b.enable_managed_paths(prov_b.service.context()).unwrap();
        srv_b.enable_output_reservations().unwrap();
        if mode != SynCookies::Off {
            srv_b.set_syn_cookie_keys(cookie_keys);
        }
        let lb = srv_b.listen(server_addr, 4).unwrap();
        if let Some(u) = user_mss {
            srv_b.set_listener_user_mss(lb, Some(u)).unwrap();
        }
        if let Some(adv) = route_adv {
            srv_b
                .set_destination_route(
                    0,
                    client_addr.ip(),
                    Some(crate::RoutePolicy {
                        advertised_mss: Some(adv),
                        ..crate::RoutePolicy::default()
                    }),
                )
                .unwrap();
        }

        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
        let client_mss = if ipv6_ext56 { 1440 } else { 1460 };
        let syn = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 100_000, 0, SYN, 65535),
            Options {
                mss: Some(client_mss),
                timestamps: timestamps.then_some((1000, 0)),
                ..Options::default()
            },
            &[],
        );
        srv_a
            .input_with_path_provider(
                10,
                prov_a.link,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &syn,
                RxPacketMetadata::default(),
                0,
                &mut prov_a,
            )
            .unwrap();
        let mut out = [0u8; 2048];
        let (polled, att) = srv_a
            .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut prov_a)
            .unwrap();
        let sa_pkt = polled.packet.expect("SYN-ACK");
        let sa = wire::parse(sa_pkt.ip, &out[..sa_pkt.len]).unwrap();
        srv_a.accept_transmit(10, att.unwrap()).unwrap();

        let ack = encode_seg(
            ip_c2s,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                100_001,
                sa.header.sequence.wrapping_add(1),
                ACK,
                65535,
            ),
            Options {
                timestamps: timestamps.then(|| (1010, sa.options.timestamps.unwrap().0)),
                ..Options::default()
            },
            &[],
        );
        let (target_srv, target_prov, target_l) = if cross_endpoint && mode != SynCookies::Off {
            (&mut srv_b, &mut prov_b, lb)
        } else {
            (&mut srv_a, &mut prov_a, la)
        };
        target_srv
            .input_with_path_provider(
                20,
                target_prov.link,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &ack,
                RxPacketMetadata::default(),
                0,
                target_prov,
            )
            .unwrap();
        let sid = target_srv.accept(target_l).unwrap();
        let info = target_srv.transport_info(sid).unwrap();
        let send_cap = target_srv.buffer_capacities(sid).unwrap().0;
        (info.mss, info.advertised_mss, info.received_mss, info.cwnd, send_cap)
    };

    let mut cases = 0usize;
    for ipv6_ext56 in [false, true] {
        for pmtud_on in [false, true] {
            for user_mss in [None, Some(536), Some(1000)] {
                for route_adv in [None, Some(536), Some(1400)] {
                    for timestamps in [false, true] {
                        let stateful = run_handshake(
                            SynCookies::Off,
                            ipv6_ext56,
                            pmtud_on,
                            user_mss,
                            route_adv,
                            timestamps,
                            false,
                            crate::InitialWindow::Rfc5681,
                        );
                        for cross_endpoint in [false, true] {
                            let cookie = run_handshake(
                                SynCookies::Always,
                                ipv6_ext56,
                                pmtud_on,
                                user_mss,
                                route_adv,
                                timestamps,
                                cross_endpoint,
                                crate::InitialWindow::Rfc5681,
                            );
                            assert_eq!(
                                cookie, stateful,
                                "cookie vs stateful mismatch for ipv6_ext56={ipv6_ext56} pmtud={pmtud_on} user_mss={user_mss:?} route_adv={route_adv:?} ts={timestamps} cross={cross_endpoint}"
                            );
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 144);

    // Explicit check for #14 (IPv6 + 56B ext hdrs with PMTUD off & user_mss=1000 -> send_mss = 944, NOT 1000).
    let ext_v6_cookie = run_handshake(
        SynCookies::Always,
        true,
        false,
        Some(1000),
        None,
        false,
        false,
        crate::InitialWindow::Rfc5681,
    );
    assert_eq!(ext_v6_cookie.0, 1000 - 56, "IPv6 56B extension headers must be deducted from send_mss");

    // Explicit check for #15 (RFC 5681 IW=2144 & autotuned send_capacity=10720 for user_mss=536, NOT 29200).
    let iw_cookie = run_handshake(
        SynCookies::Always,
        false,
        false,
        Some(536),
        None,
        false,
        false,
        crate::InitialWindow::Rfc5681,
    );
    assert_eq!(iw_cookie.0, 536);
    assert_eq!(iw_cookie.3, 2144, "RFC 5681 IW for 536B MSS must be 4*536=2144");
    assert_eq!(iw_cookie.4, 10720, "autotuned send_capacity for 536B MSS must be 10720, not 29200");
}

#[test]
fn model6_non_table_mss_1380_and_mid_handshake_receive_capability_growth() {
    // Round-8 P2 #19 (Model #6 upgrade):
    // For EVERY receive capability & policy cap — including non-table MSS values like 1380
    // (IPv4 receive_ip_mtu = 1420), 1350 (1390), 1412 (1452), and IPv6 1380 (1440) —
    // BOTH across endpoints (issuer 1420 -> acceptor 1500) AND mid-handshake capability growth
    // on the same endpoint (1420 -> 1500):
    //   1) wire SYN-ACK MSS <= issuer's effective receive MSS (RFC 9293 §3.7.1), AND
    //   2) wire SYN-ACK MSS == reconstructed child `advertised_mss` (ZERO divergence!).
    let keys = [[0x66; 16], [0x99; 16]];
    for (ipv6, issuer_mtu, acceptor_mtu, issuer_cap, acceptor_cap) in [
        // P2 #19 exact case: IPv4 base_mss = 1380 (mtu=1420), no policy cap -> acceptor mtu=1500!
        (false, 1420u16, 1500u16, None, None),
        // Non-table IPv4 1350 (mtu=1390), no issuer cap, acceptor route cap 1380!
        (false, 1390, 1500, None, Some(1380u16)),
        // Non-table IPv4 1412 (mtu=1452), no policy cap -> acceptor mtu=1500!
        (false, 1452, 1500, None, None),
        // Exact table IPv4 1400 (mtu=1440) -> acceptor mtu=1500!
        (false, 1440, 1500, None, None),
        // Non-table IPv4 with policy cap 1380 -> acceptor mtu=1500!
        (false, 1500, 1500, Some(1380u16), None),
        // Non-table IPv6 base_mss = 1380 (mtu=1440), no policy cap -> acceptor mtu=1500!
        (true, 1440, 1500, None, None),
        // Non-table IPv6 base_mss = 1350 (mtu=1410), no policy cap -> acceptor mtu=1500!
        (true, 1410, 1500, None, None),
    ] {
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 54_300), addr6(2, 8080))
        } else {
            (addr4(1, 54_300), addr4(2, 8080))
        };
        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
        let hdr_overhead = if ipv6 { 60u16 } else { 40u16 };
        let issuer_base = issuer_mtu.saturating_sub(hdr_overhead).max(1);
        let issuer_eff = issuer_cap.map_or(issuer_base, |c| issuer_base.min(c));

        for mid_handshake_same_ep in [false, true] {
            let mut prov_a = MatrixPathProvider::new(30, server_addr.ip(), false, issuer_mtu);
            let mut srv_a = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 245, 0);
            srv_a.enable_managed_paths(prov_a.service.context()).unwrap();
            srv_a.enable_output_reservations().unwrap();
            srv_a.set_syn_cookie_keys(keys);
            let la = srv_a.listen(server_addr, 4).unwrap();
            if let Some(cap) = issuer_cap {
                srv_a
                    .set_destination_route(
                        0,
                        client_addr.ip(),
                        Some(crate::RoutePolicy {
                            advertised_mss: Some(cap),
                            ..crate::RoutePolicy::default()
                        }),
                    )
                    .unwrap();
            }

            let mut prov_b = MatrixPathProvider::new(31, server_addr.ip(), false, acceptor_mtu);
            let mut srv_b = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 246, 0);
            srv_b.enable_managed_paths(prov_b.service.context()).unwrap();
            srv_b.enable_output_reservations().unwrap();
            srv_b.set_syn_cookie_keys(keys);
            let lb = srv_b.listen(server_addr, 4).unwrap();
            if let Some(cap) = acceptor_cap {
                srv_b
                    .set_destination_route(
                        0,
                        client_addr.ip(),
                        Some(crate::RoutePolicy {
                            advertised_mss: Some(cap),
                            ..crate::RoutePolicy::default()
                        }),
                    )
                    .unwrap();
            }

            let syn = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), 300_000, 0, SYN, 65535),
                Options {
                    mss: Some(if ipv6 { 1440 } else { 1460 }),
                    timestamps: Some((700, 0)),
                    ..Options::default()
                },
                &[],
            );
            srv_a
                .input_with_path_provider(
                    10, prov_a.link, ip_c2s, 0, Ipv4Options::default(), &syn,
                    RxPacketMetadata::default(), 0, &mut prov_a,
                )
                .unwrap();
            let mut out = [0u8; 2048];
            let (polled, att) = srv_a
                .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut prov_a)
                .unwrap();
            let sa_pkt = polled.packet.expect("stateless SYN-ACK");
            let sa = wire::parse(sa_pkt.ip, &out[..sa_pkt.len]).unwrap();
            srv_a.accept_transmit(10, att.unwrap()).unwrap();
            let wire_mss = sa.options.mss.expect("SYN-ACK MSS option");
            assert!(
                wire_mss <= issuer_eff,
                "wire SYN-ACK MSS {wire_mss} must not exceed issuer effective {issuer_eff}"
            );

            let ack = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    300_001,
                    sa.header.sequence.wrapping_add(1),
                    ACK,
                    65535,
                ),
                Options { timestamps: Some((710, sa.options.timestamps.unwrap().0)), ..Options::default() },
                &[],
            );

            let (target_srv, target_prov, target_l) = if mid_handshake_same_ep {
                // Mid-handshake receive capability growth on the SAME endpoint (e.g. 1420 -> 1500)!
                prov_a.receive_ip_mtu = acceptor_mtu;
                if let Some(cap) = acceptor_cap {
                    srv_a
                        .set_destination_route(
                            15,
                            client_addr.ip(),
                            Some(crate::RoutePolicy {
                                advertised_mss: Some(cap),
                                ..crate::RoutePolicy::default()
                            }),
                        )
                        .unwrap();
                }
                (&mut srv_a, &mut prov_a, la)
            } else {
                (&mut srv_b, &mut prov_b, lb)
            };
            target_srv
                .input_with_path_provider(
                    20, target_prov.link, ip_c2s, 0, Ipv4Options::default(), &ack,
                    RxPacketMetadata::default(), 0, target_prov,
                )
                .unwrap();
            let sid = target_srv.accept(target_l).unwrap();
            let info = target_srv.transport_info(sid).unwrap();
            assert_eq!(
                info.advertised_mss,
                u32::from(wire_mss),
                "P2 #19: wire SYN-ACK MSS ({wire_mss}) MUST equal reconstructed child advertised_mss ({}) \
                 (ipv6={ipv6} issuer_mtu={issuer_mtu} acceptor_mtu={acceptor_mtu} same_ep={mid_handshake_same_ep})",
                info.advertised_mss
            );
        }
    }
}

#[test]
fn model6_ipv4_source_route_on_syn_preserved_under_all_cookie_modes_rfc9293_must53() {
    // Round-8 P2 #18 (RFC 9293 §3.9.2.1 MUST-53):
    // A 32-bit stateless SYN cookie cannot carry a variable-length IPv4 LSRR/SSRR return route.
    // 1) Under Off, Overflow (room), and Always (both unmanaged and managed): a SYN carrying
    //    an IPv4 source-route return route takes the stateful SYN path so the return route is
    //    preserved on SYN-ACK AND on subsequent data even when the 3rd-leg ACK carries NO IPv4 options!
    // 2) Under Overflow when the SYN queue is full: a SYN carrying an IPv4 return route is DROPPED
    //    rather than issuing a stateless cookie that would silently strip the return route!
    let client_ip = Ipv4Addr::new(10, 0, 0, 1);
    let server_ip = Ipv4Addr::new(10, 0, 0, 2);
    let hop_ip = Ipv4Addr::new(10, 0, 0, 9);
    let server_addr = SocketAddr::new(IpAddr::V4(server_ip), 8080);
    let client_addr = SocketAddr::new(IpAddr::V4(client_ip), 54_400);
    let ip_c2s = IpMetadata { source: IpAddr::V4(client_ip), destination: IpAddr::V4(server_ip) };
    // Completed LSRR with recorded hop 10.0.0.9 (kind=131, len=7, ptr=8).
    let raw_lsrr = [131u8, 7, 8, 10, 0, 0, 9];
    let syn_opts = Ipv4Options::parse(&raw_lsrr, true).unwrap();
    let expected_route = syn_opts.return_route(client_ip).expect("return route");
    assert_eq!(expected_route.hops(), &[hop_ip]);

    for managed in [false, true] {
        for mode in [SynCookies::Off, SynCookies::Overflow, SynCookies::Always] {
            let mut scfg = cookie_cfg(mode, true, false, false);
            scfg.ipv4_options_enabled = true;
            let mut srv = make_endpoint(scfg, 247, 0);
            let mut prov = managed.then(|| MatrixPathProvider::new(32, IpAddr::V4(server_ip), false, 1500));
            if let Some(p) = &prov {
                srv.enable_managed_paths(p.service.context()).unwrap();
                srv.enable_output_reservations().unwrap();
            }
            let listener = srv.listen(server_addr, 4).unwrap();

            let syn = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), 400_000, 0, SYN, 65535),
                Options { mss: Some(1460), timestamps: Some((800, 0)), ..Options::default() },
                &[],
            );
            if let Some(p) = prov.as_mut() {
                srv.input_with_path_provider(
                    10, p.link, ip_c2s, 0, syn_opts, &syn, RxPacketMetadata::default(), 0, p,
                )
                .unwrap();
            } else {
                srv.input_with_ipv4_options(10, ip_c2s, 0, syn_opts, &syn).unwrap();
            }

            let (sa_tx, sa_bytes) = if let Some(p) = prov.as_mut() {
                let mut out = [0u8; 2048];
                let (polled, att) = srv
                    .poll_reserved_transmit_with_path_provider(10, &mut out, 32, p)
                    .unwrap();
                let pkt = polled.packet.expect("SYN-ACK");
                let bytes = out[..pkt.len].to_vec();
                assert!(srv.accept_transmit(10, att.unwrap()).unwrap());
                (pkt, bytes)
            } else {
                drain_endpoint(&mut srv, 10).into_iter().next().expect("SYN-ACK")
            };
            assert!(
                sa_tx.connection.is_some(),
                "source-routed SYN must take stateful path (never stateless cookie) for mode={mode:?} managed={managed}"
            );
            assert_eq!(sa_tx.ipv4_options.source_route, Some(expected_route));
            let sa = wire::parse(sa_tx.ip, &sa_bytes).unwrap();

            // 3rd-leg ACK carries NO IPv4 source-route options!
            let ack = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    400_001,
                    sa.header.sequence.wrapping_add(1),
                    ACK,
                    65535,
                ),
                Options { timestamps: Some((810, sa.options.timestamps.unwrap().0)), ..Options::default() },
                &[],
            );
            if let Some(p) = prov.as_mut() {
                srv.input_with_path_provider(
                    20, p.link, ip_c2s, 0, Ipv4Options::default(), &ack,
                    RxPacketMetadata::default(), 0, p,
                )
                .unwrap();
            } else {
                srv.input_with_ipv4_options(20, ip_c2s, 0, Ipv4Options::default(), &ack).unwrap();
            }

            let sid = srv.accept(listener).unwrap();
            srv.write(sid, b"must-53-route").unwrap();
            let data_tx = if let Some(p) = prov.as_mut() {
                let mut out = [0u8; 2048];
                let (polled, att) = srv
                    .poll_reserved_transmit_with_path_provider(30, &mut out, 32, p)
                    .unwrap();
                let pkt = polled.packet.expect("server data");
                assert!(srv.accept_transmit(30, att.unwrap()).unwrap());
                pkt
            } else {
                drain_endpoint(&mut srv, 30).into_iter().next().expect("server data").0
            };
            assert_eq!(
                data_tx.ipv4_options.source_route,
                Some(expected_route),
                "P2 #18 (RFC 9293 MUST-53): return route from SYN must be preserved on subsequent data (mode={mode:?} managed={managed})"
            );
        }
    }

    // Overflow mode with FULL SYN queue: source-routed SYN MUST drop (never mint a cookie that drops the route).
    let mut scfg = cookie_cfg(SynCookies::Overflow, true, false, false);
    scfg.ipv4_options_enabled = true;
    let mut srv = make_endpoint(scfg, 248, 0);
    let _listener = srv.listen(server_addr, 0).unwrap(); // backlog=0 -> SYN queue holds 1 child
    let plain_syn = encode_seg(
        ip_c2s,
        seg_hdr(54_401, server_addr.port(), 10_000, 0, SYN, 65535),
        Options { mss: Some(1460), ..Options::default() },
        &[],
    );
    assert_eq!(srv.input(10, ip_c2s, &plain_syn).unwrap(), InputDisposition::Processed);
    let _ = drain_endpoint(&mut srv, 10);

    // 2nd SYN carries LSRR while SYN queue is full -> MUST drop (not emit stateless cookie SYN-ACK)!
    let routed_syn = encode_seg(
        ip_c2s,
        seg_hdr(54_402, server_addr.port(), 20_000, 0, SYN, 65535),
        Options { mss: Some(1460), ..Options::default() },
        &[],
    );
    assert_eq!(
        srv.input_with_ipv4_options(20, ip_c2s, 0, syn_opts, &routed_syn).unwrap(),
        InputDisposition::Dropped
    );
    assert!(
        drain_endpoint(&mut srv, 20).is_empty(),
        "Overflow full SYN queue must drop source-routed SYN rather than minting a cookie that strips the route"
    );
}

#[test]
fn syn_ack_retransmission_refreshes_listener_hop_limit_for_ipv6_and_ipv4() {
    // Residual Round-7 #22:
    // Mutating a listener's hop limit while a non-TFO passive child is in SynReceived must
    // update subsequent SYN-ACK retransmissions (matching Linux tcp_v6_send_synack / tcp_v4_send_synack).
    for ipv6 in [true, false] {
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 54_500), addr6(2, 8080))
        } else {
            (addr4(1, 54_500), addr4(2, 8080))
        };
        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Off, false, false, false), 249, 0);
        let listener = srv.listen(server_addr, 4).unwrap();
        srv.set_listener_hop_limit(listener, 33).unwrap();

        let syn = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 500_000, 0, SYN, 65535),
            Options { mss: Some(if ipv6 { 1440 } else { 1460 }), ..Options::default() },
            &[],
        );
        assert_eq!(srv.input(10, ip_c2s, &syn).unwrap(), InputDisposition::Processed);
        let synack1 = drain_endpoint(&mut srv, 10);
        assert_eq!(synack1.len(), 1);
        assert_eq!(synack1[0].0.hop_limit, 33);

        // Mutate listener hop limit before SYN-ACK retransmission fires (drop 1st SYN-ACK).
        srv.set_listener_hop_limit(listener, 99).unwrap();
        let next = srv.next_deadline().expect("SYN-ACK RTO deadline");
        srv.on_timeout(next, 16).unwrap();
        let synack_retry = drain_endpoint(&mut srv, next);
        assert_eq!(synack_retry.len(), 1, "SYN-ACK retry must be emitted");
        assert_eq!(
            synack_retry[0].0.hop_limit, 99,
            "Round-7 #22: SYN-ACK retry must use listener's updated hop_limit (ipv6={ipv6})"
        );
    }
}

#[test]
fn cross_endpoint_cookie_policy_cap_equal_to_issuer_base_mss_and_acceptor_floor() {
    // Fix #16:
    // 1) Policy cap == issuer base MSS == 1400 (now in SYN_COOKIE_RCV_MSSTAB) across endpoints
    //    where acceptor has base MSS 1460 -> wire SYN-ACK & acceptor child BOTH have 1400!
    // 2) Policy cap == issuer base MSS == 1350 (NOT in table) across endpoints where acceptor
    //    has base MSS 1460 -> issuer quantizes down to authenticated IPv4 table entry 1240 (never
    //    falling back to unencoded index 0!), so wire SYN-ACK & acceptor child BOTH agree on 1240!
    // 3) No issuer policy cap with non-table issuer base MSS == 1350 accepted by endpoint
    //    with base MSS 1460 and active route policy cap 1380 -> issuer quantizes down to
    //    encoded IPv4 table entry 1240 before writing wire SYN-ACK MSS, so wire & child agree on 1240!
    let client_addr = addr4(1, 54_200);
    let server_addr = addr4(2, 8080);
    let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
    let keys = [[0x77; 16], [0x88; 16]];

    for (issuer_mtu, issuer_route_cap, acceptor_route_cap, expected_wire_mss, expected_child_mss) in [
        (1440u16, Some(1400u16), None, 1400u16, 1400u32), // base_mss=1400 == route_cap=1400 -> exact table entry 1400
        (1390u16, Some(1350u16), None, 1240u16, 1240u32), // base_mss=1350 == route_cap=1350 (non-table) -> quantized 1240
        (1390u16, None, Some(1380u16), 1240u16, 1240u32), // non-table base_mss=1350 -> quantized 1240 (wire == child)
    ] {
        let mut prov_a = MatrixPathProvider::new(20, server_addr.ip(), false, issuer_mtu);
        let mut srv_a = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 240, 0);
        srv_a.enable_managed_paths(prov_a.service.context()).unwrap();
        srv_a.enable_output_reservations().unwrap();
        srv_a.set_syn_cookie_keys(keys);
        let _la = srv_a.listen(server_addr, 4).unwrap();
        if let Some(cap) = issuer_route_cap {
            srv_a
                .set_destination_route(
                    0,
                    client_addr.ip(),
                    Some(crate::RoutePolicy {
                        advertised_mss: Some(cap),
                        ..crate::RoutePolicy::default()
                    }),
                )
                .unwrap();
        }

        let mut prov_b = MatrixPathProvider::new(21, server_addr.ip(), false, 1500);
        let mut srv_b = make_endpoint(cookie_cfg(SynCookies::Always, true, false, false), 241, 0);
        srv_b.enable_managed_paths(prov_b.service.context()).unwrap();
        srv_b.enable_output_reservations().unwrap();
        srv_b.set_syn_cookie_keys(keys);
        let lb = srv_b.listen(server_addr, 4).unwrap();
        if let Some(cap) = acceptor_route_cap {
            srv_b
                .set_destination_route(
                    0,
                    client_addr.ip(),
                    Some(crate::RoutePolicy {
                        advertised_mss: Some(cap),
                        ..crate::RoutePolicy::default()
                    }),
                )
                .unwrap();
        }

        let syn = encode_seg(
            ip_c2s,
            seg_hdr(client_addr.port(), server_addr.port(), 200_000, 0, SYN, 65535),
            Options { mss: Some(1460), timestamps: Some((500, 0)), ..Options::default() },
            &[],
        );
        srv_a
            .input_with_path_provider(
                10,
                prov_a.link,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &syn,
                RxPacketMetadata::default(),
                0,
                &mut prov_a,
            )
            .unwrap();
        let mut out = [0u8; 2048];
        let (polled, att) = srv_a
            .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut prov_a)
            .unwrap();
        let sa_pkt = polled.packet.expect("stateless SYN-ACK");
        let sa = wire::parse(sa_pkt.ip, &out[..sa_pkt.len]).unwrap();
        srv_a.accept_transmit(10, att.unwrap()).unwrap();
        assert_eq!(sa.options.mss, Some(expected_wire_mss));

        let ack = encode_seg(
            ip_c2s,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                200_001,
                sa.header.sequence.wrapping_add(1),
                ACK,
                65535,
            ),
            Options { timestamps: Some((510, sa.options.timestamps.unwrap().0)), ..Options::default() },
            &[],
        );
        srv_b
            .input_with_path_provider(
                20,
                prov_b.link,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &ack,
                RxPacketMetadata::default(),
                0,
                &mut prov_b,
            )
            .unwrap();
        let sid = srv_b.accept(lb).unwrap();
        let info = srv_b.transport_info(sid).unwrap();
        assert_eq!(
            info.advertised_mss,
            expected_child_mss,
            "issuer_mtu={issuer_mtu} issuer_cap={issuer_route_cap:?} acceptor_cap={acceptor_route_cap:?}"
        );
        // Send a 1400B data segment and verify `received_mss` is capped at `expected_child_mss` (never 1460).
        let payload = vec![0x42u8; 1400];
        let data = encode_seg(
            ip_c2s,
            seg_hdr(
                client_addr.port(),
                server_addr.port(),
                200_001,
                sa.header.sequence.wrapping_add(1),
                ACK | PSH,
                65535,
            ),
            Options { timestamps: Some((520, sa.options.timestamps.unwrap().0)), ..Options::default() },
            &payload,
        );
        srv_b
            .input_with_path_provider(
                30,
                prov_b.link,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &data,
                RxPacketMetadata::default(),
                0,
                &mut prov_b,
            )
            .unwrap();
        let info_after = srv_b.transport_info(sid).unwrap();
        assert_eq!(
            (info_after.advertised_mss, info_after.received_mss),
            (expected_child_mss, expected_child_mss.min(1400)),
            "issuer_mtu={issuer_mtu} issuer_cap={issuer_route_cap:?} acceptor_cap={acceptor_route_cap:?}"
        );
    }
}

#[test]
fn model6_bidirectional_receive_capability_and_config_asymmetry_matrix() {
    // Model #6 upgrade (Universal bidirectional SYN-cookie wire-vs-TCB consistency):
    // Across BOTH receive capability growth (e.g. 1420 -> 1500) AND receive capability shrink
    // (e.g. 1500 -> 1420 IPv4, 1500 -> 1440 IPv6, 1500 -> 1280 IPv6, 9000 -> 1500),
    // across BOTH route policy cap asymmetry AND listener user_mss asymmetry AND
    // unmanaged receive_ip_payload_limit / mss / option asymmetry, across BOTH
    // cross-endpoint AND same-endpoint mid-handshake transitions, and BOTH TS off & TS on:
    //   1) wire SYN-ACK MSS <= issuer effective receive MSS (RFC 9293 §3.7.1),
    //   2) wire SYN-ACK MSS == reconstructed child `advertised_mss` (ZERO divergence!),
    //   3) reconstructed child `received_mss` <= wire SYN-ACK MSS,
    //   4) reconstructed child `send_mss` <= peer SYN MSS (RFC 9293 §3.7.1).
    let keys = [[0x33; 16], [0xcc; 16]];
    let mut violations = Vec::new();
    let mut total_cases = 0usize;

    // Part 1: Managed PathProvider bidirectional receive capability + route policy + user_mss matrix.
    let v4_mtu_pairs: &[(u16, u16)] = &[
        (1420, 1500), // growth (non-table 1380 -> 1460)
        (1390, 1500), // growth (non-table 1350 -> 1460)
        (1440, 1500), // growth (table 1400 -> 1460)
        (1500, 1420), // shrink (1460 -> 1380)  [P2 #14 IPv4]
        (1500, 1390), // shrink (1460 -> 1350)
        (1500, 1440), // shrink (1460 -> 1400)
        (1500, 1500), // equal
        (1420, 1420), // equal non-table
        (9000, 1500), // jumbo shrink (8960 -> 1460)
    ];
    let v6_mtu_pairs: &[(u16, u16)] = &[
        (1440, 1500), // growth (non-table 1380 -> 1440)
        (1280, 1500), // growth (1220 -> 1440)
        (1500, 1440), // shrink (1440 -> 1380)  [P2 #14 IPv6]
        (1500, 1280), // shrink (1440 -> 1220)
        (1500, 1500), // equal
        (9000, 1500), // jumbo shrink (8940 -> 1440)
    ];

    for ipv6 in [false, true] {
        let mtu_pairs = if ipv6 { v6_mtu_pairs } else { v4_mtu_pairs };
        let hdr_overhead = if ipv6 { 60u16 } else { 40u16 };
        let peer_syn_mss = if ipv6 { 1440u16 } else { 1460u16 };
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 55_100), addr6(2, 8080))
        } else {
            (addr4(1, 55_100), addr4(2, 8080))
        };
        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };

        for &(issuer_mtu, acceptor_mtu) in mtu_pairs {
            for &(issuer_cap, acceptor_cap) in &[
                (None, None),
                (Some(1380u16), None),
                (None, Some(1380u16)),
                (Some(1000u16), Some(1400u16)),
                (Some(1400u16), Some(1000u16)),
            ] {
                for &(issuer_user_mss, acceptor_user_mss) in &[
                    (None, None),
                    (Some(1000u16), None),
                    (None, Some(1000u16)),
                ] {
                    for timestamps in [false, true] {
                        for same_ep in [false, true] {
                            total_cases += 1;
                            let make_cfg = |mtu: u16| {
                                let mut cfg = cookie_cfg(SynCookies::Always, timestamps, false, false);
                                if mtu > 1500 {
                                    cfg.connection.mss = 9000;
                                    cfg.connection.receive_ip_payload_limit = 9020;
                                    cfg.connection.send_ip_payload_limit = 9020;
                                }
                                cfg
                            };

                            let mut prov_a = MatrixPathProvider::new(40, server_addr.ip(), false, issuer_mtu);
                            let mut srv_a = make_endpoint(make_cfg(issuer_mtu.max(acceptor_mtu)), 250, 0);
                            srv_a.enable_managed_paths(prov_a.service.context()).unwrap();
                            srv_a.enable_output_reservations().unwrap();
                            srv_a.set_syn_cookie_keys(keys);
                            let la = srv_a.listen(server_addr, 4).unwrap();
                            if let Some(u) = issuer_user_mss {
                                srv_a.set_listener_user_mss(la, Some(u)).unwrap();
                            }
                            if let Some(cap) = issuer_cap {
                                srv_a
                                    .set_destination_route(
                                        0,
                                        client_addr.ip(),
                                        Some(crate::RoutePolicy {
                                            advertised_mss: Some(cap),
                                            ..crate::RoutePolicy::default()
                                        }),
                                    )
                                    .unwrap();
                            }

                            let mut prov_b = MatrixPathProvider::new(41, server_addr.ip(), false, acceptor_mtu);
                            let mut srv_b = make_endpoint(make_cfg(acceptor_mtu), 251, 0);
                            srv_b.enable_managed_paths(prov_b.service.context()).unwrap();
                            srv_b.enable_output_reservations().unwrap();
                            srv_b.set_syn_cookie_keys(keys);
                            let lb = srv_b.listen(server_addr, 4).unwrap();
                            if let Some(u) = acceptor_user_mss {
                                srv_b.set_listener_user_mss(lb, Some(u)).unwrap();
                            }
                            if let Some(cap) = acceptor_cap {
                                srv_b
                                    .set_destination_route(
                                        0,
                                        client_addr.ip(),
                                        Some(crate::RoutePolicy {
                                            advertised_mss: Some(cap),
                                            ..crate::RoutePolicy::default()
                                        }),
                                    )
                                    .unwrap();
                            }

                            let syn = encode_seg(
                                ip_c2s,
                                seg_hdr(client_addr.port(), server_addr.port(), 600_000, 0, SYN, 65535),
                                Options {
                                    mss: Some(peer_syn_mss),
                                    timestamps: timestamps.then_some((900, 0)),
                                    ..Options::default()
                                },
                                &[],
                            );
                            srv_a
                                .input_with_path_provider(
                                    10, prov_a.link, ip_c2s, 0, Ipv4Options::default(), &syn,
                                    RxPacketMetadata::default(), 0, &mut prov_a,
                                )
                                .unwrap();
                            let mut out = [0u8; 2048];
                            let (polled, att) = srv_a
                                .poll_reserved_transmit_with_path_provider(10, &mut out, 32, &mut prov_a)
                                .unwrap();
                            let sa_pkt = polled.packet.expect("stateless SYN-ACK");
                            let sa = wire::parse(sa_pkt.ip, &out[..sa_pkt.len]).unwrap();
                            srv_a.accept_transmit(10, att.unwrap()).unwrap();
                            let wire_mss = sa.options.mss.expect("SYN-ACK MSS option");

                            let issuer_base = issuer_mtu.saturating_sub(hdr_overhead).max(1);
                            let issuer_eff = [Some(issuer_base), issuer_cap, issuer_user_mss]
                                .into_iter()
                                .flatten()
                                .min()
                                .unwrap();
                            if wire_mss > issuer_eff {
                                violations.push(format!(
                                    "[wire_mss > issuer_eff] ipv6={ipv6} mtu={issuer_mtu}->{acceptor_mtu} cap={issuer_cap:?}->{acceptor_cap:?} umss={issuer_user_mss:?}->{acceptor_user_mss:?} ts={timestamps} same_ep={same_ep}: wire={wire_mss} > eff={issuer_eff}"
                                ));
                            }

                            let ack = encode_seg(
                                ip_c2s,
                                seg_hdr(
                                    client_addr.port(),
                                    server_addr.port(),
                                    600_001,
                                    sa.header.sequence.wrapping_add(1),
                                    ACK,
                                    65535,
                                ),
                                Options {
                                    timestamps: timestamps.then(|| (910, sa.options.timestamps.unwrap().0)),
                                    ..Options::default()
                                },
                                &[],
                            );

                            let (target_srv, target_prov, target_l) = if same_ep {
                                prov_a.receive_ip_mtu = acceptor_mtu;
                                srv_a.set_listener_user_mss(la, acceptor_user_mss).unwrap();
                                srv_a
                                    .set_destination_route(
                                        15,
                                        client_addr.ip(),
                                        acceptor_cap.map(|cap| crate::RoutePolicy {
                                            advertised_mss: Some(cap),
                                            ..crate::RoutePolicy::default()
                                        }),
                                    )
                                    .unwrap();
                                (&mut srv_a, &mut prov_a, la)
                            } else {
                                (&mut srv_b, &mut prov_b, lb)
                            };

                            target_srv
                                .input_with_path_provider(
                                    20, target_prov.link, ip_c2s, 0, Ipv4Options::default(), &ack,
                                    RxPacketMetadata::default(), 0, target_prov,
                                )
                                .unwrap();
                            let sid = target_srv.accept(target_l).unwrap();
                            let info = target_srv.transport_info(sid).unwrap();

                            if info.advertised_mss != u32::from(wire_mss) {
                                violations.push(format!(
                                    "[wire_mss != child.advertised_mss] ipv6={ipv6} mtu={issuer_mtu}->{acceptor_mtu} cap={issuer_cap:?}->{acceptor_cap:?} umss={issuer_user_mss:?}->{acceptor_user_mss:?} ts={timestamps} same_ep={same_ep}: wire={wire_mss} child.advertised_mss={}",
                                    info.advertised_mss
                                ));
                            }
                            if info.received_mss > u32::from(wire_mss) {
                                violations.push(format!(
                                    "[received_mss > wire_mss] ipv6={ipv6} mtu={issuer_mtu}->{acceptor_mtu} cap={issuer_cap:?}->{acceptor_cap:?} umss={issuer_user_mss:?}->{acceptor_user_mss:?} ts={timestamps} same_ep={same_ep}: wire={wire_mss} received_mss={}",
                                    info.received_mss
                                ));
                            }
                            if info.mss > u32::from(peer_syn_mss) {
                                violations.push(format!(
                                    "[send_mss > peer_syn_mss] ipv6={ipv6} mtu={issuer_mtu}->{acceptor_mtu} ts={timestamps} same_ep={same_ep}: send_mss={} peer_syn_mss={peer_syn_mss}",
                                    info.mss
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    // Part 2: Unmanaged cross-endpoint config asymmetry (receive_ip_payload_limit shrink/growth,
    // config.connection.mss asymmetry, and TS/SACK/ECN/receive_capacity asymmetry).
    for ipv6 in [false, true] {
        let (client_addr, server_addr) = if ipv6 {
            (addr6(1, 55_200), addr6(2, 8080))
        } else {
            (addr4(1, 55_200), addr4(2, 8080))
        };
        let ip_c2s = IpMetadata { source: client_addr.ip(), destination: server_addr.ip() };
        let peer_syn_mss = if ipv6 { 1440u16 } else { 1460u16 };
        let asym_configs: &[(&str, u16, u16, u16, u16, bool, bool, usize, usize)] = &[
            // (label, iss_rcv_lim, acc_rcv_lim, iss_mss, acc_mss, iss_ts, acc_ts, iss_rcap, acc_rcap)
            ("unmanaged_rcv_limit_shrink", 1480, 1400, 1460, 1460, true, true, 65536, 65536),
            ("unmanaged_rcv_limit_growth", 1400, 1480, 1460, 1460, true, true, 65536, 65536),
            ("unmanaged_mss_shrink", 1480, 1480, 1460, 1200, false, false, 65536, 65536),
            ("unmanaged_mss_growth", 1480, 1480, 1200, 1460, false, false, 65536, 65536),
            ("ts_ecn_sack_asym_on_to_off", 1480, 1480, 1460, 1460, true, false, 65536, 16384),
            ("ts_ecn_sack_asym_off_to_on", 1480, 1480, 1460, 1460, false, true, 16384, 65536),
        ];
        for &(label, iss_rlim, acc_rlim, iss_mss, acc_mss, iss_ts, acc_ts, iss_rcap, acc_rcap) in asym_configs {
            total_cases += 1;
            let mut cfg_a = cookie_cfg(SynCookies::Always, iss_ts, iss_ts, iss_ts);
            cfg_a.connection.receive_ip_payload_limit = iss_rlim;
            cfg_a.connection.mss = iss_mss;
            cfg_a.connection.receive_capacity = iss_rcap;
            let mut cfg_b = cookie_cfg(SynCookies::Always, acc_ts, acc_ts, acc_ts);
            cfg_b.connection.receive_ip_payload_limit = acc_rlim;
            cfg_b.connection.mss = acc_mss;
            cfg_b.connection.receive_capacity = acc_rcap;

            let mut srv_a = make_endpoint(cfg_a, 252, 0);
            srv_a.set_syn_cookie_keys(keys);
            let _la = srv_a.listen(server_addr, 4).unwrap();
            let mut srv_b = make_endpoint(cfg_b, 253, 0);
            srv_b.set_syn_cookie_keys(keys);
            let lb = srv_b.listen(server_addr, 4).unwrap();

            let syn = encode_seg(
                ip_c2s,
                seg_hdr(client_addr.port(), server_addr.port(), 700_000, 0, SYN, 65535),
                Options {
                    mss: Some(peer_syn_mss),
                    timestamps: Some((1234, 0)),
                    window_scale: Some(7),
                    sack_permitted: true,
                    ..Options::default()
                },
                &[],
            );
            srv_a.input(10, ip_c2s, &syn).unwrap();
            let sa_pkts = drain_endpoint(&mut srv_a, 10);
            let sa = wire::parse(sa_pkts[0].0.ip, &sa_pkts[0].1).unwrap();
            let wire_mss = sa.options.mss.expect("SYN-ACK MSS");

            let ack = encode_seg(
                ip_c2s,
                seg_hdr(
                    client_addr.port(),
                    server_addr.port(),
                    700_001,
                    sa.header.sequence.wrapping_add(1),
                    ACK,
                    65535,
                ),
                Options {
                    timestamps: sa.options.timestamps.map(|(tsval, _)| (1244, tsval)),
                    ..Options::default()
                },
                &[],
            );
            srv_b.input(20, ip_c2s, &ack).unwrap();
            let sid = srv_b.accept(lb).unwrap();
            let info = srv_b.transport_info(sid).unwrap();
            if info.advertised_mss != u32::from(wire_mss) {
                violations.push(format!(
                    "[unmanaged wire_mss != child.advertised_mss] ipv6={ipv6} case={label}: wire={wire_mss} child.advertised_mss={}",
                    info.advertised_mss
                ));
            }
            if info.received_mss > u32::from(wire_mss) {
                violations.push(format!(
                    "[unmanaged received_mss > wire_mss] ipv6={ipv6} case={label}: wire={wire_mss} received_mss={}",
                    info.received_mss
                ));
            }
        }
    }

    assert!(total_cases >= 900, "expected broad bidirectional matrix, ran {total_cases}");
    if !violations.is_empty() {
        let count = violations.len();
        // Show up to 2 examples per distinct prefix tag (up to the first `:`) so rare failure
        // categories are never drowned out by frequent ones.
        let mut by_tag: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
        for v in &violations {
            let tag = v.split(']').next().unwrap_or(v.as_str());
            by_tag.entry(tag).or_default().push(v.as_str());
        }
        let mut summary = std::string::String::new();
        for (tag, list) in &by_tag {
            summary.push_str(&alloc::format!("\n--- {tag}] ({} cases) ---\n", list.len()));
            for ex in list.iter().take(6) {
                summary.push_str("  ");
                summary.push_str(ex);
                summary.push('\n');
            }
        }
        panic!(
            "Model #6 bidirectional SYN cookie matrix FAILED across {count}/{total_cases} cases:{summary}"
        );
    }
}

/// A child that a cookie brings needs room for its reserve beside itself and its timestamp ranges.
#[test]
fn a_cookie_child_that_leaves_no_room_for_its_reserve_is_refused() {
    let (client_addr, server_addr) = (addr4(1, 42000), addr4(2, 8080));
    let arrive = |limit: Option<usize>| {
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Always, true, true, true), 101, 1_000_000);
        let listener = srv.listen(server_addr, 4).unwrap();
        srv.set_listener_rx_timestamp_capacity(listener, 100).unwrap();
        let mut cli = make_endpoint(client_cfg(true, true, false, true), 102, 1_000_000);
        cli.connect(1_000_000, client_addr, server_addr).unwrap();
        for (tx, b) in drain_endpoint(&mut cli, 1_000_000) { srv.input(1_000_000, tx.ip, &b).unwrap(); }
        for (tx, b) in drain_endpoint(&mut srv, 1_000_000) { cli.input(1_000_000, tx.ip, &b).unwrap(); }
        if let Some(limit) = limit { srv.config.max_buffer_bytes = limit; }
        for (tx, b) in drain_endpoint(&mut cli, 1_000_000) { srv.input(1_000_000, tx.ip, &b).unwrap(); }
        srv.assert_charge_balanced(0, false);
        (srv.accept(listener).is_ok(), srv.memory_counters().memory_refused_opens, srv.buffer_bytes() + srv.reserve_bytes())
    };
    let (opened, _, needed) = arrive(None);
    assert!(opened);
    assert_eq!(arrive(Some(needed)), (true, 0, needed));
    assert!(matches!(arrive(Some(needed - 1)), (false, 1, _)));
}

/// A child that takes the place of a SYN is made before that one goes. It may use the reserve meanwhile, but not more.
#[test]
fn a_cookie_child_in_the_place_of_a_syn_stays_within_the_limit() {
    let (client_addr, filler_addr, server_addr) = (addr4(1, 49301), addr4(1, 49399), addr4(2, 8080));
    for room in [false, true] {
        let mut srv = make_endpoint(cookie_cfg(SynCookies::Overflow, true, false, true), 132, 1_000_000);
        let listener = srv.listen(server_addr, 0).unwrap();
        // More than the reserve.
        srv.set_listener_rx_timestamp_capacity(listener, 2_000).unwrap();
        let ip = IpMetadata { source: filler_addr.ip(), destination: server_addr.ip() };
        let mss = Options { mss: Some(1460), ..Options::default() };
        let filler = encode_seg(ip, seg_hdr(filler_addr.port(), server_addr.port(), 9_000, 0, SYN, 65535), mss, &[]);
        srv.input(1_000_000, ip, &filler).unwrap();
        drain_endpoint(&mut srv, 1_000_000);
        let mut cli = make_endpoint(client_cfg(true, false, false, true), 133, 1_000_000);
        cli.connect(1_000_000, client_addr, server_addr).unwrap();
        let syn = drain_endpoint(&mut cli, 1_000_000);
        srv.input(1_001_000, syn[0].0.ip, &syn[0].1).unwrap();
        let cookie = drain_endpoint(&mut srv, 1_001_000);
        let reset = encode_seg(ip, seg_hdr(filler_addr.port(), server_addr.port(), 9_001, 0, RST, 0), Options::default(), &[]);
        srv.input(1_002_000, ip, &reset).unwrap();
        drain_endpoint(&mut srv, 1_002_000);
        // The SYN comes again and gets a connection. Then the answer to the cookie arrives.
        srv.input(1_003_000, syn[0].0.ip, &syn[0].1).unwrap();
        let old = drain_endpoint(&mut srv, 1_003_000)[0].0.connection.expect("a connection for the SYN");
        cli.input(1_004_000, cookie[0].0.ip, &cookie[0].1).unwrap();
        let held = srv.buffer_bytes();
        assert!(held > srv.reserve_bytes());
        srv.config.max_buffer_bytes = held + srv.reserve_bytes() + if room { held } else { 0 };
        for (tx, b) in drain_endpoint(&mut cli, 1_004_000) { srv.input(1_005_000, tx.ip, &b).unwrap(); }
        srv.assert_charge_balanced(0, false);
        assert_eq!((srv.connection_exists(old), srv.memory_counters().memory_refused_opens), (!room, u64::from(!room)));
        assert_eq!(srv.accept(listener).is_ok(), room);
    }
}
