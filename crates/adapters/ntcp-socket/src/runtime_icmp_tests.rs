// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::fast_open_tests::{tfo_capture, tfo_deliver};
use super::l2::mock_net::{NetProfile, cid, owner, path_mtu, ptb_checksums, ptb_pair, receive, segment};
use super::tests::new;
use super::*;
use crate::test_support::icmp4_error;

fn icmp_err(p: &[u8], kind: u8, code: u8) -> Vec<u8> {
    icmp4_error(Ipv4Addr::new(192, 0, 2, 254), Ipv4Addr::new(p[12], p[13], p[14], p[15]), kind, code, 0, &p[..28])
}
fn so_error(o: &mut Owner, id: u64) -> i32 { o.execute(id, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value }

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=Real IPv4 packet admission and scheduler dispatch notify the selected socket via SO_ERROR; soft reports retain Established state, cwnd and successful writes. Other connections remain unchanged.
//# Since these Unreachable messages indicate soft error conditions, a
//# TCP implementation MUST NOT abort the connection (MUST-56), and it
//# SHOULD make the information available to the application (SHLD-25).
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# An incoming Parameter Problem message MUST be passed to the transport
//# layer, and it MAY be reported to the user.
fn packet_icmp_error_codes_notify_without_soft_abort_and_isolate_connections() {
    for (kind, code, error, errno) in [
        (3, 0, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH), (3, 1, ntcp::NetworkError::SoftUnreachable, EHOSTUNREACH),
        (11, 0, ntcp::NetworkError::TimeExceeded, ETIMEDOUT), (12, 0, ntcp::NetworkError::ParameterProblem, EPROTO),
        (3, 2, ntcp::NetworkError::HardUnreachable, EHOSTUNREACH), (3, 3, ntcp::NetworkError::HardUnreachable, EHOSTUNREACH),
    ] {
        let (mut a, _, cs, _) = ptb_pair(8);
        let (id, other) = (cid(&a, cs[0]), cid(&a, cs[1]));
        a.execute(cs[0], Op::Write(vec![7; 1460])).unwrap();
        let (pkt, before) = (tfo_capture(&mut a), a.endpoint.transport_info(id).unwrap());
        let fb = icmp_err(&pkt, kind, code);
        assert_eq!(ntcp_icmp::decode_icmp(&fb).unwrap().ipv4_network_error(), Some(error));
        tfo_deliver(&mut a, fb.clone());
        assert!(a.execute(cs[0], Op::Ready).unwrap().value & EPOLLERR != 0 && (so_error(&mut a, cs[0]), so_error(&mut a, cs[0]), so_error(&mut a, cs[1]), a.endpoint.state(other).unwrap()) == (errno, 0, 0, State::Established));
        if error == ntcp::NetworkError::HardUnreachable {
            assert_eq!((a.endpoint.state(id).unwrap(), a.execute(cs[0], Op::Transport(1)).unwrap().bytes[0]), (State::Closed, 7));
        } else {
            assert_eq!((a.endpoint.state(id).unwrap(), a.endpoint.transport_info(id).unwrap().cwnd, path_mtu(&a, cs[0])), (State::Established, before.cwnd, 1500));
            tfo_deliver(&mut a, fb); a.execute(cs[0], Op::Write(vec![8; 1460])).unwrap();
            assert_eq!((segment(&tfo_capture(&mut a)).payload, so_error(&mut a, cs[0])), (&[8; 1460][..], errno));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
//= type=test
//= reason=Validated SourceQuench leaves the full core transport snapshot and application error state unchanged. Wrong address/ports/live sequence are ignored and corrupt checksums fail admission.
//# TCP implementations MUST silently discard any received ICMP Source
//# Quench messages (MUST-55).

//= https://www.rfc-editor.org/rfc/rfc5927#section-6.2
//= type=test
//= reason=Validated ICMPv4 Source Quench leaves the full core transport snapshot, cwnd, and application SO_ERROR/EPOLLERR state completely unchanged.
//# Based on this reasoning, a large number of implementations completely ignore ICMPv4 Source Quench messages meant for TCP connections. This behavior has been implemented in, at least, Linux [Linux] since 2004, and in FreeBSD [FreeBSD], NetBSD [NetBSD], and OpenBSD [OpenBSD] since 2005. However, it must be noted that this behavior violates the requirement in [RFC1122] to react to ICMPv4 Source Quench messages by slowing transmission on the connection.
#[test]
fn packet_icmp_source_quench_and_bad_correlation_do_not_change_transport() {
    let (mut a, _, cs, _) = ptb_pair(8);
    let id = cid(&a, cs[0]); a.execute(cs[0], Op::Write(vec![7; 1460])).unwrap();
    let (pkt, snap) = (tfo_capture(&mut a), a.endpoint.transport_info(id).unwrap());
    tfo_deliver(&mut a, icmp_err(&pkt, 4, 0));
    assert_eq!((a.endpoint.transport_info(id).unwrap(), a.execute(cs[0], Op::Ready).unwrap().value & EPOLLERR, so_error(&mut a, cs[0])), (snap, 0, 0));
    let valid = icmp_err(&pkt, 3, 3);
    for idx in [16, 44, 48, 50, 52] {
        let mut wrong = valid.clone(); wrong[idx] ^= 0x40; if idx == 16 { wrong[40] = wrong[16]; }
        wrong[38..40].fill(0); let sum = ntcp_ip::checksum(&wrong[28..48]); wrong[38..40].copy_from_slice(&sum.to_be_bytes());
        ptb_checksums(&mut wrong); tfo_deliver(&mut a, wrong);
        assert_eq!((a.endpoint.state(id).unwrap(), so_error(&mut a, cs[0])), (State::Established, 0));
    }
    for off in [10, 22, 38] {
        let mut bad = valid.clone(); bad[off] ^= 1; if off == 38 { ptb_checksums(&mut bad); }
        tfo_deliver(&mut a, bad);
        assert_eq!((a.endpoint.state(id).unwrap(), a.endpoint.transport_info(id).unwrap(), so_error(&mut a, cs[0])), (State::Established, snap, 0));
    }
}

#[test]
fn packet_icmp_reserved_retention_edges_and_passive_listener_reports() {
    for (kind, code, hard, quench) in [(3, 1, false, false), (3, 3, true, false), (4, 0, false, true)] {
        let (mut a, mut b, cs, ss) = ptb_pair(1);
        let held = cid(&a, cs[0]); a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap();
        let pkt = tfo_capture(&mut a); assert!(a.endpoint.is_output_reserved(held));
        tfo_deliver(&mut a, icmp_err(&pkt, kind, code));
        assert_eq!(a.egress.as_ref().unwrap().retained_rx(held), !quench);
        if quench { continue; }
        b.execute(ss[1], Op::Write(b"ok".to_vec())).unwrap(); let o = tfo_capture(&mut b); tfo_deliver(&mut a, o);
        assert_eq!(a.execute(cs[1], Op::Read(8)).unwrap().bytes, b"ok");
        for _ in 0..2 { a.test_now = Some(a.now() + 1000); tfo_capture(&mut a); }
        receive(&mut a);
        assert!(a.endpoint.state(held).unwrap() == if hard { State::Closed } else { State::Established } && so_error(&mut a, cs[0]) != 0 && so_error(&mut a, cs[1]) == 0);
    }
    let (mut a, _, cs, _) = ptb_pair(1);
    let (old, tuple) = (cid(&a, cs[0]), a.endpoint.tuple(cid(&a, cs[0])).unwrap());
    a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap(); let pkt = tfo_capture(&mut a);
    tfo_deliver(&mut a, icmp_err(&pkt, 3, 3));
    for _ in 0..2 { a.test_now = Some(a.now() + 1000); tfo_capture(&mut a); }
    assert!(a.endpoint.network_error(a.now(), tuple, segment(&pkt).header.sequence, ntcp::NetworkError::HardUnreachable).unwrap());
    a.endpoint.release(old).unwrap(); a.remove_socket(cs[0]);
    let repl = new(&mut a, SOCK_NONBLOCK); a.execute(repl, Op::Bind(tuple.local)).unwrap();
    assert_eq!(a.execute(repl, Op::Connect(tuple.remote)).unwrap_err(), EINPROGRESS);
    let (id, syn) = (cid(&a, repl), tfo_capture(&mut a));
    a.egress.as_mut().unwrap().replace_retained_rx(old, &icmp_err(&syn, 3, 3)); receive(&mut a);
    assert_eq!((a.endpoint.state(id).unwrap(), so_error(&mut a, repl)), (State::SynSent, 0));

    for code in [1, 3] {
        let (mut a, mut b) = (owner(1, NetProfile::Pipeline, 8), owner(2, NetProfile::Pipeline, 8));
        let (l, c) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
        b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(1)).unwrap();
        assert_eq!(a.execute(c, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let syn = tfo_capture(&mut a); tfo_deliver(&mut b, syn);
        let sa = tfo_capture(&mut b); tfo_deliver(&mut b, icmp_err(&sa, 3, code));
        assert!(b.execute(l, Op::Ready).unwrap().value & EPOLLERR != 0 && so_error(&mut b, l) == EHOSTUNREACH);
        tfo_deliver(&mut a, sa); let ack = tfo_capture(&mut a); tfo_deliver(&mut b, ack);
        if code == 1 { let acc = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; assert_eq!(b.endpoint.state(cid(&b, acc)).unwrap(), State::Established); }
        else { assert_eq!(segment(&tfo_capture(&mut b)).header.flags, ntcp::wire::RST); }
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# A host SHOULD generate Parameter Problem messages.
#[test]
fn socket_rx_originates_icmpv4_parameter_problem_for_ts_overflow_and_reserved_flag() {
    use super::l2::mock_net::mock_io;

    let local = Ipv4Addr::new(192, 0, 2, 1);
    let remote = Ipv4Addr::new(192, 0, 2, 2);
    let to_us = ntcp::IpMetadata { source: remote.into(), destination: local.into() };
    let from_us = ntcp::IpMetadata { source: local.into(), destination: remote.into() };

    let build_ipv4 = |id: u16, flags: u16, opts: &[u8], payload: &[u8]| -> Vec<u8> {
        let padded = opts.len().div_ceil(4) * 4;
        let ihl = 20 + padded;
        let total = ihl + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x40 | (ihl / 4) as u8;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6..8].copy_from_slice(&flags.to_be_bytes());
        p[8] = 64;
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&remote.octets());
        p[16..20].copy_from_slice(&local.octets());
        p[20..20 + opts.len()].copy_from_slice(opts);
        let sum = ntcp_ip::checksum(&p[..ihl]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p[ihl..].copy_from_slice(payload);
        p
    };
    let wrap_eth = |dst: [u8; 6], ip: &[u8]| -> Vec<u8> {
        let mut f = vec![0u8; (14 + ip.len()).max(60)];
        f[..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
        f[14..14 + ip.len()].copy_from_slice(ip);
        f
    };
    let take_param_problem = |o: &mut Owner, inv: &[u8]| -> u8 {
        o.service_egress().unwrap();
        let st = mock_io(o).clone();
        let mut guard = st.lock().unwrap();
        assert_eq!(guard.sent.len(), 1, "expected exactly one ICMPv4 reply frame");
        let frame = guard.sent.pop_front().unwrap();
        let eth = ntcp_ethernet::parse_ethernet(&frame).unwrap();
        let parsed = ntcp_ip::parse(eth.payload, false).unwrap();
        assert_eq!((parsed.ip, parsed.protocol), (from_us, 1));
        let m = parsed.payload;
        let q = (m.len() - 8).min(inv.len());
        assert_eq!(
            (&m[..2], ntcp_icmp::checksum(m), &m[5..8], &m[8..8 + q]),
            (&[12, 0][..], 0, &[0, 0, 0][..], &inv[..q])
        );
        m[4]
    };

    let mut a = owner(1, NetProfile::Pipeline, 8);
    a.test_now = Some(1_000_000);
    let mut rx_buf = vec![0u8; 65549];

    // 1. Unfragmented IPv4 packet with overflowing Timestamp option (overflow == 15):
    // 2 leading NOPs + TS(kind=68, len=8, ptr=9, oflw=15|flags=0) -> pointer = 20 + 2 + 3 = 25.
    let ts_opts = [1u8, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1];
    let ts_pkt = build_ipv4(1, 0x4000, &ts_opts, &[0u8; 16]);
    mock_io(&a).lock().unwrap().push_rx(wrap_eth([2, 0, 0, 0, 0, 1], &ts_pkt));
    a.receive_batch(&mut rx_buf).unwrap();
    assert_eq!(take_param_problem(&mut a, &ts_pkt), 25);

    // 2. Post-reassembly IPv4 Timestamp overflow == 15 through ntcp-socket receive_batch.
    a.test_now = Some(3_000_000);
    let frag0 = build_ipv4(77, 0x2000, &ts_opts, &[0x11; 16]); // MF=1, offset=0
    let frag1 = build_ipv4(77, 0x0002, &[], &[0x22; 16]); // MF=0, offset=16 (2*8)
    let mut reasm_expected = build_ipv4(77, 0x0000, &ts_opts, &[&[0x11u8; 16][..], &[0x22u8; 16][..]].concat());
    // Reassembled header has MF=0, DF=0, offset=0, id=77.
    reasm_expected[10..12].fill(0);
    let rsum = ntcp_ip::checksum(&reasm_expected[..32]);
    reasm_expected[10..12].copy_from_slice(&rsum.to_be_bytes());
    mock_io(&a).lock().unwrap().push_rx(wrap_eth([2, 0, 0, 0, 0, 1], &frag0));
    a.receive_batch(&mut rx_buf).unwrap();
    a.service_egress().unwrap();
    assert!(mock_io(&a).lock().unwrap().sent.is_empty());
    mock_io(&a).lock().unwrap().push_rx(wrap_eth([2, 0, 0, 0, 0, 1], &frag1));
    a.receive_batch(&mut rx_buf).unwrap();
    assert_eq!(take_param_problem(&mut a, &reasm_expected), 25);

    // 3. Direct input_link path (non-scheduled) also runs receive_processed and queues Type 12.
    a.test_now = Some(5_000_000);
    a.input_link(0, &ts_pkt, Default::default(), None, false);
    assert_eq!(take_param_problem(&mut a, &ts_pkt), 25);

    // 4. Ethernet-framed valid-checksum IPv4 reserved flag bit 0x8000 emits Type 12 pointer 6.
    a.test_now = Some(7_000_000);
    let evil = build_ipv4(2, 0xc000, &[], &[0x33; 16]);
    mock_io(&a).lock().unwrap().push_rx(wrap_eth([2, 0, 0, 0, 0, 1], &evil));
    a.receive_batch(&mut rx_buf).unwrap();
    assert_eq!(take_param_problem(&mut a, &evil), 6);

    // 5. Bad-checksum 0x8000 and Ethernet multicast/broadcast 0x8000 stay silent drops.
    a.test_now = Some(9_000_000);
    let mut bad_evil = evil.clone();
    bad_evil[10] ^= 1;
    mock_io(&a).lock().unwrap().push_rx(wrap_eth([2, 0, 0, 0, 0, 1], &bad_evil));
    mock_io(&a).lock().unwrap().push_rx(wrap_eth(ntcp_ethernet::BROADCAST, &evil));
    a.receive_batch(&mut rx_buf).unwrap();
    a.service_egress().unwrap();
    assert!(mock_io(&a).lock().unwrap().sent.is_empty());
    let _ = to_us;
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2
//= type=test
//# An ICMP error message MUST NOT be sent as the result of
//# receiving:
//#
//# *    an ICMP error message, or
//#
//# *    a datagram destined to an IP broadcast or IP multicast
//#      address, or
//#
//# *    a datagram sent as a link-layer broadcast, or
//#
//# *    a non-initial fragment, or
//#
//# *    a datagram whose source address does not define a single
//#      host -- e.g., a zero address, a loopback address, a
//#      broadcast address, a multicast address, or a Class E
//#      address.
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# A host SHOULD generate Parameter Problem messages.
#[test]
fn socket_rx_suppresses_icmpv4_parameter_problem_for_directed_broadcast_sources() {
    use super::l2::mock_net::mock_io;

    let local = Ipv4Addr::new(192, 0, 2, 1);
    let unicast_peer = Ipv4Addr::new(192, 0, 2, 2);
    let directed_bcast = Ipv4Addr::new(192, 0, 2, 255);
    let subnet_zero = Ipv4Addr::new(192, 0, 2, 0);

    let build_ipv4 = |src: Ipv4Addr, id: u16, flags: u16, opts: &[u8], payload: &[u8]| -> Vec<u8> {
        let padded = opts.len().div_ceil(4) * 4;
        let ihl = 20 + padded;
        let total = ihl + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x40 | (ihl / 4) as u8;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6..8].copy_from_slice(&flags.to_be_bytes());
        p[8] = 64;
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&local.octets());
        p[20..20 + opts.len()].copy_from_slice(opts);
        let sum = ntcp_ip::checksum(&p[..ihl]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p[ihl..].copy_from_slice(payload);
        p
    };
    let wrap_eth = |ip: &[u8]| -> Vec<u8> {
        let mut f = vec![0u8; (14 + ip.len()).max(60)];
        f[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
        f[14..14 + ip.len()].copy_from_slice(ip);
        f
    };
    let ts_opts = [1u8, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1];
    let mut rx_buf = vec![0u8; 65549];

    // 1. Resolution::Fixed (single 0.0.0.0/0 route + set_link_ipv4_subnet from port.subnet /24).
    let mut fixed = owner(1, NetProfile::Pipeline, 8);
    fixed.test_now = Some(1_000_000);
    for bad_src in [directed_bcast, subnet_zero] {
        let evil = build_ipv4(bad_src, 1, 0xc000, &[], &[0x33; 16]);
        let ts_ovf = build_ipv4(bad_src, 2, 0x4000, &ts_opts, &[0x44; 16]);
        let frag0 = build_ipv4(bad_src, 3, 0x2000, &ts_opts, &[0x11; 16]);
        let frag1 = build_ipv4(bad_src, 3, 0x0002, &[], &[0x22; 16]);

        mock_io(&fixed).lock().unwrap().push_rx(wrap_eth(&evil));
        mock_io(&fixed).lock().unwrap().push_rx(wrap_eth(&ts_ovf));
        mock_io(&fixed).lock().unwrap().push_rx(wrap_eth(&frag0));
        mock_io(&fixed).lock().unwrap().push_rx(wrap_eth(&frag1));
        fixed.receive_batch(&mut rx_buf).unwrap();
        fixed.input_link(0, &evil, Default::default(), None, false);
        fixed.input_link(0, &ts_ovf, Default::default(), None, false);
    }
    fixed.service_egress().unwrap();
    assert!(mock_io(&fixed).lock().unwrap().sent.is_empty(), "directed-broadcast/subnet-zero sources must not trigger ICMPv4 Parameter Problem");
    assert_eq!(fixed.host().icmp_output_counters().errors, 0);

    // Control: unicast source on the same /24 still emits ICMPv4 Type 12 Code 0.
    fixed.test_now = Some(3_000_000);
    let ok_evil = build_ipv4(unicast_peer, 4, 0xc000, &[], &[0x55; 16]);
    mock_io(&fixed).lock().unwrap().push_rx(wrap_eth(&ok_evil));
    fixed.receive_batch(&mut rx_buf).unwrap();
    fixed.service_egress().unwrap();
    let frame = mock_io(&fixed).lock().unwrap().sent.pop_front().expect("unicast source emits Type 12");
    let parsed = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&frame).unwrap().payload, false).unwrap();
    assert_eq!((parsed.ip.destination, parsed.protocol, &parsed.payload[..2], parsed.payload[4]), (unicast_peer.into(), 1, &[12, 0][..], 6));

    // 2. Resolution::Static (next_hop_mac: None -> 192.0.2.0/24 OnLink route + static neighbor).
    let mut cfg = SocketConfig::new("external", local, 128 << 20);
    cfg.io.prefix = Some(24);
    cfg.io.neighbors.push((unicast_peer.into(), [2, 0, 0, 0, 0, 2]));
    cfg.io.neighbors.push((directed_bcast.into(), [2, 0, 0, 0, 0, 0xff]));
    let (io, wire) = crate::test_support::MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
    let mut resolving = Owner::external_backend(
        &cfg,
        crate::EthernetPacketIo { io: Box::new(io), local_mac: [2, 0, 0, 0, 0, 1], next_hop_mac: None },
    )
    .unwrap();
    resolving.test_now = Some(1_000_000);
    for bad_src in [directed_bcast, subnet_zero] {
        let evil = build_ipv4(bad_src, 10, 0xc000, &[], &[0x66; 16]);
        let ts_ovf = build_ipv4(bad_src, 11, 0x4000, &ts_opts, &[0x77; 16]);
        wire.lock().unwrap().push_rx(wrap_eth(&evil));
        wire.lock().unwrap().push_rx(wrap_eth(&ts_ovf));
        resolving.receive_batch(&mut rx_buf).unwrap();
    }
    resolving.service_egress().unwrap();
    assert!(wire.lock().unwrap().sent.is_empty(), "Resolution::Static must suppress directed-broadcast Parameter Problem");

    resolving.test_now = Some(3_000_000);
    let ok_ts = build_ipv4(unicast_peer, 12, 0x4000, &ts_opts, &[0x88; 16]);
    wire.lock().unwrap().push_rx(wrap_eth(&ok_ts));
    resolving.receive_batch(&mut rx_buf).unwrap();
    resolving.service_egress().unwrap();
    let frame = wire.lock().unwrap().sent.pop_front().expect("unicast source on Static port emits Type 12");
    let parsed = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&frame).unwrap().payload, false).unwrap();
    assert_eq!((parsed.ip.destination, parsed.protocol, &parsed.payload[..2], parsed.payload[4]), (unicast_peer.into(), 1, &[12, 0][..], 25));
}
