use super::common::{
    MDL, SECOND as S, STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, Side, drain_icmp_frames,
    drain_icmp_one as drain, echo_packet, icmp_in, input_plain, ip_meta, make_full_side, open_udp,
    p_snap, router_icmp_q, router_ptb, std_datagrams, svc, u_path, udp_dgram_sub,
};
use super::*;
use std::{format, string::String};

const FRAG: UdpSend = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };

fn wire_fl(pkt: &[u8]) -> u32 {
    (u32::from(pkt[1] & 0x0f) << 16) | (u32::from(pkt[2]) << 8) | u32::from(pkt[3])
}

fn send_3000(a: &mut Side, now: u64, flow: UdpFlowId) -> Vec<Vec<u8>> {
    let (rep, sent) = udp_dgram_sub(a, now, flow, None, Some(FRAG), &[0x6b; 3000]);
    assert!(rep.unwrap().fragments > 1);
    sent
}

fn eff(a: &mut Side, flow: UdpFlowId) -> u32 {
    a.0.udp_datagram_limits(&a.1, flow, None, Some(FRAG)).unwrap().effective_size
}

fn echo_reply_for(probe_pkt: &[u8]) -> (u32, usize, Vec<u8>) {
    let p = ntcp_ip6::parse_fragment(probe_pkt).unwrap();
    assert!(p.fragment.is_none() && p.protocol == 58);
    let e = ntcp_icmp::decode_echo(p.ip, p.payload).unwrap();
    assert_eq!(e.kind, ntcp_icmp::EchoKind::Request);
    let reply = echo_packet(ip_meta(p.ip.destination, p.ip.source), ntcp_icmp::EchoKind::Reply, e.identifier, e.sequence, e.data);
    (wire_fl(probe_pkt), probe_pkt.len(), reply)
}

#[test]
fn ipv6_udp_adjunct_probes_match_flow_label_and_isolate_positive_confirmations() {
    let (local, remote) = addresses(true);
    let local2: SocketAddr = "[2001:db8::1]:1001".parse().unwrap();

    // 1. Astra reproducer: sending a 3000B IPv6 UDP datagram with non-zero Flow Label fl1
    //    must probe with the EXACT SAME Flow Label fl1 (not 0), enlarge only fl1, and never
    //    enlarge a second IPv6 UDP flow f2 (distinct Flow Label fl2 != fl1) on the same PathId.
    let mut a = make_full_side(local, 460, config(2), std_datagrams(1024, false, 4), STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY);
    let f1 = open_udp(&mut a, local, Some(remote), 0);
    let f2 = open_udp(&mut a, local2, Some(remote), 0);
    let path = u_path(&mut a, f1);
    assert_eq!(u_path(&mut a, f2), path);

    let mut now = MDL + 1;
    let first = send_3000(&mut a, now, f1);
    let fl1 = wire_fl(&first[0]);
    assert!((1..=0x000F_FFFF).contains(&fl1));
    assert_eq!(first.iter().map(Vec::len).collect::<Vec<_>>(), vec![1280, 1280, 592]);
    assert!(first.iter().all(|f| wire_fl(f) == fl1));

    let mut probe_sizes = Vec::new();
    while let Some(pkt) = drain(&mut a, now) {
        let (fl, len, reply) = echo_reply_for(&pkt);
        assert_eq!(fl, fl1, "adjunct probe for labeled IPv6 UDP flow must carry its Flow Label, not 0");
        probe_sizes.push(len);
        now += S / 10;
        assert!(matches!(
            icmp_in(&mut a, now, &reply),
            IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Confirmed { size, .. })) if size as usize == len
        ));
    }
    assert_eq!(probe_sizes, vec![1390, 1445, 1473, 1487, 1494]);
    assert_eq!(a.0.adjunct_confirmed_for(path, fl1), 1494);
    assert_eq!(a.0.adjunct_confirmed_for(path, 0), 0);

    // f1's own fragments now enlarge to 1488/1488/176 with fl1.
    let enlarged = send_3000(&mut a, now, f1);
    assert_eq!(enlarged.iter().map(Vec::len).collect::<Vec<_>>(), vec![1488, 1488, 176]);
    assert!(enlarged.iter().all(|f| wire_fl(f) == fl1));

    // f2 shares the same PathId but has a distinct non-zero Flow Label fl2:
    // f1's fl1-confirmed probes MUST NOT enlarge f2 beyond 1280!
    assert_eq!(eff(&mut a, f2), 1280);
    let f2_frags = send_3000(&mut a, now, f2);
    let fl2 = wire_fl(&f2_frags[0]);
    assert!((1..=0x000F_FFFF).contains(&fl2) && fl2 != fl1);
    assert_eq!(f2_frags.iter().map(Vec::len).collect::<Vec<_>>(), vec![1280, 1280, 592]);
    assert!(f2_frags.iter().all(|f| wire_fl(f) == fl2));
    // f2's own adjunct probes carry fl2 (not fl1 and not 0).
    while let Some(pkt) = drain(&mut a, now) {
        let (fl, _len, reply) = echo_reply_for(&pkt);
        assert_eq!(fl, fl2);
        now += S / 10;
        icmp_in(&mut a, now, &reply);
    }
    assert_eq!(a.0.adjunct_confirmed_for(path, fl2), 1494);
    assert_eq!(eff(&mut a, f2), 1494);

    // 2. Negative PTB reduction still applies across all flows on the path AND invalidates
    //    pre-PTB confirmations so f1 later raising PathService cannot resurrect f2's stale 1494.
    let f1_pkt = send_3000(&mut a, now, f1).remove(0);
    assert!(matches!(
        icmp_in(&mut a, now + 1, &router_icmp_q(&f1_pkt, (2, 0), 1350, 64)),
        IcmpDispatch::Completed(IcmpOutcome::Advice { published: Some(path::EstimateChange::Decreased), .. })
    ));
    svc(&mut a, now + 2);
    assert_eq!((eff(&mut a, f1), eff(&mut a, f2)), (1280, 1280));
    assert_eq!((a.0.adjunct_confirmed_for(path, fl1), a.0.adjunct_confirmed_for(path, fl2)), (0, 0));

    // Wait out the 600s hold; trigger demand ONLY on f1 and confirm a probe above 1350.
    now = p_snap(&a, path).retry_not_before();
    send_3000(&mut a, now, f1);
    while let Some(pkt) = drain(&mut a, now) {
        let (fl, _, reply) = echo_reply_for(&pkt);
        assert_eq!(fl, fl1);
        now += S / 10;
        icmp_in(&mut a, now, &reply);
    }
    // PathService raised via f1's probes, enlarging f1, while f2 stays at 1280!
    assert!(eff(&mut a, f1) > 1350);
    assert_eq!(eff(&mut a, f2), 1280);
    assert_eq!(send_3000(&mut a, now, f2).iter().map(Vec::len).collect::<Vec<_>>(), vec![1280, 1280, 592]);

    // 3. Unlabeled (flow_label == 0) Echo probes driven by fragmented ICMPv6 Echo Replies
    //    enlarge ONLY unlabeled Echo Replies (flow_label == 0) and NEVER enlarge a labeled
    //    IPv6 UDP flow beyond 1280!
    let mut lim = std_datagrams(1024, false, 4);
    lim.peer_reassembly_ipv6 = Some(4000);
    let mut b = make_full_side(local, 461, config(2), lim, STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY);
    let f3 = open_udp(&mut b, local, Some(remote), 0);
    let b_path = u_path(&mut b, f3);
    let mut t = MDL + 1;

    // Trigger fragmented ICMPv6 Echo Reply (flow_label == 0) -> creates (b_path, 0) demand.
    let big_req = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 0x4444, 1, &[0xab; 2000]);
    for frag in super::common::fragment_packet(&big_req, 11, 1280) {
        input_plain(&mut b, t, &frag).unwrap();
    }
    let echo_reply_frags = drain_icmp_frames(&mut b, t).unwrap().unwrap();
    assert!(echo_reply_frags.len() > 1 && echo_reply_frags.iter().all(|f| wire_fl(f) == 0 && f.len() <= 1280));

    // Confirm all 5 unlabeled (flow_label == 0) Echo probes.
    let mut unlabeled_sizes = Vec::new();
    while let Some(pkt) = drain(&mut b, t) {
        let (fl, len, reply) = echo_reply_for(&pkt);
        assert_eq!(fl, 0, "Echo-driven adjunct probes remain unlabeled (flow_label == 0)");
        unlabeled_sizes.push(len);
        t += S / 10;
        assert!(matches!(
            icmp_in(&mut b, t, &reply),
            IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Confirmed { size, .. })) if size as usize == len
        ));
    }
    assert_eq!(unlabeled_sizes, vec![1390, 1445, 1473, 1487, 1494]);
    assert_eq!(b.0.adjunct_confirmed_for(b_path, 0), 1494);

    // Subsequent unlabeled Echo Reply DOES enlarge to 1488-byte first fragment...
    let big_req2 = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 0x4444, 2, &[0xcd; 2000]);
    for frag in super::common::fragment_packet(&big_req2, 12, 1280) {
        input_plain(&mut b, t, &frag).unwrap();
    }
    let echo_reply_frags2 = drain_icmp_frames(&mut b, t).unwrap().unwrap();
    assert_eq!(echo_reply_frags2[0].len(), 1488);
    assert!(echo_reply_frags2.iter().all(|f| wire_fl(f) == 0));

    // ...while labeled IPv6 UDP flow f3 (flow_label != 0) MUST NOT be enlarged by those
    // unlabeled (flow_label == 0) Echo probes!
    assert_eq!(eff(&mut b, f3), 1280);
    let f3_frags = send_3000(&mut b, t, f3);
    let fl3 = wire_fl(&f3_frags[0]);
    assert!((1..=0x000F_FFFF).contains(&fl3));
    assert_eq!(f3_frags.iter().map(Vec::len).collect::<Vec<_>>(), vec![1280, 1280, 592]);
    assert!(f3_frags.iter().all(|f| wire_fl(f) == fl3));
    // And an unconnected IPv6 UDP flow querying udp_datagram_limits before any send also
    // stays at 1280 (never reads flow_label == 0 Echo confirmation!).
    let fu = open_udp(&mut b, local2, None, 0);
    assert_eq!(
        b.0.udp_datagram_limits(&b.1, fu, Some(remote.ip()), Some(FRAG)).unwrap().effective_size,
        1280
    );
}

#[test]
fn adjunct_ptb_above_confirmed_preserves_confirmed_bound_while_ptb_below_invalidates() {
    let (local, remote) = addresses(false);
    let mut a = make_full_side(local, 462, config(2), std_datagrams(1024, false, 4), STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY);
    let flow = open_udp(&mut a, local, Some(remote), 0);
    let path = u_path(&mut a, flow);

    let mut now = MDL + 1;
    let initial = send_3000(&mut a, now, flow);
    assert!(initial[..initial.len() - 1].iter().all(|f| f.len() == 1020));

    // Confirm first IPv4 adjunct probe (1262 bytes).
    let p1 = drain(&mut a, now).unwrap();
    assert_eq!(p1.len(), 1262);
    let parsed1 = ntcp_ip::parse_fragment(&p1, false).unwrap();
    assert!(parsed1.fragmentation.is_complete() && parsed1.fragmentation.dont_fragment && parsed1.protocol == 1);
    let echo1 = ntcp_icmp::decode_echo(parsed1.ip, parsed1.payload).unwrap();
    assert_eq!(echo1.kind, ntcp_icmp::EchoKind::Request);
    let reply1 = echo_packet(ip_meta(parsed1.ip.destination, parsed1.ip.source), ntcp_icmp::EchoKind::Reply, echo1.identifier, echo1.sequence, echo1.data);
    now += S / 10;
    assert!(matches!(
        icmp_in(&mut a, now, &reply1),
        IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::Confirmed { size: 1262, .. }))
    ));
    assert_eq!(a.0.adjunct_confirmed_for(path, 0), 1262);
    assert_eq!(a.0.connectionless_size_for(p_snap(&a, path), Some(0)).unwrap(), 1262);
    assert_eq!(eff(&mut a, flow), 1262);

    // Oversized probe (1381 bytes) draws a router PTB(1280): because 1280 >= 1262,
    // discovering the 1280 path ceiling must preserve the already-confirmed 1262 bound.
    let p2 = drain(&mut a, now).unwrap();
    assert_eq!(p2.len(), 1381);
    now += S / 10;
    assert_eq!(
        icmp_in(&mut a, now, &router_ptb(&p2, 1280)),
        IcmpDispatch::Completed(IcmpOutcome::Probe(ProbeOutcome::TooBig {
            size: 1381,
            mtu: Some(1280),
            published: Some(path::EstimateChange::Decreased),
        }))
    );
    let snap = p_snap(&a, path);
    assert!(snap.negative_revision() > 0);
    assert_eq!(snap.ip_packet_budget().unwrap(), 1280);
    assert_eq!(a.0.adjunct_confirmed_for(path, 0), 1262);
    assert_eq!(a.0.connectionless_size_for(snap, Some(0)).unwrap(), 1262);
    assert_eq!(eff(&mut a, flow), 1262);

    // Subsequent IPv4 fragmented datagram stays at 1260-byte fragments (not 1020).
    let after_1280 = send_3000(&mut a, now, flow);
    assert!(after_1280[..after_1280.len() - 1].iter().all(|f| f.len() == 1260));
    assert!(!after_1280.last().unwrap().is_empty() && after_1280.last().unwrap().len() <= 1260);

    // A subsequent PTB(1200) strictly below 1262 must immediately invalidate confirmed to 0
    // (at trusted_decrease publication time, even before service_changes/service_adjunct).
    now += S / 10;
    assert!(matches!(
        icmp_in(&mut a, now, &router_ptb(&after_1280[0], 1200)),
        IcmpDispatch::Completed(IcmpOutcome::Advice { published: Some(path::EstimateChange::Decreased), .. })
    ));
    let snap2 = p_snap(&a, path);
    assert_eq!(snap2.ip_packet_budget().unwrap(), 1200);
    assert_eq!(a.0.adjunct_confirmed_for(path, 0), 0);
    assert_eq!(a.0.connectionless_size_for(snap2, Some(0)).unwrap(), 1024);
    assert_eq!(eff(&mut a, flow), 1024);
    svc(&mut a, now + 1);
    assert_eq!(a.0.adjunct_confirmed_for(path, 0), 0);
    let after_1200 = send_3000(&mut a, now + 1, flow);
    assert!(after_1200[..after_1200.len() - 1].iter().all(|f| f.len() == 1020));
}

#[test]
fn unconnected_ipv6_udp_app_probe_confirmations_are_isolated_per_flow_label() {
    let (local, remote) = addresses(true);
    let port_a = SocketAddr::new(remote.ip(), 8080);
    let port_b = SocketAddr::new(remote.ip(), 8081);
    let mut a = make_full_side(local, 463, config(2), std_datagrams(1024, false, 4), STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY);
    let flow = open_udp(&mut a, local, None, 0);
    let now = MDL + 1;

    // Confirm a 1494-byte application probe on port 8080 (Flow Label fl1).
    let probe_mode = UdpSend { mode: UdpSendMode::Probe, peer_capability: Some(4000) };
    let (probe_res, probe_sent) = udp_dgram_sub(&mut a, now, flow, Some(port_a), Some(probe_mode), &[0xaa; 1494 - 48]);
    assert_eq!((probe_sent.len(), probe_sent[0].len()), (1, 1494));
    let fl1 = wire_fl(&probe_sent[0]);
    assert!((1..=0x000F_FFFF).contains(&fl1));
    let receipt = probe_res.unwrap().probe.unwrap().receipt.unwrap();
    let rep = a.0.udp_report_probe(now + 1, flow, receipt, UdpProbeOutcome::Success, None).unwrap();
    assert_eq!(rep.bounds.confirmed, Some(1494));

    // Port 8080 (fl1) uses its confirmed 1494-byte size -> [1488, 1488, 176].
    let (res_a, frags_a) = udp_dgram_sub(&mut a, now + 2, flow, Some(port_a), Some(FRAG), &[0x6b; 3000]);
    assert!(res_a.unwrap().fragments == 3);
    assert_eq!(frags_a.iter().map(Vec::len).collect::<Vec<_>>(), vec![1488, 1488, 176]);
    assert!(frags_a.iter().all(|f| wire_fl(f) == fl1));

    // Port 8081 (fl2 != fl1) on the SAME IPv6 address and PathId MUST stay at 1280 -> [1280, 1280, 592].
    let (res_b, frags_b) = udp_dgram_sub(&mut a, now + 3, flow, Some(port_b), Some(FRAG), &[0x6b; 3000]);
    assert!(res_b.unwrap().fragments == 3);
    let fl2 = wire_fl(&frags_b[0]);
    assert!((1..=0x000F_FFFF).contains(&fl2) && fl2 != fl1);
    assert_eq!(frags_b.iter().map(Vec::len).collect::<Vec<_>>(), vec![1280, 1280, 592]);
    assert!(frags_b.iter().all(|f| wire_fl(f) == fl2));

    // Returning to port 8080 (fl1) still uses fl1's confirmed 1494-byte size.
    let (_, frags_a2) = udp_dgram_sub(&mut a, now + 4, flow, Some(port_a), Some(FRAG), &[0x6b; 3000]);
    assert_eq!(frags_a2.iter().map(Vec::len).collect::<Vec<_>>(), vec![1488, 1488, 176]);
    assert!(frags_a2.iter().all(|f| wire_fl(f) == fl1));

    // Also verify a receipt issued for port 8080 (fl1) reported AFTER sending to port 8081 (fl2)
    // still binds to fl1 and never enlarges fl2.
    let (p2_res, p2_sent) = udp_dgram_sub(&mut a, now + 5, flow, Some(port_a), Some(probe_mode), &[0xbb; 1480 - 48]);
    assert_eq!(wire_fl(&p2_sent[0]), fl1);
    let receipt2 = p2_res.unwrap().probe.unwrap().receipt.unwrap();
    let _ = udp_dgram_sub(&mut a, now + 6, flow, Some(port_b), Some(FRAG), &[0x6b; 100]);
    a.0.udp_report_probe(now + 7, flow, receipt2, UdpProbeOutcome::Success, None).unwrap();
    let (_, frags_b2) = udp_dgram_sub(&mut a, now + 8, flow, Some(port_b), Some(FRAG), &[0x6b; 3000]);
    assert_eq!(frags_b2.iter().map(Vec::len).collect::<Vec<_>>(), vec![1280, 1280, 592]);
}

#[test]
fn unconnected_ipv6_udp_datagram_limits_buffer_len_fits_all_destination_ports() {
    let (local, remote) = addresses(true);
    let port_a = SocketAddr::new(remote.ip(), 8080);
    let port_b = SocketAddr::new(remote.ip(), 8081);
    let mut a = make_full_side(local, 464, config(2), std_datagrams(1024, false, 4), STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY);
    let flow = open_udp(&mut a, local, None, 0);
    let mut now = MDL + 1;

    // Drive adjunct confirmation to 1494 on port A (and also confirm app probe on port A).
    let (rep_a, frags_a) = udp_dgram_sub(&mut a, now, flow, Some(port_a), Some(FRAG), &[0x6b; 3000]);
    assert!(rep_a.unwrap().fragments == 3);
    let fl_a = wire_fl(&frags_a[0]);
    while let Some(pkt) = drain(&mut a, now) {
        let (fl, _, reply) = echo_reply_for(&pkt);
        assert_eq!(fl, fl_a);
        now += S / 10;
        icmp_in(&mut a, now, &reply);
    }
    let path = a.0.udp_path_limits(&a.1, flow, Some(remote.ip())).unwrap().path;
    assert_eq!(a.0.adjunct_confirmed_for(path, fl_a), 1494);

    // Query udp_datagram_limits without a destination port: MUST report conservative 1280
    // effective_size (never port A's 1494) and a buffer_len() large enough for BOTH:
    // - 1300B to unconfirmed port B (needs fragmentation: 1280 + 8 + 1300 = 2588 > 1348), and
    // - 3000B to confirmed port A (needs 1494 + 8 + 3000 = 4502) and port B (4288).
    let lim = a.0.udp_datagram_limits(&a.1, flow, Some(remote.ip()), Some(FRAG)).unwrap();
    assert_eq!(lim.effective_size, 1280);
    assert!(lim.fragments(1300));
    assert!(lim.buffer_len(1300) >= 1280 + 8 + 1300);
    assert!(lim.buffer_len(3000) >= 1494 + 8 + 3000);

    // Sending 1300B to port B using a buffer sized strictly by lim.buffer_len(1300) succeeds!
    let mut buf_1300 = vec![0u8; lim.buffer_len(1300)];
    let mut sent_b = Vec::new();
    let r_b = a.0.udp_send_datagram(
        &a.1, now, flow, Some(port_b), Some(FRAG), &[0x5a; 1300], &mut buf_1300,
        |_, pkt| { sent_b.push(pkt.len()); BackendOutcome::Submitted },
    ).unwrap();
    assert_eq!((r_b.fragments, sent_b.len()), (2, 2));
    assert!(sent_b.iter().all(|&n| n <= 1280));

    // Sending 1300B to port A with the same buffer succeeds unfragmented (1348 bytes).
    let mut sent_a_1300 = Vec::new();
    let r_a_1300 = a.0.udp_send_datagram(
        &a.1, now, flow, Some(port_a), Some(FRAG), &[0x5a; 1300], &mut buf_1300,
        |_, pkt| { sent_a_1300.push(pkt.len()); BackendOutcome::Submitted },
    ).unwrap();
    assert_eq!((r_a_1300.fragments, sent_a_1300), (1, vec![1348]));

    // Sending 3000B to BOTH port A (1494-byte fragments) and port B (1280-byte fragments)
    // succeeds with a buffer sized by lim.buffer_len(3000).
    let mut buf_3000 = vec![0u8; lim.buffer_len(3000)];
    let mut sent_a_3000 = Vec::new();
    let r_a_3000 = a.0.udp_send_datagram(
        &a.1, now, flow, Some(port_a), Some(FRAG), &[0x5b; 3000], &mut buf_3000,
        |_, pkt| { sent_a_3000.push(pkt.len()); BackendOutcome::Submitted },
    ).unwrap();
    assert_eq!((r_a_3000.fragments, sent_a_3000), (3, vec![1488, 1488, 176]));
    let mut sent_b_3000 = Vec::new();
    let r_b_3000 = a.0.udp_send_datagram(
        &a.1, now, flow, Some(port_b), Some(FRAG), &[0x5b; 3000], &mut buf_3000,
        |_, pkt| { sent_b_3000.push(pkt.len()); BackendOutcome::Submitted },
    ).unwrap();
    assert_eq!((r_b_3000.fragments, sent_b_3000), (3, vec![1280, 1280, 592]));

    // Connected IPv6 flow continues using its exact Flow Label confirmation in udp_datagram_limits.
    let conn_flow = open_udp(&mut a, SocketAddr::new(local.ip(), local.port() + 1), Some(port_a), 0);
    let c_frags = send_3000(&mut a, now, conn_flow);
    let fl_c = wire_fl(&c_frags[0]);
    let mut saw_c = false;
    while let Some(pkt) = drain(&mut a, now) {
        let (fl, _, reply) = echo_reply_for(&pkt);
        if fl == fl_c {
            saw_c = true;
            now += S / 10;
            icmp_in(&mut a, now, &reply);
        } else {
            // Drain any earlier port_b adjunct probe without confirming it so port_b stays unconfirmed.
            now += S / 10;
        }
    }
    assert!(saw_c);
    let c_lim = a.0.udp_datagram_limits(&a.1, conn_flow, None, Some(FRAG)).unwrap();
    assert_eq!((c_lim.effective_size, c_lim.buffer_len(3000)), (1494, 1494 + 8 + 3000));
}

#[test]
fn admin_clients_enumerates_all_ipv6_adjunct_flow_label_entries_on_same_path() {
    use super::common::{admin_set_path, apol};
    let (local, remote) = addresses(true);
    let local2: SocketAddr = "[2001:db8::1]:1002".parse().unwrap();
    let mut a = make_full_side(local, 465, config(2), std_datagrams(1024, false, 4), STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY);
    let f1 = open_udp(&mut a, local, Some(remote), 0);
    let f2 = open_udp(&mut a, local2, Some(remote), 0);
    let path = u_path(&mut a, f1);
    assert_eq!(u_path(&mut a, f2), path);

    let mut now = MDL + 1;
    // Trigger adjunct demand on f1 (fl1) and confirm it up to 1494.
    let f1_frags = send_3000(&mut a, now, f1);
    let fl1 = wire_fl(&f1_frags[0]);
    while let Some(pkt) = drain(&mut a, now) {
        let (fl, _, reply) = echo_reply_for(&pkt);
        assert_eq!(fl, fl1);
        now += S / 10;
        icmp_in(&mut a, now, &reply);
    }
    assert_eq!(a.0.adjunct_confirmed_for(path, fl1), 1494);

    // Trigger adjunct demand on f2 (fl2 != fl1) without confirming yet -> stays 1280.
    let f2_frags = send_3000(&mut a, now, f2);
    let fl2 = wire_fl(&f2_frags[0]);
    assert_ne!(fl1, fl2);
    assert_eq!(a.0.adjunct_confirmed_for(path, fl2), 0);

    // Enumerate both active adjunct entries on PathId: fl1 confirmed at 1494, fl2 still at 1280.
    let cap = a.0.administration();
    let adjunct_reports: Vec<_> = a.0
        .admin_clients(&cap, &a.1, path)
        .unwrap()
        .filter(|c| c.client == AdminClient::Adjunct)
        .collect();
    assert_eq!(adjunct_reports.len(), 2, "admin_clients must enumerate all adjunct entries on PathId");
    let mut sizes: Vec<_> = adjunct_reports.iter().map(|r| r.usable_ip_packet).collect();
    sizes.sort();
    assert_eq!(sizes, vec![Some(1280), Some(1494)]);

    // Set an administrative estimate (1494 == fl1's confirmed size, preserving fl1 while attaching
    // AdministrativeSearch::Pending { target: 1494 } to both adjunct entries on the path).
    admin_set_path(&mut a, now, path, apol(false, Some(1494))).unwrap();
    let after_admin: Vec<_> = a.0
        .admin_clients(&cap, &a.1, path)
        .unwrap()
        .filter(|c| c.client == AdminClient::Adjunct)
        .collect();
    assert_eq!(after_admin.len(), 2);
    let mut after_sizes: Vec<_> = after_admin.iter().map(|r| r.usable_ip_packet).collect();
    after_sizes.sort();
    assert_eq!(after_sizes, vec![Some(1280), Some(1494)]);
    assert!(after_admin.iter().all(|r| r.search == Some(ntcp::AdministrativeSearch::Pending { target: 1494, deferred: None })));
}

#[derive(Clone, Copy, Debug, Default)]
struct ShadowPortBounds {
    confirmed: Option<u32>,
    upper: Option<u32>,
    suppressed: Option<RetrySuppression>,
}

impl ShadowPortBounds {
    fn apply(&mut self, outcome: UdpProbeOutcome, size: u32, now: u64, expires_at: u64) {
        match outcome {
            UdpProbeOutcome::Success => {
                self.confirmed = Some(self.confirmed.map_or(size, |c| c.max(size)));
                self.upper = self.upper.filter(|&u| u >= size);
                self.suppressed = self.suppressed.filter(|s| s.size > size);
            }
            UdpProbeOutcome::IsolatedLoss => {
                let u = self.upper.map_or((size - 1).max(1280), |u| u.min((size - 1).max(1280)));
                self.upper = Some(u);
                self.confirmed = self.confirmed.map(|c| c.min(u));
            }
            UdpProbeOutcome::TimeoutFailure => {
                self.suppressed = Some(match self.suppressed {
                    Some(s) if now < s.until => RetrySuppression {
                        size: s.size.min(size),
                        until: s.until.max(expires_at),
                    },
                    _ => RetrySuppression { size, until: expires_at },
                });
            }
            UdpProbeOutcome::Inconclusive => {}
        }
    }

    fn expected_effective_size(&self, initial_v6: u32, budget: u32, adjunct_confirmed: u32) -> u32 {
        let shared = initial_v6.max(adjunct_confirmed).min(budget);
        let raised = self.confirmed.map_or(shared, |c| shared.max(c.min(budget)));
        self.upper.map_or(raised, |u| raised.min(u))
    }

    fn is_suppressed(&self, complete_size: u32, now: u64) -> bool {
        self.suppressed.is_some_and(|s| complete_size >= s.size && now < s.until)
    }
}

fn ipv6_first_frag_len(effective_size: u32) -> usize {
    let room = (effective_size as usize).saturating_sub(48);
    48 + (room & !7)
}

#[test]
fn unconnected_ipv6_udp_multi_port_stateful_explorer_bounds_and_suppression_isolation() {
    // Universal stateful explorer for unconnected IPv6 UDP flows sharing one PathId
    // across distinct destination ports (distinct RFC 6437 Flow Labels), tested under
    // BOTH default (1280) and non-default (1500) initial IPv6 connectionless sizes!
    //
    // Universal invariant (`port_b_receipt_never_erases_port_a_bounds_or_suppression`):
    //   Reporting ANY probe outcome (Success | IsolatedLoss | TimeoutFailure | Inconclusive)
    //   on Port B MUST NEVER alter, overwrite, or erase Port A's confirmed bound, upper bound,
    //   or active RetrySuppression window (and vice versa).
    use super::common::Rng;

    let (local, remote) = addresses(true);
    let ports = [SocketAddr::new(remote.ip(), 8080), SocketAddr::new(remote.ip(), 8081)];
    let probe_mode = UdpSend { mode: UdpSendMode::Probe, peer_capability: Some(4000) };
    let outcomes = [
        UdpProbeOutcome::Success,
        UdpProbeOutcome::IsolatedLoss,
        UdpProbeOutcome::TimeoutFailure,
        UdpProbeOutcome::Inconclusive,
    ];
    let probe_sizes: &[u32] = &[1360, 1400, 1440, 1494];

    let mut violations = Vec::new();

    for &initial_v6 in &[1280u32, 1500u32] {
        // Phase A: Systematic cross-port matrix: set Port A state via outcome_a,
        // then report outcome_b on Port B, then verify Port A's bounds & suppression!
        for &out_a in &[
            UdpProbeOutcome::Success,
            UdpProbeOutcome::IsolatedLoss,
            UdpProbeOutcome::TimeoutFailure,
        ] {
            for &out_b in &outcomes {
                let mut dg = std_datagrams(1024, false, 4);
                dg.connectionless.ipv6 = initial_v6;
                let mut udp_lim = STD_UDP;
                udp_lim.probe_receipts = 4;
                let mut a = make_full_side(local, 501, config(2), dg, udp_lim, STD_ICMP_OUT, STD_REASSEMBLY);
                let flow = open_udp(&mut a, local, None, 0);
                let mut now = MDL + 1;
                let mut shadow = [ShadowPortBounds::default(); 2];

                let size_a = match out_a {
                    UdpProbeOutcome::Success => 1494u32,
                    UdpProbeOutcome::IsolatedLoss => 1400u32,
                    UdpProbeOutcome::TimeoutFailure => 1440u32,
                    UdpProbeOutcome::Inconclusive => unreachable!(),
                };
                let (pa_res, pa_sent) = udp_dgram_sub(
                    &mut a, now, flow, Some(ports[0]), Some(probe_mode), &vec![0xaa; (size_a - 48) as usize],
                );
                let fl_a = wire_fl(&pa_sent[0]);
                let rec_a = pa_res.unwrap().probe.unwrap().receipt.unwrap();
                now += 10;
                a.0.udp_report_probe(now, flow, rec_a, out_a, None).unwrap();
                shadow[0].apply(out_a, size_a, now, rec_a.expires_at);

                // Now Port B sends a probe and reports `out_b`!
                now += 10;
                let size_b = 1420u32;
                let (pb_res, pb_sent) = udp_dgram_sub(
                    &mut a, now, flow, Some(ports[1]), Some(probe_mode), &vec![0xbb; (size_b - 48) as usize],
                );
                let fl_b = wire_fl(&pb_sent[0]);
                assert_ne!(fl_a, fl_b);
                let rec_b = pb_res.unwrap().probe.unwrap().receipt.unwrap();
                now += 10;
                a.0.udp_report_probe(now, flow, rec_b, out_b, None).unwrap();
                shadow[1].apply(out_b, size_b, now, rec_b.expires_at);

                // Verify Port A's fragment sizing STILL reflects shadow[0] (not erased by Port B)!
                now += 10;
                let (_, frags_a) = udp_dgram_sub(&mut a, now, flow, Some(ports[0]), Some(FRAG), &[0x6b; 3000]);
                let exp_eff_a = shadow[0].expected_effective_size(initial_v6, 1500, 0);
                let exp_first_a = ipv6_first_frag_len(exp_eff_a);
                if frags_a[0].len() != exp_first_a {
                    violations.push(format!(
                        "[cross-port bounds erased] init_v6={initial_v6} portA={out_a:?}({size_a}) then portB={out_b:?}({size_b}): \
                         portA first frag len={} expected={} (expected eff_size={exp_eff_a})",
                        frags_a[0].len(), exp_first_a
                    ));
                }

                // Verify Port A's RetrySuppression STILL holds if Port A reported TimeoutFailure!
                if shadow[0].is_suppressed(size_a, now + 10) {
                    let (retry_res, _) = udp_dgram_sub(
                        &mut a, now + 10, flow, Some(ports[0]), Some(probe_mode), &vec![0xcc; (size_a - 48) as usize],
                    );
                    if !matches!(retry_res, Err(DatagramError::RetrySuppressed { .. })) {
                        violations.push(format!(
                            "[cross-port suppression erased] init_v6={initial_v6} portA={out_a:?}({size_a}) then portB={out_b:?}({size_b}): \
                             portA retry at {size_a} returned {retry_res:?} instead of Err(RetrySuppressed)"
                        ));
                    }
                }
            }
        }

        // Phase B: Seeded randomized stateful explorer interleaving probes, out-of-order
        // receipts, fragment sends, and limit queries across both ports!
        for seed in 1..=12u64 {
            let mut rng = Rng::new(seed * 97 + u64::from(initial_v6));
            let mut dg = std_datagrams(1024, false, 4);
            dg.connectionless.ipv6 = initial_v6;
            let mut udp_lim = STD_UDP;
            udp_lim.probe_receipts = 4;
            let mut a = make_full_side(local, 510 + seed, config(2), dg, udp_lim, STD_ICMP_OUT, STD_REASSEMBLY);
            let flow = open_udp(&mut a, local, None, 0);
            let mut now = MDL + 1;
            let mut shadow = [ShadowPortBounds::default(); 2];
            let mut known_fl = [None::<u32>; 2];
            let mut pending: Vec<(usize, ProbeReceipt, u32)> = Vec::new();
            let mut trace: Vec<String> = Vec::new();

            for step in 0..30usize {
                now += 50;
                let op = rng.below(4);
                match op {
                    0 => {
                        // SendProbe(port, size)
                        let p = rng.below(2);
                        let sz = probe_sizes[rng.below(probe_sizes.len())];
                        let payload = vec![0xab; (sz - 48) as usize];
                        let (res, sent) = udp_dgram_sub(&mut a, now, flow, Some(ports[p]), Some(probe_mode), &payload);
                        let should_suppress = shadow[p].is_suppressed(sz, now);
                        trace.push(format!("s{step}:Probe(p{p},{sz})->{:?}", res.as_ref().map(|_| "Ok")));
                        if should_suppress {
                            if !matches!(res, Err(DatagramError::RetrySuppressed { .. })) {
                                violations.push(format!(
                                    "[rng suppression lost] init_v6={initial_v6} seed={seed} step={step} p{p} sz={sz}: expected RetrySuppressed, got {res:?}; trace={}",
                                    trace.join(" -> ")
                                ));
                                break;
                            }
                        } else if matches!(res, Err(DatagramError::RetrySuppressed { .. })) {
                            violations.push(format!(
                                "[rng spurious cross-port suppression] init_v6={initial_v6} seed={seed} step={step} p{p} sz={sz}: got {res:?}; trace={}",
                                trace.join(" -> ")
                            ));
                            break;
                        } else if let Ok(rep) = res {
                            let fl = wire_fl(&sent[0]);
                            if let Some(prev) = known_fl[p] {
                                assert_eq!(fl, prev, "Flow Label must stay constant for port");
                            } else {
                                known_fl[p] = Some(fl);
                            }
                            if let Some(r) = rep.probe.and_then(|pr| pr.receipt) {
                                pending.push((p, r, sz));
                            }
                        }
                    }
                    1 if !pending.is_empty() => {
                        // ReportReceipt(idx, outcome)
                        let idx = rng.below(pending.len());
                        let (p, rec, sz) = pending.remove(idx);
                        let outcome = outcomes[rng.below(outcomes.len())];
                        let rep = a.0.udp_report_probe(now, flow, rec, outcome, None).unwrap();
                        shadow[p].apply(outcome, sz, now, rec.expires_at);
                        trace.push(format!("s{step}:Report(p{p},{sz},{outcome:?})"));
                        if rep.bounds.confirmed != shadow[p].confirmed
                            || rep.bounds.upper != shadow[p].upper
                            || rep.bounds.suppressed != shadow[p].suppressed
                        {
                            violations.push(format!(
                                "[rng report bounds mismatch] init_v6={initial_v6} seed={seed} step={step} p{p}: \
                                 got={:?} expected={:?}; trace={}",
                                rep.bounds, shadow[p], trace.join(" -> ")
                            ));
                            break;
                        }
                    }
                    2 => {
                        // SendFragment(port, 3000) and verify exact sizing against shadow[p]!
                        let p = rng.below(2);
                        let (_, frags) = udp_dgram_sub(&mut a, now, flow, Some(ports[p]), Some(FRAG), &[0x6b; 3000]);
                        let exp_eff = shadow[p].expected_effective_size(initial_v6, 1500, 0);
                        let exp_first = ipv6_first_frag_len(exp_eff);
                        trace.push(format!("s{step}:Frag(p{p})->first={}", frags[0].len()));
                        if frags[0].len() != exp_first {
                            violations.push(format!(
                                "[rng fragment sizing drift] init_v6={initial_v6} seed={seed} step={step} p{p}: \
                                 first_frag={} expected={} (eff={exp_eff}); trace={}",
                                frags[0].len(), exp_first, trace.join(" -> ")
                            ));
                            break;
                        }
                    }
                    _ => {
                        // QueryLimits(remote_ip)
                        let _ = a.0.udp_datagram_limits(&a.1, flow, Some(remote.ip()), Some(FRAG)).unwrap();
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        let count = violations.len();
        let mut by_tag: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
        for v in &violations {
            let tag = v.split(']').next().unwrap_or(v.as_str());
            by_tag.entry(tag).or_default().push(v.as_str());
        }
        let mut summary = String::new();
        for (tag, list) in &by_tag {
            summary.push_str(&format!("\n--- {tag}] ({} cases) ---\n", list.len()));
            for ex in list.iter().take(4) {
                summary.push_str("  ");
                summary.push_str(ex);
                summary.push('\n');
            }
        }
        panic!(
            "Universal invariant `port_b_receipt_never_erases_port_a_bounds_or_suppression` FAILED across {count} cases:{summary}"
        );
    }
}

#[test]
fn unconnected_ipv6_udp_multi_port_stateful_explorer_limits_buffer_len_sufficiency() {
    // Universal invariant (`udp_datagram_limits_buffer_len_always_sufficient_for_any_port`):
    //   For an unconnected IPv6 UDP flow on `remote_ip`, querying
    //   `lim = host.udp_datagram_limits(&ep, flow, Some(remote_ip), Some(send))`
    //   and allocating `vec![0u8; lim.buffer_len(payload)]` MUST NEVER fail with
    //   `Err(DatagramError::Host(Error::Capacity))` when sending `payload` to ANY
    //   destination port on `remote_ip` — across BOTH default (1280) and non-default (1500)
    //   initial IPv6 sizes, with/without peer_capability, with/without adjunct confirmations,
    //   and after ANY sequence of per-port probe outcomes!
    let (local, remote) = addresses(true);
    let port_a = SocketAddr::new(remote.ip(), 8080);
    let port_b = SocketAddr::new(remote.ip(), 8081);
    let probe_mode = UdpSend { mode: UdpSendMode::Probe, peer_capability: Some(4000) };

    let configs: &[(&str, u32, usize, Option<u32>)] = &[
        ("default_1280_cap4000", 1280, 8, Some(4000)),
        ("default_1280_capNone", 1280, 8, None),
        ("nondefault_1500_cap4000", 1500, 8, Some(4000)),
        ("nondefault_1500_capNone", 1500, 8, None),
        ("default_1280_maxfrag2_cap4000", 1280, 2, Some(4000)),
    ];
    let payload_sizes: &[usize] = &[512, 1200, 1232, 1260, 1300, 1352, 1400, 1450, 1452, 2000, 2600, 3000];

    let mut violations = Vec::new();

    for &(cfg_name, initial_v6, max_frags, peer_cap) in configs {
        let send_mode = UdpSend { mode: UdpSendMode::Fragment, peer_capability: peer_cap };

        // Explore 4 distinct Port-A states before querying port-agnostic `udp_datagram_limits(remote_ip)`:
        //   0: fresh (no probes)
        //   1: Port A confirmed at 1494 (via app probe Success)
        //   2: Port A isolated-loss at 1360 -> upper = 1359
        //   3: Port A adjunct-confirmed at 1494 (via ICMPv6 Echo probes)
        for scenario in 0..4u8 {
            let mut dg = std_datagrams(1024, false, 4);
            dg.connectionless.ipv6 = initial_v6;
            dg.max_fragments = max_frags;
            let mut udp_lim = STD_UDP;
            udp_lim.probe_receipts = 4;
            let mut a = make_full_side(local, 550 + u64::from(scenario), config(2), dg, udp_lim, STD_ICMP_OUT, STD_REASSEMBLY);
            let flow = open_udp(&mut a, local, None, 0);
            let mut now = MDL + 1;

            let scen_name = match scenario {
                0 => "fresh",
                1 => {
                    let (r, _) = udp_dgram_sub(&mut a, now, flow, Some(port_a), Some(probe_mode), &[0xaa; 1494 - 48]);
                    let rec = r.unwrap().probe.unwrap().receipt.unwrap();
                    now += 10;
                    a.0.udp_report_probe(now, flow, rec, UdpProbeOutcome::Success, None).unwrap();
                    "portA_confirmed_1494"
                }
                2 => {
                    let (r, _) = udp_dgram_sub(&mut a, now, flow, Some(port_a), Some(probe_mode), &[0xbb; 1360 - 48]);
                    let rec = r.unwrap().probe.unwrap().receipt.unwrap();
                    now += 10;
                    a.0.udp_report_probe(now, flow, rec, UdpProbeOutcome::IsolatedLoss, None).unwrap();
                    "portA_isolated_loss_1360"
                }
                _ => {
                    // Drive adjunct Echo confirmation on port_a (only triggers if fragmented!).
                    let (rep, frags) = udp_dgram_sub(&mut a, now, flow, Some(port_a), Some(FRAG), &[0x6b; 3000]);
                    if rep.is_ok() && !frags.is_empty() {
                        let fl_a = wire_fl(&frags[0]);
                        while let Some(pkt) = drain(&mut a, now) {
                            let (fl, _, reply) = echo_reply_for(&pkt);
                            if fl == fl_a {
                                now += S / 10;
                                icmp_in(&mut a, now, &reply);
                            } else {
                                now += S / 10;
                            }
                        }
                    }
                    "portA_adjunct_confirmed"
                }
            };

            let lim = a.0.udp_datagram_limits(&a.1, flow, Some(remote.ip()), Some(send_mode)).unwrap();
            for &plen in payload_sizes {
                let payload = vec![0x5c; plen];
                let blen = lim.buffer_len(plen);
                for (pname, port) in [("portA", port_a), ("portB", port_b)] {
                    now += 10;
                    let mut buf = vec![0u8; blen];
                    let res = a.0.udp_send_datagram(
                        &a.1, now, flow, Some(port), Some(send_mode), &payload, &mut buf,
                        |_, _| BackendOutcome::Submitted,
                    );
                    if matches!(res, Err(DatagramError::Host(Error::Capacity))) {
                        let within_max = plen <= lim.max_payload;
                        let tag = if within_max {
                            "[buffer_len Error::Capacity within lim.max_payload]"
                        } else {
                            "[buffer_len Error::Capacity above lim.max_payload]"
                        };
                        violations.push(format!(
                            "{tag} cfg={cfg_name} scen={scen_name} dst={pname} plen={plen} \
                             lim.effective_size={} lim.max_payload={} lim.fragments(plen)={} lim.buffer_len(plen)={blen}",
                            lim.effective_size, lim.max_payload, lim.fragments(plen)
                        ));
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        let count = violations.len();
        let mut by_tag: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
        for v in &violations {
            let tag = v.split(']').next().unwrap_or(v.as_str());
            by_tag.entry(tag).or_default().push(v.as_str());
        }
        let mut summary = String::new();
        for (tag, list) in &by_tag {
            summary.push_str(&format!("\n--- {tag}] ({} cases) ---\n", list.len()));
            for ex in list.iter().take(6) {
                summary.push_str("  ");
                summary.push_str(ex);
                summary.push('\n');
            }
        }
        panic!(
            "Universal invariant `udp_datagram_limits_buffer_len_always_sufficient_for_any_port` FAILED across {count} cases:{summary}"
        );
    }
}
