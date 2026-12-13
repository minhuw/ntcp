use super::*;
use crate::{Endpoint, EndpointConfig};

fn v6_config() -> ConnectionConfig { base_cfg(Some(1500), false, false) }
fn ptb(frame: &[u8], mtu: u32) -> Vec<u8> {
    let mut b = vec![0; 48 + frame.len()];
    (b[0], b[6], b[7], b[40]) = (0x60, 58, 64, 2);
    b[4..6].copy_from_slice(&((8 + frame.len()) as u16).to_be_bytes());
    b[8..24].copy_from_slice(&"2001:db8::fe".parse::<core::net::Ipv6Addr>().unwrap().octets());
    b[24..40].copy_from_slice(&frame[8..24]); b[44..48].copy_from_slice(&mtu.to_be_bytes());
    b[48..].copy_from_slice(frame); seal_ptb(&mut b); b
}
fn seal_ptb(bytes: &mut [u8]) {
    bytes[42..44].fill(0);
    let sum = { let o = ntcp_ip6::parse(bytes).unwrap(); ntcp_icmp::icmpv6_checksum(o.ip, o.payload).unwrap() };
    bytes[42..44].copy_from_slice(&sum.to_be_bytes());
}
fn feedback(a: &mut Connection, now: u64, bytes: &[u8]) -> bool {
    let f = ntcp_icmp::decode_icmp(bytes).unwrap();
    assert_eq!((f.kind, f.quoted.ip.source, f.quoted.ip.destination, f.quoted.source_port, f.quoted.destination_port),
        (ntcp_icmp::FeedbackKind::PacketTooBig, a.tuple.local.ip(), a.tuple.remote.ip(), a.tuple.local.port(), a.tuple.remote.port()));
    a.pmtu_feedback(now, f.quoted.sequence, f.quoted.ip_packet_len, f.quoted.ip_header_len, f.candidate_mtu.unwrap()).unwrap()
}
fn receive(b: &mut Connection, now: u64, frame: &[u8]) { b.input(now, &wire_seg(frame)).unwrap(); }

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=IPv6 base-header wire test from 819b8f2 covers decode_icmp checksum, truncation, impossible quoted payload length and outer-destination rejection, then exact sent-ledger sequence/size validation and stale quotes after real receiver ACKs, idle or with new flight, including wrap. A valid minimal quote is accepted. Plausibility validation is not authentication against a knowledgeable attacker; no native IPv6 socket or extension-header claim.
//# Nodes should appropriately validate the payload of ICMPv6 PTB messages to ensure
//# these are received in response to transmitted traffic (i.e., a reported error
//# condition that corresponds to an IPv6 packet actually sent by the application)
//# per [ICMPv6].

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=Pmtud::feedback never raises the estimate: candidates no smaller than the quoted packet are rejected, and an accepted nondecreasing report is only a drop notification. IPv6 base-header wire test from 819b8f2 supplies exact emitted-packet quotes with equal/larger MTUs (1500, 2000, UINT32_MAX), then repeats 1400/1500/2000 after an accepted 1400 decrease; estimates never increase, including wrapped sequence ranges. No native IPv6 socket or extension-header claim.
//# A node must not increase its estimate of the Path MTU in response to the
//# contents of a Packet Too Big message. A message purporting to announce an
//# increase in the Path MTU might be a stale packet that has been floating around
//# in the network, a false packet injected as part of a denial-of-service (DoS)
//# attack, or the result of having multiple paths to the destination, each with a
//# different PMTU.

//= https://www.rfc-editor.org/rfc/rfc8201#section-6
//= type=test
//= reason=Feedback never raises the estimate, which prevents the described increase attack. IPv6 base-header wire test from 819b8f2 shows equal/larger MTUs before and after a valid decrease leave the estimate unchanged, including wrap. The hypothetical router round-trip is not claimed as a separate implemented behavior; no native IPv6 socket or extension-header claim.
//# In the second attack, the false message indicates a PMTU larger than reality. If
//# believed, this could cause temporary blockage as the victim sends packets that
//# will be dropped by some router. Within one round-trip time, the node would
//# discover its mistake (receiving Packet Too Big messages from that router), but
//# frequent repetition of this attack could cause lots of packets to be dropped. A
//# node, however, must not raise its estimate of the PMTU based on a Packet Too Big
//# message, so it should not be vulnerable to this attack.

#[test]
fn ipv6_ptb_malformed_forged_stale_and_nonincreasing_wire_quotes() {
    for iss in [0, u32::MAX - 100] {
        let (mut a, mut b) = family_pair(v6_config(), false, iss);
        a.write(&[7; 1440]).unwrap();
        let (frame, before) = (wp(&mut a, 40), a.path_mtu_info().unwrap());
        let valid = ptb(&frame[..48], 1400);
        let mut bad = valid.clone(); bad[42] ^= 1;
        assert!(frame.len() == 1500 && ntcp_icmp::decode_icmp(&bad).unwrap_err() == ntcp_ip_common::Error::Checksum);
        for cut in [40, 47] { assert!(ntcp_icmp::decode_icmp(&ptb(&frame[..cut], 1400)).is_err()); }
        for mutate in [|m: &mut [u8]| m[52..54].copy_from_slice(&19u16.to_be_bytes()), |m: &mut [u8]| m[39] ^= 1] {
            let mut m = valid.clone(); mutate(&mut m); seal_ptb(&mut m);
            assert_eq!(ntcp_icmp::decode_icmp(&m).unwrap_err(), ntcp_ip_common::Error::Quote);
        }
        for (off, val) in [(47, frame[47].wrapping_add(1)), (5, frame[5] - 1)] {
            let mut forged = frame[..48].to_vec(); forged[off] = val;
            assert!(!feedback(&mut a, 41, &ptb(&forged, 1400)));
        }
        for mtu in [0, 1279, 1500, 2000, u32::MAX] { assert!(!feedback(&mut a, 41, &ptb(&frame[..48], mtu)) && a.path_mtu_info().unwrap() == before); }
        assert!(feedback(&mut a, 42, &valid) && a.path_mtu_info().unwrap().current_mtu == 1400);
        for mtu in [1400, 1500, 2000] { assert!(feedback(&mut a, 43, &ptb(&frame[..48], mtu)) == (mtu < 1500) && a.path_mtu_info().unwrap().current_mtu == 1400); }
        receive(&mut b, 44, &frame); deliver(&mut b, &mut a, 45);
        assert!(!feedback(&mut a, 46, &ptb(&frame[..48], 1280)));
        a.write(&[8; 1440]).unwrap(); wp(&mut a, 47);
        assert!(!feedback(&mut a, 48, &ptb(&frame[..48], 1280)) && a.path_mtu_info().unwrap().current_mtu == 1400);
    }
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-4
//= type=test
//= reason=Enabled IPv6 core applies validated initial decreases and deliberately defers below-proven-delivery reports under the selected security policy. Test from 819b8f2 establishes proof with a real 1500-byte packet/receiver ACK, contrasts progress clearing with quoted-head RTO applying 1280, and verifies bounded wire repair and receiver ACK progress through wrap. No unconditional trust of PTB or native IPv6 socket claim.
//# the dropped packets they respond to) consume network resources, nodes using Path
//# MTU Discovery must detect decreases in PMTU as fast as possible.

#[test]
fn ipv6_below_proven_ptb_progress_clears_but_head_rto_applies() {
    for (iss, progress) in [(0, false), (0, true), (u32::MAX - 100, false), (u32::MAX - 100, true)] {
        let (mut a, mut b) = family_pair(v6_config(), false, iss);
        a.write(&[2; 1440]).unwrap();
        let proven = wp(&mut a, 40);
        assert_eq!(proven.len(), 1500);
        receive(&mut b, 41, &proven); deliver(&mut b, &mut a, 50);
        a.write(&[3; 2880]).unwrap();
        let frame = wp(&mut a, 60);
        assert!(frame.len() == 1500 && feedback(&mut a, 61, &ptb(&frame[..48], 1280)) && a.path_mtu_info().unwrap().current_mtu == 1500);
        if progress { receive(&mut b, 62, &frame); deliver(&mut b, &mut a, 63); wp(&mut a, 64); }
        let (expiry, cwnd, mtu) = (a.loss_timer.unwrap().1, a.congestion.cwnd(), if progress { 1500 } else { 1280 });
        a.timeout(expiry).unwrap();
        let (repair, una) = (wp(&mut a, expiry), a.snd_una);
        assert!(a.path_mtu_info().unwrap().current_mtu == mtu && a.congestion.cwnd() < cwnd && repair.len() <= mtu as usize);
        receive(&mut b, expiry, &repair); deliver(&mut b, &mut a, expiry + 1);
        assert!(a.snd_una.after(una));
    }
}
fn endpoint_packet(a: &mut Endpoint, now: u64) -> Vec<u8> {
    let mut tcp = vec![0; 2000];
    let tx = a.poll_transmit(now, &mut tcp, 16).unwrap().packet.unwrap();
    let mut f = vec![0; 40 + tx.len];
    (f[0], f[6], f[7]) = (0x60, 6, tx.hop_limit);
    f[4..6].copy_from_slice(&(tx.len as u16).to_be_bytes());
    let (core::net::IpAddr::V6(s), core::net::IpAddr::V6(d)) = (tx.ip.source, tx.ip.destination) else { unreachable!() };
    f[8..24].copy_from_slice(&s.octets()); f[24..40].copy_from_slice(&d.octets()); f[40..].copy_from_slice(&tcp[..tx.len]); f
}
fn endpoint_feedback(a: &mut Endpoint, now: u64, bytes: &[u8]) -> bool {
    let f = ntcp_icmp::decode_icmp(bytes).unwrap();
    let t = Tuple { local: core::net::SocketAddr::new(f.quoted.ip.source, f.quoted.source_port), remote: core::net::SocketAddr::new(f.quoted.ip.destination, f.quoted.destination_port) };
    a.pmtu_feedback(now, t, f.quoted.sequence, f.quoted.ip_packet_len, f.quoted.ip_header_len, f.candidate_mtu.unwrap()).unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Endpoint::pmtu_feedback dispatches the decoded quoted outbound tuple to its connection-local path. IPv6 base-header test from 819b8f2 rejects wrong quoted source/destination addresses and ports and isolates accepted 1280/1400 updates across two distinct local addresses. This does not establish same-address per-interface isolation, Routing Header interpretation or native IPv6 sockets.
//# When a Packet Too Big message is received, the node determines which path the
//# message applies to based on the contents of the Packet Too Big message. For
//# example, if the destination address is used as the local representation of a
//# path, the destination address from the original packet would be used to
//# determine which path the message applies to.

#[test]
fn ipv6_endpoint_quoted_tuple_dispatch_and_distinct_local_identity_isolation() {
    let mut a = Endpoint::new(EndpointConfig { connection: v6_config(), ..Default::default() }, [1; 32], 0, |_| true).unwrap();
    let flows: Vec<_> = ["[2001:db8:1::1]:1000", "[2001:db8:2::1]:1000"].iter().enumerate().map(|(n, local)| {
        let (now, t) = (n as u64 * 100, Tuple { local: local.parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() });
        let id = a.connect(now, t.local, t.remote).unwrap();
        let syn = endpoint_packet(&mut a, now);
        let mut b = Connection::passive(reverse(t), ConnectionConfig { pmtud: None, ..v6_config() }, 900, now + 10, &wire_seg(&syn)).unwrap();
        a.input(now + 20, ip(b.tuple), &packet(&mut b, now + 20)).unwrap();
        receive(&mut b, now + 30, &endpoint_packet(&mut a, now + 30));
        a.write(id, &[9; 1440]).unwrap();
        let frame = endpoint_packet(&mut a, now + 40);
        assert_eq!(frame.len(), 1500);
        (id, frame)
    }).collect();
    for offset in [23, 39, 41, 43] {
        let mut forged = flows[0].1[..48].to_vec(); forged[offset] ^= 0x10;
        assert!(!endpoint_feedback(&mut a, 150, &ptb(&forged, 1280)) && flows.iter().all(|(id, _)| a.path_mtu_info(*id).unwrap().unwrap().current_mtu == 1500));
    }
    let cur = |a: &Endpoint, i: usize| a.path_mtu_info(flows[i].0).unwrap().unwrap().current_mtu;
    assert!(endpoint_feedback(&mut a, 151, &ptb(&flows[0].1[..48], 1280)) && (cur(&a, 0), cur(&a, 1)) == (1280, 1500));
    assert!(endpoint_feedback(&mut a, 152, &ptb(&flows[1].1[..48], 1400)) && (cur(&a, 1), cur(&a, 0)) == (1400, 1280));
    for scope in [1, 2] {
        let (l, r) = (core::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 1000, 0, scope), core::net::SocketAddrV6::new("fe80::2".parse().unwrap(), 2000, 0, scope));
        assert_eq!(a.connect(200, l.into(), r.into()), Err(crate::EndpointError::InvalidAddress));
    }
}
fn lost_probe_repairs(iss: u32, smaller_ptb: bool) -> bool {
    let (mut a, mut b) = unscaled_pair(v6_config(), false, iss);
    a.write(b"x").unwrap(); deliver(&mut a, &mut b, 32); deliver(&mut b, &mut a, 33);
    a.write(&[7; 20_000]).unwrap();
    let (lost, probe) = (wp(&mut a, 40), a.pmtud.as_ref().unwrap().probe.unwrap());
    assert!(lost.len() == probe.size as usize && probe.size > 1280);
    let (before, cwnd, threshold, old_mss) = (a.path_mtu_info().unwrap(), a.congestion.cwnd(), a.congestion.ssthresh(), a.mss);
    for frame in (0..8).map(|_| wp(&mut a, 41)).collect::<Vec<_>>() {
        let was = a.congestion.in_fast_recovery();
        receive(&mut b, 43, &frame); deliver(&mut b, &mut a, 43);
        if !was && a.congestion.in_fast_recovery() { assert!(a.congestion.cwnd() < cwnd); }
    }
    assert!(a.retx_pending && a.congestion.in_fast_recovery() && a.congestion.recovery_target() < cwnd
        && (a.congestion.ssthresh(), a.congestion.pending_probe_response()) == (threshold, Some(probe.start)));
    if smaller_ptb {
        assert!(feedback(&mut a, 44, &ptb(&lost[..48], probe.size - 1)) && a.path_mtu_info().unwrap().current_mtu == probe.size - 1);
        assert!(feedback(&mut a, 45, &ptb(&lost[..48], 1280))
            && (a.path_mtu_info().unwrap().current_mtu, a.congestion.ssthresh(), a.congestion.pending_probe_response()) == (1280, threshold, Some(probe.start))
            && a.congestion.unsuppressed_cwnd() == (u64::from(cwnd) * a.mss as u64 / old_mss as u64) as u32
            && a.congestion.recovery_target() < a.congestion.unsuppressed_cwnd());
    }
    let mut repairs = 0;
    for n in 0..16 {
        let (now, start, frame) = (50 + n, a.snd_una, wp(&mut a, 50 + n));
        let s = wire_seg(&frame);
        if start.in_window(probe.start, probe.end.distance_from(probe.start)) == Some(true) {
            assert!(s.header.sequence == start.0 && frame.len() <= before.search_low as usize && s.payload.len() as u32 <= probe.end.distance_from(start));
            repairs += 1;
        }
        receive(&mut b, now, &frame); deliver(&mut b, &mut a, now);
        if a.pmtud.as_ref().unwrap().probe.is_none() && !probe.end.after(a.snd_una) { break; }
    }
    let scaled = (u64::from(cwnd) * a.mss as u64 / old_mss as u64) as u32;
    assert!(repairs >= 2 && !probe.end.after(a.snd_una) && a.pmtud.as_ref().unwrap().probe.is_none()
        && (a.path_mtu_info().unwrap().current_mtu, a.congestion.ssthresh(), a.congestion.cwnd()) == (1280, threshold, scaled));
    if !smaller_ptb {
        assert_eq!(a.path_mtu_info().unwrap().search_high, probe.size - 1);
    } else {
        let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
        assert!(a.path_mtu_info().unwrap().search_high == 1280 && dl >= 600_000_045);
        a.pmtud.as_mut().unwrap().tick(dl - 1); assert!(a.pmtud.as_ref().unwrap().target().is_none());
    }
    assert!(a.snd_una.at_or_after(probe.trailing_end) && !a.congestion.in_recovery() && a.congestion.pending_probe_response().is_none());
    true
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.2
//= type=test
//= reason=Only actual probe repair followed by finite extended-tail cumulative delivery and recovery/PRR exit can suppress the logical congestion response. Dual-family real receiver matrices cover exact matching PTB before/after loss, decreasing ceilings, wrap, PRR, Reno/CUBIC and pacing; other loss, ECE, repair-copy loss and RTO retain normal response. Without PTB the isolated result narrows search_high to probe-1; with matching PTB its invalidated size result cannot undo the accepted ceiling, even on an unexpected original ACK. Independent MSS scaling remains active.
//# When only the probe is lost, it is treated as an indication that the Path MTU is
//# smaller than the probe size. In this case alone, the loss SHOULD NOT be
//# interpreted as congestion signal.

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=IPv6 lost_probe_repairs uses real receiver ACKs and ntcp-ip6 parsing to assert repairs split within the original probe gap and conservative packet budget, including two decreasing exact original PTBs down to1280 and wrapping sequences. Normal repair admission remains active; finite full-tail proof suppresses only the logical loss response, preserving MSS scaling and the PTB hold. Other-loss, ECN, repair-copy-loss and timeout matrices retain normal retransmission congestion control. Literal unchanged-cwnd and shared-path fanout obligations remain separate.
//# Note: A packetization layer that determines a probe packet is lost needs to
//# adapt the segment size of the retransmission. Using the reported size in the
//# last Packet Too Big message, however, can lead to further losses as there might
//# be smaller PMTU limits at the routers further along the path. This would lead to
//# loss of all retransmitted segments and therefore cause unnecessary congestion as
//# well as additional packets to be sent each time a new router announces a smaller
//# MTU. Any packetization layer that uses retransmission is therefore also
//# responsible for congestion control of its retransmissions [RFC8085].

fn ipv6_lost_probe_real_receiver_repairs_and_congestion() {
    for iss in [0, u32::MAX - 4000] { assert!(lost_probe_repairs(iss, false)); }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=IPv6 lost_probe_repairs uses real receiver ACKs and ntcp-ip6 parsing to assert repairs split within the original probe gap and conservative packet budget, including two decreasing exact original PTBs down to1280 and wrapping sequences. Normal repair admission remains active; finite full-tail proof suppresses only the logical loss response, preserving MSS scaling and the PTB hold. Other-loss, ECN, repair-copy-loss and timeout matrices retain normal retransmission congestion control. Literal unchanged-cwnd and shared-path fanout obligations remain separate.
//# Note: A packetization layer that determines a probe packet is lost needs to
//# adapt the segment size of the retransmission. Using the reported size in the
//# last Packet Too Big message, however, can lead to further losses as there might
//# be smaller PMTU limits at the routers further along the path. This would lead to
//# loss of all retransmitted segments and therefore cause unnecessary congestion as
//# well as additional packets to be sent each time a new router announces a smaller
//# MTU. Any packetization layer that uses retransmission is therefore also
//# responsible for congestion control of its retransmissions [RFC8085].

fn ipv6_smaller_ptb_preserves_probe_repair_boundary_regression() { assert!(lost_probe_repairs(0, true)); }

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-5.4
//= type=test
//= reason=IPv6 lost_probe_repairs uses real receiver ACKs and ntcp-ip6 parsing to assert repairs split within the original probe gap and conservative packet budget, including two decreasing exact original PTBs down to1280 and wrapping sequences. Normal repair admission remains active; finite full-tail proof suppresses only the logical loss response, preserving MSS scaling and the PTB hold. Other-loss, ECN, repair-copy-loss and timeout matrices retain normal retransmission congestion control. Literal unchanged-cwnd and shared-path fanout obligations remain separate.
//# Note: A packetization layer that determines a probe packet is lost needs to
//# adapt the segment size of the retransmission. Using the reported size in the
//# last Packet Too Big message, however, can lead to further losses as there might
//# be smaller PMTU limits at the routers further along the path. This would lead to
//# loss of all retransmitted segments and therefore cause unnecessary congestion as
//# well as additional packets to be sent each time a new router announces a smaller
//# MTU. Any packetization layer that uses retransmission is therefore also
//# responsible for congestion control of its retransmissions [RFC8085].

fn ipv6_smaller_ptb_preserves_wrapped_probe_repair_boundary_regression() { assert!(lost_probe_repairs(u32::MAX - 4000, true)); }

#[test]
//= https://www.rfc-editor.org/rfc/rfc8201#section-3
//= type=test
//= reason=No same-link bypass: PathService::select resolves an on-link route's next hop to the destination itself and keys, estimates and correlates that path exactly as a gateway path, so on-link destinations get the same shared estimate, Packet Too Big processing and PLPMTUD; the Host resolves the next hop by bounded host Neighbor Discovery (Host::resolve_neighbor holds output until an NS/NA exchange maps it), which changes no Path MTU state. Host test on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud: an on-link route is resolved by NS/NA before the SYN leaves and a downstream PTB correlated with a definitely submitted data segment lowers the path estimate to 1280 while the 1500 first-hop fact stays; core wire test ipv6_same_prefix_proxy_wire_path_does_not_bypass_downstream_ptb: 1500-to-1280 feedback, bounded repair and real receiver progress for a same-/64 peer. Namespace evidence (T19, AC-22; integration/rfc_host nd-proxy cases): the native runtime selects a destination inside its /64 through its on-link route, and a Linux router answers its Neighbor Solicitation for that destination, which lies behind it, as an NDP proxy (proxy_ndp with ip -6 neigh add proxy); no native segment precedes the solicited proxy NA and every segment carries the router's MAC with the destination's IPv6 address. After the router's downstream link falls from 1500 to 1280 its kernel-generated PTB (MTU 1280, valid checksum, Icmp6OutPktTooBigs rising by the PTBs captured) quotes a captured native packet larger than 1280, the dropped range is repaired in packets of at most 1280 octets, complete bidirectional hashed streams reach EOF with the native runtime as client and as server, the 1500-octet first-hop MTU stays, and existing and new sockets report 1280 through IPV6_MTU. The black-hole variant (the router's outgoing PTBs dropped by an owned nft rule) still delivers the stream through connection-local PLPMTUD fallback without a shared-estimate change, and the gateway variant shows the same PTB processing through an io.gateway route resolved by NS/NA.
//# Note that Path MTU Discovery must be performed even in cases where a node "thinks" a destination is attached to the same link as itself, as it might have a PMTU lower than the link MTU. In a situation such as when a neighboring router acts as proxy [ND] for some destination, the destination can appear to be directly connected, but it is in fact more than one hop away.
fn ipv6_same_prefix_proxy_wire_path_does_not_bypass_downstream_ptb() {
    for iss in [0, u32::MAX - 100] {
        let (mut a, mut b) = family_pair(v6_config(), false, iss);
        a.write(&[9; 1440]).unwrap();
        let original = wp(&mut a, 40);
        let (end, rx_start) = (a.snd_nxt, b.receive.next());
        assert!(original.len() == 1500 && feedback(&mut a, 41, &ptb(&original[..48], 1280)));
        assert_eq!((b.receive.next(), a.path_mtu_info().unwrap().first_hop_mtu, a.path_mtu_info().unwrap().current_mtu), (rx_start, 1500, 1280));
        for attempt in 0..4 {
            if !end.after(a.snd_una) { break; }
            let now = if attempt == 0 { 42 } else { let ex = a.loss_timer.unwrap().1; a.timeout(ex).unwrap(); ex };
            let repair = wp(&mut a, now);
            assert!(repair.len() <= 1280);
            receive(&mut b, now, &repair); deliver(&mut b, &mut a, now);
        }
        let mut received = [0; 1440];
        assert!(a.snd_una == end && b.read(&mut received) == Ok(1440) && received == [9; 1440]);
    }
}
