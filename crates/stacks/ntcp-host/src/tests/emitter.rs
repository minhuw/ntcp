use super::common::{MDL, Side};
use super::*;
use path::{AdminChange, AdminPolicy, AdminTarget};
use std::boxed::Box;
use std::sync::{Arc, Mutex};

const UDP: UdpLimits = UdpLimits { flows: 1, receive_datagrams: 1, max_payload: 4000, events: 1, evicted_signatures: 1, probe_receipts: 2 };
const UDP_OPTS: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };

fn datagrams(ipv4: u32) -> DatagramLimits {
    DatagramLimits {
        max_fragments: 8,
        identifiers: IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 2, ipv6_leases: 16 },
        connectionless: ConnectionlessSizing { ipv4, ipv6: 1280 },
        peer_reassembly_ipv4: None,
        peer_reassembly_ipv6: None,
        adjunct: AdjunctLimits::default(),
    }
}

fn counter_entropy(state: Arc<Mutex<u32>>) -> Entropy {
    Box::new(move |out: &mut [u8]| {
        let mut s = state.lock().unwrap();
        out.fill(*s as u8);
        *s = s.wrapping_add(1);
        Ok(())
    })
}

fn raw_side(local: SocketAddr, id: u64, lim: DatagramLimits) -> Side {
    managed_limited(local, id, config(2), false, None, None, |p, mut l| {
        l.datagrams = lim;
        let (p, l) = managed_udp_limits(p, l, UDP).unwrap();
        (p, l, 1)
    })
}

fn side(local: SocketAddr, id: u64, lim: DatagramLimits) -> Side {
    let mut s = raw_side(local, id, lim);
    s.0.set_entropy(counter_entropy(Arc::new(Mutex::new(0x5a))));
    s.0.start_identifiers(Continuity::Fresh).unwrap();
    s
}

fn fragment(peer_capability: Option<u32>) -> UdpSend {
    UdpSend { mode: UdpSendMode::Fragment, peer_capability }
}

fn piece(pkt: &[u8]) -> (usize, bool, u32, usize, Vec<u8>) {
    if pkt[0] >> 4 == 4 {
        let p = ntcp_ip::parse_fragment(pkt, false).unwrap();
        assert!(p.fragmentation.dont_fragment, "DF on every IPv4 packet");
        (usize::from(p.fragmentation.offset), p.fragmentation.more_fragments, u32::from(p.fragmentation.identification), p.header.len(), p.payload.to_vec())
    } else {
        let p = ntcp_ip6::parse_fragment(pkt).unwrap();
        match p.fragment {
            Some(f) => (usize::from(f.offset), f.more_fragments, f.identification, 48, p.payload.to_vec()),
            None => (0, false, 0, 40, p.payload.to_vec()),
        }
    }
}

fn send(
    a: &mut Side,
    now: u64,
    flow: UdpFlowId,
    mode: Option<UdpSend>,
    payload: &[u8],
    mut outcome: impl FnMut(usize) -> BackendOutcome,
) -> (Result<DatagramReport, DatagramError>, Vec<Vec<u8>>) {
    let (mut pkt, mut sent) = (vec![0; 8192], Vec::new());
    let res = a.0.udp_send_datagram(&a.1, MDL + now, flow, None, mode, payload, &mut pkt, |_, b| {
        let o = outcome(sent.len());
        sent.push(b.to_vec());
        o
    });
    (res, sent)
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Host fragmentation mimics IPv6 and happens only in the host: Host UDP datagrams in Fragment mode and the Host's Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) leave through one datagram emitter (Host::transmit, crates/stacks/ntcp-host/src/emitter.rs) that cuts an IPv4 datagram larger than the connectionless effective size with ntcp_ip::Fragmenter, which sets DF on every fragment, just as it cuts IPv6 (every fragment repeats the unfragmentable part, the base header and on an owner-configured Segment Routing route its Segment Routing Header, before the Fragment header, and the first fragment holds the complete upper-layer header); the atomic IPv4 encoder (encode_present) sets DF on every unfragmented packet, and TCP never enters source fragmentation. Host tests assert DF on every IPv4 fragment and packet of a fragmented send, the tun_echo IPv4 path asserts DF on TCP packets and PLPMTUD probes, and the integration/rfc_host fragment, fragment-ptb and adjunct-silence cases check DF on every captured IPv4 fragment and probe. User disposition of the SHOULD (recorded): an application that sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT on a native socket gets its ordinary IPv4 TCP output without DF, an application-requested exception; every such packet carries an Identification leased from the Host allocator for its (source, destination, TCP) tuple, the RFC 6864 ceiling holds the packet instead of reusing a value, its PLPMTUD probes keep DF and TCP is never source-fragmented (ntcp-socket tests managed_dont_leases_identifiers_keeps_df_on_probes_and_holds_at_the_ceiling and dont_packets_are_identified_from_startup). User disposition for administratively flagged routes (recorded decision B): on an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, which RFC 4821 does not update) every packet of TCP, Host::udp_send, Host::udp_send_datagram and Echo replies, Host source fragments included, leaves DF clear with a leased Identification and a recomputed header checksum under the RFC 1122 section 3.3.3 sending limit, and no probe is sent there; fragments on enabled routes keep DF (ntcp-host tests disabled_ipv4_route_clears_df_on_udp_datagrams_and_source_fragments, disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments and disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams).
//# All hosts SHOULD use IPv4 fragmentation in a mode that mimics IPv6 functionality. All fragmentation SHOULD be done on the host, and all IPv4 packets, including fragments, SHOULD have the DF bit set such that they will not be fragmented (again) in the network. See Section 8.
//= https://www.rfc-editor.org/rfc/rfc4821#section-8
//= type=test
//= reason=Host::udp_send_datagram's Fragment mode (crates/stacks/ntcp-host/src/udp.rs) fragments, in the host IP layer, an application datagram larger than the connectionless effective Path MTU E = min(shared ordinary budget, max(connectionless initial eff_pmtu, adjunct-confirmed lower bound)), which the probe outcomes a flow's application reports (4821-160) raise or bound for that flow only, to E even when it is smaller than the first-hop MTU, within the receiver reassembly guarantee (IPv4 576, IPv6 1500) or a capability the application states; a datagram the guarantee forbids fragmenting still goes whole within the shared budget. Every IPv4 fragment carries DF (except on an owner-disabled IPv4 route, the user's recorded decision B under RFC 1191 section 6.6, where every packet leaves DF clear) and a leased Identification, and IPv6 uses the same emitter, so the behavior is the same in both families. Host tests cut a 3000-octet datagram at E = 1280 below a 1500 first hop into 1276-octet IPv4 and 1280-octet IPv6 fragments with DF on each IPv4 fragment and one complete-datagram checksum; the integration/rfc_host fragment case captures tun_echo replies cut to E below the 1500 first hop, and fragment-ptb shows a real router PTB for an oversized DF first fragment lowering the path so the next datagram is refragmented at 1280. Section 9's exception is Probe mode (4821-158).
//# It is RECOMMENDED that IPv4 implementations use a strategy that mimics IPv6 functionality. When an application sends datagrams that are larger than the effective Path MTU, they SHOULD be fragmented to the Path MTU in the host IP layer even if they are smaller than the MTU of the first link, directly attached to the host. The DF bit SHOULD be set on the fragments, so they will not be fragmented again in the network. This technique will minimize the likelihood that applications will rely on IPv4 fragmentation in a way that cannot be implemented in IPv6. At least one major operating system already uses this strategy. Section 9 describes some exceptions to this rule when the application is sending oversized packets for probing or diagnostic purposes.
fn fragment_mode_cuts_to_the_effective_size_with_df_and_one_checksum() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 81, datagrams(1280));
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
        let overhead = if v6 { 48 } else { 28 };
        let limits = a.0.udp_datagram_limits(&a.1, flow, None, Some(fragment(Some(4000)))).unwrap();
        assert_eq!((limits.effective_size, limits.guarantee, limits.guarantee_stated), (1280, 4000, true));
        assert_eq!((limits.unfragmented_payload, limits.max_payload), (1500 - overhead, 4000 - overhead));
        let payload: Vec<u8> = (0..3000u32).map(|i| (i * 13) as u8).collect();
        let (report, sent) = send(&mut a, 5, flow, Some(fragment(Some(4000))), &payload, |_| BackendOutcome::Submitted);
        let report = report.unwrap();
        assert_eq!((report.fragments, report.submitted, report.possibly_submitted, report.terminal, sent.len()), (3, 3, 0, None, 3));
        let (mut data, mut ids) = (Vec::new(), Vec::new());
        for (i, bytes) in sent.iter().enumerate() {
            let (offset, more, id, header, chunk) = piece(bytes);
            assert_eq!((offset, more, header), (data.len(), i != 2, if v6 { 48 } else { 20 }));
            if more {
                assert_eq!((bytes.len(), chunk.len() % 8), (if v6 { 1280 } else { 1276 }, 0));
            }
            ids.push(id);
            data.extend_from_slice(&chunk);
        }
        assert!(ids.iter().all(|id| Some(*id) == report.identification));
        assert_eq!(ntcp_ip_common::parse_udp(local.ip(), remote.ip(), &data).unwrap().payload, &payload[..]);
        let records: Vec<_> = a.0.ledger.records().collect();
        assert_eq!(records.len(), 3);
        assert!(matches!(records[0].evidence.transport, Selector::UdpFirstFragment { length, .. } if usize::from(length) == 8 + payload.len()));
        for (r, bytes) in records[1..].iter().zip(&sent[1..]) {
            let (offset, more, _, header, chunk) = piece(bytes);
            assert_eq!(r.evidence.transport, Selector::Fragment { offset: offset as u16, more, prefix: FragmentPrefix::new(&chunk[..8]), logical_ports: (local.port(), remote.port()) });
            assert_eq!(r.evidence.header_len as usize, header);
        }
        assert_eq!(records.iter().map(|r| r.evidence.packet_len as usize).collect::<Vec<_>>(), sent.iter().map(Vec::len).collect::<Vec<_>>());
        let (second, _) = send(&mut a, 6, flow, Some(fragment(Some(4000))), &payload, |_| BackendOutcome::Submitted);
        assert_ne!(second.unwrap().identification, report.identification);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-4
//= type=test
//= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
//# All implementations MUST include mechanisms for applications to selectively transmit packets larger than the current effective Path MTU, but smaller than the first-hop link MTU. This is necessary to implement PLPMTUD using a connectionless protocol within an application and to implement diagnostic tools that do not rely on the operating system's implementation of Path MTU Discovery. See Section 9 for further discussion.
//= https://www.rfc-editor.org/rfc/rfc4821#section-9
//= type=test
//= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
//# All implementations MUST include a mechanism where applications using connectionless protocols can send their own probes. This is necessary to implement PLPMTUD in an application protocol as described in Section 10.4 or to implement diagnostic tools for debugging problems with PMTUD. There MUST be a mechanism that permits an application to send datagrams that are larger than eff_pmtu, the operating systems estimate of the Path MTU, without being fragmented. If these are IPv4 packets, they MUST have the DF bit set.
//= https://www.rfc-editor.org/rfc/rfc4821#section-9
//= type=test
//= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
//# At this time, most operating systems support two modes for sending datagrams: one that silently fragments packets that are too large, and another that rejects packets that are too large. Neither of these modes is suitable for implementing PLPMTUD in an application or diagnosing problems with Path MTU Discovery. A third mode is REQUIRED where the datagram is sent even if it is larger than the current estimate of the Path MTU.
//= https://www.rfc-editor.org/rfc/rfc4821#section-10.4
//= type=test
//= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
//# All application probing techniques require the ability to send messages that are larger than the current eff_pmtu described in Section 9.
fn probe_mode_sends_one_unfragmented_datagram_above_the_estimate() {
    let probe = UdpSend { mode: UdpSendMode::Probe, peer_capability: None };
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 84, datagrams(1024));
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
        let path = a.0.udp_path_limits(&a.1, flow, None).unwrap().path;
        a.0.trusted_decrease(1, path, 1280).unwrap();
        let overhead = if v6 { 48 } else { 28 };
        let limits = a.0.udp_datagram_limits(&a.1, flow, None, Some(probe)).unwrap();
        assert_eq!((limits.unfragmented_payload, limits.max_payload), (1280 - overhead, 1500 - overhead));
        let (res, sent) = send(&mut a, 5, flow, Some(probe), &[7; 1400], |_| BackendOutcome::Submitted);
        let rec = res.unwrap().probe.unwrap();
        let (off, more, _, hdr, _) = piece(&sent[0]);
        assert_eq!((sent.len(), off, more, hdr), (1, 0, false, if v6 { 40 } else { 20 }));
        assert_eq!((rec.definite, rec.size as usize, rec.above, rec.path, rec.submitted_at), (true, 1400 + overhead, Some(1280), path, MDL + 5));
        let (res, _) = send(&mut a, 6, flow, Some(probe), &[7; 1400], |_| BackendOutcome::Unknown);
        assert!(!res.unwrap().probe.unwrap().definite);
        let (res, sent) = send(&mut a, 7, flow, Some(probe), &[7; 1600], |_| BackendOutcome::Submitted);
        assert_eq!((res, sent.is_empty()), (Err(DatagramError::TooBig { max_payload: 1500 - overhead }), true));
        assert_eq!(a.0.udp_path_limits(&a.1, flow, None).unwrap().max_payload, 1280 - overhead);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-10.3
//= type=test
//= reason=The Host has a separate Host-wide control for the connectionless initial eff_pmtu, DatagramLimits::connectionless (ConnectionlessSizing, crates/stacks/ntcp-host/src/emitter.rs), distinct from TCP's PLPMTUD configuration: by default RFC 4821 section 7.2's suggested 1024 octets for IPv4 and the 1280-octet IPv6 minimum link MTU, validated when the Host is created. Until the Echo adjunct confirms a larger size, Host UDP Fragment mode and Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) cut fragments to min(shared ordinary budget, initial value), even below a 1500 first hop, and the initial value is never written into shared state or lowers another client's budget. Host tests assert the 1024/1280 effective size and fragments within it under a 1500 budget; the integration/rfc_host fragment case captures 1020-octet IPv4 and 1280-octet IPv6 reply fragments before any probe.
//# Since connectionless protocols might not keep enough state to effectively diagnose MTU black holes, it would be more robust to err on the side of using too small of an initial MTU (e.g., 1 kByte or less) prior to probing a path to measure the MTU. For this reason, implementations that use IP fragmentation SHOULD use an initial eff_pmtu, which is selected as described in Section 7.2, except using a separate global control for the default initial eff_mtu for connectionless protocols.
fn reported_limits_and_buffer_follow_the_send_decision_between_the_two_sizes() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 90, datagrams(1024));
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
        let overhead = if v6 { 48 } else { 28 };
        let effective = if v6 { 1280 } else { 1024 };
        let payload = vec![6u8; 1240];
        let complete = payload.len() + overhead;
        for cap in [Some(4000), None] {
            let mode = fragment(cap);
            let lim = a.0.udp_datagram_limits(&a.1, flow, None, Some(mode)).unwrap();
            let frag = cap.is_some() || v6;
            assert_eq!((lim.effective_size, lim.effective_payload, lim.unfragmented_payload, lim.fragments(payload.len())), (effective, effective as usize - overhead, 1500 - overhead, frag));
            assert_eq!(lim.fragmentable_payload, match (cap, v6) { (Some(_), _) => 4000 - overhead, (None, false) => 576 - overhead, (None, true) => 1500 - overhead });
            let len = lim.buffer_len(payload.len());
            assert_eq!(len, if frag { effective as usize + 8 + payload.len() } else { complete });
            if frag {
                let mut short = vec![0; len - 1];
                assert_eq!(a.0.udp_send_datagram(&a.1, MDL + 5, flow, None, Some(mode), &payload, &mut short, |_, _| panic!("none")), Err(DatagramError::Host(Error::Capacity)));
            }
            let (mut pkt, mut sent) = (vec![0; len], Vec::new());
            let rep = a.0.udp_send_datagram(&a.1, MDL + 6, flow, None, Some(mode), &payload, &mut pkt, |_, b| { sent.push(b.len()); BackendOutcome::Submitted }).unwrap();
            assert_eq!(rep.ip_len, complete);
            if frag {
                assert!(rep.fragments == 2 && sent.iter().all(|&n| n <= effective as usize));
            } else {
                assert_eq!((rep.fragments, rep.identification, sent.as_slice()), (1, None, &[complete][..]));
            }
        }
        let lim = a.0.udp_datagram_limits(&a.1, flow, None, Some(fragment(Some(4000)))).unwrap();
        assert!(!lim.fragments(lim.effective_payload) && lim.buffer_len(lim.effective_payload) == lim.effective_payload + overhead);
        let refuse = a.0.udp_datagram_limits(&a.1, flow, None, Some(UdpSend::default())).unwrap();
        assert_eq!((refuse.fragmentable_payload, refuse.fragments(payload.len()), refuse.buffer_len(payload.len())), (0, false, complete));
    }
}

#[test]
fn emitter_modes_peer_guarantee_and_discovery_disable() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let (overhead, guarantee) = if v6 { (48, 1500u32) } else { (28, 576u32) };
        let mut a = side(local, 82, datagrams(1024));
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
        // Peer guarantee refuses beyond guarantee unless stated; never below path budget.
        let (res, sent) = send(&mut a, 5, flow, Some(fragment(None)), &[1; 3000], |_| BackendOutcome::Submitted);
        assert_eq!((res, sent.is_empty()), (Err(DatagramError::PeerLimit { max_payload: 1500 - overhead, guarantee }), true));
        let (res, sent) = send(&mut a, 6, flow, Some(fragment(None)), &[2; 1400], |_| BackendOutcome::Submitted);
        let rep = res.unwrap();
        if v6 { assert!(rep.fragments == 2 && rep.identification.is_some()); } else { assert_eq!((rep.fragments, rep.identification, sent[0].len()), (1, None, 1400 + overhead)); }
        let (res, sent) = send(&mut a, 7, flow, Some(fragment(None)), &vec![3; guarantee as usize - overhead], |_| BackendOutcome::Submitted);
        if v6 { assert!(res.unwrap().fragments == 2 && sent.iter().all(|p| p.len() <= 1280)); } else { assert_eq!(res.unwrap().fragments, 1); }
        a.0.udp_set_send(flow, fragment(Some(4000))).unwrap();
        assert!(send(&mut a, 8, flow, None, &[4; 3000], |_| BackendOutcome::Submitted).0.unwrap().fragments > 1);

        // Refuse mode and udp_send preserve unfragmented contract.
        let mut a = side(local, 83, datagrams(1024));
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
        let max_payload = 1500 - overhead;
        let (res, sent) = send(&mut a, 5, flow, None, &[0; 1600], |_| BackendOutcome::Submitted);
        assert_eq!((res, sent.is_empty()), (Err(DatagramError::TooBig { max_payload }), true));
        let mut pkt = vec![0; 4000];
        assert_eq!(a.0.udp_send(&a.1, 5, flow, None, &[0; 1600], &mut pkt, |_, _| BackendOutcome::Submitted), Err(UdpSendError::TooBig { max_payload }));
        let (res, sent) = send(&mut a, 6, flow, None, &[0; 1000], |_| BackendOutcome::Submitted);
        assert_eq!((res.unwrap().fragments, sent.len()), (1, 1));

        // Discovery disable caps existing flow immediately, refuses Probe, and restores cleanly.
        let remote7 = SocketAddr::new(remote.ip(), 7);
        let mut a = side(local, 9900 + u64::from(v6), datagrams(576));
        let flow = a.0.udp_open(&a.1, local, Some(remote7), UDP_OPTS).unwrap();
        let before = a.0.udp_path_limits(&a.1, flow, None).unwrap();
        let path = before.path;
        let cap = a.0.administration();
        let set_dis = |a: &mut Side, dis: bool| {
            let exp = a.0.admin_path(&cap, path).unwrap().generation;
            let c = a.0.admin_validate(&cap, MDL, AdminChange { target: AdminTarget::Path(path), expected: exp, policy: AdminPolicy { discovery_disabled: dis, estimate: None } }).unwrap();
            a.0.admin_apply(&cap, &mut a.1, c).unwrap();
        };
        let probe = UdpSend { mode: UdpSendMode::Probe, peer_capability: None };
        let refuse = UdpSend { mode: UdpSendMode::Refuse, peer_capability: None };
        set_dis(&mut a, true);
        assert_eq!(a.0.udp_path_change(flow).unwrap().unwrap().max_payload, (if v6 { 1280 } else { 576 }) - overhead);
        assert_eq!(a.0.udp_datagram_limits(&a.1, flow, None, Some(probe)).unwrap().max_payload, 0);
        let (res, sent) = send(&mut a, 1, flow, Some(probe), &[1; 100], |_| panic!("no probe"));
        assert_eq!((res.err(), sent.is_empty()), (Some(DatagramError::DiscoveryDisabled), true));
        if v6 {
            assert_eq!(send(&mut a, 2, flow, Some(refuse), &[2; 1400], |_| BackendOutcome::Submitted).0.err(), Some(DatagramError::TooBig { max_payload: 1280 - overhead }));
            let (r, s) = send(&mut a, 3, flow, Some(refuse), &[3; 1280 - 48], |_| BackendOutcome::Submitted);
            assert!(r.is_ok() && s.len() == 1 && s[0].len() == 1280);
            let (r, s) = send(&mut a, 4, flow, Some(fragment(None)), &[4; 1400], |_| BackendOutcome::Submitted);
            assert!(r.is_ok() && s.len() > 1 && s.iter().all(|p| p.len() <= 1280));
        }
        set_dis(&mut a, false);
        assert_eq!((a.0.udp_path_change(flow).unwrap().unwrap().max_payload, a.0.paths().path_snapshot(path).unwrap().learned_mtu()), (before.max_payload, None));
    }
}

#[test]
fn partial_outcomes_and_unfragmentable_flag() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        for stop in 0..3 {
            for term in [BackendOutcome::WouldBlock, BackendOutcome::NotSubmitted, BackendOutcome::Unknown] {
                let mut a = side(local, 85, datagrams(1280));
                let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
                let (res, sent) = send(&mut a, 5, flow, Some(fragment(Some(4000))), &[9; 3000], |i| if i < stop { BackendOutcome::Submitted } else { term });
                assert_eq!(sent.len(), stop + 1);
                let records: Vec<_> = a.0.ledger.records().collect();
                let poss = usize::from(term == BackendOutcome::Unknown);
                if stop == 0 && poss == 0 {
                    assert_eq!(res, Err(DatagramError::NotSubmitted(term)));
                } else {
                    let rep = res.unwrap();
                    assert_eq!((rep.fragments, rep.submitted, rep.possibly_submitted, rep.terminal), (3, stop, poss, Some(term)));
                }
                assert_eq!((records.len(), records.iter().filter(|r| r.possibly_submitted).count(), a.0.ledger.pending_count()), (stop + poss, poss, 0));
                let (retry, again) = send(&mut a, 6, flow, Some(fragment(Some(4000))), &[9; 3000], |_| BackendOutcome::Submitted);
                assert!(retry.unwrap().submitted == 3 && piece(&again[0]).2 != piece(&sent[0]).2);
            }
        }
    }
    let mut v4 = [0u8; 20];
    v4[0] = 0x45;
    assert!(!unfragmentable(&v4));
    v4[6] = 0x40;
    assert!(unfragmentable(&v4));
    let mut v6 = [0u8; 48];
    (v6[0], v6[6]) = (0x60, 6);
    assert!(unfragmentable(&v6));
    v6[6] = 44;
    assert!(!unfragmentable(&v6));
}

#[test]
fn identifier_allocation_bounds_and_transfer() {
    // Unstarted and missing/failing entropy backpressure; unfragmented needs none.
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = raw_side(local, 86, datagrams(1280));
        let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
        let big = fragment(Some(4000));
        assert_eq!(send(&mut a, 5, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0, Err(DatagramError::Backpressure(IdentifierBackpressure::Unavailable)));
        a.0.start_identifiers(Continuity::Fresh).unwrap();
        assert_eq!(a.0.start_identifiers(Continuity::Fresh), Err(Error::InvalidContext));
        assert_eq!(send(&mut a, 10 + MDL, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0, Err(DatagramError::Backpressure(IdentifierBackpressure::Entropy)));
        a.0.set_entropy(Box::new(|_| Err(EntropyError)));
        assert_eq!(send(&mut a, 10 + MDL, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0, Err(DatagramError::Backpressure(IdentifierBackpressure::Entropy)));
        assert_eq!(send(&mut a, 10 + MDL, flow, Some(big), &[1; 1000], |_| BackendOutcome::Submitted).0.unwrap().identification, None);
        a.0.set_entropy(counter_entropy(Arc::new(Mutex::new(1))));
        assert!(send(&mut a, 10 + MDL, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0.unwrap().identification.is_some());
    }

    // IPv4: 65536 unique per tuple per MDL, then backpressure until oldest block expires.
    let mut alloc4 = IdentifierAllocator::new(IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 2, ipv6_leases: 0 }, 1_000_000).unwrap();
    alloc4.start();
    let mut ent = counter_entropy(Arc::new(Mutex::new(0xff)));
    let (s, d, other): (IpAddr, IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), "192.0.2.3".parse().unwrap());
    let (mut seen, mut last) = (std::collections::HashSet::new(), None);
    for i in 0..65536u32 {
        let id = alloc4.issue(MDL + 1 + u64::from(i), s, d, 17, Some(&mut ent)).unwrap();
        assert!(seen.insert(id));
        last = Some(id);
    }
    assert_eq!((seen.len(), last), (65536, Some(0xfeff)));
    let Err(IdentifierBackpressure::Exhausted { retry_at }) = alloc4.issue(MDL + 70_000, s, d, 17, Some(&mut ent)) else { panic!("exhausted") };
    assert!(retry_at > MDL + 70_000);
    assert!(alloc4.issue(MDL + 70_000, s, d, 1, Some(&mut ent)).is_ok());
    assert!(matches!(alloc4.issue(MDL + 70_000, s, other, 17, Some(&mut ent)), Err(IdentifierBackpressure::Exhausted { .. })));
    assert!(alloc4.issue(retry_at, s, d, 17, Some(&mut ent)).is_ok());

    // IPv6: checks live leases, bounds collisions, expires cleanly.
    let mut alloc6 = IdentifierAllocator::new(IdentifierLimits { lifetime_seconds: 1, ipv4_tuples: 0, ipv6_leases: 3 }, 1_000_000).unwrap();
    alloc6.start();
    const B: u64 = 1_000_000;
    let (s6, d6, o6): (IpAddr, IpAddr, IpAddr) = ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap(), "2001:db8::3".parse().unwrap());
    let mut constant: Entropy = Box::new(|out| { out.fill(7); Ok(()) });
    let first = alloc6.issue(B + 1, s6, d6, 17, Some(&mut constant)).unwrap();
    assert_eq!(first, 0x0707_0707);
    assert!(matches!(alloc6.issue(B + 2, s6, d6, 17, Some(&mut constant)), Err(IdentifierBackpressure::Exhausted { .. })));
    assert_eq!(alloc6.issue(B + 2, s6, o6, 17, Some(&mut constant)), Ok(first));
    let mut ent = counter_entropy(Arc::new(Mutex::new(1)));
    alloc6.issue(B + 3, s6, d6, 17, Some(&mut ent)).unwrap();
    assert_eq!(alloc6.issue(B + 4, s6, d6, 17, Some(&mut ent)), Err(IdentifierBackpressure::Exhausted { retry_at: B + 1_000_001 }));
    assert!(alloc6.issue(B + 1_000_001, s6, d6, 17, Some(&mut ent)).is_ok());
    assert_eq!(alloc6.issue(B + 1_000_002, s6, d6, 17, Some(&mut constant)), Ok(first));

    // Continuity transfer carries live leases across Host replacement; unstarted rejected.
    let (local, remote) = addresses(false);
    let mut a = side(local, 87, datagrams(1280));
    let flow = a.0.udp_open(&a.1, local, Some(remote), UDP_OPTS).unwrap();
    let big = fragment(Some(4000));
    let mut ids = std::collections::HashSet::new();
    for now in 1..=3 {
        assert!(ids.insert(send(&mut a, now, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0.unwrap().identification.unwrap()));
    }
    let taken = a.0.take_identifiers().unwrap();
    assert!(matches!(send(&mut a, 4, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0, Err(DatagramError::Backpressure(_))));
    let mut b = raw_side(local, 88, datagrams(1280));
    b.0.set_entropy(counter_entropy(Arc::new(Mutex::new(0x5a))));
    b.0.start_identifiers(Continuity::Transfer(taken)).unwrap();
    let flow = b.0.udp_open(&b.1, local, Some(remote), UDP_OPTS).unwrap();
    for now in 5..=7 {
        assert!(ids.insert(send(&mut b, now, flow, Some(big), &[1; 3000], |_| BackendOutcome::Submitted).0.unwrap().identification.unwrap()));
    }
    let mut c = raw_side(local, 89, datagrams(1280));
    let unstarted = c.0.take_identifiers().unwrap();
    assert_eq!(b.0.start_identifiers(Continuity::Transfer(unstarted)), Err(Error::InvalidContext));
}
