use super::common::{
    MDL, Side, admin_set_path, apol, make_side_ex, open_udp, std_datagrams, u_path, udp_send_dgram,
};
use super::*;
use std::boxed::Box;
use std::sync::{Arc, Mutex};

const UDP: UdpLimits = UdpLimits { flows: 1, receive_datagrams: 1, max_payload: 4000, events: 1, evicted_signatures: 1, probe_receipts: 2 };
fn counter_ent(st: Arc<Mutex<u32>>) -> Entropy { Box::new(move |out: &mut [u8]| { let mut s = st.lock().unwrap(); out.fill(*s as u8); *s = s.wrapping_add(1); Ok(()) }) }
fn raw_side(local: SocketAddr, id: u64, ipv4: u32) -> Side {
    let mut s = make_side_ex(local, id, config(2), std_datagrams(ipv4, false, 0), UDP, IcmpOutputLimits::default(), ReassemblyLimits::default(), false);
    s.0.set_entropy(Box::new(|_| Err(EntropyError))); s
}
fn side(local: SocketAddr, id: u64, ipv4: u32) -> Side {
    let mut s = make_side_ex(local, id, config(2), std_datagrams(ipv4, false, 0), UDP, IcmpOutputLimits::default(), ReassemblyLimits::default(), false);
    s.0.set_entropy(counter_ent(Arc::new(Mutex::new(0x5a)))); s.0.start_identifiers(Continuity::Fresh).unwrap(); s
}
fn frag(cap: Option<u32>) -> UdpSend { UdpSend { mode: UdpSendMode::Fragment, peer_capability: cap } }
fn piece(pkt: &[u8]) -> (usize, bool, u32, usize, Vec<u8>) {
    if pkt[0] >> 4 == 4 { let p = ntcp_ip::parse_fragment(pkt, false).unwrap(); assert!(p.fragmentation.dont_fragment); (usize::from(p.fragmentation.offset), p.fragmentation.more_fragments, u32::from(p.fragmentation.identification), p.header.len(), p.payload.to_vec()) }
    else { let p = ntcp_ip6::parse_fragment(pkt).unwrap(); p.fragment.map_or((0, false, 0, 40, p.payload.to_vec()), |f| (usize::from(f.offset), f.more_fragments, f.identification, 48, p.payload.to_vec())) }
}
fn send(a: &mut Side, now: u64, flow: UdpFlowId, m: Option<UdpSend>, pl: &[u8], out: impl FnMut(usize) -> BackendOutcome) -> (Result<DatagramReport, DatagramError>, Vec<Vec<u8>>) {
    udp_send_dgram(a, MDL + now, flow, None, m, pl, out)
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
//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# This field indicates where in the datagram this fragment belongs. The
//# fragment offset is measured in units of 8 octets (64 bits). The first
//# fragment has offset zero.
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
//= type=test
//# The Fragment header is used by an IPv6 source to send a packet larger than
//# would fit in the path MTU to its destination.
//= https://www.rfc-editor.org/rfc/rfc5722#section-4
//= type=test
//# IPv6 nodes transmitting datagrams that need to be fragmented MUST NOT
//# create overlapping fragments.
fn fragment_mode_cuts_to_the_effective_size_with_df_and_one_checksum() {
    for v6 in [false, true] {
        let ((local, remote), oh) = (addresses(v6), if v6 { 48 } else { 28 });
        let mut a = side(local, 81, 1280);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let lim = a.0.udp_datagram_limits(&a.1, flow, None, Some(frag(Some(4000)))).unwrap();
        let pl: Vec<u8> = (0..3000u32).map(|i| (i * 13) as u8).collect();
        let (rep, sent) = send(&mut a, 5, flow, Some(frag(Some(4000))), &pl, |_| BackendOutcome::Submitted);
        let rep = rep.unwrap();
        assert_eq!((lim.effective_size, lim.guarantee, lim.guarantee_stated, lim.unfragmented_payload, lim.max_payload, rep.fragments, rep.submitted, rep.possibly_submitted, rep.terminal, sent.len()), (1280, 4000, true, 1500 - oh, 4000 - oh, 3, 3, 0, None, 3));
        let mut data = Vec::new();
        for (i, b) in sent.iter().enumerate() {
            let (off, more, id, hdr, chunk) = piece(b);
            assert!((off, more, hdr, Some(id)) == (data.len(), i != 2, if v6 { 48 } else { 20 }, rep.identification) && (!more || (b.len(), chunk.len() % 8) == (if v6 { 1280 } else { 1276 }, 0)));
            data.extend_from_slice(&chunk);
        }
        let recs: Vec<_> = a.0.ledger.records().collect();
        assert!(ntcp_ip_common::parse_udp(local.ip(), remote.ip(), &data).unwrap().payload == &pl[..] && recs.len() == 3 && matches!(recs[0].evidence.transport, Selector::UdpFirstFragment { length, .. } if usize::from(length) == 8 + pl.len()));
        assert_ne!(send(&mut a, 6, flow, Some(frag(Some(4000))), &pl, |_| BackendOutcome::Submitted).0.unwrap().identification, rep.identification);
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
        let ((local, remote), oh) = (addresses(v6), if v6 { 48 } else { 28 });
        let mut a = side(local, 84, 1024);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let path = u_path(&mut a, flow); a.0.trusted_decrease(1, path, 1280).unwrap();
        let lim = a.0.udp_datagram_limits(&a.1, flow, None, Some(probe)).unwrap();
        let (res, sent) = send(&mut a, 5, flow, Some(probe), &[7; 1400], |_| BackendOutcome::Submitted);
        let (rec, (off, more, _, hdr, _)) = (res.unwrap().probe.unwrap(), piece(&sent[0]));
        assert_eq!((lim.unfragmented_payload, lim.max_payload, sent.len(), off, more, hdr, rec.definite, rec.size as usize, rec.above, rec.path, rec.submitted_at), (1280 - oh, 1500 - oh, 1, 0, false, if v6 { 40 } else { 20 }, true, 1400 + oh, Some(1280), path, MDL + 5));
        let (r2, s2) = send(&mut a, 7, flow, Some(probe), &[7; 1600], |_| BackendOutcome::Submitted);
        assert!(!send(&mut a, 6, flow, Some(probe), &[7; 1400], |_| BackendOutcome::Unknown).0.unwrap().probe.unwrap().definite && (r2, s2.is_empty(), a.0.udp_path_limits(&a.1, flow, None).unwrap().max_payload) == (Err(DatagramError::TooBig { max_payload: 1500 - oh }), true, 1280 - oh));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-10.3
//= type=test
//= reason=The Host has a separate Host-wide control for the connectionless initial eff_pmtu, DatagramLimits::connectionless (ConnectionlessSizing, crates/stacks/ntcp-host/src/emitter.rs), distinct from TCP's PLPMTUD configuration: by default RFC 4821 section 7.2's suggested 1024 octets for IPv4 and the 1280-octet IPv6 minimum link MTU, validated when the Host is created. Until the Echo adjunct confirms a larger size, Host UDP Fragment mode and Echo Replies (a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) cut fragments to min(shared ordinary budget, initial value), even below a 1500 first hop, and the initial value is never written into shared state or lowers another client's budget. Host tests assert the 1024/1280 effective size and fragments within it under a 1500 budget; the integration/rfc_host fragment case captures 1020-octet IPv4 and 1280-octet IPv6 reply fragments before any probe.
//# Since connectionless protocols might not keep enough state to effectively diagnose MTU black holes, it would be more robust to err on the side of using too small of an initial MTU (e.g., 1 kByte or less) prior to probing a path to measure the MTU. For this reason, implementations that use IP fragmentation SHOULD use an initial eff_pmtu, which is selected as described in Section 7.2, except using a separate global control for the default initial eff_mtu for connectionless protocols.
fn reported_limits_and_buffer_follow_the_send_decision_between_the_two_sizes() {
    for v6 in [false, true] {
        let ((local, remote), oh, eff, pl) = (addresses(v6), if v6 { 48 } else { 28 }, if v6 { 1280 } else { 1024 }, vec![6u8; 1240]);
        let (mut a, complete) = (side(local, 90, 1024), pl.len() + oh);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        for cap in [Some(4000), None] {
            let (mode, f) = (frag(cap), cap.is_some() || v6);
            let lim = a.0.udp_datagram_limits(&a.1, flow, None, Some(mode)).unwrap();
            let len = lim.buffer_len(pl.len());
            assert_eq!((lim.effective_size, lim.unfragmented_payload, lim.fragments(pl.len()), len), (eff, 1500 - oh, f, if f { eff as usize + 8 + pl.len() } else { complete }));
            if f { assert_eq!(a.0.udp_send_datagram(&a.1, MDL + 5, flow, None, Some(mode), &pl, &mut vec![0; len - 1], |_, _| panic!()), Err(DatagramError::Host(Error::Capacity))); }
            let (mut pkt, mut sent) = (vec![0; len], Vec::new());
            let rep = a.0.udp_send_datagram(&a.1, MDL + 6, flow, None, Some(mode), &pl, &mut pkt, |_, b| { sent.push(b.len()); BackendOutcome::Submitted }).unwrap();
            assert!((rep.ip_len, rep.fragments > 1) == (complete, f) && if f { sent.iter().all(|&n| n <= eff as usize) } else { sent == [complete] });
        }
        let r = a.0.udp_datagram_limits(&a.1, flow, None, Some(UdpSend::default())).unwrap();
        assert_eq!((r.fragmentable_payload, r.fragments(pl.len()), r.buffer_len(pl.len())), (0, false, complete));
    }
}

//= https://www.rfc-editor.org/rfc/rfc791#section-2.3
//= type=test
//# An internet datagram can be marked "don't fragment." Any internet
//# datagram so marked is not to be internet fragmented under any
//# circumstances.
//= https://www.rfc-editor.org/rfc/rfc7739#section-4
//= type=test
//# From a security standpoint, unpredictable Identification values are
//# desirable. However, this is somewhat at odds with the "reuse"
//# requirements specified in [RFC2460], that specifies that an
//# Identification value must be different than that employed for any other
//# fragmented packet sent recently with the same Source Address and
//# Destination Address.
//= https://www.rfc-editor.org/rfc/rfc7739#section-5.2
//= type=test
//# With such a scheme, the Identification of each fragmented datagram would
//# be selected as:
//#
//#    Identification = random()
//#
//# where "random()" is the PRNG.
#[test]
fn modes_discovery_disable_partial_outcomes_and_identifier_allocation() {
    let (probe, refuse) = (UdpSend { mode: UdpSendMode::Probe, peer_capability: None }, UdpSend { mode: UdpSendMode::Refuse, peer_capability: None });
    for v6 in [false, true] {
        let ((local, remote), oh, guar) = (addresses(v6), if v6 { 48 } else { 28 }, if v6 { 1500u32 } else { 576 });
        let mut a = side(local, 82, 1024);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        assert_eq!((send(&mut a, 5, flow, Some(frag(None)), &[1; 3000], |_| BackendOutcome::Submitted).0, send(&mut a, 6, flow, Some(frag(None)), &[2; 1400], |_| BackendOutcome::Submitted).0.unwrap().fragments > 1), (Err(DatagramError::PeerLimit { max_payload: 1500 - oh, guarantee: guar }), v6));
        a.0.udp_set_send(flow, frag(Some(4000))).unwrap();
        assert!(send(&mut a, 7, flow, None, &[4; 3000], |_| BackendOutcome::Submitted).0.unwrap().fragments > 1 && send(&mut a, 8, flow, Some(refuse), &[0; 1600], |_| BackendOutcome::Submitted).0 == Err(DatagramError::TooBig { max_payload: 1500 - oh }));
        let before = a.0.udp_path_limits(&a.1, flow, None).unwrap();
        admin_set_path(&mut a, MDL, before.path, apol(true, None)).unwrap();
        assert_eq!((a.0.udp_path_change(flow).unwrap().unwrap().max_payload, send(&mut a, 9, flow, Some(probe), &[1; 100], |_| panic!()).0.err()), ((if v6 { 1280 } else { 576 }) - oh, Some(DatagramError::DiscoveryDisabled)));
        if v6 { let (r, s) = send(&mut a, 10, flow, Some(frag(None)), &[4; 1400], |_| BackendOutcome::Submitted); assert!(r.is_ok() && s.len() > 1 && s.iter().all(|p| p.len() <= 1280)); }
        admin_set_path(&mut a, MDL + 11, before.path, apol(false, None)).unwrap();
        assert_eq!(a.0.udp_path_change(flow).unwrap().unwrap().max_payload, before.max_payload);

        for (stop, term) in [(0, BackendOutcome::WouldBlock), (1, BackendOutcome::NotSubmitted), (2, BackendOutcome::Unknown)] {
            let mut a = side(local, 85, 1280);
            let flow = open_udp(&mut a, local, Some(remote), 0);
            let (res, sent) = send(&mut a, 5, flow, Some(frag(Some(4000))), &[9; 3000], |i| if i < stop { BackendOutcome::Submitted } else { term });
            let poss = usize::from(term == BackendOutcome::Unknown);
            assert_eq!((sent.len(), a.0.ledger.records().count(), a.0.ledger.pending_count()), (stop + 1, stop + poss, 0));
            if stop == 0 && poss == 0 { assert_eq!(res, Err(DatagramError::NotSubmitted(term))); } else { let r = res.unwrap(); assert_eq!((r.submitted, r.possibly_submitted, r.terminal), (stop, poss, Some(term))); }
            let (retry, again) = send(&mut a, 6, flow, Some(frag(Some(4000))), &[9; 3000], |_| BackendOutcome::Submitted);
            assert!(retry.unwrap().submitted == 3 && piece(&again[0]).2 != piece(&sent[0]).2);
        }
        let mut a = raw_side(local, 86, 1280);
        let flow = open_udp(&mut a, local, Some(remote), 0);
        assert_eq!(send(&mut a, 5, flow, Some(frag(Some(4000))), &[1; 3000], |_| BackendOutcome::Submitted).0, Err(DatagramError::Backpressure(IdentifierBackpressure::Unavailable)));
        a.0.start_identifiers(Continuity::Fresh).unwrap();
        assert_eq!((a.0.start_identifiers(Continuity::Fresh), send(&mut a, 10 + MDL, flow, Some(frag(Some(4000))), &[1; 3000], |_| BackendOutcome::Submitted).0, send(&mut a, 10 + MDL, flow, Some(frag(Some(4000))), &[1; 1000], |_| BackendOutcome::Submitted).0.unwrap().identification), (Err(Error::InvalidContext), Err(DatagramError::Backpressure(IdentifierBackpressure::Entropy)), None));
    }
    let (mut v4, mut v6) = ([0u8; 20], [0u8; 48]); (v4[0], v6[0], v6[6]) = (0x45, 0x60, 6);
    assert!(!unfragmentable(&v4) && unfragmentable(&v6));
    (v4[6], v6[6]) = (0x40, 44); assert!(unfragmentable(&v4) && !unfragmentable(&v6));

    let mut alloc4 = IdentifierAllocator::new(IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 2, ipv6_leases: 0 }, 1_000_000).unwrap();
    alloc4.start();
    let (mut ent, s, d, mut seen) = (counter_ent(Arc::new(Mutex::new(0xff))), "192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), std::collections::HashSet::new());
    for i in 0..65536u32 { assert!(seen.insert(alloc4.issue(MDL + 1 + u64::from(i), s, d, 17, Some(&mut ent)).unwrap())); }
    let Err(IdentifierBackpressure::Exhausted { retry_at }) = alloc4.issue(MDL + 70_000, s, d, 17, Some(&mut ent)) else { panic!() };
    assert!(alloc4.issue(MDL + 70_000, s, d, 1, Some(&mut ent)).is_ok() && alloc4.issue(retry_at, s, d, 17, Some(&mut ent)).is_ok());

    let ((local, remote), mut ids) = (addresses(false), std::collections::HashSet::new());
    let mut a = side(local, 87, 1280);
    let flow = open_udp(&mut a, local, Some(remote), 0);
    for t in 1..=3 { assert!(ids.insert(send(&mut a, t, flow, Some(frag(Some(4000))), &[1; 3000], |_| BackendOutcome::Submitted).0.unwrap().identification.unwrap())); }
    let taken = a.0.take_identifiers().unwrap();
    assert!(matches!(send(&mut a, 4, flow, Some(frag(Some(4000))), &[1; 3000], |_| BackendOutcome::Submitted).0, Err(DatagramError::Backpressure(_))));
    let mut b = raw_side(local, 88, 1280);
    b.0.set_entropy(counter_ent(Arc::new(Mutex::new(0x5a)))); b.0.start_identifiers(Continuity::Transfer(taken)).unwrap();
    let fb = open_udp(&mut b, local, Some(remote), 0);
    for t in 5..=7 { assert!(ids.insert(send(&mut b, t, fb, Some(frag(Some(4000))), &[1; 3000], |_| BackendOutcome::Submitted).0.unwrap().identification.unwrap())); }
    assert_eq!(b.0.start_identifiers(Continuity::Transfer(raw_side(local, 89, 1280).0.take_identifiers().unwrap())), Err(Error::InvalidContext));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc6437#section-2
//= type=test
//# The 20-bit Flow Label field in the IPv6 header [RFC2460] is used by a node to label packets of a flow. A Flow Label of zero is used to indicate packets that have not been labeled.
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//= type=test
//# To enable Flow-Label-based classification, source nodes SHOULD assign each unrelated transport connection and application data stream to a new flow. A typical definition of a flow for this purpose is any set of packets carrying the same 5-tuple {dest addr, source addr, protocol, dest port, source port}.
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//= type=test
//# It is therefore RECOMMENDED that source hosts support the flow label by setting the flow label field for all packets of a given flow to the same value chosen from an approximation to a discrete uniform distribution.
//= https://www.rfc-editor.org/rfc/rfc6437#section-3
//= type=test
//# A source node that does not otherwise set the flow label MUST set its value to zero.
fn ipv6_flow_labels_for_udp_fragments_unconnected_icmp_and_ndp() {
    use super::common::{
        STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, echo_packet, half_entropy, input_plain, ip_meta,
        nb_host, nd_recv_caps, udp_datagram,
    };
    let wire_fl = |pkt: &[u8]| (u32::from(pkt[1] & 0x0f) << 16) | (u32::from(pkt[2]) << 8) | u32::from(pkt[3]);
    let valid_fl = |fl: u32| (1..=0x000F_FFFF).contains(&fl);

    let (local, remote_a) = addresses(true);
    let remote_b: SocketAddr = "[2001:db8::3]:9090".parse().unwrap();
    let local_2: SocketAddr = "[2001:db8::1]:1001".parse().unwrap();
    let mut dlim = std_datagrams(1280, false, 3);
    dlim.peer_reassembly_ipv6 = Some(4000);
    let mut a = make_side_ex(
        local, 91, config(2),
        dlim,
        STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY, true,
    );

    // Connected IPv6 UDP flow: non-zero constant flow label across whole datagrams & fragments.
    let f1 = open_udp(&mut a, local, Some(remote_a), 0);
    let (_, w1) = udp_send_dgram(&mut a, MDL + 1, f1, None, None, b"first", |_| BackendOutcome::Submitted);
    let (_, w2) = udp_send_dgram(&mut a, MDL + 2, f1, None, None, b"second", |_| BackendOutcome::Submitted);
    let (rep, frags) = udp_send_dgram(&mut a, MDL + 3, f1, None, Some(frag(Some(4000))), &[0x7a; 3000], |_| BackendOutcome::Submitted);
    let fl1 = wire_fl(&w1[0]);
    assert!(valid_fl(fl1));
    assert_eq!(wire_fl(&w2[0]), fl1);
    assert!(rep.unwrap().fragments == 3 && frags.len() == 3);
    assert!(frags.iter().all(|f| wire_fl(f) == fl1));

    // Different connected IPv6 UDP 5-tuple gets a distinct non-zero flow label.
    let f2 = open_udp(&mut a, local_2, Some(remote_a), 0);
    let (_, w_other) = udp_send_dgram(&mut a, MDL + 4, f2, None, None, b"other", |_| BackendOutcome::Submitted);
    let fl2 = wire_fl(&w_other[0]);
    assert!(valid_fl(fl2) && fl2 != fl1);

    // Unconnected IPv6 UDP flow: Peer A -> Peer B -> Peer A (whole + fragments) keeps per-5-tuple constant label.
    let local_u: SocketAddr = "[2001:db8::1]:1002".parse().unwrap();
    let fu = open_udp(&mut a, local_u, None, 0);
    let (_, ua1) = udp_send_dgram(&mut a, MDL + 5, fu, Some(remote_a), None, b"to-a-1", |_| BackendOutcome::Submitted);
    let (_, ub1) = udp_send_dgram(&mut a, MDL + 6, fu, Some(remote_b), None, b"to-b-1", |_| BackendOutcome::Submitted);
    let (_, ua2) = udp_send_dgram(&mut a, MDL + 7, fu, Some(remote_a), None, b"to-a-2", |_| BackendOutcome::Submitted);
    let (urep, ufrags) = udp_send_dgram(&mut a, MDL + 8, fu, Some(remote_a), Some(frag(Some(4000))), &[0x3c; 3000], |_| BackendOutcome::Submitted);
    let (_, ub2) = udp_send_dgram(&mut a, MDL + 9, fu, Some(remote_b), None, b"to-b-2", |_| BackendOutcome::Submitted);
    let (fl_ua, fl_ub) = (wire_fl(&ua1[0]), wire_fl(&ub1[0]));
    assert!(valid_fl(fl_ua) && valid_fl(fl_ub) && fl_ua != fl_ub);
    assert_eq!((wire_fl(&ua2[0]), wire_fl(&ub2[0])), (fl_ua, fl_ub));
    assert!(urep.unwrap().fragments == 3 && ufrags.iter().all(|f| wire_fl(f) == fl_ua));

    // ICMPv6 Echo Reply, Port Unreachable, and unlabeled Echo-driven adjunct probe keep flow_label == 0,
    // while labeled UDP-driven adjunct probes carry their respective UDP flow's matching Flow Label.
    input_plain(&mut a, MDL + 10, &echo_packet(ip_meta(remote_a.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 0x1234, 1, b"ping")).unwrap();
    input_plain(&mut a, MDL + 11, &udp_datagram(ip_meta(remote_a.ip(), local.ip()), (9999, 9998), b"closed")).unwrap();
    let big_echo = echo_packet(ip_meta(remote_a.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 0x1235, 2, &[0x55; 2000]);
    for f in super::common::fragment_packet(&big_echo, 41, 1280) {
        input_plain(&mut a, MDL + 11, &f).unwrap();
    }
    let mut icmp_pkts = Vec::new();
    let mut buf = vec![0u8; 4096];
    let probe_t = a.0.next_adjunct_deadline().unwrap_or(MDL + 12).max(MDL + 12);
    while a.0.icmp_output(probe_t, &mut buf, |_, b| { icmp_pkts.push(b.to_vec()); BackendOutcome::Submitted }).unwrap().is_some() {}
    let mut probe_fls = Vec::new();
    for p in &icmp_pkts {
        let parsed = ntcp_ip6::parse_fragment(p).unwrap();
        if parsed.fragment.is_none() && parsed.protocol == 58 && parsed.payload[0] == 128 {
            probe_fls.push(wire_fl(p));
        } else {
            // Echo Reply (whole & fragmented) and Port Unreachable stay unlabeled (flow_label == 0).
            assert_eq!(wire_fl(p), 0);
        }
    }
    assert_eq!(a.0.adjunct_counters().probes, 3);
    assert_eq!(probe_fls.len(), 3);
    assert!(probe_fls.contains(&fl1) && probe_fls.contains(&fl_ua) && probe_fls.contains(&0));

    // NDP Neighbor Solicitation (DAD NS) and Neighbor Advertisement (NA) keep flow_label == 0.
    let cfg = config(1);
    let own: core::net::Ipv6Addr = "fe80::1".parse().unwrap();
    let peer: core::net::Ipv6Addr = "fe80::a".parse().unwrap();
    let mut nh = nb_host(92, &cfg, 1, NeighborLimits { entries: 2, pending_packets: 2, addresses: 2, answers: 2 }, NeighborLimits::default(), false, IcmpOutputLimits::default());
    nh.set_entropy(half_entropy());
    let ctx = nh.register_neighbor_port(InterfaceKey(1), 1500, nd_recv_caps(1500), NdPort { dad_transmits: 1, ..NdPort::new([2, 0, 0, 0, 0, 1]) }).unwrap();
    nh.add_neighbor_address(ctx.link(), own).unwrap();
    nh.neighbor_membership_ready(ctx.link(), own, 0).unwrap();
    let mut nd_buf = [0u8; 128];
    let tx = nh.neighbor_output(ctx.link(), 1_000_000, &mut nd_buf).unwrap().expect("DAD NS");
    assert_eq!((nd_buf[0] >> 4, wire_fl(&nd_buf[..tx.len])), (6, 0));
    nh.complete_neighbor_output(tx.ticket, BackendOutcome::Submitted, 1_000_000).unwrap();
    assert_eq!(nh.service_neighbors(2_000_000).assigned, 1);
    let ns = super::common::ns_frame(peer, own, Some([2, 0, 0, 0, 0, 0xa]));
    assert!(super::common::nd_in(&mut nh, ctx.link(), 2_000_000, &ns).unwrap());
    let tx_na = nh.neighbor_output(ctx.link(), 2_000_000, &mut nd_buf).unwrap().expect("NDP NA");
    assert_eq!((nd_buf[0] >> 4, wire_fl(&nd_buf[..tx_na.len])), (6, 0));
}
