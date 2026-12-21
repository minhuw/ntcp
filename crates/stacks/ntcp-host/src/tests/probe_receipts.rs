use super::common::{
    SECOND, STD_UDP, Side, add_fwd_route, admin_set_path, apol, learned_of, make_side_ex, open_udp,
    p_snap, pair_with, path_of, std_datagrams, svc, u_path, udp_send_dgram,
};
use super::*;
use path::{DeliveryConfirmation, EstimateProvenance};

const HOLD: u64 = 600 * SECOND;
fn side(local: SocketAddr, id: u64) -> Side { make_side_ex(local, id, config(2), std_datagrams(1024, false, 0), STD_UDP, IcmpOutputLimits::default(), ReassemblyLimits::default(), true) }
fn oh(v6: bool) -> usize { if v6 { 48 } else { 28 } }
fn send(a: &mut Side, now: u64, flow: UdpFlowId, m: UdpSendMode, pay: usize, out: BackendOutcome) -> (Result<DatagramReport, DatagramError>, Vec<Vec<u8>>) {
    udp_send_dgram(a, now, flow, None, Some(UdpSend { mode: m, peer_capability: Some(4000) }), &vec![0x42; pay], |_| out)
}
fn probe(a: &mut Side, now: u64, flow: UdpFlowId, ip_len: usize, v6: bool) -> ProbeReceipt {
    let (res, sent) = send(a, now, flow, UdpSendMode::Probe, ip_len - oh(v6), BackendOutcome::Submitted);
    let r = res.unwrap().probe.unwrap().receipt.unwrap();
    assert_eq!((sent.len(), sent[0].len(), r.size() as usize), (1, ip_len, ip_len)); r
}
fn rep(a: &mut Side, now: u64, f: UdpFlowId, r: ProbeReceipt, out: UdpProbeOutcome) -> Result<UdpProbeReport, ProbeReportError> { a.0.udp_report_probe(now, f, r, out, None) }
fn frag_sizes(a: &mut Side, now: u64, f: UdpFlowId) -> Vec<usize> { let (r, s) = send(a, now, f, UdpSendMode::Fragment, 3000, BackendOutcome::Submitted); assert!(r.unwrap().fragments > 1); s.iter().map(Vec::len).collect() }

#[test]
fn receipt_lifecycle_capacity_expiry_and_staleness() {
    for v6 in [false, true] {
        let ((local, remote), t) = (addresses(v6), 10 * SECOND);
        let mut a = side(local, 9700 + u64::from(v6));
        let flow = open_udp(&mut a, local, Some(remote), 0);
        let rec = send(&mut a, t, flow, UdpSendMode::Probe, 1000, BackendOutcome::Unknown).0.unwrap().probe.unwrap();
        assert_eq!((rec.definite, rec.receipt, send(&mut a, t, flow, UdpSendMode::Probe, 1000, BackendOutcome::NotSubmitted).0.err()), (false, None, Some(DatagramError::NotSubmitted(BackendOutcome::NotSubmitted))));
        let (first, second) = (probe(&mut a, t, flow, 1400, v6), probe(&mut a, t + 1, flow, 1450, v6));
        let (res, sent) = send(&mut a, t + 2, flow, UdpSendMode::Probe, 1000, BackendOutcome::Submitted);
        assert!(res.err() == Some(DatagramError::ReceiptsExhausted) && sent.is_empty() && send(&mut a, t + 2, flow, UdpSendMode::Refuse, 100, BackendOutcome::Submitted).0.is_ok() && first.expires_at == t + a.0.ledger.feedback_horizon());
        assert!(rep(&mut a, t + 3, flow, first, UdpProbeOutcome::Inconclusive).is_ok() && rep(&mut a, t + 3, flow, first, UdpProbeOutcome::Success).err() == Some(ProbeReportError::Consumed));
        let third = probe(&mut a, t + 4, flow, 1400, v6);
        assert_eq!((rep(&mut a, second.expires_at, flow, second, UdpProbeOutcome::Success).err(), rep(&mut a, second.expires_at, flow, second, UdpProbeOutcome::Success).err()), (Some(ProbeReportError::Expired), Some(ProbeReportError::Consumed)));
        let later = third.expires_at;
        let (fourth, fifth) = (probe(&mut a, later, flow, 1400, v6), probe(&mut a, later, flow, 1400, v6));
        let (mut resized, mut forged) = (fourth, fourth); (resized.size -= 1, forged.serial += 100);
        assert_eq!((rep(&mut a, later, flow, third, UdpProbeOutcome::Success).err(), rep(&mut a, later, flow, resized, UdpProbeOutcome::Success).err(), rep(&mut a, later, flow, forged, UdpProbeOutcome::Success).err()), (Some(ProbeReportError::Consumed), Some(ProbeReportError::Foreign), Some(ProbeReportError::Consumed)));
        let other = open_udp(&mut a, SocketAddr::new(local.ip(), local.port() + 1), Some(remote), 0);
        let mut b = side(local, 9800 + u64::from(v6)); let fb = open_udp(&mut b, local, Some(remote), 0);
        assert!(rep(&mut a, later, other, fourth, UdpProbeOutcome::Success).err() == Some(ProbeReportError::Foreign) && (fb, rep(&mut b, later, fb, fourth, UdpProbeOutcome::Success).err()) == (flow, Some(ProbeReportError::Foreign)) && rep(&mut a, later, flow, fourth, UdpProbeOutcome::Success).is_ok());
        a.0.udp_close(flow).unwrap();
        let reopened = open_udp(&mut a, local, Some(remote), 0);
        assert!(reopened != flow && (rep(&mut a, later, flow, fifth, UdpProbeOutcome::Success).err(), rep(&mut a, later, reopened, fifth, UdpProbeOutcome::Success).err()) == (Some(ProbeReportError::Host(Error::Obsolete)), Some(ProbeReportError::Foreign)));

        let mut a = side(local, 9710 + u64::from(v6));
        let flow = open_udp(&mut a, local, Some(remote), 0); let path = u_path(&mut a, flow);
        let r = probe(&mut a, t, flow, 1400, v6);
        a.0.trusted_decrease(t + 1, path, 1300).unwrap(); svc(&mut a, t + 1);
        assert_eq!(rep(&mut a, t + 2, flow, r, UdpProbeOutcome::Success).err(), Some(ProbeReportError::StaleRevision));
        let r = probe(&mut a, t + 3, flow, 1400, v6);
        admin_set_path(&mut a, t + 4, path, apol(true, None)).unwrap(); admin_set_path(&mut a, t + 5, path, apol(false, None)).unwrap();
        assert_eq!((rep(&mut a, t + 6, flow, r, UdpProbeOutcome::Success).err(), a.0.udp_datagram_limits(&a.1, flow, None, None).unwrap().probe), (Some(ProbeReportError::StaleRevision), UdpProbeBounds::default()));
        let r = probe(&mut a, t + 7, flow, 1200, v6); add_fwd_route(&mut a, remote.ip(), if v6 { 128 } else { 32 }, 9);
        assert_eq!(rep(&mut a, t + 8, flow, r, UdpProbeOutcome::Success).err(), Some(ProbeReportError::PathChanged));
        let r = probe(&mut a, t + 9, flow, 1200, v6); assert!(rep(&mut a, t + 10, flow, r, UdpProbeOutcome::Success).is_ok());
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-9
//= type=test
//= reason=Host::udp_report_probe (crates/stacks/ntcp-host/src/udp/receipts.rs) lets an application inform the Host of the outcome of each probe it sent with T13's Probe mode (Host::udp_send_datagram with UdpSendMode::Probe, 4821-158) in the Section 7.6 categories Success, IsolatedLoss, TimeoutFailure and Inconclusive. Receipt capacity (UdpLimits::probe_receipts: the per-flow outstanding-receipt limit, configured once in the Host's UDP configuration under which every flow is opened, without a per-flow override) is reserved before a Probe-mode submission, which is refused with ReceiptsExhausted when none is free; a definite submission yields exactly one opaque single-use ProbeReceipt in its ProbeRecord, bound to Host-retained state (Host instance, flow slot and generation, path incarnation and key, negative and discovery-policy revisions, exact size, submission time), and an uncertain one yields none. A receipt expires at the Host's feedback horizon after submission (twice the configured MSL: the probe and any answer to it are gone from the network by then, the same bound as ICMP correlation), and expired or stale receipts are reclaimed when the flow reserves one, so unreported receipts never exhaust a flow. Replayed, foreign-Host, foreign-flow, replaced-flow, altered, expired, rebound-path and stale-revision (a later decrease or discovery-policy change) reports are rejected. An outcome changes only the reporting flow's own bounds for that path incarnation: Success raises its confirmed size (search_low, eff_pmtu), IsolatedLoss sets its upper bound (search_high) to the probe size minus one (never below the family minimum) and lowers its effective size to it, TimeoutFailure infers no isolation and suppresses that flow's Probe-mode sends at or above the failed size until the failed probe's receipt would have expired, and Inconclusive preserves every bound and permits a same-sized retry. The bounds size that flow's Fragment-mode fragments, min(shared budget, upper bound, max(connectionless initial, adjunct-confirmed, flow-confirmed)), and Host::udp_datagram_limits reports them; Refuse keeps shared-budget admission, and silence and losses never lower shared state. A write to the shared PathService cache requires authority granted by the Host owner (4821-195): only a Success reported with the flow-scoped UdpSharedWriter the owner grants through Host::udp_grant_shared_writer is additionally offered to PathService::confirm_delivery_as under its incarnation, negative-revision, hold and first-hop rules and recorded as owner-trusted application evidence, reported separately from the local effect. Dual-family Host tests (crates/stacks/ntcp-host/src/tests/probe_receipts.rs) cover receipt capacity, expiry, reclamation and every rejection, each outcome's flow-only effect on sizing and reported limits, and owner-authorized publication with its separate result. The integration/rfc_host probe-report case (both families) reports outcomes the application learned from a real Linux receiver: a delivered probe's Success raises only that flow's confirmed size, which then cuts its fragments on the wire, with no shared change; a replayed receipt is refused as Consumed; and a probe a router dropped with a PTB is refused as StaleRevision because the PTB's shared decrease followed the submission.
//# Implementing PLPMTUD in an application also requires a mechanism where the application can inform the operating system about the outcome of the probe as described in Section 7.6, or directly update search_low, search_high, and eff_pmtu, described in Section 7.1.
//= https://www.rfc-editor.org/rfc/rfc8085#section-3.2
//= type=test
//# Due to these issues, an application SHOULD NOT send UDP datagrams that
//# result in IP packets that exceed the Maximum Transmission Unit (MTU)
//# along the path to the destination. Consequently, an application SHOULD
//# either use the path MTU information provided by the IP layer or implement
//# Path MTU Discovery (PMTUD) itself [RFC1191] [RFC1981] [RFC4821] to
//# determine whether the path to a destination will support its desired
//# message size without fragmentation.
fn each_outcome_changes_only_the_reporting_flows_bounds_and_sizing() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 9720 + u64::from(v6));
        let (flow, nb) = (open_udp(&mut a, local, Some(remote), 0), open_udp(&mut a, SocketAddr::new(local.ip(), local.port() + 1), Some(remote), 0));
        let shared = a.0.udp_path_limits(&a.1, flow, None).unwrap();
        let (path, initial, hdr, t) = (shared.path, if v6 { 1280u32 } else { 1024 }, if v6 { 48usize } else { 20 }, 10 * SECOND);
        let lim = |a: &mut Side, f| a.0.udp_datagram_limits(&a.1, f, None, None).unwrap();
        assert_eq!(lim(&mut a, flow).effective_size, initial);

        let r = probe(&mut a, t, flow, 1400, v6);
        let res = rep(&mut a, t + 1, flow, r, UdpProbeOutcome::Success).unwrap();
        let (fl, sz) = (lim(&mut a, flow), frag_sizes(&mut a, t + 2, flow));
        assert!((res.shared, res.bounds.confirmed, res.bounds.path, fl.effective_size, fl.probe, fl.unfragmented_payload) == (SharedOffer::NotOffered, Some(1400), Some(path), 1400, res.bounds, shared.max_payload) && sz.iter().all(|&l| l <= 1400) && sz[0] == hdr + ((1400 - hdr) & !7));
        assert!((lim(&mut a, nb).effective_size, a.0.udp_path_limits(&a.1, nb, None).unwrap(), learned_of(&a, path), a.0.udp_path_change(nb).unwrap()) == (initial, shared, None, None) && frag_sizes(&mut a, t + 3, nb).iter().all(|&l| l <= initial as usize));

        let r = probe(&mut a, t + 4, flow, 1350, v6);
        let res = rep(&mut a, t + 5, flow, r, UdpProbeOutcome::IsolatedLoss).unwrap();
        assert!((res.bounds.upper, res.bounds.confirmed, lim(&mut a, flow).effective_size) == (Some(1349), Some(1349), 1349) && frag_sizes(&mut a, t + 6, flow).iter().all(|&l| l <= 1349));

        let r = probe(&mut a, t + 7, flow, 1450, v6); let until = r.expires_at;
        let res = rep(&mut a, t + 8, flow, r, UdpProbeOutcome::TimeoutFailure).unwrap();
        let (ref_, sent) = send(&mut a, t + 9, flow, UdpSendMode::Probe, 1450 - oh(v6), BackendOutcome::Submitted);
        assert_eq!((res.bounds.upper, res.bounds.confirmed, res.bounds.suppressed, lim(&mut a, flow).effective_size, ref_.err(), sent.is_empty()), (Some(1349), Some(1349), Some(RetrySuppression { size: 1450, until }), 1349, Some(DatagramError::RetrySuppressed { size: 1450, until }), true));
        let (smaller, other, before) = (probe(&mut a, t + 9, flow, 1440, v6), probe(&mut a, t + 9, nb, 1450, v6), lim(&mut a, flow).probe);
        assert_eq!(rep(&mut a, t + 10, flow, smaller, UdpProbeOutcome::Inconclusive).unwrap().bounds, before);
        let _retry = probe(&mut a, t + 11, flow, 1440, v6);
        let r = probe(&mut a, until, flow, 1450, v6);
        assert!(lim(&mut a, nb).probe == UdpProbeBounds::default() && rep(&mut a, until, nb, other, UdpProbeOutcome::IsolatedLoss).is_ok() && rep(&mut a, until, flow, r, UdpProbeOutcome::TimeoutFailure).is_ok() && (learned_of(&a, path), a.0.udp_path_limits(&a.1, flow, None).unwrap().max_payload) == (None, shared.max_payload));
        let cap = a.0.administration();
        let usable: Vec<_> = a.0.admin_clients(&cap, &a.1, path).unwrap().filter_map(|c| match c.client { AdminClient::Udp(id) => Some((id, c.usable_ip_packet)), _ => None }).collect();
        assert!(usable.contains(&(flow, Some(1349))) && usable.contains(&(nb, Some(initial))));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-2
//= type=test
//= reason=PathService is the IP-layer path information cache shared by the Host's packetization protocols. TCP runs its own PLPMTUD, reads the cache through Host::service_changes budget application and updates it with correlated PTBs and with probe-confirmed sizes (a definitely submitted, unfragmented probe selected after the hold whose span the peer acknowledged, published through PathService::confirm_delivery). A correlated TCP report about the connection's current path at or above its proven delivery lowers the cache at once when lower and otherwise restarts its hold; one below proven delivery is deferred whatever the connection's loss-inferred estimate and changes nothing shared until that exact report's quoted-data timeout applies it, when the larger of the Host estimate and the report's own policy-derived size is published; cumulative progress past the quoted data refutes it. The report's derived size never depends on the connection's estimate: a legacy IPv4 report without a Next-Hop MTU is corrected against the Host's shared path estimate, RFC 1191 section 5's current PMTU estimate, never the connection's estimate. Loss-inferred decreases stay connection-local. Host UDP flows read MMS_S and the payload limit (Host::udp_path_limits, Host::udp_path_change), and their source fragments are sized from the shared ordinary budget; they lower the cache only through correlated PTBs quoting their datagrams or fragments. The Host-owned ICMP Echo adjunct is a Host-trusted writer: the forward delivery an exact, timely Echo Reply certifies for a definitely submitted, unfragmented probe is offered to PathService::confirm_delivery under its revision, hold and first-hop rules (4821-183). T13's Probe mode (Host::udp_send_datagram with UdpSendMode::Probe) lets a datagram application send its own probes above the estimate up to the first-hop MTU, unfragmented with IPv4 DF; a probe submission writes nothing shared. Host::udp_report_probe takes the application's outcome for each definitely submitted probe (4821-160): an ordinary flow's report changes only its own search state, whose bounds size that flow's fragments, and an application updates the shared cache only with authority granted by the Host owner (4821-195): a Success reported with the owner-granted, flow-scoped UdpSharedWriter is offered to PathService::confirm_delivery_as under the same revision, hold and first-hop rules and recorded as owner-trusted application evidence. The integration/rfc_host probe-report case reports outcomes observed by a real receiver (4821-160). Each packetization protocol therefore has its own PLPMTUD and the means to access and update the shared cache: TCP directly, a datagram application through Host UDP Probe mode and Host::udp_report_probe (shared writes only with the owner's grant) and the Host's IP fragmentation through its Echo adjunct; dual-family Host tests in crates/stacks/ntcp-host/src/tests/probe_receipts.rs show an ordinary flow's report changing only its own bounds and an owner-granted Success reaching PathService with its separately reported result.
//# Most of the difficulty in implementing PLPMTUD arises because it needs to be implemented in several different places within a single node. In general, each Packetization Protocol needs to have its own implementation of PLPMTUD. Furthermore, the natural mechanism to share Path MTU information between concurrent or subsequent connections is a path information cache in the IP layer. The various Packetization Protocols need to have the means to access and update the shared cache in the IP layer. This memo describes PLPMTUD in terms of its primary subsystems without fully describing how they are assembled into a complete implementation.
fn owner_granted_writer_offers_success_to_the_shared_estimate_separately() {
    for v6 in [false, true] {
        let ((local, remote), t) = (addresses(v6), 10 * SECOND);
        let mut a = side(local, 9730 + u64::from(v6));
        let (flow, nb) = (open_udp(&mut a, local, Some(remote), 0), open_udp(&mut a, SocketAddr::new(local.ip(), local.port() + 1), Some(remote), 0));
        let path = u_path(&mut a, flow); let (cap, open) = (a.0.administration(), t + HOLD);
        a.0.trusted_decrease(t, path, 1280).unwrap(); svc(&mut a, t);

        let foreign = side(local, 9740 + u64::from(v6)).0.administration();
        assert_eq!(a.0.udp_grant_shared_writer(&foreign, flow).err(), Some(Error::Unauthorized));
        let (w, nb_w) = (a.0.udp_grant_shared_writer(&cap, flow).unwrap(), a.0.udp_grant_shared_writer(&cap, nb).unwrap());
        let (held, r) = (probe(&mut a, open - SECOND, flow, 1450, v6), probe(&mut a, open, flow, 1400, v6));
        assert_eq!((rep(&mut a, open + 1, flow, r, UdpProbeOutcome::Success).unwrap().shared, learned_of(&a, path)), (SharedOffer::NotOffered, Some(1280)));
        let bounds = a.0.udp_datagram_limits(&a.1, flow, None, None).unwrap().probe;
        assert_eq!((a.0.udp_report_probe(open + 2, flow, held, UdpProbeOutcome::Success, Some(&nb_w)).err(), a.0.udp_datagram_limits(&a.1, flow, None, None).unwrap().probe), (Some(ProbeReportError::Unauthorized), bounds));
        let res = a.0.udp_report_probe(open + 2, flow, held, UdpProbeOutcome::Success, Some(&w)).unwrap();
        assert_eq!((res.bounds.confirmed, res.shared, learned_of(&a, path)), (Some(1450), SharedOffer::Offered(DeliveryConfirmation::Held), Some(1280)));

        let r = probe(&mut a, open + 3, flow, 1500, v6);
        assert_eq!(a.0.udp_report_probe(open + 4, flow, r, UdpProbeOutcome::TimeoutFailure, Some(&w)).unwrap().shared, SharedOffer::NotOffered);
        let r = probe(&mut a, open + 5, flow, 1440, v6);
        let res = a.0.udp_report_probe(open + 6, flow, r, UdpProbeOutcome::Success, Some(&w)).unwrap();
        let acc = a.0.admin_path(&cap, path).unwrap().accepted.unwrap(); svc(&mut a, open + 6);
        assert_eq!((res.shared, learned_of(&a, path), acc.value, acc.provenance, a.0.udp_path_change(nb).unwrap().unwrap().max_payload, a.0.udp_datagram_limits(&a.1, nb, None, None).unwrap().probe),
            (SharedOffer::Offered(DeliveryConfirmation::Raised), Some(1440), 1440, EstimateProvenance::OwnerTrustedApplication, 1440 - oh(v6), UdpProbeBounds::default()));

        let r = probe(&mut a, open + 7, flow, if v6 { 200 } else { 1300 }, v6);
        let res = a.0.udp_report_probe(open + 8, flow, r, UdpProbeOutcome::Success, Some(&w)).unwrap();
        assert_eq!((res.shared, res.bounds.confirmed), (if v6 { SharedOffer::Refused(path::Error::InvalidArgument) } else { SharedOffer::Offered(DeliveryConfirmation::NotLarger) }, Some(1450)));

        a.0.trusted_decrease(open + 9, path, 1300).unwrap(); svc(&mut a, open + 9);
        assert_eq!((a.0.admin_path(&cap, path).unwrap().accepted.unwrap().provenance, a.0.udp_revoke_shared_writer(&foreign, flow).err()), (EstimateProvenance::Learned, Some(Error::Unauthorized)));
        a.0.udp_revoke_shared_writer(&cap, flow).unwrap();
        let (r, before) = (probe(&mut a, open + 10, flow, 1400, v6), p_snap(&a, path));
        assert_eq!((a.0.udp_report_probe(open + 11, flow, r, UdpProbeOutcome::Success, Some(&w)).err(), p_snap(&a, path), a.0.admin_path(&cap, path).unwrap().accepted.unwrap().provenance, a.0.udp_report_probe(open + 11, flow, r, UdpProbeOutcome::Success, None).unwrap().shared, p_snap(&a, path)),
            (Some(ProbeReportError::Unauthorized), before, EstimateProvenance::Learned, SharedOffer::NotOffered, before));
        a.0.udp_close(flow).unwrap();
        let reopened = open_udp(&mut a, local, Some(remote), 0);
        let r = probe(&mut a, open + 12, reopened, 1400, v6);
        assert_eq!(a.0.udp_report_probe(open + 13, reopened, r, UdpProbeOutcome::Success, Some(&w)).err(), Some(ProbeReportError::Unauthorized));
    }
}

//= https://www.rfc-editor.org/rfc/rfc4821#section-2
//= type=test
//= reason=PathService is the IP-layer path information cache shared by the Host's packetization protocols. TCP runs its own PLPMTUD, reads the cache through Host::service_changes budget application and updates it with correlated PTBs and with probe-confirmed sizes (a definitely submitted, unfragmented probe selected after the hold whose span the peer acknowledged, published through PathService::confirm_delivery). A correlated TCP report about the connection's current path at or above its proven delivery lowers the cache at once when lower and otherwise restarts its hold; one below proven delivery is deferred whatever the connection's loss-inferred estimate and changes nothing shared until that exact report's quoted-data timeout applies it, when the larger of the Host estimate and the report's own policy-derived size is published; cumulative progress past the quoted data refutes it. The report's derived size never depends on the connection's estimate: a legacy IPv4 report without a Next-Hop MTU is corrected against the Host's shared path estimate, RFC 1191 section 5's current PMTU estimate, never the connection's estimate. Loss-inferred decreases stay connection-local. Host UDP flows read MMS_S and the payload limit (Host::udp_path_limits, Host::udp_path_change), and their source fragments are sized from the shared ordinary budget; they lower the cache only through correlated PTBs quoting their datagrams or fragments. The Host-owned ICMP Echo adjunct is a Host-trusted writer: the forward delivery an exact, timely Echo Reply certifies for a definitely submitted, unfragmented probe is offered to PathService::confirm_delivery under its revision, hold and first-hop rules (4821-183). T13's Probe mode (Host::udp_send_datagram with UdpSendMode::Probe) lets a datagram application send its own probes above the estimate up to the first-hop MTU, unfragmented with IPv4 DF; a probe submission writes nothing shared. Host::udp_report_probe takes the application's outcome for each definitely submitted probe (4821-160): an ordinary flow's report changes only its own search state, whose bounds size that flow's fragments, and an application updates the shared cache only with authority granted by the Host owner (4821-195): a Success reported with the owner-granted, flow-scoped UdpSharedWriter is offered to PathService::confirm_delivery_as under the same revision, hold and first-hop rules and recorded as owner-trusted application evidence. The integration/rfc_host probe-report case reports outcomes observed by a real receiver (4821-160). Each packetization protocol therefore has its own PLPMTUD and the means to access and update the shared cache: TCP directly, a datagram application through Host UDP Probe mode and Host::udp_report_probe (shared writes only with the owner's grant) and the Host's IP fragmentation through its Echo adjunct; dual-family Host tests in crates/stacks/ntcp-host/src/tests/probe_receipts.rs show an ordinary flow's report changing only its own bounds and an owner-granted Success reaching PathService with its separately reported result.
//# Most of the difficulty in implementing PLPMTUD arises because it needs to be implemented in several different places within a single node. In general, each Packetization Protocol needs to have its own implementation of PLPMTUD. Furthermore, the natural mechanism to share Path MTU information between concurrent or subsequent connections is a path information cache in the IP layer. The various Packetization Protocols need to have the means to access and update the shared cache in the IP layer. This memo describes PLPMTUD in terms of its primary subsystems without fully describing how they are assembled into a complete implementation.
#[test]
fn udp_probe_raise_invalidates_fast_path_egress_and_updates_sibling_tcp() {
    let (cfg, (local, remote), t) = (config(4), addresses(false), 10 * SECOND);
    let (mut a, _b, tcp, _, _now) = pair_with(
        side(local, 9760),
        managed(remote, 9761, cfg.clone()),
        &cfg, 0, local, remote,
    );
    let link = a.2.link();
    a.0.set_link_ethernet_macs(link, [2, 0, 0, 0, 0, 1], Some([2, 0, 0, 0, 0, 2])).unwrap();
    let flow = open_udp(&mut a, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), 0);
    let path = path_of(&a, tcp);
    assert_eq!(u_path(&mut a, flow), path);

    // Lower shared path MTU to 1280 and arm fast-path egress for the sibling TCP connection.
    a.0.trusted_decrease(t, path, 1280).unwrap();
    svc(&mut a, t);
    assert_eq!(a.1.managed_path(tcp).unwrap().ordinary_ip_budget, 1280);
    let fp_id = a.0.fast_path_prepare_egress(&mut a.1, tcp, t + 1).unwrap();
    assert_eq!(a.0.fast_path_egress_table().unwrap().get(fp_id).unwrap().mtu_payload, 1260);

    // Owner-granted UDP probe raise after the 600s hold must invalidate Host::fast_path_egress
    // immediately and propagate the raised 1440B budget to the sibling TCP flow and fast path.
    let cap = a.0.administration();
    let writer = a.0.udp_grant_shared_writer(&cap, flow).unwrap();
    let open = t + HOLD;
    let r = probe(&mut a, open + 5, flow, 1440, false);
    let res = a.0.udp_report_probe(open + 6, flow, r, UdpProbeOutcome::Success, Some(&writer)).unwrap();
    assert_eq!(res.shared, SharedOffer::Offered(DeliveryConfirmation::Raised));
    assert!(a.0.fast_path_egress_table().is_none());

    let report = svc(&mut a, open + 7);
    assert_eq!((report.applied, a.1.managed_path(tcp).unwrap().ordinary_ip_budget), (2, 1440));
    let fp_id2 = a.0.fast_path_prepare_egress(&mut a.1, tcp, open + 8).unwrap();
    assert_eq!(a.0.fast_path_egress_table().unwrap().get(fp_id2).unwrap().mtu_payload, 1420);
}
