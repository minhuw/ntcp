//! L4 implementation-level `stateright` Replay-BFS verification over the real
//! `ntcp_host::Host` + UDP flow (`udp::Flow`) probe-bounds lifecycle.
//!
//! Independently checks across both IPv6 multi-flow-label and IPv4 paths:
//! - `unexpired_retry_suppression_preserved` (Round-10 P2 #14)
//! - `no_stale_confirmation_resurrection_after_path_drop` (Round-10 P2 #15,
//!   including drops below `1494` and `1400` followed by another flow raising
//!   shared budget to `1440` without calling `service_changes`)
//! - `valid_confirmation_preserved_at_or_above_confirmed` (Gate 9 IPv4
//!   `1200 <= 1280` via real router ICMPv4 PTB and IPv6 `1360 <= 1400` /
//!   `1400 <= 1400`)
//! - `no_stale_confirmation_resurrection_after_discovery_toggle` (NEW-9
//!   `discovery_revision` bump unconditionally clears `confirmed` & `upper`)

use super::common::{
    SECOND, STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, Side, admin_set_path, apol, icmp_in,
    make_full_side, open_udp, p_snap, router_ptb, std_datagrams, udp_dgram_sub, udp_send_dgram,
};
use super::*;
use core::net::SocketAddr;
use path::DeliveryConfirmation;
use stateright::{Checker, Model, Property};
use std::{eprintln, format, vec, vec::Vec};

const IPV4_UDP_OVERHEAD: usize = 28; // 20B IPv4 header + 8B UDP header
const IPV6_UDP_OVERHEAD: usize = 48; // 40B IPv6 header + 8B UDP header
const FRAG: UdpSend = UdpSend { mode: UdpSendMode::Fragment, peer_capability: Some(4000) };
const PROBE: UdpSend = UdpSend { mode: UdpSendMode::Probe, peer_capability: Some(4000) };

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum ProbeLabel {
    LabelA,
    LabelB,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum UdpProbeAction {
    ProbeTimeoutA1440,
    ProbeSuccess(ProbeLabel, u16),
    ProbeInconclusive(ProbeLabel, u16),
    SwitchToOtherLabels(u8), // 7 (fits 8-slot cache) or 8 (9 total -> saturates/evicts)
    SpillEightOtherSuppressedLabels, // 8 other TimeoutFailure labels -> spills LabelA into overflow
    ProbeUnusedFreshLabel1440,       // brand-new never-probed label must NEVER inherit suppression
    PathDrop(u16),           // 1400 (at/above 1360 & 1400, below 1494) or 1280 (below all)
    AdvancePastHold,
    SharedRaiseTo1440LabelB,
    RetryProbeA1440,
    Fragment3000BLabelA,
    DiscoveryDisableReenable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct ObsBoundEntry {
    flow_label: u32,
    negative_revision: u64,
    discovery_revision: u64,
    has_path: bool,
    confirmed: Option<u32>,
    upper: Option<u32>,
    /// `(suppressed_size, unexpired_at_now)`
    suppressed: Option<(u32, bool)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum RetryOutcome {
    None,
    Suppressed,
    Sent,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct UdpProbeLifecycleSnapshot {
    /// Complete lossless canonical observation of real `Flow.bounds` in exact LRU order.
    bounds_table: Vec<ObsBoundEntry>,
    /// Complete lossless canonical observation of `Flow.suppressed_overflow`:
    /// `(flow_label, same_path, size, unexpired)` for each occupied slot.
    suppressed_overflow: Vec<(u32, bool, u32, bool)>,
    shared_budget: u32,
    negative_revision: u64,
    discovery_revision: u64,
    past_hold: bool,
    /// Ground-truth oracle: active (unexpired) retry suppression size on label A (`now < until`).
    oracle_a_unexpired_suppression: Option<u32>,
    /// Ground-truth oracle: label A's live valid confirmation (preserved when `c <= drop_budget`,
    /// cleared when `c > drop_budget`, cleared unconditionally on `DiscoveryDisableReenable`,
    /// and evicted by 9-label LRU saturation only when label A has no unexpired suppression).
    oracle_a_confirmed: Option<u32>,
    /// Highest pre-drop confirmation observed on label A that was invalidated by `PathDrop(1280)`.
    invalidated_pre_drop_confirmed: Option<u32>,
    /// True if a `PathDrop(drop_mtu)` occurred with `oracle_a_confirmed <= drop_mtu` and preserved it.
    drop_preserved_valid_confirmed: bool,
    /// Lowest path drop applied so far (`None`, `Some(1400)`, or `Some(1280)`).
    min_dropped_to: Option<u16>,
    discovery_toggled: bool,
    discovery_toggle_cleared_confirmed: bool,
    shared_raised_post_drop: bool,
    saturated_9_labels: bool,
    overflow_spilled: bool,
    last_retry_a_1440: RetryOutcome,
    last_unused_label_1440: RetryOutcome,
    last_frag_a_max_len: Option<u16>,
    /// True if `RetryProbeA1440` or `ProbeSuccess(LabelA, >=suppressed)` succeeded while
    /// label A's `TimeoutFailure` retry suppression was STILL UNEXPIRED (`now < until`).
    suppression_violated: bool,
    /// True if a brand-new never-probed IPv6 Flow Label received `RetrySuppressed`
    /// (e.g. via flow-wide overflow leakage from other suppressed labels).
    unused_label_inherited_suppression: bool,
    /// True if after a path drop below label A's pre-drop confirmation (with no new post-drop
    /// confirmation for label A at that size), label A's 3000B fragmentation jumped above
    /// `expected_max_frag` (resurrecting a pre-drop confirmation).
    stale_confirmation_resurrected_after_drop: bool,
    /// True if a path drop at or above label A's confirmed size clobbered a still-valid
    /// confirmation (`max_frag < expected_max_frag`).
    valid_confirmation_clobbered_after_drop: bool,
    /// Companion check: true if after admin disabled & re-enabled discovery (`discovery_revision`
    /// bumped), label A's 3000B fragmentation resurrected a pre-toggle confirmation!
    stale_confirmation_resurrected_after_discovery_toggle: bool,
}

#[derive(Clone, Debug)]
struct UdpProbeReplayState {
    snapshot: UdpProbeLifecycleSnapshot,
    trace: Vec<UdpProbeAction>,
}

impl PartialEq for UdpProbeReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for UdpProbeReplayState {}
impl core::hash::Hash for UdpProbeReplayState {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

type UdpProbeShortestMap = std::sync::Arc<
    std::sync::Mutex<
        std::collections::BTreeMap<&'static str, (Vec<UdpProbeAction>, UdpProbeLifecycleSnapshot)>,
    >,
>;

#[derive(Clone, Debug)]
struct RealUdpProbeLifecycleBfsModel {
    allow_discovery_toggle: bool,
    shortest: UdpProbeShortestMap,
}

impl RealUdpProbeLifecycleBfsModel {
    fn new(allow_discovery_toggle: bool) -> Self {
        Self {
            allow_discovery_toggle,
            shortest: std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    fn record_shortest(&self, name: &'static str, state: &UdpProbeReplayState) {
        let mut map = self.shortest.lock().unwrap();
        let replace = map
            .get(name)
            .is_none_or(|(best, _)| state.trace.len() < best.len());
        if replace {
            map.insert(name, (state.trace.clone(), state.snapshot.clone()));
        }
    }

    fn wire_fl(pkt: &[u8]) -> u32 {
        (u32::from(pkt[1] & 0x0f) << 16) | (u32::from(pkt[2]) << 8) | u32::from(pkt[3])
    }

    fn ipv6_first_frag(effective_size: u32) -> u32 {
        48 + ((effective_size - 48) & !7)
    }

    fn replay(&self, trace: &[UdpProbeAction]) -> UdpProbeLifecycleSnapshot {
        let (local, remote) = addresses(true);
        let remote_ip = remote.ip();
        let port_a = SocketAddr::new(remote_ip, 8000);
        let port_b = SocketAddr::new(remote_ip, 8001);
        let port_fresh = SocketAddr::new(remote_ip, 8099);
        let label_port = |lbl: ProbeLabel| match lbl {
            ProbeLabel::LabelA => port_a,
            ProbeLabel::LabelB => port_b,
        };

        let mut side: Side = make_full_side(
            local,
            710,
            config(2),
            std_datagrams(1024, false, 0),
            STD_UDP,
            STD_ICMP_OUT,
            STD_REASSEMBLY,
        );
        let flow = open_udp(&mut side, local, None, 0);
        // Separate flow owning `UdpSharedWriter` so `SharedRaiseTo1440LabelB` raises shared
        // `learned_mtu` WITHOUT running `udp_path` / `record_bounds` on `flow`, proving
        // immediate drop-time observation via `Host::udp_observe_bounds()`.
        let writer_local = SocketAddr::new(local.ip(), local.port() + 1);
        let writer_flow = open_udp(&mut side, writer_local, Some(port_b), 0);
        let cap = side.0.administration();
        let writer = side.0.udp_grant_shared_writer(&cap, writer_flow).unwrap();
        let path = side.0.udp_path_limits(&side.1, flow, Some(remote_ip)).unwrap().path;

        let mut now = 10 * SECOND;
        let mut past_hold = false;
        let mut min_dropped_to: Option<u16> = None;
        let mut discovery_toggled = false;
        let mut discovery_toggle_cleared_confirmed = false;
        let mut shared_raised_post_drop = false;
        let mut saturated_9_labels = false;
        let mut overflow_spilled = false;

        let mut oracle_a_suppression: Option<(u32, u64)> = None;
        let mut oracle_a_confirmed: Option<u32> = None;
        let mut invalidated_pre_drop_confirmed: Option<u32> = None;
        let mut drop_preserved_valid_confirmed = false;
        let mut seen_label_a = false;

        let mut last_retry_a_1440 = RetryOutcome::None;
        let mut last_unused_label_1440 = RetryOutcome::None;
        let mut last_frag_a_max_len: Option<u16> = None;
        let mut suppression_violated = false;
        let mut unused_label_inherited_suppression = false;
        let mut stale_confirmation_resurrected_after_drop = false;
        let mut valid_confirmation_clobbered_after_drop = false;
        let mut stale_confirmation_resurrected_after_discovery_toggle = false;

        for &action in trace {
            match action {
                UdpProbeAction::ProbeTimeoutA1440 => {
                    seen_label_a = true;
                    let pay_len = 1440usize - IPV6_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        Some(port_a),
                        Some(PROBE),
                        &vec![0x11; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    match res {
                        Ok(report) => {
                            assert_eq!((sent.len(), sent[0].len()), (1, 1440));
                            let receipt = report.probe.unwrap().receipt.unwrap();
                            if let Some((sup_sz, sup_until)) = oracle_a_suppression
                                && now < sup_until
                                && 1440 >= sup_sz
                            {
                                suppression_violated = true;
                            }
                            let until = receipt.expires_at;
                            now += 1;
                            side.0
                                .udp_report_probe(
                                    now,
                                    flow,
                                    receipt,
                                    UdpProbeOutcome::TimeoutFailure,
                                    None,
                                )
                                .unwrap();
                            oracle_a_suppression = Some(match oracle_a_suppression {
                                Some((sz, u)) if now < u => (sz.min(1440), u.max(until)),
                                _ => (1440, until),
                            });
                            now += 1;
                        }
                        Err(DatagramError::RetrySuppressed { .. }) => {
                            now += 1;
                        }
                        Err(other) => panic!("unexpected ProbeTimeoutA1440 error: {other:?}"),
                    }
                }
                UdpProbeAction::ProbeSuccess(label, size) => {
                    let dst = label_port(label);
                    if label == ProbeLabel::LabelA {
                        seen_label_a = true;
                    }
                    let pay_len = usize::from(size) - IPV6_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        Some(dst),
                        Some(PROBE),
                        &vec![0x22; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    match res {
                        Ok(report) => {
                            assert_eq!((sent.len(), sent[0].len()), (1, usize::from(size)));
                            let receipt = report.probe.unwrap().receipt.unwrap();
                            if label == ProbeLabel::LabelA
                                && let Some((sup_sz, sup_until)) = oracle_a_suppression
                                && now < sup_until
                                && u32::from(size) >= sup_sz
                            {
                                suppression_violated = true;
                            }
                            now += 1;
                            side.0
                                .udp_report_probe(now, flow, receipt, UdpProbeOutcome::Success, None)
                                .unwrap();
                            if label == ProbeLabel::LabelA {
                                let sz = u32::from(size);
                                oracle_a_confirmed =
                                    Some(oracle_a_confirmed.map_or(sz, |c| c.max(sz)));
                                if let Some((sup_sz, _)) = oracle_a_suppression
                                    && sz >= sup_sz
                                {
                                    oracle_a_suppression = None;
                                }
                            }
                            now += 1;
                        }
                        Err(DatagramError::RetrySuppressed { .. }) => {
                            now += 1;
                        }
                        Err(other) => panic!("unexpected ProbeSuccess error: {other:?}"),
                    }
                }
                UdpProbeAction::ProbeInconclusive(label, size) => {
                    let dst = label_port(label);
                    let pay_len = usize::from(size) - IPV6_UDP_OVERHEAD;
                    let (res, _) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        Some(dst),
                        Some(PROBE),
                        &vec![0x33; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    if let Ok(report) = res {
                        let receipt = report.probe.unwrap().receipt.unwrap();
                        now += 1;
                        side.0
                            .udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::Inconclusive,
                                None,
                            )
                            .unwrap();
                    }
                    now += 1;
                }
                UdpProbeAction::SwitchToOtherLabels(count) => {
                    let pay_len = 1360usize - IPV6_UDP_OVERHEAD;
                    let mut fls = Vec::new();
                    for i in 0..count {
                        let dst = SocketAddr::new(remote_ip, 8001 + u16::from(i));
                        let (res, sent) = udp_send_dgram(
                            &mut side,
                            now,
                            flow,
                            Some(dst),
                            Some(PROBE),
                            &vec![0x44; pay_len],
                            |_| BackendOutcome::Submitted,
                        );
                        let receipt = res.unwrap().probe.unwrap().receipt.unwrap();
                        let fl = Self::wire_fl(&sent[0]);
                        assert!(
                            !fls.contains(&fl),
                            "test ports must yield distinct IPv6 flow labels"
                        );
                        fls.push(fl);
                        now += 1;
                        side.0
                            .udp_report_probe(now, flow, receipt, UdpProbeOutcome::Success, None)
                            .unwrap();
                        now += 1;
                    }
                    if seen_label_a && count >= 8 {
                        saturated_9_labels = true;
                        // 8 distinct other labels evict Label A's non-suppressed entry from
                        // the 8-slot LRU cache, whereas an unexpired suppression stays pinned.
                        if oracle_a_suppression.is_none_or(|(_, u)| now >= u) {
                            oracle_a_confirmed = None;
                        }
                    }
                }
                UdpProbeAction::SpillEightOtherSuppressedLabels => {
                    let pay_len = 1440usize - IPV6_UDP_OVERHEAD;
                    let mut fls = Vec::new();
                    for i in 0..8u16 {
                        let dst = SocketAddr::new(remote_ip, 8010 + i);
                        let (res, sent) = udp_send_dgram(
                            &mut side,
                            now,
                            flow,
                            Some(dst),
                            Some(PROBE),
                            &vec![0x45; pay_len],
                            |_| BackendOutcome::Submitted,
                        );
                        let receipt = res.unwrap().probe.unwrap().receipt.unwrap();
                        let fl = Self::wire_fl(&sent[0]);
                        assert!(
                            !fls.contains(&fl),
                            "spill test ports must yield distinct IPv6 flow labels"
                        );
                        fls.push(fl);
                        now += 1;
                        side.0
                            .udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::TimeoutFailure,
                                None,
                            )
                            .unwrap();
                        now += 1;
                    }
                    if oracle_a_suppression.is_some_and(|(_, u)| now < u) {
                        overflow_spilled = true;
                        // Label A was evicted from the 8-slot bounds table into per-label
                        // `suppressed_overflow`, which preserves its suppression without
                        // retaining its `confirmed` bound.
                        oracle_a_confirmed = None;
                    }
                }
                UdpProbeAction::ProbeUnusedFreshLabel1440 => {
                    let pay_len = 1440usize - IPV6_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        Some(port_fresh),
                        Some(PROBE),
                        &vec![0x46; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    match res {
                        Err(DatagramError::RetrySuppressed { .. }) => {
                            last_unused_label_1440 = RetryOutcome::Suppressed;
                            unused_label_inherited_suppression = true;
                        }
                        Ok(report) => {
                            assert_eq!((sent.len(), sent[0].len()), (1, 1440));
                            last_unused_label_1440 = RetryOutcome::Sent;
                            let receipt = report.probe.unwrap().receipt.unwrap();
                            now += 1;
                            let _ = side.0.udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::Inconclusive,
                                None,
                            );
                        }
                        Err(other) => panic!("unexpected ProbeUnusedFreshLabel1440 error: {other:?}"),
                    }
                    now += 1;
                }
                UdpProbeAction::PathDrop(drop_mtu) => {
                    let drop_u32 = u32::from(drop_mtu);
                    // Deliberately do NOT call `service_changes` here: `Host::trusted_decrease`
                    // must observe the drop floor immediately via `Host::udp_observe_bounds()`.
                    side.0.trusted_decrease(now, path, drop_u32).unwrap();
                    min_dropped_to =
                        Some(min_dropped_to.map_or(drop_mtu, |prev| prev.min(drop_mtu)));
                    past_hold = false;
                    shared_raised_post_drop = false;
                    if let Some(c) = oracle_a_confirmed {
                        if c > drop_u32 {
                            invalidated_pre_drop_confirmed = Some(
                                invalidated_pre_drop_confirmed.map_or(c, |prev| prev.max(c)),
                            );
                            oracle_a_confirmed = None;
                        } else {
                            drop_preserved_valid_confirmed = true;
                        }
                    }
                    now += 1;
                }
                UdpProbeAction::AdvancePastHold => {
                    let due = p_snap(&side, path).retry_not_before();
                    now = now.max(due);
                    past_hold = true;
                    if let Some((_, sup_until)) = oracle_a_suppression
                        && now >= sup_until
                    {
                        oracle_a_suppression = None;
                    }
                }
                UdpProbeAction::SharedRaiseTo1440LabelB => {
                    let pay_len = 1440usize - IPV6_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        writer_flow,
                        None,
                        Some(PROBE),
                        &vec![0x55; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    assert_eq!((sent.len(), sent[0].len()), (1, 1440));
                    let receipt = res.unwrap().probe.unwrap().receipt.unwrap();
                    now += 1;
                    let report = side
                        .0
                        .udp_report_probe(
                            now,
                            writer_flow,
                            receipt,
                            UdpProbeOutcome::Success,
                            Some(&writer),
                        )
                        .unwrap();
                    if report.shared == SharedOffer::Offered(DeliveryConfirmation::Raised)
                        && min_dropped_to.is_some()
                    {
                        shared_raised_post_drop = true;
                    }
                    now += 1;
                }
                UdpProbeAction::RetryProbeA1440 => {
                    let pay_len = 1440usize - IPV6_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        Some(port_a),
                        Some(PROBE),
                        &vec![0x66; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    match res {
                        Err(DatagramError::RetrySuppressed { .. }) => {
                            last_retry_a_1440 = RetryOutcome::Suppressed;
                        }
                        Ok(report) => {
                            assert_eq!(sent.len(), 1);
                            last_retry_a_1440 = RetryOutcome::Sent;
                            if let Some((sup_sz, sup_until)) = oracle_a_suppression
                                && now < sup_until
                                && 1440 >= sup_sz
                            {
                                suppression_violated = true;
                            }
                            // Consume receipt via Inconclusive so receipt slots never exhaust.
                            let receipt = report.probe.unwrap().receipt.unwrap();
                            now += 1;
                            let _ = side.0.udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::Inconclusive,
                                None,
                            );
                        }
                        Err(other) => panic!("unexpected RetryProbeA1440 error: {other:?}"),
                    }
                    now += 1;
                }
                UdpProbeAction::Fragment3000BLabelA => {
                    let (res, sent) =
                        udp_dgram_sub(&mut side, now, flow, Some(port_a), Some(FRAG), &[0x77; 3000]);
                    assert!(res.unwrap().fragments > 1);
                    let max_frag = sent.iter().map(Vec::len).max().unwrap() as u16;
                    last_frag_a_max_len = Some(max_frag);

                    let shared_budget = p_snap(&side, path).ip_packet_budget().unwrap();
                    let expected_eff = oracle_a_confirmed
                        .map_or(1280, |c| 1280u32.max(c))
                        .min(shared_budget);
                    let expected_max_frag = Self::ipv6_first_frag(expected_eff);
                    if min_dropped_to.is_some() && u32::from(max_frag) > expected_max_frag {
                        stale_confirmation_resurrected_after_drop = true;
                    }
                    if min_dropped_to.is_some() && u32::from(max_frag) < expected_max_frag {
                        valid_confirmation_clobbered_after_drop = true;
                    }
                    if discovery_toggled
                        && min_dropped_to.is_none()
                        && u32::from(max_frag) > expected_max_frag
                    {
                        stale_confirmation_resurrected_after_discovery_toggle = true;
                    }
                    now += 1;
                }
                UdpProbeAction::DiscoveryDisableReenable => {
                    if oracle_a_confirmed.is_some() {
                        discovery_toggle_cleared_confirmed = true;
                    }
                    admin_set_path(&mut side, now, path, apol(true, None)).unwrap();
                    now += 1;
                    admin_set_path(&mut side, now, path, apol(false, None)).unwrap();
                    discovery_toggled = true;
                    oracle_a_confirmed = None;
                    now += 1;
                }
            }
        }

        let snap = p_snap(&side, path);
        let shared_budget = snap.ip_packet_budget().unwrap();
        let negative_revision = snap.negative_revision();
        let discovery_revision = snap.discovery_revision();
        let (raw_bounds, raw_overflow) = side.0.udp_debug_bounds_table(flow);
        let bounds_table = raw_bounds
            .into_iter()
            .map(|(flow_label, negative_revision, discovery_revision, b)| ObsBoundEntry {
                flow_label,
                negative_revision,
                discovery_revision,
                has_path: b.path == Some(path),
                confirmed: b.confirmed,
                upper: b.upper,
                suppressed: b.suppressed.map(|s| (s.size, now < s.until)),
            })
            .collect();
        let suppressed_overflow = raw_overflow
            .into_iter()
            .map(|(fl, p, s)| (fl, p == path, s.size, now < s.until))
            .collect();
        let oracle_a_unexpired_suppression = oracle_a_suppression
            .and_then(|(sz, until)| (now < until).then_some(sz));

        UdpProbeLifecycleSnapshot {
            bounds_table,
            suppressed_overflow,
            shared_budget,
            negative_revision,
            discovery_revision,
            past_hold,
            oracle_a_unexpired_suppression,
            oracle_a_confirmed,
            invalidated_pre_drop_confirmed,
            drop_preserved_valid_confirmed,
            min_dropped_to,
            discovery_toggled,
            discovery_toggle_cleared_confirmed,
            shared_raised_post_drop,
            saturated_9_labels,
            overflow_spilled,
            last_retry_a_1440,
            last_unused_label_1440,
            last_frag_a_max_len,
            suppression_violated,
            unused_label_inherited_suppression,
            stale_confirmation_resurrected_after_drop,
            valid_confirmation_clobbered_after_drop,
            stale_confirmation_resurrected_after_discovery_toggle,
        }
    }
}

impl Model for RealUdpProbeLifecycleBfsModel {
    type State = UdpProbeReplayState;
    type Action = UdpProbeAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![UdpProbeReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        if state.trace.len() >= 5 {
            return;
        }
        // Core probe outcome actions on label A and label B.
        if s.oracle_a_unexpired_suppression.is_none() {
            actions.push(UdpProbeAction::ProbeTimeoutA1440);
        }
        if s.oracle_a_confirmed.is_none_or(|c| c < 1360) {
            actions.push(UdpProbeAction::ProbeSuccess(ProbeLabel::LabelA, 1360));
        }
        if s.oracle_a_confirmed.is_none_or(|c| c < 1400) {
            actions.push(UdpProbeAction::ProbeSuccess(ProbeLabel::LabelA, 1400));
        }
        if s.oracle_a_confirmed.is_none_or(|c| c < 1494) {
            actions.push(UdpProbeAction::ProbeSuccess(ProbeLabel::LabelA, 1494));
        }
        if !s.bounds_table.is_empty() {
            actions.push(UdpProbeAction::ProbeInconclusive(ProbeLabel::LabelA, 1350));
            actions.push(UdpProbeAction::ProbeInconclusive(ProbeLabel::LabelB, 1350));
        }

        // Multi-label pressure: 7 other labels (8 total -> fits) vs 8 other labels (9 total -> evicts).
        if !s.saturated_9_labels && !s.overflow_spilled && s.bounds_table.len() < 8 {
            actions.push(UdpProbeAction::SwitchToOtherLabels(7));
            actions.push(UdpProbeAction::SwitchToOtherLabels(8));
        }
        // Spill 8 other suppressed labels while Label A is suppressed -> forces Label A into
        // `suppressed_overflow`, where a brand-new never-probed label must NOT be suppressed.
        if s.oracle_a_unexpired_suppression.is_some()
            && !s.overflow_spilled
            && !s.saturated_9_labels
        {
            actions.push(UdpProbeAction::SpillEightOtherSuppressedLabels);
        }
        if s.overflow_spilled && s.last_unused_label_1440 == RetryOutcome::None {
            actions.push(UdpProbeAction::ProbeUnusedFreshLabel1440);
        }

        // Path drops (at/above 1360 & 1400 via 1400; below all via 1280) -> hold expiry -> other-flow raise.
        if s.shared_budget > 1400 && s.min_dropped_to.is_none() {
            actions.push(UdpProbeAction::PathDrop(1400));
        }
        if s.shared_budget > 1280 && s.min_dropped_to != Some(1280) {
            actions.push(UdpProbeAction::PathDrop(1280));
        }
        if s.min_dropped_to.is_some() && !s.past_hold {
            actions.push(UdpProbeAction::AdvancePastHold);
        } else if s.min_dropped_to.is_some()
            && s.past_hold
            && !s.shared_raised_post_drop
            && s.shared_budget < 1440
        {
            actions.push(UdpProbeAction::SharedRaiseTo1440LabelB);
        }

        // Optional discovery-policy toggle to verify `discovery_revision` invalidation.
        if self.allow_discovery_toggle && !s.discovery_toggled && s.min_dropped_to.is_none() {
            actions.push(UdpProbeAction::DiscoveryDisableReenable);
        }

        // Observation/check probes on label A.
        if s.oracle_a_unexpired_suppression.is_some() {
            actions.push(UdpProbeAction::RetryProbeA1440);
        }
        actions.push(UdpProbeAction::Fragment3000BLabelA);
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(UdpProbeReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        let mut props = vec![
            // Universal Invariant 1 (P2 #14): while label A's `TimeoutFailure` retry suppression
            // deadline has NOT expired, activity on other labels (including an 8th/9th label
            // exceeding the 8-slot cache) MUST NEVER cancel label A's active retry suppression!
            Property::always("unexpired_retry_suppression_preserved", |m: &Self, s: &Self::State| {
                let ok = !s.snapshot.suppression_violated;
                if !ok {
                    m.record_shortest("unexpired_retry_suppression_preserved", s);
                }
                ok
            }),
            // Universal Invariant 1b: even when 9 simultaneous suppressed labels spill into
            // `suppressed_overflow`, an unrelated / brand-new never-probed Flow Label MUST NEVER
            // inherit retry suppression from spilled labels.
            Property::always("unused_label_never_inherits_suppression", |m: &Self, s: &Self::State| {
                let ok = !s.snapshot.unused_label_inherited_suppression;
                if !ok {
                    m.record_shortest("unused_label_never_inherits_suppression", s);
                }
                ok
            }),
            // Universal Invariant 2 (P2 #15): after a path drop strictly below label A's pre-drop
            // confirmation (1494 or 1400 or 1360) and another flow later raising shared budget to
            // 1440, label A MUST NOT resurrect the pre-drop confirmation!
            Property::always(
                "no_stale_confirmation_resurrection_after_path_drop",
                |m: &Self, s: &Self::State| {
                    let ok = !s.snapshot.stale_confirmation_resurrected_after_drop;
                    if !ok {
                        m.record_shortest("no_stale_confirmation_resurrection_after_path_drop", s);
                    }
                    ok
                },
            ),
            // Universal Invariant 3 (Gate 9 dual): when a path drop lands AT OR ABOVE label A's
            // confirmed size (e.g. 1360 <= 1400 or 1400 <= 1400), label A's confirmed bound and
            // 3000B fragment sizing MUST be preserved (zero-slack exact match)!
            Property::always(
                "valid_confirmation_preserved_at_or_above_confirmed",
                |m: &Self, s: &Self::State| {
                    let ok = !s.snapshot.valid_confirmation_clobbered_after_drop;
                    if !ok {
                        m.record_shortest("valid_confirmation_preserved_at_or_above_confirmed", s);
                    }
                    ok
                },
            ),
            // Mandatory non-vacuity `sometimes` checks:
            Property::sometimes("reached_9_label_saturation", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.saturated_9_labels;
                if hit {
                    m.record_shortest("reached_9_label_saturation", s);
                }
                hit
            }),
            Property::sometimes(
                "reached_8_label_suppression_still_enforced",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.oracle_a_unexpired_suppression.is_some()
                        && !s.snapshot.saturated_9_labels
                        && !s.snapshot.overflow_spilled
                        && s.snapshot.bounds_table.len() == 8
                        && s.snapshot.last_retry_a_1440 == RetryOutcome::Suppressed;
                    if hit {
                        m.record_shortest("reached_8_label_suppression_still_enforced", s);
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_overflow_spill_unused_label_allowed_while_spilled_suppressed",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.overflow_spilled
                        && !s.snapshot.suppressed_overflow.is_empty()
                        && s.snapshot.oracle_a_unexpired_suppression.is_some()
                        && s.snapshot.last_retry_a_1440 == RetryOutcome::Suppressed
                        && s.snapshot.last_unused_label_1440 == RetryOutcome::Sent;
                    if hit {
                        m.record_shortest(
                            "reached_overflow_spill_unused_label_allowed_while_spilled_suppressed",
                            s,
                        );
                    }
                    hit
                },
            ),
            Property::sometimes("reached_post_drop_shared_budget_raise", |m: &Self, s: &Self::State| {
                let hit = s.snapshot.min_dropped_to == Some(1280)
                    && s.snapshot.shared_raised_post_drop
                    && s.snapshot.shared_budget == 1440;
                if hit {
                    m.record_shortest("reached_post_drop_shared_budget_raise", s);
                }
                hit
            }),
            Property::sometimes(
                "reached_drop_at_or_above_confirmed_preserved",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.drop_preserved_valid_confirmed
                        && s.snapshot.min_dropped_to == Some(1400)
                        && s.snapshot.oracle_a_confirmed.is_some_and(|c| c >= 1360 && c <= 1400)
                        && s.snapshot.last_frag_a_max_len.is_some_and(|l| l >= 1360);
                    if hit {
                        m.record_shortest("reached_drop_at_or_above_confirmed_preserved", s);
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_post_drop_raise_after_1400_confirmed_invalidated",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.invalidated_pre_drop_confirmed == Some(1400)
                        && s.snapshot.min_dropped_to == Some(1280)
                        && s.snapshot.shared_raised_post_drop
                        && s.snapshot.shared_budget == 1440
                        && s.snapshot.last_frag_a_max_len == Some(1280);
                    if hit {
                        m.record_shortest(
                            "reached_post_drop_raise_after_1400_confirmed_invalidated",
                            s,
                        );
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_post_drop_raise_after_1494_confirmed_invalidated",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.invalidated_pre_drop_confirmed == Some(1494)
                        && s.snapshot.min_dropped_to == Some(1280)
                        && s.snapshot.shared_raised_post_drop
                        && s.snapshot.shared_budget == 1440
                        && s.snapshot.last_frag_a_max_len == Some(1280);
                    if hit {
                        m.record_shortest(
                            "reached_post_drop_raise_after_1494_confirmed_invalidated",
                            s,
                        );
                    }
                    hit
                },
            ),
        ];
        if self.allow_discovery_toggle {
            props.push(Property::always(
                "no_stale_confirmation_resurrection_after_discovery_toggle",
                |m: &Self, s: &Self::State| {
                    let ok = !s.snapshot.stale_confirmation_resurrected_after_discovery_toggle;
                    if !ok {
                        m.record_shortest(
                            "no_stale_confirmation_resurrection_after_discovery_toggle",
                            s,
                        );
                    }
                    ok
                },
            ));
            props.push(Property::sometimes(
                "reached_discovery_toggle_clears_confirmed",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.discovery_toggle_cleared_confirmed
                        && s.snapshot.last_frag_a_max_len == Some(1280);
                    if hit {
                        m.record_shortest("reached_discovery_toggle_clears_confirmed", s);
                    }
                    hit
                },
            ));
        }
        props
    }
}

#[test]
fn l4_real_udp_probe_lifecycle_bfs() {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2);
    let model = RealUdpProbeLifecycleBfsModel::new(false);
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(threads).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 3: RealUdpProbeLifecycleBfsModel] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "unexpired_retry_suppression_preserved",
        "unused_label_never_inherits_suppression",
        "no_stale_confirmation_resurrection_after_path_drop",
        "valid_confirmation_preserved_at_or_above_confirmed",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_9_label_saturation",
        "reached_8_label_suppression_still_enforced",
        "reached_overflow_spill_unused_label_allowed_while_spilled_suppressed",
        "reached_post_drop_shared_budget_raise",
        "reached_drop_at_or_above_confirmed_preserved",
        "reached_post_drop_raise_after_1400_confirmed_invalidated",
        "reached_post_drop_raise_after_1494_confirmed_invalidated",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 3 (`RealUdpProbeLifecycleBfsModel`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn l4_real_udp_probe_discovery_toggle_bfs() {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2);
    let model = RealUdpProbeLifecycleBfsModel::new(true);
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(threads).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 3b: RealUdpProbeLifecycleBfsModel + DiscoveryToggle] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "unexpired_retry_suppression_preserved",
        "unused_label_never_inherits_suppression",
        "no_stale_confirmation_resurrection_after_path_drop",
        "valid_confirmation_preserved_at_or_above_confirmed",
        "no_stale_confirmation_resurrection_after_discovery_toggle",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_9_label_saturation",
        "reached_overflow_spill_unused_label_allowed_while_spilled_suppressed",
        "reached_post_drop_shared_budget_raise",
        "reached_drop_at_or_above_confirmed_preserved",
        "reached_discovery_toggle_clears_confirmed",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 3b (`DiscoveryToggle`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// ============================================================================
// L4 BFS 3c: IPv4 Real ICMPv4 PTB(1280) + Negative-Drop + Discovery Toggle BFS
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Ipv4UdpAction {
    ProbeSuccess(u16),       // 1200 (Gate 9 <= 1280), 1400 (> 1280), 1494 (> 1280)
    ProbeIsolatedLoss(u16),  // 1350 (upper=1349 > 1280) or 1180 (upper=1179 <= 1280)
    ProbeTimeout1440,        // RetrySuppression(1440, until)
    Icmpv4Ptb1280On1400Probe, // Real 1400B probe -> real router ICMPv4 PTB(1280) -> StaleRevision
    TrustedDecrease1100,     // Drop below 1200 (invalidates even 1200)
    AdvancePastHold,
    OtherFlowSharedRaise1440, // Another flow raises shared budget to 1440 without calling `svc`
    DiscoveryDisableReenable, // `discovery_revision` bump unconditionally clears confirmed/upper
    RetryProbe1440,
    CheckLimitsAndFragment3000B,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Ipv4UdpSnapshot {
    bounds_table: Vec<ObsBoundEntry>,
    shared_budget: u32,
    negative_revision: u64,
    discovery_revision: u64,
    past_hold: bool,
    oracle_confirmed: Option<u32>,
    oracle_upper: Option<u32>,
    oracle_unexpired_suppression: Option<u32>,
    ptb_1280_received: bool,
    dropped_1100: bool,
    discovery_toggled: bool,
    shared_raised_1440: bool,
    ptb_1280_preserved_1200: bool,
    ptb_1280_invalidated_pre_drop: Option<u32>,
    drop_1100_invalidated_1200: bool,
    toggle_invalidated_1200: bool,
    last_checked_effective: Option<u32>,
    last_checked_confirmed: Option<u32>,
    last_retry_1440: RetryOutcome,
    exact_bounds_or_size_violated: bool,
    suppression_violated: bool,
}

#[derive(Clone, Debug)]
struct Ipv4UdpReplayState {
    snapshot: Ipv4UdpSnapshot,
    trace: Vec<Ipv4UdpAction>,
}

impl PartialEq for Ipv4UdpReplayState {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
    }
}
impl Eq for Ipv4UdpReplayState {}
impl core::hash::Hash for Ipv4UdpReplayState {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.snapshot.hash(state);
    }
}

type Ipv4ShortestMap = std::sync::Arc<
    std::sync::Mutex<
        std::collections::BTreeMap<&'static str, (Vec<Ipv4UdpAction>, Ipv4UdpSnapshot)>,
    >,
>;

#[derive(Clone, Debug)]
struct RealUdpIpv4NegRevBfsModel {
    shortest: Ipv4ShortestMap,
}

impl RealUdpIpv4NegRevBfsModel {
    fn new() -> Self {
        Self {
            shortest: std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
        }
    }

    fn record_shortest(&self, name: &'static str, state: &Ipv4UdpReplayState) {
        let mut map = self.shortest.lock().unwrap();
        let replace = map
            .get(name)
            .is_none_or(|(best, _)| state.trace.len() < best.len());
        if replace {
            map.insert(name, (state.trace.clone(), state.snapshot.clone()));
        }
    }

    fn ipv4_first_frag(effective_size: u32) -> u32 {
        20 + ((effective_size - 20) & !7)
    }

    fn replay(&self, trace: &[Ipv4UdpAction]) -> Ipv4UdpSnapshot {
        let (local, remote) = addresses(false);
        let mut side: Side = make_full_side(
            local,
            720,
            config(2),
            std_datagrams(1024, false, 0),
            STD_UDP,
            STD_ICMP_OUT,
            STD_REASSEMBLY,
        );
        let flow = open_udp(&mut side, local, Some(remote), 0);
        let writer_local = SocketAddr::new(local.ip(), local.port() + 1);
        let writer_flow = open_udp(&mut side, writer_local, Some(remote), 0);
        let cap = side.0.administration();
        let writer = side.0.udp_grant_shared_writer(&cap, writer_flow).unwrap();
        let path = side.0.udp_path_limits(&side.1, flow, None).unwrap().path;

        let mut now = 10 * SECOND;
        let mut past_hold = false;
        let mut oracle_confirmed: Option<u32> = None;
        let mut oracle_upper: Option<u32> = None;
        let mut oracle_suppression: Option<(u32, u64)> = None;

        let mut ptb_1280_received = false;
        let mut dropped_1100 = false;
        let mut discovery_toggled = false;
        let mut shared_raised_1440 = false;
        let mut ptb_1280_preserved_1200 = false;
        let mut ptb_1280_invalidated_pre_drop: Option<u32> = None;
        let mut drop_1100_invalidated_1200 = false;
        let mut toggle_invalidated_1200 = false;
        let mut last_checked_effective: Option<u32> = None;
        let mut last_checked_confirmed: Option<u32> = None;
        let mut last_retry_1440 = RetryOutcome::None;
        let mut exact_bounds_or_size_violated = false;
        let mut suppression_violated = false;

        for &action in trace {
            match action {
                Ipv4UdpAction::ProbeSuccess(size) => {
                    let pay_len = usize::from(size) - IPV4_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        None,
                        Some(PROBE),
                        &vec![0x21; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    match res {
                        Ok(report) => {
                            assert_eq!((sent.len(), sent[0].len()), (1, usize::from(size)));
                            let receipt = report.probe.unwrap().receipt.unwrap();
                            if let Some((sup_sz, sup_until)) = oracle_suppression
                                && now < sup_until
                                && u32::from(size) >= sup_sz
                            {
                                suppression_violated = true;
                            }
                            now += 1;
                            side.0
                                .udp_report_probe(now, flow, receipt, UdpProbeOutcome::Success, None)
                                .unwrap();
                            let sz = u32::from(size);
                            oracle_confirmed = Some(oracle_confirmed.map_or(sz, |c| c.max(sz)));
                            oracle_upper = oracle_upper.filter(|&u| u >= sz);
                            if let Some((sup_sz, _)) = oracle_suppression
                                && sz >= sup_sz
                            {
                                oracle_suppression = None;
                            }
                            now += 1;
                        }
                        Err(DatagramError::RetrySuppressed { .. }) => {
                            now += 1;
                        }
                        Err(other) => panic!("unexpected IPv4 ProbeSuccess error: {other:?}"),
                    }
                }
                Ipv4UdpAction::ProbeIsolatedLoss(size) => {
                    let pay_len = usize::from(size) - IPV4_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        None,
                        Some(PROBE),
                        &vec![0x22; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    if let Ok(report) = res {
                        assert_eq!((sent.len(), sent[0].len()), (1, usize::from(size)));
                        let receipt = report.probe.unwrap().receipt.unwrap();
                        now += 1;
                        side.0
                            .udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::IsolatedLoss,
                                None,
                            )
                            .unwrap();
                        let u = oracle_upper.map_or((u32::from(size) - 1).max(68), |u| {
                            u.min((u32::from(size) - 1).max(68))
                        });
                        oracle_upper = Some(u);
                        oracle_confirmed = oracle_confirmed.map(|c| c.min(u));
                    }
                    now += 1;
                }
                Ipv4UdpAction::ProbeTimeout1440 => {
                    let pay_len = 1440usize - IPV4_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        None,
                        Some(PROBE),
                        &vec![0x23; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    if let Ok(report) = res {
                        assert_eq!((sent.len(), sent[0].len()), (1, 1440));
                        let receipt = report.probe.unwrap().receipt.unwrap();
                        let until = receipt.expires_at;
                        now += 1;
                        side.0
                            .udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::TimeoutFailure,
                                None,
                            )
                            .unwrap();
                        oracle_suppression = Some(match oracle_suppression {
                            Some((sz, u)) if now < u => (sz.min(1440), u.max(until)),
                            _ => (1440, until),
                        });
                    }
                    now += 1;
                }
                Ipv4UdpAction::Icmpv4Ptb1280On1400Probe => {
                    // Exact Gate 9 IPv4 sequence: 1400B probe -> router ICMPv4 PTB(1280)
                    // -> late report returns StaleRevision (no `service_changes` call!).
                    let pay_len = 1400usize - IPV4_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        None,
                        Some(PROBE),
                        &vec![0x24; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    let receipt = res.unwrap().probe.unwrap().receipt.unwrap();
                    assert_eq!((sent.len(), sent[0].len()), (1, 1400));
                    now += 1;
                    let disp = icmp_in(&mut side, now, &router_ptb(&sent[0], 1280));
                    assert!(matches!(
                        disp,
                        IcmpDispatch::Completed(IcmpOutcome::Advice {
                            published: Some(path::EstimateChange::Decreased),
                            ..
                        })
                    ));
                    now += 1;
                    assert_eq!(
                        side.0
                            .udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::IsolatedLoss,
                                None,
                            )
                            .err(),
                        Some(ProbeReportError::StaleRevision)
                    );
                    ptb_1280_received = true;
                    past_hold = false;
                    shared_raised_1440 = false;
                    if let Some(c) = oracle_confirmed {
                        if c > 1280 {
                            ptb_1280_invalidated_pre_drop = Some(c);
                            oracle_confirmed = None;
                        } else if c == 1200 {
                            ptb_1280_preserved_1200 = true;
                        }
                    }
                    if oracle_upper.is_some_and(|u| u > 1280) {
                        oracle_upper = None;
                    }
                    now += 1;
                }
                Ipv4UdpAction::TrustedDecrease1100 => {
                    if oracle_confirmed == Some(1200) {
                        drop_1100_invalidated_1200 = true;
                    }
                    side.0.trusted_decrease(now, path, 1100).unwrap();
                    dropped_1100 = true;
                    past_hold = false;
                    shared_raised_1440 = false;
                    if oracle_confirmed.is_some_and(|c| c > 1100) {
                        oracle_confirmed = None;
                    }
                    if oracle_upper.is_some_and(|u| u > 1100) {
                        oracle_upper = None;
                    }
                    now += 1;
                }
                Ipv4UdpAction::AdvancePastHold => {
                    let due = p_snap(&side, path).retry_not_before();
                    now = now.max(due);
                    past_hold = true;
                    if let Some((_, sup_until)) = oracle_suppression
                        && now >= sup_until
                    {
                        oracle_suppression = None;
                    }
                }
                Ipv4UdpAction::OtherFlowSharedRaise1440 => {
                    let pay_len = 1440usize - IPV4_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        writer_flow,
                        None,
                        Some(PROBE),
                        &vec![0x25; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    assert_eq!((sent.len(), sent[0].len()), (1, 1440));
                    let receipt = res.unwrap().probe.unwrap().receipt.unwrap();
                    now += 1;
                    let report = side
                        .0
                        .udp_report_probe(
                            now,
                            writer_flow,
                            receipt,
                            UdpProbeOutcome::Success,
                            Some(&writer),
                        )
                        .unwrap();
                    if report.shared == SharedOffer::Offered(DeliveryConfirmation::Raised) {
                        shared_raised_1440 = true;
                    }
                    now += 1;
                }
                Ipv4UdpAction::DiscoveryDisableReenable => {
                    if oracle_confirmed == Some(1200) {
                        toggle_invalidated_1200 = true;
                    }
                    admin_set_path(&mut side, now, path, apol(true, None)).unwrap();
                    now += 1;
                    admin_set_path(&mut side, now, path, apol(false, None)).unwrap();
                    discovery_toggled = true;
                    oracle_confirmed = None;
                    oracle_upper = None;
                    now += 1;
                }
                Ipv4UdpAction::RetryProbe1440 => {
                    let pay_len = 1440usize - IPV4_UDP_OVERHEAD;
                    let (res, sent) = udp_send_dgram(
                        &mut side,
                        now,
                        flow,
                        None,
                        Some(PROBE),
                        &vec![0x26; pay_len],
                        |_| BackendOutcome::Submitted,
                    );
                    match res {
                        Err(DatagramError::RetrySuppressed { .. }) => {
                            last_retry_1440 = RetryOutcome::Suppressed;
                        }
                        Ok(report) => {
                            assert_eq!(sent.len(), 1);
                            last_retry_1440 = RetryOutcome::Sent;
                            if let Some((sup_sz, sup_until)) = oracle_suppression
                                && now < sup_until
                                && 1440 >= sup_sz
                            {
                                suppression_violated = true;
                            }
                            let receipt = report.probe.unwrap().receipt.unwrap();
                            now += 1;
                            let _ = side.0.udp_report_probe(
                                now,
                                flow,
                                receipt,
                                UdpProbeOutcome::Inconclusive,
                                None,
                            );
                        }
                        Err(other) => panic!("unexpected IPv4 RetryProbe1440 error: {other:?}"),
                    }
                    now += 1;
                }
                Ipv4UdpAction::CheckLimitsAndFragment3000B => {
                    let lim = side
                        .0
                        .udp_datagram_limits(&side.1, flow, None, Some(FRAG))
                        .unwrap();
                    let (res, sent) =
                        udp_dgram_sub(&mut side, now, flow, None, Some(FRAG), &[0x77; 3000]);
                    assert!(res.unwrap().fragments > 1);
                    let max_frag = sent.iter().map(Vec::len).max().unwrap() as u32;

                    let shared_budget = p_snap(&side, path).ip_packet_budget().unwrap();
                    let shared = 1024u32.min(shared_budget);
                    let raised = oracle_confirmed
                        .map_or(shared, |c| shared.max(c.min(shared_budget)));
                    let expected_eff = oracle_upper.map_or(raised, |u| raised.min(u));
                    let expected_max_frag = Self::ipv4_first_frag(expected_eff);

                    last_checked_effective = Some(lim.effective_size);
                    last_checked_confirmed = lim.probe.confirmed;
                    if lim.probe.confirmed != oracle_confirmed
                        || lim.probe.upper != oracle_upper
                        || lim.effective_size != expected_eff
                        || max_frag != expected_max_frag
                    {
                        exact_bounds_or_size_violated = true;
                    }
                    now += 1;
                }
            }
        }

        let snap = p_snap(&side, path);
        let shared_budget = snap.ip_packet_budget().unwrap();
        let negative_revision = snap.negative_revision();
        let discovery_revision = snap.discovery_revision();
        let (raw_bounds, _) = side.0.udp_debug_bounds_table(flow);
        let bounds_table = raw_bounds
            .into_iter()
            .map(|(flow_label, negative_revision, discovery_revision, b)| ObsBoundEntry {
                flow_label,
                negative_revision,
                discovery_revision,
                has_path: b.path == Some(path),
                confirmed: b.confirmed,
                upper: b.upper,
                suppressed: b.suppressed.map(|s| (s.size, now < s.until)),
            })
            .collect();
        let oracle_unexpired_suppression =
            oracle_suppression.and_then(|(sz, until)| (now < until).then_some(sz));

        Ipv4UdpSnapshot {
            bounds_table,
            shared_budget,
            negative_revision,
            discovery_revision,
            past_hold,
            oracle_confirmed,
            oracle_upper,
            oracle_unexpired_suppression,
            ptb_1280_received,
            dropped_1100,
            discovery_toggled,
            shared_raised_1440,
            ptb_1280_preserved_1200,
            ptb_1280_invalidated_pre_drop,
            drop_1100_invalidated_1200,
            toggle_invalidated_1200,
            last_checked_effective,
            last_checked_confirmed,
            last_retry_1440,
            exact_bounds_or_size_violated,
            suppression_violated,
        }
    }
}

impl Model for RealUdpIpv4NegRevBfsModel {
    type State = Ipv4UdpReplayState;
    type Action = Ipv4UdpAction;

    fn init_states(&self) -> Vec<Self::State> {
        let trace = Vec::new();
        let snapshot = self.replay(&trace);
        vec![Ipv4UdpReplayState { snapshot, trace }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        let s = &state.snapshot;
        if state.trace.len() >= 5 {
            return;
        }
        if s.oracle_confirmed.is_none_or(|c| c < 1200) {
            actions.push(Ipv4UdpAction::ProbeSuccess(1200));
        }
        if s.oracle_confirmed.is_none_or(|c| c < 1400) {
            actions.push(Ipv4UdpAction::ProbeSuccess(1400));
        }
        if s.oracle_confirmed.is_none_or(|c| c < 1494) {
            actions.push(Ipv4UdpAction::ProbeSuccess(1494));
        }
        if s.oracle_upper.is_none() {
            actions.push(Ipv4UdpAction::ProbeIsolatedLoss(1350));
            actions.push(Ipv4UdpAction::ProbeIsolatedLoss(1180));
        }
        if s.oracle_unexpired_suppression.is_none() {
            actions.push(Ipv4UdpAction::ProbeTimeout1440);
        }
        if !s.ptb_1280_received && !s.dropped_1100 && s.shared_budget > 1280 {
            actions.push(Ipv4UdpAction::Icmpv4Ptb1280On1400Probe);
        }
        if !s.dropped_1100 && s.shared_budget > 1100 {
            actions.push(Ipv4UdpAction::TrustedDecrease1100);
        }
        if (s.ptb_1280_received || s.dropped_1100) && !s.past_hold {
            actions.push(Ipv4UdpAction::AdvancePastHold);
        } else if (s.ptb_1280_received || s.dropped_1100)
            && s.past_hold
            && !s.shared_raised_1440
            && s.shared_budget < 1440
        {
            actions.push(Ipv4UdpAction::OtherFlowSharedRaise1440);
        }
        if !s.discovery_toggled {
            actions.push(Ipv4UdpAction::DiscoveryDisableReenable);
        }
        if s.oracle_unexpired_suppression.is_some() {
            actions.push(Ipv4UdpAction::RetryProbe1440);
        }
        actions.push(Ipv4UdpAction::CheckLimitsAndFragment3000B);
    }

    fn next_state(&self, last_state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut trace = last_state.trace.clone();
        trace.push(action);
        let snapshot = self.replay(&trace);
        Some(Ipv4UdpReplayState { snapshot, trace })
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "ipv4_exact_bounds_and_effective_size",
                |m: &Self, s: &Self::State| {
                    let ok = !s.snapshot.exact_bounds_or_size_violated;
                    if !ok {
                        m.record_shortest("ipv4_exact_bounds_and_effective_size", s);
                    }
                    ok
                },
            ),
            Property::always(
                "ipv4_unexpired_retry_suppression_preserved",
                |m: &Self, s: &Self::State| {
                    let ok = !s.snapshot.suppression_violated;
                    if !ok {
                        m.record_shortest("ipv4_unexpired_retry_suppression_preserved", s);
                    }
                    ok
                },
            ),
            // Mandatory non-vacuity witnesses for BOTH sides of the drop invariant + NEW-9 + P2 #14:
            Property::sometimes(
                "reached_ipv4_ptb_1280_preserves_confirmed_1200",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.ptb_1280_preserved_1200
                        && s.snapshot.shared_budget == 1280
                        && s.snapshot.last_checked_confirmed == Some(1200)
                        && s.snapshot.last_checked_effective == Some(1200);
                    if hit {
                        m.record_shortest("reached_ipv4_ptb_1280_preserves_confirmed_1200", s);
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_ipv4_ptb_1280_invalidates_1400_across_shared_raise_1440",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.ptb_1280_invalidated_pre_drop == Some(1400)
                        && s.snapshot.shared_raised_1440
                        && s.snapshot.shared_budget == 1440
                        && s.snapshot.last_checked_confirmed.is_none()
                        && s.snapshot.last_checked_effective == Some(1024);
                    if hit {
                        m.record_shortest(
                            "reached_ipv4_ptb_1280_invalidates_1400_across_shared_raise_1440",
                            s,
                        );
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_ipv4_ptb_1280_invalidates_1494_across_shared_raise_1440",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.ptb_1280_invalidated_pre_drop == Some(1494)
                        && s.snapshot.shared_raised_1440
                        && s.snapshot.shared_budget == 1440
                        && s.snapshot.last_checked_confirmed.is_none()
                        && s.snapshot.last_checked_effective == Some(1024);
                    if hit {
                        m.record_shortest(
                            "reached_ipv4_ptb_1280_invalidates_1494_across_shared_raise_1440",
                            s,
                        );
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_ipv4_drop_1100_invalidates_1200_across_shared_raise_1440",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.drop_1100_invalidated_1200
                        && s.snapshot.shared_raised_1440
                        && s.snapshot.shared_budget == 1440
                        && s.snapshot.last_checked_confirmed.is_none()
                        && s.snapshot.last_checked_effective == Some(1024);
                    if hit {
                        m.record_shortest(
                            "reached_ipv4_drop_1100_invalidates_1200_across_shared_raise_1440",
                            s,
                        );
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_ipv4_discovery_toggle_invalidates_1200",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.toggle_invalidated_1200
                        && s.snapshot.last_checked_confirmed.is_none()
                        && s.snapshot.last_checked_effective == Some(1024);
                    if hit {
                        m.record_shortest("reached_ipv4_discovery_toggle_invalidates_1200", s);
                    }
                    hit
                },
            ),
            Property::sometimes(
                "reached_ipv4_suppression_preserved_across_ptb",
                |m: &Self, s: &Self::State| {
                    let hit = s.snapshot.ptb_1280_received
                        && s.snapshot.oracle_unexpired_suppression == Some(1440)
                        && s.snapshot.last_retry_1440 == RetryOutcome::Suppressed;
                    if hit {
                        m.record_shortest("reached_ipv4_suppression_preserved_across_ptb", s);
                    }
                    hit
                },
            ),
        ]
    }
}

#[test]
fn l4_real_udp_ipv4_negrev_lifecycle_bfs() {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(2);
    let model = RealUdpIpv4NegRevBfsModel::new();
    let shortest = model.shortest.clone();
    let checker = model.checker().threads(threads).spawn_bfs().join();
    let unique_states = checker.unique_state_count();
    eprintln!(
        "[L4 BFS 3c: RealUdpIpv4NegRevBfsModel] explored {unique_states} unique canonical states"
    );

    let best = shortest.lock().unwrap();
    let mut failures = Vec::new();
    for name in [
        "ipv4_exact_bounds_and_effective_size",
        "ipv4_unexpired_retry_suppression_preserved",
    ] {
        if let Some(path) = checker.discovery(name) {
            let (actions, snap) = best
                .get(name)
                .cloned()
                .unwrap_or_else(|| (path.last_state().trace.clone(), path.last_state().snapshot.clone()));
            failures.push(format!(
                "VIOLATED always `{name}` (min_len={}): actions={actions:?}\n  final_snapshot={snap:?}",
                actions.len(),
            ));
        }
    }
    for name in [
        "reached_ipv4_ptb_1280_preserves_confirmed_1200",
        "reached_ipv4_ptb_1280_invalidates_1400_across_shared_raise_1440",
        "reached_ipv4_ptb_1280_invalidates_1494_across_shared_raise_1440",
        "reached_ipv4_drop_1100_invalidates_1200_across_shared_raise_1440",
        "reached_ipv4_discovery_toggle_invalidates_1200",
        "reached_ipv4_suppression_preserved_across_ptb",
    ] {
        match checker.discovery(name) {
            Some(path) => {
                let actions = best
                    .get(name)
                    .map(|(t, _)| t.clone())
                    .unwrap_or_else(|| path.into_actions());
                eprintln!(
                    "  sometimes `{name}` REACHED (min_len={}): {actions:?}",
                    actions.len(),
                );
            }
            None => {
                failures.push(format!(
                    "UNREACHED sometimes `{name}` across {unique_states} unique states"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "L4 BFS 3c (`RealUdpIpv4NegRevBfsModel`, {unique_states} unique states) found {} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn udp_probe_nine_simultaneous_suppressed_labels_overflow_preserved() {
    let (local, remote) = addresses(true);
    let remote_ip = remote.ip();
    let mut side: Side = make_full_side(
        local,
        711,
        config(2),
        std_datagrams(1024, false, 0),
        STD_UDP,
        STD_ICMP_OUT,
        STD_REASSEMBLY,
    );
    let flow = open_udp(&mut side, local, None, 0);
    let mut now = 10 * SECOND;
    let pay_len = 1440usize - IPV6_UDP_OVERHEAD;
    let mut first_until = 0u64;
    let mut max_until = 0u64;

    // 9 distinct IPv6 Flow Labels all report TimeoutFailure at 1440 -> saturates all 8 slots
    // and spills the oldest suppressed label into `suppressed_overflow`.
    for i in 0..9u16 {
        let dst = SocketAddr::new(remote_ip, 9000 + i);
        let (res, sent) = udp_send_dgram(
            &mut side,
            now,
            flow,
            Some(dst),
            Some(PROBE),
            &vec![0x5a; pay_len],
            |_| BackendOutcome::Submitted,
        );
        assert_eq!((sent.len(), sent[0].len()), (1, 1440));
        let receipt = res.unwrap().probe.unwrap().receipt.unwrap();
        if i == 0 {
            first_until = receipt.expires_at;
        }
        max_until = max_until.max(receipt.expires_at);
        now += 1;
        side.0
            .udp_report_probe(now, flow, receipt, UdpProbeOutcome::TimeoutFailure, None)
            .unwrap();
        now += 1;
    }

    // Label 0 (evicted from the 8-slot table into per-label overflow) MUST STILL be
    // retry-suppressed before its deadline expires, while a brand-new never-probed label (port 9099)
    // MUST NOT inherit retry suppression!
    assert!(now < first_until);
    let (res, sent) = udp_send_dgram(
        &mut side,
        now,
        flow,
        Some(SocketAddr::new(remote_ip, 9000)),
        Some(PROBE),
        &vec![0x5a; pay_len],
        |_| BackendOutcome::Submitted,
    );
    assert!(matches!(res, Err(DatagramError::RetrySuppressed { size: 1440, .. })));
    assert!(sent.is_empty());

    let (fresh_res, fresh_sent) = udp_send_dgram(
        &mut side,
        now,
        flow,
        Some(SocketAddr::new(remote_ip, 9099)),
        Some(PROBE),
        &vec![0x5a; pay_len],
        |_| BackendOutcome::Submitted,
    );
    let fresh_receipt = fresh_res.unwrap().probe.unwrap().receipt.unwrap();
    assert_eq!(fresh_sent.len(), 1);
    side.0
        .udp_report_probe(now + 1, flow, fresh_receipt, UdpProbeOutcome::Inconclusive, None)
        .unwrap();

    // Once past the overflow suppression deadline, probing label 0 succeeds again.
    let (res, sent) = udp_send_dgram(
        &mut side,
        max_until,
        flow,
        Some(SocketAddr::new(remote_ip, 9000)),
        Some(PROBE),
        &vec![0x5a; pay_len],
        |_| BackendOutcome::Submitted,
    );
    assert!(res.is_ok());
    assert_eq!(sent.len(), 1);
}
