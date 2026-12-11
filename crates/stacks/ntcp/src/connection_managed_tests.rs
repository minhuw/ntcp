use super::*;
use ntcp_path::{
    AdminChange, AdminPolicy, AdminTarget, ContextId, DeliveryConfirmation, Dscp, InterfaceKey,
    IpPrefix, Limits, NextHop, PathRequest, PathService, Route, ScopedAddress,
};

const ADMIN_HOLD: u64 = 600 * 1_000_000;

fn authority(tuple: Tuple, timebase: CallerTimebase) -> (PathService, crate::PreparedPath, Route) {
    assert!(timebase.units_per_second > 0);
    let limits = Limits { links: 1, sources: 1, source_owners: 1, routes: 2, paths: 3, clients: 3 };
    let mut service = PathService::new(ContextId::new(101), limits, [1; 16]).unwrap();
    let link = service.register_link(InterfaceKey(1), 1500).unwrap();
    let source = service.register_source(ScopedAddress::new(tuple.local.ip(), None).unwrap(), link).unwrap();
    let any = if tuple.local.is_ipv4() { "0.0.0.0" } else { "::" }.parse().unwrap();
    let route = Route { destination: IpPrefix::new(any, 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0 };
    service.add_route(route).unwrap();
    let (client, snapshot) = service.acquire(PathRequest { source, destination: ScopedAddress::new(tuple.remote.ip(), None).unwrap(), dscp: Dscp::new(0).unwrap() }).unwrap();
    (service, crate::PreparedPath { client, snapshot }, route)
}

fn hdr_len(ipv4: bool) -> u32 { if ipv4 { 20 } else { 40 } }

fn managed_pair(ipv4: bool, units: u64) -> (Connection, Connection, PathService, Route) {
    managed_pair_with_peer(ipv4, units, |_| {}, |_| {})
}

fn managed_pair_configured(ipv4: bool, units: u64, cfg_fn: impl FnOnce(&mut ConnectionConfig)) -> (Connection, Connection, PathService, Route) {
    managed_pair_with_peer(ipv4, units, cfg_fn, |_| {})
}

fn managed_pair_with_peer(
    ipv4: bool,
    units: u64,
    configure: impl FnOnce(&mut ConnectionConfig),
    peer: impl FnOnce(&mut ConnectionConfig),
) -> (Connection, Connection, PathService, Route) {
    let t = if ipv4 { tuple() } else { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } };
    let mut cfg = ConnectionConfig {
        pmtud: Some(crate::PmtudConfig::new(1500)),
        initial_window: InitialWindow::Iw10,
        nagle: false, timestamps: false, sack: false, delayed_ack_us: 0,
        timebase: CallerTimebase { units_per_second: units, ..CallerTimebase::default() },
        ..config(65536, 1460)
    };
    configure(&mut cfg);
    let (service, prepared, route) = authority(t, cfg.timebase);
    let mut a = *Connection::active_with_path(
        t, cfg.clone(), u32::MAX - 1000, 0, Some(prepared),
        crate::ReceiveIpCapability::new(ContextId::new(101), t.local.is_ipv6(), 1500), None,
    ).unwrap();
    let syn_raw = packet(&mut a, 1);
    let syn = wire::parse(ip(t), &syn_raw).unwrap();
    peer(&mut cfg);
    let mut b = Connection::passive(reverse(t), cfg, 900, 2, &syn).unwrap();
    deliver(&mut b, &mut a, 3);
    deliver(&mut a, &mut b, 4);
    (a, b, service, route)
}

fn refresh_budget(a: &mut Connection, service: &PathService) -> crate::PreparedPath {
    let old = a.managed_path.unwrap();
    let prepared = crate::PreparedPath { client: old.client, snapshot: service.snapshot(old.client).unwrap() };
    a.apply_managed_budget(prepared).unwrap();
    prepared
}

fn set_link_mtu(a: &mut Connection, service: &mut PathService, mtu: u32) {
    service.set_link_mtu(a.managed_path.unwrap().snapshot.key().link(), mtu).unwrap();
    refresh_budget(a, service);
}

fn decrease(a: &mut Connection, service: &mut PathService, mtu: u32, deadline: u64) -> crate::PreparedPath {
    service.trusted_decrease_with_hold(a.managed_path.unwrap().snapshot.path(), mtu, deadline).unwrap();
    refresh_budget(a, service)
}

fn rebind_route(a: &mut Connection, service: &mut PathService, route: Route) -> crate::PreparedPath {
    let old = a.managed_path.unwrap();
    service.replace_route(old.snapshot.key().route(), route).unwrap();
    let (client, snapshot) = service.rebind(old.client, old.snapshot.key().request()).unwrap();
    let prepared = crate::PreparedPath { client, snapshot };
    a.apply_managed_budget(prepared).unwrap();
    prepared
}

fn feed(from: &Connection, to: &mut Connection, bytes: &[u8], now: Instant) {
    to.input(now, &wire::parse(ip(from.tuple), bytes).unwrap()).unwrap();
}

fn exchange(a: &mut Connection, b: &mut Connection, now: Instant) {
    let mut out = vec![0; 65535];
    while let Some(n) = a.transmit(now, &mut out).unwrap() { feed(a, b, &out[..n], now); }
    while let Some(n) = b.transmit(now, &mut out).unwrap() { feed(b, a, &out[..n], now); }
}

fn rto(a: &mut Connection) -> Instant {
    let d = a.rto_deadline.unwrap();
    a.timeout(d).unwrap();
    d
}

fn prime_and_drop_probe(a: &mut Connection, b: &mut Connection) -> (crate::pmtud::Probe, Vec<Vec<u8>>) {
    a.write(b"x").unwrap();
    deliver(a, b, 32); deliver(b, a, 33);
    a.write(&[7; 20000]).unwrap();
    packet(a, 40);
    (a.pmtud.as_ref().unwrap().probe.unwrap(), (0..8).map(|_| packet(a, 41)).collect())
}

#[test]
fn managed_physical_decrease_and_link_growth_preserve_probe_bounds() {
    for (ipv4, mode, prr, cubic) in [
        (true, 0, false, false), (true, 1, true, true), (true, 2, true, false),
        (false, 0, true, true), (false, 1, false, false), (false, 2, false, true),
    ] {
        let (mut a, mut b, mut service, _) = managed_pair_configured(ipv4, 1_000_000, |cfg| {
            (cfg.sack, cfg.rack, cfg.prr) = (mode != 0, mode == 2, prr);
            cfg.congestion_algorithm = if cubic { CongestionAlgorithm::Cubic } else { CongestionAlgorithm::Reno };
        });
        let (probe, trailing) = prime_and_drop_probe(&mut a, &mut b);
        let (threshold, window, old_mss, tail) = (a.congestion.ssthresh(), a.congestion.cwnd(), a.mss, a.snd_nxt);
        let mut now = 140;
        for bytes in &trailing { feed(&a, &mut b, bytes, now); deliver(&mut b, &mut a, now); }
        if !a.congestion.in_recovery() { now = a.rack.deadline.unwrap(); a.timeout(now).unwrap(); }
        assert_eq!(a.congestion.pending_probe_response(), Some(probe.start));
        let mtu = if ipv4 { 1100 } else { 1280 };
        set_link_mtu(&mut a, &mut service, mtu);
        let mut partial = false;
        for _ in 0..8 {
            now += 1;
            let bytes = packet(&mut a, now);
            let seg = wire::parse(ip(a.tuple), &bytes).unwrap();
            assert!(bytes.len() as u32 + hdr_len(ipv4) <= mtu && probe.end.after(Seq(seg.header.sequence)));
            b.input(now, &seg).unwrap();
            deliver(&mut b, &mut a, now);
            if probe.end.after(a.snd_una) {
                partial = true;
                assert!(a.pmtud.as_ref().unwrap().probe.is_some() && a.congestion.pending_probe_response() == Some(probe.start));
            }
            assert_eq!(a.congestion.ssthresh(), threshold);
            if a.pmtud.as_ref().unwrap().probe.is_none() { break; }
        }
        assert!(partial && a.snd_una == tail && a.congestion.pending_probe_response().is_none() && a.prr.is_none());
        assert_eq!(a.congestion.cwnd(), (u64::from(window) * a.mss as u64 / old_mss as u64) as u32);
        let mut recv = [0; 20000];
        let n = b.read(&mut recv).unwrap();
        assert!(n == tail.distance_from(probe.start) as usize + 1 && recv[0] == b'x' && recv[1..n].iter().all(|&v| v == 7));
    }

    // Physical link growth retains failed-probe bound until search aging reopens it.
    let (mut a, mut b, mut service, _) = managed_pair(true, 1_000_000);
    let (probe, trailing) = prime_and_drop_probe(&mut a, &mut b);
    for bytes in &trailing { feed(&a, &mut b, bytes, 140); deliver(&mut b, &mut a, 140); }
    for now in 141..149 {
        let bytes = packet(&mut a, now);
        feed(&a, &mut b, &bytes, now); deliver(&mut b, &mut a, now);
        if a.pmtud.as_ref().unwrap().probe.is_none() { break; }
    }
    let dl = a.pmtud.as_ref().unwrap().deadline.unwrap();
    set_link_mtu(&mut a, &mut service, 1600);
    let p = a.cold.pmtud.as_mut().unwrap();
    assert_eq!((p.info.search_high, p.deadline), (probe.size - 1, Some(dl)));
    p.tick(dl);
    assert!(p.target().unwrap() < probe.size);
    p.info.search_low = p.info.search_high;
    p.ack(a.snd_una, dl, 1, 1);
    let aging = p.next_deadline().unwrap();
    p.tick(aging - 1); assert_eq!(p.info.search_high, probe.size - 1);
    p.tick(aging); assert!(p.info.search_high >= probe.size);
}

#[test]
fn managed_plateau_budget_decrease_holdoff_and_rebind_invariants() {
    use crate::Ipv4Plateaus;
    for (table, exp1, exp2, exp_hist) in [
        (Ipv4Plateaus::INHERIT, 1460, 900, 900),
        (Ipv4Plateaus::HISTORICAL, 1006, 1006, 1006),
        (Ipv4Plateaus::new(&[1500, 1300, 68]).unwrap(), 1300, 1300, 1006),
    ] {
        let (mut a, _, mut service, _) = managed_pair_configured(true, 1_000_000, |cfg| {
            cfg.pmtud.as_mut().unwrap().policy.ipv4_plateaus = table;
        });
        a.write(&[7; 1460]).unwrap();
        let raw = packet(&mut a, 40);
        let seq = wire::parse(ip(a.tuple), &raw).unwrap().header.sequence;
        assert!(raw.len() + 20 == 1500 && a.pmtu_feedback(41, seq, 1500, 20, 0).unwrap() && a.path_mtu_info().unwrap().current_mtu == exp1);
        service.set_ipv4_plateaus(ntcp_path::Ipv4Plateaus::new(&[1500, 900, 68]).unwrap()).unwrap();
        let timers = (a.rto_deadline, a.pmtud.as_ref().unwrap().deadline);
        refresh_budget(&mut a, &service);
        assert_eq!((a.rto_deadline, a.pmtud.as_ref().unwrap().deadline), timers);
        assert!(a.pmtu_feedback(42, seq, 1500, 20, 0).unwrap() && a.path_mtu_info().unwrap().current_mtu == exp2);
        a.set_pmtud_policy(43, crate::PmtudPolicy { ipv4_plateaus: Ipv4Plateaus::HISTORICAL, ..Default::default() }).unwrap();
        assert!(a.pmtu_feedback(44, seq, 1500, 20, 0).unwrap() && a.path_mtu_info().unwrap().current_mtu == exp_hist);
        a.set_pmtud_policy(45, crate::PmtudPolicy::default()).unwrap();
        assert!(a.pmtu_feedback(46, seq, 1500, 20, 0).unwrap() && a.path_mtu_info().unwrap().current_mtu == 900);
    }

    for ipv4 in [false, true] {
        // Budget-only decrease preserves real flight, timers, and RTO retry work.
        let (mut a, mut b, mut service, route) = managed_pair(ipv4, 1_000_000);
        a.write(&[7; 1000]).unwrap();
        let bytes = packet(&mut a, 10);
        let (old_pmtu, timers, thresh) = (a.path_mtu_info(), (a.rto_deadline, a.loss_timer, a.tlp_deadline), a.congestion.ssthresh());
        let mtu = if ipv4 { 1100 } else { 1280 };
        let first = decrease(&mut a, &mut service, mtu, 600_000_010);
        assert_eq!((a.path_mtu_info(), (a.rto_deadline, a.loss_timer, a.tlp_deadline), a.congestion.ssthresh()), (old_pmtu, timers, thresh));
        assert!(!a.retx_pending && !a.syn_pending && a.transmit(11, &mut [0; 2048]) == Ok(None));
        a.apply_managed_budget(first).unwrap();
        let expiry = rto(&mut a);
        let after = (a.congestion.ssthresh(), a.pmtud.as_ref().unwrap().probe.map(|p| p.start));
        decrease(&mut a, &mut service, mtu - if ipv4 { 50 } else { 0 }, 600_000_020);
        assert!(a.retx_pending && a.congestion.cwnd() == a.mss as u32 && (a.congestion.ssthresh(), a.pmtud.as_ref().unwrap().probe.map(|p| p.start)) == after);
        let retry = packet(&mut a, expiry + 1);
        assert_eq!(wire::parse(ip(a.tuple), &retry).unwrap().header.sequence, wire::parse(ip(a.tuple), &bytes).unwrap().header.sequence);
        feed(&a, &mut b, &retry, expiry + 2); deliver(&mut b, &mut a, expiry + 3);
        assert_eq!(a.flight(), 0);

        // Shared holdoff, real upward probe, and stale ACK do not escape ordinary budget.
        for units in [1_000_000, 1_000_000_000] {
            let (mut a, mut b, mut service, _) = managed_pair(ipv4, units);
            let (hold, hdr) = (600 * units, hdr_len(ipv4));
            let first = decrease(&mut a, &mut service, mtu, hold);
            a.write(&[7; 1000]).unwrap();
            let mut buf = [0; 2048];
            let n = a.transmit_selected(hold - 1, &mut buf, true).unwrap().unwrap();
            assert!(a.last_discovery.is_none());
            test_support::commit_reserved(&mut a, hold - 1);
            feed(&a, &mut b, &buf[..n], hold - 1); deliver(&mut b, &mut a, hold);
            a.apply_managed_budget(first).unwrap();
            a.write(&[8; 20000]).unwrap();
            let n = a.transmit_selected(hold + 1, &mut buf, true).unwrap().unwrap();
            let intent = a.last_discovery.expect("eligible upward probe");
            assert!(intent.ip_packet_len() > mtu && intent.ip_packet_len() == n as u32 + hdr);
            test_support::commit_reserved(&mut a, hold + 1);
            let before = a.managed_path.unwrap().snapshot.ip_packet_budget().unwrap();
            let next_mtu = if ipv4 { 1050 } else { 1280 };
            if ipv4 { decrease(&mut a, &mut service, next_mtu, hold * 2); }
            feed(&a, &mut b, &buf[..n], hold + 2); deliver(&mut b, &mut a, hold + 3);
            assert!(a.path_payload_limit() as u32 + hdr <= before && a.mss <= (next_mtu - hdr - 20) as usize);
            let n = a.transmit_selected(hold + 4, &mut buf, true).unwrap().unwrap();
            if let Some(i) = a.last_discovery { assert!(!ipv4 && i.binding().snapshot.negative_revision() == first.snapshot.negative_revision()); }
            else { assert!(n as u32 + hdr <= next_mtu); }
        }

        // Route replacement revokes size proof without triggering a congestion loss event.
        let (mut a, mut b, mut service, _) = managed_pair(ipv4, 1_000_000);
        a.write(&[7; 20000]).unwrap();
        let bytes = packet(&mut a, 10);
        let (old, thresh, probe) = (a.managed_path.unwrap(), a.congestion.ssthresh(), a.pmtud.as_ref().unwrap().probe.map(|p| (p.start, p.end, p.size)));
        assert!(probe.is_some() && rebind_route(&mut a, &mut service, route).snapshot.path() != old.snapshot.path());
        let conservative = a.path_mtu_info().unwrap().current_mtu;
        feed(&a, &mut b, &bytes, 11); deliver(&mut b, &mut a, 12);
        assert_eq!((a.path_mtu_info().unwrap().current_mtu, a.congestion.ssthresh(), a.retx_pending), (conservative, thresh, false));
    }

    // Disabled discovery keeps byte window and real retry across budget growth.
    let (mut a, _, mut service, _) = managed_pair_configured(true, 1_000_000, |cfg| cfg.pmtud = None);
    set_link_mtu(&mut a, &mut service, 1100);
    a.write(&[7; 1000]).unwrap();
    packet(&mut a, 10);
    rto(&mut a);
    set_link_mtu(&mut a, &mut service, 900);
    let w = a.congestion.cwnd();
    set_link_mtu(&mut a, &mut service, 1500);
    assert!(a.mss as u32 > w && a.congestion.cwnd() == w && a.pmtud.is_none() && a.retx_pending);
}

fn deferred_setup(ipv4: bool) -> (Connection, Connection, PathService, Route, crate::CorrelatedPmtu, Vec<u8>) {
    let (mut a, mut b, service, route) = managed_pair(ipv4, 1_000_000);
    a.write(&vec![7; a.mss]).unwrap();
    exchange(&mut a, &mut b, 10);
    a.write(&vec![8; a.mss]).unwrap();
    let bytes = packet(&mut a, 20);
    let (hdr, seg) = (hdr_len(ipv4), wire::parse(ip(a.tuple), &bytes).unwrap());
    let len = bytes.len() as u32 + hdr;
    let report = crate::CorrelatedPmtu {
        segment: crate::CorrelatedSegment { start: seg.header.sequence, end: seg.header.sequence.wrapping_add(seg.payload.len() as u32), ip_packet_len: len, ip_header_len: hdr as u16 },
        quoted_packet_len: len, candidate_mtu: if ipv4 { 1000 } else { 1280 }, current_path: true,
        path_estimate: a.managed_path.unwrap().snapshot.pmtu_estimate().ok(),
    };
    (a, b, service, route, report, bytes)
}

#[test]
fn pending_report_and_probe_receipt_lifecycles() {
    for ipv4 in [true, false] {
        // Pending report: applied once at timeout; later timeouts fabricate nothing.
        let (mut a, _, _, _, report, _) = deferred_setup(ipv4);
        let (binding, before) = (a.managed_path.unwrap(), a.path_mtu_info().unwrap().current_mtu);
        assert_eq!(a.correlated_pmtu_feedback(21, report, Some(1100)).map(|r| r.feedback), Ok(crate::PmtuFeedback::Deferred));
        assert!(a.path_mtu_info().unwrap().current_mtu == before && a.managed_results.applied.is_none());
        rto(&mut a);
        let app = a.managed_results.take_applied().unwrap();
        assert_eq!((app.binding(), app.report(), app.host_estimate(), app.applied_mtu(), a.path_mtu_info().unwrap().current_mtu),
            (binding, report, 1100, report.candidate_mtu, report.candidate_mtu));
        for _ in 0..3 { let now = a.now; packet(&mut a, now); rto(&mut a); }
        assert!(a.managed_results.applied.is_none());

        // Larger report ignored; lower report replaces with/without provenance; ACK / rebind / unattributed yield nothing.
        let (mut a, _, _, _, r, _) = deferred_setup(ipv4);
        a.correlated_pmtu_feedback(21, r, Some(1100)).unwrap();
        a.correlated_pmtu_feedback(22, crate::CorrelatedPmtu { candidate_mtu: r.candidate_mtu + 10, ..r }, Some(1200)).unwrap();
        rto(&mut a);
        assert_eq!(a.managed_results.take_applied().unwrap().report(), r);

        if ipv4 {
            for (prov, exp) in [(None, None), (Some(950), Some(950))] {
                let (mut a, _, _, _, r, _) = deferred_setup(true);
                let lower = crate::CorrelatedPmtu { candidate_mtu: 900, ..r };
                a.correlated_pmtu_feedback(21, r, Some(1100)).unwrap();
                a.correlated_pmtu_feedback(22, lower, prov).unwrap();
                assert_eq!(a.managed_results.pending.is_some(), prov.is_some());
                rto(&mut a);
                assert_eq!(a.managed_results.take_applied().map(|x| (x.report(), x.host_estimate())), exp.map(|e| (lower, e)));
            }
        }
        let (mut a, mut b, _, _, r, bytes) = deferred_setup(ipv4);
        a.correlated_pmtu_feedback(21, r, Some(1100)).unwrap();
        feed(&a, &mut b, &bytes, 23); a.write(&[9; 100]).unwrap(); deliver(&mut b, &mut a, 24);
        exchange(&mut a, &mut b, 25);
        if let Some(d) = a.rto_deadline { a.timeout(d).unwrap(); }
        assert!(a.managed_results.pending.is_none() && a.managed_results.applied.is_none());

        let (mut a, _, mut s, route, r, _) = deferred_setup(ipv4);
        a.correlated_pmtu_feedback(21, r, Some(1100)).unwrap();
        rebind_route(&mut a, &mut s, route);
        rto(&mut a);
        assert!(a.managed_results.applied.is_none());

        let (mut a, _, _, _, r, _) = deferred_setup(ipv4);
        a.correlated_pmtu_feedback(21, r, None).unwrap();
        rto(&mut a);
        assert!(a.path_mtu_info().unwrap().current_mtu == r.candidate_mtu && a.managed_results.applied.is_none());

        // Confirmed probe receipts: Exact, Missing, WrongLength, Fragmentable, converged & non-converged.
        let submit = |a: &mut Connection, b: &mut Connection, s: &mut PathService, converged: bool| {
            let mtu = if ipv4 { 1100 } else { 1280 };
            decrease(a, s, mtu, ADMIN_HOLD);
            a.write(&[7; 1000]).unwrap(); exchange(a, b, ADMIN_HOLD - 1);
            if converged { let p = a.pmtud.as_mut().unwrap(); p.info.search_low = p.info.search_high; }
            a.write(&[8; 20000]).unwrap();
            let mut buf = vec![0; 2048];
            let n = a.transmit_selected(ADMIN_HOLD + 1, &mut buf, true).unwrap().unwrap();
            buf.truncate(n);
            (buf, a.last_discovery.unwrap(), ADMIN_HOLD + 1)
        };
        let accept = |a: &mut Connection, intent: crate::DiscoveryIntent, now: Instant, rcpt: Option<(u32, bool)>| {
            let dep = a.last_departure.unwrap();
            test_support::commit_reserved(a, now);
            if let Some((ip_packet_len, dont_fragment)) = rcpt {
                let r = crate::PhysicalReceipt { ip_packet_len, dont_fragment };
                a.certify_submission(&dep, 0, dep.payload, r);
                a.retain_probe_receipt(Seq(dep.start), intent, r);
            }
        };
        for (converged, kind) in [(false, 0), (true, 0), (false, 1), (false, 2), (true, 3)] {
            let (mut a, mut b, mut s, _) = managed_pair(ipv4, 1_000_000);
            let (bytes, intent, now) = submit(&mut a, &mut b, &mut s, converged);
            let rcpt = match kind {
                0 => Some((intent.ip_packet_len(), true)),
                1 => None,
                2 => Some((intent.ip_packet_len() + 1, true)),
                _ => Some((intent.ip_packet_len(), false)),
            };
            accept(&mut a, intent, now, rcpt);
            feed(&a, &mut b, &bytes, now + 1);
            assert!(a.managed_results.confirmed.is_none());
            deliver(&mut b, &mut a, now + 2);
            let conf = a.managed_results.take_confirmed();
            assert_eq!(conf.is_some(), kind == 0 || (kind == 3 && !ipv4));
            if let Some(c) = conf {
                assert!(c.intent() == intent && a.managed_results.receipt.is_none());
                let bind = intent.binding();
                assert_eq!(s.confirm_delivery(bind.snapshot.path(), intent.ip_packet_len(), bind.snapshot.negative_revision(), intent.selected_at(), now + 2), Ok(DeliveryConfirmation::Raised));
                exchange(&mut a, &mut b, now + 3);
                assert!(a.managed_results.confirmed.is_none());
            }
        }
        // Stale probes after negative revision, route change, or restarted hold yield nothing.
        for case in 0..3 {
            if case == 0 && !ipv4 { continue; }
            let (mut a, mut b, mut s, route) = managed_pair(ipv4, 1_000_000);
            let (bytes, intent, now) = submit(&mut a, &mut b, &mut s, false);
            let old = a.managed_path.unwrap();
            match case {
                0 => { accept(&mut a, intent, now, Some((intent.ip_packet_len(), true))); decrease(&mut a, &mut s, 1050, now + ADMIN_HOLD); }
                1 => { accept(&mut a, intent, now, Some((intent.ip_packet_len(), true))); rebind_route(&mut a, &mut s, route); }
                _ => {
                    s.trusted_decrease_with_hold(old.snapshot.path(), 1400, now + ADMIN_HOLD).unwrap();
                    refresh_budget(&mut a, &s);
                    accept(&mut a, intent, now, Some((intent.ip_packet_len(), true)));
                }
            }
            feed(&a, &mut b, &bytes, now + 1); deliver(&mut b, &mut a, now + 2);
            assert!(a.managed_results.receipt.is_none() && a.managed_results.confirmed.is_none());
        }
    }
}

fn administer(a: &mut Connection, service: &mut PathService, now: Instant, val: u32) {
    let path = a.managed_path.unwrap().snapshot.path();
    let expected = service.path_administration(path).unwrap().generation;
    let plan = service.prepare_admin(AdminChange { target: AdminTarget::Path(path), expected, policy: AdminPolicy { discovery_disabled: false, estimate: Some(val) } }, now, ADMIN_HOLD).unwrap();
    service.commit_admin(plan).unwrap();
    refresh_budget(a, service);
}

#[test]
fn administrative_target_hold_deferrals_clipping_and_gso_shortcut() {
    use crate::AdministrativeDeferral::{Cooldown, DataOrWindow, Hold, LossRecovery};
    let pending = |d| Some(crate::AdministrativeSearch::Pending { target: 1450, deferred: d });
    let mut out = vec![0; 2048];
    for ipv4 in [true, false] {
        let hdr = hdr_len(ipv4);
        let (mut a, mut b, mut s, _) = managed_pair(ipv4, 1_000_000);
        decrease(&mut a, &mut s, 1300, ADMIN_HOLD);
        let (before, snap) = (a.path_mtu_info().unwrap(), a.managed_path.unwrap().snapshot);
        administer(&mut a, &mut s, 20, 1450);
        let deliv = a.managed_path.unwrap().snapshot;
        assert_eq!((deliv.administrative_estimate(), deliv.ip_packet_budget(), a.path_mtu_info().unwrap().current_mtu, a.administrative_search()),
            (Some(1450), snap.ip_packet_budget(), 1300, pending(None)));
        assert!(a.path_mtu_info().unwrap().search_high == before.search_high.min(1450));
        a.write(&[7; 1000]).unwrap();
        assert!(deliver(&mut a, &mut b, 30).len() as u32 + hdr <= 1300 && a.administrative_search() == pending(Some(Hold)));
        deliver(&mut b, &mut a, 31); exchange(&mut a, &mut b, ADMIN_HOLD - 1);
        a.write(&[8; 20000]).unwrap();
        let n = a.transmit_selected(ADMIN_HOLD, &mut out, true).unwrap().unwrap();
        assert_eq!((n as u32 + hdr, a.last_discovery.unwrap().ip_packet_len(), a.administrative_search()),
            (1450, 1450, Some(crate::AdministrativeSearch::Attempted { target: 1450, size: 1450, clipped: None })));

        // DataOrWindow deferral.
        let (mut a, mut b, mut s, _) = managed_pair(ipv4, 1_000_000);
        decrease(&mut a, &mut s, 1300, ADMIN_HOLD); administer(&mut a, &mut s, 20, 1450);
        a.write(&[7; 1000]).unwrap(); exchange(&mut a, &mut b, ADMIN_HOLD - 1);
        a.write(&[9; 1000]).unwrap(); packet(&mut a, ADMIN_HOLD + 1);
        assert_eq!(a.administrative_search(), pending(Some(DataOrWindow)));

        // Cooldown deferral with an outstanding midpoint probe.
        let (mut a, mut b, mut s, _) = managed_pair(ipv4, 1_000_000);
        decrease(&mut a, &mut s, 1300, ADMIN_HOLD);
        a.write(&[7; 1000]).unwrap(); exchange(&mut a, &mut b, ADMIN_HOLD - 1);
        a.write(&[8; 20000]).unwrap();
        a.transmit_selected(ADMIN_HOLD + 1, &mut out, true).unwrap().unwrap();
        test_support::commit_reserved(&mut a, ADMIN_HOLD + 1);
        administer(&mut a, &mut s, ADMIN_HOLD + 2, 1450);
        packet(&mut a, ADMIN_HOLD + 3);
        assert_eq!(a.administrative_search(), pending(Some(Cooldown)));

        // LossRecovery deferral with and without probe room / admin target.
        for (with_admin, write_len, segs) in [(true, 20000, 8), (true, 9000, 6), (false, 9000, 6)] {
            let (mut a, mut b, mut s, _) = managed_pair(ipv4, 1_000_000);
            decrease(&mut a, &mut s, 1300, ADMIN_HOLD);
            if with_admin { administer(&mut a, &mut s, 20, 1450); }
            a.write(&[7; 1000]).unwrap(); exchange(&mut a, &mut b, ADMIN_HOLD - 1);
            a.write(&vec![8; write_len]).unwrap();
            let flight: Vec<_> = (0..segs).map(|_| packet(&mut a, ADMIN_HOLD - 1)).collect();
            for bytes in &flight[1..] {
                feed(&a, &mut b, bytes, ADMIN_HOLD + 2); deliver(&mut b, &mut a, ADMIN_HOLD + 2);
                while a.transmit(ADMIN_HOLD + 2, &mut out).unwrap().is_some() {}
            }
            assert!(a.congestion.in_recovery() && a.pmtud.as_ref().unwrap().probe.is_none());
            if with_admin { assert_eq!(a.administrative_search(), pending(Some(LossRecovery))); }
        }

        // User / peer MSS clipping reports AdministrativeClip::Transport.
        for user in [true, false] {
            let (mut a, mut b, mut s, _) = managed_pair_with_peer(ipv4, 1_000_000, |_| {}, |p| if !user { p.mss = 1360; });
            if user { a.set_user_mss(Some(1350)).unwrap(); }
            let exp = if user { 1350 } else { 1360 } + hdr + 20;
            decrease(&mut a, &mut s, 1300, ADMIN_HOLD); administer(&mut a, &mut s, 20, 1450);
            a.write(&[7; 1000]).unwrap(); exchange(&mut a, &mut b, ADMIN_HOLD - 1);
            a.write(&[8; 20000]).unwrap();
            let n = a.transmit_selected(ADMIN_HOLD, &mut out, true).unwrap().unwrap();
            assert_eq!((n as u32 + hdr, a.administrative_search()),
                (exp, Some(crate::AdministrativeSearch::Attempted { target: 1450, size: exp, clipped: Some(crate::AdministrativeClip::Transport) })));
        }
    }

    // Managed GSO shortcut gates across normal, probe, SACK, and raw connections.
    for (ipv4, ts, sack, disc) in [(true, false, false, false), (true, true, true, true), (false, true, true, true)] {
        let cfg_fn = |cfg: &mut ConnectionConfig| { (cfg.timestamps, cfg.sack, cfg.rack) = (ts, sack, sack); if !disc { cfg.pmtud = None; } };
        let (mut a, mut b, _, _) = managed_pair_configured(ipv4, 1_000_000, cfg_fn);
        assert!(!a.may_segment_gso());
        a.write(&vec![3; a.mss]).unwrap(); assert!(!a.may_segment_gso());
        a.write(&[3]).unwrap(); assert!(a.may_segment_gso());
        if sack {
            b.write(&vec![5; 3 * b.mss]).unwrap();
            let f: Vec<_> = (0..3).map(|_| packet(&mut b, 10)).collect();
            for pkt in &f[1..] { feed(&b, &mut a, pkt, 10); }
            assert!(a.receive.has_sack_blocks() && a.may_segment_gso());
        }
        a.retx_pending = true; assert!(!a.may_segment_gso());
        let mut raw_cfg = ConnectionConfig { initial_window: InitialWindow::Iw10, nagle: false, delayed_ack_us: 0, ..config(65536, 1460) };
        cfg_fn(&mut raw_cfg);
        let (mut raw, _) = pair(raw_cfg, 100);
        raw.write(&vec![3; raw.mss]).unwrap(); assert!(!raw.may_segment_gso());
        raw.write(&[3]).unwrap(); assert!(raw.may_segment_gso());
    }
}

#[path = "connection_send_space_tests.rs"]
mod send_space;
