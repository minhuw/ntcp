use super::*;
use crate::connection::test_support::select_and_commit;
use crate::test_support::{establish_endpoints_on, make_endpoint};
use crate::{EndpointConfig, EndpointError, GsoLimits, PmtudConfig};

fn settings(ipv4: bool, route: Option<u32>) -> ConnectionConfig {
    let mut p = PmtudConfig::new(1500);
    (p.route_mtu, p.initial_search_low) = (route, Some(if ipv4 { 552 } else { 1280 }));
    ConnectionConfig {
        pmtud: Some(p), advertised_mss: Some(600), initial_window: InitialWindow::Iw10,
        nagle: false, timestamps: false, sack: true, delayed_ack_us: 0, ..config(65_536, 1460)
    }
}

fn address_pair(ipv4: bool) -> Tuple {
    if ipv4 { tuple() } else { Tuple { local: "[2001:db8::1]:1000".parse().unwrap(), remote: "[2001:db8::2]:2000".parse().unwrap() } }
}

fn packetization_output(a: &mut Connection, now: u64, reserved: bool) -> Vec<u8> {
    let mut bytes = vec![0; 2048];
    let n = select_and_commit(a, now, &mut bytes, reserved).unwrap();
    bytes.truncate(n);
    bytes
}

fn open_pmtud_pair(ipv4: bool, mut c: ConnectionConfig, iss: u32, scale: u64) -> (Connection, Connection) {
    let t = address_pair(ipv4);
    let mut a = Connection::active(t, c.clone(), iss, 0).unwrap();
    let syn_raw = packet(&mut a, 0);
    let syn = wire::parse(ip(t), &syn_raw).unwrap();
    if c.advertised_mss == Some(600) { assert_eq!(syn.options.mss, Some(600)); }
    (c.pmtud, c.advertised_mss) = (None, None);
    let mut b = Connection::passive(reverse(t), c, 900, 10 * scale, &syn).unwrap();
    deliver(&mut b, &mut a, 20 * scale);
    deliver(&mut a, &mut b, 30 * scale);
    (a, b)
}

fn packetization_pair(ipv4: bool, timestamps: bool, units: u64, iss: u32, current: u32) -> (Connection, Connection) {
    let mut c = settings(ipv4, Some(current));
    (c.timestamps, c.sack, c.recovery_algorithm, c.timebase.units_per_second) = (timestamps, false, RecoveryAlgorithm::Reno, units);
    let scale = units / 1_000_000;
    let (mut a, b) = open_pmtud_pair(ipv4, c, iss, scale);
    a.set_route_mtu(40 * scale, Some(1500)).unwrap();
    (a, b)
}

fn small_ipv6_pair(timestamps: bool, iss: u32) -> (Connection, Connection) {
    let mut c = settings(false, Some(660));
    let p = c.pmtud.as_mut().unwrap();
    (p.first_hop_mtu, p.initial_search_low) = (1520, Some(572));
    (c.send_ip_payload_limit, c.timestamps, c.sack, c.recovery_algorithm) = (1480, timestamps, false, RecoveryAlgorithm::Reno);
    open_pmtud_pair(false, c, iss, 1)
}

#[test]
fn route_mtu_validation_ipv6_option_bounds_and_decrease_repacketize() {
    for ipv4 in [true, false] {
        let (floor, max, route) = (settings(ipv4, None).packetization_mtu_floor(ipv4), if ipv4 { 65535 } else { 65575 }, if ipv4 { 640 } else { 1280 });
        for bad in [0, floor - 1, max + 1] {
            assert_eq!(settings(ipv4, Some(bad)).validate(ipv4), Err(Error::InvalidArgument));
        }
        let c = settings(ipv4, Some(route));
        let mut a = Connection::active(address_pair(ipv4), c.clone(), 10, 0).unwrap();
        let before = (a.path_mtu_info(), a.now, a.mss, a.rto_deadline, a.syn_pending);
        assert_eq!((a.path_mtu_info().unwrap().first_hop_mtu, a.path_mtu_info().unwrap().current_mtu), (1500, route));
        for bad in [0, floor - 1, max + 1] {
            assert!(a.set_route_mtu(1000, Some(bad)) == Err(Error::InvalidArgument) && (a.path_mtu_info(), a.now, a.mss, a.rto_deadline, a.syn_pending) == before);
        }
        for field in 0..2 {
            let mut bad = c.clone();
            if field == 0 { bad.pmtud.as_mut().unwrap().initial_mtu = Some(route + 1); } else { bad.pmtud.as_mut().unwrap().initial_search_high = Some(route + 1); }
            assert_eq!(bad.validate(ipv4), Err(Error::InvalidArgument));
        }
        a.set_route_mtu(1, None).unwrap();
        let info = a.path_mtu_info().unwrap();
        assert_eq!((info.current_mtu, info.search_high, info.route_mtu, a.set_route_mtu(0, Some(route))), (route, 1500, None, Err(Error::TimeWentBackwards)));
    }

    for (timestamps, sack) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut c = settings(false, None);
        (c.timestamps, c.sack) = (timestamps, sack);
        let floor = c.packetization_mtu_floor(false);
        for field in 0..4 {
            for val in [0, floor - 1] {
                let mut bad = c.clone();
                let p = bad.pmtud.as_mut().unwrap();
                match field { 0 => p.route_mtu = Some(val), 1 => p.initial_mtu = Some(val), 2 => p.initial_search_low = Some(val), _ => p.initial_search_high = Some(val) }
                assert_eq!(bad.validate(false), Err(Error::InvalidArgument));
            }
        }
        let p = c.pmtud.as_mut().unwrap();
        (p.route_mtu, p.initial_mtu, p.initial_search_low, p.initial_search_high) = (Some(floor), Some(floor), Some(floor), Some(floor));
        assert_eq!(c.validate(false), Ok(()));
        c.pmtud.as_mut().unwrap().first_hop_mtu = 1279;
        assert_eq!(c.validate(false), Err(Error::InvalidArgument));
    }

    let mut c = settings(true, None);
    c.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    c.advertised_mss = None;
    let (mut a, _) = pair(c, 10);
    a.write(&[7; 3000]).unwrap();
    let orig_raw = packet(&mut a, 40);
    let orig_seq = wire::parse(ip(a.tuple), &orig_raw).unwrap().header.sequence;
    let prog = (a.snd_una, a.snd_nxt, a.acknowledged, a.rto_deadline);
    a.set_route_mtu(50, Some(640)).unwrap();
    assert!((a.snd_una, a.snd_nxt, a.acknowledged, a.rto_deadline) == prog && a.retx_pending);
    a.set_route_mtu(60, None).unwrap();
    let repair_raw = packet(&mut a, 60);
    let repair = wire::parse(ip(a.tuple), &repair_raw).unwrap();
    assert_eq!((repair.header.sequence, repair.payload.len(), a.path_mtu_info().unwrap().current_mtu, a.receive_mss()), (orig_seq, 600, 640, 1460));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.1
//= type=test
//= reason=Same-path route-cap expansion only reopens upper search space; IPv4/IPv6 real queued-data probe and peer ACK prove that effective MTU and MSS do not rise on the administrative update. No route-provider/cache/new-path integration claim.
//# If the probe size is larger than the eff_pmtu, raise eff_pmtu
//# to the probe size.
fn route_cap_expansion_sends_real_probe_without_preack_mtu_or_window_growth() {
    for ipv4 in [true, false] {
        let route = if ipv4 { 640 } else { 1280 };
        let (mut a, mut b) = open_pmtud_pair(ipv4, settings(ipv4, Some(route)), 10, 1);
        let before = (a.mss, a.congestion.cwnd(), a.receive_mss(), a.rto_deadline);
        a.set_route_mtu(40, Some(1500)).unwrap();
        assert!((a.mss, a.congestion.cwnd(), a.receive_mss(), a.rto_deadline) == before && a.path_mtu_info().unwrap().current_mtu == route);
        a.write(&vec![7; if ipv4 { 4000 } else { 20_000 }]).unwrap();
        let probe_raw = packet(&mut a, 50);
        let probe = wire::parse(ip(a.tuple), &probe_raw).unwrap();
        assert_eq!((probe.payload.len(), a.path_mtu_info().unwrap().current_mtu), (if ipv4 { 986 } else { 1330 }, route));
        b.input(51, &probe).unwrap();
        deliver(&mut b, &mut a, 52);
        assert_eq!((a.path_mtu_info().unwrap().current_mtu, a.receive_mss(), a.retx_pending), (if ipv4 { 1026 } else { 1390 }, 600, false));
    }
}

#[test]
fn endpoint_route_updates_are_local_and_reject_reserved_stale_or_disabled() {
    let mut bytes = [0; 2048];
    for ipv4 in [true, false] {
        let (t, route) = (address_pair(ipv4), if ipv4 { 640 } else { 1280 });
        let mut e = make_endpoint(EndpointConfig { connection: settings(ipv4, Some(route)), ..Default::default() }, 1, 0);
        let one = e.connect(0, t.local, t.remote).unwrap();
        let mut local = t.local; local.set_port(local.port() + 1);
        let two = e.connect(0, local, t.remote).unwrap();
        let (other, budget) = (e.path_mtu_info(two).unwrap(), e.buffer_bytes());
        assert!(e.set_route_mtu(1000, one, Some(settings(ipv4, None).packetization_mtu_floor(ipv4) - 1)).is_err());
        crate::allocation_tests::fail_after(0, || e.set_route_mtu(1, one, None)).unwrap();
        assert_eq!((e.path_mtu_info(two).unwrap(), e.buffer_bytes(), e.path_mtu_info(one).unwrap().unwrap().route_mtu), (other, budget, None));
        local.set_port(local.port() + 1);
        let three = e.connect(2, local, t.remote).unwrap();
        assert_eq!(e.path_mtu_info(three).unwrap(), other);
    }

    // Reserved scalar, held GSO, stale handle, and disabled discovery rejection.
    let mut e = make_endpoint(EndpointConfig { connection: settings(true, Some(640)), ..Default::default() }, 1, 0);
    let id = e.connect(0, tuple().local, tuple().remote).unwrap();
    e.enable_output_reservations().unwrap();
    let (out, attempt) = e.poll_reserved_transmit(0, &mut bytes, 64).unwrap();
    let (attempt, n) = (attempt.unwrap(), out.packet.unwrap().len);
    let (orig, before) = (bytes[..n].to_vec(), (e.path_mtu_info(id).unwrap(), e.next_deadline(), e.buffer_bytes()));
    assert_eq!(e.set_route_mtu(1000, id, None), Err(EndpointError::OutputReserved));
    assert!((e.path_mtu_info(id).unwrap(), e.next_deadline(), e.buffer_bytes()) == before && bytes[..n] == orig[..]);
    assert!(e.accept_transmit(1, attempt).unwrap());
    e.set_route_mtu(2, id, None).unwrap();

    let mut c = settings(true, None);
    c.pmtud.as_mut().unwrap().initial_search_low = Some(1500);
    c.advertised_mss = None;
    let ec = EndpointConfig { connection: c, ..Default::default() };
    let (mut a, _, _, id, _) = establish_endpoints_on(ec.clone(), ec, tuple().local, tuple().remote, 0);
    a.enable_output_reservations_with_gso(1, GsoLimits { max_bytes: 5000, max_segments: 4 }).unwrap();
    a.write(id, &[7; 5000]).unwrap();
    let (_, tok) = a.poll_reserved_transmit_for(2, id, &mut bytes, 64).unwrap();
    let tok = tok.unwrap();
    let (seg, before) = (a.transmit_segmentation(tok).unwrap(), (a.path_mtu_info(id).unwrap(), a.send_progress(id).unwrap(), a.next_deadline()));
    assert_eq!(a.set_route_mtu(1000, id, Some(640)), Err(EndpointError::OutputReserved));
    assert!((a.transmit_segmentation(tok), (a.path_mtu_info(id).unwrap(), a.send_progress(id).unwrap(), a.next_deadline())) == (Some(seg), before));
    assert!(a.accept_transmit(3, tok).unwrap());
    while a.is_output_reserved(id) { let (_, t) = a.poll_reserved_transmit_for(3, id, &mut bytes, 64).unwrap(); assert!(a.accept_transmit(3, t.unwrap()).unwrap()); }
    a.set_route_mtu(4, id, Some(640)).unwrap();
    assert_eq!(a.path_mtu_info(id).unwrap().unwrap().current_mtu, 640);

    let mut e = make_endpoint(EndpointConfig { connection: settings(true, Some(640)), ..Default::default() }, 1, 0);
    let old = e.connect(0, tuple().local, tuple().remote).unwrap();
    e.abort(old).unwrap(); e.release(old).unwrap(); e.poll_transmit(0, &mut bytes, 64).unwrap();
    let new = e.connect(1, tuple().local, tuple().remote).unwrap();
    assert_eq!(e.set_route_mtu(1000, old, None), Err(EndpointError::InvalidHandle));
    e.set_route_mtu(2, new, None).unwrap();
    let mut a = Connection::active(tuple(), ConnectionConfig { pmtud: None, ..settings(true, None) }, 10, 0).unwrap();
    assert_eq!((a.set_route_mtu(1000, None), a.now, a.path_mtu_info()), (Err(Error::InvalidArgument), 0, None));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.1
//= type=test
//= reason=IPv4/IPv6 real route expansion keeps ordinary packets at current MSS while a larger explicit probe is pending. Timestamp options, wrapping sequence numbers, caller clock units and accepted reservations preserve limits; a real receiver ACK alone raises the effective PMTU. A too-small output buffer consumes no sequence or probe state.
//# If eff_pmtu is larger than search_low, it is explicitly permitted to send
//# non-probe packets larger than search_low.
fn upward_probe_keeps_current_mss_repairs_at_lower_bound_and_handles_below_estimate() {
    for ipv4 in [true, false] {
        let (current, hdr) = (if ipv4 { 640 } else { 1320 }, if ipv4 { 20 } else { 40 });
        for (ts, units, res, iss) in [(false, 1_000_000, false, 10), (true, 1_000_000_000, true, u32::MAX - 1500)] {
            let scale = units / 1_000_000;
            let (mut a, mut b) = packetization_pair(ipv4, ts, units, iss, current);
            let mss = a.mss;
            a.write(&[7; 20_000]).unwrap();
            let probe = packetization_output(&mut a, 50 * scale, res);
            let p = a.pmtud.as_ref().unwrap().probe.unwrap();
            assert!(p.size > current && probe.len() as u32 + hdr == p.size);
            let state = (a.snd_nxt, a.rto_deadline, a.path_mtu_info());
            assert!(a.transmit_selected(51 * scale, &mut [0; 19], res) == Err(Error::OutputTooSmall) && (a.snd_nxt, a.rto_deadline, a.path_mtu_info()) == state);
            let tail_raw = packetization_output(&mut a, 52 * scale, res);
            let tail = wire::parse(ip(a.tuple), &tail_raw).unwrap();
            assert_eq!((tail.header.sequence, tail.payload.len(), a.mss, a.path_mtu_info().unwrap().current_mtu), (p.end.0, mss, mss, current));
            b.input(53 * scale, &wire::parse(ip(a.tuple), &probe).unwrap()).unwrap();
            deliver(&mut b, &mut a, 54 * scale);
            assert!(a.path_mtu_info().unwrap().current_mtu == p.size && a.mss > mss && !a.retx_pending);
        }

        // Lost upward probe repairs at search_low; below-estimate probe keeps surrounding packets at search_low.
        for (ts, res) in [(false, false), (true, true)] {
            let (mut a, mut b) = packetization_pair(ipv4, ts, 1_000_000, u32::MAX - 1500, current);
            a.write(&[7; 20_000]).unwrap();
            packetization_output(&mut a, 50, res);
            let (p, low, mss) = (a.pmtud.as_ref().unwrap().probe.unwrap(), a.path_mtu_info().unwrap().search_low, a.mss);
            let trailing: Vec<_> = (0..4).map(|n| packetization_output(&mut a, 51 + n, res)).collect();
            for (n, tail) in trailing.iter().enumerate() {
                let seg = wire::parse(ip(a.tuple), tail).unwrap();
                assert_eq!(seg.payload.len(), mss);
                b.input(60 + n as u64, &seg).unwrap(); deliver(&mut b, &mut a, 60 + n as u64);
            }
            assert!(a.retx_pending && a.consecutive_timeouts == 0 && a.pmtud.as_ref().unwrap().probe.is_some());
            let (next, repair) = (a.snd_nxt, packetization_output(&mut a, 70, res));
            let seg = wire::parse(ip(a.tuple), &repair).unwrap();
            assert_eq!((seg.header.sequence, repair.len() as u32 + hdr, a.snd_nxt, a.mss), (p.start.0, low, next, mss));

            let (mut a, _) = packetization_pair(ipv4, ts, 1_000_000, 10, 1500);
            a.write(&[7; 20_000]).unwrap();
            packetization_output(&mut a, 50, false);
            let (p, before) = (a.pmtud.as_ref().unwrap().probe.unwrap(), a.path_mtu_info().unwrap());
            assert!(p.size < before.current_mtu && packetization_output(&mut a, 51, false).len() as u32 + hdr == before.search_low && a.path_mtu_info().unwrap() == before);
        }
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
//= type=test
//# There SHOULD be per-protocol and per-route configuration options to override initial values for eff_pmtu and other PLPMTUD state variables.
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.6.1
//= type=test
//# If the probe size is larger than the eff_pmtu, raise eff_pmtu to the probe size.
fn ipv6_small_packetization_promotes_on_ack_and_repairs_within_safe_bound() {
    for (ts, res, iss) in [(false, false, 10), (true, true, u32::MAX - 500)] {
        let (mut a, mut b) = small_ipv6_pair(ts, iss);
        let before = (a.mss, a.congestion.cwnd(), a.receive_mss(), a.snd_una, a.snd_nxt);
        a.set_route_mtu(40, Some(1520)).unwrap();
        assert!((a.mss, a.congestion.cwnd(), a.receive_mss(), a.snd_una, a.snd_nxt) == before && a.path_mtu_info().unwrap().current_mtu == 660);
        a.write(&[7; 20_000]).unwrap();
        let bytes = packetization_output(&mut a, 50, res);
        let seg = wire::parse(ip(a.tuple), &bytes).unwrap();
        assert_eq!((bytes.len() + 40, seg.payload.len()), (1046, if ts { 974 } else { 986 }));
        let snap = a.path_mtu_info();
        for invalid in [660, 1045, 1279] { assert!(!a.pmtu_feedback(51, seg.header.sequence, 1046, 40, invalid).unwrap() && a.path_mtu_info() == snap); }
        b.input(52, &seg).unwrap(); deliver(&mut b, &mut a, 53);
        let info = a.path_mtu_info().unwrap();
        assert!(info.current_mtu == 1046 && info.search_low == 1046 && a.receive_mss() == 600 && a.mss > before.0);

        let (mut a, mut b) = small_ipv6_pair(ts, u32::MAX - 500);
        a.set_route_mtu(40, Some(1520)).unwrap(); a.write(&[7; 20_000]).unwrap();
        packetization_output(&mut a, 50, res);
        let (probe, low, next, d) = (a.pmtud.as_ref().unwrap().probe.unwrap(), a.path_mtu_info().unwrap().search_low, a.snd_nxt, a.rto_deadline.unwrap());
        a.timeout(d).unwrap();
        let repair = packetization_output(&mut a, d, res);
        let seg = wire::parse(ip(a.tuple), &repair).unwrap();
        assert!(seg.header.sequence == probe.start.0 && repair.len() as u32 + 40 <= low && a.snd_nxt == next);
        b.input(d + 1, &seg).unwrap(); deliver(&mut b, &mut a, d + 2);
        let mut out = [0; 2048];
        assert!(b.read(&mut out).unwrap() == seg.payload.len() && out[..seg.payload.len()].iter().all(|&v| v == 7));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-7.7
//= type=test
//# Even lower lower bounds MAY be permitted to support limited operation over links with MTUs that are smaller than permitted by the IP specifications.
fn ipv6_consecutive_timeouts_never_increase_small_packets_or_exceed_route() {
    for expand in [false, true] {
        let (mut a, _) = small_ipv6_pair(false, 10);
        if expand { a.set_route_mtu(40, Some(1520)).unwrap(); }
        a.write(&[7; 1000]).unwrap(); packet(&mut a, 50);
        let mut prev = 660;
        for _ in 0..6 {
            let d = a.rto_deadline.unwrap(); a.timeout(d).unwrap();
            let repair = packet(&mut a, d);
            let cur = a.path_mtu_info().unwrap().current_mtu;
            assert!(cur <= prev && cur <= a.path_mtu_info().unwrap().route_mtu.unwrap() && repair.len() as u32 + 40 <= cur);
            prev = cur;
        }
        assert_eq!((prev, a.set_first_hop_mtu(a.now + 1, 1279)), (572, Err(Error::InvalidArgument)));
    }
}
