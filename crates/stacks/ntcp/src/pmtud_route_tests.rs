use super::*;

fn state() -> Pmtud {
    Pmtud::new(PmtudConfig::new(1500), 1500, true, 600_000_000).unwrap()
}

#[test]
fn route_ceiling_preserves_ptb_failed_probe_timeout_deferred_and_ipv6_holds() {
    for rejected_mtu in [600, 1280] {
        let mut p = state();
        p.sent(Seq(1), Seq(1461), 1500, 20, false);
        assert!(p.feedback(10, Seq(1), 1500, 20, rejected_mtu));
        let hold = p.deadline;
        p.set_route_mtu(Some(500));
        assert_eq!(p.info.search_high, 500);
        p.set_route_mtu(Some(rejected_mtu));
        p.set_route_mtu(None);
        assert_eq!((p.info.search_high, p.info.current_mtu, p.deadline, p.target()), (rejected_mtu, 500, hold, None));
        p.set_route_mtu(None);
        assert_eq!(p.deadline, hold);
        p.tick(hold.unwrap() - 1);
        assert_eq!(p.target(), None);
        p.tick(hold.unwrap());
        assert!(p.info.search_high == 1500 && p.target().unwrap() <= 1500 && p.info.current_mtu == 500);
    }
    // Failed probe limit survives route clip & cooldown.
    let mut p = state();
    p.info.current_mtu = 1024;
    p.start_probe(Seq(0), 1200, 3000, 1240);
    p.sent(Seq(0), Seq(1200), 1240, 20, false);
    p.sent(Seq(0), Seq(1200), 1024, 20, true);
    p.ack(Seq(4200), 100, 1000, 1000);
    let hold = p.deadline;
    p.set_route_mtu(Some(700));
    p.set_route_mtu(None);
    assert_eq!((p.info.search_high, p.deadline, p.target()), (1239, hold, None));
    p.tick(hold.unwrap());
    p.set_route_mtu(Some(1239));
    p.set_route_mtu(Some(1500));
    assert!(p.info.search_high == 1239 && p.target().unwrap() <= 1239 && p.info.current_mtu == 700);
    // Timeout and deferred PTB holds survive route clip.
    let mut p = state();
    p.start_probe(Seq(0), 1200, 3000, 1240);
    p.sent(Seq(0), Seq(1200), 1240, 20, false);
    p.timeout(100, Seq(0), 1, 1000);
    p.set_route_mtu(Some(700));
    p.set_route_mtu(None);
    assert_eq!((p.deadline, p.target()), (Some(5100), None));

    let mut p = state();
    p.sent(Seq(0), Seq(1460), 1500, 20, false);
    p.ack(Seq(1460), 10, 1000, 1000);
    p.sent(Seq(1460), Seq(2920), 1500, 20, false);
    assert!(p.feedback(20, Seq(1460), 1500, 20, 1200));
    let (pending, hold) = (p.pending, p.deadline);
    p.set_route_mtu(Some(700));
    p.set_route_mtu(None);
    assert_eq!((p.pending, p.deadline), (pending, hold));
    p.timeout(30, Seq(1460), 1, 1000);
    assert_eq!((p.info.search_high, p.info.current_mtu, p.target()), (1200, 700, None));
    // IPv6 PTB hold and family floor.
    let mut p = Pmtud::new(PmtudConfig::new(1500), 1500, false, 600_000_000).unwrap();
    p.sent(Seq(1), Seq(1441), 1500, 40, false);
    assert!(p.feedback(10, Seq(1), 1500, 40, 1400));
    let dl = p.deadline.unwrap();
    p.set_route_mtu(Some(1280));
    p.set_route_mtu(None);
    assert_eq!((p.info.current_mtu, p.info.search_high, p.deadline), (1280, 1400, Some(dl)));
    p.tick(dl - 1);
    assert_eq!(p.target(), None);
    p.tick(dl);
    assert_eq!((p.info.current_mtu, p.info.search_high, p.target()), (1280, 1500, Some(1390)));
}

#[test]
fn route_probes_ceilings_unclipping_and_verification_isolation() {
    for start in [Seq(1), Seq(u32::MAX - 499)] {
        let mut p = state();
        p.info.current_mtu = 1024;
        p.start_probe(start, 1200, 3000, 1240);
        let end = start.wrapping_add(1200);
        p.sent(start, end, 1240, 20, false);
        p.set_route_mtu(Some(700));
        assert!(p.probe.is_none() && p.repair_limit(start, 1460) == 1200);
        p.set_route_mtu(None);
        assert_eq!(p.target(), None);
        p.ack(end, 10, 1000, 1000);
        assert!(p.info.current_mtu == 700 && p.info.search_low == 700 && p.repair_range.is_none() && p.target().is_some());
    }
    // Route increase keeps in-flight probe valid.
    let mut c = PmtudConfig::new(1500);
    (c.route_mtu, c.initial_mtu) = (Some(1300), Some(1100));
    let mut p = Pmtud::new(c, 1500, true, 600_000_000).unwrap();
    p.start_probe(Seq(1), 1160, 3000, 1200);
    p.sent(Seq(1), Seq(1161), 1200, 20, false);
    p.set_route_mtu(None);
    assert!(p.probe.is_some() && p.info.current_mtu == 1100);
    p.ack(Seq(1161), 10, 1000, 1000);
    assert_eq!(p.info.current_mtu, 1200);
    // Route ceiling never overrides creation/interface ceilings; unclipping restores work.
    let mut c = PmtudConfig::new(1500);
    c.initial_search_high = Some(1400);
    let mut p = Pmtud::new(c, 1500, true, 600_000_000).unwrap();
    p.set_route_mtu(Some(700));
    p.set_route_mtu(Some(9000));
    assert_eq!((p.info.search_high, p.info.first_hop_mtu, p.info.current_mtu), (1400, 1500, 700));
    p.link(1300, 1300, 1);
    p.set_route_mtu(None);
    assert_eq!((p.info.search_high, p.info.current_mtu), (1300, 700));

    let mut c = PmtudConfig::new(1500);
    c.route_mtu = Some(640);
    let mut p = Pmtud::new(c, 1500, true, 600_000_000).unwrap();
    p.ack(Seq(0), 10, 1000, 1000);
    assert!(p.periodic_deadline.is_some());
    p.set_route_mtu(None);
    assert!(p.info.current_mtu == 640 && p.info.search_high == 1500 && p.periodic_deadline.is_none() && p.target().unwrap() > 640);

    // Route or local link decrease drops verification without fabricating a network limit.
    let mut p = state();
    p.info.current_mtu = 1024;
    p.start_probe(Seq(0), 1200, 3000, 1240);
    p.sent(Seq(0), Seq(1200), 1240, 20, false);
    p.ack(Seq(1200), 10, 1000, 1000);
    assert!(p.verification.is_some());
    p.set_route_mtu(Some(1100));
    assert!(p.verification.is_none() && p.discovered_high.is_none());
    p.set_route_mtu(None);
    assert_eq!((p.info.current_mtu, p.info.search_high), (1100, 1500));

    let mut p = state();
    p.info.current_mtu = 1024;
    p.start_probe(Seq(0), 1200, 3000, 1240);
    p.sent(Seq(0), Seq(1200), 1240, 20, false);
    p.ack(Seq(1200), 10, 1000, 1000);
    for n in 1..=3 {
        let s = Seq(n * 1200);
        p.sent(s, s.wrapping_add(1200), 1240, 20, false);
        p.sent(s, s.wrapping_add(1200), 1240, 20, true);
    }
    p.link(640, 640, 20);
    assert!(p.verification.is_none());
    p.ack(Seq(4800), 3000, 1000, 1000);
    assert!(p.info.current_mtu == 640 && p.discovered_high.is_none());
    p.link(1500, 1500, 3001);
    p.set_route_mtu(Some(640));
    p.set_route_mtu(None);
    assert_eq!((p.info.search_high, p.info.current_mtu), (1500, 640));
}
