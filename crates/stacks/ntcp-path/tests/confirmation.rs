mod common;
use common::{clean, setup_ctx};
use ntcp_path::*;

#[test]
fn positive_confirmation_acceptance_rejection_and_hold_restart() {
    for ipv6 in [false, true] {
        let (mut s, link, rt, r) = setup_ctx(700, 4, 4, ipv6, 9000);
        let (a, _) = s.acquire(r).unwrap();
        let (b, _) = s.acquire(r).unwrap();
        let (iso, _) = s.acquire(PathRequest { dscp: Dscp::new(46).unwrap(), ..r }).unwrap();
        for c in [a, b, iso] { clean(&mut s, c); }
        let path = s.snapshot(a).unwrap().path();
        let iso_path = s.snapshot(iso).unwrap().path();
        assert_eq!(s.confirm_delivery(path, 9000, 0, 0, 0), Ok(DeliveryConfirmation::NotLarger));
        assert_eq!(s.trusted_decrease_with_hold(path, 1400, 600), Ok(EstimateChange::Decreased));
        for c in [a, b, iso] { clean(&mut s, c); }
        let neg = s.path_snapshot(path).unwrap().negative_revision();
        let rev0 = s.revision();
        let floor = if ipv6 { 1280 } else { 68 };
        for (len, rev, sel, now, exp) in [
            (4000, neg - 1, 600, 700, Ok(DeliveryConfirmation::StaleNegativeRevision)),
            (4000, neg + 1, 600, 700, Ok(DeliveryConfirmation::StaleNegativeRevision)),
            (4000, neg, 599, 700, Ok(DeliveryConfirmation::Held)),
            (4000, neg, 600, 599, Ok(DeliveryConfirmation::Held)),
            (9001, neg, 600, 700, Ok(DeliveryConfirmation::ExceedsFirstHop)),
            (1400, neg, 600, 700, Ok(DeliveryConfirmation::NotLarger)),
            (floor - 1, neg, 600, 700, Err(Error::InvalidArgument)),
        ] {
            assert_eq!(s.confirm_delivery(path, len, rev, sel, now), exp);
        }
        assert_eq!((s.confirm_delivery(iso_path, 4000, 0, 600, 700), s.revision()), (Ok(DeliveryConfirmation::NotLarger), rev0));

        assert_eq!(s.confirm_delivery(path, 4000, neg, 600, 600), Ok(DeliveryConfirmation::Raised));
        let raised = s.path_snapshot(path).unwrap();
        assert_eq!((raised.learned_mtu(), raised.negative_revision(), raised.retry_not_before()), (Some(4000), neg, 600));
        assert_eq!((s.is_dirty(a), s.is_dirty(b), s.is_dirty(iso)), (Ok(true), Ok(true), Ok(false)));
        for c in [a, b, iso] { clean(&mut s, c); }

        // Fresh non-decreasing report restarts hold and blocks earlier-selected probes.
        assert_eq!(s.trusted_decrease_with_hold(path, 5000, 1700), Ok(EstimateChange::Unchanged));
        assert_eq!((s.path_snapshot(path).unwrap().retry_not_before(), s.is_dirty(a), s.is_dirty(iso)), (1700, Ok(true), Ok(false)));
        for c in [a, b] { clean(&mut s, c); }
        for now in [1100, 1700, 5000] {
            assert_eq!(s.confirm_delivery(path, 6000, neg, 1000, now), Ok(DeliveryConfirmation::Held));
        }
        let rev1 = s.revision();
        for dl in [0, 1000, 1700] {
            assert_eq!(s.trusted_decrease_with_hold(path, 4000, dl), Ok(EstimateChange::Unchanged));
        }
        assert_eq!(s.revision(), rev1);
        assert_eq!(s.confirm_delivery(path, 9000, neg, 1700, 1800), Ok(DeliveryConfirmation::Raised));
        s.set_link_mtu(link, 9200).unwrap();
        assert_eq!(s.path_snapshot(path).unwrap().ip_packet_budget(), Ok(9000));
        let def = s.route(rt).unwrap();
        s.replace_route(rt, Route { metric: 50, ..def }).unwrap();
        assert_eq!(s.confirm_delivery(path, 9100, neg, 1700, 1800), Err(Error::Invalidated));
        assert_eq!(s.rebind(a, r).unwrap().1.learned_mtu(), None);
    }
}
