use super::*;
use crate::{KeepaliveConfig, SearchAging, TimerWheel};

#[test]
fn wheel_presets_creation_and_runtime_timer_bounds() {
    const SHORT: TimerWheel = TimerWheel::Custom { tick_ns: 1_000, slots: 64, levels: 9 };
    assert_eq!(EndpointConfig::default().timer_wheel, TimerWheel::Internet);
    for wheel in [TimerWheel::Datacenter, TimerWheel::Internet] {
        for units in [1_000_000, 1_000_000_000] {
            let cfg = cfg_with(|c| { c.timer_wheel = wheel; c.connection.timebase.units_per_second = units; c.connection.user_timeout_us = i32::MAX as u64 * 1_000; c.connection.keepalive = Some(KeepaliveConfig { idle_us: 32_767_000_000, ..KeepaliveConfig::default() }); });
            assert!(Endpoint::new(cfg, [1; 32], 0, test_policy).is_ok(), "{wheel:?}");
        }
    }
    let refused = |f: &dyn Fn(&mut EndpointConfig)| Endpoint::new(cfg_with(|c| { c.timer_wheel = SHORT; f(c); }), [1; 32], 0, test_policy).err();
    let inv_err: EndpointError = Error::InvalidArgument.into();
    assert_eq!(refused(&|_| {}), None);
    for f in [&(|c: &mut EndpointConfig| c.connection.user_timeout_us = 1_100_000_000) as &dyn Fn(&mut EndpointConfig), &|c| c.connection.time_wait_us = 1_100_000_000, &|c| c.connection.keepalive = Some(KeepaliveConfig::default())] {
        assert_eq!(refused(f), Some(inv_err));
    }
    for (slots, levels) in [(64, 6), (64, 7), (48, 9)] {
        assert_eq!(refused(&|c| c.timer_wheel = TimerWheel::Custom { tick_ns: 1_000, slots, levels }), Some(inv_err));
    }

    let cfg = cfg_with(|c| { c.timer_wheel = SHORT; c.connection.pmtud = Some(crate::PmtudConfig::new(1500)); });
    let reach = cfg.timer_wheel_geometry().unwrap().coverage; assert_eq!(reach, 63 << 24);
    let (reach_s, inv) = (reach / 1_000_000, Err(inv_err));
    let (mut a, mut b, l, id) = pair_cfg(cfg);
    assert_eq!((a.validate_search_aging(0, id, SearchAging::Seconds(reach_s + 1)), a.set_search_aging(0, id, SearchAging::Seconds(reach_s + 1)), a.validate_search_aging(0, id, SearchAging::Seconds(reach_s)), a.set_search_aging(0, id, SearchAging::Seconds(reach_s)), a.set_search_aging(0, id, SearchAging::Infinity)), (inv, inv, Ok(()), Ok(()), Ok(())));
    pump(&mut a, &mut b, 0);
    assert_eq!((a.timer_wheel().coverage, a.set_user_timeout(id, reach + 1), a.set_user_timeout(id, reach), a.set_application_timeout(id, Some(reach + 1)), a.application_timeout(id), a.set_application_timeout(id, Some(reach))), (reach, inv, Ok(()), inv, Ok(None), Ok(())));
    assert_eq!((a.set_keepalive(id, Some(KeepaliveConfig { idle_us: reach + 1, ..KeepaliveConfig::default() })), a.set_keepalive(id, Some(KeepaliveConfig { idle_us: reach, interval_us: reach + 1, ..KeepaliveConfig::default() })), b.set_listener_application_timeout(l, Some(reach + 1)), b.set_listener_application_timeout(l, Some(reach))), (inv, inv, inv, Ok(())));
}
