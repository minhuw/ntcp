use super::*;
use crate::{KeepaliveConfig, SearchAging, TimerWheel};

const SHORT: TimerWheel = TimerWheel::Custom {
    tick_ns: 1_000,
    slots: 64,
    levels: 9,
};

#[test]
fn presets_and_wheel_creation_limits() {
    assert_eq!(EndpointConfig::default().timer_wheel, TimerWheel::Internet);
    for wheel in [TimerWheel::Datacenter, TimerWheel::Internet] {
        for units in [1_000_000, 1_000_000_000] {
            let mut cfg = config();
            cfg.timer_wheel = wheel;
            cfg.connection.timebase.units_per_second = units;
            cfg.connection.user_timeout_us = i32::MAX as u64 * 1_000;
            cfg.connection.keepalive = Some(KeepaliveConfig {
                idle_us: 32_767_000_000,
                ..KeepaliveConfig::default()
            });
            assert!(Endpoint::new(cfg, [1; 32], 0, test_policy).is_ok(), "{wheel:?}");
        }
    }

    let refused = |change: &dyn Fn(&mut EndpointConfig)| {
        let mut cfg = config();
        cfg.timer_wheel = SHORT;
        change(&mut cfg);
        Endpoint::new(cfg, [1; 32], 0, test_policy).err()
    };
    let invalid = Some(EndpointError::Connection(Error::InvalidArgument));
    assert_eq!(refused(&|_| {}), None);
    assert_eq!(refused(&|c| c.connection.user_timeout_us = 1_100_000_000), invalid);
    assert_eq!(refused(&|c| c.connection.time_wait_us = 1_100_000_000), invalid);
    assert_eq!(refused(&|c| c.connection.keepalive = Some(KeepaliveConfig::default())), invalid);
    for (slots, levels) in [(64, 6), (64, 7), (48, 9)] {
        assert_eq!(
            refused(&|c| c.timer_wheel = TimerWheel::Custom { tick_ns: 1_000, slots, levels }),
            invalid
        );
    }
}

#[test]
fn runtime_timers_and_search_aging_beyond_wheel_are_refused() {
    let mut cfg = config();
    cfg.timer_wheel = SHORT;
    cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
    let reach = cfg.timer_wheel_geometry().unwrap().coverage;
    assert_eq!(reach, 63 << 24);
    let reach_s = reach / 1_000_000;
    let (local, remote) = addresses();
    let mut a = Endpoint::new(cfg.clone(), [1; 32], 0, test_policy).unwrap();
    let mut b = Endpoint::new(cfg, [2; 32], 0, test_policy).unwrap();
    let listener = b.listen(remote, 4).unwrap();
    let id = a.connect(0, local, remote).unwrap();
    let invalid = Err(EndpointError::Connection(Error::InvalidArgument));

    // PLPMTUD search aging validation and setter.
    assert_eq!(a.validate_search_aging(0, id, SearchAging::Seconds(reach_s + 1)), invalid);
    assert_eq!(a.set_search_aging(0, id, SearchAging::Seconds(reach_s + 1)), invalid);
    assert_eq!(a.validate_search_aging(0, id, SearchAging::Seconds(reach_s)), Ok(()));
    assert_eq!(a.set_search_aging(0, id, SearchAging::Seconds(reach_s)), Ok(()));
    assert_eq!(a.set_search_aging(0, id, SearchAging::Infinity), Ok(()));

    pump(&mut a, &mut b, 0);
    assert_eq!(a.timer_wheel().coverage, reach);
    assert_eq!(a.set_user_timeout(id, reach + 1), invalid);
    assert_eq!(a.set_user_timeout(id, reach), Ok(()));
    assert_eq!(a.set_application_timeout(id, Some(reach + 1)), invalid);
    assert_eq!(a.application_timeout(id), Ok(None));
    assert_eq!(a.set_application_timeout(id, Some(reach)), Ok(()));
    assert_eq!(
        a.set_keepalive(id, Some(KeepaliveConfig { idle_us: reach + 1, ..KeepaliveConfig::default() })),
        invalid
    );
    assert_eq!(
        a.set_keepalive(
            id,
            Some(KeepaliveConfig { idle_us: reach, interval_us: reach + 1, ..KeepaliveConfig::default() })
        ),
        invalid
    );
    assert_eq!(b.set_listener_application_timeout(listener, Some(reach + 1)), invalid);
    assert_eq!(b.set_listener_application_timeout(listener, Some(reach)), Ok(()));
}
