use super::*;
use libc::{
    STA_CLOCKERR, STA_DEL, STA_INS, STA_NANO, STA_PLL, STA_PPSERROR, STA_PPSFREQ, STA_PPSJITTER,
    STA_PPSSIGNAL, STA_PPSTIME, STA_PPSWANDER, STA_UNSYNC, TIME_DEL, TIME_ERROR, TIME_INS,
    TIME_OK, TIME_OOP, TIME_WAIT,
};
use std::time::{Duration, Instant};

const NS: i128 = 1_000_000_000;
const DAY: i64 = 86_400;
const NOON_ISH: i64 = 19_700 * DAY + 45_296;
const READ_DELAY_NS: i128 = 1_000;
const STANDARD: Option<u32> = Some(45_296_789);

fn ts(ns: i128) -> Timespec {
    Timespec {
        seconds: ns.div_euclid(NS) as i64,
        nanoseconds: ns.rem_euclid(NS) as i64,
    }
}

#[derive(Clone, Copy)]
struct Recorded {
    kernel: Result<KernelTime, i32>,
    boot_ns: i128,
    sleep_ns: i128,
    width_ns: i128,
    lag_ns: i128,
}

impl Recorded {
    fn healthy() -> Self {
        Self {
            kernel: Ok(KernelTime {
                state: TIME_OK,
                status: STA_PLL | STA_NANO,
                maxerror: 250_000,
                seconds: NOON_ISH,
                fraction: 789_123_456,
            }),
            boot_ns: 5_000 * NS,
            sleep_ns: 0,
            width_ns: 40_000,
            lag_ns: 20_000,
        }
    }

    fn kernel(mut self, edit: impl FnOnce(&mut KernelTime)) -> Self {
        let mut kernel = self.kernel.unwrap();
        edit(&mut kernel);
        self.kernel = Ok(kernel);
        self
    }

    fn later(mut self, seconds: i64) -> Self {
        self.boot_ns += i128::from(seconds) * NS;
        self.kernel(|k| {
            k.seconds += seconds;
            k.maxerror += 500 * seconds;
        })
    }

    fn facts(self) -> Facts {
        let returned = self
            .kernel
            .ok()
            .and_then(|k| returned_nanos(&k))
            .unwrap_or(i128::from(NOON_ISH) * NS);
        Facts {
            boottime_before: Ok(ts(self.boot_ns)),
            monotonic_before: Ok(ts(self.boot_ns - self.sleep_ns + READ_DELAY_NS)),
            adjtimex: self.kernel,
            realtime_after: Ok(ts(returned + self.lag_ns)),
            boottime_after: Ok(ts(self.boot_ns + self.width_ns)),
        }
    }
}

fn first(recorded: Recorded) -> Option<u32> {
    Continuity::default().classify(&recorded.facts())
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn clock_states() {
    let healthy = Recorded::healthy();
    assert_eq!(first(healthy), STANDARD);
    for (state, bits) in [(TIME_INS, STA_INS), (TIME_DEL, STA_DEL), (TIME_WAIT, 0)] {
        assert_eq!(
            first(healthy.kernel(|k| {
                k.state = state;
                k.status |= bits;
            })),
            STANDARD,
            "state {state}"
        );
    }
    for state in [TIME_OOP, TIME_ERROR, 6, -2] {
        assert_eq!(first(healthy.kernel(|k| k.state = state)), None);
    }
}

#[test]
fn kernel_error_predicates_on_the_status_bits() {
    let faults = [
        STA_UNSYNC,
        STA_CLOCKERR,
        STA_PPSFREQ,
        STA_PPSTIME,
        STA_PPSFREQ | STA_PPSTIME,
        STA_PPSTIME | STA_PPSJITTER | STA_PPSSIGNAL,
        STA_PPSFREQ | STA_PPSWANDER | STA_PPSSIGNAL,
        STA_PPSFREQ | STA_PPSERROR | STA_PPSSIGNAL,
    ];
    let states = [
        (TIME_OK, 0),
        (TIME_ERROR, 0),
        (TIME_WAIT, 0),
        (TIME_INS, STA_INS),
        (TIME_DEL, STA_DEL),
        (TIME_OOP, STA_INS),
    ];
    for fault in faults {
        for (state, leap) in states {
            let status = STA_PLL | STA_NANO | leap | fault;
            let sample = Recorded::healthy().kernel(|k| {
                k.state = state;
                k.status = status;
            });
            assert_eq!(first(sample), None);
        }
    }
    for healthy in [
        STA_PPSFREQ | STA_PPSTIME | STA_PPSSIGNAL,
        STA_PPSFREQ | STA_PPSJITTER | STA_PPSSIGNAL,
        STA_PPSTIME | STA_PPSWANDER | STA_PPSERROR | STA_PPSSIGNAL,
        STA_PPSJITTER | STA_PPSWANDER | STA_PPSERROR,
    ] {
        let sample = Recorded::healthy().kernel(|k| k.status |= healthy);
        assert_eq!(first(sample), STANDARD, "status {healthy:#x}");
    }
}

#[test]
fn maximum_error_limit() {
    for maxerror in [0, 16_000_000] {
        assert_eq!(
            first(Recorded::healthy().kernel(|k| k.maxerror = maxerror)),
            STANDARD
        );
    }
    for maxerror in [16_000_001, -1, 20_000_000] {
        assert_eq!(
            first(Recorded::healthy().kernel(|k| k.maxerror = maxerror)),
            None
        );
    }
}

#[test]
fn failed_calls_and_reads() {
    let mut denied = Recorded::healthy();
    denied.kernel = Err(libc::EPERM);
    assert_eq!(first(denied), None);

    let reads: [fn(&mut Facts) -> &mut Result<Timespec, i32>; 4] = [
        |f| &mut f.boottime_before,
        |f| &mut f.monotonic_before,
        |f| &mut f.realtime_after,
        |f| &mut f.boottime_after,
    ];
    for field in reads {
        let mut facts = Recorded::healthy().facts();
        *field(&mut facts) = Err(libc::EINVAL);
        assert_eq!(Continuity::default().classify(&facts), None);
    }
}

#[test]
fn nanosecond_and_microsecond_decoding() {
    let nano = Recorded::healthy();
    let micro = nano.kernel(|k| {
        k.status &= !STA_NANO;
        k.fraction = 789_123;
    });
    assert_eq!(first(micro), STANDARD);
    for (sample, allowance) in [(nano, 0), (micro, 999)] {
        let mut fits = sample;
        fits.lag_ns = fits.width_ns + allowance;
        assert_eq!(first(fits), STANDARD);
        let mut beyond = sample;
        beyond.lag_ns = beyond.width_ns + allowance + 1;
        assert_eq!(first(beyond), None);
    }
    for (status, fraction) in [
        (STA_PLL | STA_NANO, 1_000_000_000),
        (STA_PLL, 1_000_000),
        (STA_PLL, -1),
    ] {
        let sample = nano.kernel(|k| {
            k.status = status;
            k.fraction = fraction;
        });
        assert_eq!(first(sample), None);
    }
}

#[test]
fn day_rollover() {
    let last = Recorded::healthy().kernel(|k| {
        k.seconds = 19_700 * DAY + DAY - 1;
        k.fraction = 999_999_999;
    });
    assert_eq!(first(last), Some(86_399_999));
    let last_micro = last.kernel(|k| {
        k.status &= !STA_NANO;
        k.fraction = 999_999;
    });
    assert_eq!(first(last_micro), Some(86_399_999));
    let next = last.kernel(|k| {
        k.seconds += 1;
        k.fraction = 0;
    });
    assert_eq!(first(next), Some(0));
}

#[test]
fn step_and_bracket_width() {
    for lag_ns in [2 * NS, -NS, -1] {
        let mut stepped = Recorded::healthy();
        stepped.lag_ns = lag_ns;
        assert_eq!(first(stepped), None);
    }
    let mut exact = Recorded::healthy();
    exact.width_ns = 64_000_000;
    assert_eq!(first(exact), STANDARD);
    for width_ns in [64_000_001, -1] {
        let mut delayed = Recorded::healthy();
        delayed.width_ns = width_ns;
        delayed.lag_ns = 0;
        assert_eq!(first(delayed), None);
    }
}

#[test]
fn suspend_waits_for_a_later_daemon_write() {
    let mut clock = Continuity::default();
    let awake = Recorded::healthy();
    assert_eq!(clock.classify(&awake.facts()), STANDARD);
    let mut resumed = awake.kernel(|k| k.seconds += 3_600);
    resumed.boot_ns += 3_600 * NS;
    resumed.sleep_ns = 3_590 * NS;
    assert_eq!(clock.classify(&resumed.facts()), None);
    let grown = resumed.later(1);
    assert_eq!(clock.classify(&grown.facts()), None);
    let decreased = grown.later(1).kernel(|k| k.maxerror = 40_000);
    assert_eq!(
        clock.classify(&decreased.facts()),
        Some(45_296_789 + 3_602_000)
    );
    assert_eq!(
        clock.classify(&decreased.later(1).facts()),
        Some(45_296_789 + 3_603_000)
    );
}

#[test]
fn suspend_decrease_needs_a_later_sample() {
    let mut clock = Continuity::default();
    let awake = Recorded::healthy();
    assert_eq!(clock.classify(&awake.facts()), STANDARD);
    let mut resumed = awake.later(60).kernel(|k| k.maxerror = 10_000);
    resumed.sleep_ns = 50 * NS;
    assert_eq!(clock.classify(&resumed.facts()), None);
    let unsynced = resumed.later(1).kernel(|k| {
        k.maxerror = 5_000;
        k.status |= STA_UNSYNC;
    });
    assert_eq!(clock.classify(&unsynced.facts()), None);
    let healthy = unsynced.later(1).kernel(|k| k.status &= !STA_UNSYNC);
    assert_eq!(clock.classify(&healthy.facts()), Some(45_296_789 + 62_000));
}

#[test]
fn clamp_from_above_the_limit_is_no_write() {
    let mut clock = Continuity::default();
    let mut resumed = Recorded::healthy().kernel(|k| k.maxerror = 16_400_000);
    resumed.sleep_ns = 10 * NS;
    assert_eq!(clock.classify(&resumed.facts()), None);
    let clamped = resumed.later(1).kernel(|k| k.maxerror = 16_000_000);
    assert_eq!(clock.classify(&clamped.facts()), None);
    let held = clamped.later(1).kernel(|k| k.maxerror = 16_000_000);
    assert_eq!(clock.classify(&held.facts()), None);
}

#[test]
fn sleep_offset_first_sample_and_uncertainty() {
    let mut suspended_before = Recorded::healthy();
    suspended_before.sleep_ns = 120 * NS;
    let mut clock = Continuity::default();
    assert_eq!(clock.classify(&suspended_before.facts()), None);
    let written = suspended_before.later(2).kernel(|k| k.maxerror = 1_000);
    assert_eq!(clock.classify(&written.facts()), Some(45_296_789 + 2_000));
    assert_eq!(first(Recorded::healthy()), STANDARD);

    let mut within = written.later(1);
    within.sleep_ns += written.width_ns;
    assert!(clock.classify(&within.facts()).is_some());
    let mut beyond = within.later(1);
    beyond.sleep_ns += within.width_ns + 1;
    assert_eq!(clock.classify(&beyond.facts()), None);
}

#[test]
fn unmeasurable_sleep_offset_keeps_the_previous_reference() {
    let mut clock = Continuity::default();
    let awake = Recorded::healthy();
    assert_eq!(clock.classify(&awake.facts()), STANDARD);
    let mut delayed = awake.later(1);
    delayed.width_ns = 5 * NS;
    assert_eq!(clock.classify(&delayed.facts()), None);
    let mut healthy = delayed.later(1);
    healthy.width_ns = awake.width_ns;
    assert_eq!(clock.classify(&healthy.facts()), Some(45_296_789 + 2_000));
    let mut facts = healthy.later(1).facts();
    facts.monotonic_before = Err(libc::EINVAL);
    assert_eq!(clock.classify(&facts), None);
    assert_eq!(
        clock.classify(&healthy.later(2).facts()),
        Some(45_296_789 + 4_000)
    );
    let mut slept = healthy.later(3);
    slept.width_ns = 5 * NS;
    slept.sleep_ns = 60 * NS;
    assert_eq!(clock.classify(&slept.facts()), None);
    let mut resumed = slept.later(1);
    resumed.width_ns = awake.width_ns;
    assert_eq!(clock.classify(&resumed.facts()), None);
    let mut written = resumed.later(1).kernel(|k| k.maxerror = 1_000);
    written.width_ns = 5 * NS;
    assert_eq!(clock.classify(&written.facts()), None);
    let mut after = written.later(1);
    after.width_ns = awake.width_ns;
    assert_eq!(clock.classify(&after.facts()), Some(45_296_789 + 8_000));
}

#[test]
fn nonstandard_value_is_marked_elapsed_time() {
    let mut facts = Recorded::healthy().facts();
    facts.adjtimex = Err(libc::EPERM);
    for (elapsed, value) in [
        (0, 0x8000_0000),
        (1_234, 0x8000_04d2),
        (0x1_8765_4321, 0x8765_4321),
    ] {
        assert_eq!(UtcClock::new().sample_facts(&facts, elapsed).value, value);
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn actual_cadence_characterization() {
    let mut clock = UtcClock::new();
    let start = Instant::now();
    let mut prev: Option<(i128, i128)> = None;
    let mut advances = 0usize;
    while start.elapsed() < Duration::from_secs(1) && advances < 20 {
        let elapsed = start.elapsed().as_millis() as u64;
        let sample = clock.sample(elapsed);
        assert!(sample.value < 86_400_000 || sample.value & NONSTANDARD != 0);
        let facts = acquire_utc();
        if let (Ok(kernel), Ok(before), Ok(after)) = (
            facts.adjtimex,
            facts.boottime_before,
            facts.boottime_after,
        ) && (0..=ACQUISITION_LIMIT_NS).contains(&(after.nanos() - before.nanos()))
            && let Some(returned) = returned_nanos(&kernel)
        {
            if let Some((prev_after, prev_ret)) = prev {
                let change = returned - prev_ret;
                let span = after.nanos() - prev_after;
                if change > 0 && span * 15 < NS {
                    advances += 1;
                }
            }
            prev = Some((after.nanos(), returned));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(advances >= 20, "expected >= 20 sub-1/15s updates, saw {advances}");
}
