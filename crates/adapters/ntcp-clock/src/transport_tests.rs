use super::*;

const BOOT_ID: &str = "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0ff";
const NS: i128 = 1_000_000_000;

fn ts(ns: i128) -> Timespec {
    Timespec {
        seconds: ns.div_euclid(NS) as i64,
        nanoseconds: ns.rem_euclid(NS) as i64,
    }
}

fn readings(before: i128, boottime: i128, after: i128) -> Readings {
    Readings {
        monotonic_before: ts(before),
        boottime: ts(boottime),
        monotonic_after: ts(after),
    }
}

fn test_clock() -> TransportClock {
    TransportClock {
        characterization: Characterization {
            boot_id: BootId::parse(BOOT_ID).unwrap(),
        },
        reference: None,
    }
}

#[test]
fn boot_id_text() {
    let id = |text: &[u8]| parse_boot_id(text).map(|id| id.to_string());
    let canonical = format!("{BOOT_ID}\n");
    assert_eq!(id(canonical.as_bytes()).as_deref(), Some(BOOT_ID));
    assert_eq!(id(BOOT_ID.as_bytes()), None);
    assert_eq!(id(format!("{BOOT_ID}\n\n").as_bytes()), None);
    assert_eq!(id(format!(" {BOOT_ID}\n").as_bytes()), None);
    for text in [
        "",
        "\n",
        "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f\n",
        "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0ff0\n",
        "0F1E2D3C-4B5A-4978-8695-A4B3C2D1E0FF\n",
        "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0fg\n",
        "0f1e2d3c04b5a-4978-8695-a4b3c2d1e0ff\n",
        "0f1e2d3c-4b5a-49788-695-a4b3c2d1e0ff\n",
        "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e-ff\n",
    ] {
        assert_eq!(id(text.as_bytes()), None, "{text:?}");
    }
    assert_eq!(parse_boot_id(&[0xff; 37]), None);
}

#[test]
fn ticks_are_truncated_microseconds() {
    let mut clock = test_clock();
    assert_eq!(
        clock.sample_readings(readings(90, 5 * NS + 1_999, 100)),
        Ok(TransportSample {
            ticks: 5_000_001,
            suspended: 0,
        })
    );
}

#[test]
fn suspend_is_the_growth_of_boottime_minus_monotonic() {
    let mut clock = test_clock();
    assert_eq!(
        clock
            .sample_readings(readings(5 * NS, 105 * NS, 5 * NS + 300))
            .unwrap()
            .suspended,
        0
    );
    let resumed = clock
        .sample_readings(readings(6 * NS, 166 * NS, 6 * NS + 300))
        .unwrap();
    assert_eq!(resumed.ticks, 166_000_000);
    assert_eq!(resumed.suspended, 59_999_999);
    assert_eq!(
        clock
            .sample_readings(readings(7 * NS, 167 * NS, 7 * NS + 300))
            .unwrap()
            .suspended,
        0
    );
}

#[test]
fn suspend_between_reads_and_slow_acquisition() {
    let mut clock = test_clock();
    clock
        .sample_readings(readings(5 * NS, 5 * NS + 100, 5 * NS + 200))
        .unwrap();
    let first = clock
        .sample_readings(readings(6 * NS, 106 * NS, 6 * NS + 100))
        .unwrap();
    assert_eq!(first.ticks, 106_000_000);
    assert_eq!(first.suspended, 99_999_999);
    assert_eq!(
        clock
            .sample_readings(readings(6 * NS + 200, 106 * NS + 300, 6 * NS + 400))
            .unwrap()
            .suspended,
        0
    );
    assert_eq!(
        clock
            .sample_readings(readings(7 * NS, 207 * NS, 7 * NS + 100))
            .unwrap()
            .suspended,
        99_999_999
    );

    let mut slow = test_clock();
    for sample in [
        readings(5 * NS, 105 * NS, 5 * NS + 100),
        readings(6 * NS, 106 * NS + 500_000_000, 6 * NS + 500_000_100),
        readings(7 * NS, 107 * NS, 7 * NS + 500_000_000),
        readings(8 * NS, 108 * NS, 8 * NS + 100),
    ] {
        assert_eq!(slow.sample_readings(sample).unwrap().suspended, 0);
    }
}

#[test]
fn suspend_never_exceeds_the_tick_advance() {
    let mut clock = test_clock();
    let first = clock.sample_readings(readings(0, 999, 0)).unwrap();
    let second = clock
        .sample_readings(readings(0, 2 * NS + 2_000, 0))
        .unwrap();
    assert!(second.suspended <= second.ticks - first.ticks);
    assert_eq!(second.suspended, 2_000_001);
}

//= https://www.rfc-editor.org/rfc/rfc6191#section-1
//= type=test
//= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
//# For the purpose of PAWS, the timestamps sent on a connection are
//# required to be monotonically increasing.
#[test]
fn decreasing_samples_are_rejected_and_the_reference_stays() {
    let mut clock = test_clock();
    clock
        .sample_readings(readings(5 * NS, 10 * NS, 5 * NS))
        .unwrap();
    assert_eq!(
        clock.sample_readings(readings(6 * NS, 10 * NS - 1, 6 * NS)),
        Err(TransportError::Decreased {
            clock: Clock::Boottime,
            previous_ns: 10 * NS,
            current_ns: 10 * NS - 1,
        })
    );
    assert_eq!(
        clock.sample_readings(readings(5 * NS - 1, 11 * NS, 5 * NS - 1)),
        Err(TransportError::Decreased {
            clock: Clock::Monotonic,
            previous_ns: 5 * NS,
            current_ns: 5 * NS - 1,
        })
    );
    assert_eq!(
        clock.sample_readings(readings(6 * NS, 11 * NS, 6 * NS - 1)),
        Err(TransportError::Decreased {
            clock: Clock::Monotonic,
            previous_ns: 6 * NS,
            current_ns: 6 * NS - 1,
        })
    );
    assert_eq!(
        clock.sample_readings(readings(6 * NS, 11 * NS, 6 * NS)),
        Ok(TransportSample {
            ticks: 11_000_000,
            suspended: 0,
        })
    );
}

#[test]
fn equal_and_largest_samples_are_accepted() {
    let mut clock = test_clock();
    let first = clock
        .sample_readings(readings(5 * NS, 10 * NS, 5 * NS))
        .unwrap();
    assert_eq!(
        clock.sample_readings(readings(5 * NS, 10 * NS, 5 * NS)),
        Ok(first)
    );

    let seconds = u64::MAX / 1_000_000;
    let mut max_clock = test_clock();
    assert_eq!(
        max_clock
            .sample_readings(readings(0, i128::from(seconds) * NS, 0))
            .unwrap()
            .ticks,
        seconds * 1_000_000
    );
}

#[test]
fn out_of_range_readings_are_rejected() {
    let zero = ts(0);
    let negative = Timespec {
        seconds: -1,
        nanoseconds: 0,
    };
    let fraction = Timespec {
        seconds: 1,
        nanoseconds: 1_000_000_000,
    };
    let below = Timespec {
        seconds: 1,
        nanoseconds: -1,
    };
    for reading in [negative, fraction, below] {
        for (clock_name, r) in [
            (
                Clock::Boottime,
                Readings {
                    monotonic_before: zero,
                    boottime: reading,
                    monotonic_after: zero,
                },
            ),
            (
                Clock::Monotonic,
                Readings {
                    monotonic_before: reading,
                    boottime: zero,
                    monotonic_after: zero,
                },
            ),
            (
                Clock::Monotonic,
                Readings {
                    monotonic_before: zero,
                    boottime: zero,
                    monotonic_after: reading,
                },
            ),
        ] {
            assert_eq!(
                test_clock().sample_readings(r),
                Err(TransportError::OutOfRange {
                    clock: clock_name,
                    reading,
                })
            );
        }
    }
    let overflowing = Timespec {
        seconds: i64::MAX,
        nanoseconds: 0,
    };
    assert_eq!(
        test_clock().sample_readings(Readings {
            monotonic_before: zero,
            boottime: overflowing,
            monotonic_after: zero,
        }),
        Err(TransportError::OutOfRange {
            clock: Clock::Boottime,
            reading: overflowing,
        })
    );
}

mod host_observations {
    use super::*;

    fn read(clock: Clock) -> i128 {
        clock_gettime(clock).unwrap().nanos()
    }

    #[test]
    fn samples_do_not_decrease_and_track_boottime() {
        let mut clock = TransportClock::new().unwrap();
        let before = read(Clock::Boottime) / NANOS_PER_MICROSECOND;
        let mut previous = clock.sample().unwrap();
        let after = read(Clock::Boottime) / NANOS_PER_MICROSECOND;
        assert!((before..=after).contains(&i128::from(previous.ticks)));
        for _ in 0..200 {
            let sample = clock.sample().unwrap();
            assert!(sample.ticks >= previous.ticks, "{previous:?} {sample:?}");
            previous = sample;
        }
        let monotonic = read(Clock::Monotonic);
        assert!(read(Clock::Boottime) >= monotonic);
    }

    #[test]
    fn boot_id_is_the_kernel_text() {
        let clock = TransportClock::new().unwrap();
        let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        assert_eq!(
            clock.characterization().boot_id.to_string(),
            text.trim_end()
        );
        assert_eq!(
            TransportClock::new().unwrap().characterization().boot_id,
            clock.characterization().boot_id
        );
    }
}
