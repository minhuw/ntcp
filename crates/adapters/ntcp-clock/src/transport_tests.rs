use super::*;

const BOOT_ID: &str = "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0ff";
const NS: i128 = 1_000_000_000;

fn ts(ns: i128) -> Timespec { Timespec { seconds: ns.div_euclid(NS) as i64, nanoseconds: ns.rem_euclid(NS) as i64 } }
fn rd(b: i128, boot: i128, a: i128) -> Readings { Readings { monotonic_before: ts(b), boottime: ts(boot), monotonic_after: ts(a) } }
fn test_clock() -> TransportClock {
    TransportClock { characterization: Characterization { boot_id: BootId::parse(BOOT_ID).unwrap() }, reference: None }
}

#[test]
fn boot_id_text() {
    let id = |b: &[u8]| parse_boot_id(b).map(|id| id.to_string());
    assert_eq!(id(format!("{BOOT_ID}\n").as_bytes()).as_deref(), Some(BOOT_ID));
    for bad in [
        BOOT_ID, &format!("{BOOT_ID}\n\n"), &format!(" {BOOT_ID}\n"), "", "\n",
        "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f\n", "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0ff0\n",
        "0F1E2D3C-4B5A-4978-8695-A4B3C2D1E0FF\n", "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e0fg\n",
        "0f1e2d3c04b5a-4978-8695-a4b3c2d1e0ff\n", "0f1e2d3c-4b5a-49788-695-a4b3c2d1e0ff\n",
        "0f1e2d3c-4b5a-4978-8695-a4b3c2d1e-ff\n",
    ] {
        assert_eq!(id(bad.as_bytes()), None, "{bad:?}");
    }
    assert_eq!(parse_boot_id(&[0xff; 37]), None);
}

#[test]
fn ticks_suspend_and_bounds() {
    assert_eq!(test_clock().sample_readings(rd(90, 5 * NS + 1_999, 100)), Ok(TransportSample { ticks: 5_000_001, suspended: 0 }));
    let seqs: &[&[(Readings, u64, u64)]] = &[
        &[(rd(5 * NS, 105 * NS, 5 * NS + 300), 105_000_000, 0), (rd(6 * NS, 166 * NS, 6 * NS + 300), 166_000_000, 59_999_999), (rd(7 * NS, 167 * NS, 7 * NS + 300), 167_000_000, 0)],
        &[(rd(5 * NS, 5 * NS + 100, 5 * NS + 200), 5_000_000, 0), (rd(6 * NS, 106 * NS, 6 * NS + 100), 106_000_000, 99_999_999),
          (rd(6 * NS + 200, 106 * NS + 300, 6 * NS + 400), 106_000_000, 0), (rd(7 * NS, 207 * NS, 7 * NS + 100), 207_000_000, 99_999_999)],
        &[(rd(5 * NS, 105 * NS, 5 * NS + 100), 105_000_000, 0), (rd(6 * NS, 106 * NS + 500_000_000, 6 * NS + 500_000_100), 106_500_000, 0),
          (rd(7 * NS, 107 * NS, 7 * NS + 500_000_000), 107_000_000, 0), (rd(8 * NS, 108 * NS, 8 * NS + 100), 108_000_000, 0)],
    ];
    for seq in seqs {
        let mut c = test_clock();
        for &(r, ticks, suspended) in *seq { assert_eq!(c.sample_readings(r), Ok(TransportSample { ticks, suspended })); }
    }
    let mut c = test_clock();
    let (a, b) = (c.sample_readings(rd(0, 999, 0)).unwrap(), c.sample_readings(rd(0, 2 * NS + 2_000, 0)).unwrap());
    assert!(b.suspended <= b.ticks - a.ticks && b.suspended == 2_000_001);

    // Equal and largest u64 microsecond samples are accepted.
    let mut eq = test_clock();
    let s = eq.sample_readings(rd(5 * NS, 10 * NS, 5 * NS)).unwrap();
    assert_eq!(eq.sample_readings(rd(5 * NS, 10 * NS, 5 * NS)), Ok(s));
    let secs = u64::MAX / 1_000_000;
    assert_eq!(test_clock().sample_readings(rd(0, i128::from(secs) * NS, 0)).unwrap().ticks, secs * 1_000_000);

    // Out-of-range readings rejected across all three read slots plus u64 overflow.
    let z = ts(0);
    for reading in [Timespec { seconds: -1, nanoseconds: 0 }, Timespec { seconds: 1, nanoseconds: 1_000_000_000 }, Timespec { seconds: 1, nanoseconds: -1 }] {
        for (clock, r) in [
            (Clock::Boottime, Readings { monotonic_before: z, boottime: reading, monotonic_after: z }),
            (Clock::Monotonic, Readings { monotonic_before: reading, boottime: z, monotonic_after: z }),
            (Clock::Monotonic, Readings { monotonic_before: z, boottime: z, monotonic_after: reading }),
        ] {
            assert_eq!(test_clock().sample_readings(r), Err(TransportError::OutOfRange { clock, reading }));
        }
    }
    let big = Timespec { seconds: i64::MAX, nanoseconds: 0 };
    assert_eq!(test_clock().sample_readings(Readings { monotonic_before: z, boottime: big, monotonic_after: z }), Err(TransportError::OutOfRange { clock: Clock::Boottime, reading: big }));
}

//= https://www.rfc-editor.org/rfc/rfc6191#section-1
//= type=test
//= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
//# For the purpose of PAWS, the timestamps sent on a connection are
//# required to be monotonically increasing.
#[test]
fn decreasing_samples_are_rejected_and_the_reference_stays() {
    let mut clock = test_clock();
    clock.sample_readings(rd(5 * NS, 10 * NS, 5 * NS)).unwrap();
    for (r, clock_id, prev, cur) in [
        (rd(6 * NS, 10 * NS - 1, 6 * NS), Clock::Boottime, 10 * NS, 10 * NS - 1),
        (rd(5 * NS - 1, 11 * NS, 5 * NS - 1), Clock::Monotonic, 5 * NS, 5 * NS - 1),
        (rd(6 * NS, 11 * NS, 6 * NS - 1), Clock::Monotonic, 6 * NS, 6 * NS - 1),
    ] {
        assert_eq!(clock.sample_readings(r), Err(TransportError::Decreased { clock: clock_id, previous_ns: prev, current_ns: cur }));
    }
    assert_eq!(clock.sample_readings(rd(6 * NS, 11 * NS, 6 * NS)), Ok(TransportSample { ticks: 11_000_000, suspended: 0 }));
}

#[test]
fn host_observations() {
    let read = |c| clock_gettime(c).unwrap().nanos();
    let mut clock = TransportClock::new().unwrap();
    let before = read(Clock::Boottime) / NANOS_PER_MICROSECOND;
    let mut prev = clock.sample().unwrap();
    let after = read(Clock::Boottime) / NANOS_PER_MICROSECOND;
    assert!((before..=after).contains(&i128::from(prev.ticks)));
    for _ in 0..200 {
        let s = clock.sample().unwrap();
        assert!(s.ticks >= prev.ticks, "{prev:?} {s:?}");
        prev = s;
    }
    let monotonic = read(Clock::Monotonic);
    assert!(read(Clock::Boottime) >= monotonic);
    let text = std::fs::read_to_string(BOOT_ID_PATH).unwrap();
    assert_eq!(clock.characterization().boot_id.to_string(), text.trim_end());
    assert_eq!(TransportClock::new().unwrap().characterization().boot_id, clock.characterization().boot_id);
}
