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
const STANDARD: Option<u32> = Some(45_296_789);

fn ts(ns: i128) -> Timespec { Timespec { seconds: ns.div_euclid(NS) as i64, nanoseconds: ns.rem_euclid(NS) as i64 } }

#[derive(Clone, Copy)]
struct Rec { kernel: Result<KernelTime, i32>, boot_ns: i128, sleep_ns: i128, width_ns: i128, lag_ns: i128 }

impl Rec {
    fn ok() -> Self {
        let k = KernelTime { state: TIME_OK, status: STA_PLL | STA_NANO, maxerror: 250_000, seconds: NOON_ISH, fraction: 789_123_456 };
        Self { kernel: Ok(k), boot_ns: 5_000 * NS, sleep_ns: 0, width_ns: 40_000, lag_ns: 20_000 }
    }
    fn k(mut self, f: impl FnOnce(&mut KernelTime)) -> Self { let mut k = self.kernel.unwrap(); f(&mut k); self.kernel = Ok(k); self }
    fn later(mut self, s: i64) -> Self { self.boot_ns += i128::from(s) * NS; self.k(|k| { k.seconds += s; k.maxerror += 500 * s; }) }
    fn sleep(mut self, ns: i128) -> Self { self.sleep_ns = ns; self }
    fn width(mut self, ns: i128) -> Self { self.width_ns = ns; self }
    fn facts(self) -> Facts {
        let ret = self.kernel.ok().and_then(|k| returned_nanos(&k)).unwrap_or(i128::from(NOON_ISH) * NS);
        Facts {
            boottime_before: Ok(ts(self.boot_ns)), monotonic_before: Ok(ts(self.boot_ns - self.sleep_ns + 1_000)),
            adjtimex: self.kernel, realtime_after: Ok(ts(ret + self.lag_ns)), boottime_after: Ok(ts(self.boot_ns + self.width_ns)),
        }
    }
}

fn first(r: Rec) -> Option<u32> { Continuity::default().classify(&r.facts()) }

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn clock_states_errors_and_decoding() {
    let ok = Rec::ok();
    for (st, bits, exp) in [
        (TIME_OK, 0, STANDARD), (TIME_INS, STA_INS, STANDARD), (TIME_DEL, STA_DEL, STANDARD),
        (TIME_WAIT, 0, STANDARD), (TIME_OOP, 0, None), (TIME_ERROR, 0, None), (6, 0, None), (-2, 0, None),
    ] { assert_eq!(first(ok.k(|k| { k.state = st; k.status |= bits; })), exp); }
    for fault in [
        STA_UNSYNC, STA_CLOCKERR, STA_PPSFREQ, STA_PPSTIME, STA_PPSFREQ | STA_PPSTIME,
        STA_PPSTIME | STA_PPSJITTER | STA_PPSSIGNAL, STA_PPSFREQ | STA_PPSWANDER | STA_PPSSIGNAL, STA_PPSFREQ | STA_PPSERROR | STA_PPSSIGNAL,
    ] {
        for (st, leap) in [(TIME_OK, 0), (TIME_ERROR, 0), (TIME_WAIT, 0), (TIME_INS, STA_INS), (TIME_DEL, STA_DEL), (TIME_OOP, STA_INS)] {
            assert_eq!(first(ok.k(|k| { k.state = st; k.status = STA_PLL | STA_NANO | leap | fault; })), None);
        }
    }
    for good in [STA_PPSFREQ | STA_PPSTIME | STA_PPSSIGNAL, STA_PPSFREQ | STA_PPSJITTER | STA_PPSSIGNAL,
                 STA_PPSTIME | STA_PPSWANDER | STA_PPSERROR | STA_PPSSIGNAL, STA_PPSJITTER | STA_PPSWANDER | STA_PPSERROR] {
        assert_eq!(first(ok.k(|k| k.status |= good)), STANDARD);
    }
    for (me, exp) in [(0, STANDARD), (16_000_000, STANDARD), (16_000_001, None), (-1, None), (20_000_000, None)] {
        assert_eq!(first(ok.k(|k| k.maxerror = me)), exp);
    }
    let mut denied = ok; denied.kernel = Err(libc::EPERM); assert_eq!(first(denied), None);
    let reads: [fn(&mut Facts) -> &mut Result<Timespec, i32>; 4] = [
        |f| &mut f.boottime_before, |f| &mut f.monotonic_before, |f| &mut f.realtime_after, |f| &mut f.boottime_after,
    ];
    for field in reads {
        let mut f = ok.facts();
        *field(&mut f) = Err(libc::EINVAL);
        assert_eq!(Continuity::default().classify(&f), None);
        for bad_ns in [-1, 1_000_000_000] {
            let mut f = ok.facts();
            *field(&mut f) = Ok(Timespec { seconds: 100, nanoseconds: bad_ns });
            assert_eq!(Continuity::default().classify(&f), None);
        }
    }

    let micro = ok.k(|k| { k.status &= !STA_NANO; k.fraction = 789_123; });
    assert_eq!(first(micro), STANDARD);
    for (mut s, allow) in [(ok, 0), (micro, 999)] {
        s.lag_ns = s.width_ns + allow; assert_eq!(first(s), STANDARD);
        s.lag_ns += 1; assert_eq!(first(s), None);
    }
    for (st, frac) in [(STA_PLL | STA_NANO, 1_000_000_000), (STA_PLL, 1_000_000), (STA_PLL, -1)] {
        assert_eq!(first(ok.k(|k| { k.status = st; k.fraction = frac; })), None);
    }
    let last = ok.k(|k| { k.seconds = 19_700 * DAY + DAY - 1; k.fraction = 999_999_999; });
    assert_eq!((first(last), first(last.k(|k| { k.status &= !STA_NANO; k.fraction = 999_999; })), first(last.k(|k| { k.seconds += 1; k.fraction = 0; }))),
        (Some(86_399_999), Some(86_399_999), Some(0)));
    for (w, l, exp) in [(40_000, 2 * NS, None), (40_000, -NS, None), (40_000, -1, None), (64_000_000, 20_000, STANDARD), (64_000_001, 0, None), (-1, 0, None)] {
        let mut s = ok.width(w); s.lag_ns = l; assert_eq!(first(s), exp);
    }
    let mut err_f = ok.facts(); err_f.adjtimex = Err(libc::EPERM);
    for (elapsed, val) in [(0, 0x8000_0000), (1_234, 0x8000_04d2), (0x1_8765_4321, 0x8765_4321)] {
        assert_eq!(UtcClock::new().sample_facts(&err_f, elapsed).value, val);
    }
}

#[test]
fn suspend_continuity_and_reference_tracking() {
    let (ok, w0, base) = (Rec::ok(), 40_000, 45_296_789u32);
    let check = |seq: &[(Rec, Option<u32>)]| { let mut c = Continuity::default(); for &(r, exp) in seq { assert_eq!(c.classify(&r.facts()), exp); } };
    let mut res = ok.k(|k| k.seconds += 3_600).sleep(3_590 * NS); res.boot_ns += 3_600 * NS;
    let dec = res.later(2).k(|k| k.maxerror = 40_000);
    check(&[(ok, STANDARD), (res, None), (res.later(1), None), (dec, Some(base + 3_602_000)), (dec.later(1), Some(base + 3_603_000))]);

    let res = ok.later(60).k(|k| k.maxerror = 10_000).sleep(50 * NS);
    let u = res.later(1).k(|k| { k.maxerror = 5_000; k.status |= STA_UNSYNC; });
    check(&[(ok, STANDARD), (res, None), (u, None), (u.later(1).k(|k| k.status &= !STA_UNSYNC), Some(base + 62_000))]);

    let res = ok.k(|k| k.maxerror = 16_400_000).sleep(10 * NS);
    let cl = res.later(1).k(|k| k.maxerror = 16_000_000);
    check(&[(res, None), (cl, None), (cl.later(1).k(|k| k.maxerror = 16_000_000), None)]);

    let pre = ok.sleep(120 * NS);
    let wr = pre.later(2).k(|k| k.maxerror = 1_000);
    let within = wr.later(1).sleep(pre.sleep_ns + wr.width_ns);
    check(&[(pre, None), (wr, Some(base + 2_000)), (within, Some(base + 3_000)), (within.later(1).sleep(within.sleep_ns + within.width_ns + 1), None)]);

    let mut c = Continuity::default();
    let (d, h) = (ok.later(1).width(5 * NS), ok.later(2).width(w0));
    let mut bad = h.later(1).facts(); bad.monotonic_before = Err(libc::EINVAL);
    let sl = h.later(3).sleep(60 * NS).width(5 * NS);
    let wr = sl.later(2).k(|k| k.maxerror = 1_000).width(5 * NS);
    for (f, exp) in [
        (ok.facts(), STANDARD), (d.facts(), None), (h.facts(), Some(base + 2_000)), (bad, None),
        (h.later(2).facts(), Some(base + 4_000)), (sl.facts(), None), (sl.later(1).width(w0).facts(), None),
        (wr.facts(), None), (wr.later(1).width(w0).facts(), Some(base + 8_000)),
    ] { assert_eq!(c.classify(&f), exp); }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn actual_cadence_characterization() {
    let (mut clock, start, mut prev, mut advances) = (UtcClock::new(), Instant::now(), None::<(i128, i128)>, 0usize);
    while start.elapsed() < Duration::from_secs(1) && advances < 20 {
        let sample = clock.sample(start.elapsed().as_millis() as u64);
        assert!(sample.value < 86_400_000 || sample.value & NONSTANDARD != 0);
        let f = acquire_utc();
        if let (Ok(k), Ok(b), Ok(a)) = (f.adjtimex, f.boottime_before, f.boottime_after)
            && (0..=ACQUISITION_LIMIT_NS).contains(&(a.nanos() - b.nanos()))
            && let Some(ret) = returned_nanos(&k)
        {
            if let Some((pa, pr)) = prev && ret > pr && (a.nanos() - pa) * 15 < NS { advances += 1; }
            prev = Some((a.nanos(), ret));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(advances >= 20, "expected >= 20 sub-1/15s updates, saw {advances}");
}
