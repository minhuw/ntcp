use crate::Instant;

const FRACTION: u128 = 1 << 32;
const SQUARED: u128 = FRACTION * FRACTION;

// Byte debt with 32 fractional bits; interval is ticks/byte with 32 bits.
// This is a bounded leaky bucket, equivalent to a virtual departure clock.
// No negative debt: idle/lateness can recover only the configured burst.
//
// `cached_rate` packs a normalized 56-bit fixed-point reciprocal of `interval`
// (`(recip_56 << 8) | shift`) in the 8-byte alignment padding so per-packet
// drainage uses a single 64x64->128 hardware multiply + shift with zero u128
// division, recomputed only when `interval` changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pacer {
    debt: u128,
    at: Instant,
    interval: u128,
    cached_rate: u64,
}

const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<Pacer>() == 48);
    assert!(align_of::<Pacer>() == 16);
};

// Computes ((num as u128) << 32).div_ceil(den as u128) in pure 64-bit
// divisions (zero __udivti3) for all realistic pacing denominators (<= 2^48).
#[inline]
fn div_ceil_q32(num: u64, den: u64) -> u128 {
    let q_hi = num / den;
    let r = num % den;
    if r == 0 {
        return u128::from(q_hi) << 32;
    }
    let q_lo = if r <= u64::from(u32::MAX) {
        (r << 32).div_ceil(den)
    } else if den <= (1u64 << 48) {
        // Both r and r1 are < den <= 2^48, so both << 16 shifts fit in u64.
        let t1 = r << 16;
        let q1 = t1 / den;
        let r1 = t1 % den;
        let q2 = (r1 << 16).div_ceil(den);
        (q1 << 16) + q2
    } else {
        return (u128::from(num) << 32).div_ceil(u128::from(den));
    };
    (u128::from(q_hi) << 32) + u128::from(q_lo)
}

// Computes (floor(2^126 / dn), 2^126 mod dn) for normalized dn in [2^63, 2^64)
// using one 64-bit division and Newton-Raphson in u128 (zero __udivti3).
#[inline]
fn recip_126_floor(dn: u64) -> (u64, u64) {
    if dn == 1u64 << 63 {
        return (1u64 << 63, 0);
    }
    let d_hi = (dn >> 32) + 1;
    let q0 = if d_hi == 1u64 << 32 {
        1u64 << 30
    } else {
        (1u64 << 62) / d_hi
    };
    let mut q = q0 << 32;
    let err = (1u128 << 126) - u128::from(dn) * u128::from(q);
    q += ((u128::from(q) * (err >> 63)) >> 63) as u64;
    let mut rem = (1u128 << 126) - u128::from(dn) * u128::from(q);
    while rem >= u128::from(dn) {
        rem -= u128::from(dn);
        q += 1;
    }
    (q, rem as u64)
}

// Packs `(recip_56 << 8) | shift` for `interval >= 1` where
// `2^shift <= interval < 2^(shift + 1)` and `recip_56 = floor(2^(55 + shift) / interval)`
// (in `[2^54, 2^55]`, exact floor across the entire u128 domain).
// Rounding DOWN guarantees `drained <= floor((dt << 64) / interval)` so
// `drained * interval <= (dt << 64)` never overflows and pacing timers can
// never fire earlier than exact rational division.
#[inline]
fn pack_reciprocal(interval: u128) -> u64 {
    debug_assert!(interval >= 1);
    let lz = interval.leading_zeros();
    let shift = (127 - lz) as u64;
    let norm = interval << lz; // [2^127, 2^128)
    let dn = (norm >> 64) as u64; // [2^63, 2^64)
    let lo = norm as u64;
    let (q63, rem126) = recip_126_floor(dn);
    let mut recip = q63 >> 8;
    // Since 2^118/dn - 2^182/(dn*2^64 + lo) < 2^-8, q63 >> 8 can exceed
    // floor(2^182 / norm) by at most 1, and only when lo != 0 and q63 is a
    // multiple of 256. Check exact product recip * lo <= rem126 * 2^56.
    if lo != 0
        && (q63 & 0xff) == 0
        && u128::from(recip) * u128::from(lo) > (u128::from(rem126) << 56)
    {
        recip -= 1;
    }
    debug_assert!(recip >= (1u64 << 54) && recip <= (1u64 << 55));
    (recip << 8) | shift
}

// Refines a multi-ULP residual `rem >= interval` to exact `drained + floor(rem / interval)`
// using the cached 56-bit floor reciprocal (zero __udivti3; shrinks rem by >=53 bits/iter,
// finishing in <= 2 iterations even for u128::MAX debt).
#[cold]
#[inline(never)]
fn refine_drained(
    mut drained: u128,
    mut rem: u128,
    interval: u128,
    recip: u64,
    shift: u32,
) -> u128 {
    while rem >= interval {
        let r_bits = 128 - rem.leading_zeros();
        if r_bits <= 64 {
            return drained + u128::from((rem as u64) / (interval as u64));
        }
        let sh = r_bits - 64;
        let r_hi = (rem >> sh) as u64;
        let prod = u128::from(r_hi) * u128::from(recip);
        let net_rshift = (55 + shift) as i32 - sh as i32;
        let q = if net_rshift >= 0 {
            (prod >> (net_rshift as u32)).max(1)
        } else {
            prod << ((-net_rshift) as u32)
        };
        drained += q;
        rem -= q * interval;
    }
    drained
}

impl Pacer {
    pub(crate) fn interval(rtt: u64, cwnd: u32, gain: u16, cap: Option<u64>, units: u64) -> u128 {
        let den = u64::from(cwnd.max(1)) * u64::from(gain);
        let interval = match rtt.checked_mul(100) {
            Some(num) => div_ceil_q32(num, den),
            None => (u128::from(rtt) * 100 * FRACTION).div_ceil(u128::from(den)),
        };
        interval.max(cap.map_or(1, |cap| div_ceil_q32(units, cap)))
    }

    #[inline]
    fn debt_at(self, now: Instant) -> u128 {
        let dt = now.saturating_sub(self.at);
        if dt == 0 || self.debt == 0 {
            return self.debt;
        }
        let interval = self.interval.max(1);
        let (recip, shift) = if self.cached_rate != 0 {
            (self.cached_rate >> 8, (self.cached_rate & 0xff) as u32)
        } else {
            (1u64 << 55, 0)
        };
        let prod = u128::from(dt) * u128::from(recip);
        let mut drained = if shift <= 9 {
            prod << (9 - shift)
        } else {
            prod >> (shift - 9)
        };
        if drained >= self.debt {
            return 0;
        }
        // Floor reciprocal guarantees `drained <= floor((dt << 64) / interval)`,
        // so `drained * interval <= (dt << 64)` never overflows u128. Refine the
        // residual (0 or 1 ULP for all debt < 4 MiB) so debt_at is bit-exact.
        let mut rem = (u128::from(dt) << 64) - drained * interval;
        if rem >= interval {
            rem -= interval;
            drained += 1;
            if rem >= interval {
                drained = refine_drained(drained, rem, interval, recip, shift);
            }
        }
        self.debt.saturating_sub(drained)
    }

    // Reserve a full effective MSS before selecting data. Short output charges
    // only its actual bytes, but cannot use the final fractional-MSS headroom.
    pub(crate) fn deadline(self, now: Instant, burst: u32, mss: usize) -> Option<Instant> {
        let excess = self
            .debt_at(now)
            .saturating_sub((burst as u128 - mss as u128) * FRACTION);
        (excess != 0).then(|| {
            let ticks = excess.saturating_mul(self.interval).div_ceil(SQUARED);
            now.saturating_add(ticks.min(u64::MAX as u128) as u64)
        })
    }

    // The one-time startup exemption consumes initial-window credit instead
    // of accumulating a whole flight of rate debt. Keep the ordinary bucket
    // charged, so crossing the startup boundary cannot grant another burst.
    pub(crate) fn startup_sent(&mut self, now: Instant, bytes: usize, interval: u128, burst: u32) {
        self.sent(now, bytes, interval);
        self.debt = self.debt.min(u128::from(burst) * FRACTION);
    }

    pub(crate) fn sent(&mut self, now: Instant, bytes: usize, interval: u128) {
        self.debt = self.debt_at(now).saturating_add(bytes as u128 * FRACTION);
        self.at = now;
        // Sample rate on successful output, without resetting outstanding debt.
        // Update cached fixed-point reciprocal only when the rate changes.
        if interval != self.interval || self.cached_rate == 0 {
            self.interval = interval;
            self.cached_rate = pack_reciprocal(interval.max(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_exemption_leaves_only_normal_bucket_debt_without_extra_credit() {
        let mut p = Pacer::default();
        let interval = Pacer::interval(100000, 10000, 125, None, 1000000);
        for _ in 0..10 {
            p.startup_sent(0, 1000, interval, 2000);
        }
        assert_eq!(p.deadline(0, 2000, 1000), Some(8000));
        assert_eq!(p.deadline(7999, 2000, 1000), Some(8000));
        assert_eq!(p.deadline(8000, 2000, 1000), None);
        p.sent(8000, 1000, interval);
        assert_eq!(p.deadline(8000, 2000, 1000), Some(16000));
    }

    #[test]
    fn general_pacing_fractional_rate_debt_and_saturation() {
        // Half-tick packets: no per-packet ceil to one tick, but at most two
        // packets at any one caller instant, even after arbitrarily late polls.
        let mut p = Pacer::default();
        let interval = Pacer::interval(1, 2, 100, None, 1_000_000);
        assert_eq!(interval, FRACTION / 2);
        for now in [0, 1, 2, 1_000_000] {
            assert_eq!(p.deadline(now, 2, 1), None);
            p.sent(now, 1, interval);
            assert_eq!(p.deadline(now, 2, 1), None);
            p.sent(now, 1, interval);
            assert_eq!(p.deadline(now, 2, 1), Some(now + 1));
        }
        // A changed rate changes drainage, not accumulated byte debt.
        let debt = p.debt;
        p.sent(p.at, 1, 10 * FRACTION); // protocol probe bypass
        assert_eq!(p.debt, debt + FRACTION);
        assert_eq!(p.deadline(p.at, 2, 1), Some(p.at + 20));
        p.sent(p.at, 1, FRACTION);
        assert_eq!(p.debt, debt + 2 * FRACTION);
        assert_eq!(p.deadline(p.at, 2, 1), Some(p.at + 3));

        // Gain and bytes/second cap use caller units; widened inputs saturate
        // deadlines without wrap, including non-advancing Instant::MAX.
        assert_eq!(
            Pacer::interval(100, 100, 125, None, 1_000_000),
            (4 * FRACTION).div_ceil(5)
        );
        for units in [1_000_000, 1_000_000_000] {
            assert_eq!(
                Pacer::interval(1, u32::MAX, u16::MAX, Some(1), units),
                units as u128 * FRACTION
            );
        }
        let slow = Pacer::interval(u64::MAX, 1, 1, Some(1), 1_000_000_000);
        p.sent(u64::MAX, u32::MAX as usize, slow);
        assert_eq!(p.deadline(u64::MAX, 2, 1), Some(u64::MAX));
        assert_eq!(p.deadline(u64::MAX, 2, 1), Some(u64::MAX));
        assert!(Pacer::interval(1, u32::MAX, u16::MAX, Some(u64::MAX), 1_000_000) >= 1);
    }

    #[test]
    fn interval_matches_exact_u128_and_reciprocal_drain_tracks_exact_rate() {
        // Verify div_ceil_q32 matches exact u128 division across edge denominators.
        for (rtt, cwnd, gain, cap, units) in [
            (0, 1, 100, None, 1_000_000),
            (50, 14_480, 120, None, 1_000_000),
            (100_000, 65_535, 125, Some(12_500_000_000), 1_000_000_000),
            (25_000, 1_000_000, 200, Some(1_000_000_000), 1_000_000),
            (1_000, u32::MAX, 100, None, 1_000_000),
            (
                1_000,
                u32::MAX,
                u16::MAX,
                Some((1u64 << 48) - 1),
                1_000_000_000,
            ),
            (1_000, u32::MAX, u16::MAX, Some(1u64 << 48), 1_000_000_000),
            (
                1_000,
                u32::MAX,
                u16::MAX,
                Some((1u64 << 48) + 7),
                1_000_000_000,
            ),
            (u64::MAX / 100, 1448, 125, None, 1_000_000),
            (u64::MAX, 1448, 125, Some(1), 1_000_000_000),
        ] {
            let expected = (u128::from(rtt) * 100 * FRACTION)
                .div_ceil(u128::from(cwnd.max(1)) * u128::from(gain))
                .max(cap.map_or(1, |c| {
                    (u128::from(units) * FRACTION).div_ceil(u128::from(c))
                }));
            assert_eq!(Pacer::interval(rtt, cwnd, gain, cap, units), expected);
        }

        // Verify floor-reciprocal + residual refinement matches exact u128 rational
        // division BIT-FOR-BIT across rates from ultra-fast (interval=1, 3) to
        // ultra-slow (interval = u128::MAX), never firing a pacing timer early or late,
        // including huge debts (> 2^64) that exercise `refine_drained`.
        for interval in [
            1u128,
            2,
            3,
            5,
            7,
            511,
            512,
            513,
            1023,
            1024,
            1025,
            FRACTION / 3,
            FRACTION / 2,
            (4 * FRACTION).div_ceil(5),
            FRACTION - 1,
            FRACTION,
            FRACTION + 1,
            3 * FRACTION,
            3 * FRACTION + 17,
            10_000 * FRACTION + 123_456,
            (1u128 << 64) - 1,
            (1u128 << 64) + 1,
            (1u128 << 64) + 12345,
            (1u128 << 96) + 999_999,
            u128::MAX - 1,
            u128::MAX,
            Pacer::interval(100_000, 14_480, 125, None, 1_000_000),
            Pacer::interval(50_000, 1_000_000, 120, Some(12_500_000_000), 1_000_000_000),
            Pacer::interval(1_000_000, 1_448, 100, None, 1_000_000_000),
        ] {
            let mut p = Pacer::default();
            p.sent(1000, 10_000, interval);
            let cached = p.cached_rate;
            assert_ne!(cached, 0);
            // Re-sending at the same rate reuses the cached reciprocal.
            p.sent(1000, 5_000, interval);
            assert_eq!(p.cached_rate, cached);
            assert_eq!(p.debt, 15_000 * FRACTION);
            let burst = 2896u32;
            let mss = 1448usize;

            for dt in [
                0u64,
                1,
                2,
                3,
                7,
                100,
                9_999,
                1_000_000,
                1_000_000_000,
                u64::MAX - 1000,
            ] {
                let now = 1000 + dt;
                let exact_drained = (u128::from(dt) * SQUARED) / interval;
                let exact_debt = p.debt.saturating_sub(exact_drained);
                let got_debt = p.debt_at(now);
                assert_eq!(
                    got_debt, exact_debt,
                    "debt_at mismatch: interval={interval} dt={dt} got={got_debt} exact={exact_debt}"
                );
                let exact_excess =
                    exact_debt.saturating_sub((burst as u128 - mss as u128) * FRACTION);
                let exact_deadline = (exact_excess != 0).then(|| {
                    let ticks = exact_excess.saturating_mul(interval).div_ceil(SQUARED);
                    now.saturating_add(ticks.min(u64::MAX as u128) as u64)
                });
                assert_eq!(
                    p.deadline(now, burst, mss),
                    exact_deadline,
                    "deadline mismatch: interval={interval} dt={dt}"
                );
            }
            // Verify non-saturated deadline wakeup drains excess to 0 at the exact
            // reported tick, and never fires 1 tick earlier.
            if let Some(wake) = p.deadline(1000, burst, mss)
                && wake < u64::MAX
            {
                assert_eq!(p.deadline(wake, burst, mss), None);
                if wake > 1000 && interval >= FRACTION {
                    assert!(p.deadline(wake - 1, burst, mss).is_some());
                }
            }
            // Exercise `refine_drained` with huge synthetic debt (u128::MAX) and large dt.
            let huge = Pacer {
                debt: u128::MAX,
                at: 0,
                interval,
                cached_rate: pack_reciprocal(interval),
            };
            for dt in [1u64, 1_000_000, 1u64 << 48, u64::MAX] {
                let exact_drained = (u128::from(dt) * SQUARED) / interval;
                let exact_debt = u128::MAX - exact_drained;
                assert_eq!(
                    huge.debt_at(dt),
                    exact_debt,
                    "huge debt_at mismatch: interval={interval} dt={dt}"
                );
            }
            // Idle clamping: after a huge idle gap, debt clamps to 0 (no negative debt).
            if interval <= (1u128 << 64) {
                assert_eq!(p.debt_at(u64::MAX), 0);
            }
        }
    }

    // Merge-gate §6.8: drive Pacer side-by-side against an exact u128 rational
    // leaky-bucket oracle across 200 dynamic rate updates, startup bursts,
    // fractional sub-tick rates, exact wakeup boundaries, and idle clamps,
    // asserting 100% bit-for-bit equality (0 early ticks, 0 late ticks, 0 ULP).
    #[test]
    fn pacer_matches_exact_u128_oracle_across_dynamic_rate_updates() {
        #[derive(Clone, Copy, Default)]
        struct ExactOracle {
            debt: u128,
            at: Instant,
            interval: u128,
        }
        impl ExactOracle {
            fn debt_at(self, now: Instant) -> u128 {
                let dt = now.saturating_sub(self.at);
                if dt == 0 || self.debt == 0 {
                    return self.debt;
                }
                let drained = (u128::from(dt) * SQUARED) / self.interval.max(1);
                self.debt.saturating_sub(drained)
            }
            fn deadline(self, now: Instant, burst: u32, mss: usize) -> Option<Instant> {
                let excess = self
                    .debt_at(now)
                    .saturating_sub((burst as u128 - mss as u128) * FRACTION);
                (excess != 0).then(|| {
                    let ticks = excess.saturating_mul(self.interval).div_ceil(SQUARED);
                    now.saturating_add(ticks.min(u64::MAX as u128) as u64)
                })
            }
            fn sent(&mut self, now: Instant, bytes: usize, interval: u128) {
                self.debt = self.debt_at(now).saturating_add(bytes as u128 * FRACTION);
                self.at = now;
                self.interval = interval;
            }
            fn startup_sent(&mut self, now: Instant, bytes: usize, interval: u128, burst: u32) {
                self.sent(now, bytes, interval);
                self.debt = self.debt.min(u128::from(burst) * FRACTION);
            }
        }

        let rates = [
            Pacer::interval(25_000, 144_800, 200, None, 1_000_000), // fast startup us
            Pacer::interval(50_000, 2_000_000, 120, Some(5_000_000_000), 1_000_000_000), // 40G ns
            Pacer::interval(100_000, 14_480, 125, None, 1_000_000), // 144 KB/s
            3u128,                                                  // ultra-fast non-power-of-2
            FRACTION / 3,                                           // sub-tick fractional
            3 * FRACTION + 19,                                      // slow non-power-of-2
            Pacer::interval(30_000, 500_000, 120, None, 1_000_000), // steady CA
            (1u128 << 64) + 77_777,                                 // > 2^64 interval
            u128::MAX - 5,                                          // extreme slow saturation
            Pacer::interval(15_000, 4_194_304, 120, None, 1_000_000_000), // back to high-BDP ns
        ];

        let mut pacer = Pacer::default();
        let mut oracle = ExactOracle::default();
        let mut now = 10_000u64;
        let mss = 1448usize;
        let burst = 2896u32;

        for step in 0..200usize {
            let interval = rates[(step / 7) % rates.len()];
            let bytes = match step % 5 {
                0 => 1448,
                1 => 2896,
                2 => 65_160, // 45-seg TSO group
                3 => 512,
                _ => 11_584,
            };
            let prev_cached = pacer.cached_rate;
            let prev_interval = pacer.interval;

            if step < 12 {
                pacer.startup_sent(now, bytes, interval, burst);
                oracle.startup_sent(now, bytes, interval, burst);
            } else {
                pacer.sent(now, bytes, interval);
                oracle.sent(now, bytes, interval);
            }
            if step > 0 && interval == prev_interval && prev_cached != 0 {
                assert_eq!(
                    pacer.cached_rate, prev_cached,
                    "step {step}: rate unchanged must reuse cached reciprocal"
                );
            }
            assert_eq!(pacer.debt, oracle.debt, "step {step}: debt");
            assert_eq!(pacer.interval, oracle.interval, "step {step}: interval");

            let d_pacer = pacer.deadline(now, burst, mss);
            let d_oracle = oracle.deadline(now, burst, mss);
            assert_eq!(d_pacer, d_oracle, "step {step}: immediate deadline");

            // Probe exact wakeup boundary (wake-1, wake, wake+1) and intermediate ticks.
            if let Some(wake) = d_oracle
                && wake < u64::MAX
            {
                for probe in [
                    now,
                    now.saturating_add(1),
                    wake.saturating_sub(1),
                    wake,
                    wake.saturating_add(1),
                ] {
                    assert_eq!(
                        pacer.debt_at(probe),
                        oracle.debt_at(probe),
                        "step {step} probe {probe}: debt_at"
                    );
                    assert_eq!(
                        pacer.deadline(probe, burst, mss),
                        oracle.deadline(probe, burst, mss),
                        "step {step} probe {probe}: deadline"
                    );
                }
                assert_eq!(pacer.deadline(wake, burst, mss), None);
            }

            // Advance clock: mix sub-deadline, exact-deadline, and long idle gaps.
            now = match step % 4 {
                0 => now.saturating_add(1),
                1 => now.saturating_add(500),
                2 => d_oracle
                    .filter(|&w| w < now.saturating_add(1_000_000))
                    .unwrap_or_else(|| now.saturating_add(10_000)),
                _ => now.saturating_add(5_000_000),
            };
        }
    }
}
