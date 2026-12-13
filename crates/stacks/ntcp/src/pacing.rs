use crate::Instant;

const FRACTION: u128 = 1 << 32;
const SQUARED: u128 = FRACTION * FRACTION;

// Bounded leaky bucket with 32 fractional bits; cached_rate packs a 56-bit
// floor reciprocal ((recip_56 << 8) | shift) in the 8B alignment padding for
// zero-__udivti3 per-packet drainage.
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

#[inline]
fn div_ceil_q32(num: u64, den: u64) -> u128 {
    let (q_hi, r) = (num / den, num % den);
    if r == 0 { return u128::from(q_hi) << 32; }
    let q_lo = if r <= u64::from(u32::MAX) {
        (r << 32).div_ceil(den)
    } else if den <= (1u64 << 48) {
        let t1 = r << 16;
        ((t1 / den) << 16) + ((t1 % den) << 16).div_ceil(den)
    } else {
        return (u128::from(num) << 32).div_ceil(u128::from(den));
    };
    (u128::from(q_hi) << 32) + u128::from(q_lo)
}

#[inline]
fn recip_126_floor(dn: u64) -> (u64, u64) {
    if dn == 1u64 << 63 { return (1u64 << 63, 0); }
    let d_hi = (dn >> 32) + 1;
    let mut q = (if d_hi == 1u64 << 32 { 1u64 << 30 } else { (1u64 << 62) / d_hi }) << 32;
    let err = (1u128 << 126) - u128::from(dn) * u128::from(q);
    q += ((u128::from(q) * (err >> 63)) >> 63) as u64;
    let mut rem = (1u128 << 126) - u128::from(dn) * u128::from(q);
    while rem >= u128::from(dn) { rem -= u128::from(dn); q += 1; }
    (q, rem as u64)
}

#[inline]
fn pack_reciprocal(interval: u128) -> u64 {
    debug_assert!(interval >= 1);
    let lz = interval.leading_zeros();
    let (shift, norm) = ((127 - lz) as u64, interval << lz);
    let (dn, lo) = ((norm >> 64) as u64, norm as u64);
    let (q63, rem126) = recip_126_floor(dn);
    let mut recip = q63 >> 8;
    if lo != 0 && (q63 & 0xff) == 0 && u128::from(recip) * u128::from(lo) > (u128::from(rem126) << 56) {
        recip -= 1;
    }
    debug_assert!((1u64 << 54..=1u64 << 55).contains(&recip));
    (recip << 8) | shift
}

#[cold]
#[inline(never)]
fn refine_drained(mut drained: u128, mut rem: u128, interval: u128, recip: u64, shift: u32) -> u128 {
    while rem >= interval {
        let r_bits = 128 - rem.leading_zeros();
        if r_bits <= 64 { return drained + u128::from((rem as u64) / (interval as u64)); }
        let sh = r_bits - 64;
        let prod = u128::from((rem >> sh) as u64) * u128::from(recip);
        let net_rshift = (55 + shift) as i32 - sh as i32;
        let q = if net_rshift >= 0 { (prod >> net_rshift as u32).max(1) } else { prod << (-net_rshift) as u32 };
        drained += q;
        rem -= q * interval;
    }
    drained
}

impl Pacer {
    pub(crate) fn interval(rtt: u64, cwnd: u32, gain: u16, cap: Option<u64>, units: u64) -> u128 {
        let den = u64::from(cwnd.max(1)) * u64::from(gain);
        let iv = match rtt.checked_mul(100) {
            Some(num) => div_ceil_q32(num, den),
            None => (u128::from(rtt) * 100 * FRACTION).div_ceil(u128::from(den)),
        };
        iv.max(cap.map_or(1, |cap| div_ceil_q32(units, cap)))
    }

    #[inline]
    fn debt_at(self, now: Instant) -> u128 {
        let dt = now.saturating_sub(self.at);
        if dt == 0 || self.debt == 0 { return self.debt; }
        let interval = self.interval.max(1);
        let (recip, shift) = if self.cached_rate != 0 {
            (self.cached_rate >> 8, (self.cached_rate & 0xff) as u32)
        } else {
            (1u64 << 55, 0)
        };
        let prod = u128::from(dt) * u128::from(recip);
        let mut drained = if shift <= 9 { prod << (9 - shift) } else { prod >> (shift - 9) };
        if drained >= self.debt { return 0; }
        let mut rem = (u128::from(dt) << 64) - drained * interval;
        if rem >= interval {
            rem -= interval;
            drained += 1;
            if rem >= interval { drained = refine_drained(drained, rem, interval, recip, shift); }
        }
        self.debt.saturating_sub(drained)
    }

    pub(crate) fn deadline(self, now: Instant, burst: u32, mss: usize) -> Option<Instant> {
        let excess = self.debt_at(now).saturating_sub((burst as u128 - mss as u128) * FRACTION);
        (excess != 0).then(|| {
            let ticks = excess.saturating_mul(self.interval).div_ceil(SQUARED);
            now.saturating_add(ticks.min(u64::MAX as u128) as u64)
        })
    }

    pub(crate) fn startup_sent(&mut self, now: Instant, bytes: usize, interval: u128, burst: u32) {
        self.sent(now, bytes, interval);
        self.debt = self.debt.min(u128::from(burst) * FRACTION);
    }

    pub(crate) fn sent(&mut self, now: Instant, bytes: usize, interval: u128) {
        self.debt = self.debt_at(now).saturating_add(bytes as u128 * FRACTION);
        self.at = now;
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
    fn startup_exemption_fractional_rate_debt_and_saturation() {
        let (mut p, iv) = (Pacer::default(), Pacer::interval(100_000, 10_000, 125, None, 1_000_000));
        for _ in 0..10 { p.startup_sent(0, 1000, iv, 2000); }
        assert_eq!((p.deadline(0, 2000, 1000), p.deadline(7999, 2000, 1000), p.deadline(8000, 2000, 1000)), (Some(8000), Some(8000), None));
        p.sent(8000, 1000, iv);
        assert_eq!(p.deadline(8000, 2000, 1000), Some(16000));

        let (mut p, iv) = (Pacer::default(), Pacer::interval(1, 2, 100, None, 1_000_000));
        assert_eq!(iv, FRACTION / 2);
        for now in [0, 1, 2, 1_000_000] {
            assert_eq!(p.deadline(now, 2, 1), None);
            p.sent(now, 1, iv); assert_eq!(p.deadline(now, 2, 1), None);
            p.sent(now, 1, iv); assert_eq!(p.deadline(now, 2, 1), Some(now + 1));
        }
        let debt = p.debt;
        p.sent(p.at, 1, 10 * FRACTION);
        assert_eq!((p.debt, p.deadline(p.at, 2, 1)), (debt + FRACTION, Some(p.at + 20)));
        p.sent(p.at, 1, FRACTION);
        assert_eq!((p.debt, p.deadline(p.at, 2, 1)), (debt + 2 * FRACTION, Some(p.at + 3)));

        assert_eq!(Pacer::interval(100, 100, 125, None, 1_000_000), (4 * FRACTION).div_ceil(5));
        for units in [1_000_000, 1_000_000_000] {
            assert_eq!(Pacer::interval(1, u32::MAX, u16::MAX, Some(1), units), units as u128 * FRACTION);
        }
        let slow = Pacer::interval(u64::MAX, 1, 1, Some(1), 1_000_000_000);
        p.sent(u64::MAX, u32::MAX as usize, slow);
        assert!(p.deadline(u64::MAX, 2, 1) == Some(u64::MAX) && Pacer::interval(1, u32::MAX, u16::MAX, Some(u64::MAX), 1_000_000) >= 1);
    }

    #[test]
    fn interval_matches_exact_u128_and_reciprocal_drain_tracks_exact_rate() {
        for (rtt, cwnd, gain, cap, units) in [
            (0, 1, 100, None, 1_000_000),
            (50, 14_480, 120, None, 1_000_000),
            (100_000, 65_535, 125, Some(12_500_000_000), 1_000_000_000),
            (25_000, 1_000_000, 200, Some(1_000_000_000), 1_000_000),
            (1_000, u32::MAX, 100, None, 1_000_000),
            (1_000, u32::MAX, u16::MAX, Some((1u64 << 48) - 1), 1_000_000_000),
            (1_000, u32::MAX, u16::MAX, Some(1u64 << 48), 1_000_000_000),
            (1_000, u32::MAX, u16::MAX, Some((1u64 << 48) + 7), 1_000_000_000),
            (u64::MAX / 100, 1448, 125, None, 1_000_000),
            (u64::MAX, 1448, 125, Some(1), 1_000_000_000),
        ] {
            let expected = (u128::from(rtt) * 100 * FRACTION)
                .div_ceil(u128::from(cwnd.max(1)) * u128::from(gain))
                .max(cap.map_or(1, |c| (u128::from(units) * FRACTION).div_ceil(u128::from(c))));
            assert_eq!(Pacer::interval(rtt, cwnd, gain, cap, units), expected);
        }

        let (burst, mss) = (2896u32, 1448usize);
        for iv in [
            1u128, 2, 3, 5, 7, 511, 512, 513, 1023, 1024, 1025,
            FRACTION / 3, FRACTION / 2, (4 * FRACTION).div_ceil(5), FRACTION - 1, FRACTION, FRACTION + 1,
            3 * FRACTION, 3 * FRACTION + 17, 10_000 * FRACTION + 123_456,
            (1u128 << 64) - 1, (1u128 << 64) + 1, (1u128 << 64) + 12345, (1u128 << 96) + 999_999,
            u128::MAX - 1, u128::MAX,
            Pacer::interval(100_000, 14_480, 125, None, 1_000_000),
            Pacer::interval(50_000, 1_000_000, 120, Some(12_500_000_000), 1_000_000_000),
            Pacer::interval(1_000_000, 1_448, 100, None, 1_000_000_000),
        ] {
            let mut p = Pacer::default();
            p.sent(1000, 10_000, iv);
            let cached = p.cached_rate;
            p.sent(1000, 5_000, iv);
            assert!(cached != 0 && p.cached_rate == cached && p.debt == 15_000 * FRACTION);
            for dt in [0u64, 1, 2, 3, 7, 100, 9_999, 1_000_000, 1_000_000_000, u64::MAX - 1000] {
                let now = 1000 + dt;
                let exact_debt = p.debt.saturating_sub((u128::from(dt) * SQUARED) / iv);
                let ex = exact_debt.saturating_sub((burst as u128 - mss as u128) * FRACTION);
                let exact_dl = (ex != 0).then(|| now.saturating_add(ex.saturating_mul(iv).div_ceil(SQUARED).min(u64::MAX as u128) as u64));
                assert_eq!((p.debt_at(now), p.deadline(now, burst, mss)), (exact_debt, exact_dl));
            }
            if let Some(wake) = p.deadline(1000, burst, mss) && wake < u64::MAX {
                assert_eq!(p.deadline(wake, burst, mss), None);
                if wake > 1000 && iv >= FRACTION { assert!(p.deadline(wake - 1, burst, mss).is_some()); }
            }
            let huge = Pacer { debt: u128::MAX, at: 0, interval: iv, cached_rate: pack_reciprocal(iv) };
            for dt in [1u64, 1_000_000, 1u64 << 48, u64::MAX] {
                assert_eq!(huge.debt_at(dt), u128::MAX - (u128::from(dt) * SQUARED) / iv);
            }
            if iv <= (1u128 << 64) { assert_eq!(p.debt_at(u64::MAX), 0); }
        }
    }
}
