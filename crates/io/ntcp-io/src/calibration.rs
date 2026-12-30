//! Device-to-caller clock conversion fitted from paired samples. Pure Rust,
//! backend-independent: the host pairs its own clock reading with a device
//! clock read (e.g. `Port::read_clock`) and feeds both here. No nominal device
//! frequency is assumed; rate and offset both come from the samples.

use std::{collections::VecDeque, fmt};

/// Largest accepted window. Each sample re-fits over all pairs in the window
/// (Theil-Sen is quadratic), so this bounds the per-sample cost.
pub const MAX_CALIBRATION_WINDOW: usize = 128;

// Two points always fit exactly and give no residual, so a fit needs a third.
const MIN_FIT_SAMPLES: usize = 3;

// Three samples cannot expose an outlier: the robust line runs through two of
// them (the median of three slopes is one pair's, and the median intercept is
// that pair's), so their median deviation is zero and any noise on the third
// would reject it, leaving too few to fit. From four samples on, only samples
// above the median deviation can be rejected, which leaves at least three.
const MIN_ROBUST_SAMPLES: usize = 4;

/// One paired reading for `ClockCalibration::push`: `reads` device clock
/// reads (at least one), each between two caller clock reads, keeping the
/// most tightly bracketed and the midpoint of its bracket as caller time. An
/// interrupt or preemption between the reads widens a bracket and moves its
/// midpoint, so the narrowest bracket best dates the device read.
pub fn bracketed_reading<E>(
    reads: usize,
    mut caller: impl FnMut() -> u64,
    mut device: impl FnMut() -> Result<u64, E>,
) -> Result<(u64, u64), E> {
    let mut best: Option<(u64, u64, u64)> = None;
    for _ in 0..reads.max(1) {
        let before = caller();
        let ticks = device()?;
        let width = caller().saturating_sub(before);
        if best.is_none_or(|(narrowest, _, _)| width < narrowest) {
            best = Some((width, before.saturating_add(width / 2), ticks));
        }
    }
    let (_, caller, device) = best.unwrap();
    Ok((caller, device))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalibrationError {
    /// Window outside `3..=MAX_CALIBRATION_WINDOW`.
    InvalidWindow,
    /// The device ticks did not increase, or the caller clock went backwards,
    /// relative to the newest accepted sample. The sample was not recorded.
    /// A counter wrap or device reset also lands here; `reset()` to restart.
    NonMonotonic,
}

impl fmt::Display for CalibrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWindow => "calibration window outside 3..=128 samples",
            Self::NonMonotonic => "non-monotonic clock calibration sample",
        })
    }
}

impl std::error::Error for CalibrationError {}

/// Linear model `caller = anchor_caller + offset + rate * (device - anchor_device)`,
/// anchored at the newest sample so window-local deltas keep f64 precision.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClockFit {
    rate: f64,
    offset: f64,
    anchor_device: u64,
    anchor_caller: u64,
    residual_rms: f64,
    max_residual: f64,
    rate_stderr: f64,
    inliers: usize,
    outliers: usize,
}

impl ClockFit {
    /// Caller ticks per device tick.
    pub fn rate(&self) -> f64 {
        self.rate
    }
    /// RMS residual of the samples used by the fit, in caller ticks.
    pub fn residual_rms(&self) -> f64 {
        self.residual_rms
    }
    /// Largest absolute residual of the samples used by the fit, in caller ticks.
    pub fn max_residual(&self) -> f64 {
        self.max_residual
    }
    /// Standard error of `rate()`.
    pub fn rate_stderr(&self) -> f64 {
        self.rate_stderr
    }
    pub fn inliers(&self) -> usize {
        self.inliers
    }
    /// Samples in the window excluded as outliers.
    pub fn outliers(&self) -> usize {
        self.outliers
    }
    /// Newest sample's device ticks; conversion error grows with distance from it.
    pub fn anchor_device(&self) -> u64 {
        self.anchor_device
    }

    /// None when the result is outside u64 (e.g. before the caller epoch).
    pub fn to_caller(&self, device_ticks: u64) -> Option<u64> {
        let delta = (i128::from(device_ticks) - i128::from(self.anchor_device)) as f64;
        let caller = (self.offset + self.rate * delta).round();
        if !caller.is_finite() || caller.abs() > u64::MAX as f64 {
            return None;
        }
        u64::try_from(i128::from(self.anchor_caller) + caller as i128).ok()
    }
}

/// Fits rate and offset over a sliding window of `(caller_now, device_ticks)`
/// pairs and re-fits on every accepted sample, so the model follows drift.
/// Robust: a Theil-Sen estimate classifies outliers (beyond 3 robust standard
/// deviations, at least one caller tick), then least squares refines over the
/// inliers. Degenerate windows (too few samples or inliers, non-positive
/// rate) have no fit, so `to_caller` returns None rather than a guess.
#[derive(Clone)]
pub struct ClockCalibration {
    window: usize,
    samples: VecDeque<(u64, u64)>,
    fit: Option<ClockFit>,
    points: Vec<(f64, f64)>,
    scratch: Vec<f64>,
}

impl fmt::Debug for ClockCalibration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClockCalibration")
            .field("window", &self.window)
            .field("samples", &self.samples)
            .field("fit", &self.fit)
            .finish()
    }
}

impl ClockCalibration {
    pub fn new(window: usize) -> Result<Self, CalibrationError> {
        if !(MIN_FIT_SAMPLES..=MAX_CALIBRATION_WINDOW).contains(&window) {
            return Err(CalibrationError::InvalidWindow);
        }
        Ok(Self {
            window,
            samples: VecDeque::with_capacity(window),
            fit: None,
            points: Vec::with_capacity(window),
            // With window >= 3, the slope buffer also fits all intercepts or deviations.
            scratch: Vec::with_capacity(window * (window - 1) / 2),
        })
    }

    pub fn window(&self) -> usize {
        self.window
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn reset(&mut self) {
        self.samples.clear();
        self.fit = None;
    }

    /// Record one paired sample (taken as close together as possible) and
    /// re-fit. Rejected samples leave the window and fit unchanged.
    pub fn push(&mut self, caller_now: u64, device_ticks: u64) -> Result<(), CalibrationError> {
        if let Some(&(caller, device)) = self.samples.back()
            && (device_ticks <= device || caller_now < caller)
        {
            return Err(CalibrationError::NonMonotonic);
        }
        if self.samples.len() == self.window {
            self.samples.pop_front();
        }
        self.samples.push_back((caller_now, device_ticks));
        self.fit = fit(&self.samples, &mut self.points, &mut self.scratch);
        Ok(())
    }

    pub fn fit(&self) -> Option<&ClockFit> {
        self.fit.as_ref()
    }

    pub fn to_caller(&self, device_ticks: u64) -> Option<u64> {
        self.fit.as_ref()?.to_caller(device_ticks)
    }
}

fn median(values: &mut [f64]) -> f64 {
    let middle = values.len() / 2;
    let (_, upper, _) = values.select_nth_unstable_by(middle, f64::total_cmp);
    let upper = *upper;
    if values.len() % 2 == 1 {
        return upper;
    }
    let lower = values[..middle]
        .iter()
        .copied()
        .max_by(f64::total_cmp)
        .unwrap();
    (lower + upper) / 2.0
}

fn fit(
    samples: &VecDeque<(u64, u64)>,
    points: &mut Vec<(f64, f64)>,
    scratch: &mut Vec<f64>,
) -> Option<ClockFit> {
    if samples.len() < MIN_FIT_SAMPLES {
        return None;
    }
    let &(anchor_caller, anchor_device) = samples.back()?;
    points.clear();
    points.extend(samples.iter().map(|&(caller, device)| {
        (
            (i128::from(device) - i128::from(anchor_device)) as f64,
            (i128::from(caller) - i128::from(anchor_caller)) as f64,
        )
    }));
    scratch.clear();
    for (i, &(xi, yi)) in points.iter().enumerate() {
        for &(xj, yj) in &points[i + 1..] {
            // Device ticks strictly increase, so xj > xi.
            scratch.push((yj - yi) / (xj - xi));
        }
    }
    let robust_rate = median(scratch);
    scratch.clear();
    scratch.extend(points.iter().map(|&(x, y)| y - robust_rate * x));
    let robust_offset = median(scratch);
    let deviation = |&(x, y): &(f64, f64)| (y - robust_offset - robust_rate * x).abs();
    // 1.4826 * MAD estimates a normal standard deviation. Integer caller ticks
    // make anything below one tick quantization, not evidence of an outlier.
    let threshold = if points.len() < MIN_ROBUST_SAMPLES {
        f64::INFINITY
    } else {
        scratch.clear();
        scratch.extend(points.iter().map(deviation));
        (3.0 * 1.4826 * median(scratch)).max(1.0)
    };
    // Median selection permutes the deviations. Recompute them in sample order.
    points.retain(|point| deviation(point) <= threshold);
    let inliers = points.as_slice();
    let count = inliers.len();
    if count < MIN_FIT_SAMPLES {
        return None;
    }
    let n = count as f64;
    let mean_x = inliers.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = inliers.iter().map(|p| p.1).sum::<f64>() / n;
    let (sxx, sxy) = inliers.iter().fold((0.0, 0.0), |(sxx, sxy), &(x, y)| {
        let dx = x - mean_x;
        (sxx + dx * dx, sxy + dx * (y - mean_y))
    });
    let rate = sxy / sxx;
    if !(sxx > 0.0 && rate.is_finite() && rate > 0.0) {
        return None;
    }
    let offset = mean_y - rate * mean_x;
    let (squares, max_residual) = inliers.iter().fold((0.0, 0.0f64), |(sum, max), &(x, y)| {
        let residual = y - offset - rate * x;
        (sum + residual * residual, max.max(residual.abs()))
    });
    let residual_rms = (squares / (n - 2.0)).sqrt();
    Some(ClockFit {
        rate,
        offset,
        anchor_device,
        anchor_caller,
        residual_rms,
        max_residual,
        rate_stderr: residual_rms / sxx.sqrt(),
        inliers: count,
        outliers: samples.len() - count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(state: &mut u64, amp: f64) -> f64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        ((z >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) * amp
    }

    fn feed(cal: &mut ClockCalibration, (c0, d0): (u64, u64), rate: f64, step: u64, range: std::ops::Range<u64>, amp: f64, state: &mut u64) {
        for i in range {
            let caller = c0 as f64 + rate * (i * step) as f64 + noise(state, amp);
            cal.push(caller.round() as u64, d0 + i * step).unwrap();
        }
    }

    #[test]
    fn recovers_rate_and_offset_under_noise() {
        let (mut cal, mut state, (c0, d0)) = (ClockCalibration::new(32).unwrap(), 1, (5_000_000_000, 1_234_567_890_123));
        feed(&mut cal, (c0, d0), 6.4, 1_562_500, 0..32, 50.0, &mut state);
        let fit = *cal.fit().unwrap();
        assert!((fit.rate() - 6.4).abs() < 3e-6 && fit.outliers() == 0 && fit.residual_rms() > 0.0 && fit.residual_rms() < 50.0 && fit.max_residual() <= 60.0 && fit.rate_stderr() > 0.0 && fit.rate_stderr() < 1e-6);
        let dev = d0 + 10 * 1_562_500 + 777;
        assert!((cal.to_caller(dev).unwrap() as f64 - (c0 as f64 + 6.4 * (dev - d0) as f64)).abs() < 50.0);
    }

    #[test]
    fn exact_samples_and_narrowest_bracket() {
        let mut cal = ClockCalibration::new(3).unwrap();
        for i in 0..3 { cal.push(1_000 + 3 * i, 10 + i).unwrap(); }
        let fit = cal.fit().unwrap();
        assert_eq!((fit.rate(), fit.residual_rms(), cal.to_caller(20), cal.to_caller(10)), (3.0, 0.0, Some(1_030), Some(1_000)));
        let (mut times, mut ticks, mut calls) = ([0, 10, 20, 90, 100, 104, 110, 130].into_iter(), 0.., 0);
        assert_eq!(bracketed_reading::<()>(4, || times.next().unwrap(), || Ok(ticks.next().unwrap())), Ok((102, 2)));
        assert_eq!(bracketed_reading(3, || 0, || Err::<u64, _>("unreadable")), Err("unreadable"));
        assert_eq!(bracketed_reading::<()>(0, || 5, || { calls += 1; Ok(9) }), Ok((5, 9)));
        assert_eq!(calls, 1);
    }

    #[test]
    fn outlier_rejection_and_small_windows() {
        let mut cal = ClockCalibration::new(3).unwrap();
        for (c, d) in [(0, 0), (100_000_020, 7_812_500), (199_999_970, 15_625_000)] { cal.push(c, d).unwrap(); }
        let fit = cal.fit().unwrap();
        assert!((fit.inliers(), fit.outliers()) == (3, 0) && (fit.rate() - 12.8).abs() < 1e-5 && fit.max_residual() > 1.0 && fit.max_residual() < 50.0);
        cal = ClockCalibration::new(4).unwrap();
        for (c, d) in [(0, 0), (100_000_020, 7_812_500), (199_999_970, 15_625_000), (300_400_000, 23_437_500)] { cal.push(c, d).unwrap(); }
        assert!(cal.fit().unwrap().inliers() >= 3);

        let (mut cal, mut state, origin) = (ClockCalibration::new(16).unwrap(), 7, (1_000_000, 1_000));
        feed(&mut cal, origin, 2.5, 1_000_000, 0..8, 2.0, &mut state);
        cal.push(1_000_000 + 20_000_000 + 400_000, 1_000 + 8_000_000).unwrap();
        feed(&mut cal, origin, 2.5, 1_000_000, 9..16, 2.0, &mut state);
        let fit = cal.fit().unwrap();
        assert!((fit.outliers(), fit.inliers()) == (1, 15) && (fit.rate() - 2.5).abs() < 1e-6 && fit.max_residual() < 3.0);
        assert!(cal.to_caller(1_000 + 8_000_000).unwrap().abs_diff(21_000_000) <= 3);
    }

    #[test]
    fn refits_after_drift_and_rejects_non_monotonic_or_degenerate() {
        let (mut cal, mut state, step) = (ClockCalibration::new(8).unwrap(), 3, 1_000_000_000);
        feed(&mut cal, (0, 0), 1.0, step, 0..8, 0.0, &mut state);
        assert!((cal.fit().unwrap().rate() - 1.0).abs() < 1e-12);
        let rate = 1.0 / 1.0001;
        feed(&mut cal, (7 * step, 7 * step), rate, step, 1..9, 0.0, &mut state);
        let fit = cal.fit().unwrap();
        assert!(fit.inliers() == 8 && (fit.rate() - rate).abs() < 1e-9);
        let (dev, exp) = (7 * step + 8 * step + step / 2, (7 * step) as f64 + rate * (8 * step + step / 2) as f64);
        assert!((cal.to_caller(dev).unwrap() as f64 - exp).abs() <= 2.0);

        let mut mono = ClockCalibration::new(4).unwrap();
        for i in 1..=3 { mono.push(100 * i, 1_000 * i).unwrap(); }
        let before = *mono.fit().unwrap();
        for (c, d) in [(400, 3_000), (400, 2_999), (299, 4_000), (400, 0)] {
            assert_eq!(mono.push(c, d), Err(CalibrationError::NonMonotonic));
        }
        assert_eq!((mono.len(), mono.fit()), (3, Some(&before)));
        mono.push(300, 3_001).unwrap();

        assert_eq!((ClockCalibration::new(2).unwrap_err(), ClockCalibration::new(MAX_CALIBRATION_WINDOW + 1).unwrap_err()),
            (CalibrationError::InvalidWindow, CalibrationError::InvalidWindow));
        let mut deg = ClockCalibration::new(MAX_CALIBRATION_WINDOW).unwrap();
        assert!(deg.is_empty() && deg.to_caller(0).is_none());
        deg.push(10, 10).unwrap();
        deg.push(20, 20).unwrap();
        assert!(deg.fit().is_none() && deg.to_caller(15).is_none());
        let mut stuck = ClockCalibration::new(4).unwrap();
        for d in 1..=4 { stuck.push(500, d).unwrap(); }
        assert!(stuck.fit().is_none() && stuck.to_caller(2).is_none());
        stuck.reset();
        assert!(stuck.is_empty() && stuck.fit().is_none());
    }

    #[test]
    fn u64_edges() {
        let (mut cal, top) = (ClockCalibration::new(4).unwrap(), u64::MAX - 4_000);
        for i in 0..4 { cal.push(10 + 2 * i * 1_000, top + i * 1_000).unwrap(); }
        assert_eq!((cal.fit().unwrap().rate(), cal.to_caller(top), cal.to_caller(top + 3_000), cal.to_caller(u64::MAX), cal.to_caller(top - 5), cal.to_caller(top - 6), cal.to_caller(0)),
            (2.0, Some(10), Some(6_010), Some(8_010), Some(0), None, None));
        assert_eq!(cal.push(9_000, 5), Err(CalibrationError::NonMonotonic));

        let (mut high, ctop) = (ClockCalibration::new(3).unwrap(), u64::MAX - 300);
        for i in 0..3 { high.push(ctop + 100 * i, 7 + i).unwrap(); }
        assert_eq!((high.to_caller(9), high.to_caller(10), high.to_caller(11), high.to_caller(u64::MAX)), (Some(u64::MAX - 100), Some(u64::MAX), None, None));

        let mut wide = ClockCalibration::new(3).unwrap();
        for (c, d) in [(0, 0), (1, u64::MAX / 2), (2, u64::MAX - 1)] { wide.push(c, d).unwrap(); }
        let fit = wide.fit().unwrap();
        assert!(fit.rate() > 0.0 && fit.rate().is_finite() && wide.to_caller(u64::MAX - 1) == Some(2) && wide.to_caller(0) == Some(0));
    }
}
