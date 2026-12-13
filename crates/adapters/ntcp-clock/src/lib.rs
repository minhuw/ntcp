//! Characterized Linux UTC source for IPv4 Timestamp values (RFC 791 section
//! 3.1; RFC 1122 sections 3.2.1.8 and 3.2.2.8) and Linux `CLOCK_BOOTTIME`
//! transport clock in [`transport`].

#[cfg(test)]
mod tests;
mod transport;

pub use transport::{BootId, Characterization, TransportClock, TransportError, TransportSample};

const NONSTANDARD: u32 = 0x8000_0000;
const MAX_ERROR_LIMIT_US: i64 = 16_000_000;
const ACQUISITION_LIMIT_NS: i128 = 64_000_000;
pub(crate) const NANOS_PER_SECOND: i128 = 1_000_000_000;
const SECONDS_PER_DAY: i64 = 86_400;

/// A clock read by the acquisition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock { Boottime, Monotonic, Realtime }

/// One `clock_gettime` reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timespec { pub seconds: i64, pub nanoseconds: i64 }

impl Timespec {
    pub(crate) fn checked_nanos(self) -> Option<i128> {
        (0..NANOS_PER_SECOND)
            .contains(&i128::from(self.nanoseconds))
            .then(|| i128::from(self.seconds) * NANOS_PER_SECOND + i128::from(self.nanoseconds))
    }

    pub(crate) fn nanos(self) -> i128 { i128::from(self.seconds) * NANOS_PER_SECOND + i128::from(self.nanoseconds) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KernelTime { state: i32, status: i32, maxerror: i64, seconds: i64, fraction: i64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Facts {
    boottime_before: Result<Timespec, i32>,
    monotonic_before: Result<Timespec, i32>,
    adjtimex: Result<KernelTime, i32>,
    realtime_after: Result<Timespec, i32>,
    boottime_after: Result<Timespec, i32>,
}

/// One emitted IPv4 Timestamp value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample { pub value: u32 }

/// Characterized Linux UTC provider. Holds only suspend-continuity state.
#[derive(Debug, Default)]
pub struct UtcClock { continuity: Continuity }

impl UtcClock {
    pub fn new() -> Self { Self::default() }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
    //# the ICMP Timestamp message.
    /// One acquisition; emits `elapsed_ms | 0x8000_0000` when not standard UTC.
    pub fn sample(&mut self, elapsed_ms: u64) -> Sample { self.sample_facts(&acquire_utc(), elapsed_ms) }

    fn sample_facts(&mut self, facts: &Facts, elapsed_ms: u64) -> Sample {
        Sample { value: self.continuity.classify(facts).unwrap_or(elapsed_ms as u32 | NONSTANDARD) }
    }
}

#[derive(Debug, Default)]
struct Continuity { sleep_offset_bound_ns: i128, previous_maxerror: Option<i64>, awaiting_write: bool }

impl Continuity {
    fn classify(&mut self, facts: &Facts) -> Option<u32> {
        self.observe(facts);
        let k = facts.adjtimex.ok()?;
        if is_error_status(k.status)
            || !matches!(k.state, libc::TIME_OK | libc::TIME_INS | libc::TIME_DEL | libc::TIME_WAIT)
            || !(0..=MAX_ERROR_LIMIT_US).contains(&k.maxerror)
        {
            return None;
        }
        let unit_ns = if k.status & libc::STA_NANO != 0 { 1 } else { 1_000 };
        let returned_ns = returned_nanos(&k)?;
        let (before, _, realtime, after) = (
            facts.boottime_before.ok()?.checked_nanos()?,
            facts.monotonic_before.ok()?.checked_nanos()?,
            facts.realtime_after.ok()?.checked_nanos()?,
            facts.boottime_after.ok()?.checked_nanos()?,
        );
        let (width_ns, lag_ns) = (after - before, realtime - returned_ns);
        if !(0..=ACQUISITION_LIMIT_NS).contains(&width_ns)
            || !(0..=width_ns + unit_ns - 1).contains(&lag_ns)
            || self.awaiting_write
        {
            return None;
        }
        let per_ms = if k.status & libc::STA_NANO != 0 { 1_000_000 } else { 1_000 };
        let ms = k.seconds.rem_euclid(SECONDS_PER_DAY).checked_mul(1_000)?
            .checked_add(k.fraction.checked_div(per_ms)?)?;
        u32::try_from(ms).ok()
    }

    fn observe(&mut self, facts: &Facts) {
        let maxerror = facts.adjtimex.ok().map(|k| k.maxerror);
        let wrote = matches!(
            (self.previous_maxerror, maxerror),
            (Some(prev), Some(cur)) if (0..=MAX_ERROR_LIMIT_US).contains(&prev) && cur < prev
        );
        let slept = match (
            facts.boottime_before.ok().and_then(Timespec::checked_nanos),
            facts.monotonic_before.ok().and_then(Timespec::checked_nanos),
            facts.boottime_after.ok().and_then(Timespec::checked_nanos),
        ) {
            (Some(b), Some(m), Some(a)) if (0..=ACQUISITION_LIMIT_NS).contains(&(a - b)) => {
                let (off, width) = (b - m, a - b);
                let slept = off > self.sleep_offset_bound_ns;
                self.sleep_offset_bound_ns = off + width;
                slept
            }
            _ => false,
        };
        if slept { self.awaiting_write = true; } else if wrote { self.awaiting_write = false; }
        self.previous_maxerror = maxerror;
    }
}

/// `kernel/time/ntp.c` `is_error_status`.
fn is_error_status(s: i32) -> bool {
    s & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0
        || (s & (libc::STA_PPSFREQ | libc::STA_PPSTIME) != 0 && s & libc::STA_PPSSIGNAL == 0)
        || s & (libc::STA_PPSTIME | libc::STA_PPSJITTER) == libc::STA_PPSTIME | libc::STA_PPSJITTER
        || (s & libc::STA_PPSFREQ != 0 && s & (libc::STA_PPSWANDER | libc::STA_PPSERROR) != 0)
}

fn returned_nanos(k: &KernelTime) -> Option<i128> {
    let unit = if k.status & libc::STA_NANO != 0 { 1 } else { 1_000 };
    let frac = i128::from(k.fraction);
    (0..NANOS_PER_SECOND / unit).contains(&frac).then(|| i128::from(k.seconds) * NANOS_PER_SECOND + frac * unit)
}

pub(crate) fn clock_gettime(clock: Clock) -> Result<Timespec, i32> {
    let id = match clock { Clock::Boottime => libc::CLOCK_BOOTTIME, Clock::Monotonic => libc::CLOCK_MONOTONIC, Clock::Realtime => libc::CLOCK_REALTIME };
    // SAFETY: timespec is plain data; valid writable pointer passed to clock_gettime.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 { return Err(errno()); }
    Ok(Timespec { seconds: i64::from(ts.tv_sec), nanoseconds: i64::from(ts.tv_nsec) })
}

fn adjtimex() -> Result<KernelTime, i32> {
    // SAFETY: timex is plain data; modes == 0 only reads kernel state.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let state = unsafe { libc::adjtimex(&mut tx) };
    if state == -1 { return Err(errno()); }
    Ok(KernelTime { state, status: tx.status, maxerror: i64::from(tx.maxerror), seconds: i64::from(tx.time.tv_sec), fraction: i64::from(tx.time.tv_usec) })
}

fn acquire_utc() -> Facts {
    Facts {
        boottime_before: clock_gettime(Clock::Boottime), monotonic_before: clock_gettime(Clock::Monotonic),
        adjtimex: adjtimex(), realtime_after: clock_gettime(Clock::Realtime), boottime_after: clock_gettime(Clock::Boottime),
    }
}

pub(crate) fn errno() -> i32 { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) }
