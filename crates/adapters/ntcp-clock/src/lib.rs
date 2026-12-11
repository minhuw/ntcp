//! Characterized Linux UTC source for IPv4 Timestamp values (RFC 791
//! section 3.1; RFC 1122 sections 3.2.1.8 and 3.2.2.8) and Linux transport
//! clock (`CLOCK_BOOTTIME` microseconds) in [`transport`].

#[cfg(test)]
mod tests;
mod transport;

pub use transport::{BootId, Characterization, TransportClock, TransportError, TransportSample};

/// RFC 791 section 3.1: a time that is not standard UTC milliseconds since
/// midnight is marked by setting the high-order bit.
const NONSTANDARD: u32 = 0x8000_0000;
/// `NTP_PHASE_LIMIT` in microseconds: `(MAXPHASE / NSEC_PER_USEC) << 5`.
const MAX_ERROR_LIMIT_US: i64 = 16_000_000;
/// 2^6 ms, the RFC 1122 3.2.2.8(a) allowance of undefined low-order bits.
const ACQUISITION_LIMIT_NS: i128 = 64_000_000;
pub(crate) const NANOS_PER_SECOND: i128 = 1_000_000_000;
const SECONDS_PER_DAY: i64 = 86_400;

/// A clock read by the acquisition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    Boottime,
    Monotonic,
    Realtime,
}

/// One `clock_gettime` reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timespec {
    pub seconds: i64,
    pub nanoseconds: i64,
}

impl Timespec {
    pub(crate) fn nanos(self) -> i128 {
        i128::from(self.seconds) * NANOS_PER_SECOND + i128::from(self.nanoseconds)
    }
}

/// One read-only `adjtimex` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KernelTime {
    state: i32,
    status: i32,
    maxerror: i64,
    seconds: i64,
    fraction: i64,
}

/// Raw readings of one UTC acquisition, in acquisition order.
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
pub struct Sample {
    pub value: u32,
}

/// Characterized Linux UTC provider. Holds only suspend-continuity state.
#[derive(Debug, Default)]
pub struct UtcClock {
    continuity: Continuity,
}

impl UtcClock {
    pub fn new() -> Self {
        Self::default()
    }

    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
    //# the ICMP Timestamp message.
    /// One acquisition. `elapsed_ms` is the embedding's monotonic elapsed
    /// time, emitted with the high-order bit set when the sample is not
    /// standard.
    pub fn sample(&mut self, elapsed_ms: u64) -> Sample {
        self.sample_facts(&acquire_utc(), elapsed_ms)
    }

    fn sample_facts(&mut self, facts: &Facts, elapsed_ms: u64) -> Sample {
        let value = self
            .continuity
            .classify(facts)
            .unwrap_or(elapsed_ms as u32 | NONSTANDARD);
        Sample { value }
    }
}

#[derive(Debug, Default)]
struct Continuity {
    /// Upper bound of the sleep offset (`BOOTTIME - MONOTONIC`) at the previous
    /// measurable sample; zero at boot.
    sleep_offset_bound_ns: i128,
    /// Maximum error of the previous sample, if its `adjtimex` call succeeded.
    previous_maxerror: Option<i64>,
    /// A possible suspend was seen and no later daemon write yet.
    awaiting_write: bool,
}

impl Continuity {
    fn classify(&mut self, facts: &Facts) -> Option<u32> {
        self.observe(facts);
        let kernel = facts.adjtimex.ok()?;
        if is_error_status(kernel.status)
            || !matches!(
                kernel.state,
                libc::TIME_OK | libc::TIME_INS | libc::TIME_DEL | libc::TIME_WAIT
            )
            || !(0..=MAX_ERROR_LIMIT_US).contains(&kernel.maxerror)
        {
            return None;
        }
        let unit_ns = fraction_unit_ns(kernel.status);
        let returned_ns = returned_nanos(&kernel)?;
        let before = facts.boottime_before.ok()?;
        facts.monotonic_before.ok()?;
        let realtime = facts.realtime_after.ok()?;
        let after = facts.boottime_after.ok()?;
        let width_ns = after.nanos() - before.nanos();
        if !(0..=ACQUISITION_LIMIT_NS).contains(&width_ns) {
            return None;
        }
        let lag_ns = realtime.nanos() - returned_ns;
        if !(0..=width_ns + unit_ns - 1).contains(&lag_ns) || self.awaiting_write {
            return None;
        }
        milliseconds_since_midnight(&kernel)
    }

    /// Suspend continuity, updated by every sample.
    fn observe(&mut self, facts: &Facts) {
        let maxerror = facts.adjtimex.ok().map(|kernel| kernel.maxerror);
        let daemon_wrote = matches!(
            (self.previous_maxerror, maxerror),
            (Some(previous), Some(current))
                if (0..=MAX_ERROR_LIMIT_US).contains(&previous) && current < previous
        );
        let slept = match sleep_offset(facts) {
            Some((offset_ns, width_ns)) if (0..=ACQUISITION_LIMIT_NS).contains(&width_ns) => {
                let slept = offset_ns > self.sleep_offset_bound_ns;
                self.sleep_offset_bound_ns = offset_ns + width_ns;
                slept
            }
            _ => false,
        };
        if slept {
            self.awaiting_write = true;
        } else if daemon_wrote {
            self.awaiting_write = false;
        }
        self.previous_maxerror = maxerror;
    }
}

fn sleep_offset(facts: &Facts) -> Option<(i128, i128)> {
    let before = facts.boottime_before.ok()?.nanos();
    let monotonic = facts.monotonic_before.ok()?.nanos();
    let after = facts.boottime_after.ok()?.nanos();
    Some((before - monotonic, after - before))
}

/// `kernel/time/ntp.c` `is_error_status`.
fn is_error_status(status: i32) -> bool {
    status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0
        || status & (libc::STA_PPSFREQ | libc::STA_PPSTIME) != 0
            && status & libc::STA_PPSSIGNAL == 0
        || status & (libc::STA_PPSTIME | libc::STA_PPSJITTER)
            == libc::STA_PPSTIME | libc::STA_PPSJITTER
        || status & libc::STA_PPSFREQ != 0
            && status & (libc::STA_PPSWANDER | libc::STA_PPSERROR) != 0
}

fn fraction_unit_ns(status: i32) -> i128 {
    if status & libc::STA_NANO != 0 { 1 } else { 1_000 }
}

fn returned_nanos(kernel: &KernelTime) -> Option<i128> {
    let unit_ns = fraction_unit_ns(kernel.status);
    let fraction = i128::from(kernel.fraction);
    if !(0..NANOS_PER_SECOND / unit_ns).contains(&fraction) {
        return None;
    }
    Some(i128::from(kernel.seconds) * NANOS_PER_SECOND + fraction * unit_ns)
}

fn milliseconds_since_midnight(kernel: &KernelTime) -> Option<u32> {
    let per_ms = if kernel.status & libc::STA_NANO != 0 { 1_000_000 } else { 1_000 };
    let ms = kernel
        .seconds
        .rem_euclid(SECONDS_PER_DAY)
        .checked_mul(1_000)?
        .checked_add(kernel.fraction.checked_div(per_ms)?)?;
    u32::try_from(ms).ok()
}

pub(crate) fn clock_gettime(clock: Clock) -> Result<Timespec, i32> {
    let id = match clock {
        Clock::Boottime => libc::CLOCK_BOOTTIME,
        Clock::Monotonic => libc::CLOCK_MONOTONIC,
        Clock::Realtime => libc::CLOCK_REALTIME,
    };
    // SAFETY: timespec is plain data; all-zero is a valid value.
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `ts` is a valid, writable timespec for the call.
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return Err(errno());
    }
    Ok(Timespec {
        seconds: i64::from(ts.tv_sec),
        nanoseconds: i64::from(ts.tv_nsec),
    })
}

fn adjtimex() -> Result<KernelTime, i32> {
    // SAFETY: timex is plain data; modes == 0 only reads kernel state.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: `tx` is a valid, writable timex for the call.
    let state = unsafe { libc::adjtimex(&mut tx) };
    if state == -1 {
        return Err(errno());
    }
    Ok(KernelTime {
        state,
        status: tx.status,
        maxerror: i64::from(tx.maxerror),
        seconds: i64::from(tx.time.tv_sec),
        fraction: i64::from(tx.time.tv_usec),
    })
}

fn acquire_utc() -> Facts {
    Facts {
        boottime_before: clock_gettime(Clock::Boottime),
        monotonic_before: clock_gettime(Clock::Monotonic),
        adjtimex: adjtimex(),
        realtime_after: clock_gettime(Clock::Realtime),
        boottime_after: clock_gettime(Clock::Boottime),
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}
