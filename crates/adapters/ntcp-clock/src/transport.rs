//! Linux transport time: non-coarse `CLOCK_BOOTTIME` in microseconds,
//! tracking suspended time via `CLOCK_BOOTTIME - CLOCK_MONOTONIC` and the
//! kernel boot identifier (`/proc/sys/kernel/random/boot_id`).

use std::fmt;

use crate::{Clock, NANOS_PER_SECOND, Timespec, clock_gettime};

const NANOS_PER_MICROSECOND: i128 = 1_000;
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The kernel's boot identifier, a random UUID fixed for one boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootId([u8; 16]);

impl BootId {
    /// Canonical kernel format: 36 lowercase hex chars with hyphens at 8, 13, 18, 23.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.as_bytes();
        if text.len() != 36 {
            return None;
        }
        let mut digits = text.iter().enumerate().filter_map(|(index, &byte)| {
            let hyphen = matches!(index, 8 | 13 | 18 | 23);
            match (hyphen, byte) {
                (true, b'-') => None,
                (false, b'0'..=b'9') => Some(Some(byte - b'0')),
                (false, b'a'..=b'f') => Some(Some(byte - b'a' + 10)),
                _ => Some(None),
            }
        });
        let mut id = [0; 16];
        for byte in &mut id {
            *byte = digits.next()?? << 4 | digits.next()??;
        }
        (text.iter().filter(|&&byte| byte == b'-').count() == 4).then_some(Self(id))
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Boot identity recorded when [`TransportClock`] was created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Characterization {
    pub boot_id: BootId,
}

/// One transport time sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportSample {
    /// `CLOCK_BOOTTIME` in microseconds.
    pub ticks: u64,
    /// Microseconds of the growth since the previous sample substantiated as
    /// suspended; zero for the provider's first sample.
    pub suspended: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// `clock_gettime` failed.
    ClockRead { clock: Clock, errno: i32 },
    /// A reading outside the range of microsecond ticks.
    OutOfRange { clock: Clock, reading: Timespec },
    /// A reading below an earlier one of the same clock.
    Decreased {
        clock: Clock,
        previous_ns: i128,
        current_ns: i128,
    },
    /// The boot id file could not be read.
    BootIdRead { errno: i32 },
    /// The boot id file does not hold one canonical boot id.
    BootIdMalformed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ClockRead { clock, errno } => write!(f, "reading {clock:?}: errno {errno}"),
            Self::OutOfRange { clock, reading } => {
                write!(f, "{clock:?} reading out of range: {reading:?}")
            }
            Self::Decreased {
                clock,
                previous_ns,
                current_ns,
            } => write!(
                f,
                "{clock:?} decreased from {previous_ns} to {current_ns} ns"
            ),
            Self::BootIdRead { errno } => write!(f, "reading {BOOT_ID_PATH}: errno {errno}"),
            Self::BootIdMalformed => write!(f, "malformed {BOOT_ID_PATH}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// The three reads of one sample, in acquisition order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Readings {
    monotonic_before: Timespec,
    boottime: Timespec,
    monotonic_after: Timespec,
}

/// The accepted sample the next one is measured against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reference {
    boottime_ns: i128,
    monotonic_ns: i128,
    /// Upper bound of the sleep offset at the BOOTTIME read.
    offset_ns: i128,
}

/// Linux `CLOCK_BOOTTIME` transport clock provider.
#[derive(Debug)]
pub struct TransportClock {
    characterization: Characterization,
    reference: Option<Reference>,
}

impl TransportClock {
    pub fn new() -> Result<Self, TransportError> {
        let raw = std::fs::read(BOOT_ID_PATH).map_err(|error| TransportError::BootIdRead {
            errno: error.raw_os_error().unwrap_or(libc::EIO),
        })?;
        let boot_id = parse_boot_id(&raw).ok_or(TransportError::BootIdMalformed)?;
        Ok(Self {
            characterization: Characterization { boot_id },
            reference: None,
        })
    }

    pub fn characterization(&self) -> &Characterization {
        &self.characterization
    }

    //= https://www.rfc-editor.org/rfc/rfc6191#section-1
    //= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
    //# For the purpose of PAWS, the timestamps sent on a connection are
    //# required to be monotonically increasing.
    /// One acquisition.
    pub fn sample(&mut self) -> Result<TransportSample, TransportError> {
        let read = |clock| {
            clock_gettime(clock).map_err(|errno| TransportError::ClockRead { clock, errno })
        };
        let readings = Readings {
            monotonic_before: read(Clock::Monotonic)?,
            boottime: read(Clock::Boottime)?,
            monotonic_after: read(Clock::Monotonic)?,
        };
        self.sample_readings(readings)
    }

    fn sample_readings(&mut self, readings: Readings) -> Result<TransportSample, TransportError> {
        let (sample, reference) = advance(self.reference, readings)?;
        self.reference = Some(reference);
        Ok(sample)
    }
}

fn nanos(clock: Clock, reading: Timespec) -> Result<i128, TransportError> {
    if reading.seconds < 0 || !(0..NANOS_PER_SECOND).contains(&i128::from(reading.nanoseconds)) {
        return Err(TransportError::OutOfRange { clock, reading });
    }
    Ok(reading.nanos())
}

fn not_below(clock: Clock, previous_ns: i128, current_ns: i128) -> Result<(), TransportError> {
    if current_ns < previous_ns {
        return Err(TransportError::Decreased {
            clock,
            previous_ns,
            current_ns,
        });
    }
    Ok(())
}

fn advance(
    previous: Option<Reference>,
    readings: Readings,
) -> Result<(TransportSample, Reference), TransportError> {
    let before = nanos(Clock::Monotonic, readings.monotonic_before)?;
    let boottime = nanos(Clock::Boottime, readings.boottime)?;
    let after = nanos(Clock::Monotonic, readings.monotonic_after)?;
    not_below(Clock::Monotonic, before, after)?;
    let ticks = u64::try_from(boottime / NANOS_PER_MICROSECOND).map_err(|_| {
        TransportError::OutOfRange {
            clock: Clock::Boottime,
            reading: readings.boottime,
        }
    })?;
    let mut suspended = 0;
    if let Some(previous) = previous {
        not_below(Clock::Boottime, previous.boottime_ns, boottime)?;
        not_below(Clock::Monotonic, previous.monotonic_ns, before)?;
        let growth = (boottime - after - previous.offset_ns).max(0);
        suspended = (growth / NANOS_PER_MICROSECOND) as u64;
    }
    Ok((
        TransportSample { ticks, suspended },
        Reference {
            boottime_ns: boottime,
            monotonic_ns: after,
            offset_ns: boottime - before,
        },
    ))
}

fn parse_boot_id(text: &[u8]) -> Option<BootId> {
    BootId::parse(std::str::from_utf8(text).ok()?.strip_suffix('\n')?)
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
