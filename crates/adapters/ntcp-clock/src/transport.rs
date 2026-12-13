//! Linux transport time: non-coarse `CLOCK_BOOTTIME` in microseconds, tracking
//! suspended time via `CLOCK_BOOTTIME - CLOCK_MONOTONIC` and kernel `boot_id`.

use crate::{Clock, NANOS_PER_SECOND, Timespec, clock_gettime};
use std::fmt;

const NANOS_PER_MICROSECOND: i128 = 1_000;
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The kernel's boot identifier, a random UUID fixed for one boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootId([u8; 16]);

impl BootId {
    /// Canonical kernel format: 36 lowercase hex chars with hyphens at 8, 13, 18, 23.
    pub fn parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') { return None; }
        let hex = |c: u8| match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10), _ => None };
        let mut nibbles = b.iter().enumerate().filter(|&(i, _)| !matches!(i, 8 | 13 | 18 | 23)).map(|(_, &c)| hex(c));
        let mut id = [0; 16];
        for byte in &mut id { *byte = nibbles.next()?? << 4 | nibbles.next()??; }
        Some(Self(id))
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) { f.write_str("-")?; }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Boot identity recorded when [`TransportClock`] was created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Characterization { pub boot_id: BootId }

/// One transport time sample (`CLOCK_BOOTTIME` and substantiated suspended us).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportSample { pub ticks: u64, pub suspended: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    ClockRead { clock: Clock, errno: i32 },
    OutOfRange { clock: Clock, reading: Timespec },
    Decreased { clock: Clock, previous_ns: i128, current_ns: i128 },
    BootIdRead { errno: i32 },
    BootIdMalformed,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ClockRead { clock, errno } => write!(f, "reading {clock:?}: errno {errno}"),
            Self::OutOfRange { clock, reading } => write!(f, "{clock:?} reading out of range: {reading:?}"),
            Self::Decreased { clock, previous_ns, current_ns } => {
                write!(f, "{clock:?} decreased from {previous_ns} to {current_ns} ns")
            }
            Self::BootIdRead { errno } => write!(f, "reading {BOOT_ID_PATH}: errno {errno}"),
            Self::BootIdMalformed => write!(f, "malformed {BOOT_ID_PATH}"),
        }
    }
}

impl std::error::Error for TransportError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Readings { monotonic_before: Timespec, boottime: Timespec, monotonic_after: Timespec }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reference { boottime_ns: i128, monotonic_ns: i128, offset_ns: i128 }

/// Linux `CLOCK_BOOTTIME` transport clock provider.
#[derive(Debug)]
pub struct TransportClock { characterization: Characterization, reference: Option<Reference> }

impl TransportClock {
    pub fn new() -> Result<Self, TransportError> {
        // Direct Linux syscalls so LD_PRELOAD socket interposition never re-enters libc I/O.
        let boot_id = read_boot_id()?;
        Ok(Self { characterization: Characterization { boot_id }, reference: None })
    }

    pub fn characterization(&self) -> &Characterization { &self.characterization }

    //= https://www.rfc-editor.org/rfc/rfc6191#section-1
    //= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
    //# For the purpose of PAWS, the timestamps sent on a connection are
    //# required to be monotonically increasing.
    pub fn sample(&mut self) -> Result<TransportSample, TransportError> {
        let read = |clock| clock_gettime(clock).map_err(|errno| TransportError::ClockRead { clock, errno });
        self.sample_readings(Readings {
            monotonic_before: read(Clock::Monotonic)?,
            boottime: read(Clock::Boottime)?,
            monotonic_after: read(Clock::Monotonic)?,
        })
    }

    fn sample_readings(&mut self, r: Readings) -> Result<TransportSample, TransportError> {
        let nanos = |clock, reading: Timespec| {
            if reading.seconds < 0 || !(0..NANOS_PER_SECOND).contains(&i128::from(reading.nanoseconds)) {
                return Err(TransportError::OutOfRange { clock, reading });
            }
            Ok(reading.nanos())
        };
        let not_below = |clock, previous_ns, current_ns| {
            (current_ns >= previous_ns).then_some(()).ok_or(TransportError::Decreased { clock, previous_ns, current_ns })
        };
        let (before, boottime, after) = (
            nanos(Clock::Monotonic, r.monotonic_before)?,
            nanos(Clock::Boottime, r.boottime)?,
            nanos(Clock::Monotonic, r.monotonic_after)?,
        );
        not_below(Clock::Monotonic, before, after)?;
        let ticks = u64::try_from(boottime / NANOS_PER_MICROSECOND)
            .map_err(|_| TransportError::OutOfRange { clock: Clock::Boottime, reading: r.boottime })?;
        let mut suspended = 0;
        if let Some(prev) = self.reference {
            not_below(Clock::Boottime, prev.boottime_ns, boottime)?;
            not_below(Clock::Monotonic, prev.monotonic_ns, before)?;
            suspended = ((boottime - after - prev.offset_ns).max(0) / NANOS_PER_MICROSECOND) as u64;
        }
        self.reference = Some(Reference { boottime_ns: boottime, monotonic_ns: after, offset_ns: boottime - before });
        Ok(TransportSample { ticks, suspended })
    }
}

fn read_boot_id() -> Result<BootId, TransportError> {
    struct RawFd(libc::c_int);
    impl Drop for RawFd {
        fn drop(&mut self) {
            unsafe { libc::syscall(libc::SYS_close, self.0) };
        }
    }
    let last_errno = || match crate::errno() { 0 => libc::EIO, e => e };
    let fd = loop {
        let r = unsafe {
            libc::syscall(
                libc::SYS_openat,
                libc::AT_FDCWD,
                c"/proc/sys/kernel/random/boot_id".as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
                0,
            )
        };
        if r >= 0 {
            break RawFd(r as libc::c_int);
        }
        let err = last_errno();
        if err != libc::EINTR {
            return Err(TransportError::BootIdRead { errno: err });
        }
    };
    let mut buf = [0u8; 64];
    let mut len = 0;
    while len < buf.len() {
        let n = unsafe {
            libc::syscall(libc::SYS_read, fd.0, buf[len..].as_mut_ptr(), buf.len() - len)
        };
        if n < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(TransportError::BootIdRead { errno: err });
        }
        if n == 0 {
            break;
        }
        len += n as usize;
    }
    parse_boot_id(&buf[..len]).ok_or(TransportError::BootIdMalformed)
}

fn parse_boot_id(text: &[u8]) -> Option<BootId> {
    BootId::parse(std::str::from_utf8(text).ok()?.strip_suffix('\n')?)
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
