extern crate alloc;

use alloc::vec::Vec;

use crate::{CallerTimebase, ConnectionId, Error};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxTimestampRequest {
    pub cookie: u64,
    pub scheduled: bool,
    pub software_transmit: bool,
    pub hardware_transmit: bool,
    pub acknowledged: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxTimestampStage {
    Scheduled,
    Transmit,
    Acknowledged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxTimestampSource {
    Software,
    Hardware,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxTimestampClock {
    CallerTicks(CallerTimebase),
    RealtimeNanoseconds,
    DeviceTicks {
        identity: u64,
        units_per_second: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxTimestampOutcome {
    Recorded { value: u64, clock: TxTimestampClock },
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxTimestampEvent {
    pub cookie: u64,
    // Zero-based TCP-stream position, not an accepted-write counter: FLUSH
    // cancels discarded unsent targets, whose positions may then be reused.
    pub target: u64,
    pub stage: TxTimestampStage,
    pub source: TxTimestampSource,
    pub outcome: TxTimestampOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxStreamRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxTimestampToken {
    connection: ConnectionId,
    range: TxStreamRange,
}

impl TxTimestampToken {
    pub fn connection(self) -> ConnectionId {
        self.connection
    }

    pub fn stream_range(self) -> TxStreamRange {
        self.range
    }

    pub(crate) fn new(connection: ConnectionId, range: TxStreamRange) -> Self {
        Self { connection, range }
    }

    // The token of the `len` bytes from `offset` in this one's range: a
    // GSO segment's, cut from its reservation's.
    pub(crate) fn part(self, offset: usize, len: usize) -> Self {
        let start = self.range.start + offset as u64;
        Self::new(
            self.connection,
            TxStreamRange {
                start,
                end: start + len as u64,
            },
        )
    }
}

#[derive(Clone, Copy)]
struct Record {
    event: TxTimestampEvent,
    ready: bool,
}

// Pending phases become events in place. No allocation on admission/completion;
// ready events keep their reservations until drained. A fixed phase budget
// bounds requests, events, duplicates, and missing hardware completions together.
#[derive(Default)]
pub(crate) struct TxTimestamps {
    records: Vec<Record>,
    limit: usize,
    // A record became ready since the connection last reported it.
    signal: bool,
}

impl TxTimestampRequest {
    #[inline]
    pub(crate) fn any(self) -> bool {
        self.scheduled || self.software_transmit || self.hardware_transmit || self.acknowledged
    }

    fn phases(self) -> [(bool, TxTimestampStage, TxTimestampSource); 4] {
        use TxTimestampSource::{Hardware, Software};
        use TxTimestampStage::{Acknowledged, Scheduled, Transmit};
        [
            (self.scheduled, Scheduled, Software),
            (self.software_transmit, Transmit, Software),
            (self.hardware_transmit, Transmit, Hardware),
            (self.acknowledged, Acknowledged, Software),
        ]
    }
}

impl TxTimestamps {
    pub(crate) fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub(crate) fn storage_bytes(&self) -> usize {
        self.records.capacity() * core::mem::size_of::<Record>()
    }

    pub(crate) fn allocation_bytes(limit: usize) -> Option<usize> {
        limit.checked_mul(core::mem::size_of::<Record>())
    }

    pub(crate) fn resize(&mut self, limit: usize, spare_bytes: usize) -> Result<(), Error> {
        if limit < self.records.len() {
            return Err(Error::WouldBlock);
        }
        if limit == self.limit {
            return Ok(());
        }
        let bytes = Self::allocation_bytes(limit).ok_or(Error::NoMemory)?;
        if bytes > spare_bytes {
            return Err(Error::NoMemory);
        }
        let mut records = Vec::new();
        records
            .try_reserve_exact(limit)
            .map_err(|_| Error::NoMemory)?;
        if records.capacity() * core::mem::size_of::<Record>() > spare_bytes {
            return Err(Error::NoMemory);
        }
        records.extend_from_slice(&self.records);
        self.records = records;
        self.limit = limit;
        Ok(())
    }

    pub(crate) fn admit(&self, request: TxTimestampRequest) -> Result<(), Error> {
        let phases = request.phases().iter().filter(|phase| phase.0).count();
        if phases > self.limit - self.records.len() {
            return Err(Error::WouldBlock);
        }
        Ok(())
    }

    pub(crate) fn insert(&mut self, request: TxTimestampRequest, target: u64) {
        for (enabled, stage, source) in request.phases() {
            if enabled {
                debug_assert!(self.records.len() < self.limit);
                self.records.push(Record {
                    event: TxTimestampEvent {
                        cookie: request.cookie,
                        target,
                        stage,
                        source,
                        outcome: TxTimestampOutcome::Cancelled,
                    },
                    ready: false,
                });
            }
        }
    }

    pub(crate) fn observe(
        &mut self,
        range: TxStreamRange,
        stage: TxTimestampStage,
        source: TxTimestampSource,
        value: u64,
        clock: TxTimestampClock,
    ) {
        // ponytail: bounded linear phase scan; index targets if large opted-in
        // capacities measurably dominate output/ACK processing.
        for record in &mut self.records {
            if !record.ready
                && record.event.stage == stage
                && record.event.source == source
                && range.start <= record.event.target
                && record.event.target < range.end
            {
                record.event.outcome = TxTimestampOutcome::Recorded { value, clock };
                record.ready = true;
                self.signal = true;
            }
        }
    }

    // The lowest target at or after `start` whose Transmit phase (either
    // source) is pending: a backend completion names a whole transmitted
    // packet, so the segment holding it must leave as one.
    pub(crate) fn pending_transmit_from(&self, start: u64) -> Option<u64> {
        self.records
            .iter()
            .filter(|record| {
                !record.ready
                    && record.event.stage == TxTimestampStage::Transmit
                    && record.event.target >= start
            })
            .map(|record| record.event.target)
            .min()
    }

    pub(crate) fn cancel_transmit(&mut self, range: TxStreamRange, source: TxTimestampSource) {
        for record in &mut self.records {
            if !record.ready
                && record.event.stage == TxTimestampStage::Transmit
                && record.event.source == source
                && (range.start..range.end).contains(&record.event.target)
            {
                record.event.outcome = TxTimestampOutcome::Cancelled;
                record.ready = true;
                self.signal = true;
            }
        }
    }

    pub(crate) fn cancel_from(&mut self, start: u64) {
        for record in &mut self.records {
            if !record.ready && record.event.target >= start {
                record.event.outcome = TxTimestampOutcome::Cancelled;
                record.ready = true;
                self.signal = true;
            }
        }
    }

    pub(crate) fn discard_request(&mut self, cookie: u64) {
        self.records.retain(|record| record.event.cookie != cookie);
    }

    // Whether a record became ready since the last take: the connection's
    // event that it has observations to drain.
    pub(crate) fn signalled(&self) -> bool {
        self.signal
    }

    pub(crate) fn take_signal(&mut self) -> bool {
        core::mem::take(&mut self.signal)
    }

    pub(crate) fn next(&mut self) -> Option<TxTimestampEvent> {
        let index = self.records.iter().position(|record| record.ready)?;
        Some(self.records.remove(index).event)
    }
}
