//! One producer on the queue owner, one independent reader. Only the staged
//! token crosses the C boundary. The ring and its lifetime are Rust-owned.

use super::{Dpdk, TX_STAGE_LEN, TxQueueStats, TxStage};
use ntcp_io::TxToken;
use std::{
    ffi::c_void,
    io,
    sync::{
        Arc, OnceLock,
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct StagedToken {
    core_generation: u64,
    absolute_start: u64,
    core_index: u32,
    payload_len: u16,
    invalid: u16,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<StagedToken>() == 24);
    assert!(offset_of!(StagedToken, core_generation) == 0);
    assert!(offset_of!(StagedToken, absolute_start) == 8);
    assert!(offset_of!(StagedToken, core_index) == 16);
    assert!(offset_of!(StagedToken, payload_len) == 20);
    assert!(offset_of!(StagedToken, invalid) == 22);
    assert!(TX_STAGE_LEN == u32::BITS as usize);
    assert!(offset_of!(TxStage, tokens) == 1160);
    assert!(offset_of!(TxStage, appended) == 1928);
    assert!(offset_of!(TxStage, recorder) == 1936);
    assert!(size_of::<TxStage>() == 1944);
};

impl From<TxToken> for StagedToken {
    #[inline]
    fn from(token: TxToken) -> Self {
        let invalid = u16::from(token.invalidates_recording());
        match token {
            TxToken::Data { core_generation, absolute_start, core_index, payload_len } if invalid == 0 => {
                Self { core_generation, absolute_start, core_index, payload_len: payload_len.get(), invalid }
            }
            _ => Self { invalid, ..Self::default() },
        }
    }
}

/// One accepted interval `[absolute_start, absolute_start + payload_len)` in a
/// core connection's send stream. A TSO aggregate has one interval.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxAcceptedData {
    pub core_generation: u64,
    pub absolute_start: u64,
    pub core_index: u32,
    pub payload_len: u16,
}

/// One positive PMD burst return. Bit `i` of `data_mask` names position
/// `first_position + i`. `data` contains just the set bits in ascending order.
/// In a lossless recording, clear bits within `count` denote controls.
#[derive(Debug)]
pub struct TxAcceptanceBatch<'a> {
    pub first_position: u64,
    /// Ordered x86 TSC at burst return on the pinned queue owner. Calibrate
    /// this clock separately before comparing it with other time sources.
    pub tsc: u64,
    pub count: u16,
    pub data_mask: u32,
    pub data: &'a [TxAcceptedData],
}

/// Final queue lifetime totals, including the last flush and staged frees.
/// Counts saturate on recorder overflow and loss is permanent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxAcceptanceSeal {
    pub appended: u64,
    pub accepted: u64,
    pub discarded: u64,
    pub positive_bursts: u64,
    /// Independent packet and positive burst counts from [`TxQueueStats`].
    pub stats_packets: u64,
    pub stats_positive_bursts: u64,
    pub lost: bool,
}

impl TxAcceptanceSeal {
    /// Check the decoded totals after checking contiguous positions from zero.
    /// A missing seal, gap, or false result invalidates the entire recording.
    pub fn matches(&self, packets: u64, batches: u64) -> bool {
        !self.lost
            && self.discarded == 0
            && self.appended == packets
            && self.accepted == packets
            && self.stats_packets == packets
            && self.positive_bursts == batches
            && self.stats_positive_bursts == batches
    }
}

// A slot holds either one header or one data interval. Only the cursors
// synchronize. Each end writes its own cache line.
#[repr(align(128))]
#[derive(Default)]
struct Cursor(AtomicU64);

#[derive(Default)]
struct Ring {
    slots: Vec<[AtomicU64; 3]>,
    written: Cursor,
    read: Cursor,
    lost: AtomicBool,
    seal: OnceLock<TxAcceptanceSeal>,
}

impl Ring {
    #[inline]
    fn slot(&self, at: u64) -> &[AtomicU64; 3] {
        &self.slots[at as usize & (self.slots.len() - 1)]
    }

    #[inline]
    fn put(&self, at: u64, words: [u64; 3]) {
        for (dst, word) in self.slot(at).iter().zip(words) {
            dst.store(word, Relaxed);
        }
    }

    fn get(&self, at: u64) -> [u64; 3] {
        self.slot(at).each_ref().map(|src| src.load(Relaxed))
    }
}

struct Writer {
    ring: Arc<Ring>,
    at: u64,
    limit: u64,
    accepted: u64,
    positive_bursts: u64,
    discarded: u64,
}

/// Single consumer returned by [`Dpdk::enable_tx_acceptance`]. May move to
/// another thread and outlive the queue. Batches borrow its scratch space.
pub struct TxAcceptanceReader {
    ring: Arc<Ring>,
    at: u64,
    data: [TxAcceptedData; TX_STAGE_LEN],
}

impl TxAcceptanceReader {
    /// Drain one whole batch if available. Empty while unsealed is temporary.
    pub fn read(&mut self) -> Option<TxAcceptanceBatch<'_>> {
        if self.at == self.ring.written.0.load(Acquire) {
            return None;
        }
        let [first_position, tsc, header] = self.ring.get(self.at);
        let count = (header >> 32) as u16;
        let data_mask = header as u32;
        let data = &mut self.data[..data_mask.count_ones() as usize];
        self.at += 1;
        for entry in data.iter_mut() {
            let [core_generation, absolute_start, info] = self.ring.get(self.at);
            *entry = TxAcceptedData {
                core_generation,
                absolute_start,
                core_index: info as u32,
                payload_len: (info >> 32) as u16,
            };
            self.at += 1;
        }
        self.ring.read.0.store(self.at, Release);
        Some(TxAcceptanceBatch { first_position, tsc, count, data_mask, data })
    }

    /// Sticky, including losses at append or discard before any burst.
    pub fn lost(&self) -> bool {
        self.ring.lost.load(Acquire)
    }

    /// Published separately on queue drop, even if the ring is full. After
    /// seeing `Some`, drain to `None` again before checking [`TxAcceptanceSeal::matches`].
    pub fn seal(&self) -> Option<TxAcceptanceSeal> {
        self.ring.seal.get().copied()
    }
}

impl Writer {
    fn new(capacity: usize) -> io::Result<(Self, TxAcceptanceReader)> {
        if !capacity.is_power_of_two() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TX acceptance slots must be a power of two"));
        }
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity).map_err(|_| io::ErrorKind::OutOfMemory)?;
        slots.resize_with(capacity, Default::default);
        let ring = Arc::new(Ring { slots, ..Ring::default() });
        let reader = TxAcceptanceReader { ring: ring.clone(), at: 0, data: [TxAcceptedData::default(); TX_STAGE_LEN] };
        Ok((Self { ring, at: 0, limit: capacity as u64, accepted: 0, positive_bursts: 0, discarded: 0 }, reader))
    }

    #[cold]
    fn loss(&mut self, discarded: u16) {
        self.discarded = self.discarded.saturating_add(u64::from(discarded));
        self.ring.lost.store(true, Release);
    }

    fn accept(&mut self, tokens: &[StagedToken], tsc: u64) {
        let first = self.accepted;
        let count = tokens.len() as u64;
        self.positive_bursts = self.positive_bursts.saturating_add(1);
        let Some(accepted) = first.checked_add(count) else {
            self.accepted = u64::MAX;
            return self.loss(0);
        };
        self.accepted = accepted;

        let mut mask = 0u32;
        for (i, token) in tokens.iter().enumerate() {
            mask |= u32::from(token.payload_len != 0) << i;
        }
        let Some(end) = self.at.checked_add(1 + u64::from(mask.count_ones())) else {
            return self.loss(0);
        };
        // Cache the last known free extent. Only consult the reader on reaching it.
        if end > self.limit {
            self.limit = self.ring.read.0.load(Acquire).saturating_add(self.ring.slots.len() as u64);
            if end > self.limit {
                return self.loss(0);
            }
        }
        self.ring.put(self.at, [first, tsc, count << 32 | u64::from(mask)]);
        self.at += 1;
        while mask != 0 {
            let token = &tokens[mask.trailing_zeros() as usize];
            self.ring.put(
                self.at,
                [
                    token.core_generation,
                    token.absolute_start,
                    u64::from(token.payload_len) << 32 | u64::from(token.core_index),
                ],
            );
            self.at += 1;
            mask &= mask - 1;
        }
        self.ring.written.0.store(self.at, Release);
    }

    fn finish(mut self, appended: u64, stats: &TxQueueStats) {
        // Installation precedes the first append, so both opening stats are zero.
        let positive = stats.bursts.checked_sub(stats.accepted_per_burst[0]);
        if self.accepted.checked_add(self.discarded) != Some(appended)
            || self.accepted != stats.packets
            || positive != Some(self.positive_bursts)
        {
            self.loss(0);
        }
        self.ring
            .seal
            .set(TxAcceptanceSeal {
                appended,
                accepted: self.accepted,
                discarded: self.discarded,
                positive_bursts: self.positive_bursts,
                stats_packets: stats.packets,
                stats_positive_bursts: positive.unwrap_or(0),
                lost: self.ring.lost.load(Relaxed),
            })
            .expect("one seal per queue");
    }
}

impl Dpdk {
    /// Enable once, before any submission and before constructing the network.
    /// Use one pinned owner and assign a unique run, port, queue and epoch to
    /// each reader. Tag every submission, including controls and warmup.
    /// `slots` must be a power of two. Each slot costs 24 bytes. A positive
    /// burst needs one header plus one slot per data frame (at most 33 slots).
    /// A burst without enough room is lost in full. TX never waits for space.
    /// Keep the reader through queue drop for the final flush and seal.
    pub fn enable_tx_acceptance(&mut self, slots: usize) -> io::Result<TxAcceptanceReader> {
        let stage = &mut self.tx_stage;
        if stage.appended != 0 || !stage.recorder.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "enable TX acceptance once before submitting"));
        }
        let (writer, reader) = Writer::new(slots)?;
        stage.recorder = Box::into_raw(Box::new(writer)).cast();
        Ok(reader)
    }
}

impl TxStage {
    pub(super) fn position(&self) -> Option<u64> {
        // SAFETY: this stage owns the writer, accessed only by the queue owner.
        unsafe { self.recorder.cast::<Writer>().as_ref() }.map(|w| w.accepted)
    }
}

impl Drop for TxStage {
    fn drop(&mut self) {
        if !self.recorder.is_null() {
            // SAFETY: the sole Box installed above. Dpdk::drop has finished all shim calls.
            let writer = unsafe { Box::from_raw(self.recorder.cast::<Writer>()) };
            writer.finish(self.appended, &self.stats);
        }
    }
}

// Called synchronously by the owner with this stage's non-null recorder.
#[unsafe(no_mangle)]
unsafe extern "C" fn ntcp_dpdk_tx_loss(recorder: *mut c_void, discarded: u16) {
    unsafe { &mut *recorder.cast::<Writer>() }.loss(discarded);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ntcp_dpdk_tx_accepted(recorder: *mut c_void, tokens: *const StagedToken, sent: u16, tsc: u64) {
    // SAFETY: sent is the positive prefix of at most TX_STAGE_LEN initialized
    // tokens. The shim moves the unaccepted suffix only after this call.
    let tokens = unsafe { std::slice::from_raw_parts(tokens, usize::from(sent)) };
    unsafe { &mut *recorder.cast::<Writer>() }.accept(tokens, tsc);
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTROL: TxToken = TxToken::Control;

    #[test]
    fn wraps_between_header_and_data_and_seals_independently() {
        assert!(Writer::new(0).is_err());
        assert!(Writer::new(3).is_err());
        let (mut writer, mut reader) = Writer::new(4).unwrap();
        assert!(reader.read().is_none() && reader.seal().is_none());
        let data = TxToken::data(65_536, 1 << 48, u64::MAX - 1, 1);
        writer.accept(&[data.into(), CONTROL.into(), data.into()], 42);
        let first = reader.read().unwrap();
        assert_eq!((first.first_position, first.count, first.data_mask), (0, 3, 0b101));
        assert_eq!(first.data.len(), 2);
        writer.accept(&[CONTROL.into(), data.into()], u64::MAX);
        writer.accept(&[CONTROL.into()], 70);
        writer.accept(&[CONTROL.into()], 80);
        writer.finish(7, &TxQueueStats { packets: 7, bursts: 4, ..Default::default() });
        let seal = reader.seal().unwrap();
        assert!(!seal.matches(3, 1)); // Truncated tail.
        assert!(!seal.matches(7, 3));
        let second = reader.read().unwrap();
        assert_eq!((second.first_position, second.count, second.tsc, second.data_mask), (3, 2, u64::MAX, 2));
        assert_eq!(
            second.data,
            &[TxAcceptedData {
                core_generation: 1 << 48,
                absolute_start: u64::MAX - 1,
                core_index: 65_536,
                payload_len: 1,
            }]
        );
        for i in 5..7 {
            let burst = reader.read().unwrap();
            assert_eq!((burst.first_position, burst.data_mask, burst.data.len()), (i, 0, 0));
        }
        assert!(reader.read().is_none() && seal.matches(7, 4));
    }

    #[test]
    fn overflow_loses_whole_batches_and_keeps_positions() {
        let (mut writer, mut reader) = Writer::new(2).unwrap();
        let data = TxToken::data(4, 1, 3, 9).into();
        writer.accept(&[CONTROL.into()], 1);
        writer.accept(&[CONTROL.into(), data], 2);
        assert!(reader.lost());
        assert_eq!(reader.read().unwrap().tsc, 1);
        assert!(reader.read().is_none());
        writer.accept(&[data], 3);
        writer.finish(4, &TxQueueStats { packets: 4, bursts: 3, ..Default::default() });
        let seal = reader.seal().unwrap();
        assert_eq!((seal.accepted, seal.positive_bursts), (4, 3));
        assert!(!seal.matches(4, 3));
        assert_eq!(reader.read().unwrap().first_position, 3);
        assert!(reader.lost() && reader.read().is_none());
    }

    #[test]
    fn large_positions_and_counter_overflow_fail_closed() {
        let (mut writer, mut reader) = Writer::new(64).unwrap();
        writer.accepted = u64::MAX - 32;
        let mut tokens = [StagedToken::default(); 32];
        tokens[31] = TxToken::data(u32::MAX as usize, u64::MAX, 1 << 34, 65_535).into();
        writer.accept(&tokens, 1);
        let burst = reader.read().unwrap();
        assert_eq!((burst.first_position, burst.count, burst.data_mask), (u64::MAX - 32, 32, 1 << 31));
        assert_eq!(burst.data[0].payload_len, 65_535);
        assert!(!reader.lost());
        writer.accept(&[CONTROL.into()], 2);
        assert!(reader.lost() && reader.read().is_none());
        assert_eq!(writer.accepted, u64::MAX);

        for (appended, packets, bursts) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
            let (mut writer, reader) = Writer::new(2).unwrap();
            writer.accept(&[CONTROL.into()], 1);
            writer.finish(appended, &TxQueueStats { packets, bursts, ..Default::default() });
            assert!(reader.lost() && reader.seal().unwrap().lost);
        }
    }

    #[test]
    fn reader_on_another_thread_gets_complete_batches() {
        let (mut writer, mut reader) = Writer::new(64).unwrap();
        let (sent, consumed) = std::sync::mpsc::channel();
        let drain = std::thread::spawn(move || {
            let mut next = 0;
            while next < 256 {
                if let Some(batch) = reader.read() {
                    assert_eq!((batch.first_position, batch.tsc, batch.data_mask), (2 * next, next, 3));
                    assert_eq!((batch.data[0].absolute_start, batch.data[1].absolute_start), (next, next + 1));
                    next += 1;
                    if next % 16 == 0 {
                        sent.send(()).unwrap();
                    }
                } else {
                    assert!(!reader.lost());
                    std::thread::yield_now();
                }
            }
            reader
        });
        for start in 0..256 {
            let data = |i| StagedToken::from(TxToken::data(1, 2, i, 1));
            writer.accept(&[data(start), data(start + 1)], start);
            if start % 16 == 15 {
                consumed.recv().unwrap();
            }
        }
        writer.finish(512, &TxQueueStats { packets: 512, bursts: 256, ..Default::default() });
        assert!(drain.join().unwrap().seal().unwrap().matches(512, 256));
    }
}
