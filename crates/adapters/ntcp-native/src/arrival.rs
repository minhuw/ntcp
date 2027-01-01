//! The arrival log (feature `arrival-log`): one entry for each TCP frame with data that a
//! [`Network`] receives on a connection, in a ring whose memory the caller owns. A thread on
//! another core empties the ring. A data frame that waits for its connection's output and is
//! dropped before delivery to the stack has no entry. It counts under `DropReason::SocketBacklog`.
//!
//! An entry is one or three words of 64 bits; bit 0 is the lowest.
//!
//! | entry | word | 0..32 | 32..48 | 48..64 |
//! |---|---|---|---|---|
//! | short | 0 | stamp | connection | octets of data |
//! | long | 0 | stamp | `0xFFFF` | octets of data |
//! | | 1 | sequence number of the first octet | connection | bit 0 in order, 2 nothing kept, 3 part kept |
//! | | 2 | the next number expected after the frame | 0 | 0 |
//! | held | 0 | 0 | `0xFFFF` | octets held |
//! | | 1 | sequence number of the first octet | connection | bit 1 |
//! | | 2 | 0 | 0 | 0 |
//!
//! The fast path takes only the next frame in order and writes the short entry; any other way
//! writes the long one. A reader that keeps the next expected number of each connection
//! therefore knows where a short entry starts, and a long one tells it where the next starts.
//!
//! Held output uses bit 1. A prune uses bit 4 with connection and first discarded sequence only.

use crate::{BlockReason, ConnId, Error, Network, Result};
use ntcp_io::{PacketIo, ReceivedPacket, RxBurstSlot};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Stands in place of the connection in the first word of a long entry.
const LONG: u16 = u16::MAX;
const LONG_WORDS: u64 = 3;
// Flags of a long entry.
const IN_ORDER: u16 = 1;
const HELD: u16 = 2;
const NOTHING: u16 = 4;
const PART: u16 = 8;
const PRUNED: u16 = 16;
/// A burst's worth of short entries.
const MIN_WORDS: usize = ntcp_io::RX_BURST_MAX;

// Two lines apart, as the processor fetches lines in pairs.
#[repr(align(128))]
#[derive(Default)]
struct Line(AtomicU64);

/// Both count words since the start and never go back.
#[derive(Default)]
struct Positions {
    written: Line,
    read: Line,
}

/// The two ends of a ring in `words`, whose number must be a power of two, 64 or more.
pub fn arrival_ring(words: &'static [AtomicU64]) -> Result<(ArrivalWriter, ArrivalReader)> {
    if !words.len().is_power_of_two() || words.len() < MIN_WORDS {
        return Err(Error::InvalidConfig("an arrival ring needs a power of two of words, 64 or more"));
    }
    let positions = Arc::new(Positions::default());
    let writer = ArrivalWriter {
        words, at: 0, limit: words.len() as u64, published: 0, dropped: 0, unstamped: 0,
        positions: positions.clone(), poll_clock: None, reserved: false,
    };
    Ok((writer, ArrivalReader { words, at: 0, positions }))
}

/// The writing end, for [`Network::set_arrival_log`].
pub struct ArrivalWriter {
    words: &'static [AtomicU64],
    at: u64,
    // Up to here the ring is known to be free. The reader's position is read only at this point.
    limit: u64,
    published: u64,
    dropped: u64,
    unstamped: u64,
    positions: Arc<Positions>,
    poll_clock: Option<fn() -> u64>,
    reserved: bool,
}

impl ArrivalWriter {
    /// Use the low 32 bits of `clock` in place of hardware stamps. Read it once per
    /// nonempty receive burst or individually received packet, before any handoff.
    /// Share the same stable callback across owners. A delayed stamp from a different
    /// callback counts as unstamped.
    pub fn with_poll_clock(mut self, clock: fn() -> u64) -> Self {
        self.poll_clock = Some(clock);
        self
    }

    /// Each slot can produce at most one short. Any other write cancels the reservation.
    #[inline(always)]
    pub(crate) fn reserve_burst(&mut self, received: usize) {
        self.reserved = self.limit - self.at >= received as u64;
    }

    #[inline(always)]
    pub(crate) fn short(&mut self, stamp: Option<u32>, connection: u16, len: u16) {
        if let (true, Some(stamp)) = (self.reserved, stamp) {
            self.put(word(stamp, connection, len));
        } else {
            self.short_checked(stamp, connection, len);
        }
    }

    #[cold]
    #[inline(never)]
    fn short_checked(&mut self, stamp: Option<u32>, connection: u16, len: u16) {
        let stamp = stamp.unwrap_or_else(|| self.no_stamp());
        if self.at != self.limit || self.make_room(1) {
            self.put(word(stamp, connection, len));
        }
    }

    #[cold]
    #[inline(never)]
    fn long(&mut self, stamp: Option<u32>, connection: u16, seq: u32, len: u16, flags: u16, next: u32) {
        let stamp = stamp.unwrap_or_else(|| self.no_stamp());
        self.put_long(stamp, connection, seq, len, flags, next);
    }

    fn put_long(&mut self, stamp: u32, connection: u16, seq: u32, len: u16, flags: u16, next: u32) {
        self.reserved = false;
        if self.limit - self.at < LONG_WORDS && !self.make_room(LONG_WORDS) {
            return;
        }
        self.put(word(stamp, LONG, len));
        self.put(word(seq, connection, flags));
        self.put(u64::from(next));
    }

    #[inline(always)]
    fn put(&mut self, word: u64) {
        let index = self.at as usize & (self.words.len() - 1);
        #[allow(unsafe_code)]
        // SAFETY: `arrival_ring` takes a power of two of words only, so the mask keeps `index`
        // below their number.
        unsafe { self.words.get_unchecked(index) }.store(word, Ordering::Relaxed);
        self.at += 1;
    }

    /// Whether `words` are free now. If not, their entry is dropped and counted.
    #[cold]
    #[inline(never)]
    fn make_room(&mut self, words: u64) -> bool {
        // The reader can free only what it has been told of.
        self.publish();
        self.limit = self.positions.read.0.load(Ordering::Acquire) + self.words.len() as u64;
        let room = self.limit - self.at >= words;
        self.dropped += u64::from(!room);
        room
    }

    #[cold]
    #[inline(never)]
    fn no_stamp(&mut self) -> u32 {
        self.unstamped += 1;
        0
    }

    #[inline(always)]
    fn publish(&mut self) {
        if self.at != self.published {
            self.positions.written.0.store(self.at, Ordering::Release);
            self.published = self.at;
        }
    }
}

const fn word(low: u32, middle: u16, high: u16) -> u64 {
    low as u64 | (middle as u64) << 32 | (high as u64) << 48
}

/// The reading end, for one thread.
pub struct ArrivalReader {
    words: &'static [AtomicU64],
    at: u64,
    positions: Arc<Positions>,
}

impl ArrivalReader {
    /// Moves what is there and fits into `out`, and frees its place in the ring. Returns the
    /// number of words. The last entry may be cut off if `out` is full: [`decode`] tells.
    pub fn read(&mut self, out: &mut [u64]) -> usize {
        let ready = self.positions.written.0.load(Ordering::Acquire) - self.at;
        let count = out.len().min(ready as usize);
        for (i, word) in out[..count].iter_mut().enumerate() {
            *word = self.words[(self.at as usize + i) & (self.words.len() - 1)].load(Ordering::Relaxed);
        }
        if count != 0 {
            self.at += count as u64;
            self.positions.read.0.store(self.at, Ordering::Release);
        }
        count
    }
}

/// Coverage of a frame by the receive queue, including any earlier copies still waiting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kept { All, Nothing, Part }

/// One entry of the log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arrival {
    /// The next frame in order, taken by the fast path.
    Short {
        /// The low 32 bits of the hardware stamp or configured poll clock, 0 without a stamp.
        stamp: u32,
        /// [`ConnId::slot`].
        connection: u16,
        /// Octets of data.
        len: u16,
    },
    /// Any other frame with data.
    Long {
        stamp: u32,
        connection: u16,
        /// The sequence number of the frame's first octet.
        seq: u32,
        /// Octets of data.
        len: u16,
        /// Whether `seq` was the next number expected.
        in_order: bool,
        /// The next number expected after the frame. The stack can take successive frames of a
        /// burst merged into one. Each has its entry as if it had come alone, but what early data
        /// adds to the number shows only in the last one's.
        next: u32,
        kept: Kept,
    },
    /// Forget pending stamps from `seq` onwards before processing the next long entry.
    Pruned { connection: u16, seq: u32 },
    /// No frame that arrived, but output that a push or a write with one kept back (autocorking),
    /// because the device still had some of the connection's. It goes out with what comes next or
    /// with the next drive. Each push that keeps it back makes an entry of all that is held then.
    Held {
        connection: u16,
        /// The sequence number of the first octet held, in the connection's own stream.
        seq: u32,
        /// Octets held.
        len: u16,
    },
}

/// The entry at the start of `words` and the number of its words; `None` if its end isn't there.
pub fn decode(words: &[u64]) -> Option<(Arrival, usize)> {
    let parts = |word: u64| (word as u32, (word >> 32) as u16, (word >> 48) as u16);
    let (stamp, connection, high) = parts(*words.first()?);
    if connection != LONG {
        return Some((Arrival::Short { stamp, connection, len: high }, 1));
    }
    let &[_, second, third, ..] = words else { return None };
    let (seq, connection, flags) = parts(second);
    let entry = if flags & HELD != 0 {
        Arrival::Held { connection, seq, len: high }
    } else if flags & PRUNED != 0 {
        Arrival::Pruned { connection, seq }
    } else {
        let kept = match flags & (NOTHING | PART) { 0 => Kept::All, NOTHING => Kept::Nothing, _ => Kept::Part };
        Arrival::Long { stamp, connection, seq, len: high, in_order: flags & IN_ORDER != 0, next: third as u32, kept }
    };
    Some((entry, LONG_WORDS as usize))
}

/// What ties sequence numbers to positions in the application's stream:
/// `s` is octet `read + (s - (first + read as u32)) as i32`, in wrapping arithmetic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArrivalBase {
    /// The connection's number in the log.
    pub connection: u16,
    /// The sequence number of the first octet of the peer's stream.
    pub first: u32,
    /// The next number expected. The peer's FIN takes one, too.
    pub next: u32,
    /// Early data already waiting at this base has unknown stamps up to this exclusive bound.
    pub early_end: u32,
    /// Octets of the stream the application has read, as [`crate::TxStreamRange`] counts them.
    pub read: u64,
}

/// Counted while a log is set, over all logs of the [`Network`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArrivalCounts {
    /// Frames with data, counted apart from the log's entries. Also those of connections that
    /// have no number yet, as nobody has accepted them.
    pub data_frames: u64,
    /// Entries lost because the ring was full, including held output and prunes.
    pub dropped: u64,
    /// Entries of frames without a stamp.
    pub unstamped: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum SavedStamp {
    Hardware(u32),
    Poll { value: u32, clock: fn() -> u64 },
}

/// The [`Network`]'s part.
#[derive(Default)]
pub(crate) struct Arrivals {
    pub(crate) log: Option<ArrivalWriter>,
    // Of logs that were taken out, and the data frames off the fast path.
    counts: ArrivalCounts,
    // The fast path's data frames that `counts` has or that came while no log was set.
    fast_seen: u64,
    // Shared by the entire poll, including frames handed to another member.
    pub(crate) poll_stamp: Option<u32>,
    // The stamp of the frame that is being delivered.
    stamp: Option<u32>,
    // Those of the burst frames that the stack gets merged, and where their data lies.
    stamps: Vec<Option<u32>>,
    segments: Vec<(u32, u16)>,
}

impl Arrivals {
    #[inline(always)]
    pub(crate) fn publish(&mut self) {
        if let Some(log) = &mut self.log {
            log.publish();
        }
    }

    pub(crate) fn stamp(&self) -> Option<u32> { self.stamp }
    pub(crate) fn set_stamp(&mut self, stamp: Option<u32>) { self.stamp = stamp; }

    fn poll_clock(&self) -> Option<fn() -> u64> {
        self.log.as_ref()?.poll_clock
    }

    pub(crate) fn sample_poll(&mut self) {
        if let Some(clock) = self.poll_clock() {
            self.poll_stamp = Some(clock() as u32);
        }
    }

    pub(crate) fn set_packet_stamp(&mut self, packet: &ReceivedPacket) {
        self.sample_poll();
        self.stamp = self.poll_stamp.or_else(|| packet.timestamps.hardware.map(|t| t.value as u32));
    }

    pub(crate) fn saved_poll_stamp(&self) -> Option<SavedStamp> {
        Some(SavedStamp::Poll { value: self.poll_stamp?, clock: self.poll_clock()? })
    }

    pub(crate) fn retained_stamp(&self) -> Option<SavedStamp> {
        let value = self.stamp?;
        Some(match self.poll_clock() {
            Some(clock) => SavedStamp::Poll { value, clock },
            None => SavedStamp::Hardware(value),
        })
    }

    pub(crate) fn take_handoff(&mut self, handoff: &crate::flows::Handoff) {
        let saved = match self.poll_clock() {
            Some(_) => handoff.poll_stamp,
            None => handoff.timestamps.hardware.map(|t| SavedStamp::Hardware(t.value as u32)),
        };
        self.restore_stamp(saved);
    }

    pub(crate) fn restore_stamp(&mut self, saved: Option<SavedStamp>) {
        let active = self.poll_clock();
        self.stamp = match (saved, active) {
            (Some(SavedStamp::Hardware(value)), None) => Some(value),
            (Some(SavedStamp::Poll { value, clock }), Some(current)) => {
                std::ptr::fn_addr_eq(clock, current).then_some(value)
            }
            _ => None,
        };
        self.poll_stamp = active.and(self.stamp);
    }
}

/// A frame with data on its way into the stack.
pub(crate) struct Arriving {
    connection: Option<Receiver>,
    seq: u32,
    len: u16,
    // Packets that waited for their connection before.
    retained: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Receiver {
    core: ntcp::ConnectionId,
    number: u16,
    next: u32,
}

impl Receiver {
    // A burst has one final frontier. Only beyond it do we need to consult the early runs.
    fn coverage(self, endpoint: &ntcp::Endpoint, seq: u32, len: u16, end: u32) -> u16 {
        let old = (self.next.wrapping_sub(seq) as i32).max(0);
        let through = end.wrapping_sub(seq) as i32;
        let have = if through < 0 { endpoint.early_octets(self.core, seq) as i32 } else { through };
        if have <= old || old >= i32::from(len) { NOTHING }
        else if old > 0 || have < i32::from(len) { PART }
        else { 0 }
    }
}

/// Addresses, sequence number and length of the data in an IP packet that is a TCP segment with
/// data and neither a fragment nor a SYN.
fn data_segment(ip: &[u8]) -> Option<(ntcp::Tuple, u32, u16)> {
    let (source, destination, tcp): (IpAddr, IpAddr, &[u8]) = match ip.first()? >> 4 {
        4 => {
            let header = ip.first_chunk::<20>()?;
            let fragment = u16::from_be_bytes([header[6], header[7]]) & 0x3fff != 0;
            if fragment || header[9] != 6 { return None; }
            let end = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let address = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&header[at..at + 4]).unwrap());
            (address(12).into(), address(16).into(), ip.get(usize::from(header[0] & 0xf) * 4..end)?)
        }
        6 => {
            let header = ip.first_chunk::<40>()?;
            if header[6] != 6 { return None; }
            let end = 40 + usize::from(u16::from_be_bytes([header[4], header[5]]));
            let address = |at: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&header[at..at + 16]).unwrap());
            (address(8).into(), address(24).into(), ip.get(40..end)?)
        }
        _ => return None,
    };
    let (ports, seq, len) = tcp_data(tcp)?;
    let tuple = ntcp::Tuple {
        local: SocketAddr::new(destination, ports.1),
        remote: SocketAddr::new(source, ports.0),
    };
    Some((tuple, seq, len))
}

/// Source and destination port, sequence number and length of a segment's data, if it has any.
fn tcp_data(tcp: &[u8]) -> Option<((u16, u16), u32, u16)> {
    let header = tcp.first_chunk::<20>()?;
    let len = tcp.len().checked_sub(usize::from(header[12] >> 4) * 4)?;
    if len == 0 || header[13] & ntcp::wire::SYN != 0 { return None; }
    let short = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    let seq = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    Some(((short(0), short(2)), seq, u16::try_from(len).ok()?))
}

impl<P: PacketIo> Network<P> {
    /// Logs what arrives from now on in `log`, or nothing with `None`. Returns the log that was
    /// set after publishing its pending entries. It goes on where it stopped when set again.
    pub fn set_arrival_log(&mut self, log: Option<ArrivalWriter>) -> Result<Option<ArrivalWriter>> {
        if log.is_some() && self.connections.len() > usize::from(LONG) {
            return Err(Error::Unsupported("an arrival log with more than 65535 connections"));
        }
        self.arrival.publish();
        let counts = self.arrival_counts();
        self.arrival.fast_seen = self.fast_data_frames();
        let old = std::mem::replace(&mut self.arrival.log, log);
        self.arrival.poll_stamp = None;
        let within = self.arrival.log.as_ref().map_or((0, 0), |l| (l.dropped, l.unstamped));
        self.arrival.counts = ArrivalCounts {
            data_frames: counts.data_frames,
            // A log can come from another network.
            dropped: counts.dropped.wrapping_sub(within.0),
            unstamped: counts.unstamped.wrapping_sub(within.1),
        };
        Ok(old)
    }

    /// The words written to the log so far, and so the place of the next entry; 0 without a log.
    #[inline]
    pub fn arrival_position(&self) -> u64 {
        self.arrival.log.as_ref().map_or(0, |log| log.at)
    }

    pub fn arrival_counts(&self) -> ArrivalCounts {
        let mut counts = self.arrival.counts;
        if let Some(log) = &self.arrival.log {
            counts.data_frames += self.fast_data_frames() - self.arrival.fast_seen;
            counts.dropped = counts.dropped.wrapping_add(log.dropped);
            counts.unstamped = counts.unstamped.wrapping_add(log.unstamped);
        }
        counts
    }

    /// Where the connection's stream stands now: entries from [`Self::arrival_position`] on come
    /// after it.
    pub fn arrival_base(&self, id: ConnId) -> Result<ArrivalBase> {
        let connection = self.conn(id)?;
        let (first, next) = self.endpoint.receive_numbers(connection.core)
            .ok_or(Error::WouldBlock(BlockReason::Connecting))?;
        let unflushed = self.fast_path.as_ref().map_or(0, |f| f.read_cursor_delta(id.slot));
        let early_end = self.endpoint.early_end(connection.core).unwrap_or(next);
        Ok(ArrivalBase { connection: id.slot as u16, first, next, early_end, read: connection.read_cursor + unflushed })
    }

    fn fast_data_frames(&self) -> u64 {
        self.fast_path.as_ref().map_or(0, |f| f.data_frames)
    }

    /// Before a packet goes to the stack. [`Self::arrived`] makes the entry afterwards.
    #[inline]
    pub(crate) fn arriving(&self, ip: &[u8]) -> Option<Arriving> {
        self.arrival.log.as_ref()?;
        self.arriving_cold(ip)
    }

    #[cold]
    #[inline(never)]
    fn arriving_cold(&self, ip: &[u8]) -> Option<Arriving> {
        let (tuple, seq, len) = data_segment(ip)?;
        Some(Arriving { connection: self.receiver(tuple), seq, len, retained: self.retained.len() })
    }

    fn receiver(&self, tuple: ntcp::Tuple) -> Option<Receiver> {
        let core = self.endpoint.scoped_connection_id(self.scoped(tuple))?;
        let slot = self.core_slots.get(core, &self.live_connections, &self.connections)?;
        let (_, next) = self.endpoint.receive_numbers(core)?;
        Some(Receiver { core, number: slot as u16, next })
    }

    #[inline]
    pub(crate) fn arrived(&mut self, arriving: Option<Arriving>) {
        if let Some(arriving) = arriving {
            self.arrived_cold(arriving);
        }
    }

    #[cold]
    #[inline(never)]
    fn arrived_cold(&mut self, arriving: Arriving) {
        // It waits for its connection's output and comes again.
        if self.retained.len() > arriving.retained { return; }
        self.arrival.counts.data_frames += 1;
        let Some(receiver) = arriving.connection else { return };
        let next = self.next_expected(receiver);
        let log = self.arrival.log.as_mut().expect("set when the frame arrived");
        let in_order = arriving.seq == receiver.next;
        let flags = receiver.coverage(&self.endpoint, arriving.seq, arriving.len, next) | u16::from(in_order);
        log.long(self.arrival.stamp, receiver.number, arriving.seq, arriving.len, flags, next);
    }

    fn next_expected(&mut self, receiver: Receiver) -> u32 {
        if let Some(seq) = self.endpoint.take_pruned_from(receiver.core) {
            let log = self.arrival.log.as_mut().expect("set when the frame arrived");
            log.put_long(0, receiver.number, seq, 0, PRUNED, 0);
        }
        self.endpoint.receive_numbers(receiver.core).map_or(receiver.next, |(_, next)| next)
    }

    /// An Ethernet frame that is dropped before the stack sees it.
    #[cold]
    #[inline(never)]
    pub(crate) fn arrival_refused(&mut self, frame: &[u8], stamp: Option<u32>) {
        self.arrival.stamp = stamp;
        let arriving = self.arriving(frame.get(14..).unwrap_or_default());
        self.arrived(arriving);
    }

    /// The fast path holds output of the connection.
    #[inline(always)]
    pub(crate) fn fast_output_held(&mut self, slot: usize) {
        if self.arrival.log.is_some() {
            self.fast_output_held_cold(slot);
        }
    }

    #[cold]
    #[inline(never)]
    fn fast_output_held_cold(&mut self, slot: usize) {
        let fast_path = self.fast_path.as_ref().expect("it holds output");
        let meta = &fast_path.native_to_core[slot];
        let waiting = fast_path.pending_tx_meta.get(usize::from(meta.pending_tx_idx)).map_or(0, |p| usize::from(p.len));
        let len = fast_path.conn_unsent_tx_len(meta.core_slot) + waiting;
        let hot = self.endpoint.fast_path_slot_hot(meta.core_slot).expect("a connection on the fast path");
        self.log_held(slot, hot.snd_nxt, len);
    }

    /// The general path holds output of the connection.
    pub(crate) fn output_held(&mut self, slot: usize, core: ntcp::ConnectionId) {
        if self.arrival.log.is_some() {
            let (seq, len) = self.endpoint.unsent_numbers(core).expect("a connection with output");
            self.log_held(slot, seq, len);
        }
    }

    fn log_held(&mut self, slot: usize, seq: u32, len: usize) {
        let len = u16::try_from(len).expect("less than the device takes at once");
        let log = self.arrival.log.as_mut().expect("checked by the caller");
        log.put_long(0, slot as u16, seq, len, HELD, 0);
    }

    pub(crate) fn arrival_slot_stamp(&self, slot: &RxBurstSlot) -> Option<u32> {
        self.arrival.poll_stamp.or_else(|| self.io.rx_slot_stamp(slot.slot_token))
    }

    /// Only hardware stamps need saving before promotion. The poll stamp covers the whole run.
    pub(crate) fn note_arrival_stamps(&mut self, slots: &[RxBurstSlot]) {
        if self.arrival.log.is_some() && self.arrival.poll_stamp.is_none() {
            self.arrival.stamps.clear();
            self.arrival.stamps.extend(slots.iter().map(|s| self.io.rx_slot_stamp(s.slot_token)));
        }
    }

    /// Like [`Self::arriving`], for segments of one connection that the stack gets together:
    /// frames with data that it merges, or bare ACKs.
    pub(crate) fn arriving_together(&mut self, batch: &[ntcp::BatchSegment<'_>]) -> ArrivingTogether {
        self.arrival.log.as_ref()?;
        let segments = &mut self.arrival.segments;
        segments.clear();
        let mut tuple = None;
        for segment in batch {
            let data = tcp_data(segment.tcp);
            segments.push(data.map_or((0, 0), |(_, seq, len)| (seq, len)));
            if let Some((ports, ..)) = data {
                tuple = Some(ntcp::Tuple {
                    local: SocketAddr::new(segment.ip.destination, ports.1),
                    remote: SocketAddr::new(segment.ip.source, ports.0),
                });
            }
        }
        tuple.map(|tuple| self.receiver(tuple))
    }

    /// Like [`Self::arrived`]: one entry for each segment with data. The stack has taken them in
    /// one go, so what each one added is worked out here, but for the last.
    pub(crate) fn arrived_together(&mut self, arriving: ArrivingTogether) {
        let Some(receiver) = arriving else { return };
        let end = receiver.map(|r| self.next_expected(r));
        let Arrivals { log, counts, poll_stamp, stamps, segments, .. } = &mut self.arrival;
        let log = log.as_mut().expect("set when the frames arrived");
        let mut next = receiver.map_or(0, |r| r.next);
        let last = segments.iter().rposition(|&(_, len)| len != 0);
        for (i, &(seq, len)) in segments.iter().enumerate().filter(|(_, (_, len))| *len != 0) {
            counts.data_frames += 1;
            let (Some(receiver), Some(end)) = (receiver, end) else { continue };
            let in_order = seq == next;
            let reaches = |to: u32, from: u32| to.wrapping_sub(from) as i32 >= 0;
            let after = seq.wrapping_add(u32::from(len));
            if last == Some(i) {
                next = end;
            } else if reaches(next, seq) && reaches(after, next) {
                next = if reaches(end, after) { after } else { end };
            }
            let flags = receiver.coverage(&self.endpoint, seq, len, end) | u16::from(in_order);
            let stamp = poll_stamp.or_else(|| stamps.get(i).copied().flatten());
            log.long(stamp, receiver.number, seq, len, flags, next);
        }
        stamps.clear();
    }
}

/// Nothing without a log or data; then the connection, if it has a number.
type ArrivingTogether = Option<Option<Receiver>>;

#[cfg(test)]
#[path = "arrival_tests.rs"]
mod tests;
