extern crate alloc;

#[path = "endpoint_timer_turn.rs"]
mod timer_turn;
use timer_turn::TimerTurn;

#[cfg(all(test, feature = "tfo-linux-cookie"))]
#[path = "mac_cost_tests.rs"]
pub(crate) mod mac_cost_tests;

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use core::{
    cell::{Cell, OnceCell},
    net::{IpAddr, SocketAddr},
    num::NonZeroU8,
    sync::atomic::{AtomicU64, Ordering},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{
    DropReason, FastOpenCookiePolicy, Ipv4Options, Ipv4OptionsError, OutgoingIpv4Options, RxFrame,
    RxPacketTimestamps, RxReadTimestamps, RxTimestampStatus, SendProgress, SourceRoute,
    TimestampRequest, TxTimestampClock, TxTimestampEvent, TxTimestampRequest, TxTimestampSource,
    TxTimestampStage, TxTimestampToken,
    connection::{
        Connection, ConnectionConfig, ConnectionEvents, Error, Instant, ScopedTuple,
        SelectedOutput, SendWriteKind, State, Tuple,
    },
    output_reservation::{OwnedTxPart, RESERVATION_INITIAL_PARTS},
    rx_timestamp::RxTimestamps,
    schedule::ReadyQueue,
    seq::Seq,
    tx_pool::{TxPartsBuf, TxPool},
    wheel::SocketWheel,
    wire::{self, ACK, Header, IpMetadata, RST, SYN},
};
use ntcp_buffer::{ChunkRef, TxChunk, TxPacket, TxPart};

pub(crate) type ReplyHeader<'a> = Option<
    &'a mut dyn FnMut(
        IpMetadata,
        IpAddr,
        Option<ntcp_path::LinkId>,
        u8,
    ) -> (Option<u16>, Option<u32>),
>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveOpenOptions {
    pub send_capacity: usize,
    pub receive_capacity: usize,
    pub user_mss: Option<u16>,
}
impl From<&ConnectionConfig> for ActiveOpenOptions {
    fn from(config: &ConnectionConfig) -> Self {
        Self {
            send_capacity: config.send_capacity,
            receive_capacity: config.receive_capacity,
            user_mss: config.user_mss,
        }
    }
}
impl ActiveOpenOptions {
    fn validate(self) -> Result<(), Error> {
        Connection::validate_buffer_capacities(self.send_capacity, self.receive_capacity)?;
        if self.user_mss == Some(0) {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ConnectionId {
    slot: usize,
    generation: u64,
}
impl ConnectionId {
    fn retained_slot(self, slots: &[Option<Slot>]) -> Result<&Slot, EndpointError> {
        slots
            .get(self.slot)
            .and_then(Option::as_ref)
            .filter(|slot| slot.generation == self.generation)
            .ok_or(EndpointError::InvalidHandle)
    }

    fn retained_slot_mut(self, slots: &mut [Option<Slot>]) -> Result<&mut Slot, EndpointError> {
        slots
            .get_mut(self.slot)
            .and_then(Option::as_mut)
            .filter(|slot| slot.generation == self.generation)
            .ok_or(EndpointError::InvalidHandle)
    }

    pub fn index(self) -> usize { self.slot }
    pub fn generation(self) -> u64 { self.generation }
}

/// Read-only view of one live stream for batched readiness checks.
#[derive(Clone, Copy)]
pub struct StreamState<'a> {
    connection: &'a Connection,
    pool: &'a TxPool,
}

impl StreamState<'_> {
    pub fn state(self) -> State { self.connection.state() }
    pub fn close_reason(self) -> Option<crate::CloseReason> { self.connection.close_reason() }
    /// Whether a reader gets the end of the stream after the data, also if `close_reason` is a reset or a
    /// timeout: the peer's FIN and everything before it had arrived by then.
    pub fn ended_by_fin(self) -> bool { self.connection.ended_by_fin() }
    pub fn readable_bytes(self) -> usize {
        if self.state() == State::Closed {
            self.connection.terminal_readable_bytes()
        } else {
            self.connection.open_readable_bytes()
        }
    }
    pub fn writable(self, lowat: Option<u32>, request: TxTimestampRequest) -> bool {
        self.connection.writable(lowat, request)
    }
    pub fn writable_with_storage(self, lowat: Option<u32>, request: TxTimestampRequest) -> bool {
        self.writable(lowat, request)
            && (!self.connection.send_memory_throttled()
                || self.connection.allocated_send_room_in(self.pool) != 0)
    }
    pub fn queued_end(self) -> u64 { self.connection.queued_end() }
    pub fn send_progress(self) -> SendProgress { self.connection.send_progress() }
}

pub enum StreamRead {
    Connecting,
    Empty,
    Read {
        state: State,
        available: usize,
        reason: Option<crate::CloseReason>,
        result: Result<(usize, bool), EndpointError>,
    },
}

pub enum StreamReadFrames {
    Connecting,
    Empty,
    Read {
        state: State,
        available: usize,
        reason: Option<crate::CloseReason>,
        result: Result<(usize, usize, bool), EndpointError>,
    },
}

/// One ingress TCP segment in a batch offered to [`Endpoint::input_batch`].
pub struct BatchSegment<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub tcp: &'a [u8],
    pub metadata: crate::RxPacketMetadata,
    pub backing: Option<RxFrame>,
    pub rss_hash: u32,
}

/// Summary counters returned by [`Endpoint::input_batch`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BatchInputSummary {
    pub processed: usize,
    pub dropped: usize,
    pub gro_coalesced: usize,
    pub acks_compressed: usize,
}

/// Exclusive access to a live stream, off the fast path.
pub struct StreamIo<'a> {
    endpoint: &'a mut Endpoint,
    id: ConnectionId,
    reserved: bool,
}

impl StreamIo<'_> {
    #[inline]
    pub fn state(&self) -> StreamState<'_> {
        StreamState {
            connection: &self.endpoint.slots[self.id.slot].as_ref().unwrap().connection,
            pool: &self.endpoint.tx_pool,
        }
    }

    pub fn read_available(&self) -> Option<usize> {
        let stream = self.state();
        let available = stream.readable_bytes();
        let wait = stream.connection.would_wait_after_read(available, 0)
            && !self.reserved
            && stream.connection.at_time(self.endpoint.now);
        (!wait).then_some(available)
    }

    pub fn peek_timestamps(&self, count: usize) -> Result<Option<RxReadTimestamps>, EndpointError> {
        Ok(self.state().connection.peek_rx_timestamps(count)?)
    }

    #[inline]
    pub fn read_with_state(
        self,
        out: &mut [u8],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamRead, EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn_cold(self.id, |endpoint, finish| {
            let mut update = None;
            let read = endpoint.slots[index].as_mut().unwrap().read_with_state(
                endpoint.now, self.reserved, out, timestamps, &mut update,
            )?;
            ReadUpdate::finish_read(
                endpoint,
                index,
                matches!(read, StreamRead::Connecting | StreamRead::Empty),
                matches!(read, StreamRead::Read { result: Err(_), .. }),
                update,
                finish,
            );
            Ok(read)
        })
    }

    #[inline]
    pub fn read_frames_with_state(
        self,
        out: &mut [Option<RxFrame>],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamReadFrames, EndpointError> {
        let index = self.id.slot;
        let endpoint = self.endpoint;
        let bytes = endpoint.slots[index].as_ref().unwrap().connection.urgent_copy_bytes(out.len());
        let copy = if bytes == 0 { None } else { Some(endpoint.take_urgent_copy(index, bytes)?) };
        let read = endpoint.with_owner_turn_cold(self.id, |endpoint, finish| {
            let mut update = None;
            let read = endpoint.slots[index].as_mut().unwrap().read_frames_with_state(
                endpoint.now, self.reserved, out, timestamps, &mut update,
            )?;
            ReadUpdate::finish_read(
                endpoint,
                index,
                matches!(read, StreamReadFrames::Connecting | StreamReadFrames::Empty),
                matches!(read, StreamReadFrames::Read { result: Err(_), .. }),
                update,
                finish,
            );
            Ok(read)
        });
        // On success the caller now owns the copy. On failure no memory was retained.
        if let Some(taken) = copy {
            endpoint.settle(taken, 0, 0);
            endpoint.return_unused_room();
        }
        read
    }

    pub fn read(self, out: &mut [u8]) -> Result<usize, EndpointError> {
        self.read_with_wait(out).map(|(count, _)| count)
    }

    pub fn read_with_wait(self, out: &mut [u8]) -> Result<(usize, bool), EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn_cold(self.id, |endpoint, finish| {
            let slot = endpoint.slots[index].as_mut().unwrap();
            let state = slot.connection.state();
            let (read, update) = match slot.read_open(endpoint.now, self.reserved, out, state, 0, false) {
                Ok(ok) => ok,
                Err(error) => {
                    if !self.reserved {
                        endpoint.timer_turn.refresh(&mut endpoint.deadlines, index, slot, false, finish);
                    }
                    return Err(error.into());
                }
            };
            update.apply(endpoint, index, finish);
            Ok(read)
        })
    }

    pub fn write(
        self,
        bytes: &[u8],
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<usize, EndpointError> {
        self.endpoint.write_copy(self.id, bytes, true, false, false, None, timestamp)
    }

    pub fn read_terminal(self, out: &mut [u8]) -> Result<usize, EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn_cold(self.id, |endpoint, _| {
            let (count, charge) = endpoint.slots[index]
                .as_mut()
                .unwrap()
                .read_terminal(endpoint.now, self.reserved, out)?;
            if let Some((old, new)) = charge {
                endpoint.recharge(old, new);
            }
            Ok(count)
        })
    }
}

/// Octets taken from the limit for what is about to be allocated. [`Endpoint::settle`] ends that.
#[must_use]
#[derive(Clone, Copy, Debug, Default)]
pub struct Taken(usize);

/// Why the fast path could not open a transmit chunk.
#[derive(Debug)]
pub enum TxChunkError<E> {
    /// No usable chunk was available after reclaim and heap fallback.
    Exhausted,
    /// The budget or the arena refused the allocation.
    OutOfMemory,
    /// Reclaim failed.
    Io(E),
}

// Keep the take through reclaim. Settling it before insertion could put the group under
// pressure and then announce a return on every retry against an empty source.
struct TxChunkCharge<'a> {
    endpoint: &'a mut Endpoint,
    taken: Taken,
    claimed: usize,
}

impl TxChunkCharge<'_> {
    #[inline]
    fn commit(self) {
        let ep = &mut *self.endpoint;
        let bytes = self.taken.0;
        if bytes != 0 {
            // Keep the pool's advance for the next chunk too.
            let memory = ep.ordinary_memory();
            ep.budget.settle(bytes, (0, bytes), ep.now, |_| memory);
            ep.tx_pool_charged += bytes;
        }
        core::mem::forget(self);
    }
}

impl Drop for TxChunkCharge<'_> {
    #[cold]
    fn drop(&mut self) {
        let ep = &mut *self.endpoint;
        // A source can unwind even when releasing the old tail after the new one went in.
        ep.settle_taken::<false>(self.taken, 0, 0);
        if ep.budget.owns_share() {
            ep.budget.cancel_tx_chunk(self.claimed, ep.ordinary_high(), ep.now);
        } else if self.taken.0 != 0 {
            ep.budget.end_local_pressure(ep.now, ep.ordinary_memory().low);
        }
    }
}

struct WriteSlot<'a> {
    slot: &'a mut Slot,
    pool: &'a mut TxPool,
    pool_charged: &'a mut usize,
    budget: &'a mut crate::memory::Budget,
    waiters: &'a mut ReadyQueue,
    config: &'a EndpointConfig,
    fixed_bytes: usize,
    now: Instant,
}

struct CopyWrite<'a> {
    bytes: &'a [u8],
    push: bool,
    more: bool,
    end_of_record: bool,
}

struct WriteGrant {
    approved: usize,
    refused_growth: Option<(usize, usize)>,
}

enum WriteGrowth {
    Granted(WriteGrant),
    WakeAfterReclaim,
}

impl WriteSlot<'_> {
    fn recharge(&mut self, old: usize, new: usize) -> bool {
        let (held, taken) = (self.pool.storage_bytes(), Taken::default());
        if !Endpoint::settle_in::<false>(self.budget, self.config, self.now, held, self.pool_charged, taken, (old, new)) {
            return false;
        }
        if self.waiters.is_empty() {
            self.budget.set_waiting(false);
            return false;
        }
        true
    }

    /// Gives back what was taken for a chunk that never came. Nobody is woken: there is no more room than before.
    #[cold]
    fn return_refused_chunk(&mut self) {
        let unused = self.pool_charged.saturating_sub(self.pool.storage_bytes());
        *self.pool_charged -= unused;
        let low = self.budget.ordinary_memory(self.config.buffer_memory()).low;
        self.budget.reduce(unused, self.now, low);
    }

    #[inline(always)]
    fn settle_pool_charge(&mut self) -> bool {
        let new = self.pool.storage_bytes();
        if new == *self.pool_charged {
            return false;
        }
        let old = core::mem::replace(self.pool_charged, new);
        self.recharge(old, new)
    }

    fn stop_wait(&mut self, index: usize) {
        Endpoint::clear_memory_wait(Some(self.slot), self.waiters, self.budget, index);
    }

    fn room(&self, first: bool) -> usize {
        let spare = *self.pool_charged - self.pool.storage_bytes();
        Endpoint::high_in(self.budget, self.config, self.pool, first).saturating_sub(self.budget.allocated() - spare)
    }

    fn growth_room(&self, own_charge: usize) -> usize {
        let c = &self.slot.connection;
        Endpoint::send_growth_budget(
            self.config, self.budget, self.fixed_bytes, c, own_charge.saturating_add(c.send_chunk_bytes()), self.room(false), 0,
        )
    }

    #[inline(never)]
    fn prepare_write_growth(&mut self, accepted: usize, kind: SendWriteKind) -> WriteGrowth {
        let old_charge = self.slot.connection.buffer_charge();
        let cost = self.slot.connection.send_growth_cost_in(self.pool, accepted, kind).unwrap_or(0);
        Endpoint::want_in(self.budget, self.config, self.pool, *self.pool_charged, cost, true);
        let mut available = self.growth_room(old_charge);
        if self.shrink_for_growth(accepted, kind, available) {
            if self.settle_pool_charge() {
                return WriteGrowth::WakeAfterReclaim;
            }
            available = self.growth_room(old_charge);
        }
        match self.grow_prefix(old_charge, accepted, kind, available) {
            (_, true) => WriteGrowth::WakeAfterReclaim,
            (grant, false) => WriteGrowth::Granted(grant),
        }
    }

    /// Also tells whether that has freed memory.
    fn grow_prefix(
        &mut self,
        old_charge: usize,
        accepted: usize,
        kind: SendWriteKind,
        available: usize,
    ) -> (WriteGrant, bool) {
        let before = self.budget.allocated();
        // All there is, so that nothing here is allocated before it is taken. What isn't used goes back.
        let reserve_room = self.room(true);
        // As in `Endpoint::take_rest`, all of that lies in this member's own share.
        let taken = Endpoint::take_in(self.budget, self.config, self.now, self.pool, self.pool_charged, reserve_room, true)
            .expect("the room there is");
        let c = &mut self.slot.connection;
        let (mut approved, refused) = c.grow_send_prefix_in(self.pool, accepted, kind, available);
        if approved == 0 {
            approved = c.grow_one_segment(self.pool, accepted, kind, available, reserve_room);
            c.reserve_used |= approved != 0;
        }
        if approved < accepted { c.throttle_send(kind, accepted - approved); }
        // The chunks for what is approved come with the copy.
        let copies = kind == SendWriteKind::Copy && self.pool.prepare != crate::tx_pool::PrepareState::Promised;
        let chunks = if copies { self.pool.growth_bytes(approved) } else { 0 };
        let new_charge = self.slot.connection.buffer_charge();
        let held = self.pool.storage_bytes() + chunks;
        let grant = WriteGrant {
            approved,
            refused_growth: refused.filter(|_| approved < accepted).map(|wanted| (before, wanted)),
        };
        let charges = (old_charge, new_charge);
        (grant, Endpoint::settle_in::<false>(self.budget, self.config, self.now, held, self.pool_charged, taken, charges))
    }

    fn shrink_for_growth(&mut self, accepted: usize, kind: SendWriteKind, room: usize) -> bool {
        if !self.pool.has_idle_tail() {
            return false;
        }
        let needed = match kind {
            SendWriteKind::Copy if accepted <= self.pool.tail_remaining() => return false,
            SendWriteKind::Copy => self.pool.growth_bytes(accepted),
            SendWriteKind::Shared { .. } => 4096,
        };
        if room >= needed {
            return false;
        }
        self.pool.shrink();
        true
    }
}

struct ReadUpdate {
    charge: Option<(usize, usize)>,
    settled: bool,
}

impl ReadUpdate {
    #[inline(always)]
    fn finish_read(
        endpoint: &mut Endpoint,
        index: usize,
        idle_return: bool,
        failed: bool,
        update: Option<Self>,
        finish: bool,
    ) {
        if let Some(update) = update {
            update.apply(endpoint, index, finish);
        } else if finish && idle_return {
            endpoint.timer_turn = TimerTurn::Open;
        } else if failed && !endpoint.slot_output_reserved(index) {
            let slot = endpoint.slots[index].as_ref().unwrap();
            endpoint.timer_turn.refresh(&mut endpoint.deadlines, index, slot, false, finish);
        }
    }

    #[inline(always)]
    fn apply(self, endpoint: &mut Endpoint, index: usize, finish: bool) {
        let settled = self.settled && endpoint.memory_waiters.is_empty();
        if let Some((old, new)) = self.charge {
            endpoint.recharge(old, new);
        }
        if settled {
            if finish {
                endpoint.timer_turn = TimerTurn::Open;
            }
            // A settled read produced no window update or other work. Leave the
            // output queue alone, including a reply waiting for the peer's window.
        } else {
            endpoint.finish_unsettled_read(index, finish);
        }
        if endpoint.fast_path_egress_armed != 0 {
            endpoint.fast_path_try_arm_slot_if_armed(index, true);
        }
    }
}

#[inline(always)]
fn with_send_tx_parts<R>(
    connection: &Connection,
    pool: &TxPool,
    offset: usize,
    len: usize,
    f: impl FnOnce(&[TxPart<'_>]) -> R,
) -> R {
    if let Some(part) = connection.front_send_tx_part(pool.arena(), offset, len) {
        return f(&[part]);
    }
    let mut parts = TxPartsBuf::new();
    let covered = connection.send_tx_parts(pool.arena(), offset, len, &mut parts);
    debug_assert_eq!(covered, len);
    f(parts.as_slice())
}

pub enum FreshPoll {
    Unavailable,
    Empty { more_work: bool },
    Submitted { more_work: bool, owner_drained: bool },
    Reserved { more_work: bool, attempt: crate::TransmitAttempt },
}

pub enum FreshGroupPoll {
    Unavailable,
    Empty { more_work: bool },
    Submitted { more_work: bool, owner_drained: bool, segments: usize, payload_bytes: usize },
}

pub struct FreshTransmitGroup<'a> {
    slot: &'a mut Slot,
    pool: &'a mut TxPool,
    progress_una: &'a mut [u32],
    managed_context: Option<ntcp_path::ContextId>,
    owner: ConnectionId,
    bytes: &'a mut [u8],
    offset: usize,
    header: wire::Header,
    header_len: usize,
    payload_offset: usize,
    payload_len: usize,
    segment_payload_len: usize,
    segment_count: usize,
    ecn: u8,
}

impl FreshTransmitGroup<'_> {
    pub fn view(&self) -> crate::TransmitGroupView<'_> {
        let packet = Transmit {
            tx_timestamp: None,
            ecn: self.ecn,
            ..self.slot.transmit(self.owner, self.header_len + self.payload_len)
        };
        crate::TransmitGroupView {
            packet,
            header: self.header,
            options: &self.bytes[self.offset + 20..self.offset + self.header_len],
            payload_len: self.payload_len,
            segment_payload_len: self.segment_payload_len,
            segment_count: self.segment_count,
        }
    }

    pub fn owner(&self) -> ConnectionId { self.owner }
    pub fn header_bytes(&self) -> &[u8] { &self.bytes[self.offset..self.offset + self.header_len] }
    pub fn header_frame(&self) -> &[u8] { &self.bytes[..self.offset + self.header_len] }
    pub fn header_len(&self) -> usize { self.header_len }
    pub fn payload_len(&self) -> usize { self.payload_len }
    pub fn segment_payload_len(&self) -> usize { self.segment_payload_len }
    pub fn segment_count(&self) -> usize { self.segment_count }
    pub fn headroom(&mut self) -> &mut [u8] { &mut self.bytes[..self.offset] }

    /// Absolute start of the group's payload in the owner's send stream.
    /// The fresh offer still borrows the send buffer at the selected offset.
    #[cfg(feature = "tx-acceptance")]
    pub fn payload_stream_start(&self) -> Option<u64> {
        let connection = &self.slot.connection;
        let start = connection.acknowledged().checked_add(self.payload_offset as u64)?;
        let end = start.checked_add(self.payload_len as u64)?;
        (start < end && end <= connection.queued_end()).then_some(start)
    }

    pub fn plain_encapsulation(&mut self) -> Option<(ConnectedIpHeader<'_>, &mut [u8])> {
        self.slot.ipv4_options.is_empty().then(|| {
            (
                ConnectedIpHeader {
                    slot: self.slot,
                    len: self.header_len + self.payload_len,
                    ecn: self.ecn,
                },
                &mut self.bytes[..self.offset],
            )
        })
    }

    #[inline]
    pub fn with_tx_parts<R>(&self, f: impl FnOnce(&[TxPart<'_>]) -> R) -> R {
        with_send_tx_parts(&self.slot.connection, self.pool, self.payload_offset, self.payload_len, f)
    }

    pub fn managed_context(&self) -> Option<ntcp_path::ContextId> { self.managed_context }

    #[inline]
    pub fn take_neighbor_confirmation(&mut self) -> Option<Instant> {
        self.take_neighbor_confirmation_if(true)
    }

    #[inline]
    pub fn take_neighbor_confirmation_if(&mut self, needed: bool) -> Option<Instant> {
        self.slot.take_neighbor_confirmation(&mut self.progress_una[self.owner.slot], needed)
    }
}

pub struct FreshTransmit<'a> {
    slot: &'a mut Slot,
    pool: &'a mut TxPool,
    progress_una: &'a mut [u32],
    managed_context: Option<ntcp_path::ContextId>,
    owner: ConnectionId,
    attempt: &'a mut OnceCell<crate::TransmitAttempt>,
    reservation: Cell<Option<&'a mut crate::output_reservation::OutputReservation>>,
    packet: OnceCell<Transmit>,
    selected: &'a SelectedOutput,
    bytes: &'a mut [u8],
    offset: usize,
}

impl FreshTransmit<'_> {
    pub fn packet(&self) -> &Transmit {
        self.packet.get_or_init(|| self.slot.transmit(self.owner, self.selected.total_len))
    }
    pub fn owner(&self) -> ConnectionId { self.owner }
    pub fn header_len(&self) -> usize { self.selected.written_len }
    pub fn payload_len(&self) -> usize { self.selected.payload_len }
    pub fn plain_encapsulation(&mut self) -> Option<(ConnectedIpHeader<'_>, &mut [u8])> {
        self.slot.ipv4_options.is_empty().then(|| {
            (
                ConnectedIpHeader {
                    slot: self.slot,
                    len: self.selected.total_len,
                    ecn: self.slot.connection.last_output_ecn(),
                },
                &mut self.bytes[..self.offset],
            )
        })
    }
    pub fn attempt(&self) -> crate::TransmitAttempt {
        *self.attempt.get_or_init(|| {
            self.reservation
                .take()
                .expect("unissued fresh attempt")
                .token()
                .expect("preflighted fresh attempt")
        })
    }
    pub fn managed_context(&self) -> Option<ntcp_path::ContextId> { self.managed_context }
    #[inline]
    pub fn take_neighbor_confirmation(&mut self) -> Option<Instant> {
        self.take_neighbor_confirmation_if(true)
    }
    #[inline]
    pub fn take_neighbor_confirmation_if(&mut self, needed: bool) -> Option<Instant> {
        self.slot.take_neighbor_confirmation(&mut self.progress_una[self.owner.slot], needed)
    }
    pub fn encapsulation(&mut self) -> (&Transmit, &mut [u8]) {
        let packet = self.packet.get_or_init(|| self.slot.transmit(self.owner, self.selected.total_len));
        (packet, &mut self.bytes[..self.offset])
    }
    pub fn headroom(&mut self) -> &mut [u8] { &mut self.bytes[..self.offset] }
    pub fn header_frame(&self) -> &[u8] { &self.bytes[..self.offset + self.selected.written_len] }
    pub fn carries_payload(&self) -> bool {
        let carries = self.selected.payload_len != 0 || self.selected.keepalive_garbage;
        debug_assert_eq!(
            carries,
            self.selected.total_len > usize::from(self.bytes[self.offset + 12] >> 4) * 4
        );
        carries
    }

    #[inline]
    pub fn with_tx_packet<R>(&mut self, minimum: usize, f: impl FnOnce(&TxPacket<'_>) -> R) -> Option<R> {
        let total = self.offset + self.selected.total_len;
        if total < minimum {
            return self.with_tx_packet_padded(minimum, total, f);
        }
        let header = self.header_frame();
        if self.selected.payload_len == 0 {
            return Some(f(&TxPacket { header, payload: &[] }));
        }
        if let Some(part) = self.slot.connection.front_send_tx_part(
            self.pool.arena(),
            self.selected.payload_offset,
            self.selected.payload_len,
        ) {
            let parts = [part];
            return Some(f(&TxPacket { header, payload: &parts }));
        }
        Some(self.with_tx_packet_multi(f))
    }

    #[cold]
    fn with_tx_packet_padded<R>(
        &mut self,
        minimum: usize,
        total: usize,
        f: impl FnOnce(&TxPacket<'_>) -> R,
    ) -> Option<R> {
        if minimum > self.bytes.len() {
            return None;
        }
        if self.selected.payload_len != 0 {
            let mut at = self.offset + self.selected.written_len;
            let bytes = &mut *self.bytes;
            with_send_tx_parts(
                &self.slot.connection,
                self.pool,
                self.selected.payload_offset,
                self.selected.payload_len,
                |parts| {
                    for part in parts {
                        let src = part.bytes();
                        bytes[at..at + src.len()].copy_from_slice(src);
                        at += src.len();
                    }
                },
            );
            debug_assert_eq!(at, total);
        }
        self.bytes[total..minimum].fill(0);
        Some(f(&TxPacket { header: &self.bytes[..minimum], payload: &[] }))
    }

    #[cold]
    fn with_tx_packet_multi<R>(&self, f: impl FnOnce(&TxPacket<'_>) -> R) -> R {
        let mut parts = TxPartsBuf::new();
        let covered = self.slot.connection.send_tx_parts(
            self.pool.arena(),
            self.selected.payload_offset,
            self.selected.payload_len,
            &mut parts,
        );
        debug_assert_eq!(covered, self.selected.payload_len);
        f(&TxPacket { header: self.header_frame(), payload: parts.as_slice() })
    }
}

struct FreshOffer<'a> {
    endpoint: &'a mut Endpoint,
    owner: ConnectionId,
    bytes: &'a mut [u8],
    offset: usize,
    pending: Option<SelectedOutput>,
    reservation: Option<usize>,
    attempt: OnceCell<crate::TransmitAttempt>,
    record: Option<crate::connection::StreamRecord>,
}

impl Drop for FreshOffer<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.reservation.is_some() {
            self.capture_unsubmitted();
        }
    }
}

impl FreshOffer<'_> {
    #[cold]
    fn capture_unsubmitted(&mut self) -> FreshPoll {
        let index = self.reservation.take().unwrap();
        let attempt = self.attempt.take().unwrap_or_else(|| {
            self.endpoint.reservations[index].token().expect("preflighted fresh attempt")
        });
        let selected = self.pending.unwrap();
        self.endpoint.output.move_to_back(self.owner.slot);
        let slot = self.endpoint.slots[self.owner.slot].as_mut().unwrap();
        let packet = slot.transmit(self.owner, selected.total_len);
        if let Some(record) = self.record.take() {
            slot.connection.finish_offered_record(record);
        }
        let tcp = &self.bytes[self.offset..self.offset + selected.written_len];
        self.endpoint
            .capture_selection(attempt.reservation, attempt, &packet, tcp, selected, None, None, None)
            .expect("live scalar transmit owner");
        FreshPoll::Reserved { more_work: true, attempt }
    }
}

pub struct PreparedTransmit<'a> {
    endpoint: &'a mut Endpoint,
    index: usize,
    now: Instant,
}

impl PreparedTransmit<'_> {
    pub fn with_tx_parts<R>(&self, f: impl FnOnce(&[TxPart<'_>]) -> R) -> R {
        let slot = &self.endpoint.reservations[self.index];
        let r = slot.current.as_ref().unwrap();
        if slot.inline_payload_len != 0 || r.emitted_bytes == 0 || slot.is_shared() {
            f(&[])
        } else {
            let mut parts = TxPartsBuf::new();
            slot.collect_parts(self.endpoint.tx_pool.arena(), r.offset, r.emitted_bytes, &mut parts);
            f(parts.as_slice())
        }
    }

    pub fn submitted(self, receipt: crate::PhysicalReceipt) {
        self.endpoint.commit_validated_transmit_receipt(self.now, self.index, Some(receipt));
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ListenerId {
    slot: usize,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressValidation {
    Bind { local: IpAddr },
    Open { local: IpAddr, remote: IpAddr },
    Incoming { source: IpAddr, destination: IpAddr },
    Route { source: IpAddr, destination: IpAddr, hop: IpAddr },
}

/// RFC 4987 SYN cookie policy (matching Linux `net.ipv4.tcp_syncookies` 0/1/2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SynCookies {
    /// Disabled (`tcp_syncookies = 0`).
    #[default]
    Off,
    /// Issue stateless SYN cookies on SYN queue overflow unless the accept
    /// queue is full (`tcp_syncookies = 1`).
    Overflow,
    /// Always issue stateless SYN cookies on fresh passive SYNs unless the
    /// accept queue is full (`tcp_syncookies = 2`).
    Always,
}

#[derive(Clone, Debug)]
pub struct EndpointConfig {
    pub max_connections: usize,
    pub preallocate_connections: usize,
    pub ipv4_options_enabled: bool,
    pub error_reports: bool,
    pub reuse_time_wait: bool,
    pub syn_cookies: SynCookies,
    pub max_time_wait: usize,
    pub max_listeners: usize,
    pub max_control_packets: usize,
    pub max_setup_cache_entries: usize,
    pub max_route_policies: usize,
    /// The limit for buffer memory, in octets: ntcp holds no more of a program's data than fits in it.
    ///
    /// What counts:
    /// - Data to send, in whole chunks (64 KiB from DPDK, iavf and mlx5 by default, 16 KiB from the heap), until the
    ///   peer has acknowledged it and the device has given the chunk back, also after the connection was closed or reset.
    /// - Received frames until they are read, each with its whole buffer and 192 octets.
    /// - A reserve for each open connection, so that its first segment each way always finds room: the MSS and 745
    ///   octets to send, and one received frame. That is 4,765 octets on DPDK at an MTU of 1,500. With the first
    ///   connection come 7,840 octets once.
    /// - ICMP messages that wait, and 1,536 octets for each of `max_connections`, for a packet that waits.
    /// - What ntcp-native has for itself, from the start: 12.6 MB for resends and small packets on the fast path, up to 64
    ///   empty chunks for reuse (4 MiB on DPDK, 1 MiB from the default heap source, none on iavf and mlx5), reassembly,
    ///   and by default one MTU for each of `max_connections`. With 256 of them that is 17.3 MB on DPDK. The last are
    ///   places for packets that arrive while their connection's own last one waits for the device. An aggregate from LRO
    ///   is longer than its place: it counts with its whole buffer, or is dropped if there is no room.
    ///
    /// What doesn't count, and who controls it:
    /// - The driver's packet buffers, also those for its own copies of what is sent: the port's options,
    ///   `mbufs_per_queue` for DPDK, `rx_buffers_per_queue`, `tx_chunks_per_queue` and `tx_bounce_buffers_per_queue`
    ///   for iavf and mlx5, `frame_count` for AF_XDP. For af-packet and tun it is one burst at most.
    /// - Outside a group, chunks that the device still holds when its network is dropped. iavf and mlx5 free them at
    ///   once. A DPDK port keeps them until it closes, at most 64 MiB for each queue of 1,024 descriptors.
    /// - Frames that the program has borrowed with `try_read_frames`, until it drops them.
    /// - The program's own memory in `try_write_shared`.
    /// - What ntcp keeps of connections besides data, their records, tables and empty lists: 4.25 MB with 252
    ///   connections, measured.
    ///
    /// How to choose it: ntcp-native's `NetworkConfig::memory_for` gives the limit with which connections with full
    /// buffers of a given size are never held back. For 256 connections with 64 KiB each way on DPDK that is about
    /// 211 MB, as each connection can keep three chunks and twice the sum is needed. With less nothing is lost:
    /// writes wait until there is room, received frames without room are dropped and sent again by the peer, and new
    /// connections are refused. A network whose limit has no room for its own buffers and one connection isn't made.
    ///
    /// The members of a group share its limit instead, and all that counts is the sum over them.
    pub max_buffer_bytes: usize,
    /// Above this many octets there is memory pressure. It limits buffer growth without taking connections off the
    /// fast path. The default is two thirds of the limit. If both thresholds are `None`, it is two thirds of what
    /// ntcp-native's own buffers leave.
    pub buffer_pressure_bytes: Option<usize>,
    /// Pressure ends at this many octets. By default half of the limit, reckoned as for `buffer_pressure_bytes`.
    pub buffer_low_bytes: Option<usize>,
    pub hop_limit: u8,
    pub dscp: u8,
    pub autocorking: bool,
    pub connection: ConnectionConfig,
    pub timer_wheel: crate::TimerWheel,
}

impl EndpointConfig {
    pub fn timer_wheel_geometry(&self) -> Result<crate::TimerWheelGeometry, EndpointError> {
        let geometry = self.timer_wheel.geometry(self.connection.timebase.units_per_second)?;
        if self.connection.timebase.ticks_from_us(self.connection.longest_timer_us())
            > geometry.coverage
        {
            return Err(Error::InvalidArgument.into());
        }
        Ok(geometry)
    }

    pub fn validate(&self) -> Result<(), EndpointError> {
        let c = &self.connection;
        if !(1..=1_024).contains(&self.max_setup_cache_entries)
            || self.max_route_policies > 1024
            || c.advertised_mss == Some(0)
            || c.pmtud.is_some_and(|p| p.first_hop_mtu < 68)
            || !c.valid_timestamp_timebase()
            || !c.valid_pacing()
            || c.time_wait_us == 0
            || c.timestamp_bytes_per_tick == 0
            || c.timestamp_bytes_per_tick >= 1 << 31
            || (c.accecn && !c.ecn)
            || c.challenge_ack_limit == 0
            || c.challenge_ack_interval_us == 0
            || self.max_connections == 0
            || self.max_time_wait > 1 << 30
            || c.send_ip_payload_limit < c.minimum_send_budget()
            || c.receive_ip_payload_limit < 21
            || self.max_listeners == 0
            || self.hop_limit == 0
            || self.dscp > 63
            || c.send_capacity_min == 0
            || c.send_capacity_max >= 1 << 30
            || c.receive_capacity_min == 0
            || c.receive_capacity_max > (65535usize << 14)
        {
            return Err(Error::InvalidArgument.into());
        }
        if let Some(p) = c.pmtud {
            p.policy.search_aging.ticks(c.timebase.units_per_second)?;
            if c.validate(true).is_err() && c.validate(false).is_err() {
                return Err(Error::InvalidArgument.into());
            }
        }
        if self.buffer_pressure_bytes.is_some() || self.buffer_low_bytes.is_some() {
            let memory = self.buffer_memory();
            if memory.low >= memory.pressure || memory.pressure > memory.high {
                return Err(Error::InvalidArgument.into());
            }
        }
        self.validate_preallocation()?;
        self.timer_wheel_geometry()?;
        Ok(())
    }

    pub fn buffer_memory(&self) -> crate::BufferMemory {
        crate::BufferMemory::resolve(
            self.max_buffer_bytes,
            self.buffer_pressure_bytes,
            self.buffer_low_bytes,
        )
    }

    pub fn buffers(&self) -> crate::Buffers {
        crate::Buffers {
            send: self.connection.send_buffer(),
            receive: self.connection.receive_buffer(),
            memory: self.buffer_memory(),
        }
    }

    pub fn connection_charge(
        &self,
        tx_timestamp_phases: usize,
        rx_timestamp_ranges: usize,
    ) -> Option<usize> {
        Connection::open_bytes(usize::from(self.connection.mss))?
            .checked_add(crate::tx_timestamp::TxTimestamps::allocation_bytes(tx_timestamp_phases)?)?
            .checked_add(crate::rx_timestamp::RxTimestamps::allocation_bytes(rx_timestamp_ranges)?)
    }

    pub(crate) fn default_rx_frame_reserve(&self) -> usize {
        usize::from(self.connection.mss) + 86 + crate::rx_queue::RX_ENTRY_TRUESIZE
    }

    /// Fixed buffer memory reserve held once per Network while at least one connection is open.
    pub const fn network_reserve() -> usize {
        crate::memory::NETWORK_RESERVE
    }

    /// Buffer memory reserved per open connection for its guaranteed first send and receive segments.
    pub fn connection_reserve(&self, rx_frame_charge: usize) -> usize {
        Connection::send_reserve(self.connection.mss)
            + rx_frame_charge.max(self.default_rx_frame_reserve())
    }

    pub fn output_reservations_charge(
        &self,
        count: usize,
        _packet_bytes: usize,
        _gso: Option<crate::GsoLimits>,
    ) -> Option<usize> {
        core::mem::size_of::<crate::output_reservation::OutputReservation>()
            .checked_add(RESERVATION_INITIAL_PARTS.checked_mul(core::mem::size_of::<OwnedTxPart>())?)?
            .checked_mul(count)
    }

    fn validate_preallocation(&self) -> Result<(), EndpointError> {
        let per_conn = Connection::open_bytes(usize::from(self.connection.mss))
            .ok_or(EndpointError::LimitReached)?;
        if self.preallocate_connections > self.max_connections {
            return Err(EndpointError::LimitReached);
        }
        let reserve = if self.preallocate_connections == 0 {
            0
        } else {
            Self::network_reserve()
                .checked_add(
                    self.preallocate_connections
                        .checked_mul(self.connection_reserve(0))
                        .ok_or(EndpointError::LimitReached)?,
                )
                .ok_or(EndpointError::LimitReached)?
        };
        self.preallocate_connections
            .checked_mul(per_conn)
            .and_then(|bytes| bytes.checked_add(reserve))
            .filter(|&bytes| bytes <= self.max_buffer_bytes)
            .ok_or(EndpointError::LimitReached)?;
        Ok(())
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//# The absence of a
//# Diffserv field value or security/compartment specification in the
//# OPEN call indicates the default values must be used.
impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            preallocate_connections: 0,
            ipv4_options_enabled: false,
            error_reports: true,
            reuse_time_wait: false,
            syn_cookies: SynCookies::Off,
            max_time_wait: 65_536,
            max_listeners: 64,
            max_control_packets: 64,
            max_setup_cache_entries: 64,
            max_route_policies: 64,
            max_buffer_bytes: 256 * 1024 * 1024,
            buffer_pressure_bytes: None,
            buffer_low_bytes: None,
            hop_limit: 64,
            dscp: 0,
            autocorking: true,
            connection: ConnectionConfig::default(),
            timer_wheel: crate::TimerWheel::Internet,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointError {
    Connection(Error),
    InvalidHandle,
    OutputReserved,
    ReservationMtuTooSmall,
    LimitReached,
    AddressInUse,
    InvalidAddress,
    Ipv4Options(Ipv4OptionsError),
    Registration(crate::Ipv4RegistrationError),
    /// The connection has left the fast path, but the fast path's owner has not handed back all it
    /// holds of it (`Endpoint::fast_path_inject_flights`). The call had no effect on the
    /// connection and can be made again once the handover is through.
    FastPathPending,
}
impl From<Ipv4OptionsError> for EndpointError {
    fn from(error: Ipv4OptionsError) -> Self { Self::Ipv4Options(error) }
}
impl From<crate::Ipv4RegistrationError> for EndpointError {
    fn from(error: crate::Ipv4RegistrationError) -> Self { Self::Registration(error) }
}
impl From<Error> for EndpointError {
    fn from(error: Error) -> Self { Self::Connection(error) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<C = ConnectionEvents> {
    Connection(ConnectionId, C),
    Acceptable(ListenerId),
    RouteAdvice(Tuple),
    PassiveError { listener: ListenerId, tuple: Tuple, error: crate::NetworkError },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpHeader {
    pub ip: IpMetadata,
    pub hop_limit: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub flow_label: u32,
}

#[derive(Clone, Copy)]
pub struct ConnectedIpHeader<'a> {
    slot: &'a Slot,
    len: usize,
    ecn: u8,
}

impl<'a> ConnectedIpHeader<'a> {
    pub fn fields(self) -> IpHeader { IpHeader { ecn: self.ecn, ..self.slot.ip_header() } }
    pub fn ip(self) -> &'a IpMetadata { &self.slot.connection.ip }
    pub fn hop_limit(self) -> u8 { self.slot.hop_limit }
    pub fn dscp(self) -> u8 { self.slot.dscp }
    pub fn ecn(self) -> u8 { self.ecn }
    pub fn flow_label(self) -> u32 { self.slot.flow_label }
    pub fn tcp_len(self) -> usize { self.len }
    pub fn address_protocol_sum(self) -> u16 { self.slot.connection.pseudo_header().address_protocol_sum() }
    pub fn matches_route(self, route: &crate::ManagedRoute) -> bool {
        self.slot.matches_route(route, self.slot.connection.ip.destination)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transmit {
    pub tx_timestamp: Option<TxTimestampToken>,
    pub connection: Option<ConnectionId>,
    pub ipv4_options: OutgoingIpv4Options,
    pub ecn: u8,
    pub ip: IpMetadata,
    pub len: usize,
    pub hop_limit: u8,
    pub dscp: u8,
    pub flow_label: u32,
    pub mark: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollTransmit {
    pub packet: Option<Transmit>,
    pub more_work: bool,
}
#[derive(Clone, Copy)]
pub(crate) struct Polled {
    more_work: bool,
    attempt: Option<crate::TransmitAttempt>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputDisposition {
    Processed,
    Dropped,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Ipv4Flow {
    addresses: [core::net::Ipv4Addr; 2],
    wire_ports: u32,
}
impl Ipv4Flow {
    fn wire_ports(local: u16, remote: u16) -> u32 {
        (u32::from(remote) << 16) | u32::from(local)
    }

    fn from_tuple(tuple: &ScopedTuple) -> Option<Self> {
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) =
            (&tuple.tuple.local, &tuple.tuple.remote)
        else {
            return None;
        };
        tuple.zone.is_none().then(|| Self {
            addresses: [*local.ip(), *remote.ip()],
            wire_ports: Self::wire_ports(local.port(), remote.port()),
        })
    }

    #[inline(always)]
    fn ne_keys(self) -> (u32, u32, u32) {
        (
            u32::from_ne_bytes(self.addresses[0].octets()),
            u32::from_ne_bytes(self.addresses[1].octets()),
            self.wire_ports,
        )
    }
}

#[derive(Clone, Copy)]
enum Bucket {
    Empty,
    Deleted,
    Ipv4(Ipv4Flow, usize),
    Scoped(usize),
}

impl Bucket {
    fn occupied(tuple: ScopedTuple, slot: usize) -> Self {
        match Ipv4Flow::from_tuple(&tuple) {
            Some(key) => Self::Ipv4(key, slot),
            None => Self::Scoped(slot),
        }
    }

    fn owner(&self, tuple: &ScopedTuple, v4: Option<Ipv4Flow>, slots: &[Option<Slot>]) -> Option<usize> {
        match self {
            Self::Ipv4(key, slot) if Some(*key) == v4 => Some(*slot),
            Self::Scoped(slot) if v4.is_none() => slots[*slot]
                .as_ref()
                .filter(|s| s.connection.scoped_tuple() == *tuple)
                .map(|_| *slot),
            _ => None,
        }
    }

    fn matches_owner(&self, v4: Option<Ipv4Flow>, owner: usize) -> bool {
        match self {
            Self::Ipv4(key, slot) => Some(*key) == v4 && *slot == owner,
            Self::Scoped(slot) => v4.is_none() && *slot == owner,
            _ => false,
        }
    }
}

struct TupleTable {
    buckets: Vec<Bucket>,
    ipv4: crate::fast_path_demux::Ipv4FlowDemux,
}
impl TupleTable {
    fn new(capacity: usize, seed: u64) -> Result<Self, EndpointError> {
        let count = capacity
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(EndpointError::LimitReached)?;
        let ipv4 = crate::fast_path_demux::Ipv4FlowDemux::try_new(capacity, seed)
            .map_err(|_| Error::NoMemory)?;
        let mut buckets = reserved_vec(count)?;
        buckets.resize(count, Bucket::Empty);
        Ok(Self { buckets, ipv4 })
    }

    #[inline(always)]
    fn predicted_ipv4(
        &self,
        local: core::net::Ipv4Addr,
        remote: core::net::Ipv4Addr,
        wire_ports: u32,
    ) -> Option<usize> {
        self.ipv4.lookup(
            u32::from_ne_bytes(local.octets()),
            u32::from_ne_bytes(remote.octets()),
            wire_ports,
        )
    }

    #[inline(always)]
    fn predicted_ipv4_with_hash(
        &mut self,
        local: core::net::Ipv4Addr,
        remote: core::net::Ipv4Addr,
        wire_ports: u32,
        rss_hash: u32,
    ) -> Option<usize> {
        self.ipv4.lookup_with_rss(
            u32::from_ne_bytes(local.octets()),
            u32::from_ne_bytes(remote.octets()),
            wire_ports,
            rss_hash,
        )
    }

    #[inline]
    fn predicted(&self, tuple: ScopedTuple, _slots: &[Option<Slot>]) -> Option<usize> {
        let v4 = Ipv4Flow::from_tuple(&tuple)?;
        self.predicted_ipv4(v4.addresses[0], v4.addresses[1], v4.wire_ports)
    }

    fn find(&self, hash: usize, tuple: ScopedTuple, slots: &[Option<Slot>]) -> Option<usize> {
        if let Some(v4) = Ipv4Flow::from_tuple(&tuple) {
            return self.predicted_ipv4(v4.addresses[0], v4.addresses[1], v4.wire_ports);
        }
        let mask = self.buckets.len() - 1;
        for probe in 0..self.buckets.len().min(64) {
            let entry = &self.buckets[hash.wrapping_add(probe) & mask];
            if let Some(slot) = entry.owner(&tuple, None, slots) {
                return Some(slot);
            }
            if matches!(entry, Bucket::Empty) {
                return None;
            }
        }
        None
    }

    fn insert(&mut self, hash: usize, tuple: ScopedTuple, slot: usize) -> Result<(), EndpointError> {
        let mask = self.buckets.len() - 1;
        for probe in 0..self.buckets.len().min(64) {
            let pos = hash.wrapping_add(probe) & mask;
            if matches!(self.buckets[pos], Bucket::Empty | Bucket::Deleted) {
                if let Some(v4) = Ipv4Flow::from_tuple(&tuple) {
                    let (l, r, p) = v4.ne_keys();
                    if !self.ipv4.insert(l, r, p, slot) {
                        return Err(EndpointError::LimitReached);
                    }
                }
                self.buckets[pos] = Bucket::occupied(tuple, slot);
                return Ok(());
            }
        }
        Err(EndpointError::LimitReached)
    }

    fn replace(&mut self, hash: usize, tuple: ScopedTuple, old: usize, new: usize) -> bool {
        let Some(pos) = self.position_of(hash, tuple, old) else {
            return false;
        };
        if let Some(v4) = Ipv4Flow::from_tuple(&tuple) {
            let (l, r, p) = v4.ne_keys();
            let _ = self.ipv4.replace(l, r, p, old, new);
        }
        self.buckets[pos] = Bucket::occupied(tuple, new);
        true
    }

    fn remove(&mut self, hash: usize, tuple: ScopedTuple, owner: usize) {
        if let Some(v4) = Ipv4Flow::from_tuple(&tuple) {
            let (l, r, p) = v4.ne_keys();
            let _ = self.ipv4.remove(l, r, p, owner);
        }
        if let Some(pos) = self.position_of(hash, tuple, owner) {
            self.buckets[pos] = Bucket::Deleted;
        }
    }

    fn position_of(&self, hash: usize, tuple: ScopedTuple, owner: usize) -> Option<usize> {
        let mask = self.buckets.len() - 1;
        let v4 = Ipv4Flow::from_tuple(&tuple);
        for probe in 0..self.buckets.len().min(64) {
            let pos = hash.wrapping_add(probe) & mask;
            let bucket = &self.buckets[pos];
            if bucket.matches_owner(v4, owner) {
                return Some(pos);
            }
            if matches!(bucket, Bucket::Empty) {
                break;
            }
        }
        None
    }
}

#[repr(C, align(32))]
pub(crate) struct Slot {
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
    //# Note that a TCP implementation MUST keep track of whether a
    //# connection has reached SYN-RECEIVED state as the result of a passive
    //# OPEN or an active OPEN (MUST-11).
    pub(crate) listener: Option<ListenerId>,
    fast_open_owner: Option<ListenerId>,
    pub(crate) memory_retry: Option<Instant>,
    pub(crate) connection: Box<Connection>,
    pub(crate) generation: u64,
    mark: u32,
    flow_label: u32,
    received_traffic_class: Option<u8>,
    received_link: Option<ntcp_path::LinkId>,
    pub(crate) ipv4_options: OutgoingIpv4Options,
    accepted_ready: bool,
    pub(crate) released: bool,
    pub(crate) listener_closed: bool,
    closed_output_drained: bool,
    has_reserve: bool,
    pub(crate) mapped: bool,
    time_wait: bool,
    hop_limit: u8,
    dscp: u8,
    received_ipv4_options: Option<Ipv4Options>,
    reuse_address: bool,
    explicit_route: bool,
    cookie_ts_override: bool,
    syn_received: bool,
    cookie_iss: Option<u32>,
    pending_cookie_bucket: u32,
    pending_cookie_next: u32,
    // Position in the listener's children, valid while listener is set.
    pub(crate) child_at: u32,
    cookie_min_send_budget: u16,
    passive_irs: u32,
    receive_authority: Option<ListenerId>,
}

enum ReadPrecheck {
    Connecting,
    Empty,
    Ready { state: State, terminal: bool, available: usize, reason: Option<crate::CloseReason> },
}

impl Slot {
    #[inline(always)]
    fn precheck_read(&self, now: Instant, reserved: bool) -> ReadPrecheck {
        let c = &self.connection;
        let state = c.state();
        if matches!(state, State::SynSent | State::SynReceived) {
            return ReadPrecheck::Connecting;
        }
        let terminal = state == State::Closed;
        let available = if terminal { c.terminal_readable_bytes() } else { c.open_readable_bytes() };
        if c.would_wait_after_read(available, 0) && !reserved && c.at_time(now) {
            return ReadPrecheck::Empty;
        }
        ReadPrecheck::Ready { state, terminal, available, reason: c.close_reason() }
    }

    #[inline(always)]
    fn prepare_read_open(&mut self, now: Instant, reserved: bool) -> Result<bool, Error> {
        let c = &mut self.connection;
        let same_clock = c.at_time(now);
        let quiet_clock = same_clock || c.quiet_advance(now);
        if reserved {
            c.forget_reserved_undo();
        } else if !same_clock {
            c.update_time(now)?;
        }
        Ok(quiet_clock)
    }

    #[inline(always)]
    fn finalize_read_open(
        &mut self,
        quiet_clock: bool,
        update: bool,
        storage: usize,
        reserved: bool,
    ) -> ReadUpdate {
        self.connection.adjust_receive_space_if_due();
        let charge = self.connection.settle_receive_storage(storage);
        let settled = quiet_clock
            && !update
            && !reserved
            && self.steady()
            && !self.connection.refresh_work();
        ReadUpdate { charge, settled }
    }

    #[inline(always)]
    fn read_with_state(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [u8],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
        update: &mut Option<ReadUpdate>,
    ) -> Result<StreamRead, EndpointError> {
        let ReadPrecheck::Ready { state, terminal, available, reason } = self.precheck_read(now, reserved) else {
            return Ok(match self.connection.state() {
                State::SynSent | State::SynReceived => StreamRead::Connecting,
                _ => StreamRead::Empty,
            });
        };
        let admitted = available != 0 && !out.is_empty();
        if let Some(timestamps) = timestamps
            && admitted
        {
            self.connection.peek_rx_timestamps_into(
                self.connection.urgent_read_limit(out.len()).min(available),
                timestamps,
            )?;
        }
        let result = if terminal {
            self.read_terminal(now, reserved, out).map(|(len, charge)| {
                if charge.is_some() {
                    *update = Some(ReadUpdate { charge, settled: true });
                }
                (len, false)
            })
        } else {
            self.read_open(now, reserved, out, state, available, admitted)
                .map(|(read, changes)| {
                    *update = Some(changes);
                    read
                })
                .map_err(EndpointError::Connection)
        };
        Ok(StreamRead::Read { state, available, reason, result })
    }

    #[inline(always)]
    fn read_open(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [u8],
        state: State,
        available: usize,
        admitted: bool,
    ) -> Result<((usize, bool), ReadUpdate), Error> {
        let quiet_clock = self.prepare_read_open(now, reserved)?;
        let (count, waiting, update, storage) = if admitted {
            self.connection.consume_stream_with_wait(out, state, available, reserved)
        } else {
            let (count, update, storage) = self.connection.read_stream(out)?;
            let waiting = !reserved && self.connection.would_wait_now();
            (count, waiting, update, storage)
        };
        Ok(((count, waiting), self.finalize_read_open(quiet_clock, update, storage, reserved)))
    }

    #[cold]
    #[inline(never)]
    fn read_terminal(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [u8],
    ) -> Result<(usize, Option<(usize, usize)>), EndpointError> {
        if !reserved {
            self.connection.update_time(now)?;
        }
        let count = self.connection.read_terminal(out)?;
        Ok((count, self.connection.settle_receive_charge()))
    }

    #[inline(always)]
    fn read_frames_with_state(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [Option<RxFrame>],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
        update: &mut Option<ReadUpdate>,
    ) -> Result<StreamReadFrames, EndpointError> {
        let ReadPrecheck::Ready { state, terminal, available, reason } = self.precheck_read(now, reserved) else {
            return Ok(match self.connection.state() {
                State::SynSent | State::SynReceived => StreamReadFrames::Connecting,
                _ => StreamReadFrames::Empty,
            });
        };
        let admitted = available != 0 && !out.is_empty();
        if let Some(timestamps) = timestamps
            && admitted
        {
            let bytes = self.connection.peek_frames_bytes(out.len()).min(available);
            self.connection.peek_rx_timestamps_into(bytes, timestamps)?;
        }
        let result = if terminal {
            self.read_frames_terminal(now, reserved, out).map(|(frames, len, charge)| {
                if charge.is_some() {
                    *update = Some(ReadUpdate { charge, settled: true });
                }
                (frames, len, false)
            })
        } else {
            self.read_frames_open(now, reserved, out, state, available, admitted)
                .map(|(read, changes)| {
                    *update = Some(changes);
                    read
                })
                .map_err(EndpointError::Connection)
        };
        Ok(StreamReadFrames::Read { state, available, reason, result })
    }

    #[inline(always)]
    fn read_frames_open(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [Option<RxFrame>],
        state: State,
        available: usize,
        admitted: bool,
    ) -> Result<((usize, usize, bool), ReadUpdate), Error> {
        let quiet_clock = self.prepare_read_open(now, reserved)?;
        let (frames, count, waiting, update, storage) = if admitted {
            self.connection
                .consume_frames_stream_with_wait(out, state, available, reserved)?
        } else {
            let (frames, count, update, storage) = self.connection.read_frames_stream(out)?;
            let waiting = !reserved && self.connection.would_wait_now();
            (frames, count, waiting, update, storage)
        };
        Ok(((frames, count, waiting), self.finalize_read_open(quiet_clock, update, storage, reserved)))
    }

    #[cold]
    #[inline(never)]
    fn read_frames_terminal(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [Option<RxFrame>],
    ) -> Result<(usize, usize, Option<(usize, usize)>), EndpointError> {
        if !reserved {
            self.connection.update_time(now)?;
        }
        let (frames, count) = self.connection.read_frames_terminal(out)?;
        Ok((frames, count, self.connection.settle_receive_charge()))
    }

    fn application_events_pending(&self) -> bool {
        self.listener.is_none() && !self.released && self.connection.events_pending()
    }

    pub(crate) fn queue_output(&self, output: &mut ReadyQueue, index: usize) {
        if self.mapped && !output.contains(index) && !self.connection.output_idle() {
            output.push(index);
        }
    }

    fn take_neighbor_confirmation(&self, progress_una: &mut u32, needed: bool) -> Option<Instant> {
        let una = self.connection.unacknowledged();
        if una == *progress_una {
            return None;
        }
        *progress_una = una;
        needed.then(|| self.connection.delivered_sent_at()).flatten()
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# The Diffserv field value indicated by the user only impacts outgoing
    //# packets, may be altered en route through the network, and has no
    //# direct bearing or relation to received packets.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //# The Differentiated Services field will be specified independently in
    //# each direction on the connection, so that the receiver application
    //# will specify the Differentiated Services field used for ACK segments.
    fn ip_header(&self) -> IpHeader {
        IpHeader {
            ip: self.connection.ip,
            hop_limit: self.hop_limit,
            dscp: self.dscp,
            ecn: self.connection.last_output_ecn(),
            flow_label: self.flow_label,
        }
    }

    fn transmit(&self, id: ConnectionId, len: usize) -> Transmit {
        let header = self.ip_header();
        Transmit {
            connection: Some(id),
            tx_timestamp: self.connection.last_output_range.map(|range| TxTimestampToken::new(id, range)),
            ecn: header.ecn,
            ipv4_options: self.ipv4_options,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
            //# At all other times, a previous segment has either been sent or
            //# received on this connection, and TCP implementations MUST use the
            //# same local address that was used in those previous segments (MUST-
            //# 45).
            ip: header.ip,
            len,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
            //# TCP implementations
            //# SHOULD pass the current Differentiated Services field value without
            //# change to the IP layer, when it sends segments on the connection
            //# (SHLD-22).
            hop_limit: header.hop_limit,
            dscp: header.dscp,
            flow_label: header.flow_label,
            mark: self.mark,
        }
    }

    fn steady(&self) -> bool {
        !matches!(self.connection.state(), State::Closed | State::TimeWait)
            && !self.time_wait
            && self.fast_open_owner.is_none()
            && (self.listener.is_none() || self.accepted_ready)
    }

    #[inline(always)]
    pub(crate) fn deadline(&self) -> Option<Instant> {
        match (self.connection.scheduled_deadline(), self.memory_retry) {
            (Some(deadline), Some(retry)) => Some(deadline.min(retry)),
            (deadline, retry) => deadline.or(retry),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Target {
    Connection(usize),
    TimeWait(u32),
}

pub(crate) struct CrossingSynAuthorization {
    early: bool,
    response: Option<wire::FastOpenCookie>,
}

impl CrossingSynAuthorization {
    pub(crate) fn consume(self) -> (bool, Option<wire::FastOpenCookie>) {
        (self.early, self.response)
    }
}

impl PassiveRefusal {
    fn reason(self) -> DropReason {
        match self {
            PassiveRefusal::TimeWait => DropReason::TcpInvalidSyn,
            PassiveRefusal::SynQueue => DropReason::TcpSynQueueOverflow,
            PassiveRefusal::AcceptQueue => DropReason::TcpListenOverflow,
            PassiveRefusal::Resources => DropReason::TcpConnectionLimit,
            PassiveRefusal::Memory => DropReason::MemoryRefused,
            PassiveRefusal::Invalid => DropReason::NotSpecified,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PassiveRefusal {
    TimeWait,
    SynQueue,
    AcceptQueue,
    Resources,
    Memory,
    Invalid,
}

struct Listener {
    early_data_policy: crate::FastOpenEarlyDataPolicy,
    fast_open_cookie_policy: Option<crate::fast_open::ServerCookieContext>,
    fast_open_limit: usize,
    reset_debt: usize,
    reset_debt_expiry: Option<Instant>,
    rx_timestamp_capacity: usize,
    buffer_capacities: (usize, usize),
    buffer_locks: (bool, bool),
    application_timeout_us: Option<u64>,
    handshake_retransmission_limit: Option<NonZeroU8>,
    user_mss: Option<u16>,
    hop_limit: Option<u8>,
    dscp: Option<u8>,
    mark: u32,
    cookie_epoch: u64,
    last_cookie_us: Option<u64>,
    shared_last_cookie_us: Option<Arc<AtomicU64>>,
    syn_queue_was_full: bool,
    address: SocketAddr,
    zone: Option<ntcp_path::LinkId>,
    backlog: usize,
    children: Vec<ConnectionId>,
    pending: VecDeque<ConnectionId>,
    closing: bool,
}

#[inline]
fn encode_cookie_us(now_us: u64) -> u64 {
    now_us.saturating_add(1)
}

#[inline]
fn decode_cookie_us(raw: u64) -> Option<u64> {
    raw.checked_sub(1)
}

impl Listener {
    fn syn_queue_full(&self) -> bool { self.children.len() - self.pending.len() > self.backlog }
    fn accept_queue_full(&self) -> bool { self.pending.len() > self.backlog }
    fn record_cookie(&mut self, now_us: u64) {
        self.last_cookie_us = Some(now_us);
        if let Some(shared) = &self.shared_last_cookie_us {
            shared.fetch_max(encode_cookie_us(now_us), Ordering::Release);
        }
    }
    fn has_recent_cookie(&self, now_us: u64) -> bool {
        let window = u64::from(MAX_SYN_COOKIE_AGE) * 60_000_000;
        if self.last_cookie_us.is_some_and(|at| now_us.abs_diff(at) < window) {
            return true;
        }
        self.shared_last_cookie_us
            .as_ref()
            .and_then(|shared| decode_cookie_us(shared.load(Ordering::Acquire)))
            .is_some_and(|at| now_us.abs_diff(at) < window)
    }
    fn reset_debt(&mut self, now: Instant) -> usize {
        if self.reset_debt_expiry.is_some_and(|expiry| now >= expiry) {
            self.reset_debt = 0;
            self.reset_debt_expiry = None;
        }
        self.reset_debt
    }
}

#[path = "endpoint_managed.rs"]
mod managed;
pub use managed::{
    ConfirmedProbe, CorrelatedPmtu, CorrelatedSegment, ManagedProgress, PendingPmtuApplied,
    PhysicalReceipt,
};
pub(crate) use managed::ManagedResults;

const SYN_COOKIE_COUNT_BITS: u32 = 4;
const SYN_COOKIE_COUNT_SHIFT: u32 = 32 - SYN_COOKIE_COUNT_BITS;
const SYN_COOKIE_COUNT_MASK: u8 = (1 << SYN_COOKIE_COUNT_BITS) - 1;
const SYN_COOKIE_MSS_BITS: u32 = 3;
const SYN_COOKIE_MSS_SHIFT: u32 = SYN_COOKIE_COUNT_SHIFT - SYN_COOKIE_MSS_BITS;
const SYN_COOKIE_MSS_MASK: u32 = (1 << SYN_COOKIE_MSS_BITS) - 1;
const SYN_COOKIE_WND_BITS: u32 = 3;
const SYN_COOKIE_WND_SHIFT: u32 = SYN_COOKIE_MSS_SHIFT - SYN_COOKIE_WND_BITS;
const SYN_COOKIE_WND_MASK: u32 = (1 << SYN_COOKIE_WND_BITS) - 1;
const SYN_COOKIE_RCV_MSS_BITS: u32 = 3;
const SYN_COOKIE_RCV_MSS_SHIFT: u32 = SYN_COOKIE_WND_SHIFT - SYN_COOKIE_RCV_MSS_BITS;
const SYN_COOKIE_RCV_MSS_MASK: u32 = (1 << SYN_COOKIE_RCV_MSS_BITS) - 1;
const SYN_COOKIE_HASH_MASK: u32 = (1 << SYN_COOKIE_RCV_MSS_SHIFT) - 1;
const MAX_SYN_COOKIE_AGE: u32 = 2;
const SYN_COOKIE_TS_BITS: u32 = 10;
const SYN_COOKIE_TS_MASK: u32 = (1 << SYN_COOKIE_TS_BITS) - 1;
const SYN_COOKIE_WSCALE_DISABLED: u8 = 15;
const SYN_COOKIE_TS_SACK: u32 = 1 << 4;
const SYN_COOKIE_TS_ECN: u32 = 1 << 5;
const SYN_COOKIE_TS_RCV_WSCALE_SHIFT: u32 = 6;
const SYN_COOKIE_MSSTAB_V4: [u16; 8] = [1, 64, 256, 536, 1300, 1440, 1460, 8960];
const SYN_COOKIE_MSSTAB_V6: [u16; 8] = [1, 256, 536, 1000, 1220, 1420, 1440, 8940];
const SYN_COOKIE_WNDTAB: [u16; 8] = [1, 256, 1024, 4096, 8192, 16384, 32768, 65535];
const SYN_COOKIE_RCV_MSSTAB_V4: [u16; 8] = [1, 536, 1000, 1240, 1400, 1440, 1460, 8960];
const SYN_COOKIE_RCV_MSSTAB_V6: [u16; 8] = [1, 536, 1000, 1220, 1400, 1420, 1440, 8940];
const CONSUMED_NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ConsumedCookieKey {
    scoped: ScopedTuple,
    cookie_epoch: u64,
    iss: u32,
    irs: u32,
}

#[derive(Clone, Copy, Debug)]
struct ConsumedCookieEntry {
    key: ConsumedCookieKey,
    hash: u64,
    expires_min: u64,
    next: u32,
}

/// Bounded best-effort O(1) hash-indexed replay cache of recently consumed SYN
/// cookies, with zero heap allocation when capacity is 0 (`SynCookies::Off`).
///
/// On insertion, expired entries are purged first; if the cache is still full,
/// the oldest FIFO entry is evicted rather than refusing new handshakes so
/// RFC 4987 stateless SYN-flood DoS resistance is preserved.
struct ConsumedCookieSet {
    entries: Vec<Option<ConsumedCookieEntry>>,
    buckets: Vec<u32>,
    fifo: VecDeque<u32>,
    free: Vec<u32>,
}

impl ConsumedCookieSet {
    fn new(cap: usize) -> Result<Self, EndpointError> {
        if cap == 0 {
            return Ok(Self {
                entries: Vec::new(),
                buckets: Vec::new(),
                fifo: VecDeque::new(),
                free: Vec::new(),
            });
        }
        let bucket_count = cap
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two)
            .ok_or(Error::NoMemory)?;
        let mut entries = reserved_vec(cap)?;
        entries.resize(cap, None);
        let buckets = reserved_filled(bucket_count, CONSUMED_NONE)?;
        let fifo = reserved_deque(cap)?;
        let mut free = reserved_vec(cap)?;
        free.extend((0..cap as u32).rev());
        Ok(Self { entries, buckets, fifo, free })
    }

    fn contains(&self, now_min: u64, hash: u64, key: ConsumedCookieKey) -> bool {
        if self.buckets.is_empty() {
            return false;
        }
        let mask = self.buckets.len() - 1;
        let mut idx = self.buckets[hash as usize & mask];
        while idx != CONSUMED_NONE {
            let entry = self.entries[idx as usize].as_ref().unwrap();
            if entry.hash == hash && entry.key == key {
                return entry.expires_min > now_min;
            }
            idx = entry.next;
        }
        false
    }

    fn remove_slot(&mut self, slot: u32) {
        let entry = self.entries[slot as usize].take().unwrap();
        let bucket = entry.hash as usize & (self.buckets.len() - 1);
        let mut cur = self.buckets[bucket];
        if cur == slot {
            self.buckets[bucket] = entry.next;
        } else {
            while cur != CONSUMED_NONE {
                let next = self.entries[cur as usize].as_ref().unwrap().next;
                if next == slot {
                    self.entries[cur as usize].as_mut().unwrap().next = entry.next;
                    break;
                }
                cur = next;
            }
        }
        self.free.push(slot);
    }

    /// Record a consumed cookie in this bounded best-effort replay cache,
    /// purging expired entries first and evicting the oldest FIFO entry if full
    /// so new handshakes are never refused under RFC 4987 flood load.
    fn insert(&mut self, now_min: u64, hash: u64, key: ConsumedCookieKey) {
        if self.buckets.is_empty() {
            return;
        }
        while let Some(&front) = self.fifo.front() {
            if self.entries[front as usize].as_ref().unwrap().expires_min <= now_min {
                self.fifo.pop_front();
                self.remove_slot(front);
            } else {
                break;
            }
        }
        let mask = self.buckets.len() - 1;
        let bucket = hash as usize & mask;
        let mut cur = self.buckets[bucket];
        while cur != CONSUMED_NONE {
            let entry = self.entries[cur as usize].as_ref().unwrap();
            if entry.hash == hash && entry.key == key {
                return;
            }
            cur = entry.next;
        }
        if self.free.is_empty() {
            let oldest = self.fifo.pop_front().unwrap();
            self.remove_slot(oldest);
        }
        let slot = self.free.pop().unwrap();
        let next = self.buckets[bucket];
        self.buckets[bucket] = slot;
        self.entries[slot as usize] = Some(ConsumedCookieEntry {
            key,
            hash,
            expires_min: now_min.saturating_add(u64::from(MAX_SYN_COOKIE_AGE)),
            next,
        });
        self.fifo.push_back(slot);
    }
}

#[derive(Clone, Copy)]
struct VerifiedSynCookie {
    params: crate::connection::SynCookieParams,
    rcv_wscale: Option<u8>,
    syn_window: u16,
    rcv_mss: u16,
    min_send_budget: u16,
}

#[derive(Clone, Copy)]
struct ControlPacket {
    ip: IpMetadata,
    header: Header,
    ipv4_options: OutgoingIpv4Options,
    options: wire::Options,
    hop_limit: u8,
    dscp: u8,
    mark: u32,
    path_header: Option<u16>,
    path_budget: Option<u32>,
    zone: Option<ntcp_path::LinkId>,
    listener: Option<ListenerId>,
}

pub struct Endpoint {
    managed_context: Option<ntcp_path::ContextId>,
    factory_transaction: Option<crate::managed_path::FactoryTransaction>,
    #[cfg(test)]
    test_timestamp_default: Option<bool>,
    fast_open_cookie_policy: crate::fast_open::ServerCookieContext,
    fast_open_credentials: crate::fast_open::CredentialRegistry,
    fast_open_hmac_key: [u8; 32],
    fast_open_hmac_error: Option<Error>,
    fast_open: Option<crate::fast_open::FastOpen>,
    reservations: Vec<crate::output_reservation::OutputReservation>,
    reservation_owners: Vec<Option<usize>>,
    stateless_reservation: Option<usize>,
    stateless_reservation_listener: Option<ListenerId>,
    free_reservations: usize,
    unattempted_reservations: ReadyQueue,
    address_policy: AddressPolicy,
    pub(crate) config: EndpointConfig,
    shared_connection_config: crate::connection::SharedConfig,
    routes: Vec<(IpAddr, crate::RoutePolicy)>,
    keyed: Hmac<Sha256>,
    lookup_key: [u8; 16],
    syn_cookie_keys: [[u8; 16]; 2],
    cookie_ts_connections: usize,
    tw_ts_connections: usize,
    cookie_opens: u64,
    last_cookie_open: Option<(Option<ConnectionId>, ConnectionId)>,
    consumed_cookies: ConsumedCookieSet,
    pending_cookie_buckets: Vec<u32>,
    flow_label_nonce: u64,
    pub(crate) now: Instant,
    pub(crate) fast_path_active: usize,
    pub(crate) fast_path_egress_armed: usize,
    pub(crate) fast_path_sync_pending: usize,
    timestamp_jump: u64,
    isn_clock: u32,
    pub(crate) fast_path_live: u32,
    last_isn_time: Instant,
    pub(crate) slots: Vec<Option<Slot>>,
    occupied: ReadyQueue,
    free: Vec<ConnectionId>,
    listeners: Vec<Option<Listener>>,
    listener_generations: Vec<u64>,
    next_listener_cookie_epoch: u64,
    listener_cookie_dirty: ReadyQueue,
    tuples: TupleTable,
    syn_received_slots: usize,
    pub(crate) output: ReadyQueue,
    pub(crate) events: ReadyQueue,
    advice: ReadyQueue,
    cleanup: ReadyQueue,
    progress: ReadyQueue,
    progress_una: Vec<u32>,
    memory_waiters: ReadyQueue,
    memory_retry_draws: u64,
    memory_throttled_writes: u64,
    memory_refused_opens: u64,
    memory_refused_growths: u64,
    ledger_split_refusals: u64,
    pub(crate) deadlines: SocketWheel,
    timer_turn: TimerTurn,
    timer_wheel: crate::TimerWheelGeometry,
    wheel: crate::wheel::Wheel,
    reclaimed: u64,
    reclaims: Vec<ConnectionId>,
    listen_overflows: u64,
    listen_drops: u64,
    checksum_errors: u64,
    time_wait_slots: usize,
    time_wait: crate::time_wait::TimeWaitTable,
    time_wait_overflows: u64,
    loss_counters: crate::LossCounters,
    control: VecDeque<ControlPacket>,
    oversized_control: u64,
    undeliverable_control: u64,
    drops: crate::DropRecorder,
    local_refusals: bool,
    passive_errors: VecDeque<(ListenerId, Tuple, crate::NetworkError)>,
    control_epoch: Instant,
    control_count: usize,
    control_turn: bool,
    pub(crate) budget: crate::memory::Budget,
    embedding_charge: usize,
    // Octets of the limit that connections have no share of, see `charge_fixed`.
    fixed_bytes: usize,
    setup_loss_cache: VecDeque<(IpAddr, IpAddr, Option<ntcp_path::LinkId>)>,
    receive_memory: crate::memory::ReceiveMemoryEvents,
    ingress: Option<RxFrame>,
    pub(crate) tx_pool: TxPool,
    tx_pool_charged: usize,
    #[cfg(debug_assertions)]
    ingress_bytes: Option<core::ops::Range<usize>>,
    pub(crate) hot_fast_path: Vec<crate::HotFastPathConn>,
    pub(crate) fast_path_cold_meta: Vec<crate::fast_path::FastPathSlotMeta>,
    pub(crate) fast_path_receive: Vec<crate::fast_path::FastPathReceiveView>,
    pub(crate) fast_path_demux: crate::FastPathDemuxTable,
    pub(crate) fast_path_rto_margin_ticks: u32,
    pub(crate) fast_path_max_flight_payload: u16,
    pub(crate) fast_path_has_pmtud: bool,
    pub(crate) fast_path_has_pacing: bool,
    pub(crate) fast_path_strict_ts_budget: bool,
    pub(crate) fast_path_ack_floor_quarter_us: u32,
    pub(crate) fast_path_default_delayed_ack_ticks: u64,
    /// When the flights on the fast path are due for a probe or a retransmission, one timer for each
    /// connection: see `fast_path_arm_pto`.
    pub(crate) fast_path_pto_timers: core::cell::RefCell<crate::wheel::TimerHeap>,
    pub(crate) fast_path_min_pto: u64,
    pub(crate) fast_path_pto_delay: [u64; 2],
    pub(crate) fast_path_min_rto: u64,
    pub(crate) fast_path_rx_frame_truesize: u32,
    pub(crate) fast_path_pipe_delay: u32,
    pub(crate) fast_path_diag: crate::fast_path::FastPathEndpointDiag,
    // Last to drop. Clearing a reservation releases its chunks but keeps its storage, and the
    // Fast Open credentials and other charged fields also have to go before the share does.
    leaving: Option<crate::LeavingShare>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.free_buffers();
        debug_assert_eq!(self.tx_pool.live(), 0, "Endpoint dropped with live TxPool ChunkRefs");
        self.leaving = self.detach_buffer_share();
    }
}

fn keyed_mac(secret: &[u8; 32], domain: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts a 32-byte key");
    mac.update(domain);
    mac
}

fn encode_tuple(scoped: ScopedTuple, mut write: impl FnMut(&[u8])) {
    let tuple = scoped.tuple();
    for address in [tuple.local, tuple.remote] {
        match address.ip() {
            IpAddr::V4(ip) => { write(&[4]); write(&ip.octets()); }
            IpAddr::V6(ip) => { write(&[6]); write(&ip.octets()); }
        }
        write(&address.port().to_be_bytes());
    }
    if let Some(zone) = scoped.zone() {
        write(b"zone");
        write(&zone.to_bytes());
    }
}

fn reserved_vec<T>(capacity: usize) -> Result<Vec<T>, EndpointError> {
    let mut result = Vec::new();
    result.try_reserve_exact(capacity).map_err(|_| Error::NoMemory)?;
    Ok(result)
}

fn reserved_filled<T: Clone>(count: usize, value: T) -> Result<Vec<T>, EndpointError> {
    let mut result = reserved_vec(count)?;
    result.resize(count, value);
    Ok(result)
}

fn reserved_deque<T>(capacity: usize) -> Result<VecDeque<T>, EndpointError> {
    let mut result = VecDeque::new();
    result.try_reserve_exact(capacity).map_err(|_| Error::NoMemory)?;
    Ok(result)
}

fn supported_socket(address: SocketAddr) -> bool {
    !matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
}

fn unzoned_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

fn received_subject(ip: IpMetadata, bytes: &[u8]) -> crate::DropSubject {
    match bytes.get(..4) {
        Some(p) => crate::DropSubject::Transport {
            protocol: 6,
            source: SocketAddr::new(ip.source, u16::from_be_bytes([p[0], p[1]])),
            destination: SocketAddr::new(ip.destination, u16::from_be_bytes([p[2], p[3]])),
        },
        None => crate::DropSubject::Ip { source: ip.source, destination: ip.destination, protocol: 6 },
    }
}

fn valid_address(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(ip) if ip.octets()[0] == 0 || ip.octets()[0] >= 224)
}

enum AddressPolicy {
    Local(IpAddr),
    Callback(Box<dyn Fn(AddressValidation) -> bool>),
}

impl AddressPolicy {
    fn allows(&self, request: AddressValidation) -> bool {
        match self {
            Self::Callback(check) => check(request),
            Self::Local(address) => match request {
                AddressValidation::Bind { local } | AddressValidation::Open { local, .. } => {
                    local == *address
                }
                AddressValidation::Incoming { destination, .. } => destination == *address,
                AddressValidation::Route { source, .. } => source == *address,
            },
        }
    }
}

impl Endpoint {
    pub const MAX_SHARED_SEGMENTS: usize = 1024;

    pub fn new<F: Fn(AddressValidation) -> bool + 'static>(
        config: EndpointConfig,
        secret: [u8; 32],
        now: Instant,
        address_policy: F,
    ) -> Result<Self, EndpointError> {
        Self::with_policy(config, secret, now, AddressPolicy::Callback(Box::new(address_policy)))
    }

    pub fn for_local_address(
        config: EndpointConfig,
        secret: [u8; 32],
        now: Instant,
        local: IpAddr,
    ) -> Result<Self, EndpointError> {
        Self::with_policy(config, secret, now, AddressPolicy::Local(local))
    }

    fn with_policy(
        mut config: EndpointConfig,
        secret: [u8; 32],
        now: Instant,
        address_policy: AddressPolicy,
    ) -> Result<Self, EndpointError> {
        config.validate()?;
        if config.ipv4_options_enabled {
            config.connection.send_ip_payload_limit = config
                .connection
                .send_ip_payload_limit
                .min(65515)
                .checked_sub(40)
                .filter(|&budget| budget >= config.connection.minimum_send_budget())
                .ok_or(Error::InvalidArgument)?;
        }
        let setup_loss_cache = reserved_deque(config.max_setup_cache_entries)?;
        let consumed_cookies_cap = if config.syn_cookies == SynCookies::Off {
            0
        } else {
            config.max_connections.clamp(64, 1024)
        };
        let consumed_cookies = ConsumedCookieSet::new(consumed_cookies_cap)?;
        let pending_cookie_buckets = if config.syn_cookies == SynCookies::Off {
            Vec::new()
        } else {
            reserved_filled(
                config.max_connections.clamp(16, 16384).next_power_of_two(),
                CONSUMED_NONE,
            )?
        };
        let (count, listeners_count) = (config.max_connections, config.max_listeners);
        let event_capacity = count.checked_add(listeners_count).ok_or(EndpointError::LimitReached)?;
        config.validate_preallocation()?;
        let mut slots = reserved_vec(count)?;
        slots.resize_with(count, || None);
        let fast_path_receive = reserved_filled(count, crate::fast_path::FastPathReceiveView::default())?;
        let hot_fast_path = reserved_filled(count, crate::HotFastPathConn::default())?;
        let fast_path_cold_meta = reserved_filled(count, crate::fast_path::FastPathSlotMeta::default())?;
        let lookup_key: [u8; 16] =
            keyed_mac(&secret, b"ntcp lookup key").finalize().into_bytes()[..16].try_into().unwrap();
        let cookie_material = keyed_mac(&secret, b"ntcp syn cookie key").finalize().into_bytes();
        let syn_cookie_keys = [
            cookie_material[..16].try_into().unwrap(),
            cookie_material[16..32].try_into().unwrap(),
        ];
        let fast_path_demux_seed = u64::from_ne_bytes(lookup_key[..8].try_into().unwrap());
        let fast_path_demux =
            crate::FastPathDemuxTable::try_new(count.saturating_mul(2), fast_path_demux_seed)?;
        let fast_path_rto_margin_ticks = config.connection.timebase
            .ticks_from_us(config.connection.rto_min_us.max(1_000)).min(u64::from(u32::MAX)) as u32;
        let fast_path_ack_floor_quarter_us = if config.connection.adaptive_ack {
            (config.connection.delayed_ack_us.min(40_000) / 4) as u32
        } else {
            0
        };
        let fast_path_default_delayed_ack_ticks =
            Self::compute_fast_path_default_delayed_ack_ticks(&config.connection);
        let fast_path_pto_timers = crate::wheel::TimerHeap::new(count).map_err(|_| Error::NoMemory)?;
        // Without a delay to go by, each send files the timer at once, and it is moved as it comes up.
        let (fast_path_pipe_delay, fast_path_min_pto) = match Self::compute_fast_path_pipe_delay(&config.connection) {
            Some(delay) => (delay, Self::compute_fast_path_min_pto(&config.connection)),
            None => (0, 0),
        };
        let fast_path_pto_delay = Self::compute_fast_path_pto_delay(&config.connection);
        let fast_path_min_rto = Self::compute_fast_path_min_rto(&config.connection);
        let fast_path_has_pmtud = config.connection.pmtud.is_some();
        let fast_path_has_pacing = config.connection.pacing.is_some();
        let fast_path_strict_ts_budget = config.connection.timestamp_bytes_per_tick < (1 << 22);
        let mut free = reserved_vec(count)?;
        free.extend((0..count).rev().map(|slot| ConnectionId { slot, generation: 1 }));
        let reclaims = reserved_filled(count, ConnectionId { slot: 0, generation: 0 })?;
        let mut listeners = reserved_vec(listeners_count)?;
        listeners.resize_with(listeners_count, || None);
        let listener_generations = reserved_filled(listeners_count, 1)?;
        let control = reserved_deque(config.max_control_packets)?;
        let passive_errors = reserved_deque(count)?;
        let timer_wheel = config.timer_wheel_geometry()?;
        let mut deadlines = SocketWheel::new(count, timer_wheel).map_err(|_| Error::NoMemory)?;
        deadlines.forward(now);
        let mut wheel = crate::wheel::Wheel::new(timer_wheel).map_err(|_| Error::NoMemory)?;
        wheel.forward(now);
        let rq = |n| ReadyQueue::new(n).map_err(|_| Error::NoMemory);
        let mut budget = crate::memory::Budget::new();
        budget.set_socket_reserve(config.connection_reserve(0));
        Ok(Self {
            managed_context: None,
            factory_transaction: None,
            #[cfg(test)]
            test_timestamp_default: None,
            fast_open: None,
            fast_open_cookie_policy: crate::fast_open::ServerCookieContext::new(
                crate::FastOpenServerKey::HmacSha256(secret),
            ),
            fast_open_credentials: crate::fast_open::CredentialRegistry::new(
                &crate::FastOpenServerKey::HmacSha256(secret),
                config.connection.timebase,
                now,
            ),
            fast_open_hmac_key: secret,
            fast_open_hmac_error: None,
            reservations: Vec::new(),
            reservation_owners: Vec::new(),
            stateless_reservation: None,
            stateless_reservation_listener: None,
            free_reservations: 0,
            unattempted_reservations: rq(0)?,
            address_policy,
            passive_errors,
            tuples: TupleTable::new(
                count,
                u64::from_le_bytes(lookup_key[0..8].try_into().unwrap())
                    ^ u64::from_le_bytes(lookup_key[8..16].try_into().unwrap()),
            )?,
            syn_received_slots: 0,
            occupied: rq(count)?,
            output: rq(count)?,
            advice: rq(count)?,
            events: rq(event_capacity)?,
            cleanup: rq(listeners_count)?,
            listener_cookie_dirty: rq(if config.syn_cookies == SynCookies::Off {
                0
            } else {
                listeners_count
            })?,
            next_listener_cookie_epoch: 0,
            progress: rq(count)?,
            memory_waiters: rq(count)?,
            memory_retry_draws: 0,
            memory_throttled_writes: 0,
            memory_refused_opens: 0,
            memory_refused_growths: 0,
            ledger_split_refusals: 0,
            progress_una: reserved_filled(count, 0)?,
            deadlines,
            timer_turn: TimerTurn::Outside,
            timer_wheel,
            wheel,
            reclaimed: 0,
            reclaims,
            listen_overflows: 0,
            checksum_errors: 0,
            listen_drops: 0,
            time_wait_slots: 0,
            time_wait: crate::time_wait::TimeWaitTable::new(config.max_time_wait),
            time_wait_overflows: 0,
            loss_counters: crate::LossCounters::default(),
            timestamp_jump: ((1u64 << 31) - 1).saturating_mul(
                config
                    .connection
                    .timebase
                    .ticks_from_us(config.connection.timestamp_granularity.tick_us()),
            ),
            isn_clock: (now / config.connection.timebase.ticks_from_us(4)) as u32,
            shared_connection_config: crate::connection::SharedConfig::try_new(
                config.connection.clone(),
            )?,
            config,
            routes: Vec::new(),
            lookup_key,
            syn_cookie_keys,
            cookie_ts_connections: 0,
            tw_ts_connections: 0,
            cookie_opens: 0,
            last_cookie_open: None,
            consumed_cookies,
            pending_cookie_buckets,
            flow_label_nonce: 0,
            keyed: Hmac::<Sha256>::new_from_slice(&secret).expect("HMAC accepts a 32-byte key"),
            setup_loss_cache,
            now,
            last_isn_time: now,
            slots,
            hot_fast_path,
            fast_path_cold_meta,
            fast_path_receive,
            fast_path_demux,
            fast_path_active: 0,
            fast_path_egress_armed: 0,
            fast_path_sync_pending: 0,
            fast_path_live: 0,
            fast_path_rto_margin_ticks,
            fast_path_max_flight_payload: crate::fast_path::FAST_PATH_RETX_SLOT_BYTES,
            fast_path_has_pmtud,
            fast_path_has_pacing,
            fast_path_strict_ts_budget,
            fast_path_ack_floor_quarter_us,
            fast_path_default_delayed_ack_ticks,
            fast_path_pto_timers: core::cell::RefCell::new(fast_path_pto_timers),
            fast_path_min_pto,
            fast_path_pipe_delay,
            fast_path_pto_delay,
            fast_path_min_rto,
            fast_path_rx_frame_truesize: 0,
            fast_path_diag: crate::fast_path::FastPathEndpointDiag::default(),
            leaving: None,
            free,
            listeners,
            listener_generations,
            control,
            control_epoch: now,
            control_count: 0,
            oversized_control: 0,
            undeliverable_control: 0,
            drops: crate::DropRecorder::new(),
            local_refusals: false,
            control_turn: true,
            budget,
            embedding_charge: 0,
            fixed_bytes: 0,
            ingress: None,
            tx_pool: TxPool::heap_default(),
            tx_pool_charged: 0,
            #[cfg(debug_assertions)]
            ingress_bytes: None,
            receive_memory: crate::memory::ReceiveMemoryEvents::default(),
        })
    }

    pub fn destination_route(&self, destination: IpAddr) -> Option<crate::RoutePolicy> {
        self.routes.iter().find(|(ip, _)| *ip == destination).map(|(_, policy)| *policy)
    }

    #[cfg(test)]
    pub(crate) fn setup_loss_cache_len(&self) -> usize {
        self.setup_loss_cache.len()
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=TCP destination-policy creation parameters are selected before active/passive allocation. This Endpoint policy is TCP-local; the shared IP-layer path cache and Host UDP budgets live in ntcp-path PathService and ntcp-host, and this annotation claims neither.
    //# Implementations MAY use different heuristics to select the initial effective Path MTU for each protocol. Connectionless protocols and protocols that do not support PLPMTUD SHOULD have their own default value for the initial effective Path MTU, which can be set to a more conservative (smaller) value than the initial value used by TCP and other protocols that are well suited to PLPMTUD. There SHOULD be per-protocol and per-route limits on the initial effective Path MTU (eff_pmtu) and the upper searching limit (search_high). See Section 7.2 for further discussion.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-7.2
    //= reason=TCP destination-policy creation parameters are selected before active/passive allocation. This Endpoint policy is TCP-local; the shared IP-layer path cache and Host UDP budgets live in ntcp-path PathService and ntcp-host, and this annotation claims neither.
    //# There SHOULD be per-protocol and per-route configuration options to override initial values for eff_pmtu and other PLPMTUD state variables.
    pub fn set_destination_route(
        &mut self,
        now: Instant,
        destination: IpAddr,
        policy: Option<crate::RoutePolicy>,
    ) -> Result<(), EndpointError> {
        self.check_clock(now)?;
        if !valid_address(destination) {
            return Err(EndpointError::InvalidAddress);
        }
        if let Some(policy) = policy {
            policy.validate(&self.config.connection, destination.is_ipv4())?;
        }
        let index = self.routes.iter().position(|(ip, _)| *ip == destination);
        if policy.is_some() && index.is_none() && self.routes.len() == self.config.max_route_policies {
            return Err(EndpointError::LimitReached);
        }
        let old = self.destination_route(destination).unwrap_or_default().route_mtu(&self.config.connection);
        let new = policy.unwrap_or_default().route_mtu(&self.config.connection);
        if old != new {
            for (i, slot) in self.slots.iter().enumerate().filter_map(|(i, s)| s.as_ref().map(|s| (i, s))) {
                if slot.connection.tuple().remote.ip() == destination {
                    self.reject_if_output_reserved(self.id(i))?;
                    slot.connection.validate_route_mtu(now, new)?;
                }
            }
        }
        if policy.is_some() && index.is_none() {
            self.routes.try_reserve(1).map_err(|_| Error::NoMemory)?;
        }
        self.clock(now)?;
        self.fast_path_invalidate_all();
        if old != new {
            for i in 0..self.slots.len() {
                if self.slots[i].as_ref().is_some_and(|s| s.connection.tuple().remote.ip() == destination) {
                    self.slots[i].as_mut().unwrap().connection.set_route_mtu(now, new)?;
                    self.refresh(i);
                }
            }
        }
        match (index, policy) {
            (Some(i), Some(policy)) => self.routes[i].1 = policy,
            (None, Some(policy)) => self.routes.push((destination, policy)),
            (Some(i), None) => { self.routes.swap_remove(i); }
            (None, None) => (),
        }
        Ok(())
    }

    pub fn admits_return_route(&self, local: IpAddr, remote: IpAddr, route: &SourceRoute) -> bool {
        route.hops().iter().all(|&hop| self.valid_route(local, remote, hop.into()))
    }

    fn valid_route(&self, source: IpAddr, destination: IpAddr, hop: IpAddr) -> bool {
        valid_address(source)
            && valid_address(destination)
            && valid_address(hop)
            && self.address_policy.allows(AddressValidation::Route { source, destination, hop })
    }

    #[cfg(test)]
    pub(crate) fn set_test_timestamp_default(&mut self, enabled: bool) {
        self.test_timestamp_default = Some(enabled);
    }

    fn new_connection_timestamps(&self) -> bool {
        #[cfg(test)]
        if let Some(enabled) = self.test_timestamp_default {
            return enabled;
        }
        self.config.connection.timestamps
    }

    fn timestamp_clock_required(&self) -> bool {
        #[cfg(test)]
        if self.test_timestamp_default.is_some() {
            return true;
        }
        self.config.connection.timestamps
            || self.cookie_ts_connections != 0
            || self.tw_ts_connections != 0
    }

    //= https://www.rfc-editor.org/rfc/rfc6191#section-1
    //= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
    //# For the purpose of PAWS, the timestamps sent on a connection are
    //# required to be monotonically increasing.
    #[inline(always)]
    fn check_clock(&self, now: Instant) -> Result<(), EndpointError> {
        let Some(elapsed) = now.checked_sub(self.now) else {
            return Err(Error::TimeWentBackwards.into());
        };
        if elapsed >= self.timestamp_jump {
            return self.check_clock_jump_slow(now);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn check_clock_jump_slow(&self, now: Instant) -> Result<(), EndpointError> {
        let g = self.config.connection.timestamp_granularity;
        let tb = self.config.connection.timebase;
        if self.timestamp_clock_required() && g.tick_in(now, tb) - g.tick_in(self.now, tb) >= 1 << 31 {
            return Err(Error::AmbiguousTimeJump.into());
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn clock(&mut self, now: Instant) -> Result<(), EndpointError> {
        self.check_clock(now)?;
        self.now = now;
        Ok(())
    }

    pub fn resume(&mut self, now: Instant, suspended: Instant) -> Result<(), EndpointError> {
        let advance = now.checked_sub(self.now).ok_or(Error::TimeWentBackwards)?;
        if suspended > advance {
            return Err(Error::InvalidArgument.into());
        }
        self.check_clock(now - suspended)?;
        let mut stale = reserved_vec(self.time_wait.len())?;
        self.now = now;
        self.fast_path_invalidate_all();
        for index in 0..self.slots.len() {
            let reserved = self.slot_output_reserved(index);
            let Some(slot) = self.slots[index].as_mut() else {
                continue;
            };
            if slot.connection.suspended(now)? && !reserved {
                slot.connection.timeout(now)?;
            }
            self.refresh(index);
        }
        stale.extend(self.time_wait.indices().filter(|&i| {
            self.time_wait.record(i).timestamp_appears_older(now, &self.config.connection)
        }));
        for index in stale {
            self.remove_time_wait(index);
        }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //# F() MUST NOT be computable from the outside (MUST-9), or
    //# an attacker could still guess at sequence numbers from the ISN used
    //# for some other connection.

    fn digest(&self, domain: &[u8], scoped: ScopedTuple) -> [u8; 32] {
        let mut mac = self.keyed.clone();
        mac.update(domain);
        encode_tuple(scoped, |bytes| mac.update(bytes));
        mac.finalize().into_bytes().into()
    }

    fn hash(&self, tuple: ScopedTuple) -> usize {
        use core::hash::Hasher;
        let mut encoded = [0; 2 * (1 + 16 + 2) + 4 + 24];
        let mut len = 0;
        encode_tuple(tuple, |bytes| {
            encoded[len..len + bytes.len()].copy_from_slice(bytes);
            len += bytes.len();
        });
        let mut hash = siphasher::sip::SipHasher13::new_with_key(&self.lookup_key);
        hash.write(&encoded[..len]);
        hash.finish() as usize
    }

    // RFC 6437 section 3: uniform, unpredictable non-zero 20-bit IPv6 Flow Label
    // derived via keyed SipHash-1-3 over the 5-tuple (plus optional incarnation nonce
    // for stateful connections so reopened tuples avoid reusing recent labels).
    //= https://www.rfc-editor.org/rfc/rfc6437#section-3
    //# To enable Flow-Label-based classification, source nodes SHOULD assign each unrelated transport connection and application data stream to a new flow. A typical definition of a flow for this purpose is any set of packets carrying the same 5-tuple {dest addr, source addr, protocol, dest port, source port}.
    //= https://www.rfc-editor.org/rfc/rfc6437#section-3
    //# It is therefore RECOMMENDED that source hosts support the flow label by setting the flow label field for all packets of a given flow to the same value chosen from an approximation to a discrete uniform distribution.
    fn ipv6_flow_label(
        &self,
        source: core::net::Ipv6Addr,
        destination: core::net::Ipv6Addr,
        source_port: u16,
        destination_port: u16,
        incarnation: Option<u64>,
    ) -> u32 {
        use core::hash::Hasher;
        let key = if incarnation.is_none() {
            &self.syn_cookie_keys[0]
        } else {
            &self.lookup_key
        };
        let mut hash = siphasher::sip::SipHasher13::new_with_key(key);
        hash.write(b"ntcp ipv6 flow label");
        hash.write(&source.octets());
        hash.write(&destination.octets());
        hash.write(&[ntcp_ip_common::PROTOCOL_TCP]);
        hash.write(&source_port.to_be_bytes());
        hash.write(&destination_port.to_be_bytes());
        if let Some(nonce) = incarnation {
            hash.write(&[1]);
            hash.write(&nonce.to_be_bytes());
        } else {
            hash.write(&[0]);
        }
        ((hash.finish() % 0x000F_FFFF) as u32) + 1
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //= reason=isn adds the four-microsecond clock to the tuple-and-secret HMAC below.
    //# A TCP implementation MUST use the above type of "clock" for clock-
    //# driven selection of initial sequence numbers (MUST-8), and SHOULD
    //# generate its initial sequence numbers with the expression:

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //# This clock is a 32-bit counter that typically increments at
    //# least once every roughly 4 microseconds, although it is neither
    //# assumed to be realtime nor precise, and need not persist across
    //# reboots.
    fn isn(&mut self, tuple: ScopedTuple) -> u32 {
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
        //# SHOULD
        //# generate its initial sequence numbers with the expression:
        //#
        //# ISN = M + F(localip, localport, remoteip, remoteport, secretkey)
        //#
        //# where M is the 4 microsecond timer, and F() is a pseudorandom
        //# function (PRF) of the connection's identifying parameters ("localip,
        //# localport, remoteip, remoteport") and a secret key ("secretkey")
        //# (SHLD-1).

        let tag = self.digest(b"ntcp initial sequence", tuple);
        let step = self.config.connection.timebase.ticks_from_us(4);
        let ticks = (self.now / step).saturating_sub(self.last_isn_time / step).max(1);
        self.isn_clock = self.isn_clock.wrapping_add(ticks as u32);
        self.last_isn_time = self.now;
        u32::from_be_bytes(tag[..4].try_into().unwrap()).wrapping_add(self.isn_clock)
    }

    fn timestamp_offset(&self, tuple: ScopedTuple) -> u32 {
        let tag = self.digest(b"ntcp timestamp offset", tuple);
        u32::from_be_bytes(tag[..4].try_into().unwrap())
    }

    #[inline]
    pub fn syn_cookies(&self) -> SynCookies {
        self.config.syn_cookies
    }

    #[inline]
    pub fn syn_cookie_keys(&self) -> [[u8; 16]; 2] {
        self.syn_cookie_keys
    }

    #[inline]
    pub fn set_syn_cookie_keys(&mut self, keys: [[u8; 16]; 2]) {
        self.syn_cookie_keys = keys;
    }

    pub fn set_listener_cookie_epoch(
        &mut self,
        id: ListenerId,
        epoch: u64,
    ) -> Result<(), EndpointError> {
        self.listener_mut(id)?.cookie_epoch = epoch;
        Ok(())
    }

    pub fn set_listener_shared_cookie_time(
        &mut self,
        id: ListenerId,
        shared: Arc<AtomicU64>,
    ) -> Result<(), EndpointError> {
        let listener = self.listener_mut(id)?;
        if let Some(local_us) = listener.last_cookie_us {
            shared.fetch_max(encode_cookie_us(local_us), Ordering::Release);
        }
        listener.shared_last_cookie_us = Some(shared);
        Ok(())
    }

    #[inline(always)]
    pub fn has_listener_cookie_updates(&self) -> bool {
        !self.listener_cookie_dirty.is_empty()
    }

    #[inline(always)]
    pub fn cookie_opens(&self) -> u64 {
        self.cookie_opens
    }

    #[inline(always)]
    pub fn last_cookie_open(&self) -> Option<(Option<ConnectionId>, ConnectionId)> {
        self.last_cookie_open
    }

    pub fn next_listener_cookie_update(&mut self) -> Option<(ListenerId, u16, bool)> {
        while let Some(slot) = self.listener_cookie_dirty.pop() {
            if let Some(l) = self.listeners[slot].as_ref()
                && !l.closing
            {
                let id = ListenerId { slot, generation: self.listener_generations[slot] };
                return Some((id, l.address.port(), l.syn_queue_full()));
            }
        }
        None
    }

    #[inline]
    pub fn has_predicted_ipv4_tcp(
        &self,
        local: core::net::Ipv4Addr,
        remote: core::net::Ipv4Addr,
        wire_ports_be: [u8; 4],
    ) -> bool {
        let wire_ports = u32::from_be_bytes(wire_ports_be);
        self.tuples.predicted_ipv4(local, remote, wire_ports).is_some()
    }

    #[inline]
    fn note_listener_syn_queue_change(&mut self, slot: usize) {
        if self.config.syn_cookies != SynCookies::Overflow {
            return;
        }
        if let Some(l) = self.listeners[slot].as_mut()
            && !l.closing
        {
            let full = l.syn_queue_full();
            if full != l.syn_queue_was_full {
                l.syn_queue_was_full = full;
                self.listener_cookie_dirty.push(slot);
            }
        }
    }

    #[inline(always)]
    pub(crate) fn predicted_needs_cookie_supersede_check(&self, index: usize) -> bool {
        if self.syn_received_slots == 0 {
            debug_assert!(
                !self.slots[index]
                    .as_ref()
                    .is_some_and(|s| s.connection.state() == State::SynReceived)
            );
            return false;
        }
        self.predicted_needs_cookie_supersede_check_slow(index)
    }

    #[cold]
    #[inline(never)]
    fn predicted_needs_cookie_supersede_check_slow(&self, index: usize) -> bool {
        self.config.syn_cookies != SynCookies::Off
            && self.slots[index]
                .as_ref()
                .is_some_and(|s| s.connection.state() == State::SynReceived)
    }

    #[cold]
    #[inline(never)]
    fn finish_unsettled_read(&mut self, index: usize, finish: bool) {
        if self.slots[index]
            .as_mut()
            .unwrap()
            .connection
            .take_ack_nomem_read_check()
        {
            self.clear_ack_nomem_after_read_slow(index);
        }
        self.refresh_in_turn(index, finish);
    }

    #[cold]
    #[inline(never)]
    fn clear_ack_nomem_after_read_slow(&mut self, index: usize) {
        self.want(1 + crate::rx_queue::RX_ENTRY_TRUESIZE);
        let pressure = self.budget.under_pressure();
        let arena_reserve = self.arena_table_reserve();
        let (room, _) = Endpoint::receive_budget(
            &self.budget,
            &self.config,
            self.fixed_bytes,
            &self.slots[index].as_ref().unwrap().connection,
            pressure,
            1,
            arena_reserve,
        );
        self.slots[index]
            .as_mut()
            .unwrap()
            .connection
            .clear_ack_nomem_after_read(room);
    }

    fn syn_cookie_minute(&self, now: Instant) -> u64 {
        self.config.connection.timebase.us_from_ticks(now) / 60_000_000
    }

    #[allow(clippy::too_many_arguments)]
    fn syn_cookie_hash(
        &self,
        key_index: usize,
        scoped: ScopedTuple,
        cookie_epoch: u64,
        client_isn: u32,
        count: u64,
        indices: (u8, u8, u8),
        ts_options: Option<u16>,
    ) -> u32 {
        use core::hash::Hasher;
        let mut hash = siphasher::sip::SipHasher24::new_with_key(&self.syn_cookie_keys[key_index]);
        hash.write(b"ntcp syn cookie");
        hash.write(&cookie_epoch.to_be_bytes());
        encode_tuple(scoped, |bytes| hash.write(bytes));
        hash.write(&client_isn.to_be_bytes());
        hash.write(&count.to_be_bytes());
        hash.write(&[indices.0, indices.1, indices.2]);
        match ts_options {
            Some(bits) => {
                hash.write(&[1]);
                hash.write(&bits.to_be_bytes());
            }
            None => hash.write(&[0]),
        }
        hash.finish() as u32
    }

    fn cookie_consumption_hash(&self, scoped: ScopedTuple, iss: u32, irs: u32) -> u64 {
        use core::hash::Hasher;
        let mut hash = siphasher::sip::SipHasher13::new_with_key(&self.lookup_key);
        encode_tuple(scoped, |bytes| hash.write(bytes));
        hash.write(&iss.to_be_bytes());
        hash.write(&irs.to_be_bytes());
        hash.finish()
    }

    fn link_pending_cookie(&mut self, index: usize, hash: u64) {
        if self.pending_cookie_buckets.is_empty() {
            return;
        }
        let bucket = hash as usize & (self.pending_cookie_buckets.len() - 1);
        let head = self.pending_cookie_buckets[bucket];
        let slot = self.slots[index].as_mut().unwrap();
        debug_assert_eq!(slot.pending_cookie_bucket, CONSUMED_NONE);
        slot.pending_cookie_bucket = bucket as u32;
        slot.pending_cookie_next = head;
        self.pending_cookie_buckets[bucket] = index as u32;
    }

    fn unlink_pending_cookie(&mut self, index: usize) {
        let Some(slot_ref) = self.slots.get(index).and_then(Option::as_ref) else {
            return;
        };
        let bucket = slot_ref.pending_cookie_bucket;
        if bucket == CONSUMED_NONE {
            return;
        }
        let next_after = slot_ref.pending_cookie_next;
        let target = index as u32;
        let mut cur = self.pending_cookie_buckets[bucket as usize];
        if cur == target {
            self.pending_cookie_buckets[bucket as usize] = next_after;
        } else {
            while cur != CONSUMED_NONE {
                let next = self.slots[cur as usize].as_ref().unwrap().pending_cookie_next;
                if next == target {
                    self.slots[cur as usize].as_mut().unwrap().pending_cookie_next = next_after;
                    break;
                }
                cur = next;
            }
        }
        let slot = self.slots[index].as_mut().unwrap();
        slot.pending_cookie_bucket = CONSUMED_NONE;
        slot.pending_cookie_next = CONSUMED_NONE;
    }

    fn is_cookie_consumed(
        &self,
        now_min: u64,
        listener: ListenerId,
        scoped: ScopedTuple,
        cookie_epoch: u64,
        iss: u32,
        irs: u32,
    ) -> bool {
        let hash = self.cookie_consumption_hash(scoped, iss, irs);
        let key = ConsumedCookieKey { scoped, cookie_epoch, iss, irs };
        if self.consumed_cookies.contains(now_min, hash, key) {
            return true;
        }
        if !self.pending_cookie_buckets.is_empty() {
            let mask = self.pending_cookie_buckets.len() - 1;
            let mut idx = self.pending_cookie_buckets[hash as usize & mask];
            while idx != CONSUMED_NONE {
                let slot = self.slots[idx as usize].as_ref().unwrap();
                if slot.listener == Some(listener)
                    && slot.cookie_iss == Some(iss)
                    && slot.passive_irs == irs
                    && slot.connection.scoped_tuple() == scoped
                {
                    return true;
                }
                idx = slot.pending_cookie_next;
            }
        }
        false
    }

    fn record_consumed_cookie(
        &mut self,
        now_min: u64,
        hash: u64,
        scoped: ScopedTuple,
        cookie_epoch: u64,
        iss: u32,
        irs: u32,
    ) {
        self.consumed_cookies.insert(
            now_min,
            hash,
            ConsumedCookieKey { scoped, cookie_epoch, iss, irs },
        );
    }

    fn syn_cookie_base_receive_mss(
        &self,
        ipv4: bool,
        receive_capability_mss: Option<u16>,
    ) -> Option<u16> {
        let base_mss = match receive_capability_mss {
            Some(cap_mss) => cap_mss,
            None if self.managed_context.is_some() => return None,
            None => {
                let family_limit = if ipv4 { 65515 } else { 65535 };
                let receive_ip_payload_limit =
                    self.config.connection.receive_ip_payload_limit.min(family_limit);
                self.config
                    .connection
                    .mss
                    .min(receive_ip_payload_limit.saturating_sub(20))
            }
        };
        Some(base_mss.max(1))
    }

    fn syn_cookie_rcv_msstab(ipv4: bool) -> &'static [u16; 8] {
        if ipv4 {
            &SYN_COOKIE_RCV_MSSTAB_V4
        } else {
            &SYN_COOKIE_RCV_MSSTAB_V6
        }
    }

    fn syn_cookie_receive_mss_encoded(
        &self,
        ipv4: bool,
        remote_ip: IpAddr,
        listener_user_mss: Option<u16>,
        receive_capability_mss: Option<u16>,
    ) -> Option<(u32, u16)> {
        let base_mss = self.syn_cookie_base_receive_mss(ipv4, receive_capability_mss)?;
        let route_adv = self.destination_route(remote_ip).and_then(|p| p.advertised_mss);
        let adv_mss = match (self.config.connection.advertised_mss, route_adv) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let policy_limit = match (listener_user_mss, adv_mss) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // Always quantize down to an authenticated table entry BEFORE writing
        // the wire SYN-ACK MSS option (matching Linux `cookie_v4_init_sequence`)
        // so wire SYN-ACK MSS == reconstructed child `advertised_mss` for every
        // receive capability and policy cap, including cross-endpoint and
        // mid-handshake capability growth.
        let effective = policy_limit.map_or(base_mss, |limit| base_mss.min(limit)).max(1);
        let table = Self::syn_cookie_rcv_msstab(ipv4);
        for idx in (0..table.len()).rev() {
            if effective >= table[idx] {
                return Some((idx as u32, table[idx]));
            }
        }
        Some((0, table[0]))
    }

    fn syn_cookie_window_index(rcv_cap: usize) -> u32 {
        let clamped = rcv_cap.min(65535) as u16;
        for idx in (1..SYN_COOKIE_WNDTAB.len()).rev() {
            if clamped >= SYN_COOKIE_WNDTAB[idx] {
                return idx as u32;
            }
        }
        0
    }

    //= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
    //= reason=Generalized from RFC 4987's 2-bit/4-entry example to a 3-bit/8-entry MAC-authenticated MSS table starting at 1 so selected_mss <= peer_mss always holds per RFC 9293 section 3.7.1.
    //# For example, an encoding of the Maximum Segment Size (MSS) advertised on the SYN has been accommodated by using 2 sequence number bits to represent 4 predefined common MSS values.
    fn syn_cookie_mss_index(ipv4: bool, peer_mss: Option<u16>) -> u32 {
        let (table, default_mss) = if ipv4 {
            (&SYN_COOKIE_MSSTAB_V4, 536u16)
        } else {
            (&SYN_COOKIE_MSSTAB_V6, 1220u16)
        };
        let peer = peer_mss.unwrap_or(default_mss).max(1);
        for idx in (1..table.len()).rev() {
            if peer >= table[idx] {
                return idx as u32;
            }
        }
        0
    }

    //= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
    //= reason=Full 64-bit minute counter feeds SipHasher24 (with low 4 bits carried on wire and verified for age < 2) so cookies expire after 60-120s and never become valid again across 16-minute or 256-minute wire wrap.
    //# A common consideration is that to prevent replay, some time-dependent random bits must be embedded in the sequence number.
    #[allow(clippy::too_many_arguments)]
    fn encode_syn_cookie(
        &self,
        now: Instant,
        scoped: ScopedTuple,
        cookie_epoch: u64,
        client_isn: u32,
        peer_mss: Option<u16>,
        wndind: u32,
        rcv_mssind: u32,
        ts_options: Option<u16>,
    ) -> u32 {
        let full_count = self.syn_cookie_minute(now);
        let wire_count = (full_count as u32) & u32::from(SYN_COOKIE_COUNT_MASK);
        let mssind = Self::syn_cookie_mss_index(scoped.tuple.local.is_ipv4(), peer_mss);
        let hash1 = self.syn_cookie_hash(0, scoped, cookie_epoch, client_isn, 0, (0, 0, 0), None);
        let hash2 = self.syn_cookie_hash(
            1,
            scoped,
            cookie_epoch,
            client_isn,
            full_count,
            (mssind as u8, wndind as u8, rcv_mssind as u8),
            ts_options,
        );
        ((wire_count << SYN_COOKIE_COUNT_SHIFT)
            | ((mssind & SYN_COOKIE_MSS_MASK) << SYN_COOKIE_MSS_SHIFT)
            | ((wndind & SYN_COOKIE_WND_MASK) << SYN_COOKIE_WND_SHIFT)
            | ((rcv_mssind & SYN_COOKIE_RCV_MSS_MASK) << SYN_COOKIE_RCV_MSS_SHIFT)
            | (hash2 & SYN_COOKIE_HASH_MASK))
            .wrapping_add(hash1)
            .wrapping_add(client_isn)
    }

    //= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
    //# If the SYN was not spoofed, then the acknowledgement number (along with several other fields) in the ACK that completes the handshake can be used to reconstruct the state to be put into the TCB.
    fn verify_syn_cookie(
        &self,
        now: Instant,
        listener: ListenerId,
        scoped: ScopedTuple,
        ack: &wire::Segment<'_>,
    ) -> Option<VerifiedSynCookie> {
        self.verify_syn_cookie_inner(now, listener, scoped, ack, true)
    }

    fn verify_syn_cookie_inner(
        &self,
        now: Instant,
        listener: ListenerId,
        scoped: ScopedTuple,
        ack: &wire::Segment<'_>,
        check_consumed: bool,
    ) -> Option<VerifiedSynCookie> {
        if ack.header.flags & (SYN | ACK | RST) != ACK {
            return None;
        }
        let record = self.listeners[listener.slot].as_ref()?;
        let cookie_epoch = record.cookie_epoch;
        let client_isn = ack.header.sequence.wrapping_sub(1);
        let cookie = ack.header.acknowledgment.wrapping_sub(1);
        let hash1 = self.syn_cookie_hash(0, scoped, cookie_epoch, client_isn, 0, (0, 0, 0), None);
        let data = cookie.wrapping_sub(hash1).wrapping_sub(client_isn);
        let wire_count = ((data >> SYN_COOKIE_COUNT_SHIFT) as u8) & SYN_COOKIE_COUNT_MASK;
        let now_min = self.syn_cookie_minute(now);
        let age = (now_min as u8).wrapping_sub(wire_count) & SYN_COOKIE_COUNT_MASK;
        if u32::from(age) >= MAX_SYN_COOKIE_AGE {
            return None;
        }
        let candidate_full = now_min.checked_sub(u64::from(age))?;
        let mssind = (data >> SYN_COOKIE_MSS_SHIFT) & SYN_COOKIE_MSS_MASK;
        let wndind = (data >> SYN_COOKIE_WND_SHIFT) & SYN_COOKIE_WND_MASK;
        let rcv_mssind = (data >> SYN_COOKIE_RCV_MSS_SHIFT) & SYN_COOKIE_RCV_MSS_MASK;
        let ipv4 = scoped.tuple.local.is_ipv4();
        let table = if ipv4 {
            &SYN_COOKIE_MSSTAB_V4
        } else {
            &SYN_COOKIE_MSSTAB_V6
        };
        let rcv_table = Self::syn_cookie_rcv_msstab(ipv4);
        if mssind >= table.len() as u32
            || wndind >= SYN_COOKIE_WNDTAB.len() as u32
            || rcv_mssind >= rcv_table.len() as u32
        {
            return None;
        }
        let ts_options = ack.options.timestamps.map(|(_, tsecr)| (tsecr & SYN_COOKIE_TS_MASK) as u16);
        let tag = data & SYN_COOKIE_HASH_MASK;
        if (self.syn_cookie_hash(
            1,
            scoped,
            cookie_epoch,
            client_isn,
            candidate_full,
            (mssind as u8, wndind as u8, rcv_mssind as u8),
            ts_options,
        ) & SYN_COOKIE_HASH_MASK)
            != tag
        {
            return None;
        }
        if check_consumed {
            if self.is_cookie_consumed(now_min, listener, scoped, cookie_epoch, cookie, client_isn) {
                return None;
            }
        } else {
            debug_assert!(
                !self.is_cookie_consumed(now_min, listener, scoped, cookie_epoch, cookie, client_isn)
            );
        }
        let peer_mss = table[mssind as usize];
        let syn_window = SYN_COOKIE_WNDTAB[wndind as usize];
        let rcv_mss = rcv_table[rcv_mssind as usize];
        // `ts_options` is MAC-authenticated by `tag`, so cross-worker reconstruction
        // faithfully restores the exact options negotiated in the issuing SYN-ACK even when
        // this worker's default `timestamps`/`sack`/`ecn` config differs.
        let (timestamps, timestamp_offset, peer_tsval, scaling, peer_scale, rcv_wscale, sack_ok, ecn_ok) =
            if let Some((tsval, tsecr)) = ack.options.timestamps {
                let tick = self
                    .config
                    .connection
                    .timestamp_granularity
                    .tick_in(now, self.config.connection.timebase);
                let raw_wscale = (tsecr & 0x0F) as u8;
                let scaling = raw_wscale <= 14;
                let peer_scale = if scaling { raw_wscale } else { 0 };
                let rcv_wscale = scaling
                    .then(|| (((tsecr >> SYN_COOKIE_TS_RCV_WSCALE_SHIFT) & 0x0F) as u8).min(14));
                let sack_ok = (tsecr & SYN_COOKIE_TS_SACK) != 0;
                let ecn_ok = (tsecr & SYN_COOKIE_TS_ECN) != 0;
                (
                    true,
                    Some(tsecr.wrapping_sub(tick as u32)),
                    tsval,
                    scaling,
                    peer_scale,
                    rcv_wscale,
                    sack_ok,
                    ecn_ok,
                )
            } else {
                (false, None, 0, false, 0, None, false, false)
            };
        let effective_sack = sack_ok || self.config.connection.sack;
        let min_budget: u16 = if timestamps && effective_sack {
            44
        } else if timestamps {
            40
        } else if effective_sack {
            32
        } else {
            28
        };
        // `self.config.connection.send_ip_payload_limit` already deducts the
        // 40-byte IPv4 options reserve during Endpoint initialization. Also check
        // any active output-reservation `packet_bytes` cap so cross-worker TS/SACK
        // cookies are never materialized onto an endpoint whose reservation slot
        // cannot hold their minimum pure-ACK header.
        let reservation_cap = self
            .reservations
            .first()
            .map_or(usize::MAX, |slot| slot.packet_bytes);
        let effective_send_limit = usize::from(self.config.connection.send_ip_payload_limit)
            .min(reservation_cap);
        if effective_send_limit < usize::from(min_budget) {
            return None;
        }
        Some(VerifiedSynCookie {
            params: crate::connection::SynCookieParams {
                iss: cookie,
                irs: client_isn,
                peer_mss,
                timestamps,
                timestamp_offset,
                peer_tsval,
                scaling,
                peer_scale,
                sack_ok,
                ecn_ok,
            },
            rcv_wscale,
            syn_window,
            rcv_mss,
            min_send_budget: min_budget,
        })
    }

    fn syn_rcvd_cookie_eligible(
        &self,
        now: Instant,
        index: usize,
        ack: &wire::Segment<'_>,
    ) -> Option<ListenerId> {
        if self.config.syn_cookies == SynCookies::Off
            || ack.header.flags & (SYN | ACK | RST) != ACK
            || self.slot_output_reserved(index)
        {
            return None;
        }
        let slot = self.slots[index].as_ref()?;
        if slot.connection.state() != State::SynReceived
            || slot.accepted_ready
            || slot.connection.reset_pending()
            || slot.generation == u64::MAX
        {
            return None;
        }
        let listener = slot.listener?;
        let client_isn = ack.header.sequence.wrapping_sub(1);
        if client_isn != slot.passive_irs {
            return None;
        }
        let record = self.listener(listener).ok()?;
        let now_us = self.config.connection.timebase.us_from_ticks(now);
        if !record.has_recent_cookie(now_us) {
            return None;
        }
        let expected_stateful_ack = slot.connection.unacknowledged().wrapping_add(1);
        if ack.header.acknowledgment == expected_stateful_ack {
            return None;
        }
        Some(listener)
    }

    pub(crate) fn syn_rcvd_cookie_listener(
        &self,
        now: Instant,
        index: usize,
        _scoped: ScopedTuple,
        ack: &wire::Segment<'_>,
    ) -> Option<ListenerId> {
        self.syn_rcvd_cookie_eligible(now, index, ack)
    }

    fn syn_rcvd_cookie_supersede(
        &self,
        now: Instant,
        index: usize,
        scoped: ScopedTuple,
        ack: &wire::Segment<'_>,
        check_consumed: bool,
    ) -> Option<(ListenerId, VerifiedSynCookie)> {
        let listener = self.syn_rcvd_cookie_eligible(now, index, ack)?;
        let verified = self.verify_syn_cookie_inner(now, listener, scoped, ack, check_consumed)?;
        Some((listener, verified))
    }

    pub(crate) fn can_materialize_syn_cookie(
        &self,
        now: Instant,
        listener: ListenerId,
        scoped: ScopedTuple,
        ack: &wire::Segment<'_>,
        replaces_syn_rcvd: Option<usize>,
    ) -> bool {
        if self.config.syn_cookies == SynCookies::Off || self.check_clock(now).is_err() {
            return false;
        }
        let Some(record) = self.listeners[listener.slot].as_ref() else {
            return false;
        };
        let room_ok = match replaces_syn_rcvd {
            Some(old_index) => self.room_for_replacement(old_index).is_ok(),
            None => self.resource_admission(scoped).is_ok(),
        };
        if record.accept_queue_full() || !room_ok {
            return false;
        }
        self.verify_syn_cookie(now, listener, scoped, ack).is_some()
    }

    pub(crate) fn id(&self, slot: usize) -> ConnectionId {
        ConnectionId {
            slot,
            generation: self.slots[slot].as_ref().expect("connection ID of a live slot").generation,
        }
    }

    fn retained_slot(&self, id: ConnectionId) -> Result<&Slot, EndpointError> { id.retained_slot(&self.slots) }
    fn retained_slot_mut(&mut self, id: ConnectionId) -> Result<&mut Slot, EndpointError> { id.retained_slot_mut(&mut self.slots) }
    fn slot(&self, id: ConnectionId) -> Result<&Slot, EndpointError> {
        self.retained_slot(id).and_then(|s| if s.released { Err(EndpointError::InvalidHandle) } else { Ok(s) })
    }
    fn slot_mut(&mut self, id: ConnectionId) -> Result<&mut Slot, EndpointError> { self.access_slot(id, false) }

    /// For what depends on no state the fast path may hold a newer copy of: serves parked slots too.
    fn slot_mut_even_parked(&mut self, id: ConnectionId) -> Result<&mut Slot, EndpointError> {
        match self.ensure_cold(id) {
            Ok(()) => self.access_cold_slot(id, false),
            Err(EndpointError::FastPathPending) => self.retained_slot_mut(id),
            Err(error) => Err(error),
        }
    }

    /// Takes the connection off the fast path, or refuses the call while it is parked.
    #[inline(always)]
    fn ensure_cold(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        if self.fast_path_ensure_cold_slot_with_reason(id.slot, crate::FastPathExitReason::EndpointColdControl) {
            return Ok(());
        }
        Err(self.parked_error(id))
    }

    #[cold]
    #[inline(never)]
    fn parked_error(&self, id: ConnectionId) -> EndpointError {
        self.slot(id).err().unwrap_or(EndpointError::FastPathPending)
    }

    fn access_slot(&mut self, id: ConnectionId, invalidate_undo: bool) -> Result<&mut Slot, EndpointError> {
        self.ensure_cold(id)?;
        self.access_cold_slot(id, invalidate_undo)
    }

    /// `access_slot` for a slot known to be off the fast path and not parked.
    fn access_cold_slot(&mut self, id: ConnectionId, invalidate_undo: bool) -> Result<&mut Slot, EndpointError> {
        let reserved = self.is_output_reserved(id);
        let now = self.now;
        let slot = id.retained_slot_mut(&mut self.slots)?;
        if slot.released {
            return Err(EndpointError::InvalidHandle);
        }
        if reserved {
            if invalidate_undo {
                slot.connection.forget_reserved_undo();
            }
        } else if !slot.connection.at_time(now) {
            let publish = self.timer_turn != TimerTurn::Owner(id) && !slot.connection.quiet_advance(now);
            slot.connection.update_time(now)?;
            if publish {
                self.deadlines.set(id.slot, slot.deadline());
            }
        }
        Ok(slot)
    }

    fn listener(&self, id: ListenerId) -> Result<&Listener, EndpointError> {
        if self.listener_generations.get(id.slot) != Some(&id.generation) {
            return Err(EndpointError::InvalidHandle);
        }
        self.listeners[id.slot].as_ref().filter(|l| !l.closing).ok_or(EndpointError::InvalidHandle)
    }

    fn listener_mut(&mut self, id: ListenerId) -> Result<&mut Listener, EndpointError> {
        if self.listener_generations.get(id.slot) != Some(&id.generation) {
            return Err(EndpointError::InvalidHandle);
        }
        self.listeners[id.slot].as_mut().filter(|l| !l.closing).ok_or(EndpointError::InvalidHandle)
    }

    pub fn validate_fast_open_receive_authority(
        &self,
        id: ListenerId,
        local: IpAddr,
    ) -> Result<(), EndpointError> {
        let address = self.listener(id)?.address.ip();
        if address.is_ipv4() != local.is_ipv4() || !address.is_unspecified() && address != local {
            return Err(EndpointError::InvalidAddress);
        }
        Ok(())
    }

    fn crossing_syn_authorization(
        &mut self,
        listener: ListenerId,
        scoped: ScopedTuple,
        syn: &wire::Segment<'_>,
    ) -> CrossingSynAuthorization {
        let tuple = scoped.tuple;
        let mut decision = CrossingSynAuthorization { early: false, response: None };
        if self.validate_fast_open_receive_authority(listener, tuple.local.ip()).is_err()
            || self.fast_open.is_none()
        {
            return decision;
        }
        let record = self.listeners[listener.slot].as_mut().unwrap();
        let limit = record.fast_open_limit;
        if limit == 0 {
            return decision;
        }
        let debt = record.reset_debt(self.now);
        let protected =
            record.early_data_policy == crate::FastOpenEarlyDataPolicy::ApplicationProtected;
        let policy = record.fast_open_cookie_policy.as_ref().unwrap_or(&self.fast_open_cookie_policy);
        let early = |slot: &&Slot| {
            slot.fast_open_owner == Some(listener)
                && !slot.connection.handshake_complete()
                && slot.connection.state() != State::Closed
        };
        let pending = self.occupied.iter().filter_map(|i| self.slots[i].as_ref()).filter(early).count();
        debug_assert_eq!(pending, self.slots.iter().flatten().filter(early).count());
        let valid = !protected
            && syn.options.fast_open.is_some_and(|cookie| {
                policy.valid_in(
                    &self.fast_open_credentials, self.now, tuple.local.ip(), tuple.remote.ip(), scoped.zone, cookie,
                )
            });
        let application_authorized = protected
            && (syn.options.fast_open.is_some()
                || !syn.payload.is_empty()
                || syn.header.flags & wire::FIN != 0);
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
        //= reason=Pending children plus reset debt constrain both authorization modes before admitting a new early child.
        //# If this variable goes over a preset system limit, the server MUST disable TFO for all new connection requests until PendingFastOpenRequests drops below the system limit.
        let accept_syn_data = (valid || application_authorized) && pending.saturating_add(debt) < limit;
        decision.early = accept_syn_data;
        if !protected && syn.options.fast_open.is_some() && (!valid || policy.policy().refresh_valid_cookie()) {
            decision.response = policy.issue_in(
                &self.fast_open_credentials, self.now, tuple.local.ip(), tuple.remote.ip(), scoped.zone,
            );
        }
        decision
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# Every passive OPEN call either creates a new connection record in
    //# LISTEN state, or it returns an error; it MUST NOT affect any
    //# previously created connection record (MUST-41).
    pub fn listen(&mut self, address: SocketAddr, backlog: usize) -> Result<ListenerId, EndpointError> {
        self.listen_scoped(address, None, backlog)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //# Note that some parts of the remote socket may be
    //# unspecified in a passive OPEN and are to be filled in by the
    //# parameters of the incoming SYN segment.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# If the active/passive flag is set to passive, then this is a call to
    //# LISTEN for an incoming connection.
    pub fn listen_scoped(
        &mut self,
        address: SocketAddr,
        zone: Option<ntcp_path::LinkId>,
        backlog: usize,
    ) -> Result<ListenerId, EndpointError> {
        let scoped = crate::connection::link_local(address.ip())
            && (zone.is_some() || self.managed_context.is_some());
        if !supported_socket(address)
            || scoped != zone.is_some()
            || zone.is_some_and(|z| Some(z.context()) != self.managed_context)
        {
            return Err(EndpointError::InvalidAddress);
        }
        if address.port() == 0
            || (!address.ip().is_unspecified() && !valid_address(address.ip()))
            || !self.address_policy.allows(AddressValidation::Bind { local: address.ip() })
            || backlog > self.config.max_connections
        {
            return Err(Error::InvalidArgument.into());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
        //# A TCP implementation that supports multiple concurrent connections
        //# MUST provide an OPEN call that will functionally allow an application
        //# to LISTEN on a port while a connection block with the same local port
        //# is in SYN-SENT or SYN-RECEIVED state (MUST-42).
        if self
            .listeners
            .iter()
            .flatten()
            .any(|l| !l.closing && l.address == address && l.zone == zone)
        {
            return Err(EndpointError::AddressInUse);
        }
        let slot = self
            .listeners
            .iter()
            .enumerate()
            .position(|(i, l)| l.is_none() && self.listener_generations[i] != u64::MAX)
            .ok_or(EndpointError::LimitReached)?;
        let children = reserved_vec((2 * (backlog + 1)).min(self.config.max_connections))?;
        let pending = reserved_deque(backlog + 1)?;
        self.next_listener_cookie_epoch = self.next_listener_cookie_epoch.wrapping_add(1).max(1);
        let cookie_epoch = self.next_listener_cookie_epoch;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
        //# If passive, enter the LISTEN state and return.
        self.listeners[slot] = Some(Listener {
            early_data_policy: crate::FastOpenEarlyDataPolicy::RequireCookie,
            fast_open_limit: 0,
            reset_debt: 0,
            reset_debt_expiry: None,
            fast_open_cookie_policy: None,
            rx_timestamp_capacity: 0,
            buffer_capacities: (
                self.config.connection.send_capacity,
                self.config.connection.receive_capacity,
            ),
            buffer_locks: (false, false),
            application_timeout_us: None,
            handshake_retransmission_limit: None,
            user_mss: self.config.connection.user_mss,
            hop_limit: None,
            dscp: None,
            mark: 0,
            cookie_epoch,
            last_cookie_us: None,
            shared_last_cookie_us: None,
            syn_queue_was_full: false,
            address,
            zone,
            backlog,
            children,
            pending,
            closing: false,
        });
        if self.config.syn_cookies != SynCookies::Off {
            self.listener_cookie_dirty.push(slot);
        }
        Ok(ListenerId { slot, generation: self.listener_generations[slot] })
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
    //# Any outstanding RECEIVEs are returned with "error: closing"
    //# responses.  Delete TCB, enter CLOSED state, and return.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //# Any outstanding RECEIVEs should be returned with "error:
    //# connection reset" responses.  Delete TCB, enter CLOSED state, and
    //# return.
    pub fn close_listener(&mut self, id: ListenerId) -> Result<(), EndpointError> {
        let has_reserved_child = self
            .listener(id)?
            .children
            .iter()
            .any(|&child| self.is_output_reserved(child));
        // Drop any queued or already-reserved stateless SYN-cookie replies
        // originated by this listener BEFORE checking child reservations so
        // even an Err(OutputReserved) close attempt can never leave stale
        // pre-close stateless SYN-ACKs queued or reserved for transmission.
        self.control.retain(|c| c.listener != Some(id));
        if self.stateless_reservation_listener == Some(id)
            && let Some(index) = self.stateless_reservation
        {
            self.drop_reserved(index, DropReason::SocketClose);
            self.clear_reservation(index);
        }
        if has_reserved_child {
            return Err(EndpointError::OutputReserved);
        }
        self.events.remove(self.config.max_connections + id.slot);
        if self.config.syn_cookies != SynCookies::Off {
            self.listener_cookie_dirty.remove(id.slot);
        }
        // Immediately detach and abort every unaccepted child before returning
        // Ok(()): no pre-close half-open child may ever remain in SYN-RECEIVED
        // to emit a stale SYN-ACK or hijack a freshly rebound listener on the
        // same 4-tuple. Keep each aborted child mapped while its RST is pending
        // so non-SYN peer packets (e.g. FIN/ACK) are silently dropped instead
        // of triggering duplicate stateless RSTs; a fresh pure SYN for a newly
        // rebound listener unmaps the closed-listener child on demand.
        let mut listener = self.listeners[id.slot].take().unwrap();
        self.listener_generations[id.slot] =
            self.listener_generations[id.slot].saturating_add(1);
        while let Some(child) = listener.children.pop() {
            if self.retained_slot(child).is_ok() {
                self.unlink_pending_cookie(child.slot);
                self.fast_path_sync_for_abort(child.slot);
                let slot = self.slots[child.slot].as_mut().unwrap();
                slot.listener = None;
                slot.listener_closed = true;
                slot.connection.abort();
                slot.released = true;
                self.refresh(child.slot);
            }
        }
        Ok(())
    }

    pub fn connection_listener(&self, id: ConnectionId) -> Option<ListenerId> {
        self.retained_slot(id).ok()?.listener
    }

    pub fn poll_listener_cleanup(&mut self, budget: usize) {
        for _ in 0..budget {
            if self.cleanup.is_empty() {
                break;
            }
            self.cleanup_one();
        }
    }

    pub fn is_fast_open_early(&self, id: ConnectionId) -> bool {
        self.retained_slot(id).is_ok_and(|s| s.fast_open_owner.is_some())
    }

    fn cleanup_one(&mut self) {
        let Some(index) = self.cleanup.pop() else { return };
        if self.listeners[index]
            .as_ref()
            .unwrap()
            .children
            .last()
            .is_some_and(|&id| self.is_output_reserved(id))
        {
            self.cleanup.push(index);
            return;
        }
        if let Some(id) = self.listeners[index].as_mut().unwrap().children.pop() {
            if self.retained_slot(id).is_ok() {
                self.unlink_pending_cookie(id.slot);
                let slot = self.slots[id.slot].as_mut().unwrap();
                slot.listener = None;
                slot.connection.abort();
                slot.released = true;
                self.refresh(id.slot);
            }
            self.cleanup.push(index);
        } else {
            self.listeners[index] = None;
            self.listener_generations[index] = self.listener_generations[index].saturating_add(1);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //= reason=Base checks are unconditional; directed broadcasts and local ownership use the required policy bound to one ingress network context.
    //# A TCP implementation MUST reject as an error a local OPEN call for an
    //# invalid remote IP address (e.g., a broadcast or multicast address)
    //# (MUST-46).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //# If active and the remote socket is unspecified, return
    //# "error: remote socket unspecified";
    fn admission(&self, scoped: ScopedTuple) -> Result<(), EndpointError> {
        let tuple = scoped.tuple;
        if !self.admits_zone(scoped)
            || !supported_socket(tuple.local)
            || !supported_socket(tuple.remote)
            || tuple.local.port() == 0
            || tuple.remote.port() == 0
            || !valid_address(tuple.local.ip())
            || !valid_address(tuple.remote.ip())
            || tuple.local.is_ipv4() != tuple.remote.is_ipv4()
            || !self.address_policy.allows(AddressValidation::Open {
                local: tuple.local.ip(),
                remote: tuple.remote.ip(),
            })
        {
            return Err(EndpointError::InvalidAddress);
        }
        self.resource_admission(scoped)
    }

    fn admits_zone(&self, scoped: ScopedTuple) -> bool {
        scoped.zone.is_none_or(|zone| Some(zone.context()) == self.managed_context)
    }

    fn scoped(&self, tuple: Tuple) -> ScopedTuple {
        match self.factory_transaction {
            Some(tx) if tx.request.tuple == tuple => ScopedTuple { tuple, zone: tx.request.zone },
            _ => ScopedTuple::unscoped(tuple),
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= reason=Duplicate tuple admission fails without replacing the existing record; independent listener remains legal.
    //# Return "error: connection already exists".

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
    //# Because closing a connection requires communication with the remote
    //# TCP peer, connections may remain in the closing state for a short
    //# time.  Attempts to reopen the connection before the TCP peer replies
    //# to the CLOSE command will result in error responses.
    fn resource_admission(&self, tuple: ScopedTuple) -> Result<(), EndpointError> {
        if tuple.tuple.local.port() == 0 || tuple.tuple.remote.port() == 0 {
            return Err(EndpointError::InvalidAddress);
        }
        if self.lookup(tuple).is_some() {
            return Err(EndpointError::AddressInUse);
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
        //# If there is
        //# no room to create a new connection, return "error: insufficient
        //# resources".
        self.room_for()
    }

    fn room_for(&self) -> Result<(), EndpointError> {
        if self.free.is_empty() {
            return Err(EndpointError::LimitReached);
        }
        if Connection::open_bytes(usize::from(self.config.connection.mss))
            .and_then(|charge| charge.checked_add(self.budget.open_reserve_delta()))
            .is_none_or(|charge| charge > self.buffer_room())
        {
            return Err(Error::NoMemory.into());
        }
        Ok(())
    }

    fn room_for_replacement(&self, old_index: usize) -> Result<(), EndpointError> {
        let Some(slot) = self.slots.get(old_index).and_then(Option::as_ref) else {
            return Err(EndpointError::LimitReached);
        };
        if slot.generation == u64::MAX {
            return Err(EndpointError::LimitReached);
        }
        let available = self.buffer_room().saturating_add(slot.connection.buffer_charge());
        if Connection::open_bytes(usize::from(self.config.connection.mss))
            .is_none_or(|charge| charge > available)
        {
            return Err(Error::NoMemory.into());
        }
        Ok(())
    }

    /// Sets the per-connection receive frame reserve (must be called before connections open).
    pub fn set_rx_frame_reserve(&mut self, rx_frame_charge: usize) {
        self.budget.set_socket_reserve(self.config.connection_reserve(rx_frame_charge));
    }

    /// Buffer memory currently set aside for open connections' first-segment reserves.
    pub fn reserve_bytes(&self) -> usize {
        self.budget.reserved()
    }

    /// The quick look for received data: whether the count stays low with `bytes` more. A group of one gives its own
    /// limits, which `table` doesn't lower, so there the slow look decides.
    #[inline]
    fn take_low_in(budget: &mut crate::memory::Budget, config: &EndpointConfig, table: usize, bytes: usize) -> bool {
        let took = (table == 0 || !budget.in_group())
            && budget.take_low(bytes, || Self::memory_below_table(config, table));
        if took { Self::debug_check_limit(budget, config); }
        took
    }

    #[inline]
    fn memory_below_table(config: &EndpointConfig, table: usize) -> crate::BufferMemory {
        let mut memory = config.buffer_memory();
        memory.high = memory.high.saturating_sub(table);
        memory
    }

    #[inline]
    fn arena_table_reserve(&self) -> usize {
        self.tx_pool.arena().table_doubling_reserve()
    }

    #[inline]
    fn ordinary_high(&self) -> usize {
        self.budget
            .ordinary_high(self.config.max_buffer_bytes)
            .saturating_sub(self.arena_table_reserve())
    }

    /// Whether first segments have taken from the reserves.
    pub(crate) fn over_ordinary(&self) -> bool { self.budget.allocated() > self.ordinary_high() }

    /// Takes back what a connection has left of its reserve, once it needs nothing of that any more.
    pub(crate) fn settle_reserve(&mut self, index: usize) {
        let over = self.over_ordinary();
        if let Some(slot) = self.slots[index].as_mut().filter(|slot| slot.connection.reserve_reclaimable())
            && let Some((old, new)) = slot.connection.give_back_reserve(over)
        {
            self.recharge(old, new);
        }
    }

    /// Up to where a charge may go: below the reserves, or for a connection's `first` segment, and for one
    /// chunk to collapse into, up to the limit.
    #[inline]
    fn high_in(budget: &crate::memory::Budget, config: &EndpointConfig, pool: &TxPool, first: bool) -> usize {
        if first {
            budget.high(config.max_buffer_bytes)
        } else {
            budget
                .ordinary_high(config.max_buffer_bytes)
                .saturating_sub(pool.arena().table_doubling_reserve())
        }
    }

    /// Asked wherever the count or the promise has risen: it may not pass the limit itself, whatever bound
    /// the caller looked at.
    #[inline]
    fn debug_check_limit(budget: &crate::memory::Budget, config: &EndpointConfig) {
        debug_assert!(
            budget.allocated() <= budget.high(config.max_buffer_bytes),
            "{} octets taken at a limit of {}",
            budget.allocated(),
            budget.high(config.max_buffer_bytes)
        );
    }

    fn take_in(
        budget: &mut crate::memory::Budget,
        config: &EndpointConfig,
        now: Instant,
        pool: &TxPool,
        pool_charged: &mut usize,
        bytes: usize,
        first: bool,
    ) -> Option<Taken> {
        let high = Self::high_in(budget, config, pool, first);
        // What the pool has left over is room for everybody.
        let unused = *pool_charged - pool.storage_bytes();
        if unused != 0 && bytes > high.saturating_sub(budget.allocated()) {
            *pool_charged -= unused;
            budget.settle(0, (unused, 0), now, |budget| budget.ordinary_memory(config.buffer_memory()));
        }
        if budget.take(bytes, high) {
            if bytes != 0 { Self::debug_check_limit(budget, config); }
            return Some(Taken(bytes));
        }
        if !first {
            budget.enter_pressure(now);
        }
        None
    }

    /// Takes `bytes` from the limit before they are allocated, or nothing if there isn't that much room
    /// beside the reserves.
    #[inline]
    pub fn take(&mut self, bytes: usize) -> Option<Taken> {
        self.take_up_to(bytes, false)
    }

    /// [`Self::take`] for a step that can wait or be left out: it takes nothing that the others would feel as pressure.
    #[cold]
    pub fn take_spare(&mut self, bytes: usize) -> Option<Taken> {
        let spare = self.ordinary_memory().pressure.saturating_sub(self.budget.allocated());
        if bytes <= spare { self.take(bytes) } else { None }
    }

    /// [`Self::take`] that may use the reserves: for the first segment that a connection has queued or
    /// unread, and for one copy that is made before its source goes.
    #[inline]
    pub fn take_first(&mut self, bytes: usize) -> Option<Taken> {
        self.take_up_to(bytes, true)
    }

    /// Copies a connection's oldest unread segment into a frame for the caller. The caller owns
    /// the copy on return.
    ///
    /// # Panics
    /// Panics if the length exceeds `u32::MAX` or there is no room even with the first-segment reserve.
    #[inline]
    #[track_caller]
    pub fn fast_path_copy_rx_frame(&mut self, bytes: &[u8]) -> RxFrame {
        u32::try_from(bytes.len()).expect("a frame is below 4 GiB");
        let taken = self.take_first(bytes.len()).expect("a connection's oldest unread segment has a reserve");
        let frame = RxFrame::copy_from_slice(bytes);
        self.settle_taken::<false>(taken, 0, 0);
        frame
    }

    #[inline]
    fn take_up_to(&mut self, bytes: usize, first: bool) -> Option<Taken> {
        Self::take_in(
            &mut self.budget, &self.config, self.now, &self.tx_pool, &mut self.tx_pool_charged, bytes, first,
        )
    }

    /// Takes all the room there is, for work that finds out itself how much of it to use.
    pub(crate) fn take_rest(&mut self, first: bool) -> Taken {
        // No other thread can take it in between: in a group `room` counts only what lies in this
        // member's share, a number in its own budget, and never what the group has free.
        self.take_up_to(self.room(first), first).expect("the room there is")
    }

    pub(crate) fn room(&self, first: bool) -> usize {
        let used = self.budget.allocated() - self.tx_pool_charged + self.tx_pool.storage_bytes();
        Self::high_in(&self.budget, &self.config, &self.tx_pool, first).saturating_sub(used)
    }

    /// To call before [`Self::room`] and [`Self::take_rest`], which know only what is this endpoint's already:
    /// asks the group for what is missing there of `bytes`.
    #[inline]
    pub(crate) fn want(&mut self, bytes: usize) {
        Self::want_in(&mut self.budget, &self.config, &self.tx_pool, self.tx_pool_charged, bytes, false);
    }

    /// [`Self::want`] for work that gets along with less: it also takes what is left if that isn't enough.
    #[inline]
    fn want_rest(&mut self, bytes: usize) {
        Self::want_in(&mut self.budget, &self.config, &self.tx_pool, self.tx_pool_charged, bytes, true);
    }

    /// Gives the group what this endpoint has claimed and doesn't use, but for up to a batch. A call outside a drive
    /// that has claimed all there was ends with it, since nobody knows when the next drive comes.
    fn return_unused_room(&mut self) {
        self.budget.return_unused(self.ordinary_high(), self.now);
    }

    #[inline]
    fn want_in(
        budget: &mut crate::memory::Budget,
        config: &EndpointConfig,
        pool: &TxPool,
        pool_charged: usize,
        bytes: usize,
        rest: bool,
    ) {
        if budget.owns_share() {
            let used = budget.allocated() - pool_charged + pool.storage_bytes();
            // `used` already includes all the group's free room. Lower the limit instead of
            // adding to that count. For an oversized partial request, zero asks for all of it.
            let high = Self::high_in(budget, config, pool, false);
            if rest || bytes <= high {
                budget.reach(used, high.saturating_sub(bytes), rest);
            }
        }
    }

    /// [`Self::want`] for a connection to open: what it holds from the start, and its reserve.
    fn want_open(&mut self, rx_ranges: usize) {
        let charge = self.config.connection_charge(0, rx_ranges).unwrap_or(0);
        self.want(charge.saturating_add(self.budget.open_reserve_delta()));
    }

    /// Ends a [`Self::take`]: what was `old` octets is `new` by now, and the pool holds what it holds. The
    /// rest of what was taken goes back.
    #[inline]
    pub fn settle(&mut self, taken: Taken, old: usize, new: usize) {
        self.settle_taken::<true>(taken, old, new);
    }

    /// Only a public take can span entry into a group. Packet processing settles its takes locally.
    #[inline]
    fn settle_taken<const MAY_HAVE_JOINED: bool>(&mut self, taken: Taken, old: usize, new: usize) {
        let held = self.tx_pool.storage_bytes();
        if Self::settle_in::<MAY_HAVE_JOINED>(
            &mut self.budget, &self.config, self.now, held, &mut self.tx_pool_charged, taken, (old, new),
        ) {
            self.wake_memory_waiters();
        }
    }

    /// `held` is what the pool holds, or is about to. What it has left over pays for `new` first.
    #[inline]
    fn settle_in<const MAY_HAVE_JOINED: bool>(
        budget: &mut crate::memory::Budget,
        config: &EndpointConfig,
        now: Instant,
        held: usize,
        pool_charged: &mut usize,
        taken: Taken,
        (old, new): (usize, usize),
    ) -> bool {
        let short = held.saturating_sub(*pool_charged);
        *pool_charged += short;
        let paid = new.saturating_sub(old).min(*pool_charged - held);
        *pool_charged -= paid;
        let counted = if MAY_HAVE_JOINED { budget.counted_take(taken.0) } else { 0 };
        budget.settle(taken.0 - counted, (old + counted, new + short - paid), now, |budget| {
            budget.ordinary_memory(config.buffer_memory())
        })
    }

    /// Takes all ordinary room for `work`, which gets told how much that is, and says what it holds
    /// afterwards in place of what before. If it fails it holds what it held.
    fn with_room<T, E>(
        &mut self,
        work: impl FnOnce(&mut Self, usize) -> Result<(T, usize, usize), E>,
    ) -> Result<T, E> {
        let room = self.room(false);
        let taken = self.take_rest(false);
        let done = work(self, room);
        let (old, new) = done.as_ref().map_or((0, 0), |&(_, old, new)| (old, new));
        self.settle_taken::<false>(taken, old, new);
        done.map(|(value, ..)| value)
    }

    #[inline]
    fn ordinary_memory(&self) -> crate::BufferMemory {
        let m = self.budget.ordinary_memory(self.config.buffer_memory());
        let extra = self.arena_table_reserve();
        if extra == 0 {
            return m;
        }
        let high = m.high.saturating_sub(extra);
        if self.budget.owns_share() { return crate::BufferMemory { high, ..m }; }
        crate::BufferMemory {
            low: m.low.min(high),
            pressure: m.pressure.min(high),
            high,
        }
    }

    /// How much more may be charged before the ordinary budget (below reserves) is full. In a group that is
    /// what this endpoint has and what the group has free, which another member may take first.
    pub fn buffer_room(&self) -> usize {
        let used = self.budget.allocated() - self.tx_pool_charged + self.tx_pool.storage_bytes();
        self.ordinary_high().saturating_sub(used - self.budget.common_room())
    }

    // Charge the chunk and the peak cost of inserting it before asking the source or heap.
    #[inline]
    fn fast_path_tx_chunk(&mut self, capacity: usize) -> Option<TxChunkCharge<'_>> {
        let growth = capacity.checked_add(self.tx_pool.arena().growth_bytes())?;
        let reserve_delta = self.tx_pool.arena().next_table_doubling_reserve_delta();
        let needed = self.tx_pool.storage_bytes().checked_add(growth)?;
        let check_needed = needed.checked_add(reserve_delta)?;
        let mut taken = Taken(0);
        let mut claimed = 0;
        if check_needed > self.tx_pool_charged {
            // The share can grow just for the next table, even if the chunk itself is paid for.
            let before = self.budget.share_bytes();
            self.want(check_needed - self.tx_pool.storage_bytes());
            claimed = self.budget.share_bytes() - before;
            let memory = self.ordinary_memory();
            let allocated = self.budget.allocated();
            let check_extra = check_needed - self.tx_pool_charged;
            if check_extra > memory.high.saturating_sub(allocated) {
                self.memory_refused();
                return None;
            }
            if needed > self.tx_pool_charged {
                let extra = needed - self.tx_pool_charged;
                // The share has a batch in advance already.
                let step = if self.budget.owns_share() { 0 } else { crate::SharedBufferMemory::DEFAULT_BATCH }
                    .min(memory.pressure.saturating_sub(allocated))
                    .min(memory.high.saturating_sub(allocated).saturating_sub(reserve_delta));
                let bytes = extra.max(step);
                let fits = self.budget.take(bytes, memory.high);
                debug_assert!(fits, "at most what check_extra left");
                Self::debug_check_limit(&self.budget, &self.config);
                taken = Taken(bytes);
            }
        }
        Some(TxChunkCharge { endpoint: self, taken, claimed })
    }

    /// Open a fresh tail from the installed source. If it is empty, call `reclaim` and try once
    /// more, then try the heap for a device source, all under the same charge. On failure the
    /// previous tail and charge stay in place.
    ///
    /// ```compile_fail,E0624
    /// fn exchange(a: &mut ntcp::Endpoint, b: &mut ntcp::Endpoint) {
    ///     core::mem::swap(&mut *a.fast_path_tx_chunk(4096).unwrap(), &mut *b.fast_path_tx_chunk(4096).unwrap());
    /// }
    /// ```
    #[inline]
    pub fn fast_path_open_tx_tail<E>(
        &mut self,
        reclaim: impl FnOnce() -> Result<usize, E>,
    ) -> Result<(), TxChunkError<E>> {
        let capacity = self.tx_pool.chunk_size();
        if capacity == 0 || capacity > u32::MAX as usize {
            return Err(TxChunkError::Exhausted);
        }
        let charge = self.fast_path_tx_chunk(capacity).ok_or(TxChunkError::OutOfMemory)?;
        let pool = &mut charge.endpoint.tx_pool;
        let chunk = match pool.allocate() {
            Some(chunk) => chunk,
            None => {
                reclaim().map_err(TxChunkError::Io)?;
                let Some(chunk) = pool.allocate().or_else(|| pool.heap_chunk()) else {
                    pool.fast_path_refusals = pool.fast_path_refusals.saturating_add(1);
                    return Err(TxChunkError::Exhausted);
                };
                chunk
            }
        };
        if chunk.remaining() == 0 || chunk.capacity() > capacity {
            return Err(TxChunkError::Exhausted);
        }
        if !pool.open_tail(chunk) { return Err(TxChunkError::OutOfMemory); }
        charge.commit();
        Ok(())
    }

    /// Copy a spill or retransmission into a separate heap chunk. The caller must release the
    /// returned reference through this endpoint's [`Self::tx_store_mut`].
    #[cold]
    pub fn fast_path_copy_tx_chunk(&mut self, data: &[u8]) -> Option<ChunkRef> {
        if data.is_empty() || data.len() > u32::MAX as usize { return None; }
        let charge = self.fast_path_tx_chunk(data.len())?;
        let mut chunk = TxChunk::try_heap(data.len())?;
        let taken = chunk.append(data);
        debug_assert_eq!(taken, data.len());
        let handle = charge.endpoint.tx_pool.arena_mut().try_insert(chunk).ok()?;
        charge.commit();
        Some(handle)
    }

    /// Current charge held for the transmit pool, including its unused advance. Only the endpoint
    /// can undo a charge when installation fails.
    ///
    /// ```compile_fail,E0599
    /// fn unbook(ep: &mut ntcp::Endpoint) { ep.fast_path_tx_revert(0); }
    /// ```
    #[inline]
    pub fn fast_path_tx_charged(&self) -> usize {
        self.tx_pool_charged
    }

    /// An ACK can give a waiter room before the burst ends.
    #[inline]
    pub fn fast_path_tx_released(&mut self) {
        let unused = self.tx_pool_charged - self.tx_pool.storage_bytes();
        if unused >= crate::SharedBufferMemory::DEFAULT_BATCH
            || unused != 0 && (!self.memory_waiters.is_empty() || self.budget.has_group_waiters() || self.budget.under_pressure())
        {
            self.maybe_shrink_and_settle_tx_pool_slow();
        }
    }

    /// Keeps `bytes` of the ordinary budget for what a burst brings, in place of what was kept
    /// before, until [`Self::fast_path_end_burst`] charges it. Returns false and leaves the
    /// promise unchanged if `bytes` exceeds `u32::MAX` or there isn't that much ordinary room.
    #[inline]
    pub fn fast_path_promise(&mut self, bytes: usize) -> bool {
        let high = self.ordinary_high();
        self.promise_below(bytes, high)
    }

    #[inline]
    fn promise_below(&mut self, bytes: usize, high: usize) -> bool {
        let fits = self.budget.promise(bytes, high);
        if fits { Self::debug_check_limit(&self.budget, &self.config); }
        fits
    }

    /// Sets the burst promise to `bytes` against the total limit (including reserves), for a
    /// connection with nothing unread taking its reserved first segment. As with
    /// [`Self::fast_path_promise`], a promise above `u32::MAX` fails without taking room.
    #[inline]
    pub fn fast_path_promise_first(&mut self, bytes: usize) -> bool {
        let high = Self::high_in(&self.budget, &self.config, &self.tx_pool, true);
        self.promise_below(bytes, high)
    }

    /// Shrinks the active burst promise to `bytes` (what was actually taken).
    ///
    /// # Panics
    /// Panics if `bytes` exceeds the active promise.
    #[inline]
    pub fn fast_path_set_promise(&mut self, bytes: usize) {
        self.budget.shrink_promise_to(bytes);
    }

    /// Current burst promise in bytes.
    #[inline]
    pub fn fast_path_promised(&self) -> usize {
        self.budget.promised_bytes()
    }

    /// [`Self::settle`] for what up to `bytes` of the promise are for.
    #[inline]
    pub(crate) fn end_promise(&mut self, bytes: usize, old: usize, new: usize) {
        let taken = Taken(self.budget.take_promised(bytes));
        self.settle_taken::<false>(taken, old, new);
        if new > old { Self::debug_check_limit(&self.budget, &self.config); }
    }

    /// Charge `new` unread octets in place of `old` and release this owner's promise.
    #[inline]
    pub fn fast_path_end_burst(&mut self, old: usize, new: usize) {
        let kept_waiting = !self.memory_waiters.is_empty() && self.first_waiter_lacks_room();
        if old == new { self.budget.shrink_promise_to(0); } else { self.end_promise(usize::MAX, old, new); }
        if kept_waiting { self.wake_memory_waiters(); }
    }

    /// Whether the budget is what the first waiting writer waits for, and not a chunk of the device.
    #[cold]
    #[inline(never)]
    fn first_waiter_lacks_room(&self) -> bool {
        let first = self.memory_waiters.iter().next().and_then(|index| self.slots[index].as_ref());
        first.is_some_and(|slot| self.send_growth_fit(&slot.connection, 0).is_none())
    }

    fn memory(&self) -> crate::BufferMemory {
        self.budget.memory(self.config.buffer_memory())
    }

    #[inline]
    pub(crate) fn fast_path_send_expand_allowed(&self) -> bool {
        !self.budget.under_pressure() && self.budget.allocated() < self.ordinary_memory().low
    }

    /// Takes room for what a connection has in flight before that leaves the stack for the fast path: enough for
    /// its chunks there, and enough to come back if there are too few of them. A look isn't enough, since in a
    /// group another member can take that room before the flights are kept anywhere. False if there is less, and
    /// nothing has changed. What isn't used goes back with [`Self::take_memory_returned`].
    #[cold]
    #[inline(never)]
    pub fn fast_path_claim_return(&mut self, id: ConnectionId) -> bool {
        let Ok(slot) = self.slot(id) else { return false };
        let cost = slot.connection.fast_path_return_cost(&self.tx_pool);
        self.want(cost);
        cost <= self.room(false)
    }

    /// Claim room for the flights and the following ranges before another member
    /// can take it during a ring copy. The estimate assumes ordinary list growth.
    /// An allocation failure can change the next growth target. Only the flights
    /// must fit now, and each following range still checks its own budget.
    #[inline]
    pub(crate) fn fast_path_claim_leave(
        &mut self, idx: usize, tx: crate::fast_path::FastPathTx, (bytes, ranges): (usize, usize),
    ) -> bool {
        let conn = &self.slots[idx].as_ref().unwrap().connection;
        let cost = if tx.bytes == 0 { 0 } else { conn.fast_path_flights_cost(&self.tx_pool, tx) };
        self.want(cost);
        if cost > self.room(false) { return false; }
        if bytes != 0 && self.budget.owns_share() {
            let conn = &self.slots[idx].as_ref().unwrap().connection;
            let peak = conn.fast_path_unsent_cost(&self.tx_pool, tx, bytes, ranges);
            self.want_rest(peak);
        }
        true
    }

    /// One free arena slot and a chunk below pressure need no per-connection calculation.
    #[inline(always)]
    pub fn fast_path_write_has_room(&self, bytes: usize) -> bool {
        let tail = self.tx_pool.tail_remaining();
        if bytes <= tail { return true; }
        if self.budget.under_pressure() { return false; }
        let chunk = self.tx_pool.chunk_size();
        bytes - tail <= chunk && self.tx_pool.arena().growth_bytes() == 0
            && { let m = self.ordinary_memory(); chunk <= m.pressure.min(m.high).saturating_sub(self.budget.allocated()) }
    }

    /// `queued` counts unsent data and live flights held by the adapter for this connection.
    #[cold]
    #[inline(never)]
    pub fn fast_path_write_fits(&self, slot: u32, queued: usize, bytes: usize, unread: usize) -> bool {
        let growth = self.tx_pool.growth_bytes(bytes);
        let c = &self.slots[slot as usize].as_ref().unwrap().connection;
        let charge = c.buffer_charge().saturating_add(c.send_chunk_bytes()).saturating_add(queued).saturating_add(unread);
        growth <= Self::send_growth_budget(&self.config, &self.budget, self.fixed_bytes, c, charge, self.buffer_room(), queued)
    }

    #[cfg(test)]
    fn charge(&mut self, bytes: usize) {
        let taken = self.take_first(bytes).unwrap();
        self.settle(taken, 0, bytes);
    }

    fn uncharge(&mut self, bytes: usize) {
        self.budget.reduce(bytes, self.now, self.ordinary_memory().low);
        self.wake_memory_waiters();
    }

    /// What was `old` octets is `new` by now, which nothing was taken for, so that it can't be more.
    #[inline]
    pub(crate) fn recharge(&mut self, old: usize, new: usize) {
        if new != old {
            self.settle_taken::<false>(Taken::default(), old, new);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-7.1
    //= reason=Endpoint derives offset using HMAC-SHA256 of the secret and the tuple alone in the separate ntcp timestamp offset domain before first output, the ISN's PRF under another domain (section 5.4) with Linux's inputs (secure_tcp_seq_and_ts_off: addresses and ports). Every incarnation of a tuple shares it, so peer PAWS and TIME-WAIT see no random jump; other tuples' offsets stay unpredictable. Modular addition/subtraction covers wire TS and ordinary/RACK RTT validation. TIME-WAIT reuse inherits the old local offset; failed output/candidate rollback retain the old clock. Unrelated tuple/secret, reincarnation, echo/RTT/wrap and reuse rollback tests cover the policy.
    //# It is therefore RECOMMENDED to generate a random, per-
    //# connection offset to be used with the clock source when generating
    //# the Timestamps option value (see Section 5.4).
    //= https://www.rfc-editor.org/rfc/rfc7323#section-7
    //= reason=Endpoint derives offset using HMAC-SHA256 of the secret and the tuple alone in the separate ntcp timestamp offset domain before first output, the ISN's PRF under another domain (section 5.4) with Linux's inputs (secure_tcp_seq_and_ts_off: addresses and ports). Every incarnation of a tuple shares it, so peer PAWS and TIME-WAIT see no random jump; other tuples' offsets stay unpredictable. Modular addition/subtraction covers wire TS and ordinary/RACK RTT validation. TIME-WAIT reuse inherits the old local offset; failed output/candidate rollback retain the old clock. Unrelated tuple/secret, reincarnation, echo/RTT/wrap and reuse rollback tests cover the policy.
    //# It is therefore
    //# RECOMMENDED to generate a random, per-connection offset to be used
    //# with the clock source when generating the Timestamps option value
    //# (see Section 5.4).
    //= https://www.rfc-editor.org/rfc/rfc6928#section-12
    //= reason=Bounded local/remote-IP FIFO records transport-inferred initial/restart burst loss only, not setup success or unmeasured telemetry. Later connections select RFC3390/Rfc5681; cache capacity/eviction/no-loss behavior are tested. Retention is deliberately conservative until FIFO eviction; no deployment monitoring claim.
    //# The sender SHOULD cache such information about connection setups using an initial window larger than allowed by RFC 3390, and new connections SHOULD fall back to the initial window allowed by RFC 3390 if there is evidence of performance issues.
    fn new_connection(
        &mut self,
        tuple: Tuple,
        iss: u32,
        syn: Option<(&wire::Segment<'_>, u8)>,
    ) -> Result<Box<Connection>, Error> {
        self.new_connection_with_buffers(
            tuple,
            iss,
            syn,
            (self.config.connection.send_capacity, self.config.connection.receive_capacity),
            (false, false),
            0,
            RxPacketTimestamps::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_connection_with_buffers(
        &mut self,
        tuple: Tuple,
        iss: u32,
        syn: Option<(&wire::Segment<'_>, u8)>,
        capacities: (usize, usize),
        locks: (bool, bool),
        rx_ranges: usize,
        timestamps: RxPacketTimestamps,
    ) -> Result<Box<Connection>, Error> {
        self.new_connection_with_options(
            tuple,
            iss,
            syn,
            ActiveOpenOptions {
                send_capacity: capacities.0,
                receive_capacity: capacities.1,
                ..ActiveOpenOptions::from(&self.config.connection)
            },
            locks,
            rx_ranges,
            timestamps,
            None,
        )
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //# 2. The server generates a cookie and sends it through the Fast Open option of a SYN-ACK packet.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //# 2. The server validates the cookie: a. If the cookie is valid, the server sends a SYN-ACK
    //# acknowledging both the SYN and the data. The server then delivers the data to the application. b.
    //# Otherwise, the server drops the data and sends a SYN-ACK acknowledging only the SYN sequence number.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.1
    //# The Fast Open option is used to request or to send a Fast Open Cookie. When a cookie is not present
    //# or is empty, the option is used by the client to request a cookie from the server. When the cookie
    //# is present, the option is used to pass the cookie from the server to the client or from the client
    //# back to the server (to perform a Fast Open).
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
    //# PendingFastOpenRequests: tracks the number of TFO connections in SYN-RCVD state.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
    //# This SYN-ACK may contain a Fast Open option if the server currently supports TFO for this listener
    //# port.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 1. Initialize and reset a local FastOpened flag. If FastOpenEnabled is false, go to step 5.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 2. If PendingFastOpenRequests is over the system limit, go to step 5.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 3. If IsCookieValid() (in Section 4.1.2) returns false, go to step 5.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 4. Buffer the data and notify the application. Set the FastOpened flag and increment
    //# PendingFastOpenRequests.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 5. Send the SYN-ACK packet. The packet MAY include a Fast Open option. If the FastOpened flag is
    //# set, the packet acknowledges the SYN and data sequence. Otherwise, it acknowledges only the SYN
    //# sequence.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-5.1
    //# To protect the server, it is important to limit the maximum number of total pending TFO connection
    //# requests, i.e., PendingFastOpenRequests (Section 4.2). When the limit is exceeded, the server
    //# temporarily disables TFO entirely as described in "Server Cookie Handling" (Section 4.1.2). Then,
    //# subsequent TFO requests will be downgraded to regular connection requests, i.e., with the data
    //# dropped and only SYNs acknowledged.
    fn construct_connection(
        &mut self,
        tuple: Tuple,
        iss: u32,
        syn_with_tc: Option<(&wire::Segment<'_>, u8)>,
        options: ActiveOpenOptions,
        locks: (bool, bool),
        rx_ranges: usize,
        timestamps: RxPacketTimestamps,
        receive_authority: Option<ListenerId>,
        available: usize,
    ) -> Result<Box<Connection>, Error> {
        let (syn, syn_tc) = match syn_with_tc {
            Some((s, tc)) => (Some(s), tc),
            None => (None, 0),
        };
        options.validate()?;
        let (managed_path, receive_capability) = match self.managed_context {
            Some(context) => {
                let tx = self.factory_transaction.ok_or(Error::InvalidState)?;
                if tx.request.tuple != tuple
                    || tx.inserted.is_some()
                    || !crate::managed_path::valid_prepared(
                        context,
                        tx.request,
                        tx.prepared,
                        self.config.connection.pmtud.is_some(),
                    )
                    || !crate::managed_path::valid_receive(context, tx.request, tx.receive)
                {
                    return Err(Error::InvalidState);
                }
                (Some(tx.prepared), Some(tx.receive))
            }
            None => (None, None),
        };
        let initial_ip_header_len = if let Some(tx) = self.factory_transaction {
            if let (IpAddr::V4(src), IpAddr::V4(dst)) = (tuple.local.ip(), tuple.remote.ip()) {
                Some(
                    20 + tx
                        .request
                        .ipv4_options
                        .encode(src, dst, 0, &mut [0; 40])
                        .map_err(|_| Error::InvalidArgument)?
                        .1 as u16,
                )
            } else {
                Some(tx.prepared.snapshot.ip_header_len() as u16)
            }
        } else {
            None
        };
        let capacities = (options.send_capacity, options.receive_capacity);
        let charge = Connection::open_bytes(usize::from(self.config.connection.mss)).ok_or(Error::NoMemory)?;
        let reserve = self.budget.open_reserve_delta();
        if charge
            .checked_add(RxTimestamps::allocation_bytes(rx_ranges).ok_or(Error::NoMemory)?)
            .and_then(|total| total.checked_add(reserve))
            .is_none_or(|total| total > available)
        {
            return Err(Error::NoMemory);
        }
        let mut rx_timestamps = RxTimestamps::default();
        rx_timestamps.resize(rx_ranges, available - charge - reserve)?;
        let scoped = self.scoped(tuple);
        let mut cc = self.config.connection.clone();
        cc.timestamps = self.new_connection_timestamps();
        if locks.0 || capacities.0 != cc.send_capacity {
            cc.send_capacity_max = capacities.0;
        }
        if locks.1 || capacities.1 != cc.receive_capacity {
            cc.receive_capacity_max = capacities.1;
        }
        cc.send_capacity = capacities.0;
        cc.receive_capacity = capacities.1;
        cc.user_mss = options.user_mss;
        if syn.is_some()
            && let Some(listener) = self.match_listener(tuple.local, scoped.zone)
        {
            cc.user_mss = self.listener(listener).map_err(|_| Error::InvalidArgument)?.user_mss;
        }
        if (cc.initial_window == crate::InitialWindow::Iw10
            && self.setup_loss_cache.contains(&(tuple.local.ip(), tuple.remote.ip(), scoped.zone)))
            || receive_authority.is_some()
        {
            cc.initial_window = crate::InitialWindow::Rfc5681;
        }
        if let Some(route) = self.destination_route(tuple.remote.ip()) {
            route.apply(&mut cc)?;
        }
        if let Some(path) = managed_path
            && let Some(pmtud) = &mut cc.pmtud
        {
            pmtud.first_hop_mtu =
                path.snapshot.first_hop_mtu().min(if tuple.local.is_ipv4() { 65535 } else { 65575 });
        }
        let (mut fast_open_response, mut early) = (None, false);
        let mut accept_syn_data = syn.is_none_or(|syn| syn.options.fast_open.is_none());
        let mut filtered_syn = None;
        if let Some(syn) = syn
            && let Some(listener) = self.match_listener(tuple.local, scoped.zone)
        {
            let decision = self.crossing_syn_authorization(listener, scoped, syn);
            early = decision.early;
            if self.fast_open.is_some()
                && self.listeners[listener.slot].as_ref().unwrap().fast_open_limit != 0
            {
                accept_syn_data = early;
            }
            fast_open_response = decision.response;
        }
        if let Some(syn) = syn
            && !accept_syn_data
        {
            let mut header = syn.header;
            header.flags &= !(wire::FIN | wire::PSH | wire::URG);
            header.urgent_pointer = 0;
            filtered_syn = Some(wire::Segment {
                header,
                options: syn.options,
                raw_options: syn.raw_options,
                payload: &[],
            });
        }
        let syn = filtered_syn.as_ref().or(syn);
        let shared_config = self.shared_config_for(&cc)?;
        let mut connection = match syn {
            Some(syn) => Connection::passive_in_endpoint(
                tuple, shared_config, iss, self.now, syn, syn_tc, early, rx_timestamps, timestamps,
                managed_path, receive_capability, initial_ip_header_len,
            )?,
            None => Connection::active_in_endpoint(
                tuple, shared_config, iss, self.now, managed_path, receive_capability,
                initial_ip_header_len,
            )?,
        };
        if connection
            .buffer_charge()
            .checked_add(reserve)
            .is_none_or(|total| total > available)
        {
            return Err(Error::NoMemory);
        }
        connection.set_zone(scoped.zone);
        connection.passive_fast_open(fast_open_response, early);
        connection.set_timestamp_offset(self.timestamp_offset(scoped));
        Ok(connection)
    }

    fn shared_config_for(&mut self, config: &ConnectionConfig) -> Result<crate::connection::SharedConfig, Error> {
        if *self.shared_connection_config == *config {
            return Ok(self.shared_connection_config.clone());
        }
        let fresh = crate::connection::SharedConfig::try_new(config.clone())?;
        if *config == self.config.connection {
            self.shared_connection_config = fresh.clone();
            self.fast_path_ack_floor_quarter_us = if config.adaptive_ack {
                (config.delayed_ack_us.min(40_000) / 4) as u32
            } else {
                0
            };
            self.fast_path_default_delayed_ack_ticks =
                Self::compute_fast_path_default_delayed_ack_ticks(config);
        }
        Ok(fresh)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_connection_with_options(
        &mut self,
        tuple: Tuple,
        iss: u32,
        syn: Option<(&wire::Segment<'_>, u8)>,
        options: ActiveOpenOptions,
        locks: (bool, bool),
        rx_ranges: usize,
        timestamps: RxPacketTimestamps,
        receive_authority: Option<ListenerId>,
    ) -> Result<Box<Connection>, Error> {
        self.want_open(rx_ranges);
        let result = self.with_room(|endpoint, room| {
            let connection = endpoint.construct_connection(
                tuple, iss, syn, options, locks, rx_ranges, timestamps, receive_authority, room,
            )?;
            let charge = connection.buffer_charge();
            Ok((connection, 0, charge))
        });
        if result.as_ref().err() == Some(&Error::NoMemory) { self.open_refused(); }
        result
    }

    #[cold]
    fn open_refused(&mut self) {
        self.memory_refused_opens += 1;
        self.memory_refused();
    }

    /// As in Linux (`__sk_mem_raise_allocated`), a refusal is pressure, also where the reserves leave so little
    /// ordinary room that no charge gets to the threshold.
    #[cold]
    fn memory_refused(&mut self) {
        self.budget.enter_pressure(self.now);
    }

    pub(crate) fn admit_open(&mut self, admission: Result<(), EndpointError>) -> Result<(), EndpointError> {
        if admission == Err(Error::NoMemory.into()) { self.open_refused(); }
        admission
    }

    #[cfg(test)]
    pub(crate) fn tx_pool_bytes(&self) -> usize { self.tx_pool_charged }

    #[cfg(test)]
    pub(crate) fn tx_pool_live(&self) -> usize { self.tx_pool.live() }

    #[inline]
    pub(crate) fn settle_tx_pool_charge(&mut self) {
        let storage = self.tx_pool.storage_bytes();
        if self.tx_pool_charged != storage {
            let old = core::mem::replace(&mut self.tx_pool_charged, storage);
            self.recharge(old, storage);
        }
    }

    #[inline]
    fn tx_pool_should_shrink(&self) -> bool {
        let low = self.ordinary_memory().low;
        self.budget.under_pressure()
            || !self.memory_waiters.is_empty()
            || self.budget.has_group_waiters()
            || self.budget.allocated() >= low
            || self.occupied.is_empty()
    }

    fn shrink_tx_pool_if_needed(&mut self) {
        if (self.tx_pool_should_shrink()
            && (self.tx_pool.has_idle_tail() || self.tx_pool.live() == 0))
            || self.tx_pool.has_excess_arena_pages()
        {
            self.tx_pool.shrink();
        }
    }

    #[inline(always)]
    fn maybe_shrink_and_settle_tx_pool(&mut self) {
        if self.tx_pool_charged == 0 {
            debug_assert_eq!(self.tx_pool.storage_bytes(), 0);
            return;
        }
        if self.tx_pool_charged != self.tx_pool.storage_bytes()
            || self.tx_pool.has_multiple_arena_pages()
            || self.tx_pool_should_shrink()
        {
            self.maybe_shrink_and_settle_tx_pool_slow();
        }
    }

    #[cold]
    #[inline(never)]
    fn maybe_shrink_and_settle_tx_pool_slow(&mut self) {
        self.shrink_tx_pool_if_needed();
        self.settle_tx_pool_charge();
    }

    /// For an adapter that lends chunks to a device, after each reclaim: what the device has given back of the chunks
    /// that it still held when their connections let go of them leaves the count.
    #[inline]
    pub fn collect_returned_chunks(&mut self) {
        if self.tx_pool.arena().held() != 0 {
            core::hint::cold_path();
            self.tx_pool.collect_returned();
            self.maybe_shrink_and_settle_tx_pool_slow();
        }
    }

    fn recycle_connection(&mut self, mut connection: Box<Connection>) {
        connection.release_send_chunks(&mut self.tx_pool);
        self.shrink_tx_pool_if_needed();
        let storage = self.tx_pool.storage_bytes();
        let old_tx = core::mem::replace(&mut self.tx_pool_charged, storage);
        self.uncharge(connection.buffer_charge() + (old_tx - storage));
    }

    #[allow(clippy::too_many_arguments)]
    fn construct_cookie_connection(
        &mut self,
        listener: ListenerId,
        scoped: ScopedTuple,
        verified: VerifiedSynCookie,
        ack: &wire::Segment<'_>,
        capacities: (usize, usize),
        locks: (bool, bool),
        rx_ranges: usize,
        available: usize,
        replacing: bool,
    ) -> Result<Box<Connection>, Error> {
        let VerifiedSynCookie {
            params: cookie,
            rcv_wscale: cookie_rcv_wscale,
            syn_window: cookie_syn_window,
            rcv_mss: cookie_rcv_mss,
            ..
        } = verified;
        let tuple = scoped.tuple;
        let (managed_path, receive_capability) = match self.managed_context {
            Some(context) => {
                let tx = self.factory_transaction.ok_or(Error::InvalidState)?;
                if tx.request.tuple != tuple
                    || tx.inserted.is_some()
                    || !crate::managed_path::valid_prepared(
                        context,
                        tx.request,
                        tx.prepared,
                        self.config.connection.pmtud.is_some(),
                    )
                    || !crate::managed_path::valid_receive(context, tx.request, tx.receive)
                {
                    return Err(Error::InvalidState);
                }
                (Some(tx.prepared), Some(tx.receive))
            }
            None => (None, None),
        };
        let initial_ip_header_len = if let Some(tx) = self.factory_transaction {
            if let (IpAddr::V4(src), IpAddr::V4(dst)) = (tuple.local.ip(), tuple.remote.ip()) {
                Some(
                    20 + tx
                        .request
                        .ipv4_options
                        .encode(src, dst, 0, &mut [0; 40])
                        .map_err(|_| Error::InvalidArgument)?
                        .1 as u16,
                )
            } else {
                Some(tx.prepared.snapshot.ip_header_len() as u16)
            }
        } else {
            None
        };
        let charge =
            Connection::open_bytes(usize::from(self.config.connection.mss)).ok_or(Error::NoMemory)?;
        let reserve = if replacing { 0 } else { self.budget.open_reserve_delta() };
        if charge
            .checked_add(RxTimestamps::allocation_bytes(rx_ranges).ok_or(Error::NoMemory)?)
            .and_then(|total| total.checked_add(reserve))
            .is_none_or(|total| total > available)
        {
            return Err(Error::NoMemory);
        }
        let mut rx_timestamps = RxTimestamps::default();
        rx_timestamps.resize(rx_ranges, available - charge - reserve)?;
        let mut cc = self.config.connection.clone();
        cc.timestamps = cookie.timestamps;
        if cookie.sack_ok {
            cc.sack = true;
        }
        if cookie.ecn_ok {
            cc.ecn = true;
        }
        if locks.0 || capacities.0 != cc.send_capacity {
            cc.send_capacity_max = capacities.0;
        }
        // Floor receive capacity to at least one window-scale unit
        // (`1 << rcv_wscale`) so a shrunk listener buffer never produces a
        // permanent zero window (`rcv_buf >> rcv_wscale == 0`).
        let min_post_rcv = cookie_rcv_wscale.map_or(1, |s| 1usize << s);
        let desired_rcv = capacities.1.max(min_post_rcv);
        let locked = locks.1 || capacities.1 != cc.receive_capacity;
        let current_rcv_max = if locked {
            desired_rcv
        } else {
            cc.receive_capacity_max.max(desired_rcv)
        };
        cc.receive_capacity = desired_rcv;
        cc.receive_capacity_max = current_rcv_max;
        cc.send_capacity = capacities.0;
        let listener_user_mss = self.listener(listener).map_err(|_| Error::InvalidArgument)?.user_mss;
        if cc.initial_window == crate::InitialWindow::Iw10
            && self
                .setup_loss_cache
                .contains(&(tuple.local.ip(), tuple.remote.ip(), scoped.zone))
        {
            cc.initial_window = crate::InitialWindow::Rfc5681;
        }
        if let Some(route) = self.destination_route(tuple.remote.ip()) {
            route.apply(&mut cc)?;
        }
        let advertised_rcv_mss = cookie_rcv_mss;
        let deferred_downward_user_mss =
            listener_user_mss.is_some_and(|u| u < advertised_rcv_mss);
        cc.user_mss = if deferred_downward_user_mss { None } else { listener_user_mss };
        cc.advertised_mss = Some(advertised_rcv_mss);
        if let Some(path) = managed_path
            && let Some(pmtud) = &mut cc.pmtud
        {
            pmtud.first_hop_mtu = path
                .snapshot
                .first_hop_mtu()
                .min(if tuple.local.is_ipv4() { 65535 } else { 65575 });
        }
        let shared_config = self.shared_config_for(&cc)?;
        let mut connection = Connection::from_syn_cookie_in_endpoint(
            tuple,
            shared_config,
            cookie,
            self.now,
            ack,
            rx_timestamps,
            managed_path,
            receive_capability,
            initial_ip_header_len,
        )?;
        if connection
            .buffer_charge()
            .checked_add(reserve)
            .is_none_or(|total| total > available)
        {
            return Err(Error::NoMemory);
        }
        connection.set_syn_cookie_window(cookie_rcv_wscale, cookie_syn_window);
        connection.set_syn_cookie_rcv_mss(advertised_rcv_mss);
        if deferred_downward_user_mss {
            connection.set_user_mss(listener_user_mss)?;
        }
        connection.set_zone(scoped.zone);
        if !cookie.timestamps {
            connection.set_timestamp_offset(self.timestamp_offset(scoped));
        }
        Ok(connection)
    }

    fn insert(
        &mut self,
        connection: Box<Connection>,
        listener: Option<ListenerId>,
        replaces: Option<Target>,
    ) -> Result<ConnectionId, EndpointError> {
        self.insert_inner(connection, listener, replaces, false)
    }

    fn insert_inner(
        &mut self,
        mut connection: Box<Connection>,
        listener: Option<ListenerId>,
        replaces: Option<Target>,
        stateless_flow_label: bool,
    ) -> Result<ConnectionId, EndpointError> {
        connection.local_refusals = self.local_refusals;
        connection.settle_send_ptb_charge(None);
        let tuple = connection.scoped_tuple();
        let admission = (|| {
            let id = *self.free.last().ok_or(EndpointError::LimitReached)?;
            let index = id.slot;
            if self.lookup(tuple) != replaces {
                return Err(EndpointError::AddressInUse);
            }
            match replaces {
                Some(Target::Connection(old)) => {
                    if !self.slots[old].as_ref().is_some_and(|s| s.connection.time_wait_valid(self.now))
                        || !self.tuples.replace(self.hash(tuple), tuple, old, index)
                    {
                        return Err(EndpointError::AddressInUse);
                    }
                }
                Some(Target::TimeWait(old)) => {
                    if !self.time_wait.record(old).valid(self.now) {
                        return Err(EndpointError::AddressInUse);
                    }
                    self.tuples.insert(self.hash(tuple), tuple, index)?;
                }
                None => self.tuples.insert(self.hash(tuple), tuple, index)?,
            }
            Ok(id)
        })();
        let id = match admission {
            Ok(id) => id,
            Err(error) => {
                self.recycle_connection(connection);
                return Err(error);
            }
        };
        let index = id.slot;
        match replaces {
            Some(Target::Connection(old)) => {
                self.fast_path_clear_slot(old);
                let slot = self.slots[old].as_mut().unwrap();
                slot.mapped = false;
                slot.connection.end_time_wait();
                self.output.remove(old);
            }
            Some(Target::TimeWait(old)) => self.remove_time_wait(old),
            None => {}
        }
        self.fast_path_clear_slot(index);
        self.free.pop();
        self.occupied.push(index);
        self.budget.open_socket();
        let fast_open_owner = connection.cold.fast_open_early.then_some(listener).flatten();
        let flow_label = match (tuple.tuple.local, tuple.tuple.remote) {
            (SocketAddr::V6(local), SocketAddr::V6(remote)) => {
                let incarnation = if stateless_flow_label {
                    None
                } else {
                    self.flow_label_nonce = self.flow_label_nonce.wrapping_add(1);
                    Some(self.flow_label_nonce)
                };
                self.ipv6_flow_label(
                    *local.ip(),
                    *remote.ip(),
                    local.port(),
                    remote.port(),
                    incarnation,
                )
            }
            _ => 0,
        };
        let syn_received = connection.state() == State::SynReceived;
        if syn_received {
            self.syn_received_slots += 1;
        }
        self.slots[index] = Some(Slot {
            generation: id.generation,
            fast_open_owner,
            receive_authority: None,
            connection,
            listener,
            accepted_ready: false,
            released: false,
            listener_closed: false,
            closed_output_drained: false,
            has_reserve: true,
            mapped: true,
            memory_retry: None,
            time_wait: false,
            hop_limit: self.config.hop_limit,
            dscp: self.config.dscp,
            mark: 0,
            flow_label,
            reuse_address: false,
            received_traffic_class: None,
            received_link: None,
            ipv4_options: OutgoingIpv4Options::default(),
            explicit_route: false,
            cookie_ts_override: false,
            syn_received,
            cookie_iss: None,
            pending_cookie_bucket: CONSUMED_NONE,
            pending_cookie_next: CONSUMED_NONE,
            child_at: 0,
            cookie_min_send_budget: 0,
            passive_irs: 0,
            received_ipv4_options: None,
        });
        if let Some(tx) = &mut self.factory_transaction {
            debug_assert!(tx.inserted.is_none());
            tx.inserted = Some(id);
            let slot = self.slots[index].as_mut().unwrap();
            slot.dscp = tx.request.dscp.value();
            slot.ipv4_options = tx.request.ipv4_options;
            slot.explicit_route = tx.request.role == crate::FactoryRole::Active
                && (slot.ipv4_options.source_route.is_some() || tx.request.registration.is_some());
            Self::sync_ip_header_len(slot);
        }
        if let Some(parent) = listener {
            let children = &mut self.listeners[parent.slot].as_mut().unwrap().children;
            debug_assert!(children.len() < children.capacity());
            self.slots[index].as_mut().unwrap().child_at = children.len() as u32;
            children.push(id);
        }
        self.refresh(index);
        if let Some(parent) = listener {
            self.note_listener_syn_queue_change(parent.slot);
        }
        if let Some(Target::Connection(old)) = replaces {
            self.refresh(old);
        }
        Ok(id)
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-2
    //= reason=Default per-listener RequireCookie and independent disabled service/listener state are exercised; choosing protected policy never enables TFO.
    //# TCP implementations MUST NOT use TFO by default, but only use TFO if requested explicitly by the application on a per-service-port basis.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
    //= reason=Service and listener enablement remain independent of early-data authorization; disabled listeners keep ordinary handshake and no cookie response.
    //# FastOpenEnabled: default is off. It MUST be turned on explicitly by the application. When this flag is off, the server does not perform any TFO-related operations and MUST ignore all cookie options.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
    //= reason=ApplicationProtected is an explicit host assertion of independent application defenses, not a proof of application security; tests show authorization replaces MAC checks only for this opt-in. Omitted-option wire behavior is a Linux-compatible choice.
    //# cookies are not necessary if the server has application-level protection or is immune to these attacks.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
    //# If the server believes it's under a DoS attack through other defense mechanisms, it can switch to regular Fast Open for listener sockets.
    pub fn set_listener_fast_open_early_data_policy(
        &mut self,
        id: ListenerId,
        policy: crate::FastOpenEarlyDataPolicy,
    ) -> Result<(), EndpointError> {
        self.listener_mut(id)?.early_data_policy = policy;
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
    //# The server can expire the cookie at any time to enhance security.
    pub fn set_fast_open_cookie_policy(&mut self, policy: FastOpenCookiePolicy) {
        if let Err(EndpointError::Connection(error)) = self.try_set_fast_open_cookie_policy(policy) {
            self.fast_open_cookie_policy.error = Some(error);
        }
    }

    pub fn try_set_fast_open_cookie_policy(
        &mut self,
        policy: FastOpenCookiePolicy,
    ) -> Result<(), EndpointError> {
        let key = self.fast_open_server_key(policy);
        let id = self.register_fast_open_credential(&key, self.fast_open_cookie_policy.lifetime, self.now, None)?;
        self.fast_open_cookie_policy.replace(key, id);
        Ok(())
    }

    pub fn fast_open_cookie_error(&self) -> Option<Error> { self.fast_open_cookie_policy.error }
    pub fn fast_open_hmac_key_error(&self) -> Option<Error> { self.fast_open_hmac_error }

    pub fn listener_fast_open_cookie_error(&self, id: ListenerId) -> Result<Option<Error>, EndpointError> {
        Ok(self.listener(id)?.fast_open_cookie_policy.as_ref().unwrap_or(&self.fast_open_cookie_policy).error)
    }

    /// Octets charged for each key that is registered.
    pub const FAST_OPEN_KEY_BYTES: usize = core::mem::size_of::<crate::fast_open::CredentialRecord>();

    pub fn fast_open_key_registry_usage(&self) -> (usize, usize) {
        (self.fast_open_credentials.len(), self.fast_open_credentials.allocation_bytes())
    }

    fn register_fast_open_credential(
        &mut self,
        key: &crate::FastOpenServerKey,
        lifetime: crate::FastOpenCookieLifetime,
        now: Instant,
        lease: Option<crate::FastOpenKeyLease>,
    ) -> Result<usize, EndpointError> {
        self.want(self.fast_open_credentials.growth_bytes());
        self.with_room(|endpoint, room| {
            let timebase = endpoint.config.connection.timebase;
            let credentials = &mut endpoint.fast_open_credentials;
            let before = credentials.allocation_bytes();
            let id = credentials.register(key, lifetime, now, timebase, lease, room)?;
            Ok((id, before, credentials.allocation_bytes()))
        })
    }

    pub fn register_fast_open_key(
        &mut self,
        now: Instant,
        key: crate::FastOpenServerKey,
        lease: crate::FastOpenKeyLease,
    ) -> Result<(), EndpointError> {
        self.check_clock(now)?;
        self.register_fast_open_credential(&key, self.fast_open_cookie_policy.lifetime, now, Some(lease))?;
        self.clock(now)
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
    //# The server can expire the cookie at any time to enhance security.
    pub fn set_fast_open_hmac_key(&mut self, key: [u8; 32]) {
        if let Err(EndpointError::Connection(error)) = self.try_set_fast_open_hmac_key(key) {
            self.fast_open_hmac_key = key;
            self.fast_open_hmac_error = Some(error);
            self.fast_open_cookie_policy.block_hmac(key, error);
            for listener in self.listeners.iter_mut().flatten() {
                if let Some(ctx) = &mut listener.fast_open_cookie_policy {
                    ctx.block_hmac(key, error);
                }
            }
        }
    }

    pub fn try_set_fast_open_hmac_key(&mut self, key: [u8; 32]) -> Result<(), EndpointError> {
        let id = self.register_fast_open_credential(
            &crate::FastOpenServerKey::HmacSha256(key),
            self.fast_open_cookie_policy.lifetime,
            self.now,
            None,
        )?;
        self.fast_open_hmac_key = key;
        self.fast_open_hmac_error = None;
        self.fast_open_cookie_policy.replace_hmac(key, id);
        for listener in self.listeners.iter_mut().flatten() {
            if let Some(ctx) = &mut listener.fast_open_cookie_policy {
                ctx.replace_hmac(key, id);
            }
        }
        Ok(())
    }

    pub fn set_listener_fast_open_cookie_policy(
        &mut self,
        id: ListenerId,
        policy: Option<FastOpenCookiePolicy>,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        let context = if let Some(policy) = policy {
            let key = self.fast_open_server_key(policy);
            let mut ctx = self.listeners[id.slot]
                .as_ref()
                .unwrap()
                .fast_open_cookie_policy
                .clone()
                .unwrap_or_else(|| self.fast_open_cookie_policy.clone());
            let cred = self.register_fast_open_credential(&key, ctx.lifetime, self.now, None)?;
            ctx.replace(key, cred);
            Some(ctx)
        } else {
            None
        };
        self.listeners[id.slot].as_mut().unwrap().fast_open_cookie_policy = context;
        Ok(())
    }

    fn fast_open_server_key(&self, policy: FastOpenCookiePolicy) -> crate::FastOpenServerKey {
        match policy {
            FastOpenCookiePolicy::HmacSha256 => crate::FastOpenServerKey::HmacSha256(self.fast_open_hmac_key),
            #[cfg(feature = "tfo-linux-cookie")]
            FastOpenCookiePolicy::LinuxSipHash24(key) => crate::FastOpenServerKey::LinuxSipHash24(key),
        }
    }

    pub fn set_fast_open_cookie_lifetime(&mut self, lifetime: crate::FastOpenCookieLifetime) {
        self.fast_open_cookie_policy.lifetime = lifetime;
    }

    pub fn set_listener_fast_open_cookie_lifetime(
        &mut self,
        id: ListenerId,
        lifetime: crate::FastOpenCookieLifetime,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        let default = self.fast_open_cookie_policy.clone();
        self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .fast_open_cookie_policy
            .get_or_insert(default)
            .lifetime = lifetime;
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //= reason=Actual IPv4/IPv6 endpoints repeatedly reuse credentials before expiry, reject expired SYN data at admission and complete ordinary TCP byte delivery with fresh-cookie learning or no-cookie fallback. HMAC keeps current/previous epochs; LinuxSipHash24 keeps raw bytes under finite key leases. Raw epoch-independent codec vectors are not server acceptance evidence. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# 5. The rest of the connection proceeds like a normal TCP connection. The client can repeat many Fast Open operations once it acquires a cookie (until the cookie is expired by the server).
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
    //= reason=Server-selected HMAC/SipHash authenticate addresses; admission now enforces finite HMAC epochs and LinuxSipHash24 key leases, and protected services independently bypass cookies. Raw Linux epoch-independent validation preserves bytes and is not server admission. The full imported property set remains TODO: T6 now supplies release actual-path measurements with source/executable provenance, scoped admission/issuance counts, raw rounds and observer controls in integration/rfc_host/check_mac_cost.py; HMAC overlap remains substantial and the complete relative-cost assessment awaits independent review/T23 disposition. External raw keys keep their original boot-named leases across restarts; only that assessment remains.
    //# The server is in charge of cookie generation and authentication. The cookie SHOULD be a MAC tag with the following properties. We use "SHOULD" because, in some cases, the cookie may be trivially generated as discussed in Section 7.3.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
    //= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid, i.e., it has not expired and the cookie authenticates the client IP address.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
    //= reason=Real request/SYN-ACK exchanges issue usable cookies only within issuance deadlines; finite HMAC epochs and LinuxSipHash24 leases govern admission independently of raw epoch-independent encoding. T6 now measures actual release SYN/SYN-ACK admission/issuance and remaining processing in integration/rfc_host/check_mac_cost.py, retaining raw rounds, multiplicities, source/executable provenance and observer controls; HMAC overlap remains substantial and full relative-cost assessment awaits independent review/T23 disposition. External raw keys keep their original boot-named leases across restarts; the whole clause remains TODO only for that assessment.
    //# 2. The server responds with a SYN-ACK based on the procedures in the "Server Cookie Handling" section (Section 4.1.2).
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //= reason=Repeated Fast Open, manual key revocation, finite HMAC epochs and LinuxSipHash24 key leases are exercised through actual endpoints in both IP families. Admission checks issue/accept deadlines without timer service; expired and invalid credentials complete ordinary TCP, fresh keys teach usable replacements, and same-key reinstalls cannot renew expired leases in the endpoint authority across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux epoch-independent codec tests are not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# Once the client obtains the cookie from the target server, it can perform subsequent TFO connections until the cookie is expired by the server.
    pub fn install_fast_open_key(
        &mut self,
        now: Instant,
        key: crate::FastOpenServerKey,
        lease: crate::FastOpenKeyLease,
        rotate: bool,
    ) -> Result<(), EndpointError> {
        self.check_clock(now)?;
        let hmac_key = match &key {
            crate::FastOpenServerKey::HmacSha256(k) => Some(*k),
            #[cfg(feature = "tfo-linux-cookie")]
            crate::FastOpenServerKey::LinuxSipHash24(_) => None,
        };
        let mut ctx = self.fast_open_cookie_policy.clone();
        self.install_key_in_context(&mut ctx, now, key, lease, rotate)?;
        self.fast_open_cookie_policy = ctx;
        if let Some(k) = hmac_key {
            self.fast_open_hmac_key = k;
            self.fast_open_hmac_error = None;
        }
        self.clock(now)
    }

    pub fn install_listener_fast_open_key(
        &mut self,
        now: Instant,
        id: ListenerId,
        key: crate::FastOpenServerKey,
        lease: crate::FastOpenKeyLease,
        rotate: bool,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        self.check_clock(now)?;
        lease.validate(now, self.config.connection.timebase)?;
        let mut ctx = self.listeners[id.slot]
            .as_ref()
            .unwrap()
            .fast_open_cookie_policy
            .clone()
            .unwrap_or_else(|| self.fast_open_cookie_policy.clone());
        self.install_key_in_context(&mut ctx, now, key, lease, rotate)?;
        self.listeners[id.slot].as_mut().unwrap().fast_open_cookie_policy = Some(ctx);
        self.clock(now)
    }

    fn install_key_in_context(
        &mut self,
        ctx: &mut crate::fast_open::ServerCookieContext,
        now: Instant,
        key: crate::FastOpenServerKey,
        lease: crate::FastOpenKeyLease,
        rotate: bool,
    ) -> Result<(), EndpointError> {
        ctx.check_install(&key)?;
        let cred = self.register_fast_open_credential(&key, ctx.lifetime, now, Some(lease))?;
        ctx.install(key, cred, &mut self.fast_open_credentials, now, self.config.connection.timebase, rotate);
        Ok(())
    }

    pub fn enable_fast_open(&mut self) -> Result<(), EndpointError> {
        if self.fast_open.is_none() {
            let charge = crate::fast_open::FastOpen::allocation_bytes();
            self.want(charge);
            self.with_room(|endpoint, room| {
                if charge > room {
                    return Err(Error::NoMemory);
                }
                endpoint.fast_open = Some(crate::fast_open::FastOpen::new()?);
                Ok(((), 0, charge))
            })?;
        }
        Ok(())
    }

    pub fn clear_fast_open_client_cache(&mut self) {
        if let Some(cache) = &mut self.fast_open {
            cache.clear_client_cache();
        }
    }

    fn fast_open_lifetime(&self) -> u64 {
        self.config.connection.timebase.ticks_from_us(crate::fast_open::LIFETIME_US)
    }

    /// What Linux `listen` does on a listening socket: only the backlog changes. Queued
    /// children stay, also those beyond a smaller backlog; it holds for new ones.
    pub fn set_listener_backlog(&mut self, id: ListenerId, backlog: usize) -> Result<(), EndpointError> {
        let max = self.config.max_connections;
        let listener = self.listener_mut(id)?;
        if backlog > max {
            return Err(Error::InvalidArgument.into());
        }
        let children = (2 * (backlog + 1)).min(max).saturating_sub(listener.children.len());
        let pending = (backlog + 1).saturating_sub(listener.pending.len());
        listener.children.try_reserve_exact(children).map_err(|_| Error::NoMemory)?;
        listener.pending.try_reserve_exact(pending).map_err(|_| Error::NoMemory)?;
        listener.backlog = backlog;
        self.note_listener_syn_queue_change(id.slot);
        Ok(())
    }

    pub fn set_listener_fast_open(
        &mut self,
        id: ListenerId,
        pending_limit: usize,
    ) -> Result<(), EndpointError> {
        let max = self.config.max_connections;
        let has_fo = self.fast_open.is_some();
        let listener = self.listener_mut(id)?;
        if pending_limit > max || pending_limit != 0 && !has_fo {
            return Err(Error::InvalidArgument.into());
        }
        listener.fast_open_limit = pending_limit;
        Ok(())
    }

    pub fn has_fast_open_cookie(
        &self,
        now: Instant,
        local: IpAddr,
        remote: IpAddr,
    ) -> Result<bool, EndpointError> {
        self.check_clock(now)?;
        Ok(self.fast_open.as_ref().is_some_and(|s| {
            s.get_in(now, self.fast_open_lifetime(), local, remote, None).is_some()
        }))
    }

    pub fn can_defer_fast_open(
        &self,
        now: Instant,
        local: IpAddr,
        remote: SocketAddr,
    ) -> Result<bool, EndpointError> {
        self.can_defer_scoped_fast_open(now, local, remote, None, None, crate::FastOpenClientPolicy::RequireCookie)
    }

    pub fn can_defer_scoped_fast_open(
        &self,
        now: Instant,
        local: IpAddr,
        remote: SocketAddr,
        zone: Option<ntcp_path::LinkId>,
        cookie: Option<wire::FastOpenCookie>,
        policy: crate::FastOpenClientPolicy,
    ) -> Result<bool, EndpointError> {
        self.check_clock(now)?;
        let lifetime = self.fast_open_lifetime();
        Ok(self.fast_open.as_ref().is_some_and(|s| {
            cookie.is_some()
                || policy == crate::FastOpenClientPolicy::ApplicationProtected
                || s.get_in(now, lifetime, local, remote.ip(), zone).is_some()
        }))
    }

    pub fn connect_fast_open(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
    ) -> Result<(ConnectionId, usize), EndpointError> {
        let options = ActiveOpenOptions::from(&self.config.connection);
        self.connect_fast_open_with_server_cookie(now, local, remote, initial, options, None)
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
    //= reason=Only an explicit server-provided/agreed zero cookie is admitted through the supplied-cookie API; default misses still request a cookie. The protected server and client opt in independently.
    //# For such applications the server may choose to generate a trivial or even a zero-length cookie to improve performance by avoiding the cookie generation and verification.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
    //# The cookie is a MAC tag generated by the server and is opaque to the client; the client simply caches the cookie and passes it back on subsequent SYN packets to open new connections.
    pub fn connect_fast_open_with_server_cookie(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        options: ActiveOpenOptions,
        cookie: Option<wire::FastOpenCookie>,
    ) -> Result<(ConnectionId, usize), EndpointError> {
        self.connect_fast_open_authorized(
            now, local, remote, initial, options, cookie, crate::FastOpenClientPolicy::RequireCookie, None,
        )
    }

    pub fn connect_fast_open_with_policy(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        options: ActiveOpenOptions,
        policy: crate::FastOpenClientPolicy,
    ) -> Result<(ConnectionId, usize), EndpointError> {
        self.connect_fast_open_authorized(now, local, remote, initial, options, None, policy, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_fast_open_with_receive_authority(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        options: ActiveOpenOptions,
        cookie: Option<wire::FastOpenCookie>,
        policy: crate::FastOpenClientPolicy,
        receive_authority: Option<ListenerId>,
    ) -> Result<(ConnectionId, usize), EndpointError> {
        self.connect_fast_open_authorized(
            now, local, remote, initial, options, cookie, policy, receive_authority,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_fast_open_authorized(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        options: ActiveOpenOptions,
        cookie: Option<wire::FastOpenCookie>,
        policy: crate::FastOpenClientPolicy,
        receive_authority: Option<ListenerId>,
    ) -> Result<(ConnectionId, usize), EndpointError> {
        let tuple = Tuple { local, remote };
        let scoped = self.scoped(tuple);
        let admission = self.active_admission(now, scoped, &options, receive_authority, true);
        self.admit_open(admission)?;
        let lifetime = self.fast_open_lifetime();
        let service = self.fast_open.as_ref().ok_or(Error::InvalidState)?;
        let cached = service.get_in(now, lifetime, local.ip(), remote.ip(), scoped.zone);
        let peer_mss = service.peer_mss(now, lifetime, local.ip(), remote.ip(), scoped.zone);
        self.clock(now)?;
        let iss = self.isn(scoped);
        let mut connection = self.new_connection_with_options(
            tuple, iss, None, options, (false, false), 0, RxPacketTimestamps::default(), receive_authority,
        )?;
        let old_charge = connection.buffer_charge();
        self.want_rest(initial.len() + self.tx_pool.growth_bytes(initial.len()) + self.budget.open_reserve_delta());
        let budget = self.room(false).saturating_sub(self.budget.open_reserve_delta());
        let taken = self.take_rest(false);
        let prep = if let Some(cookie) = cookie {
            connection.prepare_fast_open_with_server_cookie_in(&mut self.tx_pool, cookie, peer_mss, initial, budget)
        } else if policy == crate::FastOpenClientPolicy::ApplicationProtected {
            connection.prepare_fast_open_without_cookie_in(&mut self.tx_pool, peer_mss, initial, budget)
        } else {
            connection.prepare_fast_open_with_budget_in(&mut self.tx_pool, cached, initial, budget)
        };
        self.settle(taken, old_charge, connection.buffer_charge());
        self.settle_tx_pool_charge();
        let accepted = match prep {
            Ok(count) => count,
            Err(error) => {
                self.recycle_connection(connection);
                self.return_unused_room();
                return Err(error.into());
            }
        };
        let id = self.insert(connection, None, None)?;
        self.return_unused_room();
        self.slots[id.slot].as_mut().unwrap().receive_authority = receive_authority;
        Ok((id, accepted))
    }

    pub(crate) fn active_admission(
        &self,
        now: Instant,
        tuple: ScopedTuple,
        options: &ActiveOpenOptions,
        receive_authority: Option<ListenerId>,
        fast_open: bool,
    ) -> Result<(), EndpointError> {
        options.validate()?;
        if let Some(authority) = receive_authority {
            self.validate_fast_open_receive_authority(authority, tuple.tuple.local.ip())?;
        }
        self.check_clock(now)?;
        if fast_open && self.fast_open.is_none() {
            return Err(Error::InvalidState.into());
        }
        self.admission(tuple)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# A transmission control block (TCB) is created and partially filled in
    //# with data from the OPEN command parameters.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# On an active OPEN command, the TCP endpoint will begin the procedure
    //# to synchronize (i.e., establish) the connection at once.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# A local connection name will be returned to the user by the TCP
    //# implementation.  The local connection name can then be used as a
    //# shorthand term for the connection defined by the <local socket,
    //# remote socket> pair.
    pub fn connect(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<ConnectionId, EndpointError> {
        self.check_clock(now)?;
        let tuple = Tuple { local, remote };
        let scoped = self.scoped(tuple);
        let admission = self.admission(scoped);
        self.admit_open(admission)?;
        self.clock(now)?;
        let iss = self.isn(scoped);
        let connection = self.new_connection(tuple, iss, None)?;
        self.insert(connection, None, None)
    }

    pub fn connect_with_buffer_capacities(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        send: usize,
        receive: usize,
    ) -> Result<ConnectionId, EndpointError> {
        self.connect_with_options(
            now,
            local,
            remote,
            ActiveOpenOptions {
                send_capacity: send,
                receive_capacity: receive,
                ..ActiveOpenOptions::from(&self.config.connection)
            },
        )
    }

    pub fn connect_with_options(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        options: ActiveOpenOptions,
    ) -> Result<ConnectionId, EndpointError> {
        self.connect_with_receive_authority(now, local, remote, options, None)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //# Create a new transmission control block (TCB) to hold connection
    //# state information.  Fill in local socket identifier, remote
    //# socket, Diffserv field, security/compartment, and user timeout
    //# information.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //# if active and the remote
    //# socket is specified, issue a SYN segment.  An initial send
    //# sequence number (ISS) is selected.
    pub fn connect_with_receive_authority(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        options: ActiveOpenOptions,
        receive_authority: Option<ListenerId>,
    ) -> Result<ConnectionId, EndpointError> {
        let tuple = Tuple { local, remote };
        let scoped = self.scoped(tuple);
        let admission = self.active_admission(now, scoped, &options, receive_authority, false);
        self.admit_open(admission)?;
        self.clock(now)?;
        let iss = self.isn(scoped);
        let connection = self.new_connection_with_options(
            tuple, iss, None, options, (false, false), 0, RxPacketTimestamps::default(), receive_authority,
        )?;
        let id = self.insert(connection, None, None)?;
        self.slots[id.slot].as_mut().unwrap().receive_authority = receive_authority;
        Ok(id)
    }

    pub fn buffer_capacities(&self, id: ConnectionId) -> Result<(usize, usize), EndpointError> {
        Ok(self.slot(id)?.connection.buffer_capacities())
    }

    pub fn set_send_buffer(&mut self, id: ConnectionId, bytes: usize) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        Connection::validate_buffer_capacities(bytes, 1)?;
        self.slot_mut(id)?.connection.set_send_buffer(bytes);
        self.refresh(id.slot);
        Ok(())
    }

    pub fn set_receive_buffer(&mut self, id: ConnectionId, bytes: usize) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        Connection::validate_buffer_capacities(1, bytes)?;
        let pressure = self.budget.under_pressure();
        let conn = &mut self.slot_mut(id)?.connection;
        conn.memory_pressure = pressure;
        conn.set_receive_buffer(bytes);
        self.refresh(id.slot);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_max_buffer_bytes(&mut self, bytes: usize) {
        self.config.max_buffer_bytes = bytes;
    }

    #[cfg(test)]
    pub(crate) fn rx_timestamp_storage(&self, id: ConnectionId) -> usize {
        self.slot(id).unwrap().connection.rx_timestamps.storage_bytes()
    }

    #[cfg(test)]
    pub(crate) fn set_buffer_capacities(
        &mut self,
        id: ConnectionId,
        send: usize,
        receive: usize,
    ) -> Result<(), EndpointError> {
        Connection::validate_buffer_capacities(send, receive)?;
        self.set_receive_buffer(id, receive)?;
        self.set_send_buffer(id, send)
    }

    pub fn set_listener_send_buffer(&mut self, id: ListenerId, bytes: usize) -> Result<(), EndpointError> {
        let l = self.listener_mut(id)?;
        Connection::validate_buffer_capacities(bytes, 1)?;
        l.buffer_capacities.0 = bytes;
        l.buffer_locks.0 = true;
        Ok(())
    }

    pub fn set_listener_receive_buffer(
        &mut self,
        id: ListenerId,
        bytes: usize,
    ) -> Result<(), EndpointError> {
        let rx_ranges = self.listener(id)?.rx_timestamp_capacity;
        Connection::validate_buffer_capacities(1, bytes)?;
        self.validate_listener_rx_capacity(rx_ranges)?;
        let l = self.listeners[id.slot].as_mut().unwrap();
        l.buffer_capacities.1 = bytes;
        l.buffer_locks.1 = true;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_listener_buffer_capacities(
        &mut self,
        id: ListenerId,
        send: usize,
        receive: usize,
    ) -> Result<(), EndpointError> {
        Connection::validate_buffer_capacities(send, receive)?;
        self.set_listener_receive_buffer(id, receive)?;
        self.set_listener_send_buffer(id, send)
    }

    fn validate_listener_rx_capacity(&self, ranges: usize) -> Result<(), EndpointError> {
        if ranges == 0 {
            return Ok(());
        }
        let metadata = RxTimestamps::allocation_bytes(ranges).ok_or(Error::NoMemory)?;
        let reserve = self.budget.reserve_for(1);
        let total = Connection::open_bytes(usize::from(self.config.connection.mss))
            .and_then(|bytes| bytes.checked_add(metadata))
            .and_then(|bytes| bytes.checked_add(reserve))
            .ok_or(Error::NoMemory)?;
        if total > self.memory().high {
            return Err(Error::NoMemory.into());
        }
        Ok(())
    }

    pub fn set_listener_rx_timestamp_capacity(
        &mut self,
        id: ListenerId,
        ranges: usize,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        self.validate_listener_rx_capacity(ranges)?;
        self.listeners[id.slot].as_mut().unwrap().rx_timestamp_capacity = ranges;
        Ok(())
    }

    pub fn listener_rx_timestamp_capacity(&self, id: ListenerId) -> Result<usize, EndpointError> {
        Ok(self.listener(id)?.rx_timestamp_capacity)
    }

    pub fn listener_queue_info(&self, id: ListenerId) -> Result<(usize, usize), EndpointError> {
        let l = self.listener(id)?;
        Ok((l.pending.len(), l.backlog))
    }

    pub fn listener_syn_queue_full(&self, id: ListenerId) -> Result<bool, EndpointError> {
        Ok(self.listener(id)?.syn_queue_full())
    }

    pub fn listener_buffer_capacities(&self, id: ListenerId) -> Result<(usize, usize), EndpointError> {
        Ok(self.listener(id)?.buffer_capacities)
    }

    fn validate_ipv4_options(
        &self,
        ip: IpMetadata,
        options: OutgoingIpv4Options,
    ) -> Result<(), EndpointError> {
        if options.is_empty() {
            return Ok(());
        }
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (ip.source, ip.destination) else {
            return Err(EndpointError::InvalidAddress);
        };
        if !self.config.ipv4_options_enabled {
            return Err(Ipv4OptionsError::SourceRouteDisabled.into());
        }
        if options.source_route.is_some_and(|r| !self.admits_return_route(ip.source, ip.destination, &r)) {
            return Err(EndpointError::InvalidAddress);
        }
        if let Some(TimestampRequest::Prespecified { addresses, len }) = options.timestamp
            && (usize::from(len) > addresses.len()
                || addresses[..usize::from(len)]
                    .iter()
                    .any(|&a| !self.valid_route(ip.source, ip.destination, a.into())))
        {
            return Err(EndpointError::InvalidAddress);
        }
        options.encode(source, destination, 0, &mut [0; 40])?;
        if options.source_route.is_none()
            && (options.record_route_slots.is_some() || options.timestamp.is_some())
        {
            return Err(Ipv4OptionsError::Capacity.into());
        }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
    //# An application MUST be able to specify a source route when it
    //# actively opens a TCP connection (MUST-51), and this MUST take
    //# precedence over a source route received in a datagram (MUST-52).
    pub fn connect_with_ipv4_options(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        options: OutgoingIpv4Options,
    ) -> Result<ConnectionId, EndpointError> {
        self.validate_ipv4_options(IpMetadata { source: local.ip(), destination: remote.ip() }, options)?;
        let id = self.connect(now, local, remote)?;
        let slot = self.slots[id.slot].as_mut().unwrap();
        slot.ipv4_options = options;
        Self::sync_ip_header_len(slot);
        slot.explicit_route = options.source_route.is_some();
        Ok(id)
    }

    pub fn received_ipv4_options(&self, id: ConnectionId) -> Result<Option<Ipv4Options>, EndpointError> {
        Ok(self.slot(id)?.received_ipv4_options)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
    //# When a TCP connection is OPENed passively and a packet arrives with a
    //# completed IP Source Route Option (containing a return route), TCP
    //# implementations MUST save the return route and use it for all
    //# segments sent on this connection (MUST-53).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
    //# If a different source
    //# route arrives in a later segment, the later definition SHOULD
    //# override the earlier one (SHLD-24).
    fn save_ipv4_options(slot: &mut Slot, options: Ipv4Options, route: Option<SourceRoute>) {
        if route.is_none()
            && options.is_empty()
            && slot.received_ipv4_options.as_ref().is_some_and(Ipv4Options::is_empty)
        {
            return;
        }
        if !slot.explicit_route && route.is_some() {
            slot.ipv4_options.source_route = route;
            Self::sync_ip_header_len(slot);
        } else if slot.received_ipv4_options.is_none() {
            Self::sync_ip_header_len(slot);
        }
        slot.received_ipv4_options = Some(options);
    }

    fn sync_ip_header_len(slot: &mut Slot) {
        let tuple = slot.connection.tuple();
        if let (IpAddr::V4(src), IpAddr::V4(dst)) = (tuple.local.ip(), tuple.remote.ip()) {
            let len = slot.ipv4_options.encode(src, dst, 0, &mut [0; 40]).map_or(40, |(_, len)| len);
            slot.connection.set_ip_header_len(20 + len as u16);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# The optional "local IP address" parameter MUST be supported to allow
    //# the specification of the local IP address (MUST-43).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# For an active OPEN call, a specified "local IP address" parameter
    //# will be used for opening the connection.  If the parameter is
    //# unspecified, the host will choose an appropriate local IP address
    //# (see RFC 1122, Section 3.3.4.2).
    pub fn connect_with_source(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        remote: SocketAddr,
        select_source: impl FnOnce(SocketAddr) -> Result<SocketAddr, EndpointError>,
    ) -> Result<ConnectionId, EndpointError> {
        self.clock(now)?;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
        //# If an application on a multihomed host does not specify the local IP
        //# address when actively opening a TCP connection, then the TCP
        //# implementation MUST ask the IP layer to select a local IP address
        //# before sending the (first) SYN (MUST-44).
        let local = match local {
            Some(address) => address,
            None => select_source(remote)?,
        };
        self.connect(now, local, remote)
    }

    fn unlink_child(&mut self, parent: ListenerId, id: ConnectionId, at: u32, waits: bool) {
        self.unlink_pending_cookie(id.slot);
        if self.listener_generations[parent.slot] != parent.generation {
            return;
        }
        if let Some(listener) = self.listeners[parent.slot].as_mut() {
            let pos = at as usize;
            let child = listener.children.get(pos);
            debug_assert_eq!(child, Some(&id));
            if child == Some(&id) {
                listener.children.swap_remove(pos);
                if let Some(moved) = listener.children.get(pos) {
                    self.slots[moved.slot].as_mut().unwrap().child_at = at;
                }
            }
            if waits {
                listener.pending.retain(|child| *child != id);
            }
        }
        self.note_listener_syn_queue_change(parent.slot);
    }

    fn reclaim(&mut self, index: usize) {
        let id = self.id(index);
        debug_assert!(!self.is_output_reserved(id));
        self.unlink_pending_cookie(index);
        self.fast_path_clear_slot(index);
        let slot = self.slots[index].take().unwrap();
        debug_assert_eq!(slot.pending_cookie_bucket, CONSUMED_NONE);
        #[cfg(debug_assertions)]
        if let Some(bytes) = &self.ingress_bytes {
            assert!(
                !slot.connection.receive_holds(bytes.clone()),
                "a reclaim during an input drops the frame that input reads"
            );
        }
        self.occupied.remove(index);
        if slot.has_reserve { self.budget.end_reserve(); }
        self.budget.close_socket();
        let tuple = slot.connection.scoped_tuple();
        if slot.mapped {
            self.tuples.remove(self.hash(tuple), tuple, index);
        }
        if let Some(parent) = slot.listener {
            self.unlink_child(parent, id, slot.child_at, slot.accepted_ready);
        }
        self.output.remove(index);
        self.events.remove(index);
        self.advice.remove(index);
        self.progress.remove(index);
        self.stop_memory_wait(index);
        if self.timer_turn == TimerTurn::Owner(id) {
            self.timer_turn = TimerTurn::Open;
        }
        self.deadlines.reclaim(index);
        if slot.time_wait {
            self.time_wait_slots -= 1;
        }
        if slot.syn_received {
            self.syn_received_slots -= 1;
        }
        if slot.cookie_ts_override {
            self.cookie_ts_connections -= 1;
        }
        self.loss_counters.add(slot.connection.cold.loss_events);
        self.ledger_split_refusals += slot.connection.split_refusals();
        self.recycle_connection(slot.connection);
        let at = (self.reclaimed % self.reclaims.len() as u64) as usize;
        self.reclaims[at] = id;
        self.reclaimed += 1;
        if let Some(generation) = id.generation.checked_add(1) {
            self.free.push(ConnectionId { slot: index, generation });
        }
    }

    fn lookup(&self, tuple: ScopedTuple) -> Option<Target> {
        if let Some(index) = self.tuples.predicted(tuple, &self.slots) {
            return Some(Target::Connection(index));
        }
        let hash = self.hash(tuple);
        match self.tuples.find(hash, tuple, &self.slots) {
            Some(index) => Some(Target::Connection(index)),
            None => self.time_wait.find(hash as u64, tuple).map(Target::TimeWait),
        }
    }

    fn enter_time_wait(&mut self, index: usize) -> bool {
        let slot = self.slots[index].as_ref().unwrap();
        let flow_label = slot.flow_label;
        let Some(record) = slot.connection.time_wait_record(
            slot.hop_limit, slot.dscp, slot.mark, slot.reuse_address, slot.ipv4_options,
        ) else {
            return false;
        };
        debug_assert!(slot.mapped);
        let timestamps = record.timestamps;
        let hash = self.hash(record.tuple);
        self.reclaim(index);
        self.wheel.forward(self.now);
        if self.time_wait.insert(hash as u64, record, flow_label, &mut self.wheel) {
            if timestamps {
                self.tw_ts_connections += 1;
            }
        } else {
            self.time_wait_overflows += 1;
        }
        true
    }

    fn remove_time_wait(&mut self, index: u32) {
        let record = self.time_wait.remove(index, &mut self.wheel);
        if record.timestamps {
            self.tw_ts_connections -= 1;
        }
    }
    pub fn time_wait_overflows(&self) -> u64 { self.time_wait_overflows }

    pub fn loss_counters(&self) -> crate::LossCounters {
        debug_assert!(self.occupied.iter().all(|i| {
            self.slots[i]
                .as_ref()
                .is_none_or(|s| s.connection.cold.loss_events == crate::LossCounters::default())
        }));
        self.loss_counters
    }

    pub fn time_wait_holds_port(&self, port: u16) -> bool { self.time_wait.holds_port(port) }

    pub fn time_wait_binds(&self, port: u16) -> impl Iterator<Item = (ScopedTuple, bool)> + '_ {
        self.time_wait
            .holds_port(port)
            .then(|| self.time_wait.indices())
            .into_iter()
            .flatten()
            .map(|i| self.time_wait.record(i))
            .filter(move |r| r.tuple.tuple.local.port() == port)
            .map(|r| (r.tuple, r.reuse_address))
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //# A connection is defined by a pair of sockets.  Connections can be
    //# reused.
    pub fn tuple_in_use(&self, tuple: ScopedTuple) -> bool { self.lookup(tuple).is_some() }

    pub fn time_wait_deadline(&self, tuple: ScopedTuple) -> Option<Instant> {
        match self.lookup(tuple)? {
            Target::TimeWait(index) => Some(self.time_wait.record(index).deadline),
            Target::Connection(_) => None,
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc6056#section-3.4
    //# To protect against this, the secret key should be of a reasonable
    //# length.  Key lengths of 128 bits should be adequate.
    pub fn ephemeral_ports(&self) -> Result<crate::EphemeralPorts, EndpointError> {
        let mut mac = self.keyed.clone();
        mac.update(b"ntcp ephemeral port key");
        let key = mac.finalize().into_bytes()[..16].try_into().unwrap();
        crate::EphemeralPorts::new(key, self.config.connection.timebase)
            .map_err(|_| Error::NoMemory.into())
    }

    pub(crate) fn refresh(&mut self, index: usize) { self.refresh_in_turn(index, false); }

    fn refresh_in_turn(&mut self, index: usize, finish: bool) {
        let Some(slot) = self.slots[index].as_ref().filter(|s| s.steady() && !s.connection.refresh_work()) else {
            return self.refresh_unsteady(index, finish);
        };
        if self.managed_context.is_some()
            && slot.connection.pmtud_active()
            && slot.connection.cold.managed_results.unpublished()
        {
            self.progress.push(index);
        }
        let reserved = self.slot_output_reserved(index);
        debug_assert_eq!(reserved, self.is_output_reserved(self.id(index)));
        let slot = self.slots[index].as_mut().unwrap();
        self.timer_turn.refresh(&mut self.deadlines, index, slot, reserved, finish);
        if slot.application_events_pending() {
            self.events.push(index);
        }
        // Only its output waits for the reservation's end, not what it has to tell.
        if reserved {
            return;
        }
        slot.queue_output(&mut self.output, index);
        if self.fast_path_egress_armed != 0 {
            self.fast_path_try_arm_slot_if_armed(index, false);
        }
    }

    #[inline(never)]
    fn refresh_unsteady(&mut self, index: usize, finish: bool) {
        self.refresh_walk(index, finish);
        if let Some(slot) = self.slots[index].as_mut() {
            slot.connection.settle_refresh_work();
            // Here and not in the walk, which ends early if the output is reserved.
            if slot.application_events_pending() {
                self.events.push(index);
            }
            if self.fast_path_egress_armed != 0 {
                self.fast_path_try_arm_slot_if_armed(index, false);
            }
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //# 3. The client caches the cookie for future TCP Fast Open connections (see below).
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3
    //# When caching cookies, we recommend that the client also cache the Maximum Segment Size (MSS)
    //# advertised by the server. The client can cache the MSS advertised by the server in order to
    //# determine the maximum amount of data that the client can fit in the SYN packet in subsequent TFO
    //# connections.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3.1
    //= reason=Exception (duvet/rfc7413-todos.toml, c167, c171): not implemented; the client caches no negative responses. A SYN timeout, unacknowledged SYN data, and ICMP errors or Packet Too Big reports about a transmitted Fast Open SYN all leave Fast Open on, as in Linux 6.12.
    //# The client MUST cache negative responses from the server in order to avoid potential connection
    //# failures.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# 1. If the SYN-ACK has a Fast Open option, an MSS option, or both, update the corresponding cookie
    //# and MSS information in the cookie cache.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //# Upon receiving an ACK acknowledging the SYN sequence, the server decrements PendingFastOpenRequests
    //# and advances to the ESTABLISHED state. No special handling is required further.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-5.1
    //# For this reason, a TFO server needs to monitor the connections in SYN-RCVD being reset in addition
    //# to imposing a reasonable max queue length. Implementations may combine the two, e.g., by continuing
    //# to account for those connection requests that have just been reset against the listener's
    //# PendingFastOpenRequests until a timeout period has passed.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-7.1
    //= reason=Exception (duvet/rfc7413-todos.toml, c167, c171): not implemented; the client caches no negative responses. A SYN timeout, unacknowledged SYN data, and ICMP errors or Packet Too Big reports about a transmitted Fast Open SYN all leave Fast Open on, as in Linux 6.12.
    //# Moreover, the implementation is recommended to negatively cache such incidents to avoid recurring
    //# timeouts.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
    //# 3. If the SYN-ACK has a Fast Open option with a cookie, the client replaces the cookie and other information as described in the "Client Cookie Handling" section (Section 4.1.3). Otherwise, if the SYN-ACK is first seen and not a (spurious) retransmission, the client MAY remove the server information from the cookie cache. If the SYN-ACK is a spurious retransmission, the client does nothing to the cookie cache for the reasons below.
    fn refresh_walk(&mut self, index: usize, finish: bool) {
        let reset_cooldown = self.config.connection.timebase.ticks_from_us(60_000_000);
        if self.slots[index].as_ref().is_some_and(|s| s.connection.send_purge_pending()) {
            debug_assert!(!self.slot_output_reserved(index));
            let c = &mut self.slots[index].as_mut().unwrap().connection;
            let old = c.buffer_charge();
            c.purge_send_queue(&mut self.tx_pool);
            let new = c.buffer_charge();
            self.recharge(old, new);
        }
        if self.slots[index].as_ref().is_some_and(|s| s.connection.send_expand_pending()) {
            let allowed = self.fast_path_send_expand_allowed();
            self.slots[index].as_mut().unwrap().connection.expand_send(allowed);
        }
        if let Some(slot) = self.slots[index].as_mut()
            && let Some((old, new)) = slot.connection.settle_send_entries_charge()
        {
            self.recharge(old, new);
        }
        self.settle_reserve(index);
        if self.slots[index]
            .as_ref()
            .is_some_and(|s| s.connection.ledgers_reclaimable() || s.connection.send_ring_reclaimable())
        {
            let c = &mut self.slots[index].as_mut().unwrap().connection;
            let old = c.buffer_charge();
            if c.ledgers_reclaimable() {
                c.reclaim_ledgers();
            }
            if c.send_ring_reclaimable() {
                c.reclaim_send_ring();
            }
            c.keep_open_charge(old);
            let new = c.buffer_charge();
            self.recharge(old, new);
        }
        if let Some(slot) = self.slots[index].as_mut()
            && slot.connection.receive_spare_reclaimable()
        {
            slot.connection.reclaim_receive_spare();
        }
        if let Some((old, new)) = self.slots[index].as_ref().and_then(|s| s.connection.send_ptb_charge_due()) {
            // Here a full list gets the room for its next step. Without it marks are refused, never data.
            let taken = self.take(new.saturating_sub(old));
            let connection = &mut self.slots[index].as_mut().unwrap().connection;
            let new = connection.settle_send_ptb_charge(taken.map(|_| new));
            self.settle_taken::<false>(taken.unwrap_or_default(), old, new);
        }
        self.maybe_shrink_and_settle_tx_pool();
        if let Some(slot) = self.slots[index].as_mut()
            && let Some((old, new)) = slot.connection.settle_receive_charge()
        {
            self.recharge(old, new);
        }
        if let Some(slot) = self.slots[index].as_mut() {
            let state = slot.connection.state();
            let time_wait = state == State::TimeWait;
            if slot.time_wait != time_wait {
                slot.time_wait = time_wait;
                if time_wait { self.time_wait_slots += 1; } else { self.time_wait_slots -= 1; }
            }
            let syn_received = state == State::SynReceived;
            if slot.syn_received != syn_received {
                slot.syn_received = syn_received;
                if syn_received {
                    self.syn_received_slots += 1;
                } else {
                    self.syn_received_slots -= 1;
                }
            }
            if !slot.connection.cold.loss_events.is_empty() {
                self.loss_counters.add(core::mem::take(&mut slot.connection.cold.loss_events));
            }
            self.ledger_split_refusals += slot.connection.take_split_refusals();
            if let Some((cookie, mss)) = slot.connection.cold.fast_open_learned.take()
                && let Some(service) = self.fast_open.as_mut()
            {
                let ScopedTuple { tuple, zone } = slot.connection.scoped_tuple();
                if let Some(cookie) = cookie {
                    service.learn_in(self.now, tuple.local.ip(), tuple.remote.ip(), zone, cookie, mss);
                } else if let Some(mss) = mss {
                    service.update_mss(self.now, tuple.local.ip(), tuple.remote.ip(), zone, mss);
                }
            }
            if core::mem::take(&mut slot.connection.cold.fast_open_peer_reset)
                && let Some(owner) = slot.fast_open_owner
                && self.listener_generations.get(owner.slot) == Some(&owner.generation)
                && let Some(l) = self.listeners[owner.slot].as_mut()
                && !l.closing
            {
                l.reset_debt = l.reset_debt(self.now).saturating_add(1).min(self.config.max_connections);
                l.reset_debt_expiry = Some(self.now.saturating_add(reset_cooldown));
            }
            if slot.connection.handshake_complete() || slot.connection.state() == State::Closed {
                slot.fast_open_owner = None;
            }
        }
        if self.managed_context.is_some()
            && let Some(slot) = &self.slots[index]
            && slot.connection.pmtud_active()
            && slot.connection.cold.managed_results.unpublished()
        {
            self.progress.push(index);
        }
        if self.slot_output_reserved(index) {
            if let Some(slot) = &self.slots[index] {
                self.timer_turn.refresh(&mut self.deadlines, index, slot, true, finish);
            } else {
                self.deadlines.set(index, None);
            }
            return;
        }
        if let Some(slot) = self.slots[index].as_mut()
            && slot.connection.take_iw_setup_loss()
        {
            let scoped = slot.connection.scoped_tuple();
            let key = (scoped.tuple.local.ip(), scoped.tuple.remote.ip(), scoped.zone);
            if !self.setup_loss_cache.contains(&key) {
                if self.setup_loss_cache.len() == self.config.max_setup_cache_entries {
                    self.setup_loss_cache.pop_front();
                }
                self.setup_loss_cache.push_back(key);
            }
        }
        if self.slots[index].as_mut().is_some_and(|s| s.connection.take_route_advice()) {
            self.advice.push(index);
        }
        let Some(slot) = self.slots[index].as_ref() else { return };
        if slot.released && slot.connection.state() == State::TimeWait && self.enter_time_wait(index) {
            return;
        }
        let slot = self.slots[index].as_ref().unwrap();
        let state = slot.connection.state();
        let parent = slot.listener;
        let newly_established = !slot.accepted_ready
            && (slot.connection.handshake_complete() || slot.connection.cold.fast_open_early)
            && state != State::Closed;
        let retained_ready = slot.accepted_ready && !slot.released;
        let failed_child = parent.is_some() && state == State::Closed && !retained_ready;
        let reset_reserved = slot.connection.reset_pending();
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
        //# If the receiver was
        //# in SYN-RECEIVED state and had previously been in the LISTEN state,
        //# then the receiver returns to the LISTEN state; otherwise, the
        //# receiver aborts the connection and goes to the CLOSED state.

        if state == State::Closed
            && (failed_child || slot.released)
            && slot.closed_output_drained
            && !reset_reserved
        {
            self.reclaim(index);
            return;
        }
        if failed_child {
            self.unlink_child(parent.unwrap(), self.id(index), slot.child_at, slot.accepted_ready);
            let slot = self.slots[index].as_mut().unwrap();
            slot.listener = None;
            slot.released = true;
            self.events.remove(index);
        }
        if state == State::Closed && !reset_reserved && self.slots[index].as_ref().unwrap().mapped {
            let tuple = self.slots[index].as_ref().unwrap().connection.scoped_tuple();
            self.tuples.remove(self.hash(tuple), tuple, index);
            self.slots[index].as_mut().unwrap().mapped = false;
        }
        if let Some(parent) = parent
            && newly_established
        {
            self.slots[index].as_mut().unwrap().accepted_ready = true;
            let id = self.id(index);
            if let Some(l) = self.listeners[parent.slot].as_mut()
                && !l.closing
            {
                debug_assert!(!l.accept_queue_full());
                l.pending.push_back(id);
                self.events.push(self.config.max_connections + parent.slot);
            }
            self.note_listener_syn_queue_change(parent.slot);
        }
        let slot = self.slots[index].as_ref().unwrap();
        self.timer_turn.refresh(&mut self.deadlines, index, slot, false, finish);
        if (slot.mapped && state != State::Closed && !slot.connection.output_idle())
            || (state == State::Closed && !slot.closed_output_drained)
        {
            self.output.push(index);
        }
    }

    pub fn accept(&mut self, listener: ListenerId) -> Result<ConnectionId, EndpointError> {
        let id = self.listener_mut(listener)?.pending.pop_front().ok_or(Error::WouldBlock)?;
        let at = self.slots[id.slot].as_ref().unwrap().child_at;
        self.unlink_child(listener, id, at, false);
        self.slots[id.slot].as_mut().unwrap().listener = None;
        self.refresh(id.slot);
        Ok(id)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# A passive OPEN call with a specified "local IP address" parameter
    //# will await an incoming connection request to that address.  If the
    //# parameter is unspecified, a passive OPEN will await an incoming
    //# connection request to any local IP address and then bind the local IP
    //# address of the connection to the particular address that is used.
    fn match_listener(
        &self,
        local: SocketAddr,
        zone: Option<ntcp_path::LinkId>,
    ) -> Option<ListenerId> {
        let mut wildcard = None;
        for (slot, listener) in self.listeners.iter().enumerate() {
            let Some(l) = listener else { continue };
            if l.closing || l.address.port() != local.port() || l.address.is_ipv4() != local.is_ipv4() {
                continue;
            }
            let id = ListenerId { slot, generation: self.listener_generations[slot] };
            if l.address == local && l.zone == zone.filter(|_| crate::connection::link_local(local.ip())) {
                return Some(id);
            }
            if l.address.ip().is_unspecified() {
                wildcard = Some(id);
            }
        }
        wildcard
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //# An incoming
    //# segment containing a RST is discarded.  An incoming segment not
    //# containing a RST causes a RST to be sent in response.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //= reason=Unknown tuple reset suppression and data discarded; control output subject to explicit capacity/rate bounds.
    //# all data in the incoming segment is discarded. An incoming segment containing a RST is
    //# discarded. An incoming segment not containing a RST causes a RST to be sent in response.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //= reason=Checks ACK-derived reset sequence and non-ACK sequence-space length including SYN/FIN across wrap.
    //# If the ACK bit is off, sequence number zero is used,
    //# <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK> If the ACK bit is on, <SEQ=SEG.ACK><CTL=RST>
    //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
    //= reason=ACK-derived reset_for output provides the restarted, unsynchronized peer response; end-to-end restart test proves the sequence.
    //# A legitimate peer, after restart, would not have a TCB in the synchronized state. Thus, when the ACK arrives, the peer should send a RST segment back with the sequence number derived from the ACK field that caused the RST.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
    //= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
    //# While still under discussion, to enable research into this area it is
    //# now RECOMMENDED that when generating an <RST>, if the segment causing
    //# the <RST> to be generated contains a Timestamps option, the <RST>
    //# should also contain a Timestamps option.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
    //= reason=Deliberate SHOULD exception: a reactive RST carries no TSopt, like Linux tcp_v4_send_reset. Contrary to this section, Linux tcp_timewait_state_process applies PAWS (tcp_paws_reject) to RSTs for 60 s, so a peer in TIME-WAIT drops an RST whose TSval 0 is older than its TS.Recent, keeps the old connection and refuses every SYN retry from the reused port.
    //# In the <RST> segment,
    //# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
    //# SEG.TSval SHOULD be set to zero.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
    //# As a general rule, reset (RST) is sent whenever a segment arrives
    //# that apparently is not intended for the current connection.  A reset
    //# must not be sent if it is not clear that this is the case.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
    //# If the incoming segment has the ACK bit set, the reset takes its
    //# sequence number from the ACK field of the segment; otherwise, the
    //# reset has sequence number zero and the ACK field is set to the
    //# sum of the sequence number and segment length of the incoming
    //# segment.  The connection remains in the CLOSED state.

    //= https://www.rfc-editor.org/rfc/rfc5961#section-3.2
    //# In cases where the remote peer did generate a RST, but it fails to
    //# meet the above criteria (the RST sequence number was within the
    //# window but NOT the exact expected sequence number), when the
    //# challenge ACK is sent back, it will no longer have the transmission
    //# control block (TCB) related to this connection and hence as per
    //# [RFC0793], the remote peer will send a second RST back.  The sequence
    //# number of the second RST is derived from the acknowledgment number of
    //# the incoming ACK.  This second RST, if it reaches the sender, will
    //# cause the connection to be aborted since the sequence number would
    //# now be an exact match.
    //#
    //# A valid RST received out of order would still generate a challenge
    //# ACK in response.  If this RST happens to be a genuine one, the other
    //# end would send an RST with an exact sequence number match that would
    //# cause the connection to be dropped.
    fn reset_for(
        &mut self,
        ip: IpMetadata,
        zone: Option<ntcp_path::LinkId>,
        segment: &wire::Segment<'_>,
        route: Option<SourceRoute>,
    ) {
        if segment.header.flags & RST != 0 || self.control.len() >= self.config.max_control_packets {
            return;
        }
        if self.now.saturating_sub(self.control_epoch)
            >= self.config.connection.timebase.ticks_from_us(1_000_000)
        {
            self.control_epoch = self.now;
            self.control_count = 0;
        }
        if self.control_count >= self.config.max_control_packets {
            return;
        }
        let incoming = segment.header;
        let ack = incoming.flags & ACK != 0;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
        //# If the ACK bit is off, sequence number zero is used,
        //#
        //# <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
        //#
        //# If the ACK bit is on,
        //#
        //# <SEQ=SEG.ACK><CTL=RST>
        let header = Header {
            source_port: incoming.destination_port,
            destination_port: incoming.source_port,
            sequence: if ack { incoming.acknowledgment } else { 0 },
            acknowledgment: if ack {
                0
            } else {
                incoming
                    .sequence
                    .wrapping_add(segment.payload.len() as u32)
                    .wrapping_add(u32::from(incoming.flags & SYN != 0))
                    .wrapping_add(u32::from(incoming.flags & wire::FIN != 0))
            },
            flags: if ack { RST } else { RST | ACK },
            ae: false,
            window: 0,
            urgent_pointer: 0,
        };
        self.control.push_back(ControlPacket {
            ip: IpMetadata { source: ip.destination, destination: ip.source },
            header,
            ipv4_options: OutgoingIpv4Options { source_route: route, ..OutgoingIpv4Options::default() },
            options: wire::Options::default(),
            hop_limit: self.config.hop_limit,
            dscp: self.config.dscp,
            mark: 0,
            path_header: None,
            path_budget: None,
            zone,
            listener: None,
        });
        self.control_count += 1;
    }

    //= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
    //# Since the Timestamp value is echoed back in the Timestamp Echo field of the ACK packet, any state stored in the Timestamp option can be restored similarly to the way that it is from the sequence number / acknowledgement in a basic SYN cookie.
    //= https://www.rfc-editor.org/rfc/rfc4987#section-3.6
    //# Similarly to SYN caches, SYN cookies do not handle application data piggybacked on the SYN segment.
    #[allow(clippy::too_many_arguments)]
    fn send_syn_cookie(
        &mut self,
        listener: ListenerId,
        ip: IpMetadata,
        scoped: ScopedTuple,
        route: Option<SourceRoute>,
        syn: &wire::Segment<'_>,
        receive_capability_mss: Option<u16>,
        default_dscp: u8,
    ) -> Result<InputDisposition, EndpointError> {
        if self.control.len() >= self.config.max_control_packets {
            self.count_listen_drop(false);
            self.drop_segment(DropReason::TcpSynQueueOverflow, scoped, syn);
            return Ok(InputDisposition::Dropped);
        }
        let r = self.listeners[listener.slot].as_ref().unwrap();
        let (rcv_cap, rcv_locked, listener_user_mss, listener_hop_limit, listener_dscp, listener_mark, cookie_epoch) = (
            r.buffer_capacities.1,
            r.buffer_locks.1,
            r.user_mss,
            r.hop_limit,
            r.dscp,
            r.mark,
            r.cookie_epoch,
        );
        let Some((rcv_mssind, receive_mss)) = self.syn_cookie_receive_mss_encoded(
            ip.destination.is_ipv4(),
            ip.source,
            listener_user_mss,
            receive_capability_mss,
        ) else {
            self.count_listen_drop(false);
            self.drop_segment(DropReason::IpOutnoroutes, scoped, syn);
            return Ok(InputDisposition::Dropped);
        };
        let wndind = Self::syn_cookie_window_index(rcv_cap);
        let syn_window = SYN_COOKIE_WNDTAB[wndind as usize];

        let ts_ok = self.new_connection_timestamps() && syn.options.timestamps.is_some();
        let (ts_options, timestamps, window_scale, sack_permitted, ecn_ok) = if ts_ok {
            let peer_tsval = syn.options.timestamps.unwrap().0;
            let peer_ws = syn.options.window_scale;
            let snd_wscale = peer_ws.map_or(SYN_COOKIE_WSCALE_DISABLED, |s| s.min(14));
            let local_ws = peer_ws.map(|_| {
                let rcv_max = if rcv_locked || rcv_cap != self.config.connection.receive_capacity {
                    rcv_cap
                } else {
                    self.config.connection.receive_capacity_max.max(rcv_cap)
                };
                crate::connection::window_scale(rcv_max)
            });
            let rcv_wscale = local_ws.unwrap_or(0).min(14);
            let sack_ok = self.config.connection.sack && syn.options.sack_permitted;
            // Classic ECN only under SYN cookies: both Classic ECN (0b011) and AccECN (0b111)
            // client SYNs receive a Classic ECN SYN-ACK (ECE only; RFC 9768 §3.1 Table 2).
            let ecn_ok = self.config.connection.ecn
                && (syn.header.flags & (wire::ECE | wire::CWR) == (wire::ECE | wire::CWR));
            let options_bits = u32::from(snd_wscale & 0x0F)
                | if sack_ok { SYN_COOKIE_TS_SACK } else { 0 }
                | if ecn_ok { SYN_COOKIE_TS_ECN } else { 0 }
                | (u32::from(rcv_wscale & 0x0F) << SYN_COOKIE_TS_RCV_WSCALE_SHIFT);
            let tick = self
                .config
                .connection
                .timestamp_granularity
                .tick_in(self.now, self.config.connection.timebase);
            let base_tsval = (tick as u32).wrapping_add(self.timestamp_offset(scoped));
            let delta = base_tsval.wrapping_sub(options_bits) & SYN_COOKIE_TS_MASK;
            let cookie_tsval = base_tsval.wrapping_sub(delta);
            (
                Some(options_bits as u16),
                Some((cookie_tsval, peer_tsval)),
                local_ws,
                sack_ok,
                ecn_ok,
            )
        } else {
            (None, None, None, false, false)
        };
        let cookie = self.encode_syn_cookie(
            self.now,
            scoped,
            cookie_epoch,
            syn.header.sequence,
            syn.options.mss,
            wndind,
            rcv_mssind,
            ts_options,
        );

        let now_us = self.config.connection.timebase.us_from_ticks(self.now);
        if let Some(l) = self.listeners[listener.slot].as_mut() {
            l.record_cookie(now_us);
        }

        // Stateless SYN-ACK declines TFO early data (acknowledges SYN + 1 only, no TFO option).
        let header = Header {
            source_port: syn.header.destination_port,
            destination_port: syn.header.source_port,
            sequence: cookie,
            acknowledgment: syn.header.sequence.wrapping_add(1),
            flags: SYN | ACK | if ecn_ok { wire::ECE } else { 0 },
            ae: false,
            window: syn_window,
            urgent_pointer: 0,
        };
        let options = wire::Options {
            mss: Some(receive_mss),
            window_scale,
            timestamps,
            sack_permitted,
            ..wire::Options::default()
        };
        self.control.push_back(ControlPacket {
            ip: IpMetadata { source: ip.destination, destination: ip.source },
            header,
            ipv4_options: OutgoingIpv4Options { source_route: route, ..OutgoingIpv4Options::default() },
            options,
            hop_limit: listener_hop_limit.unwrap_or(self.config.hop_limit),
            dscp: listener_dscp.unwrap_or(default_dscp),
            mark: listener_mark,
            path_header: None,
            path_budget: None,
            zone: scoped.zone,
            listener: Some(listener),
        });
        Ok(InputDisposition::Processed)
    }

    pub fn input(&mut self, now: Instant, ip: IpMetadata, bytes: &[u8]) -> Result<InputDisposition, EndpointError> {
        self.input_with_traffic_class(now, ip, 0, bytes)
    }

    //= https://www.rfc-editor.org/rfc/rfc5961#section-4.2
    //= reason=Confirmed valid reset closes the old connection while its listener remains. A later peer SYN retransmission is routed to that listener and establishes a replacement, proven by the restart trace.
    //# The local TCP endpoint should then rely on SYN retransmission from the remote end to re-establish the connection.
    pub fn input_with_traffic_class(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        bytes: &[u8],
    ) -> Result<InputDisposition, EndpointError> {
        self.input_with_ipv4_options(now, ip, traffic_class, Ipv4Options::default(), bytes)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= reason=LISTEN ACK/SYN-ACK/FIN-ACK reset sequence is checked; bounded reset_for output.
    //# Any acknowledgment is bad if it arrives on a connection still in the LISTEN state. An
    //# acceptable reset segment should be formed for any arriving ACK-bearing segment. The RST
    //# should be formatted as follows: <SEQ=SEG.ACK><CTL=RST>
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //= reason=Drops no-SYN, no-ACK non-RST input before allocating a child.
    //# This should not be reached. Drop the segment and return.
    pub fn input_with_ipv4_options(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
    ) -> Result<InputDisposition, EndpointError> {
        self.input_with_metadata(now, ip, traffic_class, options, bytes, crate::RxPacketMetadata::default())
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn input_with_timestamps(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        timestamps: RxPacketTimestamps,
    ) -> Result<InputDisposition, EndpointError> {
        self.input_with_metadata(
            now, ip, traffic_class, options, bytes,
            crate::RxPacketMetadata { timestamps, ..Default::default() },
        )
    }

    pub fn collapse_device_frames(&mut self, goal: usize) -> usize {
        debug_assert!(self.ingress.is_none());
        #[cfg(debug_assertions)]
        assert!(self.ingress_bytes.is_none());
        let mut freed = 0;
        let mut next = self.occupied.first();
        while freed < goal
            && let Some(index) = next
        {
            next = self.occupied.next_of(index);
            if self.slots[index].is_none() { continue; }
            // A copy is made before what it's made of goes. With no other room there is the reserve's one chunk.
            self.want_rest(self.slots[index].as_ref().unwrap().connection.receive_charged_overhead_bound());
            let room = self.room(true);
            let taken = self.take_rest(true);
            let slot = self.slots[index].as_mut().unwrap();
            freed += slot.connection.collapse_device_frames(room) as usize;
            let (old, new) = slot.connection.settle_receive_charge().unwrap_or_default();
            self.settle_taken::<false>(taken, old, new);
        }
        freed
    }

    // Drops every frame the connections received and still hold, for a
    // holder about to go that checks its backend got its frames back.
    #[cfg(debug_assertions)]
    pub fn release_receive_frames(&mut self) {
        for slot in self.slots.iter_mut().flatten() {
            slot.connection.release_receive_frames();
        }
    }

    // After collapse, out-of-order device frames it could not copy are
    // reneged until `goal` are gone, as Linux's tcp_prune_queue prunes the
    // out-of-order queue once collapsing has not brought memory back: each
    // goes as a TcpOfoQueuePrune drop, and the connection is refreshed so
    // its next ACK reports only what it still holds.
    #[cold]
    pub fn prune_device_frames(&mut self, goal: usize) -> usize {
        debug_assert!(self.ingress.is_none());
        let mut freed = 0;
        let mut next = self.occupied.first();
        while freed < goal
            && let Some(index) = next
        {
            next = self.occupied.next_of(index);
            let Some(slot) = self.slots[index].as_mut() else { continue };
            let released = slot.connection.prune_device_frames(goal - freed);
            if released == 0 {
                continue;
            }
            freed += released;
            slot.connection.has_receive_events = false;
            let events = core::mem::take(&mut slot.connection.cold.receive_events);
            let (tuple, charge) = (slot.connection.scoped_tuple(), slot.connection.settle_receive_charge());
            self.receive_memory_events(events, tuple);
            if let Some((old, new)) = charge {
                self.recharge(old, new);
            }
            self.refresh(index);
        }
        freed
    }

    pub fn input_frame(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        frame: RxFrame,
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        // SAFETY: `bytes` serves this input alone, ending before `end_ingress`.
        let bytes = unsafe { self.lend_ingress(frame) };
        let result = self.input_scoped(now, ip, None, traffic_class, options, bytes, metadata);
        drop(self.end_ingress());
        result
    }

    #[inline]
    pub(crate) unsafe fn lend_ingress<'a>(&mut self, frame: RxFrame) -> &'a [u8] {
        debug_assert!(self.ingress.is_none());
        // SAFETY: `frame` remains alive in `self.ingress` or the receive queue until `end_ingress`.
        let bytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
        #[cfg(debug_assertions)]
        {
            let start = frame.as_ptr() as usize;
            self.ingress_bytes = Some(start..start + frame.len());
        }
        self.ingress = Some(frame);
        bytes
    }

    #[inline]
    pub(crate) fn end_ingress(&mut self) -> Option<RxFrame> {
        #[cfg(debug_assertions)]
        {
            self.ingress_bytes = None;
        }
        self.ingress.take()
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn input_predicted_backed(
        &mut self,
        now: Instant,
        index: usize,
        arrival_link: Option<&ntcp_path::LinkId>,
        traffic_class: u8,
        bytes: &[u8],
        metadata: &crate::RxPacketMetadata,
        frame: Option<&mut Option<RxFrame>>,
    ) -> Result<InputDisposition, EndpointError> {
        let backing = frame.and_then(|slot| {
            slot.as_mut().is_some_and(|f| f.retain_slice(bytes)).then_some(slot)
        });
        #[cfg(debug_assertions)]
        {
            let at = bytes.as_ptr() as usize;
            self.ingress_bytes = backing.is_some().then_some(at..at + bytes.len());
        }
        let result = self.input_predicted(now, index, traffic_class, bytes, metadata, backing, arrival_link);
        #[cfg(debug_assertions)]
        {
            self.ingress_bytes = None;
        }
        result
    }

    fn input_scoped_backed(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        bytes: &[u8],
        frame: Option<&mut Option<RxFrame>>,
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        if let Some(slot) = frame
            && let Some(mut owned) = slot.take()
        {
            if owned.retain_slice(bytes) {
                // SAFETY: `lent` serves this input alone and ends before `end_ingress`.
                let lent = unsafe { self.lend_ingress(owned) };
                let result =
                    self.input_scoped(now, ip, None, traffic_class, Ipv4Options::default(), lent, metadata);
                *slot = self.end_ingress();
                return result;
            }
            *slot = Some(owned);
        }
        self.input_scoped(now, ip, None, traffic_class, Ipv4Options::default(), bytes, metadata)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn input_ipv4_tcp_with_hash(
        &mut self,
        now: Instant,
        source: core::net::Ipv4Addr,
        destination: core::net::Ipv4Addr,
        traffic_class: u8,
        rss_hash: u32,
        bytes: &[u8],
        frame: Option<&mut Option<RxFrame>>,
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        if bytes.len() >= 20 && bytes.len() <= u16::MAX as usize && bytes[13] & SYN == 0 {
            let wire_ports = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if let Some(index) =
                self.tuples.predicted_ipv4_with_hash(destination, source, wire_ports, rss_hash)
                && !self.predicted_needs_cookie_supersede_check(index)
            {
                return self.input_predicted_backed(now, index, None, traffic_class, bytes, &metadata, frame);
            }
        }
        let ip = IpMetadata { source: IpAddr::V4(source), destination: IpAddr::V4(destination) };
        self.input_scoped_backed(now, ip, traffic_class, bytes, frame, metadata)
    }

    #[inline(always)]
    fn same_batch_flow(seg: &BatchSegment<'_>, ip: IpMetadata, ports: [u8; 4]) -> bool {
        seg.ip == ip
            && seg.tcp.len() >= 20
            && seg.tcp[..4] == ports
            && (seg.tcp[12] & 0x0f) == 0
            && seg.metadata.timestamps == Default::default()
            && seg.metadata.tcp_segment_size.is_none()
            && seg.traffic_class & 3 != 3
    }

    pub fn input_batch(
        &mut self,
        now: Instant,
        segments: &mut [BatchSegment<'_>],
    ) -> Result<BatchInputSummary, EndpointError> {
        self.input_batch_inner(now, None, segments, |ep, now, predicted, seg| {
            ep.input_batch_segment(now, predicted, seg)
        })
    }

    pub(crate) fn input_batch_inner<E>(
        &mut self,
        now: Instant,
        arrival_link: Option<ntcp_path::LinkId>,
        segments: &mut [BatchSegment<'_>],
        mut fallback: impl FnMut(&mut Self, Instant, Option<usize>, &mut BatchSegment<'_>) -> Result<InputDisposition, E>,
    ) -> Result<BatchInputSummary, E>
    where
        E: From<EndpointError>,
    {
        let mut summary = BatchInputSummary::default();
        let len = segments.len();
        let mut i = 0usize;
        while i < len {
            let predicted = {
                let seg = &segments[i];
                if seg.tcp.len() >= 20 && seg.tcp.len() <= u16::MAX as usize && seg.tcp[13] & SYN == 0 {
                    match (seg.ip.source, seg.ip.destination) {
                        (IpAddr::V4(src), IpAddr::V4(dst)) => {
                            let wp = u32::from_be_bytes([seg.tcp[0], seg.tcp[1], seg.tcp[2], seg.tcp[3]]);
                            self.tuples.predicted_ipv4_with_hash(dst, src, wp, seg.rss_hash)
                        }
                        (IpAddr::V6(_), IpAddr::V6(_)) => self.predicted_plain_input(seg.ip, None, seg.tcp),
                        _ => None,
                    }
                } else {
                    None
                }
            };

            let same_flow_next = i + 1 < len && {
                let (a, b) = (&segments[i], &segments[i + 1]);
                a.ip == b.ip
                    && a.tcp.len() >= 20
                    && b.tcp.len() >= 20
                    && a.tcp[..4] == b.tcp[..4]
                    && a.metadata.timestamps == Default::default()
                    && b.metadata.timestamps == Default::default()
                    && a.metadata.tcp_segment_size.is_none()
                    && b.metadata.tcp_segment_size.is_none()
            };

            let address_allowed = match &self.address_policy {
                AddressPolicy::Callback(check) => check(AddressValidation::Incoming {
                    source: segments[i].ip.source,
                    destination: segments[i].ip.destination,
                }),
                _ => true,
            };

            if let Some(index) = predicted
                && same_flow_next
                && address_allowed
                && !self.slot_output_reserved(index)
            {
                if !self.fast_path_ensure_cold_input(index) {
                    self.drop_sync_pending_input(now, segments[i].ip, segments[i].tcp)?;
                    let _ = segments[i].backing.take();
                    summary.dropped += 1;
                    i += 1;
                    continue;
                }
                let conn = &self.slots[index].as_ref().unwrap().connection;
                if !conn.reset_pending() {
                    let pseudo = conn.pseudo_header();
                    let mut parsed0 = Err(wire::WireError::Truncated);
                    pseudo.parse_into(segments[i].tcp, segments[i].metadata.tcp_checksum_verified, &mut parsed0);
                    if let Ok(seg0) = parsed0 {
                        let rcv_nxt = conn.batch_rcv_nxt();
                        let (snd_una, snd_nxt, max_snd_wnd) = conn.batch_snd_edges();
                        let ip0 = segments[i].ip;
                        let ports0 = [segments[i].tcp[0], segments[i].tcp[1], segments[i].tcp[2], segments[i].tcp[3]];

                        // Case A: consecutive pure-ACK compression.
                        let ack0 = Seq(seg0.header.acknowledgment);
                        if seg0.payload.is_empty()
                            && seg0.header.flags == wire::ACK
                            && !seg0.header.ae
                            && (segments[i].tcp[12] & 0x0f) == 0
                            && seg0.options.accecn.is_none()
                            && !seg0.carries_sack()
                            && segments[i].traffic_class & 3 != 3
                            && seg0.header.window != 0
                            && conn.batch_pure_ack_eligible()
                            && Seq(seg0.header.sequence) == rcv_nxt
                            && ack0.after(snd_una)
                            && snd_nxt.at_or_after(ack0)
                            && let Some(ts0) = conn.batch_timestamps_ok(&seg0.options)
                        {
                            let mut prev_ack = ack0;
                            let mut prev_ts = ts0.map(|(ts, _)| ts);
                            let mut run_end = i + 1;
                            while run_end < len {
                                let sr = &segments[run_end];
                                if !Self::same_batch_flow(sr, ip0, ports0) {
                                    break;
                                }
                                let mut parsed_j = Err(wire::WireError::Truncated);
                                pseudo.parse_into(sr.tcp, sr.metadata.tcp_checksum_verified, &mut parsed_j);
                                let Ok(seg_j) = parsed_j else { break };
                                let ack_j = Seq(seg_j.header.acknowledgment);
                                if !seg_j.payload.is_empty()
                                    || seg_j.header.flags != wire::ACK
                                    || seg_j.header.ae
                                    || seg_j.options.accecn.is_some()
                                    || seg_j.carries_sack()
                                    || Seq(seg_j.header.sequence) != rcv_nxt
                                    || seg_j.header.window != seg0.header.window
                                    || !ack_j.after(prev_ack)
                                    || !snd_nxt.at_or_after(ack_j)
                                {
                                    break;
                                }
                                if let Some(prev_t) = prev_ts {
                                    let Some((ts_j, _)) = seg_j.options.timestamps else { break };
                                    if !Seq(ts_j).at_or_after(Seq(prev_t)) {
                                        break;
                                    }
                                    prev_ts = Some(ts_j);
                                }
                                prev_ack = ack_j;
                                run_end += 1;
                            }
                            if run_end - i >= 2 {
                                let may_sample = conn.batch_pure_ack_may_sample_rtt();
                                if may_sample {
                                    let d0 = fallback(self, now, Some(index), &mut segments[i])?;
                                    summary.processed += usize::from(d0 == InputDisposition::Processed);
                                    summary.dropped += usize::from(d0 == InputDisposition::Dropped);
                                }
                                let compressed = (run_end - i - usize::from(may_sample)).saturating_sub(1);
                                let d = fallback(self, now, Some(index), &mut segments[run_end - 1])?;
                                summary.acks_compressed += compressed;
                                summary.processed += compressed + usize::from(d == InputDisposition::Processed);
                                summary.dropped += usize::from(d == InputDisposition::Dropped);
                                i = run_end;
                                continue;
                            }
                        }

                        // Case B: per-flow software TCP GRO data coalescing.
                        let max_segs = conn.batch_gro_max_segments();
                        let max_run_bytes = conn.batch_receive_window().min(65_535) as usize;
                        let max_ack_back = u64::from(max_snd_wnd).min(conn.acknowledged()) as u32;
                        let ack_min = snd_una.wrapping_add(0u32.wrapping_sub(max_ack_back));
                        if max_segs >= 2
                            && !seg0.payload.is_empty()
                            && seg0.payload.len() <= u16::MAX as usize
                            && seg0.payload.len() <= max_run_bytes
                            && seg0.header.flags == wire::ACK
                            && !seg0.header.ae
                            && (segments[i].tcp[12] & 0x0f) == 0
                            && seg0.options.accecn.is_none()
                            && segments[i].traffic_class & 3 != 3
                            && !seg0.carries_sack()
                            && seg0.options.mss.is_none()
                            && seg0.options.window_scale.is_none()
                            && !seg0.options.sack_permitted
                            && seg0.options.fast_open.is_none()
                            && Seq(seg0.header.sequence) == rcv_nxt
                            && snd_nxt.at_or_after(ack0)
                            && ack0.at_or_after(ack_min)
                            && let Some(ts0) = conn.batch_timestamps_ok(&seg0.options)
                        {
                            let seg_size = seg0.payload.len();
                            let mut payloads: [&[u8]; 32] = [&[]; 32];
                            payloads[0] = seg0.payload;
                            let mut run_segs = 1usize;
                            let mut total_bytes = seg_size;
                            let mut expected_seq = rcv_nxt.wrapping_add(seg_size as u32);
                            let mut prev_ts = ts0.map(|(ts, _)| ts);
                            let echo0 = ts0.map(|(_, echo)| echo);
                            let mut last_push = false;
                            let max_end = (i + max_segs).min(len);
                            let mut j = i + 1;
                            while j < max_end {
                                let sr = &segments[j];
                                if !Self::same_batch_flow(sr, ip0, ports0) {
                                    break;
                                }
                                let mut parsed_j = Err(wire::WireError::Truncated);
                                pseudo.parse_into(sr.tcp, sr.metadata.tcp_checksum_verified, &mut parsed_j);
                                let Ok(seg_j) = parsed_j else { break };
                                let p_len = seg_j.payload.len();
                                if p_len == 0
                                    || p_len > seg_size
                                    || total_bytes + p_len > max_run_bytes
                                    || seg_j.header.flags & !(wire::ACK | wire::PSH) != 0
                                    || seg_j.header.flags & wire::ACK == 0
                                    || seg_j.header.ae
                                    || seg_j.options.accecn.is_some()
                                    || seg_j.carries_sack()
                                    || seg_j.options.mss.is_some()
                                    || seg_j.options.window_scale.is_some()
                                    || seg_j.options.sack_permitted
                                    || seg_j.options.fast_open.is_some()
                                    || Seq(seg_j.header.sequence) != expected_seq
                                    || seg_j.header.acknowledgment != seg0.header.acknowledgment
                                    || seg_j.header.window != seg0.header.window
                                {
                                    break;
                                }
                                if let Some(prev_t) = prev_ts {
                                    let Some((ts_j, echo_j)) = seg_j.options.timestamps else { break };
                                    if !Seq(ts_j).at_or_after(Seq(prev_t)) || Some(echo_j) != echo0 {
                                        break;
                                    }
                                    prev_ts = Some(ts_j);
                                }
                                payloads[run_segs] = seg_j.payload;
                                run_segs += 1;
                                total_bytes += p_len;
                                expected_seq = expected_seq.wrapping_add(p_len as u32);
                                last_push = seg_j.header.flags & wire::PSH != 0;
                                j += 1;
                                if last_push || p_len < seg_size {
                                    break;
                                }
                            }
                            if run_segs >= 2 {
                                let ts_first_last = ts0.zip(prev_ts).map(|((first, _), last)| (first, last));
                                let tc = segments[i + run_segs - 1].traffic_class;
                                if self.input_gro_run(
                                    now, index, arrival_link.as_ref(), tc, &seg0, seg_size, &payloads[..run_segs],
                                    total_bytes, ts_first_last, last_push, &mut segments[i..i + run_segs],
                                )? {
                                    summary.processed += run_segs;
                                    summary.gro_coalesced += run_segs - 1;
                                    i += run_segs;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            let disp = fallback(self, now, predicted, &mut segments[i])?;
            summary.processed += usize::from(disp == InputDisposition::Processed);
            summary.dropped += usize::from(disp == InputDisposition::Dropped);
            i += 1;
        }
        Ok(summary)
    }

    #[inline]
    fn take_gro_run(&mut self, total_frame_charge: u64) -> Option<Taken> {
        let bytes = usize::try_from(total_frame_charge).ok()?;
        let table = self.arena_table_reserve();
        Self::take_low_in(&mut self.budget, &self.config, table, bytes).then_some(Taken(bytes))
    }

    #[allow(clippy::too_many_arguments)]
    fn input_gro_run(
        &mut self,
        now: Instant,
        index: usize,
        arrival_link: Option<&ntcp_path::LinkId>,
        traffic_class: u8,
        first_segment: &wire::Segment<'_>,
        seg_size: usize,
        payloads: &[&[u8]],
        total_bytes: usize,
        ts_first_last: Option<(u32, u32)>,
        last_push: bool,
        run_segments: &mut [BatchSegment<'_>],
    ) -> Result<bool, EndpointError> {
        let run_segs = payloads.len();
        let all_backed = run_segments.iter().all(|s| s.backing.is_some());
        if !all_backed && !run_segments.iter().all(|s| s.backing.is_none()) {
            return Ok(false);
        }
        if !self.fast_path_ensure_cold_input(index) {
            return Ok(false);
        }
        self.with_owner_turn_cold(self.id(index), |endpoint, finish| {
            endpoint.clock(now)?;
            if endpoint.budget.under_pressure() {
                return Ok(false);
            }
            let insert_overhead = endpoint.slots[index]
                .as_ref()
                .unwrap()
                .connection
                .receive_inorder_insert_overhead(if all_backed { run_segs } else { 1 })
                as u64;
            let total_frame_charge: u64 = if all_backed {
                run_segments
                    .iter()
                    .fold(0u64, |s, seg| s.saturating_add(seg.backing.as_ref().unwrap().truesize() as u64))
                    .saturating_add((run_segs as u64) * (crate::rx_queue::RX_ENTRY_TRUESIZE as u64))
            } else {
                (total_bytes as u64) + (crate::rx_queue::RX_ENTRY_TRUESIZE as u64)
            }
            .saturating_add(insert_overhead);
            let Some(taken) = endpoint.take_gro_run(total_frame_charge) else {
                return Ok(false);
            };
            let slot = endpoint.slots[index].as_mut().unwrap();
            slot.connection.receive_room = usize::MAX;
            slot.connection.receive_memory_low = true;
            slot.connection.hold_establishment = false;
            slot.connection.memory_pressure = false;

            let mut scratch: [Option<RxFrame>; 32] = core::array::from_fn(|_| None);
            let backed = all_backed.then(|| {
                for (dst, src) in scratch[..run_segs].iter_mut().zip(run_segments.iter_mut()) {
                    *dst = src.backing.take();
                }
                &mut scratch[..run_segs]
            });
            debug_assert!(
                !endpoint
                    .hot_fast_path
                    .get(index)
                    .is_some_and(crate::HotFastPathConn::fast_ok)
                    && !endpoint
                        .fast_path_cold_meta
                        .get(index)
                        .is_some_and(|m| m.sync_pending),
                "cold GRO input entered Connection::input_gro_run_in while slot {index} remained fast-armed or sync_pending"
            );
            let committed = slot.connection.input_gro_run_in(
                &mut endpoint.tx_pool, now, first_segment, seg_size, payloads, total_bytes,
                ts_first_last, last_push, backed,
            );
            if !matches!(committed, Ok(true)) {
                endpoint.settle_taken::<false>(taken, 0, 0);
            }
            if !committed? {
                if all_backed {
                    for (dst, src) in run_segments.iter_mut().zip(scratch[..run_segs].iter_mut()) {
                        dst.backing = src.take();
                    }
                }
                return Ok(false);
            }
            let slot = endpoint.slots[index].as_mut().unwrap();
            if slot.connection.accepted_metadata {
                slot.received_traffic_class = Some(traffic_class);
                if let Some(link) = arrival_link {
                    slot.received_link = Some(*link);
                }
                if slot.received_ipv4_options.as_ref().is_none_or(|o| !o.is_empty()) {
                    Self::save_ipv4_options(slot, Ipv4Options::default(), None);
                }
            }
            let (old, new) = slot.connection.settle_receive_charge().unwrap_or_default();
            endpoint.settle_taken::<false>(taken, old, new);
            endpoint.maybe_shrink_and_settle_tx_pool();
            endpoint.refresh_in_turn(index, finish);
            Ok(true)
        })
    }

    fn input_batch_segment(
        &mut self,
        now: Instant,
        predicted: Option<usize>,
        seg: &mut BatchSegment<'_>,
    ) -> Result<InputDisposition, EndpointError> {
        if let Some(index) = predicted
            && !self.predicted_needs_cookie_supersede_check(index)
        {
            return self.input_predicted_backed(
                now, index, None, seg.traffic_class, seg.tcp, &seg.metadata, Some(&mut seg.backing),
            );
        }
        if let (IpAddr::V4(src), IpAddr::V4(dst)) = (seg.ip.source, seg.ip.destination) {
            return self.input_ipv4_tcp_with_hash(
                now, src, dst, seg.traffic_class, seg.rss_hash, seg.tcp, Some(&mut seg.backing), seg.metadata,
            );
        }
        self.input_scoped_backed(now, seg.ip, seg.traffic_class, seg.tcp, Some(&mut seg.backing), seg.metadata)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn input_with_metadata(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        self.input_scoped(now, ip, None, traffic_class, options, bytes, metadata)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn input_scoped(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        zone: Option<ntcp_path::LinkId>,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        if zone.is_none()
            && let Some(index) = self.predicted_plain_input(ip, Some(&options), bytes)
        {
            return self.input_predicted(now, index, traffic_class, bytes, &metadata, None, None);
        }
        let Some((route, segment)) = self.ingress_admission(ip, zone, options, bytes, metadata)? else {
            return Ok(InputDisposition::Dropped);
        };
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
        //# A passive OPEN call with a specified "local IP address" parameter
        //# will await an incoming connection request to that address.  If the
        //# parameter is unspecified, a passive OPEN will await an incoming
        //# connection request to any local IP address and then bind the local IP
        //# address of the connection to the particular address that is used.
        let tuple = ScopedTuple {
            tuple: Tuple {
                local: SocketAddr::new(ip.destination, segment.header.destination_port),
                remote: SocketAddr::new(ip.source, segment.header.source_port),
            },
            zone,
        };
        let target = self.unmap_listener_closed_for_syn(self.lookup(tuple), tuple, &segment);
        self.input_admitted(
            now,
            ip,
            tuple,
            zone,
            target,
            traffic_class,
            options,
            route,
            &segment,
            metadata,
            None,
            self.config.dscp,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn input_connection<const PREDICTED: bool>(
        &mut self,
        now: Instant,
        index: usize,
        arrival_link: Option<&ntcp_path::LinkId>,
        traffic_class: u8,
        received_options: Option<(&Ipv4Options, Option<&SourceRoute>)>,
        segment: &wire::Segment<'_>,
        metadata: Option<&crate::RxPacketMetadata>,
        backing: Option<&mut Option<RxFrame>>,
    ) -> Result<InputDisposition, EndpointError> {
        if !self.fast_path_ensure_cold_input(index) {
            return self.drop_sync_pending_segment(now, index, segment);
        }
        self.with_owner_turn_cold(
            self.id(index),
            #[inline(always)]
            |endpoint, finish| {
                endpoint.input_connection_turn::<PREDICTED>(
                    now,
                    index,
                    arrival_link,
                    traffic_class,
                    received_options,
                    segment,
                    metadata,
                    backing,
                    finish,
                )
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn input_connection_turn<const PREDICTED: bool>(
        &mut self,
        now: Instant,
        index: usize,
        arrival_link: Option<&ntcp_path::LinkId>,
        traffic_class: u8,
        received_options: Option<(&Ipv4Options, Option<&SourceRoute>)>,
        segment: &wire::Segment<'_>,
        metadata: Option<&crate::RxPacketMetadata>,
        backing: Option<&mut Option<RxFrame>>,
        finish: bool,
    ) -> Result<InputDisposition, EndpointError> {
        debug_assert!(!PREDICTED || (segment.header.flags & SYN == 0 && received_options.is_none()));
        debug_assert!(
            !self
                .hot_fast_path
                .get(index)
                .is_some_and(crate::HotFastPathConn::fast_ok)
                && !self
                    .fast_path_cold_meta
                    .get(index)
                    .is_some_and(|m| m.sync_pending),
            "cold input entered Endpoint::input_connection_turn while slot {index} remained fast-armed or sync_pending"
        );
        let reserved = self.slot_output_reserved(index);
        debug_assert_eq!(reserved, self.is_output_reserved(self.id(index)));
        if reserved {
            return Err(EndpointError::OutputReserved);
        }
        self.clock(now)?;
        let slot = self.slots[index].as_ref().unwrap();
        if slot.connection.reset_pending() {
            self.drop_segment(DropReason::TcpClose, slot.connection.scoped_tuple(), segment);
            return Ok(InputDisposition::Dropped);
        }
        //= https://www.rfc-editor.org/rfc/rfc6191#section-2
        //= reason=Only a SYN without ACK or RST to a TIME-WAIT connection reaches reopen_time_wait, whose reuse_syn freshness uses both the incoming sequence number and its Timestamps option when present. Reuse enabled versus disabled leaves results, state, resources, deadlines and emitted bytes identical in CLOSED, LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2, CLOSE-WAIT, LAST-ACK and CLOSING across flag, checksum, timestamp and sequence variants.
        //# The following paragraphs summarize the processing of SYN segments
        //# received for connections in the TIME-WAIT state. The processing of SYN
        //# segments received for connections in all other states is unchanged. Both
        //# the ISN (Initial Sequence Number) and the Timestamps option (if present)
        //# of the incoming SYN segment are included in the heuristics performed for
        //# allowing a high connection-establishment rate.
        if !PREDICTED
            && self.config.reuse_time_wait
            && slot.connection.state() == State::TimeWait
            && segment.header.flags & (SYN | ACK | RST) == SYN
            && let Some(disposition) = self.reopen_time_wait(
                Target::Connection(index),
                slot.connection.scoped_tuple(),
                arrival_link.copied(),
                traffic_class,
                received_options.map_or_else(Ipv4Options::default, |(options, _)| *options),
                segment,
                metadata.map_or_else(Default::default, |m| m.timestamps),
            )?
        {
            return Ok(disposition);
        }
        let slot = self.slots[index].as_ref().unwrap();
        let authority = slot.receive_authority.filter(|_| {
            !PREDICTED && slot.connection.state() == State::SynSent && segment.header.flags & (SYN | ACK | RST) == SYN
        });
        let hold = slot
            .listener
            .filter(|_| !slot.accepted_ready)
            .is_some_and(|parent| self.listener(parent).is_ok_and(Listener::accept_queue_full));
        let tuple = slot.connection.scoped_tuple();
        let authorization = authority.map(|id| self.crossing_syn_authorization(id, tuple, segment));
        let pressure = self.budget.under_pressure();
        let mut taken = Taken::default();
        if !segment.payload.is_empty() {
            let table = self.arena_table_reserve();
            let slot = self.slots[index].as_ref().unwrap();
            let frame = match &backing {
                Some(frame) => frame.as_ref(),
                None => self.ingress.as_ref(),
            };
            let frame_size = frame.map_or(segment.payload.len(), RxFrame::truesize);
            let frame_charge = frame_size as u64
                + crate::rx_queue::RX_ENTRY_TRUESIZE as u64
                + slot.connection.receive_charged_overhead_bound() as u64;
            let request = usize::try_from(frame_charge);
            let (room, low) = if !pressure
                && let Ok(bytes) = request
                && Self::take_low_in(&mut self.budget, &self.config, table, bytes)
            {
                taken = Taken(bytes);
                (usize::MAX, true)
            } else {
                self.want_rest(request.unwrap_or(usize::MAX));
                let slot = self.slots[index].as_ref().unwrap();
                let (mut room, low) = Self::receive_budget_slow(
                    &self.budget, &self.config, self.fixed_bytes, &slot.connection, pressure, frame_size, table,
                );
                let refused = !Connection::receive_frame_fits(room, frame_size);
                // The connection keeps to `room`, but for the first segment, which has its reserve.
                let limit = self.room(true);
                taken = self.take_rest(true);
                let connection = &mut self.slots[index].as_mut().unwrap().connection;
                connection.receive_first_fits = !refused || connection.first_segment_fits(limit, segment.payload.len());
                connection.cold.collapse_room = limit;
                // Without a number as much is taken as above.
                if (limit as u64) < frame_charge { room = room.min(limit.saturating_add(connection.receive_forward())); }
                (room, low)
            };
            let connection = &mut self.slots[index].as_mut().unwrap().connection;
            connection.receive_room = room;
            connection.receive_memory_low = low;
        }
        let slot = self.slots[index].as_mut().unwrap();
        let backing = backing.unwrap_or(&mut self.ingress);
        slot.connection.hold_establishment = hold;
        slot.connection.memory_pressure = pressure;
        let backing = (!segment.payload.is_empty() && backing.is_some()).then_some(backing);
        let admitted = if let Some(metadata) = metadata {
            if authorization.is_none()
                && !slot.connection.has_rx_timestamps
                && metadata.timestamps.software.is_none()
                && metadata.timestamps.hardware.is_none()
            {
                slot.connection
                    .input_backed_gro_in(
                        &mut self.tx_pool, now, traffic_class, segment, metadata.tcp_segment_size, backing,
                    )
                    .map(|()| false)
            } else {
                let tx_pool = &mut self.tx_pool;
                slot.connection.with_input_lend(backing, |c| {
                    c.input_validated_in(tx_pool, now, traffic_class, segment, metadata, authorization)
                })
            }
        } else {
            debug_assert!(authorization.is_none());
            slot.connection
                .input_backed_no_metadata_in(&mut self.tx_pool, now, traffic_class, segment, backing)
                .map(|()| false)
        };
        let dropped = slot.connection.dropped.take();
        let admitted = match admitted {
            Ok(admitted) => admitted,
            Err(error) => {
                if slot.connection.has_receive_events {
                    slot.connection.has_receive_events = false;
                    let _ = core::mem::take(&mut slot.connection.cold.receive_events);
                }
                self.settle_taken::<false>(taken, 0, 0);
                return Err(error.into());
            }
        };
        debug_assert!(!PREDICTED || !admitted);
        if !PREDICTED && admitted {
            slot.fast_open_owner = authority;
        }
        let mut held = false;
        let has_events;
        let charge = match dropped {
            None => {
                if slot.connection.accepted_metadata {
                    slot.received_traffic_class = Some(traffic_class);
                    if let Some(link) = arrival_link {
                        slot.received_link = Some(*link);
                    }
                    if let Some((options, route)) = received_options {
                        Self::save_ipv4_options(slot, *options, route.copied());
                    } else if slot.received_ipv4_options.as_ref().is_none_or(|o| !o.is_empty()) {
                        Self::save_ipv4_options(slot, Ipv4Options::default(), None);
                    }
                }
                slot.connection.hold_establishment = false;
                has_events = slot.connection.has_receive_events;
                slot.connection.settle_receive_charge()
            }
            Some(reason) => {
                if slot.connection.accepted_metadata && reason != DropReason::ProtoMem {
                    slot.received_traffic_class = Some(traffic_class);
                    if let Some(link) = arrival_link {
                        slot.received_link = Some(*link);
                    }
                    if let Some((options, route)) = received_options {
                        Self::save_ipv4_options(slot, *options, route.copied());
                    } else if slot.received_ipv4_options.as_ref().is_none_or(|o| !o.is_empty()) {
                        Self::save_ipv4_options(slot, Ipv4Options::default(), None);
                    }
                }
                slot.connection.hold_establishment = false;
                has_events = slot.connection.has_receive_events;
                let charge = slot.connection.settle_receive_charge();
                held = self.record_dropped_segment_slow(index, reason, segment);
                charge
            }
        };
        if has_events {
            self.drain_receive_memory_events_slow(index);
        } else {
            debug_assert_eq!(
                self.slots[index].as_ref().unwrap().connection.cold.receive_events,
                Default::default()
            );
        }
        let (old, new) = charge.unwrap_or_default();
        self.settle_taken::<false>(taken, old, new);
        self.maybe_shrink_and_settle_tx_pool();
        self.refresh_in_turn(index, finish);
        Ok(if held { InputDisposition::Dropped } else { InputDisposition::Processed })
    }

    #[cold]
    #[inline(never)]
    fn record_dropped_segment_slow(
        &mut self,
        index: usize,
        reason: DropReason,
        segment: &wire::Segment<'_>,
    ) -> bool {
        let tuple = self.slots[index].as_ref().unwrap().connection.scoped_tuple();
        let held = reason == DropReason::TcpListenOverflow;
        if held {
            self.count_listen_drop(true);
        }
        self.drop_segment(reason, tuple, segment);
        held
    }

    #[cold]
    #[inline(never)]
    fn drain_receive_memory_events_slow(&mut self, index: usize) {
        let slot = self.slots[index].as_mut().unwrap();
        slot.connection.has_receive_events = false;
        let counters = &mut slot.connection.cold.receive_events;
        debug_assert!(counters.prune_called != 0 || *counters == Default::default());
        if counters.prune_called != 0 {
            let events = core::mem::take(counters);
            let tuple = slot.connection.scoped_tuple();
            self.receive_memory_events(events, tuple);
        }
    }

    pub(crate) fn unmap_listener_closed_for_syn(
        &mut self,
        target: Option<Target>,
        tuple: ScopedTuple,
        segment: &wire::Segment<'_>,
    ) -> Option<Target> {
        if let Some(Target::Connection(index)) = target
            && segment.header.flags & (SYN | ACK | RST) == SYN
            && self.slots[index]
                .as_ref()
                .is_some_and(|s| s.listener_closed && s.connection.reset_pending())
            && self.match_listener(tuple.tuple.local, tuple.zone).is_some()
        {
            let old_tuple = {
                let slot = self.slots[index].as_mut().unwrap();
                slot.mapped = false;
                slot.connection.scoped_tuple()
            };
            let hash = self.hash(old_tuple);
            self.tuples.remove(hash, old_tuple, index);
            return None;
        }
        target
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn input_admitted(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        tuple: ScopedTuple,
        arrival_link: Option<ntcp_path::LinkId>,
        target: Option<Target>,
        traffic_class: u8,
        options: Ipv4Options,
        route: Option<SourceRoute>,
        segment: &wire::Segment<'_>,
        metadata: crate::RxPacketMetadata,
        receive_capability_mss: Option<u16>,
        default_dscp: u8,
    ) -> Result<InputDisposition, EndpointError> {
        let timestamps = metadata.timestamps;
        let zone = tuple.zone;
        let check_consumed = self.factory_transaction.is_none();
        if let Some(Target::Connection(index)) = target {
            if let Some((listener, verified)) =
                self.syn_rcvd_cookie_supersede(now, index, tuple, segment, check_consumed)
            {
                self.clock(now)?;
                return self.open_cookie_child(
                    listener,
                    Some(index),
                    tuple,
                    arrival_link,
                    verified,
                    traffic_class,
                    options,
                    route,
                    segment,
                    metadata,
                );
            }
            return self.input_connection::<false>(
                now,
                index,
                arrival_link.as_ref(),
                traffic_class,
                Some((&options, route.as_ref())),
                segment,
                Some(&metadata),
                None,
            );
        }
        self.clock(now)?;
        if let Some(Target::TimeWait(index)) = target {
            //= https://www.rfc-editor.org/rfc/rfc6191#section-2
            //= reason=Only a SYN without ACK or RST to a TIME-WAIT connection reaches reopen_time_wait, whose reuse_syn freshness uses both the incoming sequence number and its Timestamps option when present. Reuse enabled versus disabled leaves results, state, resources, deadlines and emitted bytes identical in CLOSED, LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2, CLOSE-WAIT, LAST-ACK and CLOSING across flag, checksum, timestamp and sequence variants.
            //# The following paragraphs summarize the processing of SYN segments
            //# received for connections in the TIME-WAIT state. The processing of SYN
            //# segments received for connections in all other states is unchanged. Both
            //# the ISN (Initial Sequence Number) and the Timestamps option (if present)
            //# of the incoming SYN segment are included in the heuristics performed for
            //# allowing a high connection-establishment rate.
            if self.config.reuse_time_wait
                && segment.header.flags & (SYN | ACK | RST) == SYN
                && let Some(disposition) = self.reopen_time_wait(
                    Target::TimeWait(index), tuple, arrival_link, traffic_class, options, segment, timestamps,
                )?
            {
                return Ok(disposition);
            }
            let record = self.time_wait.record_mut(index);
            let deadline = record.deadline;
            match record.input(now, segment, &self.config.connection) {
                crate::time_wait::Input::Reset => self.remove_time_wait(index),
                input => {
                    let restarted = self.time_wait.record(index).deadline != deadline;
                    self.wheel.forward(now);
                    self.time_wait.update(index, restarted, &mut self.wheel);
                    if let crate::time_wait::Input::Unanswered(reason) = input {
                        if reason == DropReason::TcpRfc7323TwPaws {
                            self.loss_counters.acks_skipped_paws += 1;
                        } else {
                            self.loss_counters.acks_skipped_seq += 1;
                        }
                    }
                    if let crate::time_wait::Input::Dropped(reason)
                    | crate::time_wait::Input::Unanswered(reason) = input
                    {
                        self.drop_segment(reason, tuple, segment);
                    }
                }
            }
            return Ok(InputDisposition::Processed);
        }
        if let Some(listener) = self.match_listener(tuple.tuple.local, zone) {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
            //# An incoming RST should be ignored.  Return.

            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
            //# The receiver of a RST first validates it, then changes state.  If the
            //# receiver was in the LISTEN state, it ignores it.
            if segment.header.flags & RST != 0 {
                self.drop_segment(DropReason::TcpReset, tuple, segment);
                return Ok(InputDisposition::Dropped);
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
            //# Any acknowledgment is bad if it arrives on a connection still
            //# in the LISTEN state.  An acceptable reset segment should be
            //# formed for any arriving ACK-bearing segment.
            if segment.header.flags & ACK != 0 {
                if segment.header.flags & SYN == 0
                    && self.config.syn_cookies != SynCookies::Off
                    && let Some(verified) = self.verify_syn_cookie_inner(
                        now,
                        listener,
                        tuple,
                        segment,
                        check_consumed,
                    )
                {
                    return self.open_cookie_child(
                        listener,
                        None,
                        tuple,
                        arrival_link,
                        verified,
                        traffic_class,
                        options,
                        route,
                        segment,
                        metadata,
                    );
                }
                self.reset_for(ip, zone, segment, route);
                self.drop_segment(DropReason::TcpFlags, tuple, segment);
                return Ok(InputDisposition::Processed);
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
            //# Drop the segment and return.

            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
            //# Do not process the FIN if the state is CLOSED, LISTEN, or SYN-
            //# SENT since the SEG.SEQ cannot be validated; drop the segment
            //# and return.
            if segment.header.flags & SYN == 0 {
                self.drop_segment(DropReason::TcpFlags, tuple, segment);
                return Ok(InputDisposition::Dropped);
            }
            // RFC 9293 §3.9.2.1 MUST-53: a 32-bit stateless SYN cookie cannot
            // preserve a variable-length IPv4 LSRR/SSRR return route across the
            // handshake, so source-routed SYNs stay on the stateful SYN path
            // (dropping on SYN queue overflow rather than stripping the route).
            let has_return_route = route.as_ref().is_some_and(|r| !r.hops().is_empty());
            if self.config.syn_cookies == SynCookies::Always && !has_return_route {
                if self.listeners[listener.slot].as_ref().unwrap().accept_queue_full() {
                    self.count_listen_drop(true);
                    self.drop_segment(DropReason::TcpListenOverflow, tuple, segment);
                    return Ok(InputDisposition::Dropped);
                }
                return self.send_syn_cookie(
                    listener, ip, tuple, route, segment, receive_capability_mss, default_dscp,
                );
            }
            if let Some(refusal) = self.passive_refusal(now, None, listener, tuple, segment) {
                if refusal == PassiveRefusal::SynQueue
                    && self.config.syn_cookies == SynCookies::Overflow
                    && !has_return_route
                {
                    if self.listeners[listener.slot].as_ref().unwrap().accept_queue_full() {
                        self.count_listen_drop(true);
                        self.drop_segment(DropReason::TcpListenOverflow, tuple, segment);
                        return Ok(InputDisposition::Dropped);
                    }
                    return self.send_syn_cookie(
                        listener, ip, tuple, route, segment, receive_capability_mss, default_dscp,
                    );
                }
                if refusal != PassiveRefusal::Invalid {
                    self.count_listen_drop(refusal == PassiveRefusal::AcceptQueue);
                    if refusal == PassiveRefusal::Memory { self.open_refused(); }
                }
                self.drop_segment(refusal.reason(), tuple, segment);
                return Ok(InputDisposition::Dropped);
            }
            let iss = self.isn(tuple);
            return self.open_passive_child(
                listener, None, tuple, arrival_link, iss, None, traffic_class, options, route, segment, timestamps,
            );
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.2
        //# 1.  If the connection does not exist (CLOSED), then a reset is sent
        //#     in response to any incoming segment except another reset.  A SYN
        //#     segment that does not match an existing connection is rejected by
        //#     this means.
        self.reset_for(ip, zone, segment, route);
        self.drop_segment(DropReason::NoSocket, tuple, segment);
        Ok(InputDisposition::Dropped)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
    //# If the listen was not fully specified (i.e.,
    //# the remote socket was not fully specified), then the
    //# unspecified fields should be filled in now.
    #[allow(clippy::too_many_arguments)]
    fn open_passive_child(
        &mut self,
        listener: ListenerId,
        replaces: Option<Target>,
        scoped: ScopedTuple,
        arrival_link: Option<ntcp_path::LinkId>,
        iss: u32,
        ts_offset: Option<u32>,
        traffic_class: u8,
        options: Ipv4Options,
        route: Option<SourceRoute>,
        syn: &wire::Segment<'_>,
        timestamps: RxPacketTimestamps,
    ) -> Result<InputDisposition, EndpointError> {
        let r = self.listeners[listener.slot].as_ref().unwrap();
        let (app_timeout, hs_limit, caps, locks, rx_ranges, hop_limit, listener_dscp, listener_mark) = (
            r.application_timeout_us,
            r.handshake_retransmission_limit,
            r.buffer_capacities,
            r.buffer_locks,
            r.rx_timestamp_capacity,
            r.hop_limit,
            r.dscp,
            r.mark,
        );
        let mut connection = match self.new_connection_with_buffers(
            scoped.tuple, iss, Some((syn, traffic_class)), caps, locks, rx_ranges, timestamps,
        ) {
            Ok(c) => c,
            Err(Error::NoMemory) => {
                self.count_listen_drop(false);
                self.drop_segment(DropReason::MemoryRefused, scoped, syn);
                return Ok(InputDisposition::Dropped);
            }
            Err(e) => return Err(e.into()),
        };
        if let Some(offset) = ts_offset {
            connection.set_timestamp_offset(offset);
        }
        connection.set_handshake_retransmission_limit(hs_limit);
        if let Err(e) = connection.set_application_timeout(app_timeout) {
            self.recycle_connection(connection);
            return Err(e.into());
        }
        match self.insert(connection, Some(listener), replaces) {
            Ok(id) => {
                let managed = self.managed_context.is_some();
                let slot = self.slots[id.slot].as_mut().unwrap();
                slot.passive_irs = syn.header.sequence;
                if let Some(hop_limit) = hop_limit {
                    slot.hop_limit = hop_limit;
                }
                if !managed && let Some(dscp) = listener_dscp {
                    slot.dscp = dscp;
                }
                slot.mark = listener_mark;
                slot.received_traffic_class = Some(traffic_class);
                slot.received_link = arrival_link;
                Self::save_ipv4_options(slot, options, route);
                Ok(InputDisposition::Processed)
            }
            Err(EndpointError::LimitReached) if replaces.is_none() => {
                self.count_listen_drop(false);
                self.drop_segment(DropReason::TcpConnectionLimit, scoped, syn);
                Ok(InputDisposition::Dropped)
            }
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_cookie_child(
        &mut self,
        listener: ListenerId,
        replaces_syn_rcvd: Option<usize>,
        scoped: ScopedTuple,
        arrival_link: Option<ntcp_path::LinkId>,
        verified: VerifiedSynCookie,
        traffic_class: u8,
        options: Ipv4Options,
        route: Option<SourceRoute>,
        ack: &wire::Segment<'_>,
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        let cookie = verified.params;
        if self.listeners[listener.slot].as_ref().unwrap().accept_queue_full() {
            self.count_listen_drop(true);
            self.drop_segment(DropReason::TcpListenOverflow, scoped, ack);
            return Ok(InputDisposition::Dropped);
        }
        let admission = match replaces_syn_rcvd {
            Some(old_index) => self.room_for_replacement(old_index),
            None => self.resource_admission(scoped),
        };
        if let Err(err) = admission {
            let reason = match err {
                EndpointError::LimitReached => DropReason::TcpConnectionLimit,
                EndpointError::Connection(Error::NoMemory) => {
                    self.open_refused();
                    DropReason::MemoryRefused
                }
                _ => DropReason::NotSpecified,
            };
            if reason != DropReason::NotSpecified {
                self.count_listen_drop(false);
            }
            self.drop_segment(reason, scoped, ack);
            return Ok(InputDisposition::Dropped);
        }
        if replaces_syn_rcvd.is_none()
            && self.listeners[listener.slot]
                .as_mut()
                .unwrap()
                .children
                .try_reserve(1)
                .is_err()
        {
            self.count_listen_drop(false);
            self.open_refused();
            self.drop_segment(DropReason::MemoryRefused, scoped, ack);
            return Ok(InputDisposition::Dropped);
        }
        let reclaimable_bytes = replaces_syn_rcvd
            .and_then(|old_index| self.slots[old_index].as_ref())
            .map_or(0, |slot| slot.connection.buffer_charge());
        let r = self.listeners[listener.slot].as_ref().unwrap();
        let (
            app_timeout,
            hs_limit,
            caps,
            locks,
            rx_ranges,
            hop_limit,
            listener_dscp,
            listener_mark,
            cookie_epoch,
        ) = (
            r.application_timeout_us,
            r.handshake_retransmission_limit,
            r.buffer_capacities,
            r.buffer_locks,
            r.rx_timestamp_capacity,
            r.hop_limit,
            r.dscp,
            r.mark,
            r.cookie_epoch,
        );
        // One that takes the place of another is made before the other goes. That one never used its reserve.
        let replacing = replaces_syn_rcvd.is_some();
        self.want_open(rx_ranges);
        let available = self.room(false).saturating_add(reclaimable_bytes).min(self.room(replacing));
        let taken = self.take_rest(replacing);
        let built = self.construct_cookie_connection(
            listener,
            scoped,
            verified,
            ack,
            caps,
            locks,
            rx_ranges,
            available,
            replacing,
        );
        self.settle(taken, 0, built.as_ref().map_or(0, |c| c.buffer_charge()));
        let mut connection = match built {
            Ok(c) => c,
            Err(Error::NoMemory) => {
                self.open_refused();
                self.count_listen_drop(false);
                self.drop_segment(DropReason::MemoryRefused, scoped, ack);
                return Ok(InputDisposition::Dropped);
            }
            Err(e) => return Err(e.into()),
        };
        connection.set_handshake_retransmission_limit(hs_limit);
        if let Err(e) = connection.set_application_timeout(app_timeout) {
            self.recycle_connection(connection);
            return Err(e.into());
        }
        let superseded = replaces_syn_rcvd.map(|old_index| self.id(old_index));
        if let Some(old_index) = replaces_syn_rcvd {
            self.reclaim(old_index);
        }
        match self.insert_inner(connection, Some(listener), None, true) {
            Ok(id) => {
                self.cookie_opens += 1;
                self.last_cookie_open = Some((superseded, id));
                let now_min = self.syn_cookie_minute(self.now);
                let consume_hash = self.cookie_consumption_hash(scoped, cookie.iss, cookie.irs);
                self.record_consumed_cookie(
                    now_min,
                    consume_hash,
                    scoped,
                    cookie_epoch,
                    cookie.iss,
                    cookie.irs,
                );
                let managed = self.managed_context.is_some();
                let cookie_ts_override = !self.config.connection.timestamps && cookie.timestamps;
                if cookie_ts_override {
                    self.cookie_ts_connections += 1;
                }
                let slot = self.slots[id.slot].as_mut().unwrap();
                slot.cookie_ts_override = cookie_ts_override;
                slot.cookie_iss = Some(cookie.iss);
                slot.cookie_min_send_budget = verified.min_send_budget;
                slot.passive_irs = cookie.irs;
                if let Some(hop_limit) = hop_limit {
                    slot.hop_limit = hop_limit;
                }
                if !managed && let Some(dscp) = listener_dscp {
                    slot.dscp = dscp;
                }
                slot.mark = listener_mark;
                slot.received_traffic_class = Some(traffic_class);
                slot.received_link = arrival_link;
                Self::save_ipv4_options(slot, options, route);
                self.link_pending_cookie(id.slot, consume_hash);
                self.input_connection::<false>(
                    self.now,
                    id.slot,
                    arrival_link.as_ref(),
                    traffic_class,
                    Some((&options, route.as_ref())),
                    ack,
                    Some(&metadata),
                    None,
                )
            }
            Err(EndpointError::LimitReached) => {
                self.count_listen_drop(false);
                self.drop_segment(DropReason::TcpConnectionLimit, scoped, ack);
                Ok(InputDisposition::Dropped)
            }
            Err(e) => Err(e),
        }
    }

    #[cold]
    #[inline(never)]
    fn drop_input<T>(&mut self, reason: DropReason, ip: IpMetadata, bytes: &[u8]) -> Option<T> {
        self.drops.record(reason, self.now, bytes.len(), || received_subject(ip, bytes));
        None
    }

    #[cold]
    #[inline(never)]
    fn drop_sync_pending_input(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        bytes: &[u8],
    ) -> Result<(), EndpointError> {
        self.clock(now)?;
        self.drop_input::<()>(DropReason::FastPathSyncPending, ip, bytes);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn drop_sync_pending_segment(
        &mut self,
        now: Instant,
        index: usize,
        segment: &wire::Segment<'_>,
    ) -> Result<InputDisposition, EndpointError> {
        self.clock(now)?;
        let tuple = self.slots[index].as_ref().unwrap().connection.scoped_tuple();
        self.drop_segment(DropReason::FastPathSyncPending, tuple, segment);
        Ok(InputDisposition::Dropped)
    }

    #[cold]
    #[inline(never)]
    fn drop_segment(&mut self, reason: DropReason, tuple: ScopedTuple, segment: &wire::Segment<'_>) {
        let len = 20 + segment.raw_options.len() + segment.payload.len();
        self.drops.record(reason, self.now, len, || crate::DropSubject::Transport {
            protocol: 6,
            source: tuple.tuple.remote,
            destination: tuple.tuple.local,
        });
    }

    fn predicted_plain_input(
        &self,
        ip: IpMetadata,
        options: Option<&Ipv4Options>,
        bytes: &[u8],
    ) -> Option<usize> {
        let (IpAddr::V4(local), IpAddr::V4(remote)) = (ip.destination, ip.source) else { return None };
        if options.is_some_and(|o| !o.is_empty()) {
            return None;
        }
        self.predict_ipv4_tcp(local, remote, bytes)
    }

    #[inline(always)]
    fn predict_ipv4_tcp(
        &self,
        local: core::net::Ipv4Addr,
        remote: core::net::Ipv4Addr,
        bytes: &[u8],
    ) -> Option<usize> {
        if bytes.len() < 20 || bytes.len() > u16::MAX as usize || bytes[13] & SYN != 0 {
            return None;
        }
        let wire_ports = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        self.tuples
            .predicted_ipv4(local, remote, wire_ports)
            .filter(|&index| !self.predicted_needs_cookie_supersede_check(index))
    }

    fn predicted_addresses(&self, index: usize) -> IpMetadata {
        let ip = &self.slots[index].as_ref().unwrap().connection.ip;
        IpMetadata { source: ip.destination, destination: ip.source }
    }

    #[allow(clippy::too_many_arguments)]
    fn input_predicted(
        &mut self,
        now: Instant,
        index: usize,
        traffic_class: u8,
        bytes: &[u8],
        metadata: &crate::RxPacketMetadata,
        backing: Option<&mut Option<RxFrame>>,
        arrival_link: Option<&ntcp_path::LinkId>,
    ) -> Result<InputDisposition, EndpointError> {
        let ancillary = (metadata.tcp_segment_size.is_some()
            || metadata.timestamps.software.is_some()
            || metadata.timestamps.hardware.is_some())
        .then_some(metadata);
        if let Some(m) = ancillary {
            m.timestamps.validate(self.config.connection.timebase)?;
        }
        #[cfg(debug_assertions)]
        {
            let ip = self.predicted_addresses(index);
            debug_assert!(valid_address(ip.source) && valid_address(ip.destination));
            debug_assert!(!matches!(self.address_policy, AddressPolicy::Local(a) if a != ip.destination));
        }
        if let AddressPolicy::Callback(check) = &self.address_policy {
            let ip = self.predicted_addresses(index);
            if !check(AddressValidation::Incoming { source: ip.source, destination: ip.destination }) {
                self.drop_input::<()>(DropReason::AddressPolicy, ip, bytes);
                return Ok(InputDisposition::Dropped);
            }
        }
        let pseudo = self.slots[index].as_ref().unwrap().connection.pseudo_header();
        let mut parsed = Err(wire::WireError::Truncated);
        pseudo.parse_into(bytes, metadata.tcp_checksum_verified, &mut parsed);
        let Some(segment) = self.admit_segment(
            |ep| ep.predicted_addresses(index),
            bytes,
            ancillary,
            parsed.as_ref().map_err(|e| *e),
        )? else {
            return Ok(InputDisposition::Dropped);
        };
        self.input_connection::<true>(now, index, arrival_link, traffic_class, None, segment, ancillary, backing)
    }

    #[inline]
    fn admit_segment<'a, S: core::borrow::Borrow<wire::Segment<'a>>>(
        &mut self,
        addresses: impl FnOnce(&Self) -> IpMetadata,
        bytes: &[u8],
        metadata: Option<&crate::RxPacketMetadata>,
        parsed: Result<S, wire::WireError>,
    ) -> Result<Option<S>, EndpointError> {
        match parsed {
            Ok(segment) => {
                if let Some(m) = metadata {
                    m.validate_segment(segment.borrow())?;
                }
                Ok(Some(segment))
            }
            Err(error) => {
                self.wire_error(error, addresses(self), bytes);
                Ok(None)
            }
        }
    }

    #[cold]
    fn wire_error(&mut self, error: wire::WireError, ip: IpMetadata, bytes: &[u8]) {
        self.checksum_errors += u64::from(error == wire::WireError::InvalidChecksum);
        let reason = match error {
            wire::WireError::InvalidChecksum => DropReason::TcpCsum,
            wire::WireError::Truncated | wire::WireError::InvalidHeader => DropReason::PktTooSmall,
            wire::WireError::InvalidOption => DropReason::TcpInvalidOption,
            wire::WireError::AddressFamily => DropReason::IpInvalidDest,
            wire::WireError::TooLong => DropReason::PktTooBig,
            wire::WireError::OutputTooSmall => DropReason::NotSpecified,
        };
        self.drop_input::<()>(reason, ip, bytes);
    }

    pub(crate) fn ingress_admission<'a>(
        &mut self,
        ip: IpMetadata,
        zone: Option<ntcp_path::LinkId>,
        options: Ipv4Options,
        bytes: &'a [u8],
        metadata: crate::RxPacketMetadata,
    ) -> Result<Option<(Option<SourceRoute>, wire::Segment<'a>)>, EndpointError> {
        metadata.timestamps.validate(self.config.connection.timebase)?;
        if !options.is_empty()
            && ((!self.config.ipv4_options_enabled && options.has_source_route())
                || !ip.source.is_ipv4()
                || !ip.destination.is_ipv4())
        {
            let reason = if ip.source.is_ipv4() && ip.destination.is_ipv4() {
                DropReason::IpSourceRouteRefused
            } else {
                DropReason::IpInhdr
            };
            return Ok(self.drop_input(reason, ip, bytes));
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //= reason=Base checks are unconditional; directed broadcasts and local ownership use the required policy bound to one ingress network context.
        //# |  An incoming SYN with an invalid source address MUST be ignored
        //# |  either by TCP or by the IP layer [(MUST-63)] (see
        //# |  Section 3.2.1.3).

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //# This prevents connection state and replies from being erroneously
        //# generated, and implementers should note that this guidance is
        //# applicable to all incoming segments, not just SYNs, as specifically
        //# indicated in RFC 1122.
        if bytes.len() > u16::MAX as usize {
            return Ok(self.drop_input(DropReason::PktTooBig, ip, bytes));
        }
        if !valid_address(ip.source) {
            return Ok(self.drop_input(DropReason::IpInvalidSource, ip, bytes));
        }
        if
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //= reason=Base checks are unconditional; directed broadcasts and local ownership use the required policy bound to one ingress network context.
        //# |
        //# |  A TCP implementation MUST silently discard an incoming SYN segment
        //# |  that is addressed to a broadcast or multicast address [(MUST-57)].
        !valid_address(ip.destination)
            || ip.source.is_ipv4() != ip.destination.is_ipv4()
            || (self.managed_context.is_some()
                && (unzoned_link_local(ip.source) || unzoned_link_local(ip.destination))
                && zone.is_none())
        {
            return Ok(self.drop_input(DropReason::IpInvalidDest, ip, bytes));
        }
        if !self.address_policy.allows(AddressValidation::Incoming {
            source: ip.source,
            destination: ip.destination,
        }) {
            return Ok(self.drop_input(DropReason::AddressPolicy, ip, bytes));
        }
        let route = match ip.source {
            IpAddr::V4(source) => options.return_route(source),
            _ => None,
        };
        if route.is_some_and(|r| !self.admits_return_route(ip.destination, ip.source, &r)) {
            return Ok(self.drop_input(DropReason::IpSourceRouteRefused, ip, bytes));
        }
        let segment = if metadata.tcp_checksum_verified {
            wire::parse_unchecked(ip, bytes)
        } else {
            wire::parse(ip, bytes)
        };
        let Some(segment) = self.admit_segment(|_| ip, bytes, Some(&metadata), segment)? else {
            return Ok(None);
        };
        Ok(Some((route, segment)))
    }

    pub(crate) fn passive_room(
        &self,
        now: Instant,
        target: Option<Target>,
        listener: ListenerId,
        tuple: ScopedTuple,
        syn: &wire::Segment<'_>,
    ) -> bool {
        self.passive_refusal(now, target, listener, tuple, syn).is_none()
    }

    fn passive_refusal(
        &self,
        now: Instant,
        target: Option<Target>,
        listener: ListenerId,
        tuple: ScopedTuple,
        syn: &wire::Segment<'_>,
    ) -> Option<PassiveRefusal> {
        let ts = self.new_connection_timestamps();
        let fresh = match target {
            Some(Target::Connection(i)) => {
                let c = &self.slots[i].as_ref().unwrap().connection;
                !c.reset_pending() && c.reuse_syn(now, syn, ts)
            }
            Some(Target::TimeWait(i)) => self.time_wait.record(i).reuse_syn(now, syn, ts),
            None => true,
        };
        if !fresh {
            return Some(PassiveRefusal::TimeWait);
        }
        let record = self.listeners[listener.slot].as_ref().unwrap();
        if target.is_none() && record.syn_queue_full() {
            return Some(PassiveRefusal::SynQueue);
        }
        if record.accept_queue_full() {
            return Some(PassiveRefusal::AcceptQueue);
        }
        match target {
            None => match self.resource_admission(tuple) {
                Ok(()) => None,
                Err(EndpointError::LimitReached) => Some(PassiveRefusal::Resources),
                Err(EndpointError::Connection(Error::NoMemory)) => Some(PassiveRefusal::Memory),
                Err(_) => Some(PassiveRefusal::Invalid),
            },
            Some(_) => self.room_for().err().map(|e| {
                if e == Error::NoMemory.into() { PassiveRefusal::Memory } else { PassiveRefusal::Resources }
            }),
        }
    }

    fn count_listen_drop(&mut self, overflow: bool) {
        self.listen_overflows += u64::from(overflow);
        self.listen_drops += 1;
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.6.1
    //# This algorithm for reducing TIME-WAIT is a Best
    //# Current Practice that SHOULD be implemented since Timestamp Options
    //# are commonly used, and using them to reduce TIME-WAIT provides
    //# benefits for busy Internet servers (SHLD-4).
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //= reason=Freshness applies to passive SYN requests with or without payload; the ordinary factory independently enforces early-data authorization and resource admission.
    //# * If TCP Timestamps would be enabled for the new incarnation of the
    //# connection, and the timestamp contained in the incoming SYN segment is
    //# greater than the last timestamp seen on the previous incarnation of the
    //# connection (for that direction of the data transfer), honor the
    //# connection request (creating a connection in the SYN-RECEIVED state).
    //= https://www.rfc-editor.org/rfc/rfc6191#section-2
    //= reason=New bilateral timestamps admit the request independently of sequence when the old incarnation did not negotiate timestamps.
    //# * If TCP Timestamps would be enabled for the new incarnation of the
    //# connection, honor the incoming connection request (creating a connection
    //# in the SYN-RECEIVED state).
    //= https://www.rfc-editor.org/rfc/rfc6191#section-4
    //= reason=Newer bilateral timestamps admit older ISNs for empty and data-bearing requests; equal timestamps still require a sequence strictly after the peer FIN.
    //# An implementation of the mechanism proposed in this document would
    //# enable recycling of the TIME-WAIT state even in the presence of ISNs
    //# that are not monotonically increasing across connections, except when
    //# the timestamp contained in the incoming SYN is equal to the last
    //# timestamp seen on the connection in the TIME-WAIT state (for that
    //# direction of the data transfer).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.4
    //# Note that for the TIME-WAIT state, there is an improved
    //# algorithm described in [40] for handling incoming SYN
    //# segments that utilizes timestamps rather than relying on the
    //# sequence number check described here.  When the improved
    //# algorithm is implemented, the logic above is not applicable
    //# for incoming SYN segments with Timestamp Options, received
    //# on a connection in the TIME-WAIT state.

    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.1.2
    //# When a TCP host enters TIME-WAIT or CLOSED state, it ought to ignore any previous state about the negotiation of AccECN for that connection and renegotiate the feedback mode according to Table 2.
    #[allow(clippy::too_many_arguments)]
    fn reopen_time_wait(
        &mut self,
        target: Target,
        scoped: ScopedTuple,
        arrival_link: Option<ntcp_path::LinkId>,
        traffic_class: u8,
        options: Ipv4Options,
        syn: &wire::Segment<'_>,
        timestamps: RxPacketTimestamps,
    ) -> Result<Option<InputDisposition>, EndpointError> {
        let Some(listener) = self.match_listener(scoped.tuple.local, scoped.zone) else {
            return Ok(None);
        };
        match self.passive_refusal(self.now, Some(target), listener, scoped, syn) {
            Some(PassiveRefusal::TimeWait) => return Ok(None),
            Some(refusal) => {
                self.count_listen_drop(refusal == PassiveRefusal::AcceptQueue);
                if refusal == PassiveRefusal::Memory { self.open_refused(); }
                self.drop_segment(refusal.reason(), scoped, syn);
                return Ok(Some(InputDisposition::Dropped));
            }
            None => {}
        }
        if self.listeners[listener.slot].as_mut().unwrap().children.try_reserve(1).is_err() {
            self.count_listen_drop(false);
            self.drop_segment(DropReason::MemoryRefused, scoped, syn);
            return Ok(Some(InputDisposition::Dropped));
        }
        let candidate = self.isn(scoped);
        let (iss, offset) = match target {
            Target::Connection(i) => {
                let old = &self.slots[i].as_ref().unwrap().connection;
                (old.reuse_iss(candidate), old.timestamp_offset())
            }
            Target::TimeWait(i) => {
                let old = self.time_wait.record(i);
                (old.reuse_iss(candidate), old.timestamp_offset)
            }
        };
        let route = match scoped.tuple.remote.ip() {
            IpAddr::V4(source) => options.return_route(source),
            _ => None,
        };
        self.open_passive_child(
            listener, Some(target), scoped, arrival_link, iss, Some(offset), traffic_class, options, route, syn, timestamps,
        )
        .map(Some)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.2
    //# Otherwise, return "error: connection does not exist".
    #[inline]
    fn write_slot(&mut self, id: ConnectionId) -> Result<WriteSlot<'_>, EndpointError> {
        let slot = id.retained_slot_mut(&mut self.slots)?;
        if slot.released {
            return Err(EndpointError::InvalidHandle);
        }
        Ok(WriteSlot {
            slot,
            pool: &mut self.tx_pool,
            pool_charged: &mut self.tx_pool_charged,
            budget: &mut self.budget,
            waiters: &mut self.memory_waiters,
            config: &self.config,
            fixed_bytes: self.fixed_bytes,
            now: self.now,
        })
    }

    #[inline(always)]
    fn prepare_write_room(
        &mut self,
        id: ConnectionId,
        reserved: bool,
        len: usize,
        lowat: Option<u32>,
        timestamp: Option<TxTimestampRequest>,
        kind: SendWriteKind,
    ) -> Result<usize, EndpointError> {
        let index = id.slot;
        let defer_deadline = self.timer_turn == TimerTurn::Owner(id);
        let mut writer = self.write_slot(id)?;
        let connection = &mut writer.slot.connection;
        if reserved {
            connection.forget_reserved_undo();
        } else if !connection.at_time(writer.now) {
            drop(writer);
            self.write_room_advance_clock_slow(id, defer_deadline)?;
            writer = self.write_slot(id)?;
        }
        let accepted = writer.slot.connection.write_prefix(len, lowat, timestamp)?;
        let connection = &mut writer.slot.connection;
        if accepted == 0 || connection.send_storage_fits_in(writer.pool, accepted, kind) {
            if accepted != 0 {
                connection.memory_released();
            }
            if writer.slot.memory_retry.is_some() && !connection.send_memory_throttled() {
                writer.stop_wait(index);
            }
            Ok(accepted)
        } else {
            drop(writer);
            self.write_room_grow_slow(id, accepted, kind)
        }
    }

    #[inline(never)]
    fn prepare_write_metadata(
        &mut self,
        id: ConnectionId,
        len: usize,
        lowat: Option<u32>,
        timestamp: Option<TxTimestampRequest>,
        kind: SendWriteKind,
    ) -> Result<usize, EndpointError> {
        let reserved = self.is_output_reserved(id);
        self.prepare_write_room(id, reserved, len, lowat, timestamp, kind)
    }

    #[cold]
    #[inline(never)]
    fn write_room_advance_clock_slow(
        &mut self,
        id: ConnectionId,
        defer_deadline: bool,
    ) -> Result<(), EndpointError> {
        let index = id.slot;
        let writer = self.write_slot(id)?;
        let connection = &mut writer.slot.connection;
        let clock_moved_deadline = !connection.quiet_advance(writer.now);
        connection.update_time(writer.now)?;
        if clock_moved_deadline && !defer_deadline {
            let next = writer.slot.deadline();
            self.deadlines.set(index, next);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn write_room_grow_slow(
        &mut self,
        id: ConnectionId,
        accepted: usize,
        kind: SendWriteKind,
    ) -> Result<usize, EndpointError> {
        let index = id.slot;
        let mut writer = self.write_slot(id)?;
        // Nobody is woken from here to the copy. A connection that wakes may drop the open chunk and settle the pool's
        // charge, and the approval counts on both. So what frees memory comes before it.
        let grant = match writer.prepare_write_growth(accepted, kind) {
            WriteGrowth::Granted(grant) => grant,
            WriteGrowth::WakeAfterReclaim => {
                self.wake_memory_waiters();
                writer = self.write_slot(id)?;
                let charge = writer.slot.connection.buffer_charge();
                let available = writer.growth_room(charge);
                writer.grow_prefix(charge, accepted, kind, available).0
            }
        };
        let approved = if let Some((before, wanted)) = grant.refused_growth {
            let memory = writer.budget.ordinary_memory(writer.config.buffer_memory());
            writer.budget.attempted_growth(before, wanted, writer.now, memory);
            if writer.budget.under_pressure() {
                writer
                    .slot
                    .connection
                    .moderate_send_in(writer.pool, grant.approved);
            }
            self.memory_throttled(index);
            grant.approved.min(accepted)
        } else {
            writer.stop_wait(index);
            grant.approved
        };
        Ok(approved)
    }

    #[cold]
    #[inline(never)]
    fn write_room_post_copy_slow(
        &mut self,
        id: ConnectionId,
        settled_wake: bool,
        short_write: bool,
    ) {
        if settled_wake {
            self.wake_memory_waiters();
        }
        if short_write
            && let Ok(slot) = id.retained_slot(&self.slots)
            && !slot.released
            && slot.connection.send_memory_throttled()
            && slot.memory_retry.is_none()
        {
            self.memory_throttled(id.slot);
        }
    }

    fn send_growth_budget(
        config: &EndpointConfig,
        budget: &crate::memory::Budget,
        fixed_bytes: usize,
        connection: &Connection,
        charge: usize,
        room: usize,
        fast_queued: usize,
    ) -> usize {
        if !connection.send_tuned() || connection.send_below_min(fast_queued) {
            return room;
        }
        let memory = budget.ordinary_memory(config.buffer_memory());
        if charge.saturating_mul(budget.sockets()) < memory.high.saturating_sub(budget.fixed(fixed_bytes)) {
            room
        } else if budget.under_pressure() {
            0
        } else {
            room.min(memory.pressure.saturating_sub(budget.allocated()))
        }
    }

    fn send_growth_room(&self, connection: &Connection, charge: usize) -> usize {
        Self::send_growth_budget(&self.config, &self.budget, self.fixed_bytes, connection, charge, self.buffer_room(), 0)
    }

    #[cold]
    #[inline(never)]
    fn receive_budget_slow(
        budget: &crate::memory::Budget,
        config: &EndpointConfig,
        fixed_bytes: usize,
        connection: &Connection,
        pressure: bool,
        frame_size: usize,
        arena_reserve: usize,
    ) -> (usize, bool) {
        if !pressure && (arena_reserve == 0 || !budget.in_group()) {
            let exact_charge = frame_size as u64
                + crate::rx_queue::RX_ENTRY_TRUESIZE as u64
                + connection.receive_max_insert_overhead() as u64;
            if exact_charge <= budget.local_low_room(|| Self::memory_below_table(config, arena_reserve)) as u64 {
                return (usize::MAX, true);
            }
        }
        Self::receive_budget(budget, config, fixed_bytes, connection, pressure, frame_size, arena_reserve)
    }

    fn receive_budget(
        budget: &crate::memory::Budget,
        config: &EndpointConfig,
        fixed_bytes: usize,
        connection: &Connection,
        pressure: bool,
        frame_size: usize,
        arena_reserve: usize,
    ) -> (usize, bool) {
        let forward = connection.receive_forward();
        let mut memory = budget.ordinary_memory(config.buffer_memory());
        if arena_reserve != 0 {
            memory.high = memory.high.saturating_sub(arena_reserve);
            if !budget.owns_share() {
                memory.pressure = memory.pressure.min(memory.high);
                memory.low = memory.low.min(memory.high);
            }
        }
        let allocated = budget.allocated();
        if allocated <= memory.high
            && Connection::receive_frame_fits(
                forward.saturating_sub(connection.receive_max_insert_overhead()),
                frame_size,
            )
            && (pressure
                || connection.state() == State::Established
                    && connection.receive_queue_within_limit())
        {
            return (usize::MAX, false);
        }
        let mut room = memory.high.saturating_sub(allocated);
        if !connection.receive_below_min() {
            let sockets = budget.sockets();
            if budget.charged().saturating_mul(sockets) >= memory.high
                && connection
                    .buffer_charge()
                    .saturating_add(connection.send_chunk_bytes())
                    .saturating_mul(sockets) >= memory.high.saturating_sub(budget.fixed(fixed_bytes))
            {
                room = if pressure {
                    0
                } else {
                    room.min(memory.pressure.saturating_sub(allocated))
                };
            }
        }
        let usable_forward = forward.saturating_sub(allocated.saturating_sub(memory.high));
        (room.saturating_add(usable_forward), allocated < memory.low)
    }

    #[cold]
    #[inline(never)]
    fn receive_memory_events(
        &mut self,
        events: crate::memory::ReceiveMemoryEvents,
        tuple: ScopedTuple,
    ) {
        self.receive_memory.add(events);
        let frames = events.pruned_frames;
        let len = events.pruned_bytes.checked_div(frames).unwrap_or(0) as usize;
        for _ in 0..frames {
            self.drops
                .record(DropReason::TcpOfoQueuePrune, self.now, len, || {
                    crate::DropSubject::Transport {
                        protocol: 6,
                        source: tuple.tuple.remote,
                        destination: tuple.tuple.local,
                    }
                });
        }
    }

    /// Files `index` last among those that wait for memory, and gives the group back what the write had claimed and
    /// doesn't use. That wakes nobody, for a write that is approved may still have to copy (`write_room_grow_slow`).
    /// If another member has just given something back, the retry is due at once instead, and the drive that it makes
    /// due wakes them in their order (`poll_shared_memory`).
    fn memory_throttled(&mut self, index: usize) {
        self.memory_throttled_writes += 1;
        self.memory_refused_growths += 1;
        self.memory_waiters.remove(index);
        self.memory_waiters.push(index);
        // Whoever gives back from now on sees that somebody waits. What came before is seen here.
        self.budget.set_waiting(true);
        let returned = self.budget.has_returns();
        if returned || self.slots[index].as_ref().unwrap().memory_retry.is_none() {
            let delay = if returned { 0 } else { self.memory_retry_delay() };
            let retry = self.now.saturating_add(delay);
            self.slots[index].as_mut().unwrap().memory_retry = Some(retry);
            let reserved = self.slot_output_reserved(index);
            let slot = self.slots[index].as_ref().unwrap();
            self.timer_turn
                .refresh(&mut self.deadlines, index, slot, reserved, false);
        }
        // The chunk for what is approved is charged already.
        self.return_unused_room();
    }

    pub(crate) fn wake_memory_waiters(&mut self) {
        let mut spent = 0usize;
        loop {
            let Some(index) = self.memory_waiters.iter().next() else {
                self.budget.set_waiting(false);
                break;
            };
            self.memory_waiters.remove(index);
            let connection = &self.slots[index].as_ref().unwrap().connection;
            let Some(growth) = self.send_growth_fit(connection, spent) else {
                self.memory_waiters.push(index);
                break;
            };
            spent = spent.saturating_add(growth);
            let slot = self.slots[index].as_mut().unwrap();
            slot.memory_retry = None;
            slot.connection.memory_released();
            self.refresh(index);
        }
    }

    fn send_growth_fit(&self, connection: &Connection, spent: usize) -> Option<usize> {
        if connection.first_segment() {
            return Some(0);
        }
        let fair_share = connection
            .buffer_charge()
            .saturating_add(connection.send_chunk_bytes());
        let room = self
            .send_growth_room(connection, fair_share)
            .saturating_sub(spent);
        connection
            .send_next_growth_in(&self.tx_pool)
            .filter(|&growth| growth <= room)
    }

    fn retry_memory(&mut self, index: usize) {
        let connection = &self.slots[index].as_ref().unwrap().connection;
        if self.send_growth_fit(connection, 0).is_none() {
            let retry = self.now.saturating_add(self.memory_retry_delay());
            self.slots[index].as_mut().unwrap().memory_retry = Some(retry);
            return;
        }
        self.stop_memory_wait(index);
        self.slots[index]
            .as_mut()
            .unwrap()
            .connection
            .memory_released();
    }

    fn stop_memory_wait(&mut self, index: usize) {
        Self::clear_memory_wait(
            self.slots[index].as_mut(),
            &mut self.memory_waiters,
            &mut self.budget,
            index,
        );
    }

    fn clear_memory_wait(
        slot: Option<&mut Slot>,
        waiters: &mut ReadyQueue,
        budget: &mut crate::memory::Budget,
        index: usize,
    ) {
        if let Some(slot) = slot {
            if slot.memory_retry.is_none() {
                debug_assert!(!waiters.contains(index));
                return;
            }
            slot.memory_retry = None;
        }
        waiters.remove(index);
        if waiters.is_empty() {
            budget.set_waiting(false);
        }
    }

    fn memory_retry_delay(&mut self) -> Instant {
        use core::hash::Hasher;
        self.memory_retry_draws += 1;
        let mut hash = siphasher::sip::SipHasher13::new_with_key(&self.lookup_key);
        hash.write(b"ntcp memory retry");
        hash.write_u64(self.memory_retry_draws);
        let ms = hash.finish() % 200 + 2;
        self.config.connection.timebase.ticks_from_us(ms * 1000)
    }

    /// Queue a prefix of an unsent range from this endpoint's transmit store.
    /// Only the lists may grow. The caller retains the suffix on a short write.
    #[doc(hidden)]
    #[cold]
    #[inline(never)]
    pub fn fast_path_inject_unsent_range<E: From<EndpointError>>(
        &mut self,
        id: ConnectionId,
        chunk: &ChunkRef,
        offset: u32,
        len: u32,
        check: impl FnOnce(StreamState<'_>) -> Result<(), E>,
    ) -> Result<usize, E> {
        self.with_owner_turn(id, |endpoint, finish| {
            check(endpoint.stream_state(id)?)?;
            if len == 0 || offset.checked_add(len).is_none_or(|end| end as usize > endpoint.tx_pool.arena().get(chunk).len()) {
                return Err(E::from(Error::InvalidArgument.into()));
            }
            let kind = SendWriteKind::Shared { new_entries: 1 };
            let room = endpoint.prepare_write_metadata(id, len as usize, None, None, kind)?;
            let writer = endpoint.write_slot(id)?;
            let written = writer.slot.connection.fast_path_take_unsent(writer.pool, chunk, offset, len, room);
            endpoint.refresh_in_turn(id.slot, finish);
            written.map_err(EndpointError::from).map_err(E::from)
        })
    }

    pub fn write_shared(
        &mut self,
        id: ConnectionId,
        payload: crate::Payload,
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, EndpointError> {
        self.with_owner_turn(id, |endpoint, finish| {
            let new_entries = if payload.is_empty() {
                0
            } else {
                let conn = &endpoint.slot(id)?.connection;
                if !conn.admits_shared(&payload, Self::MAX_SHARED_SEGMENTS) {
                    conn.write_prefix(0, None, None)?;
                    endpoint.slots[id.slot].as_mut().unwrap().connection.record_send_backpressure();
                    return Err(Error::WouldBlock.into());
                }
                conn.needed_entries_for_shared(&payload)
            };
            let room = endpoint.prepare_write_metadata(
                id,
                payload.len(),
                lowat,
                None,
                SendWriteKind::Shared { new_entries },
            )?;
            let result = endpoint
                .access_cold_slot(id, false)?
                .connection
                .write_shared_prepared(payload, more, end_of_record, room);
            endpoint.refresh_in_turn(id.slot, finish);
            result.map_err(Into::into)
        })
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
    //# This call causes the data contained in the indicated user buffer to
    //# be sent on the indicated connection.  If the connection has not been
    //# opened, the SEND is considered an error.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
    //# If
    //# PUSH flags are not implemented, then the sending TCP peer: (1) MUST
    //# NOT buffer data indefinitely (MUST-60), and (2) MUST set the PSH bit
    //# in the last buffered segment (i.e., when there is no more queued data
    //# to be sent) (MUST-61).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
    //# If no remote socket was specified in the OPEN, but the connection is
    //# established (e.g., because a LISTENing connection has become specific
    //# due to a remote segment arriving for the local socket), then the
    //# designated buffer is sent to the implied remote socket.  Users who
    //# make use of OPEN with an unspecified remote socket can make use of
    //# SEND without ever explicitly knowing the remote socket address.
    pub fn write(&mut self, id: ConnectionId, bytes: &[u8]) -> Result<usize, EndpointError> {
        self.write_with_push(id, bytes, true)
    }
    pub fn write_with_push(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        push: bool,
    ) -> Result<usize, EndpointError> {
        self.write_copy(id, bytes, push, false, false, None, None)
    }
    /// Queue accepted bytes with per-write corking and a local coalescing boundary.
    /// EOR is not TCP framing; the boundary is at the end of the accepted prefix.
    pub fn write_with_options(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        more: bool,
        end_of_record: bool,
    ) -> Result<usize, EndpointError> {
        self.write_with_options_and_notsent_lowat(id, bytes, more, end_of_record, None)
    }

    // Finite LOWAT caps accepted bytes at LOWAT minus actual unsent bytes.
    // None and u32::MAX impose no limit beyond available send capacity.
    pub fn write_with_options_and_notsent_lowat(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, EndpointError> {
        self.write_copy(
            id,
            bytes,
            !more && !bytes.is_empty(),
            more,
            end_of_record,
            lowat,
            None,
        )
    }

    pub fn send_progress(&self, id: ConnectionId) -> Result<SendProgress, EndpointError> {
        let cold = self.slot(id)?.connection.send_progress();
        Ok(self.fast_path_live_send_progress(id.slot, cold))
    }

    pub fn send_capacity(&self, id: ConnectionId) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.send_capacity())
    }

    pub fn set_rx_timestamp_capacity(
        &mut self,
        id: ConnectionId,
        ranges: usize,
    ) -> Result<(), EndpointError> {
        self.slot_mut(id)?;
        self.want(RxTimestamps::allocation_bytes(ranges).unwrap_or(0));
        self.with_room(|endpoint, spare| {
            let conn = &mut endpoint.slot_mut(id)?.connection;
            let old = conn.cold.rx_timestamps.storage_bytes();
            conn.cold.rx_timestamps.resize(ranges, spare)?;
            conn.has_rx_timestamps = conn.cold.rx_timestamps.enabled();
            Ok(((), old, conn.cold.rx_timestamps.storage_bytes()))
        })
    }

    pub fn rx_timestamp_status(
        &self,
        id: ConnectionId,
    ) -> Result<RxTimestampStatus, EndpointError> {
        Ok(self.slot(id)?.connection.cold.rx_timestamps.status())
    }

    pub fn peek_rx_timestamps(
        &self,
        id: ConnectionId,
        count: usize,
    ) -> Result<Option<RxReadTimestamps>, EndpointError> {
        Ok(self.slot(id)?.connection.peek_rx_timestamps(count)?)
    }

    /// Copies retained timestamp spans for the next byte read, in storage order.
    pub fn peek_rx_ranges(
        &self,
        id: ConnectionId,
        capacity: usize,
        ranges: &mut [RxReadTimestamps],
    ) -> Result<usize, EndpointError> {
        let slot = self.slot(id)?;
        let ReadPrecheck::Ready { available, .. } = slot.precheck_read(self.now, self.is_output_reserved(id)) else {
            return Ok(0);
        };
        let c = &slot.connection;
        let count = c.urgent_read_limit(capacity).min(available);
        if count == 0 {
            return Ok(0);
        }
        c.peek_rx_ranges(count, ranges).ok_or(EndpointError::LimitReached)
    }

    pub fn set_tx_timestamp_capacity(
        &mut self,
        id: ConnectionId,
        phases: usize,
    ) -> Result<(), EndpointError> {
        self.slot_mut(id)?;
        self.want(crate::tx_timestamp::TxTimestamps::allocation_bytes(phases).unwrap_or(0));
        self.with_room(|endpoint, spare| {
            let conn = &mut endpoint.slot_mut(id)?.connection;
            let old = conn.cold.tx_timestamps.storage_bytes();
            conn.cold.tx_timestamps.resize(phases, spare)?;
            conn.has_tx_timestamps = phases != 0
                || !conn.cold.tx_timestamps.is_empty()
                || conn.cold.tx_timestamps.signalled();
            Ok(((), old, conn.cold.tx_timestamps.storage_bytes()))
        })
    }

    pub fn check_write_admission(
        &self,
        id: ConnectionId,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.check_write_admission(lowat, request)?)
    }

    pub fn stream_writable(&self, id: ConnectionId, lowat: Option<u32>) -> Result<bool, EndpointError> {
        Ok(self.slot(id)?.connection.stream_writable(lowat))
    }

    pub fn writable(
        &self,
        id: ConnectionId,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<bool, EndpointError> {
        let connection = &self.slot(id)?.connection;
        let writable = connection.writable(lowat, request);
        debug_assert_eq!(
            writable,
            connection
                .check_write_admission(lowat, request)
                .is_ok_and(|room| room != 0)
                && connection.stream_writable(lowat)
        );
        Ok(writable)
    }

    pub fn prepare_write_admission(
        &mut self,
        id: ConnectionId,
        capacity: usize,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<usize, EndpointError> {
        self.with_owner_turn(id, |endpoint, _| {
            let room = endpoint
                .slot(id)?
                .connection
                .check_write_admission(lowat, request)?;
            let count = capacity.min(room);
            endpoint.tx_pool.prepare = crate::tx_pool::PrepareState::Preparing;
            let grant = endpoint.prepare_write_metadata(id, count, lowat, Some(request), SendWriteKind::Copy);
            let promised = core::mem::take(&mut endpoint.tx_pool.prepare) == crate::tx_pool::PrepareState::Promised;
            let mut approved = grant?;
            if approved > 0 && !promised {
                if !endpoint.tx_pool.ensure_tail_for(approved) {
                    endpoint.write_slot(id)?.return_refused_chunk();
                    let slot = endpoint.slots[id.slot].as_mut().unwrap();
                    slot.connection.throttle_send(SendWriteKind::Copy, approved);
                    if slot.memory_retry.is_none() {
                        endpoint.memory_throttled(id.slot);
                    }
                    approved = endpoint.slots[id.slot]
                        .as_ref()
                        .unwrap()
                        .connection
                        .allocated_send_room_in(&endpoint.tx_pool);
                }
                endpoint.settle_tx_pool_charge();
            }
            match count.min(approved) {
                0 => Err(Error::WouldBlock.into()),
                count => Ok(count),
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_with_timestamp(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<usize, EndpointError> {
        self.write_copy(
            id,
            bytes,
            !more && !bytes.is_empty(),
            more,
            end_of_record,
            lowat,
            Some(request),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_copy(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        push: bool,
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
        request: Option<TxTimestampRequest>,
    ) -> Result<usize, EndpointError> {
        self.write_copy_checked(
            id,
            CopyWrite {
                bytes,
                push,
                more,
                end_of_record,
            },
            lowat,
            request,
            false,
            |_| Ok(()),
        )
        .map(|((), count)| count)
    }

    /// Inspect a live writer before queuing a scalar PUSH write. The check's
    /// result accompanies the accepted count. An empty slice only inspects
    /// the stream, and a failed check leaves its clock and send state alone.
    #[inline(always)]
    pub fn write_stream_checked<T, E: From<EndpointError>>(
        &mut self,
        id: ConnectionId,
        bytes: &[u8],
        timestamp: Option<TxTimestampRequest>,
        check: impl FnOnce(StreamState<'_>) -> Result<T, E>,
    ) -> Result<(T, usize), E> {
        self.write_copy_checked(
            id,
            CopyWrite {
                bytes,
                push: true,
                more: false,
                end_of_record: false,
            },
            None,
            timestamp,
            true,
            check,
        )
    }

    #[inline(always)]
    fn write_copy_checked<T, E: From<EndpointError>>(
        &mut self,
        id: ConnectionId,
        copy: CopyWrite<'_>,
        lowat: Option<u32>,
        timestamp: Option<TxTimestampRequest>,
        inspect_empty_only: bool,
        check: impl FnOnce(StreamState<'_>) -> Result<T, E>,
    ) -> Result<(T, usize), E> {
        self.with_owner_turn(
            id,
            #[inline(always)]
            |endpoint, finish| {
                let index = id.slot;
                let reserved = endpoint.is_output_reserved(id);
                let checked = check(endpoint.stream_state(id).map_err(E::from)?)?;
                let len = copy.bytes.len();
                if inspect_empty_only && len == 0 {
                    return Ok((checked, 0));
                }
                let room = endpoint
                    .prepare_write_room(id, reserved, len, lowat, timestamp, SendWriteKind::Copy)
                    .map_err(E::from)?;
                let mut writer = endpoint.write_slot(id).map_err(E::from)?;
                let result = writer.slot.connection.write_prepared_in(
                    writer.pool,
                    copy.bytes,
                    copy.push,
                    copy.more,
                    copy.end_of_record,
                    room,
                    timestamp,
                );
                let short_write =
                    result == Err(Error::WouldBlock) || result.is_ok_and(|count| count < room);
                if short_write { writer.return_refused_chunk(); }
                let settled = writer.settle_pool_charge();
                if settled
                    || (short_write
                        && writer.slot.connection.send_memory_throttled()
                        && writer.slot.memory_retry.is_none())
                {
                    drop(writer);
                    endpoint.write_room_post_copy_slow(id, settled, short_write);
                    writer = endpoint.write_slot(id).map_err(E::from)?;
                }
                let count = result.map_err(EndpointError::from).map_err(E::from)?;
                let slot = writer.slot;
                if count != 0
                    && !reserved
                    && slot.mapped
                    && slot.connection.state() == State::Established
                    && slot.steady()
                    && !slot.connection.refresh_after_write()
                    && (!slot.connection.pmtud_active()
                        || !slot.connection.cold.managed_results.unpublished())
                {
                    debug_assert!(!slot.connection.output_idle());
                    let events = slot.application_events_pending();
                    if finish {
                        let next = slot.deadline();
                        endpoint.deadlines.set(index, next);
                        endpoint.timer_turn = TimerTurn::Open;
                    }
                    if events {
                        endpoint.events.push(index);
                    }
                    endpoint.output.push(index);
                } else {
                    endpoint.refresh_in_turn(index, finish);
                }
                Ok((checked, count))
            },
        )
    }

    pub fn report_tx_timestamp(
        &mut self,
        token: TxTimestampToken,
        source: TxTimestampSource,
        value: u64,
        clock: TxTimestampClock,
    ) -> Result<(), EndpointError> {
        // Observations are never fed into update_time or protocol timers.
        self.slot(token.connection())?;
        if matches!(
            clock,
            TxTimestampClock::CallerTicks(_)
                | TxTimestampClock::DeviceTicks {
                    units_per_second: Some(0),
                    ..
                }
        ) {
            return Err(Error::InvalidArgument.into());
        }
        self.slots[token.connection().slot]
            .as_mut()
            .unwrap()
            .connection
            .cold.tx_timestamps
            .observe(
                token.stream_range(),
                TxTimestampStage::Transmit,
                source,
                value,
                clock,
            );
        self.refresh(token.connection().slot);
        Ok(())
    }

    // Cancel only pending Transmit phases matching this output range and source.
    // Like report_tx_timestamp, validates the connection generation; preserves
    // recorded events, Scheduled/ACK phases, and opaque (possibly equal) cookies.
    // Reservations become Cancelled events in place and are freed only on drain.
    pub fn cancel_tx_timestamp(
        &mut self,
        token: TxTimestampToken,
        source: TxTimestampSource,
    ) -> Result<(), EndpointError> {
        self.slot_mut_even_parked(token.connection())?
            .connection
            .cold.tx_timestamps
            .cancel_transmit(token.stream_range(), source);
        self.refresh(token.connection().slot);
        Ok(())
    }

    pub fn next_tx_timestamp(
        &mut self,
        id: ConnectionId,
    ) -> Result<Option<TxTimestampEvent>, EndpointError> {
        Ok(self.slot_mut_even_parked(id)?.connection.cold.tx_timestamps.next())
    }

    // Caller-owned unique cookie: forget a superseded tentative target, including
    // recorded phases. Unlike cancellation, this does not publish events.
    pub fn discard_tx_timestamp_request(
        &mut self,
        id: ConnectionId,
        cookie: u64,
    ) -> Result<(), EndpointError> {
        self.slot_mut_even_parked(id)?
            .connection
            .cold.tx_timestamps
            .discard_request(cookie);
        Ok(())
    }

    /// Mark an actual blocking Fast Open writer waiting for this active handshake.
    /// Callers supply syscall context, including a Fast Open fallback with a bare SYN.
    /// The validated handshake consumes the hint; clearing it never erases ACK history.
    pub fn set_fast_open_write_pending(
        &mut self,
        id: ConnectionId,
        pending: bool,
    ) -> Result<(), EndpointError> {
        self.access_slot(id, true)?
            .connection
            .set_fast_open_write_pending(pending)?;
        Ok(())
    }

    /// Record a blocked adapter admission without changing send boundaries.
    /// LOWAT-only exhaustion is not byte-buffer backpressure.
    pub fn record_send_backpressure(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.slot_mut(id)?.connection.record_send_backpressure();
        Ok(())
    }

    /// Finalize an accepted stream prefix without writing or discarding bytes.
    /// force releases queued output even under MORE/CORK, not future writes.
    /// The end of a record that later data follows can take buffer memory. Without room for that the
    /// record gets no end, which is `NoMemory`, and all else is done.
    pub fn finish_send(
        &mut self,
        id: ConnectionId,
        end: u64,
        more: bool,
        end_of_record: bool,
        force: bool,
    ) -> Result<(), EndpointError> {
        self.with_owner_turn(id, |endpoint, finish| {
            endpoint.access_cold_slot(id, true)?;
            endpoint.want(endpoint.slots[id.slot].as_ref().unwrap().connection.send_mark_cost());
            let marked = endpoint.with_room(|endpoint, room| {
                let connection = &mut endpoint.slots[id.slot].as_mut().unwrap().connection;
                let marked = connection.finish_send_in(&mut endpoint.tx_pool, end, more, end_of_record, force, room);
                let (old, new) = connection.settle_send_entries_charge().unwrap_or_default();
                Ok::<_, EndpointError>((marked, old, new))
            })?;
            endpoint.refresh_in_turn(id.slot, finish);
            Ok(marked?)
        })
    }

    pub fn cancel_tx_timestamps(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        // Observation cancellation changes neither selected bytes nor their
        // departure accounting. It must remain available while a reservation
        // is quarantined after an uncertain backend submission.
        self.slot_mut_even_parked(id)?.connection.cold.tx_timestamps.cancel_from(0);
        self.refresh(id.slot);
        Ok(())
    }

    /// Read-only byte admission budget under the same policy as the write API.
    pub fn send_admission_room(
        &self,
        id: ConnectionId,
        lowat: Option<u32>,
    ) -> Result<usize, EndpointError> {
        Ok(self
            .slot(id)?
            .connection
            .send_admission_room_in(&self.tx_pool, lowat))
    }

    /// Hold partial output until uncork, explicit NODELAY, or a 200ms timeout.
    pub fn set_cork(&mut self, id: ConnectionId, enabled: bool) -> Result<(), EndpointError> {
        self.access_slot(id, true)?.connection.set_cork(enabled);
        self.refresh(id.slot);
        Ok(())
    }

    pub fn flush(&mut self, id: ConnectionId) -> Result<usize, EndpointError> {
        self.with_owner_turn(id, |endpoint, finish| {
            endpoint.access_cold_slot(id, true)?;
            let count = endpoint.slots[id.slot]
                .as_mut()
                .unwrap()
                .connection
                .flush_in(&mut endpoint.tx_pool)?;
            endpoint.maybe_shrink_and_settle_tx_pool();
            endpoint.refresh_in_turn(id.slot, finish);
            Ok(count)
        })
    }
    pub fn close(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        self.slot_mut(id)?.connection.close()?;
        self.refresh(id.slot);
        Ok(())
    }
    /// Tells whether somebody still waits for the close of this connection, as with SO_LINGER. While that is
    /// so, it ends as if it were still open. After that the limits for a closed connection hold, and the time
    /// before counts, too. To be called right after `close`.
    pub fn set_lingering(&mut self, id: ConnectionId, lingering: bool) -> Result<(), EndpointError> {
        self.slot_mut_even_parked(id)?.connection.cold.lingering = lingering;
        Ok(())
    }
    pub fn write_urgent(&mut self, id: ConnectionId, bytes: &[u8]) -> Result<usize, EndpointError> {
        self.with_owner_turn(id, |endpoint, finish| {
            let room =
                endpoint.prepare_write_metadata(id, bytes.len(), None, None, SendWriteKind::Copy)?;
            let index = id.slot;
            let result = endpoint.slots[index]
                .as_mut()
                .unwrap()
                .connection
                .write_urgent_prepared_in(&mut endpoint.tx_pool, bytes, room);
            let short = result == Err(Error::WouldBlock) || result.is_ok_and(|count| count < room);
            if short { endpoint.write_slot(id)?.return_refused_chunk(); }
            endpoint.settle_tx_pool_charge();
            if short {
                endpoint.write_room_post_copy_slow(id, false, true);
            }
            let count = result?;
            endpoint.refresh_in_turn(index, finish);
            Ok(count)
        })
    }
    pub fn peek(&self, id: ConnectionId, out: &mut [u8]) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.peek(out)?)
    }
    pub fn peek_terminal(&self, id: ConnectionId, out: &mut [u8]) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.peek_terminal(out)?)
    }

    #[inline(always)]
    fn read_slot_with_state<R>(
        &mut self,
        id: ConnectionId,
        mut read: R,
        run: impl FnOnce(&mut Slot, Instant, bool, &mut Option<ReadUpdate>) -> Result<R, EndpointError>,
        classify: impl FnOnce(&R) -> (bool, bool),
    ) -> Result<R, EndpointError> {
        self.with_owner_turn(
            id,
            #[inline(always)]
            |endpoint, finish| {
                let reserved = endpoint.has_output_reservations() && endpoint.is_output_reserved(id);
                let now = endpoint.now;
                let slot = id.retained_slot_mut(&mut endpoint.slots)?;
                if slot.released {
                    return Err(EndpointError::InvalidHandle);
                }
                let mut update = None;
                read = run(slot, now, reserved, &mut update)?;
                let (idle_return, failed) = classify(&read);
                ReadUpdate::finish_read(endpoint, id.slot, idle_return, failed, update, finish);
                Ok(())
            },
        )?;
        Ok(read)
    }

    #[inline(always)]
    pub fn read_with_state(
        &mut self,
        id: ConnectionId,
        out: &mut [u8],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamRead, EndpointError> {
        self.read_slot_with_state(
            id,
            StreamRead::Empty,
            #[inline(always)]
            |slot, now, reserved, update| slot.read_with_state(now, reserved, out, timestamps, update),
            |read| (
                matches!(read, StreamRead::Connecting | StreamRead::Empty),
                matches!(read, StreamRead::Read { result: Err(_), .. }),
            ),
        )
    }

    #[inline(always)]
    pub fn read_frames_with_state(
        &mut self,
        id: ConnectionId,
        out: &mut [Option<RxFrame>],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamReadFrames, EndpointError> {
        self.stream_io(id)?.read_frames_with_state(out, timestamps)
    }

    /// Pay for a copy ending at an urgent mark inside the first frame. If the entire prefix won't fit beside
    /// the reserves, use the room for one collapse chunk. The two operations never run together.
    #[cold]
    #[inline(never)]
    fn take_urgent_copy(&mut self, index: usize, bytes: usize) -> Result<Taken, EndpointError> {
        self.want(bytes);
        let taken = if bytes <= self.room(false) {
            self.take(bytes)
        } else {
            self.take_first(bytes.min(crate::memory::COLLAPSE_CHUNK_BYTES))
        }.ok_or(Error::NoMemory)?;
        self.slots[index].as_mut().unwrap().connection.cold.urgent_copy =
            u32::try_from(taken.0).expect("a frame is below 4 GiB");
        Ok(taken)
    }

    #[inline]
    pub fn stream_io(&mut self, id: ConnectionId) -> Result<StreamIo<'_>, EndpointError> {
        self.slot(id)?;
        self.ensure_cold(id)?;
        let reserved = self.has_output_reservations() && self.reservation_owners[id.slot].is_some();
        debug_assert_eq!(reserved, self.is_output_reserved(id));
        Ok(StreamIo {
            endpoint: self,
            id,
            reserved,
        })
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.3
    //# To distinguish among several outstanding RECEIVEs and to take care of
    //# the case that a buffer is not completely filled, the return code is
    //# accompanied by both a buffer pointer and a byte count indicating the
    //# actual length of the data received.
    pub fn read(&mut self, id: ConnectionId, out: &mut [u8]) -> Result<usize, EndpointError> {
        self.stream_io(id)?.read(out)
    }

    // Socket adapters may drain accepted bytes after CLOSED; the normal read
    // contract remains unchanged. Eligibility excludes unfinished handshakes
    // and discarded receive sides, and draining schedules no network output.
    pub fn read_terminal(
        &mut self,
        id: ConnectionId,
        out: &mut [u8],
    ) -> Result<usize, EndpointError> {
        self.stream_io(id)?.read_terminal(out)
    }

    // Count only bytes eligible for terminal draining.
    pub fn terminal_readable_bytes(&self, id: ConnectionId) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.terminal_readable_bytes())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.4
    //# This command causes the connection specified to be closed.  If the
    //# connection is not open or the calling process is not authorized to
    //# use this connection, an error is returned.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.4
    //# Otherwise, return "error: connection does not exist".
    /// Queues the FIN after the data written, as Linux's tcp_shutdown
    /// appends it to the write queue (tcp_send_fin). On a connection whose
    /// output is reserved it is queued at once and leaves once the
    /// reservation ends. A connection still in SYN-SENT ends instead (RFC
    /// 9293 section 3.10.4), which, as `abort` and `close` do, waits for
    /// its reservation to end: `OutputReserved`.
    pub fn shutdown(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        if self.is_output_reserved(id) && self.state(id)? == State::SynSent {
            return Err(EndpointError::OutputReserved);
        }
        self.access_slot(id, true)?.connection.shutdown()?;
        self.refresh(id.slot);
        Ok(())
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.6.1
    //# The behavior
    //# is subject to the implementation's resource management concerns, as
    //# noted in [41].

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.6
    //# This command causes all pending SENDs and RECEIVES to be aborted, the
    //# TCB to be removed, and a special RST message to be sent to the remote
    //# TCP peer of the connection.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
    //# Otherwise, return "error: connection does not exist".
    pub fn abort(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        let _ = self.retained_slot(id)?;
        self.fast_path_sync_for_abort(id.slot);
        self.access_cold_slot(id, false)?.connection.abort();
        self.refresh(id.slot);
        Ok(())
    }
    pub fn set_nagle(&mut self, id: ConnectionId, enabled: bool) -> Result<(), EndpointError> {
        self.access_slot(id, true)?.connection.set_nagle(enabled);
        self.refresh(id.slot);
        Ok(())
    }
    // The adapter validates the outer ICMP message and quoted IP tuple first.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //# TCP implementations MUST act on an ICMP error message passed up from
    //# the IP layer, directing it to the connection that created the error
    //# (MUST-54).

    // Traceability limitation: The adapter must validate and classify the outer ICMP
    // message; the TUN example does not implement ICMP.
    pub fn network_error(
        &mut self,
        now: Instant,
        tuple: Tuple,
        quoted_sequence: u32,
        error: crate::NetworkError,
    ) -> Result<bool, EndpointError> {
        let tuple = ScopedTuple::unscoped(tuple);
        let Some(index) = self.tuples.find(self.hash(tuple), tuple, &self.slots) else {
            return Ok(false);
        };
        self.reject_if_output_reserved(self.id(index))?;
        self.clock(now)?;
        if error == crate::NetworkError::SourceQuench {
            return Ok(false);
        }
        self.fast_path_drop_slot_egress(index);
        self.deliver_network_error(index, now, quoted_sequence, error)
    }
    // Shared by the tuple-routed and the Host-correlated entrypoints, after
    // reservation and clock checks.
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //# *  ICMP error message arrived (see Section 3.9.2.2 for description of
    //#    handling each ICMP message type since some message types need to
    //#    be suppressed from generating reports to the application)
    fn deliver_network_error(
        &mut self,
        index: usize,
        now: Instant,
        quoted_sequence: u32,
        error: crate::NetworkError,
    ) -> Result<bool, EndpointError> {
        let tuple = self.slots[index].as_ref().unwrap().connection.tuple();
        let listener = self.slots[index].as_ref().unwrap().listener;
        if self.config.error_reports
            && listener.is_some()
            && self.passive_errors.len() == self.config.max_connections
        {
            return Err(EndpointError::LimitReached);
        }
        let accepted = self.slots[index]
            .as_mut()
            .unwrap()
            .connection
            .network_error(now, quoted_sequence, error)?;
        if accepted
            && self.config.error_reports
            && let Some(listener) = listener
        {
            self.passive_errors.push_back((listener, tuple, error));
        }
        self.refresh(index);
        Ok(accepted)
    }
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=Endpoint routes the quoted outbound tuple to its connection-local path. IPv6-capable core dispatch only; no IPv6 native socket or shared route-cache claim.
    //# When a Packet Too Big message is received, the node determines which path the
    //# message applies to based on the contents of the Packet Too Big message.
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=Endpoint::pmtu_feedback dispatches the decoded quoted outbound tuple to its connection-local path. IPv6 base-header test from 819b8f2 rejects wrong quoted source/destination addresses and ports and isolates accepted 1280/1400 updates across two distinct local addresses. This does not establish same-address per-interface isolation, Routing Header interpretation or native IPv6 sockets.
    //# When a Packet Too Big message is received, the node determines which path the
    //# message applies to based on the contents of the Packet Too Big message. For
    //# example, if the destination address is used as the local representation of a
    //# path, the destination address from the original packet would be used to
    //# determine which path the message applies to.

    /// Uncorrelated Packet Too Big for the quoted tuple, validated against the
    /// connection's exact recent-transmission ring (start, header and size),
    /// family floors and a candidate below the submitted size. `true` means
    /// accepted as a notification that the quoted transmission was dropped,
    /// not that the estimate decreased: a nondecreasing accepted report
    /// leaves the estimate unchanged.
    pub fn pmtu_feedback(
        &mut self,
        now: Instant,
        tuple: Tuple,
        quoted_sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
        candidate_mtu: u32,
    ) -> Result<bool, EndpointError> {
        let tuple = ScopedTuple::unscoped(tuple);
        let Some(index) = self.tuples.find(self.hash(tuple), tuple, &self.slots) else {
            return Ok(false);
        };
        self.reject_if_output_reserved(self.id(index))?;
        self.clock(now)?;
        self.fast_path_drop_slot_egress_with_reason(index, crate::FastPathExitReason::IcmpPtb);
        let accepted = self.slots[index]
            .as_mut()
            .unwrap()
            .connection
            .pmtu_feedback(
                now,
                quoted_sequence,
                ip_packet_len,
                ip_header_len,
                candidate_mtu,
            )?;
        self.refresh(index);
        Ok(accepted)
    }

    pub fn set_pmtud_policy(
        &mut self,
        now: Instant,
        id: ConnectionId,
        policy: crate::PmtudPolicy,
    ) -> Result<(), EndpointError> {
        // Existing authorized policy repair changes search aging, not selected bytes.
        self.slot(id)?
            .connection
            .validate_pmtud_policy(now, policy)?;
        self.aging_in_reach(policy.search_aging)?;
        self.clock(now)?;
        self.slot_mut(id)?
            .connection
            .set_pmtud_policy(now, policy)?;
        self.refresh(id.slot);
        Ok(())
    }

    /// Read-only: whether `set_search_aging(now, id, aging)` succeeds now
    /// (live connection with PLPMTUD, monotonic time, aging of at least 300
    /// seconds or infinity representable in the caller timebase).
    pub fn validate_search_aging(
        &self,
        now: Instant,
        id: ConnectionId,
        aging: crate::SearchAging,
    ) -> Result<(), EndpointError> {
        self.check_clock(now)?;
        let connection = &self.slot(id)?.connection;
        let policy = connection.pmtud_policy().ok_or(Error::InvalidArgument)?;
        connection.validate_pmtud_policy(
            now,
            crate::PmtudPolicy {
                search_aging: aging,
                ..policy
            },
        )?;
        self.aging_in_reach(aging)
    }

    // A search aging the timer wheel reaches.
    fn aging_in_reach(&self, aging: crate::SearchAging) -> Result<(), EndpointError> {
        match aging {
            crate::SearchAging::Seconds(seconds) => {
                self.timer_in_reach(seconds.saturating_mul(1_000_000))
            }
            crate::SearchAging::Infinity => Ok(()),
        }
    }

    /// One connection's current PLPMTUD policy; None without PLPMTUD.
    pub fn pmtud_policy(&self, id: ConnectionId) -> Result<Option<crate::PmtudPolicy>, EndpointError> {
        Ok(self.slot(id)?.connection.pmtud_policy())
    }

    /// Change only the RFC 4821 section 7.3 search aging of one connection,
    /// keeping its plateau table; mandatory PTB holds and failure cooldowns
    /// are independent and unchanged.
    pub fn set_search_aging(
        &mut self,
        now: Instant,
        id: ConnectionId,
        aging: crate::SearchAging,
    ) -> Result<(), EndpointError> {
        let policy = self
            .slot(id)?
            .connection
            .pmtud_policy()
            .ok_or(Error::InvalidArgument)?;
        self.set_pmtud_policy(
            now,
            id,
            crate::PmtudPolicy {
                search_aging: aging,
                ..policy
            },
        )
    }

    /// Change one connection's administrative MTU ceiling on the same path.
    /// None removes this ceiling, still respecting interface/peer/allocation
    /// limits and network-discovered evidence. Does not signal a new path,
    /// change the endpoint template, or raise effective MTU without an ACK.
    /// Prepared scalar output must be resolved by the caller first.
    pub fn set_route_mtu(
        &mut self,
        now: Instant,
        id: ConnectionId,
        mtu: Option<u32>,
    ) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        self.slot(id)?.connection.validate_route_mtu(now, mtu)?;
        self.clock(now)?;
        self.fast_path_drop_slot_egress(id.slot);
        self.slot_mut(id)?.connection.set_route_mtu(now, mtu)?;
        self.refresh(id.slot);
        Ok(())
    }

    fn apply_slot_first_hop_mtu(
        &mut self,
        index: usize,
        now: Instant,
        mtu: u32,
    ) -> Result<(), EndpointError> {
        let reserved = self.slot_output_reserved(index);
        if let Some(slot) = &mut self.slots[index] {
            if reserved {
                slot.connection.set_reserved_first_hop_mtu(now, mtu)?;
            } else {
                slot.connection.set_first_hop_mtu(now, mtu)?;
            }
            self.refresh(index);
        }
        Ok(())
    }

    pub fn set_first_hop_mtu(
        &mut self,
        now: Instant,
        id: ConnectionId,
        mtu: u32,
    ) -> Result<(), EndpointError> {
        self.slot(id)?.connection.validate_first_hop_mtu(now, mtu)?;
        self.clock(now)?;
        self.fast_path_drop_slot_egress(id.slot);
        self.apply_slot_first_hop_mtu(id.slot, now, mtu)
    }

    pub fn set_endpoint_first_hop_mtu(
        &mut self,
        now: Instant,
        mtu: u32,
    ) -> Result<(), EndpointError> {
        if self.config.connection.pmtud.is_none()
            || !(68..=65575).contains(&mtu)
            || mtu > 65535
                && (self.listeners.iter().flatten().any(|l| l.address.is_ipv4())
                    || self.control.iter().any(|c| c.ip.source.is_ipv4()))
            || mtu < 1280
                && (self.listeners.iter().flatten().any(|l| l.address.is_ipv6())
                    || self.control.iter().any(|c| c.ip.source.is_ipv6()))
        {
            return Err(Error::InvalidArgument.into());
        }
        let mut template = self.config.connection.clone();
        template.pmtud.as_mut().unwrap().first_hop_mtu = mtu;
        if template.validate(true).is_err() && template.validate(false).is_err() {
            return Err(Error::InvalidArgument.into());
        }
        for slot in self.slots.iter().flatten() {
            slot.connection.validate_first_hop_mtu(now, mtu)?;
        }
        self.clock(now)?;
        self.fast_path_invalidate_all();
        for index in 0..self.slots.len() {
            self.apply_slot_first_hop_mtu(index, now, mtu)?;
        }
        self.config.connection.pmtud.as_mut().unwrap().first_hop_mtu = mtu;
        Ok(())
    }

    pub fn path_mtu_info(
        &self,
        id: ConnectionId,
    ) -> Result<Option<crate::PathMtuInfo>, EndpointError> {
        Ok(self.slot(id)?.connection.path_mtu_info())
    }

    pub fn set_user_mss(
        &mut self,
        id: ConnectionId,
        mss: Option<u16>,
    ) -> Result<(), EndpointError> {
        // The MSS stays as the reserved selection was built with until the
        // reservation ends; setting it to what it is changes nothing.
        if self.is_output_reserved(id) && self.user_mss(id)? != mss {
            return Err(EndpointError::OutputReserved);
        }
        self.slot_mut(id)?.connection.set_user_mss(mss)?;
        self.refresh(id.slot);
        Ok(())
    }

    pub fn user_mss(&self, id: ConnectionId) -> Result<Option<u16>, EndpointError> {
        Ok(self.slot(id)?.connection.user_mss())
    }

    pub fn set_listener_user_mss(
        &mut self,
        id: ListenerId,
        mss: Option<u16>,
    ) -> Result<(), EndpointError> {
        if mss == Some(0) {
            self.listener(id)?;
            return Err(Error::InvalidArgument.into());
        }
        self.listener_mut(id)?.user_mss = mss;
        Ok(())
    }

    pub fn lower_mss(&mut self, id: ConnectionId, mss: u16) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        self.slot_mut(id)?.connection.lower_mss(mss)?;
        self.refresh(id.slot);
        Ok(())
    }
    // A timer of `us` microseconds is within the timer wheel's reach:
    // InvalidArgument for one the wheel could not keep.
    fn timer_in_reach(&self, us: u64) -> Result<(), EndpointError> {
        if self.config.connection.timebase.ticks_from_us(us) > self.timer_wheel.coverage {
            return Err(Error::InvalidArgument.into());
        }
        Ok(())
    }

    /// The timer wheel's geometry (`EndpointConfig::timer_wheel`): no
    /// timer may be set beyond its `coverage`.
    pub fn timer_wheel(&self) -> crate::TimerWheelGeometry {
        self.timer_wheel
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
    //# (d)  An application MUST (MUST-21) be able to set the value for R2
    //# for a particular connection.
    pub fn set_user_timeout(
        &mut self,
        id: ConnectionId,
        timeout_us: u64,
    ) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        self.timer_in_reach(timeout_us)?;
        self.slot_mut(id)?.connection.set_user_timeout(timeout_us)?;
        self.refresh(id.slot);
        Ok(())
    }
    pub fn set_application_timeout(
        &mut self,
        id: ConnectionId,
        timeout_us: Option<u64>,
    ) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        self.timer_in_reach(timeout_us.unwrap_or(0))?;
        self.slot_mut(id)?
            .connection
            .set_application_timeout(timeout_us)?;
        self.refresh(id.slot);
        Ok(())
    }

    pub fn application_timeout(&self, id: ConnectionId) -> Result<Option<u64>, EndpointError> {
        Ok(self.slot(id)?.connection.application_timeout())
    }

    pub fn set_handshake_retransmission_limit(
        &mut self,
        id: ConnectionId,
        limit: Option<NonZeroU8>,
    ) -> Result<(), EndpointError> {
        self.access_slot(id, true)?
            .connection
            .set_handshake_retransmission_limit(limit);
        self.refresh(id.slot);
        Ok(())
    }

    pub fn handshake_retransmission_limit(
        &self,
        id: ConnectionId,
    ) -> Result<Option<NonZeroU8>, EndpointError> {
        Ok(self.slot(id)?.connection.handshake_retransmission_limit())
    }

    pub fn set_listener_handshake_retransmission_limit(
        &mut self,
        id: ListenerId,
        limit: Option<NonZeroU8>,
    ) -> Result<(), EndpointError> {
        self.listener_mut(id)?.handshake_retransmission_limit = limit;
        Ok(())
    }

    pub fn listener_handshake_retransmission_limit(
        &self,
        id: ListenerId,
    ) -> Result<Option<NonZeroU8>, EndpointError> {
        Ok(self.listener(id)?.handshake_retransmission_limit)
    }

    pub fn set_listener_application_timeout(
        &mut self,
        id: ListenerId,
        timeout_us: Option<u64>,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        if timeout_us == Some(0) {
            return Err(Error::InvalidArgument.into());
        }
        self.timer_in_reach(timeout_us.unwrap_or(0))?;
        self.listener_mut(id)?.application_timeout_us = timeout_us;
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
    //# keep-alives are included, the application MUST be able to turn them
    //# on or off for each TCP connection (MUST-24),
    pub fn set_keepalive(
        &mut self,
        id: ConnectionId,
        keepalive: Option<crate::KeepaliveConfig>,
    ) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
        //# This interval MUST
        //# be configurable (MUST-27)
        self.timer_in_reach(keepalive.map_or(0, |k| k.idle_us.max(k.interval_us)))?;
        self.slot_mut(id)?.connection.set_keepalive(keepalive)?;
        self.refresh(id.slot);
        Ok(())
    }
    pub fn tuple(&self, id: ConnectionId) -> Result<Tuple, EndpointError> {
        Ok(self.slot(id)?.connection.tuple())
    }
    pub fn stream_state(&self, id: ConnectionId) -> Result<StreamState<'_>, EndpointError> {
        Ok(StreamState {
            connection: &self.slot(id)?.connection,
            pool: &self.tx_pool,
        })
    }
    pub fn readable_bytes(&self, id: ConnectionId) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.readable_bytes())
    }
    pub fn urgent_remaining(&self, id: ConnectionId) -> Result<u64, EndpointError> {
        Ok(self.slot(id)?.connection.urgent_remaining())
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
    //# Time to Live (TTL):  The TTL value used to send TCP segments MUST be
    //# configurable (MUST-49).
    pub fn set_hop_limit(&mut self, id: ConnectionId, hop_limit: u8) -> Result<(), EndpointError> {
        let is_ipv4 = self.slot(id)?.connection.tuple().local.is_ipv4();
        if hop_limit == 0 && is_ipv4 {
            return Err(Error::InvalidArgument.into());
        }
        self.fast_path_drop_slot_egress(id.slot);
        self.slot_mut_even_parked(id)?.hop_limit = hop_limit;
        Ok(())
    }
    pub fn hop_limit(&self, id: ConnectionId) -> Result<u8, EndpointError> {
        Ok(self.slot(id)?.hop_limit)
    }
    pub fn set_listener_hop_limit(
        &mut self,
        id: ListenerId,
        hop_limit: u8,
    ) -> Result<(), EndpointError> {
        let l = self.listener_mut(id)?;
        if hop_limit == 0 && l.address.is_ipv4() {
            return Err(Error::InvalidArgument.into());
        }
        l.hop_limit = Some(hop_limit);
        // Match Linux `tcp_v6_send_synack` / `tcp_v4_send_synack`: non-TFO half-open
        // children still in `SynReceived` inherit the listener's current hop limit on
        // subsequent SYN-ACK retransmissions (leaving TFO and already-established
        // unaccepted children untouched).
        let child_count = self.listeners[id.slot].as_ref().unwrap().children.len();
        for idx in 0..child_count {
            let child = self.listeners[id.slot].as_ref().unwrap().children[idx];
            if let Ok(slot) = child.retained_slot_mut(&mut self.slots)
                && slot.fast_open_owner.is_none()
                && slot.connection.state() == State::SynReceived
            {
                slot.hop_limit = hop_limit;
            }
        }
        Ok(())
    }
    pub fn set_listener_dscp(
        &mut self,
        id: ListenerId,
        dscp: u8,
    ) -> Result<(), EndpointError> {
        let l = self.listener_mut(id)?;
        if dscp > 63 {
            return Err(Error::InvalidArgument.into());
        }
        l.dscp = Some(dscp);
        Ok(())
    }
    pub fn set_listener_mark(
        &mut self,
        id: ListenerId,
        mark: u32,
    ) -> Result<(), EndpointError> {
        self.listener_mut(id)?.mark = mark;
        Ok(())
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //# TCP implementations MAY pass the most recently received
    //# Differentiated Services field up to the application (MAY-9).
    pub fn received_dscp(&self, id: ConnectionId) -> Result<Option<u8>, EndpointError> {
        Ok(self.slot(id)?.received_traffic_class.map(|tc| tc >> 2))
    }
    pub fn received_traffic_class(&self, id: ConnectionId) -> Result<Option<u8>, EndpointError> {
        Ok(self.slot(id)?.received_traffic_class)
    }
    pub fn received_link(&self, id: ConnectionId) -> Result<Option<ntcp_path::LinkId>, EndpointError> {
        Ok(self.slot(id)?.received_link)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //# The application layer MUST be able to specify the Differentiated
    //# Services field for segments that are sent on a connection (MUST-48).
    pub fn set_dscp(&mut self, id: ConnectionId, dscp: u8) -> Result<(), EndpointError> {
        if dscp > 63 || self.slot(id)?.connection.cold.managed_path
            .is_some_and(|path| path.snapshot.key().dscp().value() != dscp)
        {
            // Managed class changes require atomic provider rebind.
            return Err(Error::InvalidArgument.into());
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
        //# It is not required, but the
        //# application SHOULD be able to change the Differentiated Services
        //# field during the connection lifetime (SHLD-21).
        self.fast_path_drop_slot_egress(id.slot);
        self.slot_mut_even_parked(id)?.dscp = dscp;
        Ok(())
    }
    // The mark the connection's packets carry from now on (Linux's
    // SO_MARK), its TIME-WAIT record's ACKs included, as Linux's timewait
    // socket keeps tw_mark. A packet already reserved keeps the mark it
    // was built with, so a reservation does not refuse the change.
    pub fn set_mark(&mut self, id: ConnectionId, mark: u32) -> Result<(), EndpointError> {
        self.slot_mut_even_parked(id)?.mark = mark;
        Ok(())
    }
    pub fn mark(&self, id: ConnectionId) -> Result<u32, EndpointError> {
        Ok(self.slot(id)?.mark)
    }
    // Whether the application lets other sockets bind the connection's
    // local address while it, or its TIME-WAIT record, holds it (Linux's
    // sk_reuse, which the timewait socket keeps as tw_reuse). The Endpoint
    // only keeps it for the adapter's bind checks (`time_wait_binds`).
    pub fn set_reuse_address(
        &mut self,
        id: ConnectionId,
        reuse: bool,
    ) -> Result<(), EndpointError> {
        self.slot_mut_even_parked(id)?.reuse_address = reuse;
        Ok(())
    }
    // Also of a released connection, until it is reclaimed or a record.
    pub fn reuse_address(&self, id: ConnectionId) -> Result<bool, EndpointError> {
        Ok(self.retained_slot(id)?.reuse_address)
    }
    #[cfg(test)]
    pub(crate) fn isns(&self, id: ConnectionId) -> (u32, Option<u32>) { self.slot(id).unwrap().connection.isns() }
    pub fn close_reason(
        &self,
        id: ConnectionId,
    ) -> Result<Option<crate::CloseReason>, EndpointError> {
        Ok(self.slot(id)?.connection.close_reason())
    }
    // Observe an existing connection without transferring ownership.
    pub fn connection_id(&self, tuple: Tuple) -> Option<ConnectionId> {
        self.scoped_connection_id(ScopedTuple::unscoped(tuple))
    }
    /// The sequence number of the peer's first octet of data and the next one expected, wherever
    /// the connection is now. `None` before the peer's SYN.
    #[cfg(feature = "arrival-log")]
    pub fn receive_numbers(&self, id: ConnectionId) -> Option<(u32, u32)> {
        let connection = &self.slot(id).ok()?.connection;
        let first = connection.irs()?.wrapping_add(1).0;
        let slot = id.index() as u32;
        let next = match self.fast_path_slot_hot(slot) {
            Some(hot) if hot.fast_ok() || self.fast_path_slot_sync_pending(slot) => hot.rcv_nxt,
            _ => connection.batch_rcv_nxt().0,
        };
        Some((first, next))
    }

    /// First sequence number discarded from the top of the receive queue since the last call.
    #[cfg(feature = "arrival-log")]
    pub fn take_pruned_from(&mut self, id: ConnectionId) -> Option<u32> {
        self.retained_slot_mut(id).ok()?.connection.cold.pruned_from.take()
    }

    /// Contiguous early data starting at `seq`.
    #[cfg(feature = "arrival-log")]
    pub fn early_octets(&self, id: ConnectionId, seq: u32) -> u32 {
        self.slot(id).map_or(0, |s| s.connection.receive_queue().early_octets(Seq(seq)))
    }

    /// The end of the last run still waiting for a gap to be filled.
    #[cfg(feature = "arrival-log")]
    pub fn early_end(&self, id: ConnectionId) -> Option<u32> {
        self.slot(id).ok()?.connection.receive_queue().out_of_order_end().map(|s| s.0)
    }

    /// The sequence number of the first octet that the general path has yet to send, and how many
    /// there are.
    #[cfg(feature = "arrival-log")]
    pub fn unsent_numbers(&self, id: ConnectionId) -> Option<(u32, usize)> {
        let (first, unsent) = self.slot(id).ok()?.connection.unsent();
        Some((first.0, unsent))
    }

    /// `connection_id` for a scoped identity: identical link-local tuples on
    /// two links name two connections.
    pub fn scoped_connection_id(&self, tuple: ScopedTuple) -> Option<ConnectionId> {
        self.tuples
            .find(self.hash(tuple), tuple, &self.slots)
            .map(|index| self.id(index))
    }

    // Connections reclaimed so far. State kept per connection outside the
    // endpoint need be checked for reclaimed generations only when this has
    // changed.
    pub fn reclaimed(&self) -> u64 {
        self.reclaimed
    }

    /// The connections reclaimed since `reclaimed` was `since`, oldest
    /// first. None once more than `max_connections` have been: the endpoint
    /// keeps no more, and the caller checks its state per connection
    /// (`connection_exists`) instead, a pass that many reclaims pay for.
    pub fn reclaimed_since(&self, since: u64) -> Option<impl Iterator<Item = ConnectionId> + '_> {
        debug_assert!(since <= self.reclaimed);
        let count = self.reclaims.len() as u64;
        (self.reclaimed.checked_sub(since)? <= count)
            .then(|| (since..self.reclaimed).map(move |n| self.reclaims[(n % count) as usize]))
    }

    // Includes released records retained for final output, such as a reset
    // still to send; a released connection's TIME-WAIT is a record, not a
    // connection.
    pub fn connection_exists(&self, id: ConnectionId) -> bool {
        self.retained_slot(id).is_ok()
    }

    /// Whether `id` still exists and currently owns its 4-tuple mapping in the
    /// endpoint. Returns `false` for reclaimed connections, TIME-WAIT slots
    /// superseded by reuse, and closed connections unmapped while waiting in an
    /// accept queue or pending release.
    #[inline]
    pub fn connection_owns_tuple(&self, id: ConnectionId) -> bool {
        self.retained_slot(id).is_ok_and(|slot| slot.mapped)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.6
    //# Otherwise, return "error: connection does not exist".
    pub fn state(&self, id: ConnectionId) -> Result<State, EndpointError> {
        Ok(self.slot(id)?.connection.state())
    }
    #[inline(always)]
    pub(crate) fn output_gso_max_segments(&self) -> u16 {
        self.reservations
            .first()
            .and_then(|r| r.gso)
            .map_or(0, |g| g.max_segments.min(usize::from(u16::MAX)) as u16)
    }

    pub fn transport_info(&self, id: ConnectionId) -> Result<crate::TransportInfo, EndpointError> {
        let slot = self.slot(id)?;
        let mut info = slot.connection.transport_info_at(self.now);
        if let Some(hot) = self.hot_fast_path.get(id.slot)
            && hot.has_flight()
        {
            let extra_ticks = self.now.saturating_sub(slot.connection.now_instant());
            if extra_ticks != 0 {
                let extra_us = self.config.connection.timebase.us_from_ticks(extra_ticks);
                info.busy_time_us = info.busy_time_us.saturating_add(extra_us);
            }
        }
        Ok(info)
    }

    pub fn acknowledged(&self, id: ConnectionId) -> Result<u64, EndpointError> {
        let cold = self.slot(id)?.connection.acknowledged();
        Ok(self.fast_path_live_acknowledged(id.slot, cold))
    }
    pub fn release(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        let state = self.slot(id)?.connection.state();
        if !matches!(state, State::Closed | State::TimeWait) {
            return Err(Error::InvalidState.into());
        }
        let slot = self.slot_mut_even_parked(id)?;
        let charge = slot.connection.cold.tx_timestamps.storage_bytes()
            + slot.connection.cold.rx_timestamps.storage_bytes();
        slot.connection.cold.tx_timestamps = Default::default();
        slot.connection.cold.rx_timestamps = Default::default();
        slot.connection.has_tx_timestamps = false;
        slot.connection.has_rx_timestamps = false;
        // Nothing reads a released connection: what it received goes now,
        // not after a reset the device may hold back (refresh settles it).
        let ends = state == State::Closed;
        if ends {
            slot.connection.discard_receive();
            slot.has_reserve = false;
        }
        let parent = slot.listener.take();
        let (at, waits) = (slot.child_at, slot.accepted_ready);
        slot.released = true;
        self.events.remove(id.slot);
        // A released connection writes no more. A reset that is still to leave needs no memory.
        if ends { self.budget.end_reserve(); }
        self.stop_memory_wait(id.slot);
        self.uncharge(charge);
        if let Some(parent) = parent {
            self.unlink_child(parent, id, at, waits);
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.5
        //# Delete the
        //# TCB, enter CLOSED state, and return.

        self.refresh(id.slot);
        Ok(())
    }
    /// Whether `next_event` may return an event. False guarantees that it
    /// returns None until another call changes the endpoint. True may still
    /// give None: a queued connection may have nothing left to report.
    pub fn has_events(&self) -> bool {
        !self.events.is_empty() || !self.passive_errors.is_empty() || !self.advice.is_empty()
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //# There MUST be a mechanism for reporting soft TCP error conditions to
    //# the application (MUST-47).

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //# However, the conditions that are reported asynchronously to the application MUST include:

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1
    //# In providing interprocess communication facilities, the TCP
    //# implementation must not only accept commands, but must also return
    //# information to the processes it serves.  The latter consists of:
    //#
    //# (a)  general information about a connection (e.g., interrupts, remote
    //#      close, binding of unspecified remote socket).
    //#
    //# (b)  replies to specific user commands indicating success or various
    //#      types of failure.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
    //# *  Excessive retransmissions (see Section 3.8.3)
    pub fn next_event(&mut self) -> Option<Event> {
        self.next_event_with_state(|events, _| events)
    }

    /// Inspect the stream that raised a notification while its slot is in
    /// hand. An embedding can check reader and writer interest at this point.
    #[inline]
    pub fn next_event_with_state<C>(
        &mut self,
        connection: impl FnOnce(ConnectionEvents, StreamState<'_>) -> C,
    ) -> Option<Event<C>> {
        if let Some((listener, tuple, error)) = self.passive_errors.pop_front() {
            return Some(Event::PassiveError {
                listener,
                tuple,
                error,
            });
        }
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
        //# (b)  When the number of transmissions of the same segment reaches or
        //#      exceeds threshold R1, pass negative advice (see Section 3.3.1.4
        //#      of [19]) to the IP layer, to trigger dead-gateway diagnosis.

        // Traceability limitation: RouteAdvice supplies the core boundary; actual
        // gateway diagnosis belongs to the IP layer.
        if let Some(index) = self.advice.pop() {
            return Some(Event::RouteAdvice(
                self.slots[index].as_ref().unwrap().connection.tuple(),
            ));
        }
        // A connection whose output is reserved reports its events as any
        // other: what they tell of (data to read, room to write, a state
        // reached) is the application's to act on now, its wire work alone
        // waiting for the reservation's end.
        while let Some(index) = self.events.pop() {
            if index >= self.config.max_connections {
                let slot = index - self.config.max_connections;
                let listener = self.listeners[slot].as_ref()?;
                if listener.closing || listener.pending.is_empty() {
                    continue;
                }
                return Some(Event::Acceptable(ListenerId {
                    slot,
                    generation: self.listener_generations[slot],
                }));
            }
            let slot = self.slots[index].as_mut()?;
            if slot.released || slot.listener.is_some() {
                continue;
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
            //# SHOULD make the information available to the application (SHLD-25).

            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.8
            //# However, an application program that does not want to receive such
            //# ERROR_REPORT calls SHOULD be able to effectively disable these calls
            //# (SHLD-20).
            if let Some(events) = slot
                .connection
                .take_reported_events(self.config.error_reports)
            {
                return Some(Event::Connection(
                    ConnectionId {
                        slot: index,
                        generation: slot.generation,
                    },
                    connection(events, StreamState {
                        connection: &slot.connection,
                        pool: &self.tx_pool,
                    }),
                ));
            }
        }
        None
    }

    pub fn oversized_control_replies(&self) -> u64 {
        self.oversized_control
    }
    pub fn undeliverable_control_replies(&self) -> u64 {
        self.undeliverable_control
    }
    pub fn listen_overflows(&self) -> u64 {
        self.listen_overflows
    }
    pub fn drop_counts(&self) -> crate::DropCounts {
        self.drops.counts()
    }
    pub fn drops_mut(&mut self) -> &mut crate::DropRecorder {
        &mut self.drops
    }
    pub fn drops(&self) -> &crate::DropRecorder {
        &self.drops
    }
    pub fn checksum_errors(&self) -> u64 {
        self.checksum_errors
    }
    pub fn listen_drops(&self) -> u64 {
        self.listen_drops
    }
    pub fn memory_throttled_writes(&self) -> u64 {
        self.memory_throttled_writes
    }
    pub fn tx_chunk_refusals(&self) -> u64 {
        u64::from(self.tx_pool.refusals)
    }
    pub fn time_wait_connections(&self) -> usize {
        debug_assert_eq!(
            self.time_wait_slots,
            self.occupied
                .iter()
                .filter(|&index| self.slots[index]
                    .as_ref()
                    .is_some_and(|slot| slot.connection.state() == State::TimeWait))
                .count()
        );
        self.time_wait_slots + self.time_wait.len()
    }

    #[inline]
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut earliest = self.first_connection_deadline().map(|(time, _)| time);
        if self.time_wait.len() != 0
            && let Some(tw) = self.wheel.next_expiry()
        {
            earliest = Some(earliest.map_or(tw, |best| best.min(tw)));
        }
        if !self.unattempted_reservations.is_empty() {
            earliest = self.next_unattempted_reservation_deadline(earliest);
        }
        earliest
    }

    #[cold]
    #[inline(never)]
    fn next_unattempted_reservation_deadline(
        &self,
        mut earliest: Option<Instant>,
    ) -> Option<Instant> {
        for index in self.unattempted_reservations.iter() {
            if let Some(r) = self.reservations[index].current.as_ref()
                && let Some(id) = r.packet.connection
                && let Ok(slot) = self.retained_slot(id)
                && let Some(departure) = r.departure.as_ref()
                && let Some(d) = slot.connection.reserved_pacing_deadline(self.now, departure)
            {
                earliest = Some(earliest.map_or(d, |best| best.min(d)));
            }
        }
        earliest
    }

    #[inline(always)]
    pub fn has_output_reservations(&self) -> bool {
        self.free_reservations != self.reservations.len()
    }
    pub fn has_pending_output(&self) -> bool {
        self.has_output_reservations()
            || !self.output.is_empty()
            || self.stateless_pending()
            || !self.cleanup.is_empty()
    }
    fn stateless_pending(&self) -> bool {
        !self.control.is_empty() || self.time_wait.has_output()
    }
    pub fn has_queued_output(&self) -> bool {
        let lane_free = |owner| {
            self.reservation_of(owner).is_none_or(|index| {
                self.reservations[index]
                    .current
                    .as_ref()
                    .is_some_and(|r| r.attempt.is_none())
            })
        };
        self.ready_connections().next().is_some()
            || self.stateless_pending() && lane_free(None)
            || !self.cleanup.is_empty()
    }
    /// The local buffer thresholds or, while sharing memory, the group's configured thresholds.
    /// These values exclude adjustments for a member's slack and current reserves.
    pub fn buffer_memory(&self) -> crate::BufferMemory {
        self.budget.group_limits().unwrap_or_else(|| self.config.buffer_memory())
    }

    pub fn buffer_bytes(&self) -> usize {
        self.budget.charged() - self.tx_pool_charged + self.tx_pool.storage_bytes()
    }

    fn recount_charged_bytes(&self) -> usize {
        let mut connections = 0usize;
        for slot in self.slots.iter().flatten() {
            slot.connection.check_charge();
            connections += slot.connection.buffer_charge();
        }
        let tx_storage = self.tx_pool.storage_bytes();
        assert!(
            self.tx_pool_charged >= tx_storage,
            "tx_pool_charged {} below storage {}",
            self.tx_pool_charged,
            tx_storage
        );
        let reservations = if self.reservations.is_empty() {
            0
        } else {
            let base = self
                .config
                .output_reservations_charge(self.reservations.len(), 0, None)
                .expect("enabled reservations charge fits");
            let shared: usize = self
                .reservations
                .iter()
                .map(|s| s.shared.capacity() * core::mem::size_of::<crate::Payload>())
                .sum();
            base + shared
        };
        let fast_open = if self.fast_open.is_some() {
            crate::fast_open::FastOpen::allocation_bytes()
        } else {
            0
        } + self.fast_open_credentials.allocation_bytes();
        connections + self.tx_pool_charged + self.tx_pool.kept_bytes() + reservations + fast_open + self.embedding_charge
    }

    /// What this endpoint has taken from the limit that its group shares.
    #[doc(hidden)]
    pub fn buffer_share(&self) -> usize {
        self.budget.share_bytes()
    }

    /// Goes on with the room that another member of the group took for a packet it handed over
    /// ([`crate::SharedBufferMemory::take_packet`]). For a frame before it is received, so that one that is kept is
    /// paid for already, and for a copy once it is freed.
    pub fn take_over_packet(&mut self, taken: usize) {
        self.budget.take_over(taken, true);
    }

    /// [`Self::take_over_packet`] for room that was taken in the same way, but not for a packet: for what this endpoint
    /// needs from the start, before [`Self::share_buffer_memory`].
    pub fn take_over_room(&mut self, taken: usize) {
        self.budget.take_over(taken, false);
    }

    /// Counts again what is charged, and panics if the count differs or passes the limit.
    #[doc(hidden)]
    pub fn assert_charge_balanced(&self, adapter_charged: usize, burst_active: bool) {
        assert_eq!(
            self.budget.sockets_local(),
            self.slots.iter().flatten().count(),
            "budget socket count drift"
        );
        let reserves = self.slots.iter().flatten().filter(|slot| slot.has_reserve).count();
        assert_eq!(self.budget.reserved(), self.budget.reserve_for(reserves), "reserves of {reserves} connections");
        if !burst_active {
            assert_eq!(self.budget.promised_bytes(), 0, "dangling burst promise after step");
        }
        assert!(
            self.budget.allocated() <= self.budget.high(self.config.max_buffer_bytes),
            "{} octets charged at a limit of {}",
            self.budget.allocated(),
            self.budget.high(self.config.max_buffer_bytes)
        );
        let recounted = self.recount_charged_bytes() + adapter_charged;
        assert_eq!(
            self.budget.charged(),
            recounted,
            "budget charged {} != recounted {} (adapter {})",
            self.budget.charged(),
            recounted,
            adapter_charged
        );
    }

    /// Charges `bytes` for what the embedding program holds, or as many of them as there is room for. To
    /// know beforehand it uses [`Self::take`] and [`Self::settle_embedding`].
    pub fn set_embedding_charge(&mut self, bytes: usize) {
        let more = bytes.saturating_sub(self.embedding_charge);
        self.want_rest(more);
        let most = self.embedding_charge.saturating_add(self.room(false));
        let taken = self.take(more);
        let taken = taken.unwrap_or_else(|| self.take_rest(false));
        self.settle_embedding(taken, bytes.min(most));
    }

    /// Charges `bytes` that the embedding program holds for as long as this endpoint is there, and that
    /// [`Self::set_embedding_charge`] doesn't change. False if there is no room for them. Connections
    /// share what that leaves of the limit, in a group what all members' leave.
    pub fn charge_fixed(&mut self, bytes: usize) -> bool {
        let Some(taken) = self.take_first(bytes) else { return false };
        self.settle(taken, 0, bytes);
        self.fixed_bytes += bytes;
        self.budget.count_fixed(bytes);
        true
    }

    /// Ends a [`Self::take`] for what the embedding program holds: that's `bytes` by now.
    pub fn settle_embedding(&mut self, taken: Taken, bytes: usize) {
        let old = core::mem::replace(&mut self.embedding_charge, bytes);
        self.settle(taken, old, bytes);
    }
    #[inline(always)]
    pub fn memory_pressure(&self) -> bool {
        self.budget.under_pressure()
    }
    pub fn share_buffer_memory(
        &mut self,
        shared: &crate::SharedBufferMemory,
        owner: usize,
    ) -> Result<(), EndpointError> {
        self.begin_sharing_buffer_memory(shared, owner)?;
        self.finish_sharing_buffer_memory();
        Ok(())
    }
    /// Like [`Self::share_buffer_memory`], but keep advances disabled while building this member's
    /// stores. Call [`Self::finish_sharing_buffer_memory`] once construction has succeeded. Dropping
    /// the endpoint on error gives back its share without ever enabling advances.
    pub fn begin_sharing_buffer_memory(
        &mut self,
        shared: &crate::SharedBufferMemory,
        owner: usize,
    ) -> Result<(), EndpointError> {
        // Nothing that is only taken in advance has to fit.
        self.settle_tx_pool_charge();
        self.budget.begin_share(shared, owner, self.now, self.arena_table_reserve())?;
        self.budget.count_fixed(self.fixed_bytes);
        if !self.memory_waiters.is_empty() {
            self.budget.set_waiting(true);
        }
        self.wake_memory_waiters();
        Ok(())
    }
    /// Marks a member built with [`Self::begin_sharing_buffer_memory`] ready for advances.
    pub fn finish_sharing_buffer_memory(&mut self) {
        self.budget.finish_share();
    }
    /// Releases the connections and their buffers before the embedding program drops its device.
    /// Only for shutdown. The endpoint still owns its stores and its share until it is dropped or
    /// consumed by [`Self::take_buffer_share`].
    pub fn free_buffers(&mut self) {
        drop(self.end_ingress());
        for slot in &mut self.reservations {
            slot.clear(&mut self.tx_pool);
        }
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Some(mut slot) = slot.take() {
                self.memory_waiters.remove(index);
                slot.connection.release_send_chunks(&mut self.tx_pool);
            }
        }
        self.tx_pool.release_tail();
        self.tx_pool.shrink();
    }
    /// Leaves the group while keeping this endpoint live. Returns false without a group or if
    /// the local limit cannot cover the endpoint's charges and reserves.
    pub fn leave_buffer_memory(&mut self) -> bool {
        if !self.budget.in_group() { return false; }
        // Moving a live member must leave room for its first segments and arena growth.
        // buffer_bytes counts chunks still on the device and excludes the unused pool advance.
        let needed = self.buffer_bytes().checked_add(self.budget.promised_bytes())
            .and_then(|n| n.checked_add(self.reserve_bytes()))
            .and_then(|n| n.checked_add(self.arena_table_reserve()));
        if needed.is_none_or(|n| n > self.config.max_buffer_bytes) {
            return false;
        }
        self.settle_tx_pool_charge();
        let left = self.budget.leave_group_but(self.now, self.fixed_bytes, 0);
        debug_assert!(left);
        self.wake_memory_waiters();
        left
    }
    /// Destroys the endpoint and hands its share to the embedding program. Returns `None` without
    /// a group. Free the remaining stores and drop the device before dropping the share or calling
    /// [`crate::LeavingShare::leave`]. There is no need to call [`Self::free_buffers`] first.
    ///
    /// To keep using the endpoint, use [`Self::leave_buffer_memory`] instead.
    /// ```compile_fail,E0382
    /// fn rejoin(mut ep: ntcp::Endpoint, smaller: &ntcp::SharedBufferMemory) {
    ///     assert!(ep.charge_fixed(512));
    ///     drop(ep.take_buffer_share());
    ///     ep.share_buffer_memory(smaller, 0).unwrap();
    /// }
    /// ```
    pub fn take_buffer_share(mut self) -> Option<crate::LeavingShare> {
        self.free_buffers();
        self.detach_buffer_share()
    }

    // Only during destruction, after the last connection and tail have released their chunks.
    // Detaching replaces the budget and source, so the endpoint must never be used again.
    fn detach_buffer_share(&mut self) -> Option<crate::LeavingShare> {
        if !self.budget.in_group() { return None; }
        let chunks = self.tx_pool.take_held();
        let budget = core::mem::replace(&mut self.budget, crate::memory::Budget::new());
        Some(crate::LeavingShare { budget, fixed: self.fixed_bytes, now: self.now, chunks })
    }
    /// Whether this endpoint waits for memory or its group is under pressure.
    #[inline]
    pub fn short_of_memory(&self) -> bool { self.budget.under_pressure() || !self.memory_waiters.is_empty() }
    /// Whether that was so at any time since the last call.
    #[inline]
    pub fn take_short_of_memory(&mut self) -> bool { self.budget.take_refused() || self.short_of_memory() }
    /// The same for any member of the group.
    #[cold]
    pub fn group_short_of_memory(&self) -> bool { self.budget.under_pressure() || self.budget.has_group_waiters() }
    #[inline(always)]
    pub fn poll_shared_memory(&mut self) -> bool {
        if !self.budget.poll_returns() {
            return false;
        }
        self.wake_memory_waiters();
        true
    }
    #[inline]
    pub fn take_memory_returned(&mut self) -> bool {
        if self.budget.owns_share() {
            self.settle_tx_pool_charge();
            self.return_unused_room();
        }
        self.budget.take_returned()
    }
    pub fn memory_counters(&self) -> crate::MemoryCounters {
        let (pressures, ticks) = self.budget.pressure_totals(self.now);
        crate::MemoryCounters {
            buffer_bytes: self.buffer_bytes(),
            memory_pressure: self.budget.under_pressure(),
            memory_pressures: pressures,
            memory_pressure_us: self.config.connection.timebase.us_from_ticks(ticks),
            memory_throttled_writes: self.memory_throttled_writes,
            memory_refused_opens: self.memory_refused_opens,
            memory_refused_growths: self.memory_refused_growths,
            ledger_split_refusals: self.ledger_split_refusals,
            prune_called: self.receive_memory.prune_called,
            rcv_pruned: self.receive_memory.rcv_pruned,
            ofo_pruned: self.receive_memory.ofo_pruned,
            rcv_collapsed: self.receive_memory.rcv_collapsed,
            rcv_queue_drops: self.receive_memory.rcv_queue_drops,
            ofo_drops: self.receive_memory.ofo_drops,
        }
    }
    #[inline(always)]
    pub fn advance_clock(&mut self, now: Instant) -> Result<(), EndpointError> {
        self.clock(now)
    }

    #[inline(always)]
    pub fn on_timeout(&mut self, now: Instant, budget: usize) -> Result<bool, EndpointError> {
        if now != self.now || budget == 0 {
            return self.on_timeout_pass(now, budget);
        }
        // O(1) idle fast check against the wheel's conservative lower bound.
        if !matches!(self.timer_turn, TimerTurn::Owner(_))
            && now < self.deadlines.earliest_possible()
            && self.time_wait.len() == 0
        {
            debug_assert!(self.wheel.next_expiry().is_none());
            return Ok(false);
        }
        self.on_timeout_at_clock(now, budget)
    }

    #[inline(never)]
    fn on_timeout_at_clock(&mut self, now: Instant, budget: usize) -> Result<bool, EndpointError> {
        self.publish_timer_turn();
        if self.deadlines.due_by(now).is_none() {
            if self.time_wait.len() == 0 {
                debug_assert!(self.wheel.next_expiry().is_none());
                return Ok(false);
            }
            if self.wheel.idle(now) {
                self.wheel.finish(now);
                return Ok(false);
            }
        }
        self.on_timeout_pass(now, budget)
    }

    #[inline(never)]
    fn on_timeout_pass(&mut self, now: Instant, budget: usize) -> Result<bool, EndpointError> {
        self.clock(now)?;
        self.publish_timer_turn();
        let mut drained = false;
        for _ in 0..budget {
            let connection = self.deadlines.due_by(now);
            if self.time_wait.len() != 0
                && let Some((index, expiry)) = self.wheel.due(now)
                && connection.is_none_or(|(first, _)| expiry < first)
            {
                if self.time_wait.record(index).deadline > now {
                    self.time_wait.refile(index, &mut self.wheel);
                    continue;
                }
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
                //# If the time-wait timeout expires on a connection, delete the TCB,
                //# enter the CLOSED state, and return.
                self.remove_time_wait(index);
                continue;
            }
            let Some((_, index)) = connection else {
                drained = true;
                break;
            };
            let suppress_fast_path = (self.fast_path_active != 0
                && self.hot_fast_path[index].fast_ok()
                && (self.hot_fast_path[index].has_flight() || !self.fast_path_owes_since_entry(index)))
                || (self.fast_path_sync_pending != 0
                    && self.fast_path_cold_meta.get(index).is_some_and(|m| m.sync_pending));
            if suppress_fast_path {
                if let Some(slot) = self.slots[index].as_mut() {
                    slot.connection.fast_path_clear_satisfied_ack_deadline();
                    let next = slot.deadline();
                    self.deadlines.set(index, next);
                    if next.is_none_or(|d| d > now) {
                        continue;
                    }
                } else {
                    self.deadlines.set(index, None);
                    continue;
                }
                // The timers of a parked connection are the adapter's, too.
                if self.hot_fast_path[index].has_flight() || self.fast_path_slot_sync_pending(index as u32) {
                    self.deadlines.set(index, None);
                    continue;
                }
            }
            if !self.fast_path_ensure_cold_slot_with_reason(
                index,
                crate::FastPathExitReason::EndpointColdTimer,
            ) {
                // The handover sets the timers of a parked slot again.
                self.deadlines.set(index, None);
                continue;
            }
            self.with_owner_turn_cold(self.id(index), |endpoint, finish| -> Result<(), EndpointError> {
                let slot = endpoint.slots[index].as_mut().unwrap();
                let retry = slot.memory_retry.is_some_and(|deadline| deadline <= now);
                if !retry
                    || slot
                        .connection
                        .next_deadline()
                        .is_some_and(|deadline| deadline <= now)
                {
                    slot.connection.timeout(now)?;
                }
                if retry {
                    endpoint.retry_memory(index);
                }
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
                //# If the time-wait timeout expires on a connection, delete the TCB,
                //# enter the CLOSED state, and return.

                // Traceability limitation: Released TIME-WAIT connections are reclaimed on
                // expiry; unreleased terminal handles retain storage until release.
                endpoint.refresh_in_turn(index, finish);
                Ok(())
            })?;
        }
        // Every bucket up to `now` ran: timers filed from now on are placed
        // against it.
        if drained {
            self.deadlines.forward(now);
            self.wheel.finish(now);
        }
        self.publish_timer_turn();
        Ok(self.deadlines.due_by(now).is_some()
            || self.wheel.next_expiry().is_some_and(|at| at <= now))
    }

    pub fn enable_shared_output(&mut self, max_segments: usize) -> Result<(), EndpointError> {
        if max_segments == 0
            || max_segments > Self::MAX_SHARED_SEGMENTS
            || max_segments > self.config.connection.send_capacity
            || self.reservations.is_empty()
        {
            return Err(Error::InvalidArgument.into());
        }
        if self.reservations.iter().any(|s| s.current.is_some()) {
            return Err(EndpointError::OutputReserved);
        }
        if self
            .reservations
            .iter()
            .all(|s| s.shared.capacity() >= max_segments)
        {
            return Ok(());
        }
        let needed = self
            .reservations
            .len()
            .checked_mul(max_segments)
            .and_then(|n| n.checked_mul(core::mem::size_of::<crate::Payload>()))
            .ok_or(Error::NoMemory)?;
        self.want(needed);
        self.with_room(|endpoint, room| {
            if needed > room {
                return Err(Error::NoMemory.into());
            }
            let mut staged = reserved_vec(endpoint.reservations.len())?;
            let mut charge = 0usize;
            for _ in &endpoint.reservations {
                let v: Vec<crate::Payload> = reserved_vec(max_segments)?;
                charge = charge
                    .checked_add(v.capacity() * core::mem::size_of::<crate::Payload>())
                    .ok_or(Error::NoMemory)?;
                staged.push(v);
            }
            if charge > room {
                return Err(Error::NoMemory.into());
            }
            let mut old = 0;
            for (slot, payload) in endpoint.reservations.iter_mut().zip(staged) {
                old += slot.shared.capacity() * core::mem::size_of::<crate::Payload>();
                slot.shared = payload;
            }
            Ok(((), old, charge))
        })
    }

    /// Installs a source before opening connections. The provider pays for the candidate's cache
    /// until the endpoint accepts it. On refusal the previous source stays installed. On success
    /// the old cache is freed before the endpoint takes responsibility for the new one, whose
    /// allowance for empty chunks counts as fixed storage until the source goes.
    pub fn enable_tx_chunk_source(
        &mut self,
        source: Box<dyn ntcp_buffer::TxChunkSource>,
    ) -> Result<(), EndpointError> {
        if self.tx_pool.live() != 0
            || self.tx_pool.arena().held() != 0
            || self.slots.iter().any(Option::is_some)
            || self.reservations.iter().any(|s| s.current.is_some())
        {
            return Err(Error::InvalidState.into());
        }
        let (old, new) = (self.tx_pool.kept_bytes(), source.kept_bytes());
        let taken = self.take_first(new.saturating_sub(old)).ok_or(Error::NoMemory)?;
        // The old cache is freed before its allowance can be used for the new source or returned.
        self.tx_pool = TxPool::new(source);
        self.fixed_bytes = self.fixed_bytes - old + new;
        if new < old {
            self.budget.release_fixed(old - new);
        } else {
            self.budget.count_fixed(new - old);
        }
        self.settle(taken, old, new);
        self.settle_tx_pool_charge();
        Ok(())
    }

    pub fn poll_reserved_transmit_shared_for(
        &mut self,
        now: Instant,
        id: ConnectionId,
        out: &mut [u8],
        payload: &mut Vec<crate::Payload>,
        budget: usize,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        payload.clear();
        if payload.capacity() == 0
            || self
                .reservations
                .iter()
                .any(|s| s.shared.capacity() < payload.capacity())
        {
            return Err(Error::InvalidArgument.into());
        }
        let polled =
            self.poll_reserved_selected(now, out, budget, Some(id), true, Some(payload), None)?;
        self.polled(polled)
    }

    pub fn enable_output_reservations(&mut self) -> Result<(), EndpointError> {
        self.enable_output_reservations_with_capacity(1)
    }
    pub fn enable_output_reservations_with_capacity(
        &mut self,
        count: usize,
    ) -> Result<(), EndpointError> {
        self.enable_output_reservations_with_packet_bytes(count, usize::MAX, None)
    }
    pub fn enable_output_reservations_with_gso(
        &mut self,
        count: usize,
        limits: crate::GsoLimits,
    ) -> Result<(), EndpointError> {
        self.enable_output_reservations_with_packet_bytes(count, usize::MAX, Some(limits))
    }

    pub fn enable_output_reservations_with_packet_bytes(
        &mut self,
        count: usize,
        packet_bytes: usize,
        gso: Option<crate::GsoLimits>,
    ) -> Result<(), EndpointError> {
        let mut min_send_budget = self
            .slots
            .iter()
            .flatten()
            .map(|slot| slot.cookie_min_send_budget)
            .fold(self.config.connection.minimum_send_budget(), u16::max);
        if self.tw_ts_connections > 0 {
            min_send_budget = min_send_budget.max(32);
        } else if self.time_wait.len() != 0 {
            min_send_budget = min_send_budget.max(20);
        }
        if gso.is_some_and(|limits| {
            limits.max_bytes == 0
                || limits.max_bytes > u32::MAX as usize / 2
                || limits.max_segments < 2
                || limits.max_segments > limits.max_bytes
        }) || packet_bytes < usize::from(min_send_budget)
        {
            return Err(Error::InvalidArgument.into());
        }
        if self.reservations.iter().any(|slot| slot.current.is_some()) {
            return Err(EndpointError::OutputReserved);
        }
        if count == 0 || count > self.config.max_connections.saturating_add(1) {
            return Err(Error::InvalidArgument.into());
        }
        let size = packet_bytes.min(self.config.connection.send_ip_payload_limit as usize);
        if !self.reservations.is_empty() {
            return if count == self.reservations.len()
                && self.reservations[0].gso == gso
                && self.reservations[0].packet_bytes == size
            {
                Ok(())
            } else {
                Err(Error::InvalidArgument.into())
            };
        }
        let charge = self
            .config
            .output_reservations_charge(count, packet_bytes, gso)
            .ok_or(Error::NoMemory)?;
        self.want(charge);
        self.with_room(|endpoint, room| {
            if charge > room {
                return Err(Error::NoMemory.into());
            }
            endpoint.make_output_reservations(count, size, gso)?;
            Ok(((), 0, charge))
        })
    }

    fn make_output_reservations(
        &mut self,
        count: usize,
        size: usize,
        gso: Option<crate::GsoLimits>,
    ) -> Result<(), EndpointError> {
        let mut owners = reserved_vec(self.slots.len())?;
        owners.resize(self.slots.len(), None);
        let unattempted = ReadyQueue::new(count).map_err(|_| Error::NoMemory)?;
        let mut slots = reserved_vec(count)?;
        for index in 0..count {
            let mut slot = crate::output_reservation::OutputReservation::new();
            slot.index = index;
            slot.packet_bytes = size;
            slot.parts = reserved_vec(RESERVATION_INITIAL_PARTS)?;
            slot.gso = gso;
            slot.checksum_partial = self.config.connection.tcp_checksum_offload;
            slots.push(slot);
        }
        self.reservations = slots;
        self.reservation_owners = owners;
        self.stateless_reservation = None;
        self.stateless_reservation_listener = None;
        self.free_reservations = count;
        self.unattempted_reservations = unattempted;
        Ok(())
    }

    fn current_attempt_reservation(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<&crate::output_reservation::ReservedOutput> {
        self.reservations
            .get(attempt.reservation)?
            .current
            .as_ref()
            .filter(|r| r.attempt == Some(attempt))
    }

    fn abandon_reservation_for(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<&crate::output_reservation::ReservedOutput> {
        self.reservations
            .get(attempt.reservation)?
            .current
            .as_ref()
            .filter(|r| r.abandon_attempt == attempt)
    }

    fn cancel_reserved_tx_timestamp(owner: &mut Connection, token: Option<TxTimestampToken>) {
        if let Some(token) = token {
            for source in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
                owner
                    .cold
                    .tx_timestamps
                    .cancel_transmit(token.stream_range(), source);
            }
        }
    }

    pub fn transmit_segmentation(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<crate::TransmitSegmentation> {
        self.current_attempt_reservation(attempt)?.departure?.segmentation
    }

    pub fn prepare_transmit_group(
        &mut self,
        attempt: crate::TransmitAttempt,
        limits: crate::TransmitGroupLimits,
    ) -> Result<Option<crate::TransmitGroup>, EndpointError> {
        let index = attempt.reservation;
        let Some(slot) = self.reservations.get(index) else {
            return Ok(None);
        };
        let Some(r) = slot
            .current
            .as_ref()
            .filter(|r| r.attempt == Some(attempt) && !slot.is_shared())
        else {
            return Ok(None);
        };
        let (Some(id), Some(d)) = (r.packet.connection, r.departure) else {
            return Ok(None);
        };
        let Some(s) = d.segmentation else {
            return Ok(None);
        };
        let flags = s.terminal_flags;
        let owner = &self.retained_slot(id)?.connection;
        let original =
            wire::parse_unchecked(r.packet.ip, &slot.header[..slot.header_len]).map_err(Error::Wire)?;
        // The aggregate must split into exactly the segments scalar polling
        // emits from here: full-sized at the current path limit but for the
        // reservation's short last one, with the same flags and options.
        // SYN and URG have per-segment meaning a header template cannot
        // carry; GSO selection never sets them. FIN, like PSH, belongs to the
        // last segment.
        //= https://www.rfc-editor.org/rfc/rfc9768#section-3.3.4
        //# Another way could be to allow TSO only as long as the CWR flag in the TCP header is not set -- at the cost of more processing overhead while the ACE field has this bit set.
        if d.syn
            || flags & (wire::SYN | wire::RST | wire::URG) != 0
            || r.emitted_bytes != s.segment_payload_len
            || r.offset % s.segment_payload_len != 0
            || owner.path_payload_limit() < s.tcp_header_len + s.segment_payload_len
            || (owner.is_accecn() || (!limits.allow_cwr && r.offset == 0)) && flags & wire::CWR != 0
            || !limits.allow_options && !original.raw_options.is_empty()
        {
            return Ok(None);
        }
        let remaining = s
            .payload_len
            .checked_sub(r.offset)
            .ok_or(Error::InvalidArgument)?;
        let size = s.segment_payload_len;
        let mut segments = remaining.div_ceil(size).min(limits.max_segments).min(
            if remaining <= limits.max_bytes {
                usize::MAX
            } else {
                limits.max_bytes / size
            },
        );
        // Without PSH (and FIN) support the final segment stays scalar.
        if !limits.allow_psh && flags & (wire::PSH | wire::FIN) != 0 && segments * size >= remaining
        {
            segments = segments.saturating_sub(1);
        }
        if segments < 2 {
            return Ok(None);
        }
        let bytes = (segments * size).min(remaining);
        // Every acceptance check of every segment, before issuing a token the
        // backend may submit as one indivisible object.
        owner.validate_reserved_group(self.now, &d, r.offset, bytes)?;
        let token = crate::TransmitGroup(self.reservations[index].token()?);
        let r = self.reservations[index].current.as_mut().unwrap();
        r.group = Some(crate::output_reservation::PreparedGroup {
            token,
            segments,
            bytes,
        });
        // A private attempt identity keeps every held-output barrier.
        r.attempt = Some(token.0);
        r.abandon_attempt = token.0;
        Ok(Some(token))
    }

    pub fn transmit_group(
        &self,
        token: crate::TransmitGroup,
    ) -> Option<crate::TransmitGroupView<'_>> {
        let slot = self.reservations.get(token.0.reservation)?;
        let r = slot.current.as_ref()?;
        let group = r.group.filter(|g| g.token == token)?;
        let s = r.departure?.segmentation?;
        let original = wire::parse_unchecked(r.packet.ip, &slot.header[..slot.header_len]).ok()?;
        // The flags `fragment` gives the group's first segment, except that
        // PSH and FIN stay for the backend to place on the last one.
        let mut header = original.header;
        header.sequence = header.sequence.wrapping_add(r.offset as u32);
        header.flags = s.terminal_flags;
        if r.offset + group.bytes != s.payload_len {
            header.flags &= !(wire::PSH | wire::FIN);
        }
        //= https://www.rfc-editor.org/rfc/rfc9768#section-3.3.4
        //# In the transmit direction, with AccECN, all segments created from the same super-segment should retain the same ACE field, which should make TSO straightforward.
        let preserve_cwr = r.packet.connection
            .and_then(|id| self.retained_slot(id).ok())
            .is_some_and(|slot| slot.connection.is_accecn());
        if r.offset != 0 && !preserve_cwr {
            header.flags &= !wire::CWR;
        }
        Some(crate::TransmitGroupView {
            packet: Transmit {
                len: s.tcp_header_len + group.bytes,
                tx_timestamp: None,
                ..r.packet
            },
            header,
            options: original.raw_options,
            payload_len: group.bytes,
            segment_payload_len: s.segment_payload_len,
            segment_count: group.segments,
        })
    }

    /// Borrow the zero-copy payload parts for a prepared transmit group.
    pub fn with_transmit_group_parts<R>(
        &self,
        token: crate::TransmitGroup,
        f: impl FnOnce(&[TxPart<'_>]) -> R,
    ) -> Option<R> {
        let slot = self.reservations.get(token.0.reservation)?;
        let r = slot.current.as_ref()?;
        let group = r.group.filter(|g| g.token == token)?;
        let mut parts = TxPartsBuf::new();
        slot.collect_parts(self.tx_pool.arena(), r.offset, group.bytes, &mut parts);
        Some(f(parts.as_slice()))
    }

    /// Absolute payload start for a current attempt. A repaired fragment can
    /// lack its own timestamp token, so use the original reservation's range.
    /// Save the start before group promotion replaces the attempt. The group
    /// starts at the same offset and supplies its own payload length.
    #[cfg(feature = "tx-acceptance")]
    pub fn transmit_attempt_stream_start(&self, attempt: crate::TransmitAttempt) -> Option<u64> {
        let r = self.current_attempt_reservation(attempt)?;
        let token = r.packet.tx_timestamp?;
        let range = token.stream_range();
        let departure = r.departure.as_ref()?;
        if token.connection() != r.packet.connection?
            || !departure.stream
            || range.end.checked_sub(range.start)? != departure.payload as u64
            || r.emitted_bytes == 0
        {
            return None;
        }
        let start = range.start.checked_add(r.offset as u64)?;
        (start.checked_add(r.emitted_bytes as u64)? <= range.end).then_some(start)
    }

    pub fn transmit_attempt_resident_len(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<usize> {
        self.current_attempt_reservation(attempt)
            .map(|r| r.emitted_header_len)
    }

    pub fn validate_transmit_group(
        &self,
        now: Instant,
        token: crate::TransmitGroup,
    ) -> Result<bool, EndpointError> {
        let Some(r) = self
            .reservations
            .get(token.0.reservation)
            .and_then(|slot| slot.current.as_ref())
        else {
            return Ok(false);
        };
        let Some(group) = r.group.filter(|g| g.token == token) else {
            return Ok(false);
        };
        let d = r.departure.unwrap();
        let s = d.segmentation.unwrap();
        let owner = &self
            .retained_slot(r.packet.connection.ok_or(EndpointError::InvalidHandle)?)?
            .connection;
        owner.validate_reserved_group(now, &d, r.offset, group.bytes)?;
        if owner.path_payload_limit() < s.tcp_header_len + s.segment_payload_len {
            return Err(EndpointError::ReservationMtuTooSmall);
        }
        self.check_clock(now)?;
        Ok(true)
    }

    pub fn accept_transmit_group(
        &mut self,
        now: Instant,
        token: crate::TransmitGroup,
    ) -> Result<bool, EndpointError> {
        if !self.validate_transmit_group(now, token)? {
            return Ok(false);
        }
        let index = token.0.reservation;
        let r = self.reservations[index].current.as_ref().unwrap();
        let group = r.group.unwrap();
        let mut departure = r.departure.unwrap();
        let (offset, id) = (r.offset, r.packet.connection.unwrap());
        let finished = offset + group.bytes == departure.payload;
        self.clock(now)?;
        self.retained_slot(id)?;
        self.slots[id.slot]
            .as_mut()
            .unwrap()
            .connection
            .accept_reserved_group_in(
                &mut self.tx_pool,
                now,
                &mut departure,
                offset,
                group.bytes,
                finished,
            );
        let r = self.reservations[index].current.as_mut().unwrap();
        r.emitted_bytes = group.bytes;
        r.emitted_sacks = 0;
        r.group = None;
        r.departure = Some(departure);
        self.complete_reserved_accept(index, finished);
        Ok(true)
    }

    pub fn reject_unsubmitted_group(
        &mut self,
        token: crate::TransmitGroup,
    ) -> Result<bool, EndpointError> {
        let index = token.0.reservation;
        let Some(r) = self
            .reservations
            .get_mut(index)
            .and_then(|slot| slot.current.as_mut())
        else {
            return Ok(false);
        };
        if !r.group.is_some_and(|g| g.token == token) {
            return Ok(false);
        }
        r.group = None;
        self.set_reservation_attempt(index, None);
        Ok(true)
    }

    pub fn abandon_transmit_group(
        &mut self,
        token: crate::TransmitGroup,
    ) -> Result<bool, EndpointError> {
        self.abandon_transmit(token.0)
    }

    pub fn should_autocork(
        &self,
        id: ConnectionId,
        gso_max_bytes: usize,
        gso_max_segments: usize,
    ) -> Result<bool, EndpointError> {
        Ok(self.config.autocorking
            && self
                .slot(id)?
                .connection
                .should_autocork(gso_max_bytes, gso_max_segments))
    }

    pub fn output_selectable(&self, id: ConnectionId) -> bool {
        if self.retained_slot(id).is_err() {
            return false;
        }
        match self.reservation_of(Some(id)) {
            Some(index) => self.reservations[index]
                .current
                .as_ref()
                .is_some_and(|r| r.attempt.is_none()),
            None => self.output.contains(id.slot),
        }
    }

    /// Finish polling a single owner after accepting its output at the
    /// current clock. Acceptance refreshed its deadline and kept its place
    /// in the output queue. When it has no more output, a poll for that same
    /// owner would just consume the queue entry.
    pub fn finish_idle_output(&mut self, id: ConnectionId) -> bool {
        if !self.cleanup.is_empty() || self.is_output_reserved(id) {
            return false;
        }
        let Ok(slot) = self.retained_slot(id) else {
            return false;
        };
        if slot.connection.state() == State::Closed || !slot.connection.output_idle() {
            return false;
        }
        self.output.remove(id.slot);
        true
    }

    pub fn is_output_reserved(&self, id: ConnectionId) -> bool {
        let reserved = self.has_output_reservations() && self.reservation_of(Some(id)).is_some();
        debug_assert_eq!(
            reserved,
            self.reservations.iter().any(|slot| {
                slot.current
                    .as_ref()
                    .is_some_and(|r| r.packet.connection == Some(id))
            })
        );
        reserved
    }

    // Reservation owners are indexed by slot. A held reservation keeps
    // its connection in that slot until the attempt is released.
    pub(crate) fn slot_output_reserved(&self, index: usize) -> bool {
        self.has_output_reservations() && self.reservation_owners[index].is_some()
    }

    // The slot holding `owner`'s output; None is the stateless lane.
    fn reservation_of(&self, owner: Option<ConnectionId>) -> Option<usize> {
        let index = match owner {
            Some(id) => *self.reservation_owners.get(id.slot)?,
            None => self.stateless_reservation,
        }?;
        // Indexed by slot index alone; the held packet confirms the generation.
        self.reservations[index]
            .current
            .as_ref()
            .is_some_and(|r| r.packet.connection == owner)
            .then_some(index)
    }

    fn reservation_owner_mut(&mut self, owner: Option<ConnectionId>) -> &mut Option<usize> {
        match owner {
            Some(id) => &mut self.reservation_owners[id.slot],
            None => &mut self.stateless_reservation,
        }
    }

    // Call right after slot `index` captured output with a current attempt.
    fn reservation_held(&mut self, index: usize) {
        let owner = self.reservations[index].current.as_ref().unwrap();
        debug_assert!(owner.attempt.is_some());
        let owner = owner.packet.connection;
        *self.reservation_owner_mut(owner) = Some(index);
        self.free_reservations -= 1;
        self.check_reservation_index();
    }

    // Record the discard of reservation `index`'s output: the packet as it
    // would have left.
    #[cold]
    #[inline(never)]
    fn drop_reserved(&mut self, index: usize, reason: DropReason) {
        let slot = &self.reservations[index];
        let Some(r) = slot.current.as_ref() else {
            return;
        };
        let (ip, len) = (r.packet.ip, r.packet.len);
        let ports = slot.header[..slot.header_len].get(..4).map(|p| {
            (
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
            )
        });
        self.drops.record(reason, self.now, len, || match ports {
            Some((source, destination)) => crate::DropSubject::Transport {
                protocol: 6,
                source: SocketAddr::new(ip.source, source),
                destination: SocketAddr::new(ip.destination, destination),
            },
            None => crate::DropSubject::Ip {
                source: ip.source,
                destination: ip.destination,
                protocol: 6,
            },
        });
    }

    // Record the discard of a stateless reply or TIME-WAIT ACK never built.
    #[cold]
    #[inline(never)]
    fn drop_reply(&mut self, reason: DropReason, ip: IpMetadata, header: Header) {
        self.drops
            .record(reason, self.now, 20, || crate::DropSubject::Transport {
                protocol: 6,
                source: SocketAddr::new(ip.source, header.source_port),
                destination: SocketAddr::new(ip.destination, header.destination_port),
            });
    }

    fn clear_reservation(&mut self, index: usize) {
        if let Some(r) = &self.reservations[index].current {
            let owner = r.packet.connection;
            *self.reservation_owner_mut(owner) = None;
            if owner.is_none() {
                self.stateless_reservation_listener = None;
            }
            self.free_reservations += 1;
            self.unattempted_reservations.remove(index);
        }
        self.reservations[index].clear(&mut self.tx_pool);
        self.maybe_shrink_and_settle_tx_pool();
        self.check_reservation_index();
    }

    pub fn transmit_attempt_listener(&self, attempt: crate::TransmitAttempt) -> Option<ListenerId> {
        let r = self.abandon_reservation_for(attempt)?;
        if r.packet.connection.is_none() && self.stateless_reservation == Some(attempt.reservation) {
            self.stateless_reservation_listener
        } else {
            None
        }
    }

    fn set_reservation_attempt(&mut self, index: usize, attempt: Option<crate::TransmitAttempt>) {
        let r = self.reservations[index].current.as_mut().unwrap();
        match (r.attempt.is_some(), attempt.is_some()) {
            (true, false) => self.unattempted_reservations.push(index),
            (false, true) => self.unattempted_reservations.remove(index),
            _ => {}
        }
        r.attempt = attempt;
        self.check_reservation_index();
    }

    // Full-scan form of the reservation bookkeeping, for debug builds.
    fn check_reservation_index(&self) {
        if cfg!(debug_assertions) {
            let held = self.reservations.iter().filter_map(|s| s.current.as_ref());
            assert_eq!(
                self.free_reservations,
                self.reservations.len() - held.clone().count()
            );
            // A queue holds each slot at most once: the same set.
            let unattempted = |index: usize| {
                self.reservations[index]
                    .current
                    .as_ref()
                    .is_some_and(|r| r.attempt.is_none())
            };
            assert!(self.unattempted_reservations.iter().all(unattempted));
            assert_eq!(
                self.unattempted_reservations.iter().count(),
                held.clone().filter(|r| r.attempt.is_none()).count()
            );
            for (index, slot) in self.reservations.iter().enumerate() {
                if let Some(r) = &slot.current {
                    assert_eq!(self.reservation_of(r.packet.connection), Some(index));
                }
            }
            let indexed = self.reservation_owners.iter().flatten().count()
                + usize::from(self.stateless_reservation.is_some());
            assert_eq!(indexed, self.reservations.len() - self.free_reservations);
        }
    }

    fn reject_if_output_reserved(&self, id: ConnectionId) -> Result<(), EndpointError> {
        if self.is_output_reserved(id) {
            return Err(EndpointError::OutputReserved);
        }
        Ok(())
    }

    // An application call on a connection whose output is reserved takes
    // effect at once, as a Linux socket call does while the device still
    // holds the skb last sent: only the wire work it gives waits for the
    // reservation's end, when the connection is offered output again. The
    // reserved selection's undo snapshot no longer describes the
    // connection, so a rejection of the reservation releases its selection
    // as unsent output (`Connection::release_reserved_unsubmitted`), or
    // keeps the reservation, instead of restoring that snapshot.
    fn reserved_call(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        if self.is_output_reserved(id) {
            self.slot_mut(id)?.connection.forget_reserved_undo();
        }
        Ok(())
    }

    pub fn ready_connections(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.output
            .iter()
            .map(|index| self.id(index))
            .filter(|&id| {
                self.reservation_of(Some(id)).is_none_or(|index| {
                    self.reservations[index]
                        .current
                        .as_ref()
                        .is_some_and(|r| r.attempt.is_none())
                })
            })
    }

    pub fn poll_reserved_transmit_for(
        &mut self,
        now: Instant,
        id: ConnectionId,
        out: &mut [u8],
        budget: usize,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        self.retained_slot(id)?;
        let polled = self.poll_reserved_selected(now, out, budget, Some(id), true, None, None)?;
        self.polled(polled)
    }

    pub fn poll_reserved_stateless_transmit(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let polled = self.poll_reserved_selected(now, out, budget, None, true, None, None)?;
        self.polled(polled)
    }

    pub fn poll_reserved_transmit(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let polled = self.poll_reserved_any(now, out, budget, true, None)?;
        self.polled(polled)
    }

    /// The connected owner a one-turn output poll would select in the
    /// absence of retained work. An embedding can offer its frame directly
    /// to the device before capturing a reservation. A stateless turn,
    /// cleanup or an outstanding reservation uses the regular scheduler.
    pub fn next_fresh_connection(&self) -> Option<ConnectionId> {
        if self.has_output_reservations()
            || !self.cleanup.is_empty()
            || self.control_turn && self.stateless_pending()
        {
            return None;
        }
        self.output.first().map(|index| self.id(index))
    }

    /// Whether the poll following this owner's fresh packet would inspect
    /// it again. There is no reservation, cleanup or stateless turn ahead
    /// of it, and moving it to the back leaves it at the head.
    pub fn follows_own_output(&self, id: ConnectionId) -> bool {
        self.output.sole(id.slot)
            && self.retained_slot(id).is_ok()
            && !self.has_output_reservations()
            && self.cleanup.is_empty()
            && !self.stateless_pending()
    }

    /// Select a reservation, writing only the TCP header (plus any 1-byte
    /// keepalive garbage) into `out` and leaving its packet metadata in place
    /// for `transmit_attempt_packet_ref` and `transmit_attempt_resident_len`.
    /// Payload parts are exposed zero-copy through `PreparedTransmit::with_tx_parts`.
    /// A supplied owner restricts the poll to that connection, otherwise every
    /// output lane is eligible.
    pub fn poll_transmit_attempt(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        owner: Option<ConnectionId>,
    ) -> Result<(bool, Option<crate::TransmitAttempt>), EndpointError> {
        let result = if let Some(id) = owner {
            self.retained_slot(id)?;
            self.poll_reserved_selected(now, out, budget, Some(id), false, None, None)?
        } else {
            self.poll_reserved_any(now, out, budget, false, None)?
        };
        Ok((result.more_work, result.attempt))
    }

    #[cold]
    #[inline(never)]
    fn check_fresh_offer_clock(&self, now: Instant) -> Result<(), EndpointError> {
        self.check_clock(now)
    }

    pub fn offer_fresh_transmit(
        &mut self,
        now: Instant,
        id: ConnectionId,
        bytes: &mut [u8],
        headroom: usize,
        finish_owner: bool,
        submit: impl FnOnce(&mut FreshTransmit<'_>) -> Option<crate::PhysicalReceipt>,
    ) -> Result<FreshPoll, EndpointError> {
        if !self.fast_path_ensure_cold_slot_with_reason(id.slot, crate::FastPathExitReason::EndpointColdControl) {
            return Ok(FreshPoll::Empty { more_work: self.retire_parked_output(id)? });
        }
        self.with_owner_turn_cold(
            id,
            #[inline(always)]
            |endpoint, _| {
                endpoint.offer_fresh_in_turn(now, id, bytes, headroom, finish_owner, submit)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn offer_fresh_transmit_group(
        &mut self,
        now: Instant,
        id: ConnectionId,
        limits: crate::TransmitGroupLimits,
        bytes: &mut [u8],
        headroom: usize,
        finish_owner: bool,
        submit: impl FnOnce(&mut FreshTransmitGroup<'_>) -> Option<crate::PhysicalReceipt>,
    ) -> Result<FreshGroupPoll, EndpointError> {
        if !self.fast_path_ensure_cold_slot_with_reason(id.slot, crate::FastPathExitReason::EndpointColdControl) {
            return Ok(FreshGroupPoll::Empty { more_work: self.retire_parked_output(id)? });
        }
        self.with_owner_turn_cold(
            id,
            #[inline(always)]
            |endpoint, _| {
                endpoint.offer_fresh_group_in_turn(
                    now,
                    id,
                    limits,
                    bytes,
                    headroom,
                    finish_owner,
                    submit,
                )
            },
        )
    }

    #[inline(always)]
    fn finish_fresh_stream_submit(
        &mut self,
        index: usize,
        finish_owner: bool,
        stream_drained: bool,
    ) -> bool {
        let drained = finish_owner && stream_drained;
        if !drained {
            self.output.move_to_back(index);
        }
        let charge = self.slots[index]
            .as_mut()
            .unwrap()
            .connection
            .settle_send_entries_charge();
        let charge = match charge {
            Some((old, new)) if new < old && !self.memory_waiters.is_empty() => {
                self.recharge(old, new);
                None
            }
            other => other,
        };
        let slot = self.slots[index].as_ref().unwrap();
        if slot.application_events_pending() {
            self.events.push(index);
        }
        if drained || !finish_owner {
            let next = slot.deadline();
            self.deadlines.set(index, next);
            self.timer_turn = TimerTurn::Open;
        }
        if drained {
            self.output.remove(index);
        }
        if let Some((old, new)) = charge {
            self.recharge(old, new);
        }
        drained
    }

    #[allow(clippy::too_many_arguments)]
    fn offer_fresh_group_in_turn(
        &mut self,
        now: Instant,
        id: ConnectionId,
        limits: crate::TransmitGroupLimits,
        bytes: &mut [u8],
        headroom: usize,
        finish_owner: bool,
        submit: impl FnOnce(&mut FreshTransmitGroup<'_>) -> Option<crate::PhysicalReceipt>,
    ) -> Result<FreshGroupPoll, EndpointError> {
        if now != self.now {
            self.check_fresh_offer_clock(now)?;
        }
        let index = id.slot;
        let held = self.has_output_reservations();
        let slot = id.retained_slot_mut(&mut self.slots)?;
        if !self.cleanup.is_empty() || (held && self.reservation_owners[index].is_some()) {
            return Ok(FreshGroupPoll::Unavailable);
        }
        if !self.output.contains(index) {
            return Ok(FreshGroupPoll::Empty {
                more_work: self.has_pending_output(),
            });
        }
        if !slot.connection.has_multi_segment_fresh()
            || !slot.steady()
            || slot.connection.refresh_work()
            || (slot.connection.pmtud_active() && slot.connection.cold.last_discovery.is_some())
        {
            return Ok(FreshGroupPoll::Unavailable);
        }
        let out = bytes.get_mut(headroom..).ok_or(Error::InvalidArgument)?;
        let plan = match slot.connection.plan_fresh_group(now, limits, out)? {
            crate::connection::FreshGroupPlanOutcome::Unavailable => {
                return Ok(FreshGroupPoll::Unavailable);
            }
            crate::connection::FreshGroupPlanOutcome::Empty => {
                self.now = now;
                self.retire_empty_output(index);
                return Ok(FreshGroupPoll::Empty {
                    more_work: self.has_pending_output(),
                });
            }
            crate::connection::FreshGroupPlanOutcome::Ready(plan) => plan,
        };
        let receipt = submit(&mut FreshTransmitGroup {
            slot,
            pool: &mut self.tx_pool,
            progress_una: &mut self.progress_una,
            managed_context: self.managed_context,
            owner: id,
            bytes,
            offset: headroom,
            header: plan.header,
            header_len: plan.header_len,
            payload_offset: plan.offset,
            payload_len: plan.payload_len,
            segment_payload_len: plan.wire_mss,
            segment_count: plan.segments,
            ecn: plan.ecn,
        });
        let Some(receipt) = receipt else {
            return Ok(FreshGroupPoll::Unavailable);
        };
        self.now = now;
        self.control_turn = true;
        let (segments, payload_bytes) = (plan.segments, plan.payload_len);
        // No group is planned while a SACK or D-SACK block is due, but the report of a gap that has
        // closed since can be left over. It has no block to send any more, and the group's
        // cumulative ACK covers the bytes, so the group may settle it. That frees tracking
        // storage. Its charge goes here: the next refresh may be far off.
        let closed_gap = slot.connection.receive_rooted();
        let stream_drained =
            slot.connection
                .submit_immediate_group_in(&mut self.tx_pool, now, plan, receipt);
        debug_assert!(!slot.connection.refresh_work() || closed_gap);
        if closed_gap && let Some((old, new)) = slot.connection.settle_receive_charge() {
            self.recharge(old, new);
        }
        let owner_drained = self.finish_fresh_stream_submit(index, finish_owner, stream_drained);
        Ok(FreshGroupPoll::Submitted {
            more_work: true,
            owner_drained,
            segments,
            payload_bytes,
        })
    }

    #[inline(always)]
    fn offer_fresh_in_turn(
        &mut self,
        now: Instant,
        id: ConnectionId,
        bytes: &mut [u8],
        headroom: usize,
        finish_owner: bool,
        submit: impl FnOnce(&mut FreshTransmit<'_>) -> Option<crate::PhysicalReceipt>,
    ) -> Result<FreshPoll, EndpointError> {
        // Check a changed clock before borrowing the slot. As with a reserved
        // poll, token exhaustion takes precedence and consumes no output.
        let clock = (now != self.now).then(|| self.check_fresh_offer_clock(now));
        let held = self.has_output_reservations();
        let mut offer = FreshOffer {
            endpoint: self,
            owner: id,
            bytes,
            offset: headroom,
            pending: None,
            reservation: None,
            attempt: OnceCell::new(),
            record: None,
        };
        let ep = &mut *offer.endpoint;
        let index = id.slot;
        let slot = id.retained_slot_mut(&mut ep.slots)?;
        // A reservation pins its owner's generation until it is released.
        if ep.free_reservations == 0
            || !ep.cleanup.is_empty()
            || held && ep.reservation_owners[index].is_some()
        {
            return Ok(FreshPoll::Unavailable);
        }
        let ready = ep.output.contains(index);
        if ready
            && ep.reservations[0].gso.is_some()
            && slot
                .connection
                .may_segment_gso_with_packet_limit(ep.reservations[0].packet_bytes)
        {
            return Ok(FreshPoll::Unavailable);
        }
        let reservation_index = if held {
            let Some(free) = ep.reservations.iter().position(|s| s.current.is_none()) else {
                return Ok(FreshPoll::Unavailable);
            };
            free
        } else {
            0
        };
        let reservation = &mut ep.reservations[reservation_index];
        let out = offer
            .bytes
            .get_mut(headroom..)
            .ok_or(Error::InvalidArgument)?;
        // From here, empty polls and failed clock or selection checks still
        // consume an ordinal. An accepted stream record can bypass issuance.
        reservation.next_ordinal()?;
        if let Some(check) = clock {
            if let Err(error) = check {
                reservation.token()?;
                return Err(error);
            }
            ep.now = now;
        }
        if !ready {
            reservation.token()?;
            return Ok(FreshPoll::Empty {
                more_work: ep.has_pending_output(),
            });
        }
        if let Err(error) = slot.connection.transmit_offered_in(
            &mut ep.tx_pool,
            now,
            out,
            reservation.packet_bytes,
            false,
            &mut offer.record,
            &mut offer.pending,
        ) {
            reservation.token()?;
            ep.output.move_to_back(index);
            return Err(error.into());
        }
        let Some(selected) = &offer.pending else {
            reservation.token()?;
            ep.retire_empty_output(index);
            return Ok(FreshPoll::Empty {
                more_work: ep.has_pending_output(),
            });
        };
        offer.reservation = Some(reservation_index);
        slot.closed_output_drained = slot.connection.state() == State::Closed;
        ep.control_turn = true;
        let c = &slot.connection;
        if !slot.steady()
            || c.refresh_work()
            || (c.pmtud_active() && c.cold.last_discovery.is_some())
        {
            return Ok(offer.capture_unsubmitted());
        }
        let departure = if offer.record.is_none() {
            let Some(d) = c.can_submit_immediate(now) else {
                return Ok(offer.capture_unsubmitted());
            };
            // Full departures (including retransmissions) keep their usual identity.
            offer.attempt = OnceCell::from(reservation.token()?);
            Some(d)
        } else {
            None
        };
        let receipt = submit(&mut FreshTransmit {
            slot,
            pool: &mut ep.tx_pool,
            progress_una: &mut ep.progress_una,
            managed_context: ep.managed_context,
            owner: id,
            attempt: &mut offer.attempt,
            reservation: Cell::new(Some(reservation)),
            packet: OnceCell::new(),
            selected,
            bytes: offer.bytes,
            offset: headroom,
        });
        let Some(receipt) = receipt else {
            return Ok(offer.capture_unsubmitted());
        };
        offer.reservation = None;
        let owner_drained = if let Some(d) = departure {
            ep.output.move_to_back(index);
            slot.connection
                .submit_immediate_departure_in(&mut ep.tx_pool, now, d, receipt);
            if let Some((old, new)) = slot.connection.settle_send_entries_charge() {
                ep.recharge(old, new);
            }
            ep.refresh(index);
            false
        } else {
            let stream_drained = slot
                .connection
                .submit_immediate_stream_in(now, offer.record.take().unwrap());
            debug_assert_eq!(stream_drained, slot.connection.output_idle());
            debug_assert!(!slot.connection.refresh_work());
            ep.finish_fresh_stream_submit(index, finish_owner, stream_drained)
        };
        Ok(FreshPoll::Submitted {
            more_work: true,
            owner_drained,
        })
    }

    pub(crate) fn poll_reserved_any(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        gather: bool,
        mut reply: ReplyHeader<'_>,
    ) -> Result<Polled, EndpointError> {
        if self.reservations.is_empty() {
            return Err(Error::InvalidArgument.into());
        }
        let free = self.free_reservations != 0;
        if !free && self.unattempted_reservations.is_empty() {
            return Err(EndpointError::OutputReserved);
        }
        self.clock(now)?;
        for _ in 0..budget {
            let next = self
                .ready_connections()
                .find(|&id| free || self.is_output_reserved(id));
            let control = free && self.stateless_pending() && self.reservation_of(None).is_none();
            let owner = if control && (self.control_turn || next.is_none()) {
                None
            } else {
                next
            };
            if owner.is_none() && !control {
                self.cleanup_one();
                continue;
            }
            let resize = reply.as_mut().map(|f| &mut **f as _);
            let result = self.poll_reserved_selected(now, out, 1, owner, gather, None, resize)?;
            if result.attempt.is_some() {
                return Ok(result);
            }
            if let Some(id) = owner
                && self.is_output_reserved(id)
            {
                self.output.move_to_back(id.slot);
            }
        }
        Ok(Polled {
            more_work: self.has_pending_output(),
            attempt: None,
        })
    }

    // The public form of a reserved poll's result: the attempt's packet,
    // copied out of its reservation once, into the caller's result. The
    // result is built whole, then its packet written in place: a packet
    // built apart and moved in is copied twice.
    #[allow(clippy::type_complexity)]
    #[inline(always)]
    pub(crate) fn polled(
        &self,
        polled: Polled,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let mut result = Ok((
            PollTransmit {
                packet: None,
                more_work: polled.more_work,
            },
            polled.attempt,
        ));
        if let Some(attempt) = polled.attempt
            && let Ok((poll, _)) = &mut result
        {
            poll.packet = Some(
                *self.reservations[attempt.reservation]
                    .current
                    .as_ref()
                    .unwrap()
                    .emitted(),
            );
        }
        result
    }

    // Select exactly one owner; None is the independent stateless lane.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn poll_reserved_selected(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        selected: Option<ConnectionId>,
        gather: bool,
        mut shared: Option<&mut Vec<crate::Payload>>,
        reply: ReplyHeader<'_>,
    ) -> Result<Polled, EndpointError> {
        if let Some(id) = selected
            && !self.fast_path_ensure_cold_slot_with_reason(
                id.slot,
                crate::FastPathExitReason::EndpointColdOutput,
            )
        {
            self.clock(now)?;
            return Ok(Polled { more_work: self.retire_parked_output(id)?, attempt: None });
        }
        if self.reservations.is_empty() {
            return Err(Error::InvalidArgument.into());
        }
        let index = self
            .reservation_of(selected)
            .or_else(|| {
                (self.free_reservations != 0)
                    .then(|| {
                        self.reservations
                            .iter()
                            .position(|slot| slot.current.is_none())
                    })
                    .flatten()
            })
            .ok_or(EndpointError::OutputReserved)?;
        if self.reservations[index]
            .current
            .as_ref()
            .is_some_and(|r| r.attempt.is_some())
        {
            return Err(EndpointError::OutputReserved);
        }
        if budget == 0 {
            self.clock(now)?;
            return Ok(Polled {
                more_work: self.has_pending_output(),
                attempt: None,
            });
        }
        if let Some(r) = &self.reservations[index].current {
            let connection = r.packet.connection;
            let owner = &self
                .retained_slot(connection.ok_or(EndpointError::InvalidHandle)?)?
                .connection;
            let (limit, tsval, preserve_cwr) =
                (owner.path_payload_limit(), owner.timestamp_value(now), owner.is_accecn());
            self.clock(now)?;
            let packet = if self.reservations[index].is_shared() {
                self.reservations[index].fragment_shared(
                    limit,
                    out,
                    shared.as_deref_mut().ok_or(Error::InvalidArgument)?,
                    tsval,
                    preserve_cwr,
                )
            } else {
                let is_shared_call = shared.is_some();
                let effective_limit = if is_shared_call { limit.min(out.len()) } else { limit };
                match self.reservations[index].fragment_with(
                    self.tx_pool.arena(),
                    effective_limit,
                    out,
                    gather,
                    tsval,
                    preserve_cwr,
                ) {
                    Err(EndpointError::ReservationMtuTooSmall)
                        if is_shared_call && out.len() < limit =>
                    {
                        Err(Error::OutputTooSmall.into())
                    }
                    res => res,
                }
            };
            let packet = match packet {
                Ok(packet) => packet,
                Err(EndpointError::ReservationMtuTooSmall) => {
                    self.abandon_unfit(index);
                    return Err(EndpointError::ReservationMtuTooSmall);
                }
                Err(error) => return Err(error),
            };
            let r = self.reservations[index].current.as_mut().unwrap();
            if core::mem::take(&mut r.restamped)
                && let Some(d) = r.departure
            {
                self.retained_slot_mut(connection.unwrap())?
                    .connection
                    .restamp_reserved(now, &d);
            }
            let r = self.reservations[index].current.as_ref().unwrap();
            if r.emitted_bytes != 0
                && let Some(d) = &r.departure
                && self
                    .retained_slot(connection.unwrap())?
                    .connection
                    .reserved_pacing_deadline(now, d)
                    .is_some()
            {
                return Ok(Polled {
                    more_work: true,
                    attempt: None,
                });
            }
            let attempt = self.reservations[index].token()?;
            self.set_reservation_attempt(index, Some(attempt));
            self.reservations[index]
                .current
                .as_mut()
                .unwrap()
                .abandon_attempt = attempt;
            if let Some(id) = connection {
                self.output.move_to_back(id.slot);
            }
            self.control_turn = true;
            debug_assert_eq!(
                Some(packet),
                self.reservations[index]
                    .current
                    .as_ref()
                    .map(|r| *r.emitted())
            );
            return Ok(Polled {
                more_work: true,
                attempt: Some(attempt),
            });
        }
        // Reserve identity before selection: exhaustion must not consume output.
        let attempt = self.reservations[index].token()?;
        let packet_limit = self.reservations[index].packet_bytes;
        if let Some(id) = selected
            && budget == 1
            && self.cleanup.is_empty()
            && shared.is_none()
            && self.reservations[index].gso.is_none()
            && self.slots.get(id.slot).is_some_and(Option::is_some)
            && self.id(id.slot) == id
        {
            // No held reservation, competing lane, cleanup, or aggregate.
            // The one ready owner can consume this turn directly.
            self.clock(now)?;
            let polled = if self.output.contains(id.slot) {
                self.poll_connection(
                    now,
                    out,
                    id,
                    packet_limit,
                    gather,
                    true,
                    None,
                    None,
                )?
            } else {
                None
            };
            let more_work = self.has_pending_output();
            if let Some((packet, selected)) = &polled {
                self.capture_selection(index, attempt, packet, out, *selected, None, None, None)?;
            }
            return Ok(Polled {
                more_work,
                attempt: polled.is_some().then_some(attempt),
            });
        }
        let gso = self.reservations[index].gso.filter(|_| shared.is_none());
        let (output, selected_out, zone, stateless_listener) = self.poll_transmit_inner(
            now,
            out,
            budget,
            packet_limit,
            gather,
            true,
            Some(selected),
            gso,
            shared.as_deref_mut(),
            reply,
        )?;
        if let Some(packet) = &output.packet {
            self.capture_selection(
                index,
                attempt,
                packet,
                out,
                selected_out.unwrap(),
                shared,
                zone,
                stateless_listener,
            )?;
        }
        Ok(Polled {
            more_work: output.more_work,
            attempt: output.packet.is_some().then_some(attempt),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_selection(
        &mut self,
        index: usize,
        attempt: crate::TransmitAttempt,
        packet: &Transmit,
        out: &[u8],
        selected: SelectedOutput,
        shared: Option<&mut Vec<crate::Payload>>,
        zone: Option<ntcp_path::LinkId>,
        stateless_listener: Option<ListenerId>,
    ) -> Result<(), EndpointError> {
        if let Some(parts) = shared.filter(|p| !p.is_empty()) {
            self.reservations[index].capture_shared(&mut self.tx_pool, packet, out, parts, attempt)?;
        } else {
            let tcp_hdr_len = usize::from(out[12] >> 4) * 4;
            let header = &out[..tcp_hdr_len];
            if selected.keepalive_garbage {
                let inline = &out[tcp_hdr_len..tcp_hdr_len + 1];
                self.reservations[index].capture_parts(
                    &mut self.tx_pool,
                    packet,
                    header,
                    inline,
                    1,
                    attempt,
                    |_, _| {},
                );
            } else {
                let owner_slot = packet.connection.map(|id| id.slot);
                let slots = &self.slots;
                let tx_pool = &mut self.tx_pool;
                let reservation = &mut self.reservations[index];
                reservation.capture_parts(
                    tx_pool,
                    packet,
                    header,
                    &[],
                    selected.payload_len,
                    attempt,
                    |pool, parts| {
                        if selected.payload_len != 0
                            && let Some(slot_index) = owner_slot
                            && let Some(slot) = slots[slot_index].as_ref()
                        {
                            let covered = slot.connection.dup_send_tx_parts(
                                pool,
                                selected.payload_offset,
                                selected.payload_len,
                                parts,
                            );
                            debug_assert_eq!(covered, selected.payload_len);
                        }
                    },
                );
            }
        }
        self.reservation_held(index);
        if let Some(id) = packet.connection {
            // Selection holds this generation until its reservation is
            // accepted or withdrawn. The probe intent lives on the owner.
            let connection = &self.retained_slot(id)?.connection;
            let departure = connection.cold.last_departure;
            let probe = connection.cold.last_discovery.is_some();
            let zone = connection.scoped_tuple().zone();
            let r = self.reservations[index].current.as_mut().unwrap();
            r.zone = zone;
            r.departure = departure;
            r.probe = probe;
            if let Some(s) = departure.and_then(|d| d.segmentation) {
                // Use the same exact-prefix acceptance path as MTU repair.
                // GSO has no selected PMTU packet, and selection ends it
                // before any pending Transmit timestamp target, so there
                // is no observation to cancel on rejection (Scheduled
                // stands, as for scalar output); physical evidence
                // commits at accept.
                r.repaired = true;
                r.finished = false;
                r.emitted_bytes = s.segment_payload_len;
                // The first segment's own token; the reservation keeps
                // the whole range's.
                let first = packet
                    .tx_timestamp
                    .map(|token| token.part(0, s.segment_payload_len));
                r.emitted_packet = Some(Transmit {
                    tx_timestamp: first,
                    ..r.packet
                });
            }
            self.refresh(id.slot);
        } else {
            self.reservations[index].current.as_mut().unwrap().zone = zone;
            self.stateless_reservation_listener = stateless_listener;
        }
        Ok(())
    }

    fn validate_transmit_submission(
        &self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.validate_transmit_submission_inner(now, attempt, true)
    }

    fn validate_transmit_submission_inner(
        &self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        check_path_budget: bool,
    ) -> Result<bool, EndpointError> {
        let Some(r) = self.current_attempt_reservation(attempt) else {
            return Ok(false);
        };
        let count = if r.repaired {
            r.emitted_bytes
        } else {
            r.departure.as_ref().map_or(0, |d| d.payload)
        };
        if let Some(id) = r.packet.connection {
            let owner = &self.retained_slot(id)?.connection;
            if let Some(d) = &r.departure {
                owner.validate_reserved_output(now, d, r.offset, count)?;
            } else {
                owner.check_time(now)?;
            }
            if check_path_budget && r.group.is_none() {
                let tcp_len = r.emitted().len;
                let is_probe = !r.repaired
                    && owner.is_active_reserved_probe(r.departure.as_ref(), tcp_len);
                if is_probe {
                    if owner.discovery_disabled() || owner.probe_payload_limit() < tcp_len {
                        return Err(EndpointError::ReservationMtuTooSmall);
                    }
                } else if owner.path_payload_limit() < tcp_len {
                    return Err(EndpointError::ReservationMtuTooSmall);
                }
            }
        } else if self.stateless_reservation == Some(attempt.reservation)
            && self.stateless_reservation_listener.is_some_and(|lid| self.listener(lid).is_err())
        {
            return Ok(false);
        }
        self.check_clock(now)?;
        Ok(true)
    }

    /// Validate once and hold the endpoint across a synchronous backend call.
    pub fn prepare_transmit_submission(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<Option<PreparedTransmit<'_>>, EndpointError> {
        if !self.validate_transmit_submission(now, attempt)? {
            return Ok(None);
        }
        Ok(Some(PreparedTransmit {
            endpoint: self,
            index: attempt.reservation,
            now,
        }))
    }

    pub fn accept_transmit(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.accept_transmit_receipt_inner(now, attempt, None, false)
    }

    fn accept_transmit_receipt(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        receipt: Option<crate::PhysicalReceipt>,
    ) -> Result<bool, EndpointError> {
        self.accept_transmit_receipt_inner(now, attempt, receipt, true)
    }

    fn accept_transmit_receipt_inner(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        receipt: Option<crate::PhysicalReceipt>,
        check_path_budget: bool,
    ) -> Result<bool, EndpointError> {
        if !self.validate_transmit_submission_inner(now, attempt, check_path_budget)? {
            return Ok(false);
        }
        self.commit_validated_transmit_receipt(now, attempt.reservation, receipt);
        Ok(true)
    }

    // The attempt, owner generation, departure and endpoint clock have all
    // been validated. Commitment is structurally infallible.
    fn commit_validated_transmit_receipt(
        &mut self,
        now: Instant,
        index: usize,
        receipt: Option<crate::PhysicalReceipt>,
    ) {
        self.commit_validated_transmit_receipt_inner(now, index, receipt, false);
    }

    fn commit_validated_transmit_receipt_inner(
        &mut self,
        now: Instant,
        index: usize,
        receipt: Option<crate::PhysicalReceipt>,
        synthetic_discard: bool,
    ) {
        let Some(r) = self.reservations.get(index).and_then(|s| s.current.as_ref()) else {
            debug_assert!(false, "validated reservation missing");
            return;
        };
        let finished = r.finished;
        let connection = r.packet.connection;
        let mut withdrawn = false;
        if let Some(id) = connection {
            if let Some(slot) = self.slots.get_mut(id.slot).and_then(Option::as_mut) {
                let owner = &mut slot.connection;
                let Some(r) = self.reservations[index].current.as_mut() else {
                    debug_assert!(false, "validated reservation missing");
                    return;
                };
                if let Some(d) = &mut r.departure {
                    let count = if r.repaired {
                        r.emitted_bytes
                    } else {
                        d.payload
                    };
                    withdrawn = if synthetic_discard {
                        owner.accept_synthetically_discarded_output_in(
                            &mut self.tx_pool,
                            now,
                            d,
                            r.offset,
                            count,
                            finished,
                        )
                    } else {
                        owner.accept_validated_output_in(
                            &mut self.tx_pool,
                            now,
                            d,
                            r.offset,
                            count,
                            finished,
                        )
                    };
                    if let Some(receipt) = receipt {
                        owner.certify_submission(d, r.offset, count, receipt);
                        if r.probe
                            && !r.repaired
                            && r.offset == 0
                            && let Some(intent) = owner.cold.last_discovery
                        {
                            owner.retain_probe_receipt(Seq(d.start), intent, receipt);
                        }
                    }
                }
            } else {
                debug_assert!(false, "validated owner slot missing");
            }
        }
        self.now = now;
        self.complete_reserved_accept(index, finished || withdrawn);
    }

    fn complete_reserved_accept(&mut self, index: usize, finished: bool) {
        let Some(r) = self.reservations[index].current.as_mut() else {
            debug_assert!(false, "missing reservation in complete_reserved_accept");
            return;
        };
        let connection = r.packet.connection;
        if finished {
            self.clear_reservation(index);
        } else {
            r.offset += r.emitted_bytes;
            r.sacks += r.emitted_sacks;
            self.set_reservation_attempt(index, None);
        }
        if let Some(id) = connection {
            self.refresh(id.slot);
        }
    }

    pub fn reject_unsubmitted(
        &mut self,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        let index = attempt.reservation;
        let Some(r) = self.current_attempt_reservation(attempt) else {
            return Ok(false);
        };
        let Some(connection) = r.packet.connection else {
            let reason = if r.undeliverable {
                DropReason::IpOutnoroutes
            } else {
                DropReason::StaleEgress
            };
            self.drop_reserved(index, reason);
            self.clear_reservation(index);
            return Ok(true);
        };
        let (repaired, timestamp) = (r.repaired, r.packet.tx_timestamp);
        if !repaired {
            let owner = &mut self.retained_slot_mut(connection)?.connection;
            owner.reject_reserved_output();
            Self::cancel_reserved_tx_timestamp(owner, timestamp);
        }
        self.set_reservation_attempt(index, None);
        self.reservations[index].current.as_mut().unwrap().repaired = true;
        Ok(true)
    }

    pub fn set_local_transmit_refusals(&mut self, enabled: bool) {
        self.local_refusals = enabled;
        for slot in self.slots.iter_mut().flatten() {
            slot.connection.local_refusals = enabled;
        }
    }

    pub fn local_transmit_refusals(&self) -> bool {
        self.local_refusals
    }

    pub fn reject_local_output(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.clock(now)?;
        self.cancel_local_output(attempt, Some(now))
    }

    pub fn discard_unsubmitted(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        error: Option<crate::NetworkError>,
        reason: DropReason,
    ) -> Result<bool, EndpointError> {
        self.clock(now)?;
        let index = attempt.reservation;
        let Some(r) = self.current_attempt_reservation(attempt) else {
            return Ok(false);
        };
        let owner = r.packet.connection;
        self.drop_reserved(index, reason);
        let Some(id) = owner else {
            self.clear_reservation(index);
            return Ok(true);
        };
        if self.lost_fresh(index) {
            self.lose_unsubmitted(now, index)?;
        } else {
            self.withdraw_unsubmitted(now, index, id)?;
        }
        if let Some(error) = error
            && self
                .retained_slot_mut(id)?
                .connection
                .unsubmitted_network_error(now, error)?
            && self.config.error_reports
            && let Some(listener) = self.retained_slot(id)?.listener
            && self.passive_errors.len() < self.config.max_connections
        {
            let tuple = self.retained_slot(id)?.connection.tuple();
            self.passive_errors.push_back((listener, tuple, error));
        }
        self.refresh(id.slot);
        Ok(true)
    }

    fn withdraw_unsubmitted(
        &mut self,
        now: Instant,
        index: usize,
        id: ConnectionId,
    ) -> Result<(), EndpointError> {
        let r = self.reservations[index].current.as_ref().unwrap();
        let flags = self.reservations[index].header[13];
        let sequence = flags & (wire::SYN | wire::FIN) != 0
            || r.departure.is_some_and(|d| d.payload != 0)
            || self.reservations[index].is_shared();
        let (timestamp, departure, offset) = (r.packet.tx_timestamp, r.departure, r.offset);
        let owner = &mut self.retained_slot_mut(id)?.connection;
        if flags & wire::RST != 0 || !sequence {
            owner.reject_reserved_output();
        } else if offset != 0 || !owner.cancel_reserved_unsubmitted(now)? {
            owner.release_reserved_unsubmitted(now, departure.as_ref())?;
        }
        Self::cancel_reserved_tx_timestamp(owner, timestamp.filter(|_| offset == 0));
        self.clear_reservation(index);
        Ok(())
    }

    fn lost_fresh(&self, index: usize) -> bool {
        self.reservations[index].current.as_ref().is_some_and(|r| {
            r.packet.connection.is_some()
                && r.offset == 0
                && !r.repaired
                && r.finished
                && !r.probe
                && r.departure.is_some_and(|d| {
                    d.fresh_data
                        && d.payload != 0
                        && !d.syn
                        && !d.retransmission
                        && !d.ptb_repair
                        && d.segmentation.is_none()
                })
        })
    }

    fn lose_unsubmitted(&mut self, now: Instant, index: usize) -> Result<(), EndpointError> {
        let r = self.reservations[index].current.as_mut().unwrap();
        if let Some(d) = &mut r.departure {
            d.deferred_fresh = false;
            d.accecn_option = None;
            d.accecn_third_ack = false;
        }
        let (id, timestamp, attempt) = (
            r.packet.connection.unwrap(),
            r.packet.tx_timestamp,
            r.attempt.unwrap(),
        );
        let owner = &mut self.retained_slot_mut(id)?.connection;
        owner.reject_reserved_output();
        Self::cancel_reserved_tx_timestamp(owner, timestamp);
        let valid = self.validate_transmit_submission_inner(now, attempt, false)?;
        debug_assert!(valid);
        if valid {
            self.commit_validated_transmit_receipt_inner(now, attempt.reservation, None, true);
        }
        Ok(())
    }

    fn cancel_local_output(
        &mut self,
        attempt: crate::TransmitAttempt,
        resource: Option<Instant>,
    ) -> Result<bool, EndpointError> {
        let index = attempt.reservation;
        let Some(r) = self.current_attempt_reservation(attempt).filter(|r| r.offset == 0) else {
            return Ok(false);
        };
        let Some(id) = r.packet.connection else {
            return Ok(false);
        };
        let timestamp = r.packet.tx_timestamp;
        let owner = &mut self.retained_slot_mut(id)?.connection;
        let cancelled = if let Some(now) = resource {
            owner.cancel_reserved_resource(now)? || owner.cancel_reserved_repair()
        } else {
            owner.cancel_reserved_repair()
        };
        if !cancelled {
            return Ok(false);
        }
        Self::cancel_reserved_tx_timestamp(owner, timestamp);
        self.drop_reserved(index, DropReason::BackendRefused);
        self.clear_reservation(index);
        self.refresh(id.slot);
        Ok(true)
    }

    pub fn reserved_application_deadline(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Result<Option<Instant>, EndpointError> {
        let Some(id) = self
            .abandon_reservation_for(attempt)
            .and_then(|r| r.packet.connection)
        else {
            return Ok(None);
        };
        Ok(self.retained_slot(id)?.connection.application_deadline())
    }

    pub fn expire_reserved_application(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.clock(now)?;
        let Some(id) = self
            .abandon_reservation_for(attempt)
            .and_then(|r| r.packet.connection)
        else {
            return Ok(false);
        };
        if !self
            .retained_slot_mut(id)?
            .connection
            .expire_reserved_application(now)?
        {
            return Ok(false);
        }
        self.drop_reserved(attempt.reservation, DropReason::SocketClose);
        self.clear_reservation(attempt.reservation);
        self.refresh(id.slot);
        Ok(true)
    }

    fn finish_abandon_reservation(&mut self, index: usize, id: ConnectionId) {
        let slot = self.slots[id.slot].as_mut().unwrap();
        slot.connection.abandon_reserved_output();
        slot.closed_output_drained = true;
        self.clear_reservation(index);
        self.refresh(id.slot);
    }

    #[cold]
    #[inline(never)]
    fn abandon_unfit(&mut self, index: usize) {
        let r = self.reservations[index].current.as_ref().unwrap();
        debug_assert!(r.attempt.is_none());
        let id = r.packet.connection.unwrap();
        self.drop_reserved(index, DropReason::PktTooBig);
        self.finish_abandon_reservation(index, id);
    }

    pub fn abandon_transmit(
        &mut self,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        let index = attempt.reservation;
        let Some(r) = self.abandon_reservation_for(attempt) else {
            return Ok(false);
        };
        let owner = r.packet.connection;
        self.drop_reserved(index, DropReason::SocketClose);
        if let Some(id) = owner {
            self.retained_slot(id)?;
            self.finish_abandon_reservation(index, id);
        } else {
            self.clear_reservation(index);
        }
        Ok(true)
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-1
    //= reason=Shared active/passive construction and stateless_tcp_budget cap disabled-PMTUD IPv6 output at the 1280-octet IPv6 minimum link MTU (including extension headers and managed PathSnapshot budgets), while enabled discovery retains larger packets and validated growth.
    //# Nodes not implementing Path MTU Discovery must use the IPv6 minimum link MTU
    //# defined in [RFC8200] as the maximum packet size. In most cases, this will result
    //# in the use of smaller packets than necessary, because most paths have a PMTU
    //# greater than the IPv6 minimum link MTU. A node sending packets much smaller than
    //# the Path MTU allows is wasting network resources and probably getting
    //# suboptimal throughput.
    fn stateless_tcp_budget(
        &self,
        ip: IpMetadata,
        ipv4_options: OutgoingIpv4Options,
        path_header: Option<u16>,
        path_budget: Option<u32>,
    ) -> Result<Option<u32>, EndpointError> {
        let ipv4 = matches!((ip.source, ip.destination), (IpAddr::V4(_), IpAddr::V4(_)));
        let ip_len = match (ip.source, ip.destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                20 + ipv4_options.encode(source, destination, 0, &mut [0; 40])?.1 as u32
            }
            _ => path_header.map_or(40, u32::from),
        };
        let mtu = match (path_budget, self.config.connection.pmtud) {
            (Some(managed), Some(_)) => managed,
            (Some(managed), None) => {
                if ipv4 {
                    managed
                } else {
                    managed.min(crate::pmtud_config::min_mtu(false))
                }
            }
            (None, Some(policy)) => {
                let route_mtu = self
                    .destination_route(ip.destination)
                    .and_then(|route| route.mtu);
                policy
                    .first_hop_mtu
                    .min(policy.route_mtu.unwrap_or(u32::MAX))
                    .min(route_mtu.unwrap_or(u32::MAX))
            }
            (None, None) => {
                if ipv4 {
                    return Ok(None);
                }
                crate::pmtud_config::min_mtu(false)
            }
        };
        Ok(Some(mtu.saturating_sub(ip_len)))
    }

    #[allow(clippy::type_complexity)]
    fn time_wait_ack(
        &mut self,
        now: Instant,
        out: &mut [u8],
        reply: Option<
            &mut &mut dyn FnMut(
                IpMetadata,
                IpAddr,
                Option<ntcp_path::LinkId>,
                u8,
            ) -> (Option<u16>, Option<u32>),
        >,
    ) -> Result<Option<(PollTransmit, Option<ntcp_path::LinkId>)>, EndpointError> {
        let index = self.time_wait.first_output().unwrap();
        let flow_label = self.time_wait.flow_label(index);
        let record = self.time_wait.record(index);
        let tuple = record.tuple;
        let ip = IpMetadata {
            source: tuple.tuple.local.ip(),
            destination: tuple.tuple.remote.ip(),
        };
        let (header, options, option_len) = record.ack(now, &self.config.connection);
        let (ipv4_options, hop_limit, dscp, mark) = (
            record.ipv4_options,
            record.hop_limit,
            record.dscp,
            record.mark,
        );
        let (mut path_header, mut path_budget) = (record.reply_header, record.reply_budget);
        if let Some(resize) = reply {
            let fwd = ipv4_options
                .source_route
                .as_ref()
                .and_then(|route| route.hops().first().copied())
                .map(IpAddr::V4)
                .unwrap_or(ip.destination);
            let (hdr, budget) = resize(ip, fwd, tuple.zone, dscp);
            if ip.destination.is_ipv6() {
                path_header = hdr;
            }
            path_budget = budget;
        }
        if self
            .stateless_tcp_budget(ip, ipv4_options, path_header, path_budget)?
            .is_some_and(|budget| budget < 20 + option_len as u32)
        {
            let record = self.time_wait.record_mut(index);
            record.ack_pending = false;
            record.challenge_pending = false;
            self.time_wait.update(index, false, &mut self.wheel);
            self.oversized_control += 1;
            self.drop_reply(DropReason::PktTooBig, ip, header);
            return Ok(None);
        }
        let partial = self.config.connection.tcp_checksum_offload;
        let len = wire::encode_with(ip, header, &options[..option_len], &[], out, partial)
            .map_err(Error::Wire)?;
        self.time_wait
            .record_mut(index)
            .sent(now, &self.config.connection);
        self.time_wait.update(index, false, &mut self.wheel);
        self.control_turn = false;
        Ok(Some((
            PollTransmit {
                packet: Some(Transmit {
                    connection: None,
                    tx_timestamp: None,
                    ecn: 0,
                    ipv4_options,
                    ip,
                    len,
                    hop_limit,
                    dscp,
                    flow_label,
                    mark,
                }),
                more_work: self.has_pending_output(),
            },
            tuple.zone,
        )))
    }

    pub fn poll_transmit(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
    ) -> Result<PollTransmit, EndpointError> {
        self.poll_transmit_inner(
            now,
            out,
            budget,
            usize::MAX,
            true,
            false,
            None,
            None,
            None,
            None,
        )
        .map(|(output, _, _, _)| output)
    }

    // Select data or control from one ready socket. The caller has checked
    // its generation and the endpoint clock, and taken it off the fast path.
    // An empty selection retires the readiness hint, including a closed
    // socket's last poll.
    #[allow(clippy::too_many_arguments)]
    fn poll_connection(
        &mut self,
        now: Instant,
        out: &mut [u8],
        id: ConnectionId,
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        gso: Option<crate::GsoLimits>,
        shared: Option<&mut Vec<crate::Payload>>,
    ) -> Result<Option<(Transmit, SelectedOutput)>, EndpointError> {
        let index = id.slot;
        let slot = self.slots[index].as_mut().unwrap();
        let output = if let Some(parts) = shared {
            slot.connection.transmit_shared_selected_in(
                &mut self.tx_pool,
                now,
                out,
                packet_limit,
                parts,
            )
        } else if reserve {
            slot.connection.transmit_selected_with_gso_in(
                &mut self.tx_pool,
                now,
                out,
                packet_limit,
                gather,
                true,
                gso,
            )
        } else {
            slot.connection.transmit_selected_in(
                &mut self.tx_pool,
                now,
                out,
                packet_limit,
                gather,
                false,
            )
        };
        match output {
            Ok(Some(selected)) => {
                slot.closed_output_drained = slot.connection.state() == State::Closed;
                let packet = slot.transmit(id, selected.total_len);
                self.control_turn = true;
                if reserve {
                    self.output.move_to_back(index);
                } else {
                    self.output.remove(index);
                    self.refresh(index);
                }
                Ok(Some((packet, selected)))
            }
            Ok(None) => {
                self.retire_empty_output(index);
                Ok(None)
            }
            Err(error) => {
                self.output.move_to_back(index);
                Err(error.into())
            }
        }
    }

    // What the general path would send for a parked slot is stale. The handover queues the slot's
    // output again. Gives whether other output is pending.
    #[cold]
    #[inline(never)]
    fn retire_parked_output(&mut self, id: ConnectionId) -> Result<bool, EndpointError> {
        self.retained_slot(id)?;
        self.output.remove(id.slot);
        Ok(self.has_pending_output())
    }

    fn retire_empty_output(&mut self, index: usize) {
        let slot = self.slots[index].as_mut().unwrap();
        self.output.remove(index);
        let closed = slot.connection.state() == State::Closed;
        if closed {
            slot.closed_output_drained = true;
        }
        let reclaim = closed && slot.released && !slot.connection.reset_pending();
        if reclaim {
            self.reclaim(index);
        } else {
            let slot = self.slots[index].as_ref().unwrap();
            self.timer_turn
                .refresh(&mut self.deadlines, index, slot, false, false);
            if self.fast_path_egress_armed != 0 {
                self.fast_path_try_arm_slot_if_armed(index, false);
            }
        }
    }

    // Also returns the zone a selected stateless reply was queued with.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)] // Selection policy and reusable output carriers stay explicit.
    fn poll_transmit_inner(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        packet_limit: usize,
        gather: bool,
        reserve: bool,
        selected: Option<Option<ConnectionId>>,
        gso: Option<crate::GsoLimits>,
        mut shared: Option<&mut Vec<crate::Payload>>,
        mut reply: ReplyHeader<'_>,
    ) -> Result<(PollTransmit, Option<SelectedOutput>, Option<ntcp_path::LinkId>, Option<ListenerId>), EndpointError> {
        self.clock(now)?;
        for _ in 0..budget {
            if !self.cleanup.is_empty() {
                self.cleanup_one();
            }
            let stateless_held = self.reservation_of(None).is_some();
            let search = || {
                self.output.iter().find(|&index| {
                    let id = self.id(index);
                    !self.is_output_reserved(id) && selected.is_none_or(|owner| owner == Some(id))
                })
            };
            // A selected connection is looked up in the ready queue, not
            // searched for: the entry the search finds, without a walk of
            // every ready connection.
            let next = match selected {
                Some(Some(id)) => {
                    let next = (id.slot < self.slots.len()
                        && self.output.contains(id.slot)
                        && self.id(id.slot) == id
                        && !self.is_output_reserved(id))
                    .then_some(id.slot);
                    debug_assert_eq!(next, search());
                    next
                }
                _ => search(),
            };
            if !stateless_held
                && self.stateless_pending()
                && selected.is_none_or(|owner| owner.is_none())
                && (self.control_turn || next.is_none() || selected == Some(None))
            {
                let stateless_cap = out.len().min(packet_limit);
                if self.control.is_empty() {
                    match self.time_wait_ack(now, &mut out[..stateless_cap], reply.as_mut())? {
                        Some((output, zone)) => {
                            let len = output.packet.unwrap().len;
                            let sel = SelectedOutput {
                                total_len: len,
                                written_len: len,
                                payload_offset: 0,
                                payload_len: 0,
                                keepalive_garbage: false,
                            };
                            return Ok((output, Some(sel), zone, None));
                        }
                        None => continue,
                    }
                }
                let mut entry = *self.control.front().unwrap();
                // A managed drain sizes a stateless reply with the header and
                // budget of the path its provider selects for it now: routes or
                // path budgets changed since queueing must neither refuse a
                // reply that fits nor emit one that no longer does.
                if let Some(resize) = reply.as_mut() {
                    let fwd = entry
                        .ipv4_options
                        .source_route
                        .as_ref()
                        .and_then(|route| route.hops().first().copied())
                        .map(IpAddr::V4)
                        .unwrap_or(entry.ip.destination);
                    let (hdr, budget) = resize(entry.ip, fwd, entry.zone, entry.dscp);
                    if entry.ip.destination.is_ipv6() {
                        entry.path_header = hdr;
                    }
                    entry.path_budget = budget;
                }
                let mut option_bytes = [0u8; 40];
                let option_len = wire::write_options(&entry.options, &mut option_bytes);
                if let Some(budget) = self.stateless_tcp_budget(
                    entry.ip,
                    entry.ipv4_options,
                    entry.path_header,
                    entry.path_budget,
                )? && budget < 20 + option_len as u32
                {
                    self.control.pop_front();
                    self.oversized_control += 1;
                    self.drop_reply(DropReason::PktTooBig, entry.ip, entry.header);
                    continue;
                }
                if packet_limit < 20 + option_len {
                    self.control.pop_front();
                    self.oversized_control += 1;
                    self.drop_reply(DropReason::PktTooBig, entry.ip, entry.header);
                    continue;
                }
                let partial = self.config.connection.tcp_checksum_offload;
                let len = wire::encode_with(
                    entry.ip,
                    entry.header,
                    &option_bytes[..option_len],
                    &[],
                    &mut out[..stateless_cap],
                    partial,
                )
                .map_err(Error::Wire)?;
                self.control.pop_front();
                self.control_turn = false;
                let sel = SelectedOutput {
                    total_len: len,
                    written_len: len,
                    payload_offset: 0,
                    payload_len: 0,
                    keepalive_garbage: false,
                };
                let flow_label = match (entry.ip.source, entry.ip.destination) {
                    (IpAddr::V6(src), IpAddr::V6(dst)) => self.ipv6_flow_label(
                        src,
                        dst,
                        entry.header.source_port,
                        entry.header.destination_port,
                        None,
                    ),
                    _ => 0,
                };
                return Ok((
                    PollTransmit {
                        packet: Some(Transmit {
                            connection: None,
                            tx_timestamp: None,
                            ecn: 0,
                            ipv4_options: entry.ipv4_options,
                            ip: entry.ip,
                            len,
                            hop_limit: entry.hop_limit,
                            dscp: entry.dscp,
                            flow_label,
                            mark: entry.mark,
                        }),
                        more_work: self.has_pending_output(),
                    },
                    Some(sel),
                    entry.zone,
                    entry.listener,
                ));
            }
            let Some(index) = next else {
                continue;
            };
            let id = self.id(index);
            // A selected connection was taken off the fast path by the caller.
            if selected.is_none()
                && !self.fast_path_ensure_cold_slot_with_reason(index, crate::FastPathExitReason::EndpointColdOutput)
            {
                self.retire_parked_output(id)?;
                continue;
            }
            if let Some((packet, sel)) = self.poll_connection(
                now,
                out,
                id,
                packet_limit,
                gather,
                reserve,
                gso,
                shared.as_deref_mut(),
            )? {
                return Ok((
                    PollTransmit {
                        packet: Some(packet),
                        more_work: self.has_pending_output(),
                    },
                    Some(sel),
                    None,
                    None,
                ));
            }
        }
        Ok((
            PollTransmit {
                packet: None,
                more_work: self.has_pending_output(),
            },
            None,
            None,
            None,
        ))
    }
}

#[cfg(test)]
mod recovery_observation_tests {
    use super::*;
    use crate::InitialWindow;
    use alloc::vec;
    use core::net::Ipv4Addr;

    fn sa(host: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)), port)
    }
    fn ep(cfg: EndpointConfig, seed: u8, now: u64) -> Endpoint {
        Endpoint::new(cfg, [seed; 32], now, |_| true).unwrap()
    }
    fn packet(endpoint: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) {
        let mut bytes = vec![0; 2000];
        let packet = endpoint.poll_transmit(now, &mut bytes, 16).unwrap().packet.unwrap();
        bytes.truncate(packet.len);
        (packet, bytes)
    }
    fn xfer(from: &mut Endpoint, to: &mut Endpoint, now: u64) -> Transmit {
        let (tx, bytes) = packet(from, now);
        to.input(now, tx.ip, &bytes).unwrap();
        tx
    }
    fn abort_and_reclaim(endpoint: &mut Endpoint, id: ConnectionId) {
        endpoint.abort(id).unwrap();
        endpoint.release(id).unwrap();
        endpoint.poll_transmit(1, &mut [0; 128], 16).unwrap();
        endpoint.on_timeout(240_000_001, 16).unwrap();
        endpoint.poll_transmit(240_000_001, &mut [0; 128], 16).unwrap();
    }
    fn drain_tx(endpoint: &mut Endpoint, now: u64) {
        while endpoint.poll_transmit(now, &mut [0; 2000], 16).unwrap().more_work {}
    }

    #[test]
    fn transport_info_samples_endpoint_clock_for_dormant_connection_without_mutation() {
        let mut endpoint = ep(EndpointConfig::default(), 1, 0);
        let id = endpoint.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
        endpoint.write(id, b"queued during handshake").unwrap();
        assert_eq!(endpoint.slot(id).unwrap().connection.transport_info().busy_time_us, 0);
        endpoint.on_timeout(100_000, 0).unwrap();
        let info = crate::allocation_tests::fail_after(0, || endpoint.transport_info(id).unwrap());
        assert_eq!((info.busy_time_us, info.last_data_recv_ms), (100_000, 100));
        assert_eq!(endpoint.transport_info(id).unwrap(), info);
        assert_eq!(endpoint.slot(id).unwrap().connection.transport_info().busy_time_us, 0);
    }

    #[test]
    fn caller_units_endpoint_isn_control_epoch_deadlines_and_guards() {
        use crate::connection::{CallerTimebase, TimestampGranularity};
        for granularity in [TimestampGranularity::Milliseconds, TimestampGranularity::Microseconds] {
            let trace = |scale: u64| {
                let cfg = EndpointConfig {
                    max_connections: 1,
                    max_listeners: 1,
                    max_control_packets: 1,
                    connection: ConnectionConfig {
                        timestamps: true,
                        timestamp_granularity: granularity,
                        timebase: CallerTimebase { units_per_second: 1_000_000 * scale, ..Default::default() },
                        send_capacity: 64,
                        receive_capacity: 64,
                        mss: 8,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let tuple = Tuple { local: sa(1, 40000), remote: sa(2, 8080) };
                let mut endpoint = ep(cfg.clone(), 1, 0);
                let first_isn = endpoint.isn(ScopedTuple::unscoped(tuple));
                endpoint.clock(4000 * scale).unwrap();
                let next_isn = endpoint.isn(ScopedTuple::unscoped(tuple));
                assert_eq!(next_isn.wrapping_sub(first_isn), 1000);
                let id = endpoint.connect(4000 * scale, tuple.local, tuple.remote).unwrap();
                let (_, syn) = packet(&mut endpoint, 4000 * scale);
                assert_eq!((endpoint.next_deadline(), endpoint.transport_info(id).unwrap().rto_us), (Some(1_004_000 * scale), 1_000_000));
                assert_eq!(endpoint.clock(4000 * scale - 1), Err(Error::TimeWentBackwards.into()));
                let half = (1u64 << 31) * granularity.tick_us() * scale;
                assert_eq!(endpoint.clock(4000 * scale + half), Err(Error::AmbiguousTimeJump.into()));
                endpoint.clock(4000 * scale + half - 1).unwrap();
                endpoint.clock(4000 * scale + half).unwrap();

                let mut control = ep(cfg.clone(), 1, 0);
                let ip = IpMetadata { source: tuple.local.ip(), destination: tuple.remote.ip() };
                let incoming = wire::parse(ip, &syn).unwrap();
                control.reset_for(ip, None, &incoming, None);
                assert_eq!(control.control_count, 1);
                packet(&mut control, 0);
                control.clock(1_000_000 * scale - 1).unwrap();
                control.reset_for(ip, None, &incoming, None);
                assert!(control.control.is_empty());
                control.clock(1_000_000 * scale).unwrap();
                control.reset_for(ip, None, &incoming, None);
                assert_eq!(control.control.len(), 1);
                let (_, reset) = packet(&mut control, 1_000_000 * scale);

                let mut passive = ep(cfg.clone(), 2, 0);
                passive.listen(tuple.remote, 1).unwrap();
                passive.input(0, ip, &syn).unwrap();
                let child = passive.connection_id(Tuple { local: tuple.remote, remote: tuple.local }).unwrap();
                passive.abort(child).unwrap();
                let (_, reset_child) = packet(&mut passive, 0);
                assert!(reset_child[13] & RST != 0 && !passive.connection_exists(child) && passive.next_deadline().is_none());

                let mut end = ep(cfg, 1, u64::MAX - 1);
                end.connect(u64::MAX - 1, tuple.local, tuple.remote).unwrap();
                packet(&mut end, u64::MAX - 1);
                assert_eq!(end.next_deadline(), Some(u64::MAX));
                (first_isn, next_isn, syn, reset)
            };
            assert_eq!(trace(1), trace(1000));
        }
    }

    #[test]
    fn sender_metadata_global_peak_and_buffer_setters_budget() {
        // External producer admission checks peak budget without mutating state on refusal.
        let cfg = EndpointConfig {
            preallocate_connections: 0,
            connection: ConnectionConfig { send_capacity: 128, receive_capacity: 1, mss: 64, ..Default::default() },
            ..Default::default()
        };
        let mut endpoint = ep(cfg, 1, 0);
        let id = endpoint.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
        let charged = endpoint.buffer_bytes();
        endpoint.config.max_buffer_bytes = charged;
        let req = TxTimestampRequest::default();
        assert_eq!(
            crate::allocation_tests::fail_after(0, || endpoint.prepare_write_admission(id, 128, None, req)),
            Err(Error::WouldBlock.into())
        );
        assert_eq!((endpoint.memory_throttled_writes(), endpoint.send_progress(id).unwrap().queued_end, endpoint.buffer_bytes()), (1, 0, charged));
        endpoint.config.max_buffer_bytes = usize::MAX;
        assert_eq!(endpoint.prepare_write_admission(id, 128, None, req), Ok(128));
        let prepared = endpoint.buffer_bytes();
        assert!(prepared > charged && prepared == endpoint.slot(id).unwrap().connection.buffer_charge() + endpoint.tx_pool_bytes());
        crate::allocation_tests::fail_after(0, || {
            assert_eq!(endpoint.write_with_timestamp(id, &[1; 128], false, true, None, req), Ok(128));
        });
        assert_eq!(endpoint.buffer_bytes(), prepared);

        // Buffer capacity setters allocate nothing within a full budget.
        for (send, receive) in [(2048, 1), (1024, 2048), (2048, 2048)] {
            let cfg = EndpointConfig {
                preallocate_connections: 0,
                connection: ConnectionConfig { send_capacity: 1024, receive_capacity: 1, mss: 64, ..Default::default() },
                ..Default::default()
            };
            let mut e = ep(cfg, 1, 0);
            let id = e.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
            let old = e.buffer_bytes();
            e.config.max_buffer_bytes = old;
            e.set_buffer_capacities(id, send, receive).unwrap();
            assert_eq!((e.buffer_capacities(id).unwrap(), e.buffer_bytes(), e.slot(id).unwrap().connection.buffer_charge()), ((send, receive), old, old));
            e.set_buffer_capacities(id, 1, 1).unwrap();
            assert_eq!(e.buffer_bytes(), old);
        }
    }

    #[test]
    fn open_charge_and_reserved_tuple_insert_lifecycle() {
        for target in [0, 1] {
            let cfg = EndpointConfig {
                max_connections: 1,
                max_listeners: 1,
                preallocate_connections: target,
                connection: ConnectionConfig { receive_capacity: 17, send_capacity: 17, mss: 8, ..Default::default() },
                ..Default::default()
            };
            let tuple = Tuple { local: sa(1, 40000), remote: sa(2, 8080) };
            let mut e = ep(cfg, 1, 0);
            assert_eq!(e.buffer_bytes(), 0);
            let charge = Connection::open_bytes(8).unwrap();
            let occupied = Tuple { local: tuple.local, remote: sa(2, 8081) };
            e.tuples.buckets.fill(Bucket::occupied(ScopedTuple::unscoped(occupied), 0));
            let connection = e.new_connection(tuple, 100, None).unwrap();
            assert_eq!(e.buffer_bytes(), charge);
            assert_eq!(e.insert(connection, None, None), Err(EndpointError::LimitReached));
            assert_eq!(e.buffer_bytes(), 0);
            e.tuples.buckets.fill(Bucket::Empty);
            let id = e.connect(0, tuple.local, tuple.remote).unwrap();
            assert_eq!(e.buffer_bytes(), charge);
            assert_eq!(e.connect(0, tuple.local, sa(2, 8081)), Err(EndpointError::LimitReached));
            e.abort(id).unwrap();
            e.release(id).unwrap();
            e.poll_transmit(0, &mut [0; 128], 16).unwrap();
            assert_eq!(e.buffer_bytes(), 0);
        }

        // Duplicate/live-owner replacement rejected; reset drain reclaims tuple.
        let cfg = EndpointConfig { max_connections: 3, ..Default::default() };
        let tuple = Tuple { local: sa(1, 40000), remote: sa(2, 8080) };
        let (mut a, mut b) = (ep(cfg.clone(), 1, 0), ep(cfg, 2, 0));
        b.listen(tuple.remote, 1).unwrap();
        a.connect(0, tuple.local, tuple.remote).unwrap();
        xfer(&mut a, &mut b, 0);
        let rev = Tuple { local: tuple.remote, remote: tuple.local };
        let owner = b.connection_id(rev).unwrap();
        b.abort(owner).unwrap();
        let charge = b.buffer_bytes();
        for replaces in [None, Some(Target::Connection(owner.slot)), Some(Target::TimeWait(0))] {
            let conn = b.new_connection(rev, 100, None).unwrap();
            assert_eq!(b.insert(conn, None, replaces), Err(EndpointError::AddressInUse));
            assert_eq!((b.connection_id(rev), b.buffer_bytes()), (Some(owner), charge));
        }
        assert_eq!(packet(&mut b, 0).0.connection, Some(owner));
        assert!(b.next_deadline().is_none() && !b.connection_exists(owner) && b.connection_id(rev).is_none());
    }

    #[test]
    fn rack_deadline_budget_ready_queue_and_stable_owner() {
        let cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 1,
            connection: ConnectionConfig {
                mss: 1000,
                sack: true,
                rack: true,
                prr: true,
                prr_pacing: false,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let tuple = Tuple { local: sa(1, 40000), remote: sa(2, 8080) };
        let (mut a, mut b) = (ep(cfg.clone(), 1, 0), ep(cfg, 2, 0));
        let listener = b.listen(tuple.remote, 4).unwrap();
        let client = a.connect(0, tuple.local, tuple.remote).unwrap();
        assert!(a.connection_id(tuple) == Some(client) && a.connection_exists(client));
        assert!(!a.connection_exists(ConnectionId { generation: client.generation + 1, ..client }));
        assert_eq!(xfer(&mut a, &mut b, 0).connection, Some(client));
        let (tx, bytes) = packet(&mut b, 0);
        let child = tx.connection.unwrap();
        a.input(100_000, tx.ip, &bytes).unwrap();
        xfer(&mut a, &mut b, 100_000);
        assert_eq!(b.accept(listener).unwrap(), child);
        a.write(client, &[1; 10_000]).unwrap();
        let sent: Vec<_> = (0..10).map(|_| packet(&mut a, 100_000)).collect();
        b.input(200_000, sent[7].0.ip, &sent[7].1).unwrap();
        xfer(&mut b, &mut a, 200_000);
        assert_eq!(a.next_deadline(), Some(225_000));
        assert!(!a.on_timeout(224_999, 1).unwrap() && a.on_timeout(225_000, 0).unwrap() && !a.on_timeout(225_000, 1).unwrap());
        assert!(a.has_pending_output());
        let info = a.transport_info(client).unwrap();
        assert_eq!((info.recovery, info.lost, info.sacked, b.transport_info(child).unwrap().receive_used), (true, 7, 1, 1000));
        a.enable_output_reservations().unwrap();
        let mut bytes = vec![0; 1500];
        assert!(a.poll_reserved_transmit(225_000, &mut [0; 20], 16).is_err() && a.has_pending_output());
        let (out, att) = a.poll_reserved_transmit(225_000, &mut bytes, 16).unwrap();
        assert_eq!(out.packet.unwrap().connection, Some(client));
        assert!(a.reject_unsubmitted(att.unwrap()).unwrap());
        let (out, att) = a.poll_reserved_transmit(225_000, &mut bytes, 16).unwrap();
        let tx = out.packet.unwrap();
        bytes.truncate(tx.len);
        assert!(a.accept_transmit(225_000, att.unwrap()).unwrap());
        let parsed = wire::parse(tx.ip, &bytes).unwrap();
        assert_eq!((parsed.header.sequence, parsed.payload.len()), (wire::parse(sent[0].0.ip, &sent[0].1).unwrap().header.sequence, 1000));
        assert!(a.poll_transmit(225_000, &mut [0; 1500], 16).unwrap().packet.is_none());
        a.abort(client).unwrap();
        a.release(client).unwrap();
        assert!(a.connection_exists(client) && a.state(client) == Err(EndpointError::InvalidHandle));
        let (tx, bytes) = packet(&mut a, 225_000);
        assert!(tx.connection == Some(client) && wire::parse(tx.ip, &bytes).unwrap().header.flags & RST != 0);
        assert!(a.connection_id(tuple).is_none() && !a.connection_exists(client) && a.transport_info(client) == Err(EndpointError::InvalidHandle));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
    //= type=test
    //= reason=TIME-WAIT expiry removes mapping and reclaims released storage; unreleased terminal handle intentionally survives for status.
    //# If the time-wait timeout expires on a connection, delete the TCB, enter the CLOSED
    //# state, and return.
    fn released_timewait_keeps_its_tuple_and_rejects_reused_generation() {
        let cfg = EndpointConfig { max_connections: 2, max_listeners: 1, ..Default::default() };
        let (local, remote) = (sa(1, 40000), sa(2, 8080));
        let (mut a, mut b) = (ep(cfg.clone(), 1, 0), ep(cfg, 2, 0));
        let listener = b.listen(remote, 2).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        xfer(&mut a, &mut b, 0);
        let (tx, bytes) = packet(&mut b, 0);
        a.input(100, tx.ip, &bytes).unwrap();
        xfer(&mut a, &mut b, 100);
        let child = b.accept(listener).unwrap();
        a.shutdown(client).unwrap();
        xfer(&mut a, &mut b, 200);
        xfer(&mut b, &mut a, 200);
        b.shutdown(child).unwrap();
        xfer(&mut b, &mut a, 300);
        xfer(&mut a, &mut b, 300);
        assert!(a.state(client) == Ok(State::TimeWait) && a.connection_exists(client));
        a.release(client).unwrap();
        assert!(!a.connection_exists(client) && a.state(client) == Err(EndpointError::InvalidHandle));
        let expiry = a.next_deadline().unwrap();
        assert_eq!(a.connect(expiry - 1, local, remote), Err(EndpointError::AddressInUse));
        a.on_timeout(expiry, 8).unwrap();
        a.poll_transmit(expiry, &mut [0; 2000], 8).unwrap();
        assert!(!a.connection_exists(client));
        let replacement = a.connect(expiry, local, remote).unwrap();
        assert!(replacement != client && a.connection_exists(replacement) && !a.connection_exists(client));
        assert_eq!(a.transport_info(client), Err(EndpointError::InvalidHandle));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc6928#section-12
    //= type=test
    //= reason=Bounded local/remote-IP FIFO records transport-inferred initial/restart burst loss only, not setup success or unmeasured telemetry. Later connections select RFC3390/Rfc5681; cache capacity/eviction/no-loss behavior are tested. Retention is deliberately conservative until FIFO eviction; no deployment monitoring claim.
    //# The sender SHOULD cache such information about connection setups using an initial window larger than allowed by RFC 3390, and new connections SHOULD fall back to the initial window allowed by RFC 3390 if there is evidence of performance issues.
    fn iw10_setup_loss_cache_is_bounded_and_selects_fallback() {
        let cfg = EndpointConfig {
            max_connections: 16,
            max_setup_cache_entries: 1,
            connection: ConnectionConfig { mss: 1_000, nagle: false, initial_window: InitialWindow::Iw10, ..Default::default() },
            ..Default::default()
        };
        let (mut a, mut now) = (ep(cfg.clone(), 1, 0), 0);
        for host in [2, 3] {
            drain_tx(&mut a, now);
            let (local, remote) = (sa(1, 40000), sa(host, 8080));
            let mut b = ep(cfg.clone(), 2, now);
            let listener = b.listen(remote, 4).unwrap();
            let client = a.connect(now, local, remote).unwrap();
            xfer(&mut a, &mut b, now);
            xfer(&mut b, &mut a, now + 10);
            xfer(&mut a, &mut b, now + 20);
            b.accept(listener).unwrap();
            assert!(a.setup_loss_cache.is_empty() || host == 3);
            let fresh = a.connect(now + 20, sa(1, 40001), remote).unwrap();
            assert_eq!(a.transport_info(fresh).unwrap().cwnd, 10_000);
            a.write(client, &[7; 5_000]).unwrap();
            drain_tx(&mut a, now + 30);
            let deadline = a.slot(client).unwrap().connection.next_deadline().unwrap();
            a.on_timeout(deadline, 16).unwrap();
            assert!(a.slot(client).unwrap().connection.iw_setup_loss());
            assert_eq!(a.setup_loss_cache.len(), 1);
            assert_eq!(a.setup_loss_cache[0], (local.ip(), remote.ip(), None));
            let fallback = a.connect(deadline, sa(1, 40002), remote).unwrap();
            assert_eq!(a.transport_info(fallback).unwrap().cwnd, 4_000);
            now = deadline + 100;
        }
        let evicted = a.connect(now, sa(1, 40003), sa(2, 8080)).unwrap();
        assert_eq!(a.transport_info(evicted).unwrap().cwnd, 10_000);
    }

    //= https://www.rfc-editor.org/rfc/rfc6928#section-12
    //= type=test
    //= reason=One-shot iw_setup_loss_pending publication releases refresh_work_held after caching and prevents evicted keys from being re-inserted on subsequent refreshes of still-open older connections.
    //# The sender SHOULD cache such information about connection setups using an initial window larger than allowed by RFC 3390, and new connections SHOULD fall back to the initial window allowed by RFC 3390 if there is evidence of performance issues.
    #[test]
    fn iw10_setup_loss_cache_one_shot_no_eviction_thrash() {
        let cfg = EndpointConfig {
            max_connections: 16,
            max_setup_cache_entries: 1,
            connection: ConnectionConfig {
                mss: 1_000,
                nagle: false,
                initial_window: InitialWindow::Iw10,
                ..Default::default()
            },
            ..Default::default()
        };
        let (mut a, mut now) = (ep(cfg.clone(), 1, 0), 0);

        // Establish client1 -> host 2 and trigger IW10 setup loss.
        let (local1, remote1) = (sa(1, 41000), sa(2, 8080));
        let mut b1 = ep(cfg.clone(), 2, now);
        let l1 = b1.listen(remote1, 4).unwrap();
        let client1 = a.connect(now, local1, remote1).unwrap();
        xfer(&mut a, &mut b1, now);
        xfer(&mut b1, &mut a, now + 10);
        xfer(&mut a, &mut b1, now + 20);
        let server1 = b1.accept(l1).unwrap();
        a.write(client1, &[7; 5_000]).unwrap();
        drain_tx(&mut a, now + 30);
        let dl1 = a.slot(client1).unwrap().connection.next_deadline().unwrap();
        a.on_timeout(dl1, 16).unwrap();
        assert!(a.slot(client1).unwrap().connection.iw_setup_loss());
        assert!(!a.slot(client1).unwrap().connection.refresh_work(), "one-shot setup-loss publish must release refresh_work_held");
        assert_eq!(a.setup_loss_cache.len(), 1);
        assert_eq!(a.setup_loss_cache[0], (local1.ip(), remote1.ip(), None));
        now = dl1 + 100;
        drain_tx(&mut a, now);

        // While client1 stays OPEN, establish client2 -> host 3 and trigger IW10 setup loss, evicting host 2.
        let (local2, remote2) = (sa(1, 41001), sa(3, 8080));
        let mut b2 = ep(cfg.clone(), 3, now);
        let l2 = b2.listen(remote2, 4).unwrap();
        let client2 = a.connect(now, local2, remote2).unwrap();
        xfer(&mut a, &mut b2, now);
        xfer(&mut b2, &mut a, now + 10);
        xfer(&mut a, &mut b2, now + 20);
        b2.accept(l2).unwrap();
        a.write(client2, &[8; 5_000]).unwrap();
        drain_tx(&mut a, now + 30);
        let dl2 = a.slot(client2).unwrap().connection.next_deadline().unwrap();
        a.on_timeout(dl2, 16).unwrap();
        assert_eq!(a.setup_loss_cache.len(), 1);
        assert_eq!(a.setup_loss_cache[0], (local2.ip(), remote2.ip(), None));
        now = dl2 + 100;
        drain_tx(&mut a, now);

        // Drive further peer data, reads, and ACK output on still-open client1 (forcing repeated Endpoint::refresh on client1).
        b1.write(server1, b"hello").unwrap();
        xfer(&mut b1, &mut a, now);
        b1.write(server1, b"world").unwrap();
        xfer(&mut b1, &mut a, now + 10);
        let mut got = [0u8; 16];
        assert_eq!(a.read(client1, &mut got).unwrap(), 10);
        assert_eq!(&got[..10], b"helloworld");
        xfer(&mut a, &mut b1, now + 10);
        assert!(a.slot(client1).unwrap().connection.iw_setup_loss());
        assert!(!a.slot(client1).unwrap().connection.refresh_work());

        // Evicted host 2 MUST NOT be re-inserted and host 3 MUST NOT be evicted!
        assert_eq!(a.setup_loss_cache.len(), 1);
        assert_eq!(a.setup_loss_cache[0], (local2.ip(), remote2.ip(), None));
        let to_host3 = a.connect(now + 30, sa(1, 41002), remote2).unwrap();
        assert_eq!(a.transport_info(to_host3).unwrap().cwnd, 4_000);
        let to_host2 = a.connect(now + 30, sa(1, 41003), remote1).unwrap();
        assert_eq!(a.transport_info(to_host2).unwrap().cwnd, 10_000);
    }

    #[test]
    fn tx_timestamp_discard_targeted_cancel_and_capacity_budget() {
        use crate::{TxStreamRange, TxTimestampOutcome as Outcome};
        use TxTimestampSource::{Hardware, Software};
        use TxTimestampStage::{Acknowledged, Scheduled, Transmit};
        let clock = TxTimestampClock::RealtimeNanoseconds;
        let all_req = TxTimestampRequest { cookie: 7, scheduled: true, software_transmit: true, hardware_transmit: true, acknowledged: true };

        // 1) Logical cookie discard releases only selected cookie.
        let mut e = ep(EndpointConfig::default(), 1, 0);
        let id = e.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
        e.set_tx_timestamp_capacity(id, 2).unwrap();
        for cookie in [1, 2] {
            e.write_with_timestamp(id, b"x", true, false, None, TxTimestampRequest { cookie, acknowledged: true, ..Default::default() }).unwrap();
        }
        e.cancel_tx_timestamps(id).unwrap();
        e.discard_tx_timestamp_request(id, 1).unwrap();
        assert_eq!((e.next_tx_timestamp(id).unwrap().unwrap().cookie, e.next_tx_timestamp(id).unwrap()), (2, None));
        e.set_tx_timestamp_capacity(id, 0).unwrap();
        assert_eq!(e.send_progress(id).unwrap().queued_end, 2);

        // 2) Targeted TX cancel preserves other phases, ranges, ready events, and generation checks.
        let mut e = ep(EndpointConfig::default(), 1, 0);
        let id = e.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
        e.set_tx_timestamp_capacity(id, 12).unwrap();
        for byte in [b"a", b"b", b"c"] {
            e.write_with_timestamp(id, byte, false, false, None, all_req).unwrap();
        }
        let token = TxTimestampToken::new(id, TxStreamRange { start: 0, end: 2 });
        e.report_tx_timestamp(token, Software, 123, clock).unwrap();
        e.cancel_tx_timestamp(token, Software).unwrap();
        e.cancel_tx_timestamp(token, Hardware).unwrap();
        e.cancel_tx_timestamp(token, Hardware).unwrap();
        e.report_tx_timestamp(token, Hardware, 456, clock).unwrap();
        let events: Vec<_> = core::iter::from_fn(|| e.next_tx_timestamp(id).unwrap()).collect();
        assert!(events.len() == 4 && events.iter().all(|ev| ev.stage == Transmit && ev.target < 2));
        for ev in events {
            assert_eq!(ev.outcome, if ev.source == Software { Outcome::Recorded { value: 123, clock } } else { Outcome::Cancelled });
        }
        for stage in [Scheduled, Acknowledged] {
            e.slot_mut(id).unwrap().connection.tx_timestamps.observe(TxStreamRange { start: 0, end: 3 }, stage, Software, 789, clock);
        }
        for _ in 0..6 {
            let ev = e.next_tx_timestamp(id).unwrap().unwrap();
            assert!(matches!(ev.stage, Scheduled | Acknowledged) && ev.outcome == Outcome::Recorded { value: 789, clock });
        }
        let last = TxTimestampToken::new(id, TxStreamRange { start: 2, end: 3 });
        for src in [Software, Hardware] { e.report_tx_timestamp(last, src, 999, clock).unwrap(); }
        for _ in 0..2 {
            let ev = e.next_tx_timestamp(id).unwrap().unwrap();
            assert_eq!((ev.target, ev.outcome), (2, Outcome::Recorded { value: 999, clock }));
        }
        assert_eq!(e.next_tx_timestamp(id).unwrap(), None);
        e.abort(id).unwrap();
        e.release(id).unwrap();
        assert_eq!(e.cancel_tx_timestamp(token, Hardware), Err(EndpointError::InvalidHandle));
        e.poll_transmit(1, &mut [0; 128], 16).unwrap();
        e.on_timeout(240_000_001, 16).unwrap();
        e.poll_transmit(240_000_001, &mut [0; 128], 16).unwrap();
        let rep = e.connect(240_000_001, sa(1, 40000), sa(2, 8080)).unwrap();
        assert!(rep.slot == id.slot && rep.generation != id.generation);
        e.set_tx_timestamp_capacity(rep, 4).unwrap();
        e.write_with_timestamp(rep, b"a", false, false, None, all_req).unwrap();
        assert_eq!((e.cancel_tx_timestamp(token, Hardware), e.next_tx_timestamp(rep).unwrap()), (Err(EndpointError::InvalidHandle), None));

        // 3) TX timestamp capacity peak budget, alloc failure, and buffer resize.
        let mut e = ep(EndpointConfig::default(), 1, 0);
        let id = e.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
        let base = e.buffer_bytes();
        e.config.max_buffer_bytes = base + e.reserve_bytes();
        assert_eq!((e.set_tx_timestamp_capacity(id, 1), e.buffer_bytes()), (Err(Error::NoMemory.into()), base));
        e.config.max_buffer_bytes = usize::MAX;
        assert_eq!(crate::allocation_tests::fail_after(0, || e.set_tx_timestamp_capacity(id, 4)), Err(Error::NoMemory.into()));
        assert_eq!(e.buffer_bytes(), base);
        e.set_tx_timestamp_capacity(id, 4).unwrap();
        let charge = e.buffer_bytes() - base;
        assert!(charge > 0);
        e.config.max_buffer_bytes = base + e.reserve_bytes() + 2 * charge;
        assert_eq!((e.set_tx_timestamp_capacity(id, 8), e.buffer_bytes()), (Err(Error::NoMemory.into()), base + charge));
        e.config.max_buffer_bytes = base + e.reserve_bytes() + 3 * charge;
        e.set_tx_timestamp_capacity(id, 8).unwrap();
        assert_eq!(e.buffer_bytes(), base + 2 * charge);
        assert_eq!(crate::allocation_tests::fail_after(0, || e.set_tx_timestamp_capacity(id, 4)), Err(Error::NoMemory.into()));
        assert_eq!(e.buffer_bytes(), base + 2 * charge);
        e.set_tx_timestamp_capacity(id, 4).unwrap();
        assert_eq!(e.buffer_bytes(), base + charge);
        e.config.max_buffer_bytes = usize::MAX;
        e.write_with_timestamp(id, b"x", false, false, None, all_req).unwrap();
        assert_eq!(e.set_tx_timestamp_capacity(id, 3), Err(Error::WouldBlock.into()));
        assert_eq!(crate::allocation_tests::fail_after(0, || e.set_tx_timestamp_capacity(id, 8)), Err(Error::NoMemory.into()));
        e.set_tx_timestamp_capacity(id, 8).unwrap();
        e.cancel_tx_timestamps(id).unwrap();
        e.set_tx_timestamp_capacity(id, 4).unwrap();
        assert_eq!(e.set_tx_timestamp_capacity(id, 0), Err(Error::WouldBlock.into()));
        for _ in 0..4 { assert_eq!(e.next_tx_timestamp(id).unwrap().unwrap().outcome, Outcome::Cancelled); }
        let (send, recv) = e.buffer_capacities(id).unwrap();
        e.config.max_buffer_bytes = e.buffer_bytes() + e.reserve_bytes();
        e.set_buffer_capacities(id, send * 2, recv * 2).unwrap();
        assert_eq!(e.buffer_bytes(), e.slot(id).unwrap().connection.buffer_charge() + e.tx_pool_bytes());
        let retained = e.buffer_bytes();
        e.set_tx_timestamp_capacity(id, 0).unwrap();
        assert_eq!(e.buffer_bytes(), retained - charge);
        abort_and_reclaim(&mut e, id);
        assert_eq!(e.buffer_bytes(), 0);
        let rep = e.connect(240_000_001, sa(1, 40000), sa(2, 8080)).unwrap();
        assert!(rep.slot == id.slot && rep.generation != id.generation);
        assert_eq!(e.write_with_timestamp(rep, b"x", false, false, None, all_req), Err(Error::WouldBlock.into()));
    }

    #[test]
    fn rx_timestamp_capacity_budget_listener_constructor_and_slot_reuse() {
        use crate::{RxTimestamp, TimestampClock};
        let stamps = RxPacketTimestamps {
            software: Some(RxTimestamp { value: 7, clock: TimestampClock::RealtimeNanoseconds }),
            hardware: None,
        };

        // 1) Connection RX timestamp capacity budget, resize, rollback, and release.
        let mut e = ep(EndpointConfig::default(), 1, 0);
        let id = e.connect(0, sa(1, 40000), sa(2, 8080)).unwrap();
        let base = e.buffer_bytes();
        e.config.max_buffer_bytes = base + e.reserve_bytes();
        assert_eq!(e.set_rx_timestamp_capacity(id, 1), Err(Error::NoMemory.into()));
        e.config.max_buffer_bytes = usize::MAX;
        assert_eq!(crate::allocation_tests::fail_after(0, || e.set_rx_timestamp_capacity(id, 1)), Err(Error::NoMemory.into()));
        assert_eq!(e.buffer_bytes(), base);
        e.set_rx_timestamp_capacity(id, 1).unwrap();
        let charge = e.buffer_bytes() - base;
        e.slot_mut(id).unwrap().connection.rx_timestamps.insert(0, 3, stamps);
        e.config.max_buffer_bytes = base + e.reserve_bytes() + 2 * charge;
        assert_eq!((e.set_rx_timestamp_capacity(id, 2), e.rx_timestamp_status(id).unwrap().retained_ranges), (Err(Error::NoMemory.into()), 1));
        assert_eq!(e.set_rx_timestamp_capacity(id, 0), Err(Error::WouldBlock.into()));
        e.config.max_buffer_bytes = base + e.reserve_bytes() + 3 * charge;
        assert_eq!(crate::allocation_tests::fail_after(0, || e.set_rx_timestamp_capacity(id, 2)), Err(Error::NoMemory.into()));
        e.set_rx_timestamp_capacity(id, 2).unwrap();
        assert_eq!((e.buffer_bytes(), e.slot(id).unwrap().connection.rx_timestamps.at(2)), (base + 2 * charge, stamps));
        let (send, recv) = e.buffer_capacities(id).unwrap();
        e.config.max_buffer_bytes = e.buffer_bytes() + e.reserve_bytes();
        e.set_buffer_capacities(id, send, recv * 2).unwrap();
        assert_eq!(e.buffer_bytes(), e.slot(id).unwrap().connection.buffer_charge());
        e.set_buffer_capacities(id, send, 1).unwrap();
        assert_eq!(e.slot(id).unwrap().connection.rx_timestamps.at(2), stamps);
        e.slot_mut(id).unwrap().connection.rx_timestamps.consumed(3);
        let retained = e.buffer_bytes();
        e.set_rx_timestamp_capacity(id, 0).unwrap();
        assert_eq!(e.buffer_bytes(), retained - 2 * charge);
        abort_and_reclaim(&mut e, id);
        assert_eq!(e.buffer_bytes(), 0);

        // 2) Listener RX timestamp budget & constructor allocation failures.
        let tuple = Tuple { local: sa(2, 8080), remote: sa(1, 40000) };
        let ip = IpMetadata { source: tuple.remote.ip(), destination: tuple.local.ip() };
        let mut syn = [0; 128];
        let n = wire::encode(
            ip,
            Header { source_port: 40000, destination_port: 8080, sequence: 100, acknowledgment: 0, flags: SYN, ae: false, window: 64, urgent_pointer: 0 },
            &[], b"abc", &mut syn,
        ).unwrap();
        let establish = |e: &mut Endpoint, child: ConnectionId| {
            let mut out = [0; 128];
            let tx = e.poll_transmit(4, &mut out, 16).unwrap().packet.unwrap();
            let reply = wire::parse(tx.ip, &out[..tx.len]).unwrap();
            assert_eq!(reply.header.acknowledgment, 101);
            let n = wire::encode(
                ip,
                Header { source_port: 40000, destination_port: 8080, sequence: 101, acknowledgment: reply.header.sequence.wrapping_add(1), flags: ACK, ae: false, window: 64, urgent_pointer: 0 },
                &[], &[], &mut out,
            ).unwrap();
            e.input(5, ip, &out[..n]).unwrap();
            assert_eq!((e.slot(child).unwrap().connection.rx_timestamps.at(2), e.peek(child, &mut out)), (stamps, Ok(3)));
            assert_eq!(&out[..3], b"abc");
        };
        let open_base = Connection::open_bytes(8).unwrap();
        let metadata = RxTimestamps::allocation_bytes(2).unwrap();
        let syn_data = {
            let mut d = alloc::collections::VecDeque::<ntcp_buffer::RxFrame>::new();
            d.try_reserve(1).unwrap();
            3 + d.capacity() * core::mem::size_of::<ntcp_buffer::RxFrame>()
        };
        let reserve = EndpointConfig::network_reserve()
            + EndpointConfig {
                connection: ConnectionConfig { mss: 8, ..Default::default() },
                ..Default::default()
            }
            .connection_reserve(0);
        for preallocate in [0, 1] {
            let cfg = EndpointConfig {
                max_connections: 2,
                max_listeners: 1,
                preallocate_connections: preallocate,
                max_buffer_bytes: open_base + metadata + syn_data + reserve,
                connection: ConnectionConfig { send_capacity: 17, receive_capacity: 17, mss: 8, ..Default::default() },
                ..Default::default()
            };
            let make = || {
                let mut e = ep(cfg.clone(), 2, 0);
                let l = e.listen(tuple.local, 2).unwrap();
                e.set_listener_rx_timestamp_capacity(l, 2).unwrap();
                (e, l)
            };
            let clean = |e: &Endpoint, l: ListenerId| {
                let r = e.listener(l).unwrap();
                assert!(e.buffer_bytes() == 0 && e.free.len() == 2 && e.slots.iter().all(Option::is_none));
                assert!(r.children.is_empty() && r.pending.is_empty() && e.connection_id(tuple).is_none());
            };
            let (mut e, l) = make();
            e.config.max_buffer_bytes = open_base + metadata + reserve;
            assert_eq!(e.set_listener_rx_timestamp_capacity(l, usize::MAX), Err(Error::NoMemory.into()));
            assert_eq!(e.set_listener_rx_timestamp_capacity(l, 3), Err(Error::NoMemory.into()));
            e.config.max_buffer_bytes = open_base + metadata + syn_data + reserve;
            assert_eq!((e.listener_rx_timestamp_capacity(l), e.listener_buffer_capacities(l)), (Ok(2), Ok((17, 17))));
            e.config.max_buffer_bytes -= 1;
            assert_eq!(e.input_with_timestamps(1, ip, 0, Ipv4Options::default(), &syn[..n], stamps), Ok(InputDisposition::Dropped));
            clean(&e, l);
            e.config.max_buffer_bytes += 1;
            e.tuples.buckets.fill(Bucket::occupied(ScopedTuple::unscoped(Tuple { local: tuple.local, remote: sa(1, 40001) }), 0));
            assert_eq!(e.input_with_timestamps(2, ip, 0, Ipv4Options::default(), &syn[..n], stamps), Ok(InputDisposition::Dropped));
            clean(&e, l);
            e.tuples.buckets.fill(Bucket::Empty);
            assert_eq!(e.input_with_timestamps(3, ip, 0, Ipv4Options::default(), &syn[..n], stamps), Ok(InputDisposition::Processed));
            let child = e.connection_id(tuple).unwrap();
            assert_eq!((e.buffer_bytes(), e.rx_timestamp_status(child).unwrap().capacity, e.slot(child).unwrap().connection.rx_timestamps.at(0)), (open_base + metadata + syn_data, 2, stamps));
            establish(&mut e, child);

            let (mut failures, mut succeeded) = (0, false);
            for fail_at in 0..32 {
                let (mut e, l) = make();
                let res = crate::allocation_tests::fail_after(fail_at, || {
                    e.input_with_timestamps(1, ip, 0, Ipv4Options::default(), &syn[..n], stamps)
                });
                if res == Ok(InputDisposition::Processed) {
                    let child = e.connection_id(tuple).unwrap();
                    assert_eq!(e.slot(child).unwrap().connection.rx_timestamps.at(2), stamps);
                    establish(&mut e, child);
                    assert_eq!(e.buffer_bytes(), open_base + metadata + e.slot(child).unwrap().connection.receive_queue().storage());
                    succeeded = true;
                    break;
                }
                assert_eq!(res, Ok(InputDisposition::Dropped));
                clean(&e, l);
                assert!(e.next_event().is_none() && e.next_deadline().is_none() && !e.has_pending_output());
                failures += 1;
            }
            assert!(succeeded && failures > 1);
        }

        // 3) Listener RX timestamp slot reuse defaults and zero policy.
        let mut e = ep(EndpointConfig::default(), 1, 0);
        let l = e.listen(sa(2, 8080), 1).unwrap();
        e.set_listener_rx_timestamp_capacity(l, 2).unwrap();
        e.close_listener(l).unwrap();
        e.poll_transmit(0, &mut [0; 128], 16).unwrap();
        let next = e.listen(sa(2, 8080), 1).unwrap();
        assert!(next.slot == l.slot && next.generation != l.generation);
        assert_eq!((e.listener_rx_timestamp_capacity(next), e.listener_rx_timestamp_capacity(l)), (Ok(0), Err(EndpointError::InvalidHandle)));
        e.config.max_buffer_bytes = 0;
        e.set_listener_buffer_capacities(next, 17, 17).unwrap();
        e.set_listener_rx_timestamp_capacity(next, 0).unwrap();
        assert_eq!(e.set_listener_rx_timestamp_capacity(next, 1), Err(Error::NoMemory.into()));
    }
}

#[cfg(test)]
mod endpoint_mtu_update_tests {
    use super::*;

    fn ep(route_mtu: Option<u32>) -> Endpoint {
        let mut pmtud = crate::PmtudConfig::new(1500);
        pmtud.route_mtu = route_mtu;
        Endpoint::new(
            EndpointConfig {
                max_connections: 8,
                max_listeners: 2,
                connection: ConnectionConfig { pmtud: Some(pmtud), ..Default::default() },
                ..Default::default()
            },
            [1; 32],
            0,
            |_| true,
        )
        .unwrap()
    }

    fn push_rr_rst(e: &mut Endpoint) {
        e.control.push_back(ControlPacket {
            ip: IpMetadata { source: "192.0.2.1".parse().unwrap(), destination: "192.0.2.2".parse().unwrap() },
            header: Header { source_port: 1, destination_port: 2, sequence: 0, acknowledgment: 0, flags: RST, ae: false, window: 0, urgent_pointer: 0 },
            ipv4_options: OutgoingIpv4Options { record_route_slots: Some(9), ..Default::default() },
            options: wire::Options::default(),
            hop_limit: e.config.hop_limit,
            dscp: e.config.dscp,
            mark: 0,
            path_header: None,
            path_budget: None,
            zone: None,
            listener: None,
        });
    }

    #[test]
    fn endpoint_mtu_update_hidden_child_validation_and_stateless_budget() {
        // 1) Hidden child, future template, and zero-alloc ceiling.
        let (mut a, mut b) = (ep(None), ep(None));
        let (local, remote) = ("192.0.2.1:40000".parse().unwrap(), "192.0.2.2:8080".parse().unwrap());
        let listener = b.listen(remote, 4).unwrap();
        a.connect(0, local, remote).unwrap();
        let mut bytes = [0; 2048];
        let syn = a.poll_transmit(0, &mut bytes, 16).unwrap().packet.unwrap();
        b.input(1, syn.ip, &bytes[..syn.len]).unwrap();
        let child = b.listener(listener).unwrap().children[0];
        assert!(!b.slot(child).unwrap().accepted_ready);
        let (allocated, mss, send_limit) = (b.budget.charged(), b.config.connection.mss, b.config.connection.send_ip_payload_limit);
        crate::allocation_tests::fail_after(0, || b.set_endpoint_first_hop_mtu(2, 68).unwrap());
        assert_eq!(b.path_mtu_info(child).unwrap().unwrap().first_hop_mtu, 68);
        let syn_ack = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
        assert!(syn_ack.len + 20 <= 68 && wire::parse(syn_ack.ip, &bytes[..syn_ack.len]).unwrap().header.flags & (SYN | ACK) == SYN | ACK);
        assert!(b.listener(listener).unwrap().pending.is_empty());
        a.input(2, syn_ack.ip, &bytes[..syn_ack.len]).unwrap();
        let ack = a.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
        b.input(2, ack.ip, &bytes[..ack.len]).unwrap();
        assert_eq!(b.accept(listener).unwrap(), child);
        let future = b.connect(2, "192.0.2.2:40001".parse().unwrap(), local).unwrap();
        assert_eq!(b.path_mtu_info(future).unwrap().unwrap().first_hop_mtu, 68);
        let after_open = b.budget.charged();
        assert!(after_open >= allocated);
        crate::allocation_tests::fail_after(0, || b.set_endpoint_first_hop_mtu(3, 9000).unwrap());
        assert_eq!((b.budget.charged(), b.config.connection.mss, b.config.connection.send_ip_payload_limit), (after_open, mss, send_limit));
        assert_eq!((b.path_mtu_info(child).unwrap().unwrap().current_mtu, b.config.connection.pmtud.unwrap().first_hop_mtu), (68, 9000));

        // 2) Atomic validation for mixed families, listeners, and disabled PMTUD.
        let mut e = ep(None);
        let v4 = e.connect(0, "192.0.2.1:1".parse().unwrap(), "192.0.2.2:2".parse().unwrap()).unwrap();
        let v6 = e.connect(0, "[2001:db8::1]:1".parse().unwrap(), "[2001:db8::2]:2".parse().unwrap()).unwrap();
        let before = e.path_mtu_info(v4).unwrap();
        assert_eq!(e.set_endpoint_first_hop_mtu(10, 1279), Err(Error::InvalidArgument.into()));
        assert_eq!((e.now, e.path_mtu_info(v4).unwrap(), e.config.connection.pmtud.unwrap().first_hop_mtu), (0, before, 1500));
        e.set_endpoint_first_hop_mtu(1, 1280).unwrap();
        assert_eq!(e.path_mtu_info(v6).unwrap().unwrap().first_hop_mtu, 1280);
        assert_eq!(e.set_endpoint_first_hop_mtu(0, 1400), Err(Error::TimeWentBackwards.into()));
        assert_eq!((e.path_mtu_info(v4).unwrap().unwrap().first_hop_mtu, e.set_first_hop_mtu(10, v6, 68), e.now), (1280, Err(Error::InvalidArgument.into()), 1));

        let mut lo = ep(None);
        lo.listen("[::]:8080".parse().unwrap(), 1).unwrap();
        assert_eq!((lo.set_endpoint_first_hop_mtu(10, 68), lo.now, lo.set_endpoint_first_hop_mtu(10, 67)), (Err(Error::InvalidArgument.into()), 0, Err(Error::InvalidArgument.into())));
        let mut disabled = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        assert_eq!((disabled.set_endpoint_first_hop_mtu(10, 1500), disabled.now), (Err(Error::InvalidArgument.into()), 0));

        // 3) Default route ceiling and updated template bound stateless replies.
        for route in [None, Some(68), Some(80)] {
            let mut e = ep(route);
            push_rr_rst(&mut e);
            let mut buf = [0; 256];
            let out = e.poll_transmit(1, &mut buf, 16).unwrap().packet;
            if route == Some(68) {
                assert!(out.is_none());
            } else {
                let out = out.unwrap();
                assert!(out.len == 20 && 60 + out.len <= route.unwrap_or(1500) as usize);
                assert_eq!(wire::parse(out.ip, &buf[..out.len]).unwrap().header.flags, RST);
            }
            assert!(e.control.is_empty());
        }
        let mut e = ep(None);
        push_rr_rst(&mut e);
        e.set_endpoint_first_hop_mtu(1, 68).unwrap();
        assert!(e.poll_transmit(1, &mut [0; 256], 16).unwrap().packet.is_none() && e.control.is_empty());
        assert_eq!((e.oversized_control_replies(), e.drop_counts()[DropReason::PktTooBig], e.drop_counts().total()), (1, 1, 1));
    }
}

#[cfg(test)]
#[path = "fast_open_simultaneous_tests.rs"]
mod fast_open_simultaneous_tests;

#[cfg(test)]
#[path = "fast_open_key_tests.rs"]
mod fast_open_key_tests;

#[cfg(test)]
#[path = "output_reservation_tests.rs"]
mod output_reservation_tests;

#[cfg(test)]
#[path = "transmit_group_tests.rs"]
mod transmit_group_tests;

#[cfg(test)]
#[path = "autotune_tests.rs"]
mod autotune_tests;

#[cfg(test)]
#[path = "endpoint_ptb_reserved_tests.rs"]
mod ptb_reserved_tests;

#[cfg(test)]
#[path = "endpoint_unsubmitted_discard_tests.rs"]
mod unsubmitted_discard_tests;

#[cfg(test)]
#[path = "endpoint_suspend_tests.rs"]
mod suspend_tests;

#[cfg(test)]
#[path = "endpoint_reset_defense_tests.rs"]
mod reset_defense_tests;

#[cfg(test)]
#[path = "endpoint_loss_counter_tests.rs"]
mod loss_counter_tests;

#[cfg(test)]
#[path = "endpoint_input_frame_tests.rs"]
mod input_frame_tests;

#[cfg(test)]
#[path = "receive_memory_tests.rs"]
mod receive_memory_tests;

#[cfg(test)]
mod timestamp_default_control_tests {
    use super::*;

    #[test]
    fn changing_future_default_never_weakens_timestamp_clock_guard() {
        for originally_enabled in [false, true] {
            for future_enabled in [false, true] {
                let mut config = EndpointConfig::default();
                config.connection.timestamps = originally_enabled;
                let mut endpoint = Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
                endpoint.set_test_timestamp_default(future_enabled);
                assert_eq!(endpoint.new_connection_timestamps(), future_enabled);
                assert!(endpoint.check_clock(1000).is_ok());
                assert_eq!(
                    endpoint.check_clock((1u64 << 31) * 1000),
                    Err(Error::AmbiguousTimeJump.into())
                );
            }
        }
    }
}

#[cfg(test)]
mod memory_wait_tests {
    use super::*;
    use crate::MemoryCounters;
    use alloc::vec::Vec;
    use core::net::Ipv4Addr;

    const REMOTE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 8080);

    fn config() -> EndpointConfig {
        EndpointConfig {
            max_connections: 4,
            connection: ConnectionConfig {
                mss: 8,
                send_capacity: 1024,
                receive_capacity: 1024,
                nagle: false,
                delayed_ack_us: 0,
                ..Default::default()
            },
            ..Default::default()
        }
    }
    fn tuned(min: usize, tw: u64) -> EndpointConfig {
        let mut c = config();
        c.connection.send_capacity_max = 4096;
        c.connection.send_capacity_min = min;
        if tw != 0 { c.connection.time_wait_us = tw; }
        c
    }
    fn local(port: u16) -> SocketAddr { SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), port) }
    fn flush(from: &mut Endpoint, to: &mut Endpoint, now: u64) -> bool {
        let pkts = crate::test_support::drain_endpoint(from, now);
        crate::test_support::deliver_packets(to, now, &pkts);
        !pkts.is_empty()
    }
    fn exchange(a: &mut Endpoint, b: &mut Endpoint, now: u64) { crate::test_support::exchange_endpoints(a, b, now); }
    fn drain(from: &mut Endpoint, now: u64) { let _ = crate::test_support::drain_endpoint(from, now); }
    fn endpoints_cfg(cfg: EndpointConfig) -> (Endpoint, Endpoint, ListenerId) {
        let a = crate::test_support::make_endpoint(cfg.clone(), 1, 0);
        let mut b = crate::test_support::make_endpoint(cfg, 2, 0);
        let listener = b.listen(REMOTE, 4).unwrap();
        (a, b, listener)
    }
    fn endpoints() -> (Endpoint, Endpoint, ListenerId) { endpoints_cfg(config()) }
    fn connect(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, port: u16) -> (ConnectionId, ConnectionId) {
        let client = a.connect(0, local(port), REMOTE).unwrap();
        exchange(a, b, 0);
        (client, b.accept(l).unwrap())
    }
    fn connect_big(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, port: u16, unread: usize) -> (ConnectionId, ConnectionId) {
        let client = a.connect_with_buffer_capacities(0, local(port), REMOTE, 1024, 65536).unwrap();
        exchange(a, b, 0);
        let peer = b.accept(l).unwrap();
        let mut left = unread;
        while left != 0 {
            left -= b.write(peer, &alloc::vec![9; left.min(1024)]).unwrap_or(0);
            exchange(a, b, 0);
        }
        (client, peer)
    }
    fn held(a: &Endpoint, id: ConnectionId) -> usize { a.slot(id).unwrap().connection.allocated_send_room_in(&a.tx_pool) }
    fn long_data() -> Vec<u8> { (0..512).map(|i| i as u8).collect() }
    fn retry_at(a: &Endpoint, id: ConnectionId) -> Option<Instant> { a.slot(id).unwrap().memory_retry }
    fn is_waiting(a: &Endpoint, id: ConnectionId) -> bool { a.slot(id).unwrap().connection.send_memory_throttled() }
    fn within_vm_wait(from: Instant, at: Instant) -> bool { (from + 2_000..=from + 201_000).contains(&at) }
    fn taken(res: Result<usize, EndpointError>) -> usize {
        match res { Err(EndpointError::Connection(Error::WouldBlock)) => 0, r => r.unwrap() }
    }
    fn enter_pressure(a: &mut Endpoint, pressure: usize, low: usize) {
        a.config.buffer_pressure_bytes = Some(pressure);
        a.config.buffer_low_bytes = Some(low);
        a.charge(1);
        a.uncharge(1);
        assert!(a.memory_pressure());
    }
    fn woken_ids(ep: &mut Endpoint) -> Vec<ConnectionId> {
        core::iter::from_fn(|| ep.next_event())
            .filter_map(|ev| match ev { Event::Connection(id, e) if e.writable => Some(id), _ => None })
            .collect()
    }
    fn writable(ep: &mut Endpoint, id: ConnectionId) -> bool { woken_ids(ep).contains(&id) }
    fn drain_read(a: &mut Endpoint, b: &mut Endpoint, sender: ConnectionId, server: ConnectionId, steps: u64) -> Vec<u8> {
        let mut read = Vec::new();
        for now in 1..steps {
            exchange(a, b, now);
            let mut out = [0; 2048];
            let len = b.read(server, &mut out).unwrap_or(0);
            read.extend_from_slice(&out[..len]);
            let c = &a.slot(sender).unwrap().connection;
            if c.send_progress().queued_end == c.acknowledged() { break; }
        }
        read
    }
    fn shared_writer(batch: usize) -> (Endpoint, Endpoint, ConnectionId, ConnectionId, crate::SharedBufferMemory, usize) {
        let (mut a, mut b, l) = endpoints();
        let (writer, server) = connect(&mut a, &mut b, l, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        b.set_embedding_charge(10_000);
        let base = a.buffer_bytes() + b.buffer_bytes();
        let high = base + a.reserve_bytes() + b.reserve_bytes();
        let mem = crate::BufferMemory { low: 0, pressure: base, high };
        let group = crate::SharedBufferMemory::new(2, mem, batch).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        (a, b, writer, server, group, base)
    }

    // Leave one segment in flight. The peer read it, but its ACK is lost, so the next write needs memory.
    fn use_up(a: &mut Endpoint, b: &mut Endpoint, (id, peer): (ConnectionId, ConnectionId)) {
        let high = a.config.max_buffer_bytes;
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write_shared(id, crate::Payload::from_vec(alloc::vec![0; 8]), false, false, None), Ok(8));
        flush(a, b, 0);
        assert_eq!(b.read(peer, &mut [0; 8]), Ok(8));
        drain(b, 0);
        a.config.max_buffer_bytes = high;
    }

    fn one_segment_lists() -> usize {
        let entries = crate::rack::SPARE + 1;
        crate::buffer::SendBuffer::unallocated(1024).entry_growth_bytes(1).unwrap()
            + crate::rack::Rack::storage_bytes(entries).unwrap()
            + crate::sack::Scoreboard::allocation_bytes(entries).unwrap()
    }

    /// The pool's idle chunk goes back for a write, and that wakes the waiters first. The writer is one of them
    /// here, with lists for much and nothing queued, so waking takes its lists away before they grow again. If they
    /// went back twice, the count would be below zero once the connection is gone, and nobody could open one.
    #[test]
    fn a_writer_woken_by_its_own_reclaim_gives_its_lists_back_once() {
        for room in (0..40_000).step_by(500) {
            let mut cfg = config();
            (cfg.connection.mss, cfg.connection.send_capacity) = (64, 65_536);
            let (mut a, mut b, l) = endpoints_cfg(cfg);
            let fresh = a.buffer_bytes();
            let (x, _) = connect(&mut a, &mut b, l, 40000);
            let prepare = |a: &mut Endpoint| a.prepare_write_admission(x, 65_536, None, Default::default());
            assert_eq!(prepare(&mut a), Ok(65_536));
            a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + room;
            for _ in 0..4 { let _ = prepare(&mut a); }
            let drift = a.buffer_bytes() as isize - a.recount_charged_bytes() as isize;
            a.abort(x).unwrap();
            exchange(&mut a, &mut b, 0);
            a.release(x).unwrap();
            assert_eq!((drift, a.slots.iter().flatten().count(), a.buffer_bytes()), (0, 0, fresh), "room {room}");
            a.connect(0, local(40_001), REMOTE).unwrap();
        }
    }

    #[test]
    fn a_prepared_write_allocates_nothing_until_it_is_written() {
        let (mut a, mut b, l) = endpoints();
        let (x, _) = connect(&mut a, &mut b, l, 40000);
        let (y, _) = connect(&mut a, &mut b, l, 40001);
        let shared = |a: &mut Endpoint, id| a.write_shared(id, crate::Payload::from_vec(alloc::vec![1]), false, false, None);
        assert_eq!(shared(&mut a, x), Ok(1));
        exchange(&mut a, &mut b, 1);
        assert_eq!(shared(&mut a, y), Ok(1));
        woken_ids(&mut a);
        let base = a.buffer_bytes();
        a.config.max_buffer_bytes = base + a.reserve_bytes();
        let after_x = base + a.tx_pool.arena().growth_bytes() + 8;
        let prepare = |a: &mut Endpoint| a.prepare_write_admission(x, 8, None, Default::default());
        for turn in 0..5 {
            assert_eq!(prepare(&mut a), Ok(8));
            assert_eq!((a.tx_pool.live(), a.buffer_bytes()), (0, base));
            if turn == 0 {
                assert_eq!(prepare(&mut a), Ok(8));
                assert_eq!((a.tx_pool.live(), a.buffer_bytes()), (0, base));
                // y already has a segment in flight and no prepared block was opened for it to steal.
                assert_eq!(a.write(y, &[2; 8]), Err(Error::WouldBlock.into()));
                assert_eq!((a.tx_pool.live(), a.buffer_bytes()), (0, base));
            }
        }
        assert_eq!(a.write(x, &[3; 8]), Ok(8));
        assert_eq!((a.tx_pool.live(), a.buffer_bytes()), (1, after_x));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    #[test]
    fn one_segment_direct_write_after_another_writer_took_the_prepared_block() {
        let (mut a, mut b, l) = endpoints();
        let (x, peer) = connect(&mut a, &mut b, l, 40000);
        let (y, _) = connect(&mut a, &mut b, l, 40001);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let prepare = |a: &mut Endpoint| a.prepare_write_admission(x, 8, None, Default::default());
        assert_eq!(prepare(&mut a), Ok(8));
        assert_eq!(a.tx_pool.live(), 0);
        assert_eq!(a.write(y, &[2; 8]), Ok(8));
        assert_eq!(prepare(&mut a), Ok(8));
        assert_eq!(a.tx_pool.live(), 1);
        assert_eq!(a.write(x, &[3; 8]), Ok(8));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
        exchange(&mut a, &mut b, 1);
        let mut out = [0; 8];
        assert_eq!((b.read(peer, &mut out), out), (Ok(8), [3; 8]));
        assert_eq!(prepare(&mut a), Ok(8));
    }

    #[test]
    fn one_segment_stops_at_the_open_tail() {
        let (mut a, mut b, l) = endpoints();
        let (x, _) = connect(&mut a, &mut b, l, 40000);
        let (y, _) = connect(&mut a, &mut b, l, 40001);
        let taken = a.take_rest(true);
        assert!(a.tx_pool.open_exact(8));
        a.settle(taken, 0, 0);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write(y, &[2; 3]), Ok(3));
        assert_eq!(a.write(x, &[3; 8]), Ok(5));
        assert_eq!((a.tx_pool.live(), a.tx_pool.tail_remaining()), (1, 0));
    }

    #[test]
    fn an_unsent_range_keeps_memory_waiters_in_order_with_an_open_tail() {
        let (mut a, mut b, l) = endpoints();
        let [(first, f), (second, s), (dest, _)] = [40000, 40001, 40002].map(|port| connect(&mut a, &mut b, l, port));
        for pair in [(first, f), (second, s)] { use_up(&mut a, &mut b, pair); }
        // The destination already has list space. Both waiters need their lists to grow.
        assert_eq!(a.write(dest, b"x"), Ok(1));
        let chunk = a.fast_path_copy_tx_chunk(b"y").unwrap();
        a.settle_tx_pool_charge();
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        for id in [first, second] { assert_eq!(a.write(id, b"z"), Err(Error::WouldBlock.into())); }
        let order = [first.slot, second.slot];
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), order);
        let tail = a.tx_pool.tail_remaining();
        assert!(tail > 0);

        let written = a.fast_path_inject_unsent_range(dest, &chunk, 0, 1, |_| Ok::<_, EndpointError>(()));
        a.tx_store_mut().release_drop(chunk);
        assert_eq!(written, Ok(1));
        assert_eq!(a.tx_pool.tail_remaining(), tail);
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), order);
    }

    #[test]
    fn one_segment_unsolicited_retry_clears_the_wait() {
        let (mut a, mut b, l) = endpoints();
        let (x, _) = connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let refused = crate::allocation_tests::fail_after(0, || a.write(x, b"x"));
        assert_eq!(refused, Err(Error::WouldBlock.into()));
        assert!(is_waiting(&a, x));
        assert_eq!(a.write(x, b"x"), Ok(1));
        assert!(!is_waiting(&a, x) && retry_at(&a, x).is_none());
    }

    #[test]
    fn one_segment_prices_only_the_unwritten_suffix() {
        let (mut a, mut b, l) = endpoints();
        let (x, _) = connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write(x, &[1; 11]), Ok(8));
        let next = crate::rack::Rack::storage_bytes(crate::rack::SPARE + 2).unwrap();
        assert_eq!(a.slot(x).unwrap().connection.send_next_growth_in(&a.tx_pool), Some(next + 3));
    }

    #[test]
    fn fast_path_copy_rx_frame_returns_the_reserve_to_a_sole_owner() {
        let mut a = crate::test_support::make_endpoint(config(), 1, 0);
        a.connect(0, local(40000), REMOTE).unwrap();
        let pending = a.take(1).unwrap();
        let before = a.buffer_bytes();
        let memory = crate::BufferMemory::resolve(before + a.reserve_bytes(), None, None);
        let group = crate::SharedBufferMemory::new(1, memory, 0).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        assert_eq!(a.buffer_room(), 0);
        let frame = a.fast_path_copy_rx_frame(b"abc");
        assert_eq!((a.buffer_bytes(), group.buffer_bytes()), (before, before));
        a.settle(pending, 0, 0);
        assert_eq!(group.buffer_bytes(), before - 1);
        assert_eq!(frame.as_slice(), b"abc");
        a.assert_charge_balanced(0, false);
    }

    #[test]
    #[should_panic(expected = "a connection's oldest unread segment has a reserve")]
    fn fast_path_copy_rx_frame_needs_room_even_for_one_byte() {
        let mut a = crate::test_support::make_endpoint(config(), 1, 0);
        let _taken = a.take_rest(true);
        a.fast_path_copy_rx_frame(b"x");
    }

    #[test]
    fn full_budget_first_copy() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let page = a.tx_pool.arena().growth_bytes();
        assert_eq!(a.write(id, &long_data()), Ok(8));
        assert_eq!((a.buffer_bytes(), a.tx_pool_bytes()), (one_segment_lists() + page + 8, page + 8));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
        assert_eq!(a.write(id, b"x"), Err(Error::WouldBlock.into()));
    }

    /// The page table doubles after 8,192 chunks. No chunk is granted that leaves the doubling after that without its
    /// reserve, and with no ordinary room left the first segment pays for a page and the doubled table.
    #[test]
    fn full_budget_first_copy_doubles_the_page_table() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        let taken = a.take_rest(true);
        let held: Vec<_> = (0..128 * 64).map(|_| a.tx_pool.arena_mut().insert(ntcp_buffer::TxChunk::heap(8))).collect();
        a.settle(taken, 0, 0);
        let (table, growth) = (a.tx_pool.arena().table_doubling_reserve(), 8 + a.tx_pool.arena().growth_bytes());
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + table + growth;
        assert_eq!(a.buffer_room(), growth);
        assert!(a.fast_path_tx_chunk(8).is_none());
        a.config.max_buffer_bytes -= growth;
        assert_eq!((a.buffer_room(), a.write(id, &[1; 8])), (0, Ok(8)));
        assert!(a.tx_pool.arena().table_doubling_reserve() > table && a.buffer_bytes() <= a.config.max_buffer_bytes);
        for chunk in held { a.tx_pool.arena_mut().release_drop(chunk); }
    }

    /// The pool takes room for many chunks at once, but not what doubling the page table will need.
    #[test]
    fn a_batch_for_the_pool_leaves_the_page_table_its_room() {
        let (mut a, mut b, l) = endpoints();
        connect(&mut a, &mut b, l, 40000);
        let taken = a.take_rest(true);
        let mut held = Vec::new();
        while a.tx_pool.arena().next_table_doubling_reserve_delta() == 0 {
            held.push(a.tx_pool.arena_mut().insert(ntcp_buffer::TxChunk::heap(8)));
        }
        a.settle(taken, 0, 0);
        let arena = a.tx_pool.arena();
        let next = 8 + arena.growth_bytes() + arena.table_doubling_reserve() + arena.next_table_doubling_reserve_delta();
        let limit = a.buffer_bytes() + a.reserve_bytes() + next + 100;
        (a.config.max_buffer_bytes, a.config.buffer_pressure_bytes) = (limit, Some(limit));
        let chunk = a.fast_path_copy_tx_chunk(&[0; 8]);
        assert!(chunk.is_some());
        held.push(chunk.unwrap());
        assert!(!a.over_ordinary(), "{} octets of {limit}, {} set aside", a.buffer_bytes(), a.reserve_bytes());
        for chunk in held { a.tx_pool.arena_mut().release_drop(chunk); }
    }

    /// What is set aside for sending pays for a whole segment with its chunk and its lists, and there is nothing else.
    #[test]
    fn the_reserve_for_sending_pays_for_a_whole_segment() {
        for mss in [536, 1460, 8960] {
            let mut cfg = config();
            (cfg.connection.mss, cfg.connection.send_capacity) = (mss, 65_536);
            let (mut a, mut b, l) = endpoints_cfg(cfg);
            let (x, _) = connect(&mut a, &mut b, l, 40000);
            let reserve = Connection::send_reserve(mss) + ntcp_buffer::ChunkArena::FIRST_PAGE_BYTES;
            a.config.max_buffer_bytes = a.buffer_bytes() + reserve;
            assert_eq!(a.write(x, &alloc::vec![1; 2 * usize::from(mss)]), Ok(usize::from(mss)));
            assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
        }
    }

    /// That an open or a chunk is refused is pressure, although no charge has passed the threshold.
    #[test]
    fn a_refused_open_or_chunk_is_pressure() {
        for open in [false, true] {
            let (mut a, mut b, l) = endpoints();
            connect(&mut a, &mut b, l, 40000);
            let held = a.buffer_bytes();
            a.config.max_buffer_bytes = a.reserve_bytes() + if open { held + 1 } else { 2 * held };
            assert!(!a.memory_pressure());
            if open {
                assert_eq!(a.connect(0, local(40001), REMOTE), Err(Error::NoMemory.into()));
            } else {
                assert!(a.fast_path_tx_chunk(held + 1).is_none());
            }
            assert!(a.memory_pressure());
        }
    }

    /// Reserves can leave less ordinary room than the threshold for pressure, here two thirds of the limit. Then
    /// that a take is refused is pressure, until the count is low again.
    #[test]
    fn a_refused_take_is_pressure_below_the_threshold() {
        let (mut a, mut b, l) = endpoints();
        connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + 100;
        assert!(a.buffer_bytes() + 100 < a.config.buffer_memory().pressure);
        assert_eq!((a.buffer_room(), a.memory_pressure()), (100, false));
        assert!(a.take(101).is_none() && a.memory_pressure());
        a.charge(1);
        assert!(!a.memory_pressure());
    }

    #[test]
    fn a_refused_take_enters_pressure_at_the_largest_limit() {
        let cfg = EndpointConfig {
            max_buffer_bytes: usize::MAX,
            buffer_pressure_bytes: Some(usize::MAX),
            buffer_low_bytes: Some(0),
            ..config()
        };
        let mut ep = crate::test_support::make_endpoint(cfg, 1, 0);
        ep.set_embedding_charge(1);
        let exact = ep.take(usize::MAX - 1).unwrap();
        assert_eq!((ep.buffer_room(), ep.memory_pressure()), (0, false));
        ep.settle(exact, 0, 0);
        assert!(ep.take(usize::MAX).is_none());
        assert!(ep.memory_pressure());
        assert!(ep.take(usize::MAX).is_none());
        assert_eq!((ep.buffer_bytes(), ep.memory_counters().memory_pressures), (1, 1));
        ep.set_embedding_charge(0);
        assert!(!ep.memory_pressure());
    }

    #[test]
    fn a_refused_open_enters_pressure_at_the_largest_limit() {
        let cfg = EndpointConfig {
            max_buffer_bytes: usize::MAX,
            buffer_pressure_bytes: Some(usize::MAX),
            ..config()
        };
        let mut ep = crate::test_support::make_endpoint(cfg, 1, 0);
        ep.set_embedding_charge(usize::MAX);
        assert_eq!((ep.buffer_room(), ep.memory_pressure()), (0, false));
        assert_eq!(ep.connect(0, local(40000), REMOTE), Err(Error::NoMemory.into()));
        assert!(ep.memory_pressure());
        ep.set_embedding_charge(0);
        assert!(!ep.memory_pressure());
    }

    #[test]
    fn a_group_remembers_a_refusal_at_the_largest_limit() {
        for (owners, pressure) in [(2, usize::MAX / 2), (2, usize::MAX), (1, usize::MAX)] {
            let memory = crate::BufferMemory { low: 0, pressure, high: usize::MAX };
            let group = crate::SharedBufferMemory::new(owners, memory, 0).unwrap();
            let mut ep = crate::test_support::make_endpoint(config(), 1, 0);
            ep.share_buffer_memory(&group, 0).unwrap();
            let mut other = crate::test_support::make_endpoint(config(), 2, 0);
            if owners == 2 { other.share_buffer_memory(&group, 1).unwrap(); }
            ep.set_embedding_charge(1);
            let exact = ep.take(usize::MAX - 1).unwrap();
            assert_eq!((ep.buffer_room(), group.memory_pressure()), (0, false));
            ep.settle(exact, 0, 0);
            ep.take_memory_returned();
            // The room outside the share can lift even a lower threshold to the limit.
            assert_eq!(ep.ordinary_memory().pressure, usize::MAX);
            assert!(!ep.take_short_of_memory());
            assert!(ep.take(usize::MAX).is_none());
            assert!(group.memory_pressure() && ep.short_of_memory());
            assert_eq!(other.memory_pressure(), owners == 2);
            assert_eq!(group.buffer_bytes(), 1);
            ep.set_embedding_charge(0);
            assert!(!group.memory_pressure() && !ep.short_of_memory() && !other.memory_pressure());
            assert!(ep.take_short_of_memory() && !ep.take_short_of_memory());
        }
    }

    #[test]
    fn full_budget_first_shared() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let send = |a: &mut Endpoint| a.write_shared(id, crate::Payload::from_vec(long_data()), false, false, None);
        assert_eq!(send(&mut a), Ok(8));
        assert_eq!((a.buffer_bytes(), a.tx_pool_bytes()), (one_segment_lists(), 0));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
        assert_eq!(send(&mut a), Err(Error::WouldBlock.into()));
    }

    #[test]
    fn full_budget_draining_ack_wakes_waiting_copy() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + one_segment_lists();
        assert_eq!(a.write_shared(id, crate::Payload::from_vec(long_data()), false, false, None), Ok(8));
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write(id, b"x"), Err(Error::WouldBlock.into()));
        woken_ids(&mut a);
        let ready = |a: &Endpoint| a.stream_state(id).unwrap().writable_with_storage(None, TxTimestampRequest::default());
        assert!(!ready(&a));
        exchange(&mut a, &mut b, 1);
        assert_eq!(a.buffer_room(), 0);
        assert!(writable(&mut a, id) && ready(&a) && a.send_admission_room(id, None).unwrap() > 0);
        assert_eq!(a.write(id, b"x"), Ok(1));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    #[test]
    fn full_budget_heap_refusal() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        woken_ids(&mut a);
        let refused = crate::allocation_tests::fail_after(0, || a.write(id, b"x"));
        assert_eq!(refused, Err(Error::WouldBlock.into()));
        assert!(is_waiting(&a, id) && !writable(&mut a, id));
        a.on_timeout(retry_at(&a, id).unwrap(), 64).unwrap();
        assert!(writable(&mut a, id));
        assert_eq!(a.write(id, b"x"), Ok(1));
    }

    #[test]
    fn one_segment_copy_fits_without_a_whole_chunk() {
        let (mut a, mut b, l) = endpoints();
        let (id, peer) = connect(&mut a, &mut b, l, 40000);
        let page = a.tx_pool.arena().growth_bytes();
        a.config.max_buffer_bytes = a.buffer_bytes() + page + 8 + one_segment_lists();
        assert_eq!(a.write(id, &[7; 512]), Ok(8));
        assert_eq!(a.tx_pool_bytes(), page + 8);
        assert_eq!(a.buffer_bytes(), page + 8 + one_segment_lists());
        assert_eq!(a.write(id, &[7; 512]), Err(Error::WouldBlock.into()));
        exchange(&mut a, &mut b, 1);
        let mut out = [0; 8];
        assert_eq!((b.read(peer, &mut out), out), (Ok(8), [7; 8]));
    }

    #[test]
    fn one_segment_wake_prices_the_refused_short_copy() {
        let (mut a, mut b, l) = endpoints();
        let (id, peer) = connect(&mut a, &mut b, l, 40000);
        use_up(&mut a, &mut b, (id, peer));
        let idle = a.buffer_bytes();
        let page = a.tx_pool.arena().growth_bytes();
        let need = page + 3 + crate::rack::Rack::storage_bytes(crate::rack::SPARE + 2).unwrap();
        a.config.max_buffer_bytes = idle + a.reserve_bytes() + need - 1;
        woken_ids(&mut a);
        assert_eq!(a.write(id, b"abc"), Err(Error::WouldBlock.into()));
        a.wake_memory_waiters();
        assert_eq!((a.buffer_bytes(), writable(&mut a, id)), (idle, false));
        a.config.max_buffer_bytes += 1;
        a.wake_memory_waiters();
        assert!(writable(&mut a, id));
        assert_eq!(a.write(id, b"abc"), Ok(3));
        assert_eq!(a.tx_pool_bytes(), page + 3);
        assert!(!is_waiting(&a, id) && !writable(&mut a, id));
    }

    #[test]
    fn one_segment_shared_retry_needs_only_lists() {
        let (mut a, mut b, l) = endpoints();
        let (id, peer) = connect(&mut a, &mut b, l, 40000);
        use_up(&mut a, &mut b, (id, peer));
        let send = |a: &mut Endpoint| a.write_shared(id, crate::Payload::from_vec(long_data()), false, false, None);
        woken_ids(&mut a);
        let next = crate::rack::Rack::storage_bytes(crate::rack::SPARE + 2).unwrap();
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + next - 1;
        assert_eq!(send(&mut a), Err(Error::WouldBlock.into()));
        a.on_timeout(retry_at(&a, id).unwrap(), 64).unwrap();
        assert!(!writable(&mut a, id));
        a.config.max_buffer_bytes += 1;
        a.on_timeout(retry_at(&a, id).unwrap(), 64).unwrap();
        assert!(writable(&mut a, id));
        assert_eq!(send(&mut a), Ok(8));
        let old = crate::rack::Rack::storage_bytes(crate::rack::SPARE + 1).unwrap();
        assert_eq!((a.buffer_bytes(), a.tx_pool_bytes()), (one_segment_lists() + next - old, 0));
    }

    #[test]
    fn one_segment_extends_full_ledgers_by_one() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        let ledgers = |n| crate::rack::Rack::storage_bytes(n).unwrap() + crate::sack::Scoreboard::allocation_bytes(n).unwrap();
        a.config.max_buffer_bytes = a.reserve_bytes() + ledgers(32) + 3_072;
        let send = |a: &mut Endpoint, n| a.write_shared(id, crate::Payload::from_vec(alloc::vec![1; n]), false, false, None);
        assert_eq!(send(&mut a, 80), Ok(80));
        assert_eq!(send(&mut a, 160), Ok(160));
        assert_eq!(a.slot(id).unwrap().connection.ledger_bytes(), ledgers(32));
        assert_eq!(send(&mut a, 64), Ok(8));
        assert_eq!(a.slot(id).unwrap().connection.ledger_bytes(), ledgers(33));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    #[test]
    fn one_segment_grows_a_full_list_by_one_entry() {
        let (mut a, mut b, l) = endpoints();
        let (id, _) = connect(&mut a, &mut b, l, 40000);
        let send = |a: &mut Endpoint| a.write_shared(id, crate::Payload::from_vec(alloc::vec![1]), false, false, None);
        let capacity = crate::buffer::SEND_ENTRY_RESERVE;
        for _ in 0..capacity - crate::buffer::ENTRY_SPLIT_SPARE { assert_eq!(send(&mut a), Ok(1)); }
        let list = a.slot(id).unwrap().connection.send_ring_bytes();
        let new_list = list + list / capacity;
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + new_list;
        assert_eq!(send(&mut a), Ok(1));
        assert_eq!(a.slot(id).unwrap().connection.send_ring_bytes(), new_list);
    }

    #[test]
    fn refused_write_completion_drain_reclaim_and_release_wakes() {
        // 1) Refused write takes what fits and completes as peer ACKs free room.
        let (mut a, mut b, l) = endpoints();
        let (client, server) = connect(&mut a, &mut b, l, 40000);
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        writable(&mut a, client);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let data = long_data();
        let room = held(&a, client);
        assert!(room > 0 && room < data.len());
        assert_eq!((a.write(client, &data), a.memory_throttled_writes()), (Ok(room), 1));
        assert_eq!((a.write(client, &data[room..]), a.memory_throttled_writes(), a.send_admission_room(client, None)), (Err(Error::WouldBlock.into()), 2, Ok(0)));
        assert!(!writable(&mut a, client));
        let (mut now, mut sent) = (1, room);
        exchange(&mut a, &mut b, now);
        while sent < data.len() {
            assert!(writable(&mut a, client), "{sent}");
            sent += a.write(client, &data[sent..]).unwrap();
            now += 1;
            exchange(&mut a, &mut b, now);
        }
        let mut out = [0; 1024];
        assert_eq!(b.read(server, &mut out), Ok(9 + data.len()));
        assert!(out[..9] == [1; 9] && out[9..9 + data.len()] == data[..] && a.buffer_bytes() <= a.config.max_buffer_bytes);

        // 2) Drained oversized ledgers free and wake a waiter; small ledgers stay warm.
        let (mut a, mut b, l) = endpoints();
        let (bulk, server) = connect(&mut a, &mut b, l, 40000);
        let waiting = connect(&mut a, &mut b, l, 40001);
        let waiter = waiting.0;
        use_up(&mut a, &mut b, waiting);
        let ledgers = |a: &Endpoint| a.slot(bulk).unwrap().connection.ledger_bytes();
        assert_eq!(a.write(bulk, &data), Ok(data.len()));
        let (held_l, held_tx) = (ledgers(&a), a.tx_pool_bytes());
        assert!(held_l > crate::connection::LEDGER_RESERVE && held_tx > 0);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert!(!writable(&mut a, waiter));
        let charged = a.buffer_bytes();
        assert_eq!(drain_read(&mut a, &mut b, bulk, server, 64).len(), data.len());
        assert_eq!((ledgers(&a), a.tx_pool_bytes(), a.buffer_bytes()), (0, 0, charged - held_l - held_tx));
        assert!(writable(&mut a, waiter) && a.write(waiter, &[1; 9]) == Ok(9));
        a.config.max_buffer_bytes = usize::MAX;
        assert_eq!(a.write(bulk, &[2; 9]), Ok(9));
        let small = ledgers(&a);
        assert!(small > 0 && small <= crate::connection::LEDGER_RESERVE);
        exchange(&mut a, &mut b, 100);
        assert_eq!(b.read(server, &mut [0; 16]), Ok(9));
        let p = a.slot(bulk).unwrap().connection.send_progress();
        assert_eq!((p.queued_end, ledgers(&a)), (p.acknowledged, small));

        // 3) Drained multi-chunk send ring frees TxPool & ledgers and wakes waiter; warm tail reused.
        let (mut a, mut b, l) = endpoints();
        let (bulk, server) = connect(&mut a, &mut b, l, 40000);
        let waiting = connect(&mut a, &mut b, l, 40001);
        let waiter = waiting.0;
        use_up(&mut a, &mut b, waiting);
        let entries = |a: &Endpoint| a.slot(bulk).unwrap().connection.send_ring_bytes();
        let ledgers = |a: &Endpoint| a.slot(bulk).unwrap().connection.ledger_bytes();
        a.set_send_buffer(bulk, 40_000).unwrap();
        let big: Vec<u8> = (0..36_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(a.write(bulk, &big), Ok(big.len()));
        assert!(a.tx_pool_bytes() >= 3 * a.tx_pool.chunk_size() && ledgers(&a) > crate::connection::LEDGER_RESERVE);
        let held_all = a.tx_pool_bytes() + ledgers(&a);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert!(!writable(&mut a, waiter));
        let charged = a.buffer_bytes();
        assert_eq!(drain_read(&mut a, &mut b, bulk, server, 512), big);
        assert_eq!((a.tx_pool_bytes(), ledgers(&a), a.buffer_bytes(), a.buffer_capacities(bulk).unwrap().0), (0, 0, charged - held_all, 40_000));
        assert!(writable(&mut a, waiter) && a.write(waiter, &[1; 9]) == Ok(9));
        a.config.max_buffer_bytes = usize::MAX;
        let pool_before = a.tx_pool_bytes();
        assert_eq!(a.write(bulk, &[2; 600]), Ok(600));
        assert!(a.tx_pool_bytes() == pool_before && entries(&a) <= crate::connection::SEND_RING_RESERVE);
        for now in 600..610 { exchange(&mut a, &mut b, now); let _ = b.read(server, &mut [0; 1024]); }
        let p = a.slot(bulk).unwrap().connection.send_progress();
        assert!(p.queued_end == p.acknowledged && entries(&a) <= crate::connection::SEND_RING_RESERVE);

        // 4) Refused writer whose first chunk ACK frees is woken.
        let (mut a, mut b, l) = endpoints();
        let (client, server) = connect(&mut a, &mut b, l, 40000);
        let cs = a.tx_pool.chunk_size();
        a.set_send_buffer(client, 3 * cs).unwrap();
        let data2: Vec<u8> = (0..2 * cs).map(|i| (i % 251) as u8).collect();
        assert_eq!(a.write(client, &data2[..cs - 1000]), Ok(cs - 1000));
        assert_eq!(a.tx_pool.live(), 1);
        writable(&mut a, client);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let mut sent = (cs - 1000) + a.write(client, &data2[cs - 1000..]).unwrap();
        assert!(sent < data2.len() && a.memory_throttled_writes() == 1 && a.send_admission_room(client, None) == Ok(0));
        let mut read = Vec::new();
        for now in 1..512 {
            exchange(&mut a, &mut b, now);
            let mut out = [0; 2048];
            let n = b.read(server, &mut out).unwrap_or(0);
            read.extend_from_slice(&out[..n]);
            if read.len() == sent { break; }
        }
        exchange(&mut a, &mut b, 600);
        assert!(read == data2[..sent] && a.tx_pool_bytes() == 0 && a.memory_waiters.is_empty() && writable(&mut a, client));
        sent += a.write(client, &data2[sent..]).unwrap();
        assert!(sent > read.len());

        // 5) Another connection's release & returned slack wake a waiting writer.
        let (mut a, mut b, l) = endpoints();
        let (waiter, server) = connect(&mut a, &mut b, l, 40000);
        let (other, _) = connect(&mut a, &mut b, l, 40001);
        use_up(&mut a, &mut b, (waiter, server));
        assert_eq!(a.write(other, &[2; 9]), Ok(9));
        exchange(&mut a, &mut b, 1);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!((a.write(waiter, &[1; 9]), a.memory_throttled_writes(), a.send_admission_room(waiter, None)), (Err(Error::WouldBlock.into()), 1, Ok(0)));
        assert!(!writable(&mut a, waiter));
        a.abort(other).unwrap();
        a.release(other).unwrap();
        exchange(&mut a, &mut b, 2);
        assert!(!a.connection_exists(other) && writable(&mut a, waiter) && a.write(waiter, &[1; 9]) == Ok(9));
        exchange(&mut a, &mut b, 2);
        assert!(b.read(server, &mut [0; 16]) == Ok(9) && a.buffer_bytes() <= a.config.max_buffer_bytes);

        let (mut a, mut b, l) = endpoints();
        let ((writer, w), (other, _), (released, r)) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001), connect(&mut a, &mut b, l, 40002));
        for pair in [(writer, w), (released, r)] { use_up(&mut a, &mut b, pair); }
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        let recs = a.slot(other).unwrap().connection.rx_timestamps.storage_bytes();
        writable(&mut a, writer);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        for id in [released, writer] { assert_eq!(a.write(id, &[1; 9]), Err(Error::WouldBlock.into())); }
        assert_eq!(a.memory_waiters.iter().count(), 2);
        a.abort(released).unwrap();
        a.release(released).unwrap();
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), [writer.slot]);
        assert!((!a.memory_pressure() || a.buffer_bytes() > a.config.buffer_memory().low) && !writable(&mut a, writer));
        let charged = a.buffer_bytes();
        a.set_rx_timestamp_capacity(other, 0).unwrap();
        assert!(a.buffer_bytes() == charged - recs && a.memory_waiters.is_empty() && writable(&mut a, writer) && a.write(writer, &[1; 9]) == Ok(9));
    }

    #[test]
    fn pressure_hysteresis_thresholds_counters_and_storage_lifecycle() {
        // 1) Pressure hysteresis & counter chrono.
        let (mut a, _, _) = endpoints();
        let base = a.buffer_bytes();
        a.config.max_buffer_bytes = base + 3000;
        a.config.buffer_pressure_bytes = Some(base + 2000);
        a.config.buffer_low_bytes = Some(base + 1000);
        assert_eq!(a.memory_counters(), MemoryCounters { buffer_bytes: base, ..Default::default() });
        a.now = 10;
        a.charge(2000);
        assert!(!a.memory_pressure());
        a.charge(1);
        assert!(a.memory_pressure());
        a.now = 25;
        a.uncharge(900);
        assert!(a.memory_pressure());
        a.charge(800);
        a.uncharge(800);
        assert!(a.memory_pressure());
        a.now = 50;
        a.uncharge(101);
        assert!(a.buffer_bytes() == base + 1000 && !a.memory_pressure());
        a.charge(1000);
        assert!(!a.memory_pressure());
        a.now = 100;
        a.charge(1);
        a.now = 130;
        let c = a.memory_counters();
        assert_eq!((c.memory_pressure, c.memory_pressures, c.memory_pressure_us, c.buffer_bytes), (true, 2, 70, base + 2001));
        a.uncharge(2001);
        assert_eq!(a.buffer_bytes(), base);

        // 2) Connection storage enters and leaves pressure.
        let (mut a, mut b, l) = endpoints();
        let ((client, _), (other, _)) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001));
        let open = a.buffer_bytes();
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        let written = a.buffer_bytes();
        let meta = written - open - a.tx_pool_bytes();
        assert!(meta > 0);
        a.config.max_buffer_bytes = written * 4;
        a.config.buffer_pressure_bytes = Some(written + meta - 1);
        a.config.buffer_low_bytes = Some(open / 2);
        assert!(!a.memory_pressure());
        let tx_before = a.tx_pool_bytes();
        assert_eq!(a.write(other, &[1; 9]), Ok(9));
        assert!(a.tx_pool_bytes() == tx_before && a.memory_pressure());
        a.abort(other).unwrap();
        a.release(other).unwrap();
        exchange(&mut a, &mut b, 1);
        a.on_timeout(1 + a.config.connection.time_wait_us, 64).unwrap();
        assert!(!a.connection_exists(other) && a.buffer_bytes() < written && a.memory_pressure());
        a.config.buffer_low_bytes = Some(a.buffer_bytes());
        a.charge(1);
        assert!(a.memory_pressure());
        a.uncharge(1);
        assert!(!a.memory_pressure());

        // 3) BufferMemory threshold resolution & validation.
        let cfg = EndpointConfig { max_buffer_bytes: 3 << 20, ..config() };
        let mem = cfg.buffer_memory();
        assert_eq!((mem.low, mem.pressure, mem.high), (3 << 19, 2 << 20, 3 << 20));
        assert_eq!(alloc::format!("{mem}"), "1572864 2097152 3145728");
        assert!(cfg.validate().is_ok());
        assert_eq!(EndpointConfig { max_buffer_bytes: usize::MAX, ..cfg.clone() }.buffer_memory().pressure, usize::MAX / 3 * 2);
        for (pressure, low, valid) in [
            (Some(2 << 20), Some(1 << 20), true),
            (Some(3 << 20), None, true),
            (Some(1 << 20), Some(1 << 20), false),
            (None, Some(2 << 20), false),
            (Some((3 << 20) + 1), None, false),
        ] {
            let c = EndpointConfig { buffer_pressure_bytes: pressure, buffer_low_bytes: low, ..cfg.clone() };
            assert_eq!((c.validate().is_ok(), Endpoint::new(c, [1; 32], 0, |_| true).is_ok()), (valid, valid));
        }

        // 4) Refused opens, SYN drops, and send growths counters.
        let (mut a, mut b, l) = endpoints();
        let (client, _) = connect(&mut a, &mut b, l, 40000);
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert_eq!((a.connect(0, local(40001), REMOTE), a.memory_counters().memory_refused_opens), (Err(Error::NoMemory.into()), 1));
        let room = held(&a, client);
        assert_eq!((a.write(client, &long_data()), a.set_buffer_capacities(client, 1024, 4096)), (Ok(room), Ok(())));
        let mc = a.memory_counters();
        assert_eq!((mc.memory_refused_growths, mc.memory_throttled_writes), (1, 1));
        let mut c = crate::test_support::make_endpoint(config(), 3, 0);
        b.config.max_buffer_bytes = b.buffer_bytes();
        c.connect(0, SocketAddr::new("192.0.2.3".parse().unwrap(), 40002), REMOTE).unwrap();
        flush(&mut c, &mut b, 0);
        assert_eq!((b.listen_drops(), b.memory_counters().memory_refused_opens, b.memory_counters().memory_refused_growths), (1, 1, 0));
    }

    /// Under pressure a receiver keeps its fair share of what a fixed charge leaves, not of the whole limit.
    #[test]
    fn a_receivers_fair_share_leaves_the_fixed_charge_out() {
        let unread = |fixed: usize| {
            let (mut a, mut b, l) = endpoints_cfg(tuned(16, 0));
            // As `charge_fixed` does it, but in a charge that the recount after each step knows.
            a.set_embedding_charge(fixed);
            a.fixed_bytes = fixed;
            let (_, peer) = connect_big(&mut a, &mut b, l, 40000, 8_192);
            connect(&mut a, &mut b, l, 40001);
            let own = a.buffer_bytes() - fixed;
            a.config.max_buffer_bytes = fixed + 4 * own;
            enter_pressure(&mut a, fixed + own - 1, fixed + own / 2);
            for now in 1..200 {
                let _ = b.write(peer, &[9; 1024]);
                exchange(&mut a, &mut b, now * 1_000);
            }
            (own, a.buffer_bytes() - fixed)
        };
        let (own, alone) = unread(0);
        assert!(own + 1_024 < alone && alone < 3 * own, "{own} octets became {alone}");
        assert_eq!(unread(1 << 20), (own, alone));
    }

    #[test]
    fn pressure_fair_share_moderation_fixed_parity_and_selective_wakes() {
        // 1) Fair-share refusal, sndbuf moderation, and floor recovery.
        let (mut a, mut b, l) = endpoints_cfg(tuned(16, 0));
        let (big, _) = connect_big(&mut a, &mut b, l, 40000, 24_576);
        let (small, _) = connect(&mut a, &mut b, l, 40001);
        assert_eq!((a.write(big, &[1; 200]), a.write(small, &[2; 20])), (Ok(200), Ok(20)));
        let small_limit = a.buffer_capacities(small).unwrap().0;
        assert_eq!(small_limit, 1024);
        let charged = a.buffer_bytes();
        let big_c = &a.slot(big).unwrap().connection;
        let big_charge = big_c.buffer_charge() + big_c.send_chunk_bytes();
        a.config.max_buffer_bytes = 2 * big_charge;
        assert!(charged < a.config.max_buffer_bytes);
        enter_pressure(&mut a, charged - 1, charged / 2);
        let room = a.buffer_room();
        assert_eq!(a.send_growth_room(&a.slot(big).unwrap().connection, big_charge), 0);
        writable(&mut a, big);
        let got = taken(a.write(big, &[1; 300]));
        assert!(got < 300 && a.memory_throttled_writes() == 1 && a.buffer_capacities(big).unwrap().0 == 200 + got);
        assert!(a.send_admission_room(big, None) == Ok(0) && !writable(&mut a, big));
        assert!(held(&a, small) < 400 && a.write(small, &[2; 400]) == Ok(400));
        assert!(a.memory_throttled_writes() == 1 && a.buffer_room() < room && a.buffer_capacities(small).unwrap().0 == small_limit);
        exchange(&mut a, &mut b, 1);
        let c = &a.slot(big).unwrap().connection;
        assert_eq!((c.send_progress().queued_end, a.send_growth_room(c, c.buffer_charge())), (c.send_progress().acknowledged, a.buffer_room()));
        assert!(writable(&mut a, big) && a.write(big, &[1; 300]) == Ok(300.min(200 + got)) && a.memory_pressure());

        // 2) End of pressure wakes writer; release staying in pressure does not.
        let (mut a, mut b, l) = endpoints_cfg(tuned(1, 10));
        let (writer, _) = connect_big(&mut a, &mut b, l, 40000, 24_576);
        let ((first, _), (second, _), _) = (connect(&mut a, &mut b, l, 40001), connect(&mut a, &mut b, l, 40002), connect(&mut a, &mut b, l, 40003));
        assert_eq!((a.write(writer, &[1; 9]), a.write(first, &[2; 200]), a.write(second, &[3; 200])), (Ok(9), Ok(200), Ok(200)));
        drain(&mut a, 1);
        let charged = a.buffer_bytes();
        let wc = &a.slot(writer).unwrap().connection;
        let w_charge = wc.buffer_charge() + wc.send_chunk_bytes();
        let (fc, sc) = (a.slot(first).unwrap().connection.buffer_charge(), a.slot(second).unwrap().connection.buffer_charge());
        a.config.max_buffer_bytes = 2 * w_charge;
        enter_pressure(&mut a, charged - 1, charged - fc - sc);
        writable(&mut a, writer);
        let (usage, room) = (a.transport_info(writer).unwrap().send_used, held(&a, writer));
        assert_eq!((a.write(writer, &long_data()), a.memory_throttled_writes()), (Ok(room), 1));
        let limit = a.buffer_capacities(writer).unwrap().0;
        assert!(limit == usage + room && !writable(&mut a, writer) && is_waiting(&a, writer));
        let reclaim = |a: &mut Endpoint, id: ConnectionId, now: u64| {
            a.abort(id).unwrap();
            a.release(id).unwrap();
            drain(a, now);
            a.on_timeout(now + 10, 64).unwrap();
            assert!(!a.connection_exists(id));
        };
        reclaim(&mut a, first, 2);
        assert!(a.memory_pressure() && a.buffer_room() >= fc && is_waiting(&a, writer) && !writable(&mut a, writer));
        reclaim(&mut a, second, 20);
        assert!(!a.memory_pressure() && !is_waiting(&a, writer) && !writable(&mut a, writer));
        a.on_timeout(5_000_000, 64).unwrap();
        exchange(&mut a, &mut b, 5_000_000);
        assert!(writable(&mut a, writer) && a.write(writer, &[1; 64]) == Ok(64.min(limit)) && a.memory_throttled_writes() == 1);

        // 3) Fixed config trace invariant under pressure; tuned config differs.
        let transfer = |fixed: bool, early: bool| {
            let mut cfg = tuned(1, 0);
            if fixed { cfg.connection.send_capacity_max = cfg.connection.send_capacity; }
            let (mut a, mut b, l) = endpoints_cfg(cfg);
            let (client, server) = connect_big(&mut a, &mut b, l, 40000, 4096);
            for port in 40001..40004 { connect(&mut a, &mut b, l, port); }
            assert_eq!(a.write(client, &[1; 9]), Ok(9));
            a.config.max_buffer_bytes = a.buffer_bytes() + 16384;
            if early { enter_pressure(&mut a, 1, 0); } else { a.config.buffer_pressure_bytes = Some(a.config.max_buffer_bytes); }
            let (mut results, mut packets, data) = (Vec::new(), Vec::new(), (0..1015).map(|i| i as u8).collect::<Vec<_>>());
            let (mut sent, mut read) = (0, 0);
            for now in 2..200 {
                if sent < data.len() {
                    let r = a.write(client, &data[sent..]);
                    if let Ok(n) = r { sent += n; }
                    results.push(r);
                }
                loop {
                    let mut moved = false;
                    loop {
                        let mut bytes = [0; 2048];
                        let out = a.poll_transmit(now, &mut bytes, 16).unwrap();
                        if let Some(pkt) = out.packet {
                            packets.push(bytes[..pkt.len].to_vec());
                            b.input(now, pkt.ip, &bytes[..pkt.len]).unwrap();
                            moved = true;
                        }
                        if !out.more_work { break; }
                    }
                    if !(flush(&mut b, &mut a, now) | moved) { break; }
                }
                read += b.read(server, &mut [0; 512]).unwrap_or(0);
                if read == data.len() + 9 { break; }
            }
            (results, packets, a.memory_throttled_writes())
        };
        let late = transfer(true, false);
        assert!(late.2 > 0 && late.1.iter().map(|p| p.len() - 20).sum::<usize>() == 1024);
        assert_eq!(transfer(true, true), late);
        assert_ne!(transfer(false, true), transfer(false, false));

        // 4) Return under pressure wakes below-fair-share fixed writer only; end of pressure wakes tuned writer.
        let (mut a, mut b, l) = endpoints_cfg(tuned(16, 0));
        let (big, _) = connect_big(&mut a, &mut b, l, 40000, 16384);
        let ((fixed, _), (other, _)) = (connect(&mut a, &mut b, l, 40001), connect(&mut a, &mut b, l, 40002));
        a.set_send_buffer(fixed, 1024).unwrap();
        assert_eq!((a.write(big, &[1; 200]), a.write(fixed, &[2; 20])), (Ok(200), Ok(20)));
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        let recs = a.slot(other).unwrap().connection.rx_timestamps.storage_bytes();
        drain(&mut a, 1);
        writable(&mut a, big);
        writable(&mut a, fixed);
        let charged = a.buffer_bytes();
        a.config.max_buffer_bytes = charged + a.reserve_bytes();
        enter_pressure(&mut a, charged - 1, 1);
        let big_charge = a.slot(big).unwrap().connection.buffer_charge();
        assert_eq!(a.send_growth_room(&a.slot(big).unwrap().connection, big_charge), 0);
        assert!(taken(a.write(fixed, &[2; 400])) < 400 && taken(a.write(big, &[1; 300])) < 300);
        assert_eq!((a.memory_throttled_writes(), a.stream_writable(fixed, None), a.stream_writable(big, None)), (2, Ok(true), Ok(false)));
        assert!(!writable(&mut a, fixed) && !writable(&mut a, big));
        a.set_rx_timestamp_capacity(other, 0).unwrap();
        assert!(a.buffer_bytes() == charged - recs && a.memory_pressure() && !is_waiting(&a, fixed) && is_waiting(&a, big));
        assert!(writable(&mut a, fixed) && !writable(&mut a, big) && taken(a.write(fixed, &[2; 400])) > 0);
        a.config.buffer_pressure_bytes = Some(a.config.max_buffer_bytes);
        a.config.buffer_low_bytes = Some(a.config.max_buffer_bytes);
        a.charge(1);
        a.uncharge(1);
        assert!(!a.memory_pressure() && !is_waiting(&a, big) && a.memory_waiters.is_empty() && a.stream_writable(big, None) == Ok(false));
    }

    /// The ledger counts segments, so a larger MSS makes room for a writer that it stopped, although nobody gives memory
    /// back. A smaller one makes none.
    #[test]
    fn a_refused_writer_hears_of_the_room_that_a_larger_mss_makes() {
        let (mut a, mut b, l) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, l, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        a.set_user_mss(writer, Some(4)).unwrap();
        writable(&mut a, writer);
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert!(taken(a.write(writer, &[2; 500])) != 0 && held(&a, writer) == 0 && is_waiting(&a, writer));
        assert!(!writable(&mut a, writer));
        a.set_user_mss(writer, Some(3)).unwrap();
        assert!(held(&a, writer) == 0 && !writable(&mut a, writer));
        a.set_user_mss(writer, None).unwrap();
        assert!(held(&a, writer) != 0 && writable(&mut a, writer));
        assert!(taken(a.write(writer, &[2; 500])) != 0);
    }

    /// A connection that has more than its share under pressure writes again and is refused. Its member had claimed room
    /// for all of that. It goes back at once, because the member may not be driven for long, and others need it.
    #[test]
    fn a_refused_write_leaves_the_room_of_the_group_to_the_others() {
        let mut c = tuned(1, 0);
        (c.connection.mss, c.connection.send_capacity, c.connection.send_capacity_max, c.connection.receive_capacity) = (1000, 100_000, 1 << 20, 4_000);
        let (mut a, mut b, l) = endpoints_cfg(c.clone());
        let (writer, _) = connect(&mut a, &mut b, l, 40000);
        connect(&mut a, &mut b, l, 40001);
        let (mut d, mut e, m) = endpoints_cfg(c);
        let (other, _) = connect(&mut d, &mut e, m, 40002);
        let mut sent = 0;
        for now in 1..40 {
            sent += taken(a.write(writer, &alloc::vec![1; 40_000 - sent]));
            exchange(&mut a, &mut b, now);
        }
        assert_eq!(sent, 40_000);
        const FREE: usize = 30_000;
        let high = a.buffer_bytes() + a.reserve_bytes() + d.buffer_bytes() + d.reserve_bytes() + FREE;
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: 1, pressure: 2, high }, 1 << 20).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        d.share_buffer_memory(&group, 1).unwrap();
        for ep in [&mut a, &mut d] { ep.take_memory_returned(); }
        assert!(group.memory_pressure() && group.buffer_bytes() == high - FREE);

        assert_eq!(taken(a.write(writer, &alloc::vec![2; 60_000])), 0);
        assert!(is_waiting(&a, writer));
        assert_eq!((group.buffer_bytes(), a.buffer_share()), (high - FREE, a.buffer_bytes() + a.reserve_bytes()));
        assert_eq!(taken(d.write(other, &[3; 10_000])), 10_000);
        a.assert_charge_balanced(0, false);
        d.assert_charge_balanced(0, false);
    }

    /// Freed room is news for a member that waits, on whichever way it goes back: a packet on its way to another member
    /// is freed, or the one that got it frees it, or a member gives back what it had kept at first.
    #[test]
    fn a_member_that_waits_hears_of_all_that_was_freed() {
        let (mut a, mut b, _) = endpoints();
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: 900_000, pressure: 950_000, high: 1_000_000 }, 10_000).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        let news = |b: &mut Endpoint| b.poll_shared_memory() && !b.poll_shared_memory();
        assert!(!a.take_memory_returned() && !b.poll_shared_memory());

        let packet = group.take_packet(50_000).unwrap();
        assert!(!b.poll_shared_memory());
        group.return_packet(packet);
        assert!(news(&mut b));

        let packet = group.take_packet(50_000).unwrap();
        a.take_over_packet(packet);
        assert!(!b.poll_shared_memory() && a.take_memory_returned() && news(&mut b));

        // Less than a batch stays with the member until somebody waits.
        a.charge(4_000);
        a.uncharge(4_000);
        assert!(!a.take_memory_returned() && !a.take_memory_returned() && !b.poll_shared_memory());
        b.budget.set_waiting(true);
        assert!(a.take_memory_returned() && news(&mut b) && a.buffer_share() == a.buffer_bytes() + a.reserve_bytes());
    }

    /// Members with a thread each, at a limit that is full again and again. Each exchanges data with a peer of its own, and
    /// for that takes whatever room there is: writes in `grow_prefix`, all else with [`Endpoint::take_rest`].
    #[test]
    fn members_on_threads_take_all_the_room_there_is() {
        extern crate std;
        use core::sync::atomic::{AtomicUsize, Ordering};
        const MEMBERS: usize = 4;
        const LEN: usize = 400_000;
        let mut cfg = config();
        cfg.connection.mss = 1_000;
        (cfg.connection.send_capacity, cfg.connection.receive_capacity) = (1 << 16, 1 << 16);
        let rest = {
            let (mut a, mut b, l) = endpoints_cfg(cfg.clone());
            connect(&mut a, &mut b, l, 40000);
            a.buffer_bytes() + a.reserve_bytes()
        };
        let high = MEMBERS * rest + 60_000;
        let memory = crate::BufferMemory { low: high / 2, pressure: high, high };
        let group = crate::SharedBufferMemory::new(MEMBERS, memory, 2_000).unwrap();
        let (start, refused) = (std::sync::Barrier::new(MEMBERS), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for k in 0..MEMBERS {
                let (group, start, refused, cfg) = (&group, &start, &refused, &cfg);
                scope.spawn(move || {
                    let mut a = crate::test_support::make_endpoint(cfg.clone(), 1, 0);
                    let mut b = crate::test_support::make_endpoint(cfg.clone(), 2, 0);
                    a.share_buffer_memory(group, k).unwrap();
                    let l = b.listen(REMOTE, 4).unwrap();
                    let (x, y) = connect(&mut a, &mut b, l, 40000);
                    let octet = |at: usize| (at * 7 + k) as u8;
                    let mut buf = alloc::vec![0; 1 << 16];
                    let (mut sent, mut got, mut now) = ([0; 2], [0; 2], 0);
                    start.wait();
                    while got != [LEN; 2] {
                        for (end, (ep, id)) in [(&mut a, x), (&mut b, y)].into_iter().enumerate() {
                            let data: Vec<u8> = (sent[end]..LEN.min(sent[end] + 30_000)).map(octet).collect();
                            let n = if data.is_empty() { 0 } else { taken(ep.write(id, &data)) };
                            if end == 0 { refused.fetch_add(usize::from(n < data.len()), Ordering::Relaxed); }
                            sent[end] += n;
                        }
                        // Nobody has given back yet what the others may be waiting for.
                        std::thread::yield_now();
                        for ep in [&mut a, &mut b] { let _more = ep.on_timeout(now, 64).unwrap(); }
                        exchange(&mut a, &mut b, now);
                        for (end, (ep, id)) in [(&mut a, x), (&mut b, y)].into_iter().enumerate() {
                            while let n @ 1.. = taken(ep.read(id, &mut buf)) {
                                assert!(buf[..n].iter().enumerate().all(|(i, &o)| o == octet(got[end] + i)));
                                got[end] += n;
                            }
                        }
                        a.assert_charge_balanced(0, false);
                        assert!(group.buffer_bytes() <= high);
                        a.take_memory_returned();
                        a.poll_shared_memory();
                        now += 10_000;
                        assert!(now < 1_000_000_000, "member {k} stood still: sent {sent:?}, got {got:?}");
                    }
                    assert!(a.leave_buffer_memory());
                });
            }
        });
        assert!(refused.into_inner() != 0 && group.buffer_bytes() == 0);
    }

    /// A write is approved for less than it asked for. That counts on a chunk just opened, which nobody holds yet, or on
    /// room taken for one that comes with the copy. Another member has just given something back, and a connection that
    /// waits has room again. If that was woken before the copy, its refresh would drop both, and the copy would open a
    /// chunk that no room was taken for.
    #[test]
    fn nobody_is_woken_between_the_approval_of_a_write_and_its_copy() {
        for whole_chunk in [false, true] {
            let (mut a, mut b, l) = endpoints();
            let [waits, writer] = [40000, 40001].map(|port| {
                let id = a.connect_with_buffer_capacities(0, local(port), REMOTE, 1 << 20, 1024).unwrap();
                exchange(&mut a, &mut b, 0);
                b.accept(l).unwrap();
                id
            });
            // Both have their lists, and data in a chunk that isn't open any more.
            for id in [waits, writer] { assert_eq!(a.write(id, &[1; 64]), Ok(64)); }
            a.tx_pool.release_tail();
            a.settle_tx_pool_charge();
            let chunk = a.tx_pool.chunk_size();
            let free = if whole_chunk { chunk + 10_000 } else { 100 };
            let high = a.buffer_bytes() + a.reserve_bytes() + b.buffer_bytes() + b.reserve_bytes() + 2 * chunk;
            let group = crate::SharedBufferMemory::new(2, crate::BufferMemory { low: 1, pressure: high, high }, 1).unwrap();
            a.share_buffer_memory(&group, 0).unwrap();
            b.share_buffer_memory(&group, 1).unwrap();
            b.set_embedding_charge(b.buffer_room());
            assert!(group.buffer_bytes() == high && taken(a.write(waits, &[2; 64])) == 0 && is_waiting(&a, waits));
            // Its next refresh has something to do.
            a.slots[waits.slot].as_mut().unwrap().connection.request_refresh_work();

            b.uncharge(free);
            b.embedding_charge -= free;
            assert!(b.take_memory_returned() && group.buffer_bytes() == high - free);
            let sent = a.write(writer, &alloc::vec![3; 1 << 20]).unwrap();
            assert!(if whole_chunk { sent > 8 && sent < chunk } else { sent == 8 }, "{sent}");
            a.assert_charge_balanced(0, false);
            assert!(group.buffer_bytes() <= high && a.buffer_bytes() + a.reserve_bytes() <= a.buffer_share());
            // It hears of that room in the next drive, which is due at once.
            assert!(is_waiting(&a, waits) && a.next_deadline().is_some_and(|at| at <= a.now));
            assert!(a.poll_shared_memory());
            assert_eq!(!is_waiting(&a, waits) && writable(&mut a, waits), a.tx_pool.tail_remaining() != 0 || a.buffer_room() != 0);
        }
    }

    /// Three members, each with a peer of its own that isn't in the group, write, read and drive in any order at a limit
    /// that is often full. Debug builds check in `Budget::settle` that no charge is raised without room taken for it.
    #[test]
    fn random_writes_of_members_never_charge_more_than_was_taken() {
        extern crate std;
        const CONNECTIONS: usize = 4;
        /// `counts` holds what was written to and read from each connection, `reset` those of `a` that `b` has reset.
        struct Pair {
            a: Endpoint, b: Endpoint, l: ListenerId, ids: Vec<Option<(ConnectionId, ConnectionId)>>,
            counts: [[usize; 2]; CONNECTIONS], reset: Vec<ConnectionId>,
        }
        // NTCP_SEEDS=1-2000 for a long run.
        let seeds = std::env::var("NTCP_SEEDS").unwrap_or("1-100".into());
        let (first, last) = seeds.split_once('-').unwrap();
        let (mut refused, mut full) = (0, 0);
        for seed in first.parse().unwrap()..=last.parse::<u64>().unwrap() {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut random = |below: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 8) as usize % below
            };
            let mut c = config();
            c.max_connections = 32;
            c.connection.mss = [100, 1000][random(2)];
            c.connection.send_capacity = [20_000, 100_000][random(2)];
            c.connection.receive_capacity = [4_000, 60_000][random(2)];
            if random(2) == 0 { c.connection.send_capacity_max = 400_000; }
            let (mut now, mut port) = (0, 41_000);
            let mut members: Vec<_> = (0..3).map(|k| {
                let (mut a, mut b, l) = endpoints_cfg(c.clone());
                let ids: Vec<_> = (0..CONNECTIONS).map(|i| Some(connect(&mut a, &mut b, l, 40_000 + (k * 10 + i) as u16))).collect();
                Pair { a, b, l, ids, counts: [[0; 2]; CONNECTIONS], reset: Vec::new() }
            }).collect();
            let rest: usize = members.iter().map(|m| m.a.buffer_bytes() + m.a.reserve_bytes()).sum();
            let high = rest + [3_000, 40_000, 150_000][random(3)];
            let pressure = if random(2) == 0 { high } else { high / 3 * 2 };
            let memory = crate::BufferMemory { low: pressure / 2, pressure, high };
            let group = crate::SharedBufferMemory::new(3, memory, [1, 4_000][random(2)]).unwrap();
            for (k, m) in members.iter_mut().enumerate() { m.a.share_buffer_memory(&group, k).unwrap(); }
            let check = |members: &[Pair]| {
                for m in members { m.a.assert_charge_balanced(0, false); }
                let shares: usize = members.iter().map(|m| m.a.buffer_share()).sum();
                assert!(shares == group.buffer_bytes() && shares <= high, "seed {seed}: {shares} of {high}");
            };
            let read = |b: &mut Endpoint, id, got: &mut usize| {
                let mut out = [0; 3_000];
                let len = taken(b.read(id, &mut out));
                assert!(out[..len].iter().enumerate().all(|(i, &x)| x == ((*got + i) % 251) as u8), "seed {seed}");
                *got += len;
            };
            let drive = |a: &mut Endpoint, b: &mut Endpoint, now| {
                a.poll_shared_memory();
                a.on_timeout(now, 64).unwrap();
                b.on_timeout(now, 64).unwrap();
                exchange(a, b, now);
                a.take_memory_returned();
            };
            for _ in 0..400 {
                let Pair { a, b, l, ids, counts, reset } = &mut members[random(3)];
                let i = random(CONNECTIONS);
                match (random(16), ids[i]) {
                    (0..=7, Some((id, _))) => {
                        let most = [200, 60_000][random(2)];
                        let len = 1 + random(most);
                        let data: Vec<u8> = (counts[i][0]..counts[i][0] + len).map(|at| (at % 251) as u8).collect();
                        counts[i][0] += taken(a.write(id, &data));
                    }
                    (8, Some((_, peer))) => read(b, peer, &mut counts[i][1]),
                    // What the member itself has unread takes room, too.
                    (9, Some((_, peer))) => { taken(b.write(peer, &[7; 900])); }
                    (10, Some((id, _))) => { taken(a.read(id, &mut [0; 3_000])); }
                    // A connection that waits for memory may do so until it is released, also if its peer has reset it.
                    (11, Some((id, peer))) => {
                        b.abort(peer).unwrap();
                        b.release(peer).unwrap();
                        exchange(a, b, now);
                        (ids[i], counts[i]) = (None, [0; 2]);
                        reset.push(id);
                    }
                    (11, None) => if let Ok(id) = a.connect(now, local(port), REMOTE) {
                        port += 1;
                        exchange(a, b, now);
                        ids[i] = Some((id, b.accept(*l).unwrap()));
                    },
                    (12, _) => for id in reset.drain(..) {
                        // The reset may not have been taken.
                        if a.release(id).is_err() { a.abort(id).unwrap(); a.release(id).unwrap(); }
                    },
                    _ => { now += random(20_000) as u64; drive(a, b, now); }
                }
                check(&members);
                full += usize::from(group.buffer_bytes() == high);
            }
            refused += members.iter().map(|m| m.a.memory_throttled_writes()).sum::<u64>();
            // All that was accepted arrives once the peers read.
            let end = now + 60_000_000;
            while members.iter().any(|m| m.counts.iter().any(|c| c[0] != c[1])) {
                now += 10_000;
                assert!(now < end, "seed {seed} stands still");
                for Pair { a, b, ids, counts, .. } in &mut members {
                    for (i, id) in ids.iter().enumerate() {
                        if let &Some((id, peer)) = id { read(b, peer, &mut counts[i][1]); taken(a.read(id, &mut [0; 3_000])); }
                    }
                    drive(a, b, now);
                }
                check(&members);
            }
        }
        std::eprintln!("seeds {seeds}: {refused} writes refused, {full} times full");
        assert!(refused != 0 && full != 0);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn an_oversized_burst_promise_takes_no_room() {
        let max = u32::MAX as usize;
        let memory = crate::BufferMemory::resolve(usize::MAX, None, None);
        let group = crate::SharedBufferMemory::new(2, memory, 0).unwrap();
        for promise in [Endpoint::fast_path_promise, Endpoint::fast_path_promise_first] {
            let mut ep = crate::test_support::make_endpoint(config(), 1, 0);
            ep.share_buffer_memory(&group, 0).unwrap();
            assert!(promise(&mut ep, 7));
            for bytes in [max + 1, usize::MAX] {
                let accepted = promise(&mut ep, bytes);
                assert_eq!((accepted, ep.fast_path_promised(), ep.buffer_share(), group.buffer_bytes()), (false, 7, 7, 7));
            }
            assert!(promise(&mut ep, max));
            assert_eq!((ep.fast_path_promised(), group.buffer_bytes()), (max, max));
            ep.fast_path_set_promise(max);
            ep.fast_path_end_burst(0, 0);
        }
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn setting_a_burst_promise_can_only_shrink_it() {
        extern crate std;
        let mut ep = crate::test_support::make_endpoint(config(), 1, 0);
        assert!(ep.fast_path_promise(7));
        for bytes in [usize::MAX, 8] {
            let result = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| ep.fast_path_set_promise(bytes)));
            assert!(result.is_err());
            assert_eq!(ep.fast_path_promised(), 7);
        }
        ep.fast_path_set_promise(1);
        assert_eq!(ep.fast_path_promised(), 1);
    }

    #[test]
    fn rejoining_with_a_burst_needs_room_for_its_promise() {
        const HIGH: usize = 4096;
        for owners in [1, 2] {
            let group = crate::SharedBufferMemory::new(owners, crate::BufferMemory::resolve(HIGH, None, None), 0).unwrap();
            let cfg = EndpointConfig { max_buffer_bytes: 2 * HIGH, ..config() };
            let mut ep = crate::test_support::make_endpoint(cfg, 1, 0);
            ep.share_buffer_memory(&group, 0).unwrap();
            ep.set_embedding_charge(HIGH - 1);
            assert!(ep.fast_path_promise(1) && ep.leave_buffer_memory());
            ep.set_embedding_charge(HIGH);
            assert_eq!(ep.share_buffer_memory(&group, 0), Err(Error::NoMemory.into()));
            assert_eq!((ep.buffer_bytes(), ep.fast_path_promised(), group.buffer_bytes()), (HIGH, 1, 0));
            let rest = ep.take(HIGH - 1).unwrap();
            assert!(ep.take(1).is_none());
            ep.settle(rest, 0, 0);

            ep.set_embedding_charge(HIGH - 1);
            ep.share_buffer_memory(&group, 0).unwrap();
            assert_eq!(group.buffer_bytes(), if owners == 1 { HIGH - 1 } else { HIGH });
            assert!(ep.take(1).is_none());
            ep.fast_path_end_burst(0, 1);
            assert_eq!((ep.buffer_bytes(), group.buffer_bytes(), ep.buffer_room()), (HIGH, HIGH, 0));
            ep.assert_charge_balanced(1, false);
            drop(ep);
            assert_eq!(group.buffer_bytes(), 0);
        }
    }

    #[test]
    fn joining_with_only_a_promise_checks_it_even_when_nothing_is_published() {
        let group = crate::SharedBufferMemory::new(1, crate::BufferMemory::resolve(4096, None, None), 0).unwrap();
        let mut ep = crate::test_support::make_endpoint(config(), 1, 0);
        assert!(ep.fast_path_promise(4097));
        assert_eq!(ep.begin_sharing_buffer_memory(&group, 0), Err(Error::NoMemory.into()));
        assert_eq!((ep.fast_path_promised(), group.buffer_bytes()), (4097, 0));
        ep.fast_path_set_promise(4096);
        ep.share_buffer_memory(&group, 0).unwrap();
        assert_eq!((ep.buffer_room(), group.buffer_bytes()), (0, 0));
        let mut leaving = ep.take_buffer_share().unwrap();
        assert!(leaving.leave().is_none());
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn joining_with_a_grown_arena_claims_room_to_double_its_table() {
        let mut ep = crate::test_support::make_endpoint(config(), 1, 0);
        let taken = ep.take_rest(true);
        let mut held = Vec::new();
        while ep.arena_table_reserve() == 0 {
            held.push(ep.tx_pool.arena_mut().insert(ntcp_buffer::TxChunk::heap(8)));
        }
        for chunk in held { ep.tx_pool.arena_mut().release_drop(chunk); }
        ep.settle(taken, 0, 0);
        let high = ep.buffer_bytes() + ep.arena_table_reserve();
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory::resolve(high, None, None), 0).unwrap();
        ep.set_embedding_charge(1);
        assert_eq!(ep.share_buffer_memory(&group, 0), Err(Error::NoMemory.into()));
        ep.set_embedding_charge(0);
        ep.share_buffer_memory(&group, 0).unwrap();
        assert_eq!((ep.buffer_share(), group.buffer_bytes(), ep.buffer_room()), (high, high, 0));
        assert!(ep.take(1).is_none());
        drop(ep);
        assert_eq!(group.buffer_bytes(), 0);
    }

    #[test]
    fn live_leave_keeps_an_oversized_source_in_the_group_until_shutdown() {
        const HIGH: usize = 16_384;
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory::resolve(HIGH, None, None), 0).unwrap();
        let cfg = EndpointConfig { max_buffer_bytes: HIGH / 2, ..config() };
        let mut next = crate::test_support::make_endpoint(cfg.clone(), 2, 0);
        for handoff in [false, true] {
            let mut ep = crate::test_support::make_endpoint(cfg.clone(), 1, 0);
            ep.share_buffer_memory(&group, 0).unwrap();
            ep.enable_tx_chunk_source(Box::new(ntcp_buffer::HeapChunkSource::new(HIGH / 64))).unwrap();
            assert_eq!(ep.buffer_bytes(), HIGH);
            assert!(!ep.leave_buffer_memory());
            assert_eq!((group.buffer_bytes(), ep.buffer_share()), (HIGH, HIGH));
            assert_eq!(next.share_buffer_memory(&group, 0), Err(Error::InvalidArgument.into()));
            ep.assert_charge_balanced(0, false);
            if handoff {
                let mut share = ep.take_buffer_share().unwrap();
                assert_eq!(group.buffer_bytes(), HIGH);
                assert!(share.leave().is_none());
            } else {
                drop(ep);
            }
            assert_eq!(group.buffer_bytes(), 0);
        }
    }

    #[test]
    fn live_leave_needs_room_for_the_connection_reserve_and_the_burst() {
        let mut cfg = config();
        let open = cfg.connection_charge(0, 0).unwrap();
        let reserve = EndpointConfig::network_reserve() + cfg.connection_reserve(0);
        cfg.max_buffer_bytes = open + reserve + 64;
        let high = 2 * cfg.max_buffer_bytes;
        let group = crate::SharedBufferMemory::new(2, crate::BufferMemory::resolve(high, None, None), 0).unwrap();
        let mut ep = crate::test_support::make_endpoint(cfg, 1, 0);
        ep.share_buffer_memory(&group, 0).unwrap();
        ep.connect(0, local(40000), REMOTE).unwrap();
        ep.set_embedding_charge(32);
        assert!(ep.fast_path_promise(33));
        assert_eq!((ep.buffer_bytes(), ep.reserve_bytes()), (open + 32, reserve));
        assert!(!ep.leave_buffer_memory());
        assert_eq!((group.connections(), group.buffer_bytes(), ep.fast_path_promised()), (1, open + reserve + 65, 33));
        ep.fast_path_set_promise(32);
        assert!(ep.leave_buffer_memory());
        assert_eq!((group.connections(), group.buffer_bytes(), ep.buffer_room()), (0, 0, 0));
        assert!(ep.take(1).is_none());
        let first = ep.take_first(reserve).unwrap();
        assert!(ep.take_first(1).is_none());
        ep.settle(first, 0, 0);
        ep.fast_path_end_burst(0, 0);
        assert_eq!(ep.buffer_room(), 32);
        ep.set_embedding_charge(65);
        assert_eq!((ep.buffer_bytes(), ep.buffer_room()), (open + 64, 0));
        ep.assert_charge_balanced(0, false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_leave_counts_the_device_chunk_but_not_the_unused_pool_advance() {
        use ntcp_io::{mem::{AlignedRegion, HugepagePolicy}, slab::{TxChunkSlab, TxChunkSlabVtable}};
        static VTABLE: TxChunkSlabVtable<AlignedRegion> = TxChunkSlabVtable::new();
        const SIZE: usize = 4096;
        let memory = AlignedRegion::allocate(2 * SIZE, HugepagePolicy::RegularOnly).unwrap();
        let slab = TxChunkSlab::from_memory(memory, 2, SIZE, &VTABLE).unwrap();
        let group = crate::SharedBufferMemory::new(1, crate::BufferMemory::resolve(4 * SIZE, None, None), 0).unwrap();
        let cfg = EndpointConfig { max_buffer_bytes: 2 * SIZE, ..config() };
        let mut ep = crate::test_support::make_endpoint(cfg, 1, 0);
        ep.share_buffer_memory(&group, 0).unwrap();
        ep.enable_tx_chunk_source(Box::new(slab.source())).unwrap();
        assert!(ep.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
        let mut pool = ep.tx_store_mut();
        let (chunk, _) = pool.append_to_tail_and_dup(&[1]);
        let (_, dma) = slab.retain_chunk_slice(pool.arena().get(&chunk), 0, 1).unwrap();
        pool.release_drop(chunk);
        assert!(pool.release_idle_tail());
        assert_eq!(pool.arena().held(), SIZE);
        let room = 2 * SIZE - ep.buffer_bytes();
        let charged = ep.fast_path_tx_charged();
        assert!(charged > 2 * SIZE && ep.fast_path_promise(room + 1));
        assert!(!ep.leave_buffer_memory());
        assert_eq!((ep.fast_path_tx_charged(), group.buffer_bytes()), (charged, charged));
        ep.fast_path_set_promise(room);
        assert!(ep.leave_buffer_memory());
        assert_eq!((group.buffer_bytes(), ep.buffer_room()), (0, 0));
        ep.assert_charge_balanced(0, true);
        ep.fast_path_end_burst(0, 0);
        assert_eq!(ep.buffer_room(), room);
        drop(dma);
        ep.collect_returned_chunks();
        assert_eq!((ep.buffer_bytes(), ep.buffer_room()), (0, 2 * SIZE));
        ep.assert_charge_balanced(0, false);
    }

    #[test]
    fn shared_embedding_charge_takes_one_octet_then_what_is_left() {
        for high in [65536, usize::MAX] {
            let limits = crate::BufferMemory::resolve(high, None, None);
            let group = crate::SharedBufferMemory::new(2, limits, 0).unwrap();
            let (mut a, mut b, _) = endpoints();
            a.share_buffer_memory(&group, 0).unwrap();
            b.share_buffer_memory(&group, 1).unwrap();
            a.set_embedding_charge(1);
            assert_eq!((a.buffer_bytes(), a.buffer_share(), group.buffer_bytes()), (1, 1, 1));
            b.set_embedding_charge(high - 3);
            assert_eq!(a.buffer_room(), 2);
            a.set_embedding_charge(usize::MAX);
            assert_eq!((a.buffer_bytes(), a.buffer_share(), group.buffer_bytes()), (3, 3, high));
            a.assert_charge_balanced(0, false);
        }
    }

    #[test]
    fn shared_open_claims_its_charge_and_reserve_together() {
        let charge = config().connection_charge(0, 0).unwrap();
        let reserve = EndpointConfig::network_reserve() + config().connection_reserve(0);
        let needed = charge + reserve;
        for high in [needed, usize::MAX - 1, usize::MAX] {
            let limits = crate::BufferMemory::resolve(high, None, None);
            let group = crate::SharedBufferMemory::new(2, limits, 0).unwrap();
            let (mut a, _, _) = endpoints();
            a.share_buffer_memory(&group, 0).unwrap();
            let packet = group.take_packet(high - needed).unwrap();
            let last = group.take_packet(1).unwrap();
            assert_eq!(a.connect(0, local(40000), REMOTE), Err(Error::NoMemory.into()));
            assert_eq!(a.buffer_share(), 0);
            group.return_packet(last);
            a.connect(0, local(40000), REMOTE).unwrap();
            assert_eq!((a.buffer_bytes(), a.reserve_bytes(), a.buffer_share()), (charge, reserve, needed));
            assert_eq!(group.buffer_bytes(), high);
            a.assert_charge_balanced(0, false);
            group.return_packet(packet);
        }
    }

    #[test]
    fn shared_buffer_memory_batches_wakes_growth_and_leave() {
        // 1) A batch ahead, what is left of it, shared pressure, and drop leave.
        let (mut a, mut b, l) = endpoints();
        connect(&mut a, &mut b, l, 40000);
        connect(&mut a, &mut b, l, 40001);
        let (base_a, base_b) = (a.buffer_bytes(), b.buffer_bytes());
        let (set_aside_a, base) = (a.reserve_bytes(), base_a + base_b);
        let joined = base + set_aside_a + b.reserve_bytes();
        let mem = crate::BufferMemory { low: base + 3000, pressure: base + 6000, high: joined + 10_000 };
        let charge = |ep: &mut Endpoint, bytes| {
            let taken = ep.take(bytes).unwrap();
            ep.settle(taken, 0, bytes);
        };
        let group = crate::SharedBufferMemory::new(2, mem, 1000).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        assert_eq!(b.share_buffer_memory(&group, 0), Err(Error::InvalidArgument.into()));
        b.share_buffer_memory(&group, 1).unwrap();
        assert_eq!(a.share_buffer_memory(&group, 1), Err(Error::InvalidArgument.into()));
        assert_eq!((group.buffer_bytes(), group.connections(), a.budget.sockets()), (joined, 4, 4));
        charge(&mut a, 999);
        charge(&mut b, 999);
        assert_eq!((group.buffer_bytes(), a.buffer_share()), (joined + 2000, base_a + set_aside_a + 1000));
        charge(&mut a, 1);
        assert!(group.buffer_bytes() == joined + 2000 && !a.take_memory_returned());
        // More than a batch: just what is missing.
        charge(&mut a, 4000);
        assert!(group.buffer_bytes() == joined + 6000 && !a.memory_pressure());
        charge(&mut a, 1);
        assert!(a.memory_pressure() && b.memory_pressure() && group.memory_pressure() && b.memory_counters().memory_pressures == 1);
        assert_eq!((group.buffer_bytes(), b.buffer_room()), (joined + 7000, 3001));
        assert!(a.take(4000).is_none() && group.buffer_bytes() == joined + 7000);
        a.uncharge(2001);
        assert!(group.buffer_bytes() == joined + 7000 && a.memory_pressure());
        // Under pressure all that is left over goes back.
        assert!(a.take_memory_returned() && !a.take_memory_returned() && a.memory_pressure());
        assert_eq!(group.buffer_bytes(), joined + 4000);
        b.uncharge(999);
        assert!(b.take_memory_returned() && !a.memory_pressure() && !b.memory_pressure());
        assert_eq!((a.memory_counters().memory_pressures, a.memory_counters().buffer_bytes, b.buffer_bytes()), (1, base_a + 3000, base_b));
        drop(b);
        assert_eq!((group.buffer_bytes(), group.connections()), (base_a + set_aside_a + 3000, 2));

        // 2) Return from one member wakes another's writer, including forward-alloc return on abort.
        let (mut a, mut b, writer, server, group, _) = shared_writer(1);
        assert!(!group.waiting(0));
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert!(group.waiting(0) && !writable(&mut a, writer) && !a.poll_shared_memory());
        // Too little for all of the rest. What the abort returns below is needed for that, too.
        b.set_embedding_charge(5_000);
        assert!(b.take_memory_returned() && group.waiting(0) && !writable(&mut a, writer));
        assert!(a.poll_shared_memory() && !group.waiting(0) && !a.poll_shared_memory());
        exchange(&mut a, &mut b, 1);
        while b.read(server, &mut [0; 1024]).is_ok() {}
        let fwd = b.slot(server).unwrap().connection.receive_forward();
        assert!(fwd != 0 && fwd <= crate::connection::RECEIVE_FORWARD && writable(&mut a, writer));
        let wrote = a.write(writer, &data[room..]).unwrap();
        assert!(wrote < data.len() - room && group.waiting(0));
        let before = group.buffer_bytes();
        b.abort(server).unwrap();
        assert!(b.slot(server).unwrap().connection.receive_forward() == 0 && b.take_memory_returned() && group.buffer_bytes() <= before - fwd);
        assert!(a.poll_shared_memory() && writable(&mut a, writer));
        assert_eq!(a.write(writer, &data[room + wrote..]), Ok(data.len() - room - wrote));

        // 3) Waiting writer's own growth ends wait; small return does not wake self.
        let (mut a, mut b, writer, _, group, _) = shared_writer(1);
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert!(a.send_admission_room(writer, None) == Ok(0) && !writable(&mut a, writer));
        b.set_embedding_charge(0);
        assert!(b.take_memory_returned() && group.waiting(0) && a.write(writer, &data[room..room + 1]) == Ok(1));
        assert!(!group.waiting(0) && a.memory_waiters.is_empty() && a.send_admission_room(writer, None).unwrap() > 0 && writable(&mut a, writer));

        let (mut a, mut b, writer, _, group, base) = shared_writer(1);
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        b.set_embedding_charge(9_900);
        assert!(b.take_memory_returned() && a.write(writer, &data[room..]) == Err(Error::WouldBlock.into()));
        assert!(a.memory_throttled_writes() == 2 && is_waiting(&a, writer) && group.waiting(0));
        assert!(a.buffer_bytes() + b.buffer_bytes() <= base && group.buffer_bytes() == a.buffer_share() + b.buffer_share());

        // 4) Leaving member publishes reserve, ends pressure, wakes peer, and can rejoin/drop.
        let (mut a, mut b, l) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, l, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        b.set_embedding_charge(10_000);
        let (base_a, base_b) = (a.buffer_bytes(), b.buffer_bytes());
        let (set_aside_a, set_aside_b) = (a.reserve_bytes(), b.reserve_bytes());
        let high = base_a + base_b + set_aside_a + set_aside_b;
        let mem = crate::BufferMemory { low: base_a + 5000, pressure: base_a + base_b, high };
        let group = crate::SharedBufferMemory::new(2, mem, 1000).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        b.set_embedding_charge(10_600);
        assert_eq!((group.buffer_bytes(), b.buffer_bytes()), (high, base_b));
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert!(group.memory_pressure() && group.waiting(0) && group.connections() == 2);
        assert!(b.leave_buffer_memory() && !b.leave_buffer_memory());
        assert_eq!((group.buffer_bytes(), a.buffer_share(), b.buffer_bytes(), group.connections()), (base_a + set_aside_a, base_a + set_aside_a, base_b, 1));
        assert!(!group.memory_pressure() && !b.memory_pressure() && !group.waiting(1) && group.waiting(0));
        assert!(a.poll_shared_memory() && !group.waiting(0));
        exchange(&mut a, &mut b, 1);
        assert!(writable(&mut a, writer) && a.write(writer, &data[room..]) == Ok(data.len() - room));
        // A full group takes nobody in, and is as it was.
        let before = group.buffer_bytes();
        assert_eq!(b.share_buffer_memory(&group, 1), Err(Error::NoMemory.into()));
        assert_eq!((group.buffer_bytes(), group.connections()), (before, 1));
        exchange(&mut a, &mut b, 1);
        a.take_memory_returned();
        a.poll_shared_memory();
        b.set_embedding_charge(0);
        let (before, rejoining) = (group.buffer_bytes(), b.buffer_bytes());
        b.share_buffer_memory(&group, 1).unwrap();
        assert!(group.buffer_bytes() == before + rejoining + set_aside_b && group.connections() == 2 && !a.poll_shared_memory());
        drop(b);
        assert!(group.buffer_bytes() == a.buffer_share() && group.connections() == 1 && a.poll_shared_memory());
    }

    #[test]
    fn memory_retry_vm_wait_fit_gating_and_backoff() {
        // 1) First return that fits wakes writer; too-small return does not.
        let (mut a, mut b, l) = endpoints();
        let ((writer, w), (few, _), (many, _)) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001), connect(&mut a, &mut b, l, 40002));
        use_up(&mut a, &mut b, (writer, w));
        a.set_rx_timestamp_capacity(few, 1).unwrap();
        a.set_rx_timestamp_capacity(many, 1024).unwrap();
        let (small, large) = (
            a.slot(few).unwrap().connection.rx_timestamps.storage_bytes(),
            a.slot(many).unwrap().connection.rx_timestamps.storage_bytes(),
        );
        assert!(small > 0 && small < crate::connection::SEND_RING_RESERVE && large > 2 * crate::connection::SEND_RING_RESERVE);
        writable(&mut a, writer);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!((a.stream_writable(writer, None), a.write(writer, &[1; 9]), a.memory_throttled_writes()), (Ok(true), Err(Error::WouldBlock.into()), 1));
        assert!(a.stream_writable(writer, None) == Ok(true) && a.send_admission_room(writer, None) == Ok(0) && !writable(&mut a, writer));
        a.set_rx_timestamp_capacity(few, 0).unwrap();
        assert!(a.memory_waiters.iter().collect::<Vec<_>>() == [writer.slot] && !writable(&mut a, writer) && a.send_admission_room(writer, None) == Ok(0));
        a.set_rx_timestamp_capacity(many, 0).unwrap();
        assert!(a.memory_waiters.is_empty() && writable(&mut a, writer) && a.write(writer, &[1; 9]) == Ok(9));
        assert!(a.memory_throttled_writes() == 1 && !is_waiting(&a, writer));

        // 2) vm_wait retry notices peer connection drop even when storage stays in peer reserve.
        let (mut a, mut b, l) = endpoints_cfg(tuned(1, 10));
        let (writer, _) = connect_big(&mut a, &mut b, l, 40000, 4096);
        let (_, idle) = connect(&mut a, &mut b, l, 40001);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        drain(&mut a, 1);
        let w_charge = a.slot(writer).unwrap().connection.buffer_charge();
        let base = a.buffer_bytes() + b.buffer_bytes();
        let mem = crate::BufferMemory { low: 1, pressure: base - 1, high: 4 * w_charge };
        assert!(base < mem.high);
        let group = crate::SharedBufferMemory::new(2, mem, 1 << 20).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        assert!(group.memory_pressure() && group.connections() == 4);
        writable(&mut a, writer);
        let room = held(&a, writer);
        assert_eq!((a.write(writer, &long_data()), a.memory_throttled_writes()), (Ok(room), 1));
        let retry = retry_at(&a, writer).unwrap();
        assert!(within_vm_wait(a.now, retry));
        b.abort(idle).unwrap();
        b.release(idle).unwrap();
        drain(&mut b, 2);
        b.on_timeout(12, 64).unwrap();
        assert!(!b.connection_exists(idle) && group.connections() == 3 && b.take_memory_returned() && group.memory_pressure());
        a.on_timeout(retry - 1, 64).unwrap();
        assert!(is_waiting(&a, writer));
        a.on_timeout(retry, 64).unwrap();
        assert!(!is_waiting(&a, writer) && retry_at(&a, writer).is_none() && !group.waiting(0) && !writable(&mut a, writer));
        a.on_timeout(5_000_000, 64).unwrap();
        exchange(&mut a, &mut b, 5_000_000);
        assert!(writable(&mut a, writer) && taken(a.write(writer, &[1; 64])) > 0 && a.memory_throttled_writes() == 1);

        // 3) Retry finding no room reschedules another vm_wait until the peer gives back.
        let (mut a, mut b, writer, _, group, _) = shared_writer(10_000);
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        let first = retry_at(&a, writer).unwrap();
        assert!(!b.take_memory_returned() && !a.poll_shared_memory());
        a.on_timeout(first, 64).unwrap();
        let second = retry_at(&a, writer).unwrap();
        assert!(is_waiting(&a, writer) && group.waiting(0) && within_vm_wait(first, second) && !writable(&mut a, writer));
        b.set_embedding_charge(0);
        assert!(b.take_memory_returned() && a.poll_shared_memory() && !is_waiting(&a, writer) && retry_at(&a, writer).is_none());
        exchange(&mut a, &mut b, first);
        assert!(writable(&mut a, writer) && a.write(writer, &data[room..]) == Ok(data.len() - room));

        // 4) Lone waiter retries at varying random delays, keeps deadline on repeat refusal, and does not spin with sub-ring spare.
        // Nothing is sent again meanwhile.
        let mut patient = config();
        patient.connection.rto_min_us = 60_000_000;
        let (mut a, mut b, l) = endpoints_cfg(patient.clone());
        let ((waiter, server), (other, _)) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001));
        use_up(&mut a, &mut b, (waiter, server));
        assert_eq!(a.write(other, &[2; 9]), Ok(9));
        exchange(&mut a, &mut b, 1);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        let charged = a.buffer_bytes();
        let mut retry = retry_at(&a, waiter).unwrap();
        assert!(within_vm_wait(1, retry));
        let mut delays = Vec::new();
        for _ in 0..8 {
            a.on_timeout(retry, 64).unwrap();
            assert!(!writable(&mut a, waiter) && a.memory_throttled_writes() == 1);
            let next = retry_at(&a, waiter).unwrap();
            assert!(within_vm_wait(retry, next));
            delays.push(next - retry);
            retry = next;
        }
        assert!(delays.iter().any(|&d| d != delays[0]) && a.buffer_bytes() == charged);
        assert_eq!((a.write(waiter, &[1; 9]), retry_at(&a, waiter)), (Err(Error::WouldBlock.into()), Some(retry)));
        a.abort(other).unwrap();
        a.release(other).unwrap();
        drain(&mut a, retry);
        let reclaimed = retry + a.config.connection.time_wait_us;
        a.on_timeout(reclaimed, 64).unwrap();
        assert!(!a.connection_exists(other) && writable(&mut a, waiter) && retry_at(&a, waiter).is_none());
        assert_eq!(a.write(waiter, &[1; 9]), Ok(9));
        exchange(&mut a, &mut b, reclaimed);
        assert_eq!(b.read(server, &mut [0; 16]), Ok(9));

        let (mut a, mut b, l) = endpoints_cfg(patient);
        let ((waiter, server), (other, _)) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001));
        use_up(&mut a, &mut b, (waiter, server));
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        writable(&mut a, waiter);
        let spare = 100;
        assert!(spare < crate::connection::SEND_RING_RESERVE);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + spare;
        assert_eq!((a.write(waiter, &[1; 9]), a.memory_throttled_writes(), a.stream_writable(waiter, None)), (Err(Error::WouldBlock.into()), 1, Ok(true)));
        let c = &a.slot(waiter).unwrap().connection;
        assert_eq!(a.send_growth_room(c, c.buffer_charge()), spare);
        let (charged, mut retry) = (a.buffer_bytes(), retry_at(&a, waiter).unwrap());
        for _ in 0..64 {
            a.on_timeout(retry, 64).unwrap();
            assert!(!writable(&mut a, waiter) && is_waiting(&a, waiter) && a.send_admission_room(waiter, None) == Ok(0));
            let next = retry_at(&a, waiter).unwrap();
            assert!(within_vm_wait(retry, next));
            retry = next;
        }
        assert_eq!((a.memory_throttled_writes(), a.buffer_bytes()), (1, charged));
        a.set_rx_timestamp_capacity(other, 0).unwrap();
        assert!(!is_waiting(&a, waiter) && retry_at(&a, waiter).is_none() && writable(&mut a, waiter));
        a.on_timeout(retry, 64).unwrap();
        assert!(!writable(&mut a, waiter) && a.write(waiter, &[1; 9]) == Ok(9) && a.memory_throttled_writes() == 1);
        exchange(&mut a, &mut b, retry);
        assert!(b.read(server, &mut [0; 16]) == Ok(9) && a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    #[test]
    fn write_admission_ipv4_options_idle_tail_and_waiter_controls() {
        // 1) save_ipv4_options: first save, route install/repeat/change, explicit route override.
        let (mut a, mut b, l) = endpoints();
        let (client, _) = connect(&mut a, &mut b, l, 40010);
        let route1 = SourceRoute::new(&[Ipv4Addr::new(198, 51, 100, 1)], false).unwrap();
        let route2 = SourceRoute::new(&[Ipv4Addr::new(198, 51, 100, 2), Ipv4Addr::new(198, 51, 100, 3)], false).unwrap();
        let (opts1, opts2, empty) = (Ipv4Options::parse(&[200, 4, 1, 2], false).unwrap(), Ipv4Options::parse(&[200, 4, 3, 4], false).unwrap(), Ipv4Options::default());
        {
            let slot = a.slot_mut(client).unwrap();
            slot.received_ipv4_options = None;
            slot.ipv4_options.record_route_slots = Some(1);
            Endpoint::save_ipv4_options(slot, opts1, None);
            assert_eq!((slot.received_ipv4_options, slot.connection.ip_header_len()), (Some(opts1), 28));
            slot.ipv4_options.record_route_slots = None;
            Endpoint::sync_ip_header_len(slot);
            assert_eq!(slot.connection.ip_header_len(), 20);
            for (opts, route, exp_route, exp_len) in [
                (opts1, Some(route1), Some(route1), 28),
                (opts2, Some(route1), Some(route1), 28),
                (empty, None, Some(route1), 28),
                (opts1, Some(route2), Some(route2), 32),
            ] {
                Endpoint::save_ipv4_options(slot, opts, route);
                assert_eq!((slot.ipv4_options.source_route, slot.received_ipv4_options, slot.connection.ip_header_len()), (exp_route, Some(opts), exp_len));
            }
            slot.explicit_route = true;
            slot.ipv4_options.source_route = Some(route1);
            Endpoint::sync_ip_header_len(slot);
            Endpoint::save_ipv4_options(slot, opts2, Some(route2));
            assert_eq!((slot.ipv4_options.source_route, slot.received_ipv4_options, slot.connection.ip_header_len()), (Some(route1), Some(opts2), 28));
        }

        // 2) Full refusal, partial prefix grant, and zero-length write under full budget.
        let (mut a, mut b, l) = endpoints();
        let ((c1, p1), (c2, _), (c3, _)) = (connect(&mut a, &mut b, l, 40011), connect(&mut a, &mut b, l, 40012), connect(&mut a, &mut b, l, 40013));
        use_up(&mut a, &mut b, (c1, p1));
        assert_eq!(a.write(c2, &[1; 9]), Ok(9));
        let room = held(&a, c2);
        let before = a.buffer_bytes();
        a.config.max_buffer_bytes = before + a.reserve_bytes();
        assert_eq!((a.write(c3, b""), a.write_with_options(c3, b"", false, true), a.buffer_bytes(), a.memory_throttled_writes()), (Ok(0), Ok(0), before, 0));
        assert!(a.memory_waiters.is_empty() && retry_at(&a, c3).is_none());
        let c1_end = a.send_progress(c1).unwrap().queued_end;
        assert_eq!((a.write(c1, b"hello"), a.send_progress(c1).unwrap().queued_end, a.buffer_bytes()), (Err(Error::WouldBlock.into()), c1_end, before));
        assert!(a.memory_waiters.contains(c1.slot) && retry_at(&a, c1).is_some() && is_waiting(&a, c1));
        assert_eq!((a.write(c2, &long_data()), a.send_progress(c2).unwrap().queued_end), (Ok(room), (9 + room) as u64));
        assert!(a.memory_waiters.contains(c2.slot) && retry_at(&a, c2).is_some());
        assert_eq!((a.write(c2, b"x"), a.send_progress(c2).unwrap().queued_end), (Err(Error::WouldBlock.into()), (9 + room) as u64));

        // 3) Scalar write reclaiming idle tail wakes queued writers in order.
        let (mut a, mut b, l) = endpoints();
        let ((warm, _), (first, f), (writer, w)) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001), connect(&mut a, &mut b, l, 40002));
        for pair in [(first, f), (writer, w)] { use_up(&mut a, &mut b, pair); }
        let end = a.send_progress(writer).unwrap().queued_end;
        let data = alloc::vec![7; 128 * 1024];
        a.set_send_buffer(writer, data.len()).unwrap();
        assert_eq!(a.write(warm, &[1]), Ok(1));
        exchange(&mut a, &mut b, 1);
        assert!(a.tx_pool.has_idle_tail());
        woken_ids(&mut a);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        for id in [first, writer] { assert_eq!(a.write(id, &[1]), Err(Error::WouldBlock.into())); }
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), [first.slot, writer.slot]);
        let retry = a.slot(writer).unwrap().connection.send_next_growth_in(&a.tx_pool).unwrap();
        a.config.max_buffer_bytes += 2 * (a.tx_pool_bytes() + retry);
        assert!(a.tx_pool.growth_bytes(data.len()) > a.buffer_room());
        let (start, count) = a.write_stream_checked(writer, &data, None, |s| Ok::<_, EndpointError>(s.queued_end())).unwrap();
        assert!(start == end && count > 0 && count < data.len() && a.send_progress(writer).unwrap().queued_end == end + count as u64);
        assert_eq!((woken_ids(&mut a), a.memory_waiters.iter().collect::<Vec<_>>()), (alloc::vec![first, writer], alloc::vec![writer.slot]));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);

        // 4) Timestamped write admission refusal & acceptance.
        let (mut a, mut b, l) = endpoints();
        let (c, _) = connect(&mut a, &mut b, l, 40014);
        a.set_tx_timestamp_capacity(c, 1).unwrap();
        let req = TxTimestampRequest { cookie: 42, scheduled: true, software_transmit: false, hardware_transmit: false, acknowledged: false };
        assert_eq!((a.write_with_timestamp(c, b"abcd", false, false, None, req), a.send_progress(c).unwrap().queued_end), (Ok(4), 4));
        assert_eq!((a.write_with_timestamp(c, b"efgh", false, false, None, req), a.send_progress(c).unwrap().queued_end), (Err(Error::WouldBlock.into()), 4));
        assert_eq!((a.write_with_timestamp(c, b"", false, false, None, req), a.send_progress(c).unwrap().queued_end), (Ok(0), 4));
        let _ = a.poll_transmit(1, &mut [0u8; 2048], 2048).unwrap();
        assert_eq!((a.next_tx_timestamp(c).unwrap().unwrap().cookie, a.write_with_timestamp(c, b"ef", false, false, None, req)), (42, Ok(2)));

        // 5) read_with_state wakes reader and peer; stop_memory_wait clears queue and retry timer.
        let (mut a, mut b, l) = endpoints();
        let reading = connect_big(&mut a, &mut b, l, 40000, 24_576);
        let others = connect(&mut a, &mut b, l, 40001);
        let (reader, other) = (reading.0, others.0);
        for pair in [reading, others] { use_up(&mut a, &mut b, pair); }
        woken_ids(&mut a);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        for id in [other, reader] {
            assert!(a.write(id, &[7; 9]) == Err(Error::WouldBlock.into()) && retry_at(&a, id).is_some());
        }
        let mut bytes = [0; 24_576];
        assert!(matches!(a.read_with_state(reader, &mut bytes, None).unwrap(), StreamRead::Read { state: State::Established, reason: None, available: 24_576, result: Ok((24_576, true)) }));
        assert!(bytes.iter().all(|&x| x == 9) && woken_ids(&mut a) == [other, reader] && a.memory_waiters.is_empty());
        // What is left is to send again what is in flight.
        let resend = Some(a.config.connection.rto_min_us);
        assert_eq!((retry_at(&a, other), retry_at(&a, reader), a.next_deadline()), (None, None, resend));

        let (mut a, mut b, l) = endpoints();
        let ((waiter, w), (other, _)) = (connect(&mut a, &mut b, l, 40015), connect(&mut a, &mut b, l, 40016));
        use_up(&mut a, &mut b, (waiter, w));
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        a.stop_memory_wait(waiter.slot);
        let resends = a.next_deadline();
        assert!(a.memory_waiters.is_empty());
        assert!(a.write(waiter, &[7; 9]) == Err(Error::WouldBlock.into()) && a.memory_waiters.contains(waiter.slot) && a.next_deadline() == retry_at(&a, waiter));
        a.with_owner_turn_cold(other, |ep, _| {
            ep.set_rx_timestamp_capacity(other, 0).unwrap();
            assert_eq!(ep.next_deadline(), resends);
        });
        assert!(a.memory_waiters.is_empty() && retry_at(&a, waiter).is_none() && writable(&mut a, waiter) && a.write(waiter, &[7; 9]) == Ok(9));
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        let room = held(&a, waiter);
        assert!(a.write(waiter, &long_data()) == Ok(room) && a.memory_waiters.contains(waiter.slot) && retry_at(&a, waiter).is_some());
        a.stop_memory_wait(waiter.slot);
        assert!(!a.memory_waiters.contains(waiter.slot) && retry_at(&a, waiter).is_none());

        // 6) What a burst is promised is no room for writers. Its end wakes the one it kept waiting, and no other.
        const FREE: usize = 1 << 20;
        let (mut a, mut b, l) = endpoints();
        let (waiter, peer) = connect(&mut a, &mut b, l, 40017);
        use_up(&mut a, &mut b, (waiter, peer));
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes() + FREE;
        assert!(!a.fast_path_promise(FREE + 1) && a.fast_path_promise(FREE) && a.buffer_room() == 0);
        assert!(a.write(waiter, &[7; 9]) == Err(Error::WouldBlock.into()) && a.memory_waiters.contains(waiter.slot));
        let before = a.buffer_bytes();
        a.fast_path_end_burst(0, 100);
        assert_eq!((a.buffer_bytes(), a.buffer_room()), (before + 100, FREE - 100));
        assert!(a.memory_waiters.is_empty() && writable(&mut a, waiter));
        a.config.max_buffer_bytes = a.buffer_bytes() + a.reserve_bytes();
        assert!(a.write(waiter, &[7; 9]) == Err(Error::WouldBlock.into()));
        a.config.max_buffer_bytes += FREE;
        a.fast_path_promise(100);
        a.fast_path_end_burst(0, 0);
        assert!(a.memory_waiters.contains(waiter.slot) && !writable(&mut a, waiter));
    }
}

#[cfg(test)]
mod reserved_poll_tests {
    use super::*;
    use crate::test_support::{
        SimpleProvider, addr4, deliver_packets, drain_endpoint, establish_endpoints_on,
        exchange_endpoints, make_endpoint, receipt_for,
    };
    use core::net::Ipv4Addr;

    fn pair_with_cfg(cfg_a: EndpointConfig, cfg_b: EndpointConfig, port: u16) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
        let (a, b, _, ca, sb) = establish_endpoints_on(cfg_a, cfg_b, addr4(1, port), addr4(2, 8080), 1);
        (a, b, ca, sb)
    }
    fn pair_connected(port: u16) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
        pair_with_cfg(EndpointConfig::default(), EndpointConfig::default(), port)
    }
    fn ok_receipt(f: &mut FreshTransmit<'_>) -> Option<crate::PhysicalReceipt> {
        Some(receipt_for(20, f.packet().len, true))
    }

    #[test]
    fn fresh_offer_identity_validation_and_decline_lifecycle() {
        let (mut ep, _, id, _) = pair_connected(41003);
        ep.enable_output_reservations_with_capacity(1).unwrap();
        ep.write(id, b"queued").unwrap();
        let (mut bytes, now) = ([0; 128], ep.latest_clock());
        ep.reservations[0].ordinal = u64::MAX;
        assert_eq!(ep.offer_fresh_transmit(now + 1, id, &mut bytes, 0, true, |_| unreachable!()).err(), Some(Error::InvalidArgument.into()));
        assert_eq!(ep.latest_clock(), now);
        ep.reservations[0].ordinal = 0;
        assert_eq!(ep.offer_fresh_transmit(now - 1, id, &mut bytes, 0, true, |_| unreachable!()).err(), Some(Error::TimeWentBackwards.into()));
        assert!(!ep.is_output_reserved(id));
        assert!(matches!(
            ep.offer_fresh_transmit(now, id, &mut bytes, 0, true, |f| { assert_eq!(f.payload_len(), 6); ok_receipt(f) }),
            Ok(FreshPoll::Submitted { owner_drained: true, .. })
        ));

        for request_id in [false, true] {
            let (mut ep, _, id, _) = pair_connected(41003);
            ep.enable_output_reservations_with_capacity(1).unwrap();
            ep.reservations[0].ordinal = u64::MAX - 1;
            ep.write(id, b"last identity").unwrap();
            let mut req = None;
            let poll = ep.offer_fresh_transmit(9, id, &mut bytes, 0, true, |f| {
                if request_id { req = Some(f.attempt()); assert_eq!(req, Some(f.attempt())); }
                ok_receipt(f)
            });
            assert!(matches!(poll, Ok(FreshPoll::Submitted { .. })) && ep.free_reservations == 1);
            assert_eq!(ep.reservations[0].ordinal, u64::MAX - 1 + u64::from(request_id));
            if let Some(tok) = req {
                assert!(!ep.accept_transmit(9, tok).unwrap() && !ep.reject_unsubmitted(tok).unwrap());
                assert_eq!(ep.offer_fresh_transmit(8, id, &mut bytes, 0, true, |_| unreachable!()).err(), Some(Error::InvalidArgument.into()));
            }
        }

        for unsubmitted in [false, true] {
            let (mut ep, _, id, _) = pair_connected(41003);
            ep.enable_output_reservations_with_capacity(1).unwrap();
            ep.write(id, b"held until resolved").unwrap();
            let mut req = None;
            let Ok(FreshPoll::Reserved { attempt, .. }) =
                ep.offer_fresh_transmit(9, id, &mut bytes, 0, false, |f| { req = Some(f.attempt()); None })
            else { panic!("declined scalar must be held"); };
            assert_eq!((req, ep.poll_transmit_attempt(10, &mut bytes, 1, Some(id))), (Some(attempt), Err(EndpointError::OutputReserved)));
            let cur = if unsubmitted {
                assert!(ep.reject_unsubmitted(attempt).unwrap() && !ep.reject_unsubmitted(attempt).unwrap());
                let retry = ep.poll_transmit_attempt(10, &mut bytes, 1, Some(id)).unwrap().1.unwrap();
                assert!(retry != attempt && !ep.accept_transmit(10, attempt).unwrap());
                retry
            } else { attempt };
            assert!(ep.accept_transmit(10, cur).unwrap() && !ep.accept_transmit(10, cur).unwrap() && !ep.is_output_reserved(id));
        }
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn unwinding_fresh_offer_captures_attempt_with_or_without_identity() {
        extern crate std;
        for grab_id in [false, true] {
            let (mut ep, _, id, _) = pair_connected(41003);
            ep.enable_output_reservations_with_capacity(1).unwrap();
            ep.write(id, b"unsubmitted").unwrap();
            let (mut captured, mut bytes) = (None, [0; 128]);
            let res = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
                ep.offer_fresh_transmit(9, id, &mut bytes, 14, true, |f| {
                    if grab_id { captured = Some(f.attempt()); }
                    panic!("backend unwound")
                })
            }));
            assert!(res.is_err() && ep.is_output_reserved(id));
            let tok = captured.unwrap_or_else(|| ep.reservations[0].current.as_ref().unwrap().attempt.unwrap());
            let pkt = ep.transmit_attempt_packet(tok).unwrap();
            assert!(ep.accept_transmit_submitted(10, tok, receipt_for(20, pkt.len, true)).unwrap() && !ep.is_output_reserved(id));
        }
    }

    #[test]
    fn fresh_offer_handles_data_ack_shutdown_pmtud_keepalive_and_drop_capture() {
        for blocked in [false, true] {
            let (mut a, mut b, ca, sb) = pair_connected(41003);
            a.enable_output_reservations_with_capacity(2).unwrap();
            let payload = [0x7b; 37];
            a.write(ca, &payload).unwrap();
            assert!(a.next_fresh_connection() == Some(ca) && a.follows_own_output(ca));
            let (mut bytes, prefix, mut wire, mut ip) = ([0xa5; 2048], 34, Vec::new(), None);
            let offered = a.offer_fresh_transmit(9, ca, &mut bytes, prefix, false, |f| {
                ip = Some(f.packet().ip);
                assert!(f.carries_payload() && f.payload_len() == payload.len());
                wire = f.with_tx_packet(0, |tx| {
                    let mut flat = tx.header[prefix..].to_vec();
                    for part in tx.payload { flat.extend_from_slice(part.bytes()); }
                    flat
                }).unwrap();
                f.headroom().fill(0x82);
                let end = prefix + f.packet().len;
                f.with_tx_packet(end + 5, |tx| assert!(tx.payload.is_empty() && &tx.header[end..] == &[0; 5])).unwrap();
                (!blocked).then(|| receipt_for(20, f.packet().len, true))
            }).unwrap();
            match offered {
                FreshPoll::Reserved { attempt, .. } if blocked => {
                    assert!(a.accept_transmit_submitted(21, attempt, receipt_for(20, wire.len(), true)).unwrap());
                }
                FreshPoll::Submitted { owner_drained: false, .. } if !blocked => {
                    assert!(a.finish_idle_output(ca) && !a.has_pending_output());
                }
                _ => panic!("unexpected offer outcome"),
            }
            b.input(21, ip.unwrap(), &wire).unwrap();
            let mut got = [0u8; 64];
            assert_eq!((b.read(sb, &mut got), &got[..payload.len()]), (Ok(payload.len()), &payload[..]));
        }

        for blocked in [false, true] {
            let (mut peer, mut ep, sender, receiver) = pair_connected(41004);
            peer.write(sender, b"data to acknowledge").unwrap();
            deliver_packets(&mut ep, 2, &drain_endpoint(&mut peer, 2));
            ep.enable_output_reservations_with_capacity(2).unwrap();
            let at = 2 + ep.config.connection.timebase.ticks_from_us(200_000);
            ep.on_timeout(at, 16).unwrap();
            let mut bytes = [0; 2048];
            let res = ep.offer_fresh_transmit(at, receiver, &mut bytes, 0, false, |f| {
                assert!(!f.carries_payload() && f.payload_len() == 0);
                (!blocked).then(|| receipt_for(20, f.packet().len, true))
            }).unwrap();
            match res {
                FreshPoll::Reserved { attempt, .. } if blocked => {
                    let pkt = ep.transmit_attempt_packet(attempt).unwrap();
                    assert!(ep.accept_transmit_submitted(at + 1, attempt, receipt_for(20, pkt.len, true)).unwrap());
                }
                FreshPoll::Submitted { .. } if !blocked => {}
                _ => panic!("expected scalar ACK"),
            }
        }

        let (mut ep, _, id, _) = pair_connected(41008);
        ep.enable_output_reservations_with_capacity(2).unwrap();
        ep.write(id, b"blocked-then-shutdown").unwrap();
        let mut bytes = [0u8; 2048];
        let FreshPoll::Reserved { attempt, .. } = ep.offer_fresh_transmit(12, id, &mut bytes, 20, true, |_| None).unwrap()
        else { panic!("must capture reservation on Drop"); };
        ep.shutdown(id).unwrap();
        assert_eq!(ep.state(id).unwrap(), State::Established);
        let pkt = ep.transmit_attempt_packet(attempt).unwrap();
        assert!(ep.accept_transmit_submitted(13, attempt, receipt_for(20, pkt.len, true)).unwrap());
        assert!(matches!(ep.offer_fresh_transmit(14, id, &mut bytes, 20, true, ok_receipt), Ok(FreshPoll::Submitted { .. })));
        assert_eq!(ep.state(id).unwrap(), State::FinWait1);

        let mut cfg = EndpointConfig::default();
        cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
        let (mut ep, _, id, _) = pair_with_cfg(cfg, EndpointConfig::default(), 41009);
        ep.enable_output_reservations_with_capacity(2).unwrap();
        ep.write(id, b"pmtud-payload").unwrap();
        assert!(matches!(ep.offer_fresh_transmit(15, id, &mut bytes, 14, false, ok_receipt), Ok(FreshPoll::Submitted { .. })));

        let (mut ep, _, id, _) = pair_connected(41010);
        ep.enable_output_reservations_with_capacity(2).unwrap();
        ep.set_keepalive(id, Some(crate::KeepaliveConfig { idle_us: 1_000_000, interval_us: 500_000, probes: 3, ..Default::default() })).unwrap();
        let due = ep.next_deadline().unwrap();
        ep.on_timeout(due, 16).unwrap();
        assert!(matches!(
            ep.offer_fresh_transmit(due, id, &mut bytes, 0, false, |f| { assert_eq!(f.payload_len(), 0); ok_receipt(f) }),
            Ok(FreshPoll::Submitted { .. })
        ));
    }

    #[test]
    fn probe_receipt_retained_across_app_write_and_withdrawn_probe_not_retained() {
        let make_pair = |port: u16| {
            let mut pmtud = crate::PmtudConfig::new(1500);
            pmtud.initial_mtu = Some(1024);
            let mut cfg_a = EndpointConfig::default();
            cfg_a.connection.pmtud = Some(pmtud);
            let mut cfg_b = EndpointConfig::default();
            cfg_b.connection.delayed_ack_us = 0;
            let mut provider = SimpleProvider::new(102, Ipv4Addr::new(10, 0, 0, 1));
            let (mut a, mut b) = (make_endpoint(cfg_a.clone(), 1, 0), make_endpoint(cfg_b, 2, 0));
            a.enable_managed_paths(provider.service.context()).unwrap();
            let listener = b.listen(addr4(2, 8080), 8).unwrap();
            let ca = a.connect_with_path_provider(
                0, addr4(1, port), addr4(2, 8080),
                crate::ManagedOpenOptions { transport: ActiveOpenOptions::from(&cfg_a.connection), dscp: 0, ipv4_options: Default::default(), registration: None, receive_authority: None },
                &mut provider,
            ).unwrap();
            exchange_endpoints(&mut a, &mut b, 1);
            let sb = b.accept(listener).unwrap();
            a.write(ca, b"x").unwrap();
            exchange_endpoints(&mut a, &mut b, 4);
            a.enable_output_reservations_with_capacity(2).unwrap();
            (a, b, ca, sb)
        };
        let find_probe = |a: &mut Endpoint, b: &mut Endpoint, ca: ConnectionId| {
            let mut out = [0u8; 2048];
            for step in 0..8u64 {
                let now = 10 + step;
                let (poll, att) = a.poll_reserved_transmit_for(now, ca, &mut out, 4).unwrap();
                let (att, pkt) = (att.unwrap(), poll.packet.unwrap());
                if a.transmit_discovery_intent(att).is_some() { return (now, att, pkt, out[..pkt.len].to_vec()); }
                assert!(a.accept_transmit_submitted(now, att, receipt_for(20, pkt.len, true)).unwrap());
                b.input(now, pkt.ip, &out[..pkt.len]).unwrap();
                deliver_packets(a, now, &drain_endpoint(b, now));
            }
            panic!("expected a PLPMTUD probe attempt")
        };

        let (mut a, mut b, ca, _) = make_pair(41005);
        a.write(ca, &[0x33; 20_000]).unwrap();
        let (probe_now, att, pkt, wire) = find_probe(&mut a, &mut b, ca);
        let intent = a.transmit_discovery_intent(att).unwrap();
        a.write(ca, b"app-write-while-probe-reserved").unwrap();
        assert_eq!(a.transmit_discovery_intent(att), Some(intent));
        let receipt = receipt_for(20, pkt.len, true);
        assert!(a.accept_transmit_submitted(probe_now, att, receipt).unwrap());
        b.input(probe_now + 1, pkt.ip, &wire).unwrap();
        deliver_packets(&mut a, probe_now + 2, &drain_endpoint(&mut b, probe_now + 1));
        let confirmed = a.take_confirmed_probe(ca).unwrap().unwrap();
        assert_eq!((confirmed.intent, confirmed.receipt), (intent, receipt));

        let (mut a2, mut b2, ca2, _) = make_pair(41006);
        a2.write(ca2, &[0x44; 20_000]).unwrap();
        let (_, att2, _, _) = find_probe(&mut a2, &mut b2, ca2);
        assert!(a2.reject_unsubmitted(att2).unwrap() && a2.transmit_discovery_intent(att2).is_none());
        assert!(a2.abandon_transmit(att2).unwrap() && a2.take_confirmed_probe(ca2).unwrap().is_none());
        assert!(a2.slots[ca2.slot].as_ref().unwrap().connection.managed_results.receipt.is_none());
    }

    #[test]
    fn offer_fresh_under_gso_routes_single_and_multi_segment_and_sack_overhead() {
        let gso = crate::GsoLimits { max_bytes: 16_384, max_segments: 16 };
        let limits = crate::TransmitGroupLimits { max_bytes: 16_384, max_segments: 16, allow_psh: true, allow_cwr: false, allow_options: true };
        let mut bytes = [0u8; 2048];
        for (i, (timestamps, flush)) in [(true, false), (true, true), (false, false)].into_iter().enumerate() {
            let wire_mss = if timestamps { 1448 } else { 1460 };
            let mut cfg = EndpointConfig::default();
            cfg.connection.timestamps = timestamps;
            cfg.connection.sack = true;
            cfg.connection.rack = true;
            cfg.connection.initial_window = crate::InitialWindow::Iw10;
            cfg.connection.output_group_flush = flush;
            for (j, size) in [64usize, wire_mss].into_iter().enumerate() {
                let (mut ep, _, id, _) = pair_with_cfg(cfg.clone(), cfg.clone(), 42000 + (i * 10 + j) as u16);
                ep.enable_output_reservations_with_gso(2, gso).unwrap();
                ep.write(id, &alloc::vec![0x5a; size]).unwrap();
                assert!(matches!(
                    ep.offer_fresh_transmit(10, id, &mut bytes, 34, false, |f| { assert!(f.carries_payload()); ok_receipt(f) }),
                    Ok(FreshPoll::Submitted { .. })
                ));
                assert!(!ep.has_output_reservations() && ep.reservations[0].parts.is_empty());
            }
            let (mut peer, mut ep, sender, receiver) = pair_with_cfg(cfg.clone(), cfg.clone(), 42100 + i as u16);
            peer.write(sender, b"ack-me").unwrap();
            deliver_packets(&mut ep, 2, &drain_endpoint(&mut peer, 2));
            ep.enable_output_reservations_with_gso(2, gso).unwrap();
            let ack_due = 2 + ep.config.connection.timebase.ticks_from_us(200_000);
            ep.on_timeout(ack_due, 16).unwrap();
            assert!(matches!(
                ep.offer_fresh_transmit(ack_due, receiver, &mut bytes, 0, true, |f| { assert!(!f.carries_payload()); ok_receipt(f) }),
                Ok(FreshPoll::Submitted { .. })
            ));
            ep.shutdown(receiver).unwrap();
            assert!(matches!(ep.offer_fresh_transmit(ack_due + 1, receiver, &mut bytes, 0, true, ok_receipt), Ok(FreshPoll::Submitted { .. })));
            assert_eq!(ep.state(receiver).unwrap(), State::FinWait1);

            for (j, size) in [wire_mss + 1, 6144].into_iter().enumerate() {
                let (mut ep, _, id, _) = pair_with_cfg(cfg.clone(), cfg.clone(), 42200 + (i * 10 + j) as u16);
                ep.enable_output_reservations_with_gso(2, gso).unwrap();
                ep.write(id, &alloc::vec![0x3c; size]).unwrap();
                assert!(matches!(ep.offer_fresh_transmit(10, id, &mut bytes, 34, false, |_| panic!("must defer")), Ok(FreshPoll::Unavailable)));
                let att = ep.poll_reserved_transmit_for(10, id, &mut bytes, 1).unwrap().1.unwrap();
                let seg = ep.transmit_segmentation(att).unwrap();
                let grp = ep.prepare_transmit_group(att, limits).unwrap().unwrap();
                let view = ep.transmit_group(grp).unwrap();
                assert!(seg.segment_payload_len == wire_mss && view.segment_count >= 2 && view.payload_len == seg.payload_len);
            }
        }

        let mut cfg = EndpointConfig::default();
        cfg.connection.timestamps = true;
        cfg.connection.sack = true;
        cfg.connection.rack = true;
        cfg.connection.nagle = false;
        let (mut a, mut b, ca, sb) = pair_with_cfg(cfg.clone(), cfg, 42300);
        b.write(sb, &[0x11; 1448]).unwrap();
        let _ = drain_endpoint(&mut b, 2);
        b.write(sb, &[0x22; 100]).unwrap();
        deliver_packets(&mut a, 3, &drain_endpoint(&mut b, 3));
        a.enable_output_reservations_with_gso(2, gso).unwrap();
        a.write(ca, &[0x77; 1440]).unwrap();
        assert!(matches!(a.offer_fresh_transmit(4, ca, &mut bytes, 0, false, |_| panic!("must defer")), Ok(FreshPoll::Unavailable)));
        let att = a.poll_reserved_transmit_for(4, ca, &mut bytes, 1).unwrap().1.unwrap();
        let seg = a.transmit_segmentation(att).unwrap();
        assert_eq!((seg.segment_payload_len, seg.payload_len), (1436, 1440));
        let grp = a.prepare_transmit_group(att, limits).unwrap().unwrap();
        assert_eq!(a.transmit_group(grp).unwrap().segment_count, 2);
        a.accept_transmit_group(4, grp).unwrap();
        a.write(ca, &[0x88; 100]).unwrap();
        assert!(matches!(a.offer_fresh_transmit(5, ca, &mut bytes, 0, true, ok_receipt), Ok(FreshPoll::Submitted { .. })));
    }

    #[test]
    fn stream_io_zero_length_read_and_reserved_poll_edge_cases() {
        let (mut a, mut b, ca, sb) = pair_connected(41011);
        assert_eq!(b.stream_io(sb).unwrap().read_available(), None);
        assert_eq!((b.read(sb, &mut []), b.stream_io(sb).unwrap().read(&mut []), b.stream_io(sb).unwrap().read_with_wait(&mut [])),
            (Err(Error::InvalidArgument.into()), Err(Error::InvalidArgument.into()), Err(Error::InvalidArgument.into())));
        a.write(ca, b"hello-stream-io").unwrap();
        deliver_packets(&mut b, 5, &drain_endpoint(&mut a, 5));
        assert_eq!((b.stream_io(sb).unwrap().read_available(), b.stream_io(sb).unwrap().read_with_wait(&mut [])), (Some(15), Err(Error::InvalidArgument.into())));
        let mut buf = [0u8; 32];
        let (n, wait) = b.stream_io(sb).unwrap().read_with_wait(&mut buf).unwrap();
        assert_eq!((&buf[..n], wait), (&b"hello-stream-io"[..], true));

        a.enable_output_reservations().unwrap();
        let (oob, mut out) = (ConnectionId { slot: 999_999, generation: 1 }, [0u8; 2048]);
        assert_eq!((a.poll_reserved_transmit_for(6, oob, &mut out, 8), a.poll_transmit_attempt(6, &mut out, 8, Some(oob))),
            (Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle)));
        assert!(a.poll_reserved_selected(6, &mut out, 8, Some(oob), false, None, None).unwrap().attempt.is_none());

        let (mut a, _, client, _) = pair_connected(41001);
        a.enable_output_reservations().unwrap();
        a.set_keepalive(client, Some(crate::KeepaliveConfig::default())).unwrap();
        let expected_deadline = a.slot(client).unwrap().deadline();
        a.output.push(client.slot);
        a.deadlines.set(client.slot, None);
        let (more, att) = a.poll_transmit_attempt(5, &mut out, 8, Some(client)).unwrap();
        assert!(!more && att.is_none() && !a.output.contains(client.slot) && a.deadlines.first() == expected_deadline.map(|at| (at, client.slot)));

        a.slot_mut(client).unwrap().connection.timeout(100).unwrap();
        a.output.push(client.slot);
        assert_eq!(a.poll_transmit_attempt(50, &mut out, 8, Some(client)), Err(Error::TimeWentBackwards.into()));
        assert!(a.output.contains(client.slot) && a.poll_transmit_attempt(100, &mut out, 8, Some(client)).unwrap().1.is_none());

        a.abort(client).unwrap();
        if let Some(tok) = a.poll_transmit_attempt(101, &mut out, 8, Some(client)).unwrap().1 { assert!(a.accept_transmit(101, tok).unwrap()); }
        assert_eq!(a.state(client), Ok(State::Closed));
        let before = a.reclaimed();
        let slot = a.slots[client.slot].as_mut().unwrap();
        (slot.released, slot.closed_output_drained) = (true, false);
        a.output.push(client.slot);
        assert!(a.poll_reserved_selected(102, &mut out, 8, Some(client), false, None, None).unwrap().attempt.is_none());
        assert!(a.slots[client.slot].is_none() && a.reclaimed() == before + 1);

        let (mut ep, _, c, _) = pair_connected(41002);
        ep.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8192, max_segments: 4 }).unwrap();
        ep.set_tx_timestamp_capacity(c, 8).unwrap();
        let req = TxTimestampRequest { cookie: 99, scheduled: false, software_transmit: true, hardware_transmit: false, acknowledged: false };
        assert_eq!(ep.write_with_timestamp(c, &[0x5Au8; 4096], false, false, None, req), Ok(4096));
        let (mut segs, mut covered) = (0usize, 0u64);
        while let (_, Some(tok)) = ep.poll_transmit_attempt(10, &mut out, 16, None).unwrap() {
            let (pkt, res) = (*ep.transmit_attempt_packet_ref(tok).unwrap(), ep.transmit_attempt_resident_len(tok).unwrap());
            let prep = ep.prepare_transmit_submission(10, tok).unwrap().unwrap();
            assert_eq!(prep.with_tx_parts(|ps| res + ps.iter().map(|p| p.bytes().len()).sum::<usize>()), pkt.len);
            drop(prep);
            if let Some(ts) = pkt.tx_timestamp {
                let r = ts.stream_range();
                assert_eq!(r.start, covered);
                covered = r.end;
            }
            assert!(ep.accept_transmit(10, tok).unwrap());
            segs += 1;
        }
        assert!(segs >= 2 && covered == 4096);
    }
}

#[cfg(test)]
mod commit7_ingress_policy_tests {
    use super::*;
    use crate::test_support::{addr4, addr6, drain_endpoint, encode_seg, exchange_endpoints, ip_meta, seg_hdr, v4, v6};
    use alloc::rc::Rc;
    use core::{cell::Cell as CoreCell, net::{IpAddr, Ipv4Addr, SocketAddr}};

    fn test_config() -> EndpointConfig {
        EndpointConfig { max_connections: 16, max_listeners: 4, max_time_wait: 16, connection: ConnectionConfig { nagle: false, ..Default::default() }, ..Default::default() }
    }
    fn connect_pair(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, loc: SocketAddr, rem: SocketAddr, now: Instant) -> (ConnectionId, ConnectionId) {
        let c = a.connect(now, loc, rem).unwrap();
        exchange_endpoints(a, b, now);
        (c, b.accept(l).unwrap())
    }

    #[test]
    fn generation_address_policy_and_predicted_ingress() {
        // 1) Generation starts at 1 and increments on slot reuse.
        let mut cfg = test_config();
        cfg.max_connections = 1;
        let (mut a, mut b) = (Endpoint::for_local_address(cfg.clone(), [1; 32], 0, v4(1)).unwrap(), Endpoint::for_local_address(cfg, [2; 32], 0, v4(2)).unwrap());
        let l = b.listen(addr4(2, 80), 1).unwrap();
        let (c1, s1) = connect_pair(&mut a, &mut b, l, addr4(1, 40001), addr4(2, 80), 100);
        assert_eq!((c1.index(), c1.generation(), s1.index(), s1.generation()), (0, 1, 0, 1));
        for (ep, id) in [(&mut a, c1), (&mut b, s1)] { ep.abort(id).unwrap(); let _ = drain_endpoint(ep, 100); ep.release(id).unwrap(); }
        let (c2, s2) = connect_pair(&mut a, &mut b, l, addr4(1, 40002), addr4(2, 80), 1_100);
        assert_eq!((c2.index(), c2.generation(), s2.index(), s2.generation()), (0, 2, 0, 2));

        // 2) Local address policy restricts bind/open/incoming/route for IPv4 and IPv6.
        let mut cfg = test_config();
        cfg.ipv4_options_enabled = true;
        let mut ep = Endpoint::for_local_address(cfg, [3; 32], 0, v4(10)).unwrap();
        assert!(ep.listen(addr4(10, 8080), 4).is_ok());
        assert_eq!(ep.listen(addr4(11, 8081), 4), Err(Error::InvalidArgument.into()));
        assert_eq!(ep.listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8082), 4), Err(Error::InvalidArgument.into()));
        assert!(ep.connect(10, addr4(10, 40000), addr4(20, 80)).is_ok());
        assert_eq!(ep.connect(10, addr4(11, 40001), addr4(20, 80)), Err(EndpointError::InvalidAddress));
        let opts = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&[Ipv4Addr::new(10, 0, 0, 99)], false).unwrap()), ..Default::default() };
        assert!(ep.connect_with_ipv4_options(20, addr4(10, 40002), addr4(20, 80), opts).is_ok());
        assert_eq!(ep.connect_with_ipv4_options(20, addr4(11, 40003), addr4(20, 80), opts), Err(EndpointError::InvalidAddress));
        let hdr = seg_hdr(55555, 8080, 1000, 0, SYN, 32_768);
        let (ip_wrong, ip_ok) = (ip_meta(v4(20), v4(11)), ip_meta(v4(20), v4(10)));
        let before = ep.drop_counts().get(DropReason::AddressPolicy);
        assert_eq!(ep.input(30, ip_wrong, &encode_seg(ip_wrong, hdr, wire::Options::default(), &[])).unwrap(), InputDisposition::Dropped);
        assert_eq!(ep.drop_counts().get(DropReason::AddressPolicy), before + 1);
        assert_eq!(ep.input(30, ip_ok, &encode_seg(ip_ok, hdr, wire::Options::default(), &[])).unwrap(), InputDisposition::Processed);
        let mut ep6 = Endpoint::for_local_address(test_config(), [4; 32], 0, v6(10)).unwrap();
        assert!(ep6.listen(addr6(10, 8080), 4).is_ok() && ep6.listen(addr6(11, 8081), 4) == Err(Error::InvalidArgument.into()));
        assert!(ep6.connect(10, addr6(10, 40000), addr6(20, 80)).is_ok() && ep6.connect(10, addr6(11, 40001), addr6(20, 80)) == Err(EndpointError::InvalidAddress));

        // 3) Predicted ingress handles LSRR, dynamic policy, bad checksum, SYN, and output reservations.
        let allow = Rc::new(CoreCell::new(true));
        let allow_cb = Rc::clone(&allow);
        let mut cfg = test_config();
        cfg.reuse_time_wait = true;
        let mut client = Endpoint::for_local_address(cfg.clone(), [10; 32], 0, v4(1)).unwrap();
        let mut srv = Endpoint::new(cfg, [20; 32], 0, move |req| {
            allow_cb.get() && match req {
                AddressValidation::Bind { local } | AddressValidation::Open { local, .. } => local == v4(2),
                AddressValidation::Incoming { destination, .. } => destination == v4(2),
                AddressValidation::Route { source, .. } => source == v4(2),
            }
        }).unwrap();
        let l = srv.listen(addr4(2, 80), 4).unwrap();
        let (cid, sid) = connect_pair(&mut client, &mut srv, l, addr4(1, 40000), addr4(2, 80), 1_000);
        client.write(cid, b"hello").unwrap();
        let pkts = drain_endpoint(&mut client, 1_000);
        let ip = pkts[0].0.ip;
        assert_eq!(srv.input_with_metadata(1_005, ip, 0, Default::default(), &pkts[0].1, Default::default()), Ok(InputDisposition::Processed));
        assert!(srv.predicted_plain_input(ip, None, &pkts[0].1).is_some());
        let lsrr = Ipv4Options::parse(&[131u8, 7, 8, 10, 0, 0, 99, 0], true).unwrap();
        assert!(srv.predicted_plain_input(ip, Some(&lsrr), &pkts[0].1).is_none());
        assert_eq!(srv.input_with_metadata(1_010, ip, 0, lsrr, &pkts[0].1, Default::default()), Ok(InputDisposition::Dropped));
        assert_eq!(srv.drop_counts().get(DropReason::IpSourceRouteRefused), 1);
        allow.set(false);
        assert_eq!(srv.input_with_metadata(1_015, ip, 0, Default::default(), &pkts[0].1, Default::default()), Ok(InputDisposition::Dropped));
        assert_eq!(srv.drop_counts().get(DropReason::AddressPolicy), 1);
        allow.set(true);
        let mut bad = pkts[0].1.clone();
        bad[16] ^= 0xff;
        assert_eq!(srv.input_with_metadata(1_020, ip, 0, Default::default(), &bad, Default::default()), Ok(InputDisposition::Dropped));
        assert_eq!(srv.drop_counts().get(DropReason::TcpCsum), 1);
        let syn = encode_seg(ip, seg_hdr(40000, 80, 99999, 0, SYN, 32_768), wire::Options::default(), &[]);
        assert!(srv.predicted_plain_input(ip, None, &syn).is_none());
        srv.enable_output_reservations().unwrap();
        srv.write(sid, b"reserve-me").unwrap();
        let (_, att) = srv.poll_reserved_transmit(1_030, &mut [0u8; 2048], 1).unwrap();
        assert_eq!(srv.input_with_metadata(1_035, ip, 0, Default::default(), &pkts[0].1, Default::default()), Err(EndpointError::OutputReserved));
        srv.accept_transmit(1_035, att.unwrap()).unwrap();
    }
}

#[cfg(test)]
mod deferred_timer_model_tests {
    use super::*;
    use crate::test_support::{
        addr4, deliver_packets as deliver, drain_endpoint as drain_tx, establish_endpoints_on,
        exchange_endpoints, make_endpoint as mk_ep,
    };

    fn make_ep(seed: u8, now: Instant, delayed_ack_us: u64) -> Endpoint {
        mk_ep(EndpointConfig {
            max_connections: 16, max_listeners: 4, max_time_wait: 16,
            connection: ConnectionConfig { delayed_ack_us, sack: true, rack: true, tlp: true, ..Default::default() },
            ..Default::default()
        }, seed, now)
    }
    fn slot_deadline(slot: &Slot) -> Option<Instant> {
        slot.connection.next_deadline().into_iter().chain(slot.memory_retry).min()
    }
    fn assert_timer_oracle(ep: &Endpoint, label: &str) {
        assert!(ep.timer_turn == TimerTurn::Outside, "{label}");
        let brute = ep.occupied.iter().filter(|&i| !ep.is_output_reserved(ep.id(i)))
            .filter_map(|i| slot_deadline(ep.slots[i].as_ref()?).map(|at| (at, i))).min();
        assert!(ep.deadlines.earliest_possible() <= brute.map_or(Instant::MAX, |(at, _)| at));
        assert_eq!(ep.deadlines.first(), brute, "{label}");
    }
    fn open_pair(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, port: u16, now: &mut Instant) -> (ConnectionId, ConnectionId) {
        let cid = a.connect(*now, addr4(1, port), addr4(2, 80)).unwrap();
        *now += 10;
        exchange_endpoints(a, b, *now);
        let sid = b.accept(l).unwrap();
        assert_eq!((a.state(cid), b.state(sid)), (Ok(State::Established), Ok(State::Established)));
        (cid, sid)
    }

    #[test]
    fn eof_reads_leave_a_window_blocked_reply_asleep_until_the_peer_reads() {
        const WINDOW: usize = 2 * 1460;
        let client = EndpointConfig {
            connection: ConnectionConfig {
                receive_capacity: WINDOW,
                receive_capacity_max: 0,
                delayed_ack_us: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let (mut cli, mut srv, _, c, s) = establish_endpoints_on(
            client, Default::default(), addr4(1, 40000), addr4(2, 80), 0,
        );
        cli.shutdown(c).unwrap();
        exchange_endpoints(&mut cli, &mut srv, 10);
        assert_eq!(srv.state(s), Ok(State::CloseWait));
        let reply = [7; 2 * WINDOW];
        assert_eq!(srv.write(s, &reply), Ok(reply.len()));
        exchange_endpoints(&mut srv, &mut cli, 20);
        let info = srv.transport_info(s).unwrap();
        assert_eq!(info.notsent_bytes, WINDOW);
        assert_eq!(srv.slot(s).unwrap().connection.fast_path_test_snd_wnd(), 0);
        let deadline = srv.next_deadline().unwrap();
        assert!(!srv.has_pending_output());
        assert_eq!(srv.read(s, &mut [0; 1]), Ok(0));
        assert!(!srv.has_pending_output(), "EOF requeued a window-blocked reply");
        assert_eq!(srv.next_deadline(), Some(deadline));
        let mut out = [0; 2 * WINDOW];
        assert_eq!(cli.read(c, &mut out), Ok(WINDOW));
        exchange_endpoints(&mut cli, &mut srv, 30);
        assert_eq!(cli.read(c, &mut out[WINDOW..]), Ok(WINDOW));
        assert_eq!(out, reply);
    }

    #[test]
    fn deferred_timer_turns_oracle_and_denied_read_write() {
        // 1) Interposed owner turns & budget queries.
        let mut now = 1_000;
        let (mut a, mut b) = (make_ep(1, now, 40_000), make_ep(2, now, 40_000));
        let l = b.listen(addr4(2, 80), 4).unwrap();
        let ((one, _), (two, _)) = (open_pair(&mut a, &mut b, l, 40001, &mut now), open_pair(&mut a, &mut b, l, 40002, &mut now));
        a.advance_clock(now).unwrap();
        let ka = |idle_us| Some(crate::KeepaliveConfig { idle_us, ..Default::default() });
        Endpoint::with_stream_turn(&mut a, |ep| ep, |ep| {
            ep.with_owner_turn_cold(one, |ep, _| {
                ep.set_keepalive(one, ka(500)).unwrap();
                assert_eq!((ep.deadlines.first(), ep.next_deadline()), (None, Some(now + 500)));
                ep.with_owner_turn_cold(two, |ep, _| {
                    ep.set_keepalive(two, ka(100)).unwrap();
                    assert_eq!(ep.next_deadline(), Some(now + 100));
                });
                ep.set_keepalive(one, None).unwrap();
                assert_eq!(ep.next_deadline(), Some(now + 100));
                ep.set_keepalive(one, ka(100)).unwrap();
                assert!(ep.on_timeout(now + 100, 0).unwrap() && ep.on_timeout(now + 100, 1).unwrap() && !ep.on_timeout(now + 100, 1).unwrap());
                ep.set_keepalive(one, ka(50)).unwrap();
            });
        });
        assert_eq!(a.deadlines.first(), Some((now + 150, one.slot)));

        // 2) Delayed ACK vs user timeout competition & suspended turn ignoring reused slot.
        let mut now = 1_000;
        let (mut a, mut b) = (make_ep(1, now, 40_000), make_ep(2, now, 40_000));
        b.config.connection.adaptive_ack = false;
        let l = b.listen(addr4(2, 80), 4).unwrap();
        let ((c1, s1), (c2, _)) = (open_pair(&mut a, &mut b, l, 40001, &mut now), open_pair(&mut a, &mut b, l, 40002, &mut now));
        a.write(c1, b"request").unwrap();
        let pkts = drain_tx(&mut a, now);
        now += 10;
        deliver(&mut b, now, &pkts);
        let ack = now + 40_000;
        assert_eq!(b.next_deadline(), Some(ack));
        b.set_user_timeout(s1, 20_000).unwrap();
        Endpoint::with_stream_turn(&mut b, |ep| ep, |ep| {
            ep.write_shared(s1, crate::Payload::from_vec(alloc::vec![42]), false, false, None).unwrap();
            assert_eq!(ep.next_deadline(), Some(now + 20_000));
            ep.set_user_timeout(s1, 40_000).unwrap();
            assert_eq!(ep.next_deadline(), Some(ack));
            ep.set_user_timeout(s1, 60_000).unwrap();
            ep.write(s1, b"response").unwrap();
            assert_eq!(drain_tx(ep, now).len(), 1);
            let next = ep.next_deadline().unwrap();
            assert!(next > ack && Some(next) == slot_deadline(ep.slot(s1).unwrap()));
        });
        assert_timer_oracle(&b, "after write/ack");
        let expected = a.with_owner_turn_cold(c1, |ep, _| {
            let new = ep.with_owner_turn_cold(c2, |ep, _| {
                ep.abort(c1).unwrap();
                drain_tx(ep, now);
                ep.release(c1).unwrap();
                let new = ep.connect(now, addr4(1, 40003), addr4(2, 80)).unwrap();
                assert!(new.slot == c1.slot && new.generation != c1.generation && drain_tx(ep, now).len() == 1);
                new
            });
            assert_eq!(ep.write(c1, b"x"), Err(EndpointError::InvalidHandle));
            assert!(matches!(ep.read_with_state(c1, &mut [0], None), Err(EndpointError::InvalidHandle)));
            let due = ep.next_deadline().unwrap();
            assert!(due > now);
            (due, new.slot)
        });
        assert_eq!(a.deadlines.first(), Some(expected));

        // 3) Denied read/write publishes timestamp tick; quiet advance & cork lifecycle preserve oracle.
        for read in [true, false] {
            let mut now = 0;
            let (mut a, mut b) = (make_ep(1, now, 40_000), make_ep(2, now, 40_000));
            for ep in [&mut a, &mut b] {
                ep.config.connection.timestamps = true;
                ep.config.connection.timestamp_bytes_per_tick = 8;
                ep.config.connection.timestamp_granularity = crate::TimestampGranularity::Milliseconds;
            }
            let l = b.listen(addr4(2, 80), 4).unwrap();
            let (id, _) = open_pair(&mut a, &mut b, l, 40001, &mut now);
            a.write(id, &[1; 32]).unwrap();
            assert!(a.poll_transmit(1_000, &mut [0; 2048], 1).unwrap().packet.is_some() && a.next_deadline() == Some(2_000));
            a.advance_clock(2_000).unwrap();
            if read {
                assert_eq!(a.read(id, &mut []), Err(Error::InvalidArgument.into()));
            } else {
                assert_eq!(a.write_with_options_and_notsent_lowat(id, b"x", false, false, Some(1)), Err(Error::WouldBlock.into()));
            }
            assert!(a.deadlines.first().unwrap().0 > 2_000 && !a.on_timeout(2_000, 0).unwrap());
        }
        let mut now = 1_000u64;
        let (mut cli, mut srv) = (make_ep(1, now, 40_000), make_ep(2, now, 40_000));
        let l = srv.listen(addr4(2, 80), 8).unwrap();
        let ((c1, s1), (c2, s2)) = (open_pair(&mut cli, &mut srv, l, 40001, &mut now), open_pair(&mut cli, &mut srv, l, 40002, &mut now));
        let ka = Some(crate::KeepaliveConfig { idle_us: 5_000_000, interval_us: 1_000_000, probes: 2, ..Default::default() });
        for id in [c1, c2] { cli.set_keepalive(id, ka).unwrap(); }
        assert_timer_oracle(&cli, "keepalive");
        cli.write(c1, b"request-1").unwrap();
        cli.write(c2, b"request-2").unwrap();
        let pkts = drain_tx(&mut cli, now);
        now += 10;
        deliver(&mut srv, now, &pkts);
        assert_timer_oracle(&srv, "after input");
        let mut buf = [0u8; 64];
        assert_eq!(srv.stream_io(s1).unwrap().read_with_wait(&mut buf).unwrap().0, 9);
        srv.write(s1, b"response-1").unwrap();
        now += 5;
        assert!(!drain_tx(&mut srv, now).is_empty());
        let conn = &srv.slots[s2.slot].as_ref().unwrap().connection;
        assert!(!conn.at_time(srv.now) && conn.quiet_advance(srv.now));
        let (n, _) = srv.stream_io(s2).unwrap().read_with_wait(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"request-2");
        assert_timer_oracle(&srv, "after quiet read");
        let due = srv.next_deadline().unwrap();
        srv.on_timeout(due, 8).unwrap();
        deliver(&mut cli, due + 10, &drain_tx(&mut srv, due));
        assert_timer_oracle(&cli, "after delayed ack");
        cli.abort(c1).unwrap();
        let rsts = drain_tx(&mut cli, due + 10);
        cli.release(c1).unwrap();
        deliver(&mut srv, due + 15, &rsts);
        srv.release(s1).unwrap();
        assert_timer_oracle(&cli, "abort/release");
        assert_timer_oracle(&srv, "rst/release");
        now = due + 20;
        let (c3, s3) = open_pair(&mut cli, &mut srv, l, 40003, &mut now);
        cli.write(c3, b"keep-c3-deferred").unwrap();
        deliver(&mut srv, now + 5, &drain_tx(&mut cli, now));
        let mut rbuf = [0u8; 4];
        assert_eq!(srv.read(s3, &mut rbuf), Ok(4));
        srv.set_cork(s3, true).unwrap();
        srv.write(s3, b"x").unwrap();
        assert!(drain_tx(&mut srv, now + 5).is_empty() && !srv.output_selectable(s3));
        assert_eq!(srv.read(s3, &mut rbuf), Ok(4));
        assert!(!srv.output_selectable(s3));
        assert_timer_oracle(&srv, "settled read");
        srv.set_cork(s3, false).unwrap();
        assert!(srv.output_selectable(s3));
        exchange_endpoints(&mut srv, &mut cli, now + 6);
        assert_eq!(cli.read(c3, &mut rbuf), Ok(1));
        assert_eq!(rbuf[0], b'x');
    }

    #[test]
    fn custom_tx_chunk_source_and_zero_copy_header_only_reservations() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        struct CountingSource(usize, alloc::sync::Arc<AtomicUsize>);
        impl ntcp_buffer::TxChunkSource for CountingSource {
            fn chunk_size(&self) -> usize { self.0 }
            fn take_returned(&mut self) -> usize { 0 }
            fn detach_returns(&mut self) -> Option<ntcp_buffer::TxChunkReturns> { None }
            fn kept_bytes(&self) -> usize { 0 }
            fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> {
                self.1.fetch_add(1, Ordering::SeqCst);
                ntcp_buffer::TxChunk::try_heap(self.0)
            }
        }
        let allocs = alloc::sync::Arc::new(AtomicUsize::new(0));
        let (mut a, mut b) = (mk_ep(Default::default(), 1, 0), mk_ep(Default::default(), 2, 0));
        a.enable_tx_chunk_source(Box::new(CountingSource(4096, allocs.clone()))).unwrap();
        assert_eq!((a.tx_pool.chunk_size(), a.tx_pool_bytes()), (4096, 0));
        // While the fast path has a chunk, the arena must stay.
        let before = a.buffer_bytes();
        a.fast_path_open_tx_tail::<()>(|| unreachable!()).unwrap();
        let (held, _) = a.tx_store_mut().append_to_tail_and_dup(&[0; 4096]);
        assert_eq!(a.enable_tx_chunk_source(Box::new(CountingSource(4096, allocs.clone()))), Err(Error::InvalidState.into()));
        assert_eq!(a.buffer_bytes() - before, 4096 + a.tx_store().arena().storage_bytes());
        assert_eq!(a.tx_store_mut().release_drop(held), 4096);
        a.enable_tx_chunk_source(Box::new(CountingSource(4096, allocs.clone()))).unwrap();
        allocs.store(0, Ordering::SeqCst);
        let l = b.listen(addr4(2, 8080), 8).unwrap();
        let client = a.connect(0, addr4(1, 43001), addr4(2, 8080)).unwrap();
        assert_eq!(a.enable_tx_chunk_source(Box::new(CountingSource(4096, allocs.clone()))), Err(Error::InvalidState.into()));
        exchange_endpoints(&mut a, &mut b, 1);
        let _ = b.accept(l).unwrap();
        a.write(client, &[0xAB; 1448]).unwrap();
        assert!(allocs.load(Ordering::SeqCst) >= 1 && a.tx_pool_bytes() == a.tx_pool.storage_bytes());

        let (mut a, mut b, _, client, server) = establish_endpoints_on(Default::default(), Default::default(), addr4(1, 43002), addr4(2, 8080), 1);
        a.enable_output_reservations_with_capacity(2).unwrap();
        let payload: Vec<u8> = (0..1448).map(|i| (i * 31) as u8).collect();
        a.write(client, &payload).unwrap();
        let (mut small, mut assembled) = ([0u8; 128], Vec::new());
        let FreshPoll::Reserved { attempt, .. } = a.offer_fresh_transmit(10, client, &mut small, 34, false, |f| {
            assert_eq!((f.payload_len(), f.header_frame().len()), (1448, 34 + f.header_len()));
            f.with_tx_packet(60, |tx| {
                assembled.extend_from_slice(&tx.header[34..]);
                for p in tx.payload { assembled.extend_from_slice(p.bytes()); }
            }).unwrap();
            None
        }).unwrap() else { panic!("expected Reserved"); };
        let pkt = *a.transmit_attempt_packet_ref(attempt).unwrap();
        b.input(10, pkt.ip, &assembled).unwrap();
        let mut recv = [0u8; 1448];
        assert_eq!((b.read(server, &mut recv), recv.as_slice()), (Ok(1448), payload.as_slice()));
        let check_parts = |ep: &mut Endpoint, now: u64, tok: crate::TransmitAttempt, exp: &[u8]| {
            let prep = ep.prepare_transmit_submission(now, tok).unwrap().unwrap();
            assert_eq!(prep.with_tx_parts(|ps| ps.iter().flat_map(|p| p.bytes()).copied().collect::<Vec<_>>()), exp);
        };
        check_parts(&mut a, 10, attempt, &payload);
        assert!(a.reject_unsubmitted(attempt).unwrap());
        let att2 = a.poll_transmit_attempt(11, &mut [0u8; 64], 8, Some(client)).unwrap().1.unwrap();
        check_parts(&mut a, 11, att2, &payload);
        assert!(a.accept_transmit(12, att2).unwrap());
        let _ = b.on_timeout(300_000, 16);
        deliver(&mut a, 300_000, &drain_tx(&mut b, 300_000));
        a.write(client, b"xyz").unwrap();
        let mut pad_buf = [0xEEu8; 128];
        let FreshPoll::Reserved { attempt: pad_att, .. } = a.offer_fresh_transmit(300_000, client, &mut pad_buf, 14, false, |f| {
            let h = f.header_len();
            f.with_tx_packet(96, |tx| {
                assert_eq!((tx.header.len(), tx.payload.len(), &tx.header[14 + h..14 + h + 3]), (96, 0, &b"xyz"[..]));
                assert!(tx.header[14 + h + 3..96].iter().all(|&b| b == 0));
            }).unwrap();
            None
        }).unwrap() else { panic!("expected Reserved"); };
        check_parts(&mut a, 300_000, pad_att, b"xyz");
    }
}

#[cfg(test)]
mod tuple_hint_tests {
    use super::*;
    use crate::test_support::addr4;
    use core::net::Ipv4Addr;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn flow(remote: u8, port: u16) -> ScopedTuple {
        ScopedTuple::unscoped(Tuple {
            local: addr4(2, 80),
            remote: addr4(remote, port),
        })
    }

    fn predicted(table: &TupleTable, tuple: ScopedTuple) -> Option<usize> {
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (tuple.tuple.local, tuple.tuple.remote)
        else {
            unreachable!()
        };
        let ports = Ipv4Flow::wire_ports(local.port(), remote.port());
        let by_ports = table.predicted_ipv4(*local.ip(), *remote.ip(), ports);
        assert_eq!(by_ports, table.predicted(tuple, &[]));
        by_ports
    }

    #[test]
    fn tuple_table_lookup_large_slots_4way_collisions_and_recycling() {
        let mut t = TupleTable::new(256, 0x1234).unwrap();
        let a = flow(1, 40_000);
        t.insert(7, a, 3).unwrap();
        assert_eq!((predicted(&t, a), t.find(7, a, &[])), (Some(3), Some(3)));
        assert_eq!((predicted(&t, flow(9, 40_000)), predicted(&t, flow(1, 40_001))), (None, None));

        let mut big = TupleTable::new(256, 0x9e37_79b9).unwrap();
        let b = flow(2, 40_000);
        big.insert(1, a, 100_007).unwrap();
        big.insert(2, b, 5).unwrap();
        assert_eq!((predicted(&big, a), big.find(1, a, &[])), (Some(100_007), Some(100_007)));
        let ports = Ipv4Flow::wire_ports(80, 40_000);
        assert_eq!(big.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe), Some(5));
        assert!(big.replace(2, b, 5, 9));
        assert_eq!(big.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe), Some(9));
        big.remove(2, b, 9);
        assert_eq!(big.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe), None);

        let mut col = TupleTable::new(256, 0x5555).unwrap();
        for (slot, port) in [40_000u16, 40_032, 40_064].into_iter().enumerate() {
            col.insert(slot * 5 + 1, flow(1, port), slot).unwrap();
        }
        for (slot, port) in [40_000u16, 40_032, 40_064].into_iter().enumerate() {
            assert_eq!(predicted(&col, flow(1, port)), Some(slot));
        }

        let mut rec = TupleTable::new(16, 0x7777).unwrap();
        let (old, new) = (flow(1, 40_000), flow(7, 40_000));
        rec.insert(4, old, 2).unwrap();
        rec.remove(4, old, 2);
        rec.insert(4, new, 2).unwrap();
        assert_eq!((predicted(&rec, new), predicted(&rec, old), rec.find(4, old, &[])), (Some(2), None, None));
    }
}

#[cfg(test)]
mod receive_forward_tests {
    use super::*;
    use crate::connection::RECEIVE_FORWARD;
    use crate::test_support::{addr4, exchange_endpoints as exchange, make_endpoint};

    fn config(max_buffer_bytes: usize) -> EndpointConfig {
        EndpointConfig {
            max_connections: 16,
            max_buffer_bytes,
            connection: ConnectionConfig {
                send_capacity: 65536,
                receive_capacity: 65536,
                nagle: false,
                delayed_ack_us: 0,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        }
    }

    fn endpoints(max_buffer_bytes: usize) -> (Endpoint, Endpoint, ListenerId) {
        let a = make_endpoint(config(256 << 20), 1, 0);
        let mut b = make_endpoint(
            EndpointConfig { buffer_pressure_bytes: Some(max_buffer_bytes), ..config(max_buffer_bytes) },
            2,
            0,
        );
        let listener = b.listen(addr4(2, 8080), 16).unwrap();
        (a, b, listener)
    }

    fn connect(a: &mut Endpoint, b: &mut Endpoint, l: ListenerId, port: u16) -> (ConnectionId, ConnectionId) {
        let client = a.connect(0, addr4(1, port), addr4(2, 8080)).unwrap();
        exchange(a, b, 0);
        (client, b.accept(l).unwrap())
    }

    fn forward(e: &Endpoint, id: ConnectionId) -> usize {
        e.slot(id).unwrap().connection.receive_forward()
    }
    fn storage(e: &Endpoint, id: ConnectionId) -> usize {
        e.slot(id).unwrap().connection.receive_queue().storage()
    }
    fn balanced(e: &Endpoint) {
        let charged: usize = e.slots.iter().flatten().map(|s| s.connection.buffer_charge()).sum();
        assert!(e.slots.iter().flatten().all(|s| s.connection.receive_forward() <= RECEIVE_FORWARD));
        assert_eq!(e.buffer_bytes(), charged + e.tx_pool_bytes());
        e.assert_charge_balanced(0, false);
    }
    fn read_all(e: &mut Endpoint, id: ConnectionId) -> usize {
        let (mut total, mut out) = (0, [0; 4096]);
        while let Ok(n @ 1..) = e.read(id, &mut out) {
            total += n;
        }
        total
    }
    fn request(a: &mut Endpoint, b: &mut Endpoint, ids: (ConnectionId, ConnectionId), len: usize) -> isize {
        let before = b.buffer_bytes();
        assert_eq!(a.write(ids.0, &alloc::vec![1; len]), Ok(len));
        exchange(a, b, 0);
        balanced(b);
        assert_eq!(read_all(b, ids.1), len);
        exchange(a, b, 0);
        balanced(b);
        b.buffer_bytes() as isize - before as isize
    }

    #[test]
    fn requests_move_the_budget_only_past_the_forward_allocation() {
        let (mut a, mut b, l) = endpoints(256 << 20);
        let ids = connect(&mut a, &mut b, l, 40000);
        let open = b.buffer_bytes();
        assert!(request(&mut a, &mut b, ids, 100) > 0);
        assert!(forward(&b, ids.1) != 0 && b.buffer_bytes() == open + forward(&b, ids.1));
        for _ in 0..8 {
            assert_eq!(request(&mut a, &mut b, ids, 100), 0);
        }
        let (held, kept, before) = (storage(&b, ids.1), forward(&b, ids.1), b.buffer_bytes());
        assert_eq!(a.write(ids.0, &[2; 30000]), Ok(30000));
        exchange(&mut a, &mut b, 0);
        balanced(&b);
        let grown = storage(&b, ids.1) - held;
        assert!(grown > kept + RECEIVE_FORWARD && forward(&b, ids.1) == 0);
        assert_eq!(b.buffer_bytes(), before + grown - kept);
        assert_eq!(read_all(&mut b, ids.1), 30000);
        exchange(&mut a, &mut b, 0);
        balanced(&b);
        assert_eq!((forward(&b, ids.1), b.buffer_bytes()), (RECEIVE_FORWARD, open + storage(&b, ids.1) + RECEIVE_FORWARD));
    }

    /// Data that came before a reset can still be read, and what it held goes back with that, not at the release.
    #[test]
    fn a_closed_connection_gives_back_what_is_read() {
        let (mut a, mut b, l) = endpoints(256 << 20);
        let (client, server) = connect(&mut a, &mut b, l, 40000);
        assert_eq!(a.write(client, &[7; 30_000]), Ok(30_000));
        exchange(&mut a, &mut b, 0);
        a.abort(client).unwrap();
        exchange(&mut a, &mut b, 0);
        assert_eq!(b.state(server), Ok(State::Closed));
        let held = b.buffer_bytes();
        assert_eq!(b.read_terminal(server, &mut [0; 30_000]), Ok(30_000));
        assert!(b.buffer_bytes() + 30_000 <= held, "{held} before, {} after", b.buffer_bytes());
    }

    #[test]
    fn forward_allocation_cap_admission_settlement_and_reclaim() {
        // 1) Forward allocation acts as room while cap holds.
        let cap = (16 << 10) + EndpointConfig::network_reserve() + 2 * config(0).connection_reserve(0);
        let (mut a, mut b, l) = endpoints(cap);
        let (x, y) = (connect(&mut a, &mut b, l, 40000), connect(&mut a, &mut b, l, 40001));
        request(&mut a, &mut b, x, 100);
        let kept = forward(&b, x.1);
        let drops = b.memory_counters().rcv_queue_drops;
        while b.memory_counters().rcv_queue_drops == drops {
            assert_eq!(a.write(y.0, &[5; 100]), Ok(100));
            exchange(&mut a, &mut b, 0);
            balanced(&b);
            assert!(b.buffer_bytes() <= cap);
        }
        let (room, prunes) = (b.buffer_room(), b.memory_counters().prune_called);
        assert_eq!(request(&mut a, &mut b, x, 100), 0);
        assert_eq!((b.buffer_room(), b.memory_counters().prune_called, forward(&b, x.1)), (room, prunes, kept));

        // 2) Largest representable room boundary.
        let entry = crate::rx_queue::RX_ENTRY_TRUESIZE;
        for max in [u32::MAX as usize, usize::MAX] {
            assert!(Connection::receive_frame_fits(max, max - entry));
            assert!(!Connection::receive_frame_fits(max, max - entry + 1));
            assert!(!Connection::receive_frame_fits(max, max));
        }

        // 3) Unsettled growth spends forward only on settlement.
        let (mut a, mut b, l) = endpoints(1 << 16);
        let ids = connect(&mut a, &mut b, l, 40000);
        request(&mut a, &mut b, ids, 100);
        let (kept, before) = (forward(&b, ids.1), storage(&b, ids.1));
        assert_eq!(a.write(ids.0, &[1; 1000]), Ok(1000));
        let mut bytes = [0; 2048];
        let pkt = a.poll_transmit(0, &mut bytes, 16).unwrap().packet.unwrap();
        let seg = wire::parse(pkt.ip, &bytes[..pkt.len]).unwrap();
        let c = &mut b.slots[ids.1.slot].as_mut().unwrap().connection;
        c.input_backed_no_metadata_in(&mut b.tx_pool, 0, 0, &seg, None).unwrap();
        let growth = c.receive_queue().storage() - before;
        assert!(growth > kept && c.receive_forward() == kept);
        let (old, new) = c.settle_receive_charge().unwrap();
        assert_eq!((new - old, c.receive_forward()), (growth - kept, 0));
        b.charge(new - old);
        balanced(&b);

        // 4) Prepaid frames & queue overhead under shared memory.
        let cap = 1 << 16;
        let (mut a, mut b, l) = endpoints(cap);
        let ids = connect(&mut a, &mut b, l, 40000);
        request(&mut a, &mut b, ids, 1000);
        assert!((1000..1000 + entry).contains(&forward(&b, ids.1)));
        let group = crate::SharedBufferMemory::new(
            2,
            crate::BufferMemory { low: cap / 2, pressure: cap - 1, high: cap },
            1,
        )
        .unwrap();
        let mut other = make_endpoint(config(cap), 3, 0);
        b.share_buffer_memory(&group, 0).unwrap();
        other.share_buffer_memory(&group, 1).unwrap();
        other.set_embedding_charge(cap - group.buffer_bytes());
        let prunes = b.memory_counters().prune_called;
        assert_eq!(request(&mut a, &mut b, ids, 100), 0);
        assert_eq!(b.memory_counters().prune_called, prunes);
        other.set_embedding_charge(0);
        assert!(other.take_memory_returned());
        assert_eq!(request(&mut a, &mut b, ids, 1000), 0);
        assert_eq!(b.memory_counters().prune_called, prunes);
        b.take_memory_returned();
        other.set_embedding_charge(cap - group.buffer_bytes());
        assert_eq!(request(&mut a, &mut b, ids, 1000), 0);
        assert_eq!(b.memory_counters().prune_called, prunes + 1);

        // 5) Abort, peer RST, and reclaim return forward allocations.
        let (mut a, mut b, l) = endpoints(256 << 20);
        let pairs: Vec<_> = (0..8).map(|i| connect(&mut a, &mut b, l, 40000 + i)).collect();
        for &ids in &pairs {
            request(&mut a, &mut b, ids, 100 + 300 * (ids.1.slot % 4));
        }
        let (before, held) = (b.buffer_bytes(), forward(&b, pairs[0].1));
        b.abort(pairs[0].1).unwrap();
        assert!(forward(&b, pairs[0].1) == 0 && b.buffer_bytes() <= before - held);
        a.abort(pairs[1].0).unwrap();
        exchange(&mut a, &mut b, 0);
        assert_eq!((b.state(pairs[1].1), forward(&b, pairs[1].1)), (Ok(State::Closed), 0));
        for &(_, s) in &pairs {
            let _ = b.abort(s);
            b.release(s).unwrap();
        }
        exchange(&mut a, &mut b, 0);
        b.on_timeout(1 << 40, 64).unwrap();
        exchange(&mut a, &mut b, 1 << 40);
        assert_eq!(b.buffer_bytes(), 0);
    }
}

#[cfg(test)]
mod route2_bulk_tests {
    use super::*;
    use crate::test_support::{
        addr4, encode_seg, exchange_endpoints as exchange_all, gso_limits, ip_meta, make_endpoint,
        receipt_for, seg_hdr, v4,
    };
    use alloc::{vec, vec::Vec};
    use core::net::Ipv4Addr;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn bulk_config(timestamps: bool, pacing: Option<crate::PacingConfig>) -> EndpointConfig {
        EndpointConfig {
            max_connections: 16, max_listeners: 4,
            connection: ConnectionConfig {
                mss: 1460, send_capacity: 256 * 1024, receive_capacity: 256 * 1024,
                timestamps, sack: true, rack: true, tlp: true, nagle: false, prr_pacing: false,
                pacing, delayed_ack_us: 40_000, initial_window: crate::InitialWindow::Iw10, ..Default::default()
            },
            ..Default::default()
        }
    }
    fn establish_pair(c_cfg: EndpointConfig, s_cfg: EndpointConfig, now: Instant) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
        let (mut a, mut b) = (make_endpoint(c_cfg, 1, now), make_endpoint(s_cfg, 2, now));
        let gso = crate::GsoLimits { max_bytes: 65_535, max_segments: 32 };
        a.enable_output_reservations_with_gso(4, gso).unwrap();
        b.enable_output_reservations_with_gso(4, gso).unwrap();
        let l = b.listen(addr4(2, 9000), 8).unwrap();
        let cid = a.connect(now, addr4(1, 41000), addr4(2, 9000)).unwrap();
        exchange_all(&mut a, &mut b, now);
        let sid = b.accept(l).unwrap();
        (a, b, cid, sid)
    }
    fn split_gso(ip: IpMetadata, header: wire::Header, options: &[u8], payload: &[u8], seg_size: usize) -> Vec<Vec<u8>> {
        let segs = payload.len().div_ceil(seg_size);
        (0..segs).map(|i| {
            let (s, e) = (i * seg_size, ((i + 1) * seg_size).min(payload.len()));
            let mut h = header;
            h.sequence = h.sequence.wrapping_add(s as u32);
            if i + 1 != segs { h.flags &= !(wire::PSH | wire::FIN); }
            if i != 0 { h.flags &= !wire::CWR; }
            let mut pkt = vec![0u8; 60 + (e - s)];
            let n = wire::encode(ip, h, options, &payload[s..e], &mut pkt).unwrap();
            pkt.truncate(n);
            pkt
        }).collect()
    }
    fn make_batch<'a>(pkts: &'a [Vec<u8>], ip: IpMetadata, hash: u32) -> Vec<BatchSegment<'a>> {
        pkts.iter().map(|p| BatchSegment {
            ip, traffic_class: 0, tcp: p,
            metadata: crate::RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() },
            backing: None, rss_hash: hash,
        }).collect()
    }

    #[test]
    fn offer_fresh_transmit_group_and_pacing_and_multi_segment_gate() {
        let (limits, now, mut buf) = (gso_limits(), 1_000_000, [0u8; 128]);
        for timestamps in [false, true] {
            let (mut a, mut b, cid, sid) = establish_pair(bulk_config(timestamps, None), bulk_config(timestamps, None), now);
            let mss = a.transport_info(cid).unwrap().mss as usize;
            let data: Vec<u8> = (0..mss * 6 + 321).map(|i| (i & 0xff) as u8).collect();
            assert_eq!(a.write(cid, &data), Ok(data.len()));
            let (_, snd0, _, _, flt0, _) = a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
            assert!(matches!(a.offer_fresh_transmit_group(now + 10, cid, limits, &mut buf, 34, true, |_| None), Ok(FreshGroupPoll::Unavailable)));
            let (_, snd1, _, _, flt1, _) = a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 10);
            assert_eq!((snd1, flt1), (snd0, flt0));
            let (mut cap_p, mut cap_h, mut cap_o, mut cap_ip, mut cap_seg) = (Vec::new(), None, Vec::new(), None, 0);
            let polled = a.offer_fresh_transmit_group(now + 10, cid, limits, &mut buf, 34, true, |g| {
                let hlen = if timestamps { 32 } else { 20 };
                assert_eq!((g.owner(), g.header_len(), g.segment_count(), g.payload_len(), g.segment_payload_len()), (cid, hlen, 7, data.len(), mss));
                assert_eq!(&g.header_bytes()[16..18], &[0, 0]);
                { let (ip_hdr, hr) = g.plain_encapsulation().unwrap(); assert_eq!(ip_hdr.tcp_len(), hlen + data.len()); hr.fill(0xA5); }
                assert!(g.header_frame()[..34].iter().all(|&x| x == 0xA5));
                let v = g.view();
                (cap_h, cap_o, cap_ip, cap_seg) = (Some(v.header), v.options.to_vec(), Some(v.packet.ip), v.segment_payload_len);
                g.with_tx_parts(|ps| for p in ps { cap_p.extend_from_slice(p.bytes()); });
                Some(receipt_for(20, hlen + mss, true))
            }).unwrap();
            assert!(matches!(polled, FreshGroupPoll::Submitted { more_work: true, owner_drained: true, segments: 7, payload_bytes } if payload_bytes == data.len()) && cap_p == data);
            for pkt in &split_gso(cap_ip.unwrap(), cap_h.unwrap(), &cap_o, &cap_p, cap_seg) { b.input(now + 20, cap_ip.unwrap(), pkt).unwrap(); }
            let mut got = vec![0u8; data.len()];
            assert_eq!((b.read(sid, &mut got), got), (Ok(data.len()), data));
            exchange_all(&mut a, &mut b, now + 30);
            assert_eq!(a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 30).4, 0);
        }

        let pacing = crate::PacingConfig { rate_gain_percent: 120, max_burst_segments: 4, max_bytes_per_second: Some(1_000_000_000), initial_window_burst: false };
        let (mut a, mut b, cid, sid) = establish_pair(bulk_config(true, Some(pacing)), bulk_config(true, None), now);
        assert_eq!(a.write(cid, &[7u8; 64]), Ok(64));
        exchange_all(&mut a, &mut b, now + 500);
        assert_eq!(b.read(sid, &mut [0u8; 64]), Ok(64));
        exchange_all(&mut a, &mut b, now + 1_000);
        let mss = a.transport_info(cid).unwrap().mss as usize;
        assert_eq!(a.write(cid, &vec![0x3Cu8; mss * 10]), Ok(mss * 10));
        let t_send = now + 200_000;
        assert!(matches!(
            a.offer_fresh_transmit_group(t_send, cid, limits, &mut buf, 34, false, |g| Some(receipt_for(20, g.header_len() + g.segment_payload_len(), true))),
            Ok(FreshGroupPoll::Submitted { segments: 4, .. })
        ));
        let resume = a.next_deadline().unwrap();
        assert!(resume > t_send);
        a.on_timeout(resume, 16).unwrap();
        let att = a.poll_reserved_transmit_for(resume, cid, &mut [0u8; 2048], 16).unwrap().1.unwrap();
        let grp = a.prepare_transmit_group(att, limits).unwrap().unwrap();
        assert!((2..=4).contains(&a.transmit_group(grp).unwrap().segment_count) && a.accept_transmit_group(resume, grp).unwrap());

        let (mut a, mut b, cid, sid) = establish_pair(bulk_config(true, None), bulk_config(true, None), now);
        let mss = a.transport_info(cid).unwrap().mss as usize;
        assert!(!a.slots[cid.slot].as_ref().unwrap().connection.has_multi_segment_fresh());
        let mut sink = vec![0u8; mss * 2];
        for (k, len) in [64usize, mss].into_iter().enumerate() {
            a.write(cid, &vec![0x42; len]).unwrap();
            assert!(!a.slots[cid.slot].as_ref().unwrap().connection.has_multi_segment_fresh());
            assert!(matches!(a.offer_fresh_transmit_group(now + 10 + (k as u64) * 30, cid, limits, &mut buf, 34, false, |_| panic!("must bail")), Ok(FreshGroupPoll::Unavailable)));
            exchange_all(&mut a, &mut b, now + 20 + (k as u64) * 30);
            assert_eq!(b.read(sid, &mut sink), Ok(len));
            exchange_all(&mut a, &mut b, now + 30 + (k as u64) * 30);
        }
        a.write(cid, &vec![0x45; mss * 2]).unwrap();
        assert!(a.slots[cid.slot].as_ref().unwrap().connection.has_multi_segment_fresh());
        assert!(matches!(
            a.offer_fresh_transmit_group(now + 70, cid, limits, &mut buf, 34, false, |g| {
                assert_eq!((g.segment_count(), g.payload_len()), (2, mss * 2));
                Some(receipt_for(20, g.header_len() + g.segment_payload_len(), true))
            }),
            Ok(FreshGroupPoll::Submitted { segments: 2, .. })
        ));
    }

    /// The report of a gap that has closed goes with the next group, and what it takes to keep it goes off the charge.
    #[test]
    fn a_group_that_settles_a_report_gives_its_charge_back() {
        let (limits, now, mut buf) = (gso_limits(), 1_000_000, [0u8; 128]);
        let (mut a, mut b, cid, sid) = establish_pair(bulk_config(false, None), bulk_config(false, None), now);
        let mss = a.transport_info(cid).unwrap().mss as usize;
        assert_eq!(a.write(cid, &vec![7; mss * 4]), Ok(mss * 4));
        b.set_nagle(sid, false).unwrap();
        let sent: Vec<_> = [&b"first "[..], b"second"].iter().map(|part| {
            b.write(sid, part).unwrap();
            crate::test_support::drain_endpoint(&mut b, now + 10)
        }).collect();
        for packets in sent.iter().rev() {
            for (tx, bytes) in packets { a.input(now + 20, tx.ip, bytes).unwrap(); }
        }
        assert!(a.slots[cid.slot].as_ref().unwrap().connection.receive_rooted());
        a.assert_charge_balanced(0, false);
        assert!(matches!(
            a.offer_fresh_transmit_group(now + 20, cid, limits, &mut buf, 34, false, |g| Some(receipt_for(20, g.header_len() + g.segment_payload_len(), true))),
            Ok(FreshGroupPoll::Submitted { segments: 4, .. })
        ));
        a.assert_charge_balanced(0, false);
        assert_eq!(a.read(cid, &mut [0; 12]), Ok(12));
    }

    #[test]
    fn lro_zero_copy_sw_gro_pure_ack_compression_and_fast_path_guards() {
        let (now, ip) = (1_000_000, ip_meta(v4(1), v4(2)));
        let (a, mut b, cid, sid) = establish_pair(bulk_config(true, None), bulk_config(true, None), now);
        let mss = a.transport_info(cid).unwrap().mss as usize;
        let lro_payload: Vec<u8> = (0..mss * 4).map(|i| ((i * 7) & 0xff) as u8).collect();
        let (_, seq, ack, ts_ecr, _, ts_val) = a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 100);
        let raw = encode_seg(ip, seg_hdr(41000, 9000, seq, ack, wire::ACK | wire::PSH, 65_535), wire::Options { timestamps: Some((ts_val, ts_ecr)), ..Default::default() }, &lro_payload);
        let mut backing = Some(RxFrame::from_vec(raw));
        let (ptr, len) = (backing.as_ref().unwrap().as_ptr(), backing.as_ref().unwrap().len());
        let tcp_slice = unsafe { core::slice::from_raw_parts(ptr, len) };
        let meta = crate::RxPacketMetadata { tcp_checksum_verified: true, tcp_segment_size: core::num::NonZeroU16::new(mss as u16), ..Default::default() };
        assert_eq!(b.input_ipv4_tcp_with_hash(now + 100, CLIENT_IP, SERVER_IP, 0, 0xdead_beef, tcp_slice, Some(&mut backing), meta), Ok(InputDisposition::Processed));
        assert!(backing.is_none());
        let mut out_frames: [Option<RxFrame>; 4] = [None, None, None, None];
        assert!(matches!(b.read_frames_with_state(sid, &mut out_frames, None).unwrap(),
            StreamReadFrames::Read { state: State::Established, available, reason: None, result: Ok((1, n, true)) } if available == lro_payload.len() && n == lro_payload.len()));
        assert_eq!(&*out_frames[0].take().unwrap(), lro_payload.as_slice());
        assert!(matches!(b.read_frames_with_state(sid, &mut out_frames, None).unwrap(), StreamReadFrames::Empty));

        let mut srv_cfg = bulk_config(true, None);
        srv_cfg.connection.adaptive_ack = true;
        let (a, mut b, cid, sid) = establish_pair(bulk_config(true, None), srv_cfg, now);
        let (_, base_seq, ack, ts_ecr, _, ts0) = a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 100);
        let build_segs = |start: u32, count: usize, psh_at: Option<usize>| -> Vec<Vec<u8>> {
            (0..count).map(|k| {
                let flags = if psh_at == Some(k) { wire::ACK | wire::PSH } else { wire::ACK };
                encode_seg(ip, seg_hdr(41000, 9000, start.wrapping_add((k * mss) as u32), ack, flags, 65_535), wire::Options { timestamps: Some((ts0, ts_ecr)), ..Default::default() }, &vec![(k as u8).wrapping_add(1); mss])
            }).collect()
        };
        b.slots[sid.slot].as_mut().unwrap().connection.batch_test_set_ack_quick(4);
        let p_q = build_segs(base_seq, 4, None);
        let s_q = b.input_batch(now + 100, &mut make_batch(&p_q, ip, 0x1234_5678)).unwrap();
        assert_eq!((s_q.processed, s_q.dropped, s_q.gro_coalesced), (4, 0, 2));
        b.slots[sid.slot].as_mut().unwrap().connection.batch_test_set_ack_quick(0);
        let p_b = build_segs(base_seq.wrapping_add((4 * mss) as u32), 6, Some(2));
        let s_b = b.input_batch(now + 200, &mut make_batch(&p_b, ip, 0x1234_5678)).unwrap();
        assert_eq!((s_b.processed, s_b.dropped, s_b.gro_coalesced), (6, 0, 4));
        assert_eq!(b.read(sid, &mut vec![0u8; mss * 10]), Ok(mss * 10));
        let mut frames: Vec<_> = build_segs(base_seq.wrapping_add((10 * mss) as u32), 3, Some(2)).into_iter().map(|r| Some(RxFrame::from_vec(r))).collect();
        let ptrs: Vec<_> = frames.iter().map(|o| (o.as_ref().unwrap().as_ptr(), o.as_ref().unwrap().len())).collect();
        let mut batch_backed: Vec<_> = frames.iter_mut().zip(ptrs.iter()).map(|(o, &(p, l))| BatchSegment {
            ip, traffic_class: 0, tcp: unsafe { core::slice::from_raw_parts(p, l) },
            metadata: crate::RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() },
            backing: o.take(), rss_hash: 0x1234_5678,
        }).collect();
        let s_bk = b.input_batch(now + 300, &mut batch_backed).unwrap();
        assert!((s_bk.processed, s_bk.gro_coalesced) == (3, 2) && batch_backed.iter().all(|s| s.backing.is_none()));
        let mut popped: [Option<RxFrame>; 4] = [None, None, None, None];
        assert!(matches!(b.read_frames_with_state(sid, &mut popped, None).unwrap(), StreamReadFrames::Read { result: Ok((3, n, true)), .. } if n == 3 * mss));

        let mut cli_cfg = bulk_config(true, None);
        cli_cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        let (mut a, b, cid, sid) = establish_pair(cli_cfg, bulk_config(true, None), now);
        assert_eq!(a.write(cid, &vec![0x55u8; mss * 8]), Ok(mss * 8));
        for _ in 0..8 { assert!(a.poll_transmit(now + 10, &mut [0u8; 2048], 16).unwrap().packet.is_some()); }
        let (una0, _, rcv0, _, _, ts_ecr) = a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 10);
        let (_, _, _, _, _, ts_val) = b.slots[sid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 50);
        let ip_ba = ip_meta(v4(2), v4(1));
        let mk_ack = |n: usize, wnd: u16, ts: u32| encode_seg(ip_ba, seg_hdr(9000, 41000, rcv0, una0.wrapping_add((n * mss) as u32), wire::ACK, wnd), wire::Options { timestamps: Some((ts, ts_ecr)), ..Default::default() }, &[]);
        assert!(a.slots[cid.slot].as_ref().unwrap().connection.batch_test_hystart_active());
        let ss = [mk_ack(1, 4096, ts_val), mk_ack(2, 4096, ts_val)];
        let sum_ss = a.input_batch(now + 100, &mut make_batch(&ss, ip_ba, 0xabcd)).unwrap();
        assert_eq!((sum_ss.processed, sum_ss.acks_compressed), (2, 0));
        a.slots[cid.slot].as_mut().unwrap().connection.batch_test_enter_ca();
        let ca = [mk_ack(3, 4096, ts_val + 1), mk_ack(4, 4096, ts_val + 1), mk_ack(5, 4096, ts_val + 1), mk_ack(6, 4096, ts_val + 1), mk_ack(7, 8192, ts_val + 2), mk_ack(8, 8192, ts_val + 2)];
        let sum_ca = a.input_batch(now + 200, &mut make_batch(&ca, ip_ba, 0xabcd)).unwrap();
        assert_eq!((sum_ca.processed, sum_ca.acks_compressed, a.slots[cid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 200).4), (6, 4, 0));

        // Fast-path egress counter and OOB/stale handle guards while output reservations are active.
        let (mut a, mut b, cid, sid) = establish_pair(bulk_config(true, None), bulk_config(true, None), now);
        assert_eq!((a.fast_path_egress_armed, b.fast_path_egress_armed, a.write(cid, b"hello")), (0, 0, Ok(5)));
        exchange_all(&mut a, &mut b, now + 10);
        assert_eq!((b.read(sid, &mut [0u8; 16]), a.fast_path_egress_armed, b.fast_path_egress_armed), (Ok(5), 0, 0));
        b.fast_path_set_egress(sid, 0, 1460);
        b.fast_path_set_egress(sid, 0, 1460);
        assert_eq!(b.fast_path_egress_armed, 1);
        b.fast_path_set_egress(sid, crate::FAST_PATH_NONE_U16, 0);
        assert_eq!(b.fast_path_egress_armed, 0);
        b.fast_path_set_egress(sid, 1, 1460);
        b.fast_path_invalidate_all();
        assert_eq!(b.fast_path_egress_armed, 0);
        assert_eq!(a.write(cid, b"reserved-flight"), Ok(15));
        assert!(a.poll_reserved_any(now + 20, &mut [0u8; 2048], 1, false, None).unwrap().attempt.is_some());
        for bad in [ConnectionId { slot: a.slots.len() + 16, generation: 1 }, ConnectionId { slot: cid.slot, generation: cid.generation.wrapping_add(1) }] {
            assert_eq!((a.write_urgent(bad, b"u"), a.write_shared(bad, crate::Payload::from_vec(Vec::new()), false, false, None)),
                (Err(EndpointError::InvalidHandle), Err(EndpointError::InvalidHandle)));
        }
    }

    #[test]
    fn listener_hop_limit_and_received_traffic_class() {
        let now = 1_000_000;
        let (mut a, mut b) = (
            Endpoint::new(bulk_config(false, None), [1; 32], now, |_| true).unwrap(),
            Endpoint::new(bulk_config(false, None), [2; 32], now, |_| true).unwrap(),
        );
        let l = b.listen(SocketAddr::new(v4(2), 9000), 4).unwrap();
        assert_eq!(b.set_listener_hop_limit(l, 0), Err(EndpointError::Connection(Error::InvalidArgument)));
        let bad_l = ListenerId { slot: l.slot, generation: l.generation.wrapping_add(1) };
        assert_eq!(b.set_listener_hop_limit(bad_l, 0), Err(EndpointError::InvalidHandle));
        assert_eq!(b.set_listener_hop_limit(bad_l, 42), Err(EndpointError::InvalidHandle));
        b.set_listener_hop_limit(l, 42).unwrap();

        let cid = a.connect(now, SocketAddr::new(v4(1), 41000), SocketAddr::new(v4(2), 9000)).unwrap();
        assert_eq!((a.hop_limit(cid), a.received_traffic_class(cid), a.received_dscp(cid)), (Ok(64), Ok(None), Ok(None)));
        a.set_hop_limit(cid, 37).unwrap();
        assert_eq!(a.hop_limit(cid), Ok(37));

        let mut buf = [0u8; 2048];
        let syn = a.poll_transmit(now, &mut buf, 16).unwrap().packet.unwrap();
        assert_eq!(syn.hop_limit, 37);
        b.input_with_traffic_class(now, syn.ip, (0x2a << 2) | 0x02, &buf[..syn.len]).unwrap();

        let synack = b.poll_transmit(now, &mut buf, 16).unwrap().packet.unwrap();
        assert_eq!(synack.hop_limit, 42);
        a.input_with_traffic_class(now, synack.ip, (0x14 << 2) | 0x03, &buf[..synack.len]).unwrap();
        assert_eq!(a.received_traffic_class(cid), Ok(Some((0x14 << 2) | 0x03)));
        assert_eq!(a.received_dscp(cid), Ok(Some(0x14)));

        let ack = a.poll_transmit(now, &mut buf, 16).unwrap().packet.unwrap();
        b.input_with_traffic_class(now, ack.ip, (0x0b << 2) | 0x01, &buf[..ack.len]).unwrap();
        let sid = b.accept(l).unwrap();
        assert_eq!(b.hop_limit(sid), Ok(42));
        assert_eq!(b.received_traffic_class(sid), Ok(Some((0x0b << 2) | 0x01)));
        assert_eq!(b.received_dscp(sid), Ok(Some(0x0b)));

        // Out-of-window / bad-sequence rejected segment MUST NOT overwrite received_traffic_class!
        let (_, _, rcv_nxt, _, _, _) = b.slots[sid.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
        let (una_b, _, _, _, _, _) = b.slots[sid.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
        let bad_seq_seg = encode_seg(
            ip_meta(v4(1), v4(2)),
            seg_hdr(41000, 9000, rcv_nxt.wrapping_add(1_000_000), una_b, wire::ACK, 65_535),
            wire::Options::default(),
            b"bad-oob",
        );
        b.input_with_traffic_class(now + 100, ip_meta(v4(1), v4(2)), (0x3f << 2) | 0x03, &bad_seq_seg)
            .unwrap();
        assert_eq!(
            b.received_traffic_class(sid),
            Ok(Some((0x0b << 2) | 0x01)),
            "rejected out-of-window segment must not overwrite received_traffic_class"
        );
        // Valid in-window segment DOES update received_traffic_class.
        let good_seg = encode_seg(
            ip_meta(v4(1), v4(2)),
            seg_hdr(41000, 9000, rcv_nxt, una_b, wire::ACK, 65_535),
            wire::Options::default(),
            b"good-in-window",
        );
        b.input_with_traffic_class(now + 200, ip_meta(v4(1), v4(2)), (0x1c << 2) | 0x02, &good_seg)
            .unwrap();
        assert_eq!(b.received_traffic_class(sid), Ok(Some((0x1c << 2) | 0x02)));

        // IPv6 allows hop_limit == 0 (RFC 3493 §5.1) while IPv4 rejects it.
        assert_eq!(a.set_hop_limit(cid, 0), Err(EndpointError::Connection(Error::InvalidArgument)));
        let v6_a = IpAddr::V6("2001:db8::1".parse().unwrap());
        let v6_b = IpAddr::V6("2001:db8::2".parse().unwrap());
        let l6 = b.listen(SocketAddr::new(v6_b, 9001), 4).unwrap();
        b.set_listener_hop_limit(l6, 0).unwrap();
        let cid6 = a.connect(now, SocketAddr::new(v6_a, 41001), SocketAddr::new(v6_b, 9001)).unwrap();
        a.set_hop_limit(cid6, 0).unwrap();
        assert_eq!(a.hop_limit(cid6), Ok(0));
    }

    #[test]
    fn batch_gro_rejects_ghost_ack_and_preserves_received_traffic_class() {
        let (now, ip) = (1_000_000, ip_meta(v4(1), v4(2)));
        let (a, mut b, cid, sid) = establish_pair(bulk_config(false, None), bulk_config(false, None), now);
        let mss = a.transport_info(cid).unwrap().mss as usize;
        // Right after handshake: b.acknowledged() == 0, snd_una == ISS + 1, max_snd_wnd >= 65535.
        // A Ghost ACK with ack = snd_una - 10 (< ISS + 1, but >= snd_una - max_snd_wnd)
        // MUST NOT be coalesced or accepted by batch GRO!
        let (snd_una_b, _, rcv_nxt_b, _, _, _) = b.slots[sid.slot].as_ref().unwrap().connection.batch_test_snapshot(now + 100);
        let ghost_ack = snd_una_b.wrapping_sub(10);
        // Seed a known accepted traffic class first.
        let init_seg = encode_seg(
            ip,
            seg_hdr(41000, 9000, rcv_nxt_b, snd_una_b, wire::ACK, 65_535),
            wire::Options::default(),
            b"seed",
        );
        b.input_with_traffic_class(now + 50, ip, 0x28, &init_seg).unwrap();
        assert_eq!(b.received_traffic_class(sid), Ok(Some(0x28)));
        assert_eq!(b.read(sid, &mut [0u8; 16]), Ok(4));
        let rcv_after = rcv_nxt_b.wrapping_add(4);

        let ghost_pkts: Vec<Vec<u8>> = (0..3)
            .map(|k| {
                encode_seg(
                    ip,
                    seg_hdr(41000, 9000, rcv_after.wrapping_add((k * mss) as u32), ghost_ack, wire::ACK, 65_535),
                    wire::Options::default(),
                    &vec![0xCCu8; mss],
                )
            })
            .collect();
        let mut batch: Vec<BatchSegment<'_>> = ghost_pkts
            .iter()
            .map(|p| BatchSegment {
                ip,
                traffic_class: 0xFC,
                tcp: p,
                metadata: crate::RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() },
                backing: None,
                rss_hash: 0x1234_5678,
            })
            .collect();
        let summary = b.input_batch(now + 100, &mut batch).unwrap();
        assert_eq!(summary.gro_coalesced, 0, "Ghost ACK must never coalesce in batch GRO");
        assert_eq!(b.readable_bytes(sid), Ok(0), "Ghost ACK payload must not be delivered");
        assert_eq!(
            b.received_traffic_class(sid),
            Ok(Some(0x28)),
            "rejected Ghost ACK batch must not overwrite received_traffic_class"
        );

        // Valid batch GRO run with real ACK >= ISS+1 DOES coalesce and updates received_traffic_class.
        let valid_pkts: Vec<Vec<u8>> = (0..3)
            .map(|k| {
                encode_seg(
                    ip,
                    seg_hdr(41000, 9000, rcv_after.wrapping_add((k * mss) as u32), snd_una_b, wire::ACK, 65_535),
                    wire::Options::default(),
                    &vec![0x55u8; mss],
                )
            })
            .collect();
        let mut valid_batch: Vec<BatchSegment<'_>> = valid_pkts
            .iter()
            .map(|p| BatchSegment {
                ip,
                traffic_class: 0x48,
                tcp: p,
                metadata: crate::RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() },
                backing: None,
                rss_hash: 0x1234_5678,
            })
            .collect();
        let ok_sum = b.input_batch(now + 200, &mut valid_batch).unwrap();
        assert_eq!((ok_sum.processed, ok_sum.gro_coalesced), (3, 2));
        assert_eq!(b.readable_bytes(sid), Ok(3 * mss));
        assert_eq!(b.received_traffic_class(sid), Ok(Some(0x48)));
    }
}
