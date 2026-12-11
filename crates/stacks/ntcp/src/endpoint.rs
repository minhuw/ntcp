extern crate alloc;

#[path = "endpoint_timer_turn.rs"]
mod timer_turn;
use timer_turn::TimerTurn;

#[cfg(all(test, feature = "tfo-linux-cookie"))]
#[path = "mac_cost_tests.rs"]
pub(crate) mod mac_cost_tests;

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::{
    cell::{Cell, OnceCell},
    net::{IpAddr, SocketAddr},
    num::NonZeroU8,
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
use ntcp_buffer::{TxPacket, TxPart};

// A managed drain's provider of the complete IP header length of the path a
// stateless reply with these addresses (and zone) leaves on now.
pub(crate) type ReplyHeader<'a> =
    Option<&'a mut dyn FnMut(IpMetadata, Option<ntcp_path::LinkId>) -> Option<u16>>;

// Per-active-open parameters; endpoint allocation and protocol policy remain authoritative.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveOpenOptions {
    pub send_capacity: usize,
    pub receive_capacity: usize,
    // None removes the per-open application cap. Legacy wrappers inherit the
    // endpoint setting through From<&ConnectionConfig>.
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
        slots.get(self.slot)
            .and_then(Option::as_ref)
            .filter(|slot| slot.generation == self.generation)
            .ok_or(EndpointError::InvalidHandle)
    }

    fn retained_slot_mut(self, slots: &mut [Option<Slot>]) -> Result<&mut Slot, EndpointError> {
        slots.get_mut(self.slot)
            .and_then(Option::as_mut)
            .filter(|slot| slot.generation == self.generation)
            .ok_or(EndpointError::InvalidHandle)
    }

    /// The connection's slot, below the endpoint's `max_connections` and
    /// shared by the slot's successive generations: an index for tables an
    /// embedding keeps per connection.
    pub fn index(self) -> usize {
        self.slot
    }

    /// Distinguishes successive connections at the same index. A live
    /// connection's generation starts at one and never wraps.
    pub fn generation(self) -> u64 {
        self.generation
    }
}

/// A read-only view of one live stream. An adapter inspecting several
/// readiness conditions can validate the handle once for the whole poll.
#[derive(Clone, Copy)]
pub struct StreamState<'a> {
    connection: &'a Connection,
    pool: &'a TxPool,
}

impl StreamState<'_> {
    pub fn state(self) -> State {
        self.connection.state()
    }

    pub fn close_reason(self) -> Option<crate::CloseReason> {
        self.connection.close_reason()
    }

    /// Bytes available to a stream reader, including terminal draining.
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

    /// Whether a waiting writer meets the poll threshold and at least one
    /// byte fits under its current memory admission limit.
    pub fn writable_with_storage(self, lowat: Option<u32>, request: TxTimestampRequest) -> bool {
        // writable already checks byte admission. Only a writer waiting
        // for memory is limited to the storage it has allocated.
        self.writable(lowat, request)
            && (!self.connection.send_memory_throttled()
                || self.connection.allocated_send_room_in(self.pool) != 0)
    }

    pub fn queued_end(self) -> u64 {
        self.connection.queued_end()
    }

    pub fn send_progress(self) -> SendProgress {
        self.connection.send_progress()
    }
}

/// What `StreamIo::read_with_state` found and did.
pub enum StreamRead {
    /// SYN-SENT or SYN-RECEIVED: nothing was read.
    Connecting,
    /// Nothing to read, and a nonempty read at this clock would report
    /// WouldBlock (`read_available` None): nothing was read.
    Empty,
    /// The read ran, in `state`, with `available` bytes to read before it
    /// and the close reason `reason`; `result` is the read's.
    Read {
        state: State,
        available: usize,
        reason: Option<crate::CloseReason>,
        result: Result<(usize, bool), EndpointError>,
    },
}

/// What `Endpoint::read_frames_with_state` / `StreamIo::read_frames_with_state`
/// found and popped zero-copy from the receive queue.
pub enum StreamReadFrames {
    /// SYN-SENT or SYN-RECEIVED: nothing was read.
    Connecting,
    /// Nothing to read, and a nonempty read at this clock would report
    /// WouldBlock (`read_available` None): nothing was read.
    Empty,
    /// The frame read ran, in `state`, with `available` bytes to read before it
    /// and the close reason `reason`; `result` carries
    /// `(frames_taken, total_bytes, would_wait)`.
    Read {
        state: State,
        available: usize,
        reason: Option<crate::CloseReason>,
        result: Result<(usize, usize, bool), EndpointError>,
    },
}

/// One ingress TCP segment in a batch offered to [`Endpoint::input_batch`].
/// Supports both IPv4 and IPv6 (`ip: IpMetadata`).
pub struct BatchSegment<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub tcp: &'a [u8],
    pub metadata: crate::RxPacketMetadata,
    pub backing: Option<RxFrame>,
    /// NIC RSS hash when available; `0` falls back to keyed software hashing
    /// in the 4-way SIMD demux table.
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

/// Exclusive access to a live stream. Its owner and reservation cannot change
/// between checking the cursor or timestamps and transferring the bytes.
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

    /// Bytes to inspect before reading, or None when a nonempty read would
    /// just report WouldBlock. A reservation or an older clock requires
    /// entering the reader even when there are no bytes.
    pub fn read_available(&self) -> Option<usize> {
        let stream = self.state();
        let available = stream.readable_bytes();
        if self.would_wait(stream, available) {
            None
        } else {
            Some(available)
        }
    }

    fn would_wait(&self, stream: StreamState<'_>, available: usize) -> bool {
        stream.connection.would_wait_after_read(available, 0)
            && !self.reserved
            && stream.connection.at_time(self.endpoint.now)
    }

    pub fn peek_timestamps(&self, count: usize) -> Result<Option<RxReadTimestamps>, EndpointError> {
        Ok(self.state().connection.peek_rx_timestamps(count)?)
    }

    /// A nonempty read in one pass: the stream's state, the bytes
    /// `read_available` gives, and the read, by `read_terminal` once CLOSED
    /// and `read_with_wait` before. With `timestamps`, what
    /// `peek_timestamps` gives for the bytes `out` takes is stored there
    /// first. Nothing is read while the handshake is under way, or when
    /// `read_available` would be None. The error is the timestamp peek's,
    /// which reads nothing.
    #[inline]
    pub fn read_with_state(
        self,
        out: &mut [u8],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamRead, EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn(self.id, |endpoint, finish| {
            let mut update = None;
            let slot = endpoint.slots[index].as_mut().unwrap();
            let read = slot.read_with_state(
                endpoint.now, self.reserved, out, timestamps, &mut update,
            )?;
            ReadUpdate::finish(endpoint, index, &read, update, finish);
            Ok(read)
        })
    }

    /// Zero-copy counterpart of `read_with_state`: pops up to `out.len()` whole
    /// `RxFrame`s directly from the receive queue without copying.
    #[inline]
    pub fn read_frames_with_state(
        self,
        out: &mut [Option<RxFrame>],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamReadFrames, EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn(self.id, |endpoint, finish| {
            let mut update = None;
            let slot = endpoint.slots[index].as_mut().unwrap();
            let read = slot.read_frames_with_state(
                endpoint.now, self.reserved, out, timestamps, &mut update,
            )?;
            ReadUpdate::finish_frames(endpoint, index, &read, update, finish);
            Ok(read)
        })
    }

    pub fn read(self, out: &mut [u8]) -> Result<usize, EndpointError> {
        self.read_with_wait(out).map(|(count, _)| count)
    }

    /// Read bytes and report whether a subsequent nonempty read at this
    /// clock would wait for input. A reservation keeps its ordinary read
    /// path, including invalidation of provisional send state.
    pub fn read_with_wait(self, out: &mut [u8]) -> Result<(usize, bool), EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn(self.id, |endpoint, finish| {
            let slot = endpoint.slots[index].as_mut().unwrap();
            let available = slot.connection.open_readable_bytes();
            let (read, update) = match slot.read_open(endpoint.now, self.reserved, out, available, false) {
                Ok(ok) => ok,
                Err(error) => {
                    if !self.reserved {
                        endpoint
                            .timer_turn
                            .refresh(&mut endpoint.deadlines, index, slot, false, finish);
                    }
                    return Err(error.into());
                }
            };
            update.apply(endpoint, index, finish);
            Ok(read)
        })
    }

    /// Queue bytes with PUSH at the end, retaining the timestamp request for
    /// the last accepted byte when one was specified.
    pub fn write(
        self,
        bytes: &[u8],
        timestamp: Option<TxTimestampRequest>,
    ) -> Result<usize, EndpointError> {
        self.endpoint
            .write_copy(self.id, bytes, true, false, false, None, timestamp)
    }

    pub fn read_terminal(self, out: &mut [u8]) -> Result<usize, EndpointError> {
        let index = self.id.slot;
        self.endpoint.with_owner_turn(self.id, |endpoint, _| {
            endpoint.slots[index].as_mut().unwrap().read_terminal(endpoint.now, self.reserved, out)
        })
    }
}

// A validated live writer and the endpoint resources its write may change.
// A budget return can refresh *this* slot through the FIFO waiter list. The
// caller ends this borrow before such a wake and reacquires it afterwards.
struct WriteSlot<'a> {
    slot: &'a mut Slot,
    pool: &'a mut TxPool,
    pool_charged: &'a mut usize,
    budget: &'a mut crate::memory::Budget,
    waiters: &'a mut ReadyQueue,
    config: &'a EndpointConfig,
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
    refused_total: Option<usize>,
    wake: bool,
}

enum WriteGrowth {
    Granted(WriteGrant),
    // The idle tail was returned. Refresh the FIFO before deciding how much
    // this writer can grow. Its original charge is the accounting baseline.
    WakeAfterReclaim { old_charge: usize },
}

impl WriteSlot<'_> {
    // True when the return must run the endpoint's FIFO wake before the
    // write continues. A return to an empty queue also clears the group flag.
    fn recharge(&mut self, old: usize, new: usize) -> bool {
        if !Endpoint::adjust_charge(self.budget, self.config, self.now, old, new) {
            return false;
        }
        if self.waiters.is_empty() {
            self.budget.set_waiting(false);
            return false;
        }
        true
    }

    // Compare storage bytes at the append site. Only a changed charge
    // needs the budget and waiter queue. Bit 0 signals waiter wake after
    // a charge drop; bit 1 signals pool growth while under memory pressure.
    #[inline(always)]
    fn settle_pool_charge(&mut self) -> u8 {
        let new = self.pool.storage_bytes();
        if new == *self.pool_charged {
            return 0;
        }
        let old = core::mem::replace(self.pool_charged, new);
        let wake = self.recharge(old, new);
        let pressure = new > old && self.budget.under_pressure();
        u8::from(wake) | (u8::from(pressure) << 1)
    }

    fn stop_wait(&mut self, index: usize) {
        Endpoint::clear_memory_wait(Some(self.slot), self.waiters, self.budget, index);
    }

    fn growth_room(&self, own_charge: usize) -> usize {
        let connection = &self.slot.connection;
        Endpoint::send_growth_budget(
            self.config,
            self.budget,
            connection,
            own_charge.saturating_add(connection.send_chunk_bytes()),
        )
    }

    #[inline(never)]
    fn prepare_write_growth(&mut self, accepted: usize, kind: SendWriteKind) -> WriteGrowth {
        let old_charge = self.slot.connection.buffer_charge();
        let mut available = self.growth_room(old_charge);
        if self.shrink_for_growth(accepted, kind, available) {
            if (self.settle_pool_charge() & 1) != 0 {
                return WriteGrowth::WakeAfterReclaim { old_charge };
            }
            available = self.growth_room(old_charge);
        }
        WriteGrowth::Granted(self.grow_prefix(old_charge, accepted, kind, available))
    }

    fn grow_prefix(
        &mut self,
        old_charge: usize,
        accepted: usize,
        kind: SendWriteKind,
        available: usize,
    ) -> WriteGrant {
        let before = self.budget.allocated();
        let (approved, refused) = self
            .slot
            .connection
            .grow_send_prefix_in(self.pool, accepted, kind, available);
        WriteGrant {
            approved,
            refused_total: refused.map(|wanted| before.saturating_add(wanted)),
            wake: self.recharge(old_charge, self.slot.connection.buffer_charge()),
        }
    }

    // Before refusing storage under a tight budget, an idle tail that this
    // write needs to replace can be returned. Its return precedes admission.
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

// Endpoint work that may visit other slots after releasing the reader's slot.
struct ReadUpdate {
    charge: Option<(usize, usize)>,
    settled: bool,
    output_checked: bool,
}

impl ReadUpdate {
    #[inline(always)]
    fn finish(
        endpoint: &mut Endpoint,
        index: usize,
        read: &StreamRead,
        update: Option<Self>,
        finish: bool,
    ) {
        if let Some(update) = update {
            update.apply(endpoint, index, finish);
        } else if finish && matches!(read, StreamRead::Connecting | StreamRead::Empty) {
            endpoint.timer_turn = TimerTurn::Open;
        } else if let StreamRead::Read { result: Err(_), .. } = read
            && !endpoint.slot_output_reserved(index)
        {
            let slot = endpoint.slots[index].as_ref().unwrap();
            endpoint
                .timer_turn
                .refresh(&mut endpoint.deadlines, index, slot, false, finish);
        }
    }

    #[inline(always)]
    fn finish_frames(
        endpoint: &mut Endpoint,
        index: usize,
        read: &StreamReadFrames,
        update: Option<Self>,
        finish: bool,
    ) {
        if let Some(update) = update {
            update.apply(endpoint, index, finish);
        } else if finish
            && matches!(
                read,
                StreamReadFrames::Connecting | StreamReadFrames::Empty
            )
        {
            endpoint.timer_turn = TimerTurn::Open;
        } else if let StreamReadFrames::Read { result: Err(_), .. } = read
            && !endpoint.slot_output_reserved(index)
        {
            let slot = endpoint.slots[index].as_ref().unwrap();
            endpoint
                .timer_turn
                .refresh(&mut endpoint.deadlines, index, slot, false, finish);
        }
    }

    #[inline(always)]
    fn apply(self, endpoint: &mut Endpoint, index: usize, finish: bool) {
        let settled = self.settled && endpoint.memory_waiters.is_empty();
        if let Some((old, new)) = self.charge {
            endpoint.recharge(old, new);
        }
        if settled {
            // The previous entry still names the exact same deadline after
            // this quiet read.
            if finish {
                endpoint.timer_turn = TimerTurn::Open;
            }
            if !self.output_checked {
                let slot = endpoint.slots[index].as_mut().unwrap();
                slot.queue_output(&mut endpoint.output, index);
            } else {
                debug_assert!(
                    endpoint.output.contains(index)
                        || endpoint.slots[index]
                            .as_ref()
                            .unwrap()
                            .connection
                            .output_idle()
                );
            }
        } else {
            endpoint.refresh_in_turn(index, finish);
        }
        if endpoint.fast_path_egress_armed != 0 {
            endpoint.fast_path_try_arm_slot_if_armed(index, true);
        }
    }
}

/// Result of offering one directly addressed scalar output to a device.
pub enum FreshPoll {
    /// Use the regular scheduler, for example for repair or an aggregate.
    Unavailable,
    Empty {
        more_work: bool,
    },
    Submitted {
        more_work: bool,
        owner_drained: bool,
    },
    Reserved {
        more_work: bool,
        attempt: crate::TransmitAttempt,
    },
}

/// Result of offering one directly addressed fresh multi-segment GSO aggregate
/// synchronously to a device, bypassing `OutputReservation` capture and
/// throwaway scalar encoding.
pub enum FreshGroupPoll {
    /// Connection cannot form a synchronous fresh GSO aggregate right now (or
    /// the callback declined submission without mutating TCP state). Fall back
    /// to `offer_fresh_transmit` or the reserved scheduler.
    Unavailable,
    Empty {
        more_work: bool,
    },
    Submitted {
        more_work: bool,
        owner_drained: bool,
        segments: usize,
        payload_bytes: usize,
    },
}

/// A preflighted multi-segment GSO aggregate during a synchronous device offer
/// (`Endpoint::offer_fresh_transmit_group`). The single zero-checksum TCP TSO
/// template header resides in `bytes[offset..offset + header_len]`; callers
/// write outer L2/L3 headers into `bytes[..offset]` and borrow payload parts
/// zero-copy via [`FreshTransmitGroup::with_tx_parts`].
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
        let ip_header = IpHeader {
            ecn: self.ecn,
            ..self.slot.ip_header()
        };
        let packet = Transmit {
            connection: Some(self.owner),
            tx_timestamp: None,
            ip: ip_header.ip,
            hop_limit: ip_header.hop_limit,
            dscp: ip_header.dscp,
            ecn: ip_header.ecn,
            ipv4_options: self.slot.ipv4_options,
            len: self.header_len + self.payload_len,
            mark: self.slot.mark,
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

    pub fn owner(&self) -> ConnectionId {
        self.owner
    }

    /// Encoded zero-checksum TCP template header + options (`bytes[headroom..headroom + header_len]`).
    pub fn header_bytes(&self) -> &[u8] {
        &self.bytes[self.offset..self.offset + self.header_len]
    }

    /// Complete encapsulated header prefix (`bytes[..headroom + header_len]`),
    /// mirroring [`FreshTransmit::header_frame`].
    pub fn header_frame(&self) -> &[u8] {
        &self.bytes[..self.offset + self.header_len]
    }

    pub fn header_len(&self) -> usize {
        self.header_len
    }

    pub fn payload_len(&self) -> usize {
        self.payload_len
    }

    pub fn segment_payload_len(&self) -> usize {
        self.segment_payload_len
    }

    pub fn segment_count(&self) -> usize {
        self.segment_count
    }

    pub fn headroom(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.offset]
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

    /// Borrow the aggregate's zero-copy payload parts from the endpoint's TX pool.
    #[inline]
    pub fn with_tx_parts<R>(&self, f: impl FnOnce(&[TxPart<'_>]) -> R) -> R {
        if let Some(part) = self.slot.connection.front_send_tx_part(
            self.pool.arena(),
            self.payload_offset,
            self.payload_len,
        ) {
            let parts = [part];
            return f(&parts);
        }
        let mut parts = TxPartsBuf::new();
        let covered = self.slot.connection.send_tx_parts(
            self.pool.arena(),
            self.payload_offset,
            self.payload_len,
            &mut parts,
        );
        debug_assert_eq!(covered, self.payload_len);
        f(parts.as_slice())
    }

    pub fn managed_context(&self) -> Option<ntcp_path::ContextId> {
        self.managed_context
    }

    #[inline]
    pub fn take_neighbor_confirmation(&mut self) -> Option<Instant> {
        self.take_neighbor_confirmation_if(true)
    }

    #[inline]
    pub fn take_neighbor_confirmation_if(&mut self, needed: bool) -> Option<Instant> {
        self.slot
            .take_neighbor_confirmation(&mut self.progress_una[self.owner.slot], needed)
    }
}

/// A preflighted segment during a synchronous device offer. Encapsulation
/// writes the headroom in `bytes[..offset]`; the TCP header (plus any 1-byte
/// keepalive garbage) resides in `bytes[offset..offset + header_len]`, while
/// payload bytes remain in the endpoint's TX pool and are exposed zero-copy
/// through `with_tx_packet`. The original TCP header remains available if
/// submission blocks and the endpoint must retain the selection.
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
        self.packet
            .get_or_init(|| self.slot.transmit(self.owner, self.selected.total_len))
    }
    pub fn owner(&self) -> ConnectionId {
        self.owner
    }
    pub fn header_len(&self) -> usize {
        self.selected.written_len
    }
    pub fn payload_len(&self) -> usize {
        self.selected.payload_len
    }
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
    /// Issue this offer's identity on first request. If the offer is retained,
    /// the returned token names the captured packet.
    pub fn attempt(&self) -> crate::TransmitAttempt {
        *self.attempt.get_or_init(|| {
            self.reservation
                .take()
                .expect("unissued fresh attempt")
                .token()
                .expect("preflighted fresh attempt")
        })
    }
    pub fn managed_context(&self) -> Option<ntcp_path::ContextId> {
        self.managed_context
    }
    /// The neighbour confirmation this segment's transmission carries
    /// (`Endpoint::take_neighbor_confirmation`).
    #[inline]
    pub fn take_neighbor_confirmation(&mut self) -> Option<Instant> {
        self.take_neighbor_confirmation_if(true)
    }
    /// Consume this transmission's ACK progress even when the resolved
    /// neighbour already has all the confirmation it needs.
    #[inline]
    pub fn take_neighbor_confirmation_if(&mut self, needed: bool) -> Option<Instant> {
        self.slot
            .take_neighbor_confirmation(&mut self.progress_una[self.owner.slot], needed)
    }
    /// The IP/transport metadata and the disjoint, writable prefix.
    pub fn encapsulation(&mut self) -> (&Transmit, &mut [u8]) {
        let packet = self
            .packet
            .get_or_init(|| self.slot.transmit(self.owner, self.selected.total_len));
        (packet, &mut self.bytes[..self.offset])
    }
    pub fn headroom(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.offset]
    }
    pub fn header_frame(&self) -> &[u8] {
        &self.bytes[..self.offset + self.selected.written_len]
    }
    /// Whether the selected TCP segment carries bytes which can remain in
    /// the device after submission.
    pub fn carries_payload(&self) -> bool {
        let carries = self.selected.payload_len != 0 || self.selected.keepalive_garbage;
        debug_assert_eq!(
            carries,
            self.selected.total_len > usize::from(self.bytes[self.offset + 12] >> 4) * 4
        );
        carries
    }

    /// Expose the encapsulated frame as a scatter-gather `TxPacket`, padding
    /// short frames up to `minimum` bytes inline when `offset + len < minimum`.
    #[inline]
    pub fn with_tx_packet<R>(
        &mut self,
        minimum: usize,
        f: impl FnOnce(&TxPacket<'_>) -> R,
    ) -> Option<R> {
        let total = self.offset + self.selected.total_len;
        if total < minimum {
            return self.with_tx_packet_padded(minimum, total, f);
        }
        let header = self.header_frame();
        if self.selected.payload_len == 0 {
            let packet = TxPacket {
                header,
                payload: &[],
            };
            return Some(f(&packet));
        }
        if let Some(part) = self.slot.connection.front_send_tx_part(
            self.pool.arena(),
            self.selected.payload_offset,
            self.selected.payload_len,
        ) {
            let parts = [part];
            let packet = TxPacket {
                header,
                payload: &parts,
            };
            return Some(f(&packet));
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
            let dst = self.offset + self.selected.written_len;
            if let Some(part) = self.slot.connection.front_send_tx_part(
                self.pool.arena(),
                self.selected.payload_offset,
                self.selected.payload_len,
            ) {
                let src = part.bytes();
                self.bytes[dst..dst + src.len()].copy_from_slice(src);
                debug_assert_eq!(dst + src.len(), total);
            } else {
                let mut parts = TxPartsBuf::new();
                let covered = self.slot.connection.send_tx_parts(
                    self.pool.arena(),
                    self.selected.payload_offset,
                    self.selected.payload_len,
                    &mut parts,
                );
                debug_assert_eq!(covered, self.selected.payload_len);
                let mut at = dst;
                for part in parts.as_slice() {
                    let src = part.bytes();
                    self.bytes[at..at + src.len()].copy_from_slice(src);
                    at += src.len();
                }
                debug_assert_eq!(at, total);
            }
        }
        self.bytes[total..minimum].fill(0);
        let packet = TxPacket {
            header: &self.bytes[..minimum],
            payload: &[],
        };
        Some(f(&packet))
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
        let packet = TxPacket {
            header: self.header_frame(),
            payload: parts.as_slice(),
        };
        f(&packet)
    }
}

// Own the endpoint through the offer so an unsubmitted selection can still
// be captured if the backend unwinds. The backend itself only borrows the
// selected slot and the packet resources it can use.
struct FreshOffer<'a> {
    endpoint: &'a mut Endpoint,
    owner: ConnectionId,
    bytes: &'a mut [u8],
    offset: usize,
    pending: Option<SelectedOutput>,
    // Arm only after selection commits and disarm on the physical receipt.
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
            self.endpoint.reservations[index]
                .token()
                .expect("preflighted fresh attempt")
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
            .capture_selection(
                attempt.reservation,
                attempt,
                &packet,
                tcp,
                selected,
                None,
                None,
            )
            .expect("live scalar transmit owner");
        FreshPoll::Reserved {
            more_work: true,
            attempt,
        }
    }
}

/// An exclusively borrowed, validated physical transmit attempt. Dropping it
/// leaves the reservation held, for example when the backend is blocked.
pub struct PreparedTransmit<'a> {
    endpoint: &'a mut Endpoint,
    index: usize,
    now: Instant,
}

impl PreparedTransmit<'_> {
    /// Borrow the payload parts of this validated transmit attempt zero-copy.
    pub fn with_tx_parts<R>(&self, f: impl FnOnce(&[TxPart<'_>]) -> R) -> R {
        let slot = &self.endpoint.reservations[self.index];
        let r = slot.current.as_ref().unwrap();
        if slot.inline_payload_len != 0 || r.emitted_bytes == 0 || slot.is_shared() {
            f(&[])
        } else {
            let mut parts = TxPartsBuf::new();
            slot.collect_parts(
                self.endpoint.tx_pool.arena(),
                r.offset,
                r.emitted_bytes,
                &mut parts,
            );
            f(parts.as_slice())
        }
    }

    /// Commit the departure after the backend reports physical submission.
    /// Validation completed when this permit was constructed under an
    /// exclusive borrow of the endpoint, so commitment is infallible.
    pub fn submitted(self, receipt: crate::PhysicalReceipt) {
        self.endpoint.preflighted.set(None);
        self.endpoint
            .commit_validated_transmit_receipt(self.now, self.index, Some(receipt));
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ListenerId {
    slot: usize,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressValidation {
    Bind {
        local: IpAddr,
    },
    Open {
        local: IpAddr,
        remote: IpAddr,
    },
    Incoming {
        source: IpAddr,
        destination: IpAddr,
    },
    Route {
        source: IpAddr,
        destination: IpAddr,
        hop: IpAddr,
    },
}

#[derive(Clone, Debug)]
pub struct EndpointConfig {
    pub max_connections: usize,
    // Validated (at most max_connections, that many open charges within
    // max_buffer_bytes) but reserves nothing: the receive rings it pooled
    // went in n0bw stage 1. To be removed with the other breaking changes.
    pub preallocate_connections: usize,
    pub ipv4_options_enabled: bool,
    pub error_reports: bool,
    // A SYN that passes RFC 6191's checks reopens a tuple in TIME-WAIT for
    // the listener on its port, as Linux's always does (TCP_TW_SYN). Off in
    // the RFC baseline; an active open never takes a tuple in TIME-WAIT.
    pub reuse_time_wait: bool,
    // TIME-WAIT records kept for released connections, Linux's
    // tcp_max_tw_buckets: beyond it a connection closes without TIME-WAIT.
    pub max_time_wait: usize,
    pub max_listeners: usize,
    pub max_control_packets: usize,
    // Bounded FIFO of local/remote IP pairs with inferred initial/restart loss.
    pub max_setup_cache_entries: usize,
    pub max_route_policies: usize,
    // The hard cap on the bytes charged for connection storage, Linux's
    // tcp_mem[2].
    pub max_buffer_bytes: usize,
    // Where memory pressure begins and ends (`buffer_memory`), Linux's
    // tcp_mem[1] and tcp_mem[0]: None is ⌊max_buffer_bytes·2/3⌋ and
    // ⌊max_buffer_bytes/2⌋. Given, low < pressure ≤ max_buffer_bytes.
    pub buffer_pressure_bytes: Option<usize>,
    pub buffer_low_bytes: Option<usize>,
    pub hop_limit: u8,
    pub dscp: u8,
    // Linux's tcp_autocorking: an embedding's push of a small write may
    // hold it while an earlier data frame of the connection is still in
    // the device (`Endpoint::should_autocork`). On by default, as in Linux.
    pub autocorking: bool,
    pub connection: ConnectionConfig,
    // The geometry of the owner's timer wheel (`TimerWheel`): how finely it
    // keeps timers, and how far ahead it reaches. Every timer the
    // configuration allows must be within its reach; a timer set later
    // beyond it is refused.
    pub timer_wheel: crate::TimerWheel,
}

impl EndpointConfig {
    /// The timer wheel's geometry in this configuration's timebase, if it
    /// reaches every timer the configuration allows (InvalidArgument else).
    pub fn timer_wheel_geometry(&self) -> Result<crate::TimerWheelGeometry, EndpointError> {
        let geometry = self
            .timer_wheel
            .geometry(self.connection.timebase.units_per_second)?;
        if self
            .connection
            .timebase
            .ticks_from_us(self.connection.longest_timer_us())
            > geometry.coverage
        {
            return Err(Error::InvalidArgument.into());
        }
        Ok(geometry)
    }

    pub fn validate(&self) -> Result<(), EndpointError> {
        if !(1..=1_024).contains(&self.max_setup_cache_entries)
            || self.max_route_policies > 1024
            || self.connection.advertised_mss == Some(0)
            || self.connection.pmtud.is_some_and(|p| p.first_hop_mtu < 68)
            || !self.connection.valid_timestamp_timebase()
            || !self.connection.valid_pacing()
            // As in ConnectionConfig::validate: TIME-WAIT must outlive the
            // instant it begins so the ACK of the peer's FIN is still sent.
            || self.connection.time_wait_us == 0
            || self.connection.timestamp_bytes_per_tick == 0
            || self.connection.timestamp_bytes_per_tick >= 1 << 31
            || self.connection.challenge_ack_limit == 0
            || self.connection.challenge_ack_interval_us == 0
            || self.max_connections == 0
            || self.max_time_wait > 1 << 30
            || self.connection.send_ip_payload_limit < self.connection.minimum_send_budget()
            || self.max_listeners == 0
            || self.hop_limit == 0
            || self.dscp > 63
            || self.connection.send_capacity_min == 0
            || self.connection.send_capacity_max >= 1 << 30
            || self.connection.receive_capacity_min == 0
            || self.connection.receive_capacity_max > (65535usize << 14)
        {
            return Err(Error::InvalidArgument.into());
        }
        if let Some(p) = self.connection.pmtud {
            p.policy
                .search_aging
                .ticks(self.connection.timebase.units_per_second)?;
            if self.connection.validate(true).is_err() && self.connection.validate(false).is_err() {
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

    /// The buffer memory thresholds, Linux's tcp_mem in bytes: `high` is
    /// `max_buffer_bytes`, the hard cap; pressure begins once the charge
    /// exceeds `pressure` and ends once it is at most `low`
    /// (`buffer_pressure_bytes`, `buffer_low_bytes`, by default ⅔ and ½ of
    /// the cap, tcp_init_mem's ratios).
    pub fn buffer_memory(&self) -> crate::BufferMemory {
        crate::BufferMemory::resolve(
            self.max_buffer_bytes,
            self.buffer_pressure_bytes,
            self.buffer_low_bytes,
        )
    }

    /// The buffer configuration in force, as Linux's tcp_wmem, tcp_rmem and
    /// tcp_mem sysctls print it: `ConnectionConfig::send_buffer` and
    /// `receive_buffer`, and `buffer_memory`.
    pub fn buffers(&self) -> crate::Buffers {
        crate::Buffers {
            send: self.connection.send_buffer(),
            receive: self.connection.receive_buffer(),
            memory: self.buffer_memory(),
        }
    }

    /// The share of `max_buffer_bytes` one connection with the configured
    /// MSS is charged at open, once its TX timestamp phases and RX timestamp
    /// ranges are set to these capacities: what it allocates before its
    /// first write, its MSS-sized scratch segment and its sender ledgers'
    /// first entries. A budget of N of these admits N connections and no
    /// more: each is charged what it actually allocates, so its first write
    /// adds a send ring of 2 bytes per byte of `send_capacity`, its RACK
    /// and SACK ledgers grow with the bytes it holds queued, and the data it
    /// receives is charged while it is held, frame by frame, until it is
    /// read. None if it overflows.
    pub fn connection_charge(
        &self,
        tx_timestamp_phases: usize,
        rx_timestamp_ranges: usize,
    ) -> Option<usize> {
        Connection::open_bytes(usize::from(self.connection.mss))?
            .checked_add(crate::tx_timestamp::TxTimestamps::allocation_bytes(
                tx_timestamp_phases,
            )?)?
            .checked_add(crate::rx_timestamp::RxTimestamps::allocation_bytes(
                rx_timestamp_ranges,
            )?)
    }

    /// The share of `max_buffer_bytes` taken by `count` output reservations
    /// (`enable_output_reservations_with_packet_bytes` with the same
    /// arguments). Reservations retain only the TCP header and references to
    /// payload chunks rather than full packet or aggregate byte copies;
    /// `packet_bytes` and `gso` still bound output selection but do not
    /// allocate per-reservation byte buffers. None if it overflows.
    pub fn output_reservations_charge(
        &self,
        count: usize,
        _packet_bytes: usize,
        _gso: Option<crate::GsoLimits>,
    ) -> Option<usize> {
        core::mem::size_of::<crate::output_reservation::OutputReservation>()
            .checked_add(
                RESERVATION_INITIAL_PARTS.checked_mul(core::mem::size_of::<OwnedTxPart>())?,
            )?
            .checked_mul(count)
    }

    // `preallocate_connections` reserves nothing since the receive ring it
    // pooled went (n0bw); it is still validated as it was, within
    // max_connections and with that many open charges within the budget.
    fn validate_preallocation(&self) -> Result<(), EndpointError> {
        let per_connection_bytes = Connection::open_bytes(usize::from(self.connection.mss))
            .ok_or(EndpointError::LimitReached)?;
        if self.preallocate_connections > self.max_connections {
            return Err(EndpointError::LimitReached);
        }
        self.preallocate_connections
            .checked_mul(per_connection_bytes)
            .filter(|&bytes| bytes <= self.max_buffer_bytes)
            .ok_or(EndpointError::LimitReached)?;
        Ok(())
    }
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            preallocate_connections: 0,
            ipv4_options_enabled: false,
            error_reports: true,
            reuse_time_wait: false,
            // Linux's default for a 2^17-bucket established hash (half of it).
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
    /// The connection's output is reserved (an attempt the embedding holds)
    /// and the call waits for the reservation's end: input for the
    /// connection, `abort`, `close`, `release`, `shutdown` in SYN-SENT, a
    /// listener's close while a child's output is reserved, and what
    /// changes the MSS or path the reserved packet was cut for
    /// (`set_user_mss` to another value, `lower_mss`, `set_route_mtu`,
    /// `set_destination_route`, `pmtu_feedback`, `network_error`). Every
    /// other call takes effect at once and never returns it, its wire work
    /// alone waiting, as a Linux socket call does while the device holds
    /// the skb last sent: read, write and their admission checks, the send
    /// and receive buffer setters, Nagle, cork, flush, other `shutdown`s,
    /// `accept`, and the timeout, keepalive, hop limit and DSCP setters.
    OutputReserved,
    /// A held packet cannot be cut for its path's budget, which a Packet
    /// Too Big or the administrator lowered after it was built: a SYN
    /// carrying Fast Open data, or an option header, longer than the
    /// budget allows. From a reserved poll the connection has failed
    /// (`Aborted`) and its reservation is freed; from a group's validation
    /// or acceptance the group is to be rejected and polled again.
    ReservationMtuTooSmall,
    LimitReached,
    AddressInUse,
    InvalidAddress,
    Ipv4Options(Ipv4OptionsError),
    Registration(crate::Ipv4RegistrationError),
}
impl From<Ipv4OptionsError> for EndpointError {
    fn from(error: Ipv4OptionsError) -> Self {
        Self::Ipv4Options(error)
    }
}
impl From<crate::Ipv4RegistrationError> for EndpointError {
    fn from(error: crate::Ipv4RegistrationError) -> Self {
        Self::Registration(error)
    }
}
impl From<Error> for EndpointError {
    fn from(error: Error) -> Self {
        Self::Connection(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<C = ConnectionEvents> {
    Connection(ConnectionId, C),
    Acceptable(ListenerId),
    RouteAdvice(Tuple),
    PassiveError {
        listener: ListenerId,
        tuple: Tuple,
        error: crate::NetworkError,
    },
}

/// Per-datagram IP fields common to IPv4 and IPv6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpHeader {
    pub ip: IpMetadata,
    pub hop_limit: u8,
    pub dscp: u8,
    pub ecn: u8,
}

/// IP fields of a selected socket segment and the checksum seed of its
/// address pair and TCP protocol. The fields share the lifetime of the
/// selection's route decision.
#[derive(Clone, Copy)]
pub struct ConnectedIpHeader<'a> {
    slot: &'a Slot,
    len: usize,
    ecn: u8,
}

impl<'a> ConnectedIpHeader<'a> {
    pub fn fields(self) -> IpHeader {
        IpHeader {
            ecn: self.ecn,
            ..self.slot.ip_header()
        }
    }
    pub fn ip(self) -> &'a IpMetadata {
        &self.slot.connection.ip
    }
    pub fn hop_limit(self) -> u8 {
        self.slot.hop_limit
    }
    pub fn dscp(self) -> u8 {
        self.slot.dscp
    }
    pub fn ecn(self) -> u8 {
        self.ecn
    }
    pub fn tcp_len(self) -> usize {
        self.len
    }
    pub fn address_protocol_sum(self) -> u16 {
        self.slot.connection.pseudo_header().address_protocol_sum()
    }
    pub fn matches_route(self, route: &crate::ManagedRoute) -> bool {
        self.slot
            .matches_route(route, self.slot.connection.ip.destination)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transmit {
    pub tx_timestamp: Option<TxTimestampToken>,
    // Stable owner, including connection-associated final resets.
    pub connection: Option<ConnectionId>,
    pub ipv4_options: OutgoingIpv4Options,
    pub ecn: u8,
    pub ip: IpMetadata,
    pub len: usize,
    pub hop_limit: u8,
    pub dscp: u8,
    // The packet mark (Linux's SO_MARK) for the backend to tag it with:
    // the connection's, kept by its TIME-WAIT record, and 0 for a reply
    // without one, as Linux's control socket has.
    pub mark: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollTransmit {
    pub packet: Option<Transmit>,
    pub more_work: bool,
}
// What a reserved poll selected. With an attempt, its packet is the
// attempt's (`emitted_packet`), which the public poll copies out of the
// reservation once (`Endpoint::polled`) rather than moving it through each
// internal return.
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
    // TCP header order: the remote (source) port occupies the high 16 bits.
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
}

// Logical table entries. The socket already owns the complete scoped key.
#[derive(Clone, Copy)]
enum Entry {
    Empty,
    Deleted,
    Occupied(ScopedTuple, usize),
}

#[derive(Clone, Copy)]
enum Bucket {
    Empty,
    Deleted,
    Ipv4(Ipv4Flow, usize),
    Scoped(usize),
}

impl Entry {
    fn bucket(self) -> Bucket {
        match self {
            Self::Empty => Bucket::Empty,
            Self::Deleted => Bucket::Deleted,
            Self::Occupied(tuple, slot) => match Ipv4Flow::from_tuple(&tuple) {
                Some(key) => Bucket::Ipv4(key, slot),
                None => Bucket::Scoped(slot),
            },
        }
    }
}

impl Bucket {
    fn owner(
        &self,
        tuple: &ScopedTuple,
        v4: Option<Ipv4Flow>,
        slots: &[Option<Slot>],
    ) -> Option<usize> {
        match self {
            Self::Ipv4(key, slot) if Some(*key) == v4 => Some(*slot),
            Self::Scoped(slot) if v4.is_none() => slots[*slot]
                .as_ref()
                .filter(|s| s.connection.scoped_tuple() == *tuple)
                .map(|_| *slot),
            _ => None,
        }
    }

    // Each live, mapped slot has exactly one entry, until it is replaced
    // or removed. Reclamation can already hold the slot outside the array.
    fn matches_owner(&self, v4: Option<Ipv4Flow>, owner: usize) -> bool {
        match self {
            Self::Ipv4(key, slot) => Some(*key) == v4 && *slot == owner,
            Self::Scoped(slot) => v4.is_none() && *slot == owner,
            _ => false,
        }
    }
}

// Store the IPv4 key in the bucket itself. Scoped and IPv6 comparisons
// consult the full tuple already owned by the socket.
struct TupleEntries {
    buckets: Vec<Bucket>,
}

impl TupleEntries {
    fn new(count: usize) -> Result<Self, Error> {
        let mut buckets = Vec::new();
        buckets.try_reserve_exact(count).map_err(|_| Error::NoMemory)?;
        buckets.resize(count, Entry::Empty.bucket());
        Ok(Self { buckets })
    }

    fn set(&mut self, position: usize, entry: Entry) {
        self.buckets[position] = entry.bucket();
    }
    #[cfg(test)]
    fn fill(&mut self, entry: Entry) {
        self.buckets.fill(entry.bucket());
    }
}

struct TupleTable {
    entries: TupleEntries,
    // 64 B-aligned 4-way SIMD hash table for all unscoped IPv4 flows (zero
    // u16 truncation, zero tombstones, zero SipHash) plus 4-way NIC rss_hash cache.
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
        Ok(Self {
            entries: TupleEntries::new(count)?,
            ipv4,
        })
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
        let buckets = &self.entries.buckets;
        for probe in 0..buckets.len().min(64) {
            let position = hash.wrapping_add(probe) & (buckets.len() - 1);
            let entry = &buckets[position];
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
        // A keyed hash plus a fixed probe budget bounds hostile lookup work.
        let buckets = &self.entries.buckets;
        for probe in 0..buckets.len().min(64) {
            let position = hash.wrapping_add(probe) & (buckets.len() - 1);
            if matches!(buckets[position], Bucket::Empty | Bucket::Deleted) {
                if let Some(v4) = Ipv4Flow::from_tuple(&tuple)
                    && !self.ipv4.insert(
                        u32::from_ne_bytes(v4.addresses[0].octets()),
                        u32::from_ne_bytes(v4.addresses[1].octets()),
                        v4.wire_ports,
                        slot,
                    )
                {
                    return Err(EndpointError::LimitReached);
                }
                self.entries.set(position, Entry::Occupied(tuple, slot));
                return Ok(());
            }
        }
        Err(EndpointError::LimitReached)
    }

    fn replace(&mut self, hash: usize, tuple: ScopedTuple, old: usize, new: usize) -> bool {
        if let Some(position) = self.position_of(hash, tuple, old) {
            if let Some(v4) = Ipv4Flow::from_tuple(&tuple) {
                let _ = self.ipv4.replace(
                    u32::from_ne_bytes(v4.addresses[0].octets()),
                    u32::from_ne_bytes(v4.addresses[1].octets()),
                    v4.wire_ports,
                    old,
                    new,
                );
            }
            self.entries.set(position, Entry::Occupied(tuple, new));
            true
        } else {
            false
        }
    }

    fn remove(&mut self, hash: usize, tuple: ScopedTuple, owner: usize) {
        if let Some(v4) = Ipv4Flow::from_tuple(&tuple) {
            let _ = self.ipv4.remove(
                u32::from_ne_bytes(v4.addresses[0].octets()),
                u32::from_ne_bytes(v4.addresses[1].octets()),
                v4.wire_ports,
                owner,
            );
        }
        if let Some(position) = self.position_of(hash, tuple, owner) {
            self.entries.set(position, Entry::Deleted);
        }
    }

    fn position_of(&self, hash: usize, tuple: ScopedTuple, owner: usize) -> Option<usize> {
        let buckets = &self.entries.buckets;
        let v4 = Ipv4Flow::from_tuple(&tuple);
        for probe in 0..buckets.len().min(64) {
            let position = hash.wrapping_add(probe) & (buckets.len() - 1);
            let bucket = &buckets[position];
            if bucket.matches_owner(v4, owner) {
                return Some(position);
            }
            if matches!(bucket, Bucket::Empty) {
                break;
            }
        }
        None
    }
}

// What a connection's segment and refresh read come first, `Connection`'s
// rule; at 224 bytes and 32-byte alignment, a slot's first 154 take three
// cache lines wherever it starts.
#[repr(C, align(32))]
pub(crate) struct Slot {
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5
    //# Note that a TCP implementation MUST keep track of whether a
    //# connection has reached SYN-RECEIVED state as the result of a passive
    //# OPEN or an active OPEN (MUST-11).
    pub(crate) listener: Option<ListenerId>,
    // Independent of accept-queue ownership: early accept must not free quota.
    fast_open_owner: Option<ListenerId>,
    // While the connection waits for memory (`memory_waiters`), when it
    // looks again whether its growth fits (`memory_throttled`).
    pub(crate) memory_retry: Option<Instant>,
    // Boxed, so a table of `max_connections` slots holds pointers rather
    // than ~10 KB connections, and a connection moves into and out of its
    // slot by pointer.
    pub(crate) connection: Box<Connection>,
    pub(crate) generation: u64,
    mark: u32,
    received_dscp: Option<u8>,
    pub(crate) ipv4_options: OutgoingIpv4Options,
    accepted_ready: bool,
    pub(crate) released: bool,
    closed_output_drained: bool,
    // The last refresh either found no output or queued the owner. A
    // selection that produced nothing removes the hint until a change
    // (including a read) asks the scheduler to try again.
    output_checked: bool,
    pub(crate) mapped: bool,
    // The connection's state was TIME-WAIT at its last refresh: counted in
    // `time_wait_connections`.
    time_wait: bool,
    hop_limit: u8,
    dscp: u8,
    received_ipv4_options: Option<Ipv4Options>,
    // Cold: read at TIME-WAIT, route setup and listener admission.
    // The application's SO_REUSEADDR, which its TIME-WAIT record keeps.
    reuse_address: bool,
    explicit_route: bool,
    receive_authority: Option<ListenerId>,
}

impl Slot {
    // Let the caller consume state and count directly. Passing StreamRead
    // or the read's scheduler update out of line needs a return buffer.
    #[inline(always)]
    fn read_with_state(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [u8],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
        update: &mut Option<ReadUpdate>,
    ) -> Result<StreamRead, EndpointError> {
        let connection = &self.connection;
        let state = connection.state();
        if matches!(state, State::SynSent | State::SynReceived) {
            return Ok(StreamRead::Connecting);
        }
        let terminal = state == State::Closed;
        let available = if terminal {
            connection.terminal_readable_bytes()
        } else {
            connection.open_readable_bytes()
        };
        if connection.would_wait_after_read(available, 0) && !reserved && connection.at_time(now) {
            return Ok(StreamRead::Empty);
        }
        let reason = connection.close_reason();
        let admitted = available != 0 && !out.is_empty();
        if let Some(timestamps) = timestamps
            && admitted
        {
            connection.peek_rx_timestamps_into(out.len().min(available), timestamps)?;
        }
        let result = if terminal {
            self.read_terminal(now, reserved, out).map(|len| (len, false))
        } else {
            self.read_open(now, reserved, out, available, admitted)
                .map(|(read, changes)| {
                    *update = Some(changes);
                    read
                })
                .map_err(EndpointError::Connection)
        };
        Ok(StreamRead::Read {
            state,
            available,
            reason,
            result,
        })
    }

    #[inline(always)]
    fn read_open(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [u8],
        available: usize,
        admitted: bool,
    ) -> Result<((usize, bool), ReadUpdate), Error> {
        let connection = &mut self.connection;
        // A successful open read takes min(available, out.len()). Neither a
        // clock advance nor receive tuning changes its input, state or FIN.
        let waiting = !reserved && connection.would_wait_after_read(available, out.len());
        let same_clock = connection.at_time(now);
        let quiet_clock = same_clock || connection.quiet_advance(now);
        if reserved {
            connection.forget_reserved_undo();
        } else if !same_clock {
            connection.update_time(now)?;
        }
        let (count, update, storage) = if admitted {
            connection.consume_stream(out)
        } else {
            connection.read_stream(out)?
        };
        connection.adjust_receive_space_if_due();
        let charge = connection.settle_receive_storage(storage);
        // A stream read can newly arm a window update or free a drained
        // deque. At the same clock, or after a clock advance that reviews
        // no timestamp and moves no deadline, it otherwise changes no
        // timer, event or managed progress. Keep the scheduler's live
        // output hint.
        let settled = quiet_clock
            && !update
            && !reserved
            && self.steady()
            && !self.connection.refresh_work();
        let update = ReadUpdate {
            charge,
            settled,
            output_checked: self.output_checked,
        };
        Ok(((count, waiting), update))
    }

    fn read_terminal(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [u8],
    ) -> Result<usize, EndpointError> {
        if !reserved {
            self.connection.update_time(now)?;
        }
        Ok(self.connection.read_terminal(out)?)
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
        let connection = &self.connection;
        let state = connection.state();
        if matches!(state, State::SynSent | State::SynReceived) {
            return Ok(StreamReadFrames::Connecting);
        }
        let terminal = state == State::Closed;
        let available = if terminal {
            connection.terminal_readable_bytes()
        } else {
            connection.open_readable_bytes()
        };
        if connection.would_wait_after_read(available, 0) && !reserved && connection.at_time(now) {
            return Ok(StreamReadFrames::Empty);
        }
        let reason = connection.close_reason();
        let admitted = available != 0 && !out.is_empty();
        if let Some(timestamps) = timestamps
            && admitted
        {
            let bytes = connection.peek_frames_bytes(out.len()).min(available);
            connection.peek_rx_timestamps_into(bytes, timestamps)?;
        }
        let result = if terminal {
            self.read_frames_terminal(now, reserved, out)
                .map(|(frames, len)| (frames, len, false))
        } else {
            self.read_frames_open(now, reserved, out, available, admitted)
                .map(|(read, changes)| {
                    *update = Some(changes);
                    read
                })
                .map_err(EndpointError::Connection)
        };
        Ok(StreamReadFrames::Read {
            state,
            available,
            reason,
            result,
        })
    }

    #[inline(always)]
    fn read_frames_open(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [Option<RxFrame>],
        available: usize,
        admitted: bool,
    ) -> Result<((usize, usize, bool), ReadUpdate), Error> {
        let connection = &mut self.connection;
        let same_clock = connection.at_time(now);
        let quiet_clock = same_clock || connection.quiet_advance(now);
        if reserved {
            connection.forget_reserved_undo();
        } else if !same_clock {
            connection.update_time(now)?;
        }
        let (frames, count, update, storage) = if admitted {
            connection.consume_frames_stream(out)
        } else {
            connection.read_frames_stream(out)?
        };
        let waiting = !reserved && connection.would_wait_after_read(available, count);
        connection.adjust_receive_space_if_due();
        let charge = connection.settle_receive_storage(storage);
        let settled = quiet_clock
            && !update
            && !reserved
            && self.steady()
            && !self.connection.refresh_work();
        let update = ReadUpdate {
            charge,
            settled,
            output_checked: self.output_checked,
        };
        Ok(((frames, count, waiting), update))
    }

    fn read_frames_terminal(
        &mut self,
        now: Instant,
        reserved: bool,
        out: &mut [Option<RxFrame>],
    ) -> Result<(usize, usize), EndpointError> {
        if !reserved {
            self.connection.update_time(now)?;
        }
        Ok(self.connection.read_frames_terminal(out)?)
    }

    fn application_events_pending(&self) -> bool {
        self.listener.is_none() && !self.released && self.connection.events_pending()
    }

    pub(crate) fn queue_output(&mut self, output: &mut ReadyQueue, index: usize) {
        self.output_checked = true;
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
        if needed {
            self.connection.delivered_sent_at()
        } else {
            None
        }
    }

    fn ip_header(&self) -> IpHeader {
        IpHeader {
            ip: self.connection.ip,
            hop_limit: self.hop_limit,
            dscp: self.dscp,
            ecn: self.connection.last_output_ecn(),
        }
    }

    fn transmit(&self, id: ConnectionId, len: usize) -> Transmit {
        let header = self.ip_header();
        Transmit {
            connection: Some(id),
            tx_timestamp: self
                .connection
                .last_output_range
                .map(|range| TxTimestampToken::new(id, range)),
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
            mark: self.mark,
        }
    }

    // Neither closed nor in TIME-WAIT, counted as it is, with no listener
    // handoff or Fast Open owner left: the state part of Endpoint::refresh
    // has nothing to do.
    fn steady(&self) -> bool {
        !matches!(self.connection.state(), State::Closed | State::TimeWait)
            && !self.time_wait
            && self.fast_open_owner.is_none()
            && (self.listener.is_none() || self.accepted_ready)
    }

    // The slot's next timer: the connection's, or the retry of a wait for
    // memory if that comes first.
    #[inline(always)]
    pub(crate) fn deadline(&self) -> Option<Instant> {
        match (self.connection.scheduled_deadline(), self.memory_retry) {
            (Some(deadline), Some(retry)) => Some(deadline.min(retry)),
            (deadline, retry) => deadline.or(retry),
        }
    }

    #[cfg(test)]
    fn reference_deadline(&self) -> Option<Instant> {
        self.connection
            .next_deadline()
            .into_iter()
            .chain(self.memory_retry)
            .min()
    }
}
// What a segment's tuple names: a connection slot or a TIME-WAIT record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Target {
    Connection(usize),
    TimeWait(u32),
}

// Only Endpoint can construct this invocation-scoped decision. It carries no
// retained key or permission; Connection still validates the crossing SYN.
pub(crate) struct CrossingSynAuthorization {
    early: bool,
    response: Option<wire::FastOpenCookie>,
}

impl CrossingSynAuthorization {
    pub(crate) fn consume(self) -> (bool, Option<wire::FastOpenCookie>) {
        (self.early, self.response)
    }
}

// Why passive admission refuses a SYN (`Endpoint::passive_refusal`).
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
    // The connection of its tuple may not be reopened: it still owes its
    // reset, or it is in TIME-WAIT and the SYN is not fresh (RFC 6191).
    TimeWait,
    // The listener's SYN queue (its half-open children) is full.
    SynQueue,
    // The listener's accept queue (its established, unaccepted children) is
    // full: Linux's ListenOverflows.
    AcceptQueue,
    // No connection slot for the connection.
    Resources,
    // No buffer budget for the connection's storage.
    Memory,
    // A tuple no connection may have (a zero port).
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
    // The send and receive sizes a setter locked (`set_listener_send_buffer`,
    // `set_listener_receive_buffer`): children take them locked, as a
    // child socket inherits its listener's sk_userlocks.
    buffer_locks: (bool, bool),
    application_timeout_us: Option<u64>,
    handshake_retransmission_limit: Option<NonZeroU8>,
    user_mss: Option<u16>,
    address: SocketAddr,
    // Present exactly for a link-local address of a managed Endpoint.
    zone: Option<ntcp_path::LinkId>,
    // The listen() backlog, Linux's sk_max_ack_backlog: it bounds the SYN
    // queue and the accept queue each.
    backlog: usize,
    // Every unaccepted child, half-open or established; `pending` the
    // established ones, in the order they joined the accept queue.
    children: Vec<ConnectionId>,
    pending: VecDeque<ConnectionId>,
    closing: bool,
}

impl Listener {
    // As Linux's inet_csk_reqsk_queue_is_full and sk_acceptq_is_full, a
    // queue is full once it holds more than the backlog, so a SYN or a
    // handshake's last ACK finding one entry fewer makes it backlog + 1.
    fn syn_queue_full(&self) -> bool {
        self.children.len() - self.pending.len() > self.backlog
    }

    fn accept_queue_full(&self) -> bool {
        self.pending.len() > self.backlog
    }

    fn reset_debt(&mut self, now: Instant) -> usize {
        if self.reset_debt_expiry.is_some_and(|expiry| now >= expiry) {
            self.reset_debt = 0;
            self.reset_debt_expiry = None;
        }
        self.reset_debt
    }
}

// An endpoint and its policy are bound to one ingress network context. Policies
// may select routes using the address pair and capture owned network state.
// Ambiguous overlapping ingress domains need separate endpoints, not implicit
// context guessing from addresses.
#[path = "endpoint_managed.rs"]
mod managed;
pub use managed::{
    ConfirmedProbe, CorrelatedPmtu, CorrelatedSegment, ManagedProgress, PendingPmtuApplied,
    PhysicalReceipt,
};
pub(crate) use managed::ManagedResults;

pub struct Endpoint {
    managed_context: Option<ntcp_path::ContextId>,
    factory_transaction: Option<crate::managed_path::FactoryTransaction>,
    #[cfg(feature = "packet-test-controls")]
    test_timestamp_default: Option<bool>,
    fast_open_cookie_policy: crate::fast_open::ServerCookieContext,
    fast_open_credentials: crate::fast_open::CredentialRegistry,
    fast_open_hmac_key: [u8; 32],
    fast_open_hmac_error: Option<Error>,
    fast_open: Option<crate::fast_open::FastOpen>,
    reservations: Vec<crate::output_reservation::OutputReservation>,
    // Reservation bookkeeping, kept in step with every change of a slot's
    // `current` or its `attempt` (`check_reservation_index`): the slot held
    // by each connection slot index and by the stateless lane, the number of
    // free slots, and the held slots without a current attempt.
    reservation_owners: Vec<Option<usize>>,
    stateless_reservation: Option<usize>,
    free_reservations: usize,
    unattempted_reservations: ReadyQueue,
    // The attempt and instant of the last `preflight_accept_transmit` that
    // found the attempt acceptable; `accept_transmit` consumes it (a Cell,
    // since a preflight reads only, and the Endpoint is !Sync anyway).
    preflighted: core::cell::Cell<Option<(crate::TransmitAttempt, Instant)>>,
    address_policy: AddressPolicy,
    pub(crate) config: EndpointConfig,
    shared_connection_config: crate::connection::SharedConfig,
    routes: Vec<(IpAddr, crate::RoutePolicy)>,
    // HMAC-SHA256 keyed with the endpoint's secret, before any input: the
    // key's inner and outer pad blocks are hashed once here, not again for
    // every digest (two per connection: its ISN and its TSval offset).
    keyed: Hmac<Sha256>,
    // SipHash key of the connection-table hash (`hash`), derived from the
    // secret.
    lookup_key: [u8; 16],
    pub(crate) now: Instant,
    // Kept adjacent to `now` so `Endpoint::clock` / `refresh_in_turn` /
    // `fast_path_ensure_cold_slot` never pull an extra cache line on the normal path.
    pub(crate) fast_path_active: usize,
    pub(crate) fast_path_egress_armed: usize,
    pub(crate) fast_path_sync_pending: usize,
    timestamp_jump: u64,
    isn_clock: u32,
    pub(crate) fast_path_live: u32,
    last_isn_time: Instant,
    pub(crate) slots: Vec<Option<Slot>>,
    // The occupied `slots`, for counts over live connections.
    occupied: ReadyQueue,
    free: Vec<ConnectionId>,
    listeners: Vec<Option<Listener>>,
    listener_generations: Vec<u64>,
    tuples: TupleTable,
    pub(crate) output: ReadyQueue,
    events: ReadyQueue,
    advice: ReadyQueue,
    cleanup: ReadyQueue,
    // Managed connections that hold results to publish, since
    // `next_progress` last gave them.
    progress: ReadyQueue,
    // Each slot's SND.UNA when its transmission last took a neighbour
    // confirmation: one is pending while SND.UNA differs, Linux's
    // sk_dst_pending_confirm (`take_neighbor_confirmation`).
    progress_una: Vec<u32>,
    // Connections whose write found its storage growth refused for memory,
    // oldest first, each once: memory coming back wakes them in this order
    // while what each needs fits (`wake_memory_waiters`). Preallocated with
    // a link per slot, so a refusal never allocates and a wake visits only
    // the connections it wakes and the first it cannot.
    memory_waiters: ReadyQueue,
    // Draws for the waiters' random retry delays (`memory_retry_delay`).
    memory_retry_draws: u64,
    // `memory_counters`.
    memory_throttled_writes: u64,
    memory_refused_opens: u64,
    memory_refused_growths: u64,
    // MemoryCounters::ledger_split_refusals, taken from connections at
    // their refresh and reclaim.
    ledger_split_refusals: u64,
    pub(crate) deadlines: SocketWheel,
    timer_turn: TimerTurn,
    // The owner's timer wheel geometry: how far ahead a timer may be set.
    timer_wheel: crate::TimerWheelGeometry,
    // The owner's timer wheel: TIME-WAIT records' timers.
    wheel: crate::wheel::Wheel,
    reclaimed: u64,
    // The last `max_connections` reclaimed connections, the one counted
    // `n` (from 0) at `n % max_connections`: `reclaimed_since`.
    reclaims: Vec<ConnectionId>,
    // `listen_overflows`, `listen_drops` and `time_wait_connections`, the
    // last for connections; records count themselves.
    listen_overflows: u64,
    listen_drops: u64,
    // `checksum_errors`.
    checksum_errors: u64,
    time_wait_slots: usize,
    time_wait: crate::time_wait::TimeWaitTable,
    // Released connections that closed without TIME-WAIT because the table
    // was full (Linux's TCPTimeWaitOverflow).
    time_wait_overflows: u64,
    // `loss_counters`: what connections counted, taken at their refresh or
    // reclaim.
    loss_counters: crate::LossCounters,
    // Stateless replies: addresses, header, IPv4 options, timestamp echo and,
    // when a managed provider stated it at queueing, the complete IP header
    // length (extensions included) of the IPv6 path the reply leaves on (a
    // managed drain states it again for the path selected then), and
    // the arrival link of the input that caused it when one of its addresses
    // is IPv6 link-local (the only link the reply may leave on).
    #[allow(clippy::type_complexity)]
    control: VecDeque<(
        IpMetadata,
        Header,
        OutgoingIpv4Options,
        Option<u32>,
        Option<u16>,
        Option<ntcp_path::LinkId>,
    )>,
    // Stateless replies discarded because even their minimal form could not
    // fit the path: dropped once, never retried.
    oversized_control: u64,
    // Scoped stateless replies whose link was gone before they drained.
    undeliverable_control: u64,
    // Every segment and reply this Endpoint discarded, by reason.
    drops: crate::DropRecorder,
    // `set_local_transmit_refusals`.
    local_refusals: bool,
    passive_errors: VecDeque<(ListenerId, Tuple, crate::NetworkError)>,
    control_epoch: Instant,
    control_count: usize,
    control_turn: bool,
    // The bytes charged against max_buffer_bytes and the pressure state.
    budget: crate::memory::Budget,
    // Of them, the embedding's (`set_embedding_charge`).
    embedding_charge: usize,
    // ponytail: conservative FIFO loss retention until eviction; add path-qualified
    // aging only when measured deployment behavior warrants it.
    setup_loss_cache: VecDeque<(IpAddr, IpAddr, Option<ntcp_path::LinkId>)>,
    // What the connections' receive memory rules did (MemoryCounters).
    receive_memory: crate::memory::ReceiveMemoryEvents,
    // The frame `input_frame` is processing, except while its connection's
    // input has it lent (`input_admitted`) or after its receive queue kept
    // it: the segment borrows its bytes until that input returns.
    ingress: Option<RxFrame>,
    // Per-owner shared transmit chunk pool and its last settled budget charge.
    pub(crate) tx_pool: TxPool,
    tx_pool_charged: usize,
    // The bytes of the frame `input_frame` is processing, for the check
    // that no connection holding it is reclaimed before the input returns.
    #[cfg(debug_assertions)]
    ingress_bytes: Option<core::ops::Range<usize>>,
    // Tier A/B 1-CL (64 B) RPC fast-path parallel slab, cold anchor metadata,
    // and 4-way SIMD demux table (placed at tail so normal-path hot fields keep
    // compact leading cache lines).
    pub(crate) hot_fast_path: Vec<crate::HotFastPathConn>,
    pub(crate) fast_path_cold_meta: Vec<crate::fast_path::FastPathSlotMeta>,
    pub(crate) fast_path_demux: crate::FastPathDemuxTable,
    pub(crate) fast_path_rto_min_16us: u16,
    pub(crate) fast_path_max_flight_payload: u16,
    pub(crate) fast_path_has_pmtud: bool,
    pub(crate) fast_path_has_pacing: bool,
    pub(crate) fast_path_ack_floor_quarter_us: u32,
    pub(crate) fast_path_rx_frame_truesize: u32,
    pub(crate) fast_path_diag: crate::fast_path::FastPathEndpointDiag,
}

// A member of shared buffer memory that goes leaves its group
// (`Endpoint::leave_buffer_memory`).
impl Drop for Endpoint {
    fn drop(&mut self) {
        for slot in &mut self.reservations {
            slot.clear(&mut self.tx_pool);
        }
        for slot in self.slots.iter_mut().flatten() {
            slot.connection.release_send_chunks(&mut self.tx_pool);
        }
        self.tx_pool.release_tail();
        debug_assert_eq!(
            self.tx_pool.live(),
            0,
            "Endpoint dropped with live TxPool ChunkRefs"
        );
        self.budget.leave_group(self.now);
    }
}

fn keyed_mac(secret: &[u8; 32], domain: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts a 32-byte key");
    mac.update(domain);
    mac
}

// Family-tagged addresses and ports, then the link identity of a scoped
// tuple: the input of the tuple digests and of the lookup hash.
fn encode_tuple(scoped: ScopedTuple, mut write: impl FnMut(&[u8])) {
    let tuple = scoped.tuple();
    for address in [tuple.local, tuple.remote] {
        match address.ip() {
            IpAddr::V4(ip) => {
                write(&[4]);
                write(&ip.octets());
            }
            IpAddr::V6(ip) => {
                write(&[6]);
                write(&ip.octets());
            }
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
    result
        .try_reserve_exact(capacity)
        .map_err(|_| Error::NoMemory)?;
    Ok(result)
}

fn supported_socket(address: SocketAddr) -> bool {
    !matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0)
}

fn unzoned_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(ip) if ip.is_unicast_link_local())
}

// The subject of a received TCP segment `bytes` between `ip`'s addresses:
// its ports, when the header holds them.
fn received_subject(ip: IpMetadata, bytes: &[u8]) -> crate::DropSubject {
    match bytes.get(..4) {
        Some(ports) => crate::DropSubject::Transport {
            protocol: 6,
            source: SocketAddr::new(ip.source, u16::from_be_bytes([ports[0], ports[1]])),
            destination: SocketAddr::new(ip.destination, u16::from_be_bytes([ports[2], ports[3]])),
        },
        None => crate::DropSubject::Ip {
            source: ip.source,
            destination: ip.destination,
            protocol: 6,
        },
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
    /// The most payload references a shared-output packet carries, and the
    /// most spans a connection's shared payload holds apart: Linux's IOV_MAX
    /// (UIO_MAXIOV), the most buffers one writev/sendmsg takes.
    pub const MAX_SHARED_SEGMENTS: usize = 1024;

    // The caller must supply a confidential, unpredictable 32-byte key from an
    // initialized CSPRNG. The required callback captures authoritative network
    // context for this endpoint; the endpoint cannot prove the caller's policy true.
    pub fn new<F: Fn(AddressValidation) -> bool + 'static>(
        config: EndpointConfig,
        secret: [u8; 32],
        now: Instant,
        address_policy: F,
    ) -> Result<Self, EndpointError> {
        Self::with_policy(
            config,
            secret,
            now,
            AddressPolicy::Callback(Box::new(address_policy)),
        )
    }

    /// An endpoint whose binds, opens, incoming destinations and route
    /// sources are restricted to one local address throughout its life.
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
            // ponytail: reserve all 40 IPv4 option bytes; per-packet budgeting can reclaim slack later.
            config.connection.send_ip_payload_limit = config
                .connection
                .send_ip_payload_limit
                .min(65515)
                .checked_sub(40)
                .filter(|&budget| budget >= config.connection.minimum_send_budget())
                .ok_or(Error::InvalidArgument)?;
        }
        let mut setup_loss_cache = VecDeque::new();
        setup_loss_cache
            .try_reserve_exact(config.max_setup_cache_entries)
            .map_err(|_| Error::NoMemory)?;
        let count = config.max_connections;
        let listeners_count = config.max_listeners;
        let event_capacity = count
            .checked_add(listeners_count)
            .ok_or(EndpointError::LimitReached)?;
        config.validate_preallocation()?;
        let budget = crate::memory::Budget::new();
        let mut slots = reserved_vec(count)?;
        slots.resize_with(count, || None);
        let mut hot_fast_path = reserved_vec(count)?;
        hot_fast_path.resize(count, crate::HotFastPathConn::default());
        let mut fast_path_cold_meta = reserved_vec(count)?;
        fast_path_cold_meta.resize(count, crate::fast_path::FastPathSlotMeta::default());
        let lookup_key: [u8; 16] = keyed_mac(&secret, b"ntcp lookup key")
            .finalize()
            .into_bytes()[..16]
            .try_into()
            .unwrap();
        let fast_path_demux_seed = u64::from_ne_bytes(lookup_key[..8].try_into().unwrap());
        let fast_path_demux = crate::FastPathDemuxTable::try_new(count.saturating_mul(2), fast_path_demux_seed)?;
        let fast_path_rto_min_16us = (config.connection.rto_min_us / 16)
            .min(u64::from(u16::MAX))
            .max(1) as u16;
        let fast_path_ack_floor_quarter_us = if config.connection.adaptive_ack {
            (config.connection.delayed_ack_us.min(40_000) / 4) as u32
        } else {
            0
        };
        let fast_path_has_pmtud = config.connection.pmtud.is_some();
        let fast_path_has_pacing = config.connection.pacing.is_some();
        let mut free = reserved_vec(count)?;
        free.extend((0..count).rev().map(|slot| ConnectionId {
            slot,
            generation: 1,
        }));
        let mut reclaims = reserved_vec(count)?;
        reclaims.resize(
            count,
            ConnectionId {
                slot: 0,
                generation: 0,
            },
        );
        let mut listeners = reserved_vec(listeners_count)?;
        listeners.resize_with(listeners_count, || None);
        let mut listener_generations = reserved_vec(listeners_count)?;
        listener_generations.resize(listeners_count, 1);
        let mut control = VecDeque::new();
        control
            .try_reserve_exact(config.max_control_packets)
            .map_err(|_| Error::NoMemory)?;
        let mut passive_errors = VecDeque::new();
        passive_errors
            .try_reserve_exact(count)
            .map_err(|_| Error::NoMemory)?;
        Ok(Self {
            managed_context: None,
            factory_transaction: None,
            #[cfg(feature = "packet-test-controls")]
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
            free_reservations: 0,
            unattempted_reservations: ReadyQueue::new(0).map_err(|_| Error::NoMemory)?,
            preflighted: core::cell::Cell::new(None),
            address_policy,
            passive_errors,
            tuples: TupleTable::new(
                count,
                u64::from_le_bytes(lookup_key[0..8].try_into().unwrap())
                    ^ u64::from_le_bytes(lookup_key[8..16].try_into().unwrap()),
            )?,
            occupied: ReadyQueue::new(count).map_err(|_| Error::NoMemory)?,
            output: ReadyQueue::new(count).map_err(|_| Error::NoMemory)?,
            advice: ReadyQueue::new(count).map_err(|_| Error::NoMemory)?,
            events: ReadyQueue::new(event_capacity).map_err(|_| Error::NoMemory)?,
            cleanup: ReadyQueue::new(listeners_count).map_err(|_| Error::NoMemory)?,
            progress: ReadyQueue::new(count).map_err(|_| Error::NoMemory)?,
            memory_waiters: ReadyQueue::new(count).map_err(|_| Error::NoMemory)?,
            memory_retry_draws: 0,
            memory_throttled_writes: 0,
            memory_refused_opens: 0,
            memory_refused_growths: 0,
            ledger_split_refusals: 0,
            progress_una: {
                let mut una = reserved_vec(count)?;
                una.resize(count, 0);
                una
            },
            deadlines: {
                let mut wheel =
                    SocketWheel::new(count, config.timer_wheel_geometry()?)
                        .map_err(|_| Error::NoMemory)?;
                wheel.forward(now);
                wheel
            },
            timer_turn: TimerTurn::Outside,
            timer_wheel: config.timer_wheel_geometry()?,
            wheel: {
                let mut wheel = crate::wheel::Wheel::new(config.timer_wheel_geometry()?)
                    .map_err(|_| Error::NoMemory)?;
                wheel.forward(now);
                wheel
            },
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
            keyed: Hmac::<Sha256>::new_from_slice(&secret).expect("HMAC accepts a 32-byte key"),
            setup_loss_cache,
            now,
            last_isn_time: now,
            slots,
            hot_fast_path,
            fast_path_cold_meta,
            fast_path_demux,
            fast_path_active: 0,
            fast_path_egress_armed: 0,
            fast_path_sync_pending: 0,
            fast_path_live: 0,
            fast_path_rto_min_16us,
            fast_path_max_flight_payload: crate::fast_path::FAST_PATH_RETX_SLOT_BYTES,
            fast_path_has_pmtud,
            fast_path_has_pacing,
            fast_path_ack_floor_quarter_us,
            fast_path_rx_frame_truesize: 0,
            fast_path_diag: crate::fast_path::FastPathEndpointDiag::default(),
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
            ingress: None,
            tx_pool: TxPool::heap_default(),
            tx_pool_charged: 0,
            #[cfg(debug_assertions)]
            ingress_bytes: None,
            receive_memory: crate::memory::ReceiveMemoryEvents::default(),
        })
    }

    /// Resolved destination policy snapshot; no route lookup or clock mutation.
    pub fn destination_route(&self, destination: IpAddr) -> Option<crate::RoutePolicy> {
        self.routes
            .iter()
            .find(|(ip, _)| *ip == destination)
            .map(|(_, policy)| *policy)
    }

    /// Update caller-owned same-path parameters for one destination. Creation
    /// hints apply only to future active/passive children. A changed MTU ceiling
    /// applies to all matching retained connections, atomically after preflight.
    /// This is not an OS route table or a notification of a different path.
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
        if policy.is_some()
            && index.is_none()
            && self.routes.len() == self.config.max_route_policies
        {
            return Err(EndpointError::LimitReached);
        }
        let old = self
            .destination_route(destination)
            .unwrap_or_default()
            .route_mtu(&self.config.connection);
        let new = policy
            .unwrap_or_default()
            .route_mtu(&self.config.connection);
        if old != new {
            for (index, slot) in self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| slot.as_ref().map(|s| (index, s)))
            {
                if slot.connection.tuple().remote.ip() == destination {
                    self.reject_if_output_reserved(self.id(index))?;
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
                if self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.connection.tuple().remote.ip() == destination)
                {
                    self.slots[i]
                        .as_mut()
                        .unwrap()
                        .connection
                        .set_route_mtu(now, new)?;
                    self.refresh(i);
                }
            }
        }
        match (index, policy) {
            (Some(i), Some(policy)) => self.routes[i].1 = policy,
            (None, Some(policy)) => self.routes.push((destination, policy)),
            (Some(i), None) => {
                self.routes.swap_remove(i);
            }
            (None, None) => (),
        }
        Ok(())
    }

    /// Whether `route`, the return route reversed from a received datagram,
    /// may carry a reply from `local` to `remote`: every hop passes the base
    /// address checks and the `AddressValidation::Route` policy, as for the
    /// return route of a received TCP segment.
    pub fn admits_return_route(&self, local: IpAddr, remote: IpAddr, route: &SourceRoute) -> bool {
        route
            .hops()
            .iter()
            .all(|&hop| self.valid_route(local, remote, hop.into()))
    }

    fn valid_route(&self, source: IpAddr, destination: IpAddr, hop: IpAddr) -> bool {
        valid_address(source)
            && valid_address(destination)
            && valid_address(hop)
            && self.address_policy.allows(AddressValidation::Route {
                source,
                destination,
                hop,
            })
    }

    // Test-only per-network-context configuration control.
    // Existing connections own their configuration and are never changed here.
    #[cfg(feature = "packet-test-controls")]
    pub fn packet_test_timestamp_default(&mut self, enabled: bool) {
        self.test_timestamp_default = Some(enabled);
    }

    fn new_connection_timestamps(&self) -> bool {
        #[cfg(feature = "packet-test-controls")]
        if let Some(enabled) = self.test_timestamp_default {
            return enabled;
        }
        self.config.connection.timestamps
    }

    fn timestamp_clock_required(&self) -> bool {
        #[cfg(feature = "packet-test-controls")]
        if self.test_timestamp_default.is_some() {
            // Never weaken ambiguity checks for any previously created connection.
            return true;
        }
        self.config.connection.timestamps
    }

    //= https://www.rfc-editor.org/rfc/rfc6191#section-1
    //= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
    //# For the purpose of PAWS, the timestamps sent on a connection are
    //# required to be monotonically increasing.
    #[inline]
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
        let granularity = self.config.connection.timestamp_granularity;
        let timebase = self.config.connection.timebase;
        if self.timestamp_clock_required()
            && granularity.tick_in(now, timebase) - granularity.tick_in(self.now, timebase)
                >= 1 << 31
        {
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

    /// One clock sample whose advance includes `suspended` ticks that the
    /// clock provider measured as suspended. Such a jump may reach the
    /// timestamp half-range without being ambiguous; only the time left after
    /// the suspend is checked, and no intermediate sample is manufactured.
    /// Every connection stops sampling RTT across the gap. One whose next
    /// TSval would appear older to a peer that may still hold TS.Recent ends
    /// with a timeout error, sending nothing; with output reserved, once the
    /// reservation is settled. Fails without effect when the sample goes back
    /// or `suspended` exceeds its advance.
    pub fn resume(&mut self, now: Instant, suspended: Instant) -> Result<(), EndpointError> {
        let advance = now
            .checked_sub(self.now)
            .ok_or(Error::TimeWentBackwards)?;
        if suspended > advance {
            return Err(Error::InvalidArgument.into());
        }
        self.check_clock(now - suspended)?;
        let mut stale = Vec::new();
        stale
            .try_reserve_exact(self.time_wait.len())
            .map_err(|_| Error::NoMemory)?;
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
        // A TIME-WAIT record whose next TSval would look older ends as its
        // connection would, without output.
        stale.extend(self.time_wait.indices().filter(|&index| {
            self.time_wait
                .record(index)
                .timestamp_appears_older(now, &self.config.connection)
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

    // HMAC secrecy depends on the embedding supplying an unpredictable secret.
    // A scoped identity appends its complete link identity after the
    // unscoped encoding, so unscoped digests keep their exact bytes and the
    // same link-local pair on two links (or a recycled link) never shares an
    // ISN, timestamp offset or lookup position.
    fn digest(&self, domain: &[u8], scoped: ScopedTuple) -> [u8; 32] {
        let mut mac = self.keyed.clone();
        mac.update(domain);
        encode_tuple(scoped, |bytes| mac.update(bytes));
        mac.finalize().into_bytes().into()
    }
    // The connection-table hash runs for every segment, so it is a keyed
    // SipHash-1-3 of the digest's tuple encoding, not an HMAC. Its key is
    // secret-derived and the hash never leaves the endpoint: hostile tuples
    // cannot be chosen to collide, and the probe budget bounds the rest.
    // The encoding is gathered on the stack and written once: SipHash
    // streams its input, so one write of the concatenation hashes exactly
    // what a write per field did, without a call per field.
    fn hash(&self, tuple: ScopedTuple) -> usize {
        use core::hash::Hasher;
        // Two family-tagged IPv6 addresses with ports, then a zone.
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
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //= reason=isn adds the four-microsecond clock to the tuple-and-secret HMAC below.
    //# A TCP implementation MUST use the above type of "clock" for clock-
    //# driven selection of initial sequence numbers (MUST-8), and SHOULD
    //# generate its initial sequence numbers with the expression:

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
        let ticks = (self.now / self.config.connection.timebase.ticks_from_us(4))
            .saturating_sub(self.last_isn_time / self.config.connection.timebase.ticks_from_us(4))
            .max(1);
        self.isn_clock = self.isn_clock.wrapping_add(ticks as u32);
        self.last_isn_time = self.now;
        u32::from_be_bytes(tag[..4].try_into().unwrap()).wrapping_add(self.isn_clock)
    }
    // A connection's TSval offset: a keyed function of its tuple alone, the
    // ISN's PRF under another domain (RFC 7323 section 5.4), as Linux draws
    // it from the addresses and ports under net_secret
    // (secure_tcp_seq_and_ts_off). Every incarnation of a tuple shares it,
    // so a peer's TIME-WAIT and PAWS see one timestamp clock across them,
    // while an off-path host learns nothing of another tuple's offset.
    fn timestamp_offset(&self, tuple: ScopedTuple) -> u32 {
        let tag = self.digest(b"ntcp timestamp offset", tuple);
        u32::from_be_bytes(tag[..4].try_into().unwrap())
    }
    pub(crate) fn id(&self, slot: usize) -> ConnectionId {
        ConnectionId {
            slot,
            generation: self.slots[slot].as_ref().expect("connection ID of a live slot").generation,
        }
    }
    // Internal output ownership outlives application release, but not generation reuse.
    fn retained_slot(&self, id: ConnectionId) -> Result<&Slot, EndpointError> {
        id.retained_slot(&self.slots)
    }
    fn retained_slot_mut(&mut self, id: ConnectionId) -> Result<&mut Slot, EndpointError> {
        id.retained_slot_mut(&mut self.slots)
    }
    fn slot(&self, id: ConnectionId) -> Result<&Slot, EndpointError> {
        let slot = self.retained_slot(id)?;
        if slot.released {
            return Err(EndpointError::InvalidHandle);
        }
        Ok(slot)
    }
    fn slot_mut(&mut self, id: ConnectionId) -> Result<&mut Slot, EndpointError> {
        self.access_slot(id, false)
    }

    // An application call may invalidate the undo state of a held departure.
    // Reserved owners keep their selection time until the backend responds.
    fn access_slot(
        &mut self,
        id: ConnectionId,
        invalidate_undo: bool,
    ) -> Result<&mut Slot, EndpointError> {
        self.fast_path_ensure_cold_slot_with_reason(
            id.slot,
            crate::FastPathExitReason::EndpointColdControl,
        );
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
            let publish = self.timer_turn != TimerTurn::Owner(id)
                && !slot.connection.quiet_advance(now);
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
        self.listeners[id.slot]
            .as_ref()
            .filter(|listener| !listener.closing)
            .ok_or(EndpointError::InvalidHandle)
    }

    /// Validate an explicit local receive authority independently of its port.
    /// Selection grants no early-data permission and reserves no pending quota.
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
        let mut decision = CrossingSynAuthorization {
            early: false,
            response: None,
        };
        if self
            .validate_fast_open_receive_authority(listener, tuple.local.ip())
            .is_err()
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
        let policy = record
            .fast_open_cookie_policy
            .as_ref()
            .unwrap_or(&self.fast_open_cookie_policy);
        let early = |slot: &&Slot| {
            slot.fast_open_owner == Some(listener)
                && !slot.connection.handshake_complete()
                && slot.connection.state() != State::Closed
        };
        let pending = self
            .occupied
            .iter()
            .filter_map(|index| self.slots[index].as_ref())
            .filter(early)
            .count();
        // The full scan `occupied` replaces, for debug builds.
        debug_assert_eq!(pending, self.slots.iter().flatten().filter(early).count());
        let valid = !protected
            && syn.options.fast_open.is_some_and(|cookie| {
                policy.valid_in(
                    &self.fast_open_credentials,
                    self.now,
                    tuple.local.ip(),
                    tuple.remote.ip(),
                    scoped.zone,
                    cookie,
                )
            });
        let application_authorized = protected
            && (syn.options.fast_open.is_some()
                || !syn.payload.is_empty()
                || syn.header.flags & wire::FIN != 0);
        //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2
        //= reason=Pending children plus reset debt constrain both authorization modes before admitting a new early child.
        //# If this variable goes over a preset system limit, the server MUST disable TFO for all new connection requests until PendingFastOpenRequests drops below the system limit.
        let accept_syn_data =
            (valid || application_authorized) && pending.saturating_add(debt) < limit;
        decision.early = accept_syn_data;
        if !protected
            && syn.options.fast_open.is_some()
            && (!valid || policy.policy().refresh_valid_cookie())
        {
            decision.response = policy.issue_in(
                &self.fast_open_credentials,
                self.now,
                tuple.local.ip(),
                tuple.remote.ip(),
                scoped.zone,
            );
        }
        decision
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# Every passive OPEN call either creates a new connection record in
    //# LISTEN state, or it returns an error; it MUST NOT affect any
    //# previously created connection record (MUST-41).
    /// `backlog` is Linux's listen() backlog after its somaxconn clamp
    /// (sk_max_ack_backlog), at most `max_connections`. It bounds the
    /// listener's SYN queue, its half-open children, and its accept queue,
    /// its established children not yet accepted, each to `backlog + 1`, as
    /// Linux does: a SYN finding either full is dropped, and so is the last
    /// ACK of a handshake finding the accept queue full, its child left in
    /// SYN-RECEIVED to retransmit the SYN-ACK.
    pub fn listen(
        &mut self,
        address: SocketAddr,
        backlog: usize,
    ) -> Result<ListenerId, EndpointError> {
        self.listen_scoped(address, None, backlog)
    }

    /// `listen` on a link-local address of a managed Endpoint, which names
    /// its link: exactly that address and zone beats the family wildcard,
    /// and identical link-local addresses on different links listen
    /// independently. An unscoped wildcard listener accepts on every link,
    /// each child carrying its arrival link's zone.
    pub fn listen_scoped(
        &mut self,
        address: SocketAddr,
        zone: Option<ntcp_path::LinkId>,
        backlog: usize,
    ) -> Result<ListenerId, EndpointError> {
        // A raw Endpoint's link-local listener stays unscoped; a managed one
        // needs the zone its arrivals carry.
        let scoped = crate::connection::link_local(address.ip())
            && (zone.is_some() || self.managed_context.is_some());
        if !supported_socket(address)
            || scoped != zone.is_some()
            || zone.is_some_and(|zone| Some(zone.context()) != self.managed_context)
        {
            return Err(EndpointError::InvalidAddress);
        }
        if address.port() == 0
            || (!address.ip().is_unspecified() && !valid_address(address.ip()))
            || !self.address_policy.allows(AddressValidation::Bind {
                local: address.ip(),
            })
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
            .any(|listener| listener.address == address && listener.zone == zone)
        {
            return Err(EndpointError::AddressInUse);
        }
        let slot = self
            .listeners
            .iter()
            .enumerate()
            .position(|(i, l)| l.is_none() && self.listener_generations[i] != u64::MAX)
            .ok_or(EndpointError::LimitReached)?;
        // Both queues full; a child is a connection, so no more than
        // max_connections in all. Only TIME-WAIT reopens, which skip the SYN
        // queue's bound as in Linux, reserve beyond (`reopen_time_wait`).
        let children = reserved_vec((2 * (backlog + 1)).min(self.config.max_connections))?;
        let mut pending = VecDeque::new();
        pending
            .try_reserve_exact(backlog + 1)
            .map_err(|_| Error::NoMemory)?;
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
            address,
            zone,
            backlog,
            children,
            pending,
            closing: false,
        });
        Ok(ListenerId {
            slot,
            generation: self.listener_generations[slot],
        })
    }

    pub fn close_listener(&mut self, id: ListenerId) -> Result<(), EndpointError> {
        if self
            .listener(id)?
            .children
            .iter()
            .any(|&child| self.is_output_reserved(child))
        {
            return Err(EndpointError::OutputReserved);
        }
        self.listeners[id.slot].as_mut().unwrap().closing = true;
        self.events.remove(self.config.max_connections + id.slot);
        self.cleanup.push(id.slot);
        Ok(())
    }

    fn cleanup_one(&mut self) {
        let Some(index) = self.cleanup.pop() else {
            return;
        };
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
        let child = self.listeners[index].as_mut().unwrap().children.pop();
        if let Some(id) = child {
            if self.retained_slot(id).is_ok() {
                // Listener shutdown explicitly abandons unaccepted children.
                self.slots[id.slot].as_mut().unwrap().listener = None;
                self.slots[id.slot].as_mut().unwrap().connection.abort();
                self.slots[id.slot].as_mut().unwrap().released = true;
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

    // Scoped to the embedding policy's bound network; base invalid addresses cannot be allowed.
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

    // A zone is authority of this Endpoint's managed network context; a raw
    // Endpoint has none, so its tuples are unscoped.
    fn admits_zone(&self, scoped: ScopedTuple) -> bool {
        scoped
            .zone
            .is_none_or(|zone| Some(zone.context()) == self.managed_context)
    }

    // A tuple's identity in the current operation: the zone of the managed
    // factory transaction constructing it. Raw tuples carry no link
    // authority and are unscoped.
    fn scoped(&self, tuple: Tuple) -> ScopedTuple {
        match self.factory_transaction {
            Some(transaction) if transaction.request.tuple == tuple => ScopedTuple {
                tuple,
                zone: transaction.request.zone,
            },
            _ => ScopedTuple::unscoped(tuple),
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.1
    //= reason=Duplicate tuple admission fails without replacing the existing record; independent listener remains legal.
    //# Return "error: connection already exists".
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

    // Room for a connection: a slot (LimitReached) and its charge at open
    // within the budget (NoMemory).
    fn room_for(&self) -> Result<(), EndpointError> {
        if self.free.is_empty() {
            return Err(EndpointError::LimitReached);
        }
        if Connection::open_bytes(usize::from(self.config.connection.mss))
            .is_none_or(|charge| charge > self.buffer_room())
        {
            return Err(Error::NoMemory.into());
        }
        Ok(())
    }

    // Remaining endpoint buffer budget, before any caller-specific credit:
    // its own, or its group's as it sees it.
    pub(crate) fn buffer_room(&self) -> usize {
        self.budget
            .high(self.config.max_buffer_bytes)
            .saturating_sub(self.budget.allocated())
    }

    // The thresholds in force: the group's for a member of shared buffer
    // memory (`share_buffer_memory`), else the configuration's.
    fn memory(&self) -> crate::BufferMemory {
        self.budget.memory(self.config.buffer_memory())
    }

    #[inline]
    pub(crate) fn fast_path_send_expand_allowed(&self) -> bool {
        !self.budget.under_pressure() && self.budget.allocated() < self.memory().low
    }

    /// Whether the endpoint's buffer memory budget can accommodate `copy_bytes`
    /// of fast-path buffered TX without exceeding `BufferMemory::high` (including
    /// any cold `TxPool` chunk allocation needed on handoff).
    #[inline]
    pub fn fast_path_tx_memory_ok(&self, copy_bytes: usize) -> bool {
        !self.budget.under_pressure() && self.tx_pool.growth_bytes(copy_bytes) <= self.buffer_room()
    }

    // Charge `bytes` to the budget.
    fn charge(&mut self, bytes: usize) {
        let memory = self.memory();
        self.budget.raise(bytes, self.now, memory);
        if self.budget.under_pressure() {
            self.fast_path_check_memory_pressure();
        }
    }

    // Return `bytes` to the budget. Every return wakes the writers waiting
    // for memory (`wake_memory_waiters`): a connection's storage released,
    // reclaimed or shrunk, and the end of pressure, which lets the writers
    // pressure held back grow again. A wake visits only the waiters it
    // wakes and one more, so a return with none waiting costs one check.
    fn uncharge(&mut self, bytes: usize) {
        self.budget
            .reduce(bytes, self.now, self.config.buffer_memory().low);
        self.wake_memory_waiters();
    }

    // Storage charged `old` bytes now holds `new`. A return also wakes the
    // FIFO, which may visit the owner of the storage as well as other slots.
    pub(crate) fn recharge(&mut self, old: usize, new: usize) {
        if Self::adjust_charge(&mut self.budget, &self.config, self.now, old, new) {
            self.wake_memory_waiters();
        } else if new > old && self.budget.under_pressure() {
            self.fast_path_check_memory_pressure();
        }
    }

    fn adjust_charge(
        budget: &mut crate::memory::Budget,
        config: &EndpointConfig,
        now: Instant,
        old: usize,
        new: usize,
    ) -> bool {
        if new > old {
            let memory = budget.memory(config.buffer_memory());
            budget.raise(new - old, now, memory);
        } else if new < old {
            budget.reduce(old - new, now, config.buffer_memory().low);
            return true;
        }
        false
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
        syn: Option<&wire::Segment<'_>>,
    ) -> Result<Box<Connection>, Error> {
        self.new_connection_with_buffers(
            tuple,
            iss,
            syn,
            (
                self.config.connection.send_capacity,
                self.config.connection.receive_capacity,
            ),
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
        syn: Option<&wire::Segment<'_>>,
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
        syn: Option<&wire::Segment<'_>>,
        options: ActiveOpenOptions,
        locks: (bool, bool),
        rx_ranges: usize,
        timestamps: RxPacketTimestamps,
        receive_authority: Option<ListenerId>,
    ) -> Result<Box<Connection>, Error> {
        options.validate()?;
        // Managed mode requires a live provisional path before allocation,
        // TFO authorization or controller/initial PMTU construction.
        let (managed_path, receive_capability) = match self.managed_context {
            Some(context) => {
                let transaction = self.factory_transaction.ok_or(Error::InvalidState)?;
                if transaction.request.tuple != tuple
                    || transaction.inserted.is_some()
                    || !crate::managed_path::valid_prepared(context, transaction.request, transaction.prepared)
                    || !crate::managed_path::valid_receive(context, transaction.request, transaction.receive)
                {
                    return Err(Error::InvalidState);
                }
                (Some(transaction.prepared), Some(transaction.receive))
            }
            None => (None, None),
        };
        let initial_ip_header_len = if let Some(transaction) = self.factory_transaction {
            if let (IpAddr::V4(source), IpAddr::V4(destination)) =
                (tuple.local.ip(), tuple.remote.ip())
            {
                Some(
                    20 + transaction
                        .request
                        .ipv4_options
                        .encode(source, destination, 0, &mut [0; 40])
                        .map_err(|_| Error::InvalidArgument)?
                        .1 as u16,
                )
            } else {
                Some(transaction.prepared.snapshot.ip_header_len() as u16)
            }
        } else {
            None
        };
        let capacities = (options.send_capacity, options.receive_capacity);
        let charge = Connection::open_bytes(usize::from(self.config.connection.mss))
            .ok_or(Error::NoMemory)?;
        let available = self.buffer_room();
        if charge
            .checked_add(RxTimestamps::allocation_bytes(rx_ranges).ok_or(Error::NoMemory)?)
            .is_none_or(|total| total > available)
        {
            return Err(Error::NoMemory);
        }
        let mut rx_timestamps = RxTimestamps::default();
        rx_timestamps.resize(rx_ranges, available - charge)?;
        let scoped = self.scoped(tuple);
        let mut connection_config = self.config.connection.clone();
        connection_config.timestamps = self.new_connection_timestamps();
        // A size its listener locked, or one given for this open, is locked,
        // as a size set with SO_SNDBUF or SO_RCVBUF before connect() or
        // listen() is (SOCK_SNDBUF_LOCK, SOCK_RCVBUF_LOCK, which a child
        // inherits): neither autotuning nor pressure changes it, and a
        // locked receive size sets the window scale. A max at the initial
        // size leaves a direction untuned.
        if locks.0 || capacities.0 != connection_config.send_capacity {
            connection_config.send_capacity_max = capacities.0;
        }
        if locks.1 || capacities.1 != connection_config.receive_capacity {
            connection_config.receive_capacity_max = capacities.1;
        }
        connection_config.send_capacity = capacities.0;
        connection_config.receive_capacity = capacities.1;
        connection_config.user_mss = options.user_mss;
        if syn.is_some()
            && let Some(listener) = self.match_listener(tuple.local, scoped.zone)
        {
            connection_config.user_mss = self
                .listener(listener)
                .map_err(|_| Error::InvalidArgument)?
                .user_mss;
        }
        if connection_config.initial_window == crate::InitialWindow::Iw10
            && self
                .setup_loss_cache
                .contains(&(tuple.local.ip(), tuple.remote.ip(), scoped.zone))
        {
            connection_config.initial_window = crate::InitialWindow::Rfc5681;
        }
        if receive_authority.is_some() {
            connection_config.initial_window = crate::InitialWindow::Rfc5681;
        }
        if let Some(route) = self.destination_route(tuple.remote.ip()) {
            route.apply(&mut connection_config)?;
        }
        if let Some(path) = managed_path
            && let Some(pmtud) = &mut connection_config.pmtud
        {
            pmtud.first_hop_mtu = path.snapshot.first_hop_mtu().min(if tuple.local.is_ipv4() {
                65535
            } else {
                65575
            });
        }
        // Apply the same policy to ordinary passive opens and TIME-WAIT reuse.
        let mut fast_open_response = None;
        let mut early = false;
        // RFC 7413 §4.2.2 step 5: recognized TFO needs receive authorization,
        // even when the listener or endpoint service is disabled.
        let mut accept_syn_data = syn.is_none_or(|syn| syn.options.fast_open.is_none());
        let mut filtered_syn = None;
        if let Some(syn) = syn
            && let Some(listener) = self.match_listener(tuple.local, scoped.zone)
        {
            let decision = self.crossing_syn_authorization(listener, scoped, syn);
            early = decision.early;
            if self.fast_open.is_some()
                && self.listeners[listener.slot]
                    .as_ref()
                    .unwrap()
                    .fast_open_limit
                    != 0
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
        let shared_config = self.shared_config_for(&connection_config)?;
        let mut result = match syn {
            Some(syn) => Connection::passive_in_endpoint(
                tuple,
                shared_config,
                iss,
                self.now,
                syn,
                early,
                rx_timestamps,
                timestamps,
                managed_path,
                receive_capability,
                initial_ip_header_len,
            ),
            None => Connection::active_in_endpoint(
                tuple,
                shared_config,
                iss,
                self.now,
                managed_path,
                receive_capability,
                initial_ip_header_len,
            ),
        };
        if result
            .as_ref()
            .is_ok_and(|connection| connection.buffer_charge() > self.buffer_room())
        {
            return Err(Error::NoMemory);
        }
        if let Ok(connection) = &mut result {
            connection.set_zone(scoped.zone);
            connection.passive_fast_open(fast_open_response, early);
            connection.set_timestamp_offset(self.timestamp_offset(scoped));
        }
        if let Ok(connection) = &result {
            self.charge(connection.buffer_charge());
        }
        result
    }

    fn shared_config_for(
        &mut self,
        config: &ConnectionConfig,
    ) -> Result<crate::connection::SharedConfig, Error> {
        if *self.shared_connection_config == *config {
            return Ok(self.shared_connection_config.clone());
        }
        let fresh = crate::connection::SharedConfig::try_new(config.clone())?;
        if *config == self.config.connection {
            self.shared_connection_config = fresh.clone();
        }
        Ok(fresh)
    }

    // A connection the cap or the allocator refused storage for counts in
    // `memory_refused_opens`.
    #[allow(clippy::too_many_arguments)]
    fn new_connection_with_options(
        &mut self,
        tuple: Tuple,
        iss: u32,
        syn: Option<&wire::Segment<'_>>,
        options: ActiveOpenOptions,
        locks: (bool, bool),
        rx_ranges: usize,
        timestamps: RxPacketTimestamps,
        receive_authority: Option<ListenerId>,
    ) -> Result<Box<Connection>, Error> {
        let result = self.construct_connection(
            tuple,
            iss,
            syn,
            options,
            locks,
            rx_ranges,
            timestamps,
            receive_authority,
        );
        self.memory_refused_opens += u64::from(result.as_ref().err() == Some(&Error::NoMemory));
        result
    }

    // An active open's admission, a refusal for memory counted in
    // `memory_refused_opens`.
    pub(crate) fn admit_open(
        &mut self,
        admission: Result<(), EndpointError>,
    ) -> Result<(), EndpointError> {
        self.memory_refused_opens += u64::from(admission == Err(Error::NoMemory.into()));
        admission
    }

    #[cfg(test)]
    pub(crate) fn tx_pool_bytes(&self) -> usize {
        self.tx_pool_charged
    }

    #[cfg(test)]
    pub(crate) fn tx_pool_live(&self) -> usize {
        self.tx_pool.live()
    }

    #[inline]
    pub(crate) fn settle_tx_pool_charge(&mut self) {
        let storage = self.tx_pool.storage_bytes();
        if self.tx_pool_charged != storage {
            let old = core::mem::replace(&mut self.tx_pool_charged, storage);
            self.recharge(old, storage);
        }
    }

    #[inline]
    fn tx_pool_low_threshold(&self) -> usize {
        let own_low = self
            .config
            .buffer_low_bytes
            .unwrap_or(self.config.max_buffer_bytes / 2);
        self.budget
            .memory(crate::BufferMemory {
                low: own_low,
                pressure: 0,
                high: 0,
            })
            .low
    }

    #[inline]
    fn tx_pool_should_shrink(&self) -> bool {
        self.budget.under_pressure()
            || !self.memory_waiters.is_empty()
            || self.budget.has_group_waiters()
            || self.budget.allocated() >= self.tx_pool_low_threshold()
            || self.occupied.is_empty()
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
        if (self.tx_pool_should_shrink()
            && (self.tx_pool.has_idle_tail() || self.tx_pool.live() == 0))
            || self.tx_pool.has_excess_arena_pages()
        {
            self.tx_pool.shrink();
        }
        self.settle_tx_pool_charge();
    }

    fn recycle_connection(&mut self, mut connection: Box<Connection>) {
        connection.release_send_chunks(&mut self.tx_pool);
        if (self.tx_pool_should_shrink()
            && (self.tx_pool.has_idle_tail() || self.tx_pool.live() == 0))
            || self.tx_pool.has_excess_arena_pages()
        {
            self.tx_pool.shrink();
        }
        let storage = self.tx_pool.storage_bytes();
        let old_tx = core::mem::replace(&mut self.tx_pool_charged, storage);
        let conn_charge = connection.buffer_charge();
        if old_tx >= storage {
            self.uncharge(conn_charge.saturating_add(old_tx - storage));
        } else {
            self.uncharge(conn_charge);
            self.charge(storage - old_tx);
        }
    }

    // `replaces` names the TIME-WAIT incarnation, a connection the
    // application still holds or a record, whose tuple a reopening SYN gives
    // to `connection`. Its TIME-WAIT ends at once, as Linux deletes the
    // timewait socket before its listener takes the SYN (tcp_v4_rcv,
    // TCP_TW_SYN).
    fn insert(
        &mut self,
        mut connection: Box<Connection>,
        listener: Option<ListenerId>,
        replaces: Option<Target>,
    ) -> Result<ConnectionId, EndpointError> {
        connection.local_refusals = self.local_refusals;
        let tuple = connection.scoped_tuple();
        let admission = (|| {
            let id = *self.free.last().ok_or(EndpointError::LimitReached)?;
            let index = id.slot;
            if self.lookup(tuple) != replaces {
                return Err(EndpointError::AddressInUse);
            }
            match replaces {
                Some(Target::Connection(old)) => {
                    if !self.slots[old]
                        .as_ref()
                        .is_some_and(|slot| slot.connection.time_wait_valid(self.now))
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
                // The application sees it CLOSED, as a Linux socket is once
                // tcp_time_wait has handed its TIME-WAIT on.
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
        let fast_open_owner = if connection.cold.fast_open_early {
            listener
        } else {
            None
        };
        self.slots[index] = Some(Slot {
            generation: id.generation,
            fast_open_owner,
            receive_authority: None,
            connection,
            listener,
            accepted_ready: false,
            released: false,
            closed_output_drained: false,
            output_checked: false,
            mapped: true,
            memory_retry: None,
            time_wait: false,
            hop_limit: self.config.hop_limit,
            dscp: self.config.dscp,
            mark: 0,
            reuse_address: false,
            received_dscp: None,
            ipv4_options: OutgoingIpv4Options::default(),
            explicit_route: false,
            received_ipv4_options: None,
        });
        if let Some(transaction) = &mut self.factory_transaction {
            debug_assert!(transaction.inserted.is_none());
            transaction.inserted = Some(id);
            let slot = self.slots[index].as_mut().unwrap();
            slot.dscp = transaction.request.dscp.value();
            slot.ipv4_options = transaction.request.ipv4_options;
            // Passive factories carry learned peer return routes. Only an
            // active application's selection (including empty/direct) wins
            // over later validated received route definitions; a planned
            // open's whole option area stays fixed for the connection.
            slot.explicit_route = transaction.request.role == crate::FactoryRole::Active
                && (slot.ipv4_options.source_route.is_some()
                    || transaction.request.registration.is_some());
            Self::sync_ip_header_len(slot);
        }
        if let Some(parent) = listener {
            let children = &mut self.listeners[parent.slot].as_mut().unwrap().children;
            debug_assert!(children.len() < children.capacity());
            children.push(id);
        }
        self.refresh(index);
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
    /// Set one listener's authorization for future SYNs. This does not enable
    /// endpoint/listener TFO, alter existing children, or change pending/reset
    /// quotas. ApplicationProtected requires independent application protection
    /// and replay tolerance; it bypasses cookie validation and cookie generation.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-7.3
    //# If the server believes it's under a DoS attack through other defense mechanisms, it can switch to regular Fast Open for listener sockets.
    pub fn set_listener_fast_open_early_data_policy(
        &mut self,
        id: ListenerId,
        policy: crate::FastOpenEarlyDataPolicy,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        self.listeners[id.slot].as_mut().unwrap().early_data_policy = policy;
        Ok(())
    }

    /// Replace the default server cookie policy for future passive opens.
    /// Does not enable TFO, change quotas/cache/ISN secrets, or alter existing children.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
    //# The server can expire the cookie at any time to enhance security.
    pub fn set_fast_open_cookie_policy(&mut self, policy: FastOpenCookiePolicy) {
        if let Err(EndpointError::Connection(error)) = self.try_set_fast_open_cookie_policy(policy)
        {
            self.fast_open_cookie_policy.error = Some(error);
        }
    }

    /// Atomic policy selection. Known material retains its original timing,
    /// including an expired lease (selection succeeds but remains inactive).
    /// New identities require memory within max_buffer_bytes; none are evicted.
    pub fn try_set_fast_open_cookie_policy(
        &mut self,
        policy: FastOpenCookiePolicy,
    ) -> Result<(), EndpointError> {
        let key = self.fast_open_server_key(policy);
        let id = self.register_fast_open_credential(
            &key,
            self.fast_open_cookie_policy.lifetime,
            self.now,
            None,
        )?;
        self.fast_open_cookie_policy.replace(key, id);
        Ok(())
    }

    /// Inspect a legacy default selection failure. A blocked selection issues
    /// and accepts no cookies; ordinary TCP remains available.
    pub fn fast_open_cookie_error(&self) -> Option<Error> {
        self.fast_open_cookie_policy.error
    }

    /// Last legacy HMAC registration failure, including a key staged while a
    /// different codec is selected. Contains no key material.
    pub fn fast_open_hmac_key_error(&self) -> Option<Error> {
        self.fast_open_hmac_error
    }

    pub fn listener_fast_open_cookie_error(
        &self,
        id: ListenerId,
    ) -> Result<Option<Error>, EndpointError> {
        let listener = self.listener(id)?;
        Ok(listener
            .fast_open_cookie_policy
            .as_ref()
            .unwrap_or(&self.fast_open_cookie_policy)
            .error)
    }

    /// Permanent identity count and actual dynamic registry allocation charge.
    /// The constructor identity uses inline storage and requires no allocation.
    pub fn fast_open_key_registry_usage(&self) -> (usize, usize) {
        (
            self.fast_open_credentials.len(),
            self.fast_open_credentials.allocation_bytes(),
        )
    }

    fn register_fast_open_credential(
        &mut self,
        key: &crate::FastOpenServerKey,
        lifetime: crate::FastOpenCookieLifetime,
        now: Instant,
        lease: Option<crate::FastOpenKeyLease>,
    ) -> Result<usize, EndpointError> {
        let before = self.fast_open_credentials.allocation_bytes();
        let room = self.buffer_room();
        let id = self.fast_open_credentials.register(
            key,
            lifetime,
            now,
            self.config.connection.timebase,
            lease,
            room,
        )?;
        self.charge(self.fast_open_credentials.allocation_bytes() - before);
        Ok(id)
    }

    /// Register staged administrative material without selecting it. Socket
    /// adapters use this before listen so staging cannot renew an old identity.
    /// Failure changes neither canonical bounds nor the endpoint clock.
    pub fn register_fast_open_key(
        &mut self,
        now: Instant,
        key: crate::FastOpenServerKey,
        lease: crate::FastOpenKeyLease,
    ) -> Result<(), EndpointError> {
        self.check_clock(now)?;
        self.register_fast_open_credential(
            &key,
            self.fast_open_cookie_policy.lifetime,
            now,
            Some(lease),
        )?;
        self.clock(now)
    }

    /// Replace the endpoint-wide HMAC cookie key for future passive opens,
    /// including explicit HMAC listener policies. A changed key immediately
    /// revokes current and previous epoch credentials; the same key is idempotent.
    /// Supply a confidential, unpredictable 32-byte key from an initialized
    /// CSPRNG. Replacing the key leaves TCP identity secrets, live children,
    /// held responses, client caches and quotas unchanged.
    /// This does not select a policy or enable the endpoint or its listeners.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1
    //# The server can expire the cookie at any time to enhance security.
    pub fn set_fast_open_hmac_key(&mut self, key: [u8; 32]) {
        if let Err(EndpointError::Connection(error)) = self.try_set_fast_open_hmac_key(key) {
            // Preserve revocation intent even though the void API cannot return
            // failure. Explicit listeners stay explicit, including blocked ones.
            self.fast_open_hmac_key = key;
            self.fast_open_hmac_error = Some(error);
            self.fast_open_cookie_policy.block_hmac(key, error);
            for listener in self.listeners.iter_mut().flatten() {
                if let Some(context) = &mut listener.fast_open_cookie_policy {
                    context.block_hmac(key, error);
                }
            }
        }
    }

    /// Fallible endpoint-wide HMAC replacement; failure is atomic for all users.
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
            if let Some(context) = &mut listener.fast_open_cookie_policy {
                context.replace_hmac(key, id);
            }
        }
        Ok(())
    }

    /// Override one live listener's policy; `None` inherits the endpoint policy.
    /// Does not enable TFO or alter already-created children or held output.
    pub fn set_listener_fast_open_cookie_policy(
        &mut self,
        id: ListenerId,
        policy: Option<FastOpenCookiePolicy>,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        let context = if let Some(policy) = policy {
            let key = self.fast_open_server_key(policy);
            let mut context = self.listeners[id.slot]
                .as_ref()
                .unwrap()
                .fast_open_cookie_policy
                .clone()
                .unwrap_or_else(|| self.fast_open_cookie_policy.clone());
            let credential =
                self.register_fast_open_credential(&key, context.lifetime, self.now, None)?;
            context.replace(key, credential);
            Some(context)
        } else {
            None
        };
        self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .fast_open_cookie_policy = context;
        Ok(())
    }

    fn fast_open_server_key(&self, policy: FastOpenCookiePolicy) -> crate::FastOpenServerKey {
        match policy {
            FastOpenCookiePolicy::HmacSha256 => {
                crate::FastOpenServerKey::HmacSha256(self.fast_open_hmac_key)
            }
            #[cfg(feature = "tfo-linux-cookie")]
            FastOpenCookiePolicy::LinuxSipHash24(key) => {
                crate::FastOpenServerKey::LinuxSipHash24(key)
            }
        }
    }

    /// Configure the duration for future key installations. Existing credentials
    /// keep their epoch and lease deadlines; this cannot renew or revive them.
    /// Client cache aging and negative-cache policy remain independent.
    pub fn set_fast_open_cookie_lifetime(&mut self, lifetime: crate::FastOpenCookieLifetime) {
        self.fast_open_cookie_policy.lifetime = lifetime;
    }

    /// Configure one listener's future key installations. An inherited listener
    /// snapshots the default key context, including its original deadlines.
    pub fn set_listener_fast_open_cookie_lifetime(
        &mut self,
        id: ListenerId,
        lifetime: crate::FastOpenCookieLifetime,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        let context = self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .fast_open_cookie_policy
            .get_or_insert_with(|| self.fast_open_cookie_policy.clone());
        context.lifetime = lifetime;
        Ok(())
    }

    /// Install actual key material with absolute deadlines in the endpoint's
    /// timebase. `rotate` retains at most one prior accepting key through its
    /// original deadline; false immediately revokes it. Same-key installs never
    /// extend deadlines, including after expiry. Reuse of a retiring key fails.
    /// Across restart the embedding must preserve trusted lease deadlines or
    /// install fresh keys; this endpoint does not provide persistent time trust.
    /// Does not select protected mode, enable TFO, or mutate children/output.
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
            crate::FastOpenServerKey::HmacSha256(key) => Some(*key),
            #[cfg(feature = "tfo-linux-cookie")]
            crate::FastOpenServerKey::LinuxSipHash24(_) => None,
        };
        self.fast_open_cookie_policy.check_install(&key)?;
        let id = self.register_fast_open_credential(
            &key,
            self.fast_open_cookie_policy.lifetime,
            now,
            Some(lease),
        )?;
        self.fast_open_cookie_policy.install(
            key,
            id,
            &mut self.fast_open_credentials,
            now,
            self.config.connection.timebase,
            rotate,
        );
        if let Some(key) = hmac_key {
            self.fast_open_hmac_key = key;
            self.fast_open_hmac_error = None;
        }
        self.clock(now)
    }

    /// Listener-scoped timed installation using the same bounded key context.
    /// None/default inheritance can subsequently be restored with the policy setter.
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
        let timebase = self.config.connection.timebase;
        let mut context = self.listeners[id.slot]
            .as_ref()
            .unwrap()
            .fast_open_cookie_policy
            .clone()
            .unwrap_or_else(|| self.fast_open_cookie_policy.clone());
        context.check_install(&key)?;
        let credential =
            self.register_fast_open_credential(&key, context.lifetime, now, Some(lease))?;
        context.install(
            key,
            credential,
            &mut self.fast_open_credentials,
            now,
            timebase,
            rotate,
        );
        self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .fast_open_cookie_policy = Some(context);
        self.clock(now)
    }

    /// Enable the bounded cookie service. Cookies authenticate addresses, not
    /// freshness of application operations; listeners must separately opt in.
    pub fn enable_fast_open(&mut self) -> Result<(), EndpointError> {
        if self.fast_open.is_none() {
            let charge = crate::fast_open::FastOpen::allocation_bytes();
            if charge > self.buffer_room() {
                return Err(Error::NoMemory.into());
            }
            let service = crate::fast_open::FastOpen::new()?;
            self.fast_open = Some(service);
            self.charge(charge);
        }
        Ok(())
    }

    // Explicit administration after server/path maintenance, not an automatic
    // retry heuristic. Clear learned client credentials, peer MSS and per-service
    // failure records, retaining allocated storage. Existing connections keep
    // their snapshots; their later handshakes can learn fresh entries again.
    // Server cookie keys/policies, listeners and output reservations are untouched.
    pub fn clear_fast_open_client_cache(&mut self) {
        if let Some(cache) = &mut self.fast_open {
            cache.clear_client_cache();
        }
    }

    fn fast_open_lifetime(&self) -> u64 {
        self.config
            .connection
            .timebase
            .ticks_from_us(crate::fast_open::LIFETIME_US)
    }

    /// Opt this listener into replay-tolerant early delivery; zero disables it.
    pub fn set_listener_fast_open(
        &mut self,
        id: ListenerId,
        pending_limit: usize,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        if pending_limit > self.config.max_connections
            || pending_limit != 0 && self.fast_open.is_none()
        {
            return Err(Error::InvalidArgument.into());
        }
        self.listeners[id.slot].as_mut().unwrap().fast_open_limit = pending_limit;
        Ok(())
    }

    pub fn has_fast_open_cookie(
        &self,
        now: Instant,
        local: IpAddr,
        remote: IpAddr,
    ) -> Result<bool, EndpointError> {
        self.check_clock(now)?;
        Ok(self.fast_open.as_ref().is_some_and(|service| {
            service
                .get_in(now, self.fast_open_lifetime(), local, remote, None)
                .is_some()
        }))
    }

    pub fn can_defer_fast_open(
        &self,
        now: Instant,
        local: IpAddr,
        remote: SocketAddr,
    ) -> Result<bool, EndpointError> {
        self.can_defer_fast_open_with_server_cookie(now, local, remote, None)
    }

    /// A supplied cookie must have been obtained from this target server.
    /// This checks eligibility only; it does not enable TFO.
    pub fn can_defer_fast_open_with_server_cookie(
        &self,
        now: Instant,
        local: IpAddr,
        remote: SocketAddr,
        cookie: Option<wire::FastOpenCookie>,
    ) -> Result<bool, EndpointError> {
        self.check_clock(now)?;
        Ok(self.fast_open.is_some()
            && (cookie.is_some() || self.has_fast_open_cookie(now, local, remote.ip())?))
    }

    /// Check a protected-service agreement independently of cookie possession.
    pub fn can_defer_fast_open_with_policy(
        &self,
        now: Instant,
        local: IpAddr,
        remote: SocketAddr,
        policy: crate::FastOpenClientPolicy,
    ) -> Result<bool, EndpointError> {
        self.check_clock(now)?;
        Ok(self.fast_open.is_some()
            && (policy == crate::FastOpenClientPolicy::ApplicationProtected
                || self.has_fast_open_cookie(now, local, remote.ip())?))
    }

    /// Deferral eligibility for a peer whose tuple has `zone` (Some exactly
    /// when an address is IPv6 link-local): a supplied `cookie` as
    /// [`Self::can_defer_fast_open_with_server_cookie`], otherwise `policy`
    /// as [`Self::can_defer_fast_open_with_policy`], with that zone's cookie
    /// cache.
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
        Ok(self.fast_open.as_ref().is_some_and(|service| {
            cookie.is_some()
                || policy == crate::FastOpenClientPolicy::ApplicationProtected
                || service.get_in(now, lifetime, local, remote.ip(), zone).is_some()
        }))
    }

    /// Copy initial data before publishing an active TFO connection. A cache
    /// miss accepts zero bytes and sends a cookie request, not cookieless data.
    pub fn connect_fast_open(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
    ) -> Result<(ConnectionId, usize), EndpointError> {
        self.connect_fast_open_with_buffer_capacities(
            now,
            local,
            remote,
            initial,
            self.config.connection.send_capacity,
            self.config.connection.receive_capacity,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_fast_open_with_buffer_capacities(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        send_capacity: usize,
        receive_capacity: usize,
    ) -> Result<(ConnectionId, usize), EndpointError> {
        self.connect_fast_open_with_options(
            now,
            local,
            remote,
            initial,
            ActiveOpenOptions {
                send_capacity,
                receive_capacity,
                ..ActiveOpenOptions::from(&self.config.connection)
            },
        )
    }

    pub fn connect_fast_open_with_options(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        options: ActiveOpenOptions,
    ) -> Result<(ConnectionId, usize), EndpointError> {
        self.connect_fast_open_with_server_cookie(now, local, remote, initial, options, None)
    }

    /// Open using a cookie already obtained from `remote` for this local address, or the ordinary
    /// learned cache when `cookie` is None. A supplied zero cookie requires
    /// explicit agreement with a protected service under RFC7413 section7.3.
    /// The option is sent on wire. Without learned peer MSS, protocol defaults
    /// bound initial data. Suppression, memory and output admission still apply.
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
            now,
            local,
            remote,
            initial,
            options,
            cookie,
            crate::FastOpenClientPolicy::RequireCookie,
            None,
        )
    }

    /// Open to an explicitly agreed protected service without a cookie option.
    /// Default policy still requires a cookie. Neither this authorization nor
    /// absence of an option invents a peer MSS or clears failure evidence.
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

    /// Active Fast Open with an independent local listener receive authority.
    /// Outgoing supplied/cache cookies and client policy retain their own roles.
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
            now,
            local,
            remote,
            initial,
            options,
            cookie,
            policy,
            receive_authority,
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
        let zone = self.scoped(tuple).zone;
        let admission =
            self.active_admission(now, self.scoped(tuple), &options, receive_authority, true);
        self.admit_open(admission)?;
        let service = self.fast_open.as_ref().ok_or(Error::InvalidState)?;
        let cached = service.get_in(now, self.fast_open_lifetime(), local.ip(), remote.ip(), zone);
        let peer_mss =
            service.peer_mss(now, self.fast_open_lifetime(), local.ip(), remote.ip(), zone);
        self.clock(now)?;
        let iss = self.isn(self.scoped(tuple));
        let mut connection = self.new_connection_with_options(
            tuple,
            iss,
            None,
            options,
            (false, false),
            0,
            RxPacketTimestamps::default(),
            receive_authority,
        )?;
        let old_charge = connection.buffer_charge();
        let budget = self.buffer_room();
        let accepted = match if let Some(cookie) = cookie {
            connection.prepare_fast_open_with_server_cookie_in(
                &mut self.tx_pool,
                cookie,
                peer_mss,
                initial,
                budget,
            )
        } else if policy == crate::FastOpenClientPolicy::ApplicationProtected {
            connection.prepare_fast_open_without_cookie_in(
                &mut self.tx_pool,
                peer_mss,
                initial,
                budget,
            )
        } else {
            connection.prepare_fast_open_with_budget_in(&mut self.tx_pool, cached, initial, budget)
        } {
            Ok(count) => count,
            Err(error) => {
                // A send entry deque or chunk that grew before the other
                // failed is charged until recycling releases it.
                self.recharge(old_charge, connection.buffer_charge());
                self.settle_tx_pool_charge();
                self.recycle_connection(connection);
                return Err(error.into());
            }
        };
        self.recharge(old_charge, connection.buffer_charge());
        self.settle_tx_pool_charge();
        let id = self.insert(connection, None, None)?;
        self.slots[id.slot].as_mut().unwrap().receive_authority = receive_authority;
        Ok((id, accepted))
    }

    /// Non-constructing active-open admission in the raw open paths' error
    /// precedence. Managed factories run it before preparing path authority,
    /// so a rejected OPEN draws no ISN, advances no clock and leaves no
    /// provider reservation, and keeps its established error.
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

    pub fn connect(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<ConnectionId, EndpointError> {
        self.check_clock(now)?;
        let tuple = Tuple { local, remote };
        let admission = self.admission(self.scoped(tuple));
        self.admit_open(admission)?;
        self.clock(now)?;
        let iss = self.isn(self.scoped(tuple));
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

    /// Select a live local listener as receive authority before active output.
    /// The active connection retains its identity and never enters accept queues.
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
            tuple,
            iss,
            None,
            options,
            (false, false),
            0,
            RxPacketTimestamps::default(),
            receive_authority,
        )?;
        let id = self.insert(connection, None, None)?;
        self.slots[id.slot].as_mut().unwrap().receive_authority = receive_authority;
        Ok(id)
    }

    pub fn buffer_capacities(&self, id: ConnectionId) -> Result<(usize, usize), EndpointError> {
        Ok(self.slot(id)?.connection.buffer_capacities())
    }

    /// Sets the send limit of `id` to `bytes` and locks its send
    /// direction, as SO_SNDBUF sets SOCK_SNDBUF_LOCK: neither autotuning
    /// nor memory pressure changes it. Allocates nothing; the next write
    /// grows the send ring. 0 < `bytes` < 2^30.
    pub fn set_send_buffer(&mut self, id: ConnectionId, bytes: usize) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        Connection::validate_buffer_capacities(bytes, 1)?;
        self.slot_mut(id)?.connection.set_send_buffer(bytes);
        self.refresh(id.slot);
        Ok(())
    }

    /// Sets the receive window of `id` to `bytes` and locks its receive
    /// direction, as SO_RCVBUF sets SOCK_RCVBUF_LOCK: DRS no longer grows
    /// it. A limit: it allocates nothing, and a smaller size never retracts
    /// the window offered. It also sets the receive memory limit (twice
    /// `bytes` until a full-size segment measures the payload-to-truesize
    /// ratio, then `bytes` at that ratio, at least 2304 B): data already
    /// held stays, and segments arriving past the limit are collapsed,
    /// pruned or dropped as `ConnectionConfig::receive_capacity` describes.
    /// Before the SYN leaves, it also sets the window scale.
    /// 0 < `bytes` ≤ 65535·2^14.
    pub fn set_receive_buffer(
        &mut self,
        id: ConnectionId,
        bytes: usize,
    ) -> Result<(), EndpointError> {
        self.reserved_call(id)?;
        Connection::validate_buffer_capacities(1, bytes)?;
        self.slot_mut(id)?.connection.set_receive_buffer(bytes);
        self.refresh(id.slot);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_max_buffer_bytes(&mut self, bytes: usize) {
        self.config.max_buffer_bytes = bytes;
    }

    // The heap the RX timestamp metadata of `id` holds.
    #[cfg(test)]
    pub(crate) fn rx_timestamp_storage(&self, id: ConnectionId) -> usize {
        self.slot(id)
            .unwrap()
            .connection
            .rx_timestamps
            .storage_bytes()
    }

    // Shorthand for tests: both setters.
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

    /// `set_send_buffer` for the connections `id` accepts from now on:
    /// each starts with this send limit, locked.
    pub fn set_listener_send_buffer(
        &mut self,
        id: ListenerId,
        bytes: usize,
    ) -> Result<(), EndpointError> {
        self.listener(id)?;
        Connection::validate_buffer_capacities(bytes, 1)?;
        let listener = self.listeners[id.slot].as_mut().unwrap();
        listener.buffer_capacities.0 = bytes;
        listener.buffer_locks.0 = true;
        Ok(())
    }

    /// `set_receive_buffer` for the connections `id` accepts from now on:
    /// each opens with a window of this size, locked, and takes its window
    /// scale from it. Refused with `NoMemory` if one such connection's open
    /// charge with the listener's RX timestamp capacity exceeds the cap.
    pub fn set_listener_receive_buffer(
        &mut self,
        id: ListenerId,
        bytes: usize,
    ) -> Result<(), EndpointError> {
        let listener = self.listener(id)?;
        let rx_ranges = listener.rx_timestamp_capacity;
        Connection::validate_buffer_capacities(1, bytes)?;
        self.validate_listener_rx_capacity(rx_ranges)?;
        let listener = self.listeners[id.slot].as_mut().unwrap();
        listener.buffer_capacities.1 = bytes;
        listener.buffer_locks.1 = true;
        Ok(())
    }

    // Shorthand for tests: both listener setters, receive first.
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
        let total = Connection::open_bytes(usize::from(self.config.connection.mss))
            .and_then(|bytes| bytes.checked_add(metadata))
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
        self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .rx_timestamp_capacity = ranges;
        Ok(())
    }

    pub fn listener_rx_timestamp_capacity(&self, id: ListenerId) -> Result<usize, EndpointError> {
        Ok(self.listener(id)?.rx_timestamp_capacity)
    }

    // Accepted children waiting for accept, and the configured accept backlog.
    pub fn listener_queue_info(&self, id: ListenerId) -> Result<(usize, usize), EndpointError> {
        let listener = self.listener(id)?;
        Ok((listener.pending.len(), listener.backlog))
    }

    pub fn listener_buffer_capacities(
        &self,
        id: ListenerId,
    ) -> Result<(usize, usize), EndpointError> {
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
        if options.source_route.is_some_and(|r| {
            r.hops()
                .iter()
                .any(|&a| !self.valid_route(ip.source, ip.destination, a.into()))
        }) {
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
        // An automatic return route can grow to 39 bytes. An explicit route (including
        // an empty direct route) bounds space available to optional RR/TS requests.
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
        self.validate_ipv4_options(
            IpMetadata {
                source: local.ip(),
                destination: remote.ip(),
            },
            options,
        )?;
        let id = self.connect(now, local, remote)?;
        let slot = self.slots[id.slot].as_mut().unwrap();
        slot.ipv4_options = options;
        Self::sync_ip_header_len(slot);
        slot.explicit_route = options.source_route.is_some();
        Ok(id)
    }

    pub fn received_ipv4_options(
        &self,
        id: ConnectionId,
    ) -> Result<Option<Ipv4Options>, EndpointError> {
        Ok(self.slot(id)?.received_ipv4_options)
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.1
    //# When a TCP connection is OPENed passively and a packet arrives with a
    //# completed IP Source Route Option (containing a return route), TCP
    //# implementations MUST save the return route and use it for all
    //# segments sent on this connection (MUST-53).  If a different source
    //# route arrives in a later segment, the later definition SHOULD
    //# override the earlier one (SHLD-24).
    fn save_ipv4_options(slot: &mut Slot, options: Ipv4Options, route: Option<SourceRoute>) {
        if route.is_none()
            && options.is_empty()
            && slot
                .received_ipv4_options
                .as_ref()
                .is_some_and(Ipv4Options::is_empty)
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
        if let (IpAddr::V4(source), IpAddr::V4(destination)) = (tuple.local.ip(), tuple.remote.ip())
        {
            let len = slot
                .ipv4_options
                .encode(source, destination, 0, &mut [0; 40])
                .map_or(40, |(_, len)| len);
            slot.connection.set_ip_header_len(20 + len as u16);
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
    //# The optional "local IP address" parameter MUST be supported to allow
    //# the specification of the local IP address (MUST-43).
    pub fn connect_with_source(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        remote: SocketAddr,
        select_source: impl FnOnce(SocketAddr) -> Result<SocketAddr, EndpointError>,
    ) -> Result<ConnectionId, EndpointError> {
        self.check_clock(now)?;
        self.clock(now)?;
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
        //# If an application on a multihomed host does not specify the local IP
        //# address when actively opening a TCP connection, then the TCP
        //# implementation MUST ask the IP layer to select a local IP address
        //# before sending the (first) SYN (MUST-44).

        // Traceability limitation: The callback is supplied by the embedding IP layer.
        let local = match local {
            Some(address) => address,
            None => select_source(remote)?,
        };
        self.connect(now, local, remote)
    }

    fn unlink_child(&mut self, parent: ListenerId, id: ConnectionId) {
        if self.listener_generations[parent.slot] != parent.generation {
            return;
        }
        if let Some(listener) = self.listeners[parent.slot].as_mut() {
            // ponytail: bounded backlog search on admission cleanup, not packet lookup.
            if let Some(position) = listener.children.iter().position(|child| *child == id) {
                listener.children.swap_remove(position);
            }
            listener.pending.retain(|child| *child != id);
        }
    }

    fn reclaim(&mut self, index: usize) {
        let id = self.id(index);
        debug_assert!(!self.is_output_reserved(id));
        self.fast_path_clear_slot(index);
        let slot = self.slots[index].take().unwrap();
        // The lend of a frame `input_frame` is processing ends with the
        // connection's input (`input_admitted`), so a reclaim during the
        // rest of it, which refresh may do, drops none of the frame's bytes
        // unless the receive queue kept it. Then the connection received
        // data in this input, and no state that refresh reclaims follows
        // that within it: a reader that closed aborts on new text and
        // clears its queue during the lend; a released connection is
        // CLOSED or in TIME-WAIT, where no text is taken.
        #[cfg(debug_assertions)]
        if let Some(bytes) = &self.ingress_bytes {
            assert!(
                !slot.connection.receive_holds(bytes.clone()),
                "a reclaim during an input drops the frame that input reads"
            );
        }
        self.occupied.remove(index);
        self.budget.close_socket();
        let tuple = slot.connection.scoped_tuple();
        if slot.mapped {
            self.tuples.remove(self.hash(tuple), tuple, index);
        }
        if let Some(parent) = slot.listener {
            self.unlink_child(parent, id);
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

    // The connection or TIME-WAIT record that owns `tuple`. At most one does:
    // a record whose tuple a reopened connection took is not in the index.
    fn lookup(&self, tuple: ScopedTuple) -> Option<Target> {
        if let Some(index) = self.tuples.predicted(tuple, &self.slots) {
            return Some(Target::Connection(index));
        }
        let hash = self.hash(tuple);
        match self.tuples.find(hash, tuple, &self.slots) {
            Some(index) => Some(Target::Connection(index)),
            None => self
                .time_wait
                .find(hash as u64, tuple)
                .map(Target::TimeWait),
        }
    }

    // A released connection in TIME-WAIT with nothing left to send keeps
    // only its TIME-WAIT record (Linux's tcp_time_wait): its slot, buffers
    // and timer are freed now, not when TIME-WAIT ends. Over
    // `max_time_wait` it closes without TIME-WAIT, as Linux does over
    // tcp_max_tw_buckets. False if it is not ready to.
    fn enter_time_wait(&mut self, index: usize) -> bool {
        let slot = self.slots[index].as_ref().unwrap();
        let Some(record) = slot.connection.time_wait_record(
            slot.hop_limit,
            slot.dscp,
            slot.mark,
            slot.reuse_address,
            slot.ipv4_options,
        ) else {
            return false;
        };
        // A connection whose tuple went to a reopened one left TIME-WAIT then.
        debug_assert!(slot.mapped);
        let hash = self.hash(record.tuple);
        self.reclaim(index);
        if !self.insert_time_wait(hash as u64, record) {
            self.time_wait_overflows += 1;
        }
        true
    }

    // The one place TIME-WAIT records are stored.
    fn insert_time_wait(&mut self, hash: u64, record: crate::time_wait::Record) -> bool {
        self.wheel.forward(self.now);
        self.time_wait.insert(hash, record, &mut self.wheel)
    }

    // The one place TIME-WAIT records end: expiry, an acceptable RST, a
    // reopening SYN, or an ambiguous timestamp clock.
    fn remove_time_wait(&mut self, index: u32) {
        self.time_wait.remove(index, &mut self.wheel);
    }

    /// Released connections closed without TIME-WAIT because
    /// `max_time_wait` records were kept (Linux's TCPTimeWaitOverflow).
    pub fn time_wait_overflows(&self) -> u64 {
        self.time_wait_overflows
    }

    /// Retransmissions, retransmission timeouts, tail loss probes, loss
    /// recovery entries and D-SACKs received, over every connection since
    /// the endpoint's creation, after Linux's MIB counters (`LossCounters`).
    /// For administrative reporting.
    pub fn loss_counters(&self) -> crate::LossCounters {
        // Every connection's refresh took what it counted.
        debug_assert!(self.occupied.iter().all(|index| {
            self.slots[index]
                .as_ref()
                .is_none_or(|slot| slot.connection.cold.loss_events == crate::LossCounters::default())
        }));
        self.loss_counters
    }

    /// Whether a TIME-WAIT record holds `port` as its local port: a port
    /// stays bound through TIME-WAIT, as in a Linux bind bucket, after the
    /// connection that used it was reclaimed.
    pub fn time_wait_holds_port(&self, port: u16) -> bool {
        self.time_wait.holds_port(port)
    }

    /// The tuple and SO_REUSEADDR (`set_reuse_address`) of every TIME-WAIT
    /// record whose local port is `port`, for a bind to judge, as Linux's
    /// inet_csk_bind_conflict walks the timewait sockets of the port's bind
    /// bucket. None without a pass over the records while no record holds
    /// the port (`time_wait_holds_port`); else a pass over all of them.
    pub fn time_wait_binds(&self, port: u16) -> impl Iterator<Item = (ScopedTuple, bool)> + '_ {
        self.time_wait
            .holds_port(port)
            .then(|| self.time_wait.indices())
            .into_iter()
            .flatten()
            .map(|index| self.time_wait.record(index))
            .filter(move |record| record.tuple.tuple.local.port() == port)
            .map(|record| (record.tuple, record.reuse_address))
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //# A connection is defined by a pair of sockets.  Connections can be
    //# reused.
    /// Whether a connection or a TIME-WAIT record has `tuple`, so that an
    /// active open of it would be refused (`EndpointError::AddressInUse`):
    /// the check an adapter's ephemeral port selection makes of each
    /// candidate (`EphemeralPorts::select`), as Linux's
    /// __inet_check_established looks up the established hash. One lookup
    /// in the tuple tables, whatever the number of connections.
    pub fn tuple_in_use(&self, tuple: ScopedTuple) -> bool {
        self.lookup(tuple).is_some()
    }

    /// The deadline of the TIME-WAIT record of `tuple`, kept for a released
    /// connection the endpoint reclaimed: it ends then, unless a segment
    /// restarts its timer first. None once it has ended, or while a
    /// connection has the tuple. For state an adapter keeps per tuple as
    /// long as its record lasts, as Linux keeps a timewait socket in its
    /// connection's established hash until inet_twsk_kill.
    pub fn time_wait_deadline(&self, tuple: ScopedTuple) -> Option<Instant> {
        match self.lookup(tuple)? {
            Target::TimeWait(index) => Some(self.time_wait.record(index).deadline),
            Target::Connection(_) => None,
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc6056#section-3.4
    //# To protect against this, the secret key should be of a reasonable
    //# length.  Key lengths of 128 bits should be adequate.
    /// The state of ephemeral port selection for this endpoint's active
    /// opens (RFC 6056 Algorithm 4), keyed by the endpoint's secret under
    /// its own label, as the ISN and lookup keys are: the ports it selects
    /// are unpredictable to whoever does not know the secret.
    pub fn ephemeral_ports(&self) -> Result<crate::EphemeralPorts, EndpointError> {
        let mut mac = self.keyed.clone();
        mac.update(b"ntcp ephemeral port key");
        let key = mac.finalize().into_bytes()[..16].try_into().unwrap();
        crate::EphemeralPorts::new(key, self.config.connection.timebase)
            .map_err(|_| Error::NoMemory.into())
    }

    // A connection in a steady state (`Slot::steady`) with no rare work
    // pending (`Connection::refresh_work`) needs only its timer, events,
    // output and managed results: the walk would find nothing else to do,
    // as Linux does that work where it arises, not on every pass.
    pub(crate) fn refresh(&mut self, index: usize) {
        self.refresh_in_turn(index, false);
    }

    fn refresh_in_turn(&mut self, index: usize, finish: bool) {
        let Some(slot) = self.slots[index].as_ref().filter(|slot| {
            slot.steady() && !slot.connection.refresh_work()
        }) else {
            return self.refresh_unsteady(index, finish);
        };
        #[cfg(debug_assertions)]
        self.check_refresh_steady(index);
        if self.managed_context.is_some()
            && slot.connection.pmtud_active()
            && slot.connection.cold.managed_results.unpublished()
        {
            self.progress.push(index);
        }
        // A held reservation owns this slot until it is released, including
        // for a closed connection's reset.
        let reserved = self.slot_output_reserved(index);
        debug_assert_eq!(reserved, self.is_output_reserved(self.id(index)));
        let slot = self.slots[index].as_mut().unwrap();
        self.timer_turn
            .refresh(&mut self.deadlines, index, slot, reserved, finish);
        if reserved {
            return;
        }
        if slot.application_events_pending() {
            self.events.push(index);
        }
        slot.queue_output(&mut self.output, index);
        if self.fast_path_egress_armed != 0 {
            self.fast_path_try_arm_slot_if_armed(index, false);
        }
    }

    // Keep the full walk's frame off the steady path. The walk can reclaim
    // its slot, so look it up again before settling the remaining work.
    #[inline(never)]
    fn refresh_unsteady(&mut self, index: usize, finish: bool) {
        self.refresh_walk(index, finish);
        if let Some(slot) = self.slots[index].as_mut() {
            slot.connection.settle_refresh_work();
            if self.fast_path_egress_armed != 0 {
                self.fast_path_try_arm_slot_if_armed(index, false);
            }
        }
    }

    // Every test of the walk that the steady branch leaves out finds
    // nothing to do.
    #[cfg(debug_assertions)]
    fn check_refresh_steady(&self, index: usize) {
        let slot = self.slots[index].as_ref().unwrap();
        let connection = &slot.connection;
        let state = connection.state();
        assert!(!connection.send_expand_pending());
        assert!(!connection.ledgers_reclaimable() && !connection.send_ring_reclaimable());
        assert!(connection.receive_charge_settled());
        assert_eq!(slot.time_wait, state == State::TimeWait);
        assert_eq!(connection.cold.loss_events, crate::LossCounters::default());
        assert_eq!(connection.split_refusals(), 0);
        assert!(connection.cold.fast_open_learned.is_none());
        assert!(!connection.cold.fast_open_peer_reset);
        assert!(slot.fast_open_owner.is_none());
        assert!(!connection.iw_setup_loss());
        assert!(!connection.route_advice_pending());
        assert!(!(slot.released && state == State::TimeWait));
        let newly_established = !slot.accepted_ready
            && (connection.handshake_complete() || connection.cold.fast_open_early)
            && state != State::Closed;
        assert!(!(slot.listener.is_some() && newly_established));
        assert_ne!(state, State::Closed);
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //# 3. The client caches the cookie for future TCP Fast Open connections (see below).
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3
    //# When caching cookies, we recommend that the client also cache the Maximum Segment Size (MSS)
    //# advertised by the server. The client can cache the MSS advertised by the server in order to
    //# determine the maximum amount of data that the client can fit in the SYN packet in subsequent TFO
    //# connections.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.3.1
    //= reason=Exception (duvet/rfc7413-todos.toml, c167): only ICMP errors and packet-too-big reports about a transmitted Fast Open SYN are cached here; a SYN timeout and unacknowledged SYN data are not, as Linux 6.12 caches neither.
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
    //= reason=Exception (duvet/rfc7413-todos.toml, c167): only ICMP errors and packet-too-big reports about a transmitted Fast Open SYN are cached here; a SYN timeout and unacknowledged SYN data are not, as Linux 6.12 caches neither.
    //# Moreover, the implementation is recommended to negatively cache such incidents to avoid recurring
    //# timeouts.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.1
    //# 3. If the SYN-ACK has a Fast Open option with a cookie, the client replaces the cookie and other information as described in the "Client Cookie Handling" section (Section 4.1.3). Otherwise, if the SYN-ACK is first seen and not a (spurious) retransmission, the client MAY remove the server information from the cookie cache. If the SYN-ACK is a spurious retransmission, the client does nothing to the cookie cache for the reasons below.
    fn refresh_walk(&mut self, index: usize, finish: bool) {
        // RFC 7413 §5.1: retain recent remote resets in admission accounting.
        // Sixty seconds and latest-reset batch retention are local policy.
        let reset_cooldown = self.config.connection.timebase.ticks_from_us(60_000_000);
        if self.slots[index]
            .as_ref()
            .is_some_and(|slot| slot.connection.send_purge_pending())
        {
            // The send storage of a connection an abort, reset, timeout or
            // hard error ended returns to the budget now, whatever a reset
            // it still owes waits for; the settles below take the send
            // ring, PTB marks and chunks. No reservation holds the
            // connection: abort, close, input and network errors wait for
            // its end, its timers do not run while it is held, and a
            // reservation that fails or expires the connection is cleared
            // before this refresh.
            debug_assert!(!self.slot_output_reserved(index));
            let connection = &mut self.slots[index].as_mut().unwrap().connection;
            let old = connection.buffer_charge();
            connection.purge_send_queue(&mut self.tx_pool);
            let new = connection.buffer_charge();
            self.recharge(old, new);
        }
        if self.slots[index]
            .as_ref()
            .is_some_and(|slot| slot.connection.send_expand_pending())
        {
            // tcp_should_expand_sndbuf: neither under memory pressure nor
            // charged tcp_mem[0] or more.
            let allowed =
                !self.budget.under_pressure() && self.budget.allocated() < self.memory().low;
            let slot = self.slots[index].as_mut().unwrap();
            slot.connection.expand_send(allowed);
        }
        if let Some(slot) = self.slots[index].as_mut()
            && let Some((old, new)) = slot.connection.settle_send_entries_charge()
        {
            self.recharge(old, new);
        }
        if self.slots[index].as_ref().is_some_and(|slot| {
            slot.connection.ledgers_reclaimable() || slot.connection.send_ring_reclaimable()
        }) {
            // Drained ledgers and send ring above their reserves return to
            // the budget, waking writers waiting for memory.
            let connection = &mut self.slots[index].as_mut().unwrap().connection;
            let old = connection.buffer_charge();
            if connection.ledgers_reclaimable() {
                connection.reclaim_ledgers();
            }
            if connection.send_ring_reclaimable() {
                connection.reclaim_send_ring();
            }
            let new = connection.buffer_charge();
            self.recharge(old, new);
        }
        // A drained in-order deque its connection no longer keeps.
        if let Some(slot) = self.slots[index].as_mut()
            && slot.connection.receive_spare_reclaimable()
        {
            slot.connection.reclaim_receive_spare();
        }
        if let Some(slot) = self.slots[index].as_mut()
            && let Some((old, new)) = slot.connection.settle_send_ptb_charge()
        {
            self.recharge(old, new);
        }
        self.maybe_shrink_and_settle_tx_pool();
        // A change of the receive queue outside input and reads: a clear,
        // or report anchors SACK output took or put back.
        if let Some(slot) = self.slots[index].as_mut()
            && let Some((old, new)) = slot.connection.settle_receive_charge()
        {
            self.recharge(old, new);
        }
        if let Some(slot) = self.slots[index].as_mut() {
            // Every change of a connection's state is followed by its
            // refresh, or ends in its reclaim.
            let time_wait = slot.connection.state() == State::TimeWait;
            if slot.time_wait != time_wait {
                slot.time_wait = time_wait;
                if time_wait {
                    self.time_wait_slots += 1;
                } else {
                    self.time_wait_slots -= 1;
                }
            }
            self.loss_counters
                .add(core::mem::take(&mut slot.connection.cold.loss_events));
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
                && let Some(listener) = self.listeners[owner.slot].as_mut()
                && !listener.closing
            {
                listener.reset_debt = listener
                    .reset_debt(self.now)
                    .saturating_add(1)
                    .min(self.config.max_connections);
                listener.reset_debt_expiry = Some(self.now.saturating_add(reset_cooldown));
            }
            if slot.connection.handshake_complete() || slot.connection.state() == State::Closed {
                slot.fast_open_owner = None;
            }
        }
        // Reserved connections too: the provider's results do not wait for
        // the reservation.
        if self.managed_context.is_some()
            && let Some(slot) = &self.slots[index]
            && slot.connection.pmtud_active()
            && slot.connection.cold.managed_results.unpublished()
        {
            self.progress.push(index);
        }
        if self.slot_output_reserved(index) {
            if let Some(slot) = &self.slots[index] {
                self.timer_turn
                    .refresh(&mut self.deadlines, index, slot, true, finish);
            } else {
                self.deadlines.set(index, None);
            }
            return;
        }
        if let Some(slot) = &self.slots[index]
            && slot.connection.iw_setup_loss()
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
        if self.slots[index]
            .as_mut()
            .is_some_and(|slot| slot.connection.take_route_advice())
        {
            self.advice.push(index);
        }
        let Some(slot) = self.slots[index].as_ref() else {
            return;
        };
        if slot.released
            && slot.connection.state() == State::TimeWait
            && self.enter_time_wait(index)
        {
            return;
        }
        let slot = self.slots[index].as_ref().unwrap();
        let state = slot.connection.state();
        let parent = slot.listener;
        let newly_established = !slot.accepted_ready
            && (slot.connection.handshake_complete() || slot.connection.cold.fast_open_early)
            && state != State::Closed;
        // Accept readiness transfers terminal delivery to the application.
        // Explicit release/listener cleanup still abandons that ownership.
        let retained_ready = slot.accepted_ready && !slot.released;
        let failed_child = parent.is_some() && state == State::Closed && !retained_ready;
        let reset_reserved = slot.connection.reset_pending();
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.5.3
        //# If the receiver was
        //# in SYN-RECEIVED state and had previously been in the LISTEN state,
        //# then the receiver returns to the LISTEN state; otherwise, the
        //# receiver aborts the connection and goes to the CLOSED state.

        // A Closed connection may still owe a reset. Only reclaim after a
        // successful output attempt (including one that finds no packet).
        if state == State::Closed
            && (failed_child || slot.released)
            && slot.closed_output_drained
            && !reset_reserved
        {
            self.reclaim(index);
            return;
        }
        if failed_child {
            self.unlink_child(parent.unwrap(), self.id(index));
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
            if let Some(listener) = self.listeners[parent.slot].as_mut()
                && !listener.closing
            {
                // Every connection that joins the queue raises Acceptable,
                // as each new child wakes a Linux listener (sk_data_ready):
                // an edge-triggered caller that took fewer than all pending
                // connections hears of the next one. The ready queue holds
                // the listener once, so joins before a drain coalesce.
                // A child joins only one the queue has room for: its SYN
                // or its handshake's last ACK found the queue not full.
                debug_assert!(!listener.accept_queue_full());
                listener.pending.push_back(id);
                self.events.push(self.config.max_connections + parent.slot);
            }
        }
        let slot = self.slots[index].as_ref().unwrap();
        self.timer_turn
            .refresh(&mut self.deadlines, index, slot, false, finish);
        if slot.listener.is_none() && !slot.released && slot.connection.events_pending() {
            self.events.push(index);
        }
        // An idle connection is not offered output: polling it would find
        // nothing, and only a change, followed by this refresh, gives it some.
        if (slot.mapped && state != State::Closed && !slot.connection.output_idle())
            || (state == State::Closed && !slot.closed_output_drained)
        {
            self.output.push(index);
        }
    }

    pub fn accept(&mut self, listener: ListenerId) -> Result<ConnectionId, EndpointError> {
        self.listener(listener)?;
        // A child whose output is reserved is accepted as any other, as
        // Linux's accept takes a child whatever its device holds: its
        // reservation keeps the child's own output.
        let id = self.listeners[listener.slot]
            .as_mut()
            .unwrap()
            .pending
            .pop_front()
            .ok_or(Error::WouldBlock)?;
        self.unlink_child(listener, id);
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
        // Listener count is independently bounded; established lookup never scans it.
        let mut wildcard = None;
        for (slot, listener) in self.listeners.iter().enumerate() {
            let Some(listener) = listener else {
                continue;
            };
            if listener.closing
                || listener.address.port() != local.port()
                || listener.address.is_ipv4() != local.is_ipv4()
            {
                continue;
            }
            let id = ListenerId {
                slot,
                generation: self.listener_generations[slot],
            };
            // Only a link-local local address is scoped by the zone.
            if listener.address == local
                && listener.zone == zone.filter(|_| crate::connection::link_local(local.ip()))
            {
                return Some(id);
            }
            if listener.address.ip().is_unspecified() {
                wildcard = Some(id);
            }
        }
        wildcard
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1
    //# An incoming
    //# segment containing a RST is discarded.  An incoming segment not
    //# containing a RST causes a RST to be sent in response.

    // Traceability limitation: Control replies are capacity- and rate-limited.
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
    //= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
    //# While still under discussion, to enable research into this area it is
    //# now RECOMMENDED that when generating an <RST>, if the segment causing
    //# the <RST> to be generated contains a Timestamps option, the <RST>
    //# should also contain a Timestamps option.
    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
    //= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
    //# In the <RST> segment,
    //# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
    //# SEG.TSval SHOULD be set to zero.
    fn reset_for(
        &mut self,
        ip: IpMetadata,
        zone: Option<ntcp_path::LinkId>,
        segment: &wire::Segment<'_>,
        route: Option<SourceRoute>,
    ) {
        if segment.header.flags & RST != 0
            || self.control.len() >= self.config.max_control_packets
        {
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
            window: 0,
            urgent_pointer: 0,
        };
        self.control.push_back((
            IpMetadata {
                source: ip.destination,
                destination: ip.source,
            },
            header,
            OutgoingIpv4Options {
                source_route: route,
                ..OutgoingIpv4Options::default()
            },
            //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
            //= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
            //# While still under discussion, to enable research into this area it is
            //# now RECOMMENDED that when generating an <RST>, if the segment causing
            //# the <RST> to be generated contains a Timestamps option, the <RST>
            //# should also contain a Timestamps option.
            //= https://www.rfc-editor.org/rfc/rfc7323#section-5.2
            //= reason=Reactive RST uses (0,incoming TSval) independently of local TS configuration/negotiation when the IP payload budget permits 32 TCP bytes. At budgets 28..31 the optional TS is omitted rather than exceeding the path bound; this bounded SHOULD departure is tested for ACK/no-ACK resets. SYN-SENT and synchronized handshake rejection preserve the same echo policy.
            //# In the <RST> segment,
            //# SEG.TSecr SHOULD be set to SEG.TSval from the incoming segment and
            //# SEG.TSval SHOULD be set to zero.
            segment
                .options
                .timestamps
                .map(|ts| ts.0)
                .filter(|_| self.config.connection.send_ip_payload_limit >= 32),
            None,
            zone,
        ));
        self.control_count += 1;
    }

    pub fn input(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        bytes: &[u8],
    ) -> Result<InputDisposition, EndpointError> {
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
        self.input_with_timestamps(
            now,
            ip,
            traffic_class,
            options,
            bytes,
            RxPacketTimestamps::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn input_with_timestamps(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        timestamps: RxPacketTimestamps,
    ) -> Result<InputDisposition, EndpointError> {
        self.input_with_metadata(
            now,
            ip,
            traffic_class,
            options,
            bytes,
            crate::RxPacketMetadata {
                timestamps,
                ..Default::default()
            },
        )
    }

    /// Copies the backend frames (`RxFrame::from_raw_parts`: a DPDK mbuf,
    /// an AF_XDP UMEM frame) connections hold unread into heap frames,
    /// connection by connection in the order they were opened, until at
    /// least `goal` have gone back to their backend or none is left:
    /// how many went back. The data and every window stay as they were;
    /// the receive memory charged is the copies'. An embedding whose
    /// backend's frame pool runs short calls it between inputs (ntcp-native
    /// does past ¾ of its frame budget), so that readers that stop do not
    /// keep every later arrival from being held by reference. Linux has no
    /// counterpart: its page_pool allocates more pages instead.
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
            let Some(slot) = self.slots[index].as_mut() else {
                continue;
            };
            let released = slot.connection.collapse_device_frames();
            if released == 0 {
                continue;
            }
            freed += released as usize;
            if let Some((old, new)) = slot.connection.settle_receive_charge() {
                self.recharge(old, new);
            }
        }
        freed
    }

    /// Input of a received TCP segment held in `frame` (IP header removed),
    /// as `input_with_metadata`, except that the payload the connection
    /// accepts is not copied: the frame itself, trimmed to that payload, is
    /// held in the receive queue and charged its truesize until it is read
    /// (Linux queues the skb). A frame nothing is taken from is dropped
    /// before this returns.
    pub fn input_frame(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        frame: RxFrame,
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        // SAFETY: `bytes` serves this input alone, which ends before
        // `end_ingress` (`lend_ingress`).
        let bytes = unsafe { self.lend_ingress(frame) };
        let result = self.input_scoped(now, ip, None, traffic_class, options, bytes, metadata);
        drop(self.end_ingress());
        result
    }

    // Makes `frame` the ingress frame a connection's receive queue may take
    // (`input_admitted`) during the input of the segment it holds, and
    // gives that segment's bytes for the input. `end_ingress` ends it.
    //
    // # Safety
    // The bytes are used only by inputs that end before the `end_ingress`
    // that follows, and nothing else is lent before it.
    #[inline]
    pub(crate) unsafe fn lend_ingress<'a>(&mut self, frame: RxFrame) -> &'a [u8] {
        debug_assert!(self.ingress.is_none());
        // SAFETY: an RxFrame's bytes stay valid and unchanged until it is
        // dropped, and neither moving nor trimming it moves them. This one
        // is dropped only after the input: it stays in `ingress`, or is
        // lent to the connection's receive queue for the connection's
        // input, which gives back every frame it lets go of that is this
        // one until `end_lend`, and ends the lend before it returns
        // (`input_admitted`), putting the frame back in `ingress` unless the
        // queue holds it. A queue that holds it does not let it go before
        // the input returns: the connection neither reads nor clears its
        // queue outside its own input and reads, and a reclaim of a
        // connection whose queue holds it does not happen during the
        // input (`reclaim` checks it in debug builds). The caller reads
        // the bytes no later than `end_ingress`.
        let bytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
        #[cfg(debug_assertions)]
        {
            let start = frame.as_ptr() as usize;
            self.ingress_bytes = Some(start..start + frame.len());
        }
        self.ingress = Some(frame);
        bytes
    }

    // Ends `lend_ingress`: the frame given back unless the queue holds it.
    // A frame the queue took and let go again is given back trimmed to the
    // part it took; its other bytes stay valid while it lives (`RxFrame::
    // advance`), so the caller may still read the slice it had over it.
    #[inline]
    pub(crate) fn end_ingress(&mut self) -> Option<RxFrame> {
        #[cfg(debug_assertions)]
        {
            self.ingress_bytes = None;
        }
        self.ingress.take()
    }

    /// Input of a received option-free IPv4 TCP segment with an optional
    /// NIC-supplied `rss_hash` (0 falls back to keyed software hashing).
    /// Performs a single 64 B 4-way SIMD lookup on established flows, bypassing
    /// SipHash, and falls back seamlessly for SYN, listener, TIME-WAIT, and
    /// stateless reset handling.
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
            if let Some(index) = self
                .tuples
                .predicted_ipv4_with_hash(destination, source, wire_ports, rss_hash)
            {
                let backing = if let Some(slot) = frame {
                    let held = slot.as_mut().is_some_and(|f| f.retain_slice(bytes));
                    held.then_some(slot)
                } else {
                    None
                };
                #[cfg(debug_assertions)]
                {
                    let at = bytes.as_ptr() as usize;
                    self.ingress_bytes = backing.is_some().then_some(at..at + bytes.len());
                }
                let result =
                    self.input_predicted(now, index, traffic_class, bytes, &metadata, backing);
                #[cfg(debug_assertions)]
                {
                    self.ingress_bytes = None;
                }
                return result;
            }
        }
        let ip = IpMetadata {
            source: IpAddr::V4(source),
            destination: IpAddr::V4(destination),
        };
        if let Some(slot) = frame
            && let Some(mut owned) = slot.take()
        {
            if owned.retain_slice(bytes) {
                // SAFETY: `lent` serves this input alone and ends before `end_ingress`.
                let lent = unsafe { self.lend_ingress(owned) };
                let result = self.input_scoped(
                    now,
                    ip,
                    None,
                    traffic_class,
                    Ipv4Options::default(),
                    lent,
                    metadata,
                );
                *slot = self.end_ingress();
                return result;
            }
            *slot = Some(owned);
        }
        self.input_scoped(
            now,
            ip,
            None,
            traffic_class,
            Ipv4Options::default(),
            bytes,
            metadata,
        )
    }

    /// Process a burst of incoming IPv4/IPv6 TCP segments with per-flow
    /// software TCP GRO coalescing (respecting `ack_quick <= 2` in slow start
    /// per RFC 5681 §4.2 and flushing immediately on PSH/FIN/SYN/RST/ECN/URG/
    /// non-TS options) and pure-ACK compression (disabled during slow start /
    /// active HyStart++ per RFC 9406 §4.3, recovery, window updates, ECN, SACK,
    /// or TX timestamps).
    pub fn input_batch(
        &mut self,
        now: Instant,
        segments: &mut [BatchSegment<'_>],
    ) -> Result<BatchInputSummary, EndpointError> {
        let mut summary = BatchInputSummary::default();
        let len = segments.len();
        let mut i = 0usize;
        while i < len {
            let predicted = {
                let seg = &segments[i];
                if seg.tcp.len() >= 20
                    && seg.tcp.len() <= u16::MAX as usize
                    && seg.tcp[13] & SYN == 0
                {
                    match (seg.ip.source, seg.ip.destination) {
                        (IpAddr::V4(src), IpAddr::V4(dst)) => {
                            let wire_ports = u32::from_be_bytes([
                                seg.tcp[0], seg.tcp[1], seg.tcp[2], seg.tcp[3],
                            ]);
                            self.tuples.predicted_ipv4_with_hash(
                                dst,
                                src,
                                wire_ports,
                                seg.rss_hash,
                            )
                        }
                        (IpAddr::V6(_), IpAddr::V6(_)) => {
                            self.predicted_plain_input(seg.ip, None, seg.tcp)
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            };

            let same_flow_next = i + 1 < len && {
                let a = &segments[i];
                let b = &segments[i + 1];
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
                    pseudo.parse_into(
                        segments[i].tcp,
                        segments[i].metadata.tcp_checksum_verified,
                        &mut parsed0,
                    );
                    if let Ok(seg0) = parsed0 {
                        let rcv_nxt = conn.batch_rcv_nxt();
                        let (snd_una, snd_nxt, max_snd_wnd) = conn.batch_snd_edges();
                        let ip0 = segments[i].ip;
                        let ports0 = [
                            segments[i].tcp[0],
                            segments[i].tcp[1],
                            segments[i].tcp[2],
                            segments[i].tcp[3],
                        ];

                        // --- CASE A: Consecutive Pure-ACK Compression ---
                        let ack0 = Seq(seg0.header.acknowledgment);
                        if seg0.payload.is_empty()
                            && seg0.header.flags == wire::ACK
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
                                let seg_ref = &segments[run_end];
                                if seg_ref.ip != ip0
                                    || seg_ref.tcp.len() < 20
                                    || seg_ref.tcp[..4] != ports0
                                    || seg_ref.metadata.timestamps != Default::default()
                                    || seg_ref.metadata.tcp_segment_size.is_some()
                                    || seg_ref.traffic_class & 3 == 3
                                {
                                    break;
                                }
                                let mut parsed_j = Err(wire::WireError::Truncated);
                                pseudo.parse_into(
                                    seg_ref.tcp,
                                    seg_ref.metadata.tcp_checksum_verified,
                                    &mut parsed_j,
                                );
                                let Ok(seg_j) = parsed_j else {
                                    break;
                                };
                                let ack_j = Seq(seg_j.header.acknowledgment);
                                if !seg_j.payload.is_empty()
                                    || seg_j.header.flags != wire::ACK
                                    || seg_j.carries_sack()
                                    || Seq(seg_j.header.sequence) != rcv_nxt
                                    || seg_j.header.window != seg0.header.window
                                    || !ack_j.after(prev_ack)
                                    || !snd_nxt.at_or_after(ack_j)
                                {
                                    break;
                                }
                                if let Some(prev_t) = prev_ts {
                                    let Some((ts_j, _)) = seg_j.options.timestamps else {
                                        break;
                                    };
                                    if !Seq(ts_j).at_or_after(Seq(prev_t)) {
                                        break;
                                    }
                                    prev_ts = Some(ts_j);
                                }
                                prev_ack = ack_j;
                                run_end += 1;
                            }
                            if run_end - i >= 2 {
                                // Preserve exact first causal-round RTT sample
                                // when `last_sent >= rtt_sample_after`: deliver
                                // `ACK_0` individually (setting `rtt_sample_after`),
                                // then compress the remaining ACKs `i+1..run_end`
                                // into `ACK_{run_end-1}` (which carries the exact
                                // minimum & latest departure sample for `Rack`).
                                let may_sample = conn.batch_pure_ack_may_sample_rtt();
                                if may_sample {
                                    let disp0 = self.input_batch_segment(
                                        now,
                                        Some(index),
                                        &mut segments[i],
                                    )?;
                                    summary.processed +=
                                        usize::from(disp0 == InputDisposition::Processed);
                                    summary.dropped +=
                                        usize::from(disp0 == InputDisposition::Dropped);
                                    let tail_start = i + 1;
                                    let compressed = (run_end - tail_start).saturating_sub(1);
                                    let disp = self.input_batch_segment(
                                        now,
                                        Some(index),
                                        &mut segments[run_end - 1],
                                    )?;
                                    summary.acks_compressed += compressed;
                                    summary.processed += compressed
                                        + usize::from(disp == InputDisposition::Processed);
                                    summary.dropped +=
                                        usize::from(disp == InputDisposition::Dropped);
                                } else {
                                    let compressed = run_end - i - 1;
                                    let disp = self.input_batch_segment(
                                        now,
                                        Some(index),
                                        &mut segments[run_end - 1],
                                    )?;
                                    summary.acks_compressed += compressed;
                                    summary.processed += compressed
                                        + usize::from(disp == InputDisposition::Processed);
                                    summary.dropped +=
                                        usize::from(disp == InputDisposition::Dropped);
                                }
                                i = run_end;
                                continue;
                            }
                        }

                        // --- CASE B: Per-Flow Software TCP GRO Data Coalescing ---
                        let max_segs = conn.batch_gro_max_segments();
                        let max_run_bytes = conn.batch_receive_window().min(65_535) as usize;
                        if max_segs >= 2
                            && !seg0.payload.is_empty()
                            && seg0.payload.len() <= u16::MAX as usize
                            && seg0.payload.len() <= max_run_bytes
                            && seg0.header.flags == wire::ACK
                            && segments[i].traffic_class & 3 != 3
                            && !seg0.carries_sack()
                            && seg0.options.mss.is_none()
                            && seg0.options.window_scale.is_none()
                            && !seg0.options.sack_permitted
                            && seg0.options.fast_open.is_none()
                            && Seq(seg0.header.sequence) == rcv_nxt
                            && snd_nxt.at_or_after(ack0)
                            && ack0.at_or_after(
                                snd_una.wrapping_add(0u32.wrapping_sub(max_snd_wnd)),
                            )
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
                                let seg_ref = &segments[j];
                                if seg_ref.ip != ip0
                                    || seg_ref.tcp.len() < 20
                                    || seg_ref.tcp[..4] != ports0
                                    || seg_ref.metadata.timestamps != Default::default()
                                    || seg_ref.metadata.tcp_segment_size.is_some()
                                    || seg_ref.traffic_class & 3 == 3
                                {
                                    break;
                                }
                                let mut parsed_j = Err(wire::WireError::Truncated);
                                pseudo.parse_into(
                                    seg_ref.tcp,
                                    seg_ref.metadata.tcp_checksum_verified,
                                    &mut parsed_j,
                                );
                                let Ok(seg_j) = parsed_j else {
                                    break;
                                };
                                let p_len = seg_j.payload.len();
                                if p_len == 0
                                    || p_len > seg_size
                                    || total_bytes + p_len > max_run_bytes
                                    || seg_j.header.flags & !(wire::ACK | wire::PSH) != 0
                                    || seg_j.header.flags & wire::ACK == 0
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
                                    let Some((ts_j, echo_j)) = seg_j.options.timestamps else {
                                        break;
                                    };
                                    if !Seq(ts_j).at_or_after(Seq(prev_t))
                                        || Some(echo_j) != echo0
                                    {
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
                                let ts_first_last =
                                    ts0.zip(prev_ts).map(|((first, _), last)| (first, last));
                                let traffic_class = segments[i + run_segs - 1].traffic_class;
                                if self.input_gro_run(
                                    now,
                                    index,
                                    traffic_class,
                                    &seg0,
                                    seg_size,
                                    &payloads[..run_segs],
                                    total_bytes,
                                    ts_first_last,
                                    last_push,
                                    &mut segments[i..i + run_segs],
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

            let disp = self.input_batch_segment(now, predicted, &mut segments[i])?;
            match disp {
                InputDisposition::Processed => summary.processed += 1,
                InputDisposition::Dropped => summary.dropped += 1,
            }
            i += 1;
        }
        Ok(summary)
    }

    #[allow(clippy::too_many_arguments)]
    fn input_gro_run(
        &mut self,
        now: Instant,
        index: usize,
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
        let none_backed = run_segments.iter().all(|s| s.backing.is_none());
        if !all_backed && !none_backed {
            return Ok(false);
        }
        if !self.fast_path_ensure_cold_input(index) {
            return Ok(false);
        }
        self.with_owner_turn_cold(self.id(index), |endpoint, finish| {
            endpoint.clock(now)?;
            let pressure = endpoint.budget.under_pressure();
            let total_frame_charge: u64 = if all_backed {
                let mut sum = 0u64;
                for s in run_segments.iter() {
                    sum = sum.saturating_add(s.backing.as_ref().unwrap().truesize() as u64);
                }
                sum.saturating_add(
                    (run_segs as u64) * (crate::rx_queue::RX_ENTRY_TRUESIZE as u64),
                )
            } else {
                (total_bytes as u64) + (crate::rx_queue::RX_ENTRY_TRUESIZE as u64)
            };
            let own_low = || endpoint.config.buffer_memory().low;
            let (room, low) = if !pressure
                && total_frame_charge <= endpoint.budget.local_low_room(own_low) as u64
            {
                (usize::MAX, true)
            } else {
                // Under memory pressure or near the low watermark, defer to
                // per-segment delivery so normal pruning/backpressure runs.
                return Ok(false);
            };
            let slot = endpoint.slots[index].as_mut().unwrap();
            slot.connection.receive_room = room;
            slot.connection.receive_memory_low = low;
            slot.connection.hold_establishment = false;
            slot.connection.memory_pressure = pressure;
            slot.received_dscp = Some(traffic_class >> 2);

            let mut scratch: [Option<RxFrame>; 32] = core::array::from_fn(|_| None);
            let backed = if all_backed {
                for (dst, src) in scratch[..run_segs].iter_mut().zip(run_segments.iter_mut()) {
                    *dst = src.backing.take();
                }
                Some(&mut scratch[..run_segs])
            } else {
                None
            };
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
                &mut endpoint.tx_pool,
                now,
                first_segment,
                seg_size,
                payloads,
                total_bytes,
                ts_first_last,
                last_push,
                backed,
            )?;
            if !committed {
                if all_backed {
                    for (dst, src) in run_segments.iter_mut().zip(scratch[..run_segs].iter_mut()) {
                        dst.backing = src.take();
                    }
                }
                return Ok(false);
            }
            if slot.connection.accepted_metadata
                && slot
                    .received_ipv4_options
                    .as_ref()
                    .is_none_or(|options| !options.is_empty())
            {
                Self::save_ipv4_options(slot, Ipv4Options::default(), None);
            }
            let charge = slot.connection.settle_receive_charge();
            if let Some((old, new)) = charge {
                endpoint.recharge(old, new);
            }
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
        if let Some(index) = predicted {
            let backing = if seg.backing.as_mut().is_some_and(|f| f.retain_slice(seg.tcp)) {
                Some(&mut seg.backing)
            } else {
                None
            };
            #[cfg(debug_assertions)]
            {
                let at = seg.tcp.as_ptr() as usize;
                self.ingress_bytes = backing.is_some().then_some(at..at + seg.tcp.len());
            }
            let result = self.input_predicted(
                now,
                index,
                seg.traffic_class,
                seg.tcp,
                &seg.metadata,
                backing,
            );
            #[cfg(debug_assertions)]
            {
                self.ingress_bytes = None;
            }
            return result;
        }
        if let (IpAddr::V4(src), IpAddr::V4(dst)) = (seg.ip.source, seg.ip.destination) {
            return self.input_ipv4_tcp_with_hash(
                now,
                src,
                dst,
                seg.traffic_class,
                seg.rss_hash,
                seg.tcp,
                Some(&mut seg.backing),
                seg.metadata,
            );
        }
        if let Some(mut owned) = seg.backing.take() {
            if owned.retain_slice(seg.tcp) {
                // SAFETY: `lent` serves this input alone and ends before `end_ingress`.
                let lent = unsafe { self.lend_ingress(owned) };
                let result = self.input_scoped(
                    now,
                    seg.ip,
                    None,
                    seg.traffic_class,
                    Ipv4Options::default(),
                    lent,
                    seg.metadata,
                );
                seg.backing = self.end_ingress();
                return result;
            }
            seg.backing = Some(owned);
        }
        self.input_scoped(
            now,
            seg.ip,
            None,
            seg.traffic_class,
            Ipv4Options::default(),
            seg.tcp,
            seg.metadata,
        )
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

    // Input whose tuple is scoped by `zone` (the arrival link of a scoped
    // managed input; raw input is unscoped).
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
            return self.input_predicted(now, index, traffic_class, bytes, &metadata, None);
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
        let tuple = Tuple {
            local: SocketAddr::new(ip.destination, segment.header.destination_port),
            remote: SocketAddr::new(ip.source, segment.header.source_port),
        };
        let tuple = ScopedTuple { tuple, zone };
        let target = self.lookup(tuple);
        self.input_admitted(
            now,
            ip,
            tuple,
            target,
            traffic_class,
            options,
            route,
            &segment,
            metadata,
        )
    }

    // The table entry identifies this connection and is its scoped tuple.
    // Look at that tuple only on branches that actually need the addresses.
    #[allow(clippy::too_many_arguments)]
    fn input_connection<const PREDICTED: bool>(
        &mut self,
        now: Instant,
        index: usize,
        traffic_class: u8,
        // None denotes the option-free IPv4 path.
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
                    now, index, traffic_class, received_options, segment, metadata, backing, finish,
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
        // A connection keeps its tuple only until its terminal reset is
        // generated (`poll_transmit`), then is unmapped: Linux sends that
        // reset from tcp_close itself (tcp_send_active_reset) and keeps
        // nothing of the tuple after it.
        if slot.connection.reset_pending() {
            self.drop_segment(DropReason::TcpClose, slot.connection.scoped_tuple(), segment);
            return Ok(InputDisposition::Dropped);
        }
        // Apply freshness to the same connection requests accepted by the
        // passive factory, including SYN data and auxiliary control flags.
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
            !PREDICTED
                && slot.connection.state() == State::SynSent
                && segment.header.flags & (SYN | ACK | RST) == SYN
        });
        // An unaccepted child yet to join its listener's accept queue
        // completes its handshake only if the queue has room.
        let hold = slot
            .listener
            .filter(|_| !slot.accepted_ready)
            .is_some_and(|parent| {
                self.listener(parent)
                    .is_ok_and(|listener| listener.accept_queue_full())
            });
        let authorization = if let Some(id) = authority {
            let tuple = slot.connection.scoped_tuple();
            Some(self.crossing_syn_authorization(id, tuple, segment))
        } else {
            None
        };
        let slot = self.slots[index].as_mut().unwrap();
        let pressure = self.budget.under_pressure();
        let backing = backing.unwrap_or(&mut self.ingress);
        // Only text schedules a frame. A backend frame keeps its truesize
        // through trimming; a copied segment takes at most its payload length.
        if !segment.payload.is_empty() {
            let frame_size = backing
                .as_ref()
                .map_or(segment.payload.len(), RxFrame::truesize);
            // The charge is a u32 truesize or a byte slice length (at most
            // isize::MAX). Adding the entry fits u64 even on a 32-bit host
            // whose backend reports u32::MAX.
            let frame_charge = frame_size as u64 + crate::rx_queue::RX_ENTRY_TRUESIZE as u64;
            let own_low = || self.config.buffer_memory().low;
            let (room, low) = if !pressure
                && frame_charge <= self.budget.local_low_room(own_low) as u64
            {
                (usize::MAX, true)
            } else {
                Self::receive_budget(
                    &self.budget,
                    &self.config,
                    &slot.connection,
                    pressure,
                    frame_size,
                )
            };
            slot.connection.receive_room = room;
            slot.connection.receive_memory_low = low;
        }
        slot.connection.hold_establishment = hold;
        slot.connection.memory_pressure = pressure;
        slot.received_dscp = Some(traffic_class >> 2);
        let backing = (!segment.payload.is_empty() && backing.is_some()).then_some(backing);
        // Ingress admission checked these timestamps and any GRO size
        // against the parsed segment before choosing an owner.
        let admitted = if let Some(metadata) = metadata {
            if authorization.is_none()
                && !slot.connection.has_rx_timestamps
                && metadata.timestamps.software.is_none()
                && metadata.timestamps.hardware.is_none()
            {
                slot.connection
                    .input_backed_gro_in(
                        &mut self.tx_pool,
                        now,
                        traffic_class,
                        segment,
                        metadata.tcp_segment_size,
                        backing,
                    )
                    .map(|()| false)
            } else {
                let tx_pool = &mut self.tx_pool;
                slot.connection.with_input_lend(backing, |c| {
                    c.input_validated_in(
                        tx_pool,
                        now,
                        traffic_class,
                        segment,
                        metadata,
                        authorization,
                    )
                })
            }
        } else {
            debug_assert!(authorization.is_none());
            slot.connection
                .input_backed_no_metadata_in(&mut self.tx_pool, now, traffic_class, segment, backing)
                .map(|()| false)
        };
        let dropped = slot.connection.dropped.take();
        // Every receive memory event starts in try_rmem_schedule's prune
        // path. Skip touching `ConnectionCold` unless pruning actually ran.
        let events = if slot.connection.has_receive_events {
            slot.connection.has_receive_events = false;
            let counters = &mut slot.connection.cold.receive_events;
            debug_assert!(counters.prune_called != 0 || *counters == Default::default());
            (counters.prune_called != 0).then(|| core::mem::take(counters))
        } else {
            debug_assert_eq!(slot.connection.cold.receive_events, Default::default());
            None
        };
        let admitted = admitted?;
        debug_assert!(!PREDICTED || !admitted);
        if !PREDICTED && admitted {
            slot.fast_open_owner = authority;
        }
        if slot.connection.accepted_metadata {
            if let Some((options, route)) = received_options {
                Self::save_ipv4_options(slot, *options, route.copied());
            } else if slot
                .received_ipv4_options
                .as_ref()
                .is_none_or(|options| !options.is_empty())
            {
                Self::save_ipv4_options(slot, Ipv4Options::default(), None);
            }
        }
        slot.connection.hold_establishment = false;
        // The data the input took into, or released from, the receive
        // queue, as Linux charges an skb when it is queued.
        let charge = slot.connection.settle_receive_charge();
        // Linux counts it at tcp_v4_syn_recv_sock's exit_overflow.
        let mut held = false;
        if let Some(reason) = dropped {
            let tuple = slot.connection.scoped_tuple();
            held = reason == DropReason::TcpListenOverflow;
            if held {
                self.count_listen_drop(true);
            }
            self.drop_segment(reason, tuple, segment);
        }
        if let Some(events) = events {
            let tuple = self.slots[index].as_ref().unwrap().connection.scoped_tuple();
            self.receive_memory_events(events, tuple);
        }
        if let Some((old, new)) = charge {
            self.recharge(old, new);
        }
        self.maybe_shrink_and_settle_tx_pool();
        self.refresh_in_turn(index, finish);
        Ok(if held {
            InputDisposition::Dropped
        } else {
            InputDisposition::Processed
        })
    }

    // `input_scoped` of a segment `ingress_admission` admitted, for `tuple`,
    // whose connection slot or TIME-WAIT record (if any) is `target`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn input_admitted(
        &mut self,
        now: Instant,
        ip: IpMetadata,
        tuple: ScopedTuple,
        target: Option<Target>,
        traffic_class: u8,
        options: Ipv4Options,
        route: Option<SourceRoute>,
        segment: &wire::Segment<'_>,
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        let timestamps = metadata.timestamps;
        let zone = tuple.zone;
        if let Some(Target::Connection(index)) = target {
            return self.input_connection::<false>(
                now,
                index,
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
                    Target::TimeWait(index),
                    tuple,
                    traffic_class,
                    options,
                    segment,
                    timestamps,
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
                    if let crate::time_wait::Input::Dropped(reason) = input {
                        self.drop_segment(reason, tuple, segment);
                    }
                }
            }
            return Ok(InputDisposition::Processed);
        }
        if let Some(listener) = self.match_listener(tuple.tuple.local, zone) {
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
            //# An incoming RST should be ignored.  Return.
            if segment.header.flags & RST != 0 {
                self.drop_segment(DropReason::TcpReset, tuple, segment);
                return Ok(InputDisposition::Dropped);
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
            //# Any acknowledgment is bad if it arrives on a connection still
            //# in the LISTEN state.  An acceptable reset segment should be
            //# formed for any arriving ACK-bearing segment.
            if segment.header.flags & ACK != 0 {
                self.reset_for(ip, zone, segment, route);
                // Linux's tcp_rcv_state_process returns TCP_FLAGS for it.
                self.drop_segment(DropReason::TcpFlags, tuple, segment);
                return Ok(InputDisposition::Processed);
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.2
            //# Drop the segment and return.
            if segment.header.flags & SYN == 0 {
                self.drop_segment(DropReason::TcpFlags, tuple, segment);
                return Ok(InputDisposition::Dropped);
            }
            if let Some(refusal) = self.passive_refusal(now, None, listener, tuple, segment) {
                if refusal != PassiveRefusal::Invalid {
                    self.count_listen_drop(refusal == PassiveRefusal::AcceptQueue);
                    self.memory_refused_opens += u64::from(refusal == PassiveRefusal::Memory);
                }
                self.drop_segment(refusal.reason(), tuple, segment);
                return Ok(InputDisposition::Dropped);
            }
            let record = self.listeners[listener.slot].as_ref().unwrap();
            let application_timeout = record.application_timeout_us;
            let handshake_retransmission_limit = record.handshake_retransmission_limit;
            let buffer_capacities = record.buffer_capacities;
            let buffer_locks = record.buffer_locks;
            let rx_ranges = record.rx_timestamp_capacity;
            let iss = self.isn(tuple);
            let mut connection = match self.new_connection_with_buffers(
                tuple.tuple,
                iss,
                Some(segment),
                buffer_capacities,
                buffer_locks,
                rx_ranges,
                timestamps,
            ) {
                Ok(connection) => connection,
                Err(Error::NoMemory) => {
                    self.count_listen_drop(false);
                    self.drop_segment(DropReason::MemoryRefused, tuple, segment);
                    return Ok(InputDisposition::Dropped);
                }
                Err(error) => return Err(error.into()),
            };
            connection.set_handshake_retransmission_limit(handshake_retransmission_limit);
            if let Err(error) = connection.set_application_timeout(application_timeout) {
                self.recycle_connection(connection);
                return Err(error.into());
            }
            match self.insert(connection, Some(listener), None) {
                Ok(id) => {
                    let slot = self.slots[id.slot].as_mut().unwrap();
                    slot.received_dscp = Some(traffic_class >> 2);
                    Self::save_ipv4_options(slot, options, route);
                    return Ok(InputDisposition::Processed);
                }
                Err(EndpointError::LimitReached) => {
                    self.count_listen_drop(false);
                    self.drop_segment(DropReason::TcpConnectionLimit, tuple, segment);
                    return Ok(InputDisposition::Dropped);
                }
                Err(error) => return Err(error),
            }
        }
        self.reset_for(ip, zone, segment, route);
        self.drop_segment(DropReason::NoSocket, tuple, segment);
        Ok(InputDisposition::Dropped)
    }

    // Record the discard of a received segment `bytes` (`ingress_admission`'s
    // None).
    #[cold]
    #[inline(never)]
    fn drop_input<T>(&mut self, reason: DropReason, ip: IpMetadata, bytes: &[u8]) -> Option<T> {
        self.drops.record(reason, self.now, bytes.len(), || {
            received_subject(ip, bytes)
        });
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
        let tuple = self.slots[index]
            .as_ref()
            .unwrap()
            .connection
            .scoped_tuple();
        self.drop_segment(DropReason::FastPathSyncPending, tuple, segment);
        Ok(InputDisposition::Dropped)
    }

    // Record the discard of an admitted segment of `tuple`.
    #[cold]
    #[inline(never)]
    fn drop_segment(
        &mut self,
        reason: DropReason,
        tuple: ScopedTuple,
        segment: &wire::Segment<'_>,
    ) {
        let len = 20 + segment.raw_options.len() + segment.payload.len();
        self.drops
            .record(reason, self.now, len, || crate::DropSubject::Transport {
                protocol: 6,
                source: tuple.tuple.remote,
                destination: tuple.tuple.local,
            });
    }

    // A prediction counts only after comparing both addresses and ports to
    // a live IPv4 table entry. SYN can need a new path (TIME-WAIT reuse).
    fn predicted_plain_input(
        &self,
        ip: IpMetadata,
        options: Option<&Ipv4Options>,
        bytes: &[u8],
    ) -> Option<usize> {
        let (IpAddr::V4(local), IpAddr::V4(remote)) = (ip.destination, ip.source) else {
            return None;
        };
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
        self.tuples.predicted_ipv4(local, remote, wire_ports)
    }

    // Tuple prediction compares both transport endpoints. The connection
    // therefore supplies the incoming addresses for policy and diagnostics.
    fn predicted_addresses(&self, index: usize) -> IpMetadata {
        let ip = &self.slots[index].as_ref().unwrap().connection.ip;
        IpMetadata {
            source: ip.destination,
            destination: ip.source,
        }
    }

    fn input_predicted(
        &mut self,
        now: Instant,
        index: usize,
        traffic_class: u8,
        bytes: &[u8],
        metadata: &crate::RxPacketMetadata,
        backing: Option<&mut Option<RxFrame>>,
    ) -> Result<InputDisposition, EndpointError> {
        let ancillary = (metadata.tcp_segment_size.is_some()
            || metadata.timestamps.software.is_some()
            || metadata.timestamps.hardware.is_some())
        .then_some(metadata);
        if let Some(metadata) = ancillary {
            metadata
                .timestamps
                .validate(self.config.connection.timebase)?;
        }
        // Tuple prediction already matched this destination against the
        // socket. A fixed policy admitted that address at open; a callback
        // can still change its decision while the socket is live.
        #[cfg(debug_assertions)]
        {
            let ip = self.predicted_addresses(index);
            debug_assert!(valid_address(ip.source) && valid_address(ip.destination));
            debug_assert!(
                !matches!(self.address_policy, AddressPolicy::Local(address) if address != ip.destination)
            );
        }
        if let AddressPolicy::Callback(check) = &self.address_policy {
            let ip = self.predicted_addresses(index);
            if !check(AddressValidation::Incoming {
                source: ip.source,
                destination: ip.destination,
            }) {
                self.drop_input::<()>(DropReason::AddressPolicy, ip, bytes);
                return Ok(InputDisposition::Dropped);
            }
        }
        // The Internet checksum adds the addresses in either direction.
        let pseudo = self.slots[index]
            .as_ref()
            .unwrap()
            .connection
            .pseudo_header();
        let mut parsed = Err(wire::WireError::Truncated);
        pseudo.parse_into(bytes, metadata.tcp_checksum_verified, &mut parsed);
        let Some(segment) = self.admit_segment(
            |ep| ep.predicted_addresses(index),
            bytes,
            ancillary,
            parsed.as_ref().map_err(|e| *e),
        )?
        else {
            return Ok(InputDisposition::Dropped);
        };
        self.input_connection::<true>(
            now,
            index,
            traffic_class,
            None,
            segment,
            ancillary,
            backing,
        )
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
                if let Some(metadata) = metadata {
                    metadata.validate_segment(segment.borrow())?;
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

    /// Non-constructing wire, address and received-route admission shared by
    /// raw and managed input. A managed factory runs this before preparing
    /// path authority, so input this Endpoint silently discards can neither
    /// consume a provider transaction nor surface as an embedding error.
    /// `Ok(None)` is the ordinary discard.
    pub(crate) fn ingress_admission<'a>(
        &mut self,
        ip: IpMetadata,
        zone: Option<ntcp_path::LinkId>,
        options: Ipv4Options,
        bytes: &'a [u8],
        metadata: crate::RxPacketMetadata,
    ) -> Result<Option<(Option<SourceRoute>, wire::Segment<'a>)>, EndpointError> {
        metadata
            .timestamps
            .validate(self.config.connection.timebase)?;
        if !options.is_empty()
            // Disabled IPv4 options refuse source routes only; RR, Timestamp
            // and unknown options are retained as metadata (RFC 1122 3.2.1.8).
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

        // Scoped to the required ingress-context policy; no subnet is inferred.
        // Jumbo-link TCP is not supported by this endpoint profile.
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

        // Scoped to the required ingress-context policy; no subnet is inferred.
        !valid_address(ip.destination)
            || ip.source.is_ipv4() != ip.destination.is_ipv4()
            // Managed path authority needs a zone for an IPv6 link-local
            // address (RFC 4007): input without its arrival link is
            // unsupported here rather than an authority failure.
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

    /// Non-constructing passive factory admission shared by the listener and
    /// TIME-WAIT reuse factories and by the managed pre-check: backlog,
    /// transport resources and, for reuse, the old record's reset/freshness
    /// state. A failure is the ordinary silent discard.
    pub(crate) fn passive_room(
        &self,
        now: Instant,
        target: Option<Target>,
        listener: ListenerId,
        tuple: ScopedTuple,
        syn: &wire::Segment<'_>,
    ) -> bool {
        self.passive_refusal(now, target, listener, tuple, syn)
            .is_none()
    }

    // Why `passive_room` refuses a SYN. A SYN that may not reopen its
    // TIME-WAIT connection is that connection's to answer and never reaches
    // the listener's queue, as in Linux, so it is told apart first.
    fn passive_refusal(
        &self,
        now: Instant,
        target: Option<Target>,
        listener: ListenerId,
        tuple: ScopedTuple,
        syn: &wire::Segment<'_>,
    ) -> Option<PassiveRefusal> {
        let fresh = match target {
            Some(Target::Connection(index)) => {
                let slot = self.slots[index].as_ref().unwrap();
                !slot.connection.reset_pending()
                    && slot
                        .connection
                        .reuse_syn(now, syn, self.new_connection_timestamps())
            }
            Some(Target::TimeWait(index)) => {
                self.time_wait
                    .record(index)
                    .reuse_syn(now, syn, self.new_connection_timestamps())
            }
            None => true,
        };
        if !fresh {
            return Some(PassiveRefusal::TimeWait);
        }
        let record = self.listeners[listener.slot].as_ref().unwrap();
        // In Linux's order (tcp_conn_request): the SYN queue, which a SYN
        // reopening a TIME-WAIT skips, then the accept queue. Without SYN
        // cookies a full SYN queue drops the SYN, as Linux's does with
        // tcp_syncookies=0 (TCPReqQFullDrop); Linux's default,
        // tcp_syncookies=1, answers it with a cookie SYN-ACK instead.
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
            Some(_) => self.room_for().err().map(|error| {
                if error == Error::NoMemory.into() {
                    PassiveRefusal::Memory
                } else {
                    PassiveRefusal::Resources
                }
            }),
        }
    }

    // A SYN, or the last ACK of a handshake, a listener took and dropped
    // (`listen_drops`), one refused for its full accept queue also an
    // overflow (`listen_overflows`).
    fn count_listen_drop(&mut self, overflow: bool) {
        self.listen_overflows += u64::from(overflow);
        self.listen_drops += 1;
    }

    // RFC 9293 section 3.6.1 MAY-2 is recorded as an exception: the new
    // incarnation's ISN follows the old one's (reuse_iss), but the old
    // TIME-WAIT ends when the new connection takes the tuple, as in Linux,
    // and nothing returns to it if the SYN was an old duplicate.
    //
    // `None` leaves the SYN to the TIME-WAIT, which answers it as it does
    // any SYN, with its challenge ACK: a SYN that is not fresh, or finds no
    // listener. Linux does the same (tcp_timewait_state_process returns
    // TCP_TW_ACK_OOW for the first, and tcp_v4_rcv's TCP_TW_SYN falls through
    // to the timewait ACK for the second), where RFC 6191 drops the SYN
    // silently; duvet/rfc6191-todos.toml records that exception.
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
    fn reopen_time_wait(
        &mut self,
        target: Target,
        scoped: ScopedTuple,
        traffic_class: u8,
        options: Ipv4Options,
        syn: &wire::Segment<'_>,
        timestamps: RxPacketTimestamps,
    ) -> Result<Option<InputDisposition>, EndpointError> {
        let tuple = scoped.tuple;
        let Some(listener) = self.match_listener(tuple.local, scoped.zone) else {
            return Ok(None);
        };
        match self.passive_refusal(self.now, Some(target), listener, scoped, syn) {
            Some(PassiveRefusal::TimeWait) => return Ok(None),
            Some(refusal) => {
                self.count_listen_drop(refusal == PassiveRefusal::AcceptQueue);
                self.memory_refused_opens += u64::from(refusal == PassiveRefusal::Memory);
                self.drop_segment(refusal.reason(), scoped, syn);
                return Ok(Some(InputDisposition::Dropped));
            }
            None => {}
        }
        // Past the SYN queue's bound, the child needs room of its own among
        // the listener's children.
        if self.listeners[listener.slot]
            .as_mut()
            .unwrap()
            .children
            .try_reserve(1)
            .is_err()
        {
            self.count_listen_drop(false);
            self.drop_segment(DropReason::MemoryRefused, scoped, syn);
            return Ok(Some(InputDisposition::Dropped));
        }
        let record = self.listeners[listener.slot].as_ref().unwrap();
        let application_timeout = record.application_timeout_us;
        let handshake_retransmission_limit = record.handshake_retransmission_limit;
        let buffer_capacities = record.buffer_capacities;
        let buffer_locks = record.buffer_locks;
        let rx_ranges = record.rx_timestamp_capacity;
        let candidate = self.isn(scoped);
        let (iss, offset) = match target {
            Target::Connection(index) => {
                let old = &self.slots[index].as_ref().unwrap().connection;
                (old.reuse_iss(candidate), old.timestamp_offset())
            }
            Target::TimeWait(index) => {
                let old = self.time_wait.record(index);
                (old.reuse_iss(candidate), old.timestamp_offset)
            }
        };
        // Allocate the entire bounded child before transferring tuple ownership.
        // The old incarnation keeps TIME-WAIT until the child takes its tuple.
        let mut connection = match self.new_connection_with_buffers(
            tuple,
            iss,
            Some(syn),
            buffer_capacities,
            buffer_locks,
            rx_ranges,
            timestamps,
        ) {
            Ok(connection) => connection,
            Err(Error::NoMemory) => {
                self.count_listen_drop(false);
                self.drop_segment(DropReason::MemoryRefused, scoped, syn);
                return Ok(Some(InputDisposition::Dropped));
            }
            Err(error) => return Err(error.into()),
        };
        // Reuse keeps the old local virtual clock: peer PAWS must not see a
        // random jump. Candidate failure leaves the old offset/timer untouched.
        connection.set_timestamp_offset(offset);
        connection.set_handshake_retransmission_limit(handshake_retransmission_limit);
        if let Err(error) = connection.set_application_timeout(application_timeout) {
            self.recycle_connection(connection);
            return Err(error.into());
        }
        let id = self.insert(connection, Some(listener), Some(target))?;
        let slot = self.slots[id.slot].as_mut().unwrap();
        slot.received_dscp = Some(traffic_class >> 2);
        // Input validated the route before selecting the TIME-WAIT reuse path.
        let route = match tuple.remote.ip() {
            IpAddr::V4(source) => options.return_route(source),
            _ => None,
        };
        Self::save_ipv4_options(slot, options, route);
        Ok(Some(InputDisposition::Processed))
    }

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
            now: self.now,
        })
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
        let index = id.slot;
        let reserved = self.is_output_reserved(id);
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
        let room = if accepted == 0 || connection.send_storage_fits_in(writer.pool, accepted, kind)
        {
            if accepted != 0 {
                connection.memory_released();
            }
            if writer.slot.memory_retry.is_some() && !connection.send_memory_throttled() {
                writer.stop_wait(index);
            }
            accepted
        } else {
            drop(writer);
            self.write_room_grow_slow(id, accepted, kind)?
        };
        Ok(room)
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
        let grant = match writer.prepare_write_growth(accepted, kind) {
            WriteGrowth::Granted(grant) => grant,
            WriteGrowth::WakeAfterReclaim { old_charge } => {
                self.wake_memory_waiters();
                writer = self.write_slot(id)?;
                let available = writer.growth_room(writer.slot.connection.buffer_charge());
                writer.grow_prefix(old_charge, accepted, kind, available)
            }
        };
        if grant.wake {
            self.wake_memory_waiters();
            writer = self.write_slot(id)?;
        }
        if let Some(total) = grant.refused_total {
            let memory = writer.budget.memory(writer.config.buffer_memory());
            writer.budget.attempted(total, writer.now, memory);
            if writer.budget.under_pressure() {
                writer
                    .slot
                    .connection
                    .moderate_send_in(writer.pool, grant.approved);
            }
            // Registration can visit other waiters after a group return.
            self.memory_throttled(index);
            if self.budget.under_pressure() {
                self.fast_path_check_memory_pressure();
            }
            Ok(grant.approved.min(accepted))
        } else {
            writer.stop_wait(index);
            if self.budget.under_pressure() {
                self.fast_path_check_memory_pressure();
            }
            Ok(grant.approved)
        }
    }

    #[cold]
    #[inline(never)]
    fn write_room_post_copy_slow(
        &mut self,
        id: ConnectionId,
        settled_wake: bool,
        settled_pressure: bool,
        short_write: bool,
    ) {
        if settled_wake {
            self.wake_memory_waiters();
        }
        if settled_pressure {
            self.fast_path_check_memory_pressure();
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

    // What `connection`, charged `charge`, may add to the budget for its send
    // storage, after Linux's __sk_mem_raise_allocated: a tuned direction at
    // its floor and fair share may not pass the pressure threshold, and
    // under pressure may not grow. Otherwise only the hard cap applies.
    fn send_growth_budget(
        config: &EndpointConfig,
        budget: &crate::memory::Budget,
        connection: &Connection,
        charge: usize,
    ) -> usize {
        let room = budget
            .high(config.max_buffer_bytes)
            .saturating_sub(budget.allocated());
        if !connection.send_tuned() || connection.send_below_min() {
            return room;
        }
        let memory = budget.memory(config.buffer_memory());
        if charge.saturating_mul(budget.sockets()) < memory.high {
            room
        } else if budget.under_pressure() {
            0
        } else {
            room.min(memory.pressure.saturating_sub(budget.allocated()))
        }
    }

    fn send_growth_room(&self, connection: &Connection, charge: usize) -> usize {
        Self::send_growth_budget(&self.config, &self.budget, connection, charge)
    }

    // The budget's room for a connection's receive memory: Linux's
    // __sk_mem_raise_allocated for SK_MEM_RECV, which grants a socket below
    // tcp_rmem[0] whatever pressure.
    fn receive_budget(
        budget: &crate::memory::Budget,
        config: &EndpointConfig,
        connection: &Connection,
        pressure: bool,
        frame_size: usize,
    ) -> (usize, bool) {
        let forward = connection.receive_forward();
        // Prepaid bytes remain available even if another owner filled the
        // budget. Only a prune outside pressure can use the low watermark.
        // An established ACK leaves its receive queue intact before text.
        if Connection::receive_frame_fits(forward, frame_size)
            && (pressure
                || connection.state() == State::Established
                    && connection.receive_queue_within_limit())
        {
            return (usize::MAX, false);
        }
        let memory = budget.memory(config.buffer_memory());
        let allocated = budget.allocated();
        let mut room = memory.high.saturating_sub(allocated);
        if !connection.receive_below_min() {
            let sockets = budget.sockets();
            // A connection's charged storage is part of this endpoint's
            // charge even in a shared group. Walk the socket's allocations
            // only if this upper bound could reach its fair share.
            if budget.charged().saturating_mul(sockets) >= memory.high
                && connection
                    .buffer_charge()
                    .saturating_add(connection.send_chunk_bytes())
                    .saturating_mul(sockets) >= memory.high
            {
                room = if pressure {
                    0
                } else {
                    room.min(memory.pressure.saturating_sub(allocated))
                };
            }
        }
        // Its forward allocation is charged already: sk_rmem_schedule takes
        // what sk_forward_alloc covers before __sk_mem_schedule.
        (room.saturating_add(forward), allocated < memory.low)
    }

    // Counts what a connection's receive memory rules did, and records the
    // out-of-order frames a prune dropped.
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

    // A write of the connection at `index` found its storage growth refused.
    // Besides the wakes that returns bring (`wake_memory_waiters`), it looks
    // again after a random delay, as Linux's sk_stream_wait_memory sleeps a
    // writer whose send buffer has room but whose memory was refused at
    // most vm_wait before it retries: what decides its growth also changes
    // without a return to wake it (the group's connections and thresholds,
    // another member's return still held in its reserve), and a wake may
    // come late. The first refusal arms it; later ones keep that deadline.
    fn memory_throttled(&mut self, index: usize) {
        self.memory_throttled_writes += 1;
        self.memory_refused_growths += 1;
        // A member of shared buffer memory flags its waiters for the others
        // to wake it, then looks for memory they returned meanwhile and
        // wakes its other waiters with it. Not this one: its write, under
        // way, takes what its storage holds, and a wake now would let the
        // write grow with no budget; it looks again at its retry.
        self.memory_waiters.remove(index);
        self.budget.set_waiting(true);
        if self.budget.poll_returns() {
            self.wake_memory_waiters();
        }
        self.memory_waiters.push(index);
        self.budget.set_waiting(true);
        if self.slots[index].as_ref().unwrap().memory_retry.is_none() {
            let retry = self.now.saturating_add(self.memory_retry_delay());
            let slot = self.slots[index].as_mut().unwrap();
            slot.memory_retry = Some(retry);
            // A write refused whole refreshes nothing.
            let reserved = self.slot_output_reserved(index);
            let slot = self.slots[index].as_ref().unwrap();
            self.timer_turn
                .refresh(&mut self.deadlines, index, slot, reserved, false);
        }
    }

    // Memory came back to the budget: wake the connections whose writes
    // were refused, oldest first, each to try its growth again with its next
    // write (sk_stream_wait_memory's writer retrying sk_wmem_schedule), while
    // the growth that write needs to take a byte fits (`send_growth_fit`),
    // each counted against the room, so that one return wakes no more
    // writers than it can feed. A woken connection is writable if
    // `stream_writable` holds (Linux's sk_stream_write_space test); one
    // whose write is refused again (others took the memory meanwhile)
    // waits at the end. Linux wakes no writer on another socket's return
    // (its writers retry after vm_wait, `memory_throttled`); ntcp's returns
    // wake them so that memory one connection frees reaches another at once.
    // A connection whose growth does not fit (no room under the cap, less
    // than it needs, or pressure holding it to its fair share) is not woken:
    // its Writable would only bring the same refusal, which an
    // edge-triggered writer would retry at once. It ends the wake and moves
    // to the end, so that it holds up no other and a wake visits the
    // connections it wakes and one more.
    fn wake_memory_waiters(&mut self) {
        let mut spent = 0usize;
        loop {
            let Some(index) = self.memory_waiters.iter().next() else {
                self.budget.set_waiting(false);
                break;
            };
            self.memory_waiters.remove(index);
            // Reclaim takes a connection off the list.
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

    // The bytes the next write of `connection` must grow its storage by to
    // take any (`Connection::send_next_growth`, as the storage is now), if
    // they fit what it may add (`send_growth_room`) less `spent`, taken by
    // the writers a wake woke before it: then that write takes bytes.
    fn send_growth_fit(&self, connection: &Connection, spent: usize) -> Option<usize> {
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

    // The waiter at `index` reached its retry (`memory_throttled`): as
    // sk_stream_wait_memory returns after vm_wait for tcp_sendmsg to try
    // sk_wmem_schedule again, it is woken if its growth fits now
    // (`send_growth_fit`), and otherwise waits another random delay, with
    // no event: a blocking Linux writer's retry raises no poll edge either.
    // Its caller refreshes it.
    fn retry_memory(&mut self, index: usize) {
        let slot = self.slots[index].as_ref().unwrap();
        let connection = &slot.connection;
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

    // The connection at `index` waits for memory no more.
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

    // Linux's vm_wait, get_random_u32_below(HZ / 5) + 2 jiffies: with HZ
    // 1000, 2 to 201 ms.
    fn memory_retry_delay(&mut self) -> Instant {
        use core::hash::Hasher;
        self.memory_retry_draws += 1;
        let mut hash = siphasher::sip::SipHasher13::new_with_key(&self.lookup_key);
        hash.write(b"ntcp memory retry");
        hash.write_u64(self.memory_retry_draws);
        let ms = hash.finish() % 200 + 2;
        self.config.connection.timebase.ticks_from_us(ms * 1000)
    }

    /// Admit an immutable payload prefix without copying its bytes. The caller
    /// owns the backing allocation's budget; the endpoint charges its bounded
    /// queued-byte and range metadata. Partial ACKs retain the unacknowledged
    /// range. Backend clones can outlive ACK or connection termination.
    /// A payload that continues the last one queued (`Payload::join`) extends
    /// its span. Any other takes a span of its own, and is refused with
    /// `InvalidArgument` while the connection holds MAX_SHARED_SEGMENTS, as
    /// Linux refuses more than UIO_MAXIOV buffers with EINVAL; ACKs free
    /// spans.
    pub fn write_shared(
        &mut self,
        id: ConnectionId,
        payload: crate::Payload,
        more: bool,
        end_of_record: bool,
        lowat: Option<u32>,
    ) -> Result<usize, EndpointError> {
        self.with_owner_turn(id, |endpoint, finish| {
            // A span the connection may not take grows nothing.
            if !payload.is_empty()
                && !endpoint
                    .slot(id)?
                    .connection
                    .admits_shared(&payload, Self::MAX_SHARED_SEGMENTS)
            {
                return Err(Error::InvalidArgument.into());
            }
            let new_entries = if payload.is_empty() {
                0
            } else {
                endpoint.slot(id)?.connection.needed_entries_for_shared(&payload)
            };
            let room = endpoint.prepare_write_metadata(
                id,
                payload.len(),
                lowat,
                None,
                SendWriteKind::Shared { new_entries },
            )?;
            let result = endpoint
                .slot_mut(id)?
                .connection
                .write_shared_prepared(payload, more, end_of_record, room);
            endpoint.refresh_in_turn(id.slot, finish);
            result.map_err(Into::into)
        })
    }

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

    /// Configured send buffer capacity of one connection, without sampling
    /// the rest of `transport_info`.
    pub fn send_capacity(&self, id: ConnectionId) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.send_capacity())
    }

    pub fn set_rx_timestamp_capacity(
        &mut self,
        id: ConnectionId,
        ranges: usize,
    ) -> Result<(), EndpointError> {
        let old = self.slot(id)?.connection.cold.rx_timestamps.storage_bytes();
        let spare = self.buffer_room();
        let conn = &mut self.slot_mut(id)?.connection;
        conn.cold.rx_timestamps.resize(ranges, spare)?;
        conn.has_rx_timestamps = conn.cold.rx_timestamps.enabled();
        let new = conn.cold.rx_timestamps.storage_bytes();
        self.recharge(old, new);
        Ok(())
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

    pub fn set_tx_timestamp_capacity(
        &mut self,
        id: ConnectionId,
        phases: usize,
    ) -> Result<(), EndpointError> {
        let old = self.slot(id)?.connection.cold.tx_timestamps.storage_bytes();
        let spare = self.buffer_room();
        let conn = &mut self.slot_mut(id)?.connection;
        conn.cold.tx_timestamps.resize(phases, spare)?;
        conn.has_tx_timestamps = phases != 0
            || !conn.cold.tx_timestamps.is_empty()
            || conn.cold.tx_timestamps.signalled();
        let new = conn.cold.tx_timestamps.storage_bytes();
        self.recharge(old, new);
        Ok(())
    }

    /// Check byte and timestamp admission before consuming an external source.
    /// The caller must not mutate the endpoint between this check and its write.
    /// The room is what a write takes if its storage can grow; a write whose
    /// growth the buffer budget refuses takes what the storage holds.
    pub fn check_write_admission(
        &self,
        id: ConnectionId,
        lowat: Option<u32>,
        request: TxTimestampRequest,
    ) -> Result<usize, EndpointError> {
        Ok(self
            .slot(id)?
            .connection
            .check_write_admission(lowat, request)?)
    }

    /// Whether connection `id` is writable as Linux's tcp_poll reports
    /// EPOLLOUT, `__sk_stream_is_writeable(sk, 1)`, with the send usage
    /// (`TransportInfo::send_used`) as sk_wmem_queued and the send space
    /// (`TransportInfo::send_space`) as sk_sndbuf: free space of at least
    /// half the usage, usage below the space and, for a notsent low-water
    /// mark `lowat` (TCP_NOTSENT_LOWAT; None or u32::MAX for none), fewer
    /// than `lowat / 2` bytes unsent. Writes are admitted up to the space,
    /// and up to `lowat` unsent, beyond what this reports. Whether memory to
    /// store more is there is not asked: a write whose storage growth the
    /// buffer budget refuses finds WouldBlock, and the connection's next
    /// event after memory comes back lets it try again. The connection's
    /// state is not asked either.
    pub fn stream_writable(
        &self,
        id: ConnectionId,
        lowat: Option<u32>,
    ) -> Result<bool, EndpointError> {
        Ok(self.slot(id)?.connection.stream_writable(lowat))
    }

    /// Whether a write to connection `id` with `request` is admitted at
    /// least one octet (`check_write_admission`) and the connection is
    /// writable (`stream_writable`), in one look: false for a handle that
    /// is not live, as both are then errors.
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

    /// Prepare bookkeeping for at most `capacity` bytes before consuming an
    /// external producer. No bytes or timestamp requests are committed here.
    /// Keep exclusive transaction ownership until the corresponding write;
    /// another intervening write can consume the checked byte/phase credit.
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
            let mut approved = endpoint.prepare_write_metadata(
                id,
                count,
                lowat,
                Some(request),
                SendWriteKind::Copy,
            )?;
            if approved > 0 {
                if !endpoint.tx_pool.ensure_tail_for(approved) {
                    let slot = endpoint.slots[id.slot].as_mut().unwrap();
                    slot.connection.throttle_send();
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
            // Storage refused for memory admits what the allocated storage holds.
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
                let defer_deadline = endpoint.timer_turn == TimerTurn::Owner(id);
                let mut writer = endpoint.write_slot(id).map_err(E::from)?;
                let checked = check(StreamState {
                    connection: &writer.slot.connection,
                    pool: writer.pool,
                })?;
                let len = copy.bytes.len();
                if inspect_empty_only && len == 0 {
                    return Ok((checked, 0));
                }
                let connection = &mut writer.slot.connection;
                if reserved {
                    connection.forget_reserved_undo();
                } else if !connection.at_time(writer.now) {
                    drop(writer);
                    endpoint
                        .write_room_advance_clock_slow(id, defer_deadline)
                        .map_err(E::from)?;
                    writer = endpoint.write_slot(id).map_err(E::from)?;
                }
                let accepted = writer
                    .slot
                    .connection
                    .write_prefix(len, lowat, timestamp)
                    .map_err(EndpointError::from)
                    .map_err(E::from)?;
                let connection = &mut writer.slot.connection;
                let room = if accepted == 0
                    || connection.send_storage_fits_in(writer.pool, accepted, SendWriteKind::Copy)
                {
                    if accepted != 0 {
                        connection.memory_released();
                    }
                    if writer.slot.memory_retry.is_some() && !connection.send_memory_throttled() {
                        writer.stop_wait(index);
                    }
                    accepted
                } else {
                    drop(writer);
                    let approved = endpoint
                        .write_room_grow_slow(id, accepted, SendWriteKind::Copy)
                        .map_err(E::from)?;
                    writer = endpoint.write_slot(id).map_err(E::from)?;
                    approved
                };
                let result = writer.slot.connection.write_prepared_in(
                    writer.pool,
                    copy.bytes,
                    copy.push,
                    copy.more,
                    copy.end_of_record,
                    room,
                    timestamp,
                );
                let settled = writer.settle_pool_charge();
                let short_write =
                    result == Err(Error::WouldBlock) || result.is_ok_and(|count| count < room);
                if settled != 0
                    || (short_write
                        && writer.slot.connection.send_memory_throttled()
                        && writer.slot.memory_retry.is_none())
                {
                    drop(writer);
                    endpoint.write_room_post_copy_slow(
                        id,
                        (settled & 1) != 0,
                        (settled & 2) != 0,
                        short_write,
                    );
                    writer = endpoint.write_slot(id).map_err(E::from)?;
                }
                let count = result.map_err(EndpointError::from).map_err(E::from)?;
                let slot = writer.slot;
                // Appending to a synchronized stream leaves new unsent bytes. It
                // changes the write timers and can free a memory-waiting writer,
                // but cannot advance SND.UNA or the managed path's delivery.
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
        self.slot_mut(token.connection())?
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
        Ok(self.slot_mut(id)?.connection.cold.tx_timestamps.next())
    }

    // Caller-owned unique cookie: forget a superseded tentative target, including
    // recorded phases. Unlike cancellation, this does not publish events.
    pub fn discard_tx_timestamp_request(
        &mut self,
        id: ConnectionId,
        cookie: u64,
    ) -> Result<(), EndpointError> {
        self.slot_mut(id)?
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

    // Finalize an accepted stream prefix without writing or discarding bytes.
    // force releases queued output even under MORE/CORK, not future writes.
    pub fn finish_send(
        &mut self,
        id: ConnectionId,
        end: u64,
        more: bool,
        end_of_record: bool,
        force: bool,
    ) -> Result<(), EndpointError> {
        self.with_owner_turn(id, |endpoint, finish| {
            endpoint.access_slot(id, true)?;
            let entries_delta = {
                let connection = &mut endpoint.slots[id.slot].as_mut().unwrap().connection;
                connection.finish_send_in(&mut endpoint.tx_pool, end, more, end_of_record, force);
                connection.settle_send_entries_charge()
            };
            if let Some((old, new)) = entries_delta {
                endpoint.recharge(old, new);
            }
            endpoint.refresh_in_turn(id.slot, finish);
            Ok(())
        })
    }

    pub fn cancel_tx_timestamps(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        // Observation cancellation changes neither selected bytes nor their
        // departure accounting. It must remain available while a reservation
        // is quarantined after an uncertain backend submission.
        self.slot_mut(id)?.connection.cold.tx_timestamps.cancel_from(0);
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
            endpoint.access_slot(id, true)?;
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
            endpoint.settle_tx_pool_charge();
            let count = match result {
                Ok(count) => {
                    if count < room
                        && endpoint.slots[index]
                            .as_ref()
                            .unwrap()
                            .connection
                            .send_memory_throttled()
                        && endpoint.slots[index].as_ref().unwrap().memory_retry.is_none()
                    {
                        endpoint.memory_throttled(index);
                    }
                    count
                }
                Err(err) => {
                    if err == Error::WouldBlock
                        && endpoint.slots[index]
                            .as_ref()
                            .unwrap()
                            .connection
                            .send_memory_throttled()
                        && endpoint.slots[index].as_ref().unwrap().memory_retry.is_none()
                    {
                        endpoint.memory_throttled(index);
                    }
                    return Err(err.into());
                }
            };
            endpoint.refresh_in_turn(index, finish);
            Ok(count)
        })
    }
    // Inspect accepted contiguous bytes without consuming receive credit or
    // scheduling output. Terminal eligibility matches read_terminal.
    pub fn peek(&self, id: ConnectionId, out: &mut [u8]) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.peek(out)?)
    }
    pub fn peek_terminal(&self, id: ConnectionId, out: &mut [u8]) -> Result<usize, EndpointError> {
        Ok(self.slot(id)?.connection.peek_terminal(out)?)
    }

    /// Inspect and read a live stream with a single handle lookup. The
    /// returned state and timestamps describe the bytes before consumption.
    #[inline(always)]
    pub fn read_with_state(
        &mut self,
        id: ConnectionId,
        out: &mut [u8],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamRead, EndpointError> {
        // Keep the transfer in its destination while the owner turn finishes.
        let mut read = StreamRead::Empty;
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
                read = slot.read_with_state(now, reserved, out, timestamps, &mut update)?;
                ReadUpdate::finish(endpoint, id.slot, &read, update, finish);
                Ok(())
            },
        )?;
        Ok(read)
    }

    /// Zero-copy counterpart of [`Endpoint::read_with_state`]: pops up to
    /// `out.len()` backed `RxFrame`s directly from the receive queue, updating
    /// `received_read`, advertised window, and scheduler state identically to
    /// `read_with_state`.
    #[inline(always)]
    pub fn read_frames_with_state(
        &mut self,
        id: ConnectionId,
        out: &mut [Option<RxFrame>],
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> Result<StreamReadFrames, EndpointError> {
        let mut read = StreamReadFrames::Empty;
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
                read = slot.read_frames_with_state(now, reserved, out, timestamps, &mut update)?;
                ReadUpdate::finish_frames(endpoint, id.slot, &read, update, finish);
                Ok(())
            },
        )?;
        Ok(read)
    }

    #[inline]
    pub fn stream_io(&mut self, id: ConnectionId) -> Result<StreamIo<'_>, EndpointError> {
        self.slot(id)?;
        self.fast_path_ensure_cold_slot_with_reason(
            id.slot,
            crate::FastPathExitReason::EndpointColdControl,
        );
        let reserved = self.has_output_reservations() && self.reservation_owners[id.slot].is_some();
        debug_assert_eq!(reserved, self.is_output_reserved(id));
        Ok(StreamIo {
            endpoint: self,
            id,
            reserved,
        })
    }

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
    //= https://www.rfc-editor.org/rfc/rfc6429#section-1
    //# This guidance is not intended to preclude resource management by the
    //# operating system or application, which may request that connections be
    //# aborted regardless of whether or not they are in the persist condition.
    //# The TCP implementation needs to, of course, comply by aborting such
    //# connections.
    //= https://www.rfc-editor.org/rfc/rfc6429#section-2
    //# Clearly, a system needs to be robust to such attacks and allow
    //# connections in the persist condition to be aborted in the same way as
    //# any other connection.
    //= https://www.rfc-editor.org/rfc/rfc6429#section-4
    //# Though unstated in RFC 1122, but implicit for system robustness, a TCP
    //# implementation needs to allow connections in the ZWP or persist
    //# condition to be closed or aborted by their applications or other
    //# resource management routines in the operating system.
    pub fn abort(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        let _ = self.retained_slot(id)?;
        self.fast_path_sync_for_abort(id.slot);
        self.slot_mut(id)?.connection.abort();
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
        self.fast_path_ensure_cold_slot_with_reason(
            id.slot,
            crate::FastPathExitReason::EndpointColdControl,
        );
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

    pub fn set_first_hop_mtu(
        &mut self,
        now: Instant,
        id: ConnectionId,
        mtu: u32,
    ) -> Result<(), EndpointError> {
        self.slot(id)?.connection.validate_first_hop_mtu(now, mtu)?;
        self.clock(now)?;
        self.fast_path_drop_slot_egress(id.slot);
        if self.is_output_reserved(id) {
            self.slot_mut(id)?
                .connection
                .set_reserved_first_hop_mtu(now, mtu)?;
        } else {
            self.slot_mut(id)?.connection.set_first_hop_mtu(now, mtu)?;
        }
        self.refresh(id.slot);
        Ok(())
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
                    || self.control.iter().any(|(ip, ..)| ip.source.is_ipv4()))
            || mtu < 1280
                && (self.listeners.iter().flatten().any(|l| l.address.is_ipv6())
                    || self.control.iter().any(|(ip, ..)| ip.source.is_ipv6()))
        {
            return Err(Error::InvalidArgument.into());
        }
        let mut template = self.config.connection.clone();
        template.pmtud.as_mut().unwrap().first_hop_mtu = mtu;
        if template.validate(true).is_err() && template.validate(false).is_err() {
            return Err(Error::InvalidArgument.into());
        }
        // Validate the whole occupied set before any clock/path mutation. This
        // includes passive children and closed slots retained for final RSTs.
        for slot in self.slots.iter().flatten() {
            slot.connection.validate_first_hop_mtu(now, mtu)?;
        }
        self.clock(now)?;
        self.fast_path_invalidate_all();
        for index in 0..self.slots.len() {
            let reserved = self.slot_output_reserved(index);
            if let Some(slot) = &mut self.slots[index] {
                if reserved {
                    slot.connection.set_reserved_first_hop_mtu(now, mtu)?;
                } else {
                    slot.connection.set_first_hop_mtu(now, mtu)?;
                }
                self.refresh(index);
            }
        }
        // This template also supplies the stateless reply budget. Do not change
        // MSS/scratch/send limits: a link increase never grows allocations.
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
        self.listener(id)?;
        if mss == Some(0) {
            return Err(Error::InvalidArgument.into());
        }
        self.listeners[id.slot].as_mut().unwrap().user_mss = mss;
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
        self.listener(id)?;
        self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .handshake_retransmission_limit = limit;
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
        self.listeners[id.slot]
            .as_mut()
            .unwrap()
            .application_timeout_us = timeout_us;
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
        if hop_limit == 0 {
            return Err(Error::InvalidArgument.into());
        }
        self.fast_path_drop_slot_egress(id.slot);
        self.slot_mut(id)?.hop_limit = hop_limit;
        Ok(())
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
    //# TCP implementations MAY pass the most recently received
    //# Differentiated Services field up to the application (MAY-9).
    pub fn received_dscp(&self, id: ConnectionId) -> Result<Option<u8>, EndpointError> {
        Ok(self.slot(id)?.received_dscp)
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
        self.slot_mut(id)?.dscp = dscp;
        Ok(())
    }
    // The mark the connection's packets carry from now on (Linux's
    // SO_MARK), its TIME-WAIT record's ACKs included, as Linux's timewait
    // socket keeps tw_mark. A packet already reserved keeps the mark it
    // was built with, so a reservation does not refuse the change.
    pub fn set_mark(&mut self, id: ConnectionId, mark: u32) -> Result<(), EndpointError> {
        self.slot_mut(id)?.mark = mark;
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
        self.slot_mut(id)?.reuse_address = reuse;
        Ok(())
    }
    // Also of a released connection, until it is reclaimed or a record.
    pub fn reuse_address(&self, id: ConnectionId) -> Result<bool, EndpointError> {
        Ok(self.retained_slot(id)?.reuse_address)
    }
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
        let slot = self.slot_mut(id)?;
        let charge = slot.connection.cold.tx_timestamps.storage_bytes()
            + slot.connection.cold.rx_timestamps.storage_bytes();
        slot.connection.cold.tx_timestamps = Default::default();
        slot.connection.cold.rx_timestamps = Default::default();
        slot.connection.has_tx_timestamps = false;
        slot.connection.has_rx_timestamps = false;
        // Nothing reads a released connection: what it received goes now,
        // not after a reset the device may hold back (refresh settles it).
        if state == State::Closed {
            slot.connection.discard_receive();
        }
        slot.released = true;
        self.events.remove(id.slot);
        // A released connection writes no more.
        self.stop_memory_wait(id.slot);
        self.uncharge(charge);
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
    pub fn next_event(&mut self) -> Option<Event> {
        self.next_event_with(core::convert::identity)
    }

    /// Takes the next event, projecting its connection signals into the
    /// consumer's representation. Filtering errors and clearing pending
    /// signals follow the same rules as `next_event`.
    #[inline]
    pub fn next_event_with<C>(
        &mut self,
        connection: impl FnOnce(ConnectionEvents) -> C,
    ) -> Option<Event<C>> {
        self.next_event_with_state(|events, _| connection(events))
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
        //# When the number of transmissions of the same segment reaches or
        //# exceeds threshold R1, pass negative advice (see Section 3.3.1.4
        //# of [19]) to the IP layer, to trigger dead-gateway diagnosis.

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

    /// Stateless replies discarded because even their form without the
    /// optional timestamp echo could not fit the path they leave on: each is
    /// dropped once, never retried. For administrative reporting.
    pub fn oversized_control_replies(&self) -> u64 {
        self.oversized_control
    }

    /// Stateless replies to a link-local peer dropped because the link they
    /// arrived on, the only one they may leave on, was removed or replaced
    /// before they drained (`count_undeliverable_reply`): each is dropped
    /// once, never sent on another link. For administrative reporting.
    pub fn undeliverable_control_replies(&self) -> u64 {
        self.undeliverable_control
    }

    /// What a listener dropped because its accept queue was full, as Linux
    /// counts LINUX_MIB_LISTENOVERFLOWS: a SYN (tcp_conn_request), and the
    /// last ACK of a handshake, whose child stays half-open
    /// (tcp_v4_syn_recv_sock), counted again for each such ACK the peer
    /// sends. A SYN its full SYN queue refuses is not counted, even when
    /// the accept queue is full too, as Linux checks the SYN queue first.
    /// For administrative reporting.
    pub fn listen_overflows(&self) -> u64 {
        self.listen_overflows
    }

    /// Every segment and reply this Endpoint discarded, by reason, as Linux
    /// names each kfree_skb_reason: received segments it refused or whose
    /// content it did not take (a connection's sequence, PAWS, window and
    /// flag checks among them, as Linux's tcp_validate_incoming and
    /// tcp_data_queue drop), and output it prepared and then discarded.
    /// `checksum_errors` is `TcpCsum`; `listen_drops` is the sum of
    /// `TcpListenOverflow`, `TcpSynQueueOverflow`, `TcpConnectionLimit`,
    /// `MemoryRefused` and the listener's share of `IpOutnoroutes`.
    pub fn drop_counts(&self) -> crate::DropCounts {
        self.drops.counts()
    }

    /// This Endpoint's discard counts and feed (`DropRecorder::set_feed`,
    /// `DropRecorder::take_event`), and whether an error the last call
    /// returned was recorded (`DropRecorder::take_error_recorded`).
    pub fn drops_mut(&mut self) -> &mut crate::DropRecorder {
        &mut self.drops
    }

    pub fn drops(&self) -> &crate::DropRecorder {
        &self.drops
    }

    /// Segments discarded because their TCP checksum was wrong (RFC 9293
    /// MUST-3), as Linux counts TCP_MIB_CSUMERRORS (Tcp InCsumErrors) in
    /// tcp_v4_rcv and tcp_v6_rcv. For administrative reporting.
    pub fn checksum_errors(&self) -> u64 {
        self.checksum_errors
    }

    /// What a listener dropped for lack of room, as Linux counts
    /// LINUX_MIB_LISTENDROPS (tcp_listendrop): `listen_overflows`, SYNs its
    /// full SYN queue refuses (with tcp_syncookies=0, as ntcp has no SYN
    /// cookies; Linux also counts them in TCPReqQFullDrop), and SYNs
    /// refused for want of a connection slot (`max_connections`) or buffer
    /// budget (`max_buffer_bytes`), whose connection could not be
    /// allocated, or that a managed path provider found no path to answer.
    /// A SYN that may not reopen its TIME-WAIT connection is that
    /// connection's to drop and is not counted. For administrative
    /// reporting.
    pub fn listen_drops(&self) -> u64 {
        self.listen_drops
    }

    /// Writes that took fewer bytes than they offered, or none
    /// (WouldBlock), because the buffer budget (`max_buffer_bytes`) or the
    /// allocator refused their send storage, not because the send buffer
    /// was full: where Linux's tcp_sendmsg finds sk_wmem_schedule fail and
    /// waits in sk_stream_wait_memory, which has no MIB counter. Its writes
    /// then take no more than its storage holds until memory comes back to
    /// the budget (a connection's storage released, reclaimed or shrunk),
    /// enough for the storage growth its next write needs to take a byte,
    /// which raises its writable event if it is `stream_writable`, or a
    /// write's own growth succeeds; whether it is `stream_writable` does
    /// not depend on memory.
    pub fn memory_throttled_writes(&self) -> u64 {
        self.memory_throttled_writes
    }

    /// Connections in TIME-WAIT now, as Linux reports its TIME-WAIT sockets
    /// (/proc/net/sockstat `tw`), released or not, kept whole or as a
    /// TIME-WAIT record. A reopening SYN ends the TIME-WAIT of the
    /// incarnation it replaces, as Linux deletes its timewait socket. A
    /// connection that holds its tuple for the TIME-WAIT duration after
    /// sending a reset is CLOSED, not counted. For administrative reporting.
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

    // The reference the owner's timers are checked against: every
    // connection's exact next timer (`Connection::next_deadline`, the
    // minimum of its timers' exact deadlines), every TIME-WAIT record's
    // deadline and every held reservation's pacing, found by visiting them
    // all. The earliest of them, and the latest wake `next_deadline` may
    // report: the exact deadlines, a TIME-WAIT record's by its wheel level's
    // bound later (it runs at its bucket's expiry).
    #[cfg(test)]
    pub(crate) fn reference_next_deadline(&self) -> (Option<Instant>, Option<Instant>) {
        let connections = self
            .occupied
            .iter()
            .filter(|&index| !self.is_output_reserved(self.id(index)))
            .filter_map(|index| self.slots[index].as_ref()?.reference_deadline());
        let reserved = self.unattempted_reservations.iter().filter_map(|index| {
            let r = self.reservations[index].current.as_ref()?;
            self.retained_slot(r.packet.connection?)
                .ok()?
                .connection
                .reserved_pacing_deadline(self.now, r.departure.as_ref()?)
        });
        let exact = connections.chain(reserved).min();
        let record = self
            .time_wait
            .indices()
            .map(|index| self.time_wait.record(index).deadline)
            .min();
        let latest = record
            .map(|deadline| deadline.saturating_add(self.time_wait_slack()))
            .into_iter()
            .chain(exact)
            .min();
        (exact.into_iter().chain(record).min(), latest)
    }

    // How late a TIME-WAIT record's timer may run: its wheel level's bound
    // for the TIME-WAIT duration, filed when it starts or restarts.
    #[cfg(test)]
    fn time_wait_slack(&self) -> Instant {
        let duration = self
            .config
            .connection
            .timebase
            .ticks_from_us(self.config.connection.time_wait_us);
        self.timer_wheel.lateness_bound(duration)
    }

    #[inline]
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut earliest = self.first_connection_deadline().map(|(time, _)| time);
        if self.time_wait.len() != 0
            && let Some(tw) = self.wheel.next_expiry()
        {
            earliest = Some(earliest.map_or(tw, |best| best.min(tw)));
        }
        // Only a held slot without a current attempt can wait for pacing.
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

    /// Whether a selected transmission is still held by the caller. Input
    /// targeting its owner may have to be retained for replay after submission.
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
    // Stateless lane output: queued replies and owed TIME-WAIT ACKs.
    fn stateless_pending(&self) -> bool {
        !self.control.is_empty() || self.time_wait.has_output()
    }
    /// Output waiting to be polled, apart from attempts held in output
    /// reservations: an embedding that keeps a reserved attempt waiting on
    /// an event of its own (a next hop being resolved) has no work to poll
    /// for while this is false.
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
    pub fn buffer_bytes(&self) -> usize {
        self.budget.charged()
    }

    /// Charge `bytes` of storage the embedding holds for this endpoint's
    /// traffic outside it (a Host's ICMP output, for one) against
    /// `max_buffer_bytes`, in place of what the last call charged. It
    /// counts in `buffer_bytes`, in the pressure state and in the room every
    /// allocation of the endpoint is admitted against, as its own storage
    /// does, and returning it wakes the writers waiting for memory. Nothing
    /// is refused here: the embedding bounds that storage itself.
    pub fn set_embedding_charge(&mut self, bytes: usize) {
        let old = core::mem::replace(&mut self.embedding_charge, bytes);
        self.recharge(old, bytes);
    }

    /// Whether the endpoint is under memory pressure, Linux's
    /// tcp_memory_pressure: since the bytes charged (`buffer_bytes`)
    /// exceeded `EndpointConfig::buffer_memory().pressure`, until they fell
    /// to at most its `low` (`__sk_mem_raise_allocated`,
    /// `__sk_mem_reduce_allocated`).
    #[inline(always)]
    pub fn memory_pressure(&self) -> bool {
        self.budget.under_pressure()
    }

    /// Join `shared` as its member `owner` (`SharedBufferMemory`): from now
    /// on this endpoint charges the group's budget, in batches, against the
    /// group's thresholds, and is under pressure whenever the group is.
    /// All it charged and holds open moves into the group; leaving
    /// (`leave_buffer_memory`, or dropping the endpoint) takes it out
    /// again. Once, and `owner` not another member's (InvalidArgument).
    pub fn share_buffer_memory(
        &mut self,
        shared: &crate::SharedBufferMemory,
        owner: usize,
    ) -> Result<(), EndpointError> {
        let own = self.config.buffer_memory();
        self.budget.share(shared, owner, own, self.now)?;
        self.fast_path_check_memory_pressure();
        if !self.memory_waiters.is_empty() {
            self.budget.set_waiting(true);
        }
        self.wake_memory_waiters();
        Ok(())
    }

    /// For a member of shared buffer memory: leave the group, as dropping
    /// the endpoint does. Its unpublished reserve is published and then all
    /// it charged, its connections and, for summed thresholds, its own go
    /// out of the group; pressure ends if what the group still holds is at
    /// most its low threshold; the other members find memory returned
    /// (`poll_shared_memory`), and those `SharedBufferMemory::waiting`
    /// names should drive. The endpoint goes on with a budget of its own,
    /// against its configuration's thresholds. False if it was no member.
    pub fn leave_buffer_memory(&mut self) -> bool {
        if !self.budget.leave_group(self.now) {
            return false;
        }
        // Its own waiters now wait on its own budget.
        self.wake_memory_waiters();
        true
    }

    /// For a member of shared buffer memory: wake the writers waiting for
    /// memory if another member returned some, or pressure ended, since the
    /// last look. One atomic load when nothing came back. Call it as each
    /// drive begins; true if it looked again.
    #[inline(always)]
    pub fn poll_shared_memory(&mut self) -> bool {
        self.fast_path_check_memory_pressure();
        if !self.budget.poll_returns() {
            return false;
        }
        self.wake_memory_waiters();
        true
    }

    /// For a member of shared buffer memory: whether this endpoint returned
    /// memory to its group since the last call (a batch published back, or
    /// the end of pressure). Then the members `SharedBufferMemory::waiting`
    /// names should drive and `poll_shared_memory`.
    #[inline]
    pub fn take_memory_returned(&mut self) -> bool {
        self.budget.take_returned()
    }

    /// The endpoint's buffer memory gauges and counters (`MemoryCounters`).
    pub fn memory_counters(&self) -> crate::MemoryCounters {
        let (pressures, ticks) = self.budget.pressure_totals(self.now);
        crate::MemoryCounters {
            buffer_bytes: self.budget.charged(),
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

    /// Advance the endpoint's clock to `now`, running no timer: what
    /// `on_timeout(now, 0)` does, without finding out whether a timer is
    /// due. Fails as it does (`TimeWentBackwards`, `AmbiguousTimeJump`),
    /// without effect.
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
            // A TIME-WAIT record's timer runs at its wheel bucket's expiry,
            // never before its deadline: a record whose deadline a restart
            // moved later is filed again instead.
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
            // Fast-path timer suppression:
            // 1. A pre-graduation cold delayed-ACK deadline is stale once the
            //    fast path has satisfied it (`!ACK_PENDING`), advanced RX past
            //    graduation (`rcv_nxt != enter_rcv_nxt`, where the fast path
            //    owns any fresh delayed-ACK timer), OR while unacked fast
            //    flights (`has_flight()`) live outside cold `SendBuffer`/`Rack`.
            // 2. While a slot is parked in `sync_pending` (unacked fast flights
            //    awaiting cold handoff after memory pressure or OOM refusal),
            //    suppress stale pre-graduation cold deadlines even if cached
            //    egress was invalidated (`fast_path_egress_armed == 0`).
            if self.fast_path_active != 0 && self.hot_fast_path[index].fast_ok() {
                let hot = self.hot_fast_path[index];
                let meta = &self.fast_path_cold_meta[index];
                let suppress = (hot.hot_flags & crate::FAST_PATH_FLAG_ACK_PENDING) == 0
                    || hot.has_flight()
                    || meta.rx_wrap_hi != 0
                    || hot.rcv_nxt != meta.enter_rcv_nxt;
                if suppress {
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
                    if hot.has_flight() {
                        self.deadlines.set(index, None);
                        continue;
                    }
                }
            }
            if self.fast_path_sync_pending != 0
                && self.fast_path_cold_meta.get(index).is_some_and(|m| m.sync_pending)
            {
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
                if self.hot_fast_path[index].has_flight() {
                    self.deadlines.set(index, None);
                    continue;
                }
            }
            self.fast_path_ensure_cold_slot_with_reason(
                index,
                crate::FastPathExitReason::EndpointColdTimer,
            );
            self.with_owner_turn(self.id(index), |endpoint, finish| -> Result<(), EndpointError> {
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
            if self.time_wait.len() != 0 {
                self.wheel.finish(now);
            }
        }
        self.publish_timer_turn();
        Ok(self.deadlines.due_by(now).is_some()
            || self.wheel.next_expiry().is_some_and(|at| at <= now))
    }

    /// Allocate reusable payload-reference descriptors before packet service.
    /// The existing reservation pool must be enabled first and contain no held
    /// output. `max_segments` is a caller/backend resource bound, not a TCP MSS,
    /// at most MAX_SHARED_SEGMENTS.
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
        if needed > self.buffer_room() {
            return Err(Error::NoMemory.into());
        }
        let mut staged = reserved_vec(self.reservations.len())?;
        let mut charge = 0usize;
        for _ in &self.reservations {
            let v: Vec<crate::Payload> = reserved_vec(max_segments)?;
            charge = charge
                .checked_add(v.capacity() * core::mem::size_of::<crate::Payload>())
                .ok_or(Error::NoMemory)?;
            staged.push(v);
        }
        if charge > self.buffer_room() {
            return Err(Error::NoMemory.into());
        }
        let mut old = 0;
        for (slot, payload) in self.reservations.iter_mut().zip(staged) {
            old += slot.shared.capacity() * core::mem::size_of::<crate::Payload>();
            slot.shared = payload;
        }
        self.recharge(old, charge);
        Ok(())
    }

    /// Install a custom TX payload chunk source (for example a DPDK mbuf or
    /// ring-buffer pool). Must be called before any connections or output
    /// reservations are active and while no chunks are live.
    pub fn enable_tx_chunk_source(
        &mut self,
        source: Box<dyn ntcp_buffer::TxChunkSource>,
    ) -> Result<(), EndpointError> {
        if self.tx_pool.live() != 0
            || self.slots.iter().any(Option::is_some)
            || self.reservations.iter().any(|s| s.current.is_some())
        {
            return Err(Error::InvalidState.into());
        }
        self.tx_pool.release_tail();
        self.tx_pool = TxPool::new(source);
        self.settle_tx_pool_charge();
        Ok(())
    }

    /// Poll one owner with immutable payload references. For shared output,
    /// `packet.len` includes payload but only its TCP header is written to `out`;
    /// subtract payload lengths to obtain the initialized header length. Empty
    /// `payload` denotes a normal/control packet fully encoded into `out`.
    /// Its capacity bounds the entire TCP wire packet even when only a header
    /// is written; size it to the backend's complete-packet TCP budget.
    /// Reuse the ordinary accept/reject/abandon reservation APIs. Do not submit
    /// both representations or reuse an uncertain submission.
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

    /// `count` output reservations, each holding one TCP packet of up to
    /// `packet_bytes`, at most `send_ip_payload_limit`, and with `gso` the
    /// payload of one aggregate. A poll encodes into no more of `out` than
    /// this, as if `out` were no longer, and a packet that does not fit is
    /// `OutputTooSmall`: an embedding that always polls with `out` of one
    /// size passes that size and is charged no room it never uses.
    /// `packet_bytes` below what a SYN with its options needs is refused.
    pub fn enable_output_reservations_with_packet_bytes(
        &mut self,
        count: usize,
        packet_bytes: usize,
        gso: Option<crate::GsoLimits>,
    ) -> Result<(), EndpointError> {
        if gso.is_some_and(|limits| {
            limits.max_bytes == 0
                || limits.max_bytes > u32::MAX as usize / 2
                || limits.max_segments < 2
                || limits.max_segments > limits.max_bytes
        }) || packet_bytes < usize::from(self.config.connection.minimum_send_budget())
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
        if charge > self.buffer_room() {
            return Err(Error::NoMemory.into());
        }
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
        self.free_reservations = count;
        self.unattempted_reservations = unattempted;
        self.charge(charge);
        Ok(())
    }

    pub fn transmit_segmentation(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<crate::TransmitSegmentation> {
        let r = self
            .reservations
            .get(attempt.reservation)?
            .current
            .as_ref()?;
        (r.attempt == Some(attempt))
            .then_some(r.departure?.segmentation)
            .flatten()
    }

    /// Offer the consecutive full segments of a GSO reservation from the
    /// current attempt's segment on as one backend aggregate, within
    /// `limits`. The attempt must be certainly unsubmitted. Changes no TCP
    /// state: like every reservation, the range was selected when polled,
    /// and its departure (RACK transmission, RTT and PMTU evidence, PRR,
    /// timers) is recorded only by `accept_transmit_group`. None or an
    /// error leaves the attempt intact; success replaces it with the group,
    /// which alone can then be accepted, rejected or abandoned.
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
        if d.syn
            || flags & (wire::SYN | wire::RST | wire::URG) != 0
            || r.emitted_bytes != s.segment_payload_len
            || r.offset % s.segment_payload_len != 0
            || owner.path_payload_limit() < s.tcp_header_len + s.segment_payload_len
            || !limits.allow_cwr && r.offset == 0 && flags & wire::CWR != 0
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
        if r.offset != 0 {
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

    /// Resident bytes written into `out` for this attempt: the TCP header
    /// length, plus one byte for a keepalive garbage octet if present.
    pub fn transmit_attempt_resident_len(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<usize> {
        let r = self
            .reservations
            .get(attempt.reservation)?
            .current
            .as_ref()?;
        (r.attempt == Some(attempt)).then_some(r.emitted_header_len)
    }

    /// Read-only form of every check `accept_transmit_group` performs, as
    /// `preflight_accept_transmit` is for one attempt. False for a stale
    /// token. Call immediately before each submission (including WouldBlock
    /// retries), serializing endpoint access through submission and
    /// acceptance: a path that shrank since preparation fails here with
    /// `ReservationMtuTooSmall`, and the group must be rejected and the
    /// reservation polled again, which splits it for the new path.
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

    /// Record the backend's submission of the whole group at `now`, its
    /// submission time: exactly what accepting each of its segments in turn
    /// at `now` records, so every segment departs at `now` (Linux likewise
    /// stamps every segment of a TSO skb with the skb's departure). Errors
    /// are those of `validate_transmit_group` and change nothing.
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
        // Checked above.
        self.clock(now)?;
        self.retained_slot(id)?;
        self.slots[id.slot]
            .as_mut()
            .unwrap()
            .connection
            .accept_reserved_group_in(&mut self.tx_pool, now, &mut departure, offset, group.bytes, finished);
        let r = self.reservations[index].current.as_mut().unwrap();
        r.emitted_bytes = group.bytes;
        r.emitted_sacks = 0;
        r.group = None;
        r.departure = Some(departure);
        self.complete_reserved_accept(index, finished);
        Ok(true)
    }

    /// Only for a backend's synchronous, certainly-unsubmitted refusal of
    /// the group (WouldBlock keeps it for a retry instead). Nothing departed:
    /// the reservation is unattempted again, and polling it emits the same
    /// scalar segment the group started with.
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

    /// `abandon_transmit` for a group, with its certainly-unsubmitted
    /// precondition. The handle survives rejection and accepted prefixes
    /// until a later attempt or group replaces it.
    pub fn abandon_transmit_group(
        &mut self,
        token: crate::TransmitGroup,
    ) -> Result<bool, EndpointError> {
        self.abandon_transmit(token.0)
    }

    /// Whether a poll for connection `id` (`poll_reserved_transmit_for`)
    /// would select it now: the rest of its reservation, none of whose
    /// attempts is outstanding, or, without a reservation, its entry in the
    /// ready queue. Its selection may still find nothing to send (Nagle,
    /// the windows, pacing). A lookup, not a pass over the queue.
    /// Linux's tcp_should_autocork, its TCP half: whether a push
    /// (tcp_push) of connection `id` should leave its output for later,
    /// asked by an embedding that knows an earlier data frame of the
    /// connection is still in its device (Linux's sk_wmem_alloc test, the
    /// half TCP cannot see). True when autocorking is on
    /// (`EndpointConfig::autocorking`), data is in flight (the retransmit
    /// queue is not empty), unsent data waits and is less than the size
    /// goal (the write queue's tail is shorter than it), its last byte
    /// ends no record (tcp_skb_can_collapse_to) and no FIN is queued
    /// (tcp_send_fin pushes without autocorking). The size goal is
    /// tcp_xmit_size_goal's: the largest aggregate the device segments
    /// (`gso_max_bytes` of payload, `gso_max_segments`; 0 for a device
    /// that segments nothing) in whole segments of the current MSS, at most
    /// half the largest window the peer offered, at least one MSS.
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
            self.free_reservations += 1;
            self.unattempted_reservations.remove(index);
        }
        self.reservations[index].clear(&mut self.tx_pool);
        self.maybe_shrink_and_settle_tx_pool();
        self.check_reservation_index();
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

    /// Offer a fresh scalar segment before making a retained copy. Writes only
    /// the TCP header (plus any 1-byte keepalive garbage) into `bytes[headroom..]`;
    /// payload parts remain zero-copy in the TX pool and are exposed through
    /// `FreshTransmit::with_tx_packet`. The callback has exclusively borrowed
    /// its owner through the physical attempt. Returning no receipt (including
    /// link or device backpressure) leaves an ordinary, fully captured
    /// reservation. A directed poll can also consume the drained owner's hint
    /// when it has budget to poll again.
    pub fn offer_fresh_transmit(
        &mut self,
        now: Instant,
        id: ConnectionId,
        bytes: &mut [u8],
        headroom: usize,
        finish_owner: bool,
        submit: impl FnOnce(&mut FreshTransmit<'_>) -> Option<crate::PhysicalReceipt>,
    ) -> Result<FreshPoll, EndpointError> {
        self.with_owner_turn(
            id,
            #[inline(always)]
            |endpoint, _| {
                endpoint.offer_fresh_in_turn(now, id, bytes, headroom, finish_owner, submit)
            },
        )
    }

    /// Synchronously offer a fresh multi-segment GSO aggregate directly to a
    /// device without capturing an `OutputReservation` or encoding a throwaway
    /// scalar header. Encodes one zero-checksum TCP TSO template header into
    /// `bytes[headroom..]`; payload parts are borrowed zero-copy via
    /// [`FreshTransmitGroup::with_tx_parts`]. If the callback declines (`None`),
    /// zero TCP state is mutated and [`FreshGroupPoll::Unavailable`] is
    /// returned so the caller can fall back to `offer_fresh_transmit` or the
    /// reserved scheduler.
    /// Fast O(1) pre-check for [`Self::offer_fresh_transmit_group`]: returns
    /// `true` only when `id` is an output-ready connection with more than one
    /// wire-MSS of unsent fresh payload bytes ready (so `<= MSS` writes and
    /// pure ACKs skip GSO route/group setup in a handful of instructions).
    #[inline(always)]
    pub fn has_multi_segment_fresh(&self, id: ConnectionId) -> bool {
        let Ok(slot) = id.retained_slot(&self.slots) else {
            return false;
        };
        let index = id.slot;
        if !self.cleanup.is_empty()
            || !self.output.contains(index)
            || (self.has_output_reservations() && self.reservation_owners[index].is_some())
        {
            return false;
        }
        slot.connection.has_multi_segment_fresh()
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
        self.with_owner_turn(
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
        self.preflighted.set(None);
        let segments = plan.segments;
        let payload_bytes = plan.payload_len;
        let connection = &mut slot.connection;
        let stream_drained =
            connection.submit_immediate_group_in(&mut self.tx_pool, now, plan, receipt);
        let drained = finish_owner && stream_drained;
        debug_assert!(!connection.refresh_work());
        if !drained {
            self.output.move_to_back(index);
        }
        let charge = connection.settle_send_entries_charge();
        let (slot, charge) = match charge {
            Some((old, new)) if new < old && !self.memory_waiters.is_empty() => {
                self.recharge(old, new);
                (self.slots[index].as_ref().unwrap(), None)
            }
            _ => (&*slot, charge),
        };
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
        Ok(FreshGroupPoll::Submitted {
            more_work: true,
            owner_drained: drained,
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
        if ready && ep.reservations[0].gso.is_some() && slot.connection.may_segment_gso() {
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
        ep.preflighted.set(None);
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
            let connection = &mut slot.connection;
            let stream_drained =
                connection.submit_immediate_stream_in(now, offer.record.take().unwrap());
            let drained = finish_owner && stream_drained;
            debug_assert_eq!(drained, finish_owner && connection.output_idle());
            debug_assert!(!connection.refresh_work());
            // The endpoint is exclusive through the callback. A drained
            // owner can consume its turn by leaving the queue directly.
            if !drained {
                ep.output.move_to_back(index);
            }
            // A return with waiters can change this owner's events and retry
            // timer. Other budget updates can follow publication under this borrow.
            let charge = connection.settle_send_entries_charge();
            let (slot, charge) = match charge {
                Some((old, new)) if new < old && !ep.memory_waiters.is_empty() => {
                    ep.recharge(old, new);
                    (ep.slots[index].as_ref().unwrap(), None)
                }
                _ => (&*slot, charge),
            };
            debug_assert!(slot.steady());
            debug_assert!(
                ep.managed_context.is_none()
                    || ep.progress.contains(index)
                    || !slot.connection.cold.managed_results.unpublished()
            );
            if slot.application_events_pending() {
                ep.events.push(index);
            }
            // This submission ends the push when it drains the owner or uses
            // the last frame. Publish from the slot still borrowed here. A
            // further selection in the same push would only replace this wake.
            if drained || !finish_owner {
                let next = slot.deadline();
                ep.deadlines.set(index, next);
                ep.timer_turn = TimerTurn::Open;
            }
            if drained {
                ep.output.remove(index);
            }
            if let Some((old, new)) = charge {
                ep.recharge(old, new);
            }
            drained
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
        if let Some(id) = selected {
            self.fast_path_ensure_cold_slot_with_reason(
                id.slot,
                crate::FastPathExitReason::EndpointColdOutput,
            );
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
            let (limit, tsval) = (owner.path_payload_limit(), owner.timestamp_value(now));
            self.clock(now)?;
            let packet = if self.reservations[index].is_shared() {
                self.reservations[index].fragment_shared(
                    limit,
                    out,
                    shared.as_deref_mut().ok_or(Error::InvalidArgument)?,
                    tsval,
                )
            } else {
                self.reservations[index].fragment(
                    self.tx_pool.arena(),
                    limit,
                    out,
                    gather,
                    tsval,
                )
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
                self.capture_selection(index, attempt, packet, out, *selected, None, None)?;
            }
            return Ok(Polled {
                more_work,
                attempt: polled.is_some().then_some(attempt),
            });
        }
        let gso = self.reservations[index].gso.filter(|_| shared.is_none());
        let (output, selected_out, zone) = self.poll_transmit_inner(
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
        }
        Ok(())
    }

    /// Read-only form of every check `accept_transmit` performs. Ok(true)
    /// means an immediately following `accept_transmit` with the same `now`
    /// and no intervening Endpoint call succeeds and returns true, so an
    /// embedding can finish all fallible work before a physical submission.
    pub fn preflight_accept_transmit(
        &self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        let valid = self.validate_transmit_submission(now, attempt)?;
        if valid {
            self.preflighted.set(Some((attempt, now)));
        }
        Ok(valid)
    }

    fn validate_transmit_submission(
        &self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        let Some(r) = self
            .reservations
            .get(attempt.reservation)
            .and_then(|slot| slot.current.as_ref())
        else {
            return Ok(false);
        };
        if r.attempt != Some(attempt) {
            return Ok(false);
        }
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
        // The checks of `preflight_accept_transmit`, but the connection's
        // validation of the departure, which `accept_reserved_output` makes
        // first, before it changes anything, unless a preflight of this
        // attempt at this instant made it already. Nothing it reads can
        // change while the attempt is current: the departure, offset and
        // count belong to the attempt (every change to them replaces or
        // ends it), and the connection takes no input, timer, selection or
        // clock update while its output is reserved, so RACK's departure
        // selection and intervals and the connection's clock stay as they
        // were (input and timers refuse a reserved connection, refresh
        // unschedules its deadline, and slot_mut skips update_time). A
        // later endpoint clock fails check_clock below.
        self.accept_transmit_receipt(now, attempt, None)
    }

    fn accept_transmit_receipt(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        receipt: Option<crate::PhysicalReceipt>,
    ) -> Result<bool, EndpointError> {
        let preflighted = self.preflighted.take() == Some((attempt, now));
        if preflighted {
            let Some(r) = self
                .reservations
                .get(attempt.reservation)
                .and_then(|slot| slot.current.as_ref())
            else {
                return Ok(false);
            };
            if r.attempt != Some(attempt) {
                return Ok(false);
            }
            let connection = r.packet.connection;
            if let Some(id) = connection
                && r.departure.is_none()
            {
                self.retained_slot(id)?.connection.check_time(now)?;
            }
            self.check_clock(now)?;
            if let Some(id) = connection {
                self.retained_slot(id)?;
            }
        } else if !self.validate_transmit_submission(now, attempt)? {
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
                    withdrawn = owner.accept_validated_output_in(
                        &mut self.tx_pool,
                        now,
                        d,
                        r.offset,
                        count,
                        finished,
                    );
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

    // Caller certifies this attempt was synchronously rejected before submission;
    // never use for a timeout, asynchronous error, or an uncertain backend result.
    pub fn reject_unsubmitted(
        &mut self,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        let index = attempt.reservation;
        let Some(r) = self
            .reservations
            .get(index)
            .and_then(|slot| slot.current.as_ref())
        else {
            return Ok(false);
        };
        if r.attempt != Some(attempt) {
            return Ok(false);
        }
        let Some(connection) = r.packet.connection else {
            // A stateless reply is not built again.
            let reason = if r.undeliverable {
                DropReason::IpOutnoroutes
            } else {
                DropReason::StaleEgress
            };
            self.drop_reserved(index, reason);
            self.clear_reservation(index);
            return Ok(true);
        };
        let timestamp = r.packet.tx_timestamp;
        if !r.repaired {
            let owner = &mut self.retained_slot_mut(connection)?.connection;
            owner.reject_reserved_output();
            if let Some(token) = timestamp {
                for source in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
                    owner
                        .cold.tx_timestamps
                        .cancel_transmit(token.stream_range(), source);
                }
            }
        }
        self.set_reservation_attempt(index, None);
        self.reservations[index].current.as_mut().unwrap().repaired = true;
        Ok(true)
    }

    // Synchronous, certainly-unsubmitted first RACK repair only. Unlike MTU
    // rejection, discard the old attempt and resume connection input without
    // aborting. False leaves unsupported selections/prefixes wholly unchanged.
    pub fn cancel_unsubmitted_repair(
        &mut self,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.cancel_local_output(attempt, None)
    }

    /// Whether the embedding's backend can refuse output synchronously,
    /// before anything is queued (`TxOutcome::Rejected`), which it reports
    /// with `reject_local_output`: Linux's qdisc enqueue refusal
    /// (NET_XMIT_DROP), after which tcp_transmit_skb fails and the skb is
    /// not counted sent. Each connection's fresh data then keeps, while
    /// nothing else is outstanding, what its selection changes, so that a
    /// refused segment returns to the unsent queue and is tried again on
    /// the resource-probe clock (Linux's TCP_RESOURCE_PROBE_INTERVAL), as
    /// if never selected. Off by default: a backend that only blocks
    /// (WouldBlock) or drops after it took output pays nothing for it.
    /// Applies to connections opened after the call and to every live one.
    pub fn set_local_transmit_refusals(&mut self, enabled: bool) {
        self.local_refusals = enabled;
        for slot in self.slots.iter_mut().flatten() {
            slot.connection.local_refusals = enabled;
        }
    }

    pub fn local_transmit_refusals(&self) -> bool {
        self.local_refusals
    }

    // Caller certifies a synchronous local rejection, not a WouldBlock or an
    // unknown/asynchronous result. Fresh data the selection kept for
    // (`set_local_transmit_refusals`) returns unsent to the resource-probe
    // clock; a first RACK repair is cancelled. Other output keeps its
    // reservation (false).
    pub fn reject_local_output(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.clock(now)?;
        self.cancel_local_output(attempt, Some(now))
    }

    /// Dispose of an attempt certified never submitted because its next hop
    /// could not be resolved (RFC 4861 section 7.2.2), or found no
    /// neighbour storage. A whole fresh data segment is accounted as sent
    /// and lost, as Linux accounts a skb its neighbour queue frees
    /// (neigh_resolve_output queued it and returned success;
    /// kfree_skb_reason NEIGH_FAILED or NEIGH_QUEUEFULL): its departure is
    /// taken as if submitted, without PMTU size evidence or transmit
    /// timestamps, and TLP, RACK or the RTO repairs it on the ordinary
    /// loss path. Other output is withdrawn without a departure: no RTT
    /// sample, retransmission count, backoff step, ledger commit,
    /// departure charge or timestamp completion. A pure ACK or RST is dropped like any lost control (the
    /// peer's own retransmission elicits another). Retransmittable output
    /// (SYN, SYN-ACK, data, FIN) is restored as unselected and retried by
    /// the connection's local-failure retry clock, no earlier than the
    /// current RTO; its application deadline still ends it. A selection
    /// that cannot be restored exactly, or the suffix after an accepted
    /// prefix, is released as unsent output instead: its sequence space
    /// stays outstanding without a departure, for the connection's own loss
    /// recovery, on the same retry clock. `error` is the owner's advice,
    /// recorded as its soft error (RFC 1122 section 4.2.3.9: no abort).
    /// The attempt's discard is recorded with `reason`. False only for an
    /// attempt that is not the reservation's current one.
    pub fn discard_unsubmitted(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        error: Option<crate::NetworkError>,
        reason: DropReason,
    ) -> Result<bool, EndpointError> {
        self.clock(now)?;
        let index = attempt.reservation;
        let Some(r) = self
            .reservations
            .get(index)
            .and_then(|s| s.current.as_ref())
        else {
            return Ok(false);
        };
        if r.attempt != Some(attempt) {
            return Ok(false);
        }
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

    // `discard_unsubmitted` of output other than a whole fresh segment.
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
        // An accepted prefix keeps the timestamp its departure owns.
        if let Some(token) = timestamp.filter(|_| offset == 0) {
            for source in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
                owner
                    .cold.tx_timestamps
                    .cancel_transmit(token.stream_range(), source);
            }
        }
        self.clear_reservation(index);
        Ok(())
    }

    // Whether reservation `index` holds a whole fresh data segment of a
    // connection that no attempt submitted any of: one
    // `lose_unsubmitted` takes as sent and lost.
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

    // Account reservation `index`'s fresh segment (`lost_fresh`), certified
    // never submitted, as sent and lost: its departure as if submitted, so
    // that TLP, RACK or the RTO repair it. Linux's tcp_write_xmit counts a
    // skb sent once tcp_transmit_skb returns (tcp_event_new_data_sent),
    // which a drop in a qdisc (NET_XMIT_CN), the driver or a neighbour's
    // queue (neigh_resolve_output, kfree_skb_reason NEIGH_FAILED) does not
    // change: the skb stays on the retransmit queue and is recovered as a
    // loss. What never reached the wire leaves no PMTU size evidence and no
    // transmit timestamp.
    fn lose_unsubmitted(&mut self, now: Instant, index: usize) -> Result<(), EndpointError> {
        let r = self.reservations[index].current.as_mut().unwrap();
        // Never physically submitted: no PMTU size evidence at acceptance
        // for a selection that deferred it there.
        if let Some(d) = &mut r.departure {
            d.deferred_fresh = false;
        }
        let (id, timestamp, attempt) = (
            r.packet.connection.unwrap(),
            r.packet.tx_timestamp,
            r.attempt.unwrap(),
        );
        let owner = &mut self.retained_slot_mut(id)?.connection;
        owner.reject_reserved_output();
        if let Some(token) = timestamp {
            for source in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
                owner
                    .cold.tx_timestamps
                    .cancel_transmit(token.stream_range(), source);
            }
        }
        let accepted = self.accept_transmit(now, attempt)?;
        debug_assert!(accepted);
        Ok(())
    }

    fn cancel_local_output(
        &mut self,
        attempt: crate::TransmitAttempt,
        resource: Option<Instant>,
    ) -> Result<bool, EndpointError> {
        let index = attempt.reservation;
        let Some(r) = self
            .reservations
            .get(index)
            .and_then(|s| s.current.as_ref())
        else {
            return Ok(false);
        };
        if r.attempt != Some(attempt) || r.offset != 0 {
            return Ok(false);
        }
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
        if let Some(token) = timestamp {
            for source in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
                owner
                    .cold.tx_timestamps
                    .cancel_transmit(token.stream_range(), source);
            }
        }
        self.drop_reserved(index, DropReason::BackendRefused);
        self.clear_reservation(index);
        self.refresh(id.slot);
        Ok(true)
    }

    pub fn reserved_application_deadline(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Result<Option<Instant>, EndpointError> {
        let Some(r) = self
            .reservations
            .get(attempt.reservation)
            .and_then(|s| s.current.as_ref())
            .filter(|r| r.abandon_attempt == attempt)
        else {
            return Ok(None);
        };
        let Some(id) = r.packet.connection else {
            return Ok(None);
        };
        Ok(self.retained_slot(id)?.connection.application_deadline())
    }

    // Like abandon_transmit, this requires certain non-submission of the held
    // suffix. Only the application's absolute deadline may authorize expiry.
    pub fn expire_reserved_application(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        self.clock(now)?;
        let Some(r) = self
            .reservations
            .get(attempt.reservation)
            .and_then(|s| s.current.as_ref())
            .filter(|r| r.abandon_attempt == attempt)
        else {
            return Ok(false);
        };
        let Some(id) = r.packet.connection else {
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

    // Reservation `index`'s output, held with no attempt outstanding (so never
    // submitted past what was accepted), cannot be cut for its owner's path:
    // an indivisible SYN carrying Fast Open data, or an option header, larger
    // than a budget a Packet Too Big or the administrator lowered since. Its
    // owner fails as `abandon_transmit` fails it, and the poll that found it
    // returns `ReservationMtuTooSmall` for the embedding to free what it kept
    // for the reservation; other connections on the path continue.
    #[cold]
    #[inline(never)]
    fn abandon_unfit(&mut self, index: usize) {
        let r = self.reservations[index].current.as_ref().unwrap();
        debug_assert!(r.attempt.is_none());
        let id = r.packet.connection.unwrap();
        self.drop_reserved(index, DropReason::PktTooBig);
        let slot = self.slots[id.slot].as_mut().unwrap();
        slot.connection.abandon_reserved_output();
        slot.closed_output_drained = true;
        self.clear_reservation(index);
        self.refresh(id.slot);
    }

    // Fail the owner and discard only the remaining reservation. Caller certifies
    // any pending attempt was not submitted (e.g. an adapter-owned WouldBlock
    // deadline). The latest handle survives rejection, accepted prefixes and
    // encoding errors for this operation only. Never use for an uncertain submit.
    pub fn abandon_transmit(
        &mut self,
        attempt: crate::TransmitAttempt,
    ) -> Result<bool, EndpointError> {
        let index = attempt.reservation;
        let Some(r) = self
            .reservations
            .get(index)
            .and_then(|slot| slot.current.as_ref())
        else {
            return Ok(false);
        };
        if r.abandon_attempt != attempt {
            return Ok(false);
        }
        let owner = r.packet.connection;
        self.drop_reserved(index, DropReason::SocketClose);
        if let Some(id) = owner {
            let slot = self.retained_slot_mut(id)?;
            slot.connection.abandon_reserved_output();
            slot.closed_output_drained = true;
            self.clear_reservation(index);
            self.refresh(id.slot);
        } else {
            self.clear_reservation(index);
        }
        Ok(true)
    }

    // The ACK the first TIME-WAIT record in line owes, built as
    // `Connection::transmit` builds a TIME-WAIT connection's and sent on the
    // stateless lane, as Linux answers for a timewait socket from its
    // control socket. None if it could not fit its path and was discarded,
    // as a stateless reply would be.
    #[allow(clippy::type_complexity)]
    fn time_wait_ack(
        &mut self,
        now: Instant,
        out: &mut [u8],
        reply: Option<&mut &mut dyn FnMut(IpMetadata, Option<ntcp_path::LinkId>) -> Option<u16>>,
    ) -> Result<Option<(PollTransmit, Option<ntcp_path::LinkId>)>, EndpointError> {
        let index = self.time_wait.first_output().unwrap();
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
        let mut path_header = record.reply_header;
        if ip.destination.is_ipv6()
            && let Some(resize) = reply
        {
            path_header = resize(ip, tuple.zone);
        }
        if let Some(policy) = self.config.connection.pmtud {
            let ip_len = match (ip.source, ip.destination) {
                (IpAddr::V4(source), IpAddr::V4(destination)) => {
                    20 + ipv4_options.encode(source, destination, 0, &mut [0; 40])?.1 as u32
                }
                _ => path_header.map_or(40, u32::from),
            };
            let route_mtu = self
                .destination_route(ip.destination)
                .and_then(|route| route.mtu);
            let mtu = policy
                .first_hop_mtu
                .min(policy.route_mtu.unwrap_or(u32::MAX))
                .min(route_mtu.unwrap_or(u32::MAX));
            if mtu.saturating_sub(ip_len) < 20 + option_len as u32 {
                let record = self.time_wait.record_mut(index);
                record.ack_pending = false;
                record.challenge_pending = false;
                self.time_wait.update(index, false, &mut self.wheel);
                self.oversized_control += 1;
                self.drop_reply(DropReason::PktTooBig, ip, header);
                return Ok(None);
            }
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
        .map(|(output, _, _)| output)
    }

    // Select data or control from one ready socket. The caller has checked
    // its generation and the endpoint clock. An empty selection retires the
    // readiness hint, including a closed socket's last poll.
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
        self.fast_path_ensure_cold_slot_with_reason(
            index,
            crate::FastPathExitReason::EndpointColdOutput,
        );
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

    fn retire_empty_output(&mut self, index: usize) {
        let slot = self.slots[index].as_mut().unwrap();
        self.output.remove(index);
        slot.output_checked = false;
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
    ) -> Result<(PollTransmit, Option<SelectedOutput>, Option<ntcp_path::LinkId>), EndpointError> {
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
                            return Ok((output, Some(sel), zone));
                        }
                        None => continue,
                    }
                }
                let (ip, header, ipv4_options, mut echo, mut path_header, zone) =
                    *self.control.front().unwrap();
                // A managed drain sizes an IPv6 reply with the header of the
                // path its provider selects for it now: routes replaced since
                // queueing must neither refuse a reply that fits nor shrink
                // one that no longer does.
                if ip.destination.is_ipv6()
                    && let Some(resize) = reply.as_mut()
                {
                    path_header = resize(ip, zone);
                }
                if let Some(policy) = self.config.connection.pmtud {
                    let ip_len = match (ip.source, ip.destination) {
                        (IpAddr::V4(source), IpAddr::V4(destination)) => {
                            20 + ipv4_options.encode(source, destination, 0, &mut [0; 40])?.1 as u32
                        }
                        // The embedding places the reply after its path's
                        // complete header (an SR route's SRH included).
                        _ => path_header.map_or(40, u32::from),
                    };
                    let route_mtu = self
                        .destination_route(ip.destination)
                        .and_then(|route| route.mtu);
                    let mtu = policy
                        .first_hop_mtu
                        .min(policy.route_mtu.unwrap_or(u32::MAX))
                        .min(route_mtu.unwrap_or(u32::MAX));
                    let budget = mtu.saturating_sub(ip_len);
                    if budget < 20 {
                        // Stateless replies cannot fragment or drop a required
                        // source route or Segment Routing Header.
                        self.control.pop_front();
                        self.oversized_control += 1;
                        self.drop_reply(DropReason::PktTooBig, ip, header);
                        continue;
                    }
                    if budget < 32 {
                        echo = None;
                    }
                }
                let mut options = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
                if let Some(echo) = echo {
                    options[8..].copy_from_slice(&echo.to_be_bytes());
                }
                let options = if echo.is_some() { &options[..] } else { &[] };
                let partial = self.config.connection.tcp_checksum_offload;
                let len = wire::encode_with(
                    ip,
                    header,
                    options,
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
                return Ok((
                    PollTransmit {
                        packet: Some(Transmit {
                            connection: None,
                            tx_timestamp: None,
                            ecn: 0,
                            ipv4_options,
                            ip,
                            len,
                            hop_limit: self.config.hop_limit,
                            dscp: self.config.dscp,
                            mark: 0,
                        }),
                        more_work: self.has_pending_output(),
                    },
                    Some(sel),
                    zone,
                ));
            }
            let Some(index) = next else {
                continue;
            };
            let id = self.id(index);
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
        ))
    }
}

#[cfg(test)]
mod recovery_observation_tests {
    use super::*;
    use crate::InitialWindow;
    use alloc::vec;

    fn packet(endpoint: &mut Endpoint, now: u64) -> (Transmit, Vec<u8>) {
        let mut bytes = vec![0; 2000];
        let packet = endpoint
            .poll_transmit(now, &mut bytes, 16)
            .unwrap()
            .packet
            .unwrap();
        bytes.truncate(packet.len);
        (packet, bytes)
    }

    #[test]
    fn transport_info_samples_endpoint_clock_for_dormant_connection_without_mutation() {
        let cfg = EndpointConfig::default();
        let mut endpoint = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
        let id = endpoint
            .connect(
                0,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        endpoint.write(id, b"queued during handshake").unwrap();
        assert_eq!(
            endpoint
                .slot(id)
                .unwrap()
                .connection
                .transport_info()
                .busy_time_us,
            0
        );
        // Servicing the endpoint need not touch this connection's timer or output.
        endpoint.on_timeout(100_000, 0).unwrap();
        let info = crate::allocation_tests::fail_after(0, || endpoint.transport_info(id).unwrap());
        assert_eq!(info.busy_time_us, 100_000);
        assert_eq!(info.last_data_recv_ms, 100);
        assert_eq!(endpoint.transport_info(id).unwrap(), info);
        assert_eq!(
            endpoint
                .slot(id)
                .unwrap()
                .connection
                .transport_info()
                .busy_time_us,
            0
        );
    }

    #[test]
    fn caller_units_endpoint_isn_control_epoch_deadlines_and_guards() {
        use crate::connection::{CallerTimebase, TimestampGranularity};
        for granularity in [
            TimestampGranularity::Milliseconds,
            TimestampGranularity::Microseconds,
        ] {
            let trace = |scale: u64| {
                let timebase = CallerTimebase {
                    units_per_second: 1_000_000 * scale,
                    ..CallerTimebase::default()
                };
                let cfg = EndpointConfig {
                    max_connections: 1,
                    max_listeners: 1,
                    max_control_packets: 1,
                    connection: ConnectionConfig {
                        timestamps: true,
                        timestamp_granularity: granularity,
                        timebase,
                        send_capacity: 64,
                        receive_capacity: 64,
                        mss: 8,
                        ..ConnectionConfig::default()
                    },
                    ..EndpointConfig::default()
                };
                let tuple = Tuple {
                    local: "192.0.2.1:40000".parse().unwrap(),
                    remote: "192.0.2.2:8080".parse().unwrap(),
                };
                let mut endpoint = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
                let first_isn = endpoint.isn(ScopedTuple::unscoped(tuple));
                endpoint.clock(4000 * scale).unwrap();
                let next_isn = endpoint.isn(ScopedTuple::unscoped(tuple));
                assert_eq!(next_isn.wrapping_sub(first_isn), 1000);
                let id = endpoint
                    .connect(4000 * scale, tuple.local, tuple.remote)
                    .unwrap();
                let (_, syn) = packet(&mut endpoint, 4000 * scale);
                assert_eq!(endpoint.next_deadline(), Some(1_004_000 * scale));
                assert_eq!(endpoint.transport_info(id).unwrap().rto_us, 1_000_000);
                assert_eq!(
                    endpoint.clock(4000 * scale - 1),
                    Err(Error::TimeWentBackwards.into())
                );
                let half = (1u64 << 31) * granularity.tick_us() * scale;
                assert_eq!(
                    endpoint.clock(4000 * scale + half),
                    Err(Error::AmbiguousTimeJump.into())
                );
                endpoint.clock(4000 * scale + half - 1).unwrap();
                endpoint.clock(4000 * scale + half).unwrap();
                // Control budget counts survive draining output until one physical second.
                let mut control = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
                let ip = IpMetadata {
                    source: tuple.local.ip(),
                    destination: tuple.remote.ip(),
                };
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
                let mut passive = Endpoint::new(cfg.clone(), [2; 32], 0, |_| true).unwrap();
                passive.listen(tuple.remote, 1).unwrap();
                passive.input(0, ip, &syn).unwrap();
                let child = passive
                    .connection_id(Tuple {
                        local: tuple.remote,
                        remote: tuple.local,
                    })
                    .unwrap();
                passive.abort(child).unwrap();
                let (_, reset_child) = packet(&mut passive, 0);
                assert_ne!(reset_child[13] & RST, 0);
                // Its reset sent, the child leaves nothing behind.
                assert!(!passive.connection_exists(child));
                assert_eq!(passive.next_deadline(), None);
                // Absolute end-of-clock deadlines saturate, rather than wrapping early.
                let mut end = Endpoint::new(cfg, [1; 32], u64::MAX - 1, |_| true).unwrap();
                end.connect(u64::MAX - 1, tuple.local, tuple.remote)
                    .unwrap();
                packet(&mut end, u64::MAX - 1);
                assert_eq!(end.next_deadline(), Some(u64::MAX));
                (first_isn, next_isn, syn, reset)
            };
            assert_eq!(trace(1), trace(1000));
        }
    }

    #[test]
    fn sender_metadata_global_peak_precedes_external_producer_admission() {
        let config = EndpointConfig {
            preallocate_connections: 0,
            connection: ConnectionConfig {
                send_capacity: 128,
                receive_capacity: 1,
                mss: 64,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let mut endpoint = Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
        let id = endpoint
            .connect(
                0,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        let charged = endpoint.buffer_bytes();
        endpoint.config.max_buffer_bytes = charged;
        let request = TxTimestampRequest::default();
        let result = crate::allocation_tests::fail_after(0, || {
            endpoint.prepare_write_admission(id, 128, None, request)
        });
        // Refused for memory, it waits, as Linux's sk_stream_wait_memory.
        assert_eq!(result, Err(Error::WouldBlock.into()));
        assert_eq!(endpoint.memory_throttled_writes(), 1);
        assert_eq!(endpoint.send_progress(id).unwrap().queued_end, 0);
        assert_eq!(endpoint.buffer_bytes(), charged);
        // Admission allocates the send ring and grows the ledgers, charged as
        // allocated; the write that follows allocates nothing.
        endpoint.config.max_buffer_bytes = usize::MAX;
        assert_eq!(
            endpoint.prepare_write_admission(id, 128, None, request),
            Ok(128)
        );
        let prepared = endpoint.buffer_bytes();
        assert!(prepared > charged);
        assert_eq!(
            prepared,
            endpoint.slot(id).unwrap().connection.buffer_charge() + endpoint.tx_pool_bytes()
        );
        crate::allocation_tests::fail_after(0, || {
            assert_eq!(
                endpoint.write_with_timestamp(id, &[1; 128], false, true, None, request),
                Ok(128)
            );
        });
        assert_eq!(endpoint.buffer_bytes(), prepared);
    }

    // Both buffer setters are limits: neither allocates, so a budget with
    // no room left takes either, and the charge does not move (the receive
    // ring a larger receive size grew, with its staged peak, went in n0bw
    // stage 1).
    #[test]
    fn buffer_setters_allocate_nothing_within_a_full_budget() {
        for (send, receive) in [(2048, 1), (1024, 2048), (2048, 2048)] {
            let config = EndpointConfig {
                preallocate_connections: 0,
                connection: ConnectionConfig {
                    send_capacity: 1024,
                    receive_capacity: 1,
                    mss: 64,
                    ..ConnectionConfig::default()
                },
                ..EndpointConfig::default()
            };
            let mut endpoint = Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
            let id = endpoint
                .connect(
                    0,
                    "192.0.2.1:40000".parse().unwrap(),
                    "192.0.2.2:8080".parse().unwrap(),
                )
                .unwrap();
            let old = endpoint.buffer_bytes();
            endpoint.config.max_buffer_bytes = old;
            endpoint.set_buffer_capacities(id, send, receive).unwrap();
            assert_eq!(endpoint.buffer_capacities(id).unwrap(), (send, receive));
            assert_eq!(endpoint.buffer_bytes(), old);
            assert_eq!(
                endpoint.buffer_bytes(),
                endpoint.slot(id).unwrap().connection.buffer_charge()
            );
            endpoint.set_buffer_capacities(id, 1, 1).unwrap();
            assert_eq!(endpoint.buffer_bytes(), old);
        }
    }

    // preallocate_connections reserves nothing since the pooled receive
    // rings went (n0bw stage 1, Q4): a connection is charged its open
    // charge, a failed table insertion and a reclaim give it back.
    #[test]
    fn open_charge_returns_on_failed_table_insertion_and_reclaim() {
        for target in [0, 1] {
            let config = EndpointConfig {
                max_connections: 1,
                max_listeners: 1,
                preallocate_connections: target,
                connection: ConnectionConfig {
                    receive_capacity: 17,
                    send_capacity: 17,
                    mss: 8,
                    ..ConnectionConfig::default()
                },
                ..EndpointConfig::default()
            };
            let tuple = Tuple {
                local: "192.0.2.1:40000".parse().unwrap(),
                remote: "192.0.2.2:8080".parse().unwrap(),
            };
            let mut endpoint = Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
            assert_eq!(endpoint.buffer_bytes(), 0);
            let charge = Connection::open_bytes(8).unwrap();
            // A full bounded probe table can fail insertion after construction.
            let mut occupied = tuple;
            occupied.remote.set_port(occupied.remote.port() + 1);
            endpoint
                .tuples
                .entries
                .fill(Entry::Occupied(ScopedTuple::unscoped(occupied), 0));
            let connection = endpoint.new_connection(tuple, 100, None).unwrap();
            assert_eq!(endpoint.buffer_bytes(), charge);
            assert_eq!(
                endpoint.insert(connection, None, None),
                Err(EndpointError::LimitReached)
            );
            assert_eq!(endpoint.buffer_bytes(), 0);
            endpoint.tuples.entries.fill(Entry::Empty);
            let id = endpoint.connect(0, tuple.local, tuple.remote).unwrap();
            assert_eq!(endpoint.buffer_bytes(), charge);
            let mut remote = tuple.remote;
            remote.set_port(remote.port() + 1);
            assert_eq!(
                endpoint.connect(0, tuple.local, remote),
                Err(EndpointError::LimitReached)
            );
            endpoint.abort(id).unwrap();
            endpoint.release(id).unwrap();
            endpoint.poll_transmit(0, &mut [0; 128], 16).unwrap();
            assert_eq!(endpoint.buffer_bytes(), 0);
        }
    }

    #[test]
    fn reserved_tuple_insert_rejects_duplicates_and_replacing_a_live_owner() {
        let config = EndpointConfig {
            max_connections: 3,
            ..EndpointConfig::default()
        };
        let tuple = Tuple {
            local: "192.0.2.1:40000".parse().unwrap(),
            remote: "192.0.2.2:8080".parse().unwrap(),
        };
        let mut a = Endpoint::new(config.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(config, [2; 32], 0, |_| true).unwrap();
        b.listen(tuple.remote, 1).unwrap();
        a.connect(0, tuple.local, tuple.remote).unwrap();
        let (tx, bytes) = packet(&mut a, 0);
        b.input(0, tx.ip, &bytes).unwrap();
        let tuple = Tuple {
            local: tuple.remote,
            remote: tuple.local,
        };
        let owner = b.connection_id(tuple).unwrap();
        b.abort(owner).unwrap(); // Terminal pending reset, automatically unlinked/released.
        let charge = b.buffer_bytes();
        // The owner is not in TIME-WAIT, and no record holds the tuple.
        for replaces in [
            None,
            Some(Target::Connection(owner.slot)),
            Some(Target::TimeWait(0)),
        ] {
            let connection = b.new_connection(tuple, 100, None).unwrap();
            assert_eq!(
                b.insert(connection, None, replaces),
                Err(EndpointError::AddressInUse)
            );
            assert_eq!(b.connection_id(tuple), Some(owner));
            assert_eq!(b.buffer_bytes(), charge);
        }
        let (tx, _) = packet(&mut b, 0);
        assert_eq!(tx.connection, Some(owner));
        // Its reset sent, the released owner is reclaimed with its tuple.
        assert_eq!(b.next_deadline(), None);
        assert!(!b.connection_exists(owner));
        assert_eq!(b.connection_id(tuple), None);
    }

    #[test]
    fn rack_deadline_budget_ready_queue_and_stable_owner() {
        let config = EndpointConfig {
            max_connections: 4,
            max_listeners: 1,
            connection: ConnectionConfig {
                mss: 1000,
                sack: true,
                rack: true,
                prr: true,
                prr_pacing: false, // Fixed-time ready-queue oracle, not pacing.
                initial_window: InitialWindow::Iw10,
                nagle: false,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let tuple = Tuple {
            local: "192.0.2.1:40000".parse().unwrap(),
            remote: "192.0.2.2:8080".parse().unwrap(),
        };
        let mut a = Endpoint::new(config.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(config, [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(tuple.remote, 4).unwrap();
        let client = a.connect(0, tuple.local, tuple.remote).unwrap();
        assert_eq!(a.connection_id(tuple), Some(client));
        assert!(a.connection_exists(client));
        assert!(!a.connection_exists(ConnectionId {
            generation: client.generation + 1,
            ..client
        }));
        let (tx, bytes) = packet(&mut a, 0);
        assert_eq!(tx.connection, Some(client));
        b.input(0, tx.ip, &bytes).unwrap();
        let (tx, bytes) = packet(&mut b, 0);
        let child = tx.connection.unwrap();
        a.input(100_000, tx.ip, &bytes).unwrap();
        let (tx, bytes) = packet(&mut a, 100_000);
        b.input(100_000, tx.ip, &bytes).unwrap();
        assert_eq!(b.accept(listener).unwrap(), child);
        a.write(client, &[1; 10_000]).unwrap();
        let mut sent = Vec::new();
        for _ in 0..10 {
            sent.push(packet(&mut a, 100_000));
        }
        let (tx, bytes) = &sent[7];
        b.input(200_000, tx.ip, bytes).unwrap();
        let (tx, bytes) = packet(&mut b, 200_000);
        a.input(200_000, tx.ip, &bytes).unwrap();
        assert_eq!(a.next_deadline(), Some(225_000));
        assert!(!a.on_timeout(224_999, 1).unwrap());
        assert!(a.on_timeout(225_000, 0).unwrap());
        assert!(!a.on_timeout(225_000, 1).unwrap());
        assert!(a.has_pending_output());
        let info = a.transport_info(client).unwrap();
        assert_eq!((info.recovery, info.lost, info.sacked), (true, 7, 1));
        assert_eq!(b.transport_info(child).unwrap().receive_used, 1000);
        a.enable_output_reservations().unwrap();
        let mut bytes = vec![0; 1500];
        assert!(a.poll_reserved_transmit(225_000, &mut [0; 20], 16).is_err());
        assert!(a.has_pending_output());
        let (output, attempt) = a.poll_reserved_transmit(225_000, &mut bytes, 16).unwrap();
        let tx = output.packet.unwrap();
        assert_eq!(tx.connection, Some(client));
        assert!(a.reject_unsubmitted(attempt.unwrap()).unwrap());
        let (output, attempt) = a.poll_reserved_transmit(225_000, &mut bytes, 16).unwrap();
        let tx = output.packet.unwrap();
        bytes.truncate(tx.len);
        assert!(a.accept_transmit(225_000, attempt.unwrap()).unwrap());
        assert_eq!(
            wire::parse(tx.ip, &bytes).unwrap().header.sequence,
            wire::parse(sent[0].0.ip, &sent[0].1)
                .unwrap()
                .header
                .sequence
        );
        assert_eq!(wire::parse(tx.ip, &bytes).unwrap().payload.len(), 1000);
        assert!(
            a.poll_transmit(225_000, &mut [0; 1500], 16)
                .unwrap()
                .packet
                .is_none()
        );
        a.abort(client).unwrap();
        a.release(client).unwrap();
        assert!(a.connection_exists(client));
        assert_eq!(a.state(client), Err(EndpointError::InvalidHandle));
        let (tx, bytes) = packet(&mut a, 225_000);
        assert_eq!(tx.connection, Some(client));
        assert_ne!(wire::parse(tx.ip, &bytes).unwrap().header.flags & RST, 0);
        assert_eq!(a.connection_id(tuple), None);
        assert!(!a.connection_exists(client));
        assert_eq!(a.transport_info(client), Err(EndpointError::InvalidHandle));
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.8
    //= type=test
    //= reason=TIME-WAIT expiry removes mapping and reclaims released storage; unreleased terminal handle intentionally survives for status.
    //# If the time-wait timeout expires on a connection, delete the TCB, enter the CLOSED
    //# state, and return.
    fn released_timewait_keeps_its_tuple_and_rejects_reused_generation() {
        let config = EndpointConfig {
            max_connections: 2,
            max_listeners: 1,
            ..EndpointConfig::default()
        };
        let local = "192.0.2.1:40000".parse().unwrap();
        let remote = "192.0.2.2:8080".parse().unwrap();
        let mut a = Endpoint::new(config.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(config, [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(remote, 2).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        let (tx, bytes) = packet(&mut a, 0);
        b.input(0, tx.ip, &bytes).unwrap();
        let (tx, bytes) = packet(&mut b, 0);
        a.input(100, tx.ip, &bytes).unwrap();
        let (tx, bytes) = packet(&mut a, 100);
        b.input(100, tx.ip, &bytes).unwrap();
        let child = b.accept(listener).unwrap();
        a.shutdown(client).unwrap();
        let (tx, bytes) = packet(&mut a, 200);
        b.input(200, tx.ip, &bytes).unwrap();
        let (tx, bytes) = packet(&mut b, 200);
        a.input(200, tx.ip, &bytes).unwrap();
        b.shutdown(child).unwrap();
        let (tx, bytes) = packet(&mut b, 300);
        a.input(300, tx.ip, &bytes).unwrap();
        let (tx, bytes) = packet(&mut a, 300);
        b.input(300, tx.ip, &bytes).unwrap();
        assert_eq!(a.state(client), Ok(State::TimeWait));
        assert!(a.connection_exists(client));
        a.release(client).unwrap();
        // Released, only its TIME-WAIT record remains; the tuple stays taken.
        assert!(!a.connection_exists(client));
        assert_eq!(a.state(client), Err(EndpointError::InvalidHandle));
        let expiry = a.next_deadline().unwrap();
        assert_eq!(
            a.connect(expiry - 1, local, remote),
            Err(EndpointError::AddressInUse)
        );
        a.on_timeout(expiry, 8).unwrap();
        a.poll_transmit(expiry, &mut [0; 2000], 8).unwrap();
        assert!(!a.connection_exists(client));
        let replacement = a.connect(expiry, local, remote).unwrap();
        assert_ne!(replacement, client);
        assert!(a.connection_exists(replacement));
        assert!(!a.connection_exists(client));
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
            connection: ConnectionConfig {
                mss: 1_000,
                nagle: false,
                initial_window: InitialWindow::Iw10,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let mut a = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
        let mut now = 0;
        for host in [2, 3] {
            loop {
                let output = a.poll_transmit(now, &mut [0; 2000], 16).unwrap();
                if !output.more_work {
                    break;
                }
            }
            let local = "192.0.2.1:40000".parse().unwrap();
            let remote: SocketAddr = if host == 2 {
                "192.0.2.2:8080"
            } else {
                "192.0.2.3:8080"
            }
            .parse()
            .unwrap();
            let mut b = Endpoint::new(cfg.clone(), [2; 32], now, |_| true).unwrap();
            let listener = b.listen(remote, 4).unwrap();
            let client = a.connect(now, local, remote).unwrap();
            let (tx, bytes) = packet(&mut a, now);
            b.input(now, tx.ip, &bytes).unwrap();
            let (tx, bytes) = packet(&mut b, now + 10);
            a.input(now + 10, tx.ip, &bytes).unwrap();
            let (tx, bytes) = packet(&mut a, now + 20);
            b.input(now + 20, tx.ip, &bytes).unwrap();
            b.accept(listener).unwrap();
            // Merely opting in/establishing is not loss evidence.
            assert!(a.setup_loss_cache.is_empty() || host == 3);
            let mut other = local;
            other.set_port(40_001);
            let fresh = a.connect(now + 20, other, remote).unwrap();
            assert_eq!(a.transport_info(fresh).unwrap().cwnd, 10_000);
            a.write(client, &[7; 5_000]).unwrap();
            // Poll all output including the unrelated fresh SYN, discard data.
            loop {
                let output = a.poll_transmit(now + 30, &mut [0; 2000], 16).unwrap();
                if !output.more_work {
                    break;
                }
            }
            let deadline = a.slot(client).unwrap().connection.next_deadline().unwrap();
            a.on_timeout(deadline, 16).unwrap();
            assert!(a.slot(client).unwrap().connection.iw_setup_loss());
            assert_eq!(a.setup_loss_cache.len(), 1);
            assert_eq!(a.setup_loss_cache[0], (local.ip(), remote.ip(), None));
            other.set_port(40_002);
            let fallback = a.connect(deadline, other, remote).unwrap();
            assert_eq!(a.transport_info(fallback).unwrap().cwnd, 4_000);
            now = deadline + 100;
        }
        let evicted = a
            .connect(
                now,
                "192.0.2.1:40003".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(a.transport_info(evicted).unwrap().cwnd, 10_000);
    }
    #[test]
    fn logical_timestamp_discard_releases_only_selected_cookie() {
        let mut endpoint = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let id = endpoint
            .connect(
                0,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        endpoint.set_tx_timestamp_capacity(id, 2).unwrap();
        for cookie in [1, 2] {
            endpoint
                .write_with_timestamp(
                    id,
                    b"x",
                    true,
                    false,
                    None,
                    TxTimestampRequest {
                        cookie,
                        acknowledged: true,
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        endpoint.cancel_tx_timestamps(id).unwrap(); // Ready events are discarded too.
        endpoint.discard_tx_timestamp_request(id, 1).unwrap();
        assert_eq!(endpoint.next_tx_timestamp(id).unwrap().unwrap().cookie, 2);
        assert_eq!(endpoint.next_tx_timestamp(id).unwrap(), None);
        endpoint.set_tx_timestamp_capacity(id, 0).unwrap();
        assert_eq!(endpoint.send_progress(id).unwrap().queued_end, 2);
    }

    #[test]
    fn targeted_tx_cancel_preserves_other_phases_ranges_events_and_generation() {
        use crate::{TxStreamRange, TxTimestampOutcome as Outcome, TxTimestampRequest};
        use TxTimestampSource::{Hardware, Software};
        use TxTimestampStage::{Acknowledged, Scheduled, Transmit};
        let mut endpoint = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let id = endpoint
            .connect(
                0,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        endpoint.set_tx_timestamp_capacity(id, 12).unwrap();
        let request = TxTimestampRequest {
            cookie: 7,
            scheduled: true,
            software_transmit: true,
            hardware_transmit: true,
            acknowledged: true,
        };
        for byte in [b"a", b"b", b"c"] {
            endpoint
                .write_with_timestamp(id, byte, false, false, None, request)
                .unwrap();
        }
        // Equal opaque cookies are deliberately not cancellation identities.
        let range = TxStreamRange { start: 0, end: 2 };
        let token = TxTimestampToken::new(id, range);
        endpoint
            .report_tx_timestamp(token, Software, 123, TxTimestampClock::RealtimeNanoseconds)
            .unwrap();
        endpoint.cancel_tx_timestamp(token, Software).unwrap(); // Preserve ready records.
        endpoint.cancel_tx_timestamp(token, Hardware).unwrap();
        endpoint.cancel_tx_timestamp(token, Hardware).unwrap(); // Idempotent, no extra events.
        endpoint
            .report_tx_timestamp(token, Hardware, 456, TxTimestampClock::RealtimeNanoseconds)
            .unwrap(); // Late completion ignored.
        let mut events = Vec::new();
        while let Some(event) = endpoint.next_tx_timestamp(id).unwrap() {
            events.push(event);
        }
        assert_eq!(events.len(), 4);
        assert!(events.iter().all(|e| e.stage == Transmit && e.target < 2));
        for event in events {
            assert_eq!(
                event.outcome,
                if event.source == Software {
                    Outcome::Recorded {
                        value: 123,
                        clock: TxTimestampClock::RealtimeNanoseconds,
                    }
                } else {
                    Outcome::Cancelled
                }
            );
        }
        let clock = TxTimestampClock::RealtimeNanoseconds;
        let all = TxStreamRange { start: 0, end: 3 };
        for stage in [Scheduled, Acknowledged] {
            endpoint
                .slot_mut(id)
                .unwrap()
                .connection
                .tx_timestamps
                .observe(all, stage, Software, 789, clock);
        }
        for _ in 0..6 {
            let event = endpoint.next_tx_timestamp(id).unwrap().unwrap();
            assert!(matches!(event.stage, Scheduled | Acknowledged));
            assert_eq!(event.outcome, Outcome::Recorded { value: 789, clock });
        }
        let last = TxTimestampToken::new(id, TxStreamRange { start: 2, end: 3 });
        for source in [Software, Hardware] {
            endpoint
                .report_tx_timestamp(last, source, 999, clock)
                .unwrap();
        }
        for _ in 0..2 {
            let event = endpoint.next_tx_timestamp(id).unwrap().unwrap();
            assert_eq!(event.target, 2);
            assert_eq!(event.outcome, Outcome::Recorded { value: 999, clock });
        }
        assert_eq!(endpoint.next_tx_timestamp(id).unwrap(), None);
        endpoint.abort(id).unwrap();
        endpoint.release(id).unwrap();
        assert_eq!(
            endpoint.cancel_tx_timestamp(token, Hardware),
            Err(EndpointError::InvalidHandle)
        );
        endpoint.poll_transmit(1, &mut [0; 128], 16).unwrap();
        endpoint.on_timeout(240_000_001, 16).unwrap();
        endpoint
            .poll_transmit(240_000_001, &mut [0; 128], 16)
            .unwrap();
        let replacement = endpoint
            .connect(
                240_000_001,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(replacement.slot, id.slot);
        assert_ne!(replacement.generation, id.generation);
        endpoint.set_tx_timestamp_capacity(replacement, 4).unwrap();
        endpoint
            .write_with_timestamp(replacement, b"a", false, false, None, request)
            .unwrap();
        assert_eq!(
            endpoint.cancel_tx_timestamp(token, Hardware),
            Err(EndpointError::InvalidHandle)
        );
        assert_eq!(endpoint.next_tx_timestamp(replacement).unwrap(), None);
    }
    #[test]
    fn tx_timestamp_capacity_peak_budget_allocation_failure_and_buffer_resize() {
        let mut endpoint = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let id = endpoint
            .connect(
                0,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        let baseline = endpoint.buffer_bytes();
        endpoint.config.max_buffer_bytes = baseline;
        assert_eq!(
            endpoint.set_tx_timestamp_capacity(id, 1),
            Err(Error::NoMemory.into())
        );
        assert_eq!(endpoint.buffer_bytes(), baseline);
        endpoint.config.max_buffer_bytes = usize::MAX;
        assert_eq!(
            crate::allocation_tests::fail_after(0, || endpoint.set_tx_timestamp_capacity(id, 4)),
            Err(Error::NoMemory.into())
        );
        assert_eq!(endpoint.buffer_bytes(), baseline);
        endpoint.set_tx_timestamp_capacity(id, 4).unwrap();
        let charge = endpoint.buffer_bytes() - baseline;
        assert!(charge > 0);
        endpoint.config.max_buffer_bytes = baseline + 2 * charge; // Final size fits, staging does not.
        assert_eq!(
            endpoint.set_tx_timestamp_capacity(id, 8),
            Err(Error::NoMemory.into())
        );
        assert_eq!(endpoint.buffer_bytes(), baseline + charge);
        endpoint.config.max_buffer_bytes = baseline + 3 * charge;
        endpoint.set_tx_timestamp_capacity(id, 8).unwrap();
        assert_eq!(endpoint.buffer_bytes(), baseline + 2 * charge);
        assert_eq!(
            crate::allocation_tests::fail_after(0, || endpoint.set_tx_timestamp_capacity(id, 4)),
            Err(Error::NoMemory.into())
        );
        assert_eq!(endpoint.buffer_bytes(), baseline + 2 * charge);
        endpoint.set_tx_timestamp_capacity(id, 4).unwrap();
        assert_eq!(endpoint.buffer_bytes(), baseline + charge);
        let request = crate::TxTimestampRequest {
            cookie: 7,
            scheduled: true,
            software_transmit: true,
            hardware_transmit: true,
            acknowledged: true,
        };
        // The first write allocates the send ring.
        endpoint.config.max_buffer_bytes = usize::MAX;
        endpoint
            .write_with_timestamp(id, b"x", false, false, None, request)
            .unwrap();
        assert_eq!(
            endpoint.set_tx_timestamp_capacity(id, 3),
            Err(Error::WouldBlock.into())
        );
        assert_eq!(
            crate::allocation_tests::fail_after(0, || endpoint.set_tx_timestamp_capacity(id, 8)),
            Err(Error::NoMemory.into())
        );
        endpoint.set_tx_timestamp_capacity(id, 8).unwrap(); // Preserve pending phases.
        endpoint.cancel_tx_timestamps(id).unwrap();
        endpoint.set_tx_timestamp_capacity(id, 4).unwrap(); // Preserve ready events.
        assert_eq!(
            endpoint.set_tx_timestamp_capacity(id, 0),
            Err(Error::WouldBlock.into())
        );
        for _ in 0..4 {
            assert_eq!(
                endpoint.next_tx_timestamp(id).unwrap().unwrap().outcome,
                crate::TxTimestampOutcome::Cancelled
            );
        }
        // Timestamp allocation also remains charged during ordinary buffer
        // resize, which allocates nothing: a full budget takes it.
        let (send, receive) = endpoint.buffer_capacities(id).unwrap();
        endpoint.config.max_buffer_bytes = endpoint.buffer_bytes();
        endpoint
            .set_buffer_capacities(id, send * 2, receive * 2)
            .unwrap();
        assert_eq!(
            endpoint.buffer_bytes(),
            endpoint.slot(id).unwrap().connection.buffer_charge() + endpoint.tx_pool_bytes()
        );
        let retained = endpoint.buffer_bytes();
        endpoint.set_tx_timestamp_capacity(id, 0).unwrap();
        assert_eq!(endpoint.buffer_bytes(), retained - charge);
        endpoint.abort(id).unwrap();
        endpoint.release(id).unwrap();
        endpoint.poll_transmit(1, &mut [0; 128], 16).unwrap();
        endpoint.on_timeout(240_000_001, 16).unwrap();
        endpoint
            .poll_transmit(240_000_001, &mut [0; 128], 16)
            .unwrap();
        assert_eq!(endpoint.buffer_bytes(), 0);
        let replacement = endpoint
            .connect(
                240_000_001,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(replacement.slot, id.slot);
        assert_ne!(replacement.generation, id.generation);
        assert_eq!(
            endpoint.write_with_timestamp(replacement, b"x", false, false, None, request),
            Err(Error::WouldBlock.into())
        );
    }
    #[test]
    fn rx_timestamp_capacity_budget_resize_rollback_and_release() {
        use crate::{RxTimestamp, TimestampClock};
        let mut endpoint = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let id = endpoint
            .connect(
                0,
                "192.0.2.1:40000".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            )
            .unwrap();
        let baseline = endpoint.buffer_bytes();
        endpoint.config.max_buffer_bytes = baseline;
        assert_eq!(
            endpoint.set_rx_timestamp_capacity(id, 1),
            Err(Error::NoMemory.into())
        );
        endpoint.config.max_buffer_bytes = usize::MAX;
        assert_eq!(
            crate::allocation_tests::fail_after(0, || endpoint.set_rx_timestamp_capacity(id, 1)),
            Err(Error::NoMemory.into())
        );
        assert_eq!(endpoint.buffer_bytes(), baseline);
        endpoint.set_rx_timestamp_capacity(id, 1).unwrap();
        let charge = endpoint.buffer_bytes() - baseline;
        let timestamps = RxPacketTimestamps {
            software: Some(RxTimestamp {
                value: 7,
                clock: TimestampClock::RealtimeNanoseconds,
            }),
            hardware: None,
        };
        // Direct storage setup isolates allocation accounting; wire acceptance tested separately.
        endpoint
            .slot_mut(id)
            .unwrap()
            .connection
            .rx_timestamps
            .insert(0, 3, timestamps);
        endpoint.config.max_buffer_bytes = baseline + 2 * charge;
        assert_eq!(
            endpoint.set_rx_timestamp_capacity(id, 2),
            Err(Error::NoMemory.into())
        );
        assert_eq!(endpoint.rx_timestamp_status(id).unwrap().retained_ranges, 1);
        assert_eq!(
            endpoint.set_rx_timestamp_capacity(id, 0),
            Err(Error::WouldBlock.into())
        );
        endpoint.config.max_buffer_bytes = baseline + 3 * charge;
        assert_eq!(
            crate::allocation_tests::fail_after(0, || endpoint.set_rx_timestamp_capacity(id, 2)),
            Err(Error::NoMemory.into())
        );
        endpoint.set_rx_timestamp_capacity(id, 2).unwrap();
        assert_eq!(endpoint.buffer_bytes(), baseline + 2 * charge);
        assert_eq!(
            endpoint.slot(id).unwrap().connection.rx_timestamps.at(2),
            timestamps
        );
        // A resize allocates nothing: a full budget takes it.
        let (send, receive) = endpoint.buffer_capacities(id).unwrap();
        endpoint.config.max_buffer_bytes = endpoint.buffer_bytes();
        endpoint
            .set_buffer_capacities(id, send, receive * 2)
            .unwrap();
        assert_eq!(
            endpoint.buffer_bytes(),
            endpoint.slot(id).unwrap().connection.buffer_charge()
        );
        endpoint.set_buffer_capacities(id, send, 1).unwrap();
        assert_eq!(
            endpoint.slot(id).unwrap().connection.rx_timestamps.at(2),
            timestamps
        );
        endpoint
            .slot_mut(id)
            .unwrap()
            .connection
            .rx_timestamps
            .consumed(3);
        let retained = endpoint.buffer_bytes();
        endpoint.set_rx_timestamp_capacity(id, 0).unwrap();
        assert_eq!(endpoint.buffer_bytes(), retained - 2 * charge);
        endpoint.abort(id).unwrap();
        endpoint.release(id).unwrap();
        endpoint.poll_transmit(1, &mut [0; 128], 16).unwrap();
        endpoint.on_timeout(240_000_001, 16).unwrap();
        endpoint
            .poll_transmit(240_000_001, &mut [0; 128], 16)
            .unwrap();
        assert_eq!(endpoint.buffer_bytes(), 0);
    }
    #[test]
    fn listener_rx_timestamp_budget_constructor_failures_restore_pool_and_backlog() {
        let tuple = Tuple {
            local: "192.0.2.2:8080".parse().unwrap(),
            remote: "192.0.2.1:40000".parse().unwrap(),
        };
        let ip = IpMetadata {
            source: tuple.remote.ip(),
            destination: tuple.local.ip(),
        };
        let mut syn = [0; 128];
        let n = wire::encode(
            ip,
            Header {
                source_port: tuple.remote.port(),
                destination_port: tuple.local.port(),
                sequence: 100,
                acknowledgment: 0,
                flags: SYN,
                window: 64,
                urgent_pointer: 0,
            },
            &[],
            b"abc",
            &mut syn,
        )
        .unwrap();
        let stamps = RxPacketTimestamps {
            software: Some(crate::RxTimestamp {
                value: 123,
                clock: crate::TimestampClock::RealtimeNanoseconds,
            }),
            hardware: None,
        };
        let establish = |endpoint: &mut Endpoint, child: ConnectionId| {
            let mut out = [0; 128];
            let tx = endpoint
                .poll_transmit(4, &mut out, 16)
                .unwrap()
                .packet
                .unwrap();
            let reply = wire::parse(tx.ip, &out[..tx.len]).unwrap();
            assert_eq!(reply.header.acknowledgment, 101);
            let header = Header {
                source_port: tuple.remote.port(),
                destination_port: tuple.local.port(),
                sequence: 101,
                acknowledgment: reply.header.sequence.wrapping_add(1),
                flags: ACK,
                window: 64,
                urgent_pointer: 0,
            };
            let n = wire::encode(ip, header, &[], &[], &mut out).unwrap();
            endpoint.input(5, ip, &out[..n]).unwrap();
            assert_eq!(
                endpoint.slot(child).unwrap().connection.rx_timestamps.at(2),
                stamps
            );
            assert_eq!(endpoint.peek(child, &mut out), Ok(3));
            assert_eq!(&out[..3], b"abc");
        };
        let base = Connection::open_bytes(8).unwrap();
        let metadata = RxTimestamps::allocation_bytes(2).unwrap();
        // The SYN's 3 bytes, held as a frame from the child's construction,
        // and the deque slot reserved for their promotion.
        let syn_data = {
            let mut deque = alloc::collections::VecDeque::<ntcp_buffer::RxFrame>::new();
            deque.try_reserve(1).unwrap();
            3 + deque.capacity() * core::mem::size_of::<ntcp_buffer::RxFrame>()
        };
        // The child's charge once established: its open charge, timestamps
        // and the queue holding the SYN data.
        let established = |endpoint: &Endpoint, child| {
            base + metadata
                + endpoint
                    .slot(child)
                    .unwrap()
                    .connection
                    .receive_queue()
                    .storage()
        };
        for preallocate in [0, 1] {
            let cfg = EndpointConfig {
                max_connections: 2,
                max_listeners: 1,
                preallocate_connections: preallocate,
                max_buffer_bytes: base + metadata + syn_data,
                connection: ConnectionConfig {
                    send_capacity: 17,
                    receive_capacity: 17,
                    mss: 8,
                    ..Default::default()
                },
                ..Default::default()
            };
            let make = || {
                let mut endpoint = Endpoint::new(cfg.clone(), [2; 32], 0, |_| true).unwrap();
                let listener = endpoint.listen(tuple.local, 2).unwrap();
                endpoint
                    .set_listener_rx_timestamp_capacity(listener, 2)
                    .unwrap();
                (endpoint, listener)
            };
            let clean = |endpoint: &Endpoint, listener: ListenerId| {
                assert_eq!(endpoint.buffer_bytes(), 0);
                assert_eq!(endpoint.free.len(), 2);
                assert!(endpoint.slots.iter().all(Option::is_none));
                let record = endpoint.listener(listener).unwrap();
                assert!(record.children.is_empty());
                assert!(record.pending.is_empty());
                assert_eq!(endpoint.connection_id(tuple), None);
            };
            let (mut endpoint, listener) = make();
            // A listener's capacity is checked against one open charge with
            // its metadata: a cap holding two ranges refuses three. SYN data
            // is charged as the child holds it.
            endpoint.config.max_buffer_bytes = base + metadata;
            assert_eq!(
                endpoint.set_listener_rx_timestamp_capacity(listener, usize::MAX),
                Err(Error::NoMemory.into())
            );
            assert_eq!(
                endpoint.set_listener_rx_timestamp_capacity(listener, 3),
                Err(Error::NoMemory.into())
            );
            endpoint.config.max_buffer_bytes = base + metadata + syn_data;
            assert_eq!(endpoint.listener_rx_timestamp_capacity(listener), Ok(2));
            assert_eq!(endpoint.listener_buffer_capacities(listener), Ok((17, 17)));
            // Base storage fits, but metadata and SYN data do not.
            endpoint.config.max_buffer_bytes -= 1;
            assert_eq!(
                endpoint.input_with_timestamps(1, ip, 0, Ipv4Options::default(), &syn[..n], stamps),
                Ok(InputDisposition::Dropped)
            );
            clean(&endpoint, listener);
            endpoint.config.max_buffer_bytes += 1;
            // Force failure after the complete child (including SYN metadata) exists.
            let mut occupied = tuple;
            occupied.remote.set_port(40001);
            endpoint.tuples.entries.fill(Entry::Occupied(ScopedTuple::unscoped(occupied), 0));
            assert_eq!(
                endpoint.input_with_timestamps(2, ip, 0, Ipv4Options::default(), &syn[..n], stamps),
                Ok(InputDisposition::Dropped)
            );
            clean(&endpoint, listener);
            endpoint.tuples.entries.fill(Entry::Empty);
            assert_eq!(
                endpoint.input_with_timestamps(3, ip, 0, Ipv4Options::default(), &syn[..n], stamps),
                Ok(InputDisposition::Processed)
            );
            let child = endpoint.connection_id(tuple).unwrap();
            assert_eq!(endpoint.buffer_bytes(), base + metadata + syn_data);
            assert_eq!(endpoint.rx_timestamp_status(child).unwrap().capacity, 2);
            assert_eq!(
                endpoint.slot(child).unwrap().connection.rx_timestamps.at(0),
                stamps
            );
            establish(&mut endpoint, child);

            // Walk every constructor allocation, not just the first metadata reserve.
            let mut failures = 0;
            let mut succeeded = false;
            for fail_at in 0..32 {
                let (mut endpoint, listener) = make();
                let result = crate::allocation_tests::fail_after(fail_at, || {
                    endpoint.input_with_timestamps(
                        1,
                        ip,
                        0,
                        Ipv4Options::default(),
                        &syn[..n],
                        stamps,
                    )
                });
                if result == Ok(InputDisposition::Processed) {
                    let child = endpoint.connection_id(tuple).unwrap();
                    assert_eq!(
                        endpoint.slot(child).unwrap().connection.rx_timestamps.at(2),
                        stamps
                    );
                    establish(&mut endpoint, child);
                    assert_eq!(endpoint.buffer_bytes(), established(&endpoint, child));
                    succeeded = true;
                    break;
                }
                assert_eq!(result, Ok(InputDisposition::Dropped));
                clean(&endpoint, listener);
                assert_eq!(endpoint.next_event(), None);
                assert_eq!(endpoint.next_deadline(), None);
                assert!(!endpoint.has_pending_output());
                failures += 1;
            }
            assert!(succeeded && failures > 1);
        }
    }

    #[test]
    fn listener_rx_timestamp_slot_reuse_defaults_and_zero_policy_preserves_legacy_limits() {
        let mut endpoint = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let address = "192.0.2.2:8080".parse().unwrap();
        let listener = endpoint.listen(address, 1).unwrap();
        endpoint
            .set_listener_rx_timestamp_capacity(listener, 2)
            .unwrap();
        endpoint.close_listener(listener).unwrap();
        endpoint.poll_transmit(0, &mut [0; 128], 16).unwrap();
        let next = endpoint.listen(address, 1).unwrap();
        assert_eq!(next.slot, listener.slot);
        assert_ne!(next.generation, listener.generation);
        assert_eq!(endpoint.listener_rx_timestamp_capacity(next), Ok(0));
        assert_eq!(
            endpoint.listener_rx_timestamp_capacity(listener),
            Err(EndpointError::InvalidHandle)
        );
        // Existing buffer policy can configure future impossible admission when RX is off.
        endpoint.config.max_buffer_bytes = 0;
        endpoint
            .set_listener_buffer_capacities(next, 17, 17)
            .unwrap();
        endpoint
            .set_listener_rx_timestamp_capacity(next, 0)
            .unwrap();
        assert_eq!(
            endpoint.set_listener_rx_timestamp_capacity(next, 1),
            Err(Error::NoMemory.into())
        );
    }
}

#[cfg(test)]
mod endpoint_mtu_update_tests {
    use super::*;

    fn endpoint() -> Endpoint {
        Endpoint::new(
            EndpointConfig {
                max_connections: 8,
                max_listeners: 2,
                connection: ConnectionConfig {
                    pmtud: Some(crate::PmtudConfig::new(1500)),
                    ..ConnectionConfig::default()
                },
                ..EndpointConfig::default()
            },
            [1; 32],
            0,
            |_| true,
        )
        .unwrap()
    }

    #[test]
    fn endpoint_mtu_update_hidden_child_future_template_and_allocation_ceiling() {
        let mut a = endpoint();
        let mut b = endpoint();
        let local = "192.0.2.1:40000".parse().unwrap();
        let remote = "192.0.2.2:8080".parse().unwrap();
        let listener = b.listen(remote, 4).unwrap();
        a.connect(0, local, remote).unwrap();
        let mut bytes = [0; 2048];
        let syn = a.poll_transmit(0, &mut bytes, 16).unwrap().packet.unwrap();
        b.input(1, syn.ip, &bytes[..syn.len]).unwrap();
        let child = b.listener(listener).unwrap().children[0];
        assert!(!b.slot(child).unwrap().accepted_ready);
        let allocated = b.budget.charged();
        let mss = b.config.connection.mss;
        let send_limit = b.config.connection.send_ip_payload_limit;
        crate::allocation_tests::fail_after(0, || {
            b.set_endpoint_first_hop_mtu(2, 68).unwrap();
        });
        assert_eq!(b.path_mtu_info(child).unwrap().unwrap().first_hop_mtu, 68);
        let syn_ack = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
        assert!(syn_ack.len + 20 <= 68);
        assert_eq!(
            wire::parse(syn_ack.ip, &bytes[..syn_ack.len])
                .unwrap()
                .header
                .flags
                & (SYN | ACK),
            SYN | ACK
        );
        assert!(b.listener(listener).unwrap().pending.is_empty());
        // Complete the real handshake, then expose the previously hidden child.
        a.input(2, syn_ack.ip, &bytes[..syn_ack.len]).unwrap();
        let ack = a.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
        b.input(2, ack.ip, &bytes[..ack.len]).unwrap();
        assert_eq!(b.accept(listener).unwrap(), child);
        let future = b
            .connect(2, "192.0.2.2:40001".parse().unwrap(), local)
            .unwrap();
        assert_eq!(b.path_mtu_info(future).unwrap().unwrap().first_hop_mtu, 68);
        let allocated_after_open = b.budget.charged();
        assert!(allocated_after_open >= allocated);
        crate::allocation_tests::fail_after(0, || {
            b.set_endpoint_first_hop_mtu(3, 9000).unwrap();
        });
        assert_eq!(b.budget.charged(), allocated_after_open);
        assert_eq!(b.config.connection.mss, mss);
        assert_eq!(b.config.connection.send_ip_payload_limit, send_limit);
        assert_eq!(b.path_mtu_info(child).unwrap().unwrap().current_mtu, 68);
        assert_eq!(b.config.connection.pmtud.unwrap().first_hop_mtu, 9000);
    }

    #[test]
    fn endpoint_mtu_update_validation_is_atomic_for_mixed_families_and_listeners() {
        let mut e = endpoint();
        let v4 = e
            .connect(
                0,
                "192.0.2.1:1".parse().unwrap(),
                "192.0.2.2:2".parse().unwrap(),
            )
            .unwrap();
        let v6 = e
            .connect(
                0,
                "[2001:db8::1]:1".parse().unwrap(),
                "[2001:db8::2]:2".parse().unwrap(),
            )
            .unwrap();
        let before = e.path_mtu_info(v4).unwrap();
        assert_eq!(
            e.set_endpoint_first_hop_mtu(10, 1279),
            Err(Error::InvalidArgument.into())
        );
        assert_eq!(e.now, 0);
        assert_eq!(e.path_mtu_info(v4).unwrap(), before);
        assert_eq!(e.config.connection.pmtud.unwrap().first_hop_mtu, 1500);
        e.set_endpoint_first_hop_mtu(1, 1280).unwrap();
        assert_eq!(e.path_mtu_info(v6).unwrap().unwrap().first_hop_mtu, 1280);
        assert_eq!(
            e.set_endpoint_first_hop_mtu(0, 1400),
            Err(Error::TimeWentBackwards.into())
        );
        assert_eq!(e.path_mtu_info(v4).unwrap().unwrap().first_hop_mtu, 1280);
        assert_eq!(
            e.set_first_hop_mtu(10, v6, 68),
            Err(Error::InvalidArgument.into())
        );
        assert_eq!(e.now, 1);

        let mut listener_only = endpoint();
        listener_only
            .listen("[::]:8080".parse().unwrap(), 1)
            .unwrap();
        assert_eq!(
            listener_only.set_endpoint_first_hop_mtu(10, 68),
            Err(Error::InvalidArgument.into())
        );
        assert_eq!(listener_only.now, 0);
        assert_eq!(
            listener_only.set_endpoint_first_hop_mtu(10, 67),
            Err(Error::InvalidArgument.into())
        );

        let mut disabled = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        assert_eq!(
            disabled.set_endpoint_first_hop_mtu(10, 1500),
            Err(Error::InvalidArgument.into())
        );
        assert_eq!(disabled.now, 0);
    }

    #[test]
    fn default_route_ceiling_bounds_stateless_reply_and_optional_timestamp() {
        for route in [None, Some(68), Some(80)] {
            let mut policy = crate::PmtudConfig::new(1500);
            policy.route_mtu = route;
            let mut e = Endpoint::new(
                EndpointConfig {
                    connection: ConnectionConfig {
                        pmtud: Some(policy),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                [1; 32],
                0,
                |_| true,
            )
            .unwrap();
            e.control.push_back((
                IpMetadata {
                    source: "192.0.2.1".parse().unwrap(),
                    destination: "192.0.2.2".parse().unwrap(),
                },
                Header {
                    source_port: 1,
                    destination_port: 2,
                    sequence: 0,
                    acknowledgment: 0,
                    flags: RST,
                    window: 0,
                    urgent_pointer: 0,
                },
                OutgoingIpv4Options {
                    record_route_slots: Some(9),
                    ..Default::default()
                },
                Some(100),
                None,
                None,
            ));
            let mut bytes = [0; 256];
            let output = e.poll_transmit(1, &mut bytes, 16).unwrap().packet;
            if route == Some(68) {
                assert!(output.is_none());
            } else {
                let output = output.unwrap();
                assert_eq!(output.len, if route.is_some() { 20 } else { 32 });
                assert!(60 + output.len <= route.unwrap_or(1500) as usize);
                assert_eq!(
                    wire::parse(output.ip, &bytes[..output.len])
                        .unwrap()
                        .header
                        .flags,
                    RST
                );
            }
            assert!(e.control.is_empty());
        }
    }

    #[test]
    fn endpoint_mtu_update_stateless_budget_uses_new_template() {
        let mut e = endpoint();
        let ip = IpMetadata {
            source: "192.0.2.1".parse().unwrap(),
            destination: "192.0.2.2".parse().unwrap(),
        };
        // A queued reply needs 60 IP bytes with these options: the new floor
        // leaves no room for its TCP header, so it must be discarded.
        let options = OutgoingIpv4Options {
            record_route_slots: Some(9),
            ..OutgoingIpv4Options::default()
        };
        e.control.push_back((
            ip,
            Header {
                source_port: 1,
                destination_port: 2,
                sequence: 0,
                acknowledgment: 0,
                flags: RST,
                window: 0,
                urgent_pointer: 0,
            },
            options,
            None,
            None,
            None,
        ));
        e.set_endpoint_first_hop_mtu(1, 68).unwrap();
        assert!(
            e.poll_transmit(1, &mut [0; 256], 16)
                .unwrap()
                .packet
                .is_none()
        );
        assert!(e.control.is_empty());
        assert_eq!(e.oversized_control_replies(), 1);
        assert_eq!(e.drop_counts()[DropReason::PktTooBig], 1);
        assert_eq!(e.drop_counts().total(), 1);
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
#[path = "receive_window_model_tests.rs"]
mod receive_window_model_tests;

#[cfg(test)]
#[path = "receive_memory_tests.rs"]
mod receive_memory_tests;

#[cfg(all(test, feature = "packet-test-controls"))]
mod timestamp_default_control_tests {
    use super::*;

    #[test]
    fn changing_future_default_never_weakens_timestamp_clock_guard() {
        for originally_enabled in [false, true] {
            for future_enabled in [false, true] {
                let mut config = EndpointConfig::default();
                config.connection.timestamps = originally_enabled;
                let mut endpoint = Endpoint::new(config, [1; 32], 0, |_| true).unwrap();
                endpoint.packet_test_timestamp_default(future_enabled);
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

// A write whose storage growth the buffer budget refuses waits for memory as
// Linux's tcp_sendmsg does in sk_stream_wait_memory: it takes what fits, then
// would block, and the connection is woken once memory comes back. Whether
// it is writable does not ask for memory, as tcp_poll does not.
#[cfg(test)]
mod memory_wait_tests {
    use super::*;
    use crate::MemoryCounters;
    use alloc::vec::Vec;

    // Eight-byte segments, so that a write of a few hundred bytes needs
    // more ledger entries than the first write allocated.
    fn config() -> EndpointConfig {
        EndpointConfig {
            max_connections: 4,
            connection: ConnectionConfig {
                mss: 8,
                send_capacity: 1024,
                receive_capacity: 1024,
                nagle: false,
                delayed_ack_us: 0,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        }
    }

    // Moves `from`'s packets to `to`; whether there were any.
    fn flush(from: &mut Endpoint, to: &mut Endpoint, now: u64) -> bool {
        let mut moved = false;
        loop {
            let mut bytes = [0; 2048];
            let output = from.poll_transmit(now, &mut bytes, 16).unwrap();
            if let Some(packet) = output.packet {
                to.input(now, packet.ip, &bytes[..packet.len]).unwrap();
                moved = true;
            }
            if !output.more_work {
                return moved;
            }
        }
    }

    fn exchange(a: &mut Endpoint, b: &mut Endpoint, now: u64) {
        for _ in 0..64 {
            if !(flush(a, b, now) | flush(b, a, now)) {
                return;
            }
        }
        panic!("the endpoints did not settle");
    }

    const REMOTE: &str = "192.0.2.2:8080";

    // A client and a server Endpoint, the server listening.
    fn endpoints() -> (Endpoint, Endpoint, ListenerId) {
        let a = Endpoint::new(config(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(config(), [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(REMOTE.parse().unwrap(), 4).unwrap();
        (a, b, listener)
    }

    fn connect(
        a: &mut Endpoint,
        b: &mut Endpoint,
        listener: ListenerId,
        port: u16,
    ) -> (ConnectionId, ConnectionId) {
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
        let client = a.connect(0, local, REMOTE.parse().unwrap()).unwrap();
        exchange(a, b, 0);
        (client, b.accept(listener).unwrap())
    }

    // The bytes beyond those queued that `id`'s allocated send ring and
    // ledger entries hold: what a write the budget refuses to grow takes.
    fn held(a: &Endpoint, id: ConnectionId) -> usize {
        a.slot(id)
            .unwrap()
            .connection
            .allocated_send_room_in(&a.tx_pool)
    }

    // Makes `a`'s end of `peer`'s connection hold `bytes` that `peer`, on
    // `b`, sent and `a`'s application has not read. A connection's receive
    // memory counts toward its share, as sk_rmem_alloc does in Linux's
    // __sk_mem_raise_allocated: since a receive size allocates nothing
    // (n0bw stage 1), this, not a large receive size, keeps a connection
    // above its fair share.
    fn hold_unread(a: &mut Endpoint, b: &mut Endpoint, peer: ConnectionId, bytes: usize) {
        let mut left = bytes;
        while left != 0 {
            left -= b.write(peer, &alloc::vec![9; left.min(1024)]).unwrap_or(0);
            exchange(a, b, 0);
        }
    }

    // More bytes than the ledgers the first write allocated hold entries
    // for.
    fn long_data() -> Vec<u8> {
        (0..512).map(|i| i as u8).collect()
    }

    // Whether the events since the last call made `id` writable.
    fn writable(endpoint: &mut Endpoint, id: ConnectionId) -> bool {
        let mut writable = false;
        while let Some(event) = endpoint.next_event() {
            if let Event::Connection(of, events) = event
                && of == id
            {
                writable |= events.writable;
            }
        }
        writable
    }

    #[test]
    fn a_refused_write_takes_what_fits_and_completes_after_the_peer_acks() {
        let (mut a, mut b, listener) = endpoints();
        let (client, server) = connect(&mut a, &mut b, listener, 40000);
        // The first write allocates the send ring and the ledgers.
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        writable(&mut a, client);
        // The budget has no room for the ledgers to grow.
        a.config.max_buffer_bytes = a.buffer_bytes();
        let data = long_data();
        let room = held(&a, client);
        assert!(room > 0 && room < data.len());
        assert_eq!(a.write(client, &data), Ok(room));
        assert_eq!(a.memory_throttled_writes(), 1);
        assert_eq!(
            a.write(client, &data[room..]),
            Err(Error::WouldBlock.into())
        );
        assert_eq!(a.memory_throttled_writes(), 2);
        assert_eq!(a.send_admission_room(client, None), Ok(0));
        assert!(!writable(&mut a, client));
        // The peer's ACK frees ring and ledger room the connection holds.
        let mut now = 1;
        let mut sent = room;
        exchange(&mut a, &mut b, now);
        while sent < data.len() {
            assert!(writable(&mut a, client), "{sent}");
            sent += a.write(client, &data[sent..]).unwrap();
            now += 1;
            exchange(&mut a, &mut b, now);
        }
        let mut out = [0; 1024];
        assert_eq!(b.read(server, &mut out), Ok(9 + data.len()));
        assert_eq!(out[..9], [1; 9]);
        assert_eq!(out[9..9 + data.len()], data[..]);
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    // A connection whose queue and flight drained frees ledgers grown past
    // a page, as Linux frees an emptied retransmission queue's skbs at ACK
    // and sk_mem_reclaim returns what exceeds its reserve; the return wakes
    // a writer waiting for memory. Ledgers within a page stay: the next
    // small write and its exchange reallocate nothing.
    #[test]
    fn drained_ledgers_above_a_page_are_freed_and_wake_a_waiter() {
        let (mut a, mut b, listener) = endpoints();
        let (bulk, server) = connect(&mut a, &mut b, listener, 40000);
        let (waiter, _) = connect(&mut a, &mut b, listener, 40001);
        let ledgers = |a: &Endpoint| a.slot(bulk).unwrap().connection.ledger_bytes();
        let data = long_data();
        assert_eq!(a.write(bulk, &data), Ok(data.len()));
        let held_ledgers = ledgers(&a);
        let held_tx = a.tx_pool_bytes();
        assert!(held_ledgers > crate::connection::LEDGER_RESERVE);
        assert!(held_tx > 0);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert!(!writable(&mut a, waiter));
        let charged = a.buffer_bytes();
        let mut read = 0;
        for now in 1..64 {
            exchange(&mut a, &mut b, now);
            read += b.read(server, &mut [0; 1024]).unwrap_or(0);
            if a.slot(bulk).unwrap().connection.send_progress().queued_end
                == a.acknowledged(bulk).unwrap()
            {
                break;
            }
        }
        assert_eq!(read, data.len());
        assert_eq!(ledgers(&a), 0);
        // Draining freed both the oversized ledgers and the TxPool chunks
        // (and the idle tail chunk because a waiter was pending).
        assert_eq!(a.tx_pool_bytes(), 0);
        assert_eq!(a.buffer_bytes(), charged - held_ledgers - held_tx);
        assert!(writable(&mut a, waiter));
        assert_eq!(a.write(waiter, &[1; 9]), Ok(9));
        // A small write allocates ledgers within the reserve, which stay
        // once it is acknowledged.
        a.config.max_buffer_bytes = usize::MAX;
        assert_eq!(a.write(bulk, &[2; 9]), Ok(9));
        let small = ledgers(&a);
        assert!(small > 0 && small <= crate::connection::LEDGER_RESERVE);
        exchange(&mut a, &mut b, 100);
        assert_eq!(b.read(server, &mut [0; 16]), Ok(9));
        let progress = a.slot(bulk).unwrap().connection.send_progress();
        assert_eq!(progress.queued_end, progress.acknowledged);
        assert_eq!(ledgers(&a), small);
    }

    // A connection whose queue drains frees its TxPool chunks and oversized
    // ledgers, waking a writer waiting for memory. Under an unbounded budget
    // with no waiters, a small exchange reuses the warm shared tail chunk.
    #[test]
    fn drained_send_ring_above_a_page_is_freed_and_wakes_a_waiter() {
        let (mut a, mut b, listener) = endpoints();
        let (bulk, server) = connect(&mut a, &mut b, listener, 40000);
        let (waiter, _) = connect(&mut a, &mut b, listener, 40001);
        let entries = |a: &Endpoint| a.slot(bulk).unwrap().connection.send_ring_bytes();
        let ledgers = |a: &Endpoint| a.slot(bulk).unwrap().connection.ledger_bytes();
        a.set_send_buffer(bulk, 40_000).unwrap();
        let data: Vec<u8> = (0..36_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(a.write(bulk, &data), Ok(data.len()));
        assert!(a.tx_pool_bytes() >= 3 * a.tx_pool.chunk_size());
        let held = a.tx_pool_bytes() + ledgers(&a);
        assert!(ledgers(&a) > crate::connection::LEDGER_RESERVE);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert!(!writable(&mut a, waiter));
        let charged = a.buffer_bytes();
        let mut read = Vec::new();
        for now in 1..512 {
            exchange(&mut a, &mut b, now);
            let mut out = [0; 2048];
            let len = b.read(server, &mut out).unwrap_or(0);
            read.extend_from_slice(&out[..len]);
            if a.slot(bulk).unwrap().connection.send_progress().queued_end
                == a.acknowledged(bulk).unwrap()
            {
                break;
            }
        }
        assert_eq!(read, data);
        // Chunks and oversized ledgers are freed and return to the budget.
        assert_eq!((a.tx_pool_bytes(), ledgers(&a)), (0, 0));
        assert_eq!(a.buffer_bytes(), charged - held);
        assert_eq!(a.buffer_capacities(bulk).unwrap().0, 40_000);
        assert!(writable(&mut a, waiter));
        assert_eq!(a.write(waiter, &[1; 9]), Ok(9));
        // A small write shares the warm tail chunk without growing entries
        // past the reserve, and keeps the tail warm when unpressured.
        a.config.max_buffer_bytes = usize::MAX;
        let pool_before = a.tx_pool_bytes();
        assert_eq!(a.write(bulk, &[2; 600]), Ok(600));
        assert_eq!(a.tx_pool_bytes(), pool_before);
        assert!(entries(&a) <= crate::connection::SEND_RING_RESERVE);
        for now in 600..610 {
            exchange(&mut a, &mut b, now);
            let _ = b.read(server, &mut [0; 1024]);
        }
        let progress = a.slot(bulk).unwrap().connection.send_progress();
        assert_eq!(progress.queued_end, progress.acknowledged);
        assert!(entries(&a) <= crate::connection::SEND_RING_RESERVE);
    }
    // A writer refused a second chunk, whose first chunk the peer then
    // acknowledges, is woken by the returned chunk memory and becomes
    // writable again.
    #[test]
    fn a_refused_writer_whose_ring_an_ack_frees_is_woken() {
        let (mut a, mut b, listener) = endpoints();
        let (client, server) = connect(&mut a, &mut b, listener, 40000);
        let chunk_size = a.tx_pool.chunk_size();
        a.set_send_buffer(client, 3 * chunk_size).unwrap();
        let data: Vec<u8> = (0..2 * chunk_size).map(|i| (i % 251) as u8).collect();
        // Fill most of the first chunk.
        assert_eq!(a.write(client, &data[..chunk_size - 1000]), Ok(chunk_size - 1000));
        assert_eq!(a.tx_pool.live(), 1);
        writable(&mut a, client);
        // The budget has no room for a second chunk.
        a.config.max_buffer_bytes = a.buffer_bytes();
        let mut sent = (chunk_size - 1000) + a.write(client, &data[chunk_size - 1000..]).unwrap();
        assert!(sent < data.len());
        assert_eq!(a.memory_throttled_writes(), 1);
        assert_eq!(a.send_admission_room(client, None), Ok(0));
        let mut read = Vec::new();
        for now in 1..512 {
            exchange(&mut a, &mut b, now);
            let mut out = [0; 2048];
            let len = b.read(server, &mut out).unwrap_or(0);
            read.extend_from_slice(&out[..len]);
            if read.len() == sent {
                break;
            }
        }
        exchange(&mut a, &mut b, 600);
        assert_eq!(read, data[..sent]);
        // The chunk went back to the budget, and with it the writer's wait.
        assert_eq!(a.tx_pool_bytes(), 0);
        assert!(a.memory_waiters.is_empty());
        assert!(writable(&mut a, client));
        sent += a.write(client, &data[sent..]).unwrap();
        assert!(sent > read.len());
    }

    #[test]
    fn another_connections_release_wakes_a_waiting_writer() {
        let (mut a, mut b, listener) = endpoints();
        let (waiter, server) = connect(&mut a, &mut b, listener, 40000);
        let (other, _) = connect(&mut a, &mut b, listener, 40001);
        assert_eq!(a.write(other, &[2; 9]), Ok(9));
        exchange(&mut a, &mut b, 1);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes();
        // No send ring yet, and no room to allocate one.
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert_eq!(a.memory_throttled_writes(), 1);
        assert_eq!(a.send_admission_room(waiter, None), Ok(0));
        assert!(!writable(&mut a, waiter));
        // The other connection's end returns its storage to the budget.
        a.abort(other).unwrap();
        a.release(other).unwrap();
        exchange(&mut a, &mut b, 2);
        // Reclaimed once its reset is out.
        let reclaimed = 2;
        assert!(!a.connection_exists(other));
        assert!(writable(&mut a, waiter));
        assert_eq!(a.write(waiter, &[1; 9]), Ok(9));
        exchange(&mut a, &mut b, reclaimed);
        assert_eq!(b.read(server, &mut [0; 16]), Ok(9));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    // As Linux's tcp_mem: pressure begins once the charge exceeds the
    // pressure threshold (__sk_mem_raise_allocated) and ends only once it
    // is at most the low one (__sk_mem_reduce_allocated), whatever it does
    // between them.
    #[test]
    fn pressure_begins_above_its_threshold_and_ends_at_low() {
        let (mut a, _, _) = endpoints();
        let base = a.buffer_bytes();
        a.config.max_buffer_bytes = base + 3000;
        a.config.buffer_pressure_bytes = Some(base + 2000);
        a.config.buffer_low_bytes = Some(base + 1000);
        a.now = 10;
        a.charge(2000);
        assert!(!a.memory_pressure(), "at the threshold");
        a.charge(1);
        assert!(a.memory_pressure());
        a.now = 25;
        a.uncharge(900);
        assert!(a.memory_pressure(), "above low");
        a.charge(800);
        a.uncharge(800);
        assert!(a.memory_pressure(), "above low");
        a.now = 50;
        a.uncharge(101);
        assert_eq!(a.buffer_bytes(), base + 1000);
        assert!(!a.memory_pressure(), "at low");
        a.charge(1000);
        assert!(!a.memory_pressure(), "at the threshold");
        a.now = 100;
        a.charge(1);
        assert!(a.memory_pressure());
        a.uncharge(2001);
        assert_eq!(a.buffer_bytes(), base);
    }

    // The storage connections allocate is what enters and leaves pressure.
    #[test]
    fn connection_storage_enters_and_leaves_pressure() {
        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40000);
        let (other, _) = connect(&mut a, &mut b, listener, 40001);
        let open = a.buffer_bytes();
        // The first write allocates the shared TxPool tail chunk, send entries,
        // and ledgers. A second connection's small write shares that tail chunk
        // and adds only its own entries + ledgers.
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        let written = a.buffer_bytes();
        let client_meta_growth = written - open - a.tx_pool_bytes();
        assert!(client_meta_growth > 0);
        a.config.max_buffer_bytes = written * 4;
        a.config.buffer_pressure_bytes = Some(written + client_meta_growth - 1);
        a.config.buffer_low_bytes = Some(open / 2);
        assert!(!a.memory_pressure());
        let tx_before = a.tx_pool_bytes();
        assert_eq!(a.write(other, &[1; 9]), Ok(9));
        assert_eq!(a.tx_pool_bytes(), tx_before, "second write shares tail chunk");
        assert!(a.memory_pressure());
        // Reclaiming one connection does not reach low.
        a.abort(other).unwrap();
        a.release(other).unwrap();
        exchange(&mut a, &mut b, 1);
        a.on_timeout(1 + a.config.connection.time_wait_us, 64)
            .unwrap();
        assert!(!a.connection_exists(other));
        assert!(a.buffer_bytes() < written);
        assert!(a.memory_pressure());
        a.config.buffer_low_bytes = Some(a.buffer_bytes());
        a.charge(1);
        assert!(a.memory_pressure(), "only a return leaves");
        a.uncharge(1);
        assert!(!a.memory_pressure());
    }

    #[test]
    fn buffer_memory_resolves_tcp_mem_thresholds() {
        let config = EndpointConfig {
            max_buffer_bytes: 3 << 20,
            ..config()
        };
        let memory = config.buffer_memory();
        assert_eq!(
            (memory.low, memory.pressure, memory.high),
            (3 << 19, 2 << 20, 3 << 20)
        );
        assert_eq!(alloc::format!("{memory}"), "1572864 2097152 3145728");
        assert!(config.validate().is_ok());
        let usize_max = EndpointConfig {
            max_buffer_bytes: usize::MAX,
            ..config.clone()
        };
        assert_eq!(usize_max.buffer_memory().pressure, usize::MAX / 3 * 2);
        for (pressure, low, valid) in [
            (Some(2 << 20), Some(1 << 20), true),
            (Some(3 << 20), None, true),
            (Some(1 << 20), Some(1 << 20), false),
            (None, Some(2 << 20), false),
            (Some((3 << 20) + 1), None, false),
        ] {
            let config = EndpointConfig {
                buffer_pressure_bytes: pressure,
                buffer_low_bytes: low,
                ..config.clone()
            };
            assert_eq!(config.validate().is_ok(), valid, "{pressure:?} {low:?}");
            assert_eq!(Endpoint::new(config, [1; 32], 0, |_| true).is_ok(), valid);
        }
    }

    // A send direction memory pressure applies to: its limit may grow to
    // 4096 bytes (`send_capacity_max` above `send_capacity`), down to a
    // 16-byte floor.
    fn tuned() -> EndpointConfig {
        let mut config = config();
        config.connection.send_capacity_max = 4096;
        config.connection.send_capacity_min = 16;
        config
    }

    // Sends `from`'s packets nowhere: its data stays unacknowledged.
    fn drain(from: &mut Endpoint, now: u64) {
        loop {
            let output = from.poll_transmit(now, &mut [0; 2048], 16).unwrap();
            if !output.more_work {
                return;
            }
        }
    }

    // The bytes a write took, WouldBlock as none.
    fn taken(result: Result<usize, EndpointError>) -> usize {
        match result {
            Err(EndpointError::Connection(Error::WouldBlock)) => 0,
            result => result.unwrap(),
        }
    }

    // Puts `a` into pressure now: the next charge passes `pressure`.
    fn enter_pressure(a: &mut Endpoint, pressure: usize, low: usize) {
        a.config.buffer_pressure_bytes = Some(pressure);
        a.config.buffer_low_bytes = Some(low);
        a.charge(1);
        a.uncharge(1);
        assert!(a.memory_pressure());
    }

    // As Linux's __sk_mem_raise_allocated under pressure: a tuned
    // connection holding its floor and its fair share of the cap grows
    // nothing, and the refusal moderates its send limit to what it has
    // queued (sk_stream_moderate_sndbuf); a connection below its fair share
    // grows, as does one below its floor.
    #[test]
    fn pressure_refuses_growth_past_the_fair_share_and_moderates_the_limit() {
        let mut a = Endpoint::new(tuned(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(tuned(), [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(REMOTE.parse().unwrap(), 4).unwrap();
        // The data `big` holds unread keeps it above its fair share.
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40000);
        let big = a
            .connect_with_buffer_capacities(0, local, REMOTE.parse().unwrap(), 1024, 65536)
            .unwrap();
        exchange(&mut a, &mut b, 0);
        let peer = b.accept(listener).unwrap();
        hold_unread(&mut a, &mut b, peer, 24_576);
        let (small, _) = connect(&mut a, &mut b, listener, 40001);
        assert_eq!(a.write(big, &[1; 200]), Ok(200));
        assert_eq!(a.write(small, &[2; 20]), Ok(20));
        // Establishment's expansion to ten segments (tcp_init_buffer_space)
        // stays below the initial limit.
        let small_limit = a.buffer_capacities(small).unwrap().0;
        assert_eq!(small_limit, 1024);
        let charged = a.buffer_bytes();
        let big_conn = &a.slot(big).unwrap().connection;
        let big_charge = big_conn.buffer_charge() + big_conn.send_chunk_bytes();
        // Two connections: the fair share is half the cap, which `big`
        // holds and `small` does not.
        a.config.max_buffer_bytes = 2 * big_charge;
        assert!(charged < a.config.max_buffer_bytes);
        enter_pressure(&mut a, charged - 1, charged / 2);
        let room = a.buffer_room();
        let connection = &a.slot(big).unwrap().connection;
        assert_eq!(a.send_growth_room(connection, big_charge), 0);
        writable(&mut a, big);
        // The write takes what the allocated ledgers hold, if anything.
        let taken = taken(a.write(big, &[1; 300]));
        assert!(taken < 300);
        assert_eq!(a.memory_throttled_writes(), 1);
        assert_eq!(a.buffer_capacities(big).unwrap().0, 200 + taken);
        assert_eq!(a.send_admission_room(big, None), Ok(0));
        assert!(!writable(&mut a, big));
        // Below its fair share, `small` grows its ledgers.
        assert!(held(&a, small) < 400);
        assert_eq!(a.write(small, &[2; 400]), Ok(400));
        assert_eq!(a.memory_throttled_writes(), 1);
        assert!(a.buffer_room() < room);
        assert_eq!(a.buffer_capacities(small).unwrap().0, small_limit);
        // Once the peer acknowledges everything, `big` holds less than its
        // floor: it may grow again, within its moderated limit.
        exchange(&mut a, &mut b, 1);
        let connection = &a.slot(big).unwrap().connection;
        let progress = connection.send_progress();
        assert_eq!(progress.queued_end, progress.acknowledged);
        assert_eq!(
            a.send_growth_room(connection, connection.buffer_charge()),
            a.buffer_room()
        );
        assert!(writable(&mut a, big));
        assert_eq!(a.write(big, &[1; 300]), Ok(300.min(200 + taken)));
        assert!(a.memory_pressure());
    }

    // A release that leaves the endpoint in pressure does not wake a writer
    // pressure refused, whatever room the cap has; the release that ends
    // pressure does (__sk_mem_reduce_allocated, sk_stream_write_space).
    #[test]
    fn the_end_of_pressure_wakes_a_writer_pressure_refused() {
        // An aborted connection's slot answers for its reset this long.
        let mut config = tuned();
        config.connection.time_wait_us = 10;
        config.connection.send_capacity_min = 1;
        let mut a = Endpoint::new(config.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(config, [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(REMOTE.parse().unwrap(), 4).unwrap();
        // The data the writer holds unread keeps it above its fair share.
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40000);
        let writer = a
            .connect_with_buffer_capacities(0, local, REMOTE.parse().unwrap(), 1024, 65536)
            .unwrap();
        exchange(&mut a, &mut b, 0);
        let peer = b.accept(listener).unwrap();
        hold_unread(&mut a, &mut b, peer, 24_576);
        let (first, _) = connect(&mut a, &mut b, listener, 40001);
        let (second, _) = connect(&mut a, &mut b, listener, 40002);
        let (_idle, _) = connect(&mut a, &mut b, listener, 40003);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        assert_eq!(a.write(first, &[2; 200]), Ok(200));
        assert_eq!(a.write(second, &[3; 200]), Ok(200));
        drain(&mut a, 1);
        let charged = a.buffer_bytes();
        let writer_conn = &a.slot(writer).unwrap().connection;
        let writer_charge = writer_conn.buffer_charge() + writer_conn.send_chunk_bytes();
        // `first` and `second` share the tail chunk with `writer`, so
        // reclaiming them frees their own connection charges while `writer`
        // keeps the shared chunk alive.
        let first_charge = a.slot(first).unwrap().connection.buffer_charge();
        let second_charge = a.slot(second).unwrap().connection.buffer_charge();
        // Two connections left still hold the writer to half the cap.
        a.config.max_buffer_bytes = 2 * writer_charge;
        assert!(charged < a.config.max_buffer_bytes);
        enter_pressure(&mut a, charged - 1, charged - first_charge - second_charge);
        writable(&mut a, writer);
        // The write takes what the allocated ledgers hold, and the limit
        // falls to what is then queued (sk_stream_moderate_sndbuf).
        let usage = a.transport_info(writer).unwrap().send_used;
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &long_data()), Ok(room));
        assert_eq!(a.memory_throttled_writes(), 1);
        let limit = a.buffer_capacities(writer).unwrap().0;
        assert_eq!(limit, usage + room);
        assert!(!writable(&mut a, writer));
        let reclaim = |a: &mut Endpoint, id: ConnectionId, now: u64| {
            a.abort(id).unwrap();
            a.release(id).unwrap();
            drain(a, now);
            a.on_timeout(now + 10, 64).unwrap();
            assert!(!a.connection_exists(id));
        };
        let waiting = |a: &Endpoint| a.slot(writer).unwrap().connection.send_memory_throttled();
        assert!(waiting(&a));
        reclaim(&mut a, first, 2);
        assert!(a.memory_pressure());
        assert!(a.buffer_room() >= first_charge);
        assert!(waiting(&a));
        assert!(!writable(&mut a, writer));
        reclaim(&mut a, second, 20);
        assert!(!a.memory_pressure());
        assert!(!waiting(&a));
        // Its moderated limit is full until the peer acknowledges what
        // `drain` dropped, once the retransmission timer sends it again.
        assert!(!writable(&mut a, writer));
        a.on_timeout(5_000_000, 64).unwrap();
        exchange(&mut a, &mut b, 5_000_000);
        assert!(writable(&mut a, writer));
        assert_eq!(a.write(writer, &[1; 64]), Ok(64.min(limit)));
        assert_eq!(a.memory_throttled_writes(), 1);
    }

    // A fixed send direction (send_capacity_max at send_capacity) is held
    // to the hard cap alone: pressure leaves its trace as it was. A tuned
    // one, which pressure holds back, shows that the comparison sees it.
    #[test]
    fn pressure_leaves_a_fixed_configuration_as_it_was() {
        // The write results, every packet `a` sent and its throttled
        // writes, for a client among four connections that takes more than
        // its fair share: under pressure from the start, or only once a
        // growth passes the cap.
        #[allow(clippy::type_complexity)]
        fn transfer(
            fixed: bool,
            early: bool,
        ) -> (Vec<Result<usize, EndpointError>>, Vec<Vec<u8>>, u64) {
            let mut config = tuned();
            config.connection.send_capacity_min = 1;
            if fixed {
                config.connection.send_capacity_max = config.connection.send_capacity;
            }
            let mut a = Endpoint::new(config.clone(), [1; 32], 0, |_| true).unwrap();
            let mut b = Endpoint::new(config, [2; 32], 0, |_| true).unwrap();
            let listener = b.listen(REMOTE.parse().unwrap(), 4).unwrap();
            // The data the client holds unread keeps it above its fair
            // share.
            let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40000);
            let client = a
                .connect_with_buffer_capacities(0, local, REMOTE.parse().unwrap(), 1024, 65536)
                .unwrap();
            exchange(&mut a, &mut b, 0);
            let server = b.accept(listener).unwrap();
            hold_unread(&mut a, &mut b, server, 4096);
            for port in 40001..40004 {
                connect(&mut a, &mut b, listener, port);
            }
            // Room to grow the ledgers for a quarter of the limit, not for
            // all of it.
            assert_eq!(a.write(client, &[1; 9]), Ok(9));
            a.config.max_buffer_bytes = a.buffer_bytes() + 16384;
            if early {
                enter_pressure(&mut a, 1, 0);
            } else {
                a.config.buffer_pressure_bytes = Some(a.config.max_buffer_bytes);
            }
            let mut results = Vec::new();
            let mut packets = Vec::new();
            let data: Vec<u8> = (0..1015).map(|i| i as u8).collect();
            let mut sent = 0;
            let mut read = 0;
            for now in 2..200 {
                if sent < data.len() {
                    let result = a.write(client, &data[sent..]);
                    if let Ok(count) = result {
                        sent += count;
                    }
                    results.push(result);
                }
                loop {
                    let mut moved = false;
                    loop {
                        let mut bytes = [0; 2048];
                        let output = a.poll_transmit(now, &mut bytes, 16).unwrap();
                        if let Some(packet) = output.packet {
                            packets.push(bytes[..packet.len].to_vec());
                            b.input(now, packet.ip, &bytes[..packet.len]).unwrap();
                            moved = true;
                        }
                        if !output.more_work {
                            break;
                        }
                    }
                    if !(flush(&mut b, &mut a, now) | moved) {
                        break;
                    }
                }
                read += b.read(server, &mut [0; 512]).unwrap_or(0);
                if read == data.len() + 9 {
                    break;
                }
            }
            (results, packets, a.memory_throttled_writes())
        }
        let late = transfer(true, false);
        assert!(late.2 > 0);
        assert_eq!(late.1.iter().map(|p| p.len() - 20).sum::<usize>(), 1024);
        assert_eq!(transfer(true, true), late);
        assert_ne!(transfer(false, true), transfer(false, false));
    }

    // Pressure time counts in the endpoint's clock, the current pressure
    // included up to it (TCPMemoryPressures, TCPMemoryPressuresChrono).
    #[test]
    fn memory_counters_count_pressures_and_their_time() {
        let (mut a, _, _) = endpoints();
        let base = a.buffer_bytes();
        a.config.max_buffer_bytes = base + 3000;
        a.config.buffer_pressure_bytes = Some(base + 2000);
        a.config.buffer_low_bytes = Some(base + 1000);
        assert_eq!(
            a.memory_counters(),
            MemoryCounters {
                buffer_bytes: base,
                ..MemoryCounters::default()
            }
        );
        a.now = 10;
        a.charge(2001);
        a.now = 50;
        a.uncharge(1001);
        a.now = 100;
        a.charge(1001);
        a.now = 130;
        let counters = a.memory_counters();
        assert!(counters.memory_pressure);
        assert_eq!(counters.memory_pressures, 2);
        assert_eq!(counters.memory_pressure_us, 40 + 30);
        assert_eq!(counters.buffer_bytes, base + 2001);
    }

    // An active open, a SYN and a send growth the budget refuses each
    // count, the SYN in listen_drops too.
    #[test]
    fn memory_counters_count_refused_opens_and_growths() {
        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40000);
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        a.config.max_buffer_bytes = a.buffer_bytes();
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40001);
        assert_eq!(
            a.connect(0, local, REMOTE.parse().unwrap()),
            Err(Error::NoMemory.into())
        );
        assert_eq!(a.memory_counters().memory_refused_opens, 1);
        // The ledgers hold entries for `room` more bytes; more is refused.
        let room = held(&a, client);
        assert_eq!(a.write(client, &long_data()), Ok(room));
        // A larger receive size allocates nothing, so it is not refused
        // (the receive ring it grew went in n0bw stage 1).
        assert_eq!(a.set_buffer_capacities(client, 1024, 4096), Ok(()));
        let counters = a.memory_counters();
        assert_eq!(counters.memory_refused_growths, 1);
        assert_eq!(counters.memory_throttled_writes, 1);
        // The server has room for none: its SYN is dropped.
        let mut c = Endpoint::new(config(), [3; 32], 0, |_| true).unwrap();
        b.config.max_buffer_bytes = b.buffer_bytes();
        let local = SocketAddr::new("192.0.2.3".parse().unwrap(), 40002);
        c.connect(0, local, REMOTE.parse().unwrap()).unwrap();
        flush(&mut c, &mut b, 0);
        assert_eq!(b.listen_drops(), 1);
        assert_eq!(b.memory_counters().memory_refused_opens, 1);
        assert_eq!(b.memory_counters().memory_refused_growths, 0);
    }

    // Storage a connection gives back outside pressure wakes a writer as a
    // reclaim does; a released waiter leaves the queue.
    #[test]
    fn returned_slack_wakes_a_waiting_writer() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, listener, 40000);
        let (other, _) = connect(&mut a, &mut b, listener, 40001);
        let (released, _) = connect(&mut a, &mut b, listener, 40002);
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        let records = a
            .slot(other)
            .unwrap()
            .connection
            .rx_timestamps
            .storage_bytes();
        writable(&mut a, writer);
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert_eq!(a.write(released, &[1; 9]), Err(Error::WouldBlock.into()));
        assert_eq!(a.write(writer, &[1; 9]), Err(Error::WouldBlock.into()));
        assert_eq!(a.memory_waiters.iter().count(), 2);
        a.abort(released).unwrap();
        a.release(released).unwrap();
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), [writer.slot]);
        assert!(!a.memory_pressure() || a.buffer_bytes() > a.config.buffer_memory().low);
        assert!(!writable(&mut a, writer));
        // The other connection's timestamp records shrink.
        let charged = a.buffer_bytes();
        a.set_rx_timestamp_capacity(other, 0).unwrap();
        assert_eq!(a.buffer_bytes(), charged - records);
        assert!(a.memory_waiters.is_empty());
        assert!(writable(&mut a, writer));
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
    }

    // Two endpoints of one group, charging through reserves of `batch`
    // bytes: the group sees each member's charge late by less than one
    // batch, members share one pressure state and connection count, and a
    // member that goes takes its charge out.
    #[test]
    fn shared_buffer_memory_publishes_in_batches_with_bounded_lag() {
        let (mut a, mut b, listener) = endpoints();
        connect(&mut a, &mut b, listener, 40000);
        connect(&mut a, &mut b, listener, 40001);
        let (base_a, base_b) = (a.buffer_bytes(), b.buffer_bytes());
        let base = base_a + base_b;
        let memory = crate::BufferMemory {
            low: base + 3000,
            pressure: base + 6000,
            high: base + 10_000,
        };
        let batch = 1000;
        let group = crate::SharedBufferMemory::new(2, Some(memory), batch).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        assert_eq!(
            b.share_buffer_memory(&group, 0),
            Err(Error::InvalidArgument.into())
        );
        b.share_buffer_memory(&group, 1).unwrap();
        assert_eq!(
            a.share_buffer_memory(&group, 1),
            Err(Error::InvalidArgument.into())
        );
        assert_eq!(group.buffer_bytes(), base);
        assert_eq!(group.connections(), 4);
        assert_eq!(a.budget.sockets(), 4);
        // Below a batch nothing is published; each member sees its own.
        a.charge(999);
        b.charge(999);
        assert_eq!(group.buffer_bytes(), base);
        assert_eq!(a.budget.allocated(), base + 999);
        let truth = a.buffer_bytes() + b.buffer_bytes();
        assert!(truth - group.buffer_bytes() < 2 * batch);
        a.charge(1);
        assert_eq!(group.buffer_bytes(), base + 1000);
        assert_eq!(b.budget.allocated(), base + 1000 + 999);
        // Past the group's pressure threshold both members are in pressure,
        // and the group counts one entry.
        a.charge(5000);
        assert_eq!(group.buffer_bytes(), base + 6000);
        assert!(!a.memory_pressure());
        a.charge(1);
        assert!(a.memory_pressure() && b.memory_pressure() && group.memory_pressure());
        assert_eq!(b.memory_counters().memory_pressures, 1);
        // The room each sees is the group's.
        assert_eq!(b.buffer_room(), memory.high - (base + 6000 + 999));
        // A return that brings the group to low ends it for both, seen
        // through what has been published.
        a.uncharge(2000);
        assert_eq!(group.buffer_bytes(), base + 4001);
        assert!(a.memory_pressure());
        b.uncharge(999);
        assert!(b.memory_pressure(), "the group is above low");
        a.uncharge(1000);
        assert_eq!(group.buffer_bytes(), base + 3001);
        assert!(a.memory_pressure(), "above low");
        // The member's own reserve counts in what it sees.
        a.uncharge(1);
        assert_eq!(group.buffer_bytes(), base + 3001);
        assert!(!a.memory_pressure() && !b.memory_pressure());
        assert!(a.take_memory_returned());
        assert!(!a.take_memory_returned());
        assert_eq!(a.memory_counters().memory_pressures, 1);
        assert_eq!(a.memory_counters().buffer_bytes, base_a + 3000);
        // b leaves: its charge and connections go with it.
        assert_eq!(b.buffer_bytes(), base_b);
        drop(b);
        assert_eq!(group.buffer_bytes(), base_a + 3001);
        assert_eq!(group.connections(), 2);
    }

    // A member whose writer waits for memory is flagged; another member
    // that returns memory says so, and the waiting member's next poll wakes
    // the writer (sk_stream_write_space after another CPU's release).
    #[test]
    fn shared_buffer_memory_returned_by_one_member_wakes_anothers_writer() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, server) = connect(&mut a, &mut b, listener, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        // Storage b will give back.
        b.charge(10_000);
        let base = a.buffer_bytes() + b.buffer_bytes();
        let memory = crate::BufferMemory {
            low: 0,
            pressure: base,
            high: base,
        };
        let group = crate::SharedBufferMemory::new(2, Some(memory), 1).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        assert!(!group.waiting(0));
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert!(group.waiting(0));
        assert!(!writable(&mut a, writer));
        assert!(!a.poll_shared_memory());
        b.uncharge(10_000);
        assert!(b.take_memory_returned());
        assert!(group.waiting(0));
        assert!(!writable(&mut a, writer));
        assert!(a.poll_shared_memory());
        assert!(!group.waiting(0));
        assert!(!a.poll_shared_memory());
        exchange(&mut a, &mut b, 1);
        // The server reads what it received, which the group charged, and
        // keeps it charged as its receive forward allocation: the writer
        // takes only what the group's room still holds.
        while b.read(server, &mut [0; 1024]).is_ok() {}
        let forward = b.slot(server).unwrap().connection.receive_forward();
        assert!(forward != 0 && forward <= crate::connection::RECEIVE_FORWARD);
        assert!(writable(&mut a, writer));
        let wrote = a.write(writer, &data[room..]).unwrap();
        assert!(wrote < data.len() - room);
        assert!(group.waiting(0));
        // The server's end returns its forward allocation, which wakes the
        // writer for the rest.
        let before = group.buffer_bytes();
        b.abort(server).unwrap();
        assert_eq!(b.slot(server).unwrap().connection.receive_forward(), 0);
        assert!(group.buffer_bytes() <= before - forward);
        assert!(b.take_memory_returned());
        assert!(a.poll_shared_memory());
        assert!(writable(&mut a, writer));
        assert_eq!(
            a.write(writer, &data[room + wrote..]),
            Ok(data.len() - room - wrote)
        );
    }

    // A waiting writer whose own write finds memory another member returned,
    // before its member's poll woke it, ends its wait with that write as
    // the wake would have: the room it was held from is writable, so an
    // embedding that was told it was not writable hears of it.
    #[test]
    fn a_waiting_writers_own_growth_ends_its_wait_as_a_wake() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, listener, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        b.charge(10_000);
        let base = a.buffer_bytes() + b.buffer_bytes();
        let memory = crate::BufferMemory {
            low: 0,
            pressure: base,
            high: base,
        };
        let group = crate::SharedBufferMemory::new(2, Some(memory), 1).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert_eq!(a.send_admission_room(writer, None), Ok(0));
        assert!(!writable(&mut a, writer));
        b.uncharge(10_000);
        assert!(group.waiting(0));
        assert_eq!(a.write(writer, &data[room..room + 1]), Ok(1));
        assert!(!group.waiting(0));
        assert!(a.memory_waiters.is_empty());
        assert!(a.send_admission_room(writer, None).unwrap() > 0);
        assert!(writable(&mut a, writer));
    }

    // A writer with nothing queued is writable, as Linux's tcp_poll finds
    // __sk_stream_is_writeable without asking for memory, also while the
    // budget refuses the storage its write needs: the write finds
    // WouldBlock. A return too small for a send ring does not wake it, as
    // its write would be refused again; the next, which makes room, does,
    // and the write goes through.
    #[test]
    fn a_writable_writer_refused_memory_is_woken_by_the_first_return_its_write_fits() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, listener, 40000);
        let (few, _) = connect(&mut a, &mut b, listener, 40001);
        let (many, _) = connect(&mut a, &mut b, listener, 40002);
        let records = |a: &Endpoint, id: ConnectionId| {
            a.slot(id).unwrap().connection.rx_timestamps.storage_bytes()
        };
        a.set_rx_timestamp_capacity(few, 1).unwrap();
        a.set_rx_timestamp_capacity(many, 1024).unwrap();
        let (small, large) = (records(&a, few), records(&a, many));
        assert!(small > 0 && small < crate::connection::SEND_RING_RESERVE);
        assert!(large > 2 * crate::connection::SEND_RING_RESERVE, "{large}");
        writable(&mut a, writer);
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert_eq!(a.stream_writable(writer, None), Ok(true));
        assert_eq!(a.write(writer, &[1; 9]), Err(Error::WouldBlock.into()));
        assert_eq!(a.memory_throttled_writes(), 1);
        assert_eq!(a.stream_writable(writer, None), Ok(true));
        assert_eq!(a.send_admission_room(writer, None), Ok(0));
        assert!(!writable(&mut a, writer));
        // Too little for a send ring: it waits on.
        a.set_rx_timestamp_capacity(few, 0).unwrap();
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), [writer.slot]);
        assert!(!writable(&mut a, writer));
        assert_eq!(a.send_admission_room(writer, None), Ok(0));
        // Enough.
        a.set_rx_timestamp_capacity(many, 0).unwrap();
        assert!(a.memory_waiters.is_empty());
        assert!(writable(&mut a, writer));
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        assert_eq!(a.memory_throttled_writes(), 1);
        assert!(!a.slot(writer).unwrap().connection.send_memory_throttled());
    }

    // Under pressure a return wakes the waiters that may grow: a fixed send
    // direction the full cap refused is woken, while a tuned one holding its
    // fair share stays until pressure ends (__sk_mem_raise_allocated).
    // Neither one's writability asks for memory: the fixed one is writable
    // throughout, and the tuned one is not, because the refusal moderated
    // its limit to what it queued (sk_stream_moderate_sndbuf).
    #[test]
    fn under_pressure_a_return_wakes_a_writer_below_its_fair_share_only() {
        let mut a = Endpoint::new(tuned(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(tuned(), [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(REMOTE.parse().unwrap(), 4).unwrap();
        // The data `big` holds unread keeps it above its fair share.
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40000);
        let big = a
            .connect_with_buffer_capacities(0, local, REMOTE.parse().unwrap(), 1024, 65536)
            .unwrap();
        exchange(&mut a, &mut b, 0);
        let peer = b.accept(listener).unwrap();
        // Above a third of a cap that also holds `other`'s records.
        hold_unread(&mut a, &mut b, peer, 16384);
        let (fixed, _) = connect(&mut a, &mut b, listener, 40001);
        let (other, _) = connect(&mut a, &mut b, listener, 40002);
        a.set_send_buffer(fixed, 1024).unwrap();
        assert_eq!(a.write(big, &[1; 200]), Ok(200));
        assert_eq!(a.write(fixed, &[2; 20]), Ok(20));
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        let records = a
            .slot(other)
            .unwrap()
            .connection
            .rx_timestamps
            .storage_bytes();
        drain(&mut a, 1);
        writable(&mut a, big);
        writable(&mut a, fixed);
        // The cap is full, and pressure stays on after the return below.
        let charged = a.buffer_bytes();
        a.config.max_buffer_bytes = charged;
        enter_pressure(&mut a, charged - 1, 1);
        let big_charge = a.slot(big).unwrap().connection.buffer_charge();
        let connection = &a.slot(big).unwrap().connection;
        assert_eq!(a.send_growth_room(connection, big_charge), 0);
        assert!(taken(a.write(fixed, &[2; 400])) < 400);
        assert!(taken(a.write(big, &[1; 300])) < 300);
        assert_eq!(a.memory_throttled_writes(), 2);
        assert_eq!(a.stream_writable(fixed, None), Ok(true));
        assert_eq!(a.stream_writable(big, None), Ok(false));
        assert!(!writable(&mut a, fixed) && !writable(&mut a, big));
        let waiting = |a: &Endpoint, id| a.slot(id).unwrap().connection.send_memory_throttled();
        // Another connection's records go back; pressure stays.
        a.set_rx_timestamp_capacity(other, 0).unwrap();
        assert_eq!(a.buffer_bytes(), charged - records);
        assert!(a.memory_pressure());
        assert!(!waiting(&a, fixed) && waiting(&a, big));
        assert!(writable(&mut a, fixed));
        assert!(!writable(&mut a, big));
        assert!(taken(a.write(fixed, &[2; 400])) > 0);
        // Pressure ends: the tuned writer is woken, writable once ACKs
        // drain its moderated limit.
        a.config.buffer_pressure_bytes = Some(a.config.max_buffer_bytes);
        a.config.buffer_low_bytes = Some(a.config.max_buffer_bytes);
        a.charge(1);
        a.uncharge(1);
        assert!(!a.memory_pressure());
        assert!(!waiting(&a, big));
        assert!(a.memory_waiters.is_empty());
        assert_eq!(a.stream_writable(big, None), Ok(false));
    }

    // A refused write of a group member that finds another member's return
    // too small for its growth wakes no other waiter it cannot feed and
    // not itself: its write takes what its storage holds, WouldBlock here,
    // and nothing grows past the group's cap. (Its refusal looks for
    // returns to wake its member's other waiters; waking itself there
    // would end its wait inside the write, which would then grow its
    // storage with no budget.)
    #[test]
    fn a_refused_write_does_not_wake_itself_on_a_return_too_small_for_it() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, listener, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        b.charge(10_000);
        let base = a.buffer_bytes() + b.buffer_bytes();
        let memory = crate::BufferMemory {
            low: 0,
            pressure: base,
            high: base,
        };
        let group = crate::SharedBufferMemory::new(2, Some(memory), 1).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert!(group.waiting(0));
        b.uncharge(100);
        assert!(b.take_memory_returned());
        assert_eq!(
            a.write(writer, &data[room..]),
            Err(Error::WouldBlock.into())
        );
        assert_eq!(a.memory_throttled_writes(), 2);
        assert!(a.slot(writer).unwrap().connection.send_memory_throttled());
        assert!(group.waiting(0));
        assert!(group.buffer_bytes() <= memory.high);
        assert_eq!(a.budget.allocated(), a.buffer_bytes() + b.buffer_bytes());
    }

    // A member that leaves publishes its reserve and takes its whole charge
    // and connections out of the group; the group leaves pressure if what
    // it holds is then at most low (__sk_mem_reduce_allocated), and the
    // other members' waiting writers look again. A member dropped leaves
    // the same way.
    #[test]
    fn a_leaving_member_releases_its_reserve_and_wakes_the_others() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, listener, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        b.charge(10_000);
        let (base_a, base_b) = (a.buffer_bytes(), b.buffer_bytes());
        let memory = crate::BufferMemory {
            low: base_a + 5000,
            pressure: base_a + base_b,
            high: base_a + base_b,
        };
        let group = crate::SharedBufferMemory::new(2, Some(memory), 1000).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        // Charged and unpublished: b's reserve.
        b.charge(600);
        assert_eq!(group.buffer_bytes(), base_a + base_b);
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        assert!(group.memory_pressure());
        assert!(group.waiting(0));
        assert_eq!(group.connections(), 2);
        assert!(b.leave_buffer_memory());
        assert!(!b.leave_buffer_memory());
        // All b charged goes, its reserve included: a's charge is left.
        assert_eq!(group.buffer_bytes(), base_a);
        assert_eq!(a.budget.allocated(), a.buffer_bytes());
        assert_eq!(b.buffer_bytes(), base_b + 600);
        assert_eq!(group.connections(), 1);
        assert!(!group.memory_pressure(), "the group holds at most low");
        assert!(!b.memory_pressure());
        assert!(!group.waiting(1));
        assert!(group.waiting(0));
        // a's writer looks again, and its growth fits.
        assert!(a.poll_shared_memory());
        assert!(!group.waiting(0));
        exchange(&mut a, &mut b, 1);
        assert!(writable(&mut a, writer));
        assert_eq!(a.write(writer, &data[room..]), Ok(data.len() - room));
        // b's owner number is free again; dropped, b leaves as it did. It
        // rejoins with all it charges, the data its server holds unread
        // included.
        let before = group.buffer_bytes();
        let rejoining = b.buffer_bytes();
        b.share_buffer_memory(&group, 1).unwrap();
        assert_eq!(group.buffer_bytes(), before + rejoining);
        assert_eq!(group.connections(), 2);
        assert!(!a.poll_shared_memory());
        drop(b);
        assert_eq!(a.budget.allocated(), a.buffer_bytes());
        assert_eq!(group.connections(), 1);
        assert!(a.poll_shared_memory());
    }

    // When a refused writer looks again (`memory_retry`).
    fn retry_at(a: &Endpoint, id: ConnectionId) -> Option<Instant> {
        a.slot(id).unwrap().memory_retry
    }

    // Linux's vm_wait with HZ 1000: 2 to 201 ms after `from`.
    fn within_vm_wait(from: Instant, at: Instant) -> bool {
        (from + 2_000..=from + 201_000).contains(&at)
    }

    // A member's return smaller than its batch stays in its reserve and
    // wakes no other member, but what it changes reaches a writer waiting
    // on another member at that writer's retry, at most vm_wait after its
    // refusal: here the group's connections, by which the fair share under
    // pressure divides the cap (__sk_mem_raise_allocated reads
    // sk_sockets_allocated again when sk_stream_wait_memory's vm_wait
    // ends and tcp_sendmsg retries).
    #[test]
    fn a_writer_retries_within_vm_wait_after_another_members_small_return() {
        let mut config = tuned();
        // An aborted connection's slot answers for its reset this long.
        config.connection.time_wait_us = 10;
        config.connection.send_capacity_min = 1;
        let mut a = Endpoint::new(config.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(config, [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(REMOTE.parse().unwrap(), 4).unwrap();
        // The data the writer holds unread keeps it above its fair share.
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40000);
        let writer = a
            .connect_with_buffer_capacities(0, local, REMOTE.parse().unwrap(), 1024, 65536)
            .unwrap();
        exchange(&mut a, &mut b, 0);
        let peer = b.accept(listener).unwrap();
        hold_unread(&mut a, &mut b, peer, 4096);
        let (_, idle) = connect(&mut a, &mut b, listener, 40001);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        drain(&mut a, 1);
        let writer_charge = a.slot(writer).unwrap().connection.buffer_charge();
        let base = a.buffer_bytes() + b.buffer_bytes();
        // Four connections hold the writer to a quarter of the cap, three
        // would not; the group stays in pressure throughout.
        let memory = crate::BufferMemory {
            low: 1,
            pressure: base - 1,
            high: 4 * writer_charge,
        };
        assert!(base < memory.high);
        let group = crate::SharedBufferMemory::new(2, Some(memory), 1 << 20).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        assert!(group.memory_pressure());
        assert_eq!(group.connections(), 4);
        writable(&mut a, writer);
        // The write takes what the allocated ledgers hold.
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &long_data()), Ok(room));
        assert_eq!(a.memory_throttled_writes(), 1);
        let refused = a.now;
        let retry = retry_at(&a, writer).unwrap();
        assert!(within_vm_wait(refused, retry), "{refused} {retry}");
        // b's idle connection goes. Its storage, less than a batch, stays in
        // b's reserve: nothing comes back to the group to wake a.
        b.abort(idle).unwrap();
        b.release(idle).unwrap();
        drain(&mut b, 2);
        b.on_timeout(12, 64).unwrap();
        assert!(!b.connection_exists(idle));
        assert_eq!(group.connections(), 3);
        assert!(!b.take_memory_returned());
        assert!(group.memory_pressure());
        assert!(!a.poll_shared_memory());
        let waiting = |a: &Endpoint| a.slot(writer).unwrap().connection.send_memory_throttled();
        a.on_timeout(retry - 1, 64).unwrap();
        assert!(waiting(&a));
        // At its retry the writer fits its fair share again.
        a.on_timeout(retry, 64).unwrap();
        assert!(!waiting(&a));
        assert_eq!(retry_at(&a, writer), None);
        assert!(!group.waiting(0));
        // Its moderated limit is full until the peer acknowledges what
        // `drain` dropped, once the retransmission timer sends it again.
        assert!(!writable(&mut a, writer));
        a.on_timeout(5_000_000, 64).unwrap();
        exchange(&mut a, &mut b, 5_000_000);
        assert!(writable(&mut a, writer));
        assert!(taken(a.write(writer, &[1; 64])) > 0);
        assert_eq!(a.memory_throttled_writes(), 1);
    }

    // Bytes another member returns stay in its reserve below a batch, and a
    // retry does not see them, as Linux's sk_memory_allocated reads the
    // shared counter, not the other CPUs' per_cpu_fw_alloc: the writer
    // waits another random vm_wait. The return that completes the batch
    // publishes it and wakes the writer.
    #[test]
    fn a_retry_that_finds_no_room_waits_another_vm_wait() {
        let (mut a, mut b, listener) = endpoints();
        let (writer, _) = connect(&mut a, &mut b, listener, 40000);
        assert_eq!(a.write(writer, &[1; 9]), Ok(9));
        writable(&mut a, writer);
        b.charge(10_000);
        let base = a.buffer_bytes() + b.buffer_bytes();
        let memory = crate::BufferMemory {
            low: 0,
            pressure: base,
            high: base,
        };
        let group = crate::SharedBufferMemory::new(2, Some(memory), 10_000).unwrap();
        a.share_buffer_memory(&group, 0).unwrap();
        b.share_buffer_memory(&group, 1).unwrap();
        let data = long_data();
        let room = held(&a, writer);
        assert_eq!(a.write(writer, &data), Ok(room));
        let first = retry_at(&a, writer).unwrap();
        b.uncharge(5_000);
        assert!(!b.take_memory_returned());
        assert!(!a.poll_shared_memory());
        a.on_timeout(first, 64).unwrap();
        let waiting = |a: &Endpoint| a.slot(writer).unwrap().connection.send_memory_throttled();
        assert!(waiting(&a));
        assert!(group.waiting(0));
        let second = retry_at(&a, writer).unwrap();
        assert!(within_vm_wait(first, second), "{first} {second}");
        assert!(!writable(&mut a, writer));
        b.uncharge(5_000);
        assert!(b.take_memory_returned());
        assert!(a.poll_shared_memory());
        assert!(!waiting(&a));
        assert_eq!(retry_at(&a, writer), None);
        exchange(&mut a, &mut b, first);
        assert!(writable(&mut a, writer));
        assert_eq!(a.write(writer, &data[room..]), Ok(data.len() - room));
    }

    // A lone endpoint's waiter retries too, as every Linux writer short of
    // memory does: a retry that finds no room changes nothing but when it
    // next looks, each delay drawn anew within vm_wait, and a return still
    // wakes it at once.
    #[test]
    fn a_lone_waiter_retries_at_random_delays_until_a_return_wakes_it() {
        let (mut a, mut b, listener) = endpoints();
        let (waiter, server) = connect(&mut a, &mut b, listener, 40000);
        let (other, _) = connect(&mut a, &mut b, listener, 40001);
        assert_eq!(a.write(other, &[2; 9]), Ok(9));
        exchange(&mut a, &mut b, 1);
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes();
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        let charged = a.buffer_bytes();
        let mut retry = retry_at(&a, waiter).unwrap();
        assert!(within_vm_wait(1, retry));
        let mut delays = Vec::new();
        for _ in 0..8 {
            a.on_timeout(retry, 64).unwrap();
            assert!(!writable(&mut a, waiter));
            assert_eq!(a.memory_throttled_writes(), 1);
            let next = retry_at(&a, waiter).unwrap();
            assert!(within_vm_wait(retry, next), "{retry} {next}");
            delays.push(next - retry);
            retry = next;
        }
        assert!(delays.iter().any(|&delay| delay != delays[0]), "{delays:?}");
        assert_eq!(a.buffer_bytes(), charged);
        // A later refused write keeps the deadline.
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert_eq!(retry_at(&a, waiter), Some(retry));
        // The other connection's end returns its storage and wakes it.
        a.abort(other).unwrap();
        a.release(other).unwrap();
        exchange(&mut a, &mut b, retry);
        let reclaimed = retry + a.config.connection.time_wait_us;
        a.on_timeout(reclaimed, 64).unwrap();
        assert!(!a.connection_exists(other));
        assert!(writable(&mut a, waiter));
        assert_eq!(retry_at(&a, waiter), None);
        assert_eq!(a.write(waiter, &[1; 9]), Ok(9));
        exchange(&mut a, &mut b, reclaimed);
        assert_eq!(b.read(server, &mut [0; 16]), Ok(9));
    }

    // A writer with nothing queued whose first send ring the cap refuses,
    // with some room left but less than that ring, is not woken while
    // nothing comes back: each retry after vm_wait looks again and waits
    // another, as sk_stream_wait_memory loops inside a blocking tcp_sendmsg
    // with no wake, so that an edge-triggered writer does not spin on
    // writes refused again (Stackbench c184). A return that makes room for
    // the ring wakes it once, and its write goes through.
    #[test]
    fn a_refused_writer_is_not_woken_while_its_smallest_growth_does_not_fit() {
        let (mut a, mut b, listener) = endpoints();
        let (waiter, server) = connect(&mut a, &mut b, listener, 40000);
        let (other, _) = connect(&mut a, &mut b, listener, 40001);
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        writable(&mut a, waiter);
        let spare = 100;
        assert!(spare < crate::connection::SEND_RING_RESERVE);
        a.config.max_buffer_bytes = a.buffer_bytes() + spare;
        assert_eq!(a.write(waiter, &[1; 9]), Err(Error::WouldBlock.into()));
        assert_eq!(a.memory_throttled_writes(), 1);
        let connection = &a.slot(waiter).unwrap().connection;
        assert_eq!(
            a.send_growth_room(connection, connection.buffer_charge()),
            spare
        );
        assert_eq!(a.stream_writable(waiter, None), Ok(true));
        let charged = a.buffer_bytes();
        let waiting = |a: &Endpoint| a.slot(waiter).unwrap().connection.send_memory_throttled();
        let mut retry = retry_at(&a, waiter).unwrap();
        for _ in 0..64 {
            a.on_timeout(retry, 64).unwrap();
            assert!(!writable(&mut a, waiter), "woken at {retry}");
            assert!(waiting(&a));
            assert_eq!(a.send_admission_room(waiter, None), Ok(0));
            let next = retry_at(&a, waiter).unwrap();
            assert!(within_vm_wait(retry, next), "{retry} {next}");
            retry = next;
        }
        assert_eq!(a.memory_throttled_writes(), 1);
        assert_eq!(a.buffer_bytes(), charged);
        // The other connection's records go back: one wake, and the write
        // fits.
        a.set_rx_timestamp_capacity(other, 0).unwrap();
        assert!(!waiting(&a));
        assert_eq!(retry_at(&a, waiter), None);
        assert!(writable(&mut a, waiter));
        a.on_timeout(retry, 64).unwrap();
        assert!(!writable(&mut a, waiter));
        assert_eq!(a.write(waiter, &[1; 9]), Ok(9));
        assert_eq!(a.memory_throttled_writes(), 1);
        exchange(&mut a, &mut b, retry);
        assert_eq!(b.read(server, &mut [0; 16]), Ok(9));
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    #[test]
    fn save_ipv4_options_tracks_first_repeat_route_change_and_explicit_route() {
        use core::net::Ipv4Addr;

        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40010);

        let route1 = SourceRoute::new(&[Ipv4Addr::new(198, 51, 100, 1)], false).unwrap();
        let route2 = SourceRoute::new(
            &[
                Ipv4Addr::new(198, 51, 100, 2),
                Ipv4Addr::new(198, 51, 100, 3),
            ],
            false,
        )
        .unwrap();
        let opts1 = Ipv4Options::parse(&[200, 4, 1, 2], false).unwrap();
        let opts2 = Ipv4Options::parse(&[200, 4, 3, 4], false).unwrap();
        let empty = Ipv4Options::default();

        // First save without a route still syncs header len and stores options.
        {
            let slot = a.slot_mut(client).unwrap();
            slot.received_ipv4_options = None;
            slot.ipv4_options.record_route_slots = Some(1);
            Endpoint::save_ipv4_options(slot, opts1, None);
            assert_eq!(slot.received_ipv4_options, Some(opts1));
            // 20 base + 8 padded (3 + 4 = 7 -> 8).
            assert_eq!(slot.connection.ip_header_len(), 28);
            slot.ipv4_options.record_route_slots = None;
            Endpoint::sync_ip_header_len(slot);
            assert_eq!(slot.connection.ip_header_len(), 20);
        }

        // First route arrival installs route1 and syncs header len (20 + 8 = 28).
        {
            let slot = a.slot_mut(client).unwrap();
            Endpoint::save_ipv4_options(slot, opts1, Some(route1));
            assert_eq!(slot.ipv4_options.source_route, Some(route1));
            assert_eq!(slot.received_ipv4_options, Some(opts1));
            assert_eq!(slot.connection.ip_header_len(), 28);
        }

        // Repeat save with the same route keeps route and header len intact.
        {
            let slot = a.slot_mut(client).unwrap();
            Endpoint::save_ipv4_options(slot, opts2, Some(route1));
            assert_eq!(slot.ipv4_options.source_route, Some(route1));
            assert_eq!(slot.received_ipv4_options, Some(opts2));
            assert_eq!(slot.connection.ip_header_len(), 28);
        }

        // Repeat save without route keeps existing route and skips redundant resync.
        {
            let slot = a.slot_mut(client).unwrap();
            Endpoint::save_ipv4_options(slot, empty, None);
            assert_eq!(slot.ipv4_options.source_route, Some(route1));
            assert_eq!(slot.received_ipv4_options, Some(empty));
            assert_eq!(slot.connection.ip_header_len(), 28);
        }

        // Route change to a 2-hop source route updates route and syncs header len (20 + 12 = 32).
        {
            let slot = a.slot_mut(client).unwrap();
            Endpoint::save_ipv4_options(slot, opts1, Some(route2));
            assert_eq!(slot.ipv4_options.source_route, Some(route2));
            assert_eq!(slot.received_ipv4_options, Some(opts1));
            assert_eq!(slot.connection.ip_header_len(), 32);
        }

        // With explicit_route set, an incoming route must not override the configured route.
        {
            let slot = a.slot_mut(client).unwrap();
            slot.explicit_route = true;
            slot.ipv4_options.source_route = Some(route1);
            Endpoint::sync_ip_header_len(slot);
            assert_eq!(slot.connection.ip_header_len(), 28);
            Endpoint::save_ipv4_options(slot, opts2, Some(route2));
            assert_eq!(slot.ipv4_options.source_route, Some(route1));
            assert_eq!(slot.received_ipv4_options, Some(opts2));
            assert_eq!(slot.connection.ip_header_len(), 28);
        }
    }

    #[test]
    fn write_memory_refusal_keeps_queue_empty_and_registers_waiter() {
        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40011);
        let before_charge = a.buffer_bytes();
        a.config.max_buffer_bytes = before_charge;

        assert_eq!(a.write(client, b"hello"), Err(Error::WouldBlock.into()));
        assert_eq!(a.send_progress(client).unwrap().queued_end, 0);
        assert_eq!(a.buffer_bytes(), before_charge);
        assert!(a.memory_waiters.contains(client.slot));
        assert!(retry_at(&a, client).is_some());
        assert!(a.slot(client).unwrap().connection.send_memory_throttled());
    }

    #[test]
    fn write_partial_memory_grants_exact_prefix_and_registers_waiter() {
        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40012);
        assert_eq!(a.write(client, &[1; 9]), Ok(9));
        let room = held(&a, client);
        assert!(room > 0);
        a.config.max_buffer_bytes = a.buffer_bytes();

        let data = long_data();
        assert!(data.len() > room);
        assert_eq!(a.write(client, &data), Ok(room));
        assert_eq!(
            a.send_progress(client).unwrap().queued_end,
            (9 + room) as u64
        );
        assert!(a.memory_waiters.contains(client.slot));
        assert!(retry_at(&a, client).is_some());
        assert_eq!(a.write(client, b"x"), Err(Error::WouldBlock.into()));
        assert_eq!(
            a.send_progress(client).unwrap().queued_end,
            (9 + room) as u64
        );
        assert!(a.memory_waiters.contains(client.slot));
    }

    #[test]
    fn scalar_write_returning_an_idle_tail_wakes_queued_writers_in_order() {
        let (mut a, mut b, listener) = endpoints();
        let (warm, _) = connect(&mut a, &mut b, listener, 40000);
        let (first, _) = connect(&mut a, &mut b, listener, 40001);
        let (writer, _) = connect(&mut a, &mut b, listener, 40002);
        let data = alloc::vec![7; 128 * 1024];
        a.set_send_buffer(writer, data.len()).unwrap();
        assert_eq!(a.write(warm, &[1]), Ok(1));
        exchange(&mut a, &mut b, 1);
        assert!(a.tx_pool.has_idle_tail());
        while a.next_event().is_some() {}

        // Each short write fits the tail but needs metadata. Neither one
        // reclaims it. Queue this write behind the first writer.
        a.config.max_buffer_bytes = a.buffer_bytes();
        for id in [first, writer] {
            assert_eq!(a.write(id, &[1]), Err(Error::WouldBlock.into()));
        }
        assert_eq!(
            a.memory_waiters.iter().collect::<Vec<_>>(),
            [first.slot, writer.slot]
        );

        // Room for both one-byte retries, while a large copy still needs
        // to reclaim the tail. Its return wakes both slots *inside* this
        // write; its partial grant then registers the writer again.
        let retry = a
            .slot(writer)
            .unwrap()
            .connection
            .send_next_growth_in(&a.tx_pool)
            .unwrap();
        a.config.max_buffer_bytes += 2 * (a.tx_pool_bytes() + retry);
        assert!(a.tx_pool.growth_bytes(data.len()) > a.buffer_room());
        let (start, count) = a
            .write_stream_checked(writer, &data, None, |stream| {
                Ok::<_, EndpointError>(stream.queued_end())
            })
            .unwrap();
        assert_eq!(start, 0);
        assert!(count > 0 && count < data.len());
        assert_eq!(a.send_progress(writer).unwrap().queued_end, count as u64);
        let mut woken = Vec::new();
        while let Some(event) = a.next_event() {
            if let Event::Connection(id, events) = event
                && events.writable
            {
                woken.push(id);
            }
        }
        assert_eq!(woken, [first, writer]);
        assert_eq!(a.memory_waiters.iter().collect::<Vec<_>>(), [writer.slot]);
        assert!(a.buffer_bytes() <= a.config.max_buffer_bytes);
    }

    #[test]
    fn zero_length_write_under_memory_pressure_succeeds_without_charging_or_stalling() {
        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40013);
        let before_charge = a.buffer_bytes();
        a.config.max_buffer_bytes = before_charge;

        assert_eq!(a.write(client, b""), Ok(0));
        assert_eq!(a.write_with_options(client, b"", false, true), Ok(0));
        assert_eq!(a.buffer_bytes(), before_charge);
        assert_eq!(a.memory_throttled_writes(), 0);
        assert!(a.memory_waiters.is_empty());
        assert_eq!(retry_at(&a, client), None);
    }

    #[test]
    fn write_with_timestamp_admission_refusal_and_acceptance() {
        let (mut a, mut b, listener) = endpoints();
        let (client, _) = connect(&mut a, &mut b, listener, 40014);
        a.set_tx_timestamp_capacity(client, 1).unwrap();
        let request = TxTimestampRequest {
            cookie: 42,
            scheduled: true,
            software_transmit: false,
            hardware_transmit: false,
            acknowledged: false,
        };

        assert_eq!(
            a.write_with_timestamp(client, b"abcd", false, false, None, request),
            Ok(4)
        );
        assert_eq!(a.send_progress(client).unwrap().queued_end, 4);
        // Second timestamped write exceeds capacity=1: refused without mutating send queue.
        assert_eq!(
            a.write_with_timestamp(client, b"efgh", false, false, None, request),
            Err(Error::WouldBlock.into())
        );
        assert_eq!(a.send_progress(client).unwrap().queued_end, 4);
        // Zero-length timestamped write does not charge a timestamp slot.
        assert_eq!(
            a.write_with_timestamp(client, b"", false, false, None, request),
            Ok(0)
        );
        assert_eq!(a.send_progress(client).unwrap().queued_end, 4);
        // Draining the scheduled timestamp event frees capacity for another write.
        let mut out = [0u8; 2048];
        let _ = a.poll_transmit(1, &mut out, 2048).unwrap();
        let event = a.next_tx_timestamp(client).unwrap().unwrap();
        assert_eq!(event.cookie, 42);
        assert_eq!(
            a.write_with_timestamp(client, b"ef", false, false, None, request),
            Ok(2)
        );
    }

    #[test]
    fn read_with_state_returns_data_while_waking_the_reader_and_a_peer() {
        let (mut a, mut b, listener) = endpoints();
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), 40000);
        let reader = a
            .connect_with_buffer_capacities(0, local, REMOTE.parse().unwrap(), 1024, 65536)
            .unwrap();
        exchange(&mut a, &mut b, 0);
        let peer = b.accept(listener).unwrap();
        let (other, _) = connect(&mut a, &mut b, listener, 40001);
        let mut bytes = [0; 24_576];
        hold_unread(&mut a, &mut b, peer, bytes.len());
        while a.next_event().is_some() {}
        a.config.max_buffer_bytes = a.buffer_bytes();
        for id in [other, reader] {
            assert_eq!(a.write(id, &[7; 9]), Err(Error::WouldBlock.into()));
            assert!(retry_at(&a, id).is_some());
        }
        assert!(matches!(
            a.read_with_state(reader, &mut bytes, None).unwrap(),
            StreamRead::Read {
                state: State::Established,
                reason: None,
                available: 24_576,
                result: Ok((24_576, true)),
            }
        ));
        assert!(bytes.iter().all(|&byte| byte == 9));
        let woken: Vec<_> = core::iter::from_fn(|| a.next_event())
            .filter_map(|event| match event {
                Event::Connection(id, events) if events.writable => Some(id),
                _ => None,
            })
            .collect();
        assert_eq!(woken, [other, reader]);
        assert!(a.memory_waiters.is_empty());
        assert_eq!(a.deadlines.first(), None);
    }

    #[test]
    fn throttled_memory_waiter_wakes_on_free_and_stop_memory_wait_clears_waiter() {
        let (mut a, mut b, listener) = endpoints();
        let (waiter, _) = connect(&mut a, &mut b, listener, 40015);
        let (other, _) = connect(&mut a, &mut b, listener, 40016);
        a.set_rx_timestamp_capacity(other, 1024).unwrap();
        writable(&mut a, waiter);
        a.config.max_buffer_bytes = a.buffer_bytes();

        // Calling stop_memory_wait on an unflagged slot hits the fast path safely.
        a.stop_memory_wait(waiter.slot);
        assert!(a.memory_waiters.is_empty());

        // Refused write registers waiter and retry deadline.
        assert_eq!(a.write(waiter, &[7; 9]), Err(Error::WouldBlock.into()));
        assert!(a.memory_waiters.contains(waiter.slot));
        assert!(retry_at(&a, waiter).is_some());

        // The return cancels the waiter's indexed retry inside another owner's turn.
        assert_eq!(a.next_deadline(), retry_at(&a, waiter));
        a.with_owner_turn(other, |ep, _| {
            ep.set_rx_timestamp_capacity(other, 0).unwrap();
            assert_eq!(ep.next_deadline(), None);
        });
        assert!(a.memory_waiters.is_empty());
        assert_eq!(retry_at(&a, waiter), None);
        assert!(writable(&mut a, waiter));
        assert_eq!(a.write(waiter, &[7; 9]), Ok(9));

        // Re-throttle and verify explicit stop_memory_wait clears both queue and retry timer.
        a.config.max_buffer_bytes = a.buffer_bytes();
        let room = held(&a, waiter);
        assert_eq!(a.write(waiter, &long_data()), Ok(room));
        assert!(a.memory_waiters.contains(waiter.slot));
        assert!(retry_at(&a, waiter).is_some());
        a.stop_memory_wait(waiter.slot);
        assert!(!a.memory_waiters.contains(waiter.slot));
        assert_eq!(retry_at(&a, waiter), None);
    }
}

#[cfg(test)]
mod reserved_poll_tests {
    use super::*;
    use core::net::SocketAddr;

    fn pair_connected(port: u16) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
        let mut a = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(EndpointConfig::default(), [2; 32], 0, |_| true).unwrap();
        let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
        let local: SocketAddr = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
        let listener = b.listen(remote, 8).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        let mut out = [0u8; 2048];
        loop {
            let mut moved = false;
            while let Some(p) = a.poll_transmit(1, &mut out, 16).unwrap().packet {
                b.input(1, p.ip, &out[..p.len]).unwrap();
                moved = true;
            }
            while let Some(p) = b.poll_transmit(1, &mut out, 16).unwrap().packet {
                a.input(1, p.ip, &out[..p.len]).unwrap();
                moved = true;
            }
            if !moved {
                break;
            }
        }
        let server = b.accept(listener).unwrap();
        (a, b, client, server)
    }

    #[test]
    fn fresh_offer_reserves_identity_before_advancing_time_or_selecting() {
        let (mut ep, _, id, _) = pair_connected(41003);
        ep.enable_output_reservations_with_capacity(1).unwrap();
        ep.write(id, b"queued").unwrap();
        let mut bytes = [0; 128];
        let now = ep.latest_clock();
        ep.reservations[0].ordinal = u64::MAX;
        let result = ep.offer_fresh_transmit(now + 1, id, &mut bytes, 0, true, |_| unreachable!());
        assert_eq!(result.err(), Some(Error::InvalidArgument.into()));
        assert_eq!(ep.latest_clock(), now);
        ep.reservations[0].ordinal = 0;
        let result = ep.offer_fresh_transmit(now - 1, id, &mut bytes, 0, true, |_| unreachable!());
        assert_eq!(result.err(), Some(Error::TimeWentBackwards.into()));
        assert_eq!(ep.reservations[0].ordinal, 1);
        assert!(!ep.is_output_reserved(id));
        let result = ep.offer_fresh_transmit(now, id, &mut bytes, 0, true, |frame| {
            assert_eq!(frame.payload_len(), 6);
            Some(crate::PhysicalReceipt {
                ip_packet_len: frame.packet().len as u32 + 20,
                dont_fragment: true,
            })
        });
        assert!(matches!(
            result,
            Ok(FreshPoll::Submitted {
                owner_drained: true,
                ..
            })
        ));
    }

    #[test]
    fn accepted_fresh_scalar_consumes_only_an_explicitly_requested_identity() {
        for request_identity in [false, true] {
            let (mut ep, _, id, _) = pair_connected(41003);
            ep.enable_output_reservations_with_capacity(1).unwrap();
            ep.reservations[0].ordinal = u64::MAX - 1;
            ep.write(id, b"last identity").unwrap();
            let mut bytes = [0; 128];
            let mut requested = None;
            let poll = ep.offer_fresh_transmit(9, id, &mut bytes, 0, true, |frame| {
                if request_identity {
                    let shared: &FreshTransmit<'_> = frame;
                    requested = Some(shared.attempt());
                    assert_eq!(requested, Some(shared.attempt()));
                }
                Some(crate::PhysicalReceipt {
                    ip_packet_len: frame.packet().len as u32 + 20,
                    dont_fragment: true,
                })
            });
            assert!(matches!(poll, Ok(FreshPoll::Submitted { .. })));
            assert_eq!(ep.free_reservations, 1);
            assert!(ep.reservations[0].current.is_none());
            assert_eq!(
                ep.reservations[0].ordinal,
                u64::MAX - 1 + u64::from(request_identity)
            );
            if let Some(token) = requested {
                assert!(!ep.accept_transmit(9, token).unwrap());
                assert!(!ep.reject_unsubmitted(token).unwrap());
                let result = ep.offer_fresh_transmit(8, id, &mut bytes, 0, true, |_| unreachable!());
                assert_eq!(result.err(), Some(Error::InvalidArgument.into()));
                assert_eq!(ep.latest_clock(), 9);
            }
        }
    }

    #[test]
    fn declined_fresh_scalar_holds_the_requested_identity_until_resolved() {
        for certainly_unsubmitted in [false, true] {
            let (mut ep, _, id, _) = pair_connected(41003);
            ep.enable_output_reservations_with_capacity(1).unwrap();
            ep.write(id, b"held until resolved").unwrap();
            let mut bytes = [0; 128];
            let mut requested = None;
            let poll = ep.offer_fresh_transmit(9, id, &mut bytes, 0, false, |frame| {
                requested = Some(frame.attempt());
                assert_eq!(requested, Some(frame.attempt()));
                None
            });
            let Ok(FreshPoll::Reserved { attempt, .. }) = poll else {
                panic!("declined scalar must be held");
            };
            assert_eq!(requested, Some(attempt));
            assert_eq!(ep.reservations[0].ordinal, 1);
            // While the backend outcome is uncertain, polling cannot submit a copy.
            assert_eq!(
                ep.poll_transmit_attempt(10, &mut bytes, 1, Some(id)),
                Err(EndpointError::OutputReserved)
            );
            let current = if certainly_unsubmitted {
                assert!(ep.reject_unsubmitted(attempt).unwrap());
                assert!(!ep.reject_unsubmitted(attempt).unwrap());
                let (_, retry) = ep
                    .poll_transmit_attempt(10, &mut bytes, 1, Some(id))
                    .unwrap();
                let retry = retry.unwrap();
                assert_ne!(retry, attempt);
                assert!(!ep.accept_transmit(10, attempt).unwrap());
                retry
            } else {
                attempt
            };
            assert!(ep.accept_transmit(10, current).unwrap());
            assert!(!ep.accept_transmit(10, current).unwrap());
            assert!(!ep.is_output_reserved(id));
        }
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn unwinding_before_requesting_identity_captures_one_fresh_attempt() {
        extern crate std;
        let (mut ep, _, id, _) = pair_connected(41003);
        ep.enable_output_reservations_with_capacity(1).unwrap();
        ep.write(id, b"unsubmitted").unwrap();
        let mut bytes = [0; 128];
        let result = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            ep.offer_fresh_transmit(9, id, &mut bytes, 0, true, |_| {
                panic!("backend unwound")
            })
        }));
        assert!(result.is_err());
        let reservation = &ep.reservations[0];
        let token = reservation.current.as_ref().unwrap().attempt.unwrap();
        assert_eq!(reservation.ordinal, 1);
        assert!(ep.is_output_reserved(id));
        assert!(ep.accept_transmit(10, token).unwrap());
        assert!(!ep.accept_transmit(10, token).unwrap());
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn unwinding_fresh_offer_keeps_the_attempt_for_retry() {
        extern crate std;
        let (mut ep, _, id, _) = pair_connected(41003);
        ep.enable_output_reservations_with_capacity(1).unwrap();
        ep.write(id, b"unsubmitted").unwrap();
        let mut attempt = None;
        let mut bytes = [0; 128];
        let result = std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| {
            ep.offer_fresh_transmit(9, id, &mut bytes, 14, true, |frame| {
                attempt = Some(frame.attempt());
                panic!("backend unwound before submission");
            })
        }));
        assert!(result.is_err());
        let attempt = attempt.unwrap();
        assert!(ep.is_output_reserved(id));
        let packet = ep.transmit_attempt_packet(attempt).unwrap();
        let receipt = crate::PhysicalReceipt {
            ip_packet_len: packet.len as u32 + 20,
            dont_fragment: true,
        };
        assert!(ep.accept_transmit_submitted(10, attempt, receipt).unwrap());
        assert!(!ep.is_output_reserved(id));
    }

    #[test]
    fn immediate_and_blocked_scalar_offers_preserve_the_reserved_segment_and_timers() {
        for blocked in [false, true] {
            let (mut a, _, ca, _) = pair_connected(41003);
            let (mut b, _, cb, _) = pair_connected(41003);
            let payload = [0x7b; 37];
            for (ep, id) in [(&mut a, ca), (&mut b, cb)] {
                ep.enable_output_reservations_with_capacity(2).unwrap();
                ep.write(id, &payload).unwrap();
            }
            assert_eq!(b.next_fresh_connection(), Some(cb));
            assert!(b.follows_own_output(cb));
            let mut tcp = [0; 2048];
            let (poll, attempt) = a.poll_reserved_transmit_for(9, ca, &mut tcp, 1).unwrap();
            let packet = poll.packet.unwrap();
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: packet.len as u32 + 20,
                dont_fragment: true,
            };
            let mut bytes = [0xa5; 2048];
            let prefix = 34;
            let offered = b
                .offer_fresh_transmit(9, cb, &mut bytes, prefix, false, |frame| {
                    assert_eq!(frame.packet().ip, packet.ip);
                    let wire = frame
                        .with_tx_packet(0, |tx| {
                            let mut flat = tx.header[prefix..].to_vec();
                            for part in tx.payload {
                                flat.extend_from_slice(part.bytes());
                            }
                            flat
                        })
                        .unwrap();
                    assert_eq!(&wire[..], &tcp[..packet.len]);
                    assert!(frame.carries_payload());
                    frame.headroom().fill(0x82);
                    let end = prefix + packet.len;
                    frame
                        .with_tx_packet(end + 5, |tx| {
                            assert!(tx.payload.is_empty());
                            assert_eq!(&tx.header[prefix..end], &tcp[..packet.len]);
                            assert_eq!(&tx.header[end..], &[0; 5]);
                        })
                        .unwrap();
                    (!blocked).then_some(receipt)
                })
                .unwrap();
            let at = if blocked { 21 } else { 9 };
            match offered {
                FreshPoll::Reserved { attempt, more_work } if blocked => {
                    assert_eq!(more_work, poll.more_work);
                    let slot = &b.reservations[attempt.reservation];
                    assert_eq!(&slot.header[..slot.header_len], &tcp[..slot.header_len]);
                    let mut parts = TxPartsBuf::new();
                    slot.collect_parts(
                        b.tx_pool.arena(),
                        0,
                        packet.len - slot.header_len,
                        &mut parts,
                    );
                    let mut flat = slot.header[..slot.header_len].to_vec();
                    for part in parts.as_slice() {
                        flat.extend_from_slice(part.bytes());
                    }
                    assert_eq!(&flat[..], &tcp[..packet.len]);
                    assert!(b.accept_transmit_submitted(at, attempt, receipt).unwrap());
                }
                FreshPoll::Submitted {
                    more_work,
                    owner_drained: false,
                } if !blocked => {
                    assert_eq!(more_work, poll.more_work);
                    assert!(b.finish_idle_output(cb));
                    assert!(!b.has_pending_output());
                }
                _ => panic!("steady segment was not offered"),
            }
            assert!(
                a.accept_transmit_submitted(at, attempt.unwrap(), receipt)
                    .unwrap()
            );
            if !blocked {
                assert!(a.finish_idle_output(ca));
            }
            assert_eq!(a.next_deadline(), b.next_deadline());
            assert_eq!(a.transport_info(ca).unwrap(), b.transport_info(cb).unwrap());
            assert_eq!(a.has_pending_output(), b.has_pending_output());
            assert_eq!(a.has_output_reservations(), b.has_output_reservations());
        }
    }

    #[test]
    fn offered_ack_matches_a_reserved_ack_on_acceptance_and_retry() {
        for blocked in [false, true] {
            let prepare = || {
                let (mut peer, mut ep, sender, receiver) = pair_connected(41004);
                peer.write(sender, b"data to acknowledge").unwrap();
                let mut tcp = [0; 2048];
                let packet = peer.poll_transmit(2, &mut tcp, 16).unwrap().packet.unwrap();
                ep.input(2, packet.ip, &tcp[..packet.len]).unwrap();
                ep.enable_output_reservations_with_capacity(2).unwrap();
                let now = 2 + ep.config.connection.timebase.ticks_from_us(200_000);
                ep.on_timeout(now, 16).unwrap();
                (ep, receiver, now)
            };
            let (mut reserved, ra, at) = prepare();
            let (mut offered, rb, _) = prepare();
            let mut tcp = [0; 2048];
            let (poll, attempt) = reserved.poll_reserved_transmit_for(at, ra, &mut tcp, 1).unwrap();
            let packet = poll.packet.unwrap();
            assert_eq!(packet.len, usize::from(tcp[12] >> 4) * 4);
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: packet.len as u32 + 20,
                dont_fragment: true,
            };
            let mut bytes = [0; 2048];
            let result = offered
                .offer_fresh_transmit(at, rb, &mut bytes, 0, false, |frame| {
                    assert_eq!(frame.header_frame(), &tcp[..packet.len]);
                    assert_eq!(frame.payload_len(), 0);
                    assert_eq!(frame.packet(), &packet);
                    assert!(!frame.carries_payload());
                    (!blocked).then_some(receipt)
                })
                .unwrap();
            let accepted = at + u64::from(blocked);
            match result {
                FreshPoll::Reserved { attempt, more_work } if blocked => {
                    assert_eq!(more_work, poll.more_work);
                    assert!(
                        offered
                            .accept_transmit_submitted(accepted, attempt, receipt)
                            .unwrap()
                    );
                }
                FreshPoll::Submitted { more_work, .. } if !blocked => {
                    assert_eq!(more_work, poll.more_work)
                }
                _ => panic!("expected a scalar ACK"),
            }
            assert!(
                reserved
                    .accept_transmit_submitted(accepted, attempt.unwrap(), receipt)
                    .unwrap()
            );
            assert_eq!(reserved.next_deadline(), offered.next_deadline());
            assert_eq!(
                reserved.transport_info(ra).unwrap(),
                offered.transport_info(rb).unwrap()
            );
            assert_eq!(reserved.has_pending_output(), offered.has_pending_output());
        }
    }

    #[test]
    fn probe_receipt_retained_across_app_write_and_withdrawn_probe_not_retained() {
        use core::net::{IpAddr, Ipv4Addr};
        use ntcp_path::{
            ContextId, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest, PathService, Route,
            ScopedAddress,
        };

        let make_managed_pair = |port: u16| {
            let mut svc = PathService::new(
                ContextId::new(102),
                Limits {
                    links: 1,
                    sources: 1,
                    source_owners: 1,
                    routes: 1,
                    paths: 2,
                    clients: 2,
                },
                [9; 16],
            )
            .unwrap();
            let link = svc.register_link(InterfaceKey(1), 1500).unwrap();
            let src_a = svc
                .register_source(
                    ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), None).unwrap(),
                    link,
                )
                .unwrap();
            svc.add_route(Route {
                destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                source: None,
                dscp: None,
                link,
                next_hop: NextHop::OnLink,
                metric: 0,
            })
            .unwrap();
            struct FixedProvider(PathService, ntcp_path::SourceId);
            impl crate::PathProvider for FixedProvider {
                type Error = ntcp_path::Error;
                fn prepare(
                    &mut self,
                    request: crate::PathFactoryRequest,
                ) -> Result<crate::PreparedFactory, Self::Error> {
                    let (client, snapshot) = self.0.acquire(PathRequest {
                        source: self.1,
                        destination: ScopedAddress::new(request.tuple.remote.ip(), request.zone)
                            .unwrap(),
                        dscp: request.dscp,
                    })?;
                    Ok(crate::PreparedFactory {
                        path: crate::PreparedPath { client, snapshot },
                        receive: crate::ReceiveIpCapability::new(self.0.context(), false, 1500)
                            .unwrap(),
                    })
                }
                fn commit(&mut self, _prepared: crate::PreparedPath, _owner: ConnectionId) {}
                fn cancel(&mut self, prepared: crate::PreparedPath) {
                    let _ = self.0.release(prepared.client);
                }
            }

            let mut pmtud = crate::PmtudConfig::new(1500);
            pmtud.initial_mtu = Some(1024);
            let mut cfg_a = EndpointConfig::default();
            cfg_a.connection.pmtud = Some(pmtud);
            let mut a = Endpoint::new(cfg_a.clone(), [1; 32], 0, |_| true).unwrap();
            a.enable_managed_paths(svc.context()).unwrap();
            let mut provider = FixedProvider(svc, src_a);
            let mut cfg_b = EndpointConfig::default();
            cfg_b.connection.delayed_ack_us = 0;
            let mut b = Endpoint::new(cfg_b, [2; 32], 0, |_| true).unwrap();
            let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
            let local: SocketAddr = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
            let listener = b.listen(remote, 8).unwrap();
            let ca = a
                .connect_with_path_provider(
                    0,
                    local,
                    remote,
                    crate::ManagedOpenOptions {
                        transport: ActiveOpenOptions::from(&cfg_a.connection),
                        dscp: 0,
                        ipv4_options: OutgoingIpv4Options::default(),
                        registration: None,
                        receive_authority: None,
                    },
                    &mut provider,
                )
                .unwrap();
            let mut out = [0u8; 2048];
            loop {
                let mut moved = false;
                while let Some(p) = a.poll_transmit(1, &mut out, 16).unwrap().packet {
                    b.input(1, p.ip, &out[..p.len]).unwrap();
                    moved = true;
                }
                while let Some(p) = b.poll_transmit(1, &mut out, 16).unwrap().packet {
                    a.input(1, p.ip, &out[..p.len]).unwrap();
                    moved = true;
                }
                if !moved {
                    break;
                }
            }
            let sb = b.accept(listener).unwrap();
            // Confirm initial baseline delivery so PLPMTUD enters search state.
            a.write(ca, b"x").unwrap();
            let p = a.poll_transmit(2, &mut out, 8).unwrap().packet.unwrap();
            b.input(3, p.ip, &out[..p.len]).unwrap();
            let ack = b.poll_transmit(3, &mut out, 8).unwrap().packet.unwrap();
            a.input(4, ack.ip, &out[..ack.len]).unwrap();
            a.enable_output_reservations_with_capacity(2).unwrap();
            (a, b, ca, sb)
        };

        // Case 1: Probe selected and reserved -> app writes additional bytes while reserved ->
        // probe intent remains accessible via discovery_intent, and accept_transmit_submitted
        // retains the probe receipt so peer ACK confirms the probe.
        let (mut a, mut b, ca, _sb) = make_managed_pair(41005);
        a.write(ca, &[0x33; 20_000]).unwrap();
        let mut out = [0u8; 2048];
        let mut probe_attempt = None;
        let mut probe_packet = None;
        let mut probe_wire = alloc::vec::Vec::new();
        for step in 0..8u64 {
            let now = 10 + step;
            let (poll, att) = a.poll_reserved_transmit_for(now, ca, &mut out, 4).unwrap();
            let Some(att) = att else { break };
            let pkt = poll.packet.unwrap();
            if a.transmit_discovery_intent(att).is_some() {
                probe_attempt = Some((now, att));
                probe_packet = Some(pkt);
                probe_wire = out[..pkt.len].to_vec();
                break;
            }
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: pkt.len as u32 + 20,
                dont_fragment: true,
            };
            assert!(a.accept_transmit_submitted(now, att, receipt).unwrap());
            b.input(now, pkt.ip, &out[..pkt.len]).unwrap();
            while let Some(ack) = b.poll_transmit(now, &mut out, 8).unwrap().packet {
                a.input(now, ack.ip, &out[..ack.len]).unwrap();
            }
        }
        let (probe_now, att) = probe_attempt.expect("expected a PLPMTUD probe attempt");
        let intent = a
            .transmit_discovery_intent(att)
            .expect("probe attempt must expose discovery_intent");
        let pkt = probe_packet.unwrap();

        // Application write on the reserved owner must NOT erase `last_discovery` or probe tracking.
        a.write(ca, b"app-write-while-probe-reserved").unwrap();
        assert_eq!(a.transmit_discovery_intent(att), Some(intent));

        let receipt = crate::PhysicalReceipt {
            ip_packet_len: pkt.len as u32 + 20,
            dont_fragment: true,
        };
        assert!(a.accept_transmit_submitted(probe_now, att, receipt).unwrap());
        b.input(probe_now + 1, pkt.ip, &probe_wire).unwrap();
        while let Some(ack) = b.poll_transmit(probe_now + 1, &mut out, 8).unwrap().packet {
            a.input(probe_now + 2, ack.ip, &out[..ack.len]).unwrap();
        }
        let confirmed = a
            .take_confirmed_probe(ca)
            .unwrap()
            .expect("probe receipt must be retained across app write and confirmed on ACK");
        assert_eq!(confirmed.intent, intent);
        assert_eq!(confirmed.receipt, receipt);

        // Case 2: Withdrawn probe (rejected before submission) must NOT retain a probe receipt.
        let (mut a2, mut b2, ca2, _sb2) = make_managed_pair(41006);
        a2.write(ca2, &[0x44; 20_000]).unwrap();
        let mut withdrawn_att = None;
        for step in 0..8u64 {
            let now = 10 + step;
            let (poll, att) = a2.poll_reserved_transmit_for(now, ca2, &mut out, 4).unwrap();
            let Some(att) = att else { break };
            let pkt = poll.packet.unwrap();
            if a2.transmit_discovery_intent(att).is_some() {
                withdrawn_att = Some((now, att));
                break;
            }
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: pkt.len as u32 + 20,
                dont_fragment: true,
            };
            assert!(a2.accept_transmit_submitted(now, att, receipt).unwrap());
            b2.input(now, pkt.ip, &out[..pkt.len]).unwrap();
            while let Some(ack) = b2.poll_transmit(now, &mut out, 8).unwrap().packet {
                a2.input(now, ack.ip, &out[..ack.len]).unwrap();
            }
        }
        let (_w_now, att2) = withdrawn_att.expect("expected second PLPMTUD probe attempt");
        assert!(a2.reject_unsubmitted(att2).unwrap());
        assert_eq!(a2.transmit_discovery_intent(att2), None);
        // Abandon the rejected reservation (never submitted) and verify no probe receipt was stored.
        assert!(a2.abandon_transmit(att2).unwrap());
        assert_eq!(a2.take_confirmed_probe(ca2).unwrap(), None);
        assert!(a2.slots[ca2.slot].as_ref().unwrap().connection.managed_results.receipt.is_none());
    }

    #[test]
    fn offered_transmit_handles_shutdown_pmtud_keepalive_and_drop_capture() {
        // 1) Shutdown before offer (FIN falls back from StreamRecord, immediate submit & blocked Drop)
        for blocked in [false, true] {
            let (mut a, _, ca, _) = pair_connected(41007);
            let (mut b, _, cb, _) = pair_connected(41007);
            for (ep, id) in [(&mut a, ca), (&mut b, cb)] {
                ep.enable_output_reservations_with_capacity(2).unwrap();
                ep.shutdown(id).unwrap();
            }
            let mut tcp = [0u8; 2048];
            let (poll, att_a) = a.poll_reserved_transmit_for(10, ca, &mut tcp, 1).unwrap();
            let pkt = poll.packet.unwrap();
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: pkt.len as u32 + 20,
                dont_fragment: true,
            };
            let mut bytes = [0u8; 2048];
            let offered = b
                .offer_fresh_transmit(10, cb, &mut bytes, 14, true, |frame| {
                    assert_eq!(&frame.header_frame()[14..], &tcp[..pkt.len]);
                    assert_eq!(frame.payload_len(), 0);
                    (!blocked).then_some(receipt)
                })
                .unwrap();
            match offered {
                FreshPoll::Submitted { .. } if !blocked => {}
                FreshPoll::Reserved { attempt, .. } if blocked => {
                    assert!(b.accept_transmit_submitted(10, attempt, receipt).unwrap());
                }
                _ => panic!("unexpected offer outcome for shutdown FIN"),
            }
            assert!(
                a.accept_transmit_submitted(10, att_a.unwrap(), receipt)
                    .unwrap()
            );
            assert_eq!(a.state(ca).unwrap(), State::FinWait1);
            assert_eq!(b.state(cb).unwrap(), State::FinWait1);
            assert_eq!(a.next_deadline(), b.next_deadline());
        }

        // 2) Blocked offer Drop capture followed by shutdown while reserved:
        // dropping FreshTransmit without calling submitted captures the reservation cleanly,
        // and calling shutdown() queues FIN to leave right after acceptance.
        {
            let (mut ep, _, id, _) = pair_connected(41008);
            ep.enable_output_reservations_with_capacity(2).unwrap();
            ep.write(id, b"blocked-then-shutdown").unwrap();
            let mut bytes = [0u8; 2048];
            let FreshPoll::Reserved { attempt, .. } = ep
                .offer_fresh_transmit(12, id, &mut bytes, 20, true, |_frame| None)
                .unwrap()
            else {
                panic!("returning None must capture reservation on Drop");
            };
            assert!(ep.is_output_reserved(id));
            // Shutdown while the captured reservation is held.
            ep.shutdown(id).unwrap();
            assert_eq!(ep.state(id).unwrap(), State::Established);
            let pkt = ep.transmit_attempt_packet(attempt).unwrap();
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: pkt.len as u32 + 20,
                dont_fragment: true,
            };
            assert!(ep.accept_transmit_submitted(13, attempt, receipt).unwrap());
            // Next offer delivers the queued FIN.
            let FreshPoll::Submitted { .. } = ep
                .offer_fresh_transmit(14, id, &mut bytes, 20, true, |frame| {
                    Some(crate::PhysicalReceipt {
                        ip_packet_len: frame.packet().len as u32 + 20,
                        dont_fragment: true,
                    })
                })
                .unwrap()
            else {
                panic!("FIN should submit cleanly after prior reservation accepted");
            };
            assert_eq!(ep.state(id).unwrap(), State::FinWait1);
        }

        // 3) PMTUD pending during offer (both immediate submit and blocked Drop capture)
        for blocked in [false, true] {
            let make_pmtud_pair = |port: u16| {
                let mut cfg = EndpointConfig::default();
                cfg.connection.pmtud = Some(crate::PmtudConfig::new(1500));
                let mut a = Endpoint::new(cfg, [1; 32], 0, |_| true).unwrap();
                let mut b = Endpoint::new(EndpointConfig::default(), [2; 32], 0, |_| true).unwrap();
                let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
                let local: SocketAddr = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
                let listener = b.listen(remote, 8).unwrap();
                let client = a.connect(0, local, remote).unwrap();
                let mut out = [0u8; 2048];
                loop {
                    let mut moved = false;
                    while let Some(p) = a.poll_transmit(1, &mut out, 16).unwrap().packet {
                        b.input(1, p.ip, &out[..p.len]).unwrap();
                        moved = true;
                    }
                    while let Some(p) = b.poll_transmit(1, &mut out, 16).unwrap().packet {
                        a.input(1, p.ip, &out[..p.len]).unwrap();
                        moved = true;
                    }
                    if !moved {
                        break;
                    }
                }
                let _server = b.accept(listener).unwrap();
                a.enable_output_reservations_with_capacity(2).unwrap();
                (a, client)
            };
            let (mut a, ca) = make_pmtud_pair(41009);
            let (mut b, cb) = make_pmtud_pair(41009);
            a.write(ca, b"pmtud-payload").unwrap();
            b.write(cb, b"pmtud-payload").unwrap();
            let mut tcp = [0u8; 2048];
            let (poll, att_a) = a.poll_reserved_transmit_for(15, ca, &mut tcp, 1).unwrap();
            let pkt = poll.packet.unwrap();
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: pkt.len as u32 + 20,
                dont_fragment: true,
            };
            let mut bytes = [0u8; 2048];
            let offered = b
                .offer_fresh_transmit(15, cb, &mut bytes, 14, false, |frame| {
                    let wire = frame
                        .with_tx_packet(0, |tx| {
                            let mut flat = tx.header[14..].to_vec();
                            for part in tx.payload {
                                flat.extend_from_slice(part.bytes());
                            }
                            flat
                        })
                        .unwrap();
                    assert_eq!(&wire[..], &tcp[..pkt.len]);
                    (!blocked).then_some(receipt)
                })
                .unwrap();
            match offered {
                FreshPoll::Submitted { .. } if !blocked => {}
                FreshPoll::Reserved { attempt, .. } if blocked => {
                    assert!(b.accept_transmit_submitted(15, attempt, receipt).unwrap());
                }
                _ => panic!("unexpected PMTUD offer outcome"),
            }
            assert!(
                a.accept_transmit_submitted(15, att_a.unwrap(), receipt)
                    .unwrap()
            );
            assert_eq!(a.next_deadline(), b.next_deadline());
            assert_eq!(a.transport_info(ca).unwrap(), b.transport_info(cb).unwrap());
        }

        // 4) Keepalive pending during offer
        for blocked in [false, true] {
            let prepare_ka = || {
                let (mut a, _, ca, _) = pair_connected(41010);
                a.enable_output_reservations_with_capacity(2).unwrap();
                a.set_keepalive(
                    ca,
                    Some(crate::KeepaliveConfig {
                        idle_us: 1_000_000,
                        interval_us: 500_000,
                        probes: 3,
                        ..crate::KeepaliveConfig::default()
                    }),
                )
                .unwrap();
                let due = a.next_deadline().unwrap();
                a.on_timeout(due, 16).unwrap();
                (a, ca, due)
            };
            let (mut a, ca, due) = prepare_ka();
            let (mut b, cb, _) = prepare_ka();
            let mut tcp = [0u8; 2048];
            let (poll, att_a) = a.poll_reserved_transmit_for(due, ca, &mut tcp, 1).unwrap();
            let pkt = poll.packet.unwrap();
            let receipt = crate::PhysicalReceipt {
                ip_packet_len: pkt.len as u32 + 20,
                dont_fragment: true,
            };
            let mut bytes = [0u8; 2048];
            let offered = b
                .offer_fresh_transmit(due, cb, &mut bytes, 0, false, |frame| {
                    assert_eq!(frame.header_frame(), &tcp[..pkt.len]);
                    assert_eq!(frame.payload_len(), 0);
                    (!blocked).then_some(receipt)
                })
                .unwrap();
            match offered {
                FreshPoll::Submitted { .. } if !blocked => {}
                FreshPoll::Reserved { attempt, .. } if blocked => {
                    assert!(b.accept_transmit_submitted(due, attempt, receipt).unwrap());
                }
                _ => panic!("unexpected keepalive offer outcome"),
            }
            assert!(
                a.accept_transmit_submitted(due, att_a.unwrap(), receipt)
                    .unwrap()
            );
            assert_eq!(a.next_deadline(), b.next_deadline());
            assert_eq!(a.transport_info(ca).unwrap(), b.transport_info(cb).unwrap());
        }
    }

    #[test]
    fn offer_fresh_under_gso_takes_fast_path_for_single_segment_and_defers_multi_segment() {
        let gso = crate::GsoLimits {
            max_bytes: 16_384,
            max_segments: 16,
        };
        let group_limits = crate::TransmitGroupLimits {
            max_bytes: 16_384,
            max_segments: 16,
            allow_psh: true,
            allow_cwr: false,
            allow_options: true,
        };
        let make_pair = |port: u16, timestamps: bool, output_group_flush: bool| {
            let mut cfg = EndpointConfig::default();
            cfg.connection.timestamps = timestamps;
            cfg.connection.sack = true;
            cfg.connection.rack = true;
            cfg.connection.initial_window = crate::InitialWindow::Iw10;
            cfg.connection.output_group_flush = output_group_flush;
            let mut a = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
            let mut b = Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap();
            let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
            let local: SocketAddr = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
            let listener = b.listen(remote, 8).unwrap();
            let client = a.connect(0, local, remote).unwrap();
            let mut out = [0u8; 2048];
            loop {
                let mut moved = false;
                while let Some(p) = a.poll_transmit(1, &mut out, 16).unwrap().packet {
                    b.input(1, p.ip, &out[..p.len]).unwrap();
                    moved = true;
                }
                while let Some(p) = b.poll_transmit(1, &mut out, 16).unwrap().packet {
                    a.input(1, p.ip, &out[..p.len]).unwrap();
                    moved = true;
                }
                if !moved {
                    break;
                }
            }
            let server = b.accept(listener).unwrap();
            (a, b, client, server)
        };

        for (i, (timestamps, output_group_flush)) in [
            (true, false),
            (false, false),
            (true, true),
        ]
        .into_iter()
        .enumerate()
        {
            let wire_mss = if timestamps { 1448 } else { 1460 };

            // 1) Small write (64B) and exact 1 wire MSS write both take offer_fresh
            //    directly without touching the GSO payload scratch or capturing a reservation,
            //    and match the reserved path bit-for-bit.
            for (j, size) in [64usize, wire_mss].into_iter().enumerate() {
                let port = 42000 + (i * 10 + j) as u16;
                let (mut reserved, _, ra, _) = make_pair(port, timestamps, output_group_flush);
                let (mut offered, _, oa, _) = make_pair(port, timestamps, output_group_flush);
                reserved.enable_output_reservations_with_gso(2, gso).unwrap();
                offered.enable_output_reservations_with_gso(2, gso).unwrap();

                let payload = alloc::vec![0x5a; size];
                reserved.write(ra, &payload).unwrap();
                offered.write(oa, &payload).unwrap();

                let mut tcp = [0u8; 2048];
                let (poll, attempt) = reserved.poll_reserved_transmit_for(10, ra, &mut tcp, 1).unwrap();
                let pkt = poll.packet.unwrap();
                let attempt = attempt.unwrap();
                assert!(reserved.transmit_segmentation(attempt).is_none());
                let receipt = crate::PhysicalReceipt {
                    ip_packet_len: pkt.len as u32 + 20,
                    dont_fragment: true,
                };

                let mut bytes = [0u8; 2048];
                let mut called = false;
                let res = offered
                    .offer_fresh_transmit(10, oa, &mut bytes, 34, false, |frame| {
                        called = true;
                        let wire = frame
                            .with_tx_packet(0, |tx| {
                                let mut flat = tx.header[34..].to_vec();
                                for part in tx.payload {
                                    flat.extend_from_slice(part.bytes());
                                }
                                flat
                            })
                            .unwrap();
                        assert_eq!(&wire[..], &tcp[..pkt.len]);
                        assert!(frame.carries_payload());
                        Some(receipt)
                    })
                    .unwrap();
                assert!(called);
                assert!(matches!(res, FreshPoll::Submitted { .. }));
                assert!(!offered.has_output_reservations());
                // Reservation parts and header were never captured.
                assert!(offered.reservations[0].parts.is_empty());
                assert_eq!(offered.reservations[0].header_len, 0);

                assert!(reserved.accept_transmit_submitted(10, attempt, receipt).unwrap());
                assert_eq!(reserved.next_deadline(), offered.next_deadline());
                assert_eq!(
                    reserved.transport_info(ra).unwrap(),
                    offered.transport_info(oa).unwrap()
                );
            }

            // 2) Pure ACK and FIN also stay on offer_fresh under GSO.
            {
                let port = 42100 + i as u16;
                let (mut peer, mut ep, sender, receiver) =
                    make_pair(port, timestamps, output_group_flush);
                peer.write(sender, b"ack-me").unwrap();
                let mut out = [0u8; 2048];
                let pkt = peer.poll_transmit(2, &mut out, 16).unwrap().packet.unwrap();
                ep.input(2, pkt.ip, &out[..pkt.len]).unwrap();
                ep.enable_output_reservations_with_gso(2, gso).unwrap();
                let ack_due = 2 + ep.config.connection.timebase.ticks_from_us(200_000);
                ep.on_timeout(ack_due, 16).unwrap();

                let mut bytes = [0u8; 2048];
                let res = ep
                    .offer_fresh_transmit(ack_due, receiver, &mut bytes, 0, true, |frame| {
                        assert!(!frame.carries_payload());
                        Some(crate::PhysicalReceipt {
                            ip_packet_len: frame.packet().len as u32 + 20,
                            dont_fragment: true,
                        })
                    })
                    .unwrap();
                assert!(matches!(res, FreshPoll::Submitted { .. }));
                assert!(ep.reservations[0].parts.is_empty());

                // Standalone FIN after shutdown.
                ep.shutdown(receiver).unwrap();
                let res = ep
                    .offer_fresh_transmit(ack_due + 1, receiver, &mut bytes, 0, true, |frame| {
                        Some(crate::PhysicalReceipt {
                            ip_packet_len: frame.packet().len as u32 + 20,
                            dont_fragment: true,
                        })
                    })
                    .unwrap();
                assert!(matches!(res, FreshPoll::Submitted { .. }));
                assert_eq!(ep.state(receiver).unwrap(), State::FinWait1);
                assert!(ep.reservations[0].parts.is_empty());
            }

            // 3) Multi-MSS writes (wire_mss + 1 and 6 KiB) return FreshPoll::Unavailable
            //    and form a TransmitGroup on the fallback reserved path.
            for (j, size) in [wire_mss + 1, 6144].into_iter().enumerate() {
                let port = 42200 + (i * 10 + j) as u16;
                let (mut ep, _, id, _) = make_pair(port, timestamps, output_group_flush);
                ep.enable_output_reservations_with_gso(2, gso).unwrap();
                let payload = alloc::vec![0x3c; size];
                ep.write(id, &payload).unwrap();

                let mut bytes = [0u8; 2048];
                let res = ep
                    .offer_fresh_transmit(10, id, &mut bytes, 34, false, |_frame| {
                        panic!("multi-MSS write under GSO must not invoke fresh submit callback");
                    })
                    .unwrap();
                assert!(matches!(res, FreshPoll::Unavailable));
                assert!(!ep.has_output_reservations());

                let mut tcp = [0u8; 2048];
                let (poll, attempt) = ep.poll_reserved_transmit_for(10, id, &mut tcp, 1).unwrap();
                assert!(poll.packet.is_some());
                let attempt = attempt.unwrap();
                let seg = ep
                    .transmit_segmentation(attempt)
                    .expect("multi-MSS fallback must select a GSO aggregate");
                assert_eq!(seg.segment_payload_len, wire_mss);
                assert!(seg.payload_len > wire_mss && seg.payload_len <= size);
                let group = ep
                    .prepare_transmit_group(attempt, group_limits)
                    .unwrap()
                    .expect("prepare_transmit_group must succeed");
                let view = ep.transmit_group(group).unwrap();
                assert!(view.segment_count >= 2);
                assert_eq!(view.payload_len, seg.payload_len);
            }
        }
    }

    #[test]
    fn offer_fresh_under_gso_respects_sack_option_overhead_in_wire_mss() {
        let mut cfg = EndpointConfig::default();
        cfg.connection.timestamps = true;
        cfg.connection.sack = true;
        cfg.connection.rack = true;
        cfg.connection.nagle = false;
        let mut a = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap();
        let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
        let local: SocketAddr = "192.0.2.1:42300".parse().unwrap();
        let listener = b.listen(remote, 8).unwrap();
        let ca = a.connect(0, local, remote).unwrap();
        let mut out = [0u8; 2048];
        loop {
            let mut moved = false;
            while let Some(p) = a.poll_transmit(1, &mut out, 16).unwrap().packet {
                b.input(1, p.ip, &out[..p.len]).unwrap();
                moved = true;
            }
            while let Some(p) = b.poll_transmit(1, &mut out, 16).unwrap().packet {
                a.input(1, p.ip, &out[..p.len]).unwrap();
                moved = true;
            }
            if !moved {
                break;
            }
        }
        let sb = b.accept(listener).unwrap();

        // Send two segments from b -> a, drop the first, deliver the second so `a` has
        // an outgoing SACK block (12 bytes) in addition to timestamps (12 bytes).
        b.write(sb, &[0x11; 1448]).unwrap();
        let _dropped = b.poll_transmit(2, &mut out, 16).unwrap().packet.unwrap();
        b.write(sb, &[0x22; 100]).unwrap();
        let ooo = b.poll_transmit(3, &mut out, 16).unwrap().packet.unwrap();
        a.input(3, ooo.ip, &out[..ooo.len]).unwrap();

        a.enable_output_reservations_with_gso(
            2,
            crate::GsoLimits {
                max_bytes: 16_384,
                max_segments: 16,
            },
        )
        .unwrap();

        // With timestamps (12B) + 1 SACK block (12B), actual wire_mss is 1436 (< self.mss = 1448).
        // A 1440-byte write fits in self.mss (1448) but exceeds actual wire_mss (1436), so it
        // must return FreshPoll::Unavailable and still form a 2-segment GSO group on fallback.
        a.write(ca, &[0x77; 1440]).unwrap();
        let mut bytes = [0u8; 2048];
        let res = a
            .offer_fresh_transmit(4, ca, &mut bytes, 0, false, |_| {
                panic!("write exceeding SACK-reduced wire_mss must defer to GSO");
            })
            .unwrap();
        assert!(matches!(res, FreshPoll::Unavailable));

        let (_, attempt) = a.poll_reserved_transmit_for(4, ca, &mut out, 1).unwrap();
        let attempt = attempt.unwrap();
        let seg = a
            .transmit_segmentation(attempt)
            .expect("1440B with 12B SACK option must form a 2-segment GSO group");
        assert_eq!(seg.segment_payload_len, 1436);
        assert_eq!(seg.payload_len, 1440);
        let group = a
            .prepare_transmit_group(
                attempt,
                crate::TransmitGroupLimits {
                    max_bytes: 16_384,
                    max_segments: 16,
                    allow_psh: true,
                    allow_cwr: false,
                    allow_options: true,
                },
            )
            .unwrap()
            .unwrap();
        let view = a.transmit_group(group).unwrap();
        assert_eq!(view.segment_count, 2);
        a.accept_transmit_group(4, group).unwrap();

        // A small write (<= min_wire_mss = 1420) while SACK blocks are still pending
        // still takes offer_fresh directly.
        a.write(ca, &[0x88; 100]).unwrap();
        let res = a
            .offer_fresh_transmit(5, ca, &mut bytes, 0, true, |frame| {
                assert!(frame.carries_payload());
                Some(crate::PhysicalReceipt {
                    ip_packet_len: frame.packet().len as u32 + 20,
                    dont_fragment: true,
                })
            })
            .unwrap();
        assert!(matches!(res, FreshPoll::Submitted { .. }));
    }

    #[test]
    fn stream_io_zero_length_read_matches_endpoint_read() {
        let (mut a, mut b, ca, sb) = pair_connected(41011);
        // Empty receive queue: read_available() is None; zero-length read returns InvalidArgument
        // on both Endpoint::read and StreamIo::read / read_with_wait.
        assert_eq!(b.stream_io(sb).unwrap().read_available(), None);
        assert_eq!(
            b.read(sb, &mut []),
            Err(EndpointError::Connection(Error::InvalidArgument))
        );
        assert_eq!(
            b.stream_io(sb).unwrap().read(&mut []),
            Err(EndpointError::Connection(Error::InvalidArgument))
        );
        assert_eq!(
            b.stream_io(sb).unwrap().read_with_wait(&mut []),
            Err(EndpointError::Connection(Error::InvalidArgument))
        );

        // With queued data: read_available() is Some(len); zero-length read still returns
        // InvalidArgument and leaves all queued bytes intact for the subsequent non-empty read.
        a.write(ca, b"hello-stream-io").unwrap();
        let mut out = [0u8; 2048];
        let pkt = a.poll_transmit(5, &mut out, 8).unwrap().packet.unwrap();
        b.input(5, pkt.ip, &out[..pkt.len]).unwrap();

        assert_eq!(
            b.stream_io(sb).unwrap().read_available(),
            Some(b"hello-stream-io".len())
        );
        assert_eq!(
            b.read(sb, &mut []),
            Err(EndpointError::Connection(Error::InvalidArgument))
        );
        assert_eq!(
            b.stream_io(sb).unwrap().read_with_wait(&mut []),
            Err(EndpointError::Connection(Error::InvalidArgument))
        );

        let mut buf = [0u8; 32];
        let (n1, waiting1) = b.stream_io(sb).unwrap().read_with_wait(&mut buf).unwrap();
        assert_eq!(&buf[..n1], b"hello-stream-io");
        assert!(waiting1);
    }

    #[test]
    fn reserved_poll_out_of_bounds_connection_id_does_not_panic() {
        let (mut a, _b, _client, _server) = pair_connected(41000);
        a.enable_output_reservations().unwrap();
        let oob = ConnectionId {
            slot: 999_999,
            generation: 1,
        };
        let mut out = [0u8; 2048];

        assert_eq!(
            a.poll_reserved_transmit_for(2, oob, &mut out, 8),
            Err(EndpointError::InvalidHandle)
        );
        assert_eq!(
            a.poll_transmit_attempt(2, &mut out, 8, Some(oob)),
            Err(EndpointError::InvalidHandle)
        );
        // Directly exercise poll_reserved_selected with an out-of-bounds id:
        // must bypass the idle fast path without panicking and return no attempt.
        let polled = a
            .poll_reserved_selected(2, &mut out, 8, Some(oob), false, None, None)
            .unwrap();
        assert!(polled.attempt.is_none());
    }

    #[test]
    fn reserved_poll_idle_fast_path_handles_idle_closed_and_backward_time() {
        let (mut a, _b, client, _server) = pair_connected(41001);
        a.enable_output_reservations().unwrap();
        a.set_keepalive(client, Some(crate::KeepaliveConfig::default()))
            .unwrap();
        let mut out = [0u8; 2048];

        // 1) Idle connection queued in output is consumed cleanly, updates deadlines, and returns None.
        assert!(a.slot(client).unwrap().connection.output_idle());
        let expected_deadline = a.slot(client).unwrap().deadline();
        assert!(expected_deadline.is_some());
        a.output.push(client.slot);
        a.deadlines.set(client.slot, None);
        assert_eq!(a.deadlines.first(), None);
        let (more_work, attempt) = a
            .poll_transmit_attempt(5, &mut out, 8, Some(client))
            .unwrap();
        assert!(!more_work);
        assert!(attempt.is_none());
        assert!(!a.output.contains(client.slot));
        assert_eq!(
            a.deadlines.first(),
            expected_deadline.map(|at| (at, client.slot))
        );

        // 2) Backward per-connection clock re-pushes slot to output and returns TimeWentBackwards.
        a.slot_mut(client).unwrap().connection.timeout(100).unwrap();
        a.output.push(client.slot);
        assert_eq!(
            a.poll_transmit_attempt(50, &mut out, 8, Some(client)),
            Err(Error::TimeWentBackwards.into())
        );
        assert!(a.output.contains(client.slot));
        // Advancing endpoint time to 100 succeeds and drains the idle entry.
        let (_, attempt) = a
            .poll_transmit_attempt(100, &mut out, 8, Some(client))
            .unwrap();
        assert!(attempt.is_none());
        assert!(!a.output.contains(client.slot));

        // 3) State::Closed connection does NOT take the idle fast path and still enters reclamation.
        a.abort(client).unwrap();
        // Drain the pending RST so the slot is Closed with no reset_pending.
        let (_, rst_attempt) = a
            .poll_transmit_attempt(101, &mut out, 8, Some(client))
            .unwrap();
        if let Some(token) = rst_attempt {
            assert!(a.accept_transmit(101, token).unwrap());
        }
        assert_eq!(a.state(client), Ok(State::Closed));
        let reclaimed_before = a.reclaimed();
        {
            let slot = a.slots[client.slot].as_mut().unwrap();
            slot.released = true;
            slot.closed_output_drained = false;
        }
        a.output.push(client.slot);
        let polled = a
            .poll_reserved_selected(102, &mut out, 8, Some(client), false, None, None)
            .unwrap();
        assert!(polled.attempt.is_none());
        assert!(a.slots[client.slot].is_none());
        assert_eq!(a.reclaimed(), reclaimed_before + 1);
    }

    #[test]
    fn poll_transmit_attempt_and_packet_ref_match_poll_reserved_transmit_with_gso_timestamps() {
        let (mut a1, _b1, c1, _s1) = pair_connected(41002);
        let (mut a2, _b2, c2, _s2) = pair_connected(41002);
        let limits = crate::GsoLimits {
            max_bytes: 8192,
            max_segments: 4,
        };
        a1.enable_output_reservations_with_gso(1, limits).unwrap();
        a2.enable_output_reservations_with_gso(1, limits).unwrap();
        a1.set_tx_timestamp_capacity(c1, 8).unwrap();
        a2.set_tx_timestamp_capacity(c2, 8).unwrap();

        let payload = [0x5Au8; 4096];
        let request = TxTimestampRequest {
            cookie: 99,
            scheduled: false,
            software_transmit: true,
            hardware_transmit: false,
            acknowledged: false,
        };
        let n1 = a1
            .write_with_timestamp(c1, &payload, false, false, None, request)
            .unwrap();
        let n2 = a2
            .write_with_timestamp(c2, &payload, false, false, None, request)
            .unwrap();
        assert_eq!(n1, payload.len());
        assert_eq!(n2, payload.len());

        let mut out1 = [0u8; 2048];
        let mut out2 = [0u8; 2048];
        let mut segments = 0usize;
        let mut covered = 0u64;
        loop {
            let (poll1, att1) = a1.poll_reserved_transmit(10, &mut out1, 16).unwrap();
            let (more2, att2) = a2.poll_transmit_attempt(10, &mut out2, 16, None).unwrap();
            assert_eq!(poll1.more_work, more2);
            match (att1, att2) {
                (Some(t1), Some(t2)) => {
                    let pkt1 = poll1.packet.unwrap();
                    let pkt2 = *a2.transmit_attempt_packet_ref(t2).unwrap();
                    assert_eq!(pkt1, pkt2);
                    let resident = a2.transmit_attempt_resident_len(t2).unwrap();
                    let prepared = a2.prepare_transmit_submission(10, t2).unwrap().unwrap();
                    let wire2 = prepared.with_tx_parts(|parts| {
                        let mut flat = out2[..resident].to_vec();
                        for part in parts {
                            flat.extend_from_slice(part.bytes());
                        }
                        flat
                    });
                    assert_eq!(&out1[..pkt1.len], &wire2[..]);
                    drop(prepared);
                    if let Some(ts) = pkt2.tx_timestamp {
                        let range = ts.stream_range();
                        assert_eq!(range.start, covered);
                        assert!(range.end > range.start);
                        covered = range.end;
                    }
                    assert!(a1.accept_transmit(10, t1).unwrap());
                    assert!(a2.accept_transmit(10, t2).unwrap());
                    segments += 1;
                }
                (None, None) => break,
                other => panic!(
                    "mismatch between poll_reserved_transmit and poll_transmit_attempt: {other:?}"
                ),
            }
        }
        assert!(
            segments >= 2,
            "expected GSO burst of at least 2 segments, got {segments}"
        );
        assert_eq!(covered, payload.len() as u64);
    }
}

#[cfg(test)]
mod commit7_ingress_policy_tests {
    use super::*;
    use alloc::{rc::Rc, vec::Vec};
    use core::{
        cell::Cell as CoreCell,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    };

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn v6(last: u8) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last)))
    }

    fn test_config() -> EndpointConfig {
        EndpointConfig {
            max_connections: 16,
            max_listeners: 4,
            max_time_wait: 16,
            connection: ConnectionConfig {
                nagle: false,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        }
    }

    fn drain_endpoint(ep: &mut Endpoint, now: Instant) -> Vec<(Transmit, Vec<u8>)> {
        let mut out = [0u8; 2048];
        let mut pkts = Vec::new();
        for _ in 0..32 {
            let poll = ep.poll_transmit(now, &mut out, 32).unwrap();
            let Some(pkt) = poll.packet else {
                break;
            };
            pkts.push((pkt, out[..pkt.len].to_vec()));
            if !poll.more_work {
                break;
            }
        }
        pkts
    }

    fn establish_pair(
        a: &mut Endpoint,
        b: &mut Endpoint,
        listener: ListenerId,
        local: SocketAddr,
        remote: SocketAddr,
        now: &mut Instant,
    ) -> (ConnectionId, ConnectionId) {
        let client = a.connect(*now, local, remote).unwrap();
        let syn = drain_endpoint(a, *now);
        assert_eq!(syn.len(), 1);
        *now += 100;
        b.input(*now, syn[0].0.ip, &syn[0].1).unwrap();
        let syn_ack = drain_endpoint(b, *now);
        assert_eq!(syn_ack.len(), 1);
        *now += 100;
        a.input(*now, syn_ack[0].0.ip, &syn_ack[0].1).unwrap();
        let ack = drain_endpoint(a, *now);
        assert_eq!(ack.len(), 1);
        *now += 100;
        b.input(*now, ack[0].0.ip, &ack[0].1).unwrap();
        let server = b.accept(listener).unwrap();
        (client, server)
    }

    // Force the slow non-predicted ingress_admission + input_admitted path on an endpoint.
    fn input_forced_unpredicted(
        ep: &mut Endpoint,
        now: Instant,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        metadata: crate::RxPacketMetadata,
    ) -> Result<InputDisposition, EndpointError> {
        let Some((route, segment)) =
            ep.ingress_admission(ip, None, options, bytes, metadata)?
        else {
            return Ok(InputDisposition::Dropped);
        };
        let tuple = Tuple {
            local: SocketAddr::new(ip.destination, segment.header.destination_port),
            remote: SocketAddr::new(ip.source, segment.header.source_port),
        };
        let tuple = ScopedTuple { tuple, zone: None };
        let target = ep.lookup(tuple);
        ep.input_admitted(
            now,
            ip,
            tuple,
            target,
            traffic_class,
            options,
            route,
            &segment,
            metadata,
        )
    }

    #[test]
    fn connection_id_generation_starts_at_one_and_increments_on_slot_reuse() {
        let mut cfg = test_config();
        cfg.max_connections = 1;
        let mut a = Endpoint::for_local_address(cfg.clone(), [1; 32], 0, v4(1)).unwrap();
        let mut b = Endpoint::for_local_address(cfg, [2; 32], 0, v4(2)).unwrap();
        let listener = b.listen(SocketAddr::new(v4(2), 80), 1).unwrap();
        let mut now = 100;

        let (c1, s1) = establish_pair(
            &mut a,
            &mut b,
            listener,
            SocketAddr::new(v4(1), 40001),
            SocketAddr::new(v4(2), 80),
            &mut now,
        );
        assert_eq!(c1.index(), 0);
        assert_eq!(c1.generation(), 1);
        assert_eq!(s1.index(), 0);
        assert_eq!(s1.generation(), 1);

        // Abort both sides, drain resets, release, and open a second connection in the same slot.
        a.abort(c1).unwrap();
        let _ = drain_endpoint(&mut a, now);
        a.release(c1).unwrap();
        b.abort(s1).unwrap();
        let _ = drain_endpoint(&mut b, now);
        b.release(s1).unwrap();
        now += 1_000;

        let (c2, s2) = establish_pair(
            &mut a,
            &mut b,
            listener,
            SocketAddr::new(v4(1), 40002),
            SocketAddr::new(v4(2), 80),
            &mut now,
        );
        assert_eq!(c2.index(), 0);
        assert_eq!(c2.generation(), 2);
        assert_eq!(s2.index(), 0);
        assert_eq!(s2.generation(), 2);
    }

    #[test]
    fn address_policy_local_restricts_bind_open_incoming_and_route() {
        // IPv4 Endpoint::for_local_address
        let mut cfg = test_config();
        cfg.ipv4_options_enabled = true;
        let mut ep = Endpoint::for_local_address(cfg.clone(), [3; 32], 0, v4(10)).unwrap();

        // Bind: matching local allowed; non-matching and unspecified rejected.
        assert!(ep.listen(SocketAddr::new(v4(10), 8080), 4).is_ok());
        assert_eq!(
            ep.listen(SocketAddr::new(v4(11), 8081), 4),
            Err(Error::InvalidArgument.into())
        );
        assert_eq!(
            ep.listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8082), 4),
            Err(Error::InvalidArgument.into())
        );

        // Open: matching local allowed; non-matching rejected.
        let id = ep
            .connect(10, SocketAddr::new(v4(10), 40000), SocketAddr::new(v4(20), 80))
            .unwrap();
        assert_eq!(
            ep.connect(10, SocketAddr::new(v4(11), 40001), SocketAddr::new(v4(20), 80)),
            Err(EndpointError::InvalidAddress)
        );

        // Route: source matching local allowed; wrong source rejected.
        let sr = SourceRoute::new(&[Ipv4Addr::new(10, 0, 0, 99)], false).unwrap();
        let opts = OutgoingIpv4Options {
            source_route: Some(sr),
            ..OutgoingIpv4Options::default()
        };
        assert!(
            ep.connect_with_ipv4_options(
                20,
                SocketAddr::new(v4(10), 40002),
                SocketAddr::new(v4(20), 80),
                opts,
            )
            .is_ok()
        );
        assert_eq!(
            ep.connect_with_ipv4_options(
                20,
                SocketAddr::new(v4(11), 40003),
                SocketAddr::new(v4(20), 80),
                opts,
            ),
            Err(EndpointError::InvalidAddress)
        );
        let _ = id;

        // Incoming: matching destination accepted; wrong destination dropped with AddressPolicy.
        let mut syn_bytes = [0u8; 64];
        let hdr = Header {
            source_port: 55555,
            destination_port: 8080,
            sequence: 1000,
            acknowledgment: 0,
            flags: SYN,
            window: 32_768,
            urgent_pointer: 0,
        };
        let ip_wrong = IpMetadata {
            source: v4(20),
            destination: v4(11),
        };
        let n = wire::encode(ip_wrong, hdr, &[], &[], &mut syn_bytes).unwrap();
        let before = ep.drop_counts().get(DropReason::AddressPolicy);
        assert_eq!(
            ep.input(30, ip_wrong, &syn_bytes[..n]).unwrap(),
            InputDisposition::Dropped
        );
        assert_eq!(ep.drop_counts().get(DropReason::AddressPolicy), before + 1);

        let ip_ok = IpMetadata {
            source: v4(20),
            destination: v4(10),
        };
        let n = wire::encode(ip_ok, hdr, &[], &[], &mut syn_bytes).unwrap();
        assert_eq!(
            ep.input(30, ip_ok, &syn_bytes[..n]).unwrap(),
            InputDisposition::Processed
        );

        // IPv6 Endpoint::for_local_address
        let mut ep6 = Endpoint::for_local_address(test_config(), [4; 32], 0, v6(10)).unwrap();
        assert!(ep6.listen(SocketAddr::new(v6(10), 8080), 4).is_ok());
        assert_eq!(
            ep6.listen(SocketAddr::new(v6(11), 8081), 4),
            Err(Error::InvalidArgument.into())
        );
        assert!(
            ep6.connect(10, SocketAddr::new(v6(10), 40000), SocketAddr::new(v6(20), 80))
                .is_ok()
        );
        assert_eq!(
            ep6.connect(10, SocketAddr::new(v6(11), 40001), SocketAddr::new(v6(20), 80)),
            Err(EndpointError::InvalidAddress)
        );
    }

    #[test]
    fn predicted_ingress_differential_matches_ingress_admission() {
        // Run two identical server endpoints: `fast` takes `input_with_metadata` (which hits
        // `predicted_plain_input` -> `input_predicted`), while `slow` forces `ingress_admission`
        // + `input_admitted`.
        let allow = Rc::new(CoreCell::new(true));
        let allow_fast = Rc::clone(&allow);
        let allow_slow = Rc::clone(&allow);

        let mut cfg = test_config();
        cfg.reuse_time_wait = true;
        let mut client_f = Endpoint::for_local_address(cfg.clone(), [10; 32], 0, v4(1)).unwrap();
        let mut client_s = Endpoint::for_local_address(cfg.clone(), [10; 32], 0, v4(1)).unwrap();
        let mut srv_f = Endpoint::new(cfg.clone(), [20; 32], 0, move |req| {
            allow_fast.get()
                && match req {
                    AddressValidation::Bind { local } | AddressValidation::Open { local, .. } => {
                        local == v4(2)
                    }
                    AddressValidation::Incoming { destination, .. } => destination == v4(2),
                    AddressValidation::Route { source, .. } => source == v4(2),
                }
        })
        .unwrap();
        let mut srv_s = Endpoint::new(cfg, [20; 32], 0, move |req| {
            allow_slow.get()
                && match req {
                    AddressValidation::Bind { local } | AddressValidation::Open { local, .. } => {
                        local == v4(2)
                    }
                    AddressValidation::Incoming { destination, .. } => destination == v4(2),
                    AddressValidation::Route { source, .. } => source == v4(2),
                }
        })
        .unwrap();

        let lf = srv_f.listen(SocketAddr::new(v4(2), 80), 8).unwrap();
        let ls = srv_s.listen(SocketAddr::new(v4(2), 80), 8).unwrap();

        // Open 3 flows whose (local ^ remote) % 32 all collide into the SAME TupleTable hint set!
        // 80 ^ 40000, 80 ^ 40032, 80 ^ 40064 all have identical low 5 bits.
        let ports = [40000u16, 40032u16, 40064u16];
        let mut flows_f = Vec::new();
        let mut flows_s = Vec::new();
        let mut now = 1_000u64;
        for &p in &ports {
            let mut n1 = now;
            let mut n2 = now;
            let (cf, sf) = establish_pair(
                &mut client_f,
                &mut srv_f,
                lf,
                SocketAddr::new(v4(1), p),
                SocketAddr::new(v4(2), 80),
                &mut n1,
            );
            let (cs, ss) = establish_pair(
                &mut client_s,
                &mut srv_s,
                ls,
                SocketAddr::new(v4(1), p),
                SocketAddr::new(v4(2), 80),
                &mut n2,
            );
            now = n1;
            flows_f.push((cf, sf));
            flows_s.push((cs, ss));
        }

        let assert_same_server = |f: &mut Endpoint, s: &mut Endpoint, at: Instant, label: &str| {
            assert_eq!(f.checksum_errors(), s.checksum_errors(), "csum {label}");
            for reason in [
                DropReason::AddressPolicy,
                DropReason::TcpCsum,
                DropReason::PktTooSmall,
                DropReason::TcpInvalidOption,
                DropReason::TcpClose,
                DropReason::IpSourceRouteRefused,
            ] {
                assert_eq!(
                    f.drop_counts().get(reason),
                    s.drop_counts().get(reason),
                    "drop {reason:?} {label}"
                );
            }
            let pf = drain_endpoint(f, at);
            let ps = drain_endpoint(s, at);
            assert_eq!(pf, ps, "wire {label}");
        };

        // 1. Plain IPv4 data across all 3 hint-colliding flows (warms hints & triggers evictions).
        for round in 0..4 {
            for idx in 0..3 {
                now += 50;
                let msg = alloc::format!("round-{round}-flow-{idx}");
                client_f.write(flows_f[idx].0, msg.as_bytes()).unwrap();
                client_s.write(flows_s[idx].0, msg.as_bytes()).unwrap();
                let pkts_f = drain_endpoint(&mut client_f, now);
                let pkts_s = drain_endpoint(&mut client_s, now);
                assert_eq!(pkts_f, pkts_s);
                for (pkt, raw) in &pkts_f {
                    // Ancillary on/off: alternate software rx timestamp & GRO metadata.
                    let meta = if round % 2 == 1 {
                        crate::RxPacketMetadata {
                            timestamps: RxPacketTimestamps {
                                software: Some(crate::RxTimestamp {
                                    value: now + 1,
                                    clock: crate::TimestampClock::CallerTicks(
                                        srv_f.config.connection.timebase,
                                    ),
                                }),
                                hardware: None,
                            },
                            tcp_segment_size: core::num::NonZeroU16::new(msg.len() as u16),
                            tcp_checksum_verified: false,
                        }
                    } else {
                        crate::RxPacketMetadata::default()
                    };
                    // Verify hint predicts the active flow on repeated packets.
                    if round >= 1 && idx == 0 {
                        let pred = srv_f.predicted_plain_input(pkt.ip, None, raw);
                        assert!(pred.is_some() || srv_f.tuples.predicted_ipv4(
                            Ipv4Addr::new(10, 0, 0, 2),
                            Ipv4Addr::new(10, 0, 0, 1),
                            Ipv4Flow::wire_ports(80, ports[idx]),
                        ).is_none());
                    }
                    let df = srv_f
                        .input_with_metadata(now + 5, pkt.ip, pkt.ecn, Ipv4Options::default(), raw, meta)
                        .unwrap();
                    let ds = input_forced_unpredicted(
                        &mut srv_s,
                        now + 5,
                        pkt.ip,
                        pkt.ecn,
                        Ipv4Options::default(),
                        raw,
                        meta,
                    )
                    .unwrap();
                    assert_eq!(df, ds, "disp round={round} idx={idx}");
                    assert_same_server(&mut srv_f, &mut srv_s, now + 5, "plain_data");
                }
                let mut bf = [0u8; 64];
                let mut bs = [0u8; 64];
                let rf = srv_f.read(flows_f[idx].1, &mut bf).unwrap();
                let rs = srv_s.read(flows_s[idx].1, &mut bs).unwrap();
                assert_eq!(&bf[..rf], &bs[..rs]);
            }
        }

        // 2. IPv4 options (source route refused when ipv4_options_enabled == false).
        now += 100;
        client_f.write(flows_f[0].0, b"with-lsrr").unwrap();
        client_s.write(flows_s[0].0, b"with-lsrr").unwrap();
        let pkts = drain_endpoint(&mut client_f, now);
        let _ = drain_endpoint(&mut client_s, now);
        let lsrr_wire = [131u8, 7, 8, 10, 0, 0, 99, 0];
        let lsrr_opts = Ipv4Options::parse(&lsrr_wire, true).unwrap();
        // Ensure prediction is bypassed when options are non-empty.
        assert!(srv_f.predicted_plain_input(pkts[0].0.ip, Some(&lsrr_opts), &pkts[0].1).is_none());
        let df = srv_f
            .input_with_metadata(now + 5, pkts[0].0.ip, 0, lsrr_opts, &pkts[0].1, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 5,
            pkts[0].0.ip,
            0,
            lsrr_opts,
            &pkts[0].1,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, InputDisposition::Dropped);
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 5, "lsrr_refused");

        // 3. Callback AddressPolicy dynamically denies while flow 0 is predicted!
        // First warm flow 0 hint with a valid packet, then flip callback to false.
        let df = srv_f
            .input_with_metadata(now + 10, pkts[0].0.ip, 0, Ipv4Options::default(), &pkts[0].1, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 10,
            pkts[0].0.ip,
            0,
            Ipv4Options::default(),
            &pkts[0].1,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, ds);
        assert!(srv_f.predicted_plain_input(pkts[0].0.ip, None, &pkts[0].1).is_some());
        allow.set(false);
        let df = srv_f
            .input_with_metadata(now + 15, pkts[0].0.ip, 0, Ipv4Options::default(), &pkts[0].1, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 15,
            pkts[0].0.ip,
            0,
            Ipv4Options::default(),
            &pkts[0].1,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, InputDisposition::Dropped);
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 15, "policy_denied");
        allow.set(true);

        // 4. Bad checksum on a predicted flow.
        let mut bad_csum = pkts[0].1.clone();
        bad_csum[16] ^= 0xff;
        let df = srv_f
            .input_with_metadata(now + 20, pkts[0].0.ip, 0, Ipv4Options::default(), &bad_csum, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 20,
            pkts[0].0.ip,
            0,
            Ipv4Options::default(),
            &bad_csum,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, InputDisposition::Dropped);
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 20, "bad_csum");

        // 5. SYN on existing flow must miss prediction (`bytes[13] & SYN != 0`).
        let mut syn_pkt = [0u8; 64];
        let syn_hdr = Header {
            source_port: ports[0],
            destination_port: 80,
            sequence: 99999,
            acknowledgment: 0,
            flags: SYN,
            window: 32_768,
            urgent_pointer: 0,
        };
        let n = wire::encode(pkts[0].0.ip, syn_hdr, &[], &[], &mut syn_pkt).unwrap();
        assert!(srv_f.predicted_plain_input(pkts[0].0.ip, None, &syn_pkt[..n]).is_none());
        let df = srv_f
            .input_with_metadata(now + 25, pkts[0].0.ip, 0, Ipv4Options::default(), &syn_pkt[..n], Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 25,
            pkts[0].0.ip,
            0,
            Ipv4Options::default(),
            &syn_pkt[..n],
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 25, "syn_on_established");

        // 6. Reserved owner on predicted flow returns OutputReserved identically.
        srv_f.enable_output_reservations().unwrap();
        srv_s.enable_output_reservations().unwrap();
        srv_f.write(flows_f[0].1, b"reserve-me").unwrap();
        srv_s.write(flows_s[0].1, b"reserve-me").unwrap();
        let mut out_f = [0u8; 2048];
        let mut out_s = [0u8; 2048];
        let (_, att_f) = srv_f.poll_reserved_transmit(now + 30, &mut out_f, 1).unwrap();
        let (_, att_s) = srv_s.poll_reserved_transmit(now + 30, &mut out_s, 1).unwrap();
        let att_f = att_f.unwrap();
        let att_s = att_s.unwrap();
        assert_eq!(
            srv_f.input_with_metadata(now + 35, pkts[0].0.ip, 0, Ipv4Options::default(), &pkts[0].1, Default::default()),
            Err(EndpointError::OutputReserved)
        );
        assert_eq!(
            input_forced_unpredicted(&mut srv_s, now + 35, pkts[0].0.ip, 0, Ipv4Options::default(), &pkts[0].1, Default::default()),
            Err(EndpointError::OutputReserved)
        );
        srv_f.accept_transmit(now + 35, att_f).unwrap();
        srv_s.accept_transmit(now + 35, att_s).unwrap();

        // 7. reset_pending on predicted flow returns Dropped(TcpClose) identically.
        srv_f.abort(flows_f[1].1).unwrap();
        srv_s.abort(flows_s[1].1).unwrap();
        client_f.write(flows_f[1].0, b"after-abort").unwrap();
        client_s.write(flows_s[1].0, b"after-abort").unwrap();
        let pkts1 = drain_endpoint(&mut client_f, now + 40);
        let _ = drain_endpoint(&mut client_s, now + 40);
        let df = srv_f
            .input_with_metadata(now + 45, pkts1[0].0.ip, 0, Ipv4Options::default(), &pkts1[0].1, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 45,
            pkts1[0].0.ip,
            0,
            Ipv4Options::default(),
            &pkts1[0].1,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, InputDisposition::Dropped);
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 45, "reset_pending");

        // 8. Deleted TupleTable entry: release flow 1 (after reset drained above -> Deleted entry),
        // verify predicted_plain_input returns None and lookup/input on flow 2 (same hint set!) still works.
        srv_f.release(flows_f[1].1).unwrap();
        srv_s.release(flows_s[1].1).unwrap();
        assert!(srv_f.predicted_plain_input(pkts1[0].0.ip, None, &pkts1[0].1).is_none());
        client_f.write(flows_f[2].0, b"after-delete").unwrap();
        client_s.write(flows_s[2].0, b"after-delete").unwrap();
        let pkts2 = drain_endpoint(&mut client_f, now + 50);
        let _ = drain_endpoint(&mut client_s, now + 50);
        let df = srv_f
            .input_with_metadata(now + 55, pkts2[0].0.ip, 0, Ipv4Options::default(), &pkts2[0].1, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 55,
            pkts2[0].0.ip,
            0,
            Ipv4Options::default(),
            &pkts2[0].1,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 55, "after_deleted_entry");

        // 9. TIME-WAIT slot on predicted flow (FIN handshake puts server flow 2 into TIME-WAIT).
        srv_f.shutdown(flows_f[2].1).unwrap();
        srv_s.shutdown(flows_s[2].1).unwrap();
        let fin_s = drain_endpoint(&mut srv_f, now + 60);
        let _ = drain_endpoint(&mut srv_s, now + 60);
        for (p, b) in &fin_s {
            client_f.input(now + 65, p.ip, b).unwrap();
            client_s.input(now + 65, p.ip, b).unwrap();
        }
        client_f.shutdown(flows_f[2].0).unwrap();
        client_s.shutdown(flows_s[2].0).unwrap();
        let fin_c = drain_endpoint(&mut client_f, now + 70);
        let _ = drain_endpoint(&mut client_s, now + 70);
        for (p, b) in &fin_c {
            let df = srv_f
                .input_with_metadata(now + 75, p.ip, 0, Ipv4Options::default(), b, Default::default())
                .unwrap();
            let ds = input_forced_unpredicted(
                &mut srv_s,
                now + 75,
                p.ip,
                0,
                Ipv4Options::default(),
                b,
                Default::default(),
            )
            .unwrap();
            assert_eq!(df, ds);
            assert_same_server(&mut srv_f, &mut srv_s, now + 75, "enter_time_wait");
        }
        assert_eq!(srv_f.state(flows_f[2].1).unwrap(), State::TimeWait);
        // Send a duplicate non-SYN segment to TIME-WAIT slot via predicted path vs slow path.
        let df = srv_f
            .input_with_metadata(now + 80, fin_c[0].0.ip, 0, Ipv4Options::default(), &fin_c[0].1, Default::default())
            .unwrap();
        let ds = input_forced_unpredicted(
            &mut srv_s,
            now + 80,
            fin_c[0].0.ip,
            0,
            Ipv4Options::default(),
            &fin_c[0].1,
            Default::default(),
        )
        .unwrap();
        assert_eq!(df, ds);
        assert_same_server(&mut srv_f, &mut srv_s, now + 80, "time_wait_dup");
    }
}

#[cfg(test)]
mod deferred_timer_model_tests {
    use super::*;
    use core::net::{Ipv4Addr, SocketAddrV4};

    fn addr(ip: u8, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, ip), port))
    }

    fn make_endpoint(seed: u8, now: Instant, delayed_ack_us: u64) -> Endpoint {
        let cfg = EndpointConfig {
            max_connections: 16,
            max_listeners: 4,
            max_time_wait: 16,
            connection: ConnectionConfig {
                delayed_ack_us,
                sack: true,
                rack: true,
                tlp: true,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        Endpoint::new(cfg, [seed; 32], now, |_| true).unwrap()
    }

    fn brute_force_connection_deadline(ep: &Endpoint) -> Option<(Instant, usize)> {
        ep.occupied
            .iter()
            .filter(|&index| !ep.is_output_reserved(ep.id(index)))
            .filter_map(|index| {
                ep.slots[index].as_ref()?.reference_deadline().map(|at| (at, index))
            })
            .min()
    }

    fn assert_timer_oracle(ep: &Endpoint, label: &str) {
        assert!(
            ep.timer_turn == TimerTurn::Outside,
            "{label}: unfinished timer turn"
        );
        let brute = brute_force_connection_deadline(ep);
        assert!(ep.deadlines.earliest_possible() <= brute.map_or(Instant::MAX, |(at, _)| at));
        assert_eq!(
            ep.deadlines.first(),
            brute,
            "{label}: published connection deadline"
        );

        // Public next_deadline() must stay within reference_next_deadline() bounds.
        let (earliest, latest) = ep.reference_next_deadline();
        let reported = ep.next_deadline();
        if ep.time_wait.len() == 0 {
            assert_eq!(reported, earliest, "{label}: exact next_deadline mismatch");
        } else {
            assert_eq!(
                reported.is_some(),
                earliest.is_some(),
                "{label}: next_deadline presence mismatch"
            );
            if let (Some(rep), Some(lo), Some(hi)) = (reported, earliest, latest) {
                assert!(
                    rep >= lo && rep <= hi,
                    "{label}: next_deadline={rep} outside [{lo}, {hi}]"
                );
            }
        }
    }

    fn drain_tx(ep: &mut Endpoint, now: Instant) -> Vec<(Transmit, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..64 {
            let polled = ep.poll_transmit(now, &mut buf, 16).unwrap();
            let Some(pkt) = polled.packet else {
                break;
            };
            out.push((pkt, buf[..pkt.len].to_vec()));
            if !polled.more_work {
                break;
            }
        }
        out
    }

    fn deliver(dst: &mut Endpoint, now: Instant, pkts: &[(Transmit, Vec<u8>)]) {
        for (pkt, bytes) in pkts {
            let _ = dst.input(now, pkt.ip, bytes).unwrap();
        }
    }

    fn open_pair(
        client: &mut Endpoint,
        server: &mut Endpoint,
        listener: ListenerId,
        port: u16,
        now: &mut Instant,
    ) -> (ConnectionId, ConnectionId) {
        let cid = client.connect(*now, addr(1, port), addr(2, 80)).unwrap();
        let syn = drain_tx(client, *now);
        *now += 10;
        deliver(server, *now, &syn);
        let synack = drain_tx(server, *now);
        *now += 10;
        deliver(client, *now, &synack);
        let ack = drain_tx(client, *now);
        *now += 10;
        deliver(server, *now, &ack);
        let sid = server.accept(listener).unwrap();
        assert_eq!(client.state(cid).unwrap(), State::Established);
        assert_eq!(server.state(sid).unwrap(), State::Established);
        (cid, sid)
    }

    #[test]
    fn interposed_timer_query_and_budget_observe_both_owners() {
        let mut now = 1_000;
        let mut a = make_endpoint(1, now, 40_000);
        let mut b = make_endpoint(2, now, 40_000);
        let listener = b.listen(addr(2, 80), 4).unwrap();
        let (one, _) = open_pair(&mut a, &mut b, listener, 40001, &mut now);
        let (two, _) = open_pair(&mut a, &mut b, listener, 40002, &mut now);
        a.advance_clock(now).unwrap();
        let keepalive = |idle_us| {
            Some(crate::KeepaliveConfig {
                idle_us,
                ..crate::KeepaliveConfig::default()
            })
        };
        Endpoint::with_stream_turn(
            &mut a,
            |ep| ep,
            |ep| {
                ep.with_owner_turn(one, |ep, _| {
                    ep.set_keepalive(one, keepalive(500)).unwrap();
                    assert_eq!(ep.deadlines.first(), None);
                    assert_eq!(ep.next_deadline(), Some(now + 500));
                    ep.with_owner_turn(two, |ep, _| {
                        ep.set_keepalive(two, keepalive(100)).unwrap();
                        assert_eq!(ep.next_deadline(), Some(now + 100));
                    });
                    ep.set_keepalive(one, None).unwrap();
                    assert_eq!(ep.next_deadline(), Some(now + 100));
                    ep.set_keepalive(one, keepalive(100)).unwrap();
                    assert!(ep.on_timeout(now + 100, 0).unwrap());
                    assert!(ep.on_timeout(now + 100, 1).unwrap());
                    assert!(!ep.on_timeout(now + 100, 1).unwrap());
                    ep.set_keepalive(one, keepalive(50)).unwrap();
                });
            },
        );
        assert_eq!(a.deadlines.first(), Some((now + 150, one.slot)));
    }

    #[test]
    fn write_and_delayed_ack_compete_across_queries_in_one_turn() {
        let mut now = 1_000;
        let mut a = make_endpoint(1, now, 40_000);
        let mut b = make_endpoint(2, now, 40_000);
        b.config.connection.adaptive_ack = false;
        let listener = b.listen(addr(2, 80), 4).unwrap();
        let (client, server) = open_pair(&mut a, &mut b, listener, 40001, &mut now);
        a.write(client, b"request").unwrap();
        let packets = drain_tx(&mut a, now);
        now += 10;
        deliver(&mut b, now, &packets);
        let ack = now + 40_000;
        assert_eq!(b.next_deadline(), Some(ack));
        b.set_user_timeout(server, 20_000).unwrap();
        Endpoint::with_stream_turn(
            &mut b,
            |ep| ep,
            |ep| {
                let payload = crate::Payload::from_vec(alloc::vec![42]);
                ep.write_shared(server, payload, false, false, None).unwrap();
                assert_eq!(ep.next_deadline(), Some(now + 20_000));
                ep.set_user_timeout(server, 40_000).unwrap();
                assert_eq!(ep.next_deadline(), Some(ack));
                ep.set_user_timeout(server, 60_000).unwrap();
                assert_eq!(ep.next_deadline(), Some(ack));
                ep.write(server, b"response").unwrap();
                assert_eq!(ep.next_deadline(), Some(ack));
                // Sending the response cancels the ACK that owned the minimum.
                assert_eq!(drain_tx(ep, now).len(), 1);
                let next = ep.next_deadline().unwrap();
                assert!(next > ack);
                assert_eq!(Some(next), ep.slot(server).unwrap().reference_deadline());
            },
        );
        assert_timer_oracle(&b, "after shared write, tie and ACK cancellation");
    }

    #[test]
    fn suspended_turn_cannot_publish_over_a_reused_slot() {
        let mut now = 1_000;
        let mut a = make_endpoint(1, now, 40_000);
        let mut b = make_endpoint(2, now, 40_000);
        let listener = b.listen(addr(2, 80), 4).unwrap();
        let (old, _) = open_pair(&mut a, &mut b, listener, 40001, &mut now);
        let (other, _) = open_pair(&mut a, &mut b, listener, 40002, &mut now);
        let expected = a.with_owner_turn(old, |ep, _| {
            let new = ep.with_owner_turn(other, |ep, _| {
                ep.abort(old).unwrap();
                drain_tx(ep, now);
                ep.release(old).unwrap();
                let new = ep.connect(now, addr(1, 40003), addr(2, 80)).unwrap();
                assert_eq!(new.slot, old.slot);
                assert_ne!(new.generation, old.generation);
                assert_eq!(drain_tx(ep, now).len(), 1);
                new
            });
            assert_eq!(ep.write(old, b"x"), Err(EndpointError::InvalidHandle));
            assert!(matches!(
                ep.read_with_state(old, &mut [0], None),
                Err(EndpointError::InvalidHandle)
            ));
            let due = ep.next_deadline().unwrap();
            assert!(due > now);
            (due, new.slot)
        });
        assert_eq!(a.deadlines.first(), Some(expected));
    }

    #[test]
    fn denied_read_and_write_publish_the_new_timestamp_tick() {
        for read in [true, false] {
            let mut now = 0;
            let mut a = make_endpoint(1, now, 40_000);
            let mut b = make_endpoint(2, now, 40_000);
            for ep in [&mut a, &mut b] {
                ep.config.connection.timestamps = true;
                ep.config.connection.timestamp_bytes_per_tick = 8;
                ep.config.connection.timestamp_granularity =
                    crate::TimestampGranularity::Milliseconds;
            }
            let listener = b.listen(addr(2, 80), 4).unwrap();
            let (id, _) = open_pair(&mut a, &mut b, listener, 40001, &mut now);
            a.write(id, &[1; 32]).unwrap();
            let mut out = [0; 2048];
            assert!(
                a.poll_transmit(1_000, &mut out, 1)
                    .unwrap()
                    .packet
                    .is_some()
            );
            assert_eq!(a.next_deadline(), Some(2_000));
            a.advance_clock(2_000).unwrap();
            if read {
                assert_eq!(a.read(id, &mut []), Err(Error::InvalidArgument.into()));
            } else {
                assert_eq!(
                    a.write_with_options_and_notsent_lowat(id, b"x", false, false, Some(1)),
                    Err(Error::WouldBlock.into())
                );
            }
            assert!(a.deadlines.first().unwrap().0 > 2_000);
            assert!(!a.on_timeout(2_000, 0).unwrap());
        }
    }

    // A read at a later clock than its connection's, after another
    // connection's push, ends as it does when the read refreshes the slot.
    #[test]
    fn read_after_quiet_clock_advance_matches_full_refresh() {
        let run = |refresh: bool| {
            let mut now = 1_000u64;
            let mut client = make_endpoint(1, now, 40_000);
            let mut server = make_endpoint(2, now, 40_000);
            let listener = server.listen(addr(2, 80), 8).unwrap();
            let (c1, s1) = open_pair(&mut client, &mut server, listener, 40001, &mut now);
            let (c2, s2) = open_pair(&mut client, &mut server, listener, 40002, &mut now);
            while server.next_event().is_some() {}
            client.write(c1, b"request-1").unwrap();
            client.write(c2, b"request-2").unwrap();
            let requests = drain_tx(&mut client, now);
            now += 10;
            deliver(&mut server, now, &requests);
            let mut first = [0u8; 64];
            let first = server
                .stream_io(s1)
                .unwrap()
                .read_with_wait(&mut first)
                .unwrap();
            server.write(s1, b"response-1").unwrap();
            now += 5;
            let pushed = drain_tx(&mut server, now);
            assert!(!pushed.is_empty());
            let connection = &server.slots[s2.slot].as_ref().unwrap().connection;
            assert!(!connection.at_time(server.now));
            assert!(connection.quiet_advance(server.now));
            assert_timer_oracle(&server, "before quiet read");
            let mut bytes = [0u8; 64];
            let (count, waiting) = server
                .stream_io(s2)
                .unwrap()
                .read_with_wait(&mut bytes)
                .unwrap();
            assert_timer_oracle(&server, "after quiet read");
            if refresh {
                server.refresh(s2.slot);
            }
            assert_timer_oracle(&server, "after read");
            let deadline = server.next_deadline();
            let events: Vec<_> = core::iter::from_fn(|| server.next_event()).collect();
            let due = deadline.unwrap();
            server.on_timeout(due, 8).unwrap();
            let later = drain_tx(&mut server, due);
            assert_timer_oracle(&server, "after timeout");
            (
                first,
                pushed,
                bytes[..count].to_vec(),
                waiting,
                deadline,
                events,
                later,
                server.next_deadline(),
            )
        };
        let fast = run(false);
        assert_eq!(fast.2, b"request-2");
        assert_eq!(fast, run(true));
    }

    #[test]
    fn published_deadline_after_reclaim_abort_close_timeout_and_query() {
        let mut now = 1_000u64;
        let mut client = make_endpoint(1, now, 40_000);
        let mut server = make_endpoint(2, now, 40_000);
        let listener = server.listen(addr(2, 80), 8).unwrap();

        let (c1, s1) = open_pair(&mut client, &mut server, listener, 40001, &mut now);
        let (c2, s2) = open_pair(&mut client, &mut server, listener, 40002, &mut now);
        let ka = Some(crate::KeepaliveConfig {
            idle_us: 5_000_000,
            interval_us: 1_000_000,
            probes: 2,
            ..crate::KeepaliveConfig::default()
        });
        client.set_keepalive(c1, ka).unwrap();
        client.set_keepalive(c2, ka).unwrap();

        assert_timer_oracle(&client, "after setting keepalive");
        let d = client.next_deadline();
        assert!(d.is_some());
        assert_timer_oracle(&client, "next_deadline");

        client.advance_clock(now).unwrap();
        client.write(c1, b"hello").unwrap();
        assert!(!client.on_timeout(now, 8).unwrap());
        assert!(client.deadlines.earliest_possible() > now);
        assert!(!client.on_timeout(now, 8).unwrap());
        assert_timer_oracle(&client, "same_clock_on_timeout");

        let data = drain_tx(&mut client, now);
        now += 10;
        deliver(&mut server, now, &data);
        assert_timer_oracle(&server, "published after input");
        let due = server.next_deadline().unwrap();
        server.advance_clock(due).unwrap();
        assert!(!server.on_timeout(due, 8).unwrap());
        assert_timer_oracle(&server, "due_on_timeout");
        let acks = drain_tx(&mut server, due);
        now = due + 10;
        deliver(&mut client, now, &acks);
        assert_timer_oracle(&client, "after_delayed_ack");

        client.write(c1, b"x").unwrap();
        client.abort(c1).unwrap();
        assert_timer_oracle(&client, "abort");
        let rsts = drain_tx(&mut client, now);
        client.release(c1).unwrap();
        assert_timer_oracle(&client, "reclaim_same_slot");
        deliver(&mut server, now + 5, &rsts);
        server.release(s1).unwrap();
        assert_timer_oracle(&server, "server_after_rst_release");

        now += 10;
        let (c3, s3) = open_pair(&mut client, &mut server, listener, 40003, &mut now);
        client.write(c3, b"keep-c3-deferred").unwrap();
        client.close(c2).unwrap();
        assert_timer_oracle(&client, "close_other_after_c3_write");
        client.write(c3, b"again").unwrap();
        client.abort(c2).unwrap();
        let pkts = drain_tx(&mut client, now);
        client.release(c2).unwrap();
        assert_timer_oracle(&client, "reclaim_other_after_c3_write");

        // Settled reads at the same clock, with and without a live output hint.
        now += 5;
        deliver(&mut server, now, &pkts);
        let mut rbuf = [0u8; 4];
        let n1 = server.read(s3, &mut rbuf).unwrap();
        assert_eq!(n1, 4);
        assert_timer_oracle(&server, "settled_read_1");
        let n2 = server.read(s3, &mut rbuf).unwrap();
        assert_eq!(n2, 4);
        assert_timer_oracle(&server, "settled_read_2");
        // Empty poll of a queued connection (e.g. corked partial write) clears output_checked;
        // a subsequent settled read re-checks and sets it back to true.
        server.set_cork(s3, true).unwrap();
        server.write(s3, b"x").unwrap();
        assert!(server.output.contains(s3.slot));
        let empty = drain_tx(&mut server, now);
        assert!(empty.is_empty());
        assert!(!server.slots[s3.slot].as_ref().unwrap().output_checked);
        let n3 = server.read(s3, &mut rbuf).unwrap();
        assert_eq!(n3, 4);
        assert!(server.slots[s3.slot].as_ref().unwrap().output_checked);
        assert_timer_oracle(&server, "settled_read_3_rechecked");
        let _ = s2;
    }

    #[test]
    fn endpoint_timers_differential_randomized_model() {
        let mut now = 10_000u64;
        let mut client = make_endpoint(11, now, 40_000);
        let mut server = make_endpoint(22, now, 40_000);
        let listener = server.listen(addr(2, 80), 16).unwrap();

        let mut next_port = 50_000u16;
        let mut pairs: Vec<(ConnectionId, ConnectionId)> = Vec::new();
        // Open 4 initial simultaneous connections with different timer profiles.
        for i in 0..4 {
            let (c, s) = open_pair(&mut client, &mut server, listener, next_port, &mut now);
            next_port += 1;
            if i % 2 == 0 {
                let ka = Some(crate::KeepaliveConfig {
                    idle_us: 2_000_000 + (i as u64) * 500_000,
                    interval_us: 500_000,
                    probes: 2,
                    ..crate::KeepaliveConfig::default()
                });
                client.set_keepalive(c, ka).unwrap();
                server.set_keepalive(s, ka).unwrap();
            }
            pairs.push((c, s));
        }
        assert_timer_oracle(&client, "init_client");
        assert_timer_oracle(&server, "init_server");

        let mut in_flight_c2s: VecDeque<(Instant, Transmit, Vec<u8>)> = VecDeque::new();
        let mut in_flight_s2c: VecDeque<(Instant, Transmit, Vec<u8>)> = VecDeque::new();
        let mut seed = 0xdead_beef_c0de_1234u64;
        let mut rng = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            seed
        };
        let payload = [0x5au8; 512];
        let mut rbuf = [0u8; 512];

        for step in 0..600 {
            let op = (rng() >> 16) % 16;
            match op {
                0..=3 => {
                    // Write on a random live connection (client or server).
                    if !pairs.is_empty() {
                        let idx = (rng() >> 24) as usize % pairs.len();
                        let len = 1 + ((rng() >> 32) as usize % 256);
                        let (ep, id) = if (rng() & 1) == 0 {
                            (&mut client, pairs[idx].0)
                        } else {
                            (&mut server, pairs[idx].1)
                        };
                        let _ = ep.write(id, &payload[..len]);
                    }
                }
                4..=6 => {
                    // Poll transmit and queue packets with occasional loss/reorder.
                    let c_pkts = drain_tx(&mut client, now);
                    for (pkt, bytes) in c_pkts {
                        let r = (rng() >> 24) % 10;
                        if r == 0 {
                            // Drop packet to exercise RTO / TLP / SACK / RACK!
                            continue;
                        }
                        let delay = if r == 1 { 8_000 } else { 1_000 };
                        in_flight_c2s.push_back((now + delay, pkt, bytes));
                    }
                    let s_pkts = drain_tx(&mut server, now);
                    for (pkt, bytes) in s_pkts {
                        let r = (rng() >> 24) % 10;
                        if r == 0 {
                            continue;
                        }
                        let delay = if r == 1 { 8_000 } else { 1_000 };
                        in_flight_s2c.push_back((now + delay, pkt, bytes));
                    }
                }
                7..=8 => {
                    // Deliver due in-flight packets.
                    let mut n = in_flight_c2s.len();
                    while n > 0 {
                        n -= 1;
                        let item = in_flight_c2s.pop_front().unwrap();
                        if item.0 <= now {
                            let _ = server.input(now, item.1.ip, &item.2);
                        } else {
                            in_flight_c2s.push_back(item);
                        }
                    }
                    let mut m = in_flight_s2c.len();
                    while m > 0 {
                        m -= 1;
                        let item = in_flight_s2c.pop_front().unwrap();
                        if item.0 <= now {
                            let _ = client.input(now, item.1.ip, &item.2);
                        } else {
                            in_flight_s2c.push_back(item);
                        }
                    }
                }
                9..=10 => {
                    // Read on a random connection (partial or full to test settled read path).
                    if !pairs.is_empty() {
                        let idx = (rng() >> 24) as usize % pairs.len();
                        let len = 1 + ((rng() >> 32) as usize % rbuf.len());
                        let (ep, id) = if (rng() & 1) == 0 {
                            (&mut client, pairs[idx].0)
                        } else {
                            (&mut server, pairs[idx].1)
                        };
                        let _ = ep.read(id, &mut rbuf[..len]);
                    }
                }
                11..=12 => {
                    // Advance time and run on_timeout with varied budgets (including same-clock fast path).
                    let next_c = client.next_deadline();
                    let next_s = server.next_deadline();
                    let earliest = next_c.into_iter().chain(next_s).min();
                    let delta = match (rng() >> 24) % 5 {
                        0 => 0, // Same-clock poll (hits timer lower bound)
                        1 => 1_000,
                        2 => earliest
                            .map(|t| t.saturating_sub(now).saturating_sub(1))
                            .unwrap_or(5_000)
                            .min(500_000),
                        3 => earliest
                            .map(|t| t.saturating_sub(now))
                            .unwrap_or(5_000)
                            .min(500_000),
                        _ => 25_000,
                    };
                    now = now.saturating_add(delta);
                    let budget = [0, 1, 2, 8][((rng() >> 32) as usize) % 4];
                    let _ = client.on_timeout(now, budget).unwrap();
                    let _ = server.on_timeout(now, budget).unwrap();
                    // Second same-clock poll to verify timer lower bound after on_timeout.
                    let _ = client.on_timeout(now, 4).unwrap();
                    let _ = server.on_timeout(now, 4).unwrap();
                }
                13 => {
                    // Mutate timer-affecting options (cork, keepalive, application timeout).
                    if !pairs.is_empty() {
                        let idx = (rng() >> 24) as usize % pairs.len();
                        let (ep, id) = if (rng() & 1) == 0 {
                            (&mut client, pairs[idx].0)
                        } else {
                            (&mut server, pairs[idx].1)
                        };
                        match (rng() >> 32) % 3 {
                            0 => {
                                let _ = ep.set_cork(id, (rng() & 2) != 0);
                            }
                            1 => {
                                let ka = ((rng() & 2) != 0).then_some(crate::KeepaliveConfig {
                                    idle_us: 1_500_000,
                                    interval_us: 500_000,
                                    probes: 2,
                                    ..crate::KeepaliveConfig::default()
                                });
                                let _ = ep.set_keepalive(id, ka);
                            }
                            _ => {
                                let t = ((rng() & 2) != 0).then_some(3_000_000);
                                let _ = ep.set_application_timeout(id, t);
                            }
                        }
                    }
                }
                14 => {
                    // Close / abort / release a random connection to test defer-then-reclaim/abort/close.
                    if pairs.len() > 2 {
                        let idx = (rng() >> 24) as usize % pairs.len();
                        let (cid, sid) = pairs.swap_remove(idx);
                        if (rng() & 1) == 0 {
                            let _ = client.abort(cid);
                            let pkts = drain_tx(&mut client, now);
                            deliver(&mut server, now, &pkts);
                            let _ = client.release(cid);
                            let _ = server.abort(sid);
                            let _ = drain_tx(&mut server, now);
                            let _ = server.release(sid);
                        } else {
                            // Graceful FIN exchange into TIME-WAIT + release.
                            let _ = client.shutdown(cid);
                            let _ = server.shutdown(sid);
                            for _ in 0..4 {
                                let p1 = drain_tx(&mut client, now);
                                deliver(&mut server, now, &p1);
                                let p2 = drain_tx(&mut server, now);
                                deliver(&mut client, now, &p2);
                            }
                            let _ = client.release(cid);
                            let _ = server.release(sid);
                        }
                    }
                }
                _ => {
                    // Open a fresh connection when below 6 live pairs (tests slot reuse!).
                    if pairs.len() < 6 {
                        let pair =
                            open_pair(&mut client, &mut server, listener, next_port, &mut now);
                        next_port = next_port.wrapping_add(1).max(10_000);
                        pairs.push(pair);
                    }
                }
            }

            // Reap any connections that closed due to timeout/R2/keepalive.
            pairs.retain(|&(cid, sid)| {
                let c_closed = client
                    .state(cid)
                    .is_ok_and(|s| matches!(s, State::Closed | State::TimeWait));
                let s_closed = server
                    .state(sid)
                    .is_ok_and(|s| matches!(s, State::Closed | State::TimeWait));
                if c_closed && s_closed {
                    let _ = client.release(cid);
                    let _ = server.release(sid);
                    false
                } else {
                    true
                }
            });

            // Verify brute-force timer oracle on BOTH endpoints after every single step!
            assert_timer_oracle(&client, &alloc::format!("step_{step}_client"));
            assert_timer_oracle(&server, &alloc::format!("step_{step}_server"));
        }
    }

    // D3 randomized lifecycle test: interleave copying writes (small, medium,
    // multi-chunk), shared-payload writes, ACKs, flush, local/remote abort
    // (RST), graceful close into TIME-WAIT, TIME-WAIT reuse, reclaim, and
    // mid-flight Endpoint::drop across multiple connections sharing one TxPool.
    // Verifies exact Budget balance after every step, zero leaked ChunkRefs
    // (`live() == 0`), and release of every shared Payload lease.
    #[test]
    fn tx_pool_d3_randomized_lifecycle_and_budget_balance() {
        use alloc::sync::Arc;
        use alloc::vec;
        use core::sync::atomic::{AtomicUsize, Ordering};
        use ntcp_buffer::Payload;

        let assert_budget_balance = |ep: &Endpoint, label: &str| {
            let slot_sum: usize = ep
                .slots
                .iter()
                .filter_map(|s| s.as_ref())
                .map(|s| s.connection.buffer_charge())
                .sum();
            assert_eq!(
                ep.buffer_bytes(),
                slot_sum + ep.tx_pool_bytes(),
                "budget mismatch at {label}: buffer_bytes={}, slot_sum={slot_sum}, tx_pool_bytes={}",
                ep.buffer_bytes(),
                ep.tx_pool_bytes(),
            );
            assert_eq!(
                ep.tx_pool_bytes(),
                ep.tx_pool.storage_bytes(),
                "tx_pool_charged drift at {label}"
            );
        };

        let mut seed: u64 = 0xD3_5EED_1234_ABCD;
        let mut rng = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let shared_leases_live = Arc::new(AtomicUsize::new(0));

        // Phase 0: full lifecycle ending with drain + reclaim -> live() == 0, buffer_bytes() == 0.
        // Phase 1: stop mid-flight with active chunks + shared payloads + TIME-WAIT and drop Endpoints.
        for phase in 0..2 {
            let mut cfg = EndpointConfig {
                max_connections: 24,
                max_listeners: 4,
                max_time_wait: 24,
                max_buffer_bytes: 512 * 1024,
                ..EndpointConfig::default()
            };
            cfg.connection.mss = 536;
            cfg.connection.send_capacity = 40 * 1024;
            cfg.connection.receive_capacity = 40 * 1024;
            cfg.connection.time_wait_us = 200_000;

            let mut client = Endpoint::new(cfg.clone(), [0x11; 32], 0, |_| true).unwrap();
            let mut server = Endpoint::new(cfg, [0x22; 32], 0, |_| true).unwrap();
            let server_addr = addr(2, 7000);
            let listener = server.listen(server_addr, 16).unwrap();

            let mut now = 1_000u64;
            let mut next_port = 20_000u16;
            let mut pairs: Vec<(ConnectionId, ConnectionId, u16)> = Vec::new();

            let try_open_pair = |client: &mut Endpoint,
                                 server: &mut Endpoint,
                                 port: u16,
                                 now: &mut u64|
             -> Option<(ConnectionId, ConnectionId, u16)> {
                let cid = client.connect(*now, addr(1, port), server_addr).ok()?;
                for _ in 0..4 {
                    let p1 = drain_tx(client, *now);
                    deliver(server, *now, &p1);
                    let p2 = drain_tx(server, *now);
                    deliver(client, *now, &p2);
                    *now += 100;
                }
                let sid = server.accept(listener).ok()?;
                Some((cid, sid, port))
            };

            for _ in 0..4 {
                let p = try_open_pair(&mut client, &mut server, next_port, &mut now).unwrap();
                next_port += 1;
                pairs.push(p);
            }

            let steps = if phase == 0 { 400 } else { 150 };
            let mut reused_ports: Vec<u16> = Vec::new();

            for step in 0..steps {
                now += 1_000 + (rng() % 50_000);
                let _ = client.on_timeout(now, 64);
                let _ = server.on_timeout(now, 64);

                let op = rng() % 14;
                match op {
                    0..=2 => {
                        // Copying write: small, medium, or multi-chunk (>16 KiB).
                        if !pairs.is_empty() {
                            let idx = (rng() >> 16) as usize % pairs.len();
                            let (cid, sid, _) = pairs[idx];
                            let len = match rng() % 3 {
                                0 => 1 + (rng() as usize % 64),
                                1 => 100 + (rng() as usize % 2000),
                                _ => 17_000 + (rng() as usize % 8_000),
                            };
                            let data = vec![(step & 0xff) as u8; len];
                            if (rng() & 1) == 0 {
                                let _ = client.write(cid, &data);
                            } else {
                                let _ = server.write(sid, &data);
                            }
                        }
                    }
                    3..=4 => {
                        // Shared-payload write with refcount tracking.
                        if !pairs.is_empty() {
                            let idx = (rng() >> 16) as usize % pairs.len();
                            let (cid, sid, _) = pairs[idx];
                            let len = 1 + (rng() as usize % 4096);
                            let counter = shared_leases_live.clone();
                            counter.fetch_add(1, Ordering::SeqCst);
                            let payload = Payload::from_vec(vec![0x5a; len]).with_release(
                                move || {
                                    counter.fetch_sub(1, Ordering::SeqCst);
                                },
                            );
                            if (rng() & 1) == 0 {
                                let _ = client.write_shared(cid, payload, true, false, None);
                            } else {
                                let _ = server.write_shared(sid, payload, true, false, None);
                            }
                        }
                    }
                    5 => {
                        // Flush unsent bytes on one side.
                        if !pairs.is_empty() {
                            let idx = (rng() >> 16) as usize % pairs.len();
                            let (cid, sid, _) = pairs[idx];
                            if (rng() & 1) == 0 {
                                let _ = client.flush(cid);
                            } else {
                                let _ = server.flush(sid);
                            }
                        }
                    }
                    6..=8 => {
                        // Exchange packets and read on both sides (delivering ACKs).
                        let p1 = drain_tx(&mut client, now);
                        // Occasionally drop one packet to exercise retransmit / partial ACK.
                        let deliver_p1 = if p1.len() > 2 && (rng() % 5) == 0 {
                            &p1[..p1.len() - 1]
                        } else {
                            &p1[..]
                        };
                        deliver(&mut server, now, deliver_p1);
                        let p2 = drain_tx(&mut server, now);
                        deliver(&mut client, now, &p2);
                        let mut sink = [0u8; 4096];
                        for &(cid, sid, _) in &pairs {
                            while client.read(cid, &mut sink).unwrap_or(0) > 0 {}
                            while server.read(sid, &mut sink).unwrap_or(0) > 0 {}
                        }
                        let p3 = drain_tx(&mut client, now);
                        deliver(&mut server, now, &p3);
                        let p4 = drain_tx(&mut server, now);
                        deliver(&mut client, now, &p4);
                    }
                    9 => {
                        // Local or peer abort (RST) + release.
                        if pairs.len() > 2 {
                            let idx = (rng() >> 16) as usize % pairs.len();
                            let (cid, sid, port) = pairs.swap_remove(idx);
                            if (rng() & 1) == 0 {
                                let _ = client.abort(cid);
                                let p1 = drain_tx(&mut client, now);
                                deliver(&mut server, now, &p1);
                            } else {
                                let _ = server.abort(sid);
                                let p2 = drain_tx(&mut server, now);
                                deliver(&mut client, now, &p2);
                            }
                            let _ = client.release(cid);
                            let _ = server.release(sid);
                            reused_ports.push(port);
                        }
                    }
                    10 => {
                        // Graceful FIN exchange into TIME-WAIT + release.
                        if pairs.len() > 2 {
                            let idx = (rng() >> 16) as usize % pairs.len();
                            let (cid, sid, port) = pairs.swap_remove(idx);
                            let _ = client.close(cid);
                            let _ = server.close(sid);
                            for _ in 0..4 {
                                let p1 = drain_tx(&mut client, now);
                                deliver(&mut server, now, &p1);
                                let p2 = drain_tx(&mut server, now);
                                deliver(&mut client, now, &p2);
                                now += 100;
                            }
                            let _ = client.release(cid);
                            let _ = server.release(sid);
                            reused_ports.push(port);
                        }
                    }
                    11 => {
                        // Advance past TIME-WAIT to reclaim expired records.
                        now += 250_000;
                        let _ = client.on_timeout(now, 64);
                        let _ = server.on_timeout(now, 64);
                    }
                    _ => {
                        // Open a new connection (reusing a TIME-WAIT/closed port when available).
                        if pairs.len() < 8 {
                            let port = reused_ports.pop().unwrap_or_else(|| {
                                let p = next_port;
                                next_port = next_port.wrapping_add(1).max(20_000);
                                p
                            });
                            if let Some(pair) =
                                try_open_pair(&mut client, &mut server, port, &mut now)
                            {
                                pairs.push(pair);
                            }
                        }
                    }
                }

                assert_budget_balance(&client, &alloc::format!("p{phase}_step{step}_client"));
                assert_budget_balance(&server, &alloc::format!("p{phase}_step{step}_server"));
            }

            if phase == 0 {
                // Abort/release every remaining connection, expire TIME-WAIT, and assert zero live chunks and zero budget.
                for (cid, sid, _) in pairs.drain(..) {
                    let _ = client.abort(cid);
                    let _ = server.abort(sid);
                }
                let p1 = drain_tx(&mut client, now);
                deliver(&mut server, now, &p1);
                let p2 = drain_tx(&mut server, now);
                deliver(&mut client, now, &p2);
                for slot in 0..client.slots.len() {
                    if client.slots[slot].is_some() {
                        let id = client.id(slot);
                        let _ = client.release(id);
                    }
                }
                for slot in 0..server.slots.len() {
                    if server.slots[slot].is_some() {
                        let id = server.id(slot);
                        let _ = server.release(id);
                    }
                }
                now += 1_000_000;
                let _ = client.on_timeout(now, 64);
                let _ = server.on_timeout(now, 64);
                let _ = drain_tx(&mut client, now);
                let _ = drain_tx(&mut server, now);
                now += 1_000_000;
                let _ = client.on_timeout(now, 64);
                let _ = server.on_timeout(now, 64);

                assert_eq!(client.tx_pool.live(), 0, "phase 0 client leaked TxPool chunks");
                assert_eq!(server.tx_pool.live(), 0, "phase 0 server leaked TxPool chunks");
                assert_eq!(client.tx_pool_bytes(), 0);
                assert_eq!(server.tx_pool_bytes(), 0);
                assert_eq!(client.buffer_bytes(), 0);
                assert_eq!(server.buffer_bytes(), 0);
                assert_eq!(shared_leases_live.load(Ordering::SeqCst), 0);
            } else {
                // Phase 1: deliberately drop both Endpoints mid-flight while chunks & shared payloads are queued.
                // Endpoint::drop + TxPool::drop + Connection::drop assert live() == 0 and no leaked ChunkRefs.
                drop(client);
                drop(server);
                assert_eq!(
                    shared_leases_live.load(Ordering::SeqCst),
                    0,
                    "phase 1 Endpoint::drop leaked shared Payload leases"
                );
            }
        }
    }

    #[test]
    fn enable_tx_chunk_source_injects_custom_source_and_refuses_active_endpoint() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        struct CountingSource {
            chunk_size: usize,
            allocated: alloc::sync::Arc<AtomicUsize>,
        }
        impl ntcp_buffer::TxChunkSource for CountingSource {
            fn chunk_size(&self) -> usize {
                self.chunk_size
            }
            fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> {
                self.allocated.fetch_add(1, Ordering::SeqCst);
                ntcp_buffer::TxChunk::try_heap(self.chunk_size)
            }
        }

        let allocated = alloc::sync::Arc::new(AtomicUsize::new(0));
        let mut a = Endpoint::new(EndpointConfig::default(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(EndpointConfig::default(), [2; 32], 0, |_| true).unwrap();
        a.enable_tx_chunk_source(Box::new(CountingSource {
            chunk_size: 4096,
            allocated: allocated.clone(),
        }))
        .unwrap();
        assert_eq!(a.tx_pool.chunk_size(), 4096);
        assert_eq!(a.tx_pool_bytes(), 0);

        let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
        let local: SocketAddr = "192.0.2.1:43001".parse().unwrap();
        let listener = b.listen(remote, 8).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        // Refused once a connection exists.
        assert_eq!(
            a.enable_tx_chunk_source(Box::new(CountingSource {
                chunk_size: 4096,
                allocated: allocated.clone(),
            })),
            Err(Error::InvalidState.into())
        );
        let mut out = [0u8; 2048];
        loop {
            let mut moved = false;
            while let Some(p) = a.poll_transmit(1, &mut out, 16).unwrap().packet {
                b.input(1, p.ip, &out[..p.len]).unwrap();
                moved = true;
            }
            while let Some(p) = b.poll_transmit(1, &mut out, 16).unwrap().packet {
                a.input(1, p.ip, &out[..p.len]).unwrap();
                moved = true;
            }
            if !moved {
                break;
            }
        }
        let _server = b.accept(listener).unwrap();
        a.write(client, &[0xAB; 1448]).unwrap();
        assert!(allocated.load(Ordering::SeqCst) >= 1);
        assert_eq!(a.tx_pool_bytes(), a.tx_pool.storage_bytes());
    }

    #[test]
    fn zero_copy_header_only_buffers_for_offer_fresh_and_poll_attempt_and_drop_capture() {
        let cfg = EndpointConfig::default();
        let mut a = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
        let mut b = Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap();
        let remote: SocketAddr = "192.0.2.2:8080".parse().unwrap();
        let local: SocketAddr = "192.0.2.1:43002".parse().unwrap();
        let listener = b.listen(remote, 8).unwrap();
        let client = a.connect(0, local, remote).unwrap();
        let mut wire = [0u8; 2048];
        loop {
            let mut moved = false;
            while let Some(p) = a.poll_transmit(1, &mut wire, 16).unwrap().packet {
                b.input(1, p.ip, &wire[..p.len]).unwrap();
                moved = true;
            }
            while let Some(p) = b.poll_transmit(1, &mut wire, 16).unwrap().packet {
                a.input(1, p.ip, &wire[..p.len]).unwrap();
                moved = true;
            }
            if !moved {
                break;
            }
        }
        let server = b.accept(listener).unwrap();
        a.enable_output_reservations_with_capacity(2).unwrap();

        // First verify software scatter-gather checksum with a 128-byte header-only
        // buffer: reassembling header + payload must pass peer `b.input` checksum check.
        let payload: Vec<u8> = (0..1448).map(|i| (i * 31) as u8).collect();
        a.write(client, &payload).unwrap();
        let mut small = [0u8; 128];
        let mut saw_payload = Vec::new();
        let mut assembled = Vec::new();
        let offered = a
            .offer_fresh_transmit(10, client, &mut small, 34, false, |frame| {
                let hdr_len = frame.header_len();
                assert_eq!(frame.payload_len(), 1448);
                assert_eq!(hdr_len, frame.packet().len - 1448);
                assert_eq!(frame.header_frame().len(), 34 + hdr_len);
                frame
                    .with_tx_packet(60, |tx| {
                        assert_eq!(tx.header.len(), 34 + hdr_len);
                        assembled.extend_from_slice(&tx.header[34..]);
                        for part in tx.payload {
                            saw_payload.extend_from_slice(part.bytes());
                            assembled.extend_from_slice(part.bytes());
                        }
                    })
                    .unwrap();
                // Simulate blocked device so FreshTransmit::drop captures dup'd parts!
                None
            })
            .unwrap();
        assert_eq!(saw_payload, payload);
        let FreshPoll::Reserved { attempt, .. } = offered else {
            panic!("expected Reserved on blocked offer");
        };
        let pkt_sw = *a.transmit_attempt_packet_ref(attempt).unwrap();
        assert_eq!(assembled.len(), pkt_sw.len);
        // Verify software scatter-gather checksum is valid end-to-end on peer `b`.
        b.input(10, pkt_sw.ip, &assembled).unwrap();
        let mut recv = [0u8; 1448];
        assert_eq!(b.read(server, &mut recv).unwrap(), 1448);
        assert_eq!(&recv[..], payload.as_slice());

        assert_eq!(
            a.transmit_attempt_resident_len(attempt),
            Some(pkt_sw.len - 1448)
        );
        // PreparedTransmit exposes the exact dup'd payload zero-copy.
        let prepared = a.prepare_transmit_submission(10, attempt).unwrap().unwrap();
        let captured = prepared.with_tx_parts(|parts| {
            let mut flat = Vec::new();
            for part in parts {
                flat.extend_from_slice(part.bytes());
            }
            flat
        });
        assert_eq!(captured, payload);
        drop(prepared);

        // Reject and re-poll via poll_transmit_attempt into a 64-byte header-only buffer.
        assert!(a.reject_unsubmitted(attempt).unwrap());
        let mut hdr_only = [0u8; 64];
        let (_, att2) = a
            .poll_transmit_attempt(11, &mut hdr_only, 8, Some(client))
            .unwrap();
        let att2 = att2.unwrap();
        let pkt2 = *a.transmit_attempt_packet_ref(att2).unwrap();
        let res2 = a.transmit_attempt_resident_len(att2).unwrap();
        assert_eq!(pkt2.len, res2 + 1448);
        let prepared = a.prepare_transmit_submission(11, att2).unwrap().unwrap();
        let captured2 = prepared.with_tx_parts(|parts| {
            let mut flat = Vec::new();
            for part in parts {
                flat.extend_from_slice(part.bytes());
            }
            flat
        });
        assert_eq!(captured2, payload);
        drop(prepared);

        // Also test `with_tx_packet` minimum-frame padding (`total < minimum`)
        // on a short payload, ensuring `Drop` capture still preserves exact header + parts.
        assert!(a.accept_transmit(12, att2).unwrap());
        // Deliver peer's delayed ACK so `a` has zero flight and immediately emits the 3-byte write.
        let _ = b.on_timeout(300_000, 16);
        while let Some(p) = b.poll_transmit(300_000, &mut wire, 16).unwrap().packet {
            a.input(300_000, p.ip, &wire[..p.len]).unwrap();
        }
        a.write(client, b"xyz").unwrap();
        let mut pad_buf = [0xEEu8; 128];
        let padded = a
            .offer_fresh_transmit(300_000, client, &mut pad_buf, 14, false, |frame| {
                let hdr_len = frame.header_len();
                assert_eq!(frame.payload_len(), 3);
                // Force `total < minimum` (14 + hdr_len + 3 < 96)
                frame
                    .with_tx_packet(96, |tx| {
                        assert_eq!(tx.header.len(), 96);
                        assert!(tx.payload.is_empty());
                        assert_eq!(
                            &tx.header[14 + hdr_len..14 + hdr_len + 3],
                            b"xyz"
                        );
                        assert!(tx.header[14 + hdr_len + 3..96].iter().all(|&b| b == 0));
                    })
                    .unwrap();
                None
            })
            .unwrap();
        let FreshPoll::Reserved {
            attempt: pad_att, ..
        } = padded
        else {
            panic!("expected Reserved on blocked padded offer");
        };
        let prepared = a
            .prepare_transmit_submission(300_000, pad_att)
            .unwrap()
            .unwrap();
        let pad_captured = prepared.with_tx_parts(|parts| {
            let mut flat = Vec::new();
            for part in parts {
                flat.extend_from_slice(part.bytes());
            }
            flat
        });
        assert_eq!(pad_captured, b"xyz");
        drop(prepared);

        // Dropping Endpoint while a reservation holds dup'd ChunkRefs must release
        // every ChunkRef cleanly (Endpoint::drop debug_assert_eq!(live(), 0)).
        drop(a);
    }
}

#[cfg(test)]
mod tuple_hint_tests {
    use super::*;
    use core::net::Ipv4Addr;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn flow(remote: u8, remote_port: u16) -> ScopedTuple {
        ScopedTuple::unscoped(Tuple {
            local: SocketAddr::new(IpAddr::V4(LOCAL), 80),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, remote)), remote_port),
        })
    }

    fn predicted(table: &TupleTable, tuple: ScopedTuple) -> Option<usize> {
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) =
            (tuple.tuple.local, tuple.tuple.remote)
        else {
            unreachable!()
        };
        let ports = Ipv4Flow::wire_ports(local.port(), remote.port());
        let by_ports = table.predicted_ipv4(*local.ip(), *remote.ip(), ports);
        assert_eq!(by_ports, table.predicted(tuple, &[]));
        by_ports
    }

    #[test]
    fn found_flow_is_predicted_and_unknown_flow_misses() {
        let mut table = TupleTable::new(256, 0x1234).unwrap();
        let a = flow(1, 40000);
        table.insert(7, a, 3).unwrap();
        assert_eq!(predicted(&table, a), Some(3));
        assert_eq!(table.find(7, a, &[]), Some(3));
        // Same ports, another peer address: must not match.
        assert_eq!(predicted(&table, flow(9, 40000)), None);
        assert_eq!(predicted(&table, flow(1, 40001)), None);
    }

    #[test]
    fn large_slot_indices_and_rss_hash_lookup_work_without_u16_truncation() {
        let mut table = TupleTable::new(256, 0x9e37_79b9).unwrap();
        let a = flow(1, 40000);
        let b = flow(2, 40000);
        let big_slot = 100_007usize;
        table.insert(1, a, big_slot).unwrap();
        table.insert(2, b, 5).unwrap();
        assert_eq!(predicted(&table, a), Some(big_slot));
        assert_eq!(table.find(1, a, &[]), Some(big_slot));
        let ports = Ipv4Flow::wire_ports(80, 40000);
        assert_eq!(
            table.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe),
            Some(5)
        );
        assert_eq!(
            table.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe),
            Some(5)
        );
        assert!(table.replace(2, b, 5, 9));
        assert_eq!(
            table.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe),
            Some(9)
        );
        table.remove(2, b, 9);
        assert_eq!(
            table.predicted_ipv4_with_hash(LOCAL, Ipv4Addr::new(10, 0, 0, 2), ports, 0xcafe_babe),
            None
        );
    }

    #[test]
    fn ports_32_apart_all_hit_in_4way_simd_table() {
        let mut table = TupleTable::new(256, 0x5555).unwrap();
        let flows = [40000, 40032, 40064].map(|port| flow(1, port));
        for (slot, tuple) in flows.iter().enumerate() {
            table.insert(slot * 5 + 1, *tuple, slot).unwrap();
            assert_eq!(table.find(slot * 5 + 1, *tuple, &[]), Some(slot));
        }
        for (slot, tuple) in flows.iter().enumerate() {
            assert_eq!(predicted(&table, *tuple), Some(slot));
        }
    }

    #[test]
    fn recycled_slot_is_verified_against_the_new_tuple() {
        let mut table = TupleTable::new(16, 0x7777).unwrap();
        let old = flow(1, 40000);
        table.insert(4, old, 2).unwrap();
        assert_eq!(table.find(4, old, &[]), Some(2));
        assert_eq!(predicted(&table, old), Some(2));
        table.remove(4, old, 2);
        assert_eq!(predicted(&table, old), None);
        assert_eq!(table.find(4, old, &[]), None);
        let new = flow(7, 40000);
        table.insert(4, new, 2).unwrap();
        assert_eq!(predicted(&table, new), Some(2));
        assert_eq!(predicted(&table, old), None);
        assert_eq!(table.find(4, old, &[]), None);
    }
}

// A connection keeps the receive memory its reads release charged, up to
// RECEIVE_FORWARD, for its next data, as Linux's sk_forward_alloc: the
// budget moves only by the growth that allocation does not cover, which
// the cap admitted, and all of it returns when the connection ends or is
// reclaimed.
#[cfg(test)]
mod receive_forward_tests {
    use super::*;
    use crate::connection::RECEIVE_FORWARD;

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

    fn flush(from: &mut Endpoint, to: &mut Endpoint, now: u64) -> bool {
        let mut moved = false;
        loop {
            let mut bytes = [0; 2048];
            let output = from.poll_transmit(now, &mut bytes, 16).unwrap();
            if let Some(packet) = output.packet {
                to.input(now, packet.ip, &bytes[..packet.len]).unwrap();
                moved = true;
            }
            if !output.more_work {
                return moved;
            }
        }
    }

    fn exchange(a: &mut Endpoint, b: &mut Endpoint, now: u64) {
        for _ in 0..256 {
            if !(flush(a, b, now) | flush(b, a, now)) {
                return;
            }
        }
        panic!("the endpoints did not settle");
    }

    const REMOTE: &str = "192.0.2.2:8080";

    // The server's pressure begins only at its cap, so that only the cap
    // limits it.
    fn endpoints(max_buffer_bytes: usize) -> (Endpoint, Endpoint, ListenerId) {
        let a = Endpoint::new(config(256 << 20), [1; 32], 0, |_| true).unwrap();
        let server = EndpointConfig {
            buffer_pressure_bytes: Some(max_buffer_bytes),
            ..config(max_buffer_bytes)
        };
        let mut b = Endpoint::new(server, [2; 32], 0, |_| true).unwrap();
        let listener = b.listen(REMOTE.parse().unwrap(), 16).unwrap();
        (a, b, listener)
    }

    fn connect(
        a: &mut Endpoint,
        b: &mut Endpoint,
        listener: ListenerId,
        port: u16,
    ) -> (ConnectionId, ConnectionId) {
        let local = SocketAddr::new("192.0.2.1".parse().unwrap(), port);
        let client = a.connect(0, local, REMOTE.parse().unwrap()).unwrap();
        exchange(a, b, 0);
        (client, b.accept(listener).unwrap())
    }

    fn forward(e: &Endpoint, id: ConnectionId) -> usize {
        e.slot(id).unwrap().connection.receive_forward()
    }

    fn storage(e: &Endpoint, id: ConnectionId) -> usize {
        e.slot(id).unwrap().connection.receive_queue().storage()
    }

    // The budget is what every connection is charged, each forward
    // allocation within its bound, and the TxPool.
    fn balanced(e: &Endpoint) {
        let slots = e.slots.iter().flatten();
        let charged: usize = slots.clone().map(|s| s.connection.buffer_charge()).sum();
        assert!(
            slots
                .clone()
                .all(|s| s.connection.receive_forward() <= RECEIVE_FORWARD)
        );
        assert_eq!(e.buffer_bytes(), charged + e.tx_pool_bytes());
    }

    fn read_all(e: &mut Endpoint, id: ConnectionId) -> usize {
        let mut total = 0;
        let mut out = [0; 4096];
        while let Ok(n) = e.read(id, &mut out) {
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    }

    // One request the server reads: the bytes the server's budget moved.
    fn request(
        a: &mut Endpoint,
        b: &mut Endpoint,
        ids: (ConnectionId, ConnectionId),
        len: usize,
    ) -> isize {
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
        let (mut a, mut b, listener) = endpoints(256 << 20);
        let ids = connect(&mut a, &mut b, listener, 40000);
        let open = b.buffer_bytes();
        // The first request's frame is charged; its read keeps it as the
        // forward allocation, which every later one of its size fits.
        assert!(request(&mut a, &mut b, ids, 100) > 0);
        assert_eq!(b.buffer_bytes(), open + forward(&b, ids.1));
        assert!(forward(&b, ids.1) != 0);
        for _ in 0..8 {
            assert_eq!(request(&mut a, &mut b, ids, 100), 0);
        }
        // Unread bulk data grows the queue past it: the budget takes
        // exactly the growth it does not cover.
        let (held, kept, before) = (storage(&b, ids.1), forward(&b, ids.1), b.buffer_bytes());
        assert_eq!(a.write(ids.0, &[2; 30000]), Ok(30000));
        exchange(&mut a, &mut b, 0);
        balanced(&b);
        let grown = storage(&b, ids.1) - held;
        assert!(grown > kept + RECEIVE_FORWARD);
        assert_eq!(forward(&b, ids.1), 0);
        assert_eq!(b.buffer_bytes(), before + grown - kept);
        // Reading it returns all but one forward allocation.
        assert_eq!(read_all(&mut b, ids.1), 30000);
        exchange(&mut a, &mut b, 0);
        balanced(&b);
        assert_eq!(forward(&b, ids.1), RECEIVE_FORWARD);
        assert_eq!(
            b.buffer_bytes(),
            open + storage(&b, ids.1) + RECEIVE_FORWARD
        );
    }

    #[test]
    fn the_forward_allocation_is_room_and_the_cap_still_holds() {
        // Below either connection's receive memory limit.
        let cap = 16 << 10;
        let (mut a, mut b, listener) = endpoints(cap);
        let x = connect(&mut a, &mut b, listener, 40000);
        let y = connect(&mut a, &mut b, listener, 40001);
        request(&mut a, &mut b, x, 100);
        let kept = forward(&b, x.1);
        assert!(kept != 0);
        // Unread segments on y fill the budget until one is refused; the
        // budget never passes the cap.
        let drops = b.memory_counters().rcv_queue_drops;
        while b.memory_counters().rcv_queue_drops == drops {
            assert_eq!(a.write(y.0, &[5; 100]), Ok(100));
            exchange(&mut a, &mut b, 0);
            balanced(&b);
            assert!(b.buffer_bytes() <= cap);
        }
        // The room that refused y's segment does not change, and x's
        // segment of the same size is admitted by its forward allocation,
        // not forced in by a prune (tcp_try_rmem_schedule's slow path).
        let (room, prunes) = (b.buffer_room(), b.memory_counters().prune_called);
        assert_eq!(request(&mut a, &mut b, x, 100), 0);
        assert_eq!(b.buffer_room(), room);
        assert_eq!(b.memory_counters().prune_called, prunes);
        assert!(b.buffer_bytes() <= cap);
        assert_eq!(forward(&b, x.1), kept);
    }

    #[test]
    fn receive_admission_includes_the_entry_at_the_largest_representable_room() {
        let entry = crate::rx_queue::RX_ENTRY_TRUESIZE;
        for max in [u32::MAX as usize, usize::MAX] {
            assert!(Connection::receive_frame_fits(max, max - entry));
            assert!(!Connection::receive_frame_fits(max, max - entry + 1));
            assert!(!Connection::receive_frame_fits(max, max));
        }
    }

    #[test]
    fn unsettled_queue_growth_does_not_spend_forward_until_settlement() {
        let (mut a, mut b, listener) = endpoints(1 << 16);
        let ids = connect(&mut a, &mut b, listener, 40000);
        request(&mut a, &mut b, ids, 100);
        let kept = forward(&b, ids.1);
        let before = storage(&b, ids.1);
        assert_eq!(a.write(ids.0, &[1; 1000]), Ok(1000));
        let mut bytes = [0; 2048];
        let packet = a.poll_transmit(0, &mut bytes, 16).unwrap().packet.unwrap();
        let segment = wire::parse(packet.ip, &bytes[..packet.len]).unwrap();
        let c = &mut b.slots[ids.1.slot].as_mut().unwrap().connection;
        c.input_backed_no_metadata_in(&mut b.tx_pool, 0, 0, &segment, None)
            .unwrap();
        let growth = c.receive_queue().storage() - before;
        assert!(growth > kept);
        assert_eq!(c.receive_forward(), kept);
        let (old, new) = c.settle_receive_charge().unwrap();
        assert_eq!(new - old, growth - kept);
        assert_eq!(c.receive_forward(), 0);
        b.recharge(old, new);
        balanced(&b);
    }

    #[test]
    fn prepaid_frames_and_queue_overhead_track_shared_room() {
        let cap = 1 << 16;
        let (mut a, mut b, listener) = endpoints(cap);
        let ids = connect(&mut a, &mut b, listener, 40000);
        let frame = 1000;
        request(&mut a, &mut b, ids, frame);
        let kept = forward(&b, ids.1);
        assert!((frame..frame + crate::rx_queue::RX_ENTRY_TRUESIZE).contains(&kept));

        let limits = crate::BufferMemory {
            low: cap / 2,
            pressure: cap - 1,
            high: cap,
        };
        let group = crate::SharedBufferMemory::new(2, Some(limits), 1).unwrap();
        let mut other = Endpoint::new(config(cap), [3; 32], 0, |_| true).unwrap();
        b.share_buffer_memory(&group, 0).unwrap();
        other.share_buffer_memory(&group, 1).unwrap();
        other.set_embedding_charge(cap - group.buffer_bytes());
        assert!(b.memory_pressure());

        // The smaller segment's frame and entry both fit the prepaid charge.
        let prunes = b.memory_counters().prune_called;
        assert_eq!(request(&mut a, &mut b, ids, 100), 0);
        assert_eq!(b.memory_counters().prune_called, prunes);
        other.set_embedding_charge(0);
        assert!(!b.memory_pressure());
        assert_eq!(request(&mut a, &mut b, ids, frame), 0);
        assert_eq!(b.memory_counters().prune_called, prunes);

        // The original frame fits, but scheduling also checks its entry.
        // At the cap it goes through prune and empty-queue force, which
        // answers the peer with a zero window.
        other.set_embedding_charge(cap - group.buffer_bytes());
        assert_eq!(request(&mut a, &mut b, ids, frame), 0);
        assert_eq!(b.memory_counters().prune_called, prunes + 1);
    }

    #[test]
    fn ended_and_reclaimed_connections_return_their_forward_allocations() {
        let (mut a, mut b, listener) = endpoints(256 << 20);
        let pairs: Vec<_> = (0..8)
            .map(|i| connect(&mut a, &mut b, listener, 40000 + i))
            .collect();
        for &ids in &pairs {
            request(&mut a, &mut b, ids, 100 + 300 * (ids.1.slot % 4));
        }
        balanced(&b);
        let kept: usize = pairs.iter().map(|&(_, s)| forward(&b, s)).sum();
        assert!(kept != 0 && kept <= pairs.len() * RECEIVE_FORWARD);
        // An abort purges the server's storage with its forward allocation.
        let (_, aborted) = pairs[0];
        let (before, held) = (b.buffer_bytes(), forward(&b, aborted));
        assert!(held != 0);
        b.abort(aborted).unwrap();
        assert_eq!(forward(&b, aborted), 0);
        assert!(b.buffer_bytes() <= before - held);
        balanced(&b);
        // So does a reset from the peer.
        let (client, reset) = pairs[1];
        assert!(forward(&b, reset) != 0);
        a.abort(client).unwrap();
        exchange(&mut a, &mut b, 0);
        assert_eq!(b.state(reset), Ok(State::Closed));
        assert_eq!(forward(&b, reset), 0);
        balanced(&b);
        // Reclaiming every connection returns everything.
        for &(_, server) in &pairs {
            let _ = b.abort(server);
            b.release(server).unwrap();
        }
        exchange(&mut a, &mut b, 0);
        b.on_timeout(1 << 40, 64).unwrap();
        exchange(&mut a, &mut b, 1 << 40);
        assert!(pairs.iter().all(|&(_, s)| !b.connection_exists(s)));
        assert_eq!(b.buffer_bytes(), 0);
    }
}

#[cfg(test)]
mod route2_bulk_tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn bulk_config(timestamps: bool, pacing: Option<crate::PacingConfig>) -> EndpointConfig {
        let mut cfg = EndpointConfig {
            max_connections: 16,
            max_listeners: 4,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 256 * 1024,
                receive_capacity: 256 * 1024,
                timestamps,
                sack: true,
                rack: true,
                tlp: true,
                nagle: false,
                prr_pacing: false,
                pacing,
                initial_window: crate::InitialWindow::Iw10,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        cfg.connection.delayed_ack_us = 40_000;
        cfg
    }

    fn exchange_all(a: &mut Endpoint, b: &mut Endpoint, now: Instant) {
        let mut buf = [0u8; 2048];
        for _ in 0..64 {
            let mut moved = false;
            loop {
                let polled = a.poll_transmit(now, &mut buf, 16).unwrap();
                if let Some(pkt) = polled.packet {
                    b.input_with_traffic_class(
                        now,
                        pkt.ip,
                        (pkt.dscp << 2) | pkt.ecn,
                        &buf[..pkt.len],
                    )
                    .unwrap();
                    moved = true;
                }
                if !polled.more_work {
                    break;
                }
            }
            loop {
                let polled = b.poll_transmit(now, &mut buf, 16).unwrap();
                if let Some(pkt) = polled.packet {
                    a.input_with_traffic_class(
                        now,
                        pkt.ip,
                        (pkt.dscp << 2) | pkt.ecn,
                        &buf[..pkt.len],
                    )
                    .unwrap();
                    moved = true;
                }
                if !polled.more_work {
                    break;
                }
            }
            if !moved {
                break;
            }
        }
    }

    fn establish_pair(
        client_cfg: EndpointConfig,
        server_cfg: EndpointConfig,
        now: Instant,
    ) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
        let mut a = Endpoint::new(client_cfg, [1; 32], now, |_| true).unwrap();
        let mut b = Endpoint::new(server_cfg, [2; 32], now, |_| true).unwrap();
        let gso = crate::GsoLimits {
            max_bytes: 65_535,
            max_segments: 32,
        };
        a.enable_output_reservations_with_gso(4, gso).unwrap();
        b.enable_output_reservations_with_gso(4, gso).unwrap();
        let server_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), 9000);
        let client_addr = SocketAddr::new(IpAddr::V4(CLIENT_IP), 41000);
        let listener = b.listen(server_addr, 8).unwrap();
        let cid = a.connect(now, client_addr, server_addr).unwrap();
        exchange_all(&mut a, &mut b, now);
        let sid = b.accept(listener).unwrap();
        assert_eq!(a.state(cid), Ok(State::Established));
        assert_eq!(b.state(sid), Ok(State::Established));
        (a, b, cid, sid)
    }

    fn group_limits() -> crate::TransmitGroupLimits {
        crate::TransmitGroupLimits {
            max_bytes: 65_535,
            max_segments: 32,
            allow_psh: true,
            allow_cwr: true,
            allow_options: true,
        }
    }

    fn split_gso_to_wire(
        ip: IpMetadata,
        header: wire::Header,
        options: &[u8],
        payload: &[u8],
        seg_size: usize,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let total = payload.len();
        let segs = total.div_ceil(seg_size);
        for i in 0..segs {
            let start = i * seg_size;
            let end = (start + seg_size).min(total);
            let mut h = header;
            h.sequence = h.sequence.wrapping_add(start as u32);
            if i + 1 != segs {
                h.flags &= !(wire::PSH | wire::FIN);
            }
            if i != 0 {
                h.flags &= !wire::CWR;
            }
            let mut pkt = vec![0u8; 60 + (end - start)];
            let len = wire::encode(ip, h, options, &payload[start..end], &mut pkt).unwrap();
            pkt.truncate(len);
            out.push(pkt);
        }
        out
    }

    #[test]
    fn offer_fresh_transmit_group_encodes_header_frame_commits_and_rolls_back_on_refusal() {
        for timestamps in [false, true] {
            let now = 1_000_000;
            let (mut a, mut b, cid, sid) = establish_pair(
                bulk_config(timestamps, None),
                bulk_config(timestamps, None),
                now,
            );
            let mss = a.transport_info(cid).unwrap().mss as usize;
            let data: Vec<u8> = (0..mss * 6 + 321).map(|i| (i & 0xff) as u8).collect();
            assert_eq!(a.write(cid, &data), Ok(data.len()));

            let headroom = 34;
            let mut buf = [0u8; 128];
            let (_, snd_nxt_before, _, _, flight_before, _) = a.slots[cid.slot]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(now);

            // Refusal mutates ZERO TCP state.
            let refused = a
                .offer_fresh_transmit_group(
                    now + 10,
                    cid,
                    group_limits(),
                    &mut buf,
                    headroom,
                    true,
                    |_group| None,
                )
                .unwrap();
            assert!(matches!(refused, FreshGroupPoll::Unavailable));
            let (_, snd_nxt_after, _, _, flight_after, _) = a.slots[cid.slot]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(now + 10);
            assert_eq!(snd_nxt_after, snd_nxt_before);
            assert_eq!(flight_after, flight_before);

            // Acceptance writes zero-checksum TSO template header, exposes
            // `header_frame()` with headroom prefix, and borrows payload zero-copy.
            let mut captured_payload = Vec::new();
            let mut captured_hdr = None;
            let mut captured_opts = Vec::new();
            let mut captured_ip = None;
            let mut captured_seg_len = 0usize;
            let polled = a
                .offer_fresh_transmit_group(
                    now + 10,
                    cid,
                    group_limits(),
                    &mut buf,
                    headroom,
                    true,
                    |group| {
                        assert_eq!(group.owner(), cid);
                        let expected_hdr_len = if timestamps { 32 } else { 20 };
                        assert_eq!(group.header_len(), expected_hdr_len);
                        assert_eq!(group.segment_count(), 7);
                        assert_eq!(group.payload_len(), data.len());
                        assert_eq!(group.segment_payload_len(), mss);
                        // Zeroed TCP checksum field in TSO template header.
                        assert_eq!(&group.header_bytes()[16..18], &[0, 0]);
                        // Write synthetic L2+L3 headroom via `plain_encapsulation`.
                        {
                            let (ip_hdr, hr) = group.plain_encapsulation().unwrap();
                            assert_eq!(ip_hdr.tcp_len(), expected_hdr_len + data.len());
                            hr.fill(0xA5);
                        }
                        let frame = group.header_frame();
                        assert_eq!(frame.len(), headroom + expected_hdr_len);
                        assert!(frame[..headroom].iter().all(|&b| b == 0xA5));
                        assert_eq!(&frame[headroom..], group.header_bytes());

                        let view = group.view();
                        assert_eq!(view.payload_len, data.len());
                        assert_eq!(view.segment_count, 7);
                        captured_hdr = Some(view.header);
                        captured_opts = view.options.to_vec();
                        captured_ip = Some(view.packet.ip);
                        captured_seg_len = view.segment_payload_len;
                        group.with_tx_parts(|parts| {
                            for p in parts {
                                captured_payload.extend_from_slice(p.bytes());
                            }
                        });
                        Some(PhysicalReceipt {
                            ip_packet_len: (20 + expected_hdr_len + mss) as u32,
                            dont_fragment: true,
                        })
                    },
                )
                .unwrap();

            assert!(matches!(
                polled,
                FreshGroupPoll::Submitted {
                    more_work: true,
                    owner_drained: true,
                    segments: 7,
                    payload_bytes,
                } if payload_bytes == data.len()
            ));
            assert_eq!(captured_payload, data);
            let (_, _, _, _, flight, _) = a.slots[cid.slot]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(now + 10);
            assert_eq!(flight, data.len() as u32);

            // Segment the GSO aggregate onto the wire and deliver to peer `b`.
            let wire_pkts = split_gso_to_wire(
                captured_ip.unwrap(),
                captured_hdr.unwrap(),
                &captured_opts,
                &captured_payload,
                captured_seg_len,
            );
            assert_eq!(wire_pkts.len(), 7);
            for pkt in &wire_pkts {
                b.input(now + 20, captured_ip.unwrap(), pkt).unwrap();
            }
            let mut got = vec![0u8; data.len()];
            assert_eq!(b.read(sid, &mut got), Ok(data.len()));
            assert_eq!(got, data);

            exchange_all(&mut a, &mut b, now + 30);
            let (_, _, _, _, flight_done, _) = a.slots[cid.slot]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(now + 30);
            assert_eq!(flight_done, 0);
        }
    }

    #[test]
    fn paced_gso_sizes_burst_and_advances_pacing_deadline() {
        let now = 1_000_000;
        let pacing = crate::PacingConfig {
            rate_gain_percent: 120,
            max_burst_segments: 4,
            max_bytes_per_second: Some(1_000_000_000), // 1 GB/s -> 1 MB/ms quantum
            initial_window_burst: false,
        };
        let (mut a, mut b, cid, sid) = establish_pair(
            bulk_config(true, Some(pacing)),
            bulk_config(true, None),
            now,
        );
        // Prime an RTT sample and give cwnd room (IW10 = 10 MSS -> half_cwnd = 5).
        assert_eq!(a.write(cid, &[7u8; 64]), Ok(64));
        exchange_all(&mut a, &mut b, now + 500);
        let mut sink = [0u8; 64];
        assert_eq!(b.read(sid, &mut sink), Ok(64));
        exchange_all(&mut a, &mut b, now + 1_000);

        let mss = a.transport_info(cid).unwrap().mss as usize;
        let payload = vec![0x3Cu8; mss * 10];
        assert_eq!(a.write(cid, &payload), Ok(payload.len()));

        // Paced GSO caps burst to `max_burst_segments` (4) and sets pacing deadline.
        let mut hdr_buf = [0u8; 128];
        let mut offered_segs = 0usize;
        let send_time = now + 200_000;
        let polled = a
            .offer_fresh_transmit_group(
                send_time,
                cid,
                group_limits(),
                &mut hdr_buf,
                34,
                false,
                |group| {
                    offered_segs = group.segment_count();
                    Some(PhysicalReceipt {
                        ip_packet_len: (20 + group.header_len() + group.segment_payload_len())
                            as u32,
                        dont_fragment: true,
                    })
                },
            )
            .unwrap();
        assert!(matches!(polled, FreshGroupPoll::Submitted { segments: 4, .. }));
        assert_eq!(offered_segs, 4);
        let next_due = a.next_deadline().expect("pacing deadline armed");
        assert!(next_due > send_time);

        // Reserved GSO path also works with general pacing and collapsed O(1) commit.
        let resume = next_due;
        a.on_timeout(resume, 16).unwrap();
        let mut wire_buf = [0u8; 2048];
        let (_pt, attempt) = a
            .poll_reserved_transmit_for(resume, cid, &mut wire_buf, 16)
            .unwrap();
        let attempt = attempt.expect("paced GSO reservation");
        let group = a
            .prepare_transmit_group(attempt, group_limits())
            .unwrap()
            .expect("paced prepare_transmit_group");
        let view = a.transmit_group(group).unwrap();
        assert!(view.segment_count >= 2 && view.segment_count <= 4);
        assert!(a.accept_transmit_group(resume, group).unwrap());
    }

    #[test]
    fn lro_direct_append_backed_and_read_frames_with_state_zero_copy() {
        let now = 1_000_000;
        let (a, mut b, cid, sid) = establish_pair(
            bulk_config(true, None),
            bulk_config(true, None),
            now,
        );
        let mss = a.transport_info(cid).unwrap().mss as usize;
        // Craft a coalesced 4-segment HW LRO packet (no copy via append_backed).
        let lro_payload: Vec<u8> = (0..mss * 4).map(|i| ((i * 7) & 0xff) as u8).collect();
        let (_, seq, ack, ts_ecr, _, ts_val) = a.slots[cid.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now + 100);
        let ip = IpMetadata {
            source: IpAddr::V4(CLIENT_IP),
            destination: IpAddr::V4(SERVER_IP),
        };
        let hdr = wire::Header {
            source_port: 41000,
            destination_port: 9000,
            sequence: seq,
            acknowledgment: ack,
            flags: wire::ACK | wire::PSH,
            window: 65_535,
            urgent_pointer: 0,
        };
        let mut opt_buf = [0u8; 40];
        let opt_len = wire::write_options(
            &wire::Options {
                timestamps: Some((ts_val, ts_ecr)),
                ..wire::Options::default()
            },
            &mut opt_buf,
        );
        let mut raw = vec![0u8; 60 + lro_payload.len()];
        let pkt_len =
            wire::encode(ip, hdr, &opt_buf[..opt_len], &lro_payload, &mut raw).unwrap();
        raw.truncate(pkt_len);

        // Hold the raw bytes in a backed RxFrame and pass via `input_ipv4_tcp_with_hash`.
        let mut backing = Some(RxFrame::from_vec(raw));
        let tcp_ptr_len = {
            let f = backing.as_ref().unwrap();
            (f.as_ptr(), f.len())
        };
        // SAFETY: `backing` owns the buffer for the duration of `input_ipv4_tcp_with_hash`
        // (and when moved into `RxQueue`, its heap backing stays at the exact same address).
        let tcp_slice = unsafe { core::slice::from_raw_parts(tcp_ptr_len.0, tcp_ptr_len.1) };
        let meta = crate::RxPacketMetadata {
            tcp_checksum_verified: true,
            tcp_segment_size: core::num::NonZeroU16::new(mss as u16),
            ..Default::default()
        };
        let disp = b
            .input_ipv4_tcp_with_hash(
                now + 100,
                CLIENT_IP,
                SERVER_IP,
                0,
                0xdead_beef,
                tcp_slice,
                Some(&mut backing),
                meta,
            )
            .unwrap();
        assert_eq!(disp, InputDisposition::Processed);
        // Backed RxFrame was taken directly via `RxQueue::append_backed` (zero copy)!
        assert!(backing.is_none());

        // Pop the RxFrame zero-copy via `Endpoint::read_frames_with_state`.
        let mut out_frames: [Option<RxFrame>; 4] = [None, None, None, None];
        let read = b.read_frames_with_state(sid, &mut out_frames, None).unwrap();
        match read {
            StreamReadFrames::Read {
                state,
                available,
                reason,
                result,
            } => {
                assert_eq!(state, State::Established);
                assert_eq!(available, lro_payload.len());
                assert_eq!(reason, None);
                assert_eq!(result, Ok((1, lro_payload.len(), true)));
            }
            _ => panic!("expected StreamReadFrames::Read"),
        }
        let popped = out_frames[0].take().expect("popped frame");
        assert_eq!(&*popped, &lro_payload[..]);
        assert!(out_frames[1].is_none());
        // Follow-up read reports Empty.
        assert!(matches!(
            b.read_frames_with_state(sid, &mut out_frames, None).unwrap(),
            StreamReadFrames::Empty
        ));
    }

    #[test]
    fn input_batch_sw_gro_respects_ack_quick_flushes_on_psh_and_coalesces_bulk() {
        let now = 1_000_000;
        let mut server_cfg = bulk_config(true, None);
        server_cfg.connection.adaptive_ack = true;
        let (a, mut b, cid, sid) = establish_pair(bulk_config(true, None), server_cfg, now);
        let mss = a.transport_info(cid).unwrap().mss as usize;

        // Helper to build N consecutive in-order data segments with optional PSH on `psh_at`.
        let build_segs = |a: &Endpoint,
                          start_seq: u32,
                          count: usize,
                          psh_at: Option<usize>,
                          ts_val: u32|
         -> Vec<Vec<u8>> {
            let (_, _, ack, ts_ecr, _, _) = a.slots[cid.slot]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_snapshot(now + 100);
            let ip = IpMetadata {
                source: IpAddr::V4(CLIENT_IP),
                destination: IpAddr::V4(SERVER_IP),
            };
            let mut opt_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &wire::Options {
                    timestamps: Some((ts_val, ts_ecr)),
                    ..wire::Options::default()
                },
                &mut opt_buf,
            );
            (0..count)
                .map(|k| {
                    let payload = vec![(k as u8).wrapping_add(1); mss];
                    let flags = if psh_at == Some(k) {
                        wire::ACK | wire::PSH
                    } else {
                        wire::ACK
                    };
                    let hdr = wire::Header {
                        source_port: 41000,
                        destination_port: 9000,
                        sequence: start_seq.wrapping_add((k * mss) as u32),
                        acknowledgment: ack,
                        flags,
                        window: 65_535,
                        urgent_pointer: 0,
                    };
                    let mut raw = vec![0u8; 60 + mss];
                    let len =
                        wire::encode(ip, hdr, &opt_buf[..opt_len], &payload, &mut raw).unwrap();
                    raw.truncate(len);
                    raw
                })
                .collect()
        };

        let ip = IpMetadata {
            source: IpAddr::V4(CLIENT_IP),
            destination: IpAddr::V4(SERVER_IP),
        };
        let (_, base_seq, _, _, _, ts0) = a.slots[cid.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now + 100);

        // 1) With `ack_quick` active (fresh connection in slow start), 4 segments
        //    must coalesce at most 2 per run (2 runs -> gro_coalesced == 2).
        b.slots[sid.slot]
            .as_mut()
            .unwrap()
            .connection
            .batch_test_set_ack_quick(4);
        let pkts_quick = build_segs(&a, base_seq, 4, None, ts0);
        let mut batch_quick: Vec<BatchSegment<'_>> = pkts_quick
            .iter()
            .map(|p| BatchSegment {
                ip,
                traffic_class: 0,
                tcp: p,
                metadata: crate::RxPacketMetadata {
                    tcp_checksum_verified: true,
                    ..Default::default()
                },
                backing: None,
                rss_hash: 0x1234_5678,
            })
            .collect();
        let sum_quick = b.input_batch(now + 100, &mut batch_quick).unwrap();
        assert_eq!(sum_quick.processed, 4);
        assert_eq!(sum_quick.dropped, 0);
        assert_eq!(sum_quick.gro_coalesced, 2);

        // 2) Clear `ack_quick` (steady-state bulk): 6 segments with PSH on index 2
        //    must split into two GRO runs ([0..=2] flushing on PSH, and [3..=5]),
        //    yielding 2 + 2 = 4 coalesced segments and raising Signal::Pushed.
        b.slots[sid.slot]
            .as_mut()
            .unwrap()
            .connection
            .batch_test_set_ack_quick(0);
        let pkts_bulk = build_segs(&a, base_seq.wrapping_add((4 * mss) as u32), 6, Some(2), ts0);
        let mut batch_bulk: Vec<BatchSegment<'_>> = pkts_bulk
            .iter()
            .map(|p| BatchSegment {
                ip,
                traffic_class: 0,
                tcp: p,
                metadata: crate::RxPacketMetadata {
                    tcp_checksum_verified: true,
                    ..Default::default()
                },
                backing: None,
                rss_hash: 0x1234_5678,
            })
            .collect();
        let sum_bulk = b.input_batch(now + 200, &mut batch_bulk).unwrap();
        assert_eq!(sum_bulk.processed, 6);
        assert_eq!(sum_bulk.dropped, 0);
        assert_eq!(sum_bulk.gro_coalesced, 4);

        let mut all_rx = vec![0u8; mss * 10];
        assert_eq!(b.read(sid, &mut all_rx), Ok(mss * 10));
        // Verify exact byte integrity across both batches.
        for k in 0..4 {
            assert!(all_rx[k * mss..(k + 1) * mss].iter().all(|&x| x == (k as u8) + 1));
        }
        for k in 0..6 {
            let off = (4 + k) * mss;
            assert!(all_rx[off..off + mss].iter().all(|&x| x == (k as u8) + 1));
        }

        // 3) Backed zero-copy `RxFrame` SW GRO: 3 consecutive segments move their
        //    backed `RxFrame`s directly into `RxQueue` and pop cleanly via
        //    `read_frames_with_state` without copying.
        let pkts_backed = build_segs(&a, base_seq.wrapping_add((10 * mss) as u32), 3, Some(2), ts0);
        let mut backing_frames: Vec<Option<RxFrame>> = pkts_backed
            .into_iter()
            .map(|raw| Some(RxFrame::from_vec(raw)))
            .collect();
        let ptr_lens: Vec<(*const u8, usize)> = backing_frames
            .iter()
            .map(|opt| {
                let f = opt.as_ref().unwrap();
                (f.as_ptr(), f.len())
            })
            .collect();
        let mut batch_backed: Vec<BatchSegment<'_>> = backing_frames
            .iter_mut()
            .zip(ptr_lens.iter())
            .map(|(opt, &(ptr, len))| BatchSegment {
                ip,
                traffic_class: 0,
                // SAFETY: each `RxFrame` owns its Vec backing until moved into `RxQueue`.
                tcp: unsafe { core::slice::from_raw_parts(ptr, len) },
                metadata: crate::RxPacketMetadata {
                    tcp_checksum_verified: true,
                    ..Default::default()
                },
                backing: opt.take(),
                rss_hash: 0x1234_5678,
            })
            .collect();
        let sum_backed = b.input_batch(now + 300, &mut batch_backed).unwrap();
        assert_eq!(sum_backed.processed, 3);
        assert_eq!(sum_backed.dropped, 0);
        assert_eq!(sum_backed.gro_coalesced, 2);
        assert!(batch_backed.iter().all(|s| s.backing.is_none()));
        let mut popped: [Option<RxFrame>; 4] = [None, None, None, None];
        let rf = b.read_frames_with_state(sid, &mut popped, None).unwrap();
        match rf {
            StreamReadFrames::Read { result, .. } => {
                assert_eq!(result, Ok((3, 3 * mss, true)));
            }
            _ => panic!("expected Read"),
        }
        for k in 0..3 {
            let f = popped[k].take().unwrap();
            assert_eq!(f.len(), mss);
            assert!(f.iter().all(|&x| x == (k as u8) + 1));
        }
    }

    #[test]
    fn input_batch_pure_ack_compression_respects_hystart_and_window_updates() {
        let now = 1_000_000;
        let mut client_cfg = bulk_config(true, None);
        client_cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        let (mut a, b, cid, sid) = establish_pair(client_cfg, bulk_config(true, None), now);
        let mss = a.transport_info(cid).unwrap().mss as usize;
        // Put 8 full MSS segments into flight on `a`.
        let payload = vec![0x55u8; mss * 8];
        assert_eq!(a.write(cid, &payload), Ok(payload.len()));
        let mut wire_buf = [0u8; 2048];
        for _ in 0..8 {
            let polled = a.poll_transmit(now + 10, &mut wire_buf, 16).unwrap();
            assert!(polled.packet.is_some());
        }
        let (snd_una0, _, rcv_nxt0, _, _, ts_ecr) = a.slots[cid.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now + 10);
        let (_, _, _, _, _, ts_val) = b.slots[sid.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now + 50);
        let ip_b_to_a = IpMetadata {
            source: IpAddr::V4(SERVER_IP),
            destination: IpAddr::V4(CLIENT_IP),
        };
        let make_ack = |ack_num: u32, wnd: u16, ts: u32| -> Vec<u8> {
            let mut opt_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &wire::Options {
                    timestamps: Some((ts, ts_ecr)),
                    ..wire::Options::default()
                },
                &mut opt_buf,
            );
            let hdr = wire::Header {
                source_port: 9000,
                destination_port: 41000,
                sequence: rcv_nxt0,
                acknowledgment: ack_num,
                flags: wire::ACK,
                window: wnd,
                urgent_pointer: 0,
            };
            let mut raw = vec![0u8; 64];
            let len = wire::encode(ip_b_to_a, hdr, &opt_buf[..opt_len], &[], &mut raw).unwrap();
            raw.truncate(len);
            raw
        };

        // 1) In slow start / active HyStart++, pure ACKs MUST NOT be compressed.
        assert!(
            a.slots[cid.slot]
                .as_ref()
                .unwrap()
                .connection
                .batch_test_hystart_active()
        );
        let ss_acks = [
            make_ack(snd_una0.wrapping_add(mss as u32), 4096, ts_val),
            make_ack(snd_una0.wrapping_add((2 * mss) as u32), 4096, ts_val),
        ];
        let mut ss_batch: Vec<BatchSegment<'_>> = ss_acks
            .iter()
            .map(|p| BatchSegment {
                ip: ip_b_to_a,
                traffic_class: 0,
                tcp: p,
                metadata: crate::RxPacketMetadata {
                    tcp_checksum_verified: true,
                    ..Default::default()
                },
                backing: None,
                rss_hash: 0xabcd,
            })
            .collect();
        let sum_ss = a.input_batch(now + 100, &mut ss_batch).unwrap();
        assert_eq!(sum_ss.processed, 2);
        assert_eq!(sum_ss.acks_compressed, 0);

        // 2) Transition to congestion avoidance: 4 advancing ACKs with identical
        //    window compress 3 -> 1, while a 5th ACK with a different window
        //    breaks compression and runs separately!
        a.slots[cid.slot]
            .as_mut()
            .unwrap()
            .connection
            .batch_test_enter_ca();
        let ca_acks = [
            make_ack(snd_una0.wrapping_add((3 * mss) as u32), 4096, ts_val + 1),
            make_ack(snd_una0.wrapping_add((4 * mss) as u32), 4096, ts_val + 1),
            make_ack(snd_una0.wrapping_add((5 * mss) as u32), 4096, ts_val + 1),
            make_ack(snd_una0.wrapping_add((6 * mss) as u32), 4096, ts_val + 1),
            // Window update breaks compression!
            make_ack(snd_una0.wrapping_add((7 * mss) as u32), 8192, ts_val + 2),
            make_ack(snd_una0.wrapping_add((8 * mss) as u32), 8192, ts_val + 2),
        ];
        let mut ca_batch: Vec<BatchSegment<'_>> = ca_acks
            .iter()
            .map(|p| BatchSegment {
                ip: ip_b_to_a,
                traffic_class: 0,
                tcp: p,
                metadata: crate::RxPacketMetadata {
                    tcp_checksum_verified: true,
                    ..Default::default()
                },
                backing: None,
                rss_hash: 0xabcd,
            })
            .collect();
        let sum_ca = a.input_batch(now + 200, &mut ca_batch).unwrap();
        assert_eq!(sum_ca.processed, 6);
        assert_eq!(sum_ca.dropped, 0);
        // First 4 compress 3, last 2 compress 1 => 4 compressed total!
        assert_eq!(sum_ca.acks_compressed, 4);
        let (_, _, _, _, flight_done, _) = a.slots[cid.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now + 200);
        assert_eq!(flight_done, 0);
    }

    #[test]
    fn fast_path_egress_armed_counter_tracks_normal_path_and_arm_disarm_lifecycle() {
        let now = 1_000_000;
        let (mut a, mut b, cid, sid) = establish_pair(
            bulk_config(true, None),
            bulk_config(true, None),
            now,
        );
        // Normal path never arms RPC egress.
        assert_eq!(a.fast_path_egress_armed, 0);
        assert_eq!(b.fast_path_egress_armed, 0);
        assert_eq!(a.write(cid, b"hello"), Ok(5));
        exchange_all(&mut a, &mut b, now + 10);
        let mut out = [0u8; 16];
        assert_eq!(b.read(sid, &mut out), Ok(5));
        assert_eq!(a.fast_path_egress_armed, 0);
        assert_eq!(b.fast_path_egress_armed, 0);

        // Arming increments once; idempotent refresh preserves count; disarming/
        // invalidation/reclaim decrements back to 0.
        b.fast_path_set_egress(sid, 0, 1460);
        assert_eq!(b.fast_path_egress_armed, 1);
        b.fast_path_set_egress(sid, 0, 1460);
        assert_eq!(b.fast_path_egress_armed, 1);
        b.fast_path_set_egress(sid, crate::FAST_PATH_NONE_U16, 0);
        assert_eq!(b.fast_path_egress_armed, 0);

        b.fast_path_set_egress(sid, 1, 1460);
        assert_eq!(b.fast_path_egress_armed, 1);
        b.fast_path_invalidate_all();
        assert_eq!(b.fast_path_egress_armed, 0);
    }

    #[test]
    fn has_multi_segment_fresh_fast_bails_small_writes_and_passes_bulk_writes() {
        let now = 1_000_000;
        let (mut a, mut b, cid, sid) = establish_pair(
            bulk_config(true, None),
            bulk_config(true, None),
            now,
        );
        let mss = a.transport_info(cid).unwrap().mss as usize;
        // Idle connection (0 unsent): false.
        assert!(!a.has_multi_segment_fresh(cid));

        // 64 B small write (<= MSS): false, and offer_fresh_transmit_group bails Unavailable.
        assert_eq!(a.write(cid, &[0x42u8; 64]), Ok(64));
        assert!(!a.has_multi_segment_fresh(cid));
        let mut hdr_buf = [0u8; 128];
        let mut called = false;
        let polled = a
            .offer_fresh_transmit_group(
                now + 10,
                cid,
                group_limits(),
                &mut hdr_buf,
                34,
                false,
                |_| {
                    called = true;
                    None
                },
            )
            .unwrap();
        assert!(matches!(polled, FreshGroupPoll::Unavailable));
        assert!(!called);
        exchange_all(&mut a, &mut b, now + 20);
        let mut sink = vec![0u8; mss * 2];
        assert_eq!(b.read(sid, &mut sink), Ok(64));
        exchange_all(&mut a, &mut b, now + 30);

        // Exact 1 MSS write: still single segment -> false, bails Unavailable.
        let one_mss = vec![0x43u8; mss];
        assert_eq!(a.write(cid, &one_mss), Ok(mss));
        assert!(!a.has_multi_segment_fresh(cid));
        let polled = a
            .offer_fresh_transmit_group(
                now + 40,
                cid,
                group_limits(),
                &mut hdr_buf,
                34,
                false,
                |_| {
                    called = true;
                    None
                },
            )
            .unwrap();
        assert!(matches!(polled, FreshGroupPoll::Unavailable));
        assert!(!called);
        exchange_all(&mut a, &mut b, now + 50);
        assert_eq!(b.read(sid, &mut sink), Ok(mss));
        exchange_all(&mut a, &mut b, now + 60);

        // Multi-segment write (2 * MSS): true, and group offer submits 2 segments.
        let two_mss = vec![0x45u8; mss * 2];
        assert_eq!(a.write(cid, &two_mss), Ok(two_mss.len()));
        assert!(a.has_multi_segment_fresh(cid));
        let polled = a
            .offer_fresh_transmit_group(
                now + 70,
                cid,
                group_limits(),
                &mut hdr_buf,
                34,
                false,
                |group| {
                    assert_eq!(group.segment_count(), 2);
                    assert_eq!(group.payload_len(), mss * 2);
                    Some(PhysicalReceipt {
                        ip_packet_len: (20 + group.header_len() + group.segment_payload_len())
                            as u32,
                        dont_fragment: true,
                    })
                },
            )
            .unwrap();
        assert!(matches!(
            polled,
            FreshGroupPoll::Submitted { segments: 2, .. }
        ));
        assert!(!a.has_multi_segment_fresh(cid));
    }

    fn drain_all(ep: &mut Endpoint, now: Instant) -> Vec<(IpMetadata, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            let polled = ep.poll_transmit(now, &mut buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                out.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        out
    }

    #[test]
    fn pure_ack_compression_preserves_exact_first_causal_round_rtt_and_timers() {
        let now = 1_000_000u64;
        let mut cfg = bulk_config(true, None);
        cfg.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        cfg.connection.nagle = false;

        // Twin pairs: `a_batch` uses `Endpoint::input_batch` (pure-ACK compression),
        // `a_plain` delivers every pure ACK individually via `Endpoint::input`.
        let (mut a_batch, _b1, cid_b, _sid1) = establish_pair(cfg.clone(), bulk_config(true, None), now);
        let (mut a_plain, _b2, cid_p, _sid2) = establish_pair(cfg, bulk_config(true, None), now);
        a_batch.slots[cid_b.slot]
            .as_mut()
            .unwrap()
            .connection
            .batch_test_enter_ca();
        a_plain.slots[cid_p.slot]
            .as_mut()
            .unwrap()
            .connection
            .batch_test_enter_ca();

        let mss = a_batch.transport_info(cid_b).unwrap().mss as usize;
        let seg_payload = vec![0x61u8; mss];
        // Transmit 4 segments at STRICTLY DISTINCT departure timestamps
        // (100 us apart) so `ACK_0` carries a different RTT sample (2300 us)
        // than `ACK_3` (2000 us)!
        let mut t_tx = now + 10_000;
        let mut ack_edges_b = Vec::new();
        let mut ack_edges_p = Vec::new();
        for _ in 0..4 {
            assert_eq!(a_batch.write(cid_b, &seg_payload), Ok(mss));
            let tx_b = drain_all(&mut a_batch, t_tx);
            assert_eq!(tx_b.len(), 1);
            let h_b = wire::parse_unchecked(tx_b[0].0, &tx_b[0].1).unwrap();
            ack_edges_b.push((
                h_b.header.sequence.wrapping_add(mss as u32),
                h_b.options.timestamps.unwrap().0,
            ));

            assert_eq!(a_plain.write(cid_p, &seg_payload), Ok(mss));
            let tx_p = drain_all(&mut a_plain, t_tx);
            assert_eq!(tx_p.len(), 1);
            let h_p = wire::parse_unchecked(tx_p[0].0, &tx_p[0].1).unwrap();
            ack_edges_p.push((
                h_p.header.sequence.wrapping_add(mss as u32),
                h_p.options.timestamps.unwrap().0,
            ));
            t_tx += 100;
        }

        // Deliver all 4 pure ACKs in one batch at `now_ack = t_tx + 2_000`:
        // `ACK_0` must supply the exact 1st causal-round sample (`RttEstimator`),
        // while `ACK_1..ACK_3` compress cleanly and keep `Rack::min_rtt` & `Rack::rtt` exact!
        let now_ack = t_tx + 2_000;
        let ip_in = IpMetadata {
            source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let (_, _, rcv_b, ts_b, _, _) = a_batch.slots[cid_b.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now_ack);
        let (_, _, rcv_p, ts_p, _, _) = a_plain.slots[cid_p.slot]
            .as_ref()
            .unwrap()
            .connection
            .batch_test_snapshot(now_ack);

        let mut raw_b = Vec::new();
        for (k, &(ack_edge, tsecr)) in ack_edges_b.iter().enumerate() {
            let mut pkt = vec![0u8; 64];
            let mut opt_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &wire::Options {
                    timestamps: Some((ts_b.wrapping_add(k as u32 + 1), tsecr)),
                    ..Default::default()
                },
                &mut opt_buf,
            );
            let n = wire::encode(
                ip_in,
                wire::Header {
                    source_port: 9000,
                    destination_port: 41000,
                    sequence: rcv_b,
                    acknowledgment: ack_edge,
                    flags: wire::ACK,
                    window: 512,
                    urgent_pointer: 0,
                },
                &opt_buf[..opt_len],
                &[],
                &mut pkt,
            )
            .unwrap();
            pkt.truncate(n);
            raw_b.push(pkt);
        }
        let mut batch_segs: Vec<BatchSegment<'_>> = raw_b
            .iter()
            .map(|p| BatchSegment {
                ip: ip_in,
                traffic_class: 0,
                tcp: p.as_slice(),
                metadata: crate::RxPacketMetadata::default(),
                backing: None,
                rss_hash: 0x1234,
            })
            .collect();
        let sum = a_batch.input_batch(now_ack, &mut batch_segs).unwrap();
        assert_eq!(sum.processed, 4);
        assert_eq!(sum.acks_compressed, 2); // ACK_0 peeled for exact RTT, ACK_1..3 compressed!

        for (k, &(ack_edge, tsecr)) in ack_edges_p.iter().enumerate() {
            let mut pkt = vec![0u8; 64];
            let mut opt_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &wire::Options {
                    timestamps: Some((ts_p.wrapping_add(k as u32 + 1), tsecr)),
                    ..Default::default()
                },
                &mut opt_buf,
            );
            let n = wire::encode(
                ip_in,
                wire::Header {
                    source_port: 9000,
                    destination_port: 41000,
                    sequence: rcv_p,
                    acknowledgment: ack_edge,
                    flags: wire::ACK,
                    window: 512,
                    urgent_pointer: 0,
                },
                &opt_buf[..opt_len],
                &[],
                &mut pkt,
            )
            .unwrap();
            pkt.truncate(n);
            a_plain.input(now_ack, ip_in, &pkt).unwrap();
        }

        assert_eq!(
            a_batch.slots[cid_b.slot]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_rtt_state(),
            a_plain.slots[cid_p.slot]
                .as_ref()
                .unwrap()
                .connection
                .fast_path_test_rtt_state(),
            "pure-ACK compression must preserve exact RttEstimator and Rack RTT state"
        );
        assert_eq!(a_batch.next_deadline(), a_plain.next_deadline());
    }

    #[test]
    fn sw_gro_adaptive_ack_ato_and_hw_lro_backed_admission_match_normal_path() {
        let now = 1_000_000u64;
        let mut s_cfg = bulk_config(true, None);
        s_cfg.connection.adaptive_ack = true;
        s_cfg.connection.delayed_ack_us = 200_000;

        // Twin server pairs for SW GRO vs per-segment delivery while `ack_ato > ack_floor`.
        let (a1, mut b_gro, cid1, sid_gro) = establish_pair(bulk_config(true, None), s_cfg.clone(), now);
        let (_a2, mut b_plain, _cid2, sid_plain) = establish_pair(bulk_config(true, None), s_cfg.clone(), now);
        let mss = a1.transport_info(cid1).unwrap().mss as usize;
        // Raise both servers' `ack_ato` above `ack_floor` (40 ms) via a 25 ms gap,
        // and exhaust `ack_quick` so both are in steady adaptive delayed-ACK mode.
        let ip_c2s = IpMetadata {
            source: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            destination: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        };
        let mut seq_g = b_gro.slots[sid_gro.slot].as_ref().unwrap().connection.batch_rcv_nxt().0;
        let mut seq_p = b_plain.slots[sid_plain.slot].as_ref().unwrap().connection.batch_rcv_nxt().0;
        let (una_g, _, _, ts_g, _, _) = b_gro.slots[sid_gro.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
        let (una_p, _, _, ts_p, _, _) = b_plain.slots[sid_plain.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
        b_gro.slots[sid_gro.slot].as_mut().unwrap().connection.batch_test_set_ack_quick(0);
        b_plain.slots[sid_plain.slot].as_mut().unwrap().connection.batch_test_set_ack_quick(0);

        let build_data = |seq: u32, ack: u32, ts: u32, flags: u8, payload: &[u8]| {
            let mut pkt = vec![0u8; 64 + payload.len()];
            let mut opt_buf = [0u8; 40];
            let opt_len = wire::write_options(
                &wire::Options {
                    timestamps: Some((ts, 0)),
                    ..Default::default()
                },
                &mut opt_buf,
            );
            let n = wire::encode(
                ip_c2s,
                wire::Header {
                    source_port: 41000,
                    destination_port: 9000,
                    sequence: seq,
                    acknowledgment: ack,
                    flags,
                    window: 512,
                    urgent_pointer: 0,
                },
                &opt_buf[..opt_len],
                payload,
                &mut pkt,
            )
            .unwrap();
            pkt.truncate(n);
            pkt
        };

        // Prime two segments 25 ms apart so both servers have `ack_ato == 45 ms > 40 ms`.
        let p0_g = build_data(seq_g, una_g, ts_g + 1, wire::ACK, &vec![1u8; mss]);
        let p0_p = build_data(seq_p, una_p, ts_p + 1, wire::ACK, &vec![1u8; mss]);
        b_gro.input(now + 10_000, ip_c2s, &p0_g).unwrap();
        b_plain.input(now + 10_000, ip_c2s, &p0_p).unwrap();
        seq_g = seq_g.wrapping_add(mss as u32);
        seq_p = seq_p.wrapping_add(mss as u32);
        let _ = drain_all(&mut b_gro, now + 10_000);
        let _ = drain_all(&mut b_plain, now + 10_000);
        b_gro.slots[sid_gro.slot].as_mut().unwrap().connection.batch_test_set_ack_quick(0);
        b_plain.slots[sid_plain.slot].as_mut().unwrap().connection.batch_test_set_ack_quick(0);

        let p1_g = build_data(seq_g, una_g, ts_g + 2, wire::ACK, &vec![2u8; mss]);
        let p1_p = build_data(seq_p, una_p, ts_p + 2, wire::ACK, &vec![2u8; mss]);
        b_gro.input(now + 35_000, ip_c2s, &p1_g).unwrap();
        b_plain.input(now + 35_000, ip_c2s, &p1_p).unwrap();
        seq_g = seq_g.wrapping_add(mss as u32);
        seq_p = seq_p.wrapping_add(mss as u32);
        let _ = drain_all(&mut b_gro, now + 35_000);
        let _ = drain_all(&mut b_plain, now + 35_000);
        let mut sink = vec![0u8; mss * 4];
        let _ = b_gro.read(sid_gro, &mut sink);
        let _ = b_plain.read(sid_plain, &mut sink);

        // Now deliver 4 contiguous segments in one SW GRO burst at `now + 36_000`
        // (ending with a short PSH tail) and compare exact `ack_ato`, `ack_pending`,
        // `ack_deadline`, `ts_recent`, and `next_deadline` against per-segment delivery!
        let burst_now = now + 36_000;
        let mut raw_g = Vec::new();
        let mut raw_p = Vec::new();
        for (k, &len) in [mss, mss, mss, 500usize].iter().enumerate() {
            let flags = if k == 3 { wire::ACK | wire::PSH } else { wire::ACK };
            raw_g.push(build_data(
                seq_g,
                una_g,
                ts_g + 10 + k as u32,
                flags,
                &vec![(k + 3) as u8; len],
            ));
            raw_p.push(build_data(
                seq_p,
                una_p,
                ts_p + 10 + k as u32,
                flags,
                &vec![(k + 3) as u8; len],
            ));
            seq_g = seq_g.wrapping_add(len as u32);
            seq_p = seq_p.wrapping_add(len as u32);
        }
        let mut batch_segs: Vec<BatchSegment<'_>> = raw_g
            .iter()
            .map(|p| BatchSegment {
                ip: ip_c2s,
                traffic_class: 0,
                tcp: p.as_slice(),
                metadata: crate::RxPacketMetadata::default(),
                backing: None,
                rss_hash: 0x5678,
            })
            .collect();
        let sum = b_gro.input_batch(burst_now, &mut batch_segs).unwrap();
        assert_eq!(sum.gro_coalesced, 3);
        for p in &raw_p {
            b_plain.input(burst_now, ip_c2s, p).unwrap();
        }
        assert_eq!(
            b_gro.slots[sid_gro.slot].as_ref().unwrap().connection.fast_path_test_ack_state(),
            b_plain.slots[sid_plain.slot].as_ref().unwrap().connection.fast_path_test_ack_state(),
            "SW GRO adaptive ack_ato / ack_pending / ack_deadline must match per-segment delivery"
        );
        assert_eq!(
            b_gro.slots[sid_gro.slot].as_ref().unwrap().connection.batch_test_snapshot(burst_now).3,
            b_plain.slots[sid_plain.slot].as_ref().unwrap().connection.batch_test_snapshot(burst_now).3,
            "SW GRO ts_recent must match per-segment delivery"
        );
        assert_eq!(b_gro.next_deadline(), b_plain.next_deadline());

        // HW LRO backed admission (`input_backed_gro_in`) vs non-backed `input_with_metadata`:
        // confirm identical immediate ACK (`>= 2` segs), `ts_recent`, `ack_state`, and timers.
        let (_c_lro1, mut lro_backed, _cl1, sl1) = establish_pair(bulk_config(true, None), s_cfg.clone(), now);
        let (_c_lro2, mut lro_plain, _cl2, sl2) = establish_pair(bulk_config(true, None), s_cfg, now);
        let (u1, _, r1, t1, _, _) = lro_backed.slots[sl1.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
        let (u2, _, r2, t2, _, _) = lro_plain.slots[sl2.slot].as_ref().unwrap().connection.batch_test_snapshot(now);
        let lro_payload = vec![0x99u8; mss * 4];
        let seg_lro1 = build_data(r1, u1, t1 + 5, wire::ACK, &lro_payload);
        let seg_lro2 = build_data(r2, u2, t2 + 5, wire::ACK, &lro_payload);
        let meta = crate::RxPacketMetadata {
            tcp_segment_size: core::num::NonZeroU16::new(mss as u16),
            ..Default::default()
        };
        let frame = crate::RxFrame::copy_from_slice(&seg_lro1);
        lro_backed
            .input_frame(
                now + 1000,
                ip_c2s,
                0,
                Ipv4Options::default(),
                frame,
                meta,
            )
            .unwrap();
        lro_plain
            .input_with_metadata(
                now + 1000,
                ip_c2s,
                0,
                Ipv4Options::default(),
                &seg_lro2,
                meta,
            )
            .unwrap();
        assert_eq!(
            lro_backed.slots[sl1.slot].as_ref().unwrap().connection.fast_path_test_ack_state(),
            lro_plain.slots[sl2.slot].as_ref().unwrap().connection.fast_path_test_ack_state(),
            "HW LRO backed admission must match non-backed ACK state identically"
        );
        assert!(
            lro_backed.slots[sl1.slot].as_ref().unwrap().connection.fast_path_test_ack_state().0,
            "HW LRO >= 2 segments must arm immediate ACK"
        );
        assert_eq!(lro_backed.next_deadline(), lro_plain.next_deadline());
    }

    #[test]
    fn prepare_write_metadata_rejects_oob_and_stale_handles_with_reservations_enabled() {
        let now = 10_000u64;
        let (mut client, _server, cid, _sid) = establish_pair(
            EndpointConfig::default(),
            EndpointConfig::default(),
            now,
        );
        // Queue data and hold an active output reservation on `cid.slot` so
        // `has_output_reservations()` and `reservation_owners[cid.slot]` are both live.
        assert_eq!(client.write(cid, b"reserved-flight").unwrap(), 15);
        let mut wire = [0u8; 2048];
        let polled = client
            .poll_reserved_any(now + 10, &mut wire, 1, false, None)
            .unwrap();
        assert!(polled.attempt.is_some());
        assert!(client.is_output_reserved(cid));

        let oob = ConnectionId {
            slot: client.slots.len() + 16,
            generation: 1,
        };
        let stale = ConnectionId {
            slot: cid.slot,
            generation: cid.generation.wrapping_add(1),
        };
        for bad in [oob, stale] {
            assert_eq!(
                client.write_urgent(bad, b"u"),
                Err(EndpointError::InvalidHandle),
                "write_urgent must return InvalidHandle for {bad:?}"
            );
            assert_eq!(
                client.write_shared(bad, crate::Payload::from_vec(Vec::new()), false, false, None),
                Err(EndpointError::InvalidHandle),
                "empty write_shared must return InvalidHandle for {bad:?}"
            );
        }
    }
}
