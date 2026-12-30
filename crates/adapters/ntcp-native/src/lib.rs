// Unsafe code is refused but for the driver's slices over a received frame
// it moves on while it reads them (driver.rs: `#[allow(unsafe_code)]` on
// each, with its SAFETY argument).
#![deny(unsafe_code)]

#[cfg(feature = "arrival-log")]
mod arrival;
mod config;
mod driver;
mod flows;
pub mod gro;
#[cfg(test)]
mod fast_path_duplicate_count_tests;
#[cfg(test)]
mod fast_path_tests;
#[cfg(test)]
mod fast_path_unread_tests;
#[cfg(test)]
mod fast_path_unsent_tests;
#[cfg(test)]
mod fixed_stores_tests;
#[cfg(test)]
mod group_memory_tests;
#[cfg(test)]
mod handle_tests;
#[cfg(test)]
mod held_chunks_tests;
#[cfg(test)]
mod stateright_acks;
#[cfg(test)]
mod stateright_flows;
#[cfg(test)]
mod stateright_unread;
#[cfg(test)]
pub(crate) mod test_support;
mod inbox;
mod fast_path;
mod fast_path_core;
mod shared;
mod toeplitz;
#[cfg(feature = "tx-acceptance")]
mod tx_base;
mod types;
#[cfg(feature = "arrival-log")]
pub use arrival::{
    Arrival, ArrivalBase, ArrivalCounts, ArrivalReader, ArrivalWriter, Kept, arrival_ring, decode,
};
pub use config::{EthernetNextHop, Link, NetworkConfig};
pub use flows::{DEFAULT_FLOW_KEY, FlowOwnership, SharedFlowLimits, SharedFlows};
pub use ntcp::{
    BufferMemory, FAST_PATH_MAX_PIPE_FLIGHT, FastPathCoreConnState, FastPathExitReason,
    FastPathGraduateRejectReason, FastPathRxFallbackReason, FastPathTxFallbackReason,
};
pub use ntcp_host::{IcmpOutputCounters, IcmpRateLimits, ReassemblyCounters};
pub use fast_path::{
    FAST_PATH_RETX_SLOT_BYTES, FAST_PATH_RETX_SLOTS, FAST_PATH_TX_AUTO_FLUSH_THRESHOLD,
    FastPathConnState, FastPathStats,
};
pub use shared::{SharedNeighborLimits, SharedNeighbors};
#[cfg(feature = "tx-acceptance")]
pub use tx_base::TxBase;
pub use types::*;

use ntcp::{Endpoint, EndpointError, StreamRead, StreamReadFrames, Tuple};
use ntcp_host::{Host, IngressContext, path};
use ntcp_io::PacketIo;
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, VecDeque},
    io,
    net::{SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct TimeWaitFlows {
    held: HashMap<u64, flows::Held>,
    due: BinaryHeap<Reverse<(Instant, u64)>>,
}

impl TimeWaitFlows {
    fn reclaimed(
        &mut self,
        endpoint: &Endpoint,
        now: Instant,
        tuple: ntcp::ScopedTuple,
        held: flows::Held,
    ) -> bool {
        let key = held.key();
        debug_assert!(!self.held.contains_key(&key));
        match endpoint.time_wait_deadline(tuple) {
            Some(deadline)
                if deadline > now
                    && self.held.try_reserve(1).is_ok()
                    && self.due.try_reserve(1).is_ok() =>
            {
                self.held.insert(key, held);
                self.due.push(Reverse((deadline, key)));
                true
            }
            _ => false,
        }
    }
    fn holds(&self, held: flows::Held) -> bool {
        !self.held.is_empty() && self.held.contains_key(&held.key())
    }
    fn next_due(&self) -> Option<Instant> {
        self.due.peek().map(|&Reverse((due, _))| due)
    }
}

struct Connection {
    core: ntcp::ConnectionId,
    local: SocketAddr,
    binding: Binding,
    peer: SocketAddr,
    state: State,
    reason: Option<CloseReason>,
    close_requested: bool,
    abort_requested: bool,
    shutdown_requested: bool,
    released: bool,
    read_cursor: u64,
    trace_count: usize,
    pending_events: u8,
    record: Option<RecordKey>,
    read_waiting: bool,
    write_waiting: Option<TxTimestampRequest>,
    tx_mark: u64,
    nodelay_push: bool,
}
const CONNECTED: u8 = 1;
const CLOSED: u8 = 2;
const READABLE: u8 = 4;
const HELD: u64 = 1 << 63;

struct Raised {
    connected: bool,
    closed: bool,
    readable: bool,
}
#[derive(Clone, Copy)]
struct Seen {
    state: State,
    reason: Option<CloseReason>,
    unread: bool,
}
impl Seen {
    #[inline]
    fn of(stream: ntcp::StreamState<'_>) -> Self {
        Seen { state: stream.state(), reason: stream.close_reason(), unread: stream.readable_bytes() != 0 }
    }
}
fn read_closed(state: State) -> bool {
    matches!(state, State::CloseWait | State::Closing | State::LastAck | State::TimeWait | State::Closed)
}
impl Connection {
    #[inline]
    fn raised(&self, seen: Seen, arrived: bool) -> Raised {
        let state = seen.state;
        let readable = (self.read_waiting || arrived) && (seen.unread || read_closed(state));
        if state == self.state {
            return Raised { connected: false, closed: false, readable };
        }
        Raised {
            connected: matches!(state, State::Established | State::CloseWait)
                && matches!(self.state, State::SynSent | State::SynReceived),
            closed: matches!(state, State::Closed | State::TimeWait)
                && !matches!(self.state, State::Closed | State::TimeWait),
            readable,
        }
    }
    #[inline]
    fn refresh(&mut self, seen: Seen, arrived: bool) {
        let raised = self.raised(seen, arrived);
        if raised.connected { self.pending_events |= CONNECTED; }
        if raised.closed { self.pending_events |= CLOSED; }
        self.state = seen.state;
        self.reason = seen.reason;
        if raised.readable { self.pending_events |= READABLE; }
    }
    #[inline]
    fn refresh_after_read(&mut self, remaining: Seen) {
        self.read_waiting = true;
        self.pending_events &= !READABLE;
        self.refresh(remaining, false);
    }
    #[inline(always)]
    fn is_closed_or_released(&self) -> bool {
        self.close_requested || self.abort_requested || self.released
    }
}

#[test]
fn core_observation_preserves_readable_until_read_or_delivery() {
    struct NoIo;
    impl PacketIo for NoIo {
        fn layer(&self) -> ntcp_io::PacketLayer {
            ntcp_io::PacketLayer::Ip
        }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            unreachable!()
        }
        fn transmit(&mut self, _: &[u8]) -> io::Result<ntcp_io::TxOutcome> {
            unreachable!()
        }
    }
    let mut config = NetworkConfig::new([192, 0, 2, 1].into(), 1500, 256 << 20);
    config.tcp.max_connections = 1;
    let mut network = Network::new(config, NoIo, [1; 32], 0).unwrap();
    let id = network.connect(([192, 0, 2, 2], 9000).into()).unwrap();
    let c = network.conn_mut(id).unwrap();
    let empty = Seen { state: State::Established, reason: None, unread: false };
    let unread = Seen { unread: true, ..empty };

    c.pending_events |= READABLE; // Published by native receive.
    c.refresh(empty, false);
    assert_eq!(c.pending_events, CONNECTED | READABLE);
    c.refresh_after_read(empty);
    assert_eq!(c.pending_events, CONNECTED);
    c.refresh_after_read(unread);
    assert_eq!(c.pending_events, CONNECTED | READABLE);
    c.refresh(empty, false);
    assert_eq!(
        network.next_connection_event(id.slot(), |_, id| id),
        Some(Event::Connected(id))
    );
    assert_eq!(
        network.next_connection_event(id.slot(), |_, id| id),
        Some(Event::Readable(id))
    );

    let c = network.conn_mut(id).unwrap();
    c.refresh(unread, false);
    assert_eq!(c.pending_events, 0);
    c.refresh_after_read(Seen { state: State::CloseWait, ..empty });
    assert_eq!(c.pending_events, READABLE);
}

struct Slot<T> {
    generation: u64,
    value: Option<T>,
}

#[inline(always)]
fn conn_slot_mut(
    slots: &mut [Slot<Connection>],
    slot: usize,
    generation: u64,
) -> Result<&mut Connection> {
    slots
        .get_mut(slot)
        .filter(|s| s.generation == generation)
        .and_then(|s| s.value.as_mut())
        .ok_or(Error::InvalidHandle)
}

impl ConnId {
    fn connection_mut(
        self,
        instance: u64,
        slots: &mut [Slot<Connection>],
    ) -> Result<&mut Connection> {
        if self.instance != instance {
            return Err(Error::InvalidHandle);
        }
        slots
            .get_mut(self.slot)
            .filter(|s| s.generation == self.generation)
            .and_then(|s| s.value.as_mut())
            .ok_or(Error::InvalidHandle)
    }

    // `WRITE`: to queue bytes, which a requested shutdown ends as well.
    fn turn<const WRITE: bool>(
        self,
        instance: u64,
        slots: &mut [Slot<Connection>],
    ) -> Result<ConnectionTurn<'_>> {
        let connection = self.connection_mut(instance, slots)?;
        if connection.is_closed_or_released() || (WRITE && connection.shutdown_requested) {
            return Err(if WRITE { write_closed() } else { Error::InvalidHandle });
        }
        Ok(ConnectionTurn {
            id: self,
            connection,
        })
    }

    fn writer(self, instance: u64, slots: &mut [Slot<Connection>]) -> Result<&mut Connection> {
        Ok(self.turn::<true>(instance, slots)?.connection)
    }
}

#[inline(always)]
fn advance_clock(
    endpoint: &mut Endpoint,
    empty_reader: &mut Option<ConnId>,
    clock: &mut Instant,
    now: Instant,
) -> Result<()> {
    *empty_reader = None;
    endpoint.advance_clock(now)?;
    *clock = now;
    Ok(())
}

fn check_write_state(stream: ntcp::StreamState<'_>) -> Result<()> {
    match stream.state() {
        State::SynSent | State::SynReceived => Err(Error::WouldBlock(BlockReason::Connecting)),
        State::Established | State::CloseWait => Ok(()),
        _ => Err(Error::ConnectionClosed(stream.close_reason())),
    }
}

fn write_position(stream: ntcp::StreamState<'_>) -> Result<u64> {
    check_write_state(stream)?;
    Ok(stream.queued_end())
}

fn write_closed() -> Error {
    Error::Tcp(EndpointError::Connection(ntcp::Error::InvalidState))
}

type TimedPush = (Instant, Result<PushReport>);

// The live native record checked for this call. A scalar write and its push
// share the waiter, timestamp and device-completion state in this record.
struct ConnectionTurn<'a> {
    id: ConnId,
    connection: &'a mut Connection,
}

impl ConnectionTurn<'_> {
    #[inline(always)]
    fn finish_write(
        &mut self,
        result: Result<(u64, usize)>,
        offered: usize,
        request: TxTimestampRequest,
        phases: usize,
    ) -> Result<(u64, usize)> {
        match result {
            Ok((cursor, accepted)) => {
                if offered != 0 && phases != 0 {
                    self.connection.trace_count += phases;
                }
                if accepted < offered {
                    self.connection.write_waiting = Some(request);
                }
                Ok((cursor, accepted))
            }
            Err(Error::Tcp(EndpointError::Connection(ntcp::Error::WouldBlock))) => {
                self.connection.write_waiting = Some(request);
                Err(Error::WouldBlock(BlockReason::SendBuffer))
            }
            Err(error) => Err(error),
        }
    }

    #[inline(always)]
    fn write_plain(
        &mut self,
        endpoint: &mut Endpoint,
        data: &[u8],
        want_cursor: bool,
    ) -> Result<(u64, usize)> {
        let result = endpoint.write_stream_checked(
            self.connection.core,
            data,
            None,
            #[inline(always)]
            |stream| {
                check_write_state(stream)?;
                Ok(if want_cursor { stream.queued_end() } else { 0 })
            },
        );
        self.finish_write(result, data.len(), TxTimestampRequest::default(), 0)
    }

    #[cold]
    #[inline(never)]
    fn write_timestamped(
        &mut self,
        endpoint: &mut Endpoint,
        phase_capacity: usize,
        data: &[u8],
        request: TxTimestampRequest,
    ) -> Result<(u64, usize)> {
        let phases = usize::from(request.scheduled) + usize::from(request.acknowledged);
        let result = endpoint.write_stream_checked(
            self.connection.core,
            data,
            Some(request),
            |stream| {
                check_write_state(stream)?;
                let cursor = stream.queued_end();
                if !data.is_empty() {
                    if phases > phase_capacity {
                        return Err(Error::Unsupported(
                            "requested timestamp phases exceed the configured capacity",
                        ));
                    }
                    if phases > phase_capacity.saturating_sub(self.connection.trace_count) {
                        self.connection.write_waiting = Some(request);
                        return Err(Error::WouldBlock(BlockReason::TimestampCapacity));
                    }
                }
                Ok(cursor)
            },
        );
        self.finish_write(result, data.len(), request, phases)
    }
}

// Only passive errors and route advice need to keep their payload in the
// network's event queue. Connection and listener readiness live in their slots.
enum QueuedEvent {
    PassiveError {
        listener: ListenerId,
        peer: SocketAddr,
        error: ntcp::NetworkError,
    },
    RouteAdvice {
        local: SocketAddr,
        peer: SocketAddr,
    },
}

impl<C> From<QueuedEvent> for Event<C> {
    fn from(event: QueuedEvent) -> Self {
        match event {
            QueuedEvent::PassiveError {
                listener,
                peer,
                error,
            } => Event::PassiveError {
                listener,
                peer,
                error,
            },
            QueuedEvent::RouteAdvice { local, peer } => Event::RouteAdvice { local, peer },
        }
    }
}

struct Listener {
    core: ntcp::ListenerId,
    port: u16,
    closing: bool,
    core_closed: bool,
    acceptable: bool,
    flows_registered: bool,
}

/// A single-threaded TCP/IP network over one `PacketIo` backend.
///
/// The caller supplies the time: an [`Instant`] counts ticks of `tcp.connection.timebase`,
/// microseconds by default, and never goes backwards.
pub struct Network<P: PacketIo> {
    config: NetworkConfig,
    instance: u64,
    host: Host,
    ingress: IngressContext,
    now: Instant,
    ephemeral: ntcp::EphemeralPorts,
    tagged_ports: Vec<u16>,
    ports: PortUsers,
    connections: Vec<Slot<Connection>>,
    core_slots: CoreSlots,
    listeners: Vec<Slot<Listener>>,
    listener_map: HashMap<ntcp::ListenerId, usize>,
    live_connections: Vec<usize>,
    live_listeners: Vec<usize>,
    free_connections: Vec<usize>,
    free_listeners: Vec<usize>,
    events: VecDeque<QueuedEvent>,
    event_capacity: usize,
    empty_reader: Option<ConnId>,
    ready: SlotQueue,
    // `ready.queued` when a drive or a drain last told the caller of what waits: an event queued
    // since makes a drive due. Counted, and not a place in the queue, as drains take from it.
    told: u64,
    maintain: SlotQueue,
    // The caller asked for a teardown no drive has looked at yet: work for
    // one now. `maintain` itself doesn't tell, as what waits for a
    // reservation or for memory stays on it.
    teardown_requested: bool,
    stamped: SlotQueue,
    reclaimed: u64,
    staged_timestamp: Option<TimestampEvent>,
    backend_clocks: Vec<(u64, ntcp_io::ClockDescriptor)>,
    tx: Vec<driver::TxSlot>,
    tx_pending: usize,
    tx_held: usize,
    tx_staged: usize,
    tx_frames: Vec<usize>,
    arp_input: bool,
    shared_neighbors: bool,
    member_probe: Option<shared::Probe>,
    flows: Option<flows::Member>,
    inlet: Option<flows::Inlet>,
    rss_hash_trusted: bool,
    held_flows: Vec<Option<(ntcp::ConnectionId, flows::Held)>>,
    holding: usize,
    time_wait_flows: TimeWaitFlows,
    tx_cursor: usize,
    ipv4_header: ntcp_ip::TcpHeaderCache,
    tx_completion: ntcp_io::TxCompletion,
    tx_epoch: u64,
    // When to try again what the backend refused for a while
    // (`PacketIo::tx_retry_later`), and the epoch of the drive it refused.
    tx_retry: (u64, Instant),
    tx_submitted: u64,
    tcp_delta: u64,
    segmentation: Option<ntcp_io::TcpSegmentationCapabilities>,
    aggregate_max_len: usize,
    fresh_group: Option<driver::FreshGroupConfig>,
    control: Vec<u8>,
    icmp_packet: Vec<u8>,
    icmp_frame: Vec<u8>,
    icmp_charge: usize,
    rx: Vec<u8>,
    completed: Vec<u8>,
    retained: driver::RetainedQueue,
    link_watch: driver::LinkWatch,
    receive_free: Vec<Vec<u8>>,
    counters: Counters,
    drops: ntcp::DropRecorder,
    rx_recorded: bool,
    stopped: bool,
    stopped_event: bool,
    fast_path_active_flag: bool,
    fast_path_drive_mode: u8,
    fast_path_write_grad_candidates: u32,
    failure: Option<io::Error>,
    frame_threshold: Option<usize>,
    frame_target: usize,
    // Frames that may still be taken before the held count is looked at
    // again; none while a check found it at or over the threshold, and
    // never zero without a budget.
    frame_slack: usize,
    // The held count that the last collapse for an arriving frame left, and how many frames have
    // found the count over the threshold since.
    frame_collapse_left: u32,
    frame_collapse_since: u8,
    // The held count the last release_held_frames left. Keyed on the count
    // alone: a count that returns to this value with other frames held is
    // not retried until an arrival or promotion moves it.
    frame_release_seen: u32,
    // Device frames that left ntcp: read out by try_read_frames, handed to
    // another member.
    #[cfg(debug_assertions)]
    frames_handed_out: usize,
    fast_path: Option<Box<fast_path::FastPathState>>,
    rx_burst_slots: Option<Box<[ntcp_io::RxBurstSlot; ntcp_io::RX_BURST_MAX]>>,
    #[cfg(feature = "arrival-log")]
    arrival: arrival::Arrivals,
    // Drop runs free_buffers first, so no endpoint frame outlives the backend.
    io: P,
    // Last so the endpoint's share covers all stores and any chunks returned by io's destructor.
    endpoint: Endpoint,
}

pub(crate) const FAST_PATH_DRIVE_INACTIVE: u8 = 0;
pub(crate) const FAST_PATH_DRIVE_QUIESCED: u8 = 1;
pub(crate) const FAST_PATH_DRIVE_ACTIVE: u8 = 2;

fn try_vec_cap<T>(capacity: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(capacity).map_err(|_| Error::Capacity)?;
    Ok(v)
}
fn try_vec_fill<T: Clone>(capacity: usize, val: T) -> Result<Vec<T>> {
    let mut v = try_vec_cap(capacity)?;
    v.resize(capacity, val);
    Ok(v)
}
fn alloc_rx_burst_slots() -> Result<Box<[ntcp_io::RxBurstSlot; ntcp_io::RX_BURST_MAX]>> {
    let slots = try_vec_fill(ntcp_io::RX_BURST_MAX, ntcp_io::RxBurstSlot::default())?;
    Ok(slots
        .into_boxed_slice()
        .try_into()
        .expect("RX_BURST_MAX length matches"))
}
fn table<T>(capacity: usize) -> Result<Vec<Slot<T>>> {
    let mut v = try_vec_cap(capacity)?;
    v.resize_with(capacity, || Slot { generation: 0, value: None });
    Ok(v)
}
fn indices(capacity: usize) -> Result<Vec<usize>> {
    try_vec_cap(capacity)
}
fn free_slots(capacity: usize) -> Result<Vec<usize>> {
    let mut result = try_vec_cap(capacity)?;
    result.extend((0..capacity).rev());
    Ok(result)
}
fn give_back<T>(free: &mut Vec<usize>, slots: &[Slot<T>], slot: usize) {
    debug_assert!(slots[slot].value.is_none() && free.len() < free.capacity());
    if slots[slot].generation < u64::MAX {
        free.push(slot);
    }
}
fn listed_free<T>(free: &[usize], slots: &[Slot<T>]) -> bool {
    let mut listed = vec![false; slots.len()];
    free.iter().all(|&s| !std::mem::replace(&mut listed[s], true))
        && (0..slots.len())
            .all(|i| listed[i] == (slots[i].value.is_none() && slots[i].generation < u64::MAX))
}
fn occupy(live: &mut Vec<usize>, slot: usize) {
    let at = live.partition_point(|&s| s < slot);
    debug_assert!(live.get(at) != Some(&slot) && live.len() < live.capacity());
    live.insert(at, slot);
}
fn vacate(live: &mut Vec<usize>, slot: usize) {
    let at = live.partition_point(|&s| s < slot);
    debug_assert_eq!(live.get(at), Some(&slot));
    live.remove(at);
}
fn next_live(live: &[usize], from: usize) -> Option<usize> {
    live.get(live.partition_point(|&s| s < from)).copied()
}
fn occupied<T>(slots: &[Slot<T>]) -> impl Iterator<Item = usize> + '_ {
    (0..slots.len()).filter(|&i| slots[i].value.is_some())
}

struct CoreSlots {
    slots: Vec<CoreSlot>,
    displaced: usize,
}
#[derive(Clone, Copy, Default)]
struct CoreSlot {
    generation: u64,
    slot: usize,
}
impl CoreSlots {
    fn new(capacity: usize) -> Result<Self> {
        Ok(Self { slots: try_vec_fill(capacity, CoreSlot::default())?, displaced: 0 })
    }
    fn insert(&mut self, core: ntcp::ConnectionId, slot: usize) -> Option<usize> {
        let generation = core.generation();
        debug_assert_ne!(generation, 0);
        let entry = &mut self.slots[core.index()];
        let earlier = (entry.generation != 0).then_some(entry.slot);
        *entry = CoreSlot { generation, slot };
        self.displaced += usize::from(earlier.is_some());
        earlier
    }
    fn get(&self, core: ntcp::ConnectionId, live: &[usize], connections: &[Slot<Connection>]) -> Option<usize> {
        let entry = self.slots[core.index()];
        if entry.generation == core.generation() {
            Some(entry.slot)
        } else if self.displaced != 0 {
            displaced_slot(core, live, connections)
        } else {
            None
        }
    }
    fn forget(&mut self, core: ntcp::ConnectionId, live: &[usize], connections: &[Slot<Connection>]) -> Option<usize> {
        let entry = &mut self.slots[core.index()];
        if entry.generation == core.generation() {
            entry.generation = 0;
            Some(entry.slot)
        } else if self.displaced != 0 {
            let slot = displaced_slot(core, live, connections);
            self.displaced -= usize::from(slot.is_some());
            slot
        } else {
            None
        }
    }
}
fn displaced_slot(core: ntcp::ConnectionId, live: &[usize], connections: &[Slot<Connection>]) -> Option<usize> {
    live.iter().copied().find(|&slot| {
        connections[slot].value.as_ref().is_some_and(|c| c.core == core)
    })
}

struct SlotQueue {
    head: usize,
    tail: usize,
    len: usize,
    // How often a slot was queued with news, also one that waited here already. See `Network::told`.
    queued: u64,
    next: Vec<usize>,
}
const END: usize = usize::MAX;
impl SlotQueue {
    fn new(slots: usize) -> Result<Self> {
        Ok(Self { head: END, tail: END, len: 0, queued: 0, next: try_vec_fill(slots, END)? })
    }
    #[inline]
    fn push(&mut self, slot: usize) { self.push_as(slot, true); }
    // `news` is false if the call that queues the slot tells its caller of the event itself.
    #[inline]
    fn push_as(&mut self, slot: usize, news: bool) {
        self.queued += u64::from(news);
        let next = &self.next[slot];
        if self.tail < self.next.len() {
            if slot == self.tail || *next != END {
                return;
            }
            self.next[self.tail] = slot;
        } else {
            debug_assert_eq!(self.tail, END);
            self.head = slot;
        }
        self.tail = slot;
        self.len += 1;
    }
    #[inline]
    fn pop(&mut self) -> Option<usize> {
        let slot = self.head;
        if slot == END {
            return None;
        }
        if slot == self.tail {
            self.head = END;
            self.tail = END;
        } else {
            self.head = std::mem::replace(&mut self.next[slot], END);
        }
        self.len -= 1;
        Some(slot)
    }
    fn len(&self) -> usize { self.len }
    fn is_empty(&self) -> bool { self.head == END }
    fn contains(&self, slot: usize) -> bool { slot == self.tail || self.next[slot] != END }
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        let slot = |at: usize| (at != END).then_some(at);
        std::iter::successors(slot(self.head), move |&at| slot(self.next[at]))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Binding {
    Bound,
    Ephemeral,
}
struct PortUsers {
    users: Vec<[u32; 2]>,
}
impl PortUsers {
    fn new(slots: usize) -> Result<Self> {
        u32::try_from(slots).map_err(|_| Error::Capacity)?;
        Ok(Self { users: try_vec_fill(usize::from(u16::MAX) + 1, [0; 2])? })
    }
    fn take(&mut self, port: u16, binding: Binding) {
        self.users[usize::from(port)][binding as usize] += 1;
    }
    fn give(&mut self, port: u16, binding: Binding) {
        self.users[usize::from(port)][binding as usize] -= 1;
    }
    fn users(&self, port: u16, binding: Binding) -> u32 {
        self.users[usize::from(port)][binding as usize]
    }
}
fn bytes(capacity: usize) -> Result<Vec<u8>> {
    try_vec_fill(capacity, 0)
}

fn send_size(bytes: usize) -> Result<usize> {
    if bytes == 0 || bytes >= 1 << 30 {
        return Err(Error::InvalidConfig("send buffer size out of range"));
    }
    Ok(bytes)
}
fn receive_size(bytes: usize) -> Result<usize> {
    if bytes == 0 || bytes > 65535 << 14 {
        return Err(Error::InvalidConfig("receive buffer size out of range"));
    }
    Ok(bytes)
}
fn scoped_tuple(tuple: Tuple, link: path::LinkId) -> ntcp::ScopedTuple {
    let link_local = [tuple.local.ip(), tuple.remote.ip()]
        .into_iter()
        .any(|ip| matches!(ip, std::net::IpAddr::V6(a) if a.is_unicast_link_local()));
    ntcp::ScopedTuple::new(tuple, link_local.then_some(link)).expect("single-port tuple scope")
}
fn path_lookup_key(secret: &[u8; 32]) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC accepts a 32-byte key");
    mac.update(b"ntcp path lookup key");
    mac.finalize().into_bytes()[..16].try_into().unwrap()
}
pub(crate) fn entropy() -> ntcp_host::Entropy {
    use std::hash::BuildHasher;
    let keys = std::collections::hash_map::RandomState::new();
    let mut counter = 0u64;
    Box::new(move |out: &mut [u8]| {
        for chunk in out.chunks_mut(8) {
            counter = counter.wrapping_add(1);
            let value = keys.hash_one(counter).to_be_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
        Ok(())
    })
}

impl<P: PacketIo> Drop for Network<P> {
    fn drop(&mut self) {
        self.drop_fast_path();
        self.fast_path = None;
        self.endpoint.free_buffers();
        #[cfg(test)]
        self.check_chunks_returned();
        #[cfg(debug_assertions)]
        self.check_frames_released();
    }
}

impl<P: PacketIo> Network<P> {
    // Every frame taken from a budgeted backend is back once ntcp's holders
    // let go: the connections' receive queues, the fast path's unread
    // frames, retained input. Only frames that left ntcp may still be out.
    // Before this point, frames are held for good reasons, so the count is
    // not checked: unread data, out-of-order data, a frame mid-input.
    // The raw burst (at most RX_BURST_MAX slots) is the backend's own, not
    // in the count, and drop_fast_path has released it.
    #[cfg(debug_assertions)]
    fn check_frames_released(&mut self) {
        if std::thread::panicking() || self.frame_threshold.is_none() {
            return;
        }
        self.fast_path = None;
        self.retained.clear();
        self.endpoint.release_receive_frames();
        let held = self.io.rx_frames_outstanding().unwrap_or(0);
        assert!(
            held <= self.frames_handed_out,
            "Network dropped with {held} RX frames held, {} handed out",
            self.frames_handed_out
        );
    }
}

impl<P: PacketIo> Network<P> {
    pub fn new(config: NetworkConfig, io: P, secret: [u8; 32], now: Instant) -> Result<Self> {
        Self::build(config, io, secret, now, None, None)
    }
    /// Build a Network on one queue sharing an IPv4 ARP `neighbors` table across queues on one port.
    pub fn with_shared_neighbors(
        config: NetworkConfig,
        io: P,
        secret: [u8; 32],
        now: Instant,
        neighbors: &SharedNeighbors,
    ) -> Result<Self> {
        Self::build(config, io, secret, now, Some(neighbors), None)
    }
    /// Build member `member` of multi-queue `SharedFlows` (with `neighbors` required on ARP links).
    pub fn with_shared_flows(
        config: NetworkConfig,
        io: P,
        secret: [u8; 32],
        now: Instant,
        neighbors: Option<&SharedNeighbors>,
        flows: &SharedFlows,
        member: usize,
    ) -> Result<Self> {
        if flows
            .tagged(member)
            .is_some_and(|tagged| tagged.first_in(config.ephemeral_ports.clone()).is_none())
        {
            return Err(Error::InvalidConfig(
                "the ephemeral ports of a member of tagged flows hold one of its tagged ports",
            ));
        }
        if neighbors.is_none() && config.arp().is_some() {
            return Err(Error::InvalidConfig(
                "members of shared flows on an ARP link share its neighbor table",
            ));
        }
        Self::build(config, io, secret, now, neighbors, Some((flows, member)))
    }
    fn build(
        mut config: NetworkConfig,
        io: P,
        secret: [u8; 32],
        now: Instant,
        neighbors: Option<&SharedNeighbors>,
        flows: Option<(&SharedFlows, usize)>,
    ) -> Result<Self> {
        config.validate(&io)?;
        config.tcp.connection.tcp_checksum_offload = io.tcp_checksum_offload();
        if config.tcp.ipv4_options_enabled {
            return Err(Error::Unsupported("IPv4 option origination on native fixed-hop ports"));
        }
        let source = io.tx_chunk_source();
        let kept = source.kept_bytes();
        let fixed_stores = config.stores_with_chunks(&io, kept).ok_or(Error::Capacity)?;
        let group = flows.map(|(flows, _)| flows);
        // One connection too, unless other members can give back the room for that.
        let connections = if group.is_some_and(|g| g.limits().members > 1) { 0 } else { 1 };
        let own = config.budget_with_stores(connections, &io, fixed_stores).ok_or(Error::Capacity)?;
        let (limit, needed) = group.map_or((config.tcp.max_buffer_bytes, own), |g| g.limit_and_need(own));
        if limit < needed {
            return Err(Error::LimitTooSmall { limit, needed });
        }
        let reassembly = config.reassembly().ok_or(Error::Capacity)?;
        let flows = match flows {
            Some((flows, member)) => {
                let m = flows.join(member, config.local_address, config.mtu as usize, config.tcp.max_listeners)?;
                m.reassemble(reassembly.datagram_capacity(false))?;
                Some(m)
            }
            None => None,
        };
        let inlet = flows.as_ref().filter(|m| m.can_hand_off()).map(flows::Member::inlet);
        let held_flows = if flows.as_ref().is_some_and(flows::Member::redirects) {
            try_vec_fill(config.tcp.max_connections, None)?
        } else {
            Vec::new()
        };
        let instance = NEXT_INSTANCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        let (local, arp) = (config.local_address, config.arp());
        let routes = if matches!(arp, Some((_, _, Some(_)))) { 2 } else { 1 };
        let (path_limits, limits) = ntcp_host::managed_limits(&config.tcp, 1, 1, 1, routes, 0)?;
        let icmp_output = config.icmp_output();
        let (path_limits, mut limits) =
            ntcp_host::managed_icmp_output_limits(path_limits, limits, icmp_output)?;
        limits.reassembly = reassembly;
        limits.icmp_rate = config.icmp_rate;
        let owners = config.tcp.max_connections.checked_add(1).ok_or(Error::Capacity)?;
        let member = match (neighbors, arp, config.link) {
            (None, _, _) => None,
            (Some(neighbors), Some(_), Link::Ethernet { local_mac, .. }) => {
                if local_mac != neighbors.local_mac() {
                    return Err(Error::InvalidConfig("a shared neighbor table serves the one MAC of its port"));
                }
                if config.tcp.connection.timebase.units_per_second != neighbors.units_per_second() {
                    return Err(Error::InvalidConfig("members of a shared neighbor table use its time units"));
                }
                Some(neighbors.join(owners, config.neighbor_entries)?)
            }
            _ => return Err(Error::InvalidConfig("a shared neighbor table resolves IPv4 next hops by ARP")),
        };
        if arp.is_some() && member.is_none() {
            limits.ipv4_neighbors = ntcp_host::NeighborLimits {
                entries: config.neighbor_entries.checked_add(config.static_neighbors.len()).ok_or(Error::Capacity)?,
                pending_packets: owners.checked_add(icmp_output.messages).ok_or(Error::Capacity)?,
                addresses: 1,
                answers: config.neighbor_entries,
            };
        }
        // Host allocates both reassembly buffers. Take the room first, and keep the endpoint alive
        // until after the host is gone if any later step fails.
        let rx_frame_charge = config.rx_frame_charge(&io);
        let mut tcp = config.tcp.clone();
        if flows.is_none() && tcp.buffer_pressure_bytes.is_none() && tcp.buffer_low_bytes.is_none() {
            // The default shares, of what the stores leave: a small limit would be under pressure without a connection.
            let rest = ntcp::EndpointConfig { max_buffer_bytes: tcp.max_buffer_bytes - fixed_stores, ..tcp.clone() }.buffer_memory();
            tcp.buffer_pressure_bytes = Some(fixed_stores + rest.pressure);
            tcp.buffer_low_bytes = Some(fixed_stores + rest.low);
        }
        let mut endpoint = Endpoint::for_local_address(tcp, secret, now, local)?;
        endpoint.set_rx_frame_reserve(rx_frame_charge);
        // Another member may have taken the room meanwhile.
        let small = || {
            let (limit, needed) = group.map_or((limit, needed), |g| g.limit_and_need(own));
            Error::LimitTooSmall { limit, needed }
        };
        if let Some(member) = &flows {
            // Claim the share now. The other members may take advances only after we finish.
            let memory = group.unwrap().buffer_memory();
            let taken = memory.take_packet(own).ok_or_else(small)?;
            member.begin_sharing_buffer_memory(&mut endpoint).inspect_err(|_| memory.return_packet(taken))?;
            endpoint.take_over_room(taken);
            #[cfg(test)]
            group_memory_tests::while_joining(false);
        }
        endpoint.enable_tx_chunk_source(source)?;
        if !endpoint.charge_fixed(fixed_stores - kept) { return Err(small()); }
        let mut host = Host::new(
            path::ContextId::new(instance),
            path_limits,
            limits,
            config.tcp.connection.timebase,
            path_lookup_key(&secret),
        )?;
        let shared_neighbors = member.is_some();
        let member_probe = member.as_ref().map(shared::Member::probe);
        if let Some(member) = member {
            host.set_ipv4_neighbor_table(Box::new(member))?;
        }
        let receive = ntcp_host::ReceiveCapabilities {
            max_ip_packet: if io.rx_lro_enabled() { 65_535 } else { config.mtu as usize },
            ipv4: if local.is_ipv4() {
                ntcp_host::Ipv4Receive::Enabled { interpretation: false, source_routes: false }
            } else {
                ntcp_host::Ipv4Receive::Disabled
            },
            ipv6: if local.is_ipv6() {
                ntcp_host::Ipv6Receive::Extensions
            } else {
                ntcp_host::Ipv6Receive::Disabled
            },
            gro: true,
        };
        let ingress = match (arp, config.link) {
            (Some((local, prefix_len, gateway)), Link::Ethernet { local_mac, .. }) => {
                host.set_entropy(entropy());
                let ingress = host.register_neighbor_port(
                    path::InterfaceKey(1),
                    config.mtu,
                    receive,
                    ntcp_host::NdPort::new(local_mac),
                )?;
                let link = ingress.link();
                host.add_neighbor_address(link, local)?;
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix_len)).unwrap_or(0);
                let prefix = std::net::Ipv4Addr::from(u32::from(local) & mask);
                let gateway = gateway.map(|g| {
                    path::NextHop::Gateway(
                        path::ScopedAddress::new(std::net::IpAddr::V4(g), None).expect("validated gateway"),
                    )
                });
                for (prefix, prefix_len, next_hop) in [
                    (prefix, prefix_len, Some(path::NextHop::OnLink)),
                    (std::net::Ipv4Addr::UNSPECIFIED, 0, gateway),
                ] {
                    let Some(next_hop) = next_hop else { continue };
                    host.add_route(path::Route {
                        destination: path::IpPrefix::new(prefix.into(), prefix_len)
                            .map_err(|e| Error::Host(e.into()))?,
                        source: None,
                        dscp: None,
                        link,
                        next_hop,
                        metric: 0,
                    })?;
                }
                for &(address, mac) in &config.static_neighbors {
                    host.add_static_neighbor(link, address.into(), mac, now)?;
                }
                ingress
            }
            _ => Self::fixed_link(&mut host, &config, receive)?,
        };
        host.attach(&mut endpoint)?;
        let icmp_charge = host.icmp_memory();
        host.allow_icmp(0);
        let taken = endpoint.take_first(icmp_charge).ok_or(Error::NoMemory)?;
        endpoint.settle_embedding(taken, icmp_charge);
        let gso = config.gso(&io);
        endpoint.enable_output_reservations_with_packet_bytes(
            owners,
            config.reservation_packet_bytes(),
            gso,
        )?;
        let segmentation = gso.and(io.tcp_segmentation_capabilities());
        let tx_completion = io.tx_completion();
        let frame_budget = config.frame_budget(&io)?;
        let frame_threshold = frame_budget.map(|b| b * 3 / 4);
        let frame_target = frame_budget.map_or(0, |b| b / 2);
        let aggregate_max_len = segmentation.map_or(0, |c| {
            c.max_aggregate_len
                .min(config.link.offset() + 65535 + if local.is_ipv4() { 0 } else { 40 })
        });
        let fresh_group = segmentation.and_then(|c| {
            driver::FreshGroupConfig::from_capabilities(
                c,
                aggregate_max_len,
                config.link.offset(),
                local.is_ipv4(),
                config.tcp.connection.timestamps,
            )
        });
        let retained = config.retained_receive_packets.unwrap_or(owners);
        let (ip_capacity, datagram_capacity) = (config.mtu as usize, config.datagram_capacity());
        let mut tx = try_vec_cap(owners)?;
        tx.resize_with(owners, || driver::TxSlot { bytes: [0u8; 144], pending: None });
        let control = if arp.is_some() { bytes(60)? } else { Vec::new() };
        let (icmp_packet, icmp_frame) = if icmp_output.messages == 0 {
            (Vec::new(), Vec::new())
        } else {
            (
                bytes(icmp_output.message_bytes + 40 + ip_capacity)?,
                bytes((ip_capacity + config.link.offset()).max(60))?,
            )
        };
        let mut receive_free = try_vec_cap(retained)?;
        for _ in 0..retained {
            receive_free.push(bytes(datagram_capacity)?);
        }
        let retained_input = driver::RetainedQueue::with_capacity(retained)?;
        let event_capacity = config
            .tcp
            .max_connections
            .checked_add(config.tcp.max_control_packets)
            .and_then(|n| n.checked_add(config.tcp.max_listeners))
            .ok_or(Error::Capacity)?;
        let mut events = VecDeque::new();
        events.try_reserve_exact(event_capacity).map_err(|_| Error::Capacity)?;
        let core_slots = CoreSlots::new(config.tcp.max_connections)?;
        let mut listener_map = HashMap::new();
        listener_map.try_reserve(config.tcp.max_listeners).map_err(|_| Error::Capacity)?;
        let backend_clocks = try_vec_cap(config.timestamp_clock_capacity)?;
        let connections = table(config.tcp.max_connections)?;
        let listeners = table(config.tcp.max_listeners)?;
        let live_connections = indices(config.tcp.max_connections)?;
        let live_listeners = indices(config.tcp.max_listeners)?;
        let free_connections = free_slots(config.tcp.max_connections)?;
        let free_listeners = free_slots(config.tcp.max_listeners)?;
        let tx_frames = indices(owners)?;
        let slots = config.tcp.max_connections + config.tcp.max_listeners;
        let ports = PortUsers::new(slots)?;
        let (ready, maintain) = (SlotQueue::new(slots)?, SlotQueue::new(slots)?);
        let stamped = SlotQueue::new(config.tcp.max_connections)?;
        let ephemeral = endpoint.ephemeral_ports()?;
        let mut tagged_ports = Vec::new();
        if let Some(tagged) = flows.as_ref().and_then(flows::Member::tagged) {
            let last = *config.ephemeral_ports.end();
            let mut next = tagged.first_in(config.ephemeral_ports.clone());
            while let Some(port) = next {
                tagged_ports.try_reserve(1).map_err(|_| Error::Capacity)?;
                tagged_ports.push(port);
                next = port.checked_add(1).and_then(|p| tagged.first_in(p..=last));
            }
        }
        let fast_path = if Self::should_enable_fast_path(&config, &io) {
            let max_flight_payload = if segmentation.is_some() {
                u16::MAX
            } else {
                config
                    .mtu
                    .saturating_sub(40)
                    .clamp(fast_path::FAST_PATH_RETX_SLOT_BYTES as u32, u32::from(u16::MAX)) as u16
            };
            endpoint.fast_path_set_max_flight_payload(max_flight_payload);
            let rx_frame_truesize = io.rx_frame_truesize().unwrap_or(0);
            if rx_frame_truesize != 0 {
                endpoint.fast_path_set_rx_frame_truesize(rx_frame_truesize);
            }
            Some(Box::new(fast_path::FastPathState::try_new(
                config.tcp.max_connections,
                &config.tcp.connection,
                rx_frame_truesize,
                u32::try_from(rx_frame_charge).map_err(|_| Error::Capacity)?,
            )?))
        } else {
            None
        };
        let rx_burst_slots = if io.fast_path_burst_supported() {
            Some(alloc_rx_burst_slots()?)
        } else {
            None
        };
        let rss_hash_trusted = flows
            .as_ref()
            .zip(io.rx_rss_toeplitz_key())
            .is_some_and(|(member, key)| member.rss_key_matches(key));
        // Finish every fallible allocation before moving the endpoint. On error it must give the
        // group its room back only after the receive buffers and fast path have been freed.
        #[cfg(test)]
        group_memory_tests::while_joining(true);
        let rx = bytes(config::RECEIVE_BYTES)?;
        let completed = bytes(datagram_capacity)?;
        if flows.is_some() { endpoint.finish_sharing_buffer_memory(); }
        Ok(Self {
            config,
            instance,
            host,
            ingress,
            now,
            ephemeral,
            tagged_ports,
            ports,
            connections,
            core_slots,
            listeners,
            listener_map,
            live_connections,
            live_listeners,
            free_connections,
            free_listeners,
            events,
            event_capacity,
            empty_reader: None,
            ready,
            told: 0,
            maintain,
            teardown_requested: false,
            stamped,
            reclaimed: 0,
            staged_timestamp: None,
            backend_clocks,
            tx,
            tx_pending: 0,
            tx_held: 0,
            tx_staged: 0,
            tx_frames,
            arp_input: false,
            shared_neighbors,
            member_probe,
            flows,
            inlet,
            rss_hash_trusted,
            held_flows,
            holding: 0,
            time_wait_flows: TimeWaitFlows::default(),
            tx_cursor: 0,
            ipv4_header: Default::default(),
            tx_completion,
            tx_epoch: 1,
            tx_retry: (0, 0),
            tx_submitted: 0,
            tcp_delta: 0,
            segmentation,
            aggregate_max_len,
            fresh_group,
            control,
            icmp_packet,
            icmp_frame,
            icmp_charge,
            rx,
            completed,
            retained: retained_input,
            link_watch: driver::LinkWatch::default(),
            receive_free,
            counters: Counters::default(),
            drops: ntcp::DropRecorder::new(),
            rx_recorded: false,
            stopped: false,
            stopped_event: false,
            fast_path_active_flag: false,
            fast_path_drive_mode: FAST_PATH_DRIVE_INACTIVE,
            fast_path_write_grad_candidates: 0,
            failure: None,
            frame_threshold,
            frame_target,
            frame_slack: if frame_threshold.is_some() { 0 } else { usize::MAX },
            frame_collapse_left: 0,
            frame_collapse_since: 0,
            frame_release_seen: u32::MAX,
            #[cfg(debug_assertions)]
            frames_handed_out: 0,
            fast_path,
            rx_burst_slots,
            #[cfg(feature = "arrival-log")]
            arrival: Default::default(),
            io,
            endpoint,
        })
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn alloc_rx_burst_slots_cold(&mut self) -> Result<()> {
        let slots = alloc_rx_burst_slots()?;
        self.rx_burst_slots = Some(slots);
        Ok(())
    }
    // A link whose fixed MAC or L3 endpoint is the forwarder of every
    // destination: the owned address and a default route through it.
    fn fixed_link(
        host: &mut Host,
        config: &NetworkConfig,
        receive: ntcp_host::ReceiveCapabilities,
    ) -> Result<IngressContext> {
        let local = config.local_address;
        let ingress = host.register_link(
            path::InterfaceKey(1),
            config.mtu,
            receive,
            ntcp_host::Forwarding::Forwarder(path::ForwarderId(1)),
        )?;
        let zone = local.is_ipv6()
            && match local {
                std::net::IpAddr::V6(a) => a.is_unicast_link_local(),
                _ => false,
            };
        host.register_source(
            path::ScopedAddress::new(local, zone.then_some(ingress.link()))
                .map_err(|e| Error::Host(e.into()))?,
            ingress.link(),
        )?;
        host.add_route(path::Route {
            destination: path::IpPrefix::new(
                if local.is_ipv4() {
                    "0.0.0.0".parse().unwrap()
                } else {
                    "::".parse().unwrap()
                },
                0,
            )
            .map_err(|e| Error::Host(e.into()))?,
            source: None,
            dscp: None,
            link: ingress.link(),
            next_hop: path::NextHop::Forwarder(path::ForwarderId(1)),
            metric: 0,
        })?;
        if let Link::Ethernet {
            local_mac,
            next_hop: EthernetNextHop::Fixed(peer_mac),
        } = config.link
        {
            host.set_link_ethernet_macs(ingress.link(), local_mac, Some(peer_mac))?;
        }
        Ok(ingress)
    }
    pub fn config(&self) -> &NetworkConfig {
        &self.config
    }
    pub fn now(&self) -> Instant {
        self.now
    }
    /// The installed low, pressure and high thresholds in bytes. When both low and pressure
    /// are unset, their local defaults include the fixed stores plus a share of the remaining
    /// limit. [`Self::config`] leaves those defaults unset so a rebuild recalculates them.
    ///
    /// With [`SharedFlows`], returns the group's configured thresholds. These values exclude
    /// adjustments for a member's slack and current reserves.
    pub fn buffer_memory(&self) -> ntcp::BufferMemory {
        self.endpoint.buffer_memory()
    }
    /// Buffer memory currently set aside inside `tcp.max_buffer_bytes` for open connections'
    /// first-segment reserves.
    pub fn buffer_reserve_bytes(&self) -> usize {
        self.endpoint.reserve_bytes()
    }

    /// Stack counters without querying `PacketIo::device_counters` (prefer on worker threads).
    pub fn stack_counters(&self) -> Counters {
        let loss = self.endpoint.loss_counters();
        let memory = self.endpoint.memory_counters();
        let drops = self.drop_counts();
        Counters {
            discarded: drops.total(),
            drops,
            drop_events_lost: self.drops.feed_lost()
                + self.endpoint.drops().feed_lost()
                + self.host.drops().feed_lost(),
            retained_input: self.retained.len(),
            resolution_failures: self.host.arp_counters().resolution_failures,
            listen_overflows: self.endpoint.listen_overflows(),
            listen_drops: self.endpoint.listen_drops(),
            tcp_checksum_errors: self.endpoint.checksum_errors(),
            ip_header_errors: self.host.ipv4_header_errors(),
            time_wait_connections: self.endpoint.time_wait_connections(),
            time_wait_overflows: self.endpoint.time_wait_overflows(),
            retransmitted_segments: loss.retransmitted_segments,
            timeout_retransmitted_segments: loss.timeout_retransmitted_segments,
            timeouts: loss.timeouts,
            reno_failures: loss.reno_failures,
            sack_failures: loss.sack_failures,
            reno_recovery_failures: loss.reno_recovery_failures,
            sack_recovery_failures: loss.sack_recovery_failures,
            loss_failures: loss.loss_failures,
            loss_probes: loss.loss_probes,
            loss_probe_recoveries: loss.loss_probe_recoveries,
            sack_recoveries: loss.sack_recoveries,
            reno_recoveries: loss.reno_recoveries,
            dsack_received: loss.dsack_received,
            acks_skipped_seq: loss.acks_skipped_seq,
            acks_skipped_paws: loss.acks_skipped_paws,
            buffer_bytes: memory.buffer_bytes,
            memory_pressure: memory.memory_pressure,
            memory_pressures: memory.memory_pressures,
            memory_pressure_us: memory.memory_pressure_us,
            memory_throttled_writes: memory.memory_throttled_writes,
            fast_path_tx_chunk_refusals: u64::from(self.endpoint.tx_store().fast_path_refusals),
            stack_tx_chunk_refusals: self.endpoint.tx_chunk_refusals(),
            memory_refused_opens: memory.memory_refused_opens + self.counters.memory_refused_opens,
            memory_refused_growths: memory.memory_refused_growths,
            ledger_split_refusals: memory.ledger_split_refusals,
            prune_called: memory.prune_called,
            rcv_pruned: memory.rcv_pruned,
            ofo_pruned: memory.ofo_pruned,
            rcv_collapsed: memory.rcv_collapsed,
            rcv_queue_drops: memory.rcv_queue_drops,
            ofo_drops: memory.ofo_drops,
            out_segments: self
                .tx_submitted
                .wrapping_add(self.tcp_delta)
                .saturating_sub(loss.retransmitted_segments),
            rx_frames_held: self.io.rx_frames_outstanding().unwrap_or(0),
            rx_nombuf: 0,
            rx_missed: ntcp_io::Measurement::Unmeasured(Cow::Borrowed("stack_counters does not read the device")),
            tx_nombuf: 0,
            ..self.counters
        }
    }
    /// Backend device counters (`PacketIo::device_counters`); call on demand,
    /// not per packet. Propagates any backend error (including
    /// `io::ErrorKind::Unsupported` on backends without device counters)
    /// rather than fabricating zeros.
    pub fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
        self.io.device_counters()
    }

    /// What this member has taken from the limit of its shared flows. All members' shares add up to its count.
    #[doc(hidden)]
    pub fn buffer_share(&self) -> usize {
        self.endpoint.buffer_share()
    }

    /// Counts again what is charged, and panics if the count differs or passes the limit.
    #[doc(hidden)]
    pub fn assert_charge_balanced(&self) {
        let (adapter_charged, burst_active) = match self.fast_path.as_ref() {
            Some(fp) => {
                let active = fp.active_rx_burst_len != 0 || fp.active_fast_rx_count != 0;
                let mut sum = fp.unread_returned + fp.handoff_payload_scratch.capacity();
                for q in &fp.pending_fast_rx {
                    if !active {
                        assert_eq!(q.charged, q.memory(), "adapter unread queue charge drift");
                    }
                    sum += q.charged;
                }
                (sum, active)
            }
            None => (0, false),
        };
        let fixed_stores = self.config.stores_with_chunks(&self.io, 0).unwrap();
        self.endpoint.assert_charge_balanced(fixed_stores + self.retained.frame_bytes() + adapter_charged, burst_active);
    }
    /// Stack counters plus backend device counters (use `stack_counters` on
    /// data threads). Propagates any backend error (including
    /// `io::ErrorKind::Unsupported` on backends without device counters)
    /// rather than fabricating zeros.
    pub fn counters(&self) -> io::Result<Counters> {
        let device = self.device_counters()?;
        Ok(Counters {
            rx_nombuf: device.rx_nombuf,
            rx_missed: device.rx_missed,
            tx_nombuf: device.tx_nombuf,
            ..self.stack_counters()
        })
    }
    fn drop_counts(&self) -> ntcp::DropCounts {
        self.endpoint.drop_counts() + self.host.drop_counts() + self.drops.counts()
    }
    /// Enable per-discard event feed with `capacity` slots per layer (`0` disables and frees).
    pub fn set_drop_feed(&mut self, capacity: usize) -> Result<()> {
        let result = self
            .endpoint
            .drops_mut()
            .set_feed(capacity)
            .and_then(|()| self.host.drops_mut().set_feed(capacity))
            .and_then(|()| self.drops.set_feed(capacity));
        if result.is_err() {
            let _ = self.endpoint.drops_mut().set_feed(0);
            let _ = self.host.drops_mut().set_feed(0);
            let _ = self.drops.set_feed(0);
        }
        result.map_err(|_| Error::NoMemory)
    }
    /// Hand every waiting discard event to `f`, oldest first.
    pub fn drain_drop_events(&mut self, f: impl FnMut(ntcp::DropEvent)) {
        ntcp::drain_drop_events(
            &mut [self.endpoint.drops_mut(), self.host.drops_mut(), &mut self.drops],
            f,
        );
    }
    pub fn reassembly_counters(&self) -> ReassemblyCounters {
        self.host.reassembly_counters()
    }
    pub fn icmp_counters(&self) -> IcmpOutputCounters {
        self.host.icmp_output_counters()
    }
    pub fn failure(&self) -> Option<&io::Error> {
        self.failure.as_ref()
    }
    /// Register an eventfd signaled on shared-neighbor wakes and cross-queue flow handoffs.
    #[cfg(unix)]
    pub fn set_neighbor_wake_fd(&mut self, fd: std::os::fd::OwnedFd) -> Result<()> {
        let neighbors = shared::member(&mut self.host);
        if neighbors.is_none() && self.flows.is_none() {
            return Err(Error::Unsupported(
                "a wake descriptor needs a shared neighbor table or shared flows",
            ));
        }
        let file = std::sync::Arc::new(std::fs::File::from(fd));
        if let Some(member) = neighbors {
            member.set_wake(file.clone());
        }
        if let Some(flows) = &self.flows {
            flows.set_wake(file);
        }
        Ok(())
    }
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }
    pub fn backend(&self) -> &P {
        &self.io
    }
    pub fn timestamp_capabilities(&self) -> TimestampSupport {
        let rx = self.io.timestamp_capabilities();
        TimestampSupport {
            scheduled: self.config.tx_timestamp_phases != 0,
            acknowledged: self.config.tx_timestamp_phases != 0,
            software_transmit: false,
            hardware_transmit: false,
            software_receive: self.config.rx_timestamp_ranges != 0 && rx.rx_software,
            hardware_receive: self.config.rx_timestamp_ranges != 0 && rx.rx_hardware,
        }
    }
    // Device clock IDs in read metadata name the full original descriptor,
    // including its raw-unit calibration identity. They are not Unix time.
    pub fn backend_clock(&self, clock: TimestampClock) -> Option<ntcp_io::ClockDescriptor> {
        match clock {
            TimestampClock::DeviceTicks { identity, .. } => self
                .backend_clocks
                .iter()
                .find(|(id, _)| *id == identity)
                .map(|(_, c)| *c),
            TimestampClock::RealtimeNanoseconds => Some(ntcp_io::ClockDescriptor {
                domain: ntcp_io::ClockDomain::Realtime,
                unit: ntcp_io::TimestampUnit::Nanoseconds,
            }),
            _ => None,
        }
    }

    // Advances logical time without servicing timers or touching packet I/O.
    pub fn advance_time(&mut self, now: Instant) -> Result<()> {
        self.running()?;
        advance_clock(
            &mut self.endpoint,
            &mut self.empty_reader,
            &mut self.now,
            now,
        )
    }
    #[inline]
    fn clear_empty_reader(&mut self, id: ConnId) {
        if self.empty_reader == Some(id) {
            self.empty_reader = None;
        }
    }
    #[inline]
    fn clear_empty_reader_slot(&mut self, slot: usize) {
        if self.empty_reader.is_some_and(|id| id.slot == slot) {
            self.empty_reader = None;
        }
    }
    fn running(&mut self) -> Result<()> {
        if self.stopped {
            Err(self.report_stop())
        } else {
            Ok(())
        }
    }
    // The full-scan form of the occupied-slot indexes, for debug builds.
    fn check_live(&self) {
        debug_assert!(
            self.live_connections
                .iter()
                .copied()
                .eq(occupied(&self.connections))
        );
        debug_assert!(
            self.live_listeners
                .iter()
                .copied()
                .eq(occupied(&self.listeners))
        );
        debug_assert!(listed_free(&self.free_connections, &self.connections));
        debug_assert!(listed_free(&self.free_listeners, &self.listeners));
        debug_assert!(
            self.tx_frames
                .iter()
                .copied()
                .eq((0..self.tx.len()).filter(|&i| self.tx[i].pending.is_some()))
        );
        debug_assert_eq!(
            self.fast_path_active_flag,
            self.fast_path.as_ref().is_some_and(|r| r.burst_active)
        );
        #[cfg(test)]
        self.check_unsent_turns();
        #[cfg(debug_assertions)]
        debug_assert_eq!(
            self.fast_path_write_grad_candidates,
            self.fast_path
                .as_ref()
                .map_or(0, |r| r.count_write_grad_tracked())
        );
        if self.fast_path_drive_mode != FAST_PATH_DRIVE_INACTIVE {
            debug_assert!(self.fast_path_active_flag);
        }
        if !self.fast_path_active_flag {
            debug_assert_eq!(self.fast_path_drive_mode, FAST_PATH_DRIVE_INACTIVE);
            debug_assert_eq!(self.endpoint.fast_path_active_count(), 0);
            debug_assert_eq!(self.endpoint.fast_path_sync_pending_count(), 0);
        }
        if self.fast_path_drive_mode != FAST_PATH_DRIVE_ACTIVE
            && let Some(fp) = self.fast_path.as_deref()
        {
            debug_assert_eq!(fp.active_rx_burst_len, 0);
            debug_assert_eq!(fp.active_fast_rx_count, 0);
            debug_assert_eq!(fp.active_fast_rx_live, 0);
            debug_assert_eq!(fp.pending_fast_rx_count, 0);
            debug_assert_eq!(fp.burst_immediate_ack_mask & !fp.burst_replied_mask, 0);
            debug_assert_eq!(fp.pending_tx_live, 0);
            debug_assert_eq!(fp.tx_staged_since_flush, 0);
            debug_assert_eq!(fp.tx_packet_staged, 0);
            debug_assert_eq!(fp.retx_ring.live_count(), 0);
            debug_assert_eq!(fp.chunk_retx.live_count(), 0);
            debug_assert_eq!(fp.delack_ring.live_count(), 0);
            debug_assert_eq!(
                (fp.unsent_tx_total_bytes, fp.unsent_tx_conns.len(), fp.unsent_tx_waiting),
                (0, 0, 0)
            );
            debug_assert!(fp.pending_imm_acks.is_empty());
            debug_assert!(fp.handoff.is_empty());
            debug_assert!(!fp.egress_valid);
        }
    }
    #[inline(always)]
    fn conn_open_slot_mut(&mut self, slot: usize, generation: u64) -> Result<&mut Connection> {
        let c = conn_slot_mut(&mut self.connections, slot, generation)?;
        if c.is_closed_or_released() {
            return Err(Error::InvalidHandle);
        }
        Ok(c)
    }
    fn conn_open_mut(&mut self, id: ConnId) -> Result<&mut Connection> {
        let c = id.connection_mut(self.instance, &mut self.connections)?;
        if c.is_closed_or_released() {
            return Err(Error::InvalidHandle);
        }
        Ok(c)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn rearm_fast_path_if_active(&mut self) -> bool {
        if self.endpoint.fast_path_active_count() != 0
            || self.endpoint.fast_path_sync_pending_count() != 0
        {
            self.set_fast_path_active(true);
            true
        } else {
            false
        }
    }
    fn fail_open_cleanup(&mut self, core: ntcp::ConnectionId, e: EndpointError, collect: bool) -> Result<()> {
        if collect {
            self.counters.memory_refused_opens +=
                u64::from(e == EndpointError::Connection(ntcp::Error::NoMemory));
        }
        let _ = self.endpoint.abort(core);
        let _ = self.endpoint.release(core);
        self.wake_members_for_memory();
        if collect {
            self.host.collect(&self.endpoint)?;
        }
        Err(e.into())
    }
    fn conn(&self, id: ConnId) -> Result<&Connection> {
        if id.instance != self.instance {
            return Err(Error::InvalidHandle);
        }
        self.connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .ok_or(Error::InvalidHandle)
    }
    fn conn_mut(&mut self, id: ConnId) -> Result<&mut Connection> {
        id.connection_mut(self.instance, &mut self.connections)
    }
    fn conn_id(&self, slot: usize) -> ConnId {
        ConnId {
            instance: self.instance,
            slot,
            generation: self.connections[slot].generation,
        }
    }
    fn listener(&self, id: ListenerId) -> Result<&Listener> {
        if id.instance != self.instance {
            return Err(Error::InvalidHandle);
        }
        self.listeners
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .ok_or(Error::InvalidHandle)
    }
    // The connection slot the next install takes.
    fn free_connection_slot(&self) -> Result<usize> {
        self.free_connections.last().copied().ok_or(Error::Capacity)
    }
    // The slot of `connections` installed from endpoint connection `core`.
    fn connection_slot(&self, core: ntcp::ConnectionId) -> Option<usize> {
        self.core_slots
            .get(core, &self.live_connections, &self.connections)
    }
    fn install(
        &mut self,
        slot: usize,
        core: ntcp::ConnectionId,
        binding: Binding,
    ) -> Result<ConnId> {
        let tuple = self.endpoint.tuple(core)?;
        let state = self.endpoint.state(core)?;
        self.connections[slot].generation += 1;
        self.connections[slot].value = Some(Connection {
            core,
            local: tuple.local,
            binding,
            peer: tuple.remote,
            state,
            reason: None,
            close_requested: false,
            abort_requested: false,
            shutdown_requested: false,
            released: false,
            read_cursor: 0,
            trace_count: 0,
            pending_events: if state == State::Established { CONNECTED } else { 0 },
            record: None,
            read_waiting: true,
            write_waiting: None,
            tx_mark: 0,
            nodelay_push: false,
        });
        let taken = self.free_connections.pop();
        debug_assert_eq!(taken, Some(slot));
        occupy(&mut self.live_connections, slot);
        self.ports.take(tuple.local.port(), binding);
        let earlier = self.core_slots.insert(core, slot);
        debug_assert!(earlier.is_none_or(|s| {
            self.connections[s]
                .value
                .as_ref()
                .is_some_and(|c| c.core != core && !self.endpoint.connection_exists(c.core))
        }));
        self.register_fast_path_conn_meta(slot, core, self.connections[slot].generation);
        self.clear_empty_reader_slot(slot);
        self.touch(slot);
        if self.fast_path.is_some() && state == State::Established {
            self.maybe_graduate_fast_path(core);
        }
        self.check_live();
        Ok(self.conn_id(slot))
    }
    // A change to connection `slot` that drain_events, and a close or abort
    // in progress, must look at again: the connection is refreshed now, as
    // the drain takes the events it holds.
    fn touch(&mut self, slot: usize) {
        self.refresh_connection(slot);
        self.ready.push(slot);
        if self.connections[slot]
            .value
            .as_ref()
            .is_some_and(|c| (c.close_requested || c.abort_requested) && !c.released)
        {
            self.maintain.push(slot);
        }
    }
    // The full-scan form of `ports`, for debug builds.
    #[cfg(debug_assertions)]
    fn check_port(&self, port: u16) {
        for binding in [Binding::Bound, Binding::Ephemeral] {
            assert_eq!(
                self.ports.users(port, binding) as usize,
                self.connections
                    .iter()
                    .filter_map(|s| s.value.as_ref())
                    .filter(|c| c.local.port() == port && c.binding == binding)
                    .count()
                    + if binding == Binding::Bound {
                        self.listeners
                            .iter()
                            .filter_map(|s| s.value.as_ref())
                            .filter(|l| l.port == port)
                            .count()
                    } else {
                        0
                    }
            );
        }
    }
    #[cfg(not(debug_assertions))]
    fn check_port(&self, _port: u16) {}
    fn port_in_use(&self, port: u16) -> bool {
        self.check_port(port);
        self.ports.users(port, Binding::Bound) != 0
            || self.ports.users(port, Binding::Ephemeral) != 0
            || self.endpoint.time_wait_holds_port(port)
    }
    fn scoped(&self, tuple: Tuple) -> ntcp::ScopedTuple {
        scoped_tuple(tuple, self.ingress.link())
    }
    //= https://www.rfc-editor.org/rfc/rfc6056#section-3.3.4
    //# The array "table[]" assures that successive transport-protocol
    //# instances with the same remote endpoint will use increasing ephemeral
    //# port numbers.
    fn allocate_port(&mut self, peer: SocketAddr) -> Result<u16> {
        self.check_port(*self.config.ephemeral_ports.start());
        let (local, link) = (self.config.local_address, self.ingress.link());
        let (endpoint, ports, flows) = (&self.endpoint, &self.ports, &self.flows);
        let unique = |candidate| {
            ports.users(candidate, Binding::Bound) == 0
                && !endpoint.tuple_in_use(scoped_tuple(
                    Tuple { local: SocketAddr::new(local, candidate), remote: peer },
                    link,
                ))
        };
        let selected = if self.tagged_ports.is_empty() {
            self.ephemeral.select(
                self.now,
                local,
                peer,
                self.config.ephemeral_ports.clone(),
                |candidate| {
                    flows.as_ref().is_none_or(|f| f.owns(candidate, peer) && !f.listened(candidate))
                        && unique(candidate)
                },
            )
        } else {
            let tagged = &self.tagged_ports;
            self.ephemeral
                .select_among(self.now, local, peer, tagged.len(), |i| unique(tagged[i]))
                .map(|i| tagged[i])
        };
        selected.ok_or(Error::AddressNotAvailable)
    }
    pub fn connect(&mut self, peer: SocketAddr) -> Result<ConnId> {
        self.connect_from(peer, None)
    }
    pub fn connect_from(&mut self, peer: SocketAddr, local_port: Option<u16>) -> Result<ConnId> {
        self.connect_with(peer, ConnectOptions { local_port, ..ConnectOptions::default() })
    }
    /// Active open with optional explicit local port and locked pre-SYN send/receive buffer sizes.
    pub fn connect_with(&mut self, peer: SocketAddr, options: ConnectOptions) -> Result<ConnId> {
        let ConnectOptions { local_port, send_buffer, receive_buffer } = options;
        self.running()?;
        let send_buffer = send_buffer.map(send_size).transpose()?;
        let receive_buffer = receive_buffer.map(receive_size).transpose()?;
        if matches!(peer, SocketAddr::V6(a) if a.scope_id() != 0 || a.flowinfo() != 0) {
            return Err(Error::Unsupported(
                "OS socket scope IDs and flow labels; native groups select their own link",
            ));
        }
        let slot = self.free_connection_slot()?;
        let (port, binding) = match local_port {
            Some(0) => return Err(Error::InvalidConfig("zero local port")),
            Some(p) if self.flows.as_ref().is_some_and(|f| !f.owns(p, peer)) => {
                return Err(Error::InvalidConfig(
                    "another member of the shared flows owns this local port's flow",
                ));
            }
            Some(p) if self.port_in_use(p) => return Err(Error::Tcp(EndpointError::AddressInUse)),
            Some(p) => (p, Binding::Bound),
            None => (self.allocate_port(peer)?, Binding::Ephemeral),
        };
        let local = SocketAddr::new(self.config.local_address, port);
        let mut transport = ntcp::ActiveOpenOptions::from(&self.config.tcp.connection);
        transport.send_capacity = send_buffer.unwrap_or(transport.send_capacity);
        transport.receive_capacity = receive_buffer.unwrap_or(transport.receive_capacity);
        let options = ntcp::ManagedOpenOptions {
            transport,
            dscp: self.config.tcp.dscp,
            ipv4_options: Default::default(),
            registration: None,
            receive_authority: None,
        };
        let scoped = self.scoped(Tuple { local, remote: peer });
        let core = self.endpoint.connect_scoped_with_path_provider(
            self.now,
            scoped,
            options,
            &mut self.host,
        )?;
        if let Err(e) = self
            .endpoint
            .set_tx_timestamp_capacity(core, self.config.tx_timestamp_phases)
            .and_then(|_| self.endpoint.set_rx_timestamp_capacity(core, self.config.rx_timestamp_ranges))
            .and_then(|_| receive_buffer.map_or(Ok(()), |b| self.endpoint.set_receive_buffer(core, b)))
            .and_then(|_| send_buffer.map_or(Ok(()), |b| self.endpoint.set_send_buffer(core, b)))
        {
            self.fail_open_cleanup(core, e, true)?;
        }
        self.install(slot, core, binding)
    }
    pub fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenerId> {
        self.running()?;
        if self.flows.as_ref().is_some_and(|f| !f.may_listen(port)) {
            return Err(Error::InvalidConfig("another member of the shared flows owns this tagged port"));
        }
        let slot = *self.free_listeners.last().ok_or(Error::Capacity)?;
        let address = SocketAddr::new(self.config.local_address, port);
        let zone = match address.ip() {
            std::net::IpAddr::V6(a) if a.is_unicast_link_local() => Some(self.ingress.link()),
            _ => None,
        };
        let core = self.endpoint.listen_scoped(address, zone, backlog)?;
        if let Err(e) = self.endpoint.set_listener_rx_timestamp_capacity(core, self.config.rx_timestamp_ranges) {
            let _ = self.endpoint.close_listener(core);
            return Err(e.into());
        }
        self.listeners[slot].generation += 1;
        self.listeners[slot].value = Some(Listener {
            core,
            port,
            closing: false,
            core_closed: false,
            acceptable: false,
            flows_registered: self.flows.is_some(),
        });
        let taken = self.free_listeners.pop();
        debug_assert_eq!(taken, Some(slot));
        occupy(&mut self.live_listeners, slot);
        self.ports.take(port, Binding::Bound);
        self.listener_map.insert(core, slot);
        if let Some(flows) = &mut self.flows {
            flows.listen(port);
            if let Some((epoch, shared_last_cookie_us)) = flows.take_listener_cookie_sync(port) {
                let _ = self.endpoint.set_listener_cookie_epoch(core, epoch);
                let _ = self.endpoint.set_listener_shared_cookie_time(core, shared_last_cookie_us);
            }
        }
        self.sync_listener_cookie_state();
        self.check_live();
        Ok(ListenerId { instance: self.instance, slot, generation: self.listeners[slot].generation })
    }
    pub fn accept(&mut self, listener: ListenerId) -> Result<ConnId> {
        self.running()?;
        let slot = self.free_connection_slot()?;
        let core_listener = self.open_listener_core(listener)?;
        let core = match self.endpoint.accept(core_listener) {
            Ok(core) => core,
            Err(EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                return Err(Error::WouldBlock(BlockReason::Accept));
            }
            Err(e) => return Err(e.into()),
        };
        if let Err(e) = self.endpoint.set_tx_timestamp_capacity(core, self.config.tx_timestamp_phases) {
            self.fail_open_cleanup(core, e, false)?;
        }
        let acceptable = self.endpoint.listener_queue_info(core_listener)?.0 != 0;
        self.listeners[listener.slot].value.as_mut().unwrap().acceptable = acceptable;
        if acceptable {
            self.ready.push(self.connections.len() + listener.slot);
        }
        self.install(slot, core, Binding::Bound)
    }
    pub fn close_listener(&mut self, listener: ListenerId) -> Result<()> {
        self.running()?;
        if self.listener(listener)?.closing {
            return Err(Error::InvalidHandle);
        }
        let (core, port, core_closed, unregister_flows) = {
            let l = self.listeners[listener.slot].value.as_mut().unwrap();
            l.closing = true;
            let unregister_flows = std::mem::replace(&mut l.flows_registered, false);
            (l.core, l.port, l.core_closed, unregister_flows)
        };
        if unregister_flows && let Some(flows) = &mut self.flows {
            flows.unlisten(port);
        }
        if !core_closed {
            self.cancel_listener_tx(core)?;
            match self.endpoint.close_listener(core) {
                Ok(()) => {
                    self.listeners[listener.slot].value.as_mut().unwrap().core_closed = true;
                    let _ = self.host.collect(&self.endpoint);
                }
                Err(EndpointError::OutputReserved) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.request_maintenance(self.connections.len() + listener.slot);
        Ok(())
    }
    // Queues `index` for the next drive, for a teardown the caller asks for.
    fn request_maintenance(&mut self, index: usize) {
        self.maintain.push(index);
        self.teardown_requested = true;
    }
    /// Bind caller `RecordKey` for `drain_record_events` (idempotent; changing key is `InvalidConfig`).
    pub fn bind_record(&mut self, id: ConnId, key: RecordKey) -> Result<()> {
        self.running()?;
        let c = id.connection_mut(self.instance, &mut self.connections)?;
        if c.is_closed_or_released() {
            return Err(Error::InvalidHandle);
        }
        if c.record.is_some_and(|old| old != key) {
            return Err(Error::InvalidConfig("connection already bound to a different record"));
        }
        c.record = Some(key);
        Ok(())
    }
    pub fn connection_info(&self, id: ConnId) -> Result<ConnectionInfo> {
        let c = self.conn(id)?;
        let (state, reason) = match self.endpoint.stream_state(c.core) {
            Ok(stream) if !c.released && !self.stopped => (stream.state(), stream.close_reason()),
            _ => (c.state, c.reason),
        };
        Ok(ConnectionInfo {
            local: c.local,
            peer: c.peer,
            state,
            reason,
            application_closed: c.close_requested || c.abort_requested,
            network_stopped: self.stopped,
        })
    }
    /// Level-triggered readiness for `id` (`poll(2)`/`tcp_poll` semantics), arming false edges.
    pub fn readiness(&mut self, id: ConnId) -> Result<Readiness> {
        self.running()?;
        let c = self.conn_open_mut(id)?;
        let (core, shut) = (c.core, c.shutdown_requested);
        if self.has_active_fast_path_flows()
            && let Some(r) = self.readiness_fast_path(id)
        {
            return Ok(r);
        }
        // A write would hand over what the stack has parked, so try that first. Only once: a refusal
        // has walked all flights, and the next drive after there is memory tries again.
        let core_slot = core.index() as u32;
        if self.endpoint.fast_path_slot_sync_pending(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            core::hint::cold_path();
            let _ = self.sync_fast_path_conn_to_cold(core);
        }
        let stream = self.endpoint.stream_state(core)?;
        let state = stream.state();
        let read_closed = read_closed(state);
        let closed = matches!(state, State::Closing | State::LastAck | State::TimeWait | State::Closed);
        let core_readable = read_closed || stream.readable_bytes() != 0;
        let open = matches!(state, State::Established | State::CloseWait);
        let writable = open
            && !shut
            && self
                .fast_path_writable_override(id.slot, core)
                .unwrap_or_else(|| stream.writable(None, TxTimestampRequest::default()));
        let readable = core_readable || (self.fast_path_active_flag && self.has_fast_path_rx_slot(id.slot));
        let c = self.connections[id.slot].value.as_mut().unwrap();
        if !readable {
            c.read_waiting = true;
        }
        if open && !writable && c.write_waiting.is_none() {
            c.write_waiting = Some(TxTimestampRequest::default());
        }
        Ok(Readiness { readable, writable, read_closed, closed })
    }
    /// Level-triggered accept readiness for `listener`.
    pub fn acceptable(&self, listener: ListenerId) -> Result<bool> {
        if self.stopped { return Err(Error::Stopped); }
        Ok(self.endpoint.listener_queue_info(self.open_listener_core(listener)?)?.0 != 0)
    }
    pub fn send_progress(&self, id: ConnId) -> Result<SendProgress> {
        let c = self.conn(id)?;
        let mut progress = self.endpoint.send_progress(c.core)?;
        if self.fast_path_burst_active() {
            let pending = self.fast_path_pending_tx_bytes(id, c.core.index() as u32);
            if pending != 0 {
                progress.queued_end = progress.queued_end.saturating_add(pending as u64);
                progress.next_write_sequence =
                    progress.next_write_sequence.wrapping_add(pending as u32);
            }
        }
        Ok(progress)
    }
    pub fn rx_timestamp_status(&self, id: ConnId) -> Result<RxTimestampStatus> {
        Ok(self.endpoint.rx_timestamp_status(self.conn(id)?.core)?)
    }
    /// Live TCP transport metrics (`TCP_INFO` equivalent) for `id`, including fast-path state.
    pub fn transport_info(&self, id: ConnId) -> Result<TransportInfo> {
        let c = self.conn(id)?;
        if c.released {
            return Err(Error::InvalidHandle);
        }
        let mut info = self.endpoint.transport_info(c.core)?;
        if self.has_any_fast_path_rx() {
            info.receive_used = info.receive_used.saturating_add(self.fast_path_unread_rx_bytes(id.slot));
        }
        if self.fast_path_burst_active() {
            let core_slot = c.core.index() as u32;
            let pending = self.fast_path_pending_tx_bytes(id, core_slot);
            info.notsent_bytes = info.notsent_bytes.saturating_add(pending);
            info.send_used = info.send_used.saturating_add(pending);
            if let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot)
                && hot.has_flight()
            {
                let fast_unacked = if hot.tx_slot == ntcp::FAST_PATH_NONE_U16 {
                    1
                } else {
                    u32::from(hot.tx_slot & fast_path::PIPE_SLOT_COUNT_MASK)
                };
                info.send_used = info.send_used.saturating_add(hot.flight_bytes() as usize);
                info.unacked = info.unacked.saturating_add(fast_unacked);
            }
        }
        Ok(info)
    }
    /// Queues `data` on connection `id` with PUSH on its last byte (sent by `push` or `drive`).
    pub fn try_write(
        &mut self,
        id: ConnId,
        data: &[u8],
        options: WriteOptions,
    ) -> Result<WriteReceipt> {
        if options.timestamps.software_transmit || options.timestamps.hardware_transmit {
            return Err(Error::Unsupported("native backend transmit timestamps"));
        }
        self.running()?;
        if self.has_fast_path_write_work()
            && options.timestamps == TxTimestampRequest::default()
            && !data.is_empty()
            && let Some(res) = self.try_write_fast_path_buffered(id, data)
        {
            return res;
        }
        if self.has_fast_path_drive_work() {
            core::hint::cold_path();
            self.sync_fast_path_conn_for_write(id)?;
        }
        let mut turn = id.turn::<true>(self.instance, &mut self.connections)?;
        let (start, accepted) = if options.timestamps == TxTimestampRequest::default() {
            turn.write_plain(&mut self.endpoint, data, true)?
        } else {
            turn.write_timestamped(
                &mut self.endpoint,
                self.config.tx_timestamp_phases,
                data,
                options.timestamps,
            )?
        };
        Ok(WriteReceipt {
            accepted,
            range: TxStreamRange { start, end: start + accepted as u64 },
        })
    }

    /// Queues a scalar write without timestamps and pushes once when full or `push_short`.
    #[inline(always)]
    pub fn write_turn(
        &mut self,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        now: impl FnOnce() -> Instant,
    ) -> Result<(usize, Option<TimedPush>)> {
        if self.has_fast_path_write_work() && id.instance == self.instance {
            let mut now = Some(now);
            debug_assert!(id.slot < (1usize << (usize::BITS - 1)));
            let slot_and_push = id.slot | (usize::from(push_short) << (usize::BITS - 1));
            let fast =
                self.write_turn_fast_enabled(slot_and_push, id.generation, data, &mut now);
            if fast.is_fast_push_ok() {
                return Ok((data.len(), Some((fast.instant(), Ok(fast.push_report())))));
            }
            return self.write_turn_fast_finish_cold(fast, id, data, push_short, now);
        }
        self.with_stream_turn(
            #[inline(always)]
            move |net| {
                net.push_turn::<false, true, _>(id, move |owner, endpoint, _| {
                    let (_, accepted) = owner.write_plain(endpoint, data, false)?;
                    let push = accepted != 0 && (accepted == data.len() || push_short);
                    Ok((accepted, push.then(now)))
                })
            },
        )
    }

    #[inline(never)]
    fn write_turn_fast_enabled<F: FnOnce() -> Instant>(
        &mut self,
        slot_and_push: usize,
        generation: u64,
        data: &[u8],
        now: &mut Option<F>,
    ) -> fast_path::FastWriteOutcome {
        if self.fast_path_drive_mode == FAST_PATH_DRIVE_QUIESCED {
            core::hint::cold_path();
            let _ = self.rearm_fast_path_if_active();
        }
        if data.is_empty() {
            return fast_path::FastWriteOutcome::FALLBACK;
        }
        self.write_turn_fast_path(slot_and_push, generation, data, now)
    }

    #[cold]
    #[inline(never)]
    fn write_turn_fast_finish_cold<F: FnOnce() -> Instant>(
        &mut self,
        fast: fast_path::FastWriteOutcome,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        now: Option<F>,
    ) -> Result<(usize, Option<TimedPush>)> {
        if let Some(result) = self.take_fast_write_result(fast) {
            return result;
        }
        let now = now.expect("write_turn_fast_path leaves clock unread on fallback");
        self.with_stream_turn(
            #[inline(always)]
            move |net| {
                net.push_turn::<true, true, _>(id, move |owner, endpoint, _| {
                    let (_, accepted) = owner.write_plain(endpoint, data, false)?;
                    let push = accepted != 0 && (accepted == data.len() || push_short);
                    Ok((accepted, push.then(now)))
                })
            },
        )
    }

    /// What a fast write that is not `fast_push_ok` did; `None` when it fell back, having
    /// written nothing and left the clock unread.
    #[inline(always)]
    fn take_fast_write_result(
        &mut self,
        fast: fast_path::FastWriteOutcome,
    ) -> Option<Result<(usize, Option<TimedPush>)>> {
        if fast.is_accepted_no_push() {
            return Some(Ok((fast.value as usize, None)));
        }
        if fast.is_fallback() {
            return None;
        }
        let stored = self.fast_path.as_deref_mut().unwrap().cold_write_result.take();
        Some(stored.expect("cold_write_result populated for COLD_STORED"))
    }

    /// [`Self::write_turn`] of the bytes of `bufs` in order, as one write (`writev`/`sendmsg`
    /// semantics): PUSH only on the last byte accepted.
    ///
    /// Slices that together fit a fast-path segment are joined first, so that a small write in
    /// pieces takes the path of one in a single slice. All others, and what the fast path turns
    /// down, go the way of [`Self::try_write_vectored`] and [`Self::push`]; a full send buffer may
    /// then end the write at a slice.
    pub fn write_turn_vectored(
        &mut self,
        id: ConnId,
        bufs: &[std::io::IoSlice<'_>],
        push_short: bool,
        now: impl FnOnce() -> Instant,
    ) -> Result<(usize, Option<TimedPush>)> {
        let offered: usize = bufs.iter().map(|b| b.len()).sum();
        let mut now = Some(now);
        let mut fast = fast_path::FastWriteOutcome::FALLBACK;
        if offered <= FAST_PATH_RETX_SLOT_BYTES
            && self.has_fast_path_write_work()
            && id.instance == self.instance
            && let Some(joined) = self.fast_path.as_deref_mut().unwrap().take_joined_write(&mut self.endpoint, bufs)
        {
            debug_assert!(id.slot < (1usize << (usize::BITS - 1)));
            let slot_and_push = id.slot | (usize::from(push_short) << (usize::BITS - 1));
            fast = self.write_turn_fast_enabled(slot_and_push, id.generation, &joined, &mut now);
            self.fast_path.as_deref_mut().unwrap().handoff_payload_scratch = joined;
        }
        if fast.is_fast_push_ok() {
            return Ok((offered, Some((fast.instant(), Ok(fast.push_report())))));
        }
        self.write_turn_vectored_finish(fast, id, bufs, offered, push_short, now)
    }

    #[inline(never)]
    fn write_turn_vectored_finish<F: FnOnce() -> Instant>(
        &mut self,
        fast: fast_path::FastWriteOutcome,
        id: ConnId,
        bufs: &[std::io::IoSlice<'_>],
        offered: usize,
        push_short: bool,
        now: Option<F>,
    ) -> Result<(usize, Option<TimedPush>)> {
        if let Some(result) = self.take_fast_write_result(fast) {
            return result;
        }
        let accepted = self.try_write_vectored(id, bufs)?.accepted;
        if accepted == 0 || (accepted != offered && !push_short) {
            return Ok((accepted, None));
        }
        let now = now.expect("write_turn_fast_path leaves clock unread on fallback")();
        Ok((accepted, Some((now, self.push(id, now)))))
    }

    #[inline]
    fn with_stream_turn<R>(&mut self, operation: impl FnOnce(&mut Self) -> R) -> R {
        Endpoint::with_stream_turn(self, |net| &mut net.endpoint, operation)
    }

    /// Vectored send (`writev`/`sendmsg` semantics): PUSH only on the last byte accepted.
    pub fn try_write_vectored(
        &mut self,
        id: ConnId,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Result<WriteReceipt> {
        self.running()?;
        if self.has_fast_path_write_work()
            && let Some(res) = self.try_write_vectored_fast_path(id, bufs)
        {
            return res;
        }
        self.with_stream_turn(move |net| net.write_vectored_in_turn(id, bufs))
    }

    fn write_vectored_in_turn(
        &mut self,
        id: ConnId,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Result<WriteReceipt> {
        if self.has_fast_path_drive_work() {
            core::hint::cold_path();
            self.sync_fast_path_conn_for_write(id)?;
        }
        let connection = id.writer(self.instance, &mut self.connections)?;
        let core = connection.core;
        let start = write_position(self.endpoint.stream_state(core)?)?;
        let last = bufs.iter().rposition(|b| !b.is_empty());
        let mut accepted = 0;
        // Whether the bytes taken end without PUSH: a slice written as
        // promising more (MSG_MORE) ended the write.
        let mut unpushed = false;
        for (index, buf) in bufs.iter().enumerate() {
            if buf.is_empty() {
                continue;
            }
            let more = Some(index) != last;
            let result = self.endpoint.write_with_timestamp(
                core,
                buf,
                more,
                false,
                None,
                TxTimestampRequest::default(),
            );
            let taken = match result {
                Ok(n) => n,
                Err(_) if accepted != 0 => {
                    connection.write_waiting = Some(TxTimestampRequest::default());
                    break;
                }
                Err(EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                    connection.write_waiting = Some(TxTimestampRequest::default());
                    return Err(Error::WouldBlock(BlockReason::SendBuffer));
                }
                Err(e) => return Err(e.into()),
            };
            accepted += taken;
            unpushed = more;
            if taken < buf.len() {
                connection.write_waiting = Some(TxTimestampRequest::default());
                break;
            }
        }
        let end = start + accepted as u64;
        if unpushed {
            self.endpoint.finish_send(core, end, false, false, false)?;
        }
        Ok(WriteReceipt {
            accepted,
            range: TxStreamRange { start, end },
        })
    }
    /// Reads available stream bytes into `out`. If data, the end of the stream or an error is left
    /// to read, [`Event::Readable`] comes again without a drive in between. An empty `out` changes
    /// nothing.
    #[inline]
    pub fn try_read(&mut self, id: ConnId, out: &mut [u8]) -> Result<ReadOutcome> {
        let empty = out.is_empty();
        self.read_into(id, out, |len, end, last_byte_timestamps| {
            if len != 0 {
                ReadOutcome::Data {
                    len,
                    range: TxStreamRange { start: end - len as u64, end },
                    last_byte_timestamps,
                }
            } else if empty {
                ReadOutcome::EmptyBuffer
            } else {
                ReadOutcome::Eof
            }
        })
    }

    /// Reads as [`Self::try_read`], also returning the number of valid entries in `ranges`.
    /// `ranges[..count]` holds retained timestamps sorted by absolute stream offset and
    /// clipped to the bytes read. For a record ending at exclusive offset `E`, look up
    /// the span containing `E - 1`. Gaps and missing hardware timestamps stay unstamped.
    /// Returns [`Error::Capacity`] without consuming data if the spans do not fit.
    pub fn try_read_with_rx_ranges(
        &mut self,
        id: ConnId,
        out: &mut [u8],
        ranges: &mut [RxReadTimestamps],
    ) -> Result<(ReadOutcome, usize)> {
        let count = if self.config.rx_timestamp_ranges != 0 && !out.is_empty() {
            self.running()?;
            let core = self.conn_open_mut(id)?.core;
            self.endpoint.peek_rx_ranges(core, out.len(), ranges)?
        } else {
            0
        };
        let read = self.try_read(id, out)?;
        ranges[..count].sort_unstable_by_key(|r| r.start);
        Ok((read, count))
    }

    /// Reads as `try_read`, returning copied bytes (`0` on EOF or empty `out`).
    #[inline]
    pub fn try_read_len(&mut self, id: ConnId, out: &mut [u8]) -> Result<usize> {
        self.read_into(id, out, |len, _, _| len)
    }

    /// Whether hardware TCP LRO is enabled on the underlying backend.
    #[inline]
    pub fn rx_lro_enabled(&self) -> bool {
        self.io.rx_lro_enabled()
    }

    /// Zero-copy receive into caller-supplied [`ntcp_io::RxFrame`] slots with `try_read` semantics.
    #[inline]
    pub fn try_read_frames(
        &mut self,
        id: ConnId,
        out: &mut [Option<ntcp_io::RxFrame>],
    ) -> Result<ReadFramesOutcome> {
        let empty = out.is_empty();
        let (frames, bytes, end, _) = self.read_target(id, FrameReadTarget(out))?;
        #[cfg(debug_assertions)]
        {
            self.frames_handed_out += out[..frames].iter().flatten().filter(|f| !f.is_heap()).count();
        }
        Ok(if frames != 0 {
            ReadFramesOutcome::Data {
                frames,
                bytes,
                range: TxStreamRange { start: end - bytes as u64, end },
            }
        } else if empty {
            ReadFramesOutcome::EmptyBuffer
        } else {
            ReadFramesOutcome::Eof
        })
    }

    #[inline(always)]
    fn read_into<R>(
        &mut self,
        id: ConnId,
        out: &mut [u8],
        report: impl FnOnce(usize, u64, Option<RxReadTimestamps>) -> R,
    ) -> Result<R> {
        let (_, len, end, timestamps) = self.read_target(id, ByteReadTarget(out))?;
        Ok(report(len, end, timestamps))
    }

    #[inline(always)]
    fn read_target<T: NativeReadTarget>(
        &mut self,
        id: ConnId,
        target: T,
    ) -> Result<(usize, usize, u64, Option<RxReadTimestamps>)> {
        if self.empty_reader == Some(id) && !target.is_empty() {
            // The last read held this live stream at the current clock.
            // Input (fast or ordinary), output, closure and recycling all
            // invalidate the hint, so the connection has nothing to read.
            let c = self.connections[id.slot].value.as_mut().unwrap();
            debug_assert!(!self.stopped && !c.close_requested && !c.abort_requested && !c.released);
            debug_assert!(
                (self.endpoint.fast_path_slot_hot(c.core.index() as u32).is_some_and(|h| h.fast_ok())
                    || self.endpoint.fast_path_slot_sync_pending(c.core.index() as u32))
                    && self.endpoint.fast_path_unread(c.core.index() as u32) == 0
                    || self
                        .endpoint
                        .stream_io(c.core)
                        .is_ok_and(|s| s.read_available().is_none())
            );
            c.pending_events &= !READABLE;
            c.read_waiting = true;
            return Err(Error::WouldBlock(BlockReason::Receive));
        }
        if self.fast_path.is_some() && id.instance == self.instance {
            let fast = self.read_target_fast_enabled(id.slot, id.generation, target);
            if fast.is_fast_bytes() {
                return Ok((0, fast.bytes(), fast.cursor, None));
            }
            if fast.is_would_block_recv() {
                return Err(Error::WouldBlock(BlockReason::Receive));
            }
            if fast.is_fast_frames() {
                return Ok((fast.frames(), fast.frame_bytes(), fast.cursor, None));
            }
            return self.take_cold_read_result();
        }
        self.read_target_cold_only(id, target)
    }

    #[cold]
    #[inline(never)]
    fn store_cold_read_result(
        &mut self,
        res: Result<(usize, usize, u64, Option<RxReadTimestamps>)>,
    ) -> fast_path::FastReadOutcome {
        self.fast_path.as_deref_mut().unwrap().cold_read_result = Some(res);
        fast_path::FastReadOutcome::COLD_STORED
    }

    #[cold]
    #[inline(never)]
    fn take_cold_read_result(&mut self) -> Result<(usize, usize, u64, Option<RxReadTimestamps>)> {
        self.fast_path
            .as_deref_mut()
            .unwrap()
            .cold_read_result
            .take()
            .expect("cold_read_result populated for COLD_STORED")
    }

    #[inline(always)]
    fn pack_fast_read_result(
        &mut self,
        res: Result<(usize, usize, u64, Option<RxReadTimestamps>)>,
    ) -> fast_path::FastReadOutcome {
        match res {
            Ok((frames, total, cursor, None)) => {
                match fast_path::FastReadOutcome::fast_frames(frames, total, cursor) {
                    Some(outcome) => outcome,
                    None => self.store_cold_read_result(Ok((frames, total, cursor, None))),
                }
            }
            Err(Error::WouldBlock(BlockReason::Receive)) => {
                fast_path::FastReadOutcome::WOULD_BLOCK_RECV
            }
            other => self.store_cold_read_result(other),
        }
    }

    #[inline(never)]
    fn read_target_cold_only<T: NativeReadTarget>(
        &mut self,
        id: ConnId,
        target: T,
    ) -> Result<(usize, usize, u64, Option<RxReadTimestamps>)> {
        self.read_target_impl::<false, T>(id, target)
    }

    #[inline(never)]
    fn read_target_fast_enabled<T: NativeReadTarget>(
        &mut self,
        slot: usize,
        generation: u64,
        mut target: T,
    ) -> fast_path::FastReadOutcome {
        if self.has_any_fast_path_rx() {
            let fast = self.read_target_fast_path(slot, generation, &mut target);
            if !fast.is_no_fast_rx() {
                return fast;
            }
        }
        if !self.stopped
            && !target.is_empty()
            && self.has_active_fast_path_flows()
            && let Ok(c) = conn_slot_mut(&mut self.connections, slot, generation)
            && !c.is_closed_or_released()
        {
            let core_slot = c.core.index() as u32;
            if self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
            {
                c.read_waiting = true;
                c.pending_events &= !READABLE;
                return fast_path::FastReadOutcome::WOULD_BLOCK_RECV;
            }
        }
        let id = ConnId {
            instance: self.instance,
            slot,
            generation,
        };
        self.read_target_fast_cold_fallback(id, target)
    }

    #[inline(always)]
    fn read_target_fast_path<T: NativeReadTarget>(
        &mut self,
        slot: usize,
        generation: u64,
        target: &mut T,
    ) -> fast_path::FastReadOutcome {
        if let Err(err) = self
            .running()
            .and_then(|()| self.conn_open_slot_mut(slot, generation).map(|_| ()))
        {
            core::hint::cold_path();
            return self.store_cold_read_result(Err(err));
        }
        if target.is_empty() {
            self.flush_fast_read_cursor(slot);
            let cursor = self.connections[slot].value.as_ref().unwrap().read_cursor;
            return fast_path::FastReadOutcome::fast_bytes(0, cursor);
        }
        let (frames, total) = match target.drain_fast(self, slot, generation) {
            Ok((0, 0)) => return fast_path::FastReadOutcome::NO_FAST_RX,
            Ok(pair) => pair,
            Err(err) => {
                core::hint::cold_path();
                return self.store_cold_read_result(Err(err));
            }
        };
        self.flush_fast_read_cursor(slot);
        let more_fast = self.has_fast_path_rx_slot(slot);
        let core = self.connections[slot].value.as_ref().unwrap().core;
        let core_slot = core.index() as u32;
        if self.endpoint.fast_path_slot_hot(core_slot).is_some_and(|h| h.fast_ok()) {
            let c = self.connections[slot].value.as_mut().unwrap();
            let cursor = c.read_cursor;
            c.read_waiting = true;
            c.pending_events = (c.pending_events & !READABLE) | (u8::from(more_fast) * READABLE);
            let (has_pending, has_writer) = (c.pending_events != 0, c.write_waiting.is_some());
            if has_pending || (has_writer && self.slot_write_waiting_ready(slot)) {
                self.queue_after_read(slot, total != 0 && more_fast, has_writer);
            }
            return match fast_path::FastReadOutcome::fast_frames(frames, total, cursor) {
                Some(outcome) => outcome,
                None => self.store_cold_read_result(Ok((frames, total, cursor, None))),
            };
        }
        let id = ConnId {
            instance: self.instance,
            slot,
            generation,
        };
        self.read_target_fast_mixed_cold(id, target, core, core_slot, frames, total, more_fast)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn read_target_fast_mixed_cold<T: NativeReadTarget>(
        &mut self,
        id: ConnId,
        target: &mut T,
        core: ntcp::ConnectionId,
        core_slot: u32,
        mut frames: usize,
        mut total: usize,
        more_fast: bool,
    ) -> fast_path::FastReadOutcome {
        let mut sync_still_pending = false;
        if self.endpoint.fast_path_slot_sync_pending(core_slot) {
            let _ = self.sync_fast_path_conn_to_cold_for_read(core);
            sync_still_pending = self.endpoint.fast_path_slot_sync_pending(core_slot);
        }
        let (mut metadata, mut core_available, mut core_read) = (None, 0usize, false);
        let (mut core_state, mut core_reason) = {
            let c = self.connections[id.slot].value.as_ref().unwrap();
            (c.state, c.reason)
        };
        if !more_fast && !sync_still_pending && target.has_room(frames, total) {
            let timestamps = (self.config.rx_timestamp_ranges != 0).then_some(&mut metadata);
            if let Ok(ColdReadResult::Read {
                state,
                available,
                reason,
                result: Ok((extra_frames, extra_bytes, waiting)),
            }) = target.read_cold(&mut self.endpoint, core, frames, total, timestamps)
            {
                (core_read, core_state, core_reason) = (true, state, reason);
                core_available = available.saturating_sub(extra_bytes);
                frames += extra_frames;
                total += extra_bytes;
                if let Some(c) = self.connections[id.slot].value.as_mut() {
                    c.read_cursor += extra_bytes as u64;
                }
                if waiting {
                    self.empty_reader = Some(id);
                }
            }
        }
        let more_core = if sync_still_pending {
            false
        } else if core_read {
            core_available != 0 || read_closed(core_state)
        } else {
            self.endpoint
                .stream_state(core)
                .is_ok_and(|s| s.readable_bytes() != 0 || read_closed(s.state()))
        };
        let c = self.connections[id.slot].value.as_mut().unwrap();
        let cursor = c.read_cursor;
        if core_read && (core_state != c.state || core_reason != c.reason) {
            c.refresh_after_read(Seen { state: core_state, reason: core_reason, unread: more_fast || core_available != 0 });
        } else {
            c.read_waiting = true;
            c.pending_events = (c.pending_events & !READABLE) | (u8::from(more_fast || more_core) * READABLE);
        }
        let left = total != 0 && c.pending_events & READABLE != 0;
        let (has_pending, has_writer) = (c.pending_events != 0, c.write_waiting.is_some());
        if has_pending || (has_writer && self.slot_write_waiting_ready(id.slot)) {
            self.queue_after_read(id.slot, left, has_writer);
        }
        if core_read && self.flows.is_some() {
            self.wake_members_for_memory();
        }
        self.pack_fast_read_result(Ok((frames, total, cursor, metadata)))
    }

    #[cold]
    #[inline(never)]
    fn read_target_fast_cold_fallback<T: NativeReadTarget>(
        &mut self,
        id: ConnId,
        target: T,
    ) -> fast_path::FastReadOutcome {
        let res = self.read_target_impl::<true, T>(id, target);
        self.pack_fast_read_result(res)
    }

    #[inline(always)]
    fn read_target_impl<const FAST_PATH: bool, T: NativeReadTarget>(
        &mut self,
        id: ConnId,
        mut target: T,
    ) -> Result<(usize, usize, u64, Option<RxReadTimestamps>)> {
        self.running()?;
        let has_fast_flows = FAST_PATH && self.has_active_fast_path_flows();
        let c = id.connection_mut(self.instance, &mut self.connections)?;
        if c.is_closed_or_released() {
            return Err(Error::InvalidHandle);
        }
        let c = if has_fast_flows {
            let core = c.core;
            let core_slot = core.index() as u32;
            if !target.is_empty()
                && self.endpoint.fast_path_slot_hot(core_slot).is_some_and(|h| h.fast_ok())
            {
                c.read_waiting = true;
                c.pending_events &= !READABLE;
                return Err(Error::WouldBlock(BlockReason::Receive));
            }
            core::hint::cold_path();
            if !self.prepare_cold_read_with_fast_flows(id.slot, core, !target.is_empty()) {
                return Err(Error::WouldBlock(BlockReason::Receive));
            }
            self.connections[id.slot].value.as_mut().unwrap()
        } else {
            c
        };
        if target.is_empty() {
            let cursor = c.read_cursor;
            if FAST_PATH && self.fast_path_burst_active() {
                self.flush_fast_read_cursor(id.slot);
                return Ok((0, 0, self.connections[id.slot].value.as_ref().unwrap().read_cursor, None));
            }
            return Ok((0, 0, cursor, None));
        }
        let mut metadata = None;
        let timestamps = (self.config.rx_timestamp_ranges != 0).then_some(&mut metadata);
        let error = 'read: {
            let (state, available, reason, transfer) =
                match target.read_cold(&mut self.endpoint, c.core, 0, 0, timestamps) {
                    Ok(ColdReadResult::Connecting) => return Err(Error::WouldBlock(BlockReason::Connecting)),
                    Ok(ColdReadResult::Empty) => {
                        c.read_waiting = true;
                        c.pending_events &= !READABLE;
                        self.empty_reader = Some(id);
                        return Err(Error::WouldBlock(BlockReason::Receive));
                    }
                    Ok(ColdReadResult::Read { state, available, reason, result }) => {
                        (state, available, reason, result)
                    }
                    Err(EndpointError::InvalidHandle) => {
                        if c.pending_events != 0 {
                            let has_writer = c.write_waiting.is_some();
                            self.queue_after_read(id.slot, false, has_writer);
                        }
                        return Err(EndpointError::InvalidHandle.into());
                    }
                    Err(e) => break 'read e,
                };
            let terminal = state == State::Closed;
            let (frames, len, error) = match transfer {
                Ok((frames, len, waiting)) => {
                    if waiting {
                        self.empty_reader = Some(id);
                    }
                    c.read_cursor += len as u64;
                    let closed = len == 0 && terminal && reason != Some(CloseReason::Normal)
                        && !self.endpoint.stream_state(c.core).is_ok_and(|s| s.ended_by_fin());
                    (frames, len, closed.then_some(Error::ConnectionClosed(reason)))
                }
                Err(EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                    (0, 0, Some(Error::WouldBlock(BlockReason::Receive)))
                }
                Err(EndpointError::Connection(ntcp::Error::InvalidState))
                    if terminal && available == 0 && reason == Some(CloseReason::Normal) =>
                {
                    (0, 0, None)
                }
                Err(e) => break 'read e,
            };
            let unread = len < available;
            if state == c.state && reason == c.reason {
                c.read_waiting = true;
                c.pending_events =
                    (c.pending_events & !READABLE) | (u8::from(unread || read_closed(state)) * READABLE);
            } else {
                c.refresh_after_read(Seen { state, reason, unread });
            }
            let (cursor, core) = (c.read_cursor, c.core);
            let left = len != 0 && c.pending_events & READABLE != 0;
            let (has_pending, has_writer) = (c.pending_events != 0, c.write_waiting.is_some());
            if has_pending || (has_writer && self.slot_write_waiting_ready(id.slot)) {
                self.queue_after_read(id.slot, left, has_writer);
            }
            if error.is_none() && len > 0 && self.flows.is_some() {
                self.wake_members_for_memory();
            }
            if FAST_PATH && error.is_none() && len > 0 && state == State::Established {
                core::hint::cold_path();
                self.note_read_fast_path_graduation(core, unread);
            }
            if FAST_PATH && self.fast_path_drive_mode == FAST_PATH_DRIVE_QUIESCED {
                core::hint::cold_path();
                let _ = self.rearm_fast_path_if_active();
            }
            return match error {
                Some(error) => Err(error),
                None => Ok((frames, len, cursor, metadata)),
            };
        };
        c.pending_events &= !READABLE;
        c.read_waiting = true;
        let stream = self.endpoint.stream_state(c.core).ok();
        if let Some(stream) = stream {
            c.refresh(Seen::of(stream), false);
        }
        let c = self.connections[id.slot].value.as_mut().unwrap();
        let (has_pending, has_writer) = (c.pending_events != 0, c.write_waiting.is_some());
        if has_pending || (has_writer && self.slot_write_waiting_ready_with_stream(id.slot, false, stream)) {
            self.queue_after_read(id.slot, false, has_writer);
        }
        Err(error.into())
    }
    // Queues a connection that has an event after a read. News is what the read left. A read of
    // nothing leaves none: its caller knows of the end or the error it met, and one who asks for it
    // again and again may sleep. News is also a waiting writer that is ready, see `unqueued_writer`.
    // A server that reads its requests in parts comes here with each of them, so this is inlined
    // and asks only for what its caller doesn't know.
    #[inline(always)]
    fn queue_after_read(&mut self, slot: usize, left: bool, has_writer: bool) {
        let news = left || has_writer && self.unqueued_writer(slot);
        self.ready.push_as(slot, news);
    }
    // Whether a writer is ready while its connection isn't queued: the stack may have told of none,
    // as when another one's write took a chunk that has room for both.
    #[cold]
    #[inline(never)]
    fn unqueued_writer(&self, slot: usize) -> bool {
        !self.ready.contains(slot) && self.slot_write_waiting_ready(slot)
    }
    #[cold]
    #[inline(never)]
    fn sync_fast_path_conn_to_cold_for_read(&mut self, core: ntcp::ConnectionId) -> bool {
        // Indirect through a function pointer so rustc's MIR `mir_callgraph_cyclic`
        // walk from `try_read* -> read_into*` does not traverse the full cold TX/RX
        // handoff subgraph and hit the default `recursion_limit` (128), which would
        // disable local-crate MIR inlining inside `read_into_impl`. LLVM constant-
        // propagates this back to a direct call.
        let sync: fn(&mut Self, ntcp::ConnectionId) -> bool = Self::sync_fast_path_conn_to_cold;
        sync(self, core)
    }

    #[cold]
    #[inline(never)]
    fn prepare_cold_read_with_fast_flows(
        &mut self,
        slot: usize,
        core: ntcp::ConnectionId,
        non_empty: bool,
    ) -> bool {
        let core_slot = core.index() as u32;
        if non_empty && self.endpoint.fast_path_slot_sync_pending(core_slot) {
            let _ = self.sync_fast_path_conn_to_cold_for_read(core);
            if self.endpoint.fast_path_slot_sync_pending(core_slot) {
                let c = self.connections[slot].value.as_mut().unwrap();
                c.read_waiting = true;
                c.pending_events &= !READABLE;
                return false;
            }
        }
        self.flush_fast_read_cursor_cold(slot);
        true
    }

    // Shared admission retains immutable storage in TCP. The packet backend
    // may still copy it; the remaining suffix stays in the caller's Payload.
    pub fn try_write_shared(&mut self, id: ConnId, payload: &mut Payload) -> Result<WriteReceipt> {
        self.running()?;
        if self.has_fast_path_drive_work() {
            core::hint::cold_path();
            self.sync_fast_path_conn_for_write(id)?;
        }
        let connection = id.writer(self.instance, &mut self.connections)?;
        let core = connection.core;
        let start = write_position(self.endpoint.stream_state(core)?)?;
        if payload.is_empty() {
            return Ok(WriteReceipt {
                accepted: 0,
                range: TxStreamRange { start, end: start },
            });
        }
        let accepted = match self
            .endpoint
            .write_shared(core, payload.clone(), false, false, None)
        {
            Ok(n) => n,
            Err(EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                connection.write_waiting = Some(TxTimestampRequest::default());
                return Err(Error::WouldBlock(BlockReason::SendBuffer));
            }
            Err(e) => return Err(e.into()),
        };
        if accepted < payload.len() {
            connection.write_waiting = Some(TxTimestampRequest::default());
        }
        *payload = payload
            .slice(accepted..payload.len())
            .expect("accepted payload prefix");
        Ok(WriteReceipt {
            accepted,
            range: TxStreamRange {
                start,
                end: start + accepted as u64,
            },
        })
    }
    /// Enable or disable `TCP_NODELAY` for `id`.
    pub fn set_nodelay(&mut self, id: ConnId, enabled: bool) -> Result<()> {
        self.running()?;
        let core = self.conn(id)?.core;
        if !self.sync_fast_path_conn_to_cold(core) {
            return Err(Error::NoMemory);
        }
        self.endpoint.set_nagle(core, !enabled)?;
        self.set_fast_path_conn_nodelay(core, enabled);
        if enabled {
            self.conn_mut(id)?.nodelay_push = true;
        }
        self.clear_conn_reject_logged(core.index());
        self.maybe_graduate_fast_path(core);
        Ok(())
    }
    fn open_core(&self, id: ConnId) -> Result<ntcp::ConnectionId> {
        let c = self.conn(id)?;
        if c.is_closed_or_released() {
            return Err(Error::InvalidHandle);
        }
        Ok(c.core)
    }
    /// Set and lock `id`'s send buffer limit (`0 < bytes < 2^30`).
    pub fn set_send_buffer(&mut self, id: ConnId, bytes: usize) -> Result<()> {
        self.running()?;
        let core = self.open_core(id)?;
        let bytes = send_size(bytes)?;
        if !self.sync_fast_path_conn_to_cold(core) {
            return Err(Error::NoMemory);
        }
        let result = self.endpoint.set_send_buffer(core, bytes);
        if result.is_ok() {
            self.update_fast_path_send_cap(core, bytes);
            self.clear_conn_reject_logged(core.index());
            self.maybe_graduate_fast_path(core);
        }
        self.wake_members_for_memory();
        Ok(result?)
    }
    /// Set and lock `id`'s receive window (`0 < bytes <= 65535 << 14`).
    pub fn set_receive_buffer(&mut self, id: ConnId, bytes: usize) -> Result<()> {
        self.running()?;
        let core = self.open_core(id)?;
        let bytes = receive_size(bytes)?;
        self.clear_empty_reader(id);
        if !self.sync_fast_path_conn_to_cold(core) {
            return Err(Error::NoMemory);
        }
        let result = self.endpoint.set_receive_buffer(core, bytes);
        if result.is_ok() {
            self.clear_conn_reject_logged(core.index());
            self.maybe_graduate_fast_path(core);
        }
        self.wake_members_for_memory();
        Ok(result?)
    }
    /// Set and lock the initial send buffer limit inherited by future children of `listener`.
    pub fn set_listener_send_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()> {
        self.running()?;
        self.endpoint.set_listener_send_buffer(self.open_listener_core(listener)?, send_size(bytes)?)?;
        Ok(())
    }
    /// Set and lock the initial receive window inherited by future children of `listener`.
    pub fn set_listener_receive_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()> {
        self.running()?;
        self.endpoint.set_listener_receive_buffer(self.open_listener_core(listener)?, receive_size(bytes)?)?;
        Ok(())
    }
    fn open_listener_core(&self, listener: ListenerId) -> Result<ntcp::ListenerId> {
        let l = self.listener(listener)?;
        if l.closing {
            return Err(Error::InvalidHandle);
        }
        Ok(l.core)
    }
    /// Live `(send, receive)` buffer limits in bytes for `id`.
    pub fn buffer_capacities(&self, id: ConnId) -> Result<(usize, usize)> {
        Ok(self.endpoint.buffer_capacities(self.open_core(id)?)?)
    }
    /// Initial `(send, receive)` buffer limits inherited by children of `listener`.
    pub fn listener_buffer_capacities(&self, listener: ListenerId) -> Result<(usize, usize)> {
        Ok(self.endpoint.listener_buffer_capacities(self.open_listener_core(listener)?)?)
    }
    /// Queue a FIN after pending writes on `id` (`SHUT_WR`). Later writes are refused; repeating
    /// it does nothing.
    pub fn shutdown_write(&mut self, id: ConnId) -> Result<()> {
        self.running()?;
        let c = self.conn_open_mut(id)?;
        if c.shutdown_requested {
            return Ok(());
        }
        let core = c.core;
        self.clear_empty_reader(id);
        if self.sync_fast_path_conn_to_cold(core) {
            match self.endpoint.shutdown(core) {
                Ok(()) => return Ok(()),
                Err(EndpointError::OutputReserved) => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Until the output is out or memory allows the handoff.
        self.conn_mut(id)?.shutdown_requested = true;
        self.request_maintenance(id.slot);
        Ok(())
    }
    pub fn close(&mut self, id: ConnId) -> Result<()> {
        // Defer synchronous hardware rte_flow_destroy until slot reclamation so
        // graceful close bursts emit FIN+ACK immediately without FW stalls.
        self.request_teardown(id, false)
    }
    pub fn abort(&mut self, id: ConnId) -> Result<()> {
        self.request_teardown(id, true)
    }
    fn request_teardown(&mut self, id: ConnId, abort: bool) -> Result<()> {
        self.running()?;
        self.conn(id)?;
        // Unread data is lost with a close, which a reset tells the peer (RFC 9293, SHLD-3): the
        // stack does so for the data it holds.
        let abort = abort || self.has_pending_fast_rx_slot(id.slot);
        let c = self.conn_mut(id)?;
        let core = c.core;
        if abort {
            c.abort_requested = true;
        } else {
            c.close_requested = true;
        }
        c.pending_events &= !READABLE;
        c.read_waiting = false;
        c.write_waiting = None;
        let released = c.released;
        self.clear_empty_reader(id);
        let _ = self.clear_fast_path_conn_state(id.slot, core, abort);
        self.touch(id.slot);
        if !released {
            self.request_maintenance(id.slot);
        }
        Ok(())
    }

    fn refresh_connection(&mut self, slot: usize) {
        if self.stopped {
            return;
        }
        let Some(c) = self.connections[slot].value.as_mut() else {
            return;
        };
        if c.released {
            return;
        }
        if let Ok(stream) = self.endpoint.stream_state(c.core) {
            c.refresh(Seen::of(stream), false);
        }
    }
    // The endpoint's events into the network's queues. An endpoint without
    // any (`Endpoint::has_events`) gives none until another call changes it.
    // Returns whether it still holds some: a full queue of network-wide events
    // takes no more.
    #[inline]
    fn collect_core_events(&mut self) -> bool {
        if !self.endpoint.has_events() {
            return false;
        }
        self.collect_events_pass::<false, false>();
        self.endpoint.has_events()
    }

    #[inline]
    pub(crate) fn collect_core_events_for_drive<const FAST_PATH: bool>(&mut self) {
        if self.endpoint.has_events() {
            self.collect_events_pass::<FAST_PATH, true>();
        }
    }

    // A network-wide event, counted with those of the slots.
    fn queue_event(&mut self, event: QueuedEvent) {
        self.events.push_back(event);
        self.ready.queued += 1;
    }

    #[inline(never)]
    fn collect_events_pass<const FAST_PATH: bool, const GRADUATE: bool>(&mut self) {
        while self.events.len() < self.event_capacity {
            match self.endpoint.next_event_with_state(|e, stream| {
                (e.readable || e.half_closed, Seen::of(stream), e.tx_timestamps)
            }) {
                Some(ntcp::Event::Connection(core, (arrived, seen, timestamps))) => {
                    let Some(slot) = self.connection_slot(core) else { continue };
                    let Some(c) = self.connections[slot].value.as_mut() else { continue };
                    let closing = c.close_requested || c.abort_requested;
                    let was_connecting = matches!(c.state, State::SynSent | State::SynReceived);
                    if !c.released && !self.stopped {
                        c.refresh(seen, arrived && !closing);
                    }
                    let became_established = FAST_PATH
                        && GRADUATE
                        && was_connecting
                        && seen.state == State::Established
                        && !closing
                        && !c.released
                        && !self.stopped;
                    let released = c.released;
                    let push_ready = c.pending_events != 0 || closing || released;
                    let has_writer = c.write_waiting.is_some();
                    if push_ready || (has_writer && self.writer_ready_or_marked(slot)) {
                        self.ready.push(slot);
                    }
                    if closing && !released {
                        self.maintain.push(slot);
                    }
                    if timestamps {
                        self.stamped.push(slot);
                    }
                    if became_established {
                        self.maybe_graduate_fast_path(core);
                    }
                }
                Some(ntcp::Event::Acceptable(core)) => {
                    if let Some(&slot) = self.listener_map.get(&core)
                        && let Some(l) = &mut self.listeners[slot].value
                    {
                        l.acceptable = true;
                        self.ready.push(self.connections.len() + slot);
                    }
                }
                Some(ntcp::Event::PassiveError { listener, tuple, error }) => {
                    if let Some(&slot) = self.listener_map.get(&listener) {
                        self.queue_event(QueuedEvent::PassiveError {
                            listener: ListenerId {
                                instance: self.instance,
                                slot,
                                generation: self.listeners[slot].generation,
                            },
                            peer: tuple.remote,
                            error,
                        });
                    }
                }
                Some(ntcp::Event::RouteAdvice(tuple)) => {
                    self.queue_event(QueuedEvent::RouteAdvice { local: tuple.local, peer: tuple.remote });
                }
                None => break,
            }
        }
    }
    #[inline(always)]
    fn slot_write_waiting_ready_core(
        &self,
        slot: usize,
        stopped: bool,
        check_stream: impl FnOnce(ntcp::ConnectionId, TxTimestampRequest) -> bool,
    ) -> bool {
        let entry = &self.connections[slot];
        let Some(c) = entry.value.as_ref() else {
            return false;
        };
        let Some(request) = c.write_waiting else {
            return false;
        };
        let phases = usize::from(request.scheduled) + usize::from(request.acknowledged);
        if stopped
            || c.shutdown_requested
            || (phases != 0
                && phases > self.config.tx_timestamp_phases.saturating_sub(c.trace_count))
        {
            return false;
        }
        // Also with nobody on the fast path: a connection that has left it may not be handed over yet.
        if self.fast_path_active_flag
            && phases == 0
            && let Some(fp) = self.fast_path.as_deref()
            && let Some(w) = fast_path::fast_path_writable_override_parts(
                fp,
                &self.endpoint,
                slot,
                entry.generation,
                c.core,
            )
        {
            return w;
        }
        check_stream(c.core, request)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn slot_write_waiting_ready(&self, slot: usize) -> bool {
        self.slot_write_waiting_ready_core(slot, self.stopped, |core, request| {
            self.endpoint
                .stream_state(core)
                .is_ok_and(|s| s.writable_with_storage(None, request))
        })
    }

    #[cold]
    #[inline(never)]
    fn slot_write_waiting_ready_with_stream(
        &self,
        slot: usize,
        stopped: bool,
        stream: Option<ntcp::StreamState<'_>>,
    ) -> bool {
        self.slot_write_waiting_ready_core(slot, stopped, |_, request| {
            stream.is_some_and(|s| s.writable_with_storage(None, request))
        })
    }

    // Whether the writer waiting on `slot` has its event now, asked where the
    // slot leaves the ready queue or stays out of it. A writer without one is
    // marked for the fast path's ACKs, which wake marked writers only: one
    // refused on the cold path has no mark, and its connection can be back on
    // the fast path since.
    #[cold]
    #[inline(never)]
    fn writer_ready_or_marked(&mut self, slot: usize) -> bool {
        if self.slot_write_waiting_ready(slot) {
            return true;
        }
        let core_slot = self.connections[slot].value.as_ref().unwrap().core.index() as u32;
        if self.endpoint.fast_path_slot_hot(core_slot).is_some_and(|hot| hot.fast_ok())
            && let Some(fast_path) = self.fast_path.as_deref_mut()
        {
            fast_path.set_fast_write_waiting(core_slot);
        }
        false
    }

    // Whether the network's own queues hold an event. A slot can wait there without one, such as
    // a connection of which a read left some and the next one took the rest.
    #[cold]
    #[inline(never)]
    pub(crate) fn event_queued(&self) -> bool {
        !self.events.is_empty()
            || self.ready.iter().any(|slot| match slot.checked_sub(self.connections.len()) {
                Some(listener) => self.listeners[listener].value.as_ref().is_some_and(|l| l.acceptable && !l.closing),
                None => {
                    self.connections[slot].value.as_ref().is_some_and(|c| c.pending_events != 0)
                        || self.slot_write_waiting_ready(slot)
                }
            })
    }

    // The connection's next event, from what the change that queued it
    // left: every change that queues a connection refreshed it.
    fn next_connection_event<C>(
        &mut self,
        slot: usize,
        project: impl FnOnce(Option<RecordKey>, ConnId) -> C,
    ) -> Option<Event<C>> {
        let entry = &mut self.connections[slot];
        let generation = entry.generation;
        let c = entry.value.as_mut()?;
        let pending = c.pending_events;
        let record = c.record;
        let closing = c.close_requested || c.abort_requested;
        let event = if pending != 0 {
            // Take the earliest pending event type. Leave any other event
            // for the next drain, at the tail of the ready queue.
            let next_pending = pending & (pending - 1);
            c.pending_events = next_pending;
            let write_waiting = c.write_waiting.is_some();
            let reason = c.reason;
            if (pending & (CONNECTED | CLOSED)) == 0 {
                c.read_waiting = false;
            }
            if next_pending != 0 || (write_waiting && self.writer_ready_or_marked(slot)) {
                self.ready.push_as(slot, false);
            }
            let target = project(
                record,
                ConnId {
                    instance: self.instance,
                    slot,
                    generation,
                },
            );
            if pending & CONNECTED != 0 {
                Event::Connected(target)
            } else if pending & CLOSED != 0 {
                Event::Closed {
                    connection: target,
                    reason,
                }
            } else {
                Event::Readable(target)
            }
        } else if c.write_waiting.is_some() && self.writer_ready_or_marked(slot) {
            self.connections[slot].value.as_mut().unwrap().write_waiting = None;
            Event::Writable(project(
                record,
                ConnId {
                    instance: self.instance,
                    slot,
                    generation,
                },
            ))
        } else {
            return None;
        };
        if closing {
            self.maintain.push(slot);
        }
        Some(event)
    }
    /// Drains up to `out.len()` pending network and connection/listener events without protocol I/O.
    #[inline]
    pub fn drain_events(&mut self, out: &mut [Event]) -> DrainReport {
        self.drain_events_with(out, |_, id| id)
    }

    /// Same event stream as [`Self::drain_events`], carrying bound [`RecordKey`]s when set.
    #[inline]
    pub fn drain_record_events(&mut self, out: &mut [Event<RecordTarget>]) -> DrainReport {
        self.drain_events_with(out, |record, id| match record {
            Some(key) => RecordTarget::Bound(key),
            None => RecordTarget::Unbound(id),
        })
    }

    #[inline]
    fn drain_events_with<C>(
        &mut self,
        out: &mut [Event<C>],
        target: impl Fn(Option<RecordKey>, ConnId) -> C + Copy,
    ) -> DrainReport {
        let held_back = self.collect_core_events();
        self.check_live();
        // All that is queued now is given, or `more` tells of it.
        self.told = self.ready.queued;
        // Network-wide events precede the ready slots. Their count cannot
        // change while delivering a slot, so settle this prefix once.
        let network_events = self.events.len() + usize::from(self.stopped_event);
        let mut written = 0;
        if network_events != 0 {
            written = network_events.min(out.len());
            self.drain_network_events(&mut out[..written]);
            if written < network_events {
                return DrainReport { written, more: true };
            }
        }
        // The slots queued when the drain began give at most one event each,
        // oldest change first; one with another event goes back to the tail
        // for a later drain. A slot is queued only by a change, so the queue
        // left behind is exactly the slots with events still to give.
        let connections = self.connections.len();
        for _ in 0..self.ready.len() {
            if written == out.len() {
                break;
            }
            let slot = self.ready.pop().unwrap();
            let event = if slot < connections {
                self.next_connection_event(slot, target)
            } else {
                let index = slot - connections;
                let entry = &mut self.listeners[index];
                let generation = entry.generation;
                entry.value
                    .as_mut()
                    .filter(|l| l.acceptable && !l.closing)
                    .map(|l| {
                        l.acceptable = false;
                        Event::Acceptable(ListenerId {
                            instance: self.instance,
                            slot: index,
                            generation,
                        })
                    })
            };
            let Some(event) = event else {
                continue;
            };
            out[written] = event;
            written += 1;
        }
        // No network-wide event is left, so the next drain has room for what the endpoint held back.
        let more = !self.ready.is_empty() || held_back;
        if !more {
            self.check_ready();
        }
        DrainReport { written, more }
    }
    // `out` covers the queued network events that fit, including the
    // stop notification only after the last queued error or advice.
    fn drain_network_events<C>(&mut self, out: &mut [Event<C>]) {
        for dest in out {
            *dest = if let Some(event) = self.events.pop_front() {
                event.into()
            } else {
                debug_assert!(self.stopped_event);
                self.stopped_event = false;
                Event::NetworkStopped
            };
        }
    }
    // The full-scan form of the ready queue, for debug builds: when a drain
    // leaves nothing queued, the core holds no event back, and no live
    // connection or listener has one that a refresh would raise.
    fn check_ready(&self) {
        debug_assert!(!self.endpoint.has_events(), "the core holds an event back");
        if !cfg!(debug_assertions) || self.stopped {
            return;
        }
        for &slot in &self.live_connections {
            debug_assert!(
                !self.unqueued_event(slot),
                "connection slot {slot} has an event but is not queued"
            );
        }
        for &slot in &self.live_listeners {
            let l = self.listeners[slot].value.as_ref().unwrap();
            debug_assert!(
                !(l.acceptable && !l.closing),
                "listener slot {slot} is acceptable but not queued"
            );
        }
    }
    // Whether refreshing connection `slot` and asking it for an event would
    // give one the ready queue owes it, without doing either.
    fn unqueued_event(&self, slot: usize) -> bool {
        let c = self.connections[slot].value.as_ref().unwrap();
        if c.released {
            return false;
        }
        let Ok(stream) = self.endpoint.stream_state(c.core) else {
            return false;
        };
        let mut seen = Seen::of(stream);
        seen.unread |= self.has_pending_fast_rx_slot(slot);
        let raised = c.raised(seen, false);
        raised.connected
            || raised.closed
            || raised.readable
            || c.pending_events != 0
            || (c.write_waiting.is_some()
                && self.slot_write_waiting_ready_with_stream(slot, self.stopped, Some(stream)))
    }
    fn stage_timestamp(&mut self) -> bool {
        if self.staged_timestamp.is_some() {
            return true;
        }
        // Connections take turns, in the order their observations became
        // ready: one that gives an observation goes back to the tail, and one
        // with none left leaves the queue.
        while let Some(slot) = self.stamped.pop() {
            let entry = &self.connections[slot];
            let Some(c) = entry.value.as_ref() else {
                continue;
            };
            if !c.released
                && let Ok(Some(observation)) = self.endpoint.next_tx_timestamp(c.core)
            {
                self.stamped.push(slot);
                self.staged_timestamp = Some(TimestampEvent {
                    connection: ConnId {
                        instance: self.instance,
                        slot,
                        generation: entry.generation,
                    },
                    observation,
                });
                return true;
            }
        }
        false
    }
    /// Drains up to `out.len()` TX timestamps that are ready, also while events wait for
    /// `drain_events`. `more` speaks of timestamps only.
    pub fn drain_timestamps(&mut self, out: &mut [TimestampEvent]) -> DrainReport {
        // Observations that became ready since the last drive are announced
        // by their connections' events.
        if self.collect_core_events() {
            core::hint::cold_path();
            // Only drain_events empties the full queue that holds the announcements back. So each
            // connection that waits for timestamps is asked.
            for &slot in &self.live_connections {
                if self.connections[slot].value.as_ref().is_some_and(|c| c.trace_count != 0) {
                    self.stamped.push(slot);
                }
            }
        }
        let mut written = 0;
        while written < out.len() && self.stage_timestamp() {
            let event = self.staged_timestamp.take().unwrap();
            if let Ok(c) = self.conn_mut(event.connection) {
                c.trace_count -= 1;
                // The freed phase may admit a waiting write or let a close
                // release the connection.
                self.touch(event.connection.slot);
            }
            out[written] = event;
            written += 1;
        }
        DrainReport {
            written,
            more: self.stage_timestamp(),
        }
    }
    // A pending observation can be cancelled explicitly; its Cancelled outcome
    // remains charged and drainable, just like a successful observation.
    pub fn cancel_timestamps(&mut self, id: ConnId) -> Result<()> {
        self.endpoint.cancel_tx_timestamps(self.conn(id)?.core)?;
        self.stamped.push(id.slot);
        Ok(())
    }
}

enum ColdReadResult {
    Connecting,
    Empty,
    Read {
        state: State,
        available: usize,
        reason: Option<CloseReason>,
        result: core::result::Result<(usize, usize, bool), EndpointError>,
    },
}

trait NativeReadTarget {
    fn is_empty(&self) -> bool;
    fn has_room(&self, frames: usize, bytes: usize) -> bool;
    fn drain_fast<P: PacketIo>(
        &mut self,
        net: &mut Network<P>,
        slot: usize,
        generation: u64,
    ) -> Result<(usize, usize)>;
    fn read_cold(
        &mut self,
        endpoint: &mut Endpoint,
        core: ntcp::ConnectionId,
        frames_done: usize,
        bytes_done: usize,
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> core::result::Result<ColdReadResult, EndpointError>;
}

struct ByteReadTarget<'a>(&'a mut [u8]);

impl NativeReadTarget for ByteReadTarget<'_> {
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[inline(always)]
    fn has_room(&self, _frames: usize, bytes: usize) -> bool {
        bytes < self.0.len()
    }
    #[inline(always)]
    fn drain_fast<P: PacketIo>(
        &mut self,
        net: &mut Network<P>,
        slot: usize,
        generation: u64,
    ) -> Result<(usize, usize)> {
        Ok((0, net.read_fast_path_rx_prefix(slot, generation, self.0)))
    }
    #[inline(always)]
    fn read_cold(
        &mut self,
        endpoint: &mut Endpoint,
        core: ntcp::ConnectionId,
        _frames_done: usize,
        bytes_done: usize,
        timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> core::result::Result<ColdReadResult, EndpointError> {
        Ok(match endpoint.read_with_state(core, &mut self.0[bytes_done..], timestamps)? {
            StreamRead::Connecting => ColdReadResult::Connecting,
            StreamRead::Empty => ColdReadResult::Empty,
            StreamRead::Read {
                state,
                available,
                reason,
                result,
            } => ColdReadResult::Read {
                state,
                available,
                reason,
                result: result.map(|(len, waiting)| (0, len, waiting)),
            },
        })
    }
}

struct FrameReadTarget<'a>(&'a mut [Option<ntcp_io::RxFrame>]);

impl NativeReadTarget for FrameReadTarget<'_> {
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[inline(always)]
    fn has_room(&self, frames: usize, _bytes: usize) -> bool {
        frames < self.0.len()
    }
    #[inline(always)]
    fn drain_fast<P: PacketIo>(
        &mut self,
        net: &mut Network<P>,
        slot: usize,
        generation: u64,
    ) -> Result<(usize, usize)> {
        let mut frames = 0usize;
        let mut bytes = 0usize;
        while frames < self.0.len() {
            match net.take_fast_path_rx_frame(slot, generation)? {
                Some(frame) => {
                    bytes += frame.len();
                    self.0[frames] = Some(frame);
                    frames += 1;
                }
                None => break,
            }
        }
        Ok((frames, bytes))
    }
    #[inline(always)]
    fn read_cold(
        &mut self,
        endpoint: &mut Endpoint,
        core: ntcp::ConnectionId,
        frames_done: usize,
        _bytes_done: usize,
        _timestamps: Option<&mut Option<RxReadTimestamps>>,
    ) -> core::result::Result<ColdReadResult, EndpointError> {
        Ok(match endpoint.read_frames_with_state(core, &mut self.0[frames_done..], None)? {
            StreamReadFrames::Connecting => ColdReadResult::Connecting,
            StreamReadFrames::Empty => ColdReadResult::Empty,
            StreamReadFrames::Read {
                state,
                available,
                reason,
                result,
            } => ColdReadResult::Read {
                state,
                available,
                reason,
                result,
            },
        })
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct NetworkInternalSnap {
    pub(crate) live_listeners: Vec<(u16, bool, bool, bool, bool)>,
    pub(crate) free_listener_slots: usize,
    pub(crate) maintain_len: usize,
    pub(crate) tx_pending: usize,
    pub(crate) tx_held: usize,
    pub(crate) tx_staged: usize,
    pub(crate) tx_reserved_entries: Vec<(bool, bool, bool)>,
    pub(crate) has_output_reservations: bool,
    pub(crate) has_pending_output: bool,
    pub(crate) has_queued_output: bool,
    pub(crate) holding_flows: usize,
    pub(crate) time_wait_held: usize,
    pub(crate) retained: driver::RetainedQueueInternalSnap,
    pub(crate) receive_free_len: usize,
    pub(crate) cookie_opens: u64,
}

#[cfg(test)]
impl<P: PacketIo> Network<P> {
    pub(crate) fn internal_snapshot(&self) -> NetworkInternalSnap {
        let live_listeners = self
            .live_listeners
            .iter()
            .filter_map(|&slot| self.listeners[slot].value.as_ref())
            .map(|l| (l.port, l.closing, l.core_closed, l.acceptable, l.flows_registered))
            .collect();
        let tx_reserved_entries = self
            .tx_frames
            .iter()
            .filter_map(|&idx| self.tx[idx].pending.as_ref())
            .map(|p| (p.has_owner(), p.is_held(), p.has_group()))
            .collect();
        NetworkInternalSnap {
            live_listeners,
            free_listener_slots: self.free_listeners.len(),
            maintain_len: self.maintain.len(),
            tx_pending: self.tx_pending,
            tx_held: self.tx_held,
            tx_staged: self.tx_staged,
            tx_reserved_entries,
            has_output_reservations: self.endpoint.has_output_reservations(),
            has_pending_output: self.endpoint.has_pending_output(),
            has_queued_output: self.endpoint.has_queued_output(),
            holding_flows: self.holding,
            time_wait_held: self.time_wait_flows.held.len(),
            retained: self.retained.internal_snapshot(),
            receive_free_len: self.receive_free.len(),
            cookie_opens: self.endpoint.cookie_opens(),
        }
    }

    /// `LinkWatch`, which starts anew with the first retained packet: nothing without one.
    pub(crate) fn link_watch_snapshot(&self) -> Option<(u64, u64, bool)> {
        let limit = fast_path_core::ticks_from_us(self.config.tcp.connection.timebase, driver::LINK_STILL_US);
        (!self.retained.is_empty()).then(|| self.link_watch.internal_snapshot(self.now, self.tx_submitted, limit))
    }

    /// Whose frame the backend is offered next: the frames that wait, by the distance of their slot
    /// from the cursor, with their connections, then the connections that have output to reserve.
    pub(crate) fn tx_turns_snapshot(&self) -> (Vec<(usize, Option<usize>)>, Vec<usize>) {
        let distance = |slot: usize| (slot + self.tx.len() - self.tx_cursor) % self.tx.len();
        let mut waiting: Vec<_> = self
            .tx_frames
            .iter()
            .filter_map(|&slot| Some((distance(slot), self.tx[slot].pending.as_ref()?.owner().map(|c| c.index()))))
            .collect();
        waiting.sort_unstable();
        (waiting, self.endpoint.ready_connections().map(|c| c.index()).collect())
    }

    pub(crate) fn is_conn_output_reserved(&self, id: ConnId) -> bool {
        self.conn(id)
            .ok()
            .is_some_and(|c| self.endpoint.is_output_reserved(c.core))
    }

    pub(crate) fn conn_core_key(&self, id: ConnId) -> Option<(usize, u64)> {
        let c = self.conn(id).ok()?;
        Some((c.core.index(), c.core.generation()))
    }

    pub(crate) fn endpoint_tuple_state(&self, local_port: u16, peer: SocketAddr) -> Option<State> {
        let tuple = self.scoped(Tuple {
            local: SocketAddr::new(self.config.local_address, local_port),
            remote: peer,
        });
        let core = self.endpoint.scoped_connection_id(tuple)?;
        self.endpoint.state(core).ok()
    }
}
