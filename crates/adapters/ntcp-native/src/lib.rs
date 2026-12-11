// Unsafe code is refused but for the driver's slices over a received frame
// it moves on while it reads them (driver.rs: `#[allow(unsafe_code)]` on
// each, with its SAFETY argument).
#![deny(unsafe_code)]

mod config;
mod driver;
mod flows;
pub mod gro;
#[cfg(test)]
mod fast_path_tests;
#[cfg(test)]
mod handle_tests;
mod inbox;
mod fast_path;
mod shared;
mod toeplitz;
mod types;
pub use config::{EthernetNextHop, Link, NetworkConfig};
pub use flows::{DEFAULT_FLOW_KEY, FlowOwnership, SharedFlowLimits, SharedFlows};
pub use ntcp::{
    FAST_PATH_MAX_PIPE_FLIGHT, FastPathCoreConnState, FastPathExitReason,
    FastPathGraduateRejectReason, FastPathRxFallbackReason, FastPathTxFallbackReason,
};
pub use ntcp_host::{IcmpOutputCounters, IcmpRateLimits, ReassemblyCounters};
pub use fast_path::{
    FAST_PATH_RETX_SLOT_BYTES, FAST_PATH_RETX_SLOTS, FAST_PATH_TX_AUTO_FLUSH_THRESHOLD,
    FastPathConnState, FastPathDriveSummary, FastPathReadyEvent, FastPathStats,
};
pub use shared::{SharedNeighborLimits, SharedNeighbors};
pub use types::*;

use ntcp::{Endpoint, EndpointError, StreamRead, StreamReadFrames, Tuple};
use ntcp_host::{Host, IngressContext, path};
use ntcp_io::PacketIo;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, VecDeque},
    io,
    net::{SocketAddr, SocketAddrV4},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

// The flows a member of shared flows holds for other members' shares whose
// connections were reclaimed into TIME-WAIT records, by flow key: a flow
// stays the member's while its record lasts, as Linux's timewait socket
// keeps its connection's place in the established hash, and a connection
// that reopens the tuple takes it over. Each is due once, at its record's
// deadline as last seen, when the record is looked at again
// (`Network::maintain_time_wait_flows`). No more than the member holds.
#[derive(Default)]
struct TimeWaitFlows {
    held: HashMap<u64, flows::Held>,
    due: BinaryHeap<Reverse<(Instant, u64)>>,
}

impl TimeWaitFlows {
    // The flow a reclaimed connection held, which its TIME-WAIT record of
    // `tuple` holds now; false if it has none, or no room is left to note it.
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
    // How the connection's local port was taken (`PortUsers`).
    binding: Binding,
    peer: SocketAddr,
    state: State,
    reason: Option<CloseReason>,
    close_requested: bool,
    abort_requested: bool,
    // A write shutdown of a connection still connecting, which ends it,
    // waits for the connection's reservation to end, as close does
    // (`maintain_connections`).
    shutdown_requested: bool,
    released: bool,
    read_cursor: u64,
    trace_count: usize,
    pending_events: u8,
    record: Option<RecordKey>,
    read_waiting: bool,
    write_waiting: Option<TxTimestampRequest>,
    // Autocorking (`Network::push`): the transmit position
    // (`driver::tx_position`) of the connection's last data frame
    // submitted, with `HELD` set once a push held its output since, so the
    // hold counts once (Linux's TSQ_THROTTLED).
    tx_mark: u64,
    // TCP_NODELAY was turned on since the connection's last data frame
    // left: its next push sends without autocorking, as Linux's
    // __tcp_sock_set_nodelay pushes.
    nodelay_push: bool,
}
// Native notifications already owed, in delivery order.
const CONNECTED: u8 = 1;
const CLOSED: u8 = 2;
const READABLE: u8 = 4;
// `Connection::tx_mark`'s bit for a hold already counted.
const HELD: u64 = 1 << 63;
// The events a refresh raises from the core's state.
struct Raised {
    connected: bool,
    closed: bool,
    readable: bool,
}
// What a refresh takes from the core's stream.
#[derive(Clone, Copy)]
struct Seen {
    state: State,
    reason: Option<CloseReason>,
    // Bytes to read (`StreamState::readable_bytes`).
    unread: bool,
}
impl Seen {
    #[inline]
    fn of(stream: ntcp::StreamState<'_>) -> Self {
        Seen {
            state: stream.state(),
            reason: stream.close_reason(),
            unread: stream.readable_bytes() != 0,
        }
    }
}
// The peer finished sending, or the connection ended: a read gives the end
// of the stream or of the connection.
fn read_closed(state: State) -> bool {
    matches!(
        state,
        State::CloseWait | State::Closing | State::LastAck | State::TimeWait | State::Closed
    )
}
impl Connection {
    // What a refresh of this connection raises, the core's stream now
    // `seen`, `arrived` when data or the peer's FIN arrived since the last:
    // that raises Readable whether or not a read is armed, as Linux wakes a
    // socket for every segment it queues (sk_data_ready). Shared by the
    // refresh and its debug-build cross-check.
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
    // Takes what the core's stream now is, `seen`, into the connection:
    // its state and readiness, and the events the change raises.
    #[inline]
    fn refresh(&mut self, seen: Seen, arrived: bool) {
        let raised = self.raised(seen, arrived);
        if raised.connected {
            self.pending_events |= CONNECTED;
        }
        if raised.closed {
            self.pending_events |= CLOSED;
        }
        self.state = seen.state;
        self.reason = seen.reason;
        // The core cannot see unread bytes already published by native receive.
        if raised.readable {
            self.pending_events |= READABLE;
        }
    }
    // A read accounts for the remaining bytes and rearms Readable, including EOF.
    #[inline]
    fn refresh_after_read(&mut self, remaining: Seen) {
        self.read_waiting = true;
        self.pending_events &= !READABLE;
        self.refresh(remaining, false);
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
    let mut config = NetworkConfig::new([192, 0, 2, 1].into(), 1500);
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

    fn turn(
        self,
        instance: u64,
        slots: &mut [Slot<Connection>],
        closing: impl FnOnce() -> Error,
    ) -> Result<ConnectionTurn<'_>> {
        let connection = self.connection_mut(instance, slots)?;
        if connection.close_requested || connection.abort_requested || connection.released {
            return Err(closing());
        }
        Ok(ConnectionTurn {
            id: self,
            connection,
        })
    }

    fn writer(self, instance: u64, slots: &mut [Slot<Connection>]) -> Result<&mut Connection> {
        Ok(self.turn(instance, slots, write_closed)?.connection)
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
    /// Non-generic plain write shared by `write_turn` and non-timestamped
    /// `try_write` so `Endpoint::write_stream_checked` is monomorphized ONCE
    /// instead of four times (`write<()>`/`write<u64>` × `{closure#0}`/`{closure#1}`).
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
        match result {
            Ok((cursor, accepted)) => {
                if accepted < data.len() {
                    self.connection.write_waiting = Some(TxTimestampRequest::default());
                }
                Ok((cursor, accepted))
            }
            Err(Error::Tcp(EndpointError::Connection(ntcp::Error::WouldBlock))) => {
                self.connection.write_waiting = Some(TxTimestampRequest::default());
                Err(Error::WouldBlock(BlockReason::SendBuffer))
            }
            Err(error) => Err(error),
        }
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
        match result {
            Ok((cursor, accepted)) => {
                if !data.is_empty() && phases != 0 {
                    self.connection.trace_count += phases;
                }
                if accepted < data.len() {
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
    acceptable: bool,
}

/// A TCP/IP network over one `PacketIo` backend.
///
/// A connection's output is reserved while the backend holds a packet of
/// it it has not taken yet (`transmit` returned `WouldBlock`). As a Linux
/// socket call takes effect under the socket lock while the device holds
/// the skb last sent, and only its wire work waits for release_sock, no
/// call refuses for a reservation: `try_write`, `try_write_shared` and
/// `try_write_vectored` queue data (`WouldBlock(SendBuffer)` only for a
/// full send buffer); `try_read`, `readiness` and the Readable event show
/// the data queued, only the ACK and window update wait; `set_nodelay`,
/// the buffer setters and `shutdown_write` apply at once, and what they
/// send (held frames pushed, a window update, the FIN) leaves once the
/// backend takes output again; `close`, `abort` and `close_listener` are
/// recorded and done by the drive that finds the output free. Their
/// errors are genuine: `InvalidHandle`, `Stopped`, `NoMemory`,
/// `InvalidConfig`/`Tcp` for an invalid argument or state, and
/// `WouldBlock(SendBuffer)`. `drive` states its own error contract.
// All transport and backend access is confined to the constructing thread.
// Endpoint's local address-policy callback also makes this owner !Send/!Sync.
pub struct Network<P: PacketIo> {
    config: NetworkConfig,
    instance: u64,
    endpoint: Endpoint,
    host: Host,
    ingress: IngressContext,
    now: Instant,
    // The order active opens try ephemeral ports in (RFC 6056 Algorithm 4),
    // and for a member of tagged flows its own tagged ports of
    // `ephemeral_ports`, ascending, the only ones it tries.
    ephemeral: ntcp::EphemeralPorts,
    tagged_ports: Vec<u16>,
    // The local port of every occupied slot of `connections` and
    // `listeners`: a port counts from install or listen until its slot is
    // freed, a released connection's until the endpoint reclaims it, so
    // through TIME-WAIT.
    ports: PortUsers,
    connections: Vec<Slot<Connection>>,
    // The slot of `connections` installed from each endpoint connection.
    core_slots: CoreSlots,
    listeners: Vec<Slot<Listener>>,
    listener_map: HashMap<ntcp::ListenerId, usize>,
    // Occupied slots of `connections` and `listeners`, ascending. The passes
    // of every drive and event drain visit these, not every configured slot:
    // a free slot holds no state, event or work.
    live_connections: Vec<usize>,
    live_listeners: Vec<usize>,
    // Free slots of `connections` and `listeners`, the one the next open
    // takes last: an open finds a slot without a pass over the table.
    free_connections: Vec<usize>,
    free_listeners: Vec<usize>,
    events: VecDeque<QueuedEvent>,
    event_capacity: usize,
    // Last stream observed empty by a read at this clock. Cleared on any
    // drive, push, clock advance, stop, or state/slot transition.
    empty_reader: Option<ConnId>,
    // Connection slots, then listener slots at `max_connections + slot`,
    // whose events a change may have raised since drain_events last looked.
    ready: SlotQueue,
    // Connection slots with a close or abort to carry on, and listener
    // slots (as in `ready`) with a close.
    maintain: SlotQueue,
    // Connection slots whose TX timestamps may be ready to drain.
    stamped: SlotQueue,
    // The endpoint's reclaim count when released connection slots were last
    // freed (`maintain_connections`).
    reclaimed: u64,
    staged_timestamp: Option<TimestampEvent>,
    backend_clocks: Vec<(u64, ntcp_io::ClockDescriptor)>,
    tx: Vec<driver::TxSlot>,
    // Slots in `tx` holding a pending frame.
    tx_pending: usize,
    // Slots in `tx` holding a frame whose next hop ARP is resolving.
    tx_held: usize,
    // Submitted frames the backend still kept after the last egress pass's
    // flush, for want of device room (`PacketIo::flush_transmit`).
    tx_staged: usize,
    // Slots in `tx` holding a frame, held or not, ascending.
    tx_frames: Vec<usize>,
    // An ARP packet was taken in since held output was last released: a
    // resolution may have ended.
    arp_input: bool,
    // IPv4 next hops resolve through a port's shared table
    // (`with_shared_neighbors`), not the Host's own.
    shared_neighbors: bool,
    // Its member's wake and epoch, read without the Host (`shared::Probe`).
    member_probe: Option<shared::Probe>,
    // Membership in a port's shared flows (`with_shared_flows`), and its
    // inbox.
    flows: Option<flows::Member>,
    inlet: Option<flows::Inlet>,
    // Whether the backend's active NIC RSS Toeplitz key matches `SharedFlows`'s
    // hash key so hardware `rss_hash` can replace software Toeplitz on fast RX.
    rss_hash_trusted: bool,
    // Per endpoint connection slot, a connection of a flow this member
    // holds for another member's share (`Member::redirect`), until it is
    // reclaimed; and how many there are. Empty unless the members register
    // their listeners.
    held_flows: Vec<Option<(ntcp::ConnectionId, flows::Held)>>,
    holding: usize,
    // The held flows whose connections left TIME-WAIT records.
    time_wait_flows: TimeWaitFlows,
    tx_cursor: usize,
    ipv4_header: ntcp_ip::TcpHeaderCache,
    // How the backend completes frames (`PacketIo::tx_completion`), for
    // autocorking, and where its transmission stands: drives begun
    // (NextPoll) and frames submitted (Counter).
    tx_completion: ntcp_io::TxCompletion,
    tx_epoch: u64,
    tx_submitted: u64,
    // Logical TCP segments minus submitted frames, modulo 2^64.
    tcp_delta: u64,
    // The backend's TCP segmentation, when reservations are sized for it
    // (`NetworkConfig::gso`), and the maximum wire length of one aggregate
    // frame (headers + payload).
    segmentation: Option<ntcp_io::TcpSegmentationCapabilities>,
    aggregate_max_len: usize,
    fresh_group: Option<driver::FreshGroupConfig>,
    // The one transmit slot of ARP control frames (empty without ARP).
    control: Vec<u8>,
    // The Host's ICMP output: the packet it writes and the frame that
    // carries it (both empty while output is off), and the bytes of Host
    // storage charged to the endpoint (`Endpoint::set_embedding_charge`).
    icmp_packet: Vec<u8>,
    icmp_frame: Vec<u8>,
    icmp_charge: usize,
    rx: Vec<u8>,
    completed: Vec<u8>,
    retained: VecDeque<driver::RetainedInput>,
    receive_free: Vec<Vec<u8>>,
    counters: Counters,
    // What the driver itself discarded, by reason; the Endpoint and Host
    // record their own.
    drops: ntcp::DropRecorder,
    // The error the receive path is returning stands for a discard already
    // recorded.
    rx_recorded: bool,
    stopped: bool,
    stopped_event: bool,
    /// Inline fast-path activation flag mirrored from `self.fast_path` so unsupported
    /// or idle networks never dereference `Box<FastPathState>` on hot paths.
    fast_path_active_flag: bool,
    /// Inline fast-path `drive()` dispatch state:
    /// - `FAST_PATH_DRIVE_INACTIVE` (0): fast mode never activated (zero `Endpoint` egress armed;
    ///   ordinary `drive()` / cold-sync gates take a single byte test and never touch `Endpoint`),
    /// - `FAST_PATH_DRIVE_QUIESCED` (1): previously active, currently quiesced with zero residual
    ///   `FastPathState` work (ordinary `drive()` still runs via `drive_fast_quiesced`, checking
    ///   for autonomous `Endpoint::fast_path_try_arm_slot_if_armed` re-arms),
    /// - `FAST_PATH_DRIVE_ACTIVE` (2): live fast-path flows or residual fast-path work present.
    fast_path_drive_mode: u8,
    /// Number of open Ethernet connections not marked high-BDP (`FAST_PATH_CONN_HIGH_BDP`).
    /// Drops to `0` once all bulk TX flows outgrow the 1,024-flight fast window so
    /// cold `write_turn`/`push` skip fast-path hooks and graduation checks completely.
    fast_path_write_grad_candidates: u32,
    failure: Option<io::Error>,
    // A backend whose received frames are held by reference
    // (`PacketIo::rx_frame_budget`): ¾ of the frame budget, past which an
    // arrival is copied into a heap frame and the backend's let go.
    frame_threshold: Option<usize>,
    // ½ of the frame budget, what a collapse of held frames aims for.
    frame_target: usize,
    // How many more of the backend's frames may arrive before its count
    // of frames out must be read again to know it within ¾ of the budget.
    frame_slack: usize,
    // Tier A single-small-packet RPC burst bypass state; None when the backend
    // or link configuration does not support burst RPC I/O.
    fast_path: Option<Box<fast_path::FastPathState>>,
    // Last: everything above that holds the backend's frames (the
    // endpoint's receive queues, retained input, pending fast-RX frames)
    // drops before it, so that a DPDK pool is full when its port goes.
    io: P,
}

pub(crate) const FAST_PATH_DRIVE_INACTIVE: u8 = 0;
pub(crate) const FAST_PATH_DRIVE_QUIESCED: u8 = 1;
pub(crate) const FAST_PATH_DRIVE_ACTIVE: u8 = 2;

fn table<T>(capacity: usize) -> Result<Vec<Slot<T>>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    result.resize_with(capacity, || Slot {
        generation: 0,
        value: None,
    });
    Ok(result)
}
// An empty sorted set of slot indices (`live_connections` and the like)
// with room for every slot, so that `occupy` never allocates.
fn indices(capacity: usize) -> Result<Vec<usize>> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    Ok(result)
}
// Every slot of a table of `capacity`, free, slot 0 to be taken first.
// The slot freed last is taken next, as a slab cache hands out the object
// it was given back last: an open reuses a slot of recent connections, not
// one never touched, while there is one.
fn free_slots(capacity: usize) -> Result<Vec<usize>> {
    let mut result = indices(capacity)?;
    result.extend((0..capacity).rev());
    Ok(result)
}
// Gives vacated `slot` back to `free`, unless its generation is spent: the
// slot then retires, so that no two of its handles are alike.
fn give_back<T>(free: &mut Vec<usize>, slots: &[Slot<T>], slot: usize) {
    debug_assert!(slots[slot].value.is_none() && free.len() < free.capacity());
    if slots[slot].generation < u64::MAX {
        free.push(slot);
    }
}
// The full-scan form of a free list, for debug builds: the slots that are
// neither occupied nor retired, each once.
fn listed_free<T>(free: &[usize], slots: &[Slot<T>]) -> bool {
    let mut listed = vec![false; slots.len()];
    free.iter()
        .all(|&s| !std::mem::replace(&mut listed[s], true))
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
// The first occupied slot at or after `from`. A pass that steps with it
// visits what a pass over every slot in order would find occupied.
fn next_live(live: &[usize], from: usize) -> Option<usize> {
    live.get(live.partition_point(|&s| s < from)).copied()
}
fn occupied<T>(slots: &[Slot<T>]) -> impl Iterator<Item = usize> + '_ {
    (0..slots.len()).filter(|&i| slots[i].value.is_some())
}

// Per endpoint connection slot (`ConnectionId::index`, below
// `max_connections`), the connection last installed from it and its slot of
// `connections`, as a slab finds an object by its index and checks its
// generation. Should the endpoint give a reclaimed slot to a connection
// installed before `maintain_connections` frees its predecessor's, the
// predecessor is displaced: `displaced` counts those, found by their `core`.
struct CoreSlots {
    slots: Vec<CoreSlot>,
    displaced: usize,
}
#[derive(Clone, Copy, Default)]
struct CoreSlot {
    generation: u64, // Zero until installed, and once forgotten.
    slot: usize,
}
impl CoreSlots {
    fn new(capacity: usize) -> Result<Self> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Capacity)?;
        slots.resize(capacity, CoreSlot::default());
        Ok(Self {
            slots,
            displaced: 0,
        })
    }
    // Records `core` installed in `slot`; returns the slot it displaced.
    fn insert(&mut self, core: ntcp::ConnectionId, slot: usize) -> Option<usize> {
        let generation = core.generation();
        debug_assert_ne!(generation, 0);
        let entry = &mut self.slots[core.index()];
        let earlier = (entry.generation != 0).then_some(entry.slot);
        *entry = CoreSlot { generation, slot };
        self.displaced += usize::from(earlier.is_some());
        earlier
    }
    fn get(
        &self,
        core: ntcp::ConnectionId,
        live: &[usize],
        connections: &[Slot<Connection>],
    ) -> Option<usize> {
        let entry = self.slots[core.index()];
        if entry.generation == core.generation() {
            Some(entry.slot)
        } else if self.displaced != 0 {
            displaced_slot(core, live, connections)
        } else {
            None
        }
    }
    // Forgets `core`, returning its slot.
    fn forget(
        &mut self,
        core: ntcp::ConnectionId,
        live: &[usize],
        connections: &[Slot<Connection>],
    ) -> Option<usize> {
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
// A displaced connection's slot, by a pass over the live ones: only while
// one is displaced.
fn displaced_slot(
    core: ntcp::ConnectionId,
    live: &[usize],
    connections: &[Slot<Connection>],
) -> Option<usize> {
    live.iter().copied().find(|&slot| {
        connections[slot]
            .value
            .as_ref()
            .is_some_and(|c| c.core == core)
    })
}

// Slots a change may have given work, oldest first, each queued at most
// once, as on epoll's ready list: a list threaded through the slots, as
// epoll links each item it queues. A consumer checks again each slot it
// takes, so a change that left nothing to do costs one check, and a slot
// freed or reused while queued needs no removal.
struct SlotQueue {
    // The oldest and the newest slot queued, END when none is.
    head: usize,
    tail: usize,
    len: usize,
    // Only queued slots with a successor have a link. The newest slot and
    // every idle slot hold END, so a singleton needs no links at all.
    next: Vec<usize>,
}
const END: usize = usize::MAX;
impl SlotQueue {
    fn new(slots: usize) -> Result<Self> {
        let mut next = Vec::new();
        next.try_reserve_exact(slots).map_err(|_| Error::Capacity)?;
        next.resize(slots, END);
        Ok(Self {
            head: END,
            tail: END,
            len: 0,
            next,
        })
    }
    #[inline]
    fn push(&mut self, slot: usize) {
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
    fn len(&self) -> usize {
        self.len
    }
    fn is_empty(&self) -> bool {
        self.head == END
    }
}
// How a slot came by its local port, as Linux's bind bucket tells the
// owners bind() gave a port (fastreuse >= 0) from the connections connect()
// chose it for (fastreuse -1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Binding {
    // A listener, a connection it accepted, or an open from an explicit
    // local port: no other open takes the port while it is there.
    Bound,
    // An active open given an ephemeral port: other active opens share the
    // port, to other destinations.
    Ephemeral,
}
// The number of slots using each local port, by binding, as Linux's bind
// hash keeps a bucket per port with its owners: an open finds whether a
// port is taken without a pass over the slots. A counter per port, not a
// set of ports, because the connections a listener accepts share its port,
// as do active opens to distinct destinations. Indexed by the port, not
// hashed: every port has its counters, allocated whole when the network is
// built (512 KiB), so taking one never allocates or rehashes.
struct PortUsers {
    users: Vec<[u32; 2]>,
}
impl PortUsers {
    // Room for `slots` users of one port.
    fn new(slots: usize) -> Result<Self> {
        u32::try_from(slots).map_err(|_| Error::Capacity)?;
        let ports = usize::from(u16::MAX) + 1;
        let mut users = Vec::new();
        users
            .try_reserve_exact(ports)
            .map_err(|_| Error::Capacity)?;
        users.resize(ports, [0; 2]);
        Ok(Self { users })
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
    let mut result = Vec::new();
    result
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    result.resize(capacity, 0);
    Ok(result)
}

// A send or receive size a setter takes, within the bounds the endpoint
// checks (Connection::validate_buffer_capacities): a send limit below
// 2^30, a receive window up to 65535·2^14, the most window scaling
// reaches. Refused here, before anything changes, as InvalidConfig, the
// error of the native API's other bad arguments.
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

// `tuple` on the network's one link when an address is link-local.
fn scoped_tuple(tuple: Tuple, link: path::LinkId) -> ntcp::ScopedTuple {
    let link_local = [tuple.local.ip(), tuple.remote.ip()]
        .into_iter()
        .any(|ip| matches!(ip, std::net::IpAddr::V6(a) if a.is_unicast_link_local()));
    ntcp::ScopedTuple::new(tuple, link_local.then_some(link)).expect("single-port tuple scope")
}

// The key of the Host's path cache hash: the TCP secret under its own
// label, as the Endpoint derives its connection-table key from it.
fn path_lookup_key(secret: &[u8; 32]) -> [u8; 16] {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC accepts a 32-byte key");
    mac.update(b"ntcp path lookup key");
    mac.finalize().into_bytes()[..16].try_into().unwrap()
}

// ARP draws each ReachableTime at random so that stations do not probe in
// step. The draws are a keyed SipHash of a counter under std's per-process
// random keys: unpredictable without a system call per draw, of which TCP
// progress makes one per confirmation.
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

// A member of shared flows that goes takes what it charged out of the
// members' buffer memory, which may end their pressure, and wakes the
// members whose writers wait for memory.
impl<P: PacketIo> Drop for Network<P> {
    fn drop(&mut self) {
        self.drop_fast_path();
        if self.endpoint.leave_buffer_memory()
            && let Some(flows) = &self.flows
        {
            flows.wake_memory_waiters();
        }
    }
}

impl<P: PacketIo> Network<P> {
    // The embedding supplies a confidential CSPRNG-generated TCP secret and
    // monotonic caller ticks in config.tcp.connection.timebase. Device/queue
    // ownership and any borrowed EAL/pool lifetime remain backend contracts.
    pub fn new(config: NetworkConfig, io: P, secret: [u8; 32], now: Instant) -> Result<Self> {
        Self::build(config, io, secret, now, None, None)
    }
    /// A Network on one queue of an Ethernet port whose IPv4 next hops
    /// `neighbors` resolves for every Network on the port: the link must be
    /// `EthernetNextHop::Arp` with the table's MAC, and caller time must
    /// come from the clock, units and origin every member uses
    /// (`SharedNeighbors`). The Network answers ARP for its address and
    /// takes ARP input for every member; `neighbor_entries` sizes the front
    /// cache of mappings it resolves without the table's lock, and its
    /// static neighbors become the port's. Dropping it leaves the table.
    pub fn with_shared_neighbors(
        config: NetworkConfig,
        io: P,
        secret: [u8; 32],
        now: Instant,
        neighbors: &SharedNeighbors,
    ) -> Result<Self> {
        Self::build(config, io, secret, now, Some(neighbors), None)
    }
    /// Member `member` of `flows`, a Network on one queue of a port whose
    /// queues divide the flows of the members' IPv4 addresses. It takes in
    /// only the packets of flows it owns and hands any other it receives to
    /// the owner; its active opens choose local ports whose flows it owns.
    /// Every member that should accept a port's connections listens on it.
    ///
    /// `member` is a free member number of `flows`, under
    /// `FlowOwnership::Hash` one its table names, and the local address is
    /// IPv4: under `FlowOwnership::ByAddress` no other member's, under
    /// `FlowOwnership::Hash` and `FlowOwnership::TaggedPorts` every
    /// member's. `SharedFlowLimits::packet_bytes` holds the largest IP
    /// packet the member takes in. On an `EthernetNextHop::Arp` link
    /// `neighbors` is the port's shared table, joined as by
    /// `with_shared_neighbors`: ARP arrives on whichever queue the port
    /// steers it to, and a member that resolved alone would never see the
    /// replies that reach the other members' queues. An IP link or a fixed
    /// next hop needs no table. Joining otherwise is `Error::InvalidConfig`
    /// and joins nothing.
    ///
    /// Ephemeral ports avoid the listening ports of every member on the
    /// local address, and `connect_from` refuses a local port whose flow to
    /// the peer another member owns (`Error::InvalidConfig`), opening
    /// nothing: `SharedFlows::owner` names the member to open it on. A
    /// blocking embedding learns of handoffs through the descriptor of
    /// `set_neighbor_wake_fd`.
    ///
    /// Every member should be given the same `secret`, as one host has one.
    /// A TCP Fast Open cookie authenticates its client's address under it,
    /// and that client's next connection may be another member's. And a
    /// member that joins a number another left then derives the initial
    /// sequence numbers of the same flows (RFC 6528) as the earlier member
    /// did, which keep old segments of its connections, whose TIME-WAIT
    /// state left with it, out of new ones.
    ///
    /// A member's flows are its own for the life of `flows`: the ownership
    /// function never changes, and no other member takes them over, but
    /// for the SYNs of a port it does not listen on while another member
    /// does, as before every member has called `listen` or while one
    /// listens anew. Unless ownership is `FlowOwnership::ByAddress`, such a
    /// SYN, of a flow it has no connection for, goes to a member listening
    /// on the port, chosen among them by the flow's hash as Linux's
    /// SO_REUSEPORT group chooses among its listening sockets, rather than
    /// being reset. That member holds the flow, every member handing it
    /// its segments, until its connection is reclaimed and the TIME-WAIT
    /// record a close leaves of it is over: as Linux's timewait socket
    /// keeps its connection's place in the established hash, the record
    /// answers the flow's retransmitted FIN, stale segments and reopening
    /// SYNs, and a connection that reopens the tuple holds the flow on. A
    /// record that a RST ends early holds it until its deadline still,
    /// segments meanwhile reaching the holder as segments of no connection.
    /// One that leaves releases all it held. A member's share has at most
    /// `SharedFlowLimits::redirected_flows` flows held at once: a SYN
    /// beyond that is dropped (`Counters::redirects_dropped`), as a full
    /// listen queue drops one, and comes again from its peer. Only when
    /// no member listens on the port does the owner reset it.
    /// Dropping the Network leaves the flows, and its connections end with
    /// it unannounced. Until a member joins its number again the others
    /// drop what they receive of its flows (`Counters::handoffs_dropped`;
    /// by address, the receiving member's Host refuses the address no
    /// member serves), so its peers retransmit until they time out and SYNs
    /// of its flows go unanswered. A member that joins the number owns the
    /// same flows (by address, those of its own address) and answers what
    /// remains of the earlier member's connections with resets, as a
    /// restarted host does. Its queue goes with it too: whatever arrives
    /// there for other members' flows (all of them on a port that steers
    /// nothing) is no longer handed over, so a member whose queue receives
    /// traffic keeps driving while other members serve connections.
    ///
    /// Under `FlowOwnership::TaggedPorts` ephemeral ports are the member's
    /// own tagged ports within `ephemeral_ports`, which must hold one
    /// (`Error::InvalidConfig`). A tagged port's connections are its
    /// member's whatever the remote, so that member alone listens on it: a
    /// listening port of its own, whose connections its port rule steers
    /// straight to its queue. Another member's listener there would never
    /// see a SYN, which the port's member would answer with a reset, so
    /// `listen` refuses it (`Error::InvalidConfig`). A service every member
    /// accepts listens on a port outside the tags.
    ///
    /// Unless ownership is `FlowOwnership::ByAddress`, a member reassembles
    /// the datagrams of every member's flows, which their owner takes in
    /// only within its own reassembly capacity, so the members reassemble
    /// alike: all with the same capacity, which the MTU sets, as members
    /// of one MTU do by default (`NetworkConfig::reassembly_datagrams`
    /// itself may differ), or none, each having set it to 0. Joining
    /// otherwise, or with a capacity beyond
    /// `SharedFlowLimits::packet_bytes`, is `Error::InvalidConfig`.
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
        // Every TCP segment leaves through `transmit_packet` with
        // `tcp_checksum_offload: true` when the backend completes its checksum.
        config.tcp.connection.tcp_checksum_offload = io.tcp_checksum_offload();
        if config.tcp.ipv4_options_enabled {
            return Err(Error::Unsupported(
                "IPv4 option origination on native fixed-hop ports",
            ));
        }
        let reassembly = config.reassembly().ok_or(Error::Capacity)?;
        let flows = match flows {
            Some((flows, member)) => {
                let member = flows.join(
                    member,
                    config.local_address,
                    config.mtu as usize,
                    config.tcp.max_listeners,
                )?;
                member.reassemble(reassembly.datagram_capacity(false))?;
                Some(member)
            }
            None => None,
        };
        let inlet = flows
            .as_ref()
            .filter(|m| m.can_hand_off())
            .map(flows::Member::inlet);
        let mut held_flows = Vec::new();
        if flows.as_ref().is_some_and(flows::Member::redirects) {
            held_flows
                .try_reserve_exact(config.tcp.max_connections)
                .map_err(|_| Error::Capacity)?;
            held_flows.resize(config.tcp.max_connections, None);
        }
        let instance = NEXT_INSTANCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Error::Capacity)?;
        let local = config.local_address;
        let arp = config.arp();
        let routes = match arp {
            Some((_, _, Some(_))) => 2,
            _ => 1,
        };
        let (path_limits, limits) = ntcp_host::managed_limits(&config.tcp, 1, 1, 1, routes, 0)?;
        let icmp_output = config.icmp_output();
        let (path_limits, mut limits) =
            ntcp_host::managed_icmp_output_limits(path_limits, limits, icmp_output)?;
        limits.reassembly = reassembly;
        limits.icmp_rate = config.icmp_rate;
        let owners = config
            .tcp
            .max_connections
            .checked_add(1)
            .ok_or(Error::Capacity)?;
        let member = match (neighbors, arp, config.link) {
            (None, _, _) => None,
            (Some(neighbors), Some(_), Link::Ethernet { local_mac, .. }) => {
                if local_mac != neighbors.local_mac() {
                    return Err(Error::InvalidConfig(
                        "a shared neighbor table serves the one MAC of its port",
                    ));
                }
                if config.tcp.connection.timebase.units_per_second != neighbors.units_per_second() {
                    return Err(Error::InvalidConfig(
                        "members of a shared neighbor table use its time units",
                    ));
                }
                Some(neighbors.join(owners, config.neighbor_entries)?)
            }
            _ => {
                return Err(Error::InvalidConfig(
                    "a shared neighbor table resolves IPv4 next hops by ARP",
                ));
            }
        };
        if arp.is_some() && member.is_none() {
            // One held attempt per output lane and per queued ICMP message,
            // so that held ICMP output never takes a lane's; a reply per
            // requester, each of which the request also adds as an entry.
            limits.ipv4_neighbors = ntcp_host::NeighborLimits {
                entries: config
                    .neighbor_entries
                    .checked_add(config.static_neighbors.len())
                    .ok_or(Error::Capacity)?,
                pending_packets: owners
                    .checked_add(icmp_output.messages)
                    .ok_or(Error::Capacity)?,
                addresses: 1,
                answers: config.neighbor_entries,
            };
        }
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
            max_ip_packet: if io.rx_lro_enabled() {
                65_535
            } else {
                config.mtu as usize
            },
            ipv4: if local.is_ipv4() {
                ntcp_host::Ipv4Receive::Enabled {
                    interpretation: false,
                    source_routes: false,
                }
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
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(prefix_len))
                    .unwrap_or(0);
                let prefix = std::net::Ipv4Addr::from(u32::from(local) & mask);
                let gateway = gateway.map(|g| {
                    path::NextHop::Gateway(
                        path::ScopedAddress::new(std::net::IpAddr::V4(g), None)
                            .expect("validated gateway"),
                    )
                });
                for (prefix, prefix_len, next_hop) in [
                    (prefix, prefix_len, Some(path::NextHop::OnLink)),
                    (std::net::Ipv4Addr::UNSPECIFIED, 0, gateway),
                ] {
                    let Some(next_hop) = next_hop else {
                        continue;
                    };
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
        let mut endpoint = Endpoint::for_local_address(config.tcp.clone(), secret, now, local)?;
        host.attach(&mut endpoint)?;
        endpoint.enable_tx_chunk_source(io.tx_chunk_source())?;
        // A member charges its group's buffer memory, its output
        // reservations included.
        if let Some(member) = &flows {
            member.share_buffer_memory(&mut endpoint)?;
        }
        // The Host's ICMP output, charged as the Endpoint's own storage;
        // each drive charges it again as messages come and go.
        let icmp_charge = host.icmp_memory();
        endpoint.set_embedding_charge(icmp_charge);
        let gso = config.gso(&io);
        endpoint.enable_output_reservations_with_packet_bytes(
            owners,
            config.reservation_packet_bytes(),
            gso,
        )?;
        let segmentation = gso.and(io.tcp_segmentation_capabilities());
        let tx_completion = io.tx_completion();
        let frame_budget = config.frame_budget(&io)?;
        let frame_threshold = frame_budget.map(|budget| budget * 3 / 4);
        let frame_target = frame_budget.map_or(0, |budget| budget / 2);
        // The largest frame an aggregate fills: the backend's, within the
        // largest IP packet of the local family.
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
        let ip_capacity = config.mtu as usize;
        // A reassembled datagram is completed into `completed` and may be
        // retained, so both hold the largest the Host completes.
        let datagram_capacity = config.datagram_capacity();
        let mut tx = Vec::new();
        tx.try_reserve_exact(owners).map_err(|_| Error::Capacity)?;
        for _ in 0..owners {
            tx.push(driver::TxSlot {
                bytes: [0u8; 144],
                pending: None,
            });
        }
        // An ARP frame: 14 octets of header and the 28-octet body, padded.
        let control = if arp.is_some() {
            bytes(60)?
        } else {
            Vec::new()
        };
        // The Host writes a queued ICMP message's packet into `icmp_packet`:
        // the message, the largest header and, for a fragmented message,
        // one fragment of the MTU (`Host::icmp_output`). Each packet goes
        // out as a frame in `icmp_frame`.
        let (icmp_packet, icmp_frame) = if icmp_output.messages == 0 {
            (Vec::new(), Vec::new())
        } else {
            (
                bytes(icmp_output.message_bytes + 40 + ip_capacity)?,
                bytes((ip_capacity + config.link.offset()).max(60))?,
            )
        };
        let mut receive_free = Vec::new();
        receive_free
            .try_reserve_exact(retained)
            .map_err(|_| Error::Capacity)?;
        for _ in 0..retained {
            receive_free.push(bytes(datagram_capacity)?);
        }
        let mut retained_input = VecDeque::new();
        retained_input
            .try_reserve_exact(retained)
            .map_err(|_| Error::Capacity)?;
        let event_capacity = config
            .tcp
            .max_connections
            .checked_add(config.tcp.max_control_packets)
            .and_then(|n| n.checked_add(config.tcp.max_listeners))
            .ok_or(Error::Capacity)?;
        let mut events = VecDeque::new();
        events
            .try_reserve_exact(event_capacity)
            .map_err(|_| Error::Capacity)?;
        let core_slots = CoreSlots::new(config.tcp.max_connections)?;
        let mut listener_map = HashMap::new();
        listener_map
            .try_reserve(config.tcp.max_listeners)
            .map_err(|_| Error::Capacity)?;
        let mut backend_clocks = Vec::new();
        backend_clocks
            .try_reserve_exact(config.timestamp_clock_capacity)
            .map_err(|_| Error::Capacity)?;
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
                    .clamp(fast_path::FAST_PATH_RETX_SLOT_BYTES as u32, u32::from(u16::MAX))
                    as u16
            };
            endpoint.fast_path_set_max_flight_payload(max_flight_payload);
            let rx_frame_truesize = io.rx_frame_truesize().unwrap_or(0);
            if rx_frame_truesize != 0 {
                endpoint.fast_path_set_rx_frame_truesize(rx_frame_truesize);
            }
            let default_min_pto_us = endpoint
                .fast_path_default_min_pto_us()
                .min(ntcp::FAST_PATH_DEFAULT_MIN_PTO_US)
                .max(1);
            Some(Box::new(fast_path::FastPathState::try_new(
                config.tcp.max_connections,
                &config.tcp.connection,
                default_min_pto_us,
                rx_frame_truesize,
            )?))
        } else {
            None
        };
        let rss_hash_trusted = flows
            .as_ref()
            .zip(io.rx_rss_toeplitz_key())
            .is_some_and(|(member, key)| member.rss_key_matches(key));
        Ok(Self {
            config,
            instance,
            endpoint,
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
            maintain,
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
            tx_submitted: 0,
            tcp_delta: 0,
            segmentation,
            aggregate_max_len,
            fresh_group,
            control,
            icmp_packet,
            icmp_frame,
            icmp_charge,
            // Capture an oversized physical frame safely before the Host rejects it.
            rx: bytes(65575 + 14)?,
            completed: bytes(datagram_capacity)?,
            retained: retained_input,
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
            frame_slack: 0,
            fast_path,
            io,
        })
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
    /// This Network's stack counters without querying the backend's device
    /// counters (`PacketIo::device_counters`). Reads only in-memory stack and
    /// queue state (no device locks or syscalls), leaving `rx_nombuf`,
    /// `rx_missed`, and `tx_nombuf` at 0. Prefer this on worker/data threads.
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
            loss_probes: loss.loss_probes,
            loss_probe_recoveries: loss.loss_probe_recoveries,
            sack_recoveries: loss.sack_recoveries,
            reno_recoveries: loss.reno_recoveries,
            dsack_received: loss.dsack_received,
            buffer_bytes: memory.buffer_bytes,
            memory_pressure: memory.memory_pressure,
            memory_pressures: memory.memory_pressures,
            memory_pressure_us: memory.memory_pressure_us,
            memory_throttled_writes: memory.memory_throttled_writes,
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
            rx_missed: 0,
            tx_nombuf: 0,
            ..self.counters
        }
    }
    /// The backend's device counters (`PacketIo::device_counters`), a
    /// control-plane call on a DPDK port or AF_XDP socket: call it on demand,
    /// not per packet or from every worker thread concurrently. Propagates any
    /// backend error (including `io::ErrorKind::Unsupported` on backends
    /// without device counters) rather than fabricating zeros.
    pub fn device_counters(&self) -> io::Result<ntcp_io::DeviceCounters> {
        self.io.device_counters()
    }
    /// This Network's counters, including the backend's device counters
    /// (`PacketIo::device_counters`), a control-plane call on a DPDK port
    /// or AF_XDP socket: call it on demand, not per packet or from every
    /// worker thread concurrently (use `stack_counters` on data threads).
    /// Propagates any backend error (including `io::ErrorKind::Unsupported` on
    /// backends without device counters) rather than fabricating zeros.
    pub fn counters(&self) -> io::Result<Counters> {
        let device = self.device_counters()?;
        Ok(Counters {
            rx_nombuf: device.rx_nombuf,
            rx_missed: device.rx_missed,
            tx_nombuf: device.tx_nombuf,
            ..self.stack_counters()
        })
    }
    // Every discard of this Network, by reason: the Endpoint's, the Host's
    // and the driver's.
    fn drop_counts(&self) -> ntcp::DropCounts {
        self.endpoint.drop_counts() + self.host.drop_counts() + self.drops.counts()
    }
    /// Enable the per-discard feed, as dropwatch enables drop_monitor, with
    /// room for `capacity` waiting events in each of the Endpoint, the Host
    /// and the driver; 0 disables it and frees its storage. Disabled by
    /// default. Its storage is allocated here, `capacity` times
    /// `size_of::<ntcp::DropEvent>()` octets three times, and never grows:
    /// a discard beyond a full feed is counted in
    /// `Counters::drop_events_lost`, never reported. Enabling it again
    /// discards what waits. `Error::NoMemory` leaves it disabled.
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
            &mut [
                self.endpoint.drops_mut(),
                self.host.drops_mut(),
                &mut self.drops,
            ],
            f,
        );
    }
    /// Fragments held, datagrams completed and every discard by reason,
    /// by which to size `NetworkConfig::reassembly_datagrams`. While
    /// reassembly is disabled a discarded fragment counts in
    /// `discarded.assemblies`.
    pub fn reassembly_counters(&self) -> ReassemblyCounters {
        self.host.reassembly_counters()
    }
    /// The ICMP messages this Network originated, dropped or rate limited
    /// (`NetworkConfig::icmp_output_messages`).
    pub fn icmp_counters(&self) -> IcmpOutputCounters {
        self.host.icmp_output_counters()
    }
    pub fn failure(&self) -> Option<&io::Error> {
        self.failure.as_ref()
    }
    /// For a member of a shared neighbor table or of shared flows: an
    /// eventfd to signal (one 8-octet write adding 1) when another member
    /// ends a resolution that holds this Network's output, reports a
    /// neighbor lost or hands this Network a packet, so that a blocking
    /// embedding's poll set wakes for the drive that releases or takes it.
    /// One descriptor serves both memberships, so that one poll set entry
    /// covers every wake from the port's other queues. The embedding creates
    /// the descriptor and resets it as it polls; a write that would block
    /// is not retried, the descriptor then being readable already. A
    /// busy-polling embedding needs none: each drive takes its wakes.
    ///
    /// A drive reports the work of its own Network, not what it handed to
    /// or resolved for other members. An embedding that blocks waits on
    /// every member's descriptor, also when one thread drives several
    /// members: a member it drove earlier in a round may be handed packets
    /// later in the round, after it reported no more work.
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
    fn running(&self) -> Result<()> {
        if self.stopped {
            Err(Error::Stopped)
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
            debug_assert!(fp.unsent_tx_conns.is_empty());
            debug_assert!(fp.pending_imm_acks.is_empty());
            debug_assert!(fp.pending_tx_spill.is_empty());
            debug_assert!(fp.handoff.is_empty());
            debug_assert!(!fp.egress_valid);
        }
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
    fn check_port(&self, port: u16) {
        for binding in [Binding::Bound, Binding::Ephemeral] {
            debug_assert_eq!(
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
    // Whether an open from explicit local `port` is refused: any slot uses
    // the port, or a TIME-WAIT record. A closed connection's slot is freed
    // once its TIME-WAIT is a record of the endpoint's; the port stays taken
    // until that ends. So Linux refuses a bind() without SO_REUSEADDR to a
    // port of its bind bucket's owners, timewait sockets included
    // (inet_csk_bind_conflict); the native API has no SO_REUSEADDR.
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
    // An ephemeral port for an open to `peer`, in the order RFC 6056
    // Algorithm 4 tries them (`EphemeralPorts::select`), as Linux's
    // __inet_hash_connect does: a port is shared by the active opens of
    // distinct destinations, the 4-tuple unique among connections and
    // TIME-WAIT records alike (`Endpoint::tuple_in_use`, Linux's
    // __inet_check_established), and skipped while a listener, a connection
    // it accepted or an open from an explicit port uses it (a bucket bind()
    // made, fastreuse >= 0). A TIME-WAIT record of the tuple is not
    // reused: Linux reuses one only with tcp_tw_reuse, by default for
    // loopback alone, and these are no loopback opens. Ports run out per
    // destination, not for the network, and then the open fails with
    // AddressNotAvailable, as Linux's with EADDRNOTAVAIL.
    fn allocate_port(&mut self, peer: SocketAddr) -> Result<u16> {
        self.check_port(*self.config.ephemeral_ports.start());
        let (local, link) = (self.config.local_address, self.ingress.link());
        let (endpoint, ports, flows) = (&self.endpoint, &self.ports, &self.flows);
        let unique = |candidate| {
            ports.users(candidate, Binding::Bound) == 0
                && !endpoint.tuple_in_use(scoped_tuple(
                    Tuple {
                        local: SocketAddr::new(local, candidate),
                        remote: peer,
                    },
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
                    // A member of shared flows takes a port whose flow to the
                    // peer it owns, about one candidate in as many as there
                    // are members, and none another member listens on.
                    flows
                        .as_ref()
                        .is_none_or(|f| f.owns(candidate, peer) && !f.listened(candidate))
                        && unique(candidate)
                },
            )
        } else {
            // A member of tagged flows takes its own tagged ports only, each
            // a port whose flows it owns, in the order Algorithm 4 gives
            // their indices: it tries no other port of the range. No other
            // member listens on them (`listen` refuses).
            let tagged = &self.tagged_ports;
            self.ephemeral
                .select_among(self.now, local, peer, tagged.len(), |index| {
                    unique(tagged[index])
                })
                .map(|index| tagged[index])
        };
        selected.ok_or(Error::AddressNotAvailable)
    }
    pub fn connect(&mut self, peer: SocketAddr) -> Result<ConnId> {
        self.connect_from(peer, None)
    }
    pub fn connect_from(&mut self, peer: SocketAddr, local_port: Option<u16>) -> Result<ConnId> {
        self.connect_with(
            peer,
            ConnectOptions {
                local_port,
                ..ConnectOptions::default()
            },
        )
    }
    /// `connect_from` with what a socket sets before connect(2). A send or
    /// receive size given opens the connection with buffers of that size
    /// and locks the direction before the SYN leaves, as
    /// `set_send_buffer` and `set_receive_buffer`, so a locked receive
    /// size sets the window scale the SYN offers: Linux's tcp_connect_init
    /// clamps window_clamp to a SOCK_RCVBUF_LOCK'd sk_rcvbuf before
    /// tcp_select_initial_window picks rcv_wscale. The sizes are bytes of
    /// window and payload, used as given: the rmem_max/wmem_max clamp and
    /// the doubling of sock_setsockopt are the caller's. A size out of
    /// range is refused with `InvalidConfig` before anything opens; an
    /// open whose buffers do not fit the budget with `NoMemory`.
    pub fn connect_with(&mut self, peer: SocketAddr, options: ConnectOptions) -> Result<ConnId> {
        let ConnectOptions {
            local_port,
            send_buffer,
            receive_buffer,
        } = options;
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
        // Open with the locked sizes, rather than setting them once open.
        transport.send_capacity = send_buffer.unwrap_or(transport.send_capacity);
        transport.receive_capacity = receive_buffer.unwrap_or(transport.receive_capacity);
        let options = ntcp::ManagedOpenOptions {
            transport,
            dscp: self.config.tcp.dscp,
            ipv4_options: Default::default(),
            registration: None,
            receive_authority: None,
        };
        let scoped = self.scoped(Tuple {
            local,
            remote: peer,
        });
        let core = self.endpoint.connect_scoped_with_path_provider(
            self.now,
            scoped,
            options,
            &mut self.host,
        )?;
        if let Err(e) = self
            .endpoint
            .set_tx_timestamp_capacity(core, self.config.tx_timestamp_phases)
            .and_then(|_| {
                self.endpoint
                    .set_rx_timestamp_capacity(core, self.config.rx_timestamp_ranges)
            })
            .and_then(|_| match receive_buffer {
                Some(bytes) => self.endpoint.set_receive_buffer(core, bytes),
                None => Ok(()),
            })
            .and_then(|_| match send_buffer {
                Some(bytes) => self.endpoint.set_send_buffer(core, bytes),
                None => Ok(()),
            })
        {
            // Its timestamp records or locked sizes refused for memory
            // refuse the open.
            self.counters.memory_refused_opens +=
                u64::from(e == EndpointError::Connection(ntcp::Error::NoMemory));
            let _ = self.endpoint.abort(core);
            let _ = self.endpoint.release(core);
            // What it took comes back now, not at the next drive.
            self.wake_members_for_memory();
            self.host.collect(&self.endpoint)?;
            return Err(e.into());
        }
        self.install(slot, core, binding)
    }
    pub fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenerId> {
        self.running()?;
        if self.flows.as_ref().is_some_and(|f| !f.may_listen(port)) {
            return Err(Error::InvalidConfig(
                "another member of the shared flows owns this tagged port",
            ));
        }
        let slot = *self.free_listeners.last().ok_or(Error::Capacity)?;
        let address = SocketAddr::new(self.config.local_address, port);
        let zone = match address.ip() {
            std::net::IpAddr::V6(a) if a.is_unicast_link_local() => Some(self.ingress.link()),
            _ => None,
        };
        let core = self.endpoint.listen_scoped(address, zone, backlog)?;
        if let Err(e) = self
            .endpoint
            .set_listener_rx_timestamp_capacity(core, self.config.rx_timestamp_ranges)
        {
            let _ = self.endpoint.close_listener(core);
            return Err(e.into());
        }
        self.listeners[slot].generation += 1;
        self.listeners[slot].value = Some(Listener {
            core,
            port,
            closing: false,
            acceptable: false,
        });
        let taken = self.free_listeners.pop();
        debug_assert_eq!(taken, Some(slot));
        occupy(&mut self.live_listeners, slot);
        self.ports.take(port, Binding::Bound);
        self.listener_map.insert(core, slot);
        if let Some(flows) = &mut self.flows {
            flows.listen(port);
        }
        self.check_live();
        Ok(ListenerId {
            instance: self.instance,
            slot,
            generation: self.listeners[slot].generation,
        })
    }
    pub fn accept(&mut self, listener: ListenerId) -> Result<ConnId> {
        self.running()?;
        let slot = self.free_connection_slot()?;
        let listener_state = self.listener(listener)?;
        if listener_state.closing {
            return Err(Error::InvalidHandle);
        }
        let core_listener = listener_state.core;
        let core = match self.endpoint.accept(core_listener) {
            Ok(core) => core,
            Err(EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                return Err(Error::WouldBlock(BlockReason::Accept));
            }
            Err(e) => return Err(e.into()),
        };
        if let Err(e) = self
            .endpoint
            .set_tx_timestamp_capacity(core, self.config.tx_timestamp_phases)
        {
            let _ = self.endpoint.abort(core);
            let _ = self.endpoint.release(core);
            self.wake_members_for_memory();
            return Err(e.into());
        }
        let acceptable = self.endpoint.listener_queue_info(core_listener)?.0 != 0;
        self.listeners[listener.slot]
            .value
            .as_mut()
            .unwrap()
            .acceptable = acceptable;
        if acceptable {
            self.ready.push(self.connections.len() + listener.slot);
        }
        let id = self.install(slot, core, Binding::Bound)?;
        Ok(id)
    }
    pub fn close_listener(&mut self, listener: ListenerId) -> Result<()> {
        self.running()?;
        self.listener(listener)?;
        self.listeners[listener.slot]
            .value
            .as_mut()
            .unwrap()
            .closing = true;
        self.maintain.push(self.connections.len() + listener.slot);
        Ok(())
    }
    /// Sets the caller's record for connection events, including events already
    /// pending. Every connect or accept starts unbound. A binding lasts for
    /// this handle's generation. Binding the same key to two handles makes
    /// their events name the same record in the caller's table.
    /// Binding the same handle and key again succeeds. Changing its key gives
    /// `Error::InvalidConfig`. A foreign, stale or locally closed handle gives
    /// `Error::InvalidHandle`, and a stopped network gives `Error::Stopped`.
    pub fn bind_record(&mut self, id: ConnId, key: RecordKey) -> Result<()> {
        self.running()?;
        let c = self.conn_mut(id)?;
        if c.close_requested || c.abort_requested || c.released {
            return Err(Error::InvalidHandle);
        }
        if c.record.is_some_and(|old| old != key) {
            return Err(Error::InvalidConfig(
                "connection already bound to a different record",
            ));
        }
        c.record = Some(key);
        self.bind_fast_path_conn_record(id.slot, id.generation, key);
        Ok(())
    }
    pub fn connection_info(&self, id: ConnId) -> Result<ConnectionInfo> {
        let c = self.conn(id)?;
        // The endpoint's own state, not the one events were derived from: a
        // FIN sent or acknowledged, or TIME-WAIT ending, raises no event. A
        // released connection, or one of a stopped network, keeps its last.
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
    /// What connection `id` is ready for now, as poll(2) reports a socket,
    /// for an embedding that offers level-triggered readiness: events tell
    /// of changes, this of the state. A condition it reports false is armed
    /// as a refused read or write arms it, so the change that makes it true
    /// raises Readable or Writable. An embedding that keeps the connections
    /// it found ready and asks again before it reports them, as Linux's
    /// level-triggered epoll does, can drop one when it is no longer ready:
    /// its next change is an event. Asking changes nothing else.
    ///
    /// `writable` is Linux's tcp_poll EPOLLOUT test, which does not ask
    /// whether memory to store a write is there: a connection whose write
    /// the buffer budget refuses (`WouldBlock(SendBuffer)`) can be reported
    /// writable, and its Writable comes once the budget has room for its
    /// write's storage, not at once
    /// as Linux would wake it (see `Event::Writable`).
    pub fn readiness(&mut self, id: ConnId) -> Result<Readiness> {
        self.running()?;
        let c = id.connection_mut(self.instance, &mut self.connections)?;
        if c.close_requested || c.abort_requested || c.released {
            return Err(Error::InvalidHandle);
        }
        let core = c.core;
        if self.has_active_fast_path_flows()
            && let Some(r) = self.readiness_fast_path(id)
        {
            return Ok(r);
        }
        let stream = self.endpoint.stream_state(core)?;
        let state = stream.state();
        let read_closed = read_closed(state);
        let closed = matches!(
            state,
            State::Closing | State::LastAck | State::TimeWait | State::Closed
        );
        // As `Connection::refresh` raises Readable, and
        // next_connection_event Writable.
        let core_readable = read_closed || stream.readable_bytes() != 0;
        let open = matches!(state, State::Established | State::CloseWait);
        let writable = open && stream.writable(None, TxTimestampRequest::default());
        let readable = core_readable || (self.fast_path_active_flag && self.has_fast_path_rx_slot(id.slot));
        let c = self.connections[id.slot].value.as_mut().unwrap();
        if !readable {
            c.read_waiting = true;
        }
        // A connection still connecting is told writable by Connected.
        if open && !writable && c.write_waiting.is_none() {
            c.write_waiting = Some(TxTimestampRequest::default());
        }
        Ok(Readiness {
            readable,
            writable,
            read_closed,
            closed,
        })
    }
    /// Whether `accept` on `listener` would give a connection now, for an
    /// embedding that offers level-triggered readiness. Nothing needs
    /// arming: every connection that joins the queue raises Acceptable.
    pub fn acceptable(&self, listener: ListenerId) -> Result<bool> {
        self.running()?;
        let l = self.listener(listener)?;
        if l.closing {
            return Err(Error::InvalidHandle);
        }
        Ok(self.endpoint.listener_queue_info(l.core)?.0 != 0)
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
    /// Connection `id`'s transport state now (congestion window, flight,
    /// RTT estimates, queued bytes, buffer use), as Linux's
    /// getsockopt(TCP_INFO) reports a socket's; the field meanings are
    /// `TransportInfo`'s. Reading changes nothing. A connection the network
    /// already reclaimed (after it was released) is `InvalidHandle`.
    pub fn transport_info(&self, id: ConnId) -> Result<TransportInfo> {
        let c = self.conn(id)?;
        if c.released {
            return Err(Error::InvalidHandle);
        }
        let mut info = self.endpoint.transport_info(c.core)?;
        if self.has_any_fast_path_rx() {
            info.receive_used = info
                .receive_used
                .saturating_add(self.fast_path_unread_rx_bytes(id.slot));
        }
        if self.fast_path_burst_active() {
            let core_slot = c.core.index() as u32;
            let pending = self.fast_path_pending_tx_bytes(id, core_slot);
            info.notsent_bytes = info.notsent_bytes.saturating_add(pending);
            info.send_used = info.send_used.saturating_add(pending);
            // Covers both `hot.fast_ok()` AND `sync_pending && hot.has_flight()`
            // (`Endpoint::fast_path_inject_flights` clears `FAST_PATH_FLAG_HAS_FLIGHT`
            // atomically on handoff so fast flights are never double-counted).
            if let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot)
                && hot.has_flight()
            {
                let fast_flight = hot.flight_bytes() as usize;
                let fast_unacked = if hot.tx_slot == ntcp::FAST_PATH_NONE_U16 {
                    1
                } else {
                    u32::from(hot.tx_slot & fast_path::PIPE_SLOT_COUNT_MASK)
                };
                info.send_used = info.send_used.saturating_add(fast_flight);
                info.unacked = info.unacked.saturating_add(fast_unacked);
            }
        }
        Ok(info)
    }
    /// Queues `data` on connection `id`, PUSH on its last byte; it is sent
    /// by the next `push(id, now)`, where Linux's sendmsg ends, or else by
    /// the next drive. A write the send buffer takes only part of makes the
    /// connection Writable as a refused one does, as Linux's tcp_sendmsg
    /// sets SOCK_NOSPACE before it returns a short count.
    pub fn try_write(
        &mut self,
        id: ConnId,
        data: &[u8],
        options: WriteOptions,
    ) -> Result<WriteReceipt> {
        // This first native service supports core Scheduled/ACK observations.
        // No backend timestamp source is advertised without its completion plumbing.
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
        let mut turn = id.turn(self.instance, &mut self.connections, write_closed)?;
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
            range: TxStreamRange {
                start,
                end: start + accepted as u64,
            },
        })
    }

    /// Queues a scalar write without timestamps. A nonempty full write, or a
    /// positive short write with `push_short` set, calls `now` after the write
    /// and pushes the connection once. The sampled tick accompanies the push
    /// result, including a failure after the write accepted bytes. A write
    /// failure is returned directly and leaves the clock unread.
    #[inline(always)]
    pub fn write_turn(
        &mut self,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        now: impl FnOnce() -> Instant,
    ) -> Result<(usize, Option<TimedPush>)> {
        if self.has_fast_path_write_work() {
            return self.write_turn_fast_enabled(id, data, push_short, now);
        }
        // Keep the result in the caller so adapters can fill their output directly.
        self.with_stream_turn(
            #[inline(always)]
            move |net| {
                net.push_turn::<false, _>(id, write_closed, move |owner, endpoint, _| {
                    let (_, accepted) = owner.write_plain(endpoint, data, false)?;
                    let push = accepted != 0 && (accepted == data.len() || push_short);
                    Ok((accepted, push.then(now)))
                })
            },
        )
    }

    #[inline(never)]
    fn write_turn_fast_enabled(
        &mut self,
        id: ConnId,
        data: &[u8],
        push_short: bool,
        now: impl FnOnce() -> Instant,
    ) -> Result<(usize, Option<TimedPush>)> {
        if self.fast_path_drive_mode == FAST_PATH_DRIVE_QUIESCED
            && (self.endpoint.fast_path_active_count() != 0
                || self.endpoint.fast_path_sync_pending_count() != 0)
        {
            core::hint::cold_path();
            self.set_fast_path_active(true);
        }
        let mut now = Some(now);
        if !data.is_empty()
            && let Some(res) = self.write_turn_fast_path(id, data, push_short, &mut now)
        {
            return res;
        }
        let now = now.expect("write_turn_fast_path leaves clock unread on None");
        self.with_stream_turn(
            #[inline(always)]
            move |net| {
                net.push_turn::<true, _>(id, write_closed, move |owner, endpoint, _| {
                    let (_, accepted) = owner.write_plain(endpoint, data, false)?;
                    let push = accepted != 0 && (accepted == data.len() || push_short);
                    Ok((accepted, push.then(now)))
                })
            },
        )
    }

    #[inline]
    fn with_stream_turn<R>(&mut self, operation: impl FnOnce(&mut Self) -> R) -> R {
        Endpoint::with_stream_turn(self, |net| &mut net.endpoint, operation)
    }

    /// Writes `bufs` in order as one send, as Linux's sendmsg(2) or
    /// writev(2) of their iovec does on a TCP socket: the bytes of every
    /// slice queue as by `try_write`, but only the last byte taken carries
    /// PUSH, so a slice's end is no segment boundary (`try_write` per slice
    /// pushes at each slice's end: PSH there, and a TSO group cut there).
    ///
    /// Takes what the send buffer admits, slice after slice, and stops at
    /// the first slice it cannot take whole; the receipt's `accepted` is
    /// the bytes taken, `range` their stream range, PUSH on its last byte
    /// whether all or a prefix was taken (Linux's tcp_push after a partial
    /// copy). Empty slices are skipped; no slices or only empty ones take
    /// nothing (`accepted` 0, no PUSH), as `try_write` of nothing. Errors
    /// are `try_write`'s, given only when nothing was taken: a refusal for
    /// room is `WouldBlock` (the connection becomes Writable as `Writable`
    /// tells); once some bytes are taken, a later refusal or error ends the
    /// write with them, as sendmsg returns what it copied, and a write that
    /// takes less than offered makes the connection Writable as a refusal
    /// does. No TX timestamps are requested. One write call is
    /// this and one `push(id, now)`, which sends it as Linux's sendmsg does.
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
    /// Reads what connection `id` has to read into `out`: its data, then the
    /// end of the stream (`Eof`), or, for a connection that ended other than
    /// by a normal close, `ConnectionClosed` with the reason.
    ///
    /// A read into a non-empty `out` leaves the connection's Readable queued
    /// if and only if `readiness(id).readable` would be true as the call
    /// returns: when data is left to read; when the read took the last data
    /// and the peer's FIN arrived, so the `Eof` read is still due, whether or
    /// not an event told of the FIN; and when the connection ended (a reset,
    /// a timeout), which stays readable as each read reports it. A read that
    /// leaves nothing to read leaves none queued, also none an arrival
    /// queued before it. The next `drain_events` gives that Readable (see
    /// there), so an embedding that drains after each read learns from the
    /// drain whether to read again, without asking `readiness`.
    ///
    /// A read into an empty `out` reads nothing (`EmptyBuffer`) and changes
    /// no event: after a drain took the connection's Readable, it queues
    /// none, while data may still wait to be read.
    ///
    /// While the connection's output is reserved (see `Network`), the data
    /// queued stays readable and the rules above hold unchanged; only the
    /// ACK and window update the read gives wait for the backend.
    pub fn try_read(&mut self, id: ConnId, out: &mut [u8]) -> Result<ReadOutcome> {
        let empty = out.is_empty();
        self.read_into(id, out, |len, end, last_byte_timestamps| {
            if len != 0 {
                ReadOutcome::Data {
                    len,
                    range: TxStreamRange {
                        start: end - len as u64,
                        end,
                    },
                    last_byte_timestamps,
                }
            } else if empty {
                ReadOutcome::EmptyBuffer
            } else {
                ReadOutcome::Eof
            }
        })
    }

    /// Reads as `try_read` and returns the number of bytes copied. With a
    /// nonempty destination, zero means EOF. An empty destination returns
    /// zero after validating the handle and leaves notifications alone.
    pub fn try_read_len(&mut self, id: ConnId, out: &mut [u8]) -> Result<usize> {
        self.read_into(id, out, |len, _, _| len)
    }

    /// Whether hardware TCP LRO (Large Receive Offload) is active on the
    /// underlying packet backend.
    #[inline]
    pub fn rx_lro_enabled(&self) -> bool {
        self.io.rx_lro_enabled()
    }

    /// Zero-copy receive into caller-supplied [`ntcp_io::RxFrame`] slots.
    ///
    /// Populates `out[..frames]` with owned payload-trimmed frames without an
    /// intermediate user-buffer copy on fast-RX / held-frame paths. Stream
    /// cursor, `READABLE` readiness, `Eof`, `EmptyBuffer`, `WouldBlock`,
    /// `ConnectionClosed`, and `InvalidHandle` semantics match [`Self::try_read`].
    #[inline(never)]
    fn try_read_frames_fast_path(
        &mut self,
        id: ConnId,
        out: &mut [Option<ntcp_io::RxFrame>],
    ) -> Option<Result<ReadFramesOutcome>> {
        if let Err(err) = self.running() {
            return Some(Err(err));
        }
        let c = match id.connection_mut(self.instance, &mut self.connections) {
            Ok(c) => c,
            Err(err) => return Some(Err(err)),
        };
        if c.close_requested || c.abort_requested || c.released {
            return Some(Err(Error::InvalidHandle));
        }
        if out.is_empty() {
            self.flush_fast_read_cursor(id.slot);
            return Some(Ok(ReadFramesOutcome::EmptyBuffer));
        }
        let frame = match self.take_fast_path_rx_frame(id) {
            Ok(Some(frame)) => frame,
            Ok(None) => return None,
            Err(err) => return Some(Err(err)),
        };
        let mut frames = 1usize;
        let mut total = frame.len();
        out[0] = Some(frame);
        while frames < out.len() {
            match self.take_fast_path_rx_frame(id) {
                Ok(Some(next_frame)) => {
                    total += next_frame.len();
                    out[frames] = Some(next_frame);
                    frames += 1;
                }
                Ok(None) => break,
                Err(err) => return Some(Err(err)),
            }
        }
        self.flush_fast_read_cursor(id.slot);
        let more_fast = self.has_fast_path_rx_slot(id.slot);
        let core = self.connections[id.slot].value.as_ref().unwrap().core;
        let core_slot = core.index() as u32;
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok())
        {
            let c = self.connections[id.slot].value.as_mut().unwrap();
            let end = c.read_cursor;
            c.read_waiting = true;
            c.pending_events =
                (c.pending_events & !READABLE) | (u8::from(more_fast) * READABLE);
            if c.pending_events != 0 || c.write_waiting.is_some() {
                self.ready.push(id.slot);
            }
            return Some(Ok(ReadFramesOutcome::Data {
                frames,
                bytes: total,
                range: TxStreamRange {
                    start: end - total as u64,
                    end,
                },
            }));
        }
        let mut sync_still_pending = false;
        if self.endpoint.fast_path_slot_sync_pending(core_slot) {
            let _ = self.sync_fast_path_conn_to_cold_for_read(core);
            sync_still_pending = self.endpoint.fast_path_slot_sync_pending(core_slot);
        }
        let mut core_available = 0usize;
        let mut core_state = self.connections[id.slot].value.as_ref().unwrap().state;
        let mut core_reason = self.connections[id.slot].value.as_ref().unwrap().reason;
        let mut core_read = false;
        if !more_fast && !sync_still_pending && frames < out.len() {
            if let Ok(StreamReadFrames::Read {
                state,
                available,
                reason,
                result: Ok((extra_frames, extra_bytes, waiting)),
            }) = self
                .endpoint
                .read_frames_with_state(core, &mut out[frames..], None)
            {
                core_read = true;
                core_state = state;
                core_reason = reason;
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
        let end = c.read_cursor;
        if core_read && (core_state != c.state || core_reason != c.reason) {
            c.refresh_after_read(Seen {
                state: core_state,
                reason: core_reason,
                unread: more_fast || core_available != 0,
            });
        } else {
            c.read_waiting = true;
            let readable = more_fast || more_core;
            c.pending_events =
                (c.pending_events & !READABLE) | (u8::from(readable) * READABLE);
        }
        if c.pending_events != 0 || c.write_waiting.is_some() {
            self.ready.push(id.slot);
        }
        Some(Ok(ReadFramesOutcome::Data {
            frames,
            bytes: total,
            range: TxStreamRange {
                start: end - total as u64,
                end,
            },
        }))
    }

    pub fn try_read_frames(
        &mut self,
        id: ConnId,
        out: &mut [Option<ntcp_io::RxFrame>],
    ) -> Result<ReadFramesOutcome> {
        if self.has_any_fast_path_rx()
            && let Some(res) = self.try_read_frames_fast_path(id, out)
        {
            return res;
        }
        if self.empty_reader == Some(id) && !out.is_empty() {
            let c = self.connections[id.slot].value.as_mut().unwrap();
            debug_assert!(
                !self.stopped && !c.close_requested && !c.abort_requested && !c.released
            );
            c.pending_events &= !READABLE;
            c.read_waiting = true;
            return Err(Error::WouldBlock(BlockReason::Receive));
        }
        self.running()?;
        let c = id.connection_mut(self.instance, &mut self.connections)?;
        if c.close_requested || c.abort_requested || c.released {
            return Err(Error::InvalidHandle);
        }
        if out.is_empty() {
            if self.fast_path_burst_active() {
                self.flush_fast_read_cursor(id.slot);
            }
            return Ok(ReadFramesOutcome::EmptyBuffer);
        }
        let core = c.core;
        if self.has_active_fast_path_flows() {
            let core_slot = core.index() as u32;
            if self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
            {
                // `FAST_PATH_OK` guarantees cold `Connection::receive` is empty and
                // Established with no FIN/RST. Never gate cold reads on fast-TX
                // state (`pending_tx`/`conn_tx_fifo`/`has_flight`) once `!fast_ok()`.
                let c = self.connections[id.slot].value.as_mut().unwrap();
                c.read_waiting = true;
                c.pending_events &= !READABLE;
                return Err(Error::WouldBlock(BlockReason::Receive));
            }
            if self.endpoint.fast_path_slot_sync_pending(core_slot) {
                core::hint::cold_path();
                let _ = self.sync_fast_path_conn_to_cold_for_read(core);
                if self.endpoint.fast_path_slot_sync_pending(core_slot) {
                    let c = self.connections[id.slot].value.as_mut().unwrap();
                    c.read_waiting = true;
                    c.pending_events &= !READABLE;
                    return Err(Error::WouldBlock(BlockReason::Receive));
                }
            }
        }
        if self.fast_path_burst_active() {
            self.flush_fast_read_cursor(id.slot);
        }
        let error = 'read: {
            let read = self.endpoint.read_frames_with_state(core, out, None);
            let (state, available, reason, transfer) = match read {
                Ok(StreamReadFrames::Connecting) => {
                    return Err(Error::WouldBlock(BlockReason::Connecting));
                }
                Ok(StreamReadFrames::Empty) => {
                    let c = self.connections[id.slot].value.as_mut().unwrap();
                    c.read_waiting = true;
                    c.pending_events &= !READABLE;
                    self.empty_reader = Some(id);
                    return Err(Error::WouldBlock(BlockReason::Receive));
                }
                Ok(StreamReadFrames::Read {
                    state,
                    available,
                    reason,
                    result,
                }) => (state, available, reason, result),
                Err(e) => break 'read e,
            };
            let terminal = state == State::Closed;
            let (frames, total, err) = match transfer {
                Ok((frames, bytes, waiting)) => {
                    if waiting {
                        self.empty_reader = Some(id);
                    }
                    if let Some(c) = self.connections[id.slot].value.as_mut() {
                        c.read_cursor += bytes as u64;
                    }
                    let closed = bytes == 0 && terminal && reason != Some(CloseReason::Normal);
                    (frames, bytes, closed.then_some(Error::ConnectionClosed(reason)))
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
            let c = self.connections[id.slot].value.as_mut().unwrap();
            let unread = total < available;
            if state == c.state && reason == c.reason {
                c.read_waiting = true;
                let readable = unread || read_closed(state);
                c.pending_events = (c.pending_events & !READABLE) | (u8::from(readable) * READABLE);
            } else {
                c.refresh_after_read(Seen { state, reason, unread });
            }
            if c.pending_events != 0 || c.write_waiting.is_some() {
                self.ready.push(id.slot);
            }
            let end = c.read_cursor;
            if self.fast_path.is_some()
                && err.is_none()
                && total > 0
                && state == State::Established
                && !unread
            {
                self.note_read_fast_path_graduation(core, false);
            }
            if self.fast_path_drive_mode == FAST_PATH_DRIVE_QUIESCED
                && self.endpoint.fast_path_active_count() != 0
            {
                core::hint::cold_path();
                self.set_fast_path_active(true);
            }
            return match err {
                Some(error) => Err(error),
                None if frames != 0 => Ok(ReadFramesOutcome::Data {
                    frames,
                    bytes: total,
                    range: TxStreamRange {
                        start: end - total as u64,
                        end,
                    },
                }),
                None => Ok(ReadFramesOutcome::Eof),
            };
        };
        let c = self.connections[id.slot].value.as_mut().unwrap();
        c.pending_events &= !READABLE;
        c.read_waiting = true;
        let stream = self.endpoint.stream_state(c.core).ok();
        if let Some(stream) = stream {
            c.refresh(Seen::of(stream), false);
        }
        let c = self.connections[id.slot].value.as_mut().unwrap();
        let has_pending = c.pending_events != 0;
        let has_writer = c.write_waiting.is_some();
        if has_pending || (has_writer && self.slot_write_waiting_ready_with_stream(id.slot, false, stream)) {
            self.ready.push(id.slot);
        }
        Err(error.into())
    }

    #[inline(never)]
    fn read_into_fast_path(
        &mut self,
        id: ConnId,
        out: &mut [u8],
    ) -> Option<Result<(usize, u64, Option<RxReadTimestamps>)>> {
        if let Err(err) = self.running() {
            return Some(Err(err));
        }
        let c = match id.connection_mut(self.instance, &mut self.connections) {
            Ok(c) => c,
            Err(err) => return Some(Err(err)),
        };
        if c.close_requested || c.abort_requested || c.released {
            return Some(Err(Error::InvalidHandle));
        }
        if out.is_empty() {
            self.flush_fast_read_cursor(id.slot);
            let cursor = self.connections[id.slot].value.as_ref().unwrap().read_cursor;
            return Some(Ok((0, cursor, None)));
        }
        let prefix = self.read_fast_path_rx_prefix(id, out);
        if prefix == 0 {
            return None;
        }
        self.flush_fast_read_cursor(id.slot);
        let more_fast = self.has_fast_path_rx_slot(id.slot);
        let core = self.connections[id.slot].value.as_ref().unwrap().core;
        let core_slot = core.index() as u32;
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok())
        {
            // `FAST_PATH_OK` guarantees cold receive is empty and the
            // connection is Established with no FIN/RST. Return without
            // touching cold `Connection` (which would clear `FAST_PATH_OK`).
            let c = self.connections[id.slot].value.as_mut().unwrap();
            let cursor = c.read_cursor;
            c.read_waiting = true;
            c.pending_events =
                (c.pending_events & !READABLE) | (u8::from(more_fast) * READABLE);
            if c.pending_events != 0 || c.write_waiting.is_some() {
                self.ready.push(id.slot);
            }
            return Some(Ok((prefix, cursor, None)));
        }
        let mut sync_still_pending = false;
        if self.endpoint.fast_path_slot_sync_pending(core_slot) {
            let _ = self.sync_fast_path_conn_to_cold_for_read(core);
            sync_still_pending = self.endpoint.fast_path_slot_sync_pending(core_slot);
        }
        let mut total = prefix;
        let mut metadata = None;
        let mut core_available = 0usize;
        let mut core_state = self.connections[id.slot].value.as_ref().unwrap().state;
        let mut core_reason = self.connections[id.slot].value.as_ref().unwrap().reason;
        let mut core_read = false;
        if !more_fast && !sync_still_pending && total < out.len() {
            let timestamps = (self.config.rx_timestamp_ranges != 0).then_some(&mut metadata);
            if let Ok(StreamRead::Read {
                state,
                available,
                reason,
                result: Ok((extra, waiting)),
            }) = self
                .endpoint
                .read_with_state(core, &mut out[total..], timestamps)
            {
                core_read = true;
                core_state = state;
                core_reason = reason;
                core_available = available.saturating_sub(extra);
                total += extra;
                if let Some(c) = self.connections[id.slot].value.as_mut() {
                    c.read_cursor += extra as u64;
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
            let core = self.connections[id.slot].value.as_ref().unwrap().core;
            self.endpoint
                .stream_state(core)
                .is_ok_and(|s| s.readable_bytes() != 0 || read_closed(s.state()))
        };
        let c = self.connections[id.slot].value.as_mut().unwrap();
        let cursor = c.read_cursor;
        if core_read && (core_state != c.state || core_reason != c.reason) {
            c.refresh_after_read(Seen {
                state: core_state,
                reason: core_reason,
                unread: more_fast || core_available != 0,
            });
        } else {
            c.read_waiting = true;
            let readable = more_fast || more_core;
            c.pending_events =
                (c.pending_events & !READABLE) | (u8::from(readable) * READABLE);
        }
        if c.pending_events != 0 || c.write_waiting.is_some() {
            self.ready.push(id.slot);
        }
        Some(Ok((total, cursor, metadata)))
    }

    #[inline(always)]
    fn read_into<R>(
        &mut self,
        id: ConnId,
        out: &mut [u8],
        report: impl FnOnce(usize, u64, Option<RxReadTimestamps>) -> R,
    ) -> Result<R> {
        if self.empty_reader == Some(id) && !out.is_empty() {
            // The last read held this live stream at the current clock.
            // Input (fast or ordinary), output, closure and recycling all
            // invalidate the hint, so the connection has nothing to read.
            let c = self.connections[id.slot].value.as_mut().unwrap();
            debug_assert!(!self.stopped && !c.close_requested && !c.abort_requested && !c.released);
            debug_assert!(
                self.endpoint
                    .fast_path_slot_hot(c.core.index() as u32)
                    .is_some_and(|h| h.fast_ok())
                    || self
                        .endpoint
                        .stream_io(c.core)
                        .is_ok_and(|s| s.read_available().is_none())
            );
            c.pending_events &= !READABLE;
            c.read_waiting = true;
            return Err(Error::WouldBlock(BlockReason::Receive));
        }
        if self.fast_path.is_some() {
            self.read_into_fast_enabled(id, out, report)
        } else {
            self.read_into_impl::<false, R>(id, out, report)
        }
    }

    #[inline(never)]
    fn read_into_fast_enabled<R>(
        &mut self,
        id: ConnId,
        out: &mut [u8],
        report: impl FnOnce(usize, u64, Option<RxReadTimestamps>) -> R,
    ) -> Result<R> {
        self.read_into_impl::<true, R>(id, out, report)
    }

    #[inline(always)]
    fn read_into_impl<const FAST_PATH: bool, R>(
        &mut self,
        id: ConnId,
        out: &mut [u8],
        report: impl FnOnce(usize, u64, Option<RxReadTimestamps>) -> R,
    ) -> Result<R> {
        if FAST_PATH
            && self.has_any_fast_path_rx()
            && let Some(res) = self.read_into_fast_path(id, out)
        {
            let (len, cursor, metadata) = res?;
            return Ok(report(len, cursor, metadata));
        }
        self.running()?;
        let has_fast_flows = FAST_PATH && self.has_active_fast_path_flows();
        let c = id.connection_mut(self.instance, &mut self.connections)?;
        if c.close_requested || c.abort_requested || c.released {
            return Err(Error::InvalidHandle);
        }
        let c = if has_fast_flows {
            let core = c.core;
            let core_slot = core.index() as u32;
            if !out.is_empty()
                && self
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.fast_ok())
            {
                // `FAST_PATH_OK` guarantees cold `Connection::receive` is empty and
                // Established with no FIN/RST. Never gate cold reads on fast-TX
                // state (`pending_tx`/`conn_tx_fifo`/`has_flight`) once `!fast_ok()`.
                c.read_waiting = true;
                c.pending_events &= !READABLE;
                return Err(Error::WouldBlock(BlockReason::Receive));
            }
            core::hint::cold_path();
            if !self.prepare_cold_read_with_fast_flows(id.slot, core, !out.is_empty()) {
                return Err(Error::WouldBlock(BlockReason::Receive));
            }
            self.connections[id.slot].value.as_mut().unwrap()
        } else {
            c
        };
        if out.is_empty() {
            return Ok(report(0, c.read_cursor, None));
        }
        let mut metadata = None;
        let timestamps = (self.config.rx_timestamp_ranges != 0).then_some(&mut metadata);
        let error = 'read: {
            let read = self.endpoint.read_with_state(c.core, out, timestamps);
            let (state, available, reason, transfer) = match read {
                Ok(StreamRead::Connecting) => {
                    return Err(Error::WouldBlock(BlockReason::Connecting));
                }
                Ok(StreamRead::Empty) => {
                    c.read_waiting = true;
                    c.pending_events &= !READABLE;
                    self.empty_reader = Some(id);
                    return Err(Error::WouldBlock(BlockReason::Receive));
                }
                Ok(StreamRead::Read {
                    state,
                    available,
                    reason,
                    result,
                }) => (state, available, reason, result),
                Err(EndpointError::InvalidHandle) => {
                    if c.pending_events != 0 {
                        self.ready.push(id.slot);
                    }
                    return Err(EndpointError::InvalidHandle.into());
                }
                Err(e) => break 'read e,
            };
            let terminal = state == State::Closed;
            let (len, error) = match transfer {
                Ok((len, waiting)) => {
                    if waiting {
                        self.empty_reader = Some(id);
                    }
                    c.read_cursor += len as u64;
                    let closed = len == 0 && terminal && reason != Some(CloseReason::Normal);
                    (len, closed.then_some(Error::ConnectionClosed(reason)))
                }
                Err(EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                    (0, Some(Error::WouldBlock(BlockReason::Receive)))
                }
                Err(EndpointError::Connection(ntcp::Error::InvalidState))
                    if terminal && available == 0 && reason == Some(CloseReason::Normal) =>
                {
                    (0, None)
                }
                Err(e) => break 'read e,
            };
            let unread = len < available;
            if state == c.state && reason == c.reason {
                c.read_waiting = true;
                let readable = unread || read_closed(state);
                c.pending_events = (c.pending_events & !READABLE) | (u8::from(readable) * READABLE);
            } else {
                c.refresh_after_read(Seen { state, reason, unread });
            }
            // Preserve the order in which reads leave sockets ready. A
            // waiting writer is queued for the drain to check.
            if c.pending_events != 0 || c.write_waiting.is_some() {
                self.ready.push(id.slot);
            }
            let cursor = c.read_cursor;
            let core = c.core;
            if FAST_PATH
                && error.is_none()
                && len > 0
                && state == State::Established
            {
                core::hint::cold_path();
                self.note_read_fast_path_graduation(core, unread);
            }
            if FAST_PATH
                && self.fast_path_drive_mode == FAST_PATH_DRIVE_QUIESCED
                && self.endpoint.fast_path_active_count() != 0
            {
                core::hint::cold_path();
                self.set_fast_path_active(true);
            }
            return match error {
                Some(error) => Err(error),
                None => Ok(report(len, cursor, metadata)),
            };
        };
        // A timestamp or transfer error may leave the endpoint changed.
        c.pending_events &= !READABLE;
        c.read_waiting = true;
        let stream = self.endpoint.stream_state(c.core).ok();
        if let Some(stream) = stream {
            c.refresh(Seen::of(stream), false);
        }
        let c = self.connections[id.slot].value.as_mut().unwrap();
        let has_pending = c.pending_events != 0;
        let has_writer = c.write_waiting.is_some();
        if has_pending || (has_writer && self.slot_write_waiting_ready_with_stream(id.slot, false, stream)) {
            self.ready.push(id.slot);
        }
        Err(error.into())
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
    /// Turns Nagle's algorithm off (`enabled`) or on for connection `id`.
    /// Linux's setsockopt(TCP_NODELAY) on also pushes what Nagle held: here
    /// `push(id, now)` after it does, or else the next drive.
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
    // The core connection of `id` for a buffer setter or getter: refused,
    // as a closed socket's descriptor is, once the application closed or
    // aborted it.
    fn open_core(&self, id: ConnId) -> Result<ntcp::ConnectionId> {
        let c = self.conn(id)?;
        if c.close_requested || c.abort_requested || c.released {
            return Err(Error::InvalidHandle);
        }
        Ok(c.core)
    }
    /// Sets the send limit of connection `id` to `bytes` and locks its send
    /// direction: neither expansion with the congestion window nor memory
    /// pressure changes it again. Linux's sock_setsockopt SO_SNDBUF, which
    /// sets sk_sndbuf and SOCK_SNDBUF_LOCK (tcp_should_expand_sndbuf). The
    /// size is bytes of payload, used as given. A caller mapping Linux's
    /// setsockopt converts as ntcp-socket does (runtime.rs,
    /// `socket_buffer_size`): clamp to wmem_max and double, which gives
    /// sk_sndbuf, about the payload Linux queues in it (tcp_sendmsg_locked
    /// charges the copied bytes plus one skb head per skb). Allocates
    /// nothing: the next write grows the send ring. 0 < `bytes` < 2^30,
    /// else `InvalidConfig`.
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
            self.clear_conn_high_bdp(core.index(), true);
            self.clear_conn_reject_logged(core.index());
            self.maybe_graduate_fast_path(core);
        }
        // Whatever the setter gave back wakes the group's waiting writers.
        self.wake_members_for_memory();
        Ok(result?)
    }
    /// Sets the receive window of connection `id` to `bytes` and locks its
    /// receive direction: DRS no longer grows it. Linux's sock_setsockopt
    /// SO_RCVBUF, which sets sk_rcvbuf and SOCK_RCVBUF_LOCK
    /// (tcp_rcvbuf_grow). A larger size grows the ring now, refused with
    /// `NoMemory` if its peak charge does not fit the budget; a smaller one
    /// keeps the ring and never retracts the window offered. Called before
    /// the SYN leaves (after `connect`, before the next `drive`), it also
    /// sets the window scale the SYN offers, as
    /// `ConnectOptions::receive_buffer` does. The size is bytes of window,
    /// used as given. A caller mapping Linux's setsockopt converts as
    /// ntcp-socket does (runtime.rs, `socket_buffer_size`): clamp to
    /// rmem_max and double, which gives sk_rcvbuf, then take the window
    /// Linux offers from it, tcp_full_space: half of sk_rcvbuf at
    /// TCP_DEFAULT_SCALING_RATIO, so SO_RCVBUF 212992 is 212992 bytes here
    /// and window scale 2. Reporting sk_rcvbuf back doubles the window
    /// (`buffer_memory_from_size`). 0 < `bytes` ≤ 65535·2^14, else
    /// `InvalidConfig`.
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
    /// `set_send_buffer` for the connections `listener` accepts from now
    /// on: each starts with this send limit, locked, as a Linux child
    /// inherits its listener's sk_sndbuf and sk_userlocks
    /// (inet_csk_clone_lock, sk_clone_lock). Connections already opened
    /// keep theirs.
    pub fn set_listener_send_buffer(&mut self, listener: ListenerId, bytes: usize) -> Result<()> {
        self.running()?;
        let core = self.open_listener_core(listener)?;
        let bytes = send_size(bytes)?;
        self.endpoint.set_listener_send_buffer(core, bytes)?;
        Ok(())
    }
    /// `set_receive_buffer` for the connections `listener` accepts from now
    /// on: each opens with a ring and window of this size, locked, and
    /// offers the window scale it gives on its SYN-ACK, as a Linux child
    /// inherits sk_rcvbuf and SOCK_RCVBUF_LOCK (inet_csk_clone_lock) and
    /// tcp_openreq_init_rwin clamps the window to it. Refused with
    /// `NoMemory` when the network keeps RX timestamp records
    /// (`rx_timestamp_ranges`) and one such connection's open charge with
    /// them exceeds the budget's hard cap; otherwise a child that does not
    /// fit is refused at its SYN, as any open the budget cannot take.
    /// Connections already opened keep theirs.
    pub fn set_listener_receive_buffer(
        &mut self,
        listener: ListenerId,
        bytes: usize,
    ) -> Result<()> {
        self.running()?;
        let core = self.open_listener_core(listener)?;
        let bytes = receive_size(bytes)?;
        self.endpoint.set_listener_receive_buffer(core, bytes)?;
        Ok(())
    }
    fn open_listener_core(&self, listener: ListenerId) -> Result<ntcp::ListenerId> {
        let l = self.listener(listener)?;
        if l.closing {
            return Err(Error::InvalidHandle);
        }
        Ok(l.core)
    }
    /// The live (send, receive) sizes of connection `id`, in bytes: the
    /// configured initial sizes, as grown by autotuning or moderated by
    /// memory pressure, or as a setter locked them. What Linux's getsockopt
    /// SO_SNDBUF and SO_RCVBUF report, sk_sndbuf and sk_rcvbuf, but in
    /// bytes of payload and window where Linux counts skb memory.
    pub fn buffer_capacities(&self, id: ConnId) -> Result<(usize, usize)> {
        Ok(self.endpoint.buffer_capacities(self.open_core(id)?)?)
    }
    /// The (send, receive) sizes the connections `listener` accepts start
    /// with: the configured initial sizes, or those its setters locked.
    pub fn listener_buffer_capacities(&self, listener: ListenerId) -> Result<(usize, usize)> {
        Ok(self
            .endpoint
            .listener_buffer_capacities(self.open_listener_core(listener)?)?)
    }
    /// Queues the FIN of connection `id` after its data. Linux's
    /// shutdown(SHUT_WR) sends it inside the call: here `push(id, now)`
    /// after it does, or else the next drive.
    pub fn shutdown_write(&mut self, id: ConnId) -> Result<()> {
        self.running()?;
        let c = self.conn(id)?;
        if c.close_requested || c.abort_requested || c.released {
            return Err(Error::InvalidHandle);
        }
        let core = c.core;
        self.clear_empty_reader(id);
        if !self.sync_fast_path_conn_to_cold(core) {
            return Err(Error::NoMemory);
        }
        match self.endpoint.shutdown(core) {
            Ok(()) => {}
            // Still connecting, the shutdown ends the connection, which
            // waits for its reservation: done by the drive that finds it
            // ended, before any input or timer reaches the connection.
            Err(EndpointError::OutputReserved) => {
                self.conn_mut(id)?.shutdown_requested = true;
                self.maintain.push(id.slot);
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    pub fn close(&mut self, id: ConnId) -> Result<()> {
        self.running()?;
        let c = self.conn_mut(id)?;
        let core = c.core;
        c.close_requested = true;
        c.pending_events &= !READABLE;
        c.read_waiting = false;
        c.write_waiting = None;
        self.clear_empty_reader(id);
        // Defer synchronous hardware rte_flow_destroy until slot reclamation so
        // graceful close bursts emit FIN+ACK immediately without FW stalls.
        self.clear_fast_path_conn_state(id.slot, core, false);
        self.touch(id.slot);
        Ok(())
    }
    pub fn abort(&mut self, id: ConnId) -> Result<()> {
        self.running()?;
        let c = self.conn_mut(id)?;
        let core = c.core;
        c.abort_requested = true;
        c.pending_events &= !READABLE;
        c.read_waiting = false;
        c.write_waiting = None;
        self.clear_empty_reader(id);
        self.clear_fast_path_conn_state(id.slot, core, true);
        self.touch(id.slot);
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
    #[inline]
    fn collect_core_events(&mut self) {
        if self.endpoint.has_events() {
            self.collect_events_pass::<false, false>();
        }
    }

    #[inline]
    pub(crate) fn collect_core_events_for_drive<const FAST_PATH: bool>(&mut self) {
        if self.endpoint.has_events() {
            self.collect_events_pass::<FAST_PATH, true>();
        }
    }

    #[inline(never)]
    fn collect_events_pass<const FAST_PATH: bool, const GRADUATE: bool>(&mut self) {
        while self.events.len() < self.event_capacity {
            match self.endpoint.next_event_with_state(|e, stream| {
                (e.readable || e.half_closed, Seen::of(stream), e.tx_timestamps)
            }) {
                Some(ntcp::Event::Connection(core, (arrived, seen, timestamps))) => {
                    if let Some(slot) = self.connection_slot(core) {
                        let Some(c) = self.connections[slot].value.as_mut() else {
                            continue;
                        };
                        let closing = c.close_requested || c.abort_requested;
                        let was_connecting = matches!(c.state, State::SynSent | State::SynReceived);
                        // The connection takes the change the event tells
                        // of now, with the stream in hand, and is queued
                        // only for an event to give: an ACK of sent bytes
                        // raises core signals that, with no waiting writer
                        // and nothing to read, are no native wake.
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
                        if c.pending_events != 0
                            || c.write_waiting.is_some()
                            || closing
                            || c.released
                        {
                            self.ready.push(slot);
                        }
                        if closing && !c.released {
                            self.maintain.push(slot);
                        }
                        if timestamps {
                            self.stamped.push(slot);
                        }
                        if became_established {
                            self.maybe_graduate_fast_path(core);
                        }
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
                Some(ntcp::Event::PassiveError {
                    listener,
                    tuple,
                    error,
                }) => {
                    if let Some(&slot) = self.listener_map.get(&listener) {
                        self.events.push_back(QueuedEvent::PassiveError {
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
                    self.events.push_back(QueuedEvent::RouteAdvice {
                        local: tuple.local,
                        peer: tuple.remote,
                    })
                }
                None => break,
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn slot_write_waiting_ready(&self, slot: usize) -> bool {
        let entry = &self.connections[slot];
        let Some(c) = entry.value.as_ref() else {
            return false;
        };
        let Some(request) = c.write_waiting else {
            return false;
        };
        let phases = usize::from(request.scheduled) + usize::from(request.acknowledged);
        if self.stopped
            || (phases != 0
                && phases > self.config.tx_timestamp_phases.saturating_sub(c.trace_count))
        {
            return false;
        }
        if self.has_active_fast_path_flows()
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
        self.endpoint
            .stream_state(c.core)
            .is_ok_and(|s| s.writable_with_storage(None, request))
    }

    #[cold]
    #[inline(never)]
    fn slot_write_waiting_ready_with_stream(
        &self,
        slot: usize,
        stopped: bool,
        stream: Option<ntcp::StreamState<'_>>,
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
            || (phases != 0
                && phases > self.config.tx_timestamp_phases.saturating_sub(c.trace_count))
        {
            return false;
        }
        if self.has_active_fast_path_flows()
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
        stream.is_some_and(|s| s.writable_with_storage(None, request))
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
            if next_pending != 0 || (write_waiting && self.slot_write_waiting_ready(slot)) {
                self.ready.push(slot);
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
        } else if c.write_waiting.is_some() && self.slot_write_waiting_ready(slot) {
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
    /// Gives up to `out.len()` events: the network's own first (passive open
    /// errors, route advice, then NetworkStopped), then at most one per
    /// connection or listener, oldest change first. A connection gives
    /// Connected, then Closed, then Readable, then Writable, one a drain:
    /// one with another left is queued again for a later drain, and `more`
    /// tells of it. A drain does no protocol work: it neither receives nor
    /// transmits.
    ///
    /// The Readable a `try_read` left queued is the connection's event in the
    /// next drain that reaches it (one with room in `out`), with no `drive`
    /// needed in between, unless the connection also has Connected or Closed
    /// to give, which comes first, the Readable in the drain after. No call
    /// between the read and the drain takes or replaces it: `try_write`,
    /// `readiness`, `transport_info`, `send_progress` or `connection_info`
    /// of this connection or another, nor another's `close`. Another
    /// `try_read` of the connection decides again, and its `close` or
    /// `abort` drops it.
    #[inline]
    pub fn drain_events(&mut self, out: &mut [Event]) -> DrainReport {
        self.drain_events_with(out, |_, id| id)
    }

    /// Drains the same event stream as [`Self::drain_events`], in the same order.
    /// Connection events carry their bound key or, until [`Self::bind_record`],
    /// the original handle. Either drain consumes the events it returns.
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
        self.collect_core_events();
        self.check_live();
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
        let more = !self.ready.is_empty();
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
    // leaves nothing queued, no live connection or listener has an event a
    // refresh would raise, save those the core still holds.
    fn check_ready(&self) {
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
    #[cfg(test)]
    // Whether next_connection_event would give an event, without taking it.
    fn connection_has_event(&self, slot: usize) -> bool {
        let c = self.connections[slot].value.as_ref().unwrap();
        c.pending_events != 0 || (c.write_waiting.is_some() && self.slot_write_waiting_ready(slot))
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
    pub fn drain_timestamps(&mut self, out: &mut [TimestampEvent]) -> DrainReport {
        // Observations that became ready since the last drive are announced
        // by their connections' events.
        self.collect_core_events();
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
