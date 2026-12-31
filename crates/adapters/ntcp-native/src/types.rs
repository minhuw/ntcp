use std::{fmt, io, net::SocketAddr};

pub use ntcp::{
    CallerTimebase, CloseReason, DropCounts, DropEvent, DropReason, DropSubject, EndpointConfig,
    Instant, Payload, RxReadTimestamps, RxTimestampStatus, SendProgress, State, TimerWheel,
    TimerWheelGeometry, TimestampClock, TransportInfo, TxStreamRange, TxTimestampClock,
    TxTimestampEvent, TxTimestampOutcome, TxTimestampRequest, TxTimestampSource, TxTimestampStage,
};

/// A record in the caller's table; callers bump `generation` on index reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct RecordKey {
    pub index: usize,
    pub generation: u64,
}

/// The connection named by [`crate::Network::drain_record_events`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RecordTarget {
    Bound(RecordKey),
    Unbound(ConnId),
}

macro_rules! define_handle {
    ($id:ident, $table:literal, $limit:literal) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        pub struct $id {
            pub(crate) instance: u64,
            pub(crate) slot: usize,
            pub(crate) generation: u64,
        }
        impl $id {
            #[doc = concat!("Entry index in the Network's ", $table, " table (below `", $limit, "`).")]
            pub fn slot(&self) -> usize {
                self.slot
            }
            /// Monotonic reuse generation of this slot.
            pub fn generation(&self) -> u64 {
                self.generation
            }
            /// Identifier of the Network instance that issued this handle.
            pub fn instance(&self) -> u64 {
                self.instance
            }
        }
    };
}
define_handle!(ConnId, "connection", "tcp.max_connections");
define_handle!(ListenerId, "listener", "tcp.max_listeners");

/// Reason a non-blocking operation returned [`Error::WouldBlock`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockReason {
    /// No room in the send buffer, or no memory for it. [`Event::Writable`] follows.
    SendBuffer,
    /// Too many TX timestamps wait to be drained. [`Event::Writable`] follows once
    /// `drain_timestamps` has made room.
    TimestampCapacity,
    /// Nothing to read. [`Event::Readable`] follows.
    Receive,
    /// No connection to accept. [`Event::Acceptable`] follows.
    Accept,
    /// The handshake is not complete. [`Event::Connected`] or [`Event::Closed`] follows.
    Connecting,
}

#[derive(Debug)]
pub enum Error {
    InvalidConfig(&'static str),
    InvalidHandle,
    /// Fixed-size slot or table capacity exhausted.
    Capacity,
    /// No ephemeral port available for this destination (Linux `EADDRNOTAVAIL`).
    AddressNotAvailable,
    /// Buffer budget or allocator refused storage for an open or setter (`ENOMEM`).
    NoMemory,
    /// The limit for buffer memory has no room for what the network allocates for itself and one connection. In a
    /// group of several it is the group's limit, and `needed` is what the inboxes and the other members have taken by
    /// now and what this one allocates for itself.
    LimitTooSmall { limit: usize, needed: usize },
    TimeWentBackwards,
    WouldBlock(BlockReason),
    Unsupported(&'static str),
    Tcp(ntcp::EndpointError),
    Host(ntcp_host::Error),
    Backend(io::Error),
    Stopped,
    ConnectionClosed(Option<CloseReason>),
}

impl Error {
    pub fn is_would_block(&self) -> bool {
        matches!(self, Self::WouldBlock(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(s) => write!(f, "invalid native network configuration: {s}"),
            Self::InvalidHandle => f.write_str("handle belongs to another instance or generation"),
            Self::Capacity => f.write_str("native network capacity exhausted"),
            Self::AddressNotAvailable => {
                f.write_str("no ephemeral port is left for this destination")
            }
            Self::NoMemory => f.write_str("native network buffer memory exhausted"),
            Self::LimitTooSmall { limit, needed } => write!(
                f,
                "the limit for buffer memory (tcp.max_buffer_bytes, or a group's own) is {limit} octets, but {needed} are needed: the network's own buffers and \
                 one connection, or in a group these buffers and what it has taken by now; NetworkConfig::memory_for gives the limit for a \
                 number of connections with full buffers"
            ),
            Self::TimeWentBackwards => f.write_str("network time went backwards"),
            Self::WouldBlock(reason) => write!(f, "operation would block: {reason:?}"),
            Self::Unsupported(s) => write!(f, "unsupported native operation: {s}"),
            Self::Tcp(e) => write!(f, "TCP: {e:?}"),
            Self::Host(e) => write!(f, "IP host: {e:?}"),
            Self::Backend(e) => write!(f, "packet backend: {e}"),
            Self::Stopped => f.write_str("native network has stopped"),
            Self::ConnectionClosed(reason) => write!(f, "connection closed: {reason:?}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<ntcp_host::Error> for Error {
    fn from(e: ntcp_host::Error) -> Self {
        Self::Host(e)
    }
}

impl From<ntcp::EndpointError> for Error {
    fn from(e: ntcp::EndpointError) -> Self {
        match e {
            ntcp::EndpointError::InvalidHandle => Self::InvalidHandle,
            ntcp::EndpointError::LimitReached => Self::Capacity,
            ntcp::EndpointError::Connection(ntcp::Error::NoMemory) => Self::NoMemory,
            ntcp::EndpointError::Connection(ntcp::Error::TimeWentBackwards) => {
                Self::TimeWentBackwards
            }
            other => Self::Tcp(other),
        }
    }
}

impl<E: Into<Error>> From<ntcp::ManagedError<E>> for Error {
    fn from(e: ntcp::ManagedError<E>) -> Self {
        match e {
            ntcp::ManagedError::Provider(e) => e.into(),
            ntcp::ManagedError::Endpoint(e) => e.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WriteOptions {
    pub timestamps: TxTimestampRequest,
}

/// Active open options (`Network::connect_with`), applied before the SYN leaves.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConnectOptions {
    /// Local port (like `bind(2)` before `connect(2)`); `None` picks an ephemeral port.
    pub local_port: Option<u16>,
    /// Fixed send buffer size in payload bytes (like `SO_SNDBUF` before `connect(2)`).
    pub send_buffer: Option<usize>,
    /// Fixed receive window size in bytes (like `SO_RCVBUF` before `connect(2)`).
    pub receive_buffer: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "a write may take only a part: the bytes past `accepted` are still the caller's"]
pub struct WriteReceipt {
    /// Bytes taken. After fewer than offered, [`Event::Writable`] follows once there is room.
    pub accepted: usize,
    pub range: TxStreamRange,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "tells how many bytes were taken from the stream, or that it ended"]
pub enum ReadOutcome {
    Data {
        len: usize,
        range: TxStreamRange,
        /// RX timestamps of the last byte read, or `None` when RX timestamps are disabled.
        last_byte_timestamps: Option<RxReadTimestamps>,
    },
    Eof,
    EmptyBuffer,
}

/// Result of a zero-copy frame read (`Network::try_read_frames`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "tells how many frames were taken from the stream, or that it ended"]
pub enum ReadFramesOutcome {
    /// `frames` owned [`ntcp_io::RxFrame`]s totaling `bytes` payload octets over `range`.
    Data {
        frames: usize,
        bytes: usize,
        range: TxStreamRange,
    },
    /// Peer closed the write side and no unread bytes remain.
    Eof,
    /// Caller passed an empty `out` slice; nothing was consumed.
    EmptyBuffer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionInfo {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub state: State,
    pub reason: Option<CloseReason>,
    pub application_closed: bool,
    pub network_stopped: bool,
}

/// Instantaneous poll-style readiness (`Network::readiness`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Readiness {
    /// `try_read` would return data, EOF, or close without blocking.
    pub readable: bool,
    /// `try_write` would accept at least one byte.
    pub writable: bool,
    /// Peer finished sending or connection ended (`POLLRDHUP`).
    pub read_closed: bool,
    /// Both directions finished or connection ended (`POLLHUP`).
    pub closed: bool,
}

/// A drain gives a connection's next event only, in the order `Connected`, `Closed`, `Readable`,
/// `Writable`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<C = ConnId> {
    /// The handshake is complete, also of an accepted connection. An open that fails gives
    /// `Closed` instead.
    Connected(C),
    /// Data, the end of the stream or an error is there to read. Comes when it arrives, and again
    /// after a read that left some, but not again while nothing is read or arrives. After a read of
    /// the end or of the error it comes again too, but makes no drive due.
    Readable(C),
    /// There is room again after a write that was refused for room or took only a part, or after
    /// `readiness` said not writable.
    Writable(C),
    /// The connection has ended. What it received can still be read, and its last `Readable` may
    /// come after this. Once the peer's FIN has arrived, a read gives the end of the stream after
    /// the data also if `reason` is a reset or a timeout, so only `reason` and writes tell of
    /// those. It keeps its slot until the caller has called `close` or `abort` and
    /// drained its events and timestamps.
    Closed {
        connection: C,
        reason: Option<CloseReason>,
    },
    /// A connection waits to be accepted. Comes again after an `accept` that left one.
    Acceptable(ListenerId),
    PassiveError {
        listener: ListenerId,
        peer: SocketAddr,
        error: ntcp::NetworkError,
    },
    RouteAdvice {
        local: SocketAddr,
        peer: SocketAddr,
    },
    NetworkStopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampEvent {
    pub connection: ConnId,
    pub observation: TxTimestampEvent,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[must_use = "tells how many entries were taken, and whether more wait"]
pub struct DrainReport {
    pub written: usize,
    /// There can be more, so drain again. False says that the same drain has nothing left to give.
    pub more: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkBudget {
    /// Max packets received (retained replays, shared-flow handoffs, and backend polls).
    /// A Packet Too Big report already parsed and matched to a connection counts once,
    /// on arrival. When its output reservation ends, the driver applies that feedback
    /// before building fresh output, even when `receive` is zero.
    pub receive: usize,
    /// Max frames submitted to the backend (a GSO aggregate counts as one).
    pub transmit: usize,
    pub timers: usize,
    pub reclaim: usize,
}

impl WorkBudget {
    pub const fn new(receive: usize, transmit: usize, timers: usize, reclaim: usize) -> Self {
        Self {
            receive,
            transmit,
            timers,
            reclaim,
        }
    }
}

/// Maximum frames handed to the backend by a single `Network::push` call.
pub const PUSH_FRAMES: usize = 64;

/// Summary of one `Network::push` call.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[must_use = "with `more_work`, output waits for a drive"]
pub struct PushReport {
    /// Wire segments accepted by the backend (each GSO aggregate segment counted once).
    pub transmitted: usize,
    /// Transmit stalled on backend room or a reserved connection output.
    pub tx_blocked: bool,
    /// Stopped at `PUSH_FRAMES` with more output selectable on this connection.
    pub more: bool,
    /// Drive before sleeping (pending push output, staged backend TX, or autocorked output).
    pub more_work: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[must_use = "with `more_work`, the network needs another drive before the caller sleeps"]
pub struct DriveReport {
    pub received: usize,
    pub transmitted: usize,
    pub discarded: usize,
    pub reclaimed: usize,
    /// Drive again before sleeping, whatever `Network::next_deadline` says; otherwise sleep until
    /// then.
    pub more_work: bool,
    pub tx_blocked: bool,
    /// True if `drain_events` / `drain_record_events` queues are non-empty; false means empty.
    pub events_pending: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampSupport {
    pub scheduled: bool,
    pub acknowledged: bool,
    pub software_transmit: bool,
    pub hardware_transmit: bool,
    pub software_receive: bool,
    pub hardware_receive: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    pub received: u64,
    pub transmitted: u64,
    /// GSO aggregates accepted by the backend and aggregates refused (sent unsegmented).
    pub segmented: u64,
    pub segmentation_refused: u64,
    /// Total frames, datagrams, and segments discarded (sum of `drops`).
    pub discarded: u64,
    pub backend_backpressure: u64,
    pub timestamp_metadata_lost: u64,
    pub retained_input: usize,
    /// ARP frames accepted and submitted.
    pub arp_received: u64,
    pub arp_sent: u64,
    pub resolution_failures: u64,
    /// Shared-flows handoffs sent, received from inbox, and dropped.
    pub handed_off: u64,
    pub handoffs_received: u64,
    pub handoffs_dropped: u64,
    /// Unheard SYNs redirected to a listening member, or dropped when redirect table was full.
    pub redirected: u64,
    pub redirects_dropped: u64,
    /// Listener queue overflows (`ListenOverflows`) and total listen drops (`ListenDrops`).
    pub listen_overflows: u64,
    pub listen_drops: u64,
    /// TCP checksum errors (`InCsumErrors`) and IPv4 header errors (`InHdrErrors`).
    pub tcp_checksum_errors: u64,
    pub ip_header_errors: u64,
    /// Active TIME-WAIT connections and TIME-WAIT overflow drops.
    pub time_wait_connections: usize,
    pub time_wait_overflows: u64,
    /// Loss, retransmission, and recovery counters (Linux MIB equivalents).
    pub retransmitted_segments: u64,
    pub timeout_retransmitted_segments: u64,
    pub timeouts: u64,
    /// Of `timeouts`, by the state they fired in (see `ntcp::LossCounters`).
    pub reno_failures: u64,
    pub sack_failures: u64,
    pub reno_recovery_failures: u64,
    pub sack_recovery_failures: u64,
    pub loss_failures: u64,
    pub loss_probes: u64,
    pub loss_probe_recoveries: u64,
    pub sack_recoveries: u64,
    pub reno_recoveries: u64,
    pub dsack_received: u64,
    /// Refused segments without data left unanswered, by sequence number and by timestamp (PAWS):
    /// `TCPACKSkippedSeq` and `TCPACKSkippedPAWS`.
    pub acks_skipped_seq: u64,
    pub acks_skipped_paws: u64,
    /// Writes throttled by the buffer budget or allocator (`sk_stream_wait_memory`).
    pub memory_throttled_writes: u64,
    /// Times the fast path got no chunk, neither from its source after reclaim nor from the heap,
    /// regardless of what the writer did next.
    pub fast_path_tx_chunk_refusals: u64,
    /// Times the stack got no chunk, neither from its source nor from the heap, regardless of what the
    /// writer did next.
    pub stack_tx_chunk_refusals: u64,
    /// Buffer memory charge and pressure counters (group-wide when sharing buffer memory).
    pub buffer_bytes: usize,
    pub memory_pressure: bool,
    pub memory_pressures: u64,
    pub memory_pressure_us: u64,
    pub memory_refused_opens: u64,
    pub memory_refused_growths: u64,
    pub ledger_split_refusals: u64,
    /// Receive queue pruning, collapse, and memory-drop counters (Linux `TcpExt`).
    pub prune_called: u64,
    pub rcv_pruned: u64,
    pub ofo_pruned: u64,
    pub rcv_collapsed: u64,
    pub rcv_queue_drops: u64,
    pub ofo_drops: u64,
    /// Per-reason discard breakdown summing to `discarded`.
    pub drops: ntcp::DropCounts,
    pub drop_events_lost: u64,
    /// Device/backend buffer shortage counters (populated by `counters()`; in `stack_counters()`
    /// the nombuf counters are zero and `rx_missed` unmeasured).
    pub rx_nombuf: u64,
    pub rx_missed: ntcp_io::Measurement,
    pub tx_nombuf: u64,
    /// Device RX frames currently held outside the backend.
    pub rx_frames_held: usize,
    /// Arrivals denied retention at the three-quarter frame threshold, even when no copy is
    /// needed, plus heap frames supplied by a budgeted backend on the ordinary path.
    pub rx_frames_copied: u64,
    /// Previously held device frames released by copying after a poll drained the device.
    pub rx_frames_collapsed: u64,
    /// Pushes held by autocorking (`TCPAutoCorking`) and non-retransmitted segments (`OutSegs`).
    pub autocorked: u64,
    pub out_segments: u64,
}
