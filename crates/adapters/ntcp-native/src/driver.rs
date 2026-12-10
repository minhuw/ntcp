use super::*;
use crate::inbox::Handed;
use ntcp::DropReason;
use ntcp::RxFrame;
use ntcp_host::{
    Advice, BackendOutcome, Datagram, DeferredIcmp, EgressContext, IcmpDispatch, NeighborHop,
    NeighborWake, Owner, Processed, ProcessedEnvelope, Received, Submission, SubmissionTicket,
};
use ntcp_io::{
    BorrowedFrame, ClockDomain, PacketLayer, PacketTimestamp, RX_BURST_MAX, ReceivedPacket,
    RxBurstSlot, RxChecksum, TcpSegmentationRequest, TimestampUnit, TransmitError, TransmitRequest,
    TxOutcome,
};

pub(super) struct PendingFrame {
    attempt: ntcp::TransmitAttempt,
    owner: Option<ntcp::ConnectionId>,
    context: Option<EgressContext>,
    ticket: Option<SubmissionTicket>,
    ip_len: usize,
    // Bytes resident in `slot.bytes[offset..]`: the IP header and the
    // resident TCP bytes (header, plus any keepalive garbage byte).
    resident_ip_len: usize,
    // Waiting while ARP resolves its next hop: not retried before the
    // Host's wake, and no backend backpressure.
    held: bool,
    // The aggregate prepared from `attempt`, which preparation retired,
    // kept for a retry while the backend blocks.
    group: Option<ntcp::TransmitGroup>,
    // Polled again after the backend refused its aggregate: sent a segment
    // at a time.
    scalar: bool,
    // The segment carries payload: once submitted it is in the device for
    // autocorking (`Network::push`).
    data: bool,
}
#[cfg(test)]
impl PendingFrame {
    pub(super) fn is_scalar(&self) -> bool {
        self.scalar
    }
    pub(super) fn has_context(&self) -> bool {
        self.context.is_some()
    }
    pub(super) fn has_group(&self) -> bool {
        self.group.is_some()
    }
}
pub(super) struct TxSlot {
    pub bytes: [u8; 144],
    pub pending: Option<PendingFrame>,
}

// The egress context and lengths checked for a fresh offer the device did
// not acknowledge. Only a definite refusal permits another submission.
struct RetainedEgress {
    context: EgressContext,
    ip_len: usize,
    resident_ip_len: usize,
}

impl TxSlot {
    #[cold]
    #[inline(never)]
    fn retain_fresh(
        &mut self,
        attempt: ntcp::TransmitAttempt,
        owner: ntcp::ConnectionId,
        egress: RetainedEgress,
        data: bool,
        failure: Option<io::Error>,
    ) -> Result<()> {
        self.pending = Some(PendingFrame {
            attempt,
            owner: Some(owner),
            context: Some(egress.context),
            ip_len: egress.ip_len,
            resident_ip_len: egress.resident_ip_len,
            ticket: failure.is_none().then(SubmissionTicket::connection),
            held: false,
            group: None,
            scalar: true,
            data,
        });
        match failure {
            Some(error) => Err(Error::Backend(error)),
            None => Ok(()),
        }
    }
}

#[cold]
#[inline(never)]
fn service_push_changes(host: &mut Host, endpoint: &mut Endpoint, now: Instant) -> Result<()> {
    if let Some(error) = host.service_changes(endpoint, now)?.first_error {
        return Err(error.into());
    }
    Ok(())
}

#[inline]
fn plain_tcp_owned_by_member(
    flows: Option<&flows::Member>,
    rss_hash_trusted: bool,
    rss_hash: Option<u32>,
    tcp: ntcp_ip::PlainTcp<'_>,
) -> bool {
    let Some(flows) = flows else {
        return true;
    };
    let tp = tcp.payload();
    if tp.len() < 14 {
        return false;
    }
    let (src_ip, dst_ip) = tcp.addresses();
    let src_port = u16::from_be_bytes([tp[0], tp[1]]);
    let dst_port = u16::from_be_bytes([tp[2], tp[3]]);
    let syn = (tp[13] & 0x16) == 0x02;
    let trusted = if rss_hash_trusted { rss_hash } else { None };
    flows.fast_owns_plain_tcp(dst_ip, src_ip, dst_port, src_port, syn, trusted)
}

/// O(1) inline pre-filter before calling out-of-line `deliver_burst_slow_run`:
/// returns `false` unless two consecutive burst frames share the same IPv4/IPv6
/// EtherType and optionless TCP 4-tuple bytes (eliminating function call + GRO
/// parse cost on single-packet bursts and mixed-flow small-RPC bursts).
#[inline(always)]
pub(crate) fn burst_pair_may_batch(a: RxBurstSlot, b: RxBurstSlot) -> bool {
    if a.data.is_null() || b.data.is_null() {
        return false;
    }
    let la = usize::from(a.len);
    let lb = usize::from(b.len);
    if la < 54 || lb < 54 {
        return false;
    }
    #[allow(unsafe_code)]
    // SAFETY: both active burst slots point to at least 54 initialized bytes
    // valid until `release_rx_burst`.
    let (fa, fb) = unsafe {
        (
            core::slice::from_raw_parts(a.data, la),
            core::slice::from_raw_parts(b.data, lb),
        )
    };
    let eth = [fa[12], fa[13]];
    if eth != [fb[12], fb[13]] {
        return false;
    }
    if eth == [0x08, 0x00] {
        // Optionless IPv4 (`0x45`) + TCP (6) + identical ports `[34..38]` and IPs `[26..34]`.
        fa[14] == 0x45
            && fb[14] == 0x45
            && fa[23] == 6
            && fb[23] == 6
            && fa[34..38] == fb[34..38]
            && fa[26..34] == fb[26..34]
    } else if eth == [0x86, 0xdd] {
        // Optionless IPv6 (`next_header == 6`) + identical 36 B 4-tuple `[22..58]`.
        la >= 74
            && lb >= 74
            && fa[20] == 6
            && fb[20] == 6
            && fa[54..58] == fb[54..58]
            && fa[22..54] == fb[22..54]
    } else {
        false
    }
}

/// Uninitialized stack buffer for up to `RX_BURST_MAX` [`ntcp::BatchSegment`]s:
/// avoids zero-initializing unused slots (eliminating `core::array::try_from_fn`)
/// while dropping only the `0..len` initialized entries on return or unwind.
struct BatchSegments<'a> {
    slots: [core::mem::MaybeUninit<ntcp::BatchSegment<'a>>; RX_BURST_MAX],
    len: usize,
}

impl<'a> BatchSegments<'a> {
    #[inline(always)]
    fn new() -> Self {
        Self {
            slots: [const { core::mem::MaybeUninit::uninit() }; RX_BURST_MAX],
            len: 0,
        }
    }

    #[inline(always)]
    fn push(&mut self, seg: ntcp::BatchSegment<'a>) {
        debug_assert!(self.len < RX_BURST_MAX);
        self.slots[self.len].write(seg);
        self.len += 1;
    }

    #[inline(always)]
    fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [ntcp::BatchSegment<'a>] {
        #[allow(unsafe_code)]
        // SAFETY: `self.slots[..self.len]` were initialized by `push`, and
        // `MaybeUninit<T>` has identical layout to `T`.
        unsafe {
            core::slice::from_raw_parts_mut(self.slots.as_mut_ptr().cast(), self.len)
        }
    }
}

impl Drop for BatchSegments<'_> {
    #[inline]
    fn drop(&mut self) {
        let len = self.len;
        self.len = 0;
        for slot in &mut self.slots[..len] {
            #[allow(unsafe_code)]
            // SAFETY: `self.slots[..len]` are initialized and dropped at most once.
            unsafe {
                slot.assume_init_drop();
            }
        }
    }
}

pub(super) fn count_tcp_frame(submitted: &mut u64, tcp_delta: &mut u64, segments: u64) {
    // Count segments before the frame so checked overflow leaves the same
    // partial counts. For a scalar segment the two delta updates cancel.
    let total = submitted.wrapping_add(*tcp_delta) + segments;
    *tcp_delta = total.wrapping_sub(*submitted);
    *submitted += 1;
    *tcp_delta = tcp_delta.wrapping_sub(1);
}

pub(super) fn count_non_tcp_frames(submitted: &mut u64, tcp_delta: &mut u64, frames: u64) {
    *submitted += frames;
    *tcp_delta = tcp_delta.wrapping_sub(frames);
}

fn transmit_error_to_io(error: TransmitError) -> io::Error {
    match error {
        TransmitError::Unsupported => io::Error::new(io::ErrorKind::Unsupported, error),
        TransmitError::InvalidInput => io::Error::new(io::ErrorKind::InvalidInput, error),
        TransmitError::Other(error) => error,
    }
}

fn scalar_transmit_request(tcp_checksum_offload: bool) -> TransmitRequest {
    TransmitRequest {
        tcp_checksum_offload,
        ..Default::default()
    }
}

fn transmit_slot_packet<P: PacketIo>(
    io: &mut P,
    header: &[u8],
    parts: &[ntcp::TxPart<'_>],
    total_wire_len: usize,
    minimum: usize,
    request: TransmitRequest,
) -> core::result::Result<TxOutcome, TransmitError> {
    if total_wire_len < minimum {
        debug_assert!(minimum <= 60);
        let mut padded = [0u8; 60];
        padded[..header.len()].copy_from_slice(header);
        let mut dst = header.len();
        for part in parts {
            let src = part.bytes();
            padded[dst..dst + src.len()].copy_from_slice(src);
            dst += src.len();
        }
        debug_assert_eq!(dst, total_wire_len);
        let packet = ntcp::TxPacket {
            header: &padded[..minimum],
            payload: &[],
        };
        io.transmit_packet(&packet, request)
    } else {
        let packet = ntcp::TxPacket {
            header,
            payload: parts,
        };
        io.transmit_packet(&packet, request)
    }
}
/// Precomputed synchronous fresh GSO aggregate limits so hot-path TX never
/// repeats header/MTU division arithmetic.
#[derive(Clone, Copy)]
pub(crate) struct FreshGroupConfig {
    pub(crate) limits: ntcp::TransmitGroupLimits,
    pub(crate) headroom: usize,
    pub(crate) ip_header: usize,
    pub(crate) local_ip_mtu: usize,
    pub(crate) max_wire_bytes: usize,
    pub(crate) aggregate_max_len: usize,
}

impl FreshGroupConfig {
    pub(crate) fn from_capabilities(
        capabilities: ntcp_io::TcpSegmentationCapabilities,
        aggregate_max_len: usize,
        offset: usize,
        ipv4: bool,
        timestamps: bool,
    ) -> Option<Self> {
        let ip_header = if ipv4 { 20 } else { 40 };
        let headroom = offset + ip_header;
        if headroom > 64 {
            return None;
        }
        let max_frame = (offset + capabilities.local_ip_mtu as usize).max(if offset == 0 {
            0
        } else {
            60
        });
        let max_segments = capabilities
            .max_segments
            .min(capabilities.max_wire_bytes / max_frame);
        let max_tcp_header = if timestamps { 32 } else { 20 };
        let max_bytes = aggregate_max_len.saturating_sub(headroom + max_tcp_header);
        if max_segments < 2 || max_bytes < 2 {
            return None;
        }
        Some(Self {
            limits: ntcp::TransmitGroupLimits {
                max_bytes,
                max_segments,
                allow_psh: capabilities.allow_psh,
                allow_cwr: capabilities.allow_cwr,
                allow_options: true,
            },
            headroom,
            ip_header,
            local_ip_mtu: capabilities.local_ip_mtu as usize,
            max_wire_bytes: capabilities.max_wire_bytes,
            aggregate_max_len,
        })
    }
}

// The fields used by a fresh offer. Borrowing them independently leaves the
// checked native record in hand for a push's device-completion update.
struct FreshEgress<'a, P> {
    endpoint: &'a mut Endpoint,
    host: &'a mut Host,
    io: &'a mut P,
    config: &'a NetworkConfig,
    now: Instant,
    resolve: bool,
    tx_completion: ntcp_io::TxCompletion,
    tx_submitted: &'a mut u64,
    tcp_delta: &'a mut u64,
    counters: &'a mut Counters,
}

// A method taking &mut Network would also borrow its connection table.
macro_rules! fresh_egress {
    ($net:ident) => {
        FreshEgress {
            endpoint: &mut $net.endpoint,
            host: &mut $net.host,
            io: &mut $net.io,
            config: &$net.config,
            now: $net.now,
            resolve: !$net.control.is_empty(),
            tx_completion: $net.tx_completion,
            tx_submitted: &mut $net.tx_submitted,
            tcp_delta: &mut $net.tcp_delta,
            counters: &mut $net.counters,
        }
    };
}

// Where the backend's transmission stands, for a frame submitted now
// (`Connection::tx_mark`): the drive epoch for a NextPoll device, the
// submissions so far, this one's included, for a Counter one.
fn tx_position(completion: ntcp_io::TxCompletion, epoch: u64, submitted: u64) -> u64 {
    match completion {
        ntcp_io::TxCompletion::Counter => submitted,
        _ => epoch,
    }
}

impl Connection {
    fn mark_in_device(&mut self, position: u64) {
        self.tx_mark = position;
        self.nodelay_push = false;
    }
}

fn note_submitted(report: &mut DriveReport, tcp_delta: &mut u64, tx_submitted: &mut u64) {
    report.transmitted += 1;
    count_tcp_frame(tx_submitted, tcp_delta, 1);
}

// The start of a drive or a push on a member of a shared neighbor
// table: the table's mapping epoch, which egress resolution checks its
// front cache against, and the member's wake. The member begins only
// when either moved since it last began, which is what beginning it
// would find (`shared::Probe`); debug builds check the member's epoch
// when it does not.
#[inline(always)]
fn begin_member(host: &mut Host, probe: &mut Option<shared::Probe>) {
    let Some(probe) = probe else { return };
    if !probe.current() {
        begin_changed_member(host, probe);
    } else if cfg!(debug_assertions)
        && let Some(member) = shared::member(host)
    {
        debug_assert_eq!(member.epoch(), probe.epoch());
    }
}

// Only a changed probe needs the downcast to the installed neighbor table.
#[inline(never)]
fn begin_changed_member(host: &mut Host, probe: &mut shared::Probe) {
    if let Some(member) = shared::member(host) {
        member.begin();
        probe.began(member.epoch());
    }
}

enum FreshResult {
    Done {
        idle: bool,
        data_in_device: bool,
    },
    // Scalar fresh offer unavailable (for example, multi-segment GSO payload
    // ready or non-stream output): try synchronous group offer if configured,
    // otherwise poll for a reservation.
    Unavailable,
    // Continue with an already selected attempt, or poll for a reservation.
    Reservation(Option<(bool, ntcp::TransmitAttempt)>),
}
// A SYN a member takes in itself (`take_syn`): its flow, whether the member
// holds that for its owner, and what a handoff of it carries.
struct Syn {
    local: SocketAddrV4,
    remote: SocketAddrV4,
    held: bool,
    packet: ReceivedPacket,
    reassembled: Option<ntcp_host::Envelope>,
}
pub(super) struct RetainedInput {
    // A receive buffer, holding the datagram's copy unless `frame` holds it.
    bytes: Vec<u8>,
    len: usize,
    // The frame the datagram arrived in, kept in place of a copy, and where
    // the datagram's `len` bytes start in its memory: the frame is trimmed
    // to the TCP segment (`Host::input_datagram_frame`), and trimming
    // releases nothing, so they stay valid while it lives.
    frame: Option<(RxFrame, *const u8)>,
    owner: ntcp::ConnectionId,
    envelope: Option<ProcessedEnvelope>,
    icmp: Option<DeferredIcmp>,
    metadata: ntcp::RxPacketMetadata,
}

impl<P: PacketIo> Network<P> {
    pub(crate) fn stop_with_error(&mut self, error: io::Error) -> Error {
        self.stopped = true;
        self.stopped_event = true;
        self.empty_reader = None;
        for (index, slot) in self.connections.iter_mut().enumerate() {
            if let Some(c) = &mut slot.value {
                // Observation cancellation does not certify non-submission.
                let _ = self.endpoint.cancel_tx_timestamps(c.core);
                c.pending_events = CLOSED;
                c.read_waiting = false;
                c.write_waiting = None;
                self.ready.push(index);
                self.stamped.push(index);
            }
        }
        let returned = io::Error::new(error.kind(), error.to_string());
        self.failure = Some(error);
        Error::Backend(returned)
    }
    // Stops the network for `cause`, an error no drive can get past, and
    // gives `cause` back for the drive to return; `failure` tells it again.
    #[cold]
    pub(crate) fn stop_with_cause(&mut self, cause: Error) -> Error {
        let _ = self.stop_with_error(io::Error::other(cause.to_string()));
        cause
    }
    pub fn stop(&mut self) {
        if !self.stopped {
            let _ = self.stop_with_error(io::Error::new(
                io::ErrorKind::Interrupted,
                "network stopped by its owner",
            ));
        }
    }
    /// Advances the stack: receives, runs timers and transmits. A Network has
    /// no thread of its own, so protocol work happens only inside the caller's
    /// `drive`, unlike Linux, whose softirq and timers run whatever the
    /// application does. An embedding that busy-polls to keep latency low
    /// therefore pays for every wakeup of another thread sharing its CPU: the
    /// preempted owner stops receiving and acknowledging until it runs again
    /// (for example an application timer thread that wakes once per request).
    ///
    /// Output a write queues leaves in its `push`, Linux's tcp_push at the
    /// end of sendmsg, or in the next drive; every other output (timers,
    /// ACKs of input, other connections') leaves in drives.
    ///
    /// A drive with `budget.receive` 0 receives nothing
    /// (`WorkBudget::receive`): run between a `try_read` and the next
    /// `drain_events`, it adds no arrival to what the read left.
    ///
    /// A drive that reports `more_work` wants another drive before the
    /// embedding sleeps; otherwise the embedding may sleep until
    /// `next_deadline`, which it asks for after its last drive or push,
    /// as it is about to sleep. A drive does not compute it.
    ///
    /// A drive never fails for what passes: a backend without TX room, a
    /// connection's output held for it (its calls take effect meanwhile), an
    /// unresolved or unreachable next hop, a full neighbor or path table,
    /// a peer's Packet Too Big below what a held packet needs (its
    /// connection alone ends, `Aborted`). Each is retried within the
    /// network, on TCP's own clocks. The errors it returns:
    /// - `Stopped`: the network had stopped; nothing was done.
    /// - `TimeWentBackwards`: `now` is before the network's time; nothing
    ///   was done and the network runs on, for a drive with a valid `now`.
    /// - Any other error stops the network first, as `stop` does (every
    ///   connection Closed, then `NetworkStopped`), with `failure` telling
    ///   the cause: `Backend`, the backend's own failure (a receive or
    ///   transmit error, or a submission whose outcome is unknown); a time
    ///   step so large that the TCP timestamp clock cannot tell it from a
    ///   wrap (`Tcp(Connection(AmbiguousTimeJump))`); otherwise a broken
    ///   invariant of the stack, which debug builds assert.
    pub fn drive(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport> {
        if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_INACTIVE {
            self.drive_fast_enabled(now, budget)
        } else if self.io.layer() == PacketLayer::Ethernet {
            self.drive_ethernet_ordinary(now, budget)
        } else {
            self.drive_impl::<false, false>(now, budget)
        }
    }

    #[inline(never)]
    fn drive_fast_enabled(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport> {
        debug_assert_eq!(self.io.layer(), PacketLayer::Ethernet);
        if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_ACTIVE {
            return self.drive_fast_quiesced(now, budget);
        }
        let res = self.drive_impl::<true, true>(now, budget);
        if !self.has_active_fast_path_flows() {
            self.maybe_quiesce_fast_path_drive();
        }
        res
    }

    #[cold]
    #[inline(never)]
    fn drive_fast_quiesced(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport> {
        if self.endpoint.fast_path_active_count() != 0
            || self.endpoint.fast_path_sync_pending_count() != 0
        {
            self.set_fast_path_active(true);
            return self.drive_fast_enabled(now, budget);
        }
        let res = self.drive_ethernet_ordinary(now, budget);
        if self.endpoint.fast_path_active_count() != 0
            || self.endpoint.fast_path_sync_pending_count() != 0
        {
            self.set_fast_path_active(true);
        }
        res
    }

    #[inline(never)]
    pub(crate) fn drive_ethernet_ordinary(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport> {
        self.drive_impl::<false, true>(now, budget)
    }

    #[inline(always)]
    fn drive_impl<const FAST_PATH: bool, const ETHERNET: bool>(
        &mut self,
        now: Instant,
        budget: WorkBudget,
    ) -> Result<DriveReport> {
        self.running()?;
        if now < self.now {
            return Err(Error::TimeWentBackwards);
        }
        // A NextPoll device has completed what was submitted before this
        // drive (autocorking, `Network::push`).
        self.tx_epoch += 1;
        // The drive's look at the inbox of a member of shared flows begins
        // before anything that can fail: every handoff from here on wakes
        // the member again, whatever becomes of this drive, so a drive that
        // fails early cannot leave the wake taken and later handoffs
        // silent. What already waits is this drive's to take or report.
        if let Some(inlet) = &self.inlet {
            inlet.begin();
        }
        // After the wake is taken: memory another member returned since
        // wakes this member's waiting writers.
        self.endpoint.poll_shared_memory();
        match self.advance_time(now) {
            Ok(()) => {}
            Err(error @ Error::Tcp(EndpointError::Connection(ntcp::Error::AmbiguousTimeJump))) => {
                return Err(self.stop_with_cause(error));
            }
            Err(error) => return Err(error),
        }
        let mut report = DriveReport::default();
        let mut fast_tx_total = if FAST_PATH && self.fast_path_active_flag {
            self.prepare_drive_fast_path(budget.receive, budget.transmit)?
        } else {
            0
        };
        if FAST_PATH {
            report.transmitted += fast_tx_total;
        }
        let discarded = self.drop_total();
        let result = self.drive_inner::<FAST_PATH, ETHERNET>(now, budget, &mut report, &mut fast_tx_total);
        report.discarded = (self.drop_total() - discarded) as usize;
        self.wake_members_for_memory();
        self.counters.received += report.received as u64;
        self.counters.transmitted += if FAST_PATH {
            report.transmitted.saturating_sub(fast_tx_total) as u64
        } else {
            report.transmitted as u64
        };
        if let Err(error) = result {
            return Err(match error {
                Error::Backend(error) => self.stop_with_error(error),
                // What passes is retried within the drive, so what reaches
                // here is a broken invariant (c151, every site classified).
                other => {
                    if cfg!(debug_assertions) {
                        panic!("drive: broken invariant: {other}");
                    }
                    self.stop_with_cause(other)
                }
            });
        }
        report.events_pending = self.events_pending();
        Ok(report)
    }
    /// Linux's tcp_push for connection `id` alone, at `now`: its output is
    /// selected and handed to the backend until it has nothing selectable
    /// (nothing queued, or what is queued held by the windows, Nagle or
    /// pacing), a frame waits for backend room, its frame waits for its
    /// next hop's resolution, or `PUSH_FRAMES` frames went out
    /// (`PushReport::more`). What one write left past a TSO aggregate, the
    /// rest of a reservation and the segments of an aggregate the backend
    /// refused all leave in the same push. Call it where Linux's sendmsg
    /// ends: after the writes of one application write (one
    /// `try_write_vectored`, or the `try_write`s of one iovec), and after
    /// `set_nodelay(true)` and `shutdown_write`, which Linux pushes inside
    /// the call. What is written and not pushed is sent by the next drive.
    ///
    /// Everything else stays with `drive`: timers (one due now runs in the
    /// next drive, as Linux runs a timer that fired during sendmsg at
    /// release_sock), input, other connections' output and stateless
    /// replies, ARP timers and replies, closes, reclaim and event
    /// collection. A push that finds any frame waiting for backend room
    /// sends nothing (`tx_blocked`): the next drive retries those first, as
    /// a qdisc queues a new skb behind older ones. A connection whose
    /// output is reserved (its own frame waiting for room or for its next
    /// hop) gets nothing sent either, with `tx_blocked`; the drive that
    /// ends the reservation sends what its calls released meanwhile. The
    /// first frame to an unresolved next hop starts its resolution here:
    /// the frame is held, and the request leaves in this push.
    ///
    /// Autocorking (Linux's tcp_should_autocork, `tcp.autocorking`, on by
    /// default): on a backend whose device completes frames later
    /// (`PacketIo::tx_completion` NextPoll or Counter), a push holds the
    /// connection's output while a data frame it submitted earlier is still
    /// in the device, data is in flight, and what waits unsent is less than
    /// the size goal, the device's largest aggregate (`Endpoint::
    /// should_autocork`). The held output stays queued and the next drive
    /// sends it, together with what later writes add, whatever the device's
    /// completion state: so a push that holds sends nothing and reports
    /// `more_work`, and the caller drives before it sleeps. The first push
    /// after `set_nodelay(true)` does not hold, as Linux pushes inside
    /// setsockopt(TCP_NODELAY), nor does one after `shutdown_write`, whose
    /// FIN Linux pushes at once. `Counters::autocorked` counts holds.
    ///
    /// A push can arm timers (its connection's retransmission, loss probe,
    /// persist and pacing; on a link that resolves next hops, its next
    /// hop's: the first use of a STALE entry starts DELAY, as Linux's
    /// neigh_event_send, and resolving a new one schedules its requests).
    /// It does not report them: `next_deadline`, asked after the push,
    /// covers them with every other deadline of the network.
    ///
    /// Errors as `drive`'s: `Stopped`, nothing done; `TimeWentBackwards`,
    /// nothing done and the network runs on; `InvalidHandle` for a
    /// connection released, closed or aborted, nothing done; any other
    /// stops the network first.
    pub fn push(&mut self, id: ConnId, now: Instant) -> Result<PushReport> {
        if self.has_fast_path_drive_work() {
            if self.has_active_fast_path_flows()
                && let Some(result) = self.push_fast_path(id, now)
            {
                return result;
            }
            core::hint::cold_path();
            if let Some(report) = self.sync_fast_path_conn_for_push(id, now)? {
                return Ok(report);
            }
        }
        self.with_stream_turn(move |net| {
            let (_, report) = if net.has_fast_path_write_work() {
                net.push_turn::<true, _>(
                    id,
                    || Error::InvalidHandle,
                    |_, _, _| Ok(((), Some(now))),
                )?
            } else {
                net.push_turn::<false, _>(
                    id,
                    || Error::InvalidHandle,
                    |_, _, _| Ok(((), Some(now))),
                )?
            };
            let (_, pushed) = report.expect("standalone push supplies a time");
            pushed
        })
    }

    // `prepare` may queue a write and choose whether to push it. The write
    // result survives any later clock, protocol or device error.
    #[inline(always)]
    pub(super) fn push_turn<const FAST_PATH: bool, R>(
        &mut self,
        id: ConnId,
        closing: impl FnOnce() -> Error,
        prepare: impl FnOnce(
            &mut ConnectionTurn<'_>,
            &mut Endpoint,
            usize,
        ) -> Result<(R, Option<Instant>)>,
    ) -> Result<(R, Option<TimedPush>)> {
        self.running()?;
        if FAST_PATH && self.has_fast_path_drive_work() {
            core::hint::cold_path();
            self.sync_fast_path_conn_for_write(id)?;
        }
        let mut owner = id.turn(self.instance, &mut self.connections, closing)?;
        let (written, time) = prepare(
            &mut owner,
            &mut self.endpoint,
            self.config.tx_timestamp_phases,
        )?;
        let Some(now) = time else {
            return Ok((written, None));
        };
        if let Err(error) = advance_clock(
            &mut self.endpoint,
            &mut self.empty_reader,
            &mut self.now,
            now,
        ) {
            core::hint::cold_path();
            let error = match error {
                Error::Tcp(EndpointError::Connection(ntcp::Error::AmbiguousTimeJump)) => {
                    self.stop_with_cause(error)
                }
                other => other,
            };
            return Ok((written, Some((now, Err(error)))));
        }
        if self.tx_completion != ntcp_io::TxCompletion::Synchronous {
            match fresh_egress!(self).autocork(
                &mut owner,
                self.tx_epoch,
                self.segmentation,
                self.aggregate_max_len,
                self.tx_pending,
            ) {
                Ok(Some(held)) => return Ok((written, Some((now, Ok(held))))),
                Err(error) => return Ok((written, Some((now, Err(self.fail_push(error, 0)))))),
                Ok(None) => {}
            }
        }
        let core = owner.connection.core;
        let changes = self.host.output_changes_pending();
        begin_member(&mut self.host, &mut self.member_probe);
        let mut report = DriveReport::default();
        let result = 'push: {
            if changes
                && let Err(error) = service_push_changes(&mut self.host, &mut self.endpoint, now)
            {
                break 'push Err(error);
            }
            if self.tx_pending != 0 {
                break 'push Ok(false);
            }
            let held = self.tx_held;
            let index = if held == 0 {
                self.tx_cursor
            } else if let Some(index) = self.tx.iter().position(|s| s.pending.is_none()) {
                index
            } else {
                break 'push Ok(false);
            };
            let mut frame = 1;
            let done = loop {
                let follow = frame < PUSH_FRAMES;
                let fresh = if held == 0 {
                    match fresh_egress!(self).offer_fresh(
                        &mut self.tx[index],
                        core,
                        follow,
                        &mut report,
                    ) {
                        Ok(FreshResult::Unavailable) => {
                            if let Some(group_cfg) = self.fresh_group {
                                match fresh_egress!(self).try_offer_fresh_group(
                                    group_cfg,
                                    &mut self.tx[index],
                                    core,
                                    follow,
                                    &mut report,
                                ) {
                                    Ok(Some(res)) => Ok(res),
                                    Ok(None) => Ok(FreshResult::Reservation(None)),
                                    Err(err) => Err(err),
                                }
                            } else {
                                Ok(FreshResult::Reservation(None))
                            }
                        }
                        other => other,
                    }
                } else {
                    Ok(FreshResult::Reservation(None))
                };
                match fresh {
                    Ok(FreshResult::Done {
                        idle,
                        data_in_device,
                    }) => {
                        if data_in_device {
                            owner.connection.mark_in_device(tx_position(
                                self.tx_completion,
                                self.tx_epoch,
                                self.tx_submitted,
                            ));
                        }
                        if idle {
                            // An empty or drained fresh offer left its slot free.
                            // A retained frame always ends the loop before another offer.
                            break 'push Ok(false);
                        }
                        if self.tx[index].pending.is_some() || !follow {
                            break Ok(false);
                        }
                    }
                    Ok(FreshResult::Unavailable) => unreachable!(),
                    Ok(FreshResult::Reservation(selected)) => {
                        let slot = owner.id.slot;
                        match self.transmit_reserved(index, Some(core), selected, &mut report) {
                            Ok(false) if self.tx[index].pending.is_none() && follow => {
                                if self.endpoint.finish_idle_output(core) {
                                    break Ok(true);
                                }
                            }
                            done => break done,
                        }
                        // Reservation/ARP handling borrows the full network. A
                        // continuing push can borrow its record again by index,
                        // since only a drive can reclaim the native connection.
                        owner = ConnectionTurn {
                            id,
                            connection: self.connections[slot].value.as_mut().unwrap(),
                        };
                    }
                    Err(error) => break Err(error),
                }
                frame += 1;
            };
            let waiting = self.tx[index].pending.as_ref();
            if let Some(pending) = waiting {
                occupy(&mut self.tx_frames, index);
                if pending.held {
                    self.tx_held += 1;
                } else {
                    self.tx_pending += 1;
                }
            }
            let idle = match done {
                Ok(idle) => idle,
                Err(error) => break 'push Err(error),
            };
            let more = !idle
                && frame == PUSH_FRAMES
                && waiting.is_none()
                && self.endpoint.output_selectable(core);
            if self.tx_held != held {
                let resolution = if self.shared_neighbors {
                    self.shared_output(now, PUSH_FRAMES, false, &mut report)
                        .map(|_| ())
                } else if !self.control.is_empty() {
                    self.control_output(now, PUSH_FRAMES, &mut report)
                        .map(|_| ())
                } else {
                    Ok(())
                };
                if let Err(error) = resolution {
                    break 'push Err(error);
                }
            }
            Ok(more)
        };
        let more = match result.and_then(|more| self.flush_transmit_mode::<FAST_PATH>().map(|()| more))
        {
            Ok(more) => more,
            Err(error) => {
                let error = self.fail_push(error, report.transmitted);
                return Ok((written, Some((now, Err(error)))));
            }
        };
        self.account_push(report.transmitted);
        if FAST_PATH
            && !more
            && !report.tx_blocked
            && self.tx_pending == 0
            && self.tx_held == 0
            && self.fast_path_write_grad_candidates != 0
        {
            core::hint::cold_path();
            self.maybe_graduate_fast_path(core);
        }
        if FAST_PATH
            && self.fast_path_drive_mode == crate::FAST_PATH_DRIVE_QUIESCED
            && (self.endpoint.fast_path_active_count() != 0
                || self.endpoint.fast_path_sync_pending_count() != 0)
        {
            core::hint::cold_path();
            self.set_fast_path_active(true);
        }
        let pushed = PushReport {
            transmitted: report.transmitted,
            tx_blocked: report.tx_blocked || self.tx_pending != 0,
            more,
            more_work: more || self.tx_pending != 0 || self.tx_staged != 0,
        };
        Ok((written, Some((now, Ok(pushed)))))
    }
    #[inline(always)]
    fn account_push(&mut self, transmitted: usize) {
        self.wake_members_for_memory();
        self.counters.transmitted += transmitted as u64;
    }
    #[cold]
    #[inline(never)]
    fn fail_push(&mut self, error: Error, transmitted: usize) -> Error {
        self.account_push(transmitted);
        match error {
            Error::Backend(error) => self.stop_with_error(error),
            other => {
                if cfg!(debug_assertions) {
                    panic!("push: broken invariant: {other}");
                }
                self.stop_with_cause(other)
            }
        }
    }
    /// The instant by which the network next has work for a drive, for an
    /// embedding about to sleep: the earliest of the endpoint's timers
    /// (its deadline heap and TIME-WAIT wheel, which hold every
    /// connection timer and the retry of a wait for memory, and the pacing
    /// of each reservation not yet attempted), reassembly expiry, the
    /// TIME-WAIT records of flows this member of shared flows holds, and,
    /// on a link that resolves next hops, the neighbor tables' next timer
    /// or queued reply (on a member of a shared table, the table's, or at
    /// once when the member has a wake it has not settled). When a drive
    /// now would transmit, the network's current time instead: output
    /// queued and not sent (writes not pushed, output autocorking held), a
    /// frame waiting for backend room, or input retained while its
    /// connection's output was reserved. None: nothing is due, and only
    /// input, the member's wake or a call can give the network work.
    ///
    /// Ask after the last drive or push, before sleeping: the value holds
    /// until the next input, drive, push or other call on the network (a
    /// write, a connect, a close), and on a member of shared flows or of
    /// a shared neighbor table until another member hands it work, which
    /// wakes it. After a drive that reported no `more_work` it is the
    /// deadline that drive found. It does not replace `more_work`: a drive
    /// that used its whole receive budget, or left ICMP messages for want
    /// of transmit budget, reports `more_work` and wants another drive
    /// whatever this says. It reads the deadlines the network keeps (a
    /// heap's first entry, the wheel's next slot, cached table deadlines)
    /// and walks only the reservations not yet attempted, so it is cheap
    /// enough to ask before every sleep, but not free: an embedding that
    /// busy-polls and never sleeps need not ask. A stopped network has
    /// none.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.stopped {
            return None;
        }
        if self.work_pending() {
            return Some(self.now);
        }
        self.timer_deadline()
    }
    // Whether a drive at the network's time would have work its state
    // shows: output to poll or a frame to retry (as each drive's end
    // tells it in `more_work`; a frame held for its next hop waits for
    // the resolution's wake, not a poll), or retained input to replay.
    pub(crate) fn work_pending(&self) -> bool {
        !self.retained.is_empty()
            || self.tx_staged != 0
            || self.has_staged_fast_path_tx()
            || if self.tx_held == 0 {
                self.endpoint.has_pending_output()
            } else {
                self.tx_pending != 0 || self.endpoint.has_queued_output()
            }
    }
    // The end of a drive's or a push's egress: what the backend staged goes
    // to the device now, one burst, so no frame waits past the call that
    // sent it (`PacketIo::flush_transmit`). What the device has no room for
    // stays staged, and the call reports more work for it.
    #[inline(always)]
    fn flush_transmit_mode<const FAST_PATH: bool>(&mut self) -> Result<()> {
        if FAST_PATH
            && self.fast_path_active_flag
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| r.tx_staged_since_flush != 0 || r.tx_packet_staged != 0)
        {
            return self.flush_transmit_fast_path_active();
        }
        self.tx_staged = self.io.flush_transmit().map_err(Error::Backend)?;
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn flush_transmit_fast_path_active(&mut self) -> Result<()> {
        // `#270` #3: flush only already-staged backend fast-path TX frames here;
        // never flush unrelated connections' unpushed/autocorked `pending_tx`
        // during `push_turn(other_conn)`. `Network::drive` flushes `pending_tx`
        // in `prepare_drive_fast_path` and `push_turn` already synced its own `id`.
        let rem_fast = if self
            .fast_path
            .as_ref()
            .is_some_and(|fp| fp.tx_staged_since_flush != 0)
        {
            self.io.flush_fast_path_staged().map_err(Error::Backend)?
        } else {
            0
        };
        let rem_pkt = self.io.flush_transmit().map_err(Error::Backend)?;
        self.tx_staged = rem_fast.saturating_add(rem_pkt);
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.tx_staged_since_flush = rem_fast;
            fast_path.tx_packet_staged = rem_pkt;
        }
        Ok(())
    }
    // A data frame of `owner` was submitted: it is in the device until the
    // device completes it.
    fn mark_in_device(&mut self, owner: ntcp::ConnectionId) {
        if self.tx_completion != ntcp_io::TxCompletion::Synchronous
            && let Some(slot) = self.connection_slot(owner)
        {
            self.mark_slot_in_device(slot);
        }
    }
    fn mark_slot_in_device(&mut self, slot: usize) {
        let position = tx_position(self.tx_completion, self.tx_epoch, self.tx_submitted);
        if let Some(c) = self.connections[slot].value.as_mut() {
            c.mark_in_device(position);
        }
    }
}

// The endpoint owns the selection, reservation and timer turn for every device.
// Its callback borrows the selected packet and submits it through the backend.
#[inline(never)]
fn poll_fresh(
    endpoint: &mut Endpoint,
    now: Instant,
    core: ntcp::ConnectionId,
    bytes: &mut [u8],
    headroom: usize,
    finish_owner: bool,
    submit: &mut dyn FnMut(&mut ntcp::FreshTransmit<'_>) -> Option<ntcp::PhysicalReceipt>,
) -> core::result::Result<ntcp::FreshPoll, EndpointError> {
    endpoint.offer_fresh_transmit(now, core, bytes, headroom, finish_owner, submit)
}

impl<P: PacketIo> FreshEgress<'_, P> {
    // A push of `owner` held by autocorking, Linux's tcp_should_autocork: the
    // device still has a data frame of the connection (its sk_wmem_alloc
    // test), and TCP's half holds (`Endpoint::should_autocork`). The hold
    // counts once, until the connection's next data frame is submitted.
    #[inline(always)]
    fn autocork(
        &mut self,
        owner: &mut ConnectionTurn<'_>,
        epoch: u64,
        segmentation: Option<ntcp_io::TcpSegmentationCapabilities>,
        aggregate_max_len: usize,
        tx_pending: usize,
    ) -> Result<Option<PushReport>> {
        let completion = self.tx_completion;
        if completion == ntcp_io::TxCompletion::Synchronous {
            return Ok(None);
        }
        let c = &mut *owner.connection;
        let nodelay = std::mem::take(&mut c.nodelay_push);
        let mark = c.tx_mark & !HELD;
        let in_device = match completion {
            ntcp_io::TxCompletion::Counter => mark > self.io.tx_submissions_completed(),
            _ => mark == epoch,
        };
        if nodelay || !in_device {
            return Ok(None);
        }
        // tcp_xmit_size_goal's GSO size: the aggregate, less the headers
        // (Linux's sk_gso_max_size less MAX_TCP_HEADER).
        let (gso_bytes, gso_segments) = match segmentation {
            Some(capabilities) => {
                let ip = if self.config.local_address.is_ipv4() {
                    20
                } else {
                    40
                };
                let headers = self.config.link.offset() + ip + 60;
                (
                    aggregate_max_len.saturating_sub(headers),
                    capabilities.max_segments,
                )
            }
            None => (0, 0),
        };
        if !self
            .endpoint
            .should_autocork(c.core, gso_bytes, gso_segments)?
        {
            return Ok(None);
        }
        if c.tx_mark & HELD == 0 {
            c.tx_mark |= HELD;
            self.counters.autocorked += 1;
        }
        Ok(Some(PushReport {
            transmitted: 0,
            tx_blocked: tx_pending != 0,
            more: false,
            more_work: true,
        }))
    }
    // Offer one synchronous multi-segment fresh GSO aggregate before falling
    // back to scalar `offer_fresh_transmit` or the reserved scheduler.
    // Returns `Ok(Some(res))` when the group submitted or the owner was empty,
    // `Ok(None)` when unavailable (zero TCP state mutated).
    #[cold]
    #[inline(never)]
    fn try_offer_fresh_group(
        &mut self,
        group_cfg: FreshGroupConfig,
        slot: &mut TxSlot,
        core: ntcp::ConnectionId,
        finish_owner: bool,
        report: &mut DriveReport,
    ) -> Result<Option<FreshResult>> {
        let Ok(expected_route) = self.endpoint.managed_route(core) else {
            return Ok(None);
        };
        let config = self.config;
        let offset = config.link.offset();
        let ipv4 = config.local_address.is_ipv4();
        let ip_header = group_cfg.ip_header;
        let headroom = group_cfg.headroom;
        let limits = group_cfg.limits;
        let host = &mut *self.host;
        let io = &mut *self.io;
        let resolve = self.resolve;
        let now = self.now;
        let aggregate_max_len = group_cfg.aggregate_max_len;
        let local_ip_mtu = group_cfg.local_ip_mtu;
        let max_wire_bytes = group_cfg.max_wire_bytes;
        let track_completion = self.tx_completion != ntcp_io::TxCompletion::Synchronous;
        let mut backend_error: Option<io::Error> = None;
        let mut would_block = false;
        let mut segmentation_refused = false;

        let poll = self.endpoint.offer_fresh_transmit_group(
            now,
            core,
            limits,
            &mut slot.bytes,
            headroom,
            finish_owner,
            |group| {
                let tcp_header_len = group.header_len();
                let payload_len = group.payload_len();
                let segment_payload_len = group.segment_payload_len();
                let aggregate_tcp_len = tcp_header_len + payload_len;
                let segment_ip_len = ip_header + tcp_header_len + segment_payload_len;
                let total_wire = headroom + aggregate_tcp_len;
                let segment_wire = (offset + segment_ip_len).max(if offset == 0 { 0 } else { 60 });
                if segment_ip_len > local_ip_mtu
                    || total_wire > aggregate_max_len
                    || group.segment_count().saturating_mul(segment_wire) > max_wire_bytes
                {
                    return None;
                }
                let header_fields = {
                    let (hdr, _) = group.plain_encapsulation()?;
                    // No backend copies IP ECN codepoints into TSO cuts.
                    if hdr.ecn() != 0 {
                        return None;
                    }
                    hdr.fields()
                };
                let mut prefix_buf = [0u8; 64];
                let prefix = &mut prefix_buf[..headroom];
                if let Link::Ethernet {
                    local_mac,
                    next_hop,
                } = config.link
                {
                    if let EthernetNextHop::Fixed(mac) = next_hop {
                        prefix[..6].copy_from_slice(&mac);
                    }
                    prefix[6..12].copy_from_slice(&local_mac);
                    prefix[12..14]
                        .copy_from_slice(&(if ipv4 { 0x0800u16 } else { 0x86dd }).to_be_bytes());
                }
                let descriptor = ntcp_host::TcpGsoDescriptor {
                    owner: group.owner(),
                    header: header_fields,
                    tcp_header_len,
                    aggregate_tcp_len,
                    segment_payload_len,
                };
                let grant = host.encapsulate_connected_tcp_gso(
                    now,
                    descriptor,
                    prefix,
                    offset,
                    resolve,
                    |route| {
                        route.client == expected_route.client
                            && route.stamp == expected_route.stamp
                            && route.dscp == expected_route.dscp
                            && route.ip_header_len == expected_route.ip_header_len
                            && route.zone == expected_route.zone
                            && route.forwarding_destination == expected_route.forwarding_destination
                    },
                    |needed| group.take_neighbor_confirmation_if(needed),
                )?;
                group.headroom().copy_from_slice(prefix);
                let wire_header = group.header_frame();
                let request = TransmitRequest {
                    segmentation: Some(TcpSegmentationRequest {
                        segment_payload_len,
                    }),
                    ..Default::default()
                };
                let outcome = group.with_tx_parts(|parts| {
                    let tx_packet = ntcp::TxPacket {
                        header: wire_header,
                        payload: parts,
                    };
                    io.transmit_packet(&tx_packet, request)
                });
                match outcome {
                    Ok(TxOutcome::Submitted) => Some(grant.receipt),
                    Ok(TxOutcome::WouldBlock) => {
                        would_block = true;
                        None
                    }
                    Ok(TxOutcome::Rejected) => None,
                    Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                        segmentation_refused = true;
                        None
                    }
                    Err(TransmitError::Other(err)) => {
                        backend_error = Some(err);
                        None
                    }
                }
            },
        )?;

        if segmentation_refused {
            self.counters.segmentation_refused += 1;
        }
        if let Some(err) = backend_error {
            return Err(Error::Backend(err));
        }
        match poll {
            ntcp::FreshGroupPoll::Unavailable => {
                if would_block {
                    Ok(Some(FreshResult::Reservation(None)))
                } else {
                    Ok(None)
                }
            }
            ntcp::FreshGroupPoll::Empty { more_work } => {
                report.more_work |= more_work;
                Ok(Some(FreshResult::Done {
                    idle: true,
                    data_in_device: false,
                }))
            }
            ntcp::FreshGroupPoll::Submitted {
                more_work,
                owner_drained,
                segments,
                ..
            } => {
                report.more_work |= !resolve && more_work;
                report.transmitted += segments;
                self.counters.segmented += 1;
                count_tcp_frame(self.tx_submitted, self.tcp_delta, segments as u64);
                Ok(Some(FreshResult::Done {
                    idle: owner_drained,
                    data_in_device: track_completion,
                }))
            }
        }
    }

    // Offer one connection's fresh output (scalar first, then synchronous GSO
    // aggregate when `offer_fresh_transmit` reports `Unavailable` because the
    // connection has multi-segment fresh payload ready) before capturing a
    // reservation. A blocked scalar submission retains its packet and egress
    // context in the slot.
    #[inline(always)]
    fn offer_fresh(
        self,
        slot: &mut TxSlot,
        core: ntcp::ConnectionId,
        finish_owner: bool,
        report: &mut DriveReport,
    ) -> Result<FreshResult> {
        let config = self.config;
        let offset = config.link.offset();
        let ipv4 = config.local_address.is_ipv4();
        let ip_header = if ipv4 { 20 } else { 40 };
        let headroom = offset + ip_header;
        let resolve = self.resolve;
        let mut attempted = None;
        let mut failure = None;
        let track_completion = self.tx_completion != ntcp_io::TxCompletion::Synchronous;
        let mut data_in_device = false;
        let now = self.now;
        let poll = {
            let host = &mut *self.host;
            let io = &mut *self.io;
            poll_fresh(
                self.endpoint,
                now,
                core,
                &mut slot.bytes,
                headroom,
                finish_owner,
                &mut |selected| {
                    if let Link::Ethernet {
                        local_mac,
                        next_hop,
                    } = config.link
                    {
                        let head = selected.headroom();
                        if let EthernetNextHop::Fixed(mac) = next_hop {
                            head[..6].copy_from_slice(&mac);
                        }
                        head[6..12].copy_from_slice(&local_mac);
                        head[12..14]
                            .copy_from_slice(&(if ipv4 { 0x0800u16 } else { 0x86dd }).to_be_bytes());
                    }
                    data_in_device = track_completion && selected.carries_payload();
                    let offload = config.tcp.connection.tcp_checksum_offload;
                    let submission = host.submit_fresh_tcp(
                        selected,
                        now,
                        offset,
                        if offset == 0 { 0 } else { 60 },
                        resolve,
                        |tx_packet| match io
                            .transmit_packet(tx_packet, scalar_transmit_request(offload))
                        {
                            Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
                            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                                BackendOutcome::WouldBlock
                            }
                            Err(error) => {
                                failure = Some(transmit_error_to_io(error));
                                BackendOutcome::Unknown
                            }
                        },
                    )?;
                    match submission {
                        ntcp_host::FreshSubmission::Submitted(receipt) => Some(receipt),
                        ntcp_host::FreshSubmission::Retained {
                            context, receipt, ..
                        } => {
                            attempted = Some(RetainedEgress {
                                context,
                                ip_len: receipt.ip_packet_len as usize,
                                resident_ip_len: selected.header_frame().len() - offset,
                            });
                            None
                        }
                    }
                },
            )?
        };
        match poll {
            ntcp::FreshPoll::Unavailable => Ok(FreshResult::Unavailable),
            ntcp::FreshPoll::Empty { more_work } => {
                report.more_work |= more_work;
                Ok(FreshResult::Done {
                    idle: true,
                    data_in_device: false,
                })
            }
            ntcp::FreshPoll::Submitted {
                more_work,
                owner_drained,
            } => {
                report.more_work |= !resolve && more_work;
                note_submitted(report, self.tcp_delta, self.tx_submitted);
                Ok(FreshResult::Done {
                    idle: owner_drained,
                    data_in_device,
                })
            }
            ntcp::FreshPoll::Reserved { more_work, attempt } => {
                let Some(egress) = attempted else {
                    return Ok(FreshResult::Reservation(Some((more_work, attempt))));
                };
                report.more_work |= !resolve && more_work;
                slot.retain_fresh(attempt, core, egress, data_in_device, failure)?;
                report.tx_blocked = true;
                self.counters.backend_backpressure += 1;
                Ok(FreshResult::Done {
                    idle: false,
                    data_in_device: false,
                })
            }
        }
    }
}

impl<P: PacketIo> Network<P> {
    // The earliest instant the network has timed work: the endpoint's
    // timers, reassembly expiry, held TIME-WAIT flows and, on a resolving
    // link, its neighbor timers.
    pub(crate) fn timer_deadline(&self) -> Option<Instant> {
        let deadline = self
            .endpoint
            .next_deadline()
            .into_iter()
            .chain(self.fast_path_timer_deadline())
            .chain(self.host.next_reassembly_deadline())
            .chain(self.time_wait_flows.next_due())
            .min();
        if !self.control.is_empty()
            && let Some(at) = self.host.next_neighbor_deadline()
        {
            return Some(deadline.map_or(at, |d| d.min(at)));
        }
        deadline
    }
    // Whether drain_events would give anything now: its queues, and the
    // endpoint's events it collects first. When it would not, no live
    // connection or listener holds an event left unqueued (a full scan in
    // debug builds).
    #[inline(always)]
    pub(crate) fn events_pending(&self) -> bool {
        let pending = !self.events.is_empty()
            || self.stopped_event
            || !self.ready.is_empty()
            || self.endpoint.has_events();
        if !pending {
            self.check_ready();
        }
        pending
    }
    // Memory this member returned to the group since the last look wakes
    // the members whose writers wait for it: as each drive ends, and as a
    // call outside drive that returned memory ends.
    #[inline(always)]
    pub(crate) fn wake_members_for_memory(&mut self) {
        if self.endpoint.take_memory_returned()
            && let Some(flows) = &self.flows
        {
            flows.wake_memory_waiters();
        }
    }
    #[inline(always)]
    fn drive_inner<const FAST_PATH: bool, const ETHERNET: bool>(
        &mut self,
        now: Instant,
        budget: WorkBudget,
        report: &mut DriveReport,
        fast_tx_total: &mut usize,
    ) -> Result<()> {
        begin_member(&mut self.host, &mut self.member_probe);
        self.maintain_connections()?;
        if FAST_PATH {
            self.drive_promote_due_fast_path_delacks(now);
        }
        report.more_work |= self.endpoint.on_timeout(now, budget.timers)?;
        let changes = self.host.service_changes(&mut self.endpoint, now)?;
        if let Some(error) = changes.first_error {
            return Err(error.into());
        }
        let has_receive_work = !self.retained.is_empty()
            || self.inlet.as_ref().is_some_and(|i| i.pending())
            || (budget.receive != 0 && !self.receive_free.is_empty());
        if has_receive_work {
            // Move the receive scratch vector out once for the burst so
            // protocol input can borrow its bytes without per-packet Option checks.
            let mut rx = std::mem::take(&mut self.rx);
            let received = self.drive_receive::<FAST_PATH, ETHERNET>(
                now,
                budget,
                &mut rx,
                report,
                fast_tx_total,
            );
            self.rx = rx;
            received?;
        }
        // Check TX PTO timeouts AFTER RX so already-arrived ACKs retire live
        // `FastPathRetxRing` flights first, and BEFORE `quiet`/`drive_egress` so
        // promoted cold retransmits leave in this same `drive()`.
        if FAST_PATH && self.drive_promote_due_fast_path_pto(now) {
            core::hint::cold_path();
            report.more_work |= self.endpoint.on_timeout(now, budget.timers)?;
        }
        // Drain runnable fast-path multi-segment / bulk unsent queues AFTER RX
        // ACKs open windows and BEFORE `quiet`/`drive_egress` so any cold
        // fallback (e.g. zero-window persist / IdleRestart) emits this drive.
        if FAST_PATH
            && self.fast_path_active_flag
            && self
                .fast_path
                .as_deref()
                .is_some_and(|r| !r.unsent_tx_conns.is_empty())
        {
            let rem_tx = budget.transmit.saturating_sub(*fast_tx_total);
            if rem_tx != 0 {
                let unsent_tx = self.drain_fast_path_unsent_tx(now, rem_tx, report)?;
                report.transmitted += unsent_tx;
                *fast_tx_total += unsent_tx;
            }
        }
        // With no endpoint or ICMP output, only a pending resolution
        // or a neighbor wake can give egress work. Poll the shared table
        // once at this instant; an idle poll also advances this member's
        // clock. A later change by another member wakes the next drive.
        let quiet = !self.endpoint.has_pending_output()
            && !self.icmp_due()
            && if self.shared_neighbors {
                self.member_probe.as_ref().and_then(|p| p.idle(now)) == Some(false)
            } else {
                self.control.is_empty()
            };
        if !quiet {
            self.drive_egress(
                now,
                if FAST_PATH {
                    budget.transmit.saturating_sub(*fast_tx_total)
                } else {
                    budget.transmit
                },
                report,
            )?;
        }
        self.flush_transmit_mode::<FAST_PATH>()?;
        if budget.reclaim != 0 {
            report.reclaimed = self
                .io
                .reclaim_transmit(budget.reclaim)
                .map_err(Error::Backend)?;
        }
        self.collect_core_events_for_drive::<FAST_PATH>();
        if FAST_PATH && self.fast_path_has_handoff_pending() {
            core::hint::cold_path();
            let _ = self.retry_pending_fast_path_handoffs(now);
        }
        self.maintain_connections()?;
        self.host.collect(&self.endpoint)?;
        self.check_live();
        debug_assert_eq!(
            self.tx_pending,
            self.tx
                .iter()
                .filter(|s| s.pending.as_ref().is_some_and(|p| !p.held))
                .count()
        );
        debug_assert_eq!(
            self.tx_held,
            self.tx
                .iter()
                .filter(|s| s.pending.as_ref().is_some_and(|p| p.held))
                .count()
        );
        report.tx_blocked |= self.tx_pending != 0;
        // A held frame's reservation waits for its wake, not for a poll.
        if self.tx_staged != 0
            || (FAST_PATH && self.has_staged_fast_path_tx())
            || if self.tx_held == 0 {
                self.endpoint.has_pending_output()
            } else {
                self.tx_pending != 0 || self.endpoint.has_queued_output()
            }
        {
            report.more_work = true;
        }
        // `next_deadline` is the deadline drives reported until it was
        // asked for instead (`timer_deadline`, which this drive found)
        // whenever the drive reports no more work: work it would report
        // at once is more work. The deadline of a member of a shared
        // neighbor table can move meanwhile (another member's wake).
        if cfg!(debug_assertions) && !report.more_work {
            debug_assert!(!self.work_pending());
            if !self.shared_neighbors {
                debug_assert_eq!(self.next_deadline(), self.timer_deadline());
            }
        }
        Ok(())
    }

    /// Replay up to `limit` packets retained while their owning connection's
    /// output was reserved. Returns `(attempts, delivered)`. Only syncs each
    /// replayed item's own connection if needed, never perturbing unrelated
    /// `FAST_PATH_OK` connections.
    #[cold]
    #[inline(never)]
    pub(crate) fn replay_retained_inputs(&mut self, now: Instant, limit: usize) -> (usize, usize) {
        let retained = self.retained.len().min(limit);
        let mut delivered = 0usize;
        for _ in 0..retained {
            let mut item = self.retained.pop_front().unwrap();
            if self.endpoint.is_output_reserved(item.owner) {
                self.retained.push_back(item);
                continue;
            }
            if self.has_fast_path_drive_work() && !self.sync_fast_path_conn_to_cold(item.owner) {
                self.retained.push_back(item);
                continue;
            }
            if let Some(icmp) = item.icmp {
                match self.host.replay_icmp(&mut self.endpoint, icmp, now) {
                    Ok(IcmpDispatch::Deferred(again)) => {
                        item.icmp = Some(again);
                        self.retained.push_back(item);
                        continue;
                    }
                    Ok(IcmpDispatch::Completed(_)) => {}
                    Err(error) => self.input_failed(&Error::Host(error), &[]),
                }
            } else {
                let (mut held, datagram) = match item.frame.take() {
                    Some((frame, datagram)) => (Some(frame), Some(datagram)),
                    None => (None, None),
                };
                #[allow(unsafe_code)]
                let bytes: &[u8] = match (&held, datagram) {
                    // SAFETY: `datagram` points at `len` bytes of the held
                    // frame's memory (`retain`), which stay valid and
                    // unchanged while it lives: it is dropped only after the
                    // last use of `bytes` below, or held by a receive queue,
                    // which lets it go only in a later input, read or clear.
                    (Some(_), Some(datagram)) => unsafe {
                        core::slice::from_raw_parts(datagram, item.len)
                    },
                    _ => &item.bytes[..item.len],
                };
                if let Some(processed) = item.envelope.and_then(|e| e.datagram(bytes)) {
                    // Its connection went away while it waited.
                    if !self.endpoint.connection_exists(item.owner) {
                        self.drop_ip(DropReason::NoSocket, processed.bytes());
                    } else if let Err(error) =
                        self.input_datagram(processed, item.metadata, &mut held)
                    {
                        self.input_failed(&Error::Host(error), processed.bytes());
                    }
                }
                drop(held);
            }
            delivered += 1;
            self.receive_free.push(item.bytes);
        }
        (retained, delivered)
    }

    #[inline(always)]
    fn drive_receive<const FAST_PATH: bool, const ETHERNET: bool>(
        &mut self,
        now: Instant,
        budget: WorkBudget,
        rx: &mut Vec<u8>,
        report: &mut DriveReport,
        fast_tx_total: &mut usize,
    ) -> Result<()> {
        let (mut receive_work, _) = if self.retained.is_empty() {
            (0, 0)
        } else {
            self.replay_retained_inputs(now, budget.receive)
        };
        // Packets other members of shared flows handed over, within the
        // same budget as this queue's own. Other members can keep the inbox
        // full however fast it drains, and this queue holds packets that
        // may be theirs, so the inbox takes at most half of what is left,
        // rounded up, before the queue is polled, as control frames take at
        // most half of the transmit budget, and after it what the queue
        // leaves: neither starves the other, and neither's share idles
        // while the other has packets. The inbox is looked at once, and its
        // drains tell whether more waits: a packet handed over after they
        // looked is the next drive's, and wakes a member that blocks
        // (`Wake`).
        let mut handoffs = false;
        if self.inlet.as_ref().is_some_and(|i| i.pending()) {
            let share = (budget.receive - receive_work).div_ceil(2);
            let (taken, more) = self.take_handoffs(share);
            receive_work += taken;
            handoffs = more;
        }
        // Where the IPv4/TCP fast path below may take a pure ACK while the
        // backend still holds its frame (`PacketIo::consume_unannotated_frame_with_rss`):
        // it carries no data for a socket to keep, so the frame is released
        // before the next arrival instead of handed over. Multi-core `SharedFlows`
        // members participate via `plain_tcp_owned_by_member` using NIC `rss_hash`
        // when the NIC's Toeplitz key matches `SharedFlows`.
        let borrowed_mac = if ETHERNET {
            match self.config.link {
                Link::Ethernet { local_mac, .. } => Some(local_mac),
                _ => None,
            }
        } else {
            None
        };
        let has_inlet = self.inlet.is_some();
        let rss_hash_trusted = self.rss_hash_trusted;
        let use_burst_rx = ETHERNET
            && borrowed_mac.is_some()
            && self.io.fast_path_burst_supported()
            && self.config.rx_timestamp_ranges == 0;
        let mut rx_meta = ReceivedPacket::default();
        while receive_work < budget.receive && !self.receive_free.is_empty() {
            if ETHERNET && use_burst_rx && !self.endpoint.has_output_reservations() {
                let cap = (budget.receive - receive_work)
                    .min(self.receive_free.len())
                    .min(RX_BURST_MAX);
                if FAST_PATH && self.has_active_fast_path_flows() {
                    let rem_tx = budget.transmit.saturating_sub(*fast_tx_total);
                    let (received, fast_tx) =
                        self.drive_rx_burst_fast_path(now, cap, rem_tx, &mut receive_work, report)?;
                    report.transmitted += fast_tx;
                    *fast_tx_total += fast_tx;
                    if self.has_active_fast_rx_live() {
                        // `#275` P0 Perf #1: return immediately so the caller reads
                        // all borrowed zero-copy RX slots directly instead of a 2nd
                        // burst iteration calling `finish_fast_path_rx_burst()` and
                        // evicting all 32 slots into `pending_fast_rx` + `delack_ring`.
                        if received == cap {
                            report.more_work = true;
                        }
                        break;
                    }
                    if received < cap {
                        break;
                    }
                    continue;
                }
                if cap >= 2 {
                    match self.io.rx_next_batch_hint(cap) {
                        None => break,
                        Some(run) if run >= 2 => {
                            let received =
                                self.drive_rx_burst(now, run, &mut receive_work, report)?;
                            if received == 0 {
                                break;
                            }
                            continue;
                        }
                        Some(_) => {}
                    }
                }
            }
            if ETHERNET
                && let Some(local_mac) = borrowed_mac
                && !self.endpoint.has_output_reservations()
                && !(FAST_PATH && self.has_active_fast_path_flows())
            {
                let borrowed = self
                    .io
                    .consume_unannotated_frame_with_rss(|bytes, checksum, rss_hash| {
                        let Some((header, ip)) = bytes.split_first_chunk::<14>() else {
                            return false;
                        };
                        if header[..6] != local_mac {
                            return false;
                        }
                        if header[12..] == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes() {
                            let Some(tcp) = ntcp_ip::PlainTcp::parse_header_only(ip) else {
                                return false;
                            };
                            if has_inlet
                                && !plain_tcp_owned_by_member(
                                    self.flows.as_ref(),
                                    rss_hash_trusted,
                                    rss_hash,
                                    tcp,
                                )
                            {
                                return false;
                            }
                            let metadata = ntcp::RxPacketMetadata {
                                tcp_checksum_verified: checksum == RxChecksum::Good,
                                ..Default::default()
                            };
                            let tp = tcp.payload();
                            let result = if let Some(h) = rss_hash
                                && h != 0
                                && self.config.tcp.dscp == 0
                                && tp.len() >= 20
                                && (tp[13] & 0x02) == 0
                            {
                                self.host
                                    .admit_plain_tcp(&self.endpoint, self.ingress, now, tcp, metadata)
                                    .and_then(|()| {
                                        let (src, dst) = tcp.addresses();
                                        let disp = self
                                            .endpoint
                                            .input_ipv4_tcp_with_hash(
                                                now,
                                                src,
                                                dst,
                                                tcp.traffic_class(),
                                                h,
                                                tp,
                                                None,
                                                metadata,
                                            )
                                            .map_err(ntcp_host::Error::from)?;
                                        self.host.take_endpoint_progress(&mut self.endpoint);
                                        Ok(disp)
                                    })
                            } else {
                                self.host.receive_plain_tcp(
                                    &mut self.endpoint,
                                    self.ingress,
                                    now,
                                    tcp,
                                    &mut None,
                                    metadata,
                                    self.config.tcp.dscp,
                                )
                            };
                            if let Err(error) = result {
                                Self::record_input_failure(
                                    &mut self.endpoint,
                                    &mut self.host,
                                    &mut self.rx_recorded,
                                    &mut self.drops,
                                    self.now,
                                    &error.into(),
                                    ip,
                                );
                            }
                            return true;
                        }
                        if !has_inlet
                            && header[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes()
                            && let Some(tcp6) = ntcp_ip6::PlainTcp6::parse_header_only(ip)
                        {
                            let metadata = ntcp::RxPacketMetadata {
                                tcp_checksum_verified: checksum == RxChecksum::Good,
                                ..Default::default()
                            };
                            if let Err(error) = self.host.receive_plain_tcp6(
                                &mut self.endpoint,
                                self.ingress,
                                now,
                                tcp6,
                                &mut None,
                                metadata,
                                self.config.tcp.dscp,
                            ) {
                                Self::record_input_failure(
                                    &mut self.endpoint,
                                    &mut self.host,
                                    &mut self.rx_recorded,
                                    &mut self.drops,
                                    self.now,
                                    &error.into(),
                                    ip,
                                );
                            }
                            return true;
                        }
                        false
                    });
                match borrowed {
                    // Observed empty: the receive below would poll it again.
                    BorrowedFrame::Empty => break,
                    BorrowedFrame::Consumed => {
                        receive_work += 1;
                        report.received += 1;
                        continue;
                    }
                    BorrowedFrame::Deferred => {}
                }
            }
            let mut arrival = None;
            let received = self.receive_packet(rx, &mut arrival, &mut rx_meta);
            let packet = match received {
                Ok(true) => &rx_meta,
                Ok(false) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                    ) =>
                {
                    self.drop_received(DropReason::DevHdr, &[]);
                    receive_work += 1;
                    continue;
                }
                Err(e) => return Err(Error::Backend(e)),
            };
            receive_work += 1;
            report.received += 1;
            #[allow(unsafe_code)]
            let bytes: &[u8] = match &arrival {
                // SAFETY: an RxFrame's bytes stay valid and unchanged until
                // it is dropped, and neither moving nor trimming it moves or
                // releases them. This one is dropped at the end of this
                // iteration, after the last use of `bytes`; before that it
                // moves only into the Host, which gives it back unless a
                // receive queue holds it (and a queue lets it go only in a
                // later input, read or clear), into `retain`, which keeps it,
                // or into another member's inbox (`hand_off_frame`), after
                // which this iteration reads nothing more. No function this
                // loop calls keeps the slice.
                Some(frame) => unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) },
                None => {
                    if packet.len > rx.len() {
                        return Err(Error::Backend(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "backend returned an invalid packet length",
                        )));
                    }
                    &rx[..packet.len]
                }
            };
            let frame = if ETHERNET {
                let Link::Ethernet { local_mac, .. } = self.config.link else {
                    unreachable!()
                };
                // A complete IPv4/TCP datagram with exact Ethernet bounds
                // proves the link framing and the IP checks together. Under
                // `SharedFlows`, NIC-steered segments owned by this member
                // take the same direct path (deferring bare SYNs, redirected
                // shares, and foreign flows to the handoff path below).
                if !self.endpoint.has_output_reservations()
                    && let Some((header, ip)) = bytes.split_first_chunk::<14>()
                    && header[..6] == local_mac
                {
                    if header[12..] == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes()
                        && let Some(tcp) = ntcp_ip::PlainTcp::parse(ip)
                        && (!has_inlet
                            || plain_tcp_owned_by_member(
                                self.flows.as_ref(),
                                rss_hash_trusted,
                                self.io.last_rx_rss_hash(),
                                tcp,
                            ))
                    {
                        let metadata = self.receive_metadata(packet);
                        let rss_hash = self.io.last_rx_rss_hash().unwrap_or(0);
                        self.deliver_plain_tcp_with_hash(now, tcp, &mut arrival, metadata, rss_hash);
                        continue;
                    }
                    if !has_inlet
                        && header[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes()
                        && let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip)
                    {
                        let metadata = self.receive_metadata(packet);
                        if let Err(error) = self.host.receive_plain_tcp6(
                            &mut self.endpoint,
                            self.ingress,
                            now,
                            tcp6,
                            &mut arrival,
                            metadata,
                            self.config.tcp.dscp,
                        ) {
                            self.input_failed(&error.into(), ip);
                        }
                        continue;
                    }
                }
                match ntcp_ethernet::parse_ethernet_fragment(bytes) {
                    Ok(frame) => {
                        if frame.destination != local_mac {
                            self.drop_received(DropReason::OtherHost, bytes);
                            continue;
                        }
                        frame.payload
                    }
                    Err(error) => {
                        // ARP rides its own EtherType, which the IP parser
                        // refuses.
                        let arp = bytes.get(12..14) == Some(&[0x08, 0x06]);
                        let result = match (arp, self.control.is_empty()) {
                            (true, false) => self.arp_input(bytes),
                            (true, true) => Err(DropReason::ArpInvalid),
                            (false, _) => Err(ntcp_host::ip_drop_reason(error)),
                        };
                        if let Err(reason) = result {
                            self.drop_received(reason, bytes);
                        }
                        continue;
                    }
                }
            } else {
                bytes
            };
            // A member of shared flows hands a packet of another member's
            // flow, or a fragment another member reassembles, to it as it
            // arrived.
            let mut fragment = false;
            let mut syn = None;
            if self.inlet.is_some()
                && let Some(flows) = &self.flows
            {
                let key = flows::key(frame);
                fragment = matches!(key, flows::Key::Fragment { .. });
                let route = flows.elsewhere(key);
                if let Some(owner) = route.to {
                    let handoff = flows::Handoff {
                        timestamps: packet.timestamps,
                        tcp_segment_size: packet.tcp_segment_size,
                        fragment,
                        reassembled: None,
                        syn: matches!(key, flows::Key::Flow { syn: true, .. }),
                        held: route.held,
                    };
                    match arrival.take() {
                        // The frame itself, trimmed to the IP packet.
                        Some(mut moved) => {
                            moved.advance(frame.as_ptr() as usize - moved.as_ptr() as usize);
                            moved.truncate(frame.len());
                            self.hand_off_frame(owner, moved, handoff);
                        }
                        None => self.hand_off(owner, frame, handoff),
                    }
                    continue;
                }
                if let flows::Key::Flow {
                    local,
                    remote,
                    syn: true,
                } = key
                {
                    syn = Some((local, remote, route.held));
                }
            }
            let result = match syn {
                Some((local, remote, held)) => {
                    let syn = Syn {
                        local,
                        remote,
                        held,
                        packet: *packet,
                        reassembled: None,
                    };
                    self.take_syn(syn, frame, |network| {
                        network.input(frame, packet, false, &mut arrival)
                    })
                }
                None => self.input(frame, packet, fragment, &mut arrival),
            };
            if let Err(error) = result {
                self.input_failed(&error, frame);
            }
            drop(arrival);
        }
        if handoffs && receive_work < budget.receive {
            let (taken, more) = self.take_handoffs(budget.receive - receive_work);
            receive_work += taken;
            handoffs = more;
        }
        if receive_work == budget.receive && budget.receive != 0 {
            report.more_work = true;
        }
        if !self.retained.is_empty() || handoffs {
            report.more_work = true;
        }
        Ok(())
    }

    fn drive_egress(&mut self, now: Instant, limit: usize, report: &mut DriveReport) -> Result<()> {
        // Control frames due now take at most half the transmit budget,
        // rounded up, before data, so data cannot starve them nor they data.
        let mut control = 0;
        if self.shared_neighbors {
            let woken;
            (control, woken) = self.shared_output(now, limit.div_ceil(2), true, report)?;
            if woken {
                self.settle_member(now)?;
            }
        } else if !self.control.is_empty() {
            self.service_neighbors(now)?;
            control = self.control_output(now, limit.div_ceil(2), report)?;
        }
        // The Host's ICMP messages, queued by this drive's input or by
        // reassembly expiry, take at most half of what is left, so that
        // neither they nor data starve the other.
        // Only messages this pass leaves behind are sent after data:
        // nothing in between queues one.
        let mut icmp_left = false;
        if self.icmp_due() {
            control +=
                self.drain_icmp_output(now, (limit - control).div_ceil(2), false, report)?;
            icmp_left = self.host.icmp_output_pending() != 0;
        }
        let mut data = 0;
        // Once the endpoint offers nothing and no slot holds a frame to retry,
        // further polls at this instant cannot transmit anything. A held
        // frame is not retried before its wake.
        let mut exhausted = false;
        for _ in control..limit {
            if exhausted && self.tx_pending == 0 || self.tx_held == self.tx.len() {
                break;
            }
            data += 1;
            let index = self.tx_cursor;
            // An endpoint with nothing pending (every reservation free, so no
            // slot holds a frame; no output queued, no stateless reply, no
            // listener cleanup) gives a poll at its clock, `now`, nothing to
            // select or change, and no more work to report: the loop ends as
            // after such a poll.
            if !self.endpoint.has_pending_output() {
                debug_assert!(self.tx_pending == 0 && self.tx_held == 0);
                exhausted = true;
                continue;
            }
            let slot = &self.tx[index];
            let was_pending = slot.pending.is_some();
            let was_held = slot.pending.as_ref().is_some_and(|p| p.held);
            let owner = slot.pending.as_ref().and_then(|p| p.owner);
            let sent = report.transmitted;
            let result = self.transmit_slot(index, control + data < limit, report);
            let slot = &self.tx[index];
            let still_pending = slot.pending.is_some();
            let still_held = slot.pending.as_ref().is_some_and(|p| p.held);
            match (was_pending, still_pending) {
                (false, true) => occupy(&mut self.tx_frames, index),
                (true, false) => {
                    vacate(&mut self.tx_frames, index);
                    self.reservation_released(owner);
                }
                _ => {}
            }
            // Only frames to retry count as pending.
            self.tx_pending += usize::from(still_pending && !still_held);
            self.tx_pending -= usize::from(was_pending && !was_held);
            self.tx_held += usize::from(still_held);
            self.tx_held -= usize::from(was_held);
            // Rotate among outstanding frames for retry fairness. With every
            // slot free, reuse the hot frame buffer until a send blocks.
            if self.tx_pending != 0 || self.tx_held != 0 {
                self.tx_cursor = if index + 1 == self.tx.len() {
                    0
                } else {
                    index + 1
                };
            }
            // A settled retry may release output, so poll again after it.
            let idle = result?;
            // A synchronous submission may also have consumed the next
            // poll of the same, now drained owner. Count that empty turn
            // against the same data budget as an explicit poll.
            if idle && sent != report.transmitted {
                data += 1;
            }
            exhausted = idle || exhausted && was_pending && still_pending;
        }
        // ICMP messages within what data left, then requests for next hops
        // data or ICMP output just began resolving, within what is left.
        if icmp_left {
            control += self.drain_icmp_output(now, limit - control - data, true, report)?;
        }
        if self.shared_neighbors {
            self.shared_output(now, limit - control - data, false, report)?;
        } else if !self.control.is_empty() {
            self.control_output(now, limit - control - data, report)?;
        }
        Ok(())
    }
    // An ARP frame addressed to this port or to broadcast, for the Host's
    // ARP; frames to other stations are not this port's to learn from.
    fn arp_input(&mut self, bytes: &[u8]) -> core::result::Result<(), DropReason> {
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            return Err(DropReason::UnhandledProto);
        };
        let frame = ntcp_ethernet::parse_ethernet_arp(bytes).map_err(|_| DropReason::ArpInvalid)?;
        if frame.destination != local_mac && frame.destination != ntcp_ethernet::BROADCAST {
            return Err(DropReason::OtherHost);
        }
        self.counters.arp_received += 1;
        let taken = self
            .host
            .receive_arp(self.ingress, self.now, frame.payload)
            .is_ok();
        self.arp_input |= taken;
        if taken {
            Ok(())
        } else {
            Err(DropReason::ArpInvalid)
        }
    }
    // ARP's due timers, then held frames whose resolution ended.
    fn service_neighbors(&mut self, now: Instant) -> Result<()> {
        let due = self
            .host
            .next_neighbor_deadline()
            .is_some_and(|at| at <= now);
        if due {
            self.host.service_neighbors(now);
        }
        // A resolution ends only on ARP input or a timer. Its wakes are
        // taken then even when no frame is held: the held records of
        // frames given up meanwhile must not keep their slots in the held
        // table, which would refuse every later resolution.
        if self.tx_held == 0 && !due && !std::mem::take(&mut self.arp_input) {
            return Ok(());
        }
        self.arp_input = false;
        self.release_resolved()
    }
    // A member's share of its port's housekeeping: when the shared table has
    // work due and no other member holds it, the port's timers (`timers`)
    // and up to `limit` due ARP frames, sent on this queue through the
    // control slot as `control_output` sends them; returns how many were
    // tried, and whether the member has wakes to settle (`settle_member`),
    // read through the same lookup of the member. A member that finds the
    // table held skips it: the holder is doing the work, or the next drive
    // of any member will.
    #[inline]
    fn shared_output(
        &mut self,
        now: Instant,
        limit: usize,
        timers: bool,
        report: &mut DriveReport,
    ) -> Result<(usize, bool)> {
        // Nothing due on the table: no frame to try, only the member's time
        // to move and its wake to read, which its probe does without the
        // Host.
        if let Some(woken) = self.member_probe.as_ref().and_then(|p| p.idle(now)) {
            return Ok((0, woken));
        }
        self.shared_housekeeping(now, limit, timers, report)
    }

    #[inline(never)]
    fn shared_housekeeping(
        &mut self,
        now: Instant,
        limit: usize,
        timers: bool,
        report: &mut DriveReport,
    ) -> Result<(usize, bool)> {
        let Self {
            host,
            io,
            control,
            counters,
            tx_submitted,
            tcp_delta,
            ..
        } = self;
        let Some(member) = super::shared::member(host) else {
            return Ok((0, false));
        };
        let (mut sent, mut blocked, mut failure) = (0, false, None);
        let used = member.housekeep(now, limit, timers, |frame| {
            use ntcp_arp::ControlOutcome;
            if frame.encode(control).is_err() {
                return ControlOutcome::Failed;
            }
            match io.transmit(control) {
                Ok(TxOutcome::Submitted) => {
                    sent += 1;
                    ControlOutcome::Submitted
                }
                Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                    blocked = true;
                    ControlOutcome::Blocked
                }
                Err(error) => {
                    failure = Some(error);
                    ControlOutcome::Uncertain
                }
            }
        });
        report.transmitted += sent;
        counters.arp_sent += sent as u64;
        count_non_tcp_frames(tx_submitted, tcp_delta, sent as u64);
        if blocked {
            report.tx_blocked = true;
            counters.backend_backpressure += 1;
        }
        if let Some(error) = failure {
            return Err(Error::Backend(error));
        }
        Ok((used.unwrap_or(0), member.woken()))
    }
    // A woken member's wakes: the neighbors the port lost are reported to
    // its Host, and its held frames whose resolution ended are released.
    fn settle_member(&mut self, now: Instant) -> Result<()> {
        self.host.service_neighbors(now);
        self.release_resolved()?;
        if let Some(member) = super::shared::member(&mut self.host) {
            member.settled();
        }
        Ok(())
    }
    // Whether the Host's ICMP output has work: messages queued, or storage
    // charged other than it holds. On every drive of a TCP-only network it
    // has none, and this is two loads and compares, inline.
    #[inline(always)]
    fn icmp_due(&self) -> bool {
        self.host.icmp_output_pending() != 0 || self.host.icmp_memory() != self.icmp_charge
    }
    // Up to `limit` of the Host's queued ICMP messages, each through the
    // backend as one frame per packet (a message beyond the path's size is
    // fragmented by the Host); returns how many messages were tried. A
    // message the backend has no room for stays queued for the next drive;
    // one with no route or path left, or refused, is consumed unsent and
    // counted by the Host. In the drive's `last` pass, messages left for
    // want of budget are more work. Then the Host's ICMP storage is charged
    // again, as it changed with this drive's input and output.
    #[inline(never)]
    fn drain_icmp_output(
        &mut self,
        now: Instant,
        limit: usize,
        last: bool,
        report: &mut DriveReport,
    ) -> Result<usize> {
        let mut used = 0;
        while used < limit && self.host.icmp_output_pending() != 0 {
            used += 1;
            let Self {
                host,
                io,
                config,
                icmp_packet,
                icmp_frame,
                ..
            } = self;
            let (mut sent, mut blocked, mut failure) = (0, false, None);
            let result = host.icmp_output(now, icmp_packet, |egress, packet| {
                // An Ethernet frame is padded to its 60-octet minimum.
                let len = match config.link {
                    Link::Ip => packet.len(),
                    Link::Ethernet { .. } => (14 + packet.len()).max(60),
                };
                let Some(frame) = icmp_frame.get_mut(..len) else {
                    return BackendOutcome::NotSubmitted;
                };
                let frame = if let Link::Ethernet {
                    local_mac,
                    next_hop,
                } = config.link
                {
                    // An ARP-resolved next hop's MAC, which the Host
                    // resolved before submitting, or the fixed one.
                    let destination = match (egress.link_layer, next_hop) {
                        (Some(mac), _) | (None, EthernetNextHop::Fixed(mac)) => mac,
                        (None, EthernetNextHop::Arp { .. }) => {
                            return BackendOutcome::NotSubmitted;
                        }
                    };
                    frame[..6].copy_from_slice(&destination);
                    frame[6..12].copy_from_slice(&local_mac);
                    let ethertype: u16 = if packet[0] >> 4 == 4 { 0x0800 } else { 0x86dd };
                    frame[12..14].copy_from_slice(&ethertype.to_be_bytes());
                    frame[14..14 + packet.len()].copy_from_slice(packet);
                    frame[14 + packet.len()..].fill(0);
                    &*frame
                } else {
                    frame.copy_from_slice(packet);
                    &*frame
                };
                match io.transmit(frame) {
                    Ok(TxOutcome::Submitted) => {
                        sent += 1;
                        BackendOutcome::Submitted
                    }
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                        blocked = true;
                        BackendOutcome::WouldBlock
                    }
                    Err(error) => {
                        failure = Some(error);
                        BackendOutcome::Unknown
                    }
                }
            });
            report.transmitted += sent;
            count_non_tcp_frames(&mut self.tx_submitted, &mut self.tcp_delta, sent as u64);
            if let Some(error) = failure {
                return Err(Error::Backend(error));
            }
            if blocked {
                report.tx_blocked = true;
                self.counters.backend_backpressure += 1;
                break;
            }
            // Every queued message waits for its next hop's resolution,
            // which ARP's wake brings to a later drive. Otherwise it was
            // sent, or consumed unsent (counted by the Host).
            if let Ok(None | Some(BackendOutcome::WouldBlock)) = result {
                break;
            }
        }
        if last && used == limit && self.host.icmp_output_pending() != 0 {
            report.more_work = true;
        }
        let charge = self.host.icmp_memory();
        if charge != self.icmp_charge {
            self.icmp_charge = charge;
            self.endpoint.set_embedding_charge(charge);
        }
        Ok(used)
    }
    // Up to `limit` due ARP control frames (replies, requests, probes)
    // through their own slot; returns how many were tried.
    //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
    //# ?Is the opcode ares_op$REQUEST?  (NOW look at the opcode!!)
    //# Yes:
    //# Swap hardware and protocol fields, putting the local
    //# hardware and protocol addresses in the sender fields.
    //# Set the ar$op field to ares_op$REPLY
    //# Send the packet to the (new) target hardware address on
    //# the same hardware on which the request was received.
    //
    // A reply leaves through this port, the one its request arrived on, to
    // the requester's hardware address.
    //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
    //# It then causes
    //# this packet to be broadcast to all stations on the Ethernet cable
    //# originally determined by the routing mechanism.
    //
    // A request for a next hop this port resolves leaves through it to the
    // broadcast address.
    //= https://www.rfc-editor.org/rfc/rfc826#name-abstract
    //# After a suitable time, the daemon considers removing an entry.
    //# It first sends (with a small number of retransmissions if needed)
    //# an address resolution packet with opcode REQUEST directly to the
    //# Ethernet address in the table.  If a REPLY is not seen in a short
    //# amount of time, the entry is deleted.  The request is sent
    //# directly so as not to bother every station on the Ethernet.
    //
    // The Host's unicast probes of an unconfirmed entry leave through this
    // port; the entry is deleted when none is answered.
    fn control_output(
        &mut self,
        now: Instant,
        limit: usize,
        report: &mut DriveReport,
    ) -> Result<usize> {
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            return Ok(0);
        };
        // The tables' next deadline is the earliest time `neighbor_output`
        // has work: a reply queued, or a request or probe due. Reading it
        // costs less than polling them for nothing, which is what every
        // drive finds on a resolved link.
        if self.host.next_neighbor_deadline().is_none_or(|at| at > now) {
            return Ok(0);
        }
        let link = self.ingress.link();
        let mut used = 0;
        while used < limit {
            let Some(transmit) = self
                .host
                .neighbor_output(link, now, &mut self.control[14..])?
            else {
                break;
            };
            used += 1;
            let end = 14 + transmit.len;
            self.control[..6].copy_from_slice(&transmit.destination);
            self.control[6..12].copy_from_slice(&local_mac);
            self.control[12..14].copy_from_slice(&transmit.ethertype.to_be_bytes());
            self.control[end..].fill(0);
            let mut failure = None;
            let outcome = match self.io.transmit(&self.control) {
                Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
                Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
                Err(error) => {
                    failure = Some(error);
                    BackendOutcome::Unknown
                }
            };
            self.host
                .complete_neighbor_output(transmit.ticket, outcome, now)?;
            match outcome {
                BackendOutcome::Submitted => {
                    report.transmitted += 1;
                    self.counters.arp_sent += 1;
                    count_non_tcp_frames(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                }
                BackendOutcome::WouldBlock => {
                    report.tx_blocked = true;
                    self.counters.backend_backpressure += 1;
                    break;
                }
                _ => return Err(Error::Backend(failure.unwrap())),
            }
        }
        Ok(used)
    }
    // Held frames whose resolution ended. A resolved one is retried by the
    // transmit loop, which resolves it again. A failed one was certainly
    // never submitted: as ntcp-socket does for Neighbor Discovery, the
    // Endpoint records the Address Unreachable advice as the connection's
    // soft error, accounts a fresh data segment as sent and lost (Linux's
    // neighbour queue drop, NEIGH_FAILED), for TLP, RACK or the RTO to
    // repair, and withdraws other retransmittable output without a
    // departure, retried on its own clock no earlier than the RTO
    // (`Endpoint::discard_unsubmitted`).
    fn release_resolved(&mut self) -> Result<()> {
        while let Some(wake) = self.host.neighbor_wake() {
            let (attempt, advice) = match wake {
                NeighborWake::Retry { attempt, .. } => (attempt, None),
                NeighborWake::Unreachable {
                    attempt, advice, ..
                } => (attempt, Some(advice)),
            };
            // A frame given up meanwhile (its connection aborted) is gone.
            let Some(index) = self.tx_frames.iter().copied().find(|&i| {
                self.tx[i]
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.held && p.attempt == attempt)
            }) else {
                continue;
            };
            self.tx_held -= 1;
            let slot = &mut self.tx[index];
            match advice {
                None => {
                    slot.pending.as_mut().unwrap().held = false;
                    self.tx_pending += 1;
                }
                Some(advice) => {
                    let owner = slot.pending.take().unwrap().owner;
                    vacate(&mut self.tx_frames, index);
                    self.reservation_released(owner);
                    let error = match advice {
                        Advice::NetworkError(error) => Some(error),
                        Advice::PacketTooBig { .. } => None,
                    };
                    self.endpoint.discard_unsubmitted(
                        self.now,
                        attempt,
                        error,
                        DropReason::NeighFailed,
                    )?;
                }
            }
        }
        Ok(())
    }
    fn receive_metadata(&mut self, packet: &ReceivedPacket) -> ntcp::RxPacketMetadata {
        // Only the device's Good is trusted (Linux's CHECKSUM_UNNECESSARY);
        // Bad and Unknown are verified in software. The Host takes it back
        // from a datagram that is not the packet as it arrived.
        let tcp_checksum_verified = packet.l4_checksum == RxChecksum::Good;
        if self.config.rx_timestamp_ranges == 0 {
            return ntcp::RxPacketMetadata {
                tcp_segment_size: packet.tcp_segment_size,
                tcp_checksum_verified,
                ..Default::default()
            };
        }
        ntcp::RxPacketMetadata {
            timestamps: ntcp::RxPacketTimestamps {
                software: packet
                    .timestamps
                    .software
                    .and_then(|stamp| self.receive_stamp(stamp)),
                hardware: packet
                    .timestamps
                    .hardware
                    .and_then(|stamp| self.receive_stamp(stamp)),
            },
            tcp_segment_size: packet.tcp_segment_size,
            tcp_checksum_verified,
        }
    }
    fn receive_stamp(&mut self, packet: PacketTimestamp) -> Option<ntcp::RxTimestamp> {
        let clock = match (packet.clock.domain, packet.clock.unit) {
            (ClockDomain::Realtime, TimestampUnit::Nanoseconds) => {
                TimestampClock::RealtimeNanoseconds
            }
            (ClockDomain::Device(_), unit) => {
                let identity = if let Some((id, _)) =
                    self.backend_clocks.iter().find(|(_, c)| *c == packet.clock)
                {
                    *id
                } else {
                    if self.backend_clocks.len() == self.config.timestamp_clock_capacity {
                        self.counters.timestamp_metadata_lost += 1;
                        return None;
                    }
                    let Ok(id) =
                        NEXT_INSTANCE
                            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                    else {
                        self.counters.timestamp_metadata_lost += 1;
                        return None;
                    };
                    self.backend_clocks.push((id, packet.clock));
                    id
                };
                TimestampClock::DeviceTicks {
                    identity,
                    units_per_second: match unit {
                        TimestampUnit::Nanoseconds => Some(1_000_000_000),
                        TimestampUnit::RawTicks { .. } => None,
                    },
                }
            }
            _ => {
                self.counters.timestamp_metadata_lost += 1;
                return None;
            }
        };
        Some(ntcp::RxTimestamp {
            value: packet.value,
            clock,
        })
    }
    // The next received packet, and in `arrival` the frame it is in on a
    // backend whose frames are held by reference (`PacketIo::
    // rx_frame_budget`); a copying backend's receive is called as it was,
    // with nothing else on its path.
    // Its metadata is put in `metadata`: false when none arrived.
    #[inline(always)]
    fn receive_packet(
        &mut self,
        rx: &mut [u8],
        arrival: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        match self.frame_threshold {
            None => match self.io.receive_with_metadata(rx) {
                Ok(Some(packet)) => {
                    *metadata = packet;
                    Ok(true)
                }
                Ok(None) => Ok(false),
                Err(error) => Err(error),
            },
            Some(threshold) => self.receive_held(rx, threshold, arrival, metadata),
        }
    }
    // The next received frame of a backend whose frames are held by
    // reference: its own frame while fewer than ¾ of its budget
    // (`threshold`) are out, a heap copy past that, so that a reader that
    // stops cannot take the pool the device receives into (Linux's
    // page_pool falls back to the page allocator).
    #[inline(never)]
    fn receive_held(
        &mut self,
        rx: &mut [u8],
        threshold: usize,
        arrival: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        // Received in place: the metadata is over 128 bytes, and moving it
        // out in a result would cost a memcpy call on every receive. The
        // frame is put in `arrival` itself.
        if !self.io.receive_frame_into(rx, arrival, metadata)? {
            return Ok(false);
        }
        let Some(frame) = arrival else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backend returned no frame",
            ));
        };
        // The backend copied it already (a scatter chain, an attached
        // external buffer), or the budget is spent. Then the connections'
        // backend frames are copied into heap frames until half the budget
        // is out (`Endpoint::collapse_device_frames`), so that readers that
        // stop do not keep every later arrival from being held; what it
        // cannot bring below ¾ is copied on arrival.
        // The count is read only once the frames received since its last
        // read could have taken it past ¾: each receive hands out at most
        // one frame (`PacketIo::rx_frames_outstanding`), so until then it
        // is known to be within.
        self.enforce_frame_budget_with_threshold(frame, threshold);
        Ok(true)
    }

    #[inline]
    pub(crate) fn enforce_frame_budget(&mut self, frame: &mut RxFrame) {
        match self.frame_threshold {
            None => {
                if !frame.is_heap() {
                    *frame = RxFrame::copy_from_slice(frame);
                }
            }
            Some(threshold) => self.enforce_frame_budget_with_threshold(frame, threshold),
        }
    }

    #[inline]
    fn enforce_frame_budget_with_threshold(&mut self, frame: &mut RxFrame, threshold: usize) {
        if frame.is_heap() {
            self.counters.rx_frames_copied += 1;
        } else if self.frame_slack != 0 {
            self.frame_slack -= 1;
        } else if let Some(mut out) = self.io.rx_frames_outstanding() {
            if out > threshold {
                let collapsed = self
                    .endpoint
                    .collapse_device_frames(out - self.frame_target);
                self.counters.rx_frames_collapsed += collapsed as u64;
                out = self.io.rx_frames_outstanding().unwrap_or(0);
                if out > threshold {
                    *frame = RxFrame::copy_from_slice(frame);
                    self.counters.rx_frames_copied += 1;
                }
            }
            self.frame_slack = threshold.saturating_sub(out);
        }
    }

    #[inline(always)]
    fn deliver_plain_tcp_with_hash(
        &mut self,
        now: Instant,
        tcp: ntcp_ip::PlainTcp<'_>,
        arrival: &mut Option<RxFrame>,
        metadata: ntcp::RxPacketMetadata,
        rss_hash: u32,
    ) {
        if self.has_fast_path_drive_work() {
            core::hint::cold_path();
            if self.fast_path_sync_or_drop_cold_tcp(tcp, rss_hash) {
                let _ = arrival.take();
                return;
            }
        }
        let tp = tcp.payload();
        let result = if rss_hash != 0
            && self.config.tcp.dscp == 0
            && tp.len() >= 20
            && (tp[13] & 0x02) == 0
        {
            self.host
                .admit_plain_tcp(&self.endpoint, self.ingress, now, tcp, metadata)
                .and_then(|()| {
                    let (src, dst) = tcp.addresses();
                    let disp = self
                        .endpoint
                        .input_ipv4_tcp_with_hash(
                            now,
                            src,
                            dst,
                            tcp.traffic_class(),
                            rss_hash,
                            tp,
                            Some(arrival),
                            metadata,
                        )
                        .map_err(ntcp_host::Error::from)?;
                    self.host.take_endpoint_progress(&mut self.endpoint);
                    Ok(disp)
                })
        } else {
            self.host.receive_plain_tcp(
                &mut self.endpoint,
                self.ingress,
                now,
                tcp,
                arrival,
                metadata,
                self.config.tcp.dscp,
            )
        };
        if let Err(error) = result {
            self.input_failed(&error.into(), tcp.bytes());
        }
    }

    /// Burst RX driver for `Network::drive` on burst-capable backends (e.g., DPDK):
    /// coalesces consecutive same-flow segments through `Endpoint::input_batch`
    /// (SW TCP GRO + pure-ACK compression), handles single pure ACKs without
    /// `RxFrame` promotion, and preserves HW LRO / `PlainTcp6` / `SharedFlows`.
    #[inline(never)]
    pub(crate) fn drive_rx_burst(
        &mut self,
        now: Instant,
        cap: usize,
        receive_work: &mut usize,
        report: &mut DriveReport,
    ) -> Result<usize> {
        let mut slots = [RxBurstSlot::default(); RX_BURST_MAX];
        let received = match self.io.receive_rx_burst(&mut slots[..cap]) {
            Ok(0) => return Ok(0),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(0),
            Err(e) => return Err(Error::Backend(e)),
        };
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            self.io.release_rx_burst(received);
            return Ok(0);
        };
        let has_inlet = self.inlet.is_some();
        let rss_hash_trusted = self.rss_hash_trusted;
        let result = (|| -> Result<()> {
            let mut i = 0usize;
            while i < received {
                if i + 1 < received && burst_pair_may_batch(slots[i], slots[i + 1]) {
                    let check_fast_path_conn = self.has_fast_path_drive_work();
                    let consumed =
                        self.deliver_burst_slow_run(&slots[..received], i, now, check_fast_path_conn)?;
                    if consumed != 0 {
                        *receive_work += consumed;
                        report.received += consumed;
                        i += consumed;
                        continue;
                    }
                }
                let slot = slots[i];
                *receive_work += 1;
                report.received += 1;
                i += 1;

                // Single direct pure ACK: process in-place with zero RxFrame promotion.
                if !slot.data.is_null() && !self.endpoint.has_output_reservations() {
                    #[allow(unsafe_code)]
                    // SAFETY: `slot.data` owns `slot.len` initialized frame bytes
                    // valid until `release_rx_burst` below.
                    let bytes =
                        unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                    if let Some((header, ip)) = bytes.split_first_chunk::<14>()
                        && header[..6] == local_mac
                    {
                        if header[12..] == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes()
                            && let Some(tcp) = ntcp_ip::PlainTcp::parse_header_only(ip)
                            && (!has_inlet
                                || plain_tcp_owned_by_member(
                                    self.flows.as_ref(),
                                    rss_hash_trusted,
                                    (slot.rss_hash != 0).then_some(slot.rss_hash),
                                    tcp,
                                ))
                        {
                            let metadata = ntcp::RxPacketMetadata {
                                tcp_checksum_verified: slot.l4_good,
                                ..Default::default()
                            };
                            self.deliver_plain_tcp_with_hash(
                                now,
                                tcp,
                                &mut None,
                                metadata,
                                slot.rss_hash,
                            );
                            continue;
                        }
                        if !has_inlet
                            && header[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes()
                            && let Some(tcp6) = ntcp_ip6::PlainTcp6::parse_header_only(ip)
                        {
                            let metadata = ntcp::RxPacketMetadata {
                                tcp_checksum_verified: slot.l4_good,
                                ..Default::default()
                            };
                            if let Err(error) = self.host.receive_plain_tcp6(
                                &mut self.endpoint,
                                self.ingress,
                                now,
                                tcp6,
                                &mut None,
                                metadata,
                                self.config.tcp.dscp,
                            ) {
                                self.input_failed(&error.into(), ip);
                            }
                            continue;
                        }
                    }
                }

                // General packet (single data segment, SYN, LRO scatter, ARP, ICMP, foreign flow).
                let (mut frame, mut packet) =
                    match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
                        Ok(Some(pair)) => pair,
                        Ok(None) => continue,
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                            ) =>
                        {
                            self.drop_received(DropReason::DevHdr, &[]);
                            continue;
                        }
                        Err(e) => return Err(Error::Backend(e)),
                    };
                self.enforce_frame_budget(&mut frame);
                if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
                    packet.l4_checksum = RxChecksum::Good;
                }
                let mut arrival = Some(frame);
                self.deliver_promoted_frame(now, &packet, &mut arrival)?;
            }
            Ok(())
        })();
        self.io.release_rx_burst(received);
        result?;
        Ok(received)
    }

    /// Detect and deliver a run of `>= 2` consecutive same-flow IPv4/IPv6
    /// pure-ACK or contiguous SW-GRO data segments starting at `slots[start]`
    /// through `Endpoint::input_batch` + `Host::take_endpoint_progress`.
    ///
    /// Returns `Ok(0)` when `slots[start]` was neither promoted nor delivered
    /// and should be handled individually. Any nonzero return `k` certifies
    /// that `slots[start..start + k]` have already been consumed (delivered,
    /// promoted and dropped, or freed on promotion error) and MUST NOT be
    /// dereferenced or re-promoted by the caller.
    #[inline]
    fn flush_input_batch(&mut self, now: Instant, batch: &mut [ntcp::BatchSegment<'_>]) {
        if batch.is_empty() {
            return;
        }
        if let Err(error) = self.endpoint.input_batch(now, batch) {
            self.input_failed(&Error::Tcp(error), &[]);
        }
        self.host.take_endpoint_progress(&mut self.endpoint);
    }

    #[inline(never)]
    pub(crate) fn deliver_burst_slow_run(
        &mut self,
        slots: &[RxBurstSlot],
        start: usize,
        now: Instant,
        check_fast_path: bool,
    ) -> Result<usize> {
        if start + 1 >= slots.len()
            || self.endpoint.has_output_reservations()
            || self.config.rx_timestamp_ranges != 0
            || self.config.tcp.dscp != 0
        {
            return Ok(0);
        }
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            return Ok(0);
        };
        let slot0 = slots[start];
        let slot1 = slots[start + 1];
        if slot0.data.is_null() || slot1.data.is_null() {
            return Ok(0);
        }
        #[allow(unsafe_code)]
        // SAFETY: active burst slots point to initialized frame bytes until `release_rx_burst`.
        let frame0 = unsafe { core::slice::from_raw_parts(slot0.data, usize::from(slot0.len)) };
        let Some((eth0, ip0)) = frame0.split_first_chunk::<14>() else {
            return Ok(0);
        };
        if eth0[..6] != local_mac {
            return Ok(0);
        }
        let has_inlet = self.inlet.is_some();
        let rss_hash_trusted = self.rss_hash_trusted;

        // --- IPv4 runs ---
        if eth0[12..] == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes() {
            // Check whether slot0 starts a pure-ACK run OR a contiguous SW GRO data run.
            if let Some(tcp0) = ntcp_ip::PlainTcp::parse_header_only(ip0) {
                let tp0 = tcp0.payload();
                if tp0.len() < 20 || (tp0[13] & 0x02) != 0 {
                    return Ok(0);
                }
                if has_inlet
                    && !plain_tcp_owned_by_member(
                        self.flows.as_ref(),
                        rss_hash_trusted,
                        (slot0.rss_hash != 0).then_some(slot0.rss_hash),
                        tcp0,
                    )
                {
                    return Ok(0);
                }
                let (src0, dst0) = tcp0.addresses();
                let ports0 = [tp0[0], tp0[1], tp0[2], tp0[3]];
                if check_fast_path && self.fast_path_flow_is_fast_or_live(src0, ports0, slot0) {
                    return Ok(0);
                }

                let mut batch = BatchSegments::new();
                for &slot in &slots[start..] {
                    if slot.data.is_null() {
                        break;
                    }
                    #[allow(unsafe_code)]
                    let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                    let Some((eth, ip)) = f.split_first_chunk::<14>() else {
                        break;
                    };
                    if eth[..6] != local_mac
                        || eth[12..] != ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes()
                    {
                        break;
                    }
                    let Some(tcp) = ntcp_ip::PlainTcp::parse_header_only(ip) else {
                        break;
                    };
                    let tp = tcp.payload();
                    if tp.len() < 20 || (tp[13] & 0x02) != 0 {
                        break;
                    }
                    if tcp.addresses() != (src0, dst0) || tp[..4] != ports0 {
                        break;
                    }
                    if has_inlet
                        && !plain_tcp_owned_by_member(
                            self.flows.as_ref(),
                            rss_hash_trusted,
                            (slot.rss_hash != 0).then_some(slot.rss_hash),
                            tcp,
                        )
                    {
                        break;
                    }
                    let metadata = ntcp::RxPacketMetadata {
                        tcp_checksum_verified: slot.l4_good,
                        ..Default::default()
                    };
                    if self
                        .host
                        .admit_plain_tcp(&self.endpoint, self.ingress, now, tcp, metadata)
                        .is_err()
                    {
                        break;
                    }
                    batch.push(ntcp::BatchSegment {
                        ip: tcp.ip(),
                        traffic_class: tcp.traffic_class(),
                        tcp: tp,
                        metadata,
                        backing: None,
                        rss_hash: slot.rss_hash,
                    });
                }
                let count = batch.len();
                if count < 2 {
                    return Ok(0);
                }
                self.flush_input_batch(now, batch.as_mut_slice());
                return Ok(count);
            }

            // Contiguous SW GRO data run (IPv4).
            let Some(seg0) = crate::gro::parse_gro_candidate(frame0, local_mac) else {
                return Ok(0);
            };
            if seg0.psh {
                return Ok(0);
            }
            if has_inlet
                && let Some(tcp0) = ntcp_ip::PlainTcp::parse(ip0)
                && !plain_tcp_owned_by_member(
                    self.flows.as_ref(),
                    rss_hash_trusted,
                    (slot0.rss_hash != 0).then_some(slot0.rss_hash),
                    tcp0,
                )
            {
                return Ok(0);
            }
            let ports0 = [ip0[20], ip0[21], ip0[22], ip0[23]];
            if check_fast_path && self.fast_path_flow_is_fast_or_live(seg0.flow.src_ip, ports0, slot0) {
                return Ok(0);
            }

            let mut run_len = 1usize;
            let mut next_seq = seg0.seq.wrapping_add(u32::from(seg0.payload_len));
            let mut prev_ts = seg0.ts_val;
            let mut total_bytes = usize::from(seg0.payload_len);
            for &slot in &slots[start + 1..] {
                if slot.data.is_null() {
                    break;
                }
                #[allow(unsafe_code)]
                let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let Some(seg) = crate::gro::parse_gro_candidate(f, local_mac) else {
                    break;
                };
                if seg.flow != seg0.flow
                    || seg.seq != next_seq
                    || seg.ack != seg0.ack
                    || seg.window != seg0.window
                    || seg.ts_ecr != seg0.ts_ecr
                    || seg.ts_val.wrapping_sub(prev_ts) >= (1u32 << 31)
                    || seg.payload_len > seg0.payload_len
                    || total_bytes + usize::from(seg.payload_len) > crate::gro::GRO_MAX_RUN_BYTES
                {
                    break;
                }
                if has_inlet
                    && let Some((_, ip)) = f.split_first_chunk::<14>()
                    && let Some(tcp) = ntcp_ip::PlainTcp::parse(ip)
                    && !plain_tcp_owned_by_member(
                        self.flows.as_ref(),
                        rss_hash_trusted,
                        (slot.rss_hash != 0).then_some(slot.rss_hash),
                        tcp,
                    )
                {
                    break;
                }
                run_len += 1;
                next_seq = next_seq.wrapping_add(u32::from(seg.payload_len));
                prev_ts = seg.ts_val;
                total_bytes += usize::from(seg.payload_len);
                if seg.psh || seg.payload_len < seg0.payload_len {
                    break;
                }
            }
            if run_len < 2 {
                return Ok(0);
            }

            // Promote the run's frames zero-copy and feed directly into `Endpoint::input_batch`.
            let mut batch = BatchSegments::new();
            for &slot in &slots[start..start + run_len] {
                let (mut frame, mut packet) =
                    match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
                        Ok(Some(pair)) => pair,
                        Ok(None) => {
                            let admitted = batch.len();
                            self.flush_input_batch(now, batch.as_mut_slice());
                            return Ok(admitted + 1);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                            ) =>
                        {
                            let admitted = batch.len();
                            self.flush_input_batch(now, batch.as_mut_slice());
                            self.drop_received(DropReason::DevHdr, &[]);
                            return Ok(admitted + 1);
                        }
                        Err(e) => return Err(Error::Backend(e)),
                    };
                self.enforce_frame_budget(&mut frame);
                if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
                    packet.l4_checksum = RxChecksum::Good;
                }
                #[allow(unsafe_code)]
                // SAFETY: `frame` moves into `batch` (`backing: Some(frame)`) below;
                // its underlying buffer never moves or frees while `batch` is live.
                let fbytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
                let Some((_, ip)) = fbytes.split_first_chunk::<14>() else {
                    let admitted = batch.len();
                    self.flush_input_batch(now, batch.as_mut_slice());
                    self.drop_received(DropReason::DevHdr, &[]);
                    return Ok(admitted + 1);
                };
                let Some(tcp) = ntcp_ip::PlainTcp::parse(ip) else {
                    let admitted = batch.len();
                    self.flush_input_batch(now, batch.as_mut_slice());
                    self.drop_received(DropReason::DevHdr, &[]);
                    return Ok(admitted + 1);
                };
                let metadata = self.receive_metadata(&packet);
                if let Err(error) =
                    self.host
                        .admit_plain_tcp(&self.endpoint, self.ingress, now, tcp, metadata)
                {
                    let admitted = batch.len();
                    self.flush_input_batch(now, batch.as_mut_slice());
                    self.input_failed(&error.into(), ip);
                    return Ok(admitted + 1);
                }
                batch.push(ntcp::BatchSegment {
                    ip: tcp.ip(),
                    traffic_class: tcp.traffic_class(),
                    tcp: tcp.payload(),
                    metadata,
                    backing: Some(frame),
                    rss_hash: slot.rss_hash,
                });
            }
            let admitted = batch.len();
            self.flush_input_batch(now, batch.as_mut_slice());
            return Ok(admitted);
        }

        // --- IPv6 runs (when not in IPv4-only SharedFlows) ---
        if !has_inlet && eth0[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes() {
            let Some(tcp6_0) = ntcp_ip6::PlainTcp6::parse(ip0) else {
                return Ok(0);
            };
            let (src6, dst6) = tcp6_0.addresses();
            if src6.segments()[0] & 0xffc0 == 0xfe80 || dst6.segments()[0] & 0xffc0 == 0xfe80 {
                return Ok(0);
            }
            let tp0 = tcp6_0.payload();
            if tp0.len() < 20 || (tp0[13] & 0x02) != 0 {
                return Ok(0);
            }
            let ports0 = [tp0[0], tp0[1], tp0[2], tp0[3]];
            let hdr0 = usize::from(tp0[12] >> 4) * 4;
            if hdr0 < 20 || hdr0 > tp0.len() {
                return Ok(0);
            }
            let pure_ack = tp0.len() == hdr0;
            if !pure_ack && (tp0[13] & 0x08) != 0 {
                return Ok(0);
            }

            let mut run_len = 1usize;
            for &slot in &slots[start + 1..] {
                if slot.data.is_null() {
                    break;
                }
                #[allow(unsafe_code)]
                let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let Some((eth, ip)) = f.split_first_chunk::<14>() else {
                    break;
                };
                if eth[..6] != local_mac
                    || eth[12..] != ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes()
                {
                    break;
                }
                let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip) else {
                    break;
                };
                let tp = tcp6.payload();
                if tp.len() < 20 || (tp[13] & 0x02) != 0 {
                    break;
                }
                if tcp6.addresses() != (src6, dst6) || tp[..4] != ports0 {
                    break;
                }
                let hdr = usize::from(tp[12] >> 4) * 4;
                if hdr < 20 || hdr > tp.len() || (tp.len() == hdr) != pure_ack {
                    break;
                }
                run_len += 1;
                if !pure_ack && (tp[13] & 0x08) != 0 {
                    break;
                }
            }
            if run_len < 2 {
                return Ok(0);
            }

            let mut batch = BatchSegments::new();
            for &slot in &slots[start..start + run_len] {
                if pure_ack {
                    #[allow(unsafe_code)]
                    let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                    let Some((_, ip)) = f.split_first_chunk::<14>() else {
                        break;
                    };
                    let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip) else {
                        break;
                    };
                    let metadata = ntcp::RxPacketMetadata {
                        tcp_checksum_verified: slot.l4_good,
                        ..Default::default()
                    };
                    if self
                        .host
                        .admit_plain_tcp6(&self.endpoint, self.ingress, now, tcp6, metadata)
                        .is_err()
                    {
                        break;
                    }
                    batch.push(ntcp::BatchSegment {
                        ip: tcp6.ip(),
                        traffic_class: tcp6.traffic_class(),
                        tcp: tcp6.payload(),
                        metadata,
                        backing: None,
                        rss_hash: slot.rss_hash,
                    });
                } else {
                    let (mut frame, mut packet) =
                        match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
                            Ok(Some(pair)) => pair,
                            Ok(None) => {
                                let admitted = batch.len();
                                self.flush_input_batch(now, batch.as_mut_slice());
                                return Ok(admitted + 1);
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                                ) =>
                            {
                                let admitted = batch.len();
                                self.flush_input_batch(now, batch.as_mut_slice());
                                self.drop_received(DropReason::DevHdr, &[]);
                                return Ok(admitted + 1);
                            }
                            Err(e) => return Err(Error::Backend(e)),
                        };
                    self.enforce_frame_budget(&mut frame);
                    if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
                        packet.l4_checksum = RxChecksum::Good;
                    }
                    #[allow(unsafe_code)]
                    let fbytes =
                        unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
                    let Some((_, ip)) = fbytes.split_first_chunk::<14>() else {
                        let admitted = batch.len();
                        self.flush_input_batch(now, batch.as_mut_slice());
                        self.drop_received(DropReason::DevHdr, &[]);
                        return Ok(admitted + 1);
                    };
                    let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip) else {
                        let admitted = batch.len();
                        self.flush_input_batch(now, batch.as_mut_slice());
                        self.drop_received(DropReason::DevHdr, &[]);
                        return Ok(admitted + 1);
                    };
                    let metadata = self.receive_metadata(&packet);
                    if let Err(error) =
                        self.host
                            .admit_plain_tcp6(&self.endpoint, self.ingress, now, tcp6, metadata)
                    {
                        let admitted = batch.len();
                        self.flush_input_batch(now, batch.as_mut_slice());
                        self.input_failed(&error.into(), ip);
                        return Ok(admitted + 1);
                    }
                    batch.push(ntcp::BatchSegment {
                        ip: tcp6.ip(),
                        traffic_class: tcp6.traffic_class(),
                        tcp: tcp6.payload(),
                        metadata,
                        backing: Some(frame),
                        rss_hash: slot.rss_hash,
                    });
                }
            }
            let admitted = batch.len();
            if pure_ack && admitted < 2 {
                return Ok(0);
            }
            self.flush_input_batch(now, batch.as_mut_slice());
            return Ok(admitted);
        }

        Ok(0)
    }

    #[inline]
    fn fast_path_flow_is_fast_or_live(
        &self,
        src_ip: std::net::Ipv4Addr,
        wire_ports_be: [u8; 4],
        slot: RxBurstSlot,
    ) -> bool {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return false;
        };
        let key = ntcp::FastPathDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(src_ip.octets()),
            wire_ports: u32::from_be_bytes(wire_ports_be).rotate_left(16),
        };
        let Some(cs) = self
            .endpoint
            .fast_path_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
        else {
            return false;
        };
        let idx = cs as usize;
        if self.endpoint.fast_path_slot_hot(cs).is_some_and(|h| h.fast_ok())
            || fast_path.is_handoff_pending(cs)
            || fast_path.conn_has_pending_tx(cs)
            || fast_path.conn_has_unsent_tx(cs)
            || fast_path.conn_has_chunk_retx(cs)
            || fast_path.has_pending_tx_spill(cs)
            || fast_path.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty())
        {
            return true;
        }
        fast_path.core_to_native
            .get(idx)
            .is_some_and(|cmeta| cmeta.active && self.has_fast_path_rx_slot(cmeta.conn_slot as usize))
    }
    // `fragment`: a member of shared flows keyed the packet as a fragment.
    // `held`: the frame `frame` lies in, if the backend handed one over.
    fn input(
        &mut self,
        frame: &[u8],
        packet: &ReceivedPacket,
        fragment: bool,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        if self.fast_path_burst_active() {
            core::hint::cold_path();
            if self.fast_path_sync_or_drop_cold_ip(frame) {
                let _ = held.take();
                return Ok(());
            }
        }
        let metadata = self.receive_metadata(packet);
        if !fragment
            && self
                .host
                .receive_tcp_frame(
                    &mut self.endpoint,
                    self.ingress,
                    self.now,
                    frame,
                    held,
                    metadata,
                    self.config.tcp.dscp,
                )?
                .is_some()
        {
            return Ok(());
        }
        self.input_non_tcp_or_fragment(frame, packet, fragment, metadata, held)
    }

    #[cold]
    #[inline(never)]
    fn input_non_tcp_or_fragment(
        &mut self,
        frame: &[u8],
        packet: &ReceivedPacket,
        fragment: bool,
        metadata: ntcp::RxPacketMetadata,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let mut completed = std::mem::take(&mut self.completed);
        let result = self.input_non_tcp_or_fragment_with_buf(
            frame,
            packet,
            fragment,
            metadata,
            &mut completed,
            held,
        );
        self.completed = completed;
        result
    }

    fn input_non_tcp_or_fragment_with_buf(
        &mut self,
        frame: &[u8],
        packet: &ReceivedPacket,
        fragment: bool,
        metadata: ntcp::RxPacketMetadata,
        completed: &mut [u8],
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        if !fragment {
            if let Some(processed) = self.host.receive_processed(
                self.ingress,
                self.now,
                frame,
                false,
                completed,
                None,
            )? {
                self.dispatch_processed(processed, metadata, held)?;
            }
            return Ok(());
        }
        let received = self
            .host
            .receive(self.ingress, self.now, frame, false, completed)?;
        let Received::Datagram(datagram) = received else {
            return Ok(());
        };
        // A member of shared flows that completes a datagram on a fragment
        // hands it to the member that owns its flow. Its fragments were
        // keyed by their addresses alone; it is keyed once, here.
        if let Some(flows) = &self.flows {
            let key = flows::key(datagram.bytes());
            let route = flows.elsewhere(key);
            if let Some(owner) = route.to {
                let handoff = flows::Handoff {
                    timestamps: packet.timestamps,
                    tcp_segment_size: packet.tcp_segment_size,
                    fragment: false,
                    reassembled: Some(datagram.envelope()),
                    syn: matches!(key, flows::Key::Flow { syn: true, .. }),
                    held: route.held,
                };
                self.hand_off(owner, datagram.bytes(), handoff);
                return Ok(());
            }
            if let flows::Key::Flow {
                local,
                remote,
                syn: true,
            } = key
            {
                let syn = Syn {
                    local,
                    remote,
                    held: route.held,
                    packet: *packet,
                    reassembled: Some(datagram.envelope()),
                };
                return self.take_syn(syn, datagram.bytes(), |network| {
                    network.dispatch(datagram, metadata, held)
                });
            }
        }
        self.dispatch(datagram, metadata, held)
    }
    // A SYN of a flow this member takes in, `bytes` as it arrived (or the
    // datagram reassembled), which `take` takes in. A member of shared flows hands one it
    // owns, whose port it does not listen on while another member does, to
    // a listening member (`Member::redirect`) unless it has a connection
    // for it, which then takes it as any segment of its own: Linux's
    // reuseport group gives a SYN only to a socket that listens, and its
    // established table goes first. The member that takes a SYN of a flow
    // it holds for its owner keeps track of a connection it opens, so that
    // the flow is its owner's again once the connection is reclaimed, or at
    // once if none opened (`maintain_connections`).
    fn take_syn(
        &mut self,
        syn: Syn,
        bytes: &[u8],
        take: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let Syn { local, remote, .. } = syn;
        let flows = self.flows.as_ref().expect("a member of shared flows");
        if !syn.held && !flows.unheard(local.port()) {
            return take(self);
        }
        let tuple = self.scoped(Tuple {
            local: local.into(),
            remote: remote.into(),
        });
        if !syn.held {
            if self.endpoint.scoped_connection_id(tuple).is_some() {
                return take(self);
            }
            return match flows.redirect(local, remote) {
                flows::Redirect::To(member) => {
                    let handoff = flows::Handoff {
                        timestamps: syn.packet.timestamps,
                        tcp_segment_size: syn.packet.tcp_segment_size,
                        fragment: false,
                        reassembled: syn.reassembled,
                        syn: true,
                        held: true,
                    };
                    self.counters.redirected += 1;
                    self.hand_off(member, bytes, handoff);
                    Ok(())
                }
                flows::Redirect::Full => {
                    self.counters.redirects_dropped += 1;
                    self.drop_ip(DropReason::RedirectTableFull, bytes);
                    self.rx_recorded = true;
                    Err(Error::Capacity)
                }
                flows::Redirect::Nobody => take(self),
            };
        }
        let before = self.endpoint.scoped_connection_id(tuple);
        let result = take(self);
        let after = self.endpoint.scoped_connection_id(tuple);
        let flows = self.flows.as_ref().expect("a member of shared flows");
        // A flow a TIME-WAIT record holds stays the record's until it is
        // due, when a connection that reopened the tuple takes it over
        // (`maintain_time_wait_flows`).
        if let Some(held) = flows.held(local, remote)
            && !self.time_wait_flows.holds(held)
        {
            match (before, after) {
                (None, Some(core)) => self.hold(core, held),
                // A TIME-WAIT connection not yet released gave its tuple to
                // the one this SYN reopened, which holds the flow now.
                (Some(old), Some(core)) if old != core => {
                    if let Some(entry) = self.held_flows.get_mut(old.index())
                        && entry.is_some_and(|(id, _)| id == old)
                    {
                        *entry = None;
                        self.holding -= 1;
                    }
                    self.hold(core, held);
                }
                (None, None) => flows.release(held),
                _ => {}
            }
        }
        result
    }
    // Connection `core` of the endpoint holds `held`, until it is reclaimed.
    fn hold(&mut self, core: ntcp::ConnectionId, held: flows::Held) {
        // An earlier connection of the endpoint's slot, reclaimed in this
        // drive, is not yet looked at: unless `core` reopened its tuple and
        // holds its flow now.
        match self.held_flows[core.index()].replace((core, held)) {
            Some((_, earlier)) if earlier != held => self.reclaimed_flow(earlier),
            Some(_) => {}
            None => self.holding += 1,
        }
    }
    // The flow a reclaimed connection held is its owner's again, unless the
    // connection left a TIME-WAIT record, which holds it while it lasts, so
    // that the flow's later segments still reach it: Linux's timewait socket
    // takes its connection's place in the established hash
    // (inet_twsk_hashdance), and answers the retransmitted FIN its final
    // ACK was lost for. Without room to note it, the record is left to
    // segments that reach this member, as when TIME-WAIT overflows.
    fn reclaimed_flow(&mut self, held: flows::Held) {
        let tuple = self.held_tuple(held);
        if !self
            .time_wait_flows
            .reclaimed(&self.endpoint, self.now, tuple, held)
        {
            self.flows.as_ref().unwrap().release(held);
        }
    }
    fn held_tuple(&self, held: flows::Held) -> ntcp::ScopedTuple {
        let (local, remote) = self.flows.as_ref().unwrap().tuple(held);
        self.scoped(Tuple {
            local: local.into(),
            remote: remote.into(),
        })
    }
    // The flows of TIME-WAIT records that are due. One whose record's timer
    // restarted is due again at the new deadline; one whose tuple a
    // connection reopened is that connection's; any other, its record over
    // (expired, or ended by a RST), is its owner's again.
    fn maintain_time_wait_flows(&mut self) {
        while let Some(due) = self.time_wait_flows.next_due()
            && due <= self.now
        {
            let Reverse((_, key)) = self.time_wait_flows.due.pop().unwrap();
            let held = self.time_wait_flows.held[&key];
            let tuple = self.held_tuple(held);
            if let Some(deadline) = self.endpoint.time_wait_deadline(tuple)
                && deadline > self.now
            {
                self.time_wait_flows.due.push(Reverse((deadline, key)));
                continue;
            }
            self.time_wait_flows.held.remove(&key);
            match self.endpoint.scoped_connection_id(tuple) {
                Some(core) => self.hold(core, held),
                None => self.flows.as_ref().unwrap().release(held),
            }
        }
    }
    // A packet another member of shared flows handed over, taken in as one
    // this queue received: as it arrived, through `input` (a fragment is
    // reassembled here), or as the datagram the sender reassembled, which
    // the Host adopts and processes as if it had reassembled it. Only a
    // datagram completed here is keyed again.
    // `held`: the frame `bytes` lies in, when the sender moved it in.
    fn take_handoff(
        &mut self,
        bytes: &[u8],
        handoff: flows::Handoff,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        // The device's checksum verdict stays with the queue that received
        // the packet: what it hands over is verified here in software.
        let packet = ReceivedPacket {
            len: bytes.len(),
            timestamps: handoff.timestamps,
            tcp_segment_size: handoff.tcp_segment_size,
            l4_checksum: RxChecksum::Unknown,
        };
        let syn = match handoff.syn.then(|| flows::key(bytes)) {
            Some(flows::Key::Flow { local, remote, .. }) => Some((local, remote)),
            _ => None,
        };
        let syn = syn.map(|(local, remote)| Syn {
            local,
            remote,
            held: handoff.held,
            packet,
            reassembled: handoff.reassembled,
        });
        let Some(envelope) = handoff.reassembled else {
            return match syn {
                Some(syn) => self.take_syn(syn, bytes, |network| {
                    network.input(bytes, &packet, false, held)
                }),
                None => self.input(bytes, &packet, handoff.fragment, held),
            };
        };
        if self.fast_path_burst_active() {
            core::hint::cold_path();
            if self.fast_path_sync_or_drop_cold_ip(bytes) {
                let _ = held.take();
                return Ok(());
            }
        }
        let metadata = self.receive_metadata(&packet);
        let datagram = envelope.datagram(bytes).ok_or(Error::Unsupported(
            "a handed-over datagram of another length",
        ))?;
        let datagram = self.host.adopt_datagram(self.ingress, datagram)?;
        match syn {
            Some(syn) => self.take_syn(syn, bytes, |network| {
                network.dispatch(datagram, metadata, held)
            }),
            None => self.dispatch(datagram, metadata, held),
        }
    }
    // Up to `limit` packets from this member's inbox, no more than there are
    // receive buffers free to retain them; returns how many it took, and
    // whether that was all it could take (none, without a buffer), so that
    // more may wait. A drain that stops short found the inbox empty, or
    // its next packet still being copied in, whose handoff wakes the
    // member then.
    fn take_handoffs(&mut self, limit: usize) -> (usize, bool) {
        let Some(inlet) = self.inlet.take() else {
            return (0, false);
        };
        let limit = limit.min(self.receive_free.len());
        let taken = inlet.drain(limit, |packet, handoff| match packet {
            Handed::Bytes(packet) => {
                if let Err(error) = self.take_handoff(packet, handoff, &mut None) {
                    self.input_failed(&error, packet);
                }
            }
            Handed::Frame(frame) => {
                let mut held = Some(frame);
                // SAFETY: as for a frame received here (`drive_inner`): the
                // frame is dropped after the last use of `bytes`, or held
                // by a receive queue or `retain`.
                #[allow(unsafe_code)]
                let packet = unsafe {
                    let frame = held.as_ref().unwrap();
                    core::slice::from_raw_parts(frame.as_ptr(), frame.len())
                };
                if let Err(error) = self.take_handoff(packet, handoff, &mut held) {
                    self.input_failed(&error, packet);
                }
                drop(held);
            }
        });
        self.inlet = Some(inlet);
        self.counters.handoffs_received += taken as u64;
        (taken, taken == limit)
    }
    // Copies a packet into member `owner`'s inbox, counted either way.
    fn hand_off(&mut self, owner: usize, packet: &[u8], handoff: flows::Handoff) {
        let flows = self.flows.as_ref().expect("a member of shared flows");
        if flows.hand_off(owner, packet, handoff) {
            self.counters.handed_off += 1;
        } else {
            self.counters.handoffs_dropped += 1;
            self.drop_ip(DropReason::CpuBacklog, packet);
        }
    }
    // Moves a received frame, trimmed to its IP packet, into member
    // `owner`'s inbox, counted either way. It takes no slice of the frame:
    // once in the inbox, the owner may release it at any time.
    fn hand_off_frame(&mut self, owner: usize, frame: RxFrame, handoff: flows::Handoff) {
        let flows = self.flows.as_ref().expect("a member of shared flows");
        match flows.hand_off_frame(owner, frame, handoff) {
            Ok(()) => self.counters.handed_off += 1,
            Err(frame) => {
                self.counters.handoffs_dropped += 1;
                self.drop_ip(DropReason::CpuBacklog, &frame);
            }
        }
    }
    // Every discard this Network recorded.
    fn drop_total(&self) -> u64 {
        self.endpoint.drops().total() + self.host.drops().total() + self.drops.total()
    }
    /// Deliver one promoted Ethernet `RxFrame` from `drive_fast_path`'s slow-path
    /// fallback through the standard Ethernet/plain-TCP/ARP/IP ingress path.
    #[cold]
    #[inline(never)]
    pub(crate) fn deliver_promoted_frame(
        &mut self,
        now: Instant,
        packet: &ReceivedPacket,
        arrival: &mut Option<RxFrame>,
    ) -> Result<()> {
        #[allow(unsafe_code)]
        // SAFETY: `arrival` owns a live `RxFrame` whose bytes stay valid until
        // it is dropped or moved into `Host`/`retain`; no reference escapes.
        let bytes: &[u8] = match arrival.as_ref() {
            Some(frame) => unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) },
            None => return Ok(()),
        };
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            return Ok(());
        };
        if !self.endpoint.has_output_reservations()
            && let Some((header, ip)) = bytes.split_first_chunk::<14>()
            && header[..6] == local_mac
        {
            if header[12..] == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes()
                && let Some(tcp) = ntcp_ip::PlainTcp::parse(ip)
                && (self.inlet.is_none()
                    || plain_tcp_owned_by_member(
                        self.flows.as_ref(),
                        self.rss_hash_trusted,
                        self.io.last_rx_rss_hash(),
                        tcp,
                    ))
            {
                let metadata = self.receive_metadata(packet);
                let rss_hash = self.io.last_rx_rss_hash().unwrap_or(0);
                self.deliver_plain_tcp_with_hash(now, tcp, arrival, metadata, rss_hash);
                return Ok(());
            }
            if self.inlet.is_none()
                && header[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes()
                && let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip)
            {
                let metadata = self.receive_metadata(packet);
                if let Err(error) = self.host.receive_plain_tcp6(
                    &mut self.endpoint,
                    self.ingress,
                    now,
                    tcp6,
                    arrival,
                    metadata,
                    self.config.tcp.dscp,
                ) {
                    self.input_failed(&error.into(), ip);
                }
                return Ok(());
            }
        }
        if self.fast_path_burst_active() {
            core::hint::cold_path();
            if self.fast_path_sync_or_drop_cold_raw(bytes) {
                let _ = arrival.take();
                return Ok(());
            }
        }
        let frame = match ntcp_ethernet::parse_ethernet_fragment(bytes) {
            Ok(frame) => {
                if frame.destination != local_mac {
                    self.drop_received(DropReason::OtherHost, bytes);
                    return Ok(());
                }
                frame.payload
            }
            Err(error) => {
                let arp = bytes.get(12..14) == Some(&[0x08, 0x06]);
                let result = match (arp, self.control.is_empty()) {
                    (true, false) => self.arp_input(bytes),
                    (true, true) => Err(DropReason::ArpInvalid),
                    (false, _) => Err(ntcp_host::ip_drop_reason(error)),
                };
                if let Err(reason) = result {
                    self.drop_received(reason, bytes);
                }
                return Ok(());
            }
        };
        let result = self.input(frame, packet, false, arrival);
        if let Err(error) = result {
            self.input_failed(&error, frame);
        }
        Ok(())
    }

    // Record the discard of a received frame as the backend delivered it.
    #[cold]
    #[inline(never)]
    pub(crate) fn drop_received(&mut self, reason: DropReason, frame: &[u8]) {
        let ethernet = self.io.layer() == PacketLayer::Ethernet;
        self.drops.record(reason, self.now, frame.len(), || {
            if ethernet {
                ntcp::DropSubject::of_ethernet_frame(frame)
            } else {
                ntcp::DropSubject::of_ip_packet(frame)
            }
        });
    }
    // Record the discard of IP packet `packet`.
    #[cold]
    #[inline(never)]
    fn drop_ip(&mut self, reason: DropReason, packet: &[u8]) {
        self.drops.record(reason, self.now, packet.len(), || {
            ntcp::DropSubject::of_ip_packet(packet)
        });
    }
    // A received IP packet whose input failed with `error`: recorded with the
    // reason the error stands for, unless the layer that refused it recorded
    // it already.
    #[cold]
    pub(crate) fn input_failed(&mut self, error: &Error, packet: &[u8]) {
        Self::record_input_failure(
            &mut self.endpoint,
            &mut self.host,
            &mut self.rx_recorded,
            &mut self.drops,
            self.now,
            error,
            packet,
        );
    }
    // `input_failed` on the fields it reads, for input that runs while the
    // backend is borrowed (`PacketIo::consume_unannotated_frame`).
    #[cold]
    #[inline(never)]
    fn record_input_failure(
        endpoint: &mut Endpoint,
        host: &mut Host,
        rx_recorded: &mut bool,
        drops: &mut ntcp::DropRecorder,
        now: Instant,
        error: &Error,
        packet: &[u8],
    ) {
        let recorded = core::mem::take(rx_recorded)
            | endpoint.drops_mut().take_error_recorded()
            | host.drops_mut().take_error_recorded();
        if recorded {
            return;
        }
        let icmp = match packet.first().map(|b| b >> 4) {
            Some(4) => packet.get(9) == Some(&1),
            Some(6) => packet.get(6) == Some(&58),
            _ => false,
        };
        let reason = match error {
            Error::Host(error) if icmp => ntcp_host::icmp_drop_reason(error),
            Error::Host(error) => ntcp_host::drop_reason(error),
            Error::Tcp(_) => DropReason::InvalidMetadata,
            Error::Capacity => DropReason::SocketBacklog,
            Error::Unsupported(_) => DropReason::UnhandledProto,
            _ => DropReason::NotSpecified,
        };
        drops.record(reason, now, packet.len(), || {
            ntcp::DropSubject::of_ip_packet(packet)
        });
    }
    // Destination processing and dispatch of one complete datagram. `held`:
    // the frame it arrived in, if the backend handed one over.
    fn dispatch(
        &mut self,
        datagram: Datagram<'_>,
        metadata: ntcp::RxPacketMetadata,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let processed = self.host.process(datagram, None)?;
        self.dispatch_processed(processed, metadata, held)
    }

    fn dispatch_processed(
        &mut self,
        processed: Processed<'_>,
        metadata: ntcp::RxPacketMetadata,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        // `process` found the destination owned on the Host's one link,
        // which is what `decode_datagram` would check again.
        debug_assert!(self.host.decode_datagram(processed).is_ok());
        let packet = processed.packet();
        if packet.protocol == 1 || packet.protocol == 58 {
            if packet.protocol == 1 && self.fast_path_active_flag {
                core::hint::cold_path();
                if self.fast_path_sync_or_retain_cold_icmpv4(processed) {
                    return Ok(());
                }
            }
            if let IcmpDispatch::Deferred(icmp) =
                self.host
                    .input_icmp_datagram(&mut self.endpoint, self.now, processed)?
            {
                self.retain(icmp.owner(), None, Some(icmp), metadata, &mut None)?;
            }
            return Ok(());
        }
        match self.input_datagram(processed, metadata, held) {
            // Not taken in (malformed, or refused by the endpoint): the
            // Endpoint or Host recorded why.
            Ok(ntcp::InputDisposition::Processed | ntcp::InputDisposition::Dropped) => Ok(()),
            // The endpoint refuses a segment for a connection whose output is
            // reserved before taking anything in. It waits, with its exact
            // envelope, until the reservation ends.
            Err(ntcp_host::Error::Endpoint(EndpointError::OutputReserved))
                if packet.protocol == 6 =>
            {
                let tcp = ntcp::wire::parse(packet.ip, packet.payload)
                    .map_err(|_| Error::Unsupported("malformed TCP packet"))?;
                let tuple = Tuple {
                    local: SocketAddr::new(packet.ip.destination, tcp.header.destination_port),
                    remote: SocketAddr::new(packet.ip.source, tcp.header.source_port),
                };
                let owner = self
                    .endpoint
                    .scoped_connection_id(self.scoped(tuple))
                    .ok_or(Error::InvalidHandle)?;
                self.retain(owner, Some(processed), None, metadata, held)
            }
            Err(error) => Err(error.into()),
        }
    }
    // The Host's input of a processed datagram, from `held`, the frame it
    // arrived in, when there is one (which comes back unless a receive
    // queue holds it).
    fn input_datagram(
        &mut self,
        processed: Processed<'_>,
        metadata: ntcp::RxPacketMetadata,
        held: &mut Option<RxFrame>,
    ) -> core::result::Result<ntcp::InputDisposition, ntcp_host::Error> {
        self.host.input_datagram_frame(
            &mut self.endpoint,
            self.now,
            processed,
            held,
            metadata,
            self.config.tcp.dscp,
        )
    }
    pub(crate) fn retain_deferred_icmp(
        &mut self,
        icmp: DeferredIcmp,
        metadata: ntcp::RxPacketMetadata,
    ) -> Result<()> {
        self.retain(icmp.owner(), None, Some(icmp), metadata, &mut None)
    }

    // Keeps a datagram whose connection's output is reserved, or a deferred
    // ICMP message, for a retry. The datagram stays in `held`, the frame it
    // arrived in, when it lies there; otherwise it is copied into a receive
    // buffer, which bounds what is retained either way.
    fn retain(
        &mut self,
        owner: ntcp::ConnectionId,
        processed: Option<Processed<'_>>,
        icmp: Option<DeferredIcmp>,
        metadata: ntcp::RxPacketMetadata,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let mut bytes = self.receive_free.pop().ok_or(Error::Capacity)?;
        let mut len = 0;
        let mut frame = None;
        if let Some(processed) = processed {
            let datagram = processed.bytes();
            len = datagram.len();
            // The frame Host gave back is the datagram's TCP segment or a
            // part of it: the datagram lies in that frame's memory.
            let start = datagram.as_ptr() as usize;
            if let Some(held) = held.take_if(|held| {
                let at = held.as_ptr() as usize;
                start <= at && at + held.len() <= start + len
            }) {
                frame = Some((held, datagram.as_ptr()));
            } else {
                if len > bytes.len() {
                    self.receive_free.push(bytes);
                    return Err(Error::Capacity);
                }
                bytes[..len].copy_from_slice(datagram);
            }
        }
        self.retained.push_back(RetainedInput {
            bytes,
            len,
            frame,
            owner,
            envelope: processed.map(|p| p.envelope()),
            icmp,
            metadata,
        });
        Ok(())
    }
    // Ok(true): the endpoint was polled and has nothing left to offer at this
    // instant. A poll that skipped an idle ready-queue entry still reports
    // more work, and the next connection may have a packet.
    fn transmit_slot(
        &mut self,
        index: usize,
        finish_owner: bool,
        report: &mut DriveReport,
    ) -> Result<bool> {
        let selected = if self.tx[index].pending.is_none()
            && self.tx_held == 0
            && let Some(core) = self.endpoint.next_fresh_connection()
        {
            let follow = finish_owner && self.endpoint.follows_own_output(core);
            let fresh = match fresh_egress!(self).offer_fresh(
                &mut self.tx[index],
                core,
                follow,
                report,
            )? {
                FreshResult::Unavailable => {
                    if let Some(group_cfg) = self.fresh_group {
                        fresh_egress!(self)
                            .try_offer_fresh_group(
                                group_cfg,
                                &mut self.tx[index],
                                core,
                                follow,
                                report,
                            )?
                            .unwrap_or(FreshResult::Reservation(None))
                    } else {
                        FreshResult::Reservation(None)
                    }
                }
                other => other,
            };
            match fresh {
                FreshResult::Done {
                    idle,
                    data_in_device,
                } => {
                    if data_in_device {
                        self.mark_in_device(core);
                    }
                    return Ok(idle && !self.endpoint.has_pending_output());
                }
                FreshResult::Unavailable => unreachable!(),
                FreshResult::Reservation(selected) => selected,
            }
        } else {
            None
        };
        self.transmit_reserved(index, None, selected, report)
    }

    fn transmit_reserved(
        &mut self,
        index: usize,
        owner: Option<ntcp::ConnectionId>,
        selected: Option<(bool, ntcp::TransmitAttempt)>,
        report: &mut DriveReport,
    ) -> Result<bool> {
        // Reservation handling borrows the network while it serves the slot
        // in place. Set the table aside to avoid moving its egress context.
        let mut tx = std::mem::take(&mut self.tx);
        let result = self.send_reserved_slot(&mut tx[index], owner, selected, report);
        self.tx = tx;
        result
    }

    fn send_reserved_slot(
        &mut self,
        slot: &mut TxSlot,
        owner: Option<ntcp::ConnectionId>,
        selected: Option<(bool, ntcp::TransmitAttempt)>,
        report: &mut DriveReport,
    ) -> Result<bool> {
        if let Some((more, attempt)) = selected {
            self.fill_selected(slot, owner, true, report, more, Some(attempt))?;
        } else if slot.pending.is_none()
            && let Some(idle) = self.fill(slot, owner, false, report)?
        {
            return Ok(owner.is_some() || idle);
        }
        loop {
            match self.send(slot, report)? {
                // The backend refused the aggregate. Its first scalar
                // segment gets the rest of this same turn.
                Some(retry) => {
                    if let Some(idle) = self.fill(slot, Some(retry), true, report)? {
                        return Ok(owner.is_some() || idle);
                    }
                }
                None => return Ok(false),
            }
        }
    }
    // Polls the endpoint's next packet into empty `slot`, or that of
    // `owner`'s reservation; Some ends the slot's turn, Some(true) when the
    // endpoint has nothing left to offer. `scalar`: the packet goes out
    // alone, never prepared as an aggregate (a re-poll after the backend
    // refused one).
    fn fill(
        &mut self,
        slot: &mut TxSlot,
        owner: Option<ntcp::ConnectionId>,
        scalar: bool,
        report: &mut DriveReport,
    ) -> Result<Option<bool>> {
        let offset = self.config.link.offset();
        let header = if self.config.local_address.is_ipv4() {
            20
        } else {
            40
        };
        let out = &mut slot.bytes[offset + header..];
        let polled = self.endpoint.poll_transmit_attempt(self.now, out, 1, owner);
        let (more_work, attempt) = match polled {
            Ok(result) => result,
            Err(EndpointError::OutputReserved) => {
                report.tx_blocked = true;
                return Ok(Some(true));
            }
            // A held packet that cannot be cut for its path's budget,
            // which a Packet Too Big lowered: the poll failed its owner
            // alone, whose Closed event the drive collects.
            Err(EndpointError::ReservationMtuTooSmall) => {
                report.more_work = true;
                return Ok(Some(false));
            }
            Err(e) => return Err(e.into()),
        };
        self.fill_selected(slot, owner, scalar, report, more_work, attempt)
    }

    fn fill_selected(
        &mut self,
        slot: &mut TxSlot,
        owner: Option<ntcp::ConnectionId>,
        scalar: bool,
        report: &mut DriveReport,
        more_work: bool,
        attempt: Option<ntcp::TransmitAttempt>,
    ) -> Result<Option<bool>> {
        let offset = self.config.link.offset();
        // Held frames' reservations are not output to poll for. On a
        // resolving link the poll's view, taken before its packet may
        // be held, is left to the drive's final account.
        let more_work = if self.tx_held == 0 {
            more_work
        } else {
            self.tx_pending != 0 || self.endpoint.has_queued_output()
        };
        if attempt.is_none() || self.control.is_empty() {
            report.more_work |= more_work;
        }
        let Some(attempt) = attempt else {
            return Ok(Some(owner.is_none() && !more_work));
        };
        let packet = self
            .endpoint
            .transmit_attempt_packet_ref(attempt)
            .ok_or(Error::InvalidHandle)?;
        let tcp_resident_len = self
            .endpoint
            .transmit_attempt_resident_len(attempt)
            .ok_or(Error::InvalidHandle)?;
        // Read before the IP header is written around the segment.
        let header = if packet.ip.source.is_ipv4() { 20 } else { 40 };
        let data = packet.len > usize::from(slot.bytes[offset + header + 12] >> 4) * 4;
        let (ip_len, resident_ip_len) = if tcp_resident_len == packet.len {
            let ip_len = if packet.ip.source.is_ipv4() {
                self.ipv4_header
                    .encode(&mut slot.bytes[offset..], packet, 0)
            } else {
                ntcp_ip6::encode(&mut slot.bytes[offset..], *packet)
            }
            .map_err(|e| Error::Host(e.into()))?;
            (ip_len, ip_len)
        } else {
            let resident_ip_len = if packet.ip.source.is_ipv4() {
                self.ipv4_header.encode_shared_header(
                    &mut slot.bytes[offset..],
                    packet,
                    0,
                    tcp_resident_len,
                )
            } else {
                ntcp_ip6::encode_shared_header(
                    &mut slot.bytes[offset..],
                    *packet,
                    tcp_resident_len,
                )
            }
            .map_err(|e| Error::Host(e.into()))?;
            (
                resident_ip_len + (packet.len - tcp_resident_len),
                resident_ip_len,
            )
        };
        if let Link::Ethernet {
            local_mac,
            next_hop,
        } = self.config.link
        {
            // An ARP-resolved destination is written once resolved.
            if let EthernetNextHop::Fixed(next_hop_mac) = next_hop {
                slot.bytes[..6].copy_from_slice(&next_hop_mac);
            }
            slot.bytes[6..12].copy_from_slice(&local_mac);
            slot.bytes[12..14].copy_from_slice(
                &(if packet.ip.source.is_ipv4() {
                    0x0800u16
                } else {
                    0x86ddu16
                })
                .to_be_bytes(),
            );
        }
        slot.pending = Some(PendingFrame {
            attempt,
            owner: packet.connection,
            context: None,
            ticket: None,
            ip_len,
            resident_ip_len,
            held: false,
            group: None,
            scalar,
            data,
        });
        Ok(None)
    }
    // One physical attempt of `slot`'s frame. Some(owner): the backend
    // refused the aggregate prepared from it, and the endpoint took its
    // reservation back unattempted.
    fn send(
        &mut self,
        slot: &mut TxSlot,
        report: &mut DriveReport,
    ) -> Result<Option<ntcp::ConnectionId>> {
        let offset = self.config.link.offset();
        let pending = slot.pending.as_mut().unwrap();
        if pending.held {
            return Ok(None);
        }
        if pending.context.is_none()
            && pending.owner.is_some()
            && (self.segmentation.is_none() || pending.scalar)
        {
            let resident_end = offset + pending.resident_ip_len;
            let shared_payload_len = pending.ip_len - pending.resident_ip_len;
            if let Some(grant) = self.host.prepare_connected_submission(
                &mut self.endpoint,
                pending.attempt,
                self.now,
                &slot.bytes[offset..resident_end],
                shared_payload_len,
                !self.control.is_empty(),
            )? {
                if let Some(address) = grant.address() {
                    slot.bytes[..6].copy_from_slice(&address);
                }
                let io = &mut self.io;
                let request =
                    scalar_transmit_request(self.config.tcp.connection.tcp_checksum_offload);
                let total_wire_len = offset + pending.ip_len;
                let minimum = if offset == 0 { 0 } else { 60 };
                let result = grant.with_tx_parts(|parts| {
                    transmit_slot_packet(
                        io,
                        &slot.bytes[..resident_end],
                        parts,
                        total_wire_len,
                        minimum,
                        request,
                    )
                });
                match result {
                    Ok(TxOutcome::Submitted) => {
                        grant.submitted();
                        self.submitted_frame(slot, report);
                    }
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                        pending.context = Some(grant.context());
                        pending.ticket = Some(ntcp_host::SubmissionTicket::connection());
                        report.tx_blocked = true;
                        self.counters.backend_backpressure += 1;
                    }
                    Err(error) => {
                        pending.context = Some(grant.context());
                        return Err(Error::Backend(transmit_error_to_io(error)));
                    }
                }
                return Ok(None);
            }
        }
        let (context, address) = match pending.context {
            Some(context) => (context, None),
            None => match if self.control.is_empty() {
                self.host
                    .egress_context(&mut self.endpoint, pending.attempt)
                    .map(|context| (context, None))
            } else {
                self.host
                    .ethernet_egress_context(&mut self.endpoint, pending.attempt, self.now)
            } {
                Ok((context, address)) => {
                    pending.context = Some(context);
                    (context, address)
                }
                // No path lease is free for a stateless reply's destination
                // (a full path table, `Path(Capacity)` as the Host's own
                // Capacity): it waits, as for TX room.
                Err(
                    ntcp_host::Error::Capacity
                    | ntcp_host::Error::Allocation
                    | ntcp_host::Error::Path(path::Error::Capacity),
                ) => {
                    report.tx_blocked = true;
                    return Ok(None);
                }
                Err(ntcp_host::Error::Obsolete) => {
                    self.endpoint.reject_unsubmitted(pending.attempt)?;
                    slot.pending = None;
                    report.more_work = true;
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            },
        };
        // The next hop is resolved before each new ticket; a blocked frame
        // keeps its ticket and the destination resolved for it.
        if pending.ticket.is_none() && !self.control.is_empty() {
            let owner = pending.owner.map_or(Owner::Stateless, Owner::Tcp);
            let hop = match address {
                Some(mac) => Ok(ntcp_host::NeighborHop::Resolved(mac)),
                None => self.host.resolve_neighbor(context, owner, self.now),
            };
            match hop {
                Ok(NeighborHop::Resolved(mac)) => slot.bytes[..6].copy_from_slice(&mac),
                // The frame stays in its owner's slot, the latest of that
                // owner's output, and is sent once its wake retries it.
                //= https://www.rfc-editor.org/rfc/rfc1122#section-2.3.2.2
                //# The link layer SHOULD save (rather than discard) at least
                //# one (the latest) packet of each set of packets destined to
                //# the same unresolved IP address, and transmit the saved
                //# packet when the address has been resolved.
                Ok(NeighborHop::Held) => {
                    pending.held = true;
                    return Ok(None);
                }
                // No neighbor entry or held record is free, or none could
                // be allocated: the attempt is withdrawn unsubmitted,
                // retried on TCP's own clock.
                Err(ntcp_host::Error::Capacity | ntcp_host::Error::Allocation) => {
                    self.endpoint.discard_unsubmitted(
                        self.now,
                        pending.attempt,
                        None,
                        DropReason::NeighQueueFull,
                    )?;
                    slot.pending = None;
                    return Ok(None);
                }
                Err(error) => return Err(error.into()),
            }
        }
        let ticket = match pending.ticket.take() {
            Some(ticket) => ticket,
            None if pending.owner.is_some() => ntcp_host::SubmissionTicket::connection(),
            None => self.host.submission_ticket(&mut self.endpoint, context)?,
        };
        if pending.group.is_none()
            && !pending.scalar
            && pending.owner.is_some()
            && let Some(capabilities) = self.segmentation
        {
            let ecn = if self.config.local_address.is_ipv4() {
                slot.bytes[offset + 1] & 3
            } else {
                (slot.bytes[offset + 1] >> 4) & 3
            };
            let attempt = pending.attempt;
            let group = self.prepare_group(capabilities, attempt, ecn)?;
            slot.pending.as_mut().unwrap().group = group;
        }
        let pending = slot.pending.as_mut().unwrap();
        if let Some(group) = pending.group {
            return self.send_group(slot, context, ticket, group, report);
        }
        let resident_end = offset + pending.resident_ip_len;
        let shared_payload_len = pending.ip_len - pending.resident_ip_len;
        let packet = &slot.bytes[offset..resident_end];
        let header = &slot.bytes[..resident_end];
        let total_wire_len = offset + pending.ip_len;
        let minimum = if offset == 0 { 0 } else { 60 };
        let io = &mut self.io;
        let request = scalar_transmit_request(self.config.tcp.connection.tcp_checksum_offload);
        let mut failure = None;
        let result = self.host.submit_parts(
            &mut self.endpoint,
            self.now,
            ticket,
            context,
            packet,
            shared_payload_len,
            |_, parts| {
                match transmit_slot_packet(io, header, parts, total_wire_len, minimum, request) {
                    Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
                    Err(error) => {
                        failure = Some(transmit_error_to_io(error));
                        BackendOutcome::Unknown
                    }
                }
            },
        );
        match result {
            Ok(Submission::Submitted) => self.submitted_frame(slot, report),
            Ok(Submission::Blocked(ticket) | Submission::Rejected(ticket)) => {
                pending.ticket = Some(ticket);
                report.tx_blocked = true;
                self.counters.backend_backpressure += 1;
            }
            Ok(Submission::PossiblySubmitted) => {
                return Err(Error::Backend(failure.unwrap_or_else(|| {
                    io::Error::other("unknown packet submission outcome")
                })));
            }
            Ok(Submission::Cancelled) => {
                slot.pending = None;
            }
            Err(refused) if refused.error == ntcp_host::Error::Obsolete => {
                self.host.cancel_submission(refused.ticket);
                self.endpoint.reject_unsubmitted(pending.attempt)?;
                slot.pending = None;
                report.more_work = true;
            }
            Err(refused) => {
                pending.ticket = Some(refused.ticket);
                return Err(refused.error.into());
            }
        }
        Ok(None)
    }
    // The aggregate of `attempt`'s reservation the backend can segment: as
    // many of its full segments as the aggregate's frame holds, the backend
    // cuts and their frames take on the wire, each at most the device's
    // MTU. The segments of a reservation of fewer, its last one with PSH
    // while the backend cannot place PSH, and every segment marked ECT or
    // CE go out one at a time: no backend copies an IP ECN codepoint into
    // the segments it cuts (DPDK refuses it), so such an aggregate would
    // only be built to be refused. `ecn`: the attempt's codepoint.
    fn submitted_frame(&mut self, slot: &mut TxSlot, report: &mut DriveReport) {
        debug_assert!(slot.pending.is_some());
        if let Some(pending) = slot.pending.take() {
            note_submitted(report, &mut self.tcp_delta, &mut self.tx_submitted);
            if let Some(owner) = pending.owner
                && pending.data
            {
                self.mark_in_device(owner);
            }
        }
    }

    fn prepare_group(
        &mut self,
        capabilities: ntcp_io::TcpSegmentationCapabilities,
        attempt: ntcp::TransmitAttempt,
        ecn: u8,
    ) -> Result<Option<ntcp::TransmitGroup>> {
        let Some(s) = self.endpoint.transmit_segmentation(attempt) else {
            return Ok(None);
        };
        let offset = self.config.link.offset();
        let ip = if self.config.local_address.is_ipv4() {
            20
        } else {
            40
        };
        let packet = ip + s.tcp_header_len + s.segment_payload_len;
        if ecn != 0 || packet > capabilities.local_ip_mtu as usize {
            return Ok(None);
        }
        let frame = (offset + packet).max(if offset == 0 { 0 } else { 60 });
        let limits = ntcp::TransmitGroupLimits {
            max_bytes: self
                .aggregate_max_len
                .saturating_sub(offset + ip + s.tcp_header_len),
            max_segments: capabilities
                .max_segments
                .min(capabilities.max_wire_bytes / frame),
            allow_psh: capabilities.allow_psh,
            allow_cwr: capabilities.allow_cwr,
            // Data segments carry timestamps and SACK blocks, which stay
            // valid repeated in every segment, as Linux's TSO repeats them;
            // a backend that cannot copy them refuses the aggregate.
            allow_options: true,
        };
        match self.endpoint.prepare_transmit_group(attempt, limits) {
            Ok(group) => Ok(group),
            // Departure records cannot take this group's segments at once
            // (RACK's interval storage); one at a time they may.
            Err(EndpointError::Connection(ntcp::Error::InvalidArgument)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    // One physical attempt of the aggregate `group`, prepared from `slot`'s
    // frame, whose Ethernet header (its next hop resolved) it shares, and
    // whose context and ticket it keeps for a retry while the backend
    // blocks. The frame is built again for each attempt: the group's TCP
    // header and one IP header around the whole aggregate, their checksum
    // fields zero, which the backend fills for every segment it cuts.
    // Some(owner) as for `send`.
    fn send_group(
        &mut self,
        slot: &mut TxSlot,
        context: EgressContext,
        ticket: SubmissionTicket,
        group: ntcp::TransmitGroup,
        report: &mut DriveReport,
    ) -> Result<Option<ntcp::ConnectionId>> {
        let offset = self.config.link.offset();
        let ip_hdr = if self.config.local_address.is_ipv4() {
            20
        } else {
            40
        };
        let mut header_buf = [0u8; 144];
        let mut request = TcpSegmentationRequest {
            segment_payload_len: 0,
        };
        let (mut resident_ip_len, mut payload_len, mut segments) = (0, 0, 0);
        // A stale group is refused by the Host before any backend call.
        if let Some(view) = self.endpoint.transmit_group(group) {
            resident_ip_len = if view.packet.ipv4_options.is_empty() {
                ntcp_host::encode_tcp_gso_header(&mut header_buf, offset, &view)
                    .map_err(Error::Host)?
            } else {
                let tcp = &mut header_buf[offset + ip_hdr..];
                let tcp_len = ntcp::wire::encode_header_zero_checksum(
                    view.packet.ip,
                    view.header,
                    view.options,
                    tcp,
                )
                .map_err(|_| Error::Unsupported("TCP aggregate header"))?;
                let len = ntcp_ip::encode_shared_header(
                    &mut header_buf[offset..],
                    view.packet,
                    0,
                    tcp_len,
                )
                .map_err(|e| Error::Host(e.into()))?;
                header_buf[offset + 10..offset + 12].fill(0);
                len
            };
            header_buf[..offset].copy_from_slice(&slot.bytes[..offset]);
            request.segment_payload_len = view.segment_payload_len;
            payload_len = view.payload_len;
            segments = view.segment_count;
        }
        let packet = &header_buf[offset..offset + resident_ip_len];
        let wire_header = &header_buf[..offset + resident_ip_len];
        let io = &mut self.io;
        let mut failure = None;
        let result = self.host.submit_group_parts(
            &mut self.endpoint,
            self.now,
            context,
            group,
            packet,
            payload_len,
            |_, parts| {
                let tx_packet = ntcp::TxPacket {
                    header: wire_header,
                    payload: parts,
                };
                let tx_request = TransmitRequest {
                    segmentation: Some(request),
                    ..Default::default()
                };
                match io.transmit_packet(&tx_packet, tx_request) {
                    Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
                    // Both certify that nothing was submitted.
                    Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                        BackendOutcome::NotSubmitted
                    }
                    Err(TransmitError::Other(error)) => {
                        failure = Some(error);
                        BackendOutcome::Unknown
                    }
                }
            },
        );
        let pending = slot.pending.as_mut().unwrap();
        let owner = pending.owner.ok_or(Error::InvalidHandle)?;
        match result {
            Ok(Submission::Submitted) => {
                slot.pending = None;
                report.transmitted += segments;
                self.counters.segmented += 1;
                count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, segments as u64);
                self.mark_in_device(owner);
            }
            Ok(Submission::Blocked(_) | Submission::Rejected(_)) => {
                pending.ticket = Some(ticket);
                report.tx_blocked = true;
                self.counters.backend_backpressure += 1;
            }
            Ok(Submission::PossiblySubmitted) => {
                return Err(Error::Backend(failure.unwrap_or_else(|| {
                    io::Error::other("unknown aggregate submission outcome")
                })));
            }
            // The backend, or the Host for a path that clears DF, cannot
            // send this aggregate: its segments go out one at a time.
            Ok(Submission::Cancelled) | Err(ntcp_host::Error::Unsupported) => {
                self.host.cancel_submission(ticket);
                slot.pending = None;
                self.counters.segmentation_refused += 1;
                if self.endpoint.reject_unsubmitted_group(group)? {
                    return Ok(Some(owner));
                }
                report.more_work = true;
            }
            // The path changed since the group was prepared: polled again,
            // the reservation is cut for the new path.
            Err(
                ntcp_host::Error::Obsolete
                | ntcp_host::Error::Endpoint(EndpointError::ReservationMtuTooSmall),
            ) => {
                self.host.cancel_submission(ticket);
                slot.pending = None;
                self.endpoint.reject_unsubmitted_group(group)?;
                report.more_work = true;
            }
            Err(error) => {
                pending.ticket = Some(ticket);
                return Err(error.into());
            }
        }
        Ok(None)
    }
    // A frame of `owner` left its transmit slot, ending the reservation that
    // kept the connection's events, and its close, from being acted on.
    fn reservation_released(&mut self, owner: Option<ntcp::ConnectionId>) {
        if let Some(slot) = owner.and_then(|core| self.connection_slot(core)) {
            self.touch(slot);
        }
    }
    // Carries on the closes and aborts some change may have advanced, then
    // frees the slots of released connections the endpoint has reclaimed.
    // With no close, abort or shutdown queued, no connection reclaimed since
    // the last pass and no TIME-WAIT flow due, a pass changes nothing.
    #[inline]
    pub(crate) fn maintain_connections(&mut self) -> Result<()> {
        if self.maintain.is_empty()
            && self.endpoint.reclaimed() == self.reclaimed
            && self.time_wait_flows.due.is_empty()
        {
            return Ok(());
        }
        self.maintain_pass()
    }
    #[inline(never)]
    fn maintain_pass(&mut self) -> Result<()> {
        let connections = self.connections.len();
        // A close blocked by a reservation is queued again, for the next
        // pass: reservations end within a few drives.
        for _ in 0..self.maintain.len() {
            let index = self.maintain.pop().unwrap();
            if index >= connections {
                let index = index - connections;
                let Some(listener) = self.listeners[index].value.as_ref() else {
                    continue;
                };
                let (core, port) = (listener.core, listener.port);
                match self.endpoint.close_listener(core) {
                    Ok(()) => {
                        self.listener_map.remove(&core);
                        self.listeners[index].value = None;
                        vacate(&mut self.live_listeners, index);
                        give_back(&mut self.free_listeners, &self.listeners, index);
                        self.ports.give(port, Binding::Bound);
                        if let Some(flows) = &mut self.flows {
                            flows.unlisten(port);
                        }
                    }
                    Err(EndpointError::OutputReserved) => self.maintain.push(connections + index),
                    Err(e) => return Err(e.into()),
                }
                continue;
            }
            let Some(c) = self.connections[index].value.as_ref() else {
                continue;
            };
            let (core, abort, close) = (c.core, c.abort_requested, c.close_requested);
            if c.shutdown_requested && !(c.released || abort || close) {
                if self.endpoint.is_output_reserved(core)
                    || (self.fast_path_burst_active() && !self.sync_fast_path_conn_to_cold(core))
                {
                    self.maintain.push(index);
                    continue;
                }
                self.connections[index]
                    .value
                    .as_mut()
                    .unwrap()
                    .shutdown_requested = false;
                match self.endpoint.shutdown(core) {
                    // A connection that ended meanwhile has nothing to shut.
                    Ok(()) | Err(EndpointError::Connection(ntcp::Error::InvalidState)) => {}
                    Err(e) => return Err(e.into()),
                }
                self.refresh_connection(index);
                self.ready.push(index);
                continue;
            }
            if c.released || !(abort || close) {
                continue;
            }
            if self.endpoint.is_output_reserved(core) {
                self.maintain.push(index);
            }
            // An abort is carried out once. A later pass, before the Closed
            // event that lets the connection be released is drained, finds
            // it CLOSED, and the frame it holds then is the reset the abort
            // owes, which waits for backend room like any other frame.
            if abort && self.endpoint.state(core)? != State::Closed {
                if self.tx_pending != 0 || self.tx_held != 0 {
                    let mut next = 0;
                    while let Some(frame) = next_live(&self.tx_frames, next) {
                        next = frame + 1;
                        let slot = &mut self.tx[frame];
                        if slot.pending.as_ref().is_some_and(|p| p.owner == Some(core)) {
                            let pending = slot.pending.take().unwrap();
                            vacate(&mut self.tx_frames, frame);
                            if pending.held {
                                self.tx_held -= 1;
                            } else {
                                self.tx_pending -= 1;
                            }
                            if let Some(ticket) = pending.ticket {
                                self.host.cancel_submission(ticket);
                            }
                            // An aggregate's reservation, taken back, is
                            // polled again for the attempt to withdraw.
                            let attempt = match pending.group {
                                None => Some(pending.attempt),
                                Some(group) => {
                                    self.endpoint.reject_unsubmitted_group(group)?;
                                    match self.endpoint.poll_transmit_attempt(
                                        self.now,
                                        &mut slot.bytes,
                                        1,
                                        Some(core),
                                    ) {
                                        Ok((_, attempt)) => attempt,
                                        // Unfit for a path a Packet Too Big
                                        // lowered: the poll failed the owner
                                        // and freed its reservation.
                                        Err(EndpointError::ReservationMtuTooSmall) => None,
                                        Err(e) => return Err(e.into()),
                                    }
                                }
                            };
                            // Every retained frame is certified unsubmitted. The
                            // explicit abort below supersedes its restored work.
                            if let Some(attempt) = attempt {
                                self.endpoint.discard_unsubmitted(
                                    self.now,
                                    attempt,
                                    None,
                                    DropReason::SocketClose,
                                )?;
                            }
                        }
                    }
                }
                if !self.endpoint.is_output_reserved(core) {
                    self.endpoint.abort(core)?;
                }
            } else if close
                && !self.endpoint.is_output_reserved(core)
                && !matches!(self.endpoint.state(core)?, State::Closed | State::TimeWait)
            {
                if self.fast_path_burst_active() && !self.sync_fast_path_conn_to_cold(core) {
                    self.maintain.push(index);
                    continue;
                }
                match self.endpoint.close(core) {
                    Ok(()) => {}
                    Err(EndpointError::Connection(ntcp::Error::InvalidState)) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            // Release reads the state its Closed event was derived from:
            // every change to Closed or TIME-WAIT raises an event, whose
            // collection refreshes the connection and whose drain queues it
            // here again.
            let c = self.connections[index].value.as_mut().unwrap();
            if matches!(c.state, State::Closed | State::TimeWait)
                && c.pending_events & (CONNECTED | CLOSED) == 0
                && c.trace_count == 0
                && !self.endpoint.is_output_reserved(core)
            {
                self.endpoint.release(core)?;
                c.released = true;
                self.clear_empty_reader_slot(index);
                self.remove_fast_path_flow_mark_for_slot(core.index() as u32);
            }
        }
        // The released connections the endpoint reclaimed since the last
        // pass or, past what it keeps of them, every one gone. A flow held
        // for another member's share is its owner's again once its
        // connection is reclaimed, accepted or not.
        let reclaimed = self.endpoint.reclaimed();
        if let Some(gone) = self.endpoint.reclaimed_since(self.reclaimed) {
            for core in gone {
                if self.holding != 0
                    && let Some(entry) = self.held_flows.get_mut(core.index())
                    && entry.is_some_and(|(id, _)| id == core)
                {
                    let (_, held) = entry.take().unwrap();
                    self.holding -= 1;
                    // `reclaimed_flow`, on the fields it reads: `gone`
                    // borrows the endpoint.
                    let flows = self.flows.as_ref().unwrap();
                    let (local, remote) = flows.tuple(held);
                    let tuple = scoped_tuple(
                        Tuple {
                            local: local.into(),
                            remote: remote.into(),
                        },
                        self.ingress.link(),
                    );
                    if !self
                        .time_wait_flows
                        .reclaimed(&self.endpoint, self.now, tuple, held)
                    {
                        flows.release(held);
                    }
                }
                if let Some(index) =
                    self.core_slots
                        .forget(core, &self.live_connections, &self.connections)
                {
                    let c = self.connections[index].value.take().unwrap();
                    debug_assert!(c.released);
                    if self.empty_reader.is_some_and(|id| id.slot == index) {
                        self.empty_reader = None;
                    }
                    crate::fast_path::clear_fast_path_reclaimed_slot(
                        &mut self.fast_path,
                        &mut self.fast_path_write_grad_candidates,
                        &mut self.io,
                        index,
                        core,
                    );
                    vacate(&mut self.live_connections, index);
                    give_back(&mut self.free_connections, &self.connections, index);
                    self.ports.give(c.local.port(), c.binding);
                }
            }
        } else {
            let mut next = 0;
            while let Some(index) = next_live(&self.live_connections, next) {
                next = index + 1;
                let c = self.connections[index].value.as_ref().unwrap();
                let (core, port, binding) = (c.core, c.local.port(), c.binding);
                if !c.released || self.endpoint.connection_exists(core) {
                    continue;
                }
                self.core_slots
                    .forget(core, &self.live_connections, &self.connections);
                self.connections[index].value = None;
                self.clear_empty_reader_slot(index);
                crate::fast_path::clear_fast_path_reclaimed_slot(
                    &mut self.fast_path,
                    &mut self.fast_path_write_grad_candidates,
                    &mut self.io,
                    index,
                    core,
                );
                vacate(&mut self.live_connections, index);
                give_back(&mut self.free_connections, &self.connections, index);
                self.ports.give(port, binding);
            }
            if self.holding != 0 {
                for index in 0..self.held_flows.len() {
                    if let Some((id, held)) = self.held_flows[index]
                        && !self.endpoint.connection_exists(id)
                    {
                        self.held_flows[index] = None;
                        self.holding -= 1;
                        self.reclaimed_flow(held);
                    }
                }
            }
        }
        self.reclaimed = reclaimed;
        if !self.time_wait_flows.due.is_empty() {
            self.maintain_time_wait_flows();
        }
        Ok(())
    }
}
