use super::*;
use crate::fast_path_core::ticks_from_us;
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
#[cfg(feature = "tx-acceptance")]
use ntcp_io::TxToken;

pub(super) struct PendingFrame {
    attempt: ntcp::TransmitAttempt,
    owner: Option<ntcp::ConnectionId>,
    #[cfg(feature = "tx-acceptance")]
    stream_start: Option<u64>,
    context: Option<EgressContext>,
    ticket: Option<SubmissionTicket>,
    ip_len: usize,
    resident_ip_len: usize,
    held: bool,
    group: Option<ntcp::TransmitGroup>,
    scalar: bool,
    data: bool,
}
#[cfg(test)]
impl PendingFrame {
    pub(super) fn is_scalar(&self) -> bool { self.scalar }
    pub(super) fn has_context(&self) -> bool { self.context.is_some() }
    pub(super) fn has_group(&self) -> bool { self.group.is_some() }
    pub(super) fn has_owner(&self) -> bool { self.owner.is_some() }
    pub(super) fn owner(&self) -> Option<ntcp::ConnectionId> { self.owner }
    pub(super) fn is_held(&self) -> bool { self.held }
}
pub(super) struct TxSlot {
    pub bytes: [u8; 144],
    pub pending: Option<PendingFrame>,
}

struct RetainedEgress {
    context: EgressContext,
    #[cfg(feature = "tx-acceptance")]
    stream_start: Option<u64>,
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
            #[cfg(feature = "tx-acceptance")]
            stream_start: egress.stream_start,
            context: Some(egress.context),
            ip_len: egress.ip_len,
            resident_ip_len: egress.resident_ip_len,
            ticket: failure.is_none().then(SubmissionTicket::connection),
            held: false,
            group: None,
            scalar: true,
            data,
        });
        failure.map_or(Ok(()), |e| Err(Error::Backend(e)))
    }
}

#[inline(always)]
fn write_eth_prefix(dst: &mut [u8], link: Link, ipv4: bool) {
    if let Link::Ethernet { local_mac, next_hop } = link {
        if let EthernetNextHop::Fixed(mac) = next_hop {
            dst[..6].copy_from_slice(&mac);
        }
        dst[6..12].copy_from_slice(&local_mac);
        dst[12..14].copy_from_slice(&(if ipv4 { 0x0800u16 } else { 0x86dd }).to_be_bytes());
    }
}

#[inline(always)]
fn tx_outcome_to_backend(
    res: core::result::Result<TxOutcome, TransmitError>,
    failure: &mut Option<io::Error>,
) -> BackendOutcome {
    match res {
        Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
        Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
        Err(error) => {
            *failure = Some(transmit_error_to_io(error));
            BackendOutcome::Unknown
        }
    }
}

/// Takes room for up to `messages` ICMP messages and lets the host queue as many as there is room for.
#[cold]
fn take_icmp_room(host: &mut Host, endpoint: &mut Endpoint, messages: usize) -> ntcp::Taken {
    let (each, once) = host.icmp_growth();
    let messages = messages.min(endpoint.buffer_room().saturating_sub(once) / each.max(1));
    let taken = endpoint.take(messages * each + once);
    host.allow_icmp(if taken.is_some() { messages } else { 0 });
    taken.unwrap_or_default()
}

#[cold]
fn settle_icmp_room(host: &mut Host, endpoint: &mut Endpoint, charge: &mut usize, taken: ntcp::Taken) {
    host.allow_icmp(0);
    let new = host.icmp_memory();
    if new == *charge {
        return endpoint.settle(taken, 0, 0);
    }
    *charge = new;
    endpoint.settle_embedding(taken, new);
}

#[inline(always)]
fn service_changes(host: &mut Host, endpoint: &mut Endpoint, icmp_charge: &mut usize, now: Instant) -> Result<()> {
    if host.reassembly_holds() {
        return service_held_fragments(host, endpoint, icmp_charge, now);
    }
    if let Some(error) = host.service_changes(endpoint, now)?.first_error {
        return Err(error.into());
    }
    Ok(())
}

/// Fragments that expire are answered with ICMP messages.
#[cold]
#[inline(never)]
fn service_held_fragments(host: &mut Host, endpoint: &mut Endpoint, icmp_charge: &mut usize, now: Instant) -> Result<()> {
    let taken = take_icmp_room(host, endpoint, host.icmp_output_limit());
    let report = host.service_changes(endpoint, now);
    settle_icmp_room(host, endpoint, icmp_charge, taken);
    if let Some(error) = report?.first_error {
        return Err(error.into());
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn service_push_changes(host: &mut Host, endpoint: &mut Endpoint, icmp_charge: &mut usize, now: Instant) -> Result<()> {
    service_changes(host, endpoint, icmp_charge, now)
}

#[inline]
fn stateless_unroutable_drop_reason(error: &ntcp_host::Error) -> Option<DropReason> {
    match error {
        ntcp_host::Error::Path(path::Error::NoRoute) => Some(DropReason::IpOutnoroutes),
        ntcp_host::Error::Path(
            path::Error::SourceNotOwned
            | path::Error::InvalidArgument
            | path::Error::Ambiguous
            | path::Error::Invalidated
            | path::Error::StaleHandle
            | path::Error::SelectionChanged
            | path::Error::StaleGeneration,
        )
        | ntcp_host::Error::Unsupported => Some(DropReason::StaleEgress),
        _ => None,
    }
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

// Save the connection generation before delivery can take ownership of the frame.
fn rx_data_id(endpoint: &Endpoint, ip: ntcp::IpMetadata, tcp: &[u8]) -> Option<ntcp::ConnectionId> {
    use ntcp::wire::{ACK, FIN, RST, SYN};
    use std::net::IpAddr::V4;

    let (V4(src), V4(dst)) = (ip.source, ip.destination) else { return None };
    let header = tcp.first_chunk::<20>()?;
    let offset = usize::from(header[12] >> 4) * 4;
    if offset < header.len() || offset >= tcp.len() || header[13] & (ACK | SYN | FIN | RST) != ACK {
        return None;
    }
    endpoint.fast_path_rx_data_id(dst, src, *tcp.first_chunk()?)
}

/// O(1) inline pre-filter before calling out-of-line `deliver_burst_slow_run`.
#[inline(always)]
pub(crate) fn burst_pair_may_batch(a: RxBurstSlot, b: RxBurstSlot) -> bool {
    if a.data.is_null() || b.data.is_null() {
        return false;
    }
    let (la, lb) = (usize::from(a.len), usize::from(b.len));
    if la < 54 || lb < 54 {
        return false;
    }
    #[allow(unsafe_code)]
    // SAFETY: both active burst slots point to at least 54 initialized bytes
    // valid until `release_rx_burst`.
    let (fa, fb) = unsafe { (core::slice::from_raw_parts(a.data, la), core::slice::from_raw_parts(b.data, lb)) };
    let eth = [fa[12], fa[13]];
    if eth != [fb[12], fb[13]] {
        return false;
    }
    if eth == [0x08, 0x00] {
        fa[14] == 0x45 && fb[14] == 0x45 && fa[23] == 6 && fb[23] == 6
            && fa[34..38] == fb[34..38] && fa[26..34] == fb[26..34]
    } else if eth == [0x86, 0xdd] {
        la >= 74 && lb >= 74 && fa[20] == 6 && fb[20] == 6
            && fa[54..58] == fb[54..58] && fa[22..54] == fb[22..54]
    } else {
        false
    }
}

/// Uninitialized stack buffer for up to `RX_BURST_MAX` [`ntcp::BatchSegment`]s.
struct BatchSegments<'a> {
    slots: [core::mem::MaybeUninit<ntcp::BatchSegment<'a>>; RX_BURST_MAX],
    len: usize,
}

impl<'a> BatchSegments<'a> {
    #[inline(always)]
    fn new() -> Self {
        Self { slots: [const { core::mem::MaybeUninit::uninit() }; RX_BURST_MAX], len: 0 }
    }
    #[inline(always)]
    fn push(&mut self, seg: ntcp::BatchSegment<'a>) {
        debug_assert!(self.len < RX_BURST_MAX);
        self.slots[self.len].write(seg);
        self.len += 1;
    }
    #[inline(always)]
    fn len(&self) -> usize { self.len }
    #[inline(always)]
    fn as_mut_slice(&mut self) -> &mut [ntcp::BatchSegment<'a>] {
        #[allow(unsafe_code)]
        // SAFETY: `self.slots[..self.len]` were initialized by `push`, and
        // `MaybeUninit<T>` has identical layout to `T`.
        unsafe { core::slice::from_raw_parts_mut(self.slots.as_mut_ptr().cast(), self.len) }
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
            unsafe { slot.assume_init_drop(); }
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

// Count only stream bytes. On a reserved scalar these are the shared bytes,
// before Ethernet padding. The optional keepalive octet is resident in the header.
#[cfg(feature = "tx-acceptance")]
fn tx_token(owner: Option<ntcp::ConnectionId>, stream_start: Option<u64>, payload_len: usize) -> TxToken {
    if payload_len == 0 {
        return TxToken::Control;
    }
    match (owner, stream_start) {
        (Some(core), Some(start)) => TxToken::data(core.index(), core.generation(), start, payload_len),
        _ => TxToken::Invalid,
    }
}

#[inline(always)]
fn transmit_control<P: PacketIo>(io: &mut P, packet: &[u8]) -> io::Result<TxOutcome> {
    #[cfg(feature = "tx-acceptance")]
    { io.transmit_tagged(packet, TxToken::Control) }
    #[cfg(not(feature = "tx-acceptance"))]
    { io.transmit(packet) }
}

#[inline(always)]
fn transmit_tcp<P: PacketIo>(
    io: &mut P,
    packet: &ntcp::TxPacket<'_>,
    request: TransmitRequest,
    #[cfg(feature = "tx-acceptance")] token: TxToken,
) -> core::result::Result<TxOutcome, TransmitError> {
    #[cfg(feature = "tx-acceptance")]
    { io.transmit_packet_tagged(packet, request, token) }
    #[cfg(not(feature = "tx-acceptance"))]
    { io.transmit_packet(packet, request) }
}

fn transmit_slot_packet<P: PacketIo>(
    io: &mut P,
    header: &[u8],
    parts: &[ntcp::TxPart<'_>],
    total_wire_len: usize,
    minimum: usize,
    request: TransmitRequest,
    #[cfg(feature = "tx-acceptance")] token: TxToken,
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
        transmit_tcp(io, &packet, request, #[cfg(feature = "tx-acceptance")] token)
    } else {
        let packet = ntcp::TxPacket {
            header,
            payload: parts,
        };
        transmit_tcp(io, &packet, request, #[cfg(feature = "tx-acceptance")] token)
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
const MAX_COOKIE_RETARGET_HOPS: u8 = 8;

// A SYN a member takes in itself (`take_syn`): its flow, whether the member
// holds a redirect slot for its owner, whether it was already redirected to a
// listener worker, and what a handoff of it carries.
struct Syn {
    local: SocketAddrV4,
    remote: SocketAddrV4,
    held: bool,
    redirected: bool,
    from_pending: bool,
    cookie_hops: u8,
    packet: ReceivedPacket,
    reassembled: Option<ntcp_host::Envelope>,
}
const RETAINED_NONE: u32 = u32::MAX;

struct RetainedNode {
    item: RetainedInput,
    next: u32,
}

struct OwnerChain {
    head: u32,
    tail: u32,
    in_order: bool,
    // A backlog drop can leave this set until the next walk.
    check_ptbs: bool,
}

/// Strictly O(1) per-owner FIFO retained receive queue with preallocated node
/// storage: rotating a blocked multi-packet owner to the back moves one owner
/// ID in O(1) without scanning or disturbing per-owner packet order.
pub(crate) struct RetainedQueue {
    total: usize,
    nodes: Vec<Option<RetainedNode>>,
    free: Vec<u32>,
    /// The owners in the order of their turns.
    order: VecDeque<ntcp::ConnectionId>,
    /// Those that had their turn in vain in the replay under way, in that
    /// order. Empty outside of a replay.
    tried: VecDeque<ntcp::ConnectionId>,
    chains: HashMap<ntcp::ConnectionId, OwnerChain>,
}

impl RetainedQueue {
    pub(crate) fn with_capacity(cap: usize) -> Result<Self> {
        if u32::try_from(cap).is_err() || cap == RETAINED_NONE as usize {
            return Err(Error::Capacity);
        }
        let mut nodes = Vec::new();
        nodes.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
        nodes.resize_with(cap, || None);
        let mut free = Vec::new();
        free.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
        free.extend((0..cap as u32).rev());
        let mut order = VecDeque::new();
        order.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
        let mut tried = VecDeque::new();
        tried.try_reserve_exact(cap).map_err(|_| Error::Capacity)?;
        let mut chains = HashMap::new();
        chains
            .try_reserve(cap.checked_mul(2).ok_or(Error::Capacity)?)
            .map_err(|_| Error::Capacity)?;
        Ok(Self { nodes, free, order, tried, chains, total: 0 })
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.total == 0
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.total
    }

    #[inline]
    fn has_owner(&self, owner: ntcp::ConnectionId) -> bool {
        self.chains.contains_key(&owner)
    }

    /// What is charged for the frames in it.
    pub(crate) fn frame_bytes(&self) -> usize {
        self.nodes.iter().flatten().filter_map(|node| node.item.frame.as_ref()).map(|(frame, _)| frame.truesize()).sum()
    }

    #[cfg(debug_assertions)]
    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.tried.clear();
        self.chains.clear();
        for slot in &mut self.nodes {
            *slot = None;
        }
        self.free.clear();
        self.free.extend((0..self.nodes.len() as u32).rev());
        self.total = 0;
    }

    fn push(
        &mut self,
        owner: ntcp::ConnectionId,
        item: RetainedInput,
    ) -> Option<RetainedInput> {
        let Some(idx) = self.free.pop() else {
            return Some(item);
        };
        let check_ptbs = matches!(item.icmp, Some((IcmpWork::CompletePtb, _)));
        self.nodes[idx as usize] = Some(RetainedNode { item, next: RETAINED_NONE });
        self.total += 1;
        match self.chains.entry(owner) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let chain = entry.get_mut();
                self.nodes[chain.tail as usize].as_mut().unwrap().next = idx;
                chain.tail = idx;
                chain.check_ptbs |= check_ptbs;
                if !chain.in_order {
                    chain.in_order = true;
                    self.order.push_back(owner);
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(OwnerChain { head: idx, tail: idx, in_order: true, check_ptbs });
                self.order.push_back(owner);
            }
        }
        None
    }

    fn push_front(&mut self, owner: ntcp::ConnectionId, item: RetainedInput) {
        let idx = self.free.pop().expect("popped retained node returns free slot");
        let check_ptbs = matches!(item.icmp, Some((IcmpWork::CompletePtb, _)));
        self.total += 1;
        match self.chains.entry(owner) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let chain = entry.get_mut();
                let old_head = chain.head;
                self.nodes[idx as usize] = Some(RetainedNode { item, next: old_head });
                chain.head = idx;
                chain.check_ptbs |= check_ptbs;
                if !chain.in_order {
                    chain.in_order = true;
                    self.order.push_back(owner);
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                self.nodes[idx as usize] = Some(RetainedNode { item, next: RETAINED_NONE });
                entry.insert(OwnerChain { head: idx, tail: idx, in_order: true, check_ptbs });
                self.order.push_back(owner);
            }
        }
    }

    fn pop_front_owner(&mut self) -> Option<ntcp::ConnectionId> {
        while let Some(owner) = self.order.pop_front() {
            if let Some(chain) = self.chains.get_mut(&owner) {
                chain.in_order = false;
                return Some(owner);
            }
        }
        None
    }

    fn push_back_owner(&mut self, owner: ntcp::ConnectionId) {
        if let Some(chain) = self.chains.get_mut(&owner)
            && !chain.in_order
        {
            chain.in_order = true;
            self.order.push_back(owner);
        }
    }

    /// The turn of `owner`, which `pop_front_owner` gave, was in vain. It gets
    /// no other before `end_replay`, whatever is retained for it until then.
    fn turn_in_vain(&mut self, owner: ntcp::ConnectionId) {
        if let Some(chain) = self.chains.get_mut(&owner)
            && !chain.in_order
        {
            chain.in_order = true;
            self.tried.push_back(owner);
        }
    }

    /// Puts the owners whose turn was in vain behind all others.
    fn end_replay(&mut self) {
        self.order.append(&mut self.tried);
    }

    fn pop_front_for_owner(&mut self, owner: ntcp::ConnectionId) -> Option<RetainedInput> {
        let head = self.chains.get(&owner)?.head;
        let node = self.nodes[head as usize].take().unwrap();
        self.free.push(head);
        self.total -= 1;
        if node.next == RETAINED_NONE {
            self.chains.remove(&owner);
        } else {
            self.chains.get_mut(&owner).unwrap().head = node.next;
        }
        Some(node.item)
    }

    /// `pop_front_for_owner` for an owner that keeps its turn if it has more.
    fn remove_front(&mut self, owner: ntcp::ConnectionId) -> Option<RetainedInput> {
        let item = self.pop_front_for_owner(owner)?;
        if !self.has_owner(owner) {
            self.order.retain(|&other| other != owner);
        }
        Some(item)
    }

    // Walk one owner's chain once in arrival order. `previous` is the last
    // skipped node, so receive work keeps both its FIFO and its owner's turn.
    fn take_ptb(
        &mut self,
        owner: ntcp::ConnectionId,
        previous: &mut u32,
    ) -> Option<(DeferredIcmp, RetainedInput)> {
        let chain = self.chains.get_mut(&owner)?;
        if !chain.check_ptbs {
            return None;
        }
        let mut cur = if *previous == RETAINED_NONE {
            chain.head
        } else {
            self.nodes[*previous as usize].as_ref().unwrap().next
        };
        while cur != RETAINED_NONE {
            let node = self.nodes[cur as usize].as_ref().unwrap();
            if let Some((IcmpWork::CompletePtb, ptb)) = node.item.icmp {
                if *previous == RETAINED_NONE {
                    return Some((ptb, self.remove_front(owner).unwrap()));
                }
                let node = self.nodes[cur as usize].take().unwrap();
                self.nodes[*previous as usize].as_mut().unwrap().next = node.next;
                if chain.tail == cur {
                    chain.tail = *previous;
                }
                self.free.push(cur);
                self.total -= 1;
                return Some((ptb, node.item));
            }
            *previous = cur;
            cur = node.next;
        }
        chain.check_ptbs = false;
        None
    }

    fn rekey_non_icmp(
        &mut self,
        old_owner: ntcp::ConnectionId,
        replacement: ntcp::ConnectionId,
    ) {
        if old_owner == replacement {
            return;
        }
        let Some(old_chain) = self.chains.remove(&old_owner) else {
            return;
        };
        let (mut kept_head, mut kept_tail) = (RETAINED_NONE, RETAINED_NONE);
        let (mut moved_head, mut moved_tail) = (RETAINED_NONE, RETAINED_NONE);
        let mut cur = old_chain.head;
        while cur != RETAINED_NONE {
            let node = self.nodes[cur as usize].as_mut().unwrap();
            let next = node.next;
            node.next = RETAINED_NONE;
            if node.item.icmp.is_some() {
                if kept_head == RETAINED_NONE {
                    kept_head = cur;
                } else {
                    self.nodes[kept_tail as usize].as_mut().unwrap().next = cur;
                }
                kept_tail = cur;
            } else {
                node.item.owner = replacement;
                if moved_head == RETAINED_NONE {
                    moved_head = cur;
                } else {
                    self.nodes[moved_tail as usize].as_mut().unwrap().next = cur;
                }
                moved_tail = cur;
            }
            cur = next;
        }
        if kept_head != RETAINED_NONE {
            self.chains.insert(
                old_owner,
                OwnerChain { head: kept_head, tail: kept_tail, ..old_chain },
            );
        }
        if moved_head != RETAINED_NONE {
            match self.chains.entry(replacement) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    let chain = entry.get_mut();
                    self.nodes[chain.tail as usize].as_mut().unwrap().next = moved_head;
                    chain.tail = moved_tail;
                    if !chain.in_order {
                        chain.in_order = true;
                        self.order.push_back(replacement);
                    }
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(OwnerChain { head: moved_head, tail: moved_tail, in_order: true, check_ptbs: false });
                    self.order.push_back(replacement);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn internal_snapshot(&self) -> RetainedQueueInternalSnap {
        let order: Vec<(usize, u64)> = self
            .order
            .iter()
            .map(|id| (id.index(), id.generation()))
            .collect();
        let mut chains: Vec<((usize, u64), bool, Vec<(usize, Vec<u8>, bool)>)> = Vec::new();
        for (&owner, chain) in &self.chains {
            let mut items = Vec::new();
            let mut cur = chain.head;
            while cur != RETAINED_NONE {
                let node = self.nodes[cur as usize].as_ref().expect("live retained node");
                let bytes = match &node.item.frame {
                    Some((frame, _)) => frame.to_vec(),
                    None => node.item.bytes[..node.item.len].to_vec(),
                };
                items.push((node.item.len, bytes, node.item.icmp.is_some()));
                cur = node.next;
            }
            chains.push(((owner.index(), owner.generation()), chain.in_order, items));
        }
        chains.sort_by_key(|(owner, _, _)| *owner);
        RetainedQueueInternalSnap {
            order,
            chains,
            total: self.total,
            free_len: self.free.len(),
            capacity: self.nodes.len(),
        }
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct RetainedQueueInternalSnap {
    pub(crate) order: Vec<(usize, u64)>,
    pub(crate) chains: Vec<((usize, u64), bool, Vec<(usize, Vec<u8>, bool)>)>,
    pub(crate) total: usize,
    pub(crate) free_len: usize,
    pub(crate) capacity: usize,
}

/// How long a link that empties by itself may stand still, in microseconds.
/// One IEEE 802.3 PAUSE frame stops a link for at most 65,535 quanta of 512
/// bit times, 3.36 ms at 10 Gb/s: from that speed on, such a link has moved
/// again by then. A slower link, or one that is paused again and again, can
/// stand still for longer. The time is only as fine as the caller's clock: if
/// that moves in steps of 4 ms or more, one step during a far shorter stop
/// counts as all of it.
pub(crate) const LINK_STILL_US: u64 = 4_000;

/// How often a member whose device holds chunks asks it for them while somebody in its group is short of memory, in
/// microseconds.
const DEVICE_LOOK_US: u64 = 1_000;

/// Since when the link has got nothing done, watched while packets are
/// retained. It has got something done when the backend took a frame, whoever
/// sent it (`tx_submitted`), or reclaimed a transmit descriptor or buffer.
///
/// Until then the network leaves its input in the device, once every place for
/// retained packets is taken or the receive budget went into trying them again
/// in vain. If the link stays still for `LINK_STILL_US`, waiting is of no use:
/// the peer may need this very reception to make room, as on a local socket.
///
/// Reception never waits like that for a retained packet that the link can't
/// help: its connection's frame is held until the neighbour's address is
/// known, which takes input, or its handoff from the fast path is refused.
/// Trying these again uses no receive budget, and when no place is free, they
/// give theirs up.
#[derive(Default)]
pub(crate) struct LinkWatch {
    /// When the link last got something done, or the first packet was retained.
    since: Instant,
    /// `tx_submitted` at that time.
    submitted: u64,
    /// The last drive that offered the blocked frames again.
    offered: Instant,
}

impl LinkWatch {
    fn start(now: Instant, submitted: u64) -> Self {
        Self { since: now, submitted, offered: now }
    }
    /// Its two times as ages, and whether frames went out since. Only what
    /// `replay_and_watch_link` can tell apart: nothing older than the limit.
    #[cfg(test)]
    pub(crate) fn internal_snapshot(&self, now: Instant, submitted: u64, limit: u64) -> (u64, u64, bool) {
        ((self.offered - self.since).min(limit), (now - self.since).min(limit), submitted != self.submitted)
    }
}

// Host has already validated and correlated both kinds. Only a PTB must
// finish at the end of the reservation, before selecting more output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IcmpWork {
    CompletePtb,
    Replay,
}

pub(super) struct RetainedInput {
    // A receive buffer, holding the datagram's copy unless `frame` holds it.
    bytes: Vec<u8>,
    len: usize,
    // For a datagram longer than `bytes`: the frame it arrived in, charged
    // with its truesize, and where the datagram's `len` bytes start in its
    // memory: the frame is trimmed to the TCP segment
    // (`Host::input_datagram_frame`), and trimming releases nothing, so they
    // stay valid while it lives.
    frame: Option<(RxFrame, *const u8)>,
    owner: ntcp::ConnectionId,
    envelope: Option<ProcessedEnvelope>,
    icmp: Option<(IcmpWork, DeferredIcmp)>,
    metadata: ntcp::RxPacketMetadata,
    #[cfg(feature = "arrival-log")]
    stamp: Option<crate::arrival::SavedStamp>,
}

impl RetainedInput {
    fn datagram(&self) -> &[u8] {
        match &self.frame {
            #[allow(unsafe_code)]
            // SAFETY: `datagram` points at `len` bytes of the frame's memory,
            // which stay valid and unchanged while `self` holds the frame.
            Some((_, datagram)) => unsafe { core::slice::from_raw_parts(*datagram, self.len) },
            None => &self.bytes[..self.len],
        }
    }
}

impl<P: PacketIo> Network<P> {
    /// Stops the network for good. `failure` keeps the first error as the device gave it, with its OS code; what this
    /// gives back is a copy.
    pub(crate) fn stop_with_error(&mut self, error: io::Error) -> Error {
        let returned = io::Error::new(error.kind(), error.to_string());
        self.stop_without_report(error);
        self.told = self.ready.queued;
        Error::Backend(returned)
    }
    // A successful operation cannot return this failure. Count NetworkStopped as news
    // until a drive or drain tells the caller.
    #[cold]
    pub(crate) fn stop_without_report(&mut self, error: io::Error) {
        self.stopped = true;
        self.stopped_event = true;
        self.ready.queued += 1;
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
        self.failure.get_or_insert(error);
    }
    #[cold]
    pub(crate) fn report_stop(&mut self) -> Error {
        self.told = self.ready.queued;
        Error::Stopped
    }
    /// Ends a drive that went on after the network had stopped. A connection raises no event for what came in since.
    #[cold]
    #[inline(never)]
    fn end_stopped_drive(&mut self) -> Error {
        let error = self.failure.take().unwrap();
        self.stop_with_error(error)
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
    /// Advances the stack at `now`: receives, runs due timers, transmits, and collects events.
    ///
    /// `Stopped` and `TimeWentBackwards` did nothing. Any other error has stopped the network for
    /// good, with [`Event::NetworkStopped`], a `Closed` for each connection, and the cause in
    /// `failure`. Output the backend cannot take for now is no error.
    pub fn drive(&mut self, now: Instant, budget: WorkBudget) -> Result<DriveReport> {
        let report = if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_INACTIVE {
            self.drive_fast_enabled(now, budget)
        } else if self.io.layer() == PacketLayer::Ethernet {
            self.drive_ethernet_ordinary(now, budget)
        } else {
            self.drive_impl::<false, false>(now, budget)
        };
        #[cfg(debug_assertions)]
        if report.is_ok() { self.assert_charge_balanced(); }
        report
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
        if self.rearm_fast_path_if_active() {
            return self.drive_fast_enabled(now, budget);
        }
        let res = self.drive_ethernet_ordinary(now, budget);
        let _ = self.rearm_fast_path_if_active();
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
        self.tx_epoch += 1;
        if let Some(inlet) = &self.inlet {
            inlet.begin();
        }
        self.endpoint.poll_shared_memory();
        match self.advance_time(now) {
            Ok(()) => {}
            Err(error @ Error::Tcp(EndpointError::Connection(ntcp::Error::AmbiguousTimeJump))) => {
                return Err(self.stop_with_cause(error));
            }
            Err(error) => return Err(error),
        }
        let mut report = DriveReport::default();
        let (mut fast_tx_segs, mut fast_tx_subs) = if FAST_PATH && self.fast_path_active_flag {
            self.prepare_drive_fast_path(budget.receive, budget.transmit, &mut report.tx_blocked)?
        } else {
            (0, 0)
        };
        if FAST_PATH {
            report.transmitted += fast_tx_segs;
        }
        let discarded = self.drop_total();
        let result = self.drive_inner::<FAST_PATH, ETHERNET>(
            now,
            budget,
            &mut report,
            &mut fast_tx_segs,
            &mut fast_tx_subs,
        );
        report.discarded = (self.drop_total() - discarded) as usize;
        self.wake_members_for_memory();
        if let Some(flows) = &mut self.flows {
            let (holds, short) = (self.endpoint.tx_store().arena().held() != 0, self.endpoint.take_short_of_memory());
            if holds || short {
                let again = now.saturating_add(ticks_from_us(self.config.tcp.connection.timebase, DEVICE_LOOK_US).max(1));
                flows.device_holds(holds, short, again);
            }
        }
        self.counters.received += report.received as u64;
        self.counters.transmitted += if FAST_PATH {
            report.transmitted.saturating_sub(fast_tx_segs) as u64
        } else {
            report.transmitted as u64
        };
        if let Err(error) = result {
            return Err(match error {
                Error::Backend(error) => self.stop_with_error(error),
                other => {
                    if cfg!(debug_assertions) {
                        panic!("drive: broken invariant: {other}");
                    }
                    self.stop_with_cause(other)
                }
            });
        }
        // The device may have failed where nobody could return that. The stop is an event, which
        // `events_pending` would look for next.
        if self.stopped_event {
            return Err(self.end_stopped_drive());
        }
        report.events_pending = self.events_pending();
        self.told = self.ready.queued;
        Ok(report)
    }

    /// Pushes queued output for connection `id` alone at `now` (Linux `tcp_push`),
    /// respecting autocorking, output reservations, ARP resolution, and `PUSH_FRAMES`.
    ///
    /// Errors are those of [`Self::drive`], and `InvalidHandle`, which did nothing.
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
                net.push_turn::<true, false, _>(id, |_, _, _| Ok(((), Some(now))))?
            } else {
                net.push_turn::<false, false, _>(id, |_, _, _| Ok(((), Some(now))))?
            };
            report.expect("standalone push supplies a time").1
        })
    }

    // `prepare` may queue a write and choose whether to push it; write result survives later errors.
    #[inline(always)]
    pub(super) fn push_turn<const FAST_PATH: bool, const WRITE: bool, R>(
        &mut self,
        id: ConnId,
        prepare: impl FnOnce(&mut ConnectionTurn<'_>, &mut Endpoint, usize) -> Result<(R, Option<Instant>)>,
    ) -> Result<(R, Option<TimedPush>)> {
        self.running()?;
        if FAST_PATH && self.has_fast_path_drive_work() {
            core::hint::cold_path();
            self.sync_fast_path_conn_for_write(id)?;
        }
        let mut owner = id.turn::<WRITE>(self.instance, &mut self.connections)?;
        let (written, time) = prepare(&mut owner, &mut self.endpoint, self.config.tx_timestamp_phases)?;
        let Some(now) = time else {
            return Ok((written, None));
        };
        if let Err(error) = advance_clock(&mut self.endpoint, &mut self.empty_reader, &mut self.now, now) {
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
                Ok(Some(held)) => {
                    #[cfg(feature = "arrival-log")]
                    {
                        let core = owner.connection.core;
                        self.output_held(id.slot, core);
                    }
                    return Ok((written, Some((now, Ok(held)))));
                }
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
                && let Err(error) =
                    service_push_changes(&mut self.host, &mut self.endpoint, &mut self.icmp_charge, now)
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
                    fresh_egress!(self).offer_fresh_or_group(
                        self.fresh_group,
                        &mut self.tx[index],
                        core,
                        follow,
                        &mut report,
                    )
                } else {
                    Ok(FreshResult::Reservation(None))
                };
                match fresh {
                    Ok(FreshResult::Done { idle, data_in_device }) => {
                        if data_in_device {
                            owner.connection.mark_in_device(tx_position(
                                self.tx_completion,
                                self.tx_epoch,
                                self.tx_submitted,
                            ));
                        }
                        if idle {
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
                if pending.held { self.tx_held += 1; } else { self.tx_pending += 1; }
            }
            let idle = match done {
                Ok(idle) => idle,
                Err(error) => break 'push Err(error),
            };
            let more = !idle && frame == PUSH_FRAMES && waiting.is_none() && self.endpoint.output_selectable(core);
            if self.tx_held != held
                && let Err(error) = self.drain_control_output(now, PUSH_FRAMES, false, &mut report)
            {
                break 'push Err(error);
            }
            Ok(more)
        };
        let more = match result.and_then(|more| self.flush_transmit_mode::<FAST_PATH>().map(|()| more)) {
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
        if FAST_PATH && self.fast_path_drive_mode == crate::FAST_PATH_DRIVE_QUIESCED {
            core::hint::cold_path();
            let _ = self.rearm_fast_path_if_active();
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
    /// Earliest instant the network next has work for a drive (`Some(self.now)` when work is
    /// pending immediately, `None` after a reported stop or when idle with no armed timers). While the backend's
    /// link is down, work to send is due a millisecond after the last drive.
    ///
    /// Does not replace `more_work` of the last report: input left for want of budget shows only
    /// there. Holds until the next call on the network. If that raises an event, also for another
    /// connection, a drive is due at once and tells of it in `events_pending`: `Readable` after a
    /// read that left some, or `Writable` for a writer that the memory it gave back lets go on.
    /// It is due once: a caller that leaves it undrained after that drive, or after a drain that
    /// said `more`, may sleep.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.stopped {
            return (self.stopped_event && self.ready.queued != self.told).then_some(self.now);
        }
        let due = if self.work_pending() || self.events_untold() { Some(self.now) } else { self.timer_deadline() };
        let (refused, retry) = self.tx_retry;
        if refused == self.tx_epoch && !self.teardown_requested {
            // Whatever is due before the retry would only be refused too.
            return due.map(|at| at.max(retry));
        }
        due
    }
    pub(crate) fn work_pending(&self) -> bool {
        !self.retained.is_empty()
            || self.teardown_requested
            || self.tx_staged != 0
            || self.has_staged_fast_path_tx()
            || if self.tx_held == 0 {
                self.endpoint.has_pending_output()
            } else {
                self.tx_pending != 0 || self.endpoint.has_queued_output()
            }
    }
    // Whether an event waits that no drive or drain has told of, in the network's own queues or in
    // the stack. One that joins others of its connection counts, too: the caller may know of none of
    // them, as a read of the end queues `Readable` again and tells nobody.
    #[inline]
    fn events_untold(&self) -> bool {
        self.ready.queued != self.told && self.event_queued() || self.events_uncollected()
    }
    // Whether the stack has events for the next drive to collect. One raised outside a drive, or by
    // the maintenance that ends one, may be the last that its connection hears: a writer woken by
    // returned memory has no retry timer any more. A drive collects all of them, but none while the
    // network's own queue is full. That takes a drain, and to call it due would keep a caller awake.
    #[inline]
    fn events_uncollected(&self) -> bool {
        self.endpoint.has_events() && self.events.len() < self.event_capacity
    }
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
        let rem_fast = if self.fast_path.as_ref().is_some_and(|fp| fp.tx_staged_since_flush != 0) {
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
    #[inline(always)]
    fn offer_fresh_or_group(
        mut self,
        fresh_group: Option<FreshGroupConfig>,
        slot: &mut TxSlot,
        core: ntcp::ConnectionId,
        finish_owner: bool,
        report: &mut DriveReport,
    ) -> Result<FreshResult> {
        match self.offer_fresh(slot, core, finish_owner, report)? {
            FreshResult::Unavailable => match fresh_group {
                Some(cfg) => Ok(self
                    .try_offer_fresh_group(cfg, slot, core, finish_owner, report)?
                    .unwrap_or(FreshResult::Reservation(None))),
                None => Ok(FreshResult::Reservation(None)),
            },
            other => Ok(other),
        }
    }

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
        let (gso_bytes, gso_segments) = match segmentation {
            Some(cap) => {
                let ip = if self.config.local_address.is_ipv4() { 20 } else { 40 };
                (aggregate_max_len.saturating_sub(self.config.link.offset() + ip + 60), cap.max_segments)
            }
            None => (0, 0),
        };
        if !self.endpoint.should_autocork(c.core, gso_bytes, gso_segments)? {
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
        let (offset, ipv4) = (config.link.offset(), config.local_address.is_ipv4());
        let (host, io, resolve, now) = (&mut *self.host, &mut *self.io, self.resolve, self.now);
        let track_completion = self.tx_completion != ntcp_io::TxCompletion::Synchronous;
        let (mut backend_error, mut would_block, mut segmentation_refused) = (None, false, false);

        let poll = self.endpoint.offer_fresh_transmit_group(
            now,
            core,
            group_cfg.limits,
            &mut slot.bytes,
            group_cfg.headroom,
            finish_owner,
            |group| {
                let (tcp_header_len, payload_len, segment_payload_len) =
                    (group.header_len(), group.payload_len(), group.segment_payload_len());
                let aggregate_tcp_len = tcp_header_len + payload_len;
                let segment_ip_len = group_cfg.ip_header + tcp_header_len + segment_payload_len;
                let segment_wire = (offset + segment_ip_len).max(if offset == 0 { 0 } else { 60 });
                if segment_ip_len > group_cfg.local_ip_mtu
                    || group_cfg.headroom + aggregate_tcp_len > group_cfg.aggregate_max_len
                    || group.segment_count().saturating_mul(segment_wire) > group_cfg.max_wire_bytes
                {
                    return None;
                }
                let header_fields = {
                    let (hdr, _) = group.plain_encapsulation()?;
                    if hdr.ecn() != 0 { return None; }
                    hdr.fields()
                };
                let mut prefix_buf = [0u8; 64];
                let prefix = &mut prefix_buf[..group_cfg.headroom];
                write_eth_prefix(prefix, config.link, ipv4);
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
                    |r| {
                        r.client == expected_route.client
                            && r.stamp == expected_route.stamp
                            && r.dscp == expected_route.dscp
                            && r.ip_header_len == expected_route.ip_header_len
                            && r.zone == expected_route.zone
                            && r.forwarding_destination == expected_route.forwarding_destination
                    },
                    |needed| group.take_neighbor_confirmation_if(needed),
                )?;
                group.headroom().copy_from_slice(prefix);
                let wire_header = group.header_frame();
                let request = TransmitRequest {
                    segmentation: Some(TcpSegmentationRequest { segment_payload_len }),
                    ..Default::default()
                };
                match group.with_tx_parts(|payload| {
                    transmit_tcp(
                        io, &ntcp::TxPacket { header: wire_header, payload }, request,
                        #[cfg(feature = "tx-acceptance")]
                        tx_token(Some(group.owner()), group.payload_stream_start(), payload_len),
                    )
                }) {
                    Ok(TxOutcome::Submitted) => Some(grant.receipt),
                    Ok(TxOutcome::WouldBlock) => { would_block = true; None }
                    Ok(TxOutcome::Rejected) => None,
                    Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                        segmentation_refused = true;
                        None
                    }
                    Err(TransmitError::Other(err)) => { backend_error = Some(err); None }
                }
            },
        )?;

        if segmentation_refused { self.counters.segmentation_refused += 1; }
        if let Some(err) = backend_error { return Err(Error::Backend(err)); }
        match poll {
            ntcp::FreshGroupPoll::Unavailable => Ok(would_block.then_some(FreshResult::Reservation(None))),
            ntcp::FreshGroupPoll::Empty { more_work } => {
                report.more_work |= more_work;
                Ok(Some(FreshResult::Done { idle: true, data_in_device: false }))
            }
            ntcp::FreshGroupPoll::Submitted { more_work, owner_drained, segments, .. } => {
                report.more_work |= !resolve && more_work;
                report.transmitted += segments;
                self.counters.segmented += 1;
                count_tcp_frame(self.tx_submitted, self.tcp_delta, segments as u64);
                Ok(Some(FreshResult::Done { idle: owner_drained, data_in_device: track_completion }))
            }
        }
    }

    #[inline(always)]
    fn offer_fresh(
        &mut self,
        slot: &mut TxSlot,
        core: ntcp::ConnectionId,
        finish_owner: bool,
        report: &mut DriveReport,
    ) -> Result<FreshResult> {
        let config = self.config;
        let (offset, ipv4) = (config.link.offset(), config.local_address.is_ipv4());
        let headroom = offset + if ipv4 { 20 } else { 40 };
        let (resolve, now) = (self.resolve, self.now);
        let track_completion = self.tx_completion != ntcp_io::TxCompletion::Synchronous;
        let (mut attempted, mut failure, mut data_in_device) = (None, None, false);
        let poll = {
            let (host, io) = (&mut *self.host, &mut *self.io);
            poll_fresh(
                self.endpoint,
                now,
                core,
                &mut slot.bytes,
                headroom,
                finish_owner,
                &mut |selected| {
                    write_eth_prefix(selected.headroom(), config.link, ipv4);
                    data_in_device = track_completion && selected.carries_payload();
                    let req = scalar_transmit_request(config.tcp.connection.tcp_checksum_offload);
                    #[cfg(feature = "tx-acceptance")]
                    let stream_start = selected.packet().tx_timestamp.map(|token| token.stream_range().start);
                    #[cfg(feature = "tx-acceptance")]
                    let token = tx_token(selected.packet().connection, stream_start, selected.payload_len());
                    let submission = host.submit_fresh_tcp(
                        selected,
                        now,
                        offset,
                        if offset == 0 { 0 } else { 60 },
                        resolve,
                        |pkt| tx_outcome_to_backend(
                            transmit_tcp(io, pkt, req, #[cfg(feature = "tx-acceptance")] token),
                            &mut failure,
                        ),
                    )?;
                    match submission {
                        ntcp_host::FreshSubmission::Submitted(receipt) => Some(receipt),
                        ntcp_host::FreshSubmission::Retained { context, receipt, .. } => {
                            attempted = Some(RetainedEgress {
                                context,
                                #[cfg(feature = "tx-acceptance")]
                                stream_start,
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
                Ok(FreshResult::Done { idle: true, data_in_device: false })
            }
            ntcp::FreshPoll::Submitted { more_work, owner_drained } => {
                report.more_work |= !resolve && more_work;
                note_submitted(report, self.tcp_delta, self.tx_submitted);
                Ok(FreshResult::Done { idle: owner_drained, data_in_device })
            }
            ntcp::FreshPoll::Reserved { more_work, attempt } => {
                let Some(egress) = attempted else {
                    return Ok(FreshResult::Reservation(Some((more_work, attempt))));
                };
                report.more_work |= !resolve && more_work;
                slot.retain_fresh(attempt, core, egress, data_in_device, failure)?;
                report.tx_blocked = true;
                self.counters.backend_backpressure += 1;
                Ok(FreshResult::Done { idle: false, data_in_device: false })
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
            .chain(self.device_deadline())
            .min();
        if !self.control.is_empty()
            && let Some(at) = self.host.next_neighbor_deadline()
        {
            return Some(deadline.map_or(at, |d| d.min(at)));
        }
        deadline
    }
    // Others in the group may wait for the room of what this member's device
    // has sent by now, and only a drive hears of that.
    #[inline]
    fn device_deadline(&self) -> Option<Instant> {
        if self.endpoint.tx_store().arena().held() == 0 { return None; }
        let again = self.now.saturating_add(ticks_from_us(self.config.tcp.connection.timebase, DEVICE_LOOK_US).max(1));
        self.flows.as_ref()?.device_deadline(self.endpoint.group_short_of_memory(), self.now, again)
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
        fast_tx_segs: &mut usize,
        fast_tx_subs: &mut usize,
    ) -> Result<()> {
        begin_member(&mut self.host, &mut self.member_probe);
        self.maintain_connections()?;
        debug_assert!(self.inlet.is_none() || !self.endpoint.has_listener_cookie_updates());
        if FAST_PATH && self.has_due_fast_path_delacks(now) {
            core::hint::cold_path();
            let rem_tx = budget.transmit.saturating_sub(*fast_tx_subs);
            let (segs, subs) = self.drive_due_fast_path_delacks(now, rem_tx, &mut report.tx_blocked)?;
            report.transmitted += segs;
            *fast_tx_segs += segs;
            *fast_tx_subs += subs;
        }
        report.more_work |= self.endpoint.on_timeout(now, budget.timers)?;
        service_changes(&mut self.host, &mut self.endpoint, &mut self.icmp_charge, now)?;
        if (budget.receive != 0 && !self.receive_free.is_empty())
            || !self.retained.is_empty()
            || self.inlet.as_ref().is_some_and(|i| i.pending())
        {
            let mut rx = std::mem::take(&mut self.rx);
            let received = self.drive_receive::<FAST_PATH, ETHERNET>(
                now,
                budget,
                &mut rx,
                report,
                fast_tx_segs,
                fast_tx_subs,
            );
            self.rx = rx;
            #[cfg(feature = "arrival-log")]
            self.arrival.publish();
            received?;
        }
        if FAST_PATH && self.drive_promote_due_fast_path_pto(now) {
            core::hint::cold_path();
            report.more_work |= self.endpoint.on_timeout(now, budget.timers)?;
        }
        if FAST_PATH && self.fast_path_has_handoff_pending() {
            core::hint::cold_path();
            let _ = self.retry_pending_fast_path_handoffs(now, true);
        }
        // What wants another drive whether or not the backend takes output.
        let input_work = report.more_work;
        let cold_egress_due = |this: &Self| {
            this.endpoint.has_pending_output()
                || this.icmp_due()
                || if this.shared_neighbors {
                    this.member_probe.as_ref().and_then(|p| p.idle(now)) != Some(false)
                } else {
                    !this.control.is_empty()
                        && (this.arp_input
                            || this.host.next_neighbor_deadline().is_some_and(|at| at <= now))
                }
        };
        let mut unsent_deferred_for_egress = false;
        if FAST_PATH && self.has_unsent_turns() {
            let rem_tx = budget.transmit.saturating_sub(*fast_tx_subs);
            if rem_tx != 0 {
                // Reserve half the remaining submission budget for cold `drive_egress`
                // (ARP/ICMP/SYN/retransmits/cold TCP) whenever it has due work,
                // alternating on `rem_tx == 1`, so bulk fast-path GSO senders cannot
                // starve cold control or data egress.
                let unsent_budget = if cold_egress_due(self) {
                    if rem_tx == 1 {
                        if (self.tx_epoch & 1) == 0 {
                            1
                        } else {
                            unsent_deferred_for_egress = true;
                            0
                        }
                    } else {
                        rem_tx / 2
                    }
                } else {
                    rem_tx
                };
                if unsent_budget != 0 {
                    let (unsent_segs, unsent_subs) =
                        self.drain_fast_path_unsent_tx(now, unsent_budget, report)?;
                    report.transmitted += unsent_segs;
                    *fast_tx_segs += unsent_segs;
                    *fast_tx_subs += unsent_subs;
                }
            }
        }
        let quiet = !self.endpoint.has_pending_output()
            && !self.icmp_due()
            && if self.shared_neighbors {
                self.member_probe.as_ref().and_then(|p| p.idle(now)) == Some(false)
            } else {
                self.control.is_empty()
            };
        if !quiet {
            let tx_before_egress = report.transmitted;
            let tx_budget = if FAST_PATH {
                budget.transmit.saturating_sub(*fast_tx_subs)
            } else {
                budget.transmit
            };
            self.drive_egress(now, tx_budget, report)?;
            if FAST_PATH
                && unsent_deferred_for_egress
                && report.transmitted == tx_before_egress
                && !report.tx_blocked
                && self.has_unsent_turns()
            {
                let rem_tx = budget.transmit.saturating_sub(*fast_tx_subs);
                if rem_tx != 0 {
                    let (unsent_segs, unsent_subs) =
                        self.drain_fast_path_unsent_tx(now, rem_tx, report)?;
                    report.transmitted += unsent_segs;
                    *fast_tx_segs += unsent_segs;
                    *fast_tx_subs += unsent_subs;
                }
            }
        }
        self.flush_transmit_mode::<FAST_PATH>()?;
        if budget.reclaim != 0 {
            report.reclaimed = self.io.reclaim_transmit(budget.reclaim).map_err(Error::Backend)?;
            if report.reclaimed != 0 && !self.retained.is_empty() {
                core::hint::cold_path();
                self.link_watch = LinkWatch::start(now, self.tx_submitted);
            }
        }
        self.endpoint.collect_returned_chunks();
        self.collect_core_events_for_drive::<FAST_PATH>();
        if FAST_PATH && self.fast_path_has_handoff_pending() {
            core::hint::cold_path();
            let _ = self.retry_pending_fast_path_handoffs(now, false);
        }
        self.maintain_connections()?;
        self.sync_listener_cookie_state();
        self.host.collect(&self.endpoint)?;
        self.check_live();
        debug_assert_eq!(self.tx_pending, self.tx.iter().filter(|s| s.pending.as_ref().is_some_and(|p| !p.held)).count());
        debug_assert_eq!(self.tx_held, self.tx.iter().filter(|s| s.pending.as_ref().is_some_and(|p| p.held)).count());
        report.tx_blocked |= self.tx_pending != 0;
        if (report.tx_blocked || self.tx_staged != 0) && self.io.tx_retry_later() {
            core::hint::cold_path();
            // As ntcp-socket does, a millisecond later.
            let wait = ticks_from_us(self.config.tcp.connection.timebase, 1_000).max(1);
            self.tx_retry = (self.tx_epoch, now.saturating_add(wait));
            report.more_work = input_work;
            return Ok(());
        }
        if self.tx_staged != 0
            || !self.retained.is_empty()
            || (FAST_PATH && self.has_staged_fast_path_tx())
            || if self.tx_held == 0 {
                self.endpoint.has_pending_output()
            } else {
                self.tx_pending != 0 || self.endpoint.has_queued_output()
            }
        {
            report.more_work = true;
        }
        #[cfg(debug_assertions)]
        if !report.more_work { self.check_idle_report(); }
        Ok(())
    }

    #[cfg(debug_assertions)]
    pub(crate) fn check_idle_report(&self) {
        // Another group member can free room after we set more_work. A blocked hand-over then becomes
        // runnable, changing both work_pending() and next_deadline() without a call on this network.
        if self.flows.is_some() && self.fast_path_has_handoff_pending() { return; }
        debug_assert!(!self.work_pending());
        // A stopped network no longer follows its connections' timers.
        // Whether others are short of memory can change between two looks.
        let others = self.shared_neighbors || self.endpoint.tx_store().arena().held() != 0;
        if !self.stopped && !others && !self.events_untold() {
            debug_assert_eq!(self.next_deadline(), self.timer_deadline());
        }
    }

    /// Replay up to `limit` packets retained while their owning connection's
    /// output was reserved. A try that finds it reserved still counts as well,
    /// but for `free_tries` of them; one that is in vain for another reason
    /// doesn't, such as a refused handoff. Returns the count.
    ///
    /// An owner with more packets after a delivery gets its next turn after
    /// those that had none yet, and one whose try was in vain gets no other. So
    /// if this ends below `limit`, each owner that is left had its last turn in
    /// vain. With each turn all that wait for theirs move up, over several
    /// calls, too: none starves, even when `limit == 1`.
    ///
    /// Only syncs each replayed item's own connection if needed, never
    /// perturbing unrelated `FAST_PATH_OK` connections.
    #[cold]
    #[inline(never)]
    fn replay_retained_inputs(&mut self, now: Instant, limit: usize, free_tries: usize) -> usize {
        #[inline]
        fn is_fresh_tcp_syn(processed: Processed<'_>) -> bool {
            let packet = processed.packet();
            packet.protocol == 6
                && packet.payload.len() >= 20
                && (packet.payload[13] & (ntcp::wire::SYN | ntcp::wire::ACK | ntcp::wire::RST))
                    == ntcp::wire::SYN
        }

        let mut reserved = 0usize;
        let mut delivered = 0usize;
        let counted = |reserved: usize, delivered: usize| {
            delivered + reserved.saturating_sub(free_tries)
        };
        while counted(reserved, delivered) < limit
            && let Some(owner) = self.retained.pop_front_owner()
        {
            if self.endpoint.is_output_reserved(owner) {
                reserved += 1;
                self.retained.turn_in_vain(owner);
                continue;
            }
            // A handoff that waits only for send buffer room may wait for the
            // very ACKs retained here; the stack has the rest of the state.
            if self.has_fast_path_drive_work()
                && !self.sync_fast_path_conn_to_cold(owner)
                && self.fast_path_keeps_from_stack(owner.index() as u32)
            {
                if self.receive_free.is_empty()
                    && let Some(item) = self.retained.pop_front_for_owner(owner)
                {
                    self.drop_retained(item);
                }
                self.retained.turn_in_vain(owner);
                continue;
            }
            let Some(mut item) = self.retained.pop_front_for_owner(owner) else {
                continue;
            };
            if let Some((work, icmp)) = item.icmp {
                // Teardown can leave a stale PTB here. Host checks its original generation.
                match self.host.replay_icmp(&mut self.endpoint, icmp, now) {
                    Ok(IcmpDispatch::Deferred(again)) => {
                        let new_owner = again.owner();
                        item.owner = new_owner;
                        item.icmp = Some((work, again));
                        self.retained.push_front(new_owner, item);
                        if new_owner != owner {
                            self.retained.push_back_owner(owner);
                        }
                        continue;
                    }
                    Ok(IcmpDispatch::Completed(_)) => {}
                    Err(error) => self.input_failed(&Error::Host(error), &[]),
                }
            } else {
                let (mut held, datagram) = match item.frame.take() {
                    Some((frame, datagram)) => {
                        // As for a frame that arrives: whoever keeps it takes room.
                        self.endpoint.settle(ntcp::Taken::default(), frame.truesize(), 0);
                        (Some(frame), Some(datagram))
                    }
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
                    #[cfg(feature = "arrival-log")]
                    self.arrival.restore_stamp(item.stamp);
                    // Its connection went away or lost its 4-tuple mapping while it waited
                    // (for example, closed while still queued for accept).
                    if !self.endpoint.connection_owns_tuple(item.owner) {
                        if is_fresh_tcp_syn(processed) {
                            // A fresh initial SYN queued behind a closing RST belongs to a new
                            // connection attempt on the listener, not the closed socket.
                            let redispatch = if self.flows.is_some()
                                && let flows::Key::Flow { local, remote, syn: true, .. } =
                                    flows::key(processed.bytes())
                            {
                                let is_non_owner =
                                    self.flows.as_ref().unwrap().held(local, remote).is_some();
                                let syn = Syn {
                                    local,
                                    remote,
                                    held: false,
                                    redirected: is_non_owner,
                                    from_pending: false,
                                    cookie_hops: 0,
                                    packet: ReceivedPacket {
                                        len: processed.bytes().len(),
                                        timestamps: Default::default(),
                                        tcp_segment_size: item.metadata.tcp_segment_size,
                                        l4_checksum: if item.metadata.tcp_checksum_verified {
                                            RxChecksum::Good
                                        } else {
                                            RxChecksum::Unknown
                                        },
                                    },
                                    reassembled: None,
                                };
                                self.take_syn(syn, processed.bytes(), |n| {
                                    n.dispatch_processed(processed, item.metadata, &mut held)
                                })
                            } else {
                                self.dispatch_processed(processed, item.metadata, &mut held)
                            };
                            if let Err(error) = redispatch {
                                self.input_failed(&error, processed.bytes());
                            }
                        } else {
                            self.drop_ip(DropReason::NoSocket, processed.bytes());
                        }
                    } else {
                        let cookies_before = self.endpoint.cookie_opens();
                        #[cfg(feature = "arrival-log")]
                        let arriving = self.arriving(processed.bytes());
                        let failed = match self.input_datagram(processed, item.metadata, &mut held) {
                            Ok(_) => false,
                            Err(error) => {
                                self.input_failed(&Error::Host(error), processed.bytes());
                                true
                            }
                        };
                        #[cfg(feature = "arrival-log")]
                        self.arrived(arriving);
                        if self.endpoint.cookie_opens() != cookies_before {
                            self.on_retained_cookie_open_cold(item.owner, processed.bytes(), failed);
                        }
                    }
                }
                drop(held);
            }
            delivered += 1;
            self.receive_free.push(item.bytes);
            self.retained.push_back_owner(owner);
        }
        self.retained.end_replay();
        counted(reserved, delivered)
    }

    /// Replays retained packets. Returns how much of the receive budget that
    /// used up, and whether the link stands still (`LinkWatch`). Tries in vain
    /// use up nothing if it does, nor do as many of them as frames wait for a
    /// neighbour's address. While any budget is left, each owner that still has
    /// packets here had its last turn in vain: a packet received for one that
    /// waits for its turn could overtake these. So the tries have no limit of
    /// their own.
    #[cold]
    #[inline(never)]
    fn replay_and_watch_link(&mut self, now: Instant, budget: WorkBudget) -> (usize, bool) {
        if self.link_watch.submitted != self.tx_submitted {
            self.link_watch = LinkWatch::start(now, self.tx_submitted);
        }
        // Measured up to the last offer, not up to now: a caller that comes
        // back late hasn't seen the link stand still in between.
        let limit = ticks_from_us(self.config.tcp.connection.timebase, LINK_STILL_US);
        let still = self.link_watch.offered - self.link_watch.since >= limit;
        let free_tries = if still { usize::MAX } else { self.tx_held };
        let used = self.replay_retained_inputs(now, budget.receive, free_tries);
        if budget.transmit != 0 {
            self.link_watch.offered = now;
        }
        // Without a free place `drive_receive` takes in nothing. A place comes
        // free once an output isn't reserved any more: with none reserved,
        // reception would wait for good.
        assert!(
            budget.receive == 0 || !self.receive_free.is_empty() || self.endpoint.has_output_reservations(),
            "a retained packet keeps the last place though nothing holds its connection's output",
        );
        (used, still)
    }

    /// Whether the next packet finds a place if it needs one.
    #[inline(always)]
    fn has_place(&mut self, waiting_slot: &mut usize) -> bool {
        !self.receive_free.is_empty() || self.free_place_waiting_for_neighbor(waiting_slot)
    }

    /// Makes a place free: drops the oldest packet retained for a connection
    /// whose frame waits for a neighbour's address. Only one, whenever reception
    /// can't go on without: the address may be next in the device, and then the
    /// others are delivered. `slot` is the transmit slot to search from. It moves
    /// on, so that a drive goes through the slots once.
    #[cold]
    #[inline(never)]
    fn free_place_waiting_for_neighbor(&mut self, slot: &mut usize) -> bool {
        while self.tx_held != 0
            && let Some(frame) = next_live(&self.tx_frames, *slot)
        {
            let owner = self.tx[frame].pending.as_ref().filter(|p| p.held).and_then(|p| p.owner);
            if let Some(item) = owner.and_then(|owner| self.retained.remove_front(owner)) {
                self.drop_retained(item);
                return true;
            }
            *slot = frame + 1;
        }
        false
    }

    fn drop_retained(&mut self, item: RetainedInput) {
        self.drop_ip(DropReason::SocketBacklog, item.datagram());
        if let Some((frame, _)) = item.frame {
            let size = frame.truesize();
            drop(frame);
            self.endpoint.settle(ntcp::Taken::default(), size, 0);
        }
        self.receive_free.push(item.bytes);
    }

    #[inline(always)]
    fn drive_receive<const FAST_PATH: bool, const ETHERNET: bool>(
        &mut self,
        now: Instant,
        budget: WorkBudget,
        rx: &mut Vec<u8>,
        report: &mut DriveReport,
        fast_tx_segs: &mut usize,
        fast_tx_subs: &mut usize,
    ) -> Result<()> {
        // `link_still`: receive without a place, too. What needs one is dropped,
        // as from a full socket backlog. The peer sends data, a SYN or a FIN
        // again, but not a bare ACK, a RST or an ICMP message.
        let (mut receive_work, link_still) = if self.retained.is_empty() {
            (0, false)
        } else {
            self.replay_and_watch_link(now, budget)
        };
        let mut waiting_slot = 0;
        let mut handoffs = false;
        if self.inlet.as_ref().is_some_and(|i| i.pending()) {
            let limit = (budget.receive - receive_work).div_ceil(2);
            let (taken, more) = self.take_handoffs(limit, link_still, &mut waiting_slot);
            receive_work += taken;
            handoffs = more;
        }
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
        while receive_work < budget.receive && (self.has_place(&mut waiting_slot) || link_still) {
            if ETHERNET && use_burst_rx && !self.endpoint.has_output_reservations() {
                // Not limited by the free places: a packet needs one only if its
                // connection's output is reserved, and input reserves none.
                let cap = (budget.receive - receive_work).min(RX_BURST_MAX);
                if FAST_PATH && self.has_active_fast_path_flows() {
                    let rem_tx = budget.transmit.saturating_sub(*fast_tx_subs);
                    // `offered` is what the backend polled for, at most `cap`:
                    // only a burst short of it found the device empty.
                    let (received, offered, fast_segs, fast_subs) =
                        self.drive_rx_burst_fast_path(now, cap, rem_tx, &mut receive_work, report)?;
                    debug_assert!(!self.endpoint.has_output_reservations(), "input reserved an output");
                    report.transmitted += fast_segs;
                    *fast_tx_segs += fast_segs;
                    *fast_tx_subs += fast_subs;
                    if self.has_active_fast_rx_live() {
                        // Return immediately so caller reads borrowed zero-copy RX slots directly.
                        if received == offered {
                            report.more_work = true;
                        }
                        break;
                    }
                    if received < offered {
                        break;
                    }
                    continue;
                }
                if cap >= 2 {
                    match self.io.rx_next_batch_hint(cap) {
                        None => break,
                        Some(run) if run >= 2 => {
                            let received = self.drive_rx_burst(now, run, &mut receive_work, report)?;
                            debug_assert!(!self.endpoint.has_output_reservations(), "input reserved an output");
                            if received == 0 {
                                break;
                            }
                            continue;
                        }
                        Some(_) => {}
                    }
                }
            }
            // A connection that has left the fast path may still have unread
            // data here, which must reach the stack before any newer input.
            // `try_deliver_plain_eth_tcp` sees to that, this branch doesn't.
            // Recheck each frame because DATA can bring it back mid-drive.
            #[cfg(feature = "arrival-log")]
            let borrowed_mac = borrowed_mac.filter(|_| self.arrival.log.is_none());
            if ETHERNET
                && !FAST_PATH
                && let Some(local_mac) = borrowed_mac
                && !self.endpoint.has_output_reservations()
                && !self.has_fast_path_drive_work()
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
                        let metadata = ntcp::RxPacketMetadata {
                            tcp_checksum_verified: checksum == RxChecksum::Good,
                            ..Default::default()
                        };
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
                            return Self::deliver_plain_tcp_parts(
                                &mut self.endpoint,
                                &mut self.host,
                                self.flows.as_ref(),
                                self.ingress,
                                self.config.tcp.dscp,
                                &mut self.rx_recorded,
                                &mut self.drops,
                                self.now,
                                now,
                                tcp,
                                None,
                                metadata,
                                rss_hash.unwrap_or(0),
                            ).is_some();
                        }
                        if !has_inlet
                            && header[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes()
                            && let Some(tcp6) = ntcp_ip6::PlainTcp6::parse_header_only(ip)
                        {
                            Self::deliver_plain_tcp6_parts(
                                &mut self.endpoint,
                                &mut self.host,
                                self.ingress,
                                self.config.tcp.dscp,
                                &mut self.rx_recorded,
                                &mut self.drops,
                                self.now,
                                now,
                                tcp6,
                                &mut None,
                                metadata,
                                ip,
                            );
                            return true;
                        }
                        false
                    });
                match borrowed {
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
            let packet = match self.receive_packet(rx, &mut arrival, &mut rx_meta) {
                Ok(true) => &rx_meta,
                Ok(false) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
                    self.drop_received(DropReason::DevHdr, &[]);
                    receive_work += 1;
                    continue;
                }
                Err(e) => return Err(Error::Backend(e)),
            };
            #[cfg(feature = "arrival-log")]
            self.arrival.set_packet_stamp(packet);
            receive_work += 1;
            report.received += 1;
            #[allow(unsafe_code)]
            let bytes: &[u8] = match &arrival {
                // SAFETY: an RxFrame's bytes stay valid and unchanged until
                // dropped after the last use of `bytes` below, or moved into
                // Host/retain/inbox without any reference escaping this loop.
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
                if self.try_deliver_plain_eth_tcp::<false>(
                    now,
                    local_mac,
                    bytes,
                    &mut arrival,
                    None,
                    |this| this.receive_metadata(packet),
                ) {
                    continue;
                }
                let Some(payload) = self.parse_eth_or_arp(bytes, local_mac) else {
                    continue;
                };
                payload
            } else {
                bytes
            };
            self.deliver_ip_frame(frame, packet, &mut arrival);
            drop(arrival);
        }
        if handoffs && receive_work < budget.receive {
            let limit = budget.receive - receive_work;
            let (taken, more) = self.take_handoffs(limit, link_still, &mut waiting_slot);
            receive_work += taken;
            handoffs = more;
        }
        if (receive_work == budget.receive && budget.receive != 0) || handoffs {
            report.more_work = true;
        }
        Ok(())
    }

    fn drain_control_output(
        &mut self,
        now: Instant,
        limit: usize,
        timers: bool,
        report: &mut DriveReport,
    ) -> Result<usize> {
        if self.shared_neighbors {
            let (used, woken) = self.shared_output(now, limit, timers, report)?;
            if timers && woken {
                self.settle_member(now)?;
            }
            Ok(used)
        } else if !self.control.is_empty() {
            if timers {
                self.service_neighbors(now)?;
            }
            self.control_output(now, limit, report)
        } else {
            Ok(0)
        }
    }

    fn drive_egress(&mut self, now: Instant, limit: usize, report: &mut DriveReport) -> Result<()> {
        let mut control = self.drain_control_output(now, limit.div_ceil(2), true, report)?;
        let mut icmp_left = false;
        if self.icmp_due() {
            control += self.drain_icmp_output(now, (limit - control).div_ceil(2), false, report)?;
            icmp_left = self.host.icmp_output_pending() != 0;
        }
        let mut data = 0;
        let mut exhausted = false;
        for _ in control..limit {
            if (exhausted && self.tx_pending == 0) || self.tx_held == self.tx.len() {
                break;
            }
            data += 1;
            let index = self.tx_cursor;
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
            self.tx_pending += usize::from(still_pending && !still_held);
            self.tx_pending -= usize::from(was_pending && !was_held);
            self.tx_held += usize::from(still_held);
            self.tx_held -= usize::from(was_held);
            if self.tx_pending != 0 || self.tx_held != 0 {
                self.tx_cursor = if index + 1 == self.tx.len() { 0 } else { index + 1 };
            }
            let idle = result?;
            if idle && sent != report.transmitted {
                data += 1;
            }
            exhausted = idle || (exhausted && was_pending && still_pending);
        }
        if icmp_left {
            control += self.drain_icmp_output(now, limit - control - data, true, report)?;
        }
        let _ = self.drain_control_output(now, limit - control - data, false, report)?;
        Ok(())
    }
    fn arp_input(&mut self, bytes: &[u8]) -> core::result::Result<(), DropReason> {
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            return Err(DropReason::UnhandledProto);
        };
        let frame = ntcp_ethernet::parse_ethernet_arp(bytes).map_err(|_| DropReason::ArpInvalid)?;
        if frame.destination != local_mac && frame.destination != ntcp_ethernet::BROADCAST {
            return Err(DropReason::OtherHost);
        }
        self.counters.arp_received += 1;
        let taken = self.host.receive_arp(self.ingress, self.now, frame.payload).is_ok();
        self.arp_input |= taken;
        taken.then_some(()).ok_or(DropReason::ArpInvalid)
    }
    fn service_neighbors(&mut self, now: Instant) -> Result<()> {
        let due = self.host.next_neighbor_deadline().is_some_and(|at| at <= now);
        if due {
            self.host.service_neighbors(now);
        }
        if self.tx_held == 0 && !due && !std::mem::take(&mut self.arp_input) {
            return Ok(());
        }
        self.arp_input = false;
        self.release_resolved()
    }
    #[inline]
    fn shared_output(
        &mut self,
        now: Instant,
        limit: usize,
        timers: bool,
        report: &mut DriveReport,
    ) -> Result<(usize, bool)> {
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
        let Self { host, io, control, counters, tx_submitted, tcp_delta, .. } = self;
        let Some(member) = super::shared::member(host) else {
            return Ok((0, false));
        };
        let (mut sent, mut blocked, mut failure) = (0, false, None);
        let used = member.housekeep(now, limit, timers, |frame| {
            use ntcp_arp::ControlOutcome;
            if frame.encode(control).is_err() {
                return ControlOutcome::Failed;
            }
            match transmit_control(io, control) {
                Ok(TxOutcome::Submitted) => { sent += 1; ControlOutcome::Submitted }
                Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => { blocked = true; ControlOutcome::Blocked }
                Err(error) => { failure = Some(error); ControlOutcome::Uncertain }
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
    fn settle_member(&mut self, now: Instant) -> Result<()> {
        self.host.service_neighbors(now);
        self.release_resolved()?;
        if let Some(member) = super::shared::member(&mut self.host) {
            member.settled();
        }
        Ok(())
    }
    #[inline(always)]
    fn icmp_due(&self) -> bool {
        self.host.icmp_output_pending() != 0 || self.host.icmp_memory() != self.icmp_charge
    }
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
            let Self { host, io, config, icmp_packet, icmp_frame, .. } = self;
            let (mut sent, mut blocked, mut failure) = (0, false, None);
            let result = host.icmp_output(now, icmp_packet, |egress, packet| {
                let len = match config.link {
                    Link::Ip => packet.len(),
                    Link::Ethernet { .. } => (14 + packet.len()).max(60),
                };
                let Some(frame) = icmp_frame.get_mut(..len) else {
                    return BackendOutcome::NotSubmitted;
                };
                let frame = if let Link::Ethernet { local_mac, next_hop } = config.link {
                    let destination = match (egress.link_layer, next_hop) {
                        (Some(mac), _) | (None, EthernetNextHop::Fixed(mac)) => mac,
                        (None, EthernetNextHop::Arp { .. }) => return BackendOutcome::NotSubmitted,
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
                match transmit_control(io, frame) {
                    Ok(TxOutcome::Submitted) => { sent += 1; BackendOutcome::Submitted }
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => { blocked = true; BackendOutcome::WouldBlock }
                    Err(error) => { failure = Some(error); BackendOutcome::Unknown }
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
            let outcome = match transmit_control(&mut self.io, &self.control) {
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
    fn release_resolved(&mut self) -> Result<()> {
        while let Some(wake) = self.host.neighbor_wake() {
            let (attempt, advice) = match wake {
                NeighborWake::Retry { attempt, .. } => (attempt, None),
                NeighborWake::Unreachable { attempt, advice, .. } => (attempt, Some(advice)),
            };
            let Some(index) = self.tx_frames.iter().copied().find(|&i| {
                self.tx[i].pending.as_ref().is_some_and(|p| p.held && p.attempt == attempt)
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
                    let error = match advice {
                        Advice::NetworkError(error) => Some(error),
                        Advice::PacketTooBig { .. } => None,
                    };
                    self.endpoint.discard_unsubmitted(self.now, attempt, error, DropReason::NeighFailed)?;
                    self.reservation_released(owner);
                    if let Some(owner) = owner {
                        self.complete_ptbs(owner);
                    } else {
                        let _ = self.host.collect(&self.endpoint);
                    }
                }
            }
        }
        Ok(())
    }
    fn receive_metadata(&mut self, packet: &ReceivedPacket) -> ntcp::RxPacketMetadata {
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
                software: packet.timestamps.software.and_then(|s| self.receive_stamp(s)),
                hardware: packet.timestamps.hardware.and_then(|s| self.receive_stamp(s)),
            },
            tcp_segment_size: packet.tcp_segment_size,
            tcp_checksum_verified,
        }
    }
    fn receive_stamp(&mut self, packet: PacketTimestamp) -> Option<ntcp::RxTimestamp> {
        let clock = match (packet.clock.domain, packet.clock.unit) {
            (ClockDomain::Realtime, TimestampUnit::Nanoseconds) => TimestampClock::RealtimeNanoseconds,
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
                    let Ok(id) = NEXT_INSTANCE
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
        Some(ntcp::RxTimestamp { value: packet.value, clock })
    }
    #[inline(always)]
    fn receive_packet(
        &mut self,
        rx: &mut [u8],
        arrival: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        match self.frame_threshold {
            None => match self.io.receive_with_metadata(rx) {
                Ok(Some(packet)) => { *metadata = packet; Ok(true) }
                Ok(None) => Ok(false),
                Err(error) => Err(error),
            },
            Some(threshold) => self.receive_held(rx, threshold, arrival, metadata),
        }
    }
    #[inline(never)]
    fn receive_held(
        &mut self,
        rx: &mut [u8],
        threshold: usize,
        arrival: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        if !self.io.receive_frame_into(rx, arrival, metadata)? {
            return Ok(false);
        }
        let Some(frame) = arrival else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "backend returned no frame"));
        };
        if !self.enforce_frame_budget_with_threshold(frame, threshold) {
            // `rx` is there for frames of any length, and what is needed of it is copied from there.
            rx[..frame.len()].copy_from_slice(frame);
            metadata.len = frame.len();
            *arrival = None;
        }
        Ok(true)
    }

    /// Whether an arriving frame may be kept. If not, because too many of the device's buffers are held or nobody
    /// knows how many, only its octets are passed on. Whoever keeps them asks for room and copies them, and the
    /// device has the buffer back as soon as they are delivered.
    #[inline]
    pub(crate) fn enforce_frame_budget(&mut self, frame: &RxFrame) -> bool {
        match self.frame_threshold {
            None => frame.is_heap(),
            Some(threshold) => self.enforce_frame_budget_with_threshold(frame, threshold),
        }
    }

    #[inline]
    fn enforce_frame_budget_with_threshold(&mut self, frame: &RxFrame, threshold: usize) -> bool {
        if frame.is_heap() {
            self.counters.rx_frames_copied += 1;
        } else if self.frame_slack != 0 {
            self.frame_slack -= 1;
        } else if let Some(out) = self.io.rx_frames_outstanding() {
            // The backend already counts this frame, so it can stay at the threshold.
            self.frame_slack = threshold.saturating_sub(out);
            if out > threshold {
                self.counters.rx_frames_copied += 1;
                return false;
            }
        }
        true
    }

    /// A borrowed burst slot only enters the held count on promotion. Take its place first so
    /// the caller can still copy from the slot when three quarters of the pool budget are held.
    #[inline]
    pub(crate) fn reserve_burst_frame(&mut self) -> bool {
        if self.frame_slack == 0 {
            core::hint::cold_path();
            let (Some(threshold), Some(out)) = (self.frame_threshold, self.io.rx_frames_outstanding()) else {
                return true;
            };
            if out >= threshold {
                self.counters.rx_frames_copied += 1;
                return false;
            }
            self.frame_slack = threshold - out;
        }
        self.frame_slack -= 1;
        true
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn deliver_plain_tcp_parts(
        endpoint: &mut ntcp::Endpoint,
        host: &mut ntcp_host::Host,
        flows: Option<&flows::Member>,
        ingress: IngressContext,
        dscp: u8,
        rx_recorded: &mut bool,
        drops: &mut ntcp::DropRecorder,
        recorded_now: Instant,
        now: Instant,
        tcp: ntcp_ip::PlainTcp<'_>,
        mut arrival: Option<&mut Option<RxFrame>>,
        metadata: ntcp::RxPacketMetadata,
        rss_hash: u32,
    ) -> Option<ntcp::InputDisposition> {
        let tp = tcp.payload();
        let result = if tp.len() >= 20 && (tp[13] & 0x02) == 0 {
            match host.admit_plain_tcp(endpoint, ingress, now, tcp, metadata) {
                Ok(()) => {
                    let (src, dst) = tcp.addresses();
                    match endpoint
                        .try_input_predicted_ipv4_tcp_with_hash(
                            now,
                            ingress.link(),
                            src,
                            dst,
                            tcp.traffic_class(),
                            rss_hash,
                            tp,
                            arrival.as_deref_mut(),
                            metadata,
                        )
                        .map_err(ntcp_host::Error::from)
                    {
                        Ok(Some(disp)) => {
                            host.take_endpoint_progress(endpoint);
                            Ok(disp)
                        }
                        Ok(None) => {
                            if let Some(flows) = flows {
                                core::hint::cold_path();
                                if flows.has_steered_flows()
                                    || (flows.has_cookie_listeners() && {
                                        let dst_port = u16::from_be_bytes([tp[2], tp[3]]);
                                        flows.cookie_listened(dst_port)
                                            && !flows.locally_cookie_listening(dst_port)
                                    })
                                {
                                    return None;
                                }
                            }
                            let mut none = None;
                            let slot = arrival.unwrap_or(&mut none);
                            host.receive_plain_tcp(endpoint, ingress, now, tcp, slot, metadata, dscp)
                        }
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(error),
            }
        } else {
            if let Some(flows) = flows
                && flows.has_steered_flows()
            {
                core::hint::cold_path();
                return None;
            }
            let mut none = None;
            let slot = arrival.unwrap_or(&mut none);
            host.receive_plain_tcp(endpoint, ingress, now, tcp, slot, metadata, dscp)
        };
        Some(result.unwrap_or_else(|error| {
            Self::record_input_failure(
                endpoint,
                host,
                rx_recorded,
                drops,
                recorded_now,
                &error.into(),
                tcp.bytes(),
            );
            ntcp::InputDisposition::Dropped
        }))
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn deliver_plain_tcp6_parts(
        endpoint: &mut ntcp::Endpoint,
        host: &mut ntcp_host::Host,
        ingress: IngressContext,
        dscp: u8,
        rx_recorded: &mut bool,
        drops: &mut ntcp::DropRecorder,
        recorded_now: Instant,
        now: Instant,
        tcp6: ntcp_ip6::PlainTcp6<'_>,
        arrival: &mut Option<RxFrame>,
        metadata: ntcp::RxPacketMetadata,
        ip: &[u8],
    ) {
        if let Err(error) = host.receive_plain_tcp6(endpoint, ingress, now, tcp6, arrival, metadata, dscp) {
            Self::record_input_failure(
                endpoint,
                host,
                rx_recorded,
                drops,
                recorded_now,
                &error.into(),
                ip,
            );
        }
    }

    #[inline(always)]
    fn try_deliver_plain_eth_tcp<const HEADER_ONLY: bool>(
        &mut self,
        now: Instant,
        local_mac: [u8; 6],
        bytes: &[u8],
        arrival: &mut Option<RxFrame>,
        fixed_rss_hash: Option<u32>,
        make_metadata: impl FnOnce(&mut Self) -> ntcp::RxPacketMetadata,
    ) -> bool {
        if self.endpoint.has_output_reservations() {
            return false;
        }
        let Some((header, ip)) = bytes.split_first_chunk::<14>() else {
            return false;
        };
        if header[..6] != local_mac {
            return false;
        }
        let has_inlet = self.inlet.is_some();
        if header[12..] == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes() {
            let parsed = if HEADER_ONLY {
                ntcp_ip::PlainTcp::parse_header_only(ip)
            } else {
                ntcp_ip::PlainTcp::parse(ip)
            };
            let Some(tcp) = parsed else {
                return false;
            };
            let rss_opt = match fixed_rss_hash {
                Some(h) => (h != 0).then_some(h),
                None => self.io.last_rx_rss_hash(),
            };
            if has_inlet
                && !plain_tcp_owned_by_member(
                    self.flows.as_ref(),
                    self.rss_hash_trusted,
                    rss_opt,
                    tcp,
                )
            {
                return false;
            }
            let rss_hash = rss_opt.unwrap_or(0);
            #[cfg(feature = "arrival-log")]
            let arriving = self.arriving(tcp.bytes());
            if self.has_fast_path_drive_work() {
                core::hint::cold_path();
                if self.fast_path_sync_or_drop_cold_tcp(tcp, rss_hash) {
                    let _ = arrival.take();
                    #[cfg(feature = "arrival-log")]
                    self.arrived(arriving);
                    return true;
                }
            }
            let metadata = make_metadata(self);
            let retry = if HEADER_ONLY { None } else { rx_data_id(&self.endpoint, tcp.ip(), tcp.payload()) };
            let disposition = Self::deliver_plain_tcp_parts(
                &mut self.endpoint,
                &mut self.host,
                self.flows.as_ref(),
                self.ingress,
                self.config.tcp.dscp,
                &mut self.rx_recorded,
                &mut self.drops,
                self.now,
                now,
                tcp,
                Some(arrival),
                metadata,
                rss_hash,
            );
            if disposition == Some(ntcp::InputDisposition::Processed) && let Some(core) = retry {
                self.retry_after_data(core);
            }
            let delivered = disposition.is_some();
            // One that isn't delivered goes through `input`.
            #[cfg(feature = "arrival-log")]
            if delivered {
                self.arrived(arriving);
            }
            return delivered;
        }
        if !has_inlet && header[12..] == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes() {
            let parsed = if HEADER_ONLY {
                ntcp_ip6::PlainTcp6::parse_header_only(ip)
            } else {
                ntcp_ip6::PlainTcp6::parse(ip)
            };
            if let Some(tcp6) = parsed {
                let metadata = make_metadata(self);
                #[cfg(feature = "arrival-log")]
                let arriving = self.arriving(ip);
                Self::deliver_plain_tcp6_parts(
                    &mut self.endpoint,
                    &mut self.host,
                    self.ingress,
                    self.config.tcp.dscp,
                    &mut self.rx_recorded,
                    &mut self.drops,
                    self.now,
                    now,
                    tcp6,
                    arrival,
                    metadata,
                    ip,
                );
                #[cfg(feature = "arrival-log")]
                self.arrived(arriving);
                return true;
            }
        }
        false
    }

    fn promote_rx_slot_checked(
        &mut self,
        slot: RxBurstSlot,
    ) -> Result<Option<(RxFrame, ReceivedPacket)>> {
        let (frame, mut packet) = match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
            Ok(Some(pair)) => pair,
            Ok(None) => return Ok(None),
            Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
                self.drop_received(DropReason::DevHdr, &[]);
                return Ok(None);
            }
            Err(e) => return Err(Error::Backend(e)),
        };
        if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
            packet.l4_checksum = RxChecksum::Good;
        }
        Ok(Some((frame, packet)))
    }

    #[inline(never)]
    pub(crate) fn drive_rx_burst(
        &mut self,
        now: Instant,
        cap: usize,
        receive_work: &mut usize,
        report: &mut DriveReport,
    ) -> Result<usize> {
        let cap = cap.min(RX_BURST_MAX);
        if self.rx_burst_slots.is_none() {
            self.alloc_rx_burst_slots_cold()?;
        }
        let received = {
            let slots = self.rx_burst_slots.as_deref_mut().unwrap();
            match self.io.receive_rx_burst(&mut slots[..cap]) {
                Ok(0) => return Ok(0),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(0),
                Err(e) => return Err(Error::Backend(e)),
            }
        };
        #[cfg(feature = "arrival-log")]
        self.arrival.sample_poll();
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            self.io.release_rx_burst(received);
            return Ok(0);
        };
        let slots = self.rx_burst_slots.take().unwrap();
        let result = (|| -> Result<()> {
            let mut i = 0usize;
            while i < received {
                if i + 1 < received && burst_pair_may_batch(slots[i], slots[i + 1]) {
                    let check_fast = self.has_fast_path_drive_work();
                    let consumed = self.deliver_burst_slow_run(&slots[..received], i, now, check_fast)?;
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
                #[cfg(feature = "arrival-log")]
                self.arrival.set_stamp(self.arrival_slot_stamp(&slot));
                if !slot.data.is_null() {
                    #[allow(unsafe_code)]
                    // SAFETY: `slot.data` owns `slot.len` initialized bytes until `release_rx_burst`.
                    let bytes = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                    if self.try_deliver_plain_eth_tcp::<true>(
                        now,
                        local_mac,
                        bytes,
                        &mut None,
                        Some(slot.rss_hash),
                        |_| ntcp::RxPacketMetadata {
                            tcp_checksum_verified: slot.l4_good,
                            ..Default::default()
                        },
                    ) {
                        continue;
                    }
                }
                if let Some((frame, packet)) = self.promote_rx_slot_checked(slot)? {
                    self.deliver_promoted_frame(now, &packet, frame, slot.rss_hash)?;
                }
            }
            Ok(())
        })();
        self.rx_burst_slots = Some(slots);
        self.io.release_rx_burst(received);
        result?;
        Ok(received)
    }

    #[inline]
    fn flush_input_batch(&mut self, now: Instant, batch: &mut [ntcp::BatchSegment<'_>]) -> bool {
        if batch.is_empty() {
            return false;
        }
        if self.endpoint.reclaimed() != self.reclaimed {
            let _ = self.host.collect(&self.endpoint);
        }
        #[cfg(feature = "arrival-log")]
        let arriving = self.arriving_together(batch);
        let processed = match self.endpoint.input_batch_with_path_provider(
            now,
            self.ingress.link(),
            batch,
            self.config.tcp.dscp,
            &mut self.host,
        ) {
            Ok(summary) => summary.processed != 0,
            Err(ntcp::ManagedError::Endpoint(error)) => {
                self.input_failed(&Error::Tcp(error), &[]);
                false
            }
            Err(ntcp::ManagedError::Provider(error)) => {
                self.input_failed(&Error::Host(error), &[]);
                false
            }
        };
        #[cfg(feature = "arrival-log")]
        self.arrived_together(arriving);
        self.host.take_endpoint_progress(&mut self.endpoint);
        processed
    }

    #[inline(always)]
    fn promote_and_deliver_gro_run<const IPV6: bool>(
        &mut self,
        slots: &[RxBurstSlot],
        now: Instant,
    ) -> Result<(usize, bool)> {
        #[cfg(feature = "arrival-log")]
        self.note_arrival_stamps(slots);
        let mut batch = BatchSegments::new();
        for &slot in slots {
            enum SlotAbort<'a> {
                DevHdr,
                Input(Error, &'a [u8]),
            }
            let Some((frame, packet, keep)) = (match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
                Ok(Some((frame, mut packet))) => {
                    let keep = self.enforce_frame_budget(&frame);
                    if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
                        packet.l4_checksum = RxChecksum::Good;
                    }
                    Some((frame, packet, keep))
                }
                Ok(None) => None,
                Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported) => {
                    let admitted = batch.len();
                    let processed = self.flush_input_batch(now, batch.as_mut_slice());
                    self.drop_received(DropReason::DevHdr, &[]);
                    return Ok((admitted + 1, processed));
                }
                Err(e) => return Err(Error::Backend(e)),
            }) else {
                let admitted = batch.len();
                let processed = self.flush_input_batch(now, batch.as_mut_slice());
                return Ok((admitted + 1, processed));
            };
            #[allow(unsafe_code)]
            // SAFETY: `frame` moves into `batch` (`backing: Some(frame)`) below, or stays here until its
            // segment is taken in; its underlying buffer never moves or frees while `batch` is live.
            let fbytes = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
            let metadata = self.receive_metadata(&packet);
            let step: core::result::Result<(ntcp::IpMetadata, u8, &[u8]), SlotAbort<'_>> =
                match fbytes.split_first_chunk::<14>() {
                    Some((_, ip)) if IPV6 => match ntcp_ip6::PlainTcp6::parse(ip) {
                        Some(tcp6) => self
                            .host
                            .admit_plain_tcp6(&self.endpoint, self.ingress, now, tcp6, metadata)
                            .map(|()| (tcp6.ip(), tcp6.traffic_class(), tcp6.payload()))
                            .map_err(|e| SlotAbort::Input(e.into(), ip)),
                        None => Err(SlotAbort::DevHdr),
                    },
                    Some((_, ip)) => match ntcp_ip::PlainTcp::parse(ip) {
                        Some(tcp) => self
                            .host
                            .admit_plain_tcp(&self.endpoint, self.ingress, now, tcp, metadata)
                            .map(|()| (tcp.ip(), tcp.traffic_class(), tcp.payload()))
                            .map_err(|e| SlotAbort::Input(e.into(), ip)),
                        None => Err(SlotAbort::DevHdr),
                    },
                    None => Err(SlotAbort::DevHdr),
                };
            match step {
                // It ends the run, and the device has its buffer back before the next one.
                Ok((ip, traffic_class, tcp)) if !keep => {
                    core::hint::cold_path();
                    let admitted = batch.len();
                    let processed = self.flush_input_batch(now, batch.as_mut_slice());
                    let (backing, rss_hash) = (None, slot.rss_hash);
                    let tail = ntcp::BatchSegment { ip, traffic_class, tcp, metadata, backing, rss_hash };
                    let tail_processed = self.flush_input_batch(now, &mut [tail]);
                    return Ok((admitted + 1, processed || tail_processed));
                }
                Ok((ip, traffic_class, tcp)) => batch.push(ntcp::BatchSegment {
                    ip,
                    traffic_class,
                    tcp,
                    metadata,
                    backing: Some(frame),
                    rss_hash: slot.rss_hash,
                }),
                Err(abort) => {
                    let admitted = batch.len();
                    let processed = self.flush_input_batch(now, batch.as_mut_slice());
                    match abort {
                        SlotAbort::DevHdr => self.drop_received(DropReason::DevHdr, &[]),
                        SlotAbort::Input(err, ip) => self.input_failed(&err, ip),
                    }
                    return Ok((admitted + 1, processed));
                }
            }
        }
        let admitted = batch.len();
        let processed = self.flush_input_batch(now, batch.as_mut_slice());
        Ok((admitted, processed))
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
        let (slot0, slot1) = (slots[start], slots[start + 1]);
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
        let (has_inlet, rss_hash_trusted) = (self.inlet.is_some(), self.rss_hash_trusted);
        let eth_type = [eth0[12], eth0[13]];

        // IPv4 pure-ACK or contiguous SW GRO run.
        if eth_type == ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes() {
            if let Some(tcp0) = ntcp_ip::PlainTcp::parse_header_only(ip0) {
                let tp0 = tcp0.payload();
                if tp0.len() < 20
                    || (tp0[13] & 0x02) != 0
                    || (has_inlet
                        && !plain_tcp_owned_by_member(
                            self.flows.as_ref(),
                            rss_hash_trusted,
                            (slot0.rss_hash != 0).then_some(slot0.rss_hash),
                            tcp0,
                        ))
                {
                    return Ok(0);
                }
                let ((src0, dst0), ports0) = (tcp0.addresses(), [tp0[0], tp0[1], tp0[2], tp0[3]]);
                if check_fast_path && self.fast_path_flow_is_fast_or_live(src0, ports0, slot0) {
                    return Ok(0);
                }
                if has_inlet
                    && self.flows.as_ref().is_some_and(|f| {
                        f.has_steered_flows()
                            || (f.has_cookie_listeners() && {
                                let dst_port = u16::from_be_bytes([ports0[2], ports0[3]]);
                                f.cookie_listened(dst_port) && !f.locally_cookie_listening(dst_port)
                            })
                    })
                    && !self.endpoint.has_predicted_ipv4_tcp(dst0, src0, ports0)
                {
                    return Ok(0);
                }
                let mut batch = BatchSegments::new();
                for &slot in &slots[start..] {
                    if slot.data.is_null() {
                        break;
                    }
                    #[allow(unsafe_code)]
                    // SAFETY: active burst slot valid until `release_rx_burst`.
                    let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                    let Some((eth, ip)) = f.split_first_chunk::<14>() else { break };
                    if eth[..6] != local_mac || eth[12..] != eth_type { break; }
                    let Some(tcp) = ntcp_ip::PlainTcp::parse_header_only(ip) else { break };
                    let tp = tcp.payload();
                    if tp.len() < 20 || (tp[13] & 0x02) != 0 || tcp.addresses() != (src0, dst0) || tp[..4] != ports0 {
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
                    let metadata = ntcp::RxPacketMetadata { tcp_checksum_verified: slot.l4_good, ..Default::default() };
                    if self.host.admit_plain_tcp(&self.endpoint, self.ingress, now, tcp, metadata).is_err() {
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
                if count < 2 { return Ok(0); }
                self.flush_input_batch(now, batch.as_mut_slice());
                return Ok(count);
            }

            let Some(seg0) = crate::gro::parse_gro_candidate(frame0, local_mac) else { return Ok(0) };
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
            if has_inlet
                && self.flows.as_ref().is_some_and(|f| {
                    f.has_steered_flows()
                        || (f.has_cookie_listeners() && {
                            let dst_port = u16::from_be_bytes([ports0[2], ports0[3]]);
                            f.cookie_listened(dst_port) && !f.locally_cookie_listening(dst_port)
                        })
                })
                && !self.endpoint.has_predicted_ipv4_tcp(seg0.flow.dst_ip, seg0.flow.src_ip, ports0)
            {
                return Ok(0);
            }
            let (mut run_len, mut next_seq, mut prev_ts, mut total_bytes) = (
                1usize,
                seg0.seq.wrapping_add(u32::from(seg0.payload_len)),
                seg0.ts_val,
                usize::from(seg0.payload_len),
            );
            for &slot in &slots[start + 1..] {
                if slot.data.is_null() { break; }
                #[allow(unsafe_code)]
                // SAFETY: active burst slot valid until `release_rx_burst`.
                let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let Some(seg) = crate::gro::parse_gro_candidate(f, local_mac) else { break };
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
                if seg.psh || seg.payload_len < seg0.payload_len { break; }
            }
            return if run_len < 2 {
                Ok(0)
            } else {
                // Retry once after the whole same-flow run, including any frame-budget tail.
                let retry = self.endpoint.fast_path_rx_data_id(seg0.flow.dst_ip, seg0.flow.src_ip, ports0);
                let (consumed, processed) =
                    self.promote_and_deliver_gro_run::<false>(&slots[start..start + run_len], now)?;
                if processed && let Some(core) = retry {
                    self.retry_after_data(core);
                }
                Ok(consumed)
            };
        }

        // IPv6 runs (outside IPv4-only SharedFlows).
        if !has_inlet && eth_type == ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes() {
            let Some(tcp6_0) = ntcp_ip6::PlainTcp6::parse(ip0) else { return Ok(0) };
            let (src6, dst6) = tcp6_0.addresses();
            if src6.segments()[0] & 0xffc0 == 0xfe80 || dst6.segments()[0] & 0xffc0 == 0xfe80 {
                return Ok(0);
            }
            let tp0 = tcp6_0.payload();
            if tp0.len() < 20 || (tp0[13] & 0x02) != 0 { return Ok(0); }
            let (ports0, hdr0) = ([tp0[0], tp0[1], tp0[2], tp0[3]], usize::from(tp0[12] >> 4) * 4);
            if hdr0 < 20 || hdr0 > tp0.len() { return Ok(0); }
            let pure_ack = tp0.len() == hdr0;
            let payload_len0 = tp0.len() - hdr0;
            // Data GRO runs require exact `ACK` (no `PSH`/control flags) on the first segment.
            if !pure_ack && tp0[13] != 0x10 { return Ok(0); }
            let tc0 = tcp6_0.traffic_class();
            let seq0 = u32::from_be_bytes([tp0[4], tp0[5], tp0[6], tp0[7]]);
            let ack0 = [tp0[8], tp0[9], tp0[10], tp0[11]];
            let win0 = [tp0[14], tp0[15]];
            let mut next_seq = seq0.wrapping_add(payload_len0 as u32);
            let mut total_bytes = payload_len0;

            let mut run_len = 1usize;
            for &slot in &slots[start + 1..] {
                if slot.data.is_null() { break; }
                #[allow(unsafe_code)]
                // SAFETY: active burst slot valid until `release_rx_burst`.
                let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let Some((eth, ip)) = f.split_first_chunk::<14>() else { break };
                if eth[..6] != local_mac || eth[12..] != eth_type { break; }
                let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip) else { break };
                let tp = tcp6.payload();
                if tp.len() < 20 || (tp[13] & 0x02) != 0 || tcp6.addresses() != (src6, dst6) || tp[..4] != ports0 {
                    break;
                }
                let hdr = usize::from(tp[12] >> 4) * 4;
                if hdr < 20 || hdr > tp.len() || (tp.len() == hdr) != pure_ack { break; }
                if !pure_ack {
                    let payload_len = tp.len() - hdr;
                    let seq = u32::from_be_bytes([tp[4], tp[5], tp[6], tp[7]]);
                    if (tp[13] & !0x08) != 0x10
                        || tcp6.traffic_class() != tc0
                        || seq != next_seq
                        || tp[8..12] != ack0
                        || tp[14..16] != win0
                        || payload_len > payload_len0
                        || total_bytes + payload_len > crate::gro::GRO_MAX_RUN_BYTES
                    {
                        break;
                    }
                    next_seq = next_seq.wrapping_add(payload_len as u32);
                    total_bytes += payload_len;
                    run_len += 1;
                    if (tp[13] & 0x08) != 0 || payload_len < payload_len0 { break; }
                } else {
                    run_len += 1;
                }
            }
            if run_len < 2 { return Ok(0); }
            if !pure_ack {
                return self.promote_and_deliver_gro_run::<true>(&slots[start..start + run_len], now)
                    .map(|(consumed, _)| consumed);
            }
            let mut batch = BatchSegments::new();
            for &slot in &slots[start..start + run_len] {
                #[allow(unsafe_code)]
                // SAFETY: active burst slot valid until `release_rx_burst`.
                let f = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let Some((_, ip)) = f.split_first_chunk::<14>() else { break };
                let Some(tcp6) = ntcp_ip6::PlainTcp6::parse(ip) else { break };
                let metadata = ntcp::RxPacketMetadata { tcp_checksum_verified: slot.l4_good, ..Default::default() };
                if self.host.admit_plain_tcp6(&self.endpoint, self.ingress, now, tcp6, metadata).is_err() {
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
            }
            let admitted = batch.len();
            if admitted < 2 { return Ok(0); }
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
        self.fast_path_state_unsynced(cs)
            || fast_path.is_handoff_pending(cs)
            || fast_path.conn_has_unsent_tx(cs)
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
        #[cfg(feature = "arrival-log")]
        let arriving = self.arriving(frame);
        let result = self.input_frame(frame, packet, fragment, held);
        #[cfg(feature = "arrival-log")]
        self.arrived(arriving);
        result
    }

    #[inline(always)]
    fn input_frame(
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
        if !fragment {
            let retry = ntcp_ip::PlainTcp::parse(frame)
                .and_then(|tcp| rx_data_id(&self.endpoint, tcp.ip(), tcp.payload()));
            if let Some(disposition) = self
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
            {
                if disposition == ntcp::InputDisposition::Processed && let Some(core) = retry {
                    self.retry_after_data(core);
                }
                return Ok(());
            }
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
        // Room for the ICMP message that answers it.
        let taken = take_icmp_room(&mut self.host, &mut self.endpoint, 1);
        let result = self.input_non_tcp_or_fragment_with_buf(
            frame,
            packet,
            fragment,
            metadata,
            &mut completed,
            held,
        );
        settle_icmp_room(&mut self.host, &mut self.endpoint, &mut self.icmp_charge, taken);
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
            let link = self.ingress.link();
            let route = flows.route_for_handoff_with_local(key, |local, remote| {
                let tuple = scoped_tuple(Tuple { local: local.into(), remote: remote.into() }, link);
                self.endpoint.scoped_connection_id(tuple).is_some()
            });
            let route_held = match route {
                flows::IngressRoute::HandOff { target: owner, held, pending, cookie_hops } => {
                    let handoff = flows::Handoff {
                        timestamps: packet.timestamps,
                        #[cfg(feature = "arrival-log")]
                        poll_stamp: self.arrival.saved_poll_stamp(),
                        tcp_segment_size: packet.tcp_segment_size,
                        fragment: false,
                        reassembled: Some(datagram.envelope()),
                        syn: matches!(key, flows::Key::Flow { syn: true, .. }),
                        ack: matches!(key, flows::Key::Flow { ack: true, .. }),
                        rst: matches!(key, flows::Key::Flow { rst: true, .. }),
                        held,
                        redirected: pending,
                        pending_cookie: pending,
                        cookie_hops,
                    };
                    let handed = self.hand_off(owner, datagram.bytes(), handoff);
                    if !handed
                        && pending
                        && let flows::Key::Flow { local, remote, .. } = key
                    {
                        self.flows.as_ref().unwrap().release_pending_cookie_for(local, remote, owner);
                    }
                    return Ok(());
                }
                flows::IngressRoute::Drop => {
                    self.counters.handoffs_dropped += 1;
                    self.drop_ip(DropReason::CpuBacklog, datagram.bytes());
                    return Ok(());
                }
                flows::IngressRoute::Local { held } => held,
            };
            if let flows::Key::Flow { local, remote, syn: true, .. } = key {
                let syn = Syn {
                    local,
                    remote,
                    held: route_held,
                    redirected: false,
                    from_pending: false,
                    cookie_hops: 0,
                    packet: *packet,
                    reassembled: Some(datagram.envelope()),
                };
                return self.take_syn(syn, datagram.bytes(), |network| {
                    network.dispatch(datagram, metadata, held)
                });
            }
            if !route_held
                && flows.has_cookie_listeners()
                && let flows::Key::Flow { local, remote, ack, rst, .. } = key
                && (ack || rst)
                && self.try_hand_off_unmatched_cookie_segment(
                    local,
                    remote,
                    ack,
                    rst,
                    packet,
                    Some(datagram.envelope()),
                    datagram.bytes(),
                    None,
                )
            {
                return Ok(());
            }
            let bytes = datagram.bytes();
            let cookies_before = self.endpoint.cookie_opens();
            let result = self.dispatch(datagram, metadata, held);
            if self.endpoint.cookie_opens() != cookies_before {
                self.on_cookie_open_cold(bytes, result.is_err(), false);
            }
            return result;
        }
        self.dispatch(datagram, metadata, held)
    }
    #[inline(always)]
    pub(super) fn sync_listener_cookie_state(&mut self) {
        if self.inlet.is_none() || !self.endpoint.has_listener_cookie_updates() {
            return;
        }
        self.sync_listener_cookie_state_cold();
    }
    #[cold]
    #[inline(never)]
    fn sync_listener_cookie_state_cold(&mut self) {
        let mode = self.config.tcp.syn_cookies;
        while let Some((core, port, syn_queue_full)) = self.endpoint.next_listener_cookie_update() {
            let is_open = self
                .listener_map
                .get(&core)
                .and_then(|&slot| self.listeners[slot].value.as_ref())
                .is_some_and(|l| !l.closing);
            if !is_open {
                continue;
            }
            let Some(flows) = &mut self.flows else { continue };
            if let Some((epoch, shared_last_cookie_us)) = flows.take_listener_cookie_sync(port) {
                let _ = self.endpoint.set_listener_cookie_epoch(core, epoch);
                let _ = self.endpoint.set_listener_shared_cookie_time(core, shared_last_cookie_us);
            }
            let flags = match mode {
                ntcp::SynCookies::Off => 0,
                ntcp::SynCookies::Always => {
                    flows::LISTENER_COOKIES_ENABLED | flows::LISTENER_STATELESS_SYN
                }
                ntcp::SynCookies::Overflow => {
                    if syn_queue_full {
                        flows::LISTENER_COOKIES_ENABLED | flows::LISTENER_STATELESS_SYN
                    } else {
                        flows::LISTENER_COOKIES_ENABLED
                    }
                }
            };
            flows.set_listener_cookie_flags(port, flags);
        }
    }
    fn has_open_cookie_listener(&self, port: u16) -> bool {
        let Some(flows) = self.flows.as_ref() else {
            return false;
        };
        if !flows.locally_cookie_listening(port) {
            return false;
        }
        self.live_listeners.iter().any(|&slot| {
            self.listeners[slot]
                .value
                .as_ref()
                .is_some_and(|l| l.port == port && !l.closing)
        })
    }
    fn has_open_stateless_syn_listener(&self, port: u16) -> bool {
        if !self.has_open_cookie_listener(port) {
            return false;
        }
        match self.config.tcp.syn_cookies {
            ntcp::SynCookies::Off => false,
            ntcp::SynCookies::Always => true,
            ntcp::SynCookies::Overflow => self.live_listeners.iter().any(|&slot| {
                self.listeners[slot].value.as_ref().is_some_and(|l| {
                    l.port == port
                        && !l.closing
                        && self.endpoint.listener_syn_queue_full(l.core) == Ok(true)
                })
            }),
        }
    }
    fn claim_redirect(
        &mut self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        core: ntcp::ConnectionId,
        bytes: &[u8],
        from_pending: bool,
    ) -> bool {
        let flows = self.flows.as_ref().expect("a member of shared flows");
        let already_held = flows
            .held(local, remote)
            .is_some_and(|held| self.time_wait_flows.holds(held));
        let (decision, held) = flows.claim_on_open(local, remote, from_pending, already_held);
        match decision {
            flows::ClaimDecision::Accepted { hold_redirect } => {
                if hold_redirect && let Some(held) = held {
                    self.hold(core, held);
                }
                true
            }
            flows::ClaimDecision::Rejected => {
                let _ = self.endpoint.abort(core);
                let _ = self.endpoint.release(core);
                self.counters.redirects_dropped += 1;
                self.drop_ip(DropReason::RedirectTableFull, bytes);
                false
            }
        }
    }
    #[cold]
    #[inline(never)]
    fn on_cookie_open_cold(&mut self, bytes: &[u8], failed: bool, from_pending: bool) {
        if self.flows.is_none() {
            return;
        }
        let Some((superseded, core)) = self.endpoint.last_cookie_open() else {
            return;
        };
        if let Some(old) = superseded
            && old != core
            && let Some(entry) = self.held_flows.get_mut(old.index())
            && entry.is_some_and(|(id, _)| id == old)
        {
            let (_, held) = entry.take().unwrap();
            self.holding -= 1;
            if self.endpoint.connection_exists(core) {
                self.hold(core, held);
            } else {
                self.reclaimed_flow(held);
            }
            if let flows::Key::Flow { local, remote, .. } = flows::key(bytes) {
                self.flows.as_ref().unwrap().clear_pending_cookie(local, remote);
            }
            self.sync_listener_cookie_state();
            return;
        }
        if self.endpoint.connection_exists(core)
            && let Ok(tuple) = self.endpoint.tuple(core)
            && let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (tuple.local, tuple.remote)
        {
            if !self.claim_redirect(local, remote, core, bytes, from_pending) && failed {
                self.rx_recorded = true;
            }
        } else if from_pending && let flows::Key::Flow { local, remote, .. } = flows::key(bytes) {
            self.flows.as_ref().unwrap().release_pending_cookie(local, remote);
        }
        self.sync_listener_cookie_state();
    }
    #[cold]
    #[inline(never)]
    fn on_retained_cookie_open_cold(
        &mut self,
        old_owner: ntcp::ConnectionId,
        bytes: &[u8],
        failed: bool,
    ) {
        if let Some((Some(superseded), replacement)) = self.endpoint.last_cookie_open()
            && superseded == old_owner
            && replacement != old_owner
        {
            self.retained.rekey_non_icmp(old_owner, replacement);
        }
        if self.flows.is_some() {
            self.on_cookie_open_cold(bytes, failed, false);
        }
    }
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn try_hand_off_unmatched_cookie_segment(
        &mut self,
        local: SocketAddrV4,
        remote: SocketAddrV4,
        is_ack: bool,
        is_rst: bool,
        packet: &ReceivedPacket,
        reassembled: Option<ntcp_host::Envelope>,
        frame: &[u8],
        arrival: Option<&mut Option<RxFrame>>,
    ) -> bool {
        let Some(flows) = self.flows.as_ref() else {
            return false;
        };
        if !flows.has_cookie_listeners() || !flows.cookie_listened(local.port()) {
            return false;
        }
        let tuple = self.scoped(Tuple { local: local.into(), remote: remote.into() });
        if self.endpoint.scoped_connection_id(tuple).is_some()
            || self.endpoint.time_wait_deadline(tuple).is_some()
        {
            return false;
        }
        if self.has_open_cookie_listener(local.port()) {
            return false;
        }
        let (member, held, pending_cookie, redirected, cookie_hops) = if is_ack {
            match self.flows.as_ref().unwrap().reserve_pending_cookie(local, remote) {
                flows::CookieReserve::Pending { target, cookie_hops } => {
                    (target, false, true, true, cookie_hops)
                }
                flows::CookieReserve::Redirected(member) => (member, true, false, false, 0),
                flows::CookieReserve::Full => {
                    self.counters.handoffs_dropped += 1;
                    self.drop_ip(DropReason::CpuBacklog, frame);
                    return true;
                }
                flows::CookieReserve::Local | flows::CookieReserve::None => return false,
            }
        } else {
            let Some(member) = self.flows.as_ref().unwrap().listener_for_cookie_target(local, remote) else {
                return false;
            };
            (member, false, false, true, 0)
        };
        let handoff = flows::Handoff {
            timestamps: packet.timestamps,
            #[cfg(feature = "arrival-log")]
            poll_stamp: self.arrival.saved_poll_stamp(),
            tcp_segment_size: packet.tcp_segment_size,
            fragment: false,
            reassembled,
            syn: false,
            ack: is_ack,
            rst: is_rst,
            held,
            redirected,
            pending_cookie,
            cookie_hops,
        };
        let handed = match arrival.and_then(Option::take) {
            Some(mut moved) => {
                moved.advance(frame.as_ptr() as usize - moved.as_ptr() as usize);
                moved.truncate(frame.len());
                self.hand_off_frame(member, moved, handoff)
            }
            None => self.hand_off(member, frame, handoff),
        };
        if !handed && pending_cookie {
            self.flows.as_ref().unwrap().release_pending_cookie_for(local, remote, member);
        }
        true
    }
    fn take_syn(
        &mut self,
        syn: Syn,
        bytes: &[u8],
        take: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let Syn { local, remote, .. } = syn;
        let flows = self.flows.as_ref().expect("a member of shared flows");
        let tuple = self.scoped(Tuple { local: local.into(), remote: remote.into() });
        if !syn.redirected && !syn.held && !flows.unheard(local.port()) {
            let before = self.endpoint.scoped_connection_id(tuple);
            let result = take(self);
            if before.is_none()
                && self.flows.as_ref().is_some_and(|f| f.has_steered_flows())
                && let Some(core) = self.endpoint.scoped_connection_id(tuple)
                && !self.claim_redirect(local, remote, core, bytes, syn.from_pending)
                && result.is_err()
            {
                self.rx_recorded = true;
            }
            self.sync_listener_cookie_state();
            return result;
        }
        if !syn.redirected && !syn.held {
            if self.endpoint.scoped_connection_id(tuple).is_some() {
                return take(self);
            }
            if syn.cookie_hops >= MAX_COOKIE_RETARGET_HOPS {
                self.counters.handoffs_dropped += 1;
                self.drop_ip(DropReason::CpuBacklog, bytes);
                return Ok(());
            }
            return match flows.redirect_syn(local, remote) {
                flows::SynRedirectDecision::To { holder: member, inserted } => {
                    self.counters.redirected += 1;
                    let handed = self.hand_off(
                        member,
                        bytes,
                        flows::Handoff {
                            timestamps: syn.packet.timestamps,
                            #[cfg(feature = "arrival-log")]
                            poll_stamp: self.arrival.saved_poll_stamp(),
                            tcp_segment_size: syn.packet.tcp_segment_size,
                            fragment: false,
                            reassembled: syn.reassembled,
                            syn: true,
                            ack: false,
                            rst: false,
                            held: true,
                            redirected: true,
                            pending_cookie: false,
                            cookie_hops: syn.cookie_hops,
                        },
                    );
                    if !handed && inserted {
                        self.flows.as_ref().unwrap().release_for(local, remote, member);
                    }
                    Ok(())
                }
                flows::SynRedirectDecision::Stateless(member) => {
                    self.counters.redirected += 1;
                    let _ = self.hand_off(
                        member,
                        bytes,
                        flows::Handoff {
                            timestamps: syn.packet.timestamps,
                            #[cfg(feature = "arrival-log")]
                            poll_stamp: self.arrival.saved_poll_stamp(),
                            tcp_segment_size: syn.packet.tcp_segment_size,
                            fragment: false,
                            reassembled: syn.reassembled,
                            syn: true,
                            ack: false,
                            rst: false,
                            held: false,
                            redirected: true,
                            pending_cookie: false,
                            cookie_hops: syn.cookie_hops,
                        },
                    );
                    Ok(())
                }
                flows::SynRedirectDecision::Full => {
                    self.counters.redirects_dropped += 1;
                    self.drop_ip(DropReason::RedirectTableFull, bytes);
                    self.rx_recorded = true;
                    Err(Error::Capacity)
                }
                flows::SynRedirectDecision::Nobody => take(self),
            };
        }
        let before = self.endpoint.scoped_connection_id(tuple);
        let result = take(self);
        let after = self.endpoint.scoped_connection_id(tuple);
        if syn.held {
            let flows = self.flows.as_ref().expect("a member of shared flows");
            if let Some(held) = flows.held(local, remote) {
                let tw_holds = self.time_wait_flows.holds(held);
                if flows::ownership_kernel::decide_syn_held_release(
                    tw_holds,
                    before.is_some(),
                    after.is_some(),
                ) {
                    flows.release(held);
                } else if !tw_holds {
                    match (before, after) {
                        (None, Some(core)) => self.hold(core, held),
                        (Some(old), Some(core)) if old != core => {
                            if let Some(entry) = self.held_flows.get_mut(old.index())
                                && entry.is_some_and(|(id, _)| id == old)
                            {
                                *entry = None;
                                self.holding -= 1;
                            }
                            self.hold(core, held);
                        }
                        _ => {}
                    }
                }
            }
        } else if before.is_none()
            && let Some(core) = after
            && !self.claim_redirect(local, remote, core, bytes, syn.from_pending)
            && result.is_err()
        {
            self.rx_recorded = true;
        }
        self.sync_listener_cookie_state();
        result
    }
    fn hold(&mut self, core: ntcp::ConnectionId, held: flows::Held) {
        Self::hold_in(
            &self.endpoint,
            self.flows.as_ref().unwrap(),
            &mut self.time_wait_flows,
            &mut self.held_flows,
            &mut self.holding,
            self.ingress.link(),
            self.now,
            core,
            held,
        );
    }
    #[allow(clippy::too_many_arguments)]
    fn hold_in(
        endpoint: &ntcp::Endpoint,
        flows: &flows::Member,
        time_wait_flows: &mut TimeWaitFlows,
        held_flows: &mut [Option<(ntcp::ConnectionId, flows::Held)>],
        holding: &mut usize,
        link: ntcp_host::path::LinkId,
        now: Instant,
        core: ntcp::ConnectionId,
        held: flows::Held,
    ) {
        match held_flows[core.index()].replace((core, held)) {
            Some((_, earlier)) if earlier != held => {
                Self::reclaimed_flow_in(
                    endpoint,
                    flows,
                    time_wait_flows,
                    held_flows,
                    holding,
                    link,
                    now,
                    earlier,
                );
            }
            Some(_) => {}
            None => *holding += 1,
        }
    }
    fn reclaimed_flow(&mut self, held: flows::Held) {
        Self::reclaimed_flow_in(
            &self.endpoint,
            self.flows.as_ref().unwrap(),
            &mut self.time_wait_flows,
            &mut self.held_flows,
            &mut self.holding,
            self.ingress.link(),
            self.now,
            held,
        );
    }
    #[allow(clippy::too_many_arguments)]
    fn reclaimed_flow_in(
        endpoint: &ntcp::Endpoint,
        flows: &flows::Member,
        time_wait_flows: &mut TimeWaitFlows,
        held_flows: &mut [Option<(ntcp::ConnectionId, flows::Held)>],
        holding: &mut usize,
        link: ntcp_host::path::LinkId,
        now: Instant,
        held: flows::Held,
    ) {
        let (local, remote) = flows.tuple(held);
        let tuple = scoped_tuple(Tuple { local: local.into(), remote: remote.into() }, link);
        if let Some(live) = endpoint.scoped_connection_id(tuple) {
            Self::hold_in(
                endpoint,
                flows,
                time_wait_flows,
                held_flows,
                holding,
                link,
                now,
                live,
                held,
            );
        } else if !time_wait_flows.reclaimed(endpoint, now, tuple, held) {
            flows.release(held);
        }
    }
    fn held_tuple(&self, held: flows::Held) -> ntcp::ScopedTuple {
        let (local, remote) = self.flows.as_ref().unwrap().tuple(held);
        self.scoped(Tuple { local: local.into(), remote: remote.into() })
    }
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
    fn deliver_handoff_body(
        &mut self,
        bytes: &[u8],
        handoff: flows::Handoff,
        packet: &ReceivedPacket,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let Some(envelope) = handoff.reassembled else {
            return self.input(bytes, packet, handoff.fragment, held);
        };
        let metadata = self.receive_metadata(packet);
        let datagram = envelope
            .datagram(bytes)
            .ok_or(Error::Unsupported("a handed-over datagram of another length"))?;
        let datagram = self.host.adopt_datagram(self.ingress, datagram)?;
        let taken = take_icmp_room(&mut self.host, &mut self.endpoint, 1);
        let result = self.dispatch(datagram, metadata, held);
        settle_icmp_room(&mut self.host, &mut self.endpoint, &mut self.icmp_charge, taken);
        result
    }
    #[cold]
    #[inline(never)]
    fn forward_handoff(
        &mut self,
        target: usize,
        bytes: &[u8],
        handoff: flows::Handoff,
        held: &mut Option<RxFrame>,
    ) -> bool {
        match held.take() {
            Some(mut moved) => {
                let offset = bytes.as_ptr() as usize - moved.as_ptr() as usize;
                let len = bytes.len();
                moved.advance(offset);
                moved.truncate(len);
                self.hand_off_frame(target, moved, handoff)
            }
            None => self.hand_off(target, bytes, handoff),
        }
    }
    #[cold]
    #[inline(never)]
    fn take_pending_cookie_handoff(
        &mut self,
        bytes: &[u8],
        handoff: flows::Handoff,
        packet: &ReceivedPacket,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let flows::Key::Flow { local, remote, .. } = flows::key(bytes) else {
            return self.deliver_handoff_body(bytes, handoff, packet, held);
        };
        let tuple = self.scoped(Tuple { local: local.into(), remote: remote.into() });
        let local_exists = self.endpoint.scoped_connection_id(tuple).is_some()
            || self.endpoint.time_wait_deadline(tuple).is_some();
        let mut holds_pending_ref = true;
        if !local_exists {
            let has_local_cookie_listener = self.has_open_cookie_listener(local.port());
            let allow_retarget = handoff.cookie_hops < MAX_COOKIE_RETARGET_HOPS;
            match self.flows.as_ref().unwrap().resolve_pending_cookie(
                local,
                remote,
                handoff.cookie_hops,
                has_local_cookie_listener,
                allow_retarget,
            ) {
                flows::PendingDecision::DeliverLocal { holds_pending_ref: decision_holds } => {
                    holds_pending_ref = decision_holds;
                }
                flows::PendingDecision::RequeueSelf { target_gen } => {
                    let me = self.flows.as_ref().unwrap().index();
                    let forwarded = flows::Handoff {
                        held: false,
                        redirected: true,
                        pending_cookie: true,
                        cookie_hops: target_gen,
                        ..handoff
                    };
                    if !self.forward_handoff(me, bytes, forwarded, held) {
                        self.flows.as_ref().unwrap().release_pending_cookie(local, remote);
                    }
                    return Ok(());
                }
                flows::PendingDecision::Pending { target, to_claimed_owner, next_hops } => {
                    let forwarded = flows::Handoff {
                        held: false,
                        redirected: true,
                        pending_cookie: true,
                        cookie_hops: if to_claimed_owner { 0 } else { next_hops },
                        ..handoff
                    };
                    if !self.forward_handoff(target, bytes, forwarded, held) {
                        self.flows.as_ref().unwrap().release_pending_cookie_for(local, remote, target);
                    }
                    return Ok(());
                }
                flows::PendingDecision::Redirected(holder) => {
                    let forwarded = flows::Handoff {
                        held: true,
                        redirected: false,
                        pending_cookie: false,
                        cookie_hops: 0,
                        ..handoff
                    };
                    let _ = self.forward_handoff(holder, bytes, forwarded, held);
                    return Ok(());
                }
                flows::PendingDecision::ForwardToOwner(owner) => {
                    let forwarded = flows::Handoff {
                        held: false,
                        redirected: false,
                        pending_cookie: false,
                        cookie_hops: handoff.cookie_hops.saturating_add(1),
                        ..handoff
                    };
                    let _ = self.forward_handoff(owner, bytes, forwarded, held);
                    return Ok(());
                }
                flows::PendingDecision::Drop => {
                    self.counters.handoffs_dropped += 1;
                    self.drop_ip(DropReason::CpuBacklog, bytes);
                    return Ok(());
                }
                flows::PendingDecision::None => {
                    holds_pending_ref = false;
                }
            }
        }
        if handoff.syn {
            let before = self.endpoint.scoped_connection_id(tuple);
            let syn = Syn {
                local,
                remote,
                held: false,
                redirected: true,
                from_pending: holds_pending_ref,
                cookie_hops: handoff.cookie_hops,
                packet: *packet,
                reassembled: handoff.reassembled,
            };
            let result = self.take_syn(syn, bytes, |n| {
                n.deliver_handoff_body(bytes, handoff, packet, held)
            });
            if holds_pending_ref
                && (before.is_some() || self.endpoint.scoped_connection_id(tuple).is_none())
            {
                self.flows.as_ref().unwrap().release_pending_cookie(local, remote);
            }
            return result;
        }
        let cookies_before = self.endpoint.cookie_opens();
        let result = self.deliver_handoff_body(bytes, handoff, packet, held);
        if self.endpoint.cookie_opens() != cookies_before {
            self.on_cookie_open_cold(bytes, result.is_err(), holds_pending_ref);
        } else if holds_pending_ref {
            self.flows.as_ref().unwrap().release_pending_cookie(local, remote);
        }
        result
    }
    fn take_handoff(
        &mut self,
        bytes: &[u8],
        mut handoff: flows::Handoff,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let packet = ReceivedPacket {
            len: bytes.len(),
            timestamps: handoff.timestamps,
            tcp_segment_size: handoff.tcp_segment_size,
            l4_checksum: RxChecksum::Unknown,
        };
        #[cfg(feature = "arrival-log")]
        self.arrival.take_handoff(&handoff);
        if handoff.pending_cookie {
            return self.take_pending_cookie_handoff(bytes, handoff, &packet, held);
        }
        let flow_key = flows::key(bytes);
        if let flows::Key::Flow { local, remote, .. } = flow_key
            && self.flows.is_some()
        {
            let tuple = self.scoped(Tuple { local: local.into(), remote: remote.into() });
            let local_exists = self.endpoint.scoped_connection_id(tuple).is_some()
                || self.endpoint.time_wait_deadline(tuple).is_some();
            if !local_exists {
                let has_local_cookie_listener = self.has_open_cookie_listener(local.port());
                let has_local_stateless_syn_listener =
                    handoff.syn && self.has_open_stateless_syn_listener(local.port());
                let allow_retarget = handoff.cookie_hops < MAX_COOKIE_RETARGET_HOPS;
                let decision = self.flows.as_ref().unwrap().resolve_non_pending_handoff(
                    local,
                    remote,
                    handoff.held,
                    handoff.syn,
                    handoff.redirected,
                    handoff.rst,
                    has_local_cookie_listener,
                    has_local_stateless_syn_listener,
                    allow_retarget,
                );
                match decision {
                    flows::NonPendingHandoffDecision::DeliverLocal { still_held } => {
                        handoff.held = still_held;
                    }
                    flows::NonPendingHandoffDecision::ForwardHeld { holder } => {
                        let forwarded = flows::Handoff {
                            held: true,
                            redirected: false,
                            pending_cookie: false,
                            cookie_hops: 0,
                            ..handoff
                        };
                        let _ = self.forward_handoff(holder, bytes, forwarded, held);
                        return Ok(());
                    }
                    flows::NonPendingHandoffDecision::ForwardPending {
                        target,
                        to_claimed_owner,
                        next_hops,
                    } => {
                        let forwarded = flows::Handoff {
                            held: false,
                            redirected: true,
                            pending_cookie: true,
                            cookie_hops: if to_claimed_owner { 0 } else { next_hops },
                            ..handoff
                        };
                        if !self.forward_handoff(target, bytes, forwarded, held) {
                            self.flows
                                .as_ref()
                                .unwrap()
                                .release_pending_cookie_for(local, remote, target);
                        }
                        return Ok(());
                    }
                    flows::NonPendingHandoffDecision::ForwardToOwner { owner } => {
                        let forwarded = flows::Handoff {
                            held: false,
                            redirected: false,
                            pending_cookie: false,
                            cookie_hops: handoff.cookie_hops.saturating_add(1),
                            ..handoff
                        };
                        let _ = self.forward_handoff(owner, bytes, forwarded, held);
                        return Ok(());
                    }
                    flows::NonPendingHandoffDecision::Drop => {
                        self.counters.handoffs_dropped += 1;
                        self.drop_ip(DropReason::CpuBacklog, bytes);
                        return Ok(());
                    }
                }
            }
        }
        if handoff.syn
            && let flows::Key::Flow { local, remote, .. } = flow_key
        {
            let syn = Syn {
                local,
                remote,
                held: handoff.held,
                redirected: handoff.redirected,
                from_pending: false,
                cookie_hops: handoff.cookie_hops,
                packet,
                reassembled: handoff.reassembled,
            };
            return self.take_syn(syn, bytes, |n| {
                n.deliver_handoff_body(bytes, handoff, &packet, held)
            });
        }
        if !handoff.held
            && !handoff.redirected
            && (handoff.ack || handoff.rst)
            && self.flows.as_ref().is_some_and(|f| f.has_cookie_listeners())
            && let flows::Key::Flow { local, remote, .. } = flow_key
            && self.try_hand_off_unmatched_cookie_segment(
                local,
                remote,
                handoff.ack,
                handoff.rst,
                &packet,
                handoff.reassembled,
                bytes,
                None,
            )
        {
            return Ok(());
        }
        let cookies_before = self.endpoint.cookie_opens();
        let result = self.deliver_handoff_body(bytes, handoff, &packet, held);
        if self.endpoint.cookie_opens() != cookies_before {
            self.on_cookie_open_cold(bytes, result.is_err(), false);
        }
        result
    }
    /// Takes up to `limit` packets that other members handed over, while there is
    /// a place for the next one or once the link stands still. Returns their
    /// number and whether more may wait.
    fn take_handoffs(
        &mut self,
        limit: usize,
        link_still: bool,
        waiting_slot: &mut usize,
    ) -> (usize, bool) {
        let Some(inlet) = self.inlet.take() else {
            return (0, false);
        };
        let mut taken = 0;
        let more = loop {
            let count = match limit - taken {
                0 => break true,
                left if self.has_place(waiting_slot) => left.min(self.receive_free.len()),
                left if link_still => left,
                _ => break true,
            };
            let mut copies = 0;
            let drained = inlet.drain(count, |packet, (handoff, taken)| match packet {
                Handed::Bytes(packet) => {
                    copies += taken;
                    if let Err(error) = self.take_handoff(packet, handoff, &mut None) {
                        self.input_failed(&error, packet);
                    }
                }
                Handed::Frame(frame) => {
                    self.endpoint.take_over_packet(taken);
                    let mut held = Some(frame);
                    // SAFETY: `frame` is dropped after last use of `packet` or moved into Host/retain.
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
            // The inbox has freed them by now.
            self.endpoint.take_over_packet(copies);
            taken += drained;
            if drained < count {
                break false;
            }
        };
        self.inlet = Some(inlet);
        self.counters.handoffs_received += taken as u64;
        (taken, more)
    }
    fn hand_off(&mut self, owner: usize, packet: &[u8], handoff: flows::Handoff) -> bool {
        let flows = self.flows.as_ref().expect("a member of shared flows");
        if flows.hand_off(owner, packet, handoff) {
            self.counters.handed_off += 1;
            true
        } else {
            self.counters.handoffs_dropped += 1;
            self.drop_ip(DropReason::CpuBacklog, packet);
            false
        }
    }
    fn hand_off_frame(&mut self, owner: usize, frame: RxFrame, handoff: flows::Handoff) -> bool {
        let flows = self.flows.as_ref().expect("a member of shared flows");
        #[cfg(debug_assertions)]
        let device = !frame.is_heap();
        match flows.hand_off_frame(owner, frame, handoff) {
            Ok(_moved) => {
                self.counters.handed_off += 1;
                #[cfg(debug_assertions)]
                {
                    self.frames_handed_out += usize::from(device && _moved);
                }
                true
            }
            Err(frame) => {
                self.counters.handoffs_dropped += 1;
                self.drop_ip(DropReason::CpuBacklog, &frame);
                false
            }
        }
    }
    fn drop_total(&self) -> u64 {
        self.endpoint.drops().total() + self.host.drops().total() + self.drops.total()
    }
    fn parse_eth_or_arp<'a>(&mut self, bytes: &'a [u8], local_mac: [u8; 6]) -> Option<&'a [u8]> {
        match ntcp_ethernet::parse_ethernet_fragment(bytes) {
            Ok(frame) => {
                if frame.destination != local_mac {
                    self.drop_received(DropReason::OtherHost, bytes);
                    return None;
                }
                Some(frame.payload)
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
                None
            }
        }
    }

    #[inline(never)]
    fn deliver_ip_frame(
        &mut self,
        frame: &[u8],
        packet: &ReceivedPacket,
        arrival: &mut Option<RxFrame>,
    ) {
        if self.inlet.is_some() {
            self.deliver_ip_frame_multi_owner(frame, packet, arrival);
            return;
        }
        if let Err(error) = self.input(frame, packet, false, arrival) {
            self.input_failed(&error, frame);
        }
    }

    #[cold]
    #[inline(never)]
    fn deliver_ip_frame_multi_owner(
        &mut self,
        frame: &[u8],
        packet: &ReceivedPacket,
        arrival: &mut Option<RxFrame>,
    ) {
        debug_assert!(self.inlet.is_some() && self.flows.is_some());
        let mut fragment = false;
        let mut syn = None;
        let mut ack = None;
        let mut rst = None;
        if let Some(flows) = &self.flows {
            let key = flows::key(frame);
            fragment = matches!(key, flows::Key::Fragment { .. });
            let link = self.ingress.link();
            let route = flows.route_for_handoff_with_local(key, |local, remote| {
                let tuple = scoped_tuple(Tuple { local: local.into(), remote: remote.into() }, link);
                self.endpoint.scoped_connection_id(tuple).is_some()
            });
            let route_held = match route {
                flows::IngressRoute::HandOff { target: owner, held, pending, cookie_hops } => {
                    let handoff = flows::Handoff {
                        timestamps: packet.timestamps,
                        #[cfg(feature = "arrival-log")]
                        poll_stamp: self.arrival.saved_poll_stamp(),
                        tcp_segment_size: packet.tcp_segment_size,
                        fragment,
                        reassembled: None,
                        syn: matches!(key, flows::Key::Flow { syn: true, .. }),
                        ack: matches!(key, flows::Key::Flow { ack: true, .. }),
                        rst: matches!(key, flows::Key::Flow { rst: true, .. }),
                        held,
                        redirected: pending,
                        pending_cookie: pending,
                        cookie_hops,
                    };
                    let handed = match arrival.take() {
                        Some(mut moved) => {
                            moved.advance(frame.as_ptr() as usize - moved.as_ptr() as usize);
                            moved.truncate(frame.len());
                            self.hand_off_frame(owner, moved, handoff)
                        }
                        None => self.hand_off(owner, frame, handoff),
                    };
                    if !handed
                        && pending
                        && let flows::Key::Flow { local, remote, .. } = key
                    {
                        self.flows.as_ref().unwrap().release_pending_cookie_for(local, remote, owner);
                    }
                    return;
                }
                flows::IngressRoute::Drop => {
                    self.counters.handoffs_dropped += 1;
                    self.drop_ip(DropReason::CpuBacklog, frame);
                    return;
                }
                flows::IngressRoute::Local { held } => held,
            };
            if let flows::Key::Flow { local, remote, syn: true, .. } = key {
                syn = Some((local, remote, route_held));
            } else if let flows::Key::Flow { local, remote, ack: true, .. } = key {
                if !route_held {
                    ack = Some((local, remote));
                }
            } else if let flows::Key::Flow { local, remote, rst: true, .. } = key
                && !route_held
            {
                rst = Some((local, remote));
            }
        }
        let result = if let Some((local, remote, held)) = syn {
            self.take_syn(
                Syn {
                    local,
                    remote,
                    held,
                    redirected: false,
                    from_pending: false,
                    cookie_hops: 0,
                    packet: *packet,
                    reassembled: None,
                },
                frame,
                |network| network.input(frame, packet, false, arrival),
            )
        } else if let Some((local, remote)) = ack
            && self.flows.as_ref().is_some_and(|f| f.has_cookie_listeners())
            && self.try_hand_off_unmatched_cookie_segment(
                local,
                remote,
                true,
                false,
                packet,
                None,
                frame,
                Some(arrival),
            )
        {
            Ok(())
        } else if let Some((local, remote)) = rst
            && self.flows.as_ref().is_some_and(|f| f.has_cookie_listeners())
            && self.try_hand_off_unmatched_cookie_segment(
                local,
                remote,
                false,
                true,
                packet,
                None,
                frame,
                Some(arrival),
            )
        {
            Ok(())
        } else if self.config.tcp.syn_cookies != ntcp::SynCookies::Off
            && !self.live_listeners.is_empty()
            && self.flows.as_ref().is_some_and(|f| f.redirects())
        {
            let cookies_before = self.endpoint.cookie_opens();
            let res = self.input(frame, packet, fragment, arrival);
            if self.endpoint.cookie_opens() != cookies_before {
                self.on_cookie_open_cold(frame, res.is_err(), false);
            }
            res
        } else {
            self.input(frame, packet, fragment, arrival)
        };
        if let Err(error) = result {
            self.input_failed(&error, frame);
        }
    }

    /// Deliver one promoted Ethernet `RxFrame`.
    #[cold]
    #[inline(never)]
    pub(crate) fn deliver_promoted_frame(
        &mut self,
        now: Instant,
        packet: &ReceivedPacket,
        frame: RxFrame,
        rss_hash: u32,
    ) -> Result<()> {
        #[allow(unsafe_code)]
        // SAFETY: `kept` or `lent` owns the live `RxFrame`, whose bytes stay valid
        // until it is dropped or moved into `Host`/`retain`; no reference escapes.
        let bytes: &[u8] = unsafe { core::slice::from_raw_parts(frame.as_ptr(), frame.len()) };
        let keep = self.enforce_frame_budget(&frame);
        let (mut kept, _lent) = if keep { (Some(frame), None) } else { (None, Some(frame)) };
        let arrival = &mut kept;
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            return Ok(());
        };
        if self.try_deliver_plain_eth_tcp::<false>(
            now,
            local_mac,
            bytes,
            arrival,
            Some(rss_hash),
            |this| this.receive_metadata(packet),
        ) {
            return Ok(());
        }
        let Some(frame) = self.parse_eth_or_arp(bytes, local_mac) else {
            return Ok(());
        };
        self.deliver_ip_frame(frame, packet, arrival);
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
    pub(crate) fn drop_ip(&mut self, reason: DropReason, packet: &[u8]) {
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
                let work = match (packet.protocol, packet.payload) {
                    (1, [3, 4, ..]) | (58, [2, ..]) => IcmpWork::CompletePtb,
                    _ => IcmpWork::Replay,
                };
                self.retain(icmp.owner(), None, Some((work, icmp)), metadata, &mut None)?;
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
        // `input` can't do this for a reassembled datagram: the fragment that
        // completed it need not carry the ports.
        if self.fast_path_burst_active() {
            core::hint::cold_path();
            if self.fast_path_sync_or_drop_cold_ip(processed.bytes()) {
                let _ = held.take();
                return Ok(ntcp::InputDisposition::Dropped);
            }
        }
        // Includes TCP deferred while the connection had an output reservation.
        let packet = processed.packet();
        let retry = if packet.protocol == ntcp_ip_common::PROTOCOL_TCP {
            rx_data_id(&self.endpoint, packet.ip, packet.payload)
        } else {
            None
        };
        let disposition = self.host.input_datagram_frame(
            &mut self.endpoint,
            self.now,
            processed,
            held,
            metadata,
            self.config.tcp.dscp,
        )?;
        if disposition == ntcp::InputDisposition::Processed && let Some(core) = retry {
            self.retry_after_data(core);
        }
        Ok(disposition)
    }
    // The fast path hands off only a pending ICMPv4 Packet Too Big. Record
    // any backlog drop here since the caller can't act on the error.
    pub(crate) fn retain_deferred_icmp(&mut self, icmp: DeferredIcmp, datagram: &[u8]) {
        let metadata = ntcp::RxPacketMetadata::default();
        let ptb = Some((IcmpWork::CompletePtb, icmp));
        if self.retain(icmp.owner(), None, ptb, metadata, &mut None).is_err() {
            self.drop_ip(DropReason::SocketBacklog, datagram);
        }
    }

    // Keeps a datagram whose connection's output is reserved, or a deferred
    // ICMP message, for a retry. The datagram is copied into a receive
    // buffer, which is paid for and bounds what is retained. Only one that
    // is longer, an aggregate, stays in `held`, the frame it arrived in, if
    // there is room for all of that.
    fn retain(
        &mut self,
        owner: ntcp::ConnectionId,
        processed: Option<Processed<'_>>,
        icmp: Option<(IcmpWork, DeferredIcmp)>,
        metadata: ntcp::RxPacketMetadata,
        held: &mut Option<RxFrame>,
    ) -> Result<()> {
        let mut bytes = self.receive_free.pop().ok_or(Error::Capacity)?;
        if self.retained.is_empty() {
            self.link_watch = LinkWatch::start(self.now, self.tx_submitted);
        }
        let mut len = 0;
        let mut frame = None;
        if let Some(processed) = processed {
            let datagram = processed.bytes();
            len = datagram.len();
            if let Some(place) = bytes.get_mut(..len) {
                place.copy_from_slice(datagram);
            } else {
                // The frame Host gave back is the datagram's TCP segment or a
                // part of it: the datagram lies in that frame's memory.
                let start = datagram.as_ptr() as usize;
                let size = held.as_ref().and_then(|held| {
                    let at = held.as_ptr() as usize;
                    (start <= at && at + held.len() <= start + len).then(|| held.truesize())
                });
                let Some((size, taken)) = size.and_then(|size| Some((size, self.endpoint.take(size)?))) else {
                    self.receive_free.push(bytes);
                    return Err(Error::Capacity);
                };
                self.endpoint.settle(taken, 0, size);
                frame = held.take().map(|held| (held, datagram.as_ptr()));
            }
        }
        let item = RetainedInput {
            bytes,
            len,
            frame,
            owner,
            envelope: processed.map(|p| p.envelope()),
            icmp,
            metadata,
            #[cfg(feature = "arrival-log")]
            stamp: self.arrival.retained_stamp(),
        };
        if let Some(returned) = self.retained.push(owner, item) {
            self.receive_free.push(returned.bytes);
            return Err(Error::Capacity);
        }
        Ok(())
    }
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
            match fresh_egress!(self).offer_fresh_or_group(
                self.fresh_group,
                &mut self.tx[index],
                core,
                follow,
                report,
            )? {
                FreshResult::Done { idle, data_in_device } => {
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
        // The last attempt of a split reservation may start in an empty
        // slot, including on a later drive or a push for this connection.
        let reserved = slot.pending.as_ref().and_then(|p| p.owner);
        loop {
            match self.send(slot, report)? {
                Some(retry) => {
                    if let Some(idle) = self.fill(slot, Some(retry), true, report)? {
                        return Ok(owner.is_some() || idle);
                    }
                }
                None => {
                    if !self.retained.is_empty() && slot.pending.is_none() && let Some(owner) = reserved {
                        self.complete_ptbs(owner);
                    }
                    return Ok(false);
                }
            }
        }
    }
    fn fill(
        &mut self,
        slot: &mut TxSlot,
        owner: Option<ntcp::ConnectionId>,
        scalar: bool,
        report: &mut DriveReport,
    ) -> Result<Option<bool>> {
        let offset = self.config.link.offset();
        let header = if self.config.local_address.is_ipv4() { 20 } else { 40 };
        let (more_work, attempt) =
            match self.endpoint.poll_transmit_attempt(self.now, &mut slot.bytes[offset + header..], 1, owner) {
                Ok(result) => result,
                Err(EndpointError::OutputReserved) => {
                    report.tx_blocked = true;
                    return Ok(Some(true));
                }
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
        let packet = self.endpoint.transmit_attempt_packet_ref(attempt).ok_or(Error::InvalidHandle)?;
        let tcp_resident_len = self.endpoint.transmit_attempt_resident_len(attempt).ok_or(Error::InvalidHandle)?;
        let ipv4 = packet.ip.source.is_ipv4();
        let header = if ipv4 { 20 } else { 40 };
        let data = packet.len > usize::from(slot.bytes[offset + header + 12] >> 4) * 4;
        let (ip_len, resident_ip_len) = if tcp_resident_len == packet.len {
            let ip_len = if ipv4 {
                self.ipv4_header.encode(&mut slot.bytes[offset..], packet, 0)
            } else {
                ntcp_ip6::encode(&mut slot.bytes[offset..], *packet)
            }
            .map_err(|e| Error::Host(e.into()))?;
            (ip_len, ip_len)
        } else {
            let res = if ipv4 {
                self.ipv4_header.encode_shared_header(&mut slot.bytes[offset..], packet, 0, tcp_resident_len)
            } else {
                ntcp_ip6::encode_shared_header(&mut slot.bytes[offset..], *packet, tcp_resident_len)
            }
            .map_err(|e| Error::Host(e.into()))?;
            (res + (packet.len - tcp_resident_len), res)
        };
        write_eth_prefix(&mut slot.bytes, self.config.link, ipv4);
        slot.pending = Some(PendingFrame {
            attempt,
            owner: packet.connection,
            // Promotion replaces the attempt. The group keeps its start but has its own length.
            #[cfg(feature = "tx-acceptance")]
            stream_start: self.endpoint.transmit_attempt_stream_start(attempt),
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
                        #[cfg(feature = "tx-acceptance")]
                        tx_token(pending.owner, pending.stream_start, shared_payload_len),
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
                    | ntcp_host::Error::Path(path::Error::Capacity | path::Error::Allocation),
                ) => {
                    report.tx_blocked = true;
                    return Ok(None);
                }
                Err(ntcp_host::Error::Obsolete) => {
                    let stateless = pending.owner.is_none();
                    self.endpoint.reject_unsubmitted(pending.attempt)?;
                    slot.pending = None;
                    if stateless {
                        let _ = self.host.collect(&self.endpoint);
                    }
                    report.more_work = true;
                    return Ok(None);
                }
                Err(error)
                    if pending.owner.is_none()
                        && let Some(reason) = stateless_unroutable_drop_reason(&error) =>
                {
                    self.endpoint.discard_unsubmitted(
                        self.now,
                        pending.attempt,
                        None,
                        reason,
                    )?;
                    slot.pending = None;
                    let _ = self.host.collect(&self.endpoint);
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
                    let stateless = pending.owner.is_none();
                    self.endpoint.discard_unsubmitted(
                        self.now,
                        pending.attempt,
                        None,
                        DropReason::NeighQueueFull,
                    )?;
                    slot.pending = None;
                    if stateless {
                        let _ = self.host.collect(&self.endpoint);
                    }
                    return Ok(None);
                }
                Err(error)
                    if pending.owner.is_none()
                        && let Some(reason) = stateless_unroutable_drop_reason(&error) =>
                {
                    self.endpoint.discard_unsubmitted(
                        self.now,
                        pending.attempt,
                        None,
                        reason,
                    )?;
                    slot.pending = None;
                    let _ = self.host.collect(&self.endpoint);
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
                tx_outcome_to_backend(
                    transmit_slot_packet(
                        io, header, parts, total_wire_len, minimum, request,
                        #[cfg(feature = "tx-acceptance")]
                        tx_token(pending.owner, pending.stream_start, shared_payload_len),
                    ),
                    &mut failure,
                )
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
                let stateless = pending.owner.is_none();
                slot.pending = None;
                if stateless {
                    let _ = self.host.collect(&self.endpoint);
                }
            }
            Err(refused) if refused.error == ntcp_host::Error::Obsolete => {
                let stateless = pending.owner.is_none();
                self.host.cancel_submission(refused.ticket);
                self.endpoint.reject_unsubmitted(pending.attempt)?;
                slot.pending = None;
                if stateless {
                    let _ = self.host.collect(&self.endpoint);
                }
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
            if let Some(owner) = pending.owner {
                if pending.data {
                    self.mark_in_device(owner);
                }
            } else {
                let _ = self.host.collect(&self.endpoint);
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
        let ip = if self.config.local_address.is_ipv4() { 20 } else { 40 };
        let packet = ip + s.tcp_header_len + s.segment_payload_len;
        if ecn != 0 || packet > capabilities.local_ip_mtu as usize {
            return Ok(None);
        }
        let frame = (offset + packet).max(if offset == 0 { 0 } else { 60 });
        let limits = ntcp::TransmitGroupLimits {
            max_bytes: self.aggregate_max_len.saturating_sub(offset + ip + s.tcp_header_len),
            max_segments: capabilities.max_segments.min(capabilities.max_wire_bytes / frame),
            allow_psh: capabilities.allow_psh,
            allow_cwr: capabilities.allow_cwr,
            allow_options: true,
        };
        match self.endpoint.prepare_transmit_group(attempt, limits) {
            Ok(group) => Ok(group),
            Err(EndpointError::Connection(ntcp::Error::InvalidArgument)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn send_group(
        &mut self,
        slot: &mut TxSlot,
        context: EgressContext,
        ticket: SubmissionTicket,
        group: ntcp::TransmitGroup,
        report: &mut DriveReport,
    ) -> Result<Option<ntcp::ConnectionId>> {
        let offset = self.config.link.offset();
        let ip_hdr = if self.config.local_address.is_ipv4() { 20 } else { 40 };
        let mut header_buf = [0u8; 144];
        let mut request = TcpSegmentationRequest { segment_payload_len: 0 };
        let (mut resident_ip_len, mut payload_len, mut segments) = (0, 0, 0);
        if let Some(view) = self.endpoint.transmit_group(group) {
            resident_ip_len = if view.packet.ipv4_options.is_empty() {
                ntcp_host::encode_tcp_gso_header(&mut header_buf, offset, &view).map_err(Error::Host)?
            } else {
                let tcp_len = ntcp::wire::encode_header_zero_checksum(
                    view.packet.ip,
                    view.header,
                    view.options,
                    &mut header_buf[offset + ip_hdr..],
                )
                .map_err(|_| Error::Unsupported("TCP aggregate header"))?;
                let len = ntcp_ip::encode_shared_header(&mut header_buf[offset..], view.packet, 0, tcp_len)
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
            |_, payload| {
                let tx_packet = ntcp::TxPacket { header: wire_header, payload };
                let tx_request = TransmitRequest { segmentation: Some(request), ..Default::default() };
                #[cfg(feature = "tx-acceptance")]
                let pending = slot.pending.as_ref().unwrap();
                match transmit_tcp(
                    io, &tx_packet, tx_request,
                    #[cfg(feature = "tx-acceptance")]
                    tx_token(pending.owner, pending.stream_start, payload_len),
                ) {
                    Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
                    Err(TransmitError::Unsupported | TransmitError::InvalidInput) => BackendOutcome::NotSubmitted,
                    Err(TransmitError::Other(error)) => { failure = Some(error); BackendOutcome::Unknown }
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
                return Err(Error::Backend(
                    failure.unwrap_or_else(|| io::Error::other("unknown aggregate submission outcome")),
                ));
            }
            Ok(Submission::Cancelled) | Err(ntcp_host::Error::Unsupported) => {
                self.host.cancel_submission(ticket);
                slot.pending = None;
                self.counters.segmentation_refused += 1;
                if self.endpoint.reject_unsubmitted_group(group)? {
                    return Ok(Some(owner));
                }
                report.more_work = true;
            }
            Err(ntcp_host::Error::Obsolete | ntcp_host::Error::Endpoint(EndpointError::ReservationMtuTooSmall)) => {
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
    // Vacating a TX slot can leave more of the same reservation to send.
    // Finish only this owner's already charged feedback on the last attempt.
    #[cold]
    fn complete_ptbs(&mut self, owner: ntcp::ConnectionId) {
        if self.endpoint.is_output_reserved(owner) {
            return;
        }
        let mut previous = RETAINED_NONE;
        while let Some((ptb, mut item)) = self.retained.take_ptb(owner, &mut previous) {
            match self.host.replay_icmp(&mut self.endpoint, ptb, self.now) {
                Ok(IcmpDispatch::Completed(_)) => {}
                Ok(IcmpDispatch::Deferred(again)) => {
                    item.owner = again.owner();
                    item.icmp = Some((IcmpWork::CompletePtb, again));
                    self.retained.push_front(item.owner, item);
                    break;
                }
                Err(error) => self.input_failed(&Error::Host(error), &[]),
            }
            self.receive_free.push(item.bytes);
        }
    }
    fn reservation_released(&mut self, owner: Option<ntcp::ConnectionId>) {
        if let Some(slot) = owner.and_then(|core| self.connection_slot(core)) {
            self.touch(slot);
        }
    }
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
    pub(crate) fn cancel_listener_tx(&mut self, core: ntcp::ListenerId) -> Result<()> {
        if self.tx_pending == 0 && self.tx_held == 0 {
            return Ok(());
        }
        let mut cancelled = false;
        let mut next = 0;
        while let Some(frame) = next_live(&self.tx_frames, next) {
            next = frame + 1;
            let matches = self.tx[frame].pending.as_ref().is_some_and(|p| match p.owner {
                None => self.endpoint.transmit_attempt_listener(p.attempt) == Some(core),
                Some(child) => self.endpoint.connection_listener(child) == Some(core),
            });
            if matches {
                let pending = self.tx[frame].pending.take().unwrap();
                vacate(&mut self.tx_frames, frame);
                if pending.held {
                    self.tx_held -= 1;
                } else {
                    self.tx_pending -= 1;
                }
                if let Some(ticket) = pending.ticket {
                    self.host.cancel_submission(ticket);
                }
                if let Some(child) = pending.owner {
                    let attempt = match pending.group {
                        None => Some(pending.attempt),
                        Some(group) => {
                            self.endpoint.reject_unsubmitted_group(group)?;
                            match self.endpoint.poll_transmit_attempt(
                                self.now,
                                &mut self.tx[frame].bytes,
                                1,
                                Some(child),
                            ) {
                                Ok((_, attempt)) => attempt,
                                Err(EndpointError::ReservationMtuTooSmall) => None,
                                Err(e) => return Err(e.into()),
                            }
                        }
                    };
                    if let Some(attempt) = attempt {
                        self.endpoint.discard_unsubmitted(
                            self.now,
                            attempt,
                            None,
                            DropReason::SocketClose,
                        )?;
                    }
                } else {
                    let _ = self.endpoint.abandon_transmit(pending.attempt);
                }
                cancelled = true;
            }
        }
        if cancelled {
            let _ = self.host.collect(&self.endpoint);
        }
        Ok(())
    }
    #[inline(never)]
    fn maintain_pass(&mut self) -> Result<()> {
        self.teardown_requested = false;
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
                let (core, port, core_closed, flows_registered) = (
                    listener.core,
                    listener.port,
                    listener.core_closed,
                    listener.flows_registered,
                );
                let closed = if core_closed {
                    true
                } else {
                    self.cancel_listener_tx(core)?;
                    match self.endpoint.close_listener(core) {
                        Ok(()) => {
                            self.listeners[index].value.as_mut().unwrap().core_closed = true;
                            let _ = self.host.collect(&self.endpoint);
                            true
                        }
                        Err(EndpointError::OutputReserved) => false,
                        Err(e) => return Err(e.into()),
                    }
                };
                if closed {
                    self.listener_map.remove(&core);
                    self.listeners[index].value = None;
                    vacate(&mut self.live_listeners, index);
                    give_back(&mut self.free_listeners, &self.listeners, index);
                    self.ports.give(port, Binding::Bound);
                    if flows_registered && let Some(flows) = &mut self.flows {
                        flows.unlisten(port);
                    }
                } else {
                    self.maintain.push(connections + index);
                }
                continue;
            }
            let Some(c) = self.connections[index].value.as_ref() else {
                continue;
            };
            let (core, abort, close) = (c.core, c.abort_requested, c.close_requested);
            if c.shutdown_requested && !(c.released || abort || close) {
                // The drive itself tries a blocked handoff again.
                if self.endpoint.is_output_reserved(core)
                    || (self.fast_path_burst_active()
                        && (self.is_fast_path_handoff_pending(core.index() as u32)
                            || !self.sync_fast_path_conn_to_cold(core)))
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
                if self.fast_path_burst_active()
                    && (self.is_fast_path_handoff_pending(core.index() as u32)
                        || !self.clear_fast_path_conn_state(index, core, false))
                {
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
        let reclaimed = self.endpoint.reclaimed();
        if self.endpoint.reclaimed_since(self.reclaimed).is_some() {
            for n in self.reclaimed..reclaimed {
                let core = self.endpoint.reclaimed_since(n).and_then(|mut gone| gone.next()).expect("the endpoint keeps it");
                if self.holding != 0
                    && let Some(entry) = self.held_flows.get_mut(core.index())
                    && entry.is_some_and(|(id, _)| id == core)
                {
                    let (_, held) = entry.take().unwrap();
                    self.holding -= 1;
                    Self::reclaimed_flow_in(
                        &self.endpoint,
                        self.flows.as_ref().unwrap(),
                        &mut self.time_wait_flows,
                        &mut self.held_flows,
                        &mut self.holding,
                        self.ingress.link(),
                        self.now,
                        held,
                    );
                }
                if let Some(index) = self.core_slots.forget(core, &self.live_connections, &self.connections) {
                    let c = self.connections[index].value.take().unwrap();
                    debug_assert!(c.released);
                    Self::finish_reclaimed_slot(
                        &mut self.empty_reader,
                        &mut self.fast_path,
                        &mut self.fast_path_write_grad_candidates,
                        &mut self.endpoint,
                        &mut self.io,
                        &mut self.live_connections,
                        &mut self.free_connections,
                        &self.connections,
                        &mut self.ports,
                        index,
                        core,
                        c.local.port(),
                        c.binding,
                    );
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
                self.core_slots.forget(core, &self.live_connections, &self.connections);
                self.connections[index].value = None;
                Self::finish_reclaimed_slot(
                    &mut self.empty_reader,
                    &mut self.fast_path,
                    &mut self.fast_path_write_grad_candidates,
                    &mut self.endpoint,
                    &mut self.io,
                    &mut self.live_connections,
                    &mut self.free_connections,
                    &self.connections,
                    &mut self.ports,
                    index,
                    core,
                    port,
                    binding,
                );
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
        // A timeout can reclaim the last pending handoff before its retry runs.
        if self.reclaimed != reclaimed
            && self.fast_path.as_ref().is_some_and(|fp| fp.handoff_retry_at.is_some())
        {
            self.sync_handoff_wait_state();
        }
        self.reclaimed = reclaimed;
        self.return_unread();
        if !self.time_wait_flows.due.is_empty() {
            self.maintain_time_wait_flows();
        }
        self.sync_listener_cookie_state();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_reclaimed_slot(
        empty_reader: &mut Option<ConnId>,
        fast_path: &mut Option<Box<fast_path::FastPathState>>,
        write_grad_candidates: &mut u32,
        store: &mut ntcp::Endpoint,
        io: &mut P,
        live_connections: &mut Vec<usize>,
        free_connections: &mut Vec<usize>,
        connections: &[Slot<Connection>],
        ports: &mut PortUsers,
        index: usize,
        core: ntcp::ConnectionId,
        port: u16,
        binding: Binding,
    ) {
        if empty_reader.is_some_and(|id| id.slot == index) {
            *empty_reader = None;
        }
        crate::fast_path::clear_fast_path_reclaimed_slot(
            fast_path,
            write_grad_candidates,
            store,
            io,
            index,
            core,
        );
        vacate(live_connections, index);
        give_back(free_connections, connections, index);
        ports.give(port, binding);
    }
}

#[cfg(all(test, feature = "tx-acceptance"))]
#[path = "tx_acceptance_tests.rs"]
mod tx_acceptance_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FastPathHarness;

    use crate::test_support::{
        BUDGET, CLIENT_MAC, SERVER_MAC, Stepped, build_eth_icmpv4_ptb_frame, make_pattern,
        parse_eth_ipv4_tcp, read_all_len,
    };

    fn ptb_mtu(h: &FastPathHarness) -> u32 {
        h.server.endpoint.path_mtu_info(h.server_core()).unwrap().unwrap().current_mtu
    }

    fn ptb_drive(h: &mut FastPathHarness, rx: usize, tx: usize) -> DriveReport {
        let (input, output) = (h.to_server.borrow().len(), h.to_client.borrow().len());
        // Even a poll that finds the device empty would be a bug at zero budget.
        h.server_stats.fail_after_receives.set(Some(rx));
        let now = h.tick(100);
        let r = h.server.drive(now, WorkBudget::new(rx, tx, 64, 64)).unwrap();
        h.server_stats.fail_after_receives.set(None);
        assert!(r.received <= rx && r.transmitted <= tx && r.discarded == 0, "{r:?}");
        assert_eq!(r.received, input - h.to_server.borrow().len());
        assert_eq!(r.transmitted, h.to_client.borrow().len() - output);
        h.server.assert_charge_balanced();
        r
    }

    struct PtbFlight {
        quote: Vec<u8>,
        data: Vec<u8>,
        reserved: Option<Vec<u8>>,
    }

    impl PtbFlight {
        fn start(h: &mut FastPathHarness) -> (Self, Vec<u8>) {
            h.server.set_nodelay(h.s, true).unwrap();
            assert!(!h.server_fast_ok() && h.to_client.borrow().is_empty() && h.to_server.borrow().is_empty());
            let bytes = make_pattern(1400, 5, 1);
            h.server.write_whole(h.s, &bytes, WriteOptions::default());
            assert_eq!(ptb_drive(h, 64, 64).transmitted, 1);
            let quote = h.to_client.borrow_mut().pop_front().unwrap();
            let (_, _, payload) = parse_eth_ipv4_tcp(&quote).unwrap();
            assert!(payload == bytes && ptb_mtu(h) == 1500);
            let ptb = build_eth_icmpv4_ptb_frame(
                SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1280, &quote,
            );
            // Three full segments leave no room for a search probe and its three followers.
            let headers = quote.len() - 14 - payload.len();
            let data = make_pattern(3 * (1500 - headers), 7, 3);
            h.server.write_whole(h.s, &data, WriteOptions::default());
            (Self { quote, data, reserved: None }, ptb)
        }

        fn block(&mut self, h: &mut FastPathHarness) {
            h.server_stats.tx_blocked.set(true);
            assert!(ptb_drive(h, 64, 1).tx_blocked);
            assert_eq!(h.server.tx_pending, 1);
            let slot = &h.server.tx[h.server.tx_frames[0]];
            let p = slot.pending.as_ref().unwrap();
            assert!(p.owner == Some(h.server_core()) && p.group.is_none() && !p.held && p.ip_len == 1500);
            let (seq, _, payload) = parse_eth_ipv4_tcp(&self.quote).unwrap();
            assert_eq!(parse_eth_ipv4_tcp(&slot.bytes).unwrap().0, seq.wrapping_add(payload.len() as u32));
            let mut frame = slot.bytes[..self.quote.len() - payload.len()].to_vec();
            frame.extend_from_slice(&self.data[..self.data.len() / 3]);
            self.reserved = Some(frame);
        }

        // Repairs can cover bytes of the quote or the original reservation. Each fresh byte
        // must appear exactly once. Check by sequence number, independent of wire order.
        fn check_wire(&self, h: &FastPathHarness) -> Option<(u32, usize)> {
            let (seq, _, quote) = parse_eth_ipv4_tcp(&self.quote).unwrap();
            let stream = [quote, &self.data].concat();
            let accepted = quote.len() + self.reserved.as_ref().map_or(0, |f| parse_eth_ipv4_tcp(f).unwrap().2.len());
            let mut seen = vec![false; stream.len() - accepted];
            let (mut old, mut oversized) = (0, None);
            for frame in h.to_client.borrow().iter().filter(|f| f[36..38] == self.quote[36..38]) {
                let (start, _, bytes) = parse_eth_ipv4_tcp(frame).unwrap();
                let ip_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
                assert_eq!(frame.len(), (14 + ip_len).max(60));
                if Some(frame) == self.reserved.as_ref() {
                    old += 1;
                } else if ip_len > 1280 {
                    oversized.get_or_insert((start, ip_len));
                }
                if bytes.is_empty() { continue; }
                let lo = start.wrapping_sub(seq) as usize;
                let hi = lo + bytes.len();
                assert!(stream.get(lo..hi) == Some(bytes), "wrong bytes at {lo}..{hi}");
                if hi > accepted {
                    let fresh = &mut seen[lo.saturating_sub(accepted)..hi - accepted];
                    assert!(!fresh.contains(&true), "duplicate fresh data at {lo}..{hi}");
                    fresh.fill(true);
                }
            }
            assert_eq!(old, usize::from(self.reserved.is_some()));
            assert!(seen.iter().all(|&sent| sent), "missing fresh data");
            oversized
        }
    }

    /// Only the frame already offered to the device may exceed the reported MTU. No further
    /// receive turn is needed to send the rest, even when the release uses up the TX budget.
    #[test]
    fn ordinary_ptb_reservation_order() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum PtbArrival { Unblocked, OnRelease, Retained, Split }
        use PtbArrival::*;

        fn check(arrival: PtbArrival, rx: usize, tx: usize, timestamps: bool, staged: bool, two: bool) -> Option<(u32, usize)> {
            let case = (arrival, rx, tx, timestamps, staged, two);
            let builder = FastPathHarness::builder().burst(false).port(9128);
            let builder = if staged { builder.server_chunks(65_536, 64) } else { builder };
            let mut h = builder.build_with(
                |c| c.tcp.connection.timestamps = timestamps,
                |c| {
                    c.tcp.connection.timestamps = timestamps;
                    c.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
                },
            );
            let other = two.then(|| h.connect_extra());
            let (s, a) = (h.s, h.server_core());
            assert_eq!(h.server.transport_info(s).unwrap().timestamps_negotiated, timestamps);
            let (mut flight, ptb) = PtbFlight::start(&mut h);
            // Only the scalar TestIo path can return WouldBlock. Restore staging for the retry.
            let pool = h.server.io.chunk_pool.take();
            if arrival != Unblocked { flight.block(&mut h); }
            h.to_server.borrow_mut().push_back(ptb);
            if matches!(arrival, Retained | Split) {
                assert_eq!(ptb_drive(&mut h, 1, 64).received, 1);
                assert_eq!(ptb_mtu(&h), 1500);
            }
            assert_eq!(h.server.endpoint.is_output_reserved(a), flight.reserved.is_some());
            assert!(h.to_client.borrow().is_empty());
            h.server_stats.tx_blocked.set(false);
            h.server.io.chunk_pool = pool;
            let calls = h.server_stats.tx_packet_calls.get();
            if arrival == Split {
                // Stop exactly at the occupied slot, wherever the cursor was left.
                let n = h.server.tx.len();
                let limit = (h.server.tx_frames[0] + n - h.server.tx_cursor) % n + 1;
                assert_eq!(ptb_drive(&mut h, 64, limit).transmitted, 1);
                assert!(!h.server.endpoint.is_output_reserved(a));
            }
            if let Some((_, b)) = other {
                h.server.write_whole(b, b"B", WriteOptions::default());
            }
            let mut r = ptb_drive(&mut h, rx, tx);
            if two && tx == 64 {
                assert!(h.to_client.borrow().iter().any(|f| f[36..38] != flight.quote[36..38]), "{case:?}");
            }
            for _ in 0..h.server.tx.len() + 8 {
                if !r.more_work { break; }
                r = ptb_drive(&mut h, 0, tx);
            }
            assert!(h.to_server.borrow().is_empty());
            assert_eq!(h.server_stats.tx_packet_calls.get() > calls, staged);
            assert_eq!(h.server.transport_info(s).unwrap().notsent_bytes, 0, "{case:?}");
            assert_eq!((h.server.tx_pending, h.server.tx_held, h.server.tx_staged), (0, 0, 0));
            assert!(h.server.tx_frames.is_empty() && !h.server.endpoint.has_output_reservations());

            let oversized = flight.check_wire(&h);
            let mut b_bytes = 0;
            for frame in h.to_client.borrow().iter().filter(|f| f[36..38] != flight.quote[36..38]) {
                let (_, b) = other.unwrap();
                assert_eq!(frame[36..38], h.server.connection_info(b).unwrap().peer.port().to_be_bytes());
                b_bytes += parse_eth_ipv4_tcp(frame).unwrap().2.len();
            }
            assert_eq!(b_bytes, usize::from(two));
            let expected = [parse_eth_ipv4_tcp(&flight.quote).unwrap().2, &flight.data].concat();
            h.to_client.borrow_mut().push_front(flight.quote);
            h.client.drive_step(h.now, BUDGET);
            assert!(h.read_client_str() == expected, "{case:?}");
            if let Some((c, _)) = other { assert!(read_all_len(&mut h.client, c) == b"B"); }
            // Only now let real ACKs arrive and check all receive slots were returned.
            let _ = ptb_drive(&mut h, 64, 0);
            assert_eq!(ptb_mtu(&h), 1280);
            ptb_empty(&h);
            oversized
        }

        let mut failures = Vec::new();
        for (arrival, rx, tx) in [
            (Unblocked, 64, 64), (OnRelease, 64, 64), (OnRelease, 1, 64),
            (Retained, 64, 64), (Retained, 0, 64), (Split, 64, 64), (Split, 0, 64), (Retained, 0, 1),
        ] {
            for timestamps in [false, true] {
                for staged in [false, true] {
                    for two in [false, true] {
                        if let Some((seq, len)) = check(arrival, rx, tx, timestamps, staged, two) {
                            failures.push((arrival, rx, tx, timestamps, staged, two, seq, len));
                        }
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{} cases exceeded 1280, first (arrival, rx, tx, timestamps, staged, two, seq, len) = {:?}",
            failures.len(), failures.first());
    }

    fn ptb_empty(h: &FastPathHarness) {
        let q = h.server.retained.internal_snapshot();
        assert!(q.order.is_empty() && q.chains.is_empty() && q.total == 0);
        assert_eq!((q.free_len, h.server.receive_free.len()), (q.capacity, q.capacity));
        assert_eq!(h.server.stack_counters().retained_input, 0);
        h.server.assert_charge_balanced();
    }

    fn lifecycle_blocked(timestamps: bool, mixed: bool) -> (FastPathHarness, PtbFlight) {
        let mut h = FastPathHarness::builder().burst(false).port(9133).build_with(
            |cfg| cfg.tcp.connection.timestamps = timestamps,
            |cfg| {
                cfg.tcp.max_connections = 1;
                cfg.retained_receive_packets = Some(3);
                cfg.tcp.connection.timestamps = timestamps;
                cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
            },
        );
        let owner = h.server_core();
        assert_eq!(h.server.transport_info(h.s).unwrap().timestamps_negotiated, timestamps);
        let (mut flight, ptb) = PtbFlight::start(&mut h);
        flight.block(&mut h);
        // Keep the quote in flight. Neither peer data frame should acknowledge it.
        if mixed {
            h.client.set_nodelay(h.c, true).unwrap();
            for bytes in [b"first".as_slice(), b"second"] {
                h.client.write_whole(h.c, bytes, WriteOptions::default());
                h.client.push_step(h.c, h.now);
            }
        }
        h.to_server.borrow_mut().insert(usize::from(mixed), ptb);
        let r = ptb_drive(&mut h, 64, 64);
        assert_eq!((r.received, r.transmitted), (if mixed { 3 } else { 1 }, 0));
        assert!(r.tx_blocked && h.server.endpoint.is_output_reserved(owner));
        assert!(h.to_server.borrow().is_empty() && h.to_client.borrow().is_empty());
        assert_eq!(ptb_mtu(&h), 1500);
        (h, flight)
    }

    #[test]
    fn ordinary_ptb_behind_tcp_preserves_receive_budget_and_fifo() {
        let mut failures = Vec::new();
        for timestamps in [false, true] {
            let (mut h, flight) = lifecycle_blocked(timestamps, true);
            let received = h.server.stack_counters().received;
            h.server_stats.tx_blocked.set(false);
            // A retained PTB may have its own storage. Neither TCP frame can use a TX turn.
            for _ in 0..2 {
                let r = ptb_drive(&mut h, 0, 64);
                assert!(r.more_work && !h.server.endpoint.is_output_reserved(h.server_core()));
                assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 0);
            }
            assert_eq!(h.server.transport_info(h.s).unwrap().notsent_bytes, 0);
            let _ = ptb_drive(&mut h, 1, 64);
            assert_eq!(h.read_server_str(), b"first");
            let _ = ptb_drive(&mut h, 64, 64);
            assert_eq!(h.read_server_str(), b"second");
            assert_eq!(h.server.stack_counters().received, received);
            assert_eq!(ptb_mtu(&h), 1280);
            ptb_empty(&h);
            if let Some((seq, len)) = flight.check_wire(&h) { failures.push((timestamps, seq, len)); }
        }
        assert!(failures.is_empty(), "exceeded 1280 (timestamps, seq, len) = {failures:?}");
    }

    #[test]
    fn ordinary_ptb_abort_and_slot_reuse_ignore_stale_feedback() {
        use crate::test_support::drain_all_events;

        let (mut h, _) = lifecycle_blocked(true, false);
        let (old, owner) = (h.s, h.server_core());
        // Close waits for the reserved data. Abort it before release, while the
        // PTB has not yet had a chance to lower the shared path estimate.
        h.server.close(old).unwrap();
        h.server.drive_step(h.now, BUDGET);
        assert!(h.server.endpoint.is_output_reserved(owner));
        let before = h.server.stack_counters();
        h.server.abort(old).unwrap();
        h.server_stats.tx_blocked.set(false);
        for _ in 0..8 {
            let now = h.tick(100);
            h.server.drive_step(now, WorkBudget::new(0, 64, 64, 64));
            drain_all_events(&mut h.server);
            if h.server.connections[old.slot()].value.is_none() { break; }
        }
        assert!(!h.server.endpoint.connection_exists(owner));
        assert!(matches!(h.server.connection_info(old), Err(Error::InvalidHandle)));
        let closed = ntcp::DropReason::SocketClose;
        assert!(h.server.stack_counters().drops[closed] > before.drops[closed]);
        for frame in h.to_client.borrow_mut().drain(..) {
            assert!(parse_eth_ipv4_tcp(&frame).unwrap().2.is_empty());
        }

        // Active open reuses the sole slot before the next receive pass, even if
        // teardown leaves stale feedback for ordinary replay to dispose of.
        let listener = h.client.listen(9134, 1).unwrap();
        h.s = h.server.connect(([10, 99, 0, 1], 9134).into()).unwrap();
        assert_eq!((h.s.slot(), h.server_core().index()), (old.slot(), owner.index()));
        assert_ne!(h.s.generation(), old.generation());
        assert_ne!(h.server_core().generation(), owner.generation());
        let pending = h.server.stack_counters();
        for _ in 0..4 { h.step(1000); }
        h.c = h.client.accept(listener).unwrap();
        let stale = ntcp::DropReason::IcmpNoSocket;
        assert_eq!(h.server.stack_counters().drops[stale], pending.drops[stale] + pending.retained_input as u64);
        ptb_empty(&h);
        assert_eq!(ptb_mtu(&h), 1500);
        h.server.write_whole(h.s, &[3; 1400], WriteOptions::default());
        h.server.drive_step(h.now, BUDGET);
        assert_eq!(h.to_client.borrow().len(), 1);
        assert_eq!(parse_eth_ipv4_tcp(&h.to_client.borrow()[0]).unwrap().2.len(), 1400);
        h.client.drive_step(h.now, BUDGET);
        assert_eq!(h.read_client_str(), [3; 1400]);
    }

    #[test]
    fn ordinary_ptb_release_completes_only_correlated_ptbs() {
        use crate::test_support::ones_complement_checksum;

        // Four retained inputs need one more place than lifecycle_blocked provides.
        let mut h = FastPathHarness::builder().burst(false).port(9135).build_with(
            |_| {}, |c| c.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500)),
        );
        let owner = h.server_core();
        let report = |quote: &[u8], mtu| build_eth_icmpv4_ptb_frame(
            SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], mtu, quote,
        );
        // Quote a separate submitted packet for ICMPv4 Host Unreachable (type 3, code 1).
        h.server.write_whole(h.s, b"earlier", WriteOptions::default());
        assert_eq!(ptb_drive(&mut h, 64, 64).transmitted, 1);
        let mut soft = report(&h.to_client.borrow_mut().pop_front().unwrap(), 0);
        soft[35] = 1;
        soft[36..38].fill(0);
        let sum = ones_complement_checksum(&soft[34..]);
        soft[36..38].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(ntcp_icmp::decode_icmp(&soft[14..]).unwrap().ipv4_network_error(),
            Some(ntcp::NetworkError::SoftUnreachable));

        // Both decreases quote the same outstanding packet, above any proven delivery size.
        let (mut flight, smaller) = PtbFlight::start(&mut h);
        flight.block(&mut h);
        h.to_server.borrow_mut().extend([soft, report(&flight.quote, 1400)]);
        h.client.write_whole(h.c, b"budgeted", WriteOptions::default());
        h.client.push_step(h.c, h.now);
        h.to_server.borrow_mut().push_back(smaller);
        let r = ptb_drive(&mut h, 64, 64);
        assert_eq!((r.received, r.transmitted, ptb_mtu(&h)), (4, 0, 1500));
        assert!(r.tx_blocked && h.server.endpoint.is_output_reserved(owner));
        let head = |h: &FastPathHarness| {
            let q = &h.server.retained;
            q.nodes[q.chains[&owner].head as usize].as_ref().unwrap().item.icmp
        };
        let error = head(&h).unwrap();

        // Release must finish both PTBs without spending a receive turn on either other input.
        h.server_stats.tx_blocked.set(false);
        for _ in 0..2 {
            let r = ptb_drive(&mut h, 0, 64);
            assert!(r.more_work && !h.server.endpoint.is_output_reserved(owner));
            assert_eq!((r.received, ptb_mtu(&h), head(&h)), (0, 1280, Some(error)));
            assert_eq!(h.server.stack_counters().retained_input, 2);
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 0);
        }
        assert_eq!(flight.check_wire(&h), None);
        // Each unit of receive budget must go to replay, even with an empty backend.
        h.server_stats.fail_after_receives.set(Some(0));
        for left in [1, 0] {
            let now = h.tick(100);
            let r = h.server.drive(now, WorkBudget::new(1, 0, 64, 64)).unwrap();
            assert_eq!((r.received, r.discarded, h.server.stack_counters().retained_input), (0, 0, left));
            if left == 1 { assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 0); }
        }
        h.server_stats.fail_after_receives.set(None);
        assert_eq!(h.read_server_str(), b"budgeted");
        assert_eq!(ptb_mtu(&h), 1280);
        ptb_empty(&h);
    }

    #[test]
    fn ordinary_ptb_after_blocked_gso_falls_back_to_scalar() {
        // Reserve two of the three full segments. The third needs a new selection.
        let mut caps = crate::test_support::default_bulk_tso_caps(true);
        caps.max_segments = 2;
        let mut h = FastPathHarness::builder().burst(false).port(9136)
            .server_tso(Some(caps)).server_chunks(65_536, 64).build_with(
                |_| {}, |c| c.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500)),
            );
        let owner = h.server_core();
        let (flight, ptb) = PtbFlight::start(&mut h);
        // TestIo can block segmented output without the pool, then refuse the staged retry.
        let pool = h.server.io.chunk_pool.take();
        h.server_stats.tx_blocked.set(true);
        assert!(ptb_drive(&mut h, 0, 1).tx_blocked);
        assert_eq!(h.server.tx_pending, 1);
        let index = h.server.tx_frames[0];
        let pending = h.server.tx[index].pending.as_ref().unwrap();
        assert_eq!(pending.owner, Some(owner));
        let group = h.server.endpoint.transmit_group(pending.group.unwrap()).unwrap();
        assert_eq!(group.segment_count, 2);
        let fresh = group.header.sequence.wrapping_add(group.payload_len as u32);
        let tail = &flight.data[group.payload_len..];
        assert!(tail.len() > 1280);
        h.to_server.borrow_mut().push_back(ptb);
        assert_eq!(ptb_drive(&mut h, 1, 0).received, 1);
        assert!(h.server.endpoint.is_output_reserved(owner) && h.to_client.borrow().is_empty());

        h.server.io.chunk_pool = pool;
        h.server_stats.tx_blocked.set(false);
        h.server_stats.gso_refuse_remaining.set(1);
        let before = h.server.stack_counters().segmentation_refused;
        // Stop exactly at the retry. One scalar was accepted, but the owner is still reserved.
        let n = h.server.tx.len();
        let tx = (index + n - h.server.tx_cursor) % n + 1;
        assert_eq!(ptb_drive(&mut h, 0, tx).transmitted, 1);
        assert_eq!(h.server_stats.gso_refuse_remaining.get(), 0);
        assert_eq!(h.server.stack_counters().segmentation_refused, before + 1);
        assert_eq!((h.server.tx_pending, ptb_mtu(&h)), (0, 1500));
        assert!(h.server.endpoint.is_output_reserved(owner));

        // The remaining scalar ends the reservation without another pending driver slot.
        // Ignore repairs and all bytes covered by the original group when checking fresh output.
        for _ in 0..3 {
            if !ptb_drive(&mut h, 0, 64).more_work { break; }
        }
        assert!(!h.server.endpoint.is_output_reserved(owner));
        let mut got = Vec::new();
        for frame in h.to_client.borrow().iter() {
            let (seq, _, bytes) = parse_eth_ipv4_tcp(frame).unwrap();
            if bytes.is_empty() || seq.wrapping_sub(fresh) as usize >= tail.len() { continue; }
            assert_eq!(seq, fresh.wrapping_add(got.len() as u32));
            assert!(frame.len() <= 14 + 1280, "fresh seq={seq}, IP length={}", frame.len() - 14);
            got.extend_from_slice(bytes);
        }
        assert_eq!(got, tail);
        assert_eq!(ptb_mtu(&h), 1280);
        ptb_empty(&h);
    }

    fn owners(count: usize) -> Vec<ntcp::ConnectionId> {
        let mut h = FastPathHarness::builder().connect(false).port(9126).build();
        let pairs = h.connect_n(count, false);
        pairs.into_iter().map(|(_, s)| h.server.connections[s.slot()].value.as_ref().unwrap().core).collect()
    }

    fn push(queue: &mut RetainedQueue, owner: ntcp::ConnectionId) {
        let metadata = ntcp::RxPacketMetadata::default();
        let item = RetainedInput {
            bytes: Vec::new(), len: 0, frame: None, owner, envelope: None, icmp: None, metadata,
            #[cfg(feature = "arrival-log")]
            stamp: None,
        };
        assert!(queue.push(owner, item).is_none());
    }

    /// An owner that lost its last packet has no turn left, and one again with its next packet.
    /// Otherwise its turns would add up for as long as packets are dropped.
    #[test]
    fn a_retained_packet_that_is_removed_takes_its_owners_turn_along() {
        let owners = owners(2);
        let mut queue = RetainedQueue::with_capacity(3).unwrap();
        push(&mut queue, owners[1]);
        for _ in 0..3 {
            push(&mut queue, owners[0]);
            push(&mut queue, owners[0]);
            assert!(queue.remove_front(owners[0]).is_some());
            assert_eq!((queue.len(), queue.order.len()), (2, 2));
            assert!(queue.remove_front(owners[0]).is_some() && queue.remove_front(owners[0]).is_none());
            assert_eq!((queue.len(), queue.order.len()), (1, 1));
        }
        assert_eq!((queue.pop_front_owner(), queue.pop_front_owner()), (Some(owners[1]), None));
    }

    /// During a replay every owner that a delivery adds has its turn, after those that had none yet: the
    /// one with more packets, a new one, and one that takes over the packets of another, which is gone
    /// then. One whose turn was in vain has no other, even with a new packet. It keeps its place among
    /// its like, behind all others.
    #[test]
    fn owners_that_deliveries_add_have_their_turn_before_those_tried_in_vain() {
        let owners = owners(6);
        let [a, b, c, d, new, successor] = owners[..] else { unreachable!() };
        let mut queue = RetainedQueue::with_capacity(12).unwrap();
        for owner in [a, b, c, c, d, d, d] { push(&mut queue, owner); }
        for owner in [a, b] {
            assert_eq!(queue.pop_front_owner(), Some(owner));
            queue.turn_in_vain(owner);
        }
        push(&mut queue, a);
        // One packet of `c` is delivered, and with it come a packet for `new` and the end of `c`.
        assert_eq!(queue.pop_front_owner(), Some(c));
        assert!(queue.pop_front_for_owner(c).is_some());
        push(&mut queue, new);
        queue.rekey_non_icmp(c, successor);
        queue.push_back_owner(c);
        for owner in [d, new, successor, d] {
            assert_eq!(queue.pop_front_owner(), Some(owner));
            assert!(queue.pop_front_for_owner(owner).is_some());
            queue.push_back_owner(owner);
        }
        queue.end_replay();
        let left: Vec<_> = std::iter::from_fn(|| queue.pop_front_owner()).collect();
        assert_eq!((left, queue.len()), (vec![d, a, b], 4));
    }

    /// Room for an aggregate that waits goes back when it is dropped.
    #[test]
    fn a_dropped_aggregate_gives_its_room_back() {
        let mut h = FastPathHarness::builder().port(9127).build();
        let (owner, before) = (h.server_core(), h.server.endpoint.buffer_bytes());
        let frame = RxFrame::from_vec(vec![0; 4_000]);
        let taken = h.server.endpoint.take(frame.truesize()).unwrap();
        h.server.endpoint.settle(taken, 0, frame.truesize());
        push(&mut h.server.retained, owner);
        let item = h.server.retained.remove_front(owner).unwrap();
        let (len, datagram, bytes) = (frame.len(), frame.as_ptr(), h.server.receive_free.pop().unwrap());
        let item = RetainedInput { bytes, len, frame: Some((frame, datagram)), ..item };
        assert!(h.server.retained.push(owner, item).is_none());
        h.server.assert_charge_balanced();
        let item = h.server.retained.remove_front(owner).unwrap();
        h.server.drop_retained(item);
        h.server.assert_charge_balanced();
        assert_eq!(h.server.endpoint.buffer_bytes(), before);
    }
}
