//! # Egress validation

#![no_std]

extern crate alloc;
use alloc::vec::Vec;
use core::{cell::Cell, net::IpAddr};
use ntcp::{
    ConnectionId, CorrelatedPmtu, CorrelatedSegment, Endpoint, EndpointConfig, EndpointError,
    ExpectedRegistrations, Instant, IpMetadata, Ipv4Options, Ipv4RegistrationPlan, ManagedError,
    ManagedRoute, NetworkError, PathFactoryRequest, PathProvider, PmtuFeedback, PreparedFactory,
    PreparedPath, RxPacketMetadata, Transmit, TransmitAttempt, TransmitGroup,
};
use ntcp_icmp::{FeedbackKind, QuotedTransport};
pub use ntcp_path as path;
mod ledger;
mod live;
use ledger::Ledger;
use live::Live;
pub use ledger::{LedgerLimits, Owner, feedback_horizon};
// Ledger inspection for the tests of crates that submit through a Host.
#[cfg(any(test, feature = "test-support"))]
pub use ledger::{
    Correlation, Evidence, FragmentPrefix, QuoteKey, QuotedSelector, Record, Selector,
};
#[cfg(not(any(test, feature = "test-support")))]
use ledger::{Evidence, FragmentPrefix, QuoteKey, QuotedSelector, Selector};
mod icmp_error;
pub use icmp_error::IcmpRateLimits;
use icmp_error::RateLimiter;
mod ingress;
use ingress::IcmpOutput;
pub use ingress::{
    Datagram, EchoDisposition, Envelope, IcmpOutputCounters, IcmpOutputLimits, Processed,
    ProcessedEnvelope, Received, managed_icmp_output_limits,
};
mod reassembly;
use reassembly::Reassembly;
pub use reassembly::{DiscardCounters, ReassemblyCounters, ReassemblyLimits};
mod emitter;
pub use emitter::{
    ConnectedGsoGrant, ConnectionlessSizing, DatagramError, DatagramLimits, DatagramReport,
    IPV4_PEER_REASSEMBLY, IPV6_PEER_REASSEMBLY, ProbeRecord, TcpGsoDescriptor, UdpDatagramLimits,
    UdpSend, UdpSendMode, encode_tcp_gso_header, write_tcp_gso_ip_header,
};
mod adjunct;
use adjunct::Adjunct;
pub use adjunct::{
    AdjunctCounters, AdjunctLimits, DEFAULT_RESTART_SECONDS, MIN_RESTART_SECONDS, ProbeOutcome,
};
mod ident;
use ident::IdentifierAllocator as Allocator;
pub use ident::{
    Continuity, DEFAULT_LIFETIME_SECONDS, Entropy, EntropyError, IdentifierAllocator,
    IdentifierBackpressure, IdentifierLimits,
};
mod admin;
pub use admin::{AdminCandidate, AdminClient, Administration, AffectedPath, ClientReport};
mod neighbor;
pub use neighbor::{AddressState, NdPort, NeighborLimits};
use neighbor::{NdTables, Neighbors};
pub use ntcp_arp::{ArpCounters, ArpState};
// Neighbor cache inspection for the tests of embeddings (`Host::neighbor`).
#[cfg(any(test, feature = "test-support"))]
pub use neighbor::NeighborState;
mod redirect;
pub use redirect::{RedirectOutcome, RedirectRejection};
mod arp;
pub use arp::{CachedNeighbor, Ipv4NeighborTable, NeighborHold};
mod fast_path_egress;
pub use fast_path_egress::{
    EgressPrefix, FAST_PATH_EGRESS_MAX_ENTRIES, FAST_PATH_EGRESS_NONE, FAST_PATH_ETH_IPV4_LEN, FAST_PATH_IPV4_LEN,
    FastPathEgressTable, FastPathRxL2L3, emit_tx_eth_ipv4_34b, emit_tx_eth_ipv4_34b_with_csum,
    emit_tx_ipv4_20b_with_csum, validate_rx_eth_ipv4_tcp, validate_rx_eth_ipv4_tcp_sw_l4,
    validate_rx_ipv4_tcp, verify_rx_tcp_ipv4_checksum,
};
mod discovery;
pub use discovery::{NeighborHop, NeighborReport, NeighborTicket, NeighborTransmit, NeighborWake};
mod udp;
use path::{
    ContextId, Dscp, ForwarderId, InterfaceKey, LinkId, PathRequest, PathService, PathSnapshot,
    PathStatus, ResolvedNextHop, ScopedAddress,
};
use udp::Udp;
pub use udp::{
    ProbeReceipt, ProbeReportError, RetrySuppression, SharedOffer, UdpEgress, UdpEvent, UdpFlowId,
    UdpLimits, UdpOptions, UdpPathLimits, UdpProbeBounds, UdpProbeOutcome, UdpProbeReport,
    UdpSendError, UdpSent, UdpSharedWriter, managed_udp_limits,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Path(path::Error),
    Endpoint(EndpointError),
    Codec(ntcp_ip::Error),
    Capacity,
    Allocation,
    InvalidContext,
    Unsupported,
    Obsolete,
    Unauthorized,
    StaleRoute,
    Entropy,
}

/// Drop reason for an error returned by ingress/receive helpers.
pub fn drop_reason(error: &Error) -> ntcp::DropReason {
    use ntcp::DropReason as R;
    match error {
        Error::Codec(e) => ip_drop_reason(*e),
        Error::Path(_) => R::IpInaddrerrors,
        Error::Endpoint(_) => R::InvalidMetadata,
        Error::Unsupported => R::UnhandledProto,
        _ => R::NotSpecified,
    }
}

/// Drop reason for a completed ICMP outcome that was discarded, or `None` if acted on.
pub fn icmp_outcome_reason(outcome: &IcmpOutcome) -> Option<ntcp::DropReason> {
    use ntcp::DropReason as R;
    Some(match outcome {
        IcmpOutcome::Discarded(IcmpDiscard::SourceQuench) => R::IcmpSourceQuench,
        IcmpOutcome::Discarded(IcmpDiscard::OutOfWindow)
        | IcmpOutcome::Redirect(RedirectOutcome::Rejected(RedirectRejection::OutOfWindow)) => R::IcmpOutOfWindow,
        IcmpOutcome::Discarded(IcmpDiscard::Implausible) => R::IcmpInvalid,
        IcmpOutcome::Discarded(
            IcmpDiscard::Uncorrelated | IcmpDiscard::Ambiguous | IcmpDiscard::LinkScope | IcmpDiscard::Stale,
        ) => R::IcmpNoSocket,
        IcmpOutcome::Echo(EchoDisposition::Dropped) => R::IcmpOutputDropped,
        IcmpOutcome::Echo(EchoDisposition::UnauthorizedRoute) => R::IpSourceRouteRefused,
        IcmpOutcome::Probe(ProbeOutcome::Unmatched) => R::IcmpNoSocket,
        IcmpOutcome::Redirect(RedirectOutcome::Rejected(
            RedirectRejection::NoEvidence | RedirectRejection::Uncorrelated | RedirectRejection::Stale,
        )) => R::IcmpNoSocket,
        IcmpOutcome::Redirect(RedirectOutcome::Rejected(_)) => R::IcmpInvalid,
        _ => return None,
    })
}

/// Drop reason for an IP codec error.
pub fn ip_drop_reason(error: ntcp_ip::Error) -> ntcp::DropReason {
    use ntcp::DropReason as R;
    use ntcp_ip::Error as E;
    match error {
        E::Truncated => R::PktTooSmall,
        E::Length | E::Version | E::Invalid | E::Options => R::IpInhdr,
        E::Checksum => R::IpCsum,
        E::FragmentationUnsupported => R::FragUnsupported,
        E::ExtensionsUnsupported => R::Ipv6BadExthdr,
        E::JumbogramsUnsupported => R::PktTooBig,
        E::VlanUnsupported | E::EtherTypeUnsupported => R::UnhandledProto,
        E::ProtocolUnsupported => R::IpNoproto,
        E::Quote => R::IcmpInvalid,
    }
}

/// Drop reason for an ICMP message refused by `input_icmp_datagram`.
pub fn icmp_drop_reason(error: &Error) -> ntcp::DropReason {
    use ntcp::DropReason as R;
    match error {
        Error::Codec(ntcp_ip::Error::Checksum) => R::IcmpCsum,
        Error::Codec(ntcp_ip::Error::Truncated) => R::PktTooSmall,
        Error::Codec(ntcp_ip::Error::FragmentationUnsupported) => R::FragUnsupported,
        Error::Codec(_) | Error::Unsupported => R::IcmpInvalid,
        error => drop_reason(error),
    }
}

impl From<path::Error> for Error { fn from(e: path::Error) -> Self { Self::Path(e) } }
impl From<EndpointError> for Error { fn from(e: EndpointError) -> Self { Self::Endpoint(e) } }
impl From<ntcp_ip::Error> for Error { fn from(e: ntcp_ip::Error) -> Self { Self::Codec(e) } }
impl From<ManagedError<Error>> for Error {
    fn from(e: ManagedError<Error>) -> Self {
        match e { ManagedError::Provider(e) => e, ManagedError::Endpoint(e) => Self::Endpoint(e) }
    }
}

/// Codec/input-buffer capabilities of one link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveCapabilities {
    pub max_ip_packet: usize,
    pub ipv4: Ipv4Receive,
    pub ipv6: Ipv6Receive,
    pub gro: bool,
}

/// IPv4 receive profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4Receive {
    Disabled,
    Enabled { interpretation: bool, source_routes: bool },
}
impl Ipv4Receive {
    pub(crate) fn source_routes(self) -> Option<bool> {
        match self { Self::Disabled => None, Self::Enabled { source_routes, .. } => Some(source_routes) }
    }
    pub(crate) fn interpretation(self) -> bool {
        matches!(self, Self::Enabled { interpretation: true, .. })
    }
}

/// IPv6 receive profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv6Receive {
    Disabled,
    BaseHeader,
    Extensions,
}

/// Link forwarding contract assigned at registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Forwarding {
    IpNextHop,
    Forwarder(ForwarderId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub bindings: usize,
    pub output_leases: usize,
    pub ledger: LedgerLimits,
    pub udp: UdpLimits,
    pub reassembly: ReassemblyLimits,
    pub icmp_rate: IcmpRateLimits,
    pub icmp_output: IcmpOutputLimits,
    pub datagrams: DatagramLimits,
    pub neighbors: NeighborLimits,
    pub ipv4_neighbors: NeighborLimits,
}

/// Per-family reassembly capacity (EMTU_R and MMS_R) of this Host context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReassemblyCapacity {
    pub context: ContextId,
    pub emtu_r: u32,
    pub mms_r: u32,
}

/// Compute `PathService` and `Host` limits sized for `config` plus `migration_headroom`.
pub fn managed_limits(
    config: &EndpointConfig,
    links: usize,
    sources: usize,
    source_owners: usize,
    routes: usize,
    migration_headroom: usize,
) -> Result<(path::Limits, Limits), Error> {
    let bindings = config.max_connections.checked_add(1).ok_or(Error::Capacity)?;
    let output_leases = usize::from(config.max_control_packets != 0);
    let clients = bindings
        .checked_add(output_leases)
        .and_then(|n| n.checked_add(migration_headroom))
        .ok_or(Error::Capacity)?;
    let mss = usize::from(config.connection.mss.max(1));
    let history_per_owner = config.connection.send_capacity.div_ceil(mss).checked_add(1).ok_or(Error::Capacity)?;
    let ledger = LedgerLimits {
        owners: 1,
        history_per_owner,
        concurrent_attempts: 1,
        datagram_evidence: 0,
        feedback_horizon: feedback_horizon(config.connection.timebase).ok_or(Error::Capacity)?,
    };
    Ok((
        path::Limits { links, sources, source_owners, routes, paths: clients, clients },
        Limits {
            bindings,
            output_leases,
            ledger,
            udp: UdpLimits::default(),
            reassembly: ReassemblyLimits::default(),
            icmp_rate: IcmpRateLimits::default(),
            icmp_output: IcmpOutputLimits::default(),
            datagrams: DatagramLimits::default(),
            neighbors: NeighborLimits::default(),
            ipv4_neighbors: NeighborLimits::default(),
        },
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IngressContext {
    link: LinkId,
}
impl IngressContext {
    pub const fn link(self) -> LinkId { self.link }
    pub const fn context(self) -> ContextId { self.link.context() }
}

/// Egress path authority granted for one transmit attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressContext {
    pub link: LinkId,
    pub next_hop: ResolvedNextHop,
    pub attempt: TransmitAttempt,
    client: path::ClientId,
    stamp: path::ChangeStamp,
}
impl EgressContext {
    fn for_path(attempt: TransmitAttempt, binding: &PreparedPath) -> Self {
        Self {
            link: binding.snapshot.key().link(),
            next_hop: binding.snapshot.key().next_hop(),
            attempt,
            client: binding.client,
            stamp: binding.snapshot.stamp(),
        }
    }
    pub const fn client(&self) -> path::ClientId { self.client }
    pub const fn stamp(&self) -> path::ChangeStamp { self.stamp }
    fn neighbor_address(&self) -> Option<IpAddr> {
        match self.next_hop {
            ResolvedNextHop::Address(via) => Some(via.address()),
            ResolvedNextHop::Forwarder(_) => None,
        }
    }
}

/// Scalar connected TCP frame whose route, MAC (if requested), and departure are validated together.
pub struct ConnectedSubmission<'a> {
    permit: ntcp::PreparedTransmit<'a>,
    receipt: ntcp::PhysicalReceipt,
    context: EgressContext,
    address: Option<[u8; 6]>,
}
impl ConnectedSubmission<'_> {
    pub fn context(&self) -> EgressContext { self.context }
    pub fn address(&self) -> Option<[u8; 6]> { self.address }
    pub fn with_tx_parts<R>(&self, f: impl FnOnce(&[ntcp::TxPart<'_>]) -> R) -> R { self.permit.with_tx_parts(f) }
    pub fn submitted(self) { self.permit.submitted(self.receipt); }
}

/// Result of offering a scalar segment on its live route.
#[allow(clippy::large_enum_variant)]
pub enum FreshSubmission {
    Submitted(ntcp::PhysicalReceipt),
    Retained { context: EgressContext, outcome: BackendOutcome, receipt: ntcp::PhysicalReceipt },
}

#[derive(Clone, Copy, Debug)]
pub struct IngressPacket<'a> {
    pub ip: IpMetadata,
    pub traffic_class: u8,
    pub protocol: u8,
    pub options: Ipv4Options,
    pub payload: &'a [u8],
}

/// Opaque authority over reserved submission evidence.
#[must_use = "an unresolved ticket keeps its evidence reservation"]
#[derive(Debug, Eq, PartialEq)]
pub struct SubmissionTicket {
    ticket: Option<u64>,
}
impl SubmissionTicket {
    pub const fn connection() -> Self { Self { ticket: None } }
}

/// Backend outcome of one synchronous physical submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendOutcome {
    Submitted,
    WouldBlock,
    NotSubmitted,
    Rejected,
    Unknown,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Submission {
    Submitted,
    Blocked(SubmissionTicket),
    Rejected(SubmissionTicket),
    Cancelled,
    PossiblySubmitted,
}

/// Submission refused before any backend call; ticket is returned unchanged.
#[derive(Debug, Eq, PartialEq)]
pub struct Refused {
    pub error: Error,
    pub ticket: SubmissionTicket,
}

/// Reason a wire-valid ICMP error had no effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpDiscard {
    SourceQuench,
    Uncorrelated,
    OutOfWindow,
    Ambiguous,
    LinkScope,
    Stale,
    Implausible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OutOfWindow;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpReport {
    PacketTooBig(PmtuFeedback),
    NetworkError { error: NetworkError, accepted: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Advice {
    PacketTooBig { mtu: Option<u32>, dropped_len: u32 },
    NetworkError(NetworkError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpOutcome {
    Discarded(IcmpDiscard),
    Tcp { owner: ConnectionId, report: TcpReport, published: Option<path::EstimateChange> },
    Advice { owner: Option<Owner>, advice: Advice, published: Option<path::EstimateChange> },
    Echo(EchoDisposition),
    Probe(ProbeOutcome),
    Redirect(RedirectOutcome),
}

/// ICMP error for a TCP owner whose output is currently reserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeferredIcmp {
    context: IngressContext,
    owner: ConnectionId,
    report: Correlated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Correlated {
    segment: CorrelatedSegment,
    path: Option<path::PathId>,
    ipv4: bool,
    kind: CorrelatedKind,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CorrelatedKind {
    PacketTooBig { quoted_packet_len: u32, candidate: Option<u32> },
    NetworkError(NetworkError),
}
impl DeferredIcmp {
    pub const fn context(self) -> IngressContext { self.context }
    pub const fn owner(self) -> ConnectionId { self.owner }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpDispatch {
    Completed(IcmpOutcome),
    Deferred(DeferredIcmp),
}

/// Summary of one `Host::service_changes` pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceReport {
    pub decreased: usize,
    pub raised: usize,
    pub applied: usize,
    pub failed: usize,
    pub first_error: Option<Error>,
}
impl ServiceReport {
    fn fail(&mut self, error: Error) {
        self.failed += 1;
        self.first_error.get_or_insert(error);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FastPathLinkEncap {
    None,
    Ethernet { local_mac: [u8; 6], fixed_peer_mac: Option<[u8; 6]> },
    Ip,
}

#[derive(Clone, Copy)]
pub(crate) struct Port {
    link: LinkId,
    receive: ReceiveCapabilities,
    forwarding: Forwarding,
    fast_path_encap: FastPathLinkEncap,
    pub(crate) ipv4_subnet: Option<path::IpPrefix>,
}

#[derive(Clone, Copy, PartialEq)]
struct LocalDestination<A = IpAddr> {
    link: LinkId,
    address: A,
    revision: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct PlainIngress<A, L> {
    pub(crate) link: LinkId,
    pub(crate) revision: u64,
    pub(crate) address: A,
    pub(crate) max_ip_packet: L,
    pub(crate) max_lro_packet: L,
}
pub(crate) type PlainIngressV4 = PlainIngress<core::net::Ipv4Addr, u16>;
pub(crate) type PlainIngressV6 = PlainIngress<core::net::Ipv6Addr, u32>;
impl<A: PartialEq, L> PlainIngress<A, L> {
    #[inline]
    pub(crate) fn matches(self, link: LinkId, address: A, revision: u64) -> bool {
        self.revision == revision && self.link == link && self.address == address
    }
}
const _: () = assert!(core::mem::size_of::<Option<PlainIngressV4>>() == 40);

#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Binding {
    egress: Option<Egress>,
    owner: Option<ConnectionId>,
    ports: (u16, u16),
    hop_limit: u8,
    ecn: u8,
    neighbor: Option<NeighborDst>,
    moved: Option<Instant>,
    prepared: PreparedPath,
    dst: Option<Dst>,
    registration: Option<Registration>,
}
impl Binding {
    fn rebind(&mut self, prepared: PreparedPath, now: Instant) {
        if prepared.snapshot.path() != self.prepared.snapshot.path() {
            self.moved = Some(now);
        }
        self.prepared = prepared;
        self.dst = None;
        self.neighbor = None;
        self.egress = None;
    }
}

#[derive(Clone, Copy)]
struct Egress {
    revision: u64,
    neighbor: Option<EgressNeighbor>,
}
#[derive(Clone, Copy)]
struct EgressNeighbor {
    generation: u64,
    ipv6: bool,
    mac: [u8; 6],
    confirm_after: Instant,
}
#[derive(Clone, Copy)]
struct NeighborDst {
    stamp: path::ChangeStamp,
    port: usize,
    generation: u64,
    mac: [u8; 6],
}
#[derive(Clone, Copy)]
struct Dst {
    revision: u64,
    route: ManagedRoute,
    port: usize,
}
#[derive(Clone, Copy)]
struct Registration {
    plan: Ipv4RegistrationPlan,
    authorized: path::PathKey,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Holder {
    None,
    Binding(usize),
    Flow(usize),
}
#[derive(Clone, Copy)]
struct Lease {
    attempt: TransmitAttempt,
    prepared: PreparedPath,
}

/// Serialized authority beside an Endpoint, with one canonical PathService.
#[repr(C, align(64))]
pub struct Host {
    // Cache Line 0: hot plain-TCP RX (`receive_plain_tcp`).
    plain_ingress: Option<PlainIngressV4>,
    free_bindings: Vec<usize>,
    // Cache Line 1: hot connected TX (`connected_frame`).
    owner_bindings: Vec<Option<usize>>,
    bindings: Vec<Option<Binding>>,
    now: Instant,
    reclaimed: u64,
    // Cache Line 2+: shared hot neighbor/path state.
    ipv4_neighbors: arp::Ipv4Backend,
    paths: PathService,
    // Cold / secondary host state.
    plain_ingress6: Option<PlainIngressV6>,
    instance: u64,
    search_aging: Option<ntcp::SearchAging>,
    ports: Vec<Option<Port>>,
    local: Cell<Option<LocalDestination>>,
    live_bindings: Live,
    provisional: Live,
    unaged: Live,
    unpublished: Live,
    holders: Vec<Holder>,
    leases: Vec<Option<Lease>>,
    live_leases: usize,
    has_transport_neighbor_holds: bool,
    ledger: Ledger,
    udp: Udp,
    reassembly: Reassembly,
    errors: RateLimiter,
    icmp_output: IcmpOutput,
    completed: Vec<u8>,
    datagram_limits: DatagramLimits,
    identifiers: Allocator,
    adjunct: Adjunct,
    neighbors: NdTables<discovery::HeldOutput>,
    unreported_duplicates: usize,
    entropy: Option<Entropy>,
    lookup_key: [u8; 16],
    timebase: ntcp::CallerTimebase,
    attached: bool,
    ipv4_header_errors: u64,
    fast_path_egress: FastPathEgressTable,
    fast_path_egress_arp_gen: Option<u64>,
    fast_path_egress_endpoint_dirty: bool,
    pub(crate) drops: ntcp::DropRecorder,
    #[cfg(test)]
    collect_visits: u64,
}
const _: () = {
    assert!(core::mem::offset_of!(Host, plain_ingress) == 0);
    assert!(core::mem::offset_of!(Host, free_bindings) == 40);
    assert!(core::mem::offset_of!(Host, owner_bindings) == 64);
    assert!(core::mem::offset_of!(Host, bindings) == 88);
    assert!(core::mem::offset_of!(Host, now) == 112);
    assert!(core::mem::offset_of!(Host, reclaimed) == 120);
    assert!(core::mem::offset_of!(Binding, egress) == 0);
    assert!(core::mem::size_of::<Option<Egress>>() == 32);
    assert!(core::mem::offset_of!(Binding, owner) == 32);
};

/// The IP header plan of output on one path (`Host::header_plan`).
#[derive(Clone, Copy, Debug)]
pub struct HeaderPlan<'a> {
    pub segments: &'a [core::net::Ipv6Addr],
    pub len: usize,
}

pub(crate) fn free_slots(count: usize) -> Result<Vec<usize>, Error> {
    count
        .checked_mul(core::mem::size_of::<usize>())
        .filter(|n| *n <= isize::MAX as usize)
        .ok_or(Error::Capacity)?;
    let mut slots = Vec::new();
    slots.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
    slots.extend((0..count).rev());
    Ok(slots)
}

fn table<T: Clone>(count: usize, value: T) -> Result<Vec<T>, Error> {
    count
        .checked_mul(core::mem::size_of::<T>())
        .filter(|n| *n <= isize::MAX as usize)
        .ok_or(Error::Capacity)?;
    let mut result = Vec::new();
    result.try_reserve_exact(count).map_err(|_| Error::Allocation)?;
    result.resize(count, value);
    Ok(result)
}

impl Host {
    /// Create a Host with a confidential CSPRNG `lookup_key`.
    pub fn new(
        context: ContextId,
        path_limits: path::Limits,
        limits: Limits,
        timebase: ntcp::CallerTimebase,
        lookup_key: [u8; 16],
    ) -> Result<Self, Error> {
        let needed = limits
            .bindings
            .checked_add(limits.output_leases)
            .and_then(|n| n.checked_add(limits.udp.flows))
            .and_then(|n| n.checked_add(usize::from(limits.icmp_output.messages != 0)))
            .ok_or(Error::Capacity)?;
        if needed > path_limits.clients
            || !matches!(timebase.units_per_second, 1_000_000 | 1_000_000_000)
            || !(1..=255_000_000).contains(&timebase.max_segment_lifetime_us)
        {
            return Err(Error::Capacity);
        }
        limits.datagrams.validate()?;
        if limits.datagrams.adjunct.paths != 0 && limits.icmp_output.messages == 0 {
            return Err(Error::Capacity);
        }
        let completed_cap = [false, true]
            .into_iter()
            .filter_map(|ipv6| limits.reassembly.datagram_capacity(ipv6))
            .max()
            .unwrap_or(0);
        let ups = timebase.units_per_second;
        Ok(Self {
            instance: admin::next_instance()?,
            search_aging: None,
            paths: PathService::new(context, path_limits, lookup_key)?,
            ports: table(path_limits.links, None)?,
            local: Cell::new(None),
            plain_ingress: None,
            plain_ingress6: None,
            bindings: table(limits.bindings, None)?,
            live_bindings: Live::new(limits.bindings)?,
            free_bindings: free_slots(limits.bindings)?,
            provisional: Live::new(limits.bindings)?,
            owner_bindings: Vec::new(),
            unaged: Live::new(limits.bindings)?,
            unpublished: Live::new(limits.bindings)?,
            reclaimed: 0,
            #[cfg(test)]
            collect_visits: 0,
            holders: table(path_limits.clients, Holder::None)?,
            leases: table(limits.output_leases, None)?,
            live_leases: 0,
            has_transport_neighbor_holds: false,
            ledger: Ledger::new_keyed(limits.ledger, lookup_key)?,
            udp: Udp::new(limits.udp)?,
            reassembly: Reassembly::new(limits.reassembly, ups)?,
            errors: RateLimiter::new(limits.icmp_rate, ups, lookup_key),
            icmp_output: IcmpOutput::new(limits.icmp_output)?,
            completed: table(completed_cap, 0u8)?,
            datagram_limits: limits.datagrams,
            identifiers: Allocator::new(limits.datagrams.identifiers, ups)?,
            adjunct: Adjunct::new(limits.datagrams.adjunct, ups)?,
            neighbors: NdTables::new(Neighbors::new(limits.neighbors, path_limits.links, ups)?),
            ipv4_neighbors: arp::Ipv4Backend::new(limits.ipv4_neighbors, path_limits.links, ups)?,
            unreported_duplicates: 0,
            entropy: None,
            lookup_key,
            now: 0,
            timebase,
            attached: false,
            ipv4_header_errors: 0,
            fast_path_egress: FastPathEgressTable::new(),
            fast_path_egress_arp_gen: None,
            fast_path_egress_endpoint_dirty: false,
            drops: ntcp::DropRecorder::new(),
        })
    }
    pub fn paths(&self) -> &PathService { &self.paths }
    pub fn register_source(&mut self, address: ScopedAddress, link: LinkId) -> Result<path::SourceId, Error> {
        self.port(link)?;
        if (address.address().is_ipv6() && self.neighbors.port(link).is_some())
            || (address.address().is_ipv4() && self.ipv4_neighbors.table().has_link(link))
        {
            return Err(Error::Unsupported);
        }
        let id = self.paths.register_source(address, link)?;
        self.refresh_fast_path_local_identity();
        self.invalidate_fast_path_egress();
        Ok(id)
    }
    pub fn remove_source_owner(&mut self, source: path::SourceId, link: LinkId) -> Result<(), Error> {
        let address = self.paths.source_address(source)?;
        self.paths.remove_source_owner(source, link)?;
        match address.address() {
            IpAddr::V6(v6) if self.neighbors.port(link).is_some() => self.neighbors.remove_address(link, v6),
            IpAddr::V4(v4) if self.ipv4_neighbors.table().has_link(link) => self.ipv4_neighbors.table_mut().remove_local(link, v4),
            _ => {}
        }
        self.refresh_fast_path_local_identity();
        self.invalidate_fast_path_egress();
        Ok(())
    }
    pub fn add_route(&mut self, route: path::Route) -> Result<path::RouteId, Error> {
        let id = self.paths.add_route(route)?;
        self.invalidate_fast_path_egress();
        Ok(id)
    }
    pub fn add_segment_route(&mut self, route: path::Route, segments: &[core::net::Ipv6Addr]) -> Result<path::RouteId, Error> {
        let id = self.paths.add_segment_route(route, segments)?;
        self.invalidate_fast_path_egress();
        Ok(id)
    }
    pub fn replace_route(&mut self, old: path::RouteId, route: path::Route) -> Result<path::RouteId, Error> {
        let id = self.paths.replace_route(old, route)?;
        self.invalidate_fast_path_egress();
        Ok(id)
    }
    pub fn remove_route(&mut self, route: path::RouteId) -> Result<(), Error> {
        self.paths.remove_route(route)?;
        self.invalidate_fast_path_egress();
        Ok(())
    }
    pub fn set_link_mtu(&mut self, link: LinkId, mtu: u32) -> Result<(), Error> {
        let before = self.paths.revision();
        self.paths.set_link_mtu(link, mtu)?;
        if self.paths.revision() != before { self.invalidate_fast_path_egress(); }
        Ok(())
    }
    pub fn set_ipv4_plateaus(&mut self, plateaus: path::Ipv4Plateaus) -> Result<(), Error> {
        let before = self.paths.revision();
        self.paths.set_ipv4_plateaus(plateaus)?;
        if self.paths.revision() != before { self.invalidate_fast_path_egress(); }
        Ok(())
    }
    pub fn reassembly_capacity(&self, ipv6: bool) -> Option<ReassemblyCapacity> {
        let emtu_r = self.reassembly.limits().datagram_capacity(ipv6)? as u32;
        Some(ReassemblyCapacity { context: self.paths.context(), emtu_r, mms_r: emtu_r - if ipv6 { 40 } else { 20 } })
    }
    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=Managed connections send the MSS this paragraph describes. T13 supplies the host capacity: Host::reassembly_capacity states, per family and per Host context, EMTU_R (RFC 1122 section 3.3.2: the largest complete IP datagram, header included, that the configured, storage-backed reassembly engine accepts) and MMS_R (EMTU_R - 20 for IPv4, EMTU_R - 40 for IPv6). This paragraph calls the largest reassemblable datagram MMS_R, so its host MMS_R-40 is EMTU_R - 40, that is RFC 1122's MMS_R less TCP's 20-octet header for IPv4; the TCP payload unit (MSS) differs from both EMTU_R and MMS_R. T16 derives the managed receive MSS inside every Host factory transaction (active, Fast Open, passive child and TIME-WAIT replacement): Host::receive_ip_capability takes the least of EMTU_R (no term while reassembly is disabled), the largest live link enabled for the family at the smaller of its current MTU and physical receive capacity (the permitted maximum connected-link choice: a multi-homed Host counts its largest link, not the selected route's) and the family wire limit, less the IP and TCP base headers, so 65495 is offered exactly when an actual 65535-octet IPv4 link and matching reassembly support it; only user and advertised caps reduce it, a discovered send PMTU never does, and the offer is frozen once committed in its SYN or SYN-ACK. Host factory tests (ntcp-host src/tests/receive_capability.rs) cover both families, unequal links with per-link family enablement, link addition, removal and MTU change, new listener children after a topology change, separate contexts and source replacement, reassembly below and above the links and disabled, physical capacity below a link MTU, the 65535-octet IPv4 link and rejection without a capability. The supplied managed embeddings keep no static receive sizing: native SYN and SYN-ACK offers follow the Host's link (ntcp-socket packet_tests.rs) and tun_echo's equal Host::receive_ip_capability (tun_echo_pmtu_tests.rs). On the wire, the integration/rfc_host mss case's production-factory driver (src/bin/two_link.rs) owns two TUNs of unequal MTU with genuine reassembly and routes over the smaller: in both families the captured SYN-ACK and SYN offers over the smaller link equal the larger link's derivation, also for connections opened after real downstream PTBs lowered the send PMTU. Raw Endpoints keep their documented caller-supplied receive limits as an explicit legacy contract, on which this closure does not rest. The optional link-derived choice is not itself a required feature.
    //# in the MSS option. The MSS option should be 40 octets less than the size of the
    //# largest datagram the host is able to reassemble (MMS_R, as defined in [1]); in many
    //# cases, this will be the architectural limit of 65495 (65535 - 40) octets. A host MAY
    //# send an MSS value derived from the MTU of its connected network (the maximum MTU
    //# over its connected networks, for a multi-homed host); this should not cause problems
    //# for PMTU Discovery, and may dissuade a broken peer from sending enormous datagrams.

    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=Managed receive offers derive from Host::receive_ip_capability, never above the maximum MTU of the connected links enabled for the family (each counted at the smaller of its current MTU and physical receive capacity), nor above EMTU_R or the family wire limit. User disposition (decision A, 2026-11-04, recorded): 65495 is advertised only when this uncapped derivation supports it, that is with an actual 65535-octet IPv4 link and matching reassembly capacity; this paragraph's warning against unnecessary use of such a large MSS is read as not covering that capability-backed use, so no 65494 or other substitute ceiling applies, and any smaller link, physical receive or reassembly capacity gives a smaller offer. Host factory tests (ntcp-host src/tests/receive_capability.rs) offer 65495 on a 65535-octet IPv4 link with 65535-octet reassembly and 64960, 65494 and 65494 with 65000-octet reassembly, a 65534-octet physical receive capacity and a 65534-octet link; a smaller validated send PMTU leaves the offer unchanged. Raw Endpoint offers keep their configured receive_ip_payload_limit and MSS caps as an explicit legacy contract. No sign-bit bug is alleged.
    //# Note: At the moment, we see no reason to send an MSS greater than the maximum MTU of
    //# the connected networks, and we recommend that hosts do not use 65495. It is quite
    //# possible that some IP implementations have sign-bit bugs that would be tickled by
    //# unnecessary use of such a large MSS.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
    //# The MSS value to be sent in an MSS Option should be equal to the
    //# effective MTU minus the fixed IP and TCP headers.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.1
    //# TCP
    //# obtains MMS_R and MMS_S from the IP layer; see the generic call
    //# GET_MAXSIZES in Section 3.4 of RFC 1122.

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.2
    //# RFC 1191 discusses this implication of many older
    //# TCP implementations setting the TCP MSS to 536 (corresponding to the
    //# IPv4 576 byte default MTU) for non-local destinations, rather than
    //# deriving it from the MTUs of connected interfaces as recommended.
    pub fn receive_ip_capability(&self, ipv6: bool) -> Result<ntcp::ReceiveIpCapability, Error> {
        let links = self
            .ports
            .iter()
            .flatten()
            .filter(|p| if ipv6 { p.receive.ipv6 != Ipv6Receive::Disabled } else { p.receive.ipv4 != Ipv4Receive::Disabled })
            .filter_map(|p| Some(self.paths.link(p.link).ok()?.mtu.min(p.receive.max_ip_packet as u32)))
            .max()
            .ok_or(Error::Unsupported)?;
        let reasm = self.reassembly_capacity(ipv6).map_or(u32::MAX, |c| c.emtu_r);
        let wire = if ipv6 { 65575 } else { 65535 };
        ntcp::ReceiveIpCapability::new(self.paths.context(), ipv6, links.min(reasm).min(wire))
            .ok_or(Error::Unsupported)
    }
    pub fn reassembly_counters(&self) -> ReassemblyCounters { self.reassembly.counters() }
    pub fn ipv4_header_errors(&self) -> u64 { self.ipv4_header_errors }
    pub fn drop_counts(&self) -> ntcp::DropCounts { self.drops.counts() }
    pub fn drops_mut(&mut self) -> &mut ntcp::DropRecorder { &mut self.drops }
    pub fn drops(&self) -> &ntcp::DropRecorder { &self.drops }
    pub fn next_reassembly_deadline(&self) -> Option<Instant> { self.reassembly.next_deadline() }
    pub fn set_entropy(&mut self, entropy: Entropy) { self.entropy = Some(entropy); }
    pub fn start_identifiers(&mut self, continuity: Continuity) -> Result<(), Error> {
        if self.identifiers.running() {
            return Err(Error::InvalidContext);
        }
        match continuity {
            Continuity::Fresh => self.identifiers.start(),
            Continuity::Transfer(alloc) => {
                if !alloc.running() || alloc.units_per_second() != self.timebase.units_per_second {
                    return Err(Error::InvalidContext);
                }
                self.identifiers = alloc;
                self.datagram_limits.identifiers = self.identifiers.limits();
            }
        }
        Ok(())
    }
    pub fn take_identifiers(&mut self) -> Result<IdentifierAllocator, Error> {
        let empty = Allocator::new(
            IdentifierLimits { ipv4_tuples: 0, ipv6_leases: 0, ..self.datagram_limits.identifiers },
            self.timebase.units_per_second,
        )?;
        Ok(core::mem::replace(&mut self.identifiers, empty))
    }
    pub fn lease_identification(
        &mut self,
        now: Instant,
        source: IpAddr,
        destination: IpAddr,
        protocol: u8,
    ) -> Result<u32, IdentifierBackpressure> {
        self.identifiers.issue(now, source, destination, protocol, self.entropy.as_mut())
    }
    pub fn binding_count(&self) -> usize { self.bindings.iter().flatten().count() }
    pub fn lease_count(&self) -> usize { self.live_leases }

    pub fn register_link(
        &mut self,
        interface: InterfaceKey,
        mtu: u32,
        receive: ReceiveCapabilities,
        forwarding: Forwarding,
    ) -> Result<IngressContext, Error> {
        if !(20..=65575).contains(&receive.max_ip_packet) {
            return Err(Error::Unsupported);
        }
        if self.ports.iter().all(Option::is_some) {
            return Err(Error::Capacity);
        }
        let link = self.paths.register_link(interface, mtu)?;
        let slot = link.index();
        if self.ports.get(slot).is_none_or(Option::is_some) {
            let _ = self.paths.remove_link(link);
            return Err(Error::InvalidContext);
        }
        self.ports[slot] = Some(Port {
            link,
            receive,
            forwarding,
            fast_path_encap: FastPathLinkEncap::None,
            ipv4_subnet: None,
        });
        self.invalidate_fast_path_egress();
        Ok(IngressContext { link })
    }
    /// Record the connected IPv4 subnet prefix of `link` so RFC 1122 §3.2.2
    /// subnet/directed-broadcast suppression applies even when the link routes
    /// through a single default route.
    pub fn set_link_ipv4_subnet(&mut self, link: LinkId, subnet: path::IpPrefix) -> Result<(), Error> {
        if !subnet.network().is_ipv4() {
            return Err(Error::Path(path::Error::InvalidArgument));
        }
        let slot = self.port_slot(link)?;
        self.ports[slot].as_mut().unwrap().ipv4_subnet = Some(subnet);
        Ok(())
    }
    pub fn set_link_ethernet_macs(&mut self, link: LinkId, local_mac: [u8; 6], fixed_peer_mac: Option<[u8; 6]>) -> Result<(), Error> {
        let slot = self.port_slot(link)?;
        self.ports[slot].as_mut().unwrap().fast_path_encap = FastPathLinkEncap::Ethernet { local_mac, fixed_peer_mac };
        self.refresh_fast_path_local_identity();
        self.invalidate_fast_path_egress();
        Ok(())
    }
    pub fn set_link_ip_layer(&mut self, link: LinkId) -> Result<(), Error> {
        let slot = self.port_slot(link)?;
        let port = self.ports[slot].as_mut().unwrap();
        if !matches!(port.forwarding, Forwarding::Forwarder(_)) {
            return Err(Error::Unsupported);
        }
        port.fast_path_encap = FastPathLinkEncap::Ip;
        self.refresh_fast_path_local_identity();
        self.invalidate_fast_path_egress();
        Ok(())
    }
    fn port(&self, link: LinkId) -> Result<Port, Error> {
        self.port_slot(link).map(|slot| self.ports[slot].unwrap())
    }
    fn port_slot(&self, link: LinkId) -> Result<usize, Error> {
        let index = link.index();
        if self.ports.get(index).is_some_and(|p| p.is_some_and(|p| p.link == link)) {
            debug_assert!(self.paths.link(link).is_ok());
            return Ok(index);
        }
        self.paths.link(link)?;
        Err(Error::InvalidContext)
    }
    pub fn receive_capabilities(&self, context: IngressContext) -> Result<ReceiveCapabilities, Error> {
        Ok(self.port(context.link)?.receive)
    }
    pub fn ingress_context(&self, link: LinkId) -> Result<IngressContext, Error> {
        self.port(link)?;
        Ok(IngressContext { link })
    }
    pub fn remove_link(&mut self, context: IngressContext) -> Result<(), Error> {
        let slot = self.port_slot(context.link)?;
        self.paths.remove_link(context.link)?;
        self.neighbors.remove_port(context.link);
        self.ipv4_neighbors.table_mut().remove_link(context.link);
        self.ports[slot] = None;
        self.refresh_fast_path_local_identity();
        self.invalidate_fast_path_egress();
        Ok(())
    }
    pub fn attach(&mut self, endpoint: &mut Endpoint) -> Result<(), Error> {
        if self.attached || self.timebase != endpoint.caller_timebase() {
            return Err(Error::InvalidContext);
        }
        let n = endpoint.max_connections();
        self.owner_bindings.try_reserve_exact(n).map_err(|_| Error::Allocation)?;
        endpoint.enable_managed_paths(self.paths.context())?;
        self.owner_bindings.resize(n, None);
        self.attached = true;
        self.invalidate_fast_path_egress_with_endpoint(endpoint);
        Ok(())
    }
    #[inline]
    fn check_endpoint(&self, endpoint: &Endpoint) -> Result<(), Error> {
        if endpoint.managed_context() != Some(self.paths.context()) {
            return Err(Error::InvalidContext);
        }
        Ok(())
    }
    fn forwarding(&self, snapshot: &PathSnapshot) -> Result<Port, Error> {
        self.forwarding_slot(snapshot).map(|slot| self.ports[slot].unwrap())
    }
    fn forwarding_slot(&self, snapshot: &PathSnapshot) -> Result<usize, Error> {
        self.paths.validate_snapshot(snapshot)?;
        if snapshot.key().destination().address().is_ipv6() && snapshot.first_hop_mtu() < 1280 {
            return Err(Error::Unsupported);
        }
        let slot = self.port_slot(snapshot.key().link())?;
        match (self.ports[slot].unwrap().forwarding, snapshot.key().next_hop()) {
            (Forwarding::Forwarder(a), ResolvedNextHop::Forwarder(b)) if a == b => Ok(slot),
            (Forwarding::IpNextHop, ResolvedNextHop::Address(_)) => Ok(slot),
            _ => Err(Error::Unsupported),
        }
    }
    fn request(&self, source: IpAddr, destination: IpAddr, zone: Option<LinkId>, dscp: Dscp) -> Result<PathRequest, Error> {
        Ok(PathRequest { source: self.source(source, zone)?, destination: scoped(destination, zone)?, dscp })
    }
    fn source(&self, address: IpAddr, zone: Option<LinkId>) -> Result<path::SourceId, Error> {
        let zone = zone.filter(|_| matches!(address, IpAddr::V6(v) if v.is_unicast_link_local()));
        Ok(self.paths.sources().find(|(_, a)| a.address() == address && a.zone() == zone).map(|(id, _)| id).ok_or(path::Error::SourceNotOwned)?)
    }
    pub fn binding(&self, owner: ConnectionId) -> Result<PreparedPath, Error> {
        self.binding_index(owner).map(|i| self.bindings[i].as_ref().unwrap().prepared).ok_or(Error::InvalidContext)
    }
    fn binding_index(&self, owner: ConnectionId) -> Option<usize> {
        self.owner_bindings
            .get(owner.index())
            .copied()
            .flatten()
            .filter(|&i| self.bindings[i].as_ref().is_some_and(|b| b.owner == Some(owner)))
    }
    fn provisional(&self, prepared: PreparedPath) -> Option<usize> {
        self.provisional.iter().find(|&i| {
            self.bindings[i].as_ref().is_some_and(|b| b.owner.is_none() && b.prepared == prepared)
        })
    }

    /// Current shared Path MTU estimate of `owner`'s path (complete IP octets).
    pub fn path_mtu_estimate(&self, endpoint: &Endpoint, owner: ConnectionId) -> Result<u32, Error> {
        self.check_endpoint(endpoint)?;
        let binding = self.binding(owner)?;
        let current = endpoint.managed_path(owner)?;
        if current.binding.client != binding.client {
            return Err(Error::InvalidContext);
        }
        let via = scoped(current.forwarding_destination, current.zone)?;
        let live = self.paths.snapshot(binding.client)?;
        if live.status() == PathStatus::Valid && self.forwards_via(live.key(), via) {
            return Ok(live.pmtu_estimate()?);
        }
        let selected = self
            .request(live.key().source_address().address(), live.key().destination().address(), current.zone, live.key().dscp())
            .ok()
            .and_then(|req| self.paths.resolve_via(req, via).ok())
            .and_then(|res| {
                self.paths
                    .path_administrations()
                    .find(|p| p.snapshot.key() == res.key() && p.snapshot.status() == PathStatus::Valid)
            });
        Ok(match selected {
            Some(p) => p.snapshot.pmtu_estimate()?,
            None => live.last_pmtu_estimate(),
        })
    }

    /// Explicit trusted negative evidence with RFC 1191/8201 hold.
    pub fn trusted_decrease(&mut self, now: Instant, path: path::PathId, mtu: u32) -> Result<path::EstimateChange, Error> {
        let not_before = now.checked_add(self.decrease_hold()?).ok_or(Error::Capacity)?;
        let before = self.paths.revision();
        let change = self.paths.trusted_decrease_with_hold(path, mtu, not_before)?;
        if self.paths.revision() != before {
            self.invalidate_fast_path_egress();
            self.adjunct_observe();
            self.udp_observe_bounds();
        }
        Ok(change)
    }

    pub(crate) fn decrease_hold(&self) -> Result<u64, Error> {
        self.timebase.units_per_second.checked_mul(600).ok_or(Error::Capacity)
    }

    /// Apply one newest snapshot and acknowledge that observation.
    pub fn refresh(&mut self, endpoint: &mut Endpoint, owner: ConnectionId) -> Result<PreparedPath, Error> {
        self.check_endpoint(endpoint)?;
        let index = self.binding_index(owner).ok_or(Error::InvalidContext)?;
        self.refresh_route(endpoint, owner, index)?;
        Ok(self.bindings[index].as_ref().unwrap().prepared)
    }
    fn refresh_route(&mut self, endpoint: &mut Endpoint, owner: ConnectionId, index: usize) -> Result<(Option<LinkId>, IpAddr), Error> {
        let binding = self.bindings[index].as_ref().unwrap();
        if let Some(dst) = self.held_dst(endpoint, owner, binding) {
            debug_assert_eq!(self.current_checks(endpoint, owner, &binding.prepared, &endpoint.managed_route(owner)?), Ok(Some(dst.port)));
            debug_assert_eq!(self.paths.is_dirty(binding.prepared.client), Ok(false));
            return Ok((dst.route.zone, dst.route.forwarding_destination));
        }
        let current = endpoint.managed_route(owner)?;
        if current.client != binding.prepared.client {
            return Err(Error::InvalidContext);
        }
        self.refresh_changed_route(endpoint, owner, index, current)?;
        Ok((current.zone, current.forwarding_destination))
    }

    fn refresh_changed_route(&mut self, endpoint: &mut Endpoint, owner: ConnectionId, index: usize, current: ManagedRoute) -> Result<(), Error> {
        let binding = self.bindings[index].as_ref().unwrap();
        let mut client = binding.prepared.client;
        if let Some(port) = self.current_checks(endpoint, owner, &binding.prepared, &current)? {
            let stamp = binding.prepared.snapshot.stamp();
            self.paths.acknowledge(client, stamp)?;
            let b = self.bindings[index].as_mut().unwrap();
            b.dst = Some(Dst { revision: self.paths.revision(), route: current, port });
            b.egress = None;
            return Ok(());
        }
        let via = scoped(current.forwarding_destination, current.zone)?;
        let mut snapshot = self.paths.snapshot(client)?;
        if snapshot.status() != PathStatus::Valid || !self.forwards_via(snapshot.key(), via) {
            let req = self.request(snapshot.key().source_address().address(), snapshot.key().destination().address(), current.zone, snapshot.key().dscp())?;
            let resolved = self.paths.resolve_via(req, via)?;
            self.forwarding_resolved(resolved.key())?;
            let (rc, rebound) = self.paths.rebind_resolved(client, req, via, resolved)?;
            client = rc;
            let now = self.now;
            self.bindings[index].as_mut().unwrap().rebind(PreparedPath { client, snapshot: rebound }, now);
            snapshot = rebound;
        }
        self.forwarding(&snapshot)?;
        let prepared = PreparedPath { client, snapshot };
        endpoint.validate_path_budget(owner, &prepared)?;
        endpoint.apply_path_budget(owner, prepared)?;
        let now = self.now;
        self.bindings[index].as_mut().unwrap().rebind(prepared, now);
        self.paths.acknowledge(prepared.client, snapshot.stamp())?;
        endpoint.fast_path_invalidate_slot(owner.index() as u32);
        Ok(())
    }

    fn held_dst<'a>(&self, endpoint: &Endpoint, owner: ConnectionId, binding: &'a Binding) -> Option<&'a Dst> {
        self.held_matching_dst(binding, |route| endpoint.managed_route_matches(owner, route))
    }

    fn held_matching_dst<'a>(&self, binding: &'a Binding, matches: impl FnOnce(&ManagedRoute) -> bool) -> Option<&'a Dst> {
        let dst = binding.dst.as_ref()?;
        let prepared = &binding.prepared;
        if self.paths.revision() != dst.revision && self.paths.stamp(prepared.client).ok()? != dst.route.stamp {
            return None;
        }
        debug_assert_eq!(self.paths.stamp(prepared.client), Ok(dst.route.stamp));
        debug_assert_eq!(prepared.snapshot.stamp(), dst.route.stamp);
        debug_assert_eq!(prepared.client, dst.route.client);
        debug_assert!(self.ports[dst.port].is_some_and(|p| p.link == prepared.snapshot.key().link()));
        matches(&dst.route).then_some(dst)
    }
    #[cfg(test)]
    fn dst_held(&self, endpoint: &Endpoint, owner: ConnectionId) -> bool {
        let b = self.bindings[self.binding_index(owner).unwrap()].as_ref().unwrap();
        self.held_dst(endpoint, owner, b).is_some()
    }
    #[cfg(test)]
    fn egress_kept(&self, owner: ConnectionId) -> (bool, Option<[u8; 6]>) {
        let b = self.bindings[self.binding_index(owner).unwrap()].as_ref().unwrap();
        b.egress.filter(|e| e.revision == self.paths.revision()).map_or((false, None), |e| {
            (true, e.neighbor.filter(|n| self.family_generation(n.ipv6) == Some(n.generation)).map(|n| n.mac))
        })
    }

    fn current_checks(&self, endpoint: &Endpoint, owner: ConnectionId, prepared: &PreparedPath, current: &ManagedRoute) -> Result<Option<usize>, Error> {
        let via = scoped(current.forwarding_destination, current.zone)?;
        let stamp = self.paths.stamp(prepared.client)?;
        if prepared.snapshot.stamp() != stamp
            || current.stamp != stamp
            || current.dscp != prepared.snapshot.key().dscp().value()
            || prepared.snapshot.status() != PathStatus::Valid
            || !self.forwards_via(prepared.snapshot.key(), via)
        {
            return Ok(None);
        }
        debug_assert_eq!(self.paths.snapshot(prepared.client), Ok(prepared.snapshot));
        let port = self.forwarding_slot(&prepared.snapshot)?;
        endpoint.validate_path_budget(owner, prepared)?;
        Ok(Some(port))
    }

    /// Atomic live routing-class change.
    pub fn rebind_dscp(&mut self, endpoint: &mut Endpoint, owner: ConnectionId, dscp: u8) -> Result<(), Error> {
        self.check_endpoint(endpoint)?;
        if endpoint.is_output_reserved(owner) {
            return Err(EndpointError::OutputReserved.into());
        }
        let old = endpoint.managed_path(owner)?;
        let binding = self.binding(owner)?;
        if binding.client != old.binding.client {
            return Err(Error::InvalidContext);
        }
        let mut req = binding.snapshot.key().request();
        req.dscp = Dscp::new(dscp)?;
        let via = scoped(old.forwarding_destination, old.zone)?;
        let resolved = self.paths.resolve_via(req, via)?;
        self.forwarding_resolved(resolved.key())?;
        let (next_client, next_snapshot) = self.paths.preview_rebind(binding.client, req, via, resolved)?;
        endpoint.validate_path_budget(owner, &PreparedPath { client: next_client, snapshot: next_snapshot })?;
        let (client, snapshot) = self.paths.rebind_resolved(binding.client, req, via, resolved)?;
        let prepared = PreparedPath { client, snapshot };
        endpoint.apply_path_budget(owner, prepared)?;
        let index = self.binding_index(owner).unwrap();
        let now = self.now;
        self.bindings[index].as_mut().unwrap().rebind(prepared, now);
        self.paths.acknowledge(client, snapshot.stamp())?;
        endpoint.fast_path_invalidate_slot(owner.index() as u32);
        Ok(())
    }

    /// The change service: one bounded pass, run by an embedding before it selects output.
    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
    //= reason=PathService marks every client of a path dirty on each trusted decrease and on link MTU, route, source, link or plateau changes. Host::service_changes, run on every native service_egress and MTU-refresh pass and every tun_echo transmit pass, brings each dirty TCP binding (reserved owners included, budget only, no repair) and each Host UDP flow (a coalesced per-flow change slot carrying MMS_S and the payload limit) to the newest snapshot and acknowledges exactly that version; a failing client stays dirty without stopping the others, and stateless leases and every physical submission revalidate against the current version. Dual-family Host tests (two TCP flows plus a UDP flow, held scalar, zero-copy and partial software GSO reservations, a randomized multi-client model), native reservation-race tests and the isolated namespace shared-fanout case, in which a real router PTB quotes only TCP flow A, verify it.
    //# The packetization layers must be notified about decreases in the PMTU. Any packetization layer instance (for example, a TCP connection) that is actively using the path must be notified if the PMTU estimate is decreased.
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=PathService marks every client of a path dirty on each trusted decrease and on link MTU, route, source, link or plateau changes. Host::service_changes, run on every native service_egress and MTU-refresh pass and every tun_echo transmit pass, brings each dirty TCP binding (reserved owners included, budget only, no repair) and each Host UDP flow (a coalesced per-flow change slot carrying MMS_S and the payload limit) to the newest snapshot and acknowledges exactly that version; a failing client stays dirty without stopping the others, and stateless leases and every physical submission revalidate against the current version. Dual-family Host tests (two TCP flows plus a UDP flow, held scalar, zero-copy and partial software GSO reservations, a randomized multi-client model), native reservation-race tests and the isolated namespace shared-fanout case, in which a real router PTB quotes only TCP flow A, verify it.
    //# The packetization layers must be notified about decreases in the PMTU. Any packetization layer instance (for example, a TCP connection) that is actively using the path must be notified if the PMTU estimate is decreased.
    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
    //= reason=A correlated router PTB quoting a Host UDP datagram publishes the decrease to the shared path, and Host::service_changes then applies it to every TCP connection bound to that path (budget only, no repair) on the next native or tun_echo service pass, before any TCP output. Dual-family Host tests and the tun_echo and isolated namespace udp-quoted cases verify it. Sentence continuation is preserved in 1191-060.
    //# Note: even if the Datagram Too Big message contains an Original Datagram Header that refers to a UDP packet, the TCP layer must be notified if any of its connections use the given
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=A correlated router PTB quoting a Host UDP datagram publishes the decrease to the shared path, and Host::service_changes then applies it to every TCP connection bound to that path (budget only, no repair) on the next native or tun_echo service pass, before any TCP output. Dual-family Host tests and the tun_echo and isolated namespace udp-quoted cases verify it.
    //# Note: even if the Packet Too Big message contains an Original Packet Header that refers to a UDP packet, the TCP layer must be notified if any of its connections use the given path.
    #[inline(always)]
    pub fn service_changes(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
    ) -> Result<ServiceReport, Error> {
        self.collect(endpoint)?;
        if !self.reassembly.holds()
            && !self.adjunct.enabled()
            && !self.output_changes_pending()
            && !endpoint.progress_pending()
            && !self.fast_path_egress_needs_sync()
        {
            return Ok(ServiceReport::default());
        }
        self.service_changes_pass(endpoint, now)
    }

    #[inline(never)]
    fn service_changes_pass(&mut self, endpoint: &mut Endpoint, now: Instant) -> Result<ServiceReport, Error> {
        if self.fast_path_egress_needs_sync() {
            self.sync_fast_path_egress(endpoint);
        }
        if self.reassembly.holds() {
            self.expire_reassembly(now);
        }
        if self.adjunct.enabled() {
            self.service_adjunct(now);
        }
        let mut report = ServiceReport::default();
        let mut next = 0;
        while self.unaged.len() != 0 && let Some(index) = self.unaged.next(next) {
            next = index + 1;
            let owner = self.bindings[index].as_ref().and_then(|b| b.owner).unwrap();
            match self.apply_search_aging(endpoint, now, owner) {
                Ok(()) => self.unaged.remove(index),
                Err(error) => report.fail(error),
            }
        }
        self.take_progress(endpoint);
        let mut next = 0;
        while self.unpublished.len() != 0 && let Some(index) = self.unpublished.next(next) {
            next = index + 1;
            let owner = self.bindings[index].as_ref().and_then(|b| b.owner).unwrap();
            match self.publish_results(endpoint, now, owner, &mut report) {
                Ok(()) => self.unpublished.remove(index),
                Err(error) => report.fail(error),
            }
        }
        for _ in 0..self.paths.queued_dirty() {
            let Some(client) = self.paths.take_dirty() else { continue; };
            let served = match self.holders[client.index()] {
                Holder::Binding(index) => {
                    let binding = self.bindings[index].unwrap();
                    debug_assert_eq!(binding.prepared.client, client);
                    match binding.owner {
                        Some(owner) => self.refresh(endpoint, owner).map(|_| true),
                        None => Ok(false),
                    }
                }
                Holder::Flow(slot) => self.udp_service(slot),
                Holder::None => continue,
            };
            match served {
                Ok(true) => report.applied += 1,
                Ok(false) => {}
                Err(error) => report.fail(error),
            }
            if !matches!(served, Ok(true))
                && let Err(error) = self.paths.requeue_dirty(client)
                && error != path::Error::StaleHandle
            {
                return Err(error.into());
            }
        }
        if self.fast_path_egress_needs_sync() {
            self.sync_fast_path_egress(endpoint);
        }
        Ok(report)
    }

    #[inline(always)]
    pub fn output_changes_pending(&self) -> bool {
        self.paths.queued_dirty() != 0 || self.unaged.len() != 0 || self.unpublished.len() != 0
    }

    // Each result is taken exactly once; a stale one publishes nothing.
    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
    //= reason=PathService keeps per-host learned estimates keyed by the path, created on first use with the current route's first hop, and never changes forwarding routes. Host ICMP dispatch derives the estimate from a nonzero Next-Hop MTU or the RFC1191 section 5 plateau below the quoted length, corrected against the Host's shared path estimate, RFC 1191 section 5's current PMTU estimate, never the connection's estimate, requires a correlated quote (for a TCP connection, its four-tuple and an in-window quoted sequence, RFC 5927 section 4.1 as Linux checks it, about the connection's current path; otherwise committed submission evidence of a stateless reply or datagram) and lowers the per-host record only when lower. A correlated TCP report about the connection's current path at or above its proven delivery lowers the record at once (the larger of the Host and TCP estimates) and otherwise restarts its hold. One below proven delivery is deferred whatever the connection's loss-inferred estimate and changes nothing shared (no decrease, hold restart or notification) until the connection applies exactly that report at the quoted data's timeout; Host::service_changes then publishes the larger of the Host estimate and the report's own policy-derived size, so a loss-inferred value never leaks. Cumulative progress past the quoted data refutes it, and released owners, rebound paths and subsumed results publish nothing. Stale or evicted path incarnations are never resurrected or changed. Dual-family Host tests (including legacy IPv4 reports without a Next-Hop MTU, compared with and without prior black-hole loss inference: identical derived size, deferral and publication) and real router PTBs in the isolated namespace gate verify it.
    //# When a Datagram Too Big message is received, the ICMP layer determines a new estimate for the Path MTU (either from a non-zero Next-Hop MTU value in the packet, or using the method described in section 5). If a per-host route for this path does not exist, then one is created (almost as if a per-host ICMP Redirect is being processed; the new route uses the same first-hop router as the current route). If the PMTU estimate associated with the per-host route is higher than the new estimate, then the value in the routing entry is changed.
    fn publish_results(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        owner: ConnectionId,
        report: &mut ServiceReport,
    ) -> Result<(), Error> {
        if live(endpoint.has_unpublished_results(owner))? != Some(true) {
            return Ok(());
        }
        if let Some(Some(result)) = live(endpoint.take_pending_pmtu_applied(owner))?
            && self.publish_applied(now, owner, result)? == Some(path::EstimateChange::Decreased)
        {
            report.decreased += 1;
        }
        if let Some(Some(probe)) = live(endpoint.take_confirmed_probe(owner))?
            && self.publish_confirmed(now, owner, probe)?
                == Some(path::DeliveryConfirmation::Raised)
        {
            report.raised += 1;
        }
        Ok(())
    }

    fn publish_applied(&mut self, now: Instant, owner: ConnectionId, result: ntcp::PendingPmtuApplied) -> Result<Option<path::EstimateChange>, Error> {
        let (binding, origin) = (self.binding(owner)?, result.binding());
        let path = origin.snapshot.path();
        let Some(snapshot) = self.paths.path_snapshot(path).ok().filter(|s| s.status() == PathStatus::Valid) else {
            return Ok(None);
        };
        let mtu = result.host_estimate().max(result.applied_mtu());
        if binding.client != origin.client
            || binding.snapshot.path() != path
            || mtu >= result.report().segment.ip_packet_len
            || snapshot.learned_mtu().is_some_and(|learned| mtu >= learned)
        {
            return Ok(None);
        }
        Ok(Some(self.trusted_decrease(now, path, mtu)?))
    }

    fn publish_confirmed(&mut self, now: Instant, owner: ConnectionId, probe: ntcp::ConfirmedProbe) -> Result<Option<path::DeliveryConfirmation>, Error> {
        let (binding, intent) = (self.binding(owner)?, probe.intent());
        let selected = intent.binding();
        if binding.client != selected.client
            || binding.snapshot.path() != selected.snapshot.path()
            || probe.receipt().ip_packet_len != intent.ip_packet_len()
            || self.paths.path_snapshot(selected.snapshot.path()).is_ok_and(|live| {
                live.discovery_disabled() || live.discovery_revision() != selected.snapshot.discovery_revision()
            })
        {
            return Ok(None);
        }
        match self.paths.confirm_delivery(
            selected.snapshot.path(),
            intent.ip_packet_len(),
            selected.snapshot.negative_revision(),
            intent.selected_at(),
            now,
        ) {
            Ok(outcome) => {
                if outcome == path::DeliveryConfirmation::Raised {
                    self.invalidate_fast_path_egress();
                }
                Ok(Some(outcome))
            }
            Err(path::Error::Invalidated | path::Error::StaleHandle | path::Error::NoRoute | path::Error::SelectionChanged) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    #[inline(always)]
    pub fn collect(&mut self, endpoint: &Endpoint) -> Result<(), Error> {
        if endpoint.reclaimed() == self.reclaimed
            && self.lease_count() == 0
            && !self.has_transport_neighbor_holds
            && !self.ledger.due(self.now)
        {
            return self.check_endpoint(endpoint);
        }
        self.collect_pass(endpoint)
    }

    #[inline(never)]
    fn collect_pass(&mut self, endpoint: &Endpoint) -> Result<(), Error> {
        self.check_endpoint(endpoint)?;
        let reclaimed = endpoint.reclaimed();
        if reclaimed != self.reclaimed {
            if let Some(gone) = endpoint.reclaimed_since(self.reclaimed) {
                for id in gone {
                    #[cfg(test)] { self.collect_visits += 1; }
                    if let Some(index) = self.owner_bindings[id.index()]
                        && self.bindings[index].as_ref().unwrap().owner == Some(id)
                    {
                        self.free_binding(index)?;
                    }
                }
            } else {
                let mut next = 0;
                while let Some(index) = self.live_bindings.next(next) {
                    next = index + 1;
                    #[cfg(test)] { self.collect_visits += 1; }
                    if let Some(id) = self.bindings[index].as_ref().and_then(|b| b.owner)
                        && !endpoint.connection_exists(id)
                    {
                        self.free_binding(index)?;
                    }
                }
            }
        }
        for lease in &mut self.leases {
            if lease.as_ref().is_some_and(|l| endpoint.transmit_attempt_packet(l.attempt).is_none()) {
                self.live_leases -= 1;
                self.paths.release(lease.take().unwrap().prepared.client)?;
            }
        }
        if self.has_transport_neighbor_holds {
            self.cancel_abandoned_neighbor_holds(endpoint);
        }
        self.reclaimed = reclaimed;
        if self.ledger.due(self.now) {
            self.maintain_ledger(endpoint);
        }
        Ok(())
    }

    fn free_binding(&mut self, index: usize) -> Result<(), Error> {
        let binding = self.bindings[index].take().unwrap();
        let owner = binding.owner.unwrap();
        self.live_bindings.remove(index);
        self.free_bindings.push(index);
        for set in [&mut self.unaged, &mut self.unpublished] {
            if set.contains(index) { set.remove(index); }
        }
        debug_assert_eq!(self.owner_bindings[owner.index()], Some(index));
        self.owner_bindings[owner.index()] = None;
        self.holders[binding.prepared.client.index()] = Holder::None;
        self.paths.release(binding.prepared.client)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn expire_submissions(&mut self, now: Instant) {
        self.now = self.now.max(now);
        self.ledger.expire(self.now);
    }

    fn maintain_ledger(&mut self, endpoint: &Endpoint) {
        let mut next = 0;
        while let Some(index) = self.ledger.next_pending(next) {
            next = index + 1;
            if self.ledger.pending(index).unwrap().attempt.is_some_and(|a| endpoint.transmit_attempt_packet(a).is_none()) {
                self.ledger.drop_pending(index);
            }
        }
        self.ledger.expire(self.now);
    }

    #[inline]
    pub fn take_endpoint_progress(&mut self, endpoint: &mut Endpoint) {
        self.take_progress(endpoint);
    }

    #[inline]
    fn take_progress(&mut self, endpoint: &mut Endpoint) {
        if endpoint.progress_pending() {
            self.apply_progress(endpoint);
        }
    }

    #[cold]
    #[inline(never)]
    fn apply_progress(&mut self, endpoint: &mut Endpoint) {
        while let Some(progress) = endpoint.next_managed_progress() {
            if let Some(index) = self.binding_index(progress.owner)
                && progress.unpublished
                && !self.unpublished.contains(index)
            {
                self.unpublished.insert(index);
            }
        }
    }

    fn confirm_neighbor(&mut self, index: usize, sent: Instant, now: Instant) {
        let now = self.now.max(now);
        let binding = self.bindings[index].as_ref().unwrap();
        let snapshot = &binding.prepared.snapshot;
        if binding.moved.is_some_and(|moved| sent <= moved) || snapshot.status() != PathStatus::Valid {
            return;
        }
        if let Some(egress) = &binding.egress
            && let Some(n) = &egress.neighbor
            && now < n.confirm_after
            && self.family_generation(n.ipv6) == Some(n.generation)
        {
            return;
        }
        let Some((link, next_hop)) = snapshot.neighbor() else { return; };
        let updated_after = match next_hop {
            IpAddr::V6(nh) => self.neighbors.confirm_throttled(link, nh, sent, now, self.entropy.as_mut()).ok().flatten(),
            IpAddr::V4(nh) => self.ipv4_neighbors.confirm(link, nh, sent, now, self.entropy.as_mut()).ok().flatten(),
        };
        if let Some(confirm_after) = updated_after
            && let Some(b) = self.bindings[index].as_mut()
            && let Some(e) = b.egress.as_mut()
            && let Some(n) = e.neighbor.as_mut()
        {
            n.confirm_after = confirm_after;
        }
    }

    fn reserve_attempt(&mut self, endpoint: &Endpoint, owner: Owner, attempt: TransmitAttempt) -> Result<usize, Error> {
        let index = self.ledger.admit(owner)?;
        match self.ledger.reserve(index, attempt) {
            Err(Error::Capacity) => { self.maintain_ledger(endpoint); self.ledger.reserve(index, attempt) }
            result => result,
        }
    }

    /// Decode an unfragmented ingress frame and verify local ownership on the arrival link.
    pub fn decode_ingress<'a>(&self, context: IngressContext, frame: &'a [u8]) -> Result<IngressPacket<'a>, Error> {
        let packet = self.parse_ingress(context, frame)?;
        self.owned_on_link(context, packet.ip.destination)?;
        Ok(packet)
    }
    fn owned_on_link(&self, context: IngressContext, destination: IpAddr) -> Result<(), Error> {
        let local = LocalDestination { link: context.link, address: destination, revision: self.paths.revision() };
        if self.local.get() == Some(local) {
            debug_assert!(self.local_on_link(context.link, destination).is_ok());
            return Ok(());
        }
        self.local_on_link(context.link, destination)?;
        self.local.set(Some(local));
        Ok(())
    }
    pub(crate) fn local_on_link(&self, link: LinkId, destination: IpAddr) -> Result<path::SourceId, Error> {
        let zone = matches!(destination, IpAddr::V6(v) if v.is_unicast_link_local()).then_some(link);
        Ok(self.paths.local_source(ScopedAddress::new(destination, zone)?, link)?)
    }
    fn owned_in_context(&self, context: IngressContext, destination: IpAddr) -> Result<(), Error> {
        if matches!(destination, IpAddr::V6(v) if v.is_unicast_link_local()) {
            return self.owned_on_link(context, destination);
        }
        let revision = self.paths.revision();
        if let Some(local) = self.local.get() && local.address == destination && local.revision == revision {
            debug_assert!(self.local_on_link(local.link, destination).is_ok());
            return Ok(());
        }
        let addr = ScopedAddress::new(destination, None)?;
        let Some(port) = self.ports.iter().flatten().find(|p| self.paths.local_source(addr, p.link).is_ok()) else {
            return Err(path::Error::NoRoute.into());
        };
        self.local.set(Some(LocalDestination { link: port.link, address: destination, revision }));
        Ok(())
    }
    fn parse_ingress<'a>(&self, context: IngressContext, frame: &'a [u8]) -> Result<IngressPacket<'a>, Error> {
        self.parse_ingress_limited(context, frame, None, false)
    }
    fn parse_ingress_limited<'a>(
        &self,
        context: IngressContext,
        frame: &'a [u8],
        reassembled: Option<usize>,
        received: bool,
    ) -> Result<IngressPacket<'a>, Error> {
        let caps = self.port(context.link)?.receive;
        if frame.len() > reassembled.unwrap_or(caps.max_ip_packet) {
            return Err(Error::Unsupported);
        }
        match frame.first().ok_or(ntcp_ip::Error::Truncated)? >> 4 {
            4 => {
                let sr = caps.ipv4.source_routes().ok_or(Error::Unsupported)?;
                let p = if received { ntcp_ip::parse_received(frame, sr)? } else { ntcp_ip::parse(frame, sr)? };
                Ok(IngressPacket { ip: p.ip, traffic_class: p.traffic_class, protocol: p.protocol, options: p.ipv4_options, payload: p.payload })
            }
            6 if caps.ipv6 != Ipv6Receive::Disabled => {
                let p = ntcp_ip6::parse(frame)?;
                let ok = match caps.ipv6 {
                    Ipv6Receive::BaseHeader => p.base_layout(),
                    Ipv6Receive::Extensions => ingress::processed_upper_layer(p.protocol),
                    Ipv6Receive::Disabled => false,
                };
                if !ok {
                    return Err(ntcp_ip::Error::ExtensionsUnsupported.into());
                }
                Ok(IngressPacket { ip: p.ip, traffic_class: p.traffic_class, protocol: p.protocol, options: Ipv4Options::default(), payload: p.payload })
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// Receive, process, and dispatch one physical packet arriving by link-layer unicast.
    #[allow(clippy::too_many_arguments)]
    pub fn input_ip(
        &mut self,
        endpoint: &mut Endpoint,
        context: IngressContext,
        now: Instant,
        frame: &[u8],
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
        timestamp: Option<u32>,
    ) -> Result<ntcp::InputDisposition, Error> {
        self.check_endpoint(endpoint)?;
        if let Some(processed) = self.try_receive_plain_ipv6_processed(
            context, now, frame, false, metadata.tcp_segment_size.is_some(),
        )? {
            return self.input_datagram(endpoint, now, processed, metadata, outgoing_dscp);
        }
        let mut completed = core::mem::take(&mut self.completed);
        let result = match self.receive(context, now, frame, false, &mut completed) {
            Ok(Received::Datagram(dgram)) => match self.process_clock(dgram, ingress::Clock::Asserted(timestamp)) {
                Ok(Some(processed)) => self.input_datagram(endpoint, now, processed, metadata, outgoing_dscp),
                Ok(None) => {
                    self.maybe_queue_ipv4_timestamp_overflow(dgram.context(), now, dgram.bytes(), dgram.link_multicast());
                    self.drops.record(ntcp::DropReason::IpInhdr, now, frame.len(), || ntcp::DropSubject::of_ip_packet(frame));
                    Ok(ntcp::InputDisposition::Dropped)
                }
                Err(e) => Err(e),
            },
            Ok(Received::Held | Received::Neighbor | Received::Redirect(_)) => Ok(ntcp::InputDisposition::Processed),
            Ok(Received::Discarded) => Ok(ntcp::InputDisposition::Dropped),
            Err(e) => Err(e),
        };
        self.completed = completed;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn input_transport(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        processed: &Processed<'_>,
        packet: &IngressPacket,
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
        frame: &mut Option<ntcp::RxFrame>,
    ) -> Result<ntcp::InputDisposition, Error> {
        let context = processed.context();
        self.owned_on_link(context, packet.ip.destination)?;
        if metadata.tcp_segment_size.is_some() && !self.port(context.link)?.receive.gro {
            return Err(Error::Unsupported);
        }
        if packet.protocol == ntcp_ip::PROTOCOL_UDP && metadata.tcp_segment_size.is_none() {
            return Ok(self.input_udp(endpoint, now, processed, packet));
        }
        if packet.protocol == ntcp_ip::PROTOCOL_TCP {
            return self.input_tcp(endpoint, now, context, packet.ip, packet.traffic_class, Some(&packet.options), packet.payload, metadata, outgoing_dscp, frame);
        }
        let (ip, protocol) = (packet.ip, packet.protocol);
        self.drops.record_error(ntcp::DropReason::IpNoproto, now, packet.payload.len(), || ntcp::DropSubject::Ip {
            source: ip.source,
            destination: ip.destination,
            protocol,
        });
        let kind = match ip.destination {
            IpAddr::V4(_) => Some(ntcp_icmp::ErrorMessage::ProtocolUnreachable),
            IpAddr::V6(_) => (processed.bytes().get(6) == Some(&protocol))
                .then_some(ntcp_icmp::ErrorMessage::Ipv6ParameterProblem { code: 1, pointer: 6 }),
        };
        if let Some(kind) = kind {
            self.queue_unreachable(now, processed, kind);
        }
        Err(Error::Unsupported)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn input_tcp(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        context: IngressContext,
        ip: ntcp::IpMetadata,
        traffic_class: u8,
        options: Option<&ntcp::Ipv4Options>,
        payload: &[u8],
        metadata: RxPacketMetadata,
        outgoing_dscp: u8,
        frame: &mut Option<ntcp::RxFrame>,
    ) -> Result<ntcp::InputDisposition, Error> {
        self.make_binding_room(endpoint)?;
        let disp = endpoint.input_backed_with_path_provider(
            now, context.link, ip, traffic_class, options, payload, frame, metadata, outgoing_dscp, self,
        )?;
        self.take_progress(endpoint);
        Ok(disp)
    }

    #[inline]
    fn make_binding_room(&mut self, endpoint: &Endpoint) -> Result<(), Error> {
        if self.free_bindings.is_empty() {
            return self.collect_binding_room(endpoint);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn collect_binding_room(&mut self, endpoint: &Endpoint) -> Result<(), Error> {
        self.collect(endpoint)
    }

    /// Single ICMP classification and dispatch entrypoint.
    pub fn input_icmp(
        &mut self,
        endpoint: &mut Endpoint,
        context: IngressContext,
        now: Instant,
        frame: &[u8],
        timestamps: Option<&mut dyn ntcp::Ipv4TimestampProvider>,
    ) -> Result<IcmpDispatch, Error> {
        let datagram = Envelope::physical(context, frame.len(), false).datagram(frame).ok_or(Error::Obsolete)?;
        let clock = timestamps.map_or(ingress::Clock::Asserted(None), ingress::Clock::Provider);
        let processed = match self.process_clock(datagram, clock) {
            Ok(Some(processed)) => processed,
            Ok(None) => {
                if frame.first().is_some_and(|b| b >> 4 == 4) {
                    self.count_header_error(frame, ntcp_ip::Error::Options);
                    self.maybe_queue_ipv4_timestamp_overflow(context, now, frame, false);
                }
                return Err(ntcp_ip::Error::Options.into());
            }
            Err(err) => {
                if let Error::Codec(e) = err && frame.first().is_some_and(|b| b >> 4 == 4) {
                    let sr = self.port(context.link).ok().and_then(|p| p.receive.ipv4.source_routes()).unwrap_or(false);
                    self.on_ipv4_header_error(context, now, frame, false, sr, e);
                }
                return Err(err);
            }
        };
        self.input_icmp_datagram(endpoint, now, processed)
    }

    /// Replay a deferred ICMP report once its owner reservation clears.
    pub fn replay_icmp(&mut self, endpoint: &mut Endpoint, deferred: DeferredIcmp, now: Instant) -> Result<IcmpDispatch, Error> {
        self.check_endpoint(endpoint)?;
        if deferred.context.context() != self.paths.context() {
            return Err(Error::InvalidContext);
        }
        self.now = self.now.max(now);
        let dispatch = self.tcp_report(endpoint, now, deferred)?;
        self.sync_fast_path_egress(endpoint);
        self.record_icmp_outcome(now, &dispatch, &[]);
        Ok(dispatch)
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=The Host dispatcher notifies the specific correlated sender while processing the report: TCP consumes PmtuFeedback drop advice and a Host UDP flow receives UdpEvent::PacketTooBig, whether or not the estimate changes. Path-level change notification is separate: a shared decrease marks the path's clients dirty, and Host::service_changes then brings every other user to the new budget (TCP budget application, the UDP flow change slot) on the next service pass. Dual-family TUN tests consume the UDP event immediately and observe the TCP flow adopt the shared decrease after the next service pass.
    //# It is important to understand that the notification of the packetization
    //# layer instances using the path about the change in the PMTU is distinct from
    //# the notification of a specific instance that a packet has been dropped. The
    //# latter should be done as soon as practical (i.e., asynchronously from the
    //# point of view of the packetization layer instance), while the former may be
    //# delayed until a packetization layer instance wants to create a packet.
    //= https://www.rfc-editor.org/rfc/rfc6633#section-3
    //# A host MUST NOT send ICMP Source Quench messages. If a Source Quench
    //# message is received, the IP layer MAY silently discard it.
    //= https://www.rfc-editor.org/rfc/rfc8085#section-5.2
    //# Applications SHOULD appropriately validate the payload of ICMP messages
    //# to ensure these are received in response to transmitted traffic (i.e., a
    //# reported error condition that corresponds to a UDP datagram actually sent
    //# by the application).
    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
    //# An incoming Parameter Problem message MUST be passed to the transport
    //# layer, and it MAY be reported to the user.

    //= https://www.rfc-editor.org/rfc/rfc5927#section-5.2
    //= reason=Informational policy: Host::dispatch_icmp and Host::tcp_report isolate non-PTB ICMPv4 and ICMPv6 errors strictly to the single correlated TCP connection (published: None), without extrapolating network errors across sibling connections to the same peer, while shared PathService caching remains limited to validated Path MTU feedback.
    //# Additionally, they do not extrapolate ICMP errors across TCP connections. This policy is based on the premise that TCP should be as robust as possible. Aborting the connection would be to ignore the valuable feature of the Internet -- that for many internal failures, it reconstructs its function without any disruption of the endpoints [RFC0816].

    //= https://www.rfc-editor.org/rfc/rfc5927#section-6.2
    //= reason=Informational policy (aligned with RFC 6633 / RFC 9293 MUST-55): Host::dispatch_icmp discards ICMPv4 Source Quench messages at admission before touching transport or congestion state.
    //# Based on this reasoning, a large number of implementations completely ignore ICMPv4 Source Quench messages meant for TCP connections. This behavior has been implemented in, at least, Linux [Linux] since 2004, and in FreeBSD [FreeBSD], NetBSD [NetBSD], and OpenBSD [OpenBSD] since 2005. However, it must be noted that this behavior violates the requirement in [RFC1122] to react to ICMPv4 Source Quench messages by slowing transmission on the connection.
    fn dispatch_icmp(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        context: IngressContext,
        packet: &IngressPacket,
    ) -> Result<IcmpDispatch, Error> {
        use IcmpDispatch::Completed;
        use IcmpOutcome::Discarded;
        self.owned_in_context(context, packet.ip.destination)?;
        let feedback = icmp_feedback(packet)?;
        if feedback.kind == FeedbackKind::SourceQuench {
            return Ok(Completed(Discarded(IcmpDiscard::SourceQuench)));
        }
        self.now = self.now.max(now);
        let quote = feedback.quoted;
        let key = quote_key(&quote);
        let ptb = feedback.kind == FeedbackKind::PacketTooBig;
        let candidate = feedback.candidate_mtu;
        let scoped = matches!(quote.ip.source, IpAddr::V6(v) if v.is_unicast_link_local());
        let zone = scoped.then_some(context.link);
        let ipv4 = quote.ip.source.is_ipv4();
        if let Some(tcp) = self.tcp_quote_with_candidate(endpoint, &key, zone, ptb.then_some(candidate.unwrap_or(0))) {
            let Ok((owner, segment, path)) = tcp else {
                return Ok(Completed(Discarded(IcmpDiscard::OutOfWindow)));
            };
            if !self.quote_authorized(path, packet.payload) {
                return Ok(Completed(Discarded(IcmpDiscard::Uncorrelated)));
            }
            let kind = if ptb {
                CorrelatedKind::PacketTooBig { quoted_packet_len: key.packet_len, candidate }
            } else {
                //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
                //# This applies to ICMPv6 in addition to IPv4 ICMP.
                let Some(err) = feedback.ipv4_network_error().or_else(|| feedback.ipv6_network_error()) else {
                    return Ok(Completed(Discarded(IcmpDiscard::Implausible)));
                };
                CorrelatedKind::NetworkError(err)
            };
            return self.tcp_report(
                endpoint,
                now,
                DeferredIcmp { context, owner, report: Correlated { segment, path: Some(path), ipv4, kind } },
            );
        }
        let exact = self.ledger.correlate_in(now, &key, zone);
        let mut dropped = (exact.matches != 0).then_some(key.packet_len);
        let mut correlation = exact;
        //= https://www.rfc-editor.org/rfc/rfc1191#section-5
        //# If the Total Length field returned is
        //# not less than the current PMTU estimate, it must be reduced by
        //# 4 times the value of the returned Header Length field.
        if ptb
            && ipv4
            && candidate.is_none()
            && let Some(packet_len) = key.packet_len.checked_sub(key.header_len).filter(|l| *l >= key.header_len + 20)
        {
            let corrected = self.ledger.correlate_in(now, &QuoteKey { packet_len, ..key }, zone);
            if corrected.matches != 0 {
                dropped = Some(dropped.map_or(packet_len, |l| l.min(packet_len)));
            }
            correlation = correlation.either(corrected);
        }
        let Some(dropped) = dropped else {
            if let Some(outcome) = self.adjunct_error(now, context.link, packet.payload, &feedback)? {
                return Ok(Completed(IcmpOutcome::Probe(outcome)));
            }
            return Ok(Completed(Discarded(IcmpDiscard::Uncorrelated)));
        };
        if [correlation.path, correlation.owner.map(|r| r.evidence.path)]
            .into_iter()
            .flatten()
            .any(|p| !self.quote_authorized(p, packet.payload))
        {
            return Ok(Completed(Discarded(IcmpDiscard::Uncorrelated)));
        }
        if scoped && correlation.owner.is_none_or(|r| r.evidence.link != context.link) {
            return Ok(Completed(Discarded(IcmpDiscard::LinkScope)));
        }
        let error = if ptb {
            None
        } else {
            let Some(err) = feedback.ipv4_network_error().or_else(|| feedback.ipv6_network_error()) else {
                return Ok(Completed(Discarded(IcmpDiscard::Implausible)));
            };
            Some(err)
        };
        let Some(record) = correlation.owner else {
            if let (true, Some(path), false) = (ptb, correlation.path, key.protocol == ntcp_icmp::PROTOCOL_TCP)
                && let Some(mtu) = report_mtu(ipv4, dropped, candidate)
            {
                let published = self.publish(now, path, ipv4, quoted(&key), dropped, candidate, None)?;
                return Ok(Completed(IcmpOutcome::Advice {
                    owner: None,
                    advice: Advice::PacketTooBig { mtu, dropped_len: dropped },
                    published,
                }));
            }
            return Ok(Completed(Discarded(IcmpDiscard::Ambiguous)));
        };
        let ev = record.evidence;
        let advice = match error {
            Some(err) => Advice::NetworkError(err),
            None => {
                let Some(mtu) = report_mtu(ipv4, ev.packet_len, candidate) else {
                    return Ok(Completed(Discarded(IcmpDiscard::Implausible)));
                };
                Advice::PacketTooBig { mtu, dropped_len: ev.packet_len }
            }
        };
        let published = match (error, correlation.path) {
            (None, Some(path)) => self.publish(now, path, ipv4, quoted(&key), ev.packet_len, candidate, None)?,
            _ => None,
        };
        if let Selector::Udp { destination_port, .. }
        | Selector::UdpFirstFragment { destination_port, .. }
        | Selector::Fragment { logical_ports: (_, destination_port), .. } = ev.transport
        {
            let remote = core::net::SocketAddr::new(ev.destination, destination_port);
            self.udp_advise(
                ev.owner,
                match advice {
                    Advice::PacketTooBig { mtu, dropped_len } => UdpEvent::PacketTooBig { remote, mtu, dropped_len },
                    Advice::NetworkError(error) => UdpEvent::NetworkError { remote, error },
                },
            );
        }
        Ok(Completed(IcmpOutcome::Advice { owner: Some(ev.owner), advice, published }))
    }

    pub(crate) fn tcp_quote(
        &self,
        endpoint: &Endpoint,
        key: &QuoteKey,
        zone: Option<LinkId>,
    ) -> Option<Result<(ConnectionId, CorrelatedSegment, path::PathId), OutOfWindow>> {
        self.tcp_quote_with_candidate(endpoint, key, zone, None)
    }

    fn tcp_quote_with_candidate(
        &self,
        endpoint: &Endpoint,
        key: &QuoteKey,
        zone: Option<LinkId>,
        candidate_mtu: Option<u32>,
    ) -> Option<Result<(ConnectionId, CorrelatedSegment, path::PathId), OutOfWindow>> {
        let QuotedSelector::Tcp { source_port, destination_port, sequence } = key.transport else {
            return None;
        };
        if key.protocol != ntcp_icmp::PROTOCOL_TCP {
            return None;
        }
        let tuple = ntcp::ScopedTuple::new(
            ntcp::Tuple {
                local: core::net::SocketAddr::new(key.source, source_port),
                remote: core::net::SocketAddr::new(key.destination, destination_port),
            },
            zone,
        )?;
        let (owner, seg) = endpoint.quoted_segment_with_candidate(
            tuple,
            sequence,
            key.packet_len,
            u16::try_from(key.header_len).ok()?,
            candidate_mtu,
            |owner| {
                self.binding(owner)
                    .ok()
                    .and_then(|b| self.paths.path_snapshot(b.snapshot.path()).ok()?.pmtu_estimate().ok())
            },
        )?;
        let path = self.binding(owner).ok()?.snapshot.path();
        Some(seg.map(|s| (owner, s, path)).ok_or(OutOfWindow))
    }

    fn tcp_report(&mut self, endpoint: &mut Endpoint, now: Instant, deferred: DeferredIcmp) -> Result<IcmpDispatch, Error> {
        use IcmpDispatch::Completed;
        use IcmpOutcome::Discarded;
        let (id, report) = (deferred.owner, deferred.report);
        if !endpoint.connection_exists(id) {
            return Ok(Completed(Discarded(IcmpDiscard::Stale)));
        }
        if endpoint.is_output_reserved(id) {
            return Ok(IcmpDispatch::Deferred(deferred));
        }
        let (segment, ipv4) = (report.segment, report.ipv4);
        let (quoted_packet_len, candidate) = match report.kind {
            CorrelatedKind::PacketTooBig { quoted_packet_len, candidate } => (quoted_packet_len, candidate),
            CorrelatedKind::NetworkError(error) => {
                let Some(accepted) = live(endpoint.correlated_network_error(now, id, segment, error))? else {
                    return Ok(Completed(Discarded(IcmpDiscard::Stale)));
                };
                return Ok(Completed(IcmpOutcome::Tcp {
                    owner: id,
                    report: TcpReport::NetworkError { error, accepted },
                    published: None,
                }));
            }
        };
        let quoted = (quoted_packet_len, u32::from(segment.ip_header_len));
        let current = report.path.filter(|p| {
            self.binding(id).is_ok_and(|b| b.snapshot.path() == *p)
                && self.paths.path_snapshot(*p).is_ok_and(|s| s.status() == PathStatus::Valid)
        });
        let path_estimate = current.and_then(|p| self.paths.path_snapshot(p).ok()?.pmtu_estimate().ok());
        let rep = CorrelatedPmtu {
            segment,
            quoted_packet_len,
            candidate_mtu: candidate.unwrap_or(0),
            current_path: current.is_some(),
            path_estimate,
        };
        let estimate = current.and_then(|p| self.host_estimate(p, ipv4, quoted, segment.ip_packet_len, candidate));
        let fb = match estimate {
            Some(est) => endpoint.correlated_pmtu_feedback_with_estimate(now, id, rep, est),
            None => endpoint.correlated_pmtu_feedback(now, id, rep),
        };
        let Some(outcome) = live(fb)? else {
            return Ok(Completed(Discarded(IcmpDiscard::Stale)));
        };
        let published = match (outcome.feedback, outcome.derived_mtu, current) {
            (PmtuFeedback::Decreased { .. } | PmtuFeedback::Unchanged, Some(derived), Some(path)) => {
                self.publish(now, path, ipv4, quoted, segment.ip_packet_len, candidate, Some(derived))?
            }
            _ => None,
        };
        Ok(Completed(IcmpOutcome::Tcp {
            owner: id,
            report: TcpReport::PacketTooBig(outcome.feedback),
            published,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn publish(
        &mut self,
        now: Instant,
        path: path::PathId,
        ipv4: bool,
        quoted: (u32, u32),
        dropped: u32,
        candidate: Option<u32>,
        derived: Option<u32>,
    ) -> Result<Option<path::EstimateChange>, Error> {
        let Some(mtu) = self.host_estimate(path, ipv4, quoted, dropped, candidate) else {
            return Ok(None);
        };
        debug_assert!(candidate.is_none() || derived.is_none_or(|d| d == mtu));
        let mtu = derived.map_or(mtu, |d| d.max(mtu));
        if mtu >= dropped {
            return Ok(None);
        }
        Ok(Some(self.trusted_decrease(now, path, mtu)?))
    }

    fn host_estimate(&self, path: path::PathId, ipv4: bool, (quoted_len, header_len): (u32, u32), dropped: u32, candidate: Option<u32>) -> Option<u32> {
        let snap = self.paths.path_snapshot(path).ok().filter(|s| s.status() == PathStatus::Valid)?;
        match (candidate, ipv4) {
            (None, true) => snap.ipv4_plateaus()?.legacy_fallback(snap.pmtu_estimate().ok()?, quoted_len, header_len, dropped).ok(),
            _ => report_mtu(ipv4, dropped, candidate).flatten(),
        }
    }

    /// Prepare an immediate scalar submission on a connection's live route.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_connected_submission<'a>(
        &'a mut self,
        endpoint: &'a mut Endpoint,
        attempt: TransmitAttempt,
        now: Instant,
        frame: &[u8],
        shared_payload_len: usize,
        resolve: bool,
    ) -> Result<Option<ConnectedSubmission<'a>>, EndpointError> {
        if self.check_endpoint(endpoint).is_err() {
            return Ok(None);
        }
        let Some(packet) = endpoint.transmit_attempt_packet_ref(attempt) else { return Ok(None); };
        let Some(owner) = packet.connection else { return Ok(None); };
        if !packet.ipv4_options.is_empty() {
            return Ok(None);
        }
        let Some(total_len) = frame.len().checked_add(shared_payload_len) else { return Ok(None); };
        let probe = endpoint.transmit_discovery_intent(attempt);
        let mut address = resolve.then_some([0; 6]);
        let Some((binding, needs_confirmation)) = self.connected_frame::<false>(
            owner,
            &packet.ip,
            packet.dscp,
            address.as_mut(),
            now,
            |route| endpoint.managed_route_matches(owner, route),
            |snapshot| frame_fits(snapshot, packet.ip.source.is_ipv4(), frame, total_len, probe),
        ) else {
            return Ok(None);
        };
        if let Some(rec) = self.bindings[binding].as_mut() {
            rec.hop_limit = packet.hop_limit;
            rec.ecn = packet.ecn;
        }
        if resolve {
            self.confirm_connected(binding, needs_confirmation, now, endpoint.take_neighbor_confirmation(owner));
        }
        let context = EgressContext::for_path(attempt, &self.bindings[binding].as_ref().unwrap().prepared);
        let Some(permit) = endpoint.prepare_transmit_submission(now, attempt)? else { return Ok(None); };
        self.now = self.now.max(now);
        Ok(Some(ConnectedSubmission {
            permit,
            context,
            address,
            receipt: ntcp::PhysicalReceipt { ip_packet_len: total_len as u32, dont_fragment: unfragmentable(frame) },
        }))
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn connected_frame<const LIVE: bool>(
        &mut self,
        owner: ConnectionId,
        ip: &IpMetadata,
        dscp: u8,
        destination: Option<&mut [u8; 6]>,
        now: Instant,
        matches: impl FnOnce(&ManagedRoute) -> bool,
        fits: impl FnOnce(&PathSnapshot) -> bool,
    ) -> Option<(usize, bool)> {
        let index = self.binding_index(owner)?;
        let binding = self.bindings[index].as_ref().unwrap();
        let Some(egress) = binding.egress.as_ref().filter(|e| e.revision == self.paths.revision()) else {
            return self.checked_frame::<LIVE>(index, ip, dscp, destination, now, matches, fits);
        };
        let snapshot = &binding.prepared.snapshot;
        let _ = matches;
        let on_route = || {
            let dst = binding.dst.as_ref().unwrap();
            ip.destination == dst.route.forwarding_destination && packet_on_path(snapshot, *ip, dscp)
        };
        debug_assert!(!LIVE || on_route());
        if (!LIVE && !on_route()) || !fits(snapshot) {
            return None;
        }
        let Some(destination) = destination else {
            return Some((index, false));
        };
        if let Some(n) = &egress.neighbor && self.family_generation(n.ipv6) == Some(n.generation) {
            *destination = n.mac;
            return Some((index, now >= n.confirm_after));
        }
        if binding.neighbor.is_none() {
            return Some((index, self.cached_ipv4_output(snapshot, now, destination)?));
        }
        Some((index, self.connected_address(index, now, destination)?))
    }

    fn connected_address(&mut self, index: usize, now: Instant, destination: &mut [u8; 6]) -> Option<bool> {
        let binding = self.bindings[index].as_ref().unwrap();
        let snapshot = &binding.prepared.snapshot;
        let (link, via) = snapshot.neighbor()?;
        let Some(mac) = self.connected_mapping(binding.neighbor, link, via, snapshot.stamp()) else {
            return self.cached_ipv4_output(snapshot, now, destination);
        };
        let generation = self.neighbor_generation(via);
        let confirm_after = match via {
            IpAddr::V6(v6) => self.neighbors.confirm_after(link, v6).unwrap_or(0),
            IpAddr::V4(v4) => self.ipv4_neighbors.own_confirm_after(link, v4).unwrap_or(0),
        };
        if let Some(egress) = &mut self.bindings[index].as_mut().unwrap().egress {
            egress.neighbor = generation.map(|g| EgressNeighbor { generation: g, ipv6: via.is_ipv6(), mac, confirm_after });
        }
        *destination = mac;
        Some(now >= confirm_after)
    }

    #[inline(never)]
    fn cached_ipv4_output(&self, snapshot: &PathSnapshot, now: Instant, destination: &mut [u8; 6]) -> Option<bool> {
        let (link, IpAddr::V4(via)) = snapshot.neighbor()? else { return None; };
        self.ipv4_neighbors.table().cached_output_into(link, via, now, destination)
    }

    fn confirm_connected(&mut self, index: usize, needs_confirmation: bool, now: Instant, progress: Option<Instant>) {
        if let Some(sent) = progress && self.connected_confirmation_needed(needs_confirmation, now) {
            self.confirm_neighbor(index, sent, now);
        }
    }

    fn connected_confirmation_needed(&self, needs_confirmation: bool, now: Instant) -> bool {
        needs_confirmation || self.now > now
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn checked_frame<const LIVE: bool>(
        &mut self,
        index: usize,
        ip: &IpMetadata,
        dscp: u8,
        destination: Option<&mut [u8; 6]>,
        now: Instant,
        matches: impl FnOnce(&ManagedRoute) -> bool,
        fits: impl FnOnce(&PathSnapshot) -> bool,
    ) -> Option<(usize, bool)> {
        let binding = self.bindings[index].as_ref().unwrap();
        let dst = self.held_matching_dst(binding, matches)?;
        let snapshot = &binding.prepared.snapshot;
        let on_route = || ip.destination == dst.route.forwarding_destination && packet_on_path(snapshot, *ip, dscp);
        debug_assert!(!LIVE || on_route());
        if (!LIVE && !on_route()) || !fits(snapshot) {
            return None;
        }
        self.bindings[index].as_mut().unwrap().egress = Some(Egress { revision: self.paths.revision(), neighbor: None });
        let Some(destination) = destination else { return Some((index, false)); };
        Some((index, self.connected_address(index, now, destination)?))
    }

    /// Encapsulate and offer a preflighted TCP segment on a live connected route.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_fresh_tcp(
        &mut self,
        selected: &mut ntcp::FreshTransmit<'_>,
        now: Instant,
        link_header: usize,
        minimum: usize,
        resolve: bool,
        submit: impl FnOnce(&ntcp::TxPacket<'_>) -> BackendOutcome,
    ) -> Option<FreshSubmission> {
        if selected.managed_context() != Some(self.paths.context()) || (resolve && link_header < 14) {
            return None;
        }
        let owner = selected.owner();
        let (header, prefix) = selected.plain_encapsulation()?;
        let space = prefix.get_mut(link_header..)?;
        let ipv4 = header.ip().source.is_ipv4();
        let encoded = if ipv4 {
            ntcp_ip::write_connected_header(space, header).ok()?
        } else {
            ntcp_ip6::write_plain_tcp_header(space, header.fields(), header.tcp_len()).ok()?
        };
        if encoded != space.len() {
            return None;
        }
        let len = encoded + header.tcp_len();
        debug_assert!(len > 0);
        let destination = resolve.then(|| prefix.first_chunk_mut::<6>()).flatten();
        let (hop_limit, ecn) = (header.hop_limit(), header.ecn());
        let (index, needs_confirmation) = self.connected_frame::<true>(
            owner,
            header.ip(),
            header.dscp(),
            destination,
            now,
            |route| header.matches_route(route),
            |s| len <= s.non_probe_packet_limit() as usize && (!ipv4 || !s.clears_dont_fragment()),
        )?;
        if let Some(rec) = self.bindings[index].as_mut() {
            rec.hop_limit = hop_limit;
            rec.ecn = ecn;
        }
        if resolve
            && let Some(sent) = selected.take_neighbor_confirmation_if(self.connected_confirmation_needed(needs_confirmation, now))
        {
            self.confirm_neighbor(index, sent, now);
        }
        let receipt = ntcp::PhysicalReceipt { ip_packet_len: len as u32, dont_fragment: true };
        let outcome = selected.with_tx_packet(minimum, submit)?;
        self.now = self.now.max(now);
        Some(match outcome {
            BackendOutcome::Submitted => FreshSubmission::Submitted(receipt),
            outcome => FreshSubmission::Retained {
                context: EgressContext::for_path(selected.attempt(), &self.bindings[index].as_ref().unwrap().prepared),
                receipt,
                outcome,
            },
        })
    }

    /// Encapsulate and validate a synchronous TCP GSO aggregate on a live connected route.
    #[allow(clippy::too_many_arguments)]
    pub fn encapsulate_connected_tcp_gso(
        &mut self,
        now: Instant,
        descriptor: TcpGsoDescriptor,
        prefix: &mut [u8],
        link_header: usize,
        resolve: bool,
        matches_route: impl FnOnce(&ManagedRoute) -> bool,
        take_confirmation: impl FnOnce(bool) -> Option<Instant>,
    ) -> Option<ConnectedGsoGrant> {
        if (resolve && link_header < 14)
            || !(20..=60).contains(&descriptor.tcp_header_len)
            || !descriptor.tcp_header_len.is_multiple_of(4)
            || descriptor.segment_payload_len == 0
            || descriptor.aggregate_tcp_len <= descriptor.tcp_header_len
        {
            return None;
        }
        let space = prefix.get_mut(link_header..)?;
        let ipv4 = descriptor.header.ip.source.is_ipv4();
        let ip_header_len = write_tcp_gso_ip_header(space, descriptor.header, descriptor.aggregate_tcp_len).ok()?;
        if ip_header_len != space.len() {
            return None;
        }
        let seg_len = ip_header_len.checked_add(descriptor.tcp_header_len)?.checked_add(descriptor.segment_payload_len)?;
        debug_assert!(seg_len > 0);
        let seg_u32 = u32::try_from(seg_len).ok()?;
        let destination = resolve.then(|| prefix.first_chunk_mut::<6>()).flatten();
        let (index, needs_confirmation) = self.connected_frame::<true>(
            descriptor.owner,
            &descriptor.header.ip,
            descriptor.header.dscp,
            destination,
            now,
            matches_route,
            |s| seg_len <= s.non_probe_packet_limit() as usize && (!ipv4 || !s.clears_dont_fragment()),
        )?;
        if let Some(rec) = self.bindings[index].as_mut() {
            rec.hop_limit = descriptor.header.hop_limit;
            rec.ecn = descriptor.header.ecn;
        }
        if resolve && let Some(sent) = take_confirmation(self.connected_confirmation_needed(needs_confirmation, now)) {
            self.confirm_neighbor(index, sent, now);
        }
        self.now = self.now.max(now);
        Some(ConnectedGsoGrant {
            segment_ip_len: seg_u32,
            ip_header_len,
            receipt: ntcp::PhysicalReceipt { ip_packet_len: seg_u32, dont_fragment: true },
        })
    }

    pub fn egress_context(&mut self, endpoint: &mut Endpoint, attempt: TransmitAttempt) -> Result<EgressContext, Error> {
        self.grant_egress(endpoint, attempt).map(|(ctx, _)| ctx)
    }

    pub fn ethernet_egress_context(&mut self, endpoint: &mut Endpoint, attempt: TransmitAttempt, now: Instant) -> Result<(EgressContext, Option<[u8; 6]>), Error> {
        let (context, binding) = self.grant_egress(endpoint, attempt)?;
        let neighbor = binding.and_then(|i| self.bindings[i].as_ref().unwrap().neighbor);
        let address = context.neighbor_address().and_then(|via| self.egress_address(context.link, via, context.stamp, neighbor, now));
        Ok((context, address))
    }

    fn egress_address(&self, link: LinkId, next_hop: IpAddr, stamp: path::ChangeStamp, neighbor: Option<NeighborDst>, now: Instant) -> Option<[u8; 6]> {
        self.connected_mapping(neighbor, link, next_hop, stamp).or_else(|| {
            let IpAddr::V4(via) = next_hop else { return None; };
            self.ipv4_neighbors.table().cached_resolution(link, via, now)
        })
    }

    fn grant_egress(&mut self, endpoint: &mut Endpoint, attempt: TransmitAttempt) -> Result<(EgressContext, Option<usize>), Error> {
        self.check_endpoint(endpoint)?;
        let packet = endpoint.transmit_attempt_packet_ref(attempt).ok_or(Error::Obsolete)?;
        let destination = wire_destination(packet);
        let (ip, dscp, hop_limit, ecn, owner) = (packet.ip, packet.dscp, packet.hop_limit, packet.ecn, packet.connection);
        let (binding, index, zone, checked) = if let Some(owner) = owner {
            let with_options = !packet.ipv4_options.is_empty();
            let Some(index) = self.binding_index(owner) else {
                endpoint.managed_route(owner)?;
                return Err(Error::InvalidContext);
            };
            let (zone, via) = self.authorized_index(endpoint, owner, index, with_options)?;
            (&self.bindings[index].as_ref().unwrap().prepared, Some(index), zone, via == destination)
        } else {
            let zone = endpoint.transmit_attempt_zone(attempt).ok_or(Error::Obsolete)?;
            if let Some(link) = zone && self.port(link).is_err() {
                endpoint.count_undeliverable_reply(attempt);
                return Err(Error::Obsolete);
            }
            let index = self.egress_lease(attempt, ip, dscp, destination, zone)?;
            let binding = &self.leases[index].as_ref().unwrap().prepared;
            self.forwarding(&binding.snapshot)?;
            (binding, None, zone, false)
        };
        debug_assert!(!checked || scoped(destination, zone).is_ok_and(|via| self.forwards_via(binding.snapshot.key(), via)));
        if !packet_on_path(&binding.snapshot, ip, dscp)
            || (!checked && !self.forwards_via(binding.snapshot.key(), scoped(destination, zone)?))
        {
            return Err(Error::Obsolete);
        }
        let context = EgressContext::for_path(attempt, binding);
        if owner.is_none() {
            self.reserve_attempt(endpoint, Owner::Stateless, attempt)?;
        }
        if let (Some(owner), Some(index)) = (owner, index) {
            if let Some(rec) = self.bindings[index].as_mut() {
                rec.hop_limit = hop_limit;
                rec.ecn = ecn;
            }
            if let Some(sent) = endpoint.take_neighbor_confirmation(owner) {
                self.confirm_neighbor(index, sent, endpoint.latest_clock());
            }
        }
        Ok((context, index))
    }

    fn egress_lease(&mut self, attempt: TransmitAttempt, ip: IpMetadata, dscp: u8, destination: IpAddr, zone: Option<LinkId>) -> Result<usize, Error> {
        let req = self.request(ip.source, ip.destination, zone, Dscp::new(dscp)?)?;
        let via = scoped(destination, zone)?;
        if let Some(index) = self.leases.iter().position(|l| l.as_ref().is_some_and(|l| l.attempt == attempt)) {
            let lease = self.leases[index].unwrap();
            let snapshot = self.paths.snapshot(lease.prepared.client)?;
            let prepared = if snapshot.status() != PathStatus::Valid || snapshot.key().request() != req || !self.forwards_via(snapshot.key(), via) {
                let resolved = self.paths.resolve_via(req, via)?;
                self.forwarding_resolved(resolved.key())?;
                let (client, snapshot) = self.paths.rebind_resolved(lease.prepared.client, req, via, resolved)?;
                PreparedPath { client, snapshot }
            } else {
                self.forwarding(&snapshot)?;
                PreparedPath { client: lease.prepared.client, snapshot }
            };
            self.leases[index].as_mut().unwrap().prepared = prepared;
            self.paths.acknowledge(prepared.client, prepared.snapshot.stamp())?;
            Ok(index)
        } else {
            let index = self.leases.iter().position(Option::is_none).ok_or(Error::Capacity)?;
            let resolved = self.paths.resolve_via(req, via)?;
            self.forwarding_resolved(resolved.key())?;
            let (client, snapshot) = self.paths.acquire_resolved(req, via, resolved)?;
            self.leases[index] = Some(Lease { attempt, prepared: PreparedPath { client, snapshot } });
            self.live_leases += 1;
            Ok(index)
        }
    }

    pub fn egress_snapshot(&self, context: &EgressContext) -> Result<&PathSnapshot, Error> {
        self.granted(context).ok_or(Error::Obsolete)
    }
    fn granted(&self, context: &EgressContext) -> Option<&PathSnapshot> {
        self.paths.snapshot_ref(context.client).ok().filter(|s| s.stamp() == context.stamp)
    }
    fn authorized_refresh(&mut self, endpoint: &mut Endpoint, owner: ConnectionId, with_options: bool) -> Result<(), Error> {
        self.check_endpoint(endpoint)?;
        let index = self.binding_index(owner).ok_or(Error::InvalidContext)?;
        self.authorized_index(endpoint, owner, index, with_options).map(|_| ())
    }
    fn authorized_index(&mut self, endpoint: &mut Endpoint, owner: ConnectionId, index: usize, with_options: bool) -> Result<(Option<LinkId>, IpAddr), Error> {
        let result = self.refresh_route(endpoint, owner, index);
        if with_options && let Some(b) = &self.bindings[index] && let Some(reg) = &b.registration {
            match result {
                Ok(_) if b.prepared.snapshot.key() != reg.authorized => return Err(Error::StaleRoute),
                Err(Error::Path(path::Error::NoRoute)) => return Err(Error::StaleRoute),
                _ => {}
            }
        }
        result
    }
    #[cfg(test)]
    fn registration(&self, owner: ConnectionId) -> Option<Registration> {
        self.binding_index(owner).and_then(|i| self.bindings[i].as_ref().unwrap().registration)
    }
    fn planned(&self, owner: ConnectionId) -> Result<(usize, Binding, Registration), Error> {
        self.live_bindings
            .iter()
            .find_map(|i| {
                let b = self.bindings[i]?;
                Some((i, b, b.registration?)).filter(|_| b.owner == Some(owner))
            })
            .ok_or(Error::InvalidContext)
    }

    /// Authorize `candidate` for a planned connection with `expected` registrations.
    pub fn revalidate_registration(
        &mut self,
        endpoint: &mut Endpoint,
        owner: ConnectionId,
        candidate: path::PathKey,
        expected: &ExpectedRegistrations<'_>,
    ) -> Result<(), Error> {
        self.check_endpoint(endpoint)?;
        let (_, _, reg) = self.planned(owner)?;
        let tuple = endpoint.managed_path(owner)?.tuple;
        let plan = Ipv4RegistrationPlan::new(tuple.local.ip(), tuple.remote.ip(), *reg.plan.options(), expected).map_err(EndpointError::from)?;
        let live = match self.refresh(endpoint, owner) {
            Err(Error::Path(path::Error::NoRoute)) => return Err(Error::StaleRoute),
            r => r?,
        };
        if live.snapshot.key() != candidate {
            return Err(Error::StaleRoute);
        }
        let (index, _, _) = self.planned(owner)?;
        self.bindings[index].as_mut().unwrap().registration = Some(Registration { plan, authorized: candidate });
        Ok(())
    }

    fn forwards_via(&self, key: path::PathKey, via: ScopedAddress) -> bool {
        key.forwarding_destination() == via
            || (via == key.destination() && self.header_plan(key).is_ok_and(|p| !p.segments.is_empty()))
    }

    fn forwarding_resolved(&self, key: path::PathKey) -> Result<(), Error> {
        if key.destination().address().is_ipv6() && self.paths.link(key.link())?.mtu < 1280 {
            return Err(Error::Unsupported);
        }
        match (self.port(key.link())?.forwarding, key.next_hop()) {
            (Forwarding::Forwarder(a), ResolvedNextHop::Forwarder(b)) if a == b => Ok(()),
            (Forwarding::IpNextHop, ResolvedNextHop::Address(_)) => Ok(()),
            _ => Err(Error::Unsupported),
        }
    }

    /// The IP header plan of output on the path with `key`, read from the route generation it selected: the segment list S1..Sn of an SR route (empty otherwise) and the complete header length H it implies (the base header, plus the Segment Routing Header of n + 1 entries), which is the path's `PathSnapshot::ip_header_len`.
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
    //= reason=Host path budgets subtract the complete IPv6 header H of the selected path, the 40-octet base header plus, on an owner-configured Segment Routing route of n segments, its 8 + 16(n + 1)-octet Segment Routing Header (Host::header_plan, PathSnapshot::ip_header_len), from the largest IP packet that can be sent: TCP takes H before construction and admission for its MSS, T16's segment quantum and send space, PLPMTUD probes, exact-range repair and retransmission in scalar, shared, reserved and software GSO output, and an indivisible header that no longer fits fails admission. Host UDP flows report MMS_S as the path budget less H and limit Refuse and Probe payloads to EMTU_S - H - 8. When source fragmentation is selected (Host::udp_send_datagram's Fragment mode and the Host's Echo Replies, where a reply to an IPv4 source-routed Echo Request takes the reversed, policy-authorized return route, registers no adjunct demand and is never sized by an adjunct-confirmed bound, while IPv6 Echo Replies use only owner-configured routes) EMTU_S is the receiver's reassembly guarantee (1500 octets for IPv6) or a capability the application states from upper-layer or deployment knowledge, and the Host creates fragments each limited by the connectionless effective size (never above the PMTU) that repeat the unfragmentable part (base header and Segment Routing Header) before the Fragment header; Refuse and Probe modes and TCP keep EMTU_S at the PMTU (TCP never source-fragments). Host::reassembly_capacity states this Host's own EMTU_R and MMS_R, and every managed TCP factory advertises the MSS Host::receive_ip_capability derives from EMTU_R, the largest IPv6 link and the wire limit independently of the send PMTU (T16, 1191-024). Host segment_routes tests (TCP, UDP Refuse/Probe/Fragment, Echo and ICMP errors with exact chains and checksums over the final destination), the native and tun_echo placement tests and the integration/rfc_host srh cases verify it, per embedding: tun_echo's transit-ptb case repairs a transit router's real Packet Too Big quoting its submitted SRH packets and makes TCP progress through a Linux SRv6 endpoint, and the native runtime's endpoint case makes TCP progress through Linux's own SR endpoint processing to the final destination.
    //# MMS_S is a transport message size calculated by subtracting the size of the IPv6 header (including IPv6 extension headers) from the largest IP packet that can be sent, EMTU_S. MMS_S is limited by a combination of factors, including the PMTU, support for packet fragmentation and reassembly, and the packet reassembly limit (see "Fragment Header", Section 4.5 of [RFC8200]). When source fragmentation is available, EMTU_S is set to EMTU_R, as indicated by the receiver using an upper-layer protocol or based on protocol requirements (1500 octets for IPv6). When a message larger than PMTU is to be transmitted, the source creates fragments, each limited by PMTU. When source fragmentation is not desired, EMTU_S is set to PMTU, and the upper-layer protocol is expected to either perform its own fragmentation and reassembly or otherwise limit the size of its messages accordingly.
    pub fn header_plan(&self, key: path::PathKey) -> Result<HeaderPlan<'_>, Error> {
        let segments = self.paths.route_segments(key.route())?;
        let len = if key.destination().address().is_ipv4() { ntcp_ip::IPV4_HEADER } else { ntcp_ip6::header_len(segments)? };
        Ok(HeaderPlan { segments, len })
    }

    pub(crate) fn quote_authorized(&self, path: path::PathId, message: &[u8]) -> bool {
        let Some(quoted) = message.get(8..) else { return false; };
        if quoted.first().is_some_and(|b| b >> 4 == 4) {
            return true;
        }
        let segs = self.paths.path_snapshot(path).ok().and_then(|s| self.paths.route_segments(s.key().route()).ok());
        planned_routing(segs.unwrap_or(&[]), quoted).is_some()
    }

    pub fn clears_dont_fragment(&self, context: EgressContext) -> bool {
        self.paths.snapshot_ref(context.client).is_ok_and(|s| s.clears_dont_fragment())
    }

    /// Revalidate a physical attempt before submission and record stateless evidence if applicable.
    pub fn validate_egress(
        &mut self,
        endpoint: &mut Endpoint,
        context: EgressContext,
        frame: &[u8],
        shared_payload_len: usize,
    ) -> Result<EgressContext, Error> {
        self.check_endpoint(endpoint)?;
        let packet = endpoint.transmit_attempt_packet_ref(context.attempt).ok_or(Error::Obsolete)?;
        let Some(snapshot) = self.granted(&context) else {
            if let Some(owner) = packet.connection {
                self.authorized_refresh(endpoint, owner, !packet.ipv4_options.is_empty())?;
            }
            return Err(Error::Obsolete);
        };
        let actual = frame.len().checked_add(shared_payload_len).ok_or(Error::Capacity)?;
        let ipv4 = packet.ip.source.is_ipv4();
        let probe = endpoint.transmit_discovery_intent(context.attempt);
        if !frame_fits(snapshot, ipv4, frame, actual, probe) {
            return Err(Error::Obsolete);
        }
        if packet.connection.is_some() {
            return Ok(context);
        }
        let path = snapshot.path();
        let (_, header, total, protocol) = if ipv4 { ntcp_ip::egress_header(frame)? } else { ntcp_ip6::quote_header(frame)? };
        let transport = tcp_selector(frame.get(header..).ok_or(Error::Obsolete)?, total - header)?;
        let pending = self.reserve_attempt(endpoint, Owner::Stateless, context.attempt)?;
        self.ledger.set_evidence(
            pending,
            Evidence {
                link: context.link,
                path,
                owner: Owner::Stateless,
                source: packet.ip.source,
                destination: packet.ip.destination,
                dscp: packet.dscp,
                header_len: header as u32,
                packet_len: total as u32,
                protocol,
                transport,
            },
        );
        Ok(context)
    }

    pub fn submission_ticket(&mut self, endpoint: &mut Endpoint, context: EgressContext) -> Result<SubmissionTicket, Error> {
        self.check_endpoint(endpoint)?;
        let packet = endpoint.transmit_attempt_packet_ref(context.attempt).ok_or(Error::Obsolete)?;
        if packet.connection.is_some() {
            return Ok(SubmissionTicket::connection());
        }
        let index = self.reserve_attempt(endpoint, Owner::Stateless, context.attempt)?;
        Ok(SubmissionTicket { ticket: Some(self.ledger.issue(index)?) })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn correlate(&self, now: Instant, quote: &QuoteKey) -> Correlation {
        self.ledger.correlate(now, quote)
    }

    pub fn cancel_submission(&mut self, ticket: SubmissionTicket) {
        if let Some(t) = ticket.ticket {
            self.ledger.cancel(t);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        ticket: SubmissionTicket,
        context: EgressContext,
        frame: &[u8],
        shared_payload_len: usize,
        submit: impl FnOnce(EgressContext) -> BackendOutcome,
    ) -> Result<Submission, Refused> {
        self.submit_with(endpoint, now, ticket, context, frame, shared_payload_len, |live, _| submit(live))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_parts(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        ticket: SubmissionTicket,
        context: EgressContext,
        frame: &[u8],
        shared_payload_len: usize,
        submit: impl FnOnce(EgressContext, &[ntcp::TxPart<'_>]) -> BackendOutcome,
    ) -> Result<Submission, Refused> {
        self.submit_with(endpoint, now, ticket, context, frame, shared_payload_len, |live, permit| {
            permit.with_tx_parts(|parts| submit(live, parts))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_with(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        ticket: SubmissionTicket,
        context: EgressContext,
        frame: &[u8],
        shared_payload_len: usize,
        call: impl FnOnce(EgressContext, &ntcp::PreparedTransmit<'_>) -> BackendOutcome,
    ) -> Result<Submission, Refused> {
        let packet = endpoint.transmit_attempt_packet_ref(context.attempt);
        let ticketed = match ticket.ticket {
            Some(t) => self.ledger.find_ticket(t).and_then(|i| self.ledger.pending(i)).is_some_and(|p| p.attempt == Some(context.attempt)),
            None => packet.is_some_and(|p| p.connection.is_some()),
        };
        if packet.is_none() || !ticketed {
            return Err(Refused { error: Error::Obsolete, ticket });
        }
        let live = match self.validate_egress(endpoint, context, frame, shared_payload_len) {
            Ok(live) => live,
            Err(error) => return Err(Refused { error, ticket }),
        };
        let permit = match endpoint.prepare_transmit_submission(now, context.attempt) {
            Ok(Some(p)) => p,
            Ok(None) => return Err(Refused { error: Error::Obsolete, ticket }),
            Err(e) => return Err(Refused { error: e.into(), ticket }),
        };
        debug_assert!(ticket.ticket.is_none_or(|t| self.ledger.find_ticket(t).is_some_and(|i| self.ledger.has_evidence(i))));
        self.now = self.now.max(now);
        match call(live, &permit) {
            BackendOutcome::Submitted => {
                if let Some(t) = ticket.ticket { self.ledger.seal(t, now, false); }
                permit.submitted(ntcp::PhysicalReceipt {
                    ip_packet_len: (frame.len() + shared_payload_len) as u32,
                    dont_fragment: unfragmentable(frame),
                });
                Ok(Submission::Submitted)
            }
            BackendOutcome::WouldBlock => Ok(Submission::Blocked(ticket)),
            BackendOutcome::Rejected => Ok(Submission::Rejected(ticket)),
            BackendOutcome::NotSubmitted => { self.cancel_submission(ticket); Ok(Submission::Cancelled) }
            BackendOutcome::Unknown => {
                if let Some(t) = ticket.ticket { self.ledger.seal(t, now, true); }
                Ok(Submission::PossiblySubmitted)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_group_parts(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        context: EgressContext,
        group: TransmitGroup,
        frame: &[u8],
        shared_payload_len: usize,
        submit: impl FnOnce(EgressContext, &[ntcp::TxPart<'_>]) -> BackendOutcome,
    ) -> Result<Submission, Error> {
        let segment = self.validate_group_egress(endpoint, now, context, group, frame, shared_payload_len)?;
        self.now = self.now.max(now);
        let outcome = endpoint.with_transmit_group_parts(group, |parts| submit(context, parts)).ok_or(Error::Obsolete)?;
        let none = SubmissionTicket { ticket: None };
        match outcome {
            BackendOutcome::Submitted => {
                let receipt = ntcp::PhysicalReceipt { ip_packet_len: segment as u32, dont_fragment: true };
                assert!(matches!(endpoint.accept_transmit_group_submitted(now, group, receipt), Ok(true)), "validated group acceptance");
                Ok(Submission::Submitted)
            }
            BackendOutcome::WouldBlock => Ok(Submission::Blocked(none)),
            BackendOutcome::Rejected => Ok(Submission::Rejected(none)),
            BackendOutcome::NotSubmitted => Ok(Submission::Cancelled),
            BackendOutcome::Unknown => Ok(Submission::PossiblySubmitted),
        }
    }

    fn validate_group_egress(
        &mut self,
        endpoint: &mut Endpoint,
        now: Instant,
        context: EgressContext,
        group: TransmitGroup,
        frame: &[u8],
        shared_payload_len: usize,
    ) -> Result<usize, Error> {
        self.check_endpoint(endpoint)?;
        let view = endpoint.transmit_group(group).ok_or(Error::Obsolete)?;
        let packet = view.packet;
        let owner = packet.connection.ok_or(Error::Obsolete)?;
        let Some(snapshot) = self.granted(&context) else {
            self.authorized_refresh(endpoint, owner, !packet.ipv4_options.is_empty())?;
            return Err(Error::Obsolete);
        };
        let segment = frame.len().checked_add(shared_payload_len).and_then(|t| t.checked_sub(view.payload_len)).ok_or(Error::Obsolete)? + view.segment_payload_len;
        let limit = snapshot.non_probe_packet_limit();
        if limit == 0 || segment > limit as usize {
            return Err(Error::Obsolete);
        }
        if packet.ip.source.is_ipv4() && (snapshot.clears_dont_fragment() || !unfragmentable(frame)) {
            return Err(Error::Unsupported);
        }
        if !endpoint.validate_transmit_group(now, group)? {
            return Err(Error::Obsolete);
        }
        Ok(segment)
    }
}

fn packet_on_path(snapshot: &PathSnapshot, ip: IpMetadata, dscp: u8) -> bool {
    let key = snapshot.key();
    dscp == key.dscp().value() && ip.source == key.source_address().address() && ip.destination == key.destination().address()
}

fn frame_fits(
    snapshot: &PathSnapshot,
    ipv4: bool,
    frame: &[u8],
    actual: usize,
    probe: Option<ntcp::DiscoveryIntent>,
) -> bool {
    if let Some(intent) = probe {
        return frame_fits_probe(snapshot, ipv4, frame, actual, intent);
    }
    let limit = snapshot.non_probe_packet_limit();
    limit != 0
        && actual <= limit as usize
        && (!ipv4 || !snapshot.clears_dont_fragment() || frame.get(6).is_some_and(|f| f & 0x40 == 0))
}

#[cold]
#[inline(never)]
fn frame_fits_probe(
    snapshot: &PathSnapshot,
    ipv4: bool,
    frame: &[u8],
    actual: usize,
    intent: ntcp::DiscoveryIntent,
) -> bool {
    if snapshot.discovery_disabled()
        || intent.binding().snapshot.path() != snapshot.path()
        || intent.binding().snapshot.negative_revision() != snapshot.negative_revision()
        || intent.binding().snapshot.discovery_revision() != snapshot.discovery_revision()
    {
        return false;
    }
    let limit = snapshot.first_hop_mtu().min(snapshot.administrative_estimate().unwrap_or(u32::MAX));
    actual <= limit as usize
        && (!ipv4 || !snapshot.clears_dont_fragment() || frame.get(6).is_some_and(|f| f & 0x40 == 0))
}

fn unfragmentable(frame: &[u8]) -> bool {
    match frame.first().map(|b| b >> 4) {
        Some(4) => frame.get(6).is_some_and(|f| f & 0x40 != 0),
        Some(6) => frame.get(6).is_some_and(|n| *n != 44),
        _ => false,
    }
}

fn planned_routing(segments: &[core::net::Ipv6Addr], quoted: &[u8]) -> Option<usize> {
    use ntcp_ip_common::ipv6::{Chain, FRAGMENT, ROUTING};
    let chain = Chain::quote(quoted).ok()?;
    let mut headers = chain.headers().filter(|h| h.kind != FRAGMENT);
    let (Some(srh), rest) = (headers.next(), headers.next()) else {
        return segments.is_empty().then_some(0);
    };
    let n = segments.len();
    let b = quoted.get(srh.offset..srh.offset + srh.len)?;
    let entry = |i: usize| &b[8 + 16 * i..8 + 16 * (i + 1)];
    let left = usize::from(b[3]);
    (n != 0
        && rest.is_none()
        && srh.kind == ROUTING
        && srh.offset == ntcp_ip_common::ipv6::BASE_HEADER
        && srh.len == 8 + 16 * (n + 1)
        && b[2] == 4
        && usize::from(b[4]) == n
        && b[5..8] == [0; 3]
        && left <= n
        && (1..=n).all(|i| entry(i) == segments[n - i].octets())
        && quoted[24..40] == *entry(left))
    .then_some(left)
}

fn tcp_selector(tcp: &[u8], segment_len: usize) -> Result<Selector, Error> {
    let h = tcp.get(..20).ok_or(Error::Obsolete)?;
    let offset = usize::from(h[12] >> 4) * 4;
    let payload = segment_len.checked_sub(offset).filter(|_| offset >= 20).ok_or(Error::Obsolete)?;
    let start = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    let ctrl = u32::from(h[13] & 0x02 != 0) + u32::from(h[13] & 0x01 != 0);
    Ok(Selector::Tcp {
        source_port: u16::from_be_bytes([h[0], h[1]]),
        destination_port: u16::from_be_bytes([h[2], h[3]]),
        start,
        end: start.wrapping_add(payload as u32).wrapping_add(ctrl),
    })
}

fn live<T>(result: Result<T, EndpointError>) -> Result<Option<T>, Error> {
    match result {
        Err(EndpointError::InvalidHandle) => Ok(None),
        r => Ok(Some(r?)),
    }
}

pub(crate) fn quote_key(quote: &ntcp_icmp::Quote) -> QuoteKey {
    QuoteKey {
        source: quote.ip.source,
        destination: quote.ip.destination,
        header_len: u32::from(quote.ip_header_len),
        packet_len: quote.ip_packet_len,
        protocol: quote.protocol,
        transport: match (quote.fragment, quote.transport) {
            (Some(f), QuotedTransport::Udp { source_port, destination_port, length, checksum })
                if f.offset == 0 && f.more_fragments =>
            {
                QuotedSelector::UdpFirstFragment { source_port, destination_port, length, checksum }
            }
            (Some(f), _) => QuotedSelector::Fragment { offset: f.offset, more: f.more_fragments, prefix: FragmentPrefix::new(f.data()) },
            (None, QuotedTransport::Tcp { source_port, destination_port, sequence }) => QuotedSelector::Tcp { source_port, destination_port, sequence },
            (None, QuotedTransport::Udp { source_port, destination_port, length, checksum }) => QuotedSelector::Udp { source_port, destination_port, length, checksum },
            (None, QuotedTransport::Other) => QuotedSelector::Other,
        },
    }
}

fn quoted(key: &QuoteKey) -> (u32, u32) { (key.packet_len, key.header_len) }

fn is_icmp(packet: &IngressPacket) -> bool {
    packet.protocol == if packet.ip.source.is_ipv4() { 1 } else { 58 }
}

pub(crate) fn icmp_feedback(packet: &IngressPacket) -> Result<ntcp_icmp::Feedback<ntcp_icmp::Quote>, Error> {
    Ok(ntcp_icmp::decode_error(packet.ip, packet.options, packet.payload)?)
}

fn report_mtu(ipv4: bool, dropped: u32, candidate: Option<u32>) -> Option<Option<u32>> {
    let Some(mtu) = candidate else { return ipv4.then_some(None); };
    let mtu = if ipv4 { mtu.max(68) } else { mtu };
    (mtu < dropped && (ipv4 || mtu >= 1280)).then_some(Some(mtu))
}

pub(crate) fn scoped(address: IpAddr, zone: Option<LinkId>) -> Result<ScopedAddress, Error> {
    let ll = matches!(address, IpAddr::V6(v) if v.is_unicast_link_local());
    Ok(ScopedAddress::new(address, zone.filter(|_| ll))?)
}

fn wire_destination(packet: &Transmit) -> IpAddr {
    packet.ipv4_options.source_route.as_ref().and_then(|r| r.hops().first().copied()).map(IpAddr::V4).unwrap_or(packet.ip.destination)
}

impl PathProvider for Host {
    type Error = Error;
    //= https://www.rfc-editor.org/rfc/rfc1191#section-3.1
    //= reason=Host acquires canonical IP path authority before TCP construction, and native/TUN factories use that budget before first output. Physical submission validates current path authority and complete IP size; transport MSS, buffers and local discovery remain independent. Dual-family first-SYN/hidden-SYNACK and framed-stream tests exercise the handoff. Generic validated ICMP publication and cross-protocol fanout are separate T9/T10 obligations.
    //# Some TCP implementations send an MSS option only if the destination host is on a non-connected network. However, in general the TCP layer may not have the appropriate information to make this decision, so it is preferable to leave to the IP layer the task of determining a suitable MTU for the Internet path.
    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.2
    //= reason=Managed factories acquire per-host records from configured network/default routes before TCP construction, initializing unlearned budgets from the physical first hop. Trusted decreases change only per-host learned estimates, preserving forwarding routes and independent first-hop facts. Dual-family two-Endpoint tests exercise both route selections, first SYN/hidden child and later decreases without forwarding-route mutation. Generic ICMP publication remains the separate 1191-057 obligation.
    //# When the first packet is sent to a host for which no per-host route exists, a route is chosen either from the set of per-network routes, or from the set of default routes. The PMTU fields in these route entries should be initialized to be the MTU of the associated first-hop data link, and must never be changed by the PMTU Discovery process. (PMTU Discovery only creates or changes entries for per-host routes). Until a Datagram Too Big message is received, the PMTU associated with the initially-chosen route is presumed to be accurate.
    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
    //= reason=Each IPv6 link keeps its own Path MTU information. PathService keys learned estimates by context, source, destination with its zone, routing DSCP, link, next hop and route generation, and a link-local destination carries an authoritative LinkId zone (context, slot, generation) with which Host::prepare selects and acquires the path on exactly that link before TCP construction. T18 carries this scoped tuple through Endpoint and Host factories, listeners (an exact address and zone beats the wildcard; wildcard children carry the arrival link), TIME-WAIT, digests, Fast Open and MSS caches, Host UDP flows and zone-constrained ICMP correlation; the native runtime resolves sin6_scope_id through its interface-index-to-live-link map over a bounded collection of configured ports, each with its own link, addresses and routes, and IPv6 Ethernet ports resolve next hops by bounded host Neighbor Discovery. Host tests (ntcp-host src/tests/scoped.rs) keep identical link-local pairs on two links as separate connections and UDP flows, and a PTB correlated with one link's submission lowers only that link's estimate; the native two-port test neighbor_discovery_ports_keep_path_mtu_per_link probes each connection up to its own link MTU (1500 and 1400), and a checksummed PTB quoting a packet definitely submitted on one port lowers only that port's estimate and packet sizes while the other port's estimate and both first-hop MTUs stay unchanged; the integration/rfc_host scoped two-link case (one native runtime owning two veth links of MTU 1500 and 1400 to one Linux peer namespace, identical link-local pairs, captured DAD and NS/NA, hashed TCP streams on both links) shows a checksummed, harness-injected PTB quoting a captured packet on link A lowering only A's learned PMTU and packet sizes while link B keeps 1400-octet packets and both first-hop MTUs stay unchanged, and later connections start at their own link's value.
    //# Ideally, a PMTU value should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path. For nodes with multiple interfaces, Path MTU information should be maintained for each IPv6 link.
    fn prepare(&mut self, request: PathFactoryRequest) -> Result<PreparedFactory, Error> {
        if !self.attached {
            return Err(Error::InvalidContext);
        }
        let receive = self.receive_ip_capability(request.tuple.local.is_ipv6())?;
        let index = *self.free_bindings.last().ok_or(Error::Capacity)?;
        let dst = request.ipv4_options.source_route.and_then(|r| r.hops().first().copied()).map(IpAddr::V4).unwrap_or(request.tuple.remote.ip());
        let (plan, zone, ports) = (request.registration, request.zone, (request.tuple.local.port(), request.tuple.remote.port()));
        let req = self.request(request.tuple.local.ip(), request.tuple.remote.ip(), zone, request.dscp)?;
        let via = scoped(dst, zone)?;
        let resolved = self.paths.resolve_via(req, via)?;
        self.forwarding_resolved(resolved.key())?;
        let (client, snapshot) = self.paths.acquire_resolved(req, via, resolved)?;
        self.holders[client.index()] = Holder::Binding(index);
        let prepared = PreparedPath { client, snapshot };
        self.bindings[index] = Some(Binding {
            owner: None,
            moved: None,
            ports,
            hop_limit: 64,
            ecn: 0,
            prepared,
            dst: None,
            neighbor: None,
            egress: None,
            registration: plan.map(|plan| Registration { plan, authorized: snapshot.key() }),
        });
        self.free_bindings.pop();
        self.live_bindings.insert(index);
        self.provisional.insert(index);
        Ok(PreparedFactory { path: prepared, receive })
    }
    fn commit(&mut self, prepared: PreparedPath, connection: ConnectionId) {
        let index = self.provisional(prepared).expect("prepared binding preflight");
        if let Some(prev) = self.owner_bindings[connection.index()] {
            debug_assert_ne!(self.bindings[prev].unwrap().owner, Some(connection));
            self.free_binding(prev).expect("live committed binding client");
        }
        self.bindings[index].as_mut().unwrap().owner = Some(connection);
        self.provisional.remove(index);
        self.owner_bindings[connection.index()] = Some(index);
        if self.search_aging.is_some() {
            self.unaged.insert(index);
        }
    }
    fn cancel(&mut self, prepared: PreparedPath) {
        let index = self.provisional(prepared).expect("prepared binding preflight");
        self.holders[prepared.client.index()] = Holder::None;
        self.paths.release(prepared.client).expect("live provisional client");
        self.bindings[index] = None;
        self.live_bindings.remove(index);
        self.provisional.remove(index);
        self.free_bindings.push(index);
    }
    fn reply_header_len(&mut self, ip: IpMetadata, zone: Option<LinkId>, dscp: u8) -> Option<u16> {
        let req = self.request(ip.source, ip.destination, zone, Dscp::new(dscp).ok()?).ok()?;
        let resolved = self.paths.resolve_via(req, scoped(ip.destination, zone).ok()?).ok()?;
        u16::try_from(self.header_plan(resolved.key()).ok()?.len).ok()
    }
    fn reply_budget(
        &mut self,
        ip: IpMetadata,
        forwarding_destination: IpAddr,
        zone: Option<LinkId>,
        dscp: u8,
    ) -> Option<ntcp::ReplyBudget> {
        let req = self.request(ip.source, ip.destination, zone, Dscp::new(dscp).ok()?).ok()?;
        let resolved = self.paths.resolve_via(req, scoped(forwarding_destination, zone).ok()?).ok()?;
        let budget = self.paths.resolved_budget(resolved).ok()?;
        let ip_header_len = if ip.destination.is_ipv4() {
            u16::try_from(budget.ip_header_len).ok()?
        } else {
            u16::try_from(self.header_plan(resolved.key()).ok()?.len).ok()?
        };
        Some(ntcp::ReplyBudget {
            ip_packet_budget: budget.ip_packet_budget,
            ip_header_len,
            discovery_disabled: budget.discovery_disabled,
        })
    }
    fn receive_capability(&self, ipv6: bool) -> Option<ntcp::ReceiveIpCapability> {
        self.receive_ip_capability(ipv6).ok()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod commit7_cache_tests {
    use super::*;
    use crate::tests::common::{
        ArpMapping, MappingCell, MockArp, SECOND, Side, admin_set_route_policy, make_endpoint,
        plain_v4_recv_caps, unscoped,
    };
    use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use ntcp::{
        ActiveOpenOptions, ConnectionConfig, InitialWindow, ManagedOpenOptions,
        OutgoingIpv4Options, PmtudConfig, RxFrame,
    };
    use path::AdminPolicy;

    const A_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const GW_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

    fn make_host(local: Ipv4Addr, id: u64) -> Side {
        make_host_with(local, id, Forwarding::Forwarder(ForwarderId(9)), path::NextHop::Forwarder(ForwarderId(9)))
    }

    fn make_host_with(local: Ipv4Addr, id: u64, forwarding: Forwarding, next_hop: path::NextHop) -> Side {
        let cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 2,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 65536,
                receive_capacity: 65536,
                initial_window: InitialWindow::Iw10,
                nagle: false,
                delayed_ack_us: 0,
                timestamps: true,
                pmtud: Some(PmtudConfig::new(1500)),
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let (mut pl, limits) = managed_limits(&cfg, 2, 3, 2, 8, 2).unwrap();
        (pl.routes, pl.paths) = (8, 16);
        let mut host = Host::new(ContextId::new(id), pl, limits, cfg.connection.timebase, [id as u8; 16]).unwrap();
        let link = host.register_link(path::InterfaceKey(id), 1500, plain_v4_recv_caps(), forwarding).unwrap();
        host.register_source(unscoped(IpAddr::V4(local)), link.link()).unwrap();
        host.add_route(path::Route {
            destination: path::IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
            source: None,
            dscp: None,
            link: link.link(),
            next_hop,
            metric: 0,
        })
        .unwrap();
        let mut ep = make_endpoint(cfg, id, IpAddr::V4(local));
        host.attach(&mut ep).unwrap();
        ep.enable_output_reservations().unwrap();
        (host, ep, link)
    }

    fn emit_ipv4(host: &mut Host, ep: &mut Endpoint, now: Instant) -> Option<Vec<u8>> {
        let mut tcp = [0u8; 2048];
        let (poll, att) = ep.poll_reserved_transmit(now, &mut tcp, 32).unwrap();
        let pkt = poll.packet?;
        let ctx = host.egress_context(ep, att.unwrap()).unwrap();
        let mut ip = vec![0u8; 20 + pkt.len];
        ip[20..].copy_from_slice(&tcp[..pkt.len]);
        let n = ntcp_ip::encode(&mut ip, pkt, 123).unwrap();
        ip.truncate(n);
        if host.clears_dont_fragment(ctx) {
            host.lease_df_clear(now, &mut ip).unwrap();
        }
        let ticket = host.submission_ticket(ep, ctx).unwrap();
        assert_eq!(host.submit(ep, now, ticket, ctx, &ip, 0, |_| BackendOutcome::Submitted).unwrap(), Submission::Submitted);
        Some(ip)
    }

    fn connect(mut a: Side, mut b: Side) -> (Side, Side, ConnectionId, ConnectionId) {
        let listener = b.1.listen(SocketAddr::new(IpAddr::V4(B_IP), 80), 4).unwrap();
        let opts = ManagedOpenOptions {
            transport: ActiveOpenOptions::from(&EndpointConfig::default().connection),
            dscp: 0,
            ipv4_options: OutgoingIpv4Options::default(),
            registration: None,
            receive_authority: None,
        };
        let c = a.1.connect_with_path_provider(0, SocketAddr::new(IpAddr::V4(A_IP), 40001), SocketAddr::new(IpAddr::V4(B_IP), 80), opts, &mut a.0).unwrap();
        let mut now = 10u64;
        for _ in 0..16 {
            let mut moved = false;
            for dir in 0..2 {
                let (src, dst, dt) = if dir == 0 { (&mut a, &mut b, 1) } else { (&mut b, &mut a, 3) };
                while let Some(pkt) = emit_ipv4(&mut src.0, &mut src.1, now + if dir == 0 { 0 } else { 2 }) {
                    let mut frame = Some(RxFrame::copy_from_slice(&pkt));
                    let slice = unsafe { core::slice::from_raw_parts(frame.as_ref().unwrap().as_ptr(), frame.as_ref().unwrap().len()) };
                    dst.0.receive_tcp_frame(&mut dst.1, dst.2, now + dt, slice, &mut frame, Default::default(), 0).unwrap().unwrap();
                    moved = true;
                }
            }
            if !moved { break; }
            now += 10;
        }
        let s = b.1.accept(listener).unwrap();
        (a, b, c, s)
    }

    fn connect_pair() -> (Side, Side, ConnectionId, ConnectionId) {
        connect(make_host(A_IP, 1), make_host(B_IP, 2))
    }

    fn fresh_segment(side: &mut Side, c: ConnectionId, now: Instant) -> Option<[u8; 6]> {
        side.1.write(c, b"segment").unwrap();
        let (mut buf, mut sent) = ([0u8; 2048], None);
        let (host, ep) = (&mut side.0, &mut side.1);
        let poll = ep
            .offer_fresh_transmit(now, c, &mut buf, 34, false, |sel| {
                match host.submit_fresh_tcp(sel, now, 14, 0, true, |p| {
                    sent = Some(<[u8; 6]>::try_from(&p.header[..6]).unwrap());
                    BackendOutcome::Submitted
                })? {
                    FreshSubmission::Submitted(r) => Some(r),
                    FreshSubmission::Retained { .. } => panic!("submitted"),
                }
            })
            .unwrap();
        match poll {
            ntcp::FreshPoll::Submitted { .. } => sent,
            ntcp::FreshPoll::Reserved { attempt, .. } => {
                assert!(sent.is_none());
                let pkt = side.1.transmit_attempt_packet(attempt).unwrap();
                let res = side.1.transmit_attempt_resident_len(attempt).unwrap();
                let mut ip = vec![0u8; 20 + res];
                ip[20..].copy_from_slice(&buf[34..34 + res]);
                let n = ntcp_ip::encode_shared_header(&mut ip, pkt, 0, res).unwrap();
                ip.truncate(n);
                if let Ok(ctx) = side.0.egress_context(&mut side.1, attempt) {
                    let ticket = side.0.submission_ticket(&mut side.1, ctx).unwrap();
                    assert_eq!(side.0.submit_parts(&mut side.1, now, ticket, ctx, &ip, pkt.len - res, |_, _| BackendOutcome::Submitted).unwrap(), Submission::Submitted);
                }
                None
            }
            _ => panic!("no segment"),
        }
    }

    #[test]
    fn plain_ingress_cache_validation_order_and_invalidation() {
        let (mut a, mut b, c, s) = connect_pair();
        let cached = b.0.plain_ingress.expect("plain_ingress populated");
        assert_eq!((cached.link, cached.address, cached.revision), (b.2.link(), B_IP, b.0.paths.revision()));

        a.1.write(c, b"cached-ingress").unwrap();
        let pkt = emit_ipv4(&mut a.0, &mut a.1, 100).unwrap();
        let mut frame = Some(RxFrame::copy_from_slice(&pkt));
        let slice = unsafe { core::slice::from_raw_parts(frame.as_ref().unwrap().as_ptr(), frame.as_ref().unwrap().len()) };
        assert_eq!(b.0.receive_tcp_frame(&mut a.1, b.2, 105, slice, &mut frame, Default::default(), 0), Err(Error::InvalidContext));
        assert_eq!((frame.as_deref(), b.1.readable_bytes(s).unwrap()), (Some(slice), 0));
        assert_eq!(b.0.receive_tcp_frame(&mut b.1, b.2, 105, slice, &mut frame, Default::default(), 0).unwrap(), Some(ntcp::InputDisposition::Processed));
        assert!(frame.is_none());
        let mut out = [0u8; 32];
        let n = b.1.read(s, &mut out).unwrap();
        assert_eq!(&out[..n], b"cached-ingress");

        // IHL > 5 and active output reservation both defer (Ok(None)).
        let opt_pkt = crate::tests::common::with_ipv4_options(&pkt, &[1, 1, 1, 0]);
        assert_eq!(b.0.receive_tcp_frame(&mut b.1, b.2, 110, &opt_pkt, &mut None, Default::default(), 0).unwrap(), None);
        b.1.write(s, b"res").unwrap();
        let (_, att) = b.1.poll_reserved_transmit(115, &mut [0u8; 2048], 32).unwrap();
        assert_eq!(b.0.receive_tcp_frame(&mut b.1, b.2, 120, &pkt, &mut None, Default::default(), 0).unwrap(), None);
        b.1.accept_transmit(120, att.unwrap()).unwrap();

        // Validation ordering on link/endpoint/GRO/disabled family/removed source.
        let tcp = ntcp_ip::PlainTcp::parse(&pkt).unwrap();
        let gro = RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(1), ..Default::default() };
        assert_eq!(b.0.receive_plain_tcp(&mut a.1, b.2, 105, tcp, &mut None, gro, 0), Err(Error::InvalidContext));
        assert_eq!(b.0.receive_plain_tcp(&mut b.1, b.2, 105, tcp, &mut None, gro, 0), Err(Error::Unsupported));
        assert_eq!(b.0.receive_plain_tcp(&mut a.1, a.2, 105, tcp, &mut None, gro, 0), Err(path::Error::ForeignContext.into()));
        let other = b.0.register_link(path::InterfaceKey(3), 1500, plain_v4_recv_caps(), Forwarding::Forwarder(ForwarderId(9))).unwrap();
        assert_eq!(b.0.receive_plain_tcp(&mut a.1, other, 105, tcp, &mut None, gro, 0), Err(Error::InvalidContext));
        assert_eq!(b.0.receive_plain_tcp(&mut b.1, other, 105, tcp, &mut None, gro, 0), Err(path::Error::NoRoute.into()));
        b.0.remove_link(other).unwrap();
        assert_eq!(b.0.receive_plain_tcp(&mut a.1, other, 105, tcp, &mut None, gro, 0), Err(path::Error::StaleHandle.into()));
        for (max_ip_packet, inc) in [(20, 0), (1500, 1)] {
            let dis = b.0.register_link(path::InterfaceKey(3), 1500, ReceiveCapabilities { max_ip_packet, ipv4: Ipv4Receive::Disabled, ..plain_v4_recv_caps() }, Forwarding::Forwarder(ForwarderId(9))).unwrap();
            let before = b.0.drop_counts().get(ntcp::DropReason::UnhandledProto);
            assert_eq!(b.0.receive_plain_tcp(&mut a.1, dis, 105, tcp, &mut None, gro, 0), Err(Error::Unsupported));
            assert_eq!(b.0.drop_counts().get(ntcp::DropReason::UnhandledProto), before + inc);
            b.0.remove_link(dis).unwrap();
        }
        let src_id = b.0.source(IpAddr::V4(B_IP), None).unwrap();
        b.0.remove_source_owner(src_id, b.2.link()).unwrap();
        assert_eq!(b.0.receive_plain_tcp(&mut a.1, b.2, 130, tcp, &mut None, gro, 0), Err(path::Error::NoRoute.into()));
        assert!(b.0.receive_tcp_frame(&mut b.1, b.2, 130, &pkt, &mut None, Default::default(), 0).is_err());
    }

    #[test]
    fn held_matching_dst_and_fast_submission_invalidate_on_route_mtu_admin_and_arp() {
        let (mut a, _b, c, _s) = connect_pair();
        a.0.refresh(&mut a.1, c).unwrap();
        assert!(a.0.dst_held(&a.1, c));
        // Unrelated route preserves dst; specific route invalidates dst & fast submission falls back.
        let rt = |ip, len| path::Route { destination: path::IpPrefix::new(IpAddr::V4(ip), len).unwrap(), source: None, dscp: None, link: a.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 };
        a.0.add_route(rt(Ipv4Addr::new(198, 51, 100, 0), 24)).unwrap();
        assert!(a.0.dst_held(&a.1, c));
        let spec = a.0.add_route(rt(B_IP, 32)).unwrap();
        assert!(!a.0.dst_held(&a.1, c));

        a.1.write(c, b"after-route-change").unwrap();
        let mut buf = [0u8; 2048];
        let reserved = a.1.offer_fresh_transmit(100, c, &mut buf, 34, false, |sel| {
            assert!(a.0.submit_fresh_tcp(sel, 100, 14, 0, false, |_| panic!("stale")).is_none());
            None
        }).unwrap();
        let ntcp::FreshPoll::Reserved { attempt, .. } = reserved else { panic!() };
        let pkt = a.1.transmit_attempt_packet(attempt).unwrap();
        let res = a.1.transmit_attempt_resident_len(attempt).unwrap();
        let mut ip_frame = vec![0u8; 20 + res];
        ip_frame[20..].copy_from_slice(&buf[34..34 + res]);
        let n = ntcp_ip::encode_shared_header(&mut ip_frame, pkt, 0, res).unwrap();
        ip_frame.truncate(n);
        assert!(a.0.prepare_connected_submission(&mut a.1, attempt, 100, &ip_frame, pkt.len - res, false).unwrap().is_none());
        let ctx = a.0.egress_context(&mut a.1, attempt).unwrap();
        let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert_eq!(a.0.submit_parts(&mut a.1, 100, ticket, ctx, &ip_frame, pkt.len - res, |_, _| BackendOutcome::Submitted).unwrap(), Submission::Submitted);

        // MTU decrease invalidates dst & prepare_connected_submission.
        a.0.refresh(&mut a.1, c).unwrap();
        a.0.refresh(&mut a.1, c).unwrap();
        assert!(a.0.dst_held(&a.1, c));
        a.1.write(c, &[0x5a; 1000]).unwrap();
        let mut tcp = [0u8; 2048];
        let (poll, att) = a.1.poll_reserved_transmit_for(110, c, &mut tcp, 1).unwrap();
        let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
        let mut big = vec![0u8; 20 + pkt.len];
        big[20..].copy_from_slice(&tcp[..pkt.len]);
        let n = ntcp_ip::encode(&mut big, pkt, 0).unwrap();
        big.truncate(n);
        a.0.set_link_mtu(a.2.link(), 576).unwrap();
        assert!(!a.0.dst_held(&a.1, c));
        assert!(a.0.prepare_connected_submission(&mut a.1, att, 110, &big, 0, false).unwrap().is_none());
        assert!(a.1.reject_unsubmitted(att).unwrap() && a.1.abandon_transmit(att).unwrap());

        // DF-clear admin policy and link removal invalidate dst.
        a.0.refresh(&mut a.1, c).unwrap();
        a.0.refresh(&mut a.1, c).unwrap();
        admin_set_route_policy(&mut a, 120, spec, 0, AdminPolicy { discovery_disabled: true, estimate: None });
        assert!(!a.0.dst_held(&a.1, c));
        a.0.refresh(&mut a.1, c).unwrap();
        assert!(a.0.dst_held(&a.1, c) && a.0.binding(c).unwrap().snapshot.clears_dont_fragment());
        a.0.remove_link(a.2).unwrap();
        assert!(!a.0.dst_held(&a.1, c));
    }

    #[test]
    fn egress_address_connected_frame_expiry_and_confirmations() {
        // Direct egress_address expiry + connected_mapping precedence.
        let (mut host, _ep, ctx) = make_host(A_IP, 99);
        let link = ctx.link();
        let port = host.port_slot(link).unwrap();
        let (mac1, mac2) = ([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01], [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02]);
        host.ipv4_neighbors.install(Box::new(MockArp::fixed(link, GW_IP, mac1, 5_000, 7)));
        let stamp = host.paths.acquire(path::PathRequest { source: host.source(IpAddr::V4(A_IP), None).unwrap(), destination: unscoped(IpAddr::V4(GW_IP)), dscp: Dscp::new(0).unwrap() }).unwrap().1.stamp();
        let matching = Some(NeighborDst { stamp, port, generation: 7, mac: mac1 });
        let stale = Some(NeighborDst { stamp, port, generation: 6, mac: mac2 });
        assert_eq!(host.egress_address(link, IpAddr::V4(GW_IP), stamp, matching, 1_000), Some(mac1));
        assert_eq!(host.egress_address(link, IpAddr::V4(GW_IP), stamp, matching, 6_000), Some(mac1));
        assert_eq!(host.egress_address(link, IpAddr::V4(GW_IP), stamp, stale, 4_999), Some(mac1));
        assert_eq!(host.egress_address(link, IpAddr::V4(GW_IP), stamp, None, 5_000), None);
        assert_eq!(host.egress_address(link, IpAddr::V4(GW_IP), stamp, stale, 5_000), None);

        // Fresh resolution consumes ACK progress at host clock.
        for (lookup, clock, expected) in [(99, 99, None), (100, 100, Some((12, 100))), (99, 100, Some((12, 100)))] {
            let mut b = make_host_with(B_IP, 2, Forwarding::IpNextHop, path::NextHop::OnLink);
            let m = Arc::new(MappingCell::default());
            m.set(ArpMapping { mac: mac1, generation: 1, expires_at: 200 });
            b.0.ipv4_neighbors.install(Box::new(MockArp { link: b.2.link(), target: A_IP, mapping: m, confirm_from: 100, deadline: None, last_confirmation: None }));
            let (_, mut b, _, server) = connect(make_host(A_IP, 1), b);
            b.0.refresh(&mut b.1, server).unwrap();
            b.0.expire_submissions(clock);
            assert_eq!(fresh_segment(&mut b, server, lookup), Some(mac1));
            let tbl: &mut dyn core::any::Any = b.0.ipv4_neighbor_table_mut().unwrap();
            assert_eq!((tbl.downcast_ref::<MockArp>().unwrap().last_confirmation, b.1.take_neighbor_confirmation(server)), (expected, None));
        }

        // Connected frame caches egress+neighbor until remap, expiry, route, PMTU, or source removal.
        let m = Arc::new(MappingCell::default());
        m.set(ArpMapping { mac: mac1, generation: 1, expires_at: 1_000_000 });
        let mut a = make_host_with(A_IP, 1, Forwarding::IpNextHop, path::NextHop::OnLink);
        let alink = a.2.link();
        a.0.ipv4_neighbors.install(Box::new(MockArp { link: alink, target: B_IP, mapping: m.clone(), confirm_from: 0, deadline: None, last_confirmation: None }));
        let (mut a, _b, c, _s) = connect(a, make_host(B_IP, 2));
        let mut now = 1_000;
        a.0.refresh(&mut a.1, c).unwrap();
        // General path records connected neighbor before fast path caches egress+neighbor.
        a.1.write(c, b"general").unwrap();
        let mut tcp = [0u8; 2048];
        let (poll, att) = a.1.poll_reserved_transmit_for(now, c, &mut tcp, 1).unwrap();
        let (pkt, att) = (poll.packet.unwrap(), att.unwrap());
        let ctx = a.0.egress_context(&mut a.1, att).unwrap();
        assert_eq!(a.0.resolve_neighbor(ctx, Owner::Tcp(c), now).unwrap(), NeighborHop::Resolved(mac1));
        let mut ip = vec![0u8; 20 + pkt.len];
        ip[20..].copy_from_slice(&tcp[..pkt.len]);
        let n = ntcp_ip::encode(&mut ip, pkt, 0).unwrap();
        ip.truncate(n);
        let ticket = a.0.submission_ticket(&mut a.1, ctx).unwrap();
        assert_eq!(a.0.submit(&mut a.1, now, ticket, ctx, &ip, 0, |_| BackendOutcome::Submitted).unwrap(), Submission::Submitted);
        assert_eq!(a.0.egress_kept(c), (false, None));
        now += 1;
        assert_eq!((fresh_segment(&mut a, c, now), a.0.egress_kept(c)), (Some(mac1), (true, Some(mac1))));
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), Some(mac1));
        m.set(ArpMapping { mac: mac2, generation: 2, ..m.get() });
        assert_eq!(a.0.egress_kept(c), (true, None));
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), Some(mac2));
        m.set(ArpMapping { generation: 3, expires_at: 0, ..m.get() });
        now += 1;
        assert_eq!((fresh_segment(&mut a, c, now), a.0.egress_kept(c)), (None, (true, None)));
        m.set(ArpMapping { mac: mac1, generation: 4, expires_at: 1_000_000 });
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), Some(mac1));
        a.0.add_route(path::Route { destination: path::IpPrefix::new(IpAddr::V4(B_IP), 32).unwrap(), source: None, dscp: None, link: alink, next_hop: path::NextHop::OnLink, metric: 0 }).unwrap();
        assert!(!a.0.egress_kept(c).0);
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), None);
        a.0.refresh(&mut a.1, c).unwrap();
        a.0.refresh(&mut a.1, c).unwrap();
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), Some(mac1));
        let pid = a.0.binding(c).unwrap().snapshot.path();
        a.0.trusted_decrease(now, pid, 1280).unwrap();
        a.0.service_changes(&mut a.1, now).unwrap();
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), None);
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), Some(mac1));
        let src = a.0.source(IpAddr::V4(A_IP), None).unwrap();
        a.0.remove_source_owner(src, alink).unwrap();
        assert!(!a.0.egress_kept(c).0);
        now += 1;
        assert_eq!(fresh_segment(&mut a, c, now), None);
    }

    #[test]
    fn plain_tcp_v4_and_v6_lro_cache_and_invalidation() {
        const V6_A: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        const V6_B: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let make_v6 = |ip: Ipv6Addr, id: u64, gro: bool, ipv6: Ipv6Receive| {
            let cfg = EndpointConfig { max_connections: 4, max_listeners: 2, ..EndpointConfig::default() };
            let (paths, limits) = managed_limits(&cfg, 2, 2, 2, 2, 0).unwrap();
            let mut h = Host::new(path::ContextId::new(id), paths, limits, cfg.connection.timebase, [id as u8; 16]).unwrap();
            let caps = ReceiveCapabilities { max_ip_packet: 1500, ipv4: Ipv4Receive::Disabled, ipv6, gro };
            let ing = h.register_link(path::InterfaceKey(1), 1500, caps, Forwarding::Forwarder(ForwarderId(1))).unwrap();
            h.register_source(unscoped(IpAddr::V6(ip)), ing.link()).unwrap();
            let mut ep = Endpoint::new(cfg, [id as u8; 32], 0, |_| true).unwrap();
            h.attach(&mut ep).unwrap();
            (h, ep, ing)
        };
        let make_v6_pkt = |plen: usize| {
            let mut pkt = vec![0u8; ntcp_ip6::IPV6_HEADER + 20 + plen];
            let hdr = ntcp_ip6::Header { ip: IpMetadata { source: IpAddr::V6(V6_A), destination: IpAddr::V6(V6_B) }, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 };
            ntcp_ip6::write_plain_tcp_header(&mut pkt[..40], hdr, 20 + plen).unwrap();
            pkt[40 + 12] = 5 << 4;
            pkt
        };
        let mut b = make_v6(V6_B, 12, true, Ipv6Receive::Extensions);
        let small = make_v6_pkt(32);
        let small_tcp6 = ntcp_ip6::PlainTcp6::parse(&small).unwrap();
        assert_eq!(b.0.admit_plain_tcp6(&b.1, b.2, 10, small_tcp6, RxPacketMetadata::default()), Ok(()));
        assert_eq!(b.0.plain_ingress6.map(|c| (c.link, c.address)), Some((b.2.link(), V6_B)));
        let mut ext = vec![0u8; small.len() + 8];
        ext[..40].copy_from_slice(&small[..40]);
        ext[4..6].copy_from_slice(&((small.len() - 40 + 8) as u16).to_be_bytes());
        ext[6] = ntcp_ip_common::ipv6::DESTINATION_OPTIONS;
        ext[40..48].copy_from_slice(&[ntcp_ip6::PROTOCOL_TCP, 0, 1, 4, 0, 0, 0, 0]);
        ext[48..].copy_from_slice(&small[40..]);
        assert_eq!(b.0.receive_tcp_frame(&mut b.1, b.2, 12, &ext, &mut None, Default::default(), 0).unwrap(), None);
        let lro6 = make_v6_pkt(4096);
        let lro_tcp6 = ntcp_ip6::PlainTcp6::parse(&lro6).unwrap();
        let lro_meta = RxPacketMetadata { tcp_segment_size: core::num::NonZeroU16::new(1428), ..Default::default() };
        assert_eq!(b.0.admit_plain_tcp6(&b.1, b.2, 15, lro_tcp6, lro_meta), Ok(()));
        assert_eq!(b.0.admit_plain_tcp6(&b.1, b.2, 15, lro_tcp6, Default::default()), Err(Error::Unsupported));
        let mut no_gro = make_v6(V6_B, 13, false, Ipv6Receive::Extensions);
        assert_eq!(no_gro.0.admit_plain_tcp6(&no_gro.1, no_gro.2, 15, lro_tcp6, lro_meta), Err(Error::Unsupported));
        let mut dis = make_v6(V6_B, 14, false, Ipv6Receive::Disabled);
        assert_eq!(dis.0.admit_plain_tcp6(&dis.1, dis.2, 15, small_tcp6, Default::default()), Err(Error::Unsupported));
        assert_eq!(dis.0.drop_counts().get(ntcp::DropReason::Ipv6Disabled), 1);
        let src_id = b.0.source(IpAddr::V6(V6_B), None).unwrap();
        b.0.remove_source_owner(src_id, b.2.link()).unwrap();
        assert!(b.0.admit_plain_tcp6(&b.1, b.2, 20, small_tcp6, Default::default()).is_err());

        // IPv4 LRO >1500 B admitted only with tcp_segment_size on gro:true link.
        let (_a, mut b4, _c, _s) = connect_pair();
        let gro_link = b4.0.register_link(path::InterfaceKey(9), 1500, ReceiveCapabilities { max_ip_packet: 1500, ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false }, ipv6: Ipv6Receive::Disabled, gro: true }, Forwarding::Forwarder(ForwarderId(1))).unwrap();
        let gro_ip = Ipv4Addr::new(192, 0, 2, 99);
        b4.0.register_source(unscoped(IpAddr::V4(gro_ip)), gro_link.link()).unwrap();
        let mut lro4 = vec![0u8; 4136];
        lro4[0] = 0x45;
        lro4[2..4].copy_from_slice(&4136u16.to_be_bytes());
        (lro4[6], lro4[8], lro4[9], lro4[32]) = (0x40, 64, ntcp_ip::PROTOCOL_TCP, 5 << 4);
        lro4[12..16].copy_from_slice(&A_IP.octets());
        lro4[16..20].copy_from_slice(&gro_ip.octets());
        crate::tests::common::seal_ipv4(&mut lro4);
        let tcp4 = ntcp_ip::PlainTcp::parse(&lro4).unwrap();
        assert_eq!(b4.0.admit_plain_tcp(&b4.1, gro_link, 100, tcp4, lro_meta), Ok(()));
        assert_eq!(b4.0.admit_plain_tcp(&b4.1, gro_link, 101, tcp4, lro_meta), Ok(()));
        assert_eq!(b4.0.admit_plain_tcp(&b4.1, gro_link, 102, tcp4, Default::default()), Err(Error::Unsupported));
    }

    #[test]
    fn host_own_arp_confirm_skips_entropy_and_preserves_deadline_cache_in_window() {
        const OWN_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
        const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
        let cfg = EndpointConfig { max_connections: 4, max_listeners: 2, ..EndpointConfig::default() };
        let (paths, mut limits) = managed_limits(&cfg, 1, 1, 1, 2, 0).unwrap();
        limits.ipv4_neighbors = NeighborLimits { entries: 2, pending_packets: 2, addresses: 1, answers: 1 };
        let mut host = Host::new(path::ContextId::new(21), paths, limits, cfg.connection.timebase, [21; 16]).unwrap();
        let draws = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let dc = draws.clone();
        host.set_entropy(Box::new(move |out: &mut [u8]| {
            dc.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            out.fill(0);
            out[0] = 0x80;
            Ok(())
        }));
        let ingress = host.register_neighbor_port(path::InterfaceKey(1), 1500, plain_v4_recv_caps(), NdPort::new(OWN_MAC)).unwrap();
        let link = ingress.link();
        host.add_neighbor_address(link, A_IP).unwrap();
        host.add_route(path::Route { destination: path::IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(), source: None, dscp: None, link, next_hop: path::NextHop::OnLink, metric: 0 }).unwrap();
        let mut ep = Endpoint::new(cfg.clone(), [21; 32], 0, |_| true).unwrap();
        host.attach(&mut ep).unwrap();
        ep.enable_output_reservations_with_capacity(2).unwrap();
        let opts = ManagedOpenOptions { transport: ActiveOpenOptions::from(&cfg.connection), dscp: 0, ipv4_options: OutgoingIpv4Options::default(), registration: None, receive_authority: None };
        let conn = ep.connect_with_path_provider(0, SocketAddr::new(IpAddr::V4(A_IP), 40001), SocketAddr::new(IpAddr::V4(B_IP), 80), opts, &mut host).unwrap();
        let (_, att) = ep.poll_reserved_transmit(0, &mut [0u8; 2048], 32).unwrap();
        let ctx = host.egress_context(&mut ep, att.unwrap()).unwrap();
        assert_eq!(host.resolve_neighbor(ctx, Owner::Tcp(conn), 0), Ok(NeighborHop::Held));
        let tx = host.neighbor_output(link, 0, &mut [0u8; 64]).unwrap().unwrap();
        host.complete_neighbor_output(tx.ticket, BackendOutcome::Submitted, 0).unwrap();
        let mut reply = [0u8; 28];
        ntcp_arp::encode(&mut reply, &ntcp_arp::Arp { operation: ntcp_arp::Operation::Reply, sender_mac: PEER_MAC, sender_ip: B_IP, target_mac: OWN_MAC, target_ip: A_IP }).unwrap();
        host.receive_arp(ingress, 0, &reply).unwrap();
        assert!(host.neighbor_wake().is_some());
        assert_eq!(host.resolve_neighbor(ctx, Owner::Tcp(conn), 0), Ok(NeighborHop::Resolved(PEER_MAC)));
        assert_eq!(host.next_neighbor_deadline(), Some(30 * SECOND));
        assert!(host.ipv4_neighbors.has_cached_deadline());
        let d0 = draws.load(core::sync::atomic::Ordering::Relaxed);
        let bidx = host.binding_index(conn).unwrap();
        for t in [SECOND, 5 * SECOND, 14 * SECOND] {
            host.confirm_neighbor(bidx, 0, t);
        }
        assert_eq!((draws.load(core::sync::atomic::Ordering::Relaxed), host.ipv4_neighbors.has_cached_deadline(), host.next_neighbor_deadline()), (d0, true, Some(30 * SECOND)));
        host.confirm_neighbor(bidx, 0, 15 * SECOND);
        assert_eq!((draws.load(core::sync::atomic::Ordering::Relaxed), host.next_neighbor_deadline()), (d0 + 1, Some(45 * SECOND)));
    }
}
