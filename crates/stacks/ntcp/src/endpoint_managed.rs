use super::*;
use crate::{
    FactoryRole, ManagedError, ManagedOpenOptions, ManagedPathInfo, ManagedRoute,
    PathFactoryRequest, PathProvider, PreparedPath,
};

impl Slot {
    pub(super) fn matches_route(&self, route: &ManagedRoute, destination: IpAddr) -> bool {
        let connection = &self.connection;
        connection.cold.managed_path.as_ref().is_some_and(|binding| {
            binding.client == route.client && binding.snapshot.stamp() == route.stamp
        }) && self.dscp == route.dscp
            && connection.ip_header_len() == route.ip_header_len
            && connection.scoped_tuple().zone() == route.zone
            && destination == route.forwarding_destination
    }

    pub(super) fn forwarding_destination(&self) -> IpAddr {
        self.ipv4_options
            .source_route
            .as_ref()
            .and_then(|route| route.hops().first().copied())
            .map(IpAddr::V4)
            .unwrap_or(self.connection.ip.destination)
    }
}

/// Transport observations for one owner dequeued by a managed path provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedProgress {
    pub owner: ConnectionId,
    pub unpublished: bool,
}

/// What a managed Host proved about one physically submitted TCP segment of
/// an exact connection generation: the sequence span it consumed and the
/// complete IP packet and header lengths it was submitted with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorrelatedSegment {
    pub start: u32,
    pub end: u32,
    pub ip_packet_len: u32,
    pub ip_header_len: u16,
}

/// A Packet Too Big report correlated by the Host with `segment`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorrelatedPmtu {
    pub segment: CorrelatedSegment,
    /// Complete length as quoted; an IPv4 report without next-hop MTU may
    /// carry RFC 1191's legacy header-length inflation.
    pub quoted_packet_len: u32,
    /// Zero only for an IPv4 report without a next-hop MTU.
    pub candidate_mtu: u32,
    /// Whether the segment's path incarnation is still the connection's
    /// current one. Feedback about an older one is drop advice only.
    pub current_path: bool,
    /// The Host's shared estimate (complete IP packet budget) of that current,
    /// valid path incarnation when the report is applied: RFC 1191 section
    /// 5's "current PMTU estimate", against which a legacy IPv4 quote is
    /// corrected, never the connection's own estimate. `None` for an older
    /// incarnation; TCP then compares with the submitted length. A report
    /// with `current_path` and no estimate is rejected as invalid input.
    pub path_estimate: Option<u32>,
}

/// The Host's certification, made only for a backend outcome of definitely
/// Submitted (never a possible or unknown submission), of the exact complete
/// IP length and IPv4 Don't Fragment bit of the physical packet it submitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalReceipt {
    pub ip_packet_len: u32,
    /// IPv6 sources never fragment in transit; Host reports `true` for them.
    pub dont_fragment: bool,
}

/// A deferred report below proven delivery that the connection applied at
/// the quoted data's timeout, with the provenance of exactly that report.
/// Not network authority by itself: the Host publishes it only for the same
/// live owner, client and valid path incarnation, and only while it still
/// reduces the shared estimate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingPmtuApplied {
    pub(crate) binding: PreparedPath,
    pub(crate) report: CorrelatedPmtu,
    pub(crate) host_estimate: u32,
    pub(crate) applied_mtu: u32,
}
impl PendingPmtuApplied {
    /// Client and path incarnation the report was accepted under.
    pub const fn binding(self) -> PreparedPath {
        self.binding
    }
    pub const fn report(self) -> CorrelatedPmtu {
        self.report
    }
    /// The Host's normalized estimate supplied with the report.
    pub const fn host_estimate(self) -> u32 {
        self.host_estimate
    }
    /// The size the applied report derived under the connection's policy
    /// (its plateau table for a legacy IPv4 report), never the connection's
    /// estimate: a lower loss-inferred estimate stays connection-local.
    pub const fn applied_mtu(self) -> u32 {
        self.applied_mtu
    }
}

/// Delivery of an authenticated probe proved its exact size: the selected
/// departure's intent, the Host's definitely-submitted receipt retained with
/// the active probe, and no retry, timeout or invalidated size result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedProbe {
    pub(crate) intent: crate::DiscoveryIntent,
    pub(crate) receipt: PhysicalReceipt,
}
impl ConfirmedProbe {
    /// Binding, exact IP length and selection time from the departure.
    pub const fn intent(self) -> crate::DiscoveryIntent {
        self.intent
    }
    pub const fn receipt(self) -> PhysicalReceipt {
        self.receipt
    }
}

/// Connection-local publication state: one pending provenance and one
/// unpublished result of each kind. Newer results replace older ones; this is
/// never a queue.
///
/// The physical receipts and path snapshots of discovery belong only to sockets
/// with a discovery engine. Reserve their space when the engine is created so
/// applying feedback or committing physical submission never allocates.
#[derive(Debug, Default)]
pub(crate) struct ManagedResults(Option<Box<[Publications; 1]>>);

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Publications {
    pub(crate) pending: Option<(u64, PendingPmtuApplied)>,
    pub(crate) applied: Option<PendingPmtuApplied>,
    pub(crate) receipt: Option<((Seq, Seq, u32), crate::DiscoveryIntent, PhysicalReceipt)>,
    pub(crate) confirmed: Option<ConfirmedProbe>,
}

impl ManagedResults {
    pub(crate) fn new(enabled: bool) -> Result<Self, Error> {
        if !enabled {
            return Ok(Self(None));
        }
        let mut results = Vec::new();
        results.try_reserve_exact(1).map_err(|_| Error::NoMemory)?;
        results.push(Publications::default());
        Ok(Self(Some(results.into_boxed_slice().try_into().unwrap())))
    }

    pub(crate) fn active_mut(&mut self) -> Option<&mut Publications> {
        self.0.as_mut().map(|state| &mut state[0])
    }

    pub(crate) fn unpublished(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|state| state[0].applied.is_some() || state[0].confirmed.is_some())
    }

    pub(crate) fn clear(&mut self) {
        if let Some(results) = self.active_mut() {
            *results = Publications::default();
        }
    }

    pub(crate) fn clear_probe(&mut self) {
        if let Some(results) = self.active_mut() {
            results.receipt = None;
            results.confirmed = None;
        }
    }

    pub(crate) fn set_pending(&mut self, pending: Option<(u64, PendingPmtuApplied)>) {
        if let Some(results) = self.active_mut() {
            results.pending = pending;
        }
    }

    pub(crate) fn set_receipt(
        &mut self,
        receipt: ((Seq, Seq, u32), crate::DiscoveryIntent, PhysicalReceipt),
    ) {
        if let Some(results) = self.active_mut() {
            results.receipt = Some(receipt);
        }
    }

    pub(crate) fn take_applied(&mut self) -> Option<PendingPmtuApplied> {
        self.active_mut().and_then(|results| results.applied.take())
    }

    pub(crate) fn take_confirmed(&mut self) -> Option<ConfirmedProbe> {
        self.active_mut()
            .and_then(|results| results.confirmed.take())
    }
}

impl core::ops::Deref for ManagedResults {
    type Target = Publications;

    fn deref(&self) -> &Publications {
        const EMPTY: Publications = Publications {
            pending: None,
            applied: None,
            receipt: None,
            confirmed: None,
        };
        self.0.as_ref().map_or(&EMPTY, |state| &state[0])
    }
}

impl Endpoint {
    /// Host-correlated Packet Too Big for an exact connection generation.
    /// The Host's submission ledger is the authenticity check; this applies
    /// TCP policy (state/window, deferral, probe semantics, IPv6 floor,
    /// impossible candidates) without a second lookup in the connection's
    /// bounded sent ring, which cannot establish Host provenance and whose
    /// eviction must not negate a valid Host match. Managed endpoints only;
    /// unmanaged callers keep `pmtu_feedback`. The result pairs the local
    /// class (whether this connection's estimate fell) with the size the
    /// report itself derives under the connection's configured policy,
    /// which never depends on that estimate. Every accepted class records
    /// the quoted outstanding bytes as dropped.
    pub fn correlated_pmtu_feedback(
        &mut self,
        now: Instant,
        id: ConnectionId,
        report: CorrelatedPmtu,
    ) -> Result<crate::PmtuReport, EndpointError> {
        if self.managed_context.is_none() {
            return Err(Error::InvalidState.into());
        }
        self.correlated_pmtu_report(now, id, report, None)
    }

    /// `correlated_pmtu_feedback` with the Host's normalized estimate for the
    /// report. A Deferred outcome attaches this provenance to exactly that
    /// pending report; applying it at the quoted data's timeout yields one
    /// `take_pending_pmtu_applied` result. Replacement, cumulative progress
    /// and path replacement discard the provenance.
    pub fn correlated_pmtu_feedback_with_estimate(
        &mut self,
        now: Instant,
        id: ConnectionId,
        report: CorrelatedPmtu,
        host_estimate: u32,
    ) -> Result<crate::PmtuReport, EndpointError> {
        self.correlated_pmtu_report(now, id, report, Some(host_estimate))
    }

    fn correlated_pmtu_report(
        &mut self,
        now: Instant,
        id: ConnectionId,
        report: CorrelatedPmtu,
        host_estimate: Option<u32>,
    ) -> Result<crate::PmtuReport, EndpointError> {
        if self.managed_context.is_none() {
            return Err(Error::InvalidState.into());
        }
        // Rejected before any clock or connection change.
        if report.current_path && report.path_estimate.is_none() {
            return Err(Error::InvalidArgument.into());
        }
        self.slot(id)?;
        self.reject_if_output_reserved(id)?;
        self.fast_path_drop_slot_egress_with_reason(id.slot, crate::FastPathExitReason::IcmpPtb);
        self.clock(now)?;
        let outcome = self.slots[id.slot]
            .as_mut()
            .unwrap()
            .connection
            .correlated_pmtu_feedback(now, report, host_estimate)?;
        self.refresh(id.slot);
        Ok(outcome)
    }

    /// Take the unpublished applied-pending result of a live owner generation.
    pub fn take_pending_pmtu_applied(
        &mut self,
        id: ConnectionId,
    ) -> Result<Option<PendingPmtuApplied>, EndpointError> {
        self.slot(id)?;
        Ok(self.slots[id.slot]
            .as_mut()
            .unwrap()
            .connection
            .cold.managed_results
            .take_applied())
    }

    /// Whether a live owner generation holds a result to take
    /// (`take_pending_pmtu_applied` or `take_confirmed_probe`); a connection
    /// that comes to hold one is reported by `next_progress`.
    pub fn has_unpublished_results(&self, id: ConnectionId) -> Result<bool, EndpointError> {
        Ok(self.slot(id)?.connection.cold.managed_results.unpublished())
    }

    /// Whether the provider has any connection progress to collect.
    #[inline]
    pub fn progress_pending(&self) -> bool {
        !self.progress.is_empty()
    }

    /// The next live connection that came to hold a result to take since
    /// this last gave it: what a provider learns of results without polling
    /// every owner. A connection is given once per change, however many
    /// came before the call. Forward progress is not reported here: the
    /// connection's next transmission takes it
    /// (`take_neighbor_confirmation`).
    pub fn next_progress(&mut self) -> Option<ConnectionId> {
        self.next_managed_progress().map(|p| p.owner)
    }

    #[inline]
    pub fn next_managed_progress(&mut self) -> Option<ManagedProgress> {
        let index = self.progress.pop()?;
        let slot = self.slots[index].as_ref().unwrap();
        Some(ManagedProgress {
            owner: self.id(index),
            unpublished: !slot.released && slot.connection.cold.managed_results.unpublished(),
        })
    }

    /// The latest clock sample the endpoint took: no earlier than the
    /// selection of any attempt it holds.
    #[inline]
    pub fn latest_clock(&self) -> Instant {
        self.now
    }

    /// The neighbour confirmation `owner`'s transmission now carries, as
    /// Linux's tcp_ack only marks the socket (sk_dst_confirm sets
    /// sk_dst_pending_confirm) and the next packet it sends confirms the
    /// neighbour it leaves through (sock_confirm_neigh in
    /// ip_finish_output2 and ip6_finish_output2), clearing the mark: when
    /// SND.UNA moved since this last gave the connection's, the latest
    /// transmission time among the data the peer acknowledged (RFC 8985
    /// RACK.xmit_ts), if any qualified, the forward progress RFC 4861
    /// section 7.3.1 confirms a neighbor by. Taken, it is given once.
    #[inline]
    pub fn take_neighbor_confirmation(&mut self, owner: ConnectionId) -> Option<Instant> {
        // A released connection still sends what it owes.
        let slot = owner.retained_slot(&self.slots).ok()?;
        slot.take_neighbor_confirmation(&mut self.progress_una[owner.slot], true)
    }

    /// The live connection an ICMP error quoting `tuple` is about, as RFC
    /// 5927 section 4.1 and Linux's tcp_v4_err and tcp_v6_err find it: the
    /// scoped tuple's connection. With it the segment it quotes, if the
    /// connection accepts `sequence` as Linux does (SND.UNA <= sequence <=
    /// SND.NXT; at the ISS only for a passive open in SYN-RECEIVED without
    /// Fast Open), or None: an out-of-window quote, which Linux counts in
    /// OutOfWindowIcmps and drops. The segment's span runs from the sequence
    /// over the payload the quoted lengths leave after this connection's
    /// data-segment TCP header (`Connection::quoted_span`).
    pub fn quoted_segment(
        &self,
        tuple: ScopedTuple,
        sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
    ) -> Option<(ConnectionId, Option<CorrelatedSegment>)> {
        let id = self.scoped_connection_id(tuple)?;
        let payload = ip_packet_len.checked_sub(u32::from(ip_header_len))?;
        let span = self
            .slot(id)
            .ok()?
            .connection
            .quoted_span(sequence, payload);
        Some((
            id,
            span.map(|(start, end)| CorrelatedSegment {
                start,
                end,
                ip_packet_len,
                ip_header_len,
            }),
        ))
    }

    /// Take the unpublished confirmed-probe result of a live owner generation.
    pub fn take_confirmed_probe(
        &mut self,
        id: ConnectionId,
    ) -> Result<Option<ConfirmedProbe>, EndpointError> {
        self.slot(id)?;
        Ok(self.slots[id.slot]
            .as_mut()
            .unwrap()
            .connection
            .cold.managed_results
            .take_confirmed())
    }

    /// `accept_transmit` for a backend outcome of definitely Submitted. The
    /// receipt is the final-byte provenance of the physical packet: only an
    /// unfragmentable one (IPv4 DF, or IPv6) becomes size evidence for the
    /// connection's search; plain `accept_transmit` (an uncertain outcome)
    /// proves no size on a managed connection. When
    /// the attempt is a whole authenticated probe and `receipt` matches its
    /// intent (exact IP length, IPv4 DF, unchanged binding and negative
    /// revision), the receipt is retained with the active probe so that the
    /// probe's own delivery can later confirm its size.
    pub fn accept_transmit_submitted(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        receipt: PhysicalReceipt,
    ) -> Result<bool, EndpointError> {
        self.accept_transmit_receipt(now, attempt, Some(receipt))
    }

    /// `accept_transmit_group` for a backend outcome of definitely
    /// Submitted. `receipt` is the provenance of each full-sized physical
    /// segment the backend cut from the aggregate; a short last segment is
    /// that packet less its missing payload. Like `accept_transmit_submitted`,
    /// it certifies every segment's size evidence. A group never carries a
    /// PMTU probe.
    pub fn accept_transmit_group_submitted(
        &mut self,
        now: Instant,
        token: crate::TransmitGroup,
        receipt: PhysicalReceipt,
    ) -> Result<bool, EndpointError> {
        let physical = self
            .reservations
            .get(token.0.reservation)
            .and_then(|slot| slot.current.as_ref())
            .and_then(|r| {
                let group = r.group.filter(|g| g.token == token)?;
                Some((r.packet.connection?, r.departure?, r.offset, group))
            });
        if !self.accept_transmit_group(now, token)? {
            return Ok(false);
        }
        if let Some((id, departure, offset, group)) = physical
            && let Some(s) = departure.segmentation
            && let Ok(slot) = self.retained_slot_mut(id)
        {
            let size = s.segment_payload_len;
            for n in 0..group.segments {
                let count = size.min(group.bytes - n * size);
                slot.connection.certify_submission(
                    &departure,
                    offset + n * size,
                    count,
                    PhysicalReceipt {
                        ip_packet_len: receipt.ip_packet_len.saturating_sub((size - count) as u32),
                        ..receipt
                    },
                );
            }
        }
        Ok(true)
    }

    /// Host-correlated hard/soft error for an exact connection generation,
    /// with the same TCP semantics as `network_error`. Source Quench is
    /// discarded (RFC 6633).
    pub fn correlated_network_error(
        &mut self,
        now: Instant,
        id: ConnectionId,
        segment: CorrelatedSegment,
        error: crate::NetworkError,
    ) -> Result<bool, EndpointError> {
        if self.managed_context.is_none() {
            return Err(Error::InvalidState.into());
        }
        self.slot(id)?;
        self.reject_if_output_reserved(id)?;
        self.fast_path_drop_slot_egress_with_reason(id.slot, crate::FastPathExitReason::IcmpPtb);
        self.clock(now)?;
        if error == crate::NetworkError::SourceQuench {
            return Ok(false);
        }
        self.deliver_network_error(id.slot, now, segment.start, error)
    }

    /// Enable once, before any transport is constructed. Raw constructors then
    /// fail closed; existing-owner input and independently usable raw endpoints
    /// retain their lower-level contract.
    pub fn enable_managed_paths(
        &mut self,
        context: ntcp_path::ContextId,
    ) -> Result<(), EndpointError> {
        if self.managed_context.is_some() || self.slots.iter().any(Option::is_some) {
            return Err(Error::InvalidState.into());
        }
        self.managed_context = Some(context);
        Ok(())
    }

    pub fn caller_timebase(&self) -> crate::CallerTimebase {
        self.config.connection.timebase
    }

    pub fn max_connections(&self) -> usize {
        self.config.max_connections
    }

    pub fn managed_context(&self) -> Option<ntcp_path::ContextId> {
        self.managed_context
    }

    /// Address admission for a managed Host's datagram users: the same base
    /// unicast/family checks and caller policy TCP applies to binds, opens and
    /// received packets, so a datagram flow binds, sends and receives only
    /// where a TCP connection in this network context could. Route requests
    /// are TCP source-route policy and are never admitted here.
    pub fn admits_datagram(&self, check: AddressValidation) -> bool {
        self.admits_scoped_datagram(check, None)
    }

    /// `admits_datagram` for a scoped datagram flow: an IPv6 link-local
    /// address is admitted only with `zone`, a link of this managed context
    /// (RFC 4007: the address names an interface of that link only), and a
    /// zone only when one of the checked addresses is link-local, as for a
    /// `ScopedTuple`. None keeps the unscoped admission.
    pub fn admits_scoped_datagram(
        &self,
        check: AddressValidation,
        zone: Option<ntcp_path::LinkId>,
    ) -> bool {
        let scoped = |a: IpAddr, b: Option<IpAddr>| {
            let link_local = unzoned_link_local(a) || b.is_some_and(unzoned_link_local);
            link_local == zone.is_some()
                && zone.is_none_or(|zone| Some(zone.context()) == self.managed_context)
        };
        let unicast = |address| valid_address(address);
        self.managed_context.is_some()
            && match check {
                AddressValidation::Bind { local } => scoped(local, None),
                AddressValidation::Open { local, remote } => scoped(local, Some(remote)),
                AddressValidation::Incoming {
                    source,
                    destination,
                } => scoped(source, Some(destination)),
                AddressValidation::Route { .. } => false,
            }
            && match check {
                AddressValidation::Bind { local } => unicast(local),
                AddressValidation::Open { local, remote } => {
                    unicast(local) && unicast(remote) && local.is_ipv4() == remote.is_ipv4()
                }
                AddressValidation::Incoming {
                    source,
                    destination,
                } => {
                    unicast(source)
                        && unicast(destination)
                        && source.is_ipv4() == destination.is_ipv4()
                }
                AddressValidation::Route { .. } => false,
            }
            && self.address_policy.allows(check)
    }

    fn path_factory<P: PathProvider, T>(
        &mut self,
        provider: &mut P,
        request: PathFactoryRequest,
        operation: impl FnOnce(&mut Self) -> Result<T, EndpointError>,
    ) -> Result<T, ManagedError<P::Error>> {
        let context = self
            .managed_context
            .ok_or(EndpointError::Connection(Error::InvalidState))?;
        if self.factory_transaction.is_some() {
            return Err(EndpointError::Connection(Error::InvalidState).into());
        }
        crate::managed_path::check_registration(&request).map_err(EndpointError::from)?;
        let scoped = ScopedTuple::new(request.tuple, request.zone)
            .ok_or(EndpointError::InvalidAddress)?;
        if !self.admits_zone(scoped) {
            return Err(EndpointError::InvalidAddress.into());
        }
        self.validate_ipv4_options(
            IpMetadata {
                source: request.tuple.local.ip(),
                destination: request.tuple.remote.ip(),
            },
            request.ipv4_options,
        )?;
        let crate::PreparedFactory {
            path: prepared,
            receive,
        } = provider.prepare(request).map_err(ManagedError::Provider)?;
        if !crate::managed_path::valid_prepared(context, request, prepared) {
            provider.cancel(prepared);
            return Err(EndpointError::InvalidAddress.into());
        }
        if !crate::managed_path::valid_receive(context, request, receive) {
            provider.cancel(prepared);
            return Err(EndpointError::Connection(Error::InvalidArgument).into());
        }
        self.factory_transaction = Some(crate::managed_path::FactoryTransaction {
            request,
            prepared,
            receive,
            inserted: None,
        });
        let result = operation(self);
        let transaction = self.factory_transaction.take().unwrap();
        match transaction.inserted {
            Some(id) => provider.commit(prepared, id),
            None => provider.cancel(prepared),
        }
        result.map_err(ManagedError::Endpoint)
    }

    pub fn connect_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        options: ManagedOpenOptions,
        provider: &mut P,
    ) -> Result<ConnectionId, ManagedError<P::Error>> {
        self.connect_scoped_with_path_provider(
            now,
            ScopedTuple::unscoped(Tuple { local, remote }),
            options,
            provider,
        )
    }

    /// `connect_with_path_provider` for a scoped identity: a link-local
    /// open names the link it runs on, and its path is selected there.
    pub fn connect_scoped_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        scoped: ScopedTuple,
        options: ManagedOpenOptions,
        provider: &mut P,
    ) -> Result<ConnectionId, ManagedError<P::Error>> {
        let tuple = scoped.tuple();
        let (local, remote) = (tuple.local, tuple.remote);
        let admission = self.active_admission(
            now,
            scoped,
            &options.transport,
            options.receive_authority,
            false,
        );
        self.admit_open(admission)?;
        let dscp = ntcp_path::Dscp::new(options.dscp)
            .map_err(|_| EndpointError::Connection(Error::InvalidArgument))?;
        let request = PathFactoryRequest {
            tuple,
            zone: scoped.zone(),
            role: FactoryRole::Active,
            listener: None,
            dscp,
            ipv4_options: options.ipv4_options,
            registration: options.registration,
        };
        self.path_factory(provider, request, |endpoint| {
            endpoint.connect_with_receive_authority(
                now,
                local,
                remote,
                options.transport,
                options.receive_authority,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect_fast_open_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        initial: &[u8],
        options: ManagedOpenOptions,
        cookie: Option<wire::FastOpenCookie>,
        policy: crate::FastOpenClientPolicy,
        provider: &mut P,
    ) -> Result<(ConnectionId, usize), ManagedError<P::Error>> {
        self.connect_fast_open_scoped_with_path_provider(
            now,
            ScopedTuple::unscoped(Tuple { local, remote }),
            initial,
            options,
            cookie,
            policy,
            provider,
        )
    }

    /// `connect_fast_open_with_path_provider` for a scoped identity.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_fast_open_scoped_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        scoped: ScopedTuple,
        initial: &[u8],
        options: ManagedOpenOptions,
        cookie: Option<wire::FastOpenCookie>,
        policy: crate::FastOpenClientPolicy,
        provider: &mut P,
    ) -> Result<(ConnectionId, usize), ManagedError<P::Error>> {
        let tuple = scoped.tuple();
        let (local, remote) = (tuple.local, tuple.remote);
        let admission = self.active_admission(
            now,
            scoped,
            &options.transport,
            options.receive_authority,
            true,
        );
        self.admit_open(admission)?;
        let dscp = ntcp_path::Dscp::new(options.dscp)
            .map_err(|_| EndpointError::Connection(Error::InvalidArgument))?;
        let request = PathFactoryRequest {
            tuple,
            zone: scoped.zone(),
            role: FactoryRole::Active,
            listener: None,
            dscp,
            ipv4_options: options.ipv4_options,
            registration: options.registration,
        };
        self.path_factory(provider, request, |endpoint| {
            endpoint.connect_fast_open_authorized(
                now,
                local,
                remote,
                initial,
                options.transport,
                cookie,
                policy,
                options.receive_authority,
            )
        })
    }

    /// `outgoing_dscp` is socket/listener policy, never received DSCP. Incoming
    /// TFO receive authority is still the independent local ListenerId policy.
    /// `arrival` is the link the packet arrived on: it scopes a tuple with
    /// an IPv6 link-local address and is otherwise not part of its identity.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn input_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        if self.managed_context != Some(arrival.context()) {
            return Err(EndpointError::Connection(Error::InvalidState).into());
        }
        if let Some(index) = self.predicted_plain_input(ip, Some(&options), bytes) {
            return self
                .input_predicted(now, index, traffic_class, bytes, &metadata, None)
                .map_err(ManagedError::Endpoint);
        }
        self.input_with_factory(
            now,
            arrival,
            ip,
            traffic_class,
            options,
            bytes,
            metadata,
            outgoing_dscp,
            provider,
        )
    }

    // A known, unscoped stream needs no factory transaction. Keep the
    // listener and routing state off the established segment's call frame.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn input_with_factory<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        bytes: &[u8],
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        let zone = (crate::connection::link_local(ip.destination)
            || crate::connection::link_local(ip.source))
        .then_some(arrival);
        // Input the Endpoint discards (invalid/broadcast/multicast source or
        // destination, rejected received route, ...) prepares no path.
        let Some((route, segment)) = self.ingress_admission(ip, zone, options, bytes, metadata)?
        else {
            return Ok(InputDisposition::Dropped);
        };
        let tuple = Tuple {
            local: SocketAddr::new(ip.destination, segment.header.destination_port),
            remote: SocketAddr::new(ip.source, segment.header.source_port),
        };
        let scoped = ScopedTuple { tuple, zone };
        let target = self.lookup(scoped);
        let replacement = self.config.reuse_time_wait
            && match target {
                Some(super::Target::Connection(index)) => {
                    self.slots[index].as_ref().unwrap().connection.state() == State::TimeWait
                }
                Some(super::Target::TimeWait(_)) => true,
                None => false,
            };
        // Only a connection request can open through a listener.
        let listener = ((target.is_none() || replacement)
            && segment.header.flags & (SYN | ACK | RST) == SYN)
            .then(|| self.match_listener(tuple.local, zone))
            .flatten();
        let queued = self.control.len();
        let result = if let Some(id) = listener
            // A SYN a full SYN or accept queue or Endpoint refuses is
            // dropped, and a stale TIME-WAIT reuse answered by its
            // TIME-WAIT, by the ordinary input below without any path
            // transaction.
            && self.passive_room(now, target.filter(|_| replacement), id, scoped, &segment)
        {
            let request = PathFactoryRequest {
                tuple,
                zone,
                role: if replacement {
                    FactoryRole::TimeWaitReplacement
                } else {
                    FactoryRole::Passive
                },
                listener,
                dscp: ntcp_path::Dscp::new(outgoing_dscp)
                    .map_err(|_| EndpointError::Connection(Error::InvalidArgument))?,
                ipv4_options: OutgoingIpv4Options {
                    source_route: route,
                    ..OutgoingIpv4Options::default()
                },
                registration: None,
            };
            let result = self.path_factory(provider, request, |endpoint| {
                endpoint.input_scoped(now, ip, zone, traffic_class, options, bytes, metadata)
            });
            // The provider has no path to answer on (no route, or no path
            // capacity): the listener drops the SYN, as Linux's does one it
            // finds no route for.
            if matches!(result, Err(ManagedError::Provider(_))) {
                self.count_listen_drop(false);
                let len = bytes.len();
                self.drops
                    .record_error(DropReason::IpOutnoroutes, now, len, || {
                        crate::DropSubject::Transport {
                            protocol: 6,
                            source: tuple.remote,
                            destination: tuple.local,
                        }
                    });
            }
            result
        } else {
            // Admitted and looked up above; nothing since changed either.
            self.input_admitted(
                now,
                ip,
                scoped,
                target,
                traffic_class,
                options,
                route,
                &segment,
                metadata,
            )
            .map_err(ManagedError::Endpoint)
        };
        // A stateless IPv6 reply this input queued is sized with the complete
        // header of the path the provider will place it on (on its zone's
        // link when it carries one).
        let dscp = self.config.dscp;
        for entry in self.control.iter_mut().skip(queued) {
            if entry.0.destination.is_ipv6() {
                entry.4 = provider.reply_header_len(entry.0, entry.5, dscp);
            }
        }
        // So is a TIME-WAIT record's ACK.
        if let Some(super::Target::TimeWait(index)) = target
            && ip.destination.is_ipv6()
            && self.time_wait.contains(index)
            && self.time_wait.record(index).tuple == scoped
            && self.time_wait.record(index).owes_output()
        {
            let record = self.time_wait.record(index);
            let reply = IpMetadata {
                source: ip.destination,
                destination: ip.source,
            };
            let header = provider.reply_header_len(reply, zone, record.dscp);
            self.time_wait.record_mut(index).reply_header = header;
        }
        result
    }

    /// Input of a TCP segment in a received IP datagram. The receive queue
    /// may keep its backing frame when it covers these bytes. Reassembly
    /// or option processing can instead supply bytes from a different buffer.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub fn input_backed_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        ip: IpMetadata,
        traffic_class: u8,
        options: Option<&Ipv4Options>,
        bytes: &[u8],
        backing: &mut Option<RxFrame>,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        let same_context = self.managed_context == Some(arrival.context());
        let index = self.predicted_plain_input(ip, options, bytes).filter(|_| same_context);
        self.input_checked_backed(
            now,
            arrival,
            || ip,
            traffic_class,
            options,
            bytes,
            backing,
            metadata,
            outgoing_dscp,
            provider,
            index,
        )
    }

    /// TCP from a complete, unfragmented IPv4 datagram (`datagram`, starting
    /// at the IPv4 header). An option-free header (`version == 4`, `IHL == 5`)
    /// uses the predicted IPv4 fast path directly; any datagram carrying IPv4
    /// options (`IHL > 5`) is parsed and routed through the full admission
    /// path so option and source-route checks cannot be bypassed.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn input_ipv4_backed_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        datagram: &[u8],
        backing: &mut Option<RxFrame>,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        let Some(header) = datagram.first_chunk::<20>() else {
            return Err(EndpointError::Connection(Error::InvalidArgument).into());
        };
        if header[0] == 0x45
            && header[9] == 6
            && u16::from_be_bytes([header[6], header[7]]) & !0x4000 == 0
            && usize::from(u16::from_be_bytes([header[2], header[3]])) == datagram.len()
        {
            let source =
                core::net::Ipv4Addr::from([header[12], header[13], header[14], header[15]]);
            let destination =
                core::net::Ipv4Addr::from([header[16], header[17], header[18], header[19]]);
            return self.input_plain_ipv4_tcp_backed(
                now,
                arrival,
                source,
                destination,
                header[1],
                &datagram[20..],
                backing,
                metadata,
                outgoing_dscp,
                provider,
            );
        }
        self.input_ipv4_non_plain_backed(
            now,
            arrival,
            header,
            datagram,
            backing,
            metadata,
            outgoing_dscp,
            provider,
        )
    }

    /// Deliver a TCP segment from a complete, optionless IPv4 datagram after
    /// the caller has parsed the IP header. `bytes` begins at the TCP header.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn input_plain_ipv4_tcp_backed<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        source: core::net::Ipv4Addr,
        destination: core::net::Ipv4Addr,
        traffic_class: u8,
        bytes: &[u8],
        backing: &mut Option<RxFrame>,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        let same_context = self.managed_context == Some(arrival.context());
        let index = self.predict_ipv4_tcp(destination, source, bytes).filter(|_| same_context);
        self.input_checked_backed(
            now,
            arrival,
            move || IpMetadata {
                source: source.into(),
                destination: destination.into(),
            },
            traffic_class,
            None,
            bytes,
            backing,
            metadata,
            outgoing_dscp,
            provider,
            index,
        )
    }

    #[cold]
    #[allow(clippy::too_many_arguments)]
    fn input_ipv4_non_plain_backed<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        header: &[u8; 20],
        datagram: &[u8],
        backing: &mut Option<RxFrame>,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        if self.managed_context != Some(arrival.context()) {
            return Err(EndpointError::Connection(Error::InvalidState).into());
        }
        let version = header[0] >> 4;
        let ihl = usize::from(header[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let unfragmented = u16::from_be_bytes([header[6], header[7]]) & !0x4000 == 0;
        if version != 4
            || ihl < 20
            || ihl > datagram.len()
            || total_len != datagram.len()
            || header[9] != 6
            || !unfragmented
        {
            return Err(EndpointError::Connection(Error::InvalidArgument).into());
        }
        let ip = IpMetadata {
            source: core::net::Ipv4Addr::from([header[12], header[13], header[14], header[15]])
                .into(),
            destination: core::net::Ipv4Addr::from([
                header[16], header[17], header[18], header[19],
            ])
            .into(),
        };
        let payload = &datagram[ihl..];
        let Ok(options) = Ipv4Options::parse(&datagram[20..ihl], true) else {
            self.drop_input::<()>(DropReason::IpInhdr, ip, payload);
            return Ok(InputDisposition::Dropped);
        };
        let held = backing
            .as_mut()
            .is_some_and(|frame| frame.retain_slice(payload));
        self.input_unpredicted_backed(
            now,
            arrival,
            ip,
            header[1],
            Some(&options),
            payload,
            backing,
            held,
            metadata,
            outgoing_dscp,
            provider,
        )
    }

    // Keep the predicted handoff in the caller. Only the unpredicted path
    // needs the factory arguments and the complete IP metadata.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn input_checked_backed<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        ip: impl FnOnce() -> IpMetadata,
        traffic_class: u8,
        options: Option<&Ipv4Options>,
        bytes: &[u8],
        backing: &mut Option<RxFrame>,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
        index: Option<usize>,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        // A socket can retain an accepted payload within these bytes. If it
        // leaves the frame with the caller, the caller gets the TCP segment.
        let held = backing
            .as_mut()
            .is_some_and(|frame| frame.retain_slice(bytes));
        if let Some(index) = index {
            debug_assert_eq!(self.managed_context, Some(arrival.context()));
            #[cfg(debug_assertions)]
            {
                let at = bytes.as_ptr() as usize;
                self.ingress_bytes = held.then_some(at..at + bytes.len());
            }
            let result = self.input_predicted(
                now,
                index,
                traffic_class,
                bytes,
                &metadata,
                held.then_some(backing),
            );
            #[cfg(debug_assertions)]
            {
                self.ingress_bytes = None;
            }
            return result.map_err(ManagedError::Endpoint);
        }
        self.input_unpredicted_backed(
            now,
            arrival,
            ip(),
            traffic_class,
            options,
            bytes,
            backing,
            held,
            metadata,
            outgoing_dscp,
            provider,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn input_unpredicted_backed<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        ip: IpMetadata,
        traffic_class: u8,
        options: Option<&Ipv4Options>,
        bytes: &[u8],
        backing: &mut Option<RxFrame>,
        held: bool,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        if self.managed_context != Some(arrival.context()) {
            return Err(EndpointError::Connection(Error::InvalidState).into());
        }
        let options = options.copied().unwrap_or_default();
        if !held {
            return self.input_with_factory(
                now,
                arrival,
                ip,
                traffic_class,
                options,
                bytes,
                metadata,
                outgoing_dscp,
                provider,
            );
        }
        // SAFETY: `lent_bytes` serves this input alone, which ends before
        // `end_ingress` (`lend_ingress`).
        let lent_bytes = unsafe { self.lend_ingress(backing.take().unwrap()) };
        let result = self.input_with_factory(
            now,
            arrival,
            ip,
            traffic_class,
            options,
            lent_bytes,
            metadata,
            outgoing_dscp,
            provider,
        );
        *backing = self.end_ingress();
        result
    }

    /// `input_with_path_provider` of a received TCP segment held in `frame`
    /// (IP header removed), whose accepted payload the connection holds as
    /// the frame itself, trimmed, in place of a copy, as `input_frame`
    /// does. The frame is put in `back` unless the receive queue holds it,
    /// for the caller to record a discard from its bytes or keep it for a
    /// retry (an `OutputReserved` refusal takes nothing from it); `back` is
    /// left None when the queue holds it. A frame the queue took and let go
    /// again in the same input comes back trimmed to the part it took;
    /// bytes the caller read through it before stay valid until it is
    /// dropped.
    // Always inlined: as a call of its own it passes the input's arguments
    // once more, which the copying entry does not.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    pub fn input_frame_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        ip: IpMetadata,
        traffic_class: u8,
        options: Ipv4Options,
        frame: RxFrame,
        back: &mut Option<RxFrame>,
        metadata: crate::RxPacketMetadata,
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<InputDisposition, ManagedError<P::Error>> {
        // SAFETY: `bytes` serves this input alone, which ends before
        // `end_ingress` (`lend_ingress`).
        let bytes = unsafe { self.lend_ingress(frame) };
        let result = self.input_with_path_provider(
            now,
            arrival,
            ip,
            traffic_class,
            options,
            bytes,
            metadata,
            outgoing_dscp,
            provider,
        );
        *back = self.end_ingress();
        result
    }

    /// Use the Endpoint's own wildcard/exact listener precedence when selecting
    /// outbound listener policy before a managed passive factory transaction.
    pub fn matching_listener(&self, local: SocketAddr) -> Option<ListenerId> {
        self.match_listener(local, None)
    }

    /// `matching_listener` for a scoped local address.
    pub fn matching_scoped_listener(
        &self,
        local: SocketAddr,
        zone: Option<ntcp_path::LinkId>,
    ) -> Option<ListenerId> {
        self.match_listener(local, zone)
    }

    /// Roll back an active factory before any SYN was submitted. A reservation
    /// or any committed SYN makes this unavailable: those owners must retain
    /// their ordinary final-output/TIME-WAIT lifetime instead. This permits
    /// embeddings to cancel fallible pre-output socket options without needing
    /// an output poll, another reservation lane, or a fabricated transmission.
    pub fn cancel_unsubmitted_open(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        if !self.slot(id)?.connection.unsubmitted_active_open() {
            return Err(Error::InvalidState.into());
        }
        self.reclaim(id.slot);
        Ok(())
    }

    /// Transport ceilings of a retained connection, for administrative
    /// reporting. A pure read.
    pub fn transport_ceilings(
        &self,
        id: ConnectionId,
    ) -> Result<crate::TransportCeilings, EndpointError> {
        Ok(self.retained_slot(id)?.connection.transport_ceilings())
    }

    /// The connection's administrative search transition (the targeted
    /// attempt, its deferral reason or clipping bound), for administrative
    /// reporting. A pure read.
    pub fn administrative_search(
        &self,
        id: ConnectionId,
    ) -> Result<Option<crate::AdministrativeSearch>, EndpointError> {
        Ok(self.retained_slot(id)?.connection.administrative_search())
    }

    pub fn retained_tuple(&self, id: ConnectionId) -> Result<Tuple, EndpointError> {
        Ok(self.retained_slot(id)?.connection.tuple())
    }

    pub fn retained_scoped_tuple(&self, id: ConnectionId) -> Result<ScopedTuple, EndpointError> {
        Ok(self.retained_slot(id)?.connection.scoped_tuple())
    }

    // The state of a connection, released or not, until it is reclaimed.
    pub fn retained_state(&self, id: ConnectionId) -> Result<crate::State, EndpointError> {
        Ok(self.retained_slot(id)?.connection.state())
    }

    pub fn managed_path(&self, id: ConnectionId) -> Result<ManagedPathInfo, EndpointError> {
        let slot = self.retained_slot(id)?;
        let connection = &slot.connection;
        let route = self.managed_route(id)?;
        Ok(ManagedPathInfo {
            binding: connection.cold.managed_path.ok_or(Error::InvalidState)?,
            tuple: connection.tuple(),
            zone: route.zone,
            forwarding_destination: route.forwarding_destination,
            ip_header_len: connection.ip_header_len(),
            ordinary_ip_budget: route.ordinary_ip_budget,
        })
    }

    /// The route-selecting part of `managed_path`, for providers that check
    /// it on every packet.
    pub fn managed_route(&self, id: ConnectionId) -> Result<ManagedRoute, EndpointError> {
        let slot = self.retained_slot(id)?;
        let connection = &slot.connection;
        let binding = connection
            .cold.managed_path
            .as_ref()
            .ok_or(Error::InvalidState)?;
        Ok(ManagedRoute {
            client: binding.client,
            stamp: binding.snapshot.stamp(),
            dscp: slot.dscp,
            zone: connection.scoped_tuple().zone(),
            forwarding_destination: slot.forwarding_destination(),
            ip_header_len: connection.ip_header_len(),
            ordinary_ip_budget: connection.path_payload_limit() as u32
                + u32::from(connection.ip_header_len()),
        })
    }

    /// Check the route selectors and bound snapshot of a retained generation.
    /// A provider that already applied this snapshot can reuse its forwarding
    /// decision without requesting transport payload ceilings.
    pub fn managed_route_matches(&self, id: ConnectionId, route: &ManagedRoute) -> bool {
        let Ok(slot) = self.retained_slot(id) else {
            return false;
        };
        slot.matches_route(route, slot.forwarding_destination())
    }

    /// Read-only: whether `apply_path_budget(id, path)` would succeed now
    /// (binding authority and a budget that carries the connection's
    /// complete headers and one payload octet). Changes nothing, so a
    /// provider can validate every client before committing a change.
    pub fn validate_path_budget(&self, id: ConnectionId, path: &PreparedPath) -> Result<(), EndpointError> {
        let connection = &self.retained_slot(id)?.connection;
        connection.check_managed_budget(path)?;
        if !connection.represents_budget(path) {
            return Err(crate::Error::InvalidArgument.into());
        }
        Ok(())
    }

    /// Apply without refreshing local PMTU search or creating repair work.
    /// Notification acknowledgement belongs to the provider only after success.
    pub fn apply_path_budget(
        &mut self,
        id: ConnectionId,
        path: PreparedPath,
    ) -> Result<(), EndpointError> {
        let dscp = path.snapshot.key().dscp().value();
        let slot = self.retained_slot_mut(id)?;
        // The binding already applied, under the same class: nothing changes,
        // so nothing needs rescheduling. Path providers apply the current
        // binding again on every packet they authorize.
        if !slot.connection.apply_managed_budget(path)? && slot.dscp == dscp {
            return Ok(());
        }
        slot.dscp = dscp;
        self.fast_path_drop_slot_egress(id.slot);
        // Only future suffix selection uses this metadata. Already returned
        // attempt bytes retain their old metadata and fail the host barrier.
        if let Some(index) = self.reservation_of(Some(id)) {
            self.reservations[index]
                .current
                .as_mut()
                .unwrap()
                .packet
                .dscp = dscp;
        }
        self.refresh(id.slot);
        Ok(())
    }

    /// `poll_reserved_transmit` for a managed Endpoint: a stateless IPv6
    /// reply selected now is sized with the complete IP header of the path
    /// `provider` selects for it now (`PathProvider::reply_header_len`), not
    /// the one sampled when it was queued, so a route replaced in between
    /// neither refuses a reply that fits its new path nor sizes it for the
    /// old one. A reply that cannot fit even the new path is still dropped
    /// and counted (`oversized_control_replies`).
    pub fn poll_reserved_transmit_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        provider: &mut P,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let dscp = self.config.dscp;
        let mut reply = |ip, zone| provider.reply_header_len(ip, zone, dscp);
        let polled = self.poll_reserved_any(now, out, budget, true, Some(&mut reply))?;
        self.polled(polled)
    }

    /// `poll_reserved_stateless_transmit` with drain-time reply sizing
    /// (`poll_reserved_transmit_with_path_provider`).
    pub fn poll_reserved_stateless_transmit_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        provider: &mut P,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let dscp = self.config.dscp;
        let mut reply = |ip, zone| provider.reply_header_len(ip, zone, dscp);
        let polled =
            self.poll_reserved_selected(now, out, budget, None, true, None, Some(&mut reply))?;
        self.polled(polled)
    }

    /// Metadata for exactly the currently selected physical segment, including
    /// software-GSO and repaired suffixes, rather than aggregate byte length.
    pub fn transmit_attempt_packet(&self, attempt: crate::TransmitAttempt) -> Option<Transmit> {
        self.transmit_attempt_packet_ref(attempt).copied()
    }

    /// Borrow the current physical segment metadata for a live attempt.
    pub fn transmit_attempt_packet_ref(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<&Transmit> {
        let r = self
            .reservations
            .get(attempt.reservation)?
            .current
            .as_ref()?;
        (r.attempt == Some(attempt)).then(|| r.emitted())
    }

    /// The link scoping exactly the currently selected attempt's packet,
    /// present only when one of its addresses is IPv6 link-local: its
    /// connection's zone, or for a stateless reply the arrival link of the
    /// input that caused it. Such a packet leaves only on that link. None
    /// when `attempt` is not current.
    pub fn transmit_attempt_zone(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<Option<ntcp_path::LinkId>> {
        let r = self
            .reservations
            .get(attempt.reservation)?
            .current
            .as_ref()?;
        (r.attempt == Some(attempt)).then_some(r.zone)
    }

    /// Count the current stateless reply `attempt` as undeliverable: the
    /// link of its zone was removed or replaced, so it can leave on no link.
    /// Counts each reservation once however often its provider refuses it;
    /// the embedding then discards the certainly unsubmitted attempt
    /// (`reject_unsubmitted`). False, counting nothing, for a connection's
    /// packet, an unscoped reply or an attempt that is not current.
    pub fn count_undeliverable_reply(&mut self, attempt: crate::TransmitAttempt) -> bool {
        let Some(r) = self
            .reservations
            .get_mut(attempt.reservation)
            .and_then(|slot| slot.current.as_mut())
        else {
            return false;
        };
        if r.attempt != Some(attempt) || r.packet.connection.is_some() || r.zone.is_none() {
            return false;
        }
        if !r.undeliverable {
            r.undeliverable = true;
            self.undeliverable_control += 1;
        }
        true
    }

    pub fn transmit_discovery_intent(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<crate::DiscoveryIntent> {
        self.discovery_intent(attempt).copied()
    }

    // The intent in place: only a probe's is copied out.
    fn discovery_intent(&self, attempt: crate::TransmitAttempt) -> Option<&crate::DiscoveryIntent> {
        let r = self
            .reservations
            .get(attempt.reservation)?
            .current
            .as_ref()?;
        if r.attempt != Some(attempt) || !r.probe || r.repaired {
            return None;
        }
        r.departure.as_ref()?;
        self.retained_slot(r.packet.connection?)
            .ok()?
            .connection
            .cold.last_discovery
            .as_ref()
    }
}

#[cfg(test)]
mod managed_results_tests {
    use super::*;

    #[test]
    fn neighbor_progress_is_consumed_without_a_delivered_timestamp() {
        let local = SocketAddr::from(([192, 0, 2, 1], 40001));
        let remote = SocketAddr::from(([192, 0, 2, 2], 80));
        let mut ep = Endpoint::for_local_address(EndpointConfig::default(), [1; 32], 0, local.ip())
            .unwrap();
        let owner = ep.connect(0, local, remote).unwrap();
        let slot = ep.slot(owner).unwrap();
        let una = slot.connection.unacknowledged();
        for needed in [false, true] {
            let mut mark = una.wrapping_sub(1);
            assert_eq!(slot.take_neighbor_confirmation(&mut mark, needed), None);
            assert_eq!(mark, una);
        }
    }

    fn sample_prepared_path() -> PreparedPath {
        use ntcp_path::{
            ContextId, Dscp, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest, PathService,
            Route, ScopedAddress,
        };
        let mut service = PathService::new(
            ContextId::new(101),
            Limits {
                links: 1,
                sources: 1,
                source_owners: 1,
                routes: 1,
                paths: 1,
                clients: 1,
            },
            [1; 16],
        )
        .unwrap();
        let link = service.register_link(InterfaceKey(1), 1500).unwrap();
        let source = service
            .register_source(
                ScopedAddress::new(IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 1)), None)
                    .unwrap(),
                link,
            )
            .unwrap();
        service
            .add_route(Route {
                destination: IpPrefix::new(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), 0)
                    .unwrap(),
                source: None,
                dscp: None,
                link,
                next_hop: NextHop::OnLink,
                metric: 0,
            })
            .unwrap();
        let (client, snapshot) = service
            .acquire(PathRequest {
                source,
                destination: ScopedAddress::new(
                    IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 2)),
                    None,
                )
                .unwrap(),
                dscp: Dscp::new(0).unwrap(),
            })
            .unwrap();
        PreparedPath { client, snapshot }
    }

    #[test]
    fn inactive_managed_results_reads_and_writes_do_not_panic() {
        assert_eq!(
            core::mem::size_of::<ManagedResults>(),
            core::mem::size_of::<usize>()
        );
        let mut results = ManagedResults::new(false).unwrap();
        assert!(results.active_mut().is_none());
        assert!(!results.unpublished());
        assert!(results.pending.is_none());
        assert!(results.applied.is_none());
        assert!(results.receipt.is_none());
        assert!(results.confirmed.is_none());

        let binding = sample_prepared_path();
        let report = CorrelatedPmtu {
            segment: CorrelatedSegment {
                start: 1,
                end: 1401,
                ip_packet_len: 1440,
                ip_header_len: 20,
            },
            quoted_packet_len: 1440,
            candidate_mtu: 1200,
            current_path: true,
            path_estimate: Some(1500),
        };
        let pending = PendingPmtuApplied {
            binding,
            report,
            host_estimate: 1500,
            applied_mtu: 1200,
        };
        let intent = crate::DiscoveryIntent {
            binding,
            ip_packet_len: 1440,
            selected_at: 10,
        };
        let receipt = PhysicalReceipt {
            ip_packet_len: 1440,
            dont_fragment: true,
        };

        // None of these writes may panic when storage is inactive.
        results.set_pending(Some((1, pending)));
        results.set_receipt(((Seq(1), Seq(1401), 1440), intent, receipt));
        results.clear_probe();
        results.clear();
        assert_eq!(results.take_applied(), None);
        assert_eq!(results.take_confirmed(), None);
        assert!(!results.unpublished());
        assert!(results.pending.is_none());
        assert!(results.receipt.is_none());
    }

    #[test]
    fn active_managed_results_stores_clears_and_handles_oom() {
        let oom = crate::allocation_tests::fail_after(0, || ManagedResults::new(true));
        assert_eq!(oom.unwrap_err(), Error::NoMemory);

        let binding = sample_prepared_path();
        let report = CorrelatedPmtu {
            segment: CorrelatedSegment {
                start: 1,
                end: 1401,
                ip_packet_len: 1440,
                ip_header_len: 20,
            },
            quoted_packet_len: 1440,
            candidate_mtu: 1200,
            current_path: true,
            path_estimate: Some(1500),
        };
        let applied = PendingPmtuApplied {
            binding,
            report,
            host_estimate: 1500,
            applied_mtu: 1200,
        };
        let intent = crate::DiscoveryIntent {
            binding,
            ip_packet_len: 1440,
            selected_at: 10,
        };
        let receipt = PhysicalReceipt {
            ip_packet_len: 1440,
            dont_fragment: true,
        };
        let confirmed = ConfirmedProbe { intent, receipt };

        let mut results = ManagedResults::new(true).unwrap();
        results.set_pending(Some((7, applied)));
        results.set_receipt(((Seq(1), Seq(1401), 1440), intent, receipt));
        results.active_mut().unwrap().applied = Some(applied);
        results.active_mut().unwrap().confirmed = Some(confirmed);
        assert!(results.unpublished());
        assert_eq!(results.pending.map(|(id, _)| id), Some(7));

        // `clear_probe` leaves pending/applied intact.
        results.clear_probe();
        assert!(results.receipt.is_none());
        assert!(results.confirmed.is_none());
        assert!(results.unpublished());
        assert_eq!(results.take_applied(), Some(applied));
        assert!(!results.unpublished());

        // `clear` resets all fields while keeping the boxed storage alive.
        results.active_mut().unwrap().confirmed = Some(confirmed);
        results.clear();
        assert!(results.active_mut().is_some());
        assert!(results.pending.is_none());
        assert_eq!(results.take_confirmed(), None);
    }
}

#[cfg(test)]
mod commit7_managed_ingress_tests {
    use super::*;
    use alloc::{vec, vec::Vec};
    use core::net::{IpAddr, Ipv4Addr, SocketAddr};
    use ntcp_path::{
        ContextId, InterfaceKey, IpPrefix, Limits, LinkId, NextHop, PathRequest, PathService,
        Route, ScopedAddress,
    };

    struct SimpleProvider {
        service: PathService,
        link: LinkId,
        source: ntcp_path::SourceId,
    }

    impl SimpleProvider {
        fn new(context: u64, local: Ipv4Addr) -> Self {
            let mut service = PathService::new(
                ContextId::new(context),
                Limits {
                    links: 2,
                    sources: 2,
                    source_owners: 2,
                    routes: 4,
                    paths: 8,
                    clients: 8,
                },
                [context as u8; 16],
            )
            .unwrap();
            let link = service.register_link(InterfaceKey(1), 1500).unwrap();
            let source = service
                .register_source(ScopedAddress::new(IpAddr::V4(local), None).unwrap(), link)
                .unwrap();
            service
                .add_route(Route {
                    destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
                    source: None,
                    dscp: None,
                    link,
                    next_hop: NextHop::OnLink,
                    metric: 0,
                })
                .unwrap();
            Self {
                service,
                link,
                source,
            }
        }
    }

    impl PathProvider for SimpleProvider {
        type Error = ntcp_path::Error;

        fn prepare(
            &mut self,
            request: PathFactoryRequest,
        ) -> Result<crate::PreparedFactory, Self::Error> {
            let (client, snapshot) = self.service.acquire(PathRequest {
                source: self.source,
                destination: ScopedAddress::new(request.tuple.remote.ip(), request.zone).unwrap(),
                dscp: request.dscp,
            })?;
            Ok(crate::PreparedFactory {
                path: PreparedPath { client, snapshot },
                receive: crate::ReceiveIpCapability::new(self.service.context(), false, 1500)
                    .unwrap(),
            })
        }

        fn commit(&mut self, _prepared: PreparedPath, _owner: ConnectionId) {}

        fn cancel(&mut self, prepared: PreparedPath) {
            let _ = self.service.release(prepared.client);
        }
    }

    fn build_ipv4_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ip_options: &[u8],
        tcp_payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(ip_options.len() % 4, 0);
        let ihl_bytes = 20 + ip_options.len();
        let total_len = ihl_bytes + tcp_payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = (4 << 4) | ((ihl_bytes / 4) as u8);
        pkt[1] = 0;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..ihl_bytes].copy_from_slice(ip_options);
        let csum = ntcp_ip_common::checksum(&pkt[..ihl_bytes]);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt[ihl_bytes..].copy_from_slice(tcp_payload);
        pkt
    }

    fn drain(ep: &mut Endpoint, now: Instant) -> Vec<(Transmit, Vec<u8>)> {
        let mut out = [0u8; 2048];
        let mut pkts = Vec::new();
        for _ in 0..16 {
            let p = ep.poll_transmit(now, &mut out, 16).unwrap();
            let Some(pkt) = p.packet else { break };
            pkts.push((pkt, out[..pkt.len].to_vec()));
            if !p.more_work {
                break;
            }
        }
        pkts
    }

    fn setup_managed_pair(
        ipv4_options_enabled: bool,
    ) -> (
        Endpoint,
        SimpleProvider,
        Endpoint,
        SimpleProvider,
        ConnectionId,
        ConnectionId,
    ) {
        let a_ip = Ipv4Addr::new(10, 0, 0, 1);
        let b_ip = Ipv4Addr::new(10, 0, 0, 2);
        let mut pa = SimpleProvider::new(1, a_ip);
        let mut pb = SimpleProvider::new(2, b_ip);

        let cfg = EndpointConfig {
            max_connections: 8,
            max_listeners: 4,
            ipv4_options_enabled,
            connection: ConnectionConfig {
                nagle: false,
                delayed_ack_us: 0,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let mut a = Endpoint::for_local_address(cfg.clone(), [1; 32], 0, IpAddr::V4(a_ip)).unwrap();
        let mut b = Endpoint::for_local_address(cfg, [2; 32], 0, IpAddr::V4(b_ip)).unwrap();
        a.enable_managed_paths(pa.service.context()).unwrap();
        b.enable_managed_paths(pb.service.context()).unwrap();

        let listener = b.listen(SocketAddr::new(IpAddr::V4(b_ip), 80), 4).unwrap();
        let client = a
            .connect_with_path_provider(
                100,
                SocketAddr::new(IpAddr::V4(a_ip), 40001),
                SocketAddr::new(IpAddr::V4(b_ip), 80),
                ManagedOpenOptions {
                    transport: ActiveOpenOptions::from(&EndpointConfig::default().connection),
                    dscp: 0,
                    ipv4_options: OutgoingIpv4Options::default(),
                    registration: None,
                    receive_authority: None,
                },
                &mut pa,
            )
            .unwrap();
        let syn = drain(&mut a, 100);
        b.input_with_path_provider(
            110,
            pb.link,
            syn[0].0.ip,
            0,
            Ipv4Options::default(),
            &syn[0].1,
            Default::default(),
            0,
            &mut pb,
        )
        .unwrap();
        let syn_ack = drain(&mut b, 110);
        a.input_with_path_provider(
            120,
            pa.link,
            syn_ack[0].0.ip,
            0,
            Ipv4Options::default(),
            &syn_ack[0].1,
            Default::default(),
            0,
            &mut pa,
        )
        .unwrap();
        let ack = drain(&mut a, 120);
        b.input_with_path_provider(
            130,
            pb.link,
            ack[0].0.ip,
            0,
            Ipv4Options::default(),
            &ack[0].1,
            Default::default(),
            0,
            &mut pb,
        )
        .unwrap();
        let server = b.accept(listener).unwrap();
        (a, pa, b, pb, client, server)
    }

    #[test]
    fn input_ipv4_backed_segment_checks_wire_lengths_on_a_live_tuple() {
        let (mut client, _, mut server, mut provider, sender, receiver) = setup_managed_pair(false);
        client.write(sender, b"data").unwrap();
        let (packet, mut segment) = drain(&mut client, 200).pop().unwrap();
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (packet.ip.source, packet.ip.destination)
        else {
            unreachable!()
        };
        assert!(server.predict_ipv4_tcp(destination, source, &segment).is_some());
        for (len, reason) in [
            (usize::from(u16::MAX) + 1, DropReason::PktTooBig),
            (usize::from(u16::MAX) - 19, DropReason::PktTooBig),
            (19, DropReason::PktTooSmall),
        ] {
            segment.resize(len, 0);
            let before = server.drop_counts().get(reason);
            let disposition = server
                .input_plain_ipv4_tcp_backed(
                    210,
                    provider.link,
                    source,
                    destination,
                    0,
                    &segment,
                    &mut None,
                    crate::RxPacketMetadata {
                        tcp_checksum_verified: true,
                        ..Default::default()
                    },
                    0,
                    &mut provider,
                )
                .unwrap();
            assert_eq!(disposition, InputDisposition::Dropped);
            assert_eq!(server.drop_counts().get(reason), before + 1);
        }
        assert_eq!(server.readable_bytes(receiver).unwrap(), 0);
    }

    #[test]
    fn input_ipv4_backed_never_bypasses_options_admission_or_source_route_refusal() {
        let a_ip = Ipv4Addr::new(10, 0, 0, 1);
        let b_ip = Ipv4Addr::new(10, 0, 0, 2);

        // Case 1: ipv4_options_enabled = false, established connection with warmed TupleTable hint.
        let (mut a, pa, mut b, mut pb, client, server) = setup_managed_pair(false);

        // Send one plain packet first so TupleTable hint predicts `server`.
        a.write(client, b"warm").unwrap();
        let warm = drain(&mut a, 200);
        let warm_ip = build_ipv4_packet(a_ip, b_ip, &[], &warm[0].1);
        let mut warm_frame = Some(RxFrame::copy_from_slice(&warm_ip));
        let warm_slice = unsafe {
            core::slice::from_raw_parts(
                warm_frame.as_ref().unwrap().as_ptr(),
                warm_frame.as_ref().unwrap().len(),
            )
        };
        // A matching live tuple still cannot predict across managed contexts.
        assert!(b.predict_ipv4_tcp(b_ip, a_ip, &warm[0].1).is_some());
        let invalid = Err(ManagedError::Endpoint(EndpointError::Connection(
            Error::InvalidState,
        )));
        assert_eq!(
            b.input_backed_with_path_provider(
                210,
                pa.link,
                warm[0].0.ip,
                0,
                None,
                &warm_slice[20..],
                &mut None,
                Default::default(),
                0,
                &mut pb
            ),
            invalid
        );
        assert_eq!(
            b.input_ipv4_backed_with_path_provider(
                210,
                pa.link,
                warm_slice,
                &mut warm_frame,
                Default::default(),
                0,
                &mut pb
            ),
            invalid
        );
        assert_eq!(warm_frame.as_deref(), Some(&warm_slice[20..]));
        assert_eq!(b.readable_bytes(server).unwrap(), 0);
        assert_eq!(
            b.input_ipv4_backed_with_path_provider(
                210,
                pb.link,
                warm_slice,
                &mut warm_frame,
                Default::default(),
                0,
                &mut pb,
            )
            .unwrap(),
            InputDisposition::Processed
        );
        assert!(warm_frame.is_none(), "plain in-order frame should be retained by RxQueue");
        let mut buf = [0u8; 32];
        assert_eq!(b.read(server, &mut buf).unwrap(), 4);
        assert_eq!(&buf[..4], b"warm");
        // Confirm hint IS warm for this 4-tuple!
        assert!(b.predict_ipv4_tcp(b_ip, a_ip, &warm[0].1).is_some());

        // Now send a packet carrying an IPv4 LSRR source-route option (IHL = 7, 28 bytes).
        a.write(client, b"source-routed").unwrap();
        let sr_tcp = drain(&mut a, 300);
        let lsrr = [131u8, 7, 8, 10, 0, 0, 99, 0]; // LSRR + EOOL padding to 8 bytes
        let sr_ip = build_ipv4_packet(a_ip, b_ip, &lsrr, &sr_tcp[0].1);
        let mut sr_frame = Some(RxFrame::copy_from_slice(&sr_ip));
        let sr_slice = unsafe {
            core::slice::from_raw_parts(
                sr_frame.as_ref().unwrap().as_ptr(),
                sr_frame.as_ref().unwrap().len(),
            )
        };
        let refused_before = b.drop_counts().get(DropReason::IpSourceRouteRefused);
        let disp = b
            .input_ipv4_backed_with_path_provider(
                310,
                pb.link,
                sr_slice,
                &mut sr_frame,
                Default::default(),
                0,
                &mut pb,
            )
            .unwrap();
        assert_eq!(disp, InputDisposition::Dropped);
        assert_eq!(
            b.drop_counts().get(DropReason::IpSourceRouteRefused),
            refused_before + 1,
            "LSRR packet must be refused via ingress_admission, never admitted on option-free fast path"
        );
        assert_eq!(b.readable_bytes(server).unwrap(), 0);
        assert!(sr_frame.is_some());

        // Malformed / non-TCP datagram must fail fast with InvalidArgument.
        let mut bad_proto = sr_ip.clone();
        bad_proto[9] = 17; // UDP
        let mut none_frame = None;
        assert_eq!(
            b.input_ipv4_backed_with_path_provider(
                320,
                pb.link,
                &bad_proto,
                &mut none_frame,
                Default::default(),
                0,
                &mut pb,
            ),
            Err(ManagedError::Endpoint(EndpointError::Connection(
                Error::InvalidArgument
            )))
        );

        // Case 2: ipv4_options_enabled = true with Record Route option (IHL = 7).
        // Verify received IPv4 options ARE recorded on the socket (not bypassed by option-free fast path).
        let (mut a2, _pa2, mut b2, mut pb2, client2, server2) = setup_managed_pair(true);
        a2.write(client2, b"rr-data").unwrap();
        let rr_tcp = drain(&mut a2, 400);
        // Record Route option: kind=7, len=7, ptr=8, 1 recorded addr (10.0.0.5), EOOL pad.
        let rr = [7u8, 7, 8, 10, 0, 0, 5, 0];
        let rr_ip = build_ipv4_packet(a_ip, b_ip, &rr, &rr_tcp[0].1);
        let mut rr_frame = Some(RxFrame::copy_from_slice(&rr_ip));
        let rr_slice = unsafe {
            core::slice::from_raw_parts(
                rr_frame.as_ref().unwrap().as_ptr(),
                rr_frame.as_ref().unwrap().len(),
            )
        };
        assert_eq!(
            b2.input_ipv4_backed_with_path_provider(
                410,
                pb2.link,
                rr_slice,
                &mut rr_frame,
                Default::default(),
                0,
                &mut pb2,
            )
            .unwrap(),
            InputDisposition::Processed
        );
        let saved = b2
            .received_ipv4_options(server2)
            .unwrap()
            .expect("received IPv4 options must be saved");
        assert!(!saved.is_empty());

        // Also check managed_route_matches, next_managed_progress and
        // take_neighbor_confirmation.
        let route = b2.managed_route(server2).unwrap();
        assert!(b2.managed_route_matches(server2, &route));
        let mut wrong_route = route;
        wrong_route.dscp = route.dscp.wrapping_add(1);
        assert!(!b2.managed_route_matches(server2, &wrong_route));

        // Deliver an ACK to client2: its forward progress waits for its next
        // transmission (take_neighbor_confirmation, once, with the
        // acknowledged data's send time), not the results queue.
        let ack_b2 = drain(&mut b2, 410);
        let mut pa2_tmp = SimpleProvider::new(1, a_ip);
        let _ = a2.input_with_path_provider(
            420,
            pa2_tmp.link,
            ack_b2[0].0.ip,
            0,
            Ipv4Options::default(),
            &ack_b2[0].1,
            Default::default(),
            0,
            &mut pa2_tmp,
        );
        assert_eq!(a2.next_managed_progress(), None);
        assert_eq!(a2.take_neighbor_confirmation(client2), Some(400));
        assert_eq!(a2.take_neighbor_confirmation(client2), None);
    }
}
