use super::*;
use crate::{
    FactoryRole, ManagedError, ManagedOpenOptions, ManagedPathInfo, ManagedRoute,
    PathFactoryRequest, PathProvider, PreparedPath,
};

impl Slot {
    pub(super) fn matches_route(&self, route: &ManagedRoute, destination: IpAddr) -> bool {
        let connection = &self.connection;
        connection.cold.managed_path.as_ref().is_some_and(|b| {
            b.client == route.client && b.snapshot.stamp() == route.stamp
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

/// Host-certified span and IP lengths of one physically submitted TCP segment.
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
    pub quoted_packet_len: u32,
    pub candidate_mtu: u32,
    pub current_path: bool,
    pub path_estimate: Option<u32>,
}

/// Host certification for a definitely-submitted physical packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalReceipt {
    pub ip_packet_len: u32,
    pub dont_fragment: bool,
}

/// A deferred report applied at the quoted data's timeout with its provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingPmtuApplied {
    pub(crate) binding: PreparedPath,
    pub(crate) report: CorrelatedPmtu,
    pub(crate) host_estimate: u32,
    pub(crate) applied_mtu: u32,
}
impl PendingPmtuApplied {
    pub const fn binding(self) -> PreparedPath { self.binding }
    pub const fn report(self) -> CorrelatedPmtu { self.report }
    pub const fn host_estimate(self) -> u32 { self.host_estimate }
    pub const fn applied_mtu(self) -> u32 { self.applied_mtu }
}

/// Confirmed delivery of an authenticated probe with its physical receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedProbe {
    pub(crate) intent: crate::DiscoveryIntent,
    pub(crate) receipt: PhysicalReceipt,
}
impl ConfirmedProbe {
    pub const fn intent(self) -> crate::DiscoveryIntent { self.intent }
    pub const fn receipt(self) -> PhysicalReceipt { self.receipt }
}

/// Connection-local discovery publication state (pre-allocated when discovery is enabled).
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
        self.0.as_ref().is_some_and(|s| s[0].applied.is_some() || s[0].confirmed.is_some())
    }

    pub(crate) fn clear(&mut self) {
        if let Some(r) = self.active_mut() {
            *r = Publications::default();
        }
    }

    pub(crate) fn clear_probe(&mut self) {
        if let Some(r) = self.active_mut() {
            r.receipt = None;
            r.confirmed = None;
        }
    }

    pub(crate) fn set_pending(&mut self, pending: Option<(u64, PendingPmtuApplied)>) {
        if let Some(r) = self.active_mut() {
            r.pending = pending;
        }
    }

    pub(crate) fn set_receipt(
        &mut self,
        receipt: ((Seq, Seq, u32), crate::DiscoveryIntent, PhysicalReceipt),
    ) {
        if let Some(r) = self.active_mut() {
            r.receipt = Some(receipt);
        }
    }

    pub(crate) fn take_applied(&mut self) -> Option<PendingPmtuApplied> {
        self.active_mut().and_then(|r| r.applied.take())
    }

    pub(crate) fn take_confirmed(&mut self) -> Option<ConfirmedProbe> {
        self.active_mut().and_then(|r| r.confirmed.take())
    }
}

impl core::ops::Deref for ManagedResults {
    type Target = Publications;

    fn deref(&self) -> &Publications {
        const EMPTY: Publications =
            Publications { pending: None, applied: None, receipt: None, confirmed: None };
        self.0.as_ref().map_or(&EMPTY, |state| &state[0])
    }
}

impl Endpoint {
    pub fn correlated_pmtu_feedback(
        &mut self,
        now: Instant,
        id: ConnectionId,
        report: CorrelatedPmtu,
    ) -> Result<crate::PmtuReport, EndpointError> {
        self.correlated_pmtu_report(now, id, report, None)
    }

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

    pub fn take_pending_pmtu_applied(
        &mut self,
        id: ConnectionId,
    ) -> Result<Option<PendingPmtuApplied>, EndpointError> {
        self.slot(id)?;
        Ok(self.slots[id.slot].as_mut().unwrap().connection.cold.managed_results.take_applied())
    }

    pub fn has_unpublished_results(&self, id: ConnectionId) -> Result<bool, EndpointError> {
        Ok(self.slot(id)?.connection.cold.managed_results.unpublished())
    }

    #[inline]
    pub fn progress_pending(&self) -> bool {
        !self.progress.is_empty()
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

    #[inline]
    pub fn latest_clock(&self) -> Instant {
        self.now
    }

    #[inline]
    pub fn take_neighbor_confirmation(&mut self, owner: ConnectionId) -> Option<Instant> {
        let slot = owner.retained_slot(&self.slots).ok()?;
        slot.take_neighbor_confirmation(&mut self.progress_una[owner.slot], true)
    }

    pub fn quoted_segment(
        &self,
        tuple: ScopedTuple,
        sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
    ) -> Option<(ConnectionId, Option<CorrelatedSegment>)> {
        self.quoted_segment_with_candidate(tuple, sequence, ip_packet_len, ip_header_len, None, |_| {
            None
        })
    }

    pub fn quoted_segment_with_candidate(
        &self,
        tuple: ScopedTuple,
        sequence: u32,
        ip_packet_len: u32,
        ip_header_len: u16,
        candidate_mtu: Option<u32>,
        path_estimate: impl FnOnce(ConnectionId) -> Option<u32>,
    ) -> Option<(ConnectionId, Option<CorrelatedSegment>)> {
        let id = self.scoped_connection_id(tuple)?;
        ip_packet_len.checked_sub(u32::from(ip_header_len))?;
        let seg = self
            .slot(id)
            .ok()?
            .connection
            .quoted_segment_for_packet_with_candidate(
                sequence,
                ip_packet_len,
                ip_header_len,
                candidate_mtu,
                || path_estimate(id),
            );
        Some((id, seg))
    }

    pub fn take_confirmed_probe(
        &mut self,
        id: ConnectionId,
    ) -> Result<Option<ConfirmedProbe>, EndpointError> {
        self.slot(id)?;
        Ok(self.slots[id.slot].as_mut().unwrap().connection.cold.managed_results.take_confirmed())
    }

    pub fn accept_transmit_submitted(
        &mut self,
        now: Instant,
        attempt: crate::TransmitAttempt,
        receipt: PhysicalReceipt,
    ) -> Result<bool, EndpointError> {
        self.accept_transmit_receipt(now, attempt, Some(receipt))
    }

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

    pub fn caller_timebase(&self) -> crate::CallerTimebase { self.config.connection.timebase }
    pub fn max_connections(&self) -> usize { self.config.max_connections }
    pub fn managed_context(&self) -> Option<ntcp_path::ContextId> { self.managed_context }

    pub fn admits_scoped_datagram(
        &self,
        check: AddressValidation,
        zone: Option<ntcp_path::LinkId>,
    ) -> bool {
        if self.managed_context.is_none()
            || !zone.is_none_or(|z| Some(z.context()) == self.managed_context)
        {
            return false;
        }
        let ok = match check {
            AddressValidation::Bind { local } => {
                unzoned_link_local(local) == zone.is_some() && valid_address(local)
            }
            AddressValidation::Open { local: a, remote: b }
            | AddressValidation::Incoming { source: a, destination: b } => {
                (unzoned_link_local(a) || unzoned_link_local(b)) == zone.is_some()
                    && valid_address(a)
                    && valid_address(b)
                    && a.is_ipv4() == b.is_ipv4()
            }
            AddressValidation::Route { .. } => false,
        };
        ok && self.address_policy.allows(check)
    }

    fn path_factory<P: PathProvider, T>(
        &mut self,
        provider: &mut P,
        request: PathFactoryRequest,
        operation: impl FnOnce(&mut Self) -> Result<T, EndpointError>,
    ) -> Result<T, ManagedError<P::Error>> {
        let context = self.managed_context.ok_or(EndpointError::Connection(Error::InvalidState))?;
        if self.factory_transaction.is_some() {
            return Err(EndpointError::Connection(Error::InvalidState).into());
        }
        crate::managed_path::check_registration(&request).map_err(EndpointError::from)?;
        let scoped = ScopedTuple::new(request.tuple, request.zone).ok_or(EndpointError::InvalidAddress)?;
        if !self.admits_zone(scoped) {
            return Err(EndpointError::InvalidAddress.into());
        }
        self.validate_ipv4_options(
            IpMetadata { source: request.tuple.local.ip(), destination: request.tuple.remote.ip() },
            request.ipv4_options,
        )?;
        let crate::PreparedFactory { path: prepared, receive } =
            provider.prepare(request).map_err(ManagedError::Provider)?;
        if !crate::managed_path::valid_prepared(
            context,
            request,
            prepared,
            self.config.connection.pmtud.is_some(),
        ) {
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

    fn connect_managed_active<P: PathProvider, T>(
        &mut self,
        now: Instant,
        scoped: ScopedTuple,
        options: ManagedOpenOptions,
        fast_open: bool,
        provider: &mut P,
        open: impl FnOnce(&mut Self, SocketAddr, SocketAddr, ManagedOpenOptions) -> Result<T, EndpointError>,
    ) -> Result<T, ManagedError<P::Error>> {
        let tuple = scoped.tuple();
        let admission = self.active_admission(
            now,
            scoped,
            &options.transport,
            options.receive_authority,
            fast_open,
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
        self.path_factory(provider, request, |ep| open(ep, tuple.local, tuple.remote, options))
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

    pub fn connect_scoped_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        scoped: ScopedTuple,
        options: ManagedOpenOptions,
        provider: &mut P,
    ) -> Result<ConnectionId, ManagedError<P::Error>> {
        self.connect_managed_active(now, scoped, options, false, provider, |ep, l, r, o| {
            ep.connect_with_receive_authority(now, l, r, o.transport, o.receive_authority)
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
        self.connect_managed_active(now, scoped, options, true, provider, |ep, l, r, o| {
            ep.connect_fast_open_authorized(
                now,
                l,
                r,
                initial,
                o.transport,
                cookie,
                policy,
                o.receive_authority,
            )
        })
    }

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
                .input_predicted(now, index, traffic_class, bytes, &metadata, None, Some(&arrival))
                .map_err(ManagedError::Endpoint);
        }
        self.input_with_factory(
            now, arrival, ip, traffic_class, options, bytes, metadata, outgoing_dscp, provider,
        )
    }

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
        let Some((route, segment)) = self.ingress_admission(ip, zone, options, bytes, metadata)?
        else {
            return Ok(InputDisposition::Dropped);
        };
        let tuple = Tuple {
            local: SocketAddr::new(ip.destination, segment.header.destination_port),
            remote: SocketAddr::new(ip.source, segment.header.source_port),
        };
        let scoped = ScopedTuple { tuple, zone };
        let target = self.unmap_listener_closed_for_syn(self.lookup(scoped), scoped, &segment);
        let replacement = self.config.reuse_time_wait
            && match target {
                Some(super::Target::Connection(i)) => {
                    self.slots[i].as_ref().unwrap().connection.state() == State::TimeWait
                }
                Some(super::Target::TimeWait(_)) => true,
                None => false,
            };
        let syn_listener = ((target.is_none() || replacement)
            && segment.header.flags & (SYN | ACK | RST) == SYN)
            .then(|| self.match_listener(tuple.local, zone))
            .flatten();
        let cookie_listener = (segment.header.flags & (SYN | ACK | RST) == ACK
            && self.config.syn_cookies != SynCookies::Off)
            .then(|| match target {
                None => self.match_listener(tuple.local, zone).map(|id| (id, None)),
                Some(super::Target::Connection(index)) => {
                    self.syn_rcvd_cookie_listener(now, index, scoped, &segment)
                        .map(|id| (id, Some(index)))
                }
                Some(super::Target::TimeWait(_)) => None,
            })
            .flatten()
            .filter(|&(id, replaces_syn_rcvd)| {
                self.can_materialize_syn_cookie(now, id, scoped, &segment, replaces_syn_rcvd)
            })
            .map(|(id, _)| id);
        let has_return_route = route.as_ref().is_some_and(|r| !r.hops().is_empty());
        let factory_listener = if let Some(id) = syn_listener
            && (replacement || self.config.syn_cookies != SynCookies::Always || has_return_route)
            && self.passive_room(now, target.filter(|_| replacement), id, scoped, &segment)
        {
            Some((
                id,
                if replacement {
                    FactoryRole::TimeWaitReplacement
                } else {
                    FactoryRole::Passive
                },
            ))
        } else {
            cookie_listener.map(|id| (id, FactoryRole::Passive))
        };
        let queued = self.control.len();
        let result = if let Some((id, role)) = factory_listener {
            let effective_dscp = self.listeners[id.slot]
                .as_ref()
                .and_then(|l| l.dscp)
                .unwrap_or(outgoing_dscp);
            let request = PathFactoryRequest {
                tuple,
                zone,
                role,
                listener: Some(id),
                dscp: ntcp_path::Dscp::new(effective_dscp)
                    .map_err(|_| EndpointError::Connection(Error::InvalidArgument))?,
                ipv4_options: OutgoingIpv4Options {
                    source_route: route,
                    ..OutgoingIpv4Options::default()
                },
                registration: None,
            };
            let result = self.path_factory(provider, request, |ep| {
                ep.input_admitted(
                    now,
                    ip,
                    scoped,
                    Some(arrival),
                    target,
                    traffic_class,
                    options,
                    route,
                    &segment,
                    metadata,
                    None,
                    effective_dscp,
                )
            });
            if matches!(result, Err(ManagedError::Provider(_))) {
                self.count_listen_drop(false);
                self.drops.record_error(DropReason::IpOutnoroutes, now, bytes.len(), || {
                    crate::DropSubject::Transport {
                        protocol: 6,
                        source: tuple.remote,
                        destination: tuple.local,
                    }
                });
            }
            result
        } else {
            let receive_capability_mss =
                if syn_listener.is_some() && self.config.syn_cookies != SynCookies::Off {
                    let ipv6 = ip.destination.is_ipv6();
                    if let Some(cap) = provider.receive_capability(ipv6) {
                        if self.managed_context != Some(cap.context()) || cap.ipv6() != ipv6 {
                            return Err(EndpointError::Connection(Error::InvalidArgument).into());
                        }
                        Some(cap.mss())
                    } else {
                        None
                    }
                } else {
                    None
                };
            self.input_admitted(
                now,
                ip,
                scoped,
                Some(arrival),
                target,
                traffic_class,
                options,
                route,
                &segment,
                metadata,
                receive_capability_mss,
                outgoing_dscp,
            )
            .map_err(ManagedError::Endpoint)
        };
        for entry in self.control.iter_mut().skip(queued) {
            let fwd = entry
                .ipv4_options
                .source_route
                .as_ref()
                .and_then(|route| route.hops().first().copied())
                .map(IpAddr::V4)
                .unwrap_or(entry.ip.destination);
            if let Some(budget) = provider.reply_budget(entry.ip, fwd, entry.zone, entry.dscp) {
                if entry.ip.destination.is_ipv6() {
                    entry.path_header = Some(budget.ip_header_len);
                }
                entry.path_budget = Some(budget.ip_packet_budget);
            } else if entry.ip.destination.is_ipv6() {
                entry.path_header = provider.reply_header_len(entry.ip, entry.zone, entry.dscp);
            }
        }
        if let Some(super::Target::TimeWait(index)) = target
            && self.time_wait.contains(index)
            && self.time_wait.record(index).tuple == scoped
            && self.time_wait.record(index).owes_output()
        {
            let record = self.time_wait.record(index);
            let reply = IpMetadata { source: ip.destination, destination: ip.source };
            let fwd = record
                .ipv4_options
                .source_route
                .as_ref()
                .and_then(|route| route.hops().first().copied())
                .map(IpAddr::V4)
                .unwrap_or(reply.destination);
            if let Some(budget) = provider.reply_budget(reply, fwd, zone, record.dscp) {
                if reply.destination.is_ipv6() {
                    self.time_wait.record_mut(index).reply_header = Some(budget.ip_header_len);
                }
                self.time_wait.record_mut(index).reply_budget = Some(budget.ip_packet_budget);
            } else if reply.destination.is_ipv6() {
                let header = provider.reply_header_len(reply, zone, record.dscp);
                self.time_wait.record_mut(index).reply_header = header;
            }
        }
        result
    }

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
            now, arrival, || ip, traffic_class, options, bytes, backing, metadata, outgoing_dscp,
            provider, index,
        )
    }

    #[inline(always)]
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
            move || IpMetadata { source: source.into(), destination: destination.into() },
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
        let held = backing.as_mut().is_some_and(|frame| frame.retain_slice(bytes));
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
                Some(&arrival),
            );
            #[cfg(debug_assertions)]
            {
                self.ingress_bytes = None;
            }
            return result.map_err(ManagedError::Endpoint);
        }
        self.input_unpredicted_backed(
            now, arrival, ip(), traffic_class, options, bytes, backing, held, metadata,
            outgoing_dscp, provider,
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
                now, arrival, ip, traffic_class, options, bytes, metadata, outgoing_dscp, provider,
            );
        }
        // SAFETY: `lent_bytes` serves this input alone, which ends before `end_ingress`.
        let lent_bytes = unsafe { self.lend_ingress(backing.take().unwrap()) };
        let result = self.input_with_factory(
            now, arrival, ip, traffic_class, options, lent_bytes, metadata, outgoing_dscp, provider,
        );
        *backing = self.end_ingress();
        result
    }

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
        // SAFETY: `bytes` serves this input alone, which ends before `end_ingress`.
        let bytes = unsafe { self.lend_ingress(frame) };
        let result = self.input_with_path_provider(
            now, arrival, ip, traffic_class, options, bytes, metadata, outgoing_dscp, provider,
        );
        *back = self.end_ingress();
        result
    }

    /// Fast-path RSS-hashed IPv4/TCP input for an already-established managed connection.
    /// Returns `Ok(Some(disp))` on a hit (zero factory cost), or `Ok(None)` on a miss so
    /// the caller can route the packet through managed factory ingress (e.g., SYN cookies).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub fn try_input_predicted_ipv4_tcp_with_hash(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        source: core::net::Ipv4Addr,
        destination: core::net::Ipv4Addr,
        traffic_class: u8,
        rss_hash: u32,
        bytes: &[u8],
        frame: Option<&mut Option<RxFrame>>,
        metadata: crate::RxPacketMetadata,
    ) -> Result<Option<InputDisposition>, EndpointError> {
        if self.managed_context != Some(arrival.context()) {
            return Err(Error::InvalidState.into());
        }
        if bytes.len() >= 20 && bytes.len() <= u16::MAX as usize && bytes[13] & SYN == 0 {
            let wire_ports = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let hit = if rss_hash != 0 {
                self.tuples.predicted_ipv4_with_hash(destination, source, wire_ports, rss_hash)
            } else {
                self.tuples.predicted_ipv4(destination, source, wire_ports)
            };
            if let Some(index) = hit
                && !self.predicted_needs_cookie_supersede_check(index)
            {
                return self
                    .input_predicted_backed(
                        now,
                        index,
                        Some(&arrival),
                        traffic_class,
                        bytes,
                        &metadata,
                        frame,
                    )
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// Managed batch TCP ingress with pure-ACK compression and SW GRO for established
    /// flows, routing any unpredicted segment (such as a 3rd-leg SYN-cookie ACK) through
    /// the `PathProvider` factory transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn input_batch_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        arrival: ntcp_path::LinkId,
        segments: &mut [BatchSegment<'_>],
        outgoing_dscp: u8,
        provider: &mut P,
    ) -> Result<BatchInputSummary, ManagedError<P::Error>> {
        if self.managed_context != Some(arrival.context()) {
            return Err(EndpointError::Connection(Error::InvalidState).into());
        }
        self.input_batch_inner(now, Some(arrival), segments, |ep, now, predicted, seg| {
            if let Some(index) = predicted
                && !ep.predicted_needs_cookie_supersede_check(index)
            {
                return ep
                    .input_predicted_backed(
                        now,
                        index,
                        Some(&arrival),
                        seg.traffic_class,
                        seg.tcp,
                        &seg.metadata,
                        Some(&mut seg.backing),
                    )
                    .map_err(ManagedError::Endpoint);
            }
            if let (IpAddr::V4(src), IpAddr::V4(dst)) = (seg.ip.source, seg.ip.destination) {
                return ep.input_plain_ipv4_tcp_backed(
                    now,
                    arrival,
                    src,
                    dst,
                    seg.traffic_class,
                    seg.tcp,
                    &mut seg.backing,
                    seg.metadata,
                    outgoing_dscp,
                    provider,
                );
            }
            ep.input_backed_with_path_provider(
                now,
                arrival,
                seg.ip,
                seg.traffic_class,
                None,
                seg.tcp,
                &mut seg.backing,
                seg.metadata,
                outgoing_dscp,
                provider,
            )
        })
    }

    pub fn matching_listener(&self, local: SocketAddr) -> Option<ListenerId> {
        self.match_listener(local, None)
    }

    pub fn matching_scoped_listener(
        &self,
        local: SocketAddr,
        zone: Option<ntcp_path::LinkId>,
    ) -> Option<ListenerId> {
        self.match_listener(local, zone)
    }

    pub fn cancel_unsubmitted_open(&mut self, id: ConnectionId) -> Result<(), EndpointError> {
        self.reject_if_output_reserved(id)?;
        if !self.slot(id)?.connection.unsubmitted_active_open() {
            return Err(Error::InvalidState.into());
        }
        self.reclaim(id.slot);
        Ok(())
    }

    pub fn transport_ceilings(
        &self,
        id: ConnectionId,
    ) -> Result<crate::TransportCeilings, EndpointError> {
        Ok(self.retained_slot(id)?.connection.transport_ceilings())
    }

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

    pub fn retained_state(&self, id: ConnectionId) -> Result<crate::State, EndpointError> {
        Ok(self.retained_slot(id)?.connection.state())
    }

    pub fn managed_path(&self, id: ConnectionId) -> Result<ManagedPathInfo, EndpointError> {
        let connection = &self.retained_slot(id)?.connection;
        let route = self.managed_route(id)?;
        Ok(ManagedPathInfo {
            binding: connection.cold.managed_path.ok_or(Error::InvalidState)?,
            tuple: connection.tuple(),
            zone: route.zone,
            forwarding_destination: route.forwarding_destination,
            ip_header_len: route.ip_header_len,
            ordinary_ip_budget: route.ordinary_ip_budget,
        })
    }

    pub fn managed_route(&self, id: ConnectionId) -> Result<ManagedRoute, EndpointError> {
        let slot = self.retained_slot(id)?;
        let connection = &slot.connection;
        let binding = connection.cold.managed_path.as_ref().ok_or(Error::InvalidState)?;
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

    pub fn managed_route_matches(&self, id: ConnectionId, route: &ManagedRoute) -> bool {
        self.retained_slot(id)
            .is_ok_and(|slot| slot.matches_route(route, slot.forwarding_destination()))
    }

    pub fn validate_path_budget(
        &self,
        id: ConnectionId,
        path: &PreparedPath,
    ) -> Result<(), EndpointError> {
        let connection = &self.retained_slot(id)?.connection;
        connection.check_managed_budget(path)?;
        if !connection.represents_budget(path) {
            return Err(crate::Error::InvalidArgument.into());
        }
        Ok(())
    }

    pub fn apply_path_budget(
        &mut self,
        id: ConnectionId,
        path: PreparedPath,
    ) -> Result<(), EndpointError> {
        let dscp = path.snapshot.key().dscp().value();
        let slot = self.retained_slot(id)?;
        slot.connection.check_managed_budget(&path)?;
        let old = slot.connection.cold.managed_path;
        if old == Some(path) && slot.dscp == dscp {
            return Ok(());
        }
        let replaced = old.is_some_and(|o| o.snapshot.path() != path.snapshot.path());
        self.fast_path_drop_slot_egress(id.slot);
        let slot = self.retained_slot_mut(id)?;
        let _ = slot.connection.apply_managed_budget(path)?;
        slot.dscp = dscp;
        if replaced
            && id.slot < self.fast_path_cold_meta.len()
            && self.fast_path_cold_meta[id.slot].sync_pending
        {
            self.fast_path_cold_meta[id.slot].max_acked_ip_len = 0;
        }
        if let Some(index) = self.reservation_of(Some(id)) {
            self.reservations[index].current.as_mut().unwrap().packet.dscp = dscp;
        }
        self.refresh(id.slot);
        Ok(())
    }

    pub fn poll_reserved_transmit_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        provider: &mut P,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let mut reply = |ip: IpMetadata, fwd: IpAddr, zone: Option<ntcp_path::LinkId>, dscp: u8| {
            if let Some(b) = provider.reply_budget(ip, fwd, zone, dscp) {
                (Some(b.ip_header_len), Some(b.ip_packet_budget))
            } else if ip.destination.is_ipv6() {
                (provider.reply_header_len(ip, zone, dscp), None)
            } else {
                (None, None)
            }
        };
        let polled = self.poll_reserved_any(now, out, budget, true, Some(&mut reply))?;
        self.polled(polled)
    }

    pub fn poll_reserved_stateless_transmit_with_path_provider<P: PathProvider>(
        &mut self,
        now: Instant,
        out: &mut [u8],
        budget: usize,
        provider: &mut P,
    ) -> Result<(PollTransmit, Option<crate::TransmitAttempt>), EndpointError> {
        let mut reply = |ip: IpMetadata, fwd: IpAddr, zone: Option<ntcp_path::LinkId>, dscp: u8| {
            if let Some(b) = provider.reply_budget(ip, fwd, zone, dscp) {
                (Some(b.ip_header_len), Some(b.ip_packet_budget))
            } else if ip.destination.is_ipv6() {
                (provider.reply_header_len(ip, zone, dscp), None)
            } else {
                (None, None)
            }
        };
        let polled =
            self.poll_reserved_selected(now, out, budget, None, true, None, Some(&mut reply))?;
        self.polled(polled)
    }

    pub fn transmit_attempt_packet(&self, attempt: crate::TransmitAttempt) -> Option<Transmit> {
        self.transmit_attempt_packet_ref(attempt).copied()
    }

    pub fn transmit_attempt_packet_ref(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<&Transmit> {
        Some(self.current_attempt_reservation(attempt)?.emitted())
    }

    pub fn transmit_attempt_zone(
        &self,
        attempt: crate::TransmitAttempt,
    ) -> Option<Option<ntcp_path::LinkId>> {
        Some(self.current_attempt_reservation(attempt)?.zone)
    }

    pub fn count_undeliverable_reply(&mut self, attempt: crate::TransmitAttempt) -> bool {
        let Some(r) = self
            .reservations
            .get_mut(attempt.reservation)
            .and_then(|slot| slot.current.as_mut())
            .filter(|r| r.attempt == Some(attempt) && r.packet.connection.is_none() && r.zone.is_some())
        else {
            return false;
        };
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

    fn discovery_intent(&self, attempt: crate::TransmitAttempt) -> Option<&crate::DiscoveryIntent> {
        let r = self.current_attempt_reservation(attempt)?;
        if !r.probe || r.repaired || r.departure.is_none() {
            return None;
        }
        self.retained_slot(r.packet.connection?).ok()?.connection.cold.last_discovery.as_ref()
    }
}

#[cfg(test)]
mod managed_results_tests {
    use super::*;
    use crate::test_support::{
        SimpleProvider, build_ipv4_datagram as build_ipv4_packet, drain_endpoint as drain,
        setup_managed_pair,
    };
    use core::net::{IpAddr, Ipv4Addr};

    fn sample_publications() -> (PendingPmtuApplied, crate::DiscoveryIntent, PhysicalReceipt) {
        use ntcp_path::{
            ContextId, Dscp, InterfaceKey, IpPrefix, Limits, NextHop, PathRequest, PathService,
            Route, ScopedAddress,
        };
        let mut svc = PathService::new(ContextId::new(101), Limits { links: 1, sources: 1, source_owners: 1, routes: 1, paths: 1, clients: 1 }, [1; 16]).unwrap();
        let link = svc.register_link(InterfaceKey(1), 1500).unwrap();
        let src = svc.register_source(ScopedAddress::new(Ipv4Addr::new(10, 0, 0, 1).into(), None).unwrap(), link).unwrap();
        svc.add_route(Route { destination: IpPrefix::new(Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(), source: None, dscp: None, link, next_hop: NextHop::OnLink, metric: 0 }).unwrap();
        let (client, snapshot) = svc.acquire(PathRequest { source: src, destination: ScopedAddress::new(Ipv4Addr::new(10, 0, 0, 2).into(), None).unwrap(), dscp: Dscp::new(0).unwrap() }).unwrap();
        let binding = PreparedPath { client, snapshot };
        let report = CorrelatedPmtu {
            segment: CorrelatedSegment { start: 1, end: 1401, ip_packet_len: 1440, ip_header_len: 20 },
            quoted_packet_len: 1440, candidate_mtu: 1200, current_path: true, path_estimate: Some(1500),
        };
        (
            PendingPmtuApplied { binding, report, host_estimate: 1500, applied_mtu: 1200 },
            crate::DiscoveryIntent { binding, ip_packet_len: 1440, selected_at: 10 },
            PhysicalReceipt { ip_packet_len: 1440, dont_fragment: true },
        )
    }

    fn frame_with_slice(ip_bytes: &[u8], hdr_len: usize) -> (Option<RxFrame>, &'static [u8]) {
        let frame = RxFrame::copy_from_slice(ip_bytes);
        let slice = unsafe { core::slice::from_raw_parts(frame.as_ptr().add(hdr_len), frame.len() - hdr_len) };
        (Some(frame), slice)
    }

    #[test]
    fn managed_results_neighbor_progress_and_backed_ingress_policy() {
        // 1) Neighbor progress consumed without delivered timestamp.
        let (local, remote) = (SocketAddr::from(([192, 0, 2, 1], 40001)), SocketAddr::from(([192, 0, 2, 2], 80)));
        let mut ep = Endpoint::for_local_address(EndpointConfig::default(), [1; 32], 0, local.ip()).unwrap();
        let owner = ep.connect(0, local, remote).unwrap();
        let slot = ep.slot(owner).unwrap();
        let una = slot.connection.unacknowledged();
        for needed in [false, true] {
            let mut mark = una.wrapping_sub(1);
            assert_eq!((slot.take_neighbor_confirmation(&mut mark, needed), mark), (None, una));
        }

        // 2) ManagedResults inactive/active/OOM lifecycle.
        assert_eq!(core::mem::size_of::<ManagedResults>(), core::mem::size_of::<usize>());
        let (applied, intent, receipt) = sample_publications();
        let confirmed = ConfirmedProbe { intent, receipt };
        let mut inactive = ManagedResults::new(false).unwrap();
        assert!(inactive.active_mut().is_none() && !inactive.unpublished() && inactive.pending.is_none() && inactive.applied.is_none() && inactive.receipt.is_none() && inactive.confirmed.is_none());
        inactive.set_pending(Some((1, applied)));
        inactive.set_receipt(((Seq(1), Seq(1401), 1440), intent, receipt));
        inactive.clear_probe();
        inactive.clear();
        assert!((inactive.take_applied(), inactive.take_confirmed()) == (None, None) && !inactive.unpublished() && inactive.pending.is_none() && inactive.receipt.is_none());
        assert_eq!(crate::allocation_tests::fail_after(0, || ManagedResults::new(true)).unwrap_err(), Error::NoMemory);
        let mut active = ManagedResults::new(true).unwrap();
        active.set_pending(Some((7, applied)));
        active.set_receipt(((Seq(1), Seq(1401), 1440), intent, receipt));
        active.active_mut().unwrap().applied = Some(applied);
        active.active_mut().unwrap().confirmed = Some(confirmed);
        assert!(active.unpublished() && active.pending.map(|(id, _)| id) == Some(7));
        active.clear_probe();
        assert!(active.receipt.is_none() && active.confirmed.is_none() && active.unpublished() && active.take_applied() == Some(applied) && !active.unpublished());
        active.active_mut().unwrap().confirmed = Some(confirmed);
        active.clear();
        assert!(active.active_mut().is_some() && active.pending.is_none() && active.take_confirmed().is_none());

        // 3) Backed IPv4 ingress length checks, wrong-context rejection, LSRR refusal, and RR/route/confirm.
        let (mut client, _, mut server, mut provider, sender, receiver) = setup_managed_pair(false);
        client.write(sender, b"data").unwrap();
        let (packet, mut seg) = drain(&mut client, 200).pop().unwrap();
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (packet.ip.source, packet.ip.destination) else { unreachable!() };
        assert!(server.predict_ipv4_tcp(dst, src, &seg).is_some());
        let meta = crate::RxPacketMetadata { tcp_checksum_verified: true, ..Default::default() };
        for (len, reason) in [(usize::from(u16::MAX) + 1, DropReason::PktTooBig), (usize::from(u16::MAX) - 19, DropReason::PktTooBig), (19, DropReason::PktTooSmall)] {
            seg.resize(len, 0);
            let before = server.drop_counts().get(reason);
            assert_eq!(server.input_plain_ipv4_tcp_backed(210, provider.link, src, dst, 0, &seg, &mut None, meta, 0, &mut provider).unwrap(), InputDisposition::Dropped);
            assert_eq!(server.drop_counts().get(reason), before + 1);
        }
        assert_eq!(server.readable_bytes(receiver).unwrap(), 0);

        let (a_ip, b_ip) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let ip = IpMetadata { source: a_ip.into(), destination: b_ip.into() };
        let (mut a, pa, mut b, mut pb, client, server) = setup_managed_pair(false);
        a.write(client, b"warm").unwrap();
        let warm = drain(&mut a, 200);
        let warm_ip = build_ipv4_packet(a_ip, b_ip, &[], &warm[0].1);
        let (mut warm_frame, warm_tcp) = frame_with_slice(&warm_ip, 20);
        assert!(b.predict_ipv4_tcp(b_ip, a_ip, &warm[0].1).is_some());
        let invalid = Err(ManagedError::Endpoint(EndpointError::Connection(Error::InvalidState)));
        assert_eq!(b.input_backed_with_path_provider(210, pa.link, ip, 0, None, warm_tcp, &mut None, Default::default(), 0, &mut pb), invalid);
        assert_eq!(b.input_plain_ipv4_tcp_backed(210, pa.link, a_ip, b_ip, 0, warm_tcp, &mut warm_frame, Default::default(), 0, &mut pb), invalid);
        assert!(warm_frame.as_deref() == Some(warm_tcp) && b.readable_bytes(server).unwrap() == 0);
        assert_eq!(b.input_plain_ipv4_tcp_backed(210, pb.link, a_ip, b_ip, 0, warm_tcp, &mut warm_frame, Default::default(), 0, &mut pb).unwrap(), InputDisposition::Processed);
        let mut buf = [0u8; 32];
        assert!(warm_frame.is_none() && b.read(server, &mut buf).unwrap() == 4 && &buf[..4] == b"warm" && b.predict_ipv4_tcp(b_ip, a_ip, &warm[0].1).is_some());

        a.write(client, b"source-routed").unwrap();
        let sr_tcp = drain(&mut a, 300);
        let lsrr = [131u8, 7, 8, 10, 0, 0, 99, 0];
        let lsrr_opts = Ipv4Options::parse(&lsrr, true).unwrap();
        let sr_ip = build_ipv4_packet(a_ip, b_ip, &lsrr, &sr_tcp[0].1);
        let (mut sr_frame, sr_slice) = frame_with_slice(&sr_ip, 28);
        let refused_before = b.drop_counts().get(DropReason::IpSourceRouteRefused);
        assert_eq!(b.input_backed_with_path_provider(310, pb.link, ip, 0, Some(&lsrr_opts), sr_slice, &mut sr_frame, Default::default(), 0, &mut pb).unwrap(), InputDisposition::Dropped);
        assert!(b.drop_counts().get(DropReason::IpSourceRouteRefused) == refused_before + 1 && b.readable_bytes(server).unwrap() == 0 && sr_frame.is_some());

        let (mut a2, _, mut b2, mut pb2, client2, server2) = setup_managed_pair(true);
        a2.write(client2, b"rr-data").unwrap();
        let rr_tcp = drain(&mut a2, 400);
        let rr = [7u8, 7, 8, 10, 0, 0, 5, 0];
        let rr_opts = Ipv4Options::parse(&rr, true).unwrap();
        let rr_ip = build_ipv4_packet(a_ip, b_ip, &rr, &rr_tcp[0].1);
        let (mut rr_frame, rr_slice) = frame_with_slice(&rr_ip, 28);
        assert_eq!(b2.input_backed_with_path_provider(410, pb2.link, ip, 0, Some(&rr_opts), rr_slice, &mut rr_frame, Default::default(), 0, &mut pb2).unwrap(), InputDisposition::Processed);
        assert!(!b2.received_ipv4_options(server2).unwrap().unwrap().is_empty());
        let route = b2.managed_route(server2).unwrap();
        assert!(b2.managed_route_matches(server2, &route) && !b2.managed_route_matches(server2, &ManagedRoute { dscp: route.dscp.wrapping_add(1), ..route }));
        let ack_b2 = drain(&mut b2, 410);
        let mut pa2_tmp = SimpleProvider::new(1, a_ip);
        let _ = a2.input_with_path_provider(420, pa2_tmp.link, ack_b2[0].0.ip, 0, Default::default(), &ack_b2[0].1, Default::default(), 0, &mut pa2_tmp);
        assert_eq!((a2.next_managed_progress(), a2.take_neighbor_confirmation(client2), a2.take_neighbor_confirmation(client2)), (None, Some(400), None));
    }
}
