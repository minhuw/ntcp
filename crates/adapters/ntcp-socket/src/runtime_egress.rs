// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use ntcp_egress::{FlowKey, Metadata, Outcome, PacketId, Poll, Scheduler};

struct Entry {
    owner: Option<ConnectionId>,
    flow: FlowKey,
    attempt: ntcp::TransmitAttempt,
    timestamp: Option<ntcp::TxTimestampToken>,
    packet: Option<PacketId>,
    deadline: Option<u64>,
    not_before: u64,
    waiting_mtu: bool,
    mark: u32,
    context: Option<ntcp_host::EgressContext>,
    ip_len: usize,
    blocked: Option<ntcp_host::Error>,
    ticket: Option<ntcp_host::SubmissionTicket>,
    header_plan_applied: bool,
    tx_meta: ntcp::Transmit,
    tcp_offset: usize,
    present_len: usize,
}
struct TxSlot {
    bytes: Vec<u8>,
    entry: Option<Entry>,
    shared: ntcp_io::OwnedPacket,
}
pub(super) struct RxSlot {
    bytes: Vec<u8>,
    envelope: Option<ntcp_host::ProcessedEnvelope>,
    pub(super) owner: Option<ConnectionId>,
    icmp: Option<ntcp_host::DeferredIcmp>,
    stamps: ntcp::RxPacketTimestamps,
    segment_size: Option<core::num::NonZeroU16>,
}
/// TCP may use shared payloads. Stateless segment-routed replies always use ordinary output.
#[derive(Clone, Copy)]
pub(super) struct SlotSizes {
    pub(super) tx: usize,
    pub(super) rx: usize,
    tcp: usize,
    srh: usize,
}
impl SlotSizes {
    pub(super) fn new(tcp: usize, completed: usize, srh: Option<usize>) -> Self {
        let srh = srh.unwrap_or(tcp);
        Self { tx: tcp.max(srh), rx: tcp.max(completed), tcp, srh }
    }
}
pub(super) struct Egress {
    scheduler: Scheduler<usize>,
    tx: Vec<TxSlot>,
    pub(super) rx: Vec<RxSlot>,
    received: VecDeque<usize>,
    deferred: Vec<usize>,
    blocked_owners: std::collections::HashSet<ConnectionId>,
    candidates: Vec<ConnectionId>,
    sizes: SlotSizes,
    cursor: usize,
    shared_segments: usize,
}
fn is_fresh_tcp_syn(datagram: ntcp_host::Processed<'_>) -> bool {
    let packet = datagram.packet();
    packet.protocol == 6
        && packet.payload.len() >= 20
        && (packet.payload[13] & (ntcp::wire::SYN | ntcp::wire::ACK | ntcp::wire::RST))
            == ntcp::wire::SYN
}
fn stateless_unroutable_drop_reason(error: &ntcp_host::Error) -> Option<ntcp::DropReason> {
    use ntcp_host::path::Error as PathError;
    match error {
        ntcp_host::Error::Path(PathError::NoRoute) => Some(ntcp::DropReason::IpOutnoroutes),
        ntcp_host::Error::Path(
            PathError::SourceNotOwned
            | PathError::InvalidArgument
            | PathError::Ambiguous
            | PathError::Invalidated
            | PathError::StaleHandle
            | PathError::SelectionChanged
            | PathError::StaleGeneration,
        )
        | ntcp_host::Error::Unsupported => Some(ntcp::DropReason::StaleEgress),
        _ => None,
    }
}

fn buffer(size: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| ENOMEM)?;
    Ok(bytes)
}
impl Egress {
    pub(super) fn shared_enabled(&self) -> bool {
        self.shared_segments != 0
    }
    fn new(capacity: usize, sizes: SlotSizes, connections: usize) -> Result<Self> {
        let retained = capacity.checked_mul(sizes.tx).ok_or(EINVAL)?;
        let scheduler = Scheduler::new(
            1,
            ntcp_egress::Config { max_flows: capacity, max_packets: capacity, max_retained_bytes: retained, quantum: 1514 },
        )
        .map_err(|_| ENOMEM)?;
        let (mut tx, mut rx, mut received, mut deferred, mut blocked_owners, mut candidates) = (
            Vec::new(),
            Vec::new(),
            VecDeque::new(),
            Vec::new(),
            std::collections::HashSet::new(),
            Vec::new(),
        );
        tx.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        rx.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        received.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        deferred.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        blocked_owners
            .try_reserve(capacity.checked_mul(2).ok_or(ENOMEM)?)
            .map_err(|_| ENOMEM)?;
        candidates.try_reserve_exact(connections).map_err(|_| ENOMEM)?;
        for _ in 0..capacity {
            tx.push(TxSlot { bytes: buffer(sizes.tx)?, entry: None, shared: Default::default() });
            rx.push(RxSlot {
                bytes: buffer(sizes.rx)?, envelope: None, owner: None, icmp: None,
                stamps: Default::default(), segment_size: None,
            });
        }
        Ok(Self {
            scheduler,
            tx,
            rx,
            received,
            deferred,
            blocked_owners,
            candidates,
            sizes,
            cursor: 0,
            shared_segments: 0,
        })
    }
    #[cfg(test)]
    pub(super) fn slot_bytes(&self) -> usize {
        self.tx.iter().map(|s| s.bytes.capacity()).chain(self.rx.iter().map(|s| s.bytes.capacity())).sum()
    }
    #[cfg(test)]
    fn entry_of(&self, owner: ConnectionId) -> Option<&Entry> {
        self.tx.iter().filter_map(|s| s.entry.as_ref()).find(|e| e.owner == Some(owner))
    }
    #[cfg(test)]
    pub(super) fn attempt(&self, owner: ConnectionId) -> ntcp::TransmitAttempt {
        self.entry_of(owner).unwrap().attempt
    }
    #[cfg(test)]
    pub(super) fn context(&self, owner: ConnectionId) -> Option<ntcp_host::EgressContext> {
        self.entry_of(owner).and_then(|e| e.context)
    }
    #[cfg(test)]
    pub(super) fn blocked(&self, owner: ConnectionId) -> Option<ntcp_host::Error> {
        self.entry_of(owner).and_then(|e| e.blocked)
    }
    pub(super) fn mtu_refreshed(&mut self) {
        for slot in &mut self.tx {
            if let Some(entry) = &mut slot.entry { entry.waiting_mtu = false; }
        }
    }
    pub(super) fn has_held(&self) -> bool {
        self.tx.iter().any(|s| s.entry.is_some()) || !self.received.is_empty()
    }
    pub(super) fn held_owners(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.tx.iter().filter_map(|s| s.entry.as_ref()?.owner)
            .chain(self.rx.iter().filter_map(|slot| slot.owner))
    }
    pub(super) fn retained_rx(&self, id: ConnectionId) -> bool {
        self.rx.iter().any(|slot| slot.owner == Some(id))
    }
    /// Finish a single-pass O(N) retained replay deferral: move any remaining
    /// untouched slots belonging to a blocked owner behind already-deferred
    /// slots for that owner in strict FIFO while keeping ready siblings ahead.
    fn finish_deferred_pass(&mut self, remaining: usize) {
        if self.blocked_owners.is_empty() {
            return;
        }
        for _ in 0..remaining {
            let idx = self.received.pop_front().unwrap();
            let owner = self.rx[idx].owner.unwrap();
            if self.blocked_owners.contains(&owner) {
                self.deferred.push(idx);
            } else {
                self.received.push_back(idx);
            }
        }
        self.received.extend(self.deferred.drain(..));
        self.blocked_owners.clear();
    }
    #[cfg(test)]
    pub(super) fn has_stateless_tx(&self) -> bool {
        self.tx.iter().any(|slot| slot.entry.as_ref().is_some_and(|e| e.owner.is_none()))
    }
    #[cfg(test)]
    pub(super) fn replace_retained_rx(&mut self, id: ConnectionId, bytes: &[u8]) {
        let slot = self.rx.iter_mut().find(|slot| slot.owner == Some(id)).unwrap();
        slot.bytes.clear();
        slot.bytes.extend_from_slice(bytes);
    }
    fn clear(&mut self, index: usize, host: &mut ntcp_host::Host) -> Result<()> {
        let slot = &mut self.tx[index];
        let mut entry = slot.entry.take().ok_or(EIO)?;
        if let Some(ticket) = entry.ticket.take() { host.cancel_submission(ticket); }
        if let Some(packet) = entry.packet { self.scheduler.cancel(packet).map_err(|_| EIO)?; }
        self.scheduler.disable_flow(entry.flow).map_err(|_| EIO)?;
        slot.bytes.clear();
        slot.shared.header.clear();
        slot.shared.payload.clear();
        Ok(())
    }
    pub(super) fn wait(&self, now: u64, core: Option<u64>) -> std::time::Duration {
        core.into_iter()
            .chain(self.tx.iter().filter_map(|s| {
                let e = s.entry.as_ref()?;
                e.packet.map(|_| e.not_before)
            }))
            .chain(self.tx.iter().filter_map(|s| s.entry.as_ref()?.deadline))
            .min()
            .map(|d| std::time::Duration::from_micros(d.saturating_sub(now)))
            .unwrap_or(std::time::Duration::from_millis(1))
            .min(std::time::Duration::from_millis(1))
    }
}
fn schedule_retry(
    scheduler: &mut Scheduler<usize>,
    token: ntcp_egress::TryToken,
    entry: &mut Entry,
    deadline_from: Option<(u64, u64)>,
    not_before: u64,
    blocked: Option<Option<ntcp_host::Error>>,
) -> Result<()> {
    if let Some(b) = blocked { entry.blocked = b; }
    if let Some((now, timeout)) = deadline_from {
        entry.deadline.get_or_insert(now.saturating_add(timeout));
    }
    entry.not_before = not_before;
    scheduler.resolve(token, Outcome::Retry { not_before }).map(|_| ()).map_err(|_| EIO)
}

impl Owner {
    pub(super) fn packet_capacity(&self) -> usize {
        let offset = self.link_offset();
        (0..self.ports.len())
            .map(|i| {
                self.port_io(i).map_or(65535 + offset, |io| {
                    let c = io.max_packet_len().unwrap_or(65535 + offset);
                    io.zero_copy_capabilities().map_or(c, |caps| c.min(caps.max_packet_len))
                })
            })
            .max()
            .unwrap_or(0)
    }
    /// What all ports can take without a copy, and at most what the endpoint gives.
    pub(super) fn zero_copy(&self) -> Option<ntcp_io::ZeroCopyCapabilities> {
        let most = self.defaults.connection.send_capacity.min(ntcp::Endpoint::MAX_SHARED_SEGMENTS);
        self.ports
            .iter()
            .map(|p| p.ethernet.as_ref().and_then(|b| b.io.zero_copy_capabilities()))
            .try_fold(None::<ntcp_io::ZeroCopyCapabilities>, |all, caps| {
                let caps = caps?;
                Some(Some(all.map_or(caps, |a| ntcp_io::ZeroCopyCapabilities {
                    max_payload_segments: a.max_payload_segments.min(caps.max_payload_segments),
                    max_packet_len: a.max_packet_len.min(caps.max_packet_len),
                })))
            })
            .flatten()
            .map(|caps| ntcp_io::ZeroCopyCapabilities { max_payload_segments: caps.max_payload_segments.min(most), ..caps })
    }
    #[cfg(test)]
    pub(super) fn enable_egress(&mut self, capacity: usize, gso: Option<ntcp::GsoLimits>) -> Result<()> {
        let sizes = SlotSizes::new(self.packet_capacity(), self.completed.len(), None);
        self.enable_egress_with(capacity, gso, sizes, self.zero_copy())
    }
    pub(super) fn enable_egress_with(
        &mut self,
        capacity: usize,
        gso: Option<ntcp::GsoLimits>,
        sizes: SlotSizes,
        zero_copy: Option<ntcp_io::ZeroCopyCapabilities>,
    ) -> Result<()> {
        match gso {
            Some(limits) => self.endpoint.enable_output_reservations_with_gso(capacity, limits),
            None => self.endpoint.enable_output_reservations_with_capacity(capacity),
        }
        .map_err(engine)?;
        self.endpoint.set_local_transmit_refusals(true);
        let mut egress = Egress::new(capacity, sizes, self.defaults.max_connections)?;
        if let Some(caps) = zero_copy {
            let segments = caps.max_payload_segments;
            if segments == 0 || caps.max_packet_len < 60 { return Err(EINVAL); }
            for slot in &mut egress.tx {
                slot.shared.payload.try_reserve_exact(segments).map_err(|_| ENOMEM)?;
                slot.shared.header.try_reserve_exact(134).map_err(|_| ENOMEM)?;
            }
            self.endpoint.enable_shared_output(segments).map_err(engine)?;
            egress.shared_segments = segments;
        }
        self.egress = Some(egress);
        Ok(())
    }
    pub(super) fn command_held(&self, id: u64, op: &Op) -> bool {
        if matches!(
            op,
            Op::SetFastOpenClientEnabled(_)
                | Op::SetListenerFastOpenEarlyDataPolicy(_)
                | Op::SetFastOpenServerCookie(_)
        ) {
            return false;
        }
        let op = if let Op::Wait(op, _) = op { &**op } else { op };
        // A read with something beside, `UrgentRemaining` and `Stage` only look. `Discard` only drains a pipe.
        // Their callers hold signals until the answer, and for `Stage` and `Discard` also the private pipe.
        if matches!(op, Op::Ready | Op::UrgentRemaining | Op::Stage(..) | Op::Discard(_)) || matches!(op, Op::ReadTo(.., beside) if !beside.is_empty()) { return false; }
        let held = |cid: ConnectionId| {
            self.endpoint.is_output_reserved(cid) || self.egress.as_ref().is_some_and(|e| e.retained_rx(cid))
        };
        self.sockets.get(&id).is_some_and(|s| match s.handle {
            Handle::Connection(cid) => held(cid),
            Handle::Listener(_) => {
                matches!(op, Op::Close)
                    && self.child_timeouts.iter().any(|(&cid, &(listener, ..))| listener == id && held(cid))
            }
            _ => false,
        })
    }
    pub(super) fn find_listener_stateless_egress(&self, listener: ListenerId) -> Option<usize> {
        let egress = self.egress.as_ref()?;
        egress.tx.iter().position(|slot| {
            slot.entry.as_ref().is_some_and(|e| {
                e.owner.is_none()
                    && self.endpoint.transmit_attempt_listener(e.attempt) == Some(listener)
            })
        })
    }
    pub(super) fn clear_listener_stateless_egress(&mut self, index: Option<usize>) -> Result<()> {
        let Some(index) = index else { return Ok(()) };
        let Some(mut egress) = self.egress.take() else { return Ok(()) };
        let result = (|| {
            if egress.tx[index].entry.is_some() {
                egress.clear(index, self.host.as_mut().expect("host attached"))?;
                let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
            }
            Ok(())
        })();
        self.egress = Some(egress);
        result
    }
    pub(super) fn expire_egress(&mut self, now: u64) -> Result<()> {
        let mut egress = self.egress.take().unwrap();
        let result = (|| {
            let mut stateless_expired = false;
            for index in 0..egress.tx.len() {
                if let Some(entry) = &egress.tx[index].entry {
                    let stateless = entry.owner.is_none();
                    let app = self.endpoint.reserved_application_deadline(entry.attempt).map_err(engine)?;
                    let app_first = app.is_some_and(|at| at <= now && entry.deadline.is_none_or(|io| at <= io));
                    let expired = if app_first {
                        self.endpoint.expire_reserved_application(now, entry.attempt).map_err(engine)?
                    } else if entry.deadline.is_some_and(|at| at <= now) {
                        self.endpoint.abandon_transmit(entry.attempt).map_err(engine)?
                    } else {
                        continue;
                    };
                    if !expired { return Err(EIO); }
                    egress.clear(index, self.host.as_mut().expect("host attached"))?;
                    stateless_expired |= stateless;
                }
            }
            if stateless_expired {
                let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
            }
            self.drain_timestamps_if_active()?;
            self.cancel_unused_backend_timestamps();
            Ok(())
        })();
        self.egress = Some(egress);
        result
    }
    pub(super) fn dont_identified(&self, owner: Option<ConnectionId>, attempt: Option<ntcp::TransmitAttempt>) -> bool {
        if !self.local.is_ipv4()
            || attempt.is_some_and(|a| self.endpoint.transmit_discovery_intent(a).is_some())
        {
            return false;
        }
        match owner {
            Some(cid) => self.connection_options.get(&cid).is_some_and(|p| p.1 == IP_PMTUDISC_DONT),
            None => attempt
                .and_then(|a| self.endpoint.transmit_attempt_listener(a))
                .and_then(|lid| self.listener_socket(lid))
                .and_then(|id| self.sockets.get(&id))
                .is_some_and(|s| s.wire_discover(self.local) == IP_PMTUDISC_DONT),
        }
    }
    pub(super) fn ipv6_pmtud_disabled(&self, owner: Option<ConnectionId>, attempt: Option<ntcp::TransmitAttempt>) -> bool {
        if !self.local.is_ipv6() {
            return false;
        }
        match owner {
            Some(cid) => self.connection_options.get(&cid).is_some_and(|p| p.1 == IP_PMTUDISC_DONT),
            None => attempt
                .and_then(|a| self.endpoint.transmit_attempt_listener(a))
                .and_then(|lid| self.listener_socket(lid))
                .and_then(|id| self.sockets.get(&id))
                .is_some_and(|s| s.wire_discover(self.local) == IP_PMTUDISC_DONT),
        }
    }
    //= https://www.rfc-editor.org/rfc/rfc6864#section-4.3
    //# IPv4 datagrams whose DF=1 MUST NOT be fragmented.
    pub(super) fn df_cleared(
        &self,
        owner: Option<ConnectionId>,
        attempt: ntcp::TransmitAttempt,
        context: Option<ntcp_host::EgressContext>,
    ) -> bool {
        self.dont_identified(owner, Some(attempt))
            || context.is_some_and(|c| self.host().clears_dont_fragment(c))
    }
    pub(super) fn lease_dont_identification(
        &mut self,
        now: u64,
        ip: &mut [u8],
    ) -> std::result::Result<(), ntcp_host::IdentifierBackpressure> {
        self.host.as_mut().expect("host attached").lease_df_clear(now, ip).map(|_| ())
    }
    fn discard_stateless(
        &mut self, egress: &mut Egress, index: usize, now: u64, attempt: ntcp::TransmitAttempt,
        reason: ntcp::DropReason, token: Option<ntcp_egress::TryToken>,
    ) -> Result<()> {
        if !self.endpoint.discard_unsubmitted(now, attempt, None, reason).map_err(engine)? {
            return Err(EIO);
        }
        if let Some(token) = token {
            egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
            egress.tx[index].entry.as_mut().ok_or(EIO)?.packet = None;
        }
        let host = self.host.as_mut().expect("host attached");
        if egress.tx[index].entry.is_some() { egress.clear(index, host)?; }
        host.collect(&self.endpoint).map_err(host_error)
    }
    fn select_egress(&mut self, egress: &mut Egress, owner: Option<ConnectionId>) -> Result<()> {
        let existing = egress.tx.iter().position(|s| s.entry.as_ref().is_some_and(|e| e.owner == owner));
        let index = match existing {
            Some(i) => {
                let entry = egress.tx[i].entry.as_ref().unwrap();
                if entry.packet.is_some() || entry.waiting_mtu { return Ok(()); }
                i
            }
            None => match egress.tx.iter().position(|s| s.entry.is_none()) {
                Some(i) => i,
                None => return Ok(()),
            },
        };
        if owner.is_some_and(|id| !self.endpoint.is_output_reserved(id) && egress.retained_rx(id)) {
            return Ok(());
        }
        if let Some(owner) = owner {
            if !self.pending_dscp_rebinds.is_empty()
                && let Some(wire_tos) = self.pending_dscp_rebinds.get(&owner).copied()
            {
                if matches!(
                    self.endpoint.state(owner),
                    Ok(State::Closed | State::TimeWait) | Err(_)
                ) {
                    self.pending_dscp_rebinds.remove(&owner);
                } else if let Err(error) = self.try_rebind_inherited_dscp(owner, wire_tos)
                    && !self.is_tearing_down(owner)
                {
                    if let Some(i) = existing { egress.tx[i].entry.as_mut().unwrap().blocked = Some(error); }
                    return Ok(());
                }
            }
            if let Err(error) = self.host.as_mut().expect("host attached").refresh(&mut self.endpoint, owner) {
                if let Some(i) = existing { egress.tx[i].entry.as_mut().unwrap().blocked = Some(error); }
                return Ok(());
            }
        }
        let (ethernet, offset) = (self.ethernet_ports(), self.link_offset());
        let bound = owner.and_then(|id| Some(self.host().binding(id).ok()?.snapshot));
        let header = bound.map_or(crate::ip::header_len(self.local), |s| s.ip_header_len() as usize);
        let length = self.output_packet_len().min(egress.sizes.tcp.saturating_sub(offset));
        if length < header + 20 { return Err(EINVAL); }
        let slot = &mut egress.tx[index];
        let bytes = &mut slot.bytes;
        bytes.resize(length + offset, 0);
        let now = self.clock()?;
        let output = match owner {
            Some(id) if egress.shared_segments != 0 => self.endpoint.poll_reserved_transmit_shared_for(
                now, id, &mut bytes[offset + header..], &mut slot.shared.payload, BUDGET,
            ),
            Some(id) => self.endpoint.poll_reserved_transmit_for(now, id, &mut bytes[offset + header..], BUDGET),
            None => self.endpoint.poll_reserved_stateless_transmit_with_path_provider(
                now, &mut bytes[offset + header..], BUDGET, self.host.as_mut().expect("host attached"),
            ),
        };
        let (output, attempt) = match output {
            Ok(out) => out,
            Err(EndpointError::OutputReserved) => return Ok(()),
            Err(EndpointError::InvalidHandle) if owner.is_some() && existing.is_none() => return Ok(()),
            Err(EndpointError::ReservationMtuTooSmall) => {
                if existing.is_some() { return egress.clear(index, self.host.as_mut().expect("host attached")); }
                return Ok(());
            }
            Err(error) => return Err(engine(error)),
        };
        let Some(tx) = output.packet else { return Ok(()) };
        let attempt = attempt.ok_or(EIO)?;
        let (context, blocked) = match self.host.as_mut().expect("host attached").egress_context(&mut self.endpoint, attempt) {
            Ok(context) => (Some(context), None),
            Err(error)
                if owner.is_none()
                    && let Some(reason) = stateless_unroutable_drop_reason(&error) =>
            {
                return self.discard_stateless(egress, index, now, attempt, reason, None);
            }
            Err(error) => (None, Some(error)),
        };
        let shared_len: usize = slot.shared.payload.iter().map(ntcp_io::Payload::len).sum();
        let timestamp = ntcp::Ipv4Timestamp::nonstandard((now / 1000) as u32).wire_value();
        let present = tx.len - shared_len;
        let key = context
            .and_then(|c| self.host().egress_snapshot(&c).ok().map(|s| s.key()))
            .or(bound.map(|s| s.key()));
        let (ip_len, tcp_offset, header_plan_applied) = if tx.ip.source.is_ipv6() && key.is_none() {
            // Defer IPv6 header/SRH encoding until `entry.context` resolves so a stateless
            // reply queued while the stateless path lease is busy never loses its SRH.
            bytes.truncate(offset + header + present);
            (header + present, header, false)
        } else {
            let plan = key.and_then(|k| self.host().header_plan(k).ok());
            let (segments, placed) = plan.map_or((&[][..], header), |p| (p.segments, p.len));
            if tx.ip.source.is_ipv6() && placed != header {
                // Bound connections already used the path's full header above. A stateless
                // reply learns its SRH here, and the port may hold less than the link MTU.
                let needed = offset + placed + present;
                if needed > egress.sizes.srh {
                    debug_assert!(owner.is_none());
                    return self.discard_stateless(egress, index, now, attempt, ntcp::DropReason::PktTooBig, None);
                }
                bytes.resize(bytes.len().max(needed), 0);
                bytes.copy_within(offset + header..offset + header + present, offset + placed);
            }
            let ip_len = crate::ip::encode(&mut bytes[offset..], tx, segments, timestamp, present).map_err(|_| EIO)?;
            if shared_len == 0 && !self.df_cleared(owner, attempt, context) {
                self.timestamp_packet(tx.tx_timestamp, &bytes[offset..offset + ip_len]);
            }
            bytes.truncate(offset + ip_len);
            if ethernet {
                let port = context.and_then(|c| self.port_of(c.link)).unwrap_or(0);
                self.ports[port].frame_header(bytes, None);
                if shared_len == 0 { bytes.resize(bytes.len().max(60), 0); }
            }
            (ip_len, placed, true)
        };
        slot.shared.header.clear();
        if shared_len != 0 && header_plan_applied {
            if slot.shared.header.try_reserve_exact(bytes.len()).is_err() {
                if !self.endpoint.reject_unsubmitted(attempt).map_err(engine)? { return Err(EIO); }
                if owner.is_none() {
                    let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
                }
                return Ok(());
            }
            slot.shared.header.extend_from_slice(bytes);
        }
        let wire_bytes = (bytes.len() + shared_len).max(if ethernet { 60 } else { 0 });
        self.drain_timestamps_if_active()?;
        if existing.is_none() {
            let flow = egress.scheduler.open_flow(index as u64).map_err(|_| EIO)?;
            egress.tx[index].entry = Some(Entry {
                owner, flow, attempt, timestamp: tx.tx_timestamp, packet: None, deadline: None,
                not_before: now, waiting_mtu: false, mark: tx.mark, context, ip_len, blocked, ticket: None,
                header_plan_applied, tx_meta: tx, tcp_offset, present_len: present,
            });
        }
        let entry = egress.tx[index].entry.as_mut().unwrap();
        (
            entry.attempt,
            entry.timestamp,
            entry.context,
            entry.ip_len,
            entry.blocked,
            entry.not_before,
            entry.header_plan_applied,
            entry.tx_meta,
            entry.tcp_offset,
            entry.present_len,
        ) = (
            attempt,
            tx.tx_timestamp,
            context,
            ip_len,
            blocked,
            now,
            header_plan_applied,
            tx,
            tcp_offset,
            present,
        );
        entry.packet = Some(
            egress
                .scheduler
                .enqueue(
                    entry.flow,
                    Metadata { wire_bytes: wire_bytes as u64, retained_bytes: egress.sizes.tx, not_before: now },
                    index,
                )
                .map_err(|_| EIO)?,
        );
        Ok(())
    }
    pub(super) fn service_egress(&mut self) -> Result<()> {
        let mut egress = self.egress.take().unwrap();
        let result = (|| {
            let now = self.clock()?;
            self.service_host_changes(now);
            self.retry_pending_dscp_rebinds();
            self.endpoint.poll_listener_cleanup(BUDGET);
            self.drain_icmp_output()?;
            self.release_unresolved(&mut egress, now)?;
            egress.candidates.clear();
            egress.candidates.extend(self.endpoint.ready_connections());
            for slot in &egress.tx {
                if let Some(owner) = slot.entry.as_ref().and_then(|e| e.owner)
                    && !egress.candidates.contains(&owner)
                {
                    egress.candidates.push(owner);
                }
            }
            let lanes = egress.candidates.len() + 1;
            let mut visits = BUDGET * egress.tx.len();
            for submitted in 0..=BUDGET {
                for scanned in 0..lanes {
                    let at = egress.cursor % lanes;
                    egress.cursor = (at + 1) % lanes;
                    let owner = egress.candidates.get(at).copied();
                    let packets = egress.scheduler.usage().packets;
                    self.select_egress(&mut egress, owner)?;
                    if egress.scheduler.usage().packets > packets { break; }
                    if scanned + 1 == lanes { egress.cursor = (egress.cursor + 1) % lanes; }
                }
                if submitted == BUDGET { break; }
                let now = self.clock()?;
                let (token, index) = match egress.scheduler.poll_ready(now, &mut visits).map_err(|_| EIO)? {
                    Poll::Ready(attempt) => (attempt.token, *attempt.payload),
                    Poll::Idle | Poll::BudgetExhausted => break,
                };
                let slot = &mut egress.tx[index];
                let entry = slot.entry.as_mut().ok_or(EIO)?;
                let offset = self.link_offset();
                let shared_len: usize = slot.shared.payload.iter().map(ntcp_io::Payload::len).sum();
                let mut ctx_error = None;
                if entry.context.is_none() {
                    match self.host.as_mut().expect("host attached").egress_context(&mut self.endpoint, entry.attempt) {
                        Ok(context) => entry.context = Some(context),
                        Err(error) => ctx_error = Some(error),
                    }
                }
                if !entry.header_plan_applied
                    && let Some(context) = entry.context
                {
                    let key = self.host().egress_snapshot(&context).ok().map(|s| s.key());
                    let plan = key.and_then(|k| self.host().header_plan(k).ok());
                    let (segments, placed) = plan.map_or((&[][..], entry.tcp_offset), |p| (p.segments, p.len));
                    let needed = offset + placed + entry.present_len;
                    if needed > egress.sizes.srh {
                        debug_assert!(entry.owner.is_none());
                        let attempt = entry.attempt;
                        self.discard_stateless(&mut egress, index, now, attempt, ntcp::DropReason::PktTooBig, Some(token))?;
                        continue;
                    }
                    if slot.bytes.len() < needed {
                        slot.bytes.resize(needed, 0);
                    }
                    if placed != entry.tcp_offset {
                        slot.bytes.copy_within(
                            offset + entry.tcp_offset..offset + entry.tcp_offset + entry.present_len,
                            offset + placed,
                        );
                    }
                    let timestamp = ntcp::Ipv4Timestamp::nonstandard((now / 1000) as u32).wire_value();
                    let ip_len = crate::ip::encode(
                        &mut slot.bytes[offset..],
                        entry.tx_meta,
                        segments,
                        timestamp,
                        entry.present_len,
                    )
                    .map_err(|_| EIO)?;
                    slot.bytes.truncate(offset + ip_len);
                    if self.ethernet_ports() {
                        let port = self.port_of(context.link).unwrap_or(0);
                        self.ports[port].frame_header(&mut slot.bytes, None);
                        if shared_len == 0 {
                            slot.bytes.resize(slot.bytes.len().max(60), 0);
                        }
                    }
                    if shared_len != 0 {
                        slot.shared.header.clear();
                        if slot.shared.header.try_reserve_exact(slot.bytes.len()).is_err() {
                            let stateless = entry.owner.is_none();
                            if !self.endpoint.reject_unsubmitted(entry.attempt).map_err(engine)? {
                                return Err(EIO);
                            }
                            egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                            (entry.packet, entry.context) = (None, None);
                            if stateless {
                                egress.clear(index, self.host.as_mut().expect("host attached"))?;
                                let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
                            }
                            continue;
                        }
                        slot.shared.header.extend_from_slice(&slot.bytes);
                    } else if !self.df_cleared(entry.owner, entry.attempt, Some(context)) {
                        self.timestamp_packet(entry.timestamp, &slot.bytes[offset..offset + ip_len]);
                    }
                    entry.ip_len = ip_len;
                    entry.tcp_offset = placed;
                    entry.header_plan_applied = true;
                }
                let mut rewritten = false;
                if entry.header_plan_applied {
                    if self.df_cleared(entry.owner, entry.attempt, entry.context) {
                        match self.lease_dont_identification(now, &mut slot.bytes[offset..offset + entry.ip_len]) {
                            Ok(()) => rewritten = true,
                            Err(bp) => {
                                let not_before = match bp {
                                    ntcp_host::IdentifierBackpressure::Exhausted { retry_at } => retry_at.max(now.saturating_add(1)),
                                    _ => now.saturating_add(1000),
                                };
                                schedule_retry(
                                    &mut egress.scheduler, token, entry,
                                    Some((now, self.reservation_timeout_us)), not_before, Some(Some(ntcp_host::Error::Capacity)),
                                )?;
                                continue;
                            }
                        }
                    } else if ntcp_host::Host::restore_atomic_header(&mut slot.bytes[offset..offset + entry.ip_len]) {
                        rewritten = true;
                    }
                }
                if rewritten {
                    if shared_len != 0 {
                        slot.shared.header[offset..offset + entry.ip_len]
                            .copy_from_slice(&slot.bytes[offset..offset + entry.ip_len]);
                    } else {
                        self.timestamp_packet(entry.timestamp, &slot.bytes[offset..offset + entry.ip_len]);
                    }
                }
                let sources = entry.timestamp.map(|t| self.backend_sources(t)).unwrap_or_default();
                self.set_backend_mark(entry.mark).map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
                if !slot.shared.payload.is_empty() {
                    if sources != (false, false) { return Err(EOPNOTSUPP); }
                    if !self.ethernet_ports() { return Err(EIO); }
                }
                let ipv6_oversized = entry.header_plan_applied
                    && entry.ip_len + shared_len > 1280
                    && self.ipv6_pmtud_disabled(entry.owner, Some(entry.attempt));
                let mut link = Link { ports: &mut self.ports };
                let host = self.host.as_mut().expect("host attached");
                let prepared = if ipv6_oversized {
                    Err(if entry.owner.is_none() {
                        ntcp_host::Error::Unsupported
                    } else {
                        ntcp_host::Error::Obsolete
                    })
                } else {
                    match (entry.context, ctx_error) {
                        (Some(context), _) => Ok(context),
                        (None, Some(error)) => Err(error),
                        (None, None) => host.egress_context(&mut self.endpoint, entry.attempt),
                    }
                    .and_then(|context| {
                        let port = link.attached(context.link, context.next_hop)?;
                        let owner = entry.owner.map_or(ntcp_host::Owner::Stateless, ntcp_host::Owner::Tcp);
                        let Some(destination) = link.destination(port, host, context, owner, now)? else {
                            return Ok(None);
                        };
                        let ticket = match entry.ticket.take() {
                            Some(t) => t,
                            None => host.submission_ticket(&mut self.endpoint, context)?,
                        };
                        Ok(Some((context, port, ticket, destination)))
                    })
                };
                let (called, accepted) = match prepared {
                    Err(error) => (Err(error), false),
                    Ok(None) => {
                        schedule_retry(&mut egress.scheduler, token, entry, None, now.saturating_add(1000), Some(None))?;
                        continue;
                    }
                    Ok(Some((context, port, ticket, destination))) => {
                        link.ports[port].frame_header(&mut slot.bytes, destination);
                        if shared_len != 0 { link.ports[port].frame_header(&mut slot.shared.header, destination); }
                        let mut physical = None;
                        let submission = host.submit(
                            &mut self.endpoint, now, ticket, context,
                            &slot.bytes[offset..offset + entry.ip_len], shared_len,
                            |_| {
                                let res = link.transmit(port, &slot.bytes, &slot.shared, entry.timestamp, sources);
                                let outcome = backend_outcome(&res);
                                physical = Some(res);
                                outcome
                            },
                        );
                        if physical.is_some() {
                            (entry.context, entry.blocked) = (Some(context), None);
                        }
                        match submission {
                            Err(refused) => { entry.ticket = Some(refused.ticket); (Err(refused.error), false) }
                            Ok(ntcp_host::Submission::Blocked(t) | ntcp_host::Submission::Rejected(t)) => {
                                entry.ticket = Some(t);
                                (physical.ok_or(ntcp_host::Error::Unsupported), false)
                            }
                            Ok(ntcp_host::Submission::Submitted) => (physical.ok_or(ntcp_host::Error::Obsolete), true),
                            Ok(ntcp_host::Submission::PossiblySubmitted) => (physical.ok_or(ntcp_host::Error::Obsolete), false),
                            Ok(ntcp_host::Submission::Cancelled) => return Err(EIO),
                        }
                    }
                };
                for backend in self.ports.iter_mut().filter_map(|p| p.ethernet.as_mut()) {
                    backend.finish_cancellations(&mut self.endpoint);
                }
                let submitted = match called {
                    Ok(submitted) => submitted,
                    Err(ntcp_host::Error::Obsolete) => {
                        let stateless = entry.owner.is_none();
                        let rejected = self.endpoint.reject_unsubmitted(entry.attempt).map_err(engine)?;
                        if !rejected && !stateless { return Err(EIO); }
                        egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                        (entry.packet, entry.context) = (None, None);
                        if stateless {
                            egress.clear(index, self.host.as_mut().expect("host attached"))?;
                            let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
                        }
                        continue;
                    }
                    Err(error)
                        if entry.owner.is_none()
                            && let Some(reason) = stateless_unroutable_drop_reason(&error) =>
                    {
                        let attempt = entry.attempt;
                        self.discard_stateless(&mut egress, index, now, attempt, reason, Some(token))?;
                        continue;
                    }
                    Err(error) => {
                        schedule_retry(
                            &mut egress.scheduler, token, entry,
                            Some((now, self.reservation_timeout_us)), now.saturating_add(1000), Some(Some(error)),
                        )?;
                        continue;
                    }
                };
                match submitted {
                    Ok(TxOutcome::Submitted) => {
                        if !accepted {
                            let now = self.clock()?;
                            if !self.endpoint.accept_transmit(now, entry.attempt).map_err(engine)? { return Err(EIO); }
                        }
                        if entry.timestamp.is_some() && self.ports.iter().any(|p| p.tun.is_some()) {
                            let rt = self.realtime_ns();
                            self.software_transmitted(entry.timestamp, rt);
                        }
                        egress.scheduler.resolve(token, Outcome::Accepted).map_err(|_| EIO)?;
                        entry.packet = None;
                        let stateless = entry.owner.is_none();
                        if entry.owner.is_none_or(|id| !self.endpoint.is_output_reserved(id)) {
                            egress.clear(index, self.host.as_mut().expect("host attached"))?;
                            if stateless {
                                let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
                            }
                        }
                    }
                    Ok(TxOutcome::Rejected) if {
                        let now = self.clock()?;
                        self.endpoint.reject_local_output(now, entry.attempt).map_err(engine)?
                    } => {
                        let stateless = entry.owner.is_none();
                        egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                        entry.packet = None;
                        egress.clear(index, self.host.as_mut().expect("host attached"))?;
                        if stateless {
                            let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
                        }
                        break;
                    }
                    Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                        let now = self.clock()?;
                        schedule_retry(
                            &mut egress.scheduler, token, entry,
                            Some((now, self.reservation_timeout_us)), now.saturating_add(1000), None,
                        )?;
                    }
                    Err(error) if error.raw_os_error() == Some(EMSGSIZE) => {
                        let now = self.clock()?;
                        let stateless = entry.owner.is_none();
                        entry.deadline.get_or_insert(now.saturating_add(self.reservation_timeout_us));
                        if !self.endpoint.reject_unsubmitted(entry.attempt).map_err(engine)? { return Err(EIO); }
                        egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                        (entry.packet, entry.context) = (None, None);
                        entry.waiting_mtu = true;
                        self.request_mtu_refresh();
                        if stateless {
                            egress.clear(index, self.host.as_mut().expect("host attached"))?;
                            let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
                        }
                    }
                    Err(error) => {
                        egress.scheduler.resolve(token, Outcome::Unknown).map_err(|_| EIO)?;
                        entry.packet = None;
                        return Err(error.raw_os_error().unwrap_or(EIO));
                    }
                }
                self.drain_timestamps_if_active()?;
                self.cancel_unused_backend_timestamps();
            }
            self.host.as_mut().expect("host attached").collect(&self.endpoint).map_err(host_error)?;
            Ok(())
        })();
        self.egress = Some(egress);
        result
    }
    pub(super) fn tcp_owner(
        &self,
        arrival: ntcp_host::path::LinkId,
        ip: ntcp::IpMetadata,
        protocol: u8,
        payload: &[u8],
    ) -> Option<ConnectionId> {
        if protocol != 6 || !self.owns(ip.destination) { return None; }
        let tcp = ntcp::wire::parse(ip, payload).ok()?;
        self.arrival_connection(
            ntcp::Tuple {
                local: SocketAddr::new(ip.destination, tcp.header.destination_port),
                remote: SocketAddr::new(ip.source, tcp.header.source_port),
            },
            arrival,
        )
    }
    fn processed_owner(&self, datagram: ntcp_host::Processed) -> Option<ConnectionId> {
        let p = self.host().decode_datagram(datagram).ok()?;
        self.tcp_owner(datagram.context().link(), p.ip, p.protocol, p.payload)
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_cold_host_rx(
        &mut self,
        egress: &mut Egress,
        index: usize,
        port: usize,
        bytes: &[u8],
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
        link_multicast: bool,
    ) -> std::io::Result<()> {
        let mut completed = std::mem::take(&mut self.completed);
        let outcome = (|| {
            let Some(datagram) = self.receive_or_deliver_tcp(port, bytes, link_multicast, &mut completed, stamps, segment_size) else {
                return Ok(());
            };
            let packet = datagram.packet();
            let owner = self.processed_owner(datagram);
            let retained = if let Some(owner) = owner && self.endpoint.is_output_reserved(owner) {
                Some((owner, None))
            } else if packet.protocol == if packet.ip.source.is_ipv4() { 1 } else { 58 } {
                self.input_icmp(datagram).map(|d| (d.owner(), Some(d)))
            } else {
                self.input_datagram(datagram, stamps, segment_size);
                None
            };
            if let Some((owner, deferred)) = retained {
                let slot = &mut egress.rx[index];
                if datagram.bytes().len() > egress.sizes.rx {
                    return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
                }
                if deferred.is_none() {
                    slot.bytes.extend_from_slice(datagram.bytes());
                    slot.envelope = Some(datagram.envelope());
                }
                (slot.owner, slot.icmp, slot.stamps, slot.segment_size) = (Some(owner), deferred, stamps, segment_size);
                egress.received.push_back(index);
            }
            Ok(())
        })();
        self.completed = completed;
        outcome
    }
    pub(super) fn receive_scheduled(&mut self, input: &mut [u8]) -> std::io::Result<()> {
        let mut egress = self.egress.take().unwrap();
        let result = (|| {
            egress.blocked_owners.clear();
            egress.deferred.clear();
            let remaining = egress.received.len();
            for _ in 0..remaining {
                let index = egress.received.pop_front().unwrap();
                let owner = egress.rx[index].owner.unwrap();
                if egress.blocked_owners.contains(&owner) {
                    egress.deferred.push(index);
                    continue;
                }
                if self.endpoint.is_output_reserved(owner) {
                    egress.blocked_owners.insert(owner);
                    egress.deferred.push(index);
                    continue;
                }
                if let Some(deferred) = egress.rx[index].icmp.take() {
                    let now = self.clock().map_err(std::io::Error::from_raw_os_error)?;
                    if let Ok(ntcp_host::IcmpDispatch::Deferred(again)) =
                        self.host.as_mut().expect("host attached").replay_icmp(&mut self.endpoint, deferred, now)
                    {
                        let new_owner = again.owner();
                        (egress.rx[index].icmp, egress.rx[index].owner) = (Some(again), Some(new_owner));
                        egress.blocked_owners.insert(new_owner);
                        egress.deferred.push(index);
                        continue;
                    }
                } else {
                    let mut redeferred = None;
                    {
                        let slot = &egress.rx[index];
                        if let Some(envelope) = slot.envelope
                            && let Some(datagram) = envelope.datagram(&slot.bytes)
                        {
                            let stamps = slot.stamps;
                            let segment_size = slot.segment_size;
                            if self.endpoint.connection_owns_tuple(owner)
                                && self.processed_owner(datagram) == Some(owner)
                            {
                                let cookies_before = self.endpoint.cookie_opens();
                                self.input_datagram(datagram, stamps, segment_size);
                                if self.endpoint.cookie_opens() != cookies_before
                                    && let Some((Some(superseded), replacement)) = self.endpoint.last_cookie_open()
                                    && superseded == owner
                                    && replacement != owner
                                {
                                    for &queued in &egress.received {
                                        let qslot = &mut egress.rx[queued];
                                        if qslot.owner == Some(owner) && qslot.icmp.is_none() {
                                            qslot.owner = Some(replacement);
                                        }
                                    }
                                }
                            } else if is_fresh_tcp_syn(datagram) {
                                if let Some(current_owner) = self.processed_owner(datagram)
                                    && self.endpoint.is_output_reserved(current_owner)
                                {
                                    redeferred = Some(current_owner);
                                } else {
                                    self.input_datagram(datagram, stamps, segment_size);
                                }
                            }
                        }
                    }
                    if let Some(current_owner) = redeferred {
                        egress.rx[index].owner = Some(current_owner);
                        egress.blocked_owners.insert(current_owner);
                        egress.deferred.push(index);
                        continue;
                    }
                }
                let slot = &mut egress.rx[index];
                (slot.owner, slot.envelope) = (None, None);
                slot.bytes.clear();
            }
            egress.finish_deferred_pass(0);
            for _ in 0..BUDGET {
                let Some(index) = egress.rx.iter().position(|slot| slot.owner.is_none()) else { break };
                match self.receive_ip_packet(input)? {
                    backend::BackendReceive::Packet { port, bytes, stamps, segment_size, link_multicast } => {
                        self.dispatch_cold_host_rx(&mut egress, index, port, bytes, stamps, segment_size, link_multicast)?;
                    }
                    backend::BackendReceive::Skipped => continue,
                    backend::BackendReceive::Empty => break,
                }
            }
            Ok(())
        })();
        self.egress = Some(egress);
        result
    }
    fn release_unresolved(&mut self, egress: &mut Egress, now: u64) -> Result<()> {
        for _ in 0..BUDGET {
            let Some(wake) = self.host.as_mut().expect("host attached").neighbor_wake() else { return Ok(()) };
            let ntcp_host::NeighborWake::Unreachable { advice, attempt, .. } = wake else { continue };
            let Some(index) = egress.tx.iter().position(|s| s.entry.as_ref().is_some_and(|e| e.attempt == attempt)) else {
                continue;
            };
            let error = match advice {
                ntcp_host::Advice::NetworkError(error) => Some(error),
                ntcp_host::Advice::PacketTooBig { .. } => None,
            };
            let stateless = egress.tx[index].entry.as_ref().is_some_and(|e| e.owner.is_none());
            if !self.endpoint.discard_unsubmitted(now, attempt, error, ntcp::DropReason::NeighFailed).map_err(engine)? {
                return Err(EIO);
            }
            egress.clear(index, self.host.as_mut().expect("host attached"))?;
            if stateless {
                let _ = self.host.as_mut().expect("host attached").collect(&self.endpoint);
            }
        }
        Ok(())
    }
    pub(super) fn service_discovery(&mut self) {
        let Some(deadline) = self.host().next_neighbor_deadline() else { return };
        let Ok(now) = self.clock() else { return };
        if deadline > now { return; }
        let Self { host, ports, icmp_wire, .. } = self;
        let host = host.as_mut().expect("host attached");
        // Failed neighbor resolution discards replies held for that neighbor.
        let before = host.icmp_memory();
        let _ = host.service_neighbors(now);
        if host.icmp_memory() != before { self.endpoint.settle(ntcp::Taken::default(), before, host.icmp_memory()); }
        for port in ports.iter_mut() {
            let Some(link) = port.link() else { continue };
            for _ in 0..BUDGET {
                let Some(frame) = icmp_wire.get_mut(..) else { return };
                let Some(body) = frame.get_mut(14..) else { return };
                let Ok(Some(tx)) = host.neighbor_output(link, now, body) else { break };
                let len = (14 + tx.len).max(60);
                let outcome = match (&mut port.ethernet, frame.get_mut(..len)) {
                    (Some(backend), Some(frame)) => {
                        frame[14 + tx.len..].fill(0);
                        backend.frame_header(frame, port.address, Some(tx.destination));
                        backend_outcome(&backend.transmit_frame(None, (false, false), frame))
                    }
                    _ => ntcp_host::BackendOutcome::NotSubmitted,
                };
                let _ = host.complete_neighbor_output(tx.ticket, outcome, now);
                if matches!(outcome, ntcp_host::BackendOutcome::WouldBlock | ntcp_host::BackendOutcome::Rejected) {
                    break;
                }
            }
        }
    }
    pub(super) fn drain_icmp_output(&mut self) -> Result<()> {
        let now = self.clock()?;
        if self.host().icmp_output_pending() == 0 && !self.host().adjunct_due(now) { return Ok(()); }
        self.set_backend_mark(0).map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        let Self { host, ports, icmp_packet, icmp_wire, .. } = self;
        let host = host.as_mut().expect("host attached");
        let mut link = Link { ports };
        let before = host.icmp_memory();
        for _ in 0..BUDGET {
            let result = host.icmp_output(now, icmp_packet, |egress, packet| {
                let Ok(port) = link.attached(egress.link, egress.next_hop) else {
                    return ntcp_host::BackendOutcome::NotSubmitted;
                };
                let destination = match (&link.ports[port].resolution, egress.next_hop) {
                    (backend::Resolution::Fixed, _) => None,
                    (backend::Resolution::Discovery, _) => match egress.link_layer {
                        Some(mac) => Some(mac),
                        None => return ntcp_host::BackendOutcome::NotSubmitted,
                    },
                    (backend::Resolution::Static(_), ntcp_host::path::ResolvedNextHop::Address(a)) => {
                        match link.ports[port].static_neighbor(a.address()) {
                            Some(mac) => Some(mac),
                            None => return ntcp_host::BackendOutcome::NotSubmitted,
                        }
                    }
                    _ => return ntcp_host::BackendOutcome::NotSubmitted,
                };
                let family = link.ports[port].address;
                let res = if let Some(backend) = &mut link.ports[port].ethernet {
                    let len = (14 + packet.len()).max(60);
                    let Some(frame) = icmp_wire.get_mut(..len) else {
                        return ntcp_host::BackendOutcome::NotSubmitted;
                    };
                    frame.fill(0);
                    backend.frame_header(frame, family, destination);
                    frame[14..14 + packet.len()].copy_from_slice(packet);
                    backend.transmit_frame(None, (false, false), frame)
                } else {
                    match link.transmit_ip(port, packet) {
                        Some(res) => res,
                        None => return ntcp_host::BackendOutcome::NotSubmitted,
                    }
                };
                backend_outcome(&res)
            });
            if matches!(
                result,
                Ok(None | Some(ntcp_host::BackendOutcome::WouldBlock | ntcp_host::BackendOutcome::Rejected))
            ) {
                break;
            }
        }
        self.endpoint.settle(ntcp::Taken::default(), before, host.icmp_memory());
        Ok(())
    }
}

struct Link<'a> {
    ports: &'a mut [backend::Port],
}
impl Link<'_> {
    fn attached(
        &self,
        link: ntcp_host::path::LinkId,
        next_hop: ntcp_host::path::ResolvedNextHop,
    ) -> core::result::Result<usize, ntcp_host::Error> {
        use ntcp_host::path::ResolvedNextHop;
        let port = self.ports.iter().position(|p| p.link() == Some(link)).ok_or(ntcp_host::Error::Unsupported)?;
        let fixed = self.ports[port].resolution == backend::Resolution::Fixed;
        match next_hop {
            ResolvedNextHop::Forwarder(f) if fixed && f == backend::FORWARDER => Ok(port),
            ResolvedNextHop::Address(_) if !fixed => Ok(port),
            _ => Err(ntcp_host::Error::Unsupported),
        }
    }
    fn destination(
        &self,
        port: usize,
        host: &mut ntcp_host::Host,
        context: ntcp_host::EgressContext,
        owner: ntcp_host::Owner,
        now: u64,
    ) -> core::result::Result<Option<Option<[u8; 6]>>, ntcp_host::Error> {
        use ntcp_host::path::ResolvedNextHop;
        let port = &self.ports[port];
        match (&port.resolution, context.next_hop) {
            (backend::Resolution::Fixed, _) => Ok(Some(None)),
            (backend::Resolution::Static(_), ResolvedNextHop::Address(nh)) => port
                .static_neighbor(nh.address())
                .map(|mac| Some(Some(mac)))
                .ok_or(ntcp_host::Error::Unsupported),
            (backend::Resolution::Discovery, _) => Ok(match host.resolve_neighbor(context, owner, now)? {
                ntcp_host::NeighborHop::Resolved(mac) => Some(Some(mac)),
                ntcp_host::NeighborHop::Held => None,
            }),
            _ => Err(ntcp_host::Error::Unsupported),
        }
    }
    fn transmit_ip(&mut self, port: usize, bytes: &[u8]) -> Option<std::io::Result<TxOutcome>> {
        self.ports[port].tun.as_mut().map(|tun| tun.transmit(bytes))
    }
    fn transmit(
        &mut self,
        port: usize,
        bytes: &[u8],
        shared: &ntcp_io::OwnedPacket,
        timestamp: Option<ntcp::TxTimestampToken>,
        sources: (bool, bool),
    ) -> std::io::Result<TxOutcome> {
        if !shared.payload.is_empty() {
            return match &mut self.ports[port].ethernet {
                Some(backend) => backend.io.transmit_zero_copy(shared),
                None => Err(std::io::Error::from_raw_os_error(EIO)),
            };
        }
        if let Some(backend) = &mut self.ports[port].ethernet {
            return backend.transmit_frame(timestamp, sources, bytes);
        }
        self.transmit_ip(port, bytes).unwrap_or_else(|| Err(std::io::Error::from_raw_os_error(EIO)))
    }
}
fn backend_outcome(result: &std::io::Result<TxOutcome>) -> ntcp_host::BackendOutcome {
    match result {
        Ok(TxOutcome::Submitted) => ntcp_host::BackendOutcome::Submitted,
        Ok(TxOutcome::WouldBlock) => ntcp_host::BackendOutcome::WouldBlock,
        Ok(TxOutcome::Rejected) => ntcp_host::BackendOutcome::Rejected,
        Err(error) if error.raw_os_error() == Some(EMSGSIZE) => ntcp_host::BackendOutcome::Rejected,
        Err(_) => ntcp_host::BackendOutcome::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV4};

    #[test]
    fn software_gso_pool_storage_is_separate_and_budgeted() {
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut config = SocketConfig::new("test", local, 128 << 20).tcp;
        config.max_buffer_bytes = config.output_reservations_charge(1, 0, None).unwrap();
        let mut owner = Owner::with_config(local, (local, 24), [1; 32], None, config).unwrap();
        let gso = Some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 });
        assert_eq!(owner.enable_egress(2, gso), Err(ENOMEM));
        assert!(owner.egress.is_none());
        let packet_len = owner.output_packet_len();
        owner.enable_egress(1, gso).unwrap();
        let e = owner.egress.as_ref().unwrap();
        assert_eq!((owner.output_packet_len(), e.sizes.tcp, e.tx[0].bytes.capacity(), e.rx[0].bytes.capacity()),
            (packet_len, 65535, 65535, 65535));
    }

    #[test]
    fn fixed_pool_accounting_and_reused_slot_reject_stale_attempts() {
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut owner = Owner::with_config(local, (local, 24), [1; 32], None, SocketConfig::new("test", local, 128 << 20).tcp).unwrap();
        owner.test_now = Some(1000);
        owner.enable_egress(2, None).unwrap();
        let mut egress = owner.egress.take().unwrap();
        assert_eq!((egress.tx.len(), egress.rx.len()), (2, 2));
        assert_eq!(egress.tx.iter().map(|s| s.bytes.capacity()).sum::<usize>(), 2 * 65535);
        assert_eq!(egress.rx.iter().map(|s| s.bytes.capacity()).sum::<usize>(), 2 * 65535);
        let open = ntcp::ManagedOpenOptions {
            transport: ntcp::ActiveOpenOptions {
                send_capacity: owner.defaults.connection.send_capacity,
                receive_capacity: owner.defaults.connection.receive_capacity,
                user_mss: owner.defaults.connection.user_mss,
            },
            dscp: 0, ipv4_options: Default::default(), registration: None, receive_authority: None,
        };
        let one = owner.endpoint.connect_with_path_provider(
            owner.now(), "10.73.0.2:1".parse().unwrap(), "10.73.0.3:2".parse().unwrap(),
            open.clone(), owner.host.as_mut().unwrap(),
        ).unwrap();
        owner.select_egress(&mut egress, Some(one)).unwrap();
        let old = egress.tx[0].entry.as_ref().unwrap().attempt;
        let mut budget = BUDGET;
        let Poll::Ready(lease) = egress.scheduler.poll_ready(owner.now(), &mut budget).unwrap() else { panic!() };
        let token = lease.token;
        assert_eq!((lease.metadata.wire_bytes, lease.metadata.retained_bytes), (egress.tx[0].bytes.len() as u64, 65535));
        assert!(owner.endpoint.accept_transmit(owner.now(), old).unwrap());
        egress.scheduler.resolve(token, Outcome::Accepted).unwrap();
        egress.tx[0].entry.as_mut().unwrap().packet = None;
        egress.clear(0, owner.host.as_mut().unwrap()).unwrap();
        let two = owner.endpoint.connect_with_path_provider(
            owner.now(), "10.73.0.2:3".parse().unwrap(), "10.73.0.3:2".parse().unwrap(),
            open, owner.host.as_mut().unwrap(),
        ).unwrap();
        owner.select_egress(&mut egress, Some(two)).unwrap();
        let current = egress.tx[0].entry.as_ref().unwrap().attempt;
        assert_ne!(old, current);
        assert!(!owner.endpoint.accept_transmit(owner.now(), old).unwrap());
        assert!(!owner.endpoint.reject_unsubmitted(old).unwrap());
        assert!(!owner.endpoint.abandon_transmit(old).unwrap());
        assert!(egress.scheduler.resolve(token, Outcome::Accepted).is_err());
        assert_eq!((egress.tx[0].entry.as_ref().unwrap().attempt, egress.scheduler.usage().packets), (current, 1));
        assert!(owner.endpoint.is_output_reserved(two));
    }

    fn build_test_eth_tcp4(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        mss: Option<u16>,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip_meta = ntcp::IpMetadata { source: IpAddr::V4(*src.ip()), destination: IpAddr::V4(*dst.ip()) };
        let mut opt_buf = Vec::new();
        if let Some(m) = mss {
            opt_buf.extend_from_slice(&[2, 4, (m >> 8) as u8, m as u8]);
        }
        let mut tcp = vec![0u8; 20 + opt_buf.len() + payload.len()];
        let tcp_len = ntcp::wire::encode(
            ip_meta,
            ntcp::wire::Header {
                source_port: src.port(),
                destination_port: dst.port(),
                sequence: seq,
                acknowledgment: ack,
                flags,
                ae: false,
                window,
                urgent_pointer: 0,
            },
            &opt_buf,
            payload,
            &mut tcp,
        )
        .unwrap();
        tcp.truncate(tcp_len);
        let ip = crate::test_support::ipv4_packet(*src.ip(), *dst.ip(), 6, 0, true, 64, &tcp);
        let mut frame = crate::test_support::eth_frame([2; 6], [4; 6], ntcp_ethernet::ETHERTYPE_IPV4, &ip);
        frame.resize(frame.len().max(60), 0);
        frame
    }

    fn make_socket_cookie_server(mode: ntcp::SynCookies) -> (Owner, Arc<Mutex<crate::test_support::MockIoState>>) {
        let local = IpAddr::V4(Ipv4Addr::new(10, 73, 0, 2));
        let mut cfg = SocketConfig::new("external", local, 128 << 20);
        cfg.io.prefix = Some(24);
        cfg.io.egress_capacity = 8;
        cfg.tcp.max_connections = 16;
        cfg.tcp.syn_cookies = mode;
        cfg.tcp.connection.timestamps = false;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;
        let st = Arc::new(Mutex::new(crate::test_support::MockIoState {
            layer: Some(ntcp_io::PacketLayer::Ethernet),
            mtu: Some(1500),
            max_packet_len: Some(2048),
            ..Default::default()
        }));
        let mut o = Owner::external_backend(
            &cfg,
            crate::EthernetPacketIo {
                io: Box::new(crate::test_support::MockIo(st.clone())),
                local_mac: [2; 6],
                next_hop_mac: Some([4; 6]),
            },
        )
        .unwrap();
        o.test_now = Some(1000);
        (o, st)
    }

    #[test]
    fn socket_retained_cookie_supersede_remaps_followup_data_and_rst() {
        let server_ip = Ipv4Addr::new(10, 73, 0, 2);
        let client_ip = Ipv4Addr::new(10, 73, 0, 9);
        let dst = SocketAddrV4::new(server_ip, 8080);

        for (client_port, send_rst) in [(45_002u16, false), (45_004u16, true)] {
            let (mut srv, wire) = make_socket_cookie_server(ntcp::SynCookies::Overflow);
            let l = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
            srv.execute(l, Op::Bind(SocketAddr::V4(dst))).unwrap();
            // backlog = 0 -> 1 stateful SYN-RCVD fills the SYN queue so next SYN emits an overflow cookie.
            srv.execute(l, Op::Listen(0)).unwrap();

            let filler_src = SocketAddrV4::new(client_ip, client_port - 1);
            let client_src = SocketAddrV4::new(client_ip, client_port);
            let mut rx_buf = vec![0u8; 4096];
            let mut now = 1000u64;
            let tick = |o: &mut Owner, now: &mut u64| {
                *now += 2000;
                o.test_now = Some(*now);
            };

            // 1) Fill SYN queue with filler SYN.
            wire.lock().unwrap().push_rx(build_test_eth_tcp4(
                filler_src, dst, 10_000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
            ));
            srv.receive_batch(&mut rx_buf).unwrap();
            srv.service_egress().unwrap();
            assert_eq!(wire.lock().unwrap().sent.drain(..).count(), 1);

            // 2) Overflow SYN1 -> stateless cookie SYN-ACK1.
            let syn1 = build_test_eth_tcp4(
                client_src, dst, 200_000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
            );
            wire.lock().unwrap().push_rx(syn1.clone());
            tick(&mut srv, &mut now);
            srv.receive_batch(&mut rx_buf).unwrap();
            srv.service_egress().unwrap();
            let sa1_frame = wire.lock().unwrap().sent.drain(..).next().expect("cookie SYN-ACK1");
            let sa1_ip = ntcp_ethernet::parse_ethernet(&sa1_frame).unwrap().payload;
            let sa1_p = crate::ip::parse(sa1_ip).unwrap();
            let sa1 = ntcp::wire::parse(sa1_p.ip, sa1_p.payload).unwrap();
            let cookie_ack_num = sa1.header.sequence.wrapping_add(1);

            // 3) Reset filler SYN so SYN queue drains.
            wire.lock().unwrap().push_rx(build_test_eth_tcp4(
                filler_src, dst, 10_001, 0, ntcp::wire::RST, 0, None, &[],
            ));
            tick(&mut srv, &mut now);
            srv.receive_batch(&mut rx_buf).unwrap();
            srv.service_egress().unwrap();
            wire.lock().unwrap().sent.clear();

            // 4) Block TX and deliver retried SYN1 -> stateful SYN_RCVD (`old` generation) with active output reservation!
            wire.lock().unwrap().block = true;
            wire.lock().unwrap().push_rx(syn1);
            tick(&mut srv, &mut now);
            srv.receive_batch(&mut rx_buf).unwrap();
            srv.service_egress().unwrap();
            let old_cid = srv
                .arrival_connection(
                    ntcp::Tuple { local: SocketAddr::V4(dst), remote: SocketAddr::V4(client_src) },
                    srv.ports[0].link().unwrap(),
                )
                .expect("stateful SYN_RCVD child");
            assert!(srv.endpoint.is_output_reserved(old_cid));

            // 5) While `old_cid` is output-reserved, queue cookie ACK + follow-up DATA (or RST + dup cookie ACK)!
            let cookie_ack = build_test_eth_tcp4(
                client_src, dst, 200_001, cookie_ack_num, ntcp::wire::ACK, 65535, None, &[],
            );
            wire.lock().unwrap().push_rx(cookie_ack.clone());
            if send_rst {
                wire.lock().unwrap().push_rx(build_test_eth_tcp4(
                    client_src, dst, 200_001, cookie_ack_num, ntcp::wire::RST | ntcp::wire::ACK, 0, None, &[],
                ));
                wire.lock().unwrap().push_rx(cookie_ack);
            } else {
                wire.lock().unwrap().push_rx(build_test_eth_tcp4(
                    client_src, dst, 200_001, cookie_ack_num, ntcp::wire::ACK | ntcp::wire::PSH, 65535, None,
                    b"socket-retained-after-supersede",
                ));
            }
            tick(&mut srv, &mut now);
            srv.receive_batch(&mut rx_buf).unwrap();
            assert!(srv.egress.as_ref().unwrap().retained_rx(old_cid));
            assert_eq!(srv.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN);

            // 6) Unblock TX, flush stateful SYN-ACK2, then replay retained packets!
            wire.lock().unwrap().block = false;
            tick(&mut srv, &mut now);
            srv.service_egress().unwrap();
            assert!(!srv.endpoint.is_output_reserved(old_cid));
            tick(&mut srv, &mut now);
            srv.receive_batch(&mut rx_buf).unwrap();
            srv.events();

            let acc = srv
                .execute(l, Op::Accept(SOCK_NONBLOCK))
                .expect("superseded cookie child must be accepted")
                .value as u64;
            let Handle::Connection(cid) = srv.sockets[&acc].handle else { panic!() };
            assert_ne!(cid, old_cid);
            if send_rst {
                assert_eq!(srv.endpoint.state(cid), Ok(State::Closed));
                assert_eq!(srv.endpoint.close_reason(cid), Ok(Some(ntcp::CloseReason::Reset)));
                assert_eq!(
                    srv.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap_err(),
                    EAGAIN,
                    "retained duplicate cookie ACK after RST must not create a second accept entry"
                );
            } else {
                assert_eq!(srv.endpoint.state(cid), Ok(State::Established));
                let got = srv.execute(acc, Op::Read(128)).unwrap().bytes;
                assert_eq!(got, b"socket-retained-after-supersede");
            }
        }
    }

    #[test]
    fn socket_stateless_reply_no_route_discards_without_stalling() {
        let server_ip = Ipv4Addr::new(10, 73, 0, 2);
        let on_link_ip = Ipv4Addr::new(10, 73, 0, 9);
        let unroutable_ip = Ipv4Addr::new(198, 51, 100, 99);
        let dst = SocketAddrV4::new(server_ip, 8080);

        let (mut srv, wire) = make_socket_cookie_server(ntcp::SynCookies::Always);
        // Restrict routing to on-link 10.73.0.0/24 so off-subnet sources hit Path(NoRoute).
        {
            let h = srv.host.as_mut().unwrap();
            let cap = h.administration();
            let default_prefix = ntcp_host::path::IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap();
            let default_id = h.admin_select_route(&cap, default_prefix).unwrap();
            let mut on_link = h.paths().route(default_id).unwrap();
            on_link.destination =
                ntcp_host::path::IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 73, 0, 0)), 24).unwrap();
            h.replace_route(default_id, on_link).unwrap();
        }
        let l = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        srv.execute(l, Op::Bind(SocketAddr::V4(dst))).unwrap();
        srv.execute(l, Op::Listen(8)).unwrap();

        let mut rx_buf = vec![0u8; 4096];
        // Unroutable off-subnet SYN triggers stateless cookie SYN-ACK that hits Path(NoRoute).
        wire.lock().unwrap().push_rx(build_test_eth_tcp4(
            SocketAddrV4::new(unroutable_ip, 50_001), dst, 1000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
        ));
        srv.receive_batch(&mut rx_buf).unwrap();
        srv.service_egress().unwrap();
        assert!(wire.lock().unwrap().sent.is_empty());
        assert_eq!(srv.endpoint.drop_counts().get(ntcp::DropReason::IpOutnoroutes), 1);
        assert!(
            !srv.egress.as_ref().unwrap().has_held(),
            "unroutable stateless reply must be discarded immediately without holding the stateless slot"
        );

        // Immediately afterwards, an on-link SYN receives its cookie SYN-ACK cleanly.
        wire.lock().unwrap().push_rx(build_test_eth_tcp4(
            SocketAddrV4::new(on_link_ip, 50_002), dst, 2000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
        ));
        srv.test_now = Some(3000);
        srv.receive_batch(&mut rx_buf).unwrap();
        srv.service_egress().unwrap();
        assert_eq!(wire.lock().unwrap().sent.len(), 1, "subsequent routable cookie SYN-ACK must transmit immediately");
    }

    #[test]
    fn socket_retained_queue_defers_blocked_owner_in_fifo_without_starving_siblings() {
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut owner = Owner::with_config(local, (local, 24), [9; 32], None, SocketConfig::new("test", local, 128 << 20).tcp).unwrap();
        owner.test_now = Some(1000);
        owner.enable_egress(8, None).unwrap();
        let open = ntcp::ManagedOpenOptions {
            transport: ntcp::ActiveOpenOptions {
                send_capacity: owner.defaults.connection.send_capacity,
                receive_capacity: owner.defaults.connection.receive_capacity,
                user_mss: owner.defaults.connection.user_mss,
            },
            dscp: 0, ipv4_options: Default::default(), registration: None, receive_authority: None,
        };
        let a = owner.endpoint.connect_with_path_provider(
            1000, "10.73.0.2:1001".parse().unwrap(), "10.73.0.3:80".parse().unwrap(),
            open.clone(), owner.host.as_mut().unwrap(),
        ).unwrap();
        let b = owner.endpoint.connect_with_path_provider(
            1000, "10.73.0.2:1002".parse().unwrap(), "10.73.0.3:80".parse().unwrap(),
            open.clone(), owner.host.as_mut().unwrap(),
        ).unwrap();
        let c = owner.endpoint.connect_with_path_provider(
            1000, "10.73.0.2:1003".parse().unwrap(), "10.73.0.3:80".parse().unwrap(),
            open, owner.host.as_mut().unwrap(),
        ).unwrap();
        let mut egress = owner.egress.take().unwrap();
        // Enqueue [A1(slot 0), B1(slot 1), A2(slot 2), C1(slot 3), A3(slot 4), B2(slot 5)].
        for (slot, cid) in [(0, a), (1, b), (2, a), (3, c), (4, a), (5, b)] {
            egress.rx[slot].owner = Some(cid);
            egress.received.push_back(slot);
        }
        let remaining = egress.received.len() - 1;
        let first = egress.received.pop_front().unwrap();
        egress.blocked_owners.insert(a);
        egress.deferred.push(first);
        egress.finish_deferred_pass(remaining);
        assert_eq!(
            egress.received.iter().copied().collect::<Vec<_>>(),
            vec![1, 3, 5, 0, 2, 4],
            "deferring A must keep [B1, C1, B2] ahead in order and move [A1, A2, A3] to the tail in strict FIFO"
        );
        owner.egress = Some(egress);
    }

    #[test]
    fn socket_retained_reconnect_syn_after_rst_produces_syn_ack() {
        let server_ip = Ipv4Addr::new(10, 73, 0, 2);
        let client_ip = Ipv4Addr::new(10, 73, 0, 9);
        let dst = SocketAddrV4::new(server_ip, 8080);
        let client_src = SocketAddrV4::new(client_ip, 51_001);

        let (mut srv, wire) = make_socket_cookie_server(ntcp::SynCookies::Off);
        let l = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        srv.execute(l, Op::Bind(SocketAddr::V4(dst))).unwrap();
        srv.execute(l, Op::Listen(8)).unwrap();

        let mut rx_buf = vec![0u8; 4096];
        let mut now = 1000u64;
        let tick = |o: &mut Owner, now: &mut u64| {
            *now += 2000;
            o.test_now = Some(*now);
        };

        // 1) Complete normal 3-way handshake -> Established.
        wire.lock().unwrap().push_rx(build_test_eth_tcp4(
            client_src, dst, 100_000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
        ));
        srv.receive_batch(&mut rx_buf).unwrap();
        srv.service_egress().unwrap();
        let sa_frame = wire.lock().unwrap().sent.drain(..).next().expect("SYN-ACK");
        let sa_ip = ntcp_ethernet::parse_ethernet(&sa_frame).unwrap().payload;
        let sa_p = crate::ip::parse(sa_ip).unwrap();
        let sa = ntcp::wire::parse(sa_p.ip, sa_p.payload).unwrap();
        let srv_ack = sa.header.sequence.wrapping_add(1);

        wire.lock().unwrap().push_rx(build_test_eth_tcp4(
            client_src, dst, 100_001, srv_ack, ntcp::wire::ACK, 65535, None, &[],
        ));
        tick(&mut srv, &mut now);
        srv.receive_batch(&mut rx_buf).unwrap();
        srv.events();
        let acc = srv.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        let Handle::Connection(cid) = srv.sockets[&acc].handle else { panic!() };

        // 2) Block TX and send data so `cid` holds an output reservation.
        wire.lock().unwrap().block = true;
        srv.endpoint.write(cid, b"hold-socket-tx").unwrap();
        tick(&mut srv, &mut now);
        srv.service_egress().unwrap();
        assert!(srv.endpoint.is_output_reserved(cid));

        // 3) While output-reserved, queue [RST, fresh reconnect SYN (new ISN)] into retained rx!
        let new_isn = 500_000u32;
        wire.lock().unwrap().push_rx(build_test_eth_tcp4(
            client_src, dst, 100_001, srv_ack, ntcp::wire::RST | ntcp::wire::ACK, 0, None, &[],
        ));
        wire.lock().unwrap().push_rx(build_test_eth_tcp4(
            client_src, dst, new_isn, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
        ));
        tick(&mut srv, &mut now);
        srv.receive_batch(&mut rx_buf).unwrap();
        assert!(srv.egress.as_ref().unwrap().retained_rx(cid));

        // 4) Unblock TX, drain reservation, and replay retained [RST, reconnect SYN]!
        wire.lock().unwrap().block = false;
        wire.lock().unwrap().sent.clear();
        tick(&mut srv, &mut now);
        srv.service_egress().unwrap();
        wire.lock().unwrap().sent.clear();
        tick(&mut srv, &mut now);
        srv.receive_batch(&mut rx_buf).unwrap();
        srv.service_egress().unwrap();

        assert_eq!(srv.endpoint.state(cid), Ok(State::Closed));
        assert_eq!(srv.endpoint.close_reason(cid), Ok(Some(ntcp::CloseReason::Reset)));
        let sent = wire.lock().unwrap().sent.drain(..).collect::<Vec<_>>();
        let has_synack = sent.iter().any(|frame| {
            let ip = ntcp_ethernet::parse_ethernet(frame).unwrap().payload;
            let p = crate::ip::parse(ip).unwrap();
            let seg = ntcp::wire::parse(p.ip, p.payload).unwrap();
            (seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK)) == (ntcp::wire::SYN | ntcp::wire::ACK)
                && seg.header.acknowledgment == new_isn.wrapping_add(1)
        });
        assert!(has_synack, "retained reconnect SYN after RST must immediately produce SYN-ACK");
    }

    #[test]
    fn socket_retained_queue_single_pass_is_linear_across_many_blocked_owners() {
        const N: usize = 64;
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut cfg = SocketConfig::new("test", local, 128 << 20).tcp;
        cfg.max_connections = N * 2 + 8;
        let mut owner = Owner::with_config(local, (local, 24), [11; 32], None, cfg).unwrap();
        owner.test_now = Some(1000);
        owner.enable_egress(N * 2 + 4, None).unwrap();
        let open = ntcp::ManagedOpenOptions {
            transport: ntcp::ActiveOpenOptions {
                send_capacity: owner.defaults.connection.send_capacity,
                receive_capacity: owner.defaults.connection.receive_capacity,
                user_mss: owner.defaults.connection.user_mss,
            },
            dscp: 0, ipv4_options: Default::default(), registration: None, receive_authority: None,
        };
        let mut cids = Vec::with_capacity(N + 1);
        for i in 0..=N {
            let src = SocketAddr::V4(SocketAddrV4::new(local, 2000 + i as u16));
            let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 73, 0, 3), 80));
            cids.push(
                owner
                    .endpoint
                    .connect_with_path_provider(1000, src, dst, open.clone(), owner.host.as_mut().unwrap())
                    .unwrap(),
            );
        }
        let ready = cids.pop().unwrap();
        let mut egress = owner.egress.take().unwrap();
        // Enqueue [C0_a, C1, ..., C63, C0_b, READY] where all C0..C63 are blocked.
        let mut slot = 0usize;
        for &cid in &cids {
            egress.rx[slot].owner = Some(cid);
            egress.received.push_back(slot);
            slot += 1;
        }
        let c0_second_slot = slot;
        egress.rx[slot].owner = Some(cids[0]);
        egress.received.push_back(slot);
        slot += 1;
        let ready_slot = slot;
        egress.rx[slot].owner = Some(ready);
        egress.received.push_back(slot);

        // Single-pass deferral across all N distinct blocked owners: READY ends up first,
        // C0's two slots remain in strict FIFO [0, c0_second_slot], and all N+2 slots are preserved.
        let total = egress.received.len();
        for _ in 0..total {
            let idx = egress.received.pop_front().unwrap();
            let cid = egress.rx[idx].owner.unwrap();
            if cid != ready {
                egress.blocked_owners.insert(cid);
                egress.deferred.push(idx);
            } else {
                egress.received.push_back(idx);
            }
        }
        egress.finish_deferred_pass(0);
        let order: Vec<usize> = egress.received.iter().copied().collect();
        assert_eq!(order.len(), N + 2);
        assert_eq!(order[0], ready_slot);
        let pos_c0_a = order.iter().position(|&s| s == 0).unwrap();
        let pos_c0_b = order.iter().position(|&s| s == c0_second_slot).unwrap();
        assert!(pos_c0_a < pos_c0_b, "per-connection FIFO must hold across N distinct blocked owners");
        owner.egress = Some(egress);
    }

    fn stateless_srh_reply(ordinary: usize, shared: Option<usize>, deferred: bool) {
        let local = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let mut cfg = SocketConfig::new("external", local, 128 << 20);
        cfg.io.prefix = Some(64);
        cfg.io.egress_capacity = 1;
        cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
        cfg.tcp.connection.timestamps = false;
        for (prefix, hops) in [("2001:db8::2/128", 80), ("2001:db8::3/128", 74)] {
            cfg.segment_routes.push(crate::SegmentRoute {
                destination: prefix.parse().unwrap(),
                segments: vec!["2001:db8:5::1".parse().unwrap(); hops],
            });
        }
        let (io, wire) = crate::test_support::MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
        {
            let mut backend = wire.lock().unwrap();
            backend.max_packet_len = Some(ordinary);
            backend.zero_copy = shared.map(|max_packet_len| ntcp_io::ZeroCopyCapabilities {
                max_payload_segments: 4, max_packet_len,
            });
        }
        let mut srv = Owner::external_backend(&cfg, crate::EthernetPacketIo {
            io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]),
        }).unwrap();
        srv.test_now = Some(1000);
        let listener = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        srv.execute(listener, Op::Bind("[::]:8080".parse().unwrap())).unwrap();
        srv.execute(listener, Op::Listen(4)).unwrap();
        let syn = |srv: &mut Owner, peer: &str, source_port| {
            let ip = crate::test_support::ipv6_tcp(peer.parse().unwrap(), local, ntcp::wire::Header {
                source_port, destination_port: 8080, sequence: 1, acknowledgment: 0,
                flags: ntcp::wire::SYN, ae: false, window: 65535, urgent_pointer: 0,
            }, &[2, 4, 0x05, 0xa0], &[]);
            srv.input_ip_metadata(&ip, Default::default(), None);
        };

        let paid = srv.egress.as_ref().unwrap().tx[0].bytes.capacity();
        assert_eq!(srv.output_packet_len(), 1280);
        // Ethernet + IPv6 + SRH + 24-byte cookie SYN-ACK needs 1382 or 1286 bytes.
        if deferred { syn(&mut srv, "2001:db8::3", 40001); }
        syn(&mut srv, "2001:db8::2", 40000);
        if deferred {
            // Occupy the stateless lease until the second reply is queued.
            let mut egress = srv.egress.take().unwrap();
            srv.select_egress(&mut egress, None).unwrap();
            let attempt = egress.tx[0].entry.as_ref().unwrap().attempt;
            assert!(srv.endpoint.accept_transmit(1000, attempt).unwrap());
            egress.clear(0, srv.host.as_mut().unwrap()).unwrap();
            srv.select_egress(&mut egress, None).unwrap();
            assert!(!egress.tx[0].entry.as_ref().unwrap().header_plan_applied);
            srv.host.as_mut().unwrap().collect(&srv.endpoint).unwrap();
            srv.egress = Some(egress);
        }
        srv.service_egress().unwrap();
        let egress = srv.egress.as_ref().unwrap();
        let sent = wire.lock().unwrap().sent.pop_front();
        assert_eq!(sent.as_ref().map(|f| (f.len(), f[14 + 43])), (ordinary >= 1382).then_some((1382, 80)));
        assert_eq!((paid, egress.sizes.tcp), (ordinary, 1294));
        assert_eq!(egress.tx[0].bytes.capacity(), paid);
        assert!(!egress.has_held());
        assert_eq!(srv.host().paths().usage().clients, 0);
        assert_eq!(srv.endpoint.drop_counts()[ntcp::DropReason::PktTooBig], u64::from(ordinary < 1382));
        syn(&mut srv, "2001:db8::3", 40002);
        srv.service_egress().unwrap();
        let wire = wire.lock().unwrap();
        assert!(wire.shared_offered.is_empty());
        assert_eq!(wire.sent.len(), 1);
        assert_eq!((wire.sent[0].len(), wire.sent[0][14 + 43]), (1286, 74));
    }

    #[test]
    fn stateless_srh_reply_uses_ordinary_transmit_capacity() {
        stateless_srh_reply(1514, Some(1294), false);
    }

    #[test]
    fn deferred_stateless_srh_reply_uses_ordinary_transmit_capacity() {
        stateless_srh_reply(1514, Some(1294), true);
    }

    #[test]
    fn stateless_srh_reply_cannot_grow_the_transmit_slot() {
        for deferred in [false, true] {
            stateless_srh_reply(1294, None, deferred);
            stateless_srh_reply(1294, Some(1514), deferred);
        }
    }

    #[test]
    fn socket_ipv6_same_batch_stateless_cookie_syn_acks_preserve_srh_and_first_hop() {
        let local_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let peer_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let hop1: Ipv6Addr = "2001:db8:5::1".parse().unwrap();
        let hop2: Ipv6Addr = "2001:db8:6::1".parse().unwrap();
        let dst = SocketAddr::new(IpAddr::V6(local_ip), 8080);

        let build_eth_syn6 = |src_port: u16, seq: u32| {
            let ip6 = crate::test_support::ipv6_tcp(
                peer_ip,
                local_ip,
                ntcp::wire::Header {
                    source_port: src_port,
                    destination_port: 8080,
                    sequence: seq,
                    acknowledgment: 0,
                    flags: ntcp::wire::SYN,
                    ae: false,
                    window: 65535,
                    urgent_pointer: 0,
                },
                &[2, 4, (1440u16 >> 8) as u8, (1440u16 & 0xff) as u8],
                &[],
            );
            crate::test_support::eth_frame([2; 6], [4; 6], ntcp_ethernet::ETHERTYPE_IPV6, &ip6)
        };

        let assert_srh_synack = |frame: &[u8], label: &str| {
            assert_eq!(frame.len(), 134, "{label}: 14B Eth + 96B IPv6/SRH + 24B TCP SYN-ACK");
            assert_eq!(&frame[12..14], &ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
            let ip6 = &frame[14..];
            assert_eq!(ip6[6], 0x2b, "{label}: IPv6 Next Header must be Routing Header (0x2b)");
            let outer_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&ip6[24..40]).unwrap());
            assert_eq!(outer_dst, hop1, "{label}: outer IPv6 destination must be first SRH hop");
            // SRH starts at byte 40: next_hdr=6 (TCP), hdr_ext_len=6 ((6+1)*8 = 56B),
            // routing_type=4 (SRH), segments_left=2, last_entry=2.
            assert_eq!(ip6[40], 6, "{label}: SRH Next Header must be TCP (6)");
            assert_eq!(ip6[41], 6, "{label}: SRH Hdr Ext Len must be 6 (56B)");
            assert_eq!(ip6[42], 4, "{label}: Routing Type must be 4 (SRH)");
            assert_eq!(ip6[43], 2, "{label}: Segments Left must be 2");
            assert_eq!(ip6[44], 2, "{label}: Last Entry must be 2");
            let seg0 = Ipv6Addr::from(<[u8; 16]>::try_from(&ip6[48..64]).unwrap());
            let seg1 = Ipv6Addr::from(<[u8; 16]>::try_from(&ip6[64..80]).unwrap());
            let seg2 = Ipv6Addr::from(<[u8; 16]>::try_from(&ip6[80..96]).unwrap());
            assert_eq!((seg0, seg1, seg2), (peer_ip, hop2, hop1), "{label}: SRH segment list");
            assert_eq!(ip6.len(), 120, "{label}: 96B IPv6+SRH header + 24B TCP SYN-ACK");
            let tcp = ntcp::wire::parse(
                ntcp::IpMetadata { source: IpAddr::V6(local_ip), destination: IpAddr::V6(peer_ip) },
                &ip6[96..],
            )
            .unwrap();
            assert_eq!(tcp.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
        };

        // Subcase 1: Exact Astra reproducer — 2 IPv6 cookie SYN-ACKs triggered in the SAME RX batch!
        {
            let mut cfg = SocketConfig::new("external", IpAddr::V6(local_ip), 128 << 20);
            cfg.io.prefix = Some(64);
            cfg.io.egress_capacity = 8;
            cfg.tcp.max_connections = 16;
            cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
            cfg.tcp.connection.timestamps = false;
            cfg.segment_routes.push(crate::SegmentRoute {
                destination: "2001:db8::2/128".parse().unwrap(),
                segments: vec![hop1, hop2],
            });
            let st = Arc::new(Mutex::new(crate::test_support::MockIoState {
                layer: Some(ntcp_io::PacketLayer::Ethernet),
                mtu: Some(1500),
                max_packet_len: Some(2048),
                ..Default::default()
            }));
            let mut srv = Owner::external_backend(
                &cfg,
                crate::EthernetPacketIo {
                    io: Box::new(crate::test_support::MockIo(st.clone())),
                    local_mac: [2; 6],
                    next_hop_mac: Some([4; 6]),
                },
            )
            .unwrap();
            srv.test_now = Some(1000);
            let l = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
            srv.execute(l, Op::Bind(dst)).unwrap();
            srv.execute(l, Op::Listen(8)).unwrap();

            let mut rx_buf = vec![0u8; 4096];
            st.lock().unwrap().push_rx(build_eth_syn6(42_001, 10_000));
            st.lock().unwrap().push_rx(build_eth_syn6(42_002, 20_000));
            srv.receive_batch(&mut rx_buf).unwrap();
            srv.service_egress().unwrap();
            let sent = st.lock().unwrap().sent.drain(..).collect::<Vec<_>>();
            assert_eq!(sent.len(), 2, "both same-batch IPv6 cookie SYN-ACKs must transmit");
            assert_srh_synack(&sent[0], "same-batch SYN-ACK #1");
            assert_srh_synack(&sent[1], "same-batch SYN-ACK #2");
        }

        // Subcase 2: Forced deferred `egress_context` (`Capacity` during `select_egress` -> retry):
        // even when `select_egress` runs while the previous stateless lease is still uncollected,
        // the retry MUST encode the full 96B IPv6+SRH header once `entry.context` resolves!
        {
            let mut cfg = SocketConfig::new("external", IpAddr::V6(local_ip), 128 << 20);
            cfg.io.prefix = Some(64);
            cfg.io.egress_capacity = 8;
            cfg.tcp.max_connections = 16;
            cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
            cfg.tcp.connection.timestamps = false;
            cfg.segment_routes.push(crate::SegmentRoute {
                destination: "2001:db8::2/128".parse().unwrap(),
                segments: vec![hop1, hop2],
            });
            let st = Arc::new(Mutex::new(crate::test_support::MockIoState {
                layer: Some(ntcp_io::PacketLayer::Ethernet),
                mtu: Some(1500),
                max_packet_len: Some(2048),
                ..Default::default()
            }));
            let mut srv = Owner::external_backend(
                &cfg,
                crate::EthernetPacketIo {
                    io: Box::new(crate::test_support::MockIo(st.clone())),
                    local_mac: [2; 6],
                    next_hop_mac: Some([4; 6]),
                },
            )
            .unwrap();
            srv.test_now = Some(1000);
            let l = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
            srv.execute(l, Op::Bind(dst)).unwrap();
            srv.execute(l, Op::Listen(8)).unwrap();

            let mut rx_buf = vec![0u8; 4096];
            st.lock().unwrap().push_rx(build_eth_syn6(42_011, 30_000));
            st.lock().unwrap().push_rx(build_eth_syn6(42_012, 40_000));
            srv.receive_batch(&mut rx_buf).unwrap();

            // Select SYN-ACK #1 and accept it WITHOUT calling `host.collect()`, leaving its
            // stateless lease occupied when SYN-ACK #2 runs `select_egress` -> `context == None`!
            let mut egress = srv.egress.take().unwrap();
            srv.select_egress(&mut egress, None).unwrap();
            let att1 = egress.tx[0].entry.as_ref().unwrap().attempt;
            assert!(egress.tx[0].entry.as_ref().unwrap().context.is_some());
            assert!(srv.endpoint.accept_transmit(1000, att1).unwrap());
            egress.clear(0, srv.host.as_mut().unwrap()).unwrap();

            // Select SYN-ACK #2 while SYN-ACK #1's stateless lease is still live in Host!
            srv.select_egress(&mut egress, None).unwrap();
            let e2 = egress.tx[0].entry.as_ref().unwrap();
            assert!(e2.context.is_none(), "stateless lease busy -> context must be None");
            assert!(!e2.header_plan_applied, "IPv6 header/SRH encoding must be deferred");

            // Now collect SYN-ACK #1's lease and let `service_egress` finalize and transmit SYN-ACK #2!
            srv.host.as_mut().unwrap().collect(&srv.endpoint).unwrap();
            srv.egress = Some(egress);
            srv.service_egress().unwrap();
            let sent = st.lock().unwrap().sent.drain(..).collect::<Vec<_>>();
            assert_eq!(sent.len(), 1);
            assert_srh_synack(&sent[0], "deferred-context retry SYN-ACK #2");
        }
    }

    #[test]
    fn socket_unreachable_stateless_discard_collects_lease_before_next_reachable_reply() {
        let server_ip = Ipv4Addr::new(10, 73, 0, 2);
        let unreachable_peer = Ipv4Addr::new(10, 73, 0, 8);
        let reachable_peer = Ipv4Addr::new(10, 73, 0, 9);
        let dst = SocketAddrV4::new(server_ip, 8080);

        let mut cfg = SocketConfig::new("external", IpAddr::V4(server_ip), 128 << 20);
        cfg.io.prefix = Some(24);
        cfg.io.egress_capacity = 8;
        cfg.io.output_reservation_timeout_ms = 1; // 1000 us
        // Static resolution with neighbor ONLY for `reachable_peer`, NO neighbor for `unreachable_peer`!
        cfg.io.neighbors.push((IpAddr::V4(reachable_peer), [6; 6]));
        cfg.tcp.max_connections = 16;
        cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
        cfg.tcp.connection.timestamps = false;

        let st = Arc::new(Mutex::new(crate::test_support::MockIoState {
            layer: Some(ntcp_io::PacketLayer::Ethernet),
            mtu: Some(1500),
            max_packet_len: Some(2048),
            ..Default::default()
        }));
        let mut srv = Owner::external_backend(
            &cfg,
            crate::EthernetPacketIo {
                io: Box::new(crate::test_support::MockIo(st.clone())),
                local_mac: [2; 6],
                next_hop_mac: None,
            },
        )
        .unwrap();
        srv.test_now = Some(1000);
        let l = srv.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        srv.execute(l, Op::Bind(SocketAddr::V4(dst))).unwrap();
        srv.execute(l, Op::Listen(8)).unwrap();

        // Same-batch 2 IPv4 SYNs at t = 1000 us:
        // 1st has NO static neighbor -> discarded; 2nd has valid static neighbor -> MUST transmit immediately at 1000 us!
        st.lock().unwrap().push_rx(build_test_eth_tcp4(
            SocketAddrV4::new(unreachable_peer, 53_001), dst, 1000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
        ));
        st.lock().unwrap().push_rx(build_test_eth_tcp4(
            SocketAddrV4::new(reachable_peer, 53_002), dst, 2000, 0, ntcp::wire::SYN, 65535, Some(1460), &[],
        ));

        let mut rx_buf = vec![0u8; 4096];
        srv.receive_batch(&mut rx_buf).unwrap();
        srv.service_egress().unwrap();

        assert_eq!(srv.endpoint.drop_counts().get(ntcp::DropReason::StaleEgress), 1);
        let sent = st.lock().unwrap().sent.drain(..).collect::<Vec<_>>();
        assert_eq!(
            sent.len(),
            1,
            "reachable stateless SYN-ACK must transmit immediately at 1000 us instead of hitting Capacity and expiring at 2000 us"
        );
        let eth = ntcp_ethernet::parse_ethernet(&sent[0]).unwrap();
        assert_eq!(eth.destination, [6; 6]);
        let ip = crate::ip::parse(eth.payload).unwrap();
        assert_eq!(ip.ip.destination, IpAddr::V4(reachable_peer));
        let seg = ntcp::wire::parse(ip.ip, ip.payload).unwrap();
        assert_eq!(seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
        assert_eq!(seg.header.acknowledgment, 2001);
        assert!(!srv.egress.as_ref().unwrap().has_held());

        // Advancing to 2000 us (`expire_egress(2000)`) has nothing stranded to expire.
        srv.test_now = Some(2000);
        srv.expire_egress(2000).unwrap();
        assert!(!srv.egress.as_ref().unwrap().has_held());
    }
}
