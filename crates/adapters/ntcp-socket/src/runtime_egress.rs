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
pub(super) struct Egress {
    scheduler: Scheduler<usize>,
    tx: Vec<TxSlot>,
    pub(super) rx: Vec<RxSlot>,
    received: VecDeque<usize>,
    candidates: Vec<ConnectionId>,
    packet_capacity: usize,
    rx_capacity: usize,
    cursor: usize,
    shared_segments: usize,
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
    fn new(capacity: usize, packet_capacity: usize, rx_capacity: usize, connections: usize) -> Result<Self> {
        let retained = capacity.checked_mul(packet_capacity).ok_or(EINVAL)?;
        let scheduler = Scheduler::new(
            1,
            ntcp_egress::Config { max_flows: capacity, max_packets: capacity, max_retained_bytes: retained, quantum: 1514 },
        )
        .map_err(|_| ENOMEM)?;
        let (mut tx, mut rx, mut received, mut candidates) =
            (Vec::new(), Vec::new(), VecDeque::new(), Vec::new());
        tx.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        rx.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        received.try_reserve_exact(capacity).map_err(|_| ENOMEM)?;
        candidates.try_reserve_exact(connections).map_err(|_| ENOMEM)?;
        for _ in 0..capacity {
            tx.push(TxSlot { bytes: buffer(packet_capacity)?, entry: None, shared: Default::default() });
            rx.push(RxSlot {
                bytes: buffer(rx_capacity)?, envelope: None, owner: None, icmp: None,
                stamps: Default::default(), segment_size: None,
            });
        }
        Ok(Self { scheduler, tx, rx, received, candidates, packet_capacity, rx_capacity, cursor: 0, shared_segments: 0 })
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
    pub(super) fn enable_egress(&mut self, capacity: usize, gso: Option<ntcp::GsoLimits>) -> Result<()> {
        let offset = self.link_offset();
        let packet_capacity = (0..self.ports.len())
            .map(|i| {
                self.port_io(i).map_or(65535 + offset, |io| {
                    let c = io.max_packet_len().unwrap_or(65535 + offset);
                    io.zero_copy_capabilities().map_or(c, |caps| c.min(caps.max_packet_len))
                })
            })
            .max()
            .unwrap_or(0);
        let zero_copy = self
            .ports
            .iter()
            .map(|p| p.ethernet.as_ref().and_then(|b| b.io.zero_copy_capabilities()))
            .try_fold(None::<ntcp_io::ZeroCopyCapabilities>, |all, caps| {
                let caps = caps?;
                Some(Some(all.map_or(caps, |a| ntcp_io::ZeroCopyCapabilities {
                    max_payload_segments: a.max_payload_segments.min(caps.max_payload_segments),
                    max_packet_len: a.max_packet_len.min(caps.max_packet_len),
                })))
            })
            .flatten();
        match gso {
            Some(limits) => self.endpoint.enable_output_reservations_with_gso(capacity, limits),
            None => self.endpoint.enable_output_reservations_with_capacity(capacity),
        }
        .map_err(engine)?;
        self.endpoint.set_local_transmit_refusals(true);
        let rx_capacity = packet_capacity.max(self.completed.len());
        let mut egress = Egress::new(capacity, packet_capacity, rx_capacity, self.defaults.max_connections)?;
        if let Some(caps) = zero_copy {
            let segments = caps
                .max_payload_segments
                .min(self.defaults.connection.send_capacity)
                .min(ntcp::Endpoint::MAX_SHARED_SEGMENTS);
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
        if matches!(op, Op::Ready) { return false; }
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
    pub(super) fn expire_egress(&mut self, now: u64) -> Result<()> {
        let mut egress = self.egress.take().unwrap();
        let result = (|| {
            for index in 0..egress.tx.len() {
                if let Some(entry) = &egress.tx[index].entry {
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
                }
            }
            self.drain_timestamps_if_active()?;
            self.cancel_unused_backend_timestamps();
            Ok(())
        })();
        self.egress = Some(egress);
        result
    }
    pub(super) fn dont_identified(&self, owner: Option<ConnectionId>, attempt: Option<ntcp::TransmitAttempt>) -> bool {
        self.local.is_ipv4()
            && owner.and_then(|cid| self.connection_options.get(&cid)).is_some_and(|p| p.1 == IP_PMTUDISC_DONT)
            && attempt.is_none_or(|a| self.endpoint.transmit_discovery_intent(a).is_none())
    }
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
        let length = self.output_packet_len().min(egress.packet_capacity.saturating_sub(offset));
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
            Err(error) => (None, Some(error)),
        };
        let shared_len: usize = slot.shared.payload.iter().map(ntcp_io::Payload::len).sum();
        let timestamp = ntcp::Ipv4Timestamp::nonstandard((now / 1000) as u32).wire_value();
        let present = tx.len - shared_len;
        let key = context
            .and_then(|c| self.host().egress_snapshot(&c).ok().map(|s| s.key()))
            .or(bound.map(|s| s.key()));
        let plan = key.and_then(|k| self.host().header_plan(k).ok());
        let (segments, placed) = plan.map_or((&[][..], header), |p| (p.segments, p.len));
        if tx.ip.source.is_ipv6() && placed != header {
            bytes.resize(bytes.len().max(offset + placed + present), 0);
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
        slot.shared.header.clear();
        if shared_len != 0 {
            if slot.shared.header.try_reserve_exact(bytes.len()).is_err() {
                if !self.endpoint.reject_unsubmitted(attempt).map_err(engine)? { return Err(EIO); }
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
            });
        }
        let entry = egress.tx[index].entry.as_mut().unwrap();
        (entry.attempt, entry.timestamp, entry.context, entry.ip_len, entry.blocked, entry.not_before) =
            (attempt, tx.tx_timestamp, context, ip_len, blocked, now);
        entry.packet = Some(
            egress
                .scheduler
                .enqueue(
                    entry.flow,
                    Metadata { wire_bytes: wire_bytes as u64, retained_bytes: egress.packet_capacity, not_before: now },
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
            let _ = self.host.as_mut().expect("host attached").service_changes(&mut self.endpoint, now);
            self.retry_pending_dscp_rebinds();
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
                if entry.context.is_none() {
                    entry.context = self.host.as_mut().expect("host attached").egress_context(&mut self.endpoint, entry.attempt).ok();
                }
                let mut rewritten = false;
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
                let mut link = Link { ports: &mut self.ports };
                let host = self.host.as_mut().expect("host attached");
                let prepared = entry
                    .context
                    .map_or_else(|| host.egress_context(&mut self.endpoint, entry.attempt), Ok)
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
                    });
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
                        if !self.endpoint.reject_unsubmitted(entry.attempt).map_err(engine)? { return Err(EIO); }
                        egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                        (entry.packet, entry.context) = (None, None);
                        if entry.owner.is_none() {
                            egress.clear(index, self.host.as_mut().expect("host attached"))?;
                        }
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
                        if entry.owner.is_none_or(|id| !self.endpoint.is_output_reserved(id)) {
                            egress.clear(index, self.host.as_mut().expect("host attached"))?;
                        }
                    }
                    Ok(TxOutcome::Rejected) if {
                        let now = self.clock()?;
                        self.endpoint.reject_local_output(now, entry.attempt).map_err(engine)?
                    } => {
                        egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                        entry.packet = None;
                        egress.clear(index, self.host.as_mut().expect("host attached"))?;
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
                        entry.deadline.get_or_insert(now.saturating_add(self.reservation_timeout_us));
                        if !self.endpoint.reject_unsubmitted(entry.attempt).map_err(engine)? { return Err(EIO); }
                        egress.scheduler.resolve(token, Outcome::Dropped).map_err(|_| EIO)?;
                        (entry.packet, entry.waiting_mtu) = (None, true);
                        self.request_mtu_refresh();
                        if entry.owner.is_none() {
                            egress.clear(index, self.host.as_mut().expect("host attached"))?;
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
    fn tcp_owner(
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
            let Some(datagram) = self.receive_processed_datagram(port, bytes, link_multicast, &mut completed) else { return Ok(()) };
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
                if datagram.bytes().len() > egress.rx_capacity {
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
            for _ in 0..egress.received.len() {
                let index = egress.received.pop_front().unwrap();
                let slot = &mut egress.rx[index];
                let owner = slot.owner.unwrap();
                if self.endpoint.is_output_reserved(owner) {
                    egress.received.push_back(index);
                    continue;
                }
                if let Some(deferred) = slot.icmp.take() {
                    let now = self.clock().map_err(std::io::Error::from_raw_os_error)?;
                    if let Ok(ntcp_host::IcmpDispatch::Deferred(again)) =
                        self.host.as_mut().expect("host attached").replay_icmp(&mut self.endpoint, deferred, now)
                    {
                        (slot.icmp, slot.owner) = (Some(again), Some(again.owner()));
                        egress.received.push_back(index);
                        continue;
                    }
                } else if let Some(envelope) = slot.envelope
                    && let Some(datagram) = envelope.datagram(&slot.bytes)
                    && self.processed_owner(datagram) == Some(owner)
                {
                    self.input_datagram(datagram, slot.stamps, slot.segment_size);
                }
                (slot.owner, slot.envelope) = (None, None);
                slot.bytes.clear();
            }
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
            if !self.endpoint.discard_unsubmitted(now, attempt, error, ntcp::DropReason::NeighFailed).map_err(engine)? {
                return Err(EIO);
            }
            egress.clear(index, self.host.as_mut().expect("host attached"))?;
        }
        Ok(())
    }
    pub(super) fn service_discovery(&mut self) {
        let Some(deadline) = self.host().next_neighbor_deadline() else { return };
        let Ok(now) = self.clock() else { return };
        if deadline > now { return; }
        let Self { host, ports, icmp_wire, .. } = self;
        let host = host.as_mut().expect("host attached");
        let _ = host.service_neighbors(now);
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

    #[test]
    fn software_gso_pool_storage_is_separate_and_budgeted() {
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut config = SocketConfig::new("test", local).tcp;
        config.max_buffer_bytes = config.output_reservations_charge(1, 0, None).unwrap();
        let mut owner = Owner::with_config(local, (local, 24), [1; 32], None, config).unwrap();
        let gso = Some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 });
        assert_eq!(owner.enable_egress(2, gso), Err(ENOMEM));
        assert!(owner.egress.is_none());
        let packet_len = owner.output_packet_len();
        owner.enable_egress(1, gso).unwrap();
        let e = owner.egress.as_ref().unwrap();
        assert_eq!((owner.output_packet_len(), e.packet_capacity, e.tx[0].bytes.capacity(), e.rx[0].bytes.capacity()),
            (packet_len, 65535, 65535, 65535));
    }

    #[test]
    fn fixed_pool_accounting_and_reused_slot_reject_stale_attempts() {
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut owner = Owner::with_config(local, (local, 24), [1; 32], None, SocketConfig::new("test", local).tcp).unwrap();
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
}
