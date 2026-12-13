//! Host UDP (RFC 768) flows on managed path authority.

use crate::emitter::{
    DatagramError, DatagramReport, IPV4_PEER_REASSEMBLY, IPV6_PEER_REASSEMBLY, Piece, Plan,
    ProbeRecord, UdpDatagramLimits, UdpSend, UdpSendMode, family_max,
};
use crate::ident::IdentifierBackpressure;
use crate::ledger::{Evidence, FragmentPrefix, Owner, Selector};
use crate::{BackendOutcome, Error, Host, IngressPacket};
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use ntcp::{AddressValidation, Endpoint, EndpointError, InputDisposition, Instant, IpMetadata, NetworkError, PreparedPath};
use ntcp_path::{Dscp, LinkId, PathStatus, ResolvedNextHop};

mod receipts;
use receipts::Receipt;
pub use receipts::{
    ProbeReceipt, ProbeReportError, RetrySuppression, SharedOffer, UdpProbeBounds,
    UdpProbeOutcome, UdpProbeReport, UdpSharedWriter,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpLimits {
    pub flows: usize,
    pub receive_datagrams: usize,
    pub max_payload: usize,
    pub events: usize,
    pub evicted_signatures: usize,
    pub probe_receipts: usize,
}

pub fn managed_udp_limits(
    paths: ntcp_path::Limits,
    limits: crate::Limits,
    udp: UdpLimits,
) -> Result<(ntcp_path::Limits, crate::Limits), Error> {
    let add = |a: usize, b: usize| a.checked_add(b).ok_or(Error::Capacity);
    let attempts = if udp.flows == 0 { 0 } else { limits.datagrams.max_fragments.max(1) };
    Ok((
        ntcp_path::Limits { paths: add(paths.paths, udp.flows)?, clients: add(paths.clients, udp.flows)?, ..paths },
        crate::Limits {
            ledger: crate::LedgerLimits {
                owners: add(limits.ledger.owners, udp.flows)?,
                concurrent_attempts: add(limits.ledger.concurrent_attempts, attempts)?,
                datagram_evidence: add(limits.ledger.datagram_evidence, udp.flows.checked_mul(udp.evicted_signatures).ok_or(Error::Capacity)?)?,
                ..limits.ledger
            },
            udp,
            ..limits
        },
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpFlowId { slot: usize, generation: u64 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpOptions { pub dscp: u8, pub hop_limit: u8 }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpEvent {
    PacketTooBig { remote: SocketAddr, mtu: Option<u32>, dropped_len: u32 },
    NetworkError { remote: SocketAddr, error: NetworkError },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpPathLimits {
    pub destination: IpAddr,
    pub path: ntcp_path::PathId,
    pub version: u64,
    pub mms_s: u32,
    pub max_payload: usize,
    pub header_len: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpEgress {
    pub link: LinkId,
    pub next_hop: ResolvedNextHop,
    pub link_layer: Option<[u8; 6]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpSent { Submitted(usize), PossiblySubmitted(usize) }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpSendError {
    TooBig { max_payload: usize },
    Backpressure(IdentifierBackpressure),
    NotSubmitted(BackendOutcome),
    Host(Error),
}
impl From<Error> for UdpSendError { fn from(e: Error) -> Self { Self::Host(e) } }

#[derive(Clone, Copy)]
struct Flow {
    local: SocketAddr,
    remote: Option<SocketAddr>,
    zone: Option<LinkId>,
    options: UdpOptions,
    send: UdpSend,
    path: Option<PreparedPath>,
    change: Option<UdpPathLimits>,
    received: Ring,
    events: Ring,
    bounds: UdpProbeBounds,
    writer: Option<u64>,
}
#[derive(Clone, Copy, Default)]
struct Ring { head: usize, len: usize }
#[derive(Clone, Copy)]
struct Slot { generation: u64, flow: Option<Flow> }

pub(crate) struct Udp {
    pub(crate) limits: UdpLimits,
    slots: Vec<Slot>,
    received: Vec<(SocketAddr, usize)>,
    payload: Vec<u8>,
    events: Vec<Option<UdpEvent>>,
    receipts: Vec<Option<Receipt>>,
    generation: u64,
    receipt_serial: u64,
    writer_serial: u64,
}

const UNSPECIFIED: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

impl Udp {
    pub fn new(limits: UdpLimits) -> Result<Self, Error> {
        if limits.flows != 0 && (limits.receive_datagrams == 0 || limits.max_payload == 0 || limits.events == 0 || limits.probe_receipts == 0) {
            return Err(Error::Capacity);
        }
        let queued = limits.flows.checked_mul(limits.receive_datagrams).ok_or(Error::Capacity)?;
        Ok(Self {
            limits,
            slots: crate::table(limits.flows, Slot { generation: 0, flow: None })?,
            received: crate::table(queued, (UNSPECIFIED, 0))?,
            payload: crate::table(queued.checked_mul(limits.max_payload).ok_or(Error::Capacity)?, 0u8)?,
            events: crate::table(limits.flows.checked_mul(limits.events).ok_or(Error::Capacity)?, None)?,
            receipts: crate::table(limits.flows.checked_mul(limits.probe_receipts).ok_or(Error::Capacity)?, None)?,
            generation: 0, receipt_serial: 0, writer_serial: 0,
        })
    }
    fn flow(&self, id: UdpFlowId) -> Result<Flow, Error> {
        self.slots.get(id.slot).filter(|s| s.generation == id.generation).and_then(|s| s.flow).ok_or(Error::Obsolete)
    }
    pub(crate) fn flows_on(&self, path: ntcp_path::PathId) -> impl Iterator<Item = (UdpFlowId, PreparedPath)> + '_ {
        self.slots.iter().enumerate().filter_map(move |(slot, s)| {
            let p = s.flow?.path?;
            (p.snapshot.path() == path).then_some((UdpFlowId { slot, generation: s.generation }, p))
        })
    }
    fn live(&self, slot: usize, generation: u64) -> bool {
        self.slots.get(slot).is_some_and(|s| s.generation == generation && s.flow.is_some())
    }
    fn push_event(&mut self, slot: usize, event: UdpEvent) {
        let depth = self.limits.events;
        let ring = &mut self.slots[slot].flow.as_mut().unwrap().events;
        let idx = (ring.head + ring.len) % depth;
        if ring.len == depth { ring.head = (ring.head + 1) % depth; } else { ring.len += 1; }
        self.events[slot * depth + idx] = Some(event);
    }
}

fn udp_limits(snap: ntcp_path::PathSnapshot, header: usize) -> Result<UdpPathLimits, Error> {
    let budget = snap.ip_packet_budget().map_err(Error::from)? as usize;
    if budget < header + ntcp_ip::UDP_HEADER { return Err(Error::Unsupported); }
    Ok(UdpPathLimits {
        destination: snap.key().destination().address(),
        path: snap.path(),
        version: snap.version(),
        mms_s: snap.payload_budget(u32::try_from(header).map_err(|_| Error::Capacity)?, 0, None)?,
        max_payload: budget.saturating_sub(header + ntcp_ip::UDP_HEADER).min(usize::from(u16::MAX) - ntcp_ip::UDP_HEADER),
        header_len: header,
    })
}

fn link_local(addr: IpAddr) -> bool { matches!(addr, IpAddr::V6(v) if v.is_unicast_link_local()) }
fn flow_zone(flow: Flow, remote: IpAddr) -> Option<LinkId> { flow.zone.filter(|_| link_local(flow.local.ip()) || link_local(remote)) }
fn supported(addr: SocketAddr) -> bool { !matches!(addr, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0) }
fn select_remote<T: Copy + Eq>(fixed: Option<T>, arg: Option<T>) -> Result<T, Error> {
    match (fixed, arg) { (Some(f), None) => Ok(f), (Some(f), Some(r)) if f == r => Ok(f), (None, Some(r)) => Ok(r), _ => Err(Error::InvalidContext) }
}

impl Host {
    pub fn udp_open(&mut self, ep: &Endpoint, local: SocketAddr, remote: Option<SocketAddr>, opts: UdpOptions) -> Result<UdpFlowId, Error> {
        self.udp_open_scoped(ep, local, remote, None, opts)
    }

    pub fn udp_open_scoped(&mut self, ep: &Endpoint, local: SocketAddr, remote: Option<SocketAddr>, zone: Option<LinkId>, opts: UdpOptions) -> Result<UdpFlowId, Error> {
        self.check_endpoint(ep)?;
        let dscp = Dscp::new(opts.dscp)?;
        if opts.hop_limit == 0 { return Err(ntcp_ip::Error::Invalid.into()); }
        let admitted = match remote {
            Some(r) => r.port() != 0 && supported(r) && ep.admits_scoped_datagram(AddressValidation::Open { local: local.ip(), remote: r.ip() }, zone),
            None => ep.admits_scoped_datagram(AddressValidation::Bind { local: local.ip() }, zone),
        };
        if !admitted || local.port() == 0 || !supported(local) { return Err(EndpointError::InvalidAddress.into()); }
        self.source(local.ip(), zone)?;
        if self.udp.slots.iter().flat_map(|s| s.flow).any(|f| f.local == local && f.remote == remote && f.zone == zone) {
            return Err(EndpointError::AddressInUse.into());
        }
        let slot = self.udp.slots.iter().position(|s| s.flow.is_none()).ok_or(Error::Capacity)?;
        let generation = self.udp.generation.checked_add(1).ok_or(Error::Capacity)?;
        let path = match remote {
            Some(r) => {
                let req = self.request(local.ip(), r.ip(), zone, dscp)?;
                let via = crate::scoped(r.ip(), zone)?;
                let res = self.paths.resolve_via(req, via)?;
                self.forwarding_resolved(res.key())?;
                let (client, snapshot) = self.paths.acquire_resolved(req, via, res)?;
                self.holders[client.index()] = crate::Holder::Flow(slot);
                self.paths.acknowledge(client, snapshot.stamp())?;
                Some(PreparedPath { client, snapshot })
            }
            None => None,
        };
        self.udp.generation = generation;
        self.udp.slots[slot] = Slot {
            generation,
            flow: Some(Flow {
                local, remote, zone, options: opts, send: UdpSend::default(), path, change: None,
                received: Ring::default(), events: Ring::default(), bounds: UdpProbeBounds::default(), writer: None,
            }),
        };
        self.udp.clear_receipts(slot);
        Ok(UdpFlowId { slot, generation })
    }

    pub fn udp_close(&mut self, id: UdpFlowId) -> Result<(), Error> {
        let flow = self.udp.flow(id)?;
        if let Some(path) = flow.path {
            self.holders[path.client.index()] = crate::Holder::None;
            self.paths.release(path.client)?;
        }
        if let Some(i) = self.ledger.owner_index(Owner::Datagram { flow: id.slot, generation: id.generation }) {
            self.ledger.release_owner(i, self.now);
        }
        self.udp.slots[id.slot].flow = None;
        self.udp.clear_receipts(id.slot);
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc1191#section-6.1
    //= reason=T7 PathService stores shared IP estimates, T8 Host binds actual native/TUN TCP factories and T9 Host ICMP dispatch processes correlated Datagram Too Big messages. T10 lets packetization layers respond: TCP connections receive each shared change by budget application in Host::service_changes, and Host UDP flows read their payload limit (Host::udp_path_limits) and change notifications (Host::udp_path_change) to resize. Host::udp_send sends each UDP datagram unfragmented, with DF except on an owner-flagged route (UdpSendError::TooBig reports the allowable payload); T13's Host::udp_send_datagram adds an explicit per-flow default and per-send mode: Fragment source-fragments a datagram larger than the connectionless effective size within the peer reassembly guarantee or a stated capability (every IPv4 fragment keeps DF and carries an Identification from the Host allocator), Refuse keeps udp_send's contract, and Probe sends one unfragmented datagram above the estimate. The integration/rfc_host fragment and fragment-ptb cases show datagram users that do not resize served by intentional source fragmentation on a real path (tun_echo replies and a driven Host UDP flow, refragmented at 1280 after a real router PTB). IPv4 TCP sets DF by default; native sockets configured with IP_MTU_DISCOVER=IP_PMTUDISC_DONT clear it on ordinary output, each such packet carrying an Identification leased from the same allocator, while their PLPMTUD probes keep DF. T12's owner route or path discovery disable (1191-093, the user's recorded decision B) leaves DF clear on every Host::udp_send and Host::udp_send_datagram UDP datagram and source fragment of the flagged IPv4 route, each with a leased Identification, under the RFC 1122 section 3.3.3 sending limit, so a datagram protocol that relies on fragmentation in the network has that DF-clear choice; the owner sets that flag with the ntcp-pathctl utility through the opt-in local control socket of the native runtime or tun_echo (T12 stage 6). The integration/rfc_host admin cases show it on the wire: after the ntcp-pathctl utility disables discovery on tun_echo's IPv4 path to one destination, every packet to it, source fragments of UDP replies included, leaves with DF clear and its own nonzero leased Identification, at most 576 octets through the Forwarder route or at most the owner's administrative value when one is set, while another destination through the same route keeps DF on its packets and fragments. Host::udp_send, the T9 whole-datagram API that tun_echo's Refuse-mode UDP echo replies use, leaves its IPv4 datagrams on such a route DF clear with a leased Identification as well, holding a datagram on identifier backpressure (UdpSendError::Backpressure) and refusing one above the sending limit with its payload limit (ntcp-host test disabled_ipv4_route_clears_df_on_whole_udp_send_datagrams); the integration/rfc_host admin refuse case captures tun_echo's Refuse-mode replies after ntcp-pathctl disables discovery on its IPv4 path: DF clear, distinct nonzero Identifications and at most 576 octets, a larger reply refused locally with the 548-octet payload limit, while the neighbor destination keeps DF and re-enabling restores it. Route isolation of the IPv4 policy is shown in-process: ntcp-host test disabling_one_ipv4_route_leaves_a_neighbor_route_keeping_df_on_fragments disables one of two routes sharing a link and next hop, whose fragments leave DF clear while the other route keeps DF on its fragments; on the wire, the integration/rfc_host icmp route-isolation case gives the datagram_drive Host a second route (the same link and Forwarder next hop, selected by DSCP): after the owner disables discovery on its default route, that route's source fragments leave DF clear with one nonzero leased Identification per datagram and at most 576 octets, while the neighboring enabled route keeps DF on its fragments and the peer reassembles both.
    //# We therefore believe that the IP layer should store PMTU information and that the ICMP layer should process received Datagram Too Big messages. The packetization layers must still be able to respond to changes in the Path MTU, by changing the size of the datagrams they send, and must also be able to specify that datagrams are sent with the DF bit set. We do not want the IP layer to simply set the DF bit in every packet, since it is possible that a packetization layer, perhaps a UDP application outside the kernel, is unable to change its datagram size. Protocols involving intentional fragmentation, while inelegant, are sometimes successful (NFS being the primary example), and we do not want to break such protocols.
    #[allow(clippy::too_many_arguments)]
    pub fn udp_send(
        &mut self,
        ep: &Endpoint,
        now: Instant,
        id: UdpFlowId,
        remote: Option<SocketAddr>,
        payload: &[u8],
        packet: &mut [u8],
        submit: impl FnOnce(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<UdpSent, UdpSendError> {
        let mut submit = Some(submit);
        match self.udp_send_datagram(ep, now, id, remote, Some(UdpSend::default()), payload, packet, |e, b| submit.take().unwrap()(e, b)) {
            Ok(r) if r.submitted == 1 => Ok(UdpSent::Submitted(r.ip_len)),
            Ok(r) => Ok(UdpSent::PossiblySubmitted(r.ip_len)),
            Err(DatagramError::TooBig { max_payload }) => Err(UdpSendError::TooBig { max_payload }),
            Err(DatagramError::NotSubmitted(o)) => Err(UdpSendError::NotSubmitted(o)),
            Err(DatagramError::Backpressure(bp)) => Err(UdpSendError::Backpressure(bp)),
            Err(DatagramError::Host(e)) => Err(UdpSendError::Host(e)),
            Err(_) => Err(UdpSendError::Host(Error::Unsupported)),
        }
    }

    pub fn udp_path_limits(&mut self, ep: &Endpoint, id: UdpFlowId, remote: Option<IpAddr>) -> Result<UdpPathLimits, Error> {
        self.check_endpoint(ep)?;
        let flow = self.udp.flow(id)?;
        let remote = select_remote(flow.remote.map(|r| r.ip()), remote)?;
        Ok(self.udp_path(id.slot, flow, remote)?.1)
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-5.1
    //= reason=PathService stores IPv6 estimates and Host ICMPv6 dispatch processes correlated Packet Too Big messages. TCP learns MMS_S changes through Host::service_changes budget application; a Host UDP flow reads MMS_S and its payload limit with Host::udp_path_limits and receives each shared change through Host::udp_path_change (coalesced to the newest version and not consumed by sends), without a failed send. Dual-family Host tests, tun_echo and the isolated namespace shared-fanout case verify it.
    //# It is therefore suggested that the IP layer store PMTU information and that the ICMPv6 layer process received Packet Too Big messages. The packetization layers may respond to changes in the PMTU by changing the size of the messages they send. To support this layering, packetization layers require a way to learn of changes in the value of MMS_S, the "maximum send transport-message size" [RFC1122].
    pub fn udp_path_change(&mut self, id: UdpFlowId) -> Result<Option<UdpPathLimits>, Error> {
        self.udp.flow(id)?;
        Ok(self.udp.slots[id.slot].flow.as_mut().unwrap().change.take())
    }

    pub(crate) fn udp_service(&mut self, slot: usize) -> Result<bool, Error> {
        let Some(flow) = self.udp.slots[slot].flow else { return Ok(false) };
        let Some(p) = flow.path else { return Ok(false) };
        if !self.paths.is_dirty(p.client)? { return Ok(false); }
        self.udp_path(slot, flow, p.snapshot.key().destination().address())?;
        Ok(true)
    }

    fn udp_path(&mut self, slot: usize, flow: Flow, remote: IpAddr) -> Result<(PreparedPath, UdpPathLimits), Error> {
        let changed = match flow.path {
            Some(p) if self.paths.is_dirty(p.client)? => Some(self.paths.snapshot(p.client)?),
            _ => None,
        };
        let zone = flow_zone(flow, remote);
        let req = self.request(flow.local.ip(), remote, zone, Dscp::new(flow.options.dscp)?)?;
        let via = crate::scoped(remote, zone)?;
        let current = match flow.path {
            Some(p) => {
                let s = self.paths.snapshot(p.client)?;
                (s.status() == PathStatus::Valid && s.key().request() == req
                    && (s.key().forwarding_destination() == via || self.header_plan(s.key()).is_ok_and(|pl| !pl.segments.is_empty())))
                    .then_some(PreparedPath { client: p.client, snapshot: s })
            }
            None => None,
        };
        let prepared = match current {
            Some(p) => { self.forwarding(&p.snapshot)?; p }
            None => {
                let res = self.paths.resolve_via(req, via)?;
                self.forwarding_resolved(res.key())?;
                let (client, snapshot) = match flow.path {
                    Some(old) => self.paths.rebind_resolved(old.client, req, via, res)?,
                    None => self.paths.acquire_resolved(req, via, res)?,
                };
                self.holders[client.index()] = crate::Holder::Flow(slot);
                PreparedPath { client, snapshot }
            }
        };
        let limits = udp_limits(prepared.snapshot, self.header_plan(prepared.snapshot.key())?.len)?;
        let change = match changed {
            Some(old) if old.key().destination() == prepared.snapshot.key().destination() => Some(limits),
            Some(old) if old.status() == PathStatus::Valid => match udp_limits(old, self.header_plan(old.key())?.len) {
                Err(Error::Unsupported) => None,
                l => Some(l?),
            },
            _ => None,
        };
        let rec = self.udp.slots[slot].flow.as_mut().unwrap();
        rec.path = Some(prepared);
        if change.is_some() { rec.change = change; }
        self.paths.acknowledge(prepared.client, prepared.snapshot.stamp())?;
        Ok((prepared, limits))
    }

    pub fn udp_receive(&mut self, id: UdpFlowId, buffer: &mut [u8]) -> Result<Option<(SocketAddr, usize)>, Error> {
        let flow = self.udp.flow(id)?;
        if flow.received.len == 0 { return Ok(None); }
        let (depth, stride) = (self.udp.limits.receive_datagrams, self.udp.limits.max_payload);
        let entry = id.slot * depth + flow.received.head;
        let (remote, len) = self.udp.received[entry];
        buffer.get_mut(..len).ok_or(Error::Capacity)?.copy_from_slice(&self.udp.payload[entry * stride..][..len]);
        let ring = &mut self.udp.slots[id.slot].flow.as_mut().unwrap().received;
        (ring.head, ring.len) = ((ring.head + 1) % depth, ring.len - 1);
        Ok(Some((remote, len)))
    }

    pub fn udp_event(&mut self, id: UdpFlowId) -> Result<Option<UdpEvent>, Error> {
        let flow = self.udp.flow(id)?;
        if flow.events.len == 0 { return Ok(None); }
        let depth = self.udp.limits.events;
        let event = self.udp.events[id.slot * depth + flow.events.head].take();
        let ring = &mut self.udp.slots[id.slot].flow.as_mut().unwrap().events;
        (ring.head, ring.len) = ((ring.head + 1) % depth, ring.len - 1);
        Ok(event)
    }

    pub(crate) fn udp_advise(&mut self, owner: Owner, event: UdpEvent) {
        if let Owner::Datagram { flow, generation } = owner && self.udp.live(flow, generation) {
            self.udp.push_event(flow, event);
        }
    }

    #[cold]
    #[inline(never)]
    fn drop_udp(&mut self, reason: ntcp::DropReason, packet: &IngressPacket, ports: Option<(u16, u16)>) -> InputDisposition {
        let ip = packet.ip;
        self.drops.record(reason, self.now, packet.payload.len(), || match ports {
            Some((s, d)) => ntcp::DropSubject::Transport { protocol: 17, source: SocketAddr::new(ip.source, s), destination: SocketAddr::new(ip.destination, d) },
            None => ntcp::DropSubject::Ip { source: ip.source, destination: ip.destination, protocol: 17 },
        });
        InputDisposition::Dropped
    }

    pub(crate) fn input_udp(&mut self, ep: &Endpoint, now: Instant, processed: &crate::Processed<'_>, packet: &IngressPacket) -> InputDisposition {
        let (src, dst) = (packet.ip.source, packet.ip.destination);
        let udp = match ntcp_ip_common::parse_udp(src, dst, packet.payload) {
            Ok(u) => u,
            Err(e) => {
                let r = match e { ntcp_ip_common::Error::Checksum => ntcp::DropReason::UdpCsum, ntcp_ip_common::Error::Truncated => ntcp::DropReason::PktTooSmall, _ => ntcp::DropReason::IpInhdr };
                return self.drop_udp(r, packet, None);
            }
        };
        let zone = (link_local(src) || link_local(dst)).then_some(processed.context().link);
        let ports = Some((udp.source_port, udp.destination_port));
        if !ep.admits_scoped_datagram(AddressValidation::Incoming { source: src, destination: dst }, zone) {
            return self.drop_udp(ntcp::DropReason::AddressPolicy, packet, ports);
        }
        let (local, remote) = (SocketAddr::new(dst, udp.destination_port), SocketAddr::new(src, udp.source_port));
        let slots = &self.udp.slots;
        let Some(slot) = slots.iter().position(|s| s.flow.is_some_and(|f| f.local == local && f.remote == Some(remote) && f.zone == zone))
            .or_else(|| slots.iter().position(|s| s.flow.is_some_and(|f| f.local == local && f.remote.is_none() && f.zone == zone)))
        else {
            let disp = self.drop_udp(ntcp::DropReason::NoSocket, packet, ports);
            self.queue_unreachable(now, processed, ntcp_icmp::ErrorMessage::PortUnreachable);
            return disp;
        };
        let (depth, stride) = (self.udp.limits.receive_datagrams, self.udp.limits.max_payload);
        let ring = self.udp.slots[slot].flow.unwrap().received;
        if ring.len == depth || udp.payload.len() > stride {
            return self.drop_udp(ntcp::DropReason::SocketRcvbuff, packet, ports);
        }
        let entry = slot * depth + (ring.head + ring.len) % depth;
        self.udp.received[entry] = (remote, udp.payload.len());
        self.udp.payload[entry * stride..][..udp.payload.len()].copy_from_slice(udp.payload);
        self.udp.slots[slot].flow.as_mut().unwrap().received.len += 1;
        InputDisposition::Processed
    }

    pub fn udp_set_send(&mut self, id: UdpFlowId, send: UdpSend) -> Result<(), Error> {
        self.udp.flow(id)?;
        check_capability(send)?;
        self.udp.slots[id.slot].flow.as_mut().unwrap().send = send;
        Ok(())
    }

    pub fn udp_datagram_limits(&mut self, ep: &Endpoint, id: UdpFlowId, remote: Option<IpAddr>, send: Option<UdpSend>) -> Result<UdpDatagramLimits, Error> {
        self.check_endpoint(ep)?;
        let flow = self.udp.flow(id)?;
        let send = send.unwrap_or(flow.send);
        check_capability(send)?;
        let remote = select_remote(flow.remote.map(|r| r.ip()), remote)?;
        let (prepared, limits) = self.udp_path(id.slot, flow, remote)?;
        self.datagram_limits(prepared.snapshot, limits, send, flow.bounds)
    }

    fn datagram_limits(&self, snap: ntcp_path::PathSnapshot, path: UdpPathLimits, send: UdpSend, bounds: UdpProbeBounds) -> Result<UdpDatagramLimits, Error> {
        let ipv4 = path.destination.is_ipv4();
        let (header, overhead, udp_max) = (path.header_len, path.header_len + ntcp_ip::UDP_HEADER, usize::from(u16::MAX) - ntcp_ip::UDP_HEADER);
        let floor = if ipv4 { IPV4_PEER_REASSEMBLY } else { IPV6_PEER_REASSEMBLY };
        let guarantee = send.peer_capability.map_or(floor, |c| c.max(floor));
        let probe = bounds.on(snap.path());
        let effective_size = self.flow_size(snap, probe)?;
        let effective_payload = (effective_size as usize).saturating_sub(overhead).min(udp_max);
        let fragmentable_payload = if send.mode == UdpSendMode::Fragment {
            let room = (effective_size as usize).saturating_sub(header + if ipv4 { 0 } else { ntcp_ip6::FRAGMENT_HEADER });
            let n = self.datagram_limits.max_fragments;
            let data = if n == 0 || room < 8 { 0 } else { (n - 1) * (room & !7) + room };
            (header + data).min(guarantee as usize).min(family_max(ipv4)).saturating_sub(overhead).min(udp_max)
        } else { 0 };
        let max_payload = match send.mode {
            UdpSendMode::Refuse => path.max_payload,
            UdpSendMode::Probe if snap.discovery_disabled() => 0,
            UdpSendMode::Probe => (snap.first_hop_mtu() as usize).min(family_max(ipv4)).saturating_sub(overhead).min(udp_max),
            UdpSendMode::Fragment => fragmentable_payload.max(path.max_payload),
        };
        Ok(UdpDatagramLimits {
            path, send, unfragmented_payload: path.max_payload, effective_size, effective_payload,
            fragmentable_payload, max_payload, guarantee, guarantee_stated: send.peer_capability.is_some(), probe,
        })
    }

    //= https://www.rfc-editor.org/rfc/rfc4821#section-8
    //= reason=Host::udp_send_datagram's Fragment mode (crates/stacks/ntcp-host/src/udp.rs) fragments, in the host IP layer, an application datagram larger than the connectionless effective Path MTU E = min(shared ordinary budget, max(connectionless initial eff_pmtu, adjunct-confirmed lower bound)), which the probe outcomes a flow's application reports (4821-160) raise or bound for that flow only, to E even when it is smaller than the first-hop MTU, within the receiver reassembly guarantee (IPv4 576, IPv6 1500) or a capability the application states; a datagram the guarantee forbids fragmenting still goes whole within the shared budget. Every IPv4 fragment carries DF (except on an owner-disabled IPv4 route, the user's recorded decision B under RFC 1191 section 6.6, where every packet leaves DF clear) and a leased Identification, and IPv6 uses the same emitter, so the behavior is the same in both families. Host tests cut a 3000-octet datagram at E = 1280 below a 1500 first hop into 1276-octet IPv4 and 1280-octet IPv6 fragments with DF on each IPv4 fragment and one complete-datagram checksum; the integration/rfc_host fragment case captures tun_echo replies cut to E below the 1500 first hop, and fragment-ptb shows a real router PTB for an oversized DF first fragment lowering the path so the next datagram is refragmented at 1280. Section 9's exception is Probe mode (4821-158).
    //# It is RECOMMENDED that IPv4 implementations use a strategy that mimics IPv6 functionality. When an application sends datagrams that are larger than the effective Path MTU, they SHOULD be fragmented to the Path MTU in the host IP layer even if they are smaller than the MTU of the first link, directly attached to the host. The DF bit SHOULD be set on the fragments, so they will not be fragmented again in the network. This technique will minimize the likelihood that applications will rely on IPv4 fragmentation in a way that cannot be implemented in IPv6. At least one major operating system already uses this strategy. Section 9 describes some exceptions to this rule when the application is sending oversized packets for probing or diagnostic purposes.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-4
    //= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
    //# All implementations MUST include mechanisms for applications to selectively transmit packets larger than the current effective Path MTU, but smaller than the first-hop link MTU. This is necessary to implement PLPMTUD using a connectionless protocol within an application and to implement diagnostic tools that do not rely on the operating system's implementation of Path MTU Discovery. See Section 9 for further discussion.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-9
    //= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
    //# All implementations MUST include a mechanism where applications using connectionless protocols can send their own probes. This is necessary to implement PLPMTUD in an application protocol as described in Section 10.4 or to implement diagnostic tools for debugging problems with PMTUD. There MUST be a mechanism that permits an application to send datagrams that are larger than eff_pmtu, the operating systems estimate of the Path MTU, without being fragmented. If these are IPv4 packets, they MUST have the DF bit set.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-9
    //= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
    //# At this time, most operating systems support two modes for sending datagrams: one that silently fragments packets that are too large, and another that rejects packets that are too large. Neither of these modes is suitable for implementing PLPMTUD in an application or diagnosing problems with Path MTU Discovery. A third mode is REQUIRED where the datagram is sent even if it is larger than the current estimate of the Path MTU.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-10.4
    //= reason=Host::udp_send_datagram's Probe mode (UdpSendMode::Probe, crates/stacks/ntcp-host/src/udp.rs), selected per send or as a flow default beside Fragment (fragments a datagram that is too large) and Refuse (rejects it; udp_send's contract), sends one application datagram larger than the current estimate (the shared learned budget, eff_pmtu) and up to the first-hop link MTU unfragmented: IPv4 with DF, IPv6 without a Fragment header. It bypasses only the learned-size admission and keeps first-hop, path-generation and exact-byte validation. Its ProbeRecord states definite or uncertain submission, flow generation, path incarnation, version and negative revision, size, the estimate it exceeded and the submission time; it proves submission, not delivery, and writes no shared state (the application reports the outcome through Host::udp_report_probe, 4821-160). Host tests send a probe above a learned 1280 estimate within the 1500 first hop and assert one unfragmented packet (DF on IPv4), the record, an uncertain record for an unknown backend outcome, refusal beyond the first hop and an unchanged shared limit; the integration/rfc_host probe-mode case sends 1400- and 1500-octet probes above a router-taught 1280 estimate in both families and captures each as one unfragmented packet (DF on IPv4) drawing a real router PTB.
    //# All application probing techniques require the ability to send messages that are larger than the current eff_pmtu described in Section 9.
    #[allow(clippy::too_many_arguments)]
    pub fn udp_send_datagram(
        &mut self,
        ep: &Endpoint,
        now: Instant,
        id: UdpFlowId,
        remote: Option<SocketAddr>,
        send: Option<UdpSend>,
        payload: &[u8],
        packet: &mut [u8],
        submit: impl FnMut(UdpEgress, &[u8]) -> BackendOutcome,
    ) -> Result<DatagramReport, DatagramError> {
        self.check_endpoint(ep)?;
        let flow = self.udp.flow(id)?;
        let send = send.unwrap_or(flow.send);
        check_capability(send)?;
        let remote = select_remote(flow.remote, remote)?;
        if remote.port() == 0 || !supported(remote)
            || !ep.admits_scoped_datagram(AddressValidation::Open { local: flow.local.ip(), remote: remote.ip() }, flow_zone(flow, remote.ip()))
        {
            return Err(Error::from(EndpointError::InvalidAddress).into());
        }
        let (prepared, path) = self.udp_path(id.slot, flow, remote.ip())?;
        let snap = prepared.snapshot;
        let (ipv4, header, data_len) = (remote.is_ipv4(), path.header_len, ntcp_ip::UDP_HEADER + payload.len());
        let complete = header + data_len;
        let ip = IpMetadata { source: flow.local.ip(), destination: remote.ip() };
        let mut receipt = None;
        let fragment_size = match send.mode {
            UdpSendMode::Refuse => {
                if payload.len() > path.max_payload { return Err(DatagramError::TooBig { max_payload: path.max_payload }); }
                None
            }
            UdpSendMode::Probe => {
                if snap.discovery_disabled() { return Err(DatagramError::DiscoveryDisabled); }
                let limits = self.datagram_limits(snap, path, send, flow.bounds)?;
                if payload.len() > limits.max_payload { return Err(DatagramError::TooBig { max_payload: limits.max_payload }); }
                if let Some(s) = limits.probe.suppressed && complete as u32 >= s.size && now < s.until {
                    return Err(DatagramError::RetrySuppressed { size: s.size, until: s.until });
                }
                receipt = Some(self.reserve_receipt(id, now, snap)?);
                None
            }
            UdpSendMode::Fragment => {
                let limits = self.datagram_limits(snap, path, send, flow.bounds)?;
                if limits.fragments(payload.len()) { Some(limits.effective_size as usize) }
                else if payload.len() <= limits.effective_payload || payload.len() <= path.max_payload { None }
                else if complete > limits.guarantee as usize { return Err(DatagramError::PeerLimit { max_payload: limits.max_payload, guarantee: limits.guarantee }); }
                else { return Err(DatagramError::TooBig { max_payload: limits.max_payload }); }
            }
        };
        let (dscp, hop_limit, sp, dp) = (flow.options.dscp, flow.options.hop_limit, flow.local.port(), remote.port());
        match fragment_size {
            None => {
                let pkt = packet.get_mut(..complete).ok_or(Error::Capacity)?;
                pkt[header + ntcp_ip::UDP_HEADER..].copy_from_slice(payload);
                let enc = if ipv4 {
                    ntcp_ip::encode_udp(pkt, ntcp_ip::Header { ip, hop_limit, dscp, ecn: 0, ipv4_options: Default::default() }, sp, dp, payload.len(), 0)
                } else {
                    ntcp_ip6::encode_udp_routed(pkt, ntcp_ip6::Header { ip, hop_limit, dscp, ecn: 0 }, self.header_plan(snap.key())?.segments, sp, dp, payload.len())
                };
                if enc.map_err(Error::Codec)? != complete { return Err(Error::Obsolete.into()); }
            }
            Some(size) => {
                let data = packet.get_mut(size..size + data_len).ok_or(Error::Capacity)?;
                data[ntcp_ip::UDP_HEADER..].copy_from_slice(payload);
                ntcp_ip_common::encode_udp(ip.source, ip.destination, sp, dp, data, payload.len()).map_err(Error::Codec)?;
            }
        }
        let owner = Owner::Datagram { flow: id.slot, generation: id.generation };
        let evidence = |piece: Piece, data: &[u8]| {
            let transport = if piece.offset == 0 {
                let (u, first) = if fragment_size.is_some() { (data, piece.more) } else { (&data[header..], false) };
                let (length, checksum) = (u16::from_be_bytes([u[4], u[5]]), u16::from_be_bytes([u[6], u[7]]));
                if first { Selector::UdpFirstFragment { source_port: sp, destination_port: dp, length, checksum } }
                else { Selector::Udp { source_port: sp, destination_port: dp, length, checksum } }
            } else {
                Selector::Fragment { offset: piece.offset as u16, more: piece.more, prefix: FragmentPrefix::new(data), logical_ports: (sp, dp) }
            };
            Some(Evidence {
                link: snap.key().link(), path: snap.path(), owner, source: ip.source, destination: ip.destination, dscp,
                header_len: piece.header_len as u32, packet_len: piece.packet_len as u32, protocol: ntcp_ip::PROTOCOL_UDP, transport,
            })
        };
        let plan = Plan { ip, protocol: ntcp_ip::PROTOCOL_UDP, dscp, hop_limit, data_len, fragment_size, snapshot: snap, client: Some(prepared.client), options: None };
        let mut report = self.transmit(now, plan, packet, evidence, Some(owner), Some(ep), submit)?;
        if send.mode == UdpSendMode::Probe {
            let budget = snap.ip_packet_budget().map_err(Error::from)? as usize;
            let definite = report.submitted == 1;
            let receipt = receipt.filter(|_| definite).map(|idx| self.issue_receipt(id, idx, snap, complete as u32, now));
            report.probe = Some(ProbeRecord {
                definite, flow_generation: id.generation, path: snap.path(), version: snap.version(),
                negative_revision: snap.negative_revision(), size: complete as u32,
                above: (complete > budget).then_some(budget as u32), submitted_at: now, receipt,
            });
        }
        Ok(report)
    }
}

fn check_capability(send: UdpSend) -> Result<(), Error> {
    if send.peer_capability.is_some_and(|c| !(IPV4_PEER_REASSEMBLY..=65575).contains(&c)) { Err(Error::Capacity) } else { Ok(()) }
}
