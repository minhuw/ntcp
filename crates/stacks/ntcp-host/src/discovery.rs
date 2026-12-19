// Host Neighbor Discovery & ARP integration: port registration, DAD, ingress, control output, and service.
use alloc::boxed::Box;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ntcp::{Instant, IpMetadata, TransmitAttempt};
#[cfg(any(test, feature = "test-support"))]
use ntcp_arp::ArpState;
use ntcp_icmp::{
    ND_HOP_LIMIT, NeighborAdvertisement, NeighborMessage, NeighborSolicitation, decode_neighbor,
};
use ntcp_path::{InterfaceKey, LinkId, PathService, ScopedAddress};

use crate::neighbor::{
    AddressState, Control, ControlOutcome, ControlToken, Destination, NdEvent, NdPort, Resolution,
};
use crate::{
    Advice, BackendOutcome, EgressContext, Error, Forwarding, Host, IngressContext,
    Ipv4NeighborTable, Ipv4Receive, Ipv6Receive, NeighborHold, Owner, ReceiveCapabilities,
    Received, ResolvedNextHop,
};

const ICMPV6: u8 = 58;
const SOLICITATION: u8 = 135;
const ADVERTISEMENT: u8 = 136;
const REDIRECT: u8 = 137;

#[must_use = "an uncompleted ND transmission is polled again"]
#[derive(Debug, Eq, PartialEq)]
pub struct NeighborTransmit {
    pub link: LinkId,
    pub destination: [u8; 6],
    pub ethertype: u16,
    pub len: usize,
    pub ticket: NeighborTicket,
}

#[derive(Debug, Eq, PartialEq)]
pub struct NeighborTicket {
    context: crate::ContextId,
    token: Token,
}

#[derive(Debug, Eq, PartialEq)]
enum Token {
    Nd(ControlToken),
    Arp(ntcp_arp::ControlToken),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NeighborReport {
    pub assigned: usize,
    pub duplicates: usize,
    pub first_error: Option<Error>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighborHop {
    Resolved([u8; 6]),
    Held,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighborWake {
    Retry { owner: Owner, attempt: TransmitAttempt },
    Unreachable { owner: Owner, attempt: TransmitAttempt, advice: Advice },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeldOutput {
    Transport { owner: Owner, attempt: TransmitAttempt },
    Icmp(u64),
    Probe(ntcp_path::PathId),
}

fn v6(address: IpAddr) -> Option<Ipv6Addr> {
    match address { IpAddr::V6(a) => Some(a), IpAddr::V4(_) => None }
}

impl Host {
    pub fn register_neighbor_port(
        &mut self,
        interface: InterfaceKey,
        mtu: u32,
        receive: ReceiveCapabilities,
        port: NdPort,
    ) -> Result<IngressContext, Error> {
        let arp = receive.ipv4 != Ipv4Receive::Disabled && self.ipv4_neighbors.enabled();
        let nd = receive.ipv6 != Ipv6Receive::Disabled || !arp;
        if nd && self.neighbors.ports_free() == 0 { return Err(Error::Capacity); }
        if self.entropy.is_none() { return Err(Error::Entropy); }
        let context = self.register_link(interface, mtu, receive, Forwarding::IpNextHop)?;
        let mut added = if nd { self.neighbors.add_port(context.link, port, self.entropy.as_mut()) } else { Ok(()) };
        if arp && added.is_ok() {
            added = self.ipv4_neighbors.table_mut().add_link(context.link, port.mac, self.entropy.as_mut());
        }
        if let Err(error) = added {
            self.remove_link(context)?;
            return Err(error);
        }
        if let Some(slot) = self.ports[context.link.index()].as_mut() {
            slot.fast_path_encap = crate::FastPathLinkEncap::Ethernet { local_mac: port.mac, fixed_peer_mac: None };
        }
        self.refresh_fast_path_local_identity();
        Ok(context)
    }

    pub fn add_neighbor_address(&mut self, link: LinkId, address: impl Into<IpAddr>) -> Result<AddressState, Error> {
        self.port(link)?;
        match address.into() {
            IpAddr::V4(addr) => {
                if !self.ipv4_neighbors.table().has_link(link) { return Err(Error::InvalidContext); }
                let scoped = ScopedAddress::new(IpAddr::V4(addr), None)?;
                self.ipv4_neighbors.table_mut().add_local(link, addr)?;
                if let Err(error) = self.paths.register_source(scoped, link) {
                    self.ipv4_neighbors.table_mut().remove_local(link, addr);
                    return Err(error.into());
                }
                self.refresh_fast_path_local_identity();
                self.invalidate_fast_path_egress();
                Ok(AddressState::Assigned)
            }
            IpAddr::V6(addr) => {
                ScopedAddress::new(IpAddr::V6(addr), addr.is_unicast_link_local().then_some(link))?;
                let state = self.neighbors.add_address(link, addr)?;
                if state == AddressState::Assigned && let Err(error) = publish(&mut self.paths, link, addr) {
                    self.neighbors.remove_address(link, addr);
                    return Err(error);
                }
                Ok(state)
            }
        }
    }

    pub fn add_static_neighbor(&mut self, link: LinkId, address: IpAddr, mac: [u8; 6], now: Instant) -> Result<(), Error> {
        self.port(link)?;
        let IpAddr::V4(addr) = address else { return Err(Error::Unsupported) };
        let table = self.ipv4_neighbors.table_mut();
        if !table.has_link(link) { return Err(Error::Unsupported); }
        table.add_permanent(link, addr, mac, now)?;
        self.sync_fast_path_egress_arp_in_place();
        Ok(())
    }

    pub fn set_ipv4_neighbor_table(&mut self, table: Box<dyn Ipv4NeighborTable>) -> Result<(), Error> {
        if self.ports.iter().any(Option::is_some) { return Err(Error::InvalidContext); }
        self.ipv4_neighbors.install(table);
        self.invalidate_fast_path_egress();
        Ok(())
    }

    pub fn ipv4_neighbor_table_mut(&mut self) -> Option<&mut (dyn Ipv4NeighborTable + 'static)> {
        self.ipv4_neighbors.installed()
    }

    pub fn neighbor_membership_ready(&mut self, link: LinkId, address: Ipv6Addr, now: Instant) -> Result<(), Error> {
        self.neighbors.membership_ready(link, address, now, self.entropy.as_mut())
    }

    pub fn neighbor_address_state(&self, link: LinkId, address: Ipv6Addr) -> Option<AddressState> {
        self.neighbors.address_state(link, address)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn neighbor(&self, link: LinkId, address: Ipv6Addr) -> Option<(crate::NeighborState, Option<[u8; 6]>, bool)> {
        self.neighbors.state(link, address)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn ipv4_neighbor(&self, link: LinkId, address: Ipv4Addr) -> Option<(ArpState, Option<[u8; 6]>)> {
        self.ipv4_neighbors.table().entry(link, address)
    }

    pub fn service_neighbors(&mut self, now: Instant) -> NeighborReport {
        let mut report = NeighborReport {
            duplicates: core::mem::take(&mut self.unreported_duplicates),
            ..NeighborReport::default()
        };
        let Self { neighbors, ipv4_neighbors, paths, .. } = self;
        neighbors.service(now, &mut |event| apply(paths, event, &mut report));
        let mut ipv4_unreachable = false;
        ipv4_neighbors.table_mut().service(now, &mut |link, addr| {
            ipv4_unreachable = true;
            lost(paths, link, IpAddr::V4(addr), None, ntcp_path::NeighborLoss::Unreachable, &mut report);
        });
        self.settle_held_icmp(now);
        if ipv4_unreachable { self.invalidate_fast_path_egress(); } else { self.sync_fast_path_egress_arp_in_place(); }
        report
    }

    //= https://www.rfc-editor.org/rfc/rfc8201#section-3
    //= reason=No same-link bypass: PathService::select resolves an on-link route's next hop to the destination itself and keys, estimates and correlates that path exactly as a gateway path, so on-link destinations get the same shared estimate, Packet Too Big processing and PLPMTUD; the Host resolves the next hop by bounded host Neighbor Discovery (Host::resolve_neighbor holds output until an NS/NA exchange maps it), which changes no Path MTU state. Host test on_link_route_resolves_by_neighbor_discovery_and_keeps_pmtud: an on-link route is resolved by NS/NA before the SYN leaves and a downstream PTB correlated with a definitely submitted data segment lowers the path estimate to 1280 while the 1500 first-hop fact stays; core wire test ipv6_same_prefix_proxy_wire_path_does_not_bypass_downstream_ptb: 1500-to-1280 feedback, bounded repair and real receiver progress for a same-/64 peer. Namespace evidence (T19, AC-22; integration/rfc_host nd-proxy cases): the native runtime selects a destination inside its /64 through its on-link route, and a Linux router answers its Neighbor Solicitation for that destination, which lies behind it, as an NDP proxy (proxy_ndp with ip -6 neigh add proxy); no native segment precedes the solicited proxy NA and every segment carries the router's MAC with the destination's IPv6 address. After the router's downstream link falls from 1500 to 1280 its kernel-generated PTB (MTU 1280, valid checksum, Icmp6OutPktTooBigs rising by the PTBs captured) quotes a captured native packet larger than 1280, the dropped range is repaired in packets of at most 1280 octets, complete bidirectional hashed streams reach EOF with the native runtime as client and as server, the 1500-octet first-hop MTU stays, and existing and new sockets report 1280 through IPV6_MTU. The black-hole variant (the router's outgoing PTBs dropped by an owned nft rule) still delivers the stream through connection-local PLPMTUD fallback without a shared-estimate change, and the gateway variant shows the same PTB processing through an io.gateway route resolved by NS/NA.
    //# Note that Path MTU Discovery must be performed even in cases where a node "thinks" a destination is attached to the same link as itself, as it might have a PMTU lower than the link MTU. In a situation such as when a neighboring router acts as proxy [ND] for some destination, the destination can appear to be directly connected, but it is in fact more than one hop away.
    pub fn resolve_neighbor(&mut self, context: EgressContext, owner: Owner, now: Instant) -> Result<NeighborHop, Error> {
        let binding = match owner { Owner::Tcp(id) => self.binding_index(id), _ => None };
        if let Some(mac) = self.cached_neighbor(&context, binding) {
            return Ok(NeighborHop::Resolved(mac));
        }
        let stamp = context.stamp();
        let port = self.port_slot(context.link)?;
        let ResolvedNextHop::Address(next_hop) = context.next_hop else { return Err(Error::Unsupported) };
        let held = HeldOutput::Transport { owner, attempt: context.attempt };
        let hop = match next_hop.address() {
            IpAddr::V6(nh) => self.neighbor_hop(context.link, nh, now, held),
            IpAddr::V4(nh) => self.ipv4_hop(context.link, nh, now, held),
        }?;
        if matches!(hop, NeighborHop::Held) {
            self.has_transport_neighbor_holds = true;
        }
        if let (Some(index), NeighborHop::Resolved(mac)) = (binding, hop)
            && self.connected_neighbor(context.link, next_hop.address()) == Some(mac)
            && let Some(generation) = self.neighbor_generation(next_hop.address())
        {
            self.bindings[index].as_mut().unwrap().neighbor = Some(crate::NeighborDst { stamp, port, generation, mac });
        }
        Ok(hop)
    }

    fn cached_neighbor(&self, context: &EgressContext, binding: Option<usize>) -> Option<[u8; 6]> {
        self.connected_mapping(self.bindings[binding?].as_ref().unwrap().neighbor, context.link, context.neighbor_address()?, context.stamp())
    }

    pub(super) fn connected_mapping(
        &self,
        neighbor: Option<crate::NeighborDst>,
        link: LinkId,
        next_hop: IpAddr,
        stamp: ntcp_path::ChangeStamp,
    ) -> Option<[u8; 6]> {
        let n = neighbor?;
        if n.stamp != stamp || !self.ports[n.port].is_some_and(|p| p.link == link) || self.neighbor_generation(next_hop) != Some(n.generation) {
            return None;
        }
        debug_assert_eq!(self.port_slot(link), Ok(n.port));
        debug_assert_eq!(self.connected_neighbor(link, next_hop), Some(n.mac));
        Some(n.mac)
    }

    #[cfg(test)]
    pub(crate) fn neighbor_cached(&self, context: EgressContext, owner: Owner) -> Option<[u8; 6]> {
        match owner { Owner::Tcp(id) => self.cached_neighbor(&context, self.binding_index(id)), _ => None }
    }

    pub(super) fn neighbor_generation(&self, next_hop: IpAddr) -> Option<u64> {
        self.family_generation(next_hop.is_ipv6())
    }
    #[inline(never)]
    pub(super) fn family_generation(&self, ipv6: bool) -> Option<u64> {
        if ipv6 { Some(self.neighbors.generation()) } else { self.ipv4_neighbors.table().generation() }
    }

    fn connected_neighbor(&self, link: LinkId, next_hop: IpAddr) -> Option<[u8; 6]> {
        match next_hop {
            IpAddr::V6(nh) => self.neighbors.connected(link, nh),
            IpAddr::V4(nh) => {
                let t = self.ipv4_neighbors.table();
                t.has_link(link).then(|| t.connected(link, nh)).flatten()
            }
        }
    }

    fn ipv4_hop(&mut self, link: LinkId, next_hop: Ipv4Addr, now: Instant, held: HeldOutput) -> Result<NeighborHop, Error> {
        let table = self.ipv4_neighbors.table_mut();
        if !table.has_link(link) { return Err(Error::Unsupported); }
        Ok(match table.resolve(link, next_hop, now, NeighborHold(held))? {
            Some(mac) => NeighborHop::Resolved(mac),
            None => NeighborHop::Held,
        })
    }

    fn neighbor_hop(&mut self, link: LinkId, next_hop: Ipv6Addr, now: Instant, held: HeldOutput) -> Result<NeighborHop, Error> {
        let res = self.neighbors.output(link, next_hop, now, held)?;
        if let Ok(addr) = ScopedAddress::new(IpAddr::V6(next_hop), next_hop.is_unicast_link_local().then_some(link))
            && self.paths.redirect_router(link, addr)
        {
            self.neighbors.mark_router(link, next_hop);
        }
        Ok(match res { Resolution::Ready(mac) => NeighborHop::Resolved(mac), Resolution::Held => NeighborHop::Held })
    }

    pub fn neighbor_wake(&mut self) -> Option<NeighborWake> {
        let is_tx = |h: &HeldOutput| matches!(h, HeldOutput::Transport { .. });
        let (held, resolved) = match self.neighbors.next_pending(|h| is_tx(&h)) {
            Some((slot, h, mac)) => { self.neighbors.release(slot); (h, mac.is_some()) }
            None => {
                let (h, ok) = self.ipv4_neighbors.table_mut().next_wake(&|h| is_tx(&h.0))?;
                (h.0, ok)
            }
        };
        self.has_transport_neighbor_holds = self.has_any_transport_neighbor_holds();
        let HeldOutput::Transport { owner, attempt } = held else { return None };
        Some(if resolved {
            NeighborWake::Retry { owner, attempt }
        } else {
            NeighborWake::Unreachable { owner, attempt, advice: Advice::NetworkError(ntcp::NetworkError::SoftUnreachable) }
        })
    }

    fn has_any_transport_neighbor_holds(&self) -> bool {
        let is_tx = |h: &HeldOutput| matches!(h, HeldOutput::Transport { .. });
        self.neighbors.has_held_where(is_tx)
            || self.ipv4_neighbors.has_held_where(&|h| is_tx(&h.0))
    }

    pub(crate) fn cancel_abandoned_neighbor_holds(&mut self, endpoint: &ntcp::Endpoint) {
        let abandoned = |h: &HeldOutput| match *h {
            HeldOutput::Transport { attempt, .. } => endpoint.transmit_attempt_packet(attempt).is_none(),
            HeldOutput::Icmp(_) | HeldOutput::Probe(_) => false,
        };
        let _ = self.neighbors.cancel_held_where(abandoned);
        let _ = self.ipv4_neighbors.cancel_held_where(&|h| abandoned(&h.0));
        self.has_transport_neighbor_holds = self.has_any_transport_neighbor_holds();
    }

    pub(crate) fn host_output_neighbor(
        &mut self,
        key: ntcp_path::PathKey,
        now: Instant,
        held: HeldOutput,
    ) -> Result<Option<NeighborHop>, Error> {
        if let ResolvedNextHop::Address(nh) = key.next_hop()
            && let IpAddr::V4(nh) = nh.address()
            && self.ipv4_neighbors.table().has_link(key.link())
        {
            return Ok(Some(self.ipv4_hop(key.link(), nh, now, held)?));
        }
        if self.neighbors.port(key.link()).is_none() { return Ok(None); }
        let ResolvedNextHop::Address(nh) = key.next_hop() else { return Err(Error::Unsupported) };
        Ok(Some(self.neighbor_hop(key.link(), v6(nh.address()).ok_or(Error::Unsupported)?, now, held)?))
    }

    pub(crate) fn settle_held_icmp(&mut self, now: Instant) {
        for slot in 0..self.neighbors.pending_slots() {
            let Some((held, ended)) = self.neighbors.pending_at(slot) else { continue };
            let resolved = ended.map(|mac| mac.is_some());
            let present = match held {
                HeldOutput::Transport { .. } => continue,
                HeldOutput::Icmp(arrival) => self.icmp_output_settle(arrival, resolved),
                HeldOutput::Probe(path) => self.adjunct_settle(path, resolved, now),
            };
            if !present || resolved.is_some() { self.neighbors.release(slot); }
        }
        let host_out = |h: &NeighborHold| !matches!(h.0, HeldOutput::Transport { .. });
        while let Some((held, ok)) = self.ipv4_neighbors.table_mut().next_wake(&host_out) {
            match held.0 {
                HeldOutput::Transport { .. } => {}
                HeldOutput::Icmp(arrival) => { self.icmp_output_settle(arrival, Some(ok)); }
                HeldOutput::Probe(path) => { self.adjunct_settle(path, Some(ok), now); }
            }
        }
    }

    pub fn next_neighbor_deadline(&self) -> Option<Instant> {
        let ipv4 = self.ipv4_neighbors.next_deadline();
        match self.neighbors.deadline() {
            Some(v6) => Some(ipv4.map_or(v6, |v4| v4.min(v6))),
            None => ipv4,
        }
    }

    pub fn receive_arp(&mut self, context: IngressContext, now: Instant, body: &[u8]) -> Result<(), Error> {
        self.port(context.link)?;
        if !self.ipv4_neighbors.table().has_link(context.link) { return Err(Error::Unsupported); }
        let arp = ntcp_arp::parse(body)?;
        let Self { ipv4_neighbors, entropy, .. } = self;
        ipv4_neighbors.table_mut().receive(context.link, &arp, now, entropy.as_mut())?;
        self.settle_held_icmp(now);
        self.sync_fast_path_egress_arp_in_place();
        Ok(())
    }

    pub fn arp_counters(&self) -> crate::ArpCounters { self.ipv4_neighbors.table().counters() }

    //= https://www.rfc-editor.org/rfc/rfc6980#section-5
    //# Nodes MUST silently ignore the following Neighbor Discovery and SEcure
    //# Neighbor Discovery messages if the packets carrying them include an IPv6
    //# Fragmentation Header:
    //#
    //# o Neighbor Solicitation
    //# o Neighbor Advertisement
    //# o Router Solicitation
    //# o Router Advertisement
    //# o Redirect
    //# o Certification Path Solicitation
    pub(crate) fn neighbor_receive(
        &mut self,
        context: IngressContext,
        now: Instant,
        frame: &[u8],
    ) -> Result<Option<Received<'static>>, Error> {
        if self.neighbors.port(context.link).is_none() { return Ok(None); }
        if let Some(h) = frame.first_chunk::<{ ntcp_ip6::IPV6_HEADER }>() && h[0] >> 4 == 6 {
            let next = h[6];
            if next == ICMPV6 {
                if !matches!(frame.get(ntcp_ip6::IPV6_HEADER), Some(&(SOLICITATION | ADVERTISEMENT | REDIRECT))) {
                    return Ok(None);
                }
            } else if !matches!(
                next,
                ntcp_ip_common::ipv6::HOP_BY_HOP | ntcp_ip_common::ipv6::ROUTING
                    | ntcp_ip_common::ipv6::FRAGMENT | ntcp_ip_common::ipv6::DESTINATION_OPTIONS
            ) {
                return Ok(None);
            }
        }
        let Ok(packet) = ntcp_ip6::parse_fragment(frame) else { return Ok(None) };
        if packet.protocol != ICMPV6
            || !packet.fragment.is_none_or(|f| f.offset == 0)
            || !matches!(packet.payload.first(), Some(&(SOLICITATION | ADVERTISEMENT | REDIRECT)))
        {
            return Ok(None);
        }
        if packet.fragment.is_some() { return Err(ntcp_ip::Error::FragmentationUnsupported.into()); }
        let (Some(src), Some(dst)) = (v6(packet.ip.source), v6(packet.ip.destination)) else {
            return Err(Error::Unsupported);
        };
        if src.is_multicast() || !self.neighbor_destination(context.link, dst) {
            return Err(ntcp_path::Error::NoRoute.into());
        }
        if packet.payload.first() == Some(&REDIRECT) {
            let redirect = ntcp_icmp::decode_ipv6_redirect(packet.ip, packet.hop_limit, packet.payload)?;
            let outcome = self.redirect_ipv6(context, now, src, redirect)?;
            self.settle_held_icmp(now);
            return Ok(Some(Received::Redirect(outcome)));
        }
        let message = decode_neighbor(packet.ip, packet.hop_limit, packet.payload)?;
        let mut report = NeighborReport::default();
        let Self { neighbors, paths, entropy, .. } = self;
        let mut events = |event| apply(paths, event, &mut report);
        match message {
            NeighborMessage::Solicitation(ns) => neighbors.solicitation(context.link, src, ns, now, &mut events)?,
            NeighborMessage::Advertisement(na) => { neighbors.advertisement(context.link, na, now, entropy.as_mut(), &mut events)?; }
        }
        self.unreported_duplicates = self.unreported_duplicates.saturating_add(report.duplicates);
        self.settle_held_icmp(now);
        report.first_error.map_or(Ok(Some(Received::Neighbor)), Err)
    }

    fn neighbor_destination(&self, link: LinkId, dst: Ipv6Addr) -> bool {
        dst == ntcp_ethernet::IPV6_ALL_NODES
            || self.neighbors.addresses_on(link).any(|a| a == dst || ntcp_ethernet::solicited_node(a) == dst)
    }

    //= https://www.rfc-editor.org/rfc/rfc6980#section-5
    //# Nodes MUST NOT employ IPv6 fragmentation for sending any of the
    //# following Neighbor Discovery and SEcure Neighbor Discovery messages:
    //#
    //# o Neighbor Solicitation
    //# o Neighbor Advertisement
    //# o Router Solicitation
    //# o Router Advertisement
    //# o Redirect
    //# o Certification Path Solicitation
    //= https://www.rfc-editor.org/rfc/rfc4862#section-5.4.2
    //# To check an address, a node sends DupAddrDetectTransmits Neighbor
    //# Solicitations, each separated by RetransTimer milliseconds. The
    //# solicitation's Target Address is set to the address being checked, the IP
    //# source is set to the unspecified address, and the IP destination is set
    //# to the solicited-node multicast address of the target address.
    pub fn neighbor_output(&mut self, link: LinkId, now: Instant, out: &mut [u8]) -> Result<Option<NeighborTransmit>, Error> {
        let Some((control, token)) = self.neighbors.next_control(link, now) else {
            let Some((destination, len, token)) = self.ipv4_neighbors.table_mut().output(link, now, out)? else {
                return Ok(None);
            };
            return Ok(Some(NeighborTransmit {
                link, destination, ethertype: ntcp_ethernet::ETHERTYPE_ARP, len,
                ticket: NeighborTicket { context: self.paths.context(), token: Token::Arp(token) },
            }));
        };
        let port = self.neighbors.port(link).ok_or(Error::InvalidContext)?;
        let (source, destination, mac, message) = match control {
            Control::Solicit { target, destination, dad, .. } => {
                let src = if dad { Ipv6Addr::UNSPECIFIED } else { self.neighbors.assigned_source(link).ok_or(Error::InvalidContext)? };
                let (ip, mac) = match destination {
                    Destination::Multicast => {
                        let g = ntcp_ethernet::solicited_node(target);
                        (g, ntcp_ethernet::ipv6_multicast_mac(g).unwrap())
                    }
                    Destination::Unicast(mac) => (target, mac),
                };
                (src, ip, mac, NeighborMessage::Solicitation(NeighborSolicitation { target, source_link_layer: (!dad).then_some(port.mac) }))
            }
            Control::Advertise { target, to, .. } => {
                let all = ntcp_ethernet::IPV6_ALL_NODES;
                let (ip, mac) = to.unwrap_or((all, ntcp_ethernet::ipv6_multicast_mac(all).unwrap()));
                let na = NeighborAdvertisement { router: false, solicited: to.is_some(), override_: true, target, target_link_layer: Some(port.mac) };
                (target, ip, mac, NeighborMessage::Advertisement(na))
            }
        };
        let ip = IpMetadata { source: IpAddr::V6(source), destination: IpAddr::V6(destination) };
        let body = out.get_mut(ntcp_ip6::IPV6_HEADER..).ok_or(Error::Capacity)?;
        let len = match message {
            NeighborMessage::Solicitation(ns) => ntcp_icmp::encode_solicitation(ip, ns, body),
            NeighborMessage::Advertisement(na) => ntcp_icmp::encode_advertisement(ip, na, body),
        }.map_err(|_| Error::Capacity)?;
        let len = ntcp_ip6::encode_datagram(out, ntcp_ip6::Header { ip, hop_limit: ND_HOP_LIMIT, dscp: 0, ecn: 0, flow_label: 0 }, ICMPV6, len)?;
        Ok(Some(NeighborTransmit {
            link, destination: mac, ethertype: ntcp_ethernet::ETHERTYPE_IPV6, len,
            ticket: NeighborTicket { context: self.paths.context(), token: Token::Nd(token) },
        }))
    }

    pub fn complete_neighbor_output(&mut self, ticket: NeighborTicket, outcome: BackendOutcome, now: Instant) -> Result<(), Error> {
        if ticket.context != self.paths.context() { return Err(Error::InvalidContext); }
        let outcome = match outcome {
            BackendOutcome::Submitted => ControlOutcome::Submitted,
            BackendOutcome::Unknown => ControlOutcome::Uncertain,
            BackendOutcome::WouldBlock | BackendOutcome::Rejected => ControlOutcome::Blocked,
            BackendOutcome::NotSubmitted => ControlOutcome::Failed,
        };
        match ticket.token {
            Token::Nd(t) => self.neighbors.complete(t, outcome, now),
            Token::Arp(t) => self.ipv4_neighbors.table_mut().complete(t, outcome, now),
        }
        Ok(())
    }
}

fn publish(paths: &mut PathService, link: LinkId, addr: Ipv6Addr) -> Result<(), Error> {
    paths.register_source(ScopedAddress::new(IpAddr::V6(addr), addr.is_unicast_link_local().then_some(link))?, link)?;
    Ok(())
}

fn apply(paths: &mut PathService, event: NdEvent, report: &mut NeighborReport) {
    match event {
        NdEvent::Assigned { link, address } => match publish(paths, link, address) {
            Ok(()) => report.assigned += 1,
            Err(e) => { report.first_error.get_or_insert(e); }
        },
        NdEvent::Duplicate { .. } => report.duplicates += 1,
        NdEvent::Unreachable { link, address } | NdEvent::RouterLost { link, address } => {
            let loss = if matches!(event, NdEvent::Unreachable { .. }) { ntcp_path::NeighborLoss::Unreachable } else { ntcp_path::NeighborLoss::NotRouter };
            lost(paths, link, IpAddr::V6(address), address.is_unicast_link_local().then_some(link), loss, report);
        }
    }
}

fn lost(paths: &mut PathService, link: LinkId, addr: IpAddr, zone: Option<LinkId>, loss: ntcp_path::NeighborLoss, report: &mut NeighborReport) {
    if let Err(e) = ScopedAddress::new(addr, zone).and_then(|n| paths.end_redirects(link, n, loss)) {
        report.first_error.get_or_insert(e.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::common::{
        SECOND, Side, input_plain, make_endpoint, na_frame, nb_host, nd_in, nd_out, nd_recv_caps,
        plain_v4_recv_caps,
    };
    use crate::{IcmpOutputLimits, NeighborLimits, NeighborState};
    use alloc::vec::Vec;
    use core::net::SocketAddr;
    use ntcp::{
        ActiveOpenOptions, ConnectionConfig, Endpoint, EndpointConfig, ManagedOpenOptions,
        OutgoingIpv4Options, PmtudConfig, SynCookies, Transmit,
    };
    use ntcp_arp::{Arp, Operation};
    use ntcp_icmp::NeighborAdvertisement;

    const OWN_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const PEER2_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x22];

    fn cookie_cfg() -> EndpointConfig {
        EndpointConfig {
            max_connections: 2,
            max_listeners: 2,
            max_control_packets: 4,
            syn_cookies: SynCookies::Always,
            connection: ConnectionConfig {
                mss: 1460,
                send_capacity: 65536,
                receive_capacity: 65536,
                nagle: false,
                delayed_ack_us: 0,
                timestamps: true,
                pmtud: Some(PmtudConfig::new(1500)),
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        }
    }

    fn open_opts(cfg: &EndpointConfig) -> ManagedOpenOptions {
        ManagedOpenOptions {
            transport: ActiveOpenOptions::from(&cfg.connection),
            dscp: 0,
            ipv4_options: OutgoingIpv4Options::default(),
            registration: None,
            receive_authority: None,
        }
    }

    fn poll_reserved(ep: &mut Endpoint, now: u64) -> Option<(TransmitAttempt, Transmit)> {
        let mut tcp = [0u8; 2048];
        let (poll, att) = ep.poll_reserved_transmit(now, &mut tcp, 32).unwrap();
        Some((att?, poll.packet?))
    }

    fn arp_out(h: &mut Host, link: LinkId, now: u64) -> Option<([u8; 6], Arp, NeighborTicket)> {
        let mut out = [0; 64];
        let tx = h.neighbor_output(link, now, &mut out).unwrap()?;
        assert_eq!((tx.ethertype, tx.len), (ntcp_ethernet::ETHERTYPE_ARP, ntcp_arp::ARP_LEN));
        Some((tx.destination, ntcp_arp::parse(&out[..tx.len]).unwrap(), tx.ticket))
    }

    fn arp_body(arp: Arp) -> [u8; 28] {
        let mut out = [0; 28];
        ntcp_arp::encode(&mut out, &arp).unwrap();
        out
    }

    fn syn_frame_v6(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
        let ip = IpMetadata { source: src.ip(), destination: dst.ip() };
        let header = ntcp::wire::Header {
            source_port: src.port(),
            destination_port: dst.port(),
            sequence: seq,
            acknowledgment: 0,
            flags: ntcp::wire::SYN,
            ae: false,
            window: 65535,
            urgent_pointer: 0,
        };
        let mss_opt = [2u8, 4, (1440u16 >> 8) as u8, (1440u16 & 0xff) as u8];
        let mut tcp = [0u8; 64];
        let tcp_len = ntcp::wire::encode(ip, header, &mss_opt, &[], &mut tcp).unwrap();
        let mut pkt = alloc::vec![0u8; ntcp_ip6::IPV6_HEADER + tcp_len];
        pkt[ntcp_ip6::IPV6_HEADER..].copy_from_slice(&tcp[..tcp_len]);
        let ip_len = ntcp_ip6::encode_datagram(
            &mut pkt,
            ntcp_ip6::Header { ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 },
            ntcp_ip::PROTOCOL_TCP,
            tcp_len,
        )
        .unwrap();
        pkt.truncate(ip_len);
        pkt
    }

    fn syn_frame_v4(src: SocketAddr, dst: SocketAddr, seq: u32) -> Vec<u8> {
        let ip = IpMetadata { source: src.ip(), destination: dst.ip() };
        let header = ntcp::wire::Header {
            source_port: src.port(),
            destination_port: dst.port(),
            sequence: seq,
            acknowledgment: 0,
            flags: ntcp::wire::SYN,
            ae: false,
            window: 65535,
            urgent_pointer: 0,
        };
        let mss_opt = [2u8, 4, (1460u16 >> 8) as u8, (1460u16 & 0xff) as u8];
        let mut tcp = [0u8; 64];
        let tcp_len = ntcp::wire::encode(ip, header, &mss_opt, &[], &mut tcp).unwrap();
        let mut pkt = alloc::vec![0u8; ntcp_ip::IPV4_HEADER + tcp_len];
        pkt[ntcp_ip::IPV4_HEADER..].copy_from_slice(&tcp[..tcp_len]);
        let ip_len = ntcp_ip::encode_datagram(
            &mut pkt,
            ntcp_ip::Header {
                ip,
                hop_limit: 64,
                dscp: 0,
                ecn: 0,
                ipv4_options: Default::default(),
            },
            ntcp_ip::PROTOCOL_TCP,
            tcp_len,
            0,
        )
        .unwrap();
        pkt.truncate(ip_len);
        pkt
    }

    fn on_link_v6_side(
        local: SocketAddr,
        nlim: NeighborLimits,
        cfg: &EndpointConfig,
    ) -> Side {
        let mut h = nb_host(
            824,
            cfg,
            1,
            nlim,
            NeighborLimits::default(),
            false,
            IcmpOutputLimits::default(),
        );
        let ctx = h
            .register_neighbor_port(
                InterfaceKey(1),
                1500,
                nd_recv_caps(65575),
                NdPort { dad_transmits: 0, ..NdPort::new(OWN_MAC) },
            )
            .unwrap();
        let IpAddr::V6(v6_local) = local.ip() else { unreachable!() };
        h.add_neighbor_address(ctx.link(), v6_local).unwrap();
        h.add_route(ntcp_path::Route {
            destination: ntcp_path::IpPrefix::new("2001:db8::".parse().unwrap(), 64).unwrap(),
            source: None,
            dscp: None,
            link: ctx.link(),
            next_hop: ntcp_path::NextHop::OnLink,
            metric: 0,
        })
        .unwrap();
        let mut ep = make_endpoint(cfg.clone(), 824, local.ip());
        h.attach(&mut ep).unwrap();
        ep.enable_output_reservations_with_capacity(2).unwrap();
        (h, ep, ctx)
    }

    fn on_link_v4_side(
        local: SocketAddr,
        v4_nlim: NeighborLimits,
        cfg: &EndpointConfig,
    ) -> Side {
        let mut h = nb_host(
            825,
            cfg,
            1,
            NeighborLimits::default(),
            v4_nlim,
            false,
            IcmpOutputLimits::default(),
        );
        let ctx = h
            .register_neighbor_port(
                InterfaceKey(1),
                1500,
                plain_v4_recv_caps(),
                NdPort::new(OWN_MAC),
            )
            .unwrap();
        let IpAddr::V4(v4_local) = local.ip() else { unreachable!() };
        h.add_neighbor_address(ctx.link(), v4_local).unwrap();
        h.add_route(ntcp_path::Route {
            destination: ntcp_path::IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
            source: None,
            dscp: None,
            link: ctx.link(),
            next_hop: ntcp_path::NextHop::OnLink,
            metric: 0,
        })
        .unwrap();
        let mut ep = make_endpoint(cfg.clone(), 825, local.ip());
        h.attach(&mut ep).unwrap();
        ep.enable_output_reservations_with_capacity(2).unwrap();
        (h, ep, ctx)
    }

    #[test]
    fn abandoned_stateless_synack_clears_ipv6_nd_hold_and_capacity() {
        let cfg = cookie_cfg();
        let local: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let peer1: SocketAddr = "[2001:db8::10]:40001".parse().unwrap();
        let peer2: SocketAddr = "[2001:db8::20]:40002".parse().unwrap();
        let (IpAddr::V6(local6), IpAddr::V6(peer1_6), IpAddr::V6(peer2_6)) =
            (local.ip(), peer1.ip(), peer2.ip())
        else {
            unreachable!()
        };

        // Tiny neighbor capacity (1 entry, 1 held output) so a leaked hold would starve peer2.
        let nlim = NeighborLimits { entries: 1, pending_packets: 1, addresses: 1, answers: 1 };
        let mut side = on_link_v6_side(local, nlim, &cfg);
        let link = side.2.link();
        let listener = side.1.listen(local, 2).unwrap();

        // Peer 1 SYN triggers a stateless cookie SYN-ACK held on IPv6 ND.
        input_plain(&mut side, 10, &syn_frame_v6(peer1, local, 1000)).unwrap();
        let (att1, pkt1) = poll_reserved(&mut side.1, 10).unwrap();
        assert!(pkt1.connection.is_none());
        let ctx1 = side.0.egress_context(&mut side.1, att1).unwrap();
        assert_eq!(side.0.resolve_neighbor(ctx1, Owner::Stateless, 10), Ok(NeighborHop::Held));
        assert_eq!(side.0.neighbor(link, peer1_6).map(|n| n.0), Some(NeighborState::Incomplete));
        assert!(side.0.has_transport_neighbor_holds);

        // Listener closes: stateless SYN-ACK attempt is abandoned and host.collect runs.
        assert!(side.1.abandon_transmit(att1).unwrap());
        side.1.close_listener(listener).unwrap();
        side.0.collect(&side.1).unwrap();

        // Zero post-close NSes, zero stale Unreachable events, zero pending deadlines, O(1) collect flag reset.
        assert_eq!(side.0.neighbor(link, peer1_6), None);
        assert_eq!(side.0.lease_count(), 0);
        assert!(!side.0.has_transport_neighbor_holds);
        assert_eq!(side.0.next_neighbor_deadline(), None);
        for step in 0..=5 {
            let t = 10 + step * SECOND;
            assert!(nd_out(&mut side.0, link, t).is_none(), "unexpected post-close NS at step {step}");
        }
        let report = side.0.service_neighbors(10 + 10 * SECOND);
        assert_eq!((report.assigned, report.duplicates, report.first_error), (0, 0, None));
        assert_eq!(side.0.neighbor_wake(), None);

        // New listener & peer 2 immediately resolve under the 1-entry / 1-held limit.
        let _listener2 = side.1.listen(local, 2).unwrap();
        let now = 20 * SECOND;
        input_plain(&mut side, now, &syn_frame_v6(peer2, local, 2000)).unwrap();
        let (att2, pkt2) = poll_reserved(&mut side.1, now).unwrap();
        assert!(pkt2.connection.is_none());
        let ctx2 = side.0.egress_context(&mut side.1, att2).unwrap();
        assert_eq!(side.0.resolve_neighbor(ctx2, Owner::Stateless, now), Ok(NeighborHop::Held));
        let (_, _, _, tok) = nd_out(&mut side.0, link, now).unwrap();
        side.0.complete_neighbor_output(tok, BackendOutcome::Submitted, now).unwrap();
        nd_in(
            &mut side.0,
            link,
            now + 10,
            &na_frame(
                peer2_6,
                local6,
                NeighborAdvertisement {
                    router: false,
                    solicited: true,
                    override_: true,
                    target: peer2_6,
                    target_link_layer: Some(PEER2_MAC),
                },
            ),
        )
        .unwrap();
        assert_eq!(
            side.0.neighbor_wake(),
            Some(NeighborWake::Retry { owner: Owner::Stateless, attempt: att2 })
        );
        assert!(!side.0.has_transport_neighbor_holds);
        assert_eq!(
            side.0.resolve_neighbor(ctx2, Owner::Stateless, now + 20),
            Ok(NeighborHop::Resolved(PEER2_MAC))
        );
    }

    #[test]
    fn abandoned_stateless_synack_clears_ipv4_arp_hold_and_capacity() {
        let cfg = cookie_cfg();
        let local: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let peer1: SocketAddr = "192.0.2.10:40001".parse().unwrap();
        let peer2: SocketAddr = "192.0.2.20:40002".parse().unwrap();
        let (IpAddr::V4(local4), IpAddr::V4(peer1_4), IpAddr::V4(peer2_4)) =
            (local.ip(), peer1.ip(), peer2.ip())
        else {
            unreachable!()
        };

        let nlim = NeighborLimits { entries: 1, pending_packets: 1, addresses: 1, answers: 1 };
        let mut side = on_link_v4_side(local, nlim, &cfg);
        let link = side.2.link();
        let listener = side.1.listen(local, 2).unwrap();

        input_plain(&mut side, 10, &syn_frame_v4(peer1, local, 1000)).unwrap();
        let (att1, pkt1) = poll_reserved(&mut side.1, 10).unwrap();
        assert!(pkt1.connection.is_none());
        let ctx1 = side.0.egress_context(&mut side.1, att1).unwrap();
        assert_eq!(side.0.resolve_neighbor(ctx1, Owner::Stateless, 10), Ok(NeighborHop::Held));
        assert_eq!(side.0.ipv4_neighbor(link, peer1_4), Some((ArpState::Incomplete, None)));

        assert!(side.1.abandon_transmit(att1).unwrap());
        side.1.close_listener(listener).unwrap();
        side.0.collect(&side.1).unwrap();

        assert_eq!(side.0.ipv4_neighbor(link, peer1_4), None);
        assert!(!side.0.has_transport_neighbor_holds);
        assert_eq!(side.0.next_neighbor_deadline(), None);
        for step in 0..=5 {
            assert!(arp_out(&mut side.0, link, 10 + step * SECOND).is_none());
        }
        side.0.service_neighbors(10 + 10 * SECOND);
        assert_eq!(side.0.arp_counters().resolution_failures, 0);
        assert_eq!(side.0.arp_counters().requests_sent, 0);
        assert_eq!(side.0.neighbor_wake(), None);

        // Peer 2 immediately resolves under 1-entry / 1-held ARP capacity.
        let _listener2 = side.1.listen(local, 2).unwrap();
        let now = 20 * SECOND;
        input_plain(&mut side, now, &syn_frame_v4(peer2, local, 2000)).unwrap();
        let (att2, _) = poll_reserved(&mut side.1, now).unwrap();
        let ctx2 = side.0.egress_context(&mut side.1, att2).unwrap();
        assert_eq!(side.0.resolve_neighbor(ctx2, Owner::Stateless, now), Ok(NeighborHop::Held));
        let (_, _, tok) = arp_out(&mut side.0, link, now).unwrap();
        side.0.complete_neighbor_output(tok, BackendOutcome::Submitted, now).unwrap();
        let reply = arp_body(Arp {
            operation: Operation::Reply,
            sender_mac: PEER2_MAC,
            sender_ip: peer2_4,
            target_mac: OWN_MAC,
            target_ip: local4,
        });
        side.0.receive_arp(side.2, now + 10, &reply).unwrap();
        assert_eq!(
            side.0.neighbor_wake(),
            Some(NeighborWake::Retry { owner: Owner::Stateless, attempt: att2 })
        );
        assert_eq!(
            side.0.resolve_neighbor(ctx2, Owner::Stateless, now + 20),
            Ok(NeighborHop::Resolved(PEER2_MAC))
        );
    }

    #[test]
    fn abandoned_connected_attempt_cleans_hold_without_reclaim_and_shared_entry_survives() {
        let cfg = cookie_cfg();
        let local: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let peer: SocketAddr = "[2001:db8::10]:40001".parse().unwrap();
        let IpAddr::V6(peer6) = peer.ip() else { unreachable!() };

        // Shared Incomplete entry: stateless SYN-ACK + live TCP SYN for the same peer.
        let nlim = NeighborLimits { entries: 1, pending_packets: 2, addresses: 1, answers: 1 };
        let mut side = on_link_v6_side(local, nlim, &cfg);
        let link = side.2.link();
        let listener = side.1.listen(local, 2).unwrap();

        input_plain(&mut side, 10, &syn_frame_v6(peer, local, 1000)).unwrap();
        let (att_s, _) = poll_reserved(&mut side.1, 10).unwrap();
        let ctx_s = side.0.egress_context(&mut side.1, att_s).unwrap();
        assert_eq!(side.0.resolve_neighbor(ctx_s, Owner::Stateless, 10), Ok(NeighborHop::Held));

        let cid = side
            .1
            .connect_with_path_provider(
                10,
                SocketAddr::new(local.ip(), 50000),
                peer,
                open_opts(&cfg),
                &mut side.0,
            )
            .unwrap();
        let (att_c, _) = poll_reserved(&mut side.1, 10).unwrap();
        let ctx_c = side.0.egress_context(&mut side.1, att_c).unwrap();
        assert_eq!(side.0.resolve_neighbor(ctx_c, Owner::Tcp(cid), 10), Ok(NeighborHop::Held));

        // Abandon stateless SYN-ACK only: Incomplete entry stays alive for live TCP SYN.
        assert!(side.1.abandon_transmit(att_s).unwrap());
        side.1.close_listener(listener).unwrap();
        side.0.collect(&side.1).unwrap();
        assert_eq!(side.0.neighbor(link, peer6).map(|n| n.0), Some(NeighborState::Incomplete));
        assert!(side.0.has_transport_neighbor_holds);
        assert!(nd_out(&mut side.0, link, 10).is_some());

        // Now abandon connected TCP attempt WITHOUT reclaiming the connection (reclaimed unchanged, lease_count == 0).
        assert_eq!(side.0.lease_count(), 0);
        let reclaimed_before = side.1.reclaimed();
        assert!(side.1.abandon_transmit(att_c).unwrap());
        assert_eq!(side.1.reclaimed(), reclaimed_before);
        side.0.collect(&side.1).unwrap();
        assert_eq!(side.0.neighbor(link, peer6), None);
        assert!(!side.0.has_transport_neighbor_holds);
        assert!(nd_out(&mut side.0, link, 10).is_none());
    }
}
