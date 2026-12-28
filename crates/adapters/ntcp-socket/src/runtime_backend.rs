// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use ntcp_io::{
    ClockDomain, PacketTimestamp, PacketTimestamps, ReceivedPacket, TimestampPoint,
    TimestampSource, TimestampUnit,
};
use ntcp_io_af_packet::{AfPacket, TimestampConfig};
use std::{
    ffi::CString,
    os::fd::{AsFd, AsRawFd},
};

#[derive(Debug, Default)]
pub(super) struct Ipv4Clock {
    utc: ntcp_clock::UtcClock,
    #[cfg(test)]
    pub(super) acquisitions: usize,
}
impl Ipv4Clock {
    fn sample(&mut self, now: u64) -> Option<ntcp::Ipv4Timestamp> {
        #[cfg(test)]
        { self.acquisitions += 1; }
        ntcp::Ipv4Timestamp::from_wire(self.utc.sample(now / 1000).value).ok()
    }
}
pub(super) struct Recording<'a> {
    pub(super) clock: &'a mut Ipv4Clock,
    pub(super) now: u64,
}
impl ntcp::Ipv4TimestampProvider for Recording<'_> {
    fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> {
        self.clock.sample(self.now)
    }
}

fn device_clock() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub(super) struct Port {
    pub(super) address: IpAddr,
    pub(super) subnet: (IpAddr, u8),
    pub(super) index: u32,
    pub(super) ingress: Option<ntcp_host::IngressContext>,
    pub(super) ethernet: Option<EthernetBackend>,
    pub(super) tun: Option<Tun>,
    pub(super) mtu_refresh: Option<output::MtuRefresh>,
    pub(super) resolution: Resolution,
    pub(super) gateways: Vec<(ntcp_host::path::IpPrefix, IpAddr)>,
    memberships: Option<std::os::fd::OwnedFd>,
}
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Resolution {
    Fixed,
    Discovery,
    Static(Vec<(IpAddr, [u8; 6])>),
}
impl Port {
    pub(super) fn new(address: IpAddr, subnet: (IpAddr, u8), tun: Option<Tun>) -> Self {
        Self {
            address, subnet, index: 0, ingress: None, ethernet: None, tun,
            mtu_refresh: None, resolution: Resolution::Fixed, gateways: Vec::new(), memberships: None,
        }
    }
    fn ethernet(address: IpAddr, subnet: (IpAddr, u8), backend: EthernetBackend) -> Self {
        Self { ethernet: Some(backend), ..Self::new(address, subnet, None) }
    }
    fn resolving(
        mut self,
        gateways: &[(ntcp_host::path::IpPrefix, IpAddr)],
        neighbors: &[(IpAddr, [u8; 6])],
    ) -> Result<Self> {
        if self.ethernet.as_ref().is_some_and(|b| b.next_hop.is_some()) {
            if !gateways.is_empty() || !neighbors.is_empty() { return Err(EINVAL); }
            return Ok(self);
        }
        self.gateways.try_reserve_exact(gateways.len()).map_err(|_| ENOMEM)?;
        self.gateways.extend_from_slice(gateways);
        self.resolution = if self.address.is_ipv6() {
            if !neighbors.is_empty() { return Err(EINVAL); }
            Resolution::Discovery
        } else {
            let mut table = Vec::new();
            table.try_reserve_exact(neighbors.len()).map_err(|_| ENOMEM)?;
            table.extend_from_slice(neighbors);
            Resolution::Static(table)
        };
        Ok(self)
    }
    pub(super) fn static_neighbor(&self, next_hop: IpAddr) -> Option<[u8; 6]> {
        match &self.resolution {
            Resolution::Static(t) => t.iter().find(|(a, _)| *a == next_hop).map(|&(_, mac)| mac),
            _ => None,
        }
    }
    pub(super) fn zone(&self) -> Option<address_policy::Zone> {
        Some(address_policy::Zone { index: self.index, link: self.ingress?.link() })
    }
    pub(super) fn link(&self) -> Option<ntcp_host::path::LinkId> {
        Some(self.ingress?.link())
    }
    fn source(&self) -> Result<ntcp_host::path::ScopedAddress> {
        let zone = crate::ip::link_local(self.address).then(|| self.link()).flatten();
        ntcp_host::path::ScopedAddress::new(self.address, zone).map_err(|e| host_error(e.into()))
    }
    pub(super) fn frame_header(&self, frame: &mut [u8], destination: Option<[u8; 6]>) {
        if let Some(backend) = &self.ethernet {
            backend.frame_header(frame, self.address, destination);
        }
    }
    fn io(&self) -> Option<&dyn PacketIo> {
        self.ethernet.as_ref().map(|b| &*b.io).or_else(|| self.tun.as_ref().map(|t| t as &dyn PacketIo))
    }
    pub(super) fn io_mut(&mut self) -> Option<&mut dyn PacketIo> {
        if let Some(b) = &mut self.ethernet { Some(&mut *b.io) }
        else { self.tun.as_mut().map(|t| t as &mut dyn PacketIo) }
    }
}
pub(super) const FORWARDER: ntcp_host::path::ForwarderId = ntcp_host::path::ForwarderId(1);

pub(super) struct EthernetBackend {
    pub(super) io: Box<dyn PacketIo>,
    pub(super) local: [u8; 6],
    pub(super) next_hop: Option<[u8; 6]>,
    next_cookie: u64,
    pending: Vec<(u64, ntcp::TxTimestampToken, bool, bool)>,
    cancelled: Vec<(ntcp::TxTimestampToken, bool, bool)>,
}
impl EthernetBackend {
    pub(super) fn frame_header(&self, frame: &mut [u8], family: IpAddr, destination: Option<[u8; 6]>) {
        frame[..6].copy_from_slice(&destination.or(self.next_hop).unwrap_or_default());
        frame[6..12].copy_from_slice(&self.local);
        frame[12..14].copy_from_slice(&crate::ip::ether_type(family).to_be_bytes());
    }
    pub(super) fn new(io: Box<dyn PacketIo>, local: [u8; 6], next_hop: Option<[u8; 6]>) -> Self {
        Self {
            io, local, next_hop, next_cookie: 1,
            pending: Vec::with_capacity(timestamps::PHASES),
            cancelled: Vec::with_capacity(timestamps::PHASES + 1),
        }
    }
}
impl Drop for EthernetBackend {
    fn drop(&mut self) {
        for (cookie, _, _, _) in self.pending.drain(..) {
            let _ = self.io.cancel_tx_timestamp(cookie);
        }
    }
}
fn core_stamp(stamp: PacketTimestamp) -> Option<ntcp::RxTimestamp> {
    let clock = match (stamp.clock.domain, stamp.clock.unit) {
        (ClockDomain::Realtime, TimestampUnit::Nanoseconds) => ntcp::TimestampClock::RealtimeNanoseconds,
        (ClockDomain::Device(identity), TimestampUnit::Nanoseconds) => {
            ntcp::TimestampClock::DeviceTicks { identity, units_per_second: Some(1_000_000_000) }
        }
        (ClockDomain::Device(identity), TimestampUnit::RawTicks { .. }) => {
            ntcp::TimestampClock::DeviceTicks { identity, units_per_second: None }
        }
        _ => return None,
    };
    Some(ntcp::RxTimestamp { value: stamp.value, clock })
}
pub(super) fn core_stamps(stamps: PacketTimestamps) -> ntcp::RxPacketTimestamps {
    ntcp::RxPacketTimestamps {
        software: stamps.software.and_then(core_stamp),
        hardware: stamps.hardware.and_then(core_stamp),
    }
}
pub(super) enum BackendReceive<'a> {
    Packet {
        port: usize,
        bytes: &'a [u8],
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
        link_multicast: bool,
    },
    Skipped,
    Empty,
}
fn io_geometry(io: &dyn PacketIo, local: IpAddr, cap_zero_copy: bool) -> Result<(u32, usize, usize)> {
    let minimum = if local.is_ipv4() { 68 } else { 1280 };
    let mtu = io.local_ip_mtu().map_err(|e| e.raw_os_error().unwrap_or(EIO))?.ok_or(EOPNOTSUPP)?;
    if mtu < minimum { return Err(EINVAL); }
    let overhead = if io.layer() == ntcp_io::PacketLayer::Ethernet { 14 } else { 0 };
    let mut packet_capacity = io.max_packet_len().unwrap_or(65535 + overhead);
    if cap_zero_copy && let Some(caps) = io.zero_copy_capabilities() {
        packet_capacity = packet_capacity.min(caps.max_packet_len);
    }
    let ip_capacity = packet_capacity.checked_sub(overhead).ok_or(EINVAL)?.min(65535);
    Ok((mtu, overhead, ip_capacity))
}

#[cfg(test)]
pub(super) fn backend_config(config: EndpointConfig, io: &dyn PacketIo) -> Result<EndpointConfig> {
    backend_config_family(config, io, Ipv4Addr::UNSPECIFIED.into())
}
pub(super) fn backend_config_family(
    mut config: EndpointConfig,
    io: &dyn PacketIo,
    local: IpAddr,
) -> Result<EndpointConfig> {
    let (header, minimum) = (crate::ip::header_len(local), if local.is_ipv4() { 68 } else { 1280 });
    let (mtu, _, ip_capacity) = io_geometry(io, local, true)?;
    if ip_capacity < minimum as usize { return Err(EINVAL); }
    config.connection.send_ip_payload_limit =
        config.connection.send_ip_payload_limit.min((ip_capacity - header) as u16);
    let mut policy = config.connection.pmtud.unwrap_or(ntcp::PmtudConfig::new(mtu));
    policy.first_hop_mtu = mtu;
    config.connection.pmtud = Some(policy);
    config.validate().map_err(engine)?;
    Ok(config)
}

fn reassembly(max_ip_packet: usize) -> ntcp_host::ReassemblyLimits {
    let (ipv4_datagram, ipv6_datagram) = (max_ip_packet.clamp(576, 65535), max_ip_packet.clamp(1500, 65575));
    let mut reassembly = ntcp_host::ReassemblyLimits {
        assemblies: BUDGET, fragments: ipv6_datagram.div_ceil(8), buffered_bytes: 0,
        ipv4_datagram, ipv6_datagram, ipv4_timeout_seconds: 60,
    };
    reassembly.buffered_bytes = reassembly
        .datagram_charge(ipv6_datagram, true)
        .max(reassembly.datagram_charge(ipv4_datagram, false));
    reassembly
}

fn native_datagrams(ipv4: bool, largest: usize, connections: usize) -> ntcp_host::DatagramLimits {
    let room = if ipv4 { 68 - 20 } else { 1280 - 48 };
    let lifetime = ntcp_host::DEFAULT_LIFETIME_SECONDS;
    ntcp_host::DatagramLimits {
        max_fragments: largest.div_ceil(room & !7),
        identifiers: ntcp_host::IdentifierLimits {
            lifetime_seconds: lifetime,
            ipv4_tuples: if ipv4 { connections + BUDGET } else { 0 },
            ipv6_leases: if ipv4 { 0 } else { BUDGET * lifetime as usize },
        },
        adjunct: ntcp_host::AdjunctLimits { paths: BUDGET, ..Default::default() },
        ..Default::default()
    }
}

pub(super) fn interface_index(name: &str) -> Result<u32> {
    let name = CString::new(name).map_err(|_| EINVAL)?;
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(errno()),
        index => Ok(index),
    }
}

fn open_af_packet(name: &str, local: IpAddr, aggregation: bool) -> Result<(AfPacket, [u8; 6], u32)> {
    let index = interface_index(name)?;
    let name = CString::new(name).map_err(|_| EINVAL)?;
    let mut io = AfPacket::bind(index, crate::ip::ether_type(local))
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
    if aggregation {
        io.enable_receive_aggregation().map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
    }
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.as_bytes_with_nul().len() > req.ifr_name.len() { return Err(EINVAL); }
    for (out, &b) in req.ifr_name.iter_mut().zip(name.as_bytes_with_nul()) { *out = b as _; }
    if unsafe { libc::ioctl(io.as_fd().as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut req) } < 0 {
        return Err(errno());
    }
    let mut hardware = [0; 6];
    for (b, v) in hardware.iter_mut().zip(unsafe { req.ifr_ifru.ifru_hwaddr.sa_data }) { *b = v as u8; }
    io.enable_timestamps(TimestampConfig {
        rx_software: true, rx_hardware: true, tx_software: true, tx_hardware: true,
        device_clock: Some(device_clock()), tx_completion_capacity: timestamps::PHASES,
    })
    .map_err(|e| e.raw_os_error().unwrap_or(EOPNOTSUPP))?;
    Ok((io, hardware, index))
}

fn join_groups(io: &AfPacket, index: u32, address: std::net::Ipv6Addr) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let groups = [ntcp_ethernet::IPV6_ALL_NODES, ntcp_ethernet::solicited_node(address)];
    for group in groups {
        let mac = ntcp_ethernet::ipv6_multicast_mac(group).ok_or(EINVAL)?;
        let mut req: libc::packet_mreq = unsafe { std::mem::zeroed() };
        (req.mr_ifindex, req.mr_type, req.mr_alen) = (index as i32, libc::PACKET_MR_MULTICAST as u16, 6);
        req.mr_address[..6].copy_from_slice(&mac);
        if unsafe {
            libc::setsockopt(
                io.as_fd().as_raw_fd(), libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP,
                (&raw const req).cast(), std::mem::size_of_val(&req) as libc::socklen_t,
            )
        } < 0 {
            return Err(errno());
        }
    }
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 { return Err(errno()); }
    let socket = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    for group in groups {
        let req = libc::ipv6_mreq {
            ipv6mr_multiaddr: libc::in6_addr { s6_addr: group.octets() },
            ipv6mr_interface: index,
        };
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP,
                (&raw const req).cast(), std::mem::size_of_val(&req) as libc::socklen_t,
            )
        } < 0
            && !(group == ntcp_ethernet::IPV6_ALL_NODES && errno() == libc::EADDRINUSE)
        {
            return Err(errno());
        }
    }
    Ok(socket)
}

/// The same port sizes must govern admission and allocation, even if the MTU changes in between.
struct BackendBuffers {
    links: Vec<(u32, usize, usize)>,
    reassembly: ntcp_host::ReassemblyLimits,
    largest: usize,
    completed: usize,
    icmp: ntcp_host::IcmpOutputLimits,
    icmp_packet: usize,
    icmp_wire: usize,
    slots: egress::SlotSizes,
    zero_copy: Option<ntcp_io::ZeroCopyCapabilities>,
}

impl Owner {
    #[cfg(test)]
    pub(super) fn mock_owner(
        config: &SocketConfig,
        state: std::sync::Arc<std::sync::Mutex<crate::test_support::MockIoState>>,
        local_mac: [u8; 6],
        next_hop_mac: [u8; 6],
        secret: [u8; 32],
    ) -> Result<Self> {
        let local = config.io.address;
        let prefix = config.io.prefix.unwrap_or(if local.is_ipv6() { 64 } else { 24 });
        let io = crate::test_support::MockIo(state.clone());
        let tcp = backend_config_family(config.tcp.clone(), &io, local)?;
        let backend = EthernetBackend::new(Box::new(io), local_mac, Some(next_hop_mac));
        let mut ports = Vec::new();
        ports.try_reserve_exact(1).map_err(|_| ENOMEM)?;
        ports.push(Port::ethernet(local, (local, prefix), backend));
        let mut owner = Self::with_ports(ports, secret, tcp)?;
        owner.attach_backend_host(1)?;
        owner.enable_egress(config.io.egress_capacity, config.io.gso)?;
        owner.initialize_socket_config(config)?;
        owner.mock_io = Some(state);
        owner.test_now = Some(1000);
        Ok(owner)
    }
    fn backend_buffers(&self, has_srh: bool) -> Result<BackendBuffers> {
        let mut links = Vec::new();
        links.try_reserve_exact(self.ports.len()).map_err(|_| ENOMEM)?;
        for i in 0..self.ports.len() {
            let geom = if let Some(io) = self.port_io(i) {
                io_geometry(io, self.local, false)?
            } else {
                #[cfg(test)]
                {
                    let min_mtu = if self.local.is_ipv4() { 68 } else { 1280 };
                    let mtu = self.defaults.connection.pmtud.map_or_else(
                        || {
                            (u32::from(self.defaults.connection.send_ip_payload_limit)
                                + crate::ip::header_len(self.local) as u32)
                                .clamp(min_mtu, 65535)
                        },
                        |p| p.first_hop_mtu,
                    );
                    if mtu < min_mtu { return Err(EINVAL); }
                    (mtu, 14, 65535)
                }
                #[cfg(not(test))]
                { return Err(EOPNOTSUPP); }
            };
            links.push(geom);
        }
        let mtu = links.iter().map(|l| l.0).max().ok_or(EINVAL)?;
        let overhead = links.iter().map(|l| l.1).max().ok_or(EINVAL)?;
        let max_ip_packet = links.iter().map(|l| l.2).max().ok_or(EINVAL)?;
        let reassembly = reassembly(max_ip_packet);
        let largest = if self.local.is_ipv4() { reassembly.ipv4_datagram - 20 } else { reassembly.ipv6_datagram - 40 };
        let icmp = ntcp_host::IcmpOutputLimits {
            messages: BUDGET,
            message_bytes: largest.max(ntcp_icmp::ICMPV6_ERROR_LIMIT),
            hop_limit: self.defaults.hop_limit,
        };
        let completed = reassembly.datagram_capacity(self.local.is_ipv6()).unwrap_or(0).max(max_ip_packet);
        // Only port zero installs segment routes. Its ordinary frame may exceed its zero-copy limit.
        let srh = has_srh.then(|| links[0].1 + links[0].2);
        let slots = egress::SlotSizes::new(self.packet_capacity(), completed, srh);
        Ok(BackendBuffers {
            links, reassembly, largest, icmp, completed, slots,
            icmp_packet: icmp.message_bytes + crate::ip::header_len(self.local) + mtu as usize,
            icmp_wire: overhead + max_ip_packet.max(60),
            zero_copy: self.zero_copy(),
        })
    }
    #[cfg(test)]
    pub(super) fn attach_backend_host(&mut self, interface: u64) -> Result<()> {
        self.attach_backend_host_with(interface, None, &self.backend_buffers(!self.segment_routes.is_empty())?)
    }
    fn attach_backend_host_with(
        &mut self,
        interface: u64,
        previous: Option<ntcp_host::IdentifierAllocator>,
        buffers: &BackendBuffers,
    ) -> Result<()> {
        if self.host.is_some() { return Err(EINVAL); }
        self.ports.first_mut().ok_or(EINVAL)?.index = u32::try_from(interface).map_err(|_| EINVAL)?;
        let (mut identity, mut lookup_key) = ([0; 8], [0; 16]);
        ports::fill(&mut identity)?;
        ports::fill(&mut lookup_key)?;
        use ntcp_host::{Forwarding, Ipv4Receive, Ipv6Receive, ReceiveCapabilities, path};
        let routes = (0..self.ports.len()).map(|i| self.port_route_count(i)).sum();
        let ports = self.ports.len();
        let (paths, limits) = ntcp_host::managed_limits(&self.defaults, ports, ports, ports, routes, 1)
            .map_err(host_error)?;
        let (paths, mut limits) = ntcp_host::managed_icmp_output_limits(paths, limits, buffers.icmp).map_err(host_error)?;
        limits.reassembly = buffers.reassembly;
        let discovery = self.ports.iter().filter(|p| p.resolution == Resolution::Discovery);
        let gateways: usize = discovery.clone().map(|p| p.gateways.len()).sum();
        let nd_ports = discovery.count();
        if nd_ports != 0 {
            limits.neighbors = ntcp_host::NeighborLimits {
                entries: self.defaults.max_connections.saturating_add(gateways).saturating_add(BUDGET),
                pending_packets: self.defaults.max_connections.saturating_add(1).saturating_add(BUDGET),
                addresses: nd_ports,
                answers: BUDGET,
            };
        }
        limits.datagrams = native_datagrams(self.local.is_ipv4(), buffers.largest, self.defaults.max_connections);
        let mut host = ntcp_host::Host::new(
            path::ContextId::new(u64::from_ne_bytes(identity)),
            paths, limits, self.endpoint.caller_timebase(), lookup_key,
        )
        .map_err(host_error)?;
        host.allow_icmp(0);
        host.set_entropy(Box::new(|b: &mut [u8]| ports::fill(b).map_err(|_| ntcp_host::EntropyError)));
        host.start_identifiers(match previous {
            Some(a) => ntcp_host::Continuity::Transfer(a),
            None => ntcp_host::Continuity::Fresh,
        })
        .map_err(host_error)?;
        for (i, &(mtu, _, max_ip_packet)) in buffers.links.iter().enumerate() {
            let receive = ReceiveCapabilities {
                max_ip_packet,
                ipv4: if self.local.is_ipv4() {
                    Ipv4Receive::Enabled { interpretation: true, source_routes: false }
                } else {
                    Ipv4Receive::Disabled
                },
                ipv6: if self.local.is_ipv6() { Ipv6Receive::Extensions } else { Ipv6Receive::Disabled },
                gro: true,
            };
            let interface = path::InterfaceKey(u64::from(self.ports[i].index));
            let port = &self.ports[i];
            let ingress = match (&port.resolution, &port.ethernet) {
                (Resolution::Discovery, Some(b)) => host.register_neighbor_port(interface, mtu, receive, ntcp_host::NdPort::new(b.local)),
                (Resolution::Fixed, _) => host.register_link(interface, mtu, receive, Forwarding::Forwarder(FORWARDER)),
                _ => host.register_link(interface, mtu, receive, Forwarding::IpNextHop),
            }
            .map_err(host_error)?;
            self.ports[i].ingress = Some(ingress);
            if let (IpAddr::V4(net), prefix) = self.ports[i].subnet
                && let Some(network) = crate::ip::network(IpAddr::V4(net), prefix)
                && let Ok(subnet) = path::IpPrefix::new(network, prefix)
            {
                host.set_link_ipv4_subnet(ingress.link(), subnet).map_err(host_error)?;
            }
            match (self.ports[i].resolution == Resolution::Discovery, self.ports[i].address) {
                (true, IpAddr::V6(address)) => {
                    host.add_neighbor_address(ingress.link(), address).map_err(host_error)?;
                    host.neighbor_membership_ready(ingress.link(), address, self.clock()?).map_err(host_error)?;
                }
                _ => { host.register_source(self.ports[i].source()?, ingress.link()).map_err(host_error)?; }
            }
            for (route, segments) in self.port_routes(i, ingress.link())? {
                match segments {
                    Some(s) => host.add_segment_route(route, s),
                    None => host.add_route(route),
                }
                .map_err(host_error)?;
            }
        }
        host.attach(&mut self.endpoint).map_err(host_error)?;
        let storage = |len: usize| -> Result<Vec<u8>> {
            let mut b = Vec::new();
            b.try_reserve_exact(len).map_err(|_| ENOMEM)?;
            b.resize(len, 0);
            Ok(b)
        };
        self.completed = storage(buffers.completed)?;
        self.icmp_packet = storage(buffers.icmp_packet)?;
        self.icmp_wire = storage(buffers.icmp_wire)?;
        self.host = Some(host);
        Ok(())
    }
    fn port_route_count(&self, i: usize) -> usize {
        let port = &self.ports[i];
        if i == 0 && port.resolution == Resolution::Fixed {
            return 1 + self.segment_routes.len();
        }
        usize::from(!crate::ip::link_local(port.address)) + usize::from(port.address.is_ipv6()) + port.gateways.len()
    }
    pub(super) fn port_io(&self, i: usize) -> Option<&dyn PacketIo> {
        self.ports[i].io()
    }
    fn port_routes(
        &self,
        i: usize,
        link: ntcp_host::path::LinkId,
    ) -> Result<Vec<(ntcp_host::path::Route, Option<&[std::net::Ipv6Addr]>)>> {
        use ntcp_host::path::{IpPrefix, NextHop, Route};
        let port = &self.ports[i];
        let prefix = |net: IpAddr, len: u8| IpPrefix::new(net, len).map_err(|e| host_error(e.into()));
        let route = |destination: IpPrefix, next_hop: NextHop| Route {
            destination, source: None, dscp: None, link, next_hop, metric: 0,
        };
        let forwarder = NextHop::Forwarder(FORWARDER);
        let direct = match port.resolution { Resolution::Fixed => forwarder, _ => NextHop::OnLink };
        let mut routes = Vec::new();
        routes.try_reserve_exact(self.port_route_count(i)).map_err(|_| ENOMEM)?;
        if i == 0 && port.resolution == Resolution::Fixed {
            let any = if self.local.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED) };
            routes.push((route(prefix(any, 0)?, forwarder), None));
            for sr in &self.segment_routes {
                routes.push((route(sr.destination, forwarder), Some(&sr.segments[..])));
            }
            return Ok(routes);
        }
        let (network, length) = port.subnet;
        let link_local = prefix(IpAddr::V6(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 64)?;
        if !crate::ip::link_local(port.address) {
            let network = crate::ip::network(network, length).ok_or(EINVAL)?;
            routes.push((route(prefix(network, length)?, direct), None));
        }
        if port.address.is_ipv6() {
            routes.push((route(link_local, direct), None));
        }
        for &(destination, next_hop) in &port.gateways {
            let zone = crate::ip::link_local(next_hop).then_some(link);
            let nh = ntcp_host::path::ScopedAddress::new(next_hop, zone).map_err(|e| host_error(e.into()))?;
            routes.push((route(destination, NextHop::Gateway(nh)), None));
        }
        Ok(routes)
    }
    #[cfg(test)]
    fn fixed_stores(&self, capacity: usize, buffers: &BackendBuffers) -> Result<usize> {
        self.stores_with_chunks(capacity, buffers, self.endpoint.tx_store().kept_bytes())
    }
    /// Octets that the owner allocates for packets, however few its connections hold: `capacity` slots to send from
    /// and as many to receive into, fragments, three whole datagrams, the empty ICMP queue, an ICMP message
    /// and its frame, a buffer for copies, the private pipe used by `splice` and the most the transmit source
    /// can keep for reuse. The three datagram buffers are allocated at startup. Fragments take storage as they
    /// arrive and the source keeps chunks only after use.
    fn stores_with_chunks(&self, capacity: usize, buffers: &BackendBuffers, kept: usize) -> Result<usize> {
        let BackendBuffers { reassembly, slots, completed, icmp_packet, icmp_wire, .. } = *buffers;
        // Host assembles a datagram in one buffer and hands it over in another. Both fit either family.
        let whole = reassembly.datagram_capacity(false).max(reassembly.datagram_capacity(true)).unwrap_or(0);
        slots.tx.checked_add(slots.rx)
            .and_then(|pair| capacity.checked_mul(pair))
            .and_then(|slots| slots.checked_add(kept))
            .and_then(|bytes| bytes.checked_add(reassembly.buffered_bytes + 2 * whole + completed))
            .and_then(|bytes| bytes.checked_add(buffers.icmp.queue_bytes() + icmp_packet + icmp_wire))
            .and_then(|bytes| bytes.checked_add(COPY_BYTES + file_transfer::STAGING_BYTES))
            .ok_or(EINVAL)
    }
    /// Refuses a limit that has no room for `stores`, `capacity` packets on their way out, the Fast Open key and one
    /// connection, and says so.
    fn check_limit(&self, stores: usize, capacity: usize, buffers: &BackendBuffers) -> Result<()> {
        let (tcp, limit) = (&self.defaults, self.defaults.max_buffer_bytes);
        let shared = buffers.zero_copy.map_or(0, |caps| caps.max_payload_segments * size_of::<ntcp_io::Payload>());
        let needed = (|| {
            let connection = tcp.connection_charge(0, 0)?.checked_add(tcp.connection_reserve(0))?;
            let output = tcp.output_reservations_charge(capacity, 0, None)?.checked_add(capacity.checked_mul(shared)?)?;
            stores
                .checked_add(self.endpoint.buffer_bytes() + Endpoint::FAST_OPEN_KEY_BYTES)?
                .checked_add(output)?
                .checked_add(EndpointConfig::network_reserve())?
                .checked_add(connection)
        })()
        .ok_or(EINVAL)?;
        if needed <= limit { return Ok(()); }
        crate::tell_stderr(&format!(
            "ntcp: tcp.mem: the limit is {limit} octets, but ntcp's own buffers and one connection need {needed}\n"
        ));
        Err(EINVAL)
    }
    pub(super) fn finish_backend(
        ports: Vec<Port>,
        config: &SocketConfig,
        tcp: EndpointConfig,
        interface: u64,
        kernel_mtu: bool,
    ) -> Result<Self> {
        let (mut owner, source) = Self::prepare_ports(ports, random_secret()?, tcp)?;
        let buffers = owner.backend_buffers(!config.segment_routes.is_empty())?;
        let capacity = config.io.egress_capacity;
        let kept = source.kept_bytes();
        let stores = owner.stores_with_chunks(capacity, &buffers, kept)?;
        // Report the whole minimum even if the source or the Fast Open key alone wouldn't fit.
        owner.check_limit(stores, capacity, &buffers)?;
        owner.endpoint.enable_tx_chunk_source(source).map_err(engine)?;
        if !owner.endpoint.charge_fixed(stores - kept) { return Err(ENOMEM); }
        owner.initialize_socket_config(config)?;
        owner.allocate_copy()?;
        owner.attach_backend_host_with(interface, None, &buffers)?;
        owner.enable_egress_with(capacity, config.io.gso, buffers.slots, buffers.zero_copy)?;
        if kernel_mtu { owner.enable_mtu_refresh()?; }
        owner.reservation_timeout_us = u64::from(config.io.output_reservation_timeout_ms) * 1000;
        Ok(owner)
    }
    #[cfg(test)]
    pub(super) fn external_backend(config: &SocketConfig, backend: crate::EthernetPacketIo) -> Result<Self> {
        let mut backends = Vec::new();
        backends.try_reserve_exact(1).map_err(|_| ENOMEM)?;
        backends.push(backend);
        Self::external_backends(config, backends)
    }
    pub(super) fn external_backends(
        config: &SocketConfig,
        backends: Vec<crate::EthernetPacketIo>,
    ) -> Result<Self> {
        if backends.len() != 1 + config.ports.len()
            || backends.iter().any(|b| b.io.layer() != ntcp_io::PacketLayer::Ethernet)
        {
            return Err(EINVAL);
        }
        let subnet = |local: IpAddr, prefix: Option<u8>| -> Result<(IpAddr, u8)> {
            let prefix = prefix.ok_or(EINVAL)?;
            let network = crate::ip::network(local, prefix).ok_or(EINVAL)?;
            if !unicast(local) || crate::ip::network_or_broadcast(local, prefix) { return Err(EADDRNOTAVAIL); }
            Ok((network, prefix))
        };
        let local = config.io.address;
        let tcp = backend_config_family(config.tcp.clone(), &*backends[0].io, local)?;
        let mut ports = Vec::new();
        ports.try_reserve_exact(backends.len()).map_err(|_| ENOMEM)?;
        for (i, backend) in backends.into_iter().enumerate() {
            let (address, prefix, gateways, neighbors) = match i.checked_sub(1) {
                None => (local, config.io.prefix, &config.io.gateways[..], &config.io.neighbors[..]),
                Some(j) => {
                    let p = &config.ports[j];
                    (p.address, p.prefix, &p.gateways[..], &p.neighbors[..])
                }
            };
            let mut port = Port::ethernet(
                address, subnet(address, prefix)?,
                EthernetBackend::new(backend.io, backend.local_mac, backend.next_hop_mac),
            )
            .resolving(gateways, neighbors)?;
            if i > 0 { port.index = u32::try_from(i + 1).map_err(|_| EINVAL)?; }
            ports.push(port);
        }
        Self::finish_backend(ports, config, tcp, 1, false)
    }

    pub(super) fn af_packet(config: &SocketConfig) -> Result<Self> {
        let local = config.io.address;
        let io_port = crate::PortConfig {
            name: String::new(), interface: config.io.interface.clone(), address: local,
            prefix: config.io.prefix, next_hop_mac: config.io.next_hop_mac,
            gateways: config.io.gateways.clone(), neighbors: config.io.neighbors.clone(),
        };
        let mut ports = Vec::new();
        ports.try_reserve_exact(1 + config.ports.len()).map_err(|_| ENOMEM)?;
        let (mut first, mut tcp) = (None, None);
        for port in core::iter::once(&io_port).chain(&config.ports) {
            let subnet = match port.next_hop_mac {
                Some(_) => super::port_context(&port.interface, port.address, port.prefix)?,
                None => {
                    let prefix = port.prefix.ok_or(EINVAL)?;
                    (crate::ip::network(port.address, prefix).ok_or(EINVAL)?, prefix)
                }
            };
            let (io, hardware, index) = open_af_packet(&port.interface, port.address, config.io.receive_aggregation)?;
            if tcp.is_none() { tcp = Some(backend_config_family(config.tcp.clone(), &io, local)?); }
            let memberships = match port.address {
                IpAddr::V6(address) if port.next_hop_mac.is_none() => Some(join_groups(&io, index, address)?),
                _ => None,
            };
            let mut extra = Port::ethernet(
                port.address, subnet, EthernetBackend::new(Box::new(io), hardware, port.next_hop_mac),
            )
            .resolving(&port.gateways, &port.neighbors)?;
            extra.memberships = memberships;
            if first.is_none() { first = Some(index); } else { extra.index = index; }
            ports.push(extra);
        }
        let (Some(index), Some(tcp)) = (first, tcp) else { return Err(EINVAL) };
        Self::finish_backend(ports, config, tcp, u64::from(index), true)
    }
    pub(super) fn receive_backend(&mut self, port: usize, out: &mut [u8]) -> std::io::Result<Option<ReceivedPacket>> {
        let is_eth = self.ports[port].ethernet.is_some();
        let software = !is_eth && self.software_rx_enabled();
        let packet = match self.ports[port].io_mut() {
            Some(io) => io.receive_with_metadata(out)?,
            None => None,
        };
        let Some(mut packet) = packet else { return Ok(None) };
        if !is_eth {
            packet.timestamps = PacketTimestamps {
                software: software.then(|| PacketTimestamp {
                    value: self.realtime_ns(),
                    source: TimestampSource::Software,
                    point: TimestampPoint::UserReceive,
                    clock: ntcp_io::ClockDescriptor { domain: ClockDomain::Realtime, unit: TimestampUnit::Nanoseconds },
                }),
                hardware: None,
            };
        }
        Ok(Some(packet))
    }
    pub(super) fn ethernet_ports(&self) -> bool {
        self.ports.first().is_some_and(|p| p.ethernet.is_some())
    }
    pub(super) fn link_offset(&self) -> usize { if self.ethernet_ports() { 14 } else { 0 } }
    pub(super) fn port_of(&self, link: ntcp_host::path::LinkId) -> Option<usize> {
        self.ports.iter().position(|p| p.link() == Some(link))
    }
    pub(super) fn packet_mark_supported(&self) -> bool {
        (0..self.ports.len()).all(|i| self.port_io(i).is_some_and(PacketIo::packet_mark_supported))
    }
    pub(super) fn set_backend_mark(&mut self, mark: u32) -> std::io::Result<()> {
        for i in 0..self.ports.len() {
            let res = if let Some(io) = self.ports[i].io_mut() {
                io.set_packet_mark(mark)
            } else if mark != 0 {
                Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
            } else {
                Ok(())
            };
            if let Err(e) = res {
                for prev in &mut self.ports[..i] {
                    if let Some(io) = prev.io_mut() { let _ = io.set_packet_mark(0); }
                }
                return Err(e);
            }
        }
        self.backend_mark_nonzero = mark != 0;
        Ok(())
    }
    pub(super) fn receive_batch(&mut self, input: &mut [u8]) -> std::io::Result<()> {
        if self.egress.is_some() { return self.receive_scheduled(input); }
        for _ in 0..BUDGET {
            match self.receive_ip_packet(input)? {
                BackendReceive::Packet { port, bytes, stamps, segment_size, link_multicast } => {
                    self.input_link(port, bytes, stamps, segment_size, link_multicast);
                }
                BackendReceive::Skipped => {}
                BackendReceive::Empty => break,
            }
        }
        Ok(())
    }
    pub(super) fn receive_ip_packet<'a>(&mut self, input: &'a mut [u8]) -> std::io::Result<BackendReceive<'a>> {
        let ports = self.ports.len();
        let mut found = None;
        for turn in 0..ports {
            let port = (self.receive_cursor + turn) % ports;
            match self.receive_backend(port, input) {
                Ok(Some(r)) => { found = Some((port, Ok(r))); break; }
                Ok(None) => {}
                Err(e) => { found = Some((port, Err(e))); break; }
            }
        }
        let Some((port, result)) = found else { return Ok(BackendReceive::Empty) };
        self.receive_cursor = (port + 1) % ports;
        let received = match result {
            Ok(r) => r,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::InvalidData | std::io::ErrorKind::Unsupported) => {
                return Ok(BackendReceive::Skipped);
            }
            Err(e) => return Err(e),
        };
        let bytes = &input[..received.len];
        let (bytes, link_multicast) = if self.ports[port].ethernet.is_some() {
            let Ok(frame) = ntcp_ethernet::parse_ethernet_fragment(bytes) else {
                return Ok(BackendReceive::Skipped);
            };
            (frame.payload, frame.destination[0] & 1 != 0)
        } else {
            (bytes, false)
        };
        Ok(BackendReceive::Packet {
            port, bytes, stamps: core_stamps(received.timestamps),
            segment_size: received.tcp_segment_size, link_multicast,
        })
    }
    /// Take room before Host can queue replies, including its table of destinations on first use.
    /// Only the change in what Host holds stays charged. The error queue has its own count.
    #[cold]
    fn with_icmp_room<T>(&mut self, messages: usize, work: impl FnOnce(&mut Self) -> T) -> T {
        let before = self.host().icmp_memory();
        let (each, once) = self.host().icmp_growth();
        let messages = messages.min(self.endpoint.buffer_room().saturating_sub(once) / each);
        let taken = if messages == 0 { None } else { self.endpoint.take(messages * each + once) };
        if taken.is_some() { self.host.as_mut().unwrap().allow_icmp(messages); }
        let result = work(self);
        self.host.as_mut().unwrap().allow_icmp(0);
        self.endpoint.settle(taken.unwrap_or_default(), before, self.host().icmp_memory());
        result
    }
    pub(super) fn service_host_changes(&mut self, now: u64) {
        let service = |owner: &mut Self| {
            let _ = owner.host.as_mut().expect("host attached").service_changes(&mut owner.endpoint, now);
        };
        if self.host().reassembly_holds() {
            // Several incomplete datagrams can expire together.
            self.with_icmp_room(self.host().icmp_output_limit(), service);
        } else {
            service(self);
        }
    }
    //= https://www.rfc-editor.org/rfc/rfc1191#section-2
    //= reason=Native IPv4 input validates codec output then dispatches quoted tuple/sequence to endpoint policy; tests reject wrong checksum/tuple/window and observe bounded output after valid PTB.
    //# Upon receipt of such a message (henceforth called a "Datagram Too Big" message), the
    //# source host reduces its assumed PMTU for the path.
    #[cfg(test)]
    pub(super) fn input_ip(&mut self, bytes: &[u8], stamps: ntcp::RxPacketTimestamps) {
        self.input_ip_metadata(bytes, stamps, None);
    }
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= reason=Validated native IPv4 ICMP is correlated using its quoted outbound tuple and live sequence at Endpoint; soft errors stay nonterminal, PTB keeps its exact-sent PMTU validation.
    //# TCP implementations MUST act on an ICMP error message passed up from
    //# the IP layer, directing it to the connection that created the error
    //# (MUST-54).
    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.2
    //= reason=SourceQuench is discarded before time, connection, error-report or PMTU processing; packet admission only validates its framing.
    //# TCP implementations MUST silently discard any received ICMP Source
    //# Quench messages (MUST-55).
    pub(super) fn input_icmp(
        &mut self,
        datagram: ntcp_host::Processed,
    ) -> Option<ntcp_host::DeferredIcmp> {
        if self.unmapped_redirect(datagram) { return None; }
        let now = self.clock().ok()?;
        let dispatch = self.with_icmp_room(1, |owner| {
            owner.host.as_mut().expect("host attached").input_icmp_datagram(&mut owner.endpoint, now, datagram)
        });
        match dispatch {
            Ok(ntcp_host::IcmpDispatch::Deferred(deferred)) => Some(deferred),
            _ => None,
        }
    }
    fn unmapped_redirect(&self, datagram: ntcp_host::Processed) -> bool {
        let Ok(packet) = self.host().decode_datagram(datagram) else { return false };
        let (IpAddr::V4(_), Some(5), Some(gw)) = (packet.ip.source, packet.payload.first().copied(), packet.payload.get(4..8)) else {
            return false;
        };
        let gateway = IpAddr::V4(std::net::Ipv4Addr::new(gw[0], gw[1], gw[2], gw[3]));
        let link = datagram.context().link();
        self.ports.iter().any(|p| {
            p.link() == Some(link) && matches!(p.resolution, Resolution::Static(_)) && p.static_neighbor(gateway).is_none()
        })
    }
    #[cfg(test)]
    pub(super) fn input_ip_metadata(
        &mut self,
        bytes: &[u8],
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
    ) {
        self.input_link(0, bytes, stamps, segment_size, false);
    }
    pub(super) fn input_link(
        &mut self,
        port: usize,
        bytes: &[u8],
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
        link_multicast: bool,
    ) {
        let mut completed = std::mem::take(&mut self.completed);
        if let Some(d) = self.receive_or_deliver_tcp(port, bytes, link_multicast, &mut completed, stamps, segment_size) {
            self.input_datagram(d, stamps, segment_size);
        }
        self.completed = completed;
    }
    /// Plain TCP needs no room for an ICMP reply. Only a packet that has to wait for reserved output
    /// needs a processed envelope as well. As in `receive_processed`, enforce the physical port limit
    /// here even for a TCP aggregate. TCP checks its segment size below.
    pub(super) fn receive_or_deliver_tcp<'a>(
        &mut self,
        port: usize,
        bytes: &'a [u8],
        link_multicast: bool,
        out: &'a mut [u8],
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
    ) -> Option<ntcp_host::Processed<'a>> {
        let now = self.clock().ok()?;
        let ingress = self.ports.get(port)?.ingress?;
        let host = self.host.as_mut().expect("host attached");
        let plain = if let Some(tcp) = ntcp_ip::PlainTcp::parse(bytes) {
            host.admit_plain_tcp(&self.endpoint, ingress, now, tcp, Default::default()).ok()?;
            Some((tcp.ip(), tcp.traffic_class(), tcp.payload()))
        } else if let Some(tcp) = ntcp_ip6::PlainTcp6::parse(bytes) {
            host.admit_plain_tcp6(&self.endpoint, ingress, now, tcp, Default::default()).ok()?;
            Some((tcp.ip(), tcp.traffic_class(), tcp.payload()))
        } else {
            None
        };
        if let Some((ip, traffic_class, payload)) = plain
            && !self.tcp_owner(ingress.link(), ip, 6, payload).is_some_and(|id| self.endpoint.is_output_reserved(id))
        {
            let packet = ntcp_host::IngressPacket { ip, traffic_class, protocol: 6, options: Default::default(), payload };
            self.input_tcp(ingress, packet, stamps, segment_size);
            return None;
        }
        // Invalid headers, options and fragments can elicit a reply even when no datagram comes back.
        self.with_icmp_room(1, |owner| {
            let mut recording = Recording { clock: &mut owner.ipv4_clock, now };
            owner.host.as_mut().expect("host attached")
                .receive_processed(ingress, now, bytes, link_multicast, out, Some(&mut recording))
                .ok()
                .flatten()
        })
    }
    pub(super) fn input_datagram(
        &mut self,
        datagram: ntcp_host::Processed,
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
    ) {
        let ingress = datagram.context();
        let Ok(packet) = self.host().decode_datagram(datagram) else { return };
        if packet.protocol == if packet.ip.destination.is_ipv4() { 1 } else { 58 } {
            let _ = self.input_icmp(datagram);
            return;
        }
        self.input_tcp(ingress, packet, stamps, segment_size);
    }
    fn input_tcp(
        &mut self,
        ingress: ntcp_host::IngressContext,
        packet: ntcp_host::IngressPacket,
        stamps: ntcp::RxPacketTimestamps,
        segment_size: Option<core::num::NonZeroU16>,
    ) {
        if segment_size.is_some() && !self.host().receive_capabilities(ingress).is_ok_and(|c| c.gro) {
            return;
        }
        if packet.protocol == 6 && self.owns(packet.ip.destination)
            && let Ok(now) = self.clock()
        {
            let _ = self.input_segmented(
                now, ingress.link(), packet.ip, packet.traffic_class, packet.options,
                packet.payload, stamps, segment_size,
            );
        }
    }

    pub(super) fn poll_backend_timestamps(&mut self) -> std::io::Result<()> {
        for backend in self.ports.iter_mut().filter_map(|p| p.ethernet.as_mut()) {
            for _ in 0..BUDGET {
                let completion = match backend.io.poll_tx_timestamp() {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                        while !backend.pending.is_empty() { backend.cancel_oldest(&mut self.endpoint)?; }
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let Some(index) = backend.pending.iter().position(|p| p.0 == completion.cookie) else { continue };
                let entry = &mut backend.pending[index];
                let source = match completion.timestamp.source {
                    TimestampSource::Software => { entry.2 = false; ntcp::TxTimestampSource::Software }
                    TimestampSource::Hardware => { entry.3 = false; ntcp::TxTimestampSource::Hardware }
                };
                if let Some(stamp) = core_stamp(completion.timestamp) {
                    let _ = self.endpoint.report_tx_timestamp(entry.1, source, stamp.value, stamp.clock);
                } else {
                    let _ = self.endpoint.cancel_tx_timestamp(entry.1, source);
                }
                if !entry.2 && !entry.3 { backend.pending.remove(index); }
            }
        }
        self.drain_timestamps_if_active().map_err(std::io::Error::from_raw_os_error)?;
        self.cancel_unused_backend_timestamps();
        Ok(())
    }
    pub(super) fn cancel_unused_backend_timestamps(&mut self) {
        for port in 0..self.ports.len() {
            let Some(mut backend) = self.ports[port].ethernet.take() else { continue };
            backend.pending.retain(|&(cookie, token, sw, hw)| {
                let needed = self.backend_sources(token);
                if (needed.0 && sw) || (needed.1 && hw) {
                    true
                } else {
                    let _ = backend.io.cancel_tx_timestamp(cookie);
                    false
                }
            });
            self.ports[port].ethernet = Some(backend);
        }
    }
}

impl EthernetBackend {
    fn cancel_sources(endpoint: &mut Endpoint, token: ntcp::TxTimestampToken, sw: bool, hw: bool) {
        for (enabled, src) in [(sw, ntcp::TxTimestampSource::Software), (hw, ntcp::TxTimestampSource::Hardware)] {
            if enabled { let _ = endpoint.cancel_tx_timestamp(token, src); }
        }
    }
    fn cancel_oldest(&mut self, endpoint: &mut Endpoint) -> std::io::Result<()> {
        self.evict_oldest()?;
        self.finish_cancellations(endpoint);
        Ok(())
    }
    fn evict_oldest(&mut self) -> std::io::Result<()> {
        let (cookie, token, sw, hw) = self.pending[0];
        self.io.cancel_tx_timestamp(cookie)?;
        self.pending.remove(0);
        self.cancelled.push((token, sw, hw));
        Ok(())
    }
    pub(super) fn finish_cancellations(&mut self, endpoint: &mut Endpoint) {
        for (token, sw, hw) in self.cancelled.drain(..) {
            Self::cancel_sources(endpoint, token, sw, hw);
        }
    }
    pub(super) fn transmit_frame(
        &mut self,
        token: Option<ntcp::TxTimestampToken>,
        sources: (bool, bool),
        frame: &[u8],
    ) -> std::io::Result<TxOutcome> {
        let requested = usize::from(sources.0) + usize::from(sources.1);
        if requested == 0 { return self.io.transmit(frame); }
        let token = token.unwrap();
        let caps = self.io.timestamp_capabilities();
        let capacity = caps.tx_completion_capacity.min(timestamps::PHASES);
        if requested <= capacity
            && self.next_cookie != u64::MAX
            && (!sources.0 || caps.tx_software)
            && (!sources.1 || caps.tx_hardware)
        {
            while self.pending.iter().map(|p| usize::from(p.2) + usize::from(p.3)).sum::<usize>() + requested > capacity {
                self.evict_oldest().map_err(std::io::Error::other)?;
            }
            let cookie = self.next_cookie;
            match self.io.transmit_with_timestamp(
                frame,
                ntcp_io::TxTimestampRequest { cookie, software: sources.0, hardware: sources.1 },
            ) {
                Ok(outcome) => {
                    if outcome == TxOutcome::Submitted {
                        self.pending.push((cookie, token, sources.0, sources.1));
                        self.next_cookie += 1;
                    }
                    return Ok(outcome);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
                Err(e) => return Err(e),
            }
        }
        self.cancelled.push((token, sources.0, sources.1));
        self.io.transmit(frame)
    }
}

#[cfg(test)]
#[path = "runtime_backend_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "runtime_accept_tests.rs"]
mod accept_tests;

#[cfg(test)]
#[path = "runtime_shared_tests.rs"]
mod shared_tests;
