use crate::{EndpointConfig, Error, Result, fast_path::FAST_PATH_STORE_BYTES};
use ntcp_io::{PacketIo, PacketLayer};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
};

/// The largest packet that can be received, an IPv6 packet of 65,575 octets, in an Ethernet frame.
pub(crate) const RECEIVE_BYTES: usize = 65575 + 14;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Link {
    Ip,
    Ethernet { local_mac: [u8; 6], next_hop: EthernetNextHop },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthernetNextHop {
    /// Fixed next-hop MAC without ARP.
    Fixed([u8; 6]),
    /// IPv4 next hops resolved by ARP (on-link within `prefix_len`, else via `gateway`).
    Arp { prefix_len: u8, gateway: Option<Ipv4Addr> },
}

impl Link {
    pub(crate) fn offset(self) -> usize {
        if self == Self::Ip { 0 } else { 14 }
    }
}

#[derive(Clone, Debug)]
pub struct NetworkConfig {
    pub local_address: IpAddr,
    pub mtu: u32,
    pub tcp: EndpointConfig,
    pub link: Link,
    /// Ephemeral local port range for active opens (Linux `ip_local_port_range`).
    pub ephemeral_ports: RangeInclusive<u16>,
    pub tx_timestamp_phases: usize,
    /// Receive timestamp ranges kept per connection. Any but 0 turns the network's fast path off.
    pub rx_timestamp_ranges: usize,
    pub timestamp_clock_capacity: usize,
    /// Places for packets that wait because their connection's last frame does: the backend refused
    /// it, or the neighbour's address isn't known yet. `None` derives one per output owner. If all are
    /// taken, packets that wait for an address give theirs up. While all are taken by packets that
    /// wait for the backend, the network receives nothing. Once the backend has stood still for 4 ms
    /// it goes on, and drops what finds no place. Both count as `DropReason::SocketBacklog`.
    /// A packet is copied into its place. An aggregate (LRO) is longer: it keeps the frame it came in if
    /// the limit for buffer memory has room for that, and else is dropped and counted in the same way.
    /// While no frame waits, the number of places limits nothing: how many packets a drive takes in is
    /// up to `WorkBudget::receive`.
    pub retained_receive_packets: Option<usize>,
    /// Dynamic ARP entry limit for `EthernetNextHop::Arp`.
    pub neighbor_entries: usize,
    /// Static ARP entries (only valid with `EthernetNextHop::Arp`).
    pub static_neighbors: Vec<(Ipv4Addr, [u8; 6])>,
    /// Max concurrent fragmented datagrams under reassembly (64 default; 0 disables reassembly).
    pub reassembly_datagrams: usize,
    /// Max reference-held RX frames for zero-copy backends (`None` uses backend budget).
    pub rx_frame_budget: Option<usize>,
    /// Max queued originated ICMP replies/errors (64 default; 0 disables ICMP output).
    pub icmp_output_messages: usize,
    /// Token-bucket rate limits for originated ICMP errors (Linux 6.12 defaults).
    pub icmp_rate: crate::IcmpRateLimits,
}

impl NetworkConfig {
    pub(crate) fn rx_frame_charge(&self, io: &impl PacketIo) -> usize {
        let rx_truesize = io.rx_frame_truesize().unwrap_or(0) as usize;
        let mss = self.tcp.connection.advertised_mss.unwrap_or(self.tcp.connection.mss);
        let max_frame = rx_truesize
            .max(self.mtu as usize + self.link.offset())
            .max(usize::from(mss) + 86)
            .max(crate::fast_path::SMALL_RX_BYTES);
        max_frame + ntcp::FAST_PATH_RX_ENTRY_TRUESIZE
    }

    /// Minimum `tcp.max_buffer_bytes` required to open `connections` connections on `io`,
    /// covering output reservations, per-connection open charges, first-segment reserves,
    /// ICMP queue slots, and the network's own fixed stores. When one of them has closed another can open,
    /// once the others have nothing unread or unacknowledged. A group needs the sum of what its members need
    /// and its inboxes, and there the room that a member gives back is anybody's. With that sum all
    /// members can be built, also while some have connections. What members hold in advance
    /// ([`crate::SharedFlowLimits::memory_batch_bytes`]), at most an eighth of what the inboxes and the fixed
    /// stores leave, can refuse the last connections of the others, or a member that takes the place of one that
    /// has gone, until those members are driven and give it back.
    pub fn buffer_budget(&self, connections: usize, io: &impl PacketIo) -> Option<usize> {
        self.budget_with_stores(connections, io, self.fixed_stores(io)?)
    }
    pub(crate) fn budget_with_stores(&self, connections: usize, io: &impl PacketIo, stores: usize) -> Option<usize> {
        let reservations = self.tcp.max_connections.checked_add(1)?;
        let reserve = if connections == 0 {
            0
        } else {
            EndpointConfig::network_reserve().checked_add(
                self.tcp
                    .connection_reserve(self.rx_frame_charge(io))
                    .checked_mul(connections)?,
            )?
        };
        self.tcp
            .connection_charge(self.tx_timestamp_phases, self.rx_timestamp_ranges)?
            .checked_mul(connections)?
            .checked_add(reserve)?
            .checked_add(self.tcp.output_reservations_charge(
                reservations,
                self.reservation_packet_bytes(),
                self.gso(io),
            )?)?
            .checked_add(self.icmp_output().queue_bytes())?
            .checked_add(stores)
    }
    /// Octets for data that a network on `io` has for itself, however few its connections hold: places for
    /// packets that wait, buffers for the one packet it is working on, the fast path's own stores, empty chunks
    /// for reuse, and reassembly. The host allocates both datagram buffers at startup. The count also
    /// covers storage allocated as fragments arrive and chunks kept after use.
    pub(crate) fn fixed_stores(&self, io: &impl PacketIo) -> Option<usize> {
        self.stores_with_chunks(io, io.tx_chunk_source().kept_bytes())
    }
    pub(crate) fn stores_with_chunks(&self, io: &impl PacketIo, kept: usize) -> Option<usize> {
        let waiting = match self.retained_receive_packets {
            Some(places) => places,
            None => self.tcp.max_connections.checked_add(1)?,
        };
        let datagram = self.datagram_capacity();
        let reassembly = self.reassembly()?;
        // The host puts a datagram together in one buffer and hands it over in another, both for either family.
        let whole = reassembly.datagram_capacity(false).max(reassembly.datagram_capacity(true)).unwrap_or(0);
        // An ICMP message is built as a packet and sent as a frame.
        let (icmp, mtu) = (self.icmp_output(), self.mtu as usize);
        let icmp = if icmp.messages == 0 { 0 } else { icmp.message_bytes + 40 + mtu + (mtu + self.link.offset()).max(60) };
        let fast_path = if crate::Network::should_enable_fast_path(self, io) { FAST_PATH_STORE_BYTES } else { 0 };
        waiting
            .checked_mul(datagram)?
            .checked_add(reassembly.buffered_bytes)?
            .checked_add(RECEIVE_BYTES + datagram + 2 * whole + icmp)?
            .checked_add(kept)?
            .checked_add(fast_path)
    }
    /// The limit, `buffer_bytes` of [`Self::new`], with which `connections` connections can all have full
    /// buffers of `send` and `receive` octets at the same time: at the default thresholds no write waits
    /// for memory, and the network doesn't come under memory pressure. `connections` is what
    /// `tcp.max_connections` allows, and the rest of the configuration is as `new` makes it.
    ///
    /// This holds if peers use `mtu` as well, and if writes are whole chunks long, those of
    /// `io.tx_chunk_source()`, or much longer than one. Where in a chunk they start doesn't matter: data to
    /// send counts twice, because a write that starts within a chunk lies in one chunk more, and a slow
    /// connection keeps them all. The longer the writes, the less of that is used.
    ///
    /// It doesn't hold for short writes, or short parts taken of long ones, that take turns with those of
    /// other connections. Each can keep a whole chunk, and together they can need far more than this.
    ///
    /// The sum has all that connections and the network keep: ntcp's own buffers and the reserve of each
    /// connection are in `buffer_budget`. The limit is twice the sum, because buffers that tune themselves grow
    /// only while less than half of what ntcp's own buffers leave is in use. The other half has room for what
    /// comes on top for a moment:
    /// - Up to 1 MiB for chunks that the fast path has taken in advance, and one burst of received frames.
    /// - Two copies of what one connection has on its way, when it leaves the fast path. If `connections` is 1,
    ///   `send` above 24 MiB and `receive` far less, they can bring pressure for that moment.
    /// - Chunks that the device keeps after the peer has acknowledged their data. The driver's options bound
    ///   them, on DPDK 64 MiB for the default 1,024 descriptors. A device that keeps so many can bring pressure
    ///   if the limit is less than 352 MiB.
    ///
    /// A group needs this for each member, and room for its inboxes: see `SharedFlowLimits::buffer_memory`.
    ///
    /// `None` if the sum doesn't fit in a `usize`, or if there is no such MTU.
    pub fn memory_for(
        mtu: u32,
        connections: usize,
        send: usize,
        receive: usize,
        io: &impl PacketIo,
    ) -> Option<usize> {
        let limit = |address: IpAddr| {
            let mut config = Self::new(address, mtu, 0);
            config.tcp.max_connections = connections;
            if io.layer() == PacketLayer::Ethernet {
                // Only the kind of link counts here, not who is on it.
                config.link = Link::Ethernet { local_mac: [0; 6], next_hop: EthernetNextHop::Fixed([0; 6]) };
            }
            config.memory_for_config(send, receive, io)
        };
        // IPv4 can take the fast path, which has stores of its own; IPv6 has the smaller segments.
        match mtu {
            68..1280 => limit(Ipv4Addr::LOCALHOST.into()),
            1280..=65535 => Some(limit(Ipv4Addr::LOCALHOST.into())?.max(limit(Ipv6Addr::LOCALHOST.into())?)),
            _ => None,
        }
    }
    /// The limit for `tcp.max_connections` full buffers in each direction on `io`, using this
    /// network's address family, link, TCP settings and stores. `send` and `receive` are octets per
    /// connection. The default thresholds and the restrictions in [`Self::memory_for`] apply.
    ///
    /// Returns `None` for an invalid MTU for this address family or if the sizes overflow.
    pub fn memory_for_config(&self, send: usize, receive: usize, io: &impl PacketIo) -> Option<usize> {
        if !self.valid_mtu() {
            return None;
        }
        let connections = self.tcp.max_connections;
        let frame = io.rx_frame_truesize().unwrap_or(0) as usize;
        let icmp = self.icmp_output();
        // Check the payloads first. Even the smallest message buffer is larger than the
        // fixed queue slot that the host counts with unchecked multiplication in the budget.
        let payloads = icmp.messages.checked_mul(icmp.message_bytes)?;
        let source = io.tx_chunk_source();
        let stores = self.stores_with_chunks(io, source.kept_bytes())?;
        self.tcp
            .full_buffers_charge(connections, send, receive, frame, source)?
            .checked_add(self.budget_with_stores(connections, io, stores)?)?
            .checked_add(payloads)?
            .checked_mul(2)
    }
    /// Linux `tcp_init_mem` buffer thresholds `(low, pressure, max)` in bytes for `memory_bytes`.
    pub fn memory_cap_for(memory_bytes: usize) -> (usize, usize, usize) {
        const PAGE: usize = 4096;
        let limit = (memory_bytes / PAGE / 16).max(128);
        let low = limit / 4 * 3;
        (low * PAGE, limit * PAGE, low * 2 * PAGE)
    }
    /// Network configuration with Linux TCP defaults (SACK, RACK/TLP, timestamps, CUBIC+HyStart,
    /// PRR, IW10, 200 ms RTO min, adaptive delayed ACK, 60 s TIME-WAIT reuse, and autotuned buffers).
    ///
    /// `buffer_bytes` is the limit for buffer memory, `tcp.max_buffer_bytes`. Only the program knows
    /// how much memory it can spare, so there is no default. [`EndpointConfig::max_buffer_bytes`] says
    /// what counts against it, and how to choose it.
    pub fn new(local_address: IpAddr, mtu: u32, buffer_bytes: usize) -> Self {
        let mut tcp = EndpointConfig {
            max_buffer_bytes: buffer_bytes,
            reuse_time_wait: true,
            syn_cookies: ntcp::SynCookies::Overflow,
            ..EndpointConfig::default()
        };
        let (header, mss_max) = if local_address.is_ipv4() { (40, 65495) } else { (60, 65515) };
        let c = &mut tcp.connection;
        c.mss = mtu.saturating_sub(header).clamp(1, mss_max) as u16;
        c.sack = true;
        c.rack = true;
        c.tlp = true;
        c.timestamps = true;
        c.ecn = true;
        c.ecn_initiate = false;
        c.accecn = false;
        c.abe = false;
        c.frto = true;
        c.dsack_undo = true;
        c.ratelimited_increase = true;
        c.initial_window = ntcp::InitialWindow::Iw10;
        c.congestion_algorithm = ntcp::CongestionAlgorithm::Cubic;
        c.cubic_hystart = true;
        c.cubic_fast_convergence = true;
        c.prr = true;
        c.prr_pacing = false;
        c.rto_min_us = 200_000;
        c.adaptive_ack = true;
        c.delayed_ack_us = 200_000;
        c.time_wait_us = 60_000_000;
        c.receive_capacity_max = 32 << 20;
        c.send_capacity_max = 4 << 20;
        Self {
            local_address,
            mtu,
            tcp,
            link: Link::Ip,
            ephemeral_ports: 32768..=60999,
            tx_timestamp_phases: 0,
            rx_timestamp_ranges: 0,
            timestamp_clock_capacity: 2,
            retained_receive_packets: None,
            neighbor_entries: 16,
            static_neighbors: Vec::new(),
            reassembly_datagrams: 64,
            rx_frame_budget: None,
            icmp_output_messages: 64,
            icmp_rate: crate::IcmpRateLimits::default(),
        }
    }
    fn valid_mtu(&self) -> bool {
        let min = if self.local_address.is_ipv4() { 68 } else { 1280 };
        (min..=65535).contains(&self.mtu)
    }
    fn ip_header_len(&self) -> usize {
        if self.local_address.is_ipv4() { 20 } else { 40 }
    }
    pub(crate) fn reservation_packet_bytes(&self) -> usize {
        self.mtu as usize - self.ip_header_len()
    }
    pub(crate) fn gso(&self, io: &impl PacketIo) -> Option<ntcp::GsoLimits> {
        let cap = io.tcp_segmentation_capabilities()?;
        let ip = self.ip_header_len();
        let max_bytes = cap.max_aggregate_len.checked_sub(self.link.offset() + ip + 20)?;
        let segment = (self.mtu as usize).checked_sub(ip + 20)?;
        (cap.max_segments >= 2 && max_bytes >= 2 * segment)
            .then_some(ntcp::GsoLimits { max_bytes, max_segments: cap.max_segments })
    }
    pub(crate) fn icmp_output(&self) -> ntcp_host::IcmpOutputLimits {
        ntcp_host::IcmpOutputLimits {
            messages: self.icmp_output_messages,
            message_bytes: (self.datagram_capacity().saturating_sub(self.ip_header_len()))
                .clamp(ntcp_icmp::ICMPV6_ERROR_LIMIT, usize::from(u16::MAX)),
            hop_limit: 64,
        }
    }
    pub(crate) fn frame_budget(&self, io: &impl PacketIo) -> Result<Option<usize>> {
        match (io.rx_frame_budget(), self.rx_frame_budget) {
            (backend, None) => Ok(backend),
            (Some(backend), Some(budget)) if budget <= backend => Ok(Some(budget)),
            _ => Err(Error::InvalidConfig("rx_frame_budget beyond the backend's frame budget")),
        }
    }
    // Reassembly limits using Linux's 30 s IPv4 timeout and RFC 8200's 60 s IPv6 timeout.
    pub(crate) fn reassembly(&self) -> Option<ntcp_host::ReassemblyLimits> {
        let datagrams = self.reassembly_datagrams;
        if datagrams == 0 {
            return Some(ntcp_host::ReassemblyLimits::default());
        }
        let mtu = self.mtu as usize;
        let ipv6_datagram = mtu.clamp(1500, 65575);
        let mut limits = ntcp_host::ReassemblyLimits {
            assemblies: datagrams,
            fragments: ipv6_datagram.div_ceil(8),
            buffered_bytes: 0,
            ipv4_datagram: mtu.clamp(576, 65535),
            ipv6_datagram,
            ipv4_timeout_seconds: 30,
        };
        let worst = limits
            .datagram_charge(ipv6_datagram, true)
            .max(limits.datagram_charge(limits.ipv4_datagram, false));
        limits.buffered_bytes = (datagrams - 1)
            .checked_mul(ipv6_datagram + 8)
            .and_then(|n| n.checked_add(worst))
            .filter(|&n| n <= u32::MAX as usize)?;
        Some(limits)
    }
    pub(crate) fn datagram_capacity(&self) -> usize {
        self.reassembly()
            .and_then(|r| r.datagram_capacity(self.local_address.is_ipv6()))
            .map_or(self.mtu as usize, |n| n.max(self.mtu as usize))
    }
    pub(crate) fn arp(&self) -> Option<(Ipv4Addr, u8, Option<Ipv4Addr>)> {
        match (self.link, self.local_address) {
            (
                Link::Ethernet { next_hop: EthernetNextHop::Arp { prefix_len, gateway }, .. },
                IpAddr::V4(local),
            ) => Some((local, prefix_len, gateway)),
            _ => None,
        }
    }
    pub(crate) fn validate(&self, io: &impl PacketIo) -> Result<()> {
        self.tcp.validate()?;
        if !is_unicast_host(self.local_address) {
            return Err(Error::InvalidConfig("an explicitly owned unicast address is required"));
        }
        if !self.valid_mtu()
            || *self.ephemeral_ports.start() == 0
            || self.ephemeral_ports.is_empty()
            || self.retained_receive_packets == Some(0)
        {
            return Err(Error::InvalidConfig("MTU, port range or receive capacity"));
        }
        if self.reassembly().is_none() {
            return Err(Error::InvalidConfig("reassembly datagrams beyond host storage"));
        }
        match (self.link, io.layer()) {
            (Link::Ip, PacketLayer::Ip) => {}
            (Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(nh) }, PacketLayer::Ethernet)
                if valid_mac(local_mac) && valid_mac(nh) => {}
            (Link::Ethernet { local_mac, next_hop: EthernetNextHop::Arp { .. } }, PacketLayer::Ethernet)
                if valid_mac(local_mac) => self.validate_arp()?,
            _ => return Err(Error::InvalidConfig("link configuration does not match the backend")),
        }
        if !self.static_neighbors.is_empty() && self.arp().is_none() {
            return Err(Error::InvalidConfig("static neighbors need an ARP-resolved link"));
        }
        let min_frame = (self.mtu as usize + self.link.offset()).max(if self.link == Link::Ip { 0 } else { 60 });
        if io.max_packet_len().is_some_and(|n| n < min_frame) {
            return Err(Error::InvalidConfig("backend frame capacity is below the configured MTU"));
        }
        Ok(())
    }
    fn validate_arp(&self) -> Result<()> {
        let Some((local, prefix_len, gateway)) = self.arp() else {
            return Err(Error::InvalidConfig("ARP resolves IPv4 next hops only"));
        };
        if !(1..=32).contains(&prefix_len) || !station(local, local, prefix_len) {
            return Err(Error::InvalidConfig("the local address is no station of its prefix"));
        }
        if gateway.is_some_and(|g| g == local || !station(g, local, prefix_len)) {
            return Err(Error::InvalidConfig("the gateway must be another on-link unicast address"));
        }
        if self.neighbor_entries == 0 {
            return Err(Error::InvalidConfig("ARP needs neighbor entries"));
        }
        for (index, &(address, mac)) in self.static_neighbors.iter().enumerate() {
            if address == local
                || !station(address, local, prefix_len)
                || !valid_mac(mac)
                || self.static_neighbors[..index].iter().any(|(other, _)| *other == address)
            {
                return Err(Error::InvalidConfig(
                    "static neighbors need distinct on-link unicast addresses and MACs",
                ));
            }
        }
        Ok(())
    }
}

fn is_unicast_host(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_loopback()
        && !matches!(address, IpAddr::V4(a) if a.is_broadcast())
}

// On-link station address within `local`/`prefix_len` (RFC 3021 allows /31 and /32).
//= https://www.rfc-editor.org/rfc/rfc3021#section-2.1
//# In a point-to-point link with a 31-bit subnet mask, the two addresses above
//# MUST be interpreted as host addresses.
//= https://www.rfc-editor.org/rfc/rfc3021#section-3.1
//# (e) { <Network-number>, <Subnet-number>, -1 }
//#
//#     Directed broadcast to the specified subnet. It MUST NOT be used as a
//#     source address, except when the originator is one of the endpoints of a
//#     point-to-point link with a 31-bit mask.
fn station(address: Ipv4Addr, local: Ipv4Addr, prefix_len: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix_len)).unwrap_or(0);
    let host = u32::from(address) & !mask;
    u32::from(address) & mask == u32::from(local) & mask
        && is_unicast_host(IpAddr::V4(address))
        && (prefix_len >= 31 || (host != 0 && host != !mask))
}

fn valid_mac(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

#[cfg(test)]
#[path = "config_memory_tests.rs"]
mod memory_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_config_derives_send_mss_from_mtu_and_family() {
        let (v4, v6): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
        for (ip, mtu, mss) in [
            (v4, 1500, 1460), (v4, 9000, 8960), (v4, 68, 28), (v4, 65535, 65495),
            (v6, 1500, 1440), (v6, 9000, 8940), (v6, 1280, 1220), (v6, 65535, 65475),
        ] {
            assert_eq!(NetworkConfig::new(ip, mtu, 256 << 20).tcp.connection.mss, mss);
        }
        let mut custom = NetworkConfig::new(v4, 9000, 256 << 20);
        custom.tcp.connection.mss = 1200;
        assert_eq!(custom.tcp.connection.mss, 1200);
    }

    //= https://www.rfc-editor.org/rfc/rfc3021#section-2.1
    //= type=test
    //# In a point-to-point link with a 31-bit subnet mask, the two addresses above
    //# MUST be interpreted as host addresses.
    //= https://www.rfc-editor.org/rfc/rfc3021#section-3.1
    //= type=test
    //# (e) { <Network-number>, <Subnet-number>, -1 }
    //#
    //#     Directed broadcast to the specified subnet. It MUST NOT be used as a
    //#     source address, except when the originator is one of the endpoints of a
    //#     point-to-point link with a 31-bit mask.
    #[test]
    fn rfc3021_slash_31_accepts_both_endpoints_as_host_addresses() {
        let low = Ipv4Addr::new(192, 0, 2, 0);
        let high = Ipv4Addr::new(192, 0, 2, 1);
        let outside = Ipv4Addr::new(192, 0, 2, 2);
        assert!(station(low, low, 31) && station(high, low, 31) && station(low, high, 31));
        assert!(!station(outside, low, 31));
        assert!(!station(low, Ipv4Addr::new(192, 0, 2, 10), 24));
        assert!(!station(Ipv4Addr::new(192, 0, 2, 255), Ipv4Addr::new(192, 0, 2, 10), 24));
    }
}
