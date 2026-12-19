// Run as: tun_echo TUN_NAME LOCAL_IP TCP_PORT [PEER_SOCKET_ADDR].
// TCP_PORT also names a UDP echo service. Fragmented input is reassembled
// (up to the largest IP datagram). UDP and ICMP Echo replies larger than the
// connectionless effective size are source-fragmented (every IPv4 fragment
// with DF) within the peers' reassembly capacity; TCP is never fragmented.
// Operational settings (deployment knowledge, validated and reported at
// startup):
//   NTCP_UDP_ECHO_MODE=fragment|refuse  UDP echo replies are fragmented when
//     needed (default) or, with refuse, only ever sent whole: a reply beyond
//     the path's unfragmented payload limit is refused.
//   NTCP_PEER_REASSEMBLY_IPV4 / NTCP_PEER_REASSEMBLY_IPV6=OCTETS  the
//     complete reconstructed IP datagram the peers can reassemble, for the
//     local family only; unset keeps the receiver guarantee (576 / 1500).
//   NTCP_CONTROL_SOCKET=PATH  opt-in local path control socket (absolute
//     pathname in a private 0700 directory owned by this uid) for
//     ntcp-pathctl: route and path query, discovery disable/enable,
//     administrative estimates, plateaus and search aging. Unset, none.
//   NTCP_CONTROL_ALLOW_UIDS=UID[,UID...]  peer uids allowed on the control
//     socket (SO_PEERCRED); unset, only this process's effective uid.
//   NTCP_ORIGINATE_RR=SLOTS,EXPECTED  the active open to PEER_SOCKET_ADDR
//     originates Record Route with SLOTS address slots, for EXPECTED
//     registrations on its path (every recording visit, this host and the
//     destination included). Needs NTCP_IPV4_OPTIONS=1.
//   NTCP_ORIGINATE_TS=times|addresses,SLOTS,EXPECTED  likewise a Timestamp
//     option, flag 0 (times) or 1 (addresses and times). The capacities must
//     hold the expectation and fit the 40-octet option area together; the
//     option area and its expected route are fixed for the connection, which
//     ends if its route changes.
//   NTCP_IPV6_SRH=PREFIX=S1[,S2...][;PREFIX=...]  owner-configured Segment
//     Routing routes: final destinations in each IPv6 PREFIX (canonical
//     address/length) are sent through the unscoped unicast segments S1..Sn
//     (at most 126). Unset, output carries no extension header.
// The caller must configure the TUN interface (MTU 1500) and routes
// beforehand. This adapter exchanges IP packets, not Ethernet frames; it does
// not configure the host or implement ARP, routing, or ICMP services beyond
// Echo and reassembly errors.

#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod linux {
    use ntcp::{
        AddressValidation, ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, EndpointError,
        Error, Event, PmtudConfig, State, Tuple,
    };
    use ntcp_host::{
        BackendOutcome, Continuity, DatagramError, DeferredIcmp, EgressContext, Host,
        IcmpDispatch, IngressContext, Processed, ProcessedEnvelope, Submission,
        SubmissionTicket, UdpEvent, UdpFlowId, UdpSend, UdpSendError, UdpSendMode, UdpSent, path,
    };
    use ntcp_io::{PacketIo, TxOutcome};
    use ntcp_io_tun::Tun;
    use std::{
        collections::VecDeque,
        io,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
        os::fd::AsRawFd,
        time::Instant,
    };

    const MTU: usize = 1500;
    const IP_HEADER: usize = 20;
    const MAX_FLOWS: usize = 128;
    const BUDGET: usize = 32;
    const MAX_IP_PACKET: usize = 65575;
    const TICK_US: u64 = 10_000;
    const UDP_HEADER: usize = 8;
    // The largest datagram each family can carry (IPv4 Total Length 65535;
    // IPv6 Payload Length 65535 after the 40-octet header). The echo
    // services accept any datagram a peer may send, so reassembly is sized
    // for these, whatever the peer's fragmentation.
    const IPV4_DATAGRAM: usize = 65535;
    const IPV6_DATAGRAM: usize = 65575;

    fn host_error(error: ntcp_host::Error) -> io::Error {
        io::Error::other(format!("IP host: {error:?}"))
    }

    // An owner-configured SR route: final destinations of the prefix and
    // their segments S1..Sn.
    type SegmentRoute = (path::IpPrefix, Vec<Ipv6Addr>);

    // NTCP_IPV6_SRH: `PREFIX=S1,...,Sn` entries separated by `;`, refused
    // at startup unless every entry is valid for the IPv6 local address and
    // no prefix is defined twice.
    fn segment_routes(local: IpAddr, value: Option<&str>) -> io::Result<Vec<SegmentRoute>> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        let refused = || invalid("NTCP_IPV6_SRH must be IPv6 PREFIX=S1[,S2...] entries separated by ;");
        if local.is_ipv4() {
            return Err(invalid("NTCP_IPV6_SRH needs an IPv6 local address"));
        }
        let mut routes: Vec<SegmentRoute> = Vec::new();
        for entry in value.split(';') {
            let (prefix, segments) = entry.split_once('=').ok_or_else(refused)?;
            let prefix: path::IpPrefix = prefix.trim().parse().map_err(|_| refused())?;
            let segments = segments
                .split(',')
                .map(|s| s.trim().parse::<Ipv6Addr>().map_err(|_| refused()))
                .collect::<io::Result<Vec<_>>>()?;
            path::check_segment_route(prefix, &segments).map_err(|_| refused())?;
            if routes.iter().any(|(other, _)| *other == prefix) {
                return Err(invalid("NTCP_IPV6_SRH defines a prefix twice"));
            }
            routes.push((prefix, segments));
        }
        Ok(routes)
    }

    // Datagram service settings: deployment knowledge the Host cannot learn
    // itself, so the operator states it (see the usage notes above).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct DatagramSettings {
        udp_mode: UdpSendMode,
        // Complete reconstructed IP octets the peers reassemble, for the
        // local family; None keeps RFC 1122 / RFC 8200's guarantee.
        peer_reassembly: Option<u32>,
    }

    impl Default for DatagramSettings {
        fn default() -> Self {
            Self {
                udp_mode: UdpSendMode::Fragment,
                peer_reassembly: None,
            }
        }
    }

    impl DatagramSettings {
        // Each setting is validated before use; an unparsable or
        // inapplicable value is refused at startup, never ignored.
        fn parse(
            local: IpAddr,
            udp_mode: Option<&str>,
            ipv4_capacity: Option<&str>,
            ipv6_capacity: Option<&str>,
        ) -> io::Result<Self> {
            let udp_mode = match udp_mode {
                None | Some("fragment") => UdpSendMode::Fragment,
                Some("refuse") => UdpSendMode::Refuse,
                Some(_) => return Err(invalid("NTCP_UDP_ECHO_MODE must be fragment or refuse")),
            };
            let (capacity, other, floor, ceiling, name) = if local.is_ipv4() {
                (ipv4_capacity, ipv6_capacity, 576, IPV4_DATAGRAM, "NTCP_PEER_REASSEMBLY_IPV4")
            } else {
                (ipv6_capacity, ipv4_capacity, 1500, IPV6_DATAGRAM, "NTCP_PEER_REASSEMBLY_IPV6")
            };
            if other.is_some() {
                return Err(invalid(
                    "a peer reassembly capacity applies only to the local address family",
                ));
            }
            let peer_reassembly = capacity
                .map(|value| {
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|n| (floor..=ceiling as u32).contains(n))
                        .ok_or_else(|| {
                            invalid(&format!(
                                "{name} must be complete IP octets in {floor}..={ceiling}"
                            ))
                        })
                })
                .transpose()?;
            Ok(Self {
                udp_mode,
                peer_reassembly,
            })
        }

        fn from_env(local: IpAddr) -> io::Result<Self> {
            let var = |name: &str| match std::env::var(name) {
                Ok(value) => Ok(Some(value)),
                Err(std::env::VarError::NotPresent) => Ok(None),
                Err(_) => Err(invalid(&format!("invalid {name}"))),
            };
            let (mode, v4, v6) = (
                var("NTCP_UDP_ECHO_MODE")?,
                var("NTCP_PEER_REASSEMBLY_IPV4")?,
                var("NTCP_PEER_REASSEMBLY_IPV6")?,
            );
            Self::parse(local, mode.as_deref(), v4.as_deref(), v6.as_deref())
        }

        fn report(&self, local: IpAddr) -> String {
            let mode = match self.udp_mode {
                UdpSendMode::Refuse => "refuse (whole replies only)",
                _ => "fragment",
            };
            let capacity = match self.peer_reassembly {
                Some(octets) => format!("{octets} octets (stated)"),
                None => format!(
                    "{} octets (receiver guarantee)",
                    if local.is_ipv4() { 576 } else { 1500 }
                ),
            };
            let lifetime = ntcp_host::DEFAULT_LIFETIME_SECONDS;
            format!(
                "datagram settings: UDP echo mode {mode}; peer reassembly capacity {capacity}; \
                 MDL {lifetime} s"
            )
        }
    }

    // Malformed/unsupported wire input remains a silent discard; bounded
    // factory/provider failures remain observable to run().
    fn silent<T>(result: Result<T, ntcp_host::Error>) -> io::Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(
                ntcp_host::Error::Codec(_)
                | ntcp_host::Error::Unsupported
                | ntcp_host::Error::Path(path::Error::NoRoute),
            ) => Ok(None),
            Err(error) => Err(host_error(error)),
        }
    }

    // Input whose owner's output is reserved. TCP segments are classified by
    // their tuple; ICMP errors only by the Host dispatcher's correlation with
    // its own submission evidence, whose deferred token the replay applies.
    #[derive(Clone, Copy)]
    enum Retained {
        Tcp(ConnectionId),
        Icmp(DeferredIcmp),
    }
    impl Retained {
        fn owner(self) -> ConnectionId {
            match self {
                Self::Tcp(owner) => owner,
                Self::Icmp(deferred) => deferred.owner(),
            }
        }
    }

    // A retained TCP segment is the complete datagram (never a fragment)
    // after destination processing: its processed envelope and bytes. A
    // deferred ICMP report needs only its token.
    struct RetainedIngress {
        owner: Retained,
        envelope: Option<ProcessedEnvelope>,
        bytes: Vec<u8>,
    }

    // IPv4 Timestamp time for destination and origin recording from the
    // characterized Linux UTC source (ntcp-clock): UTC milliseconds since
    // midnight when its sample is standard, otherwise the loop's elapsed
    // milliseconds with the RFC 791 high-order bit set. Recording samples it
    // only for a slot it writes, one kernel acquisition each; the source
    // keeps only its suspend-continuity state across samples.
    struct Utc {
        clock: ntcp_clock::UtcClock,
        start: Instant,
        #[cfg(test)]
        acquisitions: usize,
    }
    impl Utc {
        fn new(start: Instant) -> Self {
            Self {
                clock: ntcp_clock::UtcClock::new(),
                start,
                #[cfg(test)]
                acquisitions: 0,
            }
        }
    }
    impl ntcp::Ipv4TimestampProvider for Utc {
        fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> {
            #[cfg(test)]
            {
                self.acquisitions += 1;
            }
            let elapsed = self.start.elapsed().as_millis() as u64;
            // A standard value is below 86 400 000, a nonstandard one marked.
            ntcp::Ipv4Timestamp::from_wire(self.clock.sample(elapsed).value).ok()
        }
    }

    // A test's fixed time, marked nonstandard.
    #[cfg(test)]
    struct Sample(u32);
    #[cfg(test)]
    impl ntcp::Ipv4TimestampProvider for Sample {
        fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> {
            Some(ntcp::Ipv4Timestamp::nonstandard(self.0))
        }
    }

    // A test's own read-only adjtimex read of the kernel clock the UTC
    // source samples: its time in nanoseconds since the epoch when the read
    // satisfies that source's per-sample conditions (1) and (2) (no kernel
    // error predicate, neither TIME_ERROR nor TIME_OOP, maximum error within
    // 0..=16 s).
    #[cfg(test)]
    fn utc_read() -> Option<i128> {
        // SAFETY: timex is plain data; all-zero sets modes 0, a read-only call.
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        // SAFETY: `tx` is a valid, writable timex for the call.
        let state = unsafe { libc::adjtimex(&mut tx) };
        let status = tx.status;
        let error = status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0
            || status & (libc::STA_PPSFREQ | libc::STA_PPSTIME) != 0
                && status & libc::STA_PPSSIGNAL == 0
            || status & (libc::STA_PPSTIME | libc::STA_PPSJITTER)
                == libc::STA_PPSTIME | libc::STA_PPSJITTER
            || status & libc::STA_PPSFREQ != 0
                && status & (libc::STA_PPSWANDER | libc::STA_PPSERROR) != 0;
        if state == -1
            || error
            || matches!(state, libc::TIME_ERROR | libc::TIME_OOP)
            || !(0..=16_000_000).contains(&tx.maxerror)
        {
            return None;
        }
        let unit = if status & libc::STA_NANO != 0 {
            1
        } else {
            1000
        };
        Some(i128::from(tx.time.tv_sec) * 1_000_000_000 + i128::from(tx.time.tv_usec) * unit)
    }

    // An IPv4 Timestamp value recorded between the `before` and `after`
    // reads: true for a standard value, which both reads must accept and
    // which must lie within their window in milliseconds since midnight UT
    // (across midnight too); false for a value marked nonstandard by the
    // high-order bit.
    #[cfg(test)]
    fn standard_time(value: u32, before: Option<i128>, after: Option<i128>) -> bool {
        const DAY: i128 = 86_400_000;
        if value & 0x8000_0000 != 0 {
            return false;
        }
        let (Some(before), Some(after)) = (before, after) else {
            panic!("unmarked time {value} without a healthy kernel clock bracket");
        };
        let (first, last) = (before.div_euclid(1_000_000), after.div_euclid(1_000_000));
        let offset = (i128::from(value) - first).rem_euclid(DAY);
        assert!(
            i128::from(value) < DAY && offset <= last - first,
            "unmarked time {value} outside the UTC window {first}..={last}"
        );
        true
    }

    // One actual caller-owned L3 forwarding port. All ingress storage is
    // allocated once, independently of remote traffic or transport buffers.
    struct TunHost {
        host: Host,
        ingress: IngressContext,
        local: IpAddr,
        dscp: u8,
        options_enabled: bool,
        received: VecDeque<RetainedIngress>,
        free: Vec<Vec<u8>>,
        // Destination of each datagram reassembly completes, owned until it
        // is dispatched or copied into retention.
        completed: Vec<u8>,
        // TCP frames waiting for an IPv4 Identification.
        identifier_held: IdentifierHeld,
    }

    impl TunHost {
        // A passive open on `address`; a link-local one is the TUN link's.
        fn listen(
            &self,
            endpoint: &mut Endpoint,
            address: SocketAddr,
            backlog: usize,
        ) -> Result<ntcp::ListenerId, EndpointError> {
            endpoint.listen_scoped(address, zone(address.ip(), self.ingress.link()), backlog)
        }

        // An active open from `local` to the unscoped `peer` through the
        // TUN link, which is the zone of either address that is link-local.
        fn connect(
            &mut self,
            endpoint: &mut Endpoint,
            now: u64,
            local: SocketAddr,
            peer: SocketAddr,
            options: ntcp::ManagedOpenOptions,
        ) -> Result<ConnectionId, ntcp::ManagedError<ntcp_host::Error>> {
            let link = self.ingress.link();
            let tuple = Tuple {
                local,
                remote: peer,
            };
            let scoped = ntcp::ScopedTuple::new(tuple, zone(local.ip(), link).or(zone(peer.ip(), link)))
                .ok_or(ntcp::ManagedError::Endpoint(EndpointError::InvalidAddress))?;
            endpoint.connect_scoped_with_path_provider(now, scoped, options, &mut self.host)
        }

        #[cfg(test)]
        fn attach(
            endpoint: &mut Endpoint,
            config: &EndpointConfig,
            local: IpAddr,
        ) -> io::Result<Self> {
            Self::attach_with(endpoint, config, local, &DatagramSettings::default())
        }

        #[cfg(test)]
        fn attach_with(
            endpoint: &mut Endpoint,
            config: &EndpointConfig,
            local: IpAddr,
            settings: &DatagramSettings,
        ) -> io::Result<Self> {
            // A fixture TUN with interface index 1.
            Self::attach_routed(endpoint, config, local, settings, &[], 1)
        }

        // `attach_with` installing the owner's SR routes (NTCP_IPV6_SRH)
        // over the TUN link beside its default route, for the TUN whose
        // interface index is `interface`.
        fn attach_routed(
            endpoint: &mut Endpoint,
            config: &EndpointConfig,
            local: IpAddr,
            settings: &DatagramSettings,
            segment_routes: &[SegmentRoute],
            interface: u32,
        ) -> io::Result<Self> {
            // Independent public lifetime identity, never derived from TCP's
            // confidential ISN/Fast Open key or an interface/address alone.
            let identity = acquire_secret()?;
            // Occupied transport generations + one provisional factory and
            // stateless lease; one serialized rebind gets migration headroom.
            // Peer packets never create forwarding routes: the default
            // route and the owner's SR routes are all.
            let routes = 1 + segment_routes.len();
            let (paths, mut limits) =
                ntcp_host::managed_limits(config, 1, 1, 1, routes, 1).map_err(host_error)?;
            limits.datagrams = tun_datagrams(local.is_ipv4(), settings.peer_reassembly);
            // One UDP echo flow. Its receive and advice queues match the
            // per-iteration read budget, so one loop drains what one read
            // pass can deliver; slots hold the largest reassembled payload.
            // Evicted replies keep exact signatures for a client sustaining
            // one read budget of datagrams per second over the feedback
            // horizon, so its later ICMP stays attributable to the echo.
            let horizon_seconds =
                limits.ledger.feedback_horizon / config.connection.timebase.units_per_second;
            let evicted_signatures = usize::try_from(horizon_seconds)
                .ok()
                .and_then(|seconds| seconds.checked_mul(BUDGET))
                .ok_or_else(|| host_error(ntcp_host::Error::Capacity))?;
            // Reassembly: one read pass's worth of concurrent datagrams, and
            // the charge of one largest datagram buffered at a time in
            // 8-octet fragments, the worst conforming fragmentation: its
            // octets (the IPv6 first fragment also stores its Fragment
            // header) and enough descriptors. The IPv4 timeout is RFC 1122
            // section 3.3.2's lower bound, which loses no conforming
            // datagram and holds incomplete state for the shortest time.
            let mut reassembly = ntcp_host::ReassemblyLimits {
                assemblies: BUDGET,
                fragments: IPV4_DATAGRAM.div_ceil(8),
                buffered_bytes: 0,
                ipv4_datagram: IPV4_DATAGRAM,
                ipv6_datagram: IPV6_DATAGRAM,
                ipv4_timeout_seconds: 60,
            };
            reassembly.buffered_bytes = reassembly
                .datagram_charge(IPV6_DATAGRAM, true)
                .max(reassembly.datagram_charge(IPV4_DATAGRAM, false));
            let datagram = if local.is_ipv4() {
                IPV4_DATAGRAM - IP_HEADER
            } else {
                IPV6_DATAGRAM - IPV6_HEADER
            };
            // UDP receive slots hold the largest payload reassembly can
            // complete; the flow's ledger attempts cover every fragment of
            // one reply (`limits.datagrams.max_fragments`).
            let (paths, limits) = ntcp_host::managed_udp_limits(
                paths,
                limits,
                ntcp_host::UdpLimits {
                    flows: 1,
                    receive_datagrams: BUDGET,
                    max_payload: datagram - UDP_HEADER,
                    events: BUDGET,
                    evicted_signatures,
                    // The echo flow sends no Probe-mode datagrams; one
                    // receipt is the minimum a flow holds.
                    probe_receipts: 1,
                },
            )
            .map_err(host_error)?;
            // Echo Replies and reassembly errors: one read pass's worth of
            // messages, each as large as a reassembled Echo Request.
            let (paths, mut limits) = ntcp_host::managed_icmp_output_limits(
                paths,
                limits,
                ntcp_host::IcmpOutputLimits {
                    messages: BUDGET,
                    message_bytes: datagram,
                    hop_limit: config.hop_limit,
                },
            )
            .map_err(host_error)?;
            limits.reassembly = reassembly;
            // The path cache's hash key, confidential like the TCP secret.
            let mut lookup_key = [0; 16];
            os_entropy(&mut lookup_key)?;
            let mut host = Host::new(
                path::ContextId::new(u64::from_ne_bytes(identity[..8].try_into().unwrap())),
                paths,
                limits,
                endpoint.caller_timebase(),
                lookup_key,
            )
            .map_err(host_error)?;
            // Unpredictable identifiers from the same OS CSPRNG acquisition
            // as the TCP secret; a failure is backpressure, never a weaker
            // source.
            host.set_entropy(Box::new(|bytes: &mut [u8]| {
                os_entropy(bytes).map_err(|_| ntcp_host::EntropyError)
            }));
            // A newly started stack assumes no earlier incarnation emitted
            // from its address: identifiers are issued at once.
            host.start_identifiers(Continuity::Fresh)
                .map_err(host_error)?;
            let forwarder = path::ForwarderId(1);
            let ingress = host
                .register_link(
                    path::InterfaceKey(u64::from(interface)),
                    MTU as u32, // runtime_config checked the actual fixed TUN MTU.
                    ntcp_host::ReceiveCapabilities {
                        max_ip_packet: MAX_IP_PACKET,
                        ipv4: if local.is_ipv4() {
                            ntcp_host::Ipv4Receive::Enabled {
                                interpretation: config.ipv4_options_enabled,
                                source_routes: config.ipv4_options_enabled,
                            }
                        } else {
                            ntcp_host::Ipv4Receive::Disabled
                        },
                        ipv6: if local.is_ipv6() {
                            ntcp_host::Ipv6Receive::Extensions
                        } else {
                            ntcp_host::Ipv6Receive::Disabled
                        },
                        gro: false,
                    },
                    ntcp_host::Forwarding::Forwarder(forwarder),
                )
                .map_err(host_error)?;
            // A link-local address is the TUN link's: its zone is that link
            // (RFC 4007 section 6), the only one this Host has.
            host.register_source(
                path::ScopedAddress::new(local, zone(local, ingress.link()))
                    .map_err(|e| host_error(e.into()))?,
                ingress.link(),
            )
            .map_err(host_error)?;
            host.add_route(path::Route {
                destination: path::IpPrefix::new(
                    if local.is_ipv4() {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    },
                    0,
                )
                .map_err(|e| host_error(e.into()))?,
                source: None,
                dscp: None,
                link: ingress.link(),
                next_hop: path::NextHop::Forwarder(forwarder),
                metric: 0,
            })
            .map_err(host_error)?;
            for (destination, segments) in segment_routes {
                host.add_segment_route(
                    path::Route {
                        destination: *destination,
                        source: None,
                        dscp: None,
                        link: ingress.link(),
                        next_hop: path::NextHop::Forwarder(forwarder),
                        metric: 0,
                    },
                    segments,
                )
                .map_err(host_error)?;
            }
            let mut free = Vec::new();
            free.try_reserve_exact(BUDGET)
                .map_err(|_| host_error(ntcp_host::Error::Allocation))?;
            for _ in 0..BUDGET {
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(MAX_IP_PACKET)
                    .map_err(|_| host_error(ntcp_host::Error::Allocation))?;
                free.push(bytes);
            }
            let mut received = VecDeque::new();
            received
                .try_reserve_exact(BUDGET)
                .map_err(|_| host_error(ntcp_host::Error::Allocation))?;
            let mut completed = Vec::new();
            completed
                .try_reserve_exact(MAX_IP_PACKET)
                .map_err(|_| host_error(ntcp_host::Error::Allocation))?;
            completed.resize(MAX_IP_PACKET, 0);
            // One output reservation per connection and the stateless lane:
            // an owner whose frame waits for an IPv4 Identification keeps
            // its reservation while every other owner still finds one.
            let owners = config.max_connections.saturating_add(1);
            endpoint
                .enable_output_reservations_with_capacity(owners)
                .map_err(engine)?;
            let identifier_held = IdentifierHeld::new(owners)?;
            host.attach(endpoint).map_err(host_error)?;
            Ok(Self {
                host,
                ingress,
                local,
                dscp: config.dscp,
                options_enabled: config.ipv4_options_enabled,
                received,
                free,
                completed,
                identifier_held,
            })
        }

        // TCP segments only; ICMP ownership is the Host dispatcher's decision.
        fn owner(&self, endpoint: &Endpoint, datagram: Processed) -> Option<ConnectionId> {
            let packet = self.host.decode_datagram(datagram).ok()?;
            if packet.protocol != 6 {
                return None;
            }
            let tcp = ntcp::wire::parse(packet.ip, packet.payload).ok()?;
            endpoint.connection_id(Tuple {
                local: SocketAddr::new(packet.ip.destination, tcp.header.destination_port),
                remote: SocketAddr::new(packet.ip.source, tcp.header.source_port),
            })
        }

        // Retention follows completion: a TCP owner keeps the complete
        // datagram, never a fragment.
        fn retain(&mut self, owner: Retained, datagram: Option<Processed>) -> io::Result<()> {
            let mut bytes = self
                .free
                .pop()
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))?;
            // A deferred ICMP report needs only its token; its buffer still
            // bounds retention.
            if let Some(datagram) = datagram {
                bytes.extend_from_slice(datagram.bytes());
            }
            self.received.push_back(RetainedIngress {
                owner,
                envelope: datagram.map(|d| d.envelope()),
                bytes,
            });
            Ok(())
        }

        fn can_receive(&self) -> bool {
            !self.free.is_empty()
        }

        fn replay(&mut self, endpoint: &mut Endpoint, time: u64) -> io::Result<()> {
            for _ in 0..self.received.len() {
                let mut retained = self.received.pop_front().unwrap();
                if endpoint.is_output_reserved(retained.owner.owner()) {
                    self.received.push_back(retained);
                    continue;
                }
                match retained.owner {
                    // A tuple reused by another generation cannot inherit input.
                    Retained::Tcp(owner) => {
                        if let Some(datagram) = retained
                            .envelope
                            .and_then(|envelope| envelope.datagram(&retained.bytes))
                            && self.owner(endpoint, datagram) == Some(owner)
                        {
                            silent(self.host.input_datagram(
                                endpoint,
                                time,
                                datagram,
                                ntcp::RxPacketMetadata::default(),
                                self.dscp,
                            ))?;
                        }
                    }
                    // The token carries the validated report for this exact
                    // generation; the Host discards it as stale otherwise.
                    Retained::Icmp(deferred) => {
                        if let Some(IcmpDispatch::Deferred(again)) =
                            silent(self.host.replay_icmp(endpoint, deferred, time))?
                        {
                            retained.owner = Retained::Icmp(again);
                            self.received.push_back(retained);
                            continue;
                        }
                    }
                }
                let mut bytes = retained.bytes;
                bytes.clear();
                self.free.push(bytes);
            }
            Ok(())
        }

        // Drain the Host's Echo Replies (source-fragmented when needed) and
        // reassembly errors through the same one-call TUN backend. A blocked
        // TUN before any packet left keeps the message queued.
        fn icmp_output(
            &mut self,
            time: u64,
            output: &mut [u8],
            backend: &mut impl PacketIo,
        ) -> io::Result<bool> {
            let mut progress = false;
            let port = self.ingress.link();
            for _ in 0..BUDGET {
                let mut failure = None;
                match self.host.icmp_output(time, output, |egress, frame| {
                    if !tun_egress(port, egress.link, egress.next_hop) {
                        return BackendOutcome::NotSubmitted;
                    }
                    tun_transmit(backend, frame, &mut failure)
                }) {
                    Ok(None) => break,
                    Ok(Some(BackendOutcome::WouldBlock)) => return Ok(progress),
                    Ok(Some(BackendOutcome::Unknown)) => {
                        return Err(
                            failure.unwrap_or_else(|| io::Error::other("unknown TUN outcome"))
                        );
                    }
                    Ok(Some(_)) => {}
                    // Consumed unsent, counted by the Host: a reply beyond
                    // the path budget that may not be fragmented, or one
                    // with no identifier available.
                    Err(error) => eprintln!("ICMP output not sent: {error:?}"),
                }
                progress = true;
            }
            Ok(progress)
        }
    }

    // Source fragmentation for the replies this Host originates. Enough
    // fragments for the largest reply reassembly can complete, cut to the
    // smallest link each family must support (68 and 1280 octets), so a
    // narrowed path never leaves a reply unsent for want of fragments.
    // Identifier leases live for the whole MDL: IPv4 tuples for every TCP
    // flow's remote plus one read pass of distinct echo peers; IPv6 leases
    // for one read pass of fragmented replies per second over the MDL.
    // Beyond them a reply is sent whole when it fits, otherwise not at all.
    fn tun_datagrams(ipv4: bool, peer_reassembly: Option<u32>) -> ntcp_host::DatagramLimits {
        let (largest, room) = if ipv4 {
            (IPV4_DATAGRAM - IP_HEADER, 68 - IP_HEADER)
        } else {
            (IPV6_DATAGRAM - IPV6_HEADER, 1280 - IPV6_HEADER - 8)
        };
        let lifetime = ntcp_host::DEFAULT_LIFETIME_SECONDS;
        ntcp_host::DatagramLimits {
            max_fragments: largest.div_ceil(room & !7),
            identifiers: ntcp_host::IdentifierLimits {
                lifetime_seconds: lifetime,
                ipv4_tuples: if ipv4 { MAX_FLOWS + BUDGET } else { 0 },
                ipv6_leases: if ipv4 { 0 } else { BUDGET * lifetime as usize },
            },
            connectionless: ntcp_host::ConnectionlessSizing::default(),
            peer_reassembly_ipv4: peer_reassembly.filter(|_| ipv4),
            peer_reassembly_ipv6: peer_reassembly.filter(|_| !ipv4),
            // The Echo adjunct (RFC 4821 section 10.3) confirms larger
            // connectionless sizes for the destinations of fragmented
            // replies: one entry per flow and per read pass of Echo peers.
            adjunct: ntcp_host::AdjunctLimits {
                paths: MAX_FLOWS + BUDGET,
                ..Default::default()
            },
        }
    }

    fn invalid(message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }

    fn engine(error: EndpointError) -> io::Error {
        io::Error::other(format!("TCP engine: {error:?}"))
    }

    fn fill_secret(read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<[u8; 32]> {
        let mut secret = [0; 32];
        fill_bytes(&mut secret, read)?;
        Ok(secret)
    }

    fn fill_bytes(
        secret: &mut [u8],
        mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<()> {
        let mut filled = 0;
        while filled < secret.len() {
            match read(&mut secret[filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "getrandom made no progress",
                    ));
                }
                Ok(count) if count <= secret.len() - filled => filled += count,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "getrandom returned an invalid length",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
    //= type=implementation
    //= reason=Bounded evidence: initialized OS CSPRNG acquisition with error propagation, combined with core HMAC key dependence; tests do not prove entropy or confidentiality.
    //# F() MUST NOT be computable from the outside (MUST-9), or
    //# an attacker could still guess at sequence numbers from the ISN used
    //# for some other connection.

    // The runtime must provide a confidential, unpredictable key. Flags 0 waits
    // for Linux's CSPRNG to initialize; errors abort startup without fallback.
    fn acquire_secret() -> io::Result<[u8; 32]> {
        fill_secret(getrandom)
    }

    // The Host's identifier entropy: the same blocking acquisition.
    fn os_entropy(bytes: &mut [u8]) -> io::Result<()> {
        fill_bytes(bytes, getrandom)
    }

    fn getrandom(buffer: &mut [u8]) -> io::Result<usize> {
        // SAFETY: buffer is exclusively borrowed and writable for exactly
        // buffer.len() bytes throughout the syscall; getrandom retains no pointer.
        let count = unsafe { libc::getrandom(buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if count < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(count as usize)
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
    //#   A TCP implementation MUST silently discard an incoming SYN segment
    //# |  that is addressed to a broadcast or multicast address [(MUST-57)].

    // This parser rejects address classes; Endpoint additionally validates the
    // configured interface subnet before processing TCP.
    fn unicast(ip: Ipv4Addr) -> bool {
        // Reject unspecified, multicast and reserved IPs.
        ip.octets()[0] != 0 && ip.octets()[0] < 224
    }

    // The active open's originated Record Route and Timestamp request with
    // the registrations the operator expects on its path
    // (NTCP_ORIGINATE_RR, NTCP_ORIGINATE_TS); the stack never infers hop
    // counts. Both travel on an explicit empty source route, the direct
    // route RR/TS opens require. None when neither is set.
    fn origination(
        record_route: Option<&str>,
        timestamp: Option<&str>,
    ) -> io::Result<
        Option<(
            ntcp::OutgoingIpv4Options,
            ntcp::ExpectedRegistrations<'static>,
        )>,
    > {
        if record_route.is_none() && timestamp.is_none() {
            return Ok(None);
        }
        let counts = |slots: &str, expected: &str| -> Option<(u8, u8)> {
            let number = |value: &str| {
                value
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| value.parse::<u8>().ok())
                    .flatten()
            };
            Some((number(slots)?, number(expected)?))
        };
        let mut options = ntcp::OutgoingIpv4Options {
            source_route: Some(
                ntcp::SourceRoute::new(&[], false).map_err(|_| invalid("empty source route"))?,
            ),
            ..Default::default()
        };
        let mut expected = ntcp::ExpectedRegistrations::default();
        if let Some(value) = record_route {
            let (slots, count) = value
                .split_once(',')
                .and_then(|(slots, expected)| counts(slots, expected))
                .ok_or_else(|| invalid("NTCP_ORIGINATE_RR must be SLOTS,EXPECTED"))?;
            options.record_route_slots = Some(slots);
            expected.record_route = Some(count);
        }
        if let Some(value) = timestamp {
            let mut fields = value.split(',');
            let request = match (fields.next(), fields.next(), fields.next(), fields.next()) {
                (Some(form), Some(slots), Some(count), None) => {
                    counts(slots, count).and_then(|(slots, count)| match form {
                        "times" => Some((ntcp::TimestampRequest::Times(slots), count)),
                        "addresses" => Some((ntcp::TimestampRequest::AddressTimes(slots), count)),
                        _ => None,
                    })
                }
                _ => None,
            };
            let (request, count) = request.ok_or_else(|| {
                invalid("NTCP_ORIGINATE_TS must be times|addresses,SLOTS,EXPECTED")
            })?;
            options.timestamp = Some(request);
            expected.timestamp = Some(ntcp::ExpectedTimestamps::Count(count));
        }
        Ok(Some((options, expected)))
    }

    fn options_enabled(value: Option<&str>) -> io::Result<bool> {
        match value {
            None => Ok(false),
            Some("1") => Ok(true),
            _ => Err(invalid("NTCP_IPV4_OPTIONS must be exactly 1 or unset")),
        }
    }

    fn build_ipv4_options(
        packet: &mut [u8],
        transmit: ntcp::Transmit,
        timestamps: &mut dyn ntcp::Ipv4TimestampProvider,
    ) -> io::Result<usize> {
        let (IpAddr::V4(source), IpAddr::V4(destination)) =
            (transmit.ip.source, transmit.ip.destination)
        else {
            return Err(invalid("expected IPv4 transmit addresses"));
        };
        if !unicast(source) || !unicast(destination) {
            return Err(invalid("invalid outgoing IPv4 address"));
        }
        let capacity = packet.len().min(MTU);
        ntcp_ip::encode_with(&mut packet[..capacity], transmit, timestamps)
            .map_err(|_| invalid("invalid outgoing IPv4 packet or MTU exceeded"))
    }

    const IPV6_HEADER: usize = 40;

    fn unicast_v6(ip: Ipv6Addr) -> bool {
        // Reject deprecated site-local, mapped IPv4 and loopback addresses.
        // A link-local address is accepted: it belongs to the TUN link, the
        // only link (and so the only zone, RFC 4007 section 6) this
        // forwarder has, and is carried with that zone.
        !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && ip.segments()[0] & 0xffc0 != 0xfec0
            && ip.to_ipv4_mapped().is_none()
    }

    // The zone of `ip` on the TUN link `link`: Some exactly for a
    // link-local address.
    fn zone(ip: IpAddr, link: path::LinkId) -> Option<path::LinkId> {
        matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()).then_some(link)
    }

    fn build_ipv6(packet: &mut [u8], transmit: ntcp::Transmit) -> io::Result<usize> {
        let (IpAddr::V6(source), IpAddr::V6(destination)) =
            (transmit.ip.source, transmit.ip.destination)
        else {
            return Err(invalid("expected IPv6 transmit addresses"));
        };
        if !unicast_v6(source) || !unicast_v6(destination) {
            return Err(invalid("invalid outgoing IPv6 address"));
        }
        let capacity = packet.len().min(MTU);
        ntcp_ip6::encode(&mut packet[..capacity], transmit)
            .map_err(|_| invalid("invalid outgoing IPv6 base-header packet"))
    }

    // The peer of an active open through the TUN whose interface index is
    // `interface`: a link-local peer names that interface as its scope (it
    // is on the TUN link; any other zone is not this forwarder's), any
    // other peer carries no scope. The returned address is unscoped; the
    // open takes the TUN link as its zone.
    fn checked_peer(value: &str, local: IpAddr, interface: u32) -> io::Result<SocketAddr> {
        let peer: SocketAddr = value
            .parse()
            .map_err(|_| invalid("invalid peer socket address"))?;
        let scope = match peer {
            SocketAddr::V6(ip) if ip.flowinfo() == 0 => ip.scope_id(),
            SocketAddr::V6(_) => u32::MAX,
            SocketAddr::V4(_) => 0,
        };
        let link_local = matches!(peer.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local());
        if peer.is_ipv4() != local.is_ipv4()
            || peer.port() == 0
            || scope != if link_local { interface } else { 0 }
            || !match peer.ip() {
                IpAddr::V4(ip) => unicast(ip),
                IpAddr::V6(ip) => unicast_v6(ip),
            }
        {
            return Err(invalid(
                "peer must be unicast in the local address family, scoped to the TUN interface exactly when link-local",
            ));
        }
        Ok(SocketAddr::new(peer.ip(), peer.port()))
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
    //= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
    //# Setting the DF bit implies the use of Path MTU Discovery as described
    //# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
    //# that implements PAWS MUST also implement Path MTU Discovery.
    //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
    //# The destination host MUST (if possible) add the current timestamp to
    //# a Timestamp option before passing the option to the transport layer
    //# or to ICMP for processing.
    //= https://www.rfc-editor.org/rfc/rfc3168#section-5
    //= type=implementation
    //= reason=Direct-TCP IPv6 base-header adapter extracts the identical ECN field from Traffic Class of each complete datagram (received fragments are first reassembled by the Host); received extension headers pass the Host's extension receive profile first; originated extension headers, source fragmentation and jumbograms are scoped adapter limits.
    //# Bits 6 and 7 in the IPv4 TOS octet are designated as the ECN field. The IPv4 TOS octet corresponds to the Traffic Class octet in IPv6, and the ECN field is defined identically in both cases.
    fn input_frame(
        network: &mut TunHost,
        endpoint: &mut Endpoint,
        time: u64,
        packet: &[u8],
        local: IpAddr,
        options_enabled: bool,
        timestamps: &mut dyn ntcp::Ipv4TimestampProvider,
    ) -> io::Result<()> {
        if local != network.local || options_enabled != network.options_enabled {
            return Ok(());
        }
        // Preserve IPv4 trailing-padding acceptance, passing only the complete
        // IP frame to canonical authority and the exact-bounds codec.
        let packet = if packet.first().is_some_and(|b| b >> 4 == 4) {
            let Some(total) = packet.get(2..4) else {
                return Ok(());
            };
            let total = usize::from(u16::from_be_bytes([total[0], total[1]]));
            let Some(frame) = packet.get(..total) else {
                return Ok(());
            };
            frame
        } else {
            packet
        };
        // Reassembly precedes classification; the completed datagram's
        // buffer is restored whatever the outcome.
        let mut completed = std::mem::take(&mut network.completed);
        let result = input_datagram(network, endpoint, time, packet, &mut completed, timestamps);
        network.completed = completed;
        result
    }

    fn input_datagram(
        network: &mut TunHost,
        endpoint: &mut Endpoint,
        time: u64,
        packet: &[u8],
        completed: &mut [u8],
        timestamps: &mut dyn ntcp::Ipv4TimestampProvider,
    ) -> io::Result<()> {
        // A TUN carries IP packets only: no link-layer multicast arrival.
        // Destination processing happens once, here; retention and replay
        // keep its result.
        let Ok(Some(datagram)) = network.host.receive_processed(
            network.ingress,
            time,
            packet,
            false,
            completed,
            Some(timestamps),
        ) else {
            return Ok(());
        };
        let Ok(decoded) = network.host.decode_datagram(datagram) else {
            return Ok(());
        };
        if decoded.protocol == if decoded.ip.source.is_ipv4() { 1 } else { 58 } {
            // The single Host dispatcher classifies, correlates and applies
            // ICMP and answers Echo Requests; a reserved owner's report comes
            // back unapplied to retain.
            if let Some(IcmpDispatch::Deferred(deferred)) =
                silent(network.host.input_icmp_datagram(endpoint, time, datagram))?
            {
                network.retain(Retained::Icmp(deferred), None)?;
            }
            return Ok(());
        }
        if let Some(owner) = network.owner(endpoint, datagram)
            && endpoint.is_output_reserved(owner)
        {
            return network.retain(Retained::Tcp(owner), Some(datagram));
        }
        silent(network.host.input_datagram(
            endpoint,
            time,
            datagram,
            ntcp::RxPacketMetadata::default(),
            network.dscp,
        ))?;
        Ok(())
    }

    fn build_frame(
        packet: &mut [u8],
        transmit: ntcp::Transmit,
        timestamps: &mut dyn ntcp::Ipv4TimestampProvider,
    ) -> io::Result<usize> {
        match transmit.ip.source {
            IpAddr::V4(_) => build_ipv4_options(packet, transmit, timestamps),
            IpAddr::V6(_) => build_ipv6(packet, transmit),
        }
    }

    fn tun_v6_policy(local: Ipv6Addr) -> impl Fn(AddressValidation) -> bool {
        let valid = |ip| matches!(ip, IpAddr::V6(ip) if unicast_v6(ip));
        move |request| match request {
            AddressValidation::Bind { local: bind } => bind == IpAddr::V6(local) && valid(bind),
            AddressValidation::Open {
                local: source,
                remote: destination,
            } => source == IpAddr::V6(local) && valid(source) && valid(destination),
            AddressValidation::Route {
                source,
                destination,
                hop,
            } => source == IpAddr::V6(local) && valid(source) && valid(destination) && valid(hop),
            AddressValidation::Incoming {
                source,
                destination,
            } => destination == IpAddr::V6(local) && valid(source) && valid(destination),
        }
    }

    // Whether the TUN's address `address` (its scope `scope_id`) places
    // `local` on the TUN link: both global unicast and unscoped, or both
    // link-local with `address` scoped to the TUN (interface index
    // `interface`); distinct, and in the same subnet.
    fn checked_interface_ipv6(
        local: Ipv6Addr,
        address: Ipv6Addr,
        mask: u128,
        scope_id: u32,
        interface: u32,
    ) -> io::Result<()> {
        let prefix = mask.leading_ones();
        if mask != u128::MAX.checked_shl(128 - prefix).unwrap_or(0) {
            return Err(invalid("noncontiguous IPv6 interface netmask"));
        }
        let global = |ip: Ipv6Addr| ip.segments()[0] & 0xe000 == 0x2000;
        let scoped = if local.is_unicast_link_local() {
            address.is_unicast_link_local() && scope_id == interface
        } else {
            global(local) && global(address) && scope_id == 0
        };
        if !unicast_v6(local)
            || !unicast_v6(address)
            || !scoped
            || local == address
            || u128::from(local) & mask != u128::from(address) & mask
        {
            return Err(invalid(
                "local IPv6 address must be a distinct global-unicast or TUN link-local address in the TUN interface subnet",
            ));
        }
        Ok(())
    }

    // Whether the kernel's address `ip` (scope `scope_id`) is `local` on
    // the TUN with interface index `interface`. Any kernel-owned duplicate
    // has a local route that bypasses TUN, including addresses assigned to
    // another interface. A link-local address is one only in its own zone:
    // the same address on another interface is a different address.
    fn kernel_duplicate(local: Ipv6Addr, ip: Ipv6Addr, scope_id: u32, interface: u32) -> bool {
        ip == local && (!local.is_unicast_link_local() || scope_id == interface)
    }

    // The TUN device's actual interface name.
    fn interface_request(tun: &Tun) -> io::Result<libc::ifreq> {
        // SAFETY: zero initializes ifreq; the live TUN fd writes its actual name.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNGETIFF, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(request)
    }

    // The TUN device's actual interface index: its Host link's key and the
    // scope of its link-local addresses.
    fn interface_index(tun: &Tun) -> io::Result<u32> {
        let request = interface_request(tun)?;
        // SAFETY: the kernel NUL-terminated the name it wrote.
        let index = unsafe { libc::if_nametoindex(request.ifr_name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(index)
    }

    fn interface_ipv6(tun: &Tun, local: Ipv6Addr, interface: u32) -> io::Result<()> {
        let request = interface_request(tun)?;
        let mut addresses = std::ptr::null_mut();
        // SAFETY: getifaddrs initializes the list pointer on success.
        if unsafe { libc::getifaddrs(&mut addresses) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found = false;
        let mut kernel_owned = false;
        let mut cursor = addresses;
        // SAFETY: traverse the live getifaddrs list, checking nullable addresses
        // and family before casting; names are NUL-terminated by the kernel.
        unsafe {
            let name = std::ffi::CStr::from_ptr(request.ifr_name.as_ptr());
            while let Some(entry) = cursor.as_ref() {
                if !entry.ifa_addr.is_null() && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET6
                {
                    let address = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                    let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
                    kernel_owned |= kernel_duplicate(local, ip, address.sin6_scope_id, interface);
                    if std::ffi::CStr::from_ptr(entry.ifa_name) == name
                        && !entry.ifa_netmask.is_null()
                        && (*entry.ifa_netmask).sa_family as i32 == libc::AF_INET6
                    {
                        let mask = &*entry.ifa_netmask.cast::<libc::sockaddr_in6>();
                        found |= checked_interface_ipv6(
                            local,
                            ip,
                            u128::from_be_bytes(mask.sin6_addr.s6_addr),
                            address.sin6_scope_id,
                            interface,
                        )
                        .is_ok();
                    }
                }
                cursor = entry.ifa_next;
            }
            libc::freeifaddrs(addresses);
        }
        if kernel_owned {
            Err(invalid("local IPv6 address is already owned by the kernel"))
        } else if found {
            Ok(())
        } else {
            Err(invalid(
                "local IPv6 address must be a distinct global-unicast or TUN link-local address in the TUN interface subnet",
            ))
        }
    }

    fn open_tun(name: &str) -> io::Result<Tun> {
        Tun::open(name)
    }

    fn prefix_length(mask: u32) -> io::Result<u8> {
        let prefix = mask.leading_ones();
        if mask != u32::MAX.checked_shl(32 - prefix).unwrap_or(0) {
            return Err(invalid("noncontiguous interface netmask"));
        }
        Ok(prefix as u8)
    }

    fn checked_interface_subnet(
        local: Ipv4Addr,
        address: Ipv4Addr,
        mask: u32,
    ) -> io::Result<(Ipv4Addr, u8)> {
        let prefix = prefix_length(mask)?;
        if u32::from(local) & mask != u32::from(address) & mask {
            return Err(invalid(
                "local IPv4 address must lie in the TUN interface subnet; unrelated routed endpoint addresses are unsupported",
            ));
        }
        Ok((address, prefix))
    }

    fn tun_address_policy(
        local: Ipv4Addr,
        subnet: (Ipv4Addr, u8),
    ) -> impl Fn(AddressValidation) -> bool {
        // The subnet is queried from this TUN, not a union of unrelated interfaces.
        // checked_interface_subnet validates the prefix and local/subnet relationship.
        let (address, prefix) = subnet;
        let valid = move |ip: IpAddr| match ip {
            IpAddr::V4(ip) => {
                unicast(ip)
                    && (prefix > 30 || u32::from(ip) != (u32::from(address) | (u32::MAX >> prefix)))
            }
            IpAddr::V6(_) => false,
        };
        move |request| match request {
            AddressValidation::Bind { local: bind } => bind == IpAddr::V4(local) && valid(bind),
            AddressValidation::Open {
                local: source,
                remote: destination,
            } => source == IpAddr::V4(local) && valid(source) && valid(destination),
            AddressValidation::Route {
                source,
                destination,
                hop,
            } => source == IpAddr::V4(local) && valid(source) && valid(destination) && valid(hop),
            AddressValidation::Incoming {
                source,
                destination,
            } => destination == IpAddr::V4(local) && valid(source) && valid(destination),
        }
    }

    fn interface_subnet(tun: &Tun, local: Ipv4Addr) -> io::Result<(Ipv4Addr, u8)> {
        // SAFETY: zero initializes every ifreq union member and the name buffer.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        // SAFETY: live TUN fd and writable, correctly sized ifreq. Querying the
        // actual name also handles kernel-expanded names such as tun%d.
        if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNGETIFF, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        // SAFETY: the socket is live and request contains the kernel's interface name.
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFNETMASK, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful SIOCGIFNETMASK initialized this union member.
        let mask = unsafe { request.ifr_ifru.ifru_netmask };
        if i32::from(mask.sa_family) != libc::AF_INET {
            return Err(invalid("expected an IPv4 interface netmask"));
        }
        // sockaddr_in's network-order address follows its two-byte port.
        let mask = u32::from_be_bytes([
            mask.sa_data[2] as u8,
            mask.sa_data[3] as u8,
            mask.sa_data[4] as u8,
            mask.sa_data[5] as u8,
        ]);
        // SAFETY: the live socket and kernel-returned interface name remain valid.
        if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFADDR, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful SIOCGIFADDR initialized this union member.
        let address = unsafe { request.ifr_ifru.ifru_addr };
        if i32::from(address.sa_family) != libc::AF_INET {
            return Err(invalid("expected an IPv4 interface address"));
        }
        let address = Ipv4Addr::new(
            address.sa_data[2] as u8,
            address.sa_data[3] as u8,
            address.sa_data[4] as u8,
            address.sa_data[5] as u8,
        );
        checked_interface_subnet(local, address, mask)
    }

    struct Flow {
        id: ConnectionId,
        pending: [u8; 4096],
        start: usize,
        end: usize,
        shutdown: bool,
    }

    impl Flow {
        fn new(id: ConnectionId) -> Self {
            Self {
                id,
                pending: [0; 4096],
                start: 0,
                end: 0,
                shutdown: false,
            }
        }

        // One bounded chunk per flow. Never read again until all pending bytes
        // have been accepted by TCP, even when peer FIN has already arrived.
        fn drive(&mut self, endpoint: &mut Endpoint) -> io::Result<bool> {
            if self.shutdown || endpoint.is_output_reserved(self.id) {
                return Ok(false);
            }
            let mut progress = false;
            if self.start == self.end {
                match endpoint.read(self.id, &mut self.pending) {
                    Ok(0) => {
                        endpoint.shutdown(self.id).map_err(engine)?;
                        self.shutdown = true;
                        return Ok(true);
                    }
                    Ok(count) => {
                        self.start = 0;
                        self.end = count;
                        progress = true;
                    }
                    Err(EndpointError::Connection(Error::WouldBlock)) => return Ok(false),
                    Err(error) => return Err(engine(error)),
                }
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
            //# As a result of implementation differences and middlebox interactions,
            //# new applications SHOULD NOT employ the TCP urgent mechanism (SHLD-13).
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
            //# New applications SHOULD NOT set the URGENT flag [39] due to
            //# implementation differences and middlebox issues (SHLD-13).
            match endpoint.write(self.id, &self.pending[self.start..self.end]) {
                Ok(count) => {
                    self.start += count;
                    progress |= count != 0;
                }
                Err(EndpointError::Connection(Error::WouldBlock)) => {}
                Err(error) => return Err(engine(error)),
            }
            Ok(progress)
        }
    }

    // Transport time for the Endpoint and the Host: CLOCK_BOOTTIME
    // microseconds, each sample's measured suspend passed to the Endpoint. A
    // provider failure or a rejected sample ends this loop with its error,
    // never a frozen clock.
    struct TransportTime(ntcp_clock::TransportClock);

    impl TransportTime {
        fn new() -> io::Result<Self> {
            ntcp_clock::TransportClock::new()
                .map(Self)
                .map_err(io::Error::other)
        }

        fn ticks(&mut self) -> io::Result<u64> {
            self.0.sample().map(|s| s.ticks).map_err(io::Error::other)
        }

        fn now(&mut self, endpoint: &mut Endpoint) -> io::Result<u64> {
            let sample = self.0.sample().map_err(io::Error::other)?;
            if sample.suspended != 0 {
                endpoint
                    .resume(sample.ticks, sample.suspended)
                    .map_err(engine)?;
            }
            Ok(sample.ticks)
        }
    }

    // TCP frames on a discovery-disabled IPv4 route or path that wait for an
    // Identification (the RFC 6864 ceiling of their tuple). Only such a frame waits: it keeps its owner's
    // reservation, evidence ticket and bytes and is retried at its own time
    // while other owners' output continues, as the native runtime's
    // scheduler retries only the affected entry. An owner has at most one
    // reserved frame, so the connections plus the stateless lane bound the
    // set; its storage precedes selection.
    struct IdentifierHeld {
        frames: Vec<HeldFrame>,
        free: Vec<Vec<u8>>,
    }

    struct HeldFrame {
        frame: PendingFrame,
        bytes: Vec<u8>,
        retry_at: u64,
    }

    impl IdentifierHeld {
        fn new(owners: usize) -> io::Result<Self> {
            let allocation = |_| host_error(ntcp_host::Error::Allocation);
            let mut frames = Vec::new();
            frames.try_reserve_exact(owners).map_err(allocation)?;
            let mut free = Vec::new();
            free.try_reserve_exact(owners).map_err(allocation)?;
            for _ in 0..owners {
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(MTU).map_err(allocation)?;
                free.push(bytes);
            }
            Ok(Self { frames, free })
        }

        // When an identifier is withheld: at the allocator's stated time,
        // otherwise (none stated) at the loop's next tick.
        fn retry_at(time: u64, backpressure: ntcp_host::IdentifierBackpressure) -> u64 {
            match backpressure {
                ntcp_host::IdentifierBackpressure::Exhausted { retry_at } => {
                    retry_at.max(time.saturating_add(1))
                }
                _ => time.saturating_add(TICK_US),
            }
        }

        // Set `frame` (its bytes in `bytes`) aside; returned when no storage
        // is left.
        fn hold(
            &mut self,
            frame: PendingFrame,
            bytes: &[u8],
            retry_at: u64,
        ) -> Result<(), PendingFrame> {
            let Some(mut storage) = self.free.pop() else {
                return Err(frame);
            };
            if bytes.len() > storage.capacity() {
                self.free.push(storage);
                return Err(frame);
            }
            storage.clear();
            storage.extend_from_slice(bytes);
            self.frames.push(HeldFrame {
                frame,
                bytes: storage,
                retry_at,
            });
            Ok(())
        }

        // The oldest frame due at `time`, its bytes copied back to `output`.
        fn due(&mut self, time: u64, output: &mut [u8]) -> Option<PendingFrame> {
            let index = self.frames.iter().position(|held| held.retry_at <= time)?;
            let held = self.frames.remove(index);
            output[..held.bytes.len()].copy_from_slice(&held.bytes);
            self.free.push(held.bytes);
            Some(held.frame)
        }

        fn is_empty(&self) -> bool {
            self.frames.is_empty()
        }

        fn next_retry(&self) -> Option<u64> {
            self.frames.iter().map(|held| held.retry_at).min()
        }
    }

    struct PendingFrame {
        attempt: ntcp::TransmitAttempt,
        context: Option<EgressContext>,
        ticket: Option<SubmissionTicket>,
        len: usize,
        blocked: bool,
    }

    // A segment is built after the base header (`build_frame`). Once its
    // authority names the path, an SR route's Segment Routing Header goes
    // between them (`Host::header_plan`) and the IPv6 header is encoded
    // again over the final destination; other paths keep the frame.
    fn place_routed(
        host: &Host,
        endpoint: &Endpoint,
        context: EgressContext,
        output: &mut [u8],
        held: &mut PendingFrame,
        header_len: usize,
    ) -> Result<(), ntcp_host::Error> {
        let plan = host.header_plan(host.egress_snapshot(&context)?.key())?;
        if plan.segments.is_empty() {
            return Ok(());
        }
        let transmit = endpoint
            .transmit_attempt_packet(held.attempt)
            .ok_or(ntcp_host::Error::Obsolete)?;
        let len = plan
            .len
            .checked_add(transmit.len)
            .filter(|&n| n <= output.len().min(MTU))
            .ok_or(ntcp_host::Error::Obsolete)?;
        output.copy_within(header_len..header_len + transmit.len, plan.len);
        held.len =
            ntcp_ip6::encode_tcp_routed(&mut output[..len], transmit, plan.segments, transmit.len)
                .map_err(|_| ntcp_host::Error::Obsolete)?;
        Ok(())
    }

    // The one physical TUN call, as the Host transaction's backend outcome.
    // This embedding retries the identical attempt after a refusal or EINTR;
    // any other error is an unknown outcome, kept for the caller.
    fn tun_transmit(
        backend: &mut impl PacketIo,
        frame: &[u8],
        failure: &mut Option<io::Error>,
    ) -> BackendOutcome {
        match backend.transmit(frame) {
            Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => BackendOutcome::WouldBlock,
            Err(error) => {
                *failure = Some(error);
                BackendOutcome::Unknown
            }
        }
    }

    // This one physical backend implements only its assigned opaque L3
    // forwarder, never arbitrary neighbor mappings.
    fn tun_egress(port: path::LinkId, link: path::LinkId, next_hop: path::ResolvedNextHop) -> bool {
        link == port && next_hop == path::ResolvedNextHop::Forwarder(path::ForwarderId(1))
    }

    fn transmit_frames(
        network: &mut TunHost,
        endpoint: &mut Endpoint,
        time: u64,
        output: &mut [u8],
        pending: &mut Option<PendingFrame>,
        header_len: usize,
        timestamps: &mut dyn ntcp::Ipv4TimestampProvider,
        backend: &mut impl PacketIo,
    ) -> io::Result<bool> {
        // The change service publishes connection results and serves every
        // dirty client; one that cannot rebind stays dirty for the next pass.
        // A blocked selected packet below exposes that failure and pauses output.
        if let Ok(report) = network.host.service_changes(endpoint, time)
            && let Some(error) = report.first_error
        {
            eprintln!(
                "path change service left {} client(s) pending: {error:?}",
                report.failed
            );
        }
        // True when the budget ended the pass with output possibly left.
        for _ in 0..BUDGET {
            if let Some(frame) = pending
                .is_none()
                .then(|| network.identifier_held.due(time, output))
                .flatten()
            {
                // A frame waiting for an identifier is tried again first.
                *pending = Some(frame);
            } else if pending.is_none() {
                // A stateless reply is sized for the path the Host selects
                // for it now, not when it was queued.
                let (polled, attempt) =
                    match endpoint.poll_reserved_transmit_with_path_provider(
                        time,
                        &mut output[header_len..],
                        1,
                        &mut network.host,
                    ) {
                        Ok(polled) => polled,
                        // Every reservation is held by a frame waiting for an
                        // identifier: nothing else can be selected now.
                        Err(EndpointError::OutputReserved)
                            if !network.identifier_held.is_empty() =>
                        {
                            return Ok(false);
                        }
                        Err(error) => return Err(engine(error)),
                    };
                let Some(packet) = polled.packet else {
                    // Held frames keep their owners' reservations, which
                    // count as pending output: only their retry time wakes
                    // the loop for them.
                    if !polled.more_work || !network.identifier_held.is_empty() {
                        return Ok(false);
                    }
                    continue;
                };
                let attempt =
                    attempt.ok_or_else(|| io::Error::other("missing transmit attempt"))?;
                // Origin recording samples `timestamps` only for a Timestamp
                // slot it writes; a frame held for retry keeps these bytes
                // and its time.
                let len = match build_frame(output, packet, timestamps) {
                    Ok(len) => len,
                    Err(error) => {
                        // Encoding failed before any backend call. Keep core's
                        // selected bytes/accounting for safe suffix reselection.
                        endpoint.reject_unsubmitted(attempt).map_err(engine)?;
                        return Err(error);
                    }
                };
                *pending = Some(PendingFrame {
                    attempt,
                    context: None,
                    ticket: None,
                    len,
                    blocked: false,
                });
            }
            let held = pending.as_mut().unwrap();
            // Authority and the attempt's single evidence reservation precede
            // any backend call; a held frame keeps both across retries.
            let prepared = match (held.context, held.ticket.take()) {
                (Some(context), Some(ticket)) => Ok((context, ticket)),
                (Some(context), None) => network
                    .host
                    .submission_ticket(endpoint, context)
                    .map(|ticket| (context, ticket)),
                (None, _) => network
                    .host
                    .egress_context(endpoint, held.attempt)
                    .and_then(|context| {
                        place_routed(&network.host, endpoint, context, output, held, header_len)?;
                        // Placed exactly once: a pass after a failed ticket
                        // keeps these bytes and asks for the ticket again.
                        held.context = Some(context);
                        Ok((context, network.host.submission_ticket(endpoint, context)?))
                    }),
            };
            let refused: Result<(), _> = match prepared {
                Ok((context, ticket)) => {
                    // RFC 1191 section 6.6: on an IPv4 route or path whose
                    // owner disabled discovery the packet leaves without DF,
                    // with an Identification leased for this physical
                    // attempt. Without one only this frame is held, never
                    // sent with a reused value; other owners' output goes on.
                    if network.host.clears_dont_fragment(context)
                        && let Err(backpressure) =
                            network.host.lease_df_clear(time, &mut output[..held.len])
                    {
                        held.context = Some(context);
                        held.ticket = Some(ticket);
                        if !held.blocked {
                            eprintln!("TUN output held for an IPv4 Identification: {backpressure:?}");
                        }
                        held.blocked = true;
                        let len = held.len;
                        let frame = pending.take().unwrap();
                        let retry_at = IdentifierHeld::retry_at(time, backpressure);
                        match network.identifier_held.hold(frame, &output[..len], retry_at) {
                            Ok(()) => continue,
                            // No storage left (not expected: one frame per
                            // owner): the frame stays selected.
                            Err(frame) => {
                                *pending = Some(frame);
                                return Ok(false);
                            }
                        }
                    }
                    // A frame rewritten DF clear for an attempt that did not
                    // leave (the backend would block) goes back to the
                    // atomic header (DF set, Identification 0) when the
                    // owner re-enabled discovery before this retry.
                    if !network.host.clears_dont_fragment(context) {
                        ntcp_host::Host::restore_atomic_header(&mut output[..held.len]);
                    }
                    let mut live = None;
                    let mut unusable = false;
                    let mut failure = None;
                    let frame = &output[..held.len];
                    let port = network.ingress.link();
                    let result =
                        network
                            .host
                            .submit(endpoint, time, ticket, context, frame, 0, |context| {
                                live = Some(context);
                                if !tun_egress(port, context.link, context.next_hop) {
                                    unusable = true;
                                    return BackendOutcome::WouldBlock;
                                }
                                tun_transmit(backend, frame, &mut failure)
                            });
                    match result {
                        Ok(Submission::Submitted) => {
                            *pending = None;
                            network.host.collect(endpoint).map_err(host_error)?;
                            // Yield to retained ingress before selecting more
                            // work for an owner whose reservation just completed.
                            network.replay(endpoint, time)?;
                            continue;
                        }
                        Ok(Submission::Blocked(ticket)) => {
                            held.context = live.or(Some(context));
                            held.ticket = Some(ticket);
                            if !unusable {
                                held.blocked = false;
                                return Ok(false);
                            }
                            Err(ntcp_host::Error::Unsupported)
                        }
                        // Unknown outcome: terminate with the attempt pinned and
                        // its evidence sealed as possibly submitted. Never issue
                        // a not-sent certificate or retry it.
                        Ok(Submission::PossiblySubmitted) => {
                            return Err(
                                failure.unwrap_or_else(|| io::Error::other("unknown TUN outcome"))
                            );
                        }
                        Ok(Submission::Rejected(_) | Submission::Cancelled) => {
                            unreachable!("this backend reports neither outcome")
                        }
                        Err(refused) => {
                            held.context = Some(context);
                            if refused.error == ntcp_host::Error::Obsolete {
                                // Certified unsent: no backend call happened.
                                network.host.cancel_submission(refused.ticket);
                            } else {
                                held.ticket = Some(refused.ticket);
                            }
                            Err(refused.error)
                        }
                    }
                }
                Err(error) => Err(error),
            };
            match refused {
                Err(ntcp_host::Error::Obsolete) => {
                    if !endpoint.reject_unsubmitted(held.attempt).map_err(engine)? {
                        return Err(io::Error::other("stale rejected transmit attempt"));
                    }
                    *pending = None;
                    network.host.collect(endpoint).map_err(host_error)?;
                }
                // The route its owner stated the expected registrations for
                // changed or is gone (RFC 791 section 3.1). This example has
                // no topology knowledge to state them for another route
                // (`Host::revalidate_registration`), so the flow ends: the
                // certainly unsent attempt fails its connection without a
                // reset, and other owners' output goes on.
                Err(ntcp_host::Error::StaleRoute) => {
                    let held = pending.take().unwrap();
                    if let Some(ticket) = held.ticket {
                        network.host.cancel_submission(ticket);
                    }
                    if !endpoint.abandon_transmit(held.attempt).map_err(engine)? {
                        return Err(io::Error::other("stale abandoned transmit attempt"));
                    }
                    eprintln!("TUN flow terminated: its IPv4 registration plan's route changed");
                    network.host.collect(endpoint).map_err(host_error)?;
                }
                result => {
                    if !held.blocked {
                        eprintln!(
                            "TUN output paused: {:?}",
                            result.err().unwrap_or(ntcp_host::Error::Unsupported)
                        );
                    }
                    held.blocked = true;
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    // Bounded UDP echo beside the TCP echo. Requests wait in the Host's
    // bounded flow queue; at most one reply is held here, so a blocked TUN
    // stops reading requests instead of growing storage. Every reply is a
    // real application datagram through the Host's submission transaction,
    // and the flow's correlated ICMP advice is consumed on every pass. In
    // Fragment mode (the default) a reply larger than the connectionless
    // effective size is source-fragmented within the peers' stated
    // reassembly capacity; Refuse mode sends replies whole or not at all.
    struct UdpEcho {
        flow: UdpFlowId,
        send: UdpSend,
        // Holds the largest request the Host can reassemble.
        reply: Vec<u8>,
        // The largest reply, plus room for one fragment when it is split.
        packet: Vec<u8>,
        held: Option<(SocketAddr, usize)>,
        blocked: bool,
        #[cfg(test)]
        notes: Vec<String>,
    }

    impl UdpEcho {
        // Operational reports go to stderr; tests also read them back.
        fn note(&mut self, line: std::fmt::Arguments) {
            eprintln!("{line}");
            #[cfg(test)]
            self.notes.push(line.to_string());
        }

        fn open(
            network: &mut TunHost,
            endpoint: &Endpoint,
            local: SocketAddr,
            config: &EndpointConfig,
            settings: &DatagramSettings,
        ) -> io::Result<Self> {
            // A link-local service address is scoped to the TUN link: the
            // flow receives and answers datagrams of that link only.
            let flow = network
                .host
                .udp_open_scoped(
                    endpoint,
                    local,
                    None,
                    zone(local.ip(), network.ingress.link()),
                    ntcp_host::UdpOptions {
                        dscp: config.dscp,
                        hop_limit: config.hop_limit,
                    },
                )
                .map_err(host_error)?;
            let datagram = if local.is_ipv4() {
                IPV4_DATAGRAM - IP_HEADER
            } else {
                IPV6_DATAGRAM - IPV6_HEADER
            };
            // The flow's default: the operator's mode and stated capacity.
            let send = UdpSend {
                mode: settings.udp_mode,
                peer_capability: settings.peer_reassembly,
            };
            network
                .host
                .udp_set_send(flow, send)
                .map_err(host_error)?;
            Ok(Self {
                flow,
                send,
                reply: vec![0; datagram - UDP_HEADER],
                packet: vec![0; datagram + MTU],
                held: None,
                blocked: false,
                #[cfg(test)]
                notes: Vec::new(),
            })
        }

        fn drive(
            &mut self,
            network: &mut TunHost,
            endpoint: &Endpoint,
            time: u64,
            backend: &mut impl PacketIo,
        ) -> io::Result<bool> {
            let mut progress = false;
            // Advice concerns replies already sent; any shared decrease it
            // caused is already the budget every later reply is held to.
            for _ in 0..BUDGET {
                match network.host.udp_event(self.flow).map_err(host_error)? {
                    Some(UdpEvent::PacketTooBig {
                        remote,
                        mtu,
                        dropped_len,
                    }) => self.note(format_args!(
                        "UDP echo reply to {remote} ({dropped_len} octets) dropped by the \
                         path (next-hop MTU {mtu:?}); later replies use the reduced budget"
                    )),
                    Some(UdpEvent::NetworkError { remote, error }) => {
                        self.note(format_args!("UDP echo reply to {remote} failed: {error:?}"))
                    }
                    None => break,
                }
                progress = true;
            }
            // A shared change to the pinned path: report the new limit and
            // reconsider a held reply against it. Echoes are never
            // truncated: one that no longer fits what the mode can send (in
            // Refuse mode the unfragmented limit) is refused.
            if let Some(change) = network
                .host
                .udp_path_change(self.flow)
                .map_err(host_error)?
            {
                self.note(format_args!(
                    "UDP echo path to {} changed: MMS_S {}, payload limit {}",
                    change.destination, change.mms_s, change.max_payload
                ));
                if let Some((peer, len)) = self.held
                    && peer.ip() == change.destination
                {
                    if self.send.mode == UdpSendMode::Refuse {
                        if len > change.max_payload {
                            self.note(format_args!(
                                "UDP echo of {len} octets to {peer} refused: exceeds the \
                                 changed path payload limit of {}",
                                change.max_payload
                            ));
                            self.held = None;
                            self.blocked = false;
                        }
                    } else if let Ok(limits) = network.host.udp_datagram_limits(
                        endpoint,
                        self.flow,
                        Some(peer.ip()),
                        None,
                    ) && len > limits.max_payload
                    {
                        self.note(format_args!(
                            "UDP echo of {len} octets to {peer} refused: exceeds the changed \
                             datagram limit of {} (peer reassembly capacity {})",
                            limits.max_payload, limits.guarantee
                        ));
                        self.held = None;
                        self.blocked = false;
                    }
                }
                progress = true;
            }
            for _ in 0..BUDGET {
                let Some((peer, len)) = self.held else {
                    match network
                        .host
                        .udp_receive(self.flow, &mut self.reply)
                        .map_err(host_error)?
                    {
                        Some(request) => self.held = Some(request),
                        None => break,
                    }
                    progress = true;
                    continue;
                };
                let sent = if self.send.mode == UdpSendMode::Refuse {
                    self.send_whole(network, endpoint, time, backend, peer, len)?
                } else {
                    self.send_datagram(network, endpoint, time, backend, peer, len)?
                };
                match sent {
                    Sent::Done => {}
                    Sent::Blocked => {
                        self.blocked = true;
                        break;
                    }
                }
                self.held = None;
                self.blocked = false;
                progress = true;
            }
            Ok(progress)
        }

        // Refuse mode: one unfragmented datagram through `udp_send`, refused
        // with the path's unfragmented payload limit.
        fn send_whole(
            &mut self,
            network: &mut TunHost,
            endpoint: &Endpoint,
            time: u64,
            backend: &mut impl PacketIo,
            peer: SocketAddr,
            len: usize,
        ) -> io::Result<Sent> {
            // Size the reply against the current path before building it.
            match network
                .host
                .udp_path_limits(endpoint, self.flow, Some(peer.ip()))
            {
                Ok(limits) if len > limits.max_payload => {
                    self.note(format_args!(
                        "UDP echo of {len} octets to {peer} refused: exceeds the path \
                         payload limit of {}; replies are never fragmented",
                        limits.max_payload
                    ));
                    return Ok(Sent::Done);
                }
                // The send below reports any failure of this authority.
                _ => {}
            }
            let mut unusable = false;
            let mut failure = None;
            let port = network.ingress.link();
            let result = network.host.udp_send(
                endpoint,
                time,
                self.flow,
                Some(peer),
                &self.reply[..len],
                &mut self.packet,
                |egress, frame| {
                    if !tun_egress(port, egress.link, egress.next_hop) {
                        unusable = true;
                        return BackendOutcome::NotSubmitted;
                    }
                    tun_transmit(backend, frame, &mut failure)
                },
            );
            match result {
                Ok(UdpSent::Submitted(_)) => {}
                // Same contract as TCP output: an unknown outcome ends
                // the runtime rather than claiming or repeating it.
                Ok(UdpSent::PossiblySubmitted(_)) => {
                    return Err(failure.unwrap_or_else(|| io::Error::other("unknown TUN outcome")));
                }
                // Nothing runs between the query above and this send, so
                // the query already refused whatever this would; this is
                // the send's own enforcement of the same limit.
                Err(UdpSendError::TooBig { max_payload }) => self.note(format_args!(
                    "UDP echo of {len} octets to {peer} refused at send: exceeds the path \
                     payload limit of {max_payload}; replies are never fragmented"
                )),
                // A DF-clear reply on a discovery-disabled IPv4 route found
                // no Identification; it ends, as in Fragment mode.
                Err(UdpSendError::Backpressure(why)) => self.note(format_args!(
                    "UDP echo of {len} octets to {peer} not sent: no IP identifier \
                     available ({why:?})"
                )),
                // Retry the same reply once the TUN or evidence storage frees.
                Err(
                    UdpSendError::NotSubmitted(_) | UdpSendError::Host(ntcp_host::Error::Capacity),
                ) if !unusable => return Ok(Sent::Blocked),
                Err(error) => {
                    self.note(format_args!("UDP echo reply to {peer} not sent: {error:?}"))
                }
            }
            Ok(Sent::Done)
        }

        // Fragment mode: the Host's datagram transaction. A reply within the
        // connectionless effective size goes whole; a larger one is cut into
        // fragments of that size (each IPv4 fragment with DF) within the
        // peers' reassembly capacity; a reply that may not be fragmented
        // still goes whole within the path budget.
        fn send_datagram(
            &mut self,
            network: &mut TunHost,
            endpoint: &Endpoint,
            time: u64,
            backend: &mut impl PacketIo,
            peer: SocketAddr,
            len: usize,
        ) -> io::Result<Sent> {
            let limits = match network.host.udp_datagram_limits(
                endpoint,
                self.flow,
                Some(peer.ip()),
                None,
            ) {
                Ok(limits) if len > limits.max_payload => {
                    self.note(format_args!(
                        "UDP echo of {len} octets to {peer} refused: exceeds the datagram \
                         limit of {} (peer reassembly capacity {})",
                        limits.max_payload, limits.guarantee
                    ));
                    return Ok(Sent::Done);
                }
                Ok(limits) => limits,
                Err(error) => {
                    self.note(format_args!("UDP echo reply to {peer} not sent: {error:?}"));
                    return Ok(Sent::Done);
                }
            };
            let mut send = self.send;
            for _ in 0..2 {
                let mut unusable = false;
                let mut failure = None;
                let port = network.ingress.link();
                let buffer = limits.buffer_len(len).min(self.packet.len());
                let result = network.host.udp_send_datagram(
                    endpoint,
                    time,
                    self.flow,
                    Some(peer),
                    Some(send),
                    &self.reply[..len],
                    &mut self.packet[..buffer],
                    |egress, frame| {
                        if !tun_egress(port, egress.link, egress.next_hop) {
                            unusable = true;
                            return BackendOutcome::NotSubmitted;
                        }
                        tun_transmit(backend, frame, &mut failure)
                    },
                );
                match result {
                    Ok(report) => match report.terminal {
                        None => {}
                        // An unknown outcome ends the runtime, as for TCP.
                        Some(BackendOutcome::Unknown) => {
                            return Err(failure
                                .unwrap_or_else(|| io::Error::other("unknown TUN outcome")));
                        }
                        // A submitted prefix is never reported unsent, and
                        // a retry would be a new datagram: the reply ends.
                        Some(outcome) => self.note(format_args!(
                            "UDP echo reply to {peer}: {} of {} fragments submitted before \
                             {outcome:?}; not repeated",
                            report.submitted, report.fragments
                        )),
                    },
                    Err(DatagramError::TooBig { max_payload })
                    | Err(DatagramError::PeerLimit { max_payload, .. }) => {
                        self.note(format_args!(
                            "UDP echo of {len} octets to {peer} refused at send: exceeds the \
                             datagram limit of {max_payload}"
                        ))
                    }
                    // No identifier (MDL ceiling, entropy):
                    // a reply the path carries whole still goes whole.
                    Err(DatagramError::Backpressure(_))
                        if send.mode == UdpSendMode::Fragment
                            && len <= limits.unfragmented_payload =>
                    {
                        send.mode = UdpSendMode::Refuse;
                        continue;
                    }
                    Err(DatagramError::Backpressure(why)) => self.note(format_args!(
                        "UDP echo of {len} octets to {peer} not sent: no IP identifier \
                         available ({why:?})"
                    )),
                    // Retry the same reply once the TUN or storage frees.
                    Err(
                        DatagramError::NotSubmitted(_)
                        | DatagramError::Host(ntcp_host::Error::Capacity),
                    ) if !unusable => return Ok(Sent::Blocked),
                    Err(error) => {
                        self.note(format_args!("UDP echo reply to {peer} not sent: {error:?}"))
                    }
                }
                break;
            }
            Ok(Sent::Done)
        }
    }

    // Whether a reply left (or was finally refused) or waits for the TUN.
    enum Sent {
        Done,
        Blocked,
    }

    fn wait(tun: &Tun, timeout_ms: i32, pending: bool, readable: bool) -> io::Result<()> {
        let mut fd = libc::pollfd {
            fd: tun.as_raw_fd(),
            events: (if readable { libc::POLLIN } else { 0 })
                | if pending { libc::POLLOUT } else { 0 },
            revents: 0,
        };
        // SAFETY: fd points to one initialized pollfd for the duration of poll.
        if unsafe { libc::poll(&mut fd, 1, timeout_ms) } < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(error)
            };
        }
        if fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("TUN poll reported device failure"));
        }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
    //= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
    //# Setting the DF bit implies the use of Path MTU Discovery as described
    //# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
    //# that implements PAWS MUST also implement Path MTU Discovery.
    fn runtime_config(
        backend: &impl PacketIo,
        local: IpAddr,
        timestamps: bool,
        sack: bool,
        ipv4_options_enabled: bool,
    ) -> io::Result<EndpointConfig> {
        // Fixed builders and output storage require exactly this link MTU. Do
        // not substitute an invented first hop when the backend cannot query it.
        let first_hop_mtu = backend
            .local_ip_mtu()?
            .ok_or_else(|| invalid("TUN MTU is unavailable; expected 1500"))?;
        if first_hop_mtu != MTU as u32 {
            return Err(invalid("TUN MTU must be exactly 1500"));
        }
        let header_len = if local.is_ipv4() {
            IP_HEADER
        } else {
            IPV6_HEADER
        };
        Ok(EndpointConfig {
            max_connections: MAX_FLOWS,
            preallocate_connections: 0,
            max_listeners: 1,
            max_control_packets: BUDGET,
            max_setup_cache_entries: 64,
            max_route_policies: 64,
            max_buffer_bytes: MAX_FLOWS * (5 * 65536 + 1460),
            buffer_pressure_bytes: None,
            buffer_low_bytes: None,
            hop_limit: 64,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
            //# Generally, an application SHOULD NOT change the Diffserv field value
            //# during the course of a connection (SHLD-23).
            dscp: 0,
            // Its TUN backend completes every frame as it takes it: nothing
            // is ever held.
            autocorking: EndpointConfig::default().autocorking,
            ipv4_options_enabled,
            error_reports: true,
            reuse_time_wait: false,
            syn_cookies: ntcp::SynCookies::Off,
            max_time_wait: EndpointConfig::default().max_time_wait,
            timer_wheel: ntcp::TimerWheel::Internet,
            connection: ConnectionConfig {
                timestamps,
                sack,
                // IPv4 always emits DF, including without TCP timestamps.
                pmtud: Some(PmtudConfig::new(first_hop_mtu)),
                send_capacity: 65536,
                receive_capacity: 65536,
                // The send and allocation ceiling of the fixed output storage.
                // The receive MSS offer is the Host's receive capability for
                // the link, so no static receive limit is set here.
                mss: (MTU - header_len - 20) as u16,
                send_ip_payload_limit: (MTU - header_len) as u16,
                ..ConnectionConfig::default()
            },
        })
    }

    pub fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args().collect();
        if !matches!(args.len(), 4 | 5) {
            return Err(invalid(
                "usage: tun_echo TUN_NAME LOCAL_IP TCP_PORT [PEER_SOCKET_ADDR]",
            ));
        }
        let local: IpAddr = args[2]
            .parse()
            .map_err(|_| invalid("invalid local IP address"))?;
        let port: u16 = args[3].parse().map_err(|_| invalid("invalid TCP port"))?;
        if !match local {
            IpAddr::V4(ip) => unicast(ip),
            IpAddr::V6(ip) => unicast_v6(ip),
        } || port == 0
        {
            return Err(invalid(
                "expected a unicast IP address and nonzero port",
            ));
        }
        let ipv4_options_enabled = match std::env::var("NTCP_IPV4_OPTIONS") {
            Ok(value) => options_enabled(Some(&value))?,
            Err(std::env::VarError::NotPresent) => options_enabled(None)?,
            Err(_) => return Err(invalid("invalid NTCP_IPV4_OPTIONS")),
        };
        if local.is_ipv6() && ipv4_options_enabled {
            return Err(invalid("IPv4 option configuration is unsupported for IPv6"));
        }
        // A link-local peer's scope names this TUN's actual interface.
        let mut tun = open_tun(&args[1])?;
        let interface = interface_index(&tun)?;
        let peer = args
            .get(4)
            .map(|value| checked_peer(value, local, interface))
            .transpose()?;
        let var = |name| match std::env::var(name) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(invalid("invalid IPv4 origination setting")),
        };
        let (record_route, timestamp) = (var("NTCP_ORIGINATE_RR")?, var("NTCP_ORIGINATE_TS")?);
        let (ipv4_options, registration) = match origination(
            record_route.as_deref(),
            timestamp.as_deref(),
        )? {
            None => (ntcp::OutgoingIpv4Options::default(), None),
            Some((options, expected)) => {
                let Some(peer) = peer.filter(|_| ipv4_options_enabled) else {
                    return Err(invalid(
                        "IPv4 option origination needs NTCP_IPV4_OPTIONS=1 and a peer",
                    ));
                };
                // Refused before any connection or path is allocated.
                let plan = ntcp::Ipv4RegistrationPlan::new(local, peer.ip(), options, &expected)
                    .map_err(|error| {
                        invalid(&format!("IPv4 registration plan refused: {error:?}"))
                    })?;
                eprintln!(
                    "IPv4 origination toward {peer}: {options:?} for {expected:?}, {} option octets",
                    plan.option_octets()
                );
                (options, Some(plan))
            }
        };
        let header_len = if local.is_ipv4() {
            IP_HEADER
        } else {
            IPV6_HEADER
        };
        let timestamps = match std::env::var("NTCP_TIMESTAMPS") {
            Ok(value) if value == "1" => true,
            Err(std::env::VarError::NotPresent) => false,
            _ => return Err(invalid("NTCP_TIMESTAMPS must be exactly 1 or unset")),
        };
        let sack = match std::env::var("NTCP_SACK") {
            Ok(value) if value == "1" => true,
            Err(std::env::VarError::NotPresent) => false,
            _ => return Err(invalid("NTCP_SACK must be exactly 1 or unset")),
        };
        let settings = DatagramSettings::from_env(local)?;
        let segment_routes = match std::env::var("NTCP_IPV6_SRH") {
            Ok(value) => segment_routes(local, Some(&value))?,
            Err(std::env::VarError::NotPresent) => Vec::new(),
            Err(_) => return Err(invalid("invalid NTCP_IPV6_SRH")),
        };
        for (prefix, segments) in &segment_routes {
            eprintln!(
                "SR route {}/{} through {segments:?}",
                prefix.network(),
                prefix.length()
            );
        }
        let secret = acquire_secret()?;
        let mut utc = Utc::new(Instant::now());
        let mut time = TransportTime::new()?;
        let (ipv4_subnet, address_policy): (
            Option<(Ipv4Addr, u8)>,
            Box<dyn Fn(AddressValidation) -> bool>,
        ) = match local {
            IpAddr::V4(ip) => {
                let subnet = interface_subnet(&tun, ip)?;
                (Some(subnet), Box::new(tun_address_policy(ip, subnet)))
            }
            IpAddr::V6(ip) => {
                interface_ipv6(&tun, ip, interface)?;
                (None, Box::new(tun_v6_policy(ip)))
            }
        };
        let config = runtime_config(&tun, local, timestamps, sack, ipv4_options_enabled)?;
        let open_options = ntcp::ManagedOpenOptions {
            transport: ntcp::ActiveOpenOptions::from(&config.connection),
            dscp: config.dscp,
            ipv4_options,
            registration,
            receive_authority: None,
        };
        let started = time.ticks()?;
        let mut endpoint = Endpoint::new(config.clone(), secret, started, address_policy)
            .map_err(engine)?;
        let mut network =
            TunHost::attach_routed(
                &mut endpoint,
                &config,
                local,
                &settings,
                &segment_routes,
                interface,
            )?;
        if let Some((addr, prefix)) = ipv4_subnet {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let subnet = path::IpPrefix::new(
                IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask)),
                prefix,
            )
            .map_err(|e| host_error(e.into()))?;
            network
                .host
                .set_link_ipv4_subnet(network.ingress.link(), subnet)
                .map_err(host_error)?;
        }
        let mut control = control_server(
            &mut network.host,
            &endpoint,
            std::env::var_os("NTCP_CONTROL_SOCKET"),
            std::env::var_os("NTCP_CONTROL_ALLOW_UIDS"),
        )?;
        let listener = network
            .listen(&mut endpoint, SocketAddr::new(local, port), MAX_FLOWS)
            .map_err(engine)?;
        let mut udp = UdpEcho::open(
            &mut network,
            &endpoint,
            SocketAddr::new(local, port),
            &config,
            &settings,
        )?;
        let mut flows = Vec::with_capacity(MAX_FLOWS);
        if let Some(peer) = peer {
            let current = time.now(&mut endpoint)?;
            let id = network
                .connect(
                    &mut endpoint,
                    current,
                    SocketAddr::new(local, port),
                    peer,
                    open_options,
                )
                .map_err(|error| host_error(error.into()))?;
            flows.push(Flow::new(id));
        }
        // One byte beyond the largest non-jumbo IPv6 datagram: a truncated
        // oversized frame cannot masquerade as an exact-length base-header packet.
        // IPv4 total-length handling remains unchanged.
        let mut input = [0u8; 65576];
        // Storage precedes selection; only actual Submitted accepts a reservation.
        let mut output = [0u8; MTU];
        // Separate from `output`, which keeps a held TCP frame across passes.
        // A queued message is built whole here; a fragmented one keeps the
        // complete message beside the fragment being cut: the largest
        // message, an IP header and one link-sized packet.
        let mut icmp_output = vec![
            0u8;
            if local.is_ipv4() {
                IPV4_DATAGRAM
            } else {
                IPV6_DATAGRAM
            } + MTU
        ];
        let mut pending = None;
        let mut accepting = false;
        // Stateless replies already reported as unable to fit their path.
        let mut oversized_reported = 0;
        let mut undeliverable_reported = 0;
        eprintln!(
            "echo listening on {local}:{port} via {} (caller-configured TUN)",
            args[1]
        );
        eprintln!("{}", settings.report(local));
        loop {
            let mut immediate = false;
            let current = time.now(&mut endpoint)?;
            network.replay(&mut endpoint, current)?;
            for _ in 0..BUDGET {
                if !network.can_receive() {
                    break;
                }
                match tun.receive(&mut input) {
                    Ok(Some(0)) => {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed"));
                    }
                    Ok(Some(len)) => {
                        let current = time.now(&mut endpoint)?;
                        input_frame(
                            &mut network,
                            &mut endpoint,
                            current,
                            &input[..len],
                            local,
                            ipv4_options_enabled,
                            &mut utc,
                        )?;
                    }
                    Ok(None) => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
            let current = time.now(&mut endpoint)?;
            immediate |= endpoint.on_timeout(current, BUDGET).map_err(engine)?;
            for _ in 0..=MAX_FLOWS {
                match endpoint.next_event() {
                    Some(Event::Acceptable(id)) if id == listener => accepting = true,
                    Some(Event::RouteAdvice(tuple)) => {
                        // This adapter has one caller-configured, fixed TUN route.
                        // A routing adapter would invalidate/reselect its path here.
                        eprintln!("negative route advice for {tuple:?}; no alternate TUN route");
                    }
                    Some(_) => {}
                    None => break,
                }
            }
            if accepting {
                for _ in 0..BUDGET {
                    match endpoint.accept(listener) {
                        Ok(id) => {
                            if flows.len() == MAX_FLOWS {
                                return Err(io::Error::other("application flow limit exceeded"));
                            }
                            flows.push(Flow::new(id));
                        }
                        Err(EndpointError::Connection(Error::WouldBlock)) => {
                            accepting = false;
                            break;
                        }
                        Err(error) => return Err(engine(error)),
                    }
                }
                immediate |= accepting;
            }
            // ponytail: bounded application scan of at most 128 accepted flows;
            // use an application ready queue if increasing that cap substantially.
            // Buffered writes are retried independently of edge-like TCP events.
            let mut index = 0;
            while index < flows.len() {
                let id = flows[index].id;
                if endpoint.is_output_reserved(id) {
                    index += 1;
                    continue;
                }
                if matches!(
                    endpoint.state(id).map_err(engine)?,
                    State::Closed | State::TimeWait
                ) {
                    endpoint.release(id).map_err(engine)?; // Engine still owns TIME-WAIT.
                    flows.swap_remove(index);
                } else {
                    immediate |= flows[index].drive(&mut endpoint)?;
                    index += 1;
                }
            }
            let current = time.now(&mut endpoint)?;
            immediate |= transmit_frames(
                &mut network,
                &mut endpoint,
                current,
                &mut output,
                &mut pending,
                header_len,
                &mut utc,
                &mut tun,
            )?;
            // A stateless reply that cannot fit its path even without the
            // timestamp echo (an SR route's header too long for the first
            // hop) is dropped once by the Endpoint; the operator learns it.
            let oversized = endpoint.oversized_control_replies();
            if oversized > oversized_reported {
                eprintln!(
                    "{} stateless TCP reply(ies) dropped: too large for their path's header",
                    oversized - oversized_reported
                );
                oversized_reported = oversized;
            }
            // A stateless reply to a link-local peer whose arrival link went
            // away before it drained is dropped once, never sent elsewhere.
            let undeliverable = endpoint.undeliverable_control_replies();
            if undeliverable > undeliverable_reported {
                eprintln!(
                    "{} stateless TCP reply(ies) dropped: their link-local peer's link is gone",
                    undeliverable - undeliverable_reported
                );
                undeliverable_reported = undeliverable;
            }
            let current = time.now(&mut endpoint)?;
            immediate |= udp.drive(&mut network, &endpoint, current, &mut tun)?;
            let current = time.now(&mut endpoint)?;
            immediate |= network.icmp_output(current, &mut icmp_output, &mut tun)?;
            network.host.collect(&endpoint).map_err(host_error)?;
            // Bounded control pass; the wait below is at most TICK_US, so
            // an administrator is served within one tick even when idle.
            if let Some(server) = &mut control {
                let current = time.now(&mut endpoint)?;
                server.service(&mut network.host, &mut endpoint, current);
            }
            // Frames waiting for an identifier keep their reservations
            // (pending output) and wake the loop at their retry time.
            immediate |= pending.is_none()
                && network.identifier_held.is_empty()
                && endpoint.has_pending_output();
            let current = time.now(&mut endpoint)?;
            // Reassembly expiry runs in the change service even without
            // traffic; adjunct probes and their reply deadlines in the ICMP
            // output drain.
            let delay = endpoint
                .next_deadline()
                .into_iter()
                .chain(network.host.next_reassembly_deadline())
                .chain(network.host.next_adjunct_deadline())
                .chain(network.identifier_held.next_retry())
                .min()
                .map_or(TICK_US, |deadline| {
                    deadline.saturating_sub(current).min(TICK_US)
                });
            let timeout_ms = if immediate {
                0
            } else {
                delay.div_ceil(1000) as i32
            };
            // Held-owner deadlines cannot be serviced until submission; avoid
            // spinning on an already expired transport deadline while blocked.
            let timeout_ms = if pending.is_some() || !network.identifier_held.is_empty() {
                timeout_ms.max(1)
            } else {
                timeout_ms
            };
            wait(
                &tun,
                timeout_ms,
                pending.as_ref().is_some_and(|held| !held.blocked) || udp.blocked,
                network.can_receive(),
            )?;
        }
    }

    // The opt-in control server (NTCP_CONTROL_SOCKET), bound with this
    // Host's administration capability. An allow-list without a socket is
    // refused rather than ignored.
    fn control_server(
        host: &mut Host,
        endpoint: &Endpoint,
        socket: Option<std::ffi::OsString>,
        allow_uids: Option<std::ffi::OsString>,
    ) -> io::Result<Option<ntcp_path_control::Server>> {
        let allow_uids = match allow_uids {
            None => Vec::new(),
            Some(text) => ntcp_path_control::ControlConfig::parse_uids(
                text.to_str()
                    .ok_or_else(|| invalid("invalid NTCP_CONTROL_ALLOW_UIDS"))?,
            )?,
        };
        let Some(socket) = socket else {
            if !allow_uids.is_empty() {
                return Err(invalid("NTCP_CONTROL_ALLOW_UIDS needs NTCP_CONTROL_SOCKET"));
            }
            return Ok(None);
        };
        let server = ntcp_path_control::Server::bind(
            &ntcp_path_control::ControlConfig {
                socket: socket.into(),
                allow_uids,
            },
            host.administration(),
            endpoint.caller_timebase(),
        )?;
        eprintln!("path control socket at {}", server.path().display());
        Ok(Some(server))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        struct NoTimestamp;
        impl ntcp::Ipv4TimestampProvider for NoTimestamp {
            fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> {
                None
            }
        }

        fn build_ipv4(
            src: Ipv4Addr,
            dst: Ipv4Addr,
            id: u16,
            flags: u16,
            opts: &[u8],
            payload: &[u8],
        ) -> Vec<u8> {
            let padded = opts.len().div_ceil(4) * 4;
            let ihl = 20 + padded;
            let total = ihl + payload.len();
            let mut p = vec![0u8; total];
            p[0] = 0x40 | (ihl / 4) as u8;
            p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6..8].copy_from_slice(&flags.to_be_bytes());
            p[8] = 64;
            p[9] = 17;
            p[12..16].copy_from_slice(&src.octets());
            p[16..20].copy_from_slice(&dst.octets());
            p[20..20 + opts.len()].copy_from_slice(opts);
            let sum = ntcp_ip::checksum(&p[..ihl]);
            p[10..12].copy_from_slice(&sum.to_be_bytes());
            p[ihl..].copy_from_slice(payload);
            p
        }

        fn drain_icmp_one(host: &mut Host, now: u64) -> Vec<u8> {
            let mut scratch = vec![0u8; 8192];
            let mut sent = Vec::new();
            let out = host
                .icmp_output(now, &mut scratch, |_, bytes| {
                    sent.push(bytes.to_vec());
                    BackendOutcome::Submitted
                })
                .unwrap();
            assert_eq!(out, Some(BackendOutcome::Submitted));
            assert_eq!(sent.len(), 1);
            sent.pop().unwrap()
        }

        #[test]
        fn input_frame_originates_icmpv4_param_problem_on_ts_overflow_and_suppresses_broadcast() {
            let local = Ipv4Addr::new(192, 0, 2, 1);
            let peer = Ipv4Addr::new(192, 0, 2, 2);
            let bcast = Ipv4Addr::new(192, 0, 2, 255);
            let mut config = EndpointConfig {
                max_connections: 4,
                max_listeners: 1,
                ipv4_options_enabled: true,
                connection: ConnectionConfig {
                    mss: 1460,
                    pmtud: Some(PmtudConfig::new(MTU as u32)),
                    ..ConnectionConfig::default()
                },
                ..EndpointConfig::default()
            };
            config.connection.send_ip_payload_limit = (MTU - IP_HEADER) as u16;
            let mut endpoint =
                Endpoint::new(config.clone(), [7; 32], 0, tun_address_policy(local, (local, 24)))
                    .unwrap();
            let settings = DatagramSettings::default();
            let mut network =
                TunHost::attach_routed(&mut endpoint, &config, local.into(), &settings, &[], 1)
                    .unwrap();
            network
                .host
                .set_link_ipv4_subnet(
                    network.ingress.link(),
                    path::IpPrefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).unwrap(),
                )
                .unwrap();

            // 1. Unfragmented Timestamp overflow == 15 -> Type 12 Code 0 pointer 25.
            let ts_opts = [1u8, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1];
            let unfrag = build_ipv4(peer, local, 1, 0x4000, &ts_opts, &[0xaa; 16]);
            input_frame(
                &mut network,
                &mut endpoint,
                1_000_000,
                &unfrag,
                local.into(),
                true,
                &mut NoTimestamp,
            )
            .unwrap();
            let reply = drain_icmp_one(&mut network.host, 1_000_000);
            let parsed = ntcp_ip::parse(&reply, false).unwrap();
            assert_eq!(
                (parsed.ip.destination, parsed.protocol, &parsed.payload[..2], parsed.payload[4]),
                (peer.into(), 1, &[12, 0][..], 25)
            );

            // 2. Post-reassembly Timestamp overflow == 15 -> Type 12 Code 0 pointer 25.
            let frag0 = build_ipv4(peer, local, 77, 0x2000, &ts_opts, &[0x11; 16]);
            let frag1 = build_ipv4(peer, local, 77, 0x0002, &[], &[0x22; 16]);
            input_frame(
                &mut network,
                &mut endpoint,
                3_000_000,
                &frag0,
                local.into(),
                true,
                &mut NoTimestamp,
            )
            .unwrap();
            assert_eq!(network.host.icmp_output_pending(), 0);
            input_frame(
                &mut network,
                &mut endpoint,
                3_000_000,
                &frag1,
                local.into(),
                true,
                &mut NoTimestamp,
            )
            .unwrap();
            let reply2 = drain_icmp_one(&mut network.host, 3_000_000);
            let parsed2 = ntcp_ip::parse(&reply2, false).unwrap();
            assert_eq!(
                (parsed2.ip.destination, parsed2.protocol, &parsed2.payload[..2], parsed2.payload[4]),
                (peer.into(), 1, &[12, 0][..], 25)
            );

            // 3. Directed-broadcast source (192.0.2.255) is suppressed (zero ICMP queued).
            let bcast_ovf = build_ipv4(bcast, local, 88, 0x4000, &ts_opts, &[0xbb; 16]);
            input_frame(
                &mut network,
                &mut endpoint,
                5_000_000,
                &bcast_ovf,
                local.into(),
                true,
                &mut NoTimestamp,
            )
            .unwrap();
            assert_eq!(network.host.icmp_output_pending(), 0);
        }
    }
}


#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "tun_echo requires Linux /dev/net/tun (IFF_TUN | IFF_NO_PI)",
    ))
}
