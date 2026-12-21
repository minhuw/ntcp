// Minimal Linux TUN TCP echo example using ntcp + ntcp-host.
// Run as: tun_echo TUN_NAME LOCAL_IP TCP_PORT (interface MTU 1500).

#[cfg(target_os = "linux")]
mod linux {
    use ntcp::{AddressValidation, ConnectionConfig, ConnectionId, Endpoint, EndpointConfig, EndpointError, Error, Event, PmtudConfig, State, Tuple};
    #[cfg(test)]
    use ntcp::{IpMetadata, Ipv4Options};
    use ntcp_host::{BackendOutcome, Continuity, DeferredIcmp, EgressContext, Host, IcmpDispatch, IngressContext, Processed, ProcessedEnvelope, Submission, SubmissionTicket, path};
    use ntcp_io::{PacketIo, TxOutcome};
    use ntcp_io_tun::Tun;
    use std::{collections::VecDeque, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket}, os::fd::AsRawFd, time::Instant};

    const MTU: usize = 1500; const IP_HEADER: usize = 20; const IPV6_HEADER: usize = 40;
    const MAX_FLOWS: usize = 128; const BUDGET: usize = 32; const MAX_IP_PACKET: usize = 65575;
    const TICK_US: u64 = 10_000; const UDP_HEADER: usize = 8; const IPV4_DATAGRAM: usize = 65535; const IPV6_DATAGRAM: usize = 65575;

    fn host_error(e: ntcp_host::Error) -> io::Error { io::Error::other(format!("IP host: {e:?}")) }
    fn invalid(m: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, m) }
    fn engine(e: EndpointError) -> io::Error { io::Error::other(format!("TCP engine: {e:?}")) }
    fn silent<T>(r: Result<T, ntcp_host::Error>) -> io::Result<Option<T>> {
        match r {
            Ok(v) => Ok(Some(v)),
            Err(ntcp_host::Error::Codec(_) | ntcp_host::Error::Unsupported | ntcp_host::Error::Path(path::Error::NoRoute)) => Ok(None),
            Err(e) => Err(host_error(e)),
        }
    }

    #[derive(Clone, Copy)]
    enum Retained { Tcp(ConnectionId), Icmp(DeferredIcmp) }
    impl Retained { fn owner(self) -> ConnectionId { match self { Self::Tcp(id) => id, Self::Icmp(d) => d.owner() } } }
    struct RetainedIngress { owner: Retained, envelope: Option<ProcessedEnvelope>, bytes: Vec<u8> }
    struct Utc { clock: ntcp_clock::UtcClock, start: Instant, #[cfg(test)] acquisitions: usize }
    impl Utc { fn new(start: Instant) -> Self { Self { clock: ntcp_clock::UtcClock::new(), start, #[cfg(test)] acquisitions: 0 } } }
    impl ntcp::Ipv4TimestampProvider for Utc {
        fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> {
            #[cfg(test)] { self.acquisitions += 1; }
            ntcp::Ipv4Timestamp::from_wire(self.clock.sample(self.start.elapsed().as_millis() as u64).value).ok()
        }
    }
    #[cfg(test)] struct Sample(u32);
    #[cfg(test)] impl ntcp::Ipv4TimestampProvider for Sample {
        fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> { Some(ntcp::Ipv4Timestamp::nonstandard(self.0)) }
    }

    struct TunHost {
        host: Host, ingress: IngressContext, local: IpAddr, dscp: u8, options_enabled: bool,
        received: VecDeque<RetainedIngress>, free: Vec<Vec<u8>>, completed: Vec<u8>,
    }

    impl TunHost {
        fn attach(endpoint: &mut Endpoint, config: &EndpointConfig, local: IpAddr) -> io::Result<Self> {
            let (identity, ipv4, lt) = (acquire_secret()?, local.is_ipv4(), ntcp_host::DEFAULT_LIFETIME_SECONDS);
            let (paths, mut limits) = ntcp_host::managed_limits(config, 1, 1, 1, 1, 1).map_err(host_error)?;
            let (largest, room) = if ipv4 { (IPV4_DATAGRAM - IP_HEADER, 68 - IP_HEADER) } else { (IPV6_DATAGRAM - IPV6_HEADER, 1280 - IPV6_HEADER - 8) };
            limits.datagrams = ntcp_host::DatagramLimits { max_fragments: largest.div_ceil(room & !7), identifiers: ntcp_host::IdentifierLimits { lifetime_seconds: lt, ipv4_tuples: if ipv4 { MAX_FLOWS + BUDGET } else { 0 }, ipv6_leases: if ipv4 { 0 } else { BUDGET * lt as usize } }, connectionless: Default::default(), peer_reassembly_ipv4: None, peer_reassembly_ipv6: None, adjunct: ntcp_host::AdjunctLimits { paths: MAX_FLOWS + BUDGET, ..Default::default() } };
            let evicted_signatures = usize::try_from(limits.ledger.feedback_horizon / config.connection.timebase.units_per_second).ok().and_then(|s| s.checked_mul(BUDGET)).ok_or_else(|| host_error(ntcp_host::Error::Capacity))?;
            let mut reassembly = ntcp_host::ReassemblyLimits { assemblies: BUDGET, fragments: IPV4_DATAGRAM.div_ceil(8), buffered_bytes: 0, ipv4_datagram: IPV4_DATAGRAM, ipv6_datagram: IPV6_DATAGRAM, ipv4_timeout_seconds: 60 };
            reassembly.buffered_bytes = reassembly.datagram_charge(IPV6_DATAGRAM, true).max(reassembly.datagram_charge(IPV4_DATAGRAM, false));
            let (paths, limits) = ntcp_host::managed_udp_limits(paths, limits, ntcp_host::UdpLimits { flows: 1, receive_datagrams: BUDGET, max_payload: largest - UDP_HEADER, events: BUDGET, evicted_signatures, probe_receipts: 1 }).map_err(host_error)?;
            let (paths, mut limits) = ntcp_host::managed_icmp_output_limits(paths, limits, ntcp_host::IcmpOutputLimits { messages: BUDGET, message_bytes: largest, hop_limit: config.hop_limit }).map_err(host_error)?;
            limits.reassembly = reassembly;
            let mut key = [0; 16]; os_entropy(&mut key)?;
            let mut host = Host::new(path::ContextId::new(u64::from_ne_bytes(identity[..8].try_into().unwrap())), paths, limits, endpoint.caller_timebase(), key).map_err(host_error)?;
            host.set_entropy(Box::new(|b: &mut [u8]| os_entropy(b).map_err(|_| ntcp_host::EntropyError)));
            host.start_identifiers(Continuity::Fresh).map_err(host_error)?;
            let fwd = path::ForwarderId(1);
            let ingress = host.register_link(path::InterfaceKey(1), MTU as u32, ntcp_host::ReceiveCapabilities { max_ip_packet: MAX_IP_PACKET, gro: false, ipv4: if ipv4 { ntcp_host::Ipv4Receive::Enabled { interpretation: config.ipv4_options_enabled, source_routes: config.ipv4_options_enabled } } else { ntcp_host::Ipv4Receive::Disabled }, ipv6: if ipv4 { ntcp_host::Ipv6Receive::Disabled } else { ntcp_host::Ipv6Receive::Extensions } }, ntcp_host::Forwarding::Forwarder(fwd)).map_err(host_error)?;
            host.register_source(path::ScopedAddress::new(local, zone(local, ingress.link())).map_err(|e| host_error(e.into()))?, ingress.link()).map_err(host_error)?;
            let unspec = if ipv4 { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) };
            host.add_route(path::Route { destination: path::IpPrefix::new(unspec, 0).map_err(|e| host_error(e.into()))?, source: None, dscp: None, link: ingress.link(), next_hop: path::NextHop::Forwarder(fwd), metric: 0 }).map_err(host_error)?;
            endpoint.enable_output_reservations_with_capacity(config.max_connections.saturating_add(1)).map_err(engine)?;
            host.attach(endpoint).map_err(host_error)?;
            Ok(Self { host, ingress, local, dscp: config.dscp, options_enabled: config.ipv4_options_enabled, received: VecDeque::with_capacity(BUDGET), free: (0..BUDGET).map(|_| Vec::with_capacity(MAX_IP_PACKET)).collect(), completed: vec![0; MAX_IP_PACKET] })
        }
        fn set_ipv4_subnet(&mut self, (addr, prefix): (Ipv4Addr, u8)) -> io::Result<()> {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let subnet = path::IpPrefix::new(IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask)), prefix)
                .map_err(|e| host_error(e.into()))?;
            self.host.set_link_ipv4_subnet(self.ingress.link(), subnet).map_err(host_error)
        }
        fn owner(&self, ep: &Endpoint, d: Processed) -> Option<ConnectionId> {
            let p = self.host.decode_datagram(d).ok()?;
            if p.protocol != 6 { return None; }
            let tcp = ntcp::wire::parse(p.ip, p.payload).ok()?;
            ep.connection_id(Tuple { local: SocketAddr::new(p.ip.destination, tcp.header.destination_port), remote: SocketAddr::new(p.ip.source, tcp.header.source_port) })
        }
        fn retain(&mut self, owner: Retained, d: Option<Processed>) -> io::Result<()> {
            let mut bytes = self.free.pop().ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))?;
            if let Some(d) = d { bytes.extend_from_slice(d.bytes()); }
            self.received.push_back(RetainedIngress { owner, envelope: d.map(|d| d.envelope()), bytes });
            Ok(())
        }
        fn can_receive(&self) -> bool { !self.free.is_empty() }
        fn replay(&mut self, ep: &mut Endpoint, time: u64) -> io::Result<()> {
            for _ in 0..self.received.len() {
                let mut r = self.received.pop_front().unwrap();
                if ep.is_output_reserved(r.owner.owner()) { self.received.push_back(r); continue; }
                match r.owner {
                    Retained::Tcp(o) => if let Some(d) = r.envelope.and_then(|e| e.datagram(&r.bytes)) && self.owner(ep, d) == Some(o) {
                        silent(self.host.input_datagram(ep, time, d, Default::default(), self.dscp))?;
                    }
                    Retained::Icmp(def) => if let Some(IcmpDispatch::Deferred(again)) = silent(self.host.replay_icmp(ep, def, time))? {
                        r.owner = Retained::Icmp(again); self.received.push_back(r); continue;
                    }
                }
                r.bytes.clear(); self.free.push(r.bytes);
            }
            Ok(())
        }
        fn icmp_output(&mut self, time: u64, output: &mut [u8], backend: &mut impl PacketIo) -> io::Result<bool> {
            let (mut progress, port) = (false, self.ingress.link());
            for _ in 0..BUDGET {
                let mut failure = None;
                match self.host.icmp_output(time, output, |egress, frame| {
                    if egress.link != port || egress.next_hop != path::ResolvedNextHop::Forwarder(path::ForwarderId(1)) {
                        return BackendOutcome::NotSubmitted;
                    }
                    tun_transmit(backend, frame, &mut failure)
                }) {
                    Ok(None) => break,
                    Ok(Some(BackendOutcome::WouldBlock)) => return Ok(progress),
                    Ok(Some(BackendOutcome::Unknown)) => return Err(failure.unwrap_or_else(|| io::Error::other("unknown TUN outcome"))),
                    Ok(Some(_)) => {}
                    Err(e) => eprintln!("ICMP output not sent: {e:?}"),
                }
                progress = true;
            }
            Ok(progress)
        }
    }

    fn fill_secret(read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<[u8; 32]> {
        let mut s = [0; 32]; fill_bytes(&mut s, read)?; Ok(s)
    }
    fn fill_bytes(dst: &mut [u8], mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<()> {
        let mut n = 0;
        while n < dst.len() {
            match read(&mut dst[n..]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "getrandom made no progress")),
                Ok(k) if k <= dst.len() - n => n += k,
                Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "getrandom invalid length")),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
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
    fn acquire_secret() -> io::Result<[u8; 32]> { fill_secret(getrandom) }
    fn os_entropy(bytes: &mut [u8]) -> io::Result<()> { fill_bytes(bytes, getrandom) }
    fn getrandom(buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
    }

    //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
    //#   A TCP implementation MUST silently discard an incoming SYN segment
    //# |  that is addressed to a broadcast or multicast address [(MUST-57)].
    fn unicast(ip: Ipv4Addr) -> bool { ip.octets()[0] != 0 && ip.octets()[0] < 224 }

    #[cfg(test)]
    fn parse_ipv4(packet: &[u8], local: Ipv4Addr) -> Option<(IpMetadata, &[u8])> {
        parse_ipv4_options(packet, local, false, 0).map(|(ip, tcp, _)| (ip, tcp))
    }

    #[cfg(test)]
    fn parse_ipv4_options(packet: &[u8], local: Ipv4Addr, enabled: bool, ts: u32) -> Option<(IpMetadata, &[u8], Ipv4Options)> {
        let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
        let parsed = ntcp_ip::parse(packet.get(..total)?, enabled).ok()?;
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (parsed.ip.source, parsed.ip.destination) else { return None };
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //# |  An incoming SYN with an invalid source address MUST be ignored
        //# |  either by TCP or by the IP layer [(MUST-63)] (see
        //# |  Section 3.2.1.3).
        if parsed.protocol != 6 || dst != local || !unicast(src) || !unicast(dst) { return None; }
        let opts = if enabled { parsed.ipv4_options.record(local, ts).ok()? } else { parsed.ipv4_options };
        Some((parsed.ip, parsed.payload, opts))
    }

    fn unicast_v6(ip: Ipv6Addr) -> bool {
        !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback() && ip.segments()[0] & 0xffc0 != 0xfec0 && ip.to_ipv4_mapped().is_none()
    }
    fn zone(ip: IpAddr, link: path::LinkId) -> Option<path::LinkId> { matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()).then_some(link) }

    fn build_ipv4_options(pkt: &mut [u8], tx: ntcp::Transmit, ts: &mut dyn ntcp::Ipv4TimestampProvider) -> io::Result<usize> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (tx.ip.source, tx.ip.destination) else { return Err(invalid("expected IPv4")) };
        if !unicast(s) || !unicast(d) { return Err(invalid("invalid outgoing IPv4")); }
        let cap = pkt.len().min(MTU);
        ntcp_ip::encode_with(&mut pkt[..cap], tx, ts).map_err(|_| invalid("invalid outgoing IPv4 or MTU exceeded"))
    }
    fn build_frame(pkt: &mut [u8], tx: ntcp::Transmit, ts: &mut dyn ntcp::Ipv4TimestampProvider) -> io::Result<usize> {
        match tx.ip.source {
            IpAddr::V4(_) => build_ipv4_options(pkt, tx, ts),
            IpAddr::V6(s) => {
                let IpAddr::V6(d) = tx.ip.destination else { return Err(invalid("expected IPv6")) };
                if !unicast_v6(s) || !unicast_v6(d) { return Err(invalid("invalid outgoing IPv6")); }
                let cap = pkt.len().min(MTU);
                ntcp_ip6::encode(&mut pkt[..cap], tx).map_err(|_| invalid("invalid outgoing IPv6"))
            }
        }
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
    fn input_frame(net: &mut TunHost, ep: &mut Endpoint, time: u64, pkt: &[u8], local: IpAddr, opts: bool, ts: &mut dyn ntcp::Ipv4TimestampProvider) -> io::Result<()> {
        if local != net.local || opts != net.options_enabled { return Ok(()); }
        let pkt = if pkt.first().is_some_and(|b| b >> 4 == 4) {
            let Some(t) = pkt.get(2..4) else { return Ok(()) };
            let Some(f) = pkt.get(..usize::from(u16::from_be_bytes([t[0], t[1]]))) else { return Ok(()) };
            f
        } else { pkt };
        let mut completed = std::mem::take(&mut net.completed);
        let res = (|| -> io::Result<()> {
            let Ok(Some(d)) = net.host.receive_processed(net.ingress, time, pkt, false, &mut completed, Some(ts)) else { return Ok(()) };
            let Ok(dec) = net.host.decode_datagram(d) else { return Ok(()) };
            if dec.protocol == if dec.ip.source.is_ipv4() { 1 } else { 58 } {
                if let Some(IcmpDispatch::Deferred(def)) = silent(net.host.input_icmp_datagram(ep, time, d))? { net.retain(Retained::Icmp(def), None)?; }
                return Ok(());
            }
            if let Some(o) = net.owner(ep, d) && ep.is_output_reserved(o) { return net.retain(Retained::Tcp(o), Some(d)); }
            silent(net.host.input_datagram(ep, time, d, Default::default(), net.dscp))?;
            Ok(())
        })();
        net.completed = completed;
        res
    }

    fn address_policy(local: IpAddr, valid: impl Fn(IpAddr) -> bool) -> impl Fn(AddressValidation) -> bool {
        move |req| match req {
            AddressValidation::Bind { local: b } => b == local && valid(b),
            AddressValidation::Open { local: s, remote: d } => s == local && valid(s) && valid(d),
            AddressValidation::Route { source: s, destination: d, hop: h } => s == local && valid(s) && valid(d) && valid(h),
            AddressValidation::Incoming { source: s, destination: d } => d == local && valid(s) && valid(d),
        }
    }
    fn tun_v6_policy(local: Ipv6Addr) -> impl Fn(AddressValidation) -> bool {
        address_policy(local.into(), |ip| matches!(ip, IpAddr::V6(ip) if unicast_v6(ip)))
    }
    fn tun_address_policy(local: Ipv4Addr, (addr, prefix): (Ipv4Addr, u8)) -> impl Fn(AddressValidation) -> bool {
        address_policy(local.into(), move |ip| matches!(ip, IpAddr::V4(ip) if unicast(ip) && (prefix > 30 || u32::from(ip) != (u32::from(addr) | (u32::MAX >> prefix)))))
    }
    fn checked_interface_subnet(local: Ipv4Addr, addr: Ipv4Addr, mask: u32) -> io::Result<(Ipv4Addr, u8)> {
        let p = mask.leading_ones();
        if mask != u32::MAX.checked_shl(32 - p).unwrap_or(0) { return Err(invalid("noncontiguous netmask")); }
        if u32::from(local) & mask != u32::from(addr) & mask { return Err(invalid("local IPv4 outside TUN subnet")); }
        Ok((addr, p as u8))
    }
    fn interface_request(tun: &Tun) -> io::Result<libc::ifreq> {
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNGETIFF, &mut req) } < 0 { return Err(io::Error::last_os_error()); }
        Ok(req)
    }
    fn interface_ipv6(tun: &Tun, local: Ipv6Addr) -> io::Result<()> {
        let req = interface_request(tun)?;
        let iface = unsafe { libc::if_nametoindex(req.ifr_name.as_ptr()) };
        if iface == 0 { return Err(io::Error::last_os_error()); }
        let mut addrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut addrs) } < 0 { return Err(io::Error::last_os_error()); }
        let (mut found, mut dup, mut cur, global) = (false, false, addrs, |ip: Ipv6Addr| ip.segments()[0] & 0xe000 == 0x2000);
        unsafe {
            let name = std::ffi::CStr::from_ptr(req.ifr_name.as_ptr());
            while let Some(e) = cur.as_ref() {
                if !e.ifa_addr.is_null() && (*e.ifa_addr).sa_family as i32 == libc::AF_INET6 {
                    let a = &*e.ifa_addr.cast::<libc::sockaddr_in6>();
                    let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                    dup |= ip == local && (!local.is_unicast_link_local() || a.sin6_scope_id == iface);
                    if std::ffi::CStr::from_ptr(e.ifa_name) == name && !e.ifa_netmask.is_null() && (*e.ifa_netmask).sa_family as i32 == libc::AF_INET6 {
                        let m = u128::from_be_bytes((*e.ifa_netmask.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr);
                        let scoped = if local.is_unicast_link_local() { ip.is_unicast_link_local() && a.sin6_scope_id == iface } else { global(local) && global(ip) && a.sin6_scope_id == 0 };
                        found |= m == u128::MAX.checked_shl(128 - m.leading_ones()).unwrap_or(0) && unicast_v6(local) && unicast_v6(ip) && scoped && local != ip && (u128::from(local) & m == u128::from(ip) & m);
                    }
                }
                cur = e.ifa_next;
            }
            libc::freeifaddrs(addrs);
        }
        if dup { Err(invalid("local IPv6 already owned by kernel")) } else if found { Ok(()) } else { Err(invalid("local IPv6 outside TUN subnet")) }
    }
    fn interface_subnet(tun: &Tun, local: Ipv4Addr) -> io::Result<(Ipv4Addr, u8)> {
        let (mut req, sock) = (interface_request(tun)?, UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?);
        let mut q = |cmd: libc::c_ulong| -> io::Result<[u8; 4]> {
            if unsafe { libc::ioctl(sock.as_raw_fd(), cmd, &mut req) } < 0 { return Err(io::Error::last_os_error()); }
            let sa = unsafe { req.ifr_ifru.ifru_addr };
            if i32::from(sa.sa_family) != libc::AF_INET { return Err(invalid("expected IPv4")); }
            Ok([sa.sa_data[2] as u8, sa.sa_data[3] as u8, sa.sa_data[4] as u8, sa.sa_data[5] as u8])
        };
        let mask = u32::from_be_bytes(q(libc::SIOCGIFNETMASK)?);
        checked_interface_subnet(local, Ipv4Addr::from(q(libc::SIOCGIFADDR)?), mask)
    }

    struct Flow { id: ConnectionId, pending: [u8; 4096], start: usize, end: usize, shutdown: bool }
    impl Flow {
        fn new(id: ConnectionId) -> Self { Self { id, pending: [0; 4096], start: 0, end: 0, shutdown: false } }
        fn drive(&mut self, endpoint: &mut Endpoint) -> io::Result<bool> {
            if self.shutdown || endpoint.is_output_reserved(self.id) { return Ok(false); }
            let mut progress = false;
            if self.start == self.end {
                match endpoint.read(self.id, &mut self.pending) {
                    Ok(0) => { endpoint.shutdown(self.id).map_err(engine)?; self.shutdown = true; return Ok(true); }
                    Ok(n) => (self.start, self.end, progress) = (0, n, true),
                    Err(EndpointError::Connection(Error::WouldBlock)) => return Ok(false),
                    Err(e) => return Err(engine(e)),
                }
            }
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
            //# As a result of implementation differences and middlebox interactions,
            //# new applications SHOULD NOT employ the TCP urgent mechanism (SHLD-13).
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
            //# New applications SHOULD NOT set the URGENT flag [39] due to
            //# implementation differences and middlebox issues (SHLD-13).
            match endpoint.write(self.id, &self.pending[self.start..self.end]) {
                Ok(n) => { self.start += n; progress |= n != 0; }
                Err(EndpointError::Connection(Error::WouldBlock)) => {}
                Err(e) => return Err(engine(e)),
            }
            Ok(progress)
        }
    }

    fn service_flows(flows: &mut Vec<Flow>, ep: &mut Endpoint) -> io::Result<bool> {
        let (mut i, mut immediate) = (0, false);
        while i < flows.len() {
            let id = flows[i].id;
            if ep.is_output_reserved(id) {
                i += 1;
                continue;
            }
            if matches!(ep.state(id).map_err(engine)?, State::Closed | State::TimeWait) {
                ep.release(flows.swap_remove(i).id).map_err(engine)?;
                continue;
            }
            let progressed = flows[i].drive(ep)?;
            immediate |= progressed;
            if !ep.is_output_reserved(id)
                && matches!(ep.state(id).map_err(engine)?, State::Closed | State::TimeWait)
            {
                ep.release(flows.swap_remove(i).id).map_err(engine)?;
            } else {
                i += 1;
            }
        }
        Ok(immediate)
    }

    struct TransportTime(ntcp_clock::TransportClock);
    impl TransportTime {
        fn new() -> io::Result<Self> { ntcp_clock::TransportClock::new().map(Self).map_err(io::Error::other) }
        fn ticks(&mut self) -> io::Result<u64> { self.0.sample().map(|s| s.ticks).map_err(io::Error::other) }
        fn now(&mut self, ep: &mut Endpoint) -> io::Result<u64> {
            let s = self.0.sample().map_err(io::Error::other)?;
            if s.suspended != 0 { ep.resume(s.ticks, s.suspended).map_err(engine)?; }
            Ok(s.ticks)
        }
    }

    struct PendingFrame { attempt: ntcp::TransmitAttempt, context: Option<EgressContext>, ticket: Option<SubmissionTicket>, len: usize }

    fn tun_transmit(backend: &mut impl PacketIo, frame: &[u8], failure: &mut Option<io::Error>) -> BackendOutcome {
        match backend.transmit(frame) {
            Ok(TxOutcome::Submitted) => BackendOutcome::Submitted,
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => BackendOutcome::WouldBlock,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => BackendOutcome::WouldBlock,
            Err(e) => { *failure = Some(e); BackendOutcome::Unknown }
        }
    }

    fn transmit_frames(net: &mut TunHost, ep: &mut Endpoint, time: u64, output: &mut [u8], pending: &mut Option<PendingFrame>, hdr: usize, ts: &mut dyn ntcp::Ipv4TimestampProvider, backend: &mut impl PacketIo) -> io::Result<bool> {
        let _ = net.host.service_changes(ep, time);
        for _ in 0..BUDGET {
            if pending.is_none() {
                let (polled, att) = ep.poll_reserved_transmit_with_path_provider(time, &mut output[hdr..], 1, &mut net.host).map_err(engine)?;
                let Some(pkt) = polled.packet else { if !polled.more_work { return Ok(false); } continue; };
                let att = att.ok_or_else(|| io::Error::other("missing transmit attempt"))?;
                let len = match build_frame(output, pkt, ts) { Ok(n) => n, Err(e) => { ep.reject_unsubmitted(att).map_err(engine)?; return Err(e); } };
                *pending = Some(PendingFrame { attempt: att, context: None, ticket: None, len });
            }
            let held = pending.as_mut().unwrap();
            let prep = match (held.context, held.ticket.take()) {
                (Some(c), Some(t)) => Ok((c, t)),
                (Some(c), None) => net.host.submission_ticket(ep, c).map(|t| (c, t)),
                (None, _) => net.host.egress_context(ep, held.attempt).and_then(|c| { held.context = Some(c); Ok((c, net.host.submission_ticket(ep, c)?)) }),
            };
            let refused: Result<(), _> = match prep {
                Ok((ctx, tkt)) => {
                    let (mut live, mut bad, mut fail, frame, port) = (None, false, None, &output[..held.len], net.ingress.link());
                    match net.host.submit(ep, time, tkt, ctx, frame, 0, |c| {
                        live = Some(c);
                        if c.link != port || c.next_hop != path::ResolvedNextHop::Forwarder(path::ForwarderId(1)) { bad = true; return BackendOutcome::WouldBlock; }
                        tun_transmit(backend, frame, &mut fail)
                    }) {
                        Ok(Submission::Submitted) => { *pending = None; net.host.collect(ep).map_err(host_error)?; net.replay(ep, time)?; continue; }
                        Ok(Submission::Blocked(t)) => { held.context = live.or(Some(ctx)); held.ticket = Some(t); if !bad { return Ok(false); } Err(ntcp_host::Error::Unsupported) }
                        Ok(Submission::PossiblySubmitted) => return Err(fail.unwrap_or_else(|| io::Error::other("unknown TUN outcome"))),
                        Ok(Submission::Rejected(_) | Submission::Cancelled) => unreachable!(),
                        Err(r) => { held.context = Some(ctx); if r.error == ntcp_host::Error::Obsolete { net.host.cancel_submission(r.ticket); } else { held.ticket = Some(r.ticket); } Err(r.error) }
                    }
                }
                Err(e) => Err(e),
            };
            if refused == Err(ntcp_host::Error::Obsolete) {
                if !ep.reject_unsubmitted(held.attempt).map_err(engine)? { return Err(io::Error::other("stale rejected attempt")); }
                *pending = None; net.host.collect(ep).map_err(host_error)?;
            } else { return Ok(false); }
        }
        Ok(true)
    }

    fn wait(tun: &Tun, timeout_ms: i32, pending: bool, readable: bool) -> io::Result<()> {
        let mut fd = libc::pollfd { fd: tun.as_raw_fd(), events: (if readable { libc::POLLIN } else { 0 }) | if pending { libc::POLLOUT } else { 0 }, revents: 0 };
        if unsafe { libc::poll(&mut fd, 1, timeout_ms) } < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted { Ok(()) } else { Err(e) };
        }
        if fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 { return Err(io::Error::other("TUN poll failure")); }
        Ok(())
    }

    //= https://www.rfc-editor.org/rfc/rfc7323#section-5.7
    //= reason=The supplied fixed-1500 TUN embedding queries and validates the real backend MTU, enables PMTUD with or without PAWS, and dispatches checksummed ICMP PTB through live tuple and send-window sequence validation. Runtime-constructor and framed peer tests prove timestamp negotiation, IPv4 DF, bounded IPv4/IPv6 repairs, receiver/ACK byte progress, rejected feedback, committed-output retention, and ICMP-blackhole R1 fallback with ordinary congestion response and subsequent ACK-confirmed probing. This evidence covers the supplied embedding and existing core discovery, not arbitrary external embeddings, native IPv6 sockets or a full host ICMP service.
    //# Setting the DF bit implies the use of Path MTU Discovery as described
    //# in [RFC1191], [RFC1981], and [RFC4821]; thus, any TCP implementation
    //# that implements PAWS MUST also implement Path MTU Discovery.
    fn runtime_config(backend: &impl PacketIo, local: IpAddr, timestamps: bool, sack: bool, ipv4_options_enabled: bool) -> io::Result<EndpointConfig> {
        let mtu = backend.local_ip_mtu()?.ok_or_else(|| invalid("TUN MTU unavailable; expected 1500"))?;
        if mtu != MTU as u32 { return Err(invalid("TUN MTU must be exactly 1500")); }
        let hdr = if local.is_ipv4() { IP_HEADER } else { IPV6_HEADER };
        Ok(EndpointConfig {
            max_connections: MAX_FLOWS, max_listeners: 1, max_control_packets: BUDGET, max_buffer_bytes: MAX_FLOWS * (5 * 65536 + 1460),
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
            //# Generally, an application SHOULD NOT change the Diffserv field value
            //# during the course of a connection (SHLD-23).
            dscp: 0,
            ipv4_options_enabled,
            connection: ConnectionConfig { timestamps, sack, pmtud: Some(PmtudConfig::new(mtu)), send_capacity: 65536, receive_capacity: 65536, mss: (MTU - hdr - 20) as u16, send_ip_payload_limit: (MTU - hdr) as u16, ..Default::default() },
            ..Default::default()
        })
    }

    pub fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args().collect();
        if args.len() != 4 { return Err(invalid("usage: tun_echo TUN_NAME LOCAL_IP TCP_PORT")); }
        let (local, port): (IpAddr, u16) = (args[2].parse().map_err(|_| invalid("invalid local IP"))?, args[3].parse().map_err(|_| invalid("invalid TCP port"))?);
        if !match local { IpAddr::V4(ip) => unicast(ip), IpAddr::V6(ip) => unicast_v6(ip) } || port == 0 { return Err(invalid("expected unicast IP and nonzero port")); }
        let (mut tun, hdr) = (Tun::open(&args[1])?, if local.is_ipv4() { IP_HEADER } else { IPV6_HEADER });
        let cfg = runtime_config(&tun, local, true, true, false)?;
        let (ipv4_subnet, policy): (Option<(Ipv4Addr, u8)>, Box<dyn Fn(AddressValidation) -> bool>) = match local {
            IpAddr::V4(ip) => {
                let subnet = interface_subnet(&tun, ip)?;
                (Some(subnet), Box::new(tun_address_policy(ip, subnet)))
            }
            IpAddr::V6(ip) => { interface_ipv6(&tun, ip)?; (None, Box::new(tun_v6_policy(ip))) }
        };
        let mut time = TransportTime::new()?;
        let mut ep = Endpoint::new(cfg.clone(), acquire_secret()?, time.ticks()?, policy).map_err(engine)?;
        let mut net = TunHost::attach(&mut ep, &cfg, local)?;
        if let Some(subnet) = ipv4_subnet {
            net.set_ipv4_subnet(subnet)?;
        }
        let listener = ep.listen_scoped(SocketAddr::new(local, port), zone(local, net.ingress.link()), MAX_FLOWS).map_err(engine)?;
        let (mut flows, mut pending, mut utc, mut input, mut output) = (Vec::<Flow>::new(), None, Utc::new(Instant::now()), [0u8; MAX_IP_PACKET], [0u8; MTU]);
        let mut icmp_output = vec![0u8; if local.is_ipv4() { IPV4_DATAGRAM } else { IPV6_DATAGRAM } + MTU];
        loop {
            let mut immediate = false;
            let now = time.now(&mut ep)?;
            net.replay(&mut ep, now)?;
            for _ in 0..BUDGET {
                if !net.can_receive() { break; }
                match tun.receive(&mut input) {
                    Ok(Some(0)) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN closed")),
                    Ok(Some(len)) => {
                        let now = time.now(&mut ep)?;
                        input_frame(&mut net, &mut ep, now, &input[..len], local, false, &mut utc)?;
                        immediate = true;
                    }
                    Ok(None) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            let now = time.now(&mut ep)?;
            immediate |= ep.on_timeout(now, BUDGET).map_err(engine)?;
            while let Some(ev) = ep.next_event() {
                if let Event::Acceptable(id) = ev && id == listener {
                    while let Ok(c) = ep.accept(listener) { flows.push(Flow::new(c)); }
                }
            }
            immediate |= service_flows(&mut flows, &mut ep)?;
            let now = time.now(&mut ep)?;
            immediate |= transmit_frames(&mut net, &mut ep, now, &mut output, &mut pending, hdr, &mut utc, &mut tun)?;
            let now = time.now(&mut ep)?;
            immediate |= net.icmp_output(now, &mut icmp_output, &mut tun)?;
            net.host.collect(&ep).map_err(host_error)?;
            immediate |= pending.is_none() && ep.has_pending_output();
            let now = time.now(&mut ep)?;
            let delay = ep.next_deadline()
                .into_iter()
                .chain(net.host.next_reassembly_deadline())
                .chain(net.host.next_adjunct_deadline())
                .min()
                .map_or(TICK_US, |d| d.saturating_sub(now).min(TICK_US));
            wait(&tun, if immediate { 0 } else { delay.div_ceil(1000) as i32 }, pending.is_some() || net.host.icmp_output_pending() != 0, net.can_receive())?;
        }
    }

    #[cfg(test)]
    mod pmtu_tests {
        include!("support/tun_echo_pmtu_tests.rs");
        mod udp { include!("support/tun_echo_udp_tests.rs"); }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ntcp_ip_common::checksum;

        fn build_ipv4(pkt: &mut [u8], ip: IpMetadata, len: usize, hop_limit: u8, dscp: u8, ecn: u8) -> io::Result<usize> {
            build_ipv4_options(pkt, ntcp::Transmit { connection: None, tx_timestamp: None, ip, len, hop_limit, dscp, ecn, flow_label: 0, ipv4_options: Default::default(), mark: 0 }, &mut Sample(0))
        }
        fn parse_ipv6(pkt: &[u8], local: Ipv6Addr) -> Option<(IpMetadata, u8, &[u8])> {
            let p = ntcp_ip6::parse(pkt).ok()?;
            let (IpAddr::V6(s), IpAddr::V6(d)) = (p.ip.source, p.ip.destination) else { return None };
            (p.protocol == 6 && d == local && unicast_v6(s) && unicast_v6(d)).then_some((p.ip, p.traffic_class, p.payload))
        }
        fn utc_read() -> Option<i128> {
            let mut tx: libc::timex = unsafe { std::mem::zeroed() };
            let (state, st) = (unsafe { libc::adjtimex(&mut tx) }, tx.status);
            let err = st & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0 || st & (libc::STA_PPSFREQ | libc::STA_PPSTIME) != 0 && st & libc::STA_PPSSIGNAL == 0 || st & (libc::STA_PPSTIME | libc::STA_PPSJITTER) == libc::STA_PPSTIME | libc::STA_PPSJITTER || st & libc::STA_PPSFREQ != 0 && st & (libc::STA_PPSWANDER | libc::STA_PPSERROR) != 0;
            if state == -1 || err || matches!(state, libc::TIME_ERROR | libc::TIME_OOP) || !(0..=16_000_000).contains(&tx.maxerror) { return None; }
            Some(i128::from(tx.time.tv_sec) * 1_000_000_000 + i128::from(tx.time.tv_usec) * if st & libc::STA_NANO != 0 { 1 } else { 1000 })
        }
        fn standard_time(v: u32, before: Option<i128>, after: Option<i128>) -> bool {
            if v & 0x8000_0000 != 0 { return false; }
            let (Some(b), Some(a)) = (before, after) else { panic!("unmarked {v}"); };
            let (first, last) = (b.div_euclid(1_000_000), a.div_euclid(1_000_000));
            assert!(i128::from(v) < 86_400_000 && (i128::from(v) - first).rem_euclid(86_400_000) <= last - first);
            true
        }
        fn v6_tx(len: usize) -> ntcp::Transmit {
            ntcp::Transmit { connection: None, tx_timestamp: None, ip: IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() }, len, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0, ipv4_options: Default::default(), mark: 0 }
        }
        fn test_policy(local: Ipv4Addr) -> impl Fn(AddressValidation) -> bool { tun_address_policy(local, checked_interface_subnet(local, local, 0xffff_ff00).unwrap()) }
        fn open_v4(cfg: &EndpointConfig, seed: u8, local: Ipv4Addr) -> (Endpoint, TunHost) {
            let mut ep = Endpoint::new(cfg.clone(), [seed; 32], 0, test_policy(local)).unwrap();
            let net = TunHost::attach(&mut ep, cfg, local.into()).unwrap();
            (ep, net)
        }
        fn connect_opts(ep: &mut Endpoint, net: &mut TunHost, cfg: &EndpointConfig, local: SocketAddr, remote: SocketAddr, ipv4_options: ntcp::OutgoingIpv4Options, registration: Option<ntcp::Ipv4RegistrationPlan>) -> ConnectionId {
            ep.connect_with_path_provider(0, local, remote, ntcp::ManagedOpenOptions { transport: (&cfg.connection).into(), dscp: cfg.dscp, ipv4_options, registration, receive_authority: None }, &mut net.host).unwrap()
        }
        fn packet() -> ([u8; MTU], usize, Ipv4Addr) {
            let (local, mut b) = (Ipv4Addr::new(10, 0, 0, 2), [0; MTU]); b[20..40].fill(0x5a);
            let len = build_ipv4(&mut b, IpMetadata { source: Ipv4Addr::new(10, 0, 0, 1).into(), destination: local.into() }, 20, 64, 0, 0).unwrap();
            (b, len, local)
        }
        fn reseal(b: &mut [u8]) { b[10..12].fill(0); let sum = checksum(&b[..usize::from(b[0] & 15) * 4]); b[10..12].copy_from_slice(&sum.to_be_bytes()); }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.4.1
        //= type=test
        //= reason=Bounded evidence: full/partial fills, EINTR, zero progress, error propagation and live initialized OS CSPRNG acquisition complement core isn_depends_on_secret_and_each_tuple_component HMAC key-dependence coverage; tests do not prove entropy or confidentiality.
        //# F() MUST NOT be computable from the outside (MUST-9), or
        //# an attacker could still guess at sequence numbers from the ISN used
        //# for some other connection.
        #[test]
        fn secret_acquisition() {
            assert_eq!(fill_secret(|b| { b.fill(0xa5); Ok(b.len()) }).unwrap(), [0xa5; 32]);
            let mut n = 0;
            let s = fill_secret(|b| { n += 1; match n { 1 => { b[..7].fill(0x11); Ok(7) } 2 => Err(io::Error::from_raw_os_error(libc::EINTR)), 3 => { b.fill(0x22); Ok(b.len()) } _ => panic!() } }).unwrap();
            assert_eq!((n, &s[..7], &s[7..]), (3, &[0x11; 7][..], &[0x22; 25][..]));
            for e in [libc::EIO, libc::ENOSYS, libc::EAGAIN] {
                let mut k = 0;
                let err = fill_secret(|b| { k += 1; if k == 1 { b[0] = 0x33; Ok(1) } else { Err(io::Error::from_raw_os_error(e)) } }).unwrap_err();
                assert_eq!((k, err.raw_os_error()), (2, Some(e)));
            }
            for (c, kind) in [(0, io::ErrorKind::UnexpectedEof), (33, io::ErrorKind::InvalidData)] { assert_eq!(fill_secret(|_| Ok(c)).unwrap_err().kind(), kind); }
            let _ = acquire_secret().unwrap();
        }

        //= https://www.rfc-editor.org/rfc/rfc3168#section-5
        //= type=test
        //= reason=All 64 DSCP values and four ECN values are packed/extracted across both IPv6 Traffic Class nibbles; flow-label high nibble is independent. Bounds, address and direct-TCP scope rejection are asserted.
        //# Bits 6 and 7 in the IPv4 TOS octet are designated as the ECN field. The IPv4 TOS octet corresponds to the Traffic Class octet in IPv6, and the ECN field is defined identically in both cases.
        #[test]
        fn ipv6_base_header_matrix_and_rejections() {
            let (local, mut b): (Ipv6Addr, [u8; MTU]) = ("2001:db8::2".parse().unwrap(), [0xa5; MTU]);
            for dscp in 0..64 { for ecn in 0..4 { for hop in [1, 64, 255] {
                let mut tx = v6_tx(20); (tx.dscp, tx.ecn, tx.hop_limit) = (dscp, ecn, hop);
                let len = build_frame(&mut b, tx, &mut Sample(0)).unwrap();
                assert_eq!((len, b[0], b[1], &b[4..8]), (60, 0x60 | (dscp >> 2), ((dscp << 2) | ecn) << 4, &[0, 20, 6, hop][..]));
                for flow in 0..16 { b[1] = (b[1] & 0xf0) | flow; assert_eq!(parse_ipv6(&b[..len], local).unwrap(), (tx.ip, (dscp << 2) | ecn, &[0xa5; 20][..])); }
            }}}
            let len = build_frame(&mut b, v6_tx(20), &mut Sample(0)).unwrap();
            for cut in 0..len { assert!(parse_ipv6(&b[..cut], local).is_none()); }
            assert!(parse_ipv6(&b[..len + 1], local).is_none() && parse_ipv6(&b[..len], "2001:db8::3".parse().unwrap()).is_none());
            for (o, v) in [(0, 0x40), (4, 1), (5, 19), (5, 21), (6, 0), (6, 43), (6, 44), (6, 50), (6, 51), (6, 60), (6, 59), (6, 17), (6, 255)] { let mut bad = b; bad[o] = v; assert!(parse_ipv6(&bad[..len], local).is_none()); }
            let (mut exp, mut emp) = (b, b); exp[7] = 0; emp[4..6].fill(0);
            assert!(parse_ipv6(&exp[..len], local).unwrap().2 == &b[IPV6_HEADER..len] && parse_ipv6(&emp[..IPV6_HEADER], local).unwrap().2.is_empty() && parse_ipv6(&emp[..len], local).is_none());
            emp[6] = 0; assert!(parse_ipv6(&emp[..IPV6_HEADER], local).is_none());
            for (addr, ok) in [("fe80::1", true), ("::", false), ("ff02::1", false), ("fec0::1", false), ("::1", false), ("::ffff:192.0.2.1", false)] {
                let ip: Ipv6Addr = addr.parse().unwrap();
                for o in [8, 24] {
                    let mut m = b; m[o..o + 16].copy_from_slice(&ip.octets());
                    let mut tx = v6_tx(20); if o == 8 { tx.ip.source = ip.into(); } else { tx.ip.destination = ip.into(); }
                    assert_eq!((parse_ipv6(&m[..len], if o == 24 { ip } else { local }).is_some(), build_frame(&mut m, tx, &mut Sample(0)).is_ok()), (ok, ok));
                }
            }
            let pol = tun_v6_policy(local);
            assert!(pol(AddressValidation::Bind { local: local.into() }) && !pol(AddressValidation::Bind { local: "2001:db8::3".parse().unwrap() }) && !pol(AddressValidation::Incoming { source: "192.0.2.1".parse().unwrap(), destination: local.into() }));
            for pay in [1, 20, MTU - IPV6_HEADER] { let n = build_frame(&mut b, v6_tx(pay), &mut Sample(0)).unwrap(); assert_eq!(parse_ipv6(&b[..n], local).unwrap().2.len(), pay); }
            let before = b;
            for pay in [0, MTU - IPV6_HEADER + 1, usize::MAX] { assert!(build_frame(&mut b, v6_tx(pay), &mut Sample(0)).is_err() && b == before); }
            assert!(build_frame(&mut b[..59], v6_tx(20), &mut Sample(0)).is_err());
            { let mut tx = v6_tx(20); tx.hop_limit = 0; assert_eq!((build_frame(&mut b, tx, &mut Sample(0)).unwrap(), b[7]), (60, 0)); }
            for (d, e, fl) in [(64, 0, 0), (0, 4, 0), (0, 0, ntcp_ip6::MAX_FLOW_LABEL + 1)] { let mut tx = v6_tx(20); (tx.dscp, tx.ecn, tx.flow_label) = (d, e, fl); assert!(build_frame(&mut b, tx, &mut Sample(0)).is_err()); }
            let (mut tx1, mut tx2, (v4, v4_len, _)) = (v6_tx(20), v6_tx(20), packet());
            tx1.ip.destination = "192.0.2.2".parse().unwrap(); tx2.ipv4_options.record_route_slots = Some(1);
            assert!(build_frame(&mut b, tx1, &mut Sample(0)).is_err() && build_frame(&mut b, tx2, &mut Sample(0)).is_err() && parse_ipv6(&v4[..v4_len], local).is_none() && parse_ipv4(&b[..60], Ipv4Addr::new(192, 0, 2, 2)).is_none());
        }

        //= https://www.rfc-editor.org/rfc/rfc3168#section-5
        //= type=test
        //= reason=Two actual IPv6 Endpoints negotiate ECN through the runtime base-header encoder/input dispatch, transmit ECT data, receive CE Traffic Class, emit ECE feedback and then CWR data. This is privilege-free adapter evidence, not a live kernel TUN/routing test.
        //# Bits 6 and 7 in the IPv4 TOS octet are designated as the ECN field. The IPv4 TOS octet corresponds to the Traffic Class octet in IPv6, and the ECN field is defined identically in both cases.
        #[test]
        fn ipv6_framed_handshake_and_ecn_feedback() {
            let xfer = |fh: &mut TunHost, f: &mut Endpoint, th: &mut TunHost, t: &mut Endpoint, dst: Ipv6Addr, now: u64, ce: bool| -> Vec<(u8, u8, usize)> {
                super::pmtu_tests::emit(fh, f, now, dst.into()).into_iter().map(|mut b| {
                    let (rec, mark) = { let (ip, class, tcp) = parse_ipv6(&b, dst).unwrap(); let seg = ntcp::wire::parse(ip, tcp).unwrap(); assert_eq!((class >> 2, b[7]), (37, 64)); ((seg.header.flags, class & 3, seg.payload.len()), ce && !seg.payload.is_empty()) };
                    if mark { assert_eq!(rec.1, 2); b[1] = (b[1] & 0xcf) | 0x30; }
                    input_frame(th, t, now, &b, dst.into(), false, &mut Sample(0)).unwrap(); rec
                }).collect()
            };
            let ((a, b), mut cfg): ((Ipv6Addr, Ipv6Addr), _) = (("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()), EndpointConfig { dscp: 37, ..Default::default() });
            (cfg.connection.nagle, cfg.connection.mss, cfg.connection.send_ip_payload_limit) = (false, (MTU - IPV6_HEADER - 20) as u16, (MTU - IPV6_HEADER) as u16);
            let (mut cl, mut sv) = (Endpoint::new(cfg.clone(), [1; 32], 0, tun_v6_policy(a)).unwrap(), Endpoint::new(cfg.clone(), [2; 32], 0, tun_v6_policy(b)).unwrap());
            let (mut ch, mut sh) = (TunHost::attach(&mut cl, &cfg, a.into()).unwrap(), TunHost::attach(&mut sv, &cfg, b.into()).unwrap());
            let (local, remote) = (SocketAddr::new(a.into(), 1234), SocketAddr::new(b.into(), 8080));
            let (listener, id) = (sv.listen(remote, 1).unwrap(), connect_opts(&mut cl, &mut ch, &cfg, local, remote, Default::default(), None));
            assert_eq!(xfer(&mut ch, &mut cl, &mut sh, &mut sv, b, 0, false), [(ntcp::wire::SYN | ntcp::wire::ECE | ntcp::wire::CWR, 0, 0)]);
            assert_eq!(xfer(&mut sh, &mut sv, &mut ch, &mut cl, a, 0, false), [(ntcp::wire::SYN | ntcp::wire::ACK | ntcp::wire::ECE, 0, 0)]);
            xfer(&mut ch, &mut cl, &mut sh, &mut sv, b, 0, false);
            let acc = sv.accept(listener).unwrap();
            assert_eq!((cl.state(id).unwrap(), sv.state(acc).unwrap()), (State::Established, State::Established));
            cl.write(id, b"CE-marked data").unwrap();
            assert!(xfer(&mut ch, &mut cl, &mut sh, &mut sv, b, 1, true).iter().any(|&(_, e, l)| e == 2 && l == 14));
            sv.on_timeout(300_000, BUDGET).unwrap();
            assert!(xfer(&mut sh, &mut sv, &mut ch, &mut cl, a, 300_000, false).iter().any(|&(f, e, l)| f & ntcp::wire::ECE != 0 && e == 0 && l == 0));
            let mut buf = [0; 32]; let n = sv.read(acc, &mut buf).unwrap();
            cl.write(id, b"after feedback").unwrap();
            assert!(&buf[..n] == b"CE-marked data" && xfer(&mut ch, &mut cl, &mut sh, &mut sv, b, 300_001, false).iter().any(|&(f, e, l)| f & ntcp::wire::CWR != 0 && e == 2 && l > 0));
        }

        #[test]
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //= type=test
        //= reason=The actual TUN policy rejects a checksummed broadcast-source SYN after IP parsing in an explicit /24 context; no kernel filtering is assumed.
        //# |  An incoming SYN with an invalid source address MUST be ignored
        //# |  either by TCP or by the IP layer [(MUST-63)] (see
        //# |  Section 3.2.1.3).
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //= type=test
        //= reason=The adapter rejects the broadcast destination before TCP under its configured-local-address restriction.
        //#   A TCP implementation MUST silently discard an incoming SYN segment
        //# |  that is addressed to a broadcast or multicast address [(MUST-57)].
        fn tun_policy_rejects_broadcast_syn_without_kernel_filtering() {
            let (local, bcast, host) = (Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 255), Ipv4Addr::new(192, 0, 2, 1));
            let mut ep = Endpoint::new(Default::default(), [1; 32], 0, test_policy(local)).unwrap();
            ep.listen(SocketAddr::new(local.into(), 8080), 1).unwrap();
            for (src, dst) in [(bcast, local), (host, bcast), (host, local)] {
                let (ip, mut pkt) = (IpMetadata { source: src.into(), destination: dst.into() }, [0; MTU]);
                let tlen = ntcp::wire::encode(ip, ntcp::wire::Header { source_port: 40000, destination_port: 8080, sequence: 1, acknowledgment: 0, flags: ntcp::wire::SYN, ae: false, window: 1024, urgent_pointer: 0 }, &[], &[], &mut pkt[IP_HEADER..]).unwrap();
                let len = build_ipv4(&mut pkt, ip, tlen, 64, 0, 0).unwrap();
                if dst == bcast { assert!(parse_ipv4_options(&pkt[..len], local, false, 0).is_none()); } else {
                    let (ip, tcp, opts) = parse_ipv4_options(&pkt[..len], local, false, 0).unwrap();
                    assert!(ntcp::wire::parse(ip, tcp).is_ok());
                    assert_eq!(ep.input_with_ipv4_options(0, ip, 0, opts, tcp).unwrap(), if src == bcast { ntcp::InputDisposition::Dropped } else { ntcp::InputDisposition::Processed });
                }
                let out = ep.poll_transmit(0, &mut [0; MTU], BUDGET).unwrap();
                assert_eq!((ep.buffer_bytes() > 0, out.packet.is_some()), (src != bcast && dst != bcast, src != bcast && dst != bcast));
            }
        }

        //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
        //= type=test
        //# A recorded route is composed of a series of internet addresses. Each
        //# internet address is 32 bits or 4 octets. If the pointer is greater than
        //# the length, the recorded route data area is full. The originating host
        //# must compose this option with a large enough route data area to hold all
        //# the address expected. The size of the option does not change due to
        //# adding addresses. The intitial contents of the route data area must be
        //# zero.

        //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
        //= type=test
        //# The originating host must compose this option with a large enough
        //# timestamp data area to hold all the timestamp information expected. The
        //# size of the option does not change due to adding timestamps. The
        //# intitial contents of the timestamp data area must be zero or internet
        //# address/zero pairs.
        #[test]
        fn planned_origin_frames_carry_fixed_initialized_option_areas() {
            use ntcp::{ExpectedRegistrations, ExpectedTimestamps, Ipv4RegistrationPlan, OutgoingIpv4Options, SourceRoute, TimestampRequest};
            struct Counted(usize);
            impl ntcp::Ipv4TimestampProvider for Counted { fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> { self.0 += 1; Some(ntcp::Ipv4Timestamp::nonstandard(0x0123_4567)) } }
            let ((_, _, local), peer, hop, other, cfg) = (packet(), Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(10, 0, 0, 7), EndpointConfig { ipv4_options_enabled: true, ..Default::default() });
            for (hops, path) in [(&[][..], &[local, peer][..]), (&[hop][..], &[local, hop, peer][..])] {
                let (n, rr) = (path.len() as u8, hops.is_empty().then_some(path.len() as u8));
                let mut cases = vec![(None, Some(n)), (Some(TimestampRequest::Times(n)), rr), (Some(TimestampRequest::AddressTimes(n)), rr)];
                for first in [local, other] { let mut a = [peer; 4]; a[..path.len()].copy_from_slice(path); a[0] = first; cases.push((Some(TimestampRequest::Prespecified { addresses: a, len: n }), rr)); }
                for (ts, rr_slots) in cases {
                    let out = OutgoingIpv4Options { source_route: Some(SourceRoute::new(hops, false).unwrap()), record_route_slots: rr_slots, timestamp: ts };
                    let pre;
                    let exp = ExpectedRegistrations { record_route: rr_slots, timestamp: match ts { None => None, Some(TimestampRequest::Prespecified { addresses, len }) => { pre = addresses; Some(ExpectedTimestamps::Prespecified(&pre[..usize::from(len)])) } Some(_) => Some(ExpectedTimestamps::Count(n)) } };
                    let (plan, (mut ep, mut net), mut backend, mut clock) = (Ipv4RegistrationPlan::new(local.into(), peer.into(), out, &exp).unwrap(), open_v4(&cfg, 1, local), super::pmtu_tests::Backend::default(), Counted(0));
                    connect_opts(&mut ep, &mut net, &cfg, SocketAddr::new(local.into(), 1234), SocketAddr::new(peer.into(), 8080), out, Some(plan));
                    transmit_frames(&mut net, &mut ep, 1, &mut [0; MTU], &mut None, IP_HEADER, &mut clock, &mut backend).unwrap();
                    let writes = matches!(ts, Some(TimestampRequest::Times(_) | TimestampRequest::AddressTimes(_))) || matches!(ts, Some(TimestampRequest::Prespecified { addresses, .. }) if addresses[0] == local);
                    assert_eq!(clock.0, usize::from(writes));
                    let mut area = Vec::new();
                    if let Some(&first) = hops.first() { assert_eq!(first, hop); area.extend_from_slice(&[131, 7, 4]); area.extend_from_slice(&peer.octets()); }
                    let rlen = area.len();
                    if let Some(s) = rr_slots { area.extend_from_slice(&[7, 3 + 4 * s, 8]); area.extend_from_slice(&local.octets()); area.resize(area.len() + 4 * usize::from(s - 1), 0); }
                    if let Some(req) = ts {
                        let (flag, st) = match req { TimestampRequest::Times(_) => (0, 4), TimestampRequest::AddressTimes(_) => (1, 8), TimestampRequest::Prespecified { .. } => (3, 8) };
                        area.extend_from_slice(&[68, 4 + st * n, if writes { 5 + st } else { 5 }, flag]);
                        for slot in 0..usize::from(n) {
                            match req {
                                TimestampRequest::AddressTimes(_) => area.extend_from_slice(&if slot == 0 { local.octets() } else { [0; 4] }),
                                TimestampRequest::Prespecified { addresses, .. } => area.extend_from_slice(&addresses[slot].octets()),
                                TimestampRequest::Times(_) => {}
                            }
                            area.extend_from_slice(if slot == 0 && writes { &[0x81, 0x23, 0x45, 0x67] } else { &[0; 4] });
                        }
                    }
                    let unpadded = area.len(); area.resize(unpadded.div_ceil(4) * 4, 0);
                    let (syn, hdr) = (&backend.frames[0], usize::from(backend.frames[0][0] & 15) * 4);
                    assert_eq!((area.len(), hdr, checksum(&syn[..hdr]), &syn[16..20], &syn[IP_HEADER..hdr]), (plan.option_octets(), IP_HEADER + plan.option_octets(), 0, &hops.first().copied().unwrap_or(peer).octets()[..], &area[..]));
                    let mut rec = Ipv4Options::parse(&area[rlen..unpadded], false).unwrap();
                    for v in 0..10 { rec = rec.record(Ipv4Addr::new(10, 0, 1, v), 0x8000_0001).unwrap(); assert_eq!(rec.as_bytes().len(), unpadded - rlen); }
                    let b = rec.as_bytes();
                    if let Some(s) = rr_slots { let l = usize::from(3 + 4 * s); assert_eq!((&b[..3], &b[3..7]), (&[7, l as u8, l as u8 + 1][..], &local.octets()[..])); for (i, a) in b[7..l].chunks_exact(4).enumerate() { assert_eq!(a, &[10, 0, 1, i as u8]); } }
                    if matches!(ts, Some(TimestampRequest::Times(_) | TimestampRequest::AddressTimes(_))) { let t = &b[rr_slots.map_or(0, |r| 3 + 4 * usize::from(r))..]; assert_eq!((usize::from(t[2]), t[3] >> 4), (t.len() + 1, 10 - (n - 1))); }
                }
            }
        }

        //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
        //= type=test
        //# The destination host MUST (if possible) add the current timestamp to
        //# a Timestamp option before passing the option to the transport layer
        //# or to ICMP for processing.

        //= https://www.rfc-editor.org/rfc/rfc791#section-3.1
        //= type=test
        //# The Timestamp is a right-justified, 32-bit timestamp in milliseconds
        //# since midnight UT. If the time is not available in milliseconds or
        //# cannot be provided with respect to midnight UT then any time may be
        //# inserted as a timestamp provided the high order bit of the timestamp
        //# field is set to one to indicate the use of a non-standard value.
        //= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
        //= type=test
        //# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
        //# the ICMP Timestamp message.
        #[test]
        fn option_frames_record_once_before_real_tcp_handoff() {
            use ntcp::{Ipv4Timestamp, OutgoingIpv4Options, TimestampRequest};
            let ((src, dst), (src_ts, dst_ts), clock) = ((Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)), (Ipv4Timestamp::nonstandard(123).wire_value(), Ipv4Timestamp::nonstandard(456).wire_value()), Instant::now());
            let (mut utc, ub, before) = (Utc::new(clock), utc_read(), clock.elapsed().as_millis() as u32);
            let (sample, after, ua) = (ntcp::Ipv4TimestampProvider::ipv4_timestamp(&mut utc).unwrap().wire_value(), clock.elapsed().as_millis() as u32, utc_read());
            assert_eq!(utc.acquisitions, 1);
            if !standard_time(sample, ub, ua) { assert!((before..=after).contains(&(sample & 0x7fff_ffff))); }
            for req in [None, Some(TimestampRequest::Times(2)), Some(TimestampRequest::AddressTimes(2)), Some(TimestampRequest::Prespecified { addresses: [src, dst, src, dst], len: 2 })] {
                let (en, cfg) = (req.is_some(), EndpointConfig { ipv4_options_enabled: req.is_some(), ..Default::default() });
                let ((mut cl, mut ch), (mut sv, mut sh)) = (open_v4(&cfg, 1, src), open_v4(&cfg, 2, dst));
                let (local, remote, visits) = (SocketAddr::new(src.into(), 1234), SocketAddr::new(dst.into(), 8080), [src, dst]);
                let (listener, out) = (sv.listen(remote, 1).unwrap(), OutgoingIpv4Options { source_route: en.then(|| ntcp::SourceRoute::new(&[], false).unwrap()), record_route_slots: en.then_some(2), timestamp: req });
                let exp_reg = ntcp::ExpectedRegistrations { record_route: Some(2), timestamp: req.map(|r| match r { TimestampRequest::Prespecified { .. } => ntcp::ExpectedTimestamps::Prespecified(&visits), _ => ntcp::ExpectedTimestamps::Count(2) }) };
                let id = connect_opts(&mut cl, &mut ch, &cfg, local, remote, out, en.then(|| ntcp::Ipv4RegistrationPlan::new(local.ip(), remote.ip(), out, &exp_reg).unwrap()));
                let xfer = |fh: &mut TunHost, f: &mut Endpoint, th: &mut TunHost, t: &mut Endpoint, loc: Ipv4Addr, opaque: bool| {
                    let mut b = [0; MTU];
                    let (poll, att) = f.poll_reserved_transmit(0, &mut b[20..], BUDGET).unwrap();
                    let (tx, att) = (poll.packet.unwrap(), att.unwrap());
                    let mut len = build_ipv4_options(&mut b, tx, &mut Sample(123)).unwrap();
                    let ctx = fh.host.egress_context(f, att).unwrap();
                    let tkt = fh.host.submission_ticket(f, ctx).unwrap();
                    assert!(fh.host.submit(f, 0, tkt, ctx, &b[..len], 0, |_| BackendOutcome::Submitted).unwrap() == Submission::Submitted && f.transmit_attempt_packet(att).is_none());
                    if opaque {
                        let raw: &[u8] = if en { &[30, 2, 158, 2] } else { &[30, 2, 158, 2, 7, 3, 4, 1, 68, 4, 5, 0] };
                        b.copy_within(20..len, 20 + raw.len()); b[20..20 + raw.len()].copy_from_slice(raw);
                        b[0] += (raw.len() / 4) as u8; len += raw.len(); b[2..4].copy_from_slice(&(len as u16).to_be_bytes()); reseal(&mut b);
                    } else { assert_eq!(b[0], 0x45); }
                    let p = ntcp_ip::parse(&b[..len], false).unwrap(); assert!(ntcp::wire::parse(p.ip, p.payload).is_ok());
                    let exp = if en { p.ipv4_options.record(loc, dst_ts).unwrap() } else { p.ipv4_options };
                    input_frame(th, t, 0, &b[..len], loc.into(), en, &mut Sample(dst_ts)).unwrap(); exp
                };
                xfer(&mut ch, &mut cl, &mut sh, &mut sv, dst, true); xfer(&mut sh, &mut sv, &mut ch, &mut cl, src, false);
                let (exp, acc) = (xfer(&mut ch, &mut cl, &mut sh, &mut sv, dst, true), sv.accept(listener).unwrap());
                let rec = sv.received_ipv4_options(acc).unwrap().unwrap();
                assert_eq!((cl.state(id).unwrap(), sv.state(acc).unwrap(), &rec, rec.unrecognized().as_bytes()), (State::Established, State::Established, &exp, &[30, 2, 158, 2][..]));
                if let Some(r) = req {
                    let b = rec.as_bytes(); let (ts, st) = (&b[15..], if matches!(r, TimestampRequest::Times(_)) { 4 } else { 8 });
                    assert_eq!((&b[4..7], &b[7..15], ts.len(), usize::from(ts[2]), ts[3] >> 4, &ts[st..st + 4], &ts[2 * st..2 * st + 4]), (&[7, 11, 12][..], &[192, 0, 2, 1, 192, 0, 2, 2][..], 4 + 2 * st, ts.len() + 1, 0, &src_ts.to_be_bytes()[..], &dst_ts.to_be_bytes()[..]));
                    if st == 8 { assert_eq!((&ts[4..8], &ts[12..16]), (&src.octets()[..], &dst.octets()[..])); }
                }
                cl.write(id, b"destination before TCP").unwrap();
                let (exp, mut pay) = (xfer(&mut ch, &mut cl, &mut sh, &mut sv, dst, true), [0; 32]);
                let n = sv.read(acc, &mut pay).unwrap();
                assert_eq!((sv.received_ipv4_options(acc).unwrap(), &pay[..n]), (Some(exp), b"destination before TCP".as_slice()));
            }
        }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.1
        //= type=test
        //# RFC 1122 allows that if a retransmitted packet is identical to the
        //# original packet (which implies not only that the data boundaries have
        //# not changed, but also that none of the headers have changed), then
        //# the same IPv4 Identification field MAY be used (see Section 3.2.1.5
        //# of RFC 1122) (MAY-4).
        #[test]
        fn identical_atomic_datagrams_reuse_identification() {
            let ((mut b, len, local), ip) = (packet(), IpMetadata { source: Ipv4Addr::new(10, 0, 0, 1).into(), destination: Ipv4Addr::new(10, 0, 0, 2).into() });
            let orig = b;
            assert_eq!((build_ipv4(&mut b, ip, 20, 64, 0, 0).unwrap(), &b[..len], &b[4..8], local), (len, &orig[..len], &[0, 0, 0x40, 0][..], Ipv4Addr::new(10, 0, 0, 2)));
        }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.5
        //= type=test
        //# As a result of implementation differences and middlebox interactions,
        //# new applications SHOULD NOT employ the TCP urgent mechanism (SHLD-13).
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.2
        //= type=test
        //# New applications SHOULD NOT set the URGENT flag [39] due to
        //# implementation differences and middlebox issues (SHLD-13).
        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
        //= type=test
        //# Generally, an application SHOULD NOT change the Diffserv field value
        //# during the course of a connection (SHLD-23).
        #[test]
        fn echo_flow_keeps_diffserv_stable_and_never_sends_urgent() {
            let xfer = |from: &mut Endpoint, to: &mut Endpoint, echo: bool| {
                let (mut b, mut data) = ([0; MTU], 0);
                for _ in 0..32 {
                    let out = from.poll_transmit(0, &mut b, 16).unwrap();
                    if let Some(p) = out.packet {
                        let seg = ntcp::wire::parse(p.ip, &b[..p.len]).unwrap();
                        if echo { assert_eq!((p.dscp, seg.header.flags & ntcp::wire::URG), (37, 0)); data += seg.payload.len(); }
                        to.input_with_traffic_class(0, p.ip, (p.dscp << 2) | p.ecn, &b[..p.len]).unwrap();
                    }
                    if !out.more_work { return data; }
                }
                panic!("did not quiesce");
            };
            let mut cfg = EndpointConfig::default(); cfg.connection.nagle = false;
            let mut cl = Endpoint::new(cfg.clone(), [1; 32], 0, test_policy(Ipv4Addr::new(10, 0, 0, 1))).unwrap();
            cfg.dscp = 37;
            let mut sv = Endpoint::new(cfg, [2; 32], 0, test_policy(Ipv4Addr::new(10, 0, 0, 2))).unwrap();
            let (local, remote) = ("10.0.0.1:1234".parse().unwrap(), "10.0.0.2:8080".parse().unwrap());
            let listener = sv.listen(remote, 1).unwrap(); let id = cl.connect(0, local, remote).unwrap();
            for _ in 0..3 { xfer(&mut cl, &mut sv, false); xfer(&mut sv, &mut cl, true); }
            let mut flow = Flow::new(sv.accept(listener).unwrap());
            for input in [b"first".as_slice(), b"second".as_slice()] {
                cl.write_urgent(id, input).unwrap(); xfer(&mut cl, &mut sv, false);
                assert!(flow.drive(&mut sv).unwrap() && xfer(&mut sv, &mut cl, true) == input.len());
                let mut echoed = [0; 16]; let n = cl.read(id, &mut echoed).unwrap();
                assert_eq!(&echoed[..n], input);
            }
        }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
        //= type=test
        //# When received options are passed up to TCP from the IP layer, a TCP
        //# implementation MUST ignore options that it does not understand (MUST-
        //# 50).
        #[test]
        fn unknown_ipv4_options_preserve_tcp_payload() {
            for opt in [[158, 4, 0xa5, 0x5a], [30, 2, 1, 0]] {
                let (mut b, len, local) = packet();
                b.copy_within(20..len, 24); b[0] = 0x46; b[2..4].copy_from_slice(&((len + 4) as u16).to_be_bytes()); b[20..24].copy_from_slice(&opt); reseal(&mut b);
                let (ip, tcp) = parse_ipv4(&b[..len + 4], local).unwrap();
                assert_eq!((ip.destination, tcp), (IpAddr::V4(local), &[0x5a; 20][..]));
            }
        }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
        //= type=test
        //# TCP implementations
        //# SHOULD pass the current Differentiated Services field value without
        //# change to the IP layer, when it sends segments on the connection
        //# (SHLD-22).

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2
        //= type=test
        //# Diffserv field:  The IP header value for the Diffserv field is given
        //# by the user.  This includes the bits of the Diffserv Codepoint
        //# (DSCP).
        #[test]
        fn outgoing_dscp_and_ttl_are_preserved() {
            let ((mut b, _, local), ip) = (packet(), IpMetadata { source: Ipv4Addr::new(10, 0, 0, 2).into(), destination: Ipv4Addr::new(10, 0, 0, 2).into() });
            for dscp in 0..64 { for ttl in [1, 64, 255] {
                build_ipv4(&mut b, ip, 20, ttl, dscp, 0).unwrap();
                assert_eq!((b[1], b[8], checksum(&b[..20]), &b[20..40], local), (dscp << 2, ttl, 0, &[0x5a; 20][..], Ipv4Addr::new(10, 0, 0, 2)));
            }}
        }

        //= https://www.rfc-editor.org/rfc/rfc3168#section-5
        //= type=test
        //= reason=IPv4 ECN/DSCP/checksum/DF matrix complements the IPv6 direct-TCP base-header matrix and two-Endpoint framed ECN feedback test.
        //# Bits 6 and 7 in the IPv4 TOS octet are designated as the ECN field. The IPv4 TOS octet corresponds to the Traffic Class octet in IPv6, and the ECN field is defined identically in both cases.
        //= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
        //= type=test
        //= reason=IPv4 example sets DF for all packets; ECN/DSCP matrix explicitly asserts DF and no fragment offset, including both ECT codepoints.
        //# ECN-capable packets MAY have the DF (Don't Fragment) bit set.
        //= https://www.rfc-editor.org/rfc/rfc1191#section-2
        //= type=test
        //= reason=The atomic IPv4 codec sets DF on every packet it encodes and ntcp_ip::Fragmenter sets DF on every fragment, which every Host-originated fragment keeps outside owner-disabled routes; the codec's ECN/DSCP matrix asserts 0x4000 with no fragment offset. Keeping DF is the selected behavior wherever the host performs Path MTU Discovery, not optional clear-DF termination. On an IPv4 route or path whose owner disabled discovery (RFC 1191 section 6.6, the user's recorded decision B, 1191-093) the host performs none, and its TCP, Host::udp_send_datagram and Echo reply packets, source fragments included, leave DF clear with leased Identifications. User disposition (recorded): a native connection whose application sets IP_MTU_DISCOVER=IP_PMTUDISC_DONT does not perform Path MTU Discovery with its ordinary output, which it sends as IPv4 TCP packets without DF, each carrying an Identification leased from the Host allocator for its (source, destination, TCP) tuple; its PLPMTUD probes keep DF.
        //# and sends all datagrams on that path with the DF bit set.

        //= https://www.rfc-editor.org/rfc/rfc1191#section-2
        //= type=test
        //= reason=Enabled IPv4 PMTUD retains DF in the codec and reacts to validated lower-MTU feedback; zero-MTU and family-floor tests exercise decrease and bounded repair. This is not a claim about arbitrary external embeddings.
        //# Normally, the host continues to set DF in all datagrams, so that if the
        //# route changes and the new PMTU is lower, it will be discovered.

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.9
        //= type=test
        //# The Differentiated Services field includes the 6-bit Differentiated
        //# Services Codepoint (DSCP) value.

        //= https://www.rfc-editor.org/rfc/rfc3168#section-5
        //= type=test
        //# This uses an ECN field in the IP header with two bits, making four ECN codepoints, '00' to '11'. The ECN-Capable Transport (ECT) codepoints '10' and '01' are set by the data sender to indicate that the end-points of the transport protocol are ECN-capable; we call them ECT(0) and ECT(1) respectively.
        #[test]
        fn ipv4_dscp_and_ecn_are_independent() {
            let (mut b, _, local) = packet();
            let ip = IpMetadata { source: local.into(), destination: local.into() };
            for dscp in 0..64 { for ecn in 0..4 {
                build_ipv4(&mut b, ip, 20, 64, dscp, ecn).unwrap();
                assert_eq!((b[1], u16::from_be_bytes([b[6], b[7]]), checksum(&b[..20]), parse_ipv4(&b, local).is_some()), ((dscp << 2) | ecn, 0x4000, 0, true));
            }}
        }

        //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
        //= type=test
        //#   A TCP implementation MUST silently discard an incoming SYN segment
        //# |  that is addressed to a broadcast or multicast address [(MUST-57)].
        #[test]
        fn rejects_wrong_destination_and_nonunicast() {
            let (bytes, len, local) = packet();
            assert!(parse_ipv4(&bytes[..len], Ipv4Addr::new(10, 0, 0, 3)).is_none());
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.2.3
            //= type=test
            //# |  An incoming SYN with an invalid source address MUST be ignored
            //# |  either by TCP or by the IP layer [(MUST-63)] (see
            //# |  Section 3.2.1.3).
            for addr in [[0, 0, 0, 0], [224, 0, 0, 1], [255, 255, 255, 255], [240, 0, 0, 1]] {
                for off in [12, 16] {
                    let mut bad = bytes; bad[off..off + 4].copy_from_slice(&addr); reseal(&mut bad);
                    assert!(parse_ipv4(&bad[..len], if off == 16 { Ipv4Addr::from(addr) } else { local }).is_none());
                }
            }
        }

        #[test]
        fn flow_drive_echoes_payload_handles_eof_releases_cleanly_and_scopes_link_local() {
            let xfer = |from: &mut Endpoint, to: &mut Endpoint| {
                let mut b = [0; MTU];
                for _ in 0..32 {
                    let out = from.poll_transmit(0, &mut b, 16).unwrap();
                    if let Some(p) = out.packet {
                        to.input(0, p.ip, &b[..p.len]).unwrap();
                    }
                    if !out.more_work { return; }
                }
                panic!("did not quiesce");
            };
            let mut cfg = EndpointConfig::default();
            cfg.connection.nagle = false;
            let mut cl = Endpoint::new(cfg.clone(), [1; 32], 0, test_policy(Ipv4Addr::new(10, 0, 0, 1))).unwrap();
            let mut sv = Endpoint::new(cfg.clone(), [2; 32], 0, test_policy(Ipv4Addr::new(10, 0, 0, 2))).unwrap();
            let (local, remote) = ("10.0.0.1:1234".parse().unwrap(), "10.0.0.2:8080".parse().unwrap());
            let listener = sv.listen(remote, 1).unwrap();
            let cid = cl.connect(0, local, remote).unwrap();
            for _ in 0..3 { xfer(&mut cl, &mut sv); xfer(&mut sv, &mut cl); }
            let sid = sv.accept(listener).unwrap();
            let mut flows = vec![Flow::new(sid)];

            for msg in [b"hello".as_slice(), b"world".as_slice()] {
                cl.write(cid, msg).unwrap();
                xfer(&mut cl, &mut sv);
                assert!(service_flows(&mut flows, &mut sv).unwrap());
                assert_eq!((flows.len(), sv.state(sid).unwrap()), (1, State::Established));
                xfer(&mut sv, &mut cl);
                let mut echoed = [0; 16];
                let n = cl.read(cid, &mut echoed).unwrap();
                assert_eq!(&echoed[..n], msg);
            }

            cl.shutdown(cid).unwrap();
            xfer(&mut cl, &mut sv);
            assert!(service_flows(&mut flows, &mut sv).unwrap());
            assert!(flows.len() == 1 && flows[0].shutdown && sv.state(sid).unwrap() == State::CloseWait);
            xfer(&mut sv, &mut cl);
            assert!(!service_flows(&mut flows, &mut sv).unwrap());
            assert_eq!((flows.len(), sv.state(sid).unwrap()), (1, State::LastAck));
            xfer(&mut cl, &mut sv);
            assert_eq!((sv.state(sid).unwrap(), cl.state(cid).unwrap()), (State::Closed, State::TimeWait));

            assert!(!service_flows(&mut flows, &mut sv).unwrap());
            xfer(&mut sv, &mut cl);
            assert_eq!((flows.len(), sv.connection_exists(sid), sv.buffer_bytes()), (0, false, 0));

            let ll: Ipv6Addr = "fe80::2".parse().unwrap();
            let mut ll_ep = Endpoint::new(cfg.clone(), [3; 32], 0, tun_v6_policy(ll)).unwrap();
            let mut ll_net = TunHost::attach(&mut ll_ep, &cfg, ll.into()).unwrap();
            assert!(ll_ep.listen_scoped(SocketAddr::new(ll.into(), 8080), zone(ll.into(), ll_net.ingress.link()), MAX_FLOWS).is_ok());

            // Verify Host ICMP output draining via TunHost::icmp_output on an IPv6 Echo Request.
            let mut echo = [0u8; IPV6_HEADER + 8];
            echo[0] = 0x60;
            echo[4..6].copy_from_slice(&8u16.to_be_bytes());
            echo[6] = 58;
            echo[7] = 64;
            echo[8..24].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
            echo[24..40].copy_from_slice(&ll.octets());
            echo[IPV6_HEADER] = 128; // Echo Request
            let mut sum = [0u8; 40 + 8];
            sum[..16].copy_from_slice(&echo[8..24]);
            sum[16..32].copy_from_slice(&echo[24..40]);
            sum[32..36].copy_from_slice(&8u32.to_be_bytes());
            sum[39] = 58;
            sum[40..].copy_from_slice(&echo[IPV6_HEADER..]);
            let csum = checksum(&sum);
            echo[IPV6_HEADER + 2..IPV6_HEADER + 4].copy_from_slice(&csum.to_be_bytes());
            input_frame(&mut ll_net, &mut ll_ep, 1, &echo, ll.into(), false, &mut Sample(0)).unwrap();
            assert_eq!(ll_net.host.icmp_output_pending(), 1);
            let (mut backend, mut icmp_buf) = (super::pmtu_tests::Backend::default(), vec![0u8; IPV6_DATAGRAM + MTU]);
            assert!(ll_net.icmp_output(1, &mut icmp_buf, &mut backend).unwrap());
            assert_eq!((ll_net.host.icmp_output_pending(), backend.frames.len()), (0, 1));
            let rep = ntcp_ip6::parse(&backend.frames[0]).unwrap();
            assert_eq!((rep.protocol, rep.payload[0]), (58, 129));
        }

        #[test]
        fn ipv4_subnet_registration_suppresses_broadcast_icmp_and_uses_receive_processed() {
            let local = Ipv4Addr::new(192, 0, 2, 2);
            let cfg = EndpointConfig { ipv4_options_enabled: true, ..Default::default() };
            let (mut ep, mut net) = open_v4(&cfg, 9, local);
            net.set_ipv4_subnet(checked_interface_subnet(local, Ipv4Addr::new(192, 0, 2, 1), 0xffff_ff00).unwrap()).unwrap();

            let make_evil = |src: Ipv4Addr| -> Vec<u8> {
                let mut pkt = [0u8; 40];
                pkt[20..40].fill(0x5a);
                let len = build_ipv4(&mut pkt, IpMetadata { source: src.into(), destination: local.into() }, 20, 64, 0, 0).unwrap();
                pkt[6] |= 0x80;
                reseal(&mut pkt);
                pkt[..len].to_vec()
            };
            let make_ts_overflow = |src: Ipv4Addr| -> Vec<u8> {
                let mut pkt = [0u8; 52];
                pkt[20..40].fill(0x5a);
                let mut len = build_ipv4(&mut pkt, IpMetadata { source: src.into(), destination: local.into() }, 20, 64, 0, 0).unwrap();
                let raw = [1u8, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1, 0, 0];
                pkt.copy_within(20..len, 20 + raw.len());
                pkt[20..20 + raw.len()].copy_from_slice(&raw);
                pkt[0] += (raw.len() / 4) as u8;
                len += raw.len();
                pkt[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                reseal(&mut pkt);
                pkt[..len].to_vec()
            };
            let make_echo = |src: Ipv4Addr| -> Vec<u8> {
                let mut pkt = vec![0u8; 28];
                pkt[0] = 0x45;
                pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
                pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
                pkt[8] = 64;
                pkt[9] = 1;
                pkt[12..16].copy_from_slice(&src.octets());
                pkt[16..20].copy_from_slice(&local.octets());
                pkt[20] = 8; // Echo Request
                let csum = checksum(&pkt[20..]);
                pkt[22..24].copy_from_slice(&csum.to_be_bytes());
                reseal(&mut pkt);
                pkt
            };

            // Directed broadcast & subnet-zero sources are suppressed on the registered /24 subnet.
            for bad_src in [Ipv4Addr::new(192, 0, 2, 255), Ipv4Addr::new(192, 0, 2, 0)] {
                for pkt in [make_evil(bad_src), make_ts_overflow(bad_src), make_echo(bad_src)] {
                    input_frame(&mut net, &mut ep, 1_000_000, &pkt, local.into(), true, &mut Sample(1)).unwrap();
                }
            }
            assert_eq!(net.host.icmp_output_pending(), 0);

            // Unicast peer receives ICMPv4 Parameter Problem for both evil bit and TS overflow (via receive_processed) plus Echo Reply.
            let peer = Ipv4Addr::new(192, 0, 2, 1);
            let mut icmp_buf = vec![0u8; IPV4_DATAGRAM + MTU];
            for (idx, (pkt, exp_type, exp_ptr)) in [
                (make_evil(peer), 12u8, Some(6u8)),
                (make_ts_overflow(peer), 12u8, Some(25u8)),
                (make_echo(peer), 0u8, None),
            ].into_iter().enumerate() {
                let t = (3 + idx as u64 * 2) * 1_000_000;
                input_frame(&mut net, &mut ep, t, &pkt, local.into(), true, &mut Sample(1)).unwrap();
                assert_eq!(net.host.icmp_output_pending(), 1);
                let mut backend = super::pmtu_tests::Backend::default();
                assert!(net.icmp_output(t, &mut icmp_buf, &mut backend).unwrap());
                assert_eq!((net.host.icmp_output_pending(), backend.frames.len()), (0, 1));
                let parsed = ntcp_ip::parse(&backend.frames[0], false).unwrap();
                assert_eq!((parsed.protocol, parsed.ip.destination, parsed.payload[0]), (1, IpAddr::V4(peer), exp_type));
                if let Some(ptr) = exp_ptr {
                    assert_eq!((parsed.payload[1], parsed.payload[4]), (0, ptr));
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> { linux::run() }

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> { Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "tun_echo requires Linux /dev/net/tun")) }
