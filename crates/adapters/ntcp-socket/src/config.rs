// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const MAX_FILE_BYTES: usize = 64 * 1024;
pub(crate) const MSS: u16 = 1460;
pub(crate) const DEFAULT_CONNECTIONS: usize = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Backend {
    #[default]
    Tun,
    AfPacket,
}

#[derive(Clone, Debug)]
pub struct SocketConfig {
    pub tcp: ntcp::EndpointConfig,
    pub socket: SocketPolicy,
    pub fast_open_cookie_policy: ntcp::FastOpenCookiePolicy,
    pub fast_open_managed_keys: Option<bool>,
    pub fast_open_cookie_lifetime: ntcp::FastOpenCookieLifetime,
    pub fast_open_key_lease: Option<ntcp::FastOpenKeyLease>,
    pub fast_open_key_boot_id: Option<ntcp_clock::BootId>,
    #[cfg(feature = "tfo-linux-cookie")]
    pub fast_open_keys: Vec<ConfiguredFastOpenKey>,
    pub io: IoConfig,
    pub routes: Vec<(IpAddr, ntcp::RoutePolicy)>,
    pub control: Option<ntcp_path_control::ControlConfig>,
    pub segment_routes: Vec<SegmentRoute>,
    pub ports: Vec<PortConfig>,
}

#[cfg(feature = "tfo-linux-cookie")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredFastOpenKey {
    pub key: ntcp::LinuxSipHash24Key,
    pub lease: ntcp::FastOpenKeyLease,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortConfig {
    pub name: String,
    pub interface: String,
    pub address: IpAddr,
    pub prefix: Option<u8>,
    pub next_hop_mac: Option<[u8; 6]>,
    pub gateways: Vec<(ntcp_host::path::IpPrefix, IpAddr)>,
    pub neighbors: Vec<(IpAddr, [u8; 6])>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentRoute {
    pub destination: ntcp_host::path::IpPrefix,
    pub segments: Vec<Ipv6Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketPolicy {
    pub notsent_lowat: u32,
    pub fast_open_client_enabled: bool,
    pub fast_open_client_policy: ntcp::FastOpenClientPolicy,
}

impl Default for SocketPolicy {
    fn default() -> Self {
        Self {
            notsent_lowat: u32::MAX,
            fast_open_client_enabled: true,
            fast_open_client_policy: ntcp::FastOpenClientPolicy::RequireCookie,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoConfig {
    pub backend: Backend,
    pub interface: String,
    pub address: IpAddr,
    pub prefix: Option<u8>,
    pub next_hop_mac: Option<[u8; 6]>,
    pub gateways: Vec<(ntcp_host::path::IpPrefix, IpAddr)>,
    pub neighbors: Vec<(IpAddr, [u8; 6])>,
    pub output_reservation_timeout_ms: u32,
    pub egress_capacity: usize,
    pub gso: Option<ntcp::GsoLimits>,
    pub receive_aggregation: bool,
}

impl IoConfig {
    pub(crate) fn resolves(&self) -> bool {
        self.backend == Backend::AfPacket && self.next_hop_mac.is_none()
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid socket configuration")
}

fn no_memory_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "tcp.mem is missing: it limits buffer memory and has no default. Write tcp.mem=LOW PRESSURE LIMIT, in octets. \
         With LOW = 9437184 + C * (2 * R + 3 * S + 131072), PRESSURE = LOW / 3 * 4 and LIMIT = LOW * 2 all connections \
         can have full buffers. C is tcp.max_connections (512 if not set), R and S are the largest sizes in tcp.rmem and \
         tcp.wmem (32 MiB and 4 MiB), and the first 9 MiB are for ntcp's own packets and chunks. A smaller limit is allowed: writes then wait and new connections can be refused, but no \
         data is lost",
    )
}

impl SocketConfig {
    /// `buffer_bytes` is the limit for buffer memory, `tcp.max_buffer_bytes`. It has no default.
    pub fn new(interface: impl Into<String>, address: impl Into<IpAddr>, buffer_bytes: usize) -> Self {
        let address = address.into();
        let mut tcp = ntcp::EndpointConfig {
            max_connections: DEFAULT_CONNECTIONS,
            max_listeners: DEFAULT_CONNECTIONS,
            max_control_packets: DEFAULT_CONNECTIONS,
            max_buffer_bytes: buffer_bytes,
            reuse_time_wait: true,
            syn_cookies: ntcp::SynCookies::Overflow,
            ..ntcp::EndpointConfig::default()
        };
        let c = &mut tcp.connection;
        c.receive_capacity = crate::runtime::BYTES;
        c.send_capacity = crate::runtime::BYTES;
        c.receive_capacity_max = 32 << 20;
        c.send_capacity_max = 4 << 20;
        c.mss = MSS;
        c.send_ip_payload_limit = if address.is_ipv4() { 1480 } else { 1460 };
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
        Self {
            tcp,
            socket: SocketPolicy::default(),
            fast_open_cookie_policy: ntcp::FastOpenCookiePolicy::default(),
            fast_open_managed_keys: None,
            fast_open_cookie_lifetime: Default::default(),
            fast_open_key_lease: None,
            fast_open_key_boot_id: None,
            #[cfg(feature = "tfo-linux-cookie")]
            fast_open_keys: Vec::new(),
            routes: Vec::new(),
            control: None,
            segment_routes: Vec::new(),
            ports: Vec::new(),
            io: IoConfig {
                backend: Backend::Tun,
                interface: interface.into(),
                address,
                prefix: None,
                next_hop_mac: None,
                gateways: Vec::new(),
                neighbors: Vec::new(),
                output_reservation_timeout_ms: 1000,
                egress_capacity: crate::runtime::BUDGET,
                gso: None,
                receive_aggregation: false,
            },
        }
    }

    pub(crate) fn fast_open_keys_managed(&self) -> io::Result<bool> {
        let generated = matches!(self.fast_open_cookie_policy, ntcp::FastOpenCookiePolicy::HmacSha256);
        let managed = self.fast_open_managed_keys.unwrap_or(generated);
        if (managed && self.fast_open_key_lease.is_some())
            || (!managed && !generated && self.fast_open_key_lease.is_none())
        {
            return Err(invalid());
        }
        Ok(managed)
    }

    fn leased(&self) -> bool {
        #[cfg(feature = "tfo-linux-cookie")]
        if !self.fast_open_keys.is_empty() { return true; }
        self.fast_open_key_lease.is_some()
    }

    fn validate_fast_open_leases(&self) -> io::Result<()> {
        if !self.leased() {
            return if self.fast_open_key_boot_id.is_some() { Err(invalid()) } else { Ok(()) };
        }
        let failed = |e: ntcp_clock::TransportError| io::Error::other(format!("Fast Open key lease: {e}"));
        let mut clock = ntcp_clock::TransportClock::new().map_err(failed)?;
        let now = clock.sample().map_err(failed)?.ticks;
        self.check_fast_open_leases(clock.characterization().boot_id, now)
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#section-3
    //= reason=Actual IPv4/IPv6 endpoints repeatedly reuse credentials before expiry, reject expired SYN data at admission and complete ordinary TCP byte delivery with fresh-cookie learning or no-cookie fallback. HMAC keeps current/previous epochs; LinuxSipHash24 keeps raw bytes under finite key leases. Raw epoch-independent codec vectors are not server acceptance evidence. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# 5. The rest of the connection proceeds like a normal TCP connection. The
    //# client can repeat many Fast Open operations once it acquires a cookie
    //# (until the cookie is expired by the server).
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
    //= reason=Endpoint admission enforces finite HMAC current/previous epochs and LinuxSipHash24 key leases with absolute issue/accept deadlines, including delayed service, retiring keys and same-key no-renewal through the endpoint-owned identity registry across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux validation intentionally ignores epoch, including u64::MAX, to preserve wire bytes; that raw codec result is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# 5. The cookie expires after a certain amount of time. The reason for
    //# cookie expiration is detailed in the "Security Considerations" section
    //# (Section 5). This can be done by either periodically changing the server
    //# key used to generate cookies or including a timestamp when generating
    //# the cookie.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.1.2
    //= reason=Passive admission authenticates both address families using current/retiring bounded key contexts consulting one endpoint-owned identity/deadline registry, finite HMAC epochs and LinuxSipHash24 leases. Traffic tests reject expired and invalid credentials exactly at deadlines and complete fallback; raw Linux epoch-independent codec validation alone is not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# - IsCookieValid(IP_Address, Cookie): checks if the cookie is valid,
    //# i.e., it has not expired and the cookie authenticates the client IP
    //# address.
    //= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
    //= reason=Repeated Fast Open, manual key revocation, finite HMAC epochs and LinuxSipHash24 key leases are exercised through actual endpoints in both IP families. Admission checks issue/accept deadlines without timer service; expired and invalid credentials complete ordinary TCP, fresh keys teach usable replacements, and same-key reinstalls cannot renew expired leases in the endpoint authority across arbitrary key cycles, policy clearing, listener generations, cross-listener reuse and native pre-listen staging. Raw Linux epoch-independent codec tests are not server acceptance. External raw keys are accepted only with their original lease in CLOCK_BOOTTIME microseconds of the boot socket.fast_open_key_boot_id names: another boot's lease, an expired lease or an external key without one is refused at configuration, a restarted process reinstalling the same key keeps the original deadlines, and setsockopt(TCP_FASTOPEN_KEY) selects only a configured key under its lease. HMAC keys are per-process secrets whose epochs derive from transport time.
    //# Once the client obtains the cookie from the target server, it can
    //# perform subsequent TFO connections until the cookie is expired by the
    //# server.
    pub(crate) fn check_fast_open_leases(&self, boot_id: ntcp_clock::BootId, now: u64) -> io::Result<()> {
        if self.fast_open_key_boot_id != Some(boot_id) {
            return Err(invalid());
        }
        let tb = self.tcp.connection.timebase;
        if let Some(lease) = self.fast_open_key_lease
            && (now >= lease.accept_until || lease.validate(now, tb).is_err())
        {
            return Err(invalid());
        }
        #[cfg(feature = "tfo-linux-cookie")]
        for (i, cfg) in self.fast_open_keys.iter().enumerate() {
            let primary = matches!(&self.fast_open_cookie_policy, ntcp::FastOpenCookiePolicy::LinuxSipHash24(k) if *k == cfg.key);
            if primary
                || self.fast_open_keys[..i].iter().any(|o| o.key == cfg.key)
                || now >= cfg.lease.accept_until
                || cfg.lease.validate(cfg.lease.not_before, tb).is_err()
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> io::Result<()> {
        self.fast_open_keys_managed()?;
        self.validate_fast_open_leases()?;
        if (self.io.receive_aggregation && self.io.backend != Backend::AfPacket)
            || self.io.gso.is_some_and(|l| {
                l.max_bytes == 0 || l.max_bytes > u32::MAX as usize / 2
                    || l.max_segments < 2 || l.max_segments > l.max_bytes
                    || l.max_bytes.checked_mul(self.io.egress_capacity).is_none()
            })
            || self.io.egress_capacity == 0
            || self.io.egress_capacity.checked_mul(65535 + 14).is_none()
            || self.io.output_reservation_timeout_ms == 0
            || !valid_port_config(self.io.backend, &self.io.interface, self.io.address, self.io.prefix, self.io.next_hop_mac, &self.io.gateways, &self.io.neighbors)
            || (!self.segment_routes.is_empty() && self.io.resolves())
        {
            return Err(invalid());
        }
        for (i, port) in self.ports.iter().enumerate() {
            let dup = |iface: &str, addr: IpAddr| {
                iface == port.interface || (addr == port.address && crate::ip::global_unicast(port.address))
            };
            if !valid_name(&port.name)
                || !valid_port_config(self.io.backend, &port.interface, port.address, port.prefix, port.next_hop_mac, &port.gateways, &port.neighbors)
                || port.address.is_ipv4() != self.io.address.is_ipv4()
                || dup(&self.io.interface, self.io.address)
                || self.ports[..i].iter().any(|o| o.name == port.name || dup(&o.interface, o.address))
            {
                return Err(invalid());
            }
        }
        let mut route_defaults = self.tcp.connection.clone();
        let bound = (u32::from(route_defaults.send_ip_payload_limit) + crate::ip::header_len(self.io.address) as u32).min(65535);
        route_defaults.pmtud.get_or_insert(ntcp::PmtudConfig::new(bound));
        if self.routes.len() > self.tcp.max_route_policies {
            return Err(invalid());
        }
        for (i, (dst, policy)) in self.routes.iter().enumerate() {
            if !crate::ip::global_unicast(*dst)
                || dst.is_ipv4() != self.io.address.is_ipv4()
                || self.routes[..i].iter().any(|(o, _)| o == dst)
            {
                return Err(invalid());
            }
            policy.validate(&route_defaults, self.io.address.is_ipv4()).map_err(|_| invalid())?;
        }
        for (i, r) in self.segment_routes.iter().enumerate() {
            if !self.io.address.is_ipv6()
                || ntcp_host::path::check_segment_route(r.destination, &r.segments).is_err()
                || self.segment_routes[..i].iter().any(|o| o.destination == r.destination)
            {
                return Err(invalid());
            }
        }
        if let Some(ctl) = &self.control
            && (!ctl.socket.is_absolute() || ctl.allow_uids.len() > ntcp_path_control::server::MAX_ALLOWED_UIDS)
        {
            return Err(invalid());
        }
        self.tcp.validate().map_err(|_| invalid())?;
        let c = &self.tcp.connection;
        c.validate(self.io.address.is_ipv4()).map_err(|_| invalid())?;
        if self.tcp.ipv4_options_enabled
            || c.timebase.units_per_second != 1_000_000
            || c.send_ip_payload_limit > 65515
            || c.keepalive.is_some_and(|k| {
                k.send_garbage || k.idle_us % 1_000_000 != 0 || k.interval_us % 1_000_000 != 0
                    || !(1..=32767).contains(&(k.idle_us / 1_000_000))
                    || !(1..=32767).contains(&(k.interval_us / 1_000_000))
                    || !(2..=127).contains(&k.probes)
            })
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// `tcp.mem=LOW PRESSURE LIMIT` sets the limit for buffer memory and its two thresholds, in octets, not in pages as
    /// on Linux. [`ntcp::EndpointConfig::max_buffer_bytes`] says what counts and how to choose it. Before the first
    /// socket the runtime takes buffers of its own, which count from then on, also against the thresholds:
    /// - `io.egress_capacity` packets to send and as many received ones, each as large as the port allows
    /// - three buffers for whole datagrams at startup and room for fragments, which take storage as they arrive
    /// - the empty ICMP queue, an ICMP message and its frame. Replies count while queued, as does the table
    ///   for rate limiting once allocated.
    ///
    /// With the default of 32 packets each way these take 0.1 MB for frames of 1,514 octets and 4.9 MB for the
    /// largest, of 65,549. The runtime also counts these stores from the start:
    /// - the maximum the transmit source keeps for reuse (1 MiB on the heap, 4 MiB on DPDK, none on iavf and mlx5)
    /// - 65,549 octets for copies between the stack and the program or for a received frame
    /// - 65,536 octets for the private pipe used by `splice`
    ///
    /// The first socket is refused if the limit cannot cover all these stores and one connection. The message on
    /// stderr gives the minimum.
    pub fn parse(text: &str) -> io::Result<Self> {
        if text.len() > MAX_FILE_BYTES {
            return Err(invalid());
        }
        let mut config = Self::new("", Ipv4Addr::UNSPECIFIED, 0);
        let (mut cookie_mode, mut cookie_key) = ("hmac-sha256", None);
        let (mut gso_bytes, mut gso_segments) = (None, None);
        let (mut pacing_enabled, mut pacing, mut tuned) = (false, ntcp::PacingConfig::default(), false);
        let (mut control_uids, mut seen) = (None, BTreeSet::new());
        let mut ports: Vec<(&str, PortFields)> = Vec::new();
        #[cfg(feature = "tfo-linux-cookie")]
        let mut keys: Vec<(&str, KeyFields)> = Vec::new();

        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            let (key, value) = (key.trim(), value.trim());
            if !seen.insert(key) || value.is_empty() {
                return Err(invalid());
            }
            if let Some(prefix) = key.strip_prefix("ipv6.srh.") {
                let segments = value.split(',').map(|s| s.trim().parse::<Ipv6Addr>().map_err(|_| invalid())).collect::<io::Result<Vec<_>>>()?;
                config.segment_routes.push(SegmentRoute { destination: prefix.parse().map_err(|_| invalid())?, segments });
                continue;
            }
            #[cfg(feature = "tfo-linux-cookie")]
            if let Some(rest) = key.strip_prefix("socket.fast_open_key.") {
                let (name, field) = rest.split_once('.').map_or((rest, None), |(n, f)| (n, Some(f)));
                if !valid_name(name) { return Err(invalid()); }
                let idx = entry_idx(&mut keys, name);
                match field {
                    None => keys[idx].1.key = Some(raw_key(value)?),
                    Some("not_before_us") => keys[idx].1.lease.not_before = number(value)?,
                    Some("issue_until_us") => keys[idx].1.lease.issue_until = number(value)?,
                    Some("accept_until_us") => keys[idx].1.lease.accept_until = number(value)?,
                    _ => return Err(invalid()),
                }
                continue;
            }
            if let Some(rest) = key.strip_prefix("port.") {
                let (name, field) = rest.split_once('.').ok_or_else(invalid)?;
                if !valid_name(name) { return Err(invalid()); }
                let idx = entry_idx(&mut ports, name);
                if !parse_port_field(field, value, &mut ports[idx].1)? { return Err(invalid()); }
                continue;
            }
            if let Some(route) = key.strip_prefix("route.") {
                let (addr_s, field) = route.rsplit_once('.').ok_or_else(invalid)?;
                let addr: IpAddr = addr_s.parse().map_err(|_| invalid())?;
                let idx = match config.routes.iter().position(|(ip, _)| *ip == addr) {
                    Some(i) => i,
                    None => {
                        if config.routes.len() == config.tcp.max_route_policies { return Err(invalid()); }
                        config.routes.push((addr, ntcp::RoutePolicy::default()));
                        config.routes.len() - 1
                    }
                };
                let p = &mut config.routes[idx].1;
                match field {
                    "mtu" => p.mtu = Some(number(value)?),
                    "advertised_mss" => p.advertised_mss = Some(number(value)?),
                    "initial_mtu" => p.initial_mtu = Some(number(value)?),
                    "initial_search_low" => p.initial_search_low = Some(number(value)?),
                    "initial_search_high" => p.initial_search_high = Some(number(value)?),
                    _ => return Err(invalid()),
                }
                continue;
            }
            match key {
                "socket.fast_open_client_enabled" => config.socket.fast_open_client_enabled = parse_bool(value)?,
                "socket.fast_open_client_policy" => config.socket.fast_open_client_policy = match value {
                    "require-cookie" => ntcp::FastOpenClientPolicy::RequireCookie,
                    "application-protected" => ntcp::FastOpenClientPolicy::ApplicationProtected,
                    _ => return Err(invalid()),
                },
                "socket.fast_open_cookie" => cookie_mode = value,
                "socket.fast_open_managed_keys" => config.fast_open_managed_keys = Some(parse_bool(value)?),
                "socket.fast_open_cookie_lifetime_us" => config.fast_open_cookie_lifetime = ntcp::FastOpenCookieLifetime::from_micros(number(value)?).map_err(|_| invalid())?,
                "socket.fast_open_key_not_before_us" | "socket.fast_open_key_issue_until_us" | "socket.fast_open_key_accept_until_us" => {
                    let lease = config.fast_open_key_lease.get_or_insert(EMPTY_LEASE);
                    match key {
                        "socket.fast_open_key_not_before_us" => lease.not_before = number(value)?,
                        "socket.fast_open_key_issue_until_us" => lease.issue_until = number(value)?,
                        _ => lease.accept_until = number(value)?,
                    }
                }
                "socket.fast_open_key_boot_id" => config.fast_open_key_boot_id = Some(ntcp_clock::BootId::parse(value).ok_or_else(invalid)?),
                "socket.fast_open_key" => cookie_key = Some(value),
                "socket.notsent_lowat" => config.socket.notsent_lowat = number(value)?,
                "io.backend" => config.io.backend = match value { "tun" => Backend::Tun, "af-packet" => Backend::AfPacket, _ => return Err(invalid()) },
                "io.egress_capacity" => config.io.egress_capacity = number(value)?,
                "io.receive_aggregation" => config.io.receive_aggregation = parse_bool(value)?,
                "io.gso_max_bytes" => gso_bytes = Some(number(value)?),
                "io.gso_max_segments" => gso_segments = Some(number(value)?),
                "io.output_reservation_timeout_ms" => config.io.output_reservation_timeout_ms = number(value)?,
                _ if key.starts_with("io.") => {
                    let mut fields = PortFields {
                        interface: Some(std::mem::take(&mut config.io.interface)),
                        address: Some(config.io.address),
                        prefix: config.io.prefix,
                        next_hop_mac: config.io.next_hop_mac,
                        gateways: std::mem::take(&mut config.io.gateways),
                        neighbors: std::mem::take(&mut config.io.neighbors),
                    };
                    let ok = parse_port_field(&key[3..], value, &mut fields)?;
                    config.io.interface = fields.interface.unwrap_or_default();
                    config.io.address = fields.address.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    (config.io.prefix, config.io.next_hop_mac) = (fields.prefix, fields.next_hop_mac);
                    (config.io.gateways, config.io.neighbors) = (fields.gateways, fields.neighbors);
                    if !ok { return Err(invalid()); }
                }
                "tcp.max_connections" => config.tcp.max_connections = number(value)?,
                "tcp.max_listeners" => config.tcp.max_listeners = number(value)?,
                "tcp.wmem" => config.tcp.connection.set_send_buffer(buffer_sizes(value)?).map_err(|_| invalid())?,
                "tcp.rmem" => config.tcp.connection.set_receive_buffer(buffer_sizes(value)?).map_err(|_| invalid())?,
                "tcp.mem" => {
                    let [low, pressure, high] = triple(value)?;
                    (config.tcp.max_buffer_bytes, config.tcp.buffer_pressure_bytes, config.tcp.buffer_low_bytes) = (high, Some(pressure), Some(low));
                }
                "tcp.timer_wheel" => config.tcp.timer_wheel = timer_wheel(value)?,
                "tcp.advertised_mss" => config.tcp.connection.advertised_mss = Some(number(value)?),
                "tcp.congestion" => config.tcp.connection.congestion_algorithm = match value {
                    "reno" => ntcp::CongestionAlgorithm::Reno,
                    "cubic" => ntcp::CongestionAlgorithm::Cubic,
                    _ => return Err(invalid()),
                },
                "tcp.cubic_hystart" => config.tcp.connection.cubic_hystart = parse_bool(value)?,
                "tcp.cubic_fast_convergence" => config.tcp.connection.cubic_fast_convergence = parse_bool(value)?,
                "tcp.recovery" => config.tcp.connection.recovery_algorithm = match value {
                    "reno" => ntcp::RecoveryAlgorithm::Reno,
                    "newreno" => ntcp::RecoveryAlgorithm::NewReno,
                    _ => return Err(invalid()),
                },
                "tcp.initial_window" => config.tcp.connection.initial_window = match value {
                    "rfc5681" => ntcp::InitialWindow::Rfc5681,
                    "iw10" => ntcp::InitialWindow::Iw10,
                    _ => return Err(invalid()),
                },
                "tcp.sack" => config.tcp.connection.sack = parse_bool(value)?,
                "tcp.rack" => config.tcp.connection.rack = parse_bool(value)?,
                "tcp.tlp" => config.tcp.connection.tlp = parse_bool(value)?,
                "tcp.prr" => config.tcp.connection.prr = parse_bool(value)?,
                "tcp.timestamps" => config.tcp.connection.timestamps = parse_bool(value)?,
                "tcp.adaptive_ack" => config.tcp.connection.adaptive_ack = parse_bool(value)?,
                "tcp.delayed_ack_us" => config.tcp.connection.delayed_ack_us = number(value)?,
                "tcp.ecn" => {
                    let (ecn, initiate, accecn) = match value {
                        "off" => (false, false, false),
                        "passive" => (true, false, false),
                        "active" => (true, true, false),
                        "accecn" => (true, true, true),
                        "accecn-passive" => (true, false, true),
                        _ => return Err(invalid()),
                    };
                    config.tcp.connection.ecn = ecn;
                    config.tcp.connection.ecn_initiate = initiate;
                    config.tcp.connection.accecn = accecn;
                }
                "tcp.abe" => config.tcp.connection.abe = parse_bool(value)?,
                "tcp.frto" => config.tcp.connection.frto = parse_bool(value)?,
                "tcp.dsack_undo" => config.tcp.connection.dsack_undo = parse_bool(value)?,
                "tcp.ratelimited_increase" => config.tcp.connection.ratelimited_increase = parse_bool(value)?,
                "tcp.rto_min_us" => config.tcp.connection.rto_min_us = number(value)?,
                "tcp.time_wait_us" => config.tcp.connection.time_wait_us = number(value)?,
                "tcp.reuse_time_wait" => config.tcp.reuse_time_wait = parse_bool(value)?,
                "tcp.syn_cookies" => config.tcp.syn_cookies = match value {
                    "off" => ntcp::SynCookies::Off,
                    "overflow" => ntcp::SynCookies::Overflow,
                    "always" => ntcp::SynCookies::Always,
                    _ => return Err(invalid()),
                },
                "tcp.hop_limit" => config.tcp.hop_limit = number(value)?,
                "tcp.pacing" => pacing_enabled = parse_bool(value)?,
                "tcp.pacing_gain_percent" => { pacing.rate_gain_percent = number(value)?; tuned = true; }
                "tcp.pacing_max_bytes_per_second" => { pacing.max_bytes_per_second = Some(number(value)?); tuned = true; }
                "tcp.pacing_initial_window_burst" => { pacing.initial_window_burst = parse_bool(value)?; tuned = true; }
                "tcp.pacing_burst_segments" => { pacing.max_burst_segments = number(value)?; tuned = true; }
                "control.socket" => config.control = Some(ntcp_path_control::ControlConfig { socket: value.into(), allow_uids: Vec::new() }),
                "control.allow_uids" => control_uids = Some(ntcp_path_control::ControlConfig::parse_uids(value).map_err(|_| invalid())?),
                _ => return Err(invalid()),
            }
        }
        if !seen.contains("tcp.mem") { return Err(no_memory_limit()); }
        config.fast_open_cookie_policy = match (cookie_mode, cookie_key) {
            ("hmac-sha256", None) => ntcp::FastOpenCookiePolicy::HmacSha256,
            #[cfg(feature = "tfo-linux-cookie")]
            ("linux-siphash24", Some(key)) => ntcp::FastOpenCookiePolicy::LinuxSipHash24(raw_key(key)?),
            _ => return Err(invalid()),
        };
        if tuned && !pacing_enabled { return Err(invalid()); }
        config.io.gso = match (gso_bytes, gso_segments) {
            (None, None) => None,
            (Some(max_bytes), Some(max_segments)) => Some(ntcp::GsoLimits { max_bytes, max_segments }),
            _ => return Err(invalid()),
        };
        config.tcp.connection.pacing = pacing_enabled.then_some(pacing);
        config.ports.try_reserve_exact(ports.len()).map_err(|_| invalid())?;
        for (name, p) in ports {
            config.ports.push(PortConfig {
                name: name.into(),
                interface: p.interface.ok_or_else(invalid)?,
                address: p.address.ok_or_else(invalid)?,
                prefix: p.prefix,
                next_hop_mac: p.next_hop_mac,
                gateways: p.gateways,
                neighbors: p.neighbors,
            });
        }
        #[cfg(feature = "tfo-linux-cookie")]
        for (_, f) in keys {
            config.fast_open_keys.push(ConfiguredFastOpenKey { key: f.key.ok_or_else(invalid)?, lease: f.lease });
        }
        match (&mut config.control, control_uids) {
            (Some(ctl), Some(uids)) => ctl.allow_uids = uids,
            (None, Some(_)) => return Err(invalid()),
            _ => {}
        }
        config.tcp.connection.send_ip_payload_limit = if config.io.address.is_ipv4() { 1480 } else { 1460 };
        config.validate()?;
        Ok(config)
    }

    pub fn from_file(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path)?;
        if !file.metadata()?.is_file() { return Err(invalid()); }
        let mut bytes = Vec::new();
        file.take((MAX_FILE_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_BYTES { return Err(invalid()); }
        Self::parse(std::str::from_utf8(&bytes).map_err(|_| invalid())?)
    }
}

const EMPTY_LEASE: ntcp::FastOpenKeyLease = ntcp::FastOpenKeyLease { not_before: 0, issue_until: 0, accept_until: 0, units_per_second: 1_000_000 };

#[cfg(feature = "tfo-linux-cookie")]
struct KeyFields { key: Option<ntcp::LinuxSipHash24Key>, lease: ntcp::FastOpenKeyLease }
#[cfg(feature = "tfo-linux-cookie")]
impl Default for KeyFields {
    fn default() -> Self { Self { key: None, lease: EMPTY_LEASE } }
}

#[cfg(feature = "tfo-linux-cookie")]
fn raw_key(text: &str) -> io::Result<ntcp::LinuxSipHash24Key> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(invalid()); }
    let mut bytes = [0; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(ntcp::LinuxSipHash24Key::new(bytes))
}

#[derive(Default)]
struct PortFields {
    interface: Option<String>,
    address: Option<IpAddr>,
    prefix: Option<u8>,
    next_hop_mac: Option<[u8; 6]>,
    gateways: Vec<(ntcp_host::path::IpPrefix, IpAddr)>,
    neighbors: Vec<(IpAddr, [u8; 6])>,
}

fn entry_idx<'a, T: Default>(list: &mut Vec<(&'a str, T)>, name: &'a str) -> usize {
    list.iter().position(|(n, _)| *n == name).unwrap_or_else(|| { list.push((name, T::default())); list.len() - 1 })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_bool(value: &str) -> io::Result<bool> {
    match value { "true" => Ok(true), "false" => Ok(false), _ => Err(invalid()) }
}

fn parse_port_field(field: &str, value: &str, port: &mut PortFields) -> io::Result<bool> {
    match field {
        "interface" => port.interface = Some(value.into()),
        "address" => port.address = Some(value.parse().map_err(|_| invalid())?),
        "prefix" => port.prefix = Some(number(value)?),
        "next_hop_mac" => port.next_hop_mac = Some(mac(value)?),
        _ if field.starts_with("neighbor.") => port.neighbors.push((field[9..].parse().map_err(|_| invalid())?, mac(value)?)),
        _ if field.starts_with("gateway.") => port.gateways.push((field[8..].parse().map_err(|_| invalid())?, value.parse().map_err(|_| invalid())?)),
        _ => return Ok(false),
    }
    Ok(true)
}

fn valid_port_config(
    backend: Backend,
    interface: &str,
    own: IpAddr,
    prefix: Option<u8>,
    next_hop_mac: Option<[u8; 6]>,
    gateways: &[(ntcp_host::path::IpPrefix, IpAddr)],
    neighbors: &[(IpAddr, [u8; 6])],
) -> bool {
    let basic = !interface.is_empty()
        && interface.len() < libc::IFNAMSIZ
        && !interface.bytes().any(|b| b == 0 || b.is_ascii_whitespace() || matches!(b, b'/' | b':' | b'"' | b'\'' | b'\\'))
        && !matches!(interface, "." | "..")
        && crate::ip::unicast(own)
        && prefix.is_none_or(|p| crate::ip::network(own, p).is_some())
        && match (backend, next_hop_mac) {
            (Backend::Tun, None) | (Backend::AfPacket, None) => true,
            (Backend::AfPacket, Some(m)) => m != [0; 6] && m[0] & 1 == 0,
            _ => false,
        };
    let resolves = backend == Backend::AfPacket && next_hop_mac.is_none();
    if !basic || (resolves && prefix.is_none()) || (!gateways.is_empty() && !resolves) || (!neighbors.is_empty() && !(resolves && own.is_ipv4())) {
        return false;
    }
    for (j, &(addr, m)) in neighbors.iter().enumerate() {
        let on_link = prefix.is_some_and(|p| crate::ip::network(addr, p) == crate::ip::network(own, p));
        if !crate::ip::unicast(addr) || !addr.is_ipv4() || !on_link || addr == own
            || crate::ip::network_or_broadcast(addr, prefix.unwrap_or(32))
            || m == [0; 6] || m[0] & 1 != 0 || neighbors[..j].iter().any(|(o, _)| *o == addr)
        {
            return false;
        }
    }
    for (j, &(dst, nh)) in gateways.iter().enumerate() {
        let on_link = crate::ip::link_local(nh) || prefix.is_some_and(|p| crate::ip::global_unicast(nh) && crate::ip::network(nh, p) == crate::ip::network(own, p));
        if dst.network().is_ipv4() != own.is_ipv4() || nh.is_ipv4() != own.is_ipv4() || !on_link || nh == own
            || gateways[..j].iter().any(|(o, _)| *o == dst)
            || (nh.is_ipv4() && !neighbors.iter().any(|(a, _)| *a == nh))
        {
            return false;
        }
    }
    true
}

fn mac(value: &str) -> io::Result<[u8; 6]> {
    let mut out = [0; 6];
    let fields: Vec<_> = value.split(':').collect();
    if fields.len() != 6 { return Err(invalid()); }
    for (b, f) in out.iter_mut().zip(fields) {
        if f.len() != 2 || !f.bytes().all(|c| c.is_ascii_hexdigit()) { return Err(invalid()); }
        *b = u8::from_str_radix(f, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

fn triple(value: &str) -> io::Result<[usize; 3]> {
    let mut it = value.split_ascii_whitespace();
    let out = [number(it.next().ok_or_else(invalid)?)?, number(it.next().ok_or_else(invalid)?)?, number(it.next().ok_or_else(invalid)?)?];
    if it.next().is_some() { return Err(invalid()); }
    Ok(out)
}

fn buffer_sizes(value: &str) -> io::Result<ntcp::BufferSizes> {
    let [min, initial, max] = triple(value)?;
    Ok(ntcp::BufferSizes { min, initial, max })
}

fn timer_wheel(value: &str) -> io::Result<ntcp::TimerWheel> {
    Ok(match value {
        "datacenter" => ntcp::TimerWheel::Datacenter,
        "internet" => ntcp::TimerWheel::Internet,
        _ => {
            let mut it = value.strip_prefix("custom:").ok_or_else(invalid)?.split(',');
            let w = ntcp::TimerWheel::Custom {
                tick_ns: number(it.next().ok_or_else(invalid)?)?,
                slots: number(it.next().ok_or_else(invalid)?)?,
                levels: number(it.next().ok_or_else(invalid)?)?,
            };
            if it.next().is_some() { return Err(invalid()); }
            w
        }
    })
}

fn number<T: std::str::FromStr>(value: &str) -> io::Result<T> {
    if !value.bytes().all(|b| b.is_ascii_digit()) { return Err(invalid()); }
    value.parse().map_err(|_| invalid())
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
