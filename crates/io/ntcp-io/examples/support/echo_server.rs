//! Shared multi-queue TCP echo server harness for native NIC examples
//! (`iavf_echo`, `mlx5_echo`), using transparent `Network::drive` / `try_read` /
//! `write_turn` so the `ntcp-native` fast path engages automatically.

use ntcp_io::{PacketIo, Rss, parse_mac_address};
use ntcp_native::{
    CallerTimebase, ConnId, DEFAULT_FLOW_KEY, EthernetNextHop, Event, FlowOwnership, Link,
    Network, NetworkConfig, ReadOutcome, SharedFlowLimits, SharedFlows, SharedNeighborLimits,
    SharedNeighbors, WorkBudget,
};
use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub const NANOS: u64 = 1_000_000_000;
const READ_BUF_LEN: usize = 64 * 1024;
const EVENT_BATCH: usize = 64;
const LISTEN_BACKLOG: usize = 1024;

static ORIGIN: OnceLock<Instant> = OnceLock::new();
pub static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn now_ns() -> u64 {
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

pub fn install_signal_handlers() {
    // SAFETY: `handle_signal` performs a single relaxed atomic store.
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }
}

pub fn pin_cpu(cpu: usize) -> std::io::Result<()> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(std::io::Error::other(format!("CPU {cpu} out of range")));
    }
    // SAFETY: zeroed cpu_set_t is empty; `cpu < CPU_SETSIZE`.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn random_secret() -> std::io::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    Ok(secret)
}

#[allow(dead_code)]
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_neighbor(text: &str) -> Result<(Ipv4Addr, [u8; 6]), String> {
    let (ip, mac) = text.split_once('=').ok_or_else(|| format!("bad neighbor {text} (want IP=MAC)"))?;
    let ip = ip.parse().map_err(|_| format!("bad IPv4 address {ip}"))?;
    let mac = parse_mac_address(mac).map_err(|_| format!("bad MAC {mac}"))?;
    Ok((ip, mac))
}

pub struct CommonArgs {
    pub local_ip: Ipv4Addr,
    pub has_ip: bool,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub neighbors: Vec<(Ipv4Addr, [u8; 6])>,
    pub port: u16,
    pub queues: u16,
    pub cpus: Vec<usize>,
    pub tso: bool,
    pub require_hugepages: bool,
    pub in_place_tx: bool,
    pub duration: Option<Duration>,
}

impl Default for CommonArgs {
    fn default() -> Self {
        Self {
            local_ip: Ipv4Addr::UNSPECIFIED,
            has_ip: false,
            prefix: 24,
            gateway: None,
            neighbors: Vec::new(),
            port: 8080,
            queues: 1,
            cpus: Vec::new(),
            tso: false,
            require_hugepages: false,
            in_place_tx: true,
            duration: None,
        }
    }
}

impl CommonArgs {
    /// Parse shared server flags; returns `Ok(true)` if `flag` was consumed.
    pub fn parse_flag(
        &mut self,
        flag: &str,
        iter: &mut impl Iterator<Item = String>,
    ) -> Result<bool, String> {
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        let bad = |what: &str| format!("bad {flag} {what}");
        match flag {
            "--ip" | "--local-ip" => {
                self.local_ip = value()?.parse().map_err(|_| bad("IPv4 address"))?;
                self.has_ip = true;
            }
            "--prefix" => self.prefix = value()?.parse().map_err(|_| bad("prefix length"))?,
            "--gateway" => {
                self.gateway = Some(value()?.parse().map_err(|_| bad("IPv4 address"))?);
            }
            "--neighbor" => self.neighbors.push(parse_neighbor(&value()?)?),
            "--port" => self.port = value()?.parse().map_err(|_| bad("TCP port"))?,
            "--queues" => self.queues = value()?.parse().map_err(|_| bad("queue count"))?,
            "--cpu" => self.cpus.push(value()?.parse().map_err(|_| bad("CPU"))?),
            "--tso" => self.tso = true,
            "--require-hugepages" => self.require_hugepages = true,
            "--in-place-tx" => self.in_place_tx = true,
            "--no-in-place-tx" => self.in_place_tx = false,
            "--duration" => {
                let secs: f64 = value()?.parse().map_err(|_| bad("seconds"))?;
                self.duration =
                    Some(Duration::try_from_secs_f64(secs).map_err(|_| bad("seconds"))?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    pub fn validate(&self, has_device: bool, usage: &str) -> Result<(), String> {
        if !has_device || !self.has_ip || self.port == 0 || self.queues == 0 {
            return Err(usage.into());
        }
        if !self.cpus.is_empty() && self.cpus.len() != usize::from(self.queues) {
            return Err("--cpu must be specified once per queue when provided".into());
        }
        Ok(())
    }

    pub fn network_config(&self, mac: [u8; 6], mtu: u32, rx_timestamps: bool) -> NetworkConfig {
        let mut cfg = NetworkConfig::new(IpAddr::V4(self.local_ip), mtu);
        cfg.tcp.connection.timebase = CallerTimebase {
            units_per_second: NANOS,
            ..CallerTimebase::default()
        };
        cfg.link = Link::Ethernet {
            local_mac: mac,
            next_hop: EthernetNextHop::Arp {
                prefix_len: self.prefix,
                gateway: self.gateway,
            },
        };
        cfg.static_neighbors = self.neighbors.clone();
        if rx_timestamps {
            cfg.rx_timestamp_ranges = 256;
        }
        cfg
    }

    pub fn shared_neighbors(
        &self,
        mac: [u8; 6],
        max_connections: usize,
    ) -> Result<Option<Arc<SharedNeighbors>>, String> {
        if self.queues <= 1 {
            return Ok(None);
        }
        let members = usize::from(self.queues);
        SharedNeighbors::new(
            mac,
            NANOS,
            SharedNeighborLimits {
                members,
                entries: 64 + self.neighbors.len(),
                held: members * (max_connections + 1),
                replies: 16,
            },
        )
        .map(|s| Some(Arc::new(s)))
        .map_err(|e| format!("SharedNeighbors::new: {e}"))
    }

    pub fn shared_flows(
        &self,
        rss: Option<Rss>,
        rx_desc: usize,
        mtu: usize,
    ) -> Result<Option<Arc<SharedFlows>>, String> {
        if self.queues <= 1 {
            return Ok(None);
        }
        let rss = rss.ok_or_else(|| "RSS unexpectedly disabled for multi-queue port".to_owned())?;
        let ownership = FlowOwnership::Hash {
            key: if rss.key.is_empty() {
                DEFAULT_FLOW_KEY.to_vec()
            } else {
                rss.key
            },
            table: rss.reta.into_iter().map(usize::from).collect(),
        };
        let limits = SharedFlowLimits {
            members: usize::from(self.queues),
            inbox_packets: rx_desc,
            packet_bytes: mtu,
            redirected_flows: 1024,
            ..SharedFlowLimits::default()
        };
        SharedFlows::new(ownership, limits)
            .map(|f| Some(Arc::new(f)))
            .map_err(|e| format!("SharedFlows::new: {e}"))
    }
}

#[derive(Default)]
struct EchoConn {
    pending: VecDeque<u8>,
    eof_received: bool,
    closing: bool,
}

#[derive(Default)]
pub struct EchoReport {
    pub queue: u16,
    pub accepted: u64,
    pub bytes_echoed: u64,
    pub tx_fast_writes: u64,
    pub tx_fast_wire_packets: u64,
    pub error: Option<String>,
}

fn flush_pending<P: PacketIo>(
    net: &mut Network<P>,
    id: ConnId,
    state: &mut EchoConn,
    report: &mut EchoReport,
) {
    while !state.pending.is_empty() {
        let (head, _) = state.pending.as_slices();
        match net.write_turn(id, head, true, now_ns) {
            Ok((0, _)) => break,
            Err(err) if err.is_would_block() => break,
            Ok((written, _)) => {
                state.pending.drain(..written);
                report.bytes_echoed += written as u64;
            }
            Err(_) => {
                let _ = net.close(id);
                state.closing = true;
                return;
            }
        }
    }
    if state.eof_received && state.pending.is_empty() && !state.closing {
        let _ = net.shutdown_write(id);
        let _ = net.close(id);
        state.closing = true;
    }
}

fn echo_connection<P: PacketIo>(
    net: &mut Network<P>,
    id: ConnId,
    state: &mut EchoConn,
    read_buf: &mut [u8],
    report: &mut EchoReport,
) {
    flush_pending(net, id, state, report);
    loop {
        if state.pending.len() >= READ_BUF_LEN {
            break;
        }
        match net.try_read(id, read_buf) {
            Ok(ReadOutcome::Data { len, .. }) if len > 0 => {
                if state.pending.is_empty() {
                    match net.write_turn(id, &read_buf[..len], true, now_ns) {
                        Ok((written, _)) => {
                            report.bytes_echoed += written as u64;
                            if written < len {
                                state.pending.extend(&read_buf[written..len]);
                                break;
                            }
                        }
                        Err(err) if err.is_would_block() => {
                            state.pending.extend(&read_buf[..len]);
                            break;
                        }
                        Err(_) => {
                            let _ = net.close(id);
                            state.closing = true;
                            return;
                        }
                    }
                } else {
                    state.pending.extend(&read_buf[..len]);
                }
            }
            Ok(ReadOutcome::Eof) => {
                state.eof_received = true;
                if state.pending.is_empty() && !state.closing {
                    let _ = net.shutdown_write(id);
                    let _ = net.close(id);
                    state.closing = true;
                }
                break;
            }
            Ok(ReadOutcome::Data { .. } | ReadOutcome::EmptyBuffer) => break,
            Err(err) if err.is_would_block() => break,
            Err(_) => {
                let _ = net.close(id);
                state.closing = true;
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_worker<P: PacketIo, S: Default>(
    queue_id: u16,
    cpu: Option<usize>,
    attach: impl FnOnce() -> Result<P, String>,
    base_cfg: NetworkConfig,
    listen_port: u16,
    shared_neighbors: Option<Arc<SharedNeighbors>>,
    shared_flows: Option<Arc<SharedFlows>>,
    member_idx: usize,
    deadline: Option<Instant>,
    collect_stats: impl FnOnce(&P) -> S,
) -> (EchoReport, S) {
    let mut report = EchoReport {
        queue: queue_id,
        ..Default::default()
    };
    if let Some(c) = cpu
        && let Err(err) = pin_cpu(c)
    {
        report.error = Some(format!("queue {queue_id} pin CPU {c}: {err}"));
        return (report, S::default());
    }
    let io = match attach() {
        Ok(io) => io,
        Err(err) => {
            report.error = Some(format!("queue {queue_id} attach: {err}"));
            return (report, S::default());
        }
    };
    let secret = match random_secret() {
        Ok(s) => s,
        Err(err) => {
            report.error = Some(format!("queue {queue_id} secret: {err}"));
            return (report, S::default());
        }
    };
    let mut net = match (&shared_flows, &shared_neighbors) {
        (Some(flows), Some(neighbors)) => Network::with_shared_flows(
            base_cfg,
            io,
            secret,
            now_ns(),
            Some(neighbors.as_ref()),
            flows.as_ref(),
            member_idx,
        ),
        (_, Some(neighbors)) => {
            Network::with_shared_neighbors(base_cfg, io, secret, now_ns(), neighbors.as_ref())
        }
        _ => Network::new(base_cfg, io, secret, now_ns()),
    }
    .unwrap_or_else(|err| panic!("queue {queue_id} Network::new failed: {err}"));

    let listener = match net.listen(listen_port, LISTEN_BACKLOG) {
        Ok(l) => l,
        Err(err) => {
            report.error = Some(format!("queue {queue_id} listen({listen_port}): {err}"));
            return (report, collect_stats(net.backend()));
        }
    };

    let mut conns: HashMap<ConnId, EchoConn> = HashMap::new();
    let mut read_buf = vec![0u8; READ_BUF_LEN];
    let mut events = [Event::NetworkStopped; EVENT_BATCH];
    let budget = WorkBudget::new(64, 64, 64, 64);

    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            break;
        }
        if let Err(err) = net.drive(now_ns(), budget) {
            report.error = Some(format!("queue {queue_id} drive: {err}"));
            break;
        }
        loop {
            let drained = net.drain_events(&mut events);
            for &ev in &events[..drained.written] {
                match ev {
                    Event::Acceptable(lid) if lid == listener => {
                        while let Ok(id) = net.accept(listener) {
                            let _ = net.set_nodelay(id, true);
                            conns.insert(id, EchoConn::default());
                            report.accepted += 1;
                        }
                    }
                    Event::Readable(id) => {
                        if let Some(state) = conns.get_mut(&id) {
                            echo_connection(&mut net, id, state, &mut read_buf, &mut report);
                        }
                    }
                    Event::Writable(id) => {
                        if let Some(state) = conns.get_mut(&id) {
                            flush_pending(&mut net, id, state, &mut report);
                        }
                    }
                    Event::Closed { connection, .. } => {
                        conns.remove(&connection);
                    }
                    Event::NetworkStopped => {
                        report.error = Some(format!("queue {queue_id} network stopped"));
                        break;
                    }
                    _ => {}
                }
            }
            if !drained.more {
                break;
            }
        }
    }

    let fp = net.fast_path_stats();
    report.tx_fast_writes = fp.tx_fast_writes;
    report.tx_fast_wire_packets = fp.tx_fast_wire_packets;
    let stats = collect_stats(net.backend());
    (report, stats)
}
