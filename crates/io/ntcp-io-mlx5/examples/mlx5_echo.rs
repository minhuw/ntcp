//! Multi-queue ConnectX (`mlx5` DevX) TCP echo server over `ntcp-native` +
//! `ntcp-io-mlx5`.
//!
//! Demonstrates EAL-free `Port::start`, safe default `isolate: true` steering
//! (`steer_ipv4` + `steer_arp` for 1 queue, or `steer_ipv4_rss` with hardware
//! Toeplitz RSS + `SharedFlows` + `SharedNeighbors` for N queues), fast-path
//! burst RX + zero-copy in-place SQ eMPW TX, optional hardware LRO/TSO, and
//! elastic vs strict 2 MiB hugepages.
//!
//! Usage:
//!   mlx5_echo --device <data0|0000:3b:00.0|mlx5_0> --local-ip <A.B.C.D>
//!             [--prefix <LEN>] [--gateway <A.B.C.D>] [--neighbor <IP=MAC>]...
//!             [--port <PORT>] [--queues <N>] [--cpu <N>]...
//!             [--isolate | --no-isolate] [--lro] [--tso]
//!             [--require-hugepages] [--in-place-tx | --no-in-place-tx]
//!             [--rx-timestamps] [--tx-timestamps] [--duration <SECS>]

use ntcp_io::RX_BURST_MAX;
use ntcp_io_mlx5::{Flow, HostedQueue, Port, PortConfig, QueueHandle};
use ntcp_native::{
    CallerTimebase, ConnId, DEFAULT_FLOW_KEY, EthernetNextHop, Event, FastPathReadyEvent,
    FlowOwnership, Link, Network, NetworkConfig, ReadOutcome, SharedFlowLimits, SharedFlows,
    SharedNeighborLimits, SharedNeighbors, WorkBudget, WriteOptions,
};
use std::{
    collections::{HashMap, VecDeque},
    io::{self, Read},
    net::{IpAddr, Ipv4Addr},
    process::ExitCode,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const NANOS: u64 = 1_000_000_000;
const READ_BUF_LEN: usize = 64 * 1024;
const EVENT_BATCH: usize = 64;
const LISTEN_BACKLOG: usize = 1024;

static ORIGIN: OnceLock<Instant> = OnceLock::new();
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn now_ns() -> u64 {
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() {
    // SAFETY: `handle_signal` is async-signal-safe (single relaxed atomic store).
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

struct Args {
    device: String,
    local_ip: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    neighbors: Vec<(Ipv4Addr, [u8; 6])>,
    port: u16,
    queues: u16,
    cpus: Vec<usize>,
    isolate: bool,
    lro: bool,
    tso: bool,
    require_hugepages: bool,
    in_place_tx: bool,
    rx_timestamps: bool,
    tx_timestamps: bool,
    duration: Option<Duration>,
}

const USAGE: &str = "usage: mlx5_echo --device <NETDEV|PCI|IBDEV> --local-ip <A.B.C.D> \
[--prefix <LEN>] [--gateway <A.B.C.D>] [--neighbor <IP=MAC>]... [--port <PORT>] \
[--queues <N>] [--cpu <N>]... [--isolate | --no-isolate] [--lro] [--tso] \
[--require-hugepages] [--in-place-tx | --no-in-place-tx] \
[--rx-timestamps] [--tx-timestamps] [--duration <SECS>]";

fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let mut mac = [0u8; 6];
    let mut parts = text.split(':');
    for octet in &mut mac {
        let part = parts.next().ok_or_else(|| format!("bad MAC {text}"))?;
        *octet = u8::from_str_radix(part, 16).map_err(|_| format!("bad MAC {text}"))?;
    }
    if parts.next().is_some() {
        return Err(format!("bad MAC {text}"));
    }
    Ok(mac)
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        device: String::new(),
        local_ip: Ipv4Addr::UNSPECIFIED,
        prefix: 24,
        gateway: None,
        neighbors: Vec::new(),
        port: 8080,
        queues: 1,
        cpus: Vec::new(),
        isolate: true,
        lro: false,
        tso: false,
        require_hugepages: false,
        in_place_tx: true,
        rx_timestamps: false,
        tx_timestamps: false,
        duration: None,
    };
    let mut has_ip = false;
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        let bad = |what: &str| format!("bad {flag} {what}");
        match flag.as_str() {
            "--device" | "--dev" => args.device = value()?,
            "--local-ip" | "--ip" => {
                args.local_ip = value()?.parse().map_err(|_| bad("IPv4 address"))?;
                has_ip = true;
            }
            "--prefix" => args.prefix = value()?.parse().map_err(|_| bad("prefix length"))?,
            "--gateway" => {
                args.gateway = Some(value()?.parse().map_err(|_| bad("IPv4 address"))?);
            }
            "--neighbor" => {
                let text = value()?;
                let (ip, mac) = text.split_once('=').ok_or_else(|| bad("IP=MAC"))?;
                let ip = ip.parse().map_err(|_| bad("IPv4 address"))?;
                args.neighbors.push((ip, parse_mac(mac)?));
            }
            "--port" => args.port = value()?.parse().map_err(|_| bad("TCP port"))?,
            "--queues" => args.queues = value()?.parse().map_err(|_| bad("queue count"))?,
            "--cpu" => args.cpus.push(value()?.parse().map_err(|_| bad("CPU"))?),
            "--isolate" => args.isolate = true,
            "--no-isolate" => args.isolate = false,
            "--lro" => args.lro = true,
            "--tso" => args.tso = true,
            "--require-hugepages" => args.require_hugepages = true,
            "--in-place-tx" => args.in_place_tx = true,
            "--no-in-place-tx" => args.in_place_tx = false,
            "--rx-timestamps" => args.rx_timestamps = true,
            "--tx-timestamps" => args.tx_timestamps = true,
            "--duration" => {
                let secs: f64 = value()?.parse().map_err(|_| bad("seconds"))?;
                args.duration = Some(
                    Duration::try_from_secs_f64(secs).map_err(|_| bad("seconds"))?,
                );
            }
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    if args.device.is_empty() || !has_ip || args.port == 0 || args.queues == 0 {
        return Err(USAGE.into());
    }
    if !args.cpus.is_empty() && args.cpus.len() != usize::from(args.queues) {
        return Err("--cpu must be specified once per queue when provided".into());
    }
    Ok(args)
}

fn pin_cpu(cpu: usize) -> std::io::Result<()> {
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

fn random_secret() -> std::io::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    Ok(secret)
}

#[derive(Default)]
struct EchoConn {
    pending: VecDeque<u8>,
    eof_received: bool,
    closing: bool,
}

#[derive(Default)]
struct WorkerReport {
    queue: u16,
    accepted: u64,
    bytes_echoed: u64,
    fast_path_bytes: u64,
    tx_nombuf: u64,
    tx_doorbells: u64,
    empw_wqes: u64,
    empw_packets: u64,
    lso_wqes: u64,
    rx_packets: u64,
    rx_lro_packets: u64,
    rx_compressed_cqes: u64,
    error: Option<String>,
}

fn echo_connection(
    net: &mut Network<HostedQueue>,
    id: ConnId,
    state: &mut EchoConn,
    read_buf: &mut [u8],
    report: &mut WorkerReport,
) {
    // 1. Drain any pending bytes waiting for send-buffer space first.
    flush_pending_writes(net, id, state, report);

    // 2. Read new bytes and echo them back immediately.
    loop {
        if state.pending.len() >= READ_BUF_LEN {
            break;
        }
        match net.try_read(id, read_buf) {
            Ok(ReadOutcome::Data { len, .. }) => {
                if len == 0 {
                    break;
                }
                if state.pending.is_empty() {
                    match net.try_write(id, &read_buf[..len], WriteOptions::default()) {
                        Ok(receipt) => {
                            let written = receipt.accepted;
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
            Ok(ReadOutcome::EmptyBuffer) => break,
            Err(err) if err.is_would_block() => break,
            Err(_) => {
                let _ = net.close(id);
                state.closing = true;
                return;
            }
        }
    }
}

fn flush_pending_writes(
    net: &mut Network<HostedQueue>,
    id: ConnId,
    state: &mut EchoConn,
    report: &mut WorkerReport,
) {
    while !state.pending.is_empty() {
        let (head, _) = state.pending.as_slices();
        match net.try_write(id, head, WriteOptions::default()) {
            Ok(receipt) if receipt.accepted == 0 => break,
            Err(err) if err.is_would_block() => break,
            Ok(receipt) => {
                let written = receipt.accepted;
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

#[allow(clippy::too_many_arguments)]
fn run_worker(
    handle: QueueHandle,
    cpu: Option<usize>,
    base_cfg: NetworkConfig,
    listen_port: u16,
    in_place_tx: bool,
    shared_neighbors: Option<Arc<SharedNeighbors>>,
    shared_flows: Option<Arc<SharedFlows>>,
    member_idx: usize,
    deadline: Option<Instant>,
) -> WorkerReport {
    let queue_id = handle.queue();
    let mut report = WorkerReport {
        queue: queue_id,
        ..Default::default()
    };

    if let Some(c) = cpu
        && let Err(err) = pin_cpu(c)
    {
        report.error = Some(format!("queue {queue_id} pin CPU {c}: {err}"));
        return report;
    }

    let mut io = match handle.attach() {
        Ok(q) => q,
        Err(err) => {
            report.error = Some(format!("queue {queue_id} attach: {err}"));
            return report;
        }
    };
    io.set_in_place_tx(in_place_tx);

    let secret = match random_secret() {
        Ok(s) => s,
        Err(err) => {
            report.error = Some(format!("queue {queue_id} secret: {err}"));
            return report;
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
            return report;
        }
    };

    let mut conns: HashMap<ConnId, EchoConn> = HashMap::new();
    let mut read_buf = vec![0u8; READ_BUF_LEN];
    let mut events = [Event::NetworkStopped; EVENT_BATCH];
    let mut fast_ready = [FastPathReadyEvent::EMPTY; RX_BURST_MAX];
    let budget = WorkBudget::new(64, 64, 64, 64);

    while !STOP_REQUESTED.load(Ordering::Relaxed) {
        if let Some(end) = deadline
            && Instant::now() >= end
        {
            break;
        }
        let now = now_ns();
        let mut need_slow_drive = true;

        if net.fast_path_supported() {
            match net.drive_fast_path(now, RX_BURST_MAX, &mut fast_ready) {
                Ok(summary) => {
                    for ready in &fast_ready[..summary.fast_ready] {
                        let id = ready.conn_id;
                        if let Some(len) = net.try_read_fast_rx(id, &mut read_buf) {
                            if let Some(Ok(written)) =
                                net.try_write_fast_path(id, &read_buf[..len], now)
                            {
                                report.bytes_echoed += written as u64;
                                report.fast_path_bytes += written as u64;
                                if written < len {
                                    let entry = conns.entry(id).or_default();
                                    entry.pending.extend(&read_buf[written..len]);
                                }
                            } else {
                                let entry = conns.entry(id).or_default();
                                entry.pending.extend(&read_buf[..len]);
                                flush_pending_writes(&mut net, id, entry, &mut report);
                            }
                        }
                    }
                    if let Err(err) = net.finish_fast_path_rx_burst() {
                        report.error = Some(format!("queue {queue_id} finish_fast_path: {err}"));
                        break;
                    }
                    need_slow_drive = summary.slow_work_pending || summary.slow_packets > 0;
                }
                Err(err) => {
                    report.error = Some(format!("queue {queue_id} drive_fast_path: {err}"));
                    break;
                }
            }
        }

        if need_slow_drive && let Err(err) = net.drive(now, budget) {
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
                            flush_pending_writes(&mut net, id, state, &mut report);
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

    let q = net.backend();
    report.tx_nombuf = q.tx_nombuf();
    let txs = q.tx_queue_stats();
    report.tx_doorbells = txs.doorbells;
    report.empw_wqes = txs.empw_wqes;
    report.empw_packets = txs.empw_packets;
    report.lso_wqes = txs.lso_wqes;
    let rxs = q.rx_queue_stats();
    report.rx_packets = rxs.packets;
    report.rx_lro_packets = rxs.lro_packets;
    report.rx_compressed_cqes = rxs.compressed_cqes;
    report
}

fn run(args: Args) -> Result<(), String> {
    install_signal_handlers();

    let mut cfg = PortConfig::new(&args.device);
    cfg.queues = args.queues;
    cfg.isolate = args.isolate;
    cfg.rss = args.queues > 1;
    cfg.tcp_lro = args.lro;
    cfg.tcp_segmentation = args.tso;
    cfg.require_hugepages = args.require_hugepages;
    cfg.rx_timestamps = args.rx_timestamps;
    cfg.tx_timestamps = args.tx_timestamps;
    let rx_desc = usize::from(cfg.rx_desc);

    let port = Port::start(cfg).map_err(|e| format!("Port::start({}): {e}", args.device))?;
    let mac = port.mac_address().map_err(|e| format!("mac_address: {e}"))?;
    let mtu = port.mtu();

    println!(
        "PORT device={} ibdev={} netdev={} pci={} queues={} mtu={} isolate={} rx_mode={:?} \
         lro={} tso={} csum_rx={} csum_tx={} empw={} wait_on_time={} in_place_tx={}",
        args.device,
        port.resolved_device().ibdev_name,
        port.resolved_device().netdev_name,
        port.resolved_device().pci_addr,
        port.queues(),
        mtu,
        port.is_isolated(),
        port.rx_mode(),
        port.tcp_lro(),
        port.tcp_segmentation(),
        port.rx_checksum(),
        port.tx_checksum(),
        port.empw(),
        port.wait_on_time(),
        args.in_place_tx,
    );

    // Install steering rules (kept alive for the full lifetime of worker threads).
    let mut flows: Vec<Flow> = Vec::new();
    if args.queues > 1 {
        flows.push(
            port.steer_ipv4_rss(args.local_ip)
                .map_err(|e| format!("steer_ipv4_rss({}): {e}", args.local_ip))?,
        );
    } else if args.isolate {
        flows.push(
            port.steer_ipv4(args.local_ip, 0)
                .map_err(|e| format!("steer_ipv4({}): {e}", args.local_ip))?,
        );
        flows.push(
            port.steer_arp(0)
                .map_err(|e| format!("steer_arp(0): {e}"))?,
        );
    }

    let mut net_cfg = NetworkConfig::new(IpAddr::V4(args.local_ip), mtu);
    net_cfg.tcp.connection.timebase = CallerTimebase {
        units_per_second: NANOS,
        ..CallerTimebase::default()
    };
    net_cfg.link = Link::Ethernet {
        local_mac: mac,
        next_hop: EthernetNextHop::Arp {
            prefix_len: args.prefix,
            gateway: args.gateway,
        },
    };
    net_cfg.static_neighbors = args.neighbors.clone();
    if args.rx_timestamps {
        net_cfg.rx_timestamp_ranges = 256;
    }

    let shared_neighbors = if args.queues > 1 {
        let members = usize::from(args.queues);
        Some(Arc::new(
            SharedNeighbors::new(
                mac,
                NANOS,
                SharedNeighborLimits {
                    members,
                    entries: 64 + args.neighbors.len(),
                    held: members * (net_cfg.tcp.max_connections + 1),
                    replies: 16,
                },
            )
            .map_err(|e| format!("SharedNeighbors::new: {e}"))?,
        ))
    } else {
        None
    };

    let shared_flows = if args.queues > 1 {
        let rss = port
            .rss()
            .map_err(|e| format!("Port::rss: {e}"))?
            .ok_or_else(|| "RSS unexpectedly disabled for multi-queue port".to_owned())?;
        let ownership = FlowOwnership::Hash {
            key: if rss.key.is_empty() {
                DEFAULT_FLOW_KEY.to_vec()
            } else {
                rss.key
            },
            table: rss.reta.into_iter().map(usize::from).collect(),
        };
        let limits = SharedFlowLimits {
            members: usize::from(args.queues),
            inbox_packets: rx_desc,
            packet_bytes: mtu as usize,
            redirected_flows: 1024,
            ..SharedFlowLimits::default()
        };
        Some(Arc::new(
            SharedFlows::new(ownership, limits).map_err(|e| format!("SharedFlows::new: {e}"))?,
        ))
    } else {
        None
    };

    let deadline = args.duration.map(|d| Instant::now() + d);
    let mut handles = Vec::with_capacity(usize::from(args.queues));
    for q in 0..args.queues {
        let qh = port
            .take_queue(q)
            .map_err(|e| format!("take_queue({q}): {e}"))?;
        let cpu = args.cpus.get(usize::from(q)).copied();
        let cfg_clone = net_cfg.clone();
        let listen_port = args.port;
        let in_place = args.in_place_tx;
        let sn = shared_neighbors.clone();
        let sf = shared_flows.clone();
        handles.push(std::thread::spawn(move || {
            run_worker(
                qh,
                cpu,
                cfg_clone,
                listen_port,
                in_place,
                sn,
                sf,
                usize::from(q),
                deadline,
            )
        }));
    }

    let mut total_accepted = 0u64;
    let mut total_echoed = 0u64;
    let mut total_fast = 0u64;
    let mut total_tx_nombuf = 0u64;
    let mut errors = Vec::new();
    for h in handles {
        let rep = h
            .join()
            .map_err(|_| "worker thread panicked".to_owned())?;
        println!(
            "QUEUE q={} accepted={} echoed={} fast_bytes={} rx_pkts={} lro={} comp_cqe={} \
             tx_db={} empw_wqe={} empw_pkts={} lso={} tx_nombuf={}",
            rep.queue,
            rep.accepted,
            rep.bytes_echoed,
            rep.fast_path_bytes,
            rep.rx_packets,
            rep.rx_lro_packets,
            rep.rx_compressed_cqes,
            rep.tx_doorbells,
            rep.empw_wqes,
            rep.empw_packets,
            rep.lso_wqes,
            rep.tx_nombuf,
        );
        total_accepted += rep.accepted;
        total_echoed += rep.bytes_echoed;
        total_fast += rep.fast_path_bytes;
        total_tx_nombuf += rep.tx_nombuf;
        if let Some(err) = rep.error {
            errors.push(err);
        }
    }

    println!("METRIC accepted={total_accepted}");
    println!("METRIC bytes_echoed={total_echoed}");
    println!("METRIC fast_path_bytes={total_fast}");
    match port.device_counters() {
        Ok(dev_counters) => {
            println!("METRIC rx_missed={}", dev_counters.rx_missed);
            println!("METRIC rx_nombuf={}", dev_counters.rx_nombuf);
        }
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            eprintln!("mlx5_echo: device_counters unread (unsupported: {err})");
        }
        Err(err) => {
            eprintln!("mlx5_echo: device_counters failed: {err}");
            errors.push(format!("device_counters: {err}"));
        }
    }
    println!("METRIC tx_nombuf={total_tx_nombuf}");

    drop(flows);
    drop(port);

    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = run(args) {
        eprintln!("mlx5_echo error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
