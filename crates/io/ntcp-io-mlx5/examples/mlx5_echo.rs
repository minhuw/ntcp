//! Multi-queue ConnectX (`mlx5` DevX) TCP echo server over `ntcp-native` + `ntcp-io-mlx5`.

use ntcp_io::{
    Measurement, PacketIo, Rss,
    example_support::{
        EchoArgs, EchoReport, NANOS, STOP_REQUESTED, install_signal_handlers, now_ns, pin_cpu,
        random_secret,
    },
};
use ntcp_io_mlx5::{Flow, Port, PortConfig, RxQueueStats, TxQueueStats};
use ntcp_native::{
    BufferMemory, CallerTimebase, ConnId, DEFAULT_FLOW_KEY, EthernetNextHop, Event, FlowOwnership, Link,
    Network, NetworkConfig, ReadOutcome, SharedFlowLimits, SharedFlows, SharedNeighborLimits,
    SharedNeighbors, WorkBudget,
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::IpAddr,
    process::ExitCode,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

const READ_BUF_LEN: usize = 64 * 1024;
const EVENT_BATCH: usize = 64;
const LISTEN_BACKLOG: usize = 1024;

#[derive(Default)]
struct EchoConn { pending: VecDeque<u8>, eof_received: bool, closing: bool }

fn network_config(args: &EchoArgs, mac: [u8; 6], mtu: u32, rx_timestamps: bool) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(IpAddr::V4(args.local_ip), mtu, args.buffer_bytes);
    cfg.tcp.connection.timebase = CallerTimebase { units_per_second: NANOS, ..CallerTimebase::default() };
    cfg.link = Link::Ethernet { local_mac: mac, next_hop: EthernetNextHop::Arp { prefix_len: args.prefix, gateway: args.gateway } };
    cfg.static_neighbors = args.neighbors.clone();
    if rx_timestamps { cfg.rx_timestamp_ranges = 256; }
    cfg
}

fn shared_neighbors(args: &EchoArgs, mac: [u8; 6], max_connections: usize) -> Result<Option<Arc<SharedNeighbors>>, String> {
    if args.queues <= 1 { return Ok(None); }
    let members = usize::from(args.queues);
    SharedNeighbors::new(mac, NANOS, SharedNeighborLimits {
        members, entries: 64 + args.neighbors.len(), held: members * (max_connections + 1), replies: 16,
    }).map(|s| Some(Arc::new(s))).map_err(|e| format!("SharedNeighbors::new: {e}"))
}

fn shared_flows(args: &EchoArgs, rss: Option<Rss>, rx_desc: usize, mtu: usize) -> Result<Option<Arc<SharedFlows>>, String> {
    if args.queues <= 1 { return Ok(None); }
    let rss = rss.ok_or_else(|| "RSS unexpectedly disabled for multi-queue port".to_owned())?;
    let ownership = FlowOwnership::Hash {
        key: if rss.key.is_empty() { DEFAULT_FLOW_KEY.to_vec() } else { rss.key },
        table: rss.reta.into_iter().map(usize::from).collect(),
    };
    let members = usize::from(args.queues);
    // 256 MiB for each queue.
    let buffer_memory = BufferMemory { low: members << 27, pressure: members * (170 << 20), high: members << 28 };
    let limits = SharedFlowLimits::new(members, rx_desc, mtu, 1024, buffer_memory);
    SharedFlows::new(ownership, limits).map(|f| Some(Arc::new(f))).map_err(|e| format!("SharedFlows::new: {e}"))
}

fn close_conn<P: PacketIo>(net: &mut Network<P>, id: ConnId, state: &mut EchoConn, shutdown: bool) {
    if shutdown { let _ = net.shutdown_write(id); }
    let _ = net.close(id);
    state.closing = true;
}

fn flush_pending<P: PacketIo>(net: &mut Network<P>, id: ConnId, state: &mut EchoConn, report: &mut EchoReport) {
    while !state.pending.is_empty() {
        let (head, _) = state.pending.as_slices();
        match net.write_turn(id, head, true, now_ns) {
            Ok((0, _)) => break,
            Err(err) if err.is_would_block() => break,
            Ok((written, _)) => { state.pending.drain(..written); report.bytes_echoed += written as u64; }
            // No way back to the peer. What it sent before is still read.
            Err(_) => state.pending.clear(),
        }
    }
    if state.eof_received && state.pending.is_empty() && !state.closing {
        close_conn(net, id, state, true);
    }
}

fn echo_connection<P: PacketIo>(net: &mut Network<P>, id: ConnId, state: &mut EchoConn, read_buf: &mut [u8], report: &mut EchoReport) {
    flush_pending(net, id, state, report);
    while state.pending.len() < READ_BUF_LEN {
        match net.try_read(id, read_buf) {
            Ok(ReadOutcome::Data { len, .. }) if len > 0 => {
                if state.pending.is_empty() {
                    match net.write_turn(id, &read_buf[..len], true, now_ns) {
                        Ok((written, _)) => {
                            report.bytes_echoed += written as u64;
                            if written < len { state.pending.extend(&read_buf[written..len]); break; }
                        }
                        Err(err) if err.is_would_block() => { state.pending.extend(&read_buf[..len]); break; }
                        Err(_) => {}
                    }
                } else {
                    state.pending.extend(&read_buf[..len]);
                }
            }
            Ok(ReadOutcome::Eof) => {
                state.eof_received = true;
                if state.pending.is_empty() && !state.closing { close_conn(net, id, state, true); }
                break;
            }
            Ok(ReadOutcome::Data { .. } | ReadOutcome::EmptyBuffer) => break,
            Err(err) if err.is_would_block() => break,
            Err(_) => { close_conn(net, id, state, false); return; }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker<P: PacketIo, S: Default>(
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
    let mut report = EchoReport { queue: queue_id, ..Default::default() };
    macro_rules! fail {
        ($fmt:literal $(, $arg:expr)*) => {{ report.error = Some(format!($fmt $(, $arg)*)); return (report, S::default()); }};
    }
    if let Some(c) = cpu && let Err(err) = pin_cpu(c) { fail!("queue {queue_id} pin CPU {c}: {err}"); }
    let io = match attach() { Ok(io) => io, Err(err) => fail!("queue {queue_id} attach: {err}") };
    let secret = match random_secret() { Ok(s) => s, Err(err) => fail!("queue {queue_id} secret: {err}") };
    let mut net = match (&shared_flows, &shared_neighbors) {
        (Some(flows), Some(neighbors)) => Network::with_shared_flows(base_cfg, io, secret, now_ns(), Some(neighbors.as_ref()), flows.as_ref(), member_idx),
        (_, Some(neighbors)) => Network::with_shared_neighbors(base_cfg, io, secret, now_ns(), neighbors.as_ref()),
        _ => Network::new(base_cfg, io, secret, now_ns()),
    }.unwrap_or_else(|err| panic!("queue {queue_id} Network::new failed: {err}"));

    let listener = match net.listen(listen_port, LISTEN_BACKLOG) {
        Ok(l) => l,
        Err(err) => { report.error = Some(format!("queue {queue_id} listen({listen_port}): {err}")); return (report, collect_stats(net.backend())); }
    };
    let (mut conns, mut read_buf, mut events, budget) =
        (HashMap::<ConnId, EchoConn>::new(), vec![0u8; READ_BUF_LEN], [Event::NetworkStopped; EVENT_BATCH], WorkBudget::new(64, 64, 64, 64));

    while !STOP_REQUESTED.load(Ordering::Relaxed) && !deadline.is_some_and(|end| Instant::now() >= end) {
        if let Err(err) = net.drive(now_ns(), budget) { report.error = Some(format!("queue {queue_id} drive: {err}")); break; }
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
                    // What is left to read of an ended connection ends in Eof or an error, which closes it.
                    Event::Readable(id) | Event::Closed { connection: id, .. } => if let Some(s) = conns.get_mut(&id) {
                        echo_connection(&mut net, id, s, &mut read_buf, &mut report);
                        if s.closing { conns.remove(&id); }
                    }
                    Event::Writable(id) => if let Some(s) = conns.get_mut(&id) {
                        flush_pending(&mut net, id, s, &mut report);
                        if s.closing { conns.remove(&id); }
                    }
                    Event::NetworkStopped => { report.error = Some(format!("queue {queue_id} network stopped")); break; }
                    _ => {}
                }
            }
            if !drained.more { break; }
        }
    }
    let fp = net.fast_path_stats();
    (report.tx_fast_writes, report.tx_fast_wire_packets) = (fp.tx_fast_writes, fp.tx_fast_wire_packets);
    let stats = collect_stats(net.backend());
    (report, stats)
}

const USAGE: &str = "usage: mlx5_echo --device <NETDEV|PCI|IBDEV> --local-ip <A.B.C.D> \
[--prefix <LEN>] [--gateway <A.B.C.D>] [--neighbor <IP=MAC>]... [--port <PORT>] \
[--queues <N>] [--cpu <N>]... [--isolate | --no-isolate] [--lro] [--tso] \
[--require-hugepages] [--in-place-tx | --no-in-place-tx] \
[--rx-timestamps] [--tx-timestamps] [--duration <SECS>] \
[--buffer-bytes <PER QUEUE, 268435456>]";

struct Args {
    common: EchoArgs,
    device: String,
    isolate: bool,
    lro: bool,
    rx_timestamps: bool,
    tx_timestamps: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        common: EchoArgs::default(), device: String::new(),
        isolate: true, lro: false, rx_timestamps: false, tx_timestamps: false,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        if args.common.parse_flag(&flag, &mut iter)? { continue; }
        match flag.as_str() {
            "--device" | "--dev" => args.device = iter.next().ok_or_else(|| format!("{flag} needs a value"))?,
            "--isolate" => args.isolate = true,
            "--no-isolate" => args.isolate = false,
            "--lro" => args.lro = true,
            "--rx-timestamps" => args.rx_timestamps = true,
            "--tx-timestamps" => args.tx_timestamps = true,
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    args.common.validate(!args.device.is_empty(), USAGE)?;
    Ok(args)
}

#[derive(Default)]
struct Mlx5Stats { tx_nombuf: u64, tx: TxQueueStats, rx: RxQueueStats }

fn run(args: Args) -> Result<(), String> {
    install_signal_handlers();

    let mut cfg = PortConfig::new(&args.device);
    (cfg.queues, cfg.isolate, cfg.rss, cfg.tcp_lro, cfg.tcp_segmentation) = (
        args.common.queues, args.isolate, args.common.queues > 1, args.lro, args.common.tso,
    );
    (cfg.require_hugepages, cfg.rx_timestamps, cfg.tx_timestamps) = (
        args.common.require_hugepages, args.rx_timestamps, args.tx_timestamps,
    );
    let rx_desc = usize::from(cfg.rx_desc);

    let port = Port::start(cfg).map_err(|e| format!("Port::start({}): {e}", args.device))?;
    let (mac, mtu, rd) = (port.mac_address().map_err(|e| format!("mac_address: {e}"))?, port.mtu(), port.resolved_device());
    println!(
        "PORT device={} ibdev={} netdev={} pci={} queues={} mtu={} isolate={} rx_mode={:?} \
         lro={} tso={} csum_rx={} csum_tx={} empw={} wait_on_time={} in_place_tx={}",
        args.device, rd.ibdev_name, rd.netdev_name, rd.pci_addr, port.queues(), mtu,
        port.is_isolated(), port.rx_mode(), port.tcp_lro(), port.tcp_segmentation(),
        port.rx_checksum(), port.tx_checksum(), port.empw(), port.wait_on_time(), args.common.in_place_tx,
    );

    let mut flows: Vec<Flow> = Vec::new();
    if args.common.queues > 1 {
        flows.push(port.steer_ipv4_rss(args.common.local_ip).map_err(|e| format!("steer_ipv4_rss({}): {e}", args.common.local_ip))?);
    } else if args.isolate {
        flows.push(port.steer_ipv4(args.common.local_ip, 0).map_err(|e| format!("steer_ipv4({}): {e}", args.common.local_ip))?);
        flows.push(port.steer_arp(0).map_err(|e| format!("steer_arp(0): {e}"))?);
    }

    let net_cfg = network_config(&args.common, mac, mtu, args.rx_timestamps);
    let shared_neighbors = shared_neighbors(&args.common, mac, net_cfg.tcp.max_connections)?;
    let rss = if args.common.queues > 1 { port.rss().map_err(|e| format!("Port::rss: {e}"))? } else { None };
    let shared_flows = shared_flows(&args.common, rss, rx_desc, mtu as usize)?;
    let deadline = args.common.duration.map(|d| Instant::now() + d);

    let handles: Vec<_> = (0..args.common.queues).map(|q| -> Result<_, String> {
        let qh = port.take_queue(q).map_err(|e| format!("take_queue({q}): {e}"))?;
        let (cpu, cfg_c, lp, ip_tx) = (args.common.cpus.get(usize::from(q)).copied(), net_cfg.clone(), args.common.port, args.common.in_place_tx);
        let (sn, sf) = (shared_neighbors.clone(), shared_flows.clone());
        Ok(std::thread::spawn(move || {
            run_worker(
                qh.queue(), cpu,
                move || { let mut io = qh.attach().map_err(|e| e.to_string())?; io.set_in_place_tx(ip_tx); Ok(io) },
                cfg_c, lp, sn, sf, usize::from(q), deadline,
                |io| Mlx5Stats { tx_nombuf: io.tx_nombuf(), tx: io.tx_queue_stats().clone(), rx: io.rx_queue_stats().clone() },
            )
        }))
    }).collect::<Result<_, _>>()?;

    let (mut accepted, mut echoed, mut fast_writes, mut fast_wire, mut tx_nombuf) = (0, 0, 0, 0, 0);
    let mut errors = Vec::new();
    for h in handles {
        let (rep, st) = h.join().map_err(|_| "worker thread panicked".to_owned())?;
        println!(
            "QUEUE q={} accepted={} echoed={} fast_writes={} fast_wire_pkts={} rx_pkts={} lro={} \
             comp_cqe={} tx_db={} empw_wqe={} empw_pkts={} lso={} tx_nombuf={}",
            rep.queue, rep.accepted, rep.bytes_echoed, rep.tx_fast_writes, rep.tx_fast_wire_packets,
            st.rx.packets, st.rx.lro_packets, st.rx.compressed_cqes, st.tx.doorbells,
            st.tx.empw_wqes, st.tx.empw_packets, st.tx.lso_wqes, st.tx_nombuf,
        );
        accepted += rep.accepted;
        echoed += rep.bytes_echoed;
        fast_writes += rep.tx_fast_writes;
        fast_wire += rep.tx_fast_wire_packets;
        tx_nombuf += st.tx_nombuf;
        if let Some(err) = rep.error { errors.push(err); }
    }

    println!("METRIC accepted={accepted}");
    println!("METRIC bytes_echoed={echoed}");
    println!("METRIC tx_fast_writes={fast_writes}");
    println!("METRIC tx_fast_wire_packets={fast_wire}");
    match port.device_counters() {
        Ok(dc) => {
            match dc.rx_missed {
                Measurement::Measured(v) => println!("METRIC rx_missed={v}"),
                Measurement::Unmeasured(reason) => eprintln!("mlx5_echo: rx_missed unmeasured: {reason}"),
            }
            println!("METRIC rx_nombuf={}", dc.rx_nombuf);
        }
        Err(err) if err.kind() == io::ErrorKind::Unsupported => {
            eprintln!("mlx5_echo: device_counters unread (unsupported: {err})");
        }
        Err(err) => {
            eprintln!("mlx5_echo: device_counters failed: {err}");
            errors.push(format!("device_counters: {err}"));
        }
    }
    println!("METRIC tx_nombuf={tx_nombuf}");

    drop((flows, port));
    if !errors.is_empty() { return Err(errors.join("; ")); }
    Ok(())
}

fn main() -> ExitCode {
    match parse_args().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) if msg.starts_with("usage:") => { eprintln!("{msg}"); ExitCode::from(2) }
        Err(err) => { eprintln!("mlx5_echo error: {err}"); ExitCode::FAILURE }
    }
}
