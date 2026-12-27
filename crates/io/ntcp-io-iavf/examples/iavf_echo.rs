//! Multi-queue Intel E810 / X710 SR-IOV VF (`iavf` over VFIO-PCI) TCP echo server.

use ntcp_io::{
    Measurement, PacketIo, Rss,
    example_support::{
        EchoArgs, EchoReport, NANOS, STOP_REQUESTED, format_mac, install_signal_handlers, now_ns,
        pin_cpu, random_secret,
    },
};
use ntcp_io_iavf::{PfEvent, Port, PortConfig, RxQueueStats, TxQueueStats};
use ntcp_native::{
    BufferMemory, CallerTimebase, ConnId, DEFAULT_FLOW_KEY, EthernetNextHop, Event, FlowOwnership, Link,
    Network, NetworkConfig, ReadOutcome, SharedFlowLimits, SharedFlows, SharedNeighborLimits,
    SharedNeighbors, WorkBudget,
};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    process::ExitCode,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

const MAINTENANCE_PERIOD: Duration = Duration::from_millis(500);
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

const USAGE: &str = "usage: iavf_echo --bdf <PCI BDF> --ip <A.B.C.D> \
[--prefix <LEN>] [--gateway <A.B.C.D>] [--neighbor <IP=MAC>]... [--port <PORT>] \
[--mtu <BYTES>] [--queues <N>] [--cpu <N>]... [--rss] [--tso] [--timestamps] \
[--allow-noiommu] [--promiscuous] [--no-checksum-offload] [--require-hugepages] \
[--in-place-tx | --no-in-place-tx] [--duration <SECS>] \
[--buffer-bytes <PER QUEUE, 268435456>]";

struct Args {
    common: EchoArgs,
    bdf: String,
    mtu: u16,
    rss: bool,
    timestamps: bool,
    allow_noiommu: bool,
    promiscuous: bool,
    checksum_offload: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        common: EchoArgs::default(), bdf: String::new(), mtu: 1500, rss: false,
        timestamps: false, allow_noiommu: false, promiscuous: false, checksum_offload: true,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        if args.common.parse_flag(&flag, &mut iter)? { continue; }
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--bdf" | "--device" | "--dev" => args.bdf = value()?,
            "--mtu" => args.mtu = value()?.parse().map_err(|_| "bad --mtu".to_owned())?,
            "--rss" => args.rss = true,
            "--timestamps" | "--rx-timestamps" => args.timestamps = true,
            "--allow-noiommu" => args.allow_noiommu = true,
            "--promiscuous" => args.promiscuous = true,
            "--no-checksum-offload" => args.checksum_offload = false,
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    args.common.validate(!args.bdf.is_empty(), USAGE)?;
    Ok(args)
}

#[derive(Default)]
struct IavfStats {
    tx: TxQueueStats,
    rx: RxQueueStats,
}

fn maintain(port: &Port, workers: &[std::thread::JoinHandle<(EchoReport, IavfStats)>]) -> Option<String> {
    let mut error = None;
    while !workers.iter().all(|w| w.is_finished()) {
        std::thread::sleep(MAINTENANCE_PERIOD);
        if error.is_some() { continue; }
        if port.clock().is_some() && let Err(err) = port.read_clock() {
            eprintln!("iavf_echo: PHC refresh failed: {err}");
        }
        match port.check_events() {
            Ok(events) => for event in events {
                match event {
                    PfEvent::LinkChange { link_up, link_speed_mbps, severity } => {
                        println!("EVENT link_up={link_up} speed_mbps={link_speed_mbps} severity={severity}");
                    }
                    PfEvent::ResetImpending { severity } | PfEvent::PfDriverClose { severity } => {
                        println!("EVENT {event:?} severity={severity}");
                    }
                    PfEvent::Unknown { .. } => println!("EVENT {event:?}"),
                }
            },
            Err(err) => eprintln!("iavf_echo: check_events failed: {err}"),
        }
        if port.reset_detected() {
            error = Some("PF reset the VF; queues stopped".to_owned());
            STOP_REQUESTED.store(true, Ordering::Relaxed);
        }
    }
    error
}

fn run(args: Args) -> Result<(), String> {
    install_signal_handlers();

    let mut cfg = PortConfig::new(&args.bdf);
    (cfg.queues, cfg.mtu, cfg.rss, cfg.tcp_segmentation) = (args.common.queues, args.mtu, args.rss || args.common.queues > 1, args.common.tso);
    (cfg.rx_timestamps, cfg.allow_noiommu, cfg.promiscuous, cfg.checksum_offload, cfg.require_hugepages) =
        (args.timestamps, args.allow_noiommu, args.promiscuous, args.checksum_offload, args.common.require_hugepages);
    let rx_desc = usize::from(cfg.rx_desc);

    let port = Port::start(cfg).map_err(|e| format!("Port::start({}): {e}", args.bdf))?;
    let (mac, mtu, caps) = (port.mac(), port.mtu(), port.capabilities());

    println!(
        "PORT bdf={} generation={:?} vsi={} mac={} queues={} mtu={} rxdid={} rss={} fdir={} \
         tso={} csum={} ptp_rx_ts={} in_place_tx={}",
        args.bdf, caps.generation, port.vsi_id(), format_mac(mac), port.queues(), mtu,
        port.rxdid(), port.rss().is_some(), caps.supports_fdir(), port.tcp_segmentation(),
        port.checksum_offload(), port.clock().is_some(), args.common.in_place_tx,
    );
    if args.timestamps && port.clock().is_none() {
        eprintln!("iavf_echo: PTP RX timestamps unavailable on this VF; continuing without");
    }

    let mut net_cfg = network_config(&args.common, mac, u32::from(mtu), port.clock().is_some());
    net_cfg.tcp.connection.mss = mtu.saturating_sub(40);
    let shared_neighbors = shared_neighbors(&args.common, mac, net_cfg.tcp.max_connections)?;
    let shared_flows = shared_flows(&args.common, port.rss(), rx_desc, usize::from(mtu))?;

    let deadline = args.common.duration.map(|d| Instant::now() + d);
    let mut handles = Vec::with_capacity(usize::from(args.common.queues));
    for q in 0..args.common.queues {
        let qh = port.take_queue(q).map_err(|e| format!("take_queue({q}): {e}"))?;
        let cpu = args.common.cpus.get(usize::from(q)).copied();
        let (cfg_clone, listen_port, in_place) = (net_cfg.clone(), args.common.port, args.common.in_place_tx);
        let (sn, sf) = (shared_neighbors.clone(), shared_flows.clone());
        handles.push(std::thread::spawn(move || {
            run_worker(
                qh.queue(), cpu,
                move || { let mut io = qh.into_hosted(); io.set_in_place_tx(in_place); Ok(io) },
                cfg_clone, listen_port, sn, sf, usize::from(q), deadline,
                |io| IavfStats { tx: io.tx_queue_stats().clone(), rx: *io.rx_queue_stats() },
            )
        }));
    }

    let mut errors: Vec<String> = maintain(&port, &handles).into_iter().collect();
    let (mut accepted, mut echoed, mut fast_writes, mut fast_wire, mut tx_nombuf) = (0, 0, 0, 0, 0);
    for h in handles {
        let (rep, st) = h.join().map_err(|_| "worker thread panicked".to_owned())?;
        println!(
            "QUEUE q={} accepted={} echoed={} fast_writes={} fast_wire_pkts={} rx_pkts={} \
             rx_bytes={} rx_multiseg={} rx_err_desc={} rx_nombuf={} tx_db={} tx_pkts={} tso={} \
             sge={} bounce={} tx_nombuf={}",
            rep.queue, rep.accepted, rep.bytes_echoed, rep.tx_fast_writes, rep.tx_fast_wire_packets,
            st.rx.packets, st.rx.bytes, st.rx.multiseg_packets, st.rx.error_descs, st.rx.rx_nombuf,
            st.tx.doorbells, st.tx.packets, st.tx.tso_packets, st.tx.sge_packets, st.tx.bounce_packets,
            st.tx.tx_nombuf,
        );
        accepted += rep.accepted;
        echoed += rep.bytes_echoed;
        fast_writes += rep.tx_fast_writes;
        fast_wire += rep.tx_fast_wire_packets;
        tx_nombuf += st.tx.tx_nombuf;
        if let Some(err) = rep.error { errors.push(err); }
    }

    println!("METRIC accepted={accepted}");
    println!("METRIC bytes_echoed={echoed}");
    println!("METRIC tx_fast_writes={fast_writes}");
    println!("METRIC tx_fast_wire_packets={fast_wire}");
    match port.device_counters() {
        Ok(c) => {
            match c.rx_missed {
                Measurement::Measured(v) => println!("METRIC rx_missed={v}"),
                Measurement::Unmeasured(reason) => eprintln!("iavf_echo: rx_missed unmeasured: {reason}"),
            }
            println!("METRIC rx_nombuf={}", c.rx_nombuf);
        }
        Err(err) => { eprintln!("iavf_echo: device_counters failed: {err}"); errors.push(format!("device_counters: {err}")); }
    }
    println!("METRIC tx_nombuf={tx_nombuf}");

    drop(port);
    if !errors.is_empty() { return Err(errors.join("; ")); }
    Ok(())
}

fn main() -> ExitCode {
    match parse_args().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) if msg.starts_with("usage:") => { eprintln!("{msg}"); ExitCode::from(2) }
        Err(err) => { eprintln!("iavf_echo error: {err}"); ExitCode::FAILURE }
    }
}
