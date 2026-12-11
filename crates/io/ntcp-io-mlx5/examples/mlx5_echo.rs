//! Multi-queue ConnectX (`mlx5` DevX) TCP echo server over `ntcp-native` +
//! `ntcp-io-mlx5`.

#[path = "../../ntcp-io/examples/support/echo_server.rs"]
mod echo_server;

use echo_server::{CommonArgs, install_signal_handlers, run_worker};
use ntcp_io_mlx5::{Flow, Port, PortConfig, RxQueueStats, TxQueueStats};
use std::{process::ExitCode, time::Instant};

const USAGE: &str = "usage: mlx5_echo --device <NETDEV|PCI|IBDEV> --local-ip <A.B.C.D> \
[--prefix <LEN>] [--gateway <A.B.C.D>] [--neighbor <IP=MAC>]... [--port <PORT>] \
[--queues <N>] [--cpu <N>]... [--isolate | --no-isolate] [--lro] [--tso] \
[--require-hugepages] [--in-place-tx | --no-in-place-tx] \
[--rx-timestamps] [--tx-timestamps] [--duration <SECS>]";

struct Args {
    common: CommonArgs,
    device: String,
    isolate: bool,
    lro: bool,
    rx_timestamps: bool,
    tx_timestamps: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        common: CommonArgs::default(),
        device: String::new(),
        isolate: true,
        lro: false,
        rx_timestamps: false,
        tx_timestamps: false,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        if args.common.parse_flag(&flag, &mut iter)? {
            continue;
        }
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--device" | "--dev" => args.device = value()?,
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
struct Mlx5Stats {
    tx_nombuf: u64,
    tx: TxQueueStats,
    rx: RxQueueStats,
}

fn run(args: Args) -> Result<(), String> {
    install_signal_handlers();

    let mut cfg = PortConfig::new(&args.device);
    cfg.queues = args.common.queues;
    cfg.isolate = args.isolate;
    cfg.rss = args.common.queues > 1;
    cfg.tcp_lro = args.lro;
    cfg.tcp_segmentation = args.common.tso;
    cfg.require_hugepages = args.common.require_hugepages;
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
        args.common.in_place_tx,
    );

    let mut flows: Vec<Flow> = Vec::new();
    if args.common.queues > 1 {
        flows.push(
            port.steer_ipv4_rss(args.common.local_ip)
                .map_err(|e| format!("steer_ipv4_rss({}): {e}", args.common.local_ip))?,
        );
    } else if args.isolate {
        flows.push(
            port.steer_ipv4(args.common.local_ip, 0)
                .map_err(|e| format!("steer_ipv4({}): {e}", args.common.local_ip))?,
        );
        flows.push(port.steer_arp(0).map_err(|e| format!("steer_arp(0): {e}"))?);
    }

    let net_cfg = args.common.network_config(mac, mtu, args.rx_timestamps);
    let shared_neighbors = args
        .common
        .shared_neighbors(mac, net_cfg.tcp.max_connections)?;
    let rss = if args.common.queues > 1 {
        port.rss().map_err(|e| format!("Port::rss: {e}"))?
    } else {
        None
    };
    let shared_flows = args.common.shared_flows(rss, rx_desc, mtu as usize)?;

    let deadline = args.common.duration.map(|d| Instant::now() + d);
    let mut handles = Vec::with_capacity(usize::from(args.common.queues));
    for q in 0..args.common.queues {
        let qh = port.take_queue(q).map_err(|e| format!("take_queue({q}): {e}"))?;
        let cpu = args.common.cpus.get(usize::from(q)).copied();
        let cfg_clone = net_cfg.clone();
        let (listen_port, in_place) = (args.common.port, args.common.in_place_tx);
        let (sn, sf) = (shared_neighbors.clone(), shared_flows.clone());
        handles.push(std::thread::spawn(move || {
            run_worker(
                qh.queue(),
                cpu,
                move || {
                    let mut io = qh.attach().map_err(|e| e.to_string())?;
                    io.set_in_place_tx(in_place);
                    Ok(io)
                },
                cfg_clone,
                listen_port,
                sn,
                sf,
                usize::from(q),
                deadline,
                |io| Mlx5Stats {
                    tx_nombuf: io.tx_nombuf(),
                    tx: io.tx_queue_stats().clone(),
                    rx: io.rx_queue_stats().clone(),
                },
            )
        }));
    }

    let (mut accepted, mut echoed, mut fast_writes, mut fast_wire, mut tx_nombuf) = (0, 0, 0, 0, 0);
    let mut errors = Vec::new();
    for h in handles {
        let (rep, st) = h.join().map_err(|_| "worker thread panicked".to_owned())?;
        println!(
            "QUEUE q={} accepted={} echoed={} fast_writes={} fast_wire_pkts={} rx_pkts={} lro={} \
             comp_cqe={} tx_db={} empw_wqe={} empw_pkts={} lso={} tx_nombuf={}",
            rep.queue,
            rep.accepted,
            rep.bytes_echoed,
            rep.tx_fast_writes,
            rep.tx_fast_wire_packets,
            st.rx.packets,
            st.rx.lro_packets,
            st.rx.compressed_cqes,
            st.tx.doorbells,
            st.tx.empw_wqes,
            st.tx.empw_packets,
            st.tx.lso_wqes,
            st.tx_nombuf,
        );
        accepted += rep.accepted;
        echoed += rep.bytes_echoed;
        fast_writes += rep.tx_fast_writes;
        fast_wire += rep.tx_fast_wire_packets;
        tx_nombuf += st.tx_nombuf;
        if let Some(err) = rep.error {
            errors.push(err);
        }
    }

    let dev_counters = port.device_counters();
    println!("METRIC accepted={accepted}");
    println!("METRIC bytes_echoed={echoed}");
    println!("METRIC tx_fast_writes={fast_writes}");
    println!("METRIC tx_fast_wire_packets={fast_wire}");
    println!("METRIC rx_missed={}", dev_counters.rx_missed);
    println!("METRIC rx_nombuf={}", dev_counters.rx_nombuf);
    println!("METRIC tx_nombuf={tx_nombuf}");

    drop(flows);
    drop(port);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(())
}

fn main() -> ExitCode {
    match parse_args().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) if msg.starts_with("usage:") => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("mlx5_echo error: {err}");
            ExitCode::FAILURE
        }
    }
}
