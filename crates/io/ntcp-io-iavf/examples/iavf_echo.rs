//! Multi-queue Intel E810 / X710 SR-IOV VF (`iavf` over VFIO-PCI) TCP echo
//! server over `ntcp-native` + `ntcp-io-iavf`.

#[path = "../../ntcp-io/examples/support/echo_server.rs"]
mod echo_server;

use echo_server::{
    CommonArgs, EchoReport, STOP_REQUESTED, format_mac, install_signal_handlers, run_worker,
};
use ntcp_io_iavf::{Port, PortConfig, RxQueueStats, TxQueueStats};
use std::{
    process::ExitCode,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

/// The 32-bit Flex RX timestamp extension covers +/-2.1 s around the cached PHC reading.
const MAINTENANCE_PERIOD: Duration = Duration::from_millis(500);

const USAGE: &str = "usage: iavf_echo --bdf <PCI BDF> --ip <A.B.C.D> \
[--prefix <LEN>] [--gateway <A.B.C.D>] [--neighbor <IP=MAC>]... [--port <PORT>] \
[--mtu <BYTES>] [--queues <N>] [--cpu <N>]... [--rss] [--tso] [--timestamps] \
[--allow-noiommu] [--promiscuous] [--no-checksum-offload] [--require-hugepages] \
[--in-place-tx | --no-in-place-tx] [--duration <SECS>]";

struct Args {
    common: CommonArgs,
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
        common: CommonArgs::default(),
        bdf: String::new(),
        mtu: 1500,
        rss: false,
        timestamps: false,
        allow_noiommu: false,
        promiscuous: false,
        checksum_offload: true,
    };
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        if args.common.parse_flag(&flag, &mut iter)? {
            continue;
        }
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

fn maintain(
    port: &Port,
    workers: &[std::thread::JoinHandle<(EchoReport, IavfStats)>],
) -> Option<String> {
    let mut error = None;
    while !workers.iter().all(|w| w.is_finished()) {
        std::thread::sleep(MAINTENANCE_PERIOD);
        if error.is_some() {
            continue;
        }
        if port.clock().is_some()
            && let Err(err) = port.read_clock()
        {
            eprintln!("iavf_echo: PHC refresh failed: {err}");
        }
        match port.check_events() {
            Ok(events) => {
                for event in events {
                    println!("EVENT {event:?}");
                }
            }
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
    cfg.queues = args.common.queues;
    cfg.mtu = args.mtu;
    cfg.rss = args.rss || args.common.queues > 1;
    cfg.tcp_segmentation = args.common.tso;
    cfg.rx_timestamps = args.timestamps;
    cfg.allow_noiommu = args.allow_noiommu;
    cfg.promiscuous = args.promiscuous;
    cfg.checksum_offload = args.checksum_offload;
    cfg.require_hugepages = args.common.require_hugepages;
    let rx_desc = usize::from(cfg.rx_desc);

    let port = Port::start(cfg).map_err(|e| format!("Port::start({}): {e}", args.bdf))?;
    let (mac, mtu, caps) = (port.mac(), port.mtu(), port.capabilities());

    println!(
        "PORT bdf={} generation={:?} vsi={} mac={} queues={} mtu={} rxdid={} rss={} fdir={} \
         tso={} csum={} ptp_rx_ts={} in_place_tx={}",
        args.bdf,
        caps.generation,
        port.vsi_id(),
        format_mac(mac),
        port.queues(),
        mtu,
        port.rxdid(),
        port.rss().is_some(),
        caps.supports_fdir(),
        port.tcp_segmentation(),
        port.checksum_offload(),
        port.clock().is_some(),
        args.common.in_place_tx,
    );
    if args.timestamps && port.clock().is_none() {
        eprintln!("iavf_echo: PTP RX timestamps unavailable on this VF; continuing without");
    }

    let mut net_cfg = args
        .common
        .network_config(mac, u32::from(mtu), port.clock().is_some());
    net_cfg.tcp.connection.mss = mtu.saturating_sub(40);
    let shared_neighbors = args
        .common
        .shared_neighbors(mac, net_cfg.tcp.max_connections)?;
    let shared_flows = args
        .common
        .shared_flows(port.rss(), rx_desc, usize::from(mtu))?;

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
                    let mut io = qh.into_hosted();
                    io.set_in_place_tx(in_place);
                    Ok(io)
                },
                cfg_clone,
                listen_port,
                sn,
                sf,
                usize::from(q),
                deadline,
                |io| IavfStats {
                    tx: io.tx_queue_stats().clone(),
                    rx: *io.rx_queue_stats(),
                },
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
            rep.queue,
            rep.accepted,
            rep.bytes_echoed,
            rep.tx_fast_writes,
            rep.tx_fast_wire_packets,
            st.rx.packets,
            st.rx.bytes,
            st.rx.multiseg_packets,
            st.rx.error_descs,
            st.rx.rx_nombuf,
            st.tx.doorbells,
            st.tx.packets,
            st.tx.tso_packets,
            st.tx.sge_packets,
            st.tx.bounce_packets,
            st.tx.tx_nombuf,
        );
        accepted += rep.accepted;
        echoed += rep.bytes_echoed;
        fast_writes += rep.tx_fast_writes;
        fast_wire += rep.tx_fast_wire_packets;
        tx_nombuf += st.tx.tx_nombuf;
        if let Some(err) = rep.error {
            errors.push(err);
        }
    }

    println!("METRIC accepted={accepted}");
    println!("METRIC bytes_echoed={echoed}");
    println!("METRIC tx_fast_writes={fast_writes}");
    println!("METRIC tx_fast_wire_packets={fast_wire}");
    match port.device_counters() {
        Ok(c) => {
            println!("METRIC rx_missed={}", c.rx_missed);
            println!("METRIC rx_nombuf={}", c.rx_nombuf);
        }
        Err(err) => eprintln!("iavf_echo: device_counters failed: {err}"),
    }
    println!("METRIC tx_nombuf={tx_nombuf}");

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
            eprintln!("iavf_echo error: {err}");
            ExitCode::FAILURE
        }
    }
}
