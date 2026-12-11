//! Closed-loop xylem-echo client on a DPDK port over `ntcp-native` + `ntcp-io-dpdk`.

#[path = "../../ntcp-io/examples/support/rpc_client.rs"]
mod rpc_client;

use ntcp_io::{ClockCalibration, PacketIo};
use ntcp_io_dpdk::{Eal, Flow, Port, PortConfig, QueueHandle, RssAlgorithm};
use ntcp_native::{
    DEFAULT_FLOW_KEY, FlowOwnership, SharedFlowLimits, SharedFlows, SharedNeighbors,
};
use rpc_client::{
    Finished, REQUEST_LEN, RpcReport, affinity, build_network, build_shared_neighbors, first_cpu,
    format_mac, now_ns, parse_neighbor, print_base_metrics, random_secret, run_exchange,
    serve_others, set_affinity, single_cpu,
};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    process::ExitCode,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

const CALIBRATION_WINDOW: usize = 32;
const MAX_REQUEST: usize = 1 << 24;
const TAG_PREFIX: u16 = 0xC000;
const TAG_MASK: u16 = 0xC000;
const PORT_RULES_FIRST: [&str; 2] = ["mlx5_pci", "mlx5_auxiliary"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Steering {
    Auto,
    Rules,
    Rss,
    Off,
}

struct Args {
    dev: String,
    eal: Vec<String>,
    ips: Vec<Ipv4Addr>,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    neighbors: Vec<(Ipv4Addr, [u8; 6])>,
    server: SocketAddrV4,
    connections: usize,
    duration: Duration,
    request_size: usize,
    isolate: bool,
    rx_timestamps: bool,
    cpus: Vec<usize>,
    members: Option<usize>,
    steering: Steering,
}

const USAGE: &str = "usage: dpdk_echo --dev DEVARGS [--eal ARG]... --ip A.B.C.D [--ip ...] \
--prefix LEN [--gateway A.B.C.D] [--neighbor A.B.C.D=MAC]... --server IP:PORT \
[--connections N] [--duration SECS] [--request-size OCTETS] [--isolate] [--rx-timestamps] \
[--cpu N]... [--members N [--steering auto|rules|rss|none]] [--secret-from-urandom]";

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        dev: String::new(),
        eal: Vec::new(),
        ips: Vec::new(),
        prefix: 0,
        gateway: None,
        neighbors: Vec::new(),
        server: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        connections: 1,
        duration: Duration::from_secs(10),
        request_size: REQUEST_LEN,
        isolate: false,
        rx_timestamps: false,
        cpus: Vec::new(),
        members: None,
        steering: Steering::Auto,
    };
    let mut steering = false;
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        let bad = |what: &str| format!("bad {flag} {what}");
        match flag.as_str() {
            "--dev" => args.dev = value()?,
            "--eal" => args.eal.push(value()?),
            "--ip" => args.ips.push(value()?.parse().map_err(|_| bad("address"))?),
            "--prefix" => args.prefix = value()?.parse().map_err(|_| bad("length"))?,
            "--gateway" => args.gateway = Some(value()?.parse().map_err(|_| bad("address"))?),
            "--neighbor" => args.neighbors.push(parse_neighbor(&value()?)?),
            "--server" => args.server = value()?.parse().map_err(|_| bad("IP:PORT"))?,
            "--connections" => args.connections = value()?.parse().map_err(|_| bad("count"))?,
            "--duration" => {
                let s: f64 = value()?.parse().map_err(|_| bad("seconds"))?;
                args.duration = Duration::try_from_secs_f64(s).map_err(|_| bad("seconds"))?;
            }
            "--request-size" => {
                args.request_size = value()?.parse().map_err(|_| bad("octets"))?;
                if !(REQUEST_LEN..=MAX_REQUEST).contains(&args.request_size) {
                    return Err(bad(&format!("octets ({REQUEST_LEN} to {MAX_REQUEST})")));
                }
            }
            "--isolate" => args.isolate = true,
            "--rx-timestamps" => args.rx_timestamps = true,
            "--cpu" => args.cpus.push(value()?.parse().map_err(|_| bad("CPU"))?),
            "--members" => args.members = Some(value()?.parse().map_err(|_| bad("count"))?),
            "--steering" => {
                args.steering = match value()?.as_str() {
                    "auto" => Steering::Auto,
                    "rules" => Steering::Rules,
                    "rss" => Steering::Rss,
                    "none" => Steering::Off,
                    _ => return Err(bad("mode (auto, rules, rss or none)")),
                };
                steering = true;
            }
            "--secret-from-urandom" => {}
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    if args.dev.is_empty() || args.ips.is_empty() || args.prefix == 0 || args.server.port() == 0 {
        return Err(USAGE.into());
    }
    if let Some(members) = args.members {
        if args.ips.len() != 1 || members == 0 || args.connections < members {
            return Err("--members needs one --ip, and --connections at least --members".into());
        }
        if !args.cpus.is_empty() && args.cpus.len() != members {
            return Err("--cpu given once per member".into());
        }
        if members > usize::from(u16::MAX) {
            return Err("too many members".into());
        }
        return Ok(args);
    }
    if steering {
        return Err("--steering requires --members".into());
    }
    if args.connections == 0 || !args.cpus.is_empty() && args.cpus.len() != args.ips.len() {
        return Err("--connections must be positive and --cpu given once per --ip".into());
    }
    if args.ips.len() > usize::from(u16::MAX) {
        return Err("too many addresses".into());
    }
    Ok(args)
}

fn is_pci(devargs: &str) -> bool {
    let name = devargs.split(',').next().unwrap_or("");
    let Some((head, function)) = name.rsplit_once('.') else {
        return false;
    };
    let fields: Vec<_> = head.split(':').collect();
    matches!(fields.len(), 2 | 3)
        && fields
            .iter()
            .chain([&function])
            .all(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_hexdigit()))
}

struct Worker {
    index: usize,
    ip: Ipv4Addr,
    handle: QueueHandle,
    cpu: Option<libc::cpu_set_t>,
    neighbors: SharedNeighbors,
    secret: [u8; 32],
    connections: usize,
    flows: Option<(SharedFlows, usize)>,
    finished: Finished,
}

fn names_every_member(reta: &[u16], members: usize) -> bool {
    (0..members).all(|m| reta.iter().any(|&q| usize::from(q) == m))
}

fn spread(port: &Port, members: usize) -> Result<ntcp_io_dpdk::Rss, String> {
    let read = || match port.rss() {
        Ok(Some(rss)) => {
            let mut entries = vec![0; members];
            for &q in &rss.reta {
                if let Some(c) = entries.get_mut(usize::from(q)) {
                    *c += 1;
                }
            }
            eprintln!(
                "RSS key={} octets algorithm={:?} tcp={} ipv4={} fragments={} reta={entries:?}",
                rss.key.len(), rss.algorithm, rss.ipv4_tcp, rss.ipv4, rss.ipv4_fragments
            );
            Ok(rss)
        }
        Ok(None) => Err("the port spreads nothing by rss".to_owned()),
        Err(err) => Err(format!("rss state unreadable: {err}")),
    };
    let rss = read()?;
    if names_every_member(&rss.reta, members) {
        return Ok(rss);
    }
    let table: Vec<u16> = (0..rss.reta.len()).map(|e| (e % members) as u16).collect();
    port.set_reta(&table)
        .map_err(|e| format!("the reta misses a member and cannot be rewritten: {e}"))?;
    eprintln!("RSS reta rewritten round-robin");
    read()
}

fn usable(rss: ntcp_io_dpdk::Rss, members: usize) -> Result<(Vec<u8>, Vec<usize>), String> {
    match rss.algorithm {
        RssAlgorithm::Toeplitz => {}
        RssAlgorithm::Default => eprintln!("RSS algorithm unreported: assuming toeplitz"),
        other => return Err(format!("the device hashes with {other:?}, not toeplitz")),
    }
    if !rss.ipv4_tcp {
        return Err("the device does not hash ipv4 tcp ports".into());
    }
    if rss.key.len() < 16 {
        return Err(format!("the rss key has only {} octets", rss.key.len()));
    }
    if !rss.reta.len().is_power_of_two() {
        return Err(format!("the reta has {} entries", rss.reta.len()));
    }
    if rss.reta.iter().any(|&q| usize::from(q) >= members) {
        return Err("the reta names a queue no member drives".into());
    }
    if !names_every_member(&rss.reta, members) {
        return Err("the reta misses a member".into());
    }
    Ok((rss.key, rss.reta.into_iter().map(usize::from).collect()))
}

fn tag_rules(port: &Port, flows: &SharedFlows, ip: Ipv4Addr, isolate: bool) -> Result<Vec<Flow>, String> {
    if isolate {
        let driver = port.driver_name().map_err(|e| format!("driver: {e}"))?;
        if !PORT_RULES_FIRST.contains(&driver.as_str()) {
            return Err(format!("isolated {driver} may match ipv4 rule before port rules"));
        }
    }
    let members = flows.limits().members;
    let mut rules = Vec::with_capacity(members + 1);
    for member in 0..members {
        let (value, mask) = flows.port_rule(member).ok_or("no tagged ports")?;
        let flow = port
            .steer_tcp_port(ip, value, mask, member as u16)
            .map_err(|e| format!("member {member}'s rule {value:#06x}/{mask:#06x}: {e}"))?;
        eprintln!("FLOW {ip} tcp dst port {value:#06x}/{mask:#06x} -> queue {member}");
        rules.push(flow);
    }
    if isolate {
        rules.push(port.steer_ipv4(ip, 0).map_err(|e| format!("steer {ip} to queue 0: {e}"))?);
        eprintln!("FLOW {ip} -> queue 0, after the port rules");
    }
    Ok(rules)
}

fn steer(port: &Port, args: &Args, limits: SharedFlowLimits) -> Result<(SharedFlows, Steering, Vec<Flow>), String> {
    let (members, ip) = (limits.members, args.ips[0]);
    let mirror = if args.steering == Steering::Off {
        Err("requested".to_owned())
    } else {
        spread(port, members).and_then(|rss| usable(rss, members))
    };
    let (key, table) = match &mirror {
        Ok(hash) => hash.clone(),
        Err(why) if args.steering == Steering::Rss => return Err(format!("--steering rss: {why}")),
        Err(_) => (
            DEFAULT_FLOW_KEY.to_vec(),
            (0..members.next_power_of_two().max(128)).map(|e| e % members).collect(),
        ),
    };
    if matches!(args.steering, Steering::Rules | Steering::Auto) {
        let ownership = FlowOwnership::TaggedPorts {
            key: key.clone(),
            table: table.clone(),
            prefix: TAG_PREFIX,
            prefix_mask: TAG_MASK,
        };
        let tagged = SharedFlows::new(ownership, limits)
            .map_err(|e| format!("shared flows: {e}"))
            .and_then(|f| Ok((tag_rules(port, &f, ip, args.isolate)?, f)));
        match tagged {
            Ok((rules, flows)) => {
                eprintln!("STEERING rules: tagged ports by rule");
                return Ok((flows, Steering::Rules, rules));
            }
            Err(why) if args.steering == Steering::Rules => return Err(format!("--steering rules: {why}")),
            Err(why) => eprintln!("STEERING rules refused: {why}"),
        }
    }
    let flows = SharedFlows::new(FlowOwnership::Hash { key, table }, limits)
        .map_err(|e| format!("shared flows: {e}"))?;
    match mirror {
        Ok(_) => {
            eprintln!("STEERING rss: the device's key and table");
            Ok((flows, Steering::Rss, Vec::new()))
        }
        Err(why) => {
            eprintln!("STEERING none ({why}): ntcp's key, software handoff");
            let mut rules = Vec::new();
            if args.isolate {
                rules.push(port.steer_ipv4(ip, 0).map_err(|e| format!("steer {ip} to queue 0: {e}"))?);
                eprintln!("FLOW {ip} -> queue 0");
            }
            Ok((flows, Steering::Off, rules))
        }
    }
}

fn serve(mut worker: Worker, original: libc::cpu_set_t, args: &Args) -> RpcReport {
    let mut report = RpcReport::default();
    let res = (|| -> Result<(), String> {
        set_affinity(worker.cpu.as_ref().unwrap_or(&original))
            .map_err(|e| format!("sched_setaffinity: {e}"))?;
        let queue = worker.handle.attach().map_err(|e| format!("attach: {e}"))?;
        let clock = queue.clock();
        report.tso = queue
            .tcp_segmentation_capabilities()
            .map(|c| (c.max_aggregate_len, c.allow_psh));
        let mut calibration = ClockCalibration::new(CALIBRATION_WINDOW).unwrap();
        let calibrate = match queue.read_clock() {
            Ok(_) => true,
            Err(err) => {
                report.clock = Some(format!("no clock calibration and no hardware RTT: {err}"));
                false
            }
        };
        if calibrate && clock.is_none() {
            report.clock = Some("device clock readable, but RX timestamps are off".into());
        }
        let mut net = build_network(
            worker.ip,
            args.prefix,
            args.gateway,
            &args.neighbors,
            worker.connections,
            true,
            queue,
            worker.secret,
            &worker.neighbors,
            worker.flows.as_ref().map(|(f, m)| (f, *m)),
        )?;
        report.connections = worker.connections;
        let outcome = run_exchange(
            &mut net,
            args.server,
            args.duration,
            args.request_size,
            worker.connections,
            worker.index,
            true,
            clock,
            calibrate.then_some(&mut calibration),
            |q| q.read_clock(),
            &mut report,
        );
        worker.finished.mark();
        serve_others(&mut net, &worker.finished);
        report.counters = net.counters();
        report.fit = calibration.fit().copied();
        outcome
    })();
    if let Err(err) = res {
        report.errors.push(err);
    }
    report
}

fn summarize(reports: &[RpcReport], neighbors: &SharedNeighbors, steering: Option<Steering>) -> bool {
    let (requests, errors) = print_base_metrics(reports, neighbors, true);
    let sum = |f: fn(&RpcReport) -> u64| -> u64 { reports.iter().map(f).sum() };
    if let Some(steering) = steering {
        for (i, r) in reports.iter().enumerate() {
            eprintln!(
                "MEMBER {i} connections={} handed_off={} handoffs_received={} handoffs_dropped={} \
                 tso={} segmented={} segmentation_refused={}",
                r.connections, r.counters.handed_off, r.counters.handoffs_received,
                r.counters.handoffs_dropped, r.tso.is_some(), r.counters.segmented, r.counters.segmentation_refused
            );
        }
        println!("METRIC handed_off={}", sum(|r| r.counters.handed_off));
        println!("METRIC handoffs_received={}", sum(|r| r.counters.handoffs_received));
        println!("METRIC handoffs_dropped={}", sum(|r| r.counters.handoffs_dropped));
        let code = match steering {
            Steering::Off => 1,
            Steering::Rss => 2,
            Steering::Rules => 3,
            Steering::Auto => unreachable!("auto resolves at start"),
        };
        println!("METRIC steering={code}");
    }
    println!("METRIC echoed_bytes={}", sum(|r| r.echoed));
    println!("METRIC tso_queues={}", reports.iter().filter(|r| r.tso.is_some()).count());
    println!("METRIC segmented={}", sum(|r| r.counters.segmented));
    println!("METRIC segmentation_refused={}", sum(|r| r.counters.segmentation_refused));
    println!("METRIC transmitted={}", sum(|r| r.counters.transmitted));
    println!("METRIC received={}", sum(|r| r.counters.received));
    let port_max = |f: fn(&ntcp_native::Counters) -> u64| reports.iter().map(|r| f(&r.counters)).max().unwrap_or(0);
    println!("METRIC rx_nombuf={}", port_max(|c| c.rx_nombuf));
    println!("METRIC rx_missed={}", port_max(|c| c.rx_missed));
    println!("METRIC tx_nombuf={}", sum(|r| r.counters.tx_nombuf));
    for (i, r) in reports.iter().enumerate() {
        let c = &r.counters;
        println!("METRIC t{i}_tso={}", u8::from(r.tso.is_some()));
        if let Some((len, psh)) = r.tso {
            println!("METRIC t{i}_tso_max_aggregate_len={len}");
            println!("METRIC t{i}_tso_psh={}", u8::from(psh));
        }
        println!("METRIC t{i}_connections={}", r.connections);
        println!("METRIC t{i}_requests={}", r.requests);
        println!("METRIC t{i}_echoed_bytes={}", r.echoed);
        println!("METRIC t{i}_segmented={}", c.segmented);
        println!("METRIC t{i}_segmentation_refused={}", c.segmentation_refused);
        println!("METRIC t{i}_transmitted={}", c.transmitted);
        println!("METRIC t{i}_received={}", c.received);
        println!("METRIC t{i}_discarded={}", c.discarded);
        println!("METRIC t{i}_backend_backpressure={}", c.backend_backpressure);
        println!("METRIC t{i}_tx_nombuf={}", c.tx_nombuf);
        println!("METRIC t{i}_arp_sent={}", c.arp_sent);
        println!("METRIC t{i}_arp_received={}", c.arp_received);
        println!("METRIC t{i}_handed_off={}", c.handed_off);
        println!("METRIC t{i}_handoffs_received={}", c.handoffs_received);
        println!("METRIC t{i}_handoffs_dropped={}", c.handoffs_dropped);
        println!("METRIC t{i}_calibration_rejected={}", r.calibration_rejected);
        if let Some(fit) = r.fit {
            println!("METRIC t{i}_calibration_rate={:.9}", fit.rate());
            println!("METRIC t{i}_residual_rms_ns={:.1}", fit.residual_rms());
            println!("METRIC t{i}_max_residual_ns={:.1}", fit.max_residual());
            println!("METRIC t{i}_inliers={}", fit.inliers());
            println!("METRIC t{i}_outliers={}", fit.outliers());
        }
    }
    println!("METRIC errors={errors}");
    errors == 0 && requests != 0
}

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let original = affinity()?;
    let mut eal_args = vec![
        if is_pci(&args.dev) { "-a" } else { "--vdev" }.to_owned(),
        args.dev.clone(),
    ];
    if !is_pci(&args.dev) && !args.eal.iter().any(|a| a == "--no-pci") {
        eal_args.push("--no-pci".to_owned());
    }
    let names_lcores = args.eal.iter().any(|a| {
        ["-l", "-c", "--lcores", "-L"].iter().any(|f| a == f || a.starts_with(&format!("{f}=")))
            || a.starts_with("-l") && a.len() > 2
    });
    if !names_lcores {
        let cpu = first_cpu(&original).ok_or("empty CPU affinity")?;
        eal_args.push(format!("--lcores=0@{cpu}"));
    }
    eal_args.extend(args.eal.iter().cloned());
    eprintln!("EAL {}", eal_args.join(" "));
    let eal = Eal::init(eal_args)?;

    let threads = args.members.unwrap_or(args.ips.len());
    let mut config = PortConfig::new(args.dev.clone());
    config.queues = threads as u16;
    config.isolate = args.isolate;
    config.rx_timestamps = args.rx_timestamps;
    config.tcp_segmentation = true;
    config.rss = args.members.is_some()
        && match args.steering {
            Steering::Rss => true,
            Steering::Auto | Steering::Rules => !args.isolate,
            Steering::Off => false,
        };
    let port = match Port::start(eal, config.clone()) {
        Err(err) if config.rss && args.steering != Steering::Rss => {
            eprintln!("STEERING rss refused at start ({err}); starting without");
            config.rss = false;
            Port::start(eal, config.clone())?
        }
        port => port?,
    };
    let mac = port.mac_address()?;
    eprintln!(
        "PORT {} mac={} queues={} clock={:?} tso={}",
        port.port_id(), format_mac(mac), port.queues(), port.clock(), port.tcp_segmentation()
    );

    let steered = match args.members {
        Some(members) => {
            let limits = SharedFlowLimits {
                members,
                inbox_packets: usize::from(config.rx_desc),
                packet_bytes: usize::from(config.mtu),
                redirected_flows: 0,
                ..SharedFlowLimits::default()
            };
            Some(steer(&port, &args, limits)?)
        }
        None => None,
    };
    let shares: Vec<usize> = match args.members {
        Some(m) => (0..m).map(|k| args.connections / m + usize::from(k < args.connections % m)).collect(),
        None => vec![args.connections; threads],
    };
    let neighbors = build_shared_neighbors(mac, threads, &shares, args.neighbors.len())?;

    let (mut rules, mut shared) = (Vec::new(), None);
    if let Some((flows, steering, installed)) = steered {
        rules = installed;
        shared = Some((flows, steering));
    } else {
        for (queue, &ip) in args.ips.iter().enumerate() {
            match port.steer_ipv4(ip, queue as u16) {
                Ok(flow) => {
                    eprintln!("FLOW {ip} -> queue {queue}");
                    rules.push(flow);
                }
                Err(err) if !args.isolate && threads == 1 => {
                    eprintln!("FLOW {ip} not installed ({err}); queue 0 receives all traffic");
                }
                Err(err) => return Err(format!("steer {ip} to queue {queue}: {err}").into()),
            }
        }
    }

    let common = shared.as_ref().map(|_| random_secret()).transpose()?;
    let args = Arc::new(args);
    let finished = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for (index, &connections) in shares.iter().enumerate() {
        let worker = Worker {
            index,
            ip: args.ips[if shared.is_some() { 0 } else { index }],
            handle: port.take_queue(index as u16)?,
            cpu: args.cpus.get(index).map(|&c| single_cpu(c)).transpose()?,
            neighbors: neighbors.clone(),
            secret: match common {
                Some(s) => s,
                None => random_secret()?,
            },
            connections,
            flows: shared.as_ref().map(|(f, _)| (f.clone(), index)),
            finished: Finished::new(finished.clone(), shares.len()),
        };
        let args = args.clone();
        workers.push(std::thread::Builder::new().name(format!("ntcp-q{index}")).spawn(move || serve(worker, original, &args))?);
    }
    let reports: Vec<RpcReport> = workers
        .into_iter()
        .enumerate()
        .map(|(i, w)| {
            w.join().unwrap_or_else(|_| RpcReport {
                errors: vec![format!("worker {i} panicked")],
                ..RpcReport::default()
            })
        })
        .collect();
    drop(rules);
    Ok(summarize(&reports, &neighbors, shared.map(|(_, s)| s)))
}

fn main() -> ExitCode {
    now_ns();
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("dpdk_echo: {error}");
            ExitCode::FAILURE
        }
    }
}
