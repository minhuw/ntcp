//! Closed-loop xylem-echo client on an AF_XDP port over `ntcp-native` + `ntcp-io-af-xdp`.

#[path = "../../ntcp-io/examples/support/rpc_client.rs"]
mod rpc_client;

use ntcp_io_af_xdp::{
    Port, PortConfig, QueueHandle, Rss, RssFields, RssFunction, Rule, XdpMode,
};
use ntcp_native::{
    DEFAULT_FLOW_KEY, FlowOwnership, SharedFlowLimits, SharedFlows, SharedNeighbors,
};
use rpc_client::{
    Finished, REQUEST_LEN, RpcReport, build_network, build_shared_neighbors, format_mac, now_ns,
    parse_neighbor, print_base_metrics, random_secret, run_exchange, serve_others, set_affinity,
    single_cpu,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    process::ExitCode,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

const PORT_TAG: u16 = 0xC000;
const MIN_FLOW_KEY: usize = 16;
const ROUND_ROBIN_ENTRIES: usize = 128;
const STEERING_PER_ADDRESS: u8 = 0;
const STEERING_RULES: u8 = 1;
const STEERING_RSS: u8 = 2;
const STEERING_NONE: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Steering {
    Auto,
    Rules,
    Rss,
    Software,
}

struct Args {
    dev: String,
    mode: XdpMode,
    ips: Vec<Ipv4Addr>,
    queues: Vec<u32>,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    neighbors: Vec<(Ipv4Addr, [u8; 6])>,
    server: SocketAddrV4,
    connections: usize,
    duration: Duration,
    cpus: Vec<usize>,
    shared: Option<Steering>,
}

const USAGE: &str = "usage: xdp_echo --dev IFNAME [--mode native|generic] --ip A.B.C.D \
[--ip ...] [--queue N]... --prefix LEN [--gateway A.B.C.D] [--neighbor A.B.C.D=MAC]... \
--server IP:PORT [--connections N] [--duration SECS] [--cpu N]... \
[--shared [--steering auto|rules|rss|none]]
METRIC steering: 0 one Network per address, 1 rules, 2 rss, 3 none.";

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        dev: String::new(),
        mode: XdpMode::Native,
        ips: Vec::new(),
        queues: Vec::new(),
        prefix: 0,
        gateway: None,
        neighbors: Vec::new(),
        server: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        connections: 1,
        duration: Duration::from_secs(10),
        cpus: Vec::new(),
        shared: None,
    };
    let (mut shared, mut steering) = (false, None);
    let mut iter = std::env::args().skip(1);
    while let Some(flag) = iter.next() {
        let mut value = || iter.next().ok_or_else(|| format!("{flag} needs a value"));
        let bad = |what: &str| format!("bad {flag} {what}");
        match flag.as_str() {
            "--dev" => args.dev = value()?,
            "--mode" => {
                args.mode = match value()?.as_str() {
                    "native" => XdpMode::Native,
                    "generic" => XdpMode::Generic,
                    _ => return Err(bad("mode")),
                };
            }
            "--ip" => args.ips.push(value()?.parse().map_err(|_| bad("address"))?),
            "--queue" => args.queues.push(value()?.parse().map_err(|_| bad("queue"))?),
            "--prefix" => args.prefix = value()?.parse().map_err(|_| bad("length"))?,
            "--gateway" => args.gateway = Some(value()?.parse().map_err(|_| bad("address"))?),
            "--neighbor" => args.neighbors.push(parse_neighbor(&value()?)?),
            "--server" => args.server = value()?.parse().map_err(|_| bad("IP:PORT"))?,
            "--connections" => args.connections = value()?.parse().map_err(|_| bad("count"))?,
            "--duration" => {
                let s: f64 = value()?.parse().map_err(|_| bad("seconds"))?;
                args.duration = Duration::try_from_secs_f64(s).map_err(|_| bad("seconds"))?;
            }
            "--cpu" => args.cpus.push(value()?.parse().map_err(|_| bad("CPU"))?),
            "--shared" => shared = true,
            "--steering" => {
                steering = Some(match value()?.as_str() {
                    "auto" => Steering::Auto,
                    "rules" => Steering::Rules,
                    "rss" => Steering::Rss,
                    "none" => Steering::Software,
                    _ => return Err(bad("mode")),
                });
            }
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    if args.dev.is_empty() || args.ips.is_empty() || args.prefix == 0 || args.server.port() == 0 {
        return Err(USAGE.into());
    }
    if steering.is_some() && !shared {
        return Err("--steering needs --shared".into());
    }
    if shared {
        args.shared = Some(steering.unwrap_or(Steering::Auto));
        let members = args.queues.len();
        let distinct = (0..members).all(|i| !args.queues[..i].contains(&args.queues[i]));
        if args.ips.len() != 1 || members == 0 || !distinct {
            return Err("--shared serves one --ip on --queue given once per member, each queue once".into());
        }
        if args.connections < members || !args.cpus.is_empty() && args.cpus.len() != members {
            return Err("--connections at least one per member; --cpu given once per --queue".into());
        }
        return Ok(args);
    }
    if args.queues.is_empty() {
        args.queues = (0..args.ips.len() as u32).collect();
    }
    if args.connections == 0
        || args.queues.len() != args.ips.len()
        || !args.cpus.is_empty() && args.cpus.len() != args.ips.len()
    {
        return Err("--connections must be positive; --queue and --cpu given once per --ip".into());
    }
    Ok(args)
}

struct Worker {
    index: usize,
    ip: Ipv4Addr,
    handle: QueueHandle,
    cpu: Option<libc::cpu_set_t>,
    neighbors: SharedNeighbors,
    secret: [u8; 32],
    connections: usize,
    flows: Option<SharedFlows>,
    finished: Finished,
}

fn steer(
    rules: &mut Vec<Rule>,
    what: &str,
    rule: io::Result<Rule>,
    rule_free: Option<&str>,
) -> Result<(), String> {
    match (rule, rule_free) {
        (Ok(rule), _) => {
            eprintln!("RULE {what} location={}", rule.location());
            rules.push(rule);
            Ok(())
        }
        (Err(err), Some(why)) if err.kind() == io::ErrorKind::Unsupported => {
            eprintln!("RULE {what} not installed ({err}); {why}");
            Ok(())
        }
        (Err(err), _) => Err(format!("steer {what}: {err}")),
    }
}

fn steer_ports(port: &Port, ip: Ipv4Addr, flows: &SharedFlows, queues: &[u32]) -> Result<Vec<Rule>, String> {
    let mut rules = Vec::new();
    for (member, &queue) in queues.iter().enumerate() {
        let (value, mask) = flows.port_rule(member).ok_or("tagged ports without a port rule")?;
        let what = format!("tcp4 {ip} dst-port {value:#06x}/{mask:#06x} -> queue {queue}");
        steer(&mut rules, &what, port.steer_tcp_port(ip, value, mask, queue), None)?;
    }
    Ok(rules)
}

fn mirror_rss(
    rss: io::Result<Option<Rss>>,
    fields: io::Result<Option<RssFields>>,
    queues: &[u32],
) -> Result<(Vec<u8>, Vec<usize>), String> {
    let rss = match rss {
        Ok(Some(rss)) => rss,
        Ok(None) => return Err("the device reports no RSS".into()),
        Err(err) => return Err(format!("RSS is unreadable ({err})")),
    };
    if rss.function != RssFunction::Toeplitz {
        return Err(format!("the RSS hash is {:?}, not Toeplitz", rss.function));
    }
    if rss.input_transform != 0 {
        return Err(format!("RSS transforms its input (RXH_XFRM bits {:#04x})", rss.input_transform));
    }
    match fields {
        Ok(Some(f)) if f.addresses_and_ports() => {}
        Ok(Some(f)) => {
            return Err(format!(
                "the tcp4 RSS hash takes fields {:#x}, not exactly both addresses and ports ({:#x})",
                f.0,
                RssFields::SOURCE_ADDRESS | RssFields::DESTINATION_ADDRESS | RssFields::SOURCE_PORT | RssFields::DESTINATION_PORT
            ));
        }
        Ok(None) => return Err("the device reports no tcp4 RSS hash fields".into()),
        Err(err) => return Err(format!("the tcp4 RSS hash fields are unreadable ({err})")),
    }
    if rss.key.len() < MIN_FLOW_KEY {
        return Err(format!("the RSS key has {} octets, fewer than {MIN_FLOW_KEY}", rss.key.len()));
    }
    if !rss.table.len().is_power_of_two() {
        return Err(format!("the RSS table has {} entries, not a power of two", rss.table.len()));
    }
    let mut table = Vec::with_capacity(rss.table.len());
    for queue in &rss.table {
        let Some(member) = queues.iter().position(|q| q == queue) else {
            return Err(format!("the RSS table names queue {queue}, which has no member"));
        };
        table.push(member);
    }
    if let Some(queue) = queues.iter().find(|q| !rss.table.contains(q)) {
        return Err(format!("the RSS table never names queue {queue}, whose member would own no flows"));
    }
    Ok((rss.key, table))
}

fn serve(mut worker: Worker, args: &Args) -> RpcReport {
    let mut report = RpcReport::default();
    let res = (|| -> Result<(), String> {
        if let Some(cpu) = &worker.cpu {
            set_affinity(cpu).map_err(|e| format!("sched_setaffinity: {e}"))?;
        }
        let queue = worker.handle.attach().map_err(|e| format!("attach: {e}"))?;
        let mut net = build_network(
            worker.ip,
            args.prefix,
            args.gateway,
            &args.neighbors,
            worker.connections,
            false,
            queue,
            worker.secret,
            &worker.neighbors,
            worker.flows.as_ref().map(|f| (f, worker.index)),
        )?;
        let outcome = run_exchange(
            &mut net,
            args.server,
            args.duration,
            REQUEST_LEN,
            worker.connections,
            worker.index,
            false,
            None,
            None,
            |_| Err(io::Error::from(io::ErrorKind::Unsupported)),
            &mut report,
        );
        worker.finished.mark();
        serve_others(&mut net, &worker.finished);
        report.counters = net.counters();
        outcome
    })();
    if let Err(err) = res {
        report.errors.push(err);
    }
    report
}

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let mut config = PortConfig::new(args.dev.clone());
    config.mode = args.mode;
    let (ring_size, max_ip_packet) = (config.ring_size as usize, config.mtu as usize);
    let port = Port::attach(config)?;
    let mac = port.mac_address()?;
    let enabled = port.enabled_queues();
    eprintln!(
        "PORT {} ifindex={} mode={:?} mac={} rx_queues={} enabled={enabled:?}",
        args.dev,
        port.ifindex(),
        port.mode(),
        format_mac(mac),
        port.queues()
    );
    let threads = args.queues.len();
    let shares: Vec<usize> = (0..threads)
        .map(|i| match args.shared {
            Some(_) => args.connections / threads + usize::from(i < args.connections % threads),
            None => args.connections,
        })
        .collect();
    let neighbors = build_shared_neighbors(mac, threads, &shares, args.neighbors.len())?;

    let (mut addresses, mut rules) = (Vec::new(), Vec::new());
    let single = enabled.as_ref().is_ok_and(|&n| n == 1);
    let all_hosted = enabled.as_ref().is_ok_and(|&n| (0..n).all(|q| args.queues.contains(&q)));
    let (mut steering, mut flows) = (STEERING_PER_ADDRESS, None);

    match args.shared {
        None => {
            let rule_free = single.then_some("the only RX queue receives all");
            for (&ip, &queue) in args.ips.iter().zip(&args.queues) {
                addresses.push(port.add_ipv4(ip)?);
                steer(&mut rules, &format!("{ip} -> queue {queue}"), port.steer_ipv4(ip, queue), rule_free)?;
            }
            let q0 = args.queues[0];
            steer(&mut rules, &format!("ARP -> queue {q0}"), port.steer_arp(q0), rule_free)?;
        }
        Some(choice) => {
            let ip = args.ips[0];
            addresses.push(port.add_ipv4(ip)?);
            let limits = SharedFlowLimits {
                members: threads,
                inbox_packets: ring_size,
                packet_bytes: max_ip_packet,
                redirected_flows: 0,
                ..SharedFlowLimits::default()
            };
            let rss = (choice != Steering::Software)
                .then(|| mirror_rss(port.rss(), port.rss_tcp4_fields(), &args.queues));
            let (mirrored, unmirrored) = match rss {
                Some(Ok(m)) => (Some(m), None),
                Some(Err(why)) if choice == Steering::Rss => return Err(format!("--steering rss: {why}").into()),
                Some(Err(why)) => (None, Some(why)),
                None => (None, None),
            };
            let by_rss = mirrored.is_some();
            let (key, table) = mirrored.unwrap_or_else(|| {
                let entries = ROUND_ROBIN_ENTRIES.max(threads.next_power_of_two());
                (DEFAULT_FLOW_KEY.to_vec(), (0..entries).map(|i| i % threads).collect())
            });
            let mut tagged = None;
            if matches!(choice, Steering::Auto | Steering::Rules) {
                let ownership = FlowOwnership::TaggedPorts {
                    key: key.clone(),
                    table: table.clone(),
                    prefix: PORT_TAG,
                    prefix_mask: PORT_TAG,
                };
                let group = SharedFlows::new(ownership, limits)?;
                match steer_ports(&port, ip, &group, &args.queues) {
                    Ok(installed) => {
                        rules.extend(installed);
                        tagged = Some(group);
                    }
                    Err(why) if choice == Steering::Rules => return Err(format!("--steering rules: {why}").into()),
                    Err(why) => eprintln!("STEERING auto: no port rules, as {why}"),
                }
            }
            if by_rss {
                eprintln!(
                    "STEERING {}: Toeplitz, {}-octet key, {}-entry table over hosted queues",
                    if tagged.is_some() { "rules + rss" } else { "rss" },
                    key.len(),
                    table.len()
                );
                if !all_hosted {
                    eprintln!("STEERING warning: an enabled RX queue has no member; unsteered frames drop");
                }
            } else {
                eprintln!("STEERING none{}", unmirrored.map(|w| format!(", as {w}")).unwrap_or_default());
                let rule_free = all_hosted.then_some("every enabled RX queue has a member, which hands frames on");
                let first = args.queues[0];
                steer(&mut rules, &format!("{ip} -> queue {first}"), port.steer_ipv4(ip, first), rule_free)?;
                steer(&mut rules, &format!("ARP -> queue {first}"), port.steer_arp(first), rule_free)?;
            }
            steering = match (&tagged, by_rss) {
                (Some(_), _) => STEERING_RULES,
                (None, true) => STEERING_RSS,
                (None, false) => STEERING_NONE,
            };
            flows = Some(match tagged {
                Some(group) => group,
                None => SharedFlows::new(FlowOwnership::Hash { key, table }, limits)?,
            });
        }
    }

    let secret = random_secret()?;
    let args = Arc::new(args);
    let finished = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for (index, &queue) in args.queues.iter().enumerate() {
        let worker = Worker {
            index,
            ip: args.ips[if flows.is_some() { 0 } else { index }],
            handle: port.take_queue(queue)?,
            cpu: args.cpus.get(index).map(|&c| single_cpu(c)).transpose()?,
            neighbors: neighbors.clone(),
            secret,
            connections: shares[index],
            flows: flows.clone(),
            finished: Finished::new(finished.clone(), args.queues.len()),
        };
        let args = args.clone();
        workers.push(std::thread::Builder::new().name(format!("ntcp-q{queue}")).spawn(move || serve(worker, &args))?);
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
    let unsteered = port.unsteered()?;
    drop(rules);
    drop(addresses);

    let (requests, errors) = print_base_metrics(&reports, &neighbors, false);
    if args.shared.is_some() {
        for (i, r) in reports.iter().enumerate() {
            eprintln!(
                "MEMBER {i} queue={} requests={} handed_off={} handoffs_received={} handoffs_dropped={}",
                args.queues[i], r.requests, r.counters.handed_off, r.counters.handoffs_received, r.counters.handoffs_dropped
            );
        }
    }
    println!("METRIC handed_off={}", reports.iter().map(|r| r.counters.handed_off).sum::<u64>());
    println!("METRIC handoffs_received={}", reports.iter().map(|r| r.counters.handoffs_received).sum::<u64>());
    println!("METRIC handoffs_dropped={}", reports.iter().map(|r| r.counters.handoffs_dropped).sum::<u64>());
    println!("METRIC steering={steering}");
    println!("METRIC unsteered={unsteered}");
    println!("METRIC errors={errors}");
    Ok(errors == 0 && requests != 0)
}

fn main() -> ExitCode {
    now_ns();
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("xdp_echo: {error}");
            ExitCode::FAILURE
        }
    }
}
