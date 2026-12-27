//! Closed-loop xylem-echo client on a DPDK port over `ntcp-native` + `ntcp-io-dpdk`.

use ntcp_io::{
    ClockCalibration, ClockDescriptor, ClockFit, PacketIo, bracketed_reading,
    example_support::{
        BUFFER_BYTES, Finished, NANOS, REQUEST_LEN, affinity, fill_request, first_cpu, format_mac, now_ns,
        parse_neighbor, percentile, random_secret, set_affinity, single_cpu,
    },
};
use ntcp_io_dpdk::{Eal, Flow, Port, PortConfig, QueueHandle, RssAlgorithm};
use ntcp_native::{
    BufferMemory, CallerTimebase, ConnId, DEFAULT_FLOW_KEY, Error as NetError, EthernetNextHop, Event,
    FlowOwnership, Link, Network, NetworkConfig, ReadOutcome, SharedFlowLimits, SharedFlows,
    SharedNeighborLimits, SharedNeighbors, TimestampClock, TimestampEvent, TxTimestampOutcome,
    TxTimestampRequest, TxTimestampStage, WorkBudget, WriteOptions,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    process::ExitCode,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

const CALIBRATION_WINDOW: usize = 32;
const CALIBRATION_PERIOD: u64 = NANOS / 10;
const CALIBRATION_READS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN: Duration = Duration::from_secs(3);
const LINGER: Duration = Duration::from_secs(1);
const MAX_REQUEST: usize = 1 << 24;
const TAG_PREFIX: u16 = 0xC000;
const TAG_MASK: u16 = 0xC000;
const PORT_RULES_FIRST: [&str; 2] = ["mlx5_pci", "mlx5_auxiliary"];

#[derive(Default)]
struct RpcReport {
    requests: u64, echoed: u64, window_ns: u64,
    software_rtt: Vec<u64>, hardware_rtt: Vec<u64>,
    hardware_missing: u64, hardware_negative: u64,
    connections: usize, counters: ntcp_native::Counters, device_counters_ok: bool,
    tso: Option<(usize, bool)>, clock: Option<String>,
    fit: Option<ClockFit>, calibration_rejected: u64, errors: Vec<String>,
}

struct Pending { id: u64, written: usize, received: usize, started: u64, scheduled: Option<u64>, rx_stamp: Option<u64> }
struct Connection { id: ConnId, connected: bool, closed: bool, request: Vec<u8>, response: Vec<u8>, pending: Option<Pending> }

fn serve_others<P: PacketIo>(network: &mut Network<P>, finished: &Finished) {
    let mut events = [Event::NetworkStopped; 64];
    while !finished.all() {
        if network.drive(now_ns(), WorkBudget::new(64, 64, 64, 64)).is_err() { return; }
        while network.drain_events(&mut events).more {}
    }
}

fn build_shared_neighbors(
    mac: [u8; 6], threads: usize, shares: &[usize], static_neighbors: usize,
) -> Result<SharedNeighbors, Box<dyn std::error::Error>> {
    Ok(SharedNeighbors::new(mac, NANOS, SharedNeighborLimits {
        members: threads, entries: 64 + static_neighbors, held: shares.iter().map(|s| s + 1).sum(), replies: 16,
    })?)
}

#[allow(clippy::too_many_arguments)]
fn build_network<P: PacketIo>(
    ip: Ipv4Addr, prefix: u8, gateway: Option<Ipv4Addr>, static_neighbors: &[(Ipv4Addr, [u8; 6])],
    max_connections: usize, buffer_bytes: usize, queue: P, secret: [u8; 32],
    neighbors: &SharedNeighbors, flows: Option<(&SharedFlows, usize)>,
) -> Result<Network<P>, String> {
    let mut config = NetworkConfig::new(IpAddr::V4(ip), 1500, buffer_bytes);
    config.tcp.max_connections = max_connections;
    config.tcp.connection.timebase = CallerTimebase { units_per_second: NANOS, ..CallerTimebase::default() };
    config.link = Link::Ethernet { local_mac: neighbors.local_mac(), next_hop: EthernetNextHop::Arp { prefix_len: prefix, gateway } };
    config.static_neighbors = static_neighbors.to_vec();
    (config.rx_timestamp_ranges, config.tx_timestamp_phases) = (4, 4);
    match flows {
        Some((flows, member)) => Network::with_shared_flows(config, queue, secret, now_ns(), Some(neighbors), flows, member),
        None => Network::with_shared_neighbors(config, queue, secret, now_ns(), neighbors),
    }.map_err(|e| format!("network: {e}"))
}

#[allow(clippy::too_many_arguments)]
fn run_exchange<P: PacketIo>(
    network: &mut Network<P>, server: SocketAddrV4, duration: Duration, request_size: usize,
    count: usize, index: usize, clock: Option<ClockDescriptor>,
    mut calibration: Option<&mut ClockCalibration>, mut read_clock: impl FnMut(&P) -> io::Result<u64>,
    report: &mut RpcReport,
) -> Result<(), String> {
    let (mut connections, mut slots) = (Vec::with_capacity(count), HashMap::new());
    for slot in 0..count {
        let id = network.connect(SocketAddr::V4(server)).map_err(|e| format!("connect: {e}"))?;
        network.set_nodelay(id, true).map_err(|e| format!("nodelay: {e}"))?;
        slots.insert(id, slot);
        connections.push(Connection { id, connected: false, closed: false, request: vec![0; request_size], response: vec![0; request_size], pending: None });
    }
    let (budget, mut events) = (WorkBudget::new(64, 64, 64, 64), [Event::NetworkStopped; 64]);
    let mut stamps = [TimestampEvent {
        connection: connections[0].id,
        observation: ntcp_native::TxTimestampEvent {
            cookie: 0, target: 0, stage: TxTimestampStage::Scheduled,
            source: ntcp_native::TxTimestampSource::Software, outcome: TxTimestampOutcome::Cancelled,
        },
    }; 64];
    let (mut next_request, mut next_cal, started) = ((index as u64) << 48, 0u64, now_ns());
    let (mut window, mut closing_since, mut rtt_reserved, mut last_done) = (None::<(u64, u64)>, None::<u64>, false, 0u64);

    loop {
        let now = now_ns();
        if let Some(cal) = &mut calibration && now >= next_cal {
            next_cal = now + CALIBRATION_PERIOD;
            let backend = network.backend();
            let (caller, ticks) = bracketed_reading(CALIBRATION_READS, now_ns, || read_clock(backend)).map_err(|e| format!("read_clock: {e}"))?;
            if cal.push(caller, ticks).is_err() { report.calibration_rejected += 1; }
        }
        // This loop never sleeps: what a drive leaves is for the next one.
        let _ = network.drive(now, budget).map_err(|e| format!("drive: {e}"))?;

        loop {
            let batch = network.drain_events(&mut events);
            for &event in &events[..batch.written] {
                match event {
                    Event::Connected(id) => if let Some(&s) = slots.get(&id) { connections[s].connected = true; }
                    Event::Closed { connection, reason } => if let Some(&s) = slots.get(&connection) {
                        connections[s].closed = true;
                        if closing_since.is_none() { report.errors.push(format!("connection {s} closed by the network: {reason:?}")); }
                    }
                    Event::NetworkStopped => return Err(format!("network stopped: {:?}", network.failure())),
                    _ => {}
                }
            }
            if !batch.more { break; }
        }
        loop {
            let batch = network.drain_timestamps(&mut stamps);
            for stamp in &stamps[..batch.written] {
                let obs = stamp.observation;
                let TxTimestampOutcome::Recorded { value, .. } = obs.outcome else { continue };
                if obs.stage == TxTimestampStage::Scheduled
                    && let Some(&s) = slots.get(&stamp.connection)
                    && let Some(p) = &mut connections[s].pending
                    && p.id == obs.cookie
                {
                    p.scheduled = Some(value);
                }
            }
            if !batch.more { break; }
        }
        if !report.errors.is_empty() { break; }

        match (window, closing_since) {
            (None, _) if connections.iter().all(|c| c.connected) => window = Some((now, now + duration.as_nanos() as u64)),
            (None, _) if now - started > CONNECT_TIMEOUT.as_nanos() as u64 => return Err("connections not established in time".into()),
            (Some((_, end)), None) if now >= end + DRAIN.as_nanos() as u64 || (now >= end && connections.iter().all(|c| c.pending.is_none())) => {
                let stranded = connections.iter().filter(|c| c.pending.is_some()).count();
                if stranded != 0 { report.errors.push(format!("{stranded} responses missing after the drain")); }
                for c in &connections { network.close(c.id).map_err(|e| format!("close: {e}"))?; }
                closing_since = Some(now);
            }
            (Some(_), Some(since)) if connections.iter().all(|c| c.closed) || now - since > LINGER.as_nanos() as u64 => break,
            _ => {}
        }
        let (Some((_, end)), None) = (window, closing_since) else { continue };

        for c in &mut connections {
            if c.pending.is_none() && now < end {
                fill_request(&mut c.request, next_request);
                c.pending = Some(Pending { id: next_request, written: 0, received: 0, started: now_ns(), scheduled: None, rx_stamp: None });
                next_request += 1;
            }
            let Some(pending) = &mut c.pending else { continue };
            let size = c.request.len();
            if pending.written < size {
                let opts = WriteOptions { timestamps: TxTimestampRequest { cookie: pending.id, scheduled: true, ..Default::default() } };
                match network.try_write(c.id, &c.request[pending.written..], opts) {
                    Ok(r) => pending.written += r.accepted,
                    Err(e) if e.is_would_block() => {}
                    Err(e) => return Err(format!("write: {e}")),
                }
            }
            match network.try_read(c.id, &mut c.response[pending.received..]) {
                Ok(ReadOutcome::Data { len, last_byte_timestamps, .. }) => {
                    pending.received += len;
                    pending.rx_stamp = last_byte_timestamps.and_then(|t| t.timestamps.hardware)
                        .filter(|s| matches!(s.clock, TimestampClock::DeviceTicks { .. }) && network.backend_clock(s.clock) == clock)
                        .map(|s| s.value);
                }
                Ok(ReadOutcome::Eof) => return Err("server closed the connection".into()),
                Ok(ReadOutcome::EmptyBuffer) => {}
                Err(e) if e.is_would_block() => {}
                Err(NetError::ConnectionClosed(r)) => return Err(format!("connection closed: {r:?}")),
                Err(e) => return Err(format!("read: {e}")),
            }
            if pending.received < size { continue; }
            let (done, pending) = (now_ns(), c.pending.take().unwrap());
            if c.response != c.request {
                let at = (0..size).find(|&i| c.response[i] != c.request[i]).unwrap();
                let shown = at..size.min(at + REQUEST_LEN);
                return Err(format!("echo of request {:#x} differs at octet {at} of {size}: sent {:02x?}, received {:02x?}", pending.id, &c.request[shown.clone()], &c.response[shown]));
            }
            if !std::mem::replace(&mut rtt_reserved, true) { report.software_rtt.reserve(1 << 20); }
            (report.echoed, report.requests, last_done) = (report.echoed + size as u64, report.requests + 1, done);
            report.software_rtt.push(done - pending.started);
            match (pending.rx_stamp.and_then(|t| calibration.as_ref()?.to_caller(t)), pending.scheduled) {
                (Some(rx), Some(sched)) if rx >= sched => report.hardware_rtt.push(rx - sched),
                (Some(_), Some(_)) => report.hardware_negative += 1,
                _ => report.hardware_missing += 1,
            }
        }
    }
    if let Some((start, _)) = window { report.window_ns = last_done.saturating_sub(start); }
    Ok(())
}

fn print_base_metrics(reports: &[RpcReport], neighbors: &SharedNeighbors) -> (u64, usize) {
    let requests: u64 = reports.iter().map(|r| r.requests).sum();
    let rate: f64 = reports.iter().filter(|r| r.window_ns != 0).map(|r| r.requests as f64 * NANOS as f64 / r.window_ns as f64).sum();
    let mut software: Vec<u64> = reports.iter().flat_map(|r| r.software_rtt.iter().copied()).collect();
    software.sort_unstable();
    let errors: usize = reports.iter().map(|r| r.errors.len()).sum();
    for (index, report) in reports.iter().enumerate() {
        for error in &report.errors { eprintln!("ERROR worker {index}: {error}"); }
        if let Some(clock) = &report.clock { eprintln!("NOTE worker {index}: {clock}"); }
    }
    println!("METRIC requests={requests}\nMETRIC requests_per_second={rate:.1}");
    if !software.is_empty() {
        println!("METRIC sw_rtt_p50_ns={}\nMETRIC sw_rtt_p99_ns={}", percentile(&software, 0.5), percentile(&software, 0.99));
    }
    let mut hardware: Vec<u64> = reports.iter().flat_map(|r| r.hardware_rtt.iter().copied()).collect();
    hardware.sort_unstable();
    println!("METRIC hw_rtt_samples={}", hardware.len());
    if !hardware.is_empty() {
        println!("METRIC hw_rtt_p50_ns={}\nMETRIC hw_rtt_p99_ns={}", percentile(&hardware, 0.5), percentile(&hardware, 0.99));
    }
    println!("METRIC hw_rtt_missing={}\nMETRIC hw_rtt_negative={}",
        reports.iter().map(|r| r.hardware_missing).sum::<u64>(), reports.iter().map(|r| r.hardware_negative).sum::<u64>());
    let arp = neighbors.counters();
    println!(
        "METRIC arp_sent={}\nMETRIC arp_received={}\nMETRIC arp_resolution_failures={}\nMETRIC arp_requests_sent={}\nMETRIC arp_replies_sent={}",
        reports.iter().map(|r| r.counters.arp_sent).sum::<u64>(),
        reports.iter().map(|r| r.counters.arp_received).sum::<u64>(),
        arp.resolution_failures, arp.requests_sent, arp.replies_sent,
    );
    (requests, errors)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Steering { Auto, Rules, Rss, Off }

struct Args {
    dev: String, eal: Vec<String>, ips: Vec<Ipv4Addr>, prefix: u8, gateway: Option<Ipv4Addr>,
    neighbors: Vec<(Ipv4Addr, [u8; 6])>, server: SocketAddrV4, connections: usize, duration: Duration,
    request_size: usize, isolate: bool, rx_timestamps: bool, cpus: Vec<usize>,
    members: Option<usize>, steering: Steering, buffer_bytes: usize,
}

const USAGE: &str = "usage: dpdk_echo --dev DEVARGS [--eal ARG]... --ip A.B.C.D [--ip ...] \
--prefix LEN [--gateway A.B.C.D] [--neighbor A.B.C.D=MAC]... --server IP:PORT \
[--connections N] [--duration SECS] [--request-size OCTETS] [--isolate] [--rx-timestamps] \
[--cpu N]... [--members N [--steering auto|rules|rss|none]] [--secret-from-urandom] \
[--buffer-bytes OCTETS (per address or member, 268435456)]";

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        dev: String::new(), eal: Vec::new(), ips: Vec::new(), prefix: 0, gateway: None,
        neighbors: Vec::new(), server: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        connections: 1, duration: Duration::from_secs(10), request_size: REQUEST_LEN,
        isolate: false, rx_timestamps: false, cpus: Vec::new(), members: None, steering: Steering::Auto,
        buffer_bytes: BUFFER_BYTES,
    };
    let (mut steering, mut iter) = (false, std::env::args().skip(1));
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
                if !(REQUEST_LEN..=MAX_REQUEST).contains(&args.request_size) { return Err(bad(&format!("octets ({REQUEST_LEN} to {MAX_REQUEST})"))); }
            }
            "--buffer-bytes" => args.buffer_bytes = value()?.parse().map_err(|_| bad("octets"))?,
            "--isolate" => args.isolate = true,
            "--rx-timestamps" => args.rx_timestamps = true,
            "--cpu" => args.cpus.push(value()?.parse().map_err(|_| bad("CPU"))?),
            "--members" => args.members = Some(value()?.parse().map_err(|_| bad("count"))?),
            "--steering" => {
                args.steering = match value()?.as_str() {
                    "auto" => Steering::Auto, "rules" => Steering::Rules, "rss" => Steering::Rss, "none" => Steering::Off,
                    _ => return Err(bad("mode (auto, rules, rss or none)")),
                };
                steering = true;
            }
            "--secret-from-urandom" => {}
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    if args.dev.is_empty() || args.ips.is_empty() || args.prefix == 0 || args.server.port() == 0 { return Err(USAGE.into()); }
    if let Some(m) = args.members {
        if args.ips.len() != 1 || m == 0 || args.connections < m { return Err("--members needs one --ip, and --connections at least --members".into()); }
        if !args.cpus.is_empty() && args.cpus.len() != m { return Err("--cpu given once per member".into()); }
        if m > usize::from(u16::MAX) { return Err("too many members".into()); }
        return Ok(args);
    }
    if steering { return Err("--steering requires --members".into()); }
    if args.connections == 0 || !args.cpus.is_empty() && args.cpus.len() != args.ips.len() {
        return Err("--connections must be positive and --cpu given once per --ip".into());
    }
    if args.ips.len() > usize::from(u16::MAX) { return Err("too many addresses".into()); }
    Ok(args)
}

fn is_pci(devargs: &str) -> bool {
    let Some((head, func)) = devargs.split(',').next().unwrap_or("").rsplit_once('.') else { return false };
    let fields: Vec<_> = head.split(':').collect();
    matches!(fields.len(), 2 | 3) && fields.iter().chain([&func]).all(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_hexdigit()))
}

struct Worker {
    index: usize, ip: Ipv4Addr, handle: QueueHandle, cpu: Option<libc::cpu_set_t>,
    neighbors: SharedNeighbors, secret: [u8; 32], connections: usize,
    flows: Option<(SharedFlows, usize)>, finished: Finished,
}

fn names_every_member(reta: &[u16], members: usize) -> bool { (0..members).all(|m| reta.iter().any(|&q| usize::from(q) == m)) }

fn spread(port: &Port, members: usize) -> Result<ntcp_io_dpdk::Rss, String> {
    let read = || match port.rss() {
        Ok(Some(rss)) => {
            let mut entries = vec![0; members];
            for &q in &rss.reta { if let Some(c) = entries.get_mut(usize::from(q)) { *c += 1; } }
            eprintln!("RSS key={} octets algorithm={:?} tcp={} ipv4={} fragments={} reta={entries:?}",
                rss.key.len(), rss.algorithm, rss.ipv4_tcp, rss.ipv4, rss.ipv4_fragments);
            Ok(rss)
        }
        Ok(None) => Err("the port spreads nothing by rss".to_owned()),
        Err(err) => Err(format!("rss state unreadable: {err}")),
    };
    let rss = read()?;
    if names_every_member(&rss.reta, members) { return Ok(rss); }
    let table: Vec<u16> = (0..rss.reta.len()).map(|e| (e % members) as u16).collect();
    port.set_reta(&table).map_err(|e| format!("the reta misses a member and cannot be rewritten: {e}"))?;
    eprintln!("RSS reta rewritten round-robin");
    read()
}

fn usable(rss: ntcp_io_dpdk::Rss, members: usize) -> Result<(Vec<u8>, Vec<usize>), String> {
    match rss.algorithm {
        RssAlgorithm::Toeplitz => {}
        RssAlgorithm::Default => eprintln!("RSS algorithm unreported: assuming toeplitz"),
        other => return Err(format!("the device hashes with {other:?}, not toeplitz")),
    }
    if !rss.ipv4_tcp { return Err("the device does not hash ipv4 tcp ports".into()); }
    if rss.key.len() < 16 { return Err(format!("the rss key has only {} octets", rss.key.len())); }
    if !rss.reta.len().is_power_of_two() { return Err(format!("the reta has {} entries", rss.reta.len())); }
    if rss.reta.iter().any(|&q| usize::from(q) >= members) { return Err("the reta names a queue no member drives".into()); }
    if !names_every_member(&rss.reta, members) { return Err("the reta misses a member".into()); }
    Ok((rss.key, rss.reta.into_iter().map(usize::from).collect()))
}

fn tag_rules(port: &Port, flows: &SharedFlows, ip: Ipv4Addr, isolate: bool) -> Result<Vec<Flow>, String> {
    if isolate {
        let driver = port.driver_name().map_err(|e| format!("driver: {e}"))?;
        if !PORT_RULES_FIRST.contains(&driver.as_str()) { return Err(format!("isolated {driver} may match ipv4 rule before port rules")); }
    }
    let members = flows.limits().members;
    let mut rules = Vec::with_capacity(members + 1);
    for member in 0..members {
        let (val, mask) = flows.port_rule(member).ok_or("no tagged ports")?;
        let flow = port.steer_tcp_port(ip, val, mask, member as u16).map_err(|e| format!("member {member}'s rule {val:#06x}/{mask:#06x}: {e}"))?;
        eprintln!("FLOW {ip} tcp dst port {val:#06x}/{mask:#06x} -> queue {member}");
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
    let mirror = if args.steering == Steering::Off { Err("requested".to_owned()) } else { spread(port, members).and_then(|r| usable(r, members)) };
    let (key, table) = match &mirror {
        Ok(h) => h.clone(),
        Err(why) if args.steering == Steering::Rss => return Err(format!("--steering rss: {why}")),
        Err(_) => (DEFAULT_FLOW_KEY.to_vec(), (0..members.next_power_of_two().max(128)).map(|e| e % members).collect()),
    };
    if matches!(args.steering, Steering::Rules | Steering::Auto) {
        let ownership = FlowOwnership::TaggedPorts { key: key.clone(), table: table.clone(), prefix: TAG_PREFIX, prefix_mask: TAG_MASK };
        let tagged = SharedFlows::new(ownership, limits).map_err(|e| format!("shared flows: {e}"))
            .and_then(|f| Ok((tag_rules(port, &f, ip, args.isolate)?, f)));
        match tagged {
            Ok((rules, flows)) => { eprintln!("STEERING rules: tagged ports by rule"); return Ok((flows, Steering::Rules, rules)); }
            Err(why) if args.steering == Steering::Rules => return Err(format!("--steering rules: {why}")),
            Err(why) => eprintln!("STEERING rules refused: {why}"),
        }
    }
    let flows = SharedFlows::new(FlowOwnership::Hash { key, table }, limits).map_err(|e| format!("shared flows: {e}"))?;
    match mirror {
        Ok(_) => { eprintln!("STEERING rss: the device's key and table"); Ok((flows, Steering::Rss, Vec::new())) }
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
        set_affinity(worker.cpu.as_ref().unwrap_or(&original)).map_err(|e| format!("sched_setaffinity: {e}"))?;
        let queue = worker.handle.attach().map_err(|e| format!("attach: {e}"))?;
        let clock = queue.clock();
        report.tso = queue.tcp_segmentation_capabilities().map(|c| (c.max_aggregate_len, c.allow_psh));
        let mut cal = ClockCalibration::new(CALIBRATION_WINDOW).unwrap();
        let calibrate = match queue.read_clock() {
            Ok(_) => true,
            Err(err) => { report.clock = Some(format!("no clock calibration and no hardware RTT: {err}")); false }
        };
        if calibrate && clock.is_none() { report.clock = Some("device clock readable, but RX timestamps are off".into()); }
        let mut net = build_network(
            worker.ip, args.prefix, args.gateway, &args.neighbors, worker.connections,
            args.buffer_bytes, queue, worker.secret, &worker.neighbors, worker.flows.as_ref().map(|(f, m)| (f, *m)),
        )?;
        report.connections = worker.connections;
        let outcome = run_exchange(
            &mut net, args.server, args.duration, args.request_size, worker.connections, worker.index,
            clock, calibrate.then_some(&mut cal), |q| q.read_clock(), &mut report,
        );
        worker.finished.mark();
        serve_others(&mut net, &worker.finished);
        let stack = net.stack_counters();
        report.fit = cal.fit().copied();
        match net.counters() {
            Ok(counters) => { report.counters = counters; report.device_counters_ok = true; }
            Err(error) => { report.counters = stack; report.errors.push(format!("device counters: {error}")); }
        }
        outcome
    })();
    if let Err(err) = res { report.errors.push(err); }
    report
}

fn summarize(reports: &[RpcReport], neighbors: &SharedNeighbors, steering: Option<Steering>) -> bool {
    let (requests, errors) = print_base_metrics(reports, neighbors);
    let sum = |f: fn(&RpcReport) -> u64| -> u64 { reports.iter().map(f).sum() };
    if let Some(steering) = steering {
        for (i, r) in reports.iter().enumerate() {
            eprintln!("MEMBER {i} connections={} handed_off={} handoffs_received={} handoffs_dropped={} tso={} segmented={} segmentation_refused={}",
                r.connections, r.counters.handed_off, r.counters.handoffs_received, r.counters.handoffs_dropped, r.tso.is_some(), r.counters.segmented, r.counters.segmentation_refused);
        }
        let code = match steering { Steering::Off => 1, Steering::Rss => 2, Steering::Rules => 3, Steering::Auto => unreachable!() };
        println!("METRIC handed_off={}\nMETRIC handoffs_received={}\nMETRIC handoffs_dropped={}\nMETRIC steering={code}",
            sum(|r| r.counters.handed_off), sum(|r| r.counters.handoffs_received), sum(|r| r.counters.handoffs_dropped));
    }
    let port_max = |f: fn(&ntcp_native::Counters) -> u64| reports.iter().map(|r| f(&r.counters)).max().unwrap_or(0);
    println!(
        "METRIC echoed_bytes={}\nMETRIC tso_queues={}\nMETRIC segmented={}\nMETRIC segmentation_refused={}\n\
         METRIC transmitted={}\nMETRIC received={}",
        sum(|r| r.echoed), reports.iter().filter(|r| r.tso.is_some()).count(), sum(|r| r.counters.segmented),
        sum(|r| r.counters.segmentation_refused), sum(|r| r.counters.transmitted), sum(|r| r.counters.received),
    );
    if reports.iter().all(|r| r.device_counters_ok) {
        println!("METRIC rx_nombuf={}\nMETRIC tx_nombuf={}", port_max(|c| c.rx_nombuf), sum(|r| r.counters.tx_nombuf));
        match reports.iter().find_map(|r| r.counters.rx_missed.unmeasured_reason()) {
            None => println!("METRIC rx_missed={}", reports.iter().filter_map(|r| r.counters.rx_missed.value()).max().unwrap_or(0)),
            Some(reason) => eprintln!("dpdk_echo: rx_missed unmeasured: {reason}"),
        }
    }
    for (i, r) in reports.iter().enumerate() {
        let c = &r.counters;
        println!("METRIC t{i}_tso={}", u8::from(r.tso.is_some()));
        if let Some((len, psh)) = r.tso { println!("METRIC t{i}_tso_max_aggregate_len={len}\nMETRIC t{i}_tso_psh={}", u8::from(psh)); }
        println!(
            "METRIC t{i}_connections={}\nMETRIC t{i}_requests={}\nMETRIC t{i}_echoed_bytes={}\nMETRIC t{i}_segmented={}\n\
             METRIC t{i}_segmentation_refused={}\nMETRIC t{i}_transmitted={}\nMETRIC t{i}_received={}\nMETRIC t{i}_discarded={}\n\
             METRIC t{i}_backend_backpressure={}",
            r.connections, r.requests, r.echoed, c.segmented, c.segmentation_refused, c.transmitted, c.received, c.discarded,
            c.backend_backpressure,
        );
        if r.device_counters_ok { println!("METRIC t{i}_tx_nombuf={}", c.tx_nombuf); }
        println!(
            "METRIC t{i}_arp_sent={}\nMETRIC t{i}_arp_received={}\n\
             METRIC t{i}_handed_off={}\nMETRIC t{i}_handoffs_received={}\nMETRIC t{i}_handoffs_dropped={}\nMETRIC t{i}_calibration_rejected={}",
            c.arp_sent, c.arp_received, c.handed_off, c.handoffs_received, c.handoffs_dropped, r.calibration_rejected,
        );
        if let Some(fit) = r.fit {
            println!("METRIC t{i}_calibration_rate={:.9}\nMETRIC t{i}_residual_rms_ns={:.1}\nMETRIC t{i}_max_residual_ns={:.1}\nMETRIC t{i}_inliers={}\nMETRIC t{i}_outliers={}",
                fit.rate(), fit.residual_rms(), fit.max_residual(), fit.inliers(), fit.outliers());
        }
    }
    println!("METRIC errors={errors}");
    errors == 0 && requests != 0
}

fn run() -> Result<bool, Box<dyn std::error::Error>> {
    let (args, original) = (parse_args()?, affinity()?);
    let mut eal_args = vec![if is_pci(&args.dev) { "-a" } else { "--vdev" }.to_owned(), args.dev.clone()];
    if !is_pci(&args.dev) && !args.eal.iter().any(|a| a == "--no-pci") { eal_args.push("--no-pci".to_owned()); }
    if !args.eal.iter().any(|a| ["-l", "-c", "--lcores", "-L"].iter().any(|f| a == f || a.starts_with(&format!("{f}="))) || (a.starts_with("-l") && a.len() > 2)) {
        eal_args.push(format!("--lcores=0@{}", first_cpu(&original).ok_or("empty CPU affinity")?));
    }
    eal_args.extend(args.eal.iter().cloned());
    eprintln!("EAL {}", eal_args.join(" "));
    let eal = Eal::init(eal_args)?;

    let threads = args.members.unwrap_or(args.ips.len());
    let mut config = PortConfig::new(args.dev.clone());
    (config.queues, config.isolate, config.rx_timestamps, config.tcp_segmentation) = (threads as u16, args.isolate, args.rx_timestamps, true);
    config.rss = args.members.is_some() && match args.steering { Steering::Rss => true, Steering::Auto | Steering::Rules => !args.isolate, Steering::Off => false };
    let port = match Port::start(eal, config.clone()) {
        Err(err) if config.rss && args.steering != Steering::Rss => {
            eprintln!("STEERING rss refused at start ({err}); starting without");
            config.rss = false;
            Port::start(eal, config.clone())?
        }
        port => port?,
    };
    let mac = port.mac_address()?;
    eprintln!("PORT {} mac={} queues={} clock={:?} tso={}", port.port_id(), format_mac(mac), port.queues(), port.clock(), port.tcp_segmentation());

    let steered = match args.members {
        Some(members) => {
            // 256 MiB for each member.
            let buffer_memory = BufferMemory { low: members << 27, pressure: members * (170 << 20), high: members << 28 };
            let limits = SharedFlowLimits::new(members, usize::from(config.rx_desc), usize::from(config.mtu), 0, buffer_memory);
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
    if let Some((flows, steering, installed)) = steered { (rules, shared) = (installed, Some((flows, steering))); }
    else {
        for (queue, &ip) in args.ips.iter().enumerate() {
            match port.steer_ipv4(ip, queue as u16) {
                Ok(flow) => { eprintln!("FLOW {ip} -> queue {queue}"); rules.push(flow); }
                Err(err) if !args.isolate && threads == 1 => eprintln!("FLOW {ip} not installed ({err}); queue 0 receives all traffic"),
                Err(err) => return Err(format!("steer {ip} to queue {queue}: {err}").into()),
            }
        }
    }

    let (common, args, finished) = (shared.as_ref().map(|_| random_secret()).transpose()?, Arc::new(args), Arc::new(AtomicUsize::new(0)));
    let mut workers = Vec::new();
    for (index, &connections) in shares.iter().enumerate() {
        let worker = Worker {
            index, ip: args.ips[if shared.is_some() { 0 } else { index }],
            handle: port.take_queue(index as u16)?, cpu: args.cpus.get(index).map(|&c| single_cpu(c)).transpose()?,
            neighbors: neighbors.clone(), secret: match common { Some(s) => s, None => random_secret()? },
            connections, flows: shared.as_ref().map(|(f, _)| (f.clone(), index)),
            finished: Finished::new(finished.clone(), shares.len()),
        };
        let args = args.clone();
        workers.push(std::thread::Builder::new().name(format!("ntcp-q{index}")).spawn(move || serve(worker, original, &args))?);
    }
    let reports: Vec<RpcReport> = workers.into_iter().enumerate()
        .map(|(i, w)| w.join().unwrap_or_else(|_| RpcReport { errors: vec![format!("worker {i} panicked")], ..Default::default() }))
        .collect();
    drop(rules);
    Ok(summarize(&reports, &neighbors, shared.map(|(_, s)| s)))
}

fn main() -> ExitCode {
    now_ns();
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => { eprintln!("dpdk_echo: {error}"); ExitCode::FAILURE }
    }
}
