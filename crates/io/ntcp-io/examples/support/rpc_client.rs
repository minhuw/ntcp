//! Shared closed-loop xylem-echo RPC client harness for `xdp_echo` and `dpdk_echo`.

use ntcp_io::{
    ClockCalibration, ClockDescriptor, ClockFit, PacketIo, bracketed_reading, parse_mac_address,
};
use ntcp_native::{
    CallerTimebase, ConnId, Error as NetError, EthernetNextHop, Event, Link, Network,
    NetworkConfig, ReadOutcome, SharedFlows, SharedNeighborLimits, SharedNeighbors,
    TimestampClock, TimestampEvent, TxTimestampOutcome, TxTimestampRequest, TxTimestampStage,
    WorkBudget, WriteOptions,
};
use std::{
    collections::HashMap,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub const NANOS: u64 = 1_000_000_000;
pub const REQUEST_LEN: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN: Duration = Duration::from_secs(3);
const LINGER: Duration = Duration::from_secs(1);
const CALIBRATION_PERIOD: u64 = NANOS / 10;
const CALIBRATION_READS: usize = 3;

static ORIGIN: OnceLock<Instant> = OnceLock::new();

pub fn now_ns() -> u64 {
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

pub fn random_secret() -> Result<[u8; 32], String> {
    let mut secret = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut secret))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(secret)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.map(|o| format!("{o:02x}")).join(":")
}

pub fn parse_neighbor(text: &str) -> Result<(Ipv4Addr, [u8; 6]), String> {
    let (ip, mac) = text.split_once('=').ok_or_else(|| "bad --neighbor IP=MAC".to_owned())?;
    let ip = ip.parse().map_err(|_| "bad --neighbor address".to_owned())?;
    let mac = parse_mac_address(mac).map_err(|_| format!("bad MAC {mac}"))?;
    Ok((ip, mac))
}

#[allow(dead_code)]
pub fn affinity() -> io::Result<libc::cpu_set_t> {
    // SAFETY: an all-zero cpu_set_t is the empty set.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: writes at most size_of::<cpu_set_t>() bytes into `set`.
    if unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(set)
}

pub fn set_affinity(set: &libc::cpu_set_t) -> io::Result<()> {
    // SAFETY: reads size_of::<cpu_set_t>() bytes of `set`; 0 is this thread.
    if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn single_cpu(cpu: usize) -> io::Result<libc::cpu_set_t> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(io::Error::other(format!("CPU {cpu} out of range")));
    }
    // SAFETY: all-zero cpu_set_t is empty and `cpu < CPU_SETSIZE`.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut set) };
    Ok(set)
}

#[allow(dead_code)]
pub fn first_cpu(set: &libc::cpu_set_t) -> Option<usize> {
    // SAFETY: every index is below CPU_SETSIZE.
    (0..libc::CPU_SETSIZE as usize).find(|&cpu| unsafe { libc::CPU_ISSET(cpu, set) })
}

pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    let rank = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    sorted[rank - 1]
}

/// Shared completion barrier so workers keep driving shared ARP / software-handoff
/// queues until every peer worker has finished its exchange.
pub struct Finished {
    count: Arc<AtomicUsize>,
    workers: usize,
    counted: bool,
}

impl Finished {
    pub fn new(count: Arc<AtomicUsize>, workers: usize) -> Self {
        Self {
            count,
            workers,
            counted: false,
        }
    }

    pub fn mark(&mut self) {
        if !std::mem::replace(&mut self.counted, true) {
            self.count.fetch_add(1, Ordering::Release);
        }
    }

    pub fn all(&self) -> bool {
        self.count.load(Ordering::Acquire) == self.workers
    }
}

impl Drop for Finished {
    fn drop(&mut self) {
        self.mark();
    }
}

pub fn serve_others<P: PacketIo>(network: &mut Network<P>, finished: &Finished) {
    let mut events = [Event::NetworkStopped; 64];
    while !finished.all() {
        if network
            .drive(now_ns(), WorkBudget::new(64, 64, 64, 64))
            .is_err()
        {
            return;
        }
        while network.drain_events(&mut events).more {}
    }
}

pub fn build_shared_neighbors(
    mac: [u8; 6],
    threads: usize,
    shares: &[usize],
    static_neighbors: usize,
) -> Result<SharedNeighbors, Box<dyn std::error::Error>> {
    Ok(SharedNeighbors::new(
        mac,
        NANOS,
        SharedNeighborLimits {
            members: threads,
            entries: 64 + static_neighbors,
            held: shares.iter().map(|s| s + 1).sum(),
            replies: 16,
        },
    )?)
}

#[allow(clippy::too_many_arguments)]
pub fn build_network<P: PacketIo>(
    ip: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    static_neighbors: &[(Ipv4Addr, [u8; 6])],
    max_connections: usize,
    enable_timestamps: bool,
    queue: P,
    secret: [u8; 32],
    neighbors: &SharedNeighbors,
    flows: Option<(&SharedFlows, usize)>,
) -> Result<Network<P>, String> {
    let mut config = NetworkConfig::new(IpAddr::V4(ip), 1500);
    config.tcp.max_connections = max_connections;
    config.tcp.connection.timebase = CallerTimebase {
        units_per_second: NANOS,
        ..CallerTimebase::default()
    };
    config.link = Link::Ethernet {
        local_mac: neighbors.local_mac(),
        next_hop: EthernetNextHop::Arp {
            prefix_len: prefix,
            gateway,
        },
    };
    config.static_neighbors = static_neighbors.to_vec();
    if enable_timestamps {
        config.rx_timestamp_ranges = 4;
        config.tx_timestamp_phases = 4;
    }
    match flows {
        Some((flows, member)) => Network::with_shared_flows(
            config,
            queue,
            secret,
            now_ns(),
            Some(neighbors),
            flows,
            member,
        ),
        None => Network::with_shared_neighbors(config, queue, secret, now_ns(), neighbors),
    }
    .map_err(|e| format!("network: {e}"))
}

#[derive(Default)]
#[allow(dead_code)]
pub struct RpcReport {
    pub requests: u64,
    pub echoed: u64,
    pub window_ns: u64,
    pub software_rtt: Vec<u64>,
    pub hardware_rtt: Vec<u64>,
    pub hardware_missing: u64,
    pub hardware_negative: u64,
    pub connections: usize,
    pub counters: ntcp_native::Counters,
    pub tso: Option<(usize, bool)>,
    pub clock: Option<String>,
    pub fit: Option<ClockFit>,
    pub calibration_rejected: u64,
    pub errors: Vec<String>,
}

fn fill_request(request: &mut [u8], id: u64) {
    let (header, payload) = request.split_at_mut(REQUEST_LEN);
    header[..8].copy_from_slice(&id.to_le_bytes());
    header[8..].fill(0);
    let mut state = id;
    for chunk in payload.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
    }
}

struct Pending {
    id: u64,
    written: usize,
    received: usize,
    started: u64,
    scheduled: Option<u64>,
    rx_stamp: Option<u64>,
}

struct Connection {
    id: ConnId,
    connected: bool,
    closed: bool,
    request: Vec<u8>,
    response: Vec<u8>,
    pending: Option<Pending>,
}

#[allow(clippy::too_many_arguments)]
pub fn run_exchange<P: PacketIo>(
    network: &mut Network<P>,
    server: SocketAddrV4,
    duration: Duration,
    request_size: usize,
    count: usize,
    index: usize,
    track_hw_rtt: bool,
    clock: Option<ClockDescriptor>,
    mut calibration: Option<&mut ClockCalibration>,
    mut read_clock: impl FnMut(&P) -> io::Result<u64>,
    report: &mut RpcReport,
) -> Result<(), String> {
    let mut connections = Vec::with_capacity(count);
    let mut slots = HashMap::new();
    for slot in 0..count {
        let id = network
            .connect(SocketAddr::V4(server))
            .map_err(|e| format!("connect: {e}"))?;
        network
            .set_nodelay(id, true)
            .map_err(|e| format!("nodelay: {e}"))?;
        slots.insert(id, slot);
        connections.push(Connection {
            id,
            connected: false,
            closed: false,
            request: vec![0; request_size],
            response: vec![0; request_size],
            pending: None,
        });
    }

    let budget = WorkBudget::new(64, 64, 64, 64);
    let mut events = [Event::NetworkStopped; 64];
    let mut stamps = [TimestampEvent {
        connection: connections[0].id,
        observation: ntcp_native::TxTimestampEvent {
            cookie: 0,
            target: 0,
            stage: TxTimestampStage::Scheduled,
            source: ntcp_native::TxTimestampSource::Software,
            outcome: TxTimestampOutcome::Cancelled,
        },
    }; 64];
    let mut next_request = (index as u64) << 48;
    let mut next_calibration = 0;
    let started = now_ns();
    let mut window: Option<(u64, u64)> = None;
    let mut closing_since: Option<u64> = None;
    let mut rtt_reserved = false;
    let mut last_done = 0;

    loop {
        let now = now_ns();
        if let Some(cal) = &mut calibration
            && now >= next_calibration
        {
            next_calibration = now + CALIBRATION_PERIOD;
            let backend = network.backend();
            match bracketed_reading(CALIBRATION_READS, now_ns, || read_clock(backend)) {
                Ok((caller, ticks)) => {
                    if cal.push(caller, ticks).is_err() {
                        report.calibration_rejected += 1;
                    }
                }
                Err(error) => return Err(format!("read_clock: {error}")),
            }
        }
        network.drive(now, budget).map_err(|e| format!("drive: {e}"))?;

        loop {
            let batch = network.drain_events(&mut events);
            for event in &events[..batch.written] {
                match *event {
                    Event::Connected(id) => {
                        if let Some(&slot) = slots.get(&id) {
                            connections[slot].connected = true;
                        }
                    }
                    Event::Closed { connection, reason } => {
                        if let Some(&slot) = slots.get(&connection) {
                            connections[slot].closed = true;
                            if closing_since.is_none() {
                                report.errors.push(format!(
                                    "connection {slot} closed by the network: {reason:?}"
                                ));
                            }
                        }
                    }
                    Event::NetworkStopped => {
                        return Err(format!("network stopped: {:?}", network.failure()));
                    }
                    _ => {}
                }
            }
            if !batch.more {
                break;
            }
        }
        if track_hw_rtt {
            loop {
                let batch = network.drain_timestamps(&mut stamps);
                for stamp in &stamps[..batch.written] {
                    let obs = stamp.observation;
                    let TxTimestampOutcome::Recorded { value, .. } = obs.outcome else {
                        continue;
                    };
                    if obs.stage != TxTimestampStage::Scheduled {
                        continue;
                    }
                    if let Some(&slot) = slots.get(&stamp.connection)
                        && let Some(pending) = &mut connections[slot].pending
                        && pending.id == obs.cookie
                    {
                        pending.scheduled = Some(value);
                    }
                }
                if !batch.more {
                    break;
                }
            }
        }
        if !report.errors.is_empty() {
            break;
        }

        match (window, closing_since) {
            (None, _) => {
                if connections.iter().all(|c| c.connected) {
                    window = Some((now, now + duration.as_nanos() as u64));
                } else if now - started > CONNECT_TIMEOUT.as_nanos() as u64 {
                    return Err("connections not established in time".into());
                }
            }
            (Some((_, end)), None) => {
                let idle = connections.iter().all(|c| c.pending.is_none());
                if now >= end + DRAIN.as_nanos() as u64 || now >= end && idle {
                    let stranded = connections.iter().filter(|c| c.pending.is_some()).count();
                    if stranded != 0 {
                        report
                            .errors
                            .push(format!("{stranded} responses missing after the drain"));
                    }
                    for c in &connections {
                        network.close(c.id).map_err(|e| format!("close: {e}"))?;
                    }
                    closing_since = Some(now);
                }
            }
            (Some(_), Some(since)) => {
                if connections.iter().all(|c| c.closed) || now - since > LINGER.as_nanos() as u64 {
                    break;
                }
            }
        }
        let Some((_, end)) = window else {
            continue;
        };
        if closing_since.is_some() {
            continue;
        }

        for c in &mut connections {
            if c.pending.is_none() && now < end {
                fill_request(&mut c.request, next_request);
                c.pending = Some(Pending {
                    id: next_request,
                    written: 0,
                    received: 0,
                    started: now_ns(),
                    scheduled: None,
                    rx_stamp: None,
                });
                next_request += 1;
            }
            let Some(pending) = &mut c.pending else {
                continue;
            };
            let size = c.request.len();
            if pending.written < size {
                let options = if track_hw_rtt {
                    WriteOptions {
                        timestamps: TxTimestampRequest {
                            cookie: pending.id,
                            scheduled: true,
                            ..TxTimestampRequest::default()
                        },
                    }
                } else {
                    WriteOptions::default()
                };
                match network.try_write(c.id, &c.request[pending.written..], options) {
                    Ok(r) => pending.written += r.accepted,
                    Err(err) if err.is_would_block() => {}
                    Err(err) => return Err(format!("write: {err}")),
                }
            }
            match network.try_read(c.id, &mut c.response[pending.received..]) {
                Ok(ReadOutcome::Data {
                    len,
                    last_byte_timestamps,
                    ..
                }) => {
                    pending.received += len;
                    if track_hw_rtt {
                        pending.rx_stamp = last_byte_timestamps
                            .and_then(|t| t.timestamps.hardware)
                            .filter(|s| {
                                matches!(s.clock, TimestampClock::DeviceTicks { .. })
                                    && network.backend_clock(s.clock) == clock
                            })
                            .map(|s| s.value);
                    }
                }
                Ok(ReadOutcome::Eof) => return Err("server closed the connection".into()),
                Ok(ReadOutcome::EmptyBuffer) => {}
                Err(err) if err.is_would_block() => {}
                Err(NetError::ConnectionClosed(reason)) => {
                    return Err(format!("connection closed: {reason:?}"));
                }
                Err(err) => return Err(format!("read: {err}")),
            }
            if pending.received < size {
                continue;
            }
            let done = now_ns();
            let pending = c.pending.take().unwrap();
            if c.response != c.request {
                let at = (0..size).find(|&i| c.response[i] != c.request[i]).unwrap();
                let shown = at..size.min(at + REQUEST_LEN);
                return Err(format!(
                    "echo of request {:#x} differs at octet {at} of {size}: sent {:02x?}, \
                     received {:02x?}",
                    pending.id,
                    &c.request[shown.clone()],
                    &c.response[shown]
                ));
            }
            report.echoed += size as u64;
            if !rtt_reserved {
                report.software_rtt.reserve(1 << 20);
                rtt_reserved = true;
            }
            report.requests += 1;
            last_done = done;
            report.software_rtt.push(done - pending.started);
            if track_hw_rtt {
                let converted = pending
                    .rx_stamp
                    .and_then(|ticks| calibration.as_ref()?.to_caller(ticks));
                match (converted, pending.scheduled) {
                    (Some(rx), Some(sched)) if rx >= sched => {
                        report.hardware_rtt.push(rx - sched);
                    }
                    (Some(_), Some(_)) => report.hardware_negative += 1,
                    _ => report.hardware_missing += 1,
                }
            }
        }
    }
    if let Some((start, _)) = window {
        report.window_ns = last_done.saturating_sub(start);
    }
    Ok(())
}

/// Print shared rate/RTT/ARP metrics and return `(requests, errors)`.
pub fn print_base_metrics(reports: &[RpcReport], neighbors: &SharedNeighbors, hw_rtt: bool) -> (u64, usize) {
    let requests: u64 = reports.iter().map(|r| r.requests).sum();
    let rate: f64 = reports
        .iter()
        .filter(|r| r.window_ns != 0)
        .map(|r| r.requests as f64 * NANOS as f64 / r.window_ns as f64)
        .sum();
    let mut software: Vec<u64> = reports
        .iter()
        .flat_map(|r| r.software_rtt.iter().copied())
        .collect();
    software.sort_unstable();
    let errors: usize = reports.iter().map(|r| r.errors.len()).sum();
    for (index, report) in reports.iter().enumerate() {
        for error in &report.errors {
            eprintln!("ERROR worker {index}: {error}");
        }
        if let Some(clock) = &report.clock {
            eprintln!("NOTE worker {index}: {clock}");
        }
    }
    println!("METRIC requests={requests}");
    println!("METRIC requests_per_second={rate:.1}");
    if !software.is_empty() {
        println!("METRIC sw_rtt_p50_ns={}", percentile(&software, 0.5));
        println!("METRIC sw_rtt_p99_ns={}", percentile(&software, 0.99));
    }
    if hw_rtt {
        let mut hardware: Vec<u64> = reports
            .iter()
            .flat_map(|r| r.hardware_rtt.iter().copied())
            .collect();
        hardware.sort_unstable();
        println!("METRIC hw_rtt_samples={}", hardware.len());
        if !hardware.is_empty() {
            println!("METRIC hw_rtt_p50_ns={}", percentile(&hardware, 0.5));
            println!("METRIC hw_rtt_p99_ns={}", percentile(&hardware, 0.99));
        }
        println!("METRIC hw_rtt_missing={}", reports.iter().map(|r| r.hardware_missing).sum::<u64>());
        println!("METRIC hw_rtt_negative={}", reports.iter().map(|r| r.hardware_negative).sum::<u64>());
    }
    println!("METRIC arp_sent={}", reports.iter().map(|r| r.counters.arp_sent).sum::<u64>());
    println!("METRIC arp_received={}", reports.iter().map(|r| r.counters.arp_received).sum::<u64>());
    let arp = neighbors.counters();
    println!("METRIC arp_resolution_failures={}", arp.resolution_failures);
    println!("METRIC arp_requests_sent={}", arp.requests_sent);
    println!("METRIC arp_replies_sent={}", arp.replies_sent);
    (requests, errors)
}
