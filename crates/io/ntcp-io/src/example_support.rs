//! Shared Linux example helpers (clock, CPU affinity, signal handling, CLI args,
//! deterministic echo payload generation, and percentile calculation) for IO backend
//! examples (`dpdk_echo`, `xdp_echo`, `mlx5_echo`, `iavf_echo`).

use crate::parse_mac_address;
use std::{
    io::{self, Read},
    net::Ipv4Addr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub const NANOS: u64 = 1_000_000_000;
pub const REQUEST_LEN: usize = 16;
/// The examples' limit for the buffer memory of each network without `--buffer-bytes`.
pub const BUFFER_BYTES: usize = 256 << 20;

static ORIGIN: OnceLock<Instant> = OnceLock::new();
pub static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn now_ns() -> u64 {
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

pub fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }
}

pub fn pin_cpu(cpu: usize) -> io::Result<()> {
    set_affinity(&single_cpu(cpu)?)
}

pub fn affinity() -> io::Result<libc::cpu_set_t> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    if unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(set)
}

pub fn set_affinity(set: &libc::cpu_set_t) -> io::Result<()> {
    if unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), set) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn single_cpu(cpu: usize) -> io::Result<libc::cpu_set_t> {
    if cpu >= libc::CPU_SETSIZE as usize {
        return Err(io::Error::other(format!("CPU {cpu} out of range")));
    }
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut set) };
    Ok(set)
}

pub fn first_cpu(set: &libc::cpu_set_t) -> Option<usize> {
    (0..libc::CPU_SETSIZE as usize).find(|&cpu| unsafe { libc::CPU_ISSET(cpu, set) })
}

pub fn random_secret() -> io::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
    Ok(secret)
}

pub fn format_mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

pub fn parse_neighbor(text: &str) -> Result<(Ipv4Addr, [u8; 6]), String> {
    let (ip, mac) = text
        .split_once('=')
        .ok_or_else(|| format!("bad neighbor {text} (want IP=MAC)"))?;
    Ok((
        ip.parse().map_err(|_| format!("bad IPv4 address {ip}"))?,
        parse_mac_address(mac).map_err(|_| format!("bad MAC {mac}"))?,
    ))
}

pub fn percentile(sorted: &[u64], p: f64) -> u64 {
    sorted[((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1]
}

pub fn fill_request(request: &mut [u8], id: u64) {
    let (header, payload) = request.split_at_mut(REQUEST_LEN);
    header[..8].copy_from_slice(&id.to_le_bytes());
    header[8..].fill(0);
    let mut state = id;
    for chunk in payload.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes()[..chunk.len()]);
    }
}

pub struct Finished {
    count: Arc<AtomicUsize>,
    workers: usize,
    counted: bool,
}

impl Finished {
    pub fn new(count: Arc<AtomicUsize>, workers: usize) -> Self {
        Self { count, workers, counted: false }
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

pub struct EchoArgs {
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
    pub buffer_bytes: usize,
}

impl Default for EchoArgs {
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
            buffer_bytes: BUFFER_BYTES,
        }
    }
}

impl EchoArgs {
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
            "--gateway" => self.gateway = Some(value()?.parse().map_err(|_| bad("IPv4 address"))?),
            "--neighbor" => self.neighbors.push(parse_neighbor(&value()?)?),
            "--port" => self.port = value()?.parse().map_err(|_| bad("TCP port"))?,
            "--queues" => self.queues = value()?.parse().map_err(|_| bad("queue count"))?,
            "--cpu" => self.cpus.push(value()?.parse().map_err(|_| bad("CPU"))?),
            "--buffer-bytes" => self.buffer_bytes = value()?.parse().map_err(|_| bad("octets"))?,
            "--tso" => self.tso = true,
            "--require-hugepages" => self.require_hugepages = true,
            "--in-place-tx" => self.in_place_tx = true,
            "--no-in-place-tx" => self.in_place_tx = false,
            "--duration" => {
                let secs: f64 = value()?.parse().map_err(|_| bad("seconds"))?;
                self.duration = Some(Duration::try_from_secs_f64(secs).map_err(|_| bad("seconds"))?);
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
