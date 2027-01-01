//! Opt-in safe DPDK host owning EAL, ports, queue mempools, and `rte_flow` rules.

use crate::native::{
    Dpdk, OffloadKind, RX_BURST_LEN, TxCopyRefusals, driver_name, offload_check, pool_geometry,
    tso_check,
};
use ntcp_io::{ClockDescriptor, ClockDomain, DeviceCounters, Measurement, TimestampUnit, lock_unpoisoned};
pub use ntcp_io::{Rss, RssAlgorithm};
use std::{
    borrow::Cow,
    cell::Cell,
    ffi::{CStr, CString, c_char, c_void},
    io,
    marker::PhantomData,
    net::Ipv4Addr,
    ptr::NonNull,
    rc::Rc,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[repr(C)]
struct PortSetup {
    queues: u16,
    rx_desc: u16,
    tx_desc: u16,
    mtu: u16,
    mbuf_data_size: u16,
    rx_timestamps: u8,
    rss: u8,
    rss_key_len: u8,
    tcp_segmentation: u8,
    checksum_offload: u8,
    fast_free_tx: u8,
    tcp_lro: u8,
    rss_key: *const u8,
}

unsafe extern "C" {
    fn ntcp_dpdk_eal_init(argc: i32, argv: *mut *mut c_char) -> i32;
    fn ntcp_dpdk_main_lcore() -> u32;
    fn ntcp_dpdk_lcore_id() -> u32;
    fn ntcp_dpdk_thread_register() -> i32;
    fn ntcp_dpdk_thread_unregister();
    fn ntcp_dpdk_port_claim(devargs: *const c_char, owner: *mut u64, port: *mut u16) -> i32;
    #[cfg(feature = "arrival-log")]
    fn ntcp_dpdk_supports_arrival_stamps(devargs: *const c_char, clock_result: *mut i32) -> i32;
    #[cfg(feature = "arrival-log")]
    fn ntcp_dpdk_raw_rx_setup() -> i32;
    fn ntcp_dpdk_port_isolate(port: u16, message: *mut c_char, capacity: usize) -> i32;
    fn ntcp_dpdk_port_socket(port: u16) -> i32;
    fn ntcp_dpdk_pool_create(name: *const c_char, count: u32, data_size: u16, socket: i32, error: *mut i32) -> *mut c_void;
    fn ntcp_dpdk_pool_in_use(pool: *const c_void) -> u32;
    fn ntcp_dpdk_pool_free(pool: *mut c_void) -> i32;
    fn ntcp_dpdk_port_configure(
        port: u16, config: *const PortSetup, rx_desc: *mut u16, tx_desc: *mut u16,
        stage: *mut i32, key_size: *mut u8, tcp_segmentation: *mut u8, checksums: *mut u8,
    ) -> i32;
    fn ntcp_dpdk_port_queue_setup(port: u16, queue: u16, rx_desc: u16, tx_desc: u16, socket: i32, pool: *mut c_void) -> i32;
    fn ntcp_dpdk_port_queue_stats_map(port: u16, queues: u16) -> i32;
    fn ntcp_dpdk_port_start(port: u16) -> i32;
    fn ntcp_dpdk_port_stats(port: u16, rx_nombuf: *mut u64, imissed: *mut u64) -> i32;
    fn ntcp_dpdk_port_imissed_measured(port: u16, device: *mut c_char, capacity: usize) -> i32;
    fn ntcp_dpdk_port_release(port: u16, owner: u64, started: i32);
    fn ntcp_dpdk_read_clock(port: u16, clock: *mut u64) -> i32;
    fn ntcp_dpdk_port_mac(port: u16, mac: *mut u8) -> i32;
    fn ntcp_dpdk_flow_ipv4(
        port: u16, dst: u32, l4: u8, proto: u8, priority: u32, queue: u16,
        flow: *mut *mut c_void, priority_refused: *mut i32, message: *mut c_char, capacity: usize,
    ) -> i32;
    fn ntcp_dpdk_flow_tcp_port(
        port: u16, dst: u32, dst_port: u16, mask: u16, queue: u16,
        error: *mut i32, stage: *mut i32, message: *mut c_char, capacity: usize,
    ) -> *mut c_void;
    fn ntcp_dpdk_flow_destroy(port: u16, flow: *mut c_void) -> i32;
    fn ntcp_dpdk_rss_sizes(port: u16, key_size: *mut u16, reta_size: *mut u16) -> i32;
    fn ntcp_dpdk_rss_query(
        port: u16, key: *mut u8, key_capacity: u16, reta: *mut u16, reta_capacity: u16,
        key_len: *mut u16, reta_len: *mut u16, hash: *mut u8, algorithm: *mut u32,
    ) -> i32;
    fn ntcp_dpdk_rss_reta_update(port: u16, reta: *const u16, length: u16) -> i32;
}

const RSS_IPV4_TCP: u8 = 1;
const RSS_IPV4: u8 = 2;
const RSS_FRAG_IPV4: u8 = 4;
const RSS_QUERY_ATTEMPTS: usize = 3;
const LCORE_ID_ANY: u32 = u32::MAX;
const IPV4_RULES: [u8; 3] = [6, 17, 0];
const ADDRESS_PRIORITY: u32 = 1;

pub(crate) fn dpdk_error(context: &str, result: i32) -> io::Error {
    let errno = result.checked_neg().unwrap_or(5);
    let source = io::Error::from_raw_os_error(errno);
    let kind = if matches!(errno, 38 | 95) { io::ErrorKind::Unsupported } else { source.kind() };
    io::Error::new(kind, format!("{context}: {source}"))
}

fn flow_error(context: &str, result: i32, message: &[c_char]) -> io::Error {
    let detail = unsafe { CStr::from_ptr(message.as_ptr()) }.to_string_lossy();
    let error = dpdk_error(context, result);
    if detail.is_empty() { error } else { io::Error::new(error.kind(), format!("{error} ({detail})")) }
}

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Ipv4Rule { l4: u8, proto: u8 }

fn ipv4_pattern(rule: Ipv4Rule) -> &'static str {
    match (rule.l4, rule.proto) {
        (6, 6) => "eth / ipv4 proto tcp / tcp",
        (6, _) => "eth / ipv4 / tcp",
        (17, 17) => "eth / ipv4 proto udp / udp",
        (17, _) => "eth / ipv4 / udp",
        _ => "eth / ipv4",
    }
}

struct Refusal { error: io::Error }

trait Ipv4Rules {
    fn validate(&mut self, rule: Ipv4Rule, priority: u32) -> Result<(), Refusal>;
    fn create(&mut self, rule: Ipv4Rule, priority: u32) -> Result<NonNull<c_void>, Refusal>;
    fn destroy(&mut self, flow: NonNull<c_void>) -> i32;
}

struct DeviceIpv4Rules { port: u16, dst: Ipv4Addr, queue: u16 }

impl DeviceIpv4Rules {
    fn call(&self, rule: Ipv4Rule, priority: u32, flow: *mut *mut c_void) -> Result<(), Refusal> {
        let (mut _refused, mut message) = (0, [0; 128]);
        let result = unsafe {
            ntcp_dpdk_flow_ipv4(
                self.port, u32::from(self.dst).to_be(), rule.l4, rule.proto, priority,
                self.queue, flow, &mut _refused, message.as_mut_ptr(), message.len(),
            )
        };
        if result == 0 { return Ok(()); }
        let step = if flow.is_null() { "rte_flow_validate" } else { "rte_flow_create" };
        Err(Refusal { error: flow_error(&format!("{step} ({} priority {priority})", ipv4_pattern(rule)), result, &message) })
    }
}

impl Ipv4Rules for DeviceIpv4Rules {
    fn validate(&mut self, rule: Ipv4Rule, priority: u32) -> Result<(), Refusal> { self.call(rule, priority, std::ptr::null_mut()) }
    fn create(&mut self, rule: Ipv4Rule, priority: u32) -> Result<NonNull<c_void>, Refusal> {
        let mut flow = std::ptr::null_mut();
        self.call(rule, priority, &mut flow)?;
        NonNull::new(flow).ok_or_else(|| Refusal { error: io::Error::other("rte_flow_create returned no flow") })
    }
    fn destroy(&mut self, flow: NonNull<c_void>) -> i32 { unsafe { ntcp_dpdk_flow_destroy(self.port, flow.as_ptr()) } }
}

fn validate_ipv4(rules: &mut impl Ipv4Rules, l4: u8, priority: u32) -> Result<Ipv4Rule, Refusal> {
    let full = Ipv4Rule { l4, proto: l4 };
    let refusal = match rules.validate(full, priority) {
        Ok(()) => return Ok(full),
        Err(r) if l4 != 0 && matches!(r.error.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported) => r,
        Err(r) => return Err(r),
    };
    let bare = Ipv4Rule { l4, proto: 0 };
    rules.validate(bare, priority).map(|()| bare).map_err(|at_bare| Refusal {
        error: io::Error::new(at_bare.error.kind(), format!("{}; {}", at_bare.error, refusal.error)),
    })
}

fn install_ipv4(rules: &mut impl Ipv4Rules) -> io::Result<Vec<NonNull<c_void>>> {
    let unsupported = |r: Refusal| {
        if r.error.kind() == io::ErrorKind::InvalidInput {
            io::Error::new(io::ErrorKind::Unsupported, r.error.to_string())
        } else { r.error }
    };
    let (first, rest) = (IPV4_RULES[0], &IPV4_RULES[1..]);
    let (priority, rule) = match validate_ipv4(rules, first, ADDRESS_PRIORITY) {
        Ok(rule) => (ADDRESS_PRIORITY, rule),
        Err(at_address) => match validate_ipv4(rules, first, 0) {
            Ok(rule) => (0, rule),
            Err(at_0) => {
                let error = unsupported(at_0);
                return Err(io::Error::new(error.kind(), format!("{error}; at priority {ADDRESS_PRIORITY}: {}", at_address.error)));
            }
        },
    };
    let mut chosen = vec![rule];
    for &l4 in rest { chosen.push(validate_ipv4(rules, l4, priority).map_err(unsupported)?); }
    let mut flows = Vec::with_capacity(chosen.len());
    for &rule in &chosen {
        match rules.create(rule, priority) {
            Ok(flow) => flows.push(flow),
            Err(refusal) => {
                let kept: Vec<i32> = flows.drain(..).rev().map(|f| rules.destroy(f)).filter(|&r| r < 0).collect();
                let Some(&res) = kept.first() else { return Err(refusal.error); };
                let left = dpdk_error("rte_flow_destroy", res);
                return Err(io::Error::new(refusal.error.kind(), format!("{}; {} rule(s) of the set left installed: {left}", refusal.error, kept.len())));
            }
        }
    }
    Ok(flows)
}

struct EalState { args: Vec<String>, result: Result<Eal, (i32, String)> }
static EAL: OnceLock<EalState> = OnceLock::new();

#[derive(Debug)]
pub struct Eal { main_lcore: u32 }

impl Eal {
    pub fn init<I, S>(args: I) -> io::Result<&'static Eal>
    where I: IntoIterator<Item = S>, S: Into<String> {
        let args: Vec<String> = args.into_iter().map(Into::into).collect();
        crate::eal_args::check(&args)?;
        let state = EAL.get_or_init(|| EalState { result: init_eal(&args), args: args.clone() });
        if state.args != args { return Err(invalid_input("EAL already initialized with different arguments")); }
        state.result.as_ref().map_err(|(r, ctx)| dpdk_error(ctx, *r))
    }
    pub fn args(&self) -> &'static [String] { &EAL.get().unwrap().args }
    pub fn main_lcore(&self) -> u32 { self.main_lcore }

    /// Checks RX timestamp capability and clock access before [`Port::start`].
    /// Temporarily claims the port and leaves it attached for startup.
    #[cfg(feature = "arrival-log")]
    pub fn supports_arrival_stamps(&self, device: &str) -> io::Result<bool> {
        let devargs = CString::new(device).map_err(|_| invalid_input("device contains NUL"))?;
        let mut clock_result = 0;
        let result = unsafe { ntcp_dpdk_supports_arrival_stamps(devargs.as_ptr(), &mut clock_result) };
        if result != 0 { return Err(dpdk_error(&format!("probe arrival stamps on {device}"), result)); }
        arrival_stamps_from_clock(clock_result)
    }
}

#[cfg(feature = "arrival-log")]
fn arrival_stamps_from_clock(result: i32) -> io::Result<bool> {
    match result {
        0 => Ok(true),
        -95 => Ok(false), // -ENOTSUP: no RX timestamps or no clock.
        // mlx5 verbs can return a positive errno, including ENOTSUP.
        err => Err(dpdk_error("rte_eth_read_clock", if err > 0 { -err } else { err })),
    }
}

fn init_eal(args: &[String]) -> Result<Eal, (i32, String)> {
    let owned = std::iter::once("ntcp").chain(args.iter().map(String::as_str))
        .map(|a| CString::new(a).expect("Eal::init refuses NUL"))
        .collect::<Vec<_>>().leak();
    let argv: &mut [*mut c_char] = Vec::leak(owned.iter_mut().map(|a| a.as_ptr().cast_mut()).collect());
    let result = unsafe { ntcp_dpdk_eal_init(argv.len() as i32, argv.as_mut_ptr()) };
    if result < 0 { return Err((result, "rte_eal_init".into())); }
    Ok(Eal { main_lcore: unsafe { ntcp_dpdk_main_lcore() } })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortConfig {
    pub device: String,
    pub queues: u16,
    pub rx_desc: u16,
    pub tx_desc: u16,
    pub mtu: u16,
    pub mbufs_per_queue: u32,
    pub mbuf_data_size: u16,
    pub isolate: bool,
    pub rx_timestamps: bool,
    /// Asks the port for receive timestamps, as `rx_timestamps` does, but only for ntcp-native's
    /// arrival log. With `rx_timestamps` a queue lends no fast bursts, so set one of the two.
    #[cfg(feature = "arrival-log")]
    pub arrival_stamps: bool,
    pub rss: bool,
    pub tcp_segmentation: bool,
    pub checksum_offload: bool,
    pub rss_key: Option<Vec<u8>>,
    pub fast_free_tx: bool,
    pub tcp_lro: bool,
}

impl PortConfig {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(), queues: 1, rx_desc: 1024, tx_desc: 1024, mtu: 1500,
            mbufs_per_queue: 16383, mbuf_data_size: 2048, isolate: false, rx_timestamps: false,
            #[cfg(feature = "arrival-log")]
            arrival_stamps: false,
            rss: false, rss_key: None, tcp_segmentation: false, checksum_offload: true,
            fast_free_tx: false, tcp_lro: false,
        }
    }
}

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

struct PortInner {
    _eal: &'static Eal,
    port: u16,
    owner: u64,
    started: bool,
    pools: Vec<NonNull<c_void>>,
    rx_desc: u16,
    tx_desc: u16,
    taken: Box<[AtomicBool]>,
    clock: Option<ClockDescriptor>,
    #[cfg(feature = "arrival-log")]
    arrival_stamps: bool,
    rss: bool,
    tcp_segmentation: bool,
    rx_checksum: bool,
    rx_ipv4_checksum: bool,
    tx_checksum: bool,
    tx_ipv4_checksum: bool,
    fast_free_tx: bool,
    tcp_lro: bool,
    rss_toeplitz_key: Option<Box<[u8]>>,
    _rss_key: Option<Box<[u8]>>,
    // Why imissed is not measured; None when it is.
    imissed_unmeasured: Option<String>,
    stats: Mutex<()>,
    flow_lock: Mutex<()>,
}

unsafe impl Send for PortInner {}
unsafe impl Sync for PortInner {}

impl PortInner {
    fn port_stats(&self) -> io::Result<(u64, Measurement)> {
        let _serial = lock_unpoisoned(&self.stats);
        let (rx_nombuf, imissed) = read_port_stats(self.port)?;
        let rx_missed = match &self.imissed_unmeasured {
            Some(reason) => Measurement::Unmeasured(Cow::Owned(reason.clone())),
            None => Measurement::Measured(imissed),
        };
        Ok((rx_nombuf, rx_missed))
    }
}

// Why the port's imissed is not measured, from
// ntcp_dpdk_port_imissed_measured's result: only mlx5 answers 0.
fn imissed_unmeasured_from_result(result: i32, device: &str) -> io::Result<Option<String>> {
    match result {
        1 => Ok(None),
        0 => Ok(Some(format!(
            "mlx5 PMD has no DevX q-counter on {device} (its allocation failed, or DevX is off); its out_of_buffer (imissed) is unmeasured"
        ))),
        r if r < 0 => Err(dpdk_error("imissed measurement query", r)),
        r => Err(io::Error::other(format!("imissed measurement query returned unexpected status {r}"))),
    }
}

fn read_imissed_unmeasured(port: u16) -> io::Result<Option<String>> {
    let mut device = [0; 64];
    let result = unsafe { ntcp_dpdk_port_imissed_measured(port, device.as_mut_ptr(), device.len()) };
    imissed_unmeasured_from_result(result, &unsafe { CStr::from_ptr(device.as_ptr()) }.to_string_lossy())
}

fn port_stats_from_result(result: i32, rx_nombuf: u64, imissed: u64) -> io::Result<(u64, u64)> {
    if result < 0 {
        return Err(dpdk_error("rte_eth_stats_get", result));
    }
    if result != 0 {
        return Err(io::Error::other(format!("rte_eth_stats_get returned unexpected status {result}")));
    }
    Ok((rx_nombuf, imissed))
}

fn read_port_stats(port: u16) -> io::Result<(u64, u64)> {
    let (mut rx_nombuf, mut imissed) = (0, 0);
    let result = unsafe { ntcp_dpdk_port_stats(port, &mut rx_nombuf, &mut imissed) };
    port_stats_from_result(result, rx_nombuf, imissed)
}

impl Drop for PortInner {
    fn drop(&mut self) {
        unsafe { ntcp_dpdk_port_release(self.port, self.owner, i32::from(self.started)) };
        for pool in &self.pools { unsafe { ntcp_dpdk_pool_free(pool.as_ptr()) }; }
    }
}

pub struct Port { inner: Arc<PortInner> }

impl Port {
    pub fn start(eal: &'static Eal, config: PortConfig) -> io::Result<Port> {
        if config.queues == 0 || config.rx_desc == 0 || config.tx_desc == 0 {
            return Err(invalid_input("queues and descriptor counts must be nonzero"));
        }
        if config.rss && config.isolate { return Err(invalid_input("rss spreads no traffic on an isolated port")); }
        if config.rss_key.is_some() && !config.rss { return Err(invalid_input("rss_key requires rss")); }
        let rx_timestamps = config.rx_timestamps;
        #[cfg(feature = "arrival-log")]
        if rx_timestamps && config.arrival_stamps {
            return Err(invalid_input("rx_timestamps switches the fast path off that arrival_stamps is for"));
        }
        #[cfg(feature = "arrival-log")]
        let rx_timestamps = rx_timestamps || config.arrival_stamps;
        let rss = config.rss && config.queues > 1;
        #[cfg(feature = "arrival-log")]
        let rss = rss || (config.rss && config.arrival_stamps);
        let rss_key = config.rss_key.map(Vec::into_boxed_slice);
        let rss_key_len = rss_key.as_ref().map_or(Ok(0), |k| u8::try_from(k.len()).map_err(|_| invalid_input("rss key too long")))?;
        let devargs = CString::new(config.device.as_str()).map_err(|_| invalid_input("device contains NUL"))?;
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let (mut owner, mut port) = (0, 0);
        let result = unsafe { ntcp_dpdk_port_claim(devargs.as_ptr(), &mut owner, &mut port) };
        if result < 0 { return Err(dpdk_error(&format!("claim {}", config.device), result)); }
        let mut inner = PortInner {
            _eal: eal, port, owner, started: false, pools: Vec::with_capacity(usize::from(config.queues)),
            rx_desc: 0, tx_desc: 0, taken: (0..config.queues).map(|_| AtomicBool::new(false)).collect(),
            #[cfg(feature = "arrival-log")]
            arrival_stamps: config.arrival_stamps,
            clock: rx_timestamps.then_some(ClockDescriptor {
                domain: ClockDomain::Device(u64::from(port)),
                unit: TimestampUnit::RawTicks { identity: generation },
            }),
            rss, tcp_segmentation: false, rx_checksum: false, rx_ipv4_checksum: false,
            tx_checksum: false, tx_ipv4_checksum: false, fast_free_tx: false, tcp_lro: false,
            rss_toeplitz_key: None, _rss_key: rss_key, imissed_unmeasured: None, stats: Mutex::new(()), flow_lock: Mutex::new(()),
        };
        if config.isolate {
            let mut message = [0; 128];
            let res = unsafe { ntcp_dpdk_port_isolate(port, message.as_mut_ptr(), message.len()) };
            if res < 0 { return Err(flow_error("rte_flow_isolate", res, &message)); }
        }
        let setup = PortSetup {
            queues: config.queues, rx_desc: config.rx_desc, tx_desc: config.tx_desc,
            mtu: config.mtu, mbuf_data_size: config.mbuf_data_size,
            rx_timestamps: u8::from(rx_timestamps), rss: u8::from(rss), rss_key_len,
            tcp_segmentation: u8::from(config.tcp_segmentation), checksum_offload: u8::from(config.checksum_offload),
            fast_free_tx: u8::from(config.fast_free_tx), tcp_lro: u8::from(config.tcp_lro),
            rss_key: inner._rss_key.as_ref().map_or(std::ptr::null(), |k| k.as_ptr()),
        };
        let (mut rx_desc, mut tx_desc, mut stage, mut key_size, mut tso, mut csum) = (0, 0, 0, 0, 0, 0);
        let result = unsafe {
            ntcp_dpdk_port_configure(port, &setup, &mut rx_desc, &mut tx_desc, &mut stage, &mut key_size, &mut tso, &mut csum)
        };
        if result < 0 {
            if stage == 9 {
                return Err(invalid_input(format!("rss key has {rss_key_len} octets but the device's hash key has {key_size}")));
            }
            let ctx = match stage {
                2 => "queue count exceeds device limits",
                3 => "device lacks RTE_ETH_RX_OFFLOAD_TIMESTAMP",
                4 => "frames exceed one mbuf but device lacks RX scatter",
                5 => "frames exceed one mbuf but device lacks TX multi-segment",
                6 => "rte_eth_dev_configure",
                7 => "rte_eth_dev_adjust_nb_rx_tx_desc",
                8 if config.queues == 1 => "device lacks IPv4 TCP RSS",
                8 => "device grants none of the ipv4 rss hash types",
                _ => "rte_eth_dev_info_get",
            };
            return Err(dpdk_error(ctx, result));
        }
        (inner.tcp_segmentation, inner.rx_desc, inner.tx_desc) = (tso != 0, rx_desc, tx_desc);
        (inner.rx_checksum, inner.tx_checksum, inner.rx_ipv4_checksum, inner.tx_ipv4_checksum, inner.fast_free_tx, inner.tcp_lro) =
            (csum & 1 != 0, csum & 2 != 0, csum & 4 != 0, csum & 8 != 0, csum & 16 != 0, csum & 32 != 0);
        if u64::from(config.mbufs_per_queue) <= u64::from(rx_desc) + u64::from(tx_desc) {
            return Err(invalid_input(format!("mbufs_per_queue {} must exceed rx_desc {rx_desc} + tx_desc {tx_desc}", config.mbufs_per_queue)));
        }
        let socket = unsafe { ntcp_dpdk_port_socket(port) };
        for queue in 0..config.queues {
            let name = CString::new(format!("ntcp_p{generation}_q{queue}")).unwrap();
            let mut error = 0;
            let pool = NonNull::new(unsafe { ntcp_dpdk_pool_create(name.as_ptr(), config.mbufs_per_queue, config.mbuf_data_size, socket, &mut error) })
                .ok_or_else(|| dpdk_error("rte_pktmbuf_pool_create", error))?;
            inner.pools.push(pool);
            let res = unsafe { ntcp_dpdk_port_queue_setup(port, queue, rx_desc, tx_desc, socket, pool.as_ptr()) };
            if res < 0 { return Err(dpdk_error(&format!("queue {queue} setup"), res)); }
        }
        let res = unsafe { ntcp_dpdk_port_queue_stats_map(port, config.queues) };
        if res < 0 { return Err(dpdk_error("queue stats mapping", res)); }
        let res = unsafe { ntcp_dpdk_port_start(port) };
        if res < 0 { return Err(dpdk_error("rte_eth_dev_start", res)); }
        inner.started = true;
        inner.imissed_unmeasured = read_imissed_unmeasured(port)?;
        inner.tcp_segmentation &= inner.pools.iter().zip(0..).all(|(p, q)| unsafe { tso_check(port, q, p.as_ptr()) }.is_ok());
        let all_offload = |k| (0..config.queues).all(|q| unsafe { offload_check(port, q, k) }.is_ok());
        inner.rx_checksum &= all_offload(OffloadKind::RxTcpChecksum);
        inner.tx_checksum &= all_offload(OffloadKind::TxTcpChecksum);
        inner.rx_ipv4_checksum &= all_offload(OffloadKind::RxIpv4Checksum);
        inner.tx_ipv4_checksum &= all_offload(OffloadKind::TxIpv4Checksum);
        inner.fast_free_tx &= all_offload(OffloadKind::TxFastFree);
        inner.tcp_lro &= all_offload(OffloadKind::RxTcpLro);
        let mut port_obj = Port { inner: Arc::new(inner) };
        if port_obj.inner.rss
            && let Ok(Some(rss)) = port_obj.rss()
            && rss.ipv4_tcp
            && matches!(rss.algorithm, RssAlgorithm::Default | RssAlgorithm::Toeplitz)
            && !rss.key.is_empty()
        {
            Arc::get_mut(&mut port_obj.inner).expect("unique port during start").rss_toeplitz_key = Some(rss.key.into_boxed_slice());
        }
        Ok(port_obj)
    }

    pub fn port_id(&self) -> u16 { self.inner.port }
    pub fn queues(&self) -> u16 { self.inner.taken.len() as u16 }
    pub fn clock(&self) -> Option<ClockDescriptor> { self.inner.clock }
    pub fn tcp_segmentation(&self) -> bool { self.inner.tcp_segmentation }
    pub fn rx_checksum(&self) -> bool { self.inner.rx_checksum }
    pub fn tx_checksum(&self) -> bool { self.inner.tx_checksum }
    pub fn rx_ipv4_checksum(&self) -> bool { self.inner.rx_ipv4_checksum }
    pub fn tx_ipv4_checksum(&self) -> bool { self.inner.tx_ipv4_checksum }
    pub fn fast_free_tx(&self) -> bool { self.inner.fast_free_tx }
    pub fn tcp_lro(&self) -> bool { self.inner.tcp_lro }
    pub fn read_clock(&self) -> io::Result<u64> {
        // SAFETY: self.inner keeps the configured port open for the call.
        unsafe { read_clock(self.inner.port) }
    }
    pub fn mac_address(&self) -> io::Result<[u8; 6]> { mac_address(self.inner.port) }
    pub fn driver_name(&self) -> io::Result<String> {
        unsafe { driver_name(self.inner.port) }.map_err(|r| dpdk_error("rte_eth_dev_info_get", r))
    }
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        let (rx_nombuf, rx_missed) = self.inner.port_stats()?;
        Ok(DeviceCounters { rx_nombuf, rx_missed, tx_nombuf: 0 })
    }

    pub fn steer_ipv4(&self, dst: Ipv4Addr, queue: u16) -> io::Result<Flow> {
        if queue >= self.queues() { return Err(invalid_input("flow target queue out of range")); }
        let flows = install_ipv4(&mut DeviceIpv4Rules { port: self.inner.port, dst, queue })?;
        Ok(Flow { port: self.inner.clone(), flows })
    }

    pub fn steer_tcp_port(&self, dst: Ipv4Addr, port: u16, mask: u16, queue: u16) -> io::Result<Flow> {
        if queue >= self.queues() { return Err(invalid_input("flow target queue out of range")); }
        if port & !mask != 0 { return Err(invalid_input("tcp port has bits outside its mask")); }
        let (mut error, mut stage, mut message) = (0, 0, [0; 128]);
        let flow = unsafe {
            ntcp_dpdk_flow_tcp_port(
                self.inner.port, u32::from(dst).to_be(), port.to_be(), mask, queue,
                &mut error, &mut stage, message.as_mut_ptr(), message.len(),
            )
        };
        let flow = NonNull::new(flow).ok_or_else(|| {
            if stage == 1 {
                let err = flow_error("rte_flow_validate", error, &message);
                if err.kind() == io::ErrorKind::InvalidInput { io::Error::new(io::ErrorKind::Unsupported, err.to_string()) } else { err }
            } else {
                flow_error("rte_flow_create", error, &message)
            }
        })?;
        Ok(Flow { port: self.inner.clone(), flows: vec![flow] })
    }

    pub fn rss(&self) -> io::Result<Option<Rss>> {
        if !self.inner.rss { return Ok(None); }
        let rss = query_resized(self.rss_sizes()?, |key_size, reta_size| {
            let (mut key, mut reta) = (vec![0; usize::from(key_size)], vec![0; usize::from(reta_size)]);
            let (mut key_len, mut reta_len, mut hash, mut algorithm) = (0, 0, 0, 0);
            let res = unsafe {
                ntcp_dpdk_rss_query(
                    self.inner.port, key.as_mut_ptr(), key_size, reta.as_mut_ptr(), reta_size,
                    &mut key_len, &mut reta_len, &mut hash, &mut algorithm,
                )
            };
            if res < 0 { return Err((res, (key_len, reta_len))); }
            key.truncate(usize::from(key_len));
            reta.truncate(usize::from(reta_len));
            Ok(Rss {
                key, algorithm: rss_algorithm_from_dpdk(algorithm),
                ipv4_tcp: hash & RSS_IPV4_TCP != 0, ipv4: hash & RSS_IPV4 != 0,
                ipv4_fragments: hash & RSS_FRAG_IPV4 != 0, reta,
            })
        })?;
        Ok(Some(rss))
    }

    pub fn set_reta(&self, reta: &[u16]) -> io::Result<()> {
        if !self.inner.rss { return Err(invalid_input("rss is not enabled on this port")); }
        let (_, size) = self.rss_sizes()?;
        if reta.len() != usize::from(size) {
            return Err(invalid_input(format!("reta has {} entries but the device's table has {size}", reta.len())));
        }
        if reta.iter().any(|&q| q >= self.queues()) { return Err(invalid_input("reta entry names a queue out of range")); }
        let res = unsafe { ntcp_dpdk_rss_reta_update(self.inner.port, reta.as_ptr(), size) };
        if res < 0 { return Err(dpdk_error("rte_eth_dev_rss_reta_update", res)); }
        Ok(())
    }

    fn rss_sizes(&self) -> io::Result<(u16, u16)> {
        let (mut key, mut reta) = (0, 0);
        let res = unsafe { ntcp_dpdk_rss_sizes(self.inner.port, &mut key, &mut reta) };
        if res < 0 { return Err(dpdk_error("rte_eth_dev_info_get", res)); }
        Ok((key, reta))
    }

    pub fn take_queue(&self, index: u16) -> io::Result<QueueHandle> {
        let taken = self.inner.taken.get(usize::from(index)).ok_or_else(|| invalid_input("queue index out of range"))?;
        if taken.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "queue already taken"));
        }
        Ok(QueueHandle { port: self.inner.clone(), queue: index, attached: false })
    }
}

fn query_resized<T>(mut sizes: (u16, u16), mut query: impl FnMut(u16, u16) -> Result<T, (i32, (u16, u16))>) -> io::Result<T> {
    for attempt in 1..=RSS_QUERY_ATTEMPTS {
        match query(sizes.0, sizes.1) {
            Err((-28, now)) if now.0 > sizes.0 || now.1 > sizes.1 => {
                if attempt == RSS_QUERY_ATTEMPTS {
                    return Err(io::Error::other("rss query: the device's key or table keeps growing"));
                }
                sizes = now;
            }
            result => return result.map_err(|(r, _)| dpdk_error("rss query", r)),
        }
    }
    unreachable!()
}

/// The clock of port `port`, whose ticks its receive timestamps count (`rte_eth_read_clock`). For a
/// thread that holds neither the [`Port`] nor one of its queues.
///
/// # Safety
/// The caller must see to it that the port exists and is neither closed, reset nor configured again
/// until the call returns, and should not stop it meanwhile either. Any thread may call, registered
/// with EAL or not.
///
/// What the call does was read in DPDK 25.07, not promised by DPDK, whose rule is that calls on one
/// port don't run in parallel unless documented otherwise. ethdev looks the port up and calls the
/// driver. mlx5 without the device argument `tx_pp` (`mlx5_txpp_read_clock`):
/// - A card that stamps in real time: one load of a 64-bit register through the mapped PCI BAR,
///   converted to nanoseconds. It writes nothing, so it doesn't disturb the queues' threads, but the
///   load goes to the card and back. The mapping is made when the port is probed, made anew by
///   `rte_eth_dev_configure` and undone by `rte_eth_dev_close`; `rte_eth_dev_stop` leaves it.
/// - Any other card: `ibv_query_rt_values_ex` of rdma-core, which fails for an isolated port.
///
/// Only assumed: that the card answers such loads in parallel with its queues' work without slowing
/// it, and that rdma-core's call is as harmless. With `tx_pp` the driver reads a completion of its
/// clock queue instead, and an error there writes to state it shares.
pub unsafe fn read_clock(port: u16) -> io::Result<u64> {
    let mut clock = 0;
    let res = unsafe { ntcp_dpdk_read_clock(port, &mut clock) };
    if res < 0 { Err(dpdk_error("rte_eth_read_clock", res)) } else { Ok(clock) }
}

fn mac_address(port: u16) -> io::Result<[u8; 6]> {
    let mut mac = [0; 6];
    let res = unsafe { ntcp_dpdk_port_mac(port, mac.as_mut_ptr()) };
    if res < 0 { Err(dpdk_error("rte_eth_macaddr_get", res)) } else { Ok(mac) }
}

fn rss_algorithm_from_dpdk(value: u32) -> RssAlgorithm {
    match value {
        0 => RssAlgorithm::Default,
        1 => RssAlgorithm::Toeplitz,
        2 => RssAlgorithm::SimpleXor,
        3 => RssAlgorithm::SymmetricToeplitz,
        4 => RssAlgorithm::SymmetricToeplitzSort,
        other => RssAlgorithm::Other(other),
    }
}

pub struct Flow { port: Arc<PortInner>, flows: Vec<NonNull<c_void>> }
unsafe impl Send for Flow {}
impl Drop for Flow {
    fn drop(&mut self) {
        for flow in self.flows.drain(..).rev() {
            unsafe { ntcp_dpdk_flow_destroy(self.port.port, flow.as_ptr()) };
        }
    }
}

pub struct QueueHandle { port: Arc<PortInner>, queue: u16, attached: bool }
impl Drop for QueueHandle {
    fn drop(&mut self) {
        if !self.attached { self.port.taken[usize::from(self.queue)].store(false, Ordering::Release); }
    }
}

impl QueueHandle {
    pub fn queue(&self) -> u16 { self.queue }

    pub fn attach(mut self) -> io::Result<HostedQueue> {
        let registration = Registration::acquire()?;
        let pool = self.port.pools[usize::from(self.queue)];
        let mut io = unsafe { Dpdk::from_borrowed(self.port.port, self.queue, self.queue, pool.as_ptr()) }?;
        let zero_copy = io.enable_zero_copy().err();
        match self.port.clock {
            // Single-queue RSS takes the stamp at the PMD burst, before packet delivery.
            #[cfg(feature = "arrival-log")]
            Some(_) if self.port.arrival_stamps && self.port.rss && self.port.pools.len() == 1 => {
                let res = unsafe { ntcp_dpdk_raw_rx_setup() };
                if res < 0 { return Err(dpdk_error("raw RX timestamp lookup", res)); }
            }
            #[cfg(feature = "arrival-log")]
            Some(clock) if self.port.arrival_stamps => io.enable_arrival_stamps(clock)?,
            Some(clock) => io.enable_rx_timestamps(clock)?,
            None => {}
        }
        if self.port.tcp_segmentation { io.enable_tcp_segmentation()?; }
        if self.port.rx_checksum { io.enable_rx_checksum()?; }
        if self.port.rx_ipv4_checksum { io.enable_rx_ipv4_checksum()?; }
        if self.port.tx_checksum { io.enable_tx_checksum()?; }
        if self.port.tx_ipv4_checksum { io.enable_tx_ipv4_checksum()?; }
        if self.port.fast_free_tx { io.enable_fast_free_tx()?; }
        if self.port.tcp_lro { io.enable_rx_lro()?; }
        if let Some(key) = &self.port.rss_toeplitz_key { io.set_rx_rss_toeplitz_key(Some(key.clone())); }
        let (_, cache, mbufs) = unsafe { pool_geometry(pool.as_ptr()) };
        io.set_rx_frame_budget(Some(rx_frame_budget(mbufs, self.port.rx_desc, self.port.tx_desc, cache, 1)));
        self.attached = true;
        Ok(HostedQueue { io, port: self.port.clone(), _registration: registration, queue: self.queue, zero_copy })
    }
}

fn rx_frame_budget(mbufs: u32, rx_desc: u16, tx_desc: u16, cache: u32, lcores: usize) -> usize {
    let rings = u64::from(rx_desc) + RX_BURST_LEN as u64 + 2 * u64::from(tx_desc);
    let caches = u64::from(cache) * 3 / 2 * lcores as u64;
    u64::from(mbufs).saturating_sub(rings + caches) as usize
}

thread_local! { static REGISTERED: Cell<usize> = const { Cell::new(0) }; }

struct Registration { ours: bool, _local: PhantomData<Rc<()>> }

impl Registration {
    fn acquire() -> io::Result<Self> {
        let count = REGISTERED.get();
        let ours = if count > 0 {
            true
        } else if unsafe { ntcp_dpdk_lcore_id() } == LCORE_ID_ANY {
            let res = unsafe { ntcp_dpdk_thread_register() };
            if res < 0 { return Err(dpdk_error("rte_thread_register", res)); }
            true
        } else { false };
        if ours { REGISTERED.set(count + 1); }
        Ok(Self { ours, _local: PhantomData })
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if self.ours {
            let count = REGISTERED.get() - 1;
            REGISTERED.set(count);
            if count == 0 { unsafe { ntcp_dpdk_thread_unregister() }; }
        }
    }
}

pub struct HostedQueue {
    io: Dpdk,
    port: Arc<PortInner>,
    _registration: Registration,
    queue: u16,
    zero_copy: Option<io::Error>,
}

impl HostedQueue {
    pub fn queue(&self) -> u16 { self.queue }
    pub fn port_id(&self) -> u16 { self.port.port }
    pub fn clock(&self) -> Option<ClockDescriptor> { self.port.clock }
    pub fn read_clock(&self) -> io::Result<u64> {
        // SAFETY: self.port keeps the configured port open for the call.
        unsafe { read_clock(self.port.port) }
    }
    pub fn mac_address(&self) -> io::Result<[u8; 6]> { mac_address(self.port.port) }
    pub fn dpdk(&self) -> &Dpdk { &self.io }
    /// Start recording before the first submission. See [`Dpdk::enable_tx_acceptance`].
    #[cfg(feature = "tx-acceptance")]
    pub fn enable_tx_acceptance(&mut self, slots: usize) -> io::Result<crate::TxAcceptanceReader> {
        self.io.enable_tx_acceptance(slots)
    }
    pub fn tx_nombuf(&self) -> u64 { self.io.tx_nombuf() }
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        let (rx_nombuf, rx_missed) = self.port.port_stats()?;
        Ok(DeviceCounters { rx_nombuf, rx_missed, tx_nombuf: self.io.tx_nombuf() })
    }
    pub fn enable_zero_copy(&mut self) -> io::Result<()> {
        let result = self.io.enable_zero_copy();
        self.zero_copy = result.as_ref().err().map(|e| io::Error::new(e.kind(), e.to_string()));
        result
    }
    pub fn zero_copy_error(&self) -> Option<&io::Error> { self.zero_copy.as_ref() }
    pub fn lease_zero_copy_error(&self) -> Option<&io::Error> { self.io.lease_zero_copy_error() }
    pub fn pool_in_use(&self) -> usize {
        unsafe { ntcp_dpdk_pool_in_use(self.port.pools[usize::from(self.queue)].as_ptr()) as usize }
    }
    pub fn tx_external(&self) -> u64 { self.io.tx_external() }
    pub fn tx_copy_refusals(&self) -> TxCopyRefusals { self.io.tx_copy_refusals() }
    pub fn tx_copybreak(&self) -> usize { self.io.tx_copybreak() }
    pub fn set_tx_copybreak(&mut self, bytes: usize) { self.io.set_tx_copybreak(bytes); }
    pub fn fast_free_tx(&self) -> bool { self.io.fast_free_tx() }
    pub fn tcp_lro(&self) -> bool { self.io.rx_lro() }
    pub fn fast_path_flow_marks_len(&self) -> usize { self.io.fast_path_flow_marks_len() }
}

impl Drop for HostedQueue {
    fn drop(&mut self) {
        if self.io.fast_path_flow_marks_len() != 0 {
            let _serial = lock_unpoisoned(&self.port.flow_lock);
            self.io.clear_fast_path_flow_marks();
        }
    }
}

ntcp_io::delegate_packet_io! {
    impl PacketIo for HostedQueue => io;
    device_counters: {
        fn device_counters(&self) -> io::Result<DeviceCounters> { HostedQueue::device_counters(self) }
    }
    flow_marks: {
        fn install_fast_path_flow_mark(&mut self, local_ip: Ipv4Addr, remote_ip: Ipv4Addr, local_port: u16, remote_port: u16, mark: u32) -> Option<u64> {
            let _serial = lock_unpoisoned(&self.port.flow_lock);
            self.io.install_fast_path_flow_mark(local_ip, remote_ip, local_port, remote_port, mark)
        }
        fn remove_fast_path_flow_mark(&mut self, handle: u64) {
            let _serial = lock_unpoisoned(&self.port.flow_lock);
            self.io.remove_fast_path_flow_mark(handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENOSPC: i32 = -28;
    const ENOMEM: i32 = -12;
    const EINVAL: i32 = -22;
    const ENOSYS: i32 = -38;
    const TCP: Ipv4Rule = Ipv4Rule { l4: 6, proto: 6 };
    const UDP: Ipv4Rule = Ipv4Rule { l4: 17, proto: 17 };
    const IP: Ipv4Rule = Ipv4Rule { l4: 0, proto: 0 };
    const BARE_TCP: Ipv4Rule = Ipv4Rule { l4: 6, proto: 0 };
    const BARE_UDP: Ipv4Rule = Ipv4Rule { l4: 17, proto: 0 };

    type Reply = Result<u8, (i32, (u16, u16))>;
    fn run(mut replies: Vec<Reply>) -> (io::Result<u8>, Vec<(u16, u16)>) {
        let mut calls = Vec::new();
        replies.reverse();
        let res = query_resized((40, 64), |k, r| { calls.push((k, r)); replies.pop().unwrap() });
        (res, calls)
    }

    #[derive(Debug, PartialEq)]
    enum Call { Validate(Ipv4Rule, u32), Create(Ipv4Rule, u32), Destroy(usize) }

    struct Script<F> { refuse: F, destroy_fails: Vec<usize>, calls: Vec<Call>, created: usize }
    fn script<F: FnMut(&Call) -> Option<i32>>(refuse: F) -> Script<F> {
        Script { refuse, destroy_fails: Vec::new(), calls: Vec::new(), created: 0 }
    }
    impl<F: FnMut(&Call) -> Option<i32>> Script<F> {
        fn answer(&mut self, call: Call) -> Result<(), Refusal> {
            let refused = (self.refuse)(&call);
            self.calls.push(call);
            refused.map_or(Ok(()), |r| Err(Refusal { error: dpdk_error("scripted", r) }))
        }
    }
    impl<F: FnMut(&Call) -> Option<i32>> Ipv4Rules for Script<F> {
        fn validate(&mut self, rule: Ipv4Rule, priority: u32) -> Result<(), Refusal> { self.answer(Call::Validate(rule, priority)) }
        fn create(&mut self, rule: Ipv4Rule, priority: u32) -> Result<NonNull<c_void>, Refusal> {
            self.answer(Call::Create(rule, priority))?;
            self.created += 1;
            Ok(NonNull::new(self.created as *mut c_void).unwrap())
        }
        fn destroy(&mut self, flow: NonNull<c_void>) -> i32 {
            let id = flow.as_ptr() as usize;
            self.calls.push(Call::Destroy(id));
            if self.destroy_fails.contains(&id) { -5 } else { 0 }
        }
    }

    #[test]
    fn ipv4_rules_priority_fallback_and_cleanup() {
        use Call::*;
        let mut r = script(|_| None);
        assert_eq!(install_ipv4(&mut r).unwrap().len(), 3);
        assert_eq!(r.calls, [Validate(TCP, 1), Validate(UDP, 1), Validate(IP, 1), Create(TCP, 1), Create(UDP, 1), Create(IP, 1)]);

        let mut r = script(|c| matches!(c, Validate(_, 1)).then_some(EINVAL));
        install_ipv4(&mut r).unwrap();
        assert_eq!(r.calls, [Validate(TCP, 1), Validate(BARE_TCP, 1), Validate(TCP, 0), Validate(UDP, 0), Validate(IP, 0), Create(TCP, 0), Create(UDP, 0), Create(IP, 0)]);

        let mut r = script(|c| matches!(c, Validate(UDP, _)).then_some(EINVAL));
        install_ipv4(&mut r).unwrap();
        assert_eq!(r.calls, [Validate(TCP, 1), Validate(UDP, 1), Validate(BARE_UDP, 1), Validate(IP, 1), Create(TCP, 1), Create(BARE_UDP, 1), Create(IP, 1)]);

        let mut r = script(|c| match c { Validate(_, 1) => Some(EINVAL), Validate(rule, _) if rule.proto != 0 => Some(EINVAL), _ => None });
        install_ipv4(&mut r).unwrap();
        assert_eq!(r.calls, [Validate(TCP, 1), Validate(BARE_TCP, 1), Validate(TCP, 0), Validate(BARE_TCP, 0), Validate(UDP, 0), Validate(BARE_UDP, 0), Validate(IP, 0), Create(BARE_TCP, 0), Create(BARE_UDP, 0), Create(IP, 0)]);

        let mut r = script(|c| matches!(c, Validate(UDP, _)).then_some(ENOMEM));
        assert_eq!((install_ipv4(&mut r).unwrap_err().kind(), r.calls), (io::ErrorKind::OutOfMemory, vec![Validate(TCP, 1), Validate(UDP, 1)]));

        let mut r = script(|c| match c { Validate(UDP, _) => Some(EINVAL), Validate(BARE_UDP, _) => Some(ENOMEM), _ => None });
        let err = install_ipv4(&mut r).unwrap_err();
        assert!(err.kind() == io::ErrorKind::OutOfMemory && err.to_string().contains("; scripted") && r.calls == [Validate(TCP, 1), Validate(UDP, 1), Validate(BARE_UDP, 1)]);

        let mut r = script(|c| matches!(c, Validate(rule, _) if rule.l4 == 6).then_some(EINVAL));
        let err = install_ipv4(&mut r).unwrap_err();
        assert!(err.kind() == io::ErrorKind::Unsupported && err.to_string().contains("at priority 1:") && r.calls == [Validate(TCP, 1), Validate(BARE_TCP, 1), Validate(TCP, 0), Validate(BARE_TCP, 0)]);

        let mut r = script(|c| matches!(c, Validate(rule, _) if rule.l4 == 17).then_some(EINVAL));
        assert_eq!((install_ipv4(&mut r).unwrap_err().kind(), r.calls), (io::ErrorKind::Unsupported, vec![Validate(TCP, 1), Validate(UDP, 1), Validate(BARE_UDP, 1)]));

        let mut r = script(|_| Some(ENOSYS));
        assert_eq!((install_ipv4(&mut r).unwrap_err().kind(), r.calls), (io::ErrorKind::Unsupported, vec![Validate(TCP, 1), Validate(BARE_TCP, 1), Validate(TCP, 0), Validate(BARE_TCP, 0)]));

        let mut r = script(|c| matches!(c, Create(IP, _)).then_some(EINVAL));
        let err = install_ipv4(&mut r).unwrap_err();
        assert!(err.kind() == io::ErrorKind::InvalidInput && err.to_string().starts_with("scripted") && r.calls[3..] == [Create(TCP, 1), Create(UDP, 1), Create(IP, 1), Destroy(2), Destroy(1)]);

        let mut r = script(|c| matches!(c, Create(IP, _)).then_some(EINVAL));
        r.destroy_fails = vec![1];
        let err = install_ipv4(&mut r).unwrap_err();
        assert!(err.kind() == io::ErrorKind::InvalidInput && err.to_string().contains("1 rule(s) of the set left installed") && r.calls[6..] == [Destroy(2), Destroy(1)]);
    }

    #[test]
    fn frame_budget_and_rss_query_resize() {
        assert_eq!((rx_frame_budget(16383, 1024, 1024, 256, 1), rx_frame_budget(4095, 1024, 1024, 256, 1), rx_frame_budget(16383, 1024, 1024, 256, 4), rx_frame_budget(4095, 1024, 1024, 256, 4)),
            (12_895, 607, 11_743, 0));
        let (res, calls) = run(vec![Err((ENOSPC, (40, 128))), Ok(7)]);
        assert_eq!((res.unwrap(), calls), (7, vec![(40, 64), (40, 128)]));
        let (res, calls) = run((1..=RSS_QUERY_ATTEMPTS + 1).map(|r| Err((ENOSPC, (40, 64 << r)))).collect());
        assert!(res.unwrap_err().to_string().contains("keeps growing") && calls.len() == RSS_QUERY_ATTEMPTS);
        let (res, calls) = run(vec![Err((ENOSPC, (40, 64)))]);
        assert!(res.unwrap_err().to_string().starts_with("rss query") && calls.len() == 1);
        assert_eq!(run(vec![Err((-95, (40, 64)))]).0.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(feature = "arrival-log")]
    #[test]
    fn only_negative_enotsup_means_no_arrival_stamps() {
        assert!(arrival_stamps_from_clock(0).unwrap());
        assert!(!arrival_stamps_from_clock(-95).unwrap());
        for result in [95, ENOSYS] {
            assert_eq!(arrival_stamps_from_clock(result).unwrap_err().kind(), io::ErrorKind::Unsupported);
        }
        assert_eq!(arrival_stamps_from_clock(-1).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn port_stats_error_propagates_instead_of_returning_zeros() {
        assert_eq!(port_stats_from_result(0, 17, 42).unwrap(), (17, 42));
        let err = port_stats_from_result(-19, 99, 88).unwrap_err();
        assert!(err.to_string().starts_with("rte_eth_stats_get:"), "{err}");
        let err = port_stats_from_result(EINVAL, 0, 0).unwrap_err();
        assert!(err.kind() == io::ErrorKind::InvalidInput && err.to_string().starts_with("rte_eth_stats_get:"));
        assert_eq!(port_stats_from_result(-95, 0, 0).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(port_stats_from_result(ENOSYS, 0, 0).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(port_stats_from_result(1, 0, 0).unwrap_err().kind(), io::ErrorKind::Other);
        let err = read_port_stats(u16::MAX).unwrap_err();
        assert!(err.to_string().starts_with("rte_eth_stats_get:"), "{err}");
    }

    #[test]
    fn imissed_unmeasured_names_the_device_and_query_errors_propagate() {
        assert_eq!(imissed_unmeasured_from_result(1, "0000:03:00.0").unwrap(), None);
        assert_eq!(imissed_unmeasured_from_result(0, "0000:03:00.0").unwrap().unwrap(),
            "mlx5 PMD has no DevX q-counter on 0000:03:00.0 (its allocation failed, or DevX is off); its out_of_buffer (imissed) is unmeasured");
        let err = imissed_unmeasured_from_result(-19, "").unwrap_err();
        assert!(err.to_string().starts_with("imissed measurement query:"), "{err}");
        assert_eq!(imissed_unmeasured_from_result(2, "").unwrap_err().kind(), io::ErrorKind::Other);
        let err = read_imissed_unmeasured(u16::MAX).unwrap_err();
        assert!(err.to_string().starts_with("imissed measurement query:"), "{err}");
    }
}
