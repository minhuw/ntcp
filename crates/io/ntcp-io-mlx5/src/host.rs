//! Safe, EAL-free ConnectX (`mlx5`) DevX host layer: [`Port`], [`QueueHandle`],
//! [`HostedQueue`], and [`Flow`].
//!
//! Pure-Rust geometry, RQT/RETA planning, and capability-resolution helpers are
//! always compiled (including offline / non-native builds). Live DevX hardware
//! types (`Port`, `QueueHandle`, `HostedQueue`, `Flow`) require
//! `--features native`.
//!
//! Teardown ordering is structurally enforced:
//! `Flow`s / `HostedQueue`s -> `DrSteering` -> `TIR`s -> `RQT` -> `SQ`s/`RQ`s
//! -> `CQ`s -> `TIS` -> `TD` -> `MR`s/`UMEM`s/`UAR`s -> ring `AlignedRegion`s
//! -> `PD` -> `DevxContext`.

use crate::{HcaCapabilities, PortConfig, RxMode, prm::InlineMode};
use std::io;

#[cfg(feature = "native")]
use crate::{
    DEFAULT_RSS_KEY, Rss, RssAlgorithm, RxQueueStats, TxQueueStats,
    cqe::{MLX5_CQE_INIT_OP_OWN, cqe64_ptr_at},
    dr::{DrFlow, DrSteering, DrSteeringConfig, DrTableKind},
    ffi::{
        DeviceCaps, DevxContext, DevxObject, DevxUar, DevxUmem, MemoryRegion, MrAccessFlags,
        ProtectionDomain, UarPreference,
    },
    mem::{AlignedRegion, HugepagePolicy, PAGE_SIZE_4K, align_up},
    native::{Mlx5, Mlx5Config, RxQueueKind},
    prm::{
        self, CMD_OUT_MIN_LEN, CapMode, CapType, CqeCompLayout, CqeSize, CreateCqParams,
        CreateRqParams, CreateSqParams, CreateTirParams, CreateTisParams, HASH_FIELD_SEL_4TUPLE,
        L3ProtType, L4ProtType, MLX5_CMD_OP_MODIFY_RQ, MLX5_CMD_OP_MODIFY_RQT,
        MLX5_CMD_OP_MODIFY_SQ, MiniCqeResFormat, RqState, RxHashFieldSelect, RxHashFn, SqState,
        StridingRqParams, TIRC_PACKET_MERGE_IPV4_LRO, TirDispatch, TirLroParams, TsFormat,
        WqEndPadMode, WqParams, WqType,
    },
    ring::{
        CqRing, MPRQ_WQE_SIZE, Mlx5ChunkPool, MprqPool, MprqRing, RegularRqRing, RegularRxPool,
        SqConfig, SqRing, TxBouncePool,
    },
    sysfs::{ResolvedDevice, resolve_device},
    wqe::{DS_SIZE, WQEBB_SIZE, write_rq_dbr},
};
#[cfg(feature = "native")]
use ntcp_io::{
    BorrowedFrame, ClockDescriptor, ClockDomain, DeviceCounters, FastPathTxFlags, OwnedPacket,
    PacketIo, PacketLayer, Payload, ReceivedPacket, RxBurstSlot, RxChecksum, RxFrame,
    TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampUnit, TransmitError, TransmitRequest, TransmitTime,
    TxChunkSource, TxCompletion, TxOutcome, TxPacket, TxSchedulingCapabilities, TxSchedulingError,
    TxTimestampCompletion, TxTimestampRequest, ZeroCopyCapabilities,
};
#[cfg(feature = "native")]
use std::{
    collections::HashSet,
    net::Ipv4Addr,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

// ---------------------------------------------------------------------------
// Pure-Rust Host Planning & Validation Helpers (always compiled)
// ---------------------------------------------------------------------------

/// Compute a ConnectX power-of-two RQT table size for `queues` bounded by
/// `max_rqt_size`.
///
/// Matches ConnectX / DPDK mlx5 conventions: exact `queues` when `queues` is a
/// power of two, otherwise the largest power of two `<= min(max_rqt_size, 128)`
/// (at least `queues.next_power_of_two()`) to minimize queue weight skew.
pub fn compute_rqt_size(queues: u16, max_rqt_size: usize) -> io::Result<u16> {
    if queues == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "queues must be nonzero",
        ));
    }
    let max = max_rqt_size.min(usize::from(u16::MAX));
    if usize::from(queues) > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("queue count {queues} exceeds HCA max RQT size {max}"),
        ));
    }
    let size = if queues.is_power_of_two() {
        usize::from(queues)
    } else {
        let min_pow2 = usize::from(queues).next_power_of_two();
        if min_pow2 > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("power-of-two RQT size {min_pow2} exceeds HCA max RQT size {max}"),
            ));
        }
        let preferred = max.min(128);
        let preferred_pow2 = 1usize << (usize::BITS - 1 - preferred.leading_zeros());
        preferred_pow2.max(min_pow2)
    };
    Ok(size as u16)
}

/// Build the initial round-robin redirection table of `rqt_size` entries across
/// `0..queues`.
pub fn build_default_reta(queues: u16, rqt_size: u16) -> Vec<u16> {
    assert!(queues > 0);
    (0..rqt_size).map(|i| i % queues).collect()
}

/// Validate a caller-supplied RSS redirection table update.
pub fn validate_reta(reta: &[u16], expected_len: usize, queues: u16) -> io::Result<()> {
    if reta.len() != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "reta has {} entries but the device's RQT has {expected_len}",
                reta.len()
            ),
        ));
    }
    if reta.iter().any(|&q| q >= queues) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reta entry names a queue out of range",
        ));
    }
    Ok(())
}

/// Compute the effective RQ descriptor count (power of two) for `rx_mode`.
///
/// In [`RxMode::StridingMprq`], each WQE posts a large multi-stride chunk
/// (typically 128 KiB = 512 strides). If `config.rx_mode` was `Regular` and
/// auto-promoted to `StridingMprq` for `tcp_lro`, clamps `rq_desc` to a power
/// of two strictly below `mprq_chunks_per_queue` (at most half) so spare chunks
/// always remain available for borrowed [`ntcp_io::RxFrame`]s.
pub fn effective_rq_desc(config: &PortConfig, rx_mode: RxMode) -> io::Result<u16> {
    match rx_mode {
        RxMode::Regular => Ok(config.rx_desc),
        RxMode::StridingMprq { .. } => {
            if config.mprq_chunks_per_queue < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mprq_chunks_per_queue must be >= 4 in StridingMprq mode",
                ));
            }
            if matches!(config.rx_mode, RxMode::StridingMprq { .. }) {
                if u32::from(config.rx_desc) >= config.mprq_chunks_per_queue {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mprq_chunks_per_queue must exceed rx_desc in StridingMprq mode",
                    ));
                }
                return Ok(config.rx_desc);
            }
            // Auto-promoted from `Regular` for LRO: pick power of two <= min(rx_desc, chunks / 2).
            let max_wq = (config.mprq_chunks_per_queue / 2)
                .min(u32::from(config.rx_desc))
                .max(2) as usize;
            let pow2 = 1usize << (usize::BITS - 1 - max_wq.leading_zeros());
            Ok(pow2 as u16)
        }
    }
}

/// Validate that `rx_buf_size` can receive full `effective_mtu` Ethernet frames
/// (14 B Ethernet header + 4 B VLAN tag headroom) without silent truncation
/// when operating in [`RxMode::Regular`].
pub fn validate_regular_rx_buf_mtu(
    rx_mode: RxMode,
    rx_buf_size: u16,
    effective_mtu: u32,
) -> io::Result<()> {
    if matches!(rx_mode, RxMode::Regular) {
        let min_buf = effective_mtu.saturating_add(18);
        if u32::from(rx_buf_size) < min_buf {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "rx_buf_size ({rx_buf_size}) is smaller than effective MTU ({effective_mtu}) + 18 bytes \
                     in Regular RQ mode; increase rx_buf_size, lower config.mtu, or use RxMode::StridingMprq"
                ),
            ));
        }
    }
    Ok(())
}

/// Select a firmware-supported hardware LRO timer period in microseconds from
/// `HcaCapabilities::lro_timer_supported_periods`.
pub fn select_lro_timeout_usecs(caps: &HcaCapabilities) -> u16 {
    let mut best: Option<u32> = None;
    for &period in &caps.lro_timer_supported_periods {
        if period == 0 || period > u32::from(u16::MAX) {
            continue;
        }
        // Prefer the smallest period >= 16 us (typical Linux mlx5e default ~32 us).
        if best.is_none() || (period >= 16 && best.is_some_and(|b| b < 16 || period < b)) {
            best = Some(period);
        }
    }
    best.unwrap_or(16) as u16
}

/// Resolve the required minimum SQ WQE inline header mode from HCA capabilities
/// and optional NIC vport context.
pub fn resolve_min_inline_mode(
    caps: &HcaCapabilities,
    vport_inline: Option<InlineMode>,
) -> InlineMode {
    match caps.wqe_inline_mode {
        0 => InlineMode::L2,
        1 => vport_inline.unwrap_or(InlineMode::L2),
        2 => InlineMode::None,
        _ => InlineMode::L2,
    }
}

/// Compute single-write BlueFlame register size (bytes) from HCA capabilities
/// and UAR write-combining status (`0` forces 8-byte UAR doorbell mode).
pub fn resolve_bf_size(caps: &HcaCapabilities, is_write_combining: bool) -> usize {
    if !is_write_combining || !caps.bf || caps.log_bf_reg_size < 7 {
        return 0;
    }
    // `1 << log_bf_reg_size` is the total alternating pair; one slot is half.
    let half = 1usize << (caps.log_bf_reg_size - 1);
    half.clamp(64, 256)
}

/// Compute RX CQ slot count (power of two) bounded by `HcaCapabilities::log_max_cq_sz`.
pub fn compute_rx_cq_size(rq_desc: u16, rx_mode: RxMode, log_max_cq_sz: u8) -> usize {
    let max_slots = 1usize << log_max_cq_sz.clamp(6, 16);
    let desired = match rx_mode {
        RxMode::Regular => (usize::from(rq_desc) * 2).max(64),
        RxMode::StridingMprq { .. } => (usize::from(rq_desc) * 32).max(4096),
    };
    desired.next_power_of_two().min(max_slots)
}

/// Compute TX CQ slot count (power of two) bounded by `HcaCapabilities::log_max_cq_sz`.
pub fn compute_tx_cq_size(tx_desc: u16, log_max_cq_sz: u8) -> usize {
    let max_slots = 1usize << log_max_cq_sz.clamp(6, 16);
    (usize::from(tx_desc) * 2)
        .max(64)
        .next_power_of_two()
        .min(max_slots)
}

// ---------------------------------------------------------------------------
// Live DevX Host Layer (`feature = "native"`)
// ---------------------------------------------------------------------------

#[cfg(feature = "native")]
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[cfg(feature = "native")]
const DEFAULT_FLOW_MARK_LOG_HINT: u32 = 12;

#[cfg(feature = "native")]
fn init_cq_ring_memory(region: &mut AlignedRegion, num_slots: usize, cqe_size: CqeSize) {
    let base = region.as_mut_ptr();
    for slot in 0..num_slots {
        // SAFETY: `slot < num_slots` and `region.len() >= num_slots * cqe_size.bytes()`.
        unsafe {
            let cqe = cqe64_ptr_at(base, slot, cqe_size);
            ptr::write_volatile(&mut (*cqe).op_own, MLX5_CQE_INIT_OP_OWN);
        }
    }
}

#[cfg(feature = "native")]
unsafe fn reg_dma_mr(
    pd: &Arc<ProtectionDomain>,
    region: &AlignedRegion,
) -> io::Result<MemoryRegion> {
    // Try `LOCAL_WRITE | RELAXED_ORDERING` first; fall back to `LOCAL_WRITE`
    // cleanly if the kernel/HCA does not accept relaxed ordering.
    // SAFETY: caller guarantees `region` stays mapped until the returned MR drops.
    match unsafe { pd.reg_mr(region.as_mut_ptr(), region.mapped_len(), MrAccessFlags::DEFAULT_DMA) }
    {
        Ok(mr) => Ok(mr),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            // SAFETY: as above.
            unsafe { pd.reg_mr(region.as_mut_ptr(), region.mapped_len(), MrAccessFlags::LOCAL_WRITE) }
        }
        Err(err) => Err(err),
    }
}

#[cfg(feature = "native")]
fn query_hca_capabilities(ctx: &DevxContext) -> io::Result<(HcaCapabilities, Option<prm::NicVportContext>)> {
    let mut caps = HcaCapabilities::default();
    let mut out = vec![0u8; prm::QUERY_HCA_CAP_OUT_LEN];

    let in_gen = prm::encode_query_hca_cap_in(CapType::General, CapMode::Current);
    ctx.general_cmd(&in_gen, &mut out)?;
    prm::parse_hca_cap_general(&out, &mut caps)?;

    if caps.eth_net_offloads {
        out.fill(0);
        let in_eth = prm::encode_query_hca_cap_in(CapType::EthernetOffloads, CapMode::Current);
        ctx.general_cmd(&in_eth, &mut out)?;
        prm::parse_hca_cap_eth_offloads(&out, &mut caps)?;
    }

    if caps.qos {
        out.fill(0);
        let in_qos = prm::encode_query_hca_cap_in(CapType::Qos, CapMode::Current);
        if ctx.general_cmd(&in_qos, &mut out).is_ok() {
            let _ = prm::parse_hca_cap_qos(&out, &mut caps);
        }
    }

    let in_vport = prm::encode_query_nic_vport_context_in(0, false);
    let mut out_vport = vec![0u8; prm::QUERY_NIC_VPORT_CONTEXT_OUT_LEN];
    let vport = if ctx.general_cmd(&in_vport, &mut out_vport).is_ok() {
        prm::decode_query_nic_vport_context_out(&out_vport).ok()
    } else {
        None
    };

    Ok((caps, vport))
}

#[cfg(feature = "native")]
fn with_context(op: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{op}: {err}"))
}

/// Check `/proc/self/status` `CapEff` for `CAP_NET_RAW` (bit 13).
/// Returns `Some(true/false)` on Linux or `None` if unreadable.
#[cfg(feature = "native")]
fn process_has_cap_net_raw() -> Option<bool> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(hex) = line.strip_prefix("CapEff:") {
            let caps = u64::from_str_radix(hex.trim(), 16).ok()?;
            return Some((caps & (1u64 << 13)) != 0);
        }
    }
    None
}

#[cfg(feature = "native")]
fn modify_rq_state(rq_obj: &DevxObject, rqn: u32, cur: RqState, next: RqState) -> io::Result<()> {
    let cmd_in = prm::encode_modify_rq_state_in(rqn, cur, next);
    let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
    rq_obj
        .modify(&cmd_in, &mut cmd_out)
        .map_err(|e| with_context("MODIFY_RQ", e))?;
    prm::check_cmd_out(MLX5_CMD_OP_MODIFY_RQ, &cmd_out, CMD_OUT_MIN_LEN)?;
    Ok(())
}

#[cfg(feature = "native")]
fn modify_sq_state(sq_obj: &DevxObject, sqn: u32, cur: SqState, next: SqState) -> io::Result<()> {
    let cmd_in = prm::encode_modify_sq_state_in(sqn, cur, next);
    let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
    sq_obj.modify(&cmd_in, &mut cmd_out)?;
    prm::check_cmd_out(MLX5_CMD_OP_MODIFY_SQ, &cmd_out, CMD_OUT_MIN_LEN)?;
    Ok(())
}

#[cfg(feature = "native")]
struct PortRxQueue {
    // Strict top-to-bottom drop order:
    // 1. Direct TIR (references `rqn`)
    direct_tir: Arc<DevxObject>,
    _tirn: u32,
    // 2. RQ (references `rx_cqn`, `rq_umem`, `rx_dbr_umem`, `pd`)
    rq_obj: DevxObject,
    rqn: u32,
    // 3. RX CQ (references `rx_cq_umem`, `rx_dbr_umem`, `port_cq_uar`)
    _rx_cq_obj: DevxObject,
    _rx_cqn: u32,
    // 4. DevX UMEMs (deregistered BEFORE `AlignedRegion`s unmap!)
    _rq_umem: DevxUmem,
    _rx_cq_umem: DevxUmem,
    _rx_dbr_umem: DevxUmem,
    // 5. Ring backing memory (unmapped LAST!)
    rq_region: AlignedRegion,
    rx_cq_region: AlignedRegion,
    rx_dbr_region: AlignedRegion,
    // Immutable queue metadata
    rq_desc: u16,
    log_rx_cq_size: u8,
    cqe_size: CqeSize,
    mini_cqe_res_format: MiniCqeResFormat,
    eqn: u32,
    rx_nombuf: Arc<AtomicU64>,
}

#[cfg(feature = "native")]
struct RssState {
    // Drop order: RSS TIR drops BEFORE RQT!
    rss_tir: Arc<DevxObject>,
    rqt_obj: DevxObject,
    rqtn: u32,
    key: [u8; 40],
    reta: Mutex<Vec<u16>>,
}

#[cfg(feature = "native")]
struct PortInner {
    // STRICT TOP-TO-BOTTOM DROP ORDER (never leak kernel/HW objects!):
    // 1. Steering domain/tables/matchers/rules (holds `Arc<DevxObject>` to TIRs)
    steering: DrSteering,
    // 2. RSS TIR -> RQT (RQT references every queue's `rqn`)
    rss: Option<RssState>,
    // 3. Per-queue Direct TIR -> RQ -> RX CQ -> UMEMs -> ring AlignedRegions
    rx_queues: Vec<PortRxQueue>,
    // 4. TIS (references TD & PD)
    _tis: DevxObject,
    tisn: u32,
    // 5. Transport Domain (references ctx)
    _td: DevxObject,
    _tdn: u32,
    // 6. Shared NC UAR for port RX & TX CQs (`HostedQueue` drops before `PortInner`)
    port_cq_uar: DevxUar,
    // 7. Protection Domain
    pd: Arc<ProtectionDomain>,
    // 8. DevX device context (closed VERY LAST)
    ctx: Arc<DevxContext>,

    // Immutable port metadata
    resolved: ResolvedDevice,
    config: PortConfig,
    hca_caps: HcaCapabilities,
    device_caps: DeviceCaps,
    effective_rx_mode: RxMode,
    effective_mtu: u32,
    min_inline_mode: InlineMode,
    tcp_segmentation: bool,
    rx_checksum: bool,
    rx_ipv4_checksum: bool,
    tx_checksum: bool,
    tx_ipv4_checksum: bool,
    tcp_lro: bool,
    empw: bool,
    wait_on_time: bool,
    clock: Option<ClockDescriptor>,
    taken: Box<[AtomicBool]>,
}

#[cfg(feature = "native")]
// SAFETY: All DevX/DR handles inside `PortInner` are `Send + Sync`;
// per-queue exclusive ownership is enforced by `taken`.
unsafe impl Send for PortInner {}
#[cfg(feature = "native")]
// SAFETY: as above; shared references use thread-safe DevX ioctls, atomics, or mutexes.
unsafe impl Sync for PortInner {}

#[cfg(feature = "native")]
impl PortInner {
    fn read_clock(&self) -> io::Result<u64> {
        if let Some(ts) = self.ctx.read_clock_mmio() {
            return Ok(ts);
        }
        self.ctx.read_clock()
    }

    fn read_clock_mmio(&self) -> Option<u64> {
        self.ctx.read_clock_mmio()
    }
}

/// Owned ConnectX (`mlx5`) DevX Ethernet port with isolated `mlx5dv_dr` flow
/// steering and optional multi-queue RSS (`RQT` + Indirect `TIR`).
///
/// Requires no global EAL singleton: multiple independent ports may coexist
/// cleanly in the same process.
#[cfg(feature = "native")]
pub struct Port {
    inner: Arc<PortInner>,
}

#[cfg(feature = "native")]
impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Port")
            .field("ibdev", &self.inner.resolved.ibdev_name)
            .field("netdev", &self.inner.resolved.netdev_name)
            .field("pci", &self.inner.resolved.pci_addr)
            .field("queues", &self.queues())
            .field("isolate", &self.inner.config.isolate)
            .field("rx_mode", &self.inner.effective_rx_mode)
            .finish()
    }
}

#[cfg(feature = "native")]
impl Port {
    /// Open and initialize a ConnectX DevX port from `config`.
    ///
    /// Resolves `config.device` (Linux netdev name, PCI BDF address, or RDMA
    /// device name) via sysfs without global EAL state, queries HCA
    /// capabilities, allocates PD / TD / TIS / EQNs / per-queue RX CQs & RQs
    /// (in `RST` state) / direct TIRs / optional RQT + RSS TIR / `DrSteering`.
    pub fn start(config: PortConfig) -> io::Result<Self> {
        config.validate()?;
        let resolved = resolve_device(&config.device)?;
        let ctx = DevxContext::open(&resolved.ibdev_name)?;
        let device_caps = ctx.query_device_caps()?;
        let (hca_caps, vport_ctx) = query_hca_capabilities(&ctx)?;

        let effective_rx_mode = config.effective_rx_mode(&hca_caps);
        let rq_desc = effective_rq_desc(&config, effective_rx_mode)?;
        if let RxMode::StridingMprq {
            log_stride_bytes,
            log_num_strides,
        } = effective_rx_mode
        {
            let num_base = if hca_caps.ext_stride_num_range {
                prm::MLX5_MPWQE_LOG_NUM_STRIDES_EXT_BASE
            } else {
                prm::MLX5_MPWQE_LOG_NUM_STRIDES_BASE
            };
            if log_num_strides < num_base {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "MPRQ log_num_strides {log_num_strides} below HCA minimum {num_base}"
                    ),
                ));
            }
            if hca_caps.log_min_stride_sz_rq > 0
                && (log_stride_bytes < hca_caps.log_min_stride_sz_rq
                    || log_stride_bytes > hca_caps.log_max_stride_sz_rq)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "MPRQ log_stride_bytes {log_stride_bytes} outside HCA range {}..={}",
                        hca_caps.log_min_stride_sz_rq, hca_caps.log_max_stride_sz_rq
                    ),
                ));
            }
        }

        let max_wq = 1usize << hca_caps.log_max_wq_sz.clamp(4, 16);
        if usize::from(rq_desc) > max_wq || usize::from(config.tx_desc) > max_wq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "descriptor count (rx={rq_desc}, tx={}) exceeds HCA max_wq_sz {max_wq}",
                    config.tx_desc
                ),
            ));
        }

        let tcp_lro = config.tcp_lro
            && hca_caps.supports_lro()
            && matches!(effective_rx_mode, RxMode::StridingMprq { .. });
        let tcp_segmentation =
            config.tcp_segmentation && hca_caps.supports_tso() && hca_caps.csum_cap;
        let rx_checksum = config.checksum_offload && hca_caps.csum_cap;
        let rx_ipv4_checksum = rx_checksum;
        let tx_checksum = config.checksum_offload && hca_caps.csum_cap;
        let tx_ipv4_checksum = tx_checksum;
        let empw = config.empw && hca_caps.supports_empw();
        let wait_on_time = config.tx_scheduling && hca_caps.supports_wait_on_time();
        let min_inline_mode =
            resolve_min_inline_mode(&hca_caps, vport_ctx.map(|v| v.min_wqe_inline_mode));
        let cqe_size = hca_caps.default_cqe_size();

        // CQE compression drops per-packet timestamps and LRO fields, so only
        // enable when neither timestamps nor LRO are active.
        let want_cqe_comp = config.cqe_compression
            && !config.rx_timestamps
            && !tcp_lro
            && hca_caps.cqe_compression
            && (cqe_size == CqeSize::Bytes64 || hca_caps.cqe_compression_128)
            && match effective_rx_mode {
                RxMode::Regular => true,
                RxMode::StridingMprq { .. } => hca_caps.mini_cqe_resp_stride_index,
            };
        let mini_cqe_res_format = match effective_rx_mode {
            RxMode::Regular => MiniCqeResFormat::Hash,
            RxMode::StridingMprq { .. } => MiniCqeResFormat::CsumStridx,
        };

        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let clock = if config.rx_timestamps || config.tx_timestamps || wait_on_time {
            Some(ClockDescriptor {
                domain: ClockDomain::Device(generation),
                unit: TimestampUnit::RawTicks {
                    identity: generation,
                },
            })
        } else {
            None
        };

        let effective_mtu = if config.mtu > 0 {
            u32::from(config.mtu).min(resolved.mtu)
        } else {
            resolved.mtu
        };
        validate_regular_rx_buf_mtu(effective_rx_mode, config.rx_buf_size, effective_mtu)?;

        let tir_lro = if tcp_lro {
            let chunk_bytes = match effective_rx_mode {
                RxMode::StridingMprq {
                    log_stride_bytes,
                    log_num_strides,
                } => (1usize << log_stride_bytes) * (1usize << log_num_strides),
                RxMode::Regular => 0,
            };
            let max_units = ((chunk_bytes.saturating_sub(64)) / 256).clamp(1, 255) as u8;
            Some(TirLroParams {
                timeout_period_usecs: select_lro_timeout_usecs(&hca_caps),
                max_ip_payload_size_units: max_units,
                packet_merge_mask: TIRC_PACKET_MERGE_IPV4_LRO as u8,
            })
        } else {
            None
        };

        // Allocate PD, Transport Domain, TIS, and shared CQ UAR.
        let pd = ctx.alloc_pd()?;
        let (td, tdn) = {
            let cmd_in = prm::encode_alloc_transport_domain_in();
            let mut cmd_out = [0u8; prm::ALLOC_TD_OUT_LEN];
            let obj = ctx
                .create_obj(&cmd_in, &mut cmd_out)
                .map_err(|e| with_context("ALLOC_TRANSPORT_DOMAIN", e))?;
            let tdn = prm::decode_alloc_transport_domain_out(&cmd_out)?;
            (obj, tdn)
        };
        let (tis, tisn) = {
            let cmd_in = prm::encode_create_tis_in(&CreateTisParams {
                transport_domain: tdn,
                prio: 0,
                // ConnectX-5 requires `tisc.pd == 0` for standard Ethernet TIS;
                // non-zero PD is rejected with FW BAD_PARAM (0x03).
                pdn: 0,
                lag_tx_port_affinity: 0,
                strict_lag_tx_port_affinity: false,
            });
            let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
            let obj = ctx.create_obj(&cmd_in, &mut cmd_out).map_err(|e| {
                // On Linux 6.x+, `mlx5dv_open_device(DEVX)` succeeds without
                // `CAP_NET_RAW` by omitting `MLX5_UCTX_CAP_RAW_TX`; firmware
                // then rejects `CREATE_TIS` with status=0x03, syndrome=0x006a6678.
                if process_has_cap_net_raw() == Some(false)
                    && e.to_string().contains("syndrome=0x006a6678")
                {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "CREATE_TIS requires CAP_NET_RAW (MLX5_UCTX_CAP_RAW_TX not granted): {e}"
                        ),
                    )
                } else {
                    with_context("CREATE_TIS", e)
                }
            })?;
            let tisn = prm::decode_create_tis_out(&cmd_out)?;
            (obj, tisn)
        };
        let port_cq_uar = ctx.alloc_uar(UarPreference::PreferNc)?;

        let huge_policy = config.hugepage_policy();
        let num_vectors = device_caps.num_comp_vectors.max(1);
        let rx_cq_slots = compute_rx_cq_size(rq_desc, effective_rx_mode, hca_caps.log_max_cq_sz);
        let log_rx_cq_size = rx_cq_slots.trailing_zeros() as u8;
        let striding_params = match effective_rx_mode {
            RxMode::Regular => None,
            RxMode::StridingMprq {
                log_stride_bytes,
                log_num_strides,
            } => Some(StridingRqParams {
                log_stride_bytes,
                log_num_strides,
                ext_stride_num_range: hca_caps.ext_stride_num_range,
                two_byte_shift_en: true,
            }),
        };

        let mut rx_queues = Vec::with_capacity(usize::from(config.queues));
        for q in 0..config.queues {
            let eqn = ctx.query_eqn(u32::from(q) % num_vectors)?;
            let mut rx_cq_region =
                AlignedRegion::allocate_ring(rx_cq_slots * cqe_size.bytes(), huge_policy)?;
            init_cq_ring_memory(&mut rx_cq_region, rx_cq_slots, cqe_size);
            let rx_dbr_region =
                AlignedRegion::allocate_ring(PAGE_SIZE_4K, HugepagePolicy::RegularOnly)?;
            let rq_wqe_size = if striding_params.is_some() {
                MPRQ_WQE_SIZE
            } else {
                DS_SIZE
            };
            let rq_region =
                AlignedRegion::allocate_ring(usize::from(rq_desc) * rq_wqe_size, huge_policy)?;

            // SAFETY: each `AlignedRegion` lives inside `PortRxQueue` and drops
            // AFTER its corresponding `DevxUmem`.
            let rx_cq_umem = unsafe {
                ctx.reg_umem(
                    rx_cq_region.as_mut_ptr(),
                    rx_cq_region.mapped_len(),
                    MrAccessFlags::LOCAL_WRITE,
                )?
            };
            // SAFETY: as above.
            let rx_dbr_umem = unsafe {
                ctx.reg_umem(
                    rx_dbr_region.as_mut_ptr(),
                    rx_dbr_region.mapped_len(),
                    MrAccessFlags::LOCAL_WRITE,
                )?
            };
            // SAFETY: as above.
            let rq_umem = unsafe {
                ctx.reg_umem(
                    rq_region.as_mut_ptr(),
                    rq_region.mapped_len(),
                    MrAccessFlags::LOCAL_WRITE,
                )?
            };

            let mut cq_params = CreateCqParams {
                cqe_size,
                log_cq_size: log_rx_cq_size,
                uar_page: port_cq_uar.page_id(),
                eqn,
                cq_umem_id: rx_cq_umem.umem_id(),
                cq_umem_offset: 0,
                dbr_umem_id: rx_dbr_umem.umem_id(),
                dbr_umem_offset: 0,
                cqe_comp_en: want_cqe_comp,
                mini_cqe_res_format,
                cqe_compression_layout: CqeCompLayout::Basic,
                collapsed: false,
                overrun_ignore: false,
                cq_period: 0,
                cq_max_count: 0,
            };
            let (rx_cq_obj, rx_cqn) = {
                let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
                let cmd_in = prm::encode_create_cq_in(&cq_params);
                match ctx.create_obj(&cmd_in, &mut cmd_out) {
                    Ok(obj) => {
                        let cqn = prm::decode_create_cq_out(&cmd_out)?;
                        (obj, cqn)
                    }
                    Err(_) if cq_params.cqe_comp_en => {
                        // Retry cleanly without CQE compression if firmware declined it.
                        cq_params.cqe_comp_en = false;
                        cmd_out.fill(0);
                        let fallback_in = prm::encode_create_cq_in(&cq_params);
                        let obj = ctx
                            .create_obj(&fallback_in, &mut cmd_out)
                            .map_err(|e| with_context("CREATE_CQ(fallback)", e))?;
                        let cqn = prm::decode_create_cq_out(&cmd_out)?;
                        (obj, cqn)
                    }
                    Err(e) => return Err(with_context("CREATE_CQ", e)),
                }
            };

            let rq_params = CreateRqParams {
                cqn: rx_cqn,
                user_index: u32::from(q),
                counter_set_id: 0,
                ts_format: TsFormat::FreeRunning,
                scatter_fcs: false,
                vlan_strip_disable: true,
                flush_in_error_en: true,
                wq: WqParams {
                    wq_type: if striding_params.is_some() {
                        WqType::LinkedListStridingRq
                    } else {
                        WqType::Cyclic
                    },
                    end_padding_mode: WqEndPadMode::None,
                    pdn: pd.pdn(),
                    uar_page: 0,
                    // Striding RQ requires `log_wq_stride >= 5` (32 B `mlx5_wqe_mprq`:
                    // 16 B `next_seg` + 16 B `dseg`); Regular RQ uses 4 (16 B `dseg`).
                    log_wq_stride: if striding_params.is_some() { 5 } else { 4 },
                    log_wq_sz: rq_desc.trailing_zeros() as u8,
                    log_wq_pg_sz: 0,
                    wq_umem_id: rq_umem.umem_id(),
                    wq_umem_offset: 0,
                    dbr_umem_id: rx_dbr_umem.umem_id(),
                    dbr_umem_offset: 64,
                    striding: striding_params,
                },
            };
            let (rq_obj, rqn) = {
                let cmd_in = prm::encode_create_rq_in(&rq_params);
                let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
                let obj = ctx
                    .create_obj(&cmd_in, &mut cmd_out)
                    .map_err(|e| with_context("CREATE_RQ", e))?;
                let rqn = prm::decode_create_rq_out(&cmd_out)?;
                (obj, rqn)
            };

            let (direct_tir, tirn) = {
                let cmd_in = prm::encode_create_tir_in(&CreateTirParams {
                    transport_domain: tdn,
                    dispatch: TirDispatch::Direct { rqn },
                    lro: tir_lro,
                    self_lb_block: 0,
                });
                let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
                let obj = ctx
                    .create_obj(&cmd_in, &mut cmd_out)
                    .map_err(|e| with_context("CREATE_TIR(direct)", e))?;
                let out = prm::decode_create_tir_out(&cmd_out)?;
                (Arc::new(obj), out.tirn)
            };

            rx_queues.push(PortRxQueue {
                direct_tir,
                _tirn: tirn,
                rq_obj,
                rqn,
                _rx_cq_obj: rx_cq_obj,
                _rx_cqn: rx_cqn,
                _rq_umem: rq_umem,
                _rx_cq_umem: rx_cq_umem,
                _rx_dbr_umem: rx_dbr_umem,
                rq_region,
                rx_cq_region,
                rx_dbr_region,
                rq_desc,
                log_rx_cq_size,
                cqe_size,
                mini_cqe_res_format,
                eqn,
                rx_nombuf: Arc::new(AtomicU64::new(0)),
            });
        }

        // Optional RQT + Indirect RSS TIR.
        let rss = if config.rss {
            let max_rqt = hca_caps.max_rqt_size().max(usize::from(config.queues));
            let rqt_size = compute_rqt_size(config.queues, max_rqt)?;
            let reta = build_default_reta(config.queues, rqt_size);
            let rqns: Vec<u32> = reta.iter().map(|&q| rx_queues[usize::from(q)].rqn).collect();
            let (rqt_obj, rqtn) = {
                let cmd_in = prm::encode_create_rqt_in(rqt_size, &rqns);
                let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
                let obj = ctx
                    .create_obj(&cmd_in, &mut cmd_out)
                    .map_err(|e| with_context("CREATE_RQT", e))?;
                let rqtn = prm::decode_create_rqt_out(&cmd_out)?;
                (obj, rqtn)
            };

            let mut key = DEFAULT_RSS_KEY;
            if let Some(custom) = &config.rss_key {
                key.copy_from_slice(custom);
            }
            let rss_tir = {
                let cmd_in = prm::encode_create_tir_in(&CreateTirParams {
                    transport_domain: tdn,
                    dispatch: TirDispatch::Indirect {
                        rqtn,
                        rx_hash_fn: RxHashFn::Toeplitz,
                        rx_hash_symmetric: false,
                        toeplitz_key: key,
                        outer_hash_fields: RxHashFieldSelect {
                            l3_prot_type: L3ProtType::Ipv4,
                            l4_prot_type: L4ProtType::Tcp,
                            selected_fields: HASH_FIELD_SEL_4TUPLE,
                        },
                    },
                    lro: tir_lro,
                    self_lb_block: 0,
                });
                let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
                let obj = ctx
                    .create_obj(&cmd_in, &mut cmd_out)
                    .map_err(|e| with_context("CREATE_TIR(rss)", e))?;
                let _ = prm::decode_create_tir_out(&cmd_out)?;
                Arc::new(obj)
            };

            Some(RssState {
                rss_tir,
                rqt_obj,
                rqtn,
                key,
                reta: Mutex::new(reta),
            })
        } else {
            None
        };

        // Initialize `mlx5dv_dr` NIC_RX steering (default `isolate: true`).
        let steering = if config.isolate {
            DrSteering::new(
                &ctx,
                DrSteeringConfig {
                    isolate: true,
                    flow_mark_log_hint: Some(DEFAULT_FLOW_MARK_LOG_HINT),
                },
                None,
            )?
        } else {
            let default_tir = rss
                .as_ref()
                .map(|r| Arc::clone(&r.rss_tir))
                .unwrap_or_else(|| Arc::clone(&rx_queues[0].direct_tir));
            DrSteering::new(
                &ctx,
                DrSteeringConfig {
                    isolate: false,
                    flow_mark_log_hint: Some(DEFAULT_FLOW_MARK_LOG_HINT),
                },
                Some(default_tir),
            )?
        };
        // `DrSteering::new` picks the root table only for rdma-core's "domain
        // has no software steering" answer; say so once per port, since it
        // changes which layer validates every rule.
        if steering.active_table() == DrTableKind::Root {
            eprintln!(
                "ntcp-io-mlx5: {} (netdev {}, pci {}) has no mlx5dv_dr software steering \
                 (mlx5dv_dr_table_create(level=1): EOPNOTSUPP); installing steering rules \
                 in the root table",
                resolved.ibdev_name, resolved.netdev_name, resolved.pci_addr,
            );
        }

        let taken = (0..config.queues)
            .map(|_| AtomicBool::new(false))
            .collect();

        Ok(Self {
            inner: Arc::new(PortInner {
                steering,
                rss,
                rx_queues,
                _tis: tis,
                tisn,
                _td: td,
                _tdn: tdn,
                port_cq_uar,
                pd,
                ctx,
                resolved,
                config,
                hca_caps,
                device_caps,
                effective_rx_mode,
                effective_mtu,
                min_inline_mode,
                tcp_segmentation,
                rx_checksum,
                rx_ipv4_checksum,
                tx_checksum,
                tx_ipv4_checksum,
                tcp_lro,
                empw,
                wait_on_time,
                clock,
                taken,
            }),
        })
    }

    #[inline]
    pub fn queues(&self) -> u16 {
        self.inner.rx_queues.len() as u16
    }

    #[inline]
    pub fn clock(&self) -> Option<ClockDescriptor> {
        self.inner.clock
    }

    /// Read the current raw 64-bit HCA hardware clock (prefers direct BAR MMIO
    /// when mapped, falling back to `ibv_query_rt_values_ex`).
    #[inline]
    pub fn read_clock(&self) -> io::Result<u64> {
        self.inner.read_clock()
    }

    /// Read the raw 64-bit HCA hardware clock directly from mapped BAR MMIO
    /// without entering the kernel, or `None` if MMIO clock mapping is unavailable.
    #[inline]
    pub fn read_clock_mmio(&self) -> Option<u64> {
        self.inner.read_clock_mmio()
    }

    /// Ethernet MAC address of this port (from sysfs).
    #[inline]
    pub fn mac_address(&self) -> io::Result<[u8; 6]> {
        Ok(self.inner.resolved.mac_address)
    }

    /// Active IP MTU configured for this port.
    #[inline]
    pub fn mtu(&self) -> u32 {
        self.inner.effective_mtu
    }

    /// Queried PRM [`HcaCapabilities`] for this ConnectX device.
    #[inline]
    pub fn capabilities(&self) -> &HcaCapabilities {
        &self.inner.hca_caps
    }

    /// Queried `libibverbs`/`libmlx5` [`DeviceCaps`] metadata.
    #[inline]
    pub fn device_caps(&self) -> &DeviceCaps {
        &self.inner.device_caps
    }

    /// Resolved Linux sysfs / PCI / RDMA identity for this port.
    #[inline]
    pub fn resolved_device(&self) -> &ResolvedDevice {
        &self.inner.resolved
    }

    /// Driver name identifying this pure-Rust DevX backend (`"mlx5_devx"`).
    #[inline]
    pub fn driver_name(&self) -> io::Result<String> {
        Ok("mlx5_devx".to_owned())
    }

    #[inline]
    pub fn is_isolated(&self) -> bool {
        self.inner.config.isolate
    }

    /// The `mlx5dv_dr` table this port's steering rules are installed in.
    #[inline]
    pub fn steering_table(&self) -> DrTableKind {
        self.inner.steering.active_table()
    }

    #[inline]
    pub fn rx_mode(&self) -> RxMode {
        self.inner.effective_rx_mode
    }

    #[inline]
    pub fn tcp_segmentation(&self) -> bool {
        self.inner.tcp_segmentation
    }

    #[inline]
    pub fn rx_checksum(&self) -> bool {
        self.inner.rx_checksum
    }

    #[inline]
    pub fn rx_ipv4_checksum(&self) -> bool {
        self.inner.rx_ipv4_checksum
    }

    #[inline]
    pub fn tx_checksum(&self) -> bool {
        self.inner.tx_checksum
    }

    #[inline]
    pub fn tx_ipv4_checksum(&self) -> bool {
        self.inner.tx_ipv4_checksum
    }

    #[inline]
    pub fn tcp_lro(&self) -> bool {
        self.inner.tcp_lro
    }

    #[inline]
    pub fn empw(&self) -> bool {
        self.inner.empw
    }

    #[inline]
    pub fn wait_on_time(&self) -> bool {
        self.inner.wait_on_time
    }

    /// Port-level [`DeviceCounters`].
    ///
    /// Returns `Err(io::ErrorKind::Unsupported)` until dedicated DevX
    /// `q_counter` objects (`ALLOC_Q_COUNTER` / `QUERY_Q_COUNTER`) are wired
    /// onto DevX RQs. Kernel `SIOCETHTOOL` `rx_out_of_buffer` counters belong
    /// to `mlx5e` (`counter_set_id: 0`) and do not observe DevX RQ drops.
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        Err(crate::unsupported_device_counters())
    }

    /// Steer all IPv4 packets addressed to `dst` directly to `queue`.
    pub fn steer_ipv4(&self, dst: Ipv4Addr, queue: u16) -> io::Result<Flow> {
        let rxq = self
            .inner
            .rx_queues
            .get(usize::from(queue))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "flow target queue out of range")
            })?;
        let dr_flow = self.inner.steering.steer_ipv4(dst, &rxq.direct_tir)?;
        Ok(Flow {
            _dr_flow: dr_flow,
            _port: Arc::clone(&self.inner),
        })
    }

    /// Steer all IPv4 packets addressed to `dst` into the port's hardware RSS
    /// TIR (distributing flows across queues via RQT) and steer Ethernet ARP
    /// cleanly to queue 0's direct TIR — safe in isolated mode (`isolate: true`).
    pub fn steer_ipv4_rss(&self, dst: Ipv4Addr) -> io::Result<Flow> {
        let rss = self.inner.rss.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "rss is not enabled on this port",
            )
        })?;
        let q0_tir = &self.inner.rx_queues[0].direct_tir;
        let dr_flow = self
            .inner
            .steering
            .steer_ipv4_rss(dst, &rss.rss_tir, Some(q0_tir))?;
        Ok(Flow {
            _dr_flow: dr_flow,
            _port: Arc::clone(&self.inner),
        })
    }

    /// Steer Ethernet ARP (`0x0806`) frames directly to `queue` (useful with
    /// [`Self::steer_ipv4`] in isolated mode when ARP resolution is desired).
    pub fn steer_arp(&self, queue: u16) -> io::Result<Flow> {
        let rxq = self
            .inner
            .rx_queues
            .get(usize::from(queue))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "flow target queue out of range")
            })?;
        let dr_flow = self.inner.steering.steer_arp(&rxq.direct_tir)?;
        Ok(Flow {
            _dr_flow: dr_flow,
            _port: Arc::clone(&self.inner),
        })
    }

    /// Steer IPv4 TCP packets addressed to `dst` whose destination port masked
    /// with `mask` equals `port` to `queue` (strictly higher priority than
    /// [`Self::steer_ipv4`] / [`Self::steer_ipv4_rss`], below 4-tuple
    /// `FLOW_TAG` marks).
    pub fn steer_tcp_port(
        &self,
        dst: Ipv4Addr,
        port: u16,
        mask: u16,
        queue: u16,
    ) -> io::Result<Flow> {
        let rxq = self
            .inner
            .rx_queues
            .get(usize::from(queue))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "flow target queue out of range")
            })?;
        let dr_flow = self
            .inner
            .steering
            .steer_tcp_port(dst, port, mask, &rxq.direct_tir)?;
        Ok(Flow {
            _dr_flow: dr_flow,
            _port: Arc::clone(&self.inner),
        })
    }

    /// Query active RSS hash key, function, and redirection table (`Ok(None)`
    /// when `rss` was not enabled).
    pub fn rss(&self) -> io::Result<Option<Rss>> {
        let Some(rss) = &self.inner.rss else {
            return Ok(None);
        };
        let reta = rss
            .reta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Ok(Some(Rss {
            key: rss.key.to_vec(),
            algorithm: RssAlgorithm::from_prm(RxHashFn::Toeplitz, false),
            ipv4_tcp: true,
            ipv4: false,
            ipv4_fragments: false,
            reta,
        }))
    }

    /// Live-update the hardware RQT redirection table (`MODIFY_RQT`, zero flow
    /// restart).
    pub fn set_reta(&self, reta: &[u16]) -> io::Result<()> {
        let rss = self.inner.rss.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "rss is not enabled on this port",
            )
        })?;
        let mut cur = rss.reta.lock().unwrap_or_else(|e| e.into_inner());
        validate_reta(reta, cur.len(), self.queues())?;
        let rqns: Vec<u32> = reta
            .iter()
            .map(|&q| self.inner.rx_queues[usize::from(q)].rqn)
            .collect();
        let cmd_in = prm::encode_modify_rqt_in(rss.rqtn, &rqns);
        let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
        rss.rqt_obj.modify(&cmd_in, &mut cmd_out)?;
        prm::check_cmd_out(MLX5_CMD_OP_MODIFY_RQT, &cmd_out, CMD_OUT_MIN_LEN)?;
        cur.clear();
        cur.extend_from_slice(reta);
        Ok(())
    }

    /// Take exclusive ownership of queue pair `index` to move to a worker
    /// thread and call [`QueueHandle::attach`].
    pub fn take_queue(&self, index: u16) -> io::Result<QueueHandle> {
        let taken = self
            .inner
            .taken
            .get(usize::from(index))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "queue index out of range"))?;
        if taken.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "queue already taken",
            ));
        }
        Ok(QueueHandle {
            port: Arc::clone(&self.inner),
            queue: index,
            attached: false,
        })
    }
}

/// RAII steering flow handle created by [`Port::steer_ipv4`],
/// [`Port::steer_ipv4_rss`], [`Port::steer_tcp_port`], or [`Port::steer_arp`].
///
/// Destroys its DR rules on drop before the port tears down.
#[cfg(feature = "native")]
pub struct Flow {
    // Dropped BEFORE `_port`, guaranteeing rules destroy before TIRs/domain!
    _dr_flow: DrFlow,
    _port: Arc<PortInner>,
}

#[cfg(feature = "native")]
impl std::fmt::Debug for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flow")
            .field("dr_flow", &self._dr_flow)
            .finish()
    }
}

/// Exclusive unattached handle to one queue pair. Move to the target worker
/// thread and call [`Self::attach`] to allocate queue-local slabs, create the
/// TX CQ/SQ/UAR/MRs, post initial RQ descriptors, and transition RQ & SQ to `RDY`.
#[cfg(feature = "native")]
pub struct QueueHandle {
    port: Arc<PortInner>,
    queue: u16,
    attached: bool,
}

#[cfg(feature = "native")]
impl Drop for QueueHandle {
    fn drop(&mut self) {
        if !self.attached {
            self.port.taken[usize::from(self.queue)].store(false, Ordering::Release);
        }
    }
}

#[cfg(feature = "native")]
impl QueueHandle {
    #[inline]
    pub fn queue(&self) -> u16 {
        self.queue
    }

    /// Attach this queue on the calling worker thread:
    /// 1. Allocates queue-local RX packet slab (`RegularRxPool` or `MprqPool`)
    ///    and TX slabs (`Mlx5ChunkPool`, `TxBouncePool`) with the configured
    ///    [`HugepagePolicy`], registering Verbs MRs (`ibv_reg_mr`).
    /// 2. Allocates a dedicated TX BlueFlame/NC UAR, TX CQ, and SQ (`RST`).
    /// 3. Posts initial RQ descriptors and rings RQ DBR.
    /// 4. Transitions RQ (`RST -> RDY`) and SQ (`RST -> RDY`).
    pub fn attach(mut self) -> io::Result<HostedQueue> {
        let port = &self.port;
        let rxq = &port.rx_queues[usize::from(self.queue)];
        let cfg = &port.config;
        let huge_policy = cfg.hugepage_policy();

        // 1. Allocate RX packet slab and register its DMA MR.
        let (mut rx_ring, rx_mr) = match port.effective_rx_mode {
            RxMode::Regular => {
                let pool = RegularRxPool::new(
                    cfg.rx_buffers_per_queue,
                    u32::from(cfg.rx_buf_size),
                    0,
                    huge_policy,
                )?;
                // SAFETY: `rx_mr` is destroyed in `HostedQueue::drop` BEFORE `Mlx5`
                // drops `RegularRxPool`.
                let mr = unsafe { reg_dma_mr(&port.pd, pool.region())? };
                pool.set_lkey(mr.lkey());
                // SAFETY: `rxq.rq_region` and `rxq.rx_dbr_region` stay mapped for
                // the lifetime of `port` (`Arc<PortInner>` outlives `Mlx5`).
                let rq = unsafe {
                    RegularRqRing::new(
                        rxq.rq_region.as_mut_ptr(),
                        rxq.rx_dbr_region.as_mut_ptr().add(64).cast::<u32>(),
                        rxq.rq_desc,
                        pool,
                    )
                };
                (RxQueueKind::Regular(rq), mr)
            }
            RxMode::StridingMprq {
                log_stride_bytes,
                log_num_strides,
            } => {
                let pool = MprqPool::new(
                    cfg.mprq_chunks_per_queue,
                    log_stride_bytes,
                    log_num_strides,
                    0,
                    huge_policy,
                )?;
                // SAFETY: `rx_mr` is destroyed in `HostedQueue::drop` BEFORE `Mlx5`
                // drops `MprqPool`.
                let mr = unsafe { reg_dma_mr(&port.pd, pool.region())? };
                pool.set_lkey(mr.lkey());
                // SAFETY: `rxq.rq_region` and `rxq.rx_dbr_region` outlive `Mlx5`.
                let rq = unsafe {
                    MprqRing::new(
                        rxq.rq_region.as_mut_ptr(),
                        rxq.rx_dbr_region.as_mut_ptr().add(64).cast::<u32>(),
                        rxq.rq_desc,
                        true,
                        pool,
                    )
                };
                (RxQueueKind::Mprq(rq), mr)
            }
        };

        // 2. Allocate TX UAR, TX CQ, SQ, and TX MR slabs on this worker thread.
        let tx_uar = port.ctx.alloc_uar(UarPreference::PreferBf)?;
        let bf_size = resolve_bf_size(&port.hca_caps, tx_uar.is_write_combining());

        let tx_cq_slots = compute_tx_cq_size(cfg.tx_desc, port.hca_caps.log_max_cq_sz);
        let log_tx_cq_size = tx_cq_slots.trailing_zeros() as u8;
        let mut tx_cq_region =
            AlignedRegion::allocate_ring(tx_cq_slots * rxq.cqe_size.bytes(), huge_policy)?;
        init_cq_ring_memory(&mut tx_cq_region, tx_cq_slots, rxq.cqe_size);
        let tx_dbr_region =
            AlignedRegion::allocate_ring(PAGE_SIZE_4K, HugepagePolicy::RegularOnly)?;
        let sq_region =
            AlignedRegion::allocate_ring(usize::from(cfg.tx_desc) * WQEBB_SIZE, huge_policy)?;

        // SAFETY: `HostedQueue` drops `tx_hw` (UMEMs) BEFORE `_tx_cq_region`,
        // `_tx_dbr_region`, and `_sq_region`.
        let tx_cq_umem = unsafe {
            port.ctx.reg_umem(
                tx_cq_region.as_mut_ptr(),
                tx_cq_region.mapped_len(),
                MrAccessFlags::LOCAL_WRITE,
            )?
        };
        // SAFETY: as above.
        let tx_dbr_umem = unsafe {
            port.ctx.reg_umem(
                tx_dbr_region.as_mut_ptr(),
                tx_dbr_region.mapped_len(),
                MrAccessFlags::LOCAL_WRITE,
            )?
        };
        // SAFETY: as above.
        let sq_umem = unsafe {
            port.ctx.reg_umem(
                sq_region.as_mut_ptr(),
                sq_region.mapped_len(),
                MrAccessFlags::LOCAL_WRITE,
            )?
        };

        let (tx_cq_obj, tx_cqn) = {
            let cq_in = prm::encode_create_cq_in(&CreateCqParams {
                cqe_size: rxq.cqe_size,
                log_cq_size: log_tx_cq_size,
                uar_page: port.port_cq_uar.page_id(),
                eqn: rxq.eqn,
                cq_umem_id: tx_cq_umem.umem_id(),
                cq_umem_offset: 0,
                dbr_umem_id: tx_dbr_umem.umem_id(),
                dbr_umem_offset: 0,
                cqe_comp_en: false,
                mini_cqe_res_format: MiniCqeResFormat::Hash,
                cqe_compression_layout: CqeCompLayout::Basic,
                collapsed: false,
                overrun_ignore: false,
                cq_period: 0,
                cq_max_count: 0,
            });
            let mut cq_out = [0u8; CMD_OUT_MIN_LEN];
            let obj = port
                .ctx
                .create_obj(&cq_in, &mut cq_out)
                .map_err(|e| with_context("CREATE_CQ(tx)", e))?;
            let cqn = prm::decode_create_cq_out(&cq_out)?;
            (obj, cqn)
        };

        let (sq_obj, sqn) = {
            let sq_in = prm::encode_create_sq_in(&CreateSqParams {
                cqn: tx_cqn,
                tisn: port.tisn,
                user_index: u32::from(self.queue),
                min_wqe_inline_mode: port.min_inline_mode,
                allow_multi_pkt_send_wqe: port.empw,
                allow_swp: false,
                flush_in_error_en: true,
                ts_format: TsFormat::FreeRunning,
                packet_pacing_rate_limit_index: 0,
                wq: WqParams {
                    wq_type: WqType::Cyclic,
                    end_padding_mode: WqEndPadMode::None,
                    pdn: port.pd.pdn(),
                    uar_page: tx_uar.page_id(),
                    log_wq_stride: 6, // 64 B WQEBB
                    log_wq_sz: cfg.tx_desc.trailing_zeros() as u8,
                    log_wq_pg_sz: 0,
                    wq_umem_id: sq_umem.umem_id(),
                    wq_umem_offset: 0,
                    dbr_umem_id: tx_dbr_umem.umem_id(),
                    dbr_umem_offset: 64,
                    striding: None,
                },
            });
            let mut sq_out = [0u8; CMD_OUT_MIN_LEN];
            let obj = port
                .ctx
                .create_obj(&sq_in, &mut sq_out)
                .map_err(|e| with_context("CREATE_SQ", e))?;
            let sqn = prm::decode_create_sq_out(&sq_out)?;
            (obj, sqn)
        };

        // 3. Allocate TX chunk slab and TX bounce slab + register MRs.
        let tx_chunks = Mlx5ChunkPool::new(
            cfg.tx_chunks_per_queue.max(1) as u32,
            cfg.tx_chunk_size,
            0,
            huge_policy,
        )?;
        // SAFETY: `tx_chunk_mr` deregisters in `HostedQueue::drop` BEFORE `Mlx5` drops `tx_chunks`.
        let tx_chunk_mr = unsafe { reg_dma_mr(&port.pd, tx_chunks.region())? };
        tx_chunks.set_lkey(tx_chunk_mr.lkey());

        let min_bounce_size = align_up(port.effective_mtu as usize + 64, 64).unwrap_or(2048);
        let bounce_buf_size = cfg.tx_bounce_buf_size.max(min_bounce_size);
        let tx_bounce = TxBouncePool::new(
            cfg.tx_bounce_buffers_per_queue.max(1) as u32,
            bounce_buf_size,
            0,
            huge_policy,
        )?;
        // SAFETY: `tx_bounce_mr` deregisters in `HostedQueue::drop` BEFORE `Mlx5` drops `tx_bounce`.
        let tx_bounce_mr = unsafe { reg_dma_mr(&port.pd, tx_bounce.region())? };
        tx_bounce.set_lkey(tx_bounce_mr.lkey());

        // 4. Construct software CQ & SQ rings.
        // SAFETY: `rxq.rx_cq_region` and `rxq.rx_dbr_region` stay live inside `port`.
        let rx_cq = unsafe {
            CqRing::new(
                rxq.rx_cq_region.as_mut_ptr(),
                rxq.rx_dbr_region.as_mut_ptr().cast::<u32>(),
                rxq.log_rx_cq_size,
                rxq.cqe_size,
                rxq.mini_cqe_res_format,
            )
        };
        // SAFETY: `tx_cq_region` and `tx_dbr_region` stay live in `HostedQueue` until after `io`.
        let tx_cq = unsafe {
            CqRing::new(
                tx_cq_region.as_mut_ptr(),
                tx_dbr_region.as_mut_ptr().cast::<u32>(),
                log_tx_cq_size,
                rxq.cqe_size,
                MiniCqeResFormat::Hash,
            )
        };
        // SAFETY: `sq_region`, `tx_dbr_region + 64`, and `tx_uar.reg_addr()` remain live.
        let sq = unsafe {
            SqRing::new(
                sq_region.as_mut_ptr(),
                tx_dbr_region.as_mut_ptr().add(64).cast::<u32>(),
                tx_uar.reg_addr(),
                SqConfig {
                    sqn,
                    sq_wqebbs: cfg.tx_desc,
                    max_wqe_ds: port.hca_caps.max_sq_wqe_ds(),
                    min_inline_mode: port.min_inline_mode,
                    tx_inline_max: usize::from(cfg.tx_inline_max),
                    empw_enabled: port.empw,
                    wait_on_time_enabled: port.wait_on_time,
                    rt_timestamp: false,
                    rt_timemask: if port.device_caps.clock.timestamp_mask != 0 {
                        port.device_caps.clock.timestamp_mask
                    } else {
                        u64::MAX
                    },
                    bf_size,
                    tx_cqe_interval: 32,
                },
            )
        };

        // 5. Post initial RQ descriptors BEFORE moving RQ into `RDY` state.
        let initial_posted = rx_ring.refill(usize::from(rxq.rq_desc));
        if initial_posted == 0 {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "failed to post initial RX buffers to RQ",
            ));
        }

        // 6. Transition RQ (`RST -> RDY`) and SQ (`RST -> RDY`).
        // On any failure, reset RQ state & RQ DBR cleanly before releasing `taken[queue]`.
        let rq_dbr_ptr = unsafe { rxq.rx_dbr_region.as_mut_ptr().add(64).cast::<u32>() };
        if let Err(err) = modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Rst, RqState::Rdy) {
            unsafe { write_rq_dbr(rq_dbr_ptr, 0) };
            return Err(err);
        }
        if let Err(err) = modify_sq_state(&sq_obj, sqn, SqState::Rst, SqState::Rdy) {
            let _ = modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Rdy, RqState::Rst);
            unsafe { write_rq_dbr(rq_dbr_ptr, 0) };
            return Err(err);
        }

        let rss_toeplitz_key = port
            .rss
            .as_ref()
            .map(|r| r.key.to_vec().into_boxed_slice());

        let mlx5_cfg = Mlx5Config {
            local_ip_mtu: port.effective_mtu,
            rx_checksum: port.rx_checksum,
            rx_ipv4_checksum: port.rx_ipv4_checksum,
            tx_checksum: port.tx_checksum,
            tx_ipv4_checksum: port.tx_ipv4_checksum,
            rx_lro: port.tcp_lro,
            tcp_segmentation: port.tcp_segmentation,
            max_lso_bytes: port.hca_caps.max_lso_bytes(),
            rx_timestamp_clock: cfg.rx_timestamps.then_some(port.clock).flatten(),
            tx_timestamp_clock: cfg.tx_timestamps.then_some(port.clock).flatten(),
            tx_scheduling_clock: port.wait_on_time.then_some(port.clock).flatten(),
            rss_toeplitz_key,
            tx_copybreak: crate::DEFAULT_TX_COPYBREAK,
            in_place_tx: port.empw,
            rx_nombuf_sink: Some(Arc::clone(&rxq.rx_nombuf)),
        };

        let io = Mlx5::new(rx_cq, tx_cq, rx_ring, sq, tx_chunks, tx_bounce, mlx5_cfg);
        let tx_hw = AttachedTxHw {
            sq_obj,
            sqn,
            _tx_cq_obj: tx_cq_obj,
            _rx_mr: rx_mr,
            _tx_chunk_mr: tx_chunk_mr,
            _tx_bounce_mr: tx_bounce_mr,
            _sq_umem: sq_umem,
            _tx_cq_umem: tx_cq_umem,
            _tx_dbr_umem: tx_dbr_umem,
            _tx_uar: tx_uar,
        };

        self.attached = true;
        Ok(HostedQueue {
            flow_mark_handles: HashSet::new(),
            tx_hw: Some(tx_hw),
            io,
            _sq_region: sq_region,
            _tx_cq_region: tx_cq_region,
            _tx_dbr_region: tx_dbr_region,
            port: Arc::clone(&self.port),
            queue: self.queue,
        })
    }
}

#[cfg(feature = "native")]
struct AttachedTxHw {
    // Dropped strictly top-to-bottom after RQ & SQ are transitioned back to RST:
    sq_obj: DevxObject,
    sqn: u32,
    _tx_cq_obj: DevxObject,
    _rx_mr: MemoryRegion,
    _tx_chunk_mr: MemoryRegion,
    _tx_bounce_mr: MemoryRegion,
    _sq_umem: DevxUmem,
    _tx_cq_umem: DevxUmem,
    _tx_dbr_umem: DevxUmem,
    _tx_uar: DevxUar,
}

/// One attached ConnectX queue pair implementing full [`PacketIo`] plus
/// hardware `FLOW_TAG` mark steering via `mlx5dv_dr`.
///
/// Unlike DPDK's `!Send` lcore-bound queue, [`HostedQueue`] is `Send`.
#[cfg(feature = "native")]
pub struct HostedQueue {
    flow_mark_handles: HashSet<u64>,
    tx_hw: Option<AttachedTxHw>,
    io: Mlx5,
    _sq_region: AlignedRegion,
    _tx_cq_region: AlignedRegion,
    _tx_dbr_region: AlignedRegion,
    port: Arc<PortInner>,
    queue: u16,
}

#[cfg(feature = "native")]
impl HostedQueue {
    #[inline]
    pub fn queue(&self) -> u16 {
        self.queue
    }

    #[inline]
    pub fn mlx5(&self) -> &Mlx5 {
        &self.io
    }

    #[inline]
    pub fn mlx5_mut(&mut self) -> &mut Mlx5 {
        &mut self.io
    }

    #[inline]
    pub fn clock(&self) -> Option<ClockDescriptor> {
        self.port.clock
    }

    #[inline]
    pub fn read_clock(&self) -> io::Result<u64> {
        self.port.read_clock()
    }

    #[inline]
    pub fn read_clock_mmio(&self) -> Option<u64> {
        self.port.read_clock_mmio()
    }

    #[inline]
    pub fn mac_address(&self) -> io::Result<[u8; 6]> {
        Ok(self.port.resolved.mac_address)
    }

    /// Pure in-memory queue-local TX buffer/ring shortage counter (zero lock/syscall).
    #[inline]
    pub fn tx_nombuf(&self) -> u64 {
        self.io.tx_nombuf()
    }

    /// Queue/port [`DeviceCounters`].
    ///
    /// Returns `Err(io::ErrorKind::Unsupported)` until dedicated DevX
    /// `q_counter` objects (`ALLOC_Q_COUNTER` / `QUERY_Q_COUNTER`) are wired
    /// onto DevX RQs. Queue-local software counts remain available via
    /// [`Self::tx_nombuf`], [`Self::rx_queue_stats`], and
    /// [`Self::tx_queue_stats`].
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        Err(crate::unsupported_device_counters())
    }

    #[inline]
    pub fn rx_frames_outstanding(&self) -> Option<usize> {
        self.io.rx_frames_outstanding()
    }

    #[inline]
    pub fn tx_queue_stats(&self) -> &TxQueueStats {
        self.io.tx_queue_stats()
    }

    #[inline]
    pub fn rx_queue_stats(&self) -> &RxQueueStats {
        self.io.rx_queue_stats()
    }

    #[inline]
    pub fn set_in_place_tx(&mut self, enabled: bool) {
        self.io.set_in_place_tx(enabled);
    }

    #[inline]
    pub fn tcp_lro(&self) -> bool {
        self.io.rx_lro()
    }

    #[inline]
    pub fn fast_path_flow_marks_len(&self) -> usize {
        self.flow_mark_handles.len()
    }
}

#[cfg(feature = "native")]
impl Drop for HostedQueue {
    fn drop(&mut self) {
        // 1. Remove every dynamic 4-tuple FLOW_TAG rule installed by this queue.
        for handle in self.flow_mark_handles.drain() {
            let _ = self.port.steering.remove_fast_path_flow_mark(handle);
        }

        // 2. Quiesce hardware RQ and SQ (RDY -> RST, fallback ERR -> RST) so
        //    no DMA can touch packet slabs or rings during teardown.
        let rxq = &self.port.rx_queues[usize::from(self.queue)];
        if modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Rdy, RqState::Rst).is_err() {
            let _ = modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Err, RqState::Rst);
        }
        if let Some(hw) = &self.tx_hw
            && modify_sq_state(&hw.sq_obj, hw.sqn, SqState::Rdy, SqState::Rst).is_err()
        {
            let _ = modify_sq_state(&hw.sq_obj, hw.sqn, SqState::Err, SqState::Rst);
        }

        // 3. Destroy SQ, TX CQ, MRs, TX UMEMs, and TX UAR while `self.io`
        //    (owning packet slabs) and ring `AlignedRegion`s are still mapped!
        self.tx_hw = None;
    }
}

#[cfg(feature = "native")]
impl PacketIo for HostedQueue {
    #[inline]
    fn layer(&self) -> PacketLayer {
        self.io.layer()
    }
    fn zero_copy_capabilities(&self) -> Option<ZeroCopyCapabilities> {
        self.io.zero_copy_capabilities()
    }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        self.io.reclaim_transmit(budget)
    }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        self.io.flush_transmit()
    }
    fn zero_copy_payload_supported(&self, payload: &Payload) -> bool {
        self.io.zero_copy_payload_supported(payload)
    }
    fn transmit_zero_copy(&mut self, packet: &OwnedPacket) -> io::Result<TxOutcome> {
        self.io.transmit_zero_copy(packet)
    }
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        self.io.local_ip_mtu()
    }
    fn max_packet_len(&self) -> Option<usize> {
        self.io.max_packet_len()
    }
    fn packet_mark_supported(&self) -> bool {
        self.io.packet_mark_supported()
    }
    fn set_packet_mark(&mut self, mark: u32) -> io::Result<()> {
        self.io.set_packet_mark(mark)
    }
    #[cfg(feature = "rx-poll-window")]
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.io.take_rx_poll_window()
    }
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        HostedQueue::device_counters(self)
    }
    #[inline]
    fn tx_completion(&self) -> TxCompletion {
        self.io.tx_completion()
    }
    #[inline]
    fn tx_submissions_completed(&self) -> u64 {
        self.io.tx_submissions_completed()
    }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.io.receive(out)
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.io.transmit(packet)
    }
    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.io.tcp_segmentation_capabilities()
    }
    fn tcp_checksum_offload(&self) -> bool {
        self.io.tcp_checksum_offload()
    }
    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.io.transmit_tcp_checksum_offload(packet)
    }
    fn transmit_segmented(
        &mut self,
        packet: &[u8],
        request: TcpSegmentationRequest,
    ) -> Result<TxOutcome, TcpSegmentationError> {
        self.io.transmit_segmented(packet, request)
    }
    fn tx_scheduling_capabilities(&self) -> Option<TxSchedulingCapabilities> {
        self.io.tx_scheduling_capabilities()
    }
    fn transmit_at(
        &mut self,
        packet: &[u8],
        when: TransmitTime,
        timestamp: Option<TxTimestampRequest>,
    ) -> io::Result<TxOutcome> {
        self.io.transmit_at(packet, when, timestamp)
    }
    fn poll_tx_scheduling_error(&mut self) -> io::Result<Option<TxSchedulingError>> {
        self.io.poll_tx_scheduling_error()
    }
    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        self.io.timestamp_capabilities()
    }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        self.io.receive_with_metadata(out)
    }
    fn transmit_with_timestamp(
        &mut self,
        packet: &[u8],
        request: TxTimestampRequest,
    ) -> io::Result<TxOutcome> {
        self.io.transmit_with_timestamp(packet, request)
    }
    fn cancel_tx_timestamp(&mut self, cookie: u64) -> io::Result<bool> {
        self.io.cancel_tx_timestamp(cookie)
    }
    fn poll_tx_timestamp(&mut self) -> io::Result<Option<TxTimestampCompletion>> {
        self.io.poll_tx_timestamp()
    }
    fn receive_frame(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
    ) -> io::Result<Option<ReceivedPacket>> {
        self.io.receive_frame(scratch, frame)
    }
    fn receive_frame_into(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        self.io.receive_frame_into(scratch, frame, metadata)
    }
    fn consume_unannotated_frame(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum) -> bool,
    ) -> BorrowedFrame {
        self.io.consume_unannotated_frame(consume)
    }
    fn consume_unannotated_frame_with_rss(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool,
    ) -> BorrowedFrame {
        self.io.consume_unannotated_frame_with_rss(consume)
    }
    #[inline]
    fn last_rx_rss_hash(&self) -> Option<u32> {
        self.io.last_rx_rss_hash()
    }
    #[inline]
    fn rx_rss_toeplitz_key(&self) -> Option<&[u8]> {
        self.io.rx_rss_toeplitz_key()
    }
    #[inline]
    fn rx_lro_enabled(&self) -> bool {
        self.io.rx_lro_enabled()
    }
    #[inline]
    fn rx_frame_budget(&self) -> Option<usize> {
        self.io.rx_frame_budget()
    }
    #[inline]
    fn rx_frames_outstanding(&self) -> Option<usize> {
        self.io.rx_frames_outstanding()
    }
    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> Result<TxOutcome, TransmitError> {
        self.io.transmit_packet(packet, request)
    }
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        self.io.tx_chunk_source()
    }
    #[inline]
    fn fast_path_burst_supported(&self) -> bool {
        self.io.fast_path_burst_supported()
    }
    #[inline]
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.io.receive_rx_burst(out)
    }
    #[inline]
    fn release_rx_burst(&mut self, count: usize) {
        self.io.release_rx_burst(count)
    }
    #[inline]
    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        self.io.promote_rx_slot(slot_token)
    }
    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        self.io.promote_rx_slot_with_metadata(slot_token)
    }
    #[inline]
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        self.io
            .transmit_fast_path_copy_staged(header, payload, flags)
    }
    #[inline]
    fn fast_path_in_place_tx_supported(&self) -> bool {
        self.io.fast_path_in_place_tx_supported()
    }
    #[inline]
    fn transmit_fast_path_in_place_staged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        self.io
            .transmit_fast_path_in_place_staged(len, flags, write)
    }
    #[inline]
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        self.io.flush_fast_path_staged()
    }
    fn install_fast_path_flow_mark(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        mark: u32,
    ) -> Option<u64> {
        let dest_tir = &self.port.rx_queues[usize::from(self.queue)].direct_tir;
        let handle = self.port.steering.install_fast_path_flow_mark(
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            mark,
            dest_tir,
        )?;
        self.flow_mark_handles.insert(handle);
        Some(handle)
    }
    fn remove_fast_path_flow_mark(&mut self, handle: u64) {
        if self.flow_mark_handles.remove(&handle) {
            let _ = self.port.steering.remove_fast_path_flow_mark(handle);
        }
    }
    #[inline]
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        self.io.rx_next_batch_hint(max)
    }
    #[inline]
    fn rx_frame_truesize(&self) -> Option<u32> {
        self.io.rx_frame_truesize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rqt_size_and_reta_planning() {
        assert_eq!(compute_rqt_size(1, 512).unwrap(), 1);
        assert_eq!(compute_rqt_size(2, 512).unwrap(), 2);
        assert_eq!(compute_rqt_size(4, 512).unwrap(), 4);
        assert_eq!(compute_rqt_size(3, 512).unwrap(), 128);
        assert_eq!(compute_rqt_size(3, 16).unwrap(), 16);
        assert!(compute_rqt_size(0, 512).is_err());
        assert!(compute_rqt_size(64, 32).is_err());

        let reta = build_default_reta(3, 6);
        assert_eq!(reta, vec![0, 1, 2, 0, 1, 2]);
        validate_reta(&reta, 6, 3).unwrap();
        assert!(validate_reta(&[0, 1, 3, 0, 1, 2], 6, 3).is_err());
        assert!(validate_reta(&[0, 1], 6, 3).is_err());
    }

    #[test]
    fn effective_rq_desc_clamps_lro_auto_promoted_mprq() {
        let mut cfg = PortConfig::new("mlx5_0");
        cfg.tcp_lro = true;
        // Default: rx_desc = 1024, mprq_chunks_per_queue = 256.
        // Auto-promoted MPRQ must clamp rq_desc <= 128 so 128 spare chunks remain!
        assert_eq!(effective_rq_desc(&cfg, RxMode::Regular).unwrap(), 1024);
        assert_eq!(effective_rq_desc(&cfg, RxMode::DEFAULT_MPRQ).unwrap(), 128);

        // Explicit StridingMprq respects exact rx_desc and rejects chunks <= rx_desc.
        cfg.rx_mode = RxMode::DEFAULT_MPRQ;
        cfg.rx_desc = 64;
        assert_eq!(effective_rq_desc(&cfg, RxMode::DEFAULT_MPRQ).unwrap(), 64);
        cfg.rx_desc = 256;
        assert!(effective_rq_desc(&cfg, RxMode::DEFAULT_MPRQ).is_err());
    }

    #[test]
    fn lro_timer_and_bf_size_helpers() {
        let mut caps = HcaCapabilities::default();
        assert_eq!(select_lro_timeout_usecs(&caps), 16);
        caps.lro_timer_supported_periods = [4, 8, 32, 64];
        assert_eq!(select_lro_timeout_usecs(&caps), 32);

        caps.bf = true;
        caps.log_bf_reg_size = 8; // 256 B total -> 128 B slot
        assert_eq!(resolve_bf_size(&caps, true), 128);
        assert_eq!(resolve_bf_size(&caps, false), 0);
        caps.log_bf_reg_size = 9; // 512 B total -> 256 B slot
        assert_eq!(resolve_bf_size(&caps, true), 256);

        // Regular RQ must reject buffers too small for effective MTU + 18 B framing.
        assert!(validate_regular_rx_buf_mtu(RxMode::Regular, 2048, 1500).is_ok());
        assert!(validate_regular_rx_buf_mtu(RxMode::Regular, 2048, 9000).is_err());
        assert!(validate_regular_rx_buf_mtu(RxMode::Regular, 9088, 9000).is_ok());
        assert!(validate_regular_rx_buf_mtu(RxMode::DEFAULT_MPRQ, 2048, 9000).is_ok());
    }

    #[cfg(feature = "native")]
    #[test]
    fn host_types_send_and_sync_contracts() {
        fn assert_send<T: Send>() {}
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Port>();
        assert_send::<QueueHandle>();
        assert_send::<HostedQueue>();
        assert_send::<Flow>();

        // Compile-time check that Port, HostedQueue, and <HostedQueue as PacketIo>
        // expose fallible device_counters() -> io::Result<DeviceCounters>.
        let _: fn(&Port) -> io::Result<DeviceCounters> = Port::device_counters;
        let _: fn(&HostedQueue) -> io::Result<DeviceCounters> = HostedQueue::device_counters;
        let _: fn(&HostedQueue) -> io::Result<DeviceCounters> =
            <HostedQueue as PacketIo>::device_counters;
    }

    #[test]
    fn host_device_counters_error_is_unsupported() {
        let err = crate::unsupported_device_counters();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }
}
