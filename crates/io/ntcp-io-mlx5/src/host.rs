//! EAL-free ConnectX (`mlx5`) DevX host layer: [`Port`], [`QueueHandle`], [`HostedQueue`], [`Flow`].
//! Structurally enforced drop order: `Flow`/`HostedQueue` -> `DrSteering` -> `TIR` -> `RQT`
//! -> `SQ`/`RQ` -> `CQ` -> `TIS` -> `TD` -> `MR`/`UMEM`/`UAR` -> `AlignedRegion` -> `PD` -> `DevxContext`.

use crate::{HcaCapabilities, PortConfig, RxMode};
pub use ntcp_io::validate_reta;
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
    native::{Mlx5, Mlx5Config, RxQueueKind},
    prm::{
        self, CMD_OUT_MIN_LEN, CapMode, CapType, CqeSize, CreateCqParams, CreateRqParams,
        CreateSqParams, CreateTirParams, CreateTisParams, HASH_FIELD_SEL_4TUPLE, InlineMode,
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
    ClockDescriptor, ClockDomain, DeviceCounters, PacketIo, TimestampUnit, lock_unpoisoned,
    mem::{AlignedRegion, HugepagePolicy, PAGE_SIZE_4K, align_up},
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

// Pure-Rust Host Planning & Validation Helpers

pub fn compute_rqt_size(queues: u16, max_rqt_size: usize) -> io::Result<u16> {
    if queues == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "queues must be nonzero"));
    }
    let max = max_rqt_size.min(usize::from(u16::MAX));
    if usize::from(queues) > max {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("queue count {queues} exceeds HCA max RQT size {max}")));
    }
    let size = if queues.is_power_of_two() {
        usize::from(queues)
    } else {
        let min_pow2 = usize::from(queues).next_power_of_two();
        if min_pow2 > max {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("power-of-two RQT size {min_pow2} exceeds HCA max RQT size {max}")));
        }
        let pref = max.min(128);
        (1usize << (usize::BITS - 1 - pref.leading_zeros())).max(min_pow2)
    };
    Ok(size as u16)
}

pub fn build_default_reta(queues: u16, rqt_size: u16) -> Vec<u16> {
    assert!(queues > 0);
    ntcp_io::build_default_reta(queues, usize::from(rqt_size))
}

pub fn effective_rq_desc(config: &PortConfig, rx_mode: RxMode) -> io::Result<u16> {
    match rx_mode {
        RxMode::Regular => Ok(config.rx_desc),
        RxMode::StridingMprq { .. } => {
            if config.mprq_chunks_per_queue < 4 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "mprq_chunks_per_queue must be >= 4 in StridingMprq mode"));
            }
            if matches!(config.rx_mode, RxMode::StridingMprq { .. }) {
                if u32::from(config.rx_desc) >= config.mprq_chunks_per_queue {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "mprq_chunks_per_queue must exceed rx_desc in StridingMprq mode"));
                }
                return Ok(config.rx_desc);
            }
            let max_wq = (config.mprq_chunks_per_queue / 2).min(u32::from(config.rx_desc)).max(2) as usize;
            Ok((1usize << (usize::BITS - 1 - max_wq.leading_zeros())) as u16)
        }
    }
}

pub fn validate_regular_rx_buf_mtu(rx_mode: RxMode, rx_buf_size: u16, effective_mtu: u32) -> io::Result<()> {
    if matches!(rx_mode, RxMode::Regular) && u32::from(rx_buf_size) < effective_mtu.saturating_add(18) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("rx_buf_size ({rx_buf_size}) < effective MTU ({effective_mtu}) + 18 in Regular RQ mode"),
        ));
    }
    Ok(())
}

fn select_lro_timeout_usecs(caps: &HcaCapabilities) -> u16 {
    let mut best: Option<u32> = None;
    for &p in &caps.lro_timer_supported_periods {
        if p > 0 && p <= u32::from(u16::MAX) && (best.is_none() || (p >= 16 && best.is_some_and(|b| b < 16 || p < b))) {
            best = Some(p);
        }
    }
    best.unwrap_or(16) as u16
}

#[cfg(feature = "native")]
pub fn resolve_min_inline_mode(caps: &HcaCapabilities, vport_inline: Option<InlineMode>) -> InlineMode {
    match caps.wqe_inline_mode {
        1 => vport_inline.unwrap_or(InlineMode::L2),
        2 => InlineMode::None,
        _ => InlineMode::L2,
    }
}

pub fn resolve_bf_size(caps: &HcaCapabilities, is_write_combining: bool) -> usize {
    if !is_write_combining || !caps.bf || caps.log_bf_reg_size < 7 {
        return 0;
    }
    (1usize << (caps.log_bf_reg_size - 1)).clamp(64, 256)
}

#[cfg(feature = "native")]
pub fn compute_rx_cq_size(rq_desc: u16, rx_mode: RxMode, log_max_cq_sz: u8) -> usize {
    let max_slots = 1usize << log_max_cq_sz.clamp(6, 16);
    let desired = match rx_mode {
        RxMode::Regular => (usize::from(rq_desc) * 2).max(64),
        RxMode::StridingMprq { .. } => (usize::from(rq_desc) * 32).max(4096),
    };
    desired.next_power_of_two().min(max_slots)
}

#[cfg(feature = "native")]
pub fn compute_tx_cq_size(tx_desc: u16, log_max_cq_sz: u8) -> usize {
    (usize::from(tx_desc) * 2).max(64).next_power_of_two().min(1usize << log_max_cq_sz.clamp(6, 16))
}

// ============================================================================
// Live DevX Host Layer (`feature = "native"`)
// ============================================================================

#[cfg(feature = "native")]
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
#[cfg(feature = "native")]
const DEFAULT_FLOW_MARK_LOG_HINT: u32 = 12;

#[cfg(feature = "native")]
fn with_context(op: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{op}: {err}"))
}

#[cfg(feature = "native")]
fn init_cq_ring_memory(region: &mut AlignedRegion, num_slots: usize, cqe_size: CqeSize) {
    let base = region.as_mut_ptr();
    for slot in 0..num_slots {
        unsafe { ptr::write_volatile(&mut (*cqe64_ptr_at(base, slot, cqe_size)).op_own, MLX5_CQE_INIT_OP_OWN) };
    }
}

#[cfg(feature = "native")]
unsafe fn reg_umem_region(ctx: &Arc<DevxContext>, region: &AlignedRegion) -> io::Result<DevxUmem> {
    unsafe { ctx.reg_umem(region.as_mut_ptr(), region.mapped_len(), MrAccessFlags::LOCAL_WRITE) }
}

#[cfg(feature = "native")]
unsafe fn reg_dma_mr(pd: &Arc<ProtectionDomain>, region: &AlignedRegion) -> io::Result<MemoryRegion> {
    match unsafe { pd.reg_mr(region.as_mut_ptr(), region.mapped_len(), MrAccessFlags::DEFAULT_DMA) } {
        Ok(mr) => Ok(mr),
        Err(e) if matches!(e.kind(), io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput) => {
            unsafe { pd.reg_mr(region.as_mut_ptr(), region.mapped_len(), MrAccessFlags::LOCAL_WRITE) }
        }
        Err(e) => Err(e),
    }
}

#[cfg(feature = "native")]
fn create_devx<T>(
    ctx: &Arc<DevxContext>,
    op: &str,
    cmd_in: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<T, prm::PrmError>,
) -> io::Result<(DevxObject, T)> {
    let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
    let obj = ctx.create_obj(cmd_in, &mut cmd_out).map_err(|e| with_context(op, e))?;
    Ok((obj, decode(&cmd_out)?))
}

#[cfg(feature = "native")]
fn modify_devx(obj: &DevxObject, op: &str, opcode: u16, cmd_in: &[u8]) -> io::Result<()> {
    let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
    obj.modify(cmd_in, &mut cmd_out).map_err(|e| with_context(op, e))?;
    prm::check_cmd_out(opcode, &cmd_out, CMD_OUT_MIN_LEN)?;
    Ok(())
}

#[cfg(feature = "native")]
fn modify_rq_state(rq_obj: &DevxObject, rqn: u32, cur: RqState, next: RqState) -> io::Result<()> {
    modify_devx(rq_obj, "MODIFY_RQ", MLX5_CMD_OP_MODIFY_RQ, &prm::encode_modify_rq_state_in(rqn, cur, next))
}

#[cfg(feature = "native")]
fn modify_sq_state(sq_obj: &DevxObject, sqn: u32, cur: SqState, next: SqState) -> io::Result<()> {
    modify_devx(sq_obj, "MODIFY_SQ", MLX5_CMD_OP_MODIFY_SQ, &prm::encode_modify_sq_state_in(sqn, cur, next))
}

#[cfg(feature = "native")]
fn query_hca_capabilities(ctx: &DevxContext) -> io::Result<(HcaCapabilities, Option<prm::NicVportContext>)> {
    let mut caps = HcaCapabilities::default();
    let mut out = vec![0u8; prm::QUERY_HCA_CAP_OUT_LEN];
    ctx.general_cmd(&prm::encode_query_hca_cap_in(CapType::General, CapMode::Current), &mut out)?;
    prm::parse_hca_cap_general(&out, &mut caps)?;
    if caps.eth_net_offloads {
        out.fill(0);
        ctx.general_cmd(&prm::encode_query_hca_cap_in(CapType::EthernetOffloads, CapMode::Current), &mut out)?;
        prm::parse_hca_cap_eth_offloads(&out, &mut caps)?;
    }
    if caps.qos {
        out.fill(0);
        if ctx.general_cmd(&prm::encode_query_hca_cap_in(CapType::Qos, CapMode::Current), &mut out).is_ok() {
            let _ = prm::parse_hca_cap_qos(&out, &mut caps);
        }
    }
    let mut out_vport = vec![0u8; prm::QUERY_NIC_VPORT_CONTEXT_OUT_LEN];
    let vport = ctx.general_cmd(&prm::encode_query_nic_vport_context_in(0, false), &mut out_vport)
        .ok()
        .and_then(|()| prm::decode_query_nic_vport_context_out(&out_vport).ok());
    Ok((caps, vport))
}

#[cfg(feature = "native")]
fn process_has_cap_net_raw() -> Option<bool> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let hex = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
    Some((u64::from_str_radix(hex.trim(), 16).ok()? & (1u64 << 13)) != 0)
}

#[cfg(feature = "native")]
struct PortRxQueue {
    // Drop order: direct_tir -> rq -> rx_cq -> umems -> regions.
    direct_tir: Arc<DevxObject>,
    _tirn: u32,
    rq_obj: DevxObject,
    rqn: u32,
    _rx_cq_obj: DevxObject,
    _rx_cqn: u32,
    _rq_umem: DevxUmem,
    _rx_cq_umem: DevxUmem,
    _rx_dbr_umem: DevxUmem,
    rq_region: AlignedRegion,
    rx_cq_region: AlignedRegion,
    rx_dbr_region: AlignedRegion,
    rq_desc: u16,
    log_rx_cq_size: u8,
    cqe_size: CqeSize,
    mini_cqe_res_format: MiniCqeResFormat,
    eqn: u32,
    rx_nombuf: Arc<AtomicU64>,
}

#[cfg(feature = "native")]
struct RssState {
    rss_tir: Arc<DevxObject>, // drops before rqt_obj
    rqt_obj: DevxObject,
    rqtn: u32,
    key: [u8; 40],
    reta: Mutex<Vec<u16>>,
}

#[cfg(feature = "native")]
struct PortInner {
    // Drop order: steering -> rss -> rx_queues -> tis -> td -> port_cq_uar -> pd -> ctx.
    steering: DrSteering,
    rss: Option<RssState>,
    rx_queues: Vec<PortRxQueue>,
    _tis: DevxObject,
    tisn: u32,
    _td: DevxObject,
    _tdn: u32,
    port_cq_uar: DevxUar,
    pd: Arc<ProtectionDomain>,
    ctx: Arc<DevxContext>,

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
// SAFETY: DevX/DR handles are Send+Sync; per-queue exclusivity is enforced by `taken`.
unsafe impl Send for PortInner {}
#[cfg(feature = "native")]
unsafe impl Sync for PortInner {}

#[cfg(feature = "native")]
impl PortInner {
    fn read_clock(&self) -> io::Result<u64> {
        self.ctx.read_clock_mmio().map_or_else(|| self.ctx.read_clock(), Ok)
    }
}

/// Owned ConnectX (`mlx5`) DevX Ethernet port.
#[cfg(feature = "native")]
pub struct Port { inner: Arc<PortInner> }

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
    pub fn start(config: PortConfig) -> io::Result<Self> {
        config.validate()?;
        let resolved = resolve_device(&config.device)?;
        let ctx = DevxContext::open(&resolved.ibdev_name)?;
        let device_caps = ctx.query_device_caps()?;
        let (hca_caps, vport_ctx) = query_hca_capabilities(&ctx)?;

        let effective_rx_mode = config.effective_rx_mode(&hca_caps);
        let rq_desc = effective_rq_desc(&config, effective_rx_mode)?;
        if let RxMode::StridingMprq { log_stride_bytes, log_num_strides } = effective_rx_mode {
            let num_base = if hca_caps.ext_stride_num_range {
                prm::MLX5_MPWQE_LOG_NUM_STRIDES_EXT_BASE
            } else {
                prm::MLX5_MPWQE_LOG_NUM_STRIDES_BASE
            };
            if log_num_strides < num_base {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("MPRQ log_num_strides {log_num_strides} < HCA min {num_base}")));
            }
            if hca_caps.log_min_stride_sz_rq > 0
                && !(hca_caps.log_min_stride_sz_rq..=hca_caps.log_max_stride_sz_rq).contains(&log_stride_bytes)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("MPRQ log_stride_bytes {log_stride_bytes} outside HCA range {}..={}", hca_caps.log_min_stride_sz_rq, hca_caps.log_max_stride_sz_rq),
                ));
            }
        }

        let max_wq = 1usize << hca_caps.log_max_wq_sz.clamp(4, 16);
        if usize::from(rq_desc) > max_wq || usize::from(config.tx_desc) > max_wq {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("descriptors (rx={rq_desc}, tx={}) exceed HCA max_wq_sz {max_wq}", config.tx_desc)));
        }

        let tcp_lro = config.tcp_lro && hca_caps.supports_lro() && matches!(effective_rx_mode, RxMode::StridingMprq { .. });
        let tcp_segmentation = config.tcp_segmentation && hca_caps.supports_tso() && hca_caps.csum_cap;
        let csum = config.checksum_offload && hca_caps.csum_cap;
        let empw = config.empw && hca_caps.supports_empw();
        let wait_on_time = config.tx_scheduling && hca_caps.supports_wait_on_time();
        let min_inline_mode = resolve_min_inline_mode(&hca_caps, vport_ctx.map(|v| v.min_wqe_inline_mode));
        let cqe_size = hca_caps.default_cqe_size();
        let want_cqe_comp = config.cqe_compression && !config.rx_timestamps && !tcp_lro
            && hca_caps.cqe_compression
            && (cqe_size == CqeSize::Bytes64 || hca_caps.cqe_compression_128)
            && match effective_rx_mode { RxMode::Regular => true, RxMode::StridingMprq { .. } => hca_caps.mini_cqe_resp_stride_index };
        let mini_cqe_res_format = match effective_rx_mode {
            RxMode::Regular => MiniCqeResFormat::Hash,
            RxMode::StridingMprq { .. } => MiniCqeResFormat::CsumStridx,
        };

        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let clock = (config.rx_timestamps || config.tx_timestamps || wait_on_time).then_some(ClockDescriptor {
            domain: ClockDomain::Device(generation),
            unit: TimestampUnit::RawTicks { identity: generation },
        });
        let effective_mtu = if config.mtu > 0 { u32::from(config.mtu).min(resolved.mtu) } else { resolved.mtu };
        validate_regular_rx_buf_mtu(effective_rx_mode, config.rx_buf_size, effective_mtu)?;

        let tir_lro = tcp_lro.then(|| {
            let chunk_bytes = match effective_rx_mode {
                RxMode::StridingMprq { log_stride_bytes, log_num_strides } => (1usize << log_stride_bytes) * (1usize << log_num_strides),
                RxMode::Regular => 0,
            };
            TirLroParams {
                timeout_period_usecs: select_lro_timeout_usecs(&hca_caps),
                max_ip_payload_size_units: ((chunk_bytes.saturating_sub(64)) / 256).clamp(1, 255) as u8,
                packet_merge_mask: TIRC_PACKET_MERGE_IPV4_LRO as u8,
            }
        });

        let pd = ctx.alloc_pd()?;
        let (td, tdn) = create_devx(&ctx, "ALLOC_TRANSPORT_DOMAIN", &prm::encode_alloc_transport_domain_in(), prm::decode_alloc_transport_domain_out)?;
        let (tis, tisn) = {
            // ConnectX-5 requires `tisc.pd == 0` for standard Ethernet TIS.
            let cmd_in = prm::encode_create_tis_in(&CreateTisParams { transport_domain: tdn, ..Default::default() });
            let mut cmd_out = [0u8; CMD_OUT_MIN_LEN];
            let obj = ctx.create_obj(&cmd_in, &mut cmd_out).map_err(|e| {
                if process_has_cap_net_raw() == Some(false) && e.to_string().contains("syndrome=0x006a6678") {
                    io::Error::new(io::ErrorKind::PermissionDenied, format!("CREATE_TIS requires CAP_NET_RAW: {e}"))
                } else {
                    with_context("CREATE_TIS", e)
                }
            })?;
            (obj, prm::decode_create_tis_out(&cmd_out)?)
        };
        let port_cq_uar = ctx.alloc_uar(UarPreference::PreferNc)?;

        let huge_policy = config.hugepage_policy();
        let num_vectors = device_caps.num_comp_vectors.max(1);
        let rx_cq_slots = compute_rx_cq_size(rq_desc, effective_rx_mode, hca_caps.log_max_cq_sz);
        let log_rx_cq_size = rx_cq_slots.trailing_zeros() as u8;
        let striding_params = match effective_rx_mode {
            RxMode::Regular => None,
            RxMode::StridingMprq { log_stride_bytes, log_num_strides } => Some(StridingRqParams {
                log_stride_bytes, log_num_strides, ext_stride_num_range: hca_caps.ext_stride_num_range, two_byte_shift_en: true,
            }),
        };

        let mut rx_queues = Vec::with_capacity(usize::from(config.queues));
        for q in 0..config.queues {
            let eqn = ctx.query_eqn(u32::from(q) % num_vectors)?;
            let mut rx_cq_region = AlignedRegion::allocate_ring(rx_cq_slots * cqe_size.bytes(), huge_policy)?;
            init_cq_ring_memory(&mut rx_cq_region, rx_cq_slots, cqe_size);
            let rx_dbr_region = AlignedRegion::allocate_ring(PAGE_SIZE_4K, HugepagePolicy::RegularOnly)?;
            let rq_wqe_size = if striding_params.is_some() { MPRQ_WQE_SIZE } else { DS_SIZE };
            let rq_region = AlignedRegion::allocate_ring(usize::from(rq_desc) * rq_wqe_size, huge_policy)?;

            let rx_cq_umem = unsafe { reg_umem_region(&ctx, &rx_cq_region)? };
            let rx_dbr_umem = unsafe { reg_umem_region(&ctx, &rx_dbr_region)? };
            let rq_umem = unsafe { reg_umem_region(&ctx, &rq_region)? };

            let mut cq_params = CreateCqParams {
                cqe_size, log_cq_size: log_rx_cq_size, uar_page: port_cq_uar.page_id(), eqn,
                cq_umem_id: rx_cq_umem.umem_id(), dbr_umem_id: rx_dbr_umem.umem_id(),
                cqe_comp_en: want_cqe_comp, mini_cqe_res_format, ..Default::default()
            };
            let (rx_cq_obj, rx_cqn) = match create_devx(&ctx, "CREATE_CQ", &prm::encode_create_cq_in(&cq_params), prm::decode_create_cq_out) {
                Ok(res) => res,
                Err(_) if cq_params.cqe_comp_en => {
                    cq_params.cqe_comp_en = false;
                    create_devx(&ctx, "CREATE_CQ(fallback)", &prm::encode_create_cq_in(&cq_params), prm::decode_create_cq_out)?
                }
                Err(e) => return Err(e),
            };

            let rq_in = prm::encode_create_rq_in(&CreateRqParams {
                cqn: rx_cqn, user_index: u32::from(q), counter_set_id: 0, ts_format: TsFormat::FreeRunning,
                scatter_fcs: false, vlan_strip_disable: true, flush_in_error_en: true,
                wq: WqParams {
                    wq_type: if striding_params.is_some() { WqType::LinkedListStridingRq } else { WqType::Cyclic },
                    end_padding_mode: WqEndPadMode::None, pdn: pd.pdn(), uar_page: 0,
                    log_wq_stride: if striding_params.is_some() { 5 } else { 4 },
                    log_wq_sz: rq_desc.trailing_zeros() as u8, log_wq_pg_sz: 0,
                    wq_umem_id: rq_umem.umem_id(), wq_umem_offset: 0,
                    dbr_umem_id: rx_dbr_umem.umem_id(), dbr_umem_offset: 64, striding: striding_params,
                },
            });
            let (rq_obj, rqn) = create_devx(&ctx, "CREATE_RQ", &rq_in, prm::decode_create_rq_out)?;

            let tir_in = prm::encode_create_tir_in(&CreateTirParams {
                transport_domain: tdn, dispatch: TirDispatch::Direct { rqn }, lro: tir_lro, self_lb_block: 0,
            });
            let (direct_tir, tir_out) = create_devx(&ctx, "CREATE_TIR(direct)", &tir_in, prm::decode_create_tir_out)?;

            rx_queues.push(PortRxQueue {
                direct_tir: Arc::new(direct_tir), _tirn: tir_out.tirn, rq_obj, rqn,
                _rx_cq_obj: rx_cq_obj, _rx_cqn: rx_cqn, _rq_umem: rq_umem, _rx_cq_umem: rx_cq_umem,
                _rx_dbr_umem: rx_dbr_umem, rq_region, rx_cq_region, rx_dbr_region,
                rq_desc, log_rx_cq_size, cqe_size, mini_cqe_res_format, eqn, rx_nombuf: Arc::new(AtomicU64::new(0)),
            });
        }

        let rss = if config.rss {
            let rqt_size = compute_rqt_size(config.queues, hca_caps.max_rqt_size().max(usize::from(config.queues)))?;
            let reta = build_default_reta(config.queues, rqt_size);
            let rqns: Vec<u32> = reta.iter().map(|&q| rx_queues[usize::from(q)].rqn).collect();
            let (rqt_obj, rqtn) = create_devx(&ctx, "CREATE_RQT", &prm::encode_create_rqt_in(rqt_size, &rqns), prm::decode_create_rqt_out)?;
            let mut key = DEFAULT_RSS_KEY;
            if let Some(custom) = &config.rss_key { key.copy_from_slice(custom); }
            let tir_in = prm::encode_create_tir_in(&CreateTirParams {
                transport_domain: tdn,
                dispatch: TirDispatch::Indirect {
                    rqtn, rx_hash_fn: RxHashFn::Toeplitz, rx_hash_symmetric: false, toeplitz_key: key,
                    outer_hash_fields: RxHashFieldSelect { l3_prot_type: L3ProtType::Ipv4, l4_prot_type: L4ProtType::Tcp, selected_fields: HASH_FIELD_SEL_4TUPLE },
                },
                lro: tir_lro, self_lb_block: 0,
            });
            let (rss_tir, _) = create_devx(&ctx, "CREATE_TIR(rss)", &tir_in, prm::decode_create_tir_out)?;
            Some(RssState { rss_tir: Arc::new(rss_tir), rqt_obj, rqtn, key, reta: Mutex::new(reta) })
        } else {
            None
        };

        let default_tir = (!config.isolate).then(|| {
            rss.as_ref().map(|r| Arc::clone(&r.rss_tir)).unwrap_or_else(|| Arc::clone(&rx_queues[0].direct_tir))
        });
        let steering = DrSteering::new(
            &ctx,
            DrSteeringConfig { isolate: config.isolate, flow_mark_log_hint: Some(DEFAULT_FLOW_MARK_LOG_HINT) },
            default_tir,
        )?;
        if steering.active_table() == DrTableKind::Root {
            eprintln!(
                "ntcp-io-mlx5: {} (netdev {}, pci {}) has no mlx5dv_dr software steering \
                 (mlx5dv_dr_table_create(level=1): EOPNOTSUPP); installing steering rules \
                 in the root table",
                resolved.ibdev_name, resolved.netdev_name, resolved.pci_addr,
            );
        }

        let taken = (0..config.queues).map(|_| AtomicBool::new(false)).collect();
        Ok(Self {
            inner: Arc::new(PortInner {
                steering, rss, rx_queues, _tis: tis, tisn, _td: td, _tdn: tdn, port_cq_uar, pd, ctx,
                resolved, config, hca_caps, device_caps, effective_rx_mode, effective_mtu,
                min_inline_mode, tcp_segmentation, rx_checksum: csum, rx_ipv4_checksum: csum,
                tx_checksum: csum, tx_ipv4_checksum: csum, tcp_lro, empw, wait_on_time, clock, taken,
            }),
        })
    }

    #[inline] pub fn queues(&self) -> u16 { self.inner.rx_queues.len() as u16 }
    #[inline] pub fn clock(&self) -> Option<ClockDescriptor> { self.inner.clock }
    #[inline] pub fn read_clock(&self) -> io::Result<u64> { self.inner.read_clock() }
    #[inline] pub fn read_clock_mmio(&self) -> Option<u64> { self.inner.ctx.read_clock_mmio() }
    #[inline] pub fn mac_address(&self) -> io::Result<[u8; 6]> { Ok(self.inner.resolved.mac_address) }
    #[inline] pub fn mtu(&self) -> u32 { self.inner.effective_mtu }
    #[inline] pub fn capabilities(&self) -> &HcaCapabilities { &self.inner.hca_caps }
    #[inline] pub fn device_caps(&self) -> &DeviceCaps { &self.inner.device_caps }
    #[inline] pub fn resolved_device(&self) -> &ResolvedDevice { &self.inner.resolved }
    #[inline] pub fn driver_name(&self) -> io::Result<String> { Ok("mlx5_devx".to_owned()) }
    #[inline] pub fn is_isolated(&self) -> bool { self.inner.config.isolate }
    #[inline] pub fn rx_mode(&self) -> RxMode { self.inner.effective_rx_mode }
    #[inline] pub fn tcp_segmentation(&self) -> bool { self.inner.tcp_segmentation }
    #[inline] pub fn rx_checksum(&self) -> bool { self.inner.rx_checksum }
    #[inline] pub fn rx_ipv4_checksum(&self) -> bool { self.inner.rx_ipv4_checksum }
    #[inline] pub fn tx_checksum(&self) -> bool { self.inner.tx_checksum }
    #[inline] pub fn tx_ipv4_checksum(&self) -> bool { self.inner.tx_ipv4_checksum }
    #[inline] pub fn tcp_lro(&self) -> bool { self.inner.tcp_lro }
    #[inline] pub fn empw(&self) -> bool { self.inner.empw }
    #[inline] pub fn wait_on_time(&self) -> bool { self.inner.wait_on_time }
    #[inline] pub fn steering_table(&self) -> DrTableKind { self.inner.steering.active_table() }
    pub fn device_counters(&self) -> io::Result<DeviceCounters> { Err(crate::unsupported_device_counters()) }

    fn rx_tir(&self, queue: u16) -> io::Result<&Arc<DevxObject>> {
        self.inner.rx_queues.get(usize::from(queue))
            .map(|q| &q.direct_tir)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "flow target queue out of range"))
    }

    fn wrap_flow(&self, _dr_flow: DrFlow) -> Flow {
        Flow { _dr_flow, _port: Arc::clone(&self.inner) }
    }

    pub fn steer_ipv4(&self, dst: Ipv4Addr, queue: u16) -> io::Result<Flow> {
        Ok(self.wrap_flow(self.inner.steering.steer_ipv4(dst, self.rx_tir(queue)?)?))
    }

    pub fn steer_ipv4_rss(&self, dst: Ipv4Addr) -> io::Result<Flow> {
        let rss = self.inner.rss.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rss is not enabled on this port"))?;
        Ok(self.wrap_flow(self.inner.steering.steer_ipv4_rss(dst, &rss.rss_tir, Some(&self.inner.rx_queues[0].direct_tir))?))
    }

    pub fn steer_arp(&self, queue: u16) -> io::Result<Flow> {
        Ok(self.wrap_flow(self.inner.steering.steer_arp(self.rx_tir(queue)?)?))
    }

    pub fn steer_tcp_port(&self, dst: Ipv4Addr, port: u16, mask: u16, queue: u16) -> io::Result<Flow> {
        Ok(self.wrap_flow(self.inner.steering.steer_tcp_port(dst, port, mask, self.rx_tir(queue)?)?))
    }

    pub fn rss(&self) -> io::Result<Option<Rss>> {
        let Some(rss) = &self.inner.rss else { return Ok(None); };
        Ok(Some(Rss {
            key: rss.key.to_vec(), algorithm: RssAlgorithm::Toeplitz,
            ipv4_tcp: true, ipv4: false, ipv4_fragments: false,
            reta: lock_unpoisoned(&rss.reta).clone(),
        }))
    }

    pub fn set_reta(&self, reta: &[u16]) -> io::Result<()> {
        let rss = self.inner.rss.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rss is not enabled on this port"))?;
        let mut cur = lock_unpoisoned(&rss.reta);
        validate_reta(reta, cur.len(), self.queues())?;
        let rqns: Vec<u32> = reta.iter().map(|&q| self.inner.rx_queues[usize::from(q)].rqn).collect();
        modify_devx(&rss.rqt_obj, "MODIFY_RQT", MLX5_CMD_OP_MODIFY_RQT, &prm::encode_modify_rqt_in(rss.rqtn, &rqns))?;
        cur.clear();
        cur.extend_from_slice(reta);
        Ok(())
    }

    pub fn take_queue(&self, index: u16) -> io::Result<QueueHandle> {
        let taken = self.inner.taken.get(usize::from(index))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "queue index out of range"))?;
        if taken.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "queue already taken"));
        }
        Ok(QueueHandle { port: Arc::clone(&self.inner), queue: index, attached: false })
    }
}

/// RAII steering flow handle destroying DR rules before the port tears down.
#[cfg(feature = "native")]
pub struct Flow {
    _dr_flow: DrFlow,
    _port: Arc<PortInner>,
}

#[cfg(feature = "native")]
impl std::fmt::Debug for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flow").field("dr_flow", &self._dr_flow).finish()
    }
}

/// Exclusive unattached handle to one queue pair.
#[cfg(feature = "native")]
pub struct QueueHandle { port: Arc<PortInner>, queue: u16, attached: bool }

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
    #[inline] pub fn queue(&self) -> u16 { self.queue }

    pub fn attach(mut self) -> io::Result<HostedQueue> {
        let port = &self.port;
        let rxq = &port.rx_queues[usize::from(self.queue)];
        let cfg = &port.config;
        let huge_policy = cfg.hugepage_policy();
        let rq_dbr_ptr = unsafe { rxq.rx_dbr_region.as_mut_ptr().add(64).cast::<u32>() };

        // 1. RX slab + MR
        let (mut rx_ring, rx_mr) = match port.effective_rx_mode {
            RxMode::Regular => {
                let pool = RegularRxPool::new(cfg.rx_buffers_per_queue, u32::from(cfg.rx_buf_size), 0, huge_policy)?;
                let mr = unsafe { reg_dma_mr(&port.pd, pool.region())? };
                pool.set_lkey(mr.lkey());
                let rq = unsafe { RegularRqRing::new(rxq.rq_region.as_mut_ptr(), rq_dbr_ptr, rxq.rq_desc, pool) };
                (RxQueueKind::Regular(rq), mr)
            }
            RxMode::StridingMprq { log_stride_bytes, log_num_strides } => {
                let pool = MprqPool::new(cfg.mprq_chunks_per_queue, log_stride_bytes, log_num_strides, 0, huge_policy)?;
                let mr = unsafe { reg_dma_mr(&port.pd, pool.region())? };
                pool.set_lkey(mr.lkey());
                let rq = unsafe { MprqRing::new(rxq.rq_region.as_mut_ptr(), rq_dbr_ptr, rxq.rq_desc, true, pool) };
                (RxQueueKind::Mprq(rq), mr)
            }
        };

        // 2. TX UAR, TX CQ, SQ
        let tx_uar = port.ctx.alloc_uar(UarPreference::PreferBf)?;
        let bf_size = resolve_bf_size(&port.hca_caps, tx_uar.is_write_combining());
        let tx_cq_slots = compute_tx_cq_size(cfg.tx_desc, port.hca_caps.log_max_cq_sz);
        let log_tx_cq_size = tx_cq_slots.trailing_zeros() as u8;
        let mut tx_cq_region = AlignedRegion::allocate_ring(tx_cq_slots * rxq.cqe_size.bytes(), huge_policy)?;
        init_cq_ring_memory(&mut tx_cq_region, tx_cq_slots, rxq.cqe_size);
        let tx_dbr_region = AlignedRegion::allocate_ring(PAGE_SIZE_4K, HugepagePolicy::RegularOnly)?;
        let sq_region = AlignedRegion::allocate_ring(usize::from(cfg.tx_desc) * WQEBB_SIZE, huge_policy)?;

        let tx_cq_umem = unsafe { reg_umem_region(&port.ctx, &tx_cq_region)? };
        let tx_dbr_umem = unsafe { reg_umem_region(&port.ctx, &tx_dbr_region)? };
        let sq_umem = unsafe { reg_umem_region(&port.ctx, &sq_region)? };

        let tx_cq_in = prm::encode_create_cq_in(&CreateCqParams {
            cqe_size: rxq.cqe_size, log_cq_size: log_tx_cq_size, uar_page: port.port_cq_uar.page_id(),
            eqn: rxq.eqn, cq_umem_id: tx_cq_umem.umem_id(), dbr_umem_id: tx_dbr_umem.umem_id(),
            ..Default::default()
        });
        let (tx_cq_obj, tx_cqn) = create_devx(&port.ctx, "CREATE_CQ(tx)", &tx_cq_in, prm::decode_create_cq_out)?;

        let sq_in = prm::encode_create_sq_in(&CreateSqParams {
            cqn: tx_cqn, tisn: port.tisn, user_index: u32::from(self.queue),
            min_wqe_inline_mode: port.min_inline_mode, allow_multi_pkt_send_wqe: port.empw,
            allow_swp: false, flush_in_error_en: true, ts_format: TsFormat::FreeRunning,
            packet_pacing_rate_limit_index: 0,
            wq: WqParams {
                wq_type: WqType::Cyclic, end_padding_mode: WqEndPadMode::None, pdn: port.pd.pdn(),
                uar_page: tx_uar.page_id(), log_wq_stride: 6, log_wq_sz: cfg.tx_desc.trailing_zeros() as u8,
                log_wq_pg_sz: 0, wq_umem_id: sq_umem.umem_id(), wq_umem_offset: 0,
                dbr_umem_id: tx_dbr_umem.umem_id(), dbr_umem_offset: 64, striding: None,
            },
        });
        let (sq_obj, sqn) = create_devx(&port.ctx, "CREATE_SQ", &sq_in, prm::decode_create_sq_out)?;

        // 3. TX chunk & bounce slabs + MRs
        let tx_chunks = Mlx5ChunkPool::new(cfg.tx_chunks_per_queue.max(1) as u32, cfg.tx_chunk_size, 0, huge_policy)?;
        let tx_chunk_mr = unsafe { reg_dma_mr(&port.pd, tx_chunks.region())? };
        tx_chunks.set_lkey(tx_chunk_mr.lkey());

        let min_bounce = align_up(port.effective_mtu as usize + 64, 64).unwrap_or(2048);
        let tx_bounce = TxBouncePool::new(cfg.tx_bounce_buffers_per_queue.max(1) as u32, cfg.tx_bounce_buf_size.max(min_bounce), 0, huge_policy)?;
        let tx_bounce_mr = unsafe { reg_dma_mr(&port.pd, tx_bounce.region())? };
        tx_bounce.set_lkey(tx_bounce_mr.lkey());

        // 4. Software rings
        let rx_cq = unsafe { CqRing::new(rxq.rx_cq_region.as_mut_ptr(), rxq.rx_dbr_region.as_mut_ptr().cast(), rxq.log_rx_cq_size, rxq.cqe_size, rxq.mini_cqe_res_format) };
        let tx_cq = unsafe { CqRing::new(tx_cq_region.as_mut_ptr(), tx_dbr_region.as_mut_ptr().cast(), log_tx_cq_size, rxq.cqe_size, MiniCqeResFormat::Hash) };
        let sq = unsafe {
            SqRing::new(
                sq_region.as_mut_ptr(), tx_dbr_region.as_mut_ptr().add(64).cast(), tx_uar.reg_addr(),
                SqConfig {
                    sqn, sq_wqebbs: cfg.tx_desc, max_wqe_ds: port.hca_caps.max_sq_wqe_ds(),
                    min_inline_mode: port.min_inline_mode, tx_inline_max: usize::from(cfg.tx_inline_max),
                    empw_enabled: port.empw, wait_on_time_enabled: port.wait_on_time, rt_timestamp: false,
                    rt_timemask: if port.device_caps.clock.timestamp_mask != 0 { port.device_caps.clock.timestamp_mask } else { u64::MAX },
                    bf_size, tx_cqe_interval: 32,
                },
            )
        };

        // 5. Post initial RQ WQEs, then transition RQ & SQ to RDY.
        if rx_ring.refill(usize::from(rxq.rq_desc)) == 0 {
            return Err(io::Error::new(io::ErrorKind::OutOfMemory, "failed to post initial RX buffers to RQ"));
        }
        if let Err(err) = modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Rst, RqState::Rdy) {
            unsafe { write_rq_dbr(rq_dbr_ptr, 0) };
            return Err(err);
        }
        if let Err(err) = modify_sq_state(&sq_obj, sqn, SqState::Rst, SqState::Rdy) {
            let _ = modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Rdy, RqState::Rst);
            unsafe { write_rq_dbr(rq_dbr_ptr, 0) };
            return Err(err);
        }

        let mlx5_cfg = Mlx5Config {
            local_ip_mtu: port.effective_mtu, rx_checksum: port.rx_checksum, rx_ipv4_checksum: port.rx_ipv4_checksum,
            tx_checksum: port.tx_checksum, tx_ipv4_checksum: port.tx_ipv4_checksum, rx_lro: port.tcp_lro,
            tcp_segmentation: port.tcp_segmentation, max_lso_bytes: port.hca_caps.max_lso_bytes(),
            rx_timestamp_clock: cfg.rx_timestamps.then_some(port.clock).flatten(),
            tx_timestamp_clock: cfg.tx_timestamps.then_some(port.clock).flatten(),
            tx_scheduling_clock: port.wait_on_time.then_some(port.clock).flatten(),
            rss_toeplitz_key: port.rss.as_ref().map(|r| r.key.to_vec().into_boxed_slice()),
            tx_copybreak: crate::DEFAULT_TX_COPYBREAK, in_place_tx: port.empw,
            rx_nombuf_sink: Some(Arc::clone(&rxq.rx_nombuf)),
        };

        let io = Mlx5::new(rx_cq, tx_cq, rx_ring, sq, tx_chunks, tx_bounce, mlx5_cfg);
        let tx_hw = AttachedTxHw {
            sq_obj, sqn, _tx_cq_obj: tx_cq_obj, _rx_mr: rx_mr, _tx_chunk_mr: tx_chunk_mr,
            _tx_bounce_mr: tx_bounce_mr, _sq_umem: sq_umem, _tx_cq_umem: tx_cq_umem,
            _tx_dbr_umem: tx_dbr_umem, _tx_uar: tx_uar,
        };
        self.attached = true;
        Ok(HostedQueue {
            flow_mark_handles: HashSet::new(), tx_hw: Some(tx_hw), io,
            _sq_region: sq_region, _tx_cq_region: tx_cq_region, _tx_dbr_region: tx_dbr_region,
            port: Arc::clone(&self.port), queue: self.queue,
        })
    }
}

#[cfg(feature = "native")]
struct AttachedTxHw {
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

/// Attached ConnectX queue pair (`Send`) implementing [`PacketIo`] + `FLOW_TAG` steering.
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
    #[inline] pub fn queue(&self) -> u16 { self.queue }
    #[inline] pub fn mlx5(&self) -> &Mlx5 { &self.io }
    #[inline] pub fn mlx5_mut(&mut self) -> &mut Mlx5 { &mut self.io }
    #[inline] pub fn clock(&self) -> Option<ClockDescriptor> { self.port.clock }
    #[inline] pub fn read_clock(&self) -> io::Result<u64> { self.port.read_clock() }
    #[inline] pub fn read_clock_mmio(&self) -> Option<u64> { self.port.ctx.read_clock_mmio() }
    #[inline] pub fn mac_address(&self) -> io::Result<[u8; 6]> { Ok(self.port.resolved.mac_address) }
    #[inline] pub fn tx_nombuf(&self) -> u64 { self.io.tx_nombuf() }
    #[inline] pub fn rx_frames_outstanding(&self) -> Option<usize> { self.io.rx_frames_outstanding() }
    #[inline] pub fn tx_queue_stats(&self) -> &TxQueueStats { self.io.tx_queue_stats() }
    #[inline] pub fn rx_queue_stats(&self) -> &RxQueueStats { self.io.rx_queue_stats() }
    #[inline] pub fn set_in_place_tx(&mut self, enabled: bool) { self.io.set_in_place_tx(enabled); }
    #[inline] pub fn tcp_lro(&self) -> bool { self.io.rx_lro() }
    #[inline] pub fn fast_path_flow_marks_len(&self) -> usize { self.flow_mark_handles.len() }

    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        Err(crate::unsupported_device_counters())
    }
}

#[cfg(feature = "native")]
impl Drop for HostedQueue {
    fn drop(&mut self) {
        for h in self.flow_mark_handles.drain() {
            let _ = self.port.steering.remove_fast_path_flow_mark(h);
        }
        let rxq = &self.port.rx_queues[usize::from(self.queue)];
        if modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Rdy, RqState::Rst).is_err() {
            let _ = modify_rq_state(&rxq.rq_obj, rxq.rqn, RqState::Err, RqState::Rst);
        }
        if let Some(hw) = &self.tx_hw
            && modify_sq_state(&hw.sq_obj, hw.sqn, SqState::Rdy, SqState::Rst).is_err()
        {
            let _ = modify_sq_state(&hw.sq_obj, hw.sqn, SqState::Err, SqState::Rst);
        }
        // Destroy SQ, TX CQ, MRs, UMEMs, and UAR before `self.io` / ring regions unmap.
        self.tx_hw = None;
    }
}

ntcp_io::delegate_packet_io! {
    #[cfg(feature = "native")]
    impl PacketIo for HostedQueue => io;
    device_counters: {
        fn device_counters(&self) -> io::Result<DeviceCounters> { HostedQueue::device_counters(self) }
    }
    flow_marks: {
        fn install_fast_path_flow_mark(&mut self, local_ip: Ipv4Addr, remote_ip: Ipv4Addr, local_port: u16, remote_port: u16, mark: u32) -> Option<u64> {
            let dest_tir = &self.port.rx_queues[usize::from(self.queue)].direct_tir;
            let handle = self.port.steering.install_fast_path_flow_mark(local_ip, remote_ip, local_port, remote_port, mark, dest_tir)?;
            self.flow_mark_handles.insert(handle);
            Some(handle)
        }
        fn remove_fast_path_flow_mark(&mut self, handle: u64) {
            if self.flow_mark_handles.remove(&handle) {
                let _ = self.port.steering.remove_fast_path_flow_mark(handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_planning_and_validation_helpers() {
        for (q, max, exp) in [(1, 512, Some(1)), (2, 512, Some(2)), (4, 512, Some(4)), (3, 512, Some(128)), (3, 16, Some(16)), (0, 512, None), (64, 32, None)] {
            assert_eq!(compute_rqt_size(q, max).ok(), exp);
        }
        let reta = build_default_reta(3, 6);
        assert_eq!(reta, vec![0, 1, 2, 0, 1, 2]);
        validate_reta(&reta, 6, 3).unwrap();
        assert!(validate_reta(&[0, 1, 3, 0, 1, 2], 6, 3).is_err() && validate_reta(&[0, 1], 6, 3).is_err());

        let mut cfg = PortConfig::new("mlx5_0");
        cfg.tcp_lro = true;
        assert_eq!((effective_rq_desc(&cfg, RxMode::Regular).unwrap(), effective_rq_desc(&cfg, RxMode::DEFAULT_MPRQ).unwrap()), (1024, 128));
        (cfg.rx_mode, cfg.rx_desc) = (RxMode::DEFAULT_MPRQ, 64);
        assert_eq!(effective_rq_desc(&cfg, RxMode::DEFAULT_MPRQ).unwrap(), 64);
        cfg.rx_desc = 256;
        assert!(effective_rq_desc(&cfg, RxMode::DEFAULT_MPRQ).is_err());

        let mut caps = HcaCapabilities::default();
        assert_eq!(select_lro_timeout_usecs(&caps), 16);
        caps.lro_timer_supported_periods = [4, 8, 32, 64];
        assert_eq!(select_lro_timeout_usecs(&caps), 32);
        (caps.bf, caps.log_bf_reg_size) = (true, 8);
        assert_eq!((resolve_bf_size(&caps, true), resolve_bf_size(&caps, false)), (128, 0));
        caps.log_bf_reg_size = 9;
        assert_eq!(resolve_bf_size(&caps, true), 256);

        assert!(validate_regular_rx_buf_mtu(RxMode::Regular, 2048, 1500).is_ok());
        assert!(validate_regular_rx_buf_mtu(RxMode::Regular, 2048, 9000).is_err());
        assert!(validate_regular_rx_buf_mtu(RxMode::Regular, 9088, 9000).is_ok());
        assert!(validate_regular_rx_buf_mtu(RxMode::DEFAULT_MPRQ, 2048, 9000).is_ok());

        #[cfg(feature = "native")]
        {
            fn assert_send<T: Send>() {}
            fn assert_send_sync<T: Send + Sync>() {}
            assert_send_sync::<Port>();
            assert_send::<QueueHandle>();
            assert_send::<HostedQueue>();
            assert_send::<Flow>();
            let _: fn(&Port) -> io::Result<DeviceCounters> = Port::device_counters;
            let _: fn(&HostedQueue) -> io::Result<DeviceCounters> = HostedQueue::device_counters;
            let _: fn(&HostedQueue) -> io::Result<DeviceCounters> = <HostedQueue as PacketIo>::device_counters;
        }
        assert_eq!(crate::unsupported_device_counters().kind(), io::ErrorKind::Unsupported);
    }
}
