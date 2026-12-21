//! EAL-free Intel IAVF host layer: [`Port`], [`QueueHandle`], [`HostedQueue`],
//! and RAII [`Flow`]. Plugs into real VFIO hardware ([`VfioPortDevice`]) or a
//! software PF + unmapped DMA backend via [`IavfDevice`].

use crate::{
    DEFAULT_RSS_KEY, DEFAULT_RSS_KEY_LEN, ETH_OVERHEAD, IavfCapabilities, MAX_PACKET_LEN,
    PortConfig, Rss, RssAlgorithm, RxQueueStats, TxQueueStats,
    aq::{AdminQueue, DEFAULT_AQ_RING_LEN},
    desc::RxDescProfile,
    mem::{DmaRegion, HugepagePolicy},
    native::{Iavf, IavfConfig},
    regs::{self, BarAccess, VfrState},
    ring::{IavfChunkPool, RxBufPool, RxRing, TxBouncePool, TxRing},
    sysfs::DeviceGeneration,
    vfio::VfioDevice,
    virtchnl::{
        EthAddrEntry, FdirRuleSpec, LEGACY_RSS_LUT_LEN, PfEvent, QueueChunk, QueuePairConfig,
        RequestQueuesOutcome, RxQueueConfig, TxQueueConfig, VF_CAP_PTP, VF_LARGE_NUM_QPAIRS,
        VfResources, VirtchnlClient, hena_mask_for_ipv4,
    },
};
use ntcp_io::{
    ClockDescriptor, ClockDomain, DeviceCounters, Measurement, PacketIo, TimestampUnit, build_default_reta,
    fnv1a64, lock_unpoisoned, take_queue_slot, validate_reta,
};
use std::{
    fmt, io,
    net::Ipv4Addr,
    ptr::NonNull,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub const MAX_PORT_QUEUES: u16 = 16;
const RESET_START_TIMEOUT: Duration = Duration::from_secs(1);
const RESET_DONE_TIMEOUT: Duration = Duration::from_secs(10);

// --- Pluggable Device Backend ---

/// Device backend for a [`Port`]: BAR0 register access plus DMA allocations.
pub trait IavfDevice: Send + Sync + 'static {
    type Bar: BarAccess + Clone + 'static;
    fn bar(&self) -> Self::Bar;
    fn pci_addr(&self) -> &str;
    fn generation(&self) -> DeviceGeneration;
    fn alloc_dma(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion>;
    fn alloc_dma_ring(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion>;
    fn reg_ptr(&self, _offset: usize) -> Option<NonNull<u32>> { None }
}

/// [`IavfDevice`] over a real VFIO-PCI SR-IOV VF.
#[derive(Clone, Debug)]
pub struct VfioPortDevice {
    dev: Arc<VfioDevice>,
}

impl VfioPortDevice {
    pub fn open(bdf: &str, allow_noiommu: bool) -> io::Result<Self> {
        Ok(Self { dev: Arc::new(VfioDevice::open(bdf, allow_noiommu)?) })
    }

    pub fn vfio(&self) -> &VfioDevice {
        &self.dev
    }
}

impl IavfDevice for VfioPortDevice {
    type Bar = Arc<VfioDevice>;
    fn bar(&self) -> Self::Bar { Arc::clone(&self.dev) }
    fn pci_addr(&self) -> &str { &self.dev.device_info().pci_addr }
    fn generation(&self) -> DeviceGeneration { self.dev.device_info().generation }
    fn alloc_dma(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion> { self.dev.alloc_dma_region(min_len, policy) }
    fn alloc_dma_ring(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion> { self.dev.alloc_dma_ring(min_len, policy) }
    fn reg_ptr(&self, offset: usize) -> Option<NonNull<u32>> { self.dev.bar0().reg_ptr(offset) }
}

// --- Port Internals ---

#[inline]
const fn queue_mask(queues: u16) -> u32 {
    if queues >= 32 { u32::MAX } else { (1u32 << queues) - 1 }
}

#[inline] fn invalid(msg: impl Into<String>) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, msg.into()) }
#[inline] fn unsupported(msg: impl Into<String>) -> io::Error { io::Error::new(io::ErrorKind::Unsupported, msg.into()) }

#[inline]
fn bar_reset_observed(bar: &impl BarAccess, saw_active: bool) -> bool {
    match bar.read_vfr_state() {
        VfrState::VfActive => false,
        VfrState::Completed => saw_active,
        VfrState::InProgress | VfrState::Dead => true,
    }
}

fn disable_queues_mask<B: BarAccess>(
    ctl: &mut VirtchnlClient<B>,
    vsi_id: u16,
    queues: u16,
    mask: u32,
    large_qpairs: bool,
) -> io::Result<()> {
    if large_qpairs {
        let mut chunks = Vec::new();
        for q in 0..queues {
            if (mask & (1u32 << q)) != 0 {
                chunks.push(QueueChunk::rx(q, 1));
                chunks.push(QueueChunk::tx(q, 1));
            }
        }
        if !chunks.is_empty() {
            ctl.disable_queues_v2(vsi_id, &chunks)?;
        }
        Ok(())
    } else {
        ctl.disable_queues(vsi_id, mask, mask)
    }
}

struct PortInner<D: IavfDevice> {
    // Drop order after `Drop::drop` quiesces hardware: queue rings/pools -> AQ DMA -> device.
    queue_slots: Mutex<Vec<Option<Iavf<D::Bar>>>>,
    control: Mutex<VirtchnlClient<D::Bar>>,
    device: D,
    bar: D::Bar,
    caps: IavfCapabilities,
    vsi_id: u16,
    mac: [u8; 6],
    mtu: u16,
    rxdid: u8,
    queues: u16,
    rss: Mutex<Option<Rss>>,
    clock: Option<ClockDescriptor>,
    phc_ns: Arc<AtomicU64>,
    rx_nombuf: Arc<AtomicU64>,
    enabled_queues_mask: AtomicU32,
    reset: AtomicBool,
    saw_active: bool,
    tcp_segmentation: bool,
    checksum_offload: bool,
}

impl<D: IavfDevice> PortInner<D> {
    fn control(&self) -> MutexGuard<'_, VirtchnlClient<D::Bar>> { lock_unpoisoned(&self.control) }

    #[inline]
    fn reset_detected(&self) -> bool {
        if self.reset.load(Ordering::Acquire) {
            return true;
        }
        if bar_reset_observed(&self.bar, self.saw_active) {
            self.reset.store(true, Ordering::Release);
            return true;
        }
        false
    }

    fn with_control<T>(&self, f: impl FnOnce(&mut VirtchnlClient<D::Bar>) -> io::Result<T>) -> io::Result<T> {
        let mut ctl = self.control();
        let res = f(&mut ctl);
        if ctl.reset_detected() || matches!(&res, Err(e) if e.kind() == io::ErrorKind::ConnectionReset) {
            self.reset.store(true, Ordering::Release);
        }
        res
    }

    fn add_flow(&self, spec: &FdirRuleSpec, queue: u16) -> io::Result<u32> {
        if !self.caps.supports_fdir() {
            return Err(unsupported("PF does not advertise VIRTCHNL_VF_OFFLOAD_FDIR_PF"));
        }
        if queue >= self.queues {
            return Err(invalid(format!("flow queue {queue} out of range (port has {} queues)", self.queues)));
        }
        if spec.mark_id == Some(0) {
            return Err(invalid("FDIR mark_id must be nonzero"));
        }
        self.with_control(|ctl| ctl.add_fdir_filter(self.vsi_id, spec))
    }

    fn del_flow(&self, flow_id: u32) {
        if !self.reset_detected() {
            let _ = self.with_control(|ctl| ctl.del_fdir_filter(self.vsi_id, flow_id));
        }
    }

    fn disable_queue_pair(&self, queue: u16) {
        let bit = 1u32 << queue;
        let prev = self.enabled_queues_mask.fetch_and(!bit, Ordering::AcqRel);
        if (prev & bit) == 0 || self.reset_detected() {
            return;
        }
        let large = (self.caps.vf_cap_flags & VF_LARGE_NUM_QPAIRS) != 0;
        let _ = self.with_control(|ctl| disable_queues_mask(ctl, self.vsi_id, self.queues, bit, large));
    }

    fn read_clock(&self) -> io::Result<u64> {
        if self.clock.is_none() {
            return Err(unsupported("PTP RX timestamps are not active on this port"));
        }
        let now = self.with_control(|ctl| ctl.get_phc_time())?;
        self.phc_ns.store(now, Ordering::Release);
        Ok(now)
    }
}

impl<D: IavfDevice> Drop for PortInner<D> {
    fn drop(&mut self) {
        let reset = self.reset_detected();
        let remaining = self.enabled_queues_mask.swap(0, Ordering::AcqRel);
        let large = (self.caps.vf_cap_flags & VF_LARGE_NUM_QPAIRS) != 0;
        let ctl = self.control.get_mut().unwrap_or_else(PoisonError::into_inner);
        if remaining != 0 && !reset && !ctl.reset_detected() {
            let _ = disable_queues_mask(ctl, self.vsi_id, self.queues, remaining, large);
        }
        ctl.aq_mut().disable();
    }
}

// --- Port ---

/// A booted Intel IAVF SR-IOV VF port (`Send + Sync`).
pub struct Port<D: IavfDevice = VfioPortDevice> {
    inner: Arc<PortInner<D>>,
}

impl<D: IavfDevice> fmt::Debug for Port<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Port")
            .field("pci_addr", &self.inner.device.pci_addr())
            .field("vsi_id", &self.inner.vsi_id)
            .field("queues", &self.inner.queues)
            .field("mtu", &self.inner.mtu)
            .field("rxdid", &self.inner.rxdid)
            .field("mac", &self.inner.mac)
            .finish()
    }
}

impl Port<VfioPortDevice> {
    pub fn start(config: PortConfig) -> io::Result<Self> {
        config.validate()?;
        let device = VfioPortDevice::open(&config.device, config.allow_noiommu)?;
        Self::start_with_device(device, config)
    }
}

impl<D: IavfDevice> Port<D> {
    fn open_control(device: &D, policy: HugepagePolicy) -> io::Result<VirtchnlClient<D::Bar>> {
        let aq = AdminQueue::new(device.bar(), DEFAULT_AQ_RING_LEN, |len| device.alloc_dma_ring(len, policy))?;
        Ok(VirtchnlClient::new(aq))
    }

    fn wait_for_vf_ready(bar: &D::Bar) -> io::Result<()> {
        let start = Instant::now();
        while !bar.read_vfr_state().is_ready() {
            if start.elapsed() >= RESET_DONE_TIMEOUT {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "VF reset did not complete before AQ init"));
            }
            thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn negotiate(device: &D, policy: HugepagePolicy, queues: u16) -> io::Result<(VirtchnlClient<D::Bar>, VfResources)> {
        let generation = device.generation();
        Self::wait_for_vf_ready(&device.bar())?;
        let mut client = Self::open_control(device, policy)?;
        let res = client.handshake_and_get_resources(generation)?;
        if queues <= res.primary_vsi.num_queue_pairs {
            return Ok((client, res));
        }
        if !res.capabilities.req_queues {
            return Err(invalid(format!("PF granted {} queue pairs and lacks REQUEST_QUEUES ({queues} requested)", res.primary_vsi.num_queue_pairs)));
        }
        match client.request_queues(queues)? {
            RequestQueuesOutcome::Limited { available_queue_pairs } => {
                Err(invalid(format!("PF limited VF to {available_queue_pairs} queue pairs ({queues} requested)")))
            }
            RequestQueuesOutcome::ResetInitiated => {
                drop(client);
                let bar = device.bar();
                let start = Instant::now();
                while bar.read_vfr_state() == VfrState::VfActive && start.elapsed() < RESET_START_TIMEOUT {
                    thread::sleep(Duration::from_millis(1));
                }
                Self::wait_for_vf_ready(&bar)?;
                let mut client = Self::open_control(device, policy)?;
                let res = client.handshake_and_get_resources(generation)?;
                if queues > res.primary_vsi.num_queue_pairs {
                    return Err(invalid(format!("PF granted {} queue pairs after reset ({queues} requested)", res.primary_vsi.num_queue_pairs)));
                }
                Ok((client, res))
            }
        }
    }

    fn alloc_queue_pair(
        device: &D, config: &PortConfig, policy: HugepagePolicy, profile: RxDescProfile,
        rx_buf_size: u16, bounce_size: usize, bounce_count: u32, chunk_count: u32,
    ) -> io::Result<(RxRing, TxRing)> {
        let rx_ring = device.alloc_dma_ring(RxRing::required_ring_bytes(config.rx_desc)?, policy)?;
        let rx_pool = RxBufPool::from_dma_region(
            device.alloc_dma(RxBufPool::required_bytes(config.rx_buffers_per_queue, rx_buf_size)?, policy)?,
            config.rx_buffers_per_queue, rx_buf_size,
        )?;
        let tx_ring = device.alloc_dma_ring(TxRing::required_ring_bytes(config.tx_desc)?, policy)?;
        let bounce = TxBouncePool::from_dma_region(
            device.alloc_dma(TxBouncePool::required_bytes(bounce_count, bounce_size)?, policy)?,
            bounce_count, bounce_size,
        )?;
        let chunks = IavfChunkPool::from_dma_region(
            device.alloc_dma(IavfChunkPool::required_bytes(chunk_count, config.tx_chunk_size)?, policy)?,
            chunk_count, config.tx_chunk_size,
        )?;
        Ok((
            RxRing::new(rx_ring, config.rx_desc, profile, Arc::new(rx_pool))?,
            TxRing::new(tx_ring, config.tx_desc, Arc::new(bounce), Arc::new(chunks))?,
        ))
    }

    pub fn start_with_device(device: D, config: PortConfig) -> io::Result<Self> {
        config.validate()?;
        if config.queues > MAX_PORT_QUEUES {
            return Err(invalid(format!("queues must be <= {MAX_PORT_QUEUES} in polling mode")));
        }
        let (policy, queues, mtu) = (config.hugepage_policy(), config.queues, config.mtu);
        let (mut client, res) = Self::negotiate(&device, policy, queues)?;
        let mut caps = res.capabilities.clone();
        let (vsi_id, mac) = (res.primary_vsi.vsi_id, res.primary_vsi.default_mac_addr);
        let saw_active = device.bar().read_vfr_state() == VfrState::VfActive;
        if mtu > caps.max_mtu {
            return Err(invalid(format!("mtu {mtu} exceeds PF maximum {}", caps.max_mtu)));
        }

        if caps.rx_flex_desc {
            caps.supported_rxdids = client.get_supported_rxdids()?;
        }
        let rxdid = config.rx_descriptor_format.select_rxdid(caps.rx_flex_desc, caps.supported_rxdids)?;
        caps.active_rxdid = rxdid;
        let profile = RxDescProfile::from_rxdid(rxdid).ok_or_else(|| unsupported(format!("unsupported RXDID {rxdid}")))?;

        let mut ptp = false;
        if config.rx_timestamps && (caps.vf_cap_flags & VF_CAP_PTP) != 0 && profile.is_flex() {
            match client.get_ptp_caps() {
                Ok(ptp_caps) => {
                    ptp_caps.apply_to_capabilities(&mut caps);
                    ptp = caps.ptp_rx_timestamps && caps.ptp_read_phc;
                }
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                Err(e) => return Err(e),
            }
        }

        let rx_buf_size = config.effective_rx_buf_size(mtu);
        let max_pkt_size = u32::from(mtu) + u32::from(ETH_OVERHEAD);
        let bounce_size = config.tx_bounce_buf_size.max(TxBouncePool::recommended_buf_size(mtu));
        let bounce_count = u32::try_from(config.tx_bounce_buffers_per_queue).map_err(|_| invalid("tx_bounce_buffers_per_queue overflow"))?;
        let chunk_count = u32::try_from(config.tx_chunks_per_queue).map_err(|_| invalid("tx_chunks_per_queue overflow"))?;

        let (mut rings, mut pairs) = (Vec::with_capacity(usize::from(queues)), Vec::with_capacity(usize::from(queues)));
        for q in 0..queues {
            let (rx, tx) = Self::alloc_queue_pair(&device, &config, policy, profile, rx_buf_size, bounce_size, bounce_count, chunk_count)?;
            pairs.push(QueuePairConfig {
                txq: TxQueueConfig { vsi_id, queue_id: q, ring_len: config.tx_desc, dma_ring_addr: tx.desc_ring_iova() },
                rxq: RxQueueConfig {
                    vsi_id, queue_id: q, ring_len: u32::from(config.rx_desc), databuffer_size: u32::from(rx_buf_size),
                    max_pkt_size, crc_disable: false, rxdid, rx_timestamp: ptp, dma_ring_addr: rx.desc_ring_iova(),
                },
            });
            rings.push((rx, tx));
        }

        client.config_vsi_queues(vsi_id, &pairs)?;
        client.config_polling_irq_map(vsi_id, queues, queues)?;
        let rss = if config.rss { Some(Self::configure_rss(&mut client, &caps, &config, vsi_id, queues)?) } else { None };
        let _ = client.add_eth_addr(vsi_id, &[EthAddrEntry::primary(mac)]);
        if config.promiscuous {
            client.config_promiscuous(vsi_id, true, true)?;
        }

        let phc_ns = Arc::new(AtomicU64::new(0));
        let clock = ptp.then(|| ClockDescriptor { domain: ClockDomain::Device(fnv1a64(device.pci_addr())), unit: TimestampUnit::Nanoseconds });
        if ptp {
            phc_ns.store(client.get_phc_time()?, Ordering::Release);
        }

        let rx_nombuf = Arc::new(AtomicU64::new(0));
        let rss_key = rss.as_ref().filter(|r| r.algorithm == RssAlgorithm::Toeplitz).map(|r| r.key.clone().into_boxed_slice());
        let mut slots = Vec::with_capacity(usize::from(queues));
        for (q, (rx, tx)) in (0..queues).zip(rings) {
            let mut io = Iavf::new(device.bar(), q, rx, tx, IavfConfig {
                local_ip_mtu: u32::from(mtu),
                rx_checksum: config.checksum_offload, rx_ipv4_checksum: config.checksum_offload,
                tx_checksum: config.checksum_offload, tx_ipv4_checksum: config.checksum_offload,
                tcp_segmentation: config.tcp_segmentation, max_tso_bytes: MAX_PACKET_LEN,
                rx_timestamp_clock: clock, phc_ns: ptp.then(|| Arc::clone(&phc_ns)),
                rss_toeplitz_key: rss_key.clone(), rx_nombuf_sink: Some(Arc::clone(&rx_nombuf)),
                ..IavfConfig::default()
            });
            if let (Some(tx_tail), Some(rx_tail)) = (device.reg_ptr(regs::qtx_tail(q)), device.reg_ptr(regs::qrx_tail(q))) {
                unsafe { io.set_doorbell_regs(tx_tail, rx_tail) };
            }
            io.prime_rx();
            slots.push(Some(io));
        }
        let bar = device.bar();
        // Reset QTX_TAIL(q) = 0 before enabling queues (DPDK `iavf_dev_tx_queue_start`).
        for q in 0..queues { bar.write_tx_tail(q, 0); }
        bar.flush();

        let mask = queue_mask(queues);
        if (caps.vf_cap_flags & VF_LARGE_NUM_QPAIRS) != 0 {
            client.enable_queues_v2(vsi_id, &[QueueChunk::rx(0, queues), QueueChunk::tx(0, queues)])?;
        } else {
            client.enable_queues(vsi_id, mask, mask)?;
        }

        Ok(Self {
            inner: Arc::new(PortInner {
                queue_slots: Mutex::new(slots), control: Mutex::new(client), device, bar, caps,
                vsi_id, mac, mtu, rxdid, queues, rss: Mutex::new(rss), clock, phc_ns, rx_nombuf,
                enabled_queues_mask: AtomicU32::new(mask), reset: AtomicBool::new(false),
                saw_active, tcp_segmentation: config.tcp_segmentation, checksum_offload: config.checksum_offload,
            }),
        })
    }

    fn configure_rss(
        client: &mut VirtchnlClient<D::Bar>, caps: &IavfCapabilities, config: &PortConfig, vsi_id: u16, queues: u16,
    ) -> io::Result<Rss> {
        if !caps.supports_rss() {
            return Err(unsupported("PF does not support VF RSS configuration"));
        }
        let key = config.rss_key.clone().unwrap_or_else(|| DEFAULT_RSS_KEY.to_vec());
        let expected_key = if caps.rss_key_size == 0 { DEFAULT_RSS_KEY_LEN } else { usize::from(caps.rss_key_size) };
        if key.len() != expected_key {
            return Err(invalid(format!("RSS key is {} bytes, PF expects {expected_key}", key.len())));
        }
        let lut_len = if caps.rss_lut_size == 0 { LEGACY_RSS_LUT_LEN } else { usize::from(caps.rss_lut_size) };
        let reta = build_default_reta(queues, lut_len);
        let lut: Vec<u8> = reta.iter().map(|&q| q as u8).collect();
        let hena = hena_mask_for_ipv4(true, true, true);
        if caps.rss_pf || caps.rss_aq {
            client.config_rss_key(vsi_id, &key)?;
            client.config_rss_lut(vsi_id, &lut)?;
            let hena_caps = client.get_rss_hena_caps().unwrap_or(hena);
            client.set_rss_hena(hena & hena_caps)?;
            if caps.adv_rss_pf {
                match client.config_rss_hfunc(vsi_id, RssAlgorithm::Toeplitz) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                    Err(e) => return Err(e),
                }
            }
        } else {
            client.configure_legacy_rss_regs(&key, &lut, hena)?;
        }
        Ok(Rss { key, algorithm: RssAlgorithm::Toeplitz, ipv4_tcp: true, ipv4: true, ipv4_fragments: true, reta })
    }

    pub fn take_queue(&self, queue: u16) -> io::Result<QueueHandle<D>> {
        let io = take_queue_slot(&self.inner.queue_slots, usize::from(queue))?;
        Ok(QueueHandle { port: Arc::clone(&self.inner), queue, io: Some(io) })
    }

    pub fn device(&self) -> &D { &self.inner.device }
    pub fn mac(&self) -> [u8; 6] { self.inner.mac }
    pub fn mtu(&self) -> u16 { self.inner.mtu }
    pub fn queues(&self) -> u16 { self.inner.queues }
    pub fn vsi_id(&self) -> u16 { self.inner.vsi_id }
    pub fn rxdid(&self) -> u8 { self.inner.rxdid }
    pub fn capabilities(&self) -> &IavfCapabilities { &self.inner.caps }
    pub fn tcp_segmentation(&self) -> bool { self.inner.tcp_segmentation }
    pub fn checksum_offload(&self) -> bool { self.inner.checksum_offload }
    pub fn rss(&self) -> Option<Rss> { lock_unpoisoned(&self.inner.rss).clone() }
    pub fn clock(&self) -> Option<ClockDescriptor> { self.inner.clock }
    pub fn read_clock(&self) -> io::Result<u64> { self.inner.read_clock() }
    pub fn reset_detected(&self) -> bool { self.inner.reset_detected() }

    pub fn set_rss_reta(&self, reta: &[u16]) -> io::Result<()> {
        let mut rss = lock_unpoisoned(&self.inner.rss);
        let state = rss.as_mut().ok_or_else(|| unsupported("RSS is not enabled on this port"))?;
        validate_reta(reta, state.reta.len(), self.inner.queues)?;
        let lut: Vec<u8> = reta.iter().map(|&q| q as u8).collect();
        let caps = &self.inner.caps;
        self.inner.with_control(|ctl| {
            if caps.rss_pf || caps.rss_aq {
                ctl.config_rss_lut(self.inner.vsi_id, &lut)
            } else {
                ctl.configure_legacy_rss_regs(&state.key, &lut, hena_mask_for_ipv4(state.ipv4_tcp, state.ipv4, state.ipv4_fragments))
            }
        })?;
        state.reta = reta.to_vec();
        Ok(())
    }

    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        let stats = self.inner.with_control(|ctl| ctl.get_stats(self.inner.vsi_id))?;
        Ok(DeviceCounters {
            rx_nombuf: self.inner.rx_nombuf.load(Ordering::Relaxed),
            rx_missed: Measurement::Measured(stats.rx_discards),
            tx_nombuf: 0,
        })
    }

    pub fn check_events(&self) -> io::Result<Vec<PfEvent>> {
        let res = self.inner.with_control(|ctl| ctl.poll_events());
        if let Ok(events) = &res
            && events.iter().any(|e| matches!(e, PfEvent::ResetImpending { .. } | PfEvent::PfDriverClose { .. }))
        {
            self.inner.reset.store(true, Ordering::Release);
        }
        let _ = self.inner.reset_detected();
        res
    }

    pub fn flow_ipv4(&self, dst_ip: Ipv4Addr, proto: u8, queue: u16, mark_id: Option<u32>) -> io::Result<Flow<D>> {
        self.install_flow(&FdirRuleSpec::ipv4_dst_proto(dst_ip.octets(), proto, queue, mark_id), queue)
    }

    pub fn flow_tcp_port(&self, dst_ip: Ipv4Addr, dst_port: u16, queue: u16, mark_id: Option<u32>) -> io::Result<Flow<D>> {
        self.install_flow(&FdirRuleSpec::ipv4_tcp_dst(dst_ip.octets(), dst_port, queue, mark_id), queue)
    }

    pub fn flow_tcp_4tuple(
        &self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, queue: u16, mark_id: Option<u32>,
    ) -> io::Result<Flow<D>> {
        self.install_flow(&FdirRuleSpec::ipv4_tcp_4tuple(src_ip.octets(), dst_ip.octets(), src_port, dst_port, queue, mark_id), queue)
    }

    fn install_flow(&self, spec: &FdirRuleSpec, queue: u16) -> io::Result<Flow<D>> {
        Ok(Flow { port: Arc::clone(&self.inner), flow_id: self.inner.add_flow(spec, queue)? })
    }
}

// --- Flow / QueueHandle / HostedQueue ---

/// RAII E810 Flow Director rule; deleted from the PF on drop.
pub struct Flow<D: IavfDevice = VfioPortDevice> {
    port: Arc<PortInner<D>>,
    flow_id: u32,
}

impl<D: IavfDevice> Flow<D> {
    pub fn flow_id(&self) -> u32 { self.flow_id }
}

impl<D: IavfDevice> fmt::Debug for Flow<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flow").field("flow_id", &self.flow_id).finish()
    }
}

impl<D: IavfDevice> Drop for Flow<D> {
    fn drop(&mut self) { self.port.del_flow(self.flow_id); }
}

/// A taken but not yet hosted queue; returns its engine to the port on drop.
pub struct QueueHandle<D: IavfDevice = VfioPortDevice> {
    port: Arc<PortInner<D>>,
    queue: u16,
    io: Option<Iavf<D::Bar>>,
}

impl<D: IavfDevice> fmt::Debug for QueueHandle<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueHandle").field("queue", &self.queue).finish()
    }
}

impl<D: IavfDevice> Drop for QueueHandle<D> {
    fn drop(&mut self) {
        if let Some(io) = self.io.take() {
            lock_unpoisoned(&self.port.queue_slots)[usize::from(self.queue)] = Some(io);
        }
    }
}

impl<D: IavfDevice> QueueHandle<D> {
    #[inline] pub fn queue(&self) -> u16 { self.queue }
    pub fn attach(self) -> io::Result<HostedQueue<D>> { Ok(self.into_hosted()) }

    pub fn into_hosted(mut self) -> HostedQueue<D> {
        HostedQueue {
            io: self.io.take().expect("QueueHandle owns its engine"),
            port: Arc::clone(&self.port),
            queue: self.queue,
            flow_marks: Vec::new(),
        }
    }
}

/// One hosted RX/TX queue pair (`Send + PacketIo`).
pub struct HostedQueue<D: IavfDevice = VfioPortDevice> {
    io: Iavf<D::Bar>,
    port: Arc<PortInner<D>>,
    queue: u16,
    flow_marks: Vec<u32>,
}

impl<D: IavfDevice> fmt::Debug for HostedQueue<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedQueue").field("queue", &self.queue).field("flow_marks", &self.flow_marks.len()).finish()
    }
}

impl<D: IavfDevice> HostedQueue<D> {
    #[inline] pub fn queue(&self) -> u16 { self.queue }
    #[inline] pub fn iavf(&self) -> &Iavf<D::Bar> { &self.io }
    #[inline] pub fn iavf_mut(&mut self) -> &mut Iavf<D::Bar> { &mut self.io }
    pub fn mac(&self) -> [u8; 6] { self.port.mac }
    pub fn clock(&self) -> Option<ClockDescriptor> { self.port.clock }
    pub fn read_clock(&self) -> io::Result<u64> { self.port.read_clock() }
    pub fn reset_detected(&self) -> bool { self.port.reset_detected() }
    pub fn device_counters(&self) -> io::Result<DeviceCounters> { self.io.device_counters() }
    pub fn tx_queue_stats(&self) -> &TxQueueStats { self.io.tx_queue_stats() }
    pub fn rx_queue_stats(&self) -> &RxQueueStats { self.io.rx_queue_stats() }
    pub fn set_in_place_tx(&mut self, enabled: bool) { self.io.set_in_place_tx(enabled); }
    pub fn fast_path_flow_marks_len(&self) -> usize { self.flow_marks.len() }
}

impl<D: IavfDevice> Drop for HostedQueue<D> {
    fn drop(&mut self) {
        for flow_id in self.flow_marks.drain(..) {
            self.port.del_flow(flow_id);
        }
        self.port.disable_queue_pair(self.queue);
    }
}

ntcp_io::delegate_packet_io! {
    impl<D: IavfDevice> PacketIo for HostedQueue<D> => io;
    flow_marks: {
        fn install_fast_path_flow_mark(
            &mut self, local_ip: Ipv4Addr, remote_ip: Ipv4Addr, local_port: u16, remote_port: u16, mark: u32,
        ) -> Option<u64> {
            if !(1..=0x00FF_FFFF).contains(&mark) || self.io.rx_ring().rx_profile() == RxDescProfile::FlexNic {
                return None;
            }
            let spec = FdirRuleSpec::ipv4_tcp_4tuple(
                remote_ip.octets(), local_ip.octets(), remote_port, local_port, self.queue, Some(mark),
            );
            let flow_id = self.port.add_flow(&spec, self.queue).ok()?;
            self.flow_marks.push(flow_id);
            Some(u64::from(flow_id) + 1)
        }
        fn remove_fast_path_flow_mark(&mut self, handle: u64) {
            let Some(flow_id) = handle.checked_sub(1).and_then(|id| u32::try_from(id).ok()) else { return; };
            if let Some(pos) = self.flow_marks.iter().position(|&id| id == flow_id) {
                self.flow_marks.swap_remove(pos);
                self.port.del_flow(flow_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_mask_and_bar_reset_observation() {
        assert_eq!((queue_mask(1), queue_mask(16), queue_mask(32)), (0x1, 0xFFFF, u32::MAX));
        let bar = crate::regs::MockBar::new_active();
        for (state, saw_active, expect) in [
            (VfrState::VfActive, true, false), (VfrState::InProgress, true, true),
            (VfrState::Dead, false, true), (VfrState::Completed, true, true), (VfrState::Completed, false, false),
        ] {
            bar.set_vfr_state(state);
            assert_eq!(bar_reset_observed(&bar, saw_active), expect);
        }
    }
}
