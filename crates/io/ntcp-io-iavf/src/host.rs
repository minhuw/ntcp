//! EAL-free Intel IAVF host layer: [`Port`], [`QueueHandle`], [`HostedQueue`],
//! and RAII [`Flow`].
//!
//! [`Port`] boots one SR-IOV VF through the DPDK-faithful `virtchnl` sequence
//! (version + resources, optional queue request, RXDID negotiation, queue and
//! polling IRQ configuration, RSS, MAC filter, PTP, RX prefill, queue
//! enable). Every [`HostedQueue`] and [`Flow`] holds an `Arc` to the port so
//! queues, the Admin Queue, and VFIO tear down strictly after all of them.
//!
//! The device side is pluggable through [`IavfDevice`]: [`VfioPortDevice`]
//! drives real VFIO-PCI hardware; a test harness can supply a software PF and
//! unmapped DMA instead.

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
    BorrowedFrame, ClockDescriptor, ClockDomain, DeviceCounters, FastPathTxFlags, PacketIo,
    PacketLayer, ReceivedPacket, RxBurstSlot, RxChecksum, RxFrame, TcpSegmentationCapabilities,
    TcpSegmentationError, TcpSegmentationRequest, TimestampCapabilities, TimestampUnit,
    TransmitError, TransmitRequest, TxChunkSource, TxCompletion, TxOutcome, TxPacket,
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

/// Maximum queue pairs a polling-mode port maps (`config_polling_irq_map`).
pub const MAX_PORT_QUEUES: u16 = 16;

/// How long to wait for `VFGEN_RSTAT` to leave `VFACTIVE` after a PF-granted
/// queue request before assuming the reset already completed.
const RESET_START_TIMEOUT: Duration = Duration::from_secs(1);
/// How long to wait for a VF reset to complete (DPDK waits 500 x 20 ms).
const RESET_DONE_TIMEOUT: Duration = Duration::from_secs(10);

// ============================================================================
// Pluggable device backend
// ============================================================================

/// Device backend for a [`Port`]: BAR0 register access plus DMA memory the
/// VF can address.
pub trait IavfDevice: Send + Sync + 'static {
    /// BAR0 handle shared by the Admin Queue and every queue engine.
    type Bar: BarAccess + Clone + 'static;

    /// A new handle to BAR0.
    fn bar(&self) -> Self::Bar;
    /// Canonical PCI address (used as the device clock identity).
    fn pci_addr(&self) -> &str;
    /// PCI-classified VF generation.
    fn generation(&self) -> DeviceGeneration;
    /// Allocate a DMA-addressable buffer region (packet slabs).
    fn alloc_dma(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion>;
    /// Allocate a DMA-addressable descriptor ring region.
    fn alloc_dma_ring(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion>;
    /// Raw pointer to a BAR0 register for zero-indirection doorbells, valid
    /// for as long as any [`Self::Bar`] handle lives. `None` keeps the
    /// [`BarAccess`] path.
    fn reg_ptr(&self, _offset: usize) -> Option<NonNull<u32>> {
        None
    }
}

/// [`IavfDevice`] over a real VFIO-PCI SR-IOV VF.
#[derive(Clone, Debug)]
pub struct VfioPortDevice {
    dev: Arc<VfioDevice>,
}

impl VfioPortDevice {
    /// Open the `vfio-pci`-bound VF at `bdf`.
    pub fn open(bdf: &str, allow_noiommu: bool) -> io::Result<Self> {
        Ok(Self {
            dev: Arc::new(VfioDevice::open(bdf, allow_noiommu)?),
        })
    }

    /// Borrow the underlying [`VfioDevice`].
    pub fn vfio(&self) -> &VfioDevice {
        &self.dev
    }
}

impl IavfDevice for VfioPortDevice {
    type Bar = Arc<VfioDevice>;

    fn bar(&self) -> Self::Bar {
        Arc::clone(&self.dev)
    }

    fn pci_addr(&self) -> &str {
        &self.dev.device_info().pci_addr
    }

    fn generation(&self) -> DeviceGeneration {
        self.dev.device_info().generation
    }

    fn alloc_dma(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion> {
        self.dev.alloc_dma_region(min_len, policy)
    }

    fn alloc_dma_ring(&self, min_len: usize, policy: HugepagePolicy) -> io::Result<DmaRegion> {
        self.dev.alloc_dma_ring(min_len, policy)
    }

    fn reg_ptr(&self, offset: usize) -> Option<NonNull<u32>> {
        // BAR0 stays mapped until the `VfioDevice` drops, which every queue's
        // `Arc<VfioDevice>` bar handle defers.
        self.dev.bar0().reg_ptr(offset)
    }
}

// ============================================================================
// Port internals
// ============================================================================

#[inline]
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[inline]
const fn queue_mask(queues: u16) -> u32 {
    if queues >= 32 {
        u32::MAX
    } else {
        (1u32 << queues) - 1
    }
}

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn unsupported(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, msg.into())
}

/// Hardware reset state as seen on BAR0, without touching the Admin Queue.
#[inline]
fn bar_reset_observed(bar: &impl BarAccess, saw_active: bool) -> bool {
    match bar.read_vfr_state() {
        VfrState::VfActive => false,
        VfrState::Completed => saw_active,
        VfrState::InProgress | VfrState::Dead => true,
    }
}

struct PortInner<D: IavfDevice> {
    // Field order is drop order after `Drop::drop` disables queues and the
    // Admin Queue: queue rings/pools, then the Admin Queue DMA, then VFIO.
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
    fn control(&self) -> MutexGuard<'_, VirtchnlClient<D::Bar>> {
        lock(&self.control)
    }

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

    /// Run one control-plane command, latching a detected PF reset.
    fn with_control<T>(
        &self,
        f: impl FnOnce(&mut VirtchnlClient<D::Bar>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut ctl = self.control();
        let res = f(&mut ctl);
        if ctl.reset_detected()
            || matches!(&res, Err(e) if e.kind() == io::ErrorKind::ConnectionReset)
        {
            self.reset.store(true, Ordering::Release);
        }
        res
    }

    fn add_flow(&self, spec: &FdirRuleSpec, queue: u16) -> io::Result<u32> {
        if !self.caps.supports_fdir() {
            return Err(unsupported(
                "PF does not advertise VIRTCHNL_VF_OFFLOAD_FDIR_PF (X710 or untrusted VF)",
            ));
        }
        if queue >= self.queues {
            return Err(invalid(format!(
                "flow queue {queue} out of range (port has {} queues)",
                self.queues
            )));
        }
        if let Some(mark) = spec.mark_id
            && mark == 0
        {
            return Err(invalid("FDIR mark_id must be nonzero"));
        }
        self.with_control(|ctl| ctl.add_fdir_filter(self.vsi_id, spec))
    }

    fn del_flow(&self, flow_id: u32) {
        if self.reset_detected() {
            return;
        }
        let _ = self.with_control(|ctl| ctl.del_fdir_filter(self.vsi_id, flow_id));
    }

    fn disable_queue_pair(&self, queue: u16) {
        let bit = 1u32 << queue;
        let prev = self.enabled_queues_mask.fetch_and(!bit, Ordering::AcqRel);
        if (prev & bit) == 0 || self.reset_detected() {
            return;
        }
        let large_qpairs = (self.caps.vf_cap_flags & VF_LARGE_NUM_QPAIRS) != 0;
        let _ = self.with_control(|ctl| {
            if large_qpairs {
                ctl.disable_queues_v2(
                    self.vsi_id,
                    &[QueueChunk::rx(queue, 1), QueueChunk::tx(queue, 1)],
                )
            } else {
                ctl.disable_queues(self.vsi_id, bit, bit)
            }
        });
    }
}

impl<D: IavfDevice> Drop for PortInner<D> {
    fn drop(&mut self) {
        let reset = self.reset_detected();
        let remaining = self.enabled_queues_mask.swap(0, Ordering::AcqRel);
        let large_qpairs = (self.caps.vf_cap_flags & VF_LARGE_NUM_QPAIRS) != 0;
        let ctl = self
            .control
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        // 1. Quiesce any still-enabled queues so the VF stops DMA into rings
        //    and slabs (skipped after a PF reset, which already stopped them).
        if remaining != 0 && !reset && !ctl.reset_detected() {
            if large_qpairs {
                let mut chunks = Vec::new();
                for q in 0..self.queues {
                    if (remaining & (1u32 << q)) != 0 {
                        chunks.push(QueueChunk::rx(q, 1));
                        chunks.push(QueueChunk::tx(q, 1));
                    }
                }
                if !chunks.is_empty() {
                    let _ = ctl.disable_queues_v2(self.vsi_id, &chunks);
                }
            } else {
                let _ = ctl.disable_queues(self.vsi_id, remaining, remaining);
            }
        }
        // 2. Disable the Admin Queue before its DMA rings are freed.
        ctl.aq_mut().disable();
        // 3. Fields drop next: queue rings/pools, AQ DMA, then the device.
    }
}

// ============================================================================
// Port
// ============================================================================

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
    /// Open the `vfio-pci`-bound VF named by `config.device` and boot it.
    pub fn start(config: PortConfig) -> io::Result<Self> {
        config.validate()?;
        let device = VfioPortDevice::open(&config.device, config.allow_noiommu)?;
        Self::start_with_device(device, config)
    }
}

impl<D: IavfDevice> Port<D> {
    fn open_control(device: &D, policy: HugepagePolicy) -> io::Result<VirtchnlClient<D::Bar>> {
        let aq = AdminQueue::new(device.bar(), DEFAULT_AQ_RING_LEN, |len| {
            device.alloc_dma_ring(len, policy)
        })?;
        Ok(VirtchnlClient::new(aq))
    }

    /// Wait until `VFGEN_RSTAT` leaves `InProgress`/`Dead` (returns
    /// immediately when already ready). Handles brief post-FLR windows when
    /// opening a VF right after a prior process closed it.
    fn wait_for_vf_ready(bar: &D::Bar) -> io::Result<()> {
        let start = Instant::now();
        loop {
            if bar.read_vfr_state().is_ready() {
                return Ok(());
            }
            if start.elapsed() >= RESET_DONE_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "VF reset did not complete before Admin Queue initialization",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait for a PF-initiated VF reset to start and then complete.
    fn wait_for_vf_reset(bar: &D::Bar) -> io::Result<()> {
        let start = Instant::now();
        while bar.read_vfr_state() == VfrState::VfActive && start.elapsed() < RESET_START_TIMEOUT {
            thread::sleep(Duration::from_millis(1));
        }
        Self::wait_for_vf_ready(bar)
    }

    /// Negotiate resources, requesting more queue pairs (and re-initializing
    /// after the resulting VF reset) when the VSI has fewer than `queues`.
    fn negotiate(
        device: &D,
        policy: HugepagePolicy,
        queues: u16,
    ) -> io::Result<(VirtchnlClient<D::Bar>, VfResources)> {
        let generation = device.generation();
        Self::wait_for_vf_ready(&device.bar())?;
        let mut client = Self::open_control(device, policy)?;
        let res = client.handshake_and_get_resources(generation)?;
        if queues <= res.primary_vsi.num_queue_pairs {
            return Ok((client, res));
        }
        if !res.capabilities.req_queues {
            return Err(invalid(format!(
                "PF granted {} queue pairs and does not support REQUEST_QUEUES ({queues} requested)",
                res.primary_vsi.num_queue_pairs
            )));
        }
        match client.request_queues(queues)? {
            RequestQueuesOutcome::Limited {
                available_queue_pairs,
            } => Err(invalid(format!(
                "PF limited VF to {available_queue_pairs} queue pairs ({queues} requested)"
            ))),
            RequestQueuesOutcome::ResetInitiated => {
                drop(client);
                Self::wait_for_vf_reset(&device.bar())?;
                let mut client = Self::open_control(device, policy)?;
                let res = client.handshake_and_get_resources(generation)?;
                if queues > res.primary_vsi.num_queue_pairs {
                    return Err(invalid(format!(
                        "PF granted {} queue pairs after reset ({queues} requested)",
                        res.primary_vsi.num_queue_pairs
                    )));
                }
                Ok((client, res))
            }
        }
    }

    /// Boot a port over an arbitrary [`IavfDevice`] backend.
    pub fn start_with_device(device: D, config: PortConfig) -> io::Result<Self> {
        config.validate()?;
        if config.queues > MAX_PORT_QUEUES {
            return Err(invalid(format!(
                "queues must be <= {MAX_PORT_QUEUES} in polling mode"
            )));
        }
        let policy = config.hugepage_policy();
        let queues = config.queues;

        // 1-3. Admin Queue, VERSION + GET_VF_RESOURCES, optional REQUEST_QUEUES.
        let (mut client, res) = Self::negotiate(&device, policy, queues)?;
        let mut caps = res.capabilities.clone();
        let vsi_id = res.primary_vsi.vsi_id;
        let mac = res.primary_vsi.default_mac_addr;
        let saw_active = device.bar().read_vfr_state() == VfrState::VfActive;

        if config.mtu > caps.max_mtu {
            return Err(invalid(format!(
                "mtu {} exceeds PF maximum {}",
                config.mtu, caps.max_mtu
            )));
        }
        let mtu = config.mtu;

        // RXDID negotiation (22 -> 16 -> 2 -> 1, or explicit).
        if caps.rx_flex_desc {
            caps.supported_rxdids = client.get_supported_rxdids()?;
        }
        let rxdid = config
            .rx_descriptor_format
            .select_rxdid(caps.rx_flex_desc, caps.supported_rxdids)?;
        caps.active_rxdid = rxdid;
        let profile = RxDescProfile::from_rxdid(rxdid)
            .ok_or_else(|| unsupported(format!("unsupported RXDID {rxdid}")))?;

        // PTP capabilities decide `rx_timestamp` in CONFIG_VSI_QUEUES.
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

        // 4. Per-queue DMA rings and pools.
        let rx_buf_size = config.effective_rx_buf_size(mtu);
        let max_pkt_size = u32::from(mtu) + u32::from(ETH_OVERHEAD);
        let bounce_size = config
            .tx_bounce_buf_size
            .max(TxBouncePool::recommended_buf_size(mtu));
        let bounce_count = u32::try_from(config.tx_bounce_buffers_per_queue)
            .map_err(|_| invalid("tx_bounce_buffers_per_queue overflows u32"))?;
        let chunk_count = u32::try_from(config.tx_chunks_per_queue)
            .map_err(|_| invalid("tx_chunks_per_queue overflows u32"))?;
        let mut rings = Vec::with_capacity(usize::from(queues));
        let mut pairs = Vec::with_capacity(usize::from(queues));
        for q in 0..queues {
            let rx_ring_dma =
                device.alloc_dma_ring(RxRing::required_ring_bytes(config.rx_desc)?, policy)?;
            let rx_pool_dma = device.alloc_dma(
                RxBufPool::required_bytes(config.rx_buffers_per_queue, rx_buf_size)?,
                policy,
            )?;
            let rx_pool =
                RxBufPool::from_dma_region(rx_pool_dma, config.rx_buffers_per_queue, rx_buf_size)?;
            let tx_ring_dma =
                device.alloc_dma_ring(TxRing::required_ring_bytes(config.tx_desc)?, policy)?;
            let bounce_dma = device.alloc_dma(
                TxBouncePool::required_bytes(bounce_count, bounce_size)?,
                policy,
            )?;
            let bounce = TxBouncePool::from_dma_region(bounce_dma, bounce_count, bounce_size)?;
            let chunk_dma = device.alloc_dma(
                IavfChunkPool::required_bytes(chunk_count, config.tx_chunk_size)?,
                policy,
            )?;
            let chunks =
                IavfChunkPool::from_dma_region(chunk_dma, chunk_count, config.tx_chunk_size)?;

            let rx = RxRing::new(rx_ring_dma, config.rx_desc, profile, Arc::new(rx_pool))?;
            let tx = TxRing::new(
                tx_ring_dma,
                config.tx_desc,
                Arc::new(bounce),
                Arc::new(chunks),
            )?;
            pairs.push(QueuePairConfig {
                txq: TxQueueConfig {
                    vsi_id,
                    queue_id: q,
                    ring_len: config.tx_desc,
                    dma_ring_addr: tx.desc_ring_iova(),
                },
                rxq: RxQueueConfig {
                    vsi_id,
                    queue_id: q,
                    ring_len: u32::from(config.rx_desc),
                    databuffer_size: u32::from(rx_buf_size),
                    max_pkt_size,
                    // Keep hardware CRC stripping on.
                    crc_disable: false,
                    rxdid,
                    rx_timestamp: ptp,
                    dma_ring_addr: rx.desc_ring_iova(),
                },
            });
            rings.push((rx, tx));
        }

        // 5-6. CONFIG_VSI_QUEUES + polling IRQ map.
        client.config_vsi_queues(vsi_id, &pairs)?;
        client.config_polling_irq_map(vsi_id, queues, queues)?;

        // 7. RSS.
        let rss = if config.rss {
            Some(Self::configure_rss(
                &mut client,
                &caps,
                &config,
                vsi_id,
                queues,
            )?)
        } else {
            None
        };

        // 8. Primary MAC filter (non-fatal, as in DPDK: the PF already
        //    programs the default MAC) and promiscuous mode.
        let _ = client.add_eth_addr(vsi_id, &[EthAddrEntry::primary(mac)]);
        if config.promiscuous {
            client.config_promiscuous(vsi_id, true, true)?;
        }

        // 9. Initial PHC reading for 32 -> 64-bit RX timestamp extension.
        let phc_ns = Arc::new(AtomicU64::new(0));
        let clock = ptp.then(|| ClockDescriptor {
            domain: ClockDomain::Device(fnv1a(device.pci_addr())),
            unit: TimestampUnit::Nanoseconds,
        });
        if ptp {
            phc_ns.store(client.get_phc_time()?, Ordering::Release);
        }

        // 10. Build queue engines, post every RX buffer, enable queues.
        let rx_nombuf = Arc::new(AtomicU64::new(0));
        let rss_key = rss
            .as_ref()
            .filter(|r| r.algorithm == RssAlgorithm::Toeplitz)
            .map(|r| r.key.clone().into_boxed_slice());
        let mut slots = Vec::with_capacity(usize::from(queues));
        for (q, (rx, tx)) in (0..queues).zip(rings) {
            let cfg = IavfConfig {
                local_ip_mtu: u32::from(mtu),
                rx_checksum: config.checksum_offload,
                rx_ipv4_checksum: config.checksum_offload,
                tx_checksum: config.checksum_offload,
                tx_ipv4_checksum: config.checksum_offload,
                tcp_segmentation: config.tcp_segmentation,
                max_tso_bytes: MAX_PACKET_LEN,
                rx_timestamp_clock: clock,
                phc_ns: ptp.then(|| Arc::clone(&phc_ns)),
                rss_toeplitz_key: rss_key.clone(),
                rx_nombuf_sink: Some(Arc::clone(&rx_nombuf)),
                ..IavfConfig::default()
            };
            let mut io = Iavf::new(device.bar(), q, rx, tx, cfg);
            if let (Some(tx_tail), Some(rx_tail)) = (
                device.reg_ptr(regs::qtx_tail(q)),
                device.reg_ptr(regs::qrx_tail(q)),
            ) {
                // SAFETY: `IavfDevice::reg_ptr` guarantees the registers stay
                // mapped while any BAR handle (held by `io`) lives.
                unsafe { io.set_doorbell_regs(tx_tail, rx_tail) };
            }
            io.prime_rx();
            slots.push(Some(io));
        }
        let bar = device.bar();
        // Reset QTX_TAIL(q) = 0 (DPDK `iavf_dev_tx_queue_start`) before
        // enabling queues so a stale tail cannot trigger DMA from uninitialized
        // TX descriptors.
        for q in 0..queues {
            bar.write_tx_tail(q, 0);
        }
        bar.flush();

        let mask = queue_mask(queues);
        if (caps.vf_cap_flags & VF_LARGE_NUM_QPAIRS) != 0 {
            client.enable_queues_v2(
                vsi_id,
                &[QueueChunk::rx(0, queues), QueueChunk::tx(0, queues)],
            )?;
        } else {
            client.enable_queues(vsi_id, mask, mask)?;
        }

        Ok(Self {
            inner: Arc::new(PortInner {
                queue_slots: Mutex::new(slots),
                control: Mutex::new(client),
                device,
                bar,
                caps,
                vsi_id,
                mac,
                mtu,
                rxdid,
                queues,
                rss: Mutex::new(rss),
                clock,
                phc_ns,
                rx_nombuf,
                enabled_queues_mask: AtomicU32::new(mask),
                reset: AtomicBool::new(false),
                saw_active,
                tcp_segmentation: config.tcp_segmentation,
                checksum_offload: config.checksum_offload,
            }),
        })
    }

    fn configure_rss(
        client: &mut VirtchnlClient<D::Bar>,
        caps: &IavfCapabilities,
        config: &PortConfig,
        vsi_id: u16,
        queues: u16,
    ) -> io::Result<Rss> {
        if !caps.supports_rss() {
            return Err(unsupported("PF does not support VF RSS configuration"));
        }
        let key = config
            .rss_key
            .clone()
            .unwrap_or_else(|| DEFAULT_RSS_KEY.to_vec());
        // Older X710 PFs advertising `VF_OFFLOAD_RSS_REG` without `RSS_PF`
        // leave `rss_key_size` / `rss_lut_size` zeroed in `virtchnl_vf_resource`;
        // fall back to Intel's 52 B key and 64-entry legacy LUT (matching DPDK).
        let expected_key_len = if caps.rss_key_size == 0 {
            DEFAULT_RSS_KEY_LEN
        } else {
            usize::from(caps.rss_key_size)
        };
        if key.len() != expected_key_len {
            return Err(invalid(format!(
                "RSS key is {} bytes but PF expects {expected_key_len}",
                key.len(),
            )));
        }
        let lut_len = if caps.rss_lut_size == 0 {
            LEGACY_RSS_LUT_LEN
        } else {
            usize::from(caps.rss_lut_size)
        };
        let reta: Vec<u16> = (0..lut_len)
            .map(|i| (i % usize::from(queues)) as u16)
            .collect();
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
        Ok(Rss {
            key,
            algorithm: RssAlgorithm::Toeplitz,
            ipv4_tcp: true,
            ipv4: true,
            ipv4_fragments: true,
            reta,
        })
    }

    /// Take ownership of queue `queue`'s engine (one-shot per queue).
    pub fn take_queue(&self, queue: u16) -> io::Result<QueueHandle<D>> {
        if queue >= self.inner.queues {
            return Err(invalid(format!(
                "queue {queue} out of range (port has {} queues)",
                self.inner.queues
            )));
        }
        let io = lock(&self.inner.queue_slots)[usize::from(queue)]
            .take()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("queue {queue} already taken"),
                )
            })?;
        Ok(QueueHandle {
            port: Arc::clone(&self.inner),
            queue,
            io: Some(io),
        })
    }

    /// The device backend.
    pub fn device(&self) -> &D {
        &self.inner.device
    }

    /// PF-assigned primary MAC address.
    pub fn mac(&self) -> [u8; 6] {
        self.inner.mac
    }

    /// Active IP MTU.
    pub fn mtu(&self) -> u16 {
        self.inner.mtu
    }

    /// Number of RX/TX queue pairs.
    pub fn queues(&self) -> u16 {
        self.inner.queues
    }

    /// PF-assigned VSI identifier.
    pub fn vsi_id(&self) -> u16 {
        self.inner.vsi_id
    }

    /// Active RX descriptor ID.
    pub fn rxdid(&self) -> u8 {
        self.inner.rxdid
    }

    /// Negotiated capabilities.
    pub fn capabilities(&self) -> &IavfCapabilities {
        &self.inner.caps
    }

    /// Whether hardware TSO is enabled on this port's queues.
    pub fn tcp_segmentation(&self) -> bool {
        self.inner.tcp_segmentation
    }

    /// Whether RX/TX checksum offload is enabled on this port's queues.
    pub fn checksum_offload(&self) -> bool {
        self.inner.checksum_offload
    }

    /// Current RSS state (`None` when RSS is disabled).
    pub fn rss(&self) -> Option<Rss> {
        lock(&self.inner.rss).clone()
    }

    /// Replace the RSS redirection table.
    pub fn set_rss_reta(&self, reta: &[u16]) -> io::Result<()> {
        let mut rss = lock(&self.inner.rss);
        let Some(state) = rss.as_mut() else {
            return Err(unsupported("RSS is not enabled on this port"));
        };
        if reta.len() != state.reta.len() {
            return Err(invalid(format!(
                "RETA must have {} entries (got {})",
                state.reta.len(),
                reta.len()
            )));
        }
        if let Some(bad) = reta.iter().find(|&&q| q >= self.inner.queues) {
            return Err(invalid(format!("RETA queue {bad} out of range")));
        }
        let lut: Vec<u8> = reta.iter().map(|&q| q as u8).collect();
        let caps = &self.inner.caps;
        self.inner.with_control(|ctl| {
            if caps.rss_pf || caps.rss_aq {
                ctl.config_rss_lut(self.inner.vsi_id, &lut)
            } else {
                let hena = hena_mask_for_ipv4(state.ipv4_tcp, state.ipv4, state.ipv4_fragments);
                ctl.configure_legacy_rss_regs(&state.key, &lut, hena)
            }
        })?;
        state.reta = reta.to_vec();
        Ok(())
    }

    /// Device clock descriptor of RX hardware timestamps (`None` unless PTP
    /// RX timestamps are active).
    pub fn clock(&self) -> Option<ClockDescriptor> {
        self.inner.clock
    }

    /// Read the live PHC (ns) through `VIRTCHNL_OP_1588_PTP_GET_TIME` and
    /// refresh the cache that extends 32-bit Flex RX timestamps.
    ///
    /// The 32-bit extension covers +/-2.1 s around the cached reading: call
    /// this at least once per second while RX timestamps are in use (as a
    /// `ClockCalibration` sampling loop does).
    pub fn read_clock(&self) -> io::Result<u64> {
        read_port_clock(&self.inner)
    }

    /// Port-wide counters: `rx_missed` from `VIRTCHNL_OP_GET_STATS`
    /// `rx_discards`, `rx_nombuf` summed over queues. Control plane only.
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        let stats = self
            .inner
            .with_control(|ctl| ctl.get_stats(self.inner.vsi_id))?;
        Ok(DeviceCounters {
            rx_nombuf: self.inner.rx_nombuf.load(Ordering::Relaxed),
            rx_missed: stats.rx_discards,
            tx_nombuf: 0,
        })
    }

    /// Drain asynchronous PF events (link changes, reset notifications).
    pub fn check_events(&self) -> io::Result<Vec<PfEvent>> {
        let res = self.inner.with_control(|ctl| ctl.poll_events());
        if let Ok(events) = &res
            && events.iter().any(|e| {
                matches!(
                    e,
                    PfEvent::ResetImpending { .. } | PfEvent::PfDriverClose { .. }
                )
            })
        {
            self.inner.reset.store(true, Ordering::Release);
        }
        let _ = self.inner.reset_detected();
        res
    }

    /// Whether a PF reset was observed (latched event, or `VFGEN_RSTAT`
    /// leaving `VFACTIVE`). One MMIO read, no lock.
    pub fn reset_detected(&self) -> bool {
        self.inner.reset_detected()
    }

    /// Steer IPv4 `(dst_ip, proto)` to `queue` (optional FDIR mark).
    pub fn flow_ipv4(
        &self,
        dst_ip: Ipv4Addr,
        proto: u8,
        queue: u16,
        mark_id: Option<u32>,
    ) -> io::Result<Flow<D>> {
        let spec = FdirRuleSpec::ipv4_dst_proto(dst_ip.octets(), proto, queue, mark_id);
        self.install_flow(&spec, queue)
    }

    /// Steer IPv4 TCP `(dst_ip, dst_port)` to `queue` (optional FDIR mark).
    pub fn flow_tcp_port(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        queue: u16,
        mark_id: Option<u32>,
    ) -> io::Result<Flow<D>> {
        let spec = FdirRuleSpec::ipv4_tcp_dst(dst_ip.octets(), dst_port, queue, mark_id);
        self.install_flow(&spec, queue)
    }

    /// Steer an exact IPv4 TCP 4-tuple to `queue` (optional FDIR mark).
    pub fn flow_tcp_4tuple(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        queue: u16,
        mark_id: Option<u32>,
    ) -> io::Result<Flow<D>> {
        let spec = FdirRuleSpec::ipv4_tcp_4tuple(
            src_ip.octets(),
            dst_ip.octets(),
            src_port,
            dst_port,
            queue,
            mark_id,
        );
        self.install_flow(&spec, queue)
    }

    fn install_flow(&self, spec: &FdirRuleSpec, queue: u16) -> io::Result<Flow<D>> {
        let flow_id = self.inner.add_flow(spec, queue)?;
        Ok(Flow {
            port: Arc::clone(&self.inner),
            flow_id,
        })
    }
}

fn read_port_clock<D: IavfDevice>(inner: &PortInner<D>) -> io::Result<u64> {
    if inner.clock.is_none() {
        return Err(unsupported("PTP RX timestamps are not active on this port"));
    }
    let now = inner.with_control(|ctl| ctl.get_phc_time())?;
    inner.phc_ns.store(now, Ordering::Release);
    Ok(now)
}

// ============================================================================
// Flow
// ============================================================================

/// RAII E810 Flow Director rule; deleted from the PF on drop.
pub struct Flow<D: IavfDevice = VfioPortDevice> {
    port: Arc<PortInner<D>>,
    flow_id: u32,
}

impl<D: IavfDevice> Flow<D> {
    /// PF-assigned FDIR flow identifier.
    pub fn flow_id(&self) -> u32 {
        self.flow_id
    }
}

impl<D: IavfDevice> fmt::Debug for Flow<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Flow")
            .field("flow_id", &self.flow_id)
            .finish()
    }
}

impl<D: IavfDevice> Drop for Flow<D> {
    fn drop(&mut self) {
        self.port.del_flow(self.flow_id);
    }
}

// ============================================================================
// QueueHandle / HostedQueue
// ============================================================================

/// A taken but not yet hosted queue; returns its engine to the port on drop.
pub struct QueueHandle<D: IavfDevice = VfioPortDevice> {
    port: Arc<PortInner<D>>,
    queue: u16,
    io: Option<Iavf<D::Bar>>,
}

impl<D: IavfDevice> fmt::Debug for QueueHandle<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueHandle")
            .field("queue", &self.queue)
            .finish()
    }
}

impl<D: IavfDevice> Drop for QueueHandle<D> {
    fn drop(&mut self) {
        if let Some(io) = self.io.take() {
            lock(&self.port.queue_slots)[usize::from(self.queue)] = Some(io);
        }
    }
}

impl<D: IavfDevice> QueueHandle<D> {
    #[inline]
    pub fn queue(&self) -> u16 {
        self.queue
    }

    /// Convert into a [`HostedQueue`] that implements [`PacketIo`].
    pub fn into_hosted(mut self) -> HostedQueue<D> {
        let io = self.io.take().expect("QueueHandle owns its engine");
        HostedQueue {
            io,
            port: Arc::clone(&self.port),
            queue: self.queue,
            flow_marks: Vec::new(),
        }
    }

    /// Alias of [`Self::into_hosted`] (parity with `ntcp-io-mlx5`).
    pub fn attach(self) -> io::Result<HostedQueue<D>> {
        Ok(self.into_hosted())
    }
}

/// One hosted RX/TX queue pair (`Send + PacketIo`).
///
/// Dropping it disables the hardware queue pair before its rings and DMA
/// pools are freed; the port tears down after its last queue and flow.
pub struct HostedQueue<D: IavfDevice = VfioPortDevice> {
    io: Iavf<D::Bar>,
    port: Arc<PortInner<D>>,
    queue: u16,
    flow_marks: Vec<u32>,
}

impl<D: IavfDevice> fmt::Debug for HostedQueue<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedQueue")
            .field("queue", &self.queue)
            .field("flow_marks", &self.flow_marks.len())
            .finish()
    }
}

impl<D: IavfDevice> HostedQueue<D> {
    #[inline]
    pub fn queue(&self) -> u16 {
        self.queue
    }

    #[inline]
    pub fn iavf(&self) -> &Iavf<D::Bar> {
        &self.io
    }

    #[inline]
    pub fn iavf_mut(&mut self) -> &mut Iavf<D::Bar> {
        &mut self.io
    }

    /// PF-assigned primary MAC address of the port.
    pub fn mac(&self) -> [u8; 6] {
        self.port.mac
    }

    /// Device clock descriptor of RX hardware timestamps.
    pub fn clock(&self) -> Option<ClockDescriptor> {
        self.port.clock
    }

    /// Read the live PHC and refresh the RX timestamp extension cache
    /// (control plane: takes the port's Admin Queue lock).
    pub fn read_clock(&self) -> io::Result<u64> {
        read_port_clock(&self.port)
    }

    /// Whether the port observed a PF reset (one MMIO read, no lock).
    pub fn reset_detected(&self) -> bool {
        self.port.reset_detected()
    }

    /// Queue-local counters (no lock or Admin Queue command).
    pub fn device_counters(&self) -> io::Result<DeviceCounters> {
        self.io.device_counters()
    }

    pub fn tx_queue_stats(&self) -> &TxQueueStats {
        self.io.tx_queue_stats()
    }

    pub fn rx_queue_stats(&self) -> &RxQueueStats {
        self.io.rx_queue_stats()
    }

    pub fn set_in_place_tx(&mut self, enabled: bool) {
        self.io.set_in_place_tx(enabled);
    }

    /// Number of FDIR flow marks installed through this queue.
    pub fn fast_path_flow_marks_len(&self) -> usize {
        self.flow_marks.len()
    }
}

impl<D: IavfDevice> Drop for HostedQueue<D> {
    fn drop(&mut self) {
        for flow_id in self.flow_marks.drain(..) {
            self.port.del_flow(flow_id);
        }
        // Stop the hardware queue pair before `self.io` frees its rings/slabs.
        self.port.disable_queue_pair(self.queue);
    }
}

impl<D: IavfDevice> PacketIo for HostedQueue<D> {
    #[inline]
    fn layer(&self) -> PacketLayer {
        self.io.layer()
    }
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> {
        self.io.reclaim_transmit(budget)
    }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        self.io.flush_transmit()
    }
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        self.io.local_ip_mtu()
    }
    fn max_packet_len(&self) -> Option<usize> {
        self.io.max_packet_len()
    }
    #[cfg(feature = "rx-poll-window")]
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.io.take_rx_poll_window()
    }
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        self.io.device_counters()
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
    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        self.io.timestamp_capabilities()
    }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        self.io.receive_with_metadata(out)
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
        if !(1..=0x00FF_FFFF).contains(&mark)
            || self.io.rx_ring().rx_profile() == RxDescProfile::FlexNic
        {
            return None;
        }
        let spec = FdirRuleSpec::ipv4_tcp_4tuple(
            remote_ip.octets(),
            local_ip.octets(),
            remote_port,
            local_port,
            self.queue,
            Some(mark),
        );
        let flow_id = self.port.add_flow(&spec, self.queue).ok()?;
        self.flow_marks.push(flow_id);
        Some(u64::from(flow_id) + 1)
    }
    fn remove_fast_path_flow_mark(&mut self, handle: u64) {
        let Some(flow_id) = handle.checked_sub(1).and_then(|id| u32::try_from(id).ok()) else {
            return;
        };
        if let Some(pos) = self.flow_marks.iter().position(|&id| id == flow_id) {
            self.flow_marks.swap_remove(pos);
            self.port.del_flow(flow_id);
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
    fn queue_mask_and_clock_identity() {
        assert_eq!(queue_mask(1), 0x1);
        assert_eq!(queue_mask(16), 0xFFFF);
        assert_eq!(queue_mask(32), u32::MAX);
        assert_ne!(fnv1a("0000:af:01.0"), fnv1a("0000:af:01.1"));
        assert_eq!(fnv1a("0000:af:01.0"), fnv1a("0000:af:01.0"));
    }

    #[test]
    fn bar_reset_observation_follows_vfgen_rstat() {
        let bar = crate::regs::MockBar::new_active();
        assert!(!bar_reset_observed(&bar, true));
        bar.set_vfr_state(VfrState::InProgress);
        assert!(bar_reset_observed(&bar, true));
        bar.set_vfr_state(VfrState::Dead);
        assert!(bar_reset_observed(&bar, false));
        bar.set_vfr_state(VfrState::Completed);
        assert!(bar_reset_observed(&bar, true));
        assert!(!bar_reset_observed(&bar, false));
    }
}
