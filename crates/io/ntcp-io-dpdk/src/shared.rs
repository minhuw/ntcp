use super::*;
use crate::host::dpdk_error;
use ntcp_io::{OwnedPacket, Payload, StablePayloadStorage, ZeroCopyCapabilities};

#[repr(C)]
struct SharedSegment {
    address: *const u8,
    iova: u64,
    length: u16,
    lease: *mut c_void,
}
unsafe extern "C" {
    fn ntcp_dpdk_reclaim(port: u16, queue: u16, budget: u32) -> i32;
    fn ntcp_dpdk_reclaim_later_burst(port: u16, queue: u16) -> i32;
    fn ntcp_dpdk_payload_alloc(length: usize, iova: *mut u64) -> *mut u8;
    fn ntcp_dpdk_payload_free(address: *mut u8);
    fn ntcp_dpdk_shared_check(
        port: u16,
        queue: u16,
        pool: *mut c_void,
        later_burst: i32,
        limit: *mut u16,
        stage: *mut i32,
    ) -> i32;
    fn ntcp_dpdk_shared_transmit(
        port: u16,
        queue: u16,
        stage: *mut TxStage,
        pool: *mut c_void,
        header: *const u8,
        header_length: u16,
        segments: *const SharedSegment,
        count: u16,
        release: unsafe extern "C" fn(*mut c_void),
        out: *mut c_void,
    ) -> i32;
}

/// Mutable EAL-allocated memory, frozen into immutable Payload before sending.
/// The unsafe constructor binds its lifetime to the host's EAL/DMA lifetime.
pub struct DpdkBuffer {
    address: NonNull<u8>,
    length: usize,
    pub(super) iova: u64,
}
impl DpdkBuffer {
    /// # Safety
    /// EAL and its DMA mappings must remain live until this buffer and every
    /// Payload/backend reference derived from it have been released. The host
    /// must map EAL memory for the selected port before using it for DMA.
    pub unsafe fn allocate(length: usize) -> io::Result<Self> {
        let mut iova = 0;
        // SAFETY: caller guarantees EAL lifetime; shim validates a contiguous IOVA span.
        let address = NonNull::new(unsafe { ntcp_dpdk_payload_alloc(length, &mut iova) })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "DPDK payload allocation/mapping failed",
                )
            })?;
        Ok(Self {
            address,
            length,
            iova,
        })
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: exclusive ownership before freeze; allocation is length bytes.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.length) }
    }
    pub fn freeze(self) -> Payload {
        Payload::new(self)
    }
}
impl AsRef<[u8]> for DpdkBuffer {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: allocation remains live, and shared references allow no mutation.
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.length) }
    }
}
// SAFETY: EAL malloc/free are thread-safe; immutable bytes and mappings stay live
// through ownership. The unsafe constructor requires the host to retain EAL.
unsafe impl Send for DpdkBuffer {}
// SAFETY: the only mutable slice requires exclusive ownership before freezing.
unsafe impl Sync for DpdkBuffer {}
// SAFETY: moving this wrapper never moves its allocation. Payload hides all
// mutation and the allocation/mapping is freed only when the last owner drops.
unsafe impl StablePayloadStorage for DpdkBuffer {}
impl Drop for DpdkBuffer {
    fn drop(&mut self) {
        // SAFETY: original EAL allocation, uniquely owned at final destruction.
        unsafe { ntcp_dpdk_payload_free(self.address.as_ptr()) };
    }
}
/// How a TX queue gives external buffers back while it sends nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxRelease {
    /// rte_eth_tx_done_cleanup frees what the device has sent.
    Cleanup,
    /// Sent mbufs are freed on a later burst; a completion poll frees only
    /// those whose CQE has landed (e.g., mlx5 requests a CQE every 32 elts),
    /// so up to 31 descriptors of external buffers can stay held while TX is idle.
    LaterBurst,
}

// The TxRelease of the ethdev driver (rte_eth_dev_info driver_name) known
// to differ from the one ntcp_dpdk_shared_check probes for, or None: the
// mlx5 PMD, under its PCI and auxiliary (SF) bus drivers' names (see
// segmentation::psh_on_last_segment). In DPDK 26.03 it has no
// tx_done_cleanup, but its tx_descriptor_status runs the completion
// handler before it reads the ring (drivers/net/mlx5/mlx5_tx.c:270-279),
// and that frees only what a CQE reported: a CQE is requested once 32 elts
// were posted since the last request (mlx5_tx.h:718-747, MLX5_TX_COMP_THRESH
// in mlx5_defs.h:23), so up to 31 descriptors stay held while TX is idle.
// Nothing is inferred from a missing op: a tx_done_cleanup that only ran
// the handler would leave the same 31, so mlx5 stays LaterBurst until one
// also forces a CQE.
pub(crate) fn tx_release(driver: &str) -> Option<TxRelease> {
    matches!(driver, "mlx5_pci" | "mlx5_auxiliary").then_some(TxRelease::LaterBurst)
}

// The error of ntcp_dpdk_shared_check failing with `result` at `stage`
// (shim.c's NTCP_SHARED_*), the segment limit it read for stage 10.
fn shared_check_error(stage: i32, result: i32, limit: u16) -> io::Error {
    if stage == 10 {
        return dpdk_error(
            &format!("tx segment limit {limit} is below 3 (header, payload and pad)"),
            result,
        );
    }
    let context = match stage {
        1 => "rte_eth_dev_info_get",
        2 => "tx queue exceeds the device's queue count",
        3 => "rte_eth_dev_conf_get",
        4 => "rte_eth_tx_queue_info_get",
        5 => "device lacks RTE_ETH_TX_OFFLOAD_MULTI_SEGS",
        6 => "tx queue does not enable RTE_ETH_TX_OFFLOAD_MULTI_SEGS",
        7 => "device reports no tx segment or descriptor limit",
        8 => "tx queue enables RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE",
        9 => "pool data room leaves under 134 octets past headroom",
        11 => "rte_eth_tx_done_cleanup",
        12 => "rte_eth_tx_descriptor_status",
        _ => unreachable!("ntcp_dpdk_shared_check stage {stage}"),
    };
    dpdk_error(context, result)
}

pub(super) unsafe extern "C" fn release(lease: *mut c_void) {
    // SAFETY: shim takes each Box exactly once, either on failure or mbuf reclaim.
    // Payload release callbacks are required not to panic across this boundary.
    drop(unsafe { Box::from_raw(lease.cast::<Payload>()) });
}
impl Dpdk {
    /// Validate enabled multi-segment TX, descriptor limits and idle reclaim.
    /// This may reclaim already completed packets. The host keeps port/queue
    /// configuration unchanged; no offload is enabled here. The error names
    /// the check that failed, with its errno. Where the driver frees sent
    /// mbufs on a later burst (mlx5), both chunks and payload leases go by
    /// reference, though external buffers on an idle queue can wait for the
    /// next CQE threshold or port teardown to release.
    pub fn enable_zero_copy(&mut self) -> io::Result<()> {
        // SAFETY: EAL is live and the port valid, as from_borrowed requires.
        let driver =
            unsafe { driver_name(self.port) }.map_err(|r| dpdk_error("rte_eth_dev_info_get", r))?;
        self.enable_shared(&driver, tx_release(&driver))
    }
    // enable_zero_copy for `driver`, whose release `known` is, or None for
    // ntcp_dpdk_shared_check's tx_done_cleanup probe.
    fn enable_shared(&mut self, _driver: &str, known: Option<TxRelease>) -> io::Result<()> {
        let release = known.unwrap_or(TxRelease::Cleanup);
        let (mut limit, mut stage) = (0, 0);
        // SAFETY: borrowed objects remain live and outputs are writable.
        let result = unsafe {
            ntcp_dpdk_shared_check(
                self.port,
                self.tx_queue,
                self.pool.as_ptr(),
                i32::from(release == TxRelease::LaterBurst),
                &mut limit,
                &mut stage,
            )
        };
        if result < 0 {
            return Err(shared_check_error(stage, result, limit));
        }
        // Require at least 3 descriptors: 1 header + 1 payload + 1 Ethernet pad
        // (mirrors ntcp_dpdk_shared_check in shim.c).
        if limit < 3 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.shared_limit = Some(limit);
        self.tx_release = release;
        self.lease_zero_copy = None;
        Ok(())
    }
    /// Error explaining why payload leases (`transmit_zero_copy`,
    /// `TxPart::Shared`) fall back to copying although zero-copy TX is on, if
    /// a backend disables zero-copy leases. Currently `None` whenever
    /// zero-copy TX is enabled (including `LaterBurst` drivers such as mlx5,
    /// where leases go by reference and release on the next CQE or teardown)
    /// and while zero-copy TX is off.
    pub fn lease_zero_copy_error(&self) -> Option<&io::Error> {
        self.lease_zero_copy.as_ref()
    }
    pub(super) fn reclaim_shared(&mut self, budget: usize) -> io::Result<usize> {
        // Reclaim is for external buffers an idle queue would hold until its
        // ring wraps. Copied mbufs the PMD frees as it reuses their
        // descriptors, within the pool's reserve for the ring
        // (PortConfig::mbufs_per_queue).
        if budget == 0 || self.shared_limit.is_none() || self.tx_out() == 0 {
            return Ok(0);
        }
        // SAFETY: exclusive live borrowed queue. Never pass DPDK's zero/unlimited
        // sentinel. The owner budgets this service alongside RX and timestamps.
        let result = unsafe {
            match self.tx_release {
                TxRelease::Cleanup => {
                    let polls = &mut self.tx_stage.stats.cleanup_polls;
                    *polls = polls.wrapping_add(1);
                    ntcp_dpdk_reclaim(
                        self.port,
                        self.tx_queue,
                        budget.min(u32::MAX as usize) as u32,
                    )
                }
                TxRelease::LaterBurst => {
                    let before = self.tx_out();
                    let polls = &mut self.tx_stage.stats.descriptor_status_polls;
                    *polls = polls.wrapping_add(1);
                    let res = ntcp_dpdk_reclaim_later_burst(self.port, self.tx_queue);
                    if res < 0 {
                        res
                    } else {
                        let freed = before.saturating_sub(self.tx_out());
                        freed.min(i32::MAX as u64) as i32
                    }
                }
            }
        };
        if result < 0 {
            Err(io::Error::from_raw_os_error(-result))
        } else {
            Ok(result as usize)
        }
    }
    pub(super) fn shared_capabilities(&self) -> Option<ZeroCopyCapabilities> {
        self.shared_limit.and_then(|limit| {
            // Reserve one descriptor for headers and one for Ethernet padding;
            // at least one payload segment must remain (matches
            // ntcp_dpdk_shared_check's `limit >= 3` requirement).
            let max_payload_segments = usize::from(limit).checked_sub(2)?;
            (max_payload_segments > 0).then_some(ZeroCopyCapabilities {
                max_payload_segments,
                max_packet_len: MAX_PACKET_LEN,
            })
        })
    }
    pub(super) fn supports_shared(&self, payload: &Payload) -> bool {
        self.shared_capabilities().is_some()
            && payload.storage::<DpdkBuffer>().is_some()
            && !payload.is_empty()
    }
    pub(super) fn submit_shared(&mut self, packet: &OwnedPacket) -> io::Result<TxOutcome> {
        let caps = self
            .shared_capabilities()
            .ok_or(io::ErrorKind::Unsupported)?;
        let length = packet.checked_len().ok_or(io::ErrorKind::InvalidInput)?;
        if packet.payload.is_empty()
            || packet.payload.len() > caps.max_payload_segments
            || packet.header.is_empty()
            || packet.header.len() > u16::MAX as usize
            || length > caps.max_packet_len
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if packet.payload.iter().any(|p| !self.supports_shared(p)) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // Allocate descriptors before transferring any lease to C.
        let mut segments = Vec::new();
        segments
            .try_reserve_exact(packet.payload.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        for payload in &packet.payload {
            let storage = payload.storage::<DpdkBuffer>().unwrap();
            segments.push(SharedSegment {
                address: payload.as_slice().as_ptr(),
                iova: storage.iova + payload.offset() as u64,
                length: payload
                    .len()
                    .try_into()
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                lease: std::ptr::null_mut(),
            });
        }
        for (segment, payload) in segments.iter_mut().zip(&packet.payload) {
            segment.lease = Box::into_raw(Box::new(payload.clone())).cast();
        }
        // SAFETY: descriptors reference immutable registered allocations; C takes
        // every lease, on all paths. Header is copied, payload bytes are not.
        let result = unsafe {
            ntcp_dpdk_shared_transmit(
                self.port,
                self.tx_queue,
                &mut self.tx_stage,
                self.pool.as_ptr(),
                packet.header.as_ptr(),
                packet.header.len() as u16,
                segments.as_ptr(),
                segments.len() as u16,
                release,
                self.tx_out.as_ptr().cast(),
            )
        };
        match result {
            0 => Ok(TxOutcome::WouldBlock),
            1 => Ok(TxOutcome::Submitted),
            NOMBUF => Ok(self.pool_empty()),
            error => Err(io::Error::from_raw_os_error(-error)),
        }
    }
}

#[cfg(all(test, feature = "test-pmd"))]
pub(super) fn ring_test(io: &mut Dpdk) {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    unsafe extern "C" {
        fn ntcp_test_check_shared(
            first: *const u8,
            first_len: u32,
            second: *const u8,
            second_len: u32,
            header_length: u32,
            total_length: u32,
        );
        fn ntcp_test_available() -> u32;
        fn ntcp_test_hold(leave: u32);
        fn ntcp_test_release();
    }
    // The ring PMD has no txq_info_get (rte_eth_ring.c's ops).
    let error = io.enable_zero_copy().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert_eq!(
        error.to_string(),
        format!(
            "rte_eth_tx_queue_info_get: {}",
            io::Error::from_raw_os_error(95)
        )
    );
    assert!(io.zero_copy_capabilities().is_none());
    // Forced LaterBurst fails closed as well: here before its stage, which
    // the PMD's missing tx_descriptor_status (the ethdev dummy) fails.
    let error = io
        .enable_shared("net_ring", Some(TxRelease::LaterBurst))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "rte_eth_tx_queue_info_get: {}",
            io::Error::from_raw_os_error(95)
        )
    );
    assert_eq!(
        unsafe { ntcp_dpdk_reclaim_later_burst(io.port, io.tx_queue) },
        -95
    );
    assert!(io.shared_limit.is_none());
    assert_eq!(io.tx_release, TxRelease::Cleanup);
    assert!(io.lease_zero_copy_error().is_none());
    // Limits below 3 (1 header + 1 payload + 1 Ethernet pad) must never
    // underflow and must report zero-copy unavailable.
    for limit in [0u16, 1, 2] {
        io.shared_limit = Some(limit);
        assert_eq!(io.zero_copy_capabilities(), None);
    }
    io.shared_limit = Some(3);
    assert_eq!(
        io.zero_copy_capabilities(),
        Some(ZeroCopyCapabilities {
            max_payload_segments: 1,
            max_packet_len: MAX_PACKET_LEN,
        })
    );
    // Inject descriptor geometry only in this private test, as for TSO tests.
    // Public opt-in continues to require actual PMD configuration evidence.
    io.shared_limit = Some(8);
    let before = io.tx_queue_stats().clone();
    assert_eq!(io.reclaim_transmit(0).unwrap(), 0);
    // Nothing sent by reference: reclaim stays out of the PMD, whose
    // missing tx_done_cleanup (the ethdev dummy) would fail it.
    assert_eq!(io.tx_out(), 0);
    assert_eq!(io.reclaim_transmit(1).unwrap(), 0);
    assert_eq!(io.tx_queue_stats(), &before);
    let mut storage = unsafe { DpdkBuffer::allocate(4096) }.unwrap();
    storage.as_mut_slice().fill(0x53);
    let original = storage.as_ref().as_ptr();
    let base = storage.freeze();
    let count = Arc::new(AtomicUsize::new(0));
    for (start, end) in [(1, 14), (97, 397)] {
        let state = count.clone();
        let lease = base.slice(start..end).unwrap().with_release(move || {
            state.fetch_add(1, Ordering::SeqCst);
        });
        let packet = OwnedPacket {
            header: vec![0x42; 34],
            payload: vec![lease],
        };
        assert!(io.zero_copy_payload_supported(&packet.payload[0]));
        assert!(!io.zero_copy_payload_supported(&Payload::from_vec(vec![1])));
        for leave in [0, 1] {
            let before = io.device_counters().unwrap().tx_nombuf;
            unsafe { ntcp_test_hold(leave) };
            assert_eq!(
                io.transmit_zero_copy(&packet).unwrap(),
                TxOutcome::WouldBlock
            );
            assert_eq!(unsafe { ntcp_test_available() }, leave);
            assert_eq!(io.device_counters().unwrap().tx_nombuf, before + 1);
            unsafe { ntcp_test_release() };
        }
        // A lease freed on failure is not out.
        assert_eq!(io.tx_out(), 0);
        let before = io.device_counters().unwrap().tx_nombuf;
        let frames = unsafe {
            super::scheduling_tests::fill_ring(io, |io| io.transmit_zero_copy(&packet).unwrap())
        };
        assert_eq!(io.device_counters().unwrap().tx_nombuf, before); // The ring was full.
        // One per lease mbuf, staged or in the ring: reclaim reaches the PMD.
        assert_eq!(io.tx_out(), frames as u64);
        let mut expected = io.tx_queue_stats().clone();
        assert_eq!(io.reclaim_transmit(0).unwrap(), 0);
        assert_eq!(
            io.reclaim_transmit(1).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        expected.cleanup_polls += 1;
        assert_eq!(io.tx_queue_stats(), &expected);
        let prior = count.load(Ordering::SeqCst);
        drop(packet); // all remaining per-send leases now belong to real mbufs.
        unsafe {
            super::scheduling_tests::drain_ring(io, frames, |i| {
                assert_eq!(count.load(Ordering::SeqCst), prior);
                ntcp_test_check_shared(
                    original.add(start),
                    (end - start) as u32,
                    std::ptr::null(),
                    0,
                    34,
                    (34 + end - start) as u32,
                );
                assert_eq!(
                    count.load(Ordering::SeqCst),
                    prior + usize::from(i == frames - 1)
                );
            })
        };
        assert_eq!(io.tx_out(), 0);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);
        assert_eq!(io.reclaim_transmit(1).unwrap(), 0);
    }
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(base.as_slice().as_ptr(), original);
    let state = count.clone();
    let lease = base.clone().with_release(move || {
        state.fetch_add(1, Ordering::SeqCst);
    });
    let packet = OwnedPacket {
        header: vec![0x42; 34],
        payload: vec![lease.slice(3..16).unwrap(), lease.slice(100..107).unwrap()],
    };
    assert_eq!(
        io.transmit_zero_copy(&packet).unwrap(),
        TxOutcome::Submitted
    );
    assert_eq!(io.tx_out(), 2); // One per lease mbuf.
    drop(packet);
    drop(lease);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    io.flush_transmit().unwrap();
    unsafe { ntcp_test_check_shared(original.add(3), 13, original.add(100), 7, 34, 54) };
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert_eq!(io.tx_out(), 0);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);
    // LaterBurst (mlx5) supports zero-copy DpdkBuffer leases directly:
    // reclaim is skipped when nothing is out, capabilities stay active, and
    // zero-copy leases attach by reference and release cleanly on completion.
    io.tx_release = TxRelease::LaterBurst;
    assert_eq!(io.reclaim_transmit(0).unwrap(), 0);
    assert_eq!(io.reclaim_transmit(1).unwrap(), 0);
    assert_eq!(
        io.zero_copy_capabilities(),
        Some(ZeroCopyCapabilities {
            max_payload_segments: 6,
            max_packet_len: MAX_PACKET_LEN,
        })
    );
    let lb_released = Arc::new(AtomicUsize::new(0));
    let lb_state = lb_released.clone();
    let lb_lease = base.slice(0..64).unwrap().with_release(move || {
        lb_state.fetch_add(1, Ordering::SeqCst);
    });
    let packet = OwnedPacket {
        header: vec![0x42; 34],
        payload: vec![lb_lease],
    };
    assert!(io.zero_copy_payload_supported(&packet.payload[0]));
    assert_eq!(
        io.transmit_zero_copy(&packet).unwrap(),
        TxOutcome::Submitted
    );
    assert_eq!(io.tx_out(), 1);
    drop(packet);
    assert_eq!(lb_released.load(Ordering::SeqCst), 0);
    io.flush_transmit().unwrap();
    unsafe { ntcp_test_check_shared(original, 64, std::ptr::null(), 0, 34, 98) };
    assert_eq!(lb_released.load(Ordering::SeqCst), 1);
    assert_eq!(io.tx_out(), 0);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);

    // Multi-segment `transmit_packet` under `TxRelease::LaterBurst`:
    // verifies zero-copy `TxPart::Shared` slices (> tx_copybreak), pool-empty /
    // ring-full `WouldBlock` rollback releasing all leases cleanly, and orphan
    // `ntcp_tx_out` freeing safely when leases complete AFTER adapter drop.
    let mut big = unsafe { DpdkBuffer::allocate(2048) }.unwrap();
    big.as_mut_slice().fill(0x7a);
    let big_ptr = big.as_ref().as_ptr();
    let big_base = big.freeze();
    let multi_released = Arc::new(AtomicUsize::new(0));
    let mr = multi_released.clone();
    let big_lease = big_base.with_release(move || {
        mr.fetch_add(1, Ordering::SeqCst);
    });
    let hdr = [0x42u8; 54];
    let parts = [
        TxPart::Shared(PayloadSlice::new(&big_lease, 0..1024).unwrap()),
        TxPart::Shared(PayloadSlice::new(&big_lease, 1024..2048).unwrap()),
    ];
    let tx_pkt = TxPacket {
        header: &hdr,
        payload: &parts,
    };
    // Pool-empty rollback under LaterBurst releases both leases immediately.
    unsafe { ntcp_test_hold(1) };
    let ext_before = io.tx_external();
    assert_eq!(
        io.transmit_packet(&tx_pkt, TransmitRequest::default()).unwrap(),
        TxOutcome::WouldBlock
    );
    assert_eq!(io.tx_external(), ext_before);
    assert_eq!(io.tx_out(), 0);
    assert_eq!(unsafe { ntcp_test_available() }, 1);
    unsafe { ntcp_test_release() };
    // Ring-full WouldBlock rollback under LaterBurst releases all unsubmitted leases.
    let frames = unsafe {
        super::scheduling_tests::fill_ring(io, |io| {
            io.transmit_packet(&tx_pkt, TransmitRequest::default()).unwrap()
        })
    };
    assert_eq!(io.tx_external(), ext_before + frames as u64);
    assert_eq!(io.tx_out(), (frames * 2) as u64);
    drop(big_lease);
    assert_eq!(multi_released.load(Ordering::SeqCst), 0);
    unsafe {
        super::scheduling_tests::drain_ring(io, frames, |i| {
            ntcp_test_check_shared(big_ptr, 1024, big_ptr.add(1024), 1024, 54, 54 + 2048);
            assert_eq!(
                multi_released.load(Ordering::SeqCst),
                usize::from(i == frames - 1)
            );
        });
    }
    assert_eq!(io.tx_out(), 0);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);

    // Simulate mlx5 `<32`-elt idle tail released at port teardown AFTER adapter
    // leaves: `ntcp_dpdk_tx_out_leave` runs while `tx_out > 0`, then draining
    // the ring runs `external_free` -> `tx_out_put` -> frees `ntcp_tx_out`.
    let orphan_released = Arc::new(AtomicUsize::new(0));
    let or = orphan_released.clone();
    let mut tail_buf = unsafe { DpdkBuffer::allocate(1024) }.unwrap();
    tail_buf.as_mut_slice().fill(0x33);
    let tail_ptr = tail_buf.as_ref().as_ptr();
    let tail_lease = tail_buf.freeze().with_release(move || {
        or.fetch_add(1, Ordering::SeqCst);
    });
    let mut temp_io = unsafe { Dpdk::from_borrowed(io.port, io.rx_queue, io.tx_queue, io.pool.as_ptr()) }.unwrap();
    temp_io.shared_limit = Some(8);
    temp_io.tx_release = TxRelease::LaterBurst;
    let tail_parts = [TxPart::Shared(PayloadSlice::new(&tail_lease, 0..1024).unwrap())];
    assert_eq!(
        temp_io
            .transmit_packet(
                &TxPacket {
                    header: &hdr,
                    payload: &tail_parts,
                },
                TransmitRequest::default(),
            )
            .unwrap(),
        TxOutcome::Submitted
    );
    assert_eq!(temp_io.tx_out(), 1);
    drop(tail_lease);
    // Drop adapter BEFORE the ring drains (leaves 1 mbuf in TX ring, exactly
    // like mlx5 `<32` idle tail before `rte_eth_dev_stop`).
    drop(temp_io);
    assert_eq!(orphan_released.load(Ordering::SeqCst), 0);
    unsafe { ntcp_test_check_shared(tail_ptr, 1024, std::ptr::null(), 0, 54, 54 + 1024) };
    assert_eq!(orphan_released.load(Ordering::SeqCst), 1);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);

    io.tx_release = TxRelease::Cleanup;
    io.shared_limit = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mlx5_completes_on_a_later_burst() {
        for name in ["mlx5_pci", "mlx5_auxiliary"] {
            assert_eq!(tx_release(name), Some(TxRelease::LaterBurst), "{name}");
        }
        // The others are probed for tx_done_cleanup (TxRelease::Cleanup).
        for name in [
            "net_ring",
            "net_null",
            "net_memif",
            "net_tap",
            "net_virtio",
            "net_mlx5",
            "mlx5",
            "mlx5_pci ",
            "MLX5_PCI",
            "mlx4_pci",
            "",
        ] {
            assert_eq!(tx_release(name), None, "{name}");
        }
    }

    #[test]
    fn shared_check_error_names_the_check() {
        let (enotsup, einval) = (-95, -22);
        let expected = [
            (1, "rte_eth_dev_info_get"),
            (2, "tx queue exceeds the device's queue count"),
            (3, "rte_eth_dev_conf_get"),
            (4, "rte_eth_tx_queue_info_get"),
            (5, "device lacks RTE_ETH_TX_OFFLOAD_MULTI_SEGS"),
            (6, "tx queue does not enable RTE_ETH_TX_OFFLOAD_MULTI_SEGS"),
            (7, "device reports no tx segment or descriptor limit"),
            (8, "tx queue enables RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE"),
            (9, "pool data room leaves under 134 octets past headroom"),
            (
                10,
                "tx segment limit 2 is below 3 (header, payload and pad)",
            ),
            (11, "rte_eth_tx_done_cleanup"),
            (12, "rte_eth_tx_descriptor_status"),
        ];
        let unsupported = io::Error::from_raw_os_error(95);
        for (stage, context) in expected {
            let error = shared_check_error(stage, enotsup, 2);
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{stage}");
            assert_eq!(error.to_string(), format!("{context}: {unsupported}"));
        }
        // The errno is kept, also where it is not ENOTSUP.
        let error = shared_check_error(2, einval, 0);
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            format!(
                "tx queue exceeds the device's queue count: {}",
                io::Error::from_raw_os_error(22)
            )
        );
    }
}
