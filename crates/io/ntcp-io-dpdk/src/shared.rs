use super::*;
use crate::host::dpdk_error;
use ntcp_io::{OwnedPacket, Payload, StablePayloadStorage, ZeroCopyCapabilities};

unsafe extern "C" {
    fn ntcp_dpdk_reclaim(port: u16, queue: u16, budget: u32) -> i32;
    fn ntcp_dpdk_reclaim_later_burst(port: u16, queue: u16) -> i32;
    fn ntcp_dpdk_payload_alloc(length: usize, iova: *mut u64) -> *mut u8;
    fn ntcp_dpdk_payload_free(address: *mut u8);
    fn ntcp_dpdk_shared_check(port: u16, queue: u16, pool: *mut c_void, later_burst: i32, limit: *mut u16, stage: *mut i32) -> i32;
}

/// Mutable EAL-allocated memory, frozen into immutable [`Payload`] before sending.
pub struct DpdkBuffer { address: NonNull<u8>, length: usize, pub(super) iova: u64 }

impl DpdkBuffer {
    pub unsafe fn allocate(length: usize) -> io::Result<Self> {
        let mut iova = 0;
        let address = NonNull::new(unsafe { ntcp_dpdk_payload_alloc(length, &mut iova) })
            .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "DPDK payload allocation/mapping failed"))?;
        Ok(Self { address, length, iova })
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] { unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.length) } }
    pub fn freeze(self) -> Payload { Payload::new(self) }
}
impl AsRef<[u8]> for DpdkBuffer {
    fn as_ref(&self) -> &[u8] { unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.length) } }
}
unsafe impl Send for DpdkBuffer {}
unsafe impl Sync for DpdkBuffer {}
unsafe impl StablePayloadStorage for DpdkBuffer {}
impl Drop for DpdkBuffer { fn drop(&mut self) { unsafe { ntcp_dpdk_payload_free(self.address.as_ptr()) }; } }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxRelease { Cleanup, LaterBurst }

pub(crate) fn tx_release(driver: &str) -> Option<TxRelease> {
    matches!(driver, "mlx5_pci" | "mlx5_auxiliary").then_some(TxRelease::LaterBurst)
}

fn shared_check_error(stage: i32, result: i32, limit: u16) -> io::Error {
    if stage == 10 {
        return dpdk_error(&format!("tx segment limit {limit} is below 3 (header, payload and pad)"), result);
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
    drop(unsafe { Box::from_raw(lease.cast::<Payload>()) });
}

impl Dpdk {
    pub fn enable_zero_copy(&mut self) -> io::Result<()> {
        let driver = unsafe { driver_name(self.port) }.map_err(|r| dpdk_error("rte_eth_dev_info_get", r))?;
        self.enable_shared(&driver, tx_release(&driver))
    }

    fn enable_shared(&mut self, _driver: &str, known: Option<TxRelease>) -> io::Result<()> {
        let release = known.unwrap_or(TxRelease::Cleanup);
        let (mut limit, mut stage) = (0, 0);
        let res = unsafe {
            ntcp_dpdk_shared_check(self.port, self.tx_queue, self.pool.as_ptr(), i32::from(release == TxRelease::LaterBurst), &mut limit, &mut stage)
        };
        if res < 0 { return Err(shared_check_error(stage, res, limit)); }
        if limit < 3 { return Err(io::ErrorKind::Unsupported.into()); }
        (self.shared_limit, self.tx_release, self.lease_zero_copy) = (Some(limit), release, None);
        Ok(())
    }

    pub fn lease_zero_copy_error(&self) -> Option<&io::Error> { self.lease_zero_copy.as_ref() }

    pub(super) fn reclaim_shared(&mut self, budget: usize) -> io::Result<usize> {
        if budget == 0 || self.shared_limit.is_none() || self.tx_out() == 0 { return Ok(0); }
        let res = unsafe {
            match self.tx_release {
                TxRelease::Cleanup => {
                    self.tx_stage.stats.cleanup_polls = self.tx_stage.stats.cleanup_polls.wrapping_add(1);
                    ntcp_dpdk_reclaim(self.port, self.tx_queue, budget.min(u32::MAX as usize) as u32)
                }
                TxRelease::LaterBurst => {
                    let before = self.tx_out();
                    self.tx_stage.stats.descriptor_status_polls = self.tx_stage.stats.descriptor_status_polls.wrapping_add(1);
                    let r = ntcp_dpdk_reclaim_later_burst(self.port, self.tx_queue);
                    if r < 0 { r } else { before.saturating_sub(self.tx_out()).min(i32::MAX as u64) as i32 }
                }
            }
        };
        if res < 0 { Err(io::Error::from_raw_os_error(-res)) } else { Ok(res as usize) }
    }

    pub(super) fn shared_capabilities(&self) -> Option<ZeroCopyCapabilities> {
        self.shared_limit.and_then(|limit| {
            let max_payload_segments = usize::from(limit).checked_sub(2)?;
            (max_payload_segments > 0).then_some(ZeroCopyCapabilities { max_payload_segments, max_packet_len: MAX_PACKET_LEN })
        })
    }

    pub(super) fn supports_shared(&self, payload: &Payload) -> bool {
        self.shared_capabilities().is_some() && payload.storage::<DpdkBuffer>().is_some() && !payload.is_empty()
    }

    pub(super) fn submit_shared(&mut self, packet: &OwnedPacket) -> io::Result<TxOutcome> {
        let caps = self.shared_capabilities().ok_or(io::ErrorKind::Unsupported)?;
        let length = packet.checked_len().ok_or(io::ErrorKind::InvalidInput)?;
        if packet.payload.is_empty() || packet.payload.len() > caps.max_payload_segments
            || packet.header.is_empty() || packet.header.len() > u16::MAX as usize || length > caps.max_packet_len
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if packet.payload.iter().any(|p| !self.supports_shared(p)) { return Err(io::ErrorKind::Unsupported.into()); }
        let mut parts = Vec::new();
        parts.try_reserve_exact(packet.payload.len()).map_err(|_| io::ErrorKind::OutOfMemory)?;
        for payload in &packet.payload {
            let storage = payload.storage::<DpdkBuffer>().unwrap();
            parts.push(ExtPart {
                kind: EXT_SHARED,
                length: payload.len().try_into().map_err(|_| io::ErrorKind::InvalidInput)?,
                offset: 0, handle: std::ptr::null_mut(),
                address: payload.as_slice().as_ptr().cast(),
                iova: storage.iova + payload.offset() as u64,
            });
        }
        for (part, payload) in parts.iter_mut().zip(&packet.payload) {
            part.handle = Box::into_raw(Box::new(payload.clone())).cast();
        }
        let offload = TxOffload::default();
        let res = unsafe {
            ntcp_dpdk_packet_transmit_ext(
                self.port, self.tx_queue, &mut self.tx_stage, self.pool.as_ptr(),
                packet.header.as_ptr(), packet.header.len() as u16,
                parts.as_ptr(), parts.len() as u16, release, &offload, self.tx_out.as_ptr().cast(),
                #[cfg(feature = "tx-acceptance")] &StagedToken::from(TxToken::Missing),
            )
        };
        match res {
            0 => Ok(TxOutcome::WouldBlock),
            1 => Ok(TxOutcome::Submitted),
            NOMBUF => Ok(self.pool_empty()),
            error => Err(io::Error::from_raw_os_error(-error)),
        }
    }
}

#[cfg(all(test, feature = "test-pmd"))]
pub(super) fn ring_test(io: &mut Dpdk) {
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    unsafe extern "C" {
        fn ntcp_test_check_shared(first: *const u8, first_len: u32, second: *const u8, second_len: u32, header_length: u32, total_length: u32);
        fn ntcp_test_available() -> u32;
        fn ntcp_test_hold(leave: u32);
        fn ntcp_test_release();
    }
    let expected_err = format!("rte_eth_tx_queue_info_get: {}", io::Error::from_raw_os_error(95));
    let err = io.enable_zero_copy().unwrap_err();
    assert_eq!((err.kind(), err.to_string()), (io::ErrorKind::Unsupported, expected_err.clone()));
    assert_eq!(io.enable_shared("net_ring", Some(TxRelease::LaterBurst)).unwrap_err().to_string(), expected_err);
    assert!(io.zero_copy_capabilities().is_none() && unsafe { ntcp_dpdk_reclaim_later_burst(io.port, io.tx_queue) } == -95);
    assert!(io.shared_limit.is_none() && io.tx_release == TxRelease::Cleanup && io.lease_zero_copy_error().is_none());

    for limit in [0u16, 1, 2] { io.shared_limit = Some(limit); assert_eq!(io.zero_copy_capabilities(), None); }
    io.shared_limit = Some(3);
    assert_eq!(io.zero_copy_capabilities(), Some(ZeroCopyCapabilities { max_payload_segments: 1, max_packet_len: MAX_PACKET_LEN }));
    io.shared_limit = Some(8);
    let before = io.tx_queue_stats().clone();
    assert_eq!((io.reclaim_transmit(0).unwrap(), io.tx_out(), io.reclaim_transmit(1).unwrap()), (0, 0, 0));
    assert_eq!(io.tx_queue_stats(), &before);

    let mut storage = unsafe { DpdkBuffer::allocate(4096) }.unwrap();
    storage.as_mut_slice().fill(0x53);
    let (original, base, count) = (storage.as_ref().as_ptr(), storage.freeze(), Arc::new(AtomicUsize::new(0)));
    for (start, end) in [(1, 14), (97, 397)] {
        let st = count.clone();
        let lease = base.slice(start..end).unwrap().with_release(move || { st.fetch_add(1, Ordering::SeqCst); });
        let packet = OwnedPacket { header: vec![0x42; 34], payload: vec![lease] };
        assert!(io.zero_copy_payload_supported(&packet.payload[0]) && !io.zero_copy_payload_supported(&Payload::from_vec(vec![1])));
        for leave in [0, 1] {
            let nb = io.device_counters().unwrap().tx_nombuf;
            unsafe { ntcp_test_hold(leave) };
            assert_eq!((io.transmit_zero_copy(&packet).unwrap(), unsafe { ntcp_test_available() }, io.device_counters().unwrap().tx_nombuf), (TxOutcome::WouldBlock, leave, nb + 1));
            unsafe { ntcp_test_release() };
        }
        assert_eq!(io.tx_out(), 0);
        let nb = io.device_counters().unwrap().tx_nombuf;
        let frames = unsafe { super::scheduling_tests::fill_ring(io, |io| io.transmit_zero_copy(&packet).unwrap()) };
        assert_eq!((io.device_counters().unwrap().tx_nombuf, io.tx_out()), (nb, frames as u64));
        let mut expected = io.tx_queue_stats().clone();
        assert_eq!((io.reclaim_transmit(0).unwrap(), io.reclaim_transmit(1).unwrap_err().kind()), (0, io::ErrorKind::Unsupported));
        expected.cleanup_polls += 1;
        assert_eq!(io.tx_queue_stats(), &expected);
        let prior = count.load(Ordering::SeqCst);
        drop(packet);
        unsafe {
            super::scheduling_tests::drain_ring(io, frames, |i| {
                assert_eq!(count.load(Ordering::SeqCst), prior);
                ntcp_test_check_shared(original.add(start), (end - start) as u32, std::ptr::null(), 0, 34, (34 + end - start) as u32);
                assert_eq!(count.load(Ordering::SeqCst), prior + usize::from(i == frames - 1));
            });
        }
        assert_eq!((io.tx_out(), unsafe { ntcp_test_available() }, io.reclaim_transmit(1).unwrap()), (0, 1023, 0));
    }
    assert!(count.load(Ordering::SeqCst) == 2 && base.as_slice().as_ptr() == original);

    let st = count.clone();
    let lease = base.clone().with_release(move || { st.fetch_add(1, Ordering::SeqCst); });
    let packet = OwnedPacket { header: vec![0x42; 34], payload: vec![lease.slice(3..16).unwrap(), lease.slice(100..107).unwrap()] };
    assert_eq!((io.transmit_zero_copy(&packet).unwrap(), io.tx_out()), (TxOutcome::Submitted, 2));
    drop((packet, lease));
    assert_eq!(count.load(Ordering::SeqCst), 2);
    io.flush_transmit().unwrap();
    unsafe { ntcp_test_check_shared(original.add(3), 13, original.add(100), 7, 34, 54) };
    assert_eq!((count.load(Ordering::SeqCst), io.tx_out(), unsafe { ntcp_test_available() }), (3, 0, 1023));

    // LaterBurst (mlx5) zero-copy leases + multi-segment rollback + orphan teardown after drop.
    io.tx_release = TxRelease::LaterBurst;
    assert_eq!((io.reclaim_transmit(0).unwrap(), io.reclaim_transmit(1).unwrap()), (0, 0));
    assert_eq!(io.zero_copy_capabilities(), Some(ZeroCopyCapabilities { max_payload_segments: 6, max_packet_len: MAX_PACKET_LEN }));
    let lb_rel = Arc::new(AtomicUsize::new(0));
    let st = lb_rel.clone();
    let packet = OwnedPacket { header: vec![0x42; 34], payload: vec![base.slice(0..64).unwrap().with_release(move || { st.fetch_add(1, Ordering::SeqCst); })] };
    assert!(io.zero_copy_payload_supported(&packet.payload[0]));
    assert_eq!((io.transmit_zero_copy(&packet).unwrap(), io.tx_out()), (TxOutcome::Submitted, 1));
    drop(packet);
    assert_eq!(lb_rel.load(Ordering::SeqCst), 0);
    io.flush_transmit().unwrap();
    unsafe { ntcp_test_check_shared(original, 64, std::ptr::null(), 0, 34, 98) };
    assert_eq!((lb_rel.load(Ordering::SeqCst), io.tx_out(), unsafe { ntcp_test_available() }), (1, 0, 1023));

    let mut big = unsafe { DpdkBuffer::allocate(2048) }.unwrap();
    big.as_mut_slice().fill(0x7a);
    let (big_ptr, multi_rel) = (big.as_ref().as_ptr(), Arc::new(AtomicUsize::new(0)));
    let mr = multi_rel.clone();
    let big_lease = big.freeze().with_release(move || { mr.fetch_add(1, Ordering::SeqCst); });
    let hdr = [0x42u8; 54];
    let parts = [TxPart::Shared(PayloadSlice::new(&big_lease, 0..1024).unwrap()), TxPart::Shared(PayloadSlice::new(&big_lease, 1024..2048).unwrap())];
    let tx_pkt = TxPacket { header: &hdr, payload: &parts };
    unsafe { ntcp_test_hold(1) };
    let ext_before = io.tx_external();
    assert_eq!((io.transmit_packet(&tx_pkt, TransmitRequest::default()).unwrap(), io.tx_external(), io.tx_out(), unsafe { ntcp_test_available() }), (TxOutcome::WouldBlock, ext_before, 0, 1));
    unsafe { ntcp_test_release() };
    let frames = unsafe { super::scheduling_tests::fill_ring(io, |io| io.transmit_packet(&tx_pkt, TransmitRequest::default()).unwrap()) };
    assert_eq!((io.tx_external(), io.tx_out()), (ext_before + frames as u64, (frames * 2) as u64));
    drop(big_lease);
    assert_eq!(multi_rel.load(Ordering::SeqCst), 0);
    unsafe {
        super::scheduling_tests::drain_ring(io, frames, |i| {
            ntcp_test_check_shared(big_ptr, 1024, big_ptr.add(1024), 1024, 54, 54 + 2048);
            assert_eq!(multi_rel.load(Ordering::SeqCst), usize::from(i == frames - 1));
        });
    }
    assert_eq!((io.tx_out(), unsafe { ntcp_test_available() }), (0, 1023));

    let orphan_rel = Arc::new(AtomicUsize::new(0));
    let or = orphan_rel.clone();
    let mut tail_buf = unsafe { DpdkBuffer::allocate(1024) }.unwrap();
    tail_buf.as_mut_slice().fill(0x33);
    let tail_ptr = tail_buf.as_ref().as_ptr();
    let tail_lease = tail_buf.freeze().with_release(move || { or.fetch_add(1, Ordering::SeqCst); });
    let mut temp_io = unsafe { Dpdk::from_borrowed(io.port, io.rx_queue, io.tx_queue, io.pool.as_ptr()) }.unwrap();
    (temp_io.shared_limit, temp_io.tx_release) = (Some(8), TxRelease::LaterBurst);
    let tail_parts = [TxPart::Shared(PayloadSlice::new(&tail_lease, 0..1024).unwrap())];
    assert_eq!((temp_io.transmit_packet(&TxPacket { header: &hdr, payload: &tail_parts }, TransmitRequest::default()).unwrap(), temp_io.tx_out()), (TxOutcome::Submitted, 1));
    let _ = tail_parts;
    drop(tail_lease);
    drop(temp_io);
    assert_eq!(orphan_rel.load(Ordering::SeqCst), 0);
    unsafe { ntcp_test_check_shared(tail_ptr, 1024, std::ptr::null(), 0, 54, 54 + 1024) };
    assert_eq!((orphan_rel.load(Ordering::SeqCst), unsafe { ntcp_test_available() }), (1, 1023));
    (io.tx_release, io.shared_limit) = (TxRelease::Cleanup, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mlx5_completes_on_a_later_burst() {
        for n in ["mlx5_pci", "mlx5_auxiliary"] { assert_eq!(tx_release(n), Some(TxRelease::LaterBurst), "{n}"); }
        for n in ["net_ring", "net_null", "net_memif", "net_tap", "net_virtio", "net_mlx5", "mlx5", "mlx5_pci ", "MLX5_PCI", "mlx4_pci", ""] {
            assert_eq!(tx_release(n), None, "{n}");
        }
    }

    #[test]
    fn shared_check_error_names_the_check() {
        let unsup = io::Error::from_raw_os_error(95);
        for (stage, ctx) in [
            (1, "rte_eth_dev_info_get"), (2, "tx queue exceeds the device's queue count"),
            (3, "rte_eth_dev_conf_get"), (4, "rte_eth_tx_queue_info_get"),
            (5, "device lacks RTE_ETH_TX_OFFLOAD_MULTI_SEGS"), (6, "tx queue does not enable RTE_ETH_TX_OFFLOAD_MULTI_SEGS"),
            (7, "device reports no tx segment or descriptor limit"), (8, "tx queue enables RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE"),
            (9, "pool data room leaves under 134 octets past headroom"), (10, "tx segment limit 2 is below 3 (header, payload and pad)"),
            (11, "rte_eth_tx_done_cleanup"), (12, "rte_eth_tx_descriptor_status"),
        ] {
            let err = shared_check_error(stage, -95, 2);
            assert_eq!((err.kind(), err.to_string()), (io::ErrorKind::Unsupported, format!("{ctx}: {unsup}")));
        }
        let err = shared_check_error(2, -22, 0);
        assert_eq!((err.kind(), err.to_string()), (io::ErrorKind::InvalidInput, format!("tx queue exceeds the device's queue count: {}", io::Error::from_raw_os_error(22))));
    }
}
