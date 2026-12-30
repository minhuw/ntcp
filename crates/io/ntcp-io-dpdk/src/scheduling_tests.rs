use super::*;
use ntcp_io::{ChunkSlice, Payload, PayloadSlice};
use ntcp_native::{
    ConnId, EthernetNextHop, Link, ListenerId, Network, NetworkConfig, ReadOutcome, TimestampEvent,
    TxTimestampEvent, TxTimestampOutcome, TxTimestampRequest as NativeTsReq, TxTimestampSource,
    TxTimestampStage, WorkBudget, WriteOptions,
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    mem::ManuallyDrop,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

#[cfg(feature = "tx-acceptance")]
#[path = "tx_acceptance_pmd_tests.rs"]
mod tx_acceptance_pmd;

#[cfg(feature = "arrival-log")]
#[path = "arrival_tests.rs"]
mod arrival;

// The tests step their networks themselves: what a report leaves to do is for the next step.
#[track_caller]
fn drive_step<P: PacketIo>(net: &mut Network<P>, now: u64, budget: WorkBudget) { let _report = net.drive(now, budget).unwrap(); }

unsafe extern "C" {
    fn ntcp_test_tso_gate();
    fn ntcp_test_check_tso(l3: u32, l4: u32, mss: u32, length: u32);
    fn ntcp_test_init() -> i32;
    fn ntcp_test_pool() -> *mut c_void;
    fn ntcp_test_available() -> u32;
    fn ntcp_test_tx_count() -> u32;
    fn ntcp_test_loopback() -> u32;
    fn ntcp_test_register_tx_timestamp();
    fn ntcp_test_check_scheduled(value: u64, length: u32);
    fn ntcp_test_hold(leave: u32);
    fn ntcp_test_release();
    fn ntcp_test_finish();
    fn ntcp_test_take(out: *mut u8, cap: u32, mss: *mut u32) -> u32;
    fn ntcp_test_inject(frame: *const u8, length: u32) -> i32;
    fn ntcp_test_l4_checksum(kind: u32);
    fn ntcp_test_checksummed() -> u32;
    fn ntcp_test_tx_dequeue(info: *mut TestTxInfo, segs: *mut TestTxSeg, seg_cap: u32) -> *mut c_void;
    fn ntcp_test_tx_read(mbuf: *const c_void, out: *mut u8, cap: u32) -> u32;
    fn ntcp_test_tx_verify_tso(mbuf: *const c_void, l3: u32, l4: u32, mss: u32, length: u32);
    fn ntcp_test_tx_verify_checksum(mbuf: *const c_void, out: *mut u8, cap: u32);
    fn ntcp_test_tx_free(mbuf: *mut c_void);
    fn ntcp_test_inject_lro_rss(
        frame: *const u8,
        length: u32,
        lro_mss: u16,
        rss_hash: u32,
        rss_valid: i32,
        l4_good: i32,
    ) -> i32;
    fn ntcp_test_tx_prepare_spy_install(port: u16);
    fn ntcp_test_tx_prepare_spy_reset();
    fn ntcp_test_tx_prepare_spy_set_reject_byte(byte_val: i32);
    fn ntcp_test_tx_prepare_spy_stats(
        calls: *mut u32,
        pkts: *mut u32,
        max_burst: *mut u32,
        double_prepares: *mut u32,
    );
    fn ntcp_test_tx_prepare_spy_remove(port: u16);
    fn ntcp_test_inject_indirect(frame: *const u8, length: u32, rss_hash: u32, rss_valid: i32) -> i32;
    fn ntcp_test_inject_ol_flags(frame: *const u8, length: u32, ol_flags: u64, tso_segsz: u16) -> i32;
}

const RING_SLOTS: usize = 7;

pub(super) unsafe fn fill_ring(
    io: &mut Dpdk,
    mut send: impl FnMut(&mut Dpdk) -> TxOutcome,
) -> usize {
    let frames = RING_SLOTS + TX_STAGE_LEN;
    for _ in 0..frames {
        assert_eq!(send(io), TxOutcome::Submitted);
    }
    assert_eq!(io.flush_transmit().unwrap(), TX_STAGE_LEN);
    let available = unsafe { ntcp_test_available() };
    assert_eq!(send(io), TxOutcome::WouldBlock);
    assert_eq!(unsafe { ntcp_test_available() }, available);
    frames
}

pub(super) unsafe fn drain_ring(io: &mut Dpdk, frames: usize, mut check: impl FnMut(usize)) {
    for i in 0..frames {
        if unsafe { ntcp_test_tx_count() } == 0 {
            io.flush_transmit().unwrap();
        }
        check(i);
    }
    assert_eq!(io.tx_staged(), 0);
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TestTxSeg {
    data: *const c_void,
    len: u16,
    external: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TestTxInfo {
    pkt_len: u32,
    nb_segs: u16,
    l2_len: u16,
    l3_len: u16,
    l4_len: u16,
    tso_segsz: u16,
    ol_flags: u64,
    timestamp: u64,
    has_timestamp: i32,
}

struct TestTx {
    mbuf: *mut c_void,
    info: TestTxInfo,
    segs: [TestTxSeg; 16],
}

impl TestTx {
    unsafe fn dequeue() -> Option<Self> {
        let (mut info, mut segs) = (TestTxInfo::default(), [TestTxSeg::default(); 16]);
        let mbuf = unsafe { ntcp_test_tx_dequeue(&mut info, segs.as_mut_ptr(), 16) };
        (!mbuf.is_null()).then_some(Self { mbuf, info, segs })
    }

    unsafe fn dequeue_one() -> Self {
        unsafe { Self::dequeue() }.expect("expected dequeued TX mbuf")
    }

    fn segs(&self) -> &[TestTxSeg] {
        &self.segs[..usize::from(self.info.nb_segs).min(16)]
    }

    fn has_ext(&self) -> bool {
        self.segs().iter().any(|s| s.external != 0)
    }

    fn read(&self) -> Vec<u8> {
        let len = self.info.pkt_len as usize;
        let mut wire = vec![0u8; len];
        assert_eq!(unsafe { ntcp_test_tx_read(self.mbuf, wire.as_mut_ptr(), len as u32) } as usize, len);
        wire
    }

    fn into_raw(self) -> *mut c_void {
        ManuallyDrop::new(self).mbuf
    }
}

impl Drop for TestTx {
    fn drop(&mut self) {
        unsafe { ntcp_test_tx_free(self.mbuf) };
    }
}

unsafe fn submit_and_dequeue(
    io: &mut Dpdk,
    header: &[u8],
    payload: &[TxPart<'_>],
    req: TransmitRequest,
) -> TestTx {
    assert_eq!(io.transmit_packet(&TxPacket { header, payload }, req).unwrap(), TxOutcome::Submitted);
    io.flush_transmit().unwrap();
    unsafe { TestTx::dequeue_one() }
}

unsafe fn rx_checksum_verdicts(io: &mut Dpdk) {
    let mut out = [0; 64];
    let mut verdict = |io: &mut Dpdk, kind| {
        unsafe { ntcp_test_l4_checksum(kind) };
        let pkt = io.receive_with_metadata(&mut out).unwrap().unwrap();
        assert_eq!((pkt.len, out), (64, [0x42; 64]));
        pkt.l4_checksum
    };
    for kind in 0..4 {
        assert_eq!(verdict(io, kind), RxChecksum::Unknown);
    }
    assert_eq!(io.enable_rx_checksum().unwrap_err().kind(), io::ErrorKind::Unsupported);

    io.rx_checksum = true;
    let verdicts = [RxChecksum::Unknown, RxChecksum::Good, RxChecksum::Bad, RxChecksum::Unknown];
    for (kind, exp) in verdicts.into_iter().enumerate() {
        assert_eq!(verdict(io, kind as u32), exp);
    }
    io.rx_checksum = false;

    // Enabling RX checksum with unread burst leftovers invalidates plain views so leftovers fall back cleanly.
    io.set_rx_frame_budget(Some(100));
    assert!(io.rx_views.is_some());
    for kind in 0..4u32 {
        unsafe { ntcp_test_l4_checksum(kind) };
    }
    let (mut scratch, mut frame) = ([0xa5; 128], None);
    let first = io.receive_frame(&mut scratch, &mut frame).unwrap().unwrap();
    assert_eq!((first.l4_checksum, frame.take().unwrap().as_slice()), (RxChecksum::Unknown, &[0x42; 64][..]));
    io.mark_rx_checksum_enabled();
    for exp in [RxChecksum::Good, RxChecksum::Bad, RxChecksum::Unknown] {
        let pkt = io.receive_frame(&mut scratch, &mut frame).unwrap().unwrap();
        assert_eq!((pkt.l4_checksum, frame.take().unwrap().as_slice()), (exp, &[0x42; 64][..]));
    }
    io.set_rx_frame_budget(Some(100));
    assert!(io.rx_views.is_some());
    for (kind, exp) in verdicts.into_iter().enumerate() {
        unsafe { ntcp_test_l4_checksum(kind as u32) };
        let pkt = io.receive_frame(&mut scratch, &mut frame).unwrap().unwrap();
        assert_eq!((pkt.l4_checksum, frame.take().unwrap().as_slice()), (exp, &[0x42; 64][..]));
    }
    unsafe { borrowed_checksum_verdicts(io) };
    io.rx_checksum = false;
    io.set_rx_frame_budget(None);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);
}

unsafe fn borrowed_checksum_verdicts(io: &mut Dpdk) {
    assert!(io.rx_checksum && io.rx_views.is_some());
    let available = unsafe { ntcp_test_available() };
    for kind in [1, 0, 2, 3] {
        unsafe { ntcp_test_l4_checksum(kind) };
    }
    let mut seen = None;
    assert_eq!(
        io.consume_unannotated_frame(|bytes, csum| {
            seen = Some((bytes.to_vec(), csum));
            true
        }),
        BorrowedFrame::Consumed
    );
    assert_eq!(seen.take(), Some((vec![0x42; 64], RxChecksum::Good)));
    assert_eq!(io.consume_unannotated_frame(|_, c| { assert_eq!(c, RxChecksum::Unknown); true }), BorrowedFrame::Consumed);
    // BAD is deferred untouched, then taken normally with its verdict.
    assert_eq!(io.consume_unannotated_frame(|_, _| unreachable!("BAD never lent")), BorrowedFrame::Deferred);
    let (mut scratch, mut frame, mut meta) = ([0xa5; 128], None, ReceivedPacket::default());
    assert!(io.receive_frame_into(&mut scratch, &mut frame, &mut meta).unwrap());
    assert_eq!((meta.l4_checksum, frame.take().unwrap().as_slice()), (RxChecksum::Bad, &[0x42; 64][..]));
    assert_eq!(io.consume_unannotated_frame(|_, c| { assert_eq!(c, RxChecksum::Unknown); true }), BorrowedFrame::Consumed);

    // Views prefetched before opt-in are invalidated rather than lent as Unknown.
    io.rx_checksum = false;
    unsafe {
        ntcp_test_l4_checksum(1);
        ntcp_test_l4_checksum(1);
    }
    assert_eq!(io.consume_unannotated_frame(|_, c| { seen = Some((Vec::new(), c)); false }), BorrowedFrame::Deferred);
    assert_eq!(seen.map(|(_, c)| c), Some(RxChecksum::Unknown));
    io.mark_rx_checksum_enabled();
    assert_eq!(io.consume_unannotated_frame(|_, _| unreachable!("invalidated view")), BorrowedFrame::Deferred);
    for _ in 0..2 {
        assert!(io.receive_frame_into(&mut scratch, &mut frame, &mut meta).unwrap());
        assert_eq!((meta.l4_checksum, frame.take().unwrap().as_slice()), (RxChecksum::Good, &[0x42; 64][..]));
    }
    assert_eq!(io.consume_unannotated_frame(|_, _| unreachable!("empty")), BorrowedFrame::Empty);
    assert_eq!((io.rx_frames_outstanding(), unsafe { ntcp_test_available() }), (Some(0), available));
}

#[test]
fn scheduled_mbuf_encoding_and_rejection_not_live_launch() {
    unsafe {
        let port = ntcp_test_init();
        assert!(port >= 0);
        struct Host;
        impl Drop for Host {
            fn drop(&mut self) {
                unsafe { ntcp_test_finish() }
            }
        }
        let _host = Host;
        let new_io = || Dpdk::from_borrowed(port as u16, 0, 0, ntcp_test_pool()).unwrap();

        let mut io = new_io();
        shared::ring_test(&mut io);
        rx_checksum_verdicts(&mut io);
        ntcp_test_tso_gate();
        assert_eq!(io.tcp_segmentation_capabilities(), None);
        let request = TcpSegmentationRequest { segment_payload_len: 100 };
        assert!(matches!(io.transmit_segmented(&[], request), Err(TcpSegmentationError::Unsupported)));
        assert!(io.enable_tcp_segmentation().is_err() && io.tcp_segmentation_capabilities().is_none());

        io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
        let caps = io.tcp_segmentation_capabilities().unwrap();
        assert!(!caps.allow_psh && !caps.allow_cwr);
        for (v6, l4) in [false, true].into_iter().flat_map(|v6| [20, 32, 60].map(|l4| (v6, l4))) {
            let l3 = if v6 { 40 } else { 20 };
            let mut packet = build_tcp_header(v6, l4, 300, true);
            packet.resize(14 + l3 + l4 + 300, 0);
            let frames = fill_ring(&mut io, |io| io.transmit_segmented(&packet, request).unwrap());
            drain_ring(&mut io, frames, |_| ntcp_test_check_tso(l3 as u32, l4 as u32, 100, packet.len() as u32));
            assert_eq!(ntcp_test_available(), 1023);
            let full = io.device_counters().unwrap().tx_nombuf;
            for leave in [0, 1, 2] {
                ntcp_test_hold(leave);
                assert_eq!(io.transmit_segmented(&packet, request).unwrap(), TxOutcome::WouldBlock);
                assert_eq!(ntcp_test_available(), leave);
                ntcp_test_release();
            }
            assert_eq!(io.device_counters().unwrap().tx_nombuf, full + 3);
            io.tso.as_mut().unwrap().max_descriptors = 1;
            assert!(matches!(io.transmit_segmented(&packet, request), Err(TcpSegmentationError::InvalidInput)));
            assert_eq!((ntcp_test_tx_count(), ntcp_test_available()), (0, 1023));
            io.tso.as_mut().unwrap().max_descriptors = 512;
            io.tso.as_mut().unwrap().room = (14 + l3 + l4 - 1) as u16;
            assert!(matches!(io.transmit_segmented(&packet, request), Err(TcpSegmentationError::Unsupported)));
            assert_eq!(ntcp_test_available(), 1023);
            io.tso.as_mut().unwrap().room = 128;

            packet[14 + l3 + 13] = 0x19;
            assert!(matches!(io.transmit_segmented(&packet, request), Err(TcpSegmentationError::Unsupported)));
            io.tso_psh = true;
            assert!(io.tcp_segmentation_capabilities().unwrap().allow_psh);
            assert_eq!(io.transmit_segmented(&packet, request).unwrap(), TxOutcome::Submitted);
            let (mut frame, mut mss) = (vec![0; packet.len()], 0);
            io.flush_transmit().unwrap();
            let len = ntcp_test_take(frame.as_mut_ptr(), frame.len() as u32, &mut mss);
            assert_eq!((len as usize, mss, frame[14 + l3 + 13], ntcp_test_available()), (packet.len(), 100, 0x19, 1023));
            io.tso_psh = false;
        }
        io.tso = None;

        // TX scheduling (launch time) encoding & rejection.
        let clock = ClockDescriptor {
            domain: ClockDomain::Device(17),
            unit: TimestampUnit::RawTicks { identity: 23 },
        };
        let when = TransmitTime { value: 123, clock };
        assert_eq!(io.tx_scheduling_capabilities(), None);
        assert_eq!(io.transmit_at(&[7; 64], when, None).unwrap_err().kind(), io::ErrorKind::Unsupported);
        for domain in [ClockDomain::Monotonic, ClockDomain::Realtime] {
            assert_eq!(io.enable_tx_scheduling(ClockDescriptor { domain, ..clock }).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        assert_eq!(io.enable_tx_scheduling(clock).unwrap_err().kind(), io::ErrorKind::Unsupported);
        let (mut offset, mut flag) = (-1, 0);
        assert!(ntcp_dpdk_tx_timestamp_lookup(&mut offset, &mut flag) < 0);
        ntcp_test_register_tx_timestamp();
        assert_eq!(ntcp_dpdk_tx_timestamp_lookup(&mut offset, &mut flag), 0);
        assert!(offset >= 0 && flag.is_power_of_two());
        assert_eq!(io.enable_tx_scheduling(clock).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(io.tx_scheduling_capabilities(), None);

        io.tx_scheduling = Some(TimestampConfig { clock, offset, flag });
        assert_eq!(io.tx_scheduling_capabilities().unwrap().clock, clock);
        for bad_clock in [
            ClockDescriptor { domain: ClockDomain::Device(18), ..clock },
            ClockDescriptor { domain: ClockDomain::Monotonic, ..clock },
            ClockDescriptor { unit: TimestampUnit::Nanoseconds, ..clock },
            ClockDescriptor { unit: TimestampUnit::RawTicks { identity: 24 }, ..clock },
        ] {
            assert_eq!(io.transmit_at(&[7; 64], TransmitTime { clock: bad_clock, ..when }, None).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        for (software, hardware) in [(true, false), (false, true), (true, true), (false, false)] {
            let err = io.transmit_at(&[7; 64], when, Some(TxTimestampRequest { cookie: 1, software, hardware })).unwrap_err();
            assert_eq!(err.kind(), if software || hardware { io::ErrorKind::Unsupported } else { io::ErrorKind::InvalidInput });
        }
        assert!(io.transmit_at(&[], when, None).is_err() && io.transmit_at(&vec![7; MAX_PACKET_LEN + 1], when, None).is_err());
        assert_eq!(io.poll_tx_scheduling_error().unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!((ntcp_test_tx_count(), ntcp_test_available()), (0, 1023));

        for value in [0, 123456789, u64::MAX] {
            for length in [64, 129, MAX_PACKET_LEN] {
                assert_eq!(io.transmit_at(&vec![7; length], TransmitTime { value, clock }, None).unwrap(), TxOutcome::Submitted);
                io.flush_transmit().unwrap();
                ntcp_test_check_scheduled(value, length as u32);
                assert_eq!(ntcp_test_available(), 1023);
            }
        }
        let frames = fill_ring(&mut io, |io| io.transmit_at(&[7; 64], when, None).unwrap());
        drain_ring(&mut io, frames, |_| ntcp_test_check_scheduled(when.value, 64));
        let full = io.device_counters().unwrap().tx_nombuf;
        for leave in [0, 1] {
            ntcp_test_hold(leave);
            assert_eq!(io.transmit_at(&[7; 129], when, None).unwrap(), TxOutcome::WouldBlock);
            assert_eq!(ntcp_test_available(), leave);
            ntcp_test_release();
        }
        assert_eq!(io.device_counters().unwrap().tx_nombuf, full + 2);
        // Recycled mbufs do not retain launch flag for ordinary transmit.
        assert_eq!(io.transmit(&[7; 64]).unwrap(), TxOutcome::Submitted);
        io.flush_transmit().unwrap();
        ntcp_test_loopback();
        assert_eq!((io.receive(&mut [0; 64]).unwrap(), ntcp_test_available()), (Some(64), 1023));
        io.tx_scheduling = None;

        chunk_and_transmit_packet_ring_test(&mut io);
        later_burst_ring_test(&mut io);
        held_chunk_ring_test(&mut io);
        segmented_network(io);
        assert_eq!(ntcp_test_available(), 1023);
        dpdk_chunk_source_network(new_io());
        assert_eq!((ntcp_test_available(), chunk::live_dpdk_chunks()), (1023, 0));
        network_without_hugepages(new_io());
        assert_eq!((ntcp_test_available(), chunk::live_dpdk_chunks()), (1023, 0));
        for hold in [false, true] {
            later_burst_network(new_io(), hold);
            assert_eq!((ntcp_test_available(), chunk::live_dpdk_chunks()), (1023, 0));
        }
        for offload in [true, false] {
            checksummed_network(new_io(), offload);
            assert_eq!(ntcp_test_available(), 1023);
        }
        pool_exhausted_network(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        burst_network(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        fast_path_burst_io_and_ipv4_offload(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        fast_path_in_place_tx_matrix(new_io);
        assert_eq!(ntcp_test_available(), 1023);
        tx_prepare_batching_and_rejection(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        #[cfg(feature = "tx-acceptance")]
        tx_acceptance_pmd::ring_test(new_io);
        promote_rx_slot_direct_and_fallback_matrix(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        rx_lro_and_rss_forwarding(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        #[cfg(feature = "arrival-log")]
        arrival::ring_test(port as u16, new_io);
    }
}

unsafe fn fast_path_burst_io_and_ipv4_offload(mut io: Dpdk) {
    assert!(io.fast_path_burst_supported());
    let pkts = [vec![0x11; 64], vec![0x22; 64], vec![0x33; 129], vec![0x44; 64]];
    for pkt in &pkts {
        assert_eq!(unsafe { ntcp_test_inject(pkt.as_ptr(), pkt.len() as u32) }, 0);
    }
    let mut slots = [RxBurstSlot::default(); 8];
    let n = io.receive_rx_burst(&mut slots).unwrap();
    assert_eq!(n, 4);
    assert!(!slots[0].data.is_null() && slots[0].len == 64);
    assert!(!slots[1].data.is_null() && slots[1].len == 64);
    assert!(slots[2].data.is_null() && slots[2].len == 0);
    assert!(!slots[3].data.is_null() && slots[3].len == 64);

    let f1 = io.promote_rx_slot(slots[1].slot_token).unwrap().unwrap();
    assert!(!f1.is_heap() && f1.as_slice() == pkts[1].as_slice());
    assert!(io.promote_rx_slot(slots[1].slot_token).unwrap().is_none());
    let f2 = io.promote_rx_slot(slots[2].slot_token).unwrap().unwrap();
    assert_eq!(f2.as_slice(), pkts[2].as_slice());
    io.release_rx_burst(n);
    drop((f1, f2));
    assert_eq!(unsafe { ntcp_test_available() }, 1023);

    // Staged RPC TX with HW IPv4/TCP csum offload.
    let hdr = build_tcp_header(false, 20, 14, true);
    let payload = b"rpc-fast-reply";
    let fp_flags = FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true };
    assert!(matches!(
        io.transmit_fast_path_copy_staged(&hdr, payload, FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: false }),
        Err(TransmitError::Unsupported)
    ));

    assert!(!io.tx_ipv4_checksum_offload());
    (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
    assert!(io.tx_ipv4_checksum_offload());
    let expected_ol = (1u64 << 55) | (1u64 << 54) | (1u64 << 52);
    for fast_free in [false, true] {
        io.fast_free_tx = fast_free;
        for _ in 0..4 {
            assert_eq!(io.transmit_fast_path_copy_staged(&hdr, payload, fp_flags).unwrap(), TxOutcome::Submitted);
        }
        assert_eq!((io.tx_staged(), io.flush_fast_path_staged().unwrap(), io.tx_staged()), (4, 0, 0));
        for _ in 0..4 {
            let tx = unsafe { TestTx::dequeue_one() };
            assert_eq!((tx.info.pkt_len as usize, tx.info.nb_segs, tx.info.l2_len, tx.info.l3_len, tx.info.ol_flags), (hdr.len() + payload.len(), 1, 14, 20, expected_ol));
            let got = tx.read();
            assert_eq!((&got[..hdr.len()], &got[hdr.len()..]), (hdr.as_slice(), &payload[..]));
        }
    }

    let tx = unsafe {
        submit_and_dequeue(&mut io, &hdr, &[], TransmitRequest { ipv4_checksum_offload: true, tcp_checksum_offload: true, ..Default::default() })
    };
    assert_eq!((tx.info.l2_len, tx.info.l3_len, tx.info.ol_flags), (14, 20, expected_ol));
    drop((tx, io));
    assert_eq!(unsafe { ntcp_test_available() }, 1023);
}

unsafe fn fast_path_in_place_tx_matrix(new_io: impl Fn() -> Dpdk) {
    let expected_ol = |layout: MbufTxLayout, flags: FastPathTxFlags| -> (u64, u16, u16) {
        if !flags.ipv4_checksum_offload && !flags.tcp_checksum_offload {
            return (0, 0, 0);
        }
        let mut ol = layout.tx_ipv4_flag;
        if flags.ipv4_checksum_offload {
            ol |= layout.tx_ip_cksum_flag;
        }
        if flags.tcp_checksum_offload {
            ol |= layout.tx_tcp_cksum_flag;
        }
        (ol, 14, 20)
    };

    // 1. Support check + wire-byte exactness for < 60B (zero-padded over poisoned mbufs) and >= 60B.
    {
        let mut io = new_io();
        assert!(io.fast_path_in_place_tx_supported());
        let no_offload = FastPathTxFlags::default();

        // Poison 32 mbuf payloads with 0xa5 and return them to the mempool so recycled
        // mbufs prove zero-padding actually writes zeros over stale tail bytes.
        for _ in 0..32 {
            assert_eq!(
                io.transmit_fast_path_in_place_staged(128, no_offload, |dst| dst.fill(0xa5)).unwrap(),
                TxOutcome::Submitted,
            );
            assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
            drop(unsafe { TestTx::dequeue_one() });
        }

        let lengths = [
            1usize, 2, 3, 4, 7, 8, 15, 16, 27, 28, 31, 32, 33, 44, 53, 54, 55, 58, 59, 60, 61, 64,
            66, 96, 127, 128,
        ];
        for (idx, &len) in lengths.iter().enumerate() {
            let seed = (idx as u8).wrapping_mul(19).wrapping_add(1);
            let mut written = false;
            let outcome = io
                .transmit_fast_path_in_place_staged(len, no_offload, |dst| {
                    written = true;
                    assert_eq!(dst.len(), len);
                    for (j, byte) in dst.iter_mut().enumerate() {
                        *byte = seed.wrapping_add(j as u8);
                    }
                })
                .unwrap();
            assert_eq!((outcome, written), (TxOutcome::Submitted, true));
            assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
            let tx = unsafe { TestTx::dequeue_one() };
            let wire_len = len.max(60);
            assert_eq!(
                (tx.info.pkt_len as usize, tx.info.nb_segs, tx.info.ol_flags, tx.info.l2_len, tx.info.l3_len),
                (wire_len, 1, 0, 0, 0),
                "len={len}"
            );
            let wire = tx.read();
            for (j, &byte) in wire[..len].iter().enumerate() {
                assert_eq!(byte, seed.wrapping_add(j as u8), "byte mismatch at len={len} off={j}");
            }
            assert!(
                wire[len..wire_len].iter().all(|&b| b == 0),
                "non-zero Ethernet padding for len={len}: {:?}",
                &wire[len..wire_len]
            );
        }
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);
    }

    // 2. Offload capability enforcement, all 4 (ipv4, tcp) combinations in steady-state AND
    //    all 16 mid-cache transitions (including interleaved copy_staged), plus tx_prepare spy.
    {
        let mut io = new_io();
        let all_flags = [
            FastPathTxFlags { ipv4_checksum_offload: false, tcp_checksum_offload: false },
            FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: false },
            FastPathTxFlags { ipv4_checksum_offload: false, tcp_checksum_offload: true },
            FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true },
        ];
        for (cap_v4, cap_tcp) in [(false, false), (true, false), (false, true)] {
            (io.tx_ipv4_checksum, io.tx_checksum) = (cap_v4, cap_tcp);
            for flags in all_flags {
                let unsupported =
                    (flags.ipv4_checksum_offload && !cap_v4) || (flags.tcp_checksum_offload && !cap_tcp);
                if unsupported {
                    let mut called = false;
                    let res = io.transmit_fast_path_in_place_staged(64, flags, |_| called = true);
                    assert!(matches!(res, Err(TransmitError::Unsupported)));
                    assert!(!called && io.tx_staged() == 0 && io.tx_stage.alloc_count == 0);
                }
            }
        }
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);

        // Steady-state refill check for each of the 4 flag combinations on a fresh adapter.
        let hdr = build_tcp_header(false, 20, 10, true);
        for (mode_idx, &flags) in all_flags.iter().enumerate() {
            let mut io = new_io();
            (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
            let layout = io.mbuf_tx_layout;
            for pkt_i in 0..4u8 {
                let outcome = io
                    .transmit_fast_path_in_place_staged(64, flags, |dst| {
                        dst[..hdr.len()].copy_from_slice(&hdr);
                        dst[hdr.len()..64].fill(0x30 + pkt_i);
                    })
                    .unwrap();
                assert_eq!(outcome, TxOutcome::Submitted);
            }
            assert_eq!(io.tx_stage.default_tx_flags, mode_idx as u8);
            assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
            let exp = expected_ol(layout, flags);
            for pkt_i in 0..4u8 {
                let tx = unsafe { TestTx::dequeue_one() };
                assert_eq!(
                    (tx.info.pkt_len, tx.info.nb_segs, tx.info.ol_flags, tx.info.l2_len, tx.info.l3_len, tx.info.l4_len, tx.info.tso_segsz),
                    (64, 1, exp.0, exp.1, exp.2, 0, 0),
                );
                let wire = tx.read();
                assert_eq!((&wire[..hdr.len()], &wire[hdr.len()..64]), (hdr.as_slice(), &[0x30 + pkt_i; 10][..]));
            }
            drop(io);
            assert_eq!(unsafe { ntcp_test_available() }, 1023);
        }

        // Mid-cache flag-switching matrix: refill with `start`, then while `alloc_count > 0`
        // emit every `next` via both `in_place_staged` and `copy_staged`.
        for (start_idx, &start) in all_flags.iter().enumerate() {
            let mut io = new_io();
            (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
            let layout = io.mbuf_tx_layout;
            assert_eq!(
                io.transmit_fast_path_in_place_staged(64, start, |dst| {
                    dst[..hdr.len()].copy_from_slice(&hdr);
                    dst[hdr.len()..64].fill(0x77);
                })
                .unwrap(),
                TxOutcome::Submitted,
            );
            assert_eq!((io.tx_stage.default_tx_flags, io.tx_stage.alloc_count), (start_idx as u8, (TX_ALLOC_CACHE_LEN - 1) as u16));
            assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
            let tx0 = unsafe { TestTx::dequeue_one() };
            let exp0 = expected_ol(layout, start);
            assert_eq!((tx0.info.ol_flags, tx0.info.l2_len, tx0.info.l3_len), exp0);
            drop(tx0);

            for &next in &all_flags {
                let exp = expected_ol(layout, next);
                // In-place with possibly mismatched flags (same cached alloc batch).
                assert_eq!(
                    io.transmit_fast_path_in_place_staged(64, next, |dst| {
                        dst[..hdr.len()].copy_from_slice(&hdr);
                        dst[hdr.len()..64].fill(0x88);
                    })
                    .unwrap(),
                    TxOutcome::Submitted,
                );
                // Interleaved copy_staged with possibly mismatched flags from same alloc_slots.
                assert_eq!(
                    io.transmit_fast_path_copy_staged(&hdr, &[0x99; 10], next).unwrap(),
                    TxOutcome::Submitted,
                );
                assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
                for fill in [0x88u8, 0x99u8] {
                    let tx = unsafe { TestTx::dequeue_one() };
                    assert_eq!(
                        (tx.info.pkt_len, tx.info.ol_flags, tx.info.l2_len, tx.info.l3_len),
                        (64, exp.0, exp.1, exp.2),
                    );
                    assert_eq!(&tx.read()[hdr.len()..64], &[fill; 10]);
                }
            }
            assert!(io.tx_stage.alloc_count > 0, "all switches must have occurred inside one cache fill");
            drop(io);
            assert_eq!(unsafe { ntcp_test_available() }, 1023);
        }

        // Verify rte_eth_tx_prepare batching and fast_free_tx skip on in-place TX.
        let mut io = new_io();
        let port = io.port;
        struct SpyGuard(u16);
        impl Drop for SpyGuard {
            fn drop(&mut self) {
                unsafe { ntcp_test_tx_prepare_spy_remove(self.0) };
            }
        }
        unsafe { ntcp_test_tx_prepare_spy_install(port) };
        let _guard = SpyGuard(port);
        let spy_stats = || {
            let (mut calls, mut pkts, mut max_burst, mut doubles) = (0u32, 0u32, 0u32, 0u32);
            unsafe { ntcp_test_tx_prepare_spy_stats(&mut calls, &mut pkts, &mut max_burst, &mut doubles) };
            (calls, pkts, max_burst, doubles)
        };
        (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
        let both = FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true };

        io.fast_free_tx = false;
        unsafe { ntcp_test_tx_prepare_spy_reset() };
        for _ in 0..7 {
            assert_eq!(io.transmit_fast_path_in_place_staged(64, both, |d| d.fill(0x21)).unwrap(), TxOutcome::Submitted);
        }
        assert_eq!(spy_stats(), (0, 0, 0, 0));
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        assert_eq!(spy_stats(), (1, 7, 7, 0));
        for _ in 0..7 {
            drop(unsafe { TestTx::dequeue_one() });
        }

        io.fast_free_tx = true;
        unsafe { ntcp_test_tx_prepare_spy_reset() };
        for _ in 0..5 {
            assert_eq!(io.transmit_fast_path_in_place_staged(64, both, |d| d.fill(0x22)).unwrap(), TxOutcome::Submitted);
        }
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        assert_eq!(spy_stats(), (0, 0, 0, 0));
        for _ in 0..5 {
            drop(unsafe { TestTx::dequeue_one() });
        }

        io.fast_free_tx = false;
        unsafe { ntcp_test_tx_prepare_spy_reset() };
        for _ in 0..5 {
            assert_eq!(
                io.transmit_fast_path_in_place_staged(64, FastPathTxFlags::default(), |d| d.fill(0x23)).unwrap(),
                TxOutcome::Submitted,
            );
        }
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        assert_eq!(spy_stats(), (0, 0, 0, 0));
        for _ in 0..5 {
            drop(unsafe { TestTx::dequeue_one() });
        }
        drop(_guard);
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);
    }

    // 3. Error cases & backpressure (ring full, pool exhausted, single-mbuf low-pool fallback).
    {
        let mut io = new_io();
        (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
        let no_offload = FastPathTxFlags::default();
        let offload_cases = [
            FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: false },
            FastPathTxFlags { ipv4_checksum_offload: false, tcp_checksum_offload: true },
            FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true },
        ];
        assert!(matches!(io.transmit_fast_path_in_place_staged(0, no_offload, |_| unreachable!()), Err(TransmitError::InvalidInput)));
        for flags in offload_cases {
            assert!(matches!(io.transmit_fast_path_in_place_staged(0, flags, |_| unreachable!()), Err(TransmitError::InvalidInput)));
            assert!(matches!(io.transmit_fast_path_in_place_staged(1, flags, |_| unreachable!()), Err(TransmitError::InvalidInput)));
            assert!(matches!(io.transmit_fast_path_in_place_staged(53, flags, |_| unreachable!()), Err(TransmitError::InvalidInput)));
        }
        let over_room = usize::from(io.pool_room) + 1;
        for bad_len in [over_room, MAX_PACKET_LEN, MAX_PACKET_LEN + 1] {
            assert!(matches!(io.transmit_fast_path_in_place_staged(bad_len, no_offload, |_| unreachable!()), Err(TransmitError::Unsupported)));
            assert!(matches!(io.transmit_fast_path_in_place_staged(bad_len, offload_cases[2], |_| unreachable!()), Err(TransmitError::Unsupported)));
        }
        assert_eq!((io.tx_staged(), io.tx_stage.alloc_count, unsafe { ntcp_test_available() }), (0, 0, 1023));

        // Exact 54B frame with offload is valid and zero-padded to 60B.
        assert_eq!(
            io.transmit_fast_path_in_place_staged(54, offload_cases[2], |d| d.fill(0x54)).unwrap(),
            TxOutcome::Submitted,
        );
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        let tx54 = unsafe { TestTx::dequeue_one() };
        let exp_both = expected_ol(io.mbuf_tx_layout, offload_cases[2]);
        assert_eq!((tx54.info.pkt_len, tx54.info.ol_flags, tx54.info.l2_len, tx54.info.l3_len), (60, exp_both.0, 14, 20));
        let wire54 = tx54.read();
        assert_eq!((&wire54[..54], &wire54[54..60]), (&[0x54; 54][..], &[0u8; 6][..]));
        drop(tx54);
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);

        // Pool exhaustion (0 mbufs) -> WouldBlock without calling write, tx_nombuf incremented.
        // Low-pool (1 mbuf) -> single-mbuf fallback succeeds with exact offload metadata.
        let mut io = new_io();
        (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
        let nombuf0 = io.tx_nombuf();
        unsafe { ntcp_test_hold(0) };
        assert_eq!(
            io.transmit_fast_path_in_place_staged(64, offload_cases[2], |_| unreachable!("write must not run on nombuf")).unwrap(),
            TxOutcome::WouldBlock,
        );
        assert_eq!((io.tx_nombuf(), io.tx_staged(), unsafe { ntcp_test_available() }), (nombuf0 + 1, 0, 0));
        unsafe { ntcp_test_release() };

        unsafe { ntcp_test_hold(1) };
        assert_eq!(
            io.transmit_fast_path_in_place_staged(64, offload_cases[2], |d| d.fill(0x61)).unwrap(),
            TxOutcome::Submitted,
        );
        assert_eq!((io.tx_stage.alloc_count, io.tx_staged(), unsafe { ntcp_test_available() }), (0, 1, 0));
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        let tx_low = unsafe { TestTx::dequeue_one() };
        assert_eq!((tx_low.info.pkt_len, tx_low.info.ol_flags, tx_low.info.l2_len, tx_low.info.l3_len), (64, exp_both.0, 14, 20));
        assert_eq!(tx_low.read(), vec![0x61; 64]);
        drop(tx_low);
        unsafe { ntcp_test_release() };
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);

        // Ring + stage full -> WouldBlock without invoking write or incrementing tx_nombuf.
        let mut io = new_io();
        (io.tx_ipv4_checksum, io.tx_checksum) = (true, true);
        let nombuf_before = io.tx_nombuf();
        let frames = unsafe {
            fill_ring(&mut io, |io| {
                io.transmit_fast_path_in_place_staged(64, offload_cases[2], |d| d.fill(0x44)).unwrap()
            })
        };
        assert_eq!(
            io.transmit_fast_path_in_place_staged(64, offload_cases[2], |_| unreachable!("write must not run when full")).unwrap(),
            TxOutcome::WouldBlock,
        );
        assert_eq!(io.tx_nombuf(), nombuf_before);
        unsafe {
            drain_ring(&mut io, frames, |_| {
                let tx = TestTx::dequeue_one();
                assert_eq!((tx.info.pkt_len, tx.read().as_slice()), (64, &[0x44; 64][..]));
            });
        }
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);
    }

    // 4. > 64 consecutive frames (80 frames) auto-flushing across stage (32) + alloc-cache (32) boundaries.
    {
        let mut io = new_io();
        (io.tx_ipv4_checksum, io.tx_checksum, io.fast_free_tx) = (true, true, true);
        let flags = FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true };
        let exp = expected_ol(io.mbuf_tx_layout, flags);
        let total_frames = 80usize;
        let mut received = Vec::with_capacity(total_frames);
        let stats_before = io.tx_queue_stats().clone();

        for seq in 0..total_frames {
            let len = 54 + (seq % 75); // 54..=128
            loop {
                match io
                    .transmit_fast_path_in_place_staged(len, flags, |dst| {
                        dst[0] = seq as u8;
                        dst[1] = len as u8;
                        for (j, b) in dst[2..].iter_mut().enumerate() {
                            *b = (seq as u8).wrapping_mul(7).wrapping_add(j as u8);
                        }
                    })
                    .unwrap()
                {
                    TxOutcome::Submitted => break,
                    TxOutcome::WouldBlock => {
                        while let Some(tx) = unsafe { TestTx::dequeue() } {
                            received.push((tx.info, tx.read()));
                        }
                    }
                    TxOutcome::Rejected => panic!("unexpected Rejected"),
                }
            }
            // Drain ring opportunistically once auto-flush pushes a burst into the 7-slot ring.
            while let Some(tx) = unsafe { TestTx::dequeue() } {
                received.push((tx.info, tx.read()));
            }
        }
        // Only auto-flushes occurred so far: nonempty_flushes must still equal baseline.
        assert_eq!(io.tx_queue_stats().nonempty_flushes, stats_before.nonempty_flushes);
        assert!(io.tx_bursts() >= 2, "expected at least 2 auto-flushes across 80 frames");

        while io.tx_staged() > 0 || unsafe { ntcp_test_tx_count() } > 0 {
            while let Some(tx) = unsafe { TestTx::dequeue() } {
                received.push((tx.info, tx.read()));
            }
            if io.tx_staged() > 0 {
                io.flush_fast_path_staged().unwrap();
            }
        }
        assert_eq!(received.len(), total_frames);
        for (seq, (info, wire)) in received.iter().enumerate() {
            let len = 54 + (seq % 75);
            let wire_len = len.max(60);
            assert_eq!(
                (info.pkt_len as usize, info.nb_segs, info.ol_flags, info.l2_len, info.l3_len),
                (wire_len, 1, exp.0, 14, 20),
                "seq={seq}"
            );
            assert_eq!((wire[0], wire[1]), (seq as u8, len as u8), "order mismatch at seq={seq}");
            for (j, &b) in wire[2..len].iter().enumerate() {
                assert_eq!(b, (seq as u8).wrapping_mul(7).wrapping_add(j as u8));
            }
            assert!(wire[len..wire_len].iter().all(|&b| b == 0));
        }
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);
    }

    // 5. Panic safety inside `write` closure: zero mbufs leaked on unwind (both warm cache and cold refill).
    {
        // Case A: warm cache (`alloc_count > 0`) before panic.
        let mut io = new_io();
        let no_offload = FastPathTxFlags::default();
        assert_eq!(
            io.transmit_fast_path_in_place_staged(64, no_offload, |d| d.fill(0x11)).unwrap(),
            TxOutcome::Submitted,
        );
        let alloc_before = io.tx_stage.alloc_count;
        let staged_before = io.tx_staged();
        assert_eq!((alloc_before, staged_before), ((TX_ALLOC_CACHE_LEN - 1) as u16, 1));
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = io.transmit_fast_path_in_place_staged(64, no_offload, |d| {
                d.fill(0xee);
                panic!("simulated writer panic (warm cache)");
            });
        }));
        assert!(unwound.is_err());
        assert_eq!((io.tx_stage.alloc_count, io.tx_staged()), (alloc_before, staged_before));

        // Subsequent <60B transmit reuses the same mbuf cleanly and zero-pads over the 0xee bytes.
        assert_eq!(
            io.transmit_fast_path_in_place_staged(54, no_offload, |d| d.fill(0x22)).unwrap(),
            TxOutcome::Submitted,
        );
        assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
        let tx0 = unsafe { TestTx::dequeue_one() };
        let tx1 = unsafe { TestTx::dequeue_one() };
        assert_eq!(tx0.read(), vec![0x11; 64]);
        let w1 = tx1.read();
        assert_eq!((w1.len(), &w1[..54], &w1[54..60]), (60, &[0x22; 54][..], &[0u8; 6][..]));
        drop((tx0, tx1, io));
        assert_eq!(unsafe { ntcp_test_available() }, 1023);

        // Case B: cold cache (`alloc_count == 0`) triggers refill, then `write` panics.
        let mut io = new_io();
        assert_eq!(io.tx_stage.alloc_count, 0);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = io.transmit_fast_path_in_place_staged(64, no_offload, |d| {
                d.fill(0xdd);
                panic!("simulated writer panic (post-refill)");
            });
        }));
        assert!(unwound.is_err());
        assert_eq!((io.tx_stage.alloc_count, io.tx_staged()), (TX_ALLOC_CACHE_LEN as u16, 0));
        drop(io);
        assert_eq!(unsafe { ntcp_test_available() }, 1023);
    }
}

unsafe fn tx_prepare_batching_and_rejection(mut io: Dpdk) {
    let port = io.port;
    struct SpyGuard(u16);
    impl Drop for SpyGuard {
        fn drop(&mut self) {
            unsafe { ntcp_test_tx_prepare_spy_remove(self.0) };
        }
    }
    unsafe { ntcp_test_tx_prepare_spy_install(port) };
    let _guard = SpyGuard(port);

    let spy_stats = || {
        let (mut calls, mut pkts, mut max_burst, mut doubles) = (0u32, 0u32, 0u32, 0u32);
        unsafe { ntcp_test_tx_prepare_spy_stats(&mut calls, &mut pkts, &mut max_burst, &mut doubles) };
        (calls, pkts, max_burst, doubles)
    };

    (io.tx_ipv4_checksum, io.tx_checksum, io.fast_free_tx) = (true, true, false);
    let hdr = build_tcp_header(false, 20, 14, true);
    let payload = b"batched-tx-prep";
    let fp_flags = FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: true };

    // 1. 7 staged packets (fits TX ring) -> flush runs rte_eth_tx_prepare ONCE with nb_pkts == 7.
    unsafe { ntcp_test_tx_prepare_spy_reset() };
    for _ in 0..7 {
        assert_eq!(io.transmit_fast_path_copy_staged(&hdr, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(spy_stats(), (0, 0, 0, 0));
    assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
    assert_eq!(spy_stats(), (1, 7, 7, 0));
    for _ in 0..7 {
        let tx = unsafe { TestTx::dequeue_one() };
        assert_eq!(tx.info.pkt_len as usize, hdr.len() + payload.len());
    }

    // 2. Partial TX ring backpressure (16 staged > 7-slot TX ring):
    //    tx_prepare runs ONCE with 16; subsequent flushes of leftovers NEVER re-prepare!
    unsafe { ntcp_test_tx_prepare_spy_reset() };
    let mut held = Vec::new();
    for seq in 0..16u8 {
        let mut h = hdr.clone();
        h[0] = seq;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(spy_stats(), (0, 0, 0, 0));
    assert_eq!(io.flush_fast_path_staged().unwrap(), 9);
    assert_eq!(spy_stats(), (1, 16, 16, 0));
    while held.len() < 16 {
        while let Some(tx) = unsafe { TestTx::dequeue() } {
            let wire = tx.read();
            assert_eq!(wire[0], held.len() as u8);
            held.push(tx);
        }
        if io.tx_staged() > 0 {
            io.flush_fast_path_staged().unwrap();
        }
    }
    assert_eq!(spy_stats(), (1, 16, 16, 0));
    drop(held);

    // 3. Auto-flush at NTCP_TX_STAGE (32) + explicit flush of 6 -> 2 prepare calls (max_burst == 32).
    unsafe { ntcp_test_tx_prepare_spy_reset() };
    let mut held = Vec::new();
    for seq in 0..32u8 {
        let mut h = hdr.clone();
        h[0] = seq;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    // 32nd packet auto-flushed; TX ring took 7, 25 remain staged (already prepared!).
    assert_eq!(io.tx_staged(), 25);
    assert_eq!(spy_stats(), (1, 32, 32, 0));
    while io.tx_staged() > 0 || unsafe { ntcp_test_tx_count() } > 0 {
        while let Some(tx) = unsafe { TestTx::dequeue() } {
            let wire = tx.read();
            assert_eq!(wire[0], held.len() as u8);
            held.push(tx);
        }
        if io.tx_staged() > 0 {
            io.flush_fast_path_staged().unwrap();
        }
    }
    assert_eq!(held.len(), 32);
    for seq in 32..38u8 {
        let mut h = hdr.clone();
        h[0] = seq;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
    while let Some(tx) = unsafe { TestTx::dequeue() } {
        let wire = tx.read();
        assert_eq!(wire[0], held.len() as u8);
        held.push(tx);
    }
    assert_eq!(held.len(), 38);
    assert_eq!(spy_stats(), (2, 38, 32, 0));
    drop(held);

    // 4. Mixed fast-path offload + slow-path transmit_packet offload in the same stage:
    //    slow-path prepares itself once, preceding fast-path packets prepared once, zero doubles.
    unsafe { ntcp_test_tx_prepare_spy_reset() };
    let mut held = Vec::new();
    for seq in 0..3u8 {
        let mut h = hdr.clone();
        h[0] = seq;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    let mut slow_hdr = hdr.clone();
    slow_hdr[0] = 3;
    let slow_req = TransmitRequest { ipv4_checksum_offload: true, tcp_checksum_offload: true, ..Default::default() };
    assert_eq!(io.transmit_packet(&TxPacket { header: &slow_hdr, payload: &[] }, slow_req).unwrap(), TxOutcome::Submitted);
    for seq in 4..6u8 {
        let mut h = hdr.clone();
        h[0] = seq;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
    while let Some(tx) = unsafe { TestTx::dequeue() } {
        let wire = tx.read();
        assert_eq!(wire[0], held.len() as u8);
        held.push(tx);
    }
    assert_eq!(held.len(), 6);
    // Calls: slow_pkt (1) + preceding fast_pkts (3) + trailing fast_pkts (2) = 3 calls, 6 pkts, 0 doubles.
    assert_eq!(spy_stats(), (3, 6, 3, 0));
    drop(held);

    // 5. fast_free_tx == true skips tx_prepare completely (0 calls).
    unsafe { ntcp_test_tx_prepare_spy_reset() };
    io.fast_free_tx = true;
    for _ in 0..5 {
        assert_eq!(io.transmit_fast_path_copy_staged(&hdr, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
    assert_eq!(spy_stats(), (0, 0, 0, 0));
    for _ in 0..5 {
        drop(unsafe { TestTx::dequeue_one() });
    }

    // 6. Fault-injected tx_prepare rejecting packets at positions 0, 2, 5 of 6:
    //    packets 1, 3, 4 transmit intact in exact order; rejected mbufs freed with zero leaks.
    unsafe {
        ntcp_test_tx_prepare_spy_reset();
        ntcp_test_tx_prepare_spy_set_reject_byte(0xee);
    }
    io.fast_free_tx = false;
    let markers = [0xeeu8, 0x11, 0xee, 0x33, 0x44, 0xee];
    for &mark in &markers {
        let mut h = hdr.clone();
        h[0] = mark;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
    let mut got = Vec::new();
    while let Some(tx) = unsafe { TestTx::dequeue() } {
        got.push(tx.read()[0]);
    }
    assert_eq!(got, vec![0x11, 0x33, 0x44]);
    let (_, pkts, _, doubles) = spy_stats();
    assert_eq!((pkts, doubles), (3, 0));

    // Also verify all-rejected burst drops cleanly without leaking or sending garbage.
    unsafe {
        ntcp_test_tx_prepare_spy_reset();
        ntcp_test_tx_prepare_spy_set_reject_byte(0xee);
    }
    for _ in 0..3 {
        let mut h = hdr.clone();
        h[0] = 0xee;
        assert_eq!(io.transmit_fast_path_copy_staged(&h, payload, fp_flags).unwrap(), TxOutcome::Submitted);
    }
    assert_eq!(io.flush_fast_path_staged().unwrap(), 0);
    assert!(unsafe { TestTx::dequeue() }.is_none());
    drop(io);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);
}

unsafe fn rx_lro_and_rss_forwarding(mut io: Dpdk) {
    io.set_rx_frame_budget(Some(512));
    let (single_lro, scatter_lro, plain_rss) = (vec![0x61u8; 64], vec![0x72u8; 300], vec![0x83u8; 64]);
    let inject = |pkt: &[u8], mss, hash| assert_eq!(unsafe { ntcp_test_inject_lro_rss(pkt.as_ptr(), pkt.len() as u32, mss, hash, 1, 1) }, 0);

    // 1. rx_lro == false rejects RTE_MBUF_F_RX_LRO.
    assert!(!io.rx_lro_enabled());
    inject(&single_lro, 32, 0x1111_2222);
    let (mut scratch, mut frame, mut meta) = (vec![0u8; 1024], None, ReceivedPacket::default());
    assert_eq!(io.receive_frame(&mut scratch, &mut frame).unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert!(frame.is_none());

    // 2. Single-seg LRO defers out of unannotated path and surfaces via receive_frame_into.
    (io.rx_lro, io.rx_checksum) = (true, true);
    assert!(io.rx_lro_enabled());
    inject(&single_lro, 32, 0x1234_5678);
    assert_eq!(io.consume_unannotated_frame_with_rss(|_, _, _| panic!("LRO must defer")), BorrowedFrame::Deferred);
    assert!(io.receive_frame_into(&mut scratch, &mut frame, &mut meta).unwrap());
    let f = frame.take().unwrap();
    assert!(!f.is_heap() && f.as_slice() == single_lro.as_slice());
    assert_eq!((meta.tcp_segment_size, meta.l4_checksum, io.last_rx_rss_hash()), (std::num::NonZeroU16::new(32), RxChecksum::Good, Some(0x1234_5678)));
    drop(f);

    // 3. Plain RSS packet consumed directly with hash + checksum.
    inject(&plain_rss, 0, 0xabcd_ef01);
    let (mut seen_rss, mut seen_csum) = (None, RxChecksum::Unknown);
    assert_eq!(
        io.consume_unannotated_frame_with_rss(|b, c, r| { assert_eq!(b, plain_rss.as_slice()); seen_csum = c; seen_rss = r; true }),
        BorrowedFrame::Consumed
    );
    assert_eq!((seen_rss, seen_csum), (Some(0xabcd_ef01), RxChecksum::Good));

    // 4. Scattered LRO via receive_frame_into and receive_rx_burst -> promote_rx_slot_with_metadata.
    inject(&scatter_lro, 100, 0xdead_beef);
    assert!(io.receive_frame_into(&mut scratch, &mut frame, &mut meta).unwrap());
    let f = frame.take().unwrap();
    assert!(f.is_heap() && f.as_slice() == scatter_lro.as_slice());
    assert_eq!((meta.tcp_segment_size, meta.l4_checksum, io.last_rx_rss_hash()), (std::num::NonZeroU16::new(100), RxChecksum::Good, Some(0xdead_beef)));
    drop(f);

    inject(&scatter_lro, 144, 0xfeed_face);
    let mut slots = [RxBurstSlot::default(); 8];
    assert_eq!(io.receive_rx_burst(&mut slots).unwrap(), 1);
    assert!(slots[0].data.is_null());
    let (promoted, pmeta) = io.promote_rx_slot_with_metadata(slots[0].slot_token).unwrap().unwrap();
    assert_eq!((promoted.as_slice(), pmeta.tcp_segment_size, pmeta.l4_checksum, io.last_rx_rss_hash()), (scatter_lro.as_slice(), std::num::NonZeroU16::new(144), RxChecksum::Good, Some(0xfeed_face)));
    io.release_rx_burst(1);
}

struct Peer {
    incoming: Rc<RefCell<VecDeque<Vec<u8>>>>,
    outgoing: Rc<RefCell<VecDeque<Vec<u8>>>>,
}
impl PacketIo for Peer {
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(frame) = self.incoming.borrow_mut().pop_front() else { return Ok(None); };
        out[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }
    fn transmit(&mut self, frame: &[u8]) -> io::Result<TxOutcome> {
        self.outgoing.borrow_mut().push_back(frame.to_vec());
        Ok(TxOutcome::Submitted)
    }
}

fn sum(mut acc: u32, bytes: &[u8]) -> u32 {
    for word in bytes.chunks(2) {
        acc += u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
    }
    acc
}
fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff { acc = (acc & 0xffff) + (acc >> 16); }
    !(acc as u16)
}
fn cut(frame: &[u8], mss: usize) -> Vec<Vec<u8>> {
    let tcp = 34;
    let payload = tcp + usize::from(frame[tcp + 12] >> 4) * 4;
    let data = &frame[payload..];
    let count = data.len().div_ceil(mss);
    let seq = u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap());
    (0..count)
        .map(|n| {
            let mut s = frame[..payload].to_vec();
            s.extend_from_slice(&data[n * mss..((n + 1) * mss).min(data.len())]);
            let ip_len = (s.len() - 14) as u16;
            s[16..18].copy_from_slice(&ip_len.to_be_bytes());
            s[24..26].fill(0);
            let ip_csum = fold(sum(0, &s[14..tcp]));
            s[24..26].copy_from_slice(&ip_csum.to_be_bytes());
            s[tcp + 4..tcp + 8].copy_from_slice(&seq.wrapping_add((n * mss) as u32).to_be_bytes());
            if n + 1 != count { s[tcp + 13] &= !0x09; }
            if n != 0 { s[tcp + 13] &= !0x80; }
            s[tcp + 16..tcp + 18].fill(0);
            let pseudo = sum(sum(sum(0, &s[26..34]), &[0, 6]), &((s.len() - tcp) as u16).to_be_bytes());
            let tcp_csum = fold(sum(pseudo, &s[tcp..]));
            s[tcp + 16..tcp + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            s
        })
        .collect()
}

fn net_cfg(addr: &str, side: u8, cap: Option<usize>, nagle: bool) -> NetworkConfig {
    let mut cfg = NetworkConfig::new(addr.parse().unwrap(), 1500, 256 << 20);
    cfg.tcp.max_connections = 2;
    if let Some(c) = cap {
        cfg.tcp.connection.send_capacity = c;
        cfg.tcp.connection.receive_capacity = c;
    }
    cfg.tcp.connection.nagle = nagle;
    cfg.link = Link::Ethernet {
        local_mac: [2, 0, 0, 0, 0, side],
        next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 0, 3 - side]),
    };
    cfg
}

struct NetPair {
    a: Network<Dpdk>,
    b: Network<Peer>,
    incoming: Rc<RefCell<VecDeque<Vec<u8>>>>,
    outgoing: Rc<RefCell<VecDeque<Vec<u8>>>>,
    backlog: VecDeque<Vec<u8>>,
    listener: ListenerId,
    client: ConnId,
}

impl NetPair {
    fn new(
        io: Dpdk,
        mut ca: NetworkConfig,
        mut cb: NetworkConfig,
        peer_addr: &str,
        port: u16,
        seeds: (u8, u8),
        auto_headroom: bool,
    ) -> Self {
        let (incoming, outgoing) = (Rc::default(), Rc::default());
        let peer = Peer { incoming: Rc::clone(&incoming), outgoing: Rc::clone(&outgoing) };
        if auto_headroom {
            let hr = |c: &NetworkConfig| 2 * (72 * c.tcp.connection.send_capacity + 65536);
            ca.tcp.max_buffer_bytes = ca.buffer_budget(2, &io).unwrap() + hr(&ca);
            cb.tcp.max_buffer_bytes = cb.buffer_budget(2, &peer).unwrap() + hr(&cb);
        }
        let mut a = Network::new(ca, io, [seeds.0; 32], 0).unwrap();
        let mut b = Network::new(cb, peer, [seeds.1; 32], 0).unwrap();
        let listener = b.listen(port, 1).unwrap();
        let client = a.connect(format!("{peer_addr}:{port}").parse().unwrap()).unwrap();
        Self { a, b, incoming, outgoing, backlog: VecDeque::new(), listener, client }
    }

    fn pump_b_to_a(&mut self, strict: bool) {
        self.backlog.extend(self.outgoing.borrow_mut().drain(..));
        while let Some(pkt) = self.backlog.front() {
            let rc = unsafe { ntcp_test_inject(pkt.as_ptr(), pkt.len() as u32) };
            if rc != 0 {
                assert!(!strict, "unexpected ntcp_test_inject failure");
                break;
            }
            self.backlog.pop_front();
        }
    }

    fn take_ring_to_b(&mut self, frame: &mut [u8], mut on_frame: impl FnMut(&[u8], u32)) {
        loop {
            let mut mss = 0;
            let len = unsafe { ntcp_test_take(frame.as_mut_ptr(), frame.len() as u32, &mut mss) };
            if len == 0 { break; }
            let slice = &frame[..len as usize];
            on_frame(slice, mss);
            if mss == 0 {
                self.incoming.borrow_mut().push_back(slice.to_vec());
            } else {
                self.incoming.borrow_mut().extend(cut(slice, mss as usize));
            }
        }
    }

    fn drain_residual(&mut self, base_now: u64, budget: WorkBudget, use_tx_dequeue: bool) {
        let mut frame = vec![0; MAX_PACKET_LEN];
        for step in 0..4 {
            drive_step(&mut self.a, base_now + step, budget);
            if use_tx_dequeue {
                while unsafe { TestTx::dequeue() }.is_some() {}
            } else {
                let mut mss = 0;
                while unsafe { ntcp_test_take(frame.as_mut_ptr(), frame.len() as u32, &mut mss) } != 0 {}
            }
        }
    }
}

unsafe fn segmented_network(mut io: Dpdk) {
    io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
    let mut ca = net_cfg("10.74.0.1", 1, Some(256 * 1024), true);
    ca.tx_timestamp_phases = 64;
    let cb = net_cfg("10.74.0.2", 2, Some(256 * 1024), true);
    let mut net = NetPair::new(io, ca, cb, "10.74.0.2", 9000, (1, 2), true);

    let data: Vec<u8> = (0..300_000).map(|i| (i * 7 % 251) as u8).collect();
    let budget = WorkBudget::new(64, 64, 64, 64);
    let (mut server, mut sent, mut received) = (None, 0, Vec::new());
    let (mut frame, mut out) = (vec![0; MAX_PACKET_LEN], vec![0; 65536]);
    let (mut aggregates, mut blocked, mut holding) = (0, 0, false);
    let (mut writes, mut targets, mut events) = (0u64, Vec::new(), Vec::new());
    let mut stamps = [TimestampEvent {
        connection: net.client,
        observation: TxTimestampEvent {
            cookie: u64::MAX, target: 0, stage: TxTimestampStage::Scheduled,
            source: TxTimestampSource::Software, outcome: TxTimestampOutcome::Cancelled,
        },
    }; 16];

    for step in 1..20_000u64 {
        let now = step * 1000;
        let timestamps = NativeTsReq { cookie: writes, scheduled: true, acknowledged: true, ..Default::default() };
        let req = &data[sent..(sent + 65536).min(data.len())];
        if !req.is_empty() && let Ok(r) = net.a.try_write(net.client, req, WriteOptions { timestamps }) {
            sent += r.accepted;
            targets.push((writes, r.range.end - 1));
            writes += 1;
        }
        let pressure = net.a.stack_counters().backend_backpressure;
        drive_step(&mut net.a, now, budget);
        blocked += usize::from(net.a.stack_counters().backend_backpressure > pressure);
        if holding && blocked != 0 {
            unsafe { ntcp_test_release() };
            holding = false;
        }
        loop {
            let report = net.a.drain_timestamps(&mut stamps);
            events.extend(stamps[..report.written].iter().map(|e| e.observation));
            if !report.more { break; }
        }
        net.take_ring_to_b(&mut frame, |f, mss| if mss != 0 { aggregates += 1; assert!(f.len() > 1514); });
        if aggregates != 0 && blocked == 0 && !holding {
            unsafe { ntcp_test_hold(16) };
            holding = true;
        }
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(false);
        server = server.or_else(|| net.b.accept(net.listener).ok());
        if let Some(s) = server {
            while let Ok(ReadOutcome::Data { len, .. }) = net.b.try_read(s, &mut out) {
                received.extend_from_slice(&out[..len]);
            }
        }
        if received.len() == data.len() && events.len() == 2 * targets.len() { break; }
    }
    assert_eq!(received, data);
    assert!(targets.len() > 1 && events.len() == 2 * targets.len());
    for &(cookie, target) in &targets {
        for stage in [TxTimestampStage::Scheduled, TxTimestampStage::Acknowledged] {
            let mut m = events.iter().filter(|o| o.cookie == cookie && o.stage == stage);
            let ev = m.next().unwrap();
            assert!(m.next().is_none() && ev.target == target && matches!(ev.outcome, TxTimestampOutcome::Recorded { .. }));
        }
    }
    assert!(!holding && aggregates > 0 && blocked > 0);
    assert_eq!(net.a.stack_counters().segmented, aggregates as u64);
    net.drain_residual(30_000_000, budget, false);
}

unsafe fn checksummed_network(mut io: Dpdk, offload: bool) {
    assert_eq!(io.enable_tx_checksum().unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert!(!io.tcp_checksum_offload());
    assert_eq!(io.transmit_tcp_checksum_offload(&[0; 64]).unwrap_err().kind(), io::ErrorKind::Unsupported);
    io.tx_checksum = offload;
    assert_eq!(io.tcp_checksum_offload(), offload);

    let mut net = NetPair::new(io, net_cfg("10.75.0.1", 1, None, true), net_cfg("10.75.0.2", 2, None, true), "10.75.0.2", 9000, (1, 2), false);
    assert_eq!(net.a.config().tcp.connection.tcp_checksum_offload, offload);
    let data: Vec<u8> = (0..100_000).map(|i| (i * 13 % 251) as u8).collect();
    let budget = WorkBudget::new(64, 64, 64, 64);
    let (mut server, mut sent, mut received, mut frames) = (None, 0, Vec::new(), 0);
    let (mut frame, mut out) = (vec![0; MAX_PACKET_LEN], vec![0; 65536]);
    let before = unsafe { ntcp_test_checksummed() };
    for step in 1..20_000u64 {
        let now = step * 1000;
        if sent < data.len() && let Ok(r) = net.a.try_write(net.client, &data[sent..], WriteOptions::default()) {
            sent += r.accepted;
        }
        drive_step(&mut net.a, now, budget);
        net.take_ring_to_b(&mut frame, |_, mss| { assert_eq!(mss, 0); frames += 1; });
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(true);
        server = server.or_else(|| net.b.accept(net.listener).ok());
        if let Some(s) = server {
            while let Ok(ReadOutcome::Data { len, .. }) = net.b.try_read(s, &mut out) {
                received.extend_from_slice(&out[..len]);
            }
        }
        if received.len() == data.len() { break; }
    }
    assert_eq!((received, net.b.stack_counters().tcp_checksum_errors), (data, 0));
    assert_eq!(unsafe { ntcp_test_checksummed() } - before, if offload { frames } else { 0 });
    assert!(frames > 70);
    net.drain_residual(30_000_000, budget, false);
}

unsafe fn burst_network(io: Dpdk) {
    let mut ca = net_cfg("10.76.0.1", 1, None, true);
    // Exercise ordinary TX batching. The fast path flushes after eight packets.
    ca.rx_timestamp_ranges = 1;
    let mut net = NetPair::new(io, ca, net_cfg("10.76.0.2", 2, None, true), "10.76.0.2", 9000, (1, 2), false);
    assert!(!net.a.fast_path_supported());
    let budget = WorkBudget::new(64, 64, 64, 64);
    let mut frame = vec![0; MAX_PACKET_LEN];
    let incoming = Rc::clone(&net.incoming);
    let mut take_seqs = |forward: bool| {
        let mut seqs = Vec::new();
        loop {
            let mut mss = 0;
            let len = unsafe { ntcp_test_take(frame.as_mut_ptr(), frame.len() as u32, &mut mss) };
            if len == 0 { return seqs; }
            let f = &frame[..len as usize];
            seqs.push(u32::from_be_bytes(f[38..42].try_into().unwrap()));
            if forward { incoming.borrow_mut().push_back(f.to_vec()); }
        }
    };
    let (mut now, mut server) = (0u64, None);
    for _ in 0..20 {
        now += 1_000;
        drive_step(&mut net.a, now, budget);
        take_seqs(true);
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(true);
        server = server.or_else(|| net.b.accept(net.listener).ok());
    }
    assert!(server.is_some());
    let bursts = |a: &Network<Dpdk>| (a.backend().tx_bursts(), a.backend().tx_burst_packets());

    let data = vec![7; 4 * 1448];
    assert_eq!(net.a.try_write(net.client, &data, WriteOptions::default()).unwrap().accepted, data.len());
    assert_eq!(unsafe { ntcp_test_tx_count() }, 0);
    let (before, packets) = bursts(&net.a);
    let report = net.a.push(net.client, now).unwrap();
    assert!(report.transmitted >= 4 && !report.more_work);
    assert_eq!((net.a.backend().tx_staged(), unsafe { ntcp_test_tx_count() } as usize), (0, report.transmitted));
    assert_eq!(bursts(&net.a), (before + 1, packets + report.transmitted as u64));
    for _ in 0..4 {
        now += 1_000;
        take_seqs(true);
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(true);
        drive_step(&mut net.a, now, budget);
    }
    take_seqs(true);

    let data = vec![9; 64 * 1448];
    assert!(net.a.try_write(net.client, &data, WriteOptions::default()).unwrap().accepted > 8 * 1448);
    let (before, packets) = bursts(&net.a);
    let report = net.a.drive(now, budget).unwrap();
    let sent = report.transmitted;
    assert!(sent > RING_SLOTS && report.more_work && net.a.next_deadline() == Some(now));
    assert_eq!((unsafe { ntcp_test_tx_count() } as usize, net.a.backend().tx_staged()), (RING_SLOTS, sent - RING_SLOTS));
    assert_eq!(bursts(&net.a), (before + 1, packets + RING_SLOTS as u64));
    let (mut sequences, mut drives) = (Vec::new(), 0);
    while net.a.backend().tx_staged() != 0 {
        sequences.extend(take_seqs(false));
        assert_eq!(net.a.drive(now, budget).unwrap().transmitted, 0);
        drives += 1;
    }
    sequences.extend(take_seqs(false));
    assert_eq!((drives, sequences.len()), ((sent - RING_SLOTS).div_ceil(RING_SLOTS), sent));
    assert!(sequences.is_sorted_by(|x, y| x < y));
    assert_eq!(bursts(&net.a), (before + 1 + drives as u64, packets + sent as u64));

    let empty = net.a.backend().tx_queue_stats().empty_flushes;
    assert_eq!(net.a.drive(now, budget).unwrap().transmitted, 0);
    assert_eq!((net.a.backend().tx_queue_stats().empty_flushes, bursts(&net.a).0), (empty + 1, before + 1 + drives as u64));
    net.drain_residual(30_000_000, budget, false);
}

unsafe fn pool_exhausted_network(io: Dpdk) {
    let mut net = NetPair::new(io, net_cfg("10.76.0.1", 1, None, true), net_cfg("10.76.0.2", 2, None, true), "10.76.0.2", 9000, (1, 2), false);
    let budget = WorkBudget::new(64, 64, 64, 64);
    let mut frame = vec![0; MAX_PACKET_LEN];
    let exchange = |net: &mut NetPair, frame: &mut [u8], now: u64| {
        drive_step(&mut net.a, now, budget);
        net.take_ring_to_b(frame, |_, _| {});
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(true);
    };
    let mut server = None;
    for step in 1..100u64 {
        exchange(&mut net, &mut frame, step * 1000);
        if let Ok(s) = net.b.accept(net.listener) { server = Some(s); break; }
    }
    let server = server.unwrap();
    exchange(&mut net, &mut frame, 200_000);
    let before = net.a.counters().unwrap();
    assert_eq!(before.tx_nombuf, 0);

    let data: Vec<u8> = (0..3000).map(|i| (i * 11 % 251) as u8).collect();
    assert_eq!(net.a.try_write(net.client, &data, WriteOptions::default()).unwrap().accepted, data.len());
    unsafe { ntcp_test_hold(0) };
    for _ in 0..3 { drive_step(&mut net.a, 300_000, budget); }
    assert_eq!(unsafe { ntcp_test_tx_count() }, 0);
    let held = net.a.counters().unwrap();
    assert!(held.tx_nombuf >= 3);
    assert_eq!(held.backend_backpressure - before.backend_backpressure, held.tx_nombuf);
    assert_eq!((held.transmitted, held.drops, held.discarded, held.rx_nombuf, held.rx_missed.unmeasured_reason()),
        (before.transmitted, before.drops, before.discarded, 0, Some("a DPDK queue alone does not read its port's imissed")));
    unsafe { ntcp_test_release() };

    let (mut received, mut out) = (Vec::new(), vec![0; 65536]);
    for step in 0..100u64 {
        exchange(&mut net, &mut frame, 300_000 + step * 1000);
        while let Ok(ReadOutcome::Data { len, .. }) = net.b.try_read(server, &mut out) {
            received.extend_from_slice(&out[..len]);
        }
        if received.len() == data.len() { break; }
    }
    assert_eq!(received, data);
    let after = net.a.counters().unwrap();
    assert_eq!((after.tx_nombuf, after.retransmitted_segments, after.loss_probes, after.drops), (held.tx_nombuf, 0, 0, before.drops));
    net.drain_residual(30_000_000, budget, false);
}

fn build_tcp_header(v6: bool, l4: usize, payload_len: usize, for_tso: bool) -> Vec<u8> {
    let l3 = if v6 { 40 } else { 20 };
    let mut hdr = vec![0u8; 14 + l3 + l4];
    hdr[12..14].copy_from_slice(&(if v6 { 0x86ddu16 } else { 0x0800 }).to_be_bytes());
    if v6 {
        (hdr[14], hdr[20]) = (0x60, 6);
        hdr[18..20].copy_from_slice(&((l4 + payload_len) as u16).to_be_bytes());
        hdr[22..38].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        hdr[38..54].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    } else {
        (hdr[14], hdr[23]) = (0x45, 6);
        hdr[16..18].copy_from_slice(&((20 + l4 + payload_len) as u16).to_be_bytes());
        hdr[26..34].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    }
    let tcp = 14 + l3;
    hdr[tcp..tcp + 4].copy_from_slice(&[12345u16.to_be_bytes(), 443u16.to_be_bytes()].concat());
    (hdr[tcp + 12], hdr[tcp + 13]) = (((l4 / 4) as u8) << 4, 0x10);
    if l4 > 20 { hdr[tcp + 20..tcp + l4].fill(1); }
    if !for_tso {
        let mut s = sum(0, if v6 { &hdr[22..54] } else { &hdr[26..34] }) + 6 + (l4 + payload_len) as u32;
        while s >> 16 != 0 { s = (s & 0xffff) + (s >> 16); }
        hdr[tcp + 16..tcp + 18].copy_from_slice(&(s as u16).to_be_bytes());
    }
    hdr
}

unsafe fn chunk_and_transmit_packet_ring_test(io: &mut Dpdk) {
    // 1. Default copybreak & heap fallback when shared_limit is None.
    assert_eq!(io.tx_copybreak(), DEFAULT_TX_COPYBREAK);
    assert!(io.shared_limit.is_none());
    assert!(!core::ptr::eq(io.tx_chunk_source().allocate().unwrap().vtable(), &chunk::DPDK_CHUNK_VTABLE));

    // 2. DpdkChunkSource lifecycle, alignment, bounded recycler, cross-thread survivor drop.
    {
        let mut src = chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE);
        assert_eq!((src.chunk_size(), src.cached_count()), (64 * 1024, 0));
        let mut c1 = src.allocate().unwrap();
        assert!(core::ptr::eq(c1.vtable(), &chunk::DPDK_CHUNK_VTABLE) && c1.as_ptr() as usize % 64 == 0);
        assert_eq!((chunk::chunk_refcnt(&c1), c1.append(b"hello dpdk chunk")), (1, 16));
        assert_eq!(ChunkSlice::new(&c1, 6..10).unwrap().bytes(), b"dpdk");
        let first_ptr = c1.as_ptr();
        drop(c1);
        assert_eq!(src.cached_count(), 1);
        let c2 = src.allocate().unwrap();
        assert_eq!((c2.as_ptr(), src.cached_count(), chunk::chunk_refcnt(&c2)), (first_ptr, 0, 1));
        drop(c2);

        let before = chunk::live_dpdk_chunks() - src.cached_count();
        let batch: Vec<_> = (0..chunk::CHUNK_RECYCLER_CAP + 4).map(|_| src.allocate().unwrap()).collect();
        assert_eq!(src.cached_count(), 0);
        drop(batch);
        assert_eq!(src.cached_count(), chunk::CHUNK_RECYCLER_CAP);
        // So many octets of EAL's memory stay without a chunk in use, and the source says so.
        assert_eq!((chunk::live_dpdk_chunks() - before) * src.chunk_size(), src.kept_bytes());

        let mut survivor = src.allocate().unwrap();
        survivor.append(&[0xab; 128]);
        drop(src);
        std::thread::spawn(move || assert_eq!(survivor.bytes(0..128), &[0xab; 128])).join().unwrap();
    }

    io.shared_limit = Some(8);
    let dpdk_chunk = io.tx_chunk_source().allocate().unwrap();
    assert!(core::ptr::eq(dpdk_chunk.vtable(), &chunk::DPDK_CHUNK_VTABLE) && dpdk_chunk.capacity() == 64 * 1024);
    drop(dpdk_chunk);

    // 3. Two-level refcount: drop TxChunk (and source) while TX mbuf holds extbuf.
    {
        let mut src = chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE);
        let mut c = src.allocate().unwrap();
        let payload_bytes: Vec<u8> = (0..700).map(|i| ((i * 31) % 251) as u8).collect();
        assert_eq!(c.append(&payload_bytes), 700);
        let (chunk_base, header, ext0) = (c.as_ptr(), [0x42u8; 54], io.tx_external());
        let tx = unsafe { submit_and_dequeue(io, &header, &[TxPart::Chunk(ChunkSlice::new(&c, 64..700).unwrap())], TransmitRequest::default()) };
        assert_eq!((io.tx_external(), chunk::chunk_refcnt(&c), io.tx_out()), (ext0 + 1, 2, 1));
        assert_eq!(io.reclaim_transmit(64).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!((tx.info.nb_segs, tx.info.pkt_len, tx.segs[0].len, tx.segs[0].external, tx.segs[1].len, tx.segs[1].external), (2, 690, 54, 0, 636, 1));
        assert_eq!(tx.segs[1].data, unsafe { chunk_base.add(64) }.cast());

        drop(c);
        assert_eq!((src.cached_count(), io.tx_out()), (0, 1));
        let wire = tx.read();
        assert_eq!((&wire[..54], &wire[54..]), (&header[..], &payload_bytes[64..700]));
        drop(tx);
        assert_eq!((src.cached_count(), io.tx_out(), io.reclaim_transmit(64).unwrap()), (1, 0, 0));

        let mut c2 = src.allocate().unwrap();
        assert_eq!((c2.as_ptr(), chunk::chunk_refcnt(&c2)), (chunk_base, 1));
        c2.append(&payload_bytes);
        let tx2 = unsafe { submit_and_dequeue(io, &header, &[TxPart::Chunk(ChunkSlice::new(&c2, 0..600).unwrap())], TransmitRequest::default()) };
        drop((c2, src));
        assert_eq!((&tx2.read()[54..], io.tx_out()), (&payload_bytes[..600], 1));
        drop(tx2);
        assert_eq!((io.tx_out(), unsafe { ntcp_test_available() }), (0, 1023));
    }

    // 4. Copybreak boundaries, short-frame zero-padding, I9 adjacent merge, mixed leases, NOMBUF unwind.
    {
        let mut src = chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE);
        let mut c = src.allocate().unwrap();
        let data: Vec<u8> = (0..1200).map(|i| (i % 239) as u8).collect();
        c.append(&data);
        let header = [0x11u8; 54];

        // 64 B and 512 B copy; 513 B extbuf; raising copybreak to 1024 moves 600 B back to copy.
        let tx = unsafe { submit_and_dequeue(io, &header, &[TxPart::Chunk(ChunkSlice::new(&c, 0..64).unwrap())], TransmitRequest::default()) };
        assert_eq!((chunk::chunk_refcnt(&c), tx.info.nb_segs, tx.has_ext(), io.tx_out(), io.reclaim_transmit(64).unwrap()), (1, 1, false, 0, 0));
        assert_eq!(&tx.read()[54..], &data[..64]);
        drop(tx);

        let ext0 = io.tx_external();
        let tx = unsafe { submit_and_dequeue(io, &header, &[TxPart::Chunk(ChunkSlice::new(&c, 0..512).unwrap())], TransmitRequest::default()) };
        assert_eq!((chunk::chunk_refcnt(&c), io.tx_external(), tx.info.pkt_len, tx.has_ext()), (1, ext0, 566, false));
        drop(tx);

        let tx = unsafe { submit_and_dequeue(io, &header, &[TxPart::Chunk(ChunkSlice::new(&c, 0..513).unwrap())], TransmitRequest::default()) };
        assert_eq!((chunk::chunk_refcnt(&c), io.tx_external(), tx.info.nb_segs, tx.segs[1].external, tx.segs[1].data), (2, ext0 + 1, 2, 1, c.as_ptr().cast()));
        drop(tx);
        assert_eq!(chunk::chunk_refcnt(&c), 1);

        io.set_tx_copybreak(1024);
        assert_eq!(io.tx_copybreak(), 1024);
        let tx = unsafe { submit_and_dequeue(io, &header, &[TxPart::Chunk(ChunkSlice::new(&c, 0..600).unwrap())], TransmitRequest::default()) };
        assert_eq!((chunk::chunk_refcnt(&c), tx.has_ext()), (1, false));
        drop(tx);

        // Short (<60 B) non-TSO frame padding on both copy and extbuf paths.
        io.set_tx_copybreak(DEFAULT_TX_COPYBREAK);
        let tx = unsafe { submit_and_dequeue(io, &[0x33u8; 54], &[], TransmitRequest::default()) };
        assert_eq!((tx.info.nb_segs, tx.info.pkt_len, tx.has_ext()), (1, 60, false));
        assert_eq!((&tx.read()[..54], &tx.read()[54..]), (&[0x33u8; 54][..], &[0u8; 6][..]));
        drop(tx);

        let (short_hdr, short_part) = ([0x22u8; 34], [TxPart::Chunk(ChunkSlice::new(&c, 10..20).unwrap())]);
        let tx = unsafe { submit_and_dequeue(io, &short_hdr, &short_part, TransmitRequest::default()) };
        assert_eq!((tx.info.nb_segs, tx.info.pkt_len, tx.has_ext()), (1, 60, false));
        let w = tx.read();
        assert_eq!((&w[..34], &w[34..44], &w[44..60]), (&short_hdr[..], &data[10..20], &[0u8; 16][..]));
        drop(tx);

        io.set_tx_copybreak(0);
        let tx = unsafe { submit_and_dequeue(io, &short_hdr, &short_part, TransmitRequest::default()) };
        assert_eq!((tx.info.nb_segs, tx.info.pkt_len, tx.segs[1].external, tx.segs[1].len, tx.segs[2].external, tx.segs[2].len), (3, 60, 1, 10, 0, 16));
        let w = tx.read();
        assert_eq!((&w[..34], &w[34..44], &w[44..60]), (&short_hdr[..], &data[10..20], &[0u8; 16][..]));
        drop(tx);

        // I9 adjacent merge (skipping empty parts).
        let merged = [
            TxPart::Chunk(ChunkSlice::new(&c, 0..300).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&c, 300..300).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&c, 300..700).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&c, 800..900).unwrap()),
        ];
        let tx = unsafe { submit_and_dequeue(io, &header, &merged, TransmitRequest::default()) };
        assert_eq!((chunk::chunk_refcnt(&c), tx.info.nb_segs, tx.segs[1].external, tx.segs[1].len, tx.segs[2].external, tx.segs[2].len), (3, 3, 1, 700, 1, 100));
        assert_eq!((tx.segs[1].data, tx.segs[2].data), (c.as_ptr().cast(), unsafe { c.as_ptr().add(800) }.cast()));
        drop(tx);
        assert_eq!(chunk::chunk_refcnt(&c), 1);

        // Mixed DPDK Chunk + DPDK Shared sub-slice + release callback.
        let mut buf = unsafe { DpdkBuffer::allocate(2048) }.unwrap();
        for (i, b) in buf.as_mut_slice().iter_mut().enumerate() { *b = ((i * 7 + 3) % 251) as u8; }
        let buf_ptr = buf.as_ref().as_ptr();
        let released = Arc::new(AtomicUsize::new(0));
        let rel_c = Arc::clone(&released);
        let sub = buf.freeze().slice(100..900).unwrap().with_release(move || { rel_c.fetch_add(1, Ordering::SeqCst); });
        let mixed = [TxPart::Chunk(ChunkSlice::new(&c, 0..400).unwrap()), TxPart::Shared(PayloadSlice::new(&sub, 50..350).unwrap())];
        let tx = unsafe { submit_and_dequeue(io, &header, &mixed, TransmitRequest::default()) };
        drop(sub);
        assert_eq!((released.load(Ordering::SeqCst), tx.info.nb_segs, tx.segs[1].len, tx.segs[2].len), (0, 3, 400, 300));
        assert_eq!((tx.segs[1].data, tx.segs[2].data), (c.as_ptr().cast(), unsafe { buf_ptr.add(150) }.cast()));
        drop(tx);
        assert_eq!(released.load(Ordering::SeqCst), 1);

        // Non-DPDK part falls back to copy path and counts under not_dma_backed.
        let heap = Payload::from_vec(vec![0x77; 200]);
        let fb = [TxPart::Chunk(ChunkSlice::new(&c, 0..100).unwrap()), TxPart::Shared(PayloadSlice::new(&heap, 0..200).unwrap())];
        let refusals = io.tx_copy_refusals();
        let tx = unsafe { submit_and_dequeue(io, &header, &fb, TransmitRequest::default()) };
        assert_eq!((chunk::chunk_refcnt(&c), tx.info.pkt_len, tx.has_ext()), (1, 354, false));
        let w = tx.read();
        assert_eq!((&w[54..154], &w[154..354]), (&data[..100], &[0x77; 200][..]));
        drop(tx);
        let r_after = io.tx_copy_refusals();
        assert_eq!(
            (r_after.head_room.packets - refusals.head_room.packets, r_after.segment_limit.packets - refusals.segment_limit.packets,
             r_after.not_dma_backed.packets - refusals.not_dma_backed.packets, r_after.not_dma_backed.bytes - refusals.not_dma_backed.bytes),
            (0, 0, 1, 300)
        );

        // NOMBUF on extbuf path restores refcnt & releases leases cleanly.
        let mut buf2 = unsafe { DpdkBuffer::allocate(1024) }.unwrap();
        buf2.as_mut_slice().fill(0x5c);
        let nombuf_rel = Arc::new(AtomicUsize::new(0));
        let rc = Arc::clone(&nombuf_rel);
        let p2 = buf2.freeze().with_release(move || { rc.fetch_add(1, Ordering::SeqCst); });
        let np = [TxPart::Chunk(ChunkSlice::new(&c, 0..600).unwrap()), TxPart::Shared(PayloadSlice::new(&p2, 0..300).unwrap())];
        for leave in [0u32, 1, 2] {
            let (before, ext0) = (io.device_counters().unwrap().tx_nombuf, io.tx_external());
            unsafe { ntcp_test_hold(leave) };
            assert_eq!(io.transmit_packet(&TxPacket { header: &header, payload: &np }, TransmitRequest::default()).unwrap(), TxOutcome::WouldBlock);
            assert_eq!((io.device_counters().unwrap().tx_nombuf, io.tx_external(), chunk::chunk_refcnt(&c), unsafe { ntcp_test_available() }), (before + 1, ext0, 1, leave));
            unsafe { ntcp_test_release() };
        }
        drop(p2);
        assert_eq!(nombuf_rel.load(Ordering::SeqCst), 1);
        io.set_tx_copybreak(DEFAULT_TX_COPYBREAK);
    }

    // 5. I8 error matrix + TSO / TCP checksum / TX scheduling via transmit_packet.
    {
        let mut src = chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE);
        let mut c = src.allocate().unwrap();
        c.append(&(0..2048).map(|i| ((i * 13) % 251) as u8).collect::<Vec<_>>());
        let clock = ClockDescriptor { domain: ClockDomain::Device(1), unit: TimestampUnit::Nanoseconds };
        let when = Some(TransmitTime { value: 999, clock });
        let seg = Some(TcpSegmentationRequest { segment_payload_len: 500 });
        let ts = Some(TxTimestampRequest { cookie: 1, software: true, hardware: false });
        let dummy = TxPacket { header: &[0u8; 64], payload: &[] };

        for req in [
            TransmitRequest { segmentation: seg, when, ..Default::default() },
            TransmitRequest { segmentation: seg, timestamp: ts, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, when, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, timestamp: ts, ..Default::default() },
            TransmitRequest { timestamp: ts, ..Default::default() },
            TransmitRequest { segmentation: seg, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, ..Default::default() },
            TransmitRequest { when, ..Default::default() },
        ] {
            assert!(matches!(io.transmit_packet(&dummy, req), Err(TransmitError::Unsupported)));
        }
        assert!(matches!(io.transmit_packet(&TxPacket { header: &[], payload: &[] }, TransmitRequest::default()), Err(TransmitError::InvalidInput)));
        assert!(matches!(io.transmit_packet(&TxPacket { header: &vec![0u8; MAX_PACKET_LEN + 1], payload: &[] }, TransmitRequest::default()), Err(TransmitError::InvalidInput)));

        // TSO over extbuf and copy, IPv4 & IPv6.
        io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
        for v6 in [false, true] {
            let (l3, l4) = (if v6 { 40u32 } else { 20 }, 32usize);
            for (pay_len, expect_ext, cksum) in [(1200usize, true, true), (400usize, false, false)] {
                let hdr = build_tcp_header(v6, l4, pay_len, true);
                let parts = [TxPart::Chunk(ChunkSlice::new(&c, 0..pay_len / 2).unwrap()), TxPart::Chunk(ChunkSlice::new(&c, pay_len / 2..pay_len).unwrap())];
                let req = TransmitRequest { tcp_checksum_offload: cksum, segmentation: Some(TcpSegmentationRequest { segment_payload_len: 300 }), ..Default::default() };
                let tx = unsafe { submit_and_dequeue(io, &hdr, &parts, req) };
                unsafe { ntcp_test_tx_verify_tso(tx.mbuf, l3, l4 as u32, 300, (hdr.len() + pay_len) as u32) };
                if expect_ext {
                    assert_eq!((tx.info.nb_segs, tx.segs[1].external, tx.segs[1].data, tx.segs[1].len), (2, 1, c.as_ptr().cast(), pay_len as u16));
                } else {
                    assert!(!tx.has_ext());
                }
            }
            let hdr = build_tcp_header(v6, l4, 1000, true);
            let bad = [TxPart::Chunk(ChunkSlice::new(&c, 0..1000).unwrap())];
            assert!(matches!(io.transmit_packet(&TxPacket { header: &hdr[..hdr.len() - 4], payload: &bad }, TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 300 }), ..Default::default() }), Err(TransmitError::InvalidInput)));
        }
        io.tso = None;

        // TCP checksum offload on extbuf and copy, IPv4 & IPv6.
        io.tx_checksum = true;
        for v6 in [false, true] {
            for (pay_len, expect_ext) in [(700usize, true), (200usize, false)] {
                let hdr = build_tcp_header(v6, 20, pay_len, false);
                let tx = unsafe { submit_and_dequeue(io, &hdr, &[TxPart::Chunk(ChunkSlice::new(&c, 0..pay_len).unwrap())], TransmitRequest { tcp_checksum_offload: true, ..Default::default() }) };
                assert_eq!(tx.has_ext(), expect_ext);
                if expect_ext { assert_eq!(tx.info.nb_segs, 2); }
                let mut wire = vec![0u8; tx.info.pkt_len as usize];
                unsafe { ntcp_test_tx_verify_checksum(tx.mbuf, wire.as_mut_ptr(), wire.len() as u32) };
            }
        }
        io.tx_checksum = false;

        // TX scheduling on extbuf and copy.
        let (mut ts_off, mut ts_flag) = (-1, 0);
        assert_eq!(unsafe { ntcp_dpdk_tx_timestamp_lookup(&mut ts_off, &mut ts_flag) }, 0);
        io.tx_scheduling = Some(TimestampConfig { clock, offset: ts_off, flag: ts_flag });
        let wrong_clock = ClockDescriptor { domain: ClockDomain::Device(99), unit: TimestampUnit::Nanoseconds };
        assert!(matches!(io.transmit_packet(&dummy, TransmitRequest { when: Some(TransmitTime { value: 1, clock: wrong_clock }), ..Default::default() }), Err(TransmitError::InvalidInput)));
        for (pay_len, expect_ext) in [(640usize, true), (64usize, false)] {
            let tx = unsafe { submit_and_dequeue(io, &[0x33u8; 54], &[TxPart::Chunk(ChunkSlice::new(&c, 0..pay_len).unwrap())], TransmitRequest { when: Some(TransmitTime { value: 0x1234_5678, clock }), ..Default::default() }) };
            assert_eq!((tx.info.has_timestamp, tx.info.timestamp, tx.info.nb_segs == 2 && tx.segs[1].external == 1), (1, 0x1234_5678, expect_ext));
        }
        io.tx_scheduling = None;
    }

    // 6. Payload above copybreak refused from external path is counted by first failing check.
    {
        let mut src = chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE);
        let mut c = src.allocate().unwrap();
        let data: Vec<u8> = (0..2048).map(|i| ((i * 17) % 251) as u8).collect();
        c.append(&data);
        let heap = Payload::from_vec((0..700).map(|i| (i % 233) as u8).collect());
        let header = [0x55u8; 54];
        let long = vec![0x56u8; usize::from(io.pool_room) + 1];
        let chunk_part = [TxPart::Chunk(ChunkSlice::new(&c, 0..600).unwrap())];
        let heap_part = [TxPart::Shared(PayloadSlice::new(&heap, 0..700).unwrap())];
        let scattered: [TxPart<'_>; 8] = core::array::from_fn(|i| TxPart::Chunk(ChunkSlice::new(&c, i * 200..i * 200 + 100).unwrap()));
        let mut scattered_heap = scattered;
        scattered_heap[7] = TxPart::Shared(PayloadSlice::new(&heap, 0..100).unwrap());
        let delta = |a: TxCopyRefusals, b: TxCopyRefusals| [
            (b.head_room.packets - a.head_room.packets, b.head_room.bytes - a.head_room.bytes),
            (b.segment_limit.packets - a.segment_limit.packets, b.segment_limit.bytes - a.segment_limit.bytes),
            (b.not_dma_backed.packets - a.not_dma_backed.packets, b.not_dma_backed.bytes - a.not_dma_backed.bytes),
        ];
        let z = (0, 0);
        for (hdr, pay, exp) in [
            (&[][..], &chunk_part[..], [(1, 600), z, z]),
            (&long[..], &chunk_part[..], [(1, 600), z, z]),
            (&header[..], &scattered[..], [z, (1, 800), z]),
            (&header[..], &heap_part[..], [z, z, (1, 700)]),
            (&long[..], &scattered[..], [(1, 800), z, z]),
            (&long[..], &heap_part[..], [(1, 700), z, z]),
            (&header[..], &scattered_heap[..], [z, (1, 800), z]),
            (&long[..], &scattered_heap[..], [(1, 800), z, z]),
        ] {
            let (r0, ext0) = (io.tx_copy_refusals(), io.tx_external());
            let tx = unsafe { submit_and_dequeue(io, hdr, pay, TransmitRequest::default()) };
            assert!(!tx.has_ext());
            assert_eq!((delta(r0, io.tx_copy_refusals()), io.tx_external()), (exp, ext0));
        }
        let (r0, ext0) = (io.tx_copy_refusals(), io.tx_external());
        assert!(unsafe { submit_and_dequeue(io, &header, &chunk_part, TransmitRequest::default()) }.has_ext());
        assert_eq!(io.tx_external(), ext0 + 1);
        let at_break = [TxPart::Chunk(ChunkSlice::new(&c, 0..512).unwrap())];
        let heap_at_break = [TxPart::Shared(PayloadSlice::new(&heap, 0..512).unwrap())];
        let scat_at_break: [TxPart<'_>; 8] = core::array::from_fn(|i| TxPart::Chunk(ChunkSlice::new(&c, i * 200..i * 200 + 64).unwrap()));
        for (hdr, pay) in [(&long[..], &at_break[..]), (&header[..], &scat_at_break[..]), (&header[..], &heap_at_break[..])] {
            assert!(!unsafe { submit_and_dequeue(io, hdr, pay, TransmitRequest::default()) }.has_ext());
        }
        io.shared_limit = None;
        for (hdr, pay) in [(&long[..], &chunk_part[..]), (&header[..], &heap_part[..])] {
            assert!(!unsafe { submit_and_dequeue(io, hdr, pay, TransmitRequest::default()) }.has_ext());
        }
        io.shared_limit = Some(8);
        assert_eq!((io.tx_copy_refusals(), io.tx_external()), (r0, ext0 + 1));
        let pkt = TxPacket { header: &header, payload: &heap_part };
        let nombuf = io.device_counters().unwrap().tx_nombuf;
        for leave in [0u32, 1] {
            unsafe { ntcp_test_hold(leave) };
            assert_eq!(io.transmit_packet(&pkt, TransmitRequest::default()).unwrap(), TxOutcome::WouldBlock);
            assert_eq!(unsafe { ntcp_test_available() }, leave);
            unsafe { ntcp_test_release() };
        }
        assert_eq!((io.device_counters().unwrap().tx_nombuf, io.tx_copy_refusals()), (nombuf + 2, r0));
        let frames = unsafe { fill_ring(io, |io| io.transmit_packet(&pkt, TransmitRequest::default()).unwrap()) };
        assert_eq!(delta(r0, io.tx_copy_refusals()), [z, z, (frames as u64, 700 * frames as u64)]);
        unsafe { drain_ring(io, frames, |_| { assert!(!TestTx::dequeue_one().has_ext()); }) };
        assert_eq!(io.tx_external(), ext0 + 1);
    }

    io.shared_limit = None;
    assert_eq!((unsafe { ntcp_test_available() }, chunk::live_dpdk_chunks()), (1023, 0));
}

unsafe fn dpdk_chunk_source_network(mut io: Dpdk) {
    io.shared_limit = Some(8);
    io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
    let mut net = NetPair::new(io, net_cfg("10.76.0.1", 1, Some(256 * 1024), false), net_cfg("10.76.0.2", 2, Some(256 * 1024), false), "10.76.0.2", 9100, (3, 4), true);

    let write_sizes: &[usize] = &[64, 180, 320, 500, 900, 1100, 1300, 1400, 48 * 1024];
    let total_len: usize = write_sizes.iter().sum();
    let expected: Vec<u8> = (0..total_len).map(|i| ((i * 19 + 5) % 251) as u8).collect();
    let budget = WorkBudget::new(64, 64, 64, 0);
    let (mut server, mut received, mut out) = (None, Vec::with_capacity(total_len), vec![0u8; 65536]);
    let (mut phase, mut written_total, mut phase_target) = (0usize, 0usize, 0usize);
    let (mut small_copy, mut large_ext, mut tso_ext) = (0usize, 0usize, 0usize);

    for step in 1..20_000u64 {
        let now = step * 1000;
        if server.is_some() && phase < write_sizes.len() && received.len() == phase_target {
            let len = write_sizes[phase];
            if let Ok(r) = net.a.try_write(net.client, &expected[written_total..written_total + len], WriteOptions::default()) {
                assert_eq!(r.accepted, len);
                written_total += len;
                phase_target = written_total;
                phase += 1;
            }
        }
        drive_step(&mut net.a, now, budget);
        while let Some(tx) = unsafe { TestTx::dequeue() } {
            let wire = tx.read();
            let has_ext = tx.has_ext();
            if tx.info.tso_segsz > 0 {
                assert!(has_ext, "TSO aggregate should attach extbufs");
                tso_ext += 1;
                net.incoming.borrow_mut().extend(cut(&wire, tx.info.tso_segsz as usize));
            } else {
                if wire.len() >= 54 && wire[12..14] == [0x08, 0x00] && wire[23] == 6 {
                    let ip_hdr = usize::from(wire[14] & 0x0f) * 4;
                    let ip_total = u16::from_be_bytes([wire[16], wire[17]]) as usize;
                    let tcp_hdr = usize::from(wire[14 + ip_hdr + 12] >> 4) * 4;
                    let pay = ip_total.saturating_sub(ip_hdr + tcp_hdr);
                    if pay > 0 && pay <= DEFAULT_TX_COPYBREAK {
                        assert!(!has_ext);
                        small_copy += 1;
                    } else if pay > DEFAULT_TX_COPYBREAK {
                        assert!(has_ext);
                        large_ext += 1;
                    }
                }
                net.incoming.borrow_mut().push_back(wire);
            }
        }
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(false);
        server = server.or_else(|| net.b.accept(net.listener).ok());
        if let Some(s) = server {
            while let Ok(ReadOutcome::Data { len, .. }) = net.b.try_read(s, &mut out) {
                received.extend_from_slice(&out[..len]);
            }
        }
        if received.len() == total_len { break; }
    }
    assert_eq!((received, net.b.stack_counters().tcp_checksum_errors), (expected, 0));
    assert!(small_copy >= 4 && large_ext >= 4 && tso_ext >= 1);
    net.drain_residual(30_000_000, budget, true);
    drop(net);
    assert_eq!((unsafe { ntcp_test_available() }, chunk::live_dpdk_chunks()), (1023, 0));
}

/// Chunks that the device can read come from the hugepages. When those are used up, what is written lies on
/// the heap, and we copy it into the device's buffers when it is sent, whole aggregates as well.
unsafe fn network_without_hugepages(mut io: Dpdk) {
    io.shared_limit = Some(8);
    io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
    let mut source = io.tx_chunk_source();
    let held: Vec<_> = std::iter::from_fn(|| source.allocate()).collect();
    assert!(!held.is_empty() && io.tx_chunk_source().allocate().is_none());
    let cfg = |addr, side| net_cfg(addr, side, Some(256 * 1024), false);
    let mut net = NetPair::new(io, cfg("10.77.0.1", 1), cfg("10.77.0.2", 2), "10.77.0.2", 9101, (5, 6), true);

    let data: Vec<u8> = (0..200_000).map(|i| ((i * 19 + 5) % 251) as u8).collect();
    let budget = WorkBudget::new(64, 64, 64, 0);
    let (mut server, mut written, mut received, mut out, mut aggregates) = (None, 0, Vec::new(), vec![0u8; 65536], 0);
    for step in 1..5_000u64 {
        let now = step * 1000;
        if server.is_some() && let Ok(r) = net.a.try_write(net.client, &data[written..], WriteOptions::default()) {
            written += r.accepted;
        }
        drive_step(&mut net.a, now, budget);
        while let Some(tx) = unsafe { TestTx::dequeue() } {
            assert!(!tx.has_ext());
            let (wire, mss) = (tx.read(), tx.info.tso_segsz as usize);
            aggregates += usize::from(mss != 0);
            net.incoming.borrow_mut().extend(if mss != 0 { cut(&wire, mss) } else { vec![wire] });
        }
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(false);
        server = server.or_else(|| net.b.accept(net.listener).ok());
        while let Some(s) = server && let Ok(ReadOutcome::Data { len, .. }) = net.b.try_read(s, &mut out) {
            received.extend_from_slice(&out[..len]);
        }
        if received.len() == data.len() { break; }
    }
    assert!(received == data, "{} of {written}", received.len());
    assert!(aggregates != 0 && net.a.backend().tx_copy_refusals().not_dma_backed.packets != 0);
    net.drain_residual(30_000_000, budget, true);
    drop((net, held));
}

unsafe fn later_burst_ring_test(io: &mut Dpdk) {
    io.shared_limit = Some(8);
    io.tx_release = TxRelease::LaterBurst;
    let mut src = chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE);
    let mut c = src.allocate().unwrap();
    let data: Vec<u8> = (0..1200).map(|i| (i % 241) as u8).collect();
    c.append(&data);
    let (header, ext0) = ([0x24u8; 54], io.tx_external());

    assert_eq!(io.transmit_packet(&TxPacket { header: &header, payload: &[TxPart::Chunk(ChunkSlice::new(&c, 0..1200).unwrap())] }, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
    assert_eq!((io.tx_external(), chunk::chunk_refcnt(&c), io.tx_out()), (ext0 + 1, 2, 1));
    let mut expected_stats = io.tx_queue_stats().clone();
    assert_eq!(io.reclaim_transmit(1).unwrap_err().kind(), io::ErrorKind::Unsupported);
    expected_stats.descriptor_status_polls += 1;
    assert_eq!(io.tx_queue_stats(), &expected_stats);
    io.flush_transmit().unwrap();
    let tx = unsafe { TestTx::dequeue_one() };
    assert_eq!((tx.info.nb_segs, tx.segs[1].external), (2, 1));
    drop(tx);
    assert_eq!(io.tx_out(), 1);

    let mut buffer = unsafe { DpdkBuffer::allocate(1024) }.unwrap();
    buffer.as_mut_slice().fill(0x6d);
    let released = Arc::new(AtomicUsize::new(0));
    let rc = Arc::clone(&released);
    let lease = buffer.freeze().with_release(move || { rc.fetch_add(1, Ordering::SeqCst); });
    let mixed = [TxPart::Chunk(ChunkSlice::new(&c, 0..400).unwrap()), TxPart::Shared(PayloadSlice::new(&lease, 100..700).unwrap())];
    let tx = unsafe { submit_and_dequeue(io, &header, &mixed, TransmitRequest::default()) };
    assert_eq!((io.tx_external(), chunk::chunk_refcnt(&c)), (ext0 + 2, 2));
    drop(lease);
    assert_eq!((released.load(Ordering::SeqCst), tx.info.pkt_len, tx.info.nb_segs, tx.segs[0].external, tx.segs[1].external, tx.segs[2].external), (0, 1054, 3, 0, 1, 1));
    let w = tx.read();
    assert_eq!((&w[54..454], &w[454..]), (&data[..400], &[0x6d; 600][..]));
    drop(tx);
    assert_eq!((released.load(Ordering::SeqCst), chunk::chunk_refcnt(&c)), (1, 1));

    drop((c, src));
    assert_eq!((io.tx_out(), io.reclaim_transmit(1).unwrap()), (0, 0));
    io.tx_release = TxRelease::Cleanup;
    io.shared_limit = None;
    assert_eq!((unsafe { ntcp_test_available() }, chunk::live_dpdk_chunks()), (1023, 0));
}

/// A chunk that mbufs had last is told to its source once, after its memory is back. One that its owner had last isn't.
unsafe fn held_chunk_ring_test(io: &mut Dpdk) {
    io.shared_limit = Some(8);
    let [mut src, mut other] = [(); 2].map(|()| chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE));
    let mut send = |src: &mut chunk::DpdkChunkSource| {
        let mut chunk = src.allocate().unwrap();
        chunk.append(&[0x5a; 1200]);
        let frames = [0..600, 600..1200].map(|part| unsafe {
            submit_and_dequeue(io, &[0x24; 54], &[TxPart::Chunk(ChunkSlice::new(&chunk, part).unwrap())], TransmitRequest::default())
        });
        (chunk, frames)
    };
    let (held, [first, last]) = send(&mut src);
    let (sent, frames) = send(&mut other);
    drop(frames);
    assert!(held.release() && !sent.release());
    assert_eq!((src.take_returned(), src.cached_count(), other.take_returned(), other.cached_count()), (0, 0, 0, 1));
    drop(first);
    assert_eq!((src.take_returned(), src.cached_count()), (0, 0));
    drop(last);
    assert_eq!((src.cached_count(), src.take_returned(), src.take_returned(), other.take_returned()), (1, src.chunk_size(), 0, 0));

    // The counter alone survives a departing source, including the last mbuf's return.
    let size = src.chunk_size();
    let mut departing = chunk::DpdkChunkSource::new(size);
    let (held, [first, last]) = send(&mut departing);
    assert!(held.release());
    let mut returns = departing.detach_returns().unwrap();
    drop((departing, first));
    assert_eq!(returns.take_returned(), 0);
    drop(last);
    assert_eq!((returns.take_returned(), returns.take_returned()), (size, 0));

    // The source is gone before the device lets go: the memory goes back all the same.
    let (held, frames) = send(&mut src);
    assert!(held.release());
    drop((src, other));
    assert_eq!(chunk::live_dpdk_chunks(), 1);
    drop(frames);
    io.shared_limit = None;
    assert_eq!((io.tx_out(), chunk::live_dpdk_chunks(), unsafe { ntcp_test_available() }), (0, 0, 1023));
}

unsafe fn later_burst_network(mut io: Dpdk, hold: bool) {
    io.shared_limit = Some(8);
    io.tx_release = TxRelease::LaterBurst;
    let mut ca = net_cfg("10.75.0.1", 1, None, false);
    // Let memory refuse the write before the send buffer fills.
    (ca.tcp.connection.send_capacity, ca.tcp.connection.send_capacity_max) = (256 * 1024, 0);
    let cap = ca.buffer_budget(1, &io).unwrap() + 3 * chunk::DEFAULT_DPDK_CHUNK_SIZE;
    ca.tcp.max_buffer_bytes = cap;
    // Set the pressure threshold one chunk above the budget for one connection.
    let pressure = cap - 2 * chunk::DEFAULT_DPDK_CHUNK_SIZE;
    ca.tcp.buffer_pressure_bytes = Some(pressure);
    ca.tcp.buffer_low_bytes = Some(pressure - 1);
    let mut cb = net_cfg("10.75.0.2", 2, None, false);
    cb.tcp.max_buffer_bytes = 8 << 20;
    let mut net = NetPair::new(io, ca, cb, "10.75.0.2", 9300, (8, 9), false);

    let budget = WorkBudget::new(64, 64, 64, 0);
    let mut held: Vec<(*mut c_void, bool)> = Vec::new();
    let exchange = |net: &mut NetPair, now: u64, mut keep: Option<&mut Vec<(*mut c_void, bool)>>| {
        drive_step(&mut net.a, now, budget);
        while let Some(tx) = unsafe { TestTx::dequeue() } {
            net.incoming.borrow_mut().push_back(tx.read());
            if let Some(h) = keep.as_mut() {
                // Only what carries a chunk. Copies would use up the pool of mbufs.
                if tx.has_ext() { h.push((tx.into_raw(), true)); }
            }
        }
        drive_step(&mut net.b, now, budget);
        net.pump_b_to_a(false);
    };
    let mut server = None;
    for step in 1..100u64 {
        exchange(&mut net, step * 1000, None);
        if let Ok(s) = net.b.accept(net.listener) { server = Some(s); break; }
    }
    let server = server.unwrap();
    exchange(&mut net, 200_000, None);
    let ca_idle = net.a.stack_counters().buffer_bytes;

    let acked = |net: &NetPair| {
        let info = net.a.transport_info(net.client).unwrap();
        info.unacked == 0 && info.send_used == 0
    };
    let data: Vec<u8> = (0..256 * 1024).map(|i| ((i * 23 + 7) % 251) as u8).collect();
    let (mut sent, mut received, mut out) = (0, Vec::with_capacity(data.len()), vec![0u8; 65536]);
    let (mut refused, mut resumed, mut waiting) = (0, 0, false);
    for step in 0..20_000u64 {
        while sent < data.len() {
            let throttled = net.a.stack_counters().memory_throttled_writes;
            match net.a.try_write(net.client, &data[sent..data.len().min(sent + 4096)], WriteOptions::default()) {
                Ok(r) => {
                    sent += r.accepted;
                    resumed += usize::from(waiting && held.iter().any(|&(_, ext)| ext));
                    waiting = false;
                }
                Err(e) => {
                    assert!(e.is_would_block(), "{e:?}");
                    if net.a.stack_counters().memory_throttled_writes > throttled { refused += 1; waiting = true; }
                    break;
                }
            }
        }
        exchange(&mut net, 300_000 + step * 1000, hold.then_some(&mut held));
        while let Ok(ReadOutcome::Data { len, .. }) = net.b.try_read(server, &mut out) {
            received.extend_from_slice(&out[..len]);
        }
        if received.len() == data.len() && acked(&net) { break; }
    }
    assert_eq!(received, data);
    assert!(refused > 0 && net.a.backend().tx_external() > 0);
    if hold {
        // The device has let go of nothing, so all of its chunks still count.
        let held_bytes = chunk::live_dpdk_chunks() * chunk::DEFAULT_DPDK_CHUNK_SIZE;
        assert!(held_bytes != 0 && net.a.stack_counters().buffer_bytes >= ca_idle + held_bytes);
        assert!(resumed > 0 && held.iter().any(|&(_, ext)| ext));
        let live = chunk::live_dpdk_chunks();
        assert!(live > 0);
        for (m, _) in held.drain(..) { unsafe { ntcp_test_tx_free(m) }; }
        let (more, mut written) = (&data[..64 * 1024], 0);
        for step in 0..20_000u64 {
            if written < more.len() && let Ok(r) = net.a.try_write(net.client, &more[written..more.len().min(written + 4096)], WriteOptions::default()) {
                written += r.accepted;
            }
            exchange(&mut net, 30_000_000 + step * 1000, None);
            while let Ok(ReadOutcome::Data { .. }) = net.b.try_read(server, &mut out) {}
            if written == more.len() && acked(&net) { break; }
        }
        assert_eq!(chunk::live_dpdk_chunks(), live);
        // It has given them back.
        assert!(net.a.stack_counters().buffer_bytes < ca_idle + held_bytes);
    }
    for step in 0..4 { exchange(&mut net, 60_000_000 + step, None); }
}

unsafe fn promote_rx_slot_direct_and_fallback_matrix(mut io: Dpdk) {
    const RTE_MBUF_F_RX_VLAN_STRIPPED: u64 = 1u64 << 6;
    const RTE_MBUF_F_RX_LRO: u64 = 1u64 << 16;

    // 1. Direct fast-path burst (`cap = 8` -> `fast_path_rx_views_valid == false`):
    // direct w/ RSS, direct w/o RSS, multi-seg, indirect w/ RSS, VLAN-stripped invalid, LRO invalid.
    let direct_rss = vec![0x11u8; 72];
    let direct_plain = vec![0x22u8; 64];
    let multiseg: Vec<u8> = (0..160u8).map(|i| i.wrapping_mul(5).wrapping_add(3)).collect();
    let indirect_pkt: Vec<u8> = (0..80u8).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
    let vlan_pkt = vec![0x55u8; 64];
    let lro_pkt = vec![0x66u8; 64];
    let tail_pkt = vec![0x77u8; 60];

    assert_eq!(unsafe { ntcp_test_inject_lro_rss(direct_rss.as_ptr(), direct_rss.len() as u32, 0, 0x1122_3344, 1, 0) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_lro_rss(direct_plain.as_ptr(), direct_plain.len() as u32, 0, 0xdead_beef, 0, 0) }, 0);
    assert_eq!(unsafe { ntcp_test_inject(multiseg.as_ptr(), multiseg.len() as u32) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_indirect(indirect_pkt.as_ptr(), indirect_pkt.len() as u32, 0x5566_7788, 1) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_ol_flags(vlan_pkt.as_ptr(), vlan_pkt.len() as u32, RTE_MBUF_F_RX_VLAN_STRIPPED, 0) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_ol_flags(lro_pkt.as_ptr(), lro_pkt.len() as u32, RTE_MBUF_F_RX_LRO, 32) }, 0);
    assert_eq!(unsafe { ntcp_test_inject(tail_pkt.as_ptr(), tail_pkt.len() as u32) }, 0);

    let mut slots = [RxBurstSlot::default(); 8];
    let n = io.receive_rx_burst(&mut slots).unwrap();
    assert_eq!(n, 7);
    assert!(!io.fast_path_rx_views_valid);

    let f0 = io.promote_rx_slot(slots[0].slot_token).unwrap().unwrap();
    assert!(!f0.is_heap() && f0.as_slice() == direct_rss.as_slice());
    assert_eq!(io.last_rx_rss_hash(), Some(0x1122_3344));
    // Double-promote and out-of-range tokens return Ok(None) without clobbering RSS hash.
    assert!(io.promote_rx_slot(slots[0].slot_token).unwrap().is_none());
    assert!(io.promote_rx_slot(n as u32).unwrap().is_none());
    assert!(io.promote_rx_slot(64).unwrap().is_none());
    assert!(io.promote_rx_slot(u32::MAX).unwrap().is_none());
    assert_eq!(io.last_rx_rss_hash(), Some(0x1122_3344));

    let f1 = io.promote_rx_slot(slots[1].slot_token).unwrap().unwrap();
    assert!(!f1.is_heap() && f1.as_slice() == direct_plain.as_slice());
    assert_eq!(io.last_rx_rss_hash(), None);

    let f2 = io.promote_rx_slot(slots[2].slot_token).unwrap().unwrap();
    assert!(f2.is_heap() && f2.as_slice() == multiseg.as_slice());

    let f3 = io.promote_rx_slot(slots[3].slot_token).unwrap().unwrap();
    assert!(f3.is_heap() && f3.as_slice() == indirect_pkt.as_slice());
    assert_eq!(io.last_rx_rss_hash(), Some(0x5566_7788));

    let err4 = io.promote_rx_slot(slots[4].slot_token).unwrap_err();
    assert_eq!(err4.raw_os_error(), Some(libc::ENOTSUP));
    assert!(io.promote_rx_slot(slots[4].slot_token).unwrap().is_none());

    let err5 = io.promote_rx_slot(slots[5].slot_token).unwrap_err();
    assert_eq!(err5.raw_os_error(), Some(libc::ENOTSUP));
    assert!(io.promote_rx_slot(slots[5].slot_token).unwrap().is_none());

    // Leave slot 6 unpromoted for release_rx_burst; post-release promote must return None.
    io.release_rx_burst(n);
    assert!(io.promote_rx_slot(slots[6].slot_token).unwrap().is_none());
    drop((f0, f1, f2, f3));
    assert_eq!(unsafe { ntcp_test_available() }, 1023);

    // 2. Direct single-seg LRO when rx_lro == true (valid tso_segsz > 0 vs invalid tso_segsz == 0).
    io.rx_lro = true;
    io.invalidate_rx_views();
    let lro_good = vec![0x88u8; 96];
    let lro_zero_mss = vec![0x99u8; 64];
    assert_eq!(unsafe { ntcp_test_inject_lro_rss(lro_good.as_ptr(), lro_good.len() as u32, 32, 0x99aa_bbcc, 1, 1) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_ol_flags(lro_zero_mss.as_ptr(), lro_zero_mss.len() as u32, RTE_MBUF_F_RX_LRO, 0) }, 0);
    let n = io.receive_rx_burst(&mut slots).unwrap();
    assert_eq!(n, 2);
    assert!(!io.fast_path_rx_views_valid);
    let fg = io.promote_rx_slot(slots[0].slot_token).unwrap().unwrap();
    assert!(!fg.is_heap() && fg.as_slice() == lro_good.as_slice());
    assert_eq!(io.last_rx_rss_hash(), Some(0x99aa_bbcc));
    let err_zero = io.promote_rx_slot(slots[1].slot_token).unwrap_err();
    assert_eq!(err_zero.raw_os_error(), Some(libc::ENOTSUP));
    io.release_rx_burst(n);
    drop(fg);
    assert_eq!(unsafe { ntcp_test_available() }, 1023);

    // 3. Prefetched views path (`cap = 4 < 8` -> `fast_path_rx_views_valid == true`):
    // direct w/ RSS, direct w/o RSS, multi-seg fallback, indirect fallback.
    io.rx_lro = false;
    io.rx_views = Some([RxView::default(); RX_BURST_LEN]);
    assert_eq!(unsafe { ntcp_test_inject_lro_rss(direct_rss.as_ptr(), direct_rss.len() as u32, 0, 0xaabb_ccdd, 1, 0) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_lro_rss(direct_plain.as_ptr(), direct_plain.len() as u32, 0, 0x1234_5678, 0, 0) }, 0);
    assert_eq!(unsafe { ntcp_test_inject(multiseg.as_ptr(), multiseg.len() as u32) }, 0);
    assert_eq!(unsafe { ntcp_test_inject_indirect(indirect_pkt.as_ptr(), indirect_pkt.len() as u32, 0xfeed_face, 1) }, 0);
    let mut small = [RxBurstSlot::default(); 4];
    let n = io.receive_rx_burst(&mut small).unwrap();
    assert_eq!(n, 4);
    assert!(io.fast_path_rx_views_valid);

    let v0 = io.promote_rx_slot(small[0].slot_token).unwrap().unwrap();
    assert!(!v0.is_heap() && v0.as_slice() == direct_rss.as_slice());
    assert_eq!(io.last_rx_rss_hash(), Some(0xaabb_ccdd));
    assert!(io.promote_rx_slot(small[0].slot_token).unwrap().is_none());
    assert!(io.promote_rx_slot(4).unwrap().is_none());
    assert_eq!(io.last_rx_rss_hash(), Some(0xaabb_ccdd));

    let v1 = io.promote_rx_slot(small[1].slot_token).unwrap().unwrap();
    assert!(!v1.is_heap() && v1.as_slice() == direct_plain.as_slice());
    assert_eq!(io.last_rx_rss_hash(), None);

    let v2 = io.promote_rx_slot(small[2].slot_token).unwrap().unwrap();
    assert!(v2.is_heap() && v2.as_slice() == multiseg.as_slice());

    let v3 = io.promote_rx_slot(small[3].slot_token).unwrap().unwrap();
    assert!(v3.is_heap() && v3.as_slice() == indirect_pkt.as_slice());
    assert_eq!(io.last_rx_rss_hash(), Some(0xfeed_face));

    io.release_rx_burst(n);
    drop((v0, v1, v2, v3));
    assert_eq!(unsafe { ntcp_test_available() }, 1023);
}
