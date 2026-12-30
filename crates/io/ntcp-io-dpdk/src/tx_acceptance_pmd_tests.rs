//! Runs in the existing ring PMD fixture on its only EAL owner.
use super::*;
use crate::{TxAcceptanceSeal, TxAcceptedData};

unsafe extern "C" {
    fn ntcp_test_tx_release_install(port: u16);
    fn ntcp_test_tx_release_limit(limit: u16);
    fn ntcp_test_tx_release_tsc() -> u64;
    fn ntcp_test_tx_burst_spy_remove(port: u16);
}

const BASE: u64 = 2 * (1 << 32) + 90;
const GENERATION: u64 = (1 << 42) + 3;

fn tag(start: u64, len: usize) -> TxToken {
    TxToken::data(65_536, GENERATION, start, len)
}

fn data(start: u64, len: u16) -> TxAcceptedData {
    TxAcceptedData { core_index: 65_536, core_generation: GENERATION, absolute_start: start, payload_len: len }
}

fn clock() -> u64 {
    use std::arch::x86_64::{_mm_lfence, _rdtsc};
    unsafe {
        _mm_lfence();
        let time = _rdtsc();
        _mm_lfence();
        time
    }
}

pub(super) unsafe fn ring_test(new_io: impl Fn() -> Dpdk) {
    unsafe {
        prepare_and_retry(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        reject_last_in_full_stage(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        prepare_on_append(new_io());
        assert_eq!(ntcp_test_available(), 1023);
        external_and_fallback(new_io());
        assert_eq!(ntcp_test_available(), 1023);
    }
}

// Ask for checksum preparation on the software queue, as in the preparation
// spy tests. The spy rejects a marker in the first byte of the Ethernet header.
fn fast(io: &mut Dpdk, marker: u8, token: TxToken) {
    io.tx_checksum = true;
    let flags = FastPathTxFlags { tcp_checksum_offload: true, ..Default::default() };
    let payload = if token == TxToken::Control { &[][..] } else { &[marker; 6][..] };
    let mut header = build_tcp_header(false, 20, payload.len(), true);
    header[0] = marker;
    assert_eq!(io.transmit_fast_path_copy_staged_tagged(&header, payload, flags, token).unwrap(), TxOutcome::Submitted);
}

struct PrepareSpy(u16);
impl Drop for PrepareSpy {
    fn drop(&mut self) {
        unsafe { ntcp_test_tx_prepare_spy_remove(self.0) }
    }
}

unsafe fn reject_bad(port: u16) -> PrepareSpy {
    unsafe {
        ntcp_test_tx_prepare_spy_install(port);
        ntcp_test_tx_prepare_spy_set_reject_byte(0xee);
    }
    PrepareSpy(port)
}

unsafe fn prepare_and_retry(mut io: Dpdk) {
    let _prepare = unsafe { reject_bad(io.port) };
    struct BurstSpy(u16);
    impl Drop for BurstSpy {
        fn drop(&mut self) {
            unsafe { ntcp_test_tx_burst_spy_remove(self.0) }
        }
    }
    unsafe { ntcp_test_tx_release_install(io.port) };
    let _burst = BurstSpy(io.port);
    let mut reader = io.enable_tx_acceptance(4).unwrap();
    for (marker, token) in
        [(0xa1, tag(90, 6)), (0xee, tag(1, 6)), (0xa2, TxToken::Control), (0xee, tag(2, 6)), (0xa3, tag(BASE, 6))]
    {
        fast(&mut io, marker, token);
    }
    assert!(!reader.lost());
    assert_eq!(io.flush_transmit().unwrap(), 3);
    assert_eq!(unsafe { ntcp_test_tx_release_tsc() }, 0);
    assert!(reader.lost() && reader.read().is_none());
    assert_eq!(io.tx_acceptance_position(), Some(0));
    for (limit, left, first, start) in [(2, 1, 0, 90), (1, 0, 2, BASE)] {
        unsafe { ntcp_test_tx_release_limit(limit) };
        let begin = clock();
        assert_eq!(io.flush_transmit().unwrap(), left);
        let end = clock();
        let marker = unsafe { ntcp_test_tx_release_tsc() };
        let batch = reader.read().unwrap();
        eprintln!(
            "prepare_and_retry first={first} sent={limit} begin={begin} marker={marker} recorded={} end={end}",
            batch.tsc
        );
        assert!((begin..=end).contains(&batch.tsc));
        assert!((begin..=end).contains(&marker), "missing or stale PMD marker");
        assert!(batch.tsc >= marker, "acceptance timestamp precedes the PMD return marker");
        assert_eq!((batch.first_position, batch.count, batch.data_mask), (first, limit, 1));
        assert_eq!(batch.data, &[data(start, 6)]);
        assert_eq!(io.tx_acceptance_position(), Some(first + u64::from(limit)));
    }
    assert_eq!((io.tx_bursts(), io.tx_queue_stats().accepted_per_burst[0]), (3, 1));
    let (mut calls, mut pkts, mut max, mut doubles) = (0, 0, 0, 0);
    unsafe { ntcp_test_tx_prepare_spy_stats(&mut calls, &mut pkts, &mut max, &mut doubles) };
    assert_eq!((calls, pkts, max, doubles), (3, 3, 5, 0));
    drop(io);
    assert!(reader.read().is_none());
    assert_eq!(
        reader.seal().unwrap(),
        TxAcceptanceSeal {
            appended: 5,
            accepted: 3,
            discarded: 2,
            positive_bursts: 2,
            stats_packets: 3,
            stats_positive_bursts: 2,
            lost: true,
        }
    );
}

unsafe fn reject_last_in_full_stage(mut io: Dpdk) {
    let _spy = unsafe { reject_bad(io.port) };
    let mut reader = io.enable_tx_acceptance(64).unwrap();
    let prefix: [TxAcceptedData; 31] = std::array::from_fn(|i| data(BASE + 6 * i as u64, 6));
    for (i, token) in prefix.iter().enumerate() {
        fast(&mut io, i as u8, tag(token.absolute_start, 6));
    }
    assert_eq!((io.tx_staged(), io.tx_acceptance_position()), (31, Some(0)));
    assert!(!reader.lost() && reader.read().is_none());
    fast(&mut io, 0xee, tag(1, 6)); // Slot 31 triggers the full-stage flush.
    assert!(reader.lost());
    assert_eq!((io.tx_staged(), io.tx_acceptance_position()), (24, Some(7)));
    unsafe { drain_ring(&mut io, prefix.len(), |i| assert_eq!(TestTx::dequeue_one().read()[0], i as u8)) };
    let (mut calls, mut pkts, mut max, mut doubles) = (0, 0, 0, 0);
    unsafe { ntcp_test_tx_prepare_spy_stats(&mut calls, &mut pkts, &mut max, &mut doubles) };
    assert_eq!((calls, pkts, max, doubles), (1, 31, 32, 0));
    drop(io);
    for (i, expected) in prefix.chunks(RING_SLOTS).enumerate() {
        let batch = reader.read().unwrap();
        assert_eq!((batch.first_position, batch.count), ((i * RING_SLOTS) as u64, expected.len() as u16));
        assert_eq!(batch.data_mask, (1 << expected.len()) - 1);
        assert_eq!(batch.data, expected);
    }
    assert!(reader.read().is_none() && unsafe { TestTx::dequeue() }.is_none());
    let seal = reader.seal().unwrap();
    assert_eq!((seal.appended, seal.accepted, seal.discarded, seal.lost), (32, 31, 1, true));
    assert_eq!((seal.positive_bursts, seal.stats_packets, seal.stats_positive_bursts), (5, 31, 5));
}

unsafe fn prepare_on_append(mut io: Dpdk) {
    let _spy = unsafe { reject_bad(io.port) };
    let mut reader = io.enable_tx_acceptance(8).unwrap();
    io.tx_checksum = true;
    let mut bad = build_tcp_header(false, 20, 0, false);
    bad[0] = 0xee;
    let packet = TxPacket { header: &bad, payload: &[] };
    let request = TransmitRequest { tcp_checksum_offload: true, ..Default::default() };
    assert!(io.transmit_packet_tagged(&packet, request, TxToken::Invalid).is_err());
    assert!(!reader.lost()); // Single-packet preparation refused before append.
    fast(&mut io, 0xee, tag(2, 6));
    fast(&mut io, 0x22, tag(3, 6));
    fast(&mut io, 0xee, tag(4, 6));
    assert_eq!(io.transmit_tagged(&[0x33; 64], tag(BASE, 10)).unwrap(), TxOutcome::Submitted);
    assert_eq!((io.tx_staged(), io.tx_acceptance_position()), (2, Some(0)));
    assert!(reader.lost() && reader.read().is_none());
    drop(io);
    for marker in [0x22, 0x33] {
        assert_eq!(unsafe { TestTx::dequeue_one() }.read()[0], marker);
    }
    let batch = reader.read().unwrap();
    assert_eq!(batch.data, &[data(3, 6), data(BASE, 10)]);
    let seal = reader.seal().unwrap();
    assert_eq!((seal.appended, seal.accepted, seal.discarded), (4, 2, 2));
}

unsafe fn external_and_fallback(mut io: Dpdk) {
    // The fixture's net_ring doesn't advertise these capabilities. Use the
    // same in-memory test overrides as the chunk and TSO tests.
    io.shared_limit = Some(8);
    io.tso = Some(TsoConfig { mtu: 1500, room: 128, max_descriptors: 512 });
    let mut reader = io.enable_tx_acceptance(8).unwrap();
    let mut chunk = io.tx_chunk_source().allocate().unwrap();
    assert_eq!(chunk.append(&[0x35; 700]), 700);
    let heap = Payload::from_vec(vec![0x46; 700]);
    let mut dma = unsafe { DpdkBuffer::allocate(700) }.unwrap();
    dma.as_mut_slice().fill(0x57);
    let lease = dma.freeze();
    let header = build_tcp_header(false, 20, 700, true);
    let request = TransmitRequest {
        segmentation: Some(TcpSegmentationRequest { segment_payload_len: 300 }),
        ..Default::default()
    };
    for (i, part) in [
        TxPart::Chunk(ChunkSlice::new(&chunk, 0..700).unwrap()),
        TxPart::Shared(PayloadSlice::new(&heap, 0..700).unwrap()),
        TxPart::Shared(PayloadSlice::new(&lease, 0..700).unwrap()),
    ]
    .into_iter()
    .enumerate()
    {
        let packet = TxPacket { header: &header, payload: &[part] };
        let outcome = io.transmit_packet_tagged(&packet, request, tag(BASE + 700 * i as u64, 700)).unwrap();
        assert_eq!(outcome, TxOutcome::Submitted);
    }
    assert_eq!((io.tx_external(), io.tx_copy_refusals().not_dma_backed.packets), (2, 1));
    drop((chunk, heap, lease));
    drop(io);
    for (external, marker) in [(true, 0x35), (false, 0x46), (true, 0x57)] {
        let tx = unsafe { TestTx::dequeue_one() };
        assert_eq!((tx.has_ext(), tx.info.tso_segsz), (external, 300));
        assert_eq!(&tx.read()[54..], &[marker; 700]);
    }
    let batch = reader.read().unwrap();
    assert_eq!((batch.first_position, batch.count, batch.data_mask), (0, 3, 7));
    assert_eq!(batch.data, &[data(BASE, 700), data(BASE + 700, 700), data(BASE + 1400, 700)]);
    assert!(reader.seal().unwrap().matches(3, 1));
}
