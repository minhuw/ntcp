#![cfg(all(feature = "test-pmd", feature = "tx-acceptance"))]

mod common;

use common::{init_ring_eal, pools, send_tagged};
use ntcp_io::{PacketIo, TxToken};
use ntcp_io_dpdk::{Port, PortConfig};

// An isolated, in-memory net_ring. Both queues use the public HostedQueue
// API. Each tagged call crosses the real stage and PMD before reader decoding.
#[test]
fn full_width_core_keys_and_absolute_intervals_at_pmd_acceptance() {
    let eal = init_ring_eal("ntcp-tx-acceptance", "128");
    let mut config = PortConfig::new("net_ring0");
    (config.queues, config.rx_desc, config.tx_desc, config.mbufs_per_queue) = (2, 64, 64, 511);
    let port = Port::start(eal, config).unwrap();
    let mut queue = port.take_queue(0).unwrap().attach().unwrap();
    assert_eq!(queue.tx_acceptance_position(), None);
    let mut reader = queue.enable_tx_acceptance(8).unwrap();
    const WRAPS: u64 = 2 << 32;
    let ranges = [
        (0, 23, 90, 96),
        (65_536, 23, 90, 96),
        (0, 23 + (1 << 32), 90, 96),
        (0, 23, WRAPS + 90, WRAPS + 96),
        (u32::MAX, 23, WRAPS + 90, WRAPS + 96),
        (0, u64::MAX, WRAPS + 90, WRAPS + 96),
        (u32::MAX, u64::MAX, u64::MAX - 6, u64::MAX),
    ];
    for (i, (index, generation, start, end)) in ranges.into_iter().enumerate() {
        let token = TxToken::data(index as usize, generation, start, (end - start) as usize);
        send_tagged(&mut queue, i % 4, i as u8, token);
    }
    assert_eq!(queue.tx_acceptance_position(), Some(0));
    assert!(reader.read().is_none());
    assert_eq!(queue.flush_fast_path_staged().unwrap(), 0);
    assert_eq!(queue.tx_acceptance_position(), Some(7));
    for i in 0..7 {
        let mut frame = [0; 64];
        assert_eq!(queue.receive(&mut frame).unwrap(), Some(64));
        assert_eq!(frame, [i; 64]);
    }
    drop(queue);
    let batch = reader.read().unwrap();
    assert_eq!((batch.first_position, batch.count, batch.data_mask), (0, 7, 0x7f));
    assert_eq!(batch.data.len(), ranges.len());
    for (entry, expected) in batch.data.iter().zip(ranges) {
        let end = entry.absolute_start.checked_add(u64::from(entry.payload_len)).unwrap();
        assert_eq!((entry.core_index, entry.core_generation, entry.absolute_start, end), expected);
    }
    assert!(reader.read().is_none() && reader.seal().unwrap().matches(7, 1));

    // Bypass the checked constructor to verify the driver's own append check.
    let mut queue = port.take_queue(1).unwrap().attach().unwrap();
    let mut invalid = queue.enable_tx_acceptance(2).unwrap();
    let overflow = TxToken::Data {
        core_index: u32::MAX,
        core_generation: u64::MAX,
        absolute_start: u64::MAX - 5,
        payload_len: 6.try_into().unwrap(),
    };
    send_tagged(&mut queue, 0, 0xff, overflow);
    assert!(invalid.lost() && invalid.read().is_none());
    assert_eq!(queue.flush_transmit().unwrap(), 0);
    assert_eq!(queue.receive(&mut [0; 64]).unwrap(), Some(64));
    drop((queue, port));
    let batch = invalid.read().unwrap();
    assert_eq!((batch.count, batch.data_mask, batch.data.len()), (1, 0, 0));
    let seal = invalid.seal().unwrap();
    assert_eq!((seal.appended, seal.accepted, seal.discarded), (1, 1, 0));
    assert!(seal.lost && !seal.matches(1, 1));
    assert_eq!(pools(), (0, 0));
}
