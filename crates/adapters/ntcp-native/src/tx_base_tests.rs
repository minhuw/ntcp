use super::*;
use crate::test_support::{BUDGET, CLIENT_MAC, Queue, SERVER_MAC, Stepped, TestIo, TestIoStats, drain_all_events};
use crate::{EthernetNextHop, Link, NetworkConfig, WriteOptions};
use ntcp_io::{PacketLayer, RxBurstSlot, RxFrame, TxOutcome};
use std::{io, net::{IpAddr, SocketAddr}};

// A synchronous wire. The recorder counts every packet accepted onto it, including controls.
struct Recorder {
    wire: TestIo,
    position: Option<u64>,
}

impl PacketIo for Recorder {
    fn layer(&self) -> PacketLayer { self.wire.layer() }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { self.wire.receive(out) }
    fn fast_path_burst_supported(&self) -> bool { self.wire.fast_path_burst_supported() }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> { self.wire.receive_rx_burst(out) }
    fn release_rx_burst(&mut self, count: usize) { self.wire.release_rx_burst(count) }
    fn promote_rx_slot(&mut self, token: u32) -> io::Result<Option<RxFrame>> { self.wire.promote_rx_slot(token) }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let outcome = self.wire.transmit(packet)?;
        if outcome == TxOutcome::Submitted && let Some(position) = &mut self.position {
            *position += 1;
        }
        Ok(outcome)
    }
    fn tx_acceptance_position(&self) -> Option<u64> { self.position }
}

fn config(side: u8, local_mac: [u8; 6], peer: [u8; 6]) -> NetworkConfig {
    let mut config = NetworkConfig::new(IpAddr::from([10, 76, 0, side]), 1500, 256 << 20);
    config.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer) };
    config.tcp.max_connections = 2;
    config
}

#[test]
fn stale_and_foreign_handles_fail_even_without_recording() {
    let peer = SocketAddr::from(([10, 76, 0, 2], 9000));
    for position in [None, Some(1 << 40)] {
        let wire = TestIo::new(&Queue::default(), &Queue::default(), TestIoStats::new());
        let mut net = Network::new(config(1, CLIENT_MAC, SERVER_MAC), Recorder { wire, position }, [1; 32], 0).unwrap();
        let old = net.connect(peer).unwrap();
        let first = net.tx_base(old).unwrap();
        assert_eq!(first.map(|b| b.position), position);
        let foreign = ConnId { instance: old.instance() + 1, ..old };
        assert!(matches!(net.tx_base(foreign), Err(Error::InvalidHandle)));
        assert!(matches!(net.tx_base(ConnId { slot: usize::MAX, ..old }), Err(Error::InvalidHandle)));
        net.abort(old).unwrap();
        net.drive_step(1000, BUDGET);
        drain_all_events(&mut net);
        net.drive_step(2000, BUDGET);
        let new = net.connect(peer).unwrap();
        assert_eq!(old.slot(), new.slot());
        assert_ne!(old.generation(), new.generation());
        assert!(matches!(net.tx_base(old), Err(Error::InvalidHandle)));
        let next = net.tx_base(new).unwrap();
        if let Some(first) = first {
            let next = next.unwrap();
            assert_eq!(first.core_index, next.core_index);
            assert_ne!(first.core_generation, next.core_generation);
        } else {
            assert_eq!(next, None);
        }
    }
}

#[test]
fn pending_fast_bytes_advance_the_stream_but_only_packets_advance_the_queue() {
    let (to_server, to_client) = (Queue::default(), Queue::default());
    let io = TestIo::new(&to_client, &to_server, TestIoStats::new());
    let mut client = Network::new(config(1, CLIENT_MAC, SERVER_MAC), io, [1; 32], 0).unwrap();
    let wire = TestIo::new(&to_server, &to_client, TestIoStats::new());
    let io = Recorder { wire, position: Some(0) };
    let mut server = Network::new(config(2, SERVER_MAC, CLIENT_MAC), io, [2; 32], 0).unwrap();
    let listener = server.listen(9000, 2).unwrap();
    let c = client.connect(SocketAddr::from(([10, 76, 0, 2], 9000))).unwrap();
    assert_eq!(client.tx_base(c).unwrap(), None);
    for now in [1000, 2000] {
        client.drive_step(now, BUDGET);
        server.drive_step(now, BUDGET);
    }
    // The incoming connection already has a core slot. Give the first native slot to another open.
    server.connect(SocketAddr::from(([10, 76, 0, 1], 9001))).unwrap();
    let id = server.accept(listener).unwrap();
    let core = server.conn(id).unwrap().core;
    assert_ne!(id.slot(), core.index());
    let before = server.tx_base(id).unwrap().unwrap();
    assert_eq!((before.core_index as usize, before.core_generation), server.conn_core_key(id).unwrap());
    assert_eq!((before.position, before.progress.queued_end), (1, 0)); // SYN-ACK only
    server.write_whole(id, b"abc", WriteOptions::default());
    let queued = server.tx_base(id).unwrap().unwrap();
    assert_eq!(queued.position, before.position);
    assert_eq!(queued.progress, server.send_progress(id).unwrap());
    assert_eq!(queued.progress.queued_end, 3);
    assert_eq!(queued.progress.next_write_sequence, before.progress.next_write_sequence.wrapping_add(3));
    assert_eq!(server.endpoint.send_progress(core).unwrap().queued_end, 0, "still pending in native");
    assert!(to_client.borrow().is_empty());
}
