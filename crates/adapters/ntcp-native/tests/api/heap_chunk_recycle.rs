use crate::{alloc::CHUNKS, common::*};
use ntcp_native::*;
use std::net::{IpAddr, SocketAddr};

#[inline]
fn pattern_byte(offset: usize) -> u8 { ((offset.wrapping_mul(31) ^ (offset >> 8).wrapping_mul(17) ^ 0xA5) & 0xff) as u8 }

#[allow(clippy::too_many_arguments)]
fn send_and_verify_64k(
    server: &mut Network<BurstWire>, client: &mut Network<BurstWire>, s: ConnId, c: ConnId,
    write_buf: &mut [u8], read_buf: &mut [u8], stream_offset: &mut usize, now: &mut u64,
) {
    let (base, total) = (*stream_offset, write_buf.len());
    for (i, b) in write_buf.iter_mut().enumerate() { *b = pattern_byte(base + i); }
    let (mut sent, mut received) = (0, 0);
    for _ in 0..2_000 {
        while sent < total {
            match server.try_write(s, &write_buf[sent..], WriteOptions::default()) {
                Ok(r) if r.accepted > 0 => sent += r.accepted,
                Ok(_) | Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                Err(err) => panic!("write: {err:?}"),
            }
        }
        let _ = server.push(s, *now);
        server.drive_step(*now, BUDGET64);
        client.drive_step(*now, BUDGET64);
        loop {
            match client.try_read_len(c, read_buf) {
                Ok(0) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Ok(n) => {
                    for (i, &actual) in read_buf[..n].iter().enumerate() { assert_eq!(actual, pattern_byte(base + received + i)); }
                    received += n;
                }
                Err(err) => panic!("read: {err:?}"),
            }
        }
        if sent == total && received == total && server.transport_info(s).unwrap().unacked == 0 {
            *stream_offset += total;
            return;
        }
        *now += 500;
    }
    panic!("64 KiB transfer stalled: sent={sent}/{total} received={received}/{total}");
}

#[test]
fn fast_path_bulk_writes_recycle_heap_chunks_with_zero_steady_state_large_allocs() {
    const MTU: usize = 1500;
    const WRITE_LEN: usize = 64 * 1024;
    const WARMUP_WRITES: usize = 4;
    const STEADY_WRITES: usize = 100;
    let (to_server, to_client) = (Queue::default(), Queue::default());
    let make_cfg = |ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]| {
        let mut c = NetworkConfig::new(IpAddr::from(ip), MTU as u32, 256 << 20);
        (c.tcp.max_connections, c.tcp.max_listeners, c.tcp.max_buffer_bytes) = (16, 4, 64 * 1024 * 1024);
        (c.tcp.connection.mss, c.tcp.connection.nagle) = ((MTU - 40) as u16, false);
        (c.tcp.connection.send_capacity, c.tcp.connection.send_capacity_max) = (512 * 1024, 1024 * 1024);
        (c.tcp.connection.receive_capacity, c.tcp.connection.receive_capacity_max) = (512 * 1024, 1024 * 1024);
        c.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
        c
    };
    let mut client = Network::new(make_cfg([10, 88, 0, 1], MAC_A, MAC_B), BurstWire::new(to_client.clone(), to_server.clone(), MTU), [21; 32], 0).unwrap();
    let mut server = Network::new(make_cfg([10, 88, 0, 2], MAC_B, MAC_A), BurstWire::new(to_server, to_client, MTU), [22; 32], 0).unwrap();
    let (listener, c, mut now) = (server.listen(7601, 8).unwrap(), client.connect(SocketAddr::from(([10, 88, 0, 2], 7601))).unwrap(), 0u64);
    let s = loop {
        now += MS; client.drive_step(now, BUDGET64); server.drive_step(now, BUDGET64);
        if let Ok(s) = server.accept(listener) { break s; }
        assert!(now < SECOND, "handshake did not complete");
    };
    now += MS; client.drive_step(now, BUDGET64); server.drive_step(now, BUDGET64);
    let st = server.fast_path_stats();
    assert!(st.active_flows == 1 && st.tx_fallbacks.iter().sum::<u64>() == 0);

    let (mut write_buf, mut read_buf, mut stream_offset) = (vec![0u8; WRITE_LEN], vec![0u8; WRITE_LEN], 0);
    CHUNKS.set(0);
    for _ in 0..WARMUP_WRITES { send_and_verify_64k(&mut server, &mut client, s, c, &mut write_buf, &mut read_buf, &mut stream_offset, &mut now); }
    let chunks = CHUNKS.get();
    let st = server.fast_path_stats();
    assert!(chunks >= 4 && st.active_flows == 1 && st.tx_fast_writes >= WARMUP_WRITES as u64 && st.tx_fallbacks.iter().sum::<u64>() == 0);
    let fast_writes_before = st.tx_fast_writes;

    CHUNKS.set(0);
    for _ in 0..STEADY_WRITES { send_and_verify_64k(&mut server, &mut client, s, c, &mut write_buf, &mut read_buf, &mut stream_offset, &mut now); }
    let chunks = CHUNKS.get();
    let st = server.fast_path_stats();
    assert_eq!((chunks, st.active_flows, st.tx_fallbacks.iter().sum::<u64>(), stream_offset), (0, 1, 0, (WARMUP_WRITES + STEADY_WRITES) * WRITE_LEN));
    assert!(st.tx_fast_writes - fast_writes_before >= STEADY_WRITES as u64);
}
