mod common;

use common::*;
use ntcp_native::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

const CHUNK_THRESHOLD: usize = 16 * 1024;

struct LargeAllocCounter;

static COUNTING: AtomicBool = AtomicBool::new(false);
static LARGE_ALLOCS: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOC: LargeAllocCounter = LargeAllocCounter;

unsafe impl GlobalAlloc for LargeAllocCounter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) && layout.size() >= CHUNK_THRESHOLD {
            LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) && layout.size() >= CHUNK_THRESHOLD {
            LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) && new_size >= CHUNK_THRESHOLD {
            LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[inline]
fn pattern_byte(offset: usize) -> u8 {
    ((offset.wrapping_mul(31) ^ (offset >> 8).wrapping_mul(17) ^ 0xA5) & 0xff) as u8
}

#[allow(clippy::too_many_arguments)]
fn send_and_verify_64k(
    server: &mut Network<BurstWire>,
    client: &mut Network<BurstWire>,
    s: ConnId,
    c: ConnId,
    write_buf: &mut [u8],
    read_buf: &mut [u8],
    stream_offset: &mut usize,
    now: &mut u64,
) {
    let base = *stream_offset;
    let total = write_buf.len();
    for (i, b) in write_buf.iter_mut().enumerate() {
        *b = pattern_byte(base + i);
    }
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
        server.drive(*now, BUDGET64).unwrap();
        client.drive(*now, BUDGET64).unwrap();
        loop {
            match client.try_read_len(c, read_buf) {
                Ok(0) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Ok(n) => {
                    for (i, &actual) in read_buf[..n].iter().enumerate() {
                        assert_eq!(actual, pattern_byte(base + received + i));
                    }
                    received += n;
                }
                Err(err) => panic!("read: {err:?}"),
            }
        }
        if sent == total
            && received == total
            && server.transport_info(s).unwrap().unacked == 0
        {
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
        let mut cfg = NetworkConfig::new(IpAddr::from(ip), MTU as u32);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_listeners = 4;
        cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024;
        cfg.tcp.connection.mss = (MTU - 40) as u16;
        cfg.tcp.connection.send_capacity = 512 * 1024;
        cfg.tcp.connection.send_capacity_max = 1024 * 1024;
        cfg.tcp.connection.receive_capacity = 512 * 1024;
        cfg.tcp.connection.receive_capacity_max = 1024 * 1024;
        cfg.tcp.connection.nagle = false;
        cfg.link = Link::Ethernet {
            local_mac,
            next_hop: EthernetNextHop::Fixed(peer_mac),
        };
        cfg
    };

    let mut client = Network::new(
        make_cfg([10, 88, 0, 1], MAC_A, MAC_B),
        BurstWire::new(to_client.clone(), to_server.clone(), MTU),
        [21; 32],
        0,
    )
    .unwrap();
    let mut server = Network::new(
        make_cfg([10, 88, 0, 2], MAC_B, MAC_A),
        BurstWire::new(to_server, to_client, MTU),
        [22; 32],
        0,
    )
    .unwrap();

    let listener = server.listen(7601, 8).unwrap();
    let c = client.connect(SocketAddr::from(([10, 88, 0, 2], 7601))).unwrap();
    let mut now = 0u64;
    let s = loop {
        now += MS;
        client.drive(now, BUDGET64).unwrap();
        server.drive(now, BUDGET64).unwrap();
        if let Ok(s) = server.accept(listener) {
            break s;
        }
        assert!(now < SECOND, "handshake did not complete");
    };
    now += MS;
    client.drive(now, BUDGET64).unwrap();
    server.drive(now, BUDGET64).unwrap();
    assert!(server.connection_fast_path_state(s).unwrap().fast_ok);

    let (mut write_buf, mut read_buf, mut stream_offset) =
        (vec![0u8; WRITE_LEN], vec![0u8; WRITE_LEN], 0);
    LARGE_ALLOCS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    for _ in 0..WARMUP_WRITES {
        send_and_verify_64k(
            &mut server,
            &mut client,
            s,
            c,
            &mut write_buf,
            &mut read_buf,
            &mut stream_offset,
            &mut now,
        );
    }
    COUNTING.store(false, Ordering::SeqCst);
    assert!(LARGE_ALLOCS.load(Ordering::SeqCst) >= 4);
    assert!(server.connection_fast_path_state(s).unwrap().fast_ok);
    let fast_writes_before = server.fast_path_stats().tx_fast_writes;

    LARGE_ALLOCS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    for _ in 0..STEADY_WRITES {
        send_and_verify_64k(
            &mut server,
            &mut client,
            s,
            c,
            &mut write_buf,
            &mut read_buf,
            &mut stream_offset,
            &mut now,
        );
    }
    COUNTING.store(false, Ordering::SeqCst);
    assert_eq!(LARGE_ALLOCS.load(Ordering::SeqCst), 0);
    assert!(server.fast_path_stats().tx_fast_writes - fast_writes_before >= STEADY_WRITES as u64);
    assert!(server.connection_fast_path_state(s).unwrap().fast_ok);
    assert_eq!(stream_offset, (WARMUP_WRITES + STEADY_WRITES) * WRITE_LEN);
}
