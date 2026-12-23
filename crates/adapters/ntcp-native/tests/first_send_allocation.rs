// Once a network is built, no send, receive or drive may allocate, or touch for the first
// time, a large block: that stops the thread in the middle of traffic. The page faults are
// checked besides the allocations, because zeroed memory costs nothing until it is written.
// Without memory for such a block the build fails, not a later send.
mod common;

use common::*;
use ntcp_native::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

const LARGE: usize = 256 * 1024;
const RETRANSMIT_RING: usize = FAST_PATH_RETX_SLOTS * FAST_PATH_RETX_SLOT_BYTES;
const LISTEN: u16 = 7601;
const ROUNDS: usize = 8;
const REQUEST: [u8; 100] = [7; 100];

struct LargestAlloc;
static COUNTING: AtomicBool = AtomicBool::new(false);
static LARGEST: AtomicUsize = AtomicUsize::new(0);
static REFUSED: AtomicUsize = AtomicUsize::new(usize::MAX);

#[global_allocator]
static ALLOC: LargestAlloc = LargestAlloc;

fn note(size: usize) {
    if COUNTING.load(Ordering::Relaxed) {
        LARGEST.fetch_max(size, Ordering::Relaxed);
    }
}

unsafe impl GlobalAlloc for LargestAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        if layout.size() >= REFUSED.load(Ordering::Relaxed) {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn config(ip: [u8; 4], local_mac: [u8; 6], peer_mac: [u8; 6]) -> NetworkConfig {
    let mut c = NetworkConfig::new(IpAddr::from(ip), 1500);
    (c.tcp.connection.mss, c.tcp.connection.nagle) = (1460, false);
    c.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
    c
}

fn build() -> (Network<BurstWire>, Network<BurstWire>) {
    let (to_server, to_client) = (Queue::default(), Queue::default());
    let client = BurstWire::new(to_client.clone(), to_server.clone(), 1500);
    let server = BurstWire::new(to_server, to_client, 1500);
    (
        Network::new(config([10, 88, 0, 1], MAC_A, MAC_B), client, [21; 32], 0).unwrap(),
        Network::new(config([10, 88, 0, 2], MAC_B, MAC_A), server, [22; 32], 0).unwrap(),
    )
}

fn send(from: (&mut Network<BurstWire>, ConnId), to: (&mut Network<BurstWire>, ConnId), now: &mut u64) {
    let mut read = [0; 2 * REQUEST.len()];
    assert_eq!(from.0.try_write(from.1, &REQUEST, WriteOptions::default()).unwrap().accepted, REQUEST.len());
    let _ = from.0.push(from.1, *now);
    from.0.drive_step(*now, BUDGET64);
    to.0.drive_step(*now, BUDGET64);
    assert_eq!(to.0.try_read_len(to.1, &mut read).unwrap(), REQUEST.len());
    *now += MS;
}

fn requests_and_replies(client: &mut Network<BurstWire>, server: &mut Network<BurstWire>) {
    let (listener, mut now) = (server.listen(LISTEN, 8).unwrap(), 0);
    let c = client.connect(SocketAddr::from(([10, 88, 0, 2], LISTEN))).unwrap();
    let s = loop {
        now += MS;
        client.drive_step(now, BUDGET64);
        server.drive_step(now, BUDGET64);
        if let Ok(s) = server.accept(listener) { break s; }
        assert!(now < SECOND, "handshake did not complete");
    };
    for _ in 0..ROUNDS {
        send((client, c), (server, s), &mut now);
        send((server, s), (client, c), &mut now);
    }
    for network in [client, server] {
        assert!(network.fast_path_stats().tx_fast_writes > 0, "the fast path sent nothing");
    }
}

#[test]
fn traffic_allocates_nothing_large_after_the_build() {
    let (mut client, mut server) = build();
    COUNTING.store(true, Ordering::SeqCst);
    requests_and_replies(&mut client, &mut server);
    COUNTING.store(false, Ordering::SeqCst);
    let largest = LARGEST.load(Ordering::SeqCst);
    assert!(largest < LARGE, "traffic allocated {largest} bytes at once");
}

#[test]
fn a_build_without_memory_for_the_retransmit_ring_fails() {
    let wire = BurstWire::new(Queue::default(), Queue::default(), 1500);
    REFUSED.store(RETRANSMIT_RING, Ordering::SeqCst);
    let built = Network::new(config([10, 88, 0, 1], MAC_A, MAC_B), wire, [21; 32], 0);
    REFUSED.store(usize::MAX, Ordering::SeqCst);
    assert!(matches!(built, Err(Error::Capacity)), "built without its retransmit ring");
}

#[cfg(target_os = "linux")]
#[test]
fn traffic_touches_nothing_large_for_the_first_time() {
    fn minor_faults() -> i64 {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()) }, 0);
        unsafe { usage.assume_init() }.ru_minflt
    }
    // The first pair faults in the code. It stays alive, so the second gets fresh memory.
    let (mut warm_client, mut warm_server) = build();
    requests_and_replies(&mut warm_client, &mut warm_server);
    let (mut client, mut server) = build();
    let before = minor_faults();
    requests_and_replies(&mut client, &mut server);
    let faults = minor_faults() - before;
    assert!(faults < 256, "traffic took {faults} page faults");
}
