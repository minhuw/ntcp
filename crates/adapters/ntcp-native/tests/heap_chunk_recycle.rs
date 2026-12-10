use ntcp_io::{
    FastPathTxFlags, PacketIo, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxFrame, TransmitError,
    TransmitRequest, TxOutcome, TxPacket,
};
use ntcp_native::*;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::RefCell,
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

const CHUNK_THRESHOLD: usize = 16 * 1024;
const CLIENT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const SERVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const BUDGET: WorkBudget = WorkBudget::new(64, 64, 64, 64);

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
        // SAFETY: delegates directly to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) && layout.size() >= CHUNK_THRESHOLD {
            LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) && new_size >= CHUNK_THRESHOLD {
            LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: delegates directly to `System`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;

fn ipv4_header_checksum_20b(hdr: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    for i in (0..20).step_by(2) {
        if i == 10 {
            continue;
        }
        sum += u32::from(u16::from_be_bytes([hdr[i], hdr[i + 1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn finish_eth_frame(frame: &mut Vec<u8>, ipv4_checksum_offload: bool) {
    if ipv4_checksum_offload && frame.len() >= 34 && frame[12..14] == [0x08, 0x00] && frame[14] == 0x45 {
        let ip_hdr: &[u8; 20] = frame[14..34].try_into().unwrap();
        let csum = ipv4_header_checksum_20b(ip_hdr);
        frame[24..26].copy_from_slice(&csum.to_be_bytes());
    }
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
}

/// Ethernet burst-capable mock backend that intentionally leaves
/// `PacketIo::tx_chunk_source` at its default (`HeapChunkSource::default()`).
struct MockBurstIo {
    incoming: Queue,
    outgoing: Queue,
    active_burst: Vec<Option<Box<[u8]>>>,
    fast_tx_stage: Vec<Vec<u8>>,
    pkt_tx_stage: Vec<Vec<u8>>,
    mtu: usize,
}

impl MockBurstIo {
    fn new(incoming: &Queue, outgoing: &Queue, mtu: usize) -> Self {
        Self {
            incoming: incoming.clone(),
            outgoing: outgoing.clone(),
            active_burst: Vec::with_capacity(RX_BURST_MAX),
            fast_tx_stage: Vec::with_capacity(256),
            pkt_tx_stage: Vec::with_capacity(256),
            mtu,
        }
    }
}

impl PacketIo for MockBurstIo {
    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }

    fn max_packet_len(&self) -> Option<usize> {
        Some(self.mtu + 14)
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
            return Ok(None);
        };
        out[..pkt.len()].copy_from_slice(&pkt);
        Ok(Some(pkt.len()))
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let mut frame = Vec::with_capacity(packet.len().max(60));
        frame.extend_from_slice(packet);
        finish_eth_frame(&mut frame, false);
        self.outgoing.borrow_mut().push_back(frame);
        Ok(TxOutcome::Submitted)
    }

    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        if request.segmentation.is_some()
            || request.ipv4_checksum_offload
            || request.tcp_checksum_offload
        {
            return Err(TransmitError::Unsupported);
        }
        let len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let mut frame = Vec::with_capacity(len.max(60));
        frame.extend_from_slice(packet.header);
        for part in packet.payload {
            frame.extend_from_slice(part.bytes());
        }
        finish_eth_frame(&mut frame, false);
        self.pkt_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }

    fn flush_transmit(&mut self) -> io::Result<usize> {
        let mut out = self.outgoing.borrow_mut();
        for frame in self.pkt_tx_stage.drain(..) {
            out.push_back(frame);
        }
        Ok(0)
    }

    fn fast_path_burst_supported(&self) -> bool {
        true
    }

    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.active_burst.clear();
        let cap = out.len().min(RX_BURST_MAX);
        let mut n = 0;
        while n < cap {
            let Some(pkt) = self.incoming.borrow_mut().pop_front() else {
                break;
            };
            let boxed = pkt.into_boxed_slice();
            out[n] = RxBurstSlot {
                data: boxed.as_ptr(),
                len: boxed.len() as u16,
                l3_good: true,
                l4_good: true,
                slot_token: n as u32,
                rss_hash: 0,
                fdir_mark: 0,
            };
            self.active_burst.push(Some(boxed));
            n += 1;
        }
        Ok(n)
    }

    fn release_rx_burst(&mut self, count: usize) {
        assert!(count <= self.active_burst.len());
        self.active_burst.clear();
    }

    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        let Some(slot) = self.active_burst.get_mut(slot_token as usize) else {
            return Ok(None);
        };
        let Some(bytes) = slot.take() else {
            return Ok(None);
        };
        Ok(Some(RxFrame::copy_from_slice(&bytes)))
    }

    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        if flags.tcp_checksum_offload {
            return Err(TransmitError::Unsupported);
        }
        let mut frame = Vec::with_capacity((header.len() + payload.len()).max(60));
        frame.extend_from_slice(header);
        frame.extend_from_slice(payload);
        finish_eth_frame(&mut frame, flags.ipv4_checksum_offload);
        self.fast_tx_stage.push(frame);
        Ok(TxOutcome::Submitted)
    }

    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        let mut out = self.outgoing.borrow_mut();
        for frame in self.fast_tx_stage.drain(..) {
            out.push_back(frame);
        }
        Ok(0)
    }
}

#[inline]
fn pattern_byte(stream_offset: usize) -> u8 {
    ((stream_offset.wrapping_mul(31) ^ (stream_offset >> 8).wrapping_mul(17) ^ 0xA5) & 0xff) as u8
}

fn fill_pattern(buf: &mut [u8], base_offset: usize) {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = pattern_byte(base_offset + i);
    }
}

#[allow(clippy::too_many_arguments)]
fn send_and_verify_64k(
    server: &mut Network<MockBurstIo>,
    client: &mut Network<MockBurstIo>,
    s: ConnId,
    c: ConnId,
    write_buf: &mut [u8],
    read_buf: &mut [u8],
    stream_offset: &mut usize,
    now: &mut u64,
) {
    let base = *stream_offset;
    let total = write_buf.len();
    fill_pattern(write_buf, base);

    let mut sent = 0usize;
    let mut received = 0usize;
    for _ in 0..2_000 {
        while sent < total {
            match server.try_write(s, &write_buf[sent..], WriteOptions::default()) {
                Ok(receipt) if receipt.accepted > 0 => sent += receipt.accepted,
                Ok(_) | Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                Err(err) => panic!("unexpected write error: {err:?}"),
            }
        }
        let _ = server.push(s, *now);
        server.drive(*now, BUDGET).unwrap();
        client.drive(*now, BUDGET).unwrap();
        loop {
            match client.try_read_len(c, read_buf) {
                Ok(0) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Ok(n) => {
                    for (i, &actual) in read_buf[..n].iter().enumerate() {
                        let expected = pattern_byte(base + received + i);
                        assert_eq!(
                            actual,
                            expected,
                            "payload mismatch at stream byte {}",
                            base + received + i
                        );
                    }
                    received += n;
                }
                Err(err) => panic!("unexpected read error: {err:?}"),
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
    panic!(
        "64 KiB transfer did not complete: sent={sent}/{total}, received={received}/{total}, unacked={}",
        server.transport_info(s).unwrap().unacked
    );
}

#[test]
fn fast_path_bulk_writes_recycle_heap_chunks_with_zero_steady_state_large_allocs() {
    const MTU: usize = 1500;
    const WRITE_LEN: usize = 64 * 1024;
    const WARMUP_WRITES: usize = 4;
    const STEADY_WRITES: usize = 100;

    let to_server: Queue = Rc::new(RefCell::new(VecDeque::with_capacity(1024)));
    let to_client: Queue = Rc::new(RefCell::new(VecDeque::with_capacity(1024)));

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
        cfg.tcp.connection.timestamps = true;
        cfg.tcp.connection.sack = true;
        cfg.tcp.connection.rack = true;
        cfg.tcp.connection.tlp = true;
        cfg.tcp.connection.nagle = false;
        cfg.link = Link::Ethernet {
            local_mac,
            next_hop: EthernetNextHop::Fixed(peer_mac),
        };
        cfg
    };

    let client_io = MockBurstIo::new(&to_client, &to_server, MTU);
    let server_io = MockBurstIo::new(&to_server, &to_client, MTU);

    let mut client = Network::new(
        make_cfg([10, 88, 0, 1], CLIENT_MAC, SERVER_MAC),
        client_io,
        [21; 32],
        0,
    )
    .unwrap();
    let mut server = Network::new(
        make_cfg([10, 88, 0, 2], SERVER_MAC, CLIENT_MAC),
        server_io,
        [22; 32],
        0,
    )
    .unwrap();

    let listener = server.listen(7601, 8).unwrap();
    let c = client
        .connect(SocketAddr::from(([10, 88, 0, 2], 7601)))
        .unwrap();

    let mut now = 0u64;
    let s = loop {
        now += 1_000;
        client.drive(now, BUDGET).unwrap();
        server.drive(now, BUDGET).unwrap();
        if let Ok(s) = server.accept(listener) {
            break s;
        }
        assert!(now < 1_000_000, "handshake did not complete");
    };
    now += 1_000;
    client.drive(now, BUDGET).unwrap();
    server.drive(now, BUDGET).unwrap();

    assert!(
        server.connection_fast_path_state(s).unwrap().fast_ok,
        "server connection must graduate to fast path before warmup"
    );

    let mut write_buf = vec![0u8; WRITE_LEN];
    let mut read_buf = vec![0u8; WRITE_LEN];
    let mut stream_offset = 0usize;

    // Warm up HeapChunkSource's LIFO recycler with 4 x 64 KiB bulk writes and
    // confirm the path genuinely allocates >= 16 KiB heap chunks before reuse.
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
    let warmup_allocs = LARGE_ALLOCS.load(Ordering::SeqCst);
    assert!(
        warmup_allocs >= 4,
        "expected warmup 64 KiB bulk writes to allocate >= 4 16 KiB chunks, got {warmup_allocs}"
    );

    assert!(
        server.connection_fast_path_state(s).unwrap().fast_ok,
        "server connection must remain on fast path after warmup"
    );
    let fast_writes_before = server.fast_path_stats().tx_fast_writes;

    // Steady-state measurement window: 100 consecutive 64 KiB bulk writes (6.4 MiB).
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

    let chunk_allocs = LARGE_ALLOCS.load(Ordering::SeqCst);
    let fast_writes_after = server.fast_path_stats().tx_fast_writes;
    let steady_fast_writes = fast_writes_after - fast_writes_before;

    eprintln!(
        "heap_chunk_recycle: writes={STEADY_WRITES}x64KiB total_bytes={stream_offset} \
         warmup_allocs_ge_16k={warmup_allocs} steady_fast_writes={steady_fast_writes} \
         chunk_allocs_ge_16k={chunk_allocs}"
    );

    assert_eq!(
        chunk_allocs, 0,
        "expected 0 >=16 KiB heap allocations across {STEADY_WRITES} x 64 KiB steady-state writes, got {chunk_allocs}"
    );
    assert!(
        steady_fast_writes >= STEADY_WRITES as u64,
        "fast path must stay active across steady-state bulk writes (got {steady_fast_writes})"
    );
    assert!(
        server.connection_fast_path_state(s).unwrap().fast_ok,
        "server connection must remain on fast path at end of transfer"
    );
    assert_eq!(
        stream_offset,
        (WARMUP_WRITES + STEADY_WRITES) * WRITE_LEN,
        "all warmup + steady-state bytes must be delivered byte-exact"
    );
}
