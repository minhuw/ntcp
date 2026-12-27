// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! L2b real-thread concurrency stress tests: real `Runtime`, multiple app threads, `Barrier`
//! synchronization, concurrent `dup` alias read/write/close, ancillary copy faults, 16 KiB TX
//! chunk backpressure, and multi-alias `EPOLLET` wakeups with watchdog + event ring log.

use super::*;
use crate::test_support::mock_abi::{LOCAL_IP, LOCAL_MAC, PEER_IP, PEER_MAC};
use crate::test_support::{MockIo, MockIoState, eth_frame, run_child, sockaddr_v4};
use ntcp_io::{PacketIo, PacketLayer, ReceivedPacket, TimestampCapabilities, TxOutcome, TxTimestampCompletion, TxTimestampRequest, ZeroCopyCapabilities};
use std::collections::VecDeque;
use std::sync::{Arc, Barrier, Condvar, Mutex, OnceLock, atomic::AtomicBool};
use std::time::{Duration, Instant};

struct EventRing {
    started: Instant,
    seq: AtomicUsize,
    buf: Mutex<VecDeque<(usize, u128, &'static str, String)>>,
}

impl EventRing {
    const CAP: usize = 256;
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            seq: AtomicUsize::new(0),
            buf: Mutex::new(VecDeque::with_capacity(Self::CAP)),
        })
    }
    fn log(&self, who: &'static str, msg: impl Into<String>) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let ms = self.started.elapsed().as_millis();
        let mut g = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() == Self::CAP {
            g.pop_front();
        }
        g.push_back((seq, ms, who, msg.into()));
    }
    fn dump(&self) -> String {
        let g = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::from("=== L2b Stress Event Ring (most recent) ===\n");
        for (seq, ms, who, msg) in g.iter() {
            use std::fmt::Write;
            let _ = writeln!(out, "  #{seq:05} +{ms:05}ms [{who}] {msg}");
        }
        out
    }
}

struct Watchdog {
    done: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn start(timeout: Duration, ring: Arc<EventRing>, name: &'static str) -> Self {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let d2 = done.clone();
        let thread = std::thread::spawn(move || {
            let (lock, cv) = &*d2;
            let g = lock.lock().unwrap();
            let (g, _) = cv.wait_timeout_while(g, timeout, |finished| !*finished).unwrap();
            if !*g {
                let msg = format!("WATCHDOG TIMEOUT ({timeout:?}) in {name}\n{}", ring.dump());
                unsafe {
                    libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len());
                }
                std::process::abort();
            }
        });
        Self { done, thread: Some(thread) }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let (lock, cv) = &*self.done;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct SlabMockIo {
    inner: MockIo,
    slab_chunks: usize,
    chunk_size: usize,
}

impl PacketIo for SlabMockIo {
    fn layer(&self) -> PacketLayer { self.inner.layer() }
    fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> { self.inner.local_ip_mtu() }
    fn max_packet_len(&self) -> Option<usize> { self.inner.max_packet_len() }
    fn packet_mark_supported(&self) -> bool { self.inner.packet_mark_supported() }
    fn set_packet_mark(&mut self, mark: u32) -> std::io::Result<()> { self.inner.set_packet_mark(mark) }
    fn timestamp_capabilities(&self) -> TimestampCapabilities { self.inner.timestamp_capabilities() }
    fn zero_copy_capabilities(&self) -> Option<ZeroCopyCapabilities> { self.inner.zero_copy_capabilities() }
    fn zero_copy_payload_supported(&self, payload: &ntcp_io::Payload) -> bool { self.inner.zero_copy_payload_supported(payload) }
    fn transmit(&mut self, bytes: &[u8]) -> std::io::Result<TxOutcome> { self.inner.transmit(bytes) }
    fn transmit_with_timestamp(&mut self, bytes: &[u8], request: TxTimestampRequest) -> std::io::Result<TxOutcome> {
        self.inner.transmit_with_timestamp(bytes, request)
    }
    fn transmit_zero_copy(&mut self, packet: &ntcp_io::OwnedPacket) -> std::io::Result<TxOutcome> {
        self.inner.transmit_zero_copy(packet)
    }
    fn flush_transmit(&mut self) -> std::io::Result<usize> { self.inner.flush_transmit() }
    fn poll_tx_timestamp(&mut self) -> std::io::Result<Option<TxTimestampCompletion>> { self.inner.poll_tx_timestamp() }
    fn cancel_tx_timestamp(&mut self, cookie: u64) -> std::io::Result<bool> { self.inner.cancel_tx_timestamp(cookie) }
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> { self.inner.receive(out) }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> std::io::Result<Option<ReceivedPacket>> {
        self.inner.receive_with_metadata(out)
    }
    fn tx_chunk_source(&self) -> Box<dyn ntcp_io::TxChunkSource> {
        static VTABLE: ntcp_io::slab::TxChunkSlabVtable<ntcp_io::mem::AlignedRegion> =
            ntcp_io::slab::TxChunkSlabVtable::new();
        let mem = ntcp_io::mem::AlignedRegion::allocate(
            self.slab_chunks * self.chunk_size,
            ntcp_io::mem::HugepagePolicy::RegularOnly,
        )
        .unwrap();
        let slab = ntcp_io::slab::TxChunkSlab::from_memory(mem, self.slab_chunks as u32, self.chunk_size, &VTABLE).unwrap();
        Box::new(slab.source())
    }
}

/// Dedicated real `ntcp::Endpoint` echo server bridging frames to/from `MockIoState`.
struct EchoPeer {
    stop: Arc<AtomicBool>,
    cv: Arc<Condvar>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl EchoPeer {
    fn start(
        state: Arc<Mutex<MockIoState>>,
        cv: Arc<Condvar>,
        mut before_first_echo: Option<Arc<OnceLock<()>>>,
        ring: Arc<EventRing>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let cv2 = cv.clone();
        let handle = std::thread::Builder::new()
            .name("l2b-echo-peer".into())
            .spawn(move || {
                let mut cfg = ntcp::EndpointConfig::default();
                cfg.max_connections = 64;
                cfg.connection.nagle = false;
                cfg.connection.delayed_ack_us = 0;
                cfg.connection.timestamps = false;
                cfg.connection.receive_capacity = 256 * 1024;
                cfg.connection.send_capacity = 256 * 1024;
                let mut ep = ntcp::Endpoint::new(cfg, [77; 32], 0, |_| true).unwrap();
                let listener = ep.listen(SocketAddr::new(PEER_IP.into(), 8080), 32).unwrap();
                let mut conns: Vec<(ntcp::ConnectionId, VecDeque<u8>)> = Vec::new();
                let started = Instant::now();
                let mut tcp_buf = vec![0u8; 4096];
                let mut rx_buf = vec![0u8; 65536];

                while !stop2.load(Ordering::Acquire) {
                    let frames: Vec<Vec<u8>> = {
                        let mut g = state.lock().unwrap();
                        if g.sent.is_empty() {
                            let (ng, _) = cv2.wait_timeout(g, Duration::from_millis(2)).unwrap();
                            g = ng;
                        }
                        g.sent.drain(..).collect()
                    };
                    let now = started.elapsed().as_micros() as u64;
                    for frame in frames {
                        let Ok(eth) = ntcp_ethernet::parse_ethernet(&frame) else { continue };
                        let Ok(ip) = ntcp_ip::parse(eth.payload, false) else { continue };
                        if ip.protocol == 6 {
                            let _ = ep.input(now, ip.ip, ip.payload);
                        }
                    }
                    let _ = ep.on_timeout(now, 32);
                    while let Ok(cid) = ep.accept(listener) {
                        ring.log("peer", format!("accepted {cid:?}"));
                        conns.push((cid, VecDeque::new()));
                    }
                    for (cid, pending) in &mut conns {
                        loop {
                            match ep.read(*cid, &mut rx_buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if let Some(blocked) = before_first_echo.take() {
                                        blocked.wait();
                                    }
                                    pending.extend(&rx_buf[..n]);
                                }
                            }
                        }
                        if !pending.is_empty() {
                            let slice = pending.make_contiguous();
                            if let Ok(written) = ep.write(*cid, slice) {
                                pending.drain(..written);
                            }
                        }
                    }
                    conns.retain(|(cid, _)| !matches!(ep.state(*cid), Ok(ntcp::State::Closed) | Err(_)));
                    let mut out_frames = Vec::new();
                    for _ in 0..64 {
                        let Ok(poll) = ep.poll_transmit(now, &mut tcp_buf, 32) else { break };
                        let Some(tx) = poll.packet else { break };
                        let mut ip = vec![0u8; 20 + tx.len];
                        ip[20..].copy_from_slice(&tcp_buf[..tx.len]);
                        ntcp_ip::encode(&mut ip, tx, 0).unwrap();
                        let mut frame = eth_frame(LOCAL_MAC, PEER_MAC, ntcp_ethernet::ETHERTYPE_IPV4, &ip);
                        if frame.len() < 60 { frame.resize(60, 0); }
                        out_frames.push(frame);
                    }
                    if !out_frames.is_empty() {
                        let mut g = state.lock().unwrap();
                        for f in out_frames {
                            g.push_rx(f);
                        }
                        cv2.notify_all();
                    }
                }
            })
            .unwrap();
        Self { stop, cv, handle: Some(handle) }
    }
}

impl Drop for EchoPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.cv.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn start_stress_runtime(notsent_lowat: u32, slab_16k: Option<usize>) -> (Arc<Mutex<MockIoState>>, Arc<Condvar>) {
    let mut cfg = SocketConfig::new("l2b-stress", LOCAL_IP, 128 << 20);
    cfg.io.prefix = Some(24);
    cfg.io.egress_capacity = 16;
    cfg.socket.notsent_lowat = notsent_lowat;
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.nagle = false;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    cfg.tcp.connection.receive_capacity = 256 * 1024;
    cfg.tcp.connection.send_capacity = 256 * 1024;

    let cv = Arc::new(Condvar::new());
    let state = Arc::new(Mutex::new(MockIoState {
        layer: Some(PacketLayer::Ethernet),
        mtu: Some(1500),
        max_packet_len: Some(2048),
        zc_flatten_to_sent: true,
        notify: Some(cv.clone()),
        ..Default::default()
    }));
    let st = state.clone();
    crate::configure_with_packet_io(cfg, move || {
        let io: Box<dyn PacketIo> = match slab_16k {
            Some(chunks) => Box::new(SlabMockIo {
                inner: MockIo(st),
                slab_chunks: chunks,
                chunk_size: 16 * 1024,
            }),
            None => Box::new(MockIo(st)),
        };
        Ok(crate::EthernetPacketIo { io, local_mac: LOCAL_MAC, next_hop_mac: Some(PEER_MAC) })
    })
    .expect("configure_with_packet_io");
    (state, cv)
}

unsafe fn connect_blocking() -> i32 {
    unsafe {
        let fd = crate::ntcp_managed_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        assert!(fd >= 0, "socket failed: {}", errno());
        let addr = sockaddr_v4(PEER_IP, 8080);
        assert_eq!(connect(fd, (&raw const addr).cast(), 16), 0, "connect failed: {}", errno());
        fd
    }
}

/// L2b Stress Test 1: real `Runtime`, multiple app threads synchronized via `Barrier` driving
/// concurrent `dup` alias read/write/close + ancillary `EFAULT` copy failures across 4 connections.
/// Asserts zero panic, zero hang (watchdog), zero byte loss/duplication, and zero crosstalk.
#[test]
fn l2b_concurrent_dup_alias_read_write_close_and_ancillary_faults() {
    if !run_child(
        "runtime_stress_tests::l2b_concurrent_dup_alias_read_write_close_and_ancillary_faults",
        "NTCP_L2B_STRESS_ALIAS_CHILD",
    ) {
        return;
    }
    let ring = EventRing::new();
    let _watchdog = Watchdog::start(Duration::from_secs(15), ring.clone(), "l2b_alias_stress");
    let (state, cv) = start_stress_runtime(u32::MAX, None);
    let _peer = EchoPeer::start(state, cv, None, ring.clone());

    const CONNS: usize = 4;
    const CHUNK_SIZE: usize = 256;
    const WRITES_PER_THREAD: usize = 40;
    const TOTAL_BYTES_PER_CONN: usize = 2 * WRITES_PER_THREAD * CHUNK_SIZE;
    let tags: [u8; CONNS] = [0x11, 0x22, 0x33, 0x44];

    unsafe {
        let mut fds = Vec::with_capacity(CONNS);
        for &tag in &tags {
            let fd = connect_blocking();
            let on = 1i32;
            assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&raw const on).cast(), 4), 0);
            fds.push((fd, tag));
        }
        ring.log("main", format!("connected {CONNS} sockets"));

        // 5 threads per connection (2 writers, 2 readers, 1 ancillary fault injector) + main = 21.
        let start_barrier = Arc::new(Barrier::new(CONNS * 5 + 1));
        let close_barrier = Arc::new(Barrier::new(CONNS * 2));
        let mut joins = Vec::new();
        let fault_page = mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert_ne!(fault_page, MAP_FAILED);
        let fault_addr = fault_page as usize;

        for (idx, &(fd, tag)) in fds.iter().enumerate() {
            let w_alias = dup(fd);
            let r_alias = dup(fd);
            let f_alias = dup(fd);
            let c_alias = dup(fd);
            assert!(w_alias >= 0 && r_alias >= 0 && f_alias >= 0 && c_alias >= 0);

            let read_done = Arc::new(AtomicUsize::new(0));
            let writers_done = Arc::new(AtomicBool::new(false));
            let read_complete = Arc::new(AtomicBool::new(false));

            // 2 concurrent writers on original fd and dup alias.
            let w_bar = Arc::new(Barrier::new(2));
            for (w_idx, wfd) in [(0usize, fd), (1usize, w_alias)] {
                let sb = start_barrier.clone();
                let wb = w_bar.clone();
                let wd = writers_done.clone();
                let r = ring.clone();
                joins.push(std::thread::spawn(move || {
                    sb.wait();
                    let buf = vec![tag; CHUNK_SIZE];
                    for iter in 0..WRITES_PER_THREAD {
                        let mut off = 0;
                        while off < buf.len() {
                            let n = if (iter + w_idx) % 2 == 0 {
                                write(wfd, buf[off..].as_ptr().cast(), buf.len() - off)
                            } else {
                                let iov = [
                                    iovec { iov_base: buf[off..].as_ptr().cast_mut().cast(), iov_len: 1 },
                                    iovec { iov_base: buf[off + 1..].as_ptr().cast_mut().cast(), iov_len: buf.len() - off - 1 },
                                ];
                                writev(wfd, iov.as_ptr(), if buf.len() - off > 1 { 2 } else { 1 })
                            };
                            assert!(n > 0, "conn {idx} writer {w_idx} failed: n={n} errno={}\n{}", errno(), r.dump());
                            off += n as usize;
                        }
                    }
                    r.log("writer", format!("conn={idx} w={w_idx} done"));
                    if wb.wait().is_leader() {
                        wd.store(true, Ordering::Release);
                    }
                }));
            }

            // 2 concurrent readers on original fd and dup alias checking zero crosstalk & exact total.
            let readers = Arc::new(Barrier::new(2));
            for (r_idx, rfd) in [(0usize, fd), (1usize, r_alias)] {
                let readers = readers.clone();
                let sb = start_barrier.clone();
                let rd = read_done.clone();
                let rc = read_complete.clone();
                let r = ring.clone();
                joins.push(std::thread::spawn(move || {
                    sb.wait();
                    let mut buf = [0u8; 512];
                    loop {
                        let prev = rd.load(Ordering::Acquire);
                        if prev >= TOTAL_BYTES_PER_CONN {
                            break;
                        }
                        let n = recv(rfd, buf.as_mut_ptr().cast(), buf.len(), MSG_DONTWAIT);
                        if n < 0 {
                            let e = errno();
                            assert_eq!(e, EAGAIN, "conn {idx} reader {r_idx} err={e}\n{}", r.dump());
                            std::thread::yield_now();
                            continue;
                        }
                        assert!(n > 0, "unexpected EOF on conn {idx} reader {r_idx}\n{}", r.dump());
                        let slice = &buf[..n as usize];
                        assert!(
                            slice.iter().all(|&b| b == tag),
                            "CROSSTALK detected on conn {idx} (expected {tag:#x}, got {:?})\n{}",
                            &slice[..slice.len().min(16)],
                            r.dump()
                        );
                        let now_total = rd.fetch_add(n as usize, Ordering::AcqRel) + n as usize;
                        assert!(now_total <= TOTAL_BYTES_PER_CONN, "over-read on conn {idx}: {now_total}");
                        if now_total == TOTAL_BYTES_PER_CONN {
                            break;
                        }
                    }
                    // The other reader may still be between the count check and recv on r_alias.
                    if readers.wait().is_leader() {
                        rc.store(true, Ordering::Release);
                    }
                    r.log("reader", format!("conn={idx} r={r_idx} done"));
                }));
            }

            // Concurrent ancillary copy-failure thread: hammers recvmsg with PROT_NONE msg_control/msg_name.
            {
                let sb = start_barrier.clone();
                let rc = read_complete.clone();
                let cb = close_barrier.clone();
                let r = ring.clone();
                joins.push(std::thread::spawn(move || {
                    sb.wait();
                    let mut tmp = [0u8; 16];
                    let mut faults = 0usize;
                    while !rc.load(Ordering::Acquire) {
                        let mut iov = iovec { iov_base: tmp.as_mut_ptr().cast(), iov_len: tmp.len() };
                        let mut m: msghdr = std::mem::zeroed();
                        m.msg_iov = &mut iov;
                        m.msg_iovlen = 1;
                        if faults % 2 == 0 {
                            m.msg_control = fault_addr as *mut c_void;
                            m.msg_controllen = 24;
                        } else {
                            m.msg_name = fault_addr as *mut c_void;
                            m.msg_namelen = 16;
                        }
                        let res = recvmsg(f_alias, &mut m, MSG_DONTWAIT);
                        if res < 0 {
                            let e = errno();
                            assert!(e == EFAULT || e == EAGAIN, "conn {idx} fault thread err={e}\n{}", r.dump());
                            if e == EFAULT { faults += 1; }
                        }
                        std::thread::yield_now();
                    }
                    r.log("fault", format!("conn={idx} EFAULTs={faults}"));
                    // Concurrent alias close storm across threads!
                    cb.wait();
                    assert_eq!(close(f_alias), 0);
                    assert_eq!(close(w_alias), 0);
                    assert_eq!(close(r_alias), 0);
                }));
            }

            // Concurrent close peer thread for c_alias after reads finish.
            {
                let rc = read_complete.clone();
                let cb = close_barrier.clone();
                let r = ring.clone();
                joins.push(std::thread::spawn(move || {
                    while !rc.load(Ordering::Acquire) {
                        std::thread::yield_now();
                    }
                    cb.wait();
                    assert_eq!(close(c_alias), 0);
                    r.log("closer", format!("conn={idx} c_alias closed"));
                }));
            }
        }

        start_barrier.wait();
        for j in joins {
            j.join().unwrap_or_else(|e| panic!("worker panicked: {e:?}\n{}", ring.dump()));
        }

        // Original `fd`s must still be valid until final close, then return EBADF!
        for (idx, &(fd, _)) in fds.iter().enumerate() {
            let mut val = -1i32;
            let mut len = 4u32;
            assert_eq!(getsockopt(fd, IPPROTO_TCP, TCP_INQ, (&raw mut val).cast(), &mut len), 0);
            assert_eq!(val, 1, "conn {idx} last alias lost TCP_INQ");
            assert_eq!(close(fd), 0);
            assert_eq!((getsockopt(fd, IPPROTO_TCP, TCP_INQ, (&raw mut val).cast(), &mut len), errno()), (-1, EBADF));
        }
        assert_eq!(munmap(fault_page, 4096), 0);
        ring.log("main", "all connections cleanly closed");
    }
}

/// L2b Stress Test 2: real `Runtime` with 16 KiB `TxChunkSlab` backpressure (3 chunks) and
/// `TCP_NOTSENT_LOWAT = 4000`, driving multi-alias `EPOLLET` wakeups (WITHOUT calling `poll()`)
/// concurrently with 48 KiB blocking & nonblocking writes across 3 connections.
#[test]
fn l2b_16k_tx_chunk_backpressure_and_multi_alias_epollet_wakeups() {
    if !run_child(
        "runtime_stress_tests::l2b_16k_tx_chunk_backpressure_and_multi_alias_epollet_wakeups",
        "NTCP_L2B_STRESS_16K_EPOLLET_CHILD",
    ) {
        return;
    }
    let ring = EventRing::new();
    let _watchdog = Watchdog::start(Duration::from_secs(15), ring.clone(), "l2b_16k_epollet_stress");
    const CONNS: usize = 3;
    let (state, cv) = start_stress_runtime(4000, Some(CONNS));
    // Hold the first data ACK until the first writer hits TCP_NOTSENT_LOWAT.
    // Otherwise a fast peer can drain all writes without a single EAGAIN.
    let backpressure = Arc::new(OnceLock::new());
    let _peer = EchoPeer::start(state, cv, Some(backpressure.clone()), ring.clone());

    const PAYLOAD_LEN: usize = 48 * 1024; // 3x the 16 KiB TX chunk size!
    let tags: [u8; CONNS] = [0xA1, 0xB2, 0xC3];
    let total_epollet_out_events = Arc::new(AtomicUsize::new(0));
    let total_dual_alias_wakeups = Arc::new(AtomicUsize::new(0));

    unsafe {
        let mut sockets = Vec::with_capacity(CONNS);
        for &tag in &tags {
            let fd = connect_blocking();
            let alias = dup(fd);
            assert!(alias >= 0);
            let epfd = readiness::epoll_create1(EPOLL_CLOEXEC);
            assert!(epfd >= 0);
            for reg in [fd, alias] {
                let mut ev = epoll_event { events: (EPOLLOUT | EPOLLIN | EPOLLET) as u32, u64: reg as u64 };
                assert_eq!(readiness::epoll_ctl(epfd, EPOLL_CTL_ADD, reg, &mut ev), 0);
            }
            // Drain initial EPOLLOUT registration edge on both aliases before starting writes.
            let mut init_evs = [epoll_event { events: 0, u64: 0 }; 2];
            assert_eq!(readiness::epoll_wait(epfd, init_evs.as_mut_ptr(), 2, 100), 2);
            sockets.push((fd, alias, epfd, tag));
        }

        // 2 threads per connection (EPOLLET-driven nonblocking writer + blocking/reader verifier) + main.
        let barrier = Arc::new(Barrier::new(CONNS * 2 + 1));
        let mut joins = Vec::new();

        for (idx, &(fd, alias, epfd, tag)) in sockets.iter().enumerate() {
            // Thread A: nonblocking writer driven strictly by multi-alias EPOLLET wakeups (NO poll()!).
            {
                let b = barrier.clone();
                let r = ring.clone();
                let blocked = backpressure.clone();
                let out_cnt = total_epollet_out_events.clone();
                let dual_cnt = total_dual_alias_wakeups.clone();
                joins.push(std::thread::spawn(move || {
                    b.wait();
                    let payload = vec![tag; PAYLOAD_LEN];
                    // Let one connection fill its own send queue before the others
                    // compete for chunks. An empty socket can be writable even when
                    // the slab cannot supply its first chunk.
                    if idx != 0 {
                        blocked.wait();
                    }
                    let mut sent = 0usize;
                    let mut eagain_waits = 0usize;
                    let mut out_wakeups = 0usize;
                    while sent < payload.len() {
                        // Alternate between fd and alias!
                        let target = if (sent / 4096) % 2 == 0 { fd } else { alias };
                        let n = send(target, payload[sent..].as_ptr().cast(), payload.len() - sent, MSG_DONTWAIT);
                        if n > 0 {
                            sent += n as usize;
                            continue;
                        }
                        let e = errno();
                        assert_eq!(e, EAGAIN, "conn {idx} nonblocking write err={e}\n{}", r.dump());
                        eagain_waits += 1;
                        // The writer that releases the peer must consume a writable edge
                        // before retrying send, even if the echo becomes readable first.
                        let first = idx == 0 && eagain_waits == 1;
                        if first {
                            r.log("nb-writer", format!("conn={idx} blocked after {sent} bytes"));
                            blocked.set(()).unwrap();
                        }
                        let mut evs = [epoll_event { events: 0, u64: 0 }; 2];
                        let k = loop {
                            let k = readiness::epoll_wait(epfd, evs.as_mut_ptr(), 2, if first { -1 } else { 20 });
                            assert!(k >= 0, "epoll_wait failed: {}\n{}", errno(), r.dump());
                            if !first || evs[..k as usize].iter().any(|ev| ev.events & EPOLLOUT as u32 != 0) {
                                break k;
                            }
                        };
                        let mut saw_fd = false;
                        let mut saw_alias = false;
                        for ev in &evs[..k as usize] {
                            let bits = ev.events;
                            let who = ev.u64 as i32;
                            if bits & EPOLLOUT as u32 != 0 {
                                out_wakeups += 1;
                                if who == fd { saw_fd = true; }
                                if who == alias { saw_alias = true; }
                            }
                        }
                        if saw_fd && saw_alias {
                            dual_cnt.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    assert!(idx != 0 || eagain_waits != 0, "first writer never blocked\n{}", r.dump());
                    out_cnt.fetch_add(out_wakeups, Ordering::Relaxed);
                    r.log("nb-writer", format!("conn={idx} sent={sent} eagain_waits={eagain_waits} out_wakeups={out_wakeups}"));
                    // Also drive a blocking 32 KiB write (> 16 KiB slab chunk) across alias under contention!
                    let blk_payload = vec![tag; 32 * 1024];
                    let mut blk_sent = 0usize;
                    while blk_sent < blk_payload.len() {
                        let n = write(alias, blk_payload[blk_sent..].as_ptr().cast(), blk_payload.len() - blk_sent);
                        assert!(n > 0, "conn {idx} blocking write failed: {n} errno={}\n{}", errno(), r.dump());
                        blk_sent += n as usize;
                    }
                    r.log("blk-writer", format!("conn={idx} blk_sent={blk_sent}"));
                }));
            }

            // Thread B: reader verifying exact echoed byte count (48 KiB + 32 KiB = 80 KiB) & zero crosstalk.
            {
                let b = barrier.clone();
                let r = ring.clone();
                let total_expected = PAYLOAD_LEN + 32 * 1024;
                joins.push(std::thread::spawn(move || {
                    b.wait();
                    let mut buf = [0u8; 4096];
                    let mut got = 0usize;
                    while got < total_expected {
                        let rfd = if (got / 4096) % 2 == 0 { alias } else { fd };
                        let n = read(rfd, buf.as_mut_ptr().cast(), buf.len());
                        assert!(n > 0, "conn {idx} read failed: n={n} errno={}\n{}", errno(), r.dump());
                        assert!(
                            buf[..n as usize].iter().all(|&byte| byte == tag),
                            "CROSSTALK on conn {idx} (expected {tag:#x})\n{}",
                            r.dump()
                        );
                        got += n as usize;
                    }
                    r.log("reader", format!("conn={idx} verified {got} bytes"));
                }));
            }
        }

        barrier.wait();
        for j in joins {
            j.join().unwrap_or_else(|e| panic!("worker panicked: {e:?}\n{}", ring.dump()));
        }
        assert!(
            total_epollet_out_events.load(Ordering::Relaxed) > 0,
            "expected at least one EPOLLET EPOLLOUT wakeup under 16 KiB slab + lowat backpressure\n{}",
            ring.dump()
        );
        assert!(
            total_dual_alias_wakeups.load(Ordering::Relaxed) > 0,
            "expected both fd and dup alias to wake on EPOLLET EPOLLOUT\n{}",
            ring.dump()
        );
        for (fd, alias, epfd, _) in sockets {
            assert_eq!((close(epfd), close(alias), close(fd)), (0, 0, 0));
        }
    }
}
