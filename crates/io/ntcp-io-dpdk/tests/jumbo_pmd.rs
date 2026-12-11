use ntcp_io::{
    FastPathTxFlags, PacketIo, PacketLayer, ReceivedPacket, RxBurstSlot, RxFrame, TransmitError,
    TransmitRequest, TxChunkSource, TxOutcome, TxPacket,
};
use ntcp_io_dpdk::{Eal, HostedQueue, Port, PortConfig};
use ntcp_native::{
    BlockReason, Error, EthernetNextHop, FastPathExitReason, FastPathReadyEvent,
    FastPathRxFallbackReason, Link, Network, NetworkConfig, ReadOutcome, WorkBudget, WriteOptions,
};
use std::{
    cell::RefCell,
    ffi::{CString, c_char, c_void},
    rc::Rc,
};

unsafe extern "C" {
    fn ntcp_host_test_cpu() -> i32;
    fn ntcp_host_test_pools(full: *mut u32) -> u32;
    fn ntcp_host_test_port_named(name: *const c_char) -> i32;
    fn ntcp_host_test_ring_driver() -> *mut c_void;
}

fn pools() -> (u32, u32) {
    let mut full = 0;
    // SAFETY: EAL is initialized; output is writable.
    let total = unsafe { ntcp_host_test_pools(&mut full) };
    (total, full)
}

fn port_named(name: &str) -> Option<u16> {
    let name = CString::new(name).unwrap();
    // SAFETY: EAL is initialized; name is NUL-terminated.
    let port = unsafe { ntcp_host_test_port_named(name.as_ptr()) };
    (port >= 0).then_some(port as u16)
}

fn parse_eth_ipv4_tcp_payload_len(header: &[u8], total_len: usize) -> Option<usize> {
    if header.len() < 14 + 20 + 20 || header[12] != 0x08 || header[13] != 0x00 {
        return None;
    }
    if (header[14] >> 4) != 4 || header[23] != 6 {
        return None;
    }
    let ihl = usize::from(header[14] & 0x0f) * 4;
    if ihl < 20 || header.len() < 14 + ihl + 20 {
        return None;
    }
    let ip_total = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let tcp_off = usize::from(header[14 + ihl + 12] >> 4) * 4;
    if tcp_off < 20 || ip_total < ihl + tcp_off || 14 + ip_total > total_len {
        return None;
    }
    Some(ip_total - ihl - tcp_off)
}

/// Cross-wired pair of real DPDK `HostedQueue`s on a 2-queue `net_ring` port
/// (each queue's TX ring loops straight into its own RX ring, using its own
/// DPDK mempool so every received mbuf is a direct single-segment pool frame).
/// Forwards the complete `PacketIo` + fast-path burst surface and records wire
/// TCP payload lengths and direct-mbuf RX frame lengths.
struct FastCrossQueue {
    tx: Rc<RefCell<HostedQueue>>,
    rx: Rc<RefCell<HostedQueue>>,
    tx_tcp_payload_lens: Rc<RefCell<Vec<usize>>>,
    rx_direct_frame_lens: Rc<RefCell<Vec<usize>>>,
    rx_non_direct_slots: Rc<RefCell<usize>>,
}

impl FastCrossQueue {
    fn record_tx(&self, header: &[u8], extra_payload_len: usize) {
        if let Some(len) =
            parse_eth_ipv4_tcp_payload_len(header, header.len().saturating_add(extra_payload_len))
            && len > 0
        {
            self.tx_tcp_payload_lens.borrow_mut().push(len);
        }
    }
}

impl PacketIo for FastCrossQueue {
    fn layer(&self) -> PacketLayer {
        self.tx.borrow().layer()
    }
    fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> {
        self.tx.borrow().local_ip_mtu()
    }
    fn max_packet_len(&self) -> Option<usize> {
        self.tx.borrow().max_packet_len()
    }
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> {
        self.rx.borrow_mut().receive(out)
    }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> std::io::Result<Option<ReceivedPacket>> {
        self.rx.borrow_mut().receive_with_metadata(out)
    }
    fn receive_frame(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
    ) -> std::io::Result<Option<ReceivedPacket>> {
        self.rx.borrow_mut().receive_frame(scratch, frame)
    }
    fn receive_frame_into(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> std::io::Result<bool> {
        self.rx
            .borrow_mut()
            .receive_frame_into(scratch, frame, metadata)
    }
    fn rx_frame_budget(&self) -> Option<usize> {
        self.rx.borrow().rx_frame_budget()
    }
    fn rx_frames_outstanding(&self) -> Option<usize> {
        self.rx.borrow().rx_frames_outstanding()
    }
    fn rx_frame_truesize(&self) -> Option<u32> {
        self.rx.borrow().rx_frame_truesize()
    }
    fn transmit(&mut self, packet: &[u8]) -> std::io::Result<TxOutcome> {
        let res = self.tx.borrow_mut().transmit(packet)?;
        if res == TxOutcome::Submitted {
            self.record_tx(packet, 0);
        }
        Ok(res)
    }
    fn flush_transmit(&mut self) -> std::io::Result<usize> {
        self.tx.borrow_mut().flush_transmit()
    }
    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> Result<TxOutcome, TransmitError> {
        let extra: usize = packet.payload.iter().map(|p| p.bytes().len()).sum();
        let res = self.tx.borrow_mut().transmit_packet(packet, request)?;
        if res == TxOutcome::Submitted {
            self.record_tx(packet.header, extra);
        }
        Ok(res)
    }
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        self.tx.borrow().tx_chunk_source()
    }
    fn fast_path_burst_supported(&self) -> bool {
        self.rx.borrow().fast_path_burst_supported()
            && self.tx.borrow().fast_path_burst_supported()
    }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        self.rx.borrow_mut().rx_next_batch_hint(max)
    }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> std::io::Result<usize> {
        let n = self.rx.borrow_mut().receive_rx_burst(out)?;
        for slot in &out[..n] {
            if slot.data.is_null() {
                *self.rx_non_direct_slots.borrow_mut() += 1;
            } else {
                self.rx_direct_frame_lens
                    .borrow_mut()
                    .push(usize::from(slot.len));
            }
        }
        Ok(n)
    }
    fn release_rx_burst(&mut self, count: usize) {
        self.rx.borrow_mut().release_rx_burst(count);
    }
    fn promote_rx_slot(&mut self, slot_token: u32) -> std::io::Result<Option<RxFrame>> {
        self.rx.borrow_mut().promote_rx_slot(slot_token)
    }
    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> std::io::Result<Option<(RxFrame, ReceivedPacket)>> {
        self.rx
            .borrow_mut()
            .promote_rx_slot_with_metadata(slot_token)
    }
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        let res = self
            .tx
            .borrow_mut()
            .transmit_fast_path_copy_staged(header, payload, flags)?;
        if res == TxOutcome::Submitted {
            self.record_tx(header, payload.len());
        }
        Ok(res)
    }
    fn flush_fast_path_staged(&mut self) -> std::io::Result<usize> {
        self.tx.borrow_mut().flush_fast_path_staged()
    }
}

fn make_network_cfg(addr: &str, mtu: u32, side: u8) -> NetworkConfig {
    // Deliberately do NOT touch `cfg.tcp.connection.mss`: send MSS must derive
    // directly from `mtu`.
    let mut cfg = NetworkConfig::new(addr.parse().unwrap(), mtu);
    cfg.tcp.max_connections = 4;
    cfg.tcp.max_listeners = 2;
    cfg.tcp.connection.send_capacity = 262_144;
    cfg.tcp.connection.receive_capacity = 262_144;
    cfg.tcp.connection.receive_capacity_max = 262_144;
    cfg.tcp.connection.nagle = false;
    cfg.tcp.max_buffer_bytes = 8 * 1024 * 1024;
    cfg.link = Link::Ethernet {
        local_mac: [2, 0, 0, 0, 9, side],
        next_hop: EthernetNextHop::Fixed([2, 0, 0, 0, 9, 3 - side]),
    };
    cfg
}

fn drive_both_fast(
    now: u64,
    a: &mut Network<FastCrossQueue>,
    b: &mut Network<FastCrossQueue>,
    ready_a: &mut [FastPathReadyEvent; 16],
    ready_b: &mut [FastPathReadyEvent; 16],
    budget: WorkBudget,
) -> (usize, usize) {
    let sa = a.drive_fast_path(now, 16, ready_a).unwrap();
    a.finish_fast_path_rx_burst().unwrap();
    let _ = a
        .drive(now, WorkBudget::new(0, budget.transmit, budget.timers, budget.reclaim))
        .unwrap();
    let sb = b.drive_fast_path(now, 16, ready_b).unwrap();
    b.finish_fast_path_rx_burst().unwrap();
    let _ = b
        .drive(now, WorkBudget::new(0, budget.transmit, budget.timers, budget.reclaim))
        .unwrap();
    (sa.fast_ready, sb.fast_ready)
}

#[test]
fn dpdk_jumbo_mtu_9000_bidirectional_and_syn_mss_clamp() {
    // SAFETY: returns a function address only, keeping librte_net_ring linked.
    assert!(!unsafe { ntcp_host_test_ring_driver() }.is_null());
    // SAFETY: reads this thread's CPU affinity.
    let cpu = unsafe { ntcp_host_test_cpu() };
    assert!(cpu >= 0);

    let args = vec![
        format!("--lcores=0@{cpu}"),
        "--no-huge".into(),
        "--no-pci".into(),
        "--in-memory".into(),
        format!("--file-prefix=ntcp-jumbo-{}", std::process::id()),
        "--no-telemetry".into(),
        "-m".into(),
        "256".into(),
    ];
    let eal = Eal::init(args).unwrap();

    dpdk_mtu_9000_bidirectional_fast_path(eal);
    dpdk_mtu_9000_clamps_to_1500_peer_syn_mss(eal);
    assert_eq!(pools(), (0, 0));
}

fn dpdk_mtu_9000_bidirectional_fast_path(eal: &'static Eal) {
    let mut port_cfg = PortConfig::new("net_ring_j0");
    port_cfg.queues = 2;
    port_cfg.rx_desc = 64;
    port_cfg.tx_desc = 64;
    port_cfg.mtu = 9000;
    port_cfg.mbuf_data_size = 9216;
    port_cfg.mbufs_per_queue = 2047;

    let port = Port::start(eal, port_cfg).unwrap();
    let q0 = Rc::new(RefCell::new(port.take_queue(0).unwrap().attach().unwrap()));
    let q1 = Rc::new(RefCell::new(port.take_queue(1).unwrap().attach().unwrap()));

    // Verify single-segment 9216 B mbuf pool geometry and MTU 9000 port config.
    assert_eq!(q0.borrow().local_ip_mtu().unwrap(), Some(9000));
    assert_eq!(q1.borrow().local_ip_mtu().unwrap(), Some(9000));
    assert!(q0.borrow().rx_frame_truesize().unwrap() >= 9216);
    assert!(q1.borrow().rx_frame_truesize().unwrap() >= 9216);
    assert!(q0.borrow().rx_frame_budget().unwrap() > 1000);
    assert!(q1.borrow().rx_frame_budget().unwrap() > 1000);
    assert!(q0.borrow().fast_path_burst_supported());
    assert!(q1.borrow().fast_path_burst_supported());

    let c_tx_lens: Rc<RefCell<Vec<usize>>> = Rc::default();
    let s_tx_lens: Rc<RefCell<Vec<usize>>> = Rc::default();
    let c_rx_frames: Rc<RefCell<Vec<usize>>> = Rc::default();
    let s_rx_frames: Rc<RefCell<Vec<usize>>> = Rc::default();
    let c_non_direct: Rc<RefCell<usize>> = Rc::default();
    let s_non_direct: Rc<RefCell<usize>> = Rc::default();

    let io_c = FastCrossQueue {
        tx: Rc::clone(&q0),
        rx: Rc::clone(&q1),
        tx_tcp_payload_lens: Rc::clone(&c_tx_lens),
        rx_direct_frame_lens: Rc::clone(&c_rx_frames),
        rx_non_direct_slots: Rc::clone(&c_non_direct),
    };
    let io_s = FastCrossQueue {
        tx: Rc::clone(&q1),
        rx: Rc::clone(&q0),
        tx_tcp_payload_lens: Rc::clone(&s_tx_lens),
        rx_direct_frame_lens: Rc::clone(&s_rx_frames),
        rx_non_direct_slots: Rc::clone(&s_non_direct),
    };

    let cfg_c = make_network_cfg("10.88.0.1", 9000, 1);
    let cfg_s = make_network_cfg("10.88.0.2", 9000, 2);
    assert_eq!(cfg_c.tcp.connection.mss, 8960);
    assert_eq!(cfg_s.tcp.connection.mss, 8960);

    let mut client = Network::new(cfg_c, io_c, [21; 32], 0).unwrap();
    let mut server = Network::new(cfg_s, io_s, [22; 32], 0).unwrap();
    assert!(client.fast_path_supported());
    assert!(server.fast_path_supported());

    let listener = server.listen(9300, 4).unwrap();
    let cid = client.connect("10.88.0.2:9300".parse().unwrap()).unwrap();
    let budget = WorkBudget::new(64, 64, 64, 64);
    let mut now = 0u64;
    let mut ready_c = [FastPathReadyEvent::EMPTY; 16];
    let mut ready_s = [FastPathReadyEvent::EMPTY; 16];

    // Complete 3-way handshake.
    let sid = loop {
        now += 1_000;
        client.drive(now, budget).unwrap();
        server.drive(now, budget).unwrap();
        if let Ok(s) = server.accept(listener) {
            break s;
        }
        assert!(now < 2_000_000, "handshake did not complete");
    };
    now += 1_000;
    client.drive(now, budget).unwrap();
    server.drive(now, budget).unwrap();

    // Verify negotiated send MSS on both ends is 8948 B (8960 - 12 B TS).
    assert_eq!(client.transport_info(cid).unwrap().mss, 8948);
    assert_eq!(server.transport_info(sid).unwrap().mss, 8948);

    // Warm up through `adaptive_ack` quick-ACK phase so BOTH client and server
    // graduate onto `FAST_PATH_OK` before the bulk jumbo transfer.
    let mut warmup_buf = [0u8; 64];
    for _ in 0..32 {
        if client.fast_path_stats().active_flows == 1 && server.fast_path_stats().active_flows == 1
        {
            break;
        }
        client.try_write(cid, b"w", WriteOptions::default()).unwrap();
        now += 1_000;
        client.push(cid, now).unwrap();
        let _ = drive_both_fast(now, &mut client, &mut server, &mut ready_c, &mut ready_s, budget);
        let _ = server.try_read_len(sid, &mut warmup_buf);

        server.try_write(sid, b"k", WriteOptions::default()).unwrap();
        now += 1_000;
        server.push(sid, now).unwrap();
        let _ = drive_both_fast(now, &mut client, &mut server, &mut ready_c, &mut ready_s, budget);
        let _ = client.try_read_len(cid, &mut warmup_buf);

        now += 50_000;
        let _ = drive_both_fast(now, &mut client, &mut server, &mut ready_c, &mut ready_s, budget);
    }
    assert_eq!(client.fast_path_stats().active_flows, 1, "client must graduate onto fast path");
    assert_eq!(server.fast_path_stats().active_flows, 1, "server must graduate onto fast path");

    // Snapshot fast-path stats BEFORE the bulk jumbo transfer so we assert zero
    // exits and zero fallbacks across the entire bidirectional 64 KiB exchange.
    let c_fp_before = client.fast_path_stats();
    let s_fp_before = server.fast_path_stats();

    // Clear warmup telemetry so wire-size assertions measure only the jumbo transfer.
    c_tx_lens.borrow_mut().clear();
    s_tx_lens.borrow_mut().clear();
    c_rx_frames.borrow_mut().clear();
    s_rx_frames.borrow_mut().clear();

    // Transfer >32 KiB (64 KiB) in BOTH directions over real DPDK 9216 B mbufs.
    let c_to_s: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 29 + 11) % 251) as u8)
        .collect();
    let s_to_c: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 37 + 19) % 251) as u8)
        .collect();
    let (mut sent_c, mut sent_s) = (0usize, 0usize);
    let (mut client_accepted_writes, mut server_accepted_writes) = (0u64, 0u64);
    let (mut got_s, mut got_c) = (Vec::with_capacity(c_to_s.len()), Vec::with_capacity(s_to_c.len()));
    let mut out = vec![0u8; 32_768];
    let mut client_fast_rx_hits = 0usize;
    let mut server_fast_rx_hits = 0usize;
    let mut client_max_fast_rx_bytes = 0usize;
    let mut server_max_fast_rx_bytes = 0usize;

    for _ in 0..2_000 {
        now += 1_000;
        if sent_c < c_to_s.len()
            && let Ok(r) = client.try_write(cid, &c_to_s[sent_c..], WriteOptions::default())
            && r.accepted != 0
        {
            sent_c += r.accepted;
            client_accepted_writes += 1;
        }
        if sent_s < s_to_c.len()
            && let Ok(r) = server.try_write(sid, &s_to_c[sent_s..], WriteOptions::default())
            && r.accepted != 0
        {
            sent_s += r.accepted;
            server_accepted_writes += 1;
        }

        let sc = client.drive_fast_path(now, 16, &mut ready_c).unwrap();
        client_fast_rx_hits += sc.fast_ready;
        for ev in &ready_c[..sc.fast_ready] {
            client_max_fast_rx_bytes = client_max_fast_rx_bytes.max(usize::from(ev.payload_len));
        }
        loop {
            match client.try_read_len(cid, &mut out) {
                Ok(n) if n > 0 => got_c.extend_from_slice(&out[..n]),
                Ok(_) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Err(e) => panic!("client read failed: {e:?}"),
            }
        }
        client.finish_fast_path_rx_burst().unwrap();
        client
            .drive(now, WorkBudget::new(0, budget.transmit, budget.timers, budget.reclaim))
            .unwrap();

        let ss = server.drive_fast_path(now, 16, &mut ready_s).unwrap();
        server_fast_rx_hits += ss.fast_ready;
        for ev in &ready_s[..ss.fast_ready] {
            server_max_fast_rx_bytes = server_max_fast_rx_bytes.max(usize::from(ev.payload_len));
        }
        loop {
            match server.try_read_len(sid, &mut out) {
                Ok(n) if n > 0 => got_s.extend_from_slice(&out[..n]),
                Ok(_) | Err(Error::WouldBlock(BlockReason::Receive)) => break,
                Err(e) => panic!("server read failed: {e:?}"),
            }
        }
        server.finish_fast_path_rx_burst().unwrap();
        server
            .drive(now, WorkBudget::new(0, budget.transmit, budget.timers, budget.reclaim))
            .unwrap();

        if got_s.len() == c_to_s.len() && got_c.len() == s_to_c.len() {
            break;
        }
    }

    assert_eq!(got_s, c_to_s, "client -> server jumbo payload mismatch");
    assert_eq!(got_c, s_to_c, "server -> client jumbo payload mismatch");

    // 1. Assert 8948 B TCP payload segments on the wire in BOTH directions
    //    (explicitly fail if either side fell back to <= 1460 B segments!).
    let c_lens = c_tx_lens.borrow();
    let s_lens = s_tx_lens.borrow();
    let c_max = *c_lens.iter().max().expect("client sent data segments");
    let s_max = *s_lens.iter().max().expect("server sent data segments");
    assert!(
        c_max > 1460,
        "client sent <= 1460 B segments instead of jumbo: {c_lens:?}"
    );
    assert!(
        s_max > 1460,
        "server sent <= 1460 B segments instead of jumbo: {s_lens:?}"
    );
    assert_eq!(c_max, 8948, "client must emit 8948 B TCP payloads, saw {c_lens:?}");
    assert_eq!(s_max, 8948, "server must emit 8948 B TCP payloads, saw {s_lens:?}");
    assert!(
        c_lens.iter().filter(|&&n| n == 8948).count() >= 6,
        "expected >= 6 full 8948 B client segments, saw {c_lens:?}"
    );
    assert!(
        s_lens.iter().filter(|&&n| n == 8948).count() >= 6,
        "expected >= 6 full 8948 B server segments, saw {s_lens:?}"
    );

    // Direct single-segment DPDK mbufs carried full 9014 B Ethernet frames (14 + 20 + 32 + 8948).
    assert_eq!(*c_non_direct.borrow(), 0, "expected zero scattered/non-direct client RX mbufs");
    assert_eq!(*s_non_direct.borrow(), 0, "expected zero scattered/non-direct server RX mbufs");
    assert!(
        c_rx_frames.borrow().contains(&9014),
        "client must receive 9014 B direct DPDK frames, saw {:?}",
        *c_rx_frames.borrow()
    );
    assert!(
        s_rx_frames.borrow().contains(&9014),
        "server must receive 9014 B direct DPDK frames, saw {:?}",
        *s_rx_frames.borrow()
    );

    // 2. Assert fast path stayed engaged on BOTH sides with zero PayloadTooLarge
    //    fallbacks and zero exits across the entire 64 KiB bidirectional transfer.
    let c_fp = client.fast_path_stats();
    let s_fp = server.fast_path_stats();
    assert_eq!(
        c_fp.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge),
        0
    );
    assert_eq!(
        s_fp.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge),
        0
    );
    assert_eq!(c_fp.exit_count(FastPathExitReason::RxFallback), 0);
    assert_eq!(s_fp.exit_count(FastPathExitReason::RxFallback), 0);
    assert_eq!(
        c_fp.exits, c_fp_before.exits,
        "client exited fast path during MTU 9000 jumbo transfer: before={c_fp_before:?} after={c_fp:?}"
    );
    assert_eq!(
        s_fp.exits, s_fp_before.exits,
        "server exited fast path during MTU 9000 jumbo transfer: before={s_fp_before:?} after={s_fp:?}"
    );
    assert!(c_fp.graduations >= 1);
    assert!(s_fp.graduations >= 1);
    assert!(client_accepted_writes > 0);
    assert!(server_accepted_writes > 0);
    assert_eq!(
        c_fp.tx_fast_writes - c_fp_before.tx_fast_writes,
        client_accepted_writes,
        "every accepted client jumbo write must take the fast path: {c_fp:?}"
    );
    assert_eq!(
        s_fp.tx_fast_writes - s_fp_before.tx_fast_writes,
        server_accepted_writes,
        "every accepted server jumbo write must take the fast path: {s_fp:?}"
    );
    assert_eq!(
        c_fp.tx_fallbacks, c_fp_before.tx_fallbacks,
        "expected zero client TX fallbacks during MTU 9000 transfer: {c_fp:?}"
    );
    assert_eq!(
        s_fp.tx_fallbacks, s_fp_before.tx_fallbacks,
        "expected zero server TX fallbacks during MTU 9000 transfer: {s_fp:?}"
    );
    assert_eq!(c_fp.tx_payload_too_large, c_fp_before.tx_payload_too_large);
    assert_eq!(s_fp.tx_payload_too_large, s_fp_before.tx_payload_too_large);
    assert_eq!(c_fp.tx_egress_not_ready, c_fp_before.tx_egress_not_ready);
    assert_eq!(s_fp.tx_egress_not_ready, s_fp_before.tx_egress_not_ready);
    assert_eq!(c_fp.tx_ring_would_block, c_fp_before.tx_ring_would_block);
    assert_eq!(s_fp.tx_ring_would_block, s_fp_before.tx_ring_would_block);
    assert_eq!(c_fp.tx_slow_queue_busy, c_fp_before.tx_slow_queue_busy);
    assert_eq!(s_fp.tx_slow_queue_busy, s_fp_before.tx_slow_queue_busy);
    assert!(
        c_fp.tx_fast_wire_packets >= c_fp_before.tx_fast_wire_packets + 6,
        "expected >= 6 fast-path wire jumbo packets from client: {c_fp:?}"
    );
    assert!(
        s_fp.tx_fast_wire_packets >= s_fp_before.tx_fast_wire_packets + 6,
        "expected >= 6 fast-path wire jumbo packets from server: {s_fp:?}"
    );
    assert!(client_fast_rx_hits > 0, "expected fast-path RX hits on client");
    assert!(server_fast_rx_hits > 0, "expected fast-path RX hits on server");
    assert!(
        client_max_fast_rx_bytes >= 8948,
        "client fast-path RX must deliver jumbo segments, max={client_max_fast_rx_bytes}"
    );
    assert!(
        server_max_fast_rx_bytes >= 8948,
        "server fast-path RX must deliver jumbo segments, max={server_max_fast_rx_bytes}"
    );
    assert_eq!(c_fp.active_flows, 1, "client fast path must stay armed");
    assert_eq!(s_fp.active_flows, 1, "server fast path must stay armed");

    // 3. Zero RX frame copies (single-segment direct mbufs) and zero checksum errors.
    assert_eq!(client.counters().unwrap().rx_frames_copied, 0);
    assert_eq!(server.counters().unwrap().rx_frames_copied, 0);
    assert_eq!(client.counters().unwrap().tcp_checksum_errors, 0);
    assert_eq!(server.counters().unwrap().tcp_checksum_errors, 0);

    eprintln!(
        "DPDK MTU 9000 bidir: c_tx_max={c_max} ({} x 8948B), s_tx_max={s_max} ({} x 8948B), \
         c_fast_rx={client_fast_rx_hits}, s_fast_rx={server_fast_rx_hits}, \
         c_tx_fast_writes={}, s_tx_fast_writes={}, c_grad={}, s_grad={}, \
         c_ptl={}, s_ptl={}, rx_copied=({},{})",
        c_lens.iter().filter(|&&n| n == 8948).count(),
        s_lens.iter().filter(|&&n| n == 8948).count(),
        c_fp.tx_fast_writes,
        s_fp.tx_fast_writes,
        c_fp.graduations,
        s_fp.graduations,
        c_fp.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge),
        s_fp.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge),
        client.counters().unwrap().rx_frames_copied,
        server.counters().unwrap().rx_frames_copied,
    );

    // Teardown and verify zero leaked DPDK mbufs or pools.
    let _ = client.close(cid);
    let _ = server.close(sid);
    for step in 1..64u64 {
        let t = now + step * 1_000;
        client.drive(t, budget).unwrap();
        server.drive(t, budget).unwrap();
    }
    drop((client, server));
    let mut drain_buf = vec![0u8; 9216];
    while q0.borrow_mut().receive(&mut drain_buf).unwrap().is_some() {}
    while q1.borrow_mut().receive(&mut drain_buf).unwrap().is_some() {}
    // Drop the queues so their `tx_stage.alloc_cache` bulk-allocated mbufs return
    // to the pools, then assert both pools are 100% full before closing the port.
    drop((q0, q1));
    assert_eq!(pools(), (2, 2), "all DPDK mbufs must return to their pools");
    drop(port);
    assert_eq!(port_named("net_ring_j0"), None);
    assert_eq!(pools(), (0, 0));
}

fn dpdk_mtu_9000_clamps_to_1500_peer_syn_mss(eal: &'static Eal) {
    let mut port_cfg = PortConfig::new("net_ring_j1");
    port_cfg.queues = 2;
    port_cfg.rx_desc = 64;
    port_cfg.tx_desc = 64;
    port_cfg.mtu = 9000;
    port_cfg.mbuf_data_size = 9216;
    port_cfg.mbufs_per_queue = 2047;

    let port = Port::start(eal, port_cfg).unwrap();
    let q0 = Rc::new(RefCell::new(port.take_queue(0).unwrap().attach().unwrap()));
    let q1 = Rc::new(RefCell::new(port.take_queue(1).unwrap().attach().unwrap()));

    let local_tx_lens: Rc<RefCell<Vec<usize>>> = Rc::default();
    let peer_tx_lens: Rc<RefCell<Vec<usize>>> = Rc::default();

    let io_local = FastCrossQueue {
        tx: Rc::clone(&q0),
        rx: Rc::clone(&q1),
        tx_tcp_payload_lens: Rc::clone(&local_tx_lens),
        rx_direct_frame_lens: Rc::default(),
        rx_non_direct_slots: Rc::default(),
    };
    let io_peer = FastCrossQueue {
        tx: Rc::clone(&q1),
        rx: Rc::clone(&q0),
        tx_tcp_payload_lens: Rc::clone(&peer_tx_lens),
        rx_direct_frame_lens: Rc::default(),
        rx_non_direct_slots: Rc::default(),
    };

    // Local has MTU 9000 (derived mss 8960); peer has MTU 1500 (offers SYN MSS 1460).
    let cfg_local = make_network_cfg("10.89.0.1", 9000, 1);
    let cfg_peer = make_network_cfg("10.89.0.2", 1500, 2);
    assert_eq!(cfg_local.tcp.connection.mss, 8960);
    assert_eq!(cfg_peer.tcp.connection.mss, 1460);

    let mut local = Network::new(cfg_local, io_local, [31; 32], 0).unwrap();
    let mut peer = Network::new(cfg_peer, io_peer, [32; 32], 0).unwrap();

    let listener = peer.listen(9301, 4).unwrap();
    let cid = local.connect("10.89.0.2:9301".parse().unwrap()).unwrap();
    let budget = WorkBudget::new(64, 64, 64, 64);

    let to_peer: Vec<u8> = (0..(24 * 1024))
        .map(|i| ((i * 13 + 7) % 251) as u8)
        .collect();
    let to_local: Vec<u8> = (0..(24 * 1024))
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();
    let (mut sent_l, mut sent_p) = (0usize, 0usize);
    let (mut got_p, mut got_l) = (Vec::new(), Vec::new());
    let mut sid = None;
    let mut out = vec![0u8; 16_384];
    let mut now = 0u64;

    for _ in 0..5_000 {
        now += 1_000;
        if sent_l < to_peer.len()
            && let Ok(r) = local.try_write(cid, &to_peer[sent_l..], WriteOptions::default())
        {
            sent_l += r.accepted;
        }
        local.drive(now, budget).unwrap();
        peer.drive(now, budget).unwrap();
        if sid.is_none() {
            sid = peer.accept(listener).ok();
        }
        if let Some(s) = sid {
            if sent_p < to_local.len()
                && let Ok(r) = peer.try_write(s, &to_local[sent_p..], WriteOptions::default())
            {
                sent_p += r.accepted;
            }
            while let Ok(ReadOutcome::Data { len, .. }) = peer.try_read(s, &mut out) {
                got_p.extend_from_slice(&out[..len]);
            }
        }
        while let Ok(ReadOutcome::Data { len, .. }) = local.try_read(cid, &mut out) {
            got_l.extend_from_slice(&out[..len]);
        }
        if got_p.len() == to_peer.len() && got_l.len() == to_local.len() {
            break;
        }
    }

    assert_eq!(got_p, to_peer);
    assert_eq!(got_l, to_local);

    // Local (MTU 9000) MUST have clamped its outbound segments to 1448 B (peer's SYN MSS 1460 - 12 B TS).
    let local_max = *local_tx_lens.borrow().iter().max().unwrap();
    let peer_max = *peer_tx_lens.borrow().iter().max().unwrap();
    assert_eq!(
        local_max,
        1448,
        "local MTU 9000 must clamp outbound to 1448 B for peer MTU 1500, saw {:?}",
        *local_tx_lens.borrow()
    );
    assert_eq!(peer_max, 1448);
    assert_eq!(local.transport_info(cid).unwrap().mss, 1448);
    assert_eq!(local.counters().unwrap().tcp_checksum_errors, 0);
    assert_eq!(peer.counters().unwrap().tcp_checksum_errors, 0);

    let _ = local.close(cid);
    if let Some(s) = sid {
        let _ = peer.close(s);
    }
    for step in 1..64u64 {
        let t = now + step * 1_000;
        local.drive(t, budget).unwrap();
        peer.drive(t, budget).unwrap();
    }
    drop((local, peer));
    let mut drain_buf = vec![0u8; 9216];
    while q0.borrow_mut().receive(&mut drain_buf).unwrap().is_some() {}
    while q1.borrow_mut().receive(&mut drain_buf).unwrap().is_some() {}
    drop((q0, q1));
    assert_eq!(pools(), (2, 2), "all DPDK mbufs must return to their pools");
    drop(port);
    assert_eq!(port_named("net_ring_j1"), None);
    assert_eq!(pools(), (0, 0));
}
