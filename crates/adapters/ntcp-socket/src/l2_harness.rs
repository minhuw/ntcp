// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! L2a single-threaded deterministic `Owner` + `MockIo` + three-domain virtual clock harness.
#![allow(dead_code)]

use super::*;
use crate::test_support::{MockIo, MockIoState, eth_frame, parse_tcp};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static NEXT_ID_BASE: AtomicU64 = AtomicU64::new(10_000);

pub(super) struct SeedRng(u64);
impl SeedRng {
    pub(super) fn new(seed: u64) -> Self { Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed }) }
    pub(super) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub(super) fn range(&mut self, bound: usize) -> usize { (self.next_u64() as usize) % bound }
}

pub(super) struct PendingOp {
    pub(super) req: Request,
    pub(super) rx: Receiver<Result<Reply>>,
}

pub(super) struct Node {
    pub(super) owner: Owner,
    pub(super) wire: Arc<Mutex<MockIoState>>,
    pub(super) clocks: Arc<VirtualClocks>,
    pub(super) local_mac: [u8; 6],
    pub(super) peer_mac: [u8; 6],
}

impl Node {
    pub(super) fn new(
        mut cfg: SocketConfig,
        mtu: u32,
        clocks: Arc<VirtualClocks>,
        local_mac: [u8; 6],
        peer_mac: [u8; 6],
        configure_io: impl FnOnce(&mut MockIoState),
    ) -> Self {
        if cfg.io.prefix.is_none() {
            cfg.io.prefix = Some(if cfg.io.address.is_ipv6() { 64 } else { 24 });
        }
        let mut io_state = MockIoState {
            layer: Some(ntcp_io::PacketLayer::Ethernet),
            mtu: Some(mtu),
            max_packet_len: Some((mtu as usize + 14).max(2048)),
            zc_flatten_to_sent: true,
            tx_ts_caps: ntcp_io::TimestampCapabilities {
                tx_software: true,
                tx_hardware: false,
                tx_completion_capacity: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        configure_io(&mut io_state);
        let wire = Arc::new(Mutex::new(io_state));
        let mut owner = Owner::external_backend(
            &cfg,
            crate::EthernetPacketIo {
                io: Box::new(MockIo(wire.clone())),
                local_mac,
                next_hop_mac: Some(peer_mac),
            },
        )
        .expect("Owner::external_backend");
        owner.virtual_clocks = Some(clocks.clone());
        owner.next_id = NEXT_ID_BASE.fetch_add(1_000, Ordering::Relaxed);
        Self { owner, wire, clocks, local_mac, peer_mac }
    }

    pub(super) fn ipv4(last: u8, clocks: Arc<VirtualClocks>) -> Self {
        let local = Ipv4Addr::new(10, 73, 0, last);
        let mut cfg = SocketConfig::new("l2a", local, 128 << 20);
        cfg.io.prefix = Some(24);
        cfg.io.egress_capacity = 8;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;
        let mac = [0x02, 0, 0, 0, 0, last];
        let peer_mac = [0x02, 0, 0, 0, 0, last ^ 1];
        Self::new(cfg, 1500, clocks, mac, peer_mac, |_| {})
    }

    pub(super) fn socket(&mut self, flags: i32) -> u64 {
        self.owner.execute(0, Op::New(flags)).unwrap().value as u64
    }

    pub(super) fn cid(&self, id: u64) -> ConnectionId {
        let Handle::Connection(cid) = self.owner.sockets[&id].handle else {
            panic!("socket {id} is not a Connection");
        };
        cid
    }

    pub(super) fn step(&mut self) {
        self.owner.step_once().expect("step_once");
    }

    pub(super) fn eth_wrap(&self, ip_bytes: &[u8]) -> Vec<u8> {
        let et = if ip_bytes.first().is_some_and(|b| b >> 4 == 6) {
            ntcp_ethernet::ETHERTYPE_IPV6
        } else {
            ntcp_ethernet::ETHERTYPE_IPV4
        };
        let mut frame = eth_frame(self.local_mac, self.peer_mac, et, ip_bytes);
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        frame
    }

    pub(super) fn queue_rx_ip(&self, ip_bytes: &[u8]) {
        let frame = self.eth_wrap(ip_bytes);
        self.wire.lock().unwrap().push_rx(frame);
    }

    pub(super) fn inject_ip(&mut self, ip_bytes: &[u8]) {
        self.queue_rx_ip(ip_bytes);
        self.receive();
    }

    pub(super) fn inject_ip_and_step(&mut self, ip_bytes: &[u8]) {
        self.queue_rx_ip(ip_bytes);
        self.step();
    }

    pub(super) fn receive(&mut self) {
        let mut buf = vec![0u8; 65535 + self.owner.link_offset()];
        self.owner.receive_batch(&mut buf).unwrap();
        self.owner.events();
    }

    pub(super) fn capture_ip(&mut self) -> Option<Vec<u8>> {
        self.owner.service_egress().unwrap();
        self.wire.lock().unwrap().sent.pop_front().map(|f| {
            let payload = ntcp_ethernet::parse_ethernet(&f).unwrap().payload;
            strip_ip_padding(payload)
        })
    }

    pub(super) fn pop_sent_ip(&self) -> Option<Vec<u8>> {
        self.wire.lock().unwrap().sent.pop_front().map(|f| {
            let payload = ntcp_ethernet::parse_ethernet(&f).unwrap().payload;
            strip_ip_padding(payload)
        })
    }

    pub(super) fn drain_sent_ips(&self) -> Vec<Vec<u8>> {
        self.wire
            .lock()
            .unwrap()
            .sent
            .drain(..)
            .map(|f| strip_ip_padding(ntcp_ethernet::parse_ethernet(&f).unwrap().payload))
            .collect()
    }

    pub(super) fn capture_ip_strict(&mut self) -> Vec<u8> {
        self.capture_ip().expect("expected transmitted IP packet")
    }

    pub(super) fn assert_no_tx(&mut self) {
        self.owner.service_egress().unwrap();
        assert!(self.wire.lock().unwrap().sent.is_empty(), "expected no transmitted packets");
    }

    pub(super) fn submit_wait(&self, id: u64, op: Op, timeout: Option<Duration>) -> PendingOp {
        let (reply, rx) = mpsc::sync_channel(1);
        let deadline = timeout.and_then(|d| self.clocks.monotonic_now().checked_add(d));
        let req = Request {
            id,
            op: Op::Wait(Box::new(op), timeout),
            reply,
            deadline,
            send: None,
            closing: None,
            waiter: None,
        };
        PendingOp { req, rx }
    }

    pub(super) fn enqueue_wait(&mut self, id: u64, op: Op, timeout: Option<Duration>) -> Receiver<Result<Reply>> {
        let pending = self.submit_wait(id, op, timeout);
        self.owner.pending.push_back(pending.req);
        pending.rx
    }

    pub(super) fn poll_wait(&mut self, pending: &mut PendingOp) -> Option<Result<Reply>> {
        if self.owner.service(&mut pending.req) {
            Some(pending.rx.try_recv().expect("completed request must send reply"))
        } else {
            None
        }
    }
}

pub(super) fn strip_ip_padding(payload: &[u8]) -> Vec<u8> {
    if payload.len() >= 20 && payload[0] >> 4 == 4 {
        let total = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
        if total <= payload.len() {
            return payload[..total].to_vec();
        }
    } else if payload.len() >= 40 && payload[0] >> 4 == 6 {
        let total = 40 + usize::from(u16::from_be_bytes([payload[4], payload[5]]));
        if total <= payload.len() {
            return payload[..total].to_vec();
        }
    }
    payload.to_vec()
}

pub(super) fn exchange_nodes(a: &mut Node, b: &mut Node) {
    for _ in 0..32 {
        let mut progress = false;
        for rev in [false, true] {
            let (from, to) = if rev { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
            from.receive();
            from.owner.service_egress().unwrap();
            let frames: Vec<_> = from.wire.lock().unwrap().sent.drain(..).collect();
            for frame in frames {
                let ip = strip_ip_padding(ntcp_ethernet::parse_ethernet(&frame).unwrap().payload);
                to.inject_ip(&ip);
                progress = true;
            }
            from.owner.events();
        }
        if !progress {
            return;
        }
    }
    panic!("L2a nodes did not quiesce");
}

pub(super) fn step_exchange(a: &mut Node, b: &mut Node) {
    for _ in 0..32 {
        a.step();
        let a_pkts = a.drain_sent_ips();
        let mut progress = !a_pkts.is_empty();
        for p in a_pkts {
            b.queue_rx_ip(&p);
        }
        b.step();
        let b_pkts = b.drain_sent_ips();
        progress |= !b_pkts.is_empty();
        for p in b_pkts {
            a.queue_rx_ip(&p);
        }
        if !progress {
            return;
        }
    }
    panic!("L2a step_exchange did not quiesce");
}

/// Bridges a single-threaded deterministic `Owner` directly into `readiness::ntcp_managed_epoll_ctl`
/// and `readiness::ntcp_managed_epoll_wait` without `Runtime`, `run_child`, or `thread::sleep`.
pub(super) struct EpollBridge {
    fds: Vec<i32>,
    epfds: Vec<i32>,
}

impl EpollBridge {
    pub(super) fn new() -> Self {
        PID.store(unsafe { syscall(SYS_getpid) as i32 }, Ordering::Release);
        Self { fds: Vec::new(), epfds: Vec::new() }
    }

    pub(super) fn install_fd(&mut self, id: u64) -> i32 {
        let (fd, tok) = token(SOCK_CLOEXEC).expect("token");
        install(fd, tok, id).expect("install token");
        self.fds.push(fd);
        fd
    }

    pub(super) fn dup_alias(&mut self, fd: i32, id: u64) -> i32 {
        let alias = unsafe { syscall(SYS_fcntl, fd, F_DUPFD_CLOEXEC, 0) as i32 };
        assert!(alias >= 0, "F_DUPFD_CLOEXEC failed");
        let (retained, dev, ino, input) = {
            let tokens = TOKENS.lock().unwrap();
            let existing = tokens.get(&fd).expect("source token");
            (existing.retained.clone(), existing.dev, existing.ino, existing.input.clone())
        };
        let slot = reserve_fd(&SOCKET_FDS, alias).expect("reserve alias fd");
        let dup_tok = Token {
            id,
            slot: Some(slot),
            retained,
            dev,
            ino,
            input,
        };
        TOKENS.lock().unwrap().insert(alias, dup_tok);
        self.fds.push(alias);
        alias
    }

    pub(super) fn epoll_create(&mut self) -> i32 {
        let epfd = unsafe { syscall(SYS_epoll_create1, EPOLL_CLOEXEC) as i32 };
        assert!(epfd >= 0, "epoll_create1 failed");
        self.epfds.push(epfd);
        epfd
    }

    pub(super) fn epoll_ctl(&self, epfd: i32, op: i32, fd: i32, events: u32, data: u64) -> i32 {
        let mut ev = epoll_event { events, u64: data };
        let ptr = if op == EPOLL_CTL_DEL { ptr::null_mut() } else { &mut ev };
        unsafe { readiness::ntcp_managed_epoll_ctl(epfd, op, fd, ptr) }
    }

    /// Calls `readiness::ntcp_managed_epoll_wait` directly against `owner.ready_changes`
    /// WITHOUT calling `Op::Ready` or `poll()`.
    pub(super) fn epoll_wait(&self, owner: &mut Owner, epfd: i32, max: usize) -> Vec<epoll_event> {
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                readiness::set_test_ready_changes(None);
            }
        }
        let owner_ptr = owner as *mut Owner as usize;
        readiness::set_test_ready_changes(Some(Box::new(move |since, probe| {
            let owner = unsafe { &*(owner_ptr as *const Owner) };
            let mut out = Reply::default();
            out.timeout_us = owner.changes;
            match owner.ready_changes(since, probe) {
                Some(list) => out.ready = list,
                None => {
                    out.value = 1;
                    out.ready = owner
                        .sockets
                        .iter()
                        .map(|(&id, s)| (id, s.readiness, s.readiness_generations))
                        .collect();
                }
            }
            Ok(out)
        })));
        let _guard = ResetGuard;
        let mut buf = vec![epoll_event { events: 0, u64: 0 }; max];
        let n = unsafe { readiness::ntcp_managed_epoll_wait(epfd, buf.as_mut_ptr(), max as i32, 0) };
        assert!(n >= 0, "ntcp_managed_epoll_wait failed: errno={}", errno());
        buf.truncate(n as usize);
        buf
    }
}

impl Drop for EpollBridge {
    fn drop(&mut self) {
        for &epfd in &self.epfds {
            let _ = readiness::close_epoll(epfd);
            unsafe { syscall(SYS_close, epfd) };
        }
        let mut tokens = TOKENS.lock().unwrap();
        for &fd in &self.fds {
            tokens.remove(&fd);
            unsafe { syscall(SYS_close, fd) };
        }
    }
}

pub(super) fn established_pair(
    clocks: Arc<VirtualClocks>,
    cfg_a: impl FnOnce(&mut SocketConfig),
    cfg_b: impl FnOnce(&mut SocketConfig),
) -> (Node, Node, u64, u64, u64) {
    let mut ca = SocketConfig::new("l2a", Ipv4Addr::new(10, 73, 0, 2), 128 << 20);
    ca.io.prefix = Some(24);
    ca.io.egress_capacity = 8;
    ca.tcp.connection.delayed_ack_us = 0;
    ca.tcp.connection.adaptive_ack = false;
    cfg_a(&mut ca);
    let mut cb = SocketConfig::new("l2b", Ipv4Addr::new(10, 73, 0, 3), 128 << 20);
    cb.io.prefix = Some(24);
    cb.io.egress_capacity = 8;
    cb.tcp.connection.delayed_ack_us = 0;
    cb.tcp.connection.adaptive_ack = false;
    cfg_b(&mut cb);

    let mut a = Node::new(ca, 1500, clocks.clone(), [2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3], |_| {});
    let mut b = Node::new(cb, 1500, clocks, [2, 0, 0, 0, 0, 3], [2, 0, 0, 0, 0, 2], |_| {});
    let l = b.socket(SOCK_NONBLOCK);
    b.owner.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap();
    b.owner.execute(l, Op::Listen(16)).unwrap();
    let c = a.socket(SOCK_NONBLOCK);
    assert_eq!(a.owner.execute(c, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    step_exchange(&mut a, &mut b);
    let srv = b.owner.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    (a, b, c, srv, l)
}

/// Shared unconditional `Owner` + `MockIo` helpers for TFO, handshake-error, ICMP, and admission suites.
pub(in crate::runtime) mod mock_net {
    use super::*;
    use crate::test_support::{MockIoState, eth_frame};

    pub(in crate::runtime) const LIMIT: usize = 128;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::runtime) enum NetProfile {
        Pipeline,
        PipelineGso,
        EarlyResponse { reno: bool, gso: bool },
    }

    pub(in crate::runtime) fn profile_config(local: IpAddr, profile: NetProfile, max_connections: usize, egress_capacity: usize) -> SocketConfig {
        let mut cfg = SocketConfig::new("mock-net", local, 128 << 20);
        cfg.io.prefix = Some(if local.is_ipv6() { 64 } else { 24 });
        cfg.io.egress_capacity = egress_capacity;
        cfg.io.gso = match profile {
            NetProfile::PipelineGso | NetProfile::EarlyResponse { gso: true, .. } => {
                Some(ntcp::GsoLimits { max_bytes: 65536, max_segments: 16 })
            }
            _ => None,
        };
        let ep = &mut cfg.tcp;
        ep.max_connections = max_connections;
        ep.max_listeners = LIMIT;
        ep.max_control_packets = LIMIT;
        ep.max_buffer_bytes = 32 * 1024 * 1024;
        let c = &mut ep.connection;
        c.receive_capacity = 65535;
        c.mss = if local.is_ipv6() { 1440 } else { 1460 };
        c.initial_window = ntcp::InitialWindow::Rfc5681;
        c.congestion_algorithm = ntcp::CongestionAlgorithm::Reno;
        c.pacing = None;
        c.timestamps = false;
        c.sack = false;
        c.rack = false;
        c.tlp = false;
        c.prr = false;
        c.ecn = false;
        c.ecn_initiate = false;
        c.adaptive_ack = false;
        c.rto_min_us = 1_000_000;
        c.time_wait_us = 120_000_000;
        ep.reuse_time_wait = false;
        c.coalesce_read_window_updates = false;
        c.send_ip_payload_limit = 65515;
        c.pmtud = Some(ntcp::PmtudConfig::new(1500));
        if let NetProfile::EarlyResponse { reno, .. } = profile {
            ep.reuse_time_wait = true;
            c.receive_capacity = 8 * 1024 * 1024;
            c.initial_window = ntcp::InitialWindow::Iw10;
            c.congestion_algorithm = if reno {
                ntcp::CongestionAlgorithm::Reno
            } else {
                ntcp::CongestionAlgorithm::Cubic
            };
            c.fast_open_early_response = true;
            c.cubic_hystart = true;
            c.cubic_fast_convergence = true;
            c.timestamps = true;
            c.sack = true;
            c.rack = true;
            c.tlp = true;
            c.prr = true;
            c.prr_pacing = false;
            c.rto_min_us = 200_000;
            c.abort_with_ack = true;
            c.output_group_flush = true;
            c.coalesce_read_window_updates = ntcp::ConnectionConfig::default().coalesce_read_window_updates;
            c.adaptive_ack = true;
            c.delayed_ack_us = 200_000;
            c.time_wait_us = 60_000_000;
        }
        cfg
    }

    pub(in crate::runtime) fn owner_ip(
        local: IpAddr,
        profile: NetProfile,
        queue_capacity: usize,
        max_connections: usize,
        egress_capacity: usize,
    ) -> Owner {
        let cfg = profile_config(local, profile, max_connections, egress_capacity);
        let st = Arc::new(Mutex::new(MockIoState {
            layer: Some(ntcp_io::PacketLayer::Ethernet),
            mtu: Some(1500),
            max_packet_len: Some(65549),
            queue_capacity: Some(queue_capacity),
            tx_ts_caps: ntcp_io::TimestampCapabilities {
                rx_software: true,
                tx_software: true,
                tx_completion_capacity: 128,
                ..Default::default()
            },
            auto_sw_tx_ts: true,
            zc_flatten_to_sent: true,
            ..Default::default()
        }));
        let last = match local {
            IpAddr::V4(v) => v.octets()[3],
            IpAddr::V6(v) => v.octets()[15],
        };
        Owner::mock_owner(&cfg, st, [2, 0, 0, 0, 0, last], [2, 0, 0, 0, 0, last ^ 3], [42; 32]).unwrap()
    }

    pub(in crate::runtime) fn owner(last: u8, profile: NetProfile, queue_capacity: usize) -> Owner {
        owner_ip(Ipv4Addr::new(192, 0, 2, last).into(), profile, queue_capacity, LIMIT, 2)
    }

    pub(in crate::runtime) fn mock_io(o: &Owner) -> &Arc<Mutex<MockIoState>> {
        o.mock_io.as_ref().expect("Owner created with mock_owner")
    }

    pub(in crate::runtime) fn cid(owner: &Owner, fd: u64) -> ConnectionId {
        let Handle::Connection(id) = owner.sockets[&fd].handle else { panic!("not a connection") };
        id
    }

    pub(in crate::runtime) fn segment(bytes: &[u8]) -> ntcp::wire::Segment<'_> {
        let p = crate::ip::parse(bytes).unwrap();
        ntcp::wire::parse(p.ip, p.payload).unwrap()
    }

    pub(in crate::runtime) fn receive(owner: &mut Owner) {
        owner.receive_batch(&mut vec![0; 65549]).unwrap();
        owner.events();
    }

    pub(in crate::runtime) fn try_capture(owner: &mut Owner) -> Option<Vec<u8>> {
        owner.service_egress().unwrap();
        let frame = mock_io(owner).lock().unwrap().sent.pop_front()?;
        let payload = ntcp_ethernet::parse_ethernet(&frame).unwrap().payload;
        Some(strip_ip_padding(payload))
    }

    #[track_caller]
    pub(in crate::runtime) fn capture(owner: &mut Owner) -> Vec<u8> {
        try_capture(owner).expect("expected transmitted IP packet")
    }

    pub(in crate::runtime) fn no_output(owner: &mut Owner) {
        owner.service_egress().unwrap();
        assert!(mock_io(owner).lock().unwrap().sent.is_empty(), "expected no output");
    }

    pub(in crate::runtime) fn deliver(owner: &mut Owner, ip_bytes: Vec<u8>) {
        let et = if ip_bytes.first().is_some_and(|b| b >> 4 == 6) {
            ntcp_ethernet::ETHERTYPE_IPV6
        } else {
            ntcp_ethernet::ETHERTYPE_IPV4
        };
        let local_mac = owner.ports[0].ethernet.as_ref().unwrap().local;
        let peer_mac = owner.ports[0].ethernet.as_ref().unwrap().next_hop.unwrap_or([4; 6]);
        let mut frame = eth_frame(local_mac, peer_mac, et, &ip_bytes);
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        mock_io(owner).lock().unwrap().push_rx(frame);
        receive(owner);
    }

    pub(in crate::runtime) fn exchange(a: &mut Owner, b: &mut Owner) {
        for _ in 0..16 {
            for rev in [false, true] {
                let (from, to) = if rev { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
                receive(from);
                from.service_egress().unwrap();
                let _ = from.poll_backend_timestamps();
                while let Some(pkt) = try_capture(from) {
                    deliver(to, pkt);
                }
            }
        }
    }

    pub(in crate::runtime) fn pair_with_owner(mut a: Owner) -> (Owner, Owner, [u64; 2], [u64; 2]) {
        let mut b = owner(2, NetProfile::Pipeline, 128);
        let l = super::super::tests::new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(2)).unwrap();
        let (mut cs, mut ss) = ([0; 2], [0; 2]);
        for i in 0..2 {
            cs[i] = super::super::tests::new(&mut a, SOCK_NONBLOCK);
            assert_eq!(a.execute(cs[i], Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
            exchange(&mut a, &mut b);
            ss[i] = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        }
        (a, b, cs, ss)
    }

    pub(in crate::runtime) fn pair(profile: NetProfile, capacity: usize) -> (Owner, Owner, [u64; 2], [u64; 2]) {
        pair_with_owner(owner(1, profile, capacity))
    }

    pub(in crate::runtime) fn ptb_pair(capacity: usize) -> (Owner, Owner, [u64; 2], [u64; 2]) {
        pair_with_owner(owner(1, NetProfile::PipelineGso, capacity))
    }

    pub(in crate::runtime) fn ptb_checksums(b: &mut [u8]) {
        b[10..12].fill(0);
        let ip_sum = ntcp_ip::checksum(&b[..20]);
        b[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        b[22..24].fill(0);
        let icmp_sum = ntcp_icmp::checksum(&b[20..]);
        b[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    }

    pub(in crate::runtime) fn path_mtu(a: &Owner, fd: u64) -> u32 {
        a.endpoint.path_mtu_info(cid(a, fd)).unwrap().unwrap().current_mtu
    }
}

#[test]
fn three_domain_virtual_clock_isolates_monotonic_transport_and_realtime() {
    use crate::timestamping as ts;

    // 1. Monotonic domain: Op::Wait deadline preserves queue-wait time from syscall entry,
    //    completely isolated from Transport and Realtime advances.
    let clocks = VirtualClocks::new(10_000_000_000, 50_000, 1_700_000_000_000_000_000);
    let (mut a, mut b, c, srv, _) = established_pair(clocks.clone(), |_| {}, |_| {});
    a.owner.execute(c, Op::Flags(F_SETFL, 0)).unwrap();

    // Enqueue a blocking Read with a 50ms Monotonic timeout at T_mono = 10s.
    let read_rx = a.enqueue_wait(c, Op::Read(16), Some(Duration::from_millis(50)));
    // Advance Transport by 5s and jump Realtime by +1 hour; Monotonic does not move -> MUST NOT expire.
    clocks.advance_transport_us(5_000_000);
    clocks.jump_realtime_ns(3_600_000_000_000);
    a.step();
    assert!(read_rx.try_recv().is_err(), "Transport/Realtime jump must not expire Monotonic Op::Wait");

    // Advance Monotonic by 49ms while request sits in pending queue -> still waiting.
    clocks.advance_monotonic(Duration::from_millis(49));
    a.step();
    assert!(read_rx.try_recv().is_err(), "Op::Wait must not expire before 50ms Monotonic");

    // Advance final 1ms of Monotonic -> expires with EAGAIN (queue-wait time preserved!).
    clocks.advance_monotonic(Duration::from_millis(1));
    a.step();
    assert_eq!(read_rx.try_recv().unwrap().unwrap_err(), EAGAIN);

    // 2. Monotonic domain in service_send (`runtime_send.rs:342`) & LingerWait (`runtime.rs:158,163`).
    a.owner.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 2304)).unwrap();
    let payload = vec![0x55u8; 64 * 1024];
    let mut send_req = a.submit_wait(
        c,
        Op::Send(vec![(payload.as_ptr() as usize, payload.len())], 0),
        Some(Duration::from_millis(20)),
    );
    assert!(a.poll_wait(&mut send_req).is_none());
    let accepted_so_far = send_req.req.send.as_ref().unwrap().accepted;
    assert!(accepted_so_far > 0 && accepted_so_far < payload.len());
    clocks.advance_transport_us(100_000);
    clocks.jump_realtime_ns(-500_000_000);
    assert!(a.poll_wait(&mut send_req).is_none(), "Transport/Realtime must not expire send deadline");
    clocks.advance_monotonic(Duration::from_millis(20));
    let send_res = a.poll_wait(&mut send_req).expect("send must finish at Monotonic deadline").unwrap();
    assert_eq!(send_res.value as usize, accepted_so_far);
    // Drain data so peer sees it.
    step_exchange(&mut a, &mut b);
    while b.owner.execute(srv, Op::Read(BYTES)).is_ok() {}

    // LingerWait: SO_LINGER(on=1, seconds=2) holds Op::Close in FinWait1 until Monotonic reaches +2s.
    a.owner.execute(c, Op::SetLinger(1, 2)).unwrap();
    let mut close_req = a.submit_wait(c, Op::Close, None);
    assert!(a.poll_wait(&mut close_req).is_none());
    a.owner.service_egress().unwrap();
    let _fin = a.drain_sent_ips(); // drop FIN so connection stays in FinWait1
    assert!(a.poll_wait(&mut close_req).is_none());
    clocks.advance_transport_us(50_000);
    assert!(a.poll_wait(&mut close_req).is_none(), "Transport advance alone must not satisfy LingerWait");
    clocks.advance_monotonic(Duration::from_millis(1999));
    assert!(a.poll_wait(&mut close_req).is_none(), "LingerWait must still wait at 1999ms");
    clocks.advance_monotonic(Duration::from_millis(1));
    assert!(a.poll_wait(&mut close_req).expect("LingerWait completes at 2000ms").is_ok());

    // 3. Transport domain: SO_KEEPALIVE probes & suspend simulation without moving Monotonic/Realtime.
    let clocks = VirtualClocks::new(1_000_000_000, 100_000, 1_700_000_000_000_000_000);
    let (mut a, _b, c, _srv, _) = established_pair(
        clocks.clone(),
        |cfg| { cfg.tcp.connection.timestamps = true; },
        |cfg| { cfg.tcp.connection.timestamps = true; },
    );
    let cid = a.cid(c);
    a.owner.execute(c, Op::Set(SOL_SOCKET, SO_KEEPALIVE, 1)).unwrap();
    a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_KEEPIDLE, 2)).unwrap();
    a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_KEEPINTVL, 1)).unwrap();
    a.owner.execute(c, Op::Set(IPPROTO_TCP, TCP_KEEPCNT, 2)).unwrap();
    let mono0 = clocks.monotonic_ns();
    let rt0 = clocks.realtime_ns();

    // Advance Transport 2s -> emits first keepalive probe while Monotonic and Realtime stay frozen.
    clocks.advance_transport_us(2_000_000);
    a.step();
    let probe1 = a.pop_sent_ip().expect("first keepalive probe");
    assert_eq!(parse_tcp(&probe1).1.header.flags & ntcp::wire::ACK, ntcp::wire::ACK);
    assert_eq!((clocks.monotonic_ns(), clocks.realtime_ns()), (mono0, rt0));

    // Simulate OS suspend on Transport domain (endpoint.resume via Owner::clock).
    clocks.suspend_transport_us(500_000);
    let sampled = a.owner.clock().unwrap();
    assert_eq!(sampled, 2_600_000);
    assert_eq!(a.owner.endpoint.state(cid), Ok(State::Established));

    // Advance Transport through remaining keepalive intervals -> connection times out.
    for _ in 0..4 {
        clocks.advance_transport_us(1_000_000);
        a.step();
        let _ = a.drain_sent_ips();
    }
    assert_eq!(a.owner.endpoint.state(cid), Ok(State::Closed));
    assert_eq!(a.owner.execute(c, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, ETIMEDOUT);
    assert_eq!((clocks.monotonic_ns(), clocks.realtime_ns()), (mono0, rt0));

    // 4. Realtime domain: SO_TIMESTAMPING reflects independent wall-clock offset & backward/forward jumps.
    let clocks = VirtualClocks::new(1_000_000_000, 10_000, 1_750_000_000_123_456_000);
    let (mut a, mut b, c, srv, _) = established_pair(clocks.clone(), |_| {}, |_| {});
    let bits = (ts::TX_SCHED | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY | ts::OPT_ID | ts::OPT_ID_TCP) as i32;
    a.owner.execute(c, Op::Set(SOL_SOCKET, ts::OLD, bits)).unwrap();

    // First send at Realtime = 1_750_000_000_123_456_000 ns.
    a.owner.execute(c, Op::Write(b"ts-1".to_vec())).unwrap();
    step_exchange(&mut a, &mut b);
    assert_eq!(b.owner.execute(srv, Op::Read(16)).unwrap().bytes, b"ts-1");
    let first_stamps = super::tests::timestamp_tests::timestamp_records(&a.owner, c);
    assert_eq!(first_stamps.len(), 2);
    for &(_, _, ns, _, _) in &first_stamps {
        assert_eq!(ns, 1_750_000_000_123_456_000);
    }

    // Jump Realtime BACKWARD by 5 seconds while Transport advances +1ms and Monotonic stays unchanged.
    a.owner.sockets.get_mut(&c).unwrap().completions.clear();
    let mono_before = clocks.monotonic_ns();
    clocks.jump_realtime_ns(-5_000_000_000);
    clocks.advance_transport_us(1_000);
    a.owner.execute(c, Op::Write(b"ts-2".to_vec())).unwrap();
    step_exchange(&mut a, &mut b);
    assert_eq!(b.owner.execute(srv, Op::Read(16)).unwrap().bytes, b"ts-2");
    let second_stamps = super::tests::timestamp_tests::timestamp_records(&a.owner, c);
    assert_eq!(second_stamps.len(), 2);
    for &(_, _, ns, _, _) in &second_stamps {
        assert_eq!(ns, 1_749_999_995_123_456_000);
    }
    assert_eq!(clocks.monotonic_ns(), mono_before);
}
