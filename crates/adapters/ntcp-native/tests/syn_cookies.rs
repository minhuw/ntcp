mod common;

use common::*;
use ntcp::DropReason;
use ntcp_io::{
    BorrowedFrame, FastPathTxFlags, PacketIo, PacketLayer, RX_BURST_MAX, ReceivedPacket,
    RxBurstSlot, RxChecksum, RxFrame, TransmitError, TxOutcome,
};
use ntcp_native::*;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const LISTEN_PORT: u16 = 8080;

fn fixed_eth_cfg(local: Ipv4Addr, local_mac: [u8; 6], peer_mac: [u8; 6], mode: ntcp::SynCookies) -> NetworkConfig {
    let mut c = base_config(IpAddr::V4(local));
    c.tcp.syn_cookies = mode;
    c.tcp.dscp = 0;
    c.tcp.max_connections = 16;
    c.tcp.connection.nagle = false;
    c.tcp.connection.adaptive_ack = false;
    c.tcp.connection.delayed_ack_us = 0;
    c.link = Link::Ethernet { local_mac, next_hop: EthernetNextHop::Fixed(peer_mac) };
    c
}

/// Ethernet single-packet backend exposing nonzero RSS hashes on both the borrowed
/// header-only path (`consume_unannotated_frame_with_rss`) and `last_rx_rss_hash()`.
struct RssSingleWire {
    incoming: Queue,
    outgoing: Queue,
    rss_hash: u32,
    borrowed_hits: Arc<AtomicUsize>,
    fallback_hits: Arc<AtomicUsize>,
}

impl RssSingleWire {
    fn new(incoming: Queue, outgoing: Queue, rss_hash: u32) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let borrowed_hits = Arc::new(AtomicUsize::new(0));
        let fallback_hits = Arc::new(AtomicUsize::new(0));
        (
            Self {
                incoming,
                outgoing,
                rss_hash,
                borrowed_hits: borrowed_hits.clone(),
                fallback_hits: fallback_hits.clone(),
            },
            borrowed_hits,
            fallback_hits,
        )
    }
}

impl PacketIo for RssSingleWire {
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn max_packet_len(&self) -> Option<usize> { Some(1514) }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(p) = self.incoming.pop() else { return Ok(None) };
        out[..p.len()].copy_from_slice(&p);
        self.fallback_hits.fetch_add(1, Ordering::Relaxed);
        Ok(Some(p.len()))
    }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(p) = self.incoming.pop() else { return Ok(None) };
        out[..p.len()].copy_from_slice(&p);
        self.fallback_hits.fetch_add(1, Ordering::Relaxed);
        Ok(Some(ReceivedPacket { len: p.len(), l4_checksum: RxChecksum::Good, ..Default::default() }))
    }
    fn consume_unannotated_frame_with_rss(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool,
    ) -> BorrowedFrame {
        let Some(pkt) = self.incoming.pop() else {
            return BorrowedFrame::Empty;
        };
        if consume(&pkt, RxChecksum::Good, Some(self.rss_hash)) {
            self.borrowed_hits.fetch_add(1, Ordering::Relaxed);
            BorrowedFrame::Consumed
        } else {
            // Requeue at the front by draining and rebuilding (small test queue).
            let rest = self.incoming.drain();
            self.incoming.push(pkt);
            self.incoming.extend(rest);
            BorrowedFrame::Deferred
        }
    }
    fn last_rx_rss_hash(&self) -> Option<u32> { Some(self.rss_hash) }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.outgoing.push(packet.to_vec());
        Ok(TxOutcome::Submitted)
    }
}

/// Ethernet burst backend delivering nonzero `rss_hash` on every `RxBurstSlot`,
/// exercising `drive_rx_burst` -> `deliver_burst_slow_run` -> `flush_input_batch`
/// (both pure-ACK batch and promoted SW GRO data batch).
struct RssBurstWire {
    incoming: Queue,
    outgoing: Queue,
    active_burst: Vec<Option<Box<[u8]>>>,
    fast_tx_stage: Vec<Vec<u8>>,
    rss_hash: u32,
    burst_calls: Arc<AtomicUsize>,
    max_burst: Arc<AtomicUsize>,
}

impl RssBurstWire {
    fn new(incoming: Queue, outgoing: Queue, rss_hash: u32) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let burst_calls = Arc::new(AtomicUsize::new(0));
        let max_burst = Arc::new(AtomicUsize::new(0));
        (
            Self {
                incoming,
                outgoing,
                active_burst: Vec::with_capacity(RX_BURST_MAX),
                fast_tx_stage: Vec::with_capacity(64),
                rss_hash,
                burst_calls: burst_calls.clone(),
                max_burst: max_burst.clone(),
            },
            burst_calls,
            max_burst,
        )
    }
}

impl PacketIo for RssBurstWire {
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn max_packet_len(&self) -> Option<usize> { Some(1514) }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(p) = self.incoming.pop() else { return Ok(None) };
        out[..p.len()].copy_from_slice(&p);
        Ok(Some(p.len()))
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let mut f = packet.to_vec();
        if f.len() < 60 { f.resize(60, 0); }
        self.outgoing.push(f);
        Ok(TxOutcome::Submitted)
    }
    fn fast_path_burst_supported(&self) -> bool { true }
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        let n = self.incoming.len().min(max).min(RX_BURST_MAX);
        (n != 0).then_some(n)
    }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        self.active_burst.clear();
        let cap = out.len().min(RX_BURST_MAX);
        let mut n = 0;
        while n < cap && let Some(pkt) = self.incoming.pop() {
            let len = pkt.len() as u16;
            let boxed = pkt.into_boxed_slice();
            let data = boxed.as_ptr();
            out[n] = RxBurstSlot {
                data,
                len,
                l3_good: true,
                l4_good: true,
                slot_token: n as u32,
                rss_hash: self.rss_hash,
                fdir_mark: 0,
            };
            self.active_burst.push(Some(boxed));
            n += 1;
        }
        if n != 0 {
            self.burst_calls.fetch_add(1, Ordering::Relaxed);
            self.max_burst.fetch_max(n, Ordering::Relaxed);
        }
        Ok(n)
    }
    fn release_rx_burst(&mut self, count: usize) {
        assert!(count <= self.active_burst.len());
        self.active_burst.clear();
    }
    fn promote_rx_slot(&mut self, token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self.active_burst.get_mut(token as usize).and_then(Option::take).map(|b| RxFrame::copy_from_slice(&b)))
    }
    fn transmit_fast_path_copy_staged(
        &mut self,
        hdr: &[u8],
        body: &[u8],
        flags: FastPathTxFlags,
    ) -> std::result::Result<TxOutcome, TransmitError> {
        if flags.tcp_checksum_offload { return Err(TransmitError::Unsupported); }
        let mut f = [hdr, body].concat();
        if f.len() < 60 { f.resize(60, 0); }
        self.fast_tx_stage.push(f);
        Ok(TxOutcome::Submitted)
    }
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        self.outgoing.extend(self.fast_tx_stage.drain(..));
        Ok(0)
    }
}

fn build_eth_ipv4_tcp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    opts: ntcp::wire::Options,
    payload: &[u8],
) -> Vec<u8> {
    let ip_meta = ntcp::IpMetadata { source: IpAddr::V4(*src.ip()), destination: IpAddr::V4(*dst.ip()) };
    let mut opt_buf = Vec::new();
    if let Some(mss) = opts.mss {
        opt_buf.extend_from_slice(&[2, 4, (mss >> 8) as u8, mss as u8]);
    }
    if let Some(ws) = opts.window_scale {
        opt_buf.extend_from_slice(&[1, 3, 3, ws]);
    }
    if let Some((tsval, tsecr)) = opts.timestamps {
        opt_buf.extend_from_slice(&[1, 1, 8, 10]);
        opt_buf.extend_from_slice(&tsval.to_be_bytes());
        opt_buf.extend_from_slice(&tsecr.to_be_bytes());
    }
    while !opt_buf.len().is_multiple_of(4) {
        opt_buf.push(1);
    }
    let mut tcp = vec![0u8; 20 + opt_buf.len() + payload.len()];
    let tcp_len = ntcp::wire::encode(
        ip_meta,
        ntcp::wire::Header {
            source_port: src.port(),
            destination_port: dst.port(),
            sequence: seq,
            acknowledgment: ack,
            flags,
            ae: false,
            window,
            urgent_pointer: 0,
        },
        &opt_buf,
        payload,
        &mut tcp,
    )
    .unwrap();
    tcp.truncate(tcp_len);
    let ip_len = 20 + tcp.len();
    let mut frame = vec![0u8; 14 + ip_len];
    frame[..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src.ip().octets());
    ip[16..20].copy_from_slice(&dst.ip().octets());
    let csum = checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip[20..].copy_from_slice(&tcp);
    frame
}

#[test]
fn rss_hashed_single_packet_and_borrowed_rx_complete_syn_cookie_handshake() {
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, borrowed_hits, fallback_hits) = RssSingleWire::new(to_server.clone(), to_client.clone(), 0x1357_2468);
    let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

    let mut srv = Network::new(
        fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Always),
        srv_io,
        [2; 32],
        0,
    )
    .unwrap();
    let mut cli = Network::new(
        fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off),
        cli_io,
        [1; 32],
        0,
    )
    .unwrap();
    let listener = srv.listen(LISTEN_PORT, 8).unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);

    // 1) Pure 3rd-leg ACK on borrowed header-only RSS-hashed RX path (`consume_unannotated_frame_with_rss`).
    let mut now = 0u64;
    let c1 = cli.connect(srv_addr).unwrap();
    for _ in 0..10 {
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        srv.drive(now, BUDGET).unwrap();
    }
    let s1 = srv.accept(listener).expect("pure 3rd-leg cookie ACK must complete on borrowed RSS path");
    assert!(borrowed_hits.load(Ordering::Relaxed) >= 1, "must exercise consume_unannotated_frame_with_rss");
    assert_eq!(srv.stack_counters().drops[DropReason::InvalidMetadata], 0);
    write_ok(&mut cli, c1, b"single-rss-ping");
    for _ in 0..8 {
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        srv.drive(now, BUDGET).unwrap();
    }
    assert_eq!(read_all(&mut srv, s1), b"single-rss-ping");
    write_ok(&mut srv, s1, b"single-rss-pong");
    for _ in 0..8 {
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        cli.drive(now, BUDGET).unwrap();
    }
    assert_eq!(read_all(&mut cli, c1), b"single-rss-pong");

    // 2) Piggybacked-data 3rd-leg ACK on non-borrowed `try_deliver_plain_eth_tcp` + `last_rx_rss_hash` path.
    let fb_before = fallback_hits.load(Ordering::Relaxed);
    let c2 = cli.connect(srv_addr).unwrap();
    now += MS;
    cli.drive(now, BUDGET).unwrap(); // client emits SYN
    now += MS;
    srv.drive(now, BUDGET).unwrap(); // server emits stateless cookie SYN-ACK
    now += MS;
    cli.drive(now, BUDGET).unwrap(); // client receives SYN-ACK, enters Established, queues pure ACK
    // Drop client's pure ACK? No: even better, construct piggybacked 3rd-leg ACK via raw frame
    // OR write before cli sends ACK: drive client to process SYN-ACK with tx budget 0, then write!
    // Let's do that cleanly on a 3rd connection c3 where we queue data before client transmits 3rd-leg ACK.
    for _ in 0..6 {
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        srv.drive(now, BUDGET).unwrap();
    }
    let _s2 = srv.accept(listener).unwrap();

    let c3 = cli.connect(srv_addr).unwrap();
    now += MS;
    cli.drive(now, BUDGET).unwrap(); // emit SYN
    now += MS;
    srv.drive(now, BUDGET).unwrap(); // emit stateless cookie SYN-ACK
    now += MS;
    // Receive SYN-ACK on client without transmitting yet (transmit budget = 0).
    cli.drive(now, WorkBudget::new(8, 0, 8, 8)).unwrap();
    assert_eq!(cli.connection_info(c3).unwrap().state, State::Established);
    write_ok(&mut cli, c3, b"piggybacked-rss-cookie");
    now += MS;
    cli.drive(now, BUDGET).unwrap(); // transmits 3rd-leg ACK carrying piggybacked payload!
    now += MS;
    srv.drive(now, BUDGET).unwrap(); // non-borrowed path (has payload -> parse_header_only returns false -> last_rx_rss_hash!)
    let s3 = srv.accept(listener).expect("piggybacked 3rd-leg cookie ACK must complete on RSS path");
    assert!(fallback_hits.load(Ordering::Relaxed) > fb_before, "must exercise non-borrowed last_rx_rss_hash path");
    assert_eq!(read_all(&mut srv, s3), b"piggybacked-rss-cookie");
    assert_eq!(srv.stack_counters().drops[DropReason::InvalidMetadata], 0);
    let _ = c2;
}

#[test]
fn rss_hashed_batch_rx_completes_syn_cookie_handshake_pure_ack_and_gro() {
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, burst_calls, max_burst) = RssBurstWire::new(to_server.clone(), to_client.clone(), 0x2468_1357);
    let mut srv = Network::new(
        fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Always),
        srv_io,
        [3; 32],
        0,
    )
    .unwrap();
    let listener = srv.listen(LISTEN_PORT, 8).unwrap();
    let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);

    // Subcase A: Pure-ACK batch burst (`[3rd-leg cookie ACK, follow-up pure ACK]` in ONE RX burst).
    let src_a = SocketAddrV4::new(CLIENT_IP, 43001);
    let syn_a = build_eth_ipv4_tcp(
        MAC_A, MAC_B, src_a, dst, 10_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() },
        &[],
    );
    to_server.push(syn_a);
    srv.drive(MS, BUDGET).unwrap();
    let synack_a = to_client.pop().expect("stateless SYN-ACK A");
    let synack_a_ip = &synack_a[14..14 + ip_total_len(&synack_a[14..])];
    let sa_a = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
        tcp_slice(synack_a_ip),
    )
    .unwrap();
    assert_eq!(sa_a.header.flags & (SYN | ACK), SYN | ACK);

    // Push TWO pure ACKs for the same 4-tuple so `drive_rx_burst` batches them into `deliver_burst_slow_run` -> `flush_input_batch`!
    let ack_a1 = build_eth_ipv4_tcp(
        MAC_A, MAC_B, src_a, dst, 10_001, sa_a.header.sequence.wrapping_add(1), ACK, 65535,
        ntcp::wire::Options::default(), &[],
    );
    let ack_a2 = build_eth_ipv4_tcp(
        MAC_A, MAC_B, src_a, dst, 10_001, sa_a.header.sequence.wrapping_add(1), ACK, 65535,
        ntcp::wire::Options::default(), &[],
    );
    to_server.push(ack_a1);
    to_server.push(ack_a2);
    srv.drive(2 * MS, BUDGET).unwrap();
    assert!(burst_calls.load(Ordering::Relaxed) >= 1 && max_burst.load(Ordering::Relaxed) >= 2);
    let sid_a = srv.accept(listener).expect("pure-ACK batch burst must materialize SYN cookie connection");
    assert_eq!(srv.connection_info(sid_a).unwrap().state, State::Established);
    assert_eq!(srv.stack_counters().drops[DropReason::InvalidMetadata], 0);

    // Subcase B: SW GRO data batch burst (`[3rd-leg cookie ACK + payload1 (no PSH), payload2 (PSH)]` in ONE RX burst).
    let src_b = SocketAddrV4::new(CLIENT_IP, 43002);
    let syn_b = build_eth_ipv4_tcp(
        MAC_A, MAC_B, src_b, dst, 20_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), timestamps: Some((500, 0)), window_scale: Some(4), ..Default::default() },
        &[],
    );
    to_server.push(syn_b);
    srv.drive(3 * MS, BUDGET).unwrap();
    let synack_b = to_client.pop().expect("stateless SYN-ACK B");
    let synack_b_ip = &synack_b[14..14 + ip_total_len(&synack_b[14..])];
    let sa_b = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
        tcp_slice(synack_b_ip),
    )
    .unwrap();
    let (cookie_ts, _) = sa_b.options.timestamps.expect("SYN-ACK B timestamps");

    let p1 = vec![0x41u8; 512];
    let p2 = vec![0x42u8; 512];
    let seg_b1 = build_eth_ipv4_tcp(
        MAC_A, MAC_B, src_b, dst, 20_001, sa_b.header.sequence.wrapping_add(1), ACK, 4096,
        ntcp::wire::Options { timestamps: Some((501, cookie_ts)), ..Default::default() },
        &p1,
    );
    let seg_b2 = build_eth_ipv4_tcp(
        MAC_A, MAC_B, src_b, dst, 20_001 + 512, sa_b.header.sequence.wrapping_add(1), ACK | PSH, 4096,
        ntcp::wire::Options { timestamps: Some((502, cookie_ts)), ..Default::default() },
        &p2,
    );
    to_server.push(seg_b1);
    to_server.push(seg_b2);
    srv.drive(4 * MS, BUDGET).unwrap();
    let sid_b = srv.accept(listener).expect("GRO data batch burst must materialize SYN cookie connection");
    assert_eq!(srv.connection_info(sid_b).unwrap().state, State::Established);
    let mut expected = p1;
    expected.extend_from_slice(&p2);
    assert_eq!(read_all(&mut srv, sid_b), expected);
    assert_eq!(srv.stack_counters().drops[DropReason::InvalidMetadata], 0);
}

#[test]
fn shared_flows_redirected_workers_complete_stateless_syn_cookie_handshake() {
    let port_ip = Ipv4Addr::new(10, 0, 0, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 0, 99);
    let port_mac = [2, 0, 0, 0, 0, 0x10];
    let peer_mac = [2, 0, 0, 0, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    // Helper: run a 2-worker SharedFlows LAN where ONLY worker 0 listens on LISTEN_PORT,
    // and all test flows hash by RSS to worker 1 (requiring cross-worker redirect!).
    let make_lan = |mode: ntcp::SynCookies, redirected_flows: usize, backlog: usize| {
        let flows = SharedFlows::new(
            FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: (0..16).map(|i| i % 2).collect() },
            SharedFlowLimits { members: 2, inbox_packets: 128, packet_bytes: 1500, redirected_flows, ..Default::default() },
        )
        .unwrap();
        let neighbors = SharedNeighbors::new(
            port_mac,
            SECOND,
            SharedNeighborLimits { members: 2, entries: 8, held: 128, replies: 8 },
        )
        .unwrap();
        let make_member = |k: usize| {
            let mut c = eth_arp_config(port_ip, port_mac, None);
            c.tcp.syn_cookies = mode;
            c.tcp.max_connections = 32;
            c.tcp.max_control_packets = 128;
            c.tcp.connection.nagle = false;
            c.tcp.connection.adaptive_ack = false;
            c.tcp.connection.delayed_ack_us = 0;
            c.tcp.connection.send_capacity = 32_768;
            c.tcp.connection.receive_capacity = 32_768;
            c.tcp.connection.time_wait_us = 200 * MS;
            Station::build(PacketLayer::Ethernet, |w| {
                Network::with_shared_flows(c, w, [k as u8 + 1; 32], 0, Some(&neighbors), &flows, k)
            })
            .unwrap()
        };
        let mut w0 = make_member(0);
        let w1 = make_member(1);
        let mut peer_cfg = eth_arp_config(peer_ip, peer_mac, None);
        peer_cfg.tcp.max_connections = 32;
        peer_cfg.tcp.connection.nagle = false;
        peer_cfg.tcp.connection.adaptive_ack = false;
        peer_cfg.tcp.connection.delayed_ack_us = 0;
        peer_cfg.tcp.connection.send_capacity = 32_768;
        peer_cfg.tcp.connection.receive_capacity = 32_768;
        let peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [9; 32], 0)).unwrap();
        let listener = w0.network.listen(LISTEN_PORT, backlog).unwrap();
        (flows, w0, w1, peer, listener)
    };

    let route_to_workers = |flows: &SharedFlows, w0: &mut Station, w1: &mut Station, frame: Vec<u8>| {
        if frame.len() >= 14 && ethertype(&frame) == 0x0806 {
            w0.incoming.push(frame.clone());
            w1.incoming.push(frame);
            return;
        }
        if frame.len() >= 34 && ethertype(&frame) == 0x0800 && frame[14 + 9] == 6 {
            let ip = &frame[14..];
            let (sport, dport) = tcp_ports(ip);
            let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            let owner = flows.owner(SocketAddrV4::new(dst, dport), SocketAddrV4::new(src, sport)).unwrap_or(0);
            if owner == 1 {
                w1.incoming.push(frame);
            } else {
                w0.incoming.push(frame);
            }
            return;
        }
        w0.incoming.push(frame);
    };

    let step = |now: &mut u64, flows: &SharedFlows, w0: &mut Station, w1: &mut Station, peer: &mut Station, resets: &mut usize| {
        *now += MS;
        peer.drive(*now);
        for f in peer.sent() {
            route_to_workers(flows, w0, w1, f);
        }
        w0.drive(*now);
        w1.drive(*now);
        for f in w0.sent().into_iter().chain(w1.sent()) {
            if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 && tcp_flags(&f[14..]) & RST != 0 {
                *resets += 1;
            }
            peer.incoming.push(f);
        }
    };

    // --- Subtest A: SynCookies::Always + SYN flood exceeding redirected_flows ---
    {
        let (flows, mut w0, mut w1, mut peer, listener) = make_lan(ntcp::SynCookies::Always, 2, 16);
        let mut now = 0u64;
        let mut resets = 0usize;

        // Pick 24 client ports that ALL hash to worker 1 (non-listening worker!).
        let w1_ports: Vec<u16> = (30_000..)
            .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .take(24)
            .collect();

        // Prime ARP and let worker 0 sync `stateless_syn = true`.
        let warmup = peer.network.connect_from(SocketAddr::V4(local_ep), Some(w1_ports[0])).unwrap();
        for _ in 0..15 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        let s_warm = w0.network.accept(listener).expect("warmup redirected cookie connection must succeed");
        assert_eq!(flows.redirected(1), 1);
        peer.network.close(warmup).unwrap();
        w0.network.close(s_warm).unwrap();
        for _ in 0..300 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
            drain_events(&mut w0.network);
            drain_events(&mut peer.network);
            if flows.redirected(1) == 0 { break; }
        }
        assert_eq!(flows.redirected(1), 0);
        assert_eq!(resets, 0);

        // Flood 20 spoofed SYNs (10x larger than redirected_flows=2!) directly to worker 1!
        for (i, &sport) in w1_ports[3..23].iter().enumerate() {
            let syn = build_eth_ipv4_tcp(
                peer_mac, port_mac, SocketAddrV4::new(peer_ip, sport), local_ep,
                50_000 + i as u32 * 100, 0, SYN, 65535,
                ntcp::wire::Options { mss: Some(1460), ..Default::default() },
                &[],
            );
            w1.incoming.push(syn);
        }
        for _ in 0..6 {
            now += MS;
            w1.drive(now);
            w0.drive(now);
        }
        let flood_synacks: Vec<_> = w0.sent().into_iter().filter(|f| {
            f.len() >= 34 && ethertype(f) == 0x0800 && f[14 + 9] == 6 && tcp_flags(&f[14..]) & (SYN | ACK) == (SYN | ACK)
        }).collect();
        assert_eq!(flood_synacks.len(), 20, "all 20 flooded SYNs must receive stateless cookie SYN-ACKs");
        assert_eq!(flows.redirected(1), 0, "stateless SYN flood must consume ZERO redirected_flows slots");
        assert_eq!(w1.network.stack_counters().redirects_dropped, 0);

        // Now complete 2 REAL redirected clients across worker 1 -> worker 0 and echo data both ways!
        let c_a = peer.network.connect_from(SocketAddr::V4(local_ep), Some(w1_ports[1])).unwrap();
        let c_b = peer.network.connect_from(SocketAddr::V4(local_ep), Some(w1_ports[2])).unwrap();
        for _ in 0..15 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        let s_a = w0.network.accept(listener).expect("redirected cookie client A accepted on worker 0");
        let s_b = w0.network.accept(listener).expect("redirected cookie client B accepted on worker 0");
        assert_eq!(flows.redirected(1), 2);
        assert_eq!(resets, 0);

        write_ok(&mut peer.network, c_a, b"shared-cookie-alpha");
        write_ok(&mut peer.network, c_b, b"shared-cookie-beta");
        for _ in 0..10 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        assert_eq!(read_all(&mut w0.network, s_a), b"shared-cookie-alpha");
        assert_eq!(read_all(&mut w0.network, s_b), b"shared-cookie-beta");
        write_ok(&mut w0.network, s_a, b"reply-alpha");
        write_ok(&mut w0.network, s_b, b"reply-beta");
        for _ in 0..10 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        assert_eq!(read_all(&mut peer.network, c_a), b"reply-alpha");
        assert_eq!(read_all(&mut peer.network, c_b), b"reply-beta");
        assert_eq!(resets, 0);

        // With redirected_flows=2 full, a 3rd redirected cookie client must fail cleanly on
        // claim_redirect (RedirectTableFull) without leaking into accept().
        let _c_overflow = peer.network.connect_from(SocketAddr::V4(local_ep), Some(w1_ports[23])).unwrap();
        for _ in 0..15 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        assert!(
            matches!(w0.network.accept(listener), Err(Error::WouldBlock(BlockReason::Accept))),
            "aborted overflow cookie child must never appear in accept()"
        );
        assert_eq!(flows.redirected(1), 2);
        assert_eq!(w0.network.stack_counters().redirects_dropped, 1);
        assert_eq!(w0.network.stack_counters().drops[DropReason::RedirectTableFull], 1);
        let resets_after_overflow = resets;
        assert!(resets_after_overflow >= 1, "rejected overflow cookie child should abort with RST");

        for c in [c_a, c_b] { peer.network.close(c).unwrap(); }
        for s in [s_a, s_b] { w0.network.close(s).unwrap(); }
        for _ in 0..350 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
            drain_events(&mut w0.network);
            drain_events(&mut peer.network);
            if flows.redirected(1) == 0 { break; }
        }
        assert_eq!(flows.redirected(1), 0, "closed redirected cookie flows must release redirect entries");
        assert_eq!(resets, resets_after_overflow);
    }

    // --- Subtest B: SynCookies::Overflow (Linux default) with backlog = 1 ---
    {
        let (flows, mut w0, mut w1, mut peer, listener) = make_lan(ntcp::SynCookies::Overflow, 8, 1);
        let mut now = 0u64;
        let mut resets = 0usize;
        let w1_ports: Vec<u16> = (35_000..)
            .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .take(15)
            .collect();

        // Establish ARP first via a quick throwaway connection or ARP request; easiest: connect & close port 0.
        let warm = peer.network.connect_from(SocketAddr::V4(local_ep), Some(w1_ports[0])).unwrap();
        for _ in 0..15 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        let s_warm = w0.network.accept(listener).unwrap();
        peer.network.close(warm).unwrap();
        w0.network.close(s_warm).unwrap();
        for _ in 0..350 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
            drain_events(&mut w0.network);
            drain_events(&mut peer.network);
            if flows.redirected(1) == 0 { break; }
        }
        assert_eq!(flows.redirected(1), 0);

        // Fill worker 0's SYN queue (backlog=1 -> holds 2 SYN-RCVD children) using 2 raw half-open SYNs via worker 1.
        for (i, &sport) in w1_ports[1..3].iter().enumerate() {
            let syn = build_eth_ipv4_tcp(
                peer_mac, port_mac, SocketAddrV4::new(peer_ip, sport), local_ep,
                70_000 + i as u32 * 100, 0, SYN, 65535,
                ntcp::wire::Options { mss: Some(1460), ..Default::default() },
                &[],
            );
            w1.incoming.push(syn);
            for _ in 0..4 {
                now += MS;
                w1.drive(now);
                w0.drive(now);
                let _ = w0.sent();
            }
        }
        assert_eq!(flows.redirected(1), 2, "2 stateful SYN-RCVD children hold 2 redirect entries");

        // Now SYN queue is FULL -> 10 spoofed SYNs overflow to stateless SYN cookies without growing redirected(1)!
        for (i, &sport) in w1_ports[3..13].iter().enumerate() {
            let syn = build_eth_ipv4_tcp(
                peer_mac, port_mac, SocketAddrV4::new(peer_ip, sport), local_ep,
                80_000 + i as u32 * 100, 0, SYN, 65535,
                ntcp::wire::Options { mss: Some(1460), ..Default::default() },
                &[],
            );
            w1.incoming.push(syn);
        }
        for _ in 0..6 {
            now += MS;
            w1.drive(now);
            w0.drive(now);
            let _ = w0.sent();
        }
        assert_eq!(flows.redirected(1), 2, "overflow cookie SYNs must not consume redirect entries");

        // Open a REAL client on worker 1 while worker 0's SYN queue is full -> completes via stateless SYN cookie!
        let c_ovf = peer.network.connect_from(SocketAddr::V4(local_ep), Some(w1_ports[13])).unwrap();
        for _ in 0..20 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        let s_ovf = w0.network.accept(listener).expect("overflow SYN cookie client must complete across SharedFlows workers");
        assert_eq!(flows.redirected(1), 3, "materialized overflow cookie connection claims redirect entry");
        assert_eq!(resets, 0);

        write_ok(&mut peer.network, c_ovf, b"overflow-shared-ok");
        for _ in 0..10 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        assert_eq!(read_all(&mut w0.network, s_ovf), b"overflow-shared-ok");
        write_ok(&mut w0.network, s_ovf, b"overflow-shared-ack");
        for _ in 0..10 {
            step(&mut now, &flows, &mut w0, &mut w1, &mut peer, &mut resets);
        }
        assert_eq!(read_all(&mut peer.network, c_ovf), b"overflow-shared-ack");
        assert_eq!(resets, 0);
    }
}

#[test]
fn shared_flows_always_flags_active_immediately_before_first_drive() {
    let port_ip = Ipv4Addr::new(10, 0, 1, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 1, 99);
    let port_mac = [2, 0, 0, 1, 0, 0x10];
    let peer_mac = [2, 0, 0, 1, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: (0..16).map(|i| i % 2).collect() },
        SharedFlowLimits { members: 2, inbox_packets: 64, packet_bytes: 1500, redirected_flows: 2, ..Default::default() },
    )
    .unwrap();
    let make_member = |k: usize| {
        let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        c.tcp.max_connections = 16;
        c.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(c, w, [k as u8 + 11; 32], 0, None, &flows, k)
        })
        .unwrap()
    };
    let mut w0 = make_member(0);
    let mut w1 = make_member(1);

    // Register listener on w0 and DO NOT call w0.drive() before w1 receives a SYN flood!
    let _listener = w0.network.listen(LISTEN_PORT, 16).unwrap();

    let w1_ports: Vec<u16> = (40_000..)
        .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(10)
        .collect();
    for (i, &sport) in w1_ports.iter().enumerate() {
        let syn = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            SocketAddrV4::new(peer_ip, sport),
            local_ep,
            90_000 + i as u32 * 100,
            0,
            SYN,
            65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() },
            &[],
        );
        w1.incoming.push(syn);
    }

    // Drive ONLY w1 (w0 has NEVER been driven yet!).
    w1.drive(MS);
    assert_eq!(
        flows.redirected(1),
        0,
        "SynCookies::Always flags must be published at listen() before w0's first drive()"
    );
    assert_eq!(w1.network.stack_counters().redirects_dropped, 0);

    // Now drive w0 once: syncs shared cookie_epoch before RX and emits all 10 stateless cookie SYN-ACKs!
    w0.drive(2 * MS);
    let synacks: Vec<_> = w0
        .sent()
        .into_iter()
        .filter(|f| {
            f.len() >= 34 && ethertype(f) == 0x0800 && f[14 + 9] == 6 && tcp_flags(&f[14..]) & (SYN | ACK) == (SYN | ACK)
        })
        .collect();
    assert_eq!(synacks.len(), 10);
}

#[test]
fn shared_flows_syn_cookies_survive_dynamic_listener_changes_and_reject_replaced_group() {
    let port_ip = Ipv4Addr::new(10, 0, 2, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 2, 99);
    let port_mac = [2, 0, 0, 2, 0, 0x10];
    let peer_mac = [2, 0, 0, 2, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let make_3worker_lan = || {
        let flows = SharedFlows::new(
            FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: (0..16).map(|i| i % 3).collect() },
            SharedFlowLimits { members: 3, inbox_packets: 128, packet_bytes: 1500, redirected_flows: 16, ..Default::default() },
        )
        .unwrap();
        let make_member = |k: usize| {
            let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
            c.tcp.max_connections = 32;
            c.tcp.max_control_packets = 128;
            // Deliberately distinct per-worker secrets to verify SharedFlows installs a shared cookie secret!
            Station::build(PacketLayer::Ethernet, |w| {
                Network::with_shared_flows(c, w, [(k as u8 + 1).wrapping_mul(37); 32], 0, None, &flows, k)
            })
            .unwrap()
        };
        let w = [make_member(0), make_member(1), make_member(2)];
        let peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
        let peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [99; 32], 0)).unwrap();
        (flows, w, peer)
    };

    let route_to_3 = |flows: &SharedFlows, w: &mut [Station; 3], frame: Vec<u8>| {
        if frame.len() >= 34 && ethertype(&frame) == 0x0800 && frame[14 + 9] == 6 {
            let ip = &frame[14..];
            let (sport, dport) = tcp_ports(ip);
            let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            let owner = flows.owner(SocketAddrV4::new(dst, dport), SocketAddrV4::new(src, sport)).unwrap_or(0);
            w[owner].incoming.push(frame);
        } else {
            w[0].incoming.push(frame);
        }
    };

    // --- Subtest 1a: Sibling listener w2 added mid-handshake while w0 stays open! ---
    {
        let (flows, mut w, mut peer) = make_3worker_lan();
        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let mut now = 0u64;

        // Open 8 concurrent clients hashing to worker 1 (not listening) so once w2 joins
        // alongside w0, some 3rd-leg ACKs shift to w2 while others stay on w0 — ALL must succeed!
        let sports: Vec<u16> = (30_100..)
            .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .take(8)
            .collect();
        let mut cids = Vec::new();
        for &sport in &sports {
            cids.push(peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap());
        }
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 8);
        assert_eq!(flows.redirected(1), 0);

        // Add sibling listener w2 mid-handshake while w0 remains open!
        let l2 = w[2].network.listen(LISTEN_PORT, 16).unwrap();

        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        for (i, &cid) in cids.iter().enumerate() {
            write_ok(&mut peer.network, cid, format!("sib-{i}").as_bytes());
        }
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }

        for _ in 0..10 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST on live sibling add");
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }

        let mut accepted_w0 = 0usize;
        let mut accepted_w2 = 0usize;
        while let Ok(s) = w[0].network.accept(l0) {
            assert!(read_all(&mut w[0].network, s).starts_with(b"sib-"));
            accepted_w0 += 1;
        }
        while let Ok(s) = w[2].network.accept(l2) {
            assert!(read_all(&mut w[2].network, s).starts_with(b"sib-"));
            accepted_w2 += 1;
        }
        assert_eq!(accepted_w0 + accepted_w2, 8, "all 8 in-flight cookies must complete across w0 + w2");
        assert!(accepted_w2 >= 1, "at least one in-flight cookie must shift to newly added sibling w2");
    }

    // --- Subtest 1b: Sibling listener w2 added mid-handshake and w0 closed before 3rd-leg ACK! ---
    {
        let (flows, mut w, mut peer) = make_3worker_lan();
        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let mut now = 0u64;

        // Pick a client port whose RSS owner is worker 1 (not listening).
        let sport = (31_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();

        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }
        // w1 redirects SYN statelessly to w0 -> w0 emits stateless cookie SYN-ACK.
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 1);
        assert_eq!(flows.redirected(1), 0);

        // MID-HANDSHAKE: w2 starts listening on LISTEN_PORT, and w0 closes its listener!
        // Because w2 joined the active bind group before w0 closed, the shared cookie_epoch persists.
        let l2 = w[2].network.listen(LISTEN_PORT, 16).unwrap();
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now); // executes close_listener + unlisten(LISTEN_PORT)

        // Deliver w0's cookie SYN-ACK to peer -> peer emits 3rd-leg ACK + data!
        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        write_ok(&mut peer.network, cid, b"sibling-mid-handshake");
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }

        // w1 now forwards the 3rd-leg ACK to w2 (the new sibling listener) -> w2 validates & accepts!
        for _ in 0..8 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST on sibling handoff");
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        let s2 = w[2]
            .network
            .accept(l2)
            .expect("sibling listener w2 added mid-handshake must validate and accept in-flight cookie");
        assert_eq!(read_all(&mut w[2].network, s2), b"sibling-mid-handshake");
        write_ok(&mut w[2].network, s2, b"sibling-reply");
        for _ in 0..8 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        assert_eq!(read_all(&mut peer.network, cid), b"sibling-reply");
    }

    // --- Subtest 2: Original RSS owner (w1) starts listening on LISTEN_PORT mid-handshake! ---
    {
        let (flows, mut w, mut peer) = make_3worker_lan();
        let _l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let mut now = 0u64;

        let sport = (32_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();

        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 1);

        // MID-HANDSHAKE: Original RSS owner w1 starts listening on LISTEN_PORT!
        let l1 = w[1].network.listen(LISTEN_PORT, 16).unwrap();

        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        write_ok(&mut peer.network, cid, b"rss-owner-mid-handshake");
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }

        // w1 validates the cookie locally on its own RSS queue with ZERO redirect!
        for _ in 0..8 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST when RSS owner starts listening");
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        let s1 = w[1]
            .network
            .accept(l1)
            .expect("original RSS owner w1 starting to listen mid-handshake must accept in-flight cookie");
        assert_eq!(flows.redirected(1), 0, "local RSS owner acceptance needs zero redirect entry");
        assert_eq!(read_all(&mut w[1].network, s1), b"rss-owner-mid-handshake");
        write_ok(&mut w[1].network, s1, b"rss-owner-reply");
        for _ in 0..8 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        assert_eq!(read_all(&mut peer.network, cid), b"rss-owner-reply");
    }

    // --- Subtest 3: All listeners on port close, then new listener opens -> stale cookie ACK gets RST! ---
    {
        let (flows, mut w, mut peer) = make_3worker_lan();
        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let mut now = 0u64;

        let sport = (33_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();

        let _cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 1);

        // Close ALL listeners on LISTEN_PORT and drive until unlistened, then start a new bind group!
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now);
        let l0_new = w[0].network.listen(LISTEN_PORT, 16).unwrap();

        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }

        let mut rst_seen = 0usize;
        for _ in 0..6 {
            now += MS;
            w[1].drive(now);
            w[0].drive(now);
            for f in w[0].sent().into_iter().chain(w[1].sent()) {
                if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 && tcp_flags(&f[14..]) & RST != 0 {
                    rst_seen += 1;
                }
            }
        }
        assert!(rst_seen >= 1, "stale cookie ACK against replaced shared-flow listener group must emit RST");
        assert!(matches!(
            w[0].network.accept(l0_new),
            Err(Error::WouldBlock(BlockReason::Accept))
        ));
    }
}

#[test]
fn shared_flows_cookie_ack_followed_immediately_by_rst_resets_before_accept() {
    let port_ip = Ipv4Addr::new(10, 0, 3, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 3, 99);
    let port_mac = [2, 0, 0, 3, 0, 0x10];
    let peer_mac = [2, 0, 0, 3, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: (0..16).map(|i| i % 2).collect() },
        SharedFlowLimits { members: 2, inbox_packets: 64, packet_bytes: 1500, redirected_flows: 8, ..Default::default() },
    )
    .unwrap();
    let make_member = |k: usize| {
        let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        c.tcp.max_connections = 16;
        c.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(c, w, [k as u8 + 21; 32], 0, None, &flows, k)
        })
        .unwrap()
    };
    let mut w0 = make_member(0);
    let mut w1 = make_member(1);
    let listener = w0.network.listen(LISTEN_PORT, 16).unwrap();

    let w1_ports: Vec<u16> = (42_000..)
        .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(3)
        .collect();

    let mut now = 0u64;
    for (idx, &rst_flags) in [RST, RST | ACK].iter().enumerate() {
        let client_ep = SocketAddrV4::new(peer_ip, w1_ports[idx]);
        let client_isn = 100_000 + idx as u32 * 1000;
        let syn = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            client_ep,
            local_ep,
            client_isn,
            0,
            SYN,
            65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() },
            &[],
        );
        w1.incoming.push(syn);
        now += MS;
        w1.drive(now);
        w0.drive(now);
        let synack_frame = w0.sent().pop().expect("cookie SYN-ACK");
        let sa_ip = &synack_frame[14..14 + ip_total_len(&synack_frame[14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        let cookie_ack_num = sa.header.sequence.wrapping_add(1);

        // Send cookie ACK AND immediate RST back-to-back into w1 BEFORE w0 calls drive()!
        let ack3 = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            client_ep,
            local_ep,
            client_isn + 1,
            cookie_ack_num,
            ACK,
            65535,
            ntcp::wire::Options::default(),
            &[],
        );
        let rst = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            client_ep,
            local_ep,
            client_isn + 1,
            if rst_flags & ACK != 0 { cookie_ack_num } else { 0 },
            rst_flags,
            0,
            ntcp::wire::Options::default(),
            &[],
        );
        w1.incoming.push(ack3);
        w1.incoming.push(rst);
        now += MS;
        w1.drive(now); // w1 forwards BOTH ACK and RST in FIFO order BEFORE w0 runs!

        // Now w0 drains its inbox: cookie ACK creates connection and immediate RST resets it!
        now += MS;
        w0.drive(now);
        let s = w0.network.accept(listener).expect("reset child returned with State::Closed");
        let info = w0.network.connection_info(s).unwrap();
        assert_eq!(
            info.state,
            State::Closed,
            "forwarded RST after cookie ACK must reset connection before accept sees Established (rst_flags={rst_flags:#x})"
        );
        assert_eq!(info.reason, Some(CloseReason::Reset));
        w0.network.close(s).unwrap();
        now += MS;
        w0.drive(now);
        drain_events(&mut w0.network);
        now += MS;
        w0.drive(now);
        assert_eq!(flows.redirected(1), 0, "closing reset child must release redirect entry");
    }

    // Stray unmatched RST (no preceding cookie ACK) sent to w1 -> forwarded to w0 and dropped silently!
    let stray_ep = SocketAddrV4::new(peer_ip, w1_ports[2]);
    let stray_rst = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        stray_ep,
        local_ep,
        555_555,
        0,
        RST,
        0,
        ntcp::wire::Options::default(),
        &[],
    );
    w1.incoming.push(stray_rst);
    now += MS;
    w1.drive(now);
    now += MS;
    w0.drive(now);
    assert!(w0.sent().is_empty(), "stray forwarded RST must be dropped silently");
    assert!(w1.sent().is_empty());
    assert_eq!(flows.redirected(1), 0);
    assert!(matches!(
        w0.network.accept(listener),
        Err(Error::WouldBlock(BlockReason::Accept))
    ));
}

#[test]
fn failed_claim_redirect_does_not_leak_rx_recorded_onto_subsequent_error() {
    let port_ip = Ipv4Addr::new(10, 0, 4, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 4, 99);
    let port_mac = [2, 0, 0, 4, 0, 0x10];
    let peer_mac = [2, 0, 0, 4, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash { key: DEFAULT_FLOW_KEY.to_vec(), table: (0..16).map(|i| i % 2).collect() },
        SharedFlowLimits { members: 2, inbox_packets: 64, packet_bytes: 1500, redirected_flows: 1, ..Default::default() },
    )
    .unwrap();
    let make_member = |k: usize| {
        let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        c.tcp.max_connections = 16;
        c.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(c, w, [k as u8 + 31; 32], 0, None, &flows, k)
        })
        .unwrap()
    };
    let mut w0 = make_member(0);
    let mut w1 = make_member(1);
    let listener = w0.network.listen(LISTEN_PORT, 16).unwrap();

    let w1_ports: Vec<u16> = (44_000..)
        .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(2)
        .collect();

    let mut now = 0u64;
    let complete_raw = |now: &mut u64, w0: &mut Station, w1: &mut Station, sport: u16, isn: u32| {
        let client_ep = SocketAddrV4::new(peer_ip, sport);
        let syn = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            client_ep,
            local_ep,
            isn,
            0,
            SYN,
            65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() },
            &[],
        );
        w1.incoming.push(syn);
        *now += MS;
        w1.drive(*now);
        w0.drive(*now);
        let sa_frame = w0.sent().pop().expect("cookie SYN-ACK");
        let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        let ack = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            client_ep,
            local_ep,
            isn + 1,
            sa.header.sequence.wrapping_add(1),
            ACK,
            65535,
            ntcp::wire::Options::default(),
            &[],
        );
        w1.incoming.push(ack);
        *now += MS;
        w1.drive(*now);
        w0.drive(*now);
    };

    // 1st redirected cookie connection consumes the sole redirected_flows=1 slot.
    complete_raw(&mut now, &mut w0, &mut w1, w1_ports[0], 10_000);
    let _s0 = w0.network.accept(listener).unwrap();
    assert_eq!(flows.redirected(1), 1);

    // 2nd redirected cookie connection fails claim_redirect on w0 (RedirectTableFull),
    // while outer take_ack returns Ok(()). This MUST NOT leak rx_recorded = true!
    complete_raw(&mut now, &mut w0, &mut w1, w1_ports[1], 20_000);
    assert_eq!(w0.network.stack_counters().redirects_dropped, 1);
    assert_eq!(w0.network.stack_counters().drops[DropReason::RedirectTableFull], 1);
    assert_eq!(w0.network.stack_counters().drops[DropReason::IpNoproto], 0);

    // Immediately deliver an unrelated failing IPv4 packet (unhandled protocol 99) directly to w0.
    // If rx_recorded had leaked as true, record_input_failure would silently swallow IpNoproto!
    let bad_proto = eth_frame(port_mac, peer_mac, 0x0800, &ipv4(peer_ip, port_ip, 99, b"payload"));
    w0.incoming.push(bad_proto);
    now += MS;
    let rep = w0.network.drive(now, BUDGET).unwrap();
    assert_eq!(
        w0.network.stack_counters().drops[DropReason::IpNoproto],
        1,
        "subsequent unrelated IP error must record IpNoproto instead of being swallowed by leaked rx_recorded"
    );
    assert!(rep.discarded >= 1);
}

#[test]
fn shared_flows_cross_worker_overflow_cookie_supersedes_after_sibling_joins() {
    let port_ip = Ipv4Addr::new(10, 0, 5, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 5, 99);
    let port_mac = [2, 0, 0, 5, 0, 0x10];
    let peer_mac = [2, 0, 0, 5, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();
    let make_member = |k: usize| {
        let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Overflow);
        c.tcp.max_connections = 16;
        c.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(c, w, [k as u8 + 41; 32], 0, None, &flows, k)
        })
        .unwrap()
    };
    let mut w0 = make_member(0);
    let mut w1 = make_member(1);
    let peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
    let mut peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [55; 32], 0)).unwrap();

    // Only w0 listens initially with backlog = 0 (1 SYN-RCVD fills w0's SYN queue).
    let _l0 = w0.network.listen(LISTEN_PORT, 0).unwrap();

    let w1_ports: Vec<u16> = (45_000..)
        .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(2)
        .collect();
    let filler_port = w1_ports[0];
    let client_port = w1_ports[1];

    // Step 1: Fill w0's SYN queue with a half-open filler SYN routed via w1.
    let mut now = MS;
    let filler_syn = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        SocketAddrV4::new(peer_ip, filler_port),
        local_ep,
        10_000,
        0,
        SYN,
        65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() },
        &[],
    );
    w1.incoming.push(filler_syn);
    w1.drive(now);
    w0.drive(now);
    let _ = w0.sent();
    assert_eq!(flows.redirected(1), 1, "filler SYN-RCVD holds 1 redirect");

    // Step 2: Real client sends SYN1 -> w1 redirects statelessly to w0 -> w0 issues cookie SYN-ACK1!
    let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(client_port)).unwrap();
    now += MS;
    peer.drive(now);
    let syn1_frames = peer.sent();
    assert_eq!(syn1_frames.len(), 1);
    let syn1_copy = syn1_frames[0].clone();
    w1.incoming.push(syn1_frames[0].clone());
    now += MS;
    w1.drive(now);
    w0.drive(now);
    let synack1 = w0.sent();
    assert_eq!(synack1.len(), 1, "w0 must emit stateless overflow cookie SYN-ACK1");
    assert_eq!(flows.redirected(1), 1, "overflow cookie SYN must not consume redirect slot");

    // Step 3: Worker w1 joins the listener group LATER (never issued a cookie locally!).
    let l1 = w1.network.listen(LISTEN_PORT, 8).unwrap();

    // Step 4: Client's retried SYN (exact same ISN) arrives at w1 -> w1 creates stateful SYN_RCVD!
    now += MS;
    w1.incoming.push(syn1_copy);
    w1.drive(now);
    let synack_w1 = w1.sent();
    assert_eq!(synack_w1.len(), 1, "w1 creates stateful SYN_RCVD on retried SYN");

    // Step 5: Client receives w0's original cookie SYN-ACK1 and emits 3rd-leg ACK + payload -> arrives at w1!
    for f in synack1 {
        peer.incoming.push(f);
    }
    now += MS;
    peer.drive(now);
    write_ok(&mut peer.network, cid, b"cross-worker-native-supersede");
    now += MS;
    peer.drive(now);
    for f in peer.sent() {
        w1.incoming.push(f);
    }

    // Drive w1: MUST validly supersede w1's SYN_RCVD using the shared cookie timestamp from w0!
    for _ in 0..8 {
        now += MS;
        w1.drive(now);
        for f in w1.sent() {
            if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST during cross-worker supersede");
            }
            peer.incoming.push(f);
        }
        peer.drive(now);
        for f in peer.sent() {
            w1.incoming.push(f);
        }
    }
    let s1 = w1
        .network
        .accept(l1)
        .expect("w1 joining after w0 minted overflow cookie must supersede SYN_RCVD");
    assert_eq!(read_all(&mut w1.network, s1), b"cross-worker-native-supersede");

    write_ok(&mut w1.network, s1, b"w1-supersede-reply");
    for _ in 0..8 {
        now += MS;
        w1.drive(now);
        for f in w1.sent() {
            peer.incoming.push(f);
        }
        peer.drive(now);
        for f in peer.sent() {
            w1.incoming.push(f);
        }
    }
    assert_eq!(read_all(&mut peer.network, cid), b"w1-supersede-reply");
}

#[test]
fn shared_flows_direct_rx_cookie_ack_transfers_redirect_ownership_across_reclaim() {
    let port_ip = Ipv4Addr::new(10, 0, 6, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 6, 99);
    let port_mac = [2, 0, 0, 6, 0, 0x10];
    let peer_mac = [2, 0, 0, 6, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();
    let make_member = |k: usize| {
        let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Overflow);
        c.tcp.max_connections = 16;
        c.tcp.max_control_packets = 64;
        c.tcp.connection.time_wait_us = 100 * MS;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(c, w, [k as u8 + 51; 32], 0, None, &flows, k)
        })
        .unwrap()
    };
    let mut w0 = make_member(0);
    let mut w1 = make_member(1);
    let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
    peer_cfg.tcp.connection.time_wait_us = 100 * MS;
    let mut peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [66; 32], 0)).unwrap();

    // Only w0 listens (backlog = 0 -> 1 SYN-RCVD fills SYN queue).
    let l0 = w0.network.listen(LISTEN_PORT, 0).unwrap();

    let w1_ports: Vec<u16> = (46_000..)
        .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(2)
        .collect();
    let filler_port = w1_ports[0];
    let client_port = w1_ports[1];
    let client_ep = SocketAddrV4::new(peer_ip, client_port);

    // Step 1: Fill w0's SYN queue via filler SYN on w1.
    let mut now = MS;
    let filler_syn = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        SocketAddrV4::new(peer_ip, filler_port),
        local_ep,
        10_000,
        0,
        SYN,
        65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() },
        &[],
    );
    w1.incoming.push(filler_syn);
    w1.drive(now);
    w0.drive(now);
    let _ = w0.sent();
    assert_eq!(flows.redirected(1), 1);

    // Step 2: Client sends SYN1 -> w1 forwards statelessly to w0 -> w0 issues cookie SYN-ACK1.
    let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(client_port)).unwrap();
    now += MS;
    peer.drive(now);
    let syn1 = peer.sent();
    assert_eq!(syn1.len(), 1);
    let syn1_copy = syn1[0].clone();
    w1.incoming.push(syn1[0].clone());
    now += MS;
    w1.drive(now);
    w0.drive(now);
    let synack1 = w0.sent();
    assert_eq!(synack1.len(), 1);
    assert_eq!(flows.redirected(1), 1);

    // Step 3: Reset filler SYN so w0's SYN queue drains and filler redirect is released.
    let filler_rst = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        SocketAddrV4::new(peer_ip, filler_port),
        local_ep,
        10_001,
        0,
        RST,
        0,
        ntcp::wire::Options::default(),
        &[],
    );
    w1.incoming.push(filler_rst);
    for _ in 0..3 {
        now += MS;
        w1.drive(now);
        w0.drive(now);
        let _ = w0.sent();
    }
    assert_eq!(flows.redirected(1), 0, "filler redirect released");

    // Step 4: Client's retried SYN1 arrives at w1 -> w1 inserts redirect to w0 & hands off ->
    //         w0 creates stateful SYN_RCVD (`old` generation) holding that redirect!
    w1.incoming.push(syn1_copy);
    now += MS;
    w1.drive(now);
    w0.drive(now);
    let synack2 = w0.sent();
    assert_eq!(synack2.len(), 1, "w0 emits stateful SYN-ACK2");
    assert_eq!(flows.redirected(1), 1, "w0 holds redirect for client's SYN_RCVD");
    assert_eq!(flows.owner(local_ep, client_ep), Some(0));

    // Step 5: Client processes cookie SYN-ACK1 and emits 3rd-leg cookie ACK + piggybacked data.
    //         Deliver that cookie ACK DIRECTLY into `w0.incoming` (bypassing w1 handoff / exercising
    //         direct RX `deliver_ip_frame` on the holding worker!).
    for f in synack1 {
        peer.incoming.push(f);
    }
    now += MS;
    peer.drive(now);
    write_ok(&mut peer.network, cid, b"direct-rx-supersede");
    now += MS;
    peer.drive(now);
    for f in peer.sent() {
        w0.incoming.push(f);
    }
    now += MS;
    w0.drive(now); // Supersedes `old` SYN_RCVD AND runs `maintain_connections()` reclaiming `old`!
    for f in w0.sent() {
        assert_eq!(tcp_flags(&f[14..]) & RST, 0, "no RST on direct RX cookie supersede");
        peer.incoming.push(f);
    }

    // CRITICAL ASSERTIONS: old generation was reclaimed, yet redirect MUST remain bound to new Established conn!
    assert_eq!(
        flows.redirected(1),
        1,
        "redirect MUST survive reclamation of superseded SYN_RCVD generation on direct RX"
    );
    assert_eq!(
        flows.owner(local_ep, client_ep),
        Some(0),
        "SharedFlows must still route flow to w0 after direct RX cookie supersede"
    );
    let s0 = w0
        .network
        .accept(l0)
        .expect("direct RX cookie supersede must accept Established child");
    assert_eq!(read_all(&mut w0.network, s0), b"direct-rx-supersede");

    // Step 6: Deliver subsequent data, ACK, and FIN packets through w1 (normal RSS queue) to prove
    //         w1 still forwards every packet cleanly to w0 with ZERO RSTs!
    let mut resets = 0usize;
    let route_via_w1 = |w1: &mut Station, w0: &mut Station, peer: &mut Station, now: &mut u64, resets: &mut usize| {
        *now += MS;
        peer.drive(*now);
        for f in peer.sent() {
            // Send every client packet into RSS owner w1 (which must honor the redirect to w0!).
            w1.incoming.push(f);
        }
        w1.drive(*now);
        w0.drive(*now);
        for f in w0.sent().into_iter().chain(w1.sent()) {
            if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 && tcp_flags(&f[14..]) & RST != 0 {
                *resets += 1;
            }
            peer.incoming.push(f);
        }
    };

    write_ok(&mut peer.network, cid, b"post-supersede-data");
    for _ in 0..8 {
        route_via_w1(&mut w1, &mut w0, &mut peer, &mut now, &mut resets);
    }
    assert_eq!(read_all(&mut w0.network, s0), b"post-supersede-data");

    write_ok(&mut w0.network, s0, b"post-supersede-reply");
    for _ in 0..8 {
        route_via_w1(&mut w1, &mut w0, &mut peer, &mut now, &mut resets);
    }
    assert_eq!(read_all(&mut peer.network, cid), b"post-supersede-reply");
    assert_eq!(resets, 0, "subsequent packets via RSS owner must never RST");

    // Clean FIN teardown releases the redirect entry once the new connection finishes.
    peer.network.close(cid).unwrap();
    w0.network.close(s0).unwrap();
    for _ in 0..250 {
        route_via_w1(&mut w1, &mut w0, &mut peer, &mut now, &mut resets);
        drain_events(&mut w0.network);
        drain_events(&mut peer.network);
        if flows.redirected(1) == 0 {
            break;
        }
    }
    assert_eq!(resets, 0);
    assert_eq!(flows.redirected(1), 0, "clean FIN close of superseded connection must release redirect");
}

#[test]
fn shared_flows_mismatched_timestamps_and_wscale_sibling_workers_preserve_options() {
    let port_ip = Ipv4Addr::new(10, 0, 7, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 7, 99);
    let port_mac = [2, 0, 0, 7, 0, 0x10];
    let peer_mac = [2, 0, 0, 7, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let route_to_3 = |flows: &SharedFlows, w: &mut [Station; 3], frame: Vec<u8>| {
        if frame.len() >= 34 && ethertype(&frame) == 0x0800 && frame[14 + 9] == 6 {
            let ip = &frame[14..];
            let (sport, dport) = tcp_ports(ip);
            let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
            let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
            let owner = flows.owner(SocketAddrV4::new(dst, dport), SocketAddrV4::new(src, sport)).unwrap_or(0);
            w[owner].incoming.push(frame);
        } else {
            w[0].incoming.push(frame);
        }
    };

    // --- Subtest 1: w0 (TS=true, SACK=true, ECN=true, rcv_wscale=5) mints cookie ->
    //                w2 (TS=false, SACK=false, ECN=false, rcv_wscale=0) reconstructs! ---
    {
        let flows = SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 3).collect(),
            },
            SharedFlowLimits {
                members: 3,
                inbox_packets: 128,
                packet_bytes: 1500,
                redirected_flows: 16,
                ..Default::default()
            },
        )
        .unwrap();

        let make_worker = |k: usize, mode: ntcp::SynCookies, ts: bool, rcv_max: usize| {
            let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, mode);
            c.tcp.max_connections = 16;
            c.tcp.max_control_packets = 64;
            c.tcp.connection.timestamps = ts;
            c.tcp.connection.sack = ts;
            c.tcp.connection.rack = ts;
            c.tcp.connection.tlp = ts;
            c.tcp.connection.ecn = ts;
            c.tcp.connection.receive_capacity = 32_768.min(rcv_max);
            c.tcp.connection.receive_capacity_max = rcv_max;
            Station::build(PacketLayer::Ethernet, |w| {
                Network::with_shared_flows(c, w, [k as u8 + 71; 32], 0, None, &flows, k)
            })
            .unwrap()
        };
        let mut w = [
            make_worker(0, ntcp::SynCookies::Always, true, 1usize << 20),  // TS=true, ws=5
            make_worker(1, ntcp::SynCookies::Off, false, 32_768),          // RSS owner, cookies Off
            make_worker(2, ntcp::SynCookies::Always, false, 32_768),       // TS=false, ws=0
        ];
        let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
        peer_cfg.tcp.connection.timestamps = true;
        peer_cfg.tcp.connection.sack = true;
        peer_cfg.tcp.connection.rack = true;
        peer_cfg.tcp.connection.ecn = true;
        peer_cfg.tcp.connection.ecn_initiate = true;
        peer_cfg.tcp.connection.receive_capacity = 65_536;
        peer_cfg.tcp.connection.receive_capacity_max = 1usize << 20;
        let mut peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [88; 32], 0)).unwrap();

        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let sport = (47_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();

        let mut now = 0u64;
        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 1);
        let sa_ip = &synacks[0][14..14 + ip_total_len(&synacks[0][14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        assert_eq!(sa.options.window_scale, Some(5));
        assert!(sa.options.timestamps.is_some());

        // Mid-handshake: w2 (TS=false, ws=0) joins AND w1 (SynCookies::Off!) also starts listening,
        // while w0 closes its listener! w1 must still forward the unmatched cookie ACK to w2!
        let l2 = w[2].network.listen(LISTEN_PORT, 16).unwrap();
        let _l1 = w[1].network.listen(LISTEN_PORT, 16).unwrap();
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now);

        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        write_ok(&mut peer.network, cid, b"mismatch-shared-flows-req");
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }

        let mut server_reply_saw_ts = false;
        for _ in 0..10 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST on mismatched sibling handoff");
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        let s2 = w[2]
            .network
            .accept(l2)
            .expect("w2 (TS=false, ws=0) must reconstruct w0's TS+WS cookie cleanly");
        assert_eq!(read_all(&mut w[2].network, s2), b"mismatch-shared-flows-req");

        // Exchange data back from w2 to peer and confirm w2 emits TSopt + zero PAWS/RST drops!
        write_ok(&mut w[2].network, s2, b"mismatch-shared-flows-resp");
        for _ in 0..10 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                        let ip = &f[14..14 + ip_total_len(&f[14..])];
                        let seg = ntcp::wire::parse(
                            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
                            tcp_slice(ip),
                        )
                        .unwrap();
                        if !seg.payload.is_empty() && seg.options.timestamps.is_some() {
                            server_reply_saw_ts = true;
                        }
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        assert!(server_reply_saw_ts, "w2 reply segments must carry negotiated Timestamps option");
        assert_eq!(read_all(&mut peer.network, cid), b"mismatch-shared-flows-resp");
        assert_eq!(peer.network.stack_counters().drops[DropReason::TcpRfc7323Paws], 0);
    }

    // --- Subtest 2: reverse mismatch: w0 (TS=false, ws=0) mints cookie ->
    //                w2 (TS=true, ws=5) reconstructs WITHOUT TSopt or window scaling! ---
    {
        let flows = SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 3).collect(),
            },
            SharedFlowLimits {
                members: 3,
                inbox_packets: 128,
                packet_bytes: 1500,
                redirected_flows: 16,
                ..Default::default()
            },
        )
        .unwrap();

        let make_worker = |k: usize, mode: ntcp::SynCookies, ts: bool, rcv_max: usize| {
            let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, mode);
            c.tcp.max_connections = 16;
            c.tcp.max_control_packets = 64;
            c.tcp.connection.timestamps = ts;
            c.tcp.connection.sack = ts;
            c.tcp.connection.rack = ts;
            c.tcp.connection.tlp = ts;
            c.tcp.connection.ecn = ts;
            c.tcp.connection.receive_capacity = 32_768.min(rcv_max);
            c.tcp.connection.receive_capacity_max = rcv_max;
            Station::build(PacketLayer::Ethernet, |w| {
                Network::with_shared_flows(c, w, [k as u8 + 91; 32], 0, None, &flows, k)
            })
            .unwrap()
        };
        let mut w = [
            make_worker(0, ntcp::SynCookies::Always, false, 32_768),      // TS=false, ws=0
            make_worker(1, ntcp::SynCookies::Off, false, 32_768),         // RSS owner, cookies Off
            make_worker(2, ntcp::SynCookies::Always, true, 1usize << 20), // TS=true, ws=5
        ];
        let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
        peer_cfg.tcp.connection.timestamps = true;
        peer_cfg.tcp.connection.sack = true;
        peer_cfg.tcp.connection.rack = true;
        peer_cfg.tcp.connection.tlp = true;
        peer_cfg.tcp.connection.ecn = true;
        peer_cfg.tcp.connection.ecn_initiate = true;
        peer_cfg.tcp.connection.receive_capacity = 65_536;
        peer_cfg.tcp.connection.receive_capacity_max = 1usize << 20;
        let mut peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [99; 32], 0)).unwrap();

        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let sport = (48_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();

        let mut now = 0u64;
        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 1);
        let sa_ip = &synacks[0][14..14 + ip_total_len(&synacks[0][14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        assert_eq!(sa.options.window_scale, None);
        assert_eq!(sa.options.timestamps, None);

        let l2 = w[2].network.listen(LISTEN_PORT, 16).unwrap();
        let _l1 = w[1].network.listen(LISTEN_PORT, 16).unwrap();
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now);

        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        write_ok(&mut peer.network, cid, b"reverse-mismatch-req");
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            route_to_3(&flows, &mut w, f);
        }

        for _ in 0..10 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        let s2 = w[2]
            .network
            .accept(l2)
            .expect("w2 (TS=true, ws=5) must reconstruct w0's TS=false cookie cleanly");
        assert_eq!(read_all(&mut w[2].network, s2), b"reverse-mismatch-req");

        let mut server_reply_saw_payload = false;
        write_ok(&mut w[2].network, s2, b"reverse-mismatch-resp");
        for _ in 0..10 {
            now += MS;
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    if f.len() >= 34 && ethertype(&f) == 0x0800 && f[14 + 9] == 6 {
                        assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                        let ip = &f[14..14 + ip_total_len(&f[14..])];
                        let seg = ntcp::wire::parse(
                            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
                            tcp_slice(ip),
                        )
                        .unwrap();
                        assert_eq!(
                            seg.options.timestamps, None,
                            "w2 must NOT emit Timestamps when w0's SYN-ACK did not negotiate TSopt"
                        );
                        if !seg.payload.is_empty() {
                            server_reply_saw_payload = true;
                        }
                    }
                    peer.incoming.push(f);
                }
            }
            peer.drive(now);
            for f in peer.sent() {
                route_to_3(&flows, &mut w, f);
            }
        }
        assert!(server_reply_saw_payload);
        assert_eq!(read_all(&mut peer.network, cid), b"reverse-mismatch-resp");
        assert_eq!(peer.network.stack_counters().drops[DropReason::TcpRfc7323Paws], 0);
        assert_eq!(peer.network.stack_counters().drops[DropReason::TcpMissingTimestamp], 0);
    }
}

#[test]
fn shared_flows_pending_cookie_handoff_prevents_duplicate_accept_on_listener_startup() {
    let port_ip = Ipv4Addr::new(10, 0, 8, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 8, 99);
    let port_mac = [2, 0, 0, 8, 0, 0x10];
    let peer_mac = [2, 0, 0, 8, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let make_2worker = || {
        let flows = SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 2).collect(),
            },
            SharedFlowLimits {
                members: 2,
                inbox_packets: 64,
                packet_bytes: 1500,
                redirected_flows: 8,
                ..Default::default()
            },
        )
        .unwrap();
        let make_member = |k: usize| {
            let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
            c.tcp.max_connections = 16;
            c.tcp.max_control_packets = 64;
            c.tcp.connection.time_wait_us = 100 * MS;
            Station::build(PacketLayer::Ethernet, |w| {
                Network::with_shared_flows(c, w, [k as u8 + 101; 32], 0, None, &flows, k)
            })
            .unwrap()
        };
        let w0 = make_member(0);
        let w1 = make_member(1);
        let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
        peer_cfg.tcp.connection.time_wait_us = 100 * MS;
        let peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [109; 32], 0)).unwrap();
        (flows, w0, w1, peer)
    };

    // --- Subcase A: exact 4-step race ---
    // 1. RSS owner (w1) forwards pure 3rd-leg cookie ACK to w0.
    // 2. Before w0 drains its inbox, w1 starts listening on LISTEN_PORT.
    // 3. Client's first data segment (same seq/ack as pure 3rd-leg ACK!) arrives at w1.
    // 4. w0 drains its inbox -> ONLY w0 must accept the connection and receive all data!
    {
        let (flows, mut w0, mut w1, mut peer) = make_2worker();
        let l0 = w0.network.listen(LISTEN_PORT, 16).unwrap();
        let sport = (50_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();
        let client_ep = SocketAddrV4::new(peer_ip, sport);

        let mut now = 0u64;
        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w1.incoming.push(f);
        }
        now += MS;
        w1.drive(now);
        w0.drive(now);
        let synacks = w0.sent();
        assert_eq!(synacks.len(), 1);
        assert_eq!(flows.redirected(1), 0);

        // Client receives cookie SYN-ACK and emits PURE 3rd-leg cookie ACK (seq = ISN+1, len = 0).
        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        let pure_ack = peer.sent();
        assert_eq!(pure_ack.len(), 1);
        assert_eq!(peer.network.connection_info(cid).unwrap().state, State::Established);

        // Step 1: RSS owner w1 forwards pure cookie ACK to w0 (w0 does NOT drive yet!).
        for f in pure_ack {
            w1.incoming.push(f);
        }
        now += MS;
        w1.drive(now);
        assert!(w1.sent().is_empty());

        // Step 2: Before w0 drains its inbox, RSS owner w1 starts listening on LISTEN_PORT!
        let l1 = w1.network.listen(LISTEN_PORT, 16).unwrap();

        // Step 3: Client sends first data segment (same seq = ISN+1, ack = cookie+1!) to w1!
        write_ok(&mut peer.network, cid, b"first-data-no-dup");
        now += MS;
        peer.drive(now);
        let data_seg = peer.sent();
        assert_eq!(data_seg.len(), 1);
        for f in data_seg {
            w1.incoming.push(f);
        }
        now += MS;
        w1.drive(now);
        assert!(w1.sent().is_empty(), "w1 must forward data segment to pending target w0 without RST");
        assert!(
            matches!(w1.network.accept(l1), Err(Error::WouldBlock(BlockReason::Accept))),
            "RSS owner w1 must NOT open a duplicate connection while w0's cookie handoff is pending"
        );

        // Step 4: w0 drains its inbox (pure cookie ACK + forwarded first data segment).
        now += MS;
        w0.drive(now);
        for f in w0.sent() {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST on w0");
            peer.incoming.push(f);
        }

        // ONLY w0 accepted the 4-tuple, and w0 received the first data segment intact!
        assert!(
            matches!(w1.network.accept(l1), Err(Error::WouldBlock(BlockReason::Accept))),
            "w1 must still have zero accepted connections for this 4-tuple"
        );
        let s0 = w0
            .network
            .accept(l0)
            .expect("w0 must be the sole worker accepting the handed-off cookie connection");
        assert_eq!(read_all(&mut w0.network, s0), b"first-data-no-dup");
        assert_eq!(flows.redirected(1), 1);
        assert_eq!(flows.owner(local_ep, client_ep), Some(0));

        // Verify subsequent bidirectional traffic through RSS owner w1 -> w0 flows cleanly.
        write_ok(&mut peer.network, cid, b"-more-client-data");
        write_ok(&mut w0.network, s0, b"reply-from-sole-owner-w0");
        for _ in 0..8 {
            now += MS;
            peer.drive(now);
            for f in peer.sent() {
                w1.incoming.push(f);
            }
            w1.drive(now);
            w0.drive(now);
            for f in w0.sent().into_iter().chain(w1.sent()) {
                assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST during data exchange");
                peer.incoming.push(f);
            }
        }
        assert_eq!(read_all(&mut w0.network, s0), b"-more-client-data");
        assert_eq!(read_all(&mut peer.network, cid), b"reply-from-sole-owner-w0");

        // Clean FIN close releases redirect cleanly.
        peer.network.close(cid).unwrap();
        w0.network.close(s0).unwrap();
        for _ in 0..250 {
            now += MS;
            peer.drive(now);
            for f in peer.sent() {
                w1.incoming.push(f);
            }
            w1.drive(now);
            w0.drive(now);
            for f in w0.sent().into_iter().chain(w1.sent()) {
                assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                peer.incoming.push(f);
            }
            drain_events(&mut w0.network);
            drain_events(&mut peer.network);
            if flows.redirected(1) == 0 {
                break;
            }
        }
        assert_eq!(flows.redirected(1), 0);
    }

    // --- Subcase B: invalid forwarded cookie ACK cleanly releases pending claim ---
    {
        let (flows, mut w0, mut w1, mut peer) = make_2worker();
        let l0 = w0.network.listen(LISTEN_PORT, 16).unwrap();
        let sport = (50_500..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();
        let client_ep = SocketAddrV4::new(peer_ip, sport);

        let mut now = MS;
        let bogus_ack = build_eth_ipv4_tcp(
            peer_mac,
            port_mac,
            client_ep,
            local_ep,
            123_456,
            999_999,
            ACK,
            65535,
            ntcp::wire::Options::default(),
            &[],
        );
        w1.incoming.push(bogus_ack);
        w1.drive(now); // forwards bogus ACK to w0, claiming pending entry

        // w1 starts listening, then w0 rejects the bogus ACK and MUST release the pending claim!
        let l1 = w1.network.listen(LISTEN_PORT, 16).unwrap();
        now += MS;
        w0.drive(now);
        let rsts = w0.sent();
        assert_eq!(rsts.len(), 1);
        assert_ne!(tcp_flags(&rsts[0][14..]) & RST, 0);
        assert_eq!(flows.owner(local_ep, client_ep), Some(1), "failed cookie ACK must release pending claim");
        assert_eq!(flows.redirected(1), 0);

        // Now a real client on the SAME 4-tuple establishes locally on w1 with zero redirect!
        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        for _ in 0..10 {
            now += MS;
            peer.drive(now);
            for f in peer.sent() {
                w1.incoming.push(f);
            }
            w1.drive(now);
            w0.drive(now);
            for f in w1.sent().into_iter().chain(w0.sent()) {
                assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                peer.incoming.push(f);
            }
        }
        let s1 = w1.network.accept(l1).expect("after pending release, w1 accepts locally");
        assert!(matches!(w0.network.accept(l0), Err(Error::WouldBlock(BlockReason::Accept))));
        assert_eq!(flows.redirected(1), 0);
        write_ok(&mut peer.network, cid, b"local-after-cleanup");
        for _ in 0..6 {
            now += MS;
            peer.drive(now);
            for f in peer.sent() {
                w1.incoming.push(f);
            }
            w1.drive(now);
            for f in w1.sent() {
                peer.incoming.push(f);
            }
        }
        assert_eq!(read_all(&mut w1.network, s1), b"local-after-cleanup");
    }
}

#[test]
fn shared_flows_forwarded_cookie_ack_retargets_on_listener_close_without_rst() {
    let port_ip = Ipv4Addr::new(10, 0, 9, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 9, 99);
    let port_mac = [2, 0, 0, 9, 0, 0x10];
    let peer_mac = [2, 0, 0, 9, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let make_3worker = || {
        let flows = SharedFlows::new(
            FlowOwnership::Hash {
                key: DEFAULT_FLOW_KEY.to_vec(),
                table: (0..16).map(|i| i % 3).collect(),
            },
            SharedFlowLimits {
                members: 3,
                inbox_packets: 128,
                packet_bytes: 1500,
                redirected_flows: 16,
                ..Default::default()
            },
        )
        .unwrap();
        let make_member = |k: usize| {
            let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
            c.tcp.max_connections = 16;
            c.tcp.max_control_packets = 64;
            c.tcp.connection.time_wait_us = 100 * MS;
            Station::build(PacketLayer::Ethernet, |w| {
                Network::with_shared_flows(c, w, [k as u8 + 111; 32], 0, None, &flows, k)
            })
            .unwrap()
        };
        let w = [make_member(0), make_member(1), make_member(2)];
        let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
        peer_cfg.tcp.connection.time_wait_us = 100 * MS;
        let peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [119; 32], 0)).unwrap();
        (flows, w, peer)
    };

    // Helper: find a client port hashing to RSS owner w1 whose cookie target selects w0 when both w0 and w2 listen.
    let find_port_for_w0 = |flows: &SharedFlows, w: &mut [Station; 3], start_port: u16, now: &mut u64| -> u16 {
        for p in start_port.. {
            let client_ep = SocketAddrV4::new(peer_ip, p);
            if flows.owner(local_ep, client_ep) != Some(1) {
                continue;
            }
            let probe_syn = build_eth_ipv4_tcp(
                peer_mac,
                port_mac,
                client_ep,
                local_ep,
                1000,
                0,
                SYN,
                65535,
                ntcp::wire::Options { mss: Some(1460), ..Default::default() },
                &[],
            );
            *now += MS;
            w[1].incoming.push(probe_syn);
            w[1].drive(*now);
            w[0].drive(*now);
            w[2].drive(*now);
            let s0 = w[0].sent();
            let _ = w[2].sent();
            if !s0.is_empty() {
                return p;
            }
        }
        unreachable!()
    };

    // --- Subcase A: w0 closes listener before draining forwarded cookie ACK + data; sibling w2 accepts with 0 RSTs ---
    {
        let (flows, mut w, mut peer) = make_3worker();
        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let l2 = w[2].network.listen(LISTEN_PORT, 16).unwrap();
        let mut now = 0u64;
        let sport = find_port_for_w0(&flows, &mut w, 51_000, &mut now);
        let client_ep = SocketAddrV4::new(peer_ip, sport);

        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w[1].incoming.push(f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        let synacks = w[0].sent();
        assert_eq!(synacks.len(), 1, "w0 emits stateless cookie SYN-ACK");

        // Peer receives SYN-ACK, emits pure 3rd-leg cookie ACK, then queues follow-up data segment.
        for f in synacks {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        let ack3 = peer.sent();
        assert_eq!(ack3.len(), 1);
        write_ok(&mut peer.network, cid, b"survive-listener-close");
        now += MS;
        peer.drive(now);
        let data1 = peer.sent();
        assert_eq!(data1.len(), 1);

        // w1 forwards BOTH cookie ACK and follow-up data into w0's inbox BEFORE w0 drives!
        for f in ack3.into_iter().chain(data1) {
            w[1].incoming.push(f);
        }
        now += MS;
        w[1].drive(now);
        assert!(w[1].sent().is_empty());

        // NOW close w0's listener BEFORE w0 drains its inbox (sibling w2 remains active)!
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now); // unregisters l0 before inbox drain -> MUST retarget both packets to w2!
        assert!(
            w[0].sent().is_empty(),
            "closing worker w0 must retarget forwarded cookie ACK to live sibling w2 with ZERO RSTs"
        );

        // Drive w2: drains retargeted cookie ACK + follow-up data -> validates cookie and accepts!
        now += MS;
        w[2].drive(now);
        for f in w[2].sent() {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST from sibling w2");
            peer.incoming.push(f);
        }
        let s2 = w[2]
            .network
            .accept(l2)
            .expect("sibling listener w2 must accept retargeted cookie connection");
        assert_eq!(read_all(&mut w[2].network, s2), b"survive-listener-close");
        assert_eq!(flows.redirected(1), 1);
        assert_eq!(flows.owner(local_ep, client_ep), Some(2));

        // Bidirectional follow-up traffic through RSS owner w1 -> w2 succeeds with zero RSTs.
        write_ok(&mut w[2].network, s2, b"sibling-b-reply");
        write_ok(&mut peer.network, cid, b"-after-retarget");
        for _ in 0..8 {
            now += MS;
            peer.drive(now);
            for f in peer.sent() {
                w[1].incoming.push(f);
            }
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                    peer.incoming.push(f);
                }
            }
        }
        assert_eq!(read_all(&mut peer.network, cid), b"sibling-b-reply");
        assert_eq!(read_all(&mut w[2].network, s2), b"-after-retarget");

        peer.network.close(cid).unwrap();
        w[2].network.close(s2).unwrap();
        for _ in 0..250 {
            now += MS;
            peer.drive(now);
            for f in peer.sent() {
                w[1].incoming.push(f);
            }
            for worker in &mut w {
                worker.drive(now);
                for f in worker.sent() {
                    assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                    peer.incoming.push(f);
                }
            }
            drain_events(&mut w[2].network);
            drain_events(&mut peer.network);
            if flows.redirected(1) == 0 {
                break;
            }
        }
        assert_eq!(flows.redirected(1), 0);
    }

    // --- Subcase B: chained close w0 -> w2 -> w1 (RSS owner starts listening) with 0 RSTs ---
    {
        let (flows, mut w, mut peer) = make_3worker();
        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let l2 = w[2].network.listen(LISTEN_PORT, 16).unwrap();
        let mut now = 0u64;
        let sport = find_port_for_w0(&flows, &mut w, 52_000, &mut now);

        let cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w[1].incoming.push(f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        for f in w[0].sent() {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        write_ok(&mut peer.network, cid, b"chained-retarget-ok");
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w[1].incoming.push(f);
        }
        now += MS;
        w[1].drive(now); // forwards to w0

        // Now w1 starts listening, w0 closes -> retargets to w2, then w2 closes -> retargets to w1!
        let l1 = w[1].network.listen(LISTEN_PORT, 16).unwrap();
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now);
        assert!(w[0].sent().is_empty());

        w[2].network.close_listener(l2).unwrap();
        now += MS;
        w[2].drive(now);
        assert!(w[2].sent().is_empty());

        now += MS;
        w[1].drive(now);
        for f in w[1].sent() {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0);
            peer.incoming.push(f);
        }
        let s1 = w[1]
            .network
            .accept(l1)
            .expect("chained retarget back to newly listening RSS owner w1 must succeed");
        assert_eq!(read_all(&mut w[1].network, s1), b"chained-retarget-ok");
        assert_eq!(flows.redirected(1), 0, "accepted locally on RSS owner needs zero redirect");
    }

    // --- Subcase C: sole listener closes before inbox drain -> falls back to RST and releases pending ---
    {
        let (flows, mut w, mut peer) = make_3worker();
        let l0 = w[0].network.listen(LISTEN_PORT, 16).unwrap();
        let sport = (53_000..)
            .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
            .unwrap();
        let client_ep = SocketAddrV4::new(peer_ip, sport);

        let mut now = 0u64;
        let _cid = peer.network.connect_from(SocketAddr::V4(local_ep), Some(sport)).unwrap();
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w[1].incoming.push(f);
        }
        now += MS;
        w[1].drive(now);
        w[0].drive(now);
        for f in w[0].sent() {
            peer.incoming.push(f);
        }
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w[1].incoming.push(f);
        }
        now += MS;
        w[1].drive(now); // forwarded to w0

        // Close sole listener on port -> no active listener remains -> w0 emits RST and clears pending!
        w[0].network.close_listener(l0).unwrap();
        now += MS;
        w[0].drive(now);
        let rsts = w[0].sent();
        assert_eq!(rsts.len(), 1, "when no listener remains on port, unlistening worker must emit RST");
        assert_ne!(tcp_flags(&rsts[0][14..]) & RST, 0);
        assert_eq!(flows.owner(local_ep, client_ep), Some(1), "pending entry released when no listener remains");
        assert_eq!(flows.redirected(1), 0);
    }
}

#[test]
fn retained_cookie_supersede_remaps_queued_rst_and_data_to_replacement_generation() {
    let run_case = |client_port: u16, follow_up_rst_flags: Option<u8>, replay_rx_budget: usize| {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
        let srv_ctrl = srv_wire.ctrl();
        let mut srv = Network::new(
            fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Overflow),
            srv_wire,
            [121; 32],
            0,
        )
        .unwrap();
        // backlog = 0 -> 1 stateful SYN-RCVD fills the SYN queue, causing overflow cookies.
        let listener = srv.listen(LISTEN_PORT, 0).unwrap();

        let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);
        let filler_src = SocketAddrV4::new(CLIENT_IP, client_port - 1);
        let client_src = SocketAddrV4::new(CLIENT_IP, client_port);
        let client_isn = 400_000u32;
        let mut now = 0u64;

        // Step 1: Fill server's SYN queue with a half-open filler SYN.
        let filler_syn = build_eth_ipv4_tcp(
            MAC_A,
            MAC_B,
            filler_src,
            dst,
            10_000,
            0,
            SYN,
            65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() },
            &[],
        );
        to_server.push(filler_syn);
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        assert_eq!(to_client.drain().len(), 1, "filler stateful SYN-ACK");

        // Step 2: Client sends SYN1 -> overflows SYN queue -> stateless cookie SYN-ACK1!
        let syn1 = build_eth_ipv4_tcp(
            MAC_A,
            MAC_B,
            client_src,
            dst,
            client_isn,
            0,
            SYN,
            65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() },
            &[],
        );
        to_server.push(syn1.clone());
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let synack1_frame = to_client.pop().expect("overflow stateless cookie SYN-ACK1");
        let sa1_ip = &synack1_frame[14..14 + ip_total_len(&synack1_frame[14..])];
        let sa1 = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
            tcp_slice(sa1_ip),
        )
        .unwrap();
        let cookie_ack_num = sa1.header.sequence.wrapping_add(1);

        // Step 3: Reset filler SYN so SYN queue drains.
        let filler_rst = build_eth_ipv4_tcp(
            MAC_A,
            MAC_B,
            filler_src,
            dst,
            10_001,
            0,
            RST,
            0,
            ntcp::wire::Options::default(),
            &[],
        );
        to_server.push(filler_rst);
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let _ = to_client.drain();

        // Step 4: Block server TX and deliver retried SYN1 -> stateful SYN_RCVD (`old` generation)
        //         with an active output reservation on its blocked stateful SYN-ACK2!
        srv_ctrl.set_blocked(true);
        to_server.push(syn1);
        now += MS;
        let rep = srv.drive(now, BUDGET).unwrap();
        assert!(rep.tx_blocked, "retried stateful SYN-ACK must encounter TX blockage");
        assert!(to_client.is_empty());

        // Step 5: While `old` is output-reserved, deliver cookie ACK + follow-up (RST or DATA)!
        //         Both packets are retained against `old`'s ConnectionId.
        let cookie_ack = build_eth_ipv4_tcp(
            MAC_A,
            MAC_B,
            client_src,
            dst,
            client_isn + 1,
            cookie_ack_num,
            ACK,
            65535,
            ntcp::wire::Options::default(),
            &[],
        );
        let follow_up = match follow_up_rst_flags {
            Some(rst_flags) => build_eth_ipv4_tcp(
                MAC_A,
                MAC_B,
                client_src,
                dst,
                client_isn + 1,
                if rst_flags & ACK != 0 { cookie_ack_num } else { 0 },
                rst_flags,
                0,
                ntcp::wire::Options::default(),
                &[],
            ),
            None => build_eth_ipv4_tcp(
                MAC_A,
                MAC_B,
                client_src,
                dst,
                client_isn + 1,
                cookie_ack_num,
                ACK | PSH,
                65535,
                ntcp::wire::Options::default(),
                b"retained-after-supersede",
            ),
        };
        to_server.push(cookie_ack);
        to_server.push(follow_up);
        now += MS;
        let rep_retain = srv.drive(now, BUDGET).unwrap();
        assert!(rep_retain.tx_blocked);
        assert!(matches!(srv.accept(listener), Err(Error::WouldBlock(BlockReason::Accept))));

        // Step 6: Unblock server TX and drive with the configured receive replay budget!
        srv_ctrl.set_blocked(false);
        let replay_budget = WorkBudget::new(replay_rx_budget, 32, 32, 32);
        for _ in 0..4 {
            now += MS;
            srv.drive(now, replay_budget).unwrap();
        }
        assert_eq!(
            srv.stack_counters().drops[DropReason::NoSocket],
            0,
            "retained follow-up packet must be remapped to replacement generation, never dropped as NoSocket"
        );

        let sid = srv.accept(listener).expect("superseded child in accept queue");
        let info = srv.connection_info(sid).unwrap();
        if let Some(rst_flags) = follow_up_rst_flags {
            assert_eq!(
                info.state,
                State::Closed,
                "retained RST (flags={rst_flags:#x}) must reset superseded connection instead of exposing Established"
            );
            assert_eq!(info.reason, Some(CloseReason::Reset));
        } else {
            assert_eq!(info.state, State::Established);
            assert_eq!(read_all(&mut srv, sid), b"retained-after-supersede");
        }
    };

    // Subcase A: Retained cookie ACK + RST|ACK and bare RST replayed in one drive.
    run_case(54_002, Some(RST | ACK), 32);
    run_case(54_004, Some(RST), 32);
    // Subcase B: Replay split across two drives (receive budget = 1) -> in-place remap persists across drives!
    run_case(54_006, Some(RST | ACK), 1);
    // Subcase C: Retained cookie ACK + follow-up data segment -> data delivered cleanly to replacement!
    run_case(54_008, None, 32);
    run_case(54_010, None, 1);
}

#[test]
fn shared_flows_redirected_established_and_handoff_supersede_preserve_ownership() {
    let port_ip = Ipv4Addr::new(10, 0, 10, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 10, 99);
    let port_mac = [2, 0, 0, 10, 0, 0x10];
    let peer_mac = [2, 0, 0, 10, 0, 0x99];
    let local_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();
    let make_member = |k: usize| {
        let mut c = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Overflow);
        c.tcp.max_connections = 16;
        c.tcp.max_control_packets = 64;
        c.tcp.connection.time_wait_us = 100 * MS;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(c, w, [k as u8 + 131; 32], 0, None, &flows, k)
        })
        .unwrap()
    };
    let mut w0 = make_member(0);
    let mut w1 = make_member(1);
    let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
    peer_cfg.tcp.connection.time_wait_us = 100 * MS;
    let mut peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [139; 32], 0)).unwrap();

    // Only w0 listens with backlog = 0 (1 SYN-RCVD fills w0's SYN queue).
    let l0 = w0.network.listen(LISTEN_PORT, 0).unwrap();
    let w1_ports: Vec<u16> = (55_000..)
        .filter(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(4)
        .collect();
    let (filler_port, supersede_port, established_port, stale_held_port) =
        (w1_ports[0], w1_ports[1], w1_ports[2], w1_ports[3]);
    let mut now = 0u64;

    // 1) Establish an ordinary redirected connection (`established_port`) first.
    let c_est = peer.network.connect_from(SocketAddr::V4(local_ep), Some(established_port)).unwrap();
    for _ in 0..10 {
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w1.incoming.push(f);
        }
        w1.drive(now);
        w0.drive(now);
        for f in w0.sent().into_iter().chain(w1.sent()) {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0);
            peer.incoming.push(f);
        }
    }
    let s_est = w0.network.accept(l0).unwrap();
    assert_eq!(flows.redirected(1), 1);

    // 2) Fill w0's SYN queue with filler SYN -> mint overflow cookie for `supersede_port`.
    let filler_syn = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        SocketAddrV4::new(peer_ip, filler_port),
        local_ep,
        10_000,
        0,
        SYN,
        65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() },
        &[],
    );
    now += MS;
    w1.incoming.push(filler_syn);
    w1.drive(now);
    w0.drive(now);
    let _ = w0.sent();
    assert_eq!(flows.redirected(1), 2);

    // While filler SYN is sitting in State::SynReceived on w0, blast established redirected traffic
    // across BOTH handoff (`w1 -> w0`, `held == true`) AND direct RX (`w0.incoming`, `held == true`)!
    for round in 0..4 {
        let req = format!("est-round-{round}");
        write_ok(&mut peer.network, c_est, req.as_bytes());
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            if round % 2 == 0 {
                w1.incoming.push(f); // handoff path
            } else {
                w0.incoming.push(f); // direct RX path
            }
        }
        for _ in 0..4 {
            now += MS;
            w1.drive(now);
            w0.drive(now);
            for f in w0.sent().into_iter().chain(w1.sent()) {
                assert_eq!(tcp_flags(&f[14..]) & RST, 0);
                peer.incoming.push(f);
            }
            peer.drive(now);
            for f in peer.sent() {
                w1.incoming.push(f);
            }
        }
        assert_eq!(read_all(&mut w0.network, s_est), req.as_bytes());
    }

    // 3) Mint overflow cookie SYN-ACK1 for `supersede_port`, drain filler, retry SYN1 -> stateful SYN_RCVD,
    //    then deliver cookie ACK via `w1 -> w0` HANDOFF (`held == true`!) -> verify supersede transfers redirect!
    let c_sup = peer.network.connect_from(SocketAddr::V4(local_ep), Some(supersede_port)).unwrap();
    now += MS;
    peer.drive(now);
    let syn1 = peer.sent();
    assert_eq!(syn1.len(), 1);
    let syn1_copy = syn1[0].clone();
    w1.incoming.push(syn1[0].clone());
    now += MS;
    w1.drive(now);
    w0.drive(now);
    let synack1 = w0.sent();
    assert_eq!(synack1.len(), 1);

    // Also mint an overflow cookie for `stale_held_port` while SYN queue is still full!
    let c_stale = peer.network.connect_from(SocketAddr::V4(local_ep), Some(stale_held_port)).unwrap();
    now += MS;
    peer.drive(now);
    let stale_syn = peer.sent();
    assert_eq!(stale_syn.len(), 1);
    let stale_syn_copy = stale_syn[0].clone();
    w1.incoming.push(stale_syn[0].clone());
    now += MS;
    w1.drive(now);
    w0.drive(now);
    let stale_synack = w0.sent();
    assert_eq!(stale_synack.len(), 1);

    // Drain filler SYN via RST.
    let filler_rst = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        SocketAddrV4::new(peer_ip, filler_port),
        local_ep,
        10_001,
        0,
        RST,
        0,
        ntcp::wire::Options::default(),
        &[],
    );
    w1.incoming.push(filler_rst);
    for _ in 0..3 {
        now += MS;
        w1.drive(now);
        w0.drive(now);
        let _ = w0.sent();
    }
    assert_eq!(flows.redirected(1), 1, "only c_est holds a redirect now");

    // Retried SYN1 for `supersede_port` creates stateful SYN_RCVD on w0 (holding redirect!).
    w1.incoming.push(syn1_copy);
    now += MS;
    w1.drive(now);
    w0.drive(now);
    let _ = w0.sent();
    assert_eq!(flows.redirected(1), 2);

    // Deliver cookie SYN-ACK1 to peer -> peer emits cookie ACK + payload -> route via w1 HANDOFF (`held == true`)!
    for f in synack1 {
        peer.incoming.push(f);
    }
    now += MS;
    peer.drive(now);
    write_ok(&mut peer.network, c_sup, b"handoff-supersede-data");
    now += MS;
    peer.drive(now);
    for f in peer.sent() {
        w1.incoming.push(f);
    }
    for _ in 0..6 {
        now += MS;
        w1.drive(now);
        w0.drive(now);
        for f in w0.sent().into_iter().chain(w1.sent()) {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0, "unexpected RST during handoff supersede");
            peer.incoming.push(f);
        }
        peer.drive(now);
        for f in peer.sent() {
            w1.incoming.push(f);
        }
    }
    let s_sup = w0.network.accept(l0).expect("handoff supersede must accept Established child");
    assert_eq!(read_all(&mut w0.network, s_sup), b"handoff-supersede-data");
    assert_eq!(flows.redirected(1), 2, "redirect ownership must survive handoff supersede reclaim");
    assert_eq!(flows.owner(local_ep, SocketAddrV4::new(peer_ip, supersede_port)), Some(0));

    // 4) Stale `handoff.held == true` cookie ACK queued behind a dropped stateful SYN:
    //    Fill w0's SYN queue? No: instead test `w1` queuing BOTH `stale_syn_copy` (Redirect::To -> held=true)
    //    AND `stale_cookie_ack` (held=true) BEFORE `w0` drives, while w0's accept queue is NOT full
    //    and a filler SYN fills w0's SYN queue FIRST -> `stale_syn_copy` hits overflow cookie (`None -> None`
    //    so `take_syn` releases `held`!), and right behind it `stale_cookie_ack` (`held=true`) opens a
    //    fresh cookie connection and MUST re-claim its redirect via `on_cookie_open_cold`!
    for f in stale_synack {
        peer.incoming.push(f);
    }
    now += MS;
    peer.drive(now);
    write_ok(&mut peer.network, c_stale, b"stale-held-reclaim-ok");
    now += MS;
    peer.drive(now);
    let stale_ack_frames = peer.sent();
    assert!(!stale_ack_frames.is_empty());

    // Push filler SYN + stale_syn + stale_cookie_ack into w1 BEFORE w0 drives!
    // w1 hasn't seen SYN-queue full yet (w0 hasn't driven filler SYN yet!), so w1 uses Redirect::To (`held=true`)
    // for BOTH filler SYN and stale_syn, and forwards stale_cookie_ack with `held=true`!
    let filler2_syn = build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        SocketAddrV4::new(peer_ip, filler_port),
        local_ep,
        20_000,
        0,
        SYN,
        65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() },
        &[],
    );
    w1.incoming.push(filler2_syn);
    w1.incoming.push(stale_syn_copy);
    for f in stale_ack_frames {
        w1.incoming.push(f);
    }
    now += MS;
    w1.drive(now); // queues [filler2_syn(held), stale_syn(held), stale_ack(held)] into w0's inbox!
    // filler2_syn fills SYN queue -> stale_syn overflows & releases held -> stale_ack(held=true)
    // bounces to RSS owner w1 to verify w1 did not open the 4-tuple locally, then returns to w0
    // as a pending-cookie handoff and claims redirect ownership cleanly.
    for _ in 0..2 {
        now += MS;
        w0.drive(now);
        for f in w0.sent() {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0, "stale held cookie ACK must re-claim cleanly without RST");
            peer.incoming.push(f);
        }
        now += MS;
        w1.drive(now);
        for f in w1.sent() {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0, "stale held cookie ACK arbitration must not emit RST");
            peer.incoming.push(f);
        }
    }
    let s_stale = w0.network.accept(l0).expect("stale held cookie ACK must succeed");
    assert_eq!(read_all(&mut w0.network, s_stale), b"stale-held-reclaim-ok");
    assert_eq!(
        flows.owner(local_ep, SocketAddrV4::new(peer_ip, stale_held_port)),
        Some(0),
        "stale held cookie ACK behind dropped SYN must re-claim redirect ownership on w0"
    );
    // Verify subsequent data from c_stale through w1 still reaches w0 with zero RSTs!
    write_ok(&mut peer.network, c_stale, b"-post-reclaim");
    for _ in 0..6 {
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w1.incoming.push(f);
        }
        w1.drive(now);
        w0.drive(now);
        for f in w0.sent().into_iter().chain(w1.sent()) {
            assert_eq!(tcp_flags(&f[14..]) & RST, 0);
            peer.incoming.push(f);
        }
    }
    assert_eq!(read_all(&mut w0.network, s_stale), b"-post-reclaim");
}

/// Ethernet wire allowing selective TX blocking by destination TCP port (or globally),
/// used to keep one connection's output reservation blocked while sibling connections advance.
struct PortBlockingEthWire {
    incoming: Queue,
    outgoing: Queue,
    block_all: Arc<std::sync::atomic::AtomicBool>,
    blocked_dst_port: Arc<std::sync::atomic::AtomicU16>,
}

impl PortBlockingEthWire {
    fn new(
        incoming: Queue,
        outgoing: Queue,
    ) -> (Self, Arc<std::sync::atomic::AtomicBool>, Arc<std::sync::atomic::AtomicU16>) {
        let block_all = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blocked_dst_port = Arc::new(std::sync::atomic::AtomicU16::new(0));
        (
            Self {
                incoming,
                outgoing,
                block_all: block_all.clone(),
                blocked_dst_port: blocked_dst_port.clone(),
            },
            block_all,
            blocked_dst_port,
        )
    }
}

impl PacketIo for PortBlockingEthWire {
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn max_packet_len(&self) -> Option<usize> { Some(1514) }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(p) = self.incoming.pop() else { return Ok(None) };
        out[..p.len()].copy_from_slice(&p);
        Ok(Some(p.len()))
    }
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.block_all.load(Ordering::Relaxed) {
            return Ok(TxOutcome::WouldBlock);
        }
        let port = self.blocked_dst_port.load(Ordering::Relaxed);
        if port != 0 && packet.len() >= 14 + 20 + 4 && packet[12..14] == [0x08, 0x00] && packet[14 + 9] == 6 {
            let ihl = usize::from(packet[14] & 0x0f) * 4;
            if packet.len() >= 14 + ihl + 4 {
                let dst_port = u16::from_be_bytes([packet[14 + ihl + 2], packet[14 + ihl + 3]]);
                if dst_port == port {
                    return Ok(TxOutcome::WouldBlock);
                }
            }
        }
        self.outgoing.push(packet.to_vec());
        Ok(TxOutcome::Submitted)
    }
}

#[test]
fn retained_queue_partial_budget_does_not_starve_ready_sibling_connection() {
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, block_all, blocked_dst_port) = PortBlockingEthWire::new(to_server.clone(), to_client.clone());
    let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

    let mut srv = Network::new(
        fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Off),
        srv_io,
        [141; 32],
        0,
    )
    .unwrap();
    let mut cli = Network::new(
        fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off),
        cli_io,
        [142; 32],
        0,
    )
    .unwrap();
    let listener = srv.listen(LISTEN_PORT, 8).unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
    let mut now = 0u64;

    // Establish two ordinary connections A and B (SynCookies::Off).
    let ca = cli.connect(srv_addr).unwrap();
    let cb = cli.connect(srv_addr).unwrap();
    for _ in 0..12 {
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        srv.drive(now, BUDGET).unwrap();
    }
    let sa = srv.accept(listener).unwrap();
    let sb = srv.accept(listener).unwrap();
    let (sa, sb, ca, cb) = if srv.connection_info(sa).unwrap().peer == cli.connection_info(ca).unwrap().local {
        (sa, sb, ca, cb)
    } else {
        (sb, sa, ca, cb)
    };
    let port_a = cli.connection_info(ca).unwrap().local.port();

    // Block TX globally so both A and B acquire output reservations on the server.
    block_all.store(true, Ordering::Relaxed);
    write_ok(&mut srv, sa, b"srv-to-a");
    write_ok(&mut srv, sb, b"srv-to-b");
    now += MS;
    let rep = srv.drive(now, BUDGET).unwrap();
    assert!(rep.tx_blocked);

    // While both A and B are output-reserved, queue incoming data [A, B] into `self.retained`.
    write_ok(&mut cli, ca, b"data-for-a");
    now += MS;
    cli.drive(now, BUDGET).unwrap();
    write_ok(&mut cli, cb, b"data-for-b");
    now += MS;
    cli.drive(now, BUDGET).unwrap();
    now += MS;
    srv.drive(now, BUDGET).unwrap();
    assert!(read_all(&mut srv, sa).is_empty() && read_all(&mut srv, sb).is_empty());

    // Keep ONLY A TX-blocked; let B's output reservation drain (`receive = 0` so retained stays `[A, B]`).
    blocked_dst_port.store(port_a, Ordering::Relaxed);
    block_all.store(false, Ordering::Relaxed);
    now += MS;
    srv.drive(now, WorkBudget::new(0, 8, 8, 8)).unwrap();

    // Drive repeatedly with WorkBudget.receive = 1: B MUST advance past blocked A without starvation!
    for _ in 0..4 {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 1, 1, 1)).unwrap();
    }
    assert_eq!(
        read_all(&mut srv, sb),
        b"data-for-b",
        "ready connection B must not starve behind TX-blocked A at WorkBudget.receive = 1"
    );
    assert!(read_all(&mut srv, sa).is_empty(), "A is still TX-blocked so its packet stays retained");

    // Unblock A -> A's TX drains and its retained packet is delivered cleanly.
    blocked_dst_port.store(0, Ordering::Relaxed);
    for _ in 0..4 {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 8, 8, 8)).unwrap();
    }
    assert_eq!(read_all(&mut srv, sa), b"data-for-a");
}

#[test]
fn retained_queue_preserves_per_connection_fifo_under_partial_budget_and_cookie_supersede() {
    // Subcase 1: Established [A1 (data), B (data), A2 (RST)] under SynCookies::Off, receive budget = 1.
    // A is blocked on drive 1 -> [A1, A2] defer together behind B -> [B, A1, A2].
    // After A unblocks, B advances first, then A1 is strictly delivered BEFORE A2 (RST).
    {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let (srv_io, block_all, blocked_dst_port) = PortBlockingEthWire::new(to_server.clone(), to_client.clone());
        let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

        let mut srv = Network::new(
            fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Off),
            srv_io,
            [143; 32],
            0,
        )
        .unwrap();
        let mut cli = Network::new(
            fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off),
            cli_io,
            [144; 32],
            0,
        )
        .unwrap();
        let listener = srv.listen(LISTEN_PORT, 8).unwrap();
        let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
        let mut now = 0u64;

        let ca = cli.connect(srv_addr).unwrap();
        let cb = cli.connect(srv_addr).unwrap();
        for _ in 0..12 {
            now += MS;
            cli.drive(now, BUDGET).unwrap();
            srv.drive(now, BUDGET).unwrap();
        }
        let sa = srv.accept(listener).unwrap();
        let sb = srv.accept(listener).unwrap();
        let (sa, sb) = if srv.connection_info(sa).unwrap().peer == cli.connection_info(ca).unwrap().local {
            (sa, sb)
        } else {
            (sb, sa)
        };
        let port_a = cli.connection_info(ca).unwrap().local.port();

        // Reserve output on both A and B.
        block_all.store(true, Ordering::Relaxed);
        write_ok(&mut srv, sa, b"hold-a");
        write_ok(&mut srv, sb, b"hold-b");
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Build [A1 (data), B (data), A2 (RST)] in exact arrival order.
        write_ok(&mut cli, ca, b"a1-before-rst");
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        let a1_pkt = to_server.pop().expect("A1 data packet");
        let a1_ip = &a1_pkt[14..14 + ip_total_len(&a1_pkt[14..])];
        let a1_seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(CLIENT_IP), destination: IpAddr::V4(SERVER_IP) },
            tcp_slice(a1_ip),
        )
        .unwrap();

        write_ok(&mut cli, cb, b"b-ready-data");
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        let b_pkt = to_server.pop().expect("B data packet");

        let a2_rst = build_eth_ipv4_tcp(
            MAC_A,
            MAC_B,
            SocketAddrV4::new(CLIENT_IP, port_a),
            SocketAddrV4::new(SERVER_IP, LISTEN_PORT),
            a1_seg.header.sequence.wrapping_add(b"a1-before-rst".len() as u32),
            a1_seg.header.acknowledgment,
            RST | ACK,
            0,
            ntcp::wire::Options::default(),
            &[],
        );

        // Retain [A1, B, A2] while both A and B are output-reserved.
        to_server.push(a1_pkt);
        to_server.push(b_pkt);
        to_server.push(a2_rst);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Unblock B only and drain B's TX without replaying retained packets (`receive = 0`).
        blocked_dst_port.store(port_a, Ordering::Relaxed);
        block_all.store(false, Ordering::Relaxed);
        now += MS;
        srv.drive(now, WorkBudget::new(0, 8, 8, 8)).unwrap();

        // Drive 1 (`receive = 1, transmit = 0`): A1 is blocked -> defers [A1, A2] together behind B -> [B, A1, A2].
        now += MS;
        srv.drive(now, WorkBudget::new(1, 0, 8, 8)).unwrap();
        assert!(read_all(&mut srv, sb).is_empty());

        // Unblock A and flush A's TX (`receive = 0`). Now retained MUST be [B, A1, A2].
        blocked_dst_port.store(0, Ordering::Relaxed);
        now += MS;
        srv.drive(now, WorkBudget::new(0, 8, 8, 8)).unwrap();

        // Drive 2 (`receive = 1`): delivers B!
        now += MS;
        srv.drive(now, WorkBudget::new(1, 8, 8, 8)).unwrap();
        assert_eq!(read_all(&mut srv, sb), b"b-ready-data");
        assert!(read_all(&mut srv, sa).is_empty());

        // Drive 3 (`receive = 1`): MUST deliver A1 BEFORE A2 (RST)!
        now += MS;
        srv.drive(now, WorkBudget::new(1, 8, 8, 8)).unwrap();
        assert_eq!(srv.connection_info(sa).unwrap().state, State::Established);
        assert_eq!(read_all(&mut srv, sa), b"a1-before-rst");

        // Drive 4 (`receive = 1`): delivers A2 (RST), closing A cleanly.
        now += MS;
        srv.drive(now, WorkBudget::new(1, 8, 8, 8)).unwrap();
        assert_eq!(srv.connection_info(sa).unwrap().state, State::Closed);
        assert_eq!(srv.connection_info(sa).unwrap().reason, Some(CloseReason::Reset));
    }

    // Subcase 2: Cookie supersede [A1 (cookie ACK), B (ready conn data), A2 (RST)] at receive budget = 1.
    {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let (srv_io, block_all, blocked_dst_port) = PortBlockingEthWire::new(to_server.clone(), to_client.clone());
        let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

        let mut srv = Network::new(
            fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Overflow),
            srv_io,
            [145; 32],
            0,
        )
        .unwrap();
        let mut cli = Network::new(
            fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off),
            cli_io,
            [146; 32],
            0,
        )
        .unwrap();
        // backlog = 0 -> 1 half-open SYN-RCVD overflows the SYN queue.
        let listener = srv.listen(LISTEN_PORT, 0).unwrap();
        let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
        let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);
        let mut now = 0u64;

        // Establish sibling connection B first (drains accept queue).
        let cb = cli.connect(srv_addr).unwrap();
        for _ in 0..10 {
            now += MS;
            cli.drive(now, BUDGET).unwrap();
            srv.drive(now, BUDGET).unwrap();
        }
        let sb = srv.accept(listener).unwrap();
        let _ = to_client.drain();

        // Fill SYN queue with filler SYN -> mint overflow cookie SYN-ACK1 for A -> reset filler.
        let filler_src = SocketAddrV4::new(CLIENT_IP, 56_001);
        let a_src = SocketAddrV4::new(CLIENT_IP, 56_002);
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, filler_src, dst, 10_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let _ = to_client.drain();

        let syn_a = build_eth_ipv4_tcp(
            MAC_A, MAC_B, a_src, dst, 500_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        );
        to_server.push(syn_a.clone());
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let sa1_frame = to_client.pop().expect("overflow cookie SYN-ACK1");
        let sa1_ip = &sa1_frame[14..14 + ip_total_len(&sa1_frame[14..])];
        let sa1 = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
            tcp_slice(sa1_ip),
        )
        .unwrap();
        let cookie_ack_num = sa1.header.sequence.wrapping_add(1);

        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, filler_src, dst, 10_001, 0, RST, 0, ntcp::wire::Options::default(), &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let _ = to_client.drain();

        // Block TX globally: create stateful SYN_RCVD for A AND queue TX on B so both are output-reserved.
        block_all.store(true, Ordering::Relaxed);
        write_ok(&mut srv, sb, b"hold-b-cookie");
        to_server.push(syn_a);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Retain [A1 (cookie ACK), B (data), A2 (RST)] in exact arrival order.
        let a1_cookie_ack = build_eth_ipv4_tcp(
            MAC_A, MAC_B, a_src, dst, 500_001, cookie_ack_num, ACK, 65535,
            ntcp::wire::Options::default(), &[],
        );
        write_ok(&mut cli, cb, b"b-during-supersede");
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        let b_data = to_server.pop().expect("B data");
        let a2_rst = build_eth_ipv4_tcp(
            MAC_A, MAC_B, a_src, dst, 500_001, cookie_ack_num, RST | ACK, 0,
            ntcp::wire::Options::default(), &[],
        );
        to_server.push(a1_cookie_ack);
        to_server.push(b_data);
        to_server.push(a2_rst);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Keep ONLY A TX-blocked; flush B's TX (`receive = 0`).
        blocked_dst_port.store(a_src.port(), Ordering::Relaxed);
        block_all.store(false, Ordering::Relaxed);
        now += MS;
        srv.drive(now, WorkBudget::new(0, 8, 8, 8)).unwrap();

        // Drive 1 (`receive = 1, transmit = 0`): A1 blocked -> defers [A1, A2] behind B -> [B, A1, A2].
        now += MS;
        srv.drive(now, WorkBudget::new(1, 0, 8, 8)).unwrap();

        // Unblock A and flush A's TX (`receive = 0`).
        blocked_dst_port.store(0, Ordering::Relaxed);
        now += MS;
        srv.drive(now, WorkBudget::new(0, 8, 8, 8)).unwrap();

        // Drive 2 (`receive = 1`): B advances and receives its data!
        now += MS;
        srv.drive(now, WorkBudget::new(1, 8, 8, 8)).unwrap();
        assert_eq!(read_all(&mut srv, sb), b"b-during-supersede");

        // Drives 3 & 4 (`receive = 1`): A1 supersedes old -> new and remaps A2; A2 resets new cleanly!
        for _ in 0..3 {
            now += MS;
            srv.drive(now, WorkBudget::new(1, 8, 8, 8)).unwrap();
        }
        assert_eq!(srv.stack_counters().drops[DropReason::NoSocket], 0);
        let sa = srv.accept(listener).expect("superseded child A accepted");
        let info = srv.connection_info(sa).unwrap();
        assert_eq!(info.state, State::Closed);
        assert_eq!(info.reason, Some(CloseReason::Reset));
    }
}

#[test]
fn stateless_reply_with_no_return_route_drops_cleanly_without_stopping_network() {
    for mode in [ntcp::SynCookies::Always, ntcp::SynCookies::Overflow] {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
        let cli_wire = Wire::ethernet(to_client.clone(), to_server.clone());

        // On-link /24 with NO default gateway -> off-subnet sources have no return route (Path::NoRoute).
        let mut srv_cfg = eth_arp_config(SERVER_IP, MAC_B, None);
        srv_cfg.tcp.syn_cookies = mode;
        srv_cfg.tcp.max_connections = 8;
        srv_cfg.tcp.connection.nagle = false;
        srv_cfg.tcp.connection.adaptive_ack = false;
        srv_cfg.tcp.connection.delayed_ack_us = 0;

        let mut cli_cfg = eth_arp_config(CLIENT_IP, MAC_A, None);
        cli_cfg.tcp.max_connections = 8;
        cli_cfg.tcp.connection.nagle = false;
        cli_cfg.tcp.connection.adaptive_ack = false;
        cli_cfg.tcp.connection.delayed_ack_us = 0;

        let mut srv = Network::new(srv_cfg, srv_wire, [151; 32], 0).unwrap();
        let mut cli = Network::new(cli_cfg, cli_wire, [152; 32], 0).unwrap();
        // backlog = 0 so under Overflow a single half-open SYN triggers stateless cookies.
        let listener = srv.listen(LISTEN_PORT, 0).unwrap();
        let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
        let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);
        let mut now = 0u64;

        // Establish a real on-link connection (also populates ARP between CLIENT_IP and SERVER_IP).
        let c1 = cli.connect(srv_addr).unwrap();
        for _ in 0..16 {
            now += MS;
            cli.drive(now, BUDGET).unwrap();
            srv.drive(now, BUDGET).unwrap();
        }
        let s1 = srv.accept(listener).expect("on-link connection must establish");

        if mode == ntcp::SynCookies::Overflow {
            // Fill the server's SYN queue with one on-link filler SYN so subsequent SYNs emit stateless cookies.
            to_server.push(build_eth_ipv4_tcp(
                MAC_A, MAC_B, SocketAddrV4::new(CLIENT_IP, 57_001), dst, 10_000, 0, SYN, 65535,
                ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
            ));
            now += MS;
            srv.drive(now, BUDGET).unwrap();
            let _ = to_client.drain();
        }

        // 1) Off-subnet SYN (no return route!) -> stateless cookie SYN-ACK fails egress_lease with Path(NoRoute).
        let unroutable_ip = Ipv4Addr::new(198, 51, 100, 99);
        let drops_before = srv.stack_counters().drops[DropReason::IpOutnoroutes];
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, SocketAddrV4::new(unroutable_ip, 57_100), dst, 30_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        let rep = srv
            .drive(now, BUDGET)
            .expect("unroutable stateless cookie SYN-ACK must not panic or stop the network");
        assert!(rep.discarded >= 1);
        assert_eq!(srv.stack_counters().drops[DropReason::IpOutnoroutes], drops_before + 1);

        // 2) Off-subnet stray ACK -> stateless RST fails egress_lease with Path(NoRoute) and drops cleanly too.
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, SocketAddrV4::new(unroutable_ip, 57_101), dst, 40_000, 99_999, ACK, 65535,
            ntcp::wire::Options::default(), &[],
        ));
        now += MS;
        let rep_rst = srv
            .drive(now, BUDGET)
            .expect("unroutable stateless RST must not panic or stop the network");
        assert!(rep_rst.discarded >= 1);
        assert_eq!(srv.stack_counters().drops[DropReason::IpOutnoroutes], drops_before + 2);

        // 3) Existing on-link connection continues operating normally, and a new on-link connection succeeds.
        write_ok(&mut cli, c1, b"still-healthy");
        for _ in 0..8 {
            now += MS;
            cli.drive(now, BUDGET).unwrap();
            srv.drive(now, BUDGET).unwrap();
        }
        assert_eq!(read_all(&mut srv, s1), b"still-healthy");
        write_ok(&mut srv, s1, b"still-alive");
        for _ in 0..8 {
            now += MS;
            srv.drive(now, BUDGET).unwrap();
            cli.drive(now, BUDGET).unwrap();
        }
        assert_eq!(read_all(&mut cli, c1), b"still-alive");

        let c2 = cli.connect(srv_addr).unwrap();
        for _ in 0..12 {
            now += MS;
            cli.drive(now, BUDGET).unwrap();
            srv.drive(now, BUDGET).unwrap();
        }
        let s2 = srv.accept(listener).expect("subsequent on-link connection must still establish");
        write_ok(&mut cli, c2, b"second-ok");
        for _ in 0..8 {
            now += MS;
            cli.drive(now, BUDGET).unwrap();
            srv.drive(now, BUDGET).unwrap();
        }
        assert_eq!(read_all(&mut srv, s2), b"second-ok");
    }
}

#[test]
fn retained_duplicate_cookie_ack_after_close_in_accept_queue_creates_no_duplicate_accept() {
    let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);

    // Subcase A: Cookie supersede + RST + duplicate cookie ACK retained behind TX-blocked stateful SYN-ACK.
    for replay_rx_budget in [32usize, 1usize] {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
        let srv_ctrl = srv_wire.ctrl();
        let mut srv = Network::new(
            fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Overflow),
            srv_wire,
            [161; 32],
            0,
        )
        .unwrap();
        let listener = srv.listen(LISTEN_PORT, 0).unwrap();
        let filler_src = SocketAddrV4::new(CLIENT_IP, 58_001);
        let client_src = SocketAddrV4::new(CLIENT_IP, 58_002);
        let mut now = 0u64;

        // Fill SYN queue -> mint overflow cookie SYN-ACK1 -> reset filler.
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, filler_src, dst, 10_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let _ = to_client.drain();

        let syn1 = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 600_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        );
        to_server.push(syn1.clone());
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let sa1_frame = to_client.pop().expect("cookie SYN-ACK1");
        let sa1_ip = &sa1_frame[14..14 + ip_total_len(&sa1_frame[14..])];
        let sa1 = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
            tcp_slice(sa1_ip),
        )
        .unwrap();
        let cookie_ack_num = sa1.header.sequence.wrapping_add(1);

        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, filler_src, dst, 10_001, 0, RST, 0, ntcp::wire::Options::default(), &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let _ = to_client.drain();

        // Block TX -> retried SYN1 creates stateful SYN_RCVD (`old`) with active output reservation.
        srv_ctrl.set_blocked(true);
        to_server.push(syn1);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Retain [cookie_ACK_1, RST, duplicate cookie_ACK_2].
        let cookie_ack = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 600_001, cookie_ack_num, ACK, 65535,
            ntcp::wire::Options::default(), &[],
        );
        let rst = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 600_001, cookie_ack_num, RST | ACK, 0,
            ntcp::wire::Options::default(), &[],
        );
        to_server.push(cookie_ack.clone());
        to_server.push(rst);
        to_server.push(cookie_ack);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Unblock TX and replay.
        srv_ctrl.set_blocked(false);
        let replay_budget = WorkBudget::new(replay_rx_budget, 32, 32, 32);
        for _ in 0..6 {
            now += MS;
            srv.drive(now, replay_budget).unwrap();
        }

        // Only ONE child must be accepted (Closed/Reset), and duplicate cookie ACK dropped as NoSocket!
        let first = srv.accept(listener).expect("first superseded child in accept queue");
        let info = srv.connection_info(first).unwrap();
        assert_eq!(info.state, State::Closed);
        assert_eq!(info.reason, Some(CloseReason::Reset));
        assert!(
            matches!(srv.accept(listener), Err(Error::WouldBlock(BlockReason::Accept))),
            "duplicate retained cookie ACK after close-in-accept-queue must not produce a second accept entry"
        );
        assert_eq!(srv.stack_counters().drops[DropReason::NoSocket], 1);
    }

    // Subcase B: Already-established unaccepted child in accept queue under SynCookies::Always:
    // TX-blocked ACK holds [RST, duplicate cookie ACK] in retained -> RST unmaps child (still in accept queue),
    // duplicate cookie ACK must be dropped as NoSocket instead of opening a duplicate accept entry!
    {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
        let srv_ctrl = srv_wire.ctrl();
        let mut srv = Network::new(
            fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Always),
            srv_wire,
            [162; 32],
            0,
        )
        .unwrap();
        let listener = srv.listen(LISTEN_PORT, 8).unwrap();
        let client_src = SocketAddrV4::new(CLIENT_IP, 58_010);
        let mut now = 0u64;

        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 700_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let sa_frame = to_client.pop().expect("stateless cookie SYN-ACK");
        let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        let cookie_ack_num = sa.header.sequence.wrapping_add(1);

        // Block TX before delivering piggybacked cookie ACK so server's ACK for the payload is output-reserved
        // while the newly established child sits unaccepted in the accept queue!
        srv_ctrl.set_blocked(true);
        let cookie_ack_data = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 700_001, cookie_ack_num, ACK | PSH, 65535,
            ntcp::wire::Options::default(), b"hello",
        );
        to_server.push(cookie_ack_data);
        now += MS;
        let rep = srv.drive(now, BUDGET).unwrap();
        assert!(rep.tx_blocked);

        // While unaccepted child is output-reserved, queue [RST, duplicate cookie ACK].
        let rst = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 700_006, cookie_ack_num, RST | ACK, 0,
            ntcp::wire::Options::default(), &[],
        );
        let dup_cookie_ack = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 700_001, cookie_ack_num, ACK, 65535,
            ntcp::wire::Options::default(), &[],
        );
        to_server.push(rst);
        to_server.push(dup_cookie_ack);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Unblock TX and drain replay.
        srv_ctrl.set_blocked(false);
        for _ in 0..4 {
            now += MS;
            srv.drive(now, BUDGET).unwrap();
        }

        let first = srv.accept(listener).expect("original unaccepted child must remain");
        assert_eq!(srv.connection_info(first).unwrap().state, State::Closed);
        assert_eq!(srv.connection_info(first).unwrap().reason, Some(CloseReason::Reset));
        assert!(
            matches!(srv.accept(listener), Err(Error::WouldBlock(BlockReason::Accept))),
            "duplicate cookie ACK after unaccepted child closed must not create a second accept entry"
        );
        assert_eq!(srv.stack_counters().drops[DropReason::NoSocket], 1);
    }
}

#[test]
fn pending_cookie_handoff_keeps_unrelated_established_flows_on_lock_free_fast_path_and_prevents_dup_accept() {
    let port_ip = Ipv4Addr::new(10, 0, 11, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 11, 99);
    let port_mac = [2, 0, 0, 11, 0, 0x10];
    let peer_mac = [2, 0, 0, 11, 0, 0x99];
    let cookie_ep = SocketAddrV4::new(port_ip, LISTEN_PORT);
    let local_ep = SocketAddrV4::new(port_ip, 9090);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    // Worker 0 uses ordinary Station; worker 1 uses RssSingleWire so we can observe borrowed fast-path hits!
    let mut c0 = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
    c0.tcp.max_connections = 16;
    c0.tcp.max_control_packets = 64;
    let mut w0 = Station::build(PacketLayer::Ethernet, |w| {
        Network::with_shared_flows(c0, w, [171; 32], 0, None, &flows, 0)
    })
    .unwrap();

    let (w1_in, w1_out) = (Queue::default(), Queue::default());
    let (w1_io, borrowed_hits, fallback_hits) = RssSingleWire::new(w1_in.clone(), w1_out.clone(), 0x1111_2222);
    let mut c1 = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
    c1.tcp.max_connections = 16;
    c1.tcp.max_control_packets = 64;
    let mut w1 = Network::with_shared_flows(c1, w1_io, [172; 32], 0, None, &flows, 1).unwrap();

    // Find two peer ports whose RSS owner is worker 1 (after workers have joined `flows`):
    // - `est_port` on local port 9090 (where worker 1 listens directly -> established locally on w1, held == 0!)
    // - `cookie_port` on local port 8080 (where only worker 0 initially listens -> pending cookie handoff w1 -> w0!)
    let est_port = (59_000..)
        .find(|&p| flows.owner(local_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .unwrap();
    let cookie_port = (59_200..)
        .find(|&p| flows.owner(cookie_ep, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .unwrap();

    let mut peer_cfg = fixed_eth_cfg(peer_ip, peer_mac, port_mac, ntcp::SynCookies::Off);
    peer_cfg.tcp.max_connections = 16;
    let mut peer = Station::build(PacketLayer::Ethernet, |w| Network::new(peer_cfg, w, [173; 32], 0)).unwrap();

    let l0 = w0.network.listen(LISTEN_PORT, 8).unwrap();
    let l1_local = w1.listen(9090, 8).unwrap();
    let mut now = 0u64;

    // 1) Establish `c_est` locally on worker 1 (port 9090, RSS owner == 1 -> held == 0).
    let c_est = peer.network.connect_from(SocketAddr::V4(local_ep), Some(est_port)).unwrap();
    for _ in 0..10 {
        now += MS;
        peer.drive(now);
        for f in peer.sent() {
            w1_in.push(f);
        }
        w1.drive(now, BUDGET).unwrap();
        for f in w1_out.drain() {
            peer.incoming.push(f);
        }
    }
    let s_est = w1.accept(l1_local).expect("local established flow on w1");
    assert_eq!(flows.redirected(1), 0);

    // 2) Mint stateless cookie SYN-ACK on w0 for `cookie_port` (w1 -> w0 stateless SYN handoff).
    let cookie_src = SocketAddrV4::new(peer_ip, cookie_port);
    let syn_cookie = build_eth_ipv4_tcp(
        peer_mac, port_mac, cookie_src, cookie_ep, 800_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    );
    w1_in.push(syn_cookie);
    now += MS;
    w1.drive(now, BUDGET).unwrap();
    w0.drive(now);
    let sa_frame = w0.sent().into_iter().next().expect("w0 stateless cookie SYN-ACK");
    let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
    let sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa_ip),
    )
    .unwrap();
    let cookie_ack_num = sa.header.sequence.wrapping_add(1);

    // 3) Send 3rd-leg cookie ACK #1 to w1 -> w1 reserves `pending` to w0 and hands off to w0.
    //    Do NOT drive w0 yet so w1 has `held == 0 && pending == 1`!
    let cookie_ack = build_eth_ipv4_tcp(
        peer_mac, port_mac, cookie_src, cookie_ep, 800_001, cookie_ack_num, ACK, 65535,
        ntcp::wire::Options::default(), &[],
    );
    w1_in.push(cookie_ack.clone());
    now += MS;
    w1.drive(now, BUDGET).unwrap();
    assert_eq!(flows.redirected(1), 0, "still pending (not yet claimed by w0)");
    assert_eq!(flows.owner(cookie_ep, cookie_src), Some(0));

    // 4) Send a pure ACK on the UNRELATED established flow `s_est` directly to w1 while `pending == 1`!
    //    Because `held == 0`, w1 MUST handle `s_est` on the lock-free borrowed plain-TCP fast path!
    write_ok(&mut w1, s_est, b"ping-est");
    now += MS;
    w1.drive(now, BUDGET).unwrap();
    for f in w1_out.drain() {
        peer.incoming.push(f);
    }
    now += MS;
    peer.drive(now);
    let est_acks = peer.sent();
    assert!(!est_acks.is_empty());

    let borrowed_before = borrowed_hits.load(Ordering::Relaxed);
    let fallback_before = fallback_hits.load(Ordering::Relaxed);
    for f in est_acks {
        w1_in.push(f);
    }
    now += MS;
    w1.drive(now, BUDGET).unwrap();
    assert!(
        borrowed_hits.load(Ordering::Relaxed) > borrowed_before,
        "unrelated established flow on RSS owner must stay on lock-free borrowed fast path while cookie handoff is pending"
    );
    assert_eq!(
        fallback_hits.load(Ordering::Relaxed),
        fallback_before,
        "unrelated established flow must NOT fall back to mutex/map path while cookie handoff is pending"
    );

    // 5) P1 #5 duplicate-accept race check: while `cookie_src` is STILL pending on w0 (`held == 0, pending == 1`),
    //    w1 opens a local cookie listener on port 8080 and receives a DUPLICATE cookie ACK #2!
    //    w1 MUST miss local lookup, observe `has_steered_flows()`, defer, and hand ACK #2 to w0 (NO duplicate accept)!
    let l1_cookie = w1.listen(LISTEN_PORT, 8).unwrap();
    w1_in.push(cookie_ack);
    now += MS;
    w1.drive(now, BUDGET).unwrap();
    assert!(
        matches!(w1.accept(l1_cookie), Err(Error::WouldBlock(BlockReason::Accept))),
        "w1 must not materialize a duplicate connection while pending cookie handoff belongs to w0"
    );

    // Drive w0 -> w0 processes BOTH ACK #1 and duplicate ACK #2, accepts ONCE, and claims redirect ownership!
    now += MS;
    w0.drive(now);
    let s_cookie = w0.network.accept(l0).expect("w0 accepts pending cookie connection once");
    assert_eq!(w0.network.connection_info(s_cookie).unwrap().state, State::Established);
    assert!(matches!(w0.network.accept(l0), Err(Error::WouldBlock(BlockReason::Accept))));
    assert!(matches!(w1.accept(l1_cookie), Err(Error::WouldBlock(BlockReason::Accept))));
    assert_eq!(flows.redirected(1), 1);
    let _ = c_est;
}

#[test]
fn shared_listener_retarget_reopen_prevents_duplicate_established_accept() {
    let port_ip = Ipv4Addr::new(10, 0, 12, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 12, 99);
    let port_mac = [2, 0, 0, 12, 0, 0x10];
    let peer_mac = [2, 0, 0, 12, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 181);
    let mut b = mk_worker(1, 182);

    // Find a client port whose RSS owner is A (worker 0).
    let client_port = (60_000..)
        .find(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .unwrap();
    let client_src = SocketAddrV4::new(peer_ip, client_port);

    // Initially only B listens on 8080.
    let lb = b.network.listen(LISTEN_PORT, 8).unwrap();
    let mut now = 0u64;

    // 1) SYN arrives on A -> forwarded to B -> B emits stateless cookie SYN-ACK.
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 900_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    now += MS;
    a.drive(now);
    b.drive(now);
    let sa_frame = b.sent().into_iter().next().expect("B stateless cookie SYN-ACK");
    let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
    let sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa_ip),
    )
    .unwrap();
    let cookie_ack_num = sa.header.sequence.wrapping_add(1);

    // 2) Client sends cookie ACK + 22B data (both seq = isn+1, ack = cookie+1) -> A forwards BOTH to B!
    let payload = b"twenty-two-byte-payld!";
    assert_eq!(payload.len(), 22);
    let ack_pkt = build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 900_001, cookie_ack_num, ACK, 65535,
        ntcp::wire::Options::default(), &[],
    );
    let data_pkt = build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 900_001, cookie_ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), payload,
    );
    a.incoming.push(ack_pkt);
    a.incoming.push(data_pkt);
    now += MS;
    a.drive(now);
    assert_eq!(flows.owner(dst, client_src), Some(1));

    // 3) A starts listening, B closes its listener (without draining its inbox yet!).
    let la = a.network.listen(LISTEN_PORT, 8).unwrap();
    b.network.close_listener(lb).unwrap();
    now += MS;
    b.network.drive(now, WorkBudget::new(0, 32, 32, 32)).unwrap();

    // 4) B drains budget 1 -> retargets cookie ACK to A (22B data stays queued in B's inbox!).
    now += MS;
    b.network.drive(now, WorkBudget::new(1, 32, 32, 32)).unwrap();
    assert_eq!(flows.owner(dst, client_src), Some(0));

    // 5) A drains and accepts locally!
    now += MS;
    a.drive(now);
    let sa_conn = a.network.accept(la).expect("A accepts retargeted cookie connection");
    assert_eq!(a.network.connection_info(sa_conn).unwrap().state, State::Established);

    // 6) B RE-OPENS its listener on port 8080, then drains the queued 22B data!
    let lb2 = b.network.listen(LISTEN_PORT, 8).unwrap();
    now += MS;
    b.drive(now);
    now += MS;
    a.drive(now);

    // B MUST NOT construct a second Established connection; A MUST receive all 22B with 0 RSTs!
    assert!(
        matches!(b.network.accept(lb2), Err(Error::WouldBlock(BlockReason::Accept))),
        "re-opened sibling listener must not reconstruct a duplicate Established connection"
    );
    assert!(
        matches!(a.network.accept(la), Err(Error::WouldBlock(BlockReason::Accept))),
        "A must not accept twice"
    );
    for frame in b.sent().into_iter().chain(a.sent()) {
        let ip = &frame[14..14 + ip_total_len(&frame[14..])];
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(ip),
        )
        .unwrap();
        assert_eq!(seg.header.flags & RST, 0, "no RST should be emitted");
    }
    assert_eq!(a.network.connection_info(sa_conn).unwrap().state, State::Established);
    assert_eq!(read_all(&mut a.network, sa_conn), payload);
    assert_eq!(flows.owner(dst, client_src), Some(0));
}

#[test]
fn shared_regular_handoff_respects_redirect_established_while_queued() {
    let port_ip = Ipv4Addr::new(10, 0, 13, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 13, 99);
    let port_mac = [2, 0, 0, 13, 0, 0x10];
    let peer_mac = [2, 0, 0, 13, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 183);
    let mut b = mk_worker(1, 184);

    // Client flow whose RSS owner is A (worker 0).
    let client_port = (60_100..)
        .find(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .unwrap();
    let client_src = SocketAddrV4::new(peer_ip, client_port);

    // Initially only B listens on port 8080.
    let lb = b.network.listen(LISTEN_PORT, 8).unwrap();
    let mut now = 0u64;
    let payload = b"regular-handoff-22byt!";
    assert_eq!(payload.len(), 22);

    // 1) Mint cookie SYN-ACK on B.
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 910_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    now += MS;
    a.drive(now);
    b.drive(now);
    let sa_frame = b.sent().into_iter().next().expect("B stateless cookie SYN-ACK");
    let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
    let sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa_ip),
    )
    .unwrap();
    let cookie_ack_num = sa.header.sequence.wrapping_add(1);

    let pure_ack = build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 910_001, cookie_ack_num, ACK, 65535,
        ntcp::wire::Options::default(), &[],
    );
    let data_pkt = build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 910_001, cookie_ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), payload,
    );
    // 2) Queue BOTH as REGULAR (non-pending, non-held) handoffs into A's inbox via B's NIC RX!
    b.incoming.push(pure_ack);
    b.incoming.push(data_pkt);
    now += MS;
    b.drive(now);

    // A (with no listener yet!) drains budget 1 (`pure_ack` only) -> forwards `pure_ack` to B!
    // `data_pkt` remains queued in A's inbox as a REGULAR handoff!
    now += MS;
    a.network.drive(now, WorkBudget::new(1, 32, 32, 32)).unwrap();

    // B drains `pure_ack` -> accepts Established child AND installs active redirect `Slot[A].map[key] = B`!
    now += MS;
    b.drive(now);
    let sb = b.network.accept(lb).expect("B accepts cookie connection");
    assert_eq!(b.network.connection_info(sb).unwrap().state, State::Established);
    assert_eq!(flows.redirected(0), 1);

    // Now A OPENS a cookie listener on port 8080, THEN drains the queued regular handoff `data_pkt`!
    let la = a.network.listen(LISTEN_PORT, 8).unwrap();
    now += MS;
    a.drive(now);
    now += MS;
    b.drive(now);

    // A MUST NOT create a duplicate Established connection; B MUST receive all 22 bytes cleanly!
    assert!(
        matches!(a.network.accept(la), Err(Error::WouldBlock(BlockReason::Accept))),
        "regular handoff on A must honor active redirect to B even when A has an open cookie listener"
    );
    assert!(
        matches!(b.network.accept(lb), Err(Error::WouldBlock(BlockReason::Accept))),
        "B must not accept twice"
    );
    assert_eq!(read_all(&mut b.network, sb), payload);
    assert_eq!(b.network.connection_info(sb).unwrap().state, State::Established);
    for frame in a.sent().into_iter().chain(b.sent()) {
        let ip = &frame[14..14 + ip_total_len(&frame[14..])];
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(ip),
        )
        .unwrap();
        assert_eq!(seg.header.flags & RST, 0, "no RST should be emitted");
    }
}

#[test]
fn shared_listener_close_after_rss_owner_local_accept_delivers_trailing_data_without_rst() {
    let port_ip = Ipv4Addr::new(10, 0, 14, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 14, 99);
    let port_mac = [2, 0, 0, 14, 0, 0x10];
    let peer_mac = [2, 0, 0, 14, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 187);
    let mut b = mk_worker(1, 188);

    let client_port = (60_200..)
        .find(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .unwrap();
    let client_src = SocketAddrV4::new(peer_ip, client_port);

    let lb = b.network.listen(LISTEN_PORT, 8).unwrap();
    let mut now = 0u64;

    // 1) SYN -> A -> B -> cookie SYN-ACK.
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 920_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    now += MS;
    a.drive(now);
    b.drive(now);
    let sa_frame = b.sent().into_iter().next().expect("B stateless cookie SYN-ACK");
    let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
    let sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa_ip),
    )
    .unwrap();
    let cookie_ack_num = sa.header.sequence.wrapping_add(1);

    // 2) A forwards cookie ACK + 22B data to B.
    let payload = b"trailing-22byte-chunk!";
    assert_eq!(payload.len(), 22);
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 920_001, cookie_ack_num, ACK, 65535,
        ntcp::wire::Options::default(), &[],
    ));
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 920_001, cookie_ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), payload,
    ));
    now += MS;
    a.drive(now);

    // 3) A starts listening, B closes listener, B (budget 1) retargets ACK to A.
    let la = a.network.listen(LISTEN_PORT, 8).unwrap();
    b.network.close_listener(lb).unwrap();
    now += MS;
    b.network.drive(now, WorkBudget::new(0, 32, 32, 32)).unwrap();
    now += MS;
    b.network.drive(now, WorkBudget::new(1, 32, 32, 32)).unwrap();

    // 4) A accepts locally, THEN A CLOSES ITS LISTENER while keeping `sa_conn` LIVE!
    now += MS;
    a.drive(now);
    let sa_conn = a.network.accept(la).expect("A accepts retargeted cookie connection");
    assert_eq!(a.network.connection_info(sa_conn).unwrap().state, State::Established);
    a.network.close_listener(la).unwrap();
    now += MS;
    a.drive(now);

    // 5) B now drains the queued 22B data -> MUST route cleanly to A (0 RSTs!), A reads all 22B!
    now += MS;
    b.drive(now);
    now += MS;
    a.drive(now);

    let mut rsts = 0usize;
    for frame in b.sent().into_iter().chain(a.sent()) {
        let ip = &frame[14..14 + ip_total_len(&frame[14..])];
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(ip),
        )
        .unwrap();
        if (seg.header.flags & RST) != 0 {
            rsts += 1;
        }
    }
    assert_eq!(rsts, 0, "sibling draining trailing pending data must NOT RST live RSS-owner connection");
    assert_eq!(a.network.connection_info(sa_conn).unwrap().state, State::Established);
    assert_eq!(read_all(&mut a.network, sa_conn), payload);
}

#[test]
fn duplicate_cookie_ack_outside_retained_queue_never_creates_second_accept() {
    let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);

    // Subcase 1: `retained_receive_packets = Some(1)` -> RST consumes the single retained slot,
    // leaving duplicate cookie ACK in the NIC/backend to arrive on fresh RX AFTER RST unmaps the child!
    {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
        let srv_ctrl = srv_wire.ctrl();
        let mut cfg = fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Always);
        cfg.retained_receive_packets = Some(1);
        let mut srv = Network::new(cfg, srv_wire, [189; 32], 0).unwrap();
        let listener = srv.listen(LISTEN_PORT, 8).unwrap();
        let client_src = SocketAddrV4::new(CLIENT_IP, 60_301);
        let mut now = 0u64;

        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 930_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let sa_frame = to_client.pop().expect("cookie SYN-ACK");
        let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        let cookie_ack_num = sa.header.sequence.wrapping_add(1);

        // Block TX so the piggybacked cookie ACK leaves the unaccepted child output-reserved.
        srv_ctrl.set_blocked(true);
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 930_001, cookie_ack_num, ACK | PSH, 65535,
            ntcp::wire::Options::default(), b"hello",
        ));
        now += MS;
        assert!(srv.drive(now, BUDGET).unwrap().tx_blocked);

        // Queue [RST, duplicate cookie ACK] while retained capacity is ONLY 1!
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 930_006, cookie_ack_num, RST | ACK, 0,
            ntcp::wire::Options::default(), &[],
        ));
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 930_001, cookie_ack_num, ACK, 65535,
            ntcp::wire::Options::default(), &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        assert_eq!(srv.stack_counters().retained_input, 1);

        // Unblock TX: RST replays and unmaps child, then duplicate cookie ACK arrives from NIC!
        srv_ctrl.set_blocked(false);
        for _ in 0..4 {
            now += MS;
            srv.drive(now, BUDGET).unwrap();
        }

        let first = srv.accept(listener).expect("original Closed/Reset child must be accepted");
        assert_eq!(srv.connection_info(first).unwrap().state, State::Closed);
        assert_eq!(srv.connection_info(first).unwrap().reason, Some(CloseReason::Reset));
        let second = srv.accept(listener);
        assert!(
            matches!(second, Err(Error::WouldBlock(BlockReason::Accept))),
            "duplicate cookie ACK arriving from NIC outside retained queue must NOT create a second Established child, got: {second:?}"
        );
    }

    // Subcase 2: TX completes before RX (no retained queue involved at all):
    // unaccepted child receives RST + duplicate cookie ACK on normal NIC RX!
    {
        let (to_client, to_server) = (Queue::default(), Queue::default());
        let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
        let mut srv = Network::new(
            fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Always),
            srv_wire,
            [190; 32],
            0,
        )
        .unwrap();
        let listener = srv.listen(LISTEN_PORT, 8).unwrap();
        let client_src = SocketAddrV4::new(CLIENT_IP, 60_302);
        let mut now = 0u64;

        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 935_000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        srv.drive(now, BUDGET).unwrap();
        let sa_frame = to_client.pop().expect("cookie SYN-ACK");
        let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
        let sa = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
            tcp_slice(sa_ip),
        )
        .unwrap();
        let cookie_ack_num = sa.header.sequence.wrapping_add(1);

        // First cookie ACK establishes unaccepted child (TX unblocked so reservation completes immediately).
        let cookie_ack = build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 935_001, cookie_ack_num, ACK, 65535,
            ntcp::wire::Options::default(), &[],
        );
        to_server.push(cookie_ack.clone());
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        // Now deliver [RST, duplicate cookie ACK] directly via normal RX!
        to_server.push(build_eth_ipv4_tcp(
            MAC_A, MAC_B, client_src, dst, 935_001, cookie_ack_num, RST | ACK, 0,
            ntcp::wire::Options::default(), &[],
        ));
        to_server.push(cookie_ack);
        now += MS;
        srv.drive(now, BUDGET).unwrap();

        let first = srv.accept(listener).expect("original Closed/Reset child must be accepted");
        assert_eq!(srv.connection_info(first).unwrap().state, State::Closed);
        assert_eq!(srv.connection_info(first).unwrap().reason, Some(CloseReason::Reset));
        assert!(
            matches!(srv.accept(listener), Err(Error::WouldBlock(BlockReason::Accept))),
            "duplicate cookie ACK after TX-before-RX RST must NOT create a second Established child"
        );
    }
}

#[test]
fn retained_reconnect_syn_after_rst_produces_syn_ack_without_nosocket_drop() {
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let srv_wire = Wire::ethernet(to_server.clone(), to_client.clone());
    let srv_ctrl = srv_wire.ctrl();
    let cli_wire = Wire::ethernet(to_client.clone(), to_server.clone());

    let mut srv = Network::new(
        fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Off),
        srv_wire,
        [191; 32],
        0,
    )
    .unwrap();
    let mut cli = Network::new(
        fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off),
        cli_wire,
        [192; 32],
        0,
    )
    .unwrap();
    let listener = srv.listen(LISTEN_PORT, 8).unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
    let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);
    let mut now = 0u64;

    let cid = cli.connect(srv_addr).unwrap();
    for _ in 0..10 {
        now += MS;
        cli.drive(now, BUDGET).unwrap();
        srv.drive(now, BUDGET).unwrap();
    }
    let sid = srv.accept(listener).unwrap();
    let client_src = match cli.connection_info(cid).unwrap().local {
        SocketAddr::V4(v4) => v4,
        _ => panic!(),
    };

    // Reserve output on `sid` by blocking server TX.
    srv_ctrl.set_blocked(true);
    write_ok(&mut srv, sid, b"hold-tx-for-retain");
    now += MS;
    assert!(srv.drive(now, BUDGET).unwrap().tx_blocked);

    // Get client's exact RST sequence number by aborting `cid`.
    cli.abort(cid).unwrap();
    now += MS;
    cli.drive(now, BUDGET).unwrap();
    let rst_pkt = to_server.pop().expect("client RST");
    let rst_ip = &rst_pkt[14..14 + ip_total_len(&rst_pkt[14..])];
    let rst_seg = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(CLIENT_IP), destination: IpAddr::V4(SERVER_IP) },
        tcp_slice(rst_ip),
    )
    .unwrap();
    let new_isn = rst_seg.header.sequence.wrapping_add(100_000);
    let reconnect_syn = build_eth_ipv4_tcp(
        MAC_A,
        MAC_B,
        client_src,
        dst,
        new_isn,
        0,
        SYN,
        65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() },
        &[],
    );

    // Retain BOTH [RST, new reconnect SYN] under `sid` while `sid` is output-reserved!
    to_server.push(rst_pkt);
    to_server.push(reconnect_syn);
    now += MS;
    srv.drive(now, BUDGET).unwrap();
    assert_eq!(srv.stack_counters().retained_input, 2);

    // Unblock TX and replay: RST closes `sid` AND reconnect SYN immediately produces SYN-ACK!
    to_client.drain();
    srv_ctrl.set_blocked(false);
    for _ in 0..4 {
        now += MS;
        srv.drive(now, BUDGET).unwrap();
    }
    assert_eq!(srv.connection_info(sid).unwrap().state, State::Closed);
    assert_eq!(srv.connection_info(sid).unwrap().reason, Some(CloseReason::Reset));
    assert_eq!(
        srv.stack_counters().drops[DropReason::NoSocket],
        0,
        "retained reconnect SYN after RST must NOT be dropped as NoSocket"
    );
    let synack = to_client
        .drain()
        .into_iter()
        .find_map(|frame| {
            let ip = &frame[14..14 + ip_total_len(&frame[14..])];
            let seg = ntcp::wire::parse(
                ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
                tcp_slice(ip),
            )
            .ok()?;
            ((seg.header.flags & (SYN | ACK)) == (SYN | ACK)
                && seg.header.acknowledgment == new_isn.wrapping_add(1))
            .then_some(seg.header.sequence)
        })
        .expect("retained reconnect SYN must immediately produce SYN-ACK");
    let _ = synack;
}

#[test]
fn retained_queue_single_pass_scales_linearly_with_many_blocked_connections() {
    const BLOCKED: usize = 64;
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, block_all, blocked_dst_port) = PortBlockingEthWire::new(to_server.clone(), to_client.clone());
    let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

    let mut srv_cfg = fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Off);
    srv_cfg.tcp.max_connections = BLOCKED + 16;
    srv_cfg.retained_receive_packets = Some(BLOCKED * 2 + 8);
    let mut srv = Network::new(srv_cfg, srv_io, [193; 32], 0).unwrap();

    let mut cli_cfg = fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off);
    cli_cfg.tcp.max_connections = BLOCKED + 16;
    let mut cli = Network::new(cli_cfg, cli_io, [194; 32], 0).unwrap();

    let listener = srv.listen(LISTEN_PORT, BLOCKED + 8).unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
    let mut now = 0u64;
    let big_budget = WorkBudget::new(256, 256, 256, 256);

    // Establish 64 connections + 1 ready sibling `ready_conn`.
    let mut cli_conns = Vec::with_capacity(BLOCKED + 1);
    for _ in 0..=BLOCKED {
        cli_conns.push(cli.connect(srv_addr).unwrap());
    }
    for _ in 0..20 {
        now += MS;
        cli.drive(now, big_budget).unwrap();
        srv.drive(now, big_budget).unwrap();
    }
    let mut srv_by_port = std::collections::HashMap::new();
    while let Ok(sid) = srv.accept(listener) {
        srv_by_port.insert(srv.connection_info(sid).unwrap().peer.port(), sid);
    }
    assert_eq!(srv_by_port.len(), BLOCKED + 1);

    let ready_cid = cli_conns.pop().unwrap();
    let ready_port = cli.connection_info(ready_cid).unwrap().local.port();
    let ready_sid = srv_by_port[&ready_port];

    // Block TX globally so all 64 + 1 connections acquire output reservations.
    block_all.store(true, Ordering::Relaxed);
    for &c in &cli_conns {
        let port = cli.connection_info(c).unwrap().local.port();
        write_ok(&mut srv, srv_by_port[&port], b"hold");
    }
    write_ok(&mut srv, ready_sid, b"hold-ready");
    now += MS;
    srv.drive(now, big_budget).unwrap();

    // Retain 2 packets for the first blocked conn (to check FIFO) + 1 packet for each of the
    // other 63 blocked conns + 1 packet for `ready_sid` at the very tail.
    for (idx, &c) in cli_conns.iter().enumerate() {
        write_ok(&mut cli, c, format!("blk-{idx:02}-1").as_bytes());
    }
    now += MS;
    cli.drive(now, big_budget).unwrap();
    write_ok(&mut cli, cli_conns[0], b"blk-00-2");
    write_ok(&mut cli, ready_cid, b"ready-tail");
    now += MS;
    cli.drive(now, big_budget).unwrap();
    now += MS;
    srv.drive(now, big_budget).unwrap();
    assert_eq!(srv.stack_counters().retained_input, BLOCKED + 2);

    // Let ONLY `ready_sid` clear its TX reservation? Instead, notice all 64 blocked connections
    // stay TX-blocked while `ready_sid` drains by temporarily unblocking all EXCEPT blocking
    // all blocked connections? Simpler: we only reserved TX on the 64 blocked connections and
    // did NOT reserve TX on `ready_sid`? Wait: we already reserved `ready_sid` too!
    // Unblock `ready_sid` by not blocking it (use `blocked_dst_port = 0` after blocking all,
    // wait: `PortBlockingEthWire` blocks 1 specific port or all). So verify:
    // 1) All 65 blocked -> single pass with `receive = 256` runs cleanly in O(N) leaving all 66 retained!
    now += MS;
    srv.drive(now, WorkBudget::new(256, 0, 0, 0)).unwrap();
    assert_eq!(srv.stack_counters().retained_input, BLOCKED + 2);

    // 2) Now block ONLY `cli_conns[0]`'s port and unblock all others -> drain TX with `receive = 0`,
    //    then drive with `receive = 1` repeatedly: `ready_sid` and all other 63 connections advance
    //    without starvation while `cli_conns[0]` stays blocked!
    let port0 = cli.connection_info(cli_conns[0]).unwrap().local.port();
    let sid0 = srv_by_port[&port0];
    blocked_dst_port.store(port0, Ordering::Relaxed);
    block_all.store(false, Ordering::Relaxed);
    now += MS;
    srv.drive(now, WorkBudget::new(0, 256, 256, 256)).unwrap();
    for _ in 0..(BLOCKED + 4) {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 256, 256, 256)).unwrap();
    }
    assert_eq!(read_all(&mut srv, ready_sid), b"ready-tail");
    assert!(read_all(&mut srv, sid0).is_empty(), "blocked conn 0 stays retained");
    assert_eq!(srv.stack_counters().retained_input, 2);

    // 3) Unblock conn 0 -> its 2 retained packets MUST arrive in exact FIFO order!
    blocked_dst_port.store(0, Ordering::Relaxed);
    for _ in 0..4 {
        now += MS;
        srv.drive(now, big_budget).unwrap();
    }
    assert_eq!(read_all(&mut srv, sid0), b"blk-00-1blk-00-2");
    assert_eq!(srv.stack_counters().retained_input, 0);
}

#[test]
fn normal_syn_following_pending_cookie_handoff_claims_redirect() {
    let port_ip = Ipv4Addr::new(10, 0, 15, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 15, 99);
    let port_mac = [2, 0, 0, 15, 0, 0x10];
    let peer_mac = [2, 0, 0, 15, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        // SynCookies::Overflow with backlog 8 -> normal SYN opens a stateful SYN_RCVD child!
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Overflow);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 195);
    let mut b = mk_worker(1, 196);

    let client_port = (60_400..)
        .find(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .unwrap();
    let client_src = SocketAddrV4::new(peer_ip, client_port);

    // Only B listens on port 8080 (Overflow mode, SYN queue NOT full).
    let lb = b.network.listen(LISTEN_PORT, 8).unwrap();
    let mut now = 0u64;

    // 1) Unmatched ACK arrives on A (RSS owner) -> reserves `pending[key] -> B` and hands off to B!
    // 2) Immediately behind it (before B drains!), a normal SYN for the SAME 4-tuple arrives on A!
    //    Because `pending[key] -> B` exists, A hands off the SYN with `pending_cookie = true, syn = true`!
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 940_001, 12345, ACK, 65535,
        ntcp::wire::Options::default(), &[],
    ));
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, 950_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    now += MS;
    a.drive(now);
    assert_eq!(flows.owner(dst, client_src), Some(1));

    // 3) B drains the bogus ACK (drops/RSTs) and then drains the normal SYN -> opens stateful SYN_RCVD!
    //    B MUST claim the redirect in `flows` instead of leaving an unowned half-open slot!
    now += MS;
    b.drive(now);
    assert_eq!(
        flows.redirected(0),
        1,
        "normal SYN following pending cookie handoff must claim redirect in SharedFlows"
    );
    assert_eq!(flows.owner(dst, client_src), Some(1));

    let synack_frame = b
        .sent()
        .into_iter()
        .find(|f| {
            let ip = &f[14..14 + ip_total_len(&f[14..])];
            ntcp::wire::parse(
                ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
                tcp_slice(ip),
            )
            .is_ok_and(|s| (s.header.flags & (SYN | ACK)) == (SYN | ACK))
        })
        .expect("B stateful SYN-ACK");
    let sa_ip = &synack_frame[14..14 + ip_total_len(&synack_frame[14..])];
    let sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa_ip),
    )
    .unwrap();

    // 4) Client sends 3rd-leg ACK + payload to A (RSS owner) -> routed via claimed redirect to B!
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        client_src,
        dst,
        950_001,
        sa.header.sequence.wrapping_add(1),
        ACK | PSH,
        65535,
        ntcp::wire::Options::default(),
        b"syn-after-pending-ok",
    ));
    now += MS;
    a.drive(now);
    now += MS;
    b.drive(now);
    let sb = b.network.accept(lb).expect("B completes handshake via claimed redirect");
    assert_eq!(b.network.connection_info(sb).unwrap().state, State::Established);
    assert_eq!(read_all(&mut b.network, sb), b"syn-after-pending-ok");
}

#[test]
fn retained_queue_small_budget_rotates_single_packet_owners_and_preserves_multi_packet_fifo() {
    const BLOCKED: usize = 64;
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, block_all, blocked_dst_port) =
        PortBlockingEthWire::new(to_server.clone(), to_client.clone());
    let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

    let mut srv_cfg = fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Off);
    srv_cfg.tcp.max_connections = BLOCKED + 16;
    srv_cfg.retained_receive_packets = Some(BLOCKED * 2 + 16);
    let mut srv = Network::new(srv_cfg, srv_io, [195; 32], 0).unwrap();

    let mut cli_cfg = fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off);
    cli_cfg.tcp.max_connections = BLOCKED + 16;
    let mut cli = Network::new(cli_cfg, cli_io, [196; 32], 0).unwrap();

    let listener = srv.listen(LISTEN_PORT, BLOCKED + 8).unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
    let mut now = 0u64;
    let big_budget = WorkBudget::new(256, 256, 256, 256);

    let mut cli_conns = Vec::with_capacity(BLOCKED + 1);
    for _ in 0..=BLOCKED {
        cli_conns.push(cli.connect(srv_addr).unwrap());
    }
    for _ in 0..20 {
        now += MS;
        cli.drive(now, big_budget).unwrap();
        srv.drive(now, big_budget).unwrap();
    }
    let mut srv_by_port = std::collections::HashMap::new();
    while let Ok(sid) = srv.accept(listener) {
        srv_by_port.insert(srv.connection_info(sid).unwrap().peer.port(), sid);
    }
    assert_eq!(srv_by_port.len(), BLOCKED + 1);

    let ready_cid = cli_conns.pop().unwrap();
    let ready_port = cli.connection_info(ready_cid).unwrap().local.port();
    let ready_sid = srv_by_port[&ready_port];

    // Block TX globally so all connections acquire output reservations and retain inbound data.
    block_all.store(true, Ordering::Relaxed);
    for &c in &cli_conns {
        let port = cli.connection_info(c).unwrap().local.port();
        write_ok(&mut srv, srv_by_port[&port], b"hold");
    }
    write_ok(&mut srv, ready_sid, b"hold-ready");
    now += MS;
    srv.drive(now, big_budget).unwrap();

    // Enqueue 1 packet each for all 64 blocked conns, then a 2nd packet for conn 0 (multi-packet owner)
    // and 1 packet for `ready_sid` at the tail.
    for (idx, &c) in cli_conns.iter().enumerate() {
        write_ok(&mut cli, c, format!("s1-{idx:02}").as_bytes());
    }
    now += MS;
    cli.drive(now, big_budget).unwrap();
    write_ok(&mut cli, cli_conns[0], b"-s2-00");
    write_ok(&mut cli, ready_cid, b"tail-ready");
    now += MS;
    cli.drive(now, big_budget).unwrap();
    now += MS;
    srv.drive(now, big_budget).unwrap();
    assert_eq!(srv.stack_counters().retained_input, BLOCKED + 2);

    // 1) Full rotation with `WorkBudget.receive = 1` while all 65 connections remain blocked:
    //    single-packet owners rotate in O(1) without scanning the queue, and multi-packet conn 0
    //    preserves its internal FIFO order.
    for _ in 0..(BLOCKED + 2) {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 0, 0, 0)).unwrap();
        assert_eq!(srv.stack_counters().retained_input, BLOCKED + 2);
    }

    // 2) Keep ONLY conn 0 blocked and unblock all other 64 connections -> drain with `receive = 1`:
    //    all 63 single-packet connections + `ready_sid` must complete with zero starvation.
    let port0 = cli.connection_info(cli_conns[0]).unwrap().local.port();
    let sid0 = srv_by_port[&port0];
    blocked_dst_port.store(port0, Ordering::Relaxed);
    block_all.store(false, Ordering::Relaxed);
    now += MS;
    srv.drive(now, WorkBudget::new(0, 256, 256, 256)).unwrap();
    for _ in 0..(BLOCKED + 4) {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 256, 256, 256)).unwrap();
    }
    assert_eq!(read_all(&mut srv, ready_sid), b"tail-ready");
    for (idx, &c) in cli_conns.iter().enumerate().skip(1) {
        let port = cli.connection_info(c).unwrap().local.port();
        assert_eq!(read_all(&mut srv, srv_by_port[&port]), format!("s1-{idx:02}").as_bytes());
    }
    assert!(read_all(&mut srv, sid0).is_empty(), "conn 0 must remain retained while blocked");
    assert_eq!(srv.stack_counters().retained_input, 2);

    // 3) Unblock conn 0 -> both packets arrive in exact FIFO order even after multiple budget=1 rotations!
    blocked_dst_port.store(0, Ordering::Relaxed);
    for _ in 0..6 {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 256, 256, 256)).unwrap();
    }
    assert_eq!(read_all(&mut srv, sid0), b"s1-00-s2-00");
    assert_eq!(srv.stack_counters().retained_input, 0);
}

#[test]
fn overflow_syn_free_redirect_while_held_ack_queued_exact_single_accept() {
    let port_ip = Ipv4Addr::new(10, 0, 17, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 17, 99);
    let port_mac = [2, 0, 0, 17, 0, 0x10];
    let peer_mac = [2, 0, 0, 17, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Overflow);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 203);
    let mut b = mk_worker(1, 204);

    let client_port = (61_200..)
        .find(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .unwrap();
    let filler_ports: Vec<u16> = (61_300..)
        .filter(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(1))
        .take(3)
        .collect();
    let client_src = SocketAddrV4::new(peer_ip, client_port);

    let lb = b.network.listen(LISTEN_PORT, 1).unwrap();
    let mut now = 0u64;

    // 1) Fill B's SYN queue (2/2) with filler 0 & filler 1 so B enters Overflow stateless SYN mode.
    let mut f0_iss = 0u32;
    for (i, &fp) in filler_ports[..2].iter().enumerate() {
        b.incoming.push(build_eth_ipv4_tcp(
            peer_mac, port_mac, SocketAddrV4::new(peer_ip, fp), dst,
            110_000 + i as u32 * 1000, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        b.drive(now);
        let sa = b.sent().into_iter().next().expect("filler SYN-ACK");
        if i == 0 {
            let ip = &sa[14..14 + ip_total_len(&sa[14..])];
            f0_iss = ntcp::wire::parse(
                ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
                tcp_slice(ip),
            )
            .unwrap()
            .header
            .sequence;
        }
    }

    // 2) Client sends initial SYN -> A forwards statelessly to B -> B issues stateless cookie SYN-ACK.
    let client_isn = 510_000u32;
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, client_isn, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    now += MS;
    a.drive(now);
    now += MS;
    b.drive(now);
    let cookie_sa_frame = b.sent().into_iter().next().expect("stateless cookie SYN-ACK");
    let cookie_sa_ip = &cookie_sa_frame[14..14 + ip_total_len(&cookie_sa_frame[14..])];
    let cookie_sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(cookie_sa_ip),
    )
    .unwrap();
    let cookie_ack_num = cookie_sa.header.sequence.wrapping_add(1);

    // 3) Free 1 slot on B (RST filler 0) so B clears `LISTENER_STATELESS_SYN` (SYN queue = 1/2).
    b.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, SocketAddrV4::new(peer_ip, filler_ports[0]), dst,
        110_001, f0_iss.wrapping_add(1), RST | ACK, 0,
        ntcp::wire::Options::default(), &[],
    ));
    now += MS;
    b.drive(now);
    let _ = b.sent();

    // 4) In ONE batch on A (while B's `LISTENER_STATELESS_SYN` is still false):
    //    - filler 2 SYN (owned by B) -> A hands off to B's inbox slot 0 (will refill B's SYN queue to 2/2!)
    //    - client retx SYN -> A calls `redirect_syn` -> inserts `map[client] = B`, queues slot 1 (`held: true`)!
    //    - client original cookie ACK -> A sees `map[client] == B`, queues slot 2 (`held: true`)!
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, SocketAddrV4::new(peer_ip, filler_ports[2]), dst,
        120_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, client_isn, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst, client_isn.wrapping_add(1), cookie_ack_num, ACK, 65535,
        ntcp::wire::Options::default(), &[],
    ));
    now += MS;
    a.drive(now);
    assert_eq!(flows.redirected(0), 1);
    assert_eq!(flows.owner(dst, client_src), Some(1));

    // 5) B drains 2 of 3 inbox packets (`budget.receive = 4` -> `take_handoffs(2)`):
    //    - slot 0 (filler 2 SYN) refills B's SYN queue to 2/2!
    //    - slot 1 (client retx SYN, `held: true`) hits FULL SYN queue -> sends stateless cookie
    //      SYN-ACK AND releases `map[client] = B`!
    //    - slot 2 (client original cookie ACK, `held: true`) REMAINS queued in B's inbox!
    now += MS;
    b.network.drive(now, WorkBudget::new(4, 32, 32, 32)).unwrap();
    let _ = b.sent();
    assert_eq!(flows.redirected(0), 0, "Overflow stateless SYN on B released redirect");
    assert_eq!(flows.owner(dst, client_src), Some(0));

    // 6) A starts listening AND receives client's `start` (cookie ACK + payload `b"start"`).
    //    A accepts the connection locally and receives `b"start"`.
    let la = a.network.listen(LISTEN_PORT, 8).unwrap();
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst,
        client_isn.wrapping_add(1), cookie_ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"start",
    ));
    now += MS;
    a.drive(now);
    let sa_conn = a.network.accept(la).expect("A accepts Established connection on `start`");
    assert_eq!(a.network.connection_info(sa_conn).unwrap().state, State::Established);
    assert_eq!(read_all(&mut a.network, sa_conn), b"start");

    // 7) NOW B drains slot 2 — the stale queued `held: true` original cookie ACK!
    //    B MUST re-verify authoritative ownership (forwarding back to A) and MUST NOT
    //    materialize a second Established connection or steal `map[client] = B`!
    now += MS;
    b.drive(now);
    now += MS;
    a.drive(now);
    assert!(
        matches!(b.network.accept(lb), Err(Error::WouldBlock(BlockReason::Accept))),
        "B must NOT accept a duplicate Established connection from stale held ACK"
    );
    assert!(
        matches!(a.network.accept(la), Err(Error::WouldBlock(BlockReason::Accept))),
        "A must only accept ONE connection"
    );
    assert_eq!(flows.redirected(0), 0, "B must NOT steal redirect from A's live Established owner");

    // 8) Client sends `-more` -> reaches A's live connection -> `start-more` delivered completely!
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, client_src, dst,
        client_isn.wrapping_add(1 + 5), cookie_ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"-more",
    ));
    now += MS;
    a.drive(now);
    assert_eq!(read_all(&mut a.network, sa_conn), b"-more");
    for frame in a.sent().into_iter().chain(b.sent()) {
        let ip = &frame[14..14 + ip_total_len(&frame[14..])];
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(ip),
        )
        .unwrap();
        assert_eq!(seg.header.flags & RST, 0, "no spurious RST allowed");
    }
}

#[test]
fn listener_migration_direct_rx_at_budget_two_delivers_both_clients_without_rst() {
    // Exact Astra Round-7 #2 reproducer:
    // 2 clients owned by A, initially listened by B (SynCookies::Always) -> both 3rd-leg cookie
    // ACKs queued in B's inbox -> A listens, B closes -> Client 2's follow-up data hits B's direct
    // RX at `WorkBudget.receive = 2` -> 0 RSTs, 0 NoSocket drops, BOTH connections deliver cleanly!
    let port_ip = Ipv4Addr::new(10, 0, 18, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 18, 99);
    let port_mac = [2, 0, 0, 18, 0, 0x10];
    let peer_mac = [2, 0, 0, 18, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 64,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        cfg.tcp.max_connections = 16;
        cfg.tcp.max_control_packets = 64;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 205);
    let mut b = mk_worker(1, 206);

    let client_ports: Vec<u16> = (61_400..)
        .filter(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .take(2)
        .collect();
    let c1_src = SocketAddrV4::new(peer_ip, client_ports[0]);
    let c2_src = SocketAddrV4::new(peer_ip, client_ports[1]);
    let (c1_isn, c2_isn) = (600_000u32, 700_000u32);

    let lb = b.network.listen(LISTEN_PORT, 8).unwrap();
    let mut now = 0u64;

    // 1) Both clients get stateless cookie SYN-ACKs from B via A.
    let mut ack_nums = [0u32; 2];
    for (idx, (&csrc, &isn)) in [c1_src, c2_src].iter().zip([c1_isn, c2_isn].iter()).enumerate() {
        a.incoming.push(build_eth_ipv4_tcp(
            peer_mac, port_mac, csrc, dst, isn, 0, SYN, 65535,
            ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
        ));
        now += MS;
        a.drive(now);
        now += MS;
        b.drive(now);
        let sa = b.sent().into_iter().next().expect("stateless cookie SYN-ACK");
        let ip = &sa[14..14 + ip_total_len(&sa[14..])];
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(ip),
        )
        .unwrap();
        ack_nums[idx] = seg.header.sequence.wrapping_add(1);
    }

    // 2) Both clients send 3rd-leg cookie ACKs (carrying initial data so follow-up data has
    //    seq > IRS + 1 and would trigger RST if delivered ahead of the 3rd-leg ACK!) to A.
    //    A queues BOTH into B's inbox with `pending_cookie: true`.
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, c1_src, dst, c1_isn.wrapping_add(1), ack_nums[0], ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"c1-init|",
    ));
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, c2_src, dst, c2_isn.wrapping_add(1), ack_nums[1], ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"c2-init|",
    ));
    now += MS;
    a.drive(now);

    // 3) Listener migration: A starts listening, B closes its listener.
    let la = a.network.listen(LISTEN_PORT, 8).unwrap();
    b.network.close_listener(lb).unwrap();
    now += MS;
    b.network.drive(now, WorkBudget::new(0, 32, 32, 32)).unwrap();

    // 4) Client 2's follow-up data (`seq = c2_isn + 1 + 8`) hits B's DIRECT RX while B drives
    //    with `WorkBudget.receive = 2` (drains only C1 from inbox via `div_ceil(2) == 1`, then
    //    polls direct RX and sees Client 2's data while C2's cookie ACK is still in B's inbox!).
    b.incoming.push(build_eth_ipv4_tcp(
        peer_mac,
        port_mac,
        c2_src,
        dst,
        c2_isn.wrapping_add(1 + 8),
        ack_nums[1],
        ACK | PSH,
        65535,
        ntcp::wire::Options::default(),
        b"c2-direct-rx-data",
    ));
    now += MS;
    b.network.drive(now, WorkBudget::new(2, 32, 32, 32)).unwrap();

    // 5) Finish draining B and A -> BOTH connections must accept and deliver cleanly on A!
    for _ in 0..4 {
        now += MS;
        b.drive(now);
        a.drive(now);
    }

    let mut rsts = 0usize;
    for frame in a.sent().into_iter().chain(b.sent()) {
        let ip = &frame[14..14 + ip_total_len(&frame[14..])];
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
            tcp_slice(ip),
        )
        .unwrap();
        if (seg.header.flags & RST) != 0 {
            rsts += 1;
        }
    }
    assert_eq!(rsts, 0, "listener migration direct RX at budget 2 must emit ZERO RSTs");
    assert_eq!(a.network.stack_counters().drops[DropReason::NoSocket], 0);
    assert_eq!(b.network.stack_counters().drops[DropReason::NoSocket], 0);

    let mut by_port = std::collections::HashMap::new();
    while let Ok(conn) = a.network.accept(la) {
        let info = a.network.connection_info(conn).unwrap();
        assert_eq!(info.state, State::Established);
        by_port.insert(info.peer.port(), read_all(&mut a.network, conn));
    }
    assert_eq!(by_port.len(), 2, "BOTH client connections must accept cleanly on A");
    assert_eq!(by_port[&client_ports[0]], b"c1-init|");
    assert_eq!(by_port[&client_ports[1]], b"c2-init|c2-direct-rx-data");
}

#[test]
fn retained_queue_64_multi_packet_blocked_owners_budget_one_o1_fifo() {
    // Verify Fix #3: 64 blocked owners x 2 packets EACH (= 128 packets) + 1 ready sibling at tail.
    // Rotating blocked multi-packet owners at `budget.receive = 1` stays strictly O(1) per rotation
    // while preserving strict per-owner FIFO and zero starvation.
    const BLOCKED: usize = 64;
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, block_all, blocked_dst_port) =
        PortBlockingEthWire::new(to_server.clone(), to_client.clone());
    let cli_io = Wire::ethernet(to_client.clone(), to_server.clone());

    let mut srv_cfg = fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Off);
    srv_cfg.tcp.max_connections = BLOCKED + 16;
    srv_cfg.retained_receive_packets = Some(BLOCKED * 2 + 16);
    let mut srv = Network::new(srv_cfg, srv_io, [207; 32], 0).unwrap();

    let mut cli_cfg = fixed_eth_cfg(CLIENT_IP, MAC_A, MAC_B, ntcp::SynCookies::Off);
    cli_cfg.tcp.max_connections = BLOCKED + 16;
    let mut cli = Network::new(cli_cfg, cli_io, [208; 32], 0).unwrap();

    let listener = srv.listen(LISTEN_PORT, BLOCKED + 8).unwrap();
    let srv_addr = SocketAddr::new(IpAddr::V4(SERVER_IP), LISTEN_PORT);
    let mut now = 0u64;
    let big_budget = WorkBudget::new(256, 256, 256, 256);

    let mut cli_conns = Vec::with_capacity(BLOCKED + 1);
    for _ in 0..=BLOCKED {
        cli_conns.push(cli.connect(srv_addr).unwrap());
    }
    for _ in 0..20 {
        now += MS;
        cli.drive(now, big_budget).unwrap();
        srv.drive(now, big_budget).unwrap();
    }
    let mut srv_by_port = std::collections::HashMap::new();
    while let Ok(sid) = srv.accept(listener) {
        srv_by_port.insert(srv.connection_info(sid).unwrap().peer.port(), sid);
    }
    assert_eq!(srv_by_port.len(), BLOCKED + 1);

    let ready_cid = cli_conns.pop().unwrap();
    let ready_port = cli.connection_info(ready_cid).unwrap().local.port();
    let ready_sid = srv_by_port[&ready_port];

    // Hold TX on all 65 connections.
    block_all.store(true, Ordering::Relaxed);
    for &c in &cli_conns {
        let port = cli.connection_info(c).unwrap().local.port();
        write_ok(&mut srv, srv_by_port[&port], b"hold");
    }
    write_ok(&mut srv, ready_sid, b"hold-ready");
    now += MS;
    srv.drive(now, big_budget).unwrap();

    // Enqueue 2 distinct packets for EVERY ONE of the 64 blocked connections, plus 1 for ready_sid.
    for (idx, &c) in cli_conns.iter().enumerate() {
        write_ok(&mut cli, c, format!("a{idx:02}|").as_bytes());
    }
    now += MS;
    cli.drive(now, big_budget).unwrap();
    for (idx, &c) in cli_conns.iter().enumerate() {
        write_ok(&mut cli, c, format!("b{idx:02}").as_bytes());
    }
    write_ok(&mut cli, ready_cid, b"ready-ok");
    now += MS;
    cli.drive(now, big_budget).unwrap();
    now += MS;
    srv.drive(now, big_budget).unwrap();
    assert_eq!(srv.stack_counters().retained_input, BLOCKED * 2 + 1);

    // Rotate ALL 65 owners twice at budget = 1 (each rotation is O(1), zero packet rescanning).
    for _ in 0..((BLOCKED + 1) * 2) {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 0, 0, 0)).unwrap();
        assert_eq!(srv.stack_counters().retained_input, BLOCKED * 2 + 1);
    }

    // Unblock ONLY all other connections while keeping conn 0 blocked -> drain at budget = 1.
    let port0 = cli.connection_info(cli_conns[0]).unwrap().local.port();
    let sid0 = srv_by_port[&port0];
    blocked_dst_port.store(port0, Ordering::Relaxed);
    block_all.store(false, Ordering::Relaxed);
    now += MS;
    srv.drive(now, WorkBudget::new(0, 256, 256, 256)).unwrap();
    for _ in 0..(BLOCKED * 2 + 16) {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 256, 256, 256)).unwrap();
    }
    assert_eq!(read_all(&mut srv, ready_sid), b"ready-ok");
    for (idx, &c) in cli_conns.iter().enumerate().skip(1) {
        let port = cli.connection_info(c).unwrap().local.port();
        assert_eq!(
            read_all(&mut srv, srv_by_port[&port]),
            format!("a{idx:02}|b{idx:02}").as_bytes(),
            "owner {idx} must preserve strict FIFO across O(1) budget=1 rotations"
        );
    }
    assert!(read_all(&mut srv, sid0).is_empty());
    assert_eq!(srv.stack_counters().retained_input, 2);

    // Unblock conn 0 -> both retained packets arrive in exact FIFO order.
    blocked_dst_port.store(0, Ordering::Relaxed);
    for _ in 0..4 {
        now += MS;
        srv.drive(now, WorkBudget::new(1, 256, 256, 256)).unwrap();
    }
    assert_eq!(read_all(&mut srv, sid0), b"a00|b00");
    assert_eq!(srv.stack_counters().retained_input, 0);
}

#[test]
fn native_listener_close_drops_blocked_stateless_cookie_synack_and_allows_rebind() {
    // Round-8 P1 #17 conformance on `ntcp-native::Network`:
    // Blocked stateless cookie SYN-ACK -> close_listener -> drive -> unblock TX ->
    // stale pre-close SYN-ACK is NEVER transmitted on the wire, and re-listening on
    // the same port immediately succeeds and responds to a fresh SYN!
    let (to_client, to_server) = (Queue::default(), Queue::default());
    let (srv_io, block_all, _blocked_dst_port) =
        PortBlockingEthWire::new(to_server.clone(), to_client.clone());

    let mut srv = Network::new(
        fixed_eth_cfg(SERVER_IP, MAC_B, MAC_A, ntcp::SynCookies::Always),
        srv_io,
        [209; 32],
        0,
    )
    .unwrap();
    let l1 = srv.listen(LISTEN_PORT, 8).unwrap();
    let dst = SocketAddrV4::new(SERVER_IP, LISTEN_PORT);

    // Block backend TX and deliver SYN 1 -> stateless cookie SYN-ACK stalls in reserved TX slot.
    block_all.store(true, Ordering::Relaxed);
    let c1_src = SocketAddrV4::new(CLIENT_IP, 45_101);
    to_server.push(build_eth_ipv4_tcp(
        MAC_A, MAC_B, c1_src, dst, 10_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    let mut now = MS;
    srv.drive(now, BUDGET).unwrap();
    assert!(to_client.pop().is_none(), "backend is blocked");

    // Close listener l1 while stateless SYN-ACK is blocked -> drive -> immediately rebind l2!
    srv.close_listener(l1).unwrap();
    now += MS;
    srv.drive(now, BUDGET).unwrap();
    let l2 = srv.listen(LISTEN_PORT, 8).expect("re-listening on same port must succeed immediately");

    // Unblock TX and drive: stale pre-close SYN-ACK for port 45_101 MUST NOT hit the wire!
    block_all.store(false, Ordering::Relaxed);
    for _ in 0..4 {
        now += MS;
        srv.drive(now, BUDGET).unwrap();
    }
    assert!(
        to_client.pop().is_none(),
        "P1 #17: stale pre-close stateless cookie SYN-ACK must never transmit after close_listener + unblock"
    );

    // Fresh SYN for replacement listener l2 emits a fresh SYN-ACK cleanly.
    let c2_src = SocketAddrV4::new(CLIENT_IP, 45_102);
    to_server.push(build_eth_ipv4_tcp(
        MAC_A, MAC_B, c2_src, dst, 20_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    now += MS;
    srv.drive(now, BUDGET).unwrap();
    let frame = to_client.pop().expect("fresh SYN-ACK from replacement listener l2");
    let ip = &frame[14..14 + ip_total_len(&frame[14..])];
    let seg = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(SERVER_IP), destination: IpAddr::V4(CLIENT_IP) },
        tcp_slice(ip),
    )
    .unwrap();
    assert_eq!(seg.header.destination_port, 45_102);
    assert_eq!(seg.header.flags & (SYN | ACK), SYN | ACK);
    let _ = l2;
}

#[test]
fn full_inbox_cap2_requeue_self_delivers_without_cpu_backlog_drop() {
    // Round-8 P2 #20a end-to-end reproducer on real `Network` + `Inbox(cap=2)`:
    // 1) B listens (A does not); flow owned by A receives cookie SYN-ACK from B.
    // 2) Client sends 3rd-leg CookieAck + Data to A -> A queues BOTH into B's 2-slot inbox
    //    `[CookieAck(hops=0), Data(hops=0)]` (FULL!).
    // 3) A opens listener, B closes listener.
    // 4) B drives with `budget.receive = 1` -> drains `CookieAck(hops=0)` and retargets to A
    //    (`target=A, target_gen=1`). B's inbox still holds `[Data(hops=0)]`.
    // 5) B reopens listener, A closes listener.
    // 6) A drives -> retargets `CookieAck` BACK to B (`target=B, target_gen=2`) -> B's 2-slot inbox
    //    is FULL again: `[Data(hops=0), CookieAck(hops=2)]`!
    // 7) B drives -> pops `Data(hops=0)` -> `PendingDecision::RequeueSelf { target_gen: 2 }` ->
    //    MUST succeed with ZERO `CpuBacklog` drops because front slot is freed BEFORE callback!
    let port_ip = Ipv4Addr::new(10, 0, 20, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 20, 99);
    let port_mac = [2, 0, 0, 20, 0, 0x10];
    let peer_mac = [2, 0, 0, 20, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 2, // Exact CAP=2 full-inbox condition!
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let mk_worker = |idx: usize, seed: u8| {
        let mut cfg = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
        cfg.tcp.max_connections = 8;
        cfg.tcp.max_control_packets = 16;
        Station::build(PacketLayer::Ethernet, |w| {
            Network::with_shared_flows(cfg, w, [seed; 32], 0, None, &flows, idx)
        })
        .unwrap()
    };
    let mut a = mk_worker(0, 210);
    let mut b = mk_worker(1, 211);

    let client_port = (62_000..)
        .find(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .unwrap();
    let csrc = SocketAddrV4::new(peer_ip, client_port);
    let isn = 800_000u32;

    let lb1 = b.network.listen(LISTEN_PORT, 8).unwrap();
    let mut now = MS;

    // Mint cookie SYN-ACK via A -> B.
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, csrc, dst, isn, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    a.drive(now);
    now += MS;
    b.drive(now);
    let sa_frame = b.sent().into_iter().next().expect("cookie SYN-ACK from B");
    let sa_ip = &sa_frame[14..14 + ip_total_len(&sa_frame[14..])];
    let sa = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa_ip),
    )
    .unwrap();
    let ack_num = sa.header.sequence.wrapping_add(1);

    // Queue CookieAck (with initial data) + follow-up Data into A -> fills B's CAP=2 inbox!
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, csrc, dst, isn.wrapping_add(1), ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"leg3|",
    ));
    a.incoming.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, csrc, dst, isn.wrapping_add(1 + 5), ack_num, ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"requeued-data",
    ));
    now += MS;
    a.drive(now);

    // B -> A migration: A opens, B closes; B drains ONLY 1 item (CookieAck -> retargets to A).
    let la = a.network.listen(LISTEN_PORT, 8).unwrap();
    b.network.close_listener(lb1).unwrap();
    now += MS;
    b.network.drive(now, WorkBudget::new(1, 32, 32, 32)).unwrap();

    // A -> B migration: B reopens, A closes; A drains CookieAck -> retargets BACK to B!
    // B's CAP=2 inbox is now FULL: `[Data(hops=0), CookieAck(hops=2)]`!
    let lb2 = b.network.listen(LISTEN_PORT, 8).unwrap();
    a.network.close_listener(la).unwrap();
    now += MS;
    a.drive(now);

    // Drain B -> Data(hops=0) triggers RequeueSelf on full CAP=2 inbox -> MUST NOT drop!
    for _ in 0..4 {
        now += MS;
        b.drive(now);
        a.drive(now);
    }

    assert_eq!(
        b.network.stack_counters().drops[DropReason::CpuBacklog],
        0,
        "P2 #20a: full CAP=2 inbox RequeueSelf must not drop with CpuBacklog"
    );
    assert_eq!(b.network.stack_counters().handoffs_dropped, 0);
    let conn = b.network.accept(lb2).expect("connection must establish on B");
    assert_eq!(read_all(&mut b.network, conn), b"leg3|requeued-data");
}

#[test]
fn tx_blocked_closing_listener_does_not_ping_pong_syn() {
    // Round-8 P2 #20b end-to-end reproducer on real `Network` + `SharedFlows`:
    // Worker B listens (Overflow/Always) and has an established child whose TX is blocked so
    // `endpoint.close_listener` returns `OutputReserved` while B's listener is closing.
    // A fresh SYN arrives at RSS-owner A -> MUST terminate in bounded handoffs (never bouncing 1,024 times!).
    let port_ip = Ipv4Addr::new(10, 0, 21, 10);
    let peer_ip = Ipv4Addr::new(10, 0, 21, 99);
    let port_mac = [2, 0, 0, 21, 0, 0x10];
    let peer_mac = [2, 0, 0, 21, 0, 0x99];
    let dst = SocketAddrV4::new(port_ip, LISTEN_PORT);

    let flows = SharedFlows::new(
        FlowOwnership::Hash {
            key: DEFAULT_FLOW_KEY.to_vec(),
            table: (0..16).map(|i| i % 2).collect(),
        },
        SharedFlowLimits {
            members: 2,
            inbox_packets: 16,
            packet_bytes: 1500,
            redirected_flows: 8,
            ..Default::default()
        },
    )
    .unwrap();

    let (to_peer_a, from_peer_a) = (Queue::default(), Queue::default());
    let (to_peer_b, from_peer_b) = (Queue::default(), Queue::default());
    let (io_b, block_b, _) = PortBlockingEthWire::new(from_peer_b.clone(), to_peer_b.clone());
    let io_a = Wire::ethernet(from_peer_a.clone(), to_peer_a.clone());

    let mut cfg_a = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
    cfg_a.tcp.max_connections = 8;
    let mut cfg_b = fixed_eth_cfg(port_ip, port_mac, peer_mac, ntcp::SynCookies::Always);
    cfg_b.tcp.max_connections = 8;

    let mut a = Network::with_shared_flows(cfg_a, io_a, [212; 32], 0, None, &flows, 0).unwrap();
    let mut b = Network::with_shared_flows(cfg_b, io_b, [213; 32], 0, None, &flows, 1).unwrap();

    let ports: Vec<u16> = (62_500..)
        .filter(|&p| flows.owner(dst, SocketAddrV4::new(peer_ip, p)) == Some(0))
        .take(2)
        .collect();
    let c1_src = SocketAddrV4::new(peer_ip, ports[0]);
    let c2_src = SocketAddrV4::new(peer_ip, ports[1]);

    let lb = b.listen(LISTEN_PORT, 8).unwrap();
    let mut now = MS;

    // Establish an UNACCEPTED child c1 on B whose output becomes TX-blocked so
    // `endpoint.close_listener(lb)` returns `EndpointError::OutputReserved`!
    from_peer_a.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, c1_src, dst, 10_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    a.drive(now, BUDGET).unwrap();
    now += MS;
    b.drive(now, BUDGET).unwrap();
    let sa1_frame = to_peer_b.pop().expect("cookie SYN-ACK 1");
    let sa1_ip = &sa1_frame[14..14 + ip_total_len(&sa1_frame[14..])];
    let sa1 = ntcp::wire::parse(
        ntcp::IpMetadata { source: IpAddr::V4(port_ip), destination: IpAddr::V4(peer_ip) },
        tcp_slice(sa1_ip),
    )
    .unwrap();
    // Block B's TX, then send 3rd-leg ACK carrying data -> B creates unaccepted child c1 and queues ACK
    // which stalls in B's TX reservation!
    block_b.store(true, Ordering::Relaxed);
    from_peer_a.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, c1_src, dst, 10_001, sa1.header.sequence.wrapping_add(1), ACK | PSH, 65535,
        ntcp::wire::Options::default(), b"trigger-tx-ack",
    ));
    now += MS;
    a.drive(now, BUDGET).unwrap();
    now += MS;
    b.drive(now, BUDGET).unwrap();
    assert!(to_peer_b.pop().is_none(), "child c1's ACK must be blocked in B's TX reservation");

    // Now B starts closing `lb` while child c1 holds a TX reservation!
    b.close_listener(lb).unwrap();
    now += MS;
    b.drive(now, BUDGET).unwrap();

    // Fresh SYN c2 arrives at RSS-owner A while B's listener is TX-blocked closing!
    let handed_a_before = a.stack_counters().handed_off;
    let handed_b_before = b.stack_counters().handed_off;
    from_peer_a.push(build_eth_ipv4_tcp(
        peer_mac, port_mac, c2_src, dst, 20_000, 0, SYN, 65535,
        ntcp::wire::Options { mss: Some(1460), ..Default::default() }, &[],
    ));
    for _ in 0..32 {
        now += MS;
        a.drive(now, BUDGET).unwrap();
        b.drive(now, BUDGET).unwrap();
    }
    let total_handoffs = (a.stack_counters().handed_off - handed_a_before)
        + (b.stack_counters().handed_off - handed_b_before);
    assert!(
        total_handoffs <= 2,
        "P2 #20b: SYN against TX-blocked closing listener must not ping-pong (saw {total_handoffs} handoffs across 32 drives)"
    );
}
