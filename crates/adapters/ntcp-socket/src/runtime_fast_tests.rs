// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
//! Comprehensive unit tests for `ntcp-socket`'s transparent always-on RPC fast
//! path across Layer-3 IP (`PacketBackend`) and Layer-2 Ethernet (`Fixed`,
//! `Static`, scalar, and burst `recvmmsg`/`sendmmsg`).

use super::*;
use crate::config::SocketConfig;
#[cfg(feature = "packet-test")]
use crate::packet_profile::{Profile, UpstreamOptions};
#[cfg(feature = "packet-test")]
use crate::packet_test::Options;
use crate::runtime::tests::new;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[cfg(feature = "packet-test")]
fn make_packet_owner(last: u8, profile: Profile, rpc_fast: bool) -> Owner {
    let mut owner = Owner::packet_with_options(
        (Ipv4Addr::new(192, 0, 2, last), profile),
        Options {
            queue_capacity: 128,
            egress_capacity: 8,
        },
    )
    .unwrap();
    owner.socket_policy.rpc_fast = rpc_fast;
    owner.test_now = Some(10_000);
    owner
}

fn step_rx(owner: &mut Owner) {
    let mut buf = vec![0u8; 65535 + owner.link_offset()];
    owner.receive_batch(&mut buf).unwrap();
    owner.events();
}

#[cfg(feature = "packet-test")]
fn exchange_ip(a: &mut Owner, b: &mut Owner) {
    for _ in 0..16 {
        let mut moved = false;
        for reverse in [false, true] {
            let (from, to) = if reverse {
                (&mut *b, &mut *a)
            } else {
                (&mut *a, &mut *b)
            };
            step_rx(from);
            from.service_egress().unwrap();
            from.events();
            while let Ok(pkt) = from.execute(0, Op::Capture(65535)) {
                to.execute(0, Op::Inject(pkt.bytes)).unwrap();
                step_rx(to);
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }
}

#[cfg(feature = "packet-test")]
fn connect_ip_pair(
    profile: Profile,
    rpc_fast: bool,
) -> (Owner, Owner, u64, u64, ConnectionId, ConnectionId) {
    let mut a = make_packet_owner(1, profile, rpc_fast);
    let mut b = make_packet_owner(2, profile, rpc_fast);
    let listener = new(&mut b, SOCK_NONBLOCK);
    b.execute(listener, Op::Bind("192.0.2.2:8080".parse().unwrap()))
        .unwrap();
    b.execute(listener, Op::Listen(8)).unwrap();
    let client = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(
        a.execute(client, Op::Connect("192.0.2.2:8080".parse().unwrap()))
            .unwrap_err(),
        EINPROGRESS
    );
    exchange_ip(&mut a, &mut b);
    let server = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    a.execute(client, Op::FinishConnect).unwrap();
    a.events();
    b.events();
    let Handle::Connection(cid_a) = a.sockets[&client].handle else {
        panic!("client not connected");
    };
    let Handle::Connection(cid_b) = b.sockets[&server].handle else {
        panic!("server not connected");
    };
    (a, b, client, server, cid_a, cid_b)
}

fn send_slice(owner: &mut Owner, fd: u64, data: &[u8], flags: i32) -> Result<i32> {
    let reply = owner.execute(
        fd,
        Op::Send(vec![(data.as_ptr() as usize, data.len())], flags),
    )?;
    Ok(reply.value)
}

#[cfg(feature = "packet-test")]
fn send_slice_blocking_step(owner: &mut Owner, fd: u64, data: &[u8], flags: i32) -> Result<i32> {
    let send = LogicalSend::new(
        owner,
        fd,
        vec![(data.as_ptr() as usize, data.len())],
        flags,
        None,
        None,
    )?;
    let (tx, rx) = mpsc::sync_channel(1);
    let mut req = Request {
        id: fd,
        op: Op::Send(vec![(data.as_ptr() as usize, data.len())], flags),
        reply: tx,
        deadline: None,
        send: Some(send),
        closing: None,
    };
    let done = owner.service_send(&mut req, false);
    assert!(done);
    rx.recv().unwrap().map(|r| r.value)
}

#[cfg(feature = "packet-test")]
fn ip_tcp_header(pkt: &[u8]) -> ntcp::wire::Header {
    let parsed = crate::ip::parse(pkt).unwrap();
    ntcp::wire::parse(parsed.ip, parsed.payload).unwrap().header
}

#[cfg(feature = "packet-test")]
fn ip_tcp_payload(pkt: &[u8]) -> Vec<u8> {
    let parsed = crate::ip::parse(pkt).unwrap();
    ntcp::wire::parse(parsed.ip, parsed.payload)
        .unwrap()
        .payload
        .to_vec()
}

// ---------------------------------------------------------------------------
// Mock Ethernet PacketIo supporting both scalar and burst recvmmsg/sendmmsg.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockEthWire {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    staged: Vec<Vec<u8>>,
    staged_calls: u64,
    flush_calls: u64,
    burst_rx_calls: u64,
    promote_calls: u64,
    reject_next: bool,
}

struct MockEthIo {
    wire: Arc<Mutex<MockEthWire>>,
    burst: bool,
    active_rx: Vec<Vec<u8>>,
}

impl MockEthIo {
    fn new(wire: Arc<Mutex<MockEthWire>>, burst: bool) -> Self {
        Self {
            wire,
            burst,
            active_rx: Vec::new(),
        }
    }
}

impl PacketIo for MockEthIo {
    fn layer(&self) -> ntcp_io::PacketLayer {
        ntcp_io::PacketLayer::Ethernet
    }
    fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> {
        Ok(Some(1500))
    }
    fn max_packet_len(&self) -> Option<usize> {
        Some(1514)
    }
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> {
        let Some(frame) = self.wire.lock().unwrap().rx.pop_front() else {
            return Ok(None);
        };
        if frame.len() > out.len() {
            return Err(std::io::Error::from_raw_os_error(EMSGSIZE));
        }
        out[..frame.len()].copy_from_slice(&frame);
        Ok(Some(frame.len()))
    }
    fn transmit(&mut self, bytes: &[u8]) -> std::io::Result<TxOutcome> {
        let mut wire = self.wire.lock().unwrap();
        if wire.reject_next {
            wire.reject_next = false;
            return Ok(TxOutcome::Rejected);
        }
        wire.tx.push_back(bytes.to_vec());
        Ok(TxOutcome::Submitted)
    }
    fn rpc_burst_supported(&self) -> bool {
        self.burst
    }
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> std::io::Result<usize> {
        if !self.burst || out.is_empty() {
            return Ok(0);
        }
        let mut wire = self.wire.lock().unwrap();
        self.active_rx.clear();
        while self.active_rx.len() < out.len() {
            let Some(frame) = wire.rx.pop_front() else {
                break;
            };
            self.active_rx.push(frame);
        }
        if !self.active_rx.is_empty() {
            wire.burst_rx_calls += 1;
        }
        for (i, frame) in self.active_rx.iter().enumerate() {
            out[i] = RxBurstSlot {
                data: frame.as_ptr(),
                len: frame.len() as u16,
                l3_good: false,
                l4_good: false,
                slot_token: i as u32,
                rss_hash: 0,
                fdir_mark: 0,
            };
        }
        Ok(self.active_rx.len())
    }
    fn release_rx_burst(&mut self, _count: usize) {
        self.active_rx.clear();
    }
    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> std::io::Result<Option<(RxFrame, ntcp_io::ReceivedPacket)>> {
        let Some(frame) = self.active_rx.get(slot_token as usize) else {
            return Ok(None);
        };
        self.wire.lock().unwrap().promote_calls += 1;
        let len = frame.len();
        Ok(Some((
            RxFrame::copy_from_slice(frame),
            ntcp_io::ReceivedPacket {
                len,
                timestamps: Default::default(),
                tcp_segment_size: None,
                l4_checksum: ntcp_io::RxChecksum::Unknown,
            },
        )))
    }
    fn transmit_rpc_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: RpcTxFlags,
    ) -> std::result::Result<TxOutcome, TransmitError> {
        if !self.burst || flags.ipv4_checksum_offload || flags.tcp_checksum_offload {
            return Err(TransmitError::Unsupported);
        }
        let mut wire = self.wire.lock().unwrap();
        if wire.reject_next {
            wire.reject_next = false;
            return Ok(TxOutcome::Rejected);
        }
        let mut buf = Vec::with_capacity(header.len() + payload.len());
        buf.extend_from_slice(header);
        buf.extend_from_slice(payload);
        wire.staged.push(buf);
        wire.staged_calls += 1;
        Ok(TxOutcome::Submitted)
    }
    fn flush_rpc_staged(&mut self) -> std::io::Result<usize> {
        let mut wire = self.wire.lock().unwrap();
        let n = wire.staged.len();
        if n != 0 {
            wire.flush_calls += 1;
            let drained: Vec<_> = wire.staged.drain(..).collect();
            wire.tx.extend(drained);
        }
        Ok(n)
    }
    fn flush_transmit(&mut self) -> std::io::Result<usize> {
        self.flush_rpc_staged()
    }
}

fn make_eth_owner(
    local_ip: Ipv4Addr,
    local_mac: [u8; 6],
    fixed_peer_mac: Option<[u8; 6]>,
    static_neighbor: Option<(Ipv4Addr, [u8; 6])>,
    burst: bool,
) -> (Owner, Arc<Mutex<MockEthWire>>) {
    let wire = Arc::new(Mutex::new(MockEthWire::default()));
    let mut cfg = SocketConfig::new("eth0", local_ip);
    cfg.io.prefix = Some(24);
    cfg.io.next_hop_mac = fixed_peer_mac;
    if let Some((peer_ip, peer_mac)) = static_neighbor {
        cfg.io.neighbors.push((peer_ip.into(), peer_mac));
    }
    cfg.tcp.connection.ecn = false;
    let ext = crate::EthernetPacketIo {
        io: Box::new(MockEthIo::new(wire.clone(), burst)),
        local_mac,
        next_hop_mac: fixed_peer_mac,
    };
    let mut owner = Owner::external_backend(&cfg, ext).unwrap();
    owner.test_now = Some(10_000);
    (owner, wire)
}

fn exchange_eth(
    a: &mut Owner,
    wa: &Arc<Mutex<MockEthWire>>,
    b: &mut Owner,
    wb: &Arc<Mutex<MockEthWire>>,
) {
    for _ in 0..16 {
        let mut moved = false;
        for reverse in [false, true] {
            let (from, wfrom, to, wto) = if reverse {
                (&mut *b, wb, &mut *a, wa)
            } else {
                (&mut *a, wa, &mut *b, wb)
            };
            step_rx(from);
            from.flush_fast_tx().unwrap();
            from.service_egress().unwrap();
            from.events();
            while let Some(frame) = wfrom.lock().unwrap().tx.pop_front() {
                wto.lock().unwrap().rx.push_back(frame);
                step_rx(to);
                moved = true;
            }
        }
        if !moved {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// 1. PacketLayer::Ip (PacketBackend): graduation, RPC rounds, pipelining, delack
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
fn warmup_until_fast(
    a: &mut Owner,
    b: &mut Owner,
    client: u64,
    server: u64,
    cid_a: ConnectionId,
    cid_b: ConnectionId,
) -> u64 {
    let slot_a = cid_a.index() as u32;
    let slot_b = cid_b.index() as u32;
    let mut now = a.now().max(b.now());
    for i in 0..32u8 {
        if a.endpoint.rpc_slot_hot(slot_a).is_some_and(HotRpcConn::fast_ok)
            && b.endpoint.rpc_slot_hot(slot_b).is_some_and(HotRpcConn::fast_ok)
        {
            break;
        }
        now += 100;
        a.test_now = Some(now);
        b.test_now = Some(now);
        assert_eq!(send_slice(a, client, &[i; 32], 0).unwrap(), 32);
        exchange_ip(a, b);
        assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes.len(), 32);
        now += 50;
        a.test_now = Some(now);
        b.test_now = Some(now);
        assert_eq!(send_slice(b, server, &[i ^ 0xff; 32], 0).unwrap(), 32);
        exchange_ip(a, b);
        assert_eq!(a.execute(client, Op::Read(64)).unwrap().bytes.len(), 32);
        a.events();
        b.events();
    }
    // Flush any final delayed ACK once quick-ACK ramp finishes so both sides are idle.
    if let Some(d) = a.next_deadline(now).into_iter().chain(b.next_deadline(now)).min() {
        now = d;
        a.test_now = Some(now);
        b.test_now = Some(now);
        a.on_timeout(now, BUDGET).unwrap();
        b.on_timeout(now, BUDGET).unwrap();
        exchange_ip(a, b);
    }
    a.events();
    b.events();
    now
}

#[cfg(feature = "packet-test")]
#[test]
fn ip_layer_fast_path_graduation_rx_tx_pipelining_and_delayed_ack() {
    for (profile, expect_immediate) in [
        (Profile::Pipeline, true),
        (Profile::Upstream(UpstreamOptions::default()), false),
    ] {
        let (mut a, mut b, client, server, cid_a, cid_b) = connect_ip_pair(profile, true);
        let slot_a = cid_a.index() as u32;
        let slot_b = cid_b.index() as u32;
        let mut now = if expect_immediate {
            assert!(
                a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
                "{profile:?}: client must graduate immediately onto RPC_FAST_OK"
            );
            assert!(
                b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok(),
                "{profile:?}: server must graduate immediately onto RPC_FAST_OK"
            );
            20_000u64
        } else {
            warmup_until_fast(&mut a, &mut b, client, server, cid_a, cid_b)
        };
        assert!(
            a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
            "{profile:?}: client must graduate onto RPC_FAST_OK"
        );
        assert!(
            b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok(),
            "{profile:?}: server must graduate onto RPC_FAST_OK"
        );
        assert!(a.fast.stats.graduations >= 1);
        assert!(b.fast.stats.graduations >= 1);

        // 1. 20 closed-loop RPC rounds via production `Op::Send` (`send_step`) + `Op::Read`.
        let tx_a0 = a.fast.stats.fast_tx_replies;
        let rx_b0 = b.fast.stats.fast_rx_data;
        let tx_b0 = b.fast.stats.fast_tx_replies;
        let rx_a0 = a.fast.stats.fast_rx_data;
        let ho_a0 = a.fast.stats.fast_handoffs;
        let ho_b0 = b.fast.stats.fast_handoffs;
        for round in 0..20u8 {
            now += 100;
            a.test_now = Some(now);
            b.test_now = Some(now);
            let req = [round.wrapping_add(1); 64];
            assert_eq!(send_slice_blocking_step(&mut a, client, &req, 0).unwrap(), 64);
            exchange_ip(&mut a, &mut b);
            assert_eq!(b.execute(server, Op::Read(256)).unwrap().bytes, req);

            now += 50;
            a.test_now = Some(now);
            b.test_now = Some(now);
            let rep = [round.wrapping_add(0x80); 96];
            assert_eq!(send_slice_blocking_step(&mut b, server, &rep, 0).unwrap(), 96);
            exchange_ip(&mut a, &mut b);
            assert_eq!(a.execute(client, Op::Read(256)).unwrap().bytes, rep);
        }
        assert_eq!(a.fast.stats.fast_tx_replies - tx_a0, 20, "{profile:?}");
        assert_eq!(b.fast.stats.fast_rx_data - rx_b0, 20, "{profile:?}");
        assert_eq!(b.fast.stats.fast_tx_replies - tx_b0, 20, "{profile:?}");
        assert_eq!(a.fast.stats.fast_rx_data - rx_a0, 20, "{profile:?}");
        assert_eq!(a.fast.stats.fast_handoffs, ho_a0, "{profile:?}");
        assert_eq!(b.fast.stats.fast_handoffs, ho_b0, "{profile:?}");
        assert_eq!(a.fast.rings_allocated(), (true, true));
        assert_eq!(b.fast.rings_allocated(), (true, true));

        // 2. Pipelined burst with TCP_NODELAY=1: 6 consecutive in-flight fast TXs.
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        a.events();
        assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

        now += 100;
        a.test_now = Some(now);
        b.test_now = Some(now);
        let tx_before = a.fast.stats.fast_tx_replies;
        let rx_before = b.fast.stats.fast_rx_data;
        let ack_before = b.fast.stats.fast_tx_pure_acks;
        for i in 0..6u8 {
            let msg = [0x40 + i; 128];
            assert_eq!(send_slice(&mut a, client, &msg, 0).unwrap(), 128);
        }
        assert_eq!(a.fast.stats.fast_tx_replies - tx_before, 6);
        assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());

        exchange_ip(&mut a, &mut b);
        assert_eq!(b.fast.stats.fast_rx_data - rx_before, 6);
        assert!(
            b.fast.stats.fast_tx_pure_acks > ack_before,
            "{profile:?}: consecutive pipelined RX must emit fast immediate pure ACK"
        );
        assert!(a.fast.stats.fast_rx_acks >= 1);
        assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());
        let got = b.execute(server, Op::Read(4096)).unwrap().bytes;
        assert_eq!(got.len(), 6 * 128);
        for i in 0..6usize {
            assert!(got[i * 128..(i + 1) * 128].iter().all(|&x| x == 0x40 + i as u8));
        }

        // 3. Single unreplied fast RX -> delayed ACK deadline fires cleanly while staying fast.
        now += 100;
        a.test_now = Some(now);
        b.test_now = Some(now);
        assert_eq!(send_slice(&mut a, client, b"delack-check", 0).unwrap(), 12);
        exchange_ip(&mut a, &mut b);
        assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"delack-check");
        if a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight() {
            let due = b
                .next_deadline(now)
                .expect("delayed ACK deadline must be armed in fast delack_ring");
            assert!(due > now);
            a.test_now = Some(due);
            b.test_now = Some(due);
            b.on_timeout(due, BUDGET).unwrap();
            assert!(b.fast.stats.fast_delack_flushes >= 1);
            assert!(
                b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok(),
                "fast delayed ACK flush must preserve RPC_FAST_OK"
            );
            exchange_ip(&mut a, &mut b);
            assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Ethernet: Fixed, Static neighbor, scalar 60B padding, and burst RX/TX
// ---------------------------------------------------------------------------

#[test]
fn ethernet_fixed_and_static_neighbor_fast_path_including_burst_and_60b_padding() {
    let ip_a = Ipv4Addr::new(192, 0, 2, 10);
    let ip_b = Ipv4Addr::new(192, 0, 2, 20);
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x14];

    for (use_static, burst) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut a, wa) = make_eth_owner(
            ip_a,
            mac_a,
            (!use_static).then_some(mac_b),
            use_static.then_some((ip_b, mac_b)),
            burst,
        );
        assert_eq!(a.fast.rings_allocated(), (false, false));
        let (mut b, wb) = make_eth_owner(
            ip_b,
            mac_b,
            (!use_static).then_some(mac_a),
            use_static.then_some((ip_a, mac_a)),
            burst,
        );
        a.fast.in_run_loop = burst;
        b.fast.in_run_loop = burst;

        let listener = new(&mut b, SOCK_NONBLOCK);
        b.execute(listener, Op::Bind(SocketAddr::new(ip_b.into(), 9000)))
            .unwrap();
        b.execute(listener, Op::Listen(4)).unwrap();
        let client = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(
            a.execute(client, Op::Connect(SocketAddr::new(ip_b.into(), 9000)))
                .unwrap_err(),
            EINPROGRESS
        );
        exchange_eth(&mut a, &wa, &mut b, &wb);
        let server = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        a.execute(client, Op::FinishConnect).unwrap();
        a.events();
        b.events();

        let Handle::Connection(cid_a) = a.sockets[&client].handle else {
            panic!("client not connected");
        };
        let Handle::Connection(cid_b) = b.sockets[&server].handle else {
            panic!("server not connected");
        };
        assert!(
            a.endpoint.rpc_slot_hot(cid_a.index() as u32).unwrap().fast_ok(),
            "static={use_static} burst={burst}: client must graduate"
        );
        assert!(
            b.endpoint.rpc_slot_hot(cid_b.index() as u32).unwrap().fast_ok(),
            "static={use_static} burst={burst}: server must graduate"
        );

        // Tiny 4-byte payload exercises Ethernet < 60 B zero-padding (54+4=58 -> 60 B).
        a.test_now = Some(15_000);
        b.test_now = Some(15_000);
        assert_eq!(send_slice(&mut a, client, b"ping", 0).unwrap(), 4);
        a.flush_fast_tx().unwrap();
        {
            let wire_a = wa.lock().unwrap();
            let frame = wire_a.tx.front().expect("tx frame emitted");
            assert_eq!(frame.len(), 60, "short Ethernet fast TX must pad to 60 B");
            assert_eq!(&frame[0..6], &mac_b);
            assert_eq!(&frame[6..12], &mac_a);
            if burst {
                assert!(wire_a.staged_calls >= 1);
                assert!(wire_a.flush_calls >= 1);
            }
        }
        exchange_eth(&mut a, &wa, &mut b, &wb);
        assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"ping");
        assert!(a.fast.stats.fast_tx_replies >= 1);
        assert!(b.fast.stats.fast_rx_data >= 1);
        assert!(a.fast.rings_allocated().0);
        if burst {
            assert!(wb.lock().unwrap().burst_rx_calls >= 1);
        }

        // Send reply back + interleave a cold Ethernet frame (bogus EtherType)
        // ahead of a fast frame in the same burst to verify FIFO + promote path.
        b.test_now = Some(15_100);
        a.test_now = Some(15_100);
        if burst {
            let mut non_ip = vec![0u8; 60];
            non_ip[0..6].copy_from_slice(&mac_a);
            non_ip[6..12].copy_from_slice(&mac_b);
            non_ip[12..14].copy_from_slice(&[0x08, 0x06]); // ARP (non-IPv4 cold frame)
            wa.lock().unwrap().rx.push_back(non_ip);
        }
        assert_eq!(send_slice(&mut b, server, b"pong-reply", 0).unwrap(), 10);
        exchange_eth(&mut a, &wa, &mut b, &wb);
        assert_eq!(a.execute(client, Op::Read(64)).unwrap().bytes, b"pong-reply");
        assert!(b.fast.stats.fast_tx_replies >= 1);
        assert!(a.fast.stats.fast_rx_data >= 1);
        if burst {
            assert!(wa.lock().unwrap().promote_calls >= 1);
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Mid-flight loss recovery (OOO/SACK + PTO timeout) & automatic re-graduation
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
#[test]
fn mid_flight_packet_loss_recovery_and_automatic_regraduation() {
    let (mut a, mut b, client, server, cid_a, cid_b) = connect_ip_pair(Profile::Sack, true);
    let slot_a = cid_a.index() as u32;
    let slot_b = cid_b.index() as u32;
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    a.events();
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

    // Emit 6 pipelined fast segments; drop segment #2 so seg3 ACKs seg1 and
    // seg4..seg6 produce 3 SACK dupACKs firing Fast Retransmit without RTO backoff.
    let mut now = 20_000u64;
    a.test_now = Some(now);
    b.test_now = Some(now);
    let segs = [
        vec![0x11u8; 200],
        vec![0x22u8; 200],
        vec![0x33u8; 200],
        vec![0x44u8; 200],
        vec![0x55u8; 200],
        vec![0x66u8; 200],
    ];
    for s in &segs {
        assert_eq!(send_slice(&mut a, client, s, 0).unwrap(), 200);
    }
    assert_eq!(a.fast.stats.fast_tx_replies, 6);

    let mut wire_pkts = Vec::new();
    while let Ok(pkt) = a.execute(0, Op::Capture(65535)) {
        wire_pkts.push(pkt.bytes);
    }
    assert_eq!(wire_pkts.len(), 6);

    // Deliver seg1, DROP seg2, then deliver seg3..seg6 one-by-one so receiver
    // emits 3 separate SACK dupACKs firing immediate Fast Retransmit of seg2.
    b.execute(0, Op::Inject(wire_pkts[0].clone())).unwrap();
    step_rx(&mut b);
    for pkt in &wire_pkts[2..] {
        now += 200;
        a.test_now = Some(now);
        b.test_now = Some(now);
        b.execute(0, Op::Inject(pkt.clone())).unwrap();
        exchange_ip(&mut a, &mut b);
    }
    assert!(b.fast.stats.fast_handoffs >= 1, "OOO must hand off receiver to cold");
    assert!(a.fast.stats.fast_handoffs >= 1, "loss must hand off sender flights to cold");

    // Verify exact byte-for-byte reassembled stream on receiver.
    let received = b.execute(server, Op::Read(4096)).unwrap().bytes;
    let mut expected = Vec::new();
    for s in &segs {
        expected.extend_from_slice(s);
    }
    assert_eq!(received, expected);

    // Finish any post-read window/ACK exchange and verify automatic re-graduation.
    if let Some(d) = b.next_deadline(now) {
        now = d;
        a.test_now = Some(now);
        b.test_now = Some(now);
        b.on_timeout(now, BUDGET).unwrap();
    }
    exchange_ip(&mut a, &mut b);
    a.events();
    b.events();
    assert!(
        a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "sender must automatically re-graduate after loss recovery"
    );
    assert!(
        b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok(),
        "receiver must automatically re-graduate after OOO drain"
    );
    let tx_before = a.fast.stats.fast_tx_replies;
    let rx_before = b.fast.stats.fast_rx_data;
    now += 100;
    a.test_now = Some(now);
    b.test_now = Some(now);
    assert_eq!(send_slice(&mut a, client, b"post-recovery", 0).unwrap(), 13);
    exchange_ip(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"post-recovery");
    assert_eq!(a.fast.stats.fast_tx_replies, tx_before + 1);
    assert_eq!(b.fast.stats.fast_rx_data, rx_before + 1);

    // Also verify single-flight PTO timeout promotion -> retransmit -> re-graduation!
    now += 100;
    a.test_now = Some(now);
    b.test_now = Some(now);
    assert_eq!(send_slice(&mut a, client, b"pto-loss", 0).unwrap(), 8);
    // Drop the sole wire packet.
    let dropped = a.execute(0, Op::Capture(65535)).unwrap().bytes;
    assert_eq!(ip_tcp_payload(&dropped), b"pto-loss");
    let pto = a
        .next_deadline(now)
        .expect("fast flight PTO deadline must be exposed by next_deadline");
    assert!(pto > now);
    a.test_now = Some(pto);
    b.test_now = Some(pto);
    a.on_timeout(pto, BUDGET).unwrap();
    assert!(
        a.fast.stats.fast_pto_promotions >= 1,
        "expired fast flight must promote to cold loss timer"
    );
    // Profile::Sack has TLP disabled, so PTO promotion hands ownership to cold's
    // exact RTO timer (`rto_deadline`); advance to cold's RTO deadline to fire
    // the retransmission.
    let mut rec_now = pto;
    if let Some(rto) = a.next_deadline(rec_now) {
        rec_now = rto;
        a.test_now = Some(rec_now);
        b.test_now = Some(rec_now);
        a.on_timeout(rec_now, BUDGET).unwrap();
    }
    exchange_ip(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"pto-loss");
    // Flush delayed ACK for the RTO-retransmitted segment. Under `Profile::Sack`
    // (no timestamps, `rto_min_us = 1s`), Karn's algorithm retains the 2s backed-off
    // RTO until one clean original RTT sample refreshes SRTT/RTO back <= 1.048s;
    // verify the very next clean exchange clears RTO backoff and re-graduates!
    let ack_due = b.next_deadline(rec_now).unwrap_or(rec_now + 250_000);
    a.test_now = Some(ack_due);
    b.test_now = Some(ack_due);
    b.on_timeout(ack_due, BUDGET).unwrap();
    exchange_ip(&mut a, &mut b);
    let post_now = ack_due + 100;
    a.test_now = Some(post_now);
    b.test_now = Some(post_now);
    assert_eq!(send_slice(&mut a, client, b"post-pto", 0).unwrap(), 8);
    exchange_ip(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"post-pto");
    let ack2 = b.next_deadline(post_now).unwrap_or(post_now + 250_000);
    a.test_now = Some(ack2);
    b.test_now = Some(ack2);
    b.on_timeout(ack2, BUDGET).unwrap();
    exchange_ip(&mut a, &mut b);
    a.events();
    assert!(
        a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "sender must automatically re-graduate after PTO/RTO recovery clears backoff"
    );
}

// ---------------------------------------------------------------------------
// 4. P0 #263 §2.1: TxOutcome::Rejected never advances snd_nxt or arms timers
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
#[test]
fn local_reject_two_step_never_advances_snd_nxt_and_falls_back_to_cold_egress() {
    let (mut a, mut b, client, server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
    let slot_a = cid_a.index() as u32;
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

    let snd_nxt_before = a.endpoint.rpc_slot_hot(slot_a).unwrap().snd_nxt;
    assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());

    // Arm local_reject so PacketBackend::transmit returns TxOutcome::Rejected.
    a.execute(0, Op::LocalResourceReject(true)).unwrap();
    let payload = [0xABu8; 80];
    assert_eq!(send_slice(&mut a, client, &payload, 0).unwrap(), 80);

    // 2-step prepare drop: fast_tx_rejected == 1, fast_tx_replies == 0, handoff to cold!
    assert_eq!(a.fast.stats.fast_tx_rejected, 1);
    assert_eq!(a.fast.stats.fast_tx_replies, 0);
    assert!(a.fast.stats.fast_handoffs >= 1);
    assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());
    assert!(
        a.packets.as_ref().unwrap().output.is_empty(),
        "rejected transmit must put 0 packets on the wire"
    );

    // Drive cold Egress while still rejected -> cold handles local_refusals cleanly.
    a.service_egress().unwrap();
    assert!(a.packets.as_ref().unwrap().output.is_empty());

    // Lift local_reject -> advance across cold local-repair deadlines until
    // cold Egress transmits exact original payload with original SEQ!
    a.execute(0, Op::LocalResourceReject(false)).unwrap();
    let mut now = a.now();
    let mut wire = None;
    for _ in 0..4 {
        if let Ok(pkt) = a.execute(0, Op::Capture(65535)) {
            wire = Some(pkt.bytes);
            break;
        }
        let next = a
            .next_deadline(now)
            .expect("cold local_refusals repair timer must be armed");
        now = next;
        a.test_now = Some(now);
        b.test_now = Some(now);
        a.on_timeout(now, BUDGET).unwrap();
        a.service_egress().unwrap();
    }
    let wire = wire.expect("cold Egress must emit segment once local_reject clears");
    assert_eq!(
        ip_tcp_header(&wire).sequence,
        snd_nxt_before,
        "Rejected fast prepare must NEVER advance snd_nxt"
    );
    assert_eq!(ip_tcp_payload(&wire), payload);

    // Deliver to peer, ACK back, verify delivery and re-graduation.
    b.execute(0, Op::Inject(wire)).unwrap();
    step_rx(&mut b);
    assert_eq!(b.execute(server, Op::Read(128)).unwrap().bytes, payload);
    let ack_due = b.next_deadline(now).unwrap_or(now + 250_000);
    a.test_now = Some(ack_due);
    b.test_now = Some(ack_due);
    b.on_timeout(ack_due, BUDGET).unwrap();
    exchange_ip(&mut a, &mut b);
    a.events();
    assert!(
        a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "connection must re-graduate cleanly after local_reject clears"
    );
}

// ---------------------------------------------------------------------------
// 5. POSIX edge ops, Nagle, SO_LINGER, graceful Close w/ unread RX, EPOLLET, gates
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
#[test]
fn posix_edge_ops_peek_efault_inq_tcp_info_epollet_and_nagle() {
    let (mut a, mut b, client, server, cid_a, cid_b) = connect_ip_pair(Profile::Pipeline, true);
    let slot_a = cid_a.index() as u32;
    let slot_b = cid_b.index() as u32;

    // Enable TCP_INQ on server before fast RX; verify it stays fast-eligible.
    b.execute(server, Op::Set(IPPROTO_TCP, TCP_INQ, 1)).unwrap();
    b.events();
    assert!(b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());

    // Capture initial ReadyChanges cursor on server.
    let initial = b.execute(0, Op::ReadyChanges(0, vec![server])).unwrap();
    let since = initial.timeout_us;
    let gen0_before = b.sockets[&server].readiness_generations[0];

    // Send 1st small write with Nagle ON (`nodelay == false`): idle -> MUST hit fast path!
    assert!(!a.sockets[&client].nodelay);
    assert_eq!(send_slice(&mut a, client, b"hello-fast", 0).unwrap(), 10);
    assert_eq!(a.fast.stats.fast_tx_replies, 1);
    // 2nd small write while 1st is unacked with Nagle ON -> MUST hold on cold (RFC 896)!
    assert_eq!(send_slice(&mut a, client, b"held", 0).unwrap(), 4);
    assert_eq!(a.fast.stats.fast_tx_replies, 1);
    assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());
    a.service_egress().unwrap();
    assert_eq!(
        a.packets.as_ref().unwrap().output.len(),
        1,
        "RFC 896 Nagle must hold 2nd sub-MSS write while 1st is unacked"
    );

    // Deliver 1st segment to server (hits fast RX!).
    let pkt1 = a.execute(0, Op::Capture(65535)).unwrap().bytes;
    b.execute(0, Op::Inject(pkt1)).unwrap();
    step_rx(&mut b);
    assert_eq!(b.fast.stats.fast_rx_data, 1);

    // EPOLLET readiness generation & ReadyChanges parity.
    assert_ne!(b.sockets[&server].readiness_generations[0], gen0_before);
    let changes = b.execute(0, Op::ReadyChanges(since, vec![])).unwrap();
    let entry = changes
        .ready
        .iter()
        .find(|&&(id, _, _)| id == server)
        .expect("server must appear in ReadyChanges after fast RX");
    assert_ne!(entry.1 & EPOLLIN, 0);

    // FIONREAD (`Op::Available`), `Op::Inq`, `Op::Peek`, `Op::RxTimestamp`, `TCP_MAXSEG`.
    assert_eq!(b.execute(server, Op::Available).unwrap().value, 10);
    let inq = b.execute(server, Op::Inq(0)).unwrap();
    assert_eq!(inq.timeout_us, 1);
    assert_eq!(inq.value, 10);
    assert_eq!(b.execute(server, Op::Peek(10)).unwrap().bytes, b"hello-fast");
    assert_eq!(b.execute(server, Op::Available).unwrap().value, 10);
    assert!(b.execute(server, Op::RxTimestamp(10)).unwrap().bytes.is_empty());
    assert_eq!(b.execute(server, Op::RxTimestamp(11)).unwrap_err(), EINVAL);
    assert_eq!(
        b.execute(server, Op::Get(IPPROTO_TCP, TCP_MAXSEG)).unwrap().value,
        i32::from(b.endpoint.rpc_slot_hot(slot_b).unwrap().mss)
    );
    assert!(
        b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok(),
        "Available/Inq/Peek/RxTimestamp/TCP_MAXSEG must NOT demote RPC_FAST_OK"
    );

    // Op::ReadTo with PROT_NONE fault must return EFAULT and consume 0 bytes!
    let fault = unsafe {
        mmap(
            ptr::null_mut(),
            4096,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(fault, MAP_FAILED);
    let err = b
        .execute(
            server,
            Op::ReadTo(10, 0, vec![(fault as usize, 10)], Vec::new()),
        )
        .unwrap_err();
    unsafe { munmap(fault, 4096) };
    assert_eq!(err, EFAULT);
    assert_eq!(
        b.execute(server, Op::Available).unwrap().value,
        10,
        "EFAULT in fast ReadTo must leave all 10 bytes intact"
    );

    // Drain cleanly via Op::Read and verify TCP_INFO syncs live state.
    assert_eq!(b.execute(server, Op::Read(10)).unwrap().bytes, b"hello-fast");
    assert_eq!(b.execute(server, Op::Available).unwrap().value, 0);
    let info_bytes = b.execute(server, Op::Transport(1)).unwrap().bytes;
    assert!(!info_bytes.is_empty());
    assert!(!b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());
}

#[cfg(feature = "packet-test")]
#[test]
fn posix_linger_abort_graceful_close_unread_rx_and_option_gates() {
    // 1. SO_LINGER(1, 0) abort after fast TX emits RST with exact live hot.snd_nxt.
    {
        let (mut a, mut b, client, _server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
        let slot_a = cid_a.index() as u32;
        assert_eq!(send_slice(&mut a, client, b"live-seq-payload", 0).unwrap(), 16);
        assert_eq!(a.fast.stats.fast_tx_replies, 1);
        let live_snd_nxt = a.endpoint.rpc_slot_hot(slot_a).unwrap().snd_nxt;
        let data_pkt = a.execute(0, Op::Capture(65535)).unwrap().bytes;
        assert_eq!(
            ip_tcp_header(&data_pkt).sequence.wrapping_add(16),
            live_snd_nxt
        );
        a.execute(client, Op::SetLinger(1, 0)).unwrap();
        a.execute(client, Op::Close).unwrap();
        a.service_egress().unwrap();
        let rst = a.execute(0, Op::Capture(65535)).unwrap().bytes;
        let h = ip_tcp_header(&rst);
        assert_ne!(h.flags & ntcp::wire::RST, 0);
        assert_eq!(
            h.sequence, live_snd_nxt,
            "SO_LINGER abort RST must carry live hot.snd_nxt"
        );
        let _ = &mut b;
    }

    // 2. Graceful Close with unread fast RX injects unread bytes -> Linux tcp_close RST.
    {
        let (mut a, mut b, client, server, _, cid_b) = connect_ip_pair(Profile::Pipeline, true);
        assert_eq!(send_slice(&mut a, client, b"unread-fast-rx", 0).unwrap(), 14);
        let data_pkt = a.execute(0, Op::Capture(65535)).unwrap().bytes;
        b.execute(0, Op::Inject(data_pkt)).unwrap();
        step_rx(&mut b);
        assert_eq!(b.fast.stats.fast_rx_data, 1);
        assert_eq!(b.fast_readable_bytes(cid_b), 14);

        b.execute(server, Op::Close).unwrap();
        b.service_egress().unwrap();
        let rst = b.execute(0, Op::Capture(65535)).unwrap().bytes;
        let h = ip_tcp_header(&rst);
        assert_ne!(
            h.flags & ntcp::wire::RST,
            0,
            "graceful Close with unread fast RX must inject into cold and emit RST"
        );
    }

    // 3. Disqualifying POSIX socket options demote and stay off fast path.
    let gates: &[(i32, i32, i32)] = &[
        (IPPROTO_TCP, TCP_CORK, 1),
        (SOL_SOCKET, SO_KEEPALIVE, 1),
        (IPPROTO_TCP, TCP_USER_TIMEOUT, 5000),
        (SOL_SOCKET, SO_MARK, 7),
        (IPPROTO_IP, IP_TOS, 0x20),
        (IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT),
        (IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4096),
    ];
    for &(level, name, val) in gates {
        let (mut a, mut b, client, server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
        let slot_a = cid_a.index() as u32;
        assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

        a.execute(client, Op::Set(level, name, val)).unwrap();
        a.events();
        assert!(
            !a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
            "option ({level}, {name})={val} must demote and block re-graduation"
        );
        // Send a packet and verify option effect on wire (e.g., DF=0 for PMTUDISC_DONT, mark=7 for SO_MARK).
        let before_fast = a.fast.stats.fast_tx_replies;
        if name != TCP_CORK {
            assert_eq!(send_slice(&mut a, client, b"cold-opt", 0).unwrap(), 8);
            assert_eq!(
                a.fast.stats.fast_tx_replies, before_fast,
                "option ({level}, {name})={val} must stay on cold TX"
            );
            a.service_egress().unwrap();
            let (reply, mark) = a.packets.as_mut().unwrap().output.pop_front().unwrap();
            if (level, name) == (IPPROTO_IP, IP_MTU_DISCOVER) {
                assert_eq!(reply.bytes[6] & 0x40, 0, "IP_PMTUDISC_DONT must clear DF");
            }
            if (level, name) == (SOL_SOCKET, SO_MARK) {
                assert_eq!(mark, 7, "SO_MARK must propagate to backend");
            }
            if (level, name) == (IPPROTO_IP, IP_TOS) {
                assert_eq!(reply.bytes[1] & !3, 0x20, "IP_TOS must appear in IPv4 header");
            }
            b.execute(0, Op::Inject(reply.bytes)).unwrap();
            step_rx(&mut b);
            assert_eq!(b.execute(server, Op::Read(32)).unwrap().bytes, b"cold-opt");
        }
    }

    // 4. SO_MARK on socket 2 must NOT leak onto fast TX of unmarked socket 1!
    {
        let (mut a, mut b, client1, server1, cid_a1, _) = connect_ip_pair(Profile::Pipeline, true);
        let s2 = new(&mut a, SOCK_NONBLOCK);
        a.execute(s2, Op::Set(SOL_SOCKET, SO_MARK, 99)).unwrap();
        assert!(a.backend_mark_nonzero);
        assert!(a.endpoint.rpc_slot_hot(cid_a1.index() as u32).unwrap().fast_ok());
        assert_eq!(send_slice(&mut a, client1, b"unmarked", 0).unwrap(), 8);
        assert_eq!(a.fast.stats.fast_tx_replies, 1);
        assert!(!a.backend_mark_nonzero);
        let (reply, mark) = a.packets.as_mut().unwrap().output.pop_front().unwrap();
        assert_eq!(mark, 0, "fast TX on unmarked socket must reset backend mark to 0");
        b.execute(0, Op::Inject(reply.bytes)).unwrap();
        step_rx(&mut b);
        assert_eq!(b.execute(server1, Op::Read(32)).unwrap().bytes, b"unmarked");
    }

    // 5. Shutdown(SHUT_WR) hands off cleanly and sends FIN after fast flights.
    {
        let (mut a, mut b, client, server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
        assert_eq!(send_slice(&mut a, client, b"before-fin", 0).unwrap(), 10);
        assert_eq!(a.fast.stats.fast_tx_replies, 1);
        a.execute(client, Op::Shutdown(SHUT_WR)).unwrap();
        assert!(!a.endpoint.rpc_slot_hot(cid_a.index() as u32).unwrap().fast_ok());
        exchange_ip(&mut a, &mut b);
        assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"before-fin");
        assert!(b.execute(server, Op::Read(64)).unwrap().bytes.is_empty());
    }
}

// ---------------------------------------------------------------------------
// 6. Config default ON / opt-out `rpc_fast = false` + lazy zero allocation
// ---------------------------------------------------------------------------

#[test]
fn rpc_fast_config_parse_and_default_on() {
    assert!(crate::SocketPolicy::default().rpc_fast);
    let base = "io.interface = tun0\nio.address = 192.0.2.1\n";
    let default_cfg = SocketConfig::parse(base).unwrap();
    assert!(default_cfg.socket.rpc_fast);
    let off_cfg = SocketConfig::parse(&format!("{base}socket.rpc_fast = false\n")).unwrap();
    assert!(!off_cfg.socket.rpc_fast);
    let on_cfg = SocketConfig::parse(&format!("{base}socket.rpc_fast = true\n")).unwrap();
    assert!(on_cfg.socket.rpc_fast);
    assert!(SocketConfig::parse(&format!("{base}socket.rpc_fast = maybe\n")).is_err());
}

#[cfg(feature = "packet-test")]
#[test]
fn rpc_fast_opt_out_and_ipv6_allocate_zero_rings() {
    // With `rpc_fast = false`, zero graduations and zero ring allocations.
    let (mut a, mut b, client, server, cid_a, cid_b) =
        connect_ip_pair(Profile::Upstream(UpstreamOptions::default()), false);
    assert!(!a.fast.is_initialized());
    assert!(!b.fast.is_initialized());
    assert_eq!(a.fast.rings_allocated(), (false, false));
    assert_eq!(b.fast.rings_allocated(), (false, false));
    assert!(!a.endpoint.rpc_slot_hot(cid_a.index() as u32).unwrap().fast_ok());
    assert!(!b.endpoint.rpc_slot_hot(cid_b.index() as u32).unwrap().fast_ok());

    assert_eq!(send_slice(&mut a, client, b"cold-only-rpc", 0).unwrap(), 13);
    exchange_ip(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"cold-only-rpc");
    assert_eq!(a.fast.stats.graduations, 0);
    assert_eq!(b.fast.stats.graduations, 0);
    assert_eq!(a.fast.stats.fast_tx_replies, 0);
    assert_eq!(b.fast.stats.fast_rx_data, 0);
    assert!(!a.fast.is_initialized());
    assert!(!b.fast.is_initialized());
    assert_eq!(a.fast.rings_allocated(), (false, false));
    assert_eq!(b.fast.rings_allocated(), (false, false));

    // IPv6 with `rpc_fast = true` also allocates zero rings.
    let v6_a = Owner::packet_with_options(
        (
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Profile::Upstream(UpstreamOptions::default()),
        ),
        Options::default(),
    )
    .unwrap();
    assert!(v6_a.socket_policy.rpc_fast);
    assert!(!v6_a.fast_enabled());
    assert!(!v6_a.fast.is_initialized());
    assert_eq!(v6_a.fast.rings_allocated(), (false, false));
}

// ---------------------------------------------------------------------------
// 7. ICMP PTB on quiescent-PMTUD fast flight (#270 #2 / #271 §3)
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
fn build_ipv4_icmp_ptb(quoted_ip: &[u8], next_hop_mtu: u16) -> Vec<u8> {
    fn internet_csum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut chunks = data.chunks_exact(2);
        for c in &mut chunks {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let Some(&b) = chunks.remainder().first() {
            sum += u32::from(u16::from_be_bytes([b, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    let quote_len = quoted_ip.len().min(28);
    let total_len = 20 + 8 + quote_len;
    let mut pkt = vec![0u8; total_len];
    // Outer IPv4 header: router 192.0.2.254 -> original sender quoted_ip[12..16].
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMPv4
    pkt[12..16].copy_from_slice(&[192, 0, 2, 254]);
    pkt[16..20].copy_from_slice(&quoted_ip[12..16]);
    let ip_csum = internet_csum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    // ICMPv4 Type 3 (Dest Unreach), Code 4 (Fragmentation Needed), Next-Hop MTU.
    pkt[20] = 3;
    pkt[21] = 4;
    pkt[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
    pkt[28..28 + quote_len].copy_from_slice(&quoted_ip[..quote_len]);
    let icmp_csum = internet_csum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

#[cfg(feature = "packet-test")]
#[test]
fn icmp_ptb_on_quiescent_pmtud_fast_flight_syncs_and_lowers_mss() {
    let profile = Profile::Upstream(UpstreamOptions {
        pmtud1500: true,
        ..UpstreamOptions::default()
    });
    let (mut a, mut b, client, server, cid_a, cid_b) = connect_ip_pair(profile, true);
    let slot_a = cid_a.index() as u32;
    let mut now = warmup_until_fast(&mut a, &mut b, client, server, cid_a, cid_b);
    assert!(
        a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "quiescent PMTUD=1500 connection must graduate onto RPC_FAST_OK"
    );

    // Emit a live 1400 B fast-path flight (1452 B IPv4 packet > 1200 B PTB MTU).
    now += 100;
    a.test_now = Some(now);
    b.test_now = Some(now);
    let tx_before = a.fast.stats.fast_tx_replies;
    let payload = [0x5Au8; 1400];
    assert_eq!(send_slice(&mut a, client, &payload, 0).unwrap(), 1400);
    assert_eq!(a.fast.stats.fast_tx_replies, tx_before + 1);
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());
    let wire = a.execute(0, Op::Capture(65535)).unwrap().bytes;
    assert_eq!(wire.len(), 1452);

    // Deliver ICMPv4 Fragmentation Needed (MTU = 1200) quoting the live fast flight.
    let ptb = build_ipv4_icmp_ptb(&wire, 1200);
    a.execute(0, Op::Inject(ptb)).unwrap();
    step_rx(&mut a);

    // `sync_fast_for_icmp_bytes` synced the live flight into `pmtud.sent` BEFORE
    // `Host::input_icmp_datagram`, so PMTUD accepts the PTB and lowers MSS.
    assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());
    let mss_after = a.endpoint.transport_info(cid_a).unwrap().mss;
    assert!(
        mss_after <= 1160,
        "ICMP PTB (MTU=1200) on fast-armed quiescent-PMTUD flight must lower MSS (got {mss_after})"
    );
    // Retransmission under reduced MTU delivers the exact 1400 B payload intact
    // across PTB-sized segments (<= 1200 B each).
    let mut got = Vec::new();
    for _ in 0..4 {
        exchange_ip(&mut a, &mut b);
        if let Ok(r) = b.execute(server, Op::Read(4096)) {
            got.extend_from_slice(&r.bytes);
        }
        if got.len() >= payload.len() {
            break;
        }
        if let Some(d) = a.next_deadline(now).into_iter().chain(b.next_deadline(now)).min() {
            now = d;
            a.test_now = Some(now);
            b.test_now = Some(now);
            a.on_timeout(now, BUDGET).unwrap();
            b.on_timeout(now, BUDGET).unwrap();
        }
    }
    assert_eq!(got, payload);
}
