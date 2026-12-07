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
    block_flush: bool,
    inject_null_desc_next: bool,
    promote_invalid_data_tokens: Vec<u32>,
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
        let inject_null = core::mem::take(&mut wire.inject_null_desc_next);
        let mut idx = 0usize;
        if inject_null && idx < out.len() {
            out[idx] = RxBurstSlot {
                data: core::ptr::null(),
                len: 0,
                l3_good: false,
                l4_good: false,
                slot_token: u32::MAX,
                rss_hash: 0,
                fdir_mark: 0,
            };
            idx += 1;
        }
        for (i, frame) in self.active_rx.iter().enumerate() {
            if idx >= out.len() {
                break;
            }
            out[idx] = RxBurstSlot {
                data: frame.as_ptr(),
                len: frame.len() as u16,
                l3_good: false,
                l4_good: false,
                slot_token: i as u32,
                rss_hash: 0,
                fdir_mark: 0,
            };
            idx += 1;
        }
        Ok(idx)
    }
    fn release_rx_burst(&mut self, _count: usize) {
        self.active_rx.clear();
    }
    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> std::io::Result<Option<(RxFrame, ntcp_io::ReceivedPacket)>> {
        {
            let mut wire = self.wire.lock().unwrap();
            if let Some(pos) = wire
                .promote_invalid_data_tokens
                .iter()
                .position(|&t| t == slot_token)
            {
                wire.promote_invalid_data_tokens.remove(pos);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "transient corrupt burst slot",
                ));
            }
        }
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
        if wire.block_flush {
            return Ok(wire.staged.len());
        }
        let n = wire.staged.len();
        if n != 0 {
            wire.flush_calls += 1;
            let drained: Vec<_> = wire.staged.drain(..).collect();
            wire.tx.extend(drained);
        }
        Ok(wire.staged.len())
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
    cfg.socket.rpc_fast = true;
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
    let expected_default = !ntcp_rpc_fast::rpc_fast_env_disabled();
    assert_eq!(crate::SocketPolicy::default().rpc_fast, expected_default);
    let base = "io.interface = tun0\nio.address = 192.0.2.1\n";
    let default_cfg = SocketConfig::parse(base).unwrap();
    assert_eq!(default_cfg.socket.rpc_fast, expected_default);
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
    let mut v6_a = Owner::packet_with_options(
        (
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Profile::Upstream(UpstreamOptions::default()),
        ),
        Options::default(),
    )
    .unwrap();
    assert_eq!(
        v6_a.socket_policy.rpc_fast,
        !ntcp_rpc_fast::rpc_fast_env_disabled()
    );
    v6_a.socket_policy.rpc_fast = true;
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

// ---------------------------------------------------------------------------
// 8. #277/#278 audit regressions: ICMP 0-flight pure ACK, small SO_RCVBUF &
//    partial-read & rejected window-update ACK, burst null/transient error &
//    staged flush retry, OOM input drop, and 2-strike Bulk hysteresis
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
fn build_ipv4_icmp_error(quoted_ip: &[u8], kind: u8, code: u8) -> Vec<u8> {
    let mut pkt = build_ipv4_icmp_ptb(quoted_ip, 0);
    pkt[20] = kind;
    pkt[21] = code;
    pkt[22..28].fill(0);
    let mut sum: u32 = 0;
    let mut chunks = pkt[20..].chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([b, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let icmp_csum = !(sum as u16);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

#[cfg(feature = "packet-test")]
#[test]
fn icmp_unreachable_quoting_zero_flight_pure_ack_syncs_and_reports_so_error() {
    let (mut a, mut b, client, server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
    let slot_a = cid_a.index() as u32;
    let mut now = 20_000u64;
    a.test_now = Some(now);
    b.test_now = Some(now);

    // Advance fast-path `snd_nxt` past frozen cold `snd_nxt`, then finish the round
    // so `a` has `has_flight() == false` with `hot.snd_nxt > cold_snd_nxt`.
    assert_eq!(send_slice(&mut a, client, b"advance-seq-space", 0).unwrap(), 17);
    exchange_ip(&mut a, &mut b);
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"advance-seq-space");
    assert_eq!(send_slice(&mut b, server, b"trigger-pure-ack", 0).unwrap(), 16);
    exchange_ip(&mut a, &mut b);
    assert_eq!(a.execute(client, Op::Read(64)).unwrap().bytes, b"trigger-pure-ack");

    // Let `a`'s fast delayed-ACK timer fire a 0-flight pure ACK carrying `seq == hot.snd_nxt`.
    let due = a.next_deadline(now).expect("fast delack must be armed");
    now = due;
    a.test_now = Some(now);
    b.test_now = Some(now);
    a.on_timeout(now, BUDGET).unwrap();
    let pure_ack = a.execute(0, Op::Capture(65535)).unwrap().bytes;
    assert!(ip_tcp_payload(&pure_ack).is_empty());
    let hot_a = *a.endpoint.rpc_slot_hot(slot_a).unwrap();
    assert!(hot_a.fast_ok());
    assert!(!hot_a.has_flight());
    assert_eq!(ip_tcp_header(&pure_ack).sequence, hot_a.snd_nxt);

    // Deliver ICMPv4 Host Unreachable (Type 3, Code 1) quoting that 0-flight pure ACK.
    let icmp = build_ipv4_icmp_error(&pure_ack, 3, 1);
    a.execute(0, Op::Inject(icmp)).unwrap();
    step_rx(&mut a);
    assert!(
        !a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "ICMP quoting 0-flight seq == snd_nxt must sync fast slot to cold"
    );
    assert_eq!(
        a.execute(client, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value,
        EHOSTUNREACH,
        "ICMP Host Unreachable quoting 0-flight pure ACK must surface EHOSTUNREACH"
    );
}

#[cfg(feature = "packet-test")]
fn connect_ip_pair_with_server_rcvbuf(
    profile: Profile,
    rpc_fast: bool,
    server_rcvbuf: i32,
) -> (Owner, Owner, u64, u64, ConnectionId, ConnectionId) {
    let mut a = make_packet_owner(1, profile, rpc_fast);
    let mut b = make_packet_owner(2, profile, rpc_fast);
    let listener = new(&mut b, SOCK_NONBLOCK);
    b.execute(listener, Op::Set(SOL_SOCKET, SO_RCVBUF, server_rcvbuf))
        .unwrap();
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

#[cfg(feature = "packet-test")]
#[test]
fn fast_read_window_update_small_rcvbuf_partial_read_and_rejected_ack_survival() {
    // (a) Small SO_RCVBUF (2048 B -> `window_threshold = 1024 < mss = 1460`):
    //     reading 1100 B after delayed ACK must emit an immediate window-update ACK.
    {
        let (mut a, mut b, client, server, _, cid_b) =
            connect_ip_pair_with_server_rcvbuf(Profile::Pipeline, true, 2048);
        let slot_b = cid_b.index() as u32;
        assert!(b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());
        assert_eq!(
            b.endpoint.rpc_slot_hot(slot_b).unwrap().hot_flags & (1 << 29),
            0,
            "SO_RCVBUF=2048 must exercise window_threshold < mss (!RPC_FLAG_WND_THRESH_IS_MSS)"
        );
        let mut now = 20_000u64;
        a.test_now = Some(now);
        b.test_now = Some(now);

        let data = [0x33u8; 1100];
        assert_eq!(send_slice(&mut a, client, &data, 0).unwrap(), 1100);
        exchange_ip(&mut a, &mut b);
        assert!(b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());

        // Flush `b`'s delayed ACK BEFORE application reads so `b` advertises a shrunk window
        // and clears `RPC_FLAG_ACK_PENDING`.
        let due = b.next_deadline(now).expect("delayed ACK timer");
        now = due;
        a.test_now = Some(now);
        b.test_now = Some(now);
        b.on_timeout(now, BUDGET).unwrap();
        let shrunk_ack = b.execute(0, Op::Capture(65535)).unwrap().bytes;
        let shrunk_wnd = ip_tcp_header(&shrunk_ack).window;
        assert!(shrunk_wnd < 2048, "shrunk window expected before read (got {shrunk_wnd})");

        // Full read of 1100 B (>= window_threshold 1024, < mss 1460) must immediately emit
        // a fast window-update ACK reopening the receive window.
        assert_eq!(b.execute(server, Op::Read(2048)).unwrap().bytes, data);
        let upd_ack = b
            .execute(0, Op::Capture(65535))
            .expect("small SO_RCVBUF read >= window_threshold must emit immediate window-update ACK")
            .bytes;
        assert!(
            ip_tcp_header(&upd_ack).window > shrunk_wnd,
            "window-update ACK must advance window ({} > {})",
            ip_tcp_header(&upd_ack).window,
            shrunk_wnd
        );
    }

    // (b) Rejected fast window-update ACK must survive via cold `Endpoint::read` -> `service_egress`.
    {
        let (mut a, mut b, client, server, _, cid_b) =
            connect_ip_pair_with_server_rcvbuf(Profile::Pipeline, true, 2048);
        let slot_b = cid_b.index() as u32;
        assert!(b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());
        let mut now = 20_000u64;
        a.test_now = Some(now);
        b.test_now = Some(now);

        let data = [0x44u8; 1100];
        assert_eq!(send_slice(&mut a, client, &data, 0).unwrap(), 1100);
        exchange_ip(&mut a, &mut b);
        let due = b.next_deadline(now).unwrap();
        now = due;
        a.test_now = Some(now);
        b.test_now = Some(now);
        b.on_timeout(now, BUDGET).unwrap();
        let shrunk_ack = b.execute(0, Op::Capture(65535)).unwrap().bytes;
        let shrunk_wnd = ip_tcp_header(&shrunk_ack).window;

        // Reject fast pure ACK on read -> must hand off unconsumed RX to cold and arm cold ACK.
        b.execute(0, Op::LocalResourceReject(true)).unwrap();
        assert_eq!(b.execute(server, Op::Read(2048)).unwrap().bytes, data);
        assert!(!b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());
        assert!(b.packets.as_ref().unwrap().output.is_empty());

        // Lift rejection and drive cold egress -> cold window-update ACK MUST appear on wire!
        b.execute(0, Op::LocalResourceReject(false)).unwrap();
        b.service_egress().unwrap();
        let upd_ack = b
            .execute(0, Op::Capture(65535))
            .expect("cold fallback must emit window-update ACK after rejection clears")
            .bytes;
        assert!(ip_tcp_header(&upd_ack).window > shrunk_wnd);
    }

    // (c) Partial read from a shrunk/zero window must also emit an immediate window-update ACK.
    {
        let (mut a, mut b, client, server, _, cid_b) =
            connect_ip_pair_with_server_rcvbuf(Profile::Pipeline, true, 2048);
        let slot_b = cid_b.index() as u32;
        assert!(b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        let now = 20_000u64;
        a.test_now = Some(now);
        b.test_now = Some(now);

        assert_eq!(send_slice(&mut a, client, &[0x55u8; 1400], 0).unwrap(), 1400);
        assert_eq!(send_slice(&mut a, client, &[0x66u8; 500], 0).unwrap(), 500);
        // Deliver both segments directly to `b` and capture `b`'s 2-segment immediate ACK
        // so we observe the shrunk window directly before the partial read.
        for _ in 0..2 {
            let pkt = a.execute(0, Op::Capture(65535)).unwrap().bytes;
            b.execute(0, Op::Inject(pkt)).unwrap();
            step_rx(&mut b);
        }
        assert!(b.endpoint.rpc_slot_hot(slot_b).unwrap().fast_ok());
        let shrunk_ack = b
            .execute(0, Op::Capture(65535))
            .expect("2-segment fast RX must emit immediate ACK advertising shrunk window")
            .bytes;
        let last_wnd = ip_tcp_header(&shrunk_ack).window;
        assert!(last_wnd < 1000, "window should be shrunk before partial read (got {last_wnd})");

        // Partial read of 1400 B frees frame 1 completely (leaving 500 B frame 2 unread,
        // freeing >= 1024 B `window_threshold`) and must emit a window-update ACK.
        let got1 = b.execute(server, Op::Read(1400)).unwrap().bytes;
        assert_eq!(got1.len(), 1400);
        b.service_egress().unwrap();
        let upd_ack = b
            .execute(0, Op::Capture(65535))
            .expect("partial read freeing >= window_threshold must emit window-update ACK")
            .bytes;
        assert!(ip_tcp_header(&upd_ack).window > last_wnd);
        let got2 = b.execute(server, Op::Read(1200)).unwrap().bytes;
        assert_eq!(got2.len(), 500);
    }
}

#[test]
fn burst_null_desc_transient_promote_error_and_staged_flush_retry() {
    let mac_a = [0x02, 0x10, 0x00, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0x10, 0x00, 0x00, 0x00, 0x02];
    let ip_a = Ipv4Addr::new(192, 0, 2, 10);
    let ip_b = Ipv4Addr::new(192, 0, 2, 20);
    let (mut a, wa) = make_eth_owner(ip_a, mac_a, Some(mac_b), None, true);
    let (mut b, wb) = make_eth_owner(ip_b, mac_b, Some(mac_a), None, true);
    let listener = new(&mut b, SOCK_NONBLOCK);
    b.execute(listener, Op::Bind(SocketAddr::new(ip_b.into(), 8080)))
        .unwrap();
    b.execute(listener, Op::Listen(8)).unwrap();
    let client = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(
        a.execute(client, Op::Connect(SocketAddr::new(ip_b.into(), 8080)))
            .unwrap_err(),
        EINPROGRESS
    );
    exchange_eth(&mut a, &wa, &mut b, &wb);
    let server = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    a.execute(client, Op::FinishConnect).unwrap();
    a.events();
    b.events();

    let mut now = 20_000u64;
    a.test_now = Some(now);
    b.test_now = Some(now);
    a.fast.in_run_loop = true;
    b.fast.in_run_loop = true;

    // P2 #6: Stage a fast Eth frame while `block_flush = true`; `flush_fast_tx`
    // must keep `tx_staged_since_flush == true` and `next_deadline == Some(now)`.
    wa.lock().unwrap().block_flush = true;
    assert_eq!(send_slice(&mut a, client, b"staged-retry", 0).unwrap(), 12);
    assert!(a.fast.tx_staged_since_flush);
    a.flush_fast_tx().unwrap();
    assert!(
        a.fast.tx_staged_since_flush,
        "partial/blocked flush must preserve tx_staged_since_flush"
    );
    assert_eq!(
        a.next_deadline(now),
        Some(now),
        "blocked staged flush must schedule immediate wakeup instead of 1ms sleep"
    );
    wa.lock().unwrap().block_flush = false;
    a.flush_fast_tx().unwrap();
    assert!(!a.fast.tx_staged_since_flush);
    let valid_frame = wa.lock().unwrap().tx.pop_front().unwrap();

    // P0 #4: Inject a null descriptor, a short frame whose promote returns `InvalidData`,
    // and then the valid fast-path TCP frame into `b`'s burst RX. Must not UB or err!
    {
        let mut wire_b = wb.lock().unwrap();
        wire_b.inject_null_desc_next = true;
        wire_b.rx.push_back(vec![0u8; 42]); // slot_token 0 -> short frame -> promote
        wire_b.promote_invalid_data_tokens.push(0); // transient InvalidData
        wire_b.rx.push_back(valid_frame); // slot_token 1 -> valid fast-path TCP
    }
    now += 50;
    b.test_now = Some(now);
    let mut rx_buf = vec![0u8; 2048];
    b.receive_batch(&mut rx_buf)
        .expect("null descriptor and transient InvalidData promote must not fail receive_batch");
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"staged-retry");
}

#[cfg(feature = "packet-test")]
#[test]
fn oom_blocked_handoff_drops_cold_input_tcp_instead_of_corrupting_stream() {
    let (mut a, mut b, client, server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
    let slot_a = cid_a.index() as u32;
    let mut now = 20_000u64;
    a.test_now = Some(now);
    b.test_now = Some(now);

    // Put a live fast-path flight on `a`.
    assert_eq!(send_slice(&mut a, client, b"in-flight-data", 0).unwrap(), 14);
    let pkt = a.execute(0, Op::Capture(65535)).unwrap().bytes;
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());

    // Deliver to `b` and have `b` send a reply back so we have a real TCP segment for `a`.
    b.execute(0, Op::Inject(pkt)).unwrap();
    step_rx(&mut b);
    assert_eq!(b.execute(server, Op::Read(64)).unwrap().bytes, b"in-flight-data");
    now += 50;
    a.test_now = Some(now);
    b.test_now = Some(now);
    assert_eq!(send_slice(&mut b, server, b"reply", 0).unwrap(), 5);
    let reply_pkt = b.execute(0, Op::Capture(65535)).unwrap().bytes;
    let parsed = crate::ip::parse(&reply_pkt).unwrap();

    // Cap `a`'s buffer budget at current usage so `sync_fast_conn_to_cold` hits
    // OOM (`false`) when trying to stage the live fast-path flight into cold `SendBuffer`.
    let used = a.endpoint.buffer_bytes().max(1);
    let tight = ntcp::SharedBufferMemory::new(
        1,
        Some(ntcp::BufferMemory {
            low: used - 1,
            pressure: used,
            high: used,
        }),
        1,
    )
    .unwrap();
    a.endpoint.share_buffer_memory(&tight, 0).unwrap();
    let arrival = a.ports[0].link();
    let disp = a
        .input_segmented(
            now,
            arrival,
            parsed.ip,
            0,
            ntcp::Ipv4Options::default(),
            parsed.payload,
            Default::default(),
            None,
        )
        .unwrap();
    assert_eq!(
        disp,
        ntcp::InputDisposition::Dropped,
        "OOM-blocked fast-to-cold handoff must drop cold input_segmented instead of falling through"
    );
    assert!(a.fast.is_handoff_pending(slot_a));
    // Restoring full endpoint budget allows handoff retry to complete cleanly.
    assert!(a.endpoint.leave_buffer_memory());
    a.on_timeout(now + 1_000, BUDGET).unwrap();
    assert!(!a.fast.is_handoff_pending(slot_a));
}

#[cfg(feature = "packet-test")]
#[test]
fn bulk_two_strike_hysteresis_suppresses_thrash_and_small_rpc_resets() {
    let (mut a, mut b, client, server, cid_a, _) = connect_ip_pair(Profile::Pipeline, true);
    let slot_a = cid_a.index() as u32;
    let mut now = 20_000u64;
    a.test_now = Some(now);
    b.test_now = Some(now);
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());
    let grad_after_connect = a.fast.stats.graduations;

    // Helper: send `len` bytes, drain to `b`, read on `b`, flush ACK back to `a`.
    let run_send = |a: &mut Owner, b: &mut Owner, len: usize, now: &mut u64| {
        *now += 100;
        a.test_now = Some(*now);
        b.test_now = Some(*now);
        let buf = vec![0x77u8; len];
        assert_eq!(send_slice(a, client, &buf, 0).unwrap(), len as i32);
        let mut read_total = 0usize;
        while read_total < len {
            exchange_ip(a, b);
            if let Ok(r) = b.execute(server, Op::Read(65535)) {
                read_total += r.bytes.len();
            }
            if let Some(d) = b.next_deadline(*now) {
                *now = d;
                a.test_now = Some(*now);
                b.test_now = Some(*now);
                b.on_timeout(*now, BUDGET).unwrap();
            }
        }
        exchange_ip(a, b);
        if let Some(d) = b.next_deadline(*now) {
            *now = d;
            a.test_now = Some(*now);
            b.test_now = Some(*now);
            b.on_timeout(*now, BUDGET).unwrap();
            exchange_ip(a, b);
        }
        a.events();
    };

    // Strike 1: one occasional large (4096 B) write still permits re-graduation!
    run_send(&mut a, &mut b, 4096, &mut now);
    assert!(
        a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "single occasional large write (strike 1) must still allow re-graduation"
    );
    let grad_after_strike1 = a.fast.stats.graduations;
    assert_eq!(grad_after_strike1, grad_after_connect + 1);

    // Strike 2: second consecutive large (4096 B) write triggers Bulk hysteresis!
    run_send(&mut a, &mut b, 4096, &mut now);
    assert!(
        !a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "two consecutive >1460 B writes must suppress fast-path re-graduation"
    );
    // Subsequent bulk writes must NOT thrash graduation at all.
    let grad_suppressed = a.fast.stats.graduations;
    run_send(&mut a, &mut b, 4096, &mut now);
    run_send(&mut a, &mut b, 4096, &mut now);
    assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());
    assert_eq!(
        a.fast.stats.graduations, grad_suppressed,
        "sustained bulk writes must trigger zero graduation attempts"
    );

    // A small <= 256 B RPC resets Bulk hysteresis and re-graduates cleanly!
    run_send(&mut a, &mut b, 64, &mut now);
    assert!(
        a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok(),
        "small <= 256 B write must reset Bulk hysteresis and re-graduate"
    );
    assert_eq!(a.fast.stats.graduations, grad_suppressed + 1);
}

// ---------------------------------------------------------------------------
// 9. #297 acceptance checklist: NTCP_RPC_FAST env switch, OOM-blocked ICMP PTB
//    retention & replay, and close() FIN ordering after pending bytes
// ---------------------------------------------------------------------------

#[cfg(feature = "packet-test")]
#[test]
fn ntcp_rpc_fast_env_switch_controls_default_policy_and_packet_owner() {
    const CHILD: &str = "NTCP_RPC_FAST_ENV_SWITCH_CHILD";
    if let Some(expect) = std::env::var_os(CHILD) {
        let expect_on = expect == "on";
        assert_eq!(crate::SocketPolicy::default().rpc_fast, expect_on);
        let owner = Owner::packet_with_options(
            (
                std::net::Ipv4Addr::new(192, 0, 2, 1),
                Profile::Upstream(UpstreamOptions::default()),
            ),
            Options::default(),
        )
        .unwrap();
        assert_eq!(owner.socket_policy.rpc_fast, expect_on);
        assert_eq!(owner.fast_enabled(), expect_on);
        return;
    }
    let exe = std::env::current_exe().unwrap();
    for (env_val, expect) in [
        (None, "on"),
        (Some("1"), "on"),
        (Some("true"), "on"),
        (Some("0"), "off"),
        (Some("false"), "off"),
        (Some("OFF"), "off"),
    ] {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--exact")
            .arg("runtime_fast_tests::ntcp_rpc_fast_env_switch_controls_default_policy_and_packet_owner")
            .arg("--nocapture")
            .env(CHILD, expect)
            .env_remove("NTCP_RPC_FAST");
        if let Some(val) = env_val {
            cmd.env("NTCP_RPC_FAST", val);
        }
        let status = cmd.status().unwrap();
        assert!(
            status.success(),
            "child check failed for NTCP_RPC_FAST={env_val:?} (expected {expect})"
        );
    }
}

#[cfg(feature = "packet-test")]
#[test]
fn icmp_ptb_oom_blocked_handoff_retained_and_replayed_on_retry() {
    let profile = Profile::Upstream(UpstreamOptions {
        pmtud1500: true,
        ..UpstreamOptions::default()
    });
    let (mut a, mut b, client, server, cid_a, _cid_b) = connect_ip_pair(profile, true);
    let slot_a = cid_a.index() as u32;
    // Drain `a`'s quick-ACK ramp using server->client writes ONLY so `a` graduates
    // onto `RPC_FAST_OK` without allocating any cold `TxPool` chunk on `a`.
    let mut now = a.now().max(b.now());
    for i in 0..32u8 {
        if a.endpoint.rpc_slot_hot(slot_a).is_some_and(HotRpcConn::fast_ok) {
            break;
        }
        now += 100;
        a.test_now = Some(now);
        b.test_now = Some(now);
        assert_eq!(send_slice(&mut b, server, &[i; 32], 0).unwrap(), 32);
        exchange_ip(&mut a, &mut b);
        assert_eq!(a.execute(client, Op::Read(64)).unwrap().bytes.len(), 32);
        a.events();
        b.events();
    }
    if let Some(d) = a.next_deadline(now).into_iter().chain(b.next_deadline(now)).min() {
        now = d;
        a.test_now = Some(now);
        b.test_now = Some(now);
        a.on_timeout(now, BUDGET).unwrap();
        b.on_timeout(now, BUDGET).unwrap();
        exchange_ip(&mut a, &mut b);
    }
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

    // Emit a live 1400 B fast-path flight (1452 B IPv4 packet > 1100 B PTB MTU).
    now += 100;
    a.test_now = Some(now);
    b.test_now = Some(now);
    let tx_before = a.fast.stats.fast_tx_replies;
    let payload = [0x6Au8; 1400];
    assert_eq!(send_slice(&mut a, client, &payload, 0).unwrap(), 1400);
    assert_eq!(a.fast.stats.fast_tx_replies, tx_before + 1);
    assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());
    let wire = a.execute(0, Op::Capture(65535)).unwrap().bytes;
    assert_eq!(wire.len(), 1452);

    // Force OOM handoff refusal via tight SharedBufferMemory (`a` has zero TxPool chunks).
    let used = a.endpoint.buffer_bytes().max(1);
    let tight = ntcp::SharedBufferMemory::new(
        1,
        Some(ntcp::BufferMemory {
            low: used - 1,
            pressure: used,
            high: used,
        }),
        1,
    )
    .unwrap();
    a.endpoint.share_buffer_memory(&tight, 0).unwrap();

    // Inject 3 ICMPv4 PTBs (1300 -> 1100 -> 1200) while handoff is OOM-blocked.
    // The tightest MTU (1100) MUST be retained instead of dropped!
    for mtu in [1300u16, 1100, 1200] {
        let ptb = build_ipv4_icmp_ptb(&wire, mtu);
        a.execute(0, Op::Inject(ptb)).unwrap();
        step_rx(&mut a);
    }
    assert!(
        a.fast.is_handoff_pending(slot_a),
        "OOM must keep handoff pending"
    );
    assert!(
        a.fast.handoff.has_pending_ptb(slot_a),
        "OOM-blocked ICMP PTB must be retained on HandoffTracker"
    );
    let mss_while_blocked = a.endpoint.transport_info(cid_a).unwrap().mss;
    assert!(
        mss_while_blocked > 1160,
        "MSS stays unlowered while handoff is OOM-blocked (got {mss_while_blocked})"
    );

    // Free memory pressure and retry via `on_timeout` (`retry_fast_handoffs`).
    a.endpoint.leave_buffer_memory();
    now += 100;
    a.test_now = Some(now);
    b.test_now = Some(now);
    a.on_timeout(now, BUDGET).unwrap();

    assert!(!a.fast.is_handoff_pending(slot_a));
    assert!(!a.fast.handoff.has_pending_ptb(slot_a));
    assert!(!a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());
    let mss_after = a.endpoint.transport_info(cid_a).unwrap().mss;
    assert!(
        mss_after <= 1060,
        "replayed tightest PTB (MTU=1100) must lower MSS to <=1060 (got {mss_after})"
    );

    // Verify the 1400 B flight is retransmitted cleanly under the reduced MTU.
    let mut got = Vec::new();
    for _ in 0..16 {
        exchange_ip(&mut a, &mut b);
        if let Ok(r) = b.execute(server, Op::Read(4096)) {
            got.extend_from_slice(&r.bytes);
        }
        if got.len() >= payload.len() {
            break;
        }
        if let Some(d) = a
            .next_deadline(now)
            .into_iter()
            .chain(b.next_deadline(now))
            .min()
        {
            now = d;
            a.test_now = Some(now);
            b.test_now = Some(now);
            a.on_timeout(now, BUDGET).unwrap();
            b.on_timeout(now, BUDGET).unwrap();
        }
    }
    assert_eq!(got, payload);
}

#[cfg(feature = "packet-test")]
#[test]
fn close_with_pending_fast_and_cold_bytes_orders_fin_strictly_after_payload() {
    let parse_ipv4_tcp = |pkt: &[u8]| -> (u32, u8, usize) {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let tcp = &pkt[ihl..];
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let doff = usize::from(tcp[12] >> 4) * 4;
        let flags = tcp[13];
        let payload_len = tcp.len() - doff;
        (seq, flags, payload_len)
    };

    // Case A: Normal close() with live fast flights + extra cold queued bytes (MSG_MORE).
    {
        let (mut a, mut b, client, server, cid_a, cid_b) =
            connect_ip_pair(Profile::Upstream(UpstreamOptions::default()), true);
        let slot_a = cid_a.index() as u32;
        // Enable TCP_NODELAY before warmup so both sub-MSS writes emit on the pipelined fast path.
        a.execute(client, Op::Set(libc::IPPROTO_TCP, libc::TCP_NODELAY, 1))
            .unwrap();
        let mut now = warmup_until_fast(&mut a, &mut b, client, server, cid_a, cid_b);
        assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

        let base_seq = a.endpoint.rpc_slot_hot(slot_a).unwrap().snd_nxt;
        let fast1 = vec![0xA1u8; 300];
        let fast2 = vec![0xB2u8; 400];
        let cold_more = vec![0xC3u8; 250];
        let expected_total: Vec<u8> = [fast1.as_slice(), fast2.as_slice(), cold_more.as_slice()].concat();

        now += 50;
        a.test_now = Some(now);
        b.test_now = Some(now);
        let tx_before = a.fast.stats.fast_tx_replies;
        assert_eq!(send_slice(&mut a, client, &fast1, 0).unwrap(), 300);
        assert_eq!(send_slice(&mut a, client, &fast2, 0).unwrap(), 400);
        assert_eq!(a.fast.stats.fast_tx_replies, tx_before + 2);
        // MSG_MORE forces cold handoff while fast1+fast2 are still unacked, and queues cold_more.
        assert_eq!(
            send_slice(&mut a, client, &cold_more, libc::MSG_MORE).unwrap(),
            250
        );
        // Now close() immediately while all 950 B are live/queued!
        a.execute(client, Op::Close).unwrap();

        let mut fin_seq: Option<u32> = None;
        let mut max_data_end = base_seq;
        let mut got = Vec::new();
        let mut got_eof = false;
        for _ in 0..16 {
            a.service_egress().unwrap();
            a.events();
            while let Ok(pkt) = a.execute(0, Op::Capture(65535)) {
                let (seq, flags, plen) = parse_ipv4_tcp(&pkt.bytes);
                if plen != 0 {
                    let end = seq.wrapping_add(plen as u32);
                    if end.wrapping_sub(max_data_end) < (1u32 << 31) {
                        max_data_end = end;
                    }
                }
                if flags & 0x01 != 0 {
                    // FIN occupies the sequence number right after any piggybacked data.
                    let this_fin = seq.wrapping_add(plen as u32);
                    assert_eq!(
                        this_fin,
                        base_seq.wrapping_add(expected_total.len() as u32),
                        "FIN must follow ALL 950 B of fast+cold payload on the wire"
                    );
                    fin_seq = Some(this_fin);
                }
                b.execute(0, Op::Inject(pkt.bytes)).unwrap();
                step_rx(&mut b);
            }
            b.service_egress().unwrap();
            b.events();
            while let Ok(pkt) = b.execute(0, Op::Capture(65535)) {
                a.execute(0, Op::Inject(pkt.bytes)).unwrap();
                step_rx(&mut a);
            }
            while let Ok(r) = b.execute(server, Op::Read(4096)) {
                if r.bytes.is_empty() {
                    got_eof = true;
                    break;
                }
                got.extend_from_slice(&r.bytes);
            }
            if got_eof && fin_seq.is_some() {
                break;
            }
            now = a
                .next_deadline(now)
                .into_iter()
                .chain(b.next_deadline(now))
                .min()
                .unwrap_or(now + 1000);
            a.test_now = Some(now);
            b.test_now = Some(now);
            a.on_timeout(now, BUDGET).unwrap();
            b.on_timeout(now, BUDGET).unwrap();
        }
        assert_eq!(max_data_end, base_seq.wrapping_add(expected_total.len() as u32));
        assert_eq!(fin_seq, Some(base_seq.wrapping_add(expected_total.len() as u32)));
        assert_eq!(got, expected_total);
        assert!(got_eof, "peer must observe clean EOF after all 950 B");
    }

    // Case B: OOM-deferred close() on live fast flight -> FIN held until retry succeeds,
    // then strictly ordered after the flight payload!
    {
        let (mut a, mut b, client, server, cid_a, _cid_b) = connect_ip_pair(Profile::Pipeline, true);
        let slot_a = cid_a.index() as u32;
        let mut now = 20_000u64;
        a.test_now = Some(now);
        b.test_now = Some(now);
        assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().fast_ok());

        let base_seq = a.endpoint.rpc_slot_hot(slot_a).unwrap().snd_nxt;
        let payload = vec![0xD4u8; 512];
        assert_eq!(send_slice(&mut a, client, &payload, 0).unwrap(), 512);
        assert!(a.endpoint.rpc_slot_hot(slot_a).unwrap().has_flight());

        // Block cold handoff with tight SharedBufferMemory before close() (`a` has zero TxPool chunks).
        let used = a.endpoint.buffer_bytes().max(1);
        let tight = ntcp::SharedBufferMemory::new(
            1,
            Some(ntcp::BufferMemory {
                low: used - 1,
                pressure: used,
                high: used,
            }),
            1,
        )
        .unwrap();
        a.endpoint.share_buffer_memory(&tight, 0).unwrap();
        a.execute(client, Op::Close).unwrap();
        assert!(a.fast.is_deferred_close(cid_a));

        // Release OOM pressure and let retry finalize close() + emit FIN after payload.
        a.endpoint.leave_buffer_memory();
        now += 50;
        a.test_now = Some(now);
        b.test_now = Some(now);
        a.on_timeout(now, BUDGET).unwrap();
        assert!(!a.fast.is_deferred_close(cid_a));

        let mut fin_seq = None;
        let mut got = Vec::new();
        let mut got_eof = false;
        for _ in 0..16 {
            a.service_egress().unwrap();
            a.events();
            while let Ok(pkt) = a.execute(0, Op::Capture(65535)) {
                let (seq, flags, plen) = parse_ipv4_tcp(&pkt.bytes);
                if flags & 0x01 != 0 {
                    let this_fin = seq.wrapping_add(plen as u32);
                    assert_eq!(
                        this_fin,
                        base_seq.wrapping_add(payload.len() as u32),
                        "OOM-deferred close FIN must follow all 512 B on the wire"
                    );
                    fin_seq = Some(this_fin);
                }
                b.execute(0, Op::Inject(pkt.bytes)).unwrap();
                step_rx(&mut b);
            }
            b.service_egress().unwrap();
            b.events();
            while let Ok(pkt) = b.execute(0, Op::Capture(65535)) {
                a.execute(0, Op::Inject(pkt.bytes)).unwrap();
                step_rx(&mut a);
            }
            while let Ok(r) = b.execute(server, Op::Read(4096)) {
                if r.bytes.is_empty() {
                    got_eof = true;
                    break;
                }
                got.extend_from_slice(&r.bytes);
            }
            if got_eof && fin_seq.is_some() {
                break;
            }
            now = a
                .next_deadline(now)
                .into_iter()
                .chain(b.next_deadline(now))
                .min()
                .unwrap_or(now + 1000);
            a.test_now = Some(now);
            b.test_now = Some(now);
            a.on_timeout(now, BUDGET).unwrap();
            b.on_timeout(now, BUDGET).unwrap();
        }
        assert_eq!(fin_seq, Some(base_seq.wrapping_add(payload.len() as u32)));
        assert_eq!(got, payload);
        assert!(got_eof);
    }
}
