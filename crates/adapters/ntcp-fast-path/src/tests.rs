// SPDX-License-Identifier: MIT
use super::*;
use ntcp::{
    CallerTimebase, ConnectionConfig, Endpoint, EndpointConfig, IpMetadata, FAST_PATH_NONE_U16,
    FastPathDemuxKey, FastPathPipeRxOutcome, FastPathPipeTxOutcome, TimestampGranularity, wire,
};
use ntcp_io::RxFrame;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn lazy_retx_ring_zero_alloc_configurable_expansion_and_partial_ack() {
    assert_eq!(
        FastPathRetxRing::try_new_with_capacity(32, 64).err(),
        Some(AllocError::InvalidCapacity)
    );
    assert_eq!(
        FastPathRetxRing::try_new_with_capacity(100, 256).err(),
        Some(AllocError::InvalidCapacity)
    );
    assert_eq!(
        FastPathRetxRing::try_new_with_capacity(512, 256).err(),
        Some(AllocError::InvalidCapacity)
    );
    assert_eq!(
        FastPathRetxRing::try_new_with_capacity(64, 16384).err(),
        Some(AllocError::InvalidCapacity)
    );

    let mut lazy = LazyFastPathRetxRing::for_connections(128);
    assert!(!lazy.is_allocated());
    assert_eq!(lazy.live_count(), 0);
    assert!(lazy.as_ref().is_none());

    let ring = lazy.get_or_init().unwrap();
    assert_eq!(ring.active_cap(), 256);
    assert_eq!(ring.max_cap(), 512);
    assert!(lazy.is_allocated());

    let ring = lazy.as_mut().unwrap();
    let mut fifos = vec![ConnTxFifo::default(); 4];
    // Fill all 256 initial active slots across 2 connections (128 flights each).
    for i in 0u32..256 {
        let conn = (i & 1) as usize;
        let seq_s = 1000 + (i / 2) * 16;
        let seq_e = seq_s + 16;
        let payload = [(i & 0xff) as u8; 16];
        assert_eq!(ring.next_slot_occupied(), None);
        ring.alloc_slot_for_conn(
            &mut fifos[conn],
            conn as u32,
            10_000 + u64::from(i) * 10,
            seq_s,
            seq_e,
            &payload,
        );
    }
    assert_eq!(ring.live_count(), 256);
    assert_eq!(ring.next_slot_occupied(), Some(0));

    // Double active window 256 -> 512 in place, preserving all FIFO links and payloads!
    assert!(ring.expand_active_window(&mut fifos));
    assert_eq!(ring.active_cap(), 512);
    assert_eq!(ring.next_slot_occupied(), None);
    // Cannot double past `max_slots = 512`.
    assert!(!ring.expand_active_window(&mut fifos));

    // Verify FIFO order & payloads after expansion.
    let mut slots0 = Vec::new();
    ring.collect_conn_fifo(&fifos[0], &mut slots0);
    assert_eq!(slots0.len(), 128);
    for (k, &s) in slots0.iter().enumerate() {
        let f = ring.flight_slice(s);
        assert_eq!(f.seq_start, 1000 + (k as u32) * 16);
        assert_eq!(f.seq_end, 1000 + (k as u32 + 1) * 16);
        assert_eq!(f.payload, &[((k * 2) & 0xff) as u8; 16]);
    }

    // Partial ACK midway through flight #0 of conn 0 (6 bytes into 16-byte flight).
    ring.retire_conn_acked(&mut fifos[0], 1006, 128);
    assert_eq!(ring.live_count(), 256);
    let head0 = ring.flight_slice(fifos[0].head);
    assert_eq!(head0.seq_start, 1006);
    assert_eq!(head0.seq_end, 1016);
    assert_eq!(head0.payload.len(), 10);

    // Cumulative ACK retiring all 128 flights of conn 0.
    ring.retire_conn_acked(&mut fifos[0], 1000 + 128 * 16, 0);
    assert!(fifos[0].is_empty());
    assert_eq!(ring.live_count(), 128);

    // Oldest live entry now belongs to conn 1 (slot 1 at tx_instant = 10_010).
    assert_eq!(ring.oldest_live_entry(), Some((1, 10_010)));
    assert!(!ring.oldest_reached_floor(10_050, 100));
    assert!(ring.oldest_reached_floor(10_110, 100));
    assert_eq!(ring.peek_timed_out(10_110, 100).map(|(cs, _)| cs), Some(1));
}

#[test]
fn lazy_delack_ring_earliest_deadline_and_eviction() {
    assert_eq!(
        FastPathDelayedAckRing::try_new_with_capacity(32).err(),
        Some(AllocError::InvalidCapacity)
    );
    let mut lazy = LazyFastPathDelayedAckRing::for_connections(50);
    assert!(!lazy.is_allocated());
    assert_eq!(lazy.live_count(), 0);
    assert_eq!(lazy.earliest_deadline(), None);

    let ring = lazy.get_or_init().unwrap();
    assert_eq!(ring.capacity(), 64);

    // Arm out-of-order deadlines: earliest MUST pop first with zero HOL blocking.
    let s1 = ring.arm(10, 50_000, |_| panic!("no eviction expected"));
    let _s2 = ring.arm(11, 20_000, |_| panic!("no eviction expected"));
    let _s3 = ring.arm(12, 35_000, |_| panic!("no eviction expected"));
    assert_eq!(ring.earliest_deadline(), Some(20_000));
    assert_eq!(ring.pop_due(19_999), None);
    assert_eq!(ring.pop_due(20_000).map(|(cs, _)| cs), Some(11));
    assert_eq!(ring.earliest_deadline(), Some(35_000));
    ring.retire(s1);
    assert_eq!(ring.live_count(), 1);
    assert_eq!(ring.pop_due(35_000).map(|(cs, _)| cs), Some(12));
    assert_eq!(ring.earliest_deadline(), None);

    // Fill all 64 slots and verify slot 65 evicts oldest slot cleanly.
    let mut evicted = Vec::new();
    for i in 0u32..65 {
        ring.arm(i, 100_000 + u64::from(i), |old| evicted.push(old));
    }
    assert_eq!(evicted, vec![0]);
    assert_eq!(ring.live_count(), 64);
    assert_eq!(ring.earliest_deadline(), Some(100_001));
}

#[test]
fn pending_fast_rx_partial_read_truesize_and_fault_safe_sink() {
    let mut q = PendingFastRx::new();
    assert!(q.is_empty());
    q.try_push_back_slice(b"hello ").unwrap();
    q.try_push_back_slice(b"world!").unwrap();
    assert_eq!(q.frame_count(), 2);
    assert_eq!(q.bytes(), 12);
    let initial_ts = q.truesize();
    assert!(initial_ts >= 12);

    // Peek does not mutate.
    let mut peek_buf = [0u8; 8];
    assert_eq!(q.peek_into(&mut peek_buf), 8);
    assert_eq!(&peek_buf, b"hello wo");
    assert_eq!(q.bytes(), 12);

    // Fault on first chunk returns Err without consuming bytes.
    let err: Result<usize, i32> = q.read_with(8, |_| Err(14));
    assert_eq!(err, Err(14));
    assert_eq!(q.bytes(), 12);

    // Partial read of 3 bytes inside frame 0 keeps frame 0 pinned (same truesize!).
    let mut buf = [0u8; 3];
    assert_eq!(q.read_into(&mut buf), 3);
    assert_eq!(&buf, b"hel");
    assert_eq!(q.bytes(), 9);
    assert_eq!(q.frame_count(), 2);
    assert_eq!(q.truesize(), initial_ts);

    // Fault after first chunk succeeds returns Ok(3) and pops frame 0 cleanly!
    let mut out = Vec::new();
    let mut calls = 0usize;
    let res: Result<usize, i32> = q.read_with(9, |chunk| {
        calls += 1;
        if calls == 1 {
            out.extend_from_slice(chunk);
            Ok(chunk.len())
        } else {
            Err(14)
        }
    });
    assert_eq!(res, Ok(3));
    assert_eq!(&out, b"lo ");
    assert_eq!(q.frame_count(), 1);
    assert_eq!(q.bytes(), 6);
    assert!(q.truesize() < initial_ts);

    // Drain to options and restore preserves remaining bytes & truesize.
    let saved_ts = q.truesize();
    let opts = q.drain_to_options();
    assert!(q.is_empty());
    assert_eq!(q.bytes(), 0);
    assert_eq!(q.truesize(), 0);
    q.restore_from_options(opts);
    assert_eq!(q.bytes(), 6);
    assert_eq!(q.truesize(), saved_ts);

    let mut rest = [0u8; 16];
    assert_eq!(q.read_into(&mut rest), 6);
    assert_eq!(&rest[..6], b"world!");
    assert!(q.is_empty());
    assert_eq!(q.truesize(), 0);
}

#[test]
fn checksum_and_header_helpers_and_clock_cache() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let ip_meta = IpMetadata {
        source: IpAddr::V4(src),
        destination: IpAddr::V4(dst),
    };

    // Base pseudo-header sum (addresses + protocol 6, without TCP length).
    let pseudo_base = {
        let s = src.octets();
        let d = dst.octets();
        let sum = u32::from(u16::from_be_bytes([s[0], s[1]]))
            + u32::from(u16::from_be_bytes([s[2], s[3]]))
            + u32::from(u16::from_be_bytes([d[0], d[1]]))
            + u32::from(u16::from_be_bytes([d[2], d[3]]))
            + 6u32;
        let sum = (sum & 0xffff) + (sum >> 16);
        ((sum & 0xffff) + (sum >> 16)) as u16
    };

    for payload_len in [0usize, 1, 2, 17, 68, 255, 1448] {
        let payload: Vec<u8> = (0..payload_len).map(|i| (i.wrapping_mul(37) ^ 0xa5) as u8).collect();
        let tcp_len = (20 + payload_len) as u16;
        let seed_u32 = u32::from(pseudo_base) + u32::from(tcp_len);
        let seed = (((seed_u32 & 0xffff) + (seed_u32 >> 16)) & 0xffff) as u16;

        let mut hdr = [0u8; 20];
        hdr[0..2].copy_from_slice(&40000u16.to_be_bytes());
        hdr[2..4].copy_from_slice(&8080u16.to_be_bytes());
        hdr[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&0x8765_4321u32.to_be_bytes());
        hdr[12] = 0x50;
        hdr[13] = 0x18; // PSH|ACK
        hdr[14..16].copy_from_slice(&1024u16.to_be_bytes());
        hdr[16..18].copy_from_slice(&seed.to_be_bytes());

        complete_tcp_checksum_from_pseudo(&mut hdr, &payload);
        let mut full_tcp = Vec::with_capacity(20 + payload_len);
        full_tcp.extend_from_slice(&hdr);
        full_tcp.extend_from_slice(&payload);

        // Cross-check with ntcp::wire::checksum AND our verify_tcp_checksum_from_pseudo.
        assert!(verify_tcp_checksum_from_pseudo(pseudo_base, &full_tcp));
        let mut zeroed = full_tcp.clone();
        zeroed[16] = 0;
        zeroed[17] = 0;
        let expected_csum = wire::checksum(ip_meta, &zeroed).unwrap();
        assert_eq!(u16::from_be_bytes([hdr[16], hdr[17]]), expected_csum);

        // Single-bit corruption MUST fail verification.
        let mut bad = full_tcp.clone();
        let flip_idx = if payload_len > 0 { 20 + payload_len - 1 } else { 13 };
        bad[flip_idx] ^= 0x01;
        assert!(!verify_tcp_checksum_from_pseudo(pseudo_base, &bad));
    }

    // L3 IPv4 pure ACK + demux key (exact length enforced!).
    let mut ip_ack = [0u8; 40];
    ip_ack[0] = 0x45;
    ip_ack[2..4].copy_from_slice(&40u16.to_be_bytes());
    ip_ack[9] = 6;
    ip_ack[12..16].copy_from_slice(&src.octets());
    ip_ack[16..20].copy_from_slice(&dst.octets());
    let ip_csum = ipv4_header_checksum_20b(ip_ack[..20].try_into().unwrap());
    ip_ack[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    assert_eq!(fold_checksum_finish(fold_checksum_add(0, &ip_ack[..20])), 0);
    ip_ack[20..22].copy_from_slice(&40000u16.to_be_bytes());
    ip_ack[22..24].copy_from_slice(&8080u16.to_be_bytes());
    ip_ack[32] = 0x50;
    ip_ack[33] = 0x10; // pure ACK
    assert!(promoted_ipv4_tcp_is_pure_ack(&ip_ack));
    assert_eq!(
        raw_ipv4_tcp_demux_key(&ip_ack),
        Some(FastPathDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(src.octets()),
            wire_ports: (8080u32 << 16) | 40000u32,
        })
    );
    // Trailing garbage byte MUST be rejected on L3 IP (`ip_total != datagram.len()`).
    let mut ip_trailing = ip_ack.to_vec();
    ip_trailing.push(0);
    assert!(!promoted_ipv4_tcp_is_pure_ack(&ip_trailing));

    // Ethernet frame WITH 60 B trailer padding MUST still be recognized as pure ACK.
    let mut eth_ack = [0u8; 60];
    eth_ack[12] = 0x08;
    eth_ack[13] = 0x00;
    eth_ack[14..54].copy_from_slice(&ip_ack);
    assert!(promoted_tcp_is_pure_ack(&eth_ack));
    assert_eq!(raw_eth_ipv4_tcp_demux_key(&eth_ack), raw_ipv4_tcp_demux_key(&ip_ack));

    // RpcClockCache parity against uncached `burst_now_us` / `burst_ts_tick`.
    let tb_ns = CallerTimebase {
        units_per_second: 1_000_000_000,
        ..CallerTimebase::default()
    };
    let mut cache = FastPathClockCache::new();
    for now in [0u64, 500, 999, 1_000, 1_999, 999_999, 1_000_000, 5_123_456] {
        assert_eq!(cache.now_us(now, tb_ns), burst_now_us(now, tb_ns));
        assert_eq!(
            cache.ts_tick(now, tb_ns, TimestampGranularity::Milliseconds),
            burst_ts_tick(now, tb_ns, TimestampGranularity::Milliseconds)
        );
    }
}

#[test]
fn raw_ipv4_icmp_quoted_tcp_demux_key_matches_outbound_and_rejects_invalid() {
    let local = Ipv4Addr::new(10, 0, 0, 2);
    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let local_port = 8080u16;
    let peer_port = 40_000u16;
    let expected = FastPathDemuxKey {
        peer_ipv4_be: u32::from_ne_bytes(peer.octets()),
        wire_ports: (u32::from(local_port) << 16) | u32::from(peer_port),
    };

    // Build an inbound IPv4/TCP packet from peer -> local and confirm keys match identically.
    let mut inbound = [0u8; 40];
    inbound[0] = 0x45;
    inbound[2..4].copy_from_slice(&40u16.to_be_bytes());
    inbound[9] = 6;
    inbound[12..16].copy_from_slice(&peer.octets());
    inbound[16..20].copy_from_slice(&local.octets());
    inbound[20..22].copy_from_slice(&peer_port.to_be_bytes());
    inbound[22..24].copy_from_slice(&local_port.to_be_bytes());
    assert_eq!(raw_ipv4_tcp_demux_key(&inbound), Some(expected));

    // Build an ICMPv4 error payload quoting the outbound local -> peer TCP segment.
    let build_icmp = |icmp_type: u8, icmp_code: u8, ihl_words: u8| {
        let ihl = usize::from(ihl_words) * 4;
        let mut icmp = vec![0u8; 8 + ihl + 8];
        icmp[0] = icmp_type;
        icmp[1] = icmp_code;
        let q = &mut icmp[8..];
        q[0] = 0x40 | ihl_words;
        q[2..4].copy_from_slice(&((ihl + 20) as u16).to_be_bytes());
        q[6] = 0x40; // DF=1, frag_off=0
        q[9] = 6; // TCP
        q[12..16].copy_from_slice(&local.octets());
        q[16..20].copy_from_slice(&peer.octets());
        q[ihl..ihl + 2].copy_from_slice(&local_port.to_be_bytes());
        q[ihl + 2..ihl + 4].copy_from_slice(&peer_port.to_be_bytes());
        icmp
    };

    // Dest Unreachable / PTB (3,4), Time Exceeded (11,0), Param Problem (12,0), Source Quench (4,0),
    // both 20B optionless and 28B optioned quoted IPv4 headers.
    for (ty, code, ihl_w) in [
        (3u8, 4u8, 5u8),
        (3, 1, 5),
        (3, 4, 7),
        (11, 0, 5),
        (12, 0, 5),
        (4, 0, 5),
    ] {
        let icmp = build_icmp(ty, code, ihl_w);
        assert_eq!(
            raw_ipv4_icmp_quoted_tcp_demux_key(&icmp),
            Some(expected),
            "type={ty} code={code} ihl={ihl_w}"
        );
        // Minimum 4-byte quoted TCP port slice (8 + ihl + 4) is sufficient.
        assert_eq!(
            raw_ipv4_icmp_quoted_tcp_demux_key(&icmp[..icmp.len() - 4]),
            Some(expected)
        );
        // Truncated below 4 TCP port bytes MUST fail.
        assert_eq!(
            raw_ipv4_icmp_quoted_tcp_demux_key(&icmp[..icmp.len() - 5]),
            None
        );
    }

    // Reject non-error ICMP types (Echo Request/Reply) even if payload resembles IPv4/TCP.
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&build_icmp(8, 0, 5)), None);
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&build_icmp(0, 0, 5)), None);

    // Reject non-IPv4 quoted header, short IHL, non-zero fragment offset, non-TCP protocol, zero ports.
    let mut bad_ver = build_icmp(3, 4, 5);
    bad_ver[8] = 0x65;
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&bad_ver), None);

    let mut bad_ihl = build_icmp(3, 4, 5);
    bad_ihl[8] = 0x44;
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&bad_ihl), None);

    let mut bad_frag = build_icmp(3, 4, 5);
    bad_frag[8 + 7] = 1;
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&bad_frag), None);

    let mut bad_proto = build_icmp(3, 4, 5);
    bad_proto[8 + 9] = 17; // UDP
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&bad_proto), None);

    let mut zero_src_port = build_icmp(3, 4, 5);
    zero_src_port[8 + 20..8 + 22].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&zero_src_port), None);

    let mut zero_dst_port = build_icmp(3, 4, 5);
    zero_dst_port[8 + 22..8 + 24].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(raw_ipv4_icmp_quoted_tcp_demux_key(&zero_dst_port), None);
}

#[test]
fn atomic_sync_core_slot_to_cold_handles_oom_block_and_retries_cleanly() {
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let server_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let client_addr = SocketAddr::new(client_ip, 40_000);
    let server_addr = SocketAddr::new(server_ip, 8080);

    let srv_cfg = EndpointConfig {
        max_connections: 4,
        max_listeners: 2,
        max_buffer_bytes: 512 * 1024,
        connection: ConnectionConfig {
            mss: 1460,
            send_capacity: 65_536,
            receive_capacity: 65_536,
            timestamps: true,
            sack: true,
            rack: true,
            tlp: true,
            ecn: true,
            ecn_initiate: false,
            rto_min_us: 200_000,
            tcp_checksum_offload: false,
            nagle: false,
            delayed_ack_us: 40_000,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let cli_cfg = srv_cfg.clone();

    let mut now = 1_000_000u64;
    let mut client =
        Endpoint::for_local_address(cli_cfg, [1u8; 32], now, client_ip).unwrap();
    let mut server =
        Endpoint::for_local_address(srv_cfg, [2u8; 32], now, server_ip).unwrap();
    let lid = server.listen(server_addr, 4).unwrap();
    let cid = client.connect(now, client_addr, server_addr).unwrap();

    let mut out = [0u8; 2048];
    let drain = |ep: &mut Endpoint, at: u64, buf: &mut [u8; 2048]| {
        let mut pkts = Vec::new();
        for _ in 0..32 {
            let polled = ep.poll_transmit(at, buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                pkts.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        pkts
    };

    // Complete 3-way handshake.
    for _ in 0..6 {
        now += 100;
        for (ip, pkt) in drain(&mut client, now, &mut out) {
            server.input(now, ip, &pkt).unwrap();
        }
        now += 100;
        for (ip, pkt) in drain(&mut server, now, &mut out) {
            client.input(now, ip, &pkt).unwrap();
        }
    }
    let sid = server.accept(lid).unwrap();
    let slot = sid.index() as u32;

    // Graduate server connection onto RPC fast path.
    server.fast_path_set_egress(sid, 1, 1480);
    assert!(server.fast_path_slot_hot(slot).unwrap().fast_ok());

    let mut retx_ring = FastPathRetxRing::try_new_with_capacity(64, 128).unwrap();
    let mut fifo = ConnTxFifo::default();
    let mut delack_ring = FastPathDelayedAckRing::try_new_with_capacity(64).unwrap();
    let mut pending_rx = PendingFastRx::new();
    let mut handoff = HandoffTracker::try_new(4).unwrap();

    // Send 3 pipelined fast replies into `retx_ring` / `fifo`.
    let mut hdr = [0u8; 32];
    for i in 0u8..3 {
        now += 20;
        let payload = [0x40 + i; 32];
        let FastPathPipeTxOutcome::Fast {
            seq_start, seq_end, ..
        } = server.fast_path_tx_reply_pipelined(
            slot,
            now as u32,
            (now / 1_000) as u32,
            payload.len() as u16,
            0,
            0,
            &mut hdr,
        )
        else {
            panic!("expected fast tx #{i}");
        };
        retx_ring.alloc_slot_for_conn(&mut fifo, slot, now, seq_start, seq_end, &payload);
    }
    assert_eq!(retx_ring.live_count(), 3);

    // Receive 2 fast RX requests and stage them in `PendingFastRx` + arm `delack_ring`.
    let key = FastPathDemuxKey {
        peer_ipv4_be: u32::from_ne_bytes([10, 0, 0, 1]),
        wire_ports: (8080u32 << 16) | 40_000u32,
    };
    let rx_payloads: [&[u8]; 2] = [b"req-one!", b"req-two!"];
    for (idx, body) in rx_payloads.iter().enumerate() {
        now += 20;
        let hot = *server.fast_path_slot_hot(slot).unwrap();
        let seg_hdr = wire::Header {
            source_port: 40_000,
            destination_port: 8080,
            sequence: hot.rcv_nxt,
            acknowledgment: hot.snd_una,
            flags: wire::ACK | wire::PSH,
            window: 1024,
            urgent_pointer: 0,
        };
        let mut opts_buf = [0u8; 12];
        opts_buf[0..4].copy_from_slice(&[1, 1, 8, 10]);
        opts_buf[4..8].copy_from_slice(&hot.ts_recent.wrapping_add(1 + idx as u32).to_be_bytes());
        opts_buf[8..12].copy_from_slice(&0u32.to_be_bytes());
        let mut seg = vec![0u8; 32 + body.len()];
        let encoded = wire::encode(
            IpMetadata {
                source: client_ip,
                destination: server_ip,
            },
            seg_hdr,
            &opts_buf,
            body,
            &mut seg,
        )
        .unwrap();
        let FastPathPipeRxOutcome::FastData {
            payload_offset,
            payload_len,
            ..
        } = server.fast_path_rx_accept_pipelined(slot, now as u32, key, &seg[..encoded])
        else {
            panic!("expected fast rx #{idx}");
        };
        let start = usize::from(payload_offset);
        pending_rx
            .push_back(RxFrame::copy_from_slice(&seg[start..start + usize::from(payload_len)]));
    }
    let mut delack_slot = delack_ring.arm(slot, now + 40_000, |_| {});
    assert_eq!(pending_rx.bytes(), 16);

    // Force OOM/budget exhaustion via `set_embedding_charge` so atomic handoff MUST block
    // non-destructively!
    server.set_embedding_charge(512 * 1024);
    let outcome = sync_core_slot_to_cold(
        &mut server,
        Some(&mut retx_ring),
        Some(&mut fifo),
        Some(&mut pending_rx),
        Some(&mut delack_ring),
        Some(&mut delack_slot),
        &mut handoff,
        slot,
        now,
    );
    assert_eq!(outcome, HandoffOutcome::Blocked);
    assert!(handoff.is_pending(slot));
    assert!(!server.fast_path_slot_hot(slot).unwrap().fast_ok());
    assert_eq!(retx_ring.live_count(), 3);
    assert!(!fifo.is_empty());
    assert_eq!(pending_rx.bytes(), 16);
    assert_eq!(delack_ring.live_count(), 1);

    // Latch a PTO timeout while blocked, then release budget pressure and retry!
    handoff.mark_pending(slot, true, false);
    server.set_embedding_charge(0);
    now += 100_000;
    let outcome2 = sync_core_slot_to_cold(
        &mut server,
        Some(&mut retx_ring),
        Some(&mut fifo),
        Some(&mut pending_rx),
        Some(&mut delack_ring),
        Some(&mut delack_slot),
        &mut handoff,
        slot,
        now,
    );
    assert_eq!(
        outcome2,
        HandoffOutcome::Synced {
            tx_injected: true,
            rx_injected: true,
            pto_promoted: true,
            delack_promoted: false,
        }
    );
    let _ = handoff.clear(slot);
    assert!(handoff.is_empty());
    assert!(fifo.is_empty());
    assert_eq!(retx_ring.live_count(), 0);
    assert!(pending_rx.is_empty());
    assert_eq!(delack_ring.live_count(), 0);
    assert_eq!(delack_slot, FAST_PATH_NONE_U16);

    // Cold `Endpoint::read` MUST yield the exact 2 unread RX payloads in FIFO order!
    let mut rbuf = [0u8; 32];
    let n = server.read(sid, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], b"req-one!req-two!");
    // Cold `Endpoint` owns all 3 TX flights (96 bytes).
    assert_eq!(server.stream_state(sid).unwrap().queued_end(), 96);
    assert_eq!(server.fast_path_tx_stream_end(slot), Some(96));
    let _ = cid;
}

#[test]
fn handoff_tracker_retains_smallest_pending_ptb_per_slot_and_clears_on_abort() {
    let mut tracker = HandoffTracker::try_new(8).unwrap();
    assert!(!tracker.has_pending_ptb(2));
    assert!(tracker.take_pending_ptb(2).is_none());

    // First PTB (MTU=1300), then tighter PTB (MTU=1100), then looser PTB (MTU=1200) -> keeps 1100.
    assert!(tracker.record_pending_ptb(2, 1300, &[0x45, 1, 3, 0]));
    assert!(tracker.record_pending_ptb(2, 1100, &[0x45, 1, 1, 0]));
    assert!(tracker.record_pending_ptb(2, 1200, &[0x45, 1, 2, 0]));
    assert!(tracker.record_pending_ptb(2, 0, &[0x45, 0, 0, 0]));
    assert!(tracker.has_pending_ptb(2));

    // Legacy MTU=0 replaced by explicit MTU=1280 on slot 5, then cleared on abort.
    assert!(tracker.record_pending_ptb(5, 0, &[0x45, 0, 0, 5]));
    assert!(tracker.record_pending_ptb(5, 1280, &[0x45, 1, 2, 8]));
    assert!(tracker.has_pending_ptb(5));
    tracker.clear(5);
    assert!(!tracker.has_pending_ptb(5));
    assert!(tracker.take_pending_ptb(5).is_none());

    // Slot 2's tightest PTB (1100) survives slot 5's clear and consumes once.
    let ptb = tracker.take_pending_ptb(2).expect("slot 2 PTB retained");
    assert_eq!(ptb.next_hop_mtu, 1100);
    assert_eq!(ptb.datagram, vec![0x45, 1, 1, 0]);
    assert!(!tracker.has_pending_ptb(2));
    assert!(tracker.take_pending_ptb(2).is_none());

    // Out-of-bounds slot or oversized datagram rejected cleanly.
    assert!(!tracker.record_pending_ptb(99, 1200, &[0x45; 32]));
    assert!(!tracker.record_pending_ptb(1, 1200, &[]));
    assert!(!tracker.record_pending_ptb(1, 1200, &[0u8; MAX_PENDING_PTB_BYTES + 1]));
}

#[test]
fn retx_ring_lifo_freelist_zero_hol_blocking_exact_age_order_and_true_occupancy_expand() {
    let mut ring = FastPathRetxRing::try_new().unwrap();
    assert_eq!(ring.active_cap(), FAST_PATH_RETX_INIT_SLOTS);
    assert_eq!(ring.max_cap(), FAST_PATH_RETX_MAX_SLOTS);
    assert_eq!(ring.live_count(), 0);
    assert_eq!(ring.oldest_live(), None);
    assert_eq!(ring.oldest_for_eviction(), None);

    // 1. Pin slot 0 on slow connection 0, then cycle 10,000 flights across 127
    //    other connections (1..=127). With LIFO freelist there MUST be zero
    //    HOL blocking: active_cap stays 512, peak stays 512, 0 evictions, and
    //    LIFO reuse keeps touched slots strictly inside 0..129!
    let mut fifos = vec![ConnTxFifo::default(); 128];
    let pinned_slot = ring.alloc_slot_for_conn(&mut fifos[0], 0, 1_000, 100, 116, b"pinned-slow-0000");
    assert_eq!(pinned_slot, 0);
    assert_eq!(ring.oldest_live(), Some((0, 0, 1_000)));
    assert_eq!(ring.oldest_for_eviction(), Some((0, 0)));

    let mut seqs = vec![10_000u32; 128];
    let mut now = 2_000u64;
    let mut max_slot_seen = pinned_slot;
    let mut peak_slots = ring.active_cap();
    for step in 0u32..10_000 {
        let conn = 1 + (step as usize % 127);
        if !fifos[conn].is_empty() {
            ring.retire_conn_acked(&mut fifos[conn], seqs[conn], 0);
        }
        assert_eq!(
            ring.next_slot_occupied(),
            None,
            "128 live conns in 512-slot pool must NEVER collide or evict (step={step})"
        );
        assert!(ring.free_tail_run() >= 512 - 128);
        let s0 = seqs[conn];
        let s1 = s0.wrapping_add(16);
        seqs[conn] = s1;
        now += 10;
        let payload = [(conn & 0xff) as u8; 16];
        let slot = ring.alloc_slot_for_conn(&mut fifos[conn], conn as u32, now, s0, s1, &payload);
        max_slot_seen = max_slot_seen.max(slot);
        peak_slots = peak_slots.max(ring.active_cap());
        // Oldest live MUST remain pinned slot 0 throughout all 10,000 cycles!
        assert_eq!(ring.oldest_live(), Some((0, 0, 1_000)));
    }
    assert_eq!(ring.active_cap(), FAST_PATH_RETX_INIT_SLOTS);
    assert_eq!(peak_slots, FAST_PATH_RETX_INIT_SLOTS);
    assert!(
        max_slot_seen <= 128,
        "LIFO freelist must recycle L1d/L2-hot slots (max_slot_seen={max_slot_seen})"
    );
    assert_eq!(ring.live_count(), 128);

    // Retire slow conn 0 -> oldest_live advances in O(1) to the oldest remaining
    // live connection in exact global insertion order!
    let expected_oldest_conn = 1 + ((10_000usize - 127) % 127);
    let expected_oldest_ts = 2_000 + (10_000 - 127 + 1) as u64 * 10;
    ring.retire_conn_acked(&mut fifos[0], 116, 0);
    assert!(!ring.is_live(pinned_slot));
    assert_eq!(ring.live_count(), 127);
    assert_eq!(
        ring.oldest_live_entry(),
        Some((expected_oldest_conn as u32, expected_oldest_ts))
    );
    // LIFO check: next alloc MUST immediately reuse just-retired `pinned_slot` (0)!
    let reused = ring.alloc_slot_for_conn(&mut fifos[0], 0, now + 10, 116, 120, b"lifo");
    assert_eq!(reused, pinned_slot);
    ring.commit_detach_conn_fifo(&mut fifos[0]);
    for c in 1..128 {
        ring.commit_detach_conn_fifo(&mut fifos[c]);
    }
    assert_eq!(ring.live_count(), 0);
    assert_eq!(ring.oldest_live(), None);

    // 2. Out-of-order re-graduation (`note_out_of_order_tx`): older tx_instant
    //    inserted after newer live flight MUST be discovered by timeout scans,
    //    and out-of-order flag clears once all slots up to `alloc_seq` retire.
    let mut f_new = ConnTxFifo::default();
    let mut f_old = ConnTxFifo::default();
    let s_new = ring.alloc_slot_for_conn(&mut f_new, 10, 50_000, 1, 5, b"new!");
    let s_old = ring.alloc_slot_for_conn(&mut f_old, 11, 40_000, 1, 5, b"old!");
    ring.note_out_of_order_tx();
    assert!(ring.oldest_reached_floor(45_000, 5_000));
    assert_eq!(ring.peek_timed_out(45_000, 5_000), Some((11, s_old)));
    let mut visited = Vec::new();
    let _ = ring.scan_floor_expired(45_000, 5_000, |_| false, |cs| {
        visited.push(cs);
        true
    });
    assert_eq!(visited, vec![11]);
    ring.commit_detach_single_slot(&mut f_old, s_old);
    ring.commit_detach_single_slot(&mut f_new, s_new);
    assert_eq!(ring.live_count(), 0);

    // 3. True full-occupancy expansion: expands 512 -> 1024 -> 2048 -> 4096 -> 8192
    //    ONLY at exact `live_count == active_cap`, without moving any live slots!
    let mut bulk_fifos = vec![ConnTxFifo::default(); FAST_PATH_RETX_MAX_SLOTS];
    let mut recorded_slots = Vec::with_capacity(FAST_PATH_RETX_MAX_SLOTS);
    for i in 0..FAST_PATH_RETX_MAX_SLOTS {
        if ring.next_slot_occupied().is_some() {
            assert_eq!(ring.live_count() as usize, ring.active_cap());
            let prev_cap = ring.active_cap();
            assert!(ring.expand_active_window(&mut bulk_fifos));
            assert_eq!(ring.active_cap(), prev_cap * 2);
            assert_eq!(ring.next_slot_occupied(), None);
        }
        let s = ring.alloc_slot_for_conn(
            &mut bulk_fifos[i],
            i as u32,
            100_000 + i as u64,
            0,
            4,
            &(i as u32).to_le_bytes(),
        );
        recorded_slots.push(s);
    }
    assert_eq!(ring.active_cap(), FAST_PATH_RETX_MAX_SLOTS);
    assert_eq!(ring.live_count(), FAST_PATH_RETX_MAX_SLOTS as u16);
    assert!(!ring.expand_active_window(&mut bulk_fifos));
    // Full at 8192 -> eviction selects exact globally oldest live conn (0)!
    assert_eq!(ring.next_slot_occupied(), Some(0));
    // Verify zero slots moved across all 4 expansions!
    for (i, &s) in recorded_slots.iter().enumerate() {
        assert_eq!(bulk_fifos[i].head, s);
        assert_eq!(ring.flight_slice(s).payload, &(i as u32).to_le_bytes());
    }
}

struct TrackingChunkPool {
    chunk_size: usize,
    limit: std::sync::atomic::AtomicUsize,
    live: std::sync::atomic::AtomicUsize,
    allocs: std::sync::atomic::AtomicUsize,
}

impl TrackingChunkPool {
    fn new(chunk_size: usize, limit: usize) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            chunk_size,
            limit: std::sync::atomic::AtomicUsize::new(limit),
            live: std::sync::atomic::AtomicUsize::new(0),
            allocs: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn live(&self) -> usize {
        self.live.load(std::sync::atomic::Ordering::Acquire)
    }
}

struct TrackingChunkCtx {
    pool: std::sync::Arc<TrackingChunkPool>,
    buf: *mut u8,
    cap: usize,
}

static TRACKING_VTABLE: ntcp_buffer::TxChunkVtable = ntcp_buffer::TxChunkVtable {
    release: release_tracking_chunk,
};

unsafe fn release_tracking_chunk(context: *mut (), _token: usize) {
    // SAFETY: created by `TrackingChunkSource::allocate` via `Box::into_raw`.
    let ctx = unsafe { Box::from_raw(context.cast::<TrackingChunkCtx>()) };
    // SAFETY: `buf` came from `Vec::with_capacity(cap)` via `ManuallyDrop`.
    drop(unsafe { Vec::from_raw_parts(ctx.buf, 0, ctx.cap) });
    ctx.pool
        .live
        .fetch_sub(1, std::sync::atomic::Ordering::Release);
}

struct TrackingChunkSource(std::sync::Arc<TrackingChunkPool>);

impl ntcp_buffer::TxChunkSource for TrackingChunkSource {
    fn allocate(&mut self) -> Option<ntcp_buffer::TxChunk> {
        let pool = &self.0;
        let limit = pool.limit.load(std::sync::atomic::Ordering::Acquire);
        let prev = pool
            .live
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| (cur < limit).then_some(cur + 1),
            )
            .ok()?;
        let _ = prev;
        pool.allocs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut mem = std::mem::ManuallyDrop::new(Vec::<u8>::with_capacity(pool.chunk_size));
        let ptr = mem.as_mut_ptr();
        let cap = mem.capacity();
        let ctx = Box::into_raw(Box::new(TrackingChunkCtx {
            pool: pool.clone(),
            buf: ptr,
            cap,
        }));
        // SAFETY: valid writable buffer owned by `TrackingChunkCtx` until `release_tracking_chunk`.
        Some(unsafe {
            ntcp_buffer::TxChunk::from_raw_parts(
                core::ptr::NonNull::new_unchecked(ptr),
                pool.chunk_size as u32,
                &TRACKING_VTABLE,
                ctx.cast(),
                0,
            )
        })
    }

    fn chunk_size(&self) -> usize {
        self.0.chunk_size
    }
}

#[test]
fn stage2_complete_tcp_checksum_from_pseudo_parts_handles_odd_boundaries() {
    let payload: Vec<u8> = (0..137).map(|i| (i * 37 + 11) as u8).collect();
    let mut base_hdr = [0u8; 32];
    base_hdr[0..4].copy_from_slice(&[0x1f, 0x90, 0xc3, 0x50]);
    base_hdr[4..8].copy_from_slice(&0x1122_3344u32.to_be_bytes());
    base_hdr[8..12].copy_from_slice(&0x5566_7788u32.to_be_bytes());
    base_hdr[12] = 0x80;
    base_hdr[13] = 0x18;
    base_hdr[14..16].copy_from_slice(&65535u16.to_be_bytes());
    // Seed non-inverted IPv4 pseudo-header sum in `[16..18]`.
    base_hdr[16..18].copy_from_slice(&0x9abc_u16.to_be_bytes());
    base_hdr[20..32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 1, 2, 0, 0, 3, 4]);

    let mut expected_hdr = base_hdr;
    complete_tcp_checksum_from_pseudo(&mut expected_hdr, &payload);

    // Split across odd, even, empty, and trailing-odd `TxPart::Chunk` boundaries.
    let mut chunk = ntcp_buffer::TxChunk::heap(256);
    assert_eq!(chunk.append(&payload), payload.len());
    let parts = [
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 0..1).unwrap()),
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 1..1).unwrap()),
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 1..4).unwrap()),
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 4..11).unwrap()),
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 11..50).unwrap()),
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 50..51).unwrap()),
        ntcp::TxPart::Chunk(ntcp_buffer::ChunkSlice::new(&chunk, 51..137).unwrap()),
    ];
    let mut multi_hdr = base_hdr;
    complete_tcp_checksum_from_pseudo_parts(&mut multi_hdr, &parts);
    assert_eq!(multi_hdr, expected_hdr);
}

#[test]
fn stage2_chunk_unsent_queue_coalesce_sge_cap_compact_and_zero_leak() {
    let backing = TrackingChunkPool::new(1024, 64);
    let mut pool = FastPathChunkPool::new();
    pool.ensure_source(|| Box::new(TrackingChunkSource(backing.clone())));
    let mut q = ChunkUnsentQueue::new(0, 1, 100);
    let mut reclaim = || Ok(0usize);

    // Multiple small writes coalesce in-place inside one shared tail chunk.
    let data: Vec<u8> = (0..10_000usize).map(|i| (i.wrapping_mul(13) & 0xff) as u8).collect();
    for chunk in data[..2000].chunks(137) {
        q.push_bytes(&mut pool, chunk, 100, &mut reclaim).unwrap();
    }
    assert_eq!(q.len(), 2000);
    assert!(q.spans.len() <= 2, "adjacent tail writes must coalesce in-place");

    // Push the remaining 8000 bytes (10 chunks total, > MAX_FAST_PATH_TX_PARTS=8).
    q.push_bytes(&mut pool, &data[2000..], 200, &mut reclaim)
        .unwrap();
    assert_eq!(q.len(), 10_000);
    let fit = q.max_bytes_within_parts(&pool, 10_000, MAX_FAST_PATH_TX_PARTS);
    assert_eq!(fit, 8 * 1024);

    // Verify `with_prefix_tx_parts` yields exact leading bytes in <= 8 Chunk parts.
    let mut observed = Vec::new();
    q.with_prefix_tx_parts(&pool, fit, |parts| {
        assert!(parts.len() <= MAX_FAST_PATH_TX_PARTS);
        for part in parts {
            assert!(matches!(part, ntcp::TxPart::Chunk(_)));
            observed.extend_from_slice(part.bytes());
        }
    });
    assert_eq!(observed, &data[..fit]);

    // Take 1-span (500 B), 2-span (1500 B), and many-span (6000 B) flights.
    let mut s1 = q.take_prefix_flight_spans(&mut pool, 500);
    assert!(matches!(s1, FlightSpans::One(_)));
    let mut s2 = q.take_prefix_flight_spans(&mut pool, 1500);
    assert!(matches!(s2, FlightSpans::Two(_)));
    let mut s3 = q.take_prefix_flight_spans(&mut pool, 6000);
    assert!(matches!(s3, FlightSpans::Many(_)));
    assert_eq!(q.len(), 2000);

    // Reject `compact_prefix` cleanly when requested length cannot fit in <= 8 chunks.
    let tiny_backing = TrackingChunkPool::new(128, 32);
    let mut tiny_pool = FastPathChunkPool::new();
    tiny_pool.ensure_source(|| Box::new(TrackingChunkSource(tiny_backing.clone())));
    let mut tq = ChunkUnsentQueue::new(0, 1, 100);
    tq.push_bytes(&mut tiny_pool, &data[..1200], 100, &mut reclaim)
        .unwrap();
    assert!(matches!(
        tq.compact_prefix(&mut tiny_pool, 1200, &mut reclaim),
        Err(ChunkAllocError::Exhausted)
    ));
    assert_eq!(tq.len(), 1200);
    tq.clear(&mut tiny_pool);
    tiny_pool.release_tail();
    assert_eq!(tiny_pool.live(), 0);
    assert_eq!(tiny_backing.live(), 0);

    // Release all spans & tail and verify zero leaked chunks.
    s1.release_all(&mut pool);
    s2.release_all(&mut pool);
    s3.release_all(&mut pool);
    q.clear(&mut pool);
    pool.release_tail();
    assert_eq!(pool.live(), 0);
    assert_eq!(backing.live(), 0);
}

#[test]
fn stage2_chunk_retx_partial_ack_multi_chunk_trim_and_age_pto() {
    let backing = TrackingChunkPool::new(1024, 32);
    let mut pool = FastPathChunkPool::new();
    pool.ensure_source(|| Box::new(TrackingChunkSource(backing.clone())));
    let mut q = ChunkUnsentQueue::new(0, 1, 1_000);
    let mut reclaim = || Ok(0usize);

    // Build a 3,000 B GSO flight spanning 3 separate 1024 B chunks (seg_mss = 1000).
    let payload: Vec<u8> = (0..3_000usize).map(|i| (i & 0xff) as u8).collect();
    q.push_bytes(&mut pool, &payload, 1_000, &mut reclaim)
        .unwrap();
    let spans = q.take_prefix_flight_spans(&mut pool, 3_000);
    pool.release_tail();
    let chunks_before_trim = backing.live();
    assert_eq!(chunks_before_trim, 3);

    let mut table = ChunkRetxTable::new();
    table.try_reserve_for_push(4, 4).unwrap();
    let node0 = table.push_flight(0, 10_000, 100, 3_100, 3_000, 1000, spans);
    assert_eq!(table.live_count(), 1);
    assert_eq!(table.conn_bytes(0), 3_000);
    assert_eq!(table.oldest_live(), Some((node0, 0, 10_000)));

    // Partial ACK trims 1,500 B -> leading chunk (1024 B) MUST be released immediately,
    // remaining 1,500 B > seg_mss (1000) keeps `seg_mss = 1000`.
    let has_more = table.retire_conn_acked(0, 1_600, 1, &mut pool);
    assert!(has_more);
    assert_eq!(table.live_count(), 1);
    assert_eq!(table.conn_bytes(0), 1_500);
    assert_eq!(backing.live(), 2, "fully-acked leading chunk must be released immediately");
    let mut scratch = Vec::new();
    let ranges = table
        .prepare_handoff_scratch(&[node0], &pool, &mut scratch)
        .unwrap();
    let slice = table.flight_slice(node0, &pool, &scratch, ranges[0]);
    assert_eq!(slice.seq_start, 1_600);
    assert_eq!(slice.seq_end, 3_100);
    assert_eq!(slice.seg_mss, 1000);
    assert_eq!(slice.payload, &payload[1_500..]);

    // Second partial ACK trims 1,000 B -> remaining 500 B <= seg_mss (1000) MUST demote
    // `seg_mss` to 0 (scalar) and release the second chunk!
    assert!(table.retire_conn_acked(0, 2_600, 1, &mut pool));
    assert_eq!(table.conn_bytes(0), 500);
    assert_eq!(backing.live(), 1);
    let ranges2 = table
        .prepare_handoff_scratch(&[node0], &pool, &mut scratch)
        .unwrap();
    let slice2 = table.flight_slice(node0, &pool, &scratch, ranges2[0]);
    assert_eq!(slice2.seg_mss, 0, "remaining <= seg_mss must demote to scalar");
    assert_eq!(slice2.payload, &payload[2_500..]);

    // Out-of-order older flight on conn 1 (simulating cold->fast graduation).
    let spans_old = pool
        .alloc_flight_spans_from_slice(&payload[..512], false, &mut reclaim)
        .unwrap();
    pool.release_tail();
    let _ = table.push_flight(1, 5_000, 10, 522, 512, 0, spans_old);
    table.note_out_of_order_tx();
    assert!(table.oldest_reached_floor(12_000, 5_000));
    let mut expired = Vec::new();
    let next_future = table.scan_floor_expired(
        12_000,
        5_000,
        |_| false,
        |slot| {
            expired.push(slot);
            true
        },
    );
    assert_eq!(expired, vec![1]);
    assert_eq!(next_future, Some(15_000));
    assert_eq!(
        table.earliest_exact_deadline(|slot, tx| Some(tx + if slot == 1 { 4_000 } else { 20_000 })),
        Some(9_000)
    );

    // Full retirement releases all remaining chunks cleanly.
    assert!(!table.retire_conn_acked(0, 3_100, 0, &mut pool));
    table.commit_detach_conn_fifo(1, &mut pool);
    assert_eq!(table.live_count(), 0);
    assert_eq!(pool.live(), 0);
    assert_eq!(backing.live(), 0);
}

#[test]
fn stage2_sync_core_slot_to_cold_with_chunks_mixed_order_and_blocked_rollback() {
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let server_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let c_addr = SocketAddr::new(client_ip, 40_000);
    let s_addr = SocketAddr::new(server_ip, 7000);
    let cfg = EndpointConfig {
        max_connections: 4,
        max_listeners: 2,
        max_buffer_bytes: 512 * 1024,
        connection: ConnectionConfig {
            mss: 1460,
            send_capacity: 65_536,
            receive_capacity: 65_536,
            timestamps: true,
            sack: true,
            rack: true,
            tlp: true,
            ecn: true,
            ecn_initiate: false,
            rto_min_us: 200_000,
            tcp_checksum_offload: false,
            nagle: false,
            delayed_ack_us: 40_000,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let mut now = 1_000_000u64;
    let mut server = Endpoint::for_local_address(cfg.clone(), [1; 32], now, server_ip).unwrap();
    server.fast_path_set_max_flight_payload(u16::MAX);
    let mut client = Endpoint::for_local_address(cfg, [2; 32], now, client_ip).unwrap();

    let listener = server.listen(s_addr, 4).unwrap();
    let c_id = client.connect(now, c_addr, s_addr).unwrap();
    let mut out = [0u8; 2048];
    let drain = |ep: &mut Endpoint, at: u64, buf: &mut [u8; 2048]| {
        let mut pkts = Vec::new();
        for _ in 0..32 {
            let polled = ep.poll_transmit(at, buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                pkts.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        pkts
    };
    for _ in 0..6 {
        now += 100;
        for (ip, pkt) in drain(&mut client, now, &mut out) {
            server.input(now, ip, &pkt).unwrap();
        }
        now += 100;
        for (ip, pkt) in drain(&mut server, now, &mut out) {
            client.input(now, ip, &pkt).unwrap();
        }
    }
    let s_id = server.accept(listener).unwrap();
    let core_slot = s_id.index() as u32;
    server.fast_path_set_egress(s_id, 1, 1480);
    assert!(server.fast_path_slot_hot(core_slot).unwrap().fast_ok());

    let mut ring = FastPathRetxRing::try_new_with_capacity(64, 64).unwrap();
    let mut fifo = ConnTxFifo::default();
    let backing = TrackingChunkPool::new(1024, 32);
    let mut chunk_pool = FastPathChunkPool::new();
    chunk_pool.ensure_source(|| Box::new(TrackingChunkSource(backing.clone())));
    let mut chunk_retx = ChunkRetxTable::new();
    chunk_retx.try_reserve_for_push(4, 4).unwrap();
    let mut reclaim = || Ok(0usize);

    // 1. Small scalar flight #1 in `FastPathRetxRing` (200 B).
    let eff_mss = server.fast_path_slot_hot(core_slot).unwrap().mss;
    let gso_len = usize::from(eff_mss) * 2;
    let p1 = vec![0xAAu8; 200];
    let mut hdr = [0u8; 32];
    now += 1_000;
    let prep1 = server
        .fast_path_tx_multi_prepare_pipelined(
            core_slot,
            now,
            now as u32,
            (now / 1_000) as u32,
            200,
            eff_mss,
            false,
            false,
            gso_len as u32,
            0,
            0,
            &mut hdr,
        )
        .unwrap();
    let seq1_s = prep1.seq_start;
    let seq1_e = prep1.seq_end;
    let _ = server.fast_path_tx_multi_commit_pipelined(prep1);
    ring.alloc_slot_for_conn(&mut fifo, core_slot, now, seq1_s, seq1_e, &p1);

    // 2. Multi-chunk GSO flight #2 in `ChunkRetxTable` (2 * eff_mss).
    let p2: Vec<u8> = (0..gso_len).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
    now += 1_000;
    let prep2 = server
        .fast_path_tx_multi_prepare_pipelined(
            core_slot,
            now,
            now as u32,
            (now / 1_000) as u32,
            gso_len as u32,
            eff_mss,
            true,
            true,
            0,
            0,
            0,
            &mut hdr,
        )
        .unwrap();
    let seq2_s = prep2.seq_start;
    let seq2_e = prep2.seq_end;
    let _ = server.fast_path_tx_multi_commit_pipelined(prep2);
    let spans2 = chunk_pool
        .alloc_flight_spans_from_slice(&p2, false, &mut reclaim)
        .unwrap();
    chunk_pool.release_tail();
    chunk_retx.push_flight(core_slot, now, seq2_s, seq2_e, gso_len as u32, eff_mss, spans2);

    // Exhaust endpoint BufferMemory so atomic handoff MUST return `Blocked`.
    server.set_embedding_charge(512 * 1024);
    let mut delack_slot = FAST_PATH_NONE_U16;
    let mut handoff = HandoffTracker::try_new(4).unwrap();
    let mut scratch = Vec::new();
    let blocked = sync_core_slot_to_cold_with_chunks(
        &mut server,
        Some(&mut ring),
        Some(&mut fifo),
        &mut chunk_retx,
        &mut chunk_pool,
        &mut scratch,
        None,
        None,
        Some(&mut delack_slot),
        &mut handoff,
        core_slot,
        now + 1_000,
    );
    assert_eq!(blocked, HandoffOutcome::Blocked);
    // BOTH ring prefix and chunk suffix MUST remain completely intact!
    assert_eq!(ring.live_count(), 1);
    assert!(!fifo.is_empty());
    assert_eq!(chunk_retx.live_count(), 1);
    assert_eq!(chunk_retx.conn_bytes(core_slot), gso_len);
    assert!(backing.live() > 0);

    // Release budget pressure -> retry handoff -> succeeds atomically!
    server.set_embedding_charge(0);
    now += 2_000;
    let synced = sync_core_slot_to_cold_with_chunks(
        &mut server,
        Some(&mut ring),
        Some(&mut fifo),
        &mut chunk_retx,
        &mut chunk_pool,
        &mut scratch,
        None,
        None,
        Some(&mut delack_slot),
        &mut handoff,
        core_slot,
        now,
    );
    assert!(matches!(
        synced,
        HandoffOutcome::Synced {
            tx_injected: true,
            ..
        }
    ));
    assert_eq!(ring.live_count(), 0);
    assert!(fifo.is_empty());
    assert_eq!(chunk_retx.live_count(), 0);
    assert_eq!(chunk_pool.live(), 0);
    assert_eq!(backing.live(), 0);

    // Cold connection owns all 3 wire segments (1 scalar + 2-seg GSO = `200 + gso_len` B)
    // and retransmits exact `[p1, p2]`!
    let total_len = 200 + gso_len;
    let info = server.transport_info(s_id).unwrap();
    assert_eq!(info.unacked, 3);
    assert_eq!(server.send_progress(s_id).unwrap().queued_end, total_len as u64);
    let mut got = Vec::new();
    let mut rbuf = [0u8; 4096];
    for _ in 0..32 {
        now += 50_000;
        let _ = server.on_timeout(now, 16);
        for (ip, pkt) in drain(&mut server, now, &mut out) {
            client.input(now, ip, &pkt).unwrap();
        }
        while let Ok(n) = client.read(c_id, &mut rbuf) {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&rbuf[..n]);
        }
        for (ip, pkt) in drain(&mut client, now, &mut out) {
            server.input(now, ip, &pkt).unwrap();
        }
        if got.len() == total_len && server.transport_info(s_id).unwrap().unacked == 0 {
            break;
        }
    }
    let mut expected = Vec::with_capacity(total_len);
    expected.extend_from_slice(&p1);
    expected.extend_from_slice(&p2);
    assert_eq!(got, expected);
}

#[test]
fn sync_core_slot_to_cold_handles_closed_slot_terminally_without_blocking() {
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let server_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let c_addr = SocketAddr::new(client_ip, 40_001);
    let s_addr = SocketAddr::new(server_ip, 7001);
    let cfg = EndpointConfig {
        max_connections: 4,
        max_listeners: 2,
        max_buffer_bytes: 512 * 1024,
        connection: ConnectionConfig {
            mss: 1460,
            send_capacity: 65_536,
            receive_capacity: 65_536,
            timestamps: true,
            sack: true,
            rack: true,
            tlp: true,
            ecn: true,
            ecn_initiate: false,
            rto_min_us: 200_000,
            tcp_checksum_offload: false,
            nagle: false,
            delayed_ack_us: 40_000,
            ..ConnectionConfig::default()
        },
        ..EndpointConfig::default()
    };
    let mut now = 1_000_000u64;
    let mut server = Endpoint::for_local_address(cfg.clone(), [1; 32], now, server_ip).unwrap();
    let mut client = Endpoint::for_local_address(cfg, [2; 32], now, client_ip).unwrap();

    let listener = server.listen(s_addr, 4).unwrap();
    let _c_id = client.connect(now, c_addr, s_addr).unwrap();
    let mut out = [0u8; 2048];
    let drain = |ep: &mut Endpoint, at: u64, buf: &mut [u8; 2048]| {
        let mut pkts = Vec::new();
        for _ in 0..32 {
            let polled = ep.poll_transmit(at, buf, 16).unwrap();
            if let Some(pkt) = polled.packet {
                pkts.push((pkt.ip, buf[..pkt.len].to_vec()));
            }
            if !polled.more_work {
                break;
            }
        }
        pkts
    };
    for _ in 0..6 {
        now += 100;
        for (ip, pkt) in drain(&mut client, now, &mut out) {
            server.input(now, ip, &pkt).unwrap();
        }
        now += 100;
        for (ip, pkt) in drain(&mut server, now, &mut out) {
            client.input(now, ip, &pkt).unwrap();
        }
    }
    let s_id = server.accept(listener).unwrap();
    let core_slot = s_id.index() as u32;
    server.fast_path_set_egress(s_id, 1, 1480);

    let mut ring = FastPathRetxRing::try_new_with_capacity(64, 64).unwrap();
    let mut fifo = ConnTxFifo::default();
    let mut pending_rx = PendingFastRx::default();
    let mut delack_ring = FastPathDelayedAckRing::try_new_with_capacity(64).unwrap();
    let mut delack_slot = delack_ring.arm(core_slot, now + 40_000, |_| {});
    let mut handoff = HandoffTracker::try_new(4).unwrap();

    let eff_mss = server.fast_path_slot_hot(core_slot).unwrap().mss;
    let payload = vec![0xBBu8; 128];
    let mut hdr = [0u8; 32];
    now += 1_000;
    let prep = server
        .fast_path_tx_multi_prepare_pipelined(
            core_slot,
            now,
            now as u32,
            (now / 1_000) as u32,
            payload.len() as u32,
            eff_mss,
            false,
            false,
            0,
            0,
            0,
            &mut hdr,
        )
        .unwrap();
    let (seq_s, seq_e) = (prep.seq_start, prep.seq_end);
    let _ = server.fast_path_tx_multi_commit_pipelined(prep);
    ring.alloc_slot_for_conn(&mut fifo, core_slot, now, seq_s, seq_e, &payload);
    pending_rx.push_back(ntcp::RxFrame::copy_from_slice(b"unread-fast-rx"));
    handoff.mark_pending(core_slot, true, false);

    // Abort the connection so core is terminal `State::Closed` while the adapter
    // still holds a live TX flight, an unread fast-RX frame, and a latched PTO.
    server.advance_clock(now).unwrap();
    server.abort(s_id).unwrap();
    assert!(server.fast_path_slot_is_closed(core_slot));

    let outcome = sync_core_slot_to_cold(
        &mut server,
        Some(&mut ring),
        Some(&mut fifo),
        Some(&mut pending_rx),
        Some(&mut delack_ring),
        Some(&mut delack_slot),
        &mut handoff,
        core_slot,
        now + 1_000,
    );
    assert_eq!(
        outcome,
        HandoffOutcome::Synced {
            tx_injected: true,
            rx_injected: false,
            pto_promoted: false,
            delack_promoted: false,
        }
    );
    assert_eq!(ring.live_count(), 0);
    assert!(fifo.is_empty());
    assert!(pending_rx.is_empty());
    assert_eq!(delack_slot, FAST_PATH_NONE_U16);
    assert_eq!(delack_ring.live_count(), 0);
}
