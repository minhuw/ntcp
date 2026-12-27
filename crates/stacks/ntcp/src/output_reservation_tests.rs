extern crate std;
use super::*;
use crate::TransmitAttempt;
use crate::test_support::{addr4, addr6, exchange_endpoints};

fn endpoint() -> Endpoint {
    Endpoint::new(
        EndpointConfig {
            max_connections: 4,
            max_listeners: 2,
            connection: ConnectionConfig {
                pmtud: Some(crate::PmtudConfig::new(1500)),
                mss: 1000,
                nagle: false,
                sack: true,
                ..Default::default()
            },
            ..Default::default()
        },
        [1; 32],
        0,
        |_| true,
    )
    .unwrap()
}

fn handshake(a: &mut Endpoint, b: &mut Endpoint, local: SocketAddr, remote: SocketAddr) -> (ListenerId, ConnectionId, ConnectionId) {
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    let mut bytes = [0; 2048];
    for i in 0..3 {
        let (src, dst) = if i == 1 { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
        let p = src.poll_transmit(1, &mut bytes, 16).unwrap().packet.unwrap();
        dst.input(1, p.ip, &bytes[..p.len]).unwrap();
    }
    let server = b.accept(listener).unwrap();
    (listener, client, server)
}

fn configured_pair(
    pacing: Option<bool>,
    granularity: Option<crate::TimestampGranularity>,
    adaptive_ack: bool,
) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, mut b) = (endpoint(), endpoint());
    for e in [&mut a, &mut b] {
        e.config.connection.adaptive_ack = adaptive_ack;
        if let Some(g) = granularity {
            e.config.connection.timestamps = true;
            e.config.connection.timestamp_granularity = g;
        }
    }
    if let Some(general) = pacing {
        a.config.connection.prr = !general;
        if general {
            a.config.connection.pacing = Some(crate::PacingConfig {
                initial_window_burst: false, max_burst_segments: 1, ..Default::default()
            });
        }
    }
    let (_, client, server) = handshake(&mut a, &mut b, addr4(1, 40000), addr4(2, 8080));
    a.enable_output_reservations().unwrap();
    (a, b, client, server)
}

fn pair() -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    configured_pair(None, None, false)
}

fn poll_res(a: &mut Endpoint, now: u64, bytes: &mut [u8]) -> (Transmit, TransmitAttempt) {
    let (out, tok) = a.poll_reserved_transmit(now, bytes, 16).unwrap();
    (out.packet.unwrap(), tok.unwrap())
}

fn poll_res_for(a: &mut Endpoint, now: u64, id: ConnectionId, bytes: &mut [u8]) -> (Transmit, TransmitAttempt) {
    let (out, tok) = a.poll_reserved_transmit_for(now, id, bytes, 16).unwrap();
    (out.packet.unwrap(), tok.unwrap())
}

fn restamped(segment: &[u8], at: usize, tsval: u32, rebuilt: &[u8]) -> std::vec::Vec<u8> {
    let mut expected = segment.to_vec();
    expected[at..at + 4].copy_from_slice(&tsval.to_be_bytes());
    expected[16..18].copy_from_slice(&rebuilt[16..18]);
    expected
}

fn reservation_charge(n: usize) -> usize {
    n * (core::mem::size_of::<crate::output_reservation::OutputReservation>()
        + crate::output_reservation::RESERVATION_INITIAL_PARTS
            * core::mem::size_of::<crate::output_reservation::OwnedTxPart>())
}

fn capture_raw(a: &mut Endpoint, id: ConnectionId, header: Header, options: &[u8], payload: &[u8], ecn: u8) -> (IpMetadata, TransmitAttempt) {
    let t = a.tuple(id).unwrap();
    let ip = IpMetadata { source: t.local.ip(), destination: t.remote.ip() };
    let mut bytes = [0; 200];
    let len = wire::encode(ip, header, options, payload, &mut bytes).unwrap();
    let packet = Transmit {
        connection: Some(id), tx_timestamp: None, ipv4_options: Default::default(),
        ecn, ip, len, hop_limit: 64, dscp: 0, flow_label: 0, mark: 0,
    };
    let token = a.reservations[0].token().unwrap();
    a.reservations[0].capture_bytes_for_test(&mut a.tx_pool, &packet, &bytes, token);
    a.reservation_held(0);
    (ip, token)
}

fn two_flows() -> (Endpoint, Endpoint, [ConnectionId; 2], [ConnectionId; 2]) {
    let (mut a, mut b) = (endpoint(), endpoint());
    let remote = addr4(2, 8080);
    let listener = b.listen(remote, 4).unwrap();
    let (mut clients, mut peers) = (std::vec::Vec::new(), std::vec::Vec::new());
    for port in [40000, 40001] {
        clients.push(a.connect(0, addr4(1, port), remote).unwrap());
        exchange_endpoints(&mut a, &mut b, 0);
        peers.push(b.accept(listener).unwrap());
    }
    a.enable_output_reservations_with_capacity(2).unwrap();
    (a, b, clients.try_into().unwrap(), peers.try_into().unwrap())
}

fn gso_pair(ipv6: bool, gso: bool) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, mut b) = (endpoint(), endpoint());
    for e in [&mut a, &mut b] {
        e.config.connection.pmtud.as_mut().unwrap().initial_search_low = Some(if ipv6 { 1280 } else { 1040 });
        e.config.connection.timestamps = true;
        e.config.connection.prr_pacing = false;
        e.config.connection.initial_window = crate::InitialWindow::Iw10;
        e.config.connection.send_capacity = 16_384;
        e.config.connection.receive_capacity = 16_384;
    }
    let (local, remote) = if ipv6 { (addr6(1, 40000), addr6(2, 8080)) } else { (addr4(1, 40000), addr4(2, 8080)) };
    let (_, client, server) = handshake(&mut a, &mut b, local, remote);
    if gso {
        a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 5000, max_segments: 4 }).unwrap();
    } else {
        a.enable_output_reservations_with_capacity(2).unwrap();
    }
    (a, b, client, server)
}

fn device_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]))).sum();
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

#[test]
fn reserved_data_fin_partial_acceptance_barrier_and_offload_checksum() {
    let (mut a, mut b, id, peer) = pair();
    let mut bytes = [0; 2048];
    a.write(id, &[7; 300]).unwrap();
    a.shutdown(id).unwrap();
    let (original, attempt) = poll_res(&mut a, 2, &mut bytes);
    let parsed = wire::parse(original.ip, &bytes[..original.len]).unwrap();
    let start = parsed.header.sequence;
    assert!(parsed.payload.len() == 300 && parsed.header.flags & wire::FIN != 0);
    assert_eq!(a.write(id, b"x"), Err(EndpointError::Connection(Error::InvalidState)));
    assert_eq!((a.abort(id), a.release(id), a.on_timeout(3, 16)), (Err(EndpointError::OutputReserved), Err(EndpointError::OutputReserved), Ok(false)));
    assert_eq!(a.input(3, original.ip, &bytes[..original.len]), Ok(InputDisposition::Dropped));
    assert_eq!(a.poll_transmit(3, &mut bytes, 16).unwrap().packet.unwrap().connection, None);
    assert_eq!(a.poll_reserved_transmit(3, &mut bytes, 16), Err(EndpointError::OutputReserved));
    let progress = a.send_progress(id).unwrap();
    let mut accepted_packets = 0;
    let mut delivered = Vec::with_capacity(30);
    crate::allocation_tests::fail_after(0, || {
        a.set_endpoint_first_hop_mtu(3, 100).unwrap();
        assert!(a.reject_unsubmitted(attempt).unwrap() && !a.reject_unsubmitted(attempt).unwrap() && !a.accept_transmit(a.now, attempt).unwrap());
        let (mut total, mut n) = (0u32, 0usize);
        while a.reservations[0].current.is_some() {
            let (p, token) = poll_res(&mut a, 3, &mut bytes);
            let seg = wire::parse(p.ip, &bytes[..p.len]).unwrap();
            assert!(p.len + 20 <= 100 && seg.header.sequence == start.wrapping_add(total) && seg.payload.iter().all(|&x| x == 7));
            let count = seg.payload.len() as u32;
            assert_eq!(seg.header.flags & wire::FIN != 0, total + count == 300);
            if n == 1 {
                a.set_first_hop_mtu(3, id, 68).unwrap();
                assert!(a.reject_unsubmitted(token).unwrap() && !a.accept_transmit(a.now, token).unwrap());
            } else {
                delivered.push((p.ip, bytes, p.len));
                assert!(a.accept_transmit(a.now, token).unwrap() && !a.accept_transmit(a.now, token).unwrap());
                total += count;
                accepted_packets += 1;
            }
            n += 1;
            assert!(n < 30);
        }
        assert_eq!(total, 300);
    });
    for (ip, pkt, len) in &delivered { b.input(3, *ip, &pkt[..*len]).unwrap(); }
    assert!(a.send_progress(id).unwrap() == progress && b.readable_bytes(peer).unwrap() == 300);
    assert!(a.poll_transmit(3, &mut bytes, 16).unwrap().packet.is_none());
    assert_eq!(a.transport_info(id).unwrap().delivered_segments, 1);
    let ack = b.poll_transmit(4, &mut bytes, 16).unwrap().packet.unwrap();
    a.input(4, ack.ip, &bytes[..ack.len]).unwrap();
    let info = a.transport_info(id).unwrap();
    assert!(info.delivered_segments == 1 + accepted_packets && info.delivered_segments_valid);

    // TCP checksum offload leaves partial checksums on handshake, reservation, and fragments.
    let (mut a, mut b) = (endpoint(), endpoint());
    a.config.connection.tcp_checksum_offload = true;
    let listener = b.listen(addr4(2, 8080), 4).unwrap();
    let id = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let complete = |buf: &mut [u8], len: usize, ip| {
        let seg = &mut buf[..len];
        assert_eq!(wire::parse(ip, seg).err(), Some(wire::WireError::InvalidChecksum));
        let sum = device_checksum(seg);
        seg[16..18].copy_from_slice(&sum.to_be_bytes());
        wire::parse(ip, seg).unwrap();
    };
    for i in 0..3 {
        if i == 1 {
            let p = b.poll_transmit(1, &mut bytes, 16).unwrap().packet.unwrap();
            a.input(1, p.ip, &bytes[..p.len]).unwrap();
        } else {
            let p = a.poll_transmit(1, &mut bytes, 16).unwrap().packet.unwrap();
            complete(&mut bytes, p.len, p.ip);
            assert_eq!(b.input(1, p.ip, &bytes[..p.len]), Ok(InputDisposition::Processed));
        }
    }
    let peer = b.accept(listener).unwrap();
    a.enable_output_reservations().unwrap();
    assert!(a.reservations.iter().all(|r| r.checksum_partial));
    a.write(id, &[7; 300]).unwrap();
    let (_, attempt) = poll_res(&mut a, 2, &mut bytes);
    a.set_endpoint_first_hop_mtu(3, 100).unwrap();
    assert!(a.reject_unsubmitted(attempt).unwrap());
    let mut fragments = 0;
    while a.reservations[0].current.is_some() {
        let (p, token) = poll_res(&mut a, 3, &mut bytes);
        assert!(p.len + 20 <= 100);
        complete(&mut bytes, p.len, p.ip);
        assert_eq!(b.input(3, p.ip, &bytes[..p.len]), Ok(InputDisposition::Processed));
        assert!(a.accept_transmit(a.now, token).unwrap());
        fragments += 1;
    }
    assert!(fragments > 3 && b.readable_bytes(peer).unwrap() == 300 && b.checksum_errors() == 0);
}

#[test]
fn reserved_syn_reset_timestamp_cancellation_and_rebuild_tsval() {
    // SYN repair preserves SYN+ECE+CWR flags.
    let mut a = endpoint();
    a.enable_output_reservations().unwrap();
    let id = a.connect(0, addr4(1, 1), addr4(2, 2)).unwrap();
    let mut bytes = [0; 2048];
    let (_, token) = poll_res(&mut a, 0, &mut bytes);
    a.set_first_hop_mtu(0, id, 68).unwrap();
    a.reject_unsubmitted(token).unwrap();
    let (p, token) = poll_res(&mut a, 0, &mut bytes);
    let flags = wire::parse(p.ip, &bytes[..p.len]).unwrap().header.flags;
    assert!(flags & SYN != 0 && flags & (wire::ECE | wire::CWR) == wire::ECE | wire::CWR);
    a.accept_transmit(a.now, token).unwrap();
    assert!(a.poll_transmit(0, &mut bytes, 16).unwrap().packet.is_none());

    // TX timestamp cancellation on rejection + RST repair after abort.
    let (mut a, _, id, _) = pair();
    a.set_tx_timestamp_capacity(id, 4).unwrap();
    let req = crate::TxTimestampRequest { cookie: 9, scheduled: true, software_transmit: true, hardware_transmit: true, acknowledged: true };
    a.write_with_timestamp(id, b"timestamp", false, false, None, req).unwrap();
    let (_, token) = poll_res(&mut a, 2, &mut bytes);
    assert_eq!(a.next_tx_timestamp(id).unwrap().unwrap().stage, TxTimestampStage::Scheduled);
    a.reject_unsubmitted(token).unwrap();
    for source in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
        let ev = a.next_tx_timestamp(id).unwrap().unwrap();
        assert_eq!((ev.stage, ev.source, ev.outcome), (TxTimestampStage::Transmit, source, crate::TxTimestampOutcome::Cancelled));
    }
    let (p, token) = poll_res(&mut a, 2, &mut bytes);
    assert!(p.tx_timestamp.is_none());
    a.accept_transmit(a.now, token).unwrap();
    a.abort(id).unwrap();
    let (_, token) = poll_res(&mut a, 3, &mut bytes);
    a.reject_unsubmitted(token).unwrap();
    assert_eq!(a.release(id), Err(EndpointError::OutputReserved));
    let (p, token) = poll_res(&mut a, 4, &mut bytes);
    assert!(p.connection == Some(id) && wire::parse(p.ip, &bytes[..p.len]).unwrap().header.flags & RST != 0);
    a.accept_transmit(a.now, token).unwrap();

    // Rebuilt SYN keeps option layout with updated TSval and passes RTT echo check.
    let (mut a, mut b) = (endpoint(), endpoint());
    a.config.connection.timestamps = true;
    b.config.connection.timestamps = true;
    a.enable_output_reservations().unwrap();
    let listener = b.listen(addr4(2, 8080), 4).unwrap();
    let id = a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let (p, token) = poll_res(&mut a, 1_000, &mut bytes);
    let selected = bytes[..p.len].to_vec();
    a.reject_unsubmitted(token).unwrap();
    let (p, token) = poll_res(&mut a, 3_000, &mut bytes);
    let tsval = a.slot(id).unwrap().connection.timestamp_value(3_000);
    assert_ne!(tsval, a.slot(id).unwrap().connection.timestamp_value(1_000));
    let rebuilt = bytes[..p.len].to_vec();
    assert_eq!(rebuilt, restamped(&selected, 28, tsval, &rebuilt));
    let s = wire::parse(p.ip, &rebuilt).unwrap();
    assert!(s.raw_options.len() == 20 && s.raw_options[..2] == [2, 4] && s.raw_options[4..8] == [4, 2, 8, 10] && s.raw_options[16..19] == [1, 3, 3]);
    assert_eq!(s.options.timestamps, Some((tsval, 0)));
    a.accept_transmit(3_000, token).unwrap();
    b.input(3_000, p.ip, &rebuilt).unwrap();
    let p = b.poll_transmit(3_000, &mut bytes, 16).unwrap().packet.unwrap();
    assert_eq!(wire::parse(p.ip, &bytes[..p.len]).unwrap().options.timestamps.unwrap().1, tsval);
    a.input(5_000, p.ip, &bytes[..p.len]).unwrap();
    let info = a.transport_info(id).unwrap();
    assert_eq!((info.state, info.rtt_us), (State::Established, Some(2_000)));
    let (p, token) = poll_res(&mut a, 5_000, &mut bytes);
    a.accept_transmit(5_000, token).unwrap();
    b.input(5_000, p.ip, &bytes[..p.len]).unwrap();
    assert!(b.accept(listener).is_ok());

    // Established data+SACK rebuild differs only in TSval.
    let (mut a, mut b, id, server) = configured_pair(None, Some(crate::TimestampGranularity::Milliseconds), false);
    b.write(server, &[5; 2000]).unwrap();
    b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    let p = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    a.input(2, p.ip, &bytes[..p.len]).unwrap();
    a.write(id, b"reply").unwrap();
    let (p, token) = poll_res(&mut a, 3_000, &mut bytes);
    let selected = bytes[..p.len].to_vec();
    let s = wire::parse(p.ip, &selected).unwrap();
    assert!(s.payload == b"reply" && s.options.sack_blocks[0].is_some() && s.raw_options[..4] == [1, 1, 8, 10] && s.raw_options[12..14] == [1, 1]);
    a.reject_unsubmitted(token).unwrap();
    let (p, token) = poll_res(&mut a, 9_000, &mut bytes);
    let tsval = a.slot(id).unwrap().connection.timestamp_value(9_000);
    let rebuilt = bytes[..p.len].to_vec();
    assert!(tsval != s.options.timestamps.unwrap().0 && rebuilt == restamped(&selected, 24, tsval, &rebuilt));
    wire::parse(p.ip, &rebuilt).unwrap();
    a.accept_transmit(9_000, token).unwrap();

    // Rebuild charges timestamp credit to the tick of its actual TSval.
    let (mut a, mut b) = (endpoint(), endpoint());
    for e in [&mut a, &mut b] {
        e.config.connection.timestamps = true;
        e.config.connection.timestamp_bytes_per_tick = 1500;
    }
    let (_, id, _) = handshake(&mut a, &mut b, addr4(1, 40000), addr4(2, 8080));
    a.enable_output_reservations().unwrap();
    a.write(id, &[1; 3000]).unwrap();
    let (p, tok) = poll_res(&mut a, 1_000, &mut bytes);
    let first = wire::parse(p.ip, &bytes[..p.len]).unwrap().payload.len();
    a.reject_unsubmitted(tok).unwrap();
    let (p, tok) = poll_res(&mut a, 2_000, &mut bytes);
    assert_eq!(wire::parse(p.ip, &bytes[..p.len]).unwrap().payload.len(), first);
    a.accept_transmit(2_000, tok).unwrap();
    let (p, tok) = poll_res(&mut a, 2_000, &mut bytes);
    assert_eq!(wire::parse(p.ip, &bytes[..p.len]).unwrap().payload.len(), 1500 - first);
    a.accept_transmit(2_000, tok).unwrap();
}

#[test]
fn reserved_option_splitting_dsack_and_ecn_cwr_deferral() {
    // 4-block SACK option splitting across fragments + URG/FIN/wrap + ordinal exhaustion.
    let (mut a, _, id, _) = pair();
    let hdr = Header { source_port: 1, destination_port: 2, sequence: u32::MAX - 4, acknowledgment: 100, flags: ACK | wire::FIN | wire::URG, ae: false, window: 512, urgent_pointer: 9 };
    let mut opts = [0; 36];
    opts[..4].copy_from_slice(&[1, 1, 5, 34]);
    for i in 0..4 {
        opts[4 + i * 8..8 + i * 8].copy_from_slice(&(10 + i as u32 * 10).to_be_bytes());
        opts[8 + i * 8..12 + i * 8].copy_from_slice(&(15 + i as u32 * 10).to_be_bytes());
    }
    let (ip, token) = capture_raw(&mut a, id, hdr, &opts, &[3; 20], 0);
    a.set_first_hop_mtu(2, id, 68).unwrap();
    a.reject_unsubmitted(token).unwrap();
    let (mut bytes, mut blocks, mut total) = ([0; 200], std::vec::Vec::new(), 0u32);
    while a.reservations[0].current.is_some() {
        let (p, token) = poll_res_for(&mut a, 2, id, &mut bytes);
        let s = wire::parse(ip, &bytes[..p.len]).unwrap();
        assert!(p.len <= 48 && s.header.sequence == hdr.sequence.wrapping_add(total));
        assert_eq!(s.header.urgent_pointer, 9u16.saturating_sub(total as u16));
        blocks.extend(s.options.sack_blocks.into_iter().flatten());
        total += s.payload.len() as u32;
        assert_eq!(s.header.flags & wire::FIN != 0, total == 20);
        a.accept_transmit(a.now, token).unwrap();
    }
    assert_eq!((blocks.as_slice(), total), (&[(10, 15), (20, 25), (30, 35), (40, 45)][..], 20));
    a.reservations[0].ordinal = u64::MAX;
    a.write(id, b"x").unwrap();
    assert!(a.poll_reserved_transmit(2, &mut bytes, 16).is_err());
    assert!(a.poll_transmit(2, &mut bytes, 16).unwrap().packet.is_some());

    // Real duplicate keeps consumed D-SACK across rejection.
    let (mut a, mut b, id, peer) = pair();
    let mut bytes = [0; 2048];
    b.write(peer, b"duplicate").unwrap();
    let p = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    a.input(2, p.ip, &bytes[..p.len]).unwrap();
    a.input(2, p.ip, &bytes[..p.len]).unwrap();
    let (p, token) = poll_res(&mut a, 2, &mut bytes);
    let s = wire::parse(p.ip, &bytes[..p.len]).unwrap();
    let blocks = s.options.sack_blocks;
    assert!(s.payload.is_empty() && blocks[0].is_some());
    a.set_first_hop_mtu(2, id, 68).unwrap();
    a.reject_unsubmitted(token).unwrap();
    let (p, token) = poll_res(&mut a, 2, &mut bytes);
    assert_eq!(wire::parse(p.ip, &bytes[..p.len]).unwrap().options.sack_blocks, blocks);
    a.accept_transmit(a.now, token).unwrap();

    // Above-ACK D-SACK pair without room beside TS reports containing block only.
    let (mut a, _, id, _) = pair();
    let hdr = Header { source_port: 1, destination_port: 2, sequence: 100, acknowledgment: 100, flags: ACK, ae: false, window: 512, urgent_pointer: 0 };
    let mut opts = [0; 32];
    opts[..16].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 5, 18]);
    for (i, seq) in [110u32, 120, 105, 130].into_iter().enumerate() { opts[16 + i * 4..20 + i * 4].copy_from_slice(&seq.to_be_bytes()); }
    let (ip, token) = capture_raw(&mut a, id, hdr, &opts, &[], 0);
    a.set_first_hop_mtu(2, id, 68).unwrap();
    a.reject_unsubmitted(token).unwrap();
    assert_eq!(a.reservations[0].fragment(a.tx_pool.arena(), 36, &mut bytes, true, 1), Err(EndpointError::ReservationMtuTooSmall));
    assert_eq!(a.reservations[0].current.as_ref().unwrap().sacks, 0);
    let (p, token) = poll_res_for(&mut a, 2, id, &mut bytes);
    let s = wire::parse(ip, &bytes[..p.len]).unwrap();
    assert_eq!((p.len, s.raw_options.len(), s.options.sack_blocks[0], s.options.sack_blocks[1]), (44, 24, Some((105, 130)), None));
    assert!(a.reservations[0].current.as_ref().unwrap().finished);
    a.accept_transmit(a.now, token).unwrap();
    assert!(a.reservations[0].current.is_none());

    // Options-only fragment defers ECN/CWR until first accepted data fragment.
    let (mut a, _, id, _) = pair();
    let t = a.tuple(id).unwrap();
    let hdr = Header { source_port: t.local.port(), destination_port: t.remote.port(), sequence: u32::MAX - 4, acknowledgment: 100, flags: ACK | wire::CWR, ae: false, window: 512, urgent_pointer: 0 };
    let mut opts = [0; 36];
    opts[..4].copy_from_slice(&[1, 1, 5, 34]);
    for (i, seq) in [110u32, 120, 105, 130, 140, 150, 160, 170].into_iter().enumerate() { opts[4 + i * 4..8 + i * 4].copy_from_slice(&seq.to_be_bytes()); }
    let (ip, token) = capture_raw(&mut a, id, hdr, &opts, &[7; 40], 2);
    a.set_first_hop_mtu(2, id, 68).unwrap();
    a.reject_unsubmitted(token).unwrap();
    let (mut total, mut pure_acks, mut cwr_packets, mut rejected_data) = (0u32, 0, 0, false);
    while a.reservations[0].current.is_some() {
        let (p, token) = poll_res_for(&mut a, 2, id, &mut bytes);
        let s = wire::parse(ip, &bytes[..p.len]).unwrap();
        assert!(p.len + 20 <= 68 && s.header.sequence == hdr.sequence.wrapping_add(total));
        if s.payload.is_empty() {
            assert!(p.ecn == 0 && s.header.flags & wire::CWR == 0);
            assert_eq!(s.options.sack_blocks[..3], [Some((110, 120)), Some((105, 130)), Some((140, 150))]);
            pure_acks += 1;
        } else {
            assert!(p.ecn == 2 && (s.header.flags & wire::CWR != 0) == (total == 0));
            if !rejected_data { a.reject_unsubmitted(token).unwrap(); rejected_data = true; continue; }
            cwr_packets += usize::from(s.header.flags & wire::CWR != 0);
            total += s.payload.len() as u32;
        }
        a.accept_transmit(a.now, token).unwrap();
    }
    assert_eq!((pure_acks, cwr_packets, total), (1, 1, 40));
}

#[test]
fn reserved_released_owners_abandon_impossible_headers_wouldblock_and_stateless() {
    let mut bytes = [0; 2048];
    // Released reset owner & closed listener child can still repair held RST.
    let (mut a, _, id, _) = pair();
    a.abort(id).unwrap();
    a.release(id).unwrap();
    let (_, tok) = poll_res(&mut a, 2, &mut bytes);
    assert!(a.reject_unsubmitted(tok).unwrap());
    let (p, tok) = poll_res(&mut a, 3, &mut bytes);
    assert!(p.connection == Some(id) && wire::parse(p.ip, &bytes[..p.len]).unwrap().header.flags & RST != 0);
    assert!(a.accept_transmit(a.now, tok).unwrap() && !a.connection_exists(id));

    let (mut a, mut b) = (endpoint(), endpoint());
    b.enable_output_reservations().unwrap();
    let listener = b.listen(addr4(2, 8080), 4).unwrap();
    a.connect(0, addr4(1, 40000), addr4(2, 8080)).unwrap();
    let p = a.poll_transmit(1, &mut bytes, 16).unwrap().packet.unwrap();
    b.input(1, p.ip, &bytes[..p.len]).unwrap();
    let child = b.connection_id(Tuple { local: addr4(2, 8080), remote: addr4(1, 40000) }).unwrap();
    b.close_listener(listener).unwrap();
    let (p, tok) = poll_res(&mut b, 2, &mut bytes);
    assert!(p.connection == Some(child) && b.retained_slot(child).unwrap().released);
    b.reject_unsubmitted(tok).unwrap();
    let (p, tok) = poll_res(&mut b, 3, &mut bytes);
    assert_ne!(wire::parse(p.ip, &bytes[..p.len]).unwrap().header.flags & RST, 0);
    b.accept_transmit(b.now, tok).unwrap();

    // Impossible IPv4 option headers fail only owner and reclaim memory.
    let (mut a, mut b, healthy, peer) = pair();
    a.config.ipv4_options_enabled = true;
    let allocation = a.buffer_bytes();
    let opts = OutgoingIpv4Options { source_route: Some(SourceRoute::new(&["192.0.2.3".parse().unwrap(); 9], false).unwrap()), ..Default::default() };
    let id = a.connect_with_ipv4_options(1, addr4(1, 40001), addr4(2, 8080), opts).unwrap();
    let (p, tok) = poll_res(&mut a, 1, &mut bytes);
    assert_eq!(p.connection, Some(id));
    a.set_first_hop_mtu(2, id, 68).unwrap();
    a.reject_unsubmitted(tok).unwrap();
    assert_eq!(a.poll_reserved_transmit(2, &mut bytes, 16), Err(EndpointError::ReservationMtuTooSmall));
    assert!(!a.is_output_reserved(id) && !a.abandon_transmit(tok).unwrap());
    assert_eq!((a.close_reason(id).unwrap(), a.state(healthy).unwrap()), (Some(crate::CloseReason::Aborted), State::Established));
    a.release(id).unwrap();
    assert!(!a.connection_exists(id) && a.buffer_bytes() == allocation);
    a.write(healthy, b"healthy").unwrap();
    let p = a.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    assert!(p.connection == Some(healthy) && wire::parse(p.ip, &bytes[..p.len]).unwrap().header.flags & RST == 0);
    b.input(2, p.ip, &bytes[..p.len]).unwrap();
    assert_eq!(b.readable_bytes(peer).unwrap(), 7);

    // Abandon after WouldBlock, stale handles, and write admission under reservation.
    let (mut a, _, id, _) = pair();
    a.write(id, &[1; 100]).unwrap();
    let (_, first) = poll_res(&mut a, 2, &mut bytes);
    let room = a.check_write_admission(id, None, TxTimestampRequest::default()).unwrap();
    assert!(room != 0 && a.send_admission_room(id, None) == Ok(room));
    a.reject_unsubmitted(first).unwrap();
    let (_, second) = poll_res(&mut a, 3, &mut bytes);
    assert!(!a.abandon_transmit(first).unwrap() && a.abandon_transmit(second).unwrap() && !a.abandon_transmit(second).unwrap());
    assert!(a.poll_transmit(4, &mut bytes, 16).unwrap().packet.is_none());
    assert_eq!(a.close_reason(id).unwrap(), Some(crate::CloseReason::Aborted));

    // Abandon after accepted prefix (zero-alloc) & stateless discard.
    let (mut a, mut b, id, peer) = pair();
    a.write(id, &[1; 100]).unwrap();
    let (_, first) = poll_res(&mut a, 2, &mut bytes);
    a.set_first_hop_mtu(2, id, 68).unwrap();
    a.reject_unsubmitted(first).unwrap();
    let (p, prefix) = poll_res(&mut a, 2, &mut bytes);
    b.input(2, p.ip, &bytes[..p.len]).unwrap();
    a.accept_transmit(a.now, prefix).unwrap();
    assert!(b.readable_bytes(peer).unwrap() == 28 && a.poll_reserved_transmit(2, &mut [], 16).is_err() && !a.abandon_transmit(first).unwrap());
    crate::allocation_tests::fail_after(0, || { assert!(a.abandon_transmit(prefix).unwrap()); a.release(id).unwrap(); });
    assert!(!a.connection_exists(id) && a.poll_transmit(2, &mut bytes, 16).unwrap().packet.is_none());

    let (mut a, mut b) = (endpoint(), endpoint());
    b.enable_output_reservations().unwrap();
    a.connect(0, addr4(1, 1), addr4(2, 2)).unwrap();
    let p = a.poll_transmit(1, &mut bytes, 16).unwrap().packet.unwrap();
    b.input(1, p.ip, &bytes[..p.len]).unwrap();
    let (p, tok) = poll_res(&mut b, 1, &mut bytes);
    assert!(p.connection.is_none() && b.abandon_transmit(tok).unwrap() && !b.abandon_transmit(tok).unwrap() && !b.has_pending_output());
}

#[test]
fn reserved_delayed_acceptance_time_validation_mtu_advances_and_pacing() {
    let mut bytes = [0; 2048];
    // Delayed acceptance does not trigger timeout; time validation is atomic & single-use.
    for late in [2, 2_000_002] {
        let (mut a, _, id, _) = pair();
        a.write(id, &[1; 100]).unwrap();
        let (_, tok) = poll_res(&mut a, 2, &mut bytes);
        let progress = a.send_progress(id).unwrap();
        assert_eq!(a.accept_transmit(1, tok), Err(Error::TimeWentBackwards.into()));
        assert!(a.now == 2 && a.send_progress(id).unwrap() == progress && a.reservations[0].current.as_ref().unwrap().attempt == Some(tok));
        a.config.connection.timestamps = true;
        assert_eq!(a.accept_transmit(u64::MAX, tok), Err(Error::AmbiguousTimeJump.into()));
        assert!(a.now == 2 && a.reservations[0].current.as_ref().unwrap().attempt == Some(tok));
        assert!(a.accept_transmit(late, tok).unwrap() && !a.accept_transmit(u64::MAX, tok).unwrap() && !a.reject_unsubmitted(tok).unwrap());
        let cwnd = a.transport_info(id).unwrap().cwnd;
        a.on_timeout(late, 16).unwrap();
        assert!(a.now == late && a.transport_info(id).unwrap().cwnd == cwnd && a.poll_transmit(late, &mut bytes, 16).unwrap().packet.is_none());
    }

    // Departure preflight validation failure does not advance clock.
    let (mut a, _, id, _) = pair();
    a.write(id, &[1; 100]).unwrap();
    let (_, tok) = poll_res(&mut a, 2, &mut bytes);
    let progress = a.send_progress(id).unwrap();
    let start = a.reservations[0].current.as_mut().unwrap().departure.as_mut().unwrap().start;
    a.reservations[0].current.as_mut().unwrap().departure.as_mut().unwrap().start = start.wrapping_add(1);
    assert_eq!(a.accept_transmit(100, tok), Err(Error::InvalidArgument.into()));
    assert!(a.now == 2 && a.send_progress(id).unwrap() == progress && a.reservations[0].current.as_ref().unwrap().attempt == Some(tok));
    a.reservations[0].current.as_mut().unwrap().departure.as_mut().unwrap().start = start;
    assert!(a.accept_transmit(3, tok).unwrap());

    // Delayed acceptance charges departure pacing debt; fragments are paced without catchup.
    for general in [false, true] {
        let (mut a, _, id, _) = configured_pair(Some(general), None, false);
        a.write(id, &[1; 2000]).unwrap();
        let (_, tok) = poll_res(&mut a, 2, &mut bytes);
        a.reject_unsubmitted(tok).unwrap();
        let (_, tok) = poll_res(&mut a, 2_000_002, &mut bytes);
        a.accept_transmit(2_000_002, tok).unwrap();
        assert!(a.poll_transmit(2_000_002, &mut bytes, 16).unwrap().packet.is_none());

        let (mut a, _, id, _) = configured_pair(Some(general), None, false);
        a.write(id, &[1; 2000]).unwrap();
        let (_, tok) = poll_res(&mut a, 2, &mut bytes);
        a.set_first_hop_mtu(3, id, 200).unwrap();
        a.reject_unsubmitted(tok).unwrap();
        let (mut now, mut total) = (2_000_002, 0);
        while a.reservations[0].current.is_some() {
            let (p, tok) = poll_res(&mut a, now, &mut bytes);
            let n = wire::parse(p.ip, &bytes[..p.len]).unwrap().payload.len();
            assert!(n > 0 && n <= 160);
            total += n;
            now += 2_000_000;
            a.accept_transmit(now, tok).unwrap();
            if a.reservations[0].current.is_some() {
                assert!(a.poll_reserved_transmit(now, &mut bytes, 16).unwrap().0.packet.is_none());
                let deadline = a.next_deadline().unwrap();
                assert!(deadline > now && a.poll_reserved_transmit(deadline - 1, &mut bytes, 16).unwrap().0.packet.is_none());
                now = deadline;
            }
        }
        assert!(total == 1000 && a.poll_transmit(now, &mut bytes, 16).unwrap().packet.is_none());
    }

    // Acceptance survives successive large MTU clock advances (endpoint-wide & per-conn, direct & repair).
    for (endpoint_wide, repair) in [(false, false), (true, true)] {
        let (mut a, _, id, _) = configured_pair(None, Some(crate::TimestampGranularity::Microseconds), false);
        a.set_user_timeout(id, 10_000_000_000).unwrap();
        a.write(id, &[1; 100]).unwrap();
        let (_, mut tok) = poll_res(&mut a, 2, &mut bytes);
        let progress = a.send_progress(id).unwrap();
        for step in 1..=2 {
            let now = 2 + step * (1 << 30);
            if endpoint_wide { a.set_endpoint_first_hop_mtu(now, 100).unwrap(); } else { a.set_first_hop_mtu(now, id, 100).unwrap(); }
            assert!(a.now == now && a.reservations[0].current.as_ref().unwrap().attempt == Some(tok));
        }
        let now = a.now;
        let bad = if endpoint_wide { a.set_endpoint_first_hop_mtu(now + 1, 67) } else { a.set_first_hop_mtu(now + 1, id, 67) };
        assert_eq!((bad, a.accept_transmit(now - 1, tok), a.now), (Err(Error::InvalidArgument.into()), Err(Error::TimeWentBackwards.into()), now));
        if repair {
            a.reject_unsubmitted(tok).unwrap();
            tok = poll_res(&mut a, now, &mut bytes).1;
        }
        assert!(a.accept_transmit(now, tok).unwrap());
        while a.reservations[0].current.is_some() {
            let t = poll_res(&mut a, now, &mut bytes).1;
            assert!(a.accept_transmit(now, t).unwrap());
        }
        let cwnd = a.transport_info(id).unwrap().cwnd;
        a.on_timeout(now, 16).unwrap();
        assert!(a.send_progress(id).unwrap() == progress && a.state(id).unwrap() == State::Established && a.transport_info(id).unwrap().cwnd == cwnd);
        assert!(!a.accept_transmit(u64::MAX, tok).unwrap() && a.now == now);
    }
}

#[test]
fn accepting_a_reserved_keepalive_preserves_the_data_or_fin_timeout() {
    for (shutdown, flush) in [(false, false), (true, false), (false, true)] {
        let (mut a, mut b, id, peer) = pair();
        let mut bytes = [0; 2048];
        b.shutdown(peer).unwrap();
        let fin = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
        let header = wire::parse(fin.ip, &bytes[..fin.len]).unwrap().header;
        let len = wire::encode(fin.ip, Header { window: 0, ..header }, &[], &[], &mut bytes).unwrap();
        a.input(2, fin.ip, &bytes[..len]).unwrap();
        exchange_endpoints(&mut a, &mut b, 2);
        assert_eq!(a.state(id), Ok(State::CloseWait));
        assert_eq!(a.slot(id).unwrap().connection.fast_path_test_snd_wnd(), 0);
        a.set_application_timeout(id, Some(200)).unwrap();
        a.set_keepalive(id, Some(crate::KeepaliveConfig {
            idle_us: 100, interval_us: 50, probes: 9, send_garbage: false,
        })).unwrap();
        for now in [102, 152] {
            assert_eq!(a.next_deadline(), Some(now));
            a.on_timeout(now, 16).unwrap();
            let (_, attempt) = poll_res_for(&mut a, now, id, &mut bytes);
            if now == 152 {
                if shutdown {
                    a.shutdown(id).unwrap();
                } else {
                    assert_eq!(a.write(id, b"x"), Ok(1));
                    if flush { assert_eq!(a.flush(id), Ok(1)); }
                }
            }
            assert!(a.accept_transmit(now, attempt).unwrap());
        }
        if flush {
            // FLUSH returns to idle without a peer ACK. Both old probes must be forgotten.
            for now in [202, 252] {
                a.on_timeout(now, 16).unwrap();
                assert_eq!(a.state(id), Ok(State::CloseWait));
                let (_, attempt) = poll_res_for(&mut a, now, id, &mut bytes);
                assert!(a.accept_transmit(now, attempt).unwrap());
            }
            a.on_timeout(302, 16).unwrap();
            assert_eq!(a.close_reason(id), Ok(Some(crate::CloseReason::TimedOut)));
            continue;
        }
        a.on_timeout(202, 16).unwrap();
        assert_eq!(a.state(id), Ok(State::CloseWait));
        assert_eq!(a.next_deadline(), Some(352));
        a.on_timeout(352, 16).unwrap();
        assert_eq!(a.close_reason(id), Ok(Some(crate::CloseReason::TimedOut)));
    }
}

#[test]
fn reserved_keepalive_does_not_count_again_after_data_progress_or_reconfiguration() {
    for write in [true, false] {
        let (mut a, mut b, id, _) = pair();
        let mut bytes = [0; 2048];
        // Reconfiguring while reserved gives the new idle timer the same deadline as the old interval.
        let keep = Some(crate::KeepaliveConfig { idle_us: 100, interval_us: 100, probes: 2, send_garbage: true });
        a.set_keepalive(id, keep).unwrap();
        let first = a.next_deadline().unwrap();
        a.on_timeout(first, 16).unwrap();
        let (_, attempt) = poll_res_for(&mut a, first, id, &mut bytes);
        if write {
            assert_eq!(a.write(id, b"x"), Ok(1));
        } else {
            a.set_keepalive(id, keep).unwrap();
        }
        assert!(a.accept_transmit(first, attempt).unwrap());
        let idle = if write {
            assert_eq!(exchange_endpoints(&mut a, &mut b, first), 1);
            let ack = b.next_deadline().unwrap();
            b.on_timeout(ack, 16).unwrap();
            assert_eq!(exchange_endpoints(&mut b, &mut a, ack), 1);
            ack
        } else {
            first
        };
        for now in [idle + 100, idle + 200] {
            assert_eq!(a.next_deadline(), Some(now));
            a.on_timeout(now, 16).unwrap();
            assert_eq!(a.state(id), Ok(State::Established));
            let (_, attempt) = poll_res_for(&mut a, now, id, &mut bytes);
            assert!(a.accept_transmit(now, attempt).unwrap());
        }
        a.on_timeout(idle + 300, 16).unwrap();
        assert_eq!(a.close_reason(id), Ok(Some(crate::CloseReason::TimedOut)));
    }
}

#[test]
fn a_held_keepalive_gets_a_full_interval_for_its_reply_after_acceptance() {
    for reply in [true, false] {
        let (mut a, mut b, id, _) = pair();
        let mut bytes = [0; 2048];
        a.set_keepalive(id, Some(crate::KeepaliveConfig {
            idle_us: 2_000_000, interval_us: 1_000_000, probes: 2, send_garbage: false,
        })).unwrap();
        let first = a.next_deadline().unwrap();
        a.on_timeout(first, 16).unwrap();
        let (_, lost) = poll_res_for(&mut a, first, id, &mut bytes);
        assert!(a.accept_transmit(first, lost).unwrap());
        let second = first + 1_000_000;
        a.on_timeout(second, 16).unwrap();
        let (probe, held) = poll_res_for(&mut a, second, id, &mut bytes);
        let accepted = second + 1_200_000;
        assert!(a.accept_transmit(accepted, held).unwrap());
        a.on_timeout(accepted, 16).unwrap();
        assert_eq!(a.close_reason(id), Ok(None));
        let deadline = accepted + 1_000_000;
        assert_eq!(a.next_deadline(), Some(deadline));
        if reply {
            b.input(accepted, probe.ip, &bytes[..probe.len]).unwrap();
            assert_eq!(exchange_endpoints(&mut b, &mut a, accepted + 10_000), 1);
        }
        a.on_timeout(deadline - 1, 16).unwrap();
        assert_eq!(a.state(id), Ok(State::Established));
        a.on_timeout(deadline, 16).unwrap();
        if reply {
            assert_eq!(a.state(id), Ok(State::Established));
            assert_eq!(a.next_deadline(), Some(accepted + 10_000 + 2_000_000));
        } else {
            assert_eq!(a.close_reason(id), Ok(Some(crate::CloseReason::TimedOut)));
        }
    }
}

#[test]
fn keepalive_counts_a_probe_refused_by_a_full_neighbor_queue() {
    let (mut a, _b, id, _) = pair();
    a.set_keepalive(id, Some(crate::KeepaliveConfig {
        idle_us: 100, interval_us: 50, probes: 2, send_garbage: false,
    })).unwrap();
    let first = a.next_deadline().unwrap();
    let mut bytes = [0; 2048];
    for now in [first, first + 60] {
        assert_eq!(a.next_deadline(), Some(now));
        a.on_timeout(now, 16).unwrap();
        assert_eq!(a.state(id), Ok(State::Established));
        let (_, attempt) = poll_res_for(&mut a, now, id, &mut bytes);
        if now == first + 60 {
            assert!(a.discard_unsubmitted(now + 10, attempt, None, DropReason::NeighQueueFull).unwrap());
        } else {
            assert!(a.accept_transmit(now + 10, attempt).unwrap());
        }
    }
    assert_eq!(a.next_deadline(), Some(first + 110));
    a.on_timeout(first + 110, 16).unwrap();
    assert_eq!(a.close_reason(id), Ok(Some(crate::CloseReason::TimedOut)));
}

#[test]
fn keepalive_timeout_counts_a_probe_refused_by_the_backend() {
    let (mut a, _b, id, _) = pair();
    a.set_application_timeout(id, Some(10)).unwrap();
    a.set_keepalive(id, Some(crate::KeepaliveConfig {
        idle_us: 100, interval_us: 50, probes: 3, send_garbage: false,
    })).unwrap();
    let first = a.next_deadline().unwrap();
    let mut bytes = [0; 2048];
    for now in [first, first + 50] {
        assert_eq!(a.next_deadline(), Some(now));
        a.on_timeout(now, 16).unwrap();
        assert_eq!(a.state(id), Ok(State::Established));
        let (_, attempt) = poll_res_for(&mut a, now, id, &mut bytes);
        if now == first {
            assert!(a.discard_unsubmitted(now + 10, attempt, None, DropReason::BackendRefused).unwrap());
        } else {
            assert!(a.accept_transmit(now + 10, attempt).unwrap());
        }
    }
    assert_eq!(a.next_deadline(), Some(first + 110));
    a.on_timeout(first + 110, 16).unwrap();
    assert_eq!(a.close_reason(id), Ok(Some(crate::CloseReason::TimedOut)));
}

/// The device refuses every other frame, starting with either the first send or its first retry.
/// No ACK arrives. A shorter application timeout ends the wait, a longer one raises R2.
#[test]
fn a_refused_retransmission_does_not_restart_the_application_timeout() {
    for (own, mut refuse, end) in [
        (None, true, 300_000_001),
        (Some(600_000_000), true, 600_000_001),
        (Some(60_000_000), false, 60_000_001),
        (Some(60_000_000), true, 60_000_001),
    ] {
        let (mut a, _b, id, _) = pair();
        a.set_application_timeout(id, own).unwrap();
        a.write(id, &[7; 500]).unwrap();
        let (mut bytes, mut now) = ([0; 2048], 1);
        while { a.on_timeout(now, 16).unwrap(); a.state(id) == Ok(State::Established) } {
            while let (PollTransmit { packet: Some(_), .. }, Some(attempt)) = a.poll_reserved_transmit(now, &mut bytes, 16).unwrap() {
                assert!(if refuse { a.discard_unsubmitted(now, attempt, None, DropReason::BackendRefused) } else { a.accept_transmit(now, attempt) }.unwrap());
                refuse = !refuse;
            }
            now = a.next_deadline().unwrap();
            assert!(now < 2_000_000_000, "own timeout {own:?}");
        }
        assert_eq!((now, a.close_reason(id)), (end, Ok(Some(crate::CloseReason::TimedOut))), "own timeout {own:?}");
    }
}

#[test]
fn pool_two_flows_full_budget_timers_repair_stateless_and_listener() {
    let mut bytes = [0; 2048];
    // Two flows progress independently while one is held; ingress deferred on held only.
    let (mut a, mut b, [held, other], [held_peer, other_peer]) = two_flows();
    a.write(held, b"backend blocked").unwrap();
    let (_, held_att) = poll_res_for(&mut a, 1, held, &mut bytes);
    let (progress, owner_info) = (a.send_progress(held).unwrap(), a.slot(held).unwrap().connection.transport_info());
    assert!(a.is_output_reserved(held) && !a.ready_connections().any(|id| id == held));
    b.write(held_peer, b"deferred input").unwrap();
    let p = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    let held_input = bytes[..p.len].to_vec();
    assert_eq!((a.input(2, p.ip, &held_input), a.now, a.readable_bytes(held).unwrap()), (Err(EndpointError::OutputReserved), 1, 0));
    assert_eq!(a.input(2, p.ip, &[0; 10]), Ok(InputDisposition::Dropped));
    b.write(other_peer, b"independent input").unwrap();
    let q = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    assert!(q.connection == Some(other_peer) && a.input(2, q.ip, &bytes[..q.len]) == Ok(InputDisposition::Processed) && a.readable_bytes(other).unwrap() == 17);
    a.write(other, b"independent output").unwrap();
    assert!(a.ready_connections().any(|id| id == other));
    crate::allocation_tests::fail_after(0, || {
        let (q, att) = poll_res_for(&mut a, 3, other, &mut bytes);
        assert!(q.connection == Some(other) && att != held_att);
        assert!(a.accept_transmit(4, att).unwrap() && !a.reject_unsubmitted(att).unwrap() && !a.abandon_transmit(att).unwrap() && a.is_output_reserved(held));
        let deadline = a.next_deadline().unwrap();
        assert!(deadline > 4 && !a.on_timeout(deadline, 16).unwrap());
        let (q, att) = poll_res(&mut a, deadline, &mut bytes);
        assert!(q.connection == Some(other) && a.accept_transmit(deadline, att).unwrap());
    });
    assert!(a.send_progress(held).unwrap() == progress && a.slot(held).unwrap().connection.transport_info() == owner_info);
    assert_eq!(a.accept_transmit(3, held_att), Err(Error::TimeWentBackwards.into()));
    assert!(a.accept_transmit(a.now, held_att).unwrap());
    assert!(a.input(a.now, p.ip, &held_input) == Ok(InputDisposition::Processed) && a.readable_bytes(held).unwrap() == 14);

    // Full pool, zero budget, stream calls under reservation, and handle recycling.
    let (mut a, _, [one, two], _) = two_flows();
    let third = a.connect(1, addr4(1, 40002), addr4(2, 8080)).unwrap();
    a.write(one, b"one").unwrap();
    a.write(two, b"two").unwrap();
    let zero = a.send_progress(one).unwrap();
    assert!(a.poll_reserved_transmit_for(1, one, &mut bytes, 0).unwrap().0.packet.is_none() && a.send_progress(one).unwrap() == zero);
    let (_, first) = poll_res_for(&mut a, 1, one, &mut bytes);
    let (_, second) = poll_res_for(&mut a, 1, two, &mut bytes);
    let (before, queue, deadline) = (a.send_progress(third).unwrap(), a.output.iter().collect::<std::vec::Vec<_>>(), a.next_deadline());
    assert_eq!(a.poll_reserved_transmit_for(9, third, &mut bytes, 16), Err(EndpointError::OutputReserved));
    assert_eq!(a.poll_reserved_transmit(9, &mut bytes, 16), Err(EndpointError::OutputReserved));
    assert_eq!(a.poll_reserved_stateless_transmit(9, &mut bytes, 16), Err(EndpointError::OutputReserved));
    assert!(a.now == 1 && a.send_progress(third).unwrap() == before && a.output.iter().collect::<std::vec::Vec<_>>() == queue && a.next_deadline() == deadline);
    assert!(a.write(one, b"no") == Ok(2) && a.read(two, &mut bytes) == Err(Error::WouldBlock.into()) && a.set_nagle(two, true).is_ok());
    a.accept_transmit(9, second).unwrap();
    let (p, third_att) = poll_res_for(&mut a, 9, third, &mut bytes);
    assert!(p.connection == Some(third) && !a.accept_transmit(9, second).unwrap());
    a.abandon_transmit(third_att).unwrap();
    a.release(third).unwrap();
    let recycled = a.connect(9, addr4(1, 40003), addr4(2, 8080)).unwrap();
    assert!(recycled.slot == third.slot && recycled != third && a.poll_reserved_transmit_for(9, third, &mut bytes, 1) == Err(EndpointError::InvalidHandle));
    assert!(!a.abandon_transmit(third_att).unwrap() && a.is_output_reserved(one));
    a.accept_transmit(9, first).unwrap();

    // Pool allocation budget, OOM atomicity, and packet_bytes bounds.
    let mut a = endpoint();
    let (before, charge) = (a.buffer_bytes(), reservation_charge(2));
    a.config.max_buffer_bytes = before + charge - 1;
    assert!(a.enable_output_reservations_with_capacity(2) == Err(Error::NoMemory.into()) && a.buffer_bytes() == before && a.reservations.is_empty());
    a.config.max_buffer_bytes += 1;
    for fail in 0..3 {
        assert_eq!(crate::allocation_tests::fail_after(fail, || a.enable_output_reservations_with_capacity(2)), Err(Error::NoMemory.into()));
        assert!(a.buffer_bytes() == before && a.reservations.is_empty());
    }
    assert!(a.enable_output_reservations_with_capacity(0).is_err() && a.enable_output_reservations_with_capacity(usize::MAX).is_err());
    a.enable_output_reservations_with_capacity(2).unwrap();
    a.enable_output_reservations_with_capacity(2).unwrap();
    assert_eq!(a.buffer_bytes(), before + charge);

    let (_, mut b, _, server) = pair();
    let before = b.buffer_bytes();
    assert_eq!(b.config.output_reservations_charge(2, 1100, None), Some(charge));
    assert_eq!(b.config.output_reservations_charge(2, usize::MAX, None), b.config.output_reservations_charge(2, b.config.connection.send_ip_payload_limit as usize, None));
    let minimum = usize::from(b.config.connection.minimum_send_budget());
    assert_eq!(b.enable_output_reservations_with_packet_bytes(2, minimum - 1, None), Err(Error::InvalidArgument.into()));
    b.enable_output_reservations_with_packet_bytes(2, 1100, None).unwrap();
    b.enable_output_reservations_with_packet_bytes(2, 1100, None).unwrap();
    assert_eq!(b.buffer_bytes(), before + charge);
    assert!(b.enable_output_reservations_with_packet_bytes(2, 1099, None).is_err() && b.enable_output_reservations_with_capacity(2).is_err());
    b.write(server, &[7; 3000]).unwrap();
    let (mut sent, mut full) = (0, false);
    while let (poll, Some(att)) = b.poll_reserved_transmit(2, &mut bytes, 1).unwrap() {
        let p = poll.packet.unwrap();
        let seg = wire::parse(p.ip, &bytes[..p.len]).unwrap();
        assert!(p.len <= 1100);
        full |= seg.payload.len() == 1000;
        sent += seg.payload.len();
        assert!(b.accept_transmit(2, att).unwrap());
    }
    assert!(full && sent == 3000);

    // Held old timer is removed and restored without blocking other flow's due timer.
    let (mut a, _, [held, other], _) = two_flows();
    a.write(held, b"older").unwrap();
    let (_, tok) = poll_res_for(&mut a, 1, held, &mut bytes);
    a.accept_transmit(1, tok).unwrap();
    let held_dl = a.next_deadline().unwrap();
    a.write(held, b"blocked").unwrap();
    let (_, pending) = poll_res_for(&mut a, 2, held, &mut bytes);
    assert_eq!(a.next_deadline(), None);
    a.write(other, b"other").unwrap();
    let (_, sent) = poll_res_for(&mut a, 3, other, &mut bytes);
    a.accept_transmit(3, sent).unwrap();
    let other_dl = a.next_deadline().unwrap();
    assert!(other_dl > held_dl && !a.on_timeout(other_dl, 1).unwrap() && a.slot(held).unwrap().connection.next_deadline() == Some(held_dl));
    let (p, retry) = poll_res_for(&mut a, other_dl, other, &mut bytes);
    assert_eq!(p.connection, Some(other));
    a.accept_transmit(other_dl, retry).unwrap();
    a.accept_transmit(other_dl, pending).unwrap();
    assert!(a.next_deadline() == Some(held_dl) && !a.on_timeout(other_dl, 1).unwrap());

    // Fragment repair and timestamp cancellation are owner-local.
    let (mut a, _, [one, two], _) = two_flows();
    a.set_tx_timestamp_capacity(one, 4).unwrap();
    a.write_with_timestamp(one, &[7; 300], false, false, None, TxTimestampRequest { cookie: 42, software_transmit: true, ..Default::default() }).unwrap();
    a.write(two, &[8; 300]).unwrap();
    let (_, first) = poll_res_for(&mut a, 1, one, &mut bytes);
    let (_, second) = poll_res_for(&mut a, 1, two, &mut bytes);
    crate::allocation_tests::fail_after(0, || {
        a.set_endpoint_first_hop_mtu(2, 100).unwrap();
        a.reject_unsubmitted(first).unwrap();
        assert!(!a.accept_transmit(2, first).unwrap() && a.is_output_reserved(two) && a.next_tx_timestamp(one).unwrap().is_some());
        let (p, prefix) = poll_res_for(&mut a, 2, one, &mut bytes);
        assert!(p.len <= 80 && a.accept_transmit(2, prefix).unwrap() && a.is_output_reserved(one) && !a.accept_transmit(2, prefix).unwrap());
        a.reject_unsubmitted(second).unwrap();
        let (p, retry) = poll_res(&mut a, 2, &mut bytes);
        assert!(p.connection == Some(two) && a.abandon_transmit(retry).unwrap() && a.is_output_reserved(one));
        assert!(!a.abandon_transmit(first).unwrap() && a.abandon_transmit(prefix).unwrap());
    });

    // Stateless lane and released terminal owner keep separate tickets.
    let (mut a, mut b, [one, two], [peer, _]) = two_flows();
    a.abort(one).unwrap();
    a.release(one).unwrap();
    let (p, terminal) = poll_res_for(&mut a, 1, one, &mut bytes);
    assert_eq!(p.connection, Some(one));
    b.write(peer, b"late").unwrap();
    let late = b.poll_transmit(1, &mut bytes, 16).unwrap().packet.unwrap();
    assert_eq!(a.input(1, late.ip, &bytes[..late.len]), Err(EndpointError::OutputReserved));
    let ip = IpMetadata { source: "192.0.2.3".parse().unwrap(), destination: addr4(1, 0).ip() };
    let len = wire::encode(ip, Header { source_port: 999, destination_port: 999, sequence: 1, acknowledgment: 2, flags: ACK, ae: false, window: 100, urgent_pointer: 0 }, &[], &[], &mut bytes).unwrap();
    assert_eq!(a.input(2, ip, &bytes[..len]), Ok(InputDisposition::Dropped));
    let (out, stateless) = a.poll_reserved_stateless_transmit(2, &mut bytes, 1).unwrap();
    assert!(out.packet.unwrap().connection.is_none() && a.connection_exists(one));
    assert_eq!(a.poll_reserved_stateless_transmit(2, &mut bytes, 1), Err(EndpointError::OutputReserved));
    a.write(two, b"healthy").unwrap();
    assert!(a.abandon_transmit(stateless.unwrap()).unwrap() && !a.accept_transmit(2, stateless.unwrap()).unwrap() && a.is_output_reserved(one));
    a.on_timeout(100_000_000, 16).unwrap();
    assert!(a.connection_exists(one) && a.abandon_transmit(terminal).unwrap() && !a.connection_exists(one));
    let now = a.now;
    let (p, tok) = poll_res_for(&mut a, now, two, &mut bytes);
    assert!(p.connection == Some(two) && a.accept_transmit(a.now, tok).unwrap());

    // Listener events and accept with held child (direct & repair).
    for (consume_event, repair) in [(false, false), (true, false), (true, true)] {
        let (mut a, mut b) = (endpoint(), endpoint());
        let remote = addr4(2, 8080);
        let listener = b.listen(remote, 4).unwrap();
        let mut children = std::vec::Vec::new();
        for port in [40000, 40001] {
            a.connect(0, addr4(1, port), remote).unwrap();
            exchange_endpoints(&mut a, &mut b, 0);
            children.push(b.connection_id(Tuple { local: remote, remote: addr4(1, port) }).unwrap());
        }
        b.enable_output_reservations_with_capacity(2).unwrap();
        let held = children[0];
        b.write(held, &[7; 120]).unwrap();
        let (_, mut tok) = poll_res_for(&mut b, 1, held, &mut bytes);
        assert_eq!(b.close_listener(listener), Err(EndpointError::OutputReserved));
        b.set_listener_application_timeout(listener, Some(123)).unwrap();
        if consume_event { assert!(matches!(b.next_event(), Some(Event::Acceptable(id)) if id == listener)); }
        assert_eq!((b.accept(listener).unwrap(), b.accept(listener).unwrap(), b.accept(listener)), (held, children[1], Err(Error::WouldBlock.into())));
        while let Some(ev) = b.next_event() { assert!(!matches!(ev, Event::Acceptable(_))); }
        if repair {
            b.set_first_hop_mtu(2, held, 100).unwrap();
            assert!(b.reject_unsubmitted(tok).unwrap());
            let (_, prefix) = poll_res_for(&mut b, 2, held, &mut bytes);
            assert!(b.accept_transmit(2, prefix).unwrap() && b.is_output_reserved(held));
            tok = poll_res_for(&mut b, 2, held, &mut bytes).1;
        }
        assert!(b.accept_transmit(2, tok).unwrap() && !b.is_output_reserved(held) && !b.accept_transmit(2, tok).unwrap());
        while let Some(ev) = b.next_event() { assert!(!matches!(ev, Event::Acceptable(_))); }
        b.close_listener(listener).unwrap();
    }
}

#[test]
fn gso_wire_equivalence_prefix_repair_budget_allocator_and_pmtu_evidence() {
    let mut bytes = [0; 2048];
    // IPv4 & IPv6 exact wire equivalence to scalar path.
    for ipv6 in [false, true] {
        let (mut a, mut peer, id, server) = gso_pair(ipv6, true);
        let (mut scalar, _, sid, _) = gso_pair(ipv6, false);
        let payload: std::vec::Vec<u8> = (0..6500).map(|i| i as u8).collect();
        a.write(id, &payload).unwrap();
        scalar.write(sid, &payload).unwrap();
        let (mut expected, mut total, mut groups) = ([0; 2048], 0, 0);
        while total < payload.len() {
            let (p, tok) = poll_res_for(&mut a, 2, id, &mut bytes);
            let (r, stok) = poll_res_for(&mut scalar, 2, sid, &mut expected);
            assert_eq!((p.len, &bytes[..p.len]), (r.len, &expected[..r.len]));
            let parsed = wire::parse(p.ip, &bytes[..p.len]).unwrap();
            assert!(parsed.options.timestamps.is_some());
            total += parsed.payload.len();
            if let Some(s) = a.transmit_segmentation(tok) {
                groups += 1;
                assert!(s.payload_len <= 5000 && s.payload_len / s.segment_payload_len <= 4 && s.tcp_header_len == 32 && s.segment_payload_len < 1000);
            }
            assert!(a.accept_transmit(2, tok).unwrap() && !a.accept_transmit(2, tok).unwrap() && a.transmit_segmentation(tok).is_none());
            scalar.accept_transmit(2, stok).unwrap();
            peer.input(2, p.ip, &bytes[..p.len]).unwrap();
        }
        let mut received = [0; 6500];
        assert!(groups >= 4 && !a.is_output_reserved(id) && peer.read(server, &mut received).unwrap() == 6500 && received[..] == payload[..]);
    }

    // Prefix WouldBlock, MTU shrink repair, and failed encoding atomicity.
    let (mut a, _, id, _) = gso_pair(false, true);
    a.write(id, &[3; 5000]).unwrap();
    a.clock(2).unwrap();
    let before = a.transport_info(id).unwrap();
    assert!(a.poll_reserved_transmit_for(2, id, &mut [0; 31], 1).is_err() && a.transport_info(id).unwrap() == before && !a.is_output_reserved(id) && a.reservations[0].parts.is_empty());
    let (p, tok) = poll_res_for(&mut a, 2, id, &mut bytes);
    let s = a.transmit_segmentation(tok).unwrap();
    let parsed = wire::parse(p.ip, &bytes[..p.len]).unwrap();
    let (start, mut accepted) = (parsed.header.sequence, parsed.payload.len());
    assert_eq!(a.poll_reserved_transmit_for(3, id, &mut bytes, 1), Err(EndpointError::OutputReserved));
    assert!(a.accept_transmit(4, tok).unwrap() && a.is_output_reserved(id));
    let (p, tok) = poll_res_for(&mut a, 5, id, &mut bytes);
    assert_eq!(p.len, 32 + s.segment_payload_len);
    a.reject_unsubmitted(tok).unwrap();
    a.set_first_hop_mtu(6, id, 552).unwrap();
    assert!(a.poll_reserved_transmit_for(6, id, &mut [0; 31], 1).is_err() && !a.accept_transmit(6, tok).unwrap());
    while a.is_output_reserved(id) {
        let (p, tok) = poll_res_for(&mut a, 7, id, &mut bytes);
        let seg = wire::parse(p.ip, &bytes[..p.len]).unwrap();
        assert!(p.len + 20 <= 552 && seg.header.sequence == start.wrapping_add(accepted as u32) && seg.header.flags & wire::CWR == 0);
        accepted += seg.payload.len();
        assert!(a.accept_transmit(7, tok).unwrap());
    }
    assert!(accepted == s.payload_len && accepted < 5000);

    // Budget, bounds, allocator failure, full pool, and physical (not aggregate) PMTU evidence.
    let mut a = endpoint();
    let (before, charge, limits) = (a.buffer_bytes(), reservation_charge(2), crate::GsoLimits { max_bytes: 4096, max_segments: 4 });
    a.config.max_buffer_bytes = before + charge - 1;
    assert!(a.enable_output_reservations_with_gso(2, limits) == Err(Error::NoMemory.into()) && a.reservations.is_empty() && a.buffer_bytes() == before);
    a.config.max_buffer_bytes += 1;
    for fail in 0..5 {
        let mut e = endpoint();
        let b0 = e.buffer_bytes();
        assert_eq!(crate::allocation_tests::fail_after(fail, || e.enable_output_reservations_with_gso(2, limits)), Err(Error::NoMemory.into()));
        assert!(e.reservations.is_empty() && e.buffer_bytes() == b0);
    }
    a.enable_output_reservations_with_gso(2, limits).unwrap();
    a.enable_output_reservations_with_gso(2, limits).unwrap();
    assert!(a.buffer_bytes() == before + charge && a.enable_output_reservations_with_capacity(2) == Err(Error::InvalidArgument.into()));
    for bad in [
        crate::GsoLimits { max_bytes: 0, max_segments: 2 },
        crate::GsoLimits { max_bytes: usize::MAX, max_segments: 2 },
        crate::GsoLimits { max_bytes: 4096, max_segments: 1 },
    ] {
        assert_eq!(endpoint().enable_output_reservations_with_gso(1, bad), Err(Error::InvalidArgument.into()));
    }
    let (mut a, _, id, _) = gso_pair(false, true);
    let other = a.connect(2, addr4(1, 40001), addr4(2, 8080)).unwrap();
    a.write(id, &[1; 5000]).unwrap();
    let (p, tok) = poll_res_for(&mut a, 2, id, &mut bytes);
    let desc = a.transmit_segmentation(tok).unwrap();
    let before = a.transport_info(other).unwrap();
    assert_eq!(a.poll_reserved_transmit_for(2, other, &mut bytes, 1), Err(EndpointError::OutputReserved));
    assert!(a.transport_info(other).unwrap() == before && a.transmit_segmentation(tok) == Some(desc));
    let start = wire::parse(p.ip, &bytes[..p.len]).unwrap().header.sequence;
    a.accept_transmit(3, tok).unwrap();
    while a.is_output_reserved(id) {
        let (_, t) = poll_res_for(&mut a, 3, id, &mut bytes);
        a.accept_transmit(3, t).unwrap();
    }
    let tuple = a.retained_slot(id).unwrap().connection.tuple();
    assert!(!a.pmtu_feedback(4, tuple, start, (desc.payload_len + desc.tcp_header_len + 20) as u32, 20, 552).unwrap());
    assert!(a.pmtu_feedback(4, tuple, start, (p.len + 20) as u32, 20, 552).unwrap());
}

#[test]
fn reserved_adaptive_ack_fast_open_newreno_shared_and_local_reject() {
    let mut bytes = [0; 2048];
    // Adaptive ACK history preserved across rejection & fragment repair.
    let (mut a, mut b, id, peer) = configured_pair(None, None, true);
    b.write(peer, b"request").unwrap();
    let req = b.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
    let req_bytes = bytes[..req.len].to_vec();
    a.input(2, req.ip, &req_bytes).unwrap();
    a.write(id, &[7; 300]).unwrap();
    let (_, tok) = poll_res(&mut a, 3, &mut bytes);
    assert_eq!((a.input(4, req.ip, &req_bytes), a.read(id, &mut [0; 32]), a.close(id), a.on_timeout(4, 16)),
        (Err(EndpointError::OutputReserved), Ok(7), Err(EndpointError::OutputReserved), Ok(false)));
    assert!(a.reservations[0].current.as_ref().unwrap().departure.unwrap().data_ack);
    a.set_first_hop_mtu(4, id, 100).unwrap();
    assert!(a.reject_unsubmitted(tok).unwrap() && !a.accept_transmit(4, tok).unwrap());
    let mut frags = 0;
    while a.is_output_reserved(id) {
        let (p, tok) = poll_res(&mut a, 5, &mut bytes);
        assert_eq!(a.reservations[0].current.as_ref().unwrap().departure.unwrap().data_ack, frags == 0);
        b.input(5, p.ip, &bytes[..p.len]).unwrap();
        assert!(a.accept_transmit(5, tok).unwrap());
        frags += 1;
    }
    b.write(peer, b"next").unwrap();
    let next = b.poll_transmit(6, &mut bytes, 16).unwrap().packet.unwrap();
    a.input(6, next.ip, &bytes[..next.len]).unwrap();
    assert!(frags > 1 && a.poll_transmit(6, &mut bytes, 16).unwrap().packet.is_none());
    a.on_timeout(40_006, 16).unwrap();
    assert!(a.poll_transmit(40_006, &mut bytes, 16).unwrap().packet.is_some());

    // Fast Open pending-writer hint under reservation and handle generation barrier.
    let mut a = endpoint();
    a.enable_fast_open().unwrap();
    a.enable_output_reservations().unwrap();
    let (id, _) = a.connect_fast_open(0, addr4(1, 40000), addr4(2, 8080), b"request").unwrap();
    a.set_fast_open_write_pending(id, true).unwrap();
    let (_, att) = poll_res(&mut a, 0, &mut bytes);
    assert!(a.set_fast_open_write_pending(id, false).is_ok() && a.set_fast_open_write_pending(id, true).is_ok());
    a.reject_unsubmitted(att).unwrap();
    a.set_fast_open_write_pending(id, false).unwrap();
    let (_, retry) = poll_res(&mut a, 0, &mut bytes);
    a.accept_transmit(0, retry).unwrap();
    a.abort(id).unwrap();
    assert!(a.poll_reserved_transmit(0, &mut bytes, 16).unwrap().0.packet.is_none());
    a.release(id).unwrap();
    let (rep, _) = a.connect_fast_open(1, addr4(1, 40000), addr4(2, 8080), b"new").unwrap();
    assert!(id.slot == rep.slot && id != rep && a.set_fast_open_write_pending(id, true) == Err(EndpointError::InvalidHandle));
    a.set_fast_open_write_pending(rep, true).unwrap();
    let fallback = a.connect(1, addr4(1, 40001), addr4(2, 8080)).unwrap();
    a.set_fast_open_write_pending(fallback, true).unwrap();

    // No-SACK NewReno heuristic repair rejection preserves credit.
    let (mut a, mut b) = (endpoint(), endpoint());
    for e in [&mut a, &mut b] {
        e.config.connection.sack = false;
        e.config.connection.pmtud = None;
        e.config.connection.prr = true;
        e.config.connection.prr_pacing = false;
        e.config.connection.congestion_algorithm = crate::CongestionAlgorithm::Cubic;
        e.config.connection.initial_window = crate::InitialWindow::Iw10;
    }
    let (_, id, _) = handshake(&mut a, &mut b, addr4(1, 40000), addr4(2, 8080));
    a.write(id, &[1; 4000]).unwrap();
    let mut base = 0;
    for seg in 0..4 {
        let p = a.poll_transmit(2, &mut bytes, 16).unwrap().packet.unwrap();
        let parsed = wire::parse(p.ip, &bytes[..p.len]).unwrap();
        if seg == 0 { base = parsed.header.sequence; } else { b.input(3, p.ip, &bytes[..p.len]).unwrap(); }
    }
    let ack = b.poll_transmit(3, &mut bytes, 16).unwrap().packet.unwrap();
    let ack_bytes = bytes[..ack.len].to_vec();
    assert_eq!(wire::parse(ack.ip, &ack_bytes).unwrap().header.acknowledgment, base);
    for _ in 0..4 { a.input(4, ack.ip, &ack_bytes).unwrap(); }
    a.enable_output_reservations().unwrap();
    assert!(a.poll_reserved_transmit(4, &mut [0; 20], 16).is_err());
    let (p, tok) = poll_res(&mut a, 4, &mut bytes);
    let repair = bytes[..p.len].to_vec();
    let parsed = wire::parse(p.ip, &repair).unwrap();
    assert_eq!((parsed.header.sequence, parsed.payload.len()), (base, 1000));
    assert!(a.reject_unsubmitted(tok).unwrap());
    let (p, tok) = poll_res(&mut a, 4, &mut bytes);
    assert!(&bytes[..p.len] == repair && a.accept_transmit(5, tok).unwrap());
    assert!(a.poll_reserved_transmit(5, &mut bytes, 16).unwrap().0.packet.is_none());

    // Shared-payload reservation MTU repair retains payload pointers & repeats TSval options.
    let (mut a, mut b, id, peer) = pair();
    a.enable_shared_output(4).unwrap();
    let base_buf = crate::Payload::from_vec(alloc::vec![7; 301]);
    let ptr = base_buf.as_slice().as_ptr();
    a.write_shared(id, base_buf.clone(), false, false, None).unwrap();
    a.shutdown(id).unwrap();
    let mut parts = Vec::with_capacity(4);
    let (out, att) = a.poll_reserved_transmit_shared_for(2, id, &mut bytes, &mut parts, 16).unwrap();
    let (orig, att) = (out.packet.unwrap(), att.unwrap());
    assert!(parts[0].as_slice().as_ptr() == ptr && orig.len - parts.iter().map(crate::Payload::len).sum::<usize>() == 20);
    assert!(a.reject_unsubmitted(att).unwrap());
    a.set_first_hop_mtu(3, id, 100).unwrap();
    let mut offset = 0;
    while a.is_output_reserved(id) {
        let (out, tok) = a.poll_reserved_transmit_shared_for(3, id, &mut bytes, &mut parts, 16).unwrap();
        let (tx, tok) = (out.packet.unwrap(), tok.unwrap());
        let plen: usize = parts.iter().map(crate::Payload::len).sum();
        assert!(tok != att && !a.accept_transmit(3, att).unwrap() && tx.len + 20 <= 100 && parts[0].as_slice().as_ptr() == ptr.wrapping_add(offset));
        let mut wire = bytes[..tx.len - plen].to_vec();
        for part in &parts { wire.extend_from_slice(part.as_slice()); }
        assert_eq!(wire::parse(tx.ip, &wire).unwrap().header.flags & wire::FIN != 0, offset + plen == 301);
        b.input(3, tx.ip, &wire).unwrap();
        assert!(a.accept_transmit(3, tok).unwrap());
        offset += plen;
    }
    assert!(offset == 301 && b.read(peer, &mut [0; 301]) == Ok(301));

    let (mut a, _, id, _) = configured_pair(None, Some(crate::TimestampGranularity::Milliseconds), false);
    a.enable_shared_output(4).unwrap();
    a.write_shared(id, crate::Payload::from_vec(alloc::vec![7; 301]), false, false, None).unwrap();
    let (out, att) = a.poll_reserved_transmit_shared_for(2_000, id, &mut bytes, &mut parts, 16).unwrap();
    let hdr_len = out.packet.unwrap().len - parts.iter().map(crate::Payload::len).sum::<usize>();
    let selected = bytes[..hdr_len].to_vec();
    assert!(hdr_len == 32 && selected[20..24] == [1, 1, 8, 10] && a.reject_unsubmitted(att.unwrap()).unwrap());
    a.set_first_hop_mtu(5_000, id, 200).unwrap();
    let tsval = a.slot(id).unwrap().connection.timestamp_value(5_000);
    let mut frags = 0;
    while a.is_output_reserved(id) {
        let (out, tok) = a.poll_reserved_transmit_shared_for(5_000, id, &mut bytes, &mut parts, 16).unwrap();
        out.packet.unwrap();
        assert_eq!(bytes[20..32], restamped(&selected, 24, tsval, &bytes[..hdr_len])[20..32]);
        assert!(a.accept_transmit(5_000, tok.unwrap()).unwrap());
        frags += 1;
    }
    assert_eq!(frags, 3);

    // Endpoint fresh local rejection invalidates old tokens and refuses rollback after accepted prefix.
    let (mut a, _, id, _) = gso_pair(false, true);
    a.set_local_transmit_refusals(true);
    a.write(id, &[7; 3500]).unwrap();
    let (p, old) = poll_res_for(&mut a, 2, id, &mut bytes);
    let first = wire::parse(p.ip, &bytes[..p.len]).unwrap().header.sequence;
    assert!(a.reject_local_output(3, old).unwrap() && !a.accept_transmit(3, old).unwrap() && !a.reject_local_output(3, old).unwrap() && !a.is_output_reserved(id));
    assert_eq!((a.transport_info(id).unwrap().notsent_bytes, a.transport_info(id).unwrap().unacked), (3500, 0));
    a.write(id, b"appended").unwrap();
    let (at, p, tok) = (0..8).find_map(|_| {
        let at = a.next_deadline().unwrap();
        a.on_timeout(at, 16).unwrap();
        let (o, t) = a.poll_reserved_transmit_for(at, id, &mut bytes, 1).unwrap();
        o.packet.map(|p| (at, p, t.unwrap()))
    }).unwrap();
    assert!(wire::parse(p.ip, &bytes[..p.len]).unwrap().header.sequence == first && a.accept_transmit(at, tok).unwrap());
    let (_, suffix) = poll_res_for(&mut a, at, id, &mut bytes);
    assert!(!a.reject_local_output(at, suffix).unwrap() && a.is_output_reserved(id) && a.accept_transmit(at, suffix).unwrap());
}
