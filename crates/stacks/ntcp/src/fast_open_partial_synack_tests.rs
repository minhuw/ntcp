use super::*;

//= https://www.rfc-editor.org/rfc/rfc7413#section-3
//= type=test
//= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
//# 4. The client sends an ACK acknowledging the SYN and the server data. If the client's data is not acknowledged, the client retransmits the data in the ACK packet.
//= https://www.rfc-editor.org/rfc/rfc7413#section-4.2.2
//= type=test
//= reason=Small rejected/partial SYN payloads are repaired in the first ACK. public_first_ack_capacity_conflicts_and_receiver_driven_completion validates 400 SYN bytes against newly learned MSS64/cwnd256, a 32-byte offered window, partial acceptance128 with zero window, and an IPv4 effective path MSS28/cwnd112; first ACK payloads are 64/32/0/28 and real receiver ACK/window progress completes each stream once. Native PacketIo/Egress independently emits 88 bytes first and 352 before ACK for 400 rejected SYN bytes with MSS88. Existing wrap/scalar/reserved evidence remains. Literal all-data-in-first-ACK wording remains TODO pending explicit AC27/T23 user disposition; no interpretation or standards deviation is approved.
//# The client SHOULD retransmit any unacknowledged data in the first ACK packet in step 2.
#[test]
fn public_first_ack_capacity_conflicts_and_receiver_driven_completion() {
    let data: Vec<u8> = (0..400).map(|n| (n % 251) as u8).collect();
    for (v6, reserved) in [(false, false), (false, true), (true, false), (true, true)] {
        for (partial, cap, path) in [(false, 8192, false), (false, 32, false), (true, 128, false), (false, 8192, true)] {
            if path && v6 { continue; }
            let mut cfg = EndpointConfig { max_connections: 16, ..Default::default() };
            cfg.connection = ConnectionConfig {
                mss: 1460, nagle: false, timestamps: false, send_capacity: 8192, receive_capacity: 8192,
                initial_window: InitialWindow::Rfc5681, pmtud: Some(PmtudConfig::new(1500)), ..Default::default()
            };
            let (mut a, mut b, l) = warm_pair(v6, make_endpoint(cfg.clone(), 1, 0), make_endpoint(cfg, 2, 0));
            b.set_listener_buffer_capacities(l, 8192, cap).unwrap();
            b.set_listener_user_mss(l, Some(if path { 1460 } else { 64 })).unwrap();
            if !partial { b.set_fast_open_hmac_key([77; 32]); }
            if reserved { a.enable_output_reservations_with_gso(2, GsoLimits { max_bytes: 8192, max_segments: 16 }).unwrap(); }
            let (local, remote) = addresses(v6, 40001);
            let (client, n) = a.connect_fast_open(100, local, remote, &data).unwrap();
            let syn = emit(&mut a, 100, client, reserved);
            deliver(&mut b, 110, &syn);
            let (child, synack) = (b.connection_id(Tuple { local: remote, remote: local }).unwrap(), packet(&mut b, 120));
            let (orig, val, acc) = (parse(&syn), parse(&synack), if partial { cap as u32 } else { 0 });
            assert_eq!((n, val.header.acknowledgment, u32::from(val.header.window)), (400, orig.header.sequence.wrapping_add(1 + acc), if partial { 0 } else { cap as u32 }));
            if path { a.set_route_mtu(115, client, Some(68)).unwrap(); }
            deliver(&mut a, 120, &synack);
            let (info, eff) = (a.transport_info(client).unwrap(), if path { 28 } else { 64 });
            assert_eq!((info.mss, info.cwnd), (eff, 4 * eff));
            assert!(if reserved { a.poll_reserved_transmit_for(121, client, &mut [0; 19], 64).is_err() } else { a.poll_transmit(121, &mut [0; 19], 64).is_err() });
            let first = if reserved { res_reject_retry(&mut a, 122, Some(client), 123).0 } else { emit(&mut a, 123, client, false) };
            let (offered, fseg) = (u32::from(val.header.window), parse(&first));
            let lawful = eff.min(info.cwnd).min(offered).min(400 - acc);
            assert_eq!((fseg.payload.len(), fseg.header.flags & (wire::SYN | wire::ACK), fseg.header.acknowledgment), (lawful as usize, wire::ACK, val.header.sequence.wrapping_add(1)));
            let (mut pending, mut before_ack) = (vec![first], lawful);
            while let Some(p) = try_emit(&mut a, 124, client, reserved) {
                let plen = parse(&p).payload.len();
                assert!(plen <= eff as usize);
                before_ack += plen as u32;
                pending.push(p);
            }
            assert_eq!(before_ack, info.cwnd.min(offered).min(400 - acc));
            let (mut received, mut bytes) = (Vec::new(), [0; 2048]);
            if partial { let n = b.read(child, &mut bytes).unwrap(); received.extend_from_slice(&bytes[..n]); }
            for p in &pending { deliver(&mut b, 130, p); }
            received.extend(drive_stream(&mut a, &mut b, client, child, reserved, 1000, 1000, 900, 400 - received.len()));
            assert_eq!((received, a.acknowledged(client).unwrap()), (data.clone(), 400));
            deliver(&mut b, 900_000, &syn); deliver(&mut b, 900_000, &pending[0]);
            assert_eq!(b.read(child, &mut bytes), Err(Error::WouldBlock.into()));
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.3
//= type=test
//# If SND.UNA < SEG.ACK =< SND.NXT, then the ACK is acceptable.
#[test]
fn partial_synack_rtt_repair_and_icmp_or_timeout_keep_fast_open() {
    let ck = &[0x12, 0x34, 0xab, 0xcd][..];
    for (v6, scale, reserved, acked) in [(false, 1, false, 0u32), (false, 1000, true, 1), (true, 1, true, 699), (true, 1000, false, 700)] {
        let ((mut a, _), (local, remote)) = (tfo_endpoint(1, 1460, false, scale, reserved), addresses(v6, 40000));
        let (wid, _) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        let wsyn = emit(&mut a, 0, wid, reserved);
        deliver(&mut a, 1000 * scale, &cache_reply_ack(&wsyn, 1460, Some(ck), Some(0))); emit(&mut a, 1000 * scale, wid, reserved);
        let (sent_at, replied_at) = (10_000 * scale, 30_000 * scale);
        let (id, n) = a.connect_fast_open(sent_at, addresses(v6, 40001).0, remote, &[0x55; 700]).unwrap();
        let syn = emit(&mut a, sent_at, id, reserved);
        deliver(&mut a, replied_at, &cache_reply_ack(&syn, 1460, Some(ck), Some(acked)));
        let (info, repair) = (a.transport_info(id).unwrap(), emit(&mut a, replied_at, id, reserved));
        assert_eq!((n, info.rtt_us, info.syn_data_acked, info.send_used, parse(&repair).header.sequence, parse(&repair).payload.len(), a.can_defer_fast_open(replied_at, local.ip(), remote).unwrap()),
            (700, Some(20_000), acked != 0, (700 - acked) as usize, parse(&syn).header.sequence.wrapping_add(1 + acked), (700 - acked) as usize, true));
        let other_r = SocketAddr::new(remote.ip(), remote.port() + 1);
        let (oid, _) = a.connect_fast_open(replied_at + 1000 * scale, addresses(v6, 40002).0, other_r, &[0x77; 700]).unwrap();
        let osyn = emit(&mut a, replied_at + 1000 * scale, oid, reserved);
        deliver(&mut a, replied_at + 31_000 * scale, &cache_reply_ack(&osyn, 1460, Some(ck), Some(0)));
        assert_eq!((a.transport_info(oid).unwrap().rtt_us, parse(&emit(&mut a, replied_at + 31_000 * scale, oid, reserved)).payload.len()), (Some(30_000), 700));
    }
    for (v6, reserved, timed_out) in [(false, false, false), (true, true, true)] {
        let ((mut a, _, _), (local, remote)) = (warm(v6), addresses(v6, 40001));
        if reserved { a.enable_output_reservations().unwrap(); }
        let (id, _) = a.connect_fast_open(100, local, remote, &[0x55; 12]).unwrap();
        let syn = emit(&mut a, 100, id, reserved);
        let at = if timed_out { fire_timeout(&mut a) } else { assert!(a.network_error(110, Tuple { local, remote }, parse(&syn).header.sequence, NetworkError::SoftUnreachable).unwrap()); 110 };
        deliver(&mut a, at + 100, &cache_reply_ack(&syn, 1460, Some(ck), Some(3)));
        assert_eq!((a.transport_info(id).unwrap().syn_data_acked, parse(&emit(&mut a, at + 100, id, reserved)).payload.len()), (true, 9));
        let (next, acc) = a.connect_fast_open(at + 101, addresses(v6, 40002).0, remote, &[0x66; 12]).unwrap();
        assert_eq!((acc, parse(&emit(&mut a, at + 101, next, reserved)).options.fast_open.is_some()), (12, true));
    }
}
