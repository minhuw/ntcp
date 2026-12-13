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
        for (partial, capacity, path) in [
            (false, 8192, false),
            (false, 32, false),
            (true, 128, false),
            (false, 8192, true),
        ] {
            if path && v6 {
                continue;
            }
            let cfg = EndpointConfig {
                max_connections: 16,
                connection: ConnectionConfig {
                    mss: 1460,
                    nagle: false,
                    timestamps: false,
                    send_capacity: 8192,
                    receive_capacity: 8192,
                    initial_window: InitialWindow::Rfc5681,
                    pmtud: Some(PmtudConfig::new(1500)),
                    ..ConnectionConfig::default()
                },
                ..EndpointConfig::default()
            };
            let (mut a, mut b, listener) = warm_pair(
                v6,
                Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap(),
                Endpoint::new(cfg, [2; 32], 0, |_| true).unwrap(),
            );
            b.set_listener_buffer_capacities(listener, 8192, capacity).unwrap();
            b.set_listener_user_mss(listener, Some(if path { 1460 } else { 64 })).unwrap();
            if !partial {
                b.set_fast_open_hmac_key([77; 32]);
            }
            if reserved {
                a.enable_output_reservations_with_gso(
                    2,
                    GsoLimits { max_bytes: 8192, max_segments: 16 },
                )
                .unwrap();
            }
            let (local, remote) = addresses(v6, 40001);
            let (client, n) = a.connect_fast_open(100, local, remote, &data).unwrap();
            assert_eq!(n, 400);
            let syn = emit(&mut a, 100, client, reserved);
            let orig = parse(&syn);
            deliver(&mut b, 110, &syn);
            let child = b.connection_id(Tuple { local: remote, remote: local }).unwrap();
            let synack = packet(&mut b, 120);
            let val = parse(&synack);
            let accepted = if partial { capacity as u32 } else { 0 };
            assert_eq!(val.header.acknowledgment, orig.header.sequence.wrapping_add(1 + accepted));
            assert_eq!(u32::from(val.header.window), if partial { 0 } else { capacity as u32 });
            if path {
                a.set_route_mtu(115, client, Some(68)).unwrap();
            }
            deliver(&mut a, 120, &synack);
            let info = a.transport_info(client).unwrap();
            let eff = if path { 28 } else { 64 };
            assert_eq!((info.mss, info.cwnd), (eff, 4 * eff));
            // Encoding failure leaves the first repair available.
            if reserved {
                assert!(a.poll_reserved_transmit_for(121, client, &mut [0; 19], 64).is_err());
            } else {
                assert!(a.poll_transmit(121, &mut [0; 19], 64).is_err());
            }
            let mut bytes = [0; 2048];
            let first = if reserved {
                let (out, tok) = a.poll_reserved_transmit_for(122, client, &mut bytes, 64).unwrap();
                let sel = bytes[..out.packet.unwrap().len].to_vec();
                let tok = tok.unwrap();
                assert!(a.reject_unsubmitted(tok).unwrap());
                let (out, next) = a.poll_reserved_transmit_for(123, client, &mut bytes, 64).unwrap();
                let tx = out.packet.unwrap();
                assert_eq!(&bytes[..tx.len], &sel);
                assert!(!a.accept_transmit(123, tok).unwrap());
                assert!(a.accept_transmit(123, next.unwrap()).unwrap());
                (tx.ip, sel)
            } else {
                emit(&mut a, 123, client, false)
            };
            let offered = u32::from(val.header.window);
            let lawful_first = eff.min(info.cwnd).min(offered).min(400 - accepted);
            let fseg = parse(&first);
            assert_eq!(fseg.payload.len(), lawful_first as usize);
            assert_eq!(fseg.header.flags & (wire::SYN | wire::ACK), wire::ACK);
            assert_eq!(fseg.header.acknowledgment, val.header.sequence.wrapping_add(1));
            let mut pending = vec![first];
            let mut before_ack = lawful_first;
            while let Some(p) = try_emit(&mut a, 124, client, reserved) {
                let plen = parse(&p).payload.len();
                assert!(plen <= eff as usize);
                before_ack += plen as u32;
                pending.push(p);
            }
            assert_eq!(before_ack, info.cwnd.min(offered).min(400 - accepted));
            let mut received = Vec::new();
            if partial {
                let n = b.read(child, &mut bytes).unwrap();
                received.extend_from_slice(&bytes[..n]);
            }
            for p in &pending {
                deliver(&mut b, 130, p);
            }
            received.extend(drive_stream(&mut a, &mut b, client, child, reserved, 1000, 1000, 900, 400 - received.len()));
            assert_eq!(received, data);
            assert_eq!(a.acknowledged(client).unwrap(), 400);
            deliver(&mut b, 900_000, &syn);
            deliver(&mut b, 900_000, &pending[0]);
            assert_eq!(b.read(child, &mut bytes), Err(EndpointError::Connection(Error::WouldBlock)));
        }
    }
}

#[test]
fn partial_synack_rtt_repair_and_icmp_or_timeout_keep_fast_open() {
    for (v6, scale, reserved, acked) in [
        (false, 1, false, 0u32),
        (false, 1000, true, 1),
        (true, 1, true, 699),
        (true, 1000, false, 700),
    ] {
        let (mut a, _) = tfo_endpoint(1, 1460, false, scale, reserved);
        let (local, remote) = addresses(v6, 40000);
        let (warm_id, _) = a.connect_fast_open(0, local, remote, &[]).unwrap();
        let warm_syn = emit(&mut a, 0, warm_id, reserved);
        deliver(&mut a, 1000 * scale, &cache_reply_ack(&warm_syn, 1460, Some(&[0x12, 0x34, 0xab, 0xcd]), Some(0)));
        emit(&mut a, 1000 * scale, warm_id, reserved);
        let (l1, _) = addresses(v6, 40001);
        let sent_at = 10_000 * scale;
        let (id, n) = a.connect_fast_open(sent_at, l1, remote, &[0x55; 700]).unwrap();
        assert_eq!(n, 700);
        let syn = emit(&mut a, sent_at, id, reserved);
        let replied_at = sent_at + 20_000 * scale;
        deliver(&mut a, replied_at, &cache_reply_ack(&syn, 1460, Some(&[0x12, 0x34, 0xab, 0xcd]), Some(acked)));
        let info = a.transport_info(id).unwrap();
        assert_eq!((info.rtt_us, info.syn_data_acked, info.send_used), (Some(20_000), acked != 0, (700 - acked) as usize));
        let repair = emit(&mut a, replied_at, id, reserved);
        assert_eq!(parse(&repair).header.sequence, parse(&syn).header.sequence.wrapping_add(1 + acked));
        assert_eq!(parse(&repair).payload.len(), (700 - acked) as usize);
        assert!(a.can_defer_fast_open(replied_at, local.ip(), remote).unwrap());
        // Next service with same cookie keeps independent RTT.
        let other_remote = SocketAddr::new(remote.ip(), remote.port() + 1);
        let (l2, _) = addresses(v6, 40002);
        let (oid, _) = a.connect_fast_open(replied_at + 1000 * scale, l2, other_remote, &[0x77; 700]).unwrap();
        let osyn = emit(&mut a, replied_at + 1000 * scale, oid, reserved);
        deliver(&mut a, replied_at + 31_000 * scale, &cache_reply_ack(&osyn, 1460, Some(&[0x12, 0x34, 0xab, 0xcd]), Some(0)));
        assert_eq!(a.transport_info(oid).unwrap().rtt_us, Some(30_000));
        assert_eq!(parse(&emit(&mut a, replied_at + 31_000 * scale, oid, reserved)).payload.len(), 700);
    }
    // Partial SYN-ACK after ICMP error or SYN timeout repairs remainder and keeps Fast Open.
    for (v6, reserved, timed_out) in [(false, false, false), (true, true, true)] {
        let (mut a, _, _) = warm(v6);
        if reserved {
            a.enable_output_reservations().unwrap();
        }
        let (local, remote) = addresses(v6, 40001);
        let (id, _) = a.connect_fast_open(100, local, remote, &[0x55; 12]).unwrap();
        let syn = emit(&mut a, 100, id, reserved);
        let fail_at = if timed_out {
            let dl = a.next_deadline().unwrap();
            a.on_timeout(dl, 64).unwrap();
            dl
        } else {
            assert!(a.network_error(110, Tuple { local, remote }, parse(&syn).header.sequence, NetworkError::SoftUnreachable).unwrap());
            110
        };
        deliver(&mut a, fail_at + 100, &cache_reply_ack(&syn, 1460, Some(&[0x12, 0x34, 0xab, 0xcd]), Some(3)));
        assert!(a.transport_info(id).unwrap().syn_data_acked);
        assert_eq!(parse(&emit(&mut a, fail_at + 100, id, reserved)).payload.len(), 9);
        let (l2, _) = addresses(v6, 40002);
        let (next, acc) = a.connect_fast_open(fail_at + 101, l2, remote, &[0x66; 12]).unwrap();
        assert_eq!(acc, 12);
        assert!(parse(&emit(&mut a, fail_at + 101, next, reserved)).options.fast_open.is_some());
    }
}
