use super::*;

fn stamps(v: u64) -> RxPacketTimestamps {
    RxPacketTimestamps {
        software: Some(RxTimestamp { value: v, clock: TimestampClock::RealtimeNanoseconds }),
        hardware: Some(RxTimestamp { value: v + 10, clock: TimestampClock::DeviceTicks { identity: 7, units_per_second: None } }),
    }
}

#[test]
fn reopened_syn_data_authorization_peer_reservation_and_allocation_failure() {
    let tuple = srv_tuple();
    for mode in 0..4 { for token in 0..4 { for cap in [3, 8] {
        let (mut b, l, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| { c.connection.timestamps = true; c.connection.receive_capacity = cap; }));
        b.set_listener_rx_timestamp_capacity(l, 3).unwrap(); b.enable_fast_open().unwrap();
        if mode != 0 { b.set_listener_fast_open(l, 1).unwrap(); }
        if mode == 2 { b.set_listener_fast_open_early_data_policy(l, FastOpenEarlyDataPolicy::ApplicationProtected).unwrap(); }
        let cookie = crate::fast_open::issue(&[2; 32], ip.destination, ip.source, 0);
        let mut opts = vec![1, 1, 8, 10];
        opts.extend_from_slice(&ts.wrapping_add(1).to_be_bytes()); opts.extend_from_slice(&0u32.to_be_bytes());
        if token == 1 { opts.extend_from_slice(&[34, 2, 1, 1]); }
        if token >= 2 { opts.extend_from_slice(&[34, 10]); opts.extend_from_slice(if token == 3 { cookie.as_bytes() } else { &[0xa5; 8] }); opts.extend_from_slice(&[1, 1]); }
        let (seq, sh) = (h.acknowledgment, wire::Header { urgent_pointer: 3, ..raw_hdr(h.destination_port, h.source_port, h.acknowledgment, 0, wire::SYN | wire::PSH | wire::URG) });
        let syn = enc(ip, sh, &opts, b"data");
        if mode == 3 {
            let mut qo = opts[..12].to_vec(); qo.extend_from_slice(&[34, 10]); qo.extend_from_slice(cookie.as_bytes()); qo.extend_from_slice(&[1, 1]);
            b.input(3_500, ip, &enc(ip, wire::Header { source_port: sh.source_port + 1, ..sh }, &qo, b"data")).unwrap();
            let other = b.accept(l).unwrap(); assert_eq!((b.state(other), b.readable_bytes(other)), (Ok(State::SynReceived), Ok(cap.min(4)))); packets(&mut b, 3_500);
        }
        let (old_opts, old_st, base_b, dl, inv) = (b.received_ipv4_options(old).unwrap(), b.rx_timestamp_status(old).unwrap(), b.buffer_bytes(), b.next_deadline(), Err(Error::InvalidArgument.into()));
        assert_eq!(b.input_with_metadata(4_000, ip, 0, Ipv4Options::default(), &syn, RxPacketMetadata { timestamps: stamps(99), tcp_segment_size: core::num::NonZeroU16::new(2), ..Default::default() }), inv);
        assert_eq!(b.input_with_timestamps(4_000, ip, 0, Ipv4Options::default(), &syn, RxPacketTimestamps { hardware: Some(RxTimestamp { value: 1, clock: TimestampClock::CallerTicks(CallerTimebase::default()) }), ..stamps(99) }), inv);
        let mut stale = syn.clone(); stale[24..28].copy_from_slice(&ts.wrapping_sub(1).to_be_bytes()); stale[16..18].fill(0);
        let sum = wire::checksum(ip, &stale).unwrap(); stale[16..18].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(in_ts(&mut b, 4_000, ip, &stale, stamps(99)), InputDisposition::Processed);
        assert_eq!((b.connection_id(tuple), b.buffer_bytes(), b.next_deadline(), b.received_ipv4_options(old).unwrap(), b.rx_timestamp_status(old).unwrap()), (Some(old), base_b, dl, old_opts, old_st));
        assert_time_wait_ack(&packets(&mut b, 4_000), h);

        in_ts(&mut b, 5_000, ip, &syn, stamps(111));
        let (child, early) = (b.connection_id(tuple).unwrap(), mode == 2 || mode == 1 && token == 3);
        let count = if early || mode == 0 && token == 0 { cap.min(4) } else { 0 };
        assert!(child != old && (b.state(old), b.state(child), b.readable_bytes(child)) == (Ok(State::Closed), Ok(State::SynReceived), Ok(if early { count } else { 0 })));
        assert_eq!(b.accept(l), if early { Ok(child) } else { Err(Error::WouldBlock.into()) });
        let out = packets(&mut b, 5_000); assert_eq!(out.len(), 1); let sa = seg(&out[0]);
        assert!(crate::seq::Seq(sa.header.sequence).after(crate::seq::Seq(h.sequence)) && (sa.header.acknowledgment, sa.options.timestamps.unwrap().1, sa.options.fast_open.is_some()) == (seq.wrapping_add(1 + if early { count as u32 } else { 0 }), ts.wrapping_add(1), mode != 0 && mode != 2 && token != 0));
        let (iss, lts) = (sa.header.sequence, sa.options.timestamps.unwrap().0);
        in_ts(&mut b, 6_000, ip, &syn, stamps(999));
        in_ts(&mut b, 7_000, ip, &tw_segment(ip, h, sa.header.acknowledgment, iss.wrapping_add(1), wire::ACK, Some((ts.wrapping_add(2), lts))), stamps(222));
        assert_eq!(b.state(child), Ok(State::Established)); if !early { assert_eq!(b.accept(l), Ok(child)); }
        let mut rd = [0; 8];
        if count != 0 {
            let obs = b.peek_rx_timestamps(child, count).unwrap().unwrap();
            // RFC 9293 §3.9.1.3: SYN URG (urgent_pointer=3 -> rcv_up=2) splits "da" from trailing non-urgent bytes.
            assert_eq!((obs.start, obs.end, obs.timestamps, b.read(child, &mut rd), &rd[..2]), (0, count as u64, stamps(111), Ok(2), &b"da"[..]));
            assert_eq!((b.urgent_remaining(child), b.read(child, &mut rd[2..]), &rd[..count]), (Ok(0), Ok(count - 2), &b"data"[..count]));
        } else { assert_eq!((b.peek_rx_timestamps(child, 0), b.read(child, &mut rd)), (Ok(None), Err(Error::WouldBlock.into()))); }
        assert_eq!((b.readable_bytes(child), b.rx_timestamp_status(child).unwrap().retained_ranges, b.rx_timestamp_status(old).unwrap()), (Ok(0), 0, old_st));
    } } }

    for enabled in [false, true] {
        let (local, remote) = addresses();
        let cfg = cfg_with(|c| { c.connection.timestamps = true; c.reuse_time_wait = true; });
        let (mut a, mut b) = (ep(cfg.clone(), 1), ep(cfg, 2));
        a.enable_fast_open().unwrap(); b.enable_fast_open().unwrap();
        let l = b.listen(remote, 4).unwrap(); b.set_listener_fast_open(l, 1).unwrap();
        let (first, n) = a.connect_fast_open(0, local, remote, b"cold").unwrap(); assert_eq!(n, 0);
        pump(&mut a, &mut b, 1_000); let old = b.accept(l).unwrap();
        a.write(first, b"old client").unwrap(); let sr = packets(&mut a, 2_000); deliver(&mut b, 2_000, sr.clone());
        b.write(old, b"old server").unwrap(); let sl = packets(&mut b, 2_000); deliver(&mut a, 2_000, sl.clone());
        b.shutdown(old).unwrap(); pump(&mut a, &mut b, 3_000); a.shutdown(first).unwrap(); pump(&mut a, &mut b, 4_000);
        assert_eq!(b.state(old), Ok(State::TimeWait)); a.release(first).unwrap(); b.set_listener_fast_open(l, usize::from(enabled)).unwrap();
        let (sec, n) = a.connect_fast_open(10_000, local, remote, b"new stream").unwrap(); assert_eq!(n, 10);
        let syn = packets(&mut a, 11_000); assert_eq!((syn.len(), seg(&syn[0]).payload), (1, &b"new stream"[..]));
        deliver(&mut b, 11_000, syn); let child = b.connection_id(tuple).unwrap();
        assert!(child != old && (b.state(child), b.readable_bytes(child)) == (Ok(State::SynReceived), Ok(if enabled { 10 } else { 0 })));
        pump(&mut a, &mut b, 12_000); assert_eq!((b.accept(l), a.state(sec), b.state(child)), (Ok(child), Ok(State::Established), Ok(State::Established)));
        deliver(&mut b, 13_000, sr); deliver(&mut a, 13_000, sl);
        read_eq(&mut b, child, b"new stream"); assert_eq!((b.readable_bytes(child), a.readable_bytes(sec)), (Ok(0), Ok(0)));
        b.write(child, b"new reply").unwrap(); pump(&mut a, &mut b, 14_000); read_eq(&mut a, sec, b"new reply"); assert_eq!(b.state(old), Ok(State::Closed));
    }

    let (mut b, _, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| c.connection.timestamps = true));
    b.enable_output_reservations().unwrap();
    b.input(4_000, ip, &tw_segment(ip, h, h.acknowledgment.wrapping_sub(1), h.sequence, wire::ACK | wire::FIN, Some((ts, 0)))).unwrap();
    let att = b.poll_reserved_transmit_for(4_000, old, &mut [0; 128], 64).unwrap().1.unwrap();
    let before = (b.buffer_bytes(), b.next_deadline(), b.received_ipv4_options(old).unwrap());
    let syn = tw_segment_with_payload(ip, h, h.acknowledgment, 0, wire::SYN, Some((ts + 1, 0)), b"data");
    assert_eq!((b.input(5_000, ip, &syn), b.connection_id(tuple), b.buffer_bytes(), b.next_deadline(), b.received_ipv4_options(old).unwrap()), (Err(EndpointError::OutputReserved), Some(old), before.0, before.1, before.2));
    b.accept_transmit(5_000, att).unwrap(); b.input(6_000, ip, &syn).unwrap();
    assert!(b.connection_id(tuple) != Some(old) && b.state(old) == Ok(State::Closed));

    for fail in 0..2 {
        let (mut b, l, old, ip, h, ts) = time_wait_endpoint(cfg_with(|c| { c.connection.timestamps = true; c.connection.user_timeout_us = 180_000_000; }));
        let (base_b, dl) = (b.buffer_bytes(), b.next_deadline()); b.set_listener_rx_timestamp_capacity(l, 3).unwrap();
        let syn = tw_segment_with_payload(ip, h, h.acknowledgment, 0, wire::SYN, Some((ts + 1, 0)), b"data");
        if fail == 0 {
            crate::allocation_tests::fail_after(0, || assert_eq!(in_ts(&mut b, 4_000, ip, &syn, stamps(1)), InputDisposition::Dropped));
            assert!(b.connection_id(tuple) == Some(old) && (b.buffer_bytes(), b.next_deadline()) == (base_b, dl) && packets(&mut b, 4_000).is_empty());
        }
        in_ts(&mut b, 5_000, ip, &syn, stamps(2));
        let child = b.connection_id(tuple).unwrap(); assert!(child != old && b.state(child) == Ok(State::SynReceived));
        packets(&mut b, 5_000); step_to(&mut b, 180_005_000);
        assert_eq!((b.connection_id(tuple), b.state(old), b.time_wait_connections(), b.buffer_bytes(), b.next_deadline(), b.accept(l)), (None, Ok(State::Closed), 0, base_b, None, Err(Error::WouldBlock.into())));
    }
}

//= https://www.rfc-editor.org/rfc/rfc6191#section-2
//= type=test
//= reason=Only a SYN without ACK or RST to a TIME-WAIT connection reaches reopen_time_wait, whose reuse_syn freshness uses both the incoming sequence number and its Timestamps option when present. Reuse enabled versus disabled leaves results, state, resources, deadlines and emitted bytes identical in CLOSED, LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1/2, CLOSE-WAIT, LAST-ACK and CLOSING across flag, checksum, timestamp and sequence variants.
//# The following paragraphs summarize the processing of SYN segments
//# received for connections in the TIME-WAIT state. The processing of SYN
//# segments received for connections in all other states is unchanged. Both
//# the ISN (Initial Sequence Number) and the Timestamps option (if present)
//# of the incoming SYN segment are included in the heuristics performed for
//# allowing a high connection-establishment rate.
#[test]
fn reuse_toggle_preserves_non_time_wait_states_and_non_request_flags() {
    fn observe(reuse: bool, sc: u8, flags: u8, corrupt: bool, ts: Option<u32>, off: u32) -> (std::string::String, Vec<(IpMetadata, Vec<u8>)>) {
        let cfg = cfg_with(|c| { c.reuse_time_wait = reuse; c.connection.timestamps = true; });
        let ((local, remote), tuple, mut a, mut b) = (addresses(), srv_tuple(), ep(cfg.clone(), 1), ep(cfg, 2));
        let (ip, l, mut exp) = (ip_meta(local, remote), (sc != 0).then(|| b.listen(remote, 4).unwrap()), None);
        if sc == 2 { b.connect(0, remote, local).unwrap(); packets(&mut b, 1_000); exp = Some(State::SynSent); }
        else if sc >= 3 {
            let cl = a.connect(0, local, remote).unwrap();
            if sc == 3 { deliver(&mut b, 1_000, packets(&mut a, 1_000)); exp = Some(State::SynReceived); }
            else {
                pump(&mut a, &mut b, 1_000); let sv = b.accept(l.unwrap()).unwrap();
                exp = Some(match sc {
                    4 => State::Established,
                    5 => { b.shutdown(sv).unwrap(); packets(&mut b, 2_000); State::FinWait1 }
                    6 => { b.shutdown(sv).unwrap(); pump(&mut a, &mut b, 2_000); State::FinWait2 }
                    7 => { a.shutdown(cl).unwrap(); pump(&mut a, &mut b, 2_000); State::CloseWait }
                    8 => { a.shutdown(cl).unwrap(); pump(&mut a, &mut b, 2_000); b.shutdown(sv).unwrap(); packets(&mut b, 3_000); State::LastAck }
                    9 => { a.shutdown(cl).unwrap(); let f = packets(&mut a, 2_000); b.shutdown(sv).unwrap(); packets(&mut b, 2_000); deliver(&mut b, 3_000, f); State::Closing }
                    _ => { b.abort(sv).unwrap(); State::Closed }
                });
                assert_eq!(b.state(sv).unwrap(), exp.unwrap());
            }
        }
        let old = b.connection_id(tuple);
        if let Some(st) = exp.filter(|s| *s != State::Closed) { assert_eq!(b.state(old.unwrap()), Ok(st)); }
        packets(&mut b, 3_000);
        let seq = old.map_or(100, |id| b.send_progress(id).unwrap().next_write_sequence).wrapping_add(off);
        let syn = tw_segment_with_payload(ip, raw_hdr(remote.port(), local.port(), 0, 0, 0), seq, 0, flags, ts.map(|v| (v, 0)), b"data");
        let syn = if corrupt { flip_csum(syn) } else { syn };
        let (res, cur) = (b.input(4_000, ip, &syn), b.connection_id(tuple));
        (std::format!("{:?}", (res, cur, b.buffer_bytes(), b.next_deadline(), cur.map(|id| (b.state(id), b.transport_info(id), b.received_ipv4_options(id))))), packets(&mut b, 4_000))
    }
    for sc in 0..=10 { for fl in [wire::SYN, wire::SYN | wire::PSH | wire::URG | wire::FIN, wire::SYN | wire::ACK, wire::SYN | wire::RST] { for cor in [false, true] { for ts in [None, Some(99), Some(99 + (1 << 31))] { for off in [0, 1 << 31] {
        assert_eq!(observe(false, sc, fl, cor, ts, off), observe(true, sc, fl, cor, ts, off));
    } } } } }
    for flags in [wire::SYN | wire::ACK, wire::SYN | wire::RST] {
        let res: Vec<_> = [false, true].into_iter().map(|reuse| {
            let (mut b, _, old, ip, h, _) = time_wait_endpoint_with(config(), reuse);
            let syn = tw_segment_with_payload(ip, h, h.acknowledgment, h.sequence, flags, None, b"data");
            (b.input(4_000, ip, &syn), b.state(old), b.connection_id(srv_tuple()), b.buffer_bytes(), b.next_deadline(), packets(&mut b, 4_000))
        }).collect();
        assert_eq!(res[0], res[1]);
    }
}

//= https://www.rfc-editor.org/rfc/rfc6191#section-1
//= type=test
//= reason=Native transport ticks come from the characterized CLOCK_BOOTTIME provider, which rejects decreasing samples. Endpoint::check_clock refuses earlier input and timestamp half-range jumps, every TSval is the selected tick plus one constant per-connection offset, and TIME-WAIT reuse inherits the old incarnation's offset, so a reincarnation continues its predecessor's timestamp clock. Embedders supplying their own clock own its monotonicity.
//# For the purpose of PAWS, the timestamps sent on a connection are
//# required to be monotonically increasing.
#[test]
fn timestamps_sent_on_a_connection_and_its_reincarnation_never_decrease() {
    let ((local, remote), mut sent) = (addresses(), Vec::new()); let ip = ip_meta(local, remote);
    let (mut a, mut b, l, cl) = pair_cfg(cfg_with(|c| { c.connection.timestamps = true; c.reuse_time_wait = true; }));
    let push_ts = |now: u64, pkts: &[(IpMetadata, Vec<u8>)], out: &mut Vec<(u64, u32)>| out.extend(pkts.iter().map(|p| (now, seg(p).options.timestamps.unwrap().0)));
    let exchange = |a: &mut Endpoint, b: &mut Endpoint, now: u64, out: &mut Vec<(u64, u32)>| {
        for _ in 0..128 { let (ab, ba) = (packets(a, now), packets(b, now)); if ab.is_empty() && ba.is_empty() { return; } push_ts(now, &ba, out); deliver(b, now, ab); deliver(a, now, ba); }
        panic!("infinite exchange");
    };
    exchange(&mut a, &mut b, 1_000, &mut sent); let sv = b.accept(l).unwrap();
    for (i, now) in [1_400, 2_000, 2_999, 3_000, 10_000, 10_001, 500_000].into_iter().enumerate() {
        b.write(sv, &[i as u8; 100]).unwrap(); a.write(cl, &[i as u8; 30]).unwrap(); exchange(&mut a, &mut b, now, &mut sent);
    }
    a.write(cl, b"x").unwrap(); let late = packets(&mut a, 500_000);
    assert_eq!((b.input(499_999, ip, &late[0].1), b.poll_transmit(499_999, &mut [0; 2048], 16)), (Err(Error::TimeWentBackwards.into()), Err(Error::TimeWentBackwards.into())));
    deliver(&mut b, 500_000, late); b.shutdown(sv).unwrap(); exchange(&mut a, &mut b, 600_000, &mut sent);
    a.shutdown(cl).unwrap(); let fin = packets(&mut a, 700_000); let peer = seg(&fin[0]).options.timestamps.unwrap().0;
    deliver(&mut b, 700_000, fin); push_ts(700_000, &packets(&mut b, 700_000), &mut sent); assert_eq!(b.state(sv), Ok(State::TimeWait));

    b.input(800_000, ip, &tw_segment(ip, raw_hdr(remote.port(), local.port(), 0, 0, 0), 7, 0, wire::SYN, Some((peer + 1, 0)))).unwrap();
    let new = b.connection_id(srv_tuple()).unwrap(); assert!(new != sv && b.state(new) == Ok(State::SynReceived));
    let before = sent.len(); push_ts(800_000, &packets(&mut b, 800_000), &mut sent); assert_eq!(sent.len(), before + 1);
    let offset = sent[0].1.wrapping_sub((sent[0].0 / 1_000) as u32);
    assert!(sent.len() > 10 && sent.iter().all(|&(at, v)| v.wrapping_sub((at / 1_000) as u32) == offset) && sent.windows(2).all(|p| p[1].1.wrapping_sub(p[0].1) < 1 << 31) && sent.last().unwrap().1.wrapping_sub(sent[0].1) == 799);
}
