use super::*;
use crate::connection::test_support::select_and_commit;

fn output(c: &mut Connection, now: u64, reserved: bool) -> Vec<u8> {
    let mut bytes = vec![0; 128];
    let n = select_and_commit(c, now, &mut bytes, reserved).unwrap();
    bytes.truncate(n);
    bytes
}

fn stamps(value: u64) -> RxPacketTimestamps {
    RxPacketTimestamps {
        software: Some(crate::RxTimestamp { value, clock: crate::TimestampClock::RealtimeNanoseconds }),
        hardware: None,
    }
}

fn syn(sequence: u32, fin: bool) -> Segment<'static> {
    Segment {
        header: Header {
            source_port: 2000,
            destination_port: 1000,
            sequence,
            acknowledgment: 0,
            flags: SYN | PSH | URG | if fin { FIN } else { 0 },
            window: 64,
            urgent_pointer: 11,
        },
        options: wire::Options { sack_permitted: true, ..Default::default() },
        raw_options: &[],
        payload: b"abcdefghij",
    }
}

#[test]
fn ordinary_syn_deferral_window_controls_overlap_time_and_output_matrix() {
    for (reserved, passive, seq, capacity, fin, retx) in [
        (false, true, 0, 1, false, false),
        (true, true, u32::MAX - 4, 4, true, true),
        (false, false, 0, 10, true, false),
        (true, false, u32::MAX - 4, 16, false, true),
        (false, true, u32::MAX - 4, 16, true, true),
        (true, false, 0, 16, true, false),
        (false, false, u32::MAX - 4, 16, false, false),
        (true, true, 0, 16, false, true),
    ] {
        let initial = syn(seq, fin);
        let cfg = ConnectionConfig { sack: true, ..config(capacity, 8) };
        let mut meta = RxTimestamps::default();
        meta.resize(4, usize::MAX).unwrap();
        let mut c = if passive {
            Connection::passive_with_receive(tuple(), cfg, 100, 10, &initial, false, meta, stamps(111)).unwrap()
        } else {
            let mut c = Connection::active(tuple(), cfg, 100, 0).unwrap();
            (c.has_rx_timestamps, c.rx_timestamps) = (meta.enabled(), meta);
            output(&mut c, 0, reserved);
            c.input_with_timestamps(10, 0, &initial, stamps(111)).unwrap();
            c
        };
        let (start, count, eof) = (Seq(seq.wrapping_add(1)), capacity.min(10), fin && capacity > 10);
        assert_eq!((c.receive.next(), c.receive_used, c.received_total, c.rx_timestamps.at(0), c.receive.readable()),
            (start, count, 0, stamps(111), 0));
        assert!(c.rx_timestamps.resize(0, usize::MAX) == Err(Error::WouldBlock)
            && c.peek_rx_timestamps(1) == Err(Error::InvalidArgument)
            && !c.receive.eof() && !c.receive.take_push() && c.rcv_up.is_none()
            && c.receive.sack_blocks(4) == [None; 4] && !c.events_pending()
            && c.read(&mut [0; 16]) == Err(Error::WouldBlock));
        let retry = Segment { payload: b"XXXXXXXXXX", ..initial };
        c.input_with_timestamps(11, 0, &retry, stamps(222)).unwrap();
        assert!(c.state() == State::SynReceived && c.receive.next() == start && c.transmit(12, &mut []) == Err(Error::OutputTooSmall));
        let reply_raw = output(&mut c, 12, reserved);
        let reply = wire::parse(ip(tuple()), &reply_raw).unwrap();
        assert_eq!((reply.header.acknowledgment, reply.header.window as usize, c.advertised_edge, c.receive_window() as usize),
            (start.0, capacity, start.wrapping_add(capacity as u32), capacity));
        let crossing = !passive && retx;
        let final_ack = Segment {
            header: Header { sequence: if crossing { seq } else { start.0 }, acknowledgment: 101, flags: ACK | if crossing { SYN } else { 0 }, urgent_pointer: 0, ..initial.header },
            payload: if retx { b"XXXXXXXXXXkl" } else { b"" },
            ..initial
        };
        let storage = c.rx_timestamps.storage_bytes();
        c.input_with_timestamps(20, 0, &final_ack, stamps(333)).unwrap();
        let expected = if retx && capacity > 10 && !fin { 12 } else { count };
        assert!(c.rx_timestamps.storage_bytes() == storage && c.handshake_complete() && c.deferred_syn.is_none());
        assert_eq!((c.receive_used, c.received_total, c.receive.next(), c.receive.eof(), c.rx_timestamps.at(0), c.last_data_received),
            (expected, expected as u64, start.wrapping_add(expected as u32 + u32::from(eof)), eof, stamps(111), if expected > count { 20 } else { 10 }));
        if expected > count { assert_eq!(c.rx_timestamps.at(10), stamps(333)); }
        let ev = c.take_events();
        assert!(ev.connected && ev.readable && ev.pushed == (capacity >= 10) && ev.urgent == Some(10) && ev.half_closed == eof);
        c.input_with_timestamps(21, 0, &final_ack, stamps(444)).unwrap();
        assert_eq!((c.receive_used, c.received_total), (expected, expected as u64));
        let mut out = [0; 16];
        assert_eq!(c.read(&mut out), Ok(expected));
        assert_eq!(&out[..count], &initial.payload[..count]);
        if expected > count { assert_eq!(&out[count..expected], b"kl"); }
        assert_eq!(c.read(&mut out), if eof { Ok(0) } else { Err(Error::WouldBlock) });
    }
}

#[test]
fn ordinary_syn_invalid_completion_terminal_and_zero_window_never_publish() {
    for finish in 0..4 {
        let initial = syn(0, true);
        let mut meta = RxTimestamps::default();
        meta.resize(2, usize::MAX).unwrap();
        let mut c = Connection::passive_with_receive(tuple(), config(16, 8), 100, 0, &initial, false, meta, stamps(111)).unwrap();
        packet(&mut c, 1);
        for ack in [100, 102] {
            inject(&mut c, 2, Seq(1), Seq(ack), ACK, 64, b"XXXXXXXXXX");
            assert!(!c.handshake_complete() && c.receive.next() == Seq(1) && c.receive.readable() == 0 && c.receive_used == 10 && !c.receive.eof() && c.rcv_up.is_none() && !c.events_pending());
        }
        match finish {
            0 => inject(&mut c, 3, Seq(1), Seq(0), RST, 64, b""),
            1 => c.abort(),
            2 => c.timeout(c.user_deadline().unwrap()).unwrap(),
            _ => {
                inject(&mut c, 3, Seq(11), Seq(0), RST, 64, b"");
                assert!(c.state() == State::SynReceived && c.receive.next() == Seq(1));
                inject(&mut c, 4, Seq(1), Seq(101), ACK, 64, b"");
                let mut out = [0; 10];
                assert!(c.read(&mut out) == Ok(10) && &out == initial.payload);
                continue;
            }
        }
        assert!(c.state() == State::Closed && c.deferred_syn.is_none() && c.receive_used == 0
            && c.rx_timestamps.status().retained_ranges == 0 && !c.receive.has_data() && !c.receive.eof()
            && c.terminal_readable_bytes() == 0 && c.read_terminal(&mut [0; 16]) == Ok(0));
        let ev = c.take_events();
        assert!(!ev.readable && !ev.pushed && !ev.half_closed && ev.urgent.is_none());
    }

    // Zero initial receive window stages neither text nor FIN.
    let mut c = Connection::active(tuple(), config(16, 8), 100, 0).unwrap();
    c.syn_window = 0;
    packet(&mut c, 0);
    c.input(1, &syn(u32::MAX, true)).unwrap();
    let reply_raw = packet(&mut c, 2);
    let reply = wire::parse(ip(tuple()), &reply_raw).unwrap();
    assert_eq!((c.receive.next(), c.receive_used, reply.header.acknowledgment, reply.header.window), (Seq(0), 0, 0, 0));
    inject(&mut c, 3, Seq(0), Seq(101), ACK, 64, b"ignored");
    assert!(c.handshake_complete() && c.receive.readable() == 0 && !c.receive.eof() && c.read(&mut [0; 16]) == Err(Error::WouldBlock));
}
