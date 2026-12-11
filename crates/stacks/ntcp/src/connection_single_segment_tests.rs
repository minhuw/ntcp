use super::*;
use alloc::vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

const PEER_ISS: u32 = 900_000;

fn tuple() -> Tuple {
    Tuple {
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40001),
        remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80),
    }
}

fn local_ip() -> IpMetadata {
    IpMetadata {
        source: tuple().local.ip(),
        destination: tuple().remote.ip(),
    }
}

fn established(config: &ConnectionConfig) -> Connection {
    let mut c = Connection::active(tuple(), config.clone(), 50_000, 1_000).unwrap();
    let mut out = [0u8; 256];
    let n = c.transmit(1_000, &mut out).unwrap().unwrap();
    let syn = wire::parse(local_ip(), &out[..n]).unwrap();
    let options = wire::Options {
        mss: Some(1460),
        window_scale: Some(7),
        timestamps: config
            .timestamps
            .then(|| (70_000, syn.options.timestamps.unwrap().0)),
        sack_permitted: config.sack,
        ..wire::Options::default()
    };
    let syn_ack = Segment {
        header: Header {
            source_port: 80,
            destination_port: 40001,
            sequence: PEER_ISS,
            acknowledgment: 50_001,
            flags: SYN | ACK | if config.ecn { ECE } else { 0 },
            window: 65_535,
            urgent_pointer: 0,
        },
        options,
        raw_options: &[],
        payload: &[],
    };
    c.input_with_traffic_class(2_000, 0, &syn_ack).unwrap();
    let _ = c.transmit(2_000, &mut out).unwrap();
    let _ = c.take_events();
    c
}

#[test]
fn single_segment_plan_handles_short_replies_and_edge_fits() {
    for timestamps in [true, false] {
        let config = ConnectionConfig {
            timestamps,
            ..test_support::upstream_config()
        };
        let mut c = established(&config);
        let payload_mss = c.mss.min(
            c.configured_path_payload_limit()
                .saturating_sub(20 + if timestamps { 12 } else { 0 }),
        );
        let mut out = [0u8; 2048];
        for len in [70, payload_mss, 100] {
            c.write_with_push(&vec![0x5a; len], true).unwrap();
            assert!(c.single_segment_plan(3_000).is_some());
            let mut record = None;
            let n = c.transmit_offered(3_000, &mut out, &mut record).unwrap().unwrap();
            let seg = wire::parse(local_ip(), &out[..n]).unwrap();
            assert_eq!(seg.payload.len(), len);
            assert_ne!(seg.header.flags & PSH, 0);
            c.submit_immediate_stream(3_000, record.unwrap());
            let ack = Segment {
                header: Header {
                    source_port: 80,
                    destination_port: 40001,
                    sequence: PEER_ISS.wrapping_add(1),
                    acknowledgment: c.snd_nxt.0,
                    flags: ACK,
                    window: 65_535,
                    urgent_pointer: 0,
                },
                options: wire::Options {
                    timestamps: timestamps
                        .then(|| (70_100, seg.options.timestamps.unwrap().0)),
                    ..wire::Options::default()
                },
                raw_options: &[],
                payload: &[],
            };
            c.input_with_traffic_class(3_000, 0, &ack).unwrap();
        }
    }
}

#[test]
fn pushed_tail_collapses_interior_mark_only_after_encoding() {
    let mut c = established(&test_support::upstream_config());
    c.write_with_push(b"abc", true).unwrap();
    c.write_with_push(b"def", false).unwrap();
    assert!(c.single_segment_plan(3_000).is_some());

    let mut record = None;
    assert_eq!(
        c.transmit_offered(3_000, &mut [], &mut record),
        Err(Error::OutputTooSmall)
    );
    assert!(record.is_none());
    assert!(c.send.pushed(0, 3));
    assert!(!c.send.pushed(3, 3));

    let mut out = [0; 128];
    let n = c.transmit_offered(3_000, &mut out, &mut record).unwrap().unwrap();
    let segment = wire::parse(local_ip(), &out[..n]).unwrap();
    assert_eq!(segment.payload, b"abcdef");
    assert_ne!(segment.header.flags & PSH, 0);
    assert!(!c.send.pushed(0, 3));
    assert!(c.send.pushed(5, 1));
    c.finish_offered_record(record.unwrap());
    test_support::commit_reserved(&mut c, 3_000);
}

#[test]
fn single_segment_plan_declines_fallback_conditions() {
    let cfg = test_support::upstream_config();
    type Setup = fn(&mut Connection);
    let cases: [(&str, Setup); 9] = [
        ("> MSS", |c| { c.write_with_push(&vec![1; 2 * c.mss + 3], true).unwrap(); }),
        ("CORK", |c| { c.set_cork(true); c.write_with_push(b"x", true).unwrap(); }),
        ("MSG_MORE", |c| { c.write_with_options(b"x", true, false).unwrap(); }),
        ("no PUSH", |c| { c.write_with_push(b"x", false).unwrap(); }),
        ("urgent", |c| { c.write_urgent(b"x").unwrap(); }),
        ("ECN pause", |c| {
            c.ecn_pause = Some(4_000);
            c.rare_timers.set(true);
            c.write_with_push(b"x", true).unwrap();
        }),
        ("record end", |c| {
            c.write_with_options(b"x", false, true).unwrap();
            c.write_with_push(b"y", true).unwrap();
        }),
        ("timestamp credit", |c| {
            c.config.timestamp_bytes_per_tick = 50;
            c.write_with_push(&[1; 60], true).unwrap();
        }),
        ("path payload limit", |c| {
            let limit = (c.mss + 20 + 12 - 8) as u16;
            c.send_ip_payload_limit = limit;
            c.write_with_push(&vec![1; c.mss], true).unwrap();
        }),
    ];
    for (name, setup) in cases {
        let mut c = established(&cfg);
        setup(&mut c);
        assert!(c.single_segment_plan(3_100).is_none(), "{name}");
    }
    // FIN after shutdown bypasses the offered single-segment path in transmit_offered.
    let mut c = established(&cfg);
    c.write_with_push(b"x", true).unwrap();
    c.shutdown().unwrap();
    let mut out = [0u8; 256];
    let mut record = None;
    let n = c.transmit_offered(3_100, &mut out, &mut record).unwrap().unwrap();
    assert!(record.is_none());
    assert_ne!(wire::parse(local_ip(), &out[..n]).unwrap().header.flags & FIN, 0);
}

#[test]
fn spent_timestamp_tick_and_tx_timestamp_target_on_single_segment_plan() {
    let mut cfg = test_support::upstream_config();
    cfg.timestamp_bytes_per_tick = 64;
    cfg.nagle = false;
    let mut c = established(&cfg);
    let mut out = [0u8; 2048];
    c.write_with_push(&[1; 64], true).unwrap();
    let mut record = None;
    c.transmit_offered(3_000, &mut out, &mut record).unwrap().unwrap();
    c.submit_immediate_stream(3_000, record.take().unwrap());
    c.write_with_push(&[2; 10], true).unwrap();
    assert_eq!(
        c.transmit_offered(3_000, &mut out, &mut record),
        Err(Error::TimestampBudgetExceeded)
    );

    let mut ts_c = established(&test_support::upstream_config());
    ts_c.tx_timestamps.resize(4, usize::MAX).unwrap();
    let req = TxTimestampRequest {
        cookie: 7,
        scheduled: true,
        software_transmit: true,
        acknowledged: true,
        ..TxTimestampRequest::default()
    };
    ts_c.write_with_timestamp(&[3u8; 40], false, false, None, req).unwrap();
    assert!(ts_c.single_segment_plan(3_000).is_some());
    let mut rec = None;
    ts_c.transmit_offered(3_000, &mut out, &mut rec).unwrap().unwrap();
    ts_c.submit_immediate_stream(3_000, rec.unwrap());
    let ack = Segment {
        header: Header {
            source_port: 80,
            destination_port: 40001,
            sequence: PEER_ISS.wrapping_add(1),
            acknowledgment: ts_c.snd_nxt.0,
            flags: ACK,
            window: 512,
            urgent_pointer: 0,
        },
        options: wire::Options {
            timestamps: Some((70_002, 0)),
            ..wire::Options::default()
        },
        raw_options: &[],
        payload: &[],
    };
    ts_c.input(3_100, &ack).unwrap();
    let mut reports = 0;
    while ts_c.tx_timestamps.next().is_some() {
        reports += 1;
    }
    assert_eq!(reports, 2);
}
