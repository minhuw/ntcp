use super::*;
use alloc::vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

const PEER_ISS: u32 = 900_000;

fn tuple() -> Tuple {
    Tuple { local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40001), remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80) }
}
fn local_ip() -> IpMetadata { IpMetadata { source: tuple().local.ip(), destination: tuple().remote.ip() } }
fn peer_seg(seq: u32, ack: u32, flags: u8, window: u16, options: wire::Options) -> Segment<'static> {
    Segment { header: Header { source_port: 80, destination_port: 40001, sequence: seq, acknowledgment: ack, flags, ae: false, window, urgent_pointer: 0 },
        options, raw_options: &[], payload: &[] }
}
fn established(config: &ConnectionConfig) -> Connection {
    let mut c = Connection::active(tuple(), config.clone(), 50_000, 1_000).unwrap();
    let mut out = [0u8; 256];
    let n = c.transmit(1_000, &mut out).unwrap().unwrap();
    let syn = wire::parse(local_ip(), &out[..n]).unwrap();
    let opts = wire::Options { mss: Some(1460), window_scale: Some(7),
        timestamps: config.timestamps.then(|| (70_000, syn.options.timestamps.unwrap().0)), sack_permitted: config.sack, ..Default::default() };
    c.input_with_traffic_class(2_000, 0, &peer_seg(PEER_ISS, 50_001, SYN | ACK | if config.ecn { ECE } else { 0 }, 65_535, opts)).unwrap();
    let _ = c.transmit(2_000, &mut out).unwrap(); let _ = c.take_events(); c
}

#[test]
fn single_segment_plan_edge_fits_pushed_tail_and_fallback_conditions() {
    let mut out = [0u8; 2048];
    for timestamps in [true, false] {
        let mut c = established(&ConnectionConfig { timestamps, ..test_support::upstream_config() });
        let payload_mss = c.mss.min(c.configured_path_payload_limit().saturating_sub(20 + if timestamps { 12 } else { 0 }));
        for len in [70, payload_mss, 100] {
            c.write_with_push(&vec![0x5a; len], true).unwrap();
            assert!(c.single_segment_plan(3_000).is_some());
            let mut record = None;
            let n = c.transmit_offered(3_000, &mut out, &mut record).unwrap().unwrap();
            let seg = wire::parse(local_ip(), &out[..n]).unwrap();
            assert!(seg.payload.len() == len && seg.header.flags & PSH != 0);
            c.submit_immediate_stream(3_000, record.unwrap());
            let opts = wire::Options { timestamps: timestamps.then(|| (70_100, seg.options.timestamps.unwrap().0)), ..Default::default() };
            c.input_with_traffic_class(3_000, 0, &peer_seg(PEER_ISS.wrapping_add(1), c.snd_nxt.0, ACK, 65_535, opts)).unwrap();
        }
    }
    // Pushed tail collapses interior mark only after encoding.
    let cfg = test_support::upstream_config();
    let mut c = established(&cfg);
    c.write_with_push(b"abc", true).unwrap(); c.write_with_push(b"def", false).unwrap();
    assert!(c.single_segment_plan(3_000).is_some());
    let mut record = None;
    assert_eq!(c.transmit_offered(3_000, &mut [], &mut record), Err(Error::OutputTooSmall));
    assert!(record.is_none() && c.send.pushed(0, 3) && !c.send.pushed(3, 3));
    let n = c.transmit_offered(3_000, &mut out[..128], &mut record).unwrap().unwrap();
    let seg = wire::parse(local_ip(), &out[..n]).unwrap();
    assert!(seg.payload == b"abcdef" && seg.header.flags & PSH != 0 && !c.send.pushed(0, 3) && c.send.pushed(5, 1));
    c.finish_offered_record(record.unwrap()); test_support::commit_reserved(&mut c, 3_000);

    // Fallback conditions decline single_segment_plan; FIN bypasses offered path.
    let cases: [(&str, fn(&mut Connection)); 9] = [
        ("> MSS", |c| { c.write_with_push(&vec![1; 2 * c.mss + 3], true).unwrap(); }),
        ("CORK", |c| { c.set_cork(true); c.write_with_push(b"x", true).unwrap(); }),
        ("MSG_MORE", |c| { c.write_with_options(b"x", true, false).unwrap(); }),
        ("no PUSH", |c| { c.write_with_push(b"x", false).unwrap(); }),
        ("urgent", |c| { c.write_urgent(b"x").unwrap(); }),
        ("ECN pause", |c| { c.ecn_pause = Some(4_000); c.rare_timers.set(true); c.write_with_push(b"x", true).unwrap(); }),
        ("record end", |c| { c.write_with_options(b"x", false, true).unwrap(); c.write_with_push(b"y", true).unwrap(); }),
        ("timestamp credit", |c| { c.config.timestamp_bytes_per_tick = 50; c.write_with_push(&[1; 60], true).unwrap(); }),
        ("path payload limit", |c| { c.send_ip_payload_limit = (c.mss + 20 + 12 - 8) as u16; c.write_with_push(&vec![1; c.mss], true).unwrap(); }),
    ];
    for (name, setup) in cases { let mut c = established(&cfg); setup(&mut c); assert!(c.single_segment_plan(3_100).is_none(), "{name}"); }
    let mut c = established(&cfg); c.write_with_push(b"x", true).unwrap(); c.shutdown().unwrap();
    let mut record = None; let n = c.transmit_offered(3_100, &mut out[..256], &mut record).unwrap().unwrap();
    assert!(record.is_none() && wire::parse(local_ip(), &out[..n]).unwrap().header.flags & FIN != 0);

    // Spent timestamp tick and TX timestamp target on single-segment plan.
    let mut c = established(&ConnectionConfig { timestamp_bytes_per_tick: 64, nagle: false, ..cfg.clone() });
    c.write_with_push(&[1; 64], true).unwrap(); let mut record = None;
    c.transmit_offered(3_000, &mut out, &mut record).unwrap().unwrap(); c.submit_immediate_stream(3_000, record.take().unwrap());
    c.write_with_push(&[2; 10], true).unwrap();
    assert_eq!(c.transmit_offered(3_000, &mut out, &mut record), Err(Error::TimestampBudgetExceeded));

    let mut ts_c = established(&cfg); ts_c.tx_timestamps.resize(4, usize::MAX).unwrap();
    let req = TxTimestampRequest { cookie: 7, scheduled: true, software_transmit: true, acknowledged: true, ..Default::default() };
    ts_c.write_with_timestamp(&[3u8; 40], false, false, None, req).unwrap();
    assert!(ts_c.single_segment_plan(3_000).is_some());
    let mut rec = None; ts_c.transmit_offered(3_000, &mut out, &mut rec).unwrap().unwrap();
    ts_c.submit_immediate_stream(3_000, rec.unwrap());
    let opts = wire::Options { timestamps: Some((70_002, 0)), ..Default::default() };
    ts_c.input(3_100, &peer_seg(PEER_ISS.wrapping_add(1), ts_c.snd_nxt.0, ACK, 512, opts)).unwrap();
    let mut reports = 0; while ts_c.tx_timestamps.next().is_some() { reports += 1; }
    assert_eq!(reports, 2);
}
