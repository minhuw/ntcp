// Twin connections, one planning offered stream segments with the
// single-segment planner and one forced through the general planner, see the
// same writes, ACKs, data and time: their packets and post-output state must
// be identical, both where the single-segment plan applies and where one of
// its conditions sends the segment to the general planner.

use super::*;
use alloc::{format, string::String, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};

const PEER_ISS: u32 = 900_000;

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn percent(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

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

// The two halves of the twin and the peer's view, which both share.
struct Twins {
    single: Connection,
    general: Connection,
    now: Instant,
    peer_ts: u32,
    // The latest TSval either sent, which the peer echoes.
    echo: u32,
    // Peer sequence space sent so far, past its ISN.
    peer_sent: u32,
    // Offered segments the single-segment planner planned.
    single_plans: usize,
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

impl Twins {
    fn new(config: &ConnectionConfig) -> Self {
        let single = established(config);
        let mut general = established(config);
        general.general_plan_only = true;
        let mut twins = Self {
            single,
            general,
            now: 3_000,
            peer_ts: 70_001,
            echo: 0,
            peer_sent: 1,
            single_plans: 0,
        };
        twins.compare("established");
        twins
    }

    fn both(&mut self, mut f: impl FnMut(&mut Connection)) {
        f(&mut self.single);
        f(&mut self.general);
    }

    fn write(&mut self, len: usize, push: bool) {
        let data: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
        let a = self.single.write_with_push(&data, push);
        let b = self.general.write_with_push(&data, push);
        assert_eq!(a, b, "write");
    }

    fn advance(&mut self, us: u64) {
        self.now += us;
    }

    // Whether the offered path reaches select_output with the
    // single-segment plan on the single-segment twin.
    fn plans_single_segment(&self) -> bool {
        let c = &self.single;
        c.selects_stream()
            && !c.pacing_enabled()
            && !c.local_refusals
            && self.now < c.sample_review
            && c.rack.valid()
            && !c.stream_queue_drained()
            && !(c.send.len() == 0 && c.flight() == 0)
            && c.local_resource.is_none_or(|r| r.retry_at.is_none())
            && !c.timestamp_ambiguous
            && c.single_segment_plan(self.now).is_some()
    }

    // Offers each twin one stream segment and submits what it selected, as
    // the Endpoint does (or, refused, keeps it reserved and accepts it):
    // the packet or error must be the same. Returns whether one was sent.
    fn offer(&mut self, refuse: bool) -> bool {
        let single = self.plans_single_segment();
        self.single_plans += usize::from(single);
        let now = self.now;
        let mut results = Vec::new();
        for c in [&mut self.single, &mut self.general] {
            let mut out = [0u8; 2048];
            let mut record = None;
            let result = c.transmit_offered(now, &mut out, &mut record);
            let mut packet = Vec::new();
            if let Ok(Some(n)) = result {
                if let Some(record) = record {
                    if refuse {
                        c.finish_offered_record(record);
                        test_support::commit_reserved(c, now);
                    } else {
                        c.submit_immediate_stream(now, record);
                    }
                } else if c.last_departure.is_some() {
                    test_support::commit_reserved(c, now);
                }
                packet.extend_from_slice(&out[..n]);
            }
            results.push((result, packet));
        }
        assert_eq!(results[0], results[1], "offered packet at {now}");
        let (result, packet) = results.swap_remove(0);
        self.learn_echo(&packet);
        assert!(!single || !packet.is_empty(), "a single-segment plan sends");
        self.compare("offer");
        matches!(result, Ok(Some(_)))
    }

    fn learn_echo(&mut self, packet: &[u8]) {
        if packet.is_empty() {
            return;
        }
        let segment = wire::parse(local_ip(), packet).unwrap();
        if let Some((value, _)) = segment.options.timestamps {
            self.echo = value;
        }
    }

    // Drains the general transmit path of both, packet by packet.
    fn drain(&mut self) {
        let now = self.now;
        for _ in 0..64 {
            let mut out_a = [0u8; 2048];
            let mut out_b = [0u8; 2048];
            let a = self.single.transmit(now, &mut out_a);
            let b = self.general.transmit(now, &mut out_b);
            assert_eq!(a, b, "transmit at {now}");
            let Ok(Some(n)) = a else {
                break;
            };
            assert_eq!(out_a[..n], out_b[..n], "transmitted packet at {now}");
            self.learn_echo(&out_a[..n]);
        }
        self.compare("drain");
    }

    fn timers(&mut self) {
        let now = self.now;
        if self.single.next_deadline().is_some_and(|d| d <= now) {
            let a = self.single.timeout(now);
            let b = self.general.timeout(now);
            assert_eq!(a, b, "timeout at {now}");
            self.compare("timeout");
        }
    }

    // The peer acknowledges `acked` bytes past SND.UNA with `window`
    // (scaled by 2^7), carrying `payload` bytes of its own, sent `gap`
    // bytes past its next sequence (out of order when nonzero).
    fn peer(&mut self, acked: u32, window: u16, payload: usize, gap: u32) {
        let ack = self.single.snd_una.wrapping_add(acked);
        let data = vec![0x5a; payload];
        let segment = Segment {
            header: Header {
                source_port: 80,
                destination_port: 40001,
                sequence: PEER_ISS.wrapping_add(self.peer_sent + gap),
                acknowledgment: ack.0,
                flags: ACK | if payload != 0 { PSH } else { 0 },
                window,
                urgent_pointer: 0,
            },
            options: wire::Options {
                timestamps: self.single.timestamps.then_some((self.peer_ts, self.echo)),
                ..wire::Options::default()
            },
            raw_options: &[],
            payload: &data,
        };
        if gap == 0 {
            self.peer_sent = self.peer_sent.wrapping_add(payload as u32);
        }
        self.peer_ts = self.peer_ts.wrapping_add(1);
        let now = self.now;
        let a = self.single.input(now, &segment);
        let b = self.general.input(now, &segment);
        assert_eq!(a, b, "input at {now}");
        let mut buf = vec![0u8; 1 << 16];
        let a = self.single.read(&mut buf);
        let b = self.general.read(&mut buf);
        assert_eq!(a, b, "read at {now}");
        self.compare("input");
    }

    // Every piece of sender state an output plans from or commits.
    fn compare(&mut self, step: &str) {
        let a = state(&mut self.single, self.now);
        let b = state(&mut self.general, self.now);
        for ((name, x), (_, y)) in a.iter().zip(&b) {
            assert_eq!(x, y, "{name} differs after {step} at {}", self.now);
        }
    }
}

fn state(c: &mut Connection, now: Instant) -> Vec<(&'static str, String)> {
    macro_rules! fields {
        ($($name:literal => $value:expr),* $(,)?) => {
            vec![$(($name, format!("{:?}", $value))),*]
        };
    }
    fields![
        "events" => c.take_events(),
        "state" => c.state,
        "snd_una" => c.snd_una,
        "snd_nxt" => c.snd_nxt,
        "snd_wnd" => c.snd_wnd,
        "snd_sml" => c.snd_sml,
        "send_base" => c.send_base,
        "send.len" => c.send.len(),
        "acknowledged" => c.acknowledged,
        "flight" => c.flight(),
        "data_flight" => c.data_flight(),
        "cwnd" => c.congestion.cwnd(),
        "ssthresh" => c.congestion.ssthresh(),
        "in_recovery" => c.congestion.in_recovery(),
        "rto_deadline" => c.rto_deadline,
        "loss_timer" => c.loss_timer,
        "tlp_deadline" => c.tlp_deadline,
        "tlp_pending" => c.tlp_pending,
        "tlp_end" => c.tlp_end,
        "tlp_flight" => c.tlp_flight,
        "persist_deadline" => c.persist_deadline,
        "ack_deadline" => c.ack_deadline,
        "ack_pending" => c.ack_pending,
        "last_ack_sent" => c.last_ack_sent,
        "unacked_segments" => c.unacked_segments,
        "sws_deadline" => c.sws_deadline,
        "cork_deadline" => c.cork_deadline,
        "next_deadline" => c.next_deadline(),
        "rack" => &c.rack,
        "reserved_ledger" => c.reserved_ledger,
        "sample" => c.sample,
        "sample_departure" => c.sample_departure,
        "last_sent" => c.last_sent,
        "last_departure" => c.last_departure,
        "timestamp_tick" => c.timestamp_tick,
        "timestamp_bytes" => c.timestamp_bytes,
        "last_timestamp_sent_at" => c.last_timestamp_sent_at,
        "iw_epoch" => c.iw_epoch,
        "iw_started" => c.iw_started,
        "ecn_cwr_pending" => c.ecn_cwr_pending,
        "last_output_ecn" => c.last_output_ecn,
        "retransmit_burst" => c.retransmit_burst,
        "advertised_snd_up" => c.advertised_snd_up,
        "last_output_range" => c.last_output_range,
        "repair_undo" => c.repair_undo.is_some(),
        "large_send_ring" => c.large_send_ring,
        "loss_events" => c.loss_events,
        "rtt" => (c.rtt.srtt(), c.rtt.rto()),
        "advertised_window" => c.advertised_window(false),
        "check_time" => c.check_time(now),
    ]
}

fn configs() -> Vec<ConnectionConfig> {
    let upstream = test_support::upstream_config();
    let plain = ConnectionConfig::default();
    let no_timestamps = ConnectionConfig {
        timestamps: false,
        ..test_support::upstream_config()
    };
    vec![upstream, plain, no_timestamps]
}

// A request-response exchange: each short reply is the single segment.
#[test]
fn short_replies_take_the_single_segment_plan() {
    for config in configs() {
        let mut t = Twins::new(&config);
        for _ in 0..8 {
            t.advance(40);
            t.peer(0, 512, 15, 0);
            t.advance(5);
            t.write(70, true);
            assert!(t.plans_single_segment());
            assert!(t.offer(false));
            t.advance(30);
            let flight = t.single.flight();
            t.peer(flight, 512, 0, 0);
            t.drain();
        }
        // A refused segment stays reserved and is accepted later.
        t.write(1, true);
        assert!(t.plans_single_segment());
        assert!(t.offer(true));
        assert_eq!(t.single_plans, 9);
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
    let n = c
        .transmit_offered(3_000, &mut out, &mut record)
        .unwrap()
        .unwrap();
    let segment = wire::parse(local_ip(), &out[..n]).unwrap();
    assert_eq!(segment.payload, b"abcdef");
    assert_ne!(segment.header.flags & PSH, 0);
    assert!(!c.send.pushed(0, 3));
    assert!(c.send.pushed(5, 1));
    c.finish_offered_record(record.unwrap());
    test_support::commit_reserved(&mut c, 3_000);
}

// Segments that only just fit: the whole MSS, the window's last byte, and a
// write behind segments still in flight.
#[test]
fn edge_fits_take_the_single_segment_plan() {
    for config in configs() {
        let mut t = Twins::new(&config);
        let mss = t.single.mss;
        t.write(mss, true);
        assert!(t.plans_single_segment());
        assert!(t.offer(false));
        t.write(100, true);
        assert!(t.plans_single_segment());
        assert!(t.offer(false));
        // A window ending exactly after the next write (in 128-byte units).
        let flight = t.single.flight();
        t.peer(flight, 2, 0, 0);
        t.write(256, true);
        assert!(t.plans_single_segment());
        assert!(t.offer(false));
        t.drain();
    }
}

// Each condition that leaves the segment to the general planner.
#[test]
fn every_fallback_condition_matches_the_general_plan() {
    type Setup = fn(&mut Twins);
    let cases: [(&str, Setup); 15] = [
        ("more than one segment", |t| {
            t.write(2 * t.single.mss + 3, true)
        }),
        ("beyond the congestion window", |t| {
            let cwnd = t.single.congestion.cwnd() as usize;
            t.write(cwnd, true);
            while t.single.flight() < t.single.congestion.cwnd() {
                assert!(t.offer(false));
            }
            t.write(10, true);
        }),
        ("beyond the path's payload", |t| {
            // A path whose IP payload budget leaves 8 bytes less than the
            // MSS once the TCP header and its options are in.
            let mss = t.single.mss;
            let options = if t.single.timestamps { 12 } else { 0 };
            let limit = (mss + 20 + options - 8) as u16;
            t.both(|c| c.config.send_ip_payload_limit = limit);
            t.write(mss, true);
        }),
        ("beyond the peer window", |t| {
            t.peer(0, 1, 0, 0);
            t.write(300, true);
        }),
        ("Nagle", |t| {
            t.both(|c| c.set_nagle(true));
            t.write(10, true);
            assert!(t.offer(false));
            t.write(10, true);
        }),
        ("CORK", |t| {
            t.both(|c| c.set_cork(true));
            t.write(10, true);
        }),
        ("MSG_MORE", |t| {
            let data = [7u8; 10];
            assert_eq!(
                t.single.write_with_options(&data, true, false),
                t.general.write_with_options(&data, true, false)
            );
        }),
        ("no PUSH", |t| t.write(10, false)),
        ("urgent", |t| {
            let data = [7u8; 10];
            assert_eq!(t.single.write_urgent(&data), t.general.write_urgent(&data));
        }),
        ("ECN pause", |t| {
            let until = t.now + 1_000;
            // As an ECE's backoff (process_ack) arms it.
            t.both(|c| {
                c.ecn_pause = Some(until);
                c.rare_timers.set(true);
            });
            t.write(10, true);
        }),
        ("idle restart", |t| {
            t.write(10, true);
            assert!(t.offer(false));
            t.peer(10, 512, 0, 0);
            t.advance(5_000_000);
            t.write(10, true);
        }),
        ("record end", |t| {
            let data = [7u8; 10];
            assert_eq!(
                t.single.write_with_options(&data, false, true),
                t.general.write_with_options(&data, false, true)
            );
            t.write(10, true);
        }),
        ("timestamp credit", |t| {
            t.both(|c| c.config.timestamp_bytes_per_tick = 50);
            t.write(60, true);
        }),
        ("FIN", |t| {
            t.write(10, true);
            t.both(|c| c.shutdown().unwrap());
        }),
        ("SACK blocks to send", |t| {
            t.peer(0, 512, 100, 1_000);
            assert!(t.single.receive.has_sack_blocks());
            t.write(10, true);
        }),
    ];
    for config in configs() {
        for (name, setup) in cases {
            if name == "timestamp credit" && !config.timestamps
                || name == "SACK blocks to send" && !config.sack
            {
                continue;
            }
            let mut t = Twins::new(&config);
            t.advance(100);
            setup(&mut t);
            assert!(!t.plans_single_segment(), "{name}");
            for _ in 0..4 {
                t.offer(false);
            }
            t.drain();
            t.advance(300_000);
            t.timers();
            t.drain();
        }
    }
}

// A spent timestamp tick fails the planned segment the same way.
#[test]
fn a_spent_timestamp_tick_fails_both_plans_alike() {
    let mut config = test_support::upstream_config();
    config.timestamp_bytes_per_tick = 64;
    config.nagle = false;
    let mut t = Twins::new(&config);
    t.write(64, true);
    assert!(t.plans_single_segment());
    assert!(t.offer(false));
    t.write(10, true);
    assert!(t.plans_single_segment());
    let mut out = [0u8; 2048];
    let mut record = None;
    let a = t.single.transmit_offered(t.now, &mut out, &mut record);
    let b = t.general.transmit_offered(t.now, &mut out, &mut record);
    assert_eq!(a, Err(Error::TimestampBudgetExceeded));
    assert_eq!(a, b);
    t.compare("spent tick");
    t.advance(1_000);
    assert!(t.offer(false));
}

// A TX timestamp request does not change the plan.
#[test]
fn a_tx_timestamp_target_keeps_the_single_segment_plan() {
    let mut t = Twins::new(&test_support::upstream_config());
    let request = TxTimestampRequest {
        cookie: 7,
        scheduled: true,
        software_transmit: true,
        acknowledged: true,
        ..TxTimestampRequest::default()
    };
    t.both(|c| c.tx_timestamps.resize(4, usize::MAX).unwrap());
    let data = [3u8; 40];
    assert_eq!(
        t.single
            .write_with_timestamp(&data, false, false, None, request),
        t.general
            .write_with_timestamp(&data, false, false, None, request)
    );
    assert_eq!(t.single.send.len(), 40);
    assert!(t.plans_single_segment());
    assert!(t.offer(false));
    let flight = t.single.flight();
    t.peer(flight, 512, 0, 0);
    let mut reports = 0;
    loop {
        let a = t.single.tx_timestamps.next();
        assert_eq!(a, t.general.tx_timestamps.next());
        let Some(_) = a else { break };
        reports += 1;
    }
    assert_eq!(reports, 2, "scheduled and acknowledged");
}

// Random writes, offers, refusals, ACKs, peer data, holes, Nagle and CORK
// changes and time steps.
#[test]
fn random_exchanges_match_the_general_plan() {
    for (seed, config) in configs().into_iter().enumerate() {
        let mut rng = Lcg(0xC1C1_0000 + seed as u64);
        let mut t = Twins::new(&config);
        let mss = t.single.mss;
        for _ in 0..3_000 {
            match rng.below(100) {
                0..=9 => {
                    // A request acknowledging everything, and its reply.
                    let flight = t.single.flight();
                    t.peer(flight, 512, 15, 0);
                    t.write(1 + rng.below(200) as usize, true);
                    t.offer(false);
                }
                10..=24 => {
                    let len = match rng.below(10) {
                        0 => mss + rng.below(mss as u64) as usize,
                        1 => mss,
                        _ => 1 + rng.below(300) as usize,
                    };
                    t.write(len, !rng.percent(5));
                }
                25..=54 => {
                    t.offer(rng.percent(10));
                }
                55..=74 => {
                    let flight = t.single.flight();
                    let acked = if flight == 0 || rng.percent(15) {
                        0
                    } else {
                        1 + rng.below(u64::from(flight)) as u32
                    };
                    let window = if rng.percent(10) {
                        rng.below(8) as u16
                    } else {
                        512
                    };
                    let payload = if rng.percent(40) {
                        rng.below(200) as usize
                    } else {
                        0
                    };
                    let gap = if payload != 0 && rng.percent(5) {
                        1 + rng.below(500) as u32
                    } else {
                        0
                    };
                    t.peer(acked, window, payload, gap);
                }
                75..=79 => t.drain(),
                80..=83 => {
                    let on = rng.percent(50);
                    t.both(|c| c.set_nagle(on));
                    t.compare("nagle");
                }
                84..=85 => {
                    let on = rng.percent(30);
                    t.both(|c| c.set_cork(on));
                    t.compare("cork");
                }
                86..=97 => {
                    t.advance(rng.below(3_000));
                    t.timers();
                }
                _ => {
                    t.advance(100_000 + rng.below(2_000_000));
                    t.timers();
                }
            }
        }
        assert!(
            t.single_plans > 100,
            "{} single-segment plans",
            t.single_plans
        );
    }
}
