use super::*;
use crate::connection::test_support::commit_reserved;

fn output(c: &mut Connection, selected: u64, accepted: u64, reserved: bool) -> Vec<u8> {
    if !reserved { return packet(c, accepted); }
    let mut bytes = vec![0; 2048];
    let n = c.transmit_selected(selected, &mut bytes, true).unwrap().unwrap();
    commit_reserved(c, accepted);
    bytes.truncate(n);
    bytes
}

fn first_loss_output(c: &mut Connection, reserved: bool) -> (u64, Vec<u8>) {
    for _ in 0..3 {
        let now = c.loss_timer.unwrap().1;
        c.timeout(now).unwrap();
        let mut bytes = vec![0; 2048];
        if let Some(n) = c.transmit_selected(now, &mut bytes, reserved).unwrap() {
            if reserved { commit_reserved(c, now); }
            bytes.truncate(n);
            return (now, bytes);
        }
    }
    panic!("no output after three loss deadlines");
}

fn script_config() -> ConnectionConfig {
    ConnectionConfig {
        receive_capacity: 8 * 1024 * 1024, mss: 1460, delayed_ack_us: 0, peer_max_ack_delay_us: 200_000,
        initial_window: InitialWindow::Iw10, abort_with_ack: true, timestamps: true, rack: true,
        prr: true, prr_pacing: false, tlp: true, rto_min_us: 200_000, sack: true,
        coalesce_read_window_updates: true, recovery_algorithm: RecoveryAlgorithm::Reno,
        receive_ip_payload_limit: 65515, send_ip_payload_limit: 65515, ..Default::default()
    }
}

fn handshake_with_config(reserved: bool, timestamps: bool, delay: u64, rtt: u64, cfg: ConnectionConfig) -> (Connection, Connection) {
    let mut a = Connection::active(tuple(), ConnectionConfig { timestamps, mss: 1000, ..cfg.clone() }, 0, 0).unwrap();
    let syn = output(&mut a, 0, delay, reserved);
    let mut b = Connection::passive(reverse(tuple()), cfg, 0, delay, &wire::parse(ip(tuple()), &syn).unwrap()).unwrap();
    let sa = output(&mut b, delay, 2 * delay, reserved);
    a.input(2 * delay + rtt, &wire::parse(ip(b.tuple()), &sa).unwrap()).unwrap();
    let ack = output(&mut a, 2 * delay + rtt, 2 * delay + rtt, reserved);
    b.input(2 * delay + rtt, &wire::parse(ip(a.tuple()), &ack).unwrap()).unwrap();
    (a, b)
}

#[test]
fn fresh_handshake_local_rtt_and_nanosecond_precision() {
    for (timestamps, delay) in [(false, 0u64), (false, 2_000_000), (true, 0), (true, 2_000_000)] {
        let (a, b) = handshake_with_config(false, timestamps, delay, 100_000, script_config());
        let (x, y) = handshake_with_config(true, timestamps, delay, 100_000, script_config());
        for (s, r) in [(&a, &x), (&b, &y)] {
            assert!(s.state() == State::Established && r.state() == State::Established);
            assert_eq!((r.rtt.srtt(), r.rto()), (s.rtt.srtt(), s.rto()));
        }
        assert_eq!(y.rtt.srtt(), Some(100_000));
    }
    for reserved in [false, true] {
        let cfg = ConnectionConfig { timebase: CallerTimebase { units_per_second: 1_000_000_000, ..Default::default() }, ..script_config() };
        let (_, b) = handshake_with_config(reserved, true, 2_000_000_000, 100_000_123, cfg);
        assert_eq!((b.rtt.srtt(), b.rto()), (Some(100_000_123), 300_000_367));
    }
}

#[test]
fn script_fin_sack_and_shutdown_loss_timers() {
    for reserved in [false, true] {
        // User-timeout FIN retransmission schedule.
        let (_, mut b) = handshake_with_config(reserved, false, 0, 100_000, script_config());
        b.update_time(2_100_000).unwrap();
        b.set_user_timeout(3_000_000).unwrap();
        b.shutdown().unwrap();
        output(&mut b, 2_100_000, 2_100_000, reserved);
        let (at, bytes) = first_loss_output(&mut b, reserved);
        let fin = wire::parse(ip(b.tuple()), &bytes).unwrap();
        assert!(at == 2_400_000 && fin.header.flags & FIN == FIN && fin.payload.is_empty() && b.loss_timer == Some((LossTimer::Rto, 2_700_000)));
        assert_eq!((first_loss_output(&mut b, reserved).0, first_loss_output(&mut b, reserved).0), (2_700_000, 3_300_000));

        // Last-byte SACK TLP then head RTO.
        let d = ConnectionConfig::default();
        let cfg = ConnectionConfig { delayed_ack_us: d.delayed_ack_us, peer_max_ack_delay_us: d.peer_max_ack_delay_us, abort_with_ack: false, coalesce_read_window_updates: false, recovery_algorithm: RecoveryAlgorithm::NewReno, ..script_config() };
        let (_, mut b) = handshake_with_config(reserved, false, 0, 100_000, cfg);
        b.write(&[0; 4000]).unwrap();
        for _ in 0..4 { output(&mut b, 200_000, 200_000, reserved); }
        rack_sack(&mut b, 300_000, 0, &[(3999, 4000)]);
        let (at, bytes) = first_loss_output(&mut b, reserved);
        let tail = wire::parse(ip(b.tuple()), &bytes).unwrap();
        assert!(at == 402_000 && tail.header.sequence == 3001 && tail.payload.len() == 1000 && tail.header.flags & PSH != 0);
        let (at, bytes) = first_loss_output(&mut b, reserved);
        let head = wire::parse(ip(b.tuple()), &bytes).unwrap();
        assert!(at == 702_000 && head.header.sequence == 1 && head.payload.len() == 1000);

        // Shutdown with outstanding data probes FIN, not head.
        let (_, mut b) = handshake_with_config(reserved, false, 0, 10_000, script_config());
        b.write(&[0; 10_000]).unwrap();
        for _ in 0..10 { output(&mut b, 20_000, 20_000, reserved); }
        b.shutdown().unwrap();
        output(&mut b, 30_000, 30_000, reserved);
        let (at, bytes) = first_loss_output(&mut b, reserved);
        let fin = wire::parse(ip(b.tuple()), &bytes).unwrap();
        assert!(at == 52_000 && fin.header.sequence == 10_001 && fin.header.flags & FIN == FIN && fin.payload.is_empty());
    }
}

#[test]
fn reserved_control_echo_karn_syn_backoff_and_fin_rtt_eligibility() {
    for passive in [false, true] {
        for timestamps in [false, true] {
            for retry in [false, true] {
                for valid_echo in [false, true] {
                    let cfg = ConnectionConfig { timestamps, ..script_config() };
                    let mut c = Connection::active(tuple(), cfg.clone(), 0, 0).unwrap();
                    if passive {
                        let bytes = packet(&mut c, 0);
                        c = Connection::passive(reverse(tuple()), cfg, 0, 0, &wire::parse(ip(tuple()), &bytes).unwrap()).unwrap();
                    }
                    let selected = if retry {
                        output(&mut c, 0, 0, true);
                        c.timeout(1_000_000).unwrap();
                        assert!(c.sample.is_none());
                        1_000_000
                    } else { 0 };
                    output(&mut c, selected, 2_000_000, true);
                    assert!(!c.syn_delivered && c.rto() == if retry { 2_000_000 } else { 1_000_000 });
                    assert_eq!(c.rto_deadline, Some(if retry { 4_000_000 } else { 3_000_000 }));
                    let echo = if retry && !valid_echo { c.timestamp_value(0) } else { c.timestamp_value(selected).wrapping_add(u32::from(!valid_echo)) };
                    let next = c.receive.next();
                    timestamp_input(&mut c, 2_100_000, if passive { next } else { Seq(0) }, Seq(1), ACK | if passive { 0 } else { SYN }, timestamps.then_some((3000, echo)), b"");
                    if !passive && timestamps && !retry && !valid_echo {
                        assert!(c.state() == State::SynSent && !c.syn_delivered && c.rtt.srtt().is_none() && c.rto() == 1_000_000 && c.rto_deadline == Some(3_000_000));
                        continue;
                    }
                    let eligible = !retry && (!timestamps || valid_echo);
                    assert!(c.state() == State::Established && c.rtt.srtt() == eligible.then_some(100_000) && c.rtt.variance() == if eligible { 50_000 } else { 0 });
                    assert_eq!(c.rto(), if retry { 3_000_000 } else if eligible { 300_000 } else { 1_000_000 });
                }
            }
        }
    }

    // FIN eligibility, older sample preservation, options fragment deferral, and retry echo sampling.
    for timestamps in [false, true] {
        let (_, mut b) = handshake_with_config(true, timestamps, 0, 100_000, script_config());
        b.shutdown().unwrap();
        output(&mut b, 200_000, 2_000_000, true);
        let (mut exp, next, end, echo) = (b.rtt.clone(), b.receive.next(), b.snd_nxt, b.timestamp_value(200_000));
        exp.sample(100_000);
        timestamp_input(&mut b, 2_100_000, next, end, ACK, timestamps.then_some((3000, echo)), b"");
        assert_eq!((b.rtt.srtt(), b.rtt.variance(), b.rtt.rto()), (exp.srtt(), exp.variance(), exp.rto()));

        let (_, mut b) = handshake_with_config(true, timestamps, 0, 100_000, script_config());
        b.write(&[0; 1000]).unwrap();
        output(&mut b, 200_000, 200_000, false);
        let sample = (b.sample, b.sample_departure);
        assert_eq!(b.sample_departure, None);
        b.immediate_ack();
        output(&mut b, 205_000, 205_000, true);
        b.shutdown().unwrap();
        output(&mut b, 210_000, 250_000, true);
        assert_eq!((b.sample, b.sample_departure), sample);
        let (next, end, echo) = (b.receive.next(), b.snd_nxt, b.timestamp_value(200_000));
        timestamp_input(&mut b, 300_000, next, end, ACK, timestamps.then_some((400, echo)), b"");
        assert_eq!(b.rtt.srtt(), Some(100_000));
    }

    let (_, mut b) = handshake_with_config(true, true, 0, 100_000, script_config());
    b.config.tlp = false;
    b.shutdown().unwrap();
    b.transmit_selected(200_000, &mut [0; 2048], true).unwrap().unwrap();
    let (mut d, sample) = (b.last_departure.unwrap(), (b.sample, b.sample_departure));
    b.accept_reserved_output(250_000, &mut d, 0, 0, false).unwrap();
    assert_eq!((b.sample, b.sample_departure), sample);
    b.accept_reserved_output(300_000, &mut d, 0, 0, true).unwrap();
    assert_eq!(b.sample_departure, Some(300_000));
    b.timeout(600_000).unwrap();
    let rtt = (b.rtt.srtt(), b.rtt.variance());
    output(&mut b, 600_000, 2_000_000, true);
    assert!(b.sample.is_none());
    let (next, end, echo) = (b.receive.next(), b.snd_nxt, b.timestamp_value(200_000));
    timestamp_input(&mut b, 2_100_000, next, end, ACK, Some((3000, echo)), b"");
    assert_eq!((rtt, b.rtt.srtt(), b.rtt.variance()), ((Some(100_000), 50_000), Some(325_000), 487_500));
}
