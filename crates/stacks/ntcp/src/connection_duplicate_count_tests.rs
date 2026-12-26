//! How long the count of duplicate ACKs lasts, and what the first two let out. Where the peer didn't agree
//! on SACK, a loss is told by duplicate ACKs alone, and only an ACK that moves SND.UNA ends their count.
use super::*;

const WINDOW: u16 = 20_000;

/// Six segments of 1,000 octets in flight and nothing unsent, in the native stack's setup. Both sides
/// offer SACK as told, and data was acknowledged before, so NewReno's guard of the first flight is gone.
fn in_flight(ours: bool, peers: bool, iss: u32) -> (Connection, Seq) {
    in_flight_with(ours, peers, ours, true, iss)
}

fn in_flight_with(ours: bool, peers: bool, rack: bool, prr: bool, iss: u32) -> (Connection, Seq) {
    let cfg = ConnectionConfig {
        sack: ours,
        rack,
        tlp: rack,
        prr,
        ecn: true,
        initial_window: InitialWindow::Iw10,
        congestion_algorithm: CongestionAlgorithm::Cubic,
        nagle: false,
        delayed_ack_us: 0,
        ..config(65_536, 1000)
    };
    let (mut a, _) = pair_cfg(cfg.clone(), ConnectionConfig { sack: peers, rack: peers && rack, tlp: peers && rack, ..cfg }, iss, 10, 20);
    assert_eq!((a.sack_receive, a.sack_send), (ours, ours && peers));
    send_w(&mut a, 30, b"x");
    ack_nxt(&mut a, 40, WINDOW);
    send_n(&mut a, 50, 0x55, 6_000, 6);
    let una = a.snd_una;
    (a, una)
}

/// What `a` sends now is the first segment again, and it isn't the timer that says so.
#[track_caller]
fn sends_the_first_again(a: &mut Connection, now: Instant, una: Seq) {
    let again = tx(a, now);
    assert_eq!((again.seq(), again.len()), (una.0, 1_000));
    assert!(a.congestion.in_fast_recovery());
    let loss = &a.cold.loss_events;
    assert_eq!((loss.reno_recoveries, loss.timeouts), (1, 0));
}

/// ACKs of SND.UNA that are no duplicates: a larger window, data, both, a closed window that opens again.
fn between(a: &mut Connection, now: Instant, una: Seq, kind: u8) -> u16 {
    let next = a.receive.next();
    match kind {
        0 => ack_a(a, now, una, WINDOW + 100),
        1 => inject(a, now, next, una, ACK, WINDOW, b"reply"),
        2 => inject(a, now, next, una, ACK, WINDOW + 100, b"reply"),
        _ => {
            ack_a(a, now, una, 0);
            ack_a(a, now, una, WINDOW);
        }
    }
    if a.ack_pending { assert!(tx(a, now).p.is_empty()); }
    no_tx(a, now);
    if kind == 0 || kind == 2 { WINDOW + 100 } else { WINDOW }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-3.2
//= type=test
//= reason=Without SACK a window update or data at SND.UNA between duplicates neither counts nor clears; the third duplicate repairs SND.UNA without a timeout, wherever the others lie.
//# The fast
//# retransmit algorithm uses the arrival of 3 duplicate ACKs (as defined
//# in section 2, without any intervening ACKs which move SND.UNA) as an
//# indication that a segment has been lost.  After receiving 3 duplicate
//# ACKs, TCP performs a retransmission of what appears to be the missing
//# segment, without waiting for the retransmission timer to expire.
#[test]
fn without_sack_only_an_ack_that_moves_una_ends_the_count() {
    for iss in [100, u32::MAX - 3_000] {
        for ours in [true, false] {
            for kind in 0..4 {
                for before in 1..=2 {
                    let (mut a, una) = in_flight(ours, false, iss);
                    let mut window = WINDOW;
                    for count in 1..=3 {
                        no_tx(&mut a, 100 + 10 * count);
                        ack_a(&mut a, 101 + 10 * count, una, window);
                        if count == before { window = between(&mut a, 102 + 10 * count, una, kind); }
                    }
                    sends_the_first_again(&mut a, 140, una);
                    assert_eq!(a.duplicate_acks, 3, "{ours} {kind} {before}");
                }
            }
        }
    }
}

#[test]
fn an_ack_that_moves_una_starts_the_count_anew() {
    for ours in [true, false] {
        let (mut a, una) = in_flight(ours, false, 100);
        for now in [100, 110] { ack_a(&mut a, now, una, WINDOW); }
        between(&mut a, 115, una, 1);
        ack_off(&mut a, 120, una, 1_000, WINDOW);
        assert_eq!(a.duplicate_acks, 0);
        for (now, count) in [(130, 1), (140, 2), (150, 3)] {
            ack_off(&mut a, now, una, 1_000, WINDOW);
            assert_eq!((a.duplicate_acks, a.retx_pending), (count, count == 3));
        }
        sends_the_first_again(&mut a, 160, s_add(una, 1_000));
    }
}

/// An ACK from before SND.UNA, late or sent again, says nothing about the segments after it.
#[test]
fn without_sack_an_old_ack_leaves_the_count_alone() {
    let (mut a, una) = in_flight(true, false, 100);
    for now in [100, 110] { ack_a(&mut a, now, una, WINDOW); }
    ack_a(&mut a, 120, s_add(una, u32::MAX), WINDOW);
    assert_eq!((a.duplicate_acks, a.retx_pending), (2, false));
    ack_a(&mut a, 130, una, WINDOW);
    sends_the_first_again(&mut a, 140, una);
}

/// A segment that Limited Transmit has granted may still go after a window update, never beyond `cwnd` and
/// two segments. ECN-Echo takes the grant away, whether it lowers `cwnd` or has done so before, and
/// leaves the count.
#[test]
fn without_sack_a_grant_outlives_a_window_update_but_not_ecn_echo() {
    for (earlier, ece) in [(0, 0), (0, ECE), (ECE, ECE)] {
        let (mut a, una) = in_flight(false, false, 100);
        // The window is as full as `cwnd`, so the grant can't be used at once.
        send_n(&mut a, 60, 0x56, 4_000, 4);
        let (cwnd, full) = (a.congestion.cwnd(), (a.flight() >> a.peer_scale) as u16);
        assert_eq!(a.flight(), cwnd);
        a.write(&[0x57; 3_000]).unwrap();
        ack_f(&mut a, 100, una, ACK | earlier, full);
        assert_eq!(a.duplicate_acks, 0);
        ack_a(&mut a, 110, una, full);
        assert_eq!((a.duplicate_acks, a.limited_pending), (1, true));
        no_tx(&mut a, 110);

        ack_f(&mut a, 120, una, ACK | ece, WINDOW);
        assert_eq!((a.duplicate_acks, a.limited_pending), (1, ece == 0));
        // With ECN-Echo, PRR says what goes.
        if ece != 0 { continue; }
        assert_eq!(tx(&mut a, 120).seq(), s_u(una, 10_000));
        no_tx(&mut a, 120);
        ack_a(&mut a, 130, una, WINDOW);
        assert_eq!(tx(&mut a, 130).seq(), s_u(una, 11_000));
        no_tx(&mut a, 130);
        assert_eq!((a.congestion.cwnd(), a.flight(), a.limited_sent), (cwnd, cwnd + 2_000, 2_000));
    }
}

/// A window that closes ends PRR, but not the count: after ECN-Echo the third duplicate starts the recovery
/// with a count of three, wherever the window closed.
#[test]
fn without_sack_a_window_that_closes_after_ecn_echo_leaves_the_count_alone() {
    for before in 1..=2 {
        let (mut a, una) = in_flight(true, false, 100);
        ack_f(&mut a, 100, una, ACK | ECE, WINDOW + 100);
        assert!(a.prr.is_some() && a.duplicate_acks == 0);
        for count in 1..=3 {
            ack_a(&mut a, 100 + 10 * count, una, WINDOW + 100);
            if count == before {
                ack_a(&mut a, 105 + 10 * count, una, 0);
                assert!(a.prr.is_none());
                ack_a(&mut a, 106 + 10 * count, una, WINDOW + 100);
            }
            assert_eq!(u64::from(a.duplicate_acks), count, "{before}");
        }
        sends_the_first_again(&mut a, 140, una);
    }
}

/// The same in a recovery: the first two duplicates were used up, so those after the window has opened again
/// let nothing beyond `cwnd` out.
#[test]
fn without_sack_a_window_that_closes_in_a_recovery_leaves_the_count_alone() {
    let (mut a, una) = in_flight(false, false, 100);
    a.write(&[0x56; 9_000]).unwrap();
    drain_pkts(&mut a, 60);
    for now in [100, 110, 120] { ack_a(&mut a, now, una, WINDOW); }
    sends_the_first_again(&mut a, 120, una);
    ack_a(&mut a, 130, una, 0);
    ack_a(&mut a, 131, una, WINDOW);
    assert!(a.prr.is_none() && !a.congestion.in_recovery());
    drain_pkts(&mut a, 131);
    for now in [140, 150] {
        ack_a(&mut a, now, una, WINDOW);
        assert_eq!((a.duplicate_acks > 3, a.limited_pending), (true, false));
        no_tx(&mut a, now);
    }
}

//= https://www.rfc-editor.org/rfc/rfc3042#section-2
//= type=test
//= reason=We offer SACK and the peer doesn't agree: with a full window each of the first two duplicates lets one new segment out, with RACK and PRR on or off; cwnd stays, and a full peer window or an empty queue lets nothing out.
//# When a TCP sender has previously unsent data queued for transmission it SHOULD use the
//# Limited Transmit algorithm, which calls for a TCP sender to transmit new data upon the
//# arrival of the first two consecutive duplicate ACKs when the following conditions are
//# satisfied:
#[test]
fn an_offer_of_sack_that_the_peer_turns_down_leaves_limited_transmit() {
    for (rack, prr) in [(false, false), (true, false), (false, true), (true, true)] {
        // What the peer's window has room for beyond the flight, and what is unsent, in segments.
        for (room, unsent) in [(9, 3), (1, 3), (0, 3), (9, 1), (9, 0)] {
            let (mut a, una) = in_flight_with(true, false, rack, prr, 100);
            send_n(&mut a, 60, 0x56, 4_000, 4);
            let (cwnd, full) = (a.congestion.cwnd(), a.flight());
            assert_eq!(full, cwnd);
            let window = ((full + room * 1_000) >> a.peer_scale) as u16;
            // A window that closes and opens is set without a duplicate.
            ack_a(&mut a, 70, una, 0);
            ack_a(&mut a, 80, una, window);
            assert_eq!((a.duplicate_acks, a.snd_wnd), (0, u32::from(window) << a.peer_scale));
            if unsent != 0 { a.write(&vec![0x57; unsent as usize * 1_000]).unwrap(); }
            no_tx(&mut a, 80);
            for count in 1..=2 {
                let now = 100 + 10 * u64::from(count);
                ack_a(&mut a, now, una, window);
                if count <= room.min(unsent) { assert_eq!(tx(&mut a, now).seq(), s_u(una, full + (count - 1) * 1_000)); }
                no_tx(&mut a, now);
                let sent = 1_000 * count.min(room).min(unsent);
                assert_eq!((a.congestion.cwnd(), a.flight(), a.limited_sent), (cwnd, full + sent, sent), "{rack} {prr}");
            }
            ack_a(&mut a, 130, una, window);
            sends_the_first_again(&mut a, 130, una);
        }
    }
}

/// With room in `cwnd` a grant is for one segment all the same. The others are ordinary data and count for
/// ssthresh.
#[test]
fn a_grant_is_for_one_segment_even_with_room_in_cwnd() {
    for (ours, rack, prr) in [(false, false, false), (true, false, false), (true, true, false), (true, false, true), (true, true, true)] {
        let (mut a, una) = in_flight_with(ours, false, rack, prr, 100);
        ack_a(&mut a, 100, una, WINDOW);
        a.write(&[0x57; 3_000]).unwrap();
        assert_eq!(drain_pkts(&mut a, 100).len(), 3);
        assert_eq!((a.flight(), a.limited_sent, a.limited_pending), (9_000, 1_000, false), "{ours} {rack} {prr}");
        assert!(a.flight() < a.congestion.cwnd());
    }
}

//= https://www.rfc-editor.org/rfc/rfc5681#section-2
//= type=test
//= reason=With SACK agreed a duplicate counts for what is new in its SACK blocks, and for nothing without one; data or a window update at SND.UNA between them changes neither.
//# Alternatively, a TCP that utilizes selective acknowledgments
//# (SACKs) [RFC2018, RFC2883] can leverage the SACK information to
//# determine when an incoming ACK is a "duplicate" (e.g., if the ACK
//# contains previously unknown SACK information).
#[test]
fn with_sack_agreed_only_new_blocks_count() {
    for kind in 0..4 {
        let (mut a, una) = in_flight(true, true, 100);
        for now in [100, 110] {
            ack_a(&mut a, now, una, WINDOW);
            assert_eq!(a.duplicate_acks, 0);
        }
        let window = between(&mut a, 120, una, kind);
        for now in [130, 140, 150] {
            ack_a(&mut a, now, una, window);
            assert_eq!((a.duplicate_acks, a.retx_pending, a.congestion.in_recovery()), (0, false, false));
        }
        no_tx(&mut a, 160);

        let (mut a, una) = in_flight(true, true, 100);
        let next = a.receive.next();
        inject_sack(&mut a, 100, next, una, ACK, WINDOW, b"", &[(s_u(una, 5_000), s_u(una, 6_000))]);
        assert_eq!(a.duplicate_acks, 1);
        between(&mut a, 100, una, kind);
        assert_eq!(a.duplicate_acks, 1);
    }
}
