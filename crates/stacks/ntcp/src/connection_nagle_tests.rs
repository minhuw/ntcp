use super::*;
use crate::connection::test_support::drain_wire;

fn outputs(a: &mut Connection, now: Instant, base: Seq) -> Vec<(u32, usize)> {
    drain_wire(a, now, 1500, 64)
        .into_iter()
        .filter(|&(_, len, _)| len != 0)
        .map(|(seq, len, _)| (Seq(seq).distance_from(base), len))
        .collect()
}

fn ack(a: &mut Connection, now: Instant, through: Seq) {
    let wnd = (a.snd_wnd >> a.peer_scale) as u16;
    inject(a, now, a.receive.next(), through, ACK, wnd, &[]);
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# A TCP implementation SHOULD implement the Nagle algorithm to coalesce
//# short segments (SHLD-7).
fn a_short_segment_waits_only_for_an_earlier_short_one() {
    for iss in [0, u32::MAX - 120] {
        let (mut a, _) = pair(config(4096, 100), iss);
        let (base, initial) = (a.snd_nxt, a.snd_sml);
        assert!(a.config.nagle);
        a.write(&[1; 200]).unwrap();
        assert_eq!((outputs(&mut a, 40, base), a.snd_sml), (vec![(0, 100), (100, 100)], initial));
        a.write(&[2; 30]).unwrap();
        assert_eq!((outputs(&mut a, 41, base), a.snd_sml), (vec![(200, 30)], base.wrapping_add(230)));
        ack(&mut a, 50, base.wrapping_add(230));
        a.write(&[3; 250]).unwrap();
        assert_eq!((outputs(&mut a, 51, base), a.snd_sml), (vec![(230, 100), (330, 100), (430, 50)], base.wrapping_add(480)));
        a.write(&[4; 30]).unwrap();
        assert_eq!(outputs(&mut a, 52, base), []);
        ack(&mut a, 60, base.wrapping_add(430));
        assert_eq!(outputs(&mut a, 60, base), []);
        ack(&mut a, 70, base.wrapping_add(480));
        assert_eq!((outputs(&mut a, 70, base), a.snd_sml), (vec![(480, 30)], base.wrapping_add(510)));
    }
}

#[test]
fn cork_nodelay_more_tail_and_retransmission_snd_sml() {
    let (mut a, _) = pair(config(4096, 100), 7);
    let base = a.snd_nxt;
    a.set_cork(true);
    a.write(&[1; 250]).unwrap();
    assert_eq!(outputs(&mut a, 40, base), [(0, 100), (100, 100)]);
    a.set_cork(false);
    assert_eq!(outputs(&mut a, 41, base), [(200, 50)]);
    a.write(&[2; 30]).unwrap();
    assert_eq!(outputs(&mut a, 42, base), []);
    a.set_nagle(false);
    assert_eq!((outputs(&mut a, 43, base), a.snd_sml), (vec![(250, 30)], base.wrapping_add(280)));
    a.set_nagle(true);
    a.write(&[3; 30]).unwrap();
    assert_eq!(outputs(&mut a, 44, base), []);

    // MSG_MORE tail releases on ACK when no short segment is unacknowledged.
    let (mut a, _) = pair(config(4096, 100), 7);
    let base = a.snd_nxt;
    a.write_with_options(&[1; 250], true, false).unwrap();
    assert_eq!(outputs(&mut a, 40, base), [(0, 100), (100, 100)]);
    ack(&mut a, 50, base.wrapping_add(100));
    assert!(a.flight() != 0 && outputs(&mut a, 50, base) == [(200, 50)]);

    // Retransmissions and timeouts preserve snd_sml.
    let (mut a, _) = pair(config(4096, 100), u32::MAX - 60);
    let (base, sml) = (a.snd_nxt, a.snd_nxt.wrapping_add(250));
    a.write(&[1; 250]).unwrap();
    assert_eq!((outputs(&mut a, 40, base).len(), a.snd_sml), (3, sml));
    ack(&mut a, 50, base.wrapping_add(30));
    let rto = a.rto_deadline.unwrap();
    a.timeout(rto).unwrap();
    assert_eq!((outputs(&mut a, rto, base), a.snd_sml), (vec![(30, 70)], sml));
    a.write(&[2; 30]).unwrap();
    ack(&mut a, rto + 10, base.wrapping_add(200));
    assert!(outputs(&mut a, rto + 10, base).iter().all(|&(o, _)| o < 250) && a.snd_sml == sml);
    ack(&mut a, rto + 20, sml);
    assert_eq!(outputs(&mut a, rto + 20, base), [(250, 30)]);
}
