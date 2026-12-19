use super::*;
use crate::connection::test_support::drain_wire;

fn out(a: &mut Connection, now: Instant, base: Seq) -> Vec<(u32, usize)> {
    drain_wire(a, now, 1500, 64).into_iter().filter(|&(_, l, _)| l != 0).map(|(s, l, _)| (Seq(s).distance_from(base), l)).collect()
}
fn ack(a: &mut Connection, now: Instant, to: Seq) { inject(a, now, a.receive.next(), to, ACK, (a.snd_wnd >> a.peer_scale) as u16, &[]); }
fn wr(a: &mut Connection, n: usize, b: u8) { a.write(&vec![b; n]).unwrap(); }

#[test]
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# A TCP implementation SHOULD implement the Nagle algorithm to coalesce
//# short segments (SHLD-7).
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.4
//= type=test
//# Since there can be problematic interactions between the Nagle
//# algorithm and delayed acknowledgments, some implementations use minor
//# variations of the Nagle algorithm, such as the one described in
//# Appendix A.3.
fn a_short_segment_waits_only_for_an_earlier_short_one() {
    for iss in [0, u32::MAX - 120] {
        let (mut a, _) = pair(config(4096, 100), iss); let (base, init) = (a.snd_nxt, a.snd_sml); assert!(a.config.nagle);
        wr(&mut a, 200, 1); assert_eq!((out(&mut a, 40, base), a.snd_sml), (vec![(0, 100), (100, 100)], init));
        wr(&mut a, 30, 2); assert_eq!((out(&mut a, 41, base), a.snd_sml), (vec![(200, 30)], base.wrapping_add(230)));
        ack(&mut a, 50, base.wrapping_add(230)); wr(&mut a, 250, 3);
        assert_eq!((out(&mut a, 51, base), a.snd_sml), (vec![(230, 100), (330, 100), (430, 50)], base.wrapping_add(480)));
        wr(&mut a, 30, 4); assert_eq!(out(&mut a, 52, base), []);
        ack(&mut a, 60, base.wrapping_add(430)); assert_eq!(out(&mut a, 60, base), []);
        ack(&mut a, 70, base.wrapping_add(480)); assert_eq!((out(&mut a, 70, base), a.snd_sml), (vec![(480, 30)], base.wrapping_add(510)));
    }
    let (mut a, _) = pair(config(4096, 100), 7); let base = a.snd_nxt;
    a.set_cork(true); wr(&mut a, 250, 1); assert_eq!(out(&mut a, 40, base), [(0, 100), (100, 100)]);
    a.set_cork(false); assert_eq!(out(&mut a, 41, base), [(200, 50)]);
    wr(&mut a, 30, 2); assert_eq!(out(&mut a, 42, base), []);
    a.set_nagle(false); assert_eq!((out(&mut a, 43, base), a.snd_sml), (vec![(250, 30)], base.wrapping_add(280)));
    a.set_nagle(true); wr(&mut a, 30, 3); assert_eq!(out(&mut a, 44, base), []);
    let (mut a, _) = pair(config(4096, 100), 7); let base = a.snd_nxt;
    a.write_with_options(&[1; 250], true, false).unwrap(); assert_eq!(out(&mut a, 40, base), [(0, 100), (100, 100)]);
    ack(&mut a, 50, base.wrapping_add(100)); assert!(a.flight() != 0 && out(&mut a, 50, base) == [(200, 50)]);
    let (mut a, _) = pair(config(4096, 100), u32::MAX - 60); let (base, sml) = (a.snd_nxt, a.snd_nxt.wrapping_add(250));
    wr(&mut a, 250, 1); assert_eq!((out(&mut a, 40, base).len(), a.snd_sml), (3, sml));
    ack(&mut a, 50, base.wrapping_add(30)); let rto = a.rto_deadline.unwrap(); a.timeout(rto).unwrap();
    assert_eq!((out(&mut a, rto, base), a.snd_sml), (vec![(30, 70)], sml));
    wr(&mut a, 30, 2); ack(&mut a, rto + 10, base.wrapping_add(200));
    assert!(out(&mut a, rto + 10, base).iter().all(|&(o, _)| o < 250) && a.snd_sml == sml);
    ack(&mut a, rto + 20, sml); assert_eq!(out(&mut a, rto + 20, base), [(250, 30)]);
}
