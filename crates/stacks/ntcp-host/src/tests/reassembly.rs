use super::common::{SECOND, ip_meta, seal_ipv4, unscoped};
use super::*;
use crate::icmp_error::{RateLimiter, ReassemblyError, build, originate};
use crate::reassembly::{Arrival, Discard, Input, Piece, Reassembly, ecn_result};

const V4_SRC: [u8; 4] = [192, 0, 2, 1];
const V4_DST: [u8; 4] = [192, 0, 2, 2];
fn v6_src() -> [u8; 16] { "2001:db8::1".parse::<core::net::Ipv6Addr>().unwrap().octets() }
fn v6_dst() -> [u8; 16] { "2001:db8::2".parse::<core::net::Ipv6Addr>().unwrap().octets() }
const LIM: ReassemblyLimits = ReassemblyLimits { assemblies: 4, fragments: 200, buffered_bytes: 8192, ipv4_datagram: 4096, ipv6_datagram: 4096, ipv4_timeout_seconds: 60 };

struct Fixture { paths: PathService, link: LinkId, l4: path::SourceId, l6: path::SourceId }
fn fixture() -> Fixture {
    let mut paths = PathService::new(ContextId::new(7), path::Limits { links: 2, sources: 4, source_owners: 4, routes: 1, paths: 1, clients: 1 }, [1; 16]).unwrap();
    let link = paths.register_link(InterfaceKey(1), 1500).unwrap();
    let (l4, l6) = (paths.register_source(unscoped(IpAddr::from(V4_DST)), link).unwrap(), paths.register_source(unscoped(IpAddr::from(v6_dst())), link).unwrap());
    Fixture { paths, link, l4, l6 }
}
impl Fixture { fn arr(&self, v6: bool) -> Arrival { Arrival { link: self.link, local: if v6 { self.l6 } else { self.l4 }, link_multicast: false } } }
fn engine() -> Reassembly { Reassembly::new(LIM, SECOND).unwrap() }
fn data(len: usize, seed: u8) -> Vec<u8> { (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect() }

#[derive(Clone, Copy)]
struct Frag<'a> { v6: bool, id: u32, proto: u8, off: u32, more: bool, ecn: u8, opts: &'a [u8], data: &'a [u8] }
fn frag<'a>(v6: bool, id: u32, off: u32, more: bool, data: &'a [u8]) -> Frag<'a> { Frag { v6, id, proto: 17, off, more, ecn: 0, opts: &[], data } }
impl Frag<'_> {
    fn encode(&self) -> Vec<u8> {
        if self.v6 {
            let mut b = vec![0; 48 + self.data.len()];
            (b[0], b[1], b[6], b[7], b[40]) = (0x62, 0x80 | (self.ecn << 4), 44, 64, self.proto);
            b[4..6].copy_from_slice(&((8 + self.data.len()) as u16).to_be_bytes());
            b[8..24].copy_from_slice(&v6_src()); b[24..40].copy_from_slice(&v6_dst());
            b[42..44].copy_from_slice(&(self.off as u16 | u16::from(self.more)).to_be_bytes());
            b[44..48].copy_from_slice(&self.id.to_be_bytes()); b[48..].copy_from_slice(self.data); b
        } else {
            let (h, blen) = (20 + self.opts.len(), (20 + self.opts.len() + self.data.len()) as u16);
            let mut b = vec![0; usize::from(blen)];
            (b[0], b[1], b[8], b[9]) = (0x40 | (h / 4) as u8, (10 << 2) | self.ecn, 64, self.proto);
            b[2..4].copy_from_slice(&blen.to_be_bytes()); b[4..6].copy_from_slice(&(self.id as u16).to_be_bytes());
            b[6..8].copy_from_slice(&(if self.more { 0x2000 } else { 0 } | (self.off / 8) as u16).to_be_bytes());
            b[12..16].copy_from_slice(&V4_SRC); b[16..20].copy_from_slice(&V4_DST);
            b[20..h].copy_from_slice(self.opts); seal_ipv4(&mut b); b[h..].copy_from_slice(self.data); b
        }
    }
}
#[derive(Debug, PartialEq)]
enum Out { Whole, Held, Duplicate, Complete(Vec<u8>), Discarded(Discard) }
fn feed_frame(r: &mut Reassembly, now: Instant, arr: Arrival, f: &[u8]) -> Out {
    let pc = if f[0] >> 4 == 6 { let Some(pc) = Piece::ipv6(f, &ntcp_ip6::parse_fragment(f).unwrap().chain) else { return Out::Whole }; pc }
        else { Piece::ipv4(&ntcp_ip::parse_fragment(f, true).unwrap()) };
    match r.input(now, arr, pc) {
        Input::Whole => Out::Whole, Input::Held => Out::Held, Input::Duplicate => Out::Duplicate,
        Input::Complete(d) => { assert!(d.arrival == arr && d.first_header[0] >> 4 == f[0] >> 4 && d.first_data > 0); Out::Complete(d.packet.to_vec()) }
        Input::Discarded(d) => Out::Discarded(d),
    }
}
fn feed(r: &mut Reassembly, f: &Fixture, now: Instant, fr: Frag) -> Out { feed_frame(r, now, f.arr(fr.v6), &fr.encode()) }
fn expire_all(r: &mut Reassembly, now: Instant) -> Vec<Vec<u8>> { let mut out = Vec::new(); r.expire(now, |_, _| true, |e| out.push(e.first_fragment.to_vec())); out }
fn check_ok(pkt: &[u8], v6: bool, d: &[u8], ecn: u8) {
    if v6 { let p = ntcp_ip6::parse(pkt).unwrap(); assert_eq!((p.payload, p.traffic_class & 3, p.protocol), (d, ecn, 17)); }
    else { let p = ntcp_ip::parse(pkt, true).unwrap(); assert_eq!((p.payload, p.traffic_class & 3, p.protocol), (d, ecn, 17)); }
}
fn rl(l: IcmpRateLimits) -> RateLimiter { RateLimiter::new(l, SECOND, [7; 16]) }
fn unlimited() -> IcmpRateLimits { IcmpRateLimits { ipv4_mask: 0, ipv6_mask: [0; 2], ..IcmpRateLimits::default() } }
fn err_for(l: &mut RateLimiter, now: Instant, e: ReassemblyError, arr: Arrival, inv: &[u8]) -> Option<Vec<u8>> {
    let (k, ex) = e.message(); build(originate(l, now, k, ex, arr, inv, |_| 128)?, inv)
}

//= https://www.rfc-editor.org/rfc/rfc791#section-3.1
//= type=test
//# The copied flag indicates that this option is copied into all fragments on
//# fragmentation.
//#
//#   0 = not copied
//#   1 = copied
//= https://www.rfc-editor.org/rfc/rfc791#section-3.2
//= type=test
//# The internet identification field (ID) is used together with the source
//# and destination address, and the protocol fields, to identify datagram
//# fragments for reassembly. The More Fragments flag bit (MF) is set if the
//# datagram is not the last fragment. The Fragment Offset field identifies
//# the fragment location, relative to the beginning of the original
//# unfragmented datagram. Fragments are counted in units of 8 octets.
//= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
//= type=test
//# If any of the fragments being reassembled overlap with any other
//# fragments being reassembled for the same packet, reassembly of that
//# packet must be abandoned and all the fragments that have been received
//# for that packet must be discarded, and no ICMP error messages should be
//# sent.
//= https://www.rfc-editor.org/rfc/rfc5722#section-4
//= type=test
//# When reassembling an IPv6 datagram, if one or more its constituent
//# fragments is determined to be an overlapping fragment, the entire
//# datagram (and any constituent fragments, including those not yet
//# received) MUST be silently discarded.
//= https://www.rfc-editor.org/rfc/rfc6946#section-4
//= type=test
//# A host that receives an IPv6 packet that includes a Fragment Header with
//# the "Fragment Offset" equal to 0 and the "M" flag equal to 0 MUST process
//# that packet in isolation from any other packets/fragments, even if such
//# packets/fragments contain the same set {IPv6 Source Address, IPv6
//# Destination Address, Fragment Identification}.
#[test]
fn limits_orders_validation_overlap_options_and_bounds() {
    let f = fixture();
    assert_eq!((ReassemblyLimits::default().datagram_capacity(false), LIM.datagram_capacity(false), LIM.datagram_capacity(true)), (None, Some(1620), Some(1640)));
    for bad in [
        ReassemblyLimits { ipv4_datagram: 575, ..LIM }, ReassemblyLimits { ipv6_datagram: 1499, ..LIM },
        ReassemblyLimits { ipv4_datagram: 65536, ..LIM }, ReassemblyLimits { ipv6_datagram: 65576, ..LIM },
        ReassemblyLimits { ipv4_timeout_seconds: 0, ..LIM }, ReassemblyLimits { fragments: 182, ..LIM },
        ReassemblyLimits { buffered_bytes: 1507 + 200 * DESCRIPTOR, ..LIM }, ReassemblyLimits { assemblies: usize::MAX, ..LIM },
    ] { assert!(matches!(Reassembly::new(bad, SECOND), Err(Error::Capacity))); }
    let min = ReassemblyLimits { fragments: 183, buffered_bytes: 1508 + 183 * DESCRIPTOR, ..LIM };
    for (v6, cap) in [(true, 1500), (false, 1484)] {
        let (mut r, d) = (Reassembly::new(min, SECOND).unwrap(), data(cap - if v6 { 40 } else { 20 }, 3));
        for at in (0..d.len() - 8).step_by(8) { assert_eq!(feed(&mut r, &f, 0, frag(v6, 9, at as u32, true, &d[at..at + 8])), Out::Held); }
        let at = (d.len() - 1) / 8 * 8;
        let Out::Complete(p) = feed(&mut r, &f, 0, frag(v6, 9, at as u32, false, &d[at..])) else { panic!() };
        check_ok(&p, v6, &d, 0);
    }
    let cfg = config(1);
    let (paths, mut hl) = managed_limits(&cfg, 1, 1, 1, 1, 0).unwrap();
    assert_eq!(Host::new(ContextId::new(3), paths, hl, cfg.connection.timebase, [1; 16]).unwrap().reassembly_capacity(false), None);
    hl.reassembly = ReassemblyLimits { assemblies: 8, fragments: 8192, buffered_bytes: (1 << 17) + 8192 * DESCRIPTOR, ipv4_datagram: 65535, ipv6_datagram: 65575, ipv4_timeout_seconds: 120 };
    let h1 = Host::new(ContextId::new(4), paths, hl, cfg.connection.timebase, [1; 16]).unwrap();
    assert_eq!((h1.reassembly_capacity(false), h1.reassembly_capacity(true)), (Some(ReassemblyCapacity { context: ContextId::new(4), emtu_r: 65535, mms_r: 65515 }), Some(ReassemblyCapacity { context: ContextId::new(4), emtu_r: 65575, mms_r: 65535 })));

    let (pay, d) = (data(1000, 3), data(64, 5));
    for v6 in [false, true] {
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let (mut r, pcs) = (engine(), [(0, 400), (400, 400), (800, 200)]);
            for (s, &i) in order.iter().enumerate() {
                let out = feed(&mut r, &f, s as u64, frag(v6, 9, pcs[i].0, i != 2, &pay[pcs[i].0 as usize..][..pcs[i].1]));
                if s < 2 { assert_eq!((out, feed(&mut r, &f, 0, frag(v6, 9, 0, false, &[1; 8]))), (Out::Held, Out::Whole)); }
                else { let Out::Complete(p) = out else { panic!() }; check_ok(&p, v6, &pay, 0); }
            }
        }
        let mut r = engine();
        for (fr, exp) in [(frag(v6, 1, 0, true, &data(13, 1)), Discard::Misaligned), (frag(v6, 1, 8, true, &[]), Discard::Empty), (frag(v6, 1, if v6 { 65528 } else { 65512 }, false, &[0; 16]), Discard::Oversize), (frag(v6, 1, 4000, false, &[0; 8]), Discard::Capacity)] {
            assert_eq!(feed(&mut r, &f, 0, fr), Out::Discarded(exp));
        }
        let mut bad_src = frag(v6, 1, 8, true, &[0; 8]).encode();
        if v6 { bad_src[8] = 0xff; } else { bad_src[12] = 224; seal_ipv4(&mut bad_src); }
        assert_eq!((feed_frame(&mut r, 0, f.arr(v6), &bad_src), r.assemblies(), r.buffered()), (Out::Discarded(Discard::Source), 0, 0));
        for (id, a, b) in [(2, frag(v6, 2, 32, false, &d[32..]), frag(v6, 2, 16, false, &d[16..32])), (3, frag(v6, 3, 16, false, &d[16..24]), frag(v6, 3, 24, true, &d[24..32])), (4, frag(v6, 4, 40, true, &d[40..48]), frag(v6, 4, 32, false, &d[32..40]))] {
            let _ = id; assert_eq!((feed(&mut r, &f, 0, a), feed(&mut r, &f, 0, b)), (Out::Held, Out::Discarded(Discard::Contradiction)));
        }
        let mut r = engine();
        assert_eq!((feed(&mut r, &f, 0, frag(v6, 6, 0, true, &d[..16])), feed(&mut r, &f, 50 * SECOND, frag(v6, 6, 0, true, &d[..16])), r.next_deadline(), feed(&mut r, &f, 60 * SECOND, frag(v6, 6, 16, false, &d[16..]))), (Out::Held, Out::Duplicate, Some(60 * SECOND), Out::Discarded(Discard::Late)));
    }
    let (mut r, mut ch) = (engine(), d.clone()); ch[20] ^= 1;
    assert_eq!((feed(&mut r, &f, 0, frag(false, 7, 0, true, &d[..32])), feed(&mut r, &f, 0, frag(false, 7, 16, true, &d[16..48]))), (Out::Held, Out::Held));
    let Out::Complete(p) = feed(&mut r, &f, 0, frag(false, 7, 40, false, &d[40..])) else { panic!() };
    check_ok(&p, false, &d, 0);
    assert_eq!((feed(&mut r, &f, 0, frag(false, 8, 0, true, &d[..32])), feed(&mut r, &f, 0, frag(false, 8, 16, true, &ch[16..32]))), (Out::Held, Out::Discarded(Discard::Conflict)));

    let mut r6 = Reassembly::new(ReassemblyLimits { assemblies: 1, ..LIM }, SECOND).unwrap();
    assert_eq!((feed(&mut r6, &f, 0, frag(true, 9, 0, true, &d[..32])), feed(&mut r6, &f, SECOND, frag(true, 9, 16, true, &d[16..48])), feed(&mut r6, &f, 2 * SECOND, frag(true, 10, 0, true, &d[..32])), feed(&mut r6, &f, 2 * SECOND, frag(true, 9, 8, true, &d[..13]))),
        (Out::Held, Out::Discarded(Discard::Overlap), Out::Discarded(Discard::Assemblies), Out::Discarded(Discard::Rejected)));
    assert!(expire_all(&mut r6, 60 * SECOND).is_empty() && r6.assemblies() == 0);

    let mut tcp = data(40, 7); tcp[12] = 10 << 4;
    assert!(matches!((feed(&mut r, &f, 0, Frag { proto: 6, ..frag(false, 11, 0, true, &tcp[..8]) }), feed(&mut r, &f, 0, Frag { proto: 6, ..frag(false, 11, 8, false, &tcp[8..]) })), (Out::Held, Out::Complete(_))));
    for (i, (pr, len, ok)) in [(6, 8, false), (6, 32, false), (6, 40, true), (17, 8, true), (58, 8, true)].into_iter().enumerate() {
        assert_eq!(feed(&mut r, &f, 0, Frag { proto: pr, ..frag(true, 100 + i as u32, 0, true, &tcp[..len]) }), if ok { Out::Held } else { Out::Discarded(Discard::IncompleteHeader) });
    }
    let (first, later, strict) = ([131, 7, 8, 198, 51, 100, 1, 7, 7, 8, 198, 51, 100, 9, 1, 0], [131, 7, 8, 198, 51, 100, 1, 0], [137, 7, 8, 198, 51, 100, 1, 0]);
    let (mut r, z) = (engine(), Frag { opts: &first, ..frag(false, 13, 0, true, &d[..16]) });
    assert_eq!(feed(&mut r, &f, 0, z), Out::Held);
    let Out::Complete(p) = feed(&mut r, &f, 0, Frag { opts: &later, ..frag(false, 13, 16, false, &d[16..32]) }) else { panic!() };
    assert_eq!((&p[20..36], &p[36..]), (&first[..], &d[..32]));
    for bad in [&[][..], &strict[..]] { assert_eq!((feed(&mut r, &f, 0, z), feed(&mut r, &f, 0, Frag { opts: bad, ..frag(false, 13, 16, false, &d[16..32]) })), (Out::Held, Out::Discarded(Discard::Options))); }
}

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# Reassembly of a fragmented packet MUST NOT lose indications of
//# congestion.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# In other words, if any fragment of an IP packet to be
//# reassembled has the CE codepoint set, then one of two actions MUST be
//# taken:

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# However, this
//# MUST NOT occur if any of the other fragments contributing to
//# this reassembly carries the Not-ECT codepoint.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# If both actions are applicable, either MAY be chosen.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# Reassembly of
//# a fragmented packet MUST NOT change the ECN codepoint when all of the
//# fragments carry the same codepoint.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//= reason=The Host reassembly engine records the ECN codepoint of every validated fragment of a datagram, including exact duplicates (evaluated before duplicate elimination) and fragments refused for space, and at completion applies one published table: identical codepoints are kept unchanged; CE with any Not-ECT fragment drops the datagram instead of reassembling it; CE with ECT(0)/ECT(1) fragments only yields CE; ECT(0) with ECT(1) yields ECT(0); ECT with Not-ECT yields Not-ECT. Other drops are the engine's validation and resource discards. Host::receive routes every received fragment through this engine before demultiplexing.
//# * The packet is dropped, instead of being reassembled, for any other reason.

//= https://www.rfc-editor.org/rfc/rfc3168#section-5.3
//= type=test
//# * Set the CE codepoint on the reassembled packet.
#[test]
fn every_ecn_combination_follows_the_published_table() {
    let table: &[(&[u8], Option<u8>)] = &[(&[0], Some(0)), (&[1], Some(1)), (&[2], Some(2)), (&[3], Some(3)), (&[3, 1], Some(3)), (&[3, 2], Some(3)), (&[3, 1, 2], Some(3)), (&[3, 0], None), (&[3, 0, 2], None), (&[1, 2], Some(2)), (&[1, 0], Some(0)), (&[2, 0], Some(0)), (&[1, 2, 0], Some(0))];
    let f = fixture();
    for v6 in [false, true] {
        for &(cps, exp) in table {
            assert_eq!(ecn_result(cps.iter().fold(0, |s, c| s | 1 << c)), exp);
            let (d, mut r) = (data(8 * (cps.len() + 1), 9), engine());
            for (i, &ecn) in cps.iter().enumerate() { assert_eq!(feed(&mut r, &f, 0, Frag { ecn, ..frag(v6, 15, 8 * i as u32, true, &d[8 * i..8 * i + 8]) }), Out::Held); }
            match (exp, feed(&mut r, &f, 0, Frag { ecn: cps[0], ..frag(v6, 15, 8 * cps.len() as u32, false, &d[8 * cps.len()..]) })) {
                (Some(e), Out::Complete(p)) => check_ok(&p, v6, &d, e), (None, Out::Discarded(Discard::Ecn)) => {} other => panic!("{other:?}"),
            }
        }
        let d = data(16, 10);
        for base in [2, 0] {
            let (mut r, z) = (engine(), Frag { ecn: base, ..frag(v6, 16, 0, true, &d[..8]) });
            assert_eq!((feed(&mut r, &f, 0, z), feed(&mut r, &f, 0, Frag { ecn: 3, ..z })), (Out::Held, Out::Duplicate));
            match (base, feed(&mut r, &f, 0, Frag { ecn: base, ..frag(v6, 16, 8, false, &d[8..]) })) {
                (2, Out::Complete(p)) => check_ok(&p, v6, &d, 3), (0, Out::Discarded(Discard::Ecn)) => {} other => panic!("{other:?}"),
            }
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc8200#section-4.5
//= type=test
//# If insufficient fragments are received to complete reassembly of a
//# packet within 60 seconds of the reception of the first-arriving fragment
//# of that packet, reassembly of that packet must be abandoned and all the
//# fragments that have been received for that packet must be discarded. If
//# the first fragment (i.e., the one with a Fragment Offset of zero) has
//# been received, an ICMP Time Exceeded -- Fragment Reassembly Time
//# Exceeded message should be sent to the source of that fragment.
//= https://www.rfc-editor.org/rfc/rfc4443#section-2.4
//= type=test
//# (f) Finally, in order to limit the bandwidth and forwarding costs
//# incurred by originating ICMPv6 error messages, an IPv6 node MUST limit
//# the rate of ICMPv6 error messages it originates.
#[test]
fn expiry_retirement_scoped_keys_bounds_and_rate_limiting() {
    let (mut f, d) = (fixture(), data(1600, 15));
    let mut r = Reassembly::new(ReassemblyLimits { ipv4_timeout_seconds: 30, ..LIM }, SECOND).unwrap();
    for v6 in [false, true] { assert_eq!(feed(&mut r, &f, SECOND, frag(v6, 21, 0, true, &d[..8])), Out::Held); }
    assert_eq!((expire_all(&mut r, 31 * SECOND).len(), r.next_deadline(), expire_all(&mut r, 61 * SECOND).len()), (1, Some(61 * SECOND), 1));
    let mut r = engine();
    for v6 in [false, true] { feed(&mut r, &f, 0, frag(v6, 21, 0, true, &d[..16])); }
    let (mut rep, ret, other) = (0, f.l4, f.paths.register_link(InterfaceKey(2), 1500).unwrap());
    r.expire(0, |_, l| l != ret, |_| rep += 1);
    assert_eq!((rep, r.assemblies(), r.counters().retired), (0, 1, 1));
    let (mut f1, mut f2) = (frag(true, 22, 0, true, &d[..8]).encode(), frag(true, 22, 8, false, &d[8..16]).encode());
    for fr in [&mut f1, &mut f2] { (fr[8], fr[9]) = (0xfe, 0x80); }
    assert!(matches!((feed_frame(&mut r, 0, f.arr(true), &f1), feed_frame(&mut r, 0, Arrival { link: other, ..f.arr(true) }, &f2), feed_frame(&mut r, 0, f.arr(true), &f2)), (Out::Held, Out::Held, Out::Complete(_))));
    f.paths.remove_link(f.link).unwrap();
    r.expire(0, |lk, l| f.paths.owns_source(l, lk).unwrap_or(false), |_| rep += 1);
    assert_eq!((rep, r.assemblies()), (0, 0));

    let (f, mut r, room) = (fixture(), Reassembly::new(ReassemblyLimits { buffered_bytes: 1600 + 200 * DESCRIPTOR, ..LIM }, SECOND).unwrap(), 568 - 2 * DESCRIPTOR);
    for i in 1..=129u32 { assert_eq!(feed(&mut r, &f, 0, frag(false, 5, 8 * i, true, &d[..8])), Out::Held); }
    assert_eq!((feed(&mut r, &f, 0, frag(false, 2, 0, true, &d[..200])), feed(&mut r, &f, 0, frag(true, 6, 8, true, &d[..room]))), (Out::Held, Out::Discarded(Discard::Bytes)));
    assert!(matches!((feed(&mut r, &f, 0, frag(false, 2, 200, false, &d[200..400])), feed(&mut r, &f, 0, frag(true, 6, 8, true, &d[..room]))), (Out::Complete(_), Out::Held)));

    let mut lim = rl(unlimited());
    assert_eq!((ReassemblyError::for_discard(true, Discard::Misaligned, 40), ReassemblyError::for_discard(true, Discard::Oversize, 40), ReassemblyError::for_discard(true, Discard::IncompleteHeader, 40), ReassemblyError::for_discard(false, Discard::Misaligned, 40)),
        (Some(ReassemblyError::ParameterProblem { code: 0, pointer: 4 }), Some(ReassemblyError::ParameterProblem { code: 0, pointer: 42 }), Some(ReassemblyError::ParameterProblem { code: 3, pointer: 0 }), None));
    for v6 in [false, true] {
        let msg = err_for(&mut lim, 0, ReassemblyError::TimeExceeded, f.arr(v6), &frag(v6, 23, 0, true, &data(1400, 19)).encode()).unwrap();
        let m = if v6 { ip_meta(IpAddr::from(v6_dst()), IpAddr::from(v6_src())) } else { ip_meta(IpAddr::from(V4_DST), IpAddr::from(V4_SRC)) };
        assert_eq!((&msg[..2], msg.len(), if v6 { ntcp_icmp::icmpv6_checksum(m, &msg).unwrap() } else { ntcp_ip_common::checksum(&msg) }), (if v6 { &[3, 1][..] } else { &[11, 1][..] }, if v6 { 1240 } else { 556 }, 0));
    }
    let (mut lim, v4, v6, time) = (rl(IcmpRateLimits::default()), frag(false, 1, 0, true, &[0; 8]).encode(), frag(true, 1, 0, true, &[0; 8]).encode(), ReassemblyError::TimeExceeded);
    for (inv, is6) in [(&v4, false), (&v6, true)] { assert_eq!((0..20).filter(|_| err_for(&mut lim, 0, time, f.arr(is6), inv).is_some()).count(), 6); }
    assert!(err_for(&mut lim, SECOND - 1, time, f.arr(false), &v4).is_none() && err_for(&mut lim, SECOND, time, f.arr(false), &v4).is_some());
    let mut gl = rl(IcmpRateLimits::default());
    let burst = (0..200u32).filter(|&n| { let mut p = v4.clone(); p[12..16].copy_from_slice(&(0x0a00_0000 + n).to_be_bytes()); originate(&mut gl, 0, time.message().0, time.message().1, f.arr(false), &p, |_| 128).is_some() }).count();
    assert!((25..=120).contains(&burst) && gl.limited_global == 200 - burst as u64);
    let mut masked = rl(IcmpRateLimits { per_second: 0, ..IcmpRateLimits::default() });
    for (v6, k, ok) in [(false, (3, 3), false), (false, (11, 1), false), (false, (3, 4), true), (true, (1, 4), false), (true, (2, 0), true)] {
        assert_eq!(masked.allow(0, v6, k, IpAddr::from(V4_SRC), || 128), ok);
    }
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2
//= type=test
//# An ICMP error message MUST NOT be sent as the result of
//# receiving:
//#
//# *    an ICMP error message, or
//#
//# *    a datagram destined to an IP broadcast or IP multicast
//#      address, or
//#
//# *    a datagram sent as a link-layer broadcast, or
//#
//# *    a non-initial fragment, or
//#
//# *    a datagram whose source address does not define a single
//#      host -- e.g., a zero address, a loopback address, a
//#      broadcast address, a multicast address, or a Class E
//#      address.
//= https://www.rfc-editor.org/rfc/rfc792#section-1
//= type=test
//# To avoid the infinite regress of messages about messages etc., no ICMP
//# messages are sent about ICMP messages. Also ICMP messages are only sent
//# about errors in handling fragment zero of fragemented datagrams. (Fragment
//# zero has the fragment offeset equal zero).
//= https://www.rfc-editor.org/rfc/rfc4443#section-2.4
//= type=test
//# (e) An ICMPv6 error message MUST NOT be originated as a result of
//# receiving the following:
//#
//# (e.1) An ICMPv6 error message.
//#
//# (e.2) An ICMPv6 redirect message [IPv6-DISC].
//#
//# (e.3) A packet destined to an IPv6 multicast address. (There are two
//# exceptions to this rule: (1) the Packet Too Big Message (Section 3.2) to
//# allow Path MTU discovery to work for IPv6 multicast, and (2) the Parameter
//# Problem Message, Code 2 (Section 3.4) reporting an unrecognized IPv6 option
//# (see Section 4.2 of [IPv6]) that has the Option Type highest-order two bits
//# set to 10).
//#
//# (e.4) A packet sent as a link-layer multicast (the exceptions from e.3
//# apply to this case, too).
//#
//# (e.5) A packet sent as a link-layer broadcast (the exceptions from e.3
//# apply to this case, too).
//#
//# (e.6) A packet whose source address does not uniquely identify a single
//# node -- e.g., the IPv6 Unspecified Address, an IPv6 multicast address, or
//# an address known by the ICMP message originator to be an IPv6 anycast
//# address.
#[test]
fn error_suppression_is_family_specific() {
    let (f, mut lim, time, prob) = (fixture(), rl(unlimited()), ReassemblyError::TimeExceeded, ReassemblyError::ParameterProblem { code: 0, pointer: 4 });
    let send = |l: &mut RateLimiter, e, a, b: &[u8]| err_for(l, 0, e, a, b).is_some();
    let icmp = |kind, v6, off| Frag { proto: if v6 { 58 } else { 1 }, ..frag(v6, 1, off, true, &[kind, 0, 0, 0, 0, 0, 0, 0]) }.encode();
    let v4_0 = frag(false, 1, 0, true, &[0; 8]).encode();
    let (mut bc, mut mc, mut v6_mc) = (v4_0.clone(), v4_0.clone(), frag(true, 1, 8, true, &[0; 8]).encode());
    bc[16..20].copy_from_slice(&[255; 4]); mc[12] = 224; v6_mc[24] = 0xff;
    assert!(send(&mut lim, time, f.arr(false), &v4_0) && send(&mut lim, time, f.arr(false), &icmp(8, false, 0)));
    for (e, a, p) in [
        (time, f.arr(false), frag(false, 1, 8, true, &[0; 8]).encode()), (time, f.arr(false), icmp(3, false, 0)),
        (time, f.arr(false), icmp(11, false, 0)), (time, Arrival { link_multicast: true, ..f.arr(false) }, v4_0.clone()),
        (time, f.arr(false), bc), (time, f.arr(false), mc), (prob, f.arr(false), v4_0),
        (prob, f.arr(true), icmp(1, true, 0)), (prob, f.arr(true), icmp(137, true, 0)), (prob, f.arr(true), icmp(128, true, 8)),
        (prob, Arrival { link_multicast: true, ..f.arr(true) }, frag(true, 1, 8, true, &[0; 8]).encode()), (prob, f.arr(true), v6_mc),
    ] { assert!(!send(&mut lim, e, a, &p)); }
    assert!(send(&mut lim, prob, f.arr(true), &frag(true, 1, 8, true, &[0; 13]).encode()) && send(&mut lim, prob, f.arr(true), &icmp(128, true, 0)));
}
