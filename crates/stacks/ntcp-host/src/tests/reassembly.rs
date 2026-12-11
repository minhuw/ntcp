use super::common::{SECOND, ip_meta, seal_ipv4, unscoped};
use super::*;
use crate::icmp_error::{RateLimiter, ReassemblyError, build, originate};
use crate::reassembly::{Arrival, Discard, Input, Piece, Reassembly, ecn_result};

const V4_SRC: [u8; 4] = [192, 0, 2, 1];
const V4_DST: [u8; 4] = [192, 0, 2, 2];
fn v6_src() -> [u8; 16] { "2001:db8::1".parse::<core::net::Ipv6Addr>().unwrap().octets() }
fn v6_dst() -> [u8; 16] { "2001:db8::2".parse::<core::net::Ipv6Addr>().unwrap().octets() }

struct Fixture { paths: PathService, link: LinkId, local4: path::SourceId, local6: path::SourceId }
fn fixture() -> Fixture {
    let mut paths = PathService::new(ContextId::new(7), path::Limits { links: 2, sources: 4, source_owners: 4, routes: 1, paths: 1, clients: 1 }, [1; 16]).unwrap();
    let link = paths.register_link(InterfaceKey(1), 1500).unwrap();
    let local4 = paths.register_source(unscoped(IpAddr::from(V4_DST)), link).unwrap();
    let local6 = paths.register_source(unscoped(IpAddr::from(v6_dst())), link).unwrap();
    Fixture { paths, link, local4, local6 }
}
impl Fixture {
    fn arrival(&self, v6: bool) -> Arrival { Arrival { link: self.link, local: if v6 { self.local6 } else { self.local4 }, link_multicast: false } }
}

fn limits() -> ReassemblyLimits {
    ReassemblyLimits { assemblies: 4, fragments: 200, buffered_bytes: 8192, ipv4_datagram: 4096, ipv6_datagram: 4096, ipv4_timeout_seconds: 60 }
}
fn engine() -> Reassembly { Reassembly::new(limits(), SECOND).unwrap() }
fn data(len: usize, seed: u8) -> Vec<u8> { (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect() }

#[derive(Clone, Copy)]
struct Frag<'a> { v6: bool, id: u32, protocol: u8, offset: u32, more: bool, ecn: u8, options: &'a [u8], data: &'a [u8] }
fn frag<'a>(v6: bool, id: u32, offset: u32, more: bool, data: &'a [u8]) -> Frag<'a> {
    Frag { v6, id, protocol: 17, offset, more, ecn: 0, options: &[], data }
}
impl Frag<'_> {
    fn encode(&self) -> Vec<u8> {
        if self.v6 {
            let mut b = vec![0; 48 + self.data.len()];
            (b[0], b[1], b[6], b[7], b[40]) = (0x62, 0x80 | (self.ecn << 4), 44, 64, self.protocol);
            b[4..6].copy_from_slice(&((8 + self.data.len()) as u16).to_be_bytes());
            b[8..24].copy_from_slice(&v6_src());
            b[24..40].copy_from_slice(&v6_dst());
            b[42..44].copy_from_slice(&(self.offset as u16 | u16::from(self.more)).to_be_bytes());
            b[44..48].copy_from_slice(&self.id.to_be_bytes());
            b[48..].copy_from_slice(self.data);
            b
        } else {
            let h = 20 + self.options.len();
            let mut b = vec![0; h + self.data.len()];
            (b[0], b[1], b[8], b[9]) = (0x40 | (h / 4) as u8, (10 << 2) | self.ecn, 64, self.protocol);
            let blen = b.len() as u16;
            b[2..4].copy_from_slice(&blen.to_be_bytes());
            b[4..6].copy_from_slice(&(self.id as u16).to_be_bytes());
            b[6..8].copy_from_slice(&(if self.more { 0x2000 } else { 0 } | (self.offset / 8) as u16).to_be_bytes());
            b[12..16].copy_from_slice(&V4_SRC);
            b[16..20].copy_from_slice(&V4_DST);
            b[20..h].copy_from_slice(self.options);
            seal_ipv4(&mut b);
            b[h..].copy_from_slice(self.data);
            b
        }
    }
}

#[derive(Debug, PartialEq)]
enum Out { Whole, Held, Duplicate, Complete(Vec<u8>), Discarded(Discard) }
fn feed_frame(r: &mut Reassembly, now: Instant, arrival: Arrival, frame: &[u8]) -> Out {
    let piece = if frame[0] >> 4 == 6 {
        let p = ntcp_ip6::parse_fragment(frame).unwrap();
        let Some(piece) = Piece::ipv6(frame, &p.chain) else { return Out::Whole; };
        piece
    } else {
        Piece::ipv4(&ntcp_ip::parse_fragment(frame, true).unwrap())
    };
    match r.input(now, arrival, piece) {
        Input::Whole => Out::Whole,
        Input::Held => Out::Held,
        Input::Duplicate => Out::Duplicate,
        Input::Complete(d) => {
            assert!(d.arrival == arrival && d.first_header[0] >> 4 == frame[0] >> 4 && d.first_data > 0);
            Out::Complete(d.packet.to_vec())
        }
        Input::Discarded(d) => Out::Discarded(d),
    }
}
fn feed(r: &mut Reassembly, f: &Fixture, now: Instant, fr: Frag) -> Out { feed_frame(r, now, f.arrival(fr.v6), &fr.encode()) }
fn expire_all(r: &mut Reassembly, now: Instant) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    r.expire(now, |_, _| true, |e| { assert!(!e.arrival.link_multicast); out.push(e.first_fragment.to_vec()); });
    out
}
fn check_complete(pkt: &[u8], v6: bool, d: &[u8], ecn: u8) {
    if v6 { let p = ntcp_ip6::parse(pkt).unwrap(); assert_eq!((p.payload, p.traffic_class & 3, p.protocol), (d, ecn, 17)); }
    else { let p = ntcp_ip::parse(pkt, true).unwrap(); assert_eq!((p.payload, p.traffic_class & 3, p.protocol), (d, ecn, 17)); }
}

#[test]
fn limits_capacity_and_host_reporting() {
    let good = limits();
    assert_eq!((ReassemblyLimits::default().datagram_capacity(false), good.datagram_capacity(false), good.datagram_capacity(true)), (None, Some(1620), Some(1640)));
    for bad in [
        ReassemblyLimits { ipv4_datagram: 575, ..good }, ReassemblyLimits { ipv6_datagram: 1499, ..good },
        ReassemblyLimits { ipv4_datagram: 65536, ..good }, ReassemblyLimits { ipv6_datagram: 65576, ..good },
        ReassemblyLimits { ipv4_timeout_seconds: 0, ..good }, ReassemblyLimits { fragments: 182, ..good },
        ReassemblyLimits { buffered_bytes: 1507 + 200 * DESCRIPTOR, ..good },
        ReassemblyLimits { buffered_bytes: usize::MAX, ..good }, ReassemblyLimits { assemblies: usize::MAX, ..good },
    ] { assert!(matches!(Reassembly::new(bad, SECOND), Err(Error::Capacity))); }

    let minimal = ReassemblyLimits { fragments: 183, buffered_bytes: 1508 + 183 * DESCRIPTOR, ..good };
    assert_eq!((minimal.datagram_charge(1500, true), minimal.datagram_capacity(true), minimal.datagram_capacity(false)), (minimal.buffered_bytes, Some(1500), Some(1484)));
    let f = fixture();
    for (v6, cap) in [(true, 1500), (false, 1484)] {
        let mut r = Reassembly::new(minimal, SECOND).unwrap();
        let d = data(cap - if v6 { 40 } else { 20 }, 3);
        for at in (0..d.len() - 8).step_by(8) { assert_eq!(feed(&mut r, &f, 0, frag(v6, 9, at as u32, true, &d[at..at + 8])), Out::Held); }
        let at = (d.len() - 1) / 8 * 8;
        let Out::Complete(pkt) = feed(&mut r, &f, 0, frag(v6, 9, at as u32, false, &d[at..])) else { panic!() };
        check_complete(&pkt, v6, &d, 0);
        assert_eq!((r.assemblies(), r.buffered()), (0, 0));
    }
    for s in [1, 30, 120, u64::MAX] { Reassembly::new(ReassemblyLimits { ipv4_timeout_seconds: s, ..good }, SECOND).unwrap(); }

    let cfg = config(1);
    let (paths, mut hl) = managed_limits(&cfg, 1, 1, 1, 1, 0).unwrap();
    let h0 = Host::new(ContextId::new(3), paths, hl, cfg.connection.timebase, [1; 16]).unwrap();
    assert_eq!((h0.reassembly_capacity(false), h0.reassembly_capacity(true)), (None, None));
    hl.reassembly = ReassemblyLimits { assemblies: 8, fragments: 8192, buffered_bytes: (1 << 17) + 8192 * DESCRIPTOR, ipv4_datagram: 65535, ipv6_datagram: 65575, ipv4_timeout_seconds: 120 };
    let h1 = Host::new(ContextId::new(4), paths, hl, cfg.connection.timebase, [1; 16]).unwrap();
    assert_eq!(h1.reassembly_capacity(false), Some(ReassemblyCapacity { context: ContextId::new(4), emtu_r: 65535, mms_r: 65515 }));
    assert_eq!(h1.reassembly_capacity(true), Some(ReassemblyCapacity { context: ContextId::new(4), emtu_r: 65575, mms_r: 65535 }));
    hl.reassembly.ipv4_timeout_seconds = 0;
    assert!(matches!(Host::new(ContextId::new(5), paths, hl, cfg.connection.timebase, [1; 16]), Err(Error::Capacity)));
}

#[test]
fn arrival_orders_validation_boundaries_and_duplicates() {
    let f = fixture();
    for v6 in [false, true] {
        // Arrival orders & atomic bypass.
        let payload = data(1000, 3);
        let pieces = [(0, 400), (400, 400), (800, 200)];
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let mut r = engine();
            for (step, &i) in order.iter().enumerate() {
                let (off, len) = pieces[i];
                let out = feed(&mut r, &f, step as u64, frag(v6, 9, off, i != 2, &payload[off as usize..][..len]));
                if step < 2 { assert_eq!((out, feed(&mut r, &f, 0, frag(v6, 9, 0, false, &[1; 8]))), (Out::Held, Out::Whole)); }
                else { let Out::Complete(p) = out else { panic!() }; check_complete(&p, v6, &payload, 0); }
            }
            assert_eq!((r.assemblies(), r.buffered()), (0, 0));
        }

        // Malformed fragments refused before allocating state.
        let mut r = engine();
        assert_eq!(feed(&mut r, &f, 0, frag(v6, 1, 0, true, &data(13, 1))), Out::Discarded(Discard::Misaligned));
        assert_eq!(feed(&mut r, &f, 0, frag(v6, 1, 8, true, &[])), Out::Discarded(Discard::Empty));
        assert_eq!(feed(&mut r, &f, 0, frag(v6, 1, if v6 { 65528 } else { 65512 }, false, &[0; 16])), Out::Discarded(Discard::Oversize));
        assert_eq!(feed(&mut r, &f, 0, frag(v6, 1, 4000, false, &[0; 8])), Out::Discarded(Discard::Capacity));
        let mut bad_src = frag(v6, 1, 8, true, &[0; 8]).encode();
        if v6 { bad_src[8] = 0xff; } else { bad_src[12] = 224; seal_ipv4(&mut bad_src); }
        assert_eq!((feed_frame(&mut r, 0, f.arrival(v6), &bad_src), r.assemblies()), (Out::Discarded(Discard::Source), 0));
        let mut off = Reassembly::new(ReassemblyLimits::default(), SECOND).unwrap();
        assert_eq!((feed(&mut off, &f, 0, frag(v6, 1, 8, true, &[0; 8])), feed(&mut off, &f, 0, frag(v6, 1, 0, false, &[0; 8]))), (Out::Discarded(Discard::Assemblies), Out::Whole));

        // Final boundary contradictions.
        let d = data(64, 2);
        assert_eq!((feed(&mut r, &f, 0, frag(v6, 2, 32, false, &d[32..])), feed(&mut r, &f, 0, frag(v6, 2, 16, false, &d[16..32]))), (Out::Held, Out::Discarded(Discard::Contradiction)));
        assert_eq!((feed(&mut r, &f, 0, frag(v6, 3, 16, false, &d[16..24])), feed(&mut r, &f, 0, frag(v6, 3, 24, true, &d[24..32]))), (Out::Held, Out::Discarded(Discard::Contradiction)));
        assert_eq!((feed(&mut r, &f, 0, frag(v6, 4, 40, true, &d[40..48])), feed(&mut r, &f, 0, frag(v6, 4, 32, false, &d[32..40]))), (Out::Held, Out::Discarded(Discard::Contradiction)));
        assert_eq!((feed(&mut r, &f, 0, frag(v6, 5, 16, true, &d[16..32])), feed(&mut r, &f, 0, frag(v6, 5, 24, false, &d[24..32]))),
            (Out::Held, Out::Discarded(if v6 { Discard::Overlap } else { Discard::Contradiction })));

        // Exact duplicates take nothing and never refresh deadline.
        let mut r = engine();
        assert_eq!(feed(&mut r, &f, 0, frag(v6, 6, 0, true, &d[..16])), Out::Held);
        let buf = r.buffered();
        assert_eq!((feed(&mut r, &f, 50 * SECOND, frag(v6, 6, 0, true, &d[..16])), r.buffered(), r.next_deadline()), (Out::Duplicate, buf, Some(60 * SECOND)));
        assert_eq!(feed(&mut r, &f, 60 * SECOND, frag(v6, 6, 16, false, &d[16..])), Out::Discarded(Discard::Late));
        assert_eq!((expire_all(&mut r, 60 * SECOND).len(), r.counters().duplicates), (1, 1));
    }
}

#[test]
fn overlap_markers_first_fragment_rules_and_ipv4_options() {
    let (f, d) = (fixture(), data(64, 5));
    // IPv4 identical overlap completes; conflicting overlap discards without marker.
    let mut r = engine();
    assert_eq!((feed(&mut r, &f, 0, frag(false, 7, 0, true, &d[..32])), feed(&mut r, &f, 0, frag(false, 7, 16, true, &d[16..48]))), (Out::Held, Out::Held));
    let Out::Complete(p) = feed(&mut r, &f, 0, frag(false, 7, 40, false, &d[40..])) else { panic!() };
    check_complete(&p, false, &d, 0);
    let mut ch = d.clone(); ch[20] ^= 1;
    assert_eq!((feed(&mut r, &f, 0, frag(false, 8, 0, true, &d[..32])), feed(&mut r, &f, 0, frag(false, 8, 16, true, &ch[16..32]))), (Out::Held, Out::Discarded(Discard::Conflict)));
    assert_eq!(feed(&mut r, &f, 0, frag(false, 8, 32, false, &d[32..])), Out::Held);

    // IPv6 overlap leaves unevictable rejection marker preceding error-producing checks.
    let mut r = Reassembly::new(ReassemblyLimits { assemblies: 1, ..limits() }, SECOND).unwrap();
    assert_eq!((feed(&mut r, &f, 0, frag(true, 9, 0, true, &d[..32])), feed(&mut r, &f, SECOND, frag(true, 9, 16, true, &d[16..48]))), (Out::Held, Out::Discarded(Discard::Overlap)));
    assert_eq!((r.assemblies(), r.buffered(), feed(&mut r, &f, 2 * SECOND, frag(true, 10, 0, true, &d[..32]))), (1, 0, Out::Discarded(Discard::Assemblies)));
    let checked = [frag(true, 9, 8, true, &d[..13]), frag(true, 9, 65528, false, &d[..16]), Frag { protocol: 6, ..frag(true, 9, 0, true, &d[..8]) }];
    for fr in checked { assert_eq!(feed(&mut r, &f, 2 * SECOND, fr), Out::Discarded(Discard::Rejected)); }
    assert!(expire_all(&mut r, 59 * SECOND).is_empty() && expire_all(&mut r, 60 * SECOND).is_empty() && r.assemblies() == 0);
    assert_eq!(feed(&mut r, &f, 61 * SECOND, frag(true, 9, 0, true, &d[..32])), Out::Held);

    // First-fragment header rules: IPv4 allows 8-byte TCP; IPv6 requires full TCP header.
    let mut r = engine();
    let mut tcp = data(40, 7); tcp[12] = 10 << 4;
    assert_eq!(feed(&mut r, &f, 0, Frag { protocol: 6, ..frag(false, 11, 0, true, &tcp[..8]) }), Out::Held);
    assert!(matches!(feed(&mut r, &f, 0, Frag { protocol: 6, ..frag(false, 11, 8, false, &tcp[8..]) }), Out::Complete(_)));
    for (i, (proto, len, ok)) in [(6, 8, false), (6, 32, false), (6, 40, true), (17, 8, true), (58, 8, true)].into_iter().enumerate() {
        assert_eq!(feed(&mut r, &f, 0, Frag { protocol: proto, ..frag(true, 100 + i as u32, 0, true, &tcp[..len]) }), if ok { Out::Held } else { Out::Discarded(Discard::IncompleteHeader) });
    }

    // Copied IPv4 options must match in kind/length; fragment zero supplies header and counts against capacity.
    let (first, later, other_hop, strict) = (
        [131, 7, 8, 198, 51, 100, 1, 7, 7, 8, 198, 51, 100, 9, 1, 0],
        [131, 7, 8, 198, 51, 100, 1, 0],
        [131, 7, 8, 203, 0, 113, 1, 0],
        [137, 7, 8, 198, 51, 100, 1, 0],
    );
    let zero = Frag { options: &first, ..frag(false, 13, 0, true, &d[..16]) };
    assert_eq!((feed(&mut r, &f, 0, zero), feed(&mut r, &f, 0, Frag { options: &other_hop, ..frag(false, 13, 16, true, &d[16..32]) })), (Out::Held, Out::Held));
    let Out::Complete(p) = feed(&mut r, &f, 0, Frag { options: &later, ..frag(false, 13, 32, false, &d[32..48]) }) else { panic!() };
    assert_eq!((&p[20..36], &p[36..]), (&first[..], &d[..48]));
    for bad in [&[][..], &strict[..]] {
        assert_eq!((feed(&mut r, &f, 0, zero), feed(&mut r, &f, 0, Frag { options: bad, ..frag(false, 13, 32, false, &d[32..48]) })), (Out::Held, Out::Discarded(Discard::Options)));
    }
    assert_eq!((feed(&mut r, &f, 0, Frag { options: &later, ..frag(false, 14, 8, false, &vec![0; 1592]) }), feed(&mut r, &f, 0, Frag { options: &first, ..frag(false, 14, 0, true, &d[..8]) })), (Out::Held, Out::Discarded(Discard::Capacity)));
}

#[test]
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
fn every_ecn_combination_follows_the_published_table() {
    let table: &[(&[u8], Option<u8>)] = &[
        (&[0], Some(0)), (&[1], Some(1)), (&[2], Some(2)), (&[3], Some(3)),
        (&[3, 1], Some(3)), (&[3, 2], Some(3)), (&[3, 1, 2], Some(3)),
        (&[3, 0], None), (&[3, 0, 2], None), (&[1, 2], Some(2)),
        (&[1, 0], Some(0)), (&[2, 0], Some(0)), (&[1, 2, 0], Some(0)),
    ];
    for &(cps, exp) in table { assert_eq!(ecn_result(cps.iter().fold(0, |s, c| s | 1 << c)), exp); }
    let f = fixture();
    for v6 in [false, true] {
        for &(cps, exp) in table {
            let (d, mut r) = (data(8 * (cps.len() + 1), 9), engine());
            for (i, &ecn) in cps.iter().enumerate() {
                assert_eq!(feed(&mut r, &f, 0, Frag { ecn, ..frag(v6, 15, 8 * i as u32, true, &d[8 * i..8 * i + 8]) }), Out::Held);
            }
            match (exp, feed(&mut r, &f, 0, Frag { ecn: cps[0], ..frag(v6, 15, 8 * cps.len() as u32, false, &d[8 * cps.len()..]) })) {
                (Some(e), Out::Complete(p)) => check_complete(&p, v6, &d, e),
                (None, Out::Discarded(Discard::Ecn)) => {}
                other => panic!("{other:?}"),
            }
        }
        // CE on an exact duplicate still marks/drops; malformed fragment never contributes.
        let d = data(16, 10);
        for base in [2, 0] {
            let mut r = engine();
            let zero = Frag { ecn: base, ..frag(v6, 16, 0, true, &d[..8]) };
            assert_eq!((feed(&mut r, &f, 0, zero), feed(&mut r, &f, 0, Frag { ecn: 3, ..zero })), (Out::Held, Out::Duplicate));
            match (base, feed(&mut r, &f, 0, Frag { ecn: base, ..frag(v6, 16, 8, false, &d[8..]) })) {
                (2, Out::Complete(p)) => check_complete(&p, v6, &d, 3),
                (0, Out::Discarded(Discard::Ecn)) => {}
                other => panic!("{other:?}"),
            }
        }
        let mut r = engine();
        assert_eq!((feed(&mut r, &f, 0, Frag { ecn: 2, ..frag(v6, 17, 0, true, &d[..8]) }), feed(&mut r, &f, 0, Frag { ecn: 3, ..frag(v6, 17, 8, true, &d[8..13]) })), (Out::Held, Out::Discarded(Discard::Misaligned)));
        let Out::Complete(p) = feed(&mut r, &f, 0, Frag { ecn: 2, ..frag(v6, 17, 8, false, &d[8..]) }) else { panic!() };
        check_complete(&p, v6, &d, 2);
    }
}

#[test]
fn expiry_retirement_bounds_and_scoped_keys() {
    let mut f = fixture();
    // Expiry reports only fragment zero; IPv4 timeout applies to IPv4 alone and saturates at u64::MAX.
    for v6 in [false, true] {
        let (d, mut r) = (data(32, 12), engine());
        let zero = frag(v6, 18, 0, true, &d[..16]);
        assert_eq!((feed(&mut r, &f, 0, zero), feed(&mut r, &f, 5 * SECOND, frag(v6, 19, 16, false, &d[16..]))), (Out::Held, Out::Held));
        assert!(expire_all(&mut r, 60 * SECOND - 1).is_empty() && expire_all(&mut r, 60 * SECOND) == vec![zero.encode()]);
        assert!(expire_all(&mut r, 65 * SECOND).is_empty() && r.counters().expired == 2);
    }
    let mut r = Reassembly::new(ReassemblyLimits { ipv4_timeout_seconds: 30, ..limits() }, SECOND).unwrap();
    let d = data(1600, 15);
    for v6 in [false, true] { assert_eq!(feed(&mut r, &f, SECOND, frag(v6, 21, 0, true, &d[..8])), Out::Held); }
    assert_eq!((expire_all(&mut r, 31 * SECOND).len(), r.next_deadline(), expire_all(&mut r, 61 * SECOND).len()), (1, Some(61 * SECOND), 1));
    let mut r_max = Reassembly::new(ReassemblyLimits { ipv4_timeout_seconds: u64::MAX, ..limits() }, SECOND).unwrap();
    assert_eq!((feed(&mut r_max, &f, SECOND, frag(false, 22, 0, true, &d[..8])), r_max.next_deadline()), (Out::Held, Some(u64::MAX)));

    // Retired sources & links discard silently.
    let mut r = engine();
    for v6 in [false, true] { feed(&mut r, &f, 0, frag(v6, 21, 0, true, &d[..16])); }
    let (mut rep, ret) = (0, f.local4);
    r.expire(0, |_, l| l != ret, |_| rep += 1);
    assert_eq!((rep, r.assemblies(), r.counters().retired), (0, 1, 1));
    let other = f.paths.register_link(InterfaceKey(2), 1500).unwrap();
    // Scoped link-local joins arrival link to key.
    let mut r2 = engine();
    let (mut f1, mut f2) = (frag(true, 22, 0, true, &d[..8]).encode(), frag(true, 22, 8, false, &d[8..16]).encode());
    for fr in [&mut f1, &mut f2] { (fr[8], fr[9]) = (0xfe, 0x80); }
    assert_eq!((feed_frame(&mut r2, 0, f.arrival(true), &f1), feed_frame(&mut r2, 0, Arrival { link: other, ..f.arrival(true) }, &f2)), (Out::Held, Out::Held));
    assert!(matches!(feed_frame(&mut r2, 0, f.arrival(true), &f2), Out::Complete(_)));
    f.paths.remove_link(f.link).unwrap();
    r.expire(0, |lk, l| f.paths.owns_source(l, lk).unwrap_or(false), |_| rep += 1);
    assert_eq!((rep, r.assemblies(), r.buffered()), (0, 0, 0));

    // Bounds (assemblies, fragments, buffered_bytes + reclamation on completion).
    let mut r = Reassembly::new(ReassemblyLimits { assemblies: 2, ..limits() }, SECOND).unwrap();
    let f = fixture();
    assert_eq!((feed(&mut r, &f, 0, frag(false, 1, 0, true, &d[..8])), feed(&mut r, &f, 0, frag(true, 1, 0, true, &d[..8])), feed(&mut r, &f, 0, frag(false, 3, 0, true, &d[..8]))), (Out::Held, Out::Held, Out::Discarded(Discard::Assemblies)));
    let mut r = engine();
    for i in 0..200u32 { assert_eq!(feed(&mut r, &f, 0, frag(false, 4, 8 * i, true, &d[8 * i as usize..][..8])), Out::Held); }
    assert_eq!((feed(&mut r, &f, 0, frag(false, 4, 8, true, &d[8..16])), feed(&mut r, &f, 0, frag(false, 4, 8, true, &d[8..24]))), (Out::Duplicate, Out::Discarded(Discard::Fragments)));
    let mut r = Reassembly::new(ReassemblyLimits { buffered_bytes: 1600 + 200 * DESCRIPTOR, ..limits() }, SECOND).unwrap();
    for i in 1..=129u32 { assert_eq!(feed(&mut r, &f, 0, frag(false, 5, 8 * i, true, &d[..8])), Out::Held); }
    let room = 568 - 2 * DESCRIPTOR;
    assert_eq!(feed(&mut r, &f, 0, frag(false, 2, 0, true, &d[..200])), Out::Held);
    assert_eq!(feed(&mut r, &f, 0, frag(true, 6, 8, true, &d[..room])), Out::Discarded(Discard::Bytes));
    assert!(matches!(feed(&mut r, &f, 0, frag(false, 2, 200, false, &d[200..400])), Out::Complete(_)));
    assert_eq!(feed(&mut r, &f, 0, frag(true, 6, 8, true, &d[..room])), Out::Held);
}

fn rate_limiter(l: IcmpRateLimits) -> RateLimiter { RateLimiter::new(l, SECOND, [7; 16]) }
fn unlimited() -> IcmpRateLimits { IcmpRateLimits { ipv4_mask: 0, ipv6_mask: [0; 2], ..IcmpRateLimits::default() } }
fn error_for(l: &mut RateLimiter, now: Instant, err: ReassemblyError, arr: Arrival, inv: &[u8]) -> Option<Vec<u8>> {
    let (k, ex) = err.message();
    let sent = originate(l, now, k, ex, arr, inv, |_| 128)?;
    let msg = build(sent, inv).unwrap();
    assert_eq!((sent.ip.destination, sent.link), (if inv[0] >> 4 == 6 { IpAddr::from(v6_src()) } else { IpAddr::from(V4_SRC) }, arr.link));
    Some(msg)
}

#[test]
fn reassembly_errors_codes_quotes_and_rate_limiting() {
    let (f, mut lim) = (fixture(), rate_limiter(unlimited()));
    assert_eq!(ReassemblyError::for_discard(true, Discard::Misaligned, 40), Some(ReassemblyError::ParameterProblem { code: 0, pointer: 4 }));
    assert_eq!(ReassemblyError::for_discard(true, Discard::Oversize, 40), Some(ReassemblyError::ParameterProblem { code: 0, pointer: 42 }));
    assert_eq!(ReassemblyError::for_discard(true, Discard::IncompleteHeader, 40), Some(ReassemblyError::ParameterProblem { code: 3, pointer: 0 }));
    for d in [Discard::Overlap, Discard::Rejected, Discard::Capacity, Discard::Contradiction] { assert_eq!(ReassemblyError::for_discard(true, d, 40), None); }
    for d in [Discard::Misaligned, Discard::Oversize, Discard::IncompleteHeader] { assert_eq!(ReassemblyError::for_discard(false, d, 40), None); }
    for v6 in [false, true] {
        let zero = frag(v6, 23, 0, true, &data(1400, 19)).encode();
        let msg = error_for(&mut lim, 0, ReassemblyError::TimeExceeded, f.arrival(v6), &zero).unwrap();
        let m = if v6 { ip_meta(IpAddr::from(v6_dst()), IpAddr::from(v6_src())) } else { ip_meta(IpAddr::from(V4_DST), IpAddr::from(V4_SRC)) };
        assert_eq!((&msg[..2], msg.len(), &msg[8..]), (if v6 { &[3, 1][..] } else { &[11, 1][..] }, if v6 { 1240 } else { 556 }, &zero[..msg.len() - 8]));
        assert_eq!(if v6 { ntcp_icmp::icmpv6_checksum(m, &msg).unwrap() } else { ntcp_ip_common::checksum(&msg) }, 0);
    }

    // Per-destination burst, IPv6 prefix-scaled refill, global bucket & rate masks.
    let mut lim = rate_limiter(IcmpRateLimits::default());
    let (v4, v6, time) = (frag(false, 1, 0, true, &[0; 8]).encode(), frag(true, 1, 0, true, &[0; 8]).encode(), ReassemblyError::TimeExceeded);
    for (inv, is6) in [(&v4, false), (&v6, true)] {
        assert_eq!((0..20).filter(|_| error_for(&mut lim, 0, time, f.arrival(is6), inv).is_some()).count(), 6);
    }
    assert_eq!((lim.limited_host, lim.limited_global), (28, 0));
    assert!(error_for(&mut lim, SECOND - 1, time, f.arrival(false), &v4).is_none() && error_for(&mut lim, SECOND, time, f.arrival(false), &v4).is_some());
    let mut fresh = rate_limiter(IcmpRateLimits::default());
    let routed = |l: &mut RateLimiter, t, pfx| { let (k, ex) = time.message(); originate(l, t, k, ex, f.arrival(true), &v6, |_| pfx).is_some() };
    assert_eq!((0..6).filter(|_| routed(&mut fresh, 0, 0)).count(), 6);
    assert!(!routed(&mut fresh, SECOND / 16 - 1, 0) && routed(&mut fresh, SECOND / 16, 0) && !routed(&mut fresh, SECOND / 16, 64) && routed(&mut fresh, SECOND / 16 + SECOND / 4, 64));

    let mut gl = rate_limiter(IcmpRateLimits::default());
    let from = |n: u32| { let mut p = v4.clone(); p[12..16].copy_from_slice(&(0x0a00_0000 + n).to_be_bytes()); p };
    let fire = |l: &mut RateLimiter, t, n| { let (k, ex) = time.message(); originate(l, t, k, ex, f.arrival(false), &from(n), |_| 128).is_some() };
    let burst = (0..200).filter(|&n| fire(&mut gl, 0, n)).count();
    assert!((25..=120).contains(&burst) && gl.limited_global == 200 - burst as u64 && !fire(&mut gl, SECOND / 50 - 1, 500));
    assert!((10..=60).contains(&(600..700).filter(|&n| fire(&mut gl, SECOND / 50, n)).count()));
    assert!((25..=120).contains(&(700..900).filter(|&n| fire(&mut gl, 100 * SECOND, n)).count()));

    let mut masked = rate_limiter(IcmpRateLimits { per_second: 0, ..IcmpRateLimits::default() });
    let any = IpAddr::from(V4_SRC);
    for k in [(3, 3), (3, 2), (4, 0), (11, 1), (12, 0)] { assert!(!masked.allow(0, false, k, any, || 128)); }
    for k in [(0, 0), (3, 4), (5, 0), (14, 0), (19, 0)] { assert!(masked.allow(0, false, k, any, || 128)); }
    for k in [(1, 4), (3, 1), (4, 1), (0, 0), (127, 0)] { assert!(!masked.allow(0, true, k, any, || 128)); }
    for k in [(2, 0), (129, 0), (128, 0)] { assert!(masked.allow(0, true, k, any, || 128)); }
    let mut echo_m = rate_limiter(IcmpRateLimits { per_second: 0, ipv4_mask: 1, ipv6_mask: [0, 2], ..IcmpRateLimits::default() });
    assert!(!echo_m.allow(0, false, (0, 0), any, || 128) && !echo_m.allow(0, true, (129, 0), any, || 128));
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
#[test]
fn error_suppression_is_family_specific() {
    let (f, mut lim) = (fixture(), rate_limiter(unlimited()));
    let (time, prob) = (ReassemblyError::TimeExceeded, ReassemblyError::ParameterProblem { code: 0, pointer: 4 });
    let send = |l: &mut RateLimiter, e, a, b: &[u8]| error_for(l, 0, e, a, b).is_some();
    let icmp = |kind, v6, off| Frag { protocol: if v6 { 58 } else { 1 }, ..frag(v6, 1, off, true, &[kind, 0, 0, 0, 0, 0, 0, 0]) }.encode();
    let v4_0 = frag(false, 1, 0, true, &[0; 8]).encode();
    assert!(send(&mut lim, time, f.arrival(false), &v4_0) && !send(&mut lim, time, f.arrival(false), &frag(false, 1, 8, true, &[0; 8]).encode()));
    assert!(send(&mut lim, time, f.arrival(false), &icmp(8, false, 0)) && !send(&mut lim, time, f.arrival(false), &icmp(3, false, 0)) && !send(&mut lim, time, f.arrival(false), &icmp(11, false, 0)));
    assert!(!send(&mut lim, time, Arrival { link_multicast: true, ..f.arrival(false) }, &v4_0));
    let mut bc = v4_0.clone(); bc[16..20].copy_from_slice(&[255; 4]);
    let mut mc = v4_0.clone(); mc[12] = 224;
    assert!(!send(&mut lim, time, f.arrival(false), &bc) && !send(&mut lim, time, f.arrival(false), &mc) && !send(&mut lim, prob, f.arrival(false), &v4_0));
    assert!(send(&mut lim, prob, f.arrival(true), &frag(true, 1, 8, true, &[0; 13]).encode()) && send(&mut lim, prob, f.arrival(true), &icmp(128, true, 0)));
    assert!(!send(&mut lim, prob, f.arrival(true), &icmp(1, true, 0)) && !send(&mut lim, prob, f.arrival(true), &icmp(137, true, 0)) && !send(&mut lim, prob, f.arrival(true), &icmp(128, true, 8)));
    let mut v6_mc = frag(true, 1, 8, true, &[0; 8]).encode(); v6_mc[24] = 0xff;
    assert!(!send(&mut lim, prob, Arrival { link_multicast: true, ..f.arrival(true) }, &frag(true, 1, 8, true, &[0; 8]).encode()) && !send(&mut lim, prob, f.arrival(true), &v6_mc));
}
