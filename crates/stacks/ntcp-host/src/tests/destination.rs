use super::common::{
    STD_ICMP_OUT, STD_REASSEMBLY, Side, drain_icmp_one, echo_packet, ip_meta, make_side_ex,
    pair_with, read_all, router_ptb, seal_ipv4, submit_ok, tcp_report, v4_addr as v4,
    with_ipv4_options,
};
use super::*;
use core::net::Ipv4Addr;
use ntcp::{Ipv4Timestamp, Ipv4TimestampProvider};

const OPTIONS: [u8; 32] = [7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 158, 4, 1, 2, 30, 2, 0, 0, 0];
const SAMPLE: u32 = 0x8000_0007;

#[derive(Default)]
struct Clock { calls: usize }
impl Ipv4TimestampProvider for Clock { fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp> { self.calls += 1; Some(Ipv4Timestamp::nonstandard(7)) } }
struct Unavailable;
impl Ipv4TimestampProvider for Unavailable { fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp> { None } }

fn side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side { make_side_ex(local, id, cfg.clone(), DatagramLimits::default(), UdpLimits::default(), STD_ICMP_OUT, STD_REASSEMBLY, false) }
fn profile(s: &mut Side, interpretation: bool, source_routes: bool) { s.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation, source_routes }; }
fn frags_with_opts(pkt: &[u8], id: u16, chunk: usize) -> Vec<Vec<u8>> {
    let (hdr, mut copied) = (usize::from(pkt[0] & 15) * 4, [0; 40]);
    let (clen, data) = (ntcp::copied_fragment_options(&pkt[20..hdr], &mut copied).unwrap(), &pkt[hdr..]);
    (0..data.len()).step_by(chunk).map(|off| {
        let (piece, opts) = (&data[off..data.len().min(off + chunk)], if off == 0 { &pkt[20..hdr] } else { &copied[..clen] });
        let (h, flen) = (20 + opts.len(), (20 + opts.len() + piece.len()) as u16);
        let mut f = vec![0; usize::from(flen)];
        f[..20].copy_from_slice(&pkt[..20]); f[0] = 0x40 | (h / 4) as u8;
        f[2..4].copy_from_slice(&flen.to_be_bytes()); f[4..6].copy_from_slice(&id.to_be_bytes());
        f[6..8].copy_from_slice(&((u16::from(off + piece.len() < data.len()) << 13) | (off / 8) as u16).to_be_bytes());
        f[20..h].copy_from_slice(opts); f[h..].copy_from_slice(piece); seal_ipv4(&mut f); f
    }).collect()
}
fn deliver(s: &mut Side, now: u64, frame: &[u8], clk: &mut Clock) -> Option<(ProcessedEnvelope, Vec<u8>, ntcp::InputDisposition)> {
    let mut out = vec![0; 8192];
    let Received::Datagram(d) = s.0.receive(s.2, now, frame, false, &mut out).unwrap() else { return None };
    let proc = s.0.process(d, Some(clk)).unwrap();
    let disp = s.0.input_datagram(&mut s.1, now, proc, RxPacketMetadata::default(), 0).unwrap();
    Some((proc.envelope(), proc.bytes().to_vec(), disp))
}
fn pieces_for(case: usize, frame: Vec<u8>, id: u16) -> Vec<Vec<u8>> {
    if case == 0 { return vec![frame]; }
    let mut ps = frags_with_opts(&frame, id, 256);
    match case { 1 => ps, 2 => ps.into_iter().rev().collect(), 3 => { let d = ps[1].clone(); ps.insert(1, d); ps } _ => { ps.rotate_left(1); ps } }
}
fn echo_req(local: SocketAddr, remote: SocketAddr, d: &[u8], o: &[u8]) -> Vec<u8> { with_ipv4_options(&echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 3, 4, d), o) }

#[test]
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# All IP options (except NOP or END-OF-LIST) received in datagrams MUST be
//# passed to the transport layer (or to ICMP processing when the datagram is
//# an ICMP message). The IP and transport layer MUST each interpret those IP
//# options that they understand and silently ignore the others.
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# The destination host MUST (if possible) add the current timestamp to
//# a Timestamp option before passing the option to the transport layer
//# or to ICMP for processing.
fn tcp_receives_every_option_recorded_once_for_whole_and_reassembled_datagrams() {
    let (cfg, (local, remote)) = (config(2), addresses(false));
    for interp in [true, false] {
        let mut a0 = side(local, 1401, &cfg); profile(&mut a0, interp, false);
        let (mut b, mut a, id, child, mut now) = pair_with(managed(remote, 1402, cfg.clone()), a0, &cfg, 0, remote, local);
        let recv = Ipv4Options::parse(&OPTIONS, false).unwrap();
        let exp = if interp { recv.record(v4(local.ip()), SAMPLE).unwrap() } else { recv };
        for case in 0..5 {
            now += 100; b.1.write(id, &[case as u8; 1000]).unwrap();
            let frame = with_ipv4_options(&emit(&mut b.0, &mut b.1, now).unwrap(), &OPTIONS);
            let mut clk = Clock::default();
            let deliv: Vec<_> = pieces_for(case, frame, 40 + case as u16).iter().filter_map(|p| deliver(&mut a, now, p, &mut clk)).collect();
            let (env, bytes, disp) = &deliv[0];
            let again = env.datagram(bytes).unwrap();
            assert_eq!((deliv.len(), clk.calls, *disp, again.packet().options, a.1.received_ipv4_options(child).unwrap(), &bytes[20..52], read_all(&mut a, child), a.0.decode_datagram(again).unwrap().options),
                (1, usize::from(interp), ntcp::InputDisposition::Processed, exp, Some(exp), &OPTIONS[..], vec![case as u8; 1000], exp));
            a.0.input_datagram(&mut a.1, now, again, RxPacketMetadata::default(), 0).unwrap();
            assert_eq!(clk.calls, usize::from(interp)); pump(&mut b, &mut a, &mut now);
        }
        assert_eq!(a.0.reassembly_counters().completed, 4);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# The destination host MUST (if possible) add the current timestamp to
//# a Timestamp option before passing the option to the transport layer
//# or to ICMP for processing.
fn timestamps_are_sampled_only_for_a_slot_this_host_writes() {
    let ((local, remote), cfg) = (addresses(false), config(2));
    let mut a = side(local, 1403, &cfg);
    let req = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 1, 1, &[0; 8]);
    let (mut flag3, full) = ([68, 12, 5, 3, 0, 0, 0, 0, 0, 0, 0, 0], [68, 12, 13, 0xe0, 0, 0, 0, 1, 0, 0, 0, 2]);
    flag3[4..8].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 9).octets());
    let (mut adv, mut rr_exp) = (full, vec![7, 7, 8, 0, 0, 0, 0]); adv[3] = 0xf0; rr_exp[3..7].copy_from_slice(&v4(local.ip()).octets());
    for (raw, exp) in [(&[7, 7, 4, 0, 0, 0, 0, 0][..], rr_exp), (&flag3[..], flag3.to_vec()), (&full[..], adv.to_vec())] {
        let mut clk = Clock::default();
        let (env, bytes, _) = deliver(&mut a, 1, &with_ipv4_options(&req, raw), &mut clk).unwrap();
        assert_eq!((clk.calls, env.datagram(&bytes).unwrap().packet().options.as_bytes()), (0, exp.as_slice()));
    }
    let (frame, mut out, mut clk) = (with_ipv4_options(&req, &adv), vec![0; 256], Clock::default());
    let Received::Datagram(d) = a.0.receive(a.2, 2, &frame, false, &mut out).unwrap() else { panic!() };
    assert_eq!((a.0.process(d, Some(&mut clk)).unwrap_err(), clk.calls, a.0.input_ip(&mut a.1, a.2, 2, &frame, RxPacketMetadata::default(), 0, Some(SAMPLE))), (Error::Codec(ntcp_ip::Error::Options), 0, Ok(ntcp::InputDisposition::Dropped)));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# All IP options (except NOP or END-OF-LIST) received in datagrams MUST be
//# passed to the transport layer (or to ICMP processing when the datagram is
//# an ICMP message). The IP and transport layer MUST each interpret those IP
//# options that they understand and silently ignore the others.
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# The destination host MUST (if possible) add the current timestamp to
//# a Timestamp option before passing the option to the transport layer
//# or to ICMP for processing.
fn echo_requests_are_processed_once_in_every_arrival_order() {
    let ((local, remote), cfg) = (addresses(false), config(2));
    for interp in [true, false] {
        let mut a = side(local, 1405, &cfg); profile(&mut a, interp, false);
        let (frame, recv) = (echo_req(local, remote, &[9; 900], &OPTIONS), Ipv4Options::parse(&OPTIONS, false).unwrap());
        let exp = if interp { recv.record(v4(local.ip()), SAMPLE).unwrap() } else { recv };
        for case in 0..5 {
            let mut clk = Clock::default();
            let deliv: Vec<_> = pieces_for(case, frame.clone(), 77 + case as u16).iter().filter_map(|p| deliver(&mut a, 5, p, &mut clk)).collect();
            let (env, bytes, disp) = &deliv[0];
            let (proc, first) = (env.datagram(bytes).unwrap(), drain_icmp_one(&mut a, 5).unwrap());
            assert_eq!((deliv.len(), clk.calls, *disp, proc.packet().options, proc.reassembled()), (1, usize::from(interp), ntcp::InputDisposition::Processed, exp, case != 0));
            if interp { assert_eq!(&first[20..43], &exp.as_bytes()[..23]); } else { assert_eq!(usize::from(first[0] & 15) * 4, 20); }
        }
    }
    for (interp, sampled) in [(true, true), (true, false), (false, true)] {
        let mut a = side(local, 1415, &cfg); profile(&mut a, interp, false);
        let recv = Ipv4Options::parse(&OPTIONS, false).unwrap();
        let exp = match (interp, sampled) { (true, true) => recv.record(v4(local.ip()), SAMPLE).unwrap(), (true, false) => recv.record_with(v4(local.ip()), &mut Unavailable).unwrap(), _ => recv };
        let mut clk = Clock::default();
        assert!(matches!(a.0.input_icmp(&mut a.1, a.2, 5, &echo_req(local, remote, &[9; 900], &OPTIONS), sampled.then_some(&mut clk as &mut dyn Ipv4TimestampProvider)).unwrap(), IcmpDispatch::Completed(_)));
        let first = drain_icmp_one(&mut a, 5).unwrap();
        assert_eq!(clk.calls, usize::from(interp && sampled));
        if interp { assert_eq!(&first[20..43], &exp.as_bytes()[..23]); } else { assert_eq!(usize::from(first[0] & 15) * 4, 20); }
    }
    let (mut a, mut clk, mut out) = (side(local, 1409, &cfg), Clock::default(), vec![0; 256]);
    profile(&mut a, true, true);
    let f = echo_req(local, remote, &[0; 8], &[131, 7, 8, 192, 0, 2, 9, 0]);
    let Received::Datagram(d) = a.0.receive(a.2, 1, &f, false, &mut out).unwrap() else { panic!() };
    let proc = a.0.process(d, Some(&mut clk)).unwrap();
    assert_eq!((a.0.input_icmp_datagram(&mut a.1, 1, proc).unwrap(), clk.calls), (IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued)), 0));
    profile(&mut a, true, false); assert!(a.0.receive(a.2, 2, &f, false, &mut out).is_err());
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# All IP options (except NOP or END-OF-LIST) received in datagrams MUST be
//# passed to the transport layer (or to ICMP processing when the datagram is
//# an ICMP message). The IP and transport layer MUST each interpret those IP
//# options that they understand and silently ignore the others.
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# The destination host MUST (if possible) add the current timestamp to
//# a Timestamp option before passing the option to the transport layer
//# or to ICMP for processing.
fn icmp_errors_consume_processed_outer_options_and_keep_quotes_historical() {
    let (cfg, (local, remote)) = (config(2), addresses(false));
    let (mut a, _b, id, _, now) = pair_with(side(local, 1407, &cfg), managed(remote, 1408, cfg.clone()), &cfg, 0, local, remote);
    a.1.write(id, &[7; 2800]).unwrap();
    let orig = emit(&mut a.0, &mut a.1, now + 1).unwrap();
    let (mut outer, mut out) = ([0; 32], vec![0; 2048]);
    outer[..7].copy_from_slice(&[131, 7, 8, 192, 0, 2, 9]); outer[7..30].copy_from_slice(&OPTIONS[..23]);
    profile(&mut a, true, true);
    let exp = Ipv4Options::parse(&outer, true).unwrap().record(v4(local.ip()), SAMPLE).unwrap();

    let ((held, _, frame), mut clk) = (selected(&mut a.1, now + 1).unwrap(), Clock::default());
    let pkt = with_ipv4_options(&router_ptb(&orig, 1100), &outer);
    let Received::Datagram(d) = a.0.receive(a.2, now + 2, &pkt, false, &mut out).unwrap() else { panic!() };
    let proc = a.0.process(d, Some(&mut clk)).unwrap();
    let fb = crate::icmp_feedback(&proc.packet()).unwrap();
    assert_eq!((clk.calls, proc.packet().options, fb.outer_options, &proc.bytes()[20..52]), (1, exp, exp, &outer[..]));
    let IcmpDispatch::Deferred(def) = a.0.input_icmp_datagram(&mut a.1, now + 2, proc).unwrap() else { panic!() };
    assert!(matches!(a.0.replay_icmp(&mut a.1, def, now + 3).unwrap(), IcmpDispatch::Deferred(_)));
    submit_ok(&mut a, now + 3, held, &frame, 0);
    assert!(matches!(tcp_report(a.0.replay_icmp(&mut a.1, def, now + 4).unwrap()).0, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && clk.calls == 1);

    let mut qopts = [0; 32]; qopts[..7].copy_from_slice(&[131, 7, 4, 192, 0, 2, 9]); qopts[7..30].copy_from_slice(&OPTIONS[..23]);
    let mut hist = with_ipv4_options(&orig, &qopts);
    hist[16..20].copy_from_slice(&[192, 0, 2, 9]); hist[23..27].copy_from_slice(&orig[16..20]); seal_ipv4(&mut hist);
    let pkt = with_ipv4_options(&router_ptb(&hist, 1100), &outer);
    let Received::Datagram(d) = a.0.receive(a.2, now + 5, &pkt, false, &mut out).unwrap() else { panic!() };
    let mut clk = Clock::default(); let proc = a.0.process(d, Some(&mut clk)).unwrap();
    let fb = crate::icmp_feedback(&proc.packet()).unwrap();
    assert_eq!((clk.calls, fb.outer_options, fb.quoted.ip.destination, &proc.packet().payload[28..32]), (1, exp, remote.ip(), &[131, 7, 4, 192][..]));

    // Cross-context reassembly adoption processes once on adopting context.
    let mut reasm = side(local, 1410, &cfg);
    let (mut b, mut owner, id, child, mut now) = pair_with(managed(remote, 1412, cfg.clone()), side(local, 1411, &cfg), &cfg, 0, remote, local);
    b.1.write(id, &[7; 1000]).unwrap(); now += 100;
    let frame = with_ipv4_options(&emit(&mut b.0, &mut b.1, now).unwrap(), &OPTIONS);
    let (mut saved, mut comp) = (vec![0; 8192], None);
    for p in frags_with_opts(&frame, 51, 256) {
        let mut buf = vec![0; 8192];
        if let Received::Datagram(d) = reasm.0.receive(reasm.2, now, &p, false, &mut buf).unwrap() { let n = d.bytes().len(); saved[..n].copy_from_slice(d.bytes()); comp = Some((d.envelope(), n)); }
    }
    let ((env, n), mut clk) = (comp.unwrap(), Clock::default());
    let bytes = &saved[..n];
    let wrong = reasm.0.process(env.datagram(bytes).unwrap(), Some(&mut clk)).unwrap();
    assert_eq!((owner.0.decode_datagram(wrong).unwrap_err(), owner.0.adopt_datagram(reasm.2, env.datagram(bytes).unwrap()).is_err()), (Error::InvalidContext, true));
    let (mut clk, adopted) = (Clock::default(), owner.0.adopt_datagram(owner.2, env.datagram(bytes).unwrap()).unwrap());
    let proc = owner.0.process(adopted, Some(&mut clk)).unwrap();
    let exp_o = Ipv4Options::parse(&OPTIONS, false).unwrap().record(v4(local.ip()), SAMPLE).unwrap();
    assert_eq!((adopted.context(), proc.reassembled(), clk.calls, proc.packet().options, owner.0.input_datagram(&mut owner.1, now, proc, RxPacketMetadata::default(), 0), owner.1.received_ipv4_options(child).unwrap(), read_all(&mut owner, child)),
        (owner.2, true, 1, exp_o, Ok(ntcp::InputDisposition::Processed), Some(exp_o), vec![7; 1000]));
    pump(&mut b, &mut owner, &mut now);
}
