use super::common::{STD_ICMP_OUT, STD_REASSEMBLY, Side, drain_icmp_one, echo_packet, ip_meta, router_ptb, seal_ipv4, tcp_report, with_ipv4_options};
use super::*;
use core::net::Ipv4Addr;
use ntcp::{Ipv4Timestamp, Ipv4TimestampProvider};

const OPTIONS: [u8; 32] = [
    7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0,
    68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    158, 4, 1, 2,
    30, 2,
    0, 0, 0,
];
const SAMPLE: u32 = 0x8000_0007;

#[derive(Default)]
struct Clock { calls: usize }
impl Ipv4TimestampProvider for Clock {
    fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp> {
        self.calls += 1;
        Some(Ipv4Timestamp::nonstandard(7))
    }
}

struct Unavailable;
impl Ipv4TimestampProvider for Unavailable {
    fn ipv4_timestamp(&mut self) -> Option<Ipv4Timestamp> { None }
}

fn side(local: SocketAddr, id: u64, cfg: &EndpointConfig) -> Side {
    managed_limited(local, id, cfg.clone(), false, None, None, |p, l| {
        let (p, mut l) = managed_icmp_output_limits(p, l, STD_ICMP_OUT).unwrap();
        l.reassembly = STD_REASSEMBLY;
        (p, l, 1)
    })
}

fn profile(s: &mut Side, interpretation: bool, source_routes: bool) {
    s.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation, source_routes };
}

fn v4(addr: IpAddr) -> Ipv4Addr {
    let IpAddr::V4(a) = addr else { panic!("IPv4 only") };
    a
}

fn fragments_with_options(pkt: &[u8], id: u16, chunk: usize) -> Vec<Vec<u8>> {
    let hdr = usize::from(pkt[0] & 15) * 4;
    let mut copied = [0; 40];
    let clen = ntcp::copied_fragment_options(&pkt[20..hdr], &mut copied).unwrap();
    let data = &pkt[hdr..];
    (0..data.len())
        .step_by(chunk)
        .map(|off| {
            let piece = &data[off..data.len().min(off + chunk)];
            let opts = if off == 0 { &pkt[20..hdr] } else { &copied[..clen] };
            let h = 20 + opts.len();
            let mut frag = vec![0; h + piece.len()];
            frag[..20].copy_from_slice(&pkt[..20]);
            frag[0] = 0x40 | (h / 4) as u8;
            let flen = frag.len() as u16;
            frag[2..4].copy_from_slice(&flen.to_be_bytes());
            frag[4..6].copy_from_slice(&id.to_be_bytes());
            frag[6..8].copy_from_slice(&((u16::from(off + piece.len() < data.len()) << 13) | (off / 8) as u16).to_be_bytes());
            frag[20..h].copy_from_slice(opts);
            frag[h..].copy_from_slice(piece);
            seal_ipv4(&mut frag);
            frag
        })
        .collect()
}

fn deliver(s: &mut Side, now: u64, frame: &[u8], clock: &mut Clock) -> Option<(ProcessedEnvelope, Vec<u8>, ntcp::InputDisposition)> {
    let mut out = vec![0; 8192];
    let Received::Datagram(d) = s.0.receive(s.2, now, frame, false, &mut out).unwrap() else { return None };
    let proc = s.0.process(d, Some(clock)).unwrap();
    let disp = s.0.input_datagram(&mut s.1, now, proc, RxPacketMetadata::default(), 0).unwrap();
    Some((proc.envelope(), proc.bytes().to_vec(), disp))
}

fn arrange(order: usize, mut pieces: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    match order {
        0 => pieces,
        1 => pieces.into_iter().rev().collect(),
        2 => { let dup = pieces[1].clone(); pieces.insert(1, dup); pieces }
        _ => { let first = pieces.remove(0); pieces.push(first); pieces }
    }
}

fn echo_request(local: SocketAddr, remote: SocketAddr, data: &[u8], opts: &[u8]) -> Vec<u8> {
    with_ipv4_options(&echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 3, 4, data), opts)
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
fn tcp_receives_every_option_recorded_once_for_whole_and_reassembled_datagrams() {
    for interp in [true, false] {
        let cfg = config(2);
        let (local, remote) = addresses(false);
        let mut a = side(local, 1401, &cfg);
        profile(&mut a, interp, false);
        let mut b = managed(remote, 1402, cfg.clone());
        let listener = a.1.listen(local, 2).unwrap();
        let id = b.1.connect_with_path_provider(0, remote, local, options(&cfg, 0), &mut b.0).unwrap();
        let mut now = 0;
        pump(&mut b, &mut a, &mut now);
        let child = a.1.accept(listener).unwrap();
        let received = Ipv4Options::parse(&OPTIONS, false).unwrap();
        let expected = if interp { received.record(v4(local.ip()), SAMPLE).unwrap() } else { received };
        for case in 0..5 {
            now += 100;
            b.1.write(id, &[case as u8; 1000]).unwrap();
            let frame = with_ipv4_options(&emit(&mut b.0, &mut b.1, now).unwrap(), &OPTIONS);
            let pieces = if case == 0 { vec![frame] } else { arrange(case - 1, fragments_with_options(&frame, 40 + case as u16, 256)) };
            let mut clock = Clock::default();
            let delivered: Vec<_> = pieces.iter().filter_map(|p| deliver(&mut a, now, p, &mut clock)).collect();
            assert_eq!((delivered.len(), clock.calls), (1, usize::from(interp)));
            let (env, bytes, disp) = &delivered[0];
            assert_eq!((*disp, env.datagram(bytes).unwrap().packet().options, a.1.received_ipv4_options(child).unwrap()), (ntcp::InputDisposition::Processed, expected, Some(expected)));
            assert_eq!(&bytes[20..52], &OPTIONS);
            let mut data = [0; 1000];
            assert_eq!(a.1.read(child, &mut data).unwrap(), 1000);
            assert_eq!(data, [case as u8; 1000]);
            let again = env.datagram(bytes).unwrap();
            assert_eq!(a.0.decode_datagram(again).unwrap().options, expected);
            a.0.input_datagram(&mut a.1, now, again, RxPacketMetadata::default(), 0).unwrap();
            assert_eq!((a.1.received_ipv4_options(child).unwrap(), clock.calls), (Some(expected), usize::from(interp)));
            pump(&mut b, &mut a, &mut now);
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
    let cfg = config(2);
    let (local, remote) = addresses(false);
    let mut a = side(local, 1403, &cfg);
    let req = echo_packet(ip_meta(remote.ip(), local.ip()), ntcp_icmp::EchoKind::Request, 1, 1, &[0; 8]);
    let mut flag3 = [68, 12, 5, 3, 0, 0, 0, 0, 0, 0, 0, 0];
    flag3[4..8].copy_from_slice(&Ipv4Addr::new(198, 51, 100, 9).octets());
    let full = [68, 12, 13, 0xe0, 0, 0, 0, 1, 0, 0, 0, 2];
    let mut advanced = full;
    advanced[3] = 0xf0;
    let mut rr_exp = vec![7, 7, 8, 0, 0, 0, 0];
    rr_exp[3..7].copy_from_slice(&v4(local.ip()).octets());
    for (raw, expected) in [(&[7, 7, 4, 0, 0, 0, 0, 0][..], rr_exp), (&flag3[..], flag3.to_vec()), (&full[..], advanced.to_vec())] {
        let mut clock = Clock::default();
        let (env, bytes, _) = deliver(&mut a, 1, &with_ipv4_options(&req, raw), &mut clock).unwrap();
        assert_eq!((clock.calls, env.datagram(&bytes).unwrap().packet().options.as_bytes()), (0, expected.as_slice()));
    }
    let frame = with_ipv4_options(&req, &advanced);
    let mut out = vec![0; 256];
    let Received::Datagram(d) = a.0.receive(a.2, 2, &frame, false, &mut out).unwrap() else { panic!("whole") };
    let mut clock = Clock::default();
    assert_eq!((a.0.process(d, Some(&mut clock)).unwrap_err(), clock.calls), (Error::Codec(ntcp_ip::Error::Options), 0));
    assert_eq!(a.0.input_ip(&mut a.1, a.2, 2, &frame, RxPacketMetadata::default(), 0, Some(SAMPLE)), Ok(ntcp::InputDisposition::Dropped));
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
    for interp in [true, false] {
        let cfg = config(2);
        let (local, remote) = addresses(false);
        let mut a = side(local, 1405, &cfg);
        profile(&mut a, interp, false);
        let frame = echo_request(local, remote, &[9; 900], &OPTIONS);
        let received = Ipv4Options::parse(&OPTIONS, false).unwrap();
        let expected = if interp { received.record(v4(local.ip()), SAMPLE).unwrap() } else { received };
        let reply_opts = &expected.as_bytes()[..23];
        for case in 0..5 {
            let pieces = if case == 0 { vec![frame.clone()] } else { arrange(case - 1, fragments_with_options(&frame, 77 + case as u16, 256)) };
            let mut clock = Clock::default();
            let delivered: Vec<_> = pieces.iter().filter_map(|p| deliver(&mut a, 5, p, &mut clock)).collect();
            assert_eq!((delivered.len(), clock.calls), (1, usize::from(interp)));
            let (env, bytes, disp) = &delivered[0];
            let proc = env.datagram(bytes).unwrap();
            assert_eq!((*disp, proc.packet().options, proc.reassembled(), a.0.icmp_output_counters().echo_replies), (ntcp::InputDisposition::Processed, expected, case != 0, case as u64 + 1));
            let first = drain_icmp_one(&mut a, 5).unwrap();
            let hdr = usize::from(first[0] & 15) * 4;
            if interp {
                assert_eq!((&first[20..43], &first[43..hdr]), (reply_opts, &[0u8][..]));
            } else {
                assert_eq!(hdr, 20);
            }
            assert_eq!(clock.calls, usize::from(interp));
        }
    }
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
    let cfg = config(2);
    let (local, remote) = addresses(false);
    let (mut a, mut b) = (side(local, 1407, &cfg), managed(remote, 1408, cfg.clone()));
    b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    a.1.write(id, &[7; 1400]).unwrap();
    let orig = emit(&mut a.0, &mut a.1, now + 1).unwrap();
    let mut outer = [0; 32];
    outer[..7].copy_from_slice(&[131, 7, 8, 192, 0, 2, 9]);
    outer[7..18].copy_from_slice(&OPTIONS[..11]);
    outer[18..30].copy_from_slice(&OPTIONS[11..23]);
    profile(&mut a, true, true);
    let report = with_ipv4_options(&router_ptb(&orig, 1100), &outer);
    let mut out = vec![0; 2048];
    let Received::Datagram(d) = a.0.receive(a.2, now + 2, &report, false, &mut out).unwrap() else { panic!("whole") };
    let mut clock = Clock::default();
    let proc = a.0.process(d, Some(&mut clock)).unwrap();
    let expected = Ipv4Options::parse(&outer, true).unwrap().record(v4(local.ip()), SAMPLE).unwrap();
    let fb = crate::icmp_feedback(&proc.packet()).unwrap();
    assert_eq!((clock.calls, proc.packet().options, fb.outer_options), (1, expected, expected));
    assert_eq!((proc.packet().payload, &proc.bytes()[20..52]), (&report[52..], &outer[..]));
    let (rep, _) = tcp_report(a.0.input_icmp_datagram(&mut a.1, now + 2, proc).unwrap());
    assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && clock.calls == 1);

    let mut qopts = [0; 32];
    qopts[..7].copy_from_slice(&[131, 7, 4, 192, 0, 2, 9]);
    qopts[7..30].copy_from_slice(&OPTIONS[..23]);
    let mut hist = with_ipv4_options(&orig, &qopts);
    hist[16..20].copy_from_slice(&[192, 0, 2, 9]);
    hist[23..27].copy_from_slice(&orig[16..20]);
    seal_ipv4(&mut hist);
    let hist_rep = with_ipv4_options(&router_ptb(&hist, 1100), &outer);
    let Received::Datagram(d) = a.0.receive(a.2, now + 3, &hist_rep, false, &mut out).unwrap() else { panic!("whole") };
    let mut clock = Clock::default();
    let proc = a.0.process(d, Some(&mut clock)).unwrap();
    let fb = crate::icmp_feedback(&proc.packet()).unwrap();
    let quote = &proc.packet().payload[8..];
    assert_eq!((clock.calls, fb.outer_options, fb.quoted.ip.destination), (1, expected, remote.ip()));
    assert_eq!((quote, &quote[20..24]), (&hist[..quote.len()], &[131u8, 7, 4, 192][..]));
    a.0.input_icmp_datagram(&mut a.1, now + 3, proc).unwrap();
}

#[test]
fn framed_icmp_and_source_routed_echo_processing() {
    let cfg = config(2);
    let (local, remote) = addresses(false);
    for (interp, sampled) in [(true, true), (true, false), (false, true)] {
        let mut a = side(local, 1415, &cfg);
        profile(&mut a, interp, false);
        let received = Ipv4Options::parse(&OPTIONS, false).unwrap();
        let expected = match (interp, sampled) {
            (true, true) => received.record(v4(local.ip()), SAMPLE).unwrap(),
            (true, false) => received.record_with(v4(local.ip()), &mut Unavailable).unwrap(),
            (false, _) => received,
        };
        let mut clock = Clock::default();
        let ts: Option<&mut dyn Ipv4TimestampProvider> = sampled.then_some(&mut clock);
        assert!(matches!(a.0.input_icmp(&mut a.1, a.2, 5, &echo_request(local, remote, &[9; 900], &OPTIONS), ts).unwrap(), IcmpDispatch::Completed(_)));
        assert_eq!(clock.calls, usize::from(interp && sampled));
        let first = drain_icmp_one(&mut a, 5).unwrap();
        if interp { assert_eq!(&first[20..43], &expected.as_bytes()[..23]); } else { assert_eq!(usize::from(first[0] & 15) * 4, 20); }
    }

    let mut a = side(local, 1409, &cfg);
    profile(&mut a, true, true);
    let frame = echo_request(local, remote, &[0; 8], &[131, 7, 8, 192, 0, 2, 9, 0]);
    let (mut clock, mut out) = (Clock::default(), vec![0; 256]);
    let Received::Datagram(d) = a.0.receive(a.2, 1, &frame, false, &mut out).unwrap() else { panic!("whole") };
    let proc = a.0.process(d, Some(&mut clock)).unwrap();
    assert_eq!(a.0.input_icmp_datagram(&mut a.1, 1, proc).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued)));
    assert_eq!((a.0.icmp_output_pending(), clock.calls), (1, 0));
    profile(&mut a, true, false);
    assert!(a.0.receive(a.2, 2, &frame, false, &mut out).is_err());
}

#[test]
fn deferred_replay_and_cross_context_adoption_process_once() {
    let cfg = config(2);
    let (local, remote) = addresses(false);
    // Deferred ICMP replay never re-processes or re-samples.
    let (mut a, mut b) = (side(local, 1411, &cfg), managed(remote, 1412, cfg.clone()));
    b.1.listen(remote, 1).unwrap();
    let id = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    a.1.write(id, &[7; 2800]).unwrap();
    let orig = emit(&mut a.0, &mut a.1, now + 1).unwrap();
    let (held, _, frame) = selected(&mut a.1, now + 1).unwrap();
    assert!(a.1.is_output_reserved(id));
    let mut out = vec![0; 2048];
    let orig_rep = with_ipv4_options(&router_ptb(&orig, 1100), &OPTIONS);
    let Received::Datagram(d) = a.0.receive(a.2, now + 2, &orig_rep, false, &mut out).unwrap() else { panic!("whole") };
    let mut clock = Clock::default();
    let proc = a.0.process(d, Some(&mut clock)).unwrap();
    let IcmpDispatch::Deferred(def) = a.0.input_icmp_datagram(&mut a.1, now + 2, proc).unwrap() else { panic!("deferred") };
    for _ in 0..2 {
        assert!(matches!(a.0.replay_icmp(&mut a.1, def, now + 3).unwrap(), IcmpDispatch::Deferred(_)));
    }
    let ctx = a.0.egress_context(&mut a.1, held).unwrap();
    let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
    a.0.submit(&mut a.1, now + 3, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap();
    let (rep, _) = tcp_report(a.0.replay_icmp(&mut a.1, def, now + 4).unwrap());
    assert!(matches!(rep, TcpReport::PacketTooBig(PmtuFeedback::Decreased { .. })) && clock.calls == 1 && &proc.bytes()[20..52] == &OPTIONS);

    // Cross-context reassembly adoption processes once on the adopting context.
    let (mut reasm, mut owner, mut b) = (side(local, 1410, &cfg), side(local, 1411, &cfg), managed(remote, 1412, cfg.clone()));
    let listener = owner.1.listen(local, 2).unwrap();
    let id = b.1.connect_with_path_provider(0, remote, local, options(&cfg, 0), &mut b.0).unwrap();
    now = 0;
    pump(&mut b, &mut owner, &mut now);
    let child = owner.1.accept(listener).unwrap();
    now += 100;
    b.1.write(id, &[7; 1000]).unwrap();
    let frame = with_ipv4_options(&emit(&mut b.0, &mut b.1, now).unwrap(), &OPTIONS);
    let (mut out, mut complete) = (vec![0; 8192], None);
    for p in fragments_with_options(&frame, 51, 256) {
        let mut buf = vec![0; 8192];
        match reasm.0.receive(reasm.2, now, &p, false, &mut buf).unwrap() {
            Received::Held => {}
            Received::Datagram(d) => {
                let len = d.bytes().len();
                out[..len].copy_from_slice(d.bytes());
                complete = Some((d.envelope(), len));
            }
            other => panic!("{other:?}"),
        }
    }
    let (env, len) = complete.unwrap();
    assert_eq!(reasm.0.reassembly_counters().completed, 1);
    let bytes = &out[..len];
    let mut clock = Clock::default();
    let wrong_proc = reasm.0.process(env.datagram(bytes).unwrap(), Some(&mut clock)).unwrap();
    assert_eq!(owner.0.decode_datagram(wrong_proc).unwrap_err(), Error::InvalidContext);
    assert_eq!(owner.0.input_datagram(&mut owner.1, now, wrong_proc, RxPacketMetadata::default(), 0).unwrap_err(), Error::InvalidContext);
    assert!(owner.0.adopt_datagram(reasm.2, env.datagram(bytes).unwrap()).is_err());

    let mut clock = Clock::default();
    let adopted = owner.0.adopt_datagram(owner.2, env.datagram(bytes).unwrap()).unwrap();
    let proc = owner.0.process(adopted, Some(&mut clock)).unwrap();
    let expected = Ipv4Options::parse(&OPTIONS, false).unwrap().record(v4(local.ip()), SAMPLE).unwrap();
    assert_eq!((adopted.context(), proc.reassembled(), clock.calls, proc.packet().options), (owner.2, true, 1, expected));
    assert_eq!(owner.0.input_datagram(&mut owner.1, now, proc, RxPacketMetadata::default(), 0).unwrap(), ntcp::InputDisposition::Processed);
    assert_eq!(owner.1.received_ipv4_options(child).unwrap(), Some(expected));
    let mut data = [0; 1000];
    assert_eq!((owner.1.read(child, &mut data).unwrap(), owner.0.reassembly_counters().completed), (1000, 0));
    assert_eq!(data, [7; 1000]);
    pump(&mut b, &mut owner, &mut now);
}
