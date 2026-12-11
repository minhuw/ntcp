use super::common::{
    MDL, SECOND, STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, Side, admin_set_route_policy,
    drain_icmp as drain, echo_packet, fragment_packet as fragments_impl, icmp_payload, input_plain,
    ip_meta as ip, seal_ipv4, test_entropy, udp_datagram as udp, unscoped,
};
use super::*;
use path::{AdminChange, AdminPolicy, AdminTarget};

pub(super) fn reassembly() -> ReassemblyLimits { STD_REASSEMBLY }
pub(super) fn fragments(packet: &[u8], identification: u32, chunk: usize) -> Vec<Vec<u8>> {
    fragments_impl(packet, identification, chunk)
}

fn echo(m: IpMetadata, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    echo_packet(m, ntcp_icmp::EchoKind::Request, id, seq, data)
}

fn side(local: SocketAddr, id: u64, cfg: &EndpointConfig, output: IcmpOutputLimits) -> Side {
    managed_limited(local, id, cfg.clone(), false, None, None, |p, l| {
        let (p, l) = managed_udp_limits(p, l, STD_UDP).unwrap();
        let (p, mut l) = managed_icmp_output_limits(p, l, output).unwrap();
        l.reassembly = STD_REASSEMBLY;
        (p, l, 1)
    })
}

fn unstarted_fragmenting_side(local: SocketAddr, id: u64, capacity: bool) -> Side {
    let mut s = managed_limited(local, id, config(2), false, None, None, |p, mut l| {
        l.datagrams = DatagramLimits {
            max_fragments: 8,
            identifiers: IdentifierLimits { lifetime_seconds: 120, ipv4_tuples: 2, ipv6_leases: 8 },
            connectionless: ConnectionlessSizing::default(),
            peer_reassembly_ipv4: capacity.then_some(4096),
            peer_reassembly_ipv6: capacity.then_some(4136),
            adjunct: AdjunctLimits::default(),
        };
        let (p, l) = managed_udp_limits(p, l, STD_UDP).unwrap();
        let (p, mut l) = managed_icmp_output_limits(p, l, STD_ICMP_OUT).unwrap();
        l.reassembly = STD_REASSEMBLY;
        (p, l, 1)
    });
    s.0.set_entropy(test_entropy(0x11));
    s
}

fn fragmenting_side(local: SocketAddr, id: u64, capacity: bool) -> Side {
    let mut s = unstarted_fragmenting_side(local, id, capacity);
    s.0.start_identifiers(Continuity::Fresh).unwrap();
    s
}

fn disable_default_route(a: &mut Side, now: u64, v6: bool) {
    let cap = a.0.administration();
    let pfx = path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0).unwrap();
    let route = a.0.admin_select_route(&cap, pfx).unwrap();
    admin_set_route_policy(a, now, route, 0, AdminPolicy { discovery_disabled: true, estimate: None });
}

fn drain_packets(side: &mut Side, now: u64) -> Result<Option<Vec<Vec<u8>>>, Error> {
    let (mut pkt, mut frames) = (vec![0; 8192], Vec::new());
    match side.0.icmp_output(now, &mut pkt, |_, b| { frames.push(b.to_vec()); BackendOutcome::Submitted })? {
        None => Ok(None),
        Some(BackendOutcome::Submitted) => Ok(Some(frames)),
        other => panic!("unexpected ICMP output {other:?}"),
    }
}

fn reconstruct(frames: &[Vec<u8>]) -> (IpMetadata, Vec<u8>, Vec<(usize, bool, Option<u32>)>) {
    let (mut data, mut shape, mut outer) = (Vec::new(), Vec::new(), None);
    for (i, frame) in frames.iter().enumerate() {
        let (m, off, more, id, payload, df) = if frame[0] >> 4 == 6 {
            let p = ntcp_ip6::parse_fragment(frame).unwrap();
            let (o, m, id) = p.fragment.map_or((0, false, None), |f| (usize::from(f.offset), f.more_fragments, Some(f.identification)));
            (p.ip, o, m, id, p.payload, false)
        } else {
            let p = ntcp_ip::parse_fragment(frame, false).unwrap();
            let f = p.fragmentation;
            (p.ip, usize::from(f.offset), f.more_fragments, (f.more_fragments || f.offset != 0).then_some(u32::from(f.identification)), p.payload, f.dont_fragment)
        };
        assert_eq!((off, more), (data.len(), i + 1 != frames.len()));
        outer = Some(m);
        data.extend_from_slice(payload);
        shape.push((frame.len(), df, id));
    }
    (outer.unwrap(), data, shape)
}

fn withhold_identifiers(a: &mut Side, dst: IpAddr) {
    let (local, _) = addresses(false);
    let mut n = 0;
    while a.0.lease_identification(0, local.ip(), dst, 1).is_ok() { n += 1; }
    assert_eq!(n, 65536);
    assert!(matches!(a.0.lease_identification(0, local.ip(), dst, 1), Err(IdentifierBackpressure::Exhausted { .. })));
}

fn raw_fragment6(m: IpMetadata, next: u8, id: u32, off: u16, more: bool, data: &[u8]) -> Vec<u8> {
    let (IpAddr::V6(s), IpAddr::V6(d)) = (m.source, m.destination) else { panic!() };
    let mut b = vec![0; 48 + data.len()];
    b[0] = 0x60;
    b[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    (b[6], b[7], b[40]) = (44, 64, next);
    b[8..24].copy_from_slice(&s.octets());
    b[24..40].copy_from_slice(&d.octets());
    b[42..44].copy_from_slice(&(off | u16::from(more)).to_be_bytes());
    b[44..48].copy_from_slice(&id.to_be_bytes());
    b[48..].copy_from_slice(data);
    b
}

fn held_replies_side(id: u64) -> (Side, IpAddr, path::PathId) {
    let (local, remote) = addresses(false);
    let neighbor: IpAddr = "198.51.100.7".parse().unwrap();
    let mut a = fragmenting_side(local, id, true);
    withhold_identifiers(&mut a, remote.ip());
    input_plain(&mut a, 1, &echo(ip(remote.ip(), local.ip()), 0x6001, 0, &[0x5a; 64])).unwrap();
    assert_eq!(drain_packets(&mut a, 1).unwrap().unwrap().len(), 1);
    let cap = a.0.administration();
    let target = a.0.admin_paths(&cap).unwrap().find(|p| p.snapshot.key().destination().address() == remote.ip()).unwrap();
    let cand = a.0.admin_validate(&cap, 2, AdminChange {
        target: AdminTarget::Path(target.snapshot.path()), expected: target.generation,
        policy: AdminPolicy { discovery_disabled: true, estimate: None },
    }).unwrap();
    a.0.admin_apply(&cap, &mut a.1, cand).unwrap();
    (a, neighbor, target.snapshot.path())
}

fn hold_three_replies(a: &mut Side, now: u64) {
    let (local, remote) = addresses(false);
    for seq in 1..=3 {
        input_plain(a, now, &echo(ip(remote.ip(), local.ip()), 0x6001, seq, &[0x5a; 64])).unwrap();
    }
    assert_eq!(a.0.icmp_output_pending(), 3);
    assert_eq!(a.0.icmp_output(now, &mut vec![0; 8192], |_, _| panic!("held")), Ok(Some(BackendOutcome::WouldBlock)));
}

fn echo_queued_on(a: &mut Side, path: path::PathId) -> usize {
    let cap = a.0.administration();
    a.0.admin_clients(&cap, &a.1, path).unwrap().find_map(|c| match c.client {
        crate::AdminClient::Echo { queued } => Some(queued), _ => None,
    }).unwrap()
}

fn assert_held_replies_leave(a: &mut Side, now: u64, seqs: &[u16]) {
    let (local, remote) = addresses(false);
    let IpAddr::V4(held) = remote.ip() else { unreachable!() };
    let mut ids = Vec::new();
    for &seq in seqs {
        let frames = drain_packets(a, now).unwrap().unwrap();
        assert_eq!((frames.len(), &frames[0][16..20], frames[0][6] & 0x40, ntcp_ip_common::checksum(&frames[0][..20])),
            (1, &held.octets()[..], 0, 0));
        let id = u16::from_be_bytes([frames[0][4], frames[0][5]]);
        assert!(id != 0 && !ids.contains(&id));
        ids.push(id);
        let (outer, msg) = icmp_payload(&frames[0]);
        assert_eq!((outer, ntcp_icmp::decode_echo(outer, msg).unwrap().sequence), (ip(local.ip(), remote.ip()), seq));
    }
    assert_eq!(drain_packets(a, now), Ok(None));
}

#[test]
fn fragmented_udp_is_checked_and_queued_as_one_complete_datagram() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let mut a = side(local, 61, &cfg, STD_ICMP_OUT);
        let flow = a.0.udp_open(&a.1, local, None, UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
        let payload: Vec<u8> = (0..3000).map(|i| (i * 7) as u8).collect();
        let complete = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &payload);
        let pieces = fragments(&complete, 7, 1200);
        assert_eq!(pieces.len(), 3);
        let mut bytes = vec![0; 4000];
        for piece in pieces[1..].iter().rev() {
            assert_eq!(input_plain(&mut a, 1, piece), Ok(ntcp::InputDisposition::Processed));
            assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), None);
        }
        assert_eq!(input_plain(&mut a, 2, &pieces[0]), Ok(ntcp::InputDisposition::Processed));
        assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), Some((remote, payload.len())));
        assert_eq!((&bytes[..payload.len()], a.0.reassembly_counters().completed), (&payload[..], 1));

        let mut corrupt = complete.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let pieces = fragments(&corrupt, 8, 1200);
        for p in &pieces[..2] { input_plain(&mut a, 3, p).unwrap(); }
        assert_eq!(input_plain(&mut a, 3, &pieces[2]), Ok(ntcp::InputDisposition::Dropped));
        assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), None);

        // Full receive queue (2 slots) drops third completed datagram.
        for id in [9, 10, 11] {
            for p in fragments(&complete, id, 1200) { input_plain(&mut a, 4, &p).unwrap(); }
        }
        assert_eq!(a.0.reassembly_counters().completed, 5);
        assert!(a.0.udp_receive(flow, &mut bytes).unwrap().is_some());
        assert!(a.0.udp_receive(flow, &mut bytes).unwrap().is_some());
        assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), None);
    }
}

#[test]
fn fragmented_tcp_segments_reach_the_endpoint_like_any_other() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (mut a, mut b) = (side(local, 63, &cfg, STD_ICMP_OUT), managed(remote, 64, cfg.clone()));
        let listener = a.1.listen(local, 4).unwrap();
        let id = b.1.connect_with_path_provider(0, remote, local, options(&cfg, 0), &mut b.0).unwrap();
        let mut now = 0;
        pump(&mut b, &mut a, &mut now);
        let child = a.1.accept(listener).unwrap();
        b.1.write(id, &[5; 1400]).unwrap();
        let seg = emit(&mut b.0, &mut b.1, now + 10).unwrap();
        let mut pieces = fragments(&seg, 11, if v6 { 512 } else { 8 });
        let first = pieces.remove(0);
        pieces.push(first);
        for p in &pieces { input_plain(&mut a, now + 11, p).unwrap(); }
        let mut buf = [0; 2000];
        assert_eq!((a.1.read(child, &mut buf).unwrap(), a.0.reassembly_counters().completed), (1400, 1));
        assert_eq!(&buf[..1400], &[5; 1400]);
    }
}

#[test]
fn echo_requests_are_answered_exactly_whole_or_reassembled() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let mut a = side(local, 65, &cfg, STD_ICMP_OUT);
        let to_us = ip(remote.ip(), local.ip());
        let data: Vec<u8> = (0..900).map(|i| (i * 13) as u8).collect();
        let req = echo(to_us, 0x1234, 77, &data);
        assert_eq!(input_plain(&mut a, 1, &req), Ok(ntcp::InputDisposition::Processed));
        assert_eq!(a.0.input_icmp(&mut a.1, a.2, 1, &req, None).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued)));
        for p in fragments(&req, 21, 304) { input_plain(&mut a, 2, &p).unwrap(); }
        let replies = drain(&mut a, 3);
        assert_eq!(replies.len(), 3);
        for r in &replies {
            let (outer, msg) = icmp_payload(r);
            let dec = ntcp_icmp::decode_echo(outer, msg).unwrap();
            assert_eq!((outer, dec.kind, dec.identifier, dec.sequence, dec.data), (ip(local.ip(), remote.ip()), ntcp_icmp::EchoKind::Reply, 0x1234, 77, &data[..]));
            if !v6 { assert_eq!(r[6] & 0x40, 0x40); }
        }
        assert_eq!((a.0.icmp_output_counters().echo_replies, a.0.icmp_output_counters().unsent), (3, 0));

        for seq in 0..4 { input_plain(&mut a, 4, &echo(to_us, 1, seq, &data)).unwrap(); }
        assert_eq!((a.0.icmp_output_pending(), a.0.icmp_output_counters().dropped), (3, 1));
        assert_eq!(drain(&mut a, 5).len(), 3);

        for p in fragments(&echo(to_us, 2, 2, &[3; 2000]), 22, 1200) { input_plain(&mut a, 6, &p).unwrap(); }
        assert_eq!(a.0.icmp_output(7, &mut vec![0; 8192], |_, _| panic!("no backend")), Err(Error::Unsupported));
        assert_eq!(a.0.icmp_output_counters().unsent, 1);

        let mut corrupt = echo(to_us, 3, 3, &data);
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(input_plain(&mut a, 8, &corrupt).is_err() && a.0.icmp_output_pending() == 0);
    }
}

#[test]
fn ipv4_header_checksums_are_verified_once_on_arrival() {
    let (local, remote) = addresses(false);
    let mut a = side(local, 73, &config(2), STD_ICMP_OUT);
    let req = echo(ip(remote.ip(), local.ip()), 0x55, 1, &[4; 600]);
    let mut corrupt = req.clone();
    corrupt[10] ^= 0x20;
    let (mut out, csum_err) = (vec![0; 4200], Err(Error::Codec(ntcp_ip::Error::Checksum)));
    assert_eq!(a.0.receive(a.2, 1, &corrupt, false, &mut out).map(|_| ()), csum_err);
    assert_eq!(a.0.input_icmp(&mut a.1, a.2, 1, &corrupt, None).map(|_| ()), csum_err);
    let pieces = fragments(&req, 51, 304);
    for mut p in pieces.clone() {
        p[10] ^= 0x20;
        assert_eq!(a.0.receive(a.2, 1, &p, false, &mut out).map(|_| ()), csum_err);
    }
    assert_eq!((a.0.reassembly_counters().completed, a.0.ipv4_header_errors()), (0, 2 + pieces.len() as u64));
    let (mut longer, mut low_ihl) = (req.clone(), req.clone());
    longer.push(0);
    low_ihl[0] = 0x44;
    for (frame, counted) in [(&req[..19], 1), (&low_ihl[..], 1), (&longer[..], 0), (&req[..req.len() - 1], 0)] {
        let before = a.0.ipv4_header_errors();
        assert!(a.0.receive(a.2, 1, frame, false, &mut out).is_err());
        assert_eq!(a.0.ipv4_header_errors(), before + counted);
    }
    let errors = a.0.ipv4_header_errors();
    let Received::Datagram(d) = a.0.receive(a.2, 1, &req, false, &mut out).unwrap() else { panic!() };
    assert!(a.0.process(d.envelope().datagram(&corrupt).unwrap(), None).is_ok());
    assert!(a.0.process(d, None).is_ok());
    assert_eq!((a.0.icmp_output_pending(), a.0.ipv4_header_errors()), (0, errors));
}

#[test]
fn base_header_profile_refuses_extension_bearing_packets() {
    let (local, remote) = addresses(true);
    let mut a = side(local, 66, &config(2), STD_ICMP_OUT);
    let req = echo(ip(remote.ip(), local.ip()), 0x1234, 78, &[0x5a; 900]);
    let add_dopt = |p: &[u8]| {
        let mut o = p[..40].to_vec();
        o.extend_from_slice(&[p[6], 0, 1, 4, 0, 0, 0, 0]);
        o.extend_from_slice(&p[40..]);
        o[6] = 60;
        let len = u16::from_be_bytes([o[4], o[5]]) + 8;
        o[4..6].copy_from_slice(&len.to_be_bytes());
        o
    };
    let refused = Error::Codec(ntcp_ip6::Error::ExtensionsUnsupported);
    let whole = add_dopt(&req);
    assert!(ntcp_ip6::parse(&whole).is_ok());
    assert_eq!(input_plain(&mut a, 1, &whole), Err(refused));
    assert_eq!(a.0.input_icmp(&mut a.1, a.2, 1, &whole, None).unwrap_err(), refused);
    for p in fragments(&req, 22, 304) {
        let ext = add_dopt(&p);
        assert!(ntcp_ip6::parse_fragment(&ext).is_ok());
        assert_eq!(input_plain(&mut a, 2, &ext), Err(refused));
    }
    assert!(drain(&mut a, 3).is_empty());
    input_plain(&mut a, 4, &req).unwrap();
    assert_eq!(drain(&mut a, 5).len(), 1);
}

#[test]
fn echo_service_without_output_and_blocked_backends() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let req = echo(ip(remote.ip(), local.ip()), 4, 4, &[1; 64]);
        let mut off = side(local, 67, &cfg, IcmpOutputLimits::default());
        assert_eq!(input_plain(&mut off, 1, &req), Ok(ntcp::InputDisposition::Dropped));
        assert_eq!(off.0.icmp_output_pending(), 0);
        let mut a = side(local, 68, &cfg, STD_ICMP_OUT);
        input_plain(&mut a, 1, &req).unwrap();
        let mut pkt = vec![0; 8192];
        assert_eq!(a.0.icmp_output(2, &mut pkt, |e, _| { assert_eq!(e.link, a.2.link()); BackendOutcome::WouldBlock }), Ok(Some(BackendOutcome::WouldBlock)));
        assert_eq!((a.0.icmp_output_pending(), drain(&mut a, 3).len()), (1, 1));
        input_plain(&mut a, 4, &req).unwrap();
        let src = a.0.paths().local_source(unscoped(local.ip()), a.2.link()).unwrap();
        a.0.remove_source_owner(src, a.2.link()).unwrap();
        assert!(a.0.icmp_output(5, &mut pkt, |_, _| unreachable!()).is_err());
        assert_eq!(a.0.icmp_output_counters().unsent, 1);
    }
}

#[test]
fn reassembly_errors_reach_the_icmp_output_through_the_limiter() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let mut a = side(local, 69, &cfg, STD_ICMP_OUT);
        let complete = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &[9; 2000]);
        let pieces = fragments(&complete, 31, 1000);
        input_plain(&mut a, 0, &pieces[0]).unwrap();
        input_plain(&mut a, 0, &fragments(&complete, 32, 1000)[1]).unwrap();
        a.0.service_changes(&mut a.1, 60 * SECOND - 1).unwrap();
        assert_eq!((a.0.icmp_output_pending(), a.0.next_reassembly_deadline()), (0, Some(60 * SECOND)));
        a.0.service_changes(&mut a.1, 60 * SECOND).unwrap();
        assert_eq!(a.0.reassembly_counters().expired, 2);
        let sent = drain(&mut a, 60 * SECOND);
        let (outer, msg) = icmp_payload(&sent[0]);
        assert_eq!((sent.len(), outer, &msg[..2], &msg[8..48]), (1, ip(local.ip(), remote.ip()), if v6 { &[3, 1][..] } else { &[11, 1][..] }, &pieces[0][..40]));

        let mut mis = pieces[0].clone();
        mis.pop();
        let len = mis.len();
        if v6 { mis[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes()); } else {
            mis[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            seal_ipv4(&mut mis);
        }
        let mut out = vec![0; 8192];
        assert!(matches!(a.0.receive(a.2, 1, &mis, true, &mut out), Ok(Received::Discarded)) && a.0.icmp_output_pending() == 0);
        assert!(matches!(a.0.receive(a.2, 1, &mis, false, &mut out), Ok(Received::Discarded)));
        if v6 {
            let sent = drain(&mut a, 61 * SECOND);
            let (_, msg) = icmp_payload(&sent[0]);
            assert_eq!((sent.len(), msg[0], msg[1], &msg[4..8]), (1, 4, 0, &4u32.to_be_bytes()[..]));
        } else {
            assert_eq!(a.0.icmp_output_pending(), 0);
        }
    }
}

#[test]
fn ipv4_reassembly_errors_longer_than_the_path_are_fragmented() {
    let (local, remote) = addresses(false);
    let mut a = fragmenting_side(local, 9994, false);
    a.0.set_link_mtu(a.2.link(), 508).unwrap();
    let complete = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &[9; 2000]);
    let pieces = fragments(&complete, 34, 1000);
    input_plain(&mut a, MDL, &pieces[0]).unwrap();
    let expiry = MDL + 60 * SECOND;
    a.0.service_changes(&mut a.1, expiry).unwrap();
    let frames = drain_packets(&mut a, expiry).unwrap().unwrap();
    assert!(frames.len() == 2 && frames.iter().all(|f| f.len() <= 508 && ntcp_ip_common::checksum(&f[..20]) == 0));
    let (outer, msg, _) = reconstruct(&frames);
    assert_eq!((outer, &msg[..2], msg.len(), &msg[8..], ntcp_ip_common::checksum(&msg)),
        (ip(local.ip(), remote.ip()), &[11, 1][..], 556, &pieces[0][..548], 0));
}

#[test]
fn abandoned_ipv6_datagrams_draw_no_parameter_problems() {
    let (cfg, (local, remote)) = (config(2), addresses(true));
    let mut a = side(local, 73, &cfg, STD_ICMP_OUT);
    let to_us = ip(remote.ip(), local.ip());
    let complete = udp(to_us, (remote.port(), local.port()), &[9; 2000]);
    let checked = |id| [
        raw_fragment6(to_us, 17, id, 1000, true, &[1; 999]),
        raw_fragment6(to_us, 17, id, 65528, false, &[1; 16]),
        raw_fragment6(to_us, 6, id, 0, true, &[1; 8]),
    ];
    let mut out = vec![0; 8192];
    let mut rcv = |s: &mut Side, t, f: &[u8]| matches!(s.0.receive(s.2, t, f, false, &mut out).unwrap(), Received::Held);
    let problems = |s: &mut Side, t| -> Vec<(u8, u8, u32)> {
        drain(s, t).iter().map(|p| {
            let (outer, m) = icmp_payload(p);
            assert_eq!(outer, ip(local.ip(), remote.ip()));
            (m[0], m[1], u32::from_be_bytes(m[4..8].try_into().unwrap()))
        }).collect()
    };
    for f in checked(34) { assert!(!rcv(&mut a, 0, &f)); }
    assert_eq!(problems(&mut a, 0), [(4, 0, 4), (4, 0, 42), (4, 3, 0)]);
    assert!(rcv(&mut a, 1, &fragments(&complete, 33, 1000)[0]));
    assert!(!rcv(&mut a, 1, &fragments(&complete, 33, 504)[1]));
    assert_eq!(a.0.reassembly_counters().discarded.overlap, 1);
    for f in checked(33) { assert!(!rcv(&mut a, 2, &f)); }
    let d = a.0.reassembly_counters().discarded;
    assert_eq!((a.0.icmp_output_pending(), d.rejected, d.misaligned, d.oversize, d.incomplete_header), (0, 3, 1, 1, 1));
    a.0.service_changes(&mut a.1, 1 + 60 * SECOND).unwrap();
    assert_eq!((a.0.reassembly_counters().expired, a.0.icmp_output_pending()), (1, 0));
    for f in checked(33) { assert!(!rcv(&mut a, 2 + 60 * SECOND, &f)); }
    assert_eq!(problems(&mut a, 2 + 60 * SECOND), [(4, 0, 4), (4, 0, 42), (4, 3, 0)]);
    assert!(rcv(&mut a, 2 + 60 * SECOND, &fragments(&complete, 33, 1000)[0]));

    // IPv4 keeps overlap support and discards misaligned fragments silently.
    let (local4, remote4) = addresses(false);
    let mut b = side(local4, 74, &cfg, STD_ICMP_OUT);
    let c4 = udp(ip(remote4.ip(), local4.ip()), (remote4.port(), local4.port()), &[9; 2000]);
    let wide = fragments(&c4, 33, 1000);
    assert!(rcv(&mut b, 1, &wide[0]) && rcv(&mut b, 1, &fragments(&c4, 33, 504)[1]));
    let mut mis = wide[1].clone();
    mis.pop();
    let len = mis.len();
    mis[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    seal_ipv4(&mut mis);
    assert!(!rcv(&mut b, 2, &mis) && b.0.icmp_output_pending() == 0);
    for p in &wide[1..] { rcv(&mut b, 3, p); }
    let c = b.0.reassembly_counters();
    assert_eq!((c.completed, c.discarded.misaligned, c.discarded.rejected), (1, 1, 0));
}

#[test]
fn completed_datagrams_own_their_bytes_for_retention() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let mut a = side(local, 71, &cfg, STD_ICMP_OUT);
        let flow = a.0.udp_open(&a.1, local, None, UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
        let complete = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &[6; 2500]);
        let (mut out, mut retained) = (vec![0; 4200], None);
        for p in fragments(&complete, 41, 1200) {
            match a.0.receive(a.2, 1, &p, false, &mut out).unwrap() {
                Received::Held => {}
                Received::Datagram(d) => {
                    let bytes = d.bytes();
                    let fixed = if v6 { 40 } else { 4 };
                    assert_eq!((a.0.reassembly_counters().completed, bytes.len(), &bytes[..fixed]), (1, complete.len(), &complete[..fixed]));
                    assert_eq!(&bytes[if v6 { 40 } else { 12 }..], &complete[if v6 { 40 } else { 12 }..]);
                    retained = Some((d.envelope(), bytes.to_vec()));
                }
                _ => panic!("not a datagram"),
            }
        }
        let (env, bytes) = retained.unwrap();
        input_plain(&mut a, 2, &fragments(&complete, 42, 1200)[0]).unwrap();
        assert!(env.datagram(&bytes[1..]).is_none());
        let proc = a.0.process(env.datagram(&bytes).unwrap(), None).unwrap();
        assert_eq!(a.0.decode_datagram(proc).unwrap().protocol, ntcp_ip::PROTOCOL_UDP);
        assert_eq!(a.0.input_datagram(&mut a.1, 3, proc, RxPacketMetadata::default(), 0), Ok(ntcp::InputDisposition::Processed));
        assert_eq!(a.0.udp_receive(flow, &mut vec![0; 4000]).unwrap(), Some((remote, 2500)));
        assert!(a.0.decode_ingress(a.2, &complete).is_ok());
        if v6 {
            let mut atomic = vec![0; complete.len() + 8];
            atomic[..40].copy_from_slice(&complete[..40]);
            atomic[4..6].copy_from_slice(&((complete.len() - 32) as u16).to_be_bytes());
            (atomic[6], atomic[40]) = (44, 17);
            atomic[44..48].copy_from_slice(&5u32.to_be_bytes());
            atomic[48..].copy_from_slice(&complete[40..]);
            let before = a.0.reassembly_counters();
            let Received::Datagram(d) = a.0.receive(a.2, 4, &atomic, false, &mut out).unwrap() else { panic!() };
            assert_eq!((a.0.reassembly_counters(), d.bytes()), (before, &complete[..]));
        }
    }
}

#[test]
fn retired_addresses_discard_their_assemblies_at_the_next_service_pass() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(2), addresses(v6));
        let mut a = side(local, 73, &cfg, STD_ICMP_OUT);
        let complete = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &[1; 2000]);
        input_plain(&mut a, 0, &fragments(&complete, 51, 1000)[0]).unwrap();
        a.0.service_changes(&mut a.1, 1).unwrap();
        assert_eq!(a.0.reassembly_counters().retired, 0);
        let src = a.0.paths().local_source(unscoped(local.ip()), a.2.link()).unwrap();
        a.0.remove_source_owner(src, a.2.link()).unwrap();
        a.0.service_changes(&mut a.1, 2).unwrap();
        assert_eq!((a.0.reassembly_counters().retired, a.0.next_reassembly_deadline(), a.0.icmp_output_pending()), (1, None, 0));
    }
}

#[test]
fn fragmented_echo_requests_get_fragmented_replies_within_the_peer_capacity() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let (to_us, from_us, hdr) = (ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()), if v6 { 40 } else { 20 });
        let data: Vec<u8> = (0..2000).map(|i| (i * 11) as u8).collect();
        let req = echo(to_us, 0x4242, 9, &data);

        let mut a = fragmenting_side(local, 75, true);
        for p in fragments(&req, 23, 1200) { input_plain(&mut a, MDL + 1, &p).unwrap(); }
        let (outer, msg, shape) = reconstruct(&drain_packets(&mut a, MDL + 2).unwrap().unwrap());
        let reply = ntcp_icmp::decode_echo(outer, &msg).unwrap();
        assert_eq!((outer, reply.kind, reply.identifier, reply.sequence, reply.data, shape.len(), msg.len() + hdr),
            (from_us, ntcp_icmp::EchoKind::Reply, 0x4242, 9, &data[..], if v6 { 2 } else { 3 }, req.len()));
        let id = shape[0].2.unwrap();
        for (i, &(len, df, fid)) in shape.iter().enumerate() {
            assert_eq!(fid, Some(id));
            assert!(len <= if v6 { 1280 } else { 1024 });
            if i + 1 != shape.len() { assert_eq!(len, if v6 { 1280 } else { 1020 }); }
            if !v6 { assert!(df); }
        }

        let mut unstarted = unstarted_fragmenting_side(local, 76, true);
        let medium = vec![4; 1300];
        for p in fragments(&echo(to_us, 1, 1, &medium), 24, 1200) { input_plain(&mut unstarted, 1, &p).unwrap(); }
        let frames = drain_packets(&mut unstarted, 2).unwrap().unwrap();
        assert_eq!((frames.len(), frames[0].len()), (1, hdr + 8 + medium.len()));
        if !v6 { assert_eq!(frames[0][6] & 0x40, 0x40); }
        for p in fragments(&req, 25, 1200) { input_plain(&mut unstarted, 3, &p).unwrap(); }
        assert_eq!((drain_packets(&mut unstarted, 4), unstarted.0.icmp_output_counters().unsent), (Err(Error::Unsupported), 1));

        let mut plain = fragmenting_side(local, 77, false);
        for p in fragments(&req, 26, 1200) { input_plain(&mut plain, MDL + 1, &p).unwrap(); }
        assert_eq!((drain_packets(&mut plain, MDL + 2), plain.0.icmp_output_counters().unsent), (Err(Error::Unsupported), 1));
        for p in fragments(&echo(to_us, 2, 2, &medium), 27, 1200) { input_plain(&mut plain, MDL + 3, &p).unwrap(); }
        let (_, msg, shape) = reconstruct(&drain_packets(&mut plain, MDL + 4).unwrap().unwrap());
        assert_eq!(&msg[8..], &medium[..]);
        if v6 { assert_eq!(shape.len(), 2); } else { assert_eq!(shape, [(hdr + 8 + medium.len(), true, None)]); }
    }
}

#[test]
fn echo_replies_on_discovery_disabled_routes_follow_v6_and_v4_caps() {
    // IPv6 disabled -> fragments <= 1280.
    let (local6, remote6) = addresses(true);
    let mut a6 = fragmenting_side(local6, 9990, false);
    disable_default_route(&mut a6, MDL, true);
    let data6: Vec<u8> = (0..1400).map(|i| (i * 7) as u8).collect();
    input_plain(&mut a6, MDL + 1, &echo(ip(remote6.ip(), local6.ip()), 0x4321, 9, &data6)).unwrap();
    let frames6 = drain_packets(&mut a6, MDL + 2).unwrap().unwrap();
    assert!(frames6.len() > 1 && frames6.iter().all(|f| f.len() <= 1280));
    let (outer, msg, _) = reconstruct(&frames6);
    assert_eq!(ntcp_icmp::decode_echo(outer, &msg).unwrap().data, &data6[..]);

    // IPv4 disabled -> DF-clear fragments <= 576 with one Identification.
    let (local4, remote4) = addresses(false);
    let mut a4 = fragmenting_side(local4, 9992, true);
    disable_default_route(&mut a4, MDL, false);
    let data4: Vec<u8> = (0..1420).map(|i| (i * 7) as u8).collect();
    input_plain(&mut a4, MDL + 1, &echo(ip(remote4.ip(), local4.ip()), 0x4321, 9, &data4)).unwrap();
    let frames4 = drain_packets(&mut a4, MDL + 2).unwrap().unwrap();
    assert!(frames4.len() >= 3);
    let id = u16::from_be_bytes([frames4[0][4], frames4[0][5]]);
    let mut off = 0;
    for (i, f) in frames4.iter().enumerate() {
        let flags = u16::from_be_bytes([f[6], f[7]]);
        assert!(f.len() <= 576 && f[6] & 0x40 == 0 && ntcp_ip_common::checksum(&f[..20]) == 0);
        assert_eq!((u16::from_be_bytes([f[4], f[5]]), flags & 0x2000 != 0, usize::from(flags & 0x1fff) * 8), (id, i + 1 != frames4.len(), off));
        off += f.len() - 20;
    }
    let (outer, msg, _) = reconstruct(&frames4);
    assert_eq!(ntcp_icmp::decode_echo(outer, &msg).unwrap().data, &data4[..]);
}

#[test]
fn queued_oversized_echo_reply_never_blocks_a_restriction_and_is_counted_unsent() {
    for (v6, disable) in [(false, false), (true, false), (true, true)] {
        let (local, remote) = addresses(v6);
        let id = 9994 + 4 * u64::from(v6) + 2 * u64::from(disable);
        let (mut a, mut b, cfg) = (fragmenting_side(local, id, false), managed(remote, id + 1, config(2)), config(2));
        if v6 { a.0.set_link_mtu(a.2.link(), 4000).unwrap(); }
        let listener = b.1.listen(remote, 2).unwrap();
        let tcp = a.1.connect_with_path_provider(0, local, remote, options(&cfg, 0), &mut a.0).unwrap();
        let mut now = 0;
        pump(&mut a, &mut b, &mut now);
        b.1.accept(listener).unwrap();
        let flow = a.0.udp_open(&a.1, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), UdpOptions { dscp: 0, hop_limit: 64 }).unwrap();
        a.0.udp_path_limits(&a.1, flow, None).unwrap();
        let path = a.0.binding(tcp).unwrap().snapshot.path();
        let route = a.0.binding(tcp).unwrap().snapshot.key().route();
        let data: Vec<u8> = (0..if v6 { 2000 } else { 1000 }).map(|i| (i * 13) as u8).collect();
        let reply_len = (if v6 { 40 } else { 20 }) + 8 + data.len();
        let feed = |s: &mut Side, t, seq, frag_id| {
            let req = echo(ip(remote.ip(), local.ip()), 7, seq, &data);
            for p in if req.len() <= 1500 { vec![req] } else { fragments(&req, frag_id, 1200) } {
                input_plain(s, t, &p).unwrap();
            }
        };
        feed(&mut a, MDL + 1, 1, 41);
        let frames = drain_packets(&mut a, MDL + 2).unwrap().unwrap();
        assert_eq!((frames.len(), frames[0].len()), (1, reply_len));
        feed(&mut a, MDL + 3, 2, 42);
        assert_eq!(echo_queued_on(&mut a, path), 1);
        let (policy, budget) = if disable {
            (AdminPolicy { discovery_disabled: true, estimate: None }, 1280)
        } else {
            let v = if v6 { 1500 } else { 900 };
            (AdminPolicy { discovery_disabled: false, estimate: Some(v) }, v)
        };
        admin_set_route_policy(&mut a, MDL + 4, route, 0, policy);
        let snap = a.0.paths().path_snapshot(path).unwrap();
        assert_eq!((snap.ip_packet_budget().unwrap(), a.0.binding(tcp).unwrap().snapshot), (budget, snap));
        assert!(!a.0.paths().is_dirty(a.0.binding(tcp).unwrap().client).unwrap());
        assert!(a.1.managed_path(tcp).unwrap().ordinary_ip_budget <= budget);
        assert_eq!(a.0.udp_path_change(flow).unwrap().unwrap().max_payload as u32, budget - if v6 { 48 } else { 28 });
        let unsent = a.0.icmp_output_counters().unsent;
        assert_eq!((drain_packets(&mut a, MDL + 5), a.0.icmp_output_counters().unsent, a.0.icmp_output_pending()), (Err(Error::Unsupported), unsent + 1, 0));
        now = MDL + 10;
        a.1.write(tcp, &[6; 4000]).unwrap();
        pump(&mut a, &mut b, &mut now);
        let prog = a.1.send_progress(tcp).unwrap();
        assert_eq!(prog.acknowledged, prog.queued_end);
    }
}

#[test]
fn df_clear_echo_replies_are_held_and_do_not_block_other_destinations() {
    let (local, remote) = addresses(false);
    for size in [100usize, 1420] {
        let mut a = fragmenting_side(local, 9993 + size as u64, true);
        withhold_identifiers(&mut a, remote.ip());
        disable_default_route(&mut a, 1, false);
        let data: Vec<u8> = (0..size).map(|i| (i * 3) as u8).collect();
        input_plain(&mut a, 2, &echo(ip(remote.ip(), local.ip()), 0x5150, 3, &data)).unwrap();
        for t in [3, MDL - 1] {
            assert_eq!(a.0.icmp_output(t, &mut vec![0; 8192], |_, _| panic!("held")), Ok(Some(BackendOutcome::WouldBlock)));
            assert_eq!(a.0.icmp_output_counters().unsent, 0);
        }
        let frames = drain_packets(&mut a, MDL + 1).unwrap().unwrap();
        let id = u16::from_be_bytes([frames[0][4], frames[0][5]]);
        assert!(id != 0 && (frames.len() > 1) == (size > 576));
        assert!(frames.iter().all(|f| f.len() <= 576 && f[6] & 0x40 == 0 && u16::from_be_bytes([f[4], f[5]]) == id && ntcp_ip_common::checksum(&f[..20]) == 0));
        assert_eq!(ntcp_icmp::decode_echo(ip(local.ip(), remote.ip()), &reconstruct(&frames).1).unwrap().data, &data[..]);
    }

    // Held reply on disabled path does not block enabled neighbor queued behind it.
    let (mut a, neighbor, _) = held_replies_side(9995);
    input_plain(&mut a, 3, &echo(ip(remote.ip(), local.ip()), 0x6001, 2, &[0x5a; 64])).unwrap();
    input_plain(&mut a, 3, &echo(ip(neighbor, local.ip()), 0x6002, 1, &[0x5a; 64])).unwrap();
    let frames = drain_packets(&mut a, 4).unwrap().unwrap();
    assert_eq!((frames.len(), &frames[0][16..20], frames[0][6] & 0x40 != 0, a.0.icmp_output_pending()), (1, &[198, 51, 100, 7][..], true, 1));
    assert_eq!(a.0.icmp_output(5, &mut vec![0; 8192], |_, _| panic!("held")), Ok(Some(BackendOutcome::WouldBlock)));
    assert_held_replies_leave(&mut a, MDL + 1, &[2]);
}

#[test]
fn held_reply_displacement_and_full_queue_drop_rules() {
    let (local, remote) = addresses(false);
    // D22(a): new reply displaces oldest held reply.
    let (mut a, neighbor, disabled) = held_replies_side(9996);
    hold_three_replies(&mut a, 3);
    assert_eq!(echo_queued_on(&mut a, disabled), 3);
    let before = a.0.icmp_output_counters();
    let req = echo(ip(neighbor, local.ip()), 0x6002, 1, &[0x5a; 64]);
    assert_eq!(a.0.input_icmp(&mut a.1, a.2, 4, &req, None).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued)));
    let after = a.0.icmp_output_counters();
    assert_eq!((after.dropped, after.unsent, after.echo_replies, echo_queued_on(&mut a, disabled)), (before.dropped, before.unsent + 1, before.echo_replies + 1, 2));
    let frames = drain_packets(&mut a, 5).unwrap().unwrap();
    assert_eq!((&frames[0][16..20], frames[0][6] & 0x40 != 0), (&[198, 51, 100, 7][..], true));
    assert_held_replies_leave(&mut a, MDL + 1, &[2, 3]);

    // D22(b): reassembly error displaces oldest held reply.
    let (mut a, neighbor, disabled) = held_replies_side(9997);
    let c = udp(ip(neighbor, local.ip()), (4000, local.port()), &[9; 2000]);
    input_plain(&mut a, 3, &fragments(&c, 33, 1000)[0]).unwrap();
    hold_three_replies(&mut a, 3);
    let before = a.0.icmp_output_counters();
    a.0.service_changes(&mut a.1, 60 * SECOND + 3).unwrap();
    let after = a.0.icmp_output_counters();
    assert_eq!((after.errors, after.dropped, after.unsent, echo_queued_on(&mut a, disabled)), (before.errors + 1, before.dropped, before.unsent + 1, 2));
    let frames = drain_packets(&mut a, 60 * SECOND + 4).unwrap().unwrap();
    assert_eq!((&icmp_payload(&frames[0]).1[..2], frames[0][6] & 0x40 != 0), (&[11, 1][..], true));
    assert_held_replies_leave(&mut a, MDL + 1, &[2, 3]);

    // D22(c)/(d): unattempted or backend-blocked queue drops newcomers.
    for attempted in [false, true] {
        let (mut a, neighbor, disabled) = held_replies_side(9998 + u64::from(attempted));
        let src = if attempted { neighbor } else { remote.ip() };
        for seq in 1..=3 { input_plain(&mut a, 3, &echo(ip(src, local.ip()), 0x6003, seq, &[1; 64])).unwrap(); }
        if attempted {
            for _ in 0..2 {
                assert_eq!(a.0.icmp_output(4, &mut vec![0; 8192], |_, _| BackendOutcome::WouldBlock), Ok(Some(BackendOutcome::WouldBlock)));
            }
        }
        let before = a.0.icmp_output_counters();
        let req = echo(ip(if attempted { remote.ip() } else { neighbor }, local.ip()), 0x6004, 1, &[2; 64]);
        assert_eq!(a.0.input_icmp(&mut a.1, a.2, 5, &req, None).unwrap(), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Dropped)));
        let after = a.0.icmp_output_counters();
        assert_eq!((after.dropped, after.unsent, a.0.icmp_output_pending()), (before.dropped + 1, before.unsent, 3));
        if !attempted { assert_eq!(echo_queued_on(&mut a, disabled), 3); }
    }
}

fn v4(addr: IpAddr) -> core::net::Ipv4Addr {
    match addr { IpAddr::V4(a) => a, IpAddr::V6(_) => unreachable!() }
}

fn reply_message(m: IpMetadata, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 8 + data.len()];
    msg[8..].copy_from_slice(data);
    let n = ntcp_icmp::encode_echo(m, ntcp_icmp::EchoKind::Reply, 0x7007, seq, &mut msg, data.len()).unwrap();
    msg.truncate(n);
    msg
}

fn reply_options(hop: Option<IpAddr>, dst: IpAddr, mark: u8) -> ntcp::EncodedIpv4Options {
    let route = hop.map(|h| ntcp::SourceRoute::new(&[v4(h)], false).unwrap());
    ntcp::EncodedIpv4Options::new(route.as_ref(), v4(dst), &[7, 7, 8, 10, 0, 0, mark, 158, 4, mark, 1]).unwrap()
}

fn sent_v4(frame: &[u8]) -> (&[u8], (u16, bool, bool, usize), &[u8]) {
    let h = usize::from(frame[0] & 15) * 4;
    assert_eq!((frame[0] >> 4, usize::from(u16::from_be_bytes([frame[2], frame[3]])), ntcp_ip_common::checksum(&frame[..h])), (4, frame.len(), 0));
    let flags = u16::from_be_bytes([frame[6], frame[7]]);
    (&frame[..h], (u16::from_be_bytes([frame[4], frame[5]]), flags & 0x4000 != 0, flags & 0x2000 != 0, usize::from(flags & 0x1fff) * 8), &frame[h..])
}

fn queue_reply(a: &mut Side, m: IpMetadata, hop: Option<IpAddr>, mark: u8) -> ntcp::EncodedIpv4Options {
    let opts = reply_options(hop, m.destination, mark);
    assert!(a.0.queue_icmp(m, a.2.link(), &reply_message(m, u16::from(mark), &[mark; 64]), Some(opts)));
    opts
}

#[test]
fn option_bearing_icmp_output_carries_its_options_whole_and_fragmented() {
    let (local, remote) = addresses(false);
    let (hop, from_us) = ("203.0.113.9".parse::<IpAddr>().unwrap(), ip(local.ip(), remote.ip()));
    let mut a = fragmenting_side(local, 10_001, true);
    for (route, size) in [(None, 100), (Some(hop), 100), (None, 1420), (Some(hop), 1420)] {
        let data: Vec<u8> = (0..size).map(|i| (i * 5 + size) as u8).collect();
        let (msg, opts) = (reply_message(from_us, 1, &data), reply_options(route, remote.ip(), 7));
        assert!(a.0.queue_icmp(from_us, a.2.link(), &msg, Some(opts)));
        let frames = drain_packets(&mut a, MDL + 1).unwrap().unwrap();
        assert_eq!(frames.len() > 1, size > 1000);
        let mut copied = [0; 40];
        let n = ntcp::copied_fragment_options(opts.as_bytes(), &mut copied).unwrap();
        assert_eq!(n, if route.is_some() { 12 } else { 4 });
        let first_h = 20 + opts.as_bytes().len();
        if frames.len() > 1 { assert_eq!(frames[0].len(), first_h + ((1024 - first_h) & !7)); }
        let (first_id, mut reasm) = (sent_v4(&frames[0]).1.0, Vec::new());
        for (i, frame) in frames.iter().enumerate() {
            assert!(frame.len() <= 1024);
            let (h, (id, df, more, off), d) = sent_v4(frame);
            assert!(df && h[9] == 1 && &h[12..16] == &v4(local.ip()).octets() && &h[16..20] == &v4(route.unwrap_or(remote.ip())).octets());
            assert_eq!((ntcp_ip::final_destination(frame), &h[20..], more, off, id),
                (Ok(v4(remote.ip())), if i == 0 { opts.as_bytes() } else { &copied[..n] }, i + 1 < frames.len(), reasm.len(), if frames.len() > 1 { first_id } else { 0 }));
            reasm.extend_from_slice(d);
        }
        assert_eq!((&reasm, ntcp_icmp::decode_echo(from_us, &reasm).unwrap().data), (&msg, &data[..]));
    }
    assert_eq!((a.0.icmp_output_counters().unsent, a.0.icmp_output_pending()), (0, 0));
}

#[test]
fn df_clear_source_routed_output_leases_for_the_final_destination() {
    let (local, remote) = addresses(false);
    let (hop, from_us) = ("203.0.113.9".parse::<IpAddr>().unwrap(), ip(local.ip(), remote.ip()));
    let mut a = fragmenting_side(local, 10_002, true);
    disable_default_route(&mut a, MDL, false);
    let opts = reply_options(Some(hop), remote.ip(), 9);
    let mut ids = Vec::new();
    for size in [100usize, 1420] {
        let msg = reply_message(from_us, size as u16, &vec![0x3c; size]);
        assert!(a.0.queue_icmp(from_us, a.2.link(), &msg, Some(opts)));
        let frames = drain_packets(&mut a, MDL + 1).unwrap().unwrap();
        assert_eq!(frames.len() > 1, size > 576);
        let (first_id, mut reasm) = (sent_v4(&frames[0]).1.0, Vec::new());
        for (i, frame) in frames.iter().enumerate() {
            let (h, (id, df, more, off), d) = sent_v4(frame);
            assert!(frame.len() <= 576 && !df && id == first_id && &h[16..20] == &v4(hop).octets());
            assert_eq!((more, off), (i + 1 < frames.len(), reasm.len()));
            if i == 0 { assert_eq!(&h[20..], opts.as_bytes()); }
            reasm.extend_from_slice(d);
        }
        assert_eq!(reasm, msg);
        ids.push(first_id);
    }
    let mut pkt = vec![0; 20 + opts.as_bytes().len() + 8];
    let hdr = ntcp_ip::Header { ip: from_us, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() };
    let len = ntcp_ip::encode_datagram_with_options(&mut pkt, hdr, &opts, 1, 8).unwrap();
    ids.push(a.0.lease_df_clear(MDL + 1, &mut pkt[..len]).unwrap());
    let (h, (id, df, ..), _) = sent_v4(&pkt[..len]);
    assert_eq!((id, df, &h[16..20]), (ids[2], false, &v4(hop).octets()[..]));
    assert!(a.0.queue_icmp(from_us, a.2.link(), &reply_message(from_us, 1, &[1; 32]), None));
    let drained = drain_packets(&mut a, MDL + 1).unwrap().unwrap();
    let (h, (id, df, ..), _) = sent_v4(&drained[0]);
    assert_eq!((h.len(), df), (20, false));
    ids.push(id);
    assert!(ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1)));
}

#[test]
fn queued_options_follow_their_messages_through_hold_rotation_and_displacement() {
    let (local, remote) = addresses(false);
    let (hop, (mut a, neighbor, disabled)) = ("203.0.113.9".parse::<IpAddr>().unwrap(), held_replies_side(10_003));
    let (to_remote, to_neighbor, start) = (ip(local.ip(), remote.ip()), ip(local.ip(), neighbor), a.0.icmp_output_counters());
    let check = |frame: &[u8], m: IpMetadata, opts: &ntcp::EncodedIpv4Options, mark: u8| {
        let (h, (_, df, more, off), msg) = sent_v4(frame);
        assert_eq!((more, off, &h[16..20], &h[20..]), (false, 0, &opts.destination().octets()[..], opts.as_bytes()));
        let r = ntcp_icmp::decode_echo(m, msg).unwrap();
        assert_eq!((r.sequence, r.data), (u16::from(mark), &[mark; 64][..]));
        df
    };
    let routed = queue_reply(&mut a, to_remote, Some(hop), 10);
    assert_eq!(echo_queued_on(&mut a, disabled), 0);
    assert!(check(&drain_packets(&mut a, 3).unwrap().unwrap()[0], to_remote, &routed, 10));

    let c = udp(ip(neighbor, local.ip()), (4000, local.port()), &[9; 2000]);
    input_plain(&mut a, 3, &fragments(&c, 33, 1000)[0]).unwrap();
    let mut sent = std::collections::BTreeMap::new();
    for mark in 1..=3 { sent.insert(mark, queue_reply(&mut a, to_remote, None, mark)); }
    assert_eq!(a.0.icmp_output(4, &mut vec![0; 8192], |_, _| panic!("held")), Ok(Some(BackendOutcome::WouldBlock)));

    let newcomer = queue_reply(&mut a, to_neighbor, Some(hop), 4);
    assert_eq!((a.0.icmp_output_counters().unsent, echo_queued_on(&mut a, disabled)), (start.unsent + 1, 2));
    let frames = drain_packets(&mut a, 5).unwrap().unwrap();
    assert!(check(&frames[0], to_neighbor, &newcomer, 4) && ntcp_ip::final_destination(&frames[0]) == Ok(v4(neighbor)));

    sent.insert(5, queue_reply(&mut a, to_remote, None, 5));
    assert_eq!(a.0.icmp_output(6, &mut vec![0; 8192], |_, _| panic!("held")), Ok(Some(BackendOutcome::WouldBlock)));
    a.0.service_changes(&mut a.1, 60 * SECOND + 3).unwrap();
    assert_eq!((a.0.icmp_output_counters().unsent, echo_queued_on(&mut a, disabled)), (start.unsent + 2, 2));
    let drained = drain_packets(&mut a, 60 * SECOND + 4).unwrap().unwrap();
    let (h, (_, df, ..), msg) = sent_v4(&drained[0]);
    assert_eq!((h.len(), df, &msg[..2]), (20, true, &[11, 1][..]));
    for mark in [3, 5] {
        assert!(!check(&drain_packets(&mut a, MDL + 1).unwrap().unwrap()[0], to_remote, &sent[&mark], mark));
    }
    assert_eq!(drain_packets(&mut a, MDL + 1), Ok(None));
}

const HOP_A: [u8; 4] = [203, 0, 113, 8];
const HOP_B: [u8; 4] = [203, 0, 113, 9];
const RR: [u8; 11] = [7, 11, 8, 198, 51, 100, 1, 0, 0, 0, 0];
const RR_RECORDED: [u8; 11] = [7, 11, 12, 198, 51, 100, 1, 192, 0, 2, 1];
const TS: [u8; 16] = [68, 16, 9, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0];
const TS_RECORDED: [u8; 16] = [68, 16, 13, 0, 0, 0, 0, 5, 0x80, 0, 0, 0x55, 0, 0, 0, 0];

#[derive(Default)]
struct Samples { calls: usize }
impl ntcp::Ipv4TimestampProvider for Samples {
    fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> {
        self.calls += 1;
        Some(ntcp::Ipv4Timestamp::nonstandard(0x55))
    }
}

fn receive_profile(a: &mut Side, interpretation: bool, source_routes: bool) {
    a.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation, source_routes };
}

fn with_padded_v4_options(frame: &[u8], opts: &[u8]) -> Vec<u8> {
    let mut area = opts.to_vec();
    area.resize(opts.len().div_ceil(4) * 4, 0);
    super::common::with_ipv4_options(frame, &area)
}

fn echo_input(a: &mut Side, now: u64, frame: &[u8], clock: &mut Samples) -> Option<EchoDisposition> {
    let mut out = vec![0; 8192];
    let Received::Datagram(d) = a.0.receive(a.2, now, frame, false, &mut out).unwrap() else { return None; };
    let proc = a.0.process(d, Some(clock)).unwrap();
    match a.0.input_icmp_datagram(&mut a.1, now, proc).unwrap() {
        IcmpDispatch::Completed(IcmpOutcome::Echo(disp)) => Some(disp),
        other => panic!("{other:?}"),
    }
}

fn routes(strict: bool, recorded: &[[u8; 4]], legacy: Option<IpAddr>) -> (Vec<u8>, Vec<u8>, [u8; 4]) {
    let mut entries: Vec<[u8; 4]> = legacy.map(|s| v4(s).octets()).into_iter().collect();
    entries.extend_from_slice(recorded);
    let len = (3 + 4 * entries.len()) as u8;
    let mut received = vec![if strict { 137 } else { 131 }, len, len + 1];
    received.extend(entries.iter().flatten());
    let rev: Vec<[u8; 4]> = recorded.iter().rev().copied().collect();
    (received, rev[1..].iter().flatten().copied().collect(), rev[0])
}

#[test]
fn echo_replies_continue_processed_options_and_reverse_source_routes() {
    let (local, remote) = addresses(false);
    let (to_us, from_us, mut id) = (ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()), 10_100);
    for interpretation in [true, false] {
        for route in 0..4 {
            for carried in 0..3 {
                id += 1;
                let mut a = fragmenting_side(local, id, true);
                receive_profile(&mut a, interpretation, true);
                let (rec_route, reply_hops, first_hop) = match route {
                    0 => (Vec::new(), Vec::new(), v4(remote.ip()).octets()),
                    1 => routes(false, &[HOP_A, HOP_B], None),
                    2 => routes(true, &[HOP_A, HOP_B], None),
                    _ => routes(false, &[HOP_A], Some(remote.ip())),
                };
                let (rr, ts) = (carried != 1, carried != 0);
                let (mut opts, mut expected) = (rec_route.clone(), Vec::new());
                if route != 0 {
                    expected.extend_from_slice(&[rec_route[0], 3 + 4 * (reply_hops.len() as u8 / 4 + 1), 4]);
                    expected.extend_from_slice(&reply_hops);
                    expected.extend_from_slice(&v4(remote.ip()).octets());
                }
                if rr { opts.extend_from_slice(&RR); }
                if ts { opts.extend_from_slice(&TS); }
                opts.extend_from_slice(&[30, 2]);
                if interpretation {
                    if rr { expected.extend_from_slice(&RR_RECORDED); }
                    if ts { expected.extend_from_slice(&TS_RECORDED); }
                }
                expected.resize(expected.len().div_ceil(4) * 4, 0);
                let data: Vec<u8> = (0..64).map(|i| (i * 3 + carried) as u8).collect();
                let frame = with_padded_v4_options(&echo(to_us, 0x5e5e, 7, &data), &opts);
                let mut clock = Samples::default();
                assert_eq!(echo_input(&mut a, 1, &frame, &mut clock), Some(EchoDisposition::Queued));
                assert_eq!(clock.calls, usize::from(interpretation && ts));
                let mut blocked = Vec::new();
                assert_eq!(a.0.icmp_output(1, &mut vec![0; 8192], |_, b| { blocked.push(b.to_vec()); BackendOutcome::WouldBlock }), Ok(Some(BackendOutcome::WouldBlock)));
                let frames = drain_packets(&mut a, 2).unwrap().unwrap();
                assert_eq!((&frames, frames.len()), (&blocked, 1));
                let (h, (_, df, more, off), msg) = sent_v4(&frames[0]);
                assert!(df && !more && off == 0 && &h[16..20] == &first_hop && &h[20..] == &expected[..]);
                assert_eq!((ntcp_ip::final_destination(&frames[0]), clock.calls), (Ok(v4(remote.ip())), usize::from(interpretation && ts)));
                let reply = ntcp_icmp::decode_echo(from_us, msg).unwrap();
                assert_eq!((reply.kind, reply.identifier, reply.sequence, reply.data), (ntcp_icmp::EchoKind::Reply, 0x5e5e, 7, &data[..]));
            }
        }
    }
}

#[test]
fn echo_option_edge_cases_maximal_fragmented_unauthorized_and_held() {
    let (local, remote) = addresses(false);
    let to_us = ip(remote.ip(), local.ip());
    // Maximal 40-octet option areas (9-hop strict/loose, 8-hop legacy, route+RR+TS).
    let hops: Vec<[u8; 4]> = (1..=9).map(|n| [203, 0, 113, n]).collect();
    let mut cases = Vec::new();
    for strict in [false, true] {
        cases.push((routes(strict, &hops, None).0, 9u8, hops[8]));
        cases.push((routes(strict, &hops[..8], Some(remote.ip())).0, 8, hops[7]));
    }
    cases.push(([&routes(false, &[HOP_A, HOP_B], None).0[..], &RR, &TS, &[30, 2]].concat(), 2, HOP_B));
    for (n, (opts, rev, first_hop)) in cases.into_iter().enumerate() {
        assert_eq!(opts.len().div_ceil(4) * 4, 40);
        let mut a = fragmenting_side(local, 10_200 + n as u64, true);
        receive_profile(&mut a, true, true);
        let frame = with_padded_v4_options(&echo(to_us, 1, n as u16, &[n as u8; 32]), &opts);
        assert_eq!(echo_input(&mut a, 1, &frame, &mut Samples::default()), Some(EchoDisposition::Queued));
        let drained = drain_packets(&mut a, 2).unwrap().unwrap();
        let (h, ..) = sent_v4(&drained[0]);
        assert!(h.len() <= 60 && &h[16..20] == &first_hop && &h[20..23] == &[opts[0], 3 + 4 * rev, 4]);
        assert_eq!(ntcp_ip::final_destination(h), Ok(v4(remote.ip())));
    }

    // Fragmented option-bearing reply copies only route into later fragments.
    let mut a = fragmenting_side(local, 10_300, true);
    receive_profile(&mut a, true, true);
    let opts = [&routes(false, &[HOP_A, HOP_B], None).0[..], &RR, &TS, &[30, 2]].concat();
    let data: Vec<u8> = (0..1400).map(|i| (i * 7) as u8).collect();
    let mut clock = Samples::default();
    assert_eq!(echo_input(&mut a, MDL + 1, &with_padded_v4_options(&echo(to_us, 2, 3, &data), &opts), &mut clock), Some(EchoDisposition::Queued));
    let frames = drain_packets(&mut a, MDL + 1).unwrap().unwrap();
    let (first_route, first_id, mut reasm) = ([131, 11, 4, 203, 0, 113, 8, 192, 0, 2, 2, 0], sent_v4(&frames[0]).1.0, Vec::new());
    for (i, frame) in frames.iter().enumerate() {
        let (h, (id, df, more, off), d) = sent_v4(frame);
        assert!(frame.len() <= 1024 && df && (id, more, off, &h[16..20]) == (first_id, i + 1 < frames.len(), reasm.len(), &HOP_B[..]));
        if i == 0 { assert_eq!((&h[20..31], &h[31..42], &h[42..58], &h[58..]), (&first_route[..11], &RR_RECORDED[..], &TS_RECORDED[..], &[0, 0][..])); }
        else { assert_eq!(&h[20..], &first_route); }
        reasm.extend_from_slice(d);
    }
    assert_eq!((ntcp_icmp::decode_echo(ip(local.ip(), remote.ip()), &reasm).unwrap().data, clock.calls), (&data[..], 1));

    // Unauthorized return route counted & dropped; allowed route answered.
    let mut a = managed_limited(local, 10_400, config(2), false, None, Some(IpAddr::from(HOP_B)), |p, l| {
        let (p, mut l) = managed_icmp_output_limits(p, l, STD_ICMP_OUT).unwrap();
        l.reassembly = STD_REASSEMBLY;
        (p, l, 1)
    });
    receive_profile(&mut a, true, true);
    let req = echo(to_us, 4, 4, &[4; 16]);
    for strict in [false, true] {
        let f = with_padded_v4_options(&req, &[&routes(strict, &[HOP_A, HOP_B], None).0[..], &RR].concat());
        assert_eq!(echo_input(&mut a, 1, &f, &mut Samples::default()), Some(EchoDisposition::UnauthorizedRoute));
        assert_eq!(input_plain(&mut a, 1, &f), Ok(ntcp::InputDisposition::Dropped));
    }
    let c = a.0.icmp_output_counters();
    assert_eq!((c.unauthorized_routes, c.echo_replies, c.dropped, a.0.icmp_output_pending()), (4, 0, 0, 0));
    for strict in [false, true] {
        let r = routes(strict, &[[203, 0, 113, 7], HOP_A], None).0;
        assert_eq!(echo_input(&mut a, 2, &with_padded_v4_options(&req, &r), &mut Samples::default()), Some(EchoDisposition::Queued));
        let drained = drain_packets(&mut a, 2).unwrap().unwrap();
        let (h, ..) = sent_v4(&drained[0]);
        assert_eq!((&h[16..20], h[20]), (&HOP_A[..], r[0]));
    }

    // Held DF-clear reply keeps recorded options sampled once.
    let (mut a, _, _) = held_replies_side(10_500);
    let mut clock = Samples::default();
    let f = with_padded_v4_options(&echo(to_us, 5, 5, &[5; 64]), &[&RR[..], &TS].concat());
    assert_eq!(echo_input(&mut a, 3, &f, &mut clock), Some(EchoDisposition::Queued));
    assert_eq!(a.0.icmp_output(4, &mut vec![0; 8192], |_, _| panic!("held")), Ok(Some(BackendOutcome::WouldBlock)));
    let drained = drain_packets(&mut a, MDL + 1).unwrap().unwrap();
    let (h, (id, df, ..), _) = sent_v4(&drained[0]);
    assert!(!df && id != 0 && &h[20..] == &[&RR_RECORDED[..], &TS_RECORDED, &[0]].concat()[..] && clock.calls == 1);
}

#[test]
fn reassembled_neighbor_discovery_is_refused_by_its_fragment_provenance() {
    let (local, remote) = addresses(true);
    let mut a = side(local, 74, &config(2), STD_ICMP_OUT);
    let to_us = ip(remote.ip(), local.ip());
    let IpAddr::V6(target) = remote.ip() else { panic!() };
    let mut msg = [0; 32];
    ntcp_icmp::encode_advertisement(to_us, ntcp_icmp::NeighborAdvertisement {
        router: false, solicited: true, override_: true, target, target_link_layer: Some([2, 0, 0, 0, 0, 9]),
    }, &mut msg).unwrap();
    let mut out = vec![0; 4200];
    assert!(matches!(a.0.receive(a.2, 1, &raw_fragment6(to_us, 58, 5, 0, true, &msg[..16]), false, &mut out), Ok(Received::Held)));
    let f2 = raw_fragment6(to_us, 58, 5, 16, false, &msg[16..]);
    let Ok(Received::Datagram(d)) = a.0.receive(a.2, 1, &f2, false, &mut out) else { panic!() };
    let proc = a.0.process(d, None).unwrap();
    assert!(proc.reassembled() && proc.contained_fragment_header());
    assert_eq!(a.0.input_icmp_datagram(&mut a.1, 1, proc).map(|_| ()), Err(Error::Codec(ntcp_ip::Error::FragmentationUnsupported)));
}
