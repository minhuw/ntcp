use super::common::{
    MDL, SECOND, STD_ICMP_OUT, STD_REASSEMBLY, STD_UDP, Side, admin_set_path, admin_set_route,
    apol, drain_icmp as drain, drain_icmp_frames as drain_pkts, echo_packet, fragment_packet as frags,
    icmp_in, icmp_payload, input_plain, ip_meta as ip, make_side_ex, open_udp, p_snap, pair_with,
    raw_frag6, read_all, route_of, seal_ipv4, std_datagrams, svc, udp_datagram as udp, unscoped,
    v4_addr as v4, with_ipv4_options,
};
use super::*;

fn echo(m: IpMetadata, id: u16, seq: u16, d: &[u8]) -> Vec<u8> { echo_packet(m, ntcp_icmp::EchoKind::Request, id, seq, d) }
fn side(local: SocketAddr, id: u64, cfg: &EndpointConfig, out: IcmpOutputLimits) -> Side { make_side_ex(local, id, cfg.clone(), DatagramLimits::default(), STD_UDP, out, STD_REASSEMBLY, false) }
fn frag_side(local: SocketAddr, id: u64, cap: bool, start: bool) -> Side { make_side_ex(local, id, config(2), std_datagrams(1024, cap, 0), STD_UDP, STD_ICMP_OUT, STD_REASSEMBLY, start) }
fn disable_default(a: &mut Side, now: u64, v6: bool) {
    let cap = a.0.administration();
    let r = a.0.admin_select_route(&cap, path::IpPrefix::new(if v6 { "::" } else { "0.0.0.0" }.parse().unwrap(), 0).unwrap()).unwrap();
    admin_set_route(a, now, r, apol(true, None));
}
fn reconstruct(frames: &[Vec<u8>]) -> (IpMetadata, Vec<u8>, Vec<(usize, bool, Option<u32>)>) {
    let (mut data, mut shape, mut outer) = (Vec::new(), Vec::new(), None);
    for (i, f) in frames.iter().enumerate() {
        let (m, off, more, id, pay, df) = if f[0] >> 4 == 6 {
            let p = ntcp_ip6::parse_fragment(f).unwrap();
            let (o, m, id) = p.fragment.map_or((0, false, None), |x| (usize::from(x.offset), x.more_fragments, Some(x.identification)));
            (p.ip, o, m, id, p.payload, false)
        } else {
            let p = ntcp_ip::parse_fragment(f, false).unwrap();
            let x = p.fragmentation;
            (p.ip, usize::from(x.offset), x.more_fragments, (x.more_fragments || x.offset != 0).then_some(u32::from(x.identification)), p.payload, x.dont_fragment)
        };
        assert_eq!((off, more), (data.len(), i + 1 != frames.len()));
        outer = Some(m); data.extend_from_slice(pay); shape.push((f.len(), df, id));
    }
    (outer.unwrap(), data, shape)
}
fn withhold_ids(a: &mut Side, dst: IpAddr) {
    let local = addresses(false).0.ip();
    let mut n = 0;
    while a.0.lease_identification(0, local, dst, 1).is_ok() { n += 1; }
    assert!(n == 65536 && matches!(a.0.lease_identification(0, local, dst, 1), Err(IdentifierBackpressure::Exhausted { .. })));
}
fn held_side(id: u64) -> (Side, IpAddr, path::PathId) {
    let ((local, remote), nb) = (addresses(false), "198.51.100.7".parse().unwrap());
    let mut a = frag_side(local, id, true, true);
    withhold_ids(&mut a, remote.ip());
    input_plain(&mut a, 1, &echo(ip(remote.ip(), local.ip()), 0x6001, 0, &[0x5a; 64])).unwrap();
    assert_eq!(drain_pkts(&mut a, 1).unwrap().unwrap().len(), 1);
    let cap = a.0.administration();
    let target = a.0.admin_paths(&cap).unwrap().find(|p| p.snapshot.key().destination().address() == remote.ip()).unwrap().snapshot.path();
    admin_set_path(&mut a, 2, target, apol(true, None)).unwrap();
    (a, nb, target)
}
fn echo_queued_on(a: &mut Side, path: path::PathId) -> usize {
    let cap = a.0.administration();
    a.0.admin_clients(&cap, &a.1, path).unwrap().find_map(|c| match c.client { AdminClient::Echo { queued } => Some(queued), _ => None }).unwrap()
}
fn sent_v4(f: &[u8]) -> (&[u8], (u16, bool, bool, usize), &[u8]) {
    let (h, fl) = (usize::from(f[0] & 15) * 4, u16::from_be_bytes([f[6], f[7]]));
    assert_eq!((f[0] >> 4, usize::from(u16::from_be_bytes([f[2], f[3]])), ntcp_ip_common::checksum(&f[..h])), (4, f.len(), 0));
    (&f[..h], (u16::from_be_bytes([f[4], f[5]]), fl & 0x4000 != 0, fl & 0x2000 != 0, usize::from(fl & 0x1fff) * 8), &f[h..])
}
fn assert_held_leave(a: &mut Side, now: u64, seqs: &[u16]) {
    let ((local, remote), mut ids) = (addresses(false), Vec::new());
    for &seq in seqs {
        let fs = drain_pkts(a, now).unwrap().unwrap();
        let (h, (id, df, ..), msg) = sent_v4(&fs[0]);
        assert!(fs.len() == 1 && !df && id != 0 && !ids.contains(&id) && &h[16..20] == &v4(remote.ip()).octets());
        ids.push(id);
        assert_eq!(ntcp_icmp::decode_echo(ip(local.ip(), remote.ip()), msg).unwrap().sequence, seq);
    }
    assert_eq!(drain_pkts(a, now), Ok(None));
}
fn reply_msg(m: IpMetadata, seq: u16, d: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 8 + d.len()]; msg[8..].copy_from_slice(d);
    let n = ntcp_icmp::encode_echo(m, ntcp_icmp::EchoKind::Reply, 0x7007, seq, &mut msg, d.len()).unwrap();
    msg.truncate(n); msg
}
fn reply_opts(hop: Option<IpAddr>, dst: IpAddr, mark: u8) -> ntcp::EncodedIpv4Options {
    let r = hop.map(|h| ntcp::SourceRoute::new(&[v4(h)], false).unwrap());
    ntcp::EncodedIpv4Options::new(r.as_ref(), v4(dst), &[7, 7, 8, 10, 0, 0, mark, 158, 4, mark, 1]).unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc4443#section-4.2
//= type=test
//# Every node MUST implement an ICMPv6 Echo responder function that receives
//# Echo Requests and originates corresponding Echo Replies.
//= https://www.rfc-editor.org/rfc/rfc4443#section-4.2
//= type=test
//# The source address of an Echo Reply sent in response to a unicast Echo
//# Request message MUST be the same as the destination address of that Echo
//# Request message.
#[test]
fn fragmented_udp_tcp_and_echo_ingress() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let (to_us, from_us) = (ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()));
        // Fragmented UDP: out-of-order reassembly, bad checksum drop, 2-slot queue overflow.
        let mut a = side(local, 61, &cfg, STD_ICMP_OUT);
        let flow = open_udp(&mut a, local, None, 0);
        let pay: Vec<u8> = (0..3000).map(|i| (i * 7) as u8).collect();
        let complete = udp(to_us, (remote.port(), local.port()), &pay);
        let pcs = frags(&complete, 7, 1200);
        let mut buf = vec![0; 4000];
        for p in pcs[1..].iter().rev() { assert!(input_plain(&mut a, 1, p).is_ok() && a.0.udp_receive(flow, &mut buf).unwrap().is_none()); }
        assert_eq!((input_plain(&mut a, 2, &pcs[0]), a.0.udp_receive(flow, &mut buf).unwrap(), &buf[..pay.len()], a.0.reassembly_counters().completed), (Ok(ntcp::InputDisposition::Processed), Some((remote, pay.len())), &pay[..], 1));
        let mut corrupt = complete.clone(); *corrupt.last_mut().unwrap() ^= 1;
        let cp = frags(&corrupt, 8, 1200);
        for p in &cp[..2] { input_plain(&mut a, 3, p).unwrap(); }
        assert_eq!((input_plain(&mut a, 3, &cp[2]), a.0.udp_receive(flow, &mut buf).unwrap()), (Ok(ntcp::InputDisposition::Dropped), None));
        for id in [9, 10, 11] { for p in frags(&complete, id, 1200) { input_plain(&mut a, 4, &p).unwrap(); } }
        assert!(a.0.reassembly_counters().completed == 5 && a.0.udp_receive(flow, &mut buf).unwrap().is_some() && a.0.udp_receive(flow, &mut buf).unwrap().is_some() && a.0.udp_receive(flow, &mut buf).unwrap().is_none());

        // Fragmented TCP reaches Endpoint out-of-order.
        let (mut b, mut a, id, child, now) = pair_with(managed(remote, 64, cfg.clone()), side(local, 63, &cfg, STD_ICMP_OUT), &cfg, 0, remote, local);
        b.1.write(id, &[5; 1400]).unwrap();
        let mut pcs = frags(&emit(&mut b.0, &mut b.1, now + 10).unwrap(), 11, if v6 { 512 } else { 8 });
        pcs.rotate_left(1);
        for p in &pcs { input_plain(&mut a, now + 11, p).unwrap(); }
        assert_eq!((read_all(&mut a, child), a.0.reassembly_counters().completed), (vec![5; 1400], 1));

        // Echo requests: whole/input_icmp/fragmented, queue overflow, oversized, corrupt, disabled & blocked backends.
        let mut a = side(local, 65, &cfg, STD_ICMP_OUT);
        let data: Vec<u8> = (0..900).map(|i| (i * 13) as u8).collect();
        let req = echo(to_us, 0x1234, 77, &data);
        assert_eq!((input_plain(&mut a, 1, &req), icmp_in(&mut a, 1, &req)), (Ok(ntcp::InputDisposition::Processed), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))));
        for p in frags(&req, 21, 304) { input_plain(&mut a, 2, &p).unwrap(); }
        let replies = drain(&mut a, 3);
        assert_eq!((replies.len(), a.0.icmp_output_counters().echo_replies), (3, 3));
        for r in &replies {
            let (outer, msg) = icmp_payload(r);
            let dec = ntcp_icmp::decode_echo(outer, msg).unwrap();
            assert!((outer, dec.kind, dec.identifier, dec.sequence, dec.data) == (from_us, ntcp_icmp::EchoKind::Reply, 0x1234, 77, &data[..]) && (v6 || r[6] & 0x40 == 0x40));
        }
        for seq in 0..4 { input_plain(&mut a, 4, &echo(to_us, 1, seq, &data)).unwrap(); }
        assert_eq!((a.0.icmp_output_pending(), a.0.icmp_output_counters().dropped, drain(&mut a, 5).len()), (3, 1, 3));
        for p in frags(&echo(to_us, 2, 2, &[3; 2000]), 22, 1200) { input_plain(&mut a, 6, &p).unwrap(); }
        let mut corrupt = echo(to_us, 3, 3, &data); *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!((a.0.icmp_output(7, &mut vec![0; 8192], |_, _| panic!()), a.0.icmp_output_counters().unsent, input_plain(&mut a, 8, &corrupt).is_err(), a.0.icmp_output_pending()), (Err(Error::Unsupported), 1, true, 0));

        let small = echo(to_us, 4, 4, &[1; 64]);
        let mut off = side(local, 67, &cfg, IcmpOutputLimits::default());
        assert_eq!((input_plain(&mut off, 1, &small), off.0.icmp_output_pending()), (Ok(ntcp::InputDisposition::Dropped), 0));
        input_plain(&mut a, 9, &small).unwrap();
        assert_eq!((a.0.icmp_output(10, &mut vec![0; 8192], |e, _| { assert_eq!(e.link, a.2.link()); BackendOutcome::WouldBlock }), a.0.icmp_output_pending(), drain(&mut a, 11).len()), (Ok(Some(BackendOutcome::WouldBlock)), 1, 1));
        input_plain(&mut a, 12, &small).unwrap();
        let src = a.0.paths().local_source(unscoped(local.ip()), a.2.link()).unwrap();
        a.0.remove_source_owner(src, a.2.link()).unwrap();
        assert!(a.0.icmp_output(13, &mut vec![0; 8192], |_, _| unreachable!()).is_err() && a.0.icmp_output_counters().unsent == 2);
    }
}

#[test]
fn header_checksums_base_profile_retention_retirement_and_reassembly_errors() {
    let mut out = vec![0; 8192];
    // IPv4 header checksum verified once; BaseHeader refuses v6 extensions & reassembled ND.
    let (local4, remote4) = addresses(false);
    let mut a = side(local4, 73, &config(2), STD_ICMP_OUT);
    let req = echo(ip(remote4.ip(), local4.ip()), 0x55, 1, &[4; 600]);
    let (mut corrupt, mut longer, mut low_ihl) = (req.clone(), req.clone(), req.clone());
    (corrupt[10] ^= 0x20, longer.push(0), low_ihl[0] = 0x44);
    let csum_err = Err(Error::Codec(ntcp_ip::Error::Checksum));
    assert_eq!((a.0.receive(a.2, 1, &corrupt, false, &mut out).map(|_| ()), a.0.input_icmp(&mut a.1, a.2, 1, &corrupt, None).map(|_| ())), (csum_err, csum_err));
    let pcs = frags(&req, 51, 304);
    for mut p in pcs.clone() { p[10] ^= 0x20; assert_eq!(a.0.receive(a.2, 1, &p, false, &mut out).map(|_| ()), csum_err); }
    assert_eq!((a.0.reassembly_counters().completed, a.0.ipv4_header_errors()), (0, 2 + pcs.len() as u64));
    for (f, inc) in [(&req[..19], 1), (&low_ihl[..], 1), (&longer[..], 0), (&req[..req.len() - 1], 0)] {
        let before = a.0.ipv4_header_errors();
        assert!(a.0.receive(a.2, 1, f, false, &mut out).is_err() && a.0.ipv4_header_errors() == before + inc);
    }
    let errs = a.0.ipv4_header_errors();
    let Received::Datagram(d) = a.0.receive(a.2, 1, &req, false, &mut out).unwrap() else { panic!() };
    assert!(a.0.process(d.envelope().datagram(&corrupt).unwrap(), None).is_ok() && a.0.process(d, None).is_ok() && (a.0.icmp_output_pending(), a.0.ipv4_header_errors()) == (0, errs));

    let ((local6, remote6), refused) = (addresses(true), Error::Codec(ntcp_ip6::Error::ExtensionsUnsupported));
    let (to6, mut a) = (ip(remote6.ip(), local6.ip()), side(local6, 66, &config(2), STD_ICMP_OUT));
    let req6 = echo(to6, 0x1234, 78, &[0x5a; 900]);
    let add_dopt = |p: &[u8]| {
        let mut o = p[..40].to_vec(); o.extend_from_slice(&[p[6], 0, 1, 4, 0, 0, 0, 0]); o.extend_from_slice(&p[40..]); o[6] = 60;
        let plen = u16::from_be_bytes([o[4], o[5]]) + 8; o[4..6].copy_from_slice(&plen.to_be_bytes()); o
    };
    assert_eq!((input_plain(&mut a, 1, &add_dopt(&req6)), a.0.input_icmp(&mut a.1, a.2, 1, &add_dopt(&req6), None).unwrap_err()), (Err(refused), refused));
    for p in frags(&req6, 22, 304) { assert_eq!(input_plain(&mut a, 2, &add_dopt(&p)), Err(refused)); }
    assert!(drain(&mut a, 3).is_empty() && input_plain(&mut a, 4, &req6).is_ok() && drain(&mut a, 5).len() == 1);
    let mut msg = [0; 32];
    ntcp_icmp::encode_advertisement(to6, ntcp_icmp::NeighborAdvertisement { router: false, solicited: true, override_: true, target: super::common::v6_addr(remote6.ip()), target_link_layer: Some([2, 0, 0, 0, 0, 9]) }, &mut msg).unwrap();
    assert!(matches!(a.0.receive(a.2, 6, &raw_frag6(to6, 58, 5, 0, true, &msg[..16]), false, &mut out), Ok(Received::Held)));
    let f2 = raw_frag6(to6, 58, 5, 16, false, &msg[16..]);
    let Ok(Received::Datagram(d)) = a.0.receive(a.2, 6, &f2, false, &mut out) else { panic!() };
    let proc = a.0.process(d, None).unwrap();
    assert!(proc.reassembled() && proc.contained_fragment_header() && a.0.input_icmp_datagram(&mut a.1, 6, proc).map(|_| ()) == Err(Error::Codec(ntcp_ip::Error::FragmentationUnsupported)));

    // Retention, atomic v6 bypass, retirement, expiry Time Exceeded, Parameter Problems & abandoned v6 suppression.
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let mut a = side(local, 71, &config(2), STD_ICMP_OUT);
        let flow = open_udp(&mut a, local, None, 0);
        let complete = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &[6; 2500]);
        let mut retained = None;
        for p in frags(&complete, 41, 1200) {
            if let Received::Datagram(d) = a.0.receive(a.2, 1, &p, false, &mut out).unwrap() {
                let (b, fx) = (d.bytes(), if v6 { 40 } else { 4 });
                assert_eq!((a.0.reassembly_counters().completed, b.len(), &b[..fx], &b[if v6 { 40 } else { 12 }..]), (1, complete.len(), &complete[..fx], &complete[if v6 { 40 } else { 12 }..]));
                retained = Some((d.envelope(), b.to_vec()));
            }
        }
        let (env, bytes) = retained.unwrap();
        input_plain(&mut a, 2, &frags(&complete, 42, 1200)[0]).unwrap();
        assert!(env.datagram(&bytes[1..]).is_none());
        let proc = a.0.process(env.datagram(&bytes).unwrap(), None).unwrap();
        assert_eq!((a.0.decode_datagram(proc).unwrap().protocol, a.0.input_datagram(&mut a.1, 3, proc, RxPacketMetadata::default(), 0), a.0.udp_receive(flow, &mut vec![0; 4000]).unwrap()), (17, Ok(ntcp::InputDisposition::Processed), Some((remote, 2500))));
        if v6 {
            let before = a.0.reassembly_counters();
            let f0 = raw_frag6(ip(remote.ip(), local.ip()), 17, 5, 0, false, &complete[40..]);
            let Received::Datagram(d) = a.0.receive(a.2, 4, &f0, false, &mut out).unwrap() else { panic!() };
            assert_eq!((a.0.reassembly_counters(), d.bytes()), (before, &complete[..]));
        }
        svc(&mut a, 5);
        assert_eq!(a.0.reassembly_counters().retired, 0);
        let src = a.0.paths().local_source(unscoped(local.ip()), a.2.link()).unwrap();
        a.0.remove_source_owner(src, a.2.link()).unwrap();
        svc(&mut a, 6);
        assert_eq!((a.0.reassembly_counters().retired, a.0.next_reassembly_deadline(), a.0.icmp_output_pending()), (1, None, 0));

        let mut a = side(local, 69, &config(2), STD_ICMP_OUT);
        let c = udp(ip(remote.ip(), local.ip()), (remote.port(), local.port()), &[9; 2000]);
        let pcs = frags(&c, 31, 1000);
        input_plain(&mut a, 0, &pcs[0]).unwrap(); input_plain(&mut a, 0, &frags(&c, 32, 1000)[1]).unwrap();
        svc(&mut a, 60 * SECOND - 1);
        assert_eq!((a.0.icmp_output_pending(), a.0.next_reassembly_deadline()), (0, Some(60 * SECOND)));
        svc(&mut a, 60 * SECOND);
        let sent = drain(&mut a, 60 * SECOND);
        let (outer, msg) = icmp_payload(&sent[0]);
        assert_eq!((a.0.reassembly_counters().expired, sent.len(), outer, &msg[..2], &msg[8..48]), (2, 1, ip(local.ip(), remote.ip()), if v6 { &[3, 1][..] } else { &[11, 1][..] }, &pcs[0][..40]));
        let mut mis = pcs[0].clone(); mis.pop();
        let ml = mis.len();
        if v6 { mis[4..6].copy_from_slice(&((ml - 40) as u16).to_be_bytes()); } else { mis[2..4].copy_from_slice(&(ml as u16).to_be_bytes()); seal_ipv4(&mut mis); }
        assert!(matches!(a.0.receive(a.2, 1, &mis, true, &mut out), Ok(Received::Discarded)) && a.0.icmp_output_pending() == 0 && matches!(a.0.receive(a.2, 1, &mis, false, &mut out), Ok(Received::Discarded)));
        if v6 { let s = drain(&mut a, 61 * SECOND); assert_eq!((s.len(), &icmp_payload(&s[0]).1[..2], &icmp_payload(&s[0]).1[4..8]), (1, &[4, 0][..], &4u32.to_be_bytes()[..])); }
        else { assert_eq!(a.0.icmp_output_pending(), 0); }
    }
    // 508B fragmented IPv4 Time Exceeded + abandoned IPv6 datagram suppression until marker expiry.
    let mut a = frag_side(local4, 9994, false, true);
    a.0.set_link_mtu(a.2.link(), 508).unwrap();
    let p0 = frags(&udp(ip(remote4.ip(), local4.ip()), (remote4.port(), local4.port()), &[9; 2000]), 34, 1000).remove(0);
    input_plain(&mut a, MDL, &p0).unwrap(); svc(&mut a, MDL + 60 * SECOND);
    let fs = drain_pkts(&mut a, MDL + 60 * SECOND).unwrap().unwrap();
    let (outer, msg, _) = reconstruct(&fs);
    assert!(fs.len() == 2 && fs.iter().all(|f| f.len() <= 508 && ntcp_ip_common::checksum(&f[..20]) == 0) && (outer, &msg[..2], msg.len(), &msg[8..], ntcp_ip_common::checksum(&msg)) == (ip(local4.ip(), remote4.ip()), &[11, 1][..], 556, &p0[..548], 0));

    let (mut a, c6) = (side(local6, 73, &config(2), STD_ICMP_OUT), udp(to6, (remote6.port(), local6.port()), &[9; 2000]));
    let chk = |id| [raw_frag6(to6, 17, id, 1000, true, &[1; 999]), raw_frag6(to6, 17, id, 65528, false, &[1; 16]), raw_frag6(to6, 6, id, 0, true, &[1; 8])];
    let mut rcv = |s: &mut Side, t, f: &[u8]| matches!(s.0.receive(s.2, t, f, false, &mut out).unwrap(), Received::Held);
    let probs = |s: &mut Side, t| -> Vec<(u8, u8, u32)> { drain(s, t).iter().map(|p| { let (_, m) = icmp_payload(p); (m[0], m[1], u32::from_be_bytes(m[4..8].try_into().unwrap())) }).collect() };
    for f in chk(34) { assert!(!rcv(&mut a, 0, &f)); }
    assert_eq!(probs(&mut a, 0), [(4, 0, 4), (4, 0, 42), (4, 3, 0)]);
    assert!(rcv(&mut a, 1, &frags(&c6, 33, 1000)[0]) && !rcv(&mut a, 1, &frags(&c6, 33, 504)[1]));
    for f in chk(33) { assert!(!rcv(&mut a, 2, &f)); }
    let d = a.0.reassembly_counters().discarded;
    assert_eq!((a.0.icmp_output_pending(), d.overlap, d.rejected, d.misaligned, d.oversize, d.incomplete_header), (0, 1, 3, 1, 1, 1));
    svc(&mut a, 1 + 60 * SECOND);
    for f in chk(33) { assert!(!rcv(&mut a, 2 + 60 * SECOND, &f)); }
    assert_eq!(probs(&mut a, 2 + 60 * SECOND), [(4, 0, 4), (4, 0, 42), (4, 3, 0)]);
}

//= https://www.rfc-editor.org/rfc/rfc792#section-8
//= type=test
//# The address of the source in an echo message will be the destination of the
//# echo reply message. To form an echo reply message, the source and
//# destination addresses are simply reversed, the type code changed to 0, and
//# the checksum recomputed.
#[test]
fn fragmented_echo_replies_restrictions_and_held_displacement() {
    for v6 in [false, true] {
        let (local, remote) = addresses(v6);
        let (to_us, from_us, hdr) = (ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()), if v6 { 40 } else { 20 });
        let data: Vec<u8> = (0..2000).map(|i| (i * 11) as u8).collect();
        let (req, med) = (echo(to_us, 0x4242, 9, &data), vec![4; 1300]);
        let mut a = frag_side(local, 75, true, true);
        for p in frags(&req, 23, 1200) { input_plain(&mut a, MDL + 1, &p).unwrap(); }
        let (outer, msg, shape) = reconstruct(&drain_pkts(&mut a, MDL + 2).unwrap().unwrap());
        let id = shape[0].2.unwrap();
        assert_eq!((outer, ntcp_icmp::decode_echo(outer, &msg).unwrap().data, shape.len(), msg.len() + hdr), (from_us, &data[..], if v6 { 2 } else { 3 }, req.len()));
        for (i, &(l, df, fid)) in shape.iter().enumerate() {
            assert!(fid == Some(id) && l <= if v6 { 1280 } else { 1024 } && (v6 || df) && (i + 1 == shape.len() || l == if v6 { 1280 } else { 1020 }));
        }
        let mut unstarted = frag_side(local, 76, true, false);
        for p in frags(&echo(to_us, 1, 1, &med), 24, 1200) { input_plain(&mut unstarted, 1, &p).unwrap(); }
        let fs = drain_pkts(&mut unstarted, 2).unwrap().unwrap();
        assert!(fs.len() == 1 && fs[0].len() == hdr + 8 + med.len() && (v6 || fs[0][6] & 0x40 != 0));
        for p in frags(&req, 25, 1200) { input_plain(&mut unstarted, 3, &p).unwrap(); }
        assert_eq!((drain_pkts(&mut unstarted, 4), unstarted.0.icmp_output_counters().unsent), (Err(Error::Unsupported), 1));

        let mut plain = frag_side(local, 77, false, true);
        for p in frags(&req, 26, 1200) { input_plain(&mut plain, MDL + 1, &p).unwrap(); }
        assert_eq!((drain_pkts(&mut plain, MDL + 2), plain.0.icmp_output_counters().unsent), (Err(Error::Unsupported), 1));
        for p in frags(&echo(to_us, 2, 2, &med), 27, 1200) { input_plain(&mut plain, MDL + 3, &p).unwrap(); }
        let (_, msg, shape) = reconstruct(&drain_pkts(&mut plain, MDL + 4).unwrap().unwrap());
        assert_eq!((&msg[8..], shape.len()), (&med[..], if v6 { 2 } else { 1 }));

        let mut dis = frag_side(local, 9990 + u64::from(v6), !v6, true);
        disable_default(&mut dis, MDL, v6);
        let d: Vec<u8> = (0..1400).map(|i| (i * 7) as u8).collect();
        input_plain(&mut dis, MDL + 1, &echo(to_us, 0x4321, 9, &d)).unwrap();
        let fs = drain_pkts(&mut dis, MDL + 2).unwrap().unwrap();
        assert!(fs.len() > 1 && fs.iter().all(|f| f.len() <= if v6 { 1280 } else { 576 }));
        if !v6 { let id = sent_v4(&fs[0]).1.0; assert!(fs.iter().all(|f| { let (_, (fid, df, ..), _) = sent_v4(f); !df && fid == id })); }
        assert_eq!(ntcp_icmp::decode_echo(from_us, &reconstruct(&fs).1).unwrap().data, &d[..]);
    }

    // Queued oversized echo never blocks restriction.
    for (v6, disable) in [(false, false), (true, false), (true, true)] {
        let ((local, remote), cfg) = (addresses(v6), config(2));
        let mut a0 = frag_side(local, 9994 + 4 * u64::from(v6) + 2 * u64::from(disable), false, true);
        if v6 { a0.0.set_link_mtu(a0.2.link(), 4000).unwrap(); }
        let (mut a, mut b, tcp, _, _) = pair_with(a0, managed(remote, 9995, cfg.clone()), &cfg, 0, local, remote);
        let flow = open_udp(&mut a, SocketAddr::new(local.ip(), 5000), Some(SocketAddr::new(remote.ip(), 7)), 0);
        a.0.udp_path_limits(&a.1, flow, None).unwrap();
        let (path, route, data) = (a.0.binding(tcp).unwrap().snapshot.path(), route_of(&a, tcp), (0..if v6 { 2000 } else { 1000 }).map(|i| (i * 13) as u8).collect::<Vec<_>>());
        let feed = |s: &mut Side, t, seq, fid| { let r = echo(ip(remote.ip(), local.ip()), 7, seq, &data); for p in if r.len() <= 1500 { vec![r] } else { frags(&r, fid, 1200) } { input_plain(s, t, &p).unwrap(); } };
        feed(&mut a, MDL + 1, 1, 41); assert_eq!(drain_pkts(&mut a, MDL + 2).unwrap().unwrap().len(), 1);
        feed(&mut a, MDL + 3, 2, 42); assert_eq!(echo_queued_on(&mut a, path), 1);
        let (policy, bgt) = if disable { (apol(true, None), 1280) } else { let v = if v6 { 1500 } else { 900 }; (apol(false, Some(v)), v) };
        admin_set_route(&mut a, MDL + 4, route, policy);
        let (snap, unsent) = (p_snap(&a, path), a.0.icmp_output_counters().unsent);
        assert_eq!((snap.ip_packet_budget().unwrap(), a.0.binding(tcp).unwrap().snapshot, a.0.udp_path_change(flow).unwrap().unwrap().max_payload as u32), (bgt, snap, bgt - if v6 { 48 } else { 28 }));
        assert_eq!((drain_pkts(&mut a, MDL + 5), a.0.icmp_output_counters().unsent, a.0.icmp_output_pending()), (Err(Error::Unsupported), unsent + 1, 0));
        let mut now = MDL + 10; a.1.write(tcp, &[6; 4000]).unwrap(); pump(&mut a, &mut b, &mut now);
        assert_eq!(a.1.send_progress(tcp).unwrap().acknowledged, a.1.send_progress(tcp).unwrap().queued_end);
    }

    // Held DF-clear replies wait until MDL, don't block neighbors, and follow D22 displacement/drop rules.
    let (local, remote) = addresses(false);
    for size in [100usize, 1420] {
        let mut a = frag_side(local, 9993 + size as u64, true, true);
        withhold_ids(&mut a, remote.ip()); disable_default(&mut a, 1, false);
        let d: Vec<u8> = (0..size).map(|i| (i * 3) as u8).collect();
        input_plain(&mut a, 2, &echo(ip(remote.ip(), local.ip()), 0x5150, 3, &d)).unwrap();
        for t in [3, MDL - 1] { assert_eq!((a.0.icmp_output(t, &mut vec![0; 8192], |_, _| panic!()), a.0.icmp_output_counters().unsent), (Ok(Some(BackendOutcome::WouldBlock)), 0)); }
        let fs = drain_pkts(&mut a, MDL + 1).unwrap().unwrap();
        let id = sent_v4(&fs[0]).1.0;
        assert!(id != 0 && (fs.len() > 1) == (size > 576) && fs.iter().all(|f| f.len() <= 576 && sent_v4(f).1.0 == id && !sent_v4(f).1.1));
        assert_eq!(ntcp_icmp::decode_echo(ip(local.ip(), remote.ip()), &reconstruct(&fs).1).unwrap().data, &d[..]);
    }
    let (mut a, nb, _) = held_side(9995);
    input_plain(&mut a, 3, &echo(ip(remote.ip(), local.ip()), 0x6001, 2, &[0x5a; 64])).unwrap();
    input_plain(&mut a, 3, &echo(ip(nb, local.ip()), 0x6002, 1, &[0x5a; 64])).unwrap();
    let fs = drain_pkts(&mut a, 4).unwrap().unwrap();
    assert_eq!((fs.len(), &fs[0][16..20], fs[0][6] & 0x40 != 0, a.0.icmp_output_pending()), (1, &[198, 51, 100, 7][..], true, 1));
    assert_held_leave(&mut a, MDL + 1, &[2]);

    for is_err in [false, true] {
        let (mut a, nb, dis) = held_side(9996 + u64::from(is_err));
        if is_err { input_plain(&mut a, 3, &frags(&udp(ip(nb, local.ip()), (4000, local.port()), &[9; 2000]), 33, 1000)[0]).unwrap(); }
        for seq in 1..=3 { input_plain(&mut a, 3, &echo(ip(remote.ip(), local.ip()), 0x6001, seq, &[0x5a; 64])).unwrap(); }
        assert_eq!(a.0.icmp_output(3, &mut vec![0; 8192], |_, _| panic!()), Ok(Some(BackendOutcome::WouldBlock)));
        let before = a.0.icmp_output_counters();
        let t = if is_err { svc(&mut a, 60 * SECOND + 3); 60 * SECOND + 4 } else {
            assert_eq!(icmp_in(&mut a, 4, &echo(ip(nb, local.ip()), 0x6002, 1, &[0x5a; 64])), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))); 5
        };
        let after = a.0.icmp_output_counters();
        let fs = drain_pkts(&mut a, t).unwrap().unwrap();
        assert!((after.dropped, after.unsent, echo_queued_on(&mut a, dis)) == (before.dropped, before.unsent + 1, 2) && fs[0][6] & 0x40 != 0 && (!is_err || &icmp_payload(&fs[0]).1[..2] == &[11, 1]));
        assert_held_leave(&mut a, MDL + 1, &[2, 3]);
    }
    for attempted in [false, true] {
        let (mut a, nb, dis) = held_side(9998 + u64::from(attempted));
        for seq in 1..=3 { input_plain(&mut a, 3, &echo(ip(if attempted { nb } else { remote.ip() }, local.ip()), 0x6003, seq, &[1; 64])).unwrap(); }
        if attempted { for _ in 0..2 { assert_eq!(a.0.icmp_output(4, &mut vec![0; 8192], |_, _| BackendOutcome::WouldBlock), Ok(Some(BackendOutcome::WouldBlock))); } }
        let before = a.0.icmp_output_counters();
        assert_eq!(icmp_in(&mut a, 5, &echo(ip(if attempted { remote.ip() } else { nb }, local.ip()), 0x6004, 1, &[2; 64])), IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Dropped)));
        let after = a.0.icmp_output_counters();
        assert!((after.dropped, after.unsent, a.0.icmp_output_pending()) == (before.dropped + 1, before.unsent, 3) && (attempted || echo_queued_on(&mut a, dis) == 3));
    }
}

#[derive(Default)]
struct Samples { calls: usize }
impl ntcp::Ipv4TimestampProvider for Samples { fn ipv4_timestamp(&mut self) -> Option<ntcp::Ipv4Timestamp> { self.calls += 1; Some(ntcp::Ipv4Timestamp::nonstandard(0x55)) } }

#[test]
fn option_bearing_and_source_routed_icmp_output_and_echo_replies() {
    const HOP_A: [u8; 4] = [203, 0, 113, 8];
    const HOP_B: [u8; 4] = [203, 0, 113, 9];
    const RR: [u8; 11] = [7, 11, 8, 198, 51, 100, 1, 0, 0, 0, 0];
    const RR_REC: [u8; 11] = [7, 11, 12, 198, 51, 100, 1, 192, 0, 2, 1];
    const TS: [u8; 16] = [68, 16, 9, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0];
    const TS_REC: [u8; 16] = [68, 16, 13, 0, 0, 0, 0, 5, 0x80, 0, 0, 0x55, 0, 0, 0, 0];
    let (local, remote) = addresses(false);
    let (hop, to_us, from_us) = (IpAddr::from(HOP_B), ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()));
    let pad = |f: &[u8], o: &[u8]| { let mut a = o.to_vec(); a.resize(o.len().div_ceil(4) * 4, 0); with_ipv4_options(f, &a) };
    let routes = |strict: bool, rec: &[[u8; 4]], legacy: Option<IpAddr>| {
        let mut es: Vec<[u8; 4]> = legacy.map(|s| v4(s).octets()).into_iter().collect(); es.extend_from_slice(rec);
        let len = (3 + 4 * es.len()) as u8;
        let mut r = vec![if strict { 137 } else { 131 }, len, len + 1]; r.extend(es.iter().flatten());
        let rev: Vec<[u8; 4]> = rec.iter().rev().copied().collect();
        (r, rev[1..].iter().flatten().copied().collect::<Vec<_>>(), rev[0])
    };
    let echo_in = |a: &mut Side, now, f: &[u8], clk: &mut Samples| {
        let mut out = vec![0; 8192];
        let Received::Datagram(d) = a.0.receive(a.2, now, f, false, &mut out).unwrap() else { return None };
        let proc = a.0.process(d, Some(clk)).unwrap();
        match a.0.input_icmp_datagram(&mut a.1, now, proc).unwrap() { IcmpDispatch::Completed(IcmpOutcome::Echo(d)) => Some(d), other => panic!("{other:?}") }
    };

    // Queued option-bearing ICMP output (whole & fragmented, with/without source route) + DF-clear final-dst leasing.
    let mut a = frag_side(local, 10_001, true, true);
    for (route, size) in [(None, 100), (Some(hop), 100), (None, 1420), (Some(hop), 1420)] {
        let (msg, opts) = (reply_msg(from_us, 1, &(0..size).map(|i| (i * 5 + size) as u8).collect::<Vec<_>>()), reply_opts(route, remote.ip(), 7));
        assert!(a.0.queue_icmp(from_us, a.2.link(), &msg, Some(opts)));
        let fs = drain_pkts(&mut a, MDL + 1).unwrap().unwrap();
        let mut copied = [0; 40];
        let n = ntcp::copied_fragment_options(opts.as_bytes(), &mut copied).unwrap();
        let (fid, mut reasm) = (sent_v4(&fs[0]).1.0, Vec::new());
        assert_eq!((fs.len() > 1, n), (size > 1000, if route.is_some() { 12 } else { 4 }));
        for (i, f) in fs.iter().enumerate() {
            let (h, (id, df, more, off), d) = sent_v4(f);
            assert!(f.len() <= 1024 && df && &h[16..20] == &v4(route.unwrap_or(remote.ip())).octets() && (ntcp_ip::final_destination(f), &h[20..], more, off, id) == (Ok(v4(remote.ip())), if i == 0 { opts.as_bytes() } else { &copied[..n] }, i + 1 < fs.len(), reasm.len(), if fs.len() > 1 { fid } else { 0 }));
            reasm.extend_from_slice(d);
        }
        assert_eq!(reasm, msg);
    }
    let mut a = frag_side(local, 10_002, true, true);
    disable_default(&mut a, MDL, false);
    let (opts, mut ids) = (reply_opts(Some(hop), remote.ip(), 9), Vec::new());
    for size in [100usize, 1420] {
        let msg = reply_msg(from_us, size as u16, &vec![0x3c; size]);
        assert!(a.0.queue_icmp(from_us, a.2.link(), &msg, Some(opts)));
        let fs = drain_pkts(&mut a, MDL + 1).unwrap().unwrap();
        let (fid, mut reasm) = (sent_v4(&fs[0]).1.0, Vec::new());
        assert_eq!(fs.len() > 1, size > 576);
        for (i, f) in fs.iter().enumerate() {
            let (h, (id, df, more, off), d) = sent_v4(f);
            assert!(f.len() <= 576 && !df && id == fid && &h[16..20] == &HOP_B && (more, off) == (i + 1 < fs.len(), reasm.len()));
            reasm.extend_from_slice(d);
        }
        assert_eq!(reasm, msg); ids.push(fid);
    }
    let mut pkt = vec![0; 20 + opts.as_bytes().len() + 8];
    let len = ntcp_ip::encode_datagram_with_options(&mut pkt, ntcp_ip::Header { ip: from_us, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, &opts, 1, 8).unwrap();
    ids.push(a.0.lease_df_clear(MDL + 1, &mut pkt[..len]).unwrap());
    assert!(a.0.queue_icmp(from_us, a.2.link(), &reply_msg(from_us, 1, &[1; 32]), None));
    ids.push(sent_v4(&drain_pkts(&mut a, MDL + 1).unwrap().unwrap()[0]).1.0);
    assert!(ids.windows(2).all(|w| w[1] == w[0].wrapping_add(1)));

    // Queued options survive hold, rotation, and displacement.
    let (mut a, nb, dis) = held_side(10_003);
    let (to_nb, start) = (ip(local.ip(), nb), a.0.icmp_output_counters());
    let q_rep = |a: &mut Side, m: IpMetadata, h, mark: u8| { let o = reply_opts(h, m.destination, mark); assert!(a.0.queue_icmp(m, a.2.link(), &reply_msg(m, u16::from(mark), &[mark; 64]), Some(o))); o };
    let chk = |f: &[u8], m: IpMetadata, o: &ntcp::EncodedIpv4Options, mark: u8| {
        let (h, (_, df, more, off), msg) = sent_v4(f);
        assert_eq!((more, off, &h[16..20], &h[20..], ntcp_icmp::decode_echo(m, msg).unwrap().sequence), (false, 0, &o.destination().octets()[..], o.as_bytes(), u16::from(mark))); df
    };
    let routed = q_rep(&mut a, from_us, Some(hop), 10);
    assert!(echo_queued_on(&mut a, dis) == 0 && chk(&drain_pkts(&mut a, 3).unwrap().unwrap()[0], from_us, &routed, 10));
    input_plain(&mut a, 3, &frags(&udp(ip(nb, local.ip()), (4000, local.port()), &[9; 2000]), 33, 1000)[0]).unwrap();
    let mut sent: std::collections::BTreeMap<u8, _> = (1..=3).map(|m| (m, q_rep(&mut a, from_us, None, m))).collect();
    assert_eq!(a.0.icmp_output(4, &mut vec![0; 8192], |_, _| panic!()), Ok(Some(BackendOutcome::WouldBlock)));
    let newcomer = q_rep(&mut a, to_nb, Some(hop), 4);
    assert!(chk(&drain_pkts(&mut a, 5).unwrap().unwrap()[0], to_nb, &newcomer, 4) && a.0.icmp_output_counters().unsent == start.unsent + 1);
    sent.insert(5, q_rep(&mut a, from_us, None, 5));
    assert_eq!(a.0.icmp_output(6, &mut vec![0; 8192], |_, _| panic!()), Ok(Some(BackendOutcome::WouldBlock)));
    svc(&mut a, 60 * SECOND + 3);
    assert_eq!(&sent_v4(&drain_pkts(&mut a, 60 * SECOND + 4).unwrap().unwrap()[0]).2[..2], &[11, 1]);
    for m in [3, 5] { assert!(!chk(&drain_pkts(&mut a, MDL + 1).unwrap().unwrap()[0], from_us, &sent[&m], m)); }

    // Processed Echo Request options & reversed source routes (loose/strict/legacy, 40B max, fragmented, unauthorized, held).
    let sr_side = |id, interp| { let mut a = frag_side(local, id, true, true); a.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: interp, source_routes: true }; a };
    for (interp, rk, carried) in [(true, 0, 2), (false, 1, 2), (true, 1, 0), (true, 2, 1), (true, 3, 2)] {
        let mut a = sr_side(10_100 + rk as u64, interp);
        let (rr_b, reply_hops, fh) = match rk { 0 => (Vec::new(), Vec::new(), v4(remote.ip()).octets()), 1 => routes(false, &[HOP_A, HOP_B], None), 2 => routes(true, &[HOP_A, HOP_B], None), _ => routes(false, &[HOP_A], Some(remote.ip())) };
        let ((rr, ts), mut opts, mut exp) = ((carried != 1, carried != 0), rr_b.clone(), Vec::new());
        if rk != 0 { exp.extend_from_slice(&[rr_b[0], 3 + 4 * (reply_hops.len() as u8 / 4 + 1), 4]); exp.extend_from_slice(&reply_hops); exp.extend_from_slice(&v4(remote.ip()).octets()); }
        if rr { opts.extend_from_slice(&RR); if interp { exp.extend_from_slice(&RR_REC); } }
        if ts { opts.extend_from_slice(&TS); if interp { exp.extend_from_slice(&TS_REC); } }
        opts.extend_from_slice(&[30, 2]); exp.resize(exp.len().div_ceil(4) * 4, 0);
        let (mut clk, mut blocked) = (Samples::default(), Vec::new());
        assert_eq!(echo_in(&mut a, 1, &pad(&echo(to_us, 0x5e5e, 7, &[3; 64]), &opts), &mut clk), Some(EchoDisposition::Queued));
        assert_eq!(a.0.icmp_output(1, &mut vec![0; 8192], |_, b| { blocked.push(b.to_vec()); BackendOutcome::WouldBlock }), Ok(Some(BackendOutcome::WouldBlock)));
        let fs = drain_pkts(&mut a, 2).unwrap().unwrap();
        let (h, (_, df, more, off), msg) = sent_v4(&fs[0]);
        assert!(fs == blocked && df && !more && off == 0 && &h[16..20] == &fh && &h[20..] == &exp[..] && clk.calls == usize::from(interp && ts) && (ntcp_ip::final_destination(&fs[0]), ntcp_icmp::decode_echo(from_us, msg).unwrap().data) == (Ok(v4(remote.ip())), &[3; 64][..]));
    }
    let hops: Vec<[u8; 4]> = (1..=9).map(|n| [203, 0, 113, n]).collect();
    for (n, (o, rev, fh)) in [(routes(false, &hops, None).0, 9u8, hops[8]), (routes(true, &hops[..8], Some(remote.ip())).0, 8, hops[7]), ([&routes(false, &[HOP_A, HOP_B], None).0[..], &RR, &TS, &[30, 2]].concat(), 2, HOP_B)].into_iter().enumerate() {
        let mut a = sr_side(10_200 + n as u64, true);
        assert_eq!(echo_in(&mut a, 1, &pad(&echo(to_us, 1, n as u16, &[n as u8; 32]), &o), &mut Samples::default()), Some(EchoDisposition::Queued));
        let fs = drain_pkts(&mut a, 2).unwrap().unwrap();
        let (h, ..) = sent_v4(&fs[0]);
        assert!(h.len() <= 60 && &h[16..20] == &fh && &h[20..23] == &[o[0], 3 + 4 * rev, 4] && ntcp_ip::final_destination(h) == Ok(v4(remote.ip())));
    }
    let (mut a, mut clk) = (sr_side(10_300, true), Samples::default());
    let opts = [&routes(false, &[HOP_A, HOP_B], None).0[..], &RR, &TS, &[30, 2]].concat();
    assert_eq!(echo_in(&mut a, MDL + 1, &pad(&echo(to_us, 2, 3, &[7; 1400]), &opts), &mut clk), Some(EchoDisposition::Queued));
    let (fs, rcopy) = (drain_pkts(&mut a, MDL + 1).unwrap().unwrap(), [131, 11, 4, 203, 0, 113, 8, 192, 0, 2, 2, 0]);
    assert!(fs.len() > 1 && &sent_v4(&fs[0]).0[20..58] == &[&rcopy[..11], &RR_REC[..], &TS_REC[..]].concat()[..] && &sent_v4(&fs[1]).0[20..] == &rcopy && clk.calls == 1);

    let mut a = managed_limited(local, 10_400, config(2), false, None, Some(hop), |p, l| { let (p, mut l) = managed_icmp_output_limits(p, l, STD_ICMP_OUT).unwrap(); l.reassembly = STD_REASSEMBLY; (p, l, 1) });
    a.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    let req = echo(to_us, 4, 4, &[4; 16]);
    for strict in [false, true] {
        let bad = pad(&req, &[&routes(strict, &[HOP_A, HOP_B], None).0[..], &RR].concat());
        assert_eq!((echo_in(&mut a, 1, &bad, &mut Samples::default()), input_plain(&mut a, 1, &bad)), (Some(EchoDisposition::UnauthorizedRoute), Ok(ntcp::InputDisposition::Dropped)));
        assert_eq!(echo_in(&mut a, 2, &pad(&req, &routes(strict, &[[203, 0, 113, 7], HOP_A], None).0), &mut Samples::default()), Some(EchoDisposition::Queued));
        assert_eq!(&sent_v4(&drain_pkts(&mut a, 2).unwrap().unwrap()[0]).0[16..20], &HOP_A);
    }
    assert_eq!(a.0.icmp_output_counters().unauthorized_routes, 4);
    let (mut a, _, _) = held_side(10_500);
    let mut clk = Samples::default();
    assert_eq!((echo_in(&mut a, 3, &pad(&echo(to_us, 5, 5, &[5; 64]), &[&RR[..], &TS].concat()), &mut clk), a.0.icmp_output(4, &mut vec![0; 8192], |_, _| panic!())), (Some(EchoDisposition::Queued), Ok(Some(BackendOutcome::WouldBlock))));
    let fs = drain_pkts(&mut a, MDL + 1).unwrap().unwrap();
    let (h, (id, df, ..), _) = sent_v4(&fs[0]);
    assert!(!df && id != 0 && &h[20..] == &[&RR_REC[..], &TS_REC, &[0]].concat()[..] && clk.calls == 1);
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
//= reason=Verifies RFC 1122 section 3.2.2 refinement of RFC 792 section 1: malformed ICMPv4 error messages (Destination Unreachable Type 3, Time Exceeded Type 11, Parameter Problem Type 12) and non-initial fragments emit zero ICMPv4 errors, while malformed ICMPv4 query messages (Echo Request Type 8) remain eligible for ICMPv4 Parameter Problem origination.
//# To avoid the infinite regress of messages about messages etc., no ICMP
//# messages are sent about ICMP messages. Also ICMP messages are only sent
//# about errors in handling fragment zero of fragemented datagrams. (Fragment
//# zero has the fragment offeset equal zero).
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# A host SHOULD generate Parameter Problem messages.
//= https://www.rfc-editor.org/rfc/rfc792#section-5
//= type=test
//# If code = 0, identifies the octet where an error was detected.
#[test]
fn ipv4_parameter_problem_origination_suppression_and_rate_limit() {
    let (cfg, (local, remote)) = (config(2), addresses(false));
    let (to_us, from_us) = (ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()));
    let base = udp(to_us, (remote.port(), local.port()), &[0x42; 32]);
    let pad = |f: &[u8], o: &[u8]| {
        let mut a = o.to_vec();
        a.resize(a.len().div_ceil(4) * 4, 0);
        with_ipv4_options(f, &a)
    };
    let take_param_problem = |s: &mut Side, now: u64, inv: &[u8]| -> u8 {
        let fs = drain(s, now);
        assert_eq!(fs.len(), 1);
        let (outer, m) = icmp_payload(&fs[0]);
        let q = (m.len() - 8).min(inv.len());
        assert_eq!(
            (outer, &m[..2], ntcp_icmp::checksum(m), &m[5..8], &m[8..8 + q]),
            (from_us, &[12, 0][..], 0, &[0, 0, 0][..], &inv[..q])
        );
        m[4]
    };

    // 1. Exact RFC 1122 §3.2.2.5 / RFC 791 pointers across header, option syntax, and TS overflow.
    let mut a = side(local, 11_001, &cfg, STD_ICMP_OUT);
    a.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    let mut out = vec![0; 8192];

    let mut evil = base.clone();
    evil[6] |= 0x80;
    seal_ipv4(&mut evil);

    let mut init_frag_evil = base.clone();
    init_frag_evil[6] = 0xa0; // reserved 0x8000 | MF (offset 0)
    seal_ipv4(&mut init_frag_evil);

    let cases: &[(Vec<u8>, u8)] = &[
        (evil.clone(), 6),
        (init_frag_evil, 6),
        (with_ipv4_options(&base, &[1, 1, 1, 7]), 23),                                   // missing length byte at end
        (pad(&base, &[1, 7, 1]), 22),                                                    // len < 2
        (with_ipv4_options(&base, &[7, 11, 4, 0]), 21),                                  // len > remaining option area
        (pad(&base, &[1, 68, 3, 5]), 22),                                                // TS len < 4
        (pad(&base, &[7, 6, 4, 0, 0, 0]), 21),                                           // RR stride mismatch
        (pad(&base, &[7, 3, 4, 1, 7, 3, 4]), 24),                                        // duplicate RR
        (pad(&base, &[1, 68, 8, 5, 2, 0, 0, 0, 0]), 24),                                 // bad TS flags nibble
        (pad(&base, &[1, 7, 7, 3, 0, 0, 0, 0]), 23),                                     // bad RR pointer < 4
        (pad(&base, &[68, 12, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0]), 22),                       // misaligned TS pointer
        (pad(&base, &[1, 131, 11, 12, 192, 0, 2, 9, 224, 0, 0, 1]), 28),                 // non-unicast LSRR hop
    ];
    for (idx, (pkt, expected_ptr)) in cases.iter().enumerate() {
        let t = (idx as u64 + 1) * SECOND;
        assert!(a.0.receive_processed(a.2, t, pkt, false, &mut out, None).is_err(), "case {idx}");
        assert_eq!(take_param_problem(&mut a, t, pkt), *expected_ptr, "case {idx}");
    }

    // Timestamp overflow == 15 on full TS option (with 2 leading NOPs -> 20 + 2 + 3 = 25):
    // via receive_processed, input_ip, input_icmp (Echo Request), and reassembled IPv4 datagram.
    let ts_overflow = pad(&base, &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1]);
    let t_ts = 20 * SECOND;
    assert_eq!(
        a.0.receive_processed(a.2, t_ts, &ts_overflow, false, &mut out, None).err(),
        Some(Error::Codec(ntcp_ip::Error::Options))
    );
    assert_eq!(take_param_problem(&mut a, t_ts, &ts_overflow), 25);

    assert_eq!(input_plain(&mut a, t_ts + SECOND, &ts_overflow), Ok(ntcp::InputDisposition::Dropped));
    assert_eq!(take_param_problem(&mut a, t_ts + SECOND, &ts_overflow), 25);

    let echo_ts_overflow = pad(&echo(to_us, 0x11, 0x22, &[5; 16]), &[1, 68, 8, 9, 0xf0, 0, 0, 0, 1]);
    assert_eq!(
        a.0.input_icmp(&mut a.1, a.2, t_ts + 2 * SECOND, &echo_ts_overflow, None).err(),
        Some(Error::Codec(ntcp_ip::Error::Options))
    );
    assert_eq!(take_param_problem(&mut a, t_ts + 2 * SECOND, &echo_ts_overflow), 24);

    let big_udp = udp(to_us, (remote.port(), local.port()), &[9; 1600]);
    let mut pieces = frags(&big_udp, 77, 1000);
    assert!(pieces.len() >= 2);
    // Timestamp (kind 68) has copy-bit clear -> carried only in first fragment; reassembly retains it.
    pieces[0] = pad(&pieces[0], &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1]);
    for piece in &pieces[..pieces.len() - 1] {
        assert!(a.0.receive_processed(a.2, t_ts + 3 * SECOND, piece, false, &mut out, None).unwrap().is_none());
    }
    assert_eq!(
        a.0.receive_processed(a.2, t_ts + 3 * SECOND, pieces.last().unwrap(), false, &mut out, None).err(),
        Some(Error::Codec(ntcp_ip::Error::Options))
    );
    let mut big_reasm = pad(&big_udp, &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1]);
    big_reasm[4..6].copy_from_slice(&77u16.to_be_bytes());
    seal_ipv4(&mut big_reasm);
    assert_eq!(take_param_problem(&mut a, t_ts + 3 * SECOND, &big_reasm), 25);

    // Echo Request (non-error ICMPv4 Type 8) with malformed option is NOT suppressed.
    let echo_bad_opt = pad(&echo(to_us, 1, 2, &[7; 16]), &[1, 68, 8, 5, 2, 0, 0, 0, 0]);
    assert!(a.0.input_icmp(&mut a.1, a.2, t_ts + 4 * SECOND, &echo_bad_opt, None).is_err());
    assert_eq!(take_param_problem(&mut a, t_ts + 4 * SECOND, &echo_bad_opt), 24);

    // 2. Silent drops & RFC 1122 §3.2.2 suppression rules (zero ICMPv4 output queued).
    let mut b = side(local, 11_002, &cfg, STD_ICMP_OUT);
    let mut bad_csum_evil = evil.clone();
    bad_csum_evil[10] ^= 1;
    assert_eq!(b.0.receive(b.2, SECOND, &bad_csum_evil, false, &mut out).err(), Some(Error::Codec(ntcp_ip::Error::Checksum)));

    let mut bad_csum_opt = pad(&base, &[1, 68, 8, 5, 2, 0, 0, 0, 0]);
    bad_csum_opt[10] ^= 1;
    assert_eq!(b.0.receive(b.2, SECOND, &bad_csum_opt, false, &mut out).err(), Some(Error::Codec(ntcp_ip::Error::Checksum)));

    let mut bad_ver = evil.clone();
    bad_ver[0] = 0x65;
    assert!(b.0.receive(b.2, SECOND, &bad_ver, false, &mut out).is_err());

    let mut low_ihl = evil.clone();
    low_ihl[0] = 0x44;
    assert!(b.0.receive(b.2, SECOND, &low_ihl, false, &mut out).is_err());

    assert!(b.0.receive(b.2, SECOND, &evil[..evil.len() - 1], false, &mut out).is_err());

    // Unowned destination IP.
    let mut foreign_dst = evil.clone();
    foreign_dst[16..20].copy_from_slice(&[192, 0, 2, 99]);
    seal_ipv4(&mut foreign_dst);
    assert!(b.0.receive(b.2, SECOND, &foreign_dst, false, &mut out).is_err());

    // SourceRouteDisabled (source_routes: false on `b`).
    let sr_disabled = pad(&base, &[131, 7, 8, 192, 0, 2, 9]);
    assert_eq!(b.0.receive(b.2, SECOND, &sr_disabled, false, &mut out).err(), Some(Error::Codec(ntcp_ip::Error::Options)));

    // IncompleteRoute (source_routes: true, ptr <= len).
    let sr_incomplete = pad(&base, &[131, 7, 4, 192, 0, 2, 9]);
    assert_eq!(a.0.receive(a.2, 40 * SECOND, &sr_incomplete, false, &mut out).err(), Some(Error::Codec(ntcp_ip::Error::Options)));

    // Non-initial fragment (offset > 0) with reserved bit 0x8000.
    let mut later_frag = evil.clone();
    later_frag[6..8].copy_from_slice(&0x8001u16.to_be_bytes());
    seal_ipv4(&mut later_frag);
    assert!(b.0.receive(b.2, SECOND, &later_frag, false, &mut out).is_err());

    // Link-layer multicast.
    assert!(b.0.receive(b.2, SECOND, &evil, true, &mut out).is_err());

    // Inadmissible sources (0/8, loopback, multicast, broadcast).
    for src in [[0, 0, 0, 1], [127, 0, 0, 1], [224, 0, 0, 1], [255, 255, 255, 255]] {
        let mut bad_src = evil.clone();
        bad_src[12..16].copy_from_slice(&src);
        seal_ipv4(&mut bad_src);
        assert!(b.0.receive(b.2, SECOND, &bad_src, false, &mut out).is_err());
    }

    // Invoking ICMPv4 error messages (Destination Unreachable Type 3, Time Exceeded Type 11,
    // Parameter Problem Type 12) with either malformed IPv4 options or reserved IPv4 flag bit
    // MUST be suppressed -> zero ICMP errors emitted (RFC 1122 §3.2.2 / RFC 792 §1).
    for err_kind in [
        ntcp_icmp::ErrorMessage::PortUnreachable,
        ntcp_icmp::ErrorMessage::ReassemblyTimeExceeded,
        ntcp_icmp::ErrorMessage::Ipv4ParameterProblem { code: 0, pointer: 6 },
    ] {
        let mut icmp_err_body = vec![0u8; 36];
        let n = ntcp_icmp::encode_error(to_us, err_kind, &base[..28], 20, &mut icmp_err_body).unwrap();
        icmp_err_body.truncate(n);
        let mut icmp_err_pkt = vec![0u8; 20 + icmp_err_body.len()];
        icmp_err_pkt[20..].copy_from_slice(&icmp_err_body);
        ntcp_ip::encode_datagram(&mut icmp_err_pkt, ntcp_ip::Header { ip: to_us, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, 1, icmp_err_body.len(), 0).unwrap();

        let icmp_err_bad_opt = pad(&icmp_err_pkt, &[1, 68, 8, 5, 2, 0, 0, 0, 0]);
        assert!(b.0.receive(b.2, SECOND, &icmp_err_bad_opt, false, &mut out).is_err());

        let mut icmp_err_evil_bit = icmp_err_pkt;
        icmp_err_evil_bit[6] |= 0x80;
        seal_ipv4(&mut icmp_err_evil_bit);
        assert!(b.0.receive(b.2, SECOND, &icmp_err_evil_bit, false, &mut out).is_err());
    }

    assert_eq!((a.0.icmp_output_pending(), b.0.icmp_output_pending()), (0, 0));
    assert!(drain(&mut b, SECOND).is_empty());

    // 3. Rate limiting via default IcmpRateLimits (ipv4_mask bit 12).
    let mut c = side(local, 11_003, &cfg, STD_ICMP_OUT);
    let emitted: usize = (0..12)
        .map(|_| {
            assert!(c.0.receive(c.2, SECOND, &evil, false, &mut out).is_err());
            drain(&mut c, SECOND).len()
        })
        .sum();
    assert!(emitted > 0 && emitted < 12 && c.0.icmp_output_counters().rate_limited_host > 0);
    // Advancing past ipv4_interval_ms allows another Type 12 error.
    assert!(c.0.receive(c.2, 3 * SECOND, &evil, false, &mut out).is_err());
    assert_eq!(take_param_problem(&mut c, 3 * SECOND, &evil), 6);
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# A host SHOULD generate Parameter Problem messages.
#[test]
fn ipv4_reserved_flag_consistent_across_raw_ethernet_and_icmp_entrypoints() {
    let (cfg, (local, remote)) = (config(2), addresses(false));
    let (to_us, from_us) = (ip(remote.ip(), local.ip()), ip(local.ip(), remote.ip()));
    let echo_req = echo(to_us, 0x33, 0x44, &[0x5a; 8]); // 36B IPv4 -> padded to 60B on Ethernet
    let wrap_eth = |dst: [u8; 6], payload: &[u8]| {
        let mut f = vec![0u8; (ntcp_ethernet::ETHERNET_HEADER + payload.len()).max(60)];
        f[..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
        f[14..14 + payload.len()].copy_from_slice(payload);
        f
    };
    let take_param_problem = |s: &mut Side, now: u64, inv: &[u8]| -> u8 {
        let fs = drain(s, now);
        assert_eq!(fs.len(), 1);
        let (outer, m) = icmp_payload(&fs[0]);
        let q = (m.len() - 8).min(inv.len());
        assert_eq!(
            (outer, &m[..2], ntcp_icmp::checksum(m), &m[5..8], &m[8..8 + q]),
            (from_us, &[12, 0][..], 0, &[0, 0, 0][..], &inv[..q])
        );
        m[4]
    };

    let mut evil = echo_req.clone();
    evil[6] |= 0x80; // 0xc000 (reserved | DF)
    seal_ipv4(&mut evil);

    let mut init_frag_evil = echo_req.clone();
    init_frag_evil[6] = 0xa0; // 0xa000 (reserved | MF, offset 0)
    seal_ipv4(&mut init_frag_evil);

    let mut bad_csum_evil = evil.clone();
    bad_csum_evil[10] ^= 1;

    let mut later_frag_evil = evil.clone();
    later_frag_evil[6..8].copy_from_slice(&0x8001u16.to_be_bytes());
    seal_ipv4(&mut later_frag_evil);

    let mut foreign_evil = evil.clone();
    foreign_evil[16..20].copy_from_slice(&[192, 0, 2, 99]);
    seal_ipv4(&mut foreign_evil);

    let mut icmp_err_body = vec![0u8; 36];
    let n = ntcp_icmp::encode_error(to_us, ntcp_icmp::ErrorMessage::PortUnreachable, &echo_req[..28], 20, &mut icmp_err_body).unwrap();
    icmp_err_body.truncate(n);
    let mut icmp_err_evil = vec![0u8; 20 + icmp_err_body.len()];
    icmp_err_evil[20..].copy_from_slice(&icmp_err_body);
    ntcp_ip::encode_datagram(&mut icmp_err_evil, ntcp_ip::Header { ip: to_us, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, 1, icmp_err_body.len(), 0).unwrap();
    icmp_err_evil[6] |= 0x80;
    seal_ipv4(&mut icmp_err_evil);

    let mut out = vec![0; 8192];
    let mut a = side(local, 11_010, &cfg, STD_ICMP_OUT);

    // Valid-checksum 0x8000 (unfragmented and initial fragment) emits identical Type 12 pointer 6
    // across raw IP (receive / receive_processed / input_ip), Ethernet (parse_ethernet_fragment),
    // and direct ICMP (input_icmp).
    for (idx, pkt) in [&evil, &init_frag_evil].into_iter().enumerate() {
        let base_t = (idx as u64 * 10 + 1) * SECOND;

        assert_eq!(a.0.receive(a.2, base_t, pkt, false, &mut out).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(take_param_problem(&mut a, base_t, pkt), 6);

        assert_eq!(a.0.receive_processed(a.2, base_t + SECOND, pkt, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(take_param_problem(&mut a, base_t + SECOND, pkt), 6);

        assert_eq!(input_plain(&mut a, base_t + 2 * SECOND, pkt), Err(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(take_param_problem(&mut a, base_t + 2 * SECOND, pkt), 6);

        let eth_bytes = wrap_eth([2, 0, 0, 0, 0, 2], pkt);
        let eth = ntcp_ethernet::parse_ethernet_fragment(&eth_bytes).unwrap();
        assert_eq!(eth.payload, pkt.as_slice());
        assert_eq!(
            a.0.receive_processed(a.2, base_t + 3 * SECOND, eth.payload, eth.destination[0] & 1 != 0, &mut out, None).err(),
            Some(Error::Codec(ntcp_ip::Error::Invalid))
        );
        assert_eq!(take_param_problem(&mut a, base_t + 3 * SECOND, pkt), 6);

        assert_eq!(a.0.input_icmp(&mut a.1, a.2, base_t + 4 * SECOND, pkt, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(take_param_problem(&mut a, base_t + 4 * SECOND, pkt), 6);
    }

    // Checksum precedes 0x8000 across all entrypoints (silent drop, zero ICMP errors).
    let mut b = side(local, 11_011, &cfg, STD_ICMP_OUT);
    assert_eq!(b.0.receive(b.2, SECOND, &bad_csum_evil, false, &mut out).err(), Some(Error::Codec(ntcp_ip::Error::Checksum)));
    assert_eq!(b.0.receive_processed(b.2, SECOND, &bad_csum_evil, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Checksum)));
    assert_eq!(input_plain(&mut b, SECOND, &bad_csum_evil), Err(Error::Codec(ntcp_ip::Error::Checksum)));
    let bad_eth = wrap_eth([2, 0, 0, 0, 0, 2], &bad_csum_evil);
    let parsed_bad = ntcp_ethernet::parse_ethernet_fragment(&bad_eth).unwrap();
    assert_eq!(b.0.receive_processed(b.2, SECOND, parsed_bad.payload, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Checksum)));
    assert_eq!(b.0.input_icmp(&mut b.1, b.2, SECOND, &bad_csum_evil, None).err(), Some(Error::Codec(ntcp_ip::Error::Checksum)));

    // RFC 1122 §3.2.2 suppression rules hold identically on Ethernet and direct ICMP paths:
    // Ethernet broadcast/multicast destination MAC, non-initial fragment, unowned dst, ICMP error.
    let mcast_eth = wrap_eth(ntcp_ethernet::BROADCAST, &evil);
    let parsed_mcast = ntcp_ethernet::parse_ethernet_fragment(&mcast_eth).unwrap();
    assert_eq!(
        b.0.receive_processed(b.2, SECOND, parsed_mcast.payload, parsed_mcast.destination[0] & 1 != 0, &mut out, None).err(),
        Some(Error::Codec(ntcp_ip::Error::Invalid))
    );
    for suppressed in [&later_frag_evil, &foreign_evil, &icmp_err_evil] {
        assert_eq!(b.0.input_icmp(&mut b.1, b.2, SECOND, suppressed, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        let ef = wrap_eth([2, 0, 0, 0, 0, 2], suppressed);
        let parsed = ntcp_ethernet::parse_ethernet_fragment(&ef).unwrap();
        assert_eq!(b.0.receive_processed(b.2, SECOND, parsed.payload, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!((a.0.icmp_output_pending(), b.0.icmp_output_pending()), (0, 0));
    assert!(drain(&mut b, SECOND).is_empty());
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
//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.2.5
//= type=test
//# A host SHOULD generate Parameter Problem messages.
#[test]
fn ipv4_parameter_problem_and_originated_icmp_suppress_subnet_directed_broadcast_sources() {
    let (cfg, (local, remote)) = (config(2), addresses(false));
    let mut out = vec![0; 8192];
    let pad = |f: &[u8], o: &[u8]| {
        let mut a = o.to_vec();
        a.resize(a.len().div_ceil(4) * 4, 0);
        with_ipv4_options(f, &a)
    };
    let make_evil = |src: [u8; 4]| {
        let mut pkt = udp(ip(core::net::Ipv4Addr::from(src).into(), local.ip()), (remote.port(), local.port()), &[0x42; 16]);
        pkt[6] |= 0x80;
        seal_ipv4(&mut pkt);
        pkt
    };
    let make_ts_overflow = |src: [u8; 4]| {
        let base = udp(ip(core::net::Ipv4Addr::from(src).into(), local.ip()), (remote.port(), local.port()), &[0x42; 16]);
        pad(&base, &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1])
    };
    let assert_param_problem = |s: &mut Side, now: u64, expected_dst: [u8; 4], expected_ptr: u8| {
        let fs = drain(s, now);
        assert_eq!(fs.len(), 1);
        let (outer, m) = icmp_payload(&fs[0]);
        assert_eq!(
            (outer, &m[..2], m[4], ntcp_icmp::checksum(m)),
            (ip(local.ip(), core::net::Ipv4Addr::from(expected_dst).into()), &[12, 0][..], expected_ptr, 0)
        );
    };

    // 1. Default-only route + Host::set_link_ipv4_subnet(192.0.2.0/24):
    //    directed broadcast (192.0.2.255) and subnet-zero (192.0.2.0) are suppressed across
    //    Parameter Problem (reserved flag & TS overflow), Protocol Unreachable, Reassembly
    //    Time Exceeded, and Echo Request, while unicast peers still receive replies.
    let mut a = side(local, 11_020, &cfg, STD_ICMP_OUT);
    assert_eq!(
        a.0.set_link_ipv4_subnet(a.2.link(), path::IpPrefix::new("2001:db8::".parse().unwrap(), 64).unwrap()),
        Err(Error::Path(path::Error::InvalidArgument))
    );
    a.0.set_link_ipv4_subnet(a.2.link(), path::IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap()).unwrap();
    for bad_src in [[192, 0, 2, 255], [192, 0, 2, 0]] {
        let evil = make_evil(bad_src);
        let ts_ovf = make_ts_overflow(bad_src);
        assert_eq!(a.0.receive_processed(a.2, SECOND, &evil, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(a.0.receive_processed(a.2, SECOND, &ts_ovf, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
        assert_eq!(input_plain(&mut a, SECOND, &ts_ovf), Ok(ntcp::InputDisposition::Dropped));

        // Unknown protocol (Protocol Unreachable via queue_unreachable -> queue_originated) suppressed.
        let unproto = super::common::ip_datagram(ip(core::net::Ipv4Addr::from(bad_src).into(), local.ip()), 253, &[1; 16]);
        assert_eq!(input_plain(&mut a, SECOND, &unproto), Err(Error::Unsupported));

        // Incomplete fragment expiry (Reassembly Time Exceeded via queue_error -> queue_originated) suppressed.
        let frag0 = frags(&udp(ip(core::net::Ipv4Addr::from(bad_src).into(), local.ip()), (4000, local.port()), &[9; 1600]), 91, 1000).remove(0);
        assert!(input_plain(&mut a, SECOND, &frag0).is_ok());
        svc(&mut a, 62 * SECOND);

        // Echo Request from directed broadcast / subnet-zero source rejected.
        let req = echo(ip(core::net::Ipv4Addr::from(bad_src).into(), local.ip()), 1, 1, &[7; 8]);
        assert_eq!(a.0.input_icmp(&mut a.1, a.2, 63 * SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!(
        (a.0.icmp_output_pending(), a.0.icmp_output_counters().errors, a.0.icmp_output_counters().rate_limited_host),
        (0, 0, 0)
    );
    assert!(drain(&mut a, 64 * SECOND).is_empty());

    // Unicast controls on the same /24 subnet still originate Type 12 Code 0 replies.
    for (idx, good_src) in [[192, 0, 2, 2], [192, 0, 2, 254]].into_iter().enumerate() {
        let t = (70 + idx as u64 * 4) * SECOND;
        assert_eq!(a.0.receive_processed(a.2, t, &make_evil(good_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_param_problem(&mut a, t, good_src, 6);
        assert_eq!(a.0.receive_processed(a.2, t + 2 * SECOND, &make_ts_overflow(good_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
        assert_param_problem(&mut a, t + 2 * SECOND, good_src, 25);
    }

    // 2. OnLink /24 subnet route (without set_link_ipv4_subnet) suppresses 192.0.2.255 & 192.0.2.0.
    let (paths, lim) = managed_limits(&cfg, 1, 1, 1, 2, 1).unwrap();
    let (paths, lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    let mut host = Host::new(ContextId::new(11_021), paths, lim, cfg.connection.timebase, [2; 16]).unwrap();
    let ctx = host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    host.register_source(unscoped(local.ip()), ctx.link()).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
        source: None, dscp: None, link: ctx.link(), next_hop: path::NextHop::OnLink, metric: 0,
    }).unwrap();
    let mut ep = super::common::make_endpoint(cfg.clone(), 11_021, local.ip());
    host.attach(&mut ep).unwrap();
    let mut onlink = (host, ep, ctx);
    for bad_src in [[192, 0, 2, 255], [192, 0, 2, 0]] {
        assert_eq!(onlink.0.receive_processed(onlink.2, SECOND, &make_evil(bad_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(onlink.0.receive_processed(onlink.2, SECOND, &make_ts_overflow(bad_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
    }
    assert_eq!(onlink.0.icmp_output_pending(), 0);
    assert_eq!(onlink.0.receive_processed(onlink.2, 2 * SECOND, &make_evil([192, 0, 2, 2]), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_param_problem(&mut onlink, 2 * SECOND, [192, 0, 2, 2], 6);

    // 3. Forwarder /23 local subnet route: 192.0.3.255 & 192.0.2.0 suppressed, while
    //    192.0.2.255 & 192.0.3.0 are valid unicast hosts inside 192.0.2.0/23!
    let mut slash23 = side(local, 11_022, &cfg, STD_ICMP_OUT);
    super::common::add_fwd_route(&mut slash23, "192.0.2.0".parse().unwrap(), 23, 9);
    for bad_src in [[192, 0, 3, 255], [192, 0, 2, 0]] {
        assert_eq!(slash23.0.receive_processed(slash23.2, SECOND, &make_evil(bad_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!(slash23.0.icmp_output_pending(), 0);
    for (idx, valid_in_23) in [[192, 0, 2, 255], [192, 0, 3, 0]].into_iter().enumerate() {
        let t = (10 + idx as u64 * 2) * SECOND;
        assert_eq!(slash23.0.receive_processed(slash23.2, t, &make_evil(valid_in_23), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_param_problem(&mut slash23, t, valid_in_23, 6);
    }

    // 4. RFC 3021 /31 point-to-point subnet: 192.0.2.0 is a valid peer host, not suppressed.
    let mut slash31 = side(local, 11_023, &cfg, STD_ICMP_OUT);
    slash31.0.set_link_ipv4_subnet(slash31.2.link(), path::IpPrefix::new("192.0.2.0".parse().unwrap(), 31).unwrap()).unwrap();
    assert_eq!(slash31.0.receive_processed(slash31.2, SECOND, &make_evil([192, 0, 2, 0]), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_param_problem(&mut slash31, SECOND, [192, 0, 2, 0], 6);
}

#[test]
fn ipv4_subnet_broadcast_scoped_to_arrival_link_source_and_dscp() {
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let pad = |f: &[u8], o: &[u8]| {
        let mut a = o.to_vec();
        a.resize(a.len().div_ceil(4) * 4, 0);
        with_ipv4_options(f, &a)
    };
    let make_evil = |src: [u8; 4], dst: [u8; 4]| {
        let mut pkt = udp(
            ip(core::net::Ipv4Addr::from(src).into(), core::net::Ipv4Addr::from(dst).into()),
            (40000, 8080),
            &[0x42; 16],
        );
        pkt[6] |= 0x80;
        seal_ipv4(&mut pkt);
        pkt
    };
    let make_ts_overflow = |src: [u8; 4], dst: [u8; 4]| {
        let base = udp(
            ip(core::net::Ipv4Addr::from(src).into(), core::net::Ipv4Addr::from(dst).into()),
            (40000, 8080),
            &[0x42; 16],
        );
        pad(&base, &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1])
    };
    let drain_one_on = |host: &mut Host, now: u64, expected_link: path::LinkId| -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut frame = None;
        let res = host
            .icmp_output(now, &mut buf, |egress, bytes| {
                assert_eq!(egress.link, expected_link);
                frame = Some(bytes.to_vec());
                BackendOutcome::Submitted
            })
            .unwrap();
        assert_eq!(res, Some(BackendOutcome::Submitted));
        assert_eq!(host.icmp_output_pending(), 0);
        frame.unwrap()
    };
    let assert_param_problem_on =
        |host: &mut Host, now: u64, expected_link: path::LinkId, expected_src: [u8; 4], expected_dst: [u8; 4], expected_ptr: u8| {
            let f = drain_one_on(host, now, expected_link);
            let (outer, m) = icmp_payload(&f);
            assert_eq!(
                (outer, &m[..2], m[4], ntcp_icmp::checksum(m)),
                (
                    ip(core::net::Ipv4Addr::from(expected_src).into(), core::net::Ipv4Addr::from(expected_dst).into()),
                    &[12, 0][..],
                    expected_ptr,
                    0
                )
            );
        };
    let make_multi_host = |id: u64, fwd_a: Forwarding, fwd_b: Forwarding| -> (Host, Endpoint, IngressContext, IngressContext) {
        let (paths, lim) = managed_limits(&cfg, 2, 4, 4, 8, 1).unwrap();
        let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
        lim.reassembly = STD_REASSEMBLY;
        let mut host = Host::new(ContextId::new(id), paths, lim, cfg.connection.timebase, [id as u8; 16]).unwrap();
        let ctx_a = host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), fwd_a).unwrap();
        let ctx_b = host.register_link(InterfaceKey(2), 1500, super::common::std_recv_caps(), fwd_b).unwrap();
        let mut ep = Endpoint::new(cfg.clone(), [id as u8; 32], 0, |_| true).unwrap();
        host.attach(&mut ep).unwrap();
        (host, ep, ctx_a, ctx_b)
    };

    // 1. Overlapping subnets via set_link_ipv4_subnet:
    //    Link A: 192.0.2.1 on 192.0.2.0/23 (broadcast 192.0.3.255; 192.0.2.255 is valid unicast!)
    //    Link B: 192.0.2.2 on 192.0.2.0/24 (broadcast 192.0.2.255)
    let (mut host, mut ep, ctx_a, ctx_b) = make_multi_host(11_030, Forwarding::IpNextHop, Forwarding::IpNextHop);
    let ip_a = [192, 0, 2, 1];
    let ip_b = [192, 0, 2, 2];
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_a).into()), ctx_a.link()).unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_b).into()), ctx_b.link()).unwrap();
    host.set_link_ipv4_subnet(ctx_a.link(), v4_prefix("192.0.2.0", 23)).unwrap();
    host.set_link_ipv4_subnet(ctx_b.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("0.0.0.0", 0),
        source: Some(v4_prefix("192.0.2.1", 32)),
        dscp: None,
        link: ctx_a.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("0.0.0.0", 0),
        source: Some(v4_prefix("192.0.2.2", 32)),
        dscp: None,
        link: ctx_b.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();

    // Directed broadcast on arrival link A (192.0.3.255 & 192.0.2.0) IS suppressed across all ICMP originations.
    for bad_a in [[192, 0, 3, 255], [192, 0, 2, 0]] {
        let evil = make_evil(bad_a, ip_a);
        let ts_ovf = make_ts_overflow(bad_a, ip_a);
        assert_eq!(host.receive_processed(ctx_a, SECOND, &evil, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(host.receive_processed(ctx_a, SECOND, &ts_ovf, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
        let unproto = super::common::ip_datagram(ip(core::net::Ipv4Addr::from(bad_a).into(), core::net::Ipv4Addr::from(ip_a).into()), 253, &[1; 16]);
        assert_eq!(host.input_ip(&mut ep, ctx_a, SECOND, &unproto, Default::default(), 0, None), Err(Error::Unsupported));
        let req = echo(ip(core::net::Ipv4Addr::from(bad_a).into(), core::net::Ipv4Addr::from(ip_a).into()), 1, 1, &[7; 8]);
        assert_eq!(host.input_icmp(&mut ep, ctx_a, SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!((host.icmp_output_pending(), host.icmp_output_counters().errors, host.icmp_output_counters().rate_limited_host), (0, 0, 0));

    // Valid unicast source on link A (192.0.2.255) matching link B's /24 broadcast IS NOT falsely suppressed!
    let evil_a = make_evil([192, 0, 2, 255], ip_a);
    assert_eq!(host.receive_processed(ctx_a, 2 * SECOND, &evil_a, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_param_problem_on(&mut host, 2 * SECOND, ctx_a.link(), ip_a, [192, 0, 2, 255], 6);

    let req_a = echo(ip(core::net::Ipv4Addr::from([192, 0, 2, 255]).into(), core::net::Ipv4Addr::from(ip_a).into()), 9, 1, &[5; 8]);
    assert_eq!(
        host.input_icmp(&mut ep, ctx_a, 4 * SECOND, &req_a, None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
    );
    let reply_a = drain_one_on(&mut host, 4 * SECOND, ctx_a.link());
    let (outer, msg) = icmp_payload(&reply_a);
    assert_eq!(
        (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
        (ip(core::net::Ipv4Addr::from(ip_a).into(), core::net::Ipv4Addr::from([192, 0, 2, 255]).into()), &[5; 8][..])
    );

    // Same source 192.0.2.255 arriving on link B (where 192.0.2.0/24 makes it broadcast) IS suppressed.
    let evil_b = make_evil([192, 0, 2, 255], ip_b);
    assert_eq!(host.receive_processed(ctx_b, 6 * SECOND, &evil_b, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    let req_b = echo(ip(core::net::Ipv4Addr::from([192, 0, 2, 255]).into(), core::net::Ipv4Addr::from(ip_b).into()), 9, 2, &[5; 8]);
    assert_eq!(host.input_icmp(&mut ep, ctx_b, 6 * SECOND, &req_b, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(host.icmp_output_pending(), 0);

    // 2. Overlapping OnLink and /32 routes across links (without set_link_ipv4_subnet):
    //    Link A has OnLink 192.0.2.0/23; Link B has OnLink 192.0.2.0/24 and /32 192.0.3.255/32.
    //    Link B's /24 must not suppress 192.0.2.255 on link A, and link B's /32 must not
    //    override link A's /23 broadcast suppression for 192.0.3.255 on link A!
    let (mut host, _ep, ctx_a, ctx_b) = make_multi_host(11_031, Forwarding::IpNextHop, Forwarding::IpNextHop);
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_a).into()), ctx_a.link()).unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_b).into()), ctx_b.link()).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 23),
        source: Some(v4_prefix("192.0.2.1", 32)),
        dscp: None,
        link: ctx_a.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 24),
        source: Some(v4_prefix("192.0.2.2", 32)),
        dscp: None,
        link: ctx_b.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("192.0.3.255", 32),
        source: None,
        dscp: None,
        link: ctx_b.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();

    assert_eq!(host.receive_processed(ctx_a, SECOND, &make_evil([192, 0, 3, 255], ip_a), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(host.icmp_output_pending(), 0);
    assert_eq!(host.receive_processed(ctx_a, 2 * SECOND, &make_evil([192, 0, 2, 255], ip_a), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_param_problem_on(&mut host, 2 * SECOND, ctx_a.link(), ip_a, [192, 0, 2, 255], 6);
    assert_eq!(host.receive_processed(ctx_b, 4 * SECOND, &make_evil([192, 0, 2, 255], ip_b), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(host.icmp_output_pending(), 0);

    // 3. Same-link source selector, DSCP selector, and Forwarder arrival-local scoping:
    //    Link A owns 10.1.0.1 and 10.1.0.2 with Forwarder(9) routes:
    //      - 10.1.0.0/23 (source: None, dscp: None)
    //      - 10.1.0.0/24 (source: Some(10.1.0.2/32), dscp: None)
    //      - 10.1.0.0/24 (source: Some(10.1.0.1/32), dscp: Some(24)) -> ignored for DSCP 0 ICMP
    //      - 10.2.0.0/24 (source: None, dscp: None) -> remote for 10.1.0.1 even though link B owns 10.2.0.1
    let (mut host, _ep, ctx_a, ctx_b) = make_multi_host(
        11_032,
        Forwarding::Forwarder(ForwarderId(9)),
        Forwarding::Forwarder(ForwarderId(10)),
    );
    let (a1, a2, b1) = ([10, 1, 0, 1], [10, 1, 0, 2], [10, 2, 0, 1]);
    host.register_source(unscoped(core::net::Ipv4Addr::from(a1).into()), ctx_a.link()).unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(a2).into()), ctx_a.link()).unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(b1).into()), ctx_b.link()).unwrap();
    for route in [
        path::Route { destination: v4_prefix("10.1.0.0", 23), source: None, dscp: None, link: ctx_a.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 },
        path::Route { destination: v4_prefix("10.1.0.0", 24), source: Some(v4_prefix("10.1.0.2", 32)), dscp: None, link: ctx_a.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 },
        path::Route { destination: v4_prefix("10.1.0.0", 24), source: Some(v4_prefix("10.1.0.1", 32)), dscp: Some(path::Dscp::new(24).unwrap()), link: ctx_a.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 },
        path::Route { destination: v4_prefix("10.2.0.0", 24), source: None, dscp: None, link: ctx_a.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 },
    ] {
        host.add_route(route).unwrap();
    }

    // For a1 (10.1.0.1), neither a2's /24 route nor the DSCP-24 /24 route applies -> 10.1.0.255 is valid unicast!
    assert_eq!(host.receive_processed(ctx_a, SECOND, &make_evil([10, 1, 0, 255], a1), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_param_problem_on(&mut host, SECOND, ctx_a.link(), a1, [10, 1, 0, 255], 6);

    // For a2 (10.1.0.2), the source-matched 10.1.0.0/24 route applies -> 10.1.0.255 IS suppressed!
    assert_eq!(host.receive_processed(ctx_a, 3 * SECOND, &make_evil([10, 1, 0, 255], a2), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(host.icmp_output_pending(), 0);

    // For a1 (10.1.0.1), Forwarder route 10.2.0.0/24 does NOT contain a1 (only link B's b1) -> 10.2.0.255 is NOT suppressed!
    assert_eq!(host.receive_processed(ctx_a, 5 * SECOND, &make_evil([10, 2, 0, 255], a1), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_param_problem_on(&mut host, 5 * SECOND, ctx_a.link(), a1, [10, 2, 0, 255], 6);
}

#[test]
fn ipv4_parameter_problem_enforces_arrival_link_destination_ownership() {
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let (paths, lim) = managed_limits(&cfg, 2, 2, 2, 4, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut host = Host::new(ContextId::new(11_040), paths, lim, cfg.connection.timebase, [0x40; 16]).unwrap();
    let ctx_a = host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let ctx_b = host.register_link(InterfaceKey(2), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let ip_a = core::net::Ipv4Addr::new(192, 0, 2, 1);
    let ip_b = core::net::Ipv4Addr::new(198, 51, 100, 1);
    let peer_a = core::net::Ipv4Addr::new(192, 0, 2, 2);
    let peer_b = core::net::Ipv4Addr::new(198, 51, 100, 2);
    host.register_source(unscoped(ip_a.into()), ctx_a.link()).unwrap();
    host.register_source(unscoped(ip_b.into()), ctx_b.link()).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(),
        source: Some(path::IpPrefix::new(ip_a.into(), 32).unwrap()),
        dscp: None,
        link: ctx_a.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new("0.0.0.0".parse().unwrap(), 0).unwrap(),
        source: Some(path::IpPrefix::new(ip_b.into(), 32).unwrap()),
        dscp: None,
        link: ctx_b.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    let mut ep = Endpoint::new(cfg, [0x40; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();

    let pad = |f: &[u8], o: &[u8]| {
        let mut a = o.to_vec();
        a.resize(a.len().div_ceil(4) * 4, 0);
        with_ipv4_options(f, &a)
    };
    let make_packets = |src: core::net::Ipv4Addr, dst: core::net::Ipv4Addr| {
        let base = udp(ip(src.into(), dst.into()), (40000, 8080), &[0x42; 16]);
        let mut evil = base.clone();
        evil[6] |= 0x80;
        seal_ipv4(&mut evil);
        let bad_opt = pad(&base, &[1, 68, 8, 5, 2, 0, 0, 0, 0]);
        let ts_ovf = pad(&base, &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1]);
        (evil, bad_opt, ts_ovf)
    };

    // Packets addressed to link B's IPv4 address arriving on link A MUST NOT originate
    // ICMPv4 Parameter Problem replies across receive, receive_processed, input_ip, or input_icmp.
    let (evil_to_b, bad_opt_to_b, ts_ovf_to_b) = make_packets(peer_a, ip_b);
    for pkt in [&evil_to_b, &bad_opt_to_b] {
        assert!(host.receive(ctx_a, SECOND, pkt, false, &mut out).is_err());
        assert!(host.receive_processed(ctx_a, SECOND, pkt, false, &mut out, None).is_err());
        assert!(host.input_ip(&mut ep, ctx_a, SECOND, pkt, Default::default(), 0, None).is_err());
        assert!(host.input_icmp(&mut ep, ctx_a, SECOND, pkt, None).is_err());
    }
    assert_eq!(host.receive_processed(ctx_a, SECOND, &ts_ovf_to_b, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
    assert_eq!(host.input_ip(&mut ep, ctx_a, SECOND, &ts_ovf_to_b, Default::default(), 0, None), Ok(ntcp::InputDisposition::Dropped));
    assert_eq!(host.input_icmp(&mut ep, ctx_a, SECOND, &ts_ovf_to_b, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));

    // Post-reassembly Timestamp overflow addressed to link B arriving on link A is also suppressed.
    let big_to_b = udp(ip(peer_a.into(), ip_b.into()), (40000, 8080), &[9; 1600]);
    let mut pieces = frags(&big_to_b, 88, 1000);
    pieces[0] = pad(&pieces[0], &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1]);
    for piece in &pieces[..pieces.len() - 1] {
        assert!(host.receive_processed(ctx_a, SECOND, piece, false, &mut out, None).unwrap().is_none());
    }
    assert_eq!(
        host.receive_processed(ctx_a, SECOND, pieces.last().unwrap(), false, &mut out, None).err(),
        Some(Error::Codec(ntcp_ip::Error::Options))
    );
    assert_eq!((host.icmp_output_pending(), host.icmp_output_counters().errors), (0, 0));

    // Control: packets addressed to the arrival link's own IPv4 address DO originate Type 12 Code 0.
    let drain_ptr = |host: &mut Host, now: u64, expected_link: path::LinkId, expected_outer: IpMetadata| -> u8 {
        let mut buf = vec![0u8; 8192];
        let mut frame = None;
        assert_eq!(
            host.icmp_output(now, &mut buf, |egress, bytes| {
                assert_eq!(egress.link, expected_link);
                frame = Some(bytes.to_vec());
                BackendOutcome::Submitted
            }).unwrap(),
            Some(BackendOutcome::Submitted)
        );
        let (outer, m) = icmp_payload(frame.as_ref().unwrap());
        assert_eq!((outer, &m[..2], ntcp_icmp::checksum(m)), (expected_outer, &[12, 0][..], 0));
        m[4]
    };

    let (evil_on_b, bad_opt_on_b, ts_ovf_on_b) = make_packets(peer_b, ip_b);
    assert_eq!(host.receive_processed(ctx_b, 2 * SECOND, &evil_on_b, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(drain_ptr(&mut host, 2 * SECOND, ctx_b.link(), ip(ip_b.into(), peer_b.into())), 6);
    assert_eq!(host.receive_processed(ctx_b, 4 * SECOND, &bad_opt_on_b, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
    assert_eq!(drain_ptr(&mut host, 4 * SECOND, ctx_b.link(), ip(ip_b.into(), peer_b.into())), 24);
    assert_eq!(host.receive_processed(ctx_b, 6 * SECOND, &ts_ovf_on_b, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
    assert_eq!(drain_ptr(&mut host, 6 * SECOND, ctx_b.link(), ip(ip_b.into(), peer_b.into())), 25);

    let (evil_on_a, _, ts_ovf_on_a) = make_packets(peer_a, ip_a);
    assert_eq!(host.receive_processed(ctx_a, 8 * SECOND, &evil_on_a, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(drain_ptr(&mut host, 8 * SECOND, ctx_a.link(), ip(ip_a.into(), peer_a.into())), 6);
    assert_eq!(host.receive_processed(ctx_a, 10 * SECOND, &ts_ovf_on_a, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
    assert_eq!(drain_ptr(&mut host, 10 * SECOND, ctx_a.link(), ip(ip_a.into(), peer_a.into())), 25);
}

#[test]
fn ipv4_icmp_asymmetric_egress_link_broadcast_suppression() {
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let pad = |f: &[u8], o: &[u8]| {
        let mut a = o.to_vec();
        a.resize(a.len().div_ceil(4) * 4, 0);
        with_ipv4_options(f, &a)
    };
    let make_evil = |src: [u8; 4], dst: [u8; 4]| {
        let mut pkt = udp(
            ip(core::net::Ipv4Addr::from(src).into(), core::net::Ipv4Addr::from(dst).into()),
            (40000, 8080),
            &[0x42; 16],
        );
        pkt[6] |= 0x80;
        seal_ipv4(&mut pkt);
        pkt
    };
    let make_ts_overflow = |src: [u8; 4], dst: [u8; 4]| {
        let base = udp(
            ip(core::net::Ipv4Addr::from(src).into(), core::net::Ipv4Addr::from(dst).into()),
            (40000, 8080),
            &[0x42; 16],
        );
        pad(&base, &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1])
    };
    let drain_one_on = |host: &mut Host, now: u64, expected_link: path::LinkId| -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut frame = None;
        let res = host
            .icmp_output(now, &mut buf, |egress, bytes| {
                assert_eq!(egress.link, expected_link);
                frame = Some(bytes.to_vec());
                BackendOutcome::Submitted
            })
            .unwrap();
        assert_eq!(res, Some(BackendOutcome::Submitted));
        assert_eq!(host.icmp_output_pending(), 0);
        frame.unwrap()
    };

    // 1. Asymmetric return route via egress link B (set_link_ipv4_subnet):
    //    Link A owns 192.0.2.1 (192.0.2.0/24), Link B owns 198.51.100.1 (198.51.100.0/24).
    //    Packets arrive on Link A from 198.51.100.255 / 198.51.100.0 to 192.0.2.1; replies
    //    route out Link B via default gateway route on Link B -> MUST be suppressed!
    let (paths, lim) = managed_limits(&cfg, 3, 4, 4, 8, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut host = Host::new(ContextId::new(11_050), paths, lim, cfg.connection.timebase, [0x50; 16]).unwrap();
    let ctx_a = host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let ctx_b = host.register_link(InterfaceKey(2), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let mut ep = Endpoint::new(cfg.clone(), [0x50; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();
    let (ip_a, ip_b) = ([192, 0, 2, 1], [198, 51, 100, 1]);
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_a).into()), ctx_a.link()).unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_b).into()), ctx_b.link()).unwrap();
    host.set_link_ipv4_subnet(ctx_a.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    host.set_link_ipv4_subnet(ctx_b.link(), v4_prefix("198.51.100.0", 24)).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 24),
        source: None,
        dscp: None,
        link: ctx_a.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("0.0.0.0", 0),
        source: None,
        dscp: None,
        link: ctx_b.link(),
        next_hop: path::NextHop::Gateway(unscoped("198.51.100.254".parse().unwrap())),
        metric: 0,
    }).unwrap();

    for bad_b in [[198, 51, 100, 255], [198, 51, 100, 0]] {
        let evil = make_evil(bad_b, ip_a);
        let ts_ovf = make_ts_overflow(bad_b, ip_a);
        assert_eq!(host.receive_processed(ctx_a, SECOND, &evil, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(host.receive_processed(ctx_a, SECOND, &ts_ovf, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
        let unproto = super::common::ip_datagram(ip(core::net::Ipv4Addr::from(bad_b).into(), core::net::Ipv4Addr::from(ip_a).into()), 253, &[1; 16]);
        assert_eq!(host.input_ip(&mut ep, ctx_a, SECOND, &unproto, Default::default(), 0, None), Err(Error::Unsupported));
        let frag0 = frags(&udp(ip(core::net::Ipv4Addr::from(bad_b).into(), core::net::Ipv4Addr::from(ip_a).into()), (4000, 8080), &[9; 1600]), 92, 1000).remove(0);
        assert!(host.input_ip(&mut ep, ctx_a, SECOND, &frag0, Default::default(), 0, None).is_ok());
        host.service_changes(&mut ep, 62 * SECOND).unwrap();
        let req = echo(ip(core::net::Ipv4Addr::from(bad_b).into(), core::net::Ipv4Addr::from(ip_a).into()), 7, 1, &[5; 8]);
        assert_eq!(host.input_icmp(&mut ep, ctx_a, 63 * SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!(
        (
            host.icmp_output_pending(),
            host.icmp_output_counters().errors,
            host.icmp_output_counters().echo_replies,
            host.icmp_output_counters().rate_limited_host,
        ),
        (0, 0, 0, 0)
    );

    // 2. Asymmetric return route via Forwarder egress link B (without set_link_ipv4_subnet):
    //    Link B's Forwarder route 198.51.100.0/24 contains Link B's own source 198.51.100.1,
    //    so replies from 192.0.2.1 routing out Link B still suppress 198.51.100.255.
    let (paths, lim) = managed_limits(&cfg, 2, 4, 4, 8, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut fwd_host = Host::new(ContextId::new(11_051), paths, lim, cfg.connection.timebase, [0x51; 16]).unwrap();
    let fctx_a = fwd_host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::Forwarder(ForwarderId(1))).unwrap();
    let fctx_b = fwd_host.register_link(InterfaceKey(2), 1500, super::common::std_recv_caps(), Forwarding::Forwarder(ForwarderId(2))).unwrap();
    let mut fep = Endpoint::new(cfg.clone(), [0x51; 32], 0, |_| true).unwrap();
    fwd_host.attach(&mut fep).unwrap();
    fwd_host.register_source(unscoped(core::net::Ipv4Addr::from(ip_a).into()), fctx_a.link()).unwrap();
    fwd_host.register_source(unscoped(core::net::Ipv4Addr::from(ip_b).into()), fctx_b.link()).unwrap();
    fwd_host.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 24),
        source: None,
        dscp: None,
        link: fctx_a.link(),
        next_hop: path::NextHop::Forwarder(ForwarderId(1)),
        metric: 0,
    }).unwrap();
    fwd_host.add_route(path::Route {
        destination: v4_prefix("198.51.100.0", 24),
        source: None,
        dscp: None,
        link: fctx_b.link(),
        next_hop: path::NextHop::Forwarder(ForwarderId(2)),
        metric: 0,
    }).unwrap();
    assert_eq!(fwd_host.receive_processed(fctx_a, SECOND, &make_evil([198, 51, 100, 255], ip_a), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    let freq = echo(ip(core::net::Ipv4Addr::from([198, 51, 100, 255]).into(), core::net::Ipv4Addr::from(ip_a).into()), 7, 2, &[5; 8]);
    assert_eq!(fwd_host.input_icmp(&mut fep, fctx_a, SECOND, &freq, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(fwd_host.icmp_output_pending(), 0);

    // 3. Asymmetric valid unicast across 3 interfaces (Link C has an overlapping broadcast!):
    //    Link A: 192.0.2.1 on 192.0.2.0/24
    //    Link B: 198.51.100.1 on 198.51.100.0/23 (198.51.100.255 is valid unicast!)
    //            plus non-matching source-scoped & DSCP-24 /24 routes on Link B
    //    Link C: 198.51.100.2 on 198.51.100.0/24 (198.51.100.255 IS Link C's broadcast)
    //    Replies to 198.51.100.255 arriving on Link A route out Link B -> MUST be emitted on Link B!
    let (paths, lim) = managed_limits(&cfg, 3, 4, 4, 12, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut tri = Host::new(ContextId::new(11_052), paths, lim, cfg.connection.timebase, [0x52; 16]).unwrap();
    let tctx_a = tri.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let tctx_b = tri.register_link(InterfaceKey(2), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let tctx_c = tri.register_link(InterfaceKey(3), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let mut tep = Endpoint::new(cfg.clone(), [0x52; 32], 0, |_| true).unwrap();
    tri.attach(&mut tep).unwrap();
    let ip_c = [198, 51, 100, 2];
    tri.register_source(unscoped(core::net::Ipv4Addr::from(ip_a).into()), tctx_a.link()).unwrap();
    tri.register_source(unscoped(core::net::Ipv4Addr::from(ip_b).into()), tctx_b.link()).unwrap();
    tri.register_source(unscoped(core::net::Ipv4Addr::from(ip_c).into()), tctx_c.link()).unwrap();
    tri.set_link_ipv4_subnet(tctx_a.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    tri.set_link_ipv4_subnet(tctx_b.link(), v4_prefix("198.51.100.0", 23)).unwrap();
    tri.set_link_ipv4_subnet(tctx_c.link(), v4_prefix("198.51.100.0", 24)).unwrap();
    for route in [
        path::Route { destination: v4_prefix("192.0.2.0", 24), source: None, dscp: None, link: tctx_a.link(), next_hop: path::NextHop::OnLink, metric: 0 },
        path::Route { destination: v4_prefix("198.51.100.0", 23), source: Some(v4_prefix("192.0.2.1", 32)), dscp: None, link: tctx_b.link(), next_hop: path::NextHop::OnLink, metric: 0 },
        path::Route { destination: v4_prefix("198.51.100.0", 24), source: Some(v4_prefix("198.51.100.1", 32)), dscp: None, link: tctx_b.link(), next_hop: path::NextHop::OnLink, metric: 0 },
        path::Route { destination: v4_prefix("198.51.100.0", 24), source: Some(v4_prefix("192.0.2.1", 32)), dscp: Some(path::Dscp::new(24).unwrap()), link: tctx_b.link(), next_hop: path::NextHop::OnLink, metric: 0 },
        path::Route { destination: v4_prefix("198.51.100.0", 24), source: Some(v4_prefix("198.51.100.2", 32)), dscp: None, link: tctx_c.link(), next_hop: path::NextHop::OnLink, metric: 0 },
    ] {
        tri.add_route(route).unwrap();
    }

    // 198.51.100.255 is valid unicast on both Link A and egress Link B -> Parameter Problem & Echo Reply emitted on Link B!
    assert_eq!(tri.receive_processed(tctx_a, 2 * SECOND, &make_evil([198, 51, 100, 255], ip_a), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    let f = drain_one_on(&mut tri, 2 * SECOND, tctx_b.link());
    let (outer, m) = icmp_payload(&f);
    assert_eq!(
        (outer, &m[..2], m[4], ntcp_icmp::checksum(m)),
        (ip(core::net::Ipv4Addr::from(ip_a).into(), core::net::Ipv4Addr::from([198, 51, 100, 255]).into()), &[12, 0][..], 6, 0)
    );

    let treq = echo(ip(core::net::Ipv4Addr::from([198, 51, 100, 255]).into(), core::net::Ipv4Addr::from(ip_a).into()), 9, 3, &[6; 8]);
    assert_eq!(
        tri.input_icmp(&mut tep, tctx_a, 4 * SECOND, &treq, None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
    );
    let reply = drain_one_on(&mut tri, 4 * SECOND, tctx_b.link());
    let (outer, msg) = icmp_payload(&reply);
    assert_eq!(
        (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
        (ip(core::net::Ipv4Addr::from(ip_a).into(), core::net::Ipv4Addr::from([198, 51, 100, 255]).into()), &[6; 8][..])
    );

    // Control: Link B's actual /23 directed broadcast (198.51.101.255) IS suppressed on the asymmetric route!
    assert_eq!(tri.receive_processed(tctx_a, 6 * SECOND, &make_evil([198, 51, 101, 255], ip_a), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    let treq_bad = echo(ip(core::net::Ipv4Addr::from([198, 51, 101, 255]).into(), core::net::Ipv4Addr::from(ip_a).into()), 9, 4, &[6; 8]);
    assert_eq!(tri.input_icmp(&mut tep, tctx_a, 6 * SECOND, &treq_bad, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(tri.icmp_output_pending(), 0);

    // 4. Route change after enqueue: if the resolved egress link flips to Link C (where 198.51.100.255
    //    is a directed broadcast) before drain, plan_icmp_output refuses and discards it cleanly.
    let treq_late = echo(ip(core::net::Ipv4Addr::from([198, 51, 100, 255]).into(), core::net::Ipv4Addr::from(ip_a).into()), 9, 5, &[7; 8]);
    assert_eq!(
        tri.input_icmp(&mut tep, tctx_a, 8 * SECOND, &treq_late, None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
    );
    assert_eq!(tri.icmp_output_pending(), 1);
    tri.add_route(path::Route {
        destination: v4_prefix("198.51.100.0", 24),
        source: Some(v4_prefix("192.0.2.1", 32)),
        dscp: None,
        link: tctx_c.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    let mut buf = vec![0u8; 8192];
    let mut emitted = false;
    assert_eq!(
        tri.icmp_output(8 * SECOND, &mut buf, |_, _| { emitted = true; BackendOutcome::Submitted }),
        Err(Error::Obsolete)
    );
    assert!(!emitted && tri.icmp_output_pending() == 0);
}

#[test]
fn ipv4_non_onlink_slash31_and_slash32_routes_do_not_defeat_subnet_broadcast() {
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let local = [192, 0, 2, 1];
    let make_evil = |src: [u8; 4]| {
        let mut pkt = udp(
            ip(core::net::Ipv4Addr::from(src).into(), core::net::Ipv4Addr::from(local).into()),
            (40000, 8080),
            &[0x42; 16],
        );
        pkt[6] |= 0x80;
        seal_ipv4(&mut pkt);
        pkt
    };
    let drain_one = |host: &mut Host, now: u64| -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut frame = None;
        assert_eq!(
            host.icmp_output(now, &mut buf, |_, bytes| {
                frame = Some(bytes.to_vec());
                BackendOutcome::Submitted
            }).unwrap(),
            Some(BackendOutcome::Submitted)
        );
        assert_eq!(host.icmp_output_pending(), 0);
        frame.unwrap()
    };

    // 1. Forwarder /32 and /31 routes (including 192.0.2.0/31 containing local 192.0.2.1)
    //    MUST NOT defeat set_link_ipv4_subnet(192.0.2.0/24) broadcast suppression.
    let (paths, lim) = managed_limits(&cfg, 1, 2, 2, 8, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut fwd = Host::new(ContextId::new(11_060), paths, lim, cfg.connection.timebase, [0x60; 16]).unwrap();
    let fctx = fwd.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::Forwarder(ForwarderId(9))).unwrap();
    let mut fep = Endpoint::new(cfg.clone(), [0x60; 32], 0, |_| true).unwrap();
    fwd.attach(&mut fep).unwrap();
    fwd.register_source(unscoped(core::net::Ipv4Addr::from(local).into()), fctx.link()).unwrap();
    fwd.set_link_ipv4_subnet(fctx.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    for (net, len) in [("0.0.0.0", 0), ("192.0.2.255", 32), ("192.0.2.254", 31), ("192.0.2.0", 31)] {
        fwd.add_route(path::Route {
            destination: v4_prefix(net, len),
            source: None,
            dscp: None,
            link: fctx.link(),
            next_hop: path::NextHop::Forwarder(ForwarderId(9)),
            metric: 0,
        }).unwrap();
    }
    for bad_src in [[192, 0, 2, 255], [192, 0, 2, 0]] {
        assert_eq!(fwd.receive_processed(fctx, SECOND, &make_evil(bad_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        let req = echo(ip(core::net::Ipv4Addr::from(bad_src).into(), core::net::Ipv4Addr::from(local).into()), 1, 1, &[4; 8]);
        assert_eq!(fwd.input_icmp(&mut fep, fctx, SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!((fwd.icmp_output_pending(), fwd.icmp_output_counters().errors, fwd.icmp_output_counters().echo_replies), (0, 0, 0));
    // Control: unicast 192.0.2.254 still emits Parameter Problem.
    assert_eq!(fwd.receive_processed(fctx, 2 * SECOND, &make_evil([192, 0, 2, 254]), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    let frame = drain_one(&mut fwd, 2 * SECOND);
    let (outer, m) = icmp_payload(&frame);
    assert_eq!((outer, &m[..2], m[4]), (ip(core::net::Ipv4Addr::from(local).into(), core::net::Ipv4Addr::from([192, 0, 2, 254]).into()), &[12, 0][..], 6));

    // 2. Gateway /32 and /31 routes MUST NOT defeat configured /24 subnet broadcast suppression.
    let (paths, lim) = managed_limits(&cfg, 1, 2, 2, 8, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut gw = Host::new(ContextId::new(11_061), paths, lim, cfg.connection.timebase, [0x61; 16]).unwrap();
    let gctx = gw.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let mut gep = Endpoint::new(cfg.clone(), [0x61; 32], 0, |_| true).unwrap();
    gw.attach(&mut gep).unwrap();
    gw.register_source(unscoped(core::net::Ipv4Addr::from(local).into()), gctx.link()).unwrap();
    gw.set_link_ipv4_subnet(gctx.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    gw.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 24),
        source: None,
        dscp: None,
        link: gctx.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    for (net, len) in [("192.0.2.255", 32), ("192.0.2.254", 31), ("192.0.2.0", 31)] {
        gw.add_route(path::Route {
            destination: v4_prefix(net, len),
            source: None,
            dscp: None,
            link: gctx.link(),
            next_hop: path::NextHop::Gateway(unscoped("192.0.2.254".parse().unwrap())),
            metric: 0,
        }).unwrap();
    }
    for bad_src in [[192, 0, 2, 255], [192, 0, 2, 0]] {
        assert_eq!(gw.receive_processed(gctx, SECOND, &make_evil(bad_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        let req = echo(ip(core::net::Ipv4Addr::from(bad_src).into(), core::net::Ipv4Addr::from(local).into()), 1, 2, &[4; 8]);
        assert_eq!(gw.input_icmp(&mut gep, gctx, SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    assert_eq!((gw.icmp_output_pending(), gw.icmp_output_counters().errors, gw.icmp_output_counters().echo_replies), (0, 0, 0));

    // 3. OnLink /32 host route and OnLink /31 (RFC 3021) route DO override coarser /24 broadcast classification.
    let (paths, lim) = managed_limits(&cfg, 1, 2, 2, 8, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut onlink = Host::new(ContextId::new(11_062), paths, lim, cfg.connection.timebase, [0x62; 16]).unwrap();
    let octx = onlink.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let mut oep = Endpoint::new(cfg, [0x62; 32], 0, |_| true).unwrap();
    onlink.attach(&mut oep).unwrap();
    onlink.register_source(unscoped(core::net::Ipv4Addr::from(local).into()), octx.link()).unwrap();
    onlink.set_link_ipv4_subnet(octx.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    for (net, len) in [("192.0.2.0", 24), ("192.0.2.255", 32), ("192.0.2.0", 31)] {
        onlink.add_route(path::Route {
            destination: v4_prefix(net, len),
            source: None,
            dscp: None,
            link: octx.link(),
            next_hop: path::NextHop::OnLink,
            metric: 0,
        }).unwrap();
    }
    for (idx, allowed_src) in [[192, 0, 2, 255], [192, 0, 2, 0]].into_iter().enumerate() {
        let t = (2 + idx as u64 * 4) * SECOND;
        assert_eq!(onlink.receive_processed(octx, t, &make_evil(allowed_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        let err_frame = drain_one(&mut onlink, t);
        let (outer, m) = icmp_payload(&err_frame);
        assert_eq!((outer, &m[..2], m[4]), (ip(core::net::Ipv4Addr::from(local).into(), core::net::Ipv4Addr::from(allowed_src).into()), &[12, 0][..], 6));

        let req = echo(ip(core::net::Ipv4Addr::from(allowed_src).into(), core::net::Ipv4Addr::from(local).into()), 3, idx as u16 + 1, &[8; 8]);
        assert_eq!(
            onlink.input_icmp(&mut oep, octx, t + 2 * SECOND, &req, None).unwrap(),
            IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
        );
        let reply_frame = drain_one(&mut onlink, t + 2 * SECOND);
        let (outer, msg) = icmp_payload(&reply_frame);
        assert_eq!(
            (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
            (ip(core::net::Ipv4Addr::from(local).into(), core::net::Ipv4Addr::from(allowed_src).into()), &[8; 8][..])
        );
    }
}

#[test]
fn empty_reverse_source_route_echo_checks_egress_broadcast_before_enqueue() {
    let mut cfg = config(2);
    cfg.ipv4_options_enabled = true;
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let sr_caps = ReceiveCapabilities {
        ipv4: Ipv4Receive::Enabled { interpretation: true, source_routes: true },
        ..super::common::std_recv_caps()
    };
    let (paths, lim) = managed_limits(&cfg, 2, 4, 4, 8, 1).unwrap();
    let icmp_lim = IcmpOutputLimits { messages: 1, ..STD_ICMP_OUT };
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, icmp_lim).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    lim.ipv4_neighbors = NeighborLimits { entries: 2, pending_packets: 2, addresses: 2, answers: 2 };
    let mut host = Host::new(ContextId::new(11_070), paths, lim, cfg.connection.timebase, [0x70; 16]).unwrap();
    host.set_entropy(super::common::half_entropy());
    let ctx_a = host.register_link(InterfaceKey(1), 1500, sr_caps, Forwarding::IpNextHop).unwrap();
    let ctx_b = host
        .register_neighbor_port(
            InterfaceKey(2),
            1500,
            ReceiveCapabilities { ipv6: Ipv6Receive::Disabled, ..sr_caps },
            NdPort::new([2, 0, 0, 0, 0, 2]),
        )
        .unwrap();
    let mut ep = Endpoint::new(cfg, [0x70; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();
    let (ip_a, ip_b) = ([192, 0, 2, 1], [198, 51, 100, 1]);
    let gw: core::net::Ipv4Addr = "198.51.100.254".parse().unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(ip_a).into()), ctx_a.link()).unwrap();
    host.add_neighbor_address(ctx_b.link(), core::net::Ipv4Addr::from(ip_b)).unwrap();
    host.set_link_ipv4_subnet(ctx_a.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    host.set_link_ipv4_subnet(ctx_b.link(), v4_prefix("198.51.100.0", 24)).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 24),
        source: None,
        dscp: None,
        link: ctx_a.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();
    host.add_route(path::Route {
        destination: v4_prefix("0.0.0.0", 0),
        source: None,
        dscp: None,
        link: ctx_b.link(),
        next_hop: path::NextHop::Gateway(unscoped(gw.into())),
        metric: 0,
    }).unwrap();

    // Fill the single-slot ICMP output queue with a legitimate Echo Reply destined out Link B,
    // then put it in the held state (waiting on ARP for Link B's gateway) so any newly accepted
    // ICMP reply would displace/evict it.
    let valid_src = core::net::Ipv4Addr::from([198, 51, 100, 5]);
    let local_a = core::net::Ipv4Addr::from(ip_a);
    let valid_req = echo(ip(valid_src.into(), local_a.into()), 11, 1, &[0xaa; 8]);
    assert_eq!(
        host.input_icmp(&mut ep, ctx_a, SECOND, &valid_req, None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
    );
    let mut buf = vec![0u8; 8192];
    assert_eq!(
        host.icmp_output(SECOND, &mut buf, |_, _| panic!("must hold pending ARP")).unwrap(),
        Some(BackendOutcome::WouldBlock)
    );
    assert_eq!((host.icmp_output_pending(), host.icmp_output_counters().echo_replies), (1, 1));

    let echo_with_opts = |src: [u8; 4], opts: &[u8]| {
        let mut area = opts.to_vec();
        area.resize(opts.len().div_ceil(4) * 4, 0);
        with_ipv4_options(&echo(ip(core::net::Ipv4Addr::from(src).into(), local_a.into()), 12, 2, &[0xbb; 8]), &area)
    };
    let feed = |host: &mut Host, ep: &mut Endpoint, now: u64, pkt: &[u8]| {
        let mut out = vec![0; 8192];
        let Received::Datagram(d) = host.receive(ctx_a, now, pkt, false, &mut out).unwrap() else { panic!("datagram") };
        let proc = host.process(d, None).unwrap();
        host.input_icmp_datagram(ep, now, proc)
    };

    // Empty reverse source routes arriving on Link A from Link B's subnet broadcasts:
    // (1) 0-hop LSRR [131, 3, 4], (2) legacy 1-hop LSRR recording only sender IP,
    // (3) 0-hop SSRR [137, 3, 4] combined with Record Route (non-empty `options`, empty route).
    for bad_src in [[198, 51, 100, 255], [198, 51, 100, 0]] {
        let legacy_lsrr = [131, 7, 8, bad_src[0], bad_src[1], bad_src[2], bad_src[3]];
        let ssrr_with_rr = [137, 3, 4, 7, 7, 4, 0, 0, 0, 0];
        for opts in [&[131u8, 3, 4][..], &legacy_lsrr[..], &ssrr_with_rr[..]] {
            let req = echo_with_opts(bad_src, opts);
            assert_eq!(feed(&mut host, &mut ep, 2 * SECOND, &req).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        }
    }
    // Neither echo_replies nor held-reply eviction may occur on rejected egress broadcasts.
    assert_eq!(
        (
            host.icmp_output_pending(),
            host.icmp_output_counters().echo_replies,
            host.icmp_output_counters().dropped,
            host.icmp_output_counters().unsent,
        ),
        (1, 1, 0, 0)
    );

    // Resolve Link B's gateway and verify the legitimate queued Echo Reply to 198.51.100.5 survived intact.
    host.add_static_neighbor(ctx_b.link(), gw.into(), [2, 0, 0, 0, 0, 0xfe], 2 * SECOND).unwrap();
    let mut emitted = None;
    assert_eq!(
        host.icmp_output(2 * SECOND, &mut buf, |egress, bytes| {
            assert_eq!(egress.link, ctx_b.link());
            emitted = Some(bytes.to_vec());
            BackendOutcome::Submitted
        }).unwrap(),
        Some(BackendOutcome::Submitted)
    );
    let reply = emitted.unwrap();
    let (outer, msg) = icmp_payload(&reply);
    assert_eq!(
        (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
        (ip(local_a.into(), valid_src.into()), &[0xaa; 8][..])
    );

    // Control: empty reverse source route from a valid unicast source on Link B IS queued and emitted on Link B.
    let ok_src = [198, 51, 100, 6];
    let ok_req = echo_with_opts(ok_src, &[131, 3, 4]);
    assert_eq!(
        feed(&mut host, &mut ep, 4 * SECOND, &ok_req).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
    );
    assert_eq!((host.icmp_output_pending(), host.icmp_output_counters().echo_replies), (1, 2));
    let mut ok_emitted = None;
    assert_eq!(
        host.icmp_output(4 * SECOND, &mut buf, |egress, bytes| {
            assert_eq!(egress.link, ctx_b.link());
            ok_emitted = Some(bytes.to_vec());
            BackendOutcome::Submitted
        }).unwrap(),
        Some(BackendOutcome::Submitted)
    );
    let ok_reply = ok_emitted.unwrap();
    let (outer, msg) = icmp_payload(&ok_reply);
    assert_eq!(
        (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
        (ip(local_a.into(), core::net::Ipv4Addr::from(ok_src).into()), &[0xbb; 8][..])
    );
}

#[test]
fn ipv4_more_specific_forwarder_route_does_not_override_connected_subnet_broadcast() {
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let local = [192, 0, 2, 1];
    let make_evil = |src: [u8; 4]| {
        let mut pkt = udp(
            ip(core::net::Ipv4Addr::from(src).into(), core::net::Ipv4Addr::from(local).into()),
            (40000, 8080),
            &[0x42; 16],
        );
        pkt[6] |= 0x80;
        seal_ipv4(&mut pkt);
        pkt
    };
    let drain_one = |host: &mut Host, now: u64| -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut frame = None;
        assert_eq!(
            host.icmp_output(now, &mut buf, |_, bytes| {
                frame = Some(bytes.to_vec());
                BackendOutcome::Submitted
            }).unwrap(),
            Some(BackendOutcome::Submitted)
        );
        assert_eq!(host.icmp_output_pending(), 0);
        frame.unwrap()
    };

    // Configured /24 connected subnet + more-specific /25 Forwarder route (containing local .1)
    // and coarser /16 Forwarder route:
    //   - .127 (valid unicast inside /24, broadcast of /25) MUST be answered (Echo & ParamProb)
    //   - 192.0.255.255 (valid unicast outside /24, broadcast of /16) MUST be answered
    //   - .255 and .0 (connected /24 broadcast & network) MUST still be suppressed
    let (paths, lim) = managed_limits(&cfg, 1, 2, 2, 8, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut host = Host::new(ContextId::new(11_080), paths, lim, cfg.connection.timebase, [0x80; 16]).unwrap();
    let ctx = host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::Forwarder(ForwarderId(9))).unwrap();
    let mut ep = Endpoint::new(cfg, [0x80; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();
    host.register_source(unscoped(core::net::Ipv4Addr::from(local).into()), ctx.link()).unwrap();
    host.set_link_ipv4_subnet(ctx.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    for (net, len) in [("0.0.0.0", 0), ("192.0.0.0", 16), ("192.0.2.0", 25)] {
        host.add_route(path::Route {
            destination: v4_prefix(net, len),
            source: None,
            dscp: None,
            link: ctx.link(),
            next_hop: path::NextHop::Forwarder(ForwarderId(9)),
            metric: 0,
        }).unwrap();
    }

    for (idx, unicast_src) in [[192, 0, 2, 127], [192, 0, 255, 255]].into_iter().enumerate() {
        let t = (1 + idx as u64 * 4) * SECOND;
        let req = echo(ip(core::net::Ipv4Addr::from(unicast_src).into(), core::net::Ipv4Addr::from(local).into()), 7, idx as u16 + 1, &[0x5a; 8]);
        assert_eq!(
            host.input_icmp(&mut ep, ctx, t, &req, None).unwrap(),
            IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
        );
        let reply = drain_one(&mut host, t);
        let (outer, msg) = icmp_payload(&reply);
        assert_eq!(
            (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
            (ip(core::net::Ipv4Addr::from(local).into(), core::net::Ipv4Addr::from(unicast_src).into()), &[0x5a; 8][..])
        );

        assert_eq!(host.receive_processed(ctx, t + 2 * SECOND, &make_evil(unicast_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        let err_frame = drain_one(&mut host, t + 2 * SECOND);
        let (outer, m) = icmp_payload(&err_frame);
        assert_eq!(
            (outer, &m[..2], m[4], ntcp_icmp::checksum(m)),
            (ip(core::net::Ipv4Addr::from(local).into(), core::net::Ipv4Addr::from(unicast_src).into()), &[12, 0][..], 6, 0)
        );
    }

    let before = host.icmp_output_counters();
    for bcast_src in [[192, 0, 2, 255], [192, 0, 2, 0]] {
        let req = echo(ip(core::net::Ipv4Addr::from(bcast_src).into(), core::net::Ipv4Addr::from(local).into()), 7, 9, &[0x33; 8]);
        assert_eq!(host.input_icmp(&mut ep, ctx, 10 * SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(host.receive_processed(ctx, 10 * SECOND, &make_evil(bcast_src), false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    }
    let after = host.icmp_output_counters();
    assert_eq!((host.icmp_output_pending(), after.echo_replies, after.errors), (0, before.echo_replies, before.errors));
}

#[test]
fn unroutable_icmp_parameter_problem_does_not_evict_held_pending_reply() {
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let pad = |f: &[u8], o: &[u8]| {
        let mut a = o.to_vec();
        a.resize(a.len().div_ceil(4) * 4, 0);
        with_ipv4_options(f, &a)
    };
    let (paths, lim) = managed_limits(&cfg, 1, 2, 2, 4, 1).unwrap();
    let icmp_lim = IcmpOutputLimits { messages: 1, ..STD_ICMP_OUT };
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, icmp_lim).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    lim.ipv4_neighbors = NeighborLimits { entries: 2, pending_packets: 2, addresses: 2, answers: 2 };
    let mut host = Host::new(ContextId::new(11_081), paths, lim, cfg.connection.timebase, [0x81; 16]).unwrap();
    host.set_entropy(super::common::half_entropy());
    let ctx = host
        .register_neighbor_port(
            InterfaceKey(1),
            1500,
            ReceiveCapabilities { ipv6: Ipv6Receive::Disabled, ..super::common::std_recv_caps() },
            NdPort::new([2, 0, 0, 0, 0, 1]),
        )
        .unwrap();
    let mut ep = Endpoint::new(cfg, [0x81; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();
    let local = core::net::Ipv4Addr::new(192, 0, 2, 1);
    let valid_peer = core::net::Ipv4Addr::new(192, 0, 2, 5);
    let unroutable = core::net::Ipv4Addr::new(198, 51, 100, 99);
    host.add_neighbor_address(ctx.link(), local).unwrap();
    host.set_link_ipv4_subnet(ctx.link(), v4_prefix("192.0.2.0", 24)).unwrap();
    // Only 192.0.2.0/24 is routable; 198.51.100.99 has NO return route.
    host.add_route(path::Route {
        destination: v4_prefix("192.0.2.0", 24),
        source: None,
        dscp: None,
        link: ctx.link(),
        next_hop: path::NextHop::OnLink,
        metric: 0,
    }).unwrap();

    // Queue a legitimate Echo Reply to 192.0.2.5 and put it in the held state awaiting ARP.
    let valid_req = echo(ip(valid_peer.into(), local.into()), 21, 1, &[0xab; 8]);
    assert_eq!(
        host.input_icmp(&mut ep, ctx, SECOND, &valid_req, None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
    );
    let mut buf = vec![0u8; 8192];
    assert_eq!(
        host.icmp_output(SECOND, &mut buf, |_, _| panic!("must hold pending ARP")).unwrap(),
        Some(BackendOutcome::WouldBlock)
    );
    assert_eq!((host.icmp_output_pending(), host.icmp_output_counters().echo_replies), (1, 1));

    // Unroutable Parameter Problem (evil bit + Timestamp overflow), Protocol Unreachable, and Echo Request
    // arrive from 198.51.100.99 -> MUST NOT evict the held legitimate Echo Reply!
    let mut evil = udp(ip(unroutable.into(), local.into()), (40000, 8080), &[0x42; 16]);
    evil[6] |= 0x80;
    seal_ipv4(&mut evil);
    let ts_ovf = pad(
        &udp(ip(unroutable.into(), local.into()), (40000, 8080), &[0x42; 16]),
        &[1, 1, 68, 8, 9, 0xf0, 0, 0, 0, 1],
    );
    let unproto = super::common::ip_datagram(ip(unroutable.into(), local.into()), 253, &[1; 16]);
    let unroutable_echo = echo(ip(unroutable.into(), local.into()), 22, 2, &[0xcd; 8]);

    assert_eq!(host.receive_processed(ctx, 2 * SECOND, &evil, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!(host.receive_processed(ctx, 2 * SECOND, &ts_ovf, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Options)));
    assert_eq!(host.input_ip(&mut ep, ctx, 2 * SECOND, &unproto, Default::default(), 0, None), Err(Error::Unsupported));
    assert_eq!(
        host.input_icmp(&mut ep, ctx, 2 * SECOND, &unroutable_echo, None).unwrap(),
        IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Dropped))
    );
    assert_eq!(
        (
            host.icmp_output_pending(),
            host.icmp_output_counters().echo_replies,
            host.icmp_output_counters().errors,
            host.icmp_output_counters().dropped,
            host.icmp_output_counters().unsent,
        ),
        (1, 1, 0, 0, 0)
    );

    // Resolve ARP for 192.0.2.5 and verify the legitimate Echo Reply transmits intact.
    host.add_static_neighbor(ctx.link(), valid_peer.into(), [2, 0, 0, 0, 0, 5], 2 * SECOND).unwrap();
    let mut emitted = None;
    assert_eq!(
        host.icmp_output(2 * SECOND, &mut buf, |egress, bytes| {
            assert_eq!(egress.link, ctx.link());
            assert_eq!(egress.link_layer, Some([2, 0, 0, 0, 0, 5]));
            emitted = Some(bytes.to_vec());
            BackendOutcome::Submitted
        }).unwrap(),
        Some(BackendOutcome::Submitted)
    );
    assert_eq!(host.icmp_output_pending(), 0);
    let reply = emitted.unwrap();
    let (outer, msg) = icmp_payload(&reply);
    assert_eq!(
        (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
        (ip(local.into(), valid_peer.into()), &[0xab; 8][..])
    );

    // Control: a routable Parameter Problem from 192.0.2.6 still originates and transmits.
    let routable_peer = core::net::Ipv4Addr::new(192, 0, 2, 6);
    host.add_static_neighbor(ctx.link(), routable_peer.into(), [2, 0, 0, 0, 0, 6], 3 * SECOND).unwrap();
    let mut evil_ok = udp(ip(routable_peer.into(), local.into()), (40000, 8080), &[0x42; 16]);
    evil_ok[6] |= 0x80;
    seal_ipv4(&mut evil_ok);
    assert_eq!(host.receive_processed(ctx, 3 * SECOND, &evil_ok, false, &mut out, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
    assert_eq!((host.icmp_output_pending(), host.icmp_output_counters().errors), (1, 1));
    let mut err_emitted = None;
    assert_eq!(
        host.icmp_output(3 * SECOND, &mut buf, |_, bytes| {
            err_emitted = Some(bytes.to_vec());
            BackendOutcome::Submitted
        }).unwrap(),
        Some(BackendOutcome::Submitted)
    );
    let (outer, m) = icmp_payload(err_emitted.as_ref().unwrap());
    assert_eq!(
        (outer, &m[..2], m[4], ntcp_icmp::checksum(m)),
        (ip(local.into(), routable_peer.into()), &[12, 0][..], 6, 0)
    );
}

#[test]
fn explicit_ipv4_subnet_ignores_narrower_onlink_routes_for_broadcast() {
    // Reproducer: Ethernet interface with local IP 192.0.3.1 on explicit /23 subnet
    // 192.0.2.0/23 (where 192.0.2.255 and 192.0.3.0 are valid unicast host addresses,
    // while 192.0.2.0 and 192.0.3.255 are subnet-zero / directed broadcast).
    // Adding a more-specific 192.0.2.0/24 OnLink route MUST NOT misclassify 192.0.2.255
    // as directed broadcast, while /23 broadcast stays suppressed and OnLink /31 & /32
    // routes can still override broadcast -> unicast.
    let cfg = config(2);
    let mut out = vec![0; 8192];
    let v4_prefix = |s: &str, len: u8| path::IpPrefix::new(s.parse().unwrap(), len).unwrap();
    let local = core::net::Ipv4Addr::new(192, 0, 3, 1);
    let (paths, lim) = managed_limits(&cfg, 1, 2, 2, 16, 1).unwrap();
    let (paths, mut lim) = managed_icmp_output_limits(paths, lim, STD_ICMP_OUT).unwrap();
    lim.reassembly = STD_REASSEMBLY;
    let mut host = Host::new(ContextId::new(11_070), paths, lim, cfg.connection.timebase, [0x70; 16]).unwrap();
    let ctx = host.register_link(InterfaceKey(1), 1500, super::common::std_recv_caps(), Forwarding::IpNextHop).unwrap();
    let mut ep = Endpoint::new(cfg, [0x70; 32], 0, |_| true).unwrap();
    host.attach(&mut ep).unwrap();
    host.register_source(unscoped(local.into()), ctx.link()).unwrap();
    host.set_link_ipv4_subnet(ctx.link(), v4_prefix("192.0.2.0", 23)).unwrap();
    for (net, len) in [("192.0.2.0", 23), ("192.0.2.0", 24), ("192.0.3.0", 24), ("198.51.100.0", 24)] {
        host.add_route(path::Route {
            destination: v4_prefix(net, len),
            source: None,
            dscp: None,
            link: ctx.link(),
            next_hop: path::NextHop::OnLink,
            metric: 0,
        }).unwrap();
    }

    let make_evil = |src: [u8; 4]| {
        let mut pkt = udp(ip(core::net::Ipv4Addr::from(src).into(), local.into()), (40000, 8080), &[0x42; 16]);
        pkt[6] |= 0x80;
        seal_ipv4(&mut pkt);
        pkt
    };
    let drain_one = |host: &mut Host, now: u64| -> Vec<u8> {
        let mut buf = vec![0u8; 8192];
        let mut frame = None;
        assert_eq!(
            host.icmp_output(now, &mut buf, |_, bytes| {
                frame = Some(bytes.to_vec());
                BackendOutcome::Submitted
            }).unwrap(),
            Some(BackendOutcome::Submitted)
        );
        assert_eq!(host.icmp_output_pending(), 0);
        frame.unwrap()
    };

    // Valid unicast hosts inside 192.0.2.0/23 that sit on /24 boundaries:
    // 192.0.2.255 and 192.0.3.0 MUST receive Echo Replies and Parameter Problems.
    for (idx, unicast) in [[192, 0, 2, 255], [192, 0, 3, 0]].into_iter().enumerate() {
        let t = (2 + idx as u64 * 4) * SECOND;
        let peer = core::net::Ipv4Addr::from(unicast);
        let req = echo(ip(peer.into(), local.into()), 17, idx as u16 + 1, &[0x5a; 8]);
        assert_eq!(
            host.input_icmp(&mut ep, ctx, t, &req, None).unwrap(),
            IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
        );
        let reply = drain_one(&mut host, t);
        let (outer, msg) = icmp_payload(&reply);
        assert_eq!(
            (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
            (ip(local.into(), peer.into()), &[0x5a; 8][..])
        );

        assert_eq!(
            host.receive_processed(ctx, t + 2 * SECOND, &make_evil(unicast), false, &mut out, None).err(),
            Some(Error::Codec(ntcp_ip::Error::Invalid))
        );
        let err = drain_one(&mut host, t + 2 * SECOND);
        let (outer, m) = icmp_payload(&err);
        assert_eq!(
            (outer, &m[..2], m[4], ntcp_icmp::checksum(m)),
            (ip(local.into(), peer.into()), &[12, 0][..], 6, 0)
        );
    }

    // Actual /23 directed broadcast (192.0.3.255), /23 subnet-zero (192.0.2.0), and
    // disjoint secondary OnLink /24 broadcast (198.51.100.255) remain suppressed.
    for bad in [[192, 0, 3, 255], [192, 0, 2, 0], [198, 51, 100, 255]] {
        let peer = core::net::Ipv4Addr::from(bad);
        let req = echo(ip(peer.into(), local.into()), 18, 1, &[0x33; 8]);
        assert_eq!(host.input_icmp(&mut ep, ctx, 20 * SECOND, &req, None).err(), Some(Error::Codec(ntcp_ip::Error::Invalid)));
        assert_eq!(
            host.receive_processed(ctx, 20 * SECOND, &make_evil(bad), false, &mut out, None).err(),
            Some(Error::Codec(ntcp_ip::Error::Invalid))
        );
    }
    assert_eq!(host.icmp_output_pending(), 0);

    // OnLink /32 host and RFC 3021 /31 routes still override /23 broadcast -> unicast.
    for (net, len) in [("192.0.3.255", 32), ("192.0.2.0", 31)] {
        host.add_route(path::Route {
            destination: v4_prefix(net, len),
            source: None,
            dscp: None,
            link: ctx.link(),
            next_hop: path::NextHop::OnLink,
            metric: 0,
        }).unwrap();
    }
    for (idx, overridden) in [[192, 0, 3, 255], [192, 0, 2, 0]].into_iter().enumerate() {
        let t = (30 + idx as u64 * 4) * SECOND;
        let peer = core::net::Ipv4Addr::from(overridden);
        let req = echo(ip(peer.into(), local.into()), 19, idx as u16 + 1, &[0x7c; 8]);
        assert_eq!(
            host.input_icmp(&mut ep, ctx, t, &req, None).unwrap(),
            IcmpDispatch::Completed(IcmpOutcome::Echo(EchoDisposition::Queued))
        );
        let reply = drain_one(&mut host, t);
        let (outer, msg) = icmp_payload(&reply);
        assert_eq!(
            (outer, ntcp_icmp::decode_echo(outer, msg).unwrap().data),
            (ip(local.into(), peer.into()), &[0x7c; 8][..])
        );
    }
}
