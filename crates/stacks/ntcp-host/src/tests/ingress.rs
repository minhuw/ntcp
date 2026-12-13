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
