use super::common::{STD_ICMP_OUT, Side, drain_icmp, echo_packet, input_plain, ip_datagram, ip_meta, udp_datagram};
use super::*;

const UDP_LIM: UdpLimits = UdpLimits { flows: 1, receive_datagrams: 2, max_payload: 4000, events: 1, evicted_signatures: 1, probe_receipts: 2 };
const UDP_OPTS: UdpOptions = UdpOptions { dscp: 0, hop_limit: 64 };
const REASSEMBLY: ReassemblyLimits = ReassemblyLimits {
    assemblies: 4,
    fragments: 600,
    buffered_bytes: 16384 + 600 * DESCRIPTOR,
    ipv4_datagram: 4096,
    ipv6_datagram: 8192,
    ipv4_timeout_seconds: 60,
};
const BIG_REASSEMBLY: ReassemblyLimits = ReassemblyLimits {
    assemblies: 1,
    fragments: 8200,
    buffered_bytes: 66000 + 8200 * DESCRIPTOR,
    ipv4_datagram: 4096,
    ipv6_datagram: 65575,
    ipv4_timeout_seconds: 60,
};

fn side_with(local: SocketAddr, identity: u64, cfg: &EndpointConfig, reassembly: ReassemblyLimits) -> Side {
    let mut s = managed_limited(local, identity, cfg.clone(), false, None, None, |p, l| {
        let (p, l) = managed_udp_limits(p, l, UDP_LIM).unwrap();
        let (p, mut l) = managed_icmp_output_limits(p, l, STD_ICMP_OUT).unwrap();
        l.reassembly = reassembly;
        (p, l, 1)
    });
    s.0.ports[0].as_mut().unwrap().receive.ipv6 = Ipv6Receive::Extensions;
    s
}

fn selector(pkt: &[u8], nh: u8) -> Vec<u8> {
    let mut p = pkt.to_vec();
    p[6] = nh;
    p
}

fn chain(pkt: &[u8], headers: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut next = pkt[6];
    let mut bodies: Vec<Vec<u8>> = headers.iter().map(|h| h.1.clone()).collect();
    for i in (0..bodies.len()).rev() {
        bodies[i][0] = next;
        next = headers[i].0;
    }
    let mut out = pkt[..40].to_vec();
    out[6] = next;
    for b in bodies {
        out.extend_from_slice(&b);
    }
    out.extend_from_slice(&pkt[40..]);
    let plen = (out.len() - 40) as u16;
    out[4..6].copy_from_slice(&plen.to_be_bytes());
    out
}

fn ext_opts(opts: &[u8]) -> Vec<u8> {
    let mut h = vec![0, 0];
    h.extend_from_slice(opts);
    h.resize(h.len().div_ceil(8) * 8, 0);
    h[1] = (h.len() / 8 - 1) as u8;
    h
}

fn routing(kind: u8, segments_left: u8, units: u8) -> Vec<u8> {
    let mut h = vec![0; (usize::from(units) + 1) * 8];
    (h[1], h[2], h[3]) = (units, kind, segments_left);
    h
}

fn frag_hdr(offset: usize, more: bool, id: u32) -> Vec<u8> {
    let mut h = vec![0; 8];
    h[2..4].copy_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
    h[4..8].copy_from_slice(&id.to_be_bytes());
    h
}

fn piece(whole: &[u8], prefix: &[(u8, Vec<u8>)], id: u32, offset: usize, len: usize) -> Vec<u8> {
    let data = &whole[40..];
    let mut base = whole[..40].to_vec();
    base.extend_from_slice(&data[offset..offset + len]);
    let mut hdrs = prefix.to_vec();
    hdrs.push((44, frag_hdr(offset, offset + len < data.len(), id)));
    chain(&base, &hdrs)
}

fn raw_frag(base: &[u8], prefix: &[(u8, Vec<u8>)], proto: u8, offset: usize, more: bool, data: &[u8], id: u32) -> Vec<u8> {
    let mut p = base[..40].to_vec();
    p[6] = proto;
    p.extend_from_slice(data);
    let mut hdrs = prefix.to_vec();
    hdrs.push((44, frag_hdr(offset, more, id)));
    chain(&p, &hdrs)
}

fn drain_v6(side: &mut Side, now: u64) -> Vec<(IpMetadata, Vec<u8>)> {
    drain_icmp(side, now)
        .into_iter()
        .map(|f| {
            let p = ntcp_ip6::parse(&f).unwrap();
            assert_eq!((p.protocol, f[6]), (58, 58));
            (p.ip, p.payload.to_vec())
        })
        .collect()
}

fn problem(side: &mut Side, now: u64, local: IpAddr, remote: IpAddr, invoking: &[u8]) -> (u8, u32) {
    let sent = drain_v6(side, now);
    assert_eq!(sent.len(), 1);
    let (outer, msg) = &sent[0];
    assert_eq!((*outer, msg[0], ntcp_icmp::icmpv6_checksum(*outer, msg)), (ip_meta(local, remote), 4, Ok(0)));
    let quoted = (msg.len() - 8).min(invoking.len());
    assert_eq!(&msg[8..8 + quoted], &invoking[..quoted]);
    (msg[1], u32::from_be_bytes(msg[4..8].try_into().unwrap()))
}

fn discarded(a: &mut Side, frame: &[u8]) {
    let mut out = vec![0; 8192];
    assert!(matches!(a.0.receive(a.2, 1, frame, false, &mut out), Ok(Received::Discarded)));
}

#[test]
fn extension_bearing_transport_and_echo_are_dispatched() {
    let cfg = config(4);
    let (local, remote) = addresses(true);
    let mut a = side_with(local, 81, &cfg, REASSEMBLY);
    let to_us = ip_meta(remote.ip(), local.ip());
    let flow = a.0.udp_open(&a.1, local, None, UDP_OPTS).unwrap();
    let chains: [&[(u8, Vec<u8>)]; 4] = [
        &[(0, ext_opts(&[0x3e, 2, 9, 9, 1, 0]))],
        &[(0, ext_opts(&[])), (60, ext_opts(&[1, 2, 0, 0])), (43, routing(0, 0, 2)), (43, routing(4, 0, 4)), (43, routing(253, 0, 0)), (60, ext_opts(&[0x07, 1, 5]))],
        &[(60, ext_opts(&[])), (60, ext_opts(&[])), (43, routing(4, 0, 2))],
        &[(43, routing(0, 0, 0)), (60, ext_opts(&[0; 14]))],
    ];
    let mut bytes = [0; 64];
    for (n, hdrs) in chains.iter().enumerate() {
        let payload = [n as u8; 21];
        let frame = chain(&udp_datagram(to_us, (remote.port(), local.port()), &payload), hdrs);
        assert!(frame.len() > 69);
        assert_eq!(input_plain(&mut a, 1, &frame), Ok(ntcp::InputDisposition::Processed));
        assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), Some((remote, payload.len())));
        assert_eq!(&bytes[..21], &payload);
        let req = chain(&echo_packet(to_us, ntcp_icmp::EchoKind::Request, 0x4242, n as u16, &payload), hdrs);
        assert_eq!(input_plain(&mut a, 2, &req), Ok(ntcp::InputDisposition::Processed));
        let sent = drain_v6(&mut a, 2);
        assert_eq!(sent.len(), 1);
        let reply = ntcp_icmp::decode_echo(sent[0].0, &sent[0].1).unwrap();
        assert_eq!((reply.kind, reply.sequence, reply.data), (ntcp_icmp::EchoKind::Reply, n as u16, &payload[..]));
    }
    let mut corrupt = chain(&udp_datagram(to_us, (remote.port(), local.port()), &[1; 8]), chains[1]);
    *corrupt.last_mut().unwrap() ^= 1;
    input_plain(&mut a, 3, &corrupt).ok();
    assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), None);

    // TCP with Destination Options on every incoming segment.
    let mut b = managed(remote, 82, cfg.clone());
    let listener = a.1.listen(local, 4).unwrap();
    let id = b.1.connect_with_path_provider(0, remote, local, super::options(&cfg, 0), &mut b.0).unwrap();
    let (mut now, mut written) = (10, 0);
    for _ in 0..64 {
        now += 10;
        let mut work = false;
        if let Some(frame) = emit(&mut b.0, &mut b.1, now) {
            input_plain(&mut a, now + 1, &chain(&frame, &[(60, ext_opts(&[1, 2, 0, 0]))])).unwrap();
            work = true;
        }
        if let Some(frame) = emit(&mut a.0, &mut a.1, now + 2) {
            super::input(&mut b.0, &mut b.1, b.2, now + 3, &frame, 0);
            work = true;
        }
        if !work {
            if written != 0 { break; }
            written = b.1.write(id, &[7; 300]).unwrap();
        }
    }
    let child = a.1.accept(listener).unwrap();
    let mut read = [0; 600];
    assert_eq!(a.1.read(child, &mut read).unwrap(), 300);
    assert_eq!(&read[..300], &[7; 300]);
}

#[test]
fn refused_chains_multicast_suppression_and_port_unreachable() {
    let cfg = config(2);
    let (local, remote) = addresses(true);
    let mut a = side_with(local, 83, &cfg, REASSEMBLY);
    let to_us = ip_meta(remote.ip(), local.ip());
    let sec = cfg.connection.timebase.units_per_second;
    let base = udp_datagram(to_us, (remote.port(), local.port()), &[3; 16]);
    let cases = [
        (chain(&base, &[(60, ext_opts(&[1, 0, 0x9e, 1, 0]))]), Some((2, 44))),
        (chain(&base, &[(0, ext_opts(&[0xde, 0]))]), Some((2, 42))),
        (chain(&base, &[(60, ext_opts(&[0x5e, 0]))]), None),
        (chain(&base, &[(60, ext_opts(&[])), (0, ext_opts(&[]))]), Some((1, 40))),
        (chain(&selector(&base, 50), &[(60, ext_opts(&[]))]), Some((1, 40))),
        (selector(&base, 51), Some((1, 6))),
        (chain(&base, &[(43, routing(0, 1, 2))]), Some((0, 42))),
        (chain(&base, &[(60, ext_opts(&[])), (43, routing(4, 1, 2))]), Some((0, 50))),
        (chain(&base, &[(43, routing(200, 3, 0))]), Some((0, 42))),
        (chain(&base, &[(60, ext_opts(&[1, 9]))]), Some((0, 43))),
    ];
    for (n, (frame, expected)) in cases.iter().enumerate() {
        let now = sec * n as u64;
        assert!(input_plain(&mut a, now, frame).is_err(), "case {n}");
        match expected {
            Some(exp) => assert_eq!(problem(&mut a, now, local.ip(), remote.ip(), frame), *exp, "case {n}"),
            None => assert!(drain_v6(&mut a, now).is_empty(), "case {n}"),
        }
    }
    let mut short = chain(&ip_datagram(to_us, 59, &[]), &[(60, ext_opts(&[0; 14]))]);
    short[4..6].copy_from_slice(&8u16.to_be_bytes());
    short.truncate(48);
    assert!(input_plain(&mut a, 20 * sec, &short).is_err());
    assert_eq!(problem(&mut a, 20 * sec, local.ip(), remote.ip(), &short), (0, 41));

    let mut trunc = chain(&base, &[(60, ext_opts(&[0xde, 0]))]);
    trunc.pop();
    assert!(input_plain(&mut a, 21 * sec, &trunc).is_err());
    assert!(drain_v6(&mut a, 21 * sec).is_empty());

    // ICMPv6 error/Redirect behind refused chain stays silent; Echo Request draws Parameter Problem.
    let err_msg = chain(&ip_datagram(to_us, 58, &[1, 4, 0, 0, 0, 0, 0, 0]), &[(60, ext_opts(&[0xde, 0]))]);
    assert!(input_plain(&mut a, 22 * sec, &err_msg).is_err() && drain_v6(&mut a, 22 * sec).is_empty());
    let req = chain(&echo_packet(to_us, ntcp_icmp::EchoKind::Request, 0x4242, 1, &[2; 8]), &[(60, ext_opts(&[0xde, 0]))]);
    assert!(input_plain(&mut a, 23 * sec, &req).is_err());
    assert_eq!(problem(&mut a, 23 * sec, local.ip(), remote.ip(), &req), (2, 42));
    let misplaced = [(60, ext_opts(&[])), (0, ext_opts(&[]))];
    for (n, msg) in [[1u8, 4, 0, 0, 0, 0, 0, 0], [137, 0, 0, 0, 0, 0, 0, 0]].iter().enumerate() {
        let now = 23 * sec + (n as u64 + 1) * sec / 4;
        assert!(input_plain(&mut a, now, &chain(&ip_datagram(to_us, 58, msg), &misplaced)).is_err());
        assert!(drain_v6(&mut a, now).is_empty());
    }
    let req2 = chain(&echo_packet(to_us, ntcp_icmp::EchoKind::Request, 0x4242, 2, &[2; 8]), &misplaced);
    assert!(input_plain(&mut a, 23 * sec + 3 * sec / 4, &req2).is_err());
    assert_eq!(problem(&mut a, 23 * sec + 3 * sec / 4, local.ip(), remote.ip(), &req2), (1, 40));

    // Multicast source stays silent; No Next Header hides trailing octets.
    let mut mcast = chain(&base, &[(60, ext_opts(&[0x9e, 0]))]);
    mcast[8] = 0xff;
    assert!(input_plain(&mut a, 24 * sec, &mcast).is_err() && drain_v6(&mut a, 24 * sec).is_empty());
    let mut empty = chain(&ip_datagram(to_us, 59, &[0xde; 16]), &[(60, ext_opts(&[]))]);
    empty[46] = 59;
    let mut out = vec![0; 8192];
    assert!(matches!(a.0.receive(a.2, 25 * sec, &empty, false, &mut out), Ok(Received::Datagram(_))));
    assert!(drain_v6(&mut a, 25 * sec).is_empty());

    // Link-layer multicast suppression + shared 6-token rate limiter.
    let mut a = side_with(local, 84, &cfg, REASSEMBLY);
    let report = chain(&base, &[(60, ext_opts(&[0x9e, 0]))]);
    let unless = chain(&base, &[(60, ext_opts(&[0xde, 0]))]);
    let routed = chain(&base, &[(43, routing(0, 1, 2))]);
    for f in [&unless, &routed] {
        assert!(a.0.receive(a.2, 1, f, true, &mut out).is_err() && drain_v6(&mut a, 1).is_empty());
    }
    assert!(a.0.receive(a.2, 1, &report, true, &mut out).is_err());
    assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &report), (2, 42));
    let mut sent = 0;
    for _ in 0..12 {
        assert!(input_plain(&mut a, 2, &unless).is_err());
        sent += drain_v6(&mut a, 2).len();
    }
    assert_eq!(sent, 5);
    assert!(input_plain(&mut a, 2 + sec / 10, &routed).is_err());
    assert_eq!(drain_v6(&mut a, 2 + sec / 10).len(), 1);

    // UDP without a flow draws Port Unreachable (1/4) on unicast, silent on link-multicast.
    let mut a = side_with(local, 86, &cfg, REASSEMBLY);
    let dgram = udp_datagram(to_us, (remote.port(), 9), &[5; 32]);
    assert_eq!(input_plain(&mut a, 1, &dgram).unwrap(), ntcp::InputDisposition::Dropped);
    let sent = drain_v6(&mut a, 1);
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].0, sent[0].1[0], sent[0].1[1], &sent[0].1[4..8], &sent[0].1[8..]), (ip_meta(local.ip(), remote.ip()), 1, 4, &[0u8; 4][..], &dgram[..]));
    assert_eq!((ntcp_icmp::icmpv6_checksum(sent[0].0, &sent[0].1), a.0.icmp_output_counters().errors), (Ok(0), 1));
    let Ok(Received::Datagram(r)) = a.0.receive(a.2, 2, &dgram, true, &mut out) else { panic!("datagram") };
    let proc = a.0.process(r, None).unwrap();
    assert!(proc.link_multicast());
    assert_eq!(a.0.input_datagram(&mut a.1, 2, proc, RxPacketMetadata::default(), 0).unwrap(), ntcp::InputDisposition::Dropped);
    assert!(drain_v6(&mut a, 2).is_empty());
}

#[test]
fn extension_reassembly_and_fragment_errors() {
    let cfg = config(2);
    let (local, remote) = addresses(true);
    let to_us = ip_meta(remote.ip(), local.ip());
    let mut a = side_with(local, 85, &cfg, REASSEMBLY);
    let flow = a.0.udp_open(&a.1, local, None, UDP_OPTS).unwrap();
    let payload: Vec<u8> = (0..3000).map(|i| (i * 11) as u8).collect();
    let whole = chain(&udp_datagram(to_us, (remote.port(), local.port()), &payload), &[(60, ext_opts(&[1, 4, 0, 0, 0, 0]))]);
    let mut padn = vec![1, 244];
    padn.resize(246, 0);
    let long = (60, ext_opts(&padn));
    assert_eq!(40 + long.1.len(), 288);
    let zero_prefix = [(0, ext_opts(&[])), (43, routing(4, 0, 2)), long];
    let other_prefix = [(60, ext_opts(&[]))];
    let data = whole.len() - 40;
    let mut bytes = vec![0; 4000];
    let mut out = vec![0; 8192];
    for (id, zero_last) in [(1, true), (2, false)] {
        let mut frames = [piece(&whole, &zero_prefix, id, 0, 1200), piece(&whole, &other_prefix, id, 1200, 1200), piece(&whole, &[], id, 2400, data - 2400)];
        if zero_last {
            frames.rotate_left(1);
        }
        for f in &frames[..2] {
            assert_eq!(input_plain(&mut a, 1, f), Ok(ntcp::InputDisposition::Processed));
        }
        let Ok(Received::Datagram(done)) = a.0.receive(a.2, 1, &frames[2], false, &mut out) else { panic!("reassembled") };
        assert_eq!(done.bytes(), &chain(&whole, &zero_prefix)[..]);
        let proc = a.0.process(done, None).unwrap();
        assert_eq!(a.0.input_datagram(&mut a.1, 1, proc, RxPacketMetadata::default(), 0), Ok(ntcp::InputDisposition::Processed));
        assert_eq!(a.0.udp_receive(flow, &mut bytes).unwrap(), Some((remote, payload.len())));
        assert_eq!(&bytes[..payload.len()], &payload[..]);
    }
    assert_eq!(input_plain(&mut a, 2, &piece(&whole, &zero_prefix, 3, 0, data)), Ok(ntcp::InputDisposition::Processed));
    assert!(a.0.udp_receive(flow, &mut bytes).unwrap().is_some());
    let refused = chain(&udp_datagram(to_us, (remote.port(), local.port()), &payload), &[(60, ext_opts(&[0x9e, 0]))]);
    for (offset, len) in [(1200, data - 1200), (0, 1200)] {
        assert!(drain_v6(&mut a, 3).is_empty());
        assert_eq!(input_plain(&mut a, 3, &piece(&refused, &other_prefix, 4, offset, len)).is_err(), offset == 0);
    }
    assert_eq!(problem(&mut a, 3, local.ip(), remote.ip(), &chain(&refused, &other_prefix)), (2, 50));
    assert_eq!(a.0.reassembly_counters().completed, 3);

    // Fragment errors follow actual chain; overlap abandons silently; atomic isolated.
    let mut a = side_with(local, 86, &cfg, REASSEMBLY);
    let base = udp_datagram(to_us, (remote.port(), local.port()), &[0; 16]);
    let prefix = [(60, ext_opts(&[0; 14]))];
    discarded(&mut a, &raw_frag(&base, &[], 17, 65520, false, &[1; 8], 1));
    assert!(drain_v6(&mut a, 1).is_empty() && a.0.reassembly_counters().discarded.capacity == 1);
    let behind = raw_frag(&base, &prefix, 17, 65520, false, &[1; 8], 2);
    discarded(&mut a, &behind);
    assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &behind), (0, 58));
    let mis = raw_frag(&base, &prefix, 17, 8, true, &[1; 9], 3);
    discarded(&mut a, &mis);
    assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &mis), (0, 4));
    let mut post = vec![17, 2];
    post.resize(16, 0);
    let chain_past = raw_frag(&base, &prefix, 60, 0, true, &post, 5);
    assert!(a.0.receive(a.2, 1, &chain_past, false, &mut out).is_err());
    assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &chain_past), (3, 0));
    let mut tcp = vec![0; 16];
    tcp[12] = 0x50;
    let short_tcp = raw_frag(&base, &prefix, 6, 0, true, &tcp, 6);
    discarded(&mut a, &short_tcp);
    assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &short_tcp), (3, 0));
    assert!(matches!(a.0.receive(a.2, 1, &raw_frag(&base, &prefix, 59, 0, true, &[0; 8], 7), false, &mut out), Ok(Received::Held)));

    assert!(matches!(a.0.receive(a.2, 1, &raw_frag(&base, &prefix, 17, 0, true, &[0; 32], 8), false, &mut out), Ok(Received::Held)));
    discarded(&mut a, &raw_frag(&base, &[], 17, 16, true, &[0; 32], 8));
    discarded(&mut a, &raw_frag(&base, &prefix, 17, 64, true, &[1; 9], 8));
    discarded(&mut a, &raw_frag(&base, &prefix, 17, 65520, false, &[1; 8], 8));
    discarded(&mut a, &raw_frag(&base, &prefix, 60, 0, true, &post, 8));
    let reported = [(60, ext_opts(&[0x9e, 0]))];
    discarded(&mut a, &raw_frag(&base, &reported, 17, 64, true, &[1; 8], 8));
    assert!(drain_v6(&mut a, 1).is_empty());
    let disc = a.0.reassembly_counters().discarded;
    assert_eq!((disc.overlap, disc.rejected), (1, 4));
    let flow = a.0.udp_open(&a.1, local, None, UDP_OPTS).unwrap();
    assert_eq!(input_plain(&mut a, 1, &raw_frag(&base, &prefix, 17, 0, false, &base[40..], 8)), Ok(ntcp::InputDisposition::Processed));
    let mut buf = [0; 64];
    assert_eq!((a.0.udp_receive(flow, &mut buf).unwrap(), a.0.reassembly_counters().discarded.rejected), (Some((remote, 16)), 4));
    let rep_chain = raw_frag(&base, &reported, 17, 64, true, &[1; 8], 10);
    assert!(a.0.receive(a.2, 1, &rep_chain, false, &mut out).is_err());
    assert_eq!(problem(&mut a, 1, local.ip(), remote.ip(), &rep_chain), (2, 42));

    // Contradiction when frag-0's unfragmentable prefix pushes already-held tail past 65535;
    // conversely, once frag-0 is held, later fragment's longer prefix does not cause oversize.
    let mut b = side_with(local, 87, &cfg, BIG_REASSEMBLY);
    let stored = raw_frag(&base, &[], 17, 65520, false, &[1; 8], 9);
    assert!(matches!(b.0.receive(b.2, 1, &stored, false, &mut out), Ok(Received::Held)));
    discarded(&mut b, &raw_frag(&base, &prefix, 17, 0, true, &[0; 8], 9));
    let d = b.0.reassembly_counters().discarded;
    assert!(drain_v6(&mut b, 1).is_empty() && (d.contradiction, d.oversize) == (1, 0));
    assert!(matches!(b.0.receive(b.2, 1, &stored, false, &mut out), Ok(Received::Held)));

    let mut c = side_with(local, 88, &cfg, BIG_REASSEMBLY);
    assert!(matches!(c.0.receive(c.2, 1, &raw_frag(&base, &[], 17, 0, true, &base[40..56], 11), false, &mut out), Ok(Received::Held)));
    assert!(matches!(c.0.receive(c.2, 1, &raw_frag(&base, &prefix, 17, 65520, false, &[1; 8], 11), false, &mut out), Ok(Received::Held)));
    assert!(drain_v6(&mut c, 1).is_empty() && c.0.reassembly_counters().discarded.oversize == 0);
}
