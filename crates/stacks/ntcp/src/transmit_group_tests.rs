extern crate std;
use super::*;
use crate::connection::test_support::{departure_snapshot, probe_size, recovering, snd_sml, timer_recovering};
use crate::test_support::{addr4, addr6, exchange_endpoints};
use std::vec::Vec;

fn connected_with(ipv6: bool, timestamps: bool, peer_receive: usize, adjust: impl Fn(&mut ConnectionConfig)) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let mk = |receive| {
        let mut c = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig { initial_search_low: Some(if ipv6 { 1280 } else { 1040 }), ..crate::PmtudConfig::new(1500) }),
            mss: 1000, nagle: false, sack: true, timestamps, prr_pacing: false,
            initial_window: crate::InitialWindow::Iw10, send_capacity: 16_384, receive_capacity: receive,
            ..Default::default()
        };
        adjust(&mut c);
        Endpoint::new(EndpointConfig { max_connections: 4, max_listeners: 2, connection: c, ..Default::default() }, [1; 32], 0, |_| true).unwrap()
    };
    let (mut a, mut b) = (mk(16_384), mk(peer_receive));
    let (local, remote) = if ipv6 { (addr6(1, 40000), addr6(2, 8080)) } else { (addr4(1, 40000), addr4(2, 8080)) };
    let listener = b.listen(remote, 4).unwrap();
    let client = a.connect(0, local, remote).unwrap();
    exchange_endpoints(&mut a, &mut b, 1);
    let server = b.accept(listener).unwrap();
    (a, b, client, server)
}

fn pair(ipv6: bool, timestamps: bool, peer_receive: usize) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, b, client, server) = connected_with(ipv6, timestamps, peer_receive, |_| {});
    a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
    (a, b, client, server)
}

fn limits() -> crate::TransmitGroupLimits {
    crate::TransmitGroupLimits { max_bytes: usize::MAX, max_segments: usize::MAX, allow_psh: true, allow_cwr: true, allow_options: true }
}

fn ip4() -> crate::IpMetadata {
    crate::IpMetadata { source: addr4(1, 0).ip(), destination: addr4(2, 0).ip() }
}

fn sml(e: &Endpoint, id: ConnectionId) -> crate::seq::Seq {
    snd_sml(&e.retained_slot(id).unwrap().connection)
}

fn group_payload(e: &Endpoint, group: crate::TransmitGroup) -> Vec<u8> {
    e.with_transmit_group_parts(group, |parts| {
        let mut out = Vec::new();
        for p in parts { out.extend_from_slice(p.bytes()); }
        out
    }).unwrap()
}

fn cut(e: &Endpoint, group: crate::TransmitGroup) -> Vec<Vec<u8>> {
    let view = e.transmit_group(group).unwrap();
    let payload = group_payload(e, group);
    assert_eq!(payload.len(), view.payload_len);
    let size = view.segment_payload_len;
    (0..view.segment_count).map(|n| {
        let mut hdr = view.header;
        hdr.sequence = hdr.sequence.wrapping_add((n * size) as u32);
        if n + 1 != view.segment_count { hdr.flags &= !(wire::PSH | wire::FIN); }
        if n != 0 { hdr.flags &= !wire::CWR; }
        let mut out = [0; 2048];
        let len = wire::encode(view.packet.ip, hdr, view.options, &payload[n * size..((n + 1) * size).min(payload.len())], &mut out).unwrap();
        out[..len].to_vec()
    }).collect()
}

fn sent(e: &mut Endpoint, now: Instant) -> Vec<(crate::IpMetadata, Vec<u8>)> {
    let (mut out, mut pkts) = ([0; 2048], Vec::new());
    while let Some(p) = e.poll_transmit(now, &mut out, 16).unwrap().packet {
        pkts.push((p.ip, out[..p.len].to_vec()));
    }
    pkts
}

fn deliver(peer: &mut Endpoint, ip: crate::IpMetadata, wire: &[Vec<u8>], now: Instant) -> Vec<(crate::IpMetadata, Vec<u8>)> {
    let mut acks = Vec::new();
    for seg in wire { peer.input(now, ip, seg).unwrap(); acks.extend(sent(peer, now)); }
    acks
}

fn drain(e: &mut Endpoint, id: ConnectionId, now: Instant) -> (Vec<Vec<u8>>, Vec<usize>) {
    let (mut out, mut wire, mut groups) = ([0; 2048], Vec::new(), Vec::new());
    loop {
        let (poll, attempt) = e.poll_reserved_transmit_for(now, id, &mut out, 16).unwrap();
        let Some(p) = poll.packet else { return (wire, groups); };
        let att = attempt.unwrap();
        if let Some(grp) = e.prepare_transmit_group(att, limits()).unwrap() {
            let segs = cut(e, grp);
            groups.push(segs.len());
            wire.extend(segs);
            assert!(e.accept_transmit_group(now, grp).unwrap());
        } else {
            wire.push(out[..p.len].to_vec());
            assert!(e.accept_transmit(now, att).unwrap());
        }
    }
}

fn ungroupable(e: &mut Endpoint, id: ConnectionId, now: Instant) -> Vec<Vec<u8>> {
    let (mut out, mut pkts) = ([0; 2048], Vec::new());
    loop {
        let (poll, att) = e.poll_reserved_transmit_for(now, id, &mut out, 16).unwrap();
        let Some(p) = poll.packet else { return pkts; };
        let att = att.unwrap();
        assert_eq!(e.prepare_transmit_group(att, limits()).unwrap(), None);
        assert!(e.accept_transmit(now, att).unwrap());
        pkts.push(out[..p.len].to_vec());
    }
}

fn add_cwr(a: &mut Endpoint) {
    a.reservations[0].current.as_mut().unwrap().departure.as_mut().unwrap().segmentation.as_mut().unwrap().terminal_flags |= wire::CWR;
}

#[test]
fn group_acceptance_v4_v6_timestamps_submitted_and_lifecycle() {
    let mut out = [0; 2048];
    for (ipv6, timestamps, submitted) in [(false, false, false), (false, true, true), (true, true, false), (true, false, true)] {
        let (mut a, mut peer, id, server) = pair(ipv6, timestamps, 16_384);
        let data: Vec<u8> = (0..7000).map(|i| (i * 7) as u8).collect();
        a.write(id, &data).unwrap();
        let (_, att) = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap();
        let att = att.unwrap();
        let s = a.transmit_segmentation(att).unwrap();
        let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
        let view = a.transmit_group(grp).unwrap();
        assert!(view.segment_count == s.payload_len.div_ceil(s.segment_payload_len) && view.segment_count >= 6);
        assert!(view.options.len() == if timestamps { 12 } else { 0 } && view.packet.len == s.tcp_header_len + view.payload_len && view.packet.tx_timestamp.is_none());
        assert_eq!(group_payload(&a, grp), &data[..view.payload_len]);
        let segs = cut(&a, grp);
        let (ip, ip_hdr) = (view.packet.ip, if ipv6 { 40 } else { 20 });
        let each = crate::PhysicalReceipt { ip_packet_len: (ip_hdr + view.packet.len - view.payload_len + view.segment_payload_len) as u32, dont_fragment: true };
        assert!(if submitted { a.accept_transmit_group_submitted(3, grp, each).unwrap() } else { a.accept_transmit_group(3, grp).unwrap() });
        assert!(a.transmit_group(grp).is_none() && !a.validate_transmit_group(3, grp).unwrap() && !a.accept_transmit_group(3, grp).unwrap() && !a.reject_unsubmitted_group(grp).unwrap());
        let acks = deliver(&mut peer, ip, &segs, 4);
        assert!(!acks.is_empty());
        for (aip, ack) in &acks { a.input(5, *aip, ack).unwrap(); }
        let mut received = [0; 7000];
        let n = peer.read(server, &mut received).unwrap();
        assert_eq!(&received[..n], &data[..n]);
    }

    // Validation, rejection, abandonment, and backwards-time checks leave state intact.
    let (mut a, _, id, _) = pair(false, true, 16_384);
    a.write(id, &[1; 7000]).unwrap();
    let (poll, att) = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap();
    let (first, att) = (out[..poll.packet.unwrap().len].to_vec(), att.unwrap());
    let before = departure_snapshot(&a.retained_slot(id).unwrap().connection);
    let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
    assert!(a.transmit_segmentation(att).is_none() && !a.accept_transmit(3, att).unwrap() && !a.reject_unsubmitted(att).unwrap() && !a.abandon_transmit(att).unwrap());
    assert_eq!(a.prepare_transmit_group(att, limits()).unwrap(), None);
    crate::allocation_tests::fail_after(0, || { for t in [2, 3, 50] { assert!(a.validate_transmit_group(t, grp).unwrap()); } });
    assert_eq!(departure_snapshot(&a.retained_slot(id).unwrap().connection), before);
    assert_eq!((a.now, a.poll_reserved_transmit_for(4, id, &mut out, 1)), (2, Err(EndpointError::OutputReserved)));
    assert_eq!((a.validate_transmit_group(1, grp), a.accept_transmit_group(1, grp)), (Err(Error::TimeWentBackwards.into()), Err(Error::TimeWentBackwards.into())));
    assert!(a.reject_unsubmitted_group(grp).unwrap() && !a.reject_unsubmitted_group(grp).unwrap() && !a.validate_transmit_group(5, grp).unwrap() && a.transmit_group(grp).is_none());
    let (poll, again) = a.poll_reserved_transmit_for(5, id, &mut out, 1).unwrap();
    assert_eq!(&out[..poll.packet.unwrap().len], &first[..]);
    let second = a.prepare_transmit_group(again.unwrap(), limits()).unwrap().unwrap();
    assert!(second != grp && !a.accept_transmit_group(5, grp).unwrap() && a.accept_transmit_group(5, second).unwrap());

    let (mut a, _, id, _) = pair(false, true, 16_384);
    a.write(id, &[1; 7000]).unwrap();
    let (_, att) = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap();
    let grp = a.prepare_transmit_group(att.unwrap(), limits()).unwrap().unwrap();
    assert!(a.reject_unsubmitted_group(grp).unwrap() && a.abandon_transmit_group(grp).unwrap() && !a.abandon_transmit_group(grp).unwrap());
    assert!(!a.is_output_reserved(id) && a.close_reason(id).unwrap() == Some(crate::CloseReason::Aborted));

    // Refused GSO range restamps TSval until first segment departs, then repeats range TSval.
    let (mut a, _, id, _) = pair(false, true, 16_384);
    a.write(id, &[1; 7000]).unwrap();
    let (poll, att) = a.poll_reserved_transmit_for(1_000, id, &mut out, 1).unwrap();
    let selected = out[..poll.packet.unwrap().len].to_vec();
    assert!(selected[20..24] == [1, 1, 8, 10] && a.reject_unsubmitted(att.unwrap()).unwrap());
    let tsval = a.retained_slot(id).unwrap().connection.timestamp_value(3_000);
    let (poll, att) = a.poll_reserved_transmit_for(3_000, id, &mut out, 1).unwrap();
    let p = poll.packet.unwrap();
    let rebuilt = out[..p.len].to_vec();
    assert!(tsval.to_be_bytes() != selected[24..28] && rebuilt[24..28] == tsval.to_be_bytes());
    wire::parse(p.ip, &rebuilt).unwrap();
    assert!(a.accept_transmit(3_000, att.unwrap()).unwrap());
    let (poll, att) = a.poll_reserved_transmit_for(5_000, id, &mut out, 1).unwrap();
    assert!(out[20..32] == rebuilt[20..32] && a.reject_unsubmitted(att.unwrap()).unwrap());
    let (poll2, att) = a.poll_reserved_transmit_for(7_000, id, &mut out, 1).unwrap();
    assert!(poll2.packet.unwrap().len == poll.packet.unwrap().len && out[20..32] == rebuilt[20..32]);
    let grp = a.prepare_transmit_group(att.unwrap(), limits()).unwrap().unwrap();
    let segs = cut(&a, grp);
    assert!(segs.len() >= 2 && segs.iter().all(|s| s[20..32] == rebuilt[20..32]));
    assert!(a.accept_transmit_group(7_000, grp).unwrap());
}

#[test]
fn group_limits_psh_cwr_options_fin_window_shared_and_mtu_shrink() {
    let mut out = [0; 2048];
    // Bounds, options, CWR (first vs suffix), PSH, and single-segment decline.
    for timestamps in [false, true] {
        let (mut a, _, id, _) = pair(false, timestamps, 16_384);
        let size = if timestamps { 988 } else { 1000 };
        a.write(id, &std::vec![1; 4 * size]).unwrap();
        let mut att = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap().1.unwrap();
        let s = a.transmit_segmentation(att).unwrap();
        assert!(s.segment_payload_len == size && s.payload_len == 4 * size && s.terminal_flags & wire::PSH != 0);
        for decl in [
            crate::TransmitGroupLimits { max_segments: 1, ..limits() },
            crate::TransmitGroupLimits { max_bytes: 2 * size - 1, ..limits() },
            crate::TransmitGroupLimits { max_segments: 2, max_bytes: 0, ..limits() },
        ] {
            assert!(a.prepare_transmit_group(att, decl).unwrap().is_none() && a.transmit_segmentation(att) == Some(s));
        }
        let no_opts = crate::TransmitGroupLimits { allow_options: false, ..limits() };
        let grp = a.prepare_transmit_group(att, no_opts).unwrap();
        assert_eq!(grp.is_none(), timestamps);
        if let Some(g) = grp {
            assert!(a.reject_unsubmitted_group(g).unwrap());
            att = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap().1.unwrap();
            let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { max_bytes: 3 * size - 1, ..no_opts }).unwrap().unwrap();
            assert_eq!((a.transmit_group(g).unwrap().segment_count, a.transmit_group(g).unwrap().header.flags & wire::PSH), (2, 0));
            assert!(a.reject_unsubmitted_group(g).unwrap());
            att = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap().1.unwrap();
            let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { max_segments: 3, ..no_opts }).unwrap().unwrap();
            assert_eq!(a.transmit_group(g).unwrap().segment_count, 3);
            assert!(a.reject_unsubmitted_group(g).unwrap());
            att = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap().1.unwrap();
        }
        add_cwr(&mut a);
        assert_eq!(a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_cwr: false, ..limits() }).unwrap(), None);
        let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_psh: false, ..limits() }).unwrap().unwrap();
        let v = a.transmit_group(g).unwrap();
        assert!(v.segment_count == 3 && v.header.flags & (wire::CWR | wire::PSH) == wire::CWR && a.accept_transmit_group(3, g).unwrap());
        let (poll, last) = a.poll_reserved_transmit_for(3, id, &mut out, 1).unwrap();
        let seg = wire::parse(poll.packet.unwrap().ip, &out[..poll.packet.unwrap().len]).unwrap();
        assert!(seg.header.flags & (wire::CWR | wire::PSH) == wire::PSH && seg.payload.len() == size);
        assert!(a.prepare_transmit_group(last.unwrap(), limits()).unwrap().is_none() && a.accept_transmit(3, last.unwrap()).unwrap());
        // CWR suffix past first segment groups even with allow_cwr=false.
        a.write(id, &std::vec![2; 4 * size]).unwrap();
        let att = a.poll_reserved_transmit_for(4, id, &mut out, 1).unwrap().1.unwrap();
        add_cwr(&mut a);
        assert!(a.accept_transmit(4, att).unwrap());
        let att = a.poll_reserved_transmit_for(4, id, &mut out, 1).unwrap().1.unwrap();
        let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_cwr: false, ..limits() }).unwrap().unwrap();
        assert!(a.transmit_group(g).unwrap().segment_count == 3 && a.transmit_group(g).unwrap().header.flags & wire::CWR == 0 && a.accept_transmit_group(4, g).unwrap());
    }

    // Queued FIN ends group on last segment (or stays scalar if !allow_psh).
    for (len, allow_psh, nagle) in [(7000, true, false), (7 * 988, true, true), (7000, false, false)] {
        let (mut a, mut peer, id, server) = pair(false, true, 16_384);
        a.set_nagle(id, nagle).unwrap();
        a.write(id, &std::vec![5; len]).unwrap();
        a.close(id).unwrap();
        let att = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap().1.unwrap();
        let s = a.transmit_segmentation(att).unwrap();
        assert!(s.payload_len == len && s.terminal_flags & wire::FIN != 0);
        assert_eq!(wire::parse(ip4(), &out[..32 + s.segment_payload_len]).unwrap().header.flags & (wire::FIN | wire::PSH), 0);
        let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_psh, ..limits() }).unwrap().unwrap();
        let v = a.transmit_group(g).unwrap();
        assert_eq!((v.segment_count, v.header.flags & wire::FIN != 0), (len.div_ceil(988) - usize::from(!allow_psh), allow_psh));
        let mut wire = cut(&a, g);
        assert!(a.accept_transmit_group(2, g).unwrap());
        wire.extend(ungroupable(&mut a, id, 2));
        assert_eq!(wire::parse(ip4(), wire.last().unwrap()).unwrap().header.flags & wire::FIN, wire::FIN);
        assert!(wire[..wire.len() - 1].iter().all(|p| wire::parse(ip4(), p).unwrap().header.flags & (wire::FIN | wire::PSH) == 0));
        let acks = deliver(&mut peer, ip4(), &wire, 3);
        assert!(peer.read(server, &mut [0; 8000]).unwrap() == len && peer.state(server).unwrap() == State::CloseWait);
        for (ip, ack) in &acks { a.input(4, *ip, ack).unwrap(); }
        assert_eq!(a.state(id).unwrap(), State::FinWait2);
    }

    // Peer window bound, shared payload never grouped, and path MTU decrease resplits.
    let (mut a, _, id, _) = pair(false, true, 2500);
    let win = a.transport_info(id).unwrap().max_send_window as usize;
    a.write(id, &[1; 7000]).unwrap();
    let (wire, groups) = drain(&mut a, id, 2);
    assert_eq!(groups, [win / 988]);
    assert!(wire.iter().map(|s| wire::parse(ip4(), s).unwrap().payload.len()).sum::<usize>() <= win);

    let (mut a, _, id, _) = pair(false, true, 16_384);
    a.enable_shared_output(8).unwrap();
    a.write_shared(id, crate::Payload::from_vec(std::vec![5; 7000]), false, false, None).unwrap();
    let mut parts = Vec::with_capacity(8);
    let (poll, att) = a.poll_reserved_transmit_shared_for(2, id, &mut out, &mut parts, 1).unwrap();
    let att = att.unwrap();
    assert!(poll.packet.is_some() && !parts.is_empty() && a.transmit_segmentation(att).is_none() && a.prepare_transmit_group(att, limits()).unwrap().is_none() && a.accept_transmit(2, att).unwrap());

    let (mut a, _, id, _) = pair(false, true, 16_384);
    a.write(id, &[1; 7000]).unwrap();
    let att = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap().1.unwrap();
    let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
    a.set_first_hop_mtu(3, id, 552).unwrap();
    assert_eq!((a.validate_transmit_group(3, grp), a.accept_transmit_group(3, grp)),
        (Err(EndpointError::ReservationMtuTooSmall), Err(EndpointError::ReservationMtuTooSmall)));
    assert!(a.reject_unsubmitted_group(grp).unwrap());
    let mut total = 0;
    while a.is_output_reserved(id) {
        let (poll, att) = a.poll_reserved_transmit_for(3, id, &mut out, 1).unwrap();
        let p = poll.packet.unwrap();
        assert!(p.len + 20 <= 552 && a.prepare_transmit_group(att.unwrap(), limits()).unwrap().is_none());
        total += wire::parse(p.ip, &out[..p.len]).unwrap().payload.len();
        assert!(a.accept_transmit(3, att.unwrap()).unwrap());
    }
    assert_eq!(total, 7000);
}

#[test]
fn group_sack_dsack_nagle_minshall_and_push_boundaries() {
    // Ordinary SACK blocks repeat in a group; D-SACK stays scalar on first segment.
    for dsack in [false, true] {
        let (mut a, mut peer, id, server) = pair(false, true, 16_384);
        peer.write(server, &[9; 3000]).unwrap();
        let from_peer = sent(&mut peer, 2);
        let mut arriving = std::vec![from_peer[0].clone(), from_peer[2].clone()];
        if dsack { arriving.push(from_peer[0].clone()); }
        for (ip, seg) in &arriving { a.input(2, *ip, seg).unwrap(); }
        a.write(id, &[1; 7000]).unwrap();
        let (wire, groups) = drain(&mut a, id, 3);
        let blocks: Vec<_> = wire.iter().map(|s| wire::parse(ip4(), s).unwrap().options.sack_blocks).collect();
        let ordinary = &blocks[usize::from(dsack)];
        assert!(ordinary[0].is_some() && groups[0] == wire.len() - usize::from(dsack));
        if dsack { assert_ne!(blocks[0], *ordinary); }
        assert!(blocks[usize::from(dsack)..].iter().all(|b| b == ordinary));
        deliver(&mut peer, ip4(), &wire, 4);
        assert_eq!(peer.read(server, &mut [0; 8000]).unwrap(), 7000);
    }

    // Short last segment joins group under Nagle/EOR/MSG_MORE/no-push/exact-multiple.
    let cases: [(bool, fn(&mut Endpoint, ConnectionId), &[usize]); 6] = [
        (false, |e, id| { e.write(id, &[1; 7000]).unwrap(); }, &[8]),
        (true, |e, id| { e.write(id, &[1; 7000]).unwrap(); }, &[8]),
        (true, |e, id| { e.write_with_options(id, &[1; 2500], false, true).unwrap(); e.write(id, &[2; 3000]).unwrap(); }, &[3, 3]),
        (false, |e, id| { e.write_with_options(id, &[1; 7000], true, false).unwrap(); }, &[7]),
        (false, |e, id| { e.write_with_push(id, &[1; 7000], false).unwrap(); }, &[7]),
        (false, |e, id| { e.write(id, &[1; 4 * 988]).unwrap(); }, &[4]),
    ];
    for (nagle, write, expected) in cases {
        let (mut a, _, id, _) = pair(false, true, 16_384);
        a.set_nagle(id, nagle).unwrap();
        write(&mut a, id);
        assert_eq!(drain(&mut a, id, 2).1, expected);
    }

    // Pipelined PUSH writes (24+4096+24 x 2) and Minshall Nagle interaction.
    for (nagle, short_first) in [(false, false), (true, false), (true, true)] {
        let (mut a, mut peer, id, _) = pair(false, true, 16_384);
        a.set_nagle(id, nagle).unwrap();
        let iss = sml(&a, id);
        let mut wire = Vec::new();
        if short_first {
            a.write(id, &[9; 100]).unwrap();
            let (first, groups) = drain(&mut a, id, 2);
            assert!(groups.is_empty());
            wire.extend(first);
        }
        let base = iss.wrapping_add(1 + if short_first { 100 } else { 0 });
        for _ in 0..2 { for len in [24, 4096, 24] { a.write(id, &std::vec![7; len]).unwrap(); } }
        let (sent_w, groups) = drain(&mut a, id, 2);
        if short_first {
            assert_eq!((groups.as_slice(), sent_w.len(), sml(&a, id)), (&[4, 3][..], 8, base));
        } else {
            assert_eq!((groups.as_slice(), sent_w.len()), (&[4, 4][..], 9));
            let psh: Vec<bool> = sent_w.iter().map(|p| wire::parse(ip4(), p).unwrap().header.flags & wire::PSH != 0).collect();
            assert_eq!(psh, [true, false, false, false, true, false, false, false, true]);
            if nagle { assert_eq!(sml(&a, id), base.wrapping_add(8288)); }
        }
        wire.extend(sent_w);
        for (ip, ack) in deliver(&mut peer, ip4(), &wire, 3) { a.input(4, ip, &ack).unwrap(); }
        let (tail, groups) = drain(&mut a, id, 4);
        let lens: Vec<usize> = tail.iter().map(|p| wire::parse(ip4(), p).unwrap().payload.len()).collect();
        assert!(groups.is_empty() && lens == [384].repeat(usize::from(short_first)));
    }
}

#[test]
fn group_loss_recovery_rto_plpmtud_and_tx_timestamps() {
    // Group loss detection & scalar repair + recovery & post-RTO new-data grouping.
    for (prr, lost, during) in [
        (false, 1usize, recovering as fn(&crate::connection::Connection) -> bool),
        (true, 1, recovering),
        (false, usize::MAX, timer_recovering),
        (true, usize::MAX, timer_recovering),
    ] {
        let (mut a, mut peer, id, server) = connected_with(false, true, 65_535, |c| c.prr = prr);
        a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
        let data: Vec<u8> = (0..16_000).map(|i| (i * 11) as u8).collect();
        a.write(id, &data).unwrap();
        let mut now = 2;
        let (wire, _) = drain(&mut a, id, now);
        let mut acks = deliver(&mut peer, ip4(), &wire[lost.min(wire.len())..], 3);
        let mut groups_during = 0;
        for _ in 0..64 {
            now += 1;
            for (ip, ack) in &acks { a.input(now, *ip, ack).unwrap(); }
            let counted = during(&a.retained_slot(id).unwrap().connection);
            let (wire, groups) = drain(&mut a, id, now);
            if counted { groups_during += groups.len(); }
            if wire.is_empty() {
                if a.send_progress(id).unwrap().acknowledged == data.len() as u64 { break; }
                let dl = a.next_deadline().unwrap();
                acks.clear();
                if let Some(t) = peer.next_deadline().filter(|&t| t < dl) {
                    now = t;
                    peer.on_timeout(now, 16).unwrap();
                    acks = sent(&mut peer, now);
                } else {
                    now = dl;
                    a.on_timeout(now, 16).unwrap();
                }
                continue;
            }
            acks = deliver(&mut peer, ip4(), &wire, now);
        }
        assert!(groups_during != 0 && a.send_progress(id).unwrap().acknowledged == data.len() as u64);
        let (mut recv, mut n) = (std::vec![0; 16_000], 0);
        while n < recv.len() { n += peer.read(server, &mut recv[n..]).unwrap(); }
        assert_eq!(recv, data);
    }

    // PMTU probe stays scalar while trailing segments group and confirm the probe.
    let (mut a, mut peer, id, _) = connected_with(false, true, 65_535, |c| c.mss = 1460);
    a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
    a.write(id, &std::vec![13; 12_000]).unwrap();
    let before = a.path_mtu_info(id).unwrap().unwrap().search_low;
    let mut out = [0; 2048];
    let (poll, att) = a.poll_reserved_transmit_for(2, id, &mut out, 1).unwrap();
    let (p, att) = (poll.packet.unwrap(), att.unwrap());
    assert!(a.transmit_segmentation(att).is_none() && a.accept_transmit(2, att).unwrap());
    assert!(probe_size(&a.retained_slot(id).unwrap().connection) == Some(p.len as u32 + 20) && p.len as u32 + 20 > before);
    let mut wire = std::vec![out[..p.len].to_vec()];
    let (rest, groups) = drain(&mut a, id, 2);
    assert!(!groups.is_empty() && probe_size(&a.retained_slot(id).unwrap().connection).is_some());
    wire.extend(rest);
    for (ip, ack) in deliver(&mut peer, ip4(), &wire, 3) { a.input(4, ip, &ack).unwrap(); }
    assert!(probe_size(&a.retained_slot(id).unwrap().connection).is_none() && a.path_mtu_info(id).unwrap().unwrap().search_low > before);

    // TX timestamp requests across Scheduled, Transmit (SW/HW), and Acknowledged stages.
    use crate::{TxTimestampClock, TxTimestampOutcome, TxTimestampRequest, TxTimestampSource, TxTimestampStage};
    let none = TxTimestampRequest::default();
    for req in [
        TxTimestampRequest { scheduled: true, acknowledged: true, ..none },
        TxTimestampRequest { scheduled: true, software_transmit: true, hardware_transmit: true, acknowledged: true, ..none },
    ] {
        let (mut a, mut peer, id, _) = pair(false, true, 16_384);
        a.set_tx_timestamp_capacity(id, 12).unwrap();
        let data: Vec<u8> = (0..7000).map(|i| (i * 5) as u8).collect();
        for (cookie, range) in [(0, 0..2500), (1, 2500..5500), (2, 5500..7000)] {
            a.write_with_timestamp(id, &data[range], cookie != 2, false, None, TxTimestampRequest { cookie, ..req }).unwrap();
        }
        let (mut wire, mut groups) = (Vec::new(), Vec::new());
        loop {
            let (poll, att) = a.poll_reserved_transmit_for(2, id, &mut out, 16).unwrap();
            let Some(p) = poll.packet else { break; };
            let att = att.unwrap();
            if let Some(grp) = a.prepare_transmit_group(att, limits()).unwrap() {
                assert!(a.transmit_group(grp).unwrap().packet.tx_timestamp.is_none());
                let segs = cut(&a, grp);
                groups.push(segs.len());
                wire.extend(segs);
                assert!(a.accept_transmit_group(2, grp).unwrap());
            } else {
                wire.push(out[..p.len].to_vec());
                assert!(a.accept_transmit(2, att).unwrap());
                if let Some(tok) = p.tx_timestamp {
                    for src in [TxTimestampSource::Software, TxTimestampSource::Hardware] {
                        a.report_tx_timestamp(tok, src, 1_002, TxTimestampClock::RealtimeNanoseconds).unwrap();
                    }
                }
            }
        }
        let tx = req.software_transmit || req.hardware_transmit;
        assert_eq!(groups, if tx { &[2, 2][..] } else { &[8] });
        let mut now = 3;
        let mut acks = deliver(&mut peer, ip4(), &wire, now);
        while a.send_progress(id).unwrap().acknowledged != data.len() as u64 {
            if acks.is_empty() { now = peer.next_deadline().unwrap(); peer.on_timeout(now, 16).unwrap(); acks = sent(&mut peer, now); }
            now += 1;
            for (ip, ack) in acks.drain(..) { a.input(now, ip, &ack).unwrap(); }
        }
        let reported: Vec<_> = core::iter::from_fn(|| a.next_tx_timestamp(id).unwrap()).collect();
        let phases = [req.scheduled, req.software_transmit, req.hardware_transmit, req.acknowledged].into_iter().filter(|&p| p).count();
        assert_eq!(reported.len(), 3 * phases);
        for ev in &reported {
            assert_eq!(ev.target, [2499, 5499, 6999][ev.cookie as usize]);
            let TxTimestampOutcome::Recorded { value, .. } = ev.outcome else { panic!("{ev:?}"); };
            match ev.stage {
                TxTimestampStage::Scheduled => assert_eq!(value, 2),
                TxTimestampStage::Transmit => assert_eq!(value, 1_002),
                TxTimestampStage::Acknowledged => assert!(value >= 4),
            }
        }
    }
}
