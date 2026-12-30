extern crate std;
use super::*;
use crate::connection::test_support::{departure_snapshot, entry_ring, probe_size, recovering, snd_sml, timer_recovering};
use crate::test_support::{addr4, addr6, drain_endpoint, exchange_endpoints};
use std::collections::{BTreeSet, VecDeque};
use std::vec::Vec;

fn connected_with(ipv6: bool, timestamps: bool, peer_receive: usize, adjust: impl Fn(&mut ConnectionConfig)) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let mk = |receive| {
        let mut c = ConnectionConfig {
            pmtud: Some(crate::PmtudConfig { initial_search_low: Some(if ipv6 { 1280 } else { 1040 }), ..crate::PmtudConfig::new(1500) }),
            mss: 1000, nagle: false, sack: true, timestamps, prr_pacing: false,
            initial_window: crate::InitialWindow::Iw10, send_capacity: 16_384, receive_capacity: receive, ..Default::default()
        };
        adjust(&mut c);
        Endpoint::new(EndpointConfig { max_connections: 4, max_listeners: 2, connection: c, ..Default::default() }, [1; 32], 0, |_| true).unwrap()
    };
    let ((mut a, mut b), (local, remote)) = ((mk(16_384), mk(peer_receive)), if ipv6 { (addr6(1, 40000), addr6(2, 8080)) } else { (addr4(1, 40000), addr4(2, 8080)) });
    let (listener, client) = (b.listen(remote, 4).unwrap(), a.connect(0, local, remote).unwrap());
    exchange_endpoints(&mut a, &mut b, 1);
    let sv = b.accept(listener).unwrap();
    (a, b, client, sv)
}
fn pair(ipv6: bool, timestamps: bool, peer_receive: usize) -> (Endpoint, Endpoint, ConnectionId, ConnectionId) {
    let (mut a, b, cl, sv) = connected_with(ipv6, timestamps, peer_receive, |_| {});
    a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
    (a, b, cl, sv)
}
fn limits() -> crate::TransmitGroupLimits { crate::TransmitGroupLimits { max_bytes: usize::MAX, max_segments: usize::MAX, allow_psh: true, allow_cwr: true, allow_options: true } }
fn ip4() -> crate::IpMetadata { crate::IpMetadata { source: addr4(1, 0).ip(), destination: addr4(2, 0).ip() } }
fn sml(e: &Endpoint, id: ConnectionId) -> crate::seq::Seq { snd_sml(&e.retained_slot(id).unwrap().connection) }
fn group_payload(e: &Endpoint, grp: crate::TransmitGroup) -> Vec<u8> {
    e.with_transmit_group_parts(grp, |parts| parts.iter().flat_map(|p| p.bytes().iter().copied()).collect()).unwrap()
}
fn cut(e: &Endpoint, grp: crate::TransmitGroup) -> Vec<Vec<u8>> { cut_view(e.transmit_group(grp).unwrap(), &group_payload(e, grp)) }
fn cut_view(view: crate::TransmitGroupView<'_>, pay: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(pay.len(), view.payload_len);
    let sz = view.segment_payload_len;
    (0..view.segment_count).map(|n| {
        let mut h = view.header; h.sequence = h.sequence.wrapping_add((n * sz) as u32);
        if n + 1 != view.segment_count { h.flags &= !(wire::PSH | wire::FIN); }
        if n != 0 { h.flags &= !wire::CWR; }
        let mut out = [0; 2048];
        let len = wire::encode(view.packet.ip, h, view.options, &pay[n * sz..((n + 1) * sz).min(pay.len())], &mut out).unwrap();
        out[..len].to_vec()
    }).collect()
}
/// Offers a fresh group of at most `max_segments` and returns its segments, if one went out.
fn offer(e: &mut Endpoint, id: ConnectionId, now: Instant, max_segments: usize) -> Option<Vec<Vec<u8>>> {
    let (mut frame, mut wire) = ([0; 64], None);
    e.offer_fresh_transmit_group(now, id, crate::TransmitGroupLimits { max_segments, ..limits() }, &mut frame, 0, false, |g| {
        let pay: Vec<u8> = g.with_tx_parts(|parts| parts.iter().flat_map(|p| p.bytes().iter().copied()).collect());
        wire = Some(cut_view(g.view(), &pay));
        Some(crate::PhysicalReceipt { ip_packet_len: (20 + g.header_len() + g.segment_payload_len()) as u32, dont_fragment: true })
    }).unwrap();
    wire
}
fn ring(e: &Endpoint, id: ConnectionId) -> (usize, usize) { entry_ring(&e.retained_slot(id).unwrap().connection) }
fn has_psh(seg: &[u8]) -> bool { wire::parse(ip4(), seg).unwrap().header.flags & wire::PSH != 0 }
fn sent(e: &mut Endpoint, now: Instant) -> Vec<(crate::IpMetadata, Vec<u8>)> { drain_endpoint(e, now).into_iter().map(|(t, b)| (t.ip, b)).collect() }
fn deliver(peer: &mut Endpoint, ip: crate::IpMetadata, wire: &[Vec<u8>], now: Instant) -> Vec<(crate::IpMetadata, Vec<u8>)> {
    let mut acks = Vec::new();
    for seg in wire { peer.input(now, ip, seg).unwrap(); acks.extend(sent(peer, now)); }
    acks
}
fn drain(e: &mut Endpoint, id: ConnectionId, now: Instant) -> (Vec<Vec<u8>>, Vec<usize>) {
    let (mut out, mut wire, mut groups) = ([0; 2048], Vec::new(), Vec::new());
    loop {
        let (poll, att) = e.poll_reserved_transmit_for(now, id, &mut out, 16).unwrap();
        let Some(p) = poll.packet else { return (wire, groups); };
        let att = att.unwrap();
        if let Some(grp) = e.prepare_transmit_group(att, limits()).unwrap() {
            let segs = cut(e, grp); groups.push(segs.len()); wire.extend(segs);
            assert!(e.accept_transmit_group(now, grp).unwrap());
        } else { wire.push(out[..p.len].to_vec()); assert!(e.accept_transmit(now, att).unwrap()); }
    }
}
fn ungroupable(e: &mut Endpoint, id: ConnectionId, now: Instant) -> Vec<Vec<u8>> {
    let (mut out, mut pkts) = ([0; 2048], Vec::new());
    while let (poll, Some(att)) = e.poll_reserved_transmit_for(now, id, &mut out, 16).unwrap() {
        let p = poll.packet.unwrap();
        assert!(e.prepare_transmit_group(att, limits()).unwrap().is_none() && e.accept_transmit(now, att).unwrap());
        pkts.push(out[..p.len].to_vec());
    }
    pkts
}
fn poll_att(a: &mut Endpoint, id: ConnectionId, now: Instant, out: &mut [u8]) -> (crate::Transmit, crate::TransmitAttempt) {
    let (poll, att) = a.poll_reserved_transmit_for(now, id, out, 1).unwrap();
    (poll.packet.unwrap(), att.unwrap())
}
fn add_cwr(a: &mut Endpoint) {
    a.reservations[0].current.as_mut().unwrap().departure.as_mut().unwrap().segmentation.as_mut().unwrap().terminal_flags |= wire::CWR;
}

#[cfg(feature = "tx-acceptance")]
#[test]
fn tx_acceptance_declined_scalar_keeps_its_range_through_mtu_repair() {
    let (mut a, _, id, _) = pair(false, false, 16_384);
    let mut out = [0; 2048];
    a.write(id, b"prefix").unwrap();
    let (_, prefix) = poll_att(&mut a, id, 2, &mut out);
    assert!(a.accept_transmit(2, prefix).unwrap());

    // An ordinary write has a stream range even without a timestamp request.
    a.write(id, &[7; 300]).unwrap();
    let mut offered = None;
    let poll = a.offer_fresh_transmit(3, id, &mut out, 34, false, |f| {
        assert_eq!(f.payload_len(), 300);
        offered = f.packet().tx_timestamp;
        None
    }).unwrap();
    let FreshPoll::Reserved { attempt, .. } = poll else { panic!("expected a held scalar") };
    let token = offered.unwrap();
    assert_eq!(token.connection(), id);
    assert_eq!(token.stream_range(), crate::TxStreamRange { start: 6, end: 306 });
    assert_eq!(a.transmit_attempt_stream_start(attempt), Some(6));
    assert_eq!(a.transmit_attempt_stream_start(prefix), None);
    a.set_first_hop_mtu(3, id, 100).unwrap();
    assert!(a.reject_unsubmitted(attempt).unwrap());
    assert_eq!(a.transmit_attempt_stream_start(attempt), None);

    // The first two attempts at offset 60 cover the same bytes. Only an
    // accepted fragment advances the reservation, even after a refusal.
    for (offset, accept) in [(0, true), (60, false), (60, true), (120, true), (180, true), (240, true)] {
        let (_, attempt) = a.poll_transmit_attempt(4, &mut out, 1, Some(id)).unwrap();
        let attempt = attempt.unwrap();
        let packet = a.transmit_attempt_packet_ref(attempt).unwrap();
        assert!(packet.tx_timestamp.is_none());
        assert_eq!(packet.len - a.transmit_attempt_resident_len(attempt).unwrap(), 60);
        assert_eq!(a.transmit_attempt_stream_start(attempt), Some(6 + offset));
        if accept {
            assert!(a.accept_transmit(4, attempt).unwrap());
        } else {
            assert!(a.reject_unsubmitted(attempt).unwrap());
        }
        assert_eq!(a.transmit_attempt_stream_start(attempt), None);
    }
    a.shutdown(id).unwrap();
    let (fin, attempt) = poll_att(&mut a, id, 5, &mut out);
    assert_ne!(wire::parse(fin.ip, &out[..fin.len]).unwrap().header.flags & wire::FIN, 0);
    assert_eq!(a.transmit_attempt_stream_start(attempt), None);
}

#[cfg(feature = "tx-acceptance")]
#[test]
fn tx_acceptance_group_start_survives_decline_promotion_and_scalar_retry() {
    let (mut a, mut peer, id, _) = connected_with(false, false, 16_384, |c| c.pmtud = None);
    let mut out = [0; 2048];
    a.write(id, &[1; 2000]).unwrap();
    exchange_endpoints(&mut a, &mut peer, 2);
    assert_eq!(a.acknowledged(id).unwrap(), 2000);
    a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
    a.write(id, &[2; 5000]).unwrap();
    let two = crate::TransmitGroupLimits { max_segments: 2, ..limits() };
    assert_eq!(offer(&mut a, id, 3, 2).unwrap().len(), 2);

    // 2000 acknowledged, 2000 in flight, 3000 unsent. Decline the fresh
    // group and reserve the same suffix, initially as one scalar attempt.
    let mut fresh = None;
    let poll = a.offer_fresh_transmit_group(4, id, limits(), &mut out, 34, false, |g| {
        assert!(g.view().packet.tx_timestamp.is_none());
        fresh = Some((g.payload_stream_start().unwrap(), g.payload_len()));
        None
    }).unwrap();
    assert!(matches!(poll, FreshGroupPoll::Unavailable));
    assert_eq!(fresh, Some((4000, 3000)));
    let (packet, attempt) = poll_att(&mut a, id, 4, &mut out);
    assert_eq!(packet.tx_timestamp.unwrap().stream_range(), crate::TxStreamRange { start: 4000, end: 5000 });
    let start = a.transmit_attempt_stream_start(attempt).unwrap();
    let group = a.prepare_transmit_group(attempt, two).unwrap().unwrap();
    assert_eq!(a.transmit_attempt_stream_start(attempt), None);
    let view = a.transmit_group(group).unwrap();
    assert!(view.packet.tx_timestamp.is_none());
    assert_eq!((start, view.payload_len), (4000, 2000));
    assert!(a.reject_unsubmitted_group(group).unwrap());
    let (_, retry) = poll_att(&mut a, id, 5, &mut out);
    assert_eq!(a.transmit_attempt_stream_start(retry), Some(start));
    assert!(a.accept_transmit(5, retry).unwrap());

    let (_, next) = poll_att(&mut a, id, 5, &mut out);
    assert_eq!(a.transmit_attempt_stream_start(next), Some(5000));
    let group = a.prepare_transmit_group(next, two).unwrap().unwrap();
    assert_eq!(a.transmit_group(group).unwrap().payload_len, 2000);
    assert!(a.accept_transmit_group(5, group).unwrap());
    assert!(!a.is_output_reserved(id));
}

#[cfg(feature = "tx-acceptance")]
#[test]
fn tx_acceptance_retransmission_uses_the_original_stream_range() {
    let (mut a, mut peer, id, _) = connected_with(false, false, 16_384, |c| c.pmtud = None);
    a.write(id, &[1; 2000]).unwrap();
    exchange_endpoints(&mut a, &mut peer, 2);
    assert_eq!(a.acknowledged(id).unwrap(), 2000);
    a.enable_output_reservations().unwrap();
    a.write(id, b"lost").unwrap();
    let mut out = [0; 2048];
    let (first, attempt) = poll_att(&mut a, id, 3, &mut out);
    assert_eq!(first.tx_timestamp.unwrap().stream_range(), crate::TxStreamRange { start: 2000, end: 2004 });
    assert!(a.accept_transmit(3, attempt).unwrap());
    // The sender sees no ACK for this packet.
    let due = a.next_deadline().unwrap();
    a.on_timeout(due, 16).unwrap();
    let (retry, attempt) = poll_att(&mut a, id, due, &mut out);
    assert_eq!(wire::parse(retry.ip, &out[..retry.len]).unwrap().payload, b"lost");
    assert_eq!(retry.tx_timestamp, first.tx_timestamp);
    assert_eq!(a.transmit_attempt_stream_start(attempt), Some(2000));
}

#[test]
fn group_acceptance_v4_v6_timestamps_submitted_and_lifecycle() {
    let mut out = [0; 2048];
    for (ipv6, ts, sub) in [(false, false, false), (false, true, true), (true, true, false), (true, false, true)] {
        let (mut a, mut peer, id, server) = pair(ipv6, ts, 16_384);
        let data: Vec<u8> = (0..7000).map(|i| (i * 7) as u8).collect();
        a.write(id, &data).unwrap();
        let (_, att) = poll_att(&mut a, id, 2, &mut out);
        let (s, grp) = (a.transmit_segmentation(att).unwrap(), a.prepare_transmit_group(att, limits()).unwrap().unwrap());
        let view = a.transmit_group(grp).unwrap();
        assert!(view.segment_count == s.payload_len.div_ceil(s.segment_payload_len) && view.segment_count >= 6 && view.options.len() == if ts { 12 } else { 0 } && view.packet.len == s.tcp_header_len + view.payload_len && view.packet.tx_timestamp.is_none());
        assert_eq!(group_payload(&a, grp), &data[..view.payload_len]);
        let (segs, ip, ip_hdr) = (cut(&a, grp), view.packet.ip, if ipv6 { 40 } else { 20 });
        let each = crate::PhysicalReceipt { ip_packet_len: (ip_hdr + view.packet.len - view.payload_len + view.segment_payload_len) as u32, dont_fragment: true };
        assert!(if sub { a.accept_transmit_group_submitted(3, grp, each).unwrap() } else { a.accept_transmit_group(3, grp).unwrap() });
        assert!(a.transmit_group(grp).is_none() && !a.validate_transmit_group(3, grp).unwrap() && !a.accept_transmit_group(3, grp).unwrap() && !a.reject_unsubmitted_group(grp).unwrap());
        let acks = deliver(&mut peer, ip, &segs, 4); assert!(!acks.is_empty());
        for (aip, ack) in &acks { a.input(5, *aip, ack).unwrap(); }
        let mut recv = [0; 7000]; let n = peer.read(server, &mut recv).unwrap();
        assert_eq!(&recv[..n], &data[..n]);
    }
    let (mut a, _, id, _) = pair(false, true, 16_384); a.write(id, &[1; 7000]).unwrap();
    let (p, att) = poll_att(&mut a, id, 2, &mut out);
    let (first, before) = (out[..p.len].to_vec(), departure_snapshot(&a.retained_slot(id).unwrap().connection));
    let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
    assert!(a.transmit_segmentation(att).is_none() && !a.accept_transmit(3, att).unwrap() && !a.reject_unsubmitted(att).unwrap() && !a.abandon_transmit(att).unwrap() && a.prepare_transmit_group(att, limits()).unwrap().is_none());
    crate::allocation_tests::fail_after(0, || for t in [2, 3, 50] { assert!(a.validate_transmit_group(t, grp).unwrap()); });
    assert_eq!((departure_snapshot(&a.retained_slot(id).unwrap().connection), a.now, a.poll_reserved_transmit_for(4, id, &mut out, 1)), (before, 2, Err(EndpointError::OutputReserved)));
    assert_eq!((a.validate_transmit_group(1, grp), a.accept_transmit_group(1, grp)), (Err(Error::TimeWentBackwards.into()), Err(Error::TimeWentBackwards.into())));
    assert!(a.reject_unsubmitted_group(grp).unwrap() && !a.reject_unsubmitted_group(grp).unwrap() && !a.validate_transmit_group(5, grp).unwrap() && a.transmit_group(grp).is_none());
    let (p, again) = poll_att(&mut a, id, 5, &mut out); assert_eq!(&out[..p.len], &first[..]);
    let second = a.prepare_transmit_group(again, limits()).unwrap().unwrap();
    assert!(second != grp && !a.accept_transmit_group(5, grp).unwrap() && a.accept_transmit_group(5, second).unwrap());

    let (mut a, _, id, _) = pair(false, true, 16_384); a.write(id, &[1; 7000]).unwrap();
    let (_, att) = poll_att(&mut a, id, 2, &mut out);
    let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
    assert!(a.reject_unsubmitted_group(grp).unwrap() && a.abandon_transmit_group(grp).unwrap() && !a.abandon_transmit_group(grp).unwrap() && !a.is_output_reserved(id) && a.close_reason(id).unwrap() == Some(crate::CloseReason::Aborted));

    let (mut a, _, id, _) = pair(false, true, 16_384); a.write(id, &[1; 7000]).unwrap();
    let (p, att) = poll_att(&mut a, id, 1_000, &mut out);
    let sel = out[..p.len].to_vec(); assert!(sel[20..24] == [1, 1, 8, 10] && a.reject_unsubmitted(att).unwrap());
    let tsval = a.retained_slot(id).unwrap().connection.timestamp_value(3_000);
    let (p, att) = poll_att(&mut a, id, 3_000, &mut out);
    let rebuilt = out[..p.len].to_vec();
    assert!(tsval.to_be_bytes() != sel[24..28] && rebuilt[24..28] == tsval.to_be_bytes() && wire::parse(p.ip, &rebuilt).is_ok() && a.accept_transmit(3_000, att).unwrap());
    let (p1, att) = poll_att(&mut a, id, 5_000, &mut out); assert!(out[20..32] == rebuilt[20..32] && a.reject_unsubmitted(att).unwrap());
    let (p2, att) = poll_att(&mut a, id, 7_000, &mut out); assert!(p2.len == p1.len && out[20..32] == rebuilt[20..32]);
    let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
    let segs = cut(&a, grp);
    assert!(segs.len() >= 2 && segs.iter().all(|s| s[20..32] == rebuilt[20..32]) && a.accept_transmit_group(7_000, grp).unwrap());
}

#[test]
fn group_limits_psh_cwr_options_fin_window_shared_and_mtu_shrink() {
    let mut out = [0; 2048];
    for ts in [false, true] {
        let ((mut a, _, id, _), sz) = (pair(false, ts, 16_384), if ts { 988 } else { 1000 });
        a.write(id, &std::vec![1; 4 * sz]).unwrap();
        let mut att = poll_att(&mut a, id, 2, &mut out).1;
        let s = a.transmit_segmentation(att).unwrap();
        assert!(s.segment_payload_len == sz && s.payload_len == 4 * sz && s.terminal_flags & wire::PSH != 0);
        for decl in [crate::TransmitGroupLimits { max_segments: 1, ..limits() }, crate::TransmitGroupLimits { max_bytes: 2 * sz - 1, ..limits() }, crate::TransmitGroupLimits { max_segments: 2, max_bytes: 0, ..limits() }] {
            assert!(a.prepare_transmit_group(att, decl).unwrap().is_none() && a.transmit_segmentation(att) == Some(s));
        }
        let no_opts = crate::TransmitGroupLimits { allow_options: false, ..limits() };
        let grp = a.prepare_transmit_group(att, no_opts).unwrap();
        assert_eq!(grp.is_none(), ts);
        if let Some(g) = grp {
            assert!(a.reject_unsubmitted_group(g).unwrap());
            att = poll_att(&mut a, id, 2, &mut out).1;
            let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { max_bytes: 3 * sz - 1, ..no_opts }).unwrap().unwrap();
            assert_eq!((a.transmit_group(g).unwrap().segment_count, a.transmit_group(g).unwrap().header.flags & wire::PSH), (2, 0));
            assert!(a.reject_unsubmitted_group(g).unwrap());
            att = poll_att(&mut a, id, 2, &mut out).1;
            let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { max_segments: 3, ..no_opts }).unwrap().unwrap();
            assert!(a.transmit_group(g).unwrap().segment_count == 3 && a.reject_unsubmitted_group(g).unwrap());
            att = poll_att(&mut a, id, 2, &mut out).1;
        }
        add_cwr(&mut a);
        assert!(a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_cwr: false, ..limits() }).unwrap().is_none());
        let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_psh: false, ..limits() }).unwrap().unwrap();
        let v = a.transmit_group(g).unwrap();
        assert!(v.segment_count == 3 && v.header.flags & (wire::CWR | wire::PSH) == wire::CWR && a.accept_transmit_group(3, g).unwrap());
        let (p, last) = poll_att(&mut a, id, 3, &mut out);
        let seg = wire::parse(p.ip, &out[..p.len]).unwrap();
        assert!(seg.header.flags & (wire::CWR | wire::PSH) == wire::PSH && seg.payload.len() == sz && a.prepare_transmit_group(last, limits()).unwrap().is_none() && a.accept_transmit(3, last).unwrap());
        a.write(id, &std::vec![2; 4 * sz]).unwrap();
        let att = poll_att(&mut a, id, 4, &mut out).1; add_cwr(&mut a); assert!(a.accept_transmit(4, att).unwrap());
        let att = poll_att(&mut a, id, 4, &mut out).1;
        let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_cwr: false, ..limits() }).unwrap().unwrap();
        assert!(a.transmit_group(g).unwrap().segment_count == 3 && a.transmit_group(g).unwrap().header.flags & wire::CWR == 0 && a.accept_transmit_group(4, g).unwrap());
    }
    for (len, allow_psh, nagle) in [(7000, true, false), (7 * 988, true, true), (7000, false, false)] {
        let (mut a, mut peer, id, server) = pair(false, true, 16_384);
        a.set_nagle(id, nagle).unwrap(); a.write(id, &std::vec![5; len]).unwrap(); a.close(id).unwrap();
        let att = poll_att(&mut a, id, 2, &mut out).1;
        let s = a.transmit_segmentation(att).unwrap();
        assert!(s.payload_len == len && s.terminal_flags & wire::FIN != 0 && wire::parse(ip4(), &out[..32 + s.segment_payload_len]).unwrap().header.flags & (wire::FIN | wire::PSH) == 0);
        let g = a.prepare_transmit_group(att, crate::TransmitGroupLimits { allow_psh, ..limits() }).unwrap().unwrap();
        let v = a.transmit_group(g).unwrap();
        assert_eq!((v.segment_count, v.header.flags & wire::FIN != 0), (len.div_ceil(988) - usize::from(!allow_psh), allow_psh));
        let mut wire = cut(&a, g); assert!(a.accept_transmit_group(2, g).unwrap()); wire.extend(ungroupable(&mut a, id, 2));
        assert!(wire::parse(ip4(), wire.last().unwrap()).unwrap().header.flags & wire::FIN == wire::FIN && wire[..wire.len() - 1].iter().all(|p| wire::parse(ip4(), p).unwrap().header.flags & (wire::FIN | wire::PSH) == 0));
        let acks = deliver(&mut peer, ip4(), &wire, 3);
        assert!(peer.read(server, &mut [0; 8000]).unwrap() == len && peer.state(server).unwrap() == State::CloseWait);
        for (ip, ack) in &acks { a.input(4, *ip, ack).unwrap(); }
        assert_eq!(a.state(id).unwrap(), State::FinWait2);
    }
    let (mut a, _, id, _) = pair(false, true, 2500);
    let win = a.transport_info(id).unwrap().max_send_window as usize; a.write(id, &[1; 7000]).unwrap();
    let (wire, groups) = drain(&mut a, id, 2);
    assert!(groups == [win / 988] && wire.iter().map(|s| wire::parse(ip4(), s).unwrap().payload.len()).sum::<usize>() <= win);

    let (mut a, _, id, _) = pair(false, true, 16_384);
    a.enable_shared_output(8).unwrap(); a.write_shared(id, crate::Payload::from_vec(std::vec![5; 7000]), false, false, None).unwrap();
    let mut parts = Vec::with_capacity(8);
    let (poll, att) = a.poll_reserved_transmit_shared_for(2, id, &mut out, &mut parts, 1).unwrap();
    let att = att.unwrap();
    assert!(poll.packet.is_some() && !parts.is_empty() && a.transmit_segmentation(att).is_none() && a.prepare_transmit_group(att, limits()).unwrap().is_none() && a.accept_transmit(2, att).unwrap());

    let (mut a, _, id, _) = pair(false, true, 16_384); a.write(id, &[1; 7000]).unwrap();
    let att = poll_att(&mut a, id, 2, &mut out).1;
    let grp = a.prepare_transmit_group(att, limits()).unwrap().unwrap();
    a.set_first_hop_mtu(3, id, 552).unwrap();
    assert_eq!((a.validate_transmit_group(3, grp), a.accept_transmit_group(3, grp)), (Err(EndpointError::ReservationMtuTooSmall), Err(EndpointError::ReservationMtuTooSmall)));
    assert!(a.reject_unsubmitted_group(grp).unwrap());
    let mut total = 0;
    while a.is_output_reserved(id) {
        let (p, att) = poll_att(&mut a, id, 3, &mut out);
        assert!(p.len + 20 <= 552 && a.prepare_transmit_group(att, limits()).unwrap().is_none() && a.accept_transmit(3, att).unwrap());
        total += wire::parse(p.ip, &out[..p.len]).unwrap().payload.len();
    }
    assert_eq!(total, 7000);
}

#[test]
fn group_sack_dsack_nagle_minshall_and_push_boundaries() {
    for dsack in [false, true] {
        let (mut a, mut peer, id, server) = pair(false, true, 16_384);
        peer.write(server, &[9; 3000]).unwrap();
        let fp = sent(&mut peer, 2);
        let mut arr = std::vec![fp[0].clone(), fp[2].clone()];
        if dsack { arr.push(fp[0].clone()); }
        for (ip, seg) in &arr { a.input(2, *ip, seg).unwrap(); }
        a.write(id, &[1; 7000]).unwrap();
        let (wire, groups) = drain(&mut a, id, 3);
        let blocks: Vec<_> = wire.iter().map(|s| wire::parse(ip4(), s).unwrap().options.sack_blocks).collect();
        let ord = &blocks[usize::from(dsack)];
        assert!(ord[0].is_some() && groups[0] == wire.len() - usize::from(dsack) && (!dsack || blocks[0] != *ord) && blocks[usize::from(dsack)..].iter().all(|b| b == ord));
        deliver(&mut peer, ip4(), &wire, 4); assert_eq!(peer.read(server, &mut [0; 8000]).unwrap(), 7000);
    }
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
        a.set_nagle(id, nagle).unwrap(); write(&mut a, id); assert_eq!(drain(&mut a, id, 2).1, expected);
    }
    for (nagle, short_first) in [(false, false), (true, false), (true, true)] {
        let (mut a, mut peer, id, _) = pair(false, true, 16_384);
        a.set_nagle(id, nagle).unwrap();
        let (iss, mut wire) = (sml(&a, id), Vec::new());
        if short_first { a.write(id, &[9; 100]).unwrap(); let (f, g) = drain(&mut a, id, 2); assert!(g.is_empty()); wire.extend(f); }
        let base = iss.wrapping_add(1 + if short_first { 100 } else { 0 });
        for _ in 0..2 { for len in [24, 4096, 24] { a.write(id, &std::vec![7; len]).unwrap(); } }
        let (sw, groups) = drain(&mut a, id, 2);
        if short_first {
            assert_eq!((groups.as_slice(), sw.len(), sml(&a, id)), (&[4, 3][..], 8, base));
        } else {
            let psh: Vec<bool> = sw.iter().map(|p| wire::parse(ip4(), p).unwrap().header.flags & wire::PSH != 0).collect();
            assert_eq!((groups.as_slice(), sw.len(), psh.as_slice()), (&[4, 4][..], 9, &[true, false, false, false, true, false, false, false, true][..]));
            if nagle { assert_eq!(sml(&a, id), base.wrapping_add(8288)); }
        }
        wire.extend(sw);
        for (ip, ack) in deliver(&mut peer, ip4(), &wire, 3) { a.input(4, ip, &ack).unwrap(); }
        let (tail, groups) = drain(&mut a, id, 4);
        let lens: Vec<usize> = tail.iter().map(|p| wire::parse(ip4(), p).unwrap().payload.len()).collect();
        assert!(groups.is_empty() && lens == [384].repeat(usize::from(short_first)));
    }
}

#[test]
fn group_loss_recovery_rto_plpmtud_and_tx_timestamps() {
    for (prr, lost, during) in [(false, 1usize, recovering as fn(&crate::connection::Connection) -> bool), (true, 1, recovering), (false, usize::MAX, timer_recovering), (true, usize::MAX, timer_recovering)] {
        let (mut a, mut peer, id, server) = connected_with(false, true, 65_535, |c| c.prr = prr);
        a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
        let data: Vec<u8> = (0..16_000).map(|i| (i * 11) as u8).collect(); a.write(id, &data).unwrap();
        let (mut now, (wire, _)) = (2, drain(&mut a, id, 2));
        let (mut acks, mut groups_during) = (deliver(&mut peer, ip4(), &wire[lost.min(wire.len())..], 3), 0);
        for _ in 0..64 {
            now += 1;
            for (ip, ack) in &acks { a.input(now, *ip, ack).unwrap(); }
            let counted = during(&a.retained_slot(id).unwrap().connection);
            let (wire, groups) = drain(&mut a, id, now);
            if counted { groups_during += groups.len(); }
            if wire.is_empty() {
                if a.send_progress(id).unwrap().acknowledged == data.len() as u64 { break; }
                let dl = a.next_deadline().unwrap(); acks.clear();
                if let Some(t) = peer.next_deadline().filter(|&t| t < dl) { now = t; peer.on_timeout(now, 16).unwrap(); acks = sent(&mut peer, now); }
                else { now = dl; a.on_timeout(now, 16).unwrap(); }
                continue;
            }
            acks = deliver(&mut peer, ip4(), &wire, now);
        }
        assert!(groups_during != 0 && a.send_progress(id).unwrap().acknowledged == data.len() as u64);
        let (mut recv, mut n) = (std::vec![0; 16_000], 0);
        while n < recv.len() { n += peer.read(server, &mut recv[n..]).unwrap(); }
        assert_eq!(recv, data);
    }

    let (mut a, mut peer, id, _) = connected_with(false, true, 65_535, |c| c.mss = 1460);
    a.enable_output_reservations_with_gso(1, crate::GsoLimits { max_bytes: 8000, max_segments: 8 }).unwrap();
    a.write(id, &std::vec![13; 12_000]).unwrap();
    let (before, mut out) = (a.path_mtu_info(id).unwrap().unwrap().search_low, [0; 2048]);
    let (p, att) = poll_att(&mut a, id, 2, &mut out);
    assert!(a.transmit_segmentation(att).is_none() && a.accept_transmit(2, att).unwrap() && probe_size(&a.retained_slot(id).unwrap().connection) == Some(p.len as u32 + 20) && p.len as u32 + 20 > before);
    let mut wire = std::vec![out[..p.len].to_vec()];
    let (rest, groups) = drain(&mut a, id, 2);
    assert!(!groups.is_empty() && probe_size(&a.retained_slot(id).unwrap().connection).is_some());
    wire.extend(rest);
    for (ip, ack) in deliver(&mut peer, ip4(), &wire, 3) { a.input(4, ip, &ack).unwrap(); }
    assert!(probe_size(&a.retained_slot(id).unwrap().connection).is_none() && a.path_mtu_info(id).unwrap().unwrap().search_low > before);

    use crate::{TxTimestampClock, TxTimestampOutcome, TxTimestampRequest, TxTimestampSource, TxTimestampStage};
    let none = TxTimestampRequest::default();
    for req in [TxTimestampRequest { scheduled: true, acknowledged: true, ..none }, TxTimestampRequest { scheduled: true, software_transmit: true, hardware_transmit: true, acknowledged: true, ..none }] {
        let (mut a, mut peer, id, _) = pair(false, true, 16_384); a.set_tx_timestamp_capacity(id, 12).unwrap();
        let data: Vec<u8> = (0..7000).map(|i| (i * 5) as u8).collect();
        for (cookie, r) in [(0, 0..2500), (1, 2500..5500), (2, 5500..7000)] { a.write_with_timestamp(id, &data[r], cookie != 2, false, None, TxTimestampRequest { cookie, ..req }).unwrap(); }
        let (mut wire, mut groups) = (Vec::new(), Vec::new());
        while let (poll, Some(att)) = a.poll_reserved_transmit_for(2, id, &mut out, 16).unwrap() {
            let p = poll.packet.unwrap();
            if let Some(grp) = a.prepare_transmit_group(att, limits()).unwrap() {
                assert!(a.transmit_group(grp).unwrap().packet.tx_timestamp.is_none());
                let segs = cut(&a, grp); groups.push(segs.len()); wire.extend(segs); assert!(a.accept_transmit_group(2, grp).unwrap());
            } else {
                wire.push(out[..p.len].to_vec()); assert!(a.accept_transmit(2, att).unwrap());
                if let Some(tok) = p.tx_timestamp { for src in [TxTimestampSource::Software, TxTimestampSource::Hardware] { a.report_tx_timestamp(tok, src, 1_002, TxTimestampClock::RealtimeNanoseconds).unwrap(); } }
            }
        }
        assert_eq!(groups, if req.software_transmit || req.hardware_transmit { &[2, 2][..] } else { &[8] });
        let (mut now, mut acks) = (3, deliver(&mut peer, ip4(), &wire, 3));
        while a.send_progress(id).unwrap().acknowledged != data.len() as u64 {
            if acks.is_empty() { now = peer.next_deadline().unwrap(); peer.on_timeout(now, 16).unwrap(); acks = sent(&mut peer, now); }
            now += 1; for (ip, ack) in acks.drain(..) { a.input(now, ip, &ack).unwrap(); }
        }
        let reported: Vec<_> = core::iter::from_fn(|| a.next_tx_timestamp(id).unwrap()).collect();
        let phases = [req.scheduled, req.software_transmit, req.hardware_transmit, req.acknowledged].into_iter().filter(|&p| p).count();
        assert_eq!(reported.len(), 3 * phases);
        for ev in &reported {
            let TxTimestampOutcome::Recorded { value, .. } = ev.outcome else { panic!("{ev:?}"); };
            assert_eq!(ev.target, [2499, 5499, 6999][ev.cookie as usize]);
            match ev.stage { TxTimestampStage::Scheduled => assert_eq!(value, 2), TxTimestampStage::Transmit => assert_eq!(value, 1_002), TxTimestampStage::Acknowledged => assert!(value >= 4) }
        }
    }
}

/// A group without PSH ends at no push boundary, so it leaves the send queue as it was written.
#[test]
fn group_without_psh_leaves_the_send_queue_entries_alone() {
    let (mut a, _, id, _) = connected_with(false, true, 65_535, |c| (c.pmtud, c.send_capacity) = (None, 65_536));
    a.write(id, &[1; 30_000]).unwrap();
    assert_eq!(ring(&a, id).0, 1);
    let mut groups = 0;
    while let Some(wire) = offer(&mut a, id, 2, 2).filter(|w| !has_psh(w.last().unwrap())) {
        groups += 1;
        assert_eq!((wire.len(), ring(&a, id).0), (2, 1), "group {groups} split the entry it was sent from");
    }
    assert_eq!(groups, 4);
}

// Leave the connection its first segments, but no ordinary room to grow the entry ring.
fn limit_to_charge_and_reserves(a: &mut Endpoint) -> usize {
    let charged = a.buffer_bytes();
    let memory = crate::BufferMemory { low: 0, pressure: charged - 1, high: charged + a.reserve_bytes() };
    a.share_buffer_memory(&crate::SharedBufferMemory::new(1, memory, 1).unwrap(), 0).unwrap();
    assert_eq!(a.buffer_room(), 0);
    charged
}

/// Each group that fills the window carries PSH and splits a queue entry to mark its end. When the
/// ring of entries is full and buffer memory has nothing left, the group goes out all the same, the
/// ring stays as it is, and the peer gets every byte.
#[test]
fn group_with_psh_and_a_full_entry_ring_stays_within_buffer_memory() {
    let (mut a, mut peer, id, server) = connected_with(false, true, 65_535, |c| (c.pmtud, c.send_capacity) = (None, 65_536));
    let data: Vec<u8> = (0..60_500).map(|i| (i * 7 + i / 256) as u8).collect();
    let (bulk, rest) = data.split_at(60_000);
    a.write(id, bulk).unwrap();
    for part in rest.chunks(100) { a.write(id, part).unwrap(); }
    let high = limit_to_charge_and_reserves(&mut a);
    let (mut now, mut flight, mut got, mut full, mut buf) = (2, VecDeque::new(), Vec::new(), 0, std::vec![0; data.len()]);
    loop {
        loop {
            let (used, room) = ring(&a, id);
            let Some(wire) = offer(&mut a, id, now, 2) else { break };
            full += usize::from(used == room && has_psh(wire.last().unwrap()));
            assert!(a.buffer_bytes() <= high, "{} bytes charged of {high}, entry ring {room} -> {}", a.buffer_bytes(), ring(&a, id).1);
            flight.push_back(wire);
        }
        let Some(wire) = flight.pop_front() else { break };
        now += 100;
        for (ip, ack) in deliver(&mut peer, ip4(), &wire, now) { a.input(now, ip, &ack).unwrap(); }
        if let Ok(n) = peer.read(server, &mut buf) { got.extend_from_slice(&buf[..n]); }
    }
    assert!(full != 0, "no group with PSH met a full entry ring");
    // What is left is too short for a group.
    for _ in 0..4 {
        now += 50_000;
        exchange_endpoints(&mut a, &mut peer, now);
        if let Ok(n) = peer.read(server, &mut buf) { got.extend_from_slice(&buf[..n]); }
    }
    assert!(got == data, "{} of {} bytes arrived", got.len(), data.len());
}

/// The same for segments that leave one by one: each carries the end of a write, so PSH, and most of them
/// end within the entry of another one. The writes leave two entries of the ring free.
#[test]
fn segments_with_psh_and_a_full_entry_ring_stay_within_buffer_memory() {
    let (mut a, mut peer, id, server) = connected_with(false, false, 65_535, |c| (c.pmtud, c.send_capacity) = (None, 65_536));
    let data: Vec<u8> = (0..62 * 700).map(|i| (i * 7 + i / 256) as u8).collect();
    for part in data.chunks(700) {
        let payload = crate::Payload::from_vec(part.to_vec());
        assert_eq!(a.write_shared(id, payload, false, false, None), Ok(part.len()));
    }
    assert_eq!(ring(&a, id), (62, 64));
    let high = limit_to_charge_and_reserves(&mut a);
    let (mut now, mut got, mut full, mut buf) = (2, Vec::new(), 0, std::vec![0; data.len()]);
    while got.len() < data.len() {
        let wire: Vec<_> = sent(&mut a, now).into_iter().map(|(_, w)| w).collect();
        full += usize::from(ring(&a, id) == (64, 64) && wire.iter().filter(|w| has_psh(w)).count() > 2);
        assert!(a.buffer_bytes() <= high, "{} octets charged of {high}, ring {:?}", a.buffer_bytes(), ring(&a, id));
        now += 100;
        for (ip, ack) in deliver(&mut peer, ip4(), &wire, now) { a.input(now, ip, &ack).unwrap(); }
        if let Ok(n) = peer.read(server, &mut buf) { got.extend_from_slice(&buf[..n]); }
        for (ip, update) in sent(&mut peer, now) { a.input(now, ip, &update).unwrap(); }
        assert!(now < 100_000, "{} of {} octets arrived", got.len(), data.len());
    }
    assert!(got == data && full != 0, "the ring of entries was never full: {full}");
}

/// The end of a record within an entry splits it. A full ring grows for that only if the budget has room;
/// else it is `NoMemory`, and all that was marked before stays.
#[test]
fn the_end_of_a_record_asks_for_room_before_the_entry_ring_grows() {
    let (mut a, _, id, _) = connected_with(false, false, 65_535, |c| (c.pmtud, c.send_capacity) = (None, 65_536));
    a.write(id, &[1; 1_000]).unwrap();
    let high = a.buffer_bytes();
    let start = a.send_progress(id).unwrap().queued_end - 1_000;
    let limit = |a: &mut Endpoint, high: usize| a.config.max_buffer_bytes = high;
    limit(&mut a, high);
    let mut marked = 0;
    let refused = loop {
        match a.finish_send(id, start + 10 * (marked + 1), false, true, false) {
            Ok(()) => marked += 1,
            Err(error) => break error,
        }
        assert!(a.buffer_bytes() <= high && marked < 100, "{} octets charged of {high}", a.buffer_bytes());
    };
    let (used, room) = ring(&a, id);
    assert_eq!((refused, used, marked), (EndpointError::Connection(crate::Error::NoMemory), room, room as u64 - 1));
    // A mark for PSH alone is left out, and one at the end of an entry takes no room.
    for (end, record) in [(start + 995, false), (start + 10, true), (start + 1_000, true)] {
        assert_eq!((a.finish_send(id, end, false, record, false), ring(&a, id)), (Ok(()), (used, room)), "{end}");
    }
    limit(&mut a, 2 * high);
    assert_eq!(a.finish_send(id, start + 10 * (marked + 1), false, true, false), Ok(()));
    assert_eq!(ring(&a, id), (used + 1, 2 * room));
    assert!(a.buffer_bytes() > high);
}

/// Only the record goes without its end if there is no room for it. The call lets out what is corked all the same.
#[test]
fn a_record_without_room_for_its_end_leaves_the_cork() {
    let (mut a, _, id, _) = connected_with(false, false, 65_535, |c| (c.pmtud, c.send_capacity) = (None, 65_536));
    a.set_cork(id, true).unwrap();
    a.write(id, &[1; 500]).unwrap();
    a.config.max_buffer_bytes = a.buffer_bytes();
    let start = a.send_progress(id).unwrap().queued_end - 500;
    let mut end = start + 10;
    while a.finish_send(id, end, true, true, false).is_ok() { end += 10; }
    // The records that got their end leave, the rest is corked.
    let records = sent(&mut a, 2);
    assert!(end < start + 500 && !records.is_empty() && sent(&mut a, 2).is_empty());
    assert_eq!(a.finish_send(id, end, false, true, true), Err(EndpointError::Connection(crate::Error::NoMemory)));
    assert!(!sent(&mut a, 2).is_empty());
}

/// Three groups fill the window, each opened by a window update, and the third finds the entry ring
/// full. A last group ends the queue. All of it is lost. The retransmissions carry PSH where the
/// first transmission did, except where the ring had no room for the mark, and always at the end of
/// the queue, which takes no split.
#[test]
fn retransmission_keeps_psh_at_the_end_of_the_queue_with_a_full_entry_ring() {
    let (mut a, mut peer, id, server) = connected_with(false, false, 65_535, |c| (c.pmtud, c.send_capacity) = (None, 65_536));
    let mut head = Vec::new();
    for _ in 0..3 { a.write(id, &[1; 10]).unwrap(); head.extend(sent(&mut a, 2)); }
    a.write(id, &[2; 9_800]).unwrap();
    for n in [3, 4] { assert_eq!(a.write_shared(id, crate::Payload::from_vec(std::vec![n; 50]), false, false, None), Ok(50)); }
    let first = wire::parse(ip4(), &head[0].1).unwrap().header;
    let base = first.sequence.wrapping_add(30);
    let ends = |wire: &[Vec<u8>]| -> Vec<u32> {
        wire.iter().filter(|s| has_psh(s)).map(|s| { let p = wire::parse(ip4(), s).unwrap(); p.header.sequence.wrapping_sub(base) + p.payload.len() as u32 }).collect()
    };
    let (mut original, mut met_full) = (Vec::new(), Vec::new());
    for edge in [2_000, 4_000, 6_000, 60_000] {
        let update = wire::Header {
            source_port: first.destination_port, destination_port: first.source_port, sequence: first.acknowledgment, acknowledgment: first.sequence,
            flags: wire::ACK, ae: false, window: 30 + edge, urgent_pointer: 0,
        };
        let (ip, mut out) = (crate::IpMetadata { source: ip4().destination, destination: ip4().source }, [0; 64]);
        let len = wire::encode(ip, update, &[], &[], &mut out).unwrap();
        a.input(2, ip, &out[..len]).unwrap();
        loop {
            let (used, room) = ring(&a, id);
            let Some(wire) = offer(&mut a, id, 2, 2) else { break };
            if used == room { met_full.extend(ends(&wire)); }
            original.extend(ends(&wire));
        }
    }
    assert_eq!((original.as_slice(), met_full.as_slice()), (&[2_000, 4_000, 6_000, 9_900][..], &[6_000, 9_900][..]));

    let (mut now, mut again) = (3, BTreeSet::new());
    let head: Vec<_> = head.into_iter().map(|(_, seg)| seg).collect();
    for (ip, ack) in deliver(&mut peer, ip4(), &head, now) { a.input(now, ip, &ack).unwrap(); }
    while a.send_progress(id).unwrap().acknowledged != 9_930 {
        for (ip, seg) in sent(&mut a, now) {
            again.extend(ends(core::slice::from_ref(&seg)));
            for (ip, ack) in deliver(&mut peer, ip, &[seg], now) { a.input(now, ip, &ack).unwrap(); }
        }
        now = [&a, &peer].into_iter().filter_map(|e| e.next_deadline()).min().unwrap_or(now).max(now + 1);
        a.on_timeout(now, 16).unwrap(); peer.on_timeout(now, 16).unwrap();
        for (ip, ack) in sent(&mut peer, now) { a.input(now, ip, &ack).unwrap(); }
    }
    assert_eq!(again.into_iter().collect::<Vec<_>>(), [2_000, 4_000, 9_900], "ends of the retransmitted segments with PSH");
    assert_eq!(peer.read(server, &mut [0; 10_000]), Ok(9_930));
}
