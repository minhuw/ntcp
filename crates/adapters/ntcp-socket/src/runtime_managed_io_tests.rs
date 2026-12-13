// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{eth_frame, icmp4_error, icmp6_error};
use ntcp_host::path::{AdminChange, AdminPolicy, AdminTarget};

type Wire = Arc<Mutex<MockIoState>>;
fn tick(o: &mut Owner) { o.test_now = Some(o.now() + 2000); }
fn ip_size(f: &[u8]) -> usize { let p = crate::ip::parse(ntcp_ethernet::parse_ethernet(f).unwrap().payload).unwrap(); crate::ip::header_len(p.ip.source) + p.payload.len() }
fn binding(o: &Owner, cid: ConnectionId) -> ntcp::PreparedPath { host(o).binding(cid).unwrap() }
fn pair_output(v6: bool, gso: bool, shared: bool) -> (Owner, Owner, u64, u64, Wire, Wire) {
    let ((mut a, wa), (mut b, wb)) = (native_output(v6, 2, 4, 1500, gso, shared), native_output(v6, 3, 4, 1500, false, false));
    let (l, c) = (listener(&mut b), new(&mut a, SOCK_NONBLOCK)); nodelay(&mut a, c);
    assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
    for _ in 0..4 { tick(&mut a); tick(&mut b); flush(&mut a, &mut b, &wa); tick(&mut a); tick(&mut b); flush(&mut b, &mut a, &wb); }
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    wa.lock().unwrap().offered.clear(); (a, b, c, srv, wa, wb)
}
fn transfer(from: &Wire, to: &mut Owner, input: &Wire) -> Vec<Vec<u8>> {
    let pkts: Vec<_> = from.lock().unwrap().sent.drain(..).collect();
    for p in &pkts { input.lock().unwrap().push_rx(p.clone()); }
    to.receive_batch(&mut [0; 65549]).unwrap(); to.events(); pkts
}
fn complete(a: &mut Owner, b: &mut Owner, wa: &Wire, wb: &Wire, cid: ConnectionId, len: usize) {
    for _ in 0..256 {
        tick(a); tick(b); a.service_egress().unwrap(); transfer(wa, b, wb);
        b.service_egress().unwrap(); transfer(wb, a, wa); a.receive_batch(&mut [0; 65549]).unwrap();
        if a.endpoint.acknowledged(cid).unwrap() == len as u64 { return; }
    }
    panic!("receiver did not ack stream")
}
fn budget(a: &mut Owner, cid: ConnectionId, mtu: u32, physical: bool) {
    if physical {
        let (r, _, rs) = super::super::super::output::MtuRefresh::fixture();
        a.ports[0].mtu_refresh = Some(r); rs.send(Ok(Some(mtu))).unwrap(); a.poll_mtu_refresh();
    } else {
        let (p, now) = (binding(a, cid).snapshot.path(), a.now());
        a.host.as_mut().unwrap().trusted_decrease(now, p, mtu).unwrap();
    }
}
fn route_policy(a: &mut Owner, cid: ConnectionId, policy: AdminPolicy) {
    let (route, now) = (binding(a, cid).snapshot.key().route(), a.now());
    let h = a.host.as_mut().unwrap(); let cap = h.administration();
    let expected = h.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
    let cand = h.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected, policy }).unwrap();
    h.admin_apply(&cap, &mut a.endpoint, cand).unwrap();
}
fn write_stream(a: &mut Owner, c: u64, data: &[u8], shared: bool) -> Option<crate::RegisteredPayload> {
    if shared {
        a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
        let reg = crate::RegisteredPayload::register(ntcp_io::Payload::from_vec(data.to_vec())).unwrap();
        assert_eq!(a.execute(c, Op::Send(vec![(reg.as_slice().as_ptr() as usize, data.len())], MSG_ZEROCOPY)).unwrap().value, data.len() as i32);
        Some(reg)
    } else { wr(a, c, data); None }
}
fn correlate(o: &Owner, frame: &[u8]) -> ntcp_host::Correlation {
    let p = crate::ip::parse(ntcp_ethernet::parse_ethernet(frame).unwrap().payload).unwrap();
    let h = crate::ip::header_len(p.ip.source);
    host(o).correlate(o.now(), &ntcp_host::QuoteKey {
        source: p.ip.source, destination: p.ip.destination, header_len: h as u32, packet_len: (h + p.payload.len()) as u32, protocol: p.protocol,
        transport: ntcp_host::QuotedSelector::Tcp { source_port: u16::from_be_bytes([p.payload[0], p.payload[1]]), destination_port: u16::from_be_bytes([p.payload[2], p.payload[3]]), sequence: u32::from_be_bytes(p.payload[4..8].try_into().unwrap()) },
    })
}
fn router_ptb(frame: &[u8], mtu: u32) -> Vec<u8> {
    let pay = ntcp_ethernet::parse_ethernet(frame).unwrap().payload;
    let p = crate::ip::parse(pay).unwrap(); let h = crate::ip::header_len(p.ip.source);
    let (ip, et) = match p.ip.source {
        IpAddr::V4(d) => (icmp4_error(Ipv4Addr::new(10, 73, 0, 1), d, 3, 4, mtu as u16, &pay[..h + 8]), ntcp_ethernet::ETHERTYPE_IPV4),
        IpAddr::V6(d) => (icmp6_error("2001:db8::1".parse().unwrap(), d, 2, 0, mtu, &pay[..h + p.payload.len()]), ntcp_ethernet::ETHERTYPE_IPV6),
    };
    let mut f = eth_frame([2; 6], [4; 6], et, &ip); f.resize(f.len().max(60), 0); f
}

#[test]
fn managed_scheduled_held_decreases_retries_and_path_changes() {
    // Orthogonal (v6, gso, shared, physical) held decrease + zero-evidence transaction.
    for (v6, gso, shared, physical) in [(false, false, false, false), (true, true, false, true), (false, true, true, true)] {
        let (mut a, mut b, c, srv, wa, wb) = pair_output(v6, gso, shared);
        let (cid, data): (_, Vec<_>) = (connection(&a, c), (0..7000).map(|n| (n % 251) as u8).collect());
        let _reg = write_stream(&mut a, c, &data, shared);
        wa.lock().unwrap().block = true; a.service_egress().unwrap();
        let first = wa.lock().unwrap().offered.last().unwrap().clone();
        assert!(a.endpoint.is_output_reserved(cid) && wa.lock().unwrap().sent.is_empty() && correlate(&a, &first).matches == 0);
        { let mut w = wa.lock().unwrap(); w.block = false; w.block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1)); }
        tick(&mut a); a.service_egress().unwrap(); transfer(&wa, &mut b, &wb);
        let (mtu, off) = (if v6 { 1280 } else { 700 }, wa.lock().unwrap().offered.len());
        budget(&mut a, cid, mtu, physical); wa.lock().unwrap().block_after = None;
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert!(rd(&mut b, srv, BYTES) == data && wa.lock().unwrap().offered[off..].iter().all(|p| ip_size(p) <= mtu as usize));
    }
    // Successive decreases + physical increase keeps learned cap; Interrupted quarantines.
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, true, true);
    let (cid, data): (_, Vec<_>) = (connection(&a, c), (0..7000).map(|n| (n % 251) as u8).collect());
    let _reg = write_stream(&mut a, c, &data, true);
    let port = a.endpoint.tuple(cid).unwrap().local.port();
    wa.lock().unwrap().block_after = Some((port, 1)); a.service_egress().unwrap();
    { let mut w = wa.lock().unwrap(); w.block_after = None; w.block_port = Some(port); }
    for (lim, phys, rej) in [(1300, false, false), (1100, false, true), (1000, true, false)] {
        wa.lock().unwrap().reject = rej; budget(&mut a, cid, lim, phys); tick(&mut a); a.service_egress().unwrap();
        assert_eq!(a.endpoint.managed_path(cid).unwrap().ordinary_ip_budget, lim);
    }
    budget(&mut a, cid, 1500, true); assert_eq!(a.endpoint.managed_path(cid).unwrap().ordinary_ip_budget, 1100);
    { let mut w = wa.lock().unwrap(); w.reject = false; w.block_port = None; }
    complete(&mut a, &mut b, &wa, &wb, cid, data.len()); assert!(rd(&mut b, srv, BYTES) == data && tinfo(&a, cid).retransmitted == 0);
    let (mut a, _, c, _, wa, _) = pair_output(false, false, false);
    wr(&mut a, c, vec![1; 100]); wa.lock().unwrap().output_error = Some(io::ErrorKind::Interrupted);
    assert!(a.service_egress() == Err(EIO) && a.endpoint.is_output_reserved(connection(&a, c)) && correlate(&a, &wa.lock().unwrap().offered[0]).matches == 0);

    // Held RTO plateau refresh, upward probe invalidation, reset lease release, indivisible TFO abort.
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, false, false);
    let cid = connection(&a, c); wr(&mut a, c, vec![9; 300]); a.service_egress().unwrap(); wa.lock().unwrap().sent.clear();
    let dl = a.endpoint.next_deadline().unwrap(); a.test_now = Some(dl); a.endpoint.on_timeout(dl, BUDGET).unwrap();
    wa.lock().unwrap().block = true; a.service_egress().unwrap();
    let att = a.egress.as_ref().unwrap().attempt(cid);
    a.host.as_mut().unwrap().set_ipv4_plateaus(path::Ipv4Plateaus::RFC1191).unwrap();
    tick(&mut a); a.service_egress().unwrap(); assert_ne!(a.egress.as_ref().unwrap().attempt(cid), att);
    wa.lock().unwrap().block = false; complete(&mut a, &mut b, &wa, &wb, cid, 300); assert_eq!(rd(&mut b, srv, 400), vec![9; 300]);

    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, false, false);
    let cid = connection(&a, c); budget(&mut a, cid, 1100, false); a.service_egress().unwrap();
    let hold = binding(&a, cid).snapshot.retry_not_before(); (a.test_now, b.test_now) = (Some(hold), Some(hold));
    wr(&mut a, c, vec![6; 4000]); complete(&mut a, &mut b, &wa, &wb, cid, 4000); rd(&mut b, srv, BYTES);
    wr(&mut a, c, vec![7; 20000]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
    let att = a.egress.as_ref().unwrap().attempt(cid); assert!(a.endpoint.transmit_discovery_intent(att).is_some());
    let link = a.egress.as_ref().unwrap().context(cid).unwrap().link; a.host.as_mut().unwrap().set_link_mtu(link, 1600).unwrap();
    wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap(); assert!(a.endpoint.transmit_discovery_intent(att).is_none());
    complete(&mut a, &mut b, &wa, &wb, cid, 24000); assert_eq!(rd(&mut b, srv, BYTES), vec![7; 20000]);

    let ((mut a, wa), (mut b, wb)) = (native_output(false, 2, 3, 1500, false, false), native_output(false, 3, 3, 1500, false, false));
    let (l, c, remote, data) = (listener(&mut b), new(&mut a, SOCK_NONBLOCK), SocketAddr::new(b.local, 8080), [7u8; 300]);
    b.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap();
    a.execute(c, Op::SetFastOpenClientPolicy(Some((remote, FastOpenClientPolicy::ApplicationProtected)))).unwrap();
    a.execute(c, Op::SendTo(vec![(data.as_ptr() as usize, 300)], MSG_FASTOPEN, Some(remote), None)).unwrap();
    let cid = connection(&a, c); wa.lock().unwrap().block = true; a.service_egress().unwrap();
    route_policy(&mut a, cid, AdminPolicy { discovery_disabled: true, estimate: Some(200) });
    wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap();
    assert!(a.endpoint.state(cid) == Ok(ntcp::State::Closed) && !a.endpoint.is_output_reserved(cid));
    let sib = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(sib, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &wa, &wb); assert_eq!(a.endpoint.state(connection(&a, sib)), Ok(ntcp::State::Established));
}

#[test]
fn managed_scheduled_route_source_isolation_and_reserved_ptb() {
    // Route/source removal parks held output cleanly then recovers; other-DSCP sibling unaffected.
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, false, false);
    let (cid, old) = (connection(&a, c), binding(&a, connection(&a, c)));
    let (route, second) = (host(&a).paths().route(old.snapshot.key().route()).unwrap(), new(&mut a, SOCK_NONBLOCK));
    class(&mut a, second, 48).unwrap(); assert_eq!(a.execute(second, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &wa, &wb);
    let l = *b.sockets.iter().find(|(_, s)| matches!(s.handle, Handle::Listener(_))).unwrap().0;
    let recv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    wa.lock().unwrap().block_port = Some(a.endpoint.tuple(cid).unwrap().local.port()); wr(&mut a, c, vec![4; 500]); a.service_egress().unwrap();
    let mut iso = route; iso.dscp = Some(path::Dscp::new(12).unwrap());
    let iso_id = a.host.as_mut().unwrap().replace_route(old.snapshot.key().route(), iso).unwrap();
    wr(&mut a, second, b"ok"); tick(&mut a); a.service_egress().unwrap();
    assert_eq!(a.egress.as_ref().unwrap().blocked(cid), Some(ntcp_host::Error::Path(path::Error::NoRoute)));
    transfer(&wa, &mut b, &wb); assert_eq!(rd(&mut b, recv, 16), b"ok");
    a.host.as_mut().unwrap().replace_route(iso_id, route).unwrap();
    a.host.as_mut().unwrap().refresh(&mut a.endpoint, cid).unwrap();
    wa.lock().unwrap().block_port = None; complete(&mut a, &mut b, &wa, &wb, cid, 500); assert_eq!(rd(&mut b, srv, 600), vec![4; 500]);

    // Source removal parks then recovers; reserved owner retains valid PTB, ignores forged, replays on release.
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, false, false);
    let (cid, old) = (connection(&a, c), binding(&a, connection(&a, c)));
    let (link, local) = (old.snapshot.key().link(), a.local);
    wr(&mut a, c, vec![4; 300]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
    a.host.as_mut().unwrap().remove_source_owner(old.snapshot.key().source(), link).unwrap();
    wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap();
    assert!(a.egress.as_ref().unwrap().blocked(cid).is_some());
    a.host.as_mut().unwrap().register_source(path::ScopedAddress::new(local, None).unwrap(), link).unwrap();
    complete(&mut a, &mut b, &wa, &wb, cid, 300); assert!(rd(&mut b, srv, 400) == vec![4; 300] && a.egress.as_ref().unwrap().blocked(cid).is_none());

    for v6 in [false, true] {
        let (mut a, mut b, c, srv, wa, wb) = pair_output(v6, true, false);
        let (cid, data): (_, Vec<_>) = (connection(&a, c), (0..7000).map(|n| (n % 241) as u8).collect());
        wr(&mut a, c, data.clone());
        wa.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1)); a.service_egress().unwrap();
        let (first, mtu) = (wa.lock().unwrap().sent[0].clone(), if v6 { 1280 } else { 1000 });
        let mut forged = first.clone(); forged[14 + crate::ip::header_len(a.local) + 4] ^= 0x80;
        wa.lock().unwrap().push_rx(router_ptb(&forged, mtu)); rx_batch(&mut a); assert!(!a.egress.as_ref().unwrap().retained_rx(cid));
        wa.lock().unwrap().push_rx(router_ptb(&first, mtu)); rx_batch(&mut a);
        assert!(a.egress.as_ref().unwrap().retained_rx(cid) && binding(&a, cid).snapshot.ip_packet_budget().unwrap() > mtu);
        wa.lock().unwrap().block_after = None; tick(&mut a); a.service_egress().unwrap();
        for f in wa.lock().unwrap().sent.drain(..) { b.input_ip_metadata(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None); }
        let off = wa.lock().unwrap().offered.len();
        rx_batch(&mut a); a.host.as_mut().unwrap().refresh(&mut a.endpoint, cid).unwrap();
        assert_eq!(binding(&a, cid).snapshot.ip_packet_budget(), Ok(mtu));
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert!(rd(&mut b, srv, BYTES) == data && wa.lock().unwrap().offered[off..].iter().all(|f| ip_size(f) <= mtu as usize));
    }
}

fn admitted_ipv4_options() -> Vec<u8> { let mut r = vec![30, 2, 158, 3, 0, 7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 68, 20, 5, 1]; r.extend_from_slice(&[0; 16]); r }
fn frame_with_ipv4_options(frame: &[u8], options: &[u8]) -> Vec<u8> {
    let p = ntcp_ethernet::parse_ethernet(frame).unwrap().payload;
    let ip = with_ipv4_options(&p[..usize::from(u16::from_be_bytes([p[2], p[3]]))], options);
    let mut out = eth_frame([2; 6], [4; 6], ntcp_ethernet::ETHERTYPE_IPV4, &ip); out.resize(out.len().max(60), 0); out
}
fn data_frame(o: &mut Owner, wire: &Wire, srv: u64, data: &[u8]) -> Vec<u8> {
    wr(o, srv, data); tick(o); o.service_egress().unwrap();
    wire.lock().unwrap().sent.drain(..).find(|f| f.windows(data.len()).any(|w| w == data)).unwrap()
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn managed_native_scalar_input_records_once_with_one_utc_source_sample() {
    let (mut a, mut b, c, srv, _, wb) = pair_output(false, false, false);
    let frame = frame_with_ipv4_options(&data_frame(&mut b, &wb, srv, b"scalar options"), &admitted_ipv4_options());
    tick(&mut a); let (arrival, before) = (a.now(), super::utc_read());
    a.input_ip_metadata(ntcp_ethernet::parse_ethernet(&frame).unwrap().payload, Default::default(), None); a.events();
    let after = super::utc_read();
    let rec = a.endpoint.received_ipv4_options(connection(&a, c)).unwrap().unwrap();
    let time = u32::from_be_bytes(rec.as_bytes()[24..28].try_into().unwrap());
    if !super::standard_time(time, before, after) { assert_eq!(time, 0x8000_0000 | (arrival / 1000) as u32); }
    let exp = ntcp::Ipv4Options::parse(&admitted_ipv4_options(), false).unwrap().record(Ipv4Addr::new(10, 73, 0, 2), time).unwrap();
    assert_eq!((a.ipv4_clock.acquisitions, rec, rd(&mut a, c, BYTES)), (1, exp, b"scalar options".to_vec()));
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn native_origin_timestamp_samples_only_for_a_written_slot() {
    use ntcp::{OutgoingIpv4Options, TimestampRequest};
    let (src, other, dst, now, mut clock) = (Ipv4Addr::new(10, 73, 0, 2), Ipv4Addr::new(10, 73, 0, 9), Ipv4Addr::new(10, 73, 0, 1), 5_000_000, backend::Ipv4Clock::default());
    for (timestamp, writes) in [
        (None, false), (Some(TimestampRequest::Times(1)), true), (Some(TimestampRequest::AddressTimes(2)), true),
        (Some(TimestampRequest::Prespecified { addresses: [src, other, src, other], len: 2 }), true),
        (Some(TimestampRequest::Prespecified { addresses: [other, src, other, src], len: 2 }), false),
    ] {
        let (opts, sampled, mut out, before) = (OutgoingIpv4Options { record_route_slots: Some(2), timestamp, ..Default::default() }, clock.acquisitions, [0; 40], super::utc_read());
        let (_, len) = opts.encode_with(src, dst, &mut backend::Recording { clock: &mut clock, now }, &mut out).unwrap();
        let after = super::utc_read();
        assert_eq!((clock.acquisitions - sampled, &out[..7]), (usize::from(writes), &[7, 11, 8, 10, 73, 0, 2][..]));
        if let Some(req) = timestamp {
            let ts_s = &out[11..len];
            let time = u32::from_be_bytes(match req { TimestampRequest::Times(_) => &ts_s[4..8], _ => &ts_s[8..12] }.try_into().unwrap());
            if !writes { assert_eq!((ts_s[2], time), (5, 0)); } else if !super::standard_time(time, before, after) { assert_eq!(time, 0x8000_0000 | 5_000); }
        }
    }
}

#[test]
fn managed_native_options_replay_dont_df_and_ip_mtu_queries() {
    // Source-routed refusal + retained arrival options replay.
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, true, false);
    let plain = data_frame(&mut b, &wb, srv, b"routed");
    let mut ropts = vec![131, 7, 8, 10, 73, 0, 9, 7, 11, 4]; ropts.resize(20, 0);
    wa.lock().unwrap().push_rx(frame_with_ipv4_options(&plain, &ropts)); rx_batch(&mut a);
    assert_eq!(a.execute(c, Op::Read(BYTES)).unwrap_err(), EAGAIN);
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, true, false);
    let cid = connection(&a, c);
    wr(&mut a, c, vec![5; 7000]);
    wa.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1)); a.service_egress().unwrap();
    wa.lock().unwrap().push_rx(frame_with_ipv4_options(&data_frame(&mut b, &wb, srv, b"retained"), &admitted_ipv4_options())); rx_batch(&mut a);
    assert!(a.egress.as_ref().unwrap().retained_rx(cid) && a.ipv4_clock.acquisitions == 1);
    wa.lock().unwrap().block_after = None; tick(&mut a); a.service_egress().unwrap(); tick(&mut a); rx_batch(&mut a);
    assert!(a.endpoint.received_ipv4_options(cid).unwrap().is_some() && a.ipv4_clock.acquisitions == 1 && rd(&mut a, c, BYTES) == b"retained");

    // IP_PMTUDISC_DONT leases IDs & holds at MDL ceiling.
    let (mut a, mut b, c, srv, wa, wb) = pair_output(false, false, false);
    let (cid, src, dst) = (connection(&a, c), a.local, b.local);
    a.execute(c, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT)).unwrap();
    wr(&mut a, c, vec![1; 100]); complete(&mut a, &mut b, &wa, &wb, cid, 100);
    { let w = wa.lock().unwrap(); let ip = ntcp_ethernet::parse_ethernet(&w.offered[0]).unwrap().payload; assert!(ip[6] & 0x40 == 0 && u16::from_be_bytes([ip[4], ip[5]]) != 0); }
    let retry_at = loop { let now = a.now(); match a.host.as_mut().unwrap().lease_identification(now, src, dst, 6) { Ok(_) => {} Err(ntcp_host::IdentifierBackpressure::Exhausted { retry_at }) => break retry_at, Err(e) => panic!("{e:?}") } };
    wa.lock().unwrap().offered.clear(); wr(&mut a, c, vec![8; 100]); tick(&mut a); a.service_egress().unwrap();
    assert_eq!(a.egress.as_ref().unwrap().blocked(cid), Some(ntcp_host::Error::Capacity));
    (a.test_now, b.test_now) = (Some(retry_at), Some(retry_at)); complete(&mut a, &mut b, &wa, &wb, cid, 200);
    assert_eq!(rd(&mut b, srv, 400).len(), 200);

    // IP_MTU / IPV6_MTU queries across PTB, admin disable/estimate, removed route & black-hole.
    let ip_mtu = |o: &mut Owner, s: u64| o.execute(s, Op::Get(if o.local.is_ipv4() { IPPROTO_IP } else { IPPROTO_IPV6 }, if o.local.is_ipv4() { IP_MTU } else { IPV6_MTU })).map(|r| r.value);
    for v6 in [false, true] {
        let (mut a, mut b, c, srv, wa, _wb) = pair_output(v6, false, false);
        let (cid, fresh, mtu) = (connection(&a, c), new(&mut a, SOCK_NONBLOCK), if v6 { 1280 } else { 1000 });
        assert_eq!((ip_mtu(&mut a, fresh), ip_mtu(&mut a, c), ip_mtu(&mut b, srv)), (Err(ENOTCONN), Ok(1500), Ok(1500)));
        wr(&mut a, c, vec![3; 7000]); tick(&mut a); a.service_egress().unwrap();
        let first = wa.lock().unwrap().sent[0].clone();
        wa.lock().unwrap().push_rx(router_ptb(&first, mtu)); rx_batch(&mut a);
        let later = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(later, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
        assert_eq!((ip_mtu(&mut a, c), ip_mtu(&mut a, later), ip_mtu(&mut b, srv)), (Ok(mtu as i32), Ok(mtu as i32), Ok(1500)));
        let rt = binding(&a, cid).snapshot.key().route();
        a.host.as_mut().unwrap().remove_route(rt).unwrap();
        assert_eq!(ip_mtu(&mut a, c), Ok(mtu as i32));
        let (mut a, _, c, _, _, _) = pair_output(v6, false, false);
        let (cid, admin, fhop) = (connection(&a, c), if v6 { 1300 } else { 1200 }, if v6 { 1280 } else { 1100 });
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: true, estimate: None });
        assert_eq!((binding(&a, cid).snapshot.ip_packet_budget(), ip_mtu(&mut a, c)), (Ok(if v6 { 1280 } else { 576 }), Ok(1500)));
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: false, estimate: Some(admin) });
        assert_eq!(ip_mtu(&mut a, c), Ok(admin as i32));
        budget(&mut a, cid, fhop, true); tick(&mut a); a.service_egress().unwrap();
        assert_eq!(ip_mtu(&mut a, c), Ok(fhop as i32));
        let (mut a, _, c, _, wa, _) = pair_output(v6, false, false);
        let cid = connection(&a, c); wr(&mut a, c, vec![7; 7000]); tick(&mut a); a.service_egress().unwrap();
        for _ in 0..12 {
            wa.lock().unwrap().sent.clear(); if a.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu < 1500 { break; }
            let dl = a.endpoint.next_deadline().unwrap(); a.test_now = Some(dl); a.endpoint.on_timeout(dl, BUDGET).unwrap(); a.service_egress().unwrap();
        }
        assert!(a.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu < 1500 && ip_mtu(&mut a, c) == Ok(1500));
    }
}
