// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{eth_frame, icmp4_error, icmp6_error};
use ntcp_host::path::{AdminChange, AdminPolicy, AdminTarget};

type Wire = Arc<Mutex<MockIoState>>;

fn tick(o: &mut Owner) { o.test_now = Some(o.now() + 2000); }
fn ip_size(frame: &[u8]) -> usize {
    let p = crate::ip::parse(ntcp_ethernet::parse_ethernet(frame).unwrap().payload).unwrap();
    crate::ip::header_len(p.ip.source) + p.payload.len()
}
fn add_sibling(a: &mut Owner, b: &mut Owner, wa: &Wire, wb: &Wire, tos: Option<i32>) -> (u64, u64) {
    let second = new(a, SOCK_NONBLOCK);
    if let Some(v) = tos { class(a, second, v).unwrap(); }
    assert_eq!(a.execute(second, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
    exchange(a, b, wa, wb);
    let listen = *b.sockets.iter().find(|(_, s)| matches!(s.handle, Handle::Listener(_))).unwrap().0;
    (second, b.execute(listen, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64)
}
fn binding(o: &Owner, cid: ConnectionId) -> ntcp::PreparedPath { host(o).binding(cid).unwrap() }
fn pair_output(v6: bool, gso: bool, shared: bool) -> (Owner, Owner, u64, u64, Wire, Wire) {
    let (mut a, wa) = native_output(v6, 2, 4, 1500, gso, shared);
    let (mut b, wb) = native_output(v6, 3, 4, 1500, false, false);
    let l = listener(&mut b);
    let c = new(&mut a, SOCK_NONBLOCK);
    a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
    for _ in 0..4 {
        tick(&mut a); tick(&mut b); flush(&mut a, &mut b, &wa);
        tick(&mut a); tick(&mut b); flush(&mut b, &mut a, &wb);
    }
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    wa.lock().unwrap().offered.clear();
    (a, b, c, srv, wa, wb)
}
fn transfer(from: &Wire, to: &mut Owner, input: &Wire) -> Vec<Vec<u8>> {
    let pkts: Vec<_> = from.lock().unwrap().sent.drain(..).collect();
    for p in &pkts { input.lock().unwrap().push_rx(p.clone()); }
    to.receive_batch(&mut [0; 65549]).unwrap();
    to.events();
    pkts
}
fn input_frames(to: &mut Owner, frames: &[Vec<u8>]) {
    for f in frames { to.input_ip_metadata(ntcp_ethernet::parse_ethernet(f).unwrap().payload, Default::default(), None); }
    to.events();
}
fn complete(a: &mut Owner, b: &mut Owner, wa: &Wire, wb: &Wire, cid: ConnectionId, len: usize) {
    for _ in 0..256 {
        tick(a); tick(b);
        a.service_egress().unwrap(); transfer(wa, b, wb);
        b.service_egress().unwrap(); transfer(wb, a, wa);
        a.receive_batch(&mut [0; 65549]).unwrap();
        if a.endpoint.acknowledged(cid).unwrap() == len as u64 { return; }
    }
    panic!("receiver did not ack stream: {:?}", a.endpoint.transport_info(cid));
}
fn budget(a: &mut Owner, cid: ConnectionId, mtu: u32, physical: bool) {
    if physical {
        let (refresh, _, results) = super::super::super::output::MtuRefresh::fixture();
        a.ports[0].mtu_refresh = Some(refresh);
        results.send(Ok(Some(mtu))).unwrap();
        a.poll_mtu_refresh();
        assert_eq!(a.host.as_ref().unwrap().paths().link(a.ports[0].ingress.unwrap().link()).unwrap().mtu, mtu);
    } else {
        let (p, now) = (binding(a, cid).snapshot.path(), a.now());
        a.host.as_mut().unwrap().trusted_decrease(now, p, mtu).unwrap();
    }
}
fn route_policy(a: &mut Owner, cid: ConnectionId, policy: AdminPolicy) {
    let (route, now) = (binding(a, cid).snapshot.key().route(), a.now());
    let host = a.host.as_mut().unwrap();
    let cap = host.administration();
    let expected = host.admin_routes(&cap).unwrap().find(|r| r.route == route).unwrap().generation;
    let cand = host.admin_validate(&cap, now, AdminChange { target: AdminTarget::Route(route), expected, policy }).unwrap();
    host.admin_apply(&cap, &mut a.endpoint, cand).unwrap();
}
fn write_stream(a: &mut Owner, client: u64, data: &[u8], shared: bool) -> Option<crate::RegisteredPayload> {
    if shared {
        a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
        let reg = crate::RegisteredPayload::register(ntcp_io::Payload::from_vec(data.to_vec())).unwrap();
        let ptr = reg.as_slice().as_ptr() as usize;
        assert_eq!(a.execute(client, Op::Send(vec![(ptr, data.len())], MSG_ZEROCOPY)).unwrap().value, data.len() as i32);
        Some(reg)
    } else {
        a.execute(client, Op::Write(data.to_vec())).unwrap();
        None
    }
}
fn correlate(o: &Owner, frame: &[u8]) -> ntcp_host::Correlation {
    let p = crate::ip::parse(ntcp_ethernet::parse_ethernet(frame).unwrap().payload).unwrap();
    let h = crate::ip::header_len(p.ip.source);
    o.host.as_ref().unwrap().correlate(o.now(), &ntcp_host::QuoteKey {
        source: p.ip.source, destination: p.ip.destination, header_len: h as u32, packet_len: (h + p.payload.len()) as u32, protocol: p.protocol,
        transport: ntcp_host::QuotedSelector::Tcp {
            source_port: u16::from_be_bytes([p.payload[0], p.payload[1]]),
            destination_port: u16::from_be_bytes([p.payload[2], p.payload[3]]),
            sequence: u32::from_be_bytes(p.payload[4..8].try_into().unwrap()),
        },
    })
}
fn router_ptb(frame: &[u8], mtu: u32) -> Vec<u8> {
    let payload = ntcp_ethernet::parse_ethernet(frame).unwrap().payload;
    let p = crate::ip::parse(payload).unwrap();
    let h = crate::ip::header_len(p.ip.source);
    let pkt = &payload[..h + p.payload.len()];
    let (ip, et) = match p.ip.source {
        IpAddr::V4(dst) => (icmp4_error(Ipv4Addr::new(10, 73, 0, 1), dst, 3, 4, mtu as u16, &pkt[..h + 8]), ntcp_ethernet::ETHERTYPE_IPV4),
        IpAddr::V6(dst) => (icmp6_error("2001:db8::1".parse().unwrap(), dst, 2, 0, mtu, pkt), ntcp_ethernet::ETHERTYPE_IPV6),
    };
    let mut f = eth_frame([2; 6], [4; 6], et, &ip);
    f.resize(f.len().max(60), 0);
    f
}

#[test]
fn managed_scheduled_held_decreases_retries_and_transaction_submission() {
    // Orthogonal axes: (v6, gso, shared, physical) covering every feature & decrease kind.
    for (v6, gso, shared, physical) in [(false, false, false, false), (true, true, false, true), (false, true, true, true), (true, true, true, false)] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(v6, gso, shared);
        let (cid, data): (_, Vec<_>) = (connection(&a, client), (0..7000).map(|n| (n % 251) as u8).collect());
        let _reg = write_stream(&mut a, client, &data, shared);
        wa.lock().unwrap().block = true; a.service_egress().unwrap();
        assert!(a.endpoint.is_output_reserved(cid) && wa.lock().unwrap().sent.is_empty());
        let first = wa.lock().unwrap().offered.last().unwrap().clone();
        assert_eq!(a.egress.as_ref().unwrap().context(cid).unwrap().attempt, a.egress.as_ref().unwrap().attempt(cid));
        { let mut w = wa.lock().unwrap(); w.block = false; w.block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1)); }
        tick(&mut a); a.service_egress().unwrap();
        assert!(wa.lock().unwrap().sent.len() == 1 && wa.lock().unwrap().sent[0] == first && a.endpoint.is_output_reserved(cid));
        let prefix = transfer(&wa, &mut b, &wb);
        let (mtu, offered) = (if v6 { 1280 } else { 700 }, wa.lock().unwrap().offered.len());
        budget(&mut a, cid, mtu, physical);
        wa.lock().unwrap().block_after = None;
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert!(rd(&mut b, server, BYTES) == data && b.execute(server, Op::Read(1)).err() == Some(EAGAIN) && a.endpoint.acknowledged(cid) == Ok(7000));
        let w = wa.lock().unwrap();
        assert!(w.offered.len() > offered && w.offered[offered..].iter().all(|p| ip_size(p) <= mtu as usize) && prefix[0] == first);
        if shared {
            assert!(w.shared_offered.iter().any(|(_, pl)| *pl > 0));
            for (&(h, pl), f) in w.shared_offered.iter().zip(&w.offered) { assert_eq!((h + pl, h + pl - 14), (f.len(), ip_size(f))); }
        }
    }

    // Successive decreases with refused retries, then physical increase restores learned cap.
    for (v6, gso, shared) in [(false, false, false), (true, true, false), (false, true, true)] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(v6, gso, shared);
        let (cid, data): (_, Vec<_>) = (connection(&a, client), (0..7000).map(|n| (n % 251) as u8).collect());
        let _reg = write_stream(&mut a, client, &data, shared);
        let port = a.endpoint.tuple(cid).unwrap().local.port();
        wa.lock().unwrap().block_after = Some((port, 1)); a.service_egress().unwrap();
        assert!(wa.lock().unwrap().sent.len() == 1 && a.endpoint.is_output_reserved(cid));
        { let mut w = wa.lock().unwrap(); w.block_after = None; w.block_port = Some(port); }
        let (before, progress) = (tinfo(&a, cid), a.endpoint.send_progress(cid).unwrap());
        let (m1, m2, l3) = if v6 { (1420, 1350, 1280) } else { (1300, 1100, 1000) };
        for (limit, phys, reject) in [(m1, false, false), (m2, false, true), (l3, true, false)] {
            wa.lock().unwrap().reject = reject;
            let mark = wa.lock().unwrap().offered.len();
            budget(&mut a, cid, limit, phys); tick(&mut a); a.service_egress().unwrap();
            assert_eq!(a.endpoint.managed_path(cid).unwrap().ordinary_ip_budget, limit);
            { let w = wa.lock().unwrap(); assert!(w.sent.len() == 1 && w.offered.len() > mark && w.offered[mark..].iter().all(|p| ip_size(p) <= limit as usize)); }
            let info = tinfo(&a, cid);
            assert!((info.unacked, info.lost, info.retransmitted, info.ssthresh, info.recovery) == (before.unacked, before.lost, before.retransmitted, before.ssthresh, false) && a.endpoint.send_progress(cid) == Ok(progress));
        }
        budget(&mut a, cid, 1500, true);
        assert_eq!(a.endpoint.managed_path(cid).unwrap().ordinary_ip_budget, m2);
        let mark = { let mut w = wa.lock().unwrap(); w.reject = false; w.block_port = None; w.offered.len() };
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert!(rd(&mut b, server, BYTES) == data && b.execute(server, Op::Read(1)).err() == Some(EAGAIN) && wa.lock().unwrap().offered[mark..].iter().all(|p| ip_size(p) <= m2 as usize));
        let after = tinfo(&a, cid);
        assert_eq!((after.lost, after.retransmitted, after.recovery), (0, 0, false));
    }

    // Native transaction submits accepted segments with zero ledger evidence; unknown outcome quarantines.
    for (v6, gso, shared) in [(false, false, false), (true, true, false), (true, true, true)] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(v6, gso, shared);
        let (cid, data): (_, Vec<_>) = (connection(&a, client), (0..7000).map(|n| (n % 251) as u8).collect());
        let _reg = write_stream(&mut a, client, &data, shared);
        wa.lock().unwrap().block = true;
        for _ in 0..3 { a.service_egress().unwrap(); tick(&mut a); }
        let blocked = wa.lock().unwrap().offered.last().unwrap().clone();
        assert!(wa.lock().unwrap().sent.is_empty() && correlate(&a, &blocked).matches == 0);
        { let mut w = wa.lock().unwrap(); w.block = false; w.block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1)); }
        a.service_egress().unwrap();
        assert!(a.endpoint.is_output_reserved(cid) && wa.lock().unwrap().sent[0] == blocked);
        let suffix = wa.lock().unwrap().offered.last().unwrap().clone();
        assert!(suffix != blocked && correlate(&a, &suffix).matches == 0);
        wa.lock().unwrap().block_after = None; tick(&mut a); a.service_egress().unwrap();
        let sent: Vec<_> = wa.lock().unwrap().sent.iter().cloned().collect();
        assert!(sent.len() >= 3 && sent.iter().all(|f| correlate(&a, f).matches == 0));
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert_eq!(rd(&mut b, server, BYTES), data);
    }
    let (mut a, _, client, _, wa, _) = pair_output(false, false, false);
    let cid = connection(&a, client);
    wr(&mut a, client, vec![1; 100]); wa.lock().unwrap().output_error = Some(io::ErrorKind::Interrupted);
    assert_eq!(a.service_egress(), Err(EIO));
    let off = wa.lock().unwrap().offered.clone();
    assert!(off.len() == 1 && wa.lock().unwrap().sent.is_empty() && a.endpoint.is_output_reserved(cid) && correlate(&a, &off[0]).matches == 0);
}

#[test]
fn managed_scheduled_path_change_refuses_rto_probe_reset_and_tfo() {
    // Held RTO retransmission refused on plateau replacement without phantom RTO work.
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let cid = connection(&a, client);
    wr(&mut a, client, vec![9; 300]); a.service_egress().unwrap();
    let (orig, dl) = (wa.lock().unwrap().sent.pop_front().unwrap(), a.endpoint.next_deadline().unwrap());
    a.test_now = Some(dl); a.endpoint.on_timeout(dl, BUDGET).unwrap();
    wa.lock().unwrap().block = true; a.service_egress().unwrap();
    let (att, held, st, tmr, ctx) = (a.egress.as_ref().unwrap().attempt(cid), wa.lock().unwrap().offered.last().unwrap().clone(), tinfo(&a, cid), a.endpoint.next_deadline(), a.egress.as_ref().unwrap().context(cid).unwrap());
    host_mut(&mut a).set_ipv4_plateaus(path::Ipv4Plateaus::RFC1191).unwrap();
    let mut repl = None;
    for _ in 0..3 {
        tick(&mut a); a.service_egress().unwrap();
        let cur = a.egress.as_ref().unwrap().attempt(cid);
        assert!(cur != att && *repl.get_or_insert(cur) == cur && ip_size(wa.lock().unwrap().offered.last().unwrap()) == ip_size(&held));
        let mut live = tinfo(&a, cid);
        (live.last_data_recv_ms, live.busy_time_us) = (st.last_data_recv_ms, st.busy_time_us);
        assert_eq!((live, a.endpoint.next_deadline()), (st, tmr));
    }
    assert_ne!(a.egress.as_ref().unwrap().context(cid).unwrap().stamp(), ctx.stamp());
    wa.lock().unwrap().block = false; complete(&mut a, &mut b, &wa, &wb, cid, 300);
    assert_eq!((rd(&mut b, server, 400), ip_size(&orig)), (vec![9; 300], ip_size(&held)));

    // Held upward probe refused by any path change (harmless link increase, unchanged equal report, lower report).
    for (v6, stale, unchanged) in [(false, false, false), (true, true, true), (false, true, false)] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(v6, false, false);
        let (cid, mtu) = (connection(&a, client), if v6 { 1350 } else { 1100 });
        budget(&mut a, cid, mtu, false); a.service_egress().unwrap();
        let hold = binding(&a, cid).snapshot.retry_not_before();
        (a.test_now, b.test_now) = (Some(hold), Some(hold));
        wr(&mut a, client, vec![6; 4000]); complete(&mut a, &mut b, &wa, &wb, cid, 4000);
        assert_eq!(rd(&mut b, server, BYTES), vec![6; 4000]);
        wa.lock().unwrap().offered.clear();
        wr(&mut a, client, vec![7; 20000]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
        let att = a.egress.as_ref().unwrap().attempt(cid);
        let (intent, sel) = (a.endpoint.transmit_discovery_intent(att).expect("upward probe"), wa.lock().unwrap().offered.last().unwrap().clone());
        assert!(intent.ip_packet_len() as usize == ip_size(&sel) && ip_size(&sel) > mtu as usize);
        let limit = if unchanged {
            let prior = binding(&a, cid).snapshot;
            budget(&mut a, cid, mtu, false);
            let cur = host(&a).paths().path_snapshot(prior.path()).unwrap();
            assert!(cur.learned_mtu() == Some(mtu) && cur.negative_revision() == prior.negative_revision() && cur.retry_not_before() > prior.retry_not_before());
            mtu
        } else if stale {
            let lim = if v6 { 1280 } else { 1050 };
            budget(&mut a, cid, lim, false);
            lim
        } else {
            let (prior, dl) = (a.egress.as_ref().unwrap().context(cid).unwrap(), a.endpoint.next_deadline());
            host_mut(&mut a).set_link_mtu(prior.link, 1600).unwrap();
            tick(&mut a); a.service_egress().unwrap();
            let repl = a.egress.as_ref().unwrap().attempt(cid);
            assert!(repl != att && a.endpoint.transmit_discovery_intent(att).is_none() && a.endpoint.transmit_discovery_intent(repl).is_none() && a.endpoint.next_deadline() == dl);
            let cur = binding(&a, cid).snapshot;
            assert!(cur.learned_mtu() == Some(mtu) && cur.retry_not_before() == hold && ip_size(wa.lock().unwrap().offered.last().unwrap()) <= mtu as usize);
            mtu
        };
        let offers = wa.lock().unwrap().offered.len();
        wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap();
        assert!(a.endpoint.transmit_discovery_intent(att).is_none() && wa.lock().unwrap().sent.front() != Some(&sel));
        if stale { assert!(wa.lock().unwrap().offered[offers..].iter().all(|p| ip_size(p) <= limit as usize)); }
        transfer(&wa, &mut b, &wb); b.service_egress().unwrap(); transfer(&wb, &mut a, &wa);
        complete(&mut a, &mut b, &wa, &wb, cid, 24000);
        assert_eq!(rd(&mut b, server, BYTES), vec![7; 20000]);
        let (ord, learned) = (a.endpoint.managed_path(cid).unwrap().ordinary_ip_budget, binding(&a, cid).snapshot.learned_mtu());
        if stale { assert!(ord <= limit && learned == Some(limit)); } else { let l = learned.unwrap(); assert!(l > limit && ord > limit && ord <= l); }
    }

    // Held reset across a path change ends its lease (stateless dropped, released reselected).
    for released in [false, true] {
        let ((mut a, wa), (mut b, wb)) = (native(false, 2, 2), native(false, 3, 2));
        let c = new(&mut a, SOCK_NONBLOCK);
        if released { listener(&mut b); }
        assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
        let cid = connection(&a, c);
        let (sender, wire) = if released {
            exchange(&mut a, &mut b, &wa, &wb);
            a.endpoint.abort(cid).unwrap(); a.endpoint.release(cid).unwrap(); a.remove_socket(c);
            (&mut a, &wa)
        } else { flush(&mut a, &mut b, &wa); (&mut b, &wb) };
        wire.lock().unwrap().block = true; sender.service_egress().unwrap();
        assert!(wire.lock().unwrap().sent.is_empty() && (host(sender).binding_count(), host(sender).lease_count()) == (usize::from(released), usize::from(!released)));
        let held = wire.lock().unwrap().offered.last().unwrap().clone();
        let ip = crate::ip::parse(ntcp_ethernet::parse_ethernet(&held).unwrap().payload).unwrap();
        assert_ne!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().header.flags & ntcp::wire::RST, 0);
        let link = sender.ports[0].ingress.unwrap().link();
        host_mut(sender).set_link_mtu(link, 1400).unwrap();
        wire.lock().unwrap().block = false; tick(sender); sender.service_egress().unwrap();
        if released {
            { let w = wire.lock().unwrap(); assert_eq!((w.sent.len(), ip_size(w.sent.front().unwrap())), (1, ip_size(&held))); }
            assert!(!sender.endpoint.connection_exists(cid));
            sender.collect_paths().unwrap();
        } else { assert!(wire.lock().unwrap().sent.is_empty()); }
        assert_eq!((host(sender).lease_count(), host(sender).binding_count(), host(sender).paths().usage().clients), (0, 0, 0));
    }

    // Indivisible held TFO SYN fails only its owner on trusted decrease (68) and admin value (200, with/without disable).
    for (limit, admin_disable) in [(68, None), (200, Some(false)), (200, Some(true))] {
        let ((mut a, wa), (mut b, wb)) = (native_output(false, 2, 3, 1500, false, false), native_output(false, 3, 3, 1500, false, false));
        let l = listener(&mut b);
        b.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap();
        let (c, remote, data) = (new(&mut a, SOCK_NONBLOCK), SocketAddr::new(b.local, 8080), [7u8; 300]);
        a.execute(c, Op::SetFastOpenClientPolicy(Some((remote, FastOpenClientPolicy::ApplicationProtected)))).unwrap();
        a.execute(c, Op::SendTo(vec![(data.as_ptr() as usize, data.len())], MSG_FASTOPEN, Some(remote), None)).unwrap();
        let cid = connection(&a, c);
        wa.lock().unwrap().block = true; a.service_egress().unwrap();
        assert!(a.endpoint.is_output_reserved(cid) && ip_size(wa.lock().unwrap().offered.last().unwrap()) > limit as usize);
        if let Some(disable) = admin_disable { route_policy(&mut a, cid, AdminPolicy { discovery_disabled: disable, estimate: Some(limit) }); }
        else { budget(&mut a, cid, limit, false); }
        let offers = wa.lock().unwrap().offered.len();
        wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap();
        assert!(wa.lock().unwrap().offered.len() == offers && wa.lock().unwrap().sent.is_empty() && a.endpoint.state(cid) == Ok(ntcp::State::Closed) && !a.endpoint.is_output_reserved(cid));
        let sib = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(sib, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b, &wa, &wb);
        assert_eq!(a.endpoint.state(connection(&a, sib)), Ok(ntcp::State::Established));
        let after = wa.lock().unwrap().offered[offers..].to_vec();
        assert!(!after.is_empty() && after.iter().all(|f| ip_size(f) <= limit as usize));
        if let Some(disable) = admin_disable { assert!(after.iter().all(|f| (ntcp_ethernet::parse_ethernet(f).unwrap().payload[6] & 0x40 == 0) == disable)); }
    }
}

#[test]
fn managed_scheduled_route_source_sibling_isolation_and_reserved_ptb() {
    // Route removal/isolation, sibling isolation, no phantom repair on innocent same-path sibling.
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let (cid, old) = (connection(&a, client), binding(&a, connection(&a, client)));
    let route = host(&a).paths().route(old.snapshot.key().route()).unwrap();
    let (second, recv) = add_sibling(&mut a, &mut b, &wa, &wb, Some(48));
    let sib = connection(&a, second);
    wa.lock().unwrap().block_port = Some(a.endpoint.tuple(cid).unwrap().local.port());
    wr(&mut a, client, vec![4; 500]); a.service_egress().unwrap();
    let mut iso = route;
    iso.dscp = Some(path::Dscp::new(12).unwrap());
    let iso_id = host_mut(&mut a).replace_route(old.snapshot.key().route(), iso).unwrap();
    wr(&mut a, second, b"unrelated"); tick(&mut a); a.service_egress().unwrap();
    assert_eq!((a.egress.as_ref().unwrap().blocked(cid), wa.lock().unwrap().sent.len()), (Some(ntcp_host::Error::Path(path::Error::NoRoute)), 1));
    let healthy = tinfo(&a, sib);
    transfer(&wa, &mut b, &wb); b.service_egress().unwrap(); transfer(&wb, &mut a, &wa);
    assert_eq!(rd(&mut b, recv, 99), b"unrelated");
    host_mut(&mut a).replace_route(iso_id, route).unwrap();
    a.host.as_mut().unwrap().refresh(&mut a.endpoint, cid).unwrap();
    wa.lock().unwrap().block_port = None;
    budget(&mut a, cid, 700, false);
    let offered = wa.lock().unwrap().offered.len();
    complete(&mut a, &mut b, &wa, &wb, cid, 500);
    assert_eq!(rd(&mut b, server, 600), vec![4; 500]);
    let sib_port = a.endpoint.tuple(sib).unwrap().local.port().to_be_bytes();
    assert!(wa.lock().unwrap().offered[offered..].iter().all(|p| frame_port(p) != Some(sib_port)));
    let live = tinfo(&a, sib);
    assert_eq!((live.rto_backoff, live.lost, live.retransmitted), (healthy.rto_backoff, 0, 0));

    // Same-path sibling gets no phantom repair when shared budget decreases.
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let (second, recv) = add_sibling(&mut a, &mut b, &wa, &wb, None);
    let (cid, sib) = (connection(&a, client), connection(&a, second));
    assert_eq!(binding(&a, cid).snapshot.path(), binding(&a, sib).snapshot.path());
    wr(&mut a, second, vec![8; 300]); a.service_egress().unwrap();
    let (sib_frame, before) = (wa.lock().unwrap().sent.pop_front().unwrap(), tinfo(&a, sib));
    assert_eq!(before.unacked, 1);
    wa.lock().unwrap().block_port = Some(a.endpoint.tuple(cid).unwrap().local.port());
    wr(&mut a, client, vec![5; 2000]); a.service_egress().unwrap();
    budget(&mut a, cid, 700, false);
    let offers = wa.lock().unwrap().offered.len();
    tick(&mut a); a.service_egress().unwrap();
    let sib_port = a.endpoint.tuple(sib).unwrap().local.port().to_be_bytes();
    assert!(wa.lock().unwrap().offered[offers..].iter().all(|p| frame_port(p) != Some(sib_port)));
    let after = tinfo(&a, sib);
    assert_eq!((after.unacked, after.lost, after.retransmitted, after.rto_backoff, after.rto_us, after.advertised_mss),
        (before.unacked, before.lost, before.retransmitted, before.rto_backoff, before.rto_us, before.advertised_mss));
    assert!(after.mss <= 660 && a.endpoint.managed_path(sib).unwrap().binding.snapshot.learned_mtu() == Some(700) && !host(&a).paths().is_dirty(binding(&a, sib).client).unwrap());
    wb.lock().unwrap().push_rx(sib_frame); rx_batch(&mut b);
    assert_eq!(rd(&mut b, recv, 400), vec![8; 300]);
    b.service_egress().unwrap(); transfer(&wb, &mut a, &wa);
    assert_eq!(a.endpoint.acknowledged(sib), Ok(300));
    wa.lock().unwrap().block_port = None;
    complete(&mut a, &mut b, &wa, &wb, cid, 2000);
    assert_eq!(rd(&mut b, server, 3000), vec![5; 2000]);

    // Unattached link generation & OnLink next-hop never use global MAC; route/source removal parks then recovers.
    for case in 0..4 {
        let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
        let cid = connection(&a, client);
        wr(&mut a, client, vec![4; 300]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
        let old = binding(&a, cid);
        let link = old.snapshot.key().link();
        let mut route = host(&a).paths().route(old.snapshot.key().route()).unwrap();
        let repl_route = match case {
            0 => {
                let (ing, caps, local) = (a.ports[0].ingress.unwrap(), host(&a).receive_capabilities(a.ports[0].ingress.unwrap()).unwrap(), a.local);
                let h = host_mut(&mut a);
                h.remove_link(ing).unwrap();
                let rep = h.register_link(path::InterfaceKey(2), 1500, caps, ntcp_host::Forwarding::Forwarder(path::ForwarderId(1))).unwrap();
                h.register_source(path::ScopedAddress::new(local, None).unwrap(), rep.link()).unwrap();
                route.link = rep.link();
                Some(h.add_route(route).unwrap())
            }
            1 => { route.next_hop = path::NextHop::OnLink; Some(host_mut(&mut a).replace_route(old.snapshot.key().route(), route).unwrap()) }
            2 => { host_mut(&mut a).remove_route(old.snapshot.key().route()).unwrap(); None }
            _ => { host_mut(&mut a).remove_source_owner(old.snapshot.key().source(), link).unwrap(); None }
        };
        let offers = wa.lock().unwrap().offered.len();
        wa.lock().unwrap().block = false;
        for _ in 0..2 { tick(&mut a); a.service_egress().unwrap(); }
        assert!(wa.lock().unwrap().offered.len() == offers && a.endpoint.state(cid) == Ok(ntcp::State::Established));
        if case < 2 { assert_eq!(a.egress.as_ref().unwrap().blocked(cid), Some(ntcp_host::Error::Unsupported)); }
        else { assert!(a.egress.as_ref().unwrap().blocked(cid).is_some() && host(&a).paths().is_dirty(old.client).unwrap()); }
        match case {
            0 => continue,
            1 => { route.next_hop = path::NextHop::Forwarder(path::ForwarderId(1)); host_mut(&mut a).replace_route(repl_route.unwrap(), route).unwrap(); }
            2 => { host_mut(&mut a).add_route(route).unwrap(); }
            _ => { a.host.as_mut().unwrap().register_source(path::ScopedAddress::new(a.local, None).unwrap(), link).unwrap(); }
        }
        complete(&mut a, &mut b, &wa, &wb, cid, 300);
        assert!(rd(&mut b, server, 400) == vec![4; 300] && a.egress.as_ref().unwrap().blocked(cid).is_none());
    }

    // Ingress checks local source authority & retains reserved feedback; reserved owner PTB retained & replayed.
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let (cid, bcid) = (connection(&a, client), connection(&b, server));
    wr(&mut a, client, vec![1; 800]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
    wr(&mut b, server, vec![2; 100]); b.service_egress().unwrap();
    assert!(transfer(&wb, &mut a, &wa).len() == 1 && a.egress.as_ref().unwrap().retained_rx(cid) && tinfo(&a, cid).receive_used == 0);
    let ba = binding(&a, cid);
    host_mut(&mut a).remove_source_owner(ba.snapshot.key().source(), ba.snapshot.key().link()).unwrap();
    a.host.as_mut().unwrap().register_source(path::ScopedAddress::new(a.local, None).unwrap(), ba.snapshot.key().link()).unwrap();
    wa.lock().unwrap().block = false;
    tick(&mut a); a.service_egress().unwrap(); rx_batch(&mut a);
    assert!(!a.egress.as_ref().unwrap().retained_rx(cid) && rd(&mut a, client, 200) == vec![2; 100]);
    let bb = binding(&b, bcid);
    host_mut(&mut b).remove_source_owner(bb.snapshot.key().source(), bb.snapshot.key().link()).unwrap();
    let frames = transfer(&wa, &mut b, &wb);
    assert!(!frames.is_empty() && tinfo(&b, bcid).receive_used == 0);
    b.host.as_mut().unwrap().register_source(path::ScopedAddress::new(b.local, None).unwrap(), bb.snapshot.key().link()).unwrap();
    for f in frames { wb.lock().unwrap().push_rx(f); }
    rx_batch(&mut b);
    assert_eq!(rd(&mut b, server, 900), vec![1; 800]);
    b.service_egress().unwrap(); transfer(&wb, &mut a, &wa);
    assert_eq!(a.endpoint.acknowledged(cid), Ok(800));

    // Reserved owner PTB retained by host dispatch, forged PTB discarded, replayed after reservation clears.
    for v6 in [false, true] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(v6, true, false);
        let cid = connection(&a, client);
        let data: Vec<_> = (0..7000).map(|n| (n % 241) as u8).collect();
        wr(&mut a, client, data.clone());
        wa.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1));
        a.service_egress().unwrap();
        let (first, mtu, p) = (wa.lock().unwrap().sent[0].clone(), if v6 { 1280 } else { 1000 }, binding(&a, cid).snapshot.path());
        let mut forged = first.clone();
        forged[14 + crate::ip::header_len(a.local) + 4] ^= 0x80;
        wa.lock().unwrap().push_rx(router_ptb(&forged, mtu)); rx_batch(&mut a);
        assert!(!a.egress.as_ref().unwrap().retained_rx(cid));
        wa.lock().unwrap().push_rx(router_ptb(&first, mtu)); rx_batch(&mut a);
        assert!(a.egress.as_ref().unwrap().retained_rx(cid) && binding(&a, cid).snapshot.path() == p && binding(&a, cid).snapshot.ip_packet_budget().unwrap() > mtu);
        wa.lock().unwrap().block_after = None;
        tick(&mut a); a.service_egress().unwrap();
        assert!(!a.endpoint.is_output_reserved(cid));
        let held: Vec<_> = wa.lock().unwrap().sent.drain(..).collect();
        assert!(held.iter().any(|f| ip_size(f) > mtu as usize));
        input_frames(&mut b, &held);
        let offered = wa.lock().unwrap().offered.len();
        rx_batch(&mut a);
        assert!(!a.egress.as_ref().unwrap().retained_rx(cid));
        a.host.as_mut().unwrap().refresh(&mut a.endpoint, cid).unwrap();
        assert_eq!(binding(&a, cid).snapshot.ip_packet_budget(), Ok(mtu));
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert_eq!(rd(&mut b, server, BYTES), data);
        let w = wa.lock().unwrap();
        assert!(w.offered.len() > offered && w.offered[offered..].iter().all(|f| ip_size(f) <= mtu as usize));
    }
}

fn admitted_ipv4_options() -> Vec<u8> {
    let mut raw = vec![30, 2, 158, 3, 0, 7, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0, 68, 20, 5, 1];
    raw.extend_from_slice(&[0; 16]);
    raw
}
fn frame_with_ipv4_options(frame: &[u8], options: &[u8]) -> Vec<u8> {
    let payload = ntcp_ethernet::parse_ethernet(frame).unwrap().payload;
    let total = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    let ip = with_ipv4_options(&payload[..total], options);
    let mut out = eth_frame([2; 6], [4; 6], ntcp_ethernet::ETHERTYPE_IPV4, &ip);
    out.resize(out.len().max(60), 0);
    out
}
fn data_frame(o: &mut Owner, wire: &Wire, srv: u64, data: &[u8]) -> Vec<u8> {
    o.execute(srv, Op::Write(data.to_vec())).unwrap();
    tick(o); o.service_egress().unwrap();
    wire.lock().unwrap().sent.drain(..).find(|f| f.windows(data.len()).any(|w| w == data)).unwrap()
}
fn recorded_once(time: u32) -> ntcp::Ipv4Options {
    let (local, raw) = (Ipv4Addr::new(10, 73, 0, 2), admitted_ipv4_options());
    let rec = ntcp::Ipv4Options::parse(&raw, false).unwrap().record(local, time).unwrap();
    let out = rec.as_bytes();
    assert_eq!((&out[..5], &out[5..16], &out[16..20], &out[20..24], &out[24..28], &out[28..]),
        (&raw[..5], &[7, 11, 8, 10, 73, 0, 2, 0, 0, 0, 0][..], &[68, 20, 13, 1][..], &local.octets()[..], &time.to_be_bytes()[..], &[0; 8][..]));
    rec
}
fn arrival_time(opts: Option<ntcp::Ipv4Options>, arrival: u64, before: Option<i128>, after: Option<i128>) -> u32 {
    let t = u32::from_be_bytes(opts.unwrap().as_bytes()[24..28].try_into().unwrap());
    if !super::standard_time(t, before, after) { assert_eq!(t, 0x8000_0000 | (arrival / 1000) as u32); }
    t
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn managed_native_scalar_input_records_once_with_one_utc_source_sample() {
    let (mut a, mut b, client, server, _, wb) = pair_output(false, false, false);
    let cid = connection(&a, client);
    let frame = frame_with_ipv4_options(&data_frame(&mut b, &wb, server, b"scalar options"), &admitted_ipv4_options());
    tick(&mut a);
    assert_eq!(a.ipv4_clock.acquisitions, 0);
    let (arrival, before) = (a.now(), super::utc_read());
    input_frames(&mut a, &[frame]);
    let after = super::utc_read();
    assert_eq!(a.ipv4_clock.acquisitions, 1);
    let rec = a.endpoint.received_ipv4_options(cid).unwrap();
    let time = arrival_time(rec, arrival, before, after);
    assert_eq!((rec, a.execute(client, Op::Read(BYTES)).unwrap().bytes), (Some(recorded_once(time)), b"scalar options".to_vec()));
}

//= https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.8
//= type=test
//# A timestamp value MUST follow the rules given in Section 3.2.2.8 for
//# the ICMP Timestamp message.
#[test]
fn native_origin_timestamp_samples_only_for_a_written_slot() {
    use ntcp::{OutgoingIpv4Options, TimestampRequest};
    let (src, other, dst, now) = (Ipv4Addr::new(10, 73, 0, 2), Ipv4Addr::new(10, 73, 0, 9), Ipv4Addr::new(10, 73, 0, 1), 5_000_000);
    let mut clock = backend::Ipv4Clock::default();
    for (timestamp, writes) in [
        (None, false),
        (Some(TimestampRequest::Times(1)), true),
        (Some(TimestampRequest::AddressTimes(2)), true),
        (Some(TimestampRequest::Prespecified { addresses: [src, other, src, other], len: 2 }), true),
        (Some(TimestampRequest::Prespecified { addresses: [other, src, other, src], len: 2 }), false),
    ] {
        let opts = OutgoingIpv4Options { record_route_slots: Some(2), timestamp, ..Default::default() };
        let (sampled, mut out, before) = (clock.acquisitions, [0; 40], super::utc_read());
        let (_, len) = opts.encode_with(src, dst, &mut backend::Recording { clock: &mut clock, now }, &mut out).unwrap();
        let after = super::utc_read();
        assert_eq!((clock.acquisitions - sampled, &out[..7]), (usize::from(writes), &[7, 11, 8, 10, 73, 0, 2][..]));
        let Some(req) = timestamp else { assert_eq!(len, 12); continue; };
        let ts_slice = &out[11..len];
        let time = u32::from_be_bytes(match req { TimestampRequest::Times(_) => &ts_slice[4..8], _ => &ts_slice[8..12] }.try_into().unwrap());
        if !writes { assert_eq!((ts_slice[2], time), (5, 0)); }
        else if !super::standard_time(time, before, after) { assert_eq!(time, 0x8000_0000 | 5_000); }
    }
}

#[test]
fn managed_native_options_replay_msgsize_dont_and_df_policy() {
    // Source-routed segments refused (scalar + scheduled); plain segment accepted.
    for scheduled in [false, true] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
        let cid = connection(&a, client);
        let frame = data_frame(&mut b, &wb, server, b"routed");
        let mut opts = vec![131, 7, 8, 10, 73, 0, 9, 7, 11, 4];
        opts.resize(20, 0);
        let routed = frame_with_ipv4_options(&frame, &opts);
        let before = a.endpoint.received_ipv4_options(cid).unwrap();
        tick(&mut a);
        if scheduled { wa.lock().unwrap().push_rx(routed); a.receive_batch(&mut [0; 65549]).unwrap(); }
        else { input_frames(&mut a, &[routed]); }
        assert_eq!((a.endpoint.received_ipv4_options(cid).unwrap(), a.execute(client, Op::Read(BYTES)).unwrap_err()), (before, EAGAIN));
        input_frames(&mut a, &[frame]);
        assert_eq!(a.execute(client, Op::Read(BYTES)).unwrap().bytes, b"routed");
    }

    // Retained segment keeps arrival option recording through replay; stale tuple drops it.
    for stale in [false, true] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(false, true, false);
        let (cid, tuple) = (connection(&a, client), a.endpoint.tuple(connection(&a, client)).unwrap());
        a.execute(client, Op::Write(vec![5; 7000])).unwrap();
        wa.lock().unwrap().block_after = Some((tuple.local.port(), 1));
        a.service_egress().unwrap();
        let before = a.endpoint.received_ipv4_options(cid).unwrap();
        let frame = frame_with_ipv4_options(&data_frame(&mut b, &wb, server, b"retained options"), &admitted_ipv4_options());
        let (arrival, utc0) = (a.now(), super::utc_read());
        wa.lock().unwrap().push_rx(frame);
        a.receive_batch(&mut [0; 65549]).unwrap();
        let utc1 = super::utc_read();
        assert!(a.egress.as_ref().unwrap().retained_rx(cid) && a.ipv4_clock.acquisitions == 1);
        for _ in 0..3 {
            tick(&mut a); a.receive_batch(&mut [0; 65549]).unwrap();
            assert!(a.egress.as_ref().unwrap().retained_rx(cid) && a.endpoint.received_ipv4_options(cid).unwrap() == before);
        }
        wa.lock().unwrap().block_after = None;
        tick(&mut a); a.service_egress().unwrap();
        assert!(!a.endpoint.is_output_reserved(cid));
        let repl = stale.then(|| {
            let sent = wa.lock().unwrap().sent[0].clone();
            let ip = crate::ip::parse(ntcp_ethernet::parse_ethernet(&sent).unwrap().payload).unwrap();
            let seq = ntcp::wire::parse(ip.ip, ip.payload).unwrap().header.sequence;
            assert!(a.endpoint.network_error(a.now(), tuple, seq, ntcp::NetworkError::HardUnreachable).unwrap());
            a.endpoint.release(cid).unwrap(); a.remove_socket(client);
            let r = new(&mut a, SOCK_NONBLOCK);
            a.execute(r, Op::Bind(tuple.local)).unwrap();
            assert_eq!(a.execute(r, Op::Connect(tuple.remote)).unwrap_err(), EINPROGRESS);
            let id = connection(&a, r);
            assert!(id != cid && a.endpoint.connection_id(tuple) == Some(id));
            id
        });
        tick(&mut a); a.receive_batch(&mut [0; 65549]).unwrap();
        assert!(!a.egress.as_ref().unwrap().retained_rx(cid));
        if let Some(id) = repl {
            assert_eq!((a.endpoint.state(id).unwrap(), a.endpoint.received_ipv4_options(id).unwrap()), (ntcp::State::SynSent, None));
        } else {
            let rec = a.endpoint.received_ipv4_options(cid).unwrap();
            let time = arrival_time(rec, arrival, utc0, utc1);
            assert_eq!((rec, a.ipv4_clock.acquisitions, a.execute(client, Op::Read(BYTES)).unwrap().bytes), (Some(recorded_once(time)), 1, b"retained options".to_vec()));
        }
    }

    // Timestamp fallback + EMSGSIZE rejection reuses attempt ticket.
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let (cid, data): (_, Vec<_>) = (connection(&a, client), (0..4000).map(|n| (n % 239) as u8).collect());
    flags(&mut a, client, ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK | ts::TX_SCHED);
    wr(&mut a, client, data.clone());
    { let mut w = wa.lock().unwrap(); w.enforce_mtu = true; w.mtu = Some(1000); }
    a.service_egress().unwrap();
    let rej = wa.lock().unwrap().offered.clone();
    assert!(rej.len() == 1 && wa.lock().unwrap().sent.is_empty() && wa.lock().unwrap().tx_ts_requests.is_empty() && correlate(&a, &rej[0]).matches == 0 && a.endpoint.is_output_reserved(cid));
    budget(&mut a, cid, 1000, true); tick(&mut a); a.service_egress().unwrap();
    let sent: Vec<_> = wa.lock().unwrap().sent.iter().cloned().collect();
    assert!(!sent.is_empty() && wa.lock().unwrap().tx_ts_requests.is_empty() && sent.iter().all(|f| ip_size(f) <= 1000 && correlate(&a, f).matches == 0));
    complete(&mut a, &mut b, &wa, &wb, cid, data.len());
    assert_eq!(rd(&mut b, server, BYTES), data);

    // IP_PMTUDISC_DONT leases distinct IDs, keeps DF on probes, holds at MDL ceiling.
    let fields = |f: &[u8]| { let ip = &ntcp_ethernet::parse_ethernet(f).unwrap().payload[..20]; (ip[6] & 0x40 != 0, u16::from_be_bytes([ip[4], ip[5]])) };
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let (cid, src, dst) = (connection(&a, client), a.local, b.local);
    a.execute(client, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT)).unwrap();
    wr(&mut a, client, vec![1; 100]); complete(&mut a, &mut b, &wa, &wb, cid, 100);
    assert_eq!(rd(&mut b, server, 400), vec![1; 100]);
    budget(&mut a, cid, 1100, false); a.service_egress().unwrap();
    let resume = binding(&a, cid).snapshot.retry_not_before().max(a.now());
    (a.test_now, b.test_now) = (Some(resume), Some(resume));
    wr(&mut a, client, vec![6; 4000]); complete(&mut a, &mut b, &wa, &wb, cid, 4100);
    rd(&mut b, server, BYTES);
    wr(&mut a, client, vec![7; 20000]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
    a.endpoint.transmit_discovery_intent(a.egress.as_ref().unwrap().attempt(cid)).expect("upward probe");
    let probe = wa.lock().unwrap().offered.last().unwrap().clone();
    assert!(ip_size(&probe) > 1100 && fields(&probe) == (true, 0));
    wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap();
    assert_eq!(wa.lock().unwrap().sent.front(), Some(&probe));
    transfer(&wa, &mut b, &wb); b.service_egress().unwrap(); transfer(&wb, &mut a, &wa);
    complete(&mut a, &mut b, &wa, &wb, cid, 24100);
    assert_eq!(rd(&mut b, server, BYTES), vec![7; 20000]);
    let (mut ids, mut ordinary) = (std::collections::HashSet::new(), 0);
    for f in &wa.lock().unwrap().offered {
        let (df, id) = fields(f);
        if df { assert!(id == 0 && ip_size(f) > 1100); } else { assert!(id != 0 && ids.insert(id)); ordinary += 1; }
    }
    assert!(ordinary > 3);
    let retry_at = loop {
        let now = a.now();
        match host_mut(&mut a).lease_identification(now, src, dst, 6) {
            Ok(_) => {}
            Err(ntcp_host::IdentifierBackpressure::Exhausted { retry_at }) => break retry_at,
            Err(e) => panic!("{e:?}"),
        }
    };
    wa.lock().unwrap().offered.clear();
    wr(&mut a, client, vec![8; 100]); tick(&mut a); a.service_egress().unwrap();
    assert!(wa.lock().unwrap().offered.is_empty() && a.egress.as_ref().unwrap().blocked(cid) == Some(ntcp_host::Error::Capacity));
    (a.test_now, b.test_now) = (Some(retry_at), Some(retry_at));
    complete(&mut a, &mut b, &wa, &wb, cid, 24200);
    let (df, id) = fields(&wa.lock().unwrap().offered[0]);
    assert!(rd(&mut b, server, 400) == vec![8; 100] && !df && id != 0);

    // Route disable clears DF regardless of IP_PMTUDISC_DO; held DF-clear packet follows re-enable unless DONT.
    let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
    let cid = connection(&a, client);
    route_policy(&mut a, cid, AdminPolicy { discovery_disabled: true, estimate: None });
    wr(&mut a, client, vec![1; 3000]); complete(&mut a, &mut b, &wa, &wb, cid, 3000);
    a.execute(client, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)).unwrap();
    wr(&mut a, client, vec![2; 3000]); complete(&mut a, &mut b, &wa, &wb, cid, 6000);
    let mut recvd = Vec::new();
    while recvd.len() < 6000 { recvd.extend(rd(&mut b, server, BYTES)); }
    assert_eq!((&recvd[..3000], &recvd[3000..]), (&[1; 3000][..], &[2; 3000][..]));
    let (mut ids, off) = (std::collections::HashSet::new(), wa.lock().unwrap().offered.clone());
    assert!(off.len() > 10);
    for f in &off {
        let ip = ntcp_ethernet::parse_ethernet(f).unwrap().payload;
        let (hlen, id) = (usize::from(ip[0] & 0x0f) * 4, u16::from_be_bytes([ip[4], ip[5]]));
        assert!(ip_size(f) <= 576 && ip[6] & 0x40 == 0 && ntcp_ip_common::checksum(&ip[..hlen]) == 0 && id != 0 && ids.insert(id));
    }
    for dont in [false, true] {
        let (mut a, mut b, client, server, wa, wb) = pair_output(false, false, false);
        let cid = connection(&a, client);
        if dont { a.execute(client, Op::Set(IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT)).unwrap(); }
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: true, estimate: None });
        wa.lock().unwrap().block = true; wr(&mut a, client, vec![3; 400]); a.service_egress().unwrap();
        let blk_f = wa.lock().unwrap().offered.last().unwrap().clone();
        let blk = ntcp_ethernet::parse_ethernet(&blk_f).unwrap().payload;
        assert!(wa.lock().unwrap().sent.is_empty() && blk[6] & 0x40 == 0 && u16::from_be_bytes([blk[4], blk[5]]) != 0);
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: false, estimate: None });
        wa.lock().unwrap().block = false; tick(&mut a); a.service_egress().unwrap();
        let sent_f = wa.lock().unwrap().sent.front().unwrap().clone();
        let sent_ip = ntcp_ethernet::parse_ethernet(&sent_f).unwrap().payload;
        let hlen = usize::from(sent_ip[0] & 0x0f) * 4;
        assert_eq!((ntcp_ip_common::checksum(&sent_ip[..hlen]), sent_ip[6] & 0x40 != 0, u16::from_be_bytes([sent_ip[4], sent_ip[5]]) == 0), (0, !dont, !dont));
        complete(&mut a, &mut b, &wa, &wb, cid, 400);
        assert_eq!(rd(&mut b, server, 1000), vec![3; 400]);
    }
}

// --- IP_MTU / IPV6_MTU shared estimate queries (folded from runtime_path_mtu_tests.rs) ---

fn ip_mtu(o: &mut Owner, s: u64) -> Result<i32> {
    let (lvl, opt) = if o.local.is_ipv4() { (IPPROTO_IP, IP_MTU) } else { (IPPROTO_IPV6, IPV6_MTU) };
    o.execute(s, Op::Get(lvl, opt)).map(|r| r.value)
}
fn maxseg(o: &mut Owner, s: u64) -> i32 { o.execute(s, Op::Get(IPPROTO_TCP, TCP_MAXSEG)).unwrap().value }
fn estimate(o: &Owner, cid: ConnectionId) -> u32 {
    o.host.as_ref().unwrap().paths().path_snapshot(binding(o, cid).snapshot.path()).unwrap().pmtu_estimate().unwrap()
}
fn query_is_pure(o: &mut Owner, s: u64) -> i32 {
    let cid = connection(o, s);
    let snap = |o: &Owner| {
        let mut info = o.endpoint.transport_info(cid).unwrap();
        info.last_data_recv_ms = 0;
        let b = binding(o, cid);
        (info, o.endpoint.path_mtu_info(cid).unwrap(), b.client, b.snapshot, o.host.as_ref().unwrap().paths().is_dirty(b.client).unwrap())
    };
    let before = snap(o);
    let val = ip_mtu(o, s).unwrap();
    assert_eq!(before, snap(o));
    val
}
fn connecting(a: &mut Owner, b: &Owner, opts: &[(i32, i32, i32)]) -> u64 {
    let c = new(a, SOCK_NONBLOCK);
    for &(l, n, v) in opts { a.execute(c, Op::Set(l, n, v)).unwrap(); }
    assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
    c
}
fn establish(a: &mut Owner, b: &mut Owner, wa: &Wire, wb: &Wire, c: u64) {
    for _ in 0..4 { tick(a); tick(b); flush(a, b, wa); tick(a); tick(b); flush(b, a, wb); }
    assert_eq!(a.endpoint.state(connection(a, c)), Ok(ntcp::State::Established));
}

#[test]
fn ip_mtu_queries_shared_estimate_across_ptb_admin_disable_stale_removed_and_blackhole() {
    for v6 in [false, true] {
        // Unconnected & listening sockets return ENOTCONN.
        let (mut a, _) = native_output(v6, 2, 4, 1500, false, false);
        let fresh = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(ip_mtu(&mut a, fresh).unwrap_err(), ENOTCONN);
        let l = listener(&mut a);
        assert_eq!(ip_mtu(&mut a, l).unwrap_err(), ENOTCONN);

        // Correlated PTB lowers shared estimate for existing & later sockets; forged PTB ignored; removed route keeps bound path.
        let (mut a, mut b, client, server, wa, wb) = pair_output(v6, false, false);
        let cid = connection(&a, client);
        assert_eq!((query_is_pure(&mut a, client), ip_mtu(&mut b, server).unwrap()), (1500, 1500));
        let data: Vec<_> = (0..7000).map(|n| (n % 241) as u8).collect();
        a.execute(client, Op::Write(data.clone())).unwrap();
        tick(&mut a); a.service_egress().unwrap();
        let first = wa.lock().unwrap().sent[0].clone();
        assert!(ip_size(&first) > 1300);
        let mtu = if v6 { 1280 } else { 1000 };
        let mut forged = first.clone();
        let seq_off = 14 + if v6 { 40 } else { 20 } + 4;
        let seq = u32::from_be_bytes(forged[seq_off..seq_off + 4].try_into().unwrap());
        forged[seq_off..seq_off + 4].copy_from_slice(&seq.wrapping_add(0x4000_0000).to_be_bytes());
        wa.lock().unwrap().push_rx(router_ptb(&forged, mtu));
        a.receive_batch(&mut [0; 65549]).unwrap();
        assert_eq!((estimate(&a, cid), query_is_pure(&mut a, client)), (1500, 1500));
        wa.lock().unwrap().push_rx(router_ptb(&first, mtu));
        a.receive_batch(&mut [0; 65549]).unwrap();
        assert_eq!((estimate(&a, cid), query_is_pure(&mut a, client), ip_mtu(&mut b, server).unwrap()), (mtu, mtu as i32, 1500));
        assert!(maxseg(&mut a, client) <= mtu as i32 - if v6 { 60 } else { 40 });
        let later = connecting(&mut a, &b, &[]);
        assert_eq!(binding(&a, connection(&a, later)).snapshot.path(), binding(&a, cid).snapshot.path());
        assert_eq!(query_is_pure(&mut a, later), mtu as i32);
        establish(&mut a, &mut b, &wa, &wb, later);
        assert!(query_is_pure(&mut a, later) == mtu as i32 && maxseg(&mut a, later) < mtu as i32);
        complete(&mut a, &mut b, &wa, &wb, cid, data.len());
        assert_eq!((b.execute(server, Op::Read(BYTES)).unwrap().bytes, ip_mtu(&mut a, client).unwrap()), (data, mtu as i32));
        let old = binding(&a, cid);
        a.host.as_mut().unwrap().remove_route(old.snapshot.key().route()).unwrap();
        assert_eq!((query_is_pure(&mut a, client), binding(&a, cid).snapshot.path()), (mtu as i32, old.snapshot.path()));

        // Administrative decrease, discovery-disable / PMTUDISC_DONT (estimate not budget), and lower first-hop link MTU.
        let (mut a, mut b, client, _, wa, wb) = pair_output(v6, false, false);
        let cid = connection(&a, client);
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: true, estimate: None });
        let snap = binding(&a, cid).snapshot;
        assert!(snap.discovery_disabled() && snap.ip_packet_budget() == Ok(if v6 { 1280 } else { 576 }));
        assert_eq!(query_is_pure(&mut a, client), 1500);
        let later = connecting(&mut a, &b, &[]);
        assert_eq!(query_is_pure(&mut a, later), 1500);
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: false, estimate: None });
        let (lvl, opt) = if v6 { (IPPROTO_IPV6, IPV6_MTU_DISCOVER) } else { (IPPROTO_IP, IP_MTU_DISCOVER) };
        let dont = connecting(&mut a, &b, &[(lvl, opt, IP_PMTUDISC_DONT)]);
        assert_eq!(query_is_pure(&mut a, dont), 1500);
        let admin_val = if v6 { 1300 } else { 1200 };
        route_policy(&mut a, cid, AdminPolicy { discovery_disabled: false, estimate: Some(admin_val) });
        assert_eq!((estimate(&a, cid), query_is_pure(&mut a, client), query_is_pure(&mut a, dont)), (admin_val, admin_val as i32, admin_val as i32));
        let next = connecting(&mut a, &b, &[]);
        establish(&mut a, &mut b, &wa, &wb, next);
        assert!(query_is_pure(&mut a, next) == admin_val as i32 && maxseg(&mut a, next) < admin_val as i32);
        let fhop = if v6 { 1280 } else { 1100 };
        budget(&mut a, cid, fhop, true);
        tick(&mut a); a.service_egress().unwrap();
        assert_eq!((query_is_pure(&mut a, client), query_is_pure(&mut a, next)), (fhop as i32, fhop as i32));

        // Stale binding reads refresh target once instantiated, else bound path; black-hole fallback never lowers estimate.
        let (mut a, mut b, client, _, wa, wb) = pair_output(v6, false, false);
        let sib = connecting(&mut a, &b, &[]);
        establish(&mut a, &mut b, &wa, &wb, sib);
        let (cid, scid) = (connection(&a, client), connection(&a, sib));
        let old = binding(&a, cid);
        let r = old.snapshot.key().route();
        let def = a.host.as_ref().unwrap().paths().route(r).unwrap();
        a.host.as_mut().unwrap().replace_route(r, def).unwrap();
        assert_eq!(query_is_pure(&mut a, client), 1500);
        let moved = a.host.as_mut().unwrap().refresh(&mut a.endpoint, scid).unwrap();
        assert_ne!(moved.snapshot.path(), old.snapshot.path());
        let now = a.now();
        a.host.as_mut().unwrap().trusted_decrease(now, moved.snapshot.path(), 1280).unwrap();
        assert_eq!((binding(&a, cid).snapshot.path(), query_is_pure(&mut a, client), query_is_pure(&mut a, sib)), (old.snapshot.path(), 1280, 1280));

        let (mut a, b, client, _, wa, _) = pair_output(v6, false, false);
        let cid = connection(&a, client);
        a.execute(client, Op::Write((0..7000).map(|n| (n % 239) as u8).collect())).unwrap();
        tick(&mut a); a.service_egress().unwrap();
        for _ in 0..12 {
            wa.lock().unwrap().sent.clear();
            if a.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu < 1500 { break; }
            let dl = a.endpoint.next_deadline().unwrap();
            a.test_now = Some(dl);
            a.endpoint.on_timeout(dl, BUDGET).unwrap();
            a.service_egress().unwrap();
        }
        assert!(a.endpoint.path_mtu_info(cid).unwrap().unwrap().current_mtu < 1500);
        let later = connecting(&mut a, &b, &[]);
        assert_eq!((estimate(&a, cid), query_is_pure(&mut a, client), query_is_pure(&mut a, later)), (1500, 1500, 1500));
    }
}
