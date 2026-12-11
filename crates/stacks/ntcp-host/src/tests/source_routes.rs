use super::common::{Side, seal_ipv4};
use super::*;
use core::net::Ipv4Addr;

const FIRST: [u8; 2] = [8, 9];
const LATER: [u8; 2] = [10, 11];

fn hop(last: u8) -> Ipv4Addr { Ipv4Addr::new(192, 0, 2, last) }

pub(super) fn routed(local: SocketAddr, identity: u64, cfg: EndpointConfig) -> Side {
    let mut peer = managed(local, identity, cfg);
    peer.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    peer
}

fn received(frame: &[u8], recorded: &[u8]) -> Vec<u8> {
    let (ip, old_hdr, _, _) = ntcp_ip::quote_header(frame).unwrap();
    let IpAddr::V4(dst) = ip.destination else { panic!() };
    let opt_len = 3 + recorded.len() * 4;
    let hdr = 20 + ((opt_len + 3) & !3);
    let mut res = vec![0; hdr + frame.len() - old_hdr];
    res[..20].copy_from_slice(&frame[..20]);
    res[0] = 0x40 | (hdr / 4) as u8;
    let rlen = res.len() as u16;
    res[2..4].copy_from_slice(&rlen.to_be_bytes());
    res[16..20].copy_from_slice(&dst.octets());
    res[20..23].copy_from_slice(&[131, opt_len as u8, (opt_len + 1) as u8]);
    for (i, &addr) in recorded.iter().enumerate() {
        res[23 + 4 * i..27 + 4 * i].copy_from_slice(&hop(addr).octets());
    }
    res[hdr..].copy_from_slice(&frame[old_hdr..]);
    seal_ipv4(&mut res);
    let pkt = ntcp_ip::parse(&res, true).unwrap();
    ntcp::wire::parse(pkt.ip, pkt.payload).unwrap();
    res
}

pub(super) fn receive(peer: &mut Side, now: u64, frame: &[u8], recorded: &[u8]) {
    input(&mut peer.0, &mut peer.1, peer.2, now, &received(frame, recorded), 24);
}

fn assert_wire(frame: &[u8], final_peer: SocketAddr, hops: &[u8]) {
    let (ip, hdr, _, _) = ntcp_ip::quote_header(frame).unwrap();
    assert_eq!((ip.destination, ntcp_ip::checksum(&frame[..hdr])), (final_peer.ip(), 0));
    ntcp::wire::parse(ip, &frame[hdr..]).unwrap();
    let IpAddr::V4(final_ip) = final_peer.ip() else { panic!() };
    if let Some(&first) = hops.first() {
        assert_eq!((&frame[16..20], &frame[20..23]), (&hop(first).octets()[..], &[131, (3 + hops.len() * 4) as u8, 4][..]));
        for (i, &next) in hops[1..].iter().enumerate() {
            assert_eq!(&frame[23 + i * 4..27 + i * 4], &hop(next).octets());
        }
        let off = 23 + (hops.len() - 1) * 4;
        assert_eq!(&frame[off..off + 4], &final_ip.octets());
        assert!(ntcp::wire::parse(IpMetadata { destination: hop(first).into(), ..ip }, &frame[hdr..]).is_err());
    } else {
        assert_eq!((hdr, &frame[16..20]), (20, &final_ip.octets()[..]));
    }
}

fn passive_pair(cfg: &EndpointConfig) -> (Side, Side, ConnectionId, ConnectionId, ntcp::ListenerId) {
    let (local, remote) = addresses(false);
    let (mut a, mut b) = (routed(local, 151, cfg.clone()), routed(remote, 152, cfg.clone()));
    let listener = b.1.listen(remote, cfg.max_connections).unwrap();
    let mut active = options(cfg, 24);
    active.ipv4_options.source_route = Some(ntcp::SourceRoute::new(&[], false).unwrap());
    let client = a.1.connect_with_path_provider(0, local, remote, active, &mut a.0).unwrap();
    let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
    receive(&mut b, 2, &syn, &FIRST);
    let synack = emit(&mut b.0, &mut b.1, 3).unwrap();
    assert_wire(&synack, local, &[9, 8]);
    receive(&mut a, 4, &synack, &FIRST);
    receive(&mut b, 6, &emit(&mut a.0, &mut a.1, 5).unwrap(), &FIRST);
    let server = b.1.accept(listener).unwrap();
    assert_eq!(b.1.state(server).unwrap(), State::Established);
    (a, b, client, server, listener)
}

fn routed_pump(a: &mut Side, b: &mut Side, now: &mut u64, incoming_b: &[u8]) {
    for _ in 0..256 {
        *now += 10;
        let mut work = false;
        if let Some(f) = emit(&mut a.0, &mut a.1, *now) { receive(b, *now + 1, &f, incoming_b); work = true; }
        if let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { receive(a, *now + 3, &f, &FIRST); work = true; }
        if !work { return; }
    }
    panic!("routed stream did not quiesce");
}

#[test]
fn passive_active_and_rejected_source_routes_wire_and_host_keys() {
    let mut cfg = config(2);
    cfg.ipv4_options_enabled = true;
    let (local, remote) = addresses(false);

    // Passive later route replaces first hop and invalidates cached dst; longer same-first-hop route rechecks header.
    let (mut a, mut b, client, server, _) = passive_pair(&cfg);
    a.1.write(client, b"first").unwrap();
    receive(&mut b, 11, &emit(&mut a.0, &mut a.1, 10).unwrap(), &FIRST);
    let ack = emit(&mut b.0, &mut b.1, 12).unwrap();
    assert_wire(&ack, local, &[9, 8]);
    receive(&mut a, 13, &ack, &FIRST);
    let mut bytes = [0; 5];
    assert_eq!((b.1.read(server, &mut bytes).unwrap(), &bytes), (5, b"first"));
    a.1.write(client, b"later").unwrap();
    let later = emit(&mut a.0, &mut a.1, 14).unwrap();
    assert!(b.0.dst_held(&b.1, server));
    receive(&mut b, 15, &later, &LATER);
    assert!(!b.0.dst_held(&b.1, server));
    b.1.write(server, b"reply").unwrap();
    let (attempt, _, frame) = selected(&mut b.1, 16).unwrap();
    assert_wire(&frame, local, &[11, 10]);
    let ctx = b.0.egress_context(&mut b.1, attempt).unwrap();
    assert_eq!(b.0.egress_snapshot(&ctx).unwrap().key().forwarding_destination().address(), IpAddr::V4(hop(11)));
    b.0.validate_egress(&mut b.1, ctx, &frame, 0).unwrap();
    b.1.accept_transmit(16, attempt).unwrap();
    receive(&mut a, 17, &frame, &FIRST);
    assert_eq!((a.1.read(client, &mut bytes).unwrap(), &bytes), (5, b"reply"));
    assert_eq!(a.1.read(client, &mut bytes), Err(EndpointError::Connection(ntcp::Error::WouldBlock)));

    // Longer return route through same first hop drops dst_held and rechecks.
    let (mut a, mut b, client, server, _) = passive_pair(&cfg);
    a.1.write(client, b"first").unwrap();
    receive(&mut b, 11, &emit(&mut a.0, &mut a.1, 10).unwrap(), &FIRST);
    let ack = emit(&mut b.0, &mut b.1, 12).unwrap();
    assert_wire(&ack, local, &[9, 8]);
    receive(&mut a, 13, &ack, &FIRST);
    assert!(b.0.dst_held(&b.1, server));
    a.1.write(client, b"later").unwrap();
    receive(&mut b, 15, &emit(&mut a.0, &mut a.1, 14).unwrap(), &[7, 8, 9]);
    assert!(!b.0.dst_held(&b.1, server));
    assert_wire(&emit(&mut b.0, &mut b.1, 16).unwrap(), local, &[9, 8, 7]);
    assert!(b.0.dst_held(&b.1, server));

    // Active selected route (explicit or empty direct) keeps precedence over peer return routes.
    for direct in [false, true] {
        let (mut a, mut b) = (routed(local, 161, cfg.clone()), routed(remote, 162, cfg.clone()));
        b.1.listen(remote, 2).unwrap();
        let mut chosen = options(&cfg, 24);
        let one = [hop(7)];
        chosen.ipv4_options.source_route = Some(ntcp::SourceRoute::new(if direct { &[] } else { &one }, false).unwrap());
        let client = a.1.connect_with_path_provider(0, local, remote, chosen, &mut a.0).unwrap();
        let exp: &[u8] = if direct { &[] } else { &[7] };
        let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
        assert_wire(&syn, remote, exp);
        receive(&mut b, 2, &syn, &FIRST);
        receive(&mut a, 4, &emit(&mut b.0, &mut b.1, 3).unwrap(), &LATER);
        let ack = emit(&mut a.0, &mut a.1, 5).unwrap();
        assert_wire(&ack, remote, exp);
        receive(&mut b, 6, &ack, &FIRST);
        a.1.write(client, b"explicit route").unwrap();
        assert_wire(&emit(&mut a.0, &mut a.1, 7).unwrap(), remote, exp);
        assert_eq!(a.0.binding(client).unwrap().snapshot.key().forwarding_destination().address(), if direct { remote.ip() } else { hop(7).into() });
    }

    // Rejected received return route dropped before path preparation.
    let mut cfg3 = config(3);
    cfg3.ipv4_options_enabled = true;
    cfg3.connection.timestamps = false;
    let mut a = routed(local, 161, cfg3.clone());
    let mut b = managed_route_policy(remote, 162, cfg3.clone(), false, None, Some(hop(66).into()));
    b.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    let listener = b.1.listen(remote, cfg3.max_connections).unwrap();
    let mut active = options(&cfg3, 24);
    active.ipv4_options.source_route = Some(ntcp::SourceRoute::new(&[], false).unwrap());
    let client = a.1.connect_with_path_provider(0, local, remote, active, &mut a.0).unwrap();
    let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
    let before = (b.0.binding_count(), b.0.paths().usage().clients);
    assert_eq!(b.0.input_ip(&mut b.1, b.2, 2, &received(&syn, &[8, 66]), RxPacketMetadata::default(), 24, None), Ok(ntcp::InputDisposition::Dropped));
    assert_eq!((b.0.binding_count(), b.0.paths().usage().clients, emit(&mut b.0, &mut b.1, 3).is_none()), (before.0, before.1, true));
    receive(&mut b, 4, &syn, &FIRST);
    let synack = emit(&mut b.0, &mut b.1, 5).unwrap();
    assert_wire(&synack, local, &[9, 8]);
    receive(&mut a, 6, &synack, &FIRST);
    receive(&mut b, 8, &emit(&mut a.0, &mut a.1, 7).unwrap(), &FIRST);
    let server = b.1.accept(listener).unwrap();
    assert_eq!((b.1.state(server).unwrap(), a.1.state(client).unwrap()), (State::Established, State::Established));
}

#[test]
fn passive_route_update_revokes_proof_and_replaces_time_wait() {
    let (local, remote) = addresses(false);
    // Passive route update switches path cleanly (with or without DSCP rebind) and revokes old size proof.
    for change_class in [false, true] {
        let mut cfg = config(3);
        cfg.ipv4_options_enabled = true;
        cfg.connection.timestamps = false;
        let (mut a, mut b, client, server, _) = passive_pair(&cfg);
        let mut now = 10;
        b.1.write(server, &[3; 1400]).unwrap();
        routed_pump(&mut a, &mut b, &mut now, &FIRST);
        assert!(b.1.path_mtu_info(server).unwrap().unwrap().search_low > 1024);
        let old = b.0.binding(server).unwrap();
        b.0.trusted_decrease(now, old.snapshot.path(), 1100).unwrap();
        b.0.refresh(&mut b.1, server).unwrap();
        let old = b.0.binding(server).unwrap();
        let hold = old.snapshot.retry_not_before();
        b.1.write(server, &[7; 20000]).unwrap();
        let (attempt, _, probe) = selected(&mut b.1, hold).unwrap();
        assert!(b.1.transmit_discovery_intent(attempt).is_some());
        let ctx = b.0.egress_context(&mut b.1, attempt).unwrap();
        b.0.validate_egress(&mut b.1, ctx, &probe, 0).unwrap();
        b.1.accept_transmit(hold, attempt).unwrap();
        receive(&mut a, hold + 1, &probe, &FIRST);
        receive(&mut b, hold + 3, &emit(&mut a.0, &mut a.1, hold + 2).unwrap(), &LATER);
        let (before, usage) = (b.1.transport_info(server).unwrap(), b.0.paths().usage());
        assert_eq!(b.0.paths().snapshot(old.client).unwrap().status(), PathStatus::Valid);
        if change_class { b.0.rebind_dscp(&mut b.1, server, 32).unwrap(); } else { b.0.refresh(&mut b.1, server).unwrap(); }
        let cur = b.0.binding(server).unwrap();
        assert_eq!((b.0.paths().usage().paths, b.0.paths().usage().clients), (usage.paths + 1, usage.clients));
        assert!(cur.client != old.client && cur.snapshot.path() != old.snapshot.path());
        assert_eq!((cur.snapshot.key().forwarding_destination().address(), cur.snapshot.key().destination().address(), cur.snapshot.key().dscp().value()), (IpAddr::V4(hop(11)), a.1.retained_tuple(client).unwrap().local.ip(), if change_class { 32 } else { 24 }));
        assert_eq!((cur.snapshot.learned_mtu(), cur.snapshot.negative_revision(), cur.snapshot.retry_not_before()), (None, 0, 0));
        let info = b.1.path_mtu_info(server).unwrap().unwrap();
        assert_eq!((info.search_low, info.current_mtu, b.1.transport_info(server).unwrap().lost, b.0.paths().path_pins(old.snapshot.path()).unwrap()), (1024, 1024, before.lost, 0));
        let (attempt, _, frame) = selected(&mut b.1, hold + 4).unwrap();
        assert_wire(&frame, local, &[11, 10]);
        let ctx = b.0.egress_context(&mut b.1, attempt).unwrap();
        b.0.validate_egress(&mut b.1, ctx, &frame, 0).unwrap();
        b.1.accept_transmit(hold + 4, attempt).unwrap();
        receive(&mut a, hold + 5, &frame, &FIRST);
        now = hold + 10;
        routed_pump(&mut a, &mut b, &mut now, &LATER);
        let mut bytes = vec![0; 21400];
        assert_eq!(a.1.read(client, &mut bytes).unwrap(), bytes.len());
        assert!(&bytes[..1400] == &[3; 1400] && &bytes[1400..] == &[7; 20000]);
        assert_eq!((a.1.read(client, &mut [0; 1]), b.1.retained_tuple(server).unwrap().remote), (Err(EndpointError::Connection(ntcp::Error::WouldBlock)), local));
    }

    // TIME-WAIT replacement learns later route; failed candidate preserves retained owner.
    for (cap, released) in [(1, false), (2, false), (1, true), (2, true)] {
        let mut cfg = config(cap);
        cfg.reuse_time_wait = true;
        cfg.ipv4_options_enabled = true;
        cfg.connection.timestamps = false;
        let (mut a, mut b, client, old, listener) = passive_pair(&cfg);
        let mut now = 10;
        b.1.shutdown(old).unwrap();
        routed_pump(&mut a, &mut b, &mut now, &FIRST);
        a.1.shutdown(client).unwrap();
        routed_pump(&mut a, &mut b, &mut now, &FIRST);
        assert_eq!((b.1.state(old).unwrap(), a.1.state(client).unwrap()), (State::TimeWait, State::Closed));
        b.0.trusted_decrease(now, b.0.binding(old).unwrap().snapshot.path(), 1100).unwrap();
        b.0.refresh(&mut b.1, old).unwrap();
        a.1.release(client).unwrap();
        if released { b.1.release(old).unwrap(); }
        a.0.collect(&a.1).unwrap();
        b.0.collect(&b.1).unwrap();
        let retained = b.1.managed_path(old).ok();
        assert_eq!((retained.is_none(), b.0.binding(old).is_err()), (released, released));
        let pins = retained.map(|r| { assert_eq!(r.forwarding_destination, IpAddr::V4(hop(9))); b.0.paths().path_pins(r.binding.snapshot.path()).unwrap() });
        now += 1_000_000;
        let mut active = options(&cfg, 24);
        active.ipv4_options.source_route = Some(ntcp::SourceRoute::new(&[], false).unwrap());
        let new_client = a.1.connect_with_path_provider(now, local, remote, active, &mut a.0).unwrap();
        receive(&mut b, now + 2, &emit(&mut a.0, &mut a.1, now + 1).unwrap(), &LATER);
        assert_eq!(b.1.managed_path(old).ok(), retained);
        if let Some(r) = retained {
            assert_eq!((b.0.binding(old).unwrap(), b.0.paths().path_pins(r.binding.snapshot.path()).ok()), (r.binding, pins));
        }
        let cur = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
        if cap == 1 && !released {
            assert_eq!((cur, b.0.binding_count(), b.0.paths().usage().clients, selected(&mut b.1, now + 3).is_none()), (old, 1, 1, true));
        } else {
            assert_ne!(cur, old);
            let synack = emit(&mut b.0, &mut b.1, now + 3).unwrap();
            assert_wire(&synack, local, &[11, 10]);
            assert_eq!(b.0.binding(cur).unwrap().snapshot.learned_mtu(), None);
            receive(&mut a, now + 4, &synack, &FIRST);
            receive(&mut b, now + 6, &emit(&mut a.0, &mut a.1, now + 5).unwrap(), &[12, 13]);
            assert_eq!(b.1.accept(listener).unwrap(), cur);
            b.1.write(cur, b"replacement").unwrap();
            let frame = emit(&mut b.0, &mut b.1, now + 7).unwrap();
            assert_wire(&frame, local, &[13, 12]);
            receive(&mut a, now + 8, &frame, &FIRST);
            let mut bytes = [0; 11];
            assert_eq!((a.1.read(new_client, &mut bytes).unwrap(), &bytes), (11, b"replacement"));
            assert_eq!((b.0.binding(cur).unwrap().snapshot.key().forwarding_destination().address(), b.1.managed_path(old).ok()), (IpAddr::V4(hop(13)), retained));
        }
    }
}

#[test]
fn changed_return_route_failed_refresh_and_class_rebind_preserve_authority_and_retry() {
    for failure in [Error::Path(path::Error::NoRoute), Error::Path(path::Error::Capacity), Error::Unsupported] {
        let mut cfg = config(3);
        cfg.ipv4_options_enabled = true;
        cfg.connection.timestamps = false;
        let (mut a, mut b, client, server, _) = passive_pair(&cfg);
        let init = b.0.binding(server).unwrap();
        let mut route = b.0.paths().route(init.snapshot.key().route()).unwrap();
        if failure == Error::Path(path::Error::NoRoute) {
            route.destination = path::IpPrefix::new(hop(9).into(), 32).unwrap();
            b.0.replace_route(init.snapshot.key().route(), route).unwrap();
            b.0.refresh(&mut b.1, server).unwrap();
        }
        let blocker = if failure == Error::Path(path::Error::Capacity) {
            let mut clients = Vec::new();
            for suffix in 100.. {
                let req = b.0.request(addresses(false).1.ip(), hop(suffix).into(), None, Dscp::new(24).unwrap()).unwrap();
                match b.0.paths.acquire(req) {
                    Ok((c, _)) => clients.push(c),
                    Err(path::Error::Capacity) => break,
                    Err(e) => panic!("{e:?}"),
                }
            }
            clients
        } else { vec![] };
        let unsupported = (failure == Error::Unsupported).then(|| {
            route.destination = path::IpPrefix::new(hop(11).into(), 32).unwrap();
            route.next_hop = path::NextHop::Forwarder(ForwarderId(99));
            b.0.add_route(route).unwrap()
        });
        let old = b.0.binding(server).unwrap();
        b.0.trusted_decrease(10, old.snapshot.path(), 1100).unwrap();
        let (notif, usage, pins) = (b.0.paths().snapshot(old.client).unwrap(), b.0.paths().usage(), b.0.paths().path_pins(old.snapshot.path()).unwrap());
        a.1.write(client, b"new route").unwrap();
        receive(&mut b, 12, &emit(&mut a.0, &mut a.1, 11).unwrap(), &LATER);
        assert_eq!(b.0.rebind_dscp(&mut b.1, server, 32), Err(failure));
        assert_eq!((b.0.binding(server).unwrap(), b.1.managed_path(server).unwrap().binding, b.0.paths().snapshot(old.client).unwrap(), b.0.paths().is_dirty(old.client).unwrap(), b.0.paths().usage(), b.0.paths().path_pins(old.snapshot.path()).unwrap()), (old, old, notif, true, usage, pins));
        let (attempt, _, frame) = selected(&mut b.1, 13).unwrap();
        assert_wire(&frame, addresses(false).0, &[11, 10]);
        let mut submits = 0;
        let res = b.0.egress_context(&mut b.1, attempt).and_then(|ctx| {
            let tkt = b.0.submission_ticket(&mut b.1, ctx)?;
            b.0.submit(&mut b.1, 13, tkt, ctx, &frame, 0, |_| { submits += 1; BackendOutcome::Submitted })
                .map_err(|r| { b.0.cancel_submission(r.ticket); r.error })
        });
        assert_eq!((res.map(|_| ()), submits, b.1.transmit_attempt_packet(attempt).is_some()), (Err(failure), 0, true));
        assert_eq!((b.0.binding(server).unwrap(), b.0.paths().snapshot(old.client).unwrap(), b.0.paths().is_dirty(old.client).unwrap(), b.0.paths().usage(), b.0.paths().path_pins(old.snapshot.path()).unwrap()), (old, notif, true, usage, pins));
        for c in blocker { b.0.paths.release(c).unwrap(); }
        if let Some(r) = unsupported { b.0.remove_route(r).unwrap(); }
        if failure == Error::Path(path::Error::NoRoute) {
            route.destination = path::IpPrefix::new(hop(11).into(), 32).unwrap();
            b.0.add_route(route).unwrap();
        }
        let ctx = b.0.egress_context(&mut b.1, attempt).unwrap();
        let snap = b.0.egress_snapshot(&ctx).unwrap();
        assert_eq!((snap.key().forwarding_destination().address(), snap.key().dscp().value()), (IpAddr::V4(hop(11)), 24));
        let tkt = b.0.submission_ticket(&mut b.1, ctx).unwrap();
        assert!(b.0.submit(&mut b.1, 14, tkt, ctx, &frame, 0, |_| { submits += 1; BackendOutcome::Submitted }) == Ok(Submission::Submitted) && submits == 1);
        receive(&mut a, 15, &frame, &FIRST);
        b.0.rebind_dscp(&mut b.1, server, 32).unwrap();
        assert_eq!(b.0.binding(server).unwrap().snapshot.key().forwarding_destination().address(), IpAddr::V4(hop(11)));
    }
}
