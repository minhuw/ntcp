use super::common::{Side, unscoped};
use super::*;

fn connected(v6: bool, cfg: &EndpointConfig, id: u64) -> (Side, Side, ConnectionId) {
    let (local, remote) = addresses(v6);
    let mut a = managed_limited(local, id, cfg.clone(), false, None, None, |mut p, l| {
        (p.links, p.sources, p.source_owners) = (2, 2, 2);
        (p, l, 1)
    });
    let mut b = managed(remote, id + 1, cfg.clone());
    let listener = b.1.listen(remote, 1).unwrap();
    let cid = a.1.connect_with_path_provider(0, local, remote, options(cfg, 0), &mut a.0).unwrap();
    let mut now = 0;
    pump(&mut a, &mut b, &mut now);
    b.1.accept(listener).unwrap();
    (a, b, cid)
}

fn route(s: &Side, dst: &str, len: u8) -> path::Route {
    path::Route {
        destination: path::IpPrefix::new(dst.parse().unwrap(), len).unwrap(),
        source: None, dscp: None, link: s.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Event { ShadowRoute, UnrelatedRoute, ReplaceRoute, RemoveRoute, Decrease, LinkMtu, Plateaus, Dscp, Source, OtherLink, OtherSource, RemoveLink }

#[test]
fn egress_dst_invalidation_and_next_packet_state() {
    use Event::*;
    for v6 in [false, true] {
        // Every decision-changing event drops dst_held; unrelated events keep it.
        for ev in [ShadowRoute, UnrelatedRoute, ReplaceRoute, RemoveRoute, Decrease, LinkMtu, Plateaus, Dscp, Source, OtherLink, OtherSource, RemoveLink] {
            if v6 && ev == Plateaus { continue; }
            let cfg = config(2);
            let (mut a, mut b, id) = connected(v6, &cfg, 40);
            a.0.refresh(&mut a.1, id).unwrap();
            assert!(a.0.dst_held(&a.1, id));
            let before = a.0.binding(id).unwrap();
            let key = before.snapshot.key();
            match ev {
                ShadowRoute => { a.0.add_route(route(&a, if v6 { "2001:db8::" } else { "192.0.2.0" }, if v6 { 64 } else { 24 })).unwrap(); }
                UnrelatedRoute => { a.0.add_route(route(&a, if v6 { "2001:db8:ffff::" } else { "203.0.113.0" }, if v6 { 48 } else { 24 })).unwrap(); }
                ReplaceRoute => { a.0.replace_route(key.route(), route(&a, if v6 { "::" } else { "0.0.0.0" }, 0)).unwrap(); }
                RemoveRoute => a.0.remove_route(key.route()).unwrap(),
                Decrease => { a.0.trusted_decrease(1, before.snapshot.path(), if v6 { 1280 } else { 1200 }).unwrap(); }
                LinkMtu => a.0.set_link_mtu(key.link(), 1400).unwrap(),
                Plateaus => a.0.set_ipv4_plateaus(path::Ipv4Plateaus::new(&[1400, 1006, 508, 68]).unwrap()).unwrap(),
                Dscp => { a.0.rebind_dscp(&mut a.1, id, 10).unwrap(); }
                Source => a.0.remove_source_owner(key.source(), key.link()).unwrap(),
                OtherLink => { let recv = a.0.ports[0].unwrap().receive; a.0.register_link(InterfaceKey(2), 1500, recv, Forwarding::IpNextHop).unwrap(); }
                OtherSource => { a.0.register_source(unscoped(if v6 { "2001:db8::99" } else { "192.0.2.99" }.parse().unwrap()), key.link()).unwrap(); }
                RemoveLink => a.0.remove_link(a.2).unwrap(),
            }
            let keeps = matches!(ev, UnrelatedRoute | OtherLink | OtherSource);
            assert_eq!(a.0.dst_held(&a.1, id), keeps, "v6 {v6} {ev:?}");
            let refreshed = a.0.refresh(&mut a.1, id);
            if matches!(ev, RemoveRoute | Source | RemoveLink) {
                assert!(refreshed.is_err() && !a.0.dst_held(&a.1, id));
                continue;
            }
            let refreshed = refreshed.unwrap();
            assert_eq!(refreshed == before, keeps);
            if !keeps { assert_eq!(a.0.refresh(&mut a.1, id), Ok(refreshed)); }
            assert!(a.0.dst_held(&a.1, id));
            a.1.write(id, &[5; 3000]).unwrap();
            let mut now = 1000;
            pump(&mut a, &mut b, &mut now);
            let child = b.1.connection_id(Tuple { local: addresses(v6).1, remote: addresses(v6).0 }).unwrap();
            assert_eq!(b.1.read(child, &mut [0; 4000]), Ok(3000));
        }

        // Held frames before a path change are refused; next packet built uses the new state.
        for ev in [ShadowRoute, ReplaceRoute, Decrease, LinkMtu, Dscp, Source, RemoveLink] {
            let cfg = config(2);
            let (mut a, mut b, id) = connected(v6, &cfg, 60);
            let mut now = 1000;
            a.1.write(id, &[5; 3000]).unwrap();
            let held = (ev != Dscp).then(|| {
                let (att, _, frame) = selected(&mut a.1, now).unwrap();
                let ctx = a.0.egress_context(&mut a.1, att).unwrap();
                (att, frame, ctx)
            });
            let before = a.0.binding(id).unwrap().snapshot;
            let key = before.key();
            let mtu = if v6 { 1280 } else { 1200 };
            let mut route_id = None;
            match ev {
                ShadowRoute => route_id = Some(a.0.add_route(route(&a, if v6 { "2001:db8::" } else { "192.0.2.0" }, if v6 { 64 } else { 24 })).unwrap()),
                ReplaceRoute => route_id = Some(a.0.replace_route(key.route(), route(&a, if v6 { "::" } else { "0.0.0.0" }, 0)).unwrap()),
                Decrease => { a.0.trusted_decrease(1, before.path(), mtu).unwrap(); }
                LinkMtu => a.0.set_link_mtu(key.link(), mtu).unwrap(),
                Dscp => { a.0.rebind_dscp(&mut a.1, id, 10).unwrap(); }
                Source => a.0.remove_source_owner(key.source(), key.link()).unwrap(),
                RemoveLink => a.0.remove_link(a.2).unwrap(),
                _ => unreachable!(),
            }
            if let Some((att, frame, ctx)) = held {
                let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
                let refused = a.0.submit(&mut a.1, now, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted).unwrap_err();
                a.0.cancel_submission(refused.ticket);
                assert!(a.1.reject_unsubmitted(att).unwrap());
            }
            now += 10;
            let (att, pkt, mut frame) = selected(&mut a.1, now).unwrap();
            let ctx = a.0.egress_context(&mut a.1, att);
            if matches!(ev, Source | RemoveLink) {
                assert!(ctx.is_err());
                continue;
            }
            let ctx = ctx.unwrap();
            match ev {
                ShadowRoute | ReplaceRoute => assert_eq!(Some(a.0.egress_snapshot(&ctx).unwrap().key().route()), route_id),
                Decrease | LinkMtu => assert!(frame.len() <= mtu as usize),
                Dscp => assert_eq!((pkt.dscp, (if v6 { (frame[0] << 4) | (frame[1] >> 4) } else { frame[1] }) >> 2), (10, 10)),
                _ => unreachable!(),
            }
            if a.0.clears_dont_fragment(ctx) { a.0.lease_df_clear(now, &mut frame).unwrap(); }
            let tkt = a.0.submission_ticket(&mut a.1, ctx).unwrap();
            assert!(a.0.submit(&mut a.1, now, tkt, ctx, &frame, 0, |_| BackendOutcome::Submitted) == Ok(Submission::Submitted));
            input(&mut b.0, &mut b.1, b.2, now + 1, &frame, 0);
            pump(&mut a, &mut b, &mut now);
            let child = b.1.connection_id(Tuple { local: addresses(v6).1, remote: addresses(v6).0 }).unwrap();
            assert_eq!(b.1.read(child, &mut [0; 4000]), Ok(3000));
        }
    }
}

#[test]
fn register_link_reused_slot_rejects_stale_handle_and_guards_occupancy_and_capacity() {
    let cfg = config(1);
    let (paths, limits) = managed_limits(&cfg, 2, 2, 2, 2, 0).unwrap();
    let mut host = Host::new(ContextId::new(88), paths, limits, cfg.connection.timebase, [8; 16]).unwrap();
    let recv = ReceiveCapabilities { max_ip_packet: 1500, ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false }, ipv6: Ipv6Receive::Disabled, gro: false };
    let ctx0 = host.register_link(InterfaceKey(1), 1500, recv, Forwarding::IpNextHop).unwrap();
    let ctx1 = host.register_link(InterfaceKey(2), 1500, recv, Forwarding::IpNextHop).unwrap();
    assert_eq!((ctx0.link().index(), ctx1.link().index(), host.port_slot(ctx0.link()), host.port_slot(ctx1.link())), (0, 1, Ok(0), Ok(1)));
    assert_eq!(host.register_link(InterfaceKey(3), 1500, recv, Forwarding::IpNextHop), Err(Error::Capacity));
    assert_eq!(host.paths().usage().links, 2);

    host.remove_link(ctx0).unwrap();
    let ctx2 = host.register_link(InterfaceKey(3), 1500, recv, Forwarding::IpNextHop).unwrap();
    assert!(ctx2.link().index() == ctx0.link().index() && ctx2.link() != ctx0.link());
    assert_eq!(host.receive_capabilities(ctx0), Err(Error::Path(path::Error::StaleHandle)));
    assert_eq!(host.ingress_context(ctx0.link()), Err(Error::Path(path::Error::StaleHandle)));
    assert_eq!(host.port_slot(ctx0.link()), Err(Error::Path(path::Error::StaleHandle)));
    assert_eq!(host.remove_link(ctx0), Err(Error::Path(path::Error::StaleHandle)));
    assert_eq!((host.port_slot(ctx2.link()), host.receive_capabilities(ctx2)), (Ok(ctx2.link().index()), Ok(recv)));

    let slot = ctx2.link().index();
    let sentinel = Port { link: ctx1.link(), receive: recv, forwarding: Forwarding::IpNextHop, fast_path_encap: crate::FastPathLinkEncap::None };
    host.remove_link(ctx2).unwrap();
    let saved = host.ports[1].take();
    host.ports[slot] = Some(sentinel);
    assert_eq!(host.register_link(InterfaceKey(4), 1500, recv, Forwarding::IpNextHop), Err(Error::InvalidContext));
    assert_eq!((host.ports[slot].unwrap().link, host.paths().usage().links), (sentinel.link, 1));
    (host.ports[slot], host.ports[1]) = (None, saved);
    assert_eq!(host.register_link(InterfaceKey(4), 1500, recv, Forwarding::IpNextHop).unwrap().link().index(), slot);
}
