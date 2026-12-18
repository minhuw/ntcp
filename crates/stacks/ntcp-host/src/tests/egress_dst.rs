use super::common::{Side, add_fwd_route, pair_with, plain_v4_recv_caps, submit_ok, unscoped};
use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Ev { Shadow, Unrelated, Replace, Remove, Decrease, LinkMtu, Plateaus, Dscp, Source, OtherLink, OtherSource, RemoveLink }

fn connected(v6: bool, cfg: &EndpointConfig, id: u64) -> (Side, Side, ConnectionId, ConnectionId) {
    let (local, remote) = addresses(v6);
    let a = managed_limited(local, id, cfg.clone(), false, None, None, |mut p, l| { (p.links, p.sources, p.source_owners) = (2, 2, 2); (p, l, 1) });
    let (a, b, cid, child, _) = pair_with(a, managed(remote, id + 1, cfg.clone()), cfg, 0, local, remote); (a, b, cid, child)
}
fn route(s: &Side, dst: &str, len: u8) -> path::Route {
    path::Route { destination: path::IpPrefix::new(dst.parse().unwrap(), len).unwrap(), source: None, dscp: None, link: s.2.link(), next_hop: path::NextHop::Forwarder(ForwarderId(9)), metric: 0 }
}
fn trigger(ev: Ev, v6: bool, a: &mut Side, id: ConnectionId, mtu: u32) -> Option<path::RouteId> {
    let snap = a.0.binding(id).unwrap().snapshot; let key = snap.key();
    match ev {
        Ev::Shadow => Some(add_fwd_route(a, if v6 { "2001:db8::" } else { "192.0.2.0" }.parse().unwrap(), if v6 { 64 } else { 24 }, 9)),
        Ev::Unrelated => { add_fwd_route(a, if v6 { "2001:db8:ffff::" } else { "203.0.113.0" }.parse().unwrap(), if v6 { 48 } else { 24 }, 9); None }
        Ev::Replace => { let r = route(a, if v6 { "::" } else { "0.0.0.0" }, 0); Some(a.0.replace_route(key.route(), r).unwrap()) }
        Ev::Remove => { a.0.remove_route(key.route()).unwrap(); None }
        Ev::Decrease => { a.0.trusted_decrease(1, snap.path(), mtu).unwrap(); None }
        Ev::LinkMtu => { a.0.set_link_mtu(key.link(), mtu).unwrap(); None }
        Ev::Plateaus => { a.0.set_ipv4_plateaus(path::Ipv4Plateaus::new(&[1400, 1006, 508, 68]).unwrap()).unwrap(); None }
        Ev::Dscp => { a.0.rebind_dscp(&mut a.1, id, 10).unwrap(); None }
        Ev::Source => { a.0.remove_source_owner(key.source(), key.link()).unwrap(); None }
        Ev::OtherLink => { let r = a.0.ports[0].unwrap().receive; a.0.register_link(InterfaceKey(2), 1500, r, Forwarding::IpNextHop).unwrap(); None }
        Ev::OtherSource => { a.0.register_source(unscoped(if v6 { "2001:db8::99" } else { "192.0.2.99" }.parse().unwrap()), key.link()).unwrap(); None }
        Ev::RemoveLink => { a.0.remove_link(a.2).unwrap(); None }
    }
}

#[test]
fn egress_dst_invalidation_and_next_packet_state() {
    use Ev::*;
    for v6 in [false, true] {
        let (cfg, mtu) = (config(2), if v6 { 1280 } else { 1200 });
        for ev in [Shadow, Unrelated, Replace, Remove, Decrease, LinkMtu, Plateaus, Dscp, Source, OtherLink, OtherSource, RemoveLink] {
            if v6 && ev == Plateaus { continue; }
            let (mut a, mut b, id, child) = connected(v6, &cfg, 40);
            a.0.refresh(&mut a.1, id).unwrap(); assert!(a.0.dst_held(&a.1, id));
            let before = a.0.binding(id).unwrap();
            trigger(ev, v6, &mut a, id, if ev == LinkMtu { 1400 } else { mtu });
            let keeps = matches!(ev, Unrelated | OtherLink | OtherSource);
            assert_eq!(a.0.dst_held(&a.1, id), keeps, "v6 {v6} {ev:?}");
            let refreshed = a.0.refresh(&mut a.1, id);
            if matches!(ev, Remove | Source | RemoveLink) { assert!(refreshed.is_err() && !a.0.dst_held(&a.1, id)); continue; }
            let refreshed = refreshed.unwrap();
            assert!((refreshed == before) == keeps && (keeps || a.0.refresh(&mut a.1, id) == Ok(refreshed)) && a.0.dst_held(&a.1, id));
            a.1.write(id, &[5; 3000]).unwrap(); let mut now = 1000; pump(&mut a, &mut b, &mut now);
            assert_eq!(b.1.read(child, &mut [0; 4000]), Ok(3000));
        }
        for ev in [Shadow, Replace, Decrease, LinkMtu, Dscp, Source, RemoveLink] {
            let (mut a, mut b, id, child) = connected(v6, &cfg, 60);
            let mut now = 1000; a.1.write(id, &[5; 3000]).unwrap();
            let held = (ev != Dscp).then(|| { let (att, _, f) = selected(&mut a.1, now).unwrap(); let c = a.0.egress_context(&mut a.1, att).unwrap(); (att, f, c) });
            let rid = trigger(ev, v6, &mut a, id, mtu);
            if let Some((att, f, ctx)) = held {
                let t = a.0.submission_ticket(&mut a.1, ctx).unwrap();
                let r = a.0.submit(&mut a.1, now, t, ctx, &f, 0, |_| BackendOutcome::Submitted).unwrap_err();
                a.0.cancel_submission(r.ticket); assert!(a.1.reject_unsubmitted(att).unwrap());
            }
            now += 10; let (att, pkt, mut f) = selected(&mut a.1, now).unwrap();
            let ctx = a.0.egress_context(&mut a.1, att);
            if matches!(ev, Source | RemoveLink) { assert!(ctx.is_err()); continue; }
            let ctx = ctx.unwrap();
            match ev {
                Shadow | Replace => assert_eq!(Some(a.0.egress_snapshot(&ctx).unwrap().key().route()), rid),
                Decrease | LinkMtu => assert!(f.len() <= mtu as usize),
                Dscp => assert_eq!((pkt.dscp, (if v6 { (f[0] << 4) | (f[1] >> 4) } else { f[1] }) >> 2), (10, 10)),
                _ => unreachable!(),
            }
            if a.0.clears_dont_fragment(ctx) { a.0.lease_df_clear(now, &mut f).unwrap(); }
            submit_ok(&mut a, now, att, &f, 0); input(&mut b.0, &mut b.1, b.2, now + 1, &f, 0); pump(&mut a, &mut b, &mut now);
            assert_eq!(b.1.read(child, &mut [0; 4000]), Ok(3000));
        }
    }
}

#[test]
fn register_link_reused_slot_rejects_stale_handle_and_guards_occupancy_and_capacity() {
    let cfg = config(1); let (paths, lim) = managed_limits(&cfg, 2, 2, 2, 2, 0).unwrap();
    let mut host = Host::new(ContextId::new(88), paths, lim, cfg.connection.timebase, [8; 16]).unwrap();
    let recv = ReceiveCapabilities { ipv4: Ipv4Receive::Enabled { interpretation: false, source_routes: false }, ..plain_v4_recv_caps() };
    let (c0, c1) = (host.register_link(InterfaceKey(1), 1500, recv, Forwarding::IpNextHop).unwrap(), host.register_link(InterfaceKey(2), 1500, recv, Forwarding::IpNextHop).unwrap());
    assert_eq!((c0.link().index(), c1.link().index(), host.port_slot(c0.link()), host.port_slot(c1.link()), host.register_link(InterfaceKey(3), 1500, recv, Forwarding::IpNextHop), host.paths().usage().links), (0, 1, Ok(0), Ok(1), Err(Error::Capacity), 2));
    host.remove_link(c0).unwrap();
    let (c2, stale) = (host.register_link(InterfaceKey(3), 1500, recv, Forwarding::IpNextHop).unwrap(), Error::Path(path::Error::StaleHandle));
    assert!(c2.link().index() == c0.link().index() && c2.link() != c0.link() && (host.receive_capabilities(c0), host.ingress_context(c0.link()), host.port_slot(c0.link()), host.remove_link(c0)) == (Err(stale), Err(stale), Err(stale), Err(stale)) && (host.port_slot(c2.link()), host.receive_capabilities(c2)) == (Ok(c2.link().index()), Ok(recv)));
    let (slot, sentinel) = (c2.link().index(), Port { link: c1.link(), receive: recv, forwarding: Forwarding::IpNextHop, fast_path_encap: crate::FastPathLinkEncap::None, ipv4_subnet: None });
    host.remove_link(c2).unwrap(); let saved = host.ports[1].take(); host.ports[slot] = Some(sentinel);
    assert_eq!((host.register_link(InterfaceKey(4), 1500, recv, Forwarding::IpNextHop), host.ports[slot].unwrap().link, host.paths().usage().links), (Err(Error::InvalidContext), sentinel.link, 1));
    (host.ports[slot], host.ports[1]) = (None, saved);
    assert_eq!(host.register_link(InterfaceKey(4), 1500, recv, Forwarding::IpNextHop).unwrap().link().index(), slot);
}
