use super::common::{Side, read_all, seal_ipv4, submit_ok, v4_addr};
use super::*;
use core::net::Ipv4Addr;

const FIRST: [u8; 2] = [8, 9];
const LATER: [u8; 2] = [10, 11];
fn hop(last: u8) -> Ipv4Addr { Ipv4Addr::new(192, 0, 2, last) }

pub(super) fn routed(local: SocketAddr, id: u64, cfg: EndpointConfig) -> Side {
    let mut p = managed(local, id, cfg);
    p.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true }; p
}
fn received(frame: &[u8], rec: &[u8]) -> Vec<u8> {
    let (ip, old_hdr, _, _) = ntcp_ip::quote_header(frame).unwrap();
    let (opt_len, hdr) = (3 + rec.len() * 4, 20 + ((3 + rec.len() * 4 + 3) & !3));
    let mut res = vec![0; hdr + frame.len() - old_hdr];
    res[..20].copy_from_slice(&frame[..20]); res[0] = 0x40 | (hdr / 4) as u8;
    let rlen = res.len() as u16; res[2..4].copy_from_slice(&rlen.to_be_bytes());
    res[16..20].copy_from_slice(&v4_addr(ip.destination).octets());
    res[20..23].copy_from_slice(&[131, opt_len as u8, (opt_len + 1) as u8]);
    for (i, &a) in rec.iter().enumerate() { res[23 + 4 * i..27 + 4 * i].copy_from_slice(&hop(a).octets()); }
    res[hdr..].copy_from_slice(&frame[old_hdr..]); seal_ipv4(&mut res); res
}
pub(super) fn receive(peer: &mut Side, now: u64, frame: &[u8], rec: &[u8]) { input(&mut peer.0, &mut peer.1, peer.2, now, &received(frame, rec), 24); }
fn assert_wire(frame: &[u8], final_peer: SocketAddr, hops: &[u8]) {
    let (ip, hdr, _, _) = ntcp_ip::quote_header(frame).unwrap();
    assert_eq!((ip.destination, ntcp_ip::checksum(&frame[..hdr])), (final_peer.ip(), 0));
    ntcp::wire::parse(ip, &frame[hdr..]).unwrap();
    let fip = v4_addr(final_peer.ip());
    if let Some(&first) = hops.first() {
        assert_eq!((&frame[16..20], &frame[20..23]), (&hop(first).octets()[..], &[131, (3 + hops.len() * 4) as u8, 4][..]));
        for (i, &n) in hops[1..].iter().enumerate() { assert_eq!(&frame[23 + i * 4..27 + i * 4], &hop(n).octets()); }
        assert_eq!(&frame[23 + (hops.len() - 1) * 4..27 + (hops.len() - 1) * 4], &fip.octets());
    } else { assert_eq!((hdr, &frame[16..20]), (20, &fip.octets()[..])); }
}
fn direct_opt(cfg: &EndpointConfig) -> ManagedOpenOptions { let mut o = options(cfg, 24); o.ipv4_options.source_route = Some(ntcp::SourceRoute::new(&[], false).unwrap()); o }
fn passive_pair(cfg: &EndpointConfig) -> (Side, Side, ConnectionId, ConnectionId, ntcp::ListenerId) {
    let (local, remote) = addresses(false);
    let (mut a, mut b) = (routed(local, 151, cfg.clone()), routed(remote, 152, cfg.clone()));
    let l = b.1.listen(remote, cfg.max_connections).unwrap();
    let c = a.1.connect_with_path_provider(0, local, remote, direct_opt(cfg), &mut a.0).unwrap();
    receive(&mut b, 2, &emit(&mut a.0, &mut a.1, 1).unwrap(), &FIRST);
    let synack = emit(&mut b.0, &mut b.1, 3).unwrap(); assert_wire(&synack, local, &[9, 8]);
    receive(&mut a, 4, &synack, &FIRST); receive(&mut b, 6, &emit(&mut a.0, &mut a.1, 5).unwrap(), &FIRST);
    let s = b.1.accept(l).unwrap(); (a, b, c, s, l)
}
fn routed_pump(a: &mut Side, b: &mut Side, now: &mut u64, in_b: &[u8]) {
    for _ in 0..256 {
        *now += 10; let mut work = false;
        if let Some(f) = emit(&mut a.0, &mut a.1, *now) { receive(b, *now + 1, &f, in_b); work = true; }
        if let Some(f) = emit(&mut b.0, &mut b.1, *now + 2) { receive(a, *now + 3, &f, &FIRST); work = true; }
        if !work { return; }
    }
    panic!("routed stream did not quiesce");
}

#[test]
fn passive_active_rejected_and_route_update_source_routes() {
    let (mut cfg, (local, remote)) = (config(3), addresses(false)); cfg.ipv4_options_enabled = true;
    for (rec_hops, exp_wire, exp_fwd) in [(&LATER[..], &[11u8, 10][..], hop(11)), (&[7, 8, 9][..], &[9, 8, 7][..], hop(9))] {
        let (mut a, mut b, c, s, _) = passive_pair(&cfg);
        a.1.write(c, b"first").unwrap();
        receive(&mut b, 11, &emit(&mut a.0, &mut a.1, 10).unwrap(), &FIRST);
        receive(&mut a, 13, &emit(&mut b.0, &mut b.1, 12).unwrap(), &FIRST);
        assert!(b.0.dst_held(&b.1, s));
        a.1.write(c, b"later").unwrap();
        receive(&mut b, 15, &emit(&mut a.0, &mut a.1, 14).unwrap(), rec_hops);
        assert!(!b.0.dst_held(&b.1, s));
        b.1.write(s, b"reply").unwrap();
        let f = emit(&mut b.0, &mut b.1, 16).unwrap(); assert_wire(&f, local, exp_wire);
        receive(&mut a, 17, &f, &FIRST);
        assert_eq!((b.0.binding(s).unwrap().snapshot.key().forwarding_destination().address(), read_all(&mut a, c)), (IpAddr::V4(exp_fwd), b"reply".to_vec()));
    }
    for direct in [false, true] {
        let (mut a, mut b) = (routed(local, 161, cfg.clone()), routed(remote, 162, cfg.clone()));
        b.1.listen(remote, 2).unwrap();
        let (mut ch, one) = (options(&cfg, 24), [hop(7)]);
        ch.ipv4_options.source_route = Some(ntcp::SourceRoute::new(if direct { &[] } else { &one }, false).unwrap());
        let (c, exp): (_, &[u8]) = (a.1.connect_with_path_provider(0, local, remote, ch, &mut a.0).unwrap(), if direct { &[] } else { &[7] });
        let syn = emit(&mut a.0, &mut a.1, 1).unwrap(); assert_wire(&syn, remote, exp);
        receive(&mut b, 2, &syn, &FIRST); receive(&mut a, 4, &emit(&mut b.0, &mut b.1, 3).unwrap(), &LATER);
        assert_wire(&emit(&mut a.0, &mut a.1, 5).unwrap(), remote, exp);
        assert_eq!(a.0.binding(c).unwrap().snapshot.key().forwarding_destination().address(), if direct { remote.ip() } else { hop(7).into() });
    }
    let (mut a, mut b) = (routed(local, 161, cfg.clone()), managed_limited(remote, 162, cfg.clone(), false, None, Some(hop(66).into()), |p, l| (p, l, 1)));
    b.0.ports[0].as_mut().unwrap().receive.ipv4 = Ipv4Receive::Enabled { interpretation: true, source_routes: true };
    b.1.listen(remote, 3).unwrap();
    a.1.connect_with_path_provider(0, local, remote, direct_opt(&cfg), &mut a.0).unwrap();
    let syn = emit(&mut a.0, &mut a.1, 1).unwrap();
    assert_eq!((b.0.input_ip(&mut b.1, b.2, 2, &received(&syn, &[8, 66]), RxPacketMetadata::default(), 24, None), b.0.binding_count()), (Ok(ntcp::InputDisposition::Dropped), 0));

    cfg.connection.timestamps = false;
    for ch_cls in [false, true] {
        let (mut a, mut b, c, s, _) = passive_pair(&cfg);
        let mut now = 10; b.1.write(s, &[3; 1400]).unwrap(); routed_pump(&mut a, &mut b, &mut now, &FIRST);
        let old = b.0.binding(s).unwrap();
        b.0.trusted_decrease(now, old.snapshot.path(), 1100).unwrap(); b.0.refresh(&mut b.1, s).unwrap();
        let hold = b.0.binding(s).unwrap().snapshot.retry_not_before();
        b.1.write(s, &[7; 20000]).unwrap();
        let (att, _, probe) = selected(&mut b.1, hold).unwrap();
        assert!(b.1.transmit_discovery_intent(att).is_some() && b.1.accept_transmit(hold, att).unwrap());
        receive(&mut a, hold + 1, &probe, &FIRST); receive(&mut b, hold + 3, &emit(&mut a.0, &mut a.1, hold + 2).unwrap(), &LATER);
        if ch_cls { b.0.rebind_dscp(&mut b.1, s, 32).unwrap(); } else { b.0.refresh(&mut b.1, s).unwrap(); }
        let cur = b.0.binding(s).unwrap();
        assert!(cur.client != old.client && cur.snapshot.learned_mtu().is_none() && cur.snapshot.key().forwarding_destination().address() == IpAddr::V4(hop(11)) && (b.1.path_mtu_info(s).unwrap().unwrap().search_low, b.0.paths().path_pins(old.snapshot.path()).unwrap()) == (1024, 0));
        now = hold + 10; routed_pump(&mut a, &mut b, &mut now, &LATER); assert_eq!(read_all(&mut a, c).len(), 21400);
    }
}

#[test]
fn time_wait_replacement_and_failed_return_route_refresh_preserve_authority() {
    let (local, remote) = addresses(false);
    for (cap, rel) in [(1, false), (2, false), (1, true), (2, true)] {
        let mut cfg = config(cap); (cfg.reuse_time_wait, cfg.ipv4_options_enabled, cfg.connection.timestamps) = (true, true, false);
        let (mut a, mut b, c, old, l) = passive_pair(&cfg);
        let mut now = 10;
        b.1.shutdown(old).unwrap(); routed_pump(&mut a, &mut b, &mut now, &FIRST);
        a.1.shutdown(c).unwrap(); routed_pump(&mut a, &mut b, &mut now, &FIRST);
        b.0.trusted_decrease(now, b.0.binding(old).unwrap().snapshot.path(), 1100).unwrap();
        a.1.release(c).unwrap(); if rel { b.1.release(old).unwrap(); }
        a.0.collect(&a.1).unwrap(); b.0.collect(&b.1).unwrap();
        let retained = b.1.managed_path(old).ok(); now += 1_000_000;
        let nc = a.1.connect_with_path_provider(now, local, remote, direct_opt(&cfg), &mut a.0).unwrap();
        receive(&mut b, now + 2, &emit(&mut a.0, &mut a.1, now + 1).unwrap(), &LATER);
        let cur = b.1.connection_id(Tuple { local: remote, remote: local }).unwrap();
        if cap == 1 && !rel { assert_eq!((cur, b.0.binding_count(), b.1.managed_path(old).ok()), (old, 1, retained)); }
        else {
            let synack = emit(&mut b.0, &mut b.1, now + 3).unwrap(); assert_wire(&synack, local, &[11, 10]);
            receive(&mut a, now + 4, &synack, &FIRST); receive(&mut b, now + 6, &emit(&mut a.0, &mut a.1, now + 5).unwrap(), &[12, 13]);
            assert_eq!(b.1.accept(l).unwrap(), cur);
            b.1.write(cur, b"replacement").unwrap();
            let f = emit(&mut b.0, &mut b.1, now + 7).unwrap(); assert_wire(&f, local, &[13, 12]);
            receive(&mut a, now + 8, &f, &FIRST); assert_eq!(read_all(&mut a, nc), b"replacement");
        }
    }
    for fail in [Error::Path(path::Error::NoRoute), Error::Path(path::Error::Capacity), Error::Unsupported] {
        let mut cfg = config(3); (cfg.ipv4_options_enabled, cfg.connection.timestamps) = (true, false);
        let (mut a, mut b, c, s, _) = passive_pair(&cfg);
        let init = b.0.binding(s).unwrap();
        let mut r = b.0.paths().route(init.snapshot.key().route()).unwrap();
        if fail == Error::Path(path::Error::NoRoute) { r.destination = path::IpPrefix::new(hop(9).into(), 32).unwrap(); b.0.replace_route(init.snapshot.key().route(), r).unwrap(); b.0.refresh(&mut b.1, s).unwrap(); }
        let mut blk = Vec::new();
        if fail == Error::Path(path::Error::Capacity) { for suf in 100.. { match b.0.paths.acquire(b.0.request(remote.ip(), hop(suf).into(), None, Dscp::new(24).unwrap()).unwrap()) { Ok((cl, _)) => blk.push(cl), Err(path::Error::Capacity) => break, Err(e) => panic!("{e:?}") } } }
        let unsup = (fail == Error::Unsupported).then(|| { r.destination = path::IpPrefix::new(hop(11).into(), 32).unwrap(); r.next_hop = path::NextHop::Forwarder(ForwarderId(99)); b.0.add_route(r).unwrap() });
        let old = b.0.binding(s).unwrap(); b.0.trusted_decrease(10, old.snapshot.path(), 1100).unwrap();
        a.1.write(c, b"new route").unwrap(); receive(&mut b, 12, &emit(&mut a.0, &mut a.1, 11).unwrap(), &LATER);
        assert_eq!((b.0.rebind_dscp(&mut b.1, s, 32), b.0.binding(s).unwrap()), (Err(fail), old));
        let (att, _, frame) = selected(&mut b.1, 13).unwrap();
        assert_eq!((b.0.egress_context(&mut b.1, att).map(|_| ()), b.0.binding(s).unwrap()), (Err(fail), old));
        for cl in blk { b.0.paths.release(cl).unwrap(); }
        if let Some(u) = unsup { b.0.remove_route(u).unwrap(); }
        if fail == Error::Path(path::Error::NoRoute) { r.destination = path::IpPrefix::new(hop(11).into(), 32).unwrap(); b.0.add_route(r).unwrap(); }
        submit_ok(&mut b, 14, att, &frame, 0); b.0.rebind_dscp(&mut b.1, s, 32).unwrap();
        assert_eq!(b.0.binding(s).unwrap().snapshot.key().forwarding_destination().address(), IpAddr::V4(hop(11)));
    }
}
