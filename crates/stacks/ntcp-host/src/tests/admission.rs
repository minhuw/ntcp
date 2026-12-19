use super::common::{Side, ip_datagram, ip_meta, seal_ipv4, v4_addr};
use super::*;

struct Counting<'a> { host: &'a mut Host, prepared: usize }
impl PathProvider for Counting<'_> {
    type Error = Error;
    fn prepare(&mut self, req: PathFactoryRequest) -> Result<ntcp::PreparedFactory, Error> { self.prepared += 1; self.host.prepare(req) }
    fn commit(&mut self, p: PreparedPath, c: ConnectionId) { self.host.commit(p, c); }
    fn cancel(&mut self, p: PreparedPath) { self.host.cancel(p); }
}
fn syn(ip: IpMetadata, port: u16) -> Vec<u8> {
    let mut tcp = vec![0; 20];
    let n = ntcp::wire::encode(ip, ntcp::wire::Header { source_port: port, destination_port: 8080, sequence: 1, acknowledgment: 0, flags: ntcp::wire::SYN, ae: false, window: 1024, urgent_pointer: 0 }, &[], &[], &mut tcp).unwrap();
    tcp.truncate(n); tcp
}
fn raw_v4(ip: IpMetadata, tcp: &[u8]) -> Vec<u8> {
    let mut f = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0];
    f[2..4].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    f.extend_from_slice(&v4_addr(ip.source).octets()); f.extend_from_slice(&v4_addr(ip.destination).octets());
    seal_ipv4(&mut f); f.extend_from_slice(tcp); f
}
fn usage(h: &Host) -> (usize, usize, usize, usize) { let u = h.paths().usage(); (h.binding_count(), h.lease_count(), u.paths, u.clients) }
fn core_in(p: &mut Side, now: u64, ip: IpMetadata, tcp: &[u8]) -> (Result<ntcp::InputDisposition, ManagedError<Error>>, usize) {
    let mut prov = Counting { host: &mut p.0, prepared: 0 };
    (p.1.input_with_path_provider(now, p.2.link(), ip, 0, Ipv4Options::default(), tcp, RxPacketMetadata::default(), 12, &mut prov), prov.prepared)
}

#[test]
fn managed_passive_and_active_admission_respects_validation_and_routes() {
    for v6 in [false, true] {
        let (cfg, (local, remote)) = (config(4), addresses(v6));
        let mut b = managed(remote, 41, cfg.clone()); let (l, before) = (b.1.listen(remote, 4).unwrap(), usage(&b.0));
        for (i, src) in if v6 { ["::", "ff02::1"] } else { ["0.0.0.0", "224.0.0.1"] }.iter().enumerate() {
            let ip = ip_meta(src.parse().unwrap(), remote.ip()); let tcp = syn(ip, 40000 + i as u16);
            assert_eq!(core_in(&mut b, 1, ip, &tcp), (Ok(ntcp::InputDisposition::Dropped), 0));
            if !v6 { assert_eq!(b.0.input_ip(&mut b.1, b.2, 1, &raw_v4(ip, &tcp), RxPacketMetadata::default(), 12, None), Ok(ntcp::InputDisposition::Dropped)); }
            assert!(usage(&b.0) == before && selected(&mut b.1, 2).is_none());
        }
        let mut a = managed(local, 42, cfg.clone());
        let (id, mut now) = (a.1.connect_with_path_provider(0, local, remote, options(&cfg, 24), &mut a.0).unwrap(), 10);
        pump(&mut a, &mut b, &mut now); b.1.accept(l).unwrap();
        assert_eq!((a.1.state(id).unwrap(), b.0.binding_count()), (State::Established, 1));

        let mut b = managed(remote, 55, cfg.clone()); b.1.listen(remote, 4).unwrap();
        let r = b.0.paths().resolve(b.0.request(remote.ip(), local.ip(), None, Dscp::new(12).unwrap()).unwrap()).unwrap().key().route();
        b.0.remove_route(r).unwrap();
        let ip = ip_meta(local.ip(), remote.ip());
        assert_eq!((core_in(&mut b, 1, ip, &syn(ip, local.port())), b.0.binding_count(), b.1.listen_overflows(), b.1.listen_drops()), ((Err(ManagedError::Provider(Error::Path(path::Error::NoRoute))), 1), 0, 0, 1));

        let cfg2 = config(2); let mut a = managed(local, 61, cfg2.clone()); a.1.enable_fast_open().unwrap();
        let (unowned, before): (SocketAddr, _) = (if v6 { "[2001:db8::3]:1000" } else { "192.0.2.3:1000" }.parse().unwrap(), usage(&a.0));
        assert!(a.1.connect_with_path_provider(0, unowned, remote, options(&cfg2, 24), &mut a.0) == Err(ManagedError::Endpoint(EndpointError::InvalidAddress)) && a.1.connect_fast_open_with_path_provider(0, unowned, remote, &[1; 10], options(&cfg2, 24), None, FastOpenClientPolicy::ApplicationProtected, &mut a.0) == Err(ManagedError::Endpoint(EndpointError::InvalidAddress)) && usage(&a.0) == before && selected(&mut a.1, 1).is_none());
        let r = a.0.paths().resolve(a.0.request(local.ip(), remote.ip(), None, Dscp::new(24).unwrap()).unwrap()).unwrap().key().route();
        a.0.remove_route(r).unwrap();
        assert_eq!((a.1.connect_with_path_provider(2, local, remote, options(&cfg2, 24), &mut a.0), a.0.binding_count()), (Err(ManagedError::Provider(Error::Path(path::Error::NoRoute))), 0));
    }
}

#[test]
fn backlog_overflow_and_binding_table_collection_for_passive_opens() {
    let ((local, remote), second) = (addresses(false), SocketAddr::new(addresses(false).0.ip(), 1001));
    let make_syn = |a: &mut Side, from, cfg: &EndpointConfig, now| {
        a.1.connect_with_path_provider(now, from, remote, options(cfg, 24), &mut a.0).unwrap();
        let f = emit(&mut a.0, &mut a.1, now + 1).unwrap(); let p = ntcp_ip::parse(&f, false).unwrap(); (p.ip, p.payload.to_vec(), f)
    };
    for case in ["slots", "syn queue", "accept queue"] {
        let cfg = config(if case == "slots" { 1 } else { 4 });
        let (mut a, mut b) = (managed(local, 51, config(4)), managed(remote, 52, cfg.clone()));
        b.1.listen(remote, usize::from(case == "slots")).unwrap();
        input(&mut b.0, &mut b.1, b.2, 1, &make_syn(&mut a, local, &cfg, 0).2, 12);
        if case != "syn queue" { let mut now = 10; pump(&mut a, &mut b, &mut now); }
        let (before, (ip, tcp, f)) = (usage(&b.0), make_syn(&mut a, second, &cfg, 5000));
        assert_eq!((core_in(&mut b, 6000, ip, &tcp), b.0.input_ip(&mut b.1, b.2, 6000, &f, RxPacketMetadata::default(), 12, None), usage(&b.0), b.1.listen_overflows(), b.1.listen_drops()),
            ((Ok(ntcp::InputDisposition::Dropped), 0), Ok(ntcp::InputDisposition::Dropped), before, if case == "accept queue" { 2 } else { 0 }, 2));
    }
    let cfg = config(1);
    let (mut a, mut b) = (managed(local, 53, cfg.clone()), managed(remote, 54, cfg.clone()));
    let l = b.1.listen(remote, 1).unwrap();
    for port in [2000, 2001] { let id = b.1.connect_with_path_provider(0, SocketAddr::new(remote.ip(), port), local, options(&cfg, 12), &mut b.0).unwrap(); b.1.cancel_unsubmitted_open(id).unwrap(); }
    let frame = make_syn(&mut a, local, &cfg, 0).2;
    assert!(b.0.binding_count() == 1 && b.0.input_ip(&mut b.1, b.2, 1, &frame, RxPacketMetadata::default(), 12, None) == Ok(ntcp::InputDisposition::Processed) && b.0.binding_count() == 1);
    let mut now = 10; pump(&mut a, &mut b, &mut now); b.1.accept(l).unwrap(); assert_eq!((b.1.listen_overflows(), b.1.listen_drops()), (0, 0));

    let ip = ip_meta(local.ip(), remote.ip()); let frame = ip_datagram(ip, 6, &syn(ip, local.port()));
    for bindings in [0, 1] {
        let (mut h, mut ep, ing) = managed_limited(remote, 54, cfg.clone(), false, None, None, |p, mut l| { l.bindings = bindings; (p, l, 1) });
        ep.listen(remote, 1).unwrap();
        if bindings == 1 { let st = ep.connect_with_path_provider(0, SocketAddr::new(remote.ip(), 2000), local, options(&cfg, 12), &mut h).unwrap(); ep.cancel_unsubmitted_open(st).unwrap(); assert_eq!(h.binding_count(), 1); }
        let res = h.input_ip(&mut ep, ing, 1, &frame, RxPacketMetadata::default(), 12, None);
        if bindings == 0 { assert_eq!((res, h.binding_count()), (Err(Error::Capacity), 0)); } else {
            let ch = ep.connection_id(Tuple { local: remote, remote: local }).unwrap();
            assert!(res == Ok(ntcp::InputDisposition::Processed) && h.binding(ch).is_ok() && h.collect_visits == 1);
        }
    }
}
