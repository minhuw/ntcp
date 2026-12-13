// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::TestDir;
use crate::test_support::{MockIo, MockIoState, eth_frame, ipv4_packet, ipv6_packet, run_child, sockaddr_v4};
use ntcp_host::path;

#[path = "runtime_managed_io_tests.rs"]
mod scheduled;

fn native(v6: bool, last: u8, slots: usize) -> (Owner, Arc<Mutex<MockIoState>>) {
    native_output(v6, last, slots, if v6 { 1280 } else { 1100 }, false, false)
}
fn native_output(v6: bool, last: u8, slots: usize, mtu: u32, gso: bool, shared: bool) -> (Owner, Arc<Mutex<MockIoState>>) {
    let local: IpAddr = if v6 { format!("2001:db8::{last}") } else { format!("10.73.0.{last}") }.parse().unwrap();
    let mut cfg = SocketConfig::new("external", local);
    cfg.io.prefix = Some(if v6 { 64 } else { 24 });
    cfg.tcp.max_connections = slots;
    cfg.tcp.reuse_time_wait = true;
    cfg.io.egress_capacity = slots.min(2);
    cfg.io.gso = gso.then_some(ntcp::GsoLimits { max_bytes: 8192, max_segments: 8 });
    (cfg.tcp.connection.timestamps, cfg.tcp.connection.delayed_ack_us) = (false, 0);
    let state = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet),
        mtu: Some(mtu),
        max_packet_len: Some(2048),
        zero_copy: shared.then_some(ntcp_io::ZeroCopyCapabilities { max_payload_segments: 8, max_packet_len: 2048 }),
        zc_flatten_to_sent: true,
        tx_ts_caps: TimestampCapabilities { tx_software: true, tx_hardware: true, tx_completion_capacity: 0, ..Default::default() },
        enforce_ts_capacity: true,
        ..Default::default()
    }));
    let mut owner = Owner::external_backend(&cfg, crate::EthernetPacketIo {
        io: Box::new(MockIo(state.clone())), local_mac: [2; 6], next_hop_mac: Some([4; 6]),
    }).unwrap();
    owner.test_now = Some(1000);
    assert!(state.lock().unwrap().mtu_queries >= 2);
    assert_eq!(owner.endpoint.managed_context(), Some(owner.host.as_ref().unwrap().paths().context()));
    let u = owner.host.as_ref().unwrap().paths().usage();
    assert_eq!((u.links, u.sources, u.source_owners, u.routes), (1, 1, 1, 1));
    assert_eq!(owner.host.as_ref().unwrap().paths().link(owner.ports[0].ingress.unwrap().link()).unwrap().mtu, mtu);
    (owner, state)
}
fn connection(owner: &Owner, socket: u64) -> ConnectionId {
    let Handle::Connection(cid) = owner.sockets[&socket].handle else { panic!() };
    cid
}
fn flush(from: &mut Owner, to: &mut Owner, wire: &Arc<Mutex<MockIoState>>) -> Vec<Vec<u8>> {
    from.service_egress().unwrap();
    let pkts: Vec<_> = wire.lock().unwrap().sent.drain(..).collect();
    for p in &pkts { to.input_ip_metadata(ntcp_ethernet::parse_ethernet(p).unwrap().payload, Default::default(), None); }
    from.events();
    to.events();
    pkts
}
fn exchange(a: &mut Owner, b: &mut Owner, wa: &Arc<Mutex<MockIoState>>, wb: &Arc<Mutex<MockIoState>>) {
    for _ in 0..32 {
        if flush(a, b, wa).is_empty() && flush(b, a, wb).is_empty() { return; }
    }
    panic!("native wire did not quiesce");
}
fn class(o: &mut Owner, s: u64, value: i32) -> Result<Reply> {
    let (lvl, opt) = if o.local.is_ipv4() { (IPPROTO_IP, IP_TOS) } else { (IPPROTO_IPV6, IPV6_TCLASS) };
    o.execute(s, Op::Set(lvl, opt, value))
}
fn listener(o: &mut Owner) -> u64 {
    let s = new(o, SOCK_NONBLOCK);
    class(o, s, 48).unwrap();
    o.execute(s, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap();
    let bl = o.defaults.max_connections.min(4) as i32;
    o.execute(s, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, bl)).unwrap();
    o.execute(s, Op::Listen(bl)).unwrap();
    s
}
fn with_ipv4_options(packet: &[u8], options: &[u8]) -> Vec<u8> {
    let mut ip = packet.to_vec();
    ip.splice(20..20, options.iter().copied());
    ip[0] = 0x45 + (options.len() / 4) as u8;
    let len = ip.len() as u16;
    ip[2..4].copy_from_slice(&len.to_be_bytes());
    ip[10..12].fill(0);
    let csum = ntcp_ip_common::checksum(&ip[..20 + options.len()]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip
}
fn utc_read() -> Option<i128> {
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let st = unsafe { libc::adjtimex(&mut tx) };
    let s = tx.status;
    let err = s & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0
        || (s & (libc::STA_PPSFREQ | libc::STA_PPSTIME) != 0 && s & libc::STA_PPSSIGNAL == 0)
        || s & (libc::STA_PPSTIME | libc::STA_PPSJITTER) == libc::STA_PPSTIME | libc::STA_PPSJITTER
        || (s & libc::STA_PPSFREQ != 0 && s & (libc::STA_PPSWANDER | libc::STA_PPSERROR) != 0);
    if st == -1 || err || matches!(st, libc::TIME_ERROR | libc::TIME_OOP) || !(0..=16_000_000).contains(&tx.maxerror) {
        return None;
    }
    let unit = if s & libc::STA_NANO != 0 { 1 } else { 1000 };
    Some(i128::from(tx.time.tv_sec) * 1_000_000_000 + i128::from(tx.time.tv_usec) * unit)
}
fn standard_time(value: u32, before: Option<i128>, after: Option<i128>) -> bool {
    const DAY: i128 = 86_400_000;
    if value & 0x8000_0000 != 0 { return false; }
    let (Some(b), Some(a)) = (before, after) else { panic!("unmarked time {value} without healthy clock bracket"); };
    let (first, last) = (b.div_euclid(1_000_000), a.div_euclid(1_000_000));
    let off = (i128::from(value) - first).rem_euclid(DAY);
    assert!(i128::from(value) < DAY && off <= last - first, "unmarked time {value} outside {first}..={last}");
    true
}

#[test]
fn managed_native_startup_cancel_paths_identity_and_failure_isolation() {
    // Startup refuses missing/failed/tiny physical MTU.
    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(10, 73, 0, 2));
    cfg.io.prefix = Some(24);
    for (mtu, err, exp) in [(None, None, EOPNOTSUPP), (Some(1500), Some(ENODEV), ENODEV), (Some(67), None, EINVAL)] {
        let st = Arc::new(Mutex::new(MockIoState { mtu, mtu_error: err, ..Default::default() }));
        let res = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(MockIo(st.clone())), local_mac: [2; 6], next_hop_mac: Some([4; 6]) });
        assert!(res.err() == Some(exp) && st.lock().unwrap().sent.is_empty());
    }

    // Factory cancel rejects reserved & submitted SYNs.
    let (mut o, _) = native(false, 2, 1);
    let s = new(&mut o, SOCK_NONBLOCK);
    assert_eq!(o.execute(s, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let (cid, bnd) = (connection(&o, s), o.host.as_ref().unwrap().binding(connection(&o, s)).unwrap());
    let mut buf = [0; 2048];
    let (_, att) = o.endpoint.poll_reserved_transmit(o.now(), &mut buf, BUDGET).unwrap();
    assert_eq!(o.endpoint.cancel_unsubmitted_open(cid), Err(EndpointError::OutputReserved));
    o.endpoint.accept_transmit(o.now(), att.unwrap()).unwrap();
    assert!(o.endpoint.cancel_unsubmitted_open(cid).is_err() && o.endpoint.connection_exists(cid) && o.host.as_ref().unwrap().binding(cid).unwrap() == bnd);

    // Ordinary, MSG_FASTOPEN, deferred TFO, and hidden passive child use selected outgoing path.
    for (v6, mode) in [(false, 0), (true, 0), (false, 1), (true, 2)] {
        let ((mut a, wa), (mut b, wb)) = (native(v6, 2, 4), native(v6, 3, 4));
        assert_ne!(a.endpoint.managed_context(), b.endpoint.managed_context());
        let (l, remote) = (listener(&mut b), SocketAddr::new(b.local, 8080));
        if mode == 2 {
            let warm = new(&mut a, SOCK_NONBLOCK);
            a.execute(warm, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
            assert_eq!(a.execute(warm, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
            exchange(&mut a, &mut b, &wa, &wb);
            b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap();
            assert!(a.endpoint.has_fast_open_cookie(a.now(), a.local, b.local).unwrap());
        }
        let (c, data) = (new(&mut a, SOCK_NONBLOCK), [7u8; 2000]);
        class(&mut a, c, 96).unwrap();
        match mode {
            0 => assert_eq!(a.execute(c, Op::Connect(remote)).unwrap_err(), EINPROGRESS),
            1 => {
                b.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap();
                a.execute(c, Op::SetFastOpenClientPolicy(Some((remote, FastOpenClientPolicy::ApplicationProtected)))).unwrap();
                let r = a.execute(c, Op::SendTo(vec![(data.as_ptr() as usize, data.len())], MSG_FASTOPEN, Some(remote), None));
                assert!(r.is_ok() || r.unwrap_err() == EINPROGRESS);
            }
            _ => {
                a.execute(c, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
                a.execute(c, Op::Connect(remote)).unwrap();
                assert!(matches!(a.sockets[&c].handle, Handle::Fresh) && host(&a).binding_count() == 1);
                a.execute(c, Op::Send(vec![(data.as_ptr() as usize, data.len())], 0)).unwrap();
            }
        }
        let cid = connection(&a, c);
        let (bnd, mtu, info) = (host(&a).binding(cid).unwrap(), if v6 { 1280 } else { 1100 }, tinfo(&a, cid));
        assert_eq!((a.endpoint.managed_path(cid).unwrap().binding, bnd.snapshot.key().dscp().value(), bnd.snapshot.key().next_hop(), bnd.snapshot.first_hop_mtu()),
            (bnd, 24, path::ResolvedNextHop::Forwarder(path::ForwarderId(1)), mtu));
        let segs = if info.mss > 2190 { 2 } else if info.mss > 1095 { 3 } else { 4 };
        assert!(info.mss <= mtu - if v6 { 60 } else { 40 } && info.cwnd == segs * info.mss);
        let syns = flush(&mut a, &mut b, &wa);
        let ip = crate::ip::parse(&syns[0][14..]).unwrap();
        assert!(syns.len() == 1 && ip.traffic_class >> 2 == 24 && ip.payload.len() + crate::ip::header_len(a.local) <= mtu as usize);
        if mode != 0 { assert!(!ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload.is_empty()); }
        let child = b.endpoint.connection_id(ntcp::Tuple { local: remote, remote: a.endpoint.tuple(cid).unwrap().local }).unwrap();
        assert_eq!((b.endpoint.state(child), b.endpoint.received_dscp(child).unwrap()), (Ok(ntcp::State::SynReceived), Some(24)));
        let cbnd = host(&b).binding(child).unwrap();
        assert_eq!((cbnd.snapshot.key().dscp().value(), b.endpoint.managed_path(child).unwrap().binding), (12, cbnd));
        assert_eq!(crate::ip::parse(&flush(&mut b, &mut a, &wb)[0][14..]).unwrap().traffic_class >> 2, 12);
        exchange(&mut a, &mut b, &wa, &wb);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!((connection(&b, srv), host(&b).binding(child).unwrap().client), (child, cbnd.client));
    }

    // Shared path identity, live class rebind, atomic ENETUNREACH rollback.
    for v6 in [false, true] {
        let (mut o, _) = native(v6, 2, 2);
        let remote = SocketAddr::new(if v6 { "2001:db8::3" } else { "10.73.0.3" }.parse().unwrap(), 8080);
        let ss = [new(&mut o, SOCK_NONBLOCK), new(&mut o, SOCK_NONBLOCK)];
        for s in ss { class(&mut o, s, 96).unwrap(); assert_eq!(o.execute(s, Op::Connect(remote)).unwrap_err(), EINPROGRESS); }
        let (c0, c1) = (connection(&o, ss[0]), connection(&o, ss[1]));
        let (ba, bb) = (host(&o).binding(c0).unwrap(), host(&o).binding(c1).unwrap());
        assert!(ba.snapshot.path() == bb.snapshot.path() && ba.client != bb.client && host(&o).paths().path_pins(ba.snapshot.path()) == Ok(2));
        class(&mut o, ss[0], 100).unwrap();
        let rb = host(&o).binding(c0).unwrap();
        assert!(rb.snapshot.path() != bb.snapshot.path() && o.endpoint.managed_path(c0).unwrap().binding == rb && host(&o).binding(c1).unwrap() == bb);
        let opts = o.connection_options.clone();
        host_mut(&mut o).remove_route(rb.snapshot.key().route()).unwrap();
        assert_eq!(class(&mut o, ss[0], 104).unwrap_err(), ENETUNREACH);
        assert_eq!((host(&o).binding(c0).unwrap(), o.endpoint.managed_path(c0).unwrap().binding, &o.connection_options, o.sockets[&ss[0]].wire_tos(o.local), host(&o).paths().usage().clients),
            (rb, rb, &opts, 100, 2));
    }

    // Repeated constructor/option/capacity failures leak nothing.
    let (mut o, _) = native(false, 2, 1);
    let (s, local, remote): (_, SocketAddr, SocketAddr) = (new(&mut o, SOCK_NONBLOCK), "10.73.0.2:40000".parse().unwrap(), "10.73.0.3:8080".parse().unwrap());
    for _ in 0..8 {
        o.sockets.get_mut(&s).unwrap().send_capacity = 0;
        assert!(o.start_connection(s, local, ports::Binding::Bound, remote, None, None).is_err());
        o.sockets.get_mut(&s).unwrap().send_capacity = 65536;
        o.sockets.get_mut(&s).unwrap().user_timeout_ms = -1;
        assert_eq!(o.start_connection(s, local, ports::Binding::Bound, remote, None, None), Err(EINVAL));
        assert!(matches!(o.sockets[&s].handle, Handle::Fresh) && o.host.as_ref().unwrap().binding_count() == 0 && o.host.as_ref().unwrap().paths().usage().clients == 0);
        o.sockets.get_mut(&s).unwrap().user_timeout_ms = 0;
    }
    o.start_connection(s, local, ports::Binding::Bound, remote, None, None).unwrap();
    let (cid, prep) = (connection(&o, s), o.host.as_ref().unwrap().binding(connection(&o, s)).unwrap());
    for _ in 0..8 {
        let other = new(&mut o, SOCK_NONBLOCK);
        assert_eq!(o.start_connection(other, SocketAddr::new(o.local, 40001), ports::Binding::Bound, remote, None, None), Err(ENOBUFS));
        o.execute(other, Op::Close).unwrap();
        assert_eq!((o.host.as_ref().unwrap().binding(cid).unwrap(), o.host.as_ref().unwrap().paths().usage().clients), (prep, 1));
    }
}

#[test]
fn managed_native_capacity_time_wait_final_output_and_freebind_rules() {
    // Live class capacity failure preserves socket/core/client/dirty stamp.
    let (mut o, _) = native(false, 2, 1);
    let (prev, ing) = (o.host.as_ref().unwrap(), o.ports[0].ingress.unwrap());
    let (rx, link) = (prev.receive_capabilities(ing).unwrap(), prev.paths().link(ing.link()).unwrap());
    let (mut paths, limits) = ntcp_host::managed_limits(&o.defaults, 1, 1, 1, 1, 1).unwrap();
    paths.paths = 1;
    let mut id_bytes = [0; 8];
    ports::fill(&mut id_bytes).unwrap();
    let mut host = ntcp_host::Host::new(path::ContextId::new(u64::from_ne_bytes(id_bytes)), paths, limits, o.endpoint.caller_timebase(), [1; 16]).unwrap();
    let ing = host.register_link(link.interface, link.mtu, rx, ntcp_host::Forwarding::Forwarder(path::ForwarderId(1))).unwrap();
    host.register_source(path::ScopedAddress::new(o.local, None).unwrap(), ing.link()).unwrap();
    host.add_route(path::Route { destination: path::IpPrefix::new(Ipv4Addr::UNSPECIFIED.into(), 0).unwrap(), source: None, dscp: None, link: ing.link(), next_hop: path::NextHop::Forwarder(path::ForwarderId(1)), metric: 0 }).unwrap();
    o.endpoint = Endpoint::new(o.defaults.clone(), [42; 32], 0, |_| true).unwrap();
    host.attach(&mut o.endpoint).unwrap();
    (o.host, o.ports[0].ingress) = (Some(host), Some(ing));
    let s = new(&mut o, SOCK_NONBLOCK);
    class(&mut o, s, 96).unwrap();
    assert_eq!(o.execute(s, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let cid = connection(&o, s);
    let before = o.host.as_ref().unwrap().binding(cid).unwrap();
    o.host.as_mut().unwrap().trusted_decrease(1000, before.snapshot.path(), 1000).unwrap();
    let (dirty, opts, tr) = (o.host.as_ref().unwrap().paths().snapshot(before.client).unwrap(), o.connection_options.clone(), o.endpoint.transport_info(cid).unwrap());
    for _ in 0..8 {
        assert_eq!(class(&mut o, s, 100).unwrap_err(), ENOBUFS);
        assert_eq!((o.sockets[&s].wire_tos(o.local), &o.connection_options, o.host.as_ref().unwrap().binding(cid).unwrap(), o.endpoint.managed_path(cid).unwrap().binding, o.endpoint.transport_info(cid).unwrap()),
            (96, &opts, before, before, tr));
        assert_eq!((o.host.as_ref().unwrap().paths().snapshot(before.client).unwrap(), o.host.as_ref().unwrap().paths().is_dirty(before.client), o.host.as_ref().unwrap().paths().usage().clients), (dirty, Ok(true), 1));
    }

    // TIME-WAIT replacement capacity keeps old binding and cancels provisional when full.
    for (cap, released) in [(1, false), (2, false), (1, true), (2, true)] {
        let ((mut a, wa), (mut b, wb)) = (native(false, 2, cap), native(false, 3, cap));
        let (l, c, remote) = (listener(&mut b), new(&mut a, SOCK_NONBLOCK), SocketAddr::new(b.local, 8080));
        assert_eq!(a.execute(c, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b, &wa, &wb);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        let (old, peer) = (connection(&b, srv), connection(&a, c));
        let local = a.endpoint.tuple(peer).unwrap().local;
        b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap(); exchange(&mut a, &mut b, &wa, &wb);
        a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); exchange(&mut a, &mut b, &wa, &wb);
        assert_eq!(b.endpoint.state(old), Ok(ntcp::State::TimeWait));
        if released { b.endpoint.release(old).unwrap(); b.remove_socket(srv); }
        a.endpoint.release(peer).unwrap(); a.remove_socket(c); a.service_egress().unwrap();
        a.collect_paths().unwrap(); b.collect_paths().unwrap();
        let ret = b.host.as_ref().unwrap().binding(old).ok();
        assert!(ret.is_none() == released && b.endpoint.time_wait_connections() == 1);
        (a.test_now, b.test_now) = (Some(1_001_000), Some(1_001_000));
        let next = new(&mut a, SOCK_NONBLOCK);
        a.start_connection(next, local, ports::Binding::Bound, remote, None, None).unwrap();
        flush(&mut a, &mut b, &wa);
        assert_eq!(b.host.as_ref().unwrap().binding(old).ok(), ret);
        let cur = b.endpoint.connection_id(ntcp::Tuple { local: remote, remote: local }).unwrap();
        if cap == 1 && !released {
            assert_eq!((cur, b.host.as_ref().unwrap().binding_count(), b.host.as_ref().unwrap().paths().usage().clients), (old, 1, 1));
        } else {
            assert!(cur != old && b.host.as_ref().unwrap().binding_count() == 1 + usize::from(!released));
            exchange(&mut a, &mut b, &wa, &wb);
            let acc = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            assert_eq!(connection(&b, acc), cur);
        }
    }

    // Released final RST pins binding until accepted.
    let ((mut a, wa), (mut b, wb)) = (native(false, 2, 1), native(false, 3, 1));
    listener(&mut b);
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &wa, &wb);
    let (cid, bnd) = (connection(&a, c), a.host.as_ref().unwrap().binding(connection(&a, c)).unwrap());
    assert!(a.endpoint.cancel_unsubmitted_open(cid).is_err());
    a.endpoint.abort(cid).unwrap(); a.endpoint.release(cid).unwrap(); a.remove_socket(c); a.collect_paths().unwrap();
    assert!(a.endpoint.connection_exists(cid) && a.host.as_ref().unwrap().binding(cid).unwrap() == bnd);
    let mut buf = [0; 2048];
    let (poll, att) = a.endpoint.poll_reserved_transmit(a.now(), &mut buf, BUDGET).unwrap();
    let pkt = poll.packet.unwrap();
    assert!(pkt.connection == Some(cid) && ntcp::wire::parse(pkt.ip, &buf[..pkt.len]).unwrap().header.flags & ntcp::wire::RST != 0);
    a.collect_paths().unwrap();
    assert_eq!(a.host.as_ref().unwrap().binding_count(), 1);
    a.endpoint.accept_transmit(a.now(), att.unwrap()).unwrap();
    assert!(!a.endpoint.connection_exists(cid));
    a.collect_paths().unwrap();
    assert_eq!((a.host.as_ref().unwrap().binding_count(), a.host.as_ref().unwrap().paths().usage().clients), (0, 0));

    // Nonlocal freebind returns EINVAL across connect/TFO/deferred; unrouted source returns ENETUNREACH.
    let (remote, nonlocal): (SocketAddr, SocketAddr) = ("10.73.0.3:18000".parse().unwrap(), "198.51.100.17:18000".parse().unwrap());
    for mode in 0..3 {
        let (mut a, w) = native(false, 2, 4);
        let id = new(&mut a, SOCK_NONBLOCK);
        a.execute(id, Op::Set(IPPROTO_IP, IP_FREEBIND, 1)).unwrap();
        a.execute(id, Op::Bind(nonlocal)).unwrap();
        let data = [7u8; 100];
        let res = match mode {
            0 => a.execute(id, Op::Connect(remote)),
            1 => a.execute(id, Op::SendTo(vec![(data.as_ptr() as usize, data.len())], MSG_FASTOPEN, Some(remote), None)),
            _ => {
                a.execute(id, Op::SetFastOpenClientPolicy(Some((remote, FastOpenClientPolicy::ApplicationProtected)))).unwrap();
                a.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
                a.execute(id, Op::Connect(remote)).unwrap();
                assert!(a.sockets[&id].deferred_peer.is_some());
                a.execute(id, Op::Send(vec![(data.as_ptr() as usize, data.len())], 0))
            }
        };
        assert_eq!(res.map(|_| 0).unwrap_or_else(|e| e), EINVAL);
        assert_eq!(a.host.as_ref().unwrap().binding_count(), 0);
        a.service_egress().unwrap();
        assert!(w.lock().unwrap().sent.is_empty());
    }
    let (mut a, w) = native(false, 2, 4);
    let h = a.host.as_mut().unwrap();
    let src = h.paths().sources().next().unwrap().0;
    let rt = h.paths().resolve(path::PathRequest { source: src, destination: path::ScopedAddress::new(remote.ip(), None).unwrap(), dscp: path::Dscp::new(0).unwrap() }).unwrap().key().route();
    h.remove_route(rt).unwrap();
    let s = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(s, Op::Connect(remote)).unwrap_err(), ENETUNREACH);
    assert!(a.host.as_ref().unwrap().binding_count() == 0 && w.lock().unwrap().sent.is_empty());
}

#[cfg(feature = "linux")]
#[test]
fn managed_native_public_rust_fast_open_helper_and_fd_alias_use_production_attach() {
    if !run_child("runtime::backend::tests::managed::managed_native_public_rust_fast_open_helper_and_fd_alias_use_production_attach", "NTCP_MANAGED_FACTORY_CHILD") {
        return;
    }
    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(10, 73, 0, 2));
    cfg.io.prefix = Some(24);
    let (io, state) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1100);
    state.lock().unwrap().max_packet_len = Some(2048);
    let st = state.clone();
    crate::configure_with_packet_io(cfg, move || Ok(crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })).unwrap();
    unsafe {
        let fd = crate::ntcp_managed_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        let alias = crate::dup(fd);
        assert!(fd >= 0 && alias >= 0 && crate::close(fd) == 0);
        crate::set_fast_open_client_policy(alias, Some(("10.73.0.3:8080".parse().unwrap(), FastOpenClientPolicy::ApplicationProtected))).unwrap();
        let tos = 96i32;
        assert_eq!(crate::setsockopt(alias, IPPROTO_IP, IP_TOS, (&tos as *const i32).cast(), 4), 0);
        let addr = sockaddr_v4(Ipv4Addr::new(10, 73, 0, 3), 8080);
        let data = [7u8; 2000];
        let sent = crate::ntcp_managed_sendto(alias, data.as_ptr().cast(), data.len(), MSG_FASTOPEN | MSG_DONTWAIT, (&addr as *const sockaddr_in).cast(), 16);
        assert!(sent > 0 || (sent == -1 && errno() == EINPROGRESS));
        for _ in 0..200 {
            if !st.lock().unwrap().sent.is_empty() { break; }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let mut w = st.lock().unwrap();
        assert!(w.mtu_queries >= 2);
        let frame = w.sent.pop_front().expect("SYN");
        let eth = ntcp_ethernet::parse_ethernet(&frame).unwrap();
        let ip = crate::ip::parse(eth.payload).unwrap();
        let tcp = ntcp::wire::parse(ip.ip, ip.payload).unwrap();
        assert!(eth.destination == [4; 6] && ip.traffic_class >> 2 == 24 && eth.payload.len() <= 1100);
        assert!(tcp.header.flags & ntcp::wire::SYN != 0 && !tcp.payload.is_empty() && tcp.payload.len() <= 1100 - 80);
        drop(w);
        assert_eq!(crate::close(alias), 0);
    }
}

// --- Native Ethernet ingress / reassembly / Echo / SRH ICMP (folded from runtime_ingress_tests.rs) ---

const UNICAST: [u8; 6] = [2; 6];
const BROADCAST: [u8; 6] = [0xff; 6];

fn peer_ip(v6: bool) -> IpAddr { if v6 { "2001:db8::9" } else { "10.73.0.9" }.parse().unwrap() }
fn eth_padded(dst: [u8; 6], v6: bool, pkt: &[u8]) -> Vec<u8> {
    let mut f = eth_frame(dst, [4; 6], if v6 { 0x86dd } else { 0x0800 }, pkt);
    f.resize(f.len().max(60), 0);
    f
}
fn echo_req(ip: ntcp::IpMetadata, data: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 8 + data.len()];
    msg[8..].copy_from_slice(data);
    let n = ntcp_icmp::encode_echo(ip, ntcp_icmp::EchoKind::Request, 0x7a7a, 3, &mut msg, data.len()).unwrap();
    match (ip.source, ip.destination) {
        (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 1, 0, true, 64, &msg[..n]),
        (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 58, 0, 64, &msg[..n]),
        _ => panic!(),
    }
}
fn fragments(packet: &[u8], id: u32, chunk: usize) -> Vec<Vec<u8>> {
    let v6 = packet[0] >> 4 == 6;
    let p = crate::ip::parse(packet).unwrap();
    (0..p.payload.len()).step_by(chunk).map(|off| {
        let piece = &p.payload[off..p.payload.len().min(off + chunk)];
        let mut out = vec![0; 64 + piece.len()];
        let n = if v6 {
            ntcp_ip6::Fragmenter::new(ntcp_ip6::Header { ip: p.ip, hop_limit: 64, dscp: 0, ecn: 0 }, p.protocol, id, p.payload.len())
                .unwrap().encode(&mut out, off, piece).unwrap()
        } else {
            ntcp_ip::Fragmenter::new(ntcp_ip::Header { ip: p.ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, p.protocol, id as u16, p.payload.len(), 0)
                .unwrap().encode(&mut out, off, piece).unwrap()
        };
        out.truncate(n);
        out
    }).collect()
}
fn deliver_rx(o: &mut Owner, w: &Arc<Mutex<MockIoState>>, frames: &[Vec<u8>]) {
    for f in frames { w.lock().unwrap().push_rx(f.clone()); }
    o.receive_batch(&mut vec![0; 65549]).unwrap();
    o.events();
}
fn sent_icmp(w: &Arc<Mutex<MockIoState>>) -> Vec<(ntcp::IpMetadata, Vec<u8>)> {
    w.lock().unwrap().sent.drain(..).filter_map(|f| {
        let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
        assert_eq!((eth.destination, eth.source), ([4; 6], [2; 6]));
        if eth.payload[0] >> 4 == 6 {
            let p = ntcp_ip6::parse(eth.payload).unwrap();
            (p.protocol == 58).then(|| (p.ip, p.payload.to_vec()))
        } else {
            let p = ntcp_ip::parse(eth.payload, false).unwrap();
            assert_eq!(eth.payload[6] & 0x40, 0x40);
            (p.protocol == 1).then(|| (p.ip, p.payload.to_vec()))
        }
    }).collect()
}

#[test]
fn native_ethernet_ingress_reassembly_echo_options_extensions_and_srh() {
    // Fragmented & whole Echo Requests, reassembly expiry respecting broadcast, fragmented TCP retention.
    for v6 in [false, true] {
        let (mut a, wire) = native(v6, 2, 2);
        let to_us = ntcp::IpMetadata { source: peer_ip(v6), destination: a.local };
        let data: Vec<u8> = (0..1000).map(|n| (n * 7) as u8).collect();
        let req = echo_req(to_us, &data);
        let frames: Vec<_> = fragments(&req, 41, 504).iter().rev().map(|p| eth_padded(UNICAST, v6, p)).collect();
        assert_eq!(frames.len(), 2);
        deliver_rx(&mut a, &wire, &frames);
        assert_eq!((a.host.as_ref().unwrap().reassembly_counters().completed, a.host.as_ref().unwrap().icmp_output_pending()), (1, 1));
        a.service_egress().unwrap();
        let sent = sent_icmp(&wire);
        assert!(sent.len() == 1 && sent[0].0 == ntcp::IpMetadata { source: a.local, destination: peer_ip(v6) });
        let reply = ntcp_icmp::decode_echo(sent[0].0, &sent[0].1).unwrap();
        assert_eq!((reply.kind, reply.identifier, reply.sequence, reply.data), (ntcp_icmp::EchoKind::Reply, 0x7a7a, 3, &data[..]));
        deliver_rx(&mut a, &wire, &[eth_padded(UNICAST, v6, &echo_req(to_us, &[1; 8]))]);
        a.service_egress().unwrap();
        assert_eq!((sent_icmp(&wire).len(), a.host.as_ref().unwrap().icmp_output_counters().echo_replies), (1, 2));

        // Reassembly timeout emits ICMP error only for unicast, not broadcast.
        let (mut a, wire) = native(v6, 2, 2);
        let to_us = ntcp::IpMetadata { source: peer_ip(v6), destination: a.local };
        let req = echo_req(to_us, &[5; 1000]);
        let zero = |id| fragments(&req, id, 504).remove(0);
        deliver_rx(&mut a, &wire, &[eth_padded(BROADCAST, v6, &zero(51)), eth_padded(UNICAST, v6, &zero(52))]);
        a.service_egress().unwrap();
        assert!(sent_icmp(&wire).is_empty());
        a.test_now = Some(1000 + 61 * a.endpoint.caller_timebase().units_per_second);
        a.service_egress().unwrap();
        assert_eq!(a.host.as_ref().unwrap().reassembly_counters().expired, 2);
        let sent = sent_icmp(&wire);
        let q = zero(52);
        assert!(sent.len() == 1 && sent[0].0.destination == peer_ip(v6) && sent[0].1[..2] == if v6 { [3, 1] } else { [11, 1] } && sent[0].1[8..8 + q.len()] == q[..]);

        // Fragmented TCP is retained only once complete behind reserved output.
        let ((mut a, wa), (mut b, wb)) = (native(v6, 2, 2), native(v6, 3, 2));
        let (l, c) = (listener(&mut b), new(&mut a, SOCK_NONBLOCK));
        assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b, &wa, &wb);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        b.execute(srv, Op::Write(vec![0x42; 900])).unwrap();
        b.service_egress().unwrap();
        let seg: Vec<_> = wb.lock().unwrap().sent.drain(..).collect();
        let raw_ip = ntcp_ethernet::parse_ethernet(&seg[0]).unwrap().payload.to_vec();
        let ip_len = if v6 { 40 + usize::from(u16::from_be_bytes([raw_ip[4], raw_ip[5]])) } else { usize::from(u16::from_be_bytes([raw_ip[2], raw_ip[3]])) };
        a.execute(c, Op::Write(vec![1; 100])).unwrap();
        wa.lock().unwrap().block = true;
        a.service_egress().unwrap();
        let id = connection(&a, c);
        assert!(a.endpoint.is_output_reserved(id));
        let frames: Vec<_> = fragments(&raw_ip[..ip_len], 61, 256).iter().map(|p| eth_padded(UNICAST, v6, p)).collect();
        deliver_rx(&mut a, &wa, &frames[..frames.len() - 1]);
        assert!(!a.egress.as_ref().unwrap().retained_rx(id));
        deliver_rx(&mut a, &wa, &frames[frames.len() - 1..]);
        assert!(a.egress.as_ref().unwrap().retained_rx(id));
        wa.lock().unwrap().block = false;
        a.test_now = Some(a.now() + 2000);
        a.service_egress().unwrap();
        a.receive_batch(&mut vec![0; 65549]).unwrap();
        a.events();
        assert!(!a.endpoint.is_output_reserved(id) && !a.egress.as_ref().unwrap().retained_rx(id));
        assert_eq!((a.execute(c, Op::Read(2000)).unwrap().bytes, a.host.as_ref().unwrap().reassembly_counters().completed), (vec![0x42; 900], 1));
    }

    // IPv4 Echo Reply records RR & Timestamp once; source-routed request refused without sampling clock.
    let (mut a, wire) = native(false, 2, 2);
    let IpAddr::V4(local) = a.local else { unreachable!() };
    let req = echo_req(ntcp::IpMetadata { source: peer_ip(false), destination: a.local }, &[3; 32]);
    let opts = [7, 7, 4, 0, 0, 0, 0, 68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let before = utc_read();
    deliver_rx(&mut a, &wire, &[eth_padded(UNICAST, false, &with_ipv4_options(&req, &opts))]);
    let after = utc_read();
    assert_eq!(a.ipv4_clock.acquisitions, 1);
    a.service_egress().unwrap();
    let frames: Vec<_> = wire.lock().unwrap().sent.drain(..).collect();
    let ip = ntcp_ethernet::parse_ethernet(&frames[0]).unwrap().payload;
    assert_eq!((frames.len(), ip[0], &ip[20..23], &ip[23..27], &ip[27..31], &ip[35..40]),
        (1, 0x45 + 5, &[7, 7, 8][..], &local.octets()[..], &[68, 12, 9, 0][..], &[0; 5][..]));
    let time = u32::from_be_bytes(ip[31..35].try_into().unwrap());
    if !standard_time(time, before, after) { assert_eq!(time, 0x8000_0000 | (a.now() / 1000) as u32); }
    let rep = ntcp_icmp::decode_echo(ntcp::IpMetadata { source: a.local, destination: peer_ip(false) }, &ip[40..]).unwrap();
    assert_eq!((rep.kind, rep.data), (ntcp_icmp::EchoKind::Reply, &[3; 32][..]));
    let mut routed = vec![131, 7, 8, 192, 0, 2, 9];
    routed.extend_from_slice(&opts[..19]);
    routed.resize(28, 0);
    deliver_rx(&mut a, &wire, &[eth_padded(UNICAST, false, &with_ipv4_options(&req, &routed))]);
    a.service_egress().unwrap();
    let h = a.host.as_ref().unwrap();
    let c = h.icmp_output_counters();
    assert!(sent_icmp(&wire).is_empty() && (c.echo_replies, c.unauthorized_routes, h.icmp_output_pending(), a.ipv4_clock.acquisitions) == (1, 0, 0, 1));

    // IPv6 Destination Options Parameter Problem, broadcast code-2 exception, physical truncation, and padded echo.
    let (mut a, wire) = native(true, 2, 2);
    let to_us = ntcp::IpMetadata { source: peer_ip(true), destination: a.local };
    let req = echo_req(to_us, &[5; 16]);
    let with_dst_opts = |pkt: &[u8], opts: &[u8]| {
        let mut hdr = vec![pkt[6], 0];
        hdr.extend_from_slice(opts);
        hdr.resize(hdr.len().div_ceil(8) * 8, 0);
        hdr[1] = (hdr.len() / 8 - 1) as u8;
        let mut ip = pkt[..40].to_vec();
        ip.extend_from_slice(&hdr);
        ip.extend_from_slice(&pkt[40..]);
        ip[6] = 60;
        let plen = (ip.len() - 40) as u16;
        ip[4..6].copy_from_slice(&plen.to_be_bytes());
        ip
    };
    let (report, unless) = (with_dst_opts(&req, &[0x9e, 0]), with_dst_opts(&req, &[0xde, 0]));
    let mut probs = |frame| {
        deliver_rx(&mut a, &wire, &[frame]);
        a.service_egress().unwrap();
        sent_icmp(&wire).into_iter().map(|(outer, m)| {
            assert_eq!(outer, ntcp::IpMetadata { source: a.local, destination: peer_ip(true) });
            (m[0], m[1], u32::from_be_bytes(m[4..8].try_into().unwrap()), m[8..].to_vec())
        }).collect::<Vec<_>>()
    };
    let s = probs(eth_padded(UNICAST, true, &unless));
    assert!(s.len() == 1 && (s[0].0, s[0].1, s[0].2) == (4, 2, 42) && s[0].3 == unless);
    assert!(probs(eth_padded(BROADCAST, true, &unless)).is_empty());
    let s = probs(eth_padded(BROADCAST, true, &report));
    assert_eq!(s.iter().map(|p| (p.0, p.1, p.2)).collect::<Vec<_>>(), [(4, 2, 42)]);
    let mut short = eth_padded(UNICAST, true, &unless);
    short.truncate(14 + unless.len() - 1);
    assert!(probs(short).is_empty());
    let s = probs(eth_padded(UNICAST, true, &with_dst_opts(&req, &[1, 2, 0, 0])));
    assert!(s.len() == 1 && (s[0].0, &s[0].3[..]) == (129, &req[48..]));

    // Source-fragmented IPv6 Echo Reply beyond 1280 link.
    let (mut a, wire) = native(true, 2, 2);
    let data: Vec<u8> = (0..1400).map(|n| (n * 3) as u8).collect();
    let req = echo_req(ntcp::IpMetadata { source: peer_ip(true), destination: a.local }, &data);
    let frames: Vec<_> = fragments(&req, 72, 1200).iter().map(|p| eth_padded(UNICAST, true, p)).collect();
    deliver_rx(&mut a, &wire, &frames);
    a.service_egress().unwrap();
    let sent: Vec<_> = wire.lock().unwrap().sent.drain(..).collect();
    assert_eq!(sent.len(), 2);
    let (mut msg, mut ids) = (Vec::new(), Vec::new());
    for f in &sent {
        assert_eq!(f[12..14], 0x86ddu16.to_be_bytes());
        let frag = ntcp_ip6::parse_fragment(&f[14..]).unwrap();
        let fh = frag.fragment.unwrap();
        assert!(f[14..].len() <= 1280 && usize::from(fh.offset) == msg.len());
        ids.push(fh.identification);
        msg.extend_from_slice(frag.payload);
    }
    let rep = ntcp_icmp::decode_echo(ntcp::IpMetadata { source: a.local, destination: peer_ip(true) }, &msg).unwrap();
    assert!(ids[0] == ids[1] && (rep.kind, rep.identifier, rep.sequence, rep.data) == (ntcp_icmp::EchoKind::Reply, 0x7a7a, 3, &data[..]));

    // ICMP output (whole echo, fragmented echo + probe, Parameter Problem) over SR route carries SRH.
    let local: IpAddr = "2001:db8::2".parse().unwrap();
    let segs: Vec<std::net::Ipv6Addr> = vec!["2001:db8:5::1".parse().unwrap(), "2001:db8:6::1".parse().unwrap()];
    let mut cfg = SocketConfig::new("external", local);
    (cfg.io.prefix, cfg.tcp.connection.timestamps) = (Some(64), false);
    cfg.segment_routes = vec![crate::SegmentRoute { destination: path::IpPrefix::new(peer_ip(true), 128).unwrap(), segments: segs.clone() }];
    let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
    wire.lock().unwrap().max_packet_len = Some(2048);
    let mut a = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap();
    a.test_now = Some(1000);
    let IpAddr::V6(d) = peer_ip(true) else { unreachable!() };
    let h = 40 + 8 + 16 * 3;
    let (reply_ip, to_us) = (ntcp::IpMetadata { source: local, destination: peer_ip(true) }, ntcp::IpMetadata { source: peer_ip(true), destination: local });
    let take_srh = |w: &Arc<Mutex<MockIoState>>| -> Vec<Vec<u8>> {
        w.lock().unwrap().sent.drain(..).map(|f| {
            assert_eq!((&f[..6], &f[6..12], &f[12..14]), (&[4; 6][..], &[2; 6][..], &[0x86, 0xdd][..]));
            let ip = &f[14..14 + 40 + usize::from(u16::from_be_bytes([f[18], f[19]]))];
            assert_eq!((ip[6], &ip[24..40], &ip[42..44], ip[41], ip[44]), (43, &segs[0].octets()[..], &[4, 2][..], 6, 2));
            assert_eq!((&ip[48..64], &ip[64..80], &ip[80..96]), (&d.octets()[..], &segs[1].octets()[..], &segs[0].octets()[..]));
            ip.to_vec()
        }).collect()
    };
    let d1: Vec<u8> = (0..1000).map(|n| (n * 7) as u8).collect();
    deliver_rx(&mut a, &wire, &[eth_padded(UNICAST, true, &echo_req(to_us, &d1))]);
    a.service_egress().unwrap();
    let pkts = take_srh(&wire);
    assert!(pkts.len() == 1 && (pkts[0].len(), pkts[0][40]) == (h + 8 + 1000, 58));
    assert_eq!(ntcp_icmp::decode_echo(reply_ip, &pkts[0][h..]).unwrap().data, &d1[..]);
    let d2: Vec<u8> = (0..1300).map(|n| (n * 3) as u8).collect();
    deliver_rx(&mut a, &wire, &[eth_padded(UNICAST, true, &echo_req(to_us, &d2))]);
    a.test_now = Some(200_000_000);
    a.service_egress().unwrap();
    let mut pkts = take_srh(&wire);
    let probe = pkts.pop().unwrap();
    assert!((probe[40], probe[h]) == (58, 128) && pkts.len() == 2 && pkts[0].len() == 1280);
    let mut msg = Vec::new();
    for p in &pkts { assert_eq!(p[40], 44); msg.extend_from_slice(&p[h + 8..]); }
    assert_eq!(ntcp_icmp::decode_echo(reply_ip, &msg).unwrap().data, &d2[..]);
    let mut req = echo_req(to_us, &[5; 1300]);
    let plen = u16::from_be_bytes([req[4], req[5]]) + 8;
    req.splice(40..40, [58, 0, 0x9e, 0, 1, 2, 0, 0]);
    req[6] = 60;
    req[4..6].copy_from_slice(&plen.to_be_bytes());
    deliver_rx(&mut a, &wire, &[eth_padded(UNICAST, true, &req)]);
    a.service_egress().unwrap();
    let pkts = take_srh(&wire);
    let e = &pkts[0];
    assert!(pkts.len() == 1 && (e.len(), e[40], e[h], e[h + 1]) == (1280, 58, 4, 2) && e[h + 4..h + 8] == 42u32.to_be_bytes());
    assert!(ntcp_icmp::icmpv6_checksum(reply_ip, &e[h..]) == Ok(0) && e[h + 8..] == req[..1280 - h - 8]);
}

// --- Path control socket tests (folded from runtime_control_tests.rs) ---

const PATHCTL_CHILD: &str = "NTCP_PATHCTL_CHILD_ARGS";

#[test]
fn pathctl_child() {
    let Some(args) = std::env::var_os(PATHCTL_CHILD) else { return; };
    let args: Vec<String> = args.to_str().unwrap().split('\u{1f}').map(String::from).collect();
    let code = ntcp_path_control::cli::main(&args);
    use std::io::Write;
    let _ = std::io::stdout().flush();
    std::process::exit(i32::from(code));
}

fn pathctl(socket: &std::path::Path, args: &[&str]) -> (String, String, i32) {
    let name = format!("{}::pathctl_child", module_path!().split_once("::").unwrap().1);
    let mut joined = socket.to_str().unwrap().to_string();
    for a in args { joined.push('\u{1f}'); joined.push_str(a); }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--nocapture", "--test-threads=1", "-q"]).env(PATHCTL_CHILD, joined).output().unwrap();
    let lines = String::from_utf8(out.stdout).unwrap().lines()
        .filter(|l| ["route ", "path ", "client ", "applied", "plateaus=", "aging="].iter().any(|p| l.starts_with(p)))
        .map(|l| format!("{l}\n")).collect();
    (lines, String::from_utf8(out.stderr).unwrap(), out.status.code().unwrap())
}

fn ctl_field<'a>(line: &'a str, key: &str) -> &'a str {
    line.trim().split(' ').find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .unwrap_or_else(|| panic!("{key} missing in {line}"))
}

fn ctl_runtime(v6: bool, control: ntcp_path_control::ControlConfig, held: Option<Arc<Mutex<MockIoState>>>) -> Runtime {
    Runtime::spawn(std::panic::AssertUnwindSafe(move || {
        let local: IpAddr = if v6 { "2001:db8::5" } else { "10.73.0.5" }.parse().unwrap();
        let peer: IpAddr = if v6 { "2001:db8::6" } else { "10.73.0.6" }.parse().unwrap();
        let mut cfg = SocketConfig::new("external", local);
        (cfg.io.prefix, cfg.tcp.max_connections, cfg.io.egress_capacity, cfg.control) = (Some(if v6 { 64 } else { 24 }), 2, 2, Some(control));
        if held.is_some() { cfg.io.output_reservation_timeout_ms = 120_000; }
        let st = held.clone().unwrap_or_else(|| { let (_, s) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500); s.lock().unwrap().max_packet_len = Some(2048); s });
        let mut o = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(MockIo(st)), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })?;
        o.start_control(cfg.control.as_ref())?;
        let s = new(&mut o, if held.is_some() { 0 } else { SOCK_NONBLOCK });
        let _ = o.execute(s, Op::Connect(SocketAddr::new(peer, 8080)));
        if held.is_some() {
            o.service_egress()?;
            let (reply, _) = mpsc::sync_channel(1);
            for _ in 0..2 * o.request_limit() {
                o.pending.push_back(Request { id: s, op: Op::Read(16), reply: reply.clone(), deadline: None, send: None, closing: None });
            }
        }
        Ok(o)
    }), false).unwrap()
}

#[test]
fn native_runtime_pathctl_loop_held_output_and_config_parsing() {
    for v6 in [false, true] {
        let dir = TestDir::new(&format!("ntcp-socket-control-{}-{}", std::process::id(), if v6 { "v6" } else { "v4" }));
        let sock = dir.join("control");
        let rt = ctl_runtime(v6, ntcp_path_control::ControlConfig { socket: sock.clone(), allow_uids: Vec::new() }, None);
        let (routes, _, code) = pathctl(&sock, &["routes"]);
        assert_eq!(code, 0);
        let token = ctl_field(&routes, "token").to_string();
        let paths = pathctl(&sock, &["paths"]).0;
        assert_eq!((ctl_field(&paths, "budget"), ctl_field(&paths, "route")), ("1500", token.as_str()));
        let clients = pathctl(&sock, &["clients", ctl_field(&paths, "token")]).0;
        assert!(clients.lines().any(|l| ctl_field(l, "kind") == "tcp"), "{clients}");
        let (applied, stderr, code) = pathctl(&sock, &["disable", "route", &token]);
        assert_eq!((code, applied.trim()), (0, "applied generation=1 affected_paths=1"), "{stderr}");
        let paths = pathctl(&sock, &["paths"]).0;
        assert_eq!((ctl_field(&paths, "effective_disabled"), ctl_field(&paths, "budget")), ("route", if v6 { "1280" } else { "576" }));
        let (_, stderr, code) = pathctl(&sock, &["set", "route", &token, "0"]);
        assert_eq!((code, stderr.trim()), (1, "status=stale"));
        let routes = pathctl(&sock, &["routes"]).0;
        assert_eq!((ctl_field(&routes, "generation"), ctl_field(&routes, "disabled")), ("1", "1"));
        drop(rt);
        assert!(std::fs::symlink_metadata(&sock).is_err());
    }
    // Unauthorized UID refused before dispatch; control stays served while egress output is held.
    let dir = TestDir::new(&format!("ntcp-socket-control-{}-denied", std::process::id()));
    let sock = dir.join("control");
    let _rt = ctl_runtime(false, ntcp_path_control::ControlConfig { socket: sock.clone(), allow_uids: vec![unsafe { libc::geteuid() }.wrapping_add(1)] }, None);
    let (_, stderr, code) = pathctl(&sock, &["disable", "route", "0000000000000001"]);
    assert_eq!((code, stderr.trim()), (1, "status=unauthorized"));

    let (_, st) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
    { let mut s = st.lock().unwrap(); s.max_packet_len = Some(2048); s.block = true; }
    let dir = TestDir::new(&format!("ntcp-socket-control-{}-held", std::process::id()));
    let sock = dir.join("control");
    let _rt = ctl_runtime(true, ntcp_path_control::ControlConfig { socket: sock.clone(), allow_uids: Vec::new() }, Some(st.clone()));
    let (routes, _, code) = pathctl(&sock, &["routes"]);
    assert_eq!(code, 0);
    let (applied, stderr, code) = pathctl(&sock, &["disable", "route", ctl_field(&routes, "token")]);
    assert_eq!((code, applied.trim()), (0, "applied generation=1 affected_paths=1"), "{stderr}");
    assert_eq!(ctl_field(&pathctl(&sock, &["paths"]).0, "budget"), "1280");
    assert!(!st.lock().unwrap().offered.is_empty() && st.lock().unwrap().sent.is_empty());

    // Control configuration parsing is separate from route keys.
    let base = "io.interface=ntcp0\nio.address=10.73.0.2\n";
    let cfg = SocketConfig::parse(&format!("{base}control.socket=/run/ntcp/control\ncontrol.allow_uids=1000,1001\nroute.10.0.0.1.mtu=1400\n")).unwrap();
    assert_eq!(cfg.control, Some(ntcp_path_control::ControlConfig { socket: "/run/ntcp/control".into(), allow_uids: vec![1000, 1001] }));
    assert!(cfg.routes.len() == 1 && SocketConfig::parse(base).unwrap().control.is_none());
    for bad in ["control.socket=relative/control\n", "control.allow_uids=1000\n", "control.socket=/run/ntcp/control\ncontrol.allow_uids=x\n", "route.10.0.0.1.control=/run/ntcp/control\n"] {
        assert!(SocketConfig::parse(&format!("{base}{bad}")).is_err(), "{bad}");
    }
}
