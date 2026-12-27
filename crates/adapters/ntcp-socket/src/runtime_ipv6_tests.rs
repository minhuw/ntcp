// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{MockIo, MockIoState, icmp6_error, ipv4_packet, ipv6_packet, ipv6_tcp};
#[cfg(feature = "linux")]
use crate::test_support::run_child;
use ntcp_io::{Payload, ZeroCopyCapabilities};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<MockIoState>>;
type Pair = (Owner, Owner, u64, u64, Wire, Wire);
const ND_PEER: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb]];

fn mock_io(mtu: u32, copying: bool) -> (MockIo, Wire) {
    let st = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet), mtu: Some(mtu), max_packet_len: Some(2048),
        zero_copy: (!copying).then_some(ZeroCopyCapabilities { max_payload_segments: 4, max_packet_len: 2048 }),
        zc_flatten_to_sent: false, ..Default::default()
    }));
    (MockIo(st.clone()), st)
}
fn eth_io(io: MockIo, local_mac: [u8; 6], next_hop_mac: Option<[u8; 6]>) -> crate::EthernetPacketIo { crate::EthernetPacketIo { io: Box::new(io), local_mac, next_hop_mac } }
fn owner(last: u16) -> (Owner, Wire) { owner_with_policy(last, false, 0) }
fn owner_with_policy(last: u16, ecn: bool, dscp: u8) -> (Owner, Wire) { owner_at(format!("2001:db8::{last}").parse().unwrap(), ecn, dscp, Vec::new(), false) }
fn owner_at(local: IpAddr, ecn: bool, dscp: u8, segment_routes: Vec<crate::SegmentRoute>, timestamps: bool) -> (Owner, Wire) {
    let mut cfg = SocketConfig::new("external", local, 128 << 20);
    (cfg.segment_routes, cfg.io.prefix, cfg.tcp.dscp) = (segment_routes, Some(if local.is_ipv6() { 64 } else { 24 }), dscp);
    let c = &mut cfg.tcp.connection;
    (c.ecn, c.ecn_initiate, c.timestamps, c.delayed_ack_us, c.adaptive_ack, c.mss, c.send_ip_payload_limit, c.rto_min_us) =
        (ecn, ecn, timestamps, 0, false, 1460, 65515, 200_000);
    let (io, st) = mock_io(1520, false);
    let mut o = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap(); o.test_now = Some(0); (o, st)
}
fn new(o: &mut Owner) -> u64 { o.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64 }
fn sock(o: &mut Owner, domain: i32) -> u64 { o.execute(0, Op::NewDomain(domain, SOCK_NONBLOCK)).unwrap().value as u64 }
fn cid(o: &Owner, id: u64) -> ConnectionId { let Handle::Connection(c) = o.sockets[&id].handle else { panic!() }; c }
fn get(o: &mut Owner, id: u64, l: i32, n: i32) -> i32 { o.execute(id, Op::Get(l, n)).unwrap().value }
fn set(o: &mut Owner, id: u64, l: i32, n: i32, v: i32) { o.execute(id, Op::Set(l, n, v)).unwrap(); }
fn addr_of(o: &mut Owner, id: u64, peer: bool) -> Option<SocketAddr> { o.execute(id, Op::Name(peer)).unwrap().addr }
fn zone(o: &Owner, id: u64) -> Option<ntcp_host::path::LinkId> { o.endpoint.retained_scoped_tuple(cid(o, id)).unwrap().zone() }
fn v6(ip: &str, port: u16, scope: u32) -> SocketAddr { std::net::SocketAddrV6::new(ip.parse().unwrap(), port, 0, scope).into() }
fn mapped(ip: IpAddr, port: u16) -> SocketAddr { let IpAddr::V4(v4) = ip else { panic!() }; SocketAddr::new(v4.to_ipv6_mapped().into(), port) }
fn exchange_proto(a: &mut Owner, b: &mut Owner, sa: &Wire, sb: &Wire, ipv6: bool) {
    let et = if ipv6 { ntcp_ethernet::ETHERTYPE_IPV6 } else { ntcp_ethernet::ETHERTYPE_IPV4 };
    for _ in 0..32 {
        let mut prog = false;
        for rev in [false, true] {
            let (from, to, st) = if rev { (&mut *b, &mut *a, sb) } else { (&mut *a, &mut *b, sa) };
            from.service_egress().unwrap();
            while let Some(f) = st.lock().unwrap().sent.pop_front() {
                let eth = ntcp_ethernet::parse_ethernet(&f).unwrap(); assert_eq!(eth.ether_type, et);
                to.input_ip_metadata(eth.payload, Default::default(), None); prog = true;
            }
            from.events(); to.events();
        }
        if !prog { return; }
    }
    panic!("output did not quiesce")
}
fn exchange(a: &mut Owner, b: &mut Owner, sa: &Wire, sb: &Wire) { exchange_proto(a, b, sa, sb, true); }
fn listen_at(b: &mut Owner, bind: SocketAddr, v6only: Option<i32>) -> u64 {
    let l = new(b); if let Some(v) = v6only { set(b, l, IPPROTO_IPV6, IPV6_V6ONLY, v); }
    b.execute(l, Op::Bind(bind)).unwrap(); b.execute(l, Op::Listen(4)).unwrap(); l
}
fn pair_with_ecn(ecn: bool) -> Pair {
    let ((mut a, sa), (mut b, sb)) = (owner_with_policy(1, ecn, 0), owner_with_policy(2, ecn, 0));
    let (l, c) = (listen_at(&mut b, "[::]:8080".parse().unwrap(), None), new(&mut a));
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb);
    let s = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    (a, b, c, s, sa, sb)
}
fn send_zc(a: &mut Owner, id: u64, ptr: *const u8, len: usize) {
    let (reply, rx) = mpsc::sync_channel(1);
    let mut r = Request { id, op: Op::Send(vec![(ptr as usize, len)], MSG_ZEROCOPY), reply, deadline: None, send: None, closing: None, waiter: None };
    assert!(a.service(&mut r) && rx.recv().unwrap().unwrap().value == len as i32);
}
fn verify_zc(a: &mut Owner, b: &mut Owner, c: u64, srv: u64, sa: &Wire, sb: &Wire, ipv6: bool) {
    set(a, c, SOL_SOCKET, SO_ZEROCOPY, 1); set(a, c, IPPROTO_TCP, TCP_NODELAY, 1);
    let data = vec![9u8; 1777];
    let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
    let ptr = reg.as_slice().as_ptr(); send_zc(a, c, ptr, data.len());
    sa.lock().unwrap().block = true; a.service_egress().unwrap(); assert!(sa.lock().unwrap().held_zc.is_empty());
    sa.lock().unwrap().block = false; a.test_now = Some(2000); a.service_egress().unwrap();
    let (et, mut off) = (if ipv6 { ntcp_ethernet::ETHERTYPE_IPV6 } else { ntcp_ethernet::ETHERTYPE_IPV4 }, 0);
    for p in &sa.lock().unwrap().held_zc {
        let mut f = p.header.clone();
        for part in &p.payload { assert_eq!(part.as_slice().as_ptr(), ptr.wrapping_add(off)); off += part.len(); f.extend_from_slice(part.as_slice()); }
        let eth = ntcp_ethernet::parse_ethernet(&f).unwrap(); assert_eq!(eth.ether_type, et);
        b.input_ip_metadata(eth.payload, Default::default(), None);
    }
    drop(reg); exchange_proto(a, b, sa, sb, ipv6);
    assert_eq!((off, b.execute(srv, Op::Read(2000)).unwrap().bytes), (data.len(), data));
    sa.lock().unwrap().held_zc.clear(); a.collect_zero_copy();
    let (mut ctrl, mut msg): ([u8; 128], msghdr) = ([0; 128], unsafe { std::mem::zeroed() });
    (msg.msg_control, msg.msg_controllen) = (ctrl.as_mut_ptr().cast(), ctrl.len());
    a.execute(c, Op::ErrorQueueTo(&mut msg as *mut _ as usize)).unwrap();
    let hdr = unsafe { ptr::read_unaligned(ctrl.as_ptr().cast::<cmsghdr>()) };
    assert_eq!((hdr.cmsg_level, hdr.cmsg_type, ctrl[std::mem::size_of::<cmsghdr>() + 6]), (SOL_IPV6, IPV6_RECVERR, 0));
}
fn feedback(packet: &[u8], kind: u8, code: u8, mtu: u32) -> Vec<u8> {
    let q = ntcp_ip6::parse(packet).unwrap();
    let (IpAddr::V6(dst), IpAddr::V6(src)) = (q.ip.source, q.ip.destination) else { panic!() };
    icmp6_error(src, dst, kind, code, mtu, packet)
}

#[path = "runtime_tclass_tests.rs"]
mod tclass_tests;

#[test]
fn native_ipv6_core_icmp_sockaddr_freebind_and_srh() {
    let (mut a, mut b, c, srv, sa, sb) = pair_with_ecn(false);
    assert_eq!((get(&mut a, c, SOL_SOCKET, SO_DOMAIN), get(&mut a, c, IPPROTO_IPV6, IPV6_V6ONLY), a.execute(c, Op::Get(IPPROTO_IP, IP_TOS)).unwrap_err()), (AF_INET6, 1, ENOPROTOOPT));
    verify_zc(&mut a, &mut b, c, srv, &sa, &sb, true);
    let fresh = new(&mut a);
    assert_eq!((a.execute(fresh, Op::Connect("192.0.2.1:80".parse().unwrap())).unwrap_err(), a.execute(fresh, Op::Connect("[::ffff:192.0.2.1]:80".parse().unwrap())).unwrap_err()), (EAFNOSUPPORT, ENETUNREACH));
    a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); exchange(&mut a, &mut b, &sa, &sb); assert_eq!(b.execute(srv, Op::Read(1)).unwrap().value, 0);

    // ICMPv6 soft/hard/PTB + corrupt checksum rejection.
    for (kind, code, hard) in [(1, 0, false), (1, 4, true), (2, 0, false)] {
        let (mut a, _, c, _, sa, _) = pair_with_ecn(false); let id = cid(&a, c);
        a.execute(c, Op::Write(vec![7; 1460])).unwrap(); a.service_egress().unwrap();
        let f = feedback(&sa.lock().unwrap().sent.pop_front().unwrap()[14..], kind, code, 1280);
        let (before, mut bad) = (a.endpoint.transport_info(id).unwrap(), f.clone());
        bad[42] ^= 1; a.input_ip_metadata(&bad, Default::default(), None); assert_eq!(a.endpoint.transport_info(id).unwrap(), before);
        a.input_ip_metadata(&f, Default::default(), None); a.events();
        if kind == 2 { assert_eq!(a.endpoint.path_mtu_info(id).unwrap().unwrap().current_mtu, 1280); }
        else if hard { assert_eq!(a.endpoint.state(id).unwrap(), ntcp::State::Closed); }
        else { assert!(a.endpoint.state(id).unwrap() == ntcp::State::Established && get(&mut a, c, SOL_SOCKET, SO_ERROR) != 0); }
    }

    // Sockaddr roundtrip/scope/flowinfo, config/runtime family, freebind alias, SRH RST + ZC stream.
    let (mut raw, mut n, scoped): (_, _, SocketAddr) = ([0xa5u8; 32], 28, v6("fe80::1234", 54321, 3));
    unsafe {
        output_addr(scoped, raw.as_mut_ptr().cast(), &mut n).unwrap(); assert_eq!((address(raw.as_ptr().cast(), n).unwrap(), n), (scoped, 28));
        n = 7; output_addr(scoped, raw.as_mut_ptr().cast(), &mut n).unwrap(); assert_eq!(n, 28);
        output_addr(std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 1, 7, 3).into(), raw.as_mut_ptr().cast(), &mut n).unwrap();
        assert_eq!(address(raw.as_ptr().cast(), n).unwrap_err(), EOPNOTSUPP);
    }
    assert!(SocketConfig::parse("io.interface=ntcp0\nio.address=2001:db8::1\ntcp.mem=67108864 89478485 134217728\nio.prefix=64\n").is_ok() && SocketConfig::parse("io.interface=ntcp0\nio.address=2001:db8::1\ntcp.mem=67108864 89478485 134217728\nio.prefix=129\n").is_err());
    let rt = Runtime::spawn(|| Ok(owner(1).0)).unwrap();
    let rid = rt.call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((rt.family, rt.call(rid, Op::Get(SOL_SOCKET, SO_DOMAIN)).unwrap().value), (AF_INET6, AF_INET6)); rt.stop();

    let (mut a, _) = owner(1); let (nl, id): (SocketAddr, _) = ("[2001:db8:1::7]:18000".parse().unwrap(), new(&mut a));
    assert_eq!(a.execute(id, Op::Bind(nl)).unwrap_err(), EADDRNOTAVAIL);
    set(&mut a, id, IPPROTO_IP, IP_FREEBIND, 1); assert_eq!(get(&mut a, id, IPPROTO_IPV6, IPV6_FREEBIND), 1);
    a.execute(id, Op::Bind(nl)).unwrap(); assert_eq!(a.execute(id, Op::Get(IPPROTO_IP, IP_MTU)).unwrap_err(), ENOPROTOOPT);

    let (s1, s2, peer): (Ipv6Addr, Ipv6Addr, Ipv6Addr) = ("2001:db8:5::1".parse().unwrap(), "2001:db8:6::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
    let (mut a, sa) = owner_at("2001:db8::1".parse().unwrap(), false, 0, vec![crate::SegmentRoute { destination: "2001:db8::2/128".parse().unwrap(), segments: vec![s1, s2] }], true);
    let (mut b, sb) = owner_at(peer.into(), false, 0, Vec::new(), true);
    a.input_ip_metadata(&ipv6_tcp(peer, "2001:db8::1".parse().unwrap(), ntcp::wire::Header { source_port: 40000, destination_port: 9, sequence: 1, acknowledgment: 0, flags: ntcp::wire::SYN, ae: false, window: 1024, urgent_pointer: 0 }, &[], &[]), Default::default(), None);
    a.service_egress().unwrap();
    let rst = sa.lock().unwrap().sent.pop_front().unwrap(); assert_eq!((rst[20], &rst[38..54], rst[57]), (43, &s1.octets()[..], 2));
    let (l, c) = (listen_at(&mut b, "[::]:8080".parse().unwrap(), None), new(&mut a));
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let h_len = 40 + 8 + 48; assert_eq!(a.endpoint.managed_path(cid(&a, c)).unwrap().ip_header_len as usize, h_len);
    let xchg = |a: &mut Owner, b: &mut Owner| -> Vec<usize> {
        let mut hdrs = Vec::new();
        for _ in 0..32 {
            let mut prog = false; a.service_egress().unwrap();
            let frames: Vec<_> = { let mut st = sa.lock().unwrap(); let mut out: Vec<_> = st.sent.drain(..).collect(); for p in st.held_zc.drain(..) { hdrs.push(p.header.len()); let mut f = p.header; for part in &p.payload { f.extend_from_slice(part.as_slice()); } out.push(f); } out };
            for f in frames { let mut ip = f[14..14 + ntcp_ip6::ipv6_fragment_bounds(&f[14..]).unwrap()].to_vec(); assert_eq!((ip[6], &ip[48..64]), (43, &peer.octets()[..])); ip[43] = 0; ip[24..40].copy_from_slice(&peer.octets()); b.input_ip_metadata(&ip, Default::default(), None); prog = true; }
            b.service_egress().unwrap();
            while let Some(f) = sb.lock().unwrap().sent.pop_front() { a.input_ip_metadata(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None); prog = true; }
            a.events(); b.events(); if !prog { return hdrs; }
        }
        panic!("SRH")
    };
    xchg(&mut a, &mut b); let srv = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    set(&mut a, c, SOL_SOCKET, SO_ZEROCOPY, 1); set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1);
    let data = vec![5u8; 1777]; let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
    send_zc(&mut a, c, reg.as_slice().as_ptr(), data.len());
    let hdrs = xchg(&mut a, &mut b);
    assert!(!hdrs.is_empty() && hdrs.iter().all(|&h| h == 14 + h_len + 32) && b.execute(srv, Op::Read(2000)).unwrap().bytes == data);
}

#[cfg(feature = "linux")]
#[test]
fn ipv6_freebind_native_abi_aliases_keep_option_widths_and_fd_aliases() {
    if !run_child("runtime::ipv6_tests::ipv6_freebind_native_abi_aliases_keep_option_widths_and_fd_aliases", "NTCP_IPV6_FREEBIND_ABI_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::spawn(|| Ok(owner(1).0)).unwrap())).is_ok());
    let (id, (fd, t)) = (call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64, token(SOCK_CLOEXEC).unwrap());
    install(fd, t, id).unwrap();
    unsafe {
        let (alias, one, zero) = (dup(fd), 1u8, 0i32);
        assert_eq!(setsockopt(fd, IPPROTO_IP, IP_FREEBIND, (&one as *const u8).cast(), 1), 0);
        for (lvl, opt) in [(IPPROTO_IP, IP_FREEBIND), (IPPROTO_IPV6, IPV6_FREEBIND)] { let (mut v, mut l) = (-1i32, 4); assert_eq!((getsockopt(alias, lvl, opt, (&mut v as *mut i32).cast(), &mut l), v, l), (0, 1, 4)); }
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_FREEBIND, (&one as *const u8).cast(), 1), errno(), setsockopt(fd, IPPROTO_IP, IP_FREEBIND, ptr::null(), 4), errno(), setsockopt(alias, IPPROTO_IPV6, IPV6_FREEBIND, (&zero as *const i32).cast(), 4), close(alias), close(fd)), (-1, EINVAL, -1, EFAULT, 0, 0, 0));
    }
}

fn link_local_peers() -> [(Owner, Wire); 2] { [owner_at("fe80::2".parse().unwrap(), false, 0, Vec::new(), false), owner_at("fe80::2".parse().unwrap(), false, 0, Vec::new(), false)] }
fn two_port_owner(first: &str, second: &str) -> (Owner, [Wire; 2]) {
    let mut cfg = SocketConfig::new("external", first.parse::<IpAddr>().unwrap(), 128 << 20); cfg.io.prefix = Some(64);
    cfg.ports.push(crate::PortConfig { name: "b".into(), interface: "external-b".into(), address: second.parse().unwrap(), prefix: Some(64), next_hop_mac: None, gateways: Vec::new(), neighbors: Vec::new() });
    let c = &mut cfg.tcp.connection; (c.timestamps, c.delayed_ack_us, c.adaptive_ack, c.mss, c.send_ip_payload_limit) = (false, 0, false, 1460, 65515);
    let pairs = [mock_io(1520, false), mock_io(1520, false)]; let states = [pairs[0].1.clone(), pairs[1].1.clone()];
    let mut o = Owner::external_backends(&cfg, pairs.into_iter().enumerate().map(|(i, (io, _))| eth_io(io, [2 + i as u8; 6], Some([8 + i as u8; 6]))).collect()).unwrap();
    o.test_now = Some(0); (o, states)
}
fn exchange_ports(a: &mut Owner, sa: &[Wire; 2], peers: &mut [(Owner, Wire); 2]) {
    for _ in 0..16 {
        let mut prog = false; a.service_egress().unwrap();
        for (i, (peer, sp)) in peers.iter_mut().enumerate() {
            while let Some(f) = sa[i].lock().unwrap().sent.pop_front() { let eth = ntcp_ethernet::parse_ethernet(&f).unwrap(); assert_eq!(eth.destination, [8 + i as u8; 6]); peer.input_ip_metadata(eth.payload, Default::default(), None); prog = true; }
            peer.events(); peer.service_egress().unwrap();
            while let Some(f) = sp.lock().unwrap().sent.pop_front() { a.input_link(i, ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None, false); prog = true; }
            peer.events();
        }
        a.events(); if !prog { return; }
    }
    panic!("output did not quiesce")
}

#[test]
fn link_local_scopes_fast_open_reused_index_wildcard_and_global_ports() {
    let (mut a, sa) = two_port_owner("fe80::1", "fe80::1"); let mut peers = link_local_peers();
    let ls = peers.each_mut().map(|(p, _)| { let l = listen_at(p, v6("fe80::2", 8080, 1), None); set(p, l, IPPROTO_TCP, TCP_FASTOPEN, 4); l });
    let bad = new(&mut a);
    assert_eq!((a.execute(bad, Op::Bind(v6("fe80::1", 8080, 0))).unwrap_err(), a.execute(bad, Op::Bind(v6("fe80::1", 8080, 7))).unwrap_err(), a.execute(bad, Op::Connect(v6("fe80::2", 8080, 0))).unwrap_err()), (EINVAL, ENODEV, EINVAL));
    let ss = [1, 2].map(|sc| { let s = new(&mut a); a.execute(s, Op::Bind(v6("fe80::1", 9000, sc))).unwrap(); assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, sc))).unwrap_err(), EINPROGRESS); s });
    exchange_ports(&mut a, &sa, &mut peers);
    for (i, &s) in ss.iter().enumerate() { assert_eq!(zone(&a, s), a.ports[i].link()); a.execute(s, Op::Write(vec![0x40 + i as u8; 500])).unwrap(); }
    exchange_ports(&mut a, &sa, &mut peers);
    for (i, (p, _)) in peers.iter_mut().enumerate() { let acc = p.execute(ls[i], Op::Accept(0)).unwrap(); assert_eq!(p.execute(acc.value as u64, Op::Read(1000)).unwrap().bytes, vec![0x40 + i as u8; 500]); }

    a.socket_policy.fast_open_client_policy = ntcp::FastOpenClientPolicy::ApplicationProtected;
    let (data, imp, def) = ([9u8; 10], new(&mut a), new(&mut a));
    a.execute(imp, Op::SendTo(vec![(data.as_ptr() as usize, 10)], MSG_FASTOPEN, Some(v6("fe80::2", 8080, 2)), None)).unwrap();
    set(&mut a, def, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1); a.execute(def, Op::Connect(v6("fe80::2", 8080, 2))).unwrap();
    a.execute(def, Op::Send(vec![(data.as_ptr() as usize, 10)], 0)).unwrap();
    a.service_egress().unwrap(); assert!(sa[0].lock().unwrap().sent.is_empty() && sa[1].lock().unwrap().sent.len() == 2);
    exchange_ports(&mut a, &sa, &mut peers);
    for _ in 0..2 { let ch = peers[1].0.execute(ls[1], Op::Accept(0)).unwrap().value as u64; assert_eq!(peers[1].0.execute(ch, Op::Read(32)).unwrap().bytes, data); }

    let stale = new(&mut a); a.execute(stale, Op::Bind(v6("fe80::1", 9001, 2))).unwrap();
    let old = a.ports[1].ingress.unwrap(); let rx = a.host.as_ref().unwrap().receive_capabilities(old).unwrap();
    let h = a.host.as_mut().unwrap(); h.remove_link(old).unwrap();
    let ing = h.register_link(ntcp_host::path::InterfaceKey(2), 1500, rx, ntcp_host::Forwarding::Forwarder(ntcp_host::path::ForwarderId(1))).unwrap();
    h.register_source(ntcp_host::path::ScopedAddress::new("fe80::1".parse().unwrap(), Some(ing.link())).unwrap(), ing.link()).unwrap();
    h.add_route(ntcp_host::path::Route { destination: ntcp_host::path::IpPrefix::new("fe80::".parse().unwrap(), 64).unwrap(), source: None, dscp: None, link: ing.link(), next_hop: ntcp_host::path::NextHop::Forwarder(ntcp_host::path::ForwarderId(1)), metric: 0 }).unwrap();
    a.ports[1].ingress = Some(ing);
    assert_eq!((a.execute(stale, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err(), a.execute(stale, Op::Connect(v6("fe80::2", 8080, 0))).unwrap_err()), (EINVAL, ENODEV));

    let (mut a, sa) = two_port_owner("fe80::1", "fe80::1"); let mut peers = link_local_peers();
    let l = listen_at(&mut a, v6("::", 8080, 0), Some(1));
    for (p, _) in &mut peers { let c = new(p); assert_eq!(p.execute(c, Op::Connect(v6("fe80::1", 8080, 1))).unwrap_err(), EINPROGRESS); }
    exchange_ports(&mut a, &sa, &mut peers);
    let mut scopes: Vec<_> = (0..2).map(|_| { let SocketAddr::V6(pa) = a.execute(l, Op::Accept(0)).unwrap().addr.unwrap() else { panic!() }; pa.scope_id() }).collect();
    scopes.sort(); assert_eq!(scopes, [1, 2]);
}

#[test]
fn passive_link_local_inherits_listener_options_and_bumps_epollet_generation() {
    let (mut a, sa) = two_port_owner("fe80::1", "fe80::1");
    let mut peers = link_local_peers();
    let l = listen_at(&mut a, v6("::", 8080, 0), Some(1));
    set(&mut a, l, IPPROTO_IPV6, IPV6_TCLASS, 0x28);
    set(&mut a, l, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DO);
    set(&mut a, l, SOL_SOCKET, SO_ZEROCOPY, 1);
    set(&mut a, l, SOL_SOCKET, SO_REUSEADDR, 1);

    let g0 = a.execute(l, Op::Ready).unwrap().readiness_generations[0];
    let c0 = new(&mut peers[0].0);
    assert_eq!(peers[0].0.execute(c0, Op::Connect(v6("fe80::1", 8080, 1))).unwrap_err(), EINPROGRESS);
    exchange_ports(&mut a, &sa, &mut peers);
    let g1 = a.execute(l, Op::Ready).unwrap().readiness_generations[0];
    assert!(g1 > g0, "first passive fe80:: handshake should bump accept generation");

    // Leave the first child unaccepted so s.acceptable stays true, then complete a second fe80:: handshake.
    let c1 = new(&mut peers[1].0);
    assert_eq!(peers[1].0.execute(c1, Op::Connect(v6("fe80::1", 8080, 1))).unwrap_err(), EINPROGRESS);
    exchange_ports(&mut a, &sa, &mut peers);
    let g2 = a.execute(l, Op::Ready).unwrap().readiness_generations[0];
    assert!(g2 > g1, "second passive fe80:: handshake should bump EPOLLET generation");

    for _ in 0..2 {
        let ch = a.execute(l, Op::Accept(0)).unwrap().value as u64;
        assert_eq!(get(&mut a, ch, IPPROTO_IPV6, IPV6_TCLASS), 0x28);
        assert_eq!(get(&mut a, ch, IPPROTO_IPV6, IPV6_MTU_DISCOVER), IP_PMTUDISC_DO);
        assert_eq!(get(&mut a, ch, SOL_SOCKET, SO_ZEROCOPY), 1);
        assert_eq!(get(&mut a, ch, SOL_SOCKET, SO_REUSEADDR), 1);
        assert_eq!(a.endpoint.reuse_address(cid(&a, ch)), Ok(true));
    }
}

fn nd_owner_gso(mtus: [Option<u32>; 2], gso: Option<ntcp::GsoLimits>) -> (Owner, [Wire; 3]) {
    let mut cfg = SocketConfig::new("external", "fe80::9".parse::<IpAddr>().unwrap(), 128 << 20);
    (cfg.io.prefix, cfg.io.gso, cfg.tcp.connection.timestamps, cfg.tcp.connection.delayed_ack_us, cfg.tcp.connection.adaptive_ack) = (Some(64), gso, false, 0, false);
    for name in ["b", "c"] { cfg.ports.push(crate::PortConfig { name: name.into(), interface: format!("external-{name}"), address: "fe80::1".parse().unwrap(), prefix: Some(64), next_hop_mac: None, gateways: Vec::new(), neighbors: Vec::new() }); }
    let pairs = [mock_io(1520, gso.is_some()), mock_io(mtus[0].unwrap_or(1520), gso.is_some()), mock_io(mtus[1].unwrap_or(1520), gso.is_some())];
    let states = [pairs[0].1.clone(), pairs[1].1.clone(), pairs[2].1.clone()];
    let mut o = Owner::external_backends(&cfg, pairs.into_iter().enumerate().map(|(i, (io, _))| eth_io(io, [2, 0, 0, 0, 0, 1 + i as u8], (i == 0).then_some([8; 6]))).collect()).unwrap();
    o.test_now = Some(0); (o, states)
}
fn nd_na_pkt(src: Ipv6Addr, dst: Ipv6Addr, target: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
    let mut msg = [0; 32];
    let n = ntcp_icmp::encode_advertisement(ntcp::IpMetadata { source: src.into(), destination: dst.into() }, ntcp_icmp::NeighborAdvertisement { router: false, solicited: true, override_: true, target, target_link_layer: Some(mac) }, &mut msg).unwrap();
    ipv6_packet(src, dst, 58, 0, 255, &msg[..n])
}
fn exchange_nd_lengths(a: &mut Owner, sa: &[Wire; 3], peers: &mut [(Owner, Wire); 2], lengths: &mut [Vec<usize>; 2]) {
    for _ in 0..32 {
        let mut prog = false; a.test_now = a.test_now.map(|t| t + 1000); a.service_discovery(); a.service_egress().unwrap();
        for (i, (peer, sp)) in peers.iter_mut().enumerate() {
            while let Some(f) = sa[i + 1].lock().unwrap().sent.pop_front() {
                prog = true; let eth = ntcp_ethernet::parse_ethernet(&f).unwrap(); let pkt = ntcp_ip6::parse(eth.payload).unwrap();
                if pkt.protocol == 58 && let Ok(ntcp_icmp::NeighborMessage::Solicitation(ns)) = ntcp_icmp::decode_neighbor(pkt.ip, 255, pkt.payload) {
                    if let IpAddr::V6(s) = pkt.ip.source && !s.is_unspecified() { a.input_link(i + 1, &nd_na_pkt("fe80::2".parse().unwrap(), s, ns.target, ND_PEER[i]), Default::default(), None, false); }
                    continue;
                }
                assert_eq!(eth.destination, ND_PEER[i]); if pkt.protocol == 6 { lengths[i].push(40 + pkt.payload.len()); }
                peer.input_ip_metadata(eth.payload, Default::default(), None);
            }
            peer.events(); peer.service_egress().unwrap();
            while let Some(f) = sp.lock().unwrap().sent.pop_front() { a.input_link(i + 1, ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None, false); prog = true; }
            peer.events();
        }
        a.events(); if !prog && !a.egress.as_ref().unwrap().has_held() { return; }
    }
}
fn run_dad(a: &mut Owner, sa: &[Wire; 3], peers: &mut [(Owner, Wire); 2]) {
    for step in 0..=30 { a.test_now = Some(step * 100_000); exchange_nd_lengths(a, sa, peers, &mut [Vec::new(), Vec::new()]); }
}

#[test]
fn neighbor_discovery_dad_ipv4_static_and_blocked_gso_zc() {
    // DAD + DAD failure isolation.
    let (mut a, sa) = nd_owner_gso([None; 2], None); let own: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut ns_msg = [0; 32];
    let nn = ntcp_icmp::encode_solicitation(ntcp::IpMetadata { source: Ipv6Addr::UNSPECIFIED.into(), destination: ntcp_ethernet::solicited_node(own).into() }, ntcp_icmp::NeighborSolicitation { target: own, source_link_layer: None }, &mut ns_msg).unwrap();
    a.input_link(1, &ipv6_packet(Ipv6Addr::UNSPECIFIED, ntcp_ethernet::solicited_node(own), 58, 0, 255, &ns_msg[..nn]), Default::default(), None, true);
    run_dad(&mut a, &sa, &mut link_local_peers());
    assert_eq!((a.host.as_ref().unwrap().neighbor_address_state(a.ports[1].link().unwrap(), own), a.host.as_ref().unwrap().neighbor_address_state(a.ports[2].link().unwrap(), own)), (Some(ntcp_host::AddressState::Duplicate), Some(ntcp_host::AddressState::Assigned)));
    let (blk, ok) = (new(&mut a), new(&mut a));
    assert_eq!(a.execute(blk, Op::Bind(v6("fe80::1", 9000, 2))).unwrap_err(), EADDRNOTAVAIL);
    a.execute(ok, Op::Bind(v6("fe80::1", 9000, 3))).unwrap();

    // IPv4 static gateways, neighbors, and ICMP Redirect.
    let mut cfg = SocketConfig::new("external", "10.73.0.2".parse::<IpAddr>().unwrap(), 128 << 20); cfg.io.prefix = Some(24);
    cfg.ports.push(crate::PortConfig {
        name: "b".into(), interface: "external-b".into(), address: "10.73.1.2".parse().unwrap(), prefix: Some(24), next_hop_mac: None,
        gateways: vec![("10.80.0.0/16".parse().unwrap(), "10.73.1.1".parse().unwrap())],
        neighbors: vec![("10.73.1.1".parse().unwrap(), ND_PEER[0]), ("10.73.1.7".parse().unwrap(), ND_PEER[1])],
    });
    let ((io0, st0), (io1, st1)) = (mock_io(1520, false), mock_io(1520, false));
    let mut a = Owner::external_backends(&cfg, vec![eth_io(io0, [2, 0, 0, 0, 0, 1], Some([8; 6])), eth_io(io1, [2, 0, 0, 0, 0, 2], None)]).unwrap();
    a.test_now = Some(0); let s = new(&mut a);
    assert_eq!(a.execute(s, Op::Connect("10.80.0.5:80".parse().unwrap())).unwrap_err(), EINPROGRESS); a.service_egress().unwrap();
    let f = st1.lock().unwrap().sent.pop_front().unwrap(); let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
    assert!(st0.lock().unwrap().sent.is_empty() && eth.destination == ND_PEER[0]);
    let mut icmp = vec![5, 1, 0, 0, 10, 73, 1, 7]; icmp.extend_from_slice(&eth.payload[..28]);
    let csum = ntcp_icmp::checksum(&icmp); icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    a.input_link(1, &ipv4_packet(Ipv4Addr::new(10, 73, 1, 1), Ipv4Addr::new(10, 73, 1, 2), 1, 0, true, 64, &icmp), Default::default(), None, false);
    a.test_now = Some(1_500_000); a.endpoint.on_timeout(1_500_000, 32).unwrap(); a.service_egress().unwrap();
    assert_eq!(ntcp_ethernet::parse_ethernet(&st1.lock().unwrap().sent.pop_front().unwrap()).unwrap().destination, ND_PEER[1]);

    // Blocked resolution holds GSO & ZC output until NA, then sends to moved MAC.
    const GSO: ntcp::GsoLimits = ntcp::GsoLimits { max_bytes: 65536, max_segments: 4 };
    const MOVED: [u8; 6] = [2, 0, 0, 0, 0, 0x1a];
    for zc in [false, true] {
        let (mut a, sa) = nd_owner_gso([None; 2], (!zc).then_some(GSO));
        let mut peers = link_local_peers(); run_dad(&mut a, &sa, &mut peers);
        let (l, s) = (listen_at(&mut peers[0].0, v6("fe80::2", 8080, 1), None), new(&mut a));
        a.execute(s, Op::Bind(v6("fe80::1", 9000, 2))).unwrap(); set(&mut a, s, IPPROTO_TCP, TCP_NODELAY, 1);
        if zc { set(&mut a, s, SOL_SOCKET, SO_ZEROCOPY, 1); }
        assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err(), EINPROGRESS);
        exchange_nd_lengths(&mut a, &sa, &mut peers, &mut [Vec::new(), Vec::new()]);
        let (ch, id, peer_ip): (_, _, Ipv6Addr) = (peers[0].0.execute(l, Op::Accept(0)).unwrap().value as u64, cid(&a, s), "fe80::2".parse().unwrap());
        let mut now = a.test_now.unwrap();
        let mut tick = |a: &mut Owner, dt: u64| { now += dt; a.test_now = Some(now); a.endpoint.on_timeout(now, BUDGET).unwrap(); a.service_discovery(); a.service_egress().unwrap(); a.events(); };
        for _ in 0..50 { tick(&mut a, 1_000_000); }
        let mut emsg = [0; 16]; let en = ntcp_icmp::encode_echo(ntcp::IpMetadata { source: peer_ip.into(), destination: own.into() }, ntcp_icmp::EchoKind::Request, 5, 1, &mut emsg, 8).unwrap();
        a.input_link(1, &ipv6_packet(peer_ip, own, 58, 0, 64, &emsg[..en]), Default::default(), None, false);
        for _ in 0..100 { tick(&mut a, 100_000); sa[1].lock().unwrap().sent.clear(); }
        let mss = a.endpoint.transport_info(id).unwrap().mss as usize;
        let data: Vec<u8> = (0..3 * mss).map(|i| (i % 251) as u8).collect();
        let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
        if zc { send_zc(&mut a, s, reg.as_slice().as_ptr(), data.len()); } else { a.execute(s, Op::Write(data.clone())).unwrap(); }
        tick(&mut a, 1000); assert!(a.endpoint.is_output_reserved(id)); sa[1].lock().unwrap().sent.clear();
        a.input_link(1, &nd_na_pkt(peer_ip, own, peer_ip, MOVED), Default::default(), None, false);
        tick(&mut a, 1000);
        for _ in 0..3 { tick(&mut a, 100); }
        let frames: Vec<_> = { let mut st = sa[1].lock().unwrap(); let mut out: Vec<_> = st.sent.drain(..).collect(); for p in &st.held_zc { let mut f = p.header.clone(); for part in &p.payload { f.extend_from_slice(part.as_slice()); } out.push(f); } out };
        assert_eq!(frames.len(), 3);
        for f in &frames { let eth = ntcp_ethernet::parse_ethernet(f).unwrap(); assert_eq!(eth.destination, MOVED); peers[0].0.input_ip_metadata(eth.payload, Default::default(), None); }
        assert_eq!(peers[0].0.execute(ch, Op::Read(8000)).unwrap().bytes, data);
    }
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Each IPv6 link keeps its own Path MTU information. PathService keys learned estimates by context, source, destination with its zone, routing DSCP, link, next hop and route generation, and a link-local destination carries an authoritative LinkId zone (context, slot, generation) with which Host::prepare selects and acquires the path on exactly that link before TCP construction. T18 carries this scoped tuple through Endpoint and Host factories, listeners (an exact address and zone beats the wildcard; wildcard children carry the arrival link), TIME-WAIT, digests, Fast Open and MSS caches, Host UDP flows and zone-constrained ICMP correlation; the native runtime resolves sin6_scope_id through its interface-index-to-live-link map over a bounded collection of configured ports, each with its own link, addresses and routes, and IPv6 Ethernet ports resolve next hops by bounded host Neighbor Discovery. Host tests (ntcp-host src/tests/scoped.rs) keep identical link-local pairs on two links as separate connections and UDP flows, and a PTB correlated with one link's submission lowers only that link's estimate; the native two-port test neighbor_discovery_ports_keep_path_mtu_per_link probes each connection up to its own link MTU (1500 and 1400), and a checksummed PTB quoting a packet definitely submitted on one port lowers only that port's estimate and packet sizes while the other port's estimate and both first-hop MTUs stay unchanged; the integration/rfc_host scoped two-link case (one native runtime owning two veth links of MTU 1500 and 1400 to one Linux peer namespace, identical link-local pairs, captured DAD and NS/NA, hashed TCP streams on both links) shows a checksummed, harness-injected PTB quoting a captured packet on link A lowering only A's learned PMTU and packet sizes while link B keeps 1400-octet packets and both first-hop MTUs stay unchanged, and later connections start at their own link's value.
//# Ideally, a PMTU value should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path. For nodes with multiple interfaces, Path MTU information should be maintained for each IPv6 link.
#[test]
fn neighbor_discovery_ports_keep_path_mtu_per_link() {
    let (mut a, sa) = nd_owner_gso([Some(1500), Some(1400)], None);
    let mut peers = link_local_peers(); run_dad(&mut a, &sa, &mut peers);
    let ls: Vec<_> = peers.iter_mut().map(|(p, _)| listen_at(p, v6("fe80::2", 8080, 1), None)).collect();
    let ss = [2, 3].map(|sc| { let s = new(&mut a); a.execute(s, Op::Bind(v6("fe80::1", 9000, sc))).unwrap(); assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, sc))).unwrap_err(), EINPROGRESS); s });
    exchange_nd_lengths(&mut a, &sa, &mut peers, &mut [Vec::new(), Vec::new()]);
    let chs: Vec<_> = peers.iter_mut().zip(&ls).map(|((p, _), &l)| p.execute(l, Op::Accept(0)).unwrap().value as u64).collect();
    let mtu = |a: &Owner, s| a.endpoint.path_mtu_info(cid(a, s)).unwrap().unwrap().current_mtu;
    let fhop = |a: &Owner, s| a.host.as_ref().unwrap().binding(cid(a, s)).unwrap().snapshot.first_hop_mtu();
    let xfer = |a: &mut Owner, peers: &mut [(Owner, Wire); 2], rounds| {
        let mut lens = [Vec::new(), Vec::new()];
        for _ in 0..rounds {
            for &s in &ss { a.execute(s, Op::Write(vec![7; 20_000])).unwrap(); }
            for _ in 0..8 { a.test_now = a.test_now.map(|t| t + 50_000); a.endpoint.on_timeout(a.test_now.unwrap(), BUDGET).unwrap(); exchange_nd_lengths(a, &sa, peers, &mut lens); }
            for (i, (p, _)) in peers.iter_mut().enumerate() { while p.execute(chs[i], Op::Read(65536)).is_ok_and(|r| !r.bytes.is_empty()) {} }
        }
        lens
    };
    let lens = xfer(&mut a, &mut peers, 40);
    assert!([mtu(&a, ss[0]), mtu(&a, ss[1])] == [1500, 1400] && lens[0].contains(&1500) && lens[1].contains(&1400));
    a.execute(ss[0], Op::Write(vec![9; 1440])).unwrap(); a.test_now = a.test_now.map(|t| t + 1000); a.service_egress().unwrap();
    let frame = sa[1].lock().unwrap().sent.pop_front().unwrap();
    let eth = ntcp_ethernet::parse_ethernet(&frame).unwrap();
    let q = &eth.payload[..ntcp_ip6::parse(eth.payload).map(|p| 40 + p.payload.len()).unwrap()];
    a.input_link(1, &feedback(q, 2, 0, 1300), Default::default(), None, false);
    for _ in 0..4 { if mtu(&a, ss[0]) == 1300 { break; } let dl = a.endpoint.next_deadline().unwrap(); a.test_now = Some(dl.max(a.test_now.unwrap())); a.endpoint.on_timeout(a.test_now.unwrap(), BUDGET).unwrap(); }
    let lens = xfer(&mut a, &mut peers, 4);
    assert_eq!(([mtu(&a, ss[0]), mtu(&a, ss[1])], [fhop(&a, ss[0]), fhop(&a, ss[1])]), ([1300, 1400], [1500, 1400]));
    assert!(lens[0].iter().all(|&n| n <= 1300) && lens[0].contains(&1300) && lens[1].contains(&1400));
}

//= https://www.rfc-editor.org/rfc/rfc3493#section-3.7
//= type=test
//# The IPv4 address is encoded into the low-order 32 bits of the IPv6
//# address, and the high-order 96 bits hold the fixed prefix
//# 0:0:0:0:0:FFFF.
//= https://www.rfc-editor.org/rfc/rfc3493#section-5.3
//= type=test
//# When this option is turned on, the socket can be used to send and
//# receive IPv6 packets only. This is an IPPROTO_IPV6 level option.
//# This option takes an int value. This is a boolean option. By
//# default this option is turned off.
#[test]
fn mapped_ipv6_stream_v6only_options_child_inheritance_and_zero_copy() {
    let owner4 = |last: u8| owner_at(Ipv4Addr::new(192, 0, 2, last).into(), true, 0, Vec::new(), false);
    let ((mut a, sa), (mut b, sb)) = (owner4(1), owner4(2));
    let (only, v4l, dual, conf) = (sock(&mut b, AF_INET6), sock(&mut b, AF_INET), sock(&mut b, AF_INET6), sock(&mut b, AF_INET));
    set(&mut b, only, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    b.execute(only, Op::Bind("[::]:18000".parse().unwrap())).unwrap(); b.execute(only, Op::Listen(1)).unwrap();
    b.execute(v4l, Op::Bind("0.0.0.0:18000".parse().unwrap())).unwrap(); b.execute(v4l, Op::Listen(1)).unwrap();
    set(&mut b, dual, IPPROTO_IP, IP_TOS, 16); set(&mut b, dual, IPPROTO_IPV6, IPV6_TCLASS, 43);
    b.execute(dual, Op::Bind("[::]:18001".parse().unwrap())).unwrap(); b.execute(dual, Op::Listen(1)).unwrap();
    assert_eq!((b.execute(conf, Op::Bind("0.0.0.0:18001".parse().unwrap())).unwrap_err(), b.execute(dual, Op::Set(IPPROTO_IPV6, IPV6_V6ONLY, 1)).unwrap_err()), (EADDRINUSE, EINVAL));
    let c = sock(&mut a, AF_INET6);
    assert_eq!(a.execute(c, Op::Connect(mapped(b.local, 18001))).unwrap_err(), EINPROGRESS);
    exchange_proto(&mut a, &mut b, &sa, &sb, false);
    set(&mut b, dual, IPPROTO_IPV6, IPV6_TCLASS, 83); set(&mut b, dual, IPPROTO_IP, IP_TOS, 32);
    let ch = b.execute(dual, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    let t = a.endpoint.tuple(cid(&a, c)).unwrap();
    assert_eq!((get(&mut a, c, SOL_SOCKET, SO_DOMAIN), get(&mut a, c, IPPROTO_IPV6, IPV6_V6ONLY), addr_of(&mut a, c, false), get(&mut b, ch, IPPROTO_IP, IP_TOS), get(&mut b, ch, IPPROTO_IPV6, IPV6_TCLASS)), (AF_INET6, 0, Some(mapped(t.local.ip(), t.local.port())), 16, 43));
    set(&mut a, c, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT); set(&mut a, c, IPPROTO_IP, IP_TOS, 16);
    a.execute(c, Op::Write(vec![3; 100])).unwrap(); a.service_egress().unwrap();
    let f = sa.lock().unwrap().sent.pop_front().unwrap(); let ip = ntcp_ip::parse(&f[14..], false).unwrap();
    assert!((ip.traffic_class >> 2, ip.traffic_class & 3, u16::from_be_bytes([f[20], f[21]]) & 0x4000) == (4, 2, 0) && u16::from_be_bytes([f[18], f[19]]) != 0);
    b.input_ip_metadata(&f[14..], Default::default(), None); exchange_proto(&mut a, &mut b, &sa, &sb, false);
    assert_eq!(b.execute(ch, Op::Read(100)).unwrap().bytes, vec![3; 100]);
    verify_zc(&mut a, &mut b, c, ch, &sa, &sb, false);
}

#[cfg(feature = "linux")]
#[test]
fn mapped_native_socket_abi_preserves_domain_bind_names_and_fd_alias() {
    if !run_child("runtime::ipv6_tests::mapped_native_socket_abi_preserves_domain_bind_names_and_fd_alias", "NTCP_MAPPED_ABI_CHILD") { return; }
    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(192, 0, 2, 1), 128 << 20); cfg.io.prefix = Some(24);
    let (_, st) = mock_io(1520, false);
    crate::configure_with_packet_io(cfg, move || Ok(eth_io(MockIo(st.clone()), [2; 6], Some([4; 6])))).unwrap();
    unsafe {
        let (fd, mut out, mut len) = (ntcp_managed_socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP), -1i32, 4u32);
        let alias = dup(fd); assert_eq!((getsockopt(alias, SOL_SOCKET, SO_DOMAIN, (&mut out as *mut i32).cast(), &mut len), out), (0, AF_INET6));
        let addr = sockaddr_in6 { sin6_family: AF_INET6 as _, sin6_port: 0, sin6_flowinfo: 0, sin6_scope_id: 0, sin6_addr: in6_addr { s6_addr: Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets() } };
        assert_eq!(ntcp_managed_bind(fd, (&addr as *const sockaddr_in6).cast(), 28), 0);
        let (mut raw, mut len, on) = ([0u8; 32], 32u32, 1i32);
        assert!(ntcp_managed_getsockname(alias, raw.as_mut_ptr().cast(), &mut len) == 0 && len == 28 && address(raw.as_ptr().cast(), len).unwrap().ip() == mapped(Ipv4Addr::new(192, 0, 2, 1).into(), 0).ip());
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_V6ONLY, (&on as *const i32).cast(), 4), errno(), close(alias), close(fd)), (-1, EINVAL, 0, 0));
    }
}

#[test]
fn ipv6_tcp_wire_flow_label_rx_ignore_and_tso_validation() {
    let wire_fl = |ip: &[u8]| (u32::from(ip[1] & 0x0f) << 16) | (u32::from(ip[2]) << 8) | u32::from(ip[3]);
    let valid_fl = |fl: u32| (1..=0x000F_FFFF).contains(&fl);
    let ((mut a, sa), (mut b, sb)) = (owner_with_policy(1, true, 0), owner_with_policy(2, true, 0));
    let (l, c) = (listen_at(&mut b, "[::]:8080".parse().unwrap(), None), new(&mut a));
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);

    let (mut cli_labels, mut srv_labels) = (Vec::new(), Vec::new());
    let mut rx_flip = 0usize;
    let mut pump_collecting = |a: &mut Owner, b: &mut Owner| {
        let mutates = [0u32, 0x5_4321, 0x000F_FFFF];
        for _ in 0..32 {
            let mut prog = false;
            for rev in [false, true] {
                let (from, to, st, out_labels) = if rev {
                    (&mut *b, &mut *a, &sb, &mut srv_labels)
                } else {
                    (&mut *a, &mut *b, &sa, &mut cli_labels)
                };
                from.service_egress().unwrap();
                while let Some(f) = st.lock().unwrap().sent.pop_front() {
                    let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
                    assert_eq!(eth.ether_type, ntcp_ethernet::ETHERTYPE_IPV6);
                    out_labels.push(wire_fl(eth.payload));
                    // Mutate incoming peer flow label bits to prove RX ignores peer Flow Label (RFC 6437 §3).
                    let mut ip = eth.payload.to_vec();
                    let fl = mutates[rx_flip % mutates.len()];
                    rx_flip += 1;
                    ip[1] = (ip[1] & 0xf0) | ((fl >> 16) as u8 & 0x0f);
                    ip[2] = (fl >> 8) as u8;
                    ip[3] = fl as u8;
                    to.input_ip_metadata(&ip, Default::default(), None);
                    prog = true;
                }
                from.events(); to.events();
            }
            if !prog { return; }
        }
        panic!("exchange did not quiesce");
    };

    pump_collecting(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    a.execute(c, Op::Write(vec![0x61; 2000])).unwrap();
    pump_collecting(&mut a, &mut b);
    assert_eq!(b.execute(srv, Op::Read(4000)).unwrap().bytes, vec![0x61; 2000]);
    b.execute(srv, Op::Write(vec![0x62; 500])).unwrap();
    pump_collecting(&mut a, &mut b);
    assert_eq!(a.execute(c, Op::Read(1000)).unwrap().bytes, vec![0x62; 500]);
    a.execute(c, Op::Shutdown(SHUT_WR)).unwrap();
    b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
    pump_collecting(&mut a, &mut b);

    assert!(cli_labels.len() >= 4 && srv_labels.len() >= 3);
    let (c_fl, s_fl) = (cli_labels[0], srv_labels[0]);
    assert!(valid_fl(c_fl) && cli_labels.iter().all(|&fl| fl == c_fl));
    assert!(valid_fl(s_fl) && srv_labels.iter().all(|&fl| fl == s_fl));

    // Distinct 5-tuples produce valid non-zero 20-bit flow labels that are not constant
    // (across 9 distinct tuples, accidental all-equal collision probability is < 2^-159).
    let mut distinct_labels = vec![c_fl];
    let mut distinct_ports = std::collections::HashSet::new();
    for _ in 0..8 {
        let cn = new(&mut a);
        assert_eq!(a.execute(cn, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        let syn_n = sa.lock().unwrap().sent.pop_front().unwrap();
        let sport = u16::from_be_bytes([syn_n[14 + 40], syn_n[14 + 41]]);
        assert!(distinct_ports.insert(sport), "expected distinct ephemeral ports across 5-tuples");
        let fl_n = wire_fl(&syn_n[14..]);
        assert!(valid_fl(fl_n));
        distinct_labels.push(fl_n);
    }
    assert!(
        distinct_labels.iter().any(|&fl| fl != c_fl),
        "expected non-constant flow labels across {} distinct 5-tuples, got all {c_fl:#x}",
        distinct_labels.len(),
    );

    // Non-zero IPv6 flow label (with and without ECT(0)) passes ntcp_io::validate_tso_header.
    let mut tso = [0u8; 14 + 40 + 20];
    tso[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
    let caps = ntcp_io::TcpSegmentationCapabilities {
        max_aggregate_len: 65_535, max_segments: 16, max_wire_bytes: 65_535,
        local_ip_mtu: 1500, allow_psh: true, allow_cwr: false,
    };
    for ecn in [0u8, 2u8] {
        let hdr = ntcp::IpHeader {
            ip: ntcp::IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: "2001:db8::2".parse().unwrap() },
            hop_limit: 64, dscp: 18, ecn, flow_label: c_fl,
        };
        let agg_tcp = 20 + 4 * 1440;
        assert_eq!(ntcp_host::write_tcp_gso_ip_header(&mut tso[14..54], hdr, agg_tcp), Ok(40));
        tso[54..74].fill(0);
        tso[54 + 12] = 5 << 4;
        tso[54 + 13] = ntcp::wire::ACK;
        assert_eq!(wire_fl(&tso[14..54]), c_fl);
        assert_eq!(ntcp_io::validate_tso_header(&tso, 14 + 40 + agg_tcp, 1440, caps, true).unwrap(), (40, 20));
    }
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-1
//= type=test
//= reason=Behavioral IPv6 socket test proves setsockopt(IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DONT) disables IPv6 PMTUD on fresh, established, and passive-listener sockets, caps all outgoing IPv6 packets and IPV6_MTU queries to 1280B across 600s aging while leaving sibling sockets unaffected, and restores probing on IP_PMTUDISC_DO.
//# Nodes not implementing Path MTU Discovery must use the IPv6 minimum link MTU defined in [RFC8200] as the maximum packet size. In most cases, this will result in the use of smaller packets than necessary, because most paths have a PMTU greater than the IPv6 minimum link MTU. A node sending packets much smaller than the Path MTU allows is wasting network resources and probably getting suboptimal throughput.
#[test]
fn ipv6_mtu_discover_dont_caps_packets_to_1280_and_stops_probing() {
    let ((mut a, sa), (mut b, sb)) = (owner(1), owner(2));
    let pump_lengths = |a: &mut Owner, b: &mut Owner, sa: &Wire, sb: &Wire| -> (Vec<usize>, Vec<usize>) {
        let (mut a_lens, mut b_lens) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            let mut prog = false;
            for rev in [false, true] {
                let (from, to, st, lens) = if rev {
                    (&mut *b, &mut *a, sb, &mut b_lens)
                } else {
                    (&mut *a, &mut *b, sa, &mut a_lens)
                };
                from.service_egress().unwrap();
                while let Some(f) = st.lock().unwrap().sent.pop_front() {
                    let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
                    assert_eq!(eth.ether_type, ntcp_ethernet::ETHERTYPE_IPV6);
                    lens.push(eth.payload.len());
                    to.input_ip_metadata(eth.payload, Default::default(), None);
                    prog = true;
                }
                from.events();
                to.events();
            }
            if !prog {
                return (a_lens, b_lens);
            }
        }
        panic!("exchange did not quiesce")
    };

    // 1. Fresh IPv6 socket with IPV6_MTU_DISCOVER=IP_PMTUDISC_DONT before connect() caps all
    //    outgoing IPv6 packets to <= 1280B (including across 600s search aging) while a sibling
    //    socket on the same 1500B+ link keeps using full link-MTU packets.
    let l = listen_at(&mut b, "[::]:8080".parse().unwrap(), None);
    let c1 = new(&mut a);
    set(&mut a, c1, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DONT);
    let c2 = new(&mut a);
    assert_eq!(a.execute(c1, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    assert_eq!(a.execute(c2, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb);
    let p1 = addr_of(&mut a, c1, false).unwrap().port();
    let acc_a = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    let acc_b = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    let (s1, s2) = if addr_of(&mut b, acc_a, true).unwrap().port() == p1 { (acc_a, acc_b) } else { (acc_b, acc_a) };

    assert_eq!(
        (
            get(&mut a, c1, IPPROTO_IPV6, IPV6_MTU_DISCOVER),
            get(&mut a, c1, IPPROTO_IPV6, IPV6_MTU),
            get(&mut a, c2, IPPROTO_IPV6, IPV6_MTU) > 1280,
        ),
        (IP_PMTUDISC_DONT, 1280, true),
    );
    a.execute(c1, Op::Write(vec![0x11; 8000])).unwrap();
    let (a_lens, _) = pump_lengths(&mut a, &mut b, &sa, &sb);
    assert!(
        !a_lens.is_empty()
            && a_lens.iter().all(|&n| n <= 1280)
            && a_lens.iter().copied().max() == Some(1280)
            && b.execute(s1, Op::Read(8000)).unwrap().bytes == vec![0x11; 8000]
    );

    // Advance past 600s search aging: c1 must still emit zero probes > 1280B.
    a.test_now = Some(a.now() + 700_000_000);
    b.test_now = Some(b.now() + 700_000_000);
    a.endpoint.on_timeout(a.now(), 32).unwrap();
    a.execute(c1, Op::Write(vec![0x12; 8000])).unwrap();
    let (a_lens, _) = pump_lengths(&mut a, &mut b, &sa, &sb);
    assert!(
        !a_lens.is_empty()
            && a_lens.iter().all(|&n| n <= 1280)
            && b.execute(s1, Op::Read(8000)).unwrap().bytes == vec![0x12; 8000]
    );

    // Sibling socket c2 still transmits > 1280B packets normally.
    a.execute(c2, Op::Write(vec![0x21; 8000])).unwrap();
    let (a_lens, _) = pump_lengths(&mut a, &mut b, &sa, &sb);
    assert!(
        a_lens.iter().any(|&n| n > 1280)
            && b.execute(s2, Op::Read(8000)).unwrap().bytes == vec![0x21; 8000]
    );

    // 2. Established IPv6 socket toggled WANT -> DONT -> DO: DONT caps to 1280B immediately and
    //    DO re-enables upward PLPMTUD probing above 1280B.
    set(&mut a, c2, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DONT);
    assert_eq!(get(&mut a, c2, IPPROTO_IPV6, IPV6_MTU), 1280);
    a.execute(c2, Op::Write(vec![0x22; 8000])).unwrap();
    let (a_lens, _) = pump_lengths(&mut a, &mut b, &sa, &sb);
    assert!(
        !a_lens.is_empty()
            && a_lens.iter().all(|&n| n <= 1280)
            && b.execute(s2, Op::Read(8000)).unwrap().bytes == vec![0x22; 8000]
    );

    set(&mut a, c2, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DO);
    assert!(get(&mut a, c2, IPPROTO_IPV6, IPV6_MTU) > 1280);
    a.test_now = Some(a.now() + 1_000_000);
    b.test_now = Some(b.now() + 1_000_000);
    a.execute(c2, Op::Write(vec![0x23; 20000])).unwrap();
    let (a_lens, _) = pump_lengths(&mut a, &mut b, &sa, &sb);
    assert!(
        a_lens.iter().any(|&n| n > 1280)
            && b.execute(s2, Op::Read(20000)).unwrap().bytes == vec![0x23; 20000]
    );

    // 3. Passive IPv6 listener with IPV6_MTU_DISCOVER=IP_PMTUDISC_DONT applies the 1280B cap to
    //    accepted children as well.
    let l2 = listen_at(&mut b, "[::]:8081".parse().unwrap(), None);
    set(&mut b, l2, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DONT);
    let c3 = new(&mut a);
    assert_eq!(a.execute(c3, Op::Connect("[2001:db8::2]:8081".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb);
    let s3 = b.execute(l2, Op::Accept(0)).unwrap().value as u64;
    assert_eq!(
        (get(&mut b, s3, IPPROTO_IPV6, IPV6_MTU_DISCOVER), get(&mut b, s3, IPPROTO_IPV6, IPV6_MTU)),
        (IP_PMTUDISC_DONT, 1280),
    );
    b.execute(s3, Op::Write(vec![0x31; 8000])).unwrap();
    let (_, b_lens) = pump_lengths(&mut a, &mut b, &sa, &sb);
    assert!(
        !b_lens.is_empty()
            && b_lens.iter().all(|&n| n <= 1280)
            && a.execute(c3, Op::Read(8000)).unwrap().bytes == vec![0x31; 8000]
    );
}
