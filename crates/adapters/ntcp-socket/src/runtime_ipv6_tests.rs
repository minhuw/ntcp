// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{MockIo, MockIoState, icmp6_error, ipv4_packet, ipv6_packet, ipv6_tcp, run_child};
use ntcp_io::{Payload, ZeroCopyCapabilities};
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};

type Wire = Arc<Mutex<MockIoState>>;
type Pair = (Owner, Owner, u64, u64, Wire, Wire);
const ND_PEER: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 0xa], [2, 0, 0, 0, 0, 0xb]];

fn mock_io(mtu: u32, copying: bool) -> (MockIo, Wire) {
    let state = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet), mtu: Some(mtu), max_packet_len: Some(2048),
        zero_copy: (!copying).then_some(ZeroCopyCapabilities { max_payload_segments: 4, max_packet_len: 2048 }),
        zc_flatten_to_sent: false, ..Default::default()
    }));
    (MockIo(state.clone()), state)
}
fn eth_io(io: MockIo, local_mac: [u8; 6], next_hop_mac: Option<[u8; 6]>) -> crate::EthernetPacketIo {
    crate::EthernetPacketIo { io: Box::new(io), local_mac, next_hop_mac }
}
fn owner(last: u16) -> (Owner, Wire) { owner_with_policy(last, false, 0) }
fn owner_with_policy(last: u16, ecn: bool, dscp: u8) -> (Owner, Wire) {
    owner_at(format!("2001:db8::{last}").parse().unwrap(), ecn, dscp, Vec::new(), false)
}
fn owner_at(local: IpAddr, ecn: bool, dscp: u8, segment_routes: Vec<crate::SegmentRoute>, timestamps: bool) -> (Owner, Wire) {
    let mut cfg = SocketConfig::new("external", local);
    (cfg.segment_routes, cfg.io.prefix, cfg.tcp.dscp) = (segment_routes, Some(if local.is_ipv6() { 64 } else { 24 }), dscp);
    let c = &mut cfg.tcp.connection;
    (c.ecn, c.timestamps, c.delayed_ack_us, c.mss, c.send_ip_payload_limit, c.rto_min_us) = (ecn, timestamps, 0, 1460, 65515, 200_000);
    let (io, state) = mock_io(1520, false);
    let mut o = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap();
    o.test_now = Some(0);
    (o, state)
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
        let mut progress = false;
        for rev in [false, true] {
            let (from, to, st) = if rev { (&mut *b, &mut *a, sb) } else { (&mut *a, &mut *b, sa) };
            from.service_egress().unwrap();
            let mut st = st.lock().unwrap();
            while let Some(frame) = st.sent.pop_front() {
                let eth = ntcp_ethernet::parse_ethernet(&frame).unwrap();
                assert_eq!(eth.ether_type, et);
                let ip = crate::ip::parse(eth.payload).unwrap();
                ntcp::wire::parse(ip.ip, ip.payload).unwrap();
                to.input_ip_metadata(eth.payload, Default::default(), None);
                progress = true;
            }
            from.events(); to.events();
        }
        if !progress { return; }
    }
    panic!("output did not quiesce");
}
fn exchange(a: &mut Owner, b: &mut Owner, sa: &Wire, sb: &Wire) { exchange_proto(a, b, sa, sb, true); }
fn pair() -> Pair { pair_with_ecn(false) }
fn pair_with_ecn(ecn: bool) -> Pair {
    let ((mut a, sa), (mut b, sb)) = (owner_with_policy(1, ecn, 0), owner_with_policy(2, ecn, 0));
    let l = listen_at(&mut b, "[::]:8080".parse().unwrap(), None);
    let c = new(&mut a);
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb);
    let s = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    (a, b, c, s, sa, sb)
}
fn listen_at(b: &mut Owner, bind: SocketAddr, v6only: Option<i32>) -> u64 {
    let l = new(b);
    if let Some(v) = v6only { set(b, l, IPPROTO_IPV6, IPV6_V6ONLY, v); }
    b.execute(l, Op::Bind(bind)).unwrap();
    b.execute(l, Op::Listen(4)).unwrap();
    l
}
fn send_zc(a: &mut Owner, id: u64, ptr: *const u8, len: usize) {
    let (reply, rx) = mpsc::sync_channel(1);
    let mut r = Request { id, op: Op::Send(vec![(ptr as usize, len)], MSG_ZEROCOPY), reply, deadline: None, send: None, closing: None };
    assert!(a.service(&mut r) && rx.recv().unwrap().unwrap().value == len as i32);
}
fn verify_zc(a: &mut Owner, b: &mut Owner, c: u64, srv: u64, sa: &Wire, sb: &Wire, ipv6: bool) {
    set(a, c, SOL_SOCKET, SO_ZEROCOPY, 1);
    set(a, c, IPPROTO_TCP, TCP_NODELAY, 1);
    let data = vec![9u8; 1777];
    let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
    let ptr = reg.as_slice().as_ptr();
    send_zc(a, c, ptr, data.len());
    sa.lock().unwrap().block = true;
    a.service_egress().unwrap();
    assert!(sa.lock().unwrap().held_zc.is_empty());
    sa.lock().unwrap().block = false;
    a.test_now = Some(2000);
    a.service_egress().unwrap();
    let et = if ipv6 { ntcp_ethernet::ETHERTYPE_IPV6 } else { ntcp_ethernet::ETHERTYPE_IPV4 };
    {
        let mut off = 0;
        for p in &sa.lock().unwrap().held_zc {
            let mut f = p.header.clone();
            for part in &p.payload {
                assert_eq!(part.as_slice().as_ptr(), ptr.wrapping_add(off));
                off += part.len();
                f.extend_from_slice(part.as_slice());
            }
            let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
            assert_eq!(eth.ether_type, et);
            let ip = crate::ip::parse(eth.payload).unwrap();
            ntcp::wire::parse(ip.ip, ip.payload).unwrap();
            b.input_ip_metadata(eth.payload, Default::default(), None);
        }
        assert_eq!(off, data.len());
    }
    drop(reg);
    exchange_proto(a, b, sa, sb, ipv6);
    assert_eq!(b.execute(srv, Op::Read(2000)).unwrap().bytes, data);
    a.collect_zero_copy();
    assert!(a.sockets[&c].completions.is_empty());
    sa.lock().unwrap().held_zc.clear();
    a.collect_zero_copy();
    assert_eq!(a.sockets[&c].completions.front(), Some(&Completion::SharedZeroCopy(0, 0, false)));
    let mut control = [0u8; 128];
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    (msg.msg_control, msg.msg_controllen) = (control.as_mut_ptr().cast(), control.len());
    a.execute(c, Op::ErrorQueueTo(&mut msg as *mut _ as usize)).unwrap();
    let hdr = unsafe { ptr::read_unaligned(control.as_ptr().cast::<cmsghdr>()) };
    assert_eq!((hdr.cmsg_level, hdr.cmsg_type, control[std::mem::size_of::<cmsghdr>() + 6]), (SOL_IPV6, IPV6_RECVERR, 0));
}
fn feedback(packet: &[u8], kind: u8, code: u8, mtu: u32) -> Vec<u8> {
    let q = ntcp_ip6::parse(packet).unwrap();
    let (IpAddr::V6(dst), IpAddr::V6(src)) = (q.ip.source, q.ip.destination) else { panic!() };
    icmp6_error(src, dst, kind, code, mtu, packet)
}

#[path = "runtime_tclass_tests.rs"]
mod tclass_tests;

#[test]
fn native_ipv6_core_stream_retransmit_icmp_sockaddr_config_and_routes() {
    let (mut a, mut b, c, srv, sa, sb) = pair();
    assert_eq!((get(&mut a, c, SOL_SOCKET, SO_DOMAIN), get(&mut a, c, IPPROTO_IPV6, IPV6_V6ONLY)), (AF_INET6, 1));
    assert_eq!(a.execute(c, Op::Get(IPPROTO_IP, IP_TOS)).unwrap_err(), ENOPROTOOPT);
    set(&mut a, c, IPPROTO_IPV6, IPV6_TCLASS, 40);
    let snap = a.host.as_ref().unwrap().binding(cid(&a, c)).unwrap().snapshot;
    assert_eq!((snap.first_hop_mtu(), snap.ip_packet_budget(), a.endpoint.path_mtu_info(cid(&a, c)).unwrap().unwrap().current_mtu, a.endpoint.transport_info(cid(&a, c)).unwrap().mss), (1520, Ok(1520), 1280, 1220));
    a.execute(c, Op::Write(vec![3; 1800])).unwrap();
    b.execute(srv, Op::Write(vec![4; 100])).unwrap();
    exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!((b.execute(srv, Op::Read(2000)).unwrap().bytes, a.execute(c, Op::Read(200)).unwrap().bytes), (vec![3; 1800], vec![4; 100]));
    a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(srv, Op::Read(1)).unwrap().value, 0);
    b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap(); exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(a.execute(c, Op::Read(1)).unwrap().value, 0);
    let fresh = new(&mut a);
    assert_eq!(a.execute(fresh, Op::Connect("192.0.2.1:80".parse().unwrap())).unwrap_err(), EAFNOSUPPORT);
    assert_eq!(a.execute(fresh, Op::Connect("[::ffff:192.0.2.1]:80".parse().unwrap())).unwrap_err(), ENETUNREACH);
    set(&mut a, fresh, IPPROTO_IPV6, IPV6_V6ONLY, 0);
    assert_eq!(a.execute(fresh, Op::Connect("[::ffff:192.0.2.1]:80".parse().unwrap())).unwrap_err(), ENETUNREACH);

    // Retransmit at core deadline.
    let (mut a, mut b, c, srv, sa, sb) = pair();
    a.execute(c, Op::Write(vec![7; 1000])).unwrap(); a.service_egress().unwrap();
    let orig = sa.lock().unwrap().sent.pop_front().unwrap();
    let oip = ntcp_ip6::parse(&orig[14..]).unwrap();
    let otcp = ntcp::wire::parse(oip.ip, oip.payload).unwrap();
    let dl = a.endpoint.next_deadline().unwrap();
    a.test_now = Some(dl); a.endpoint.on_timeout(dl, BUDGET).unwrap(); a.service_egress().unwrap();
    let retx = sa.lock().unwrap().sent.pop_front().unwrap();
    let rip = ntcp_ip6::parse(&retx[14..]).unwrap();
    let rtcp = ntcp::wire::parse(rip.ip, rip.payload).unwrap();
    assert_eq!((rtcp.header.sequence, rtcp.payload), (otcp.header.sequence, otcp.payload));
    b.input_ip_metadata(&retx[14..], Default::default(), None);
    exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(srv, Op::Read(1000)).unwrap().bytes, vec![7; 1000]);

    // ICMPv6 error correlation, checksum rejection, and PMTU floor.
    for (kind, code, error) in [
        (1, 0, Some(ntcp::NetworkError::SoftUnreachable)), (1, 3, Some(ntcp::NetworkError::SoftUnreachable)),
        (3, 0, Some(ntcp::NetworkError::TimeExceeded)), (4, 0, Some(ntcp::NetworkError::ParameterProblem)),
        (1, 2, Some(ntcp::NetworkError::HardUnreachable)), (1, 4, Some(ntcp::NetworkError::HardUnreachable)), (2, 0, None),
    ] {
        let (mut a, _, c, _, sa, _) = pair();
        let id = cid(&a, c);
        a.execute(c, Op::Write(vec![7; 1460])).unwrap(); a.service_egress().unwrap();
        let pkt = sa.lock().unwrap().sent.pop_front().unwrap();
        let f = feedback(&pkt[14..], kind, code, 1280);
        assert_eq!(ntcp_icmp::decode_icmp(&f).unwrap().ipv6_network_error(), error);
        let (before, mut bad) = (a.endpoint.transport_info(id).unwrap(), f.clone());
        bad[42] ^= 1;
        a.input_ip_metadata(&bad, Default::default(), None);
        assert_eq!(a.endpoint.transport_info(id).unwrap(), before);
        a.input_ip_metadata(&f, Default::default(), None);
        if kind == 2 {
            assert_eq!(a.endpoint.path_mtu_info(id).unwrap().unwrap().current_mtu, 1280);
            a.service_egress().unwrap();
            assert!(sa.lock().unwrap().sent.pop_front().unwrap().len() <= 1294);
        } else if error == Some(ntcp::NetworkError::HardUnreachable) {
            assert_eq!(a.endpoint.state(id).unwrap(), ntcp::State::Closed);
        } else {
            a.events();
            assert!(a.endpoint.state(id).unwrap() == ntcp::State::Established && get(&mut a, c, SOL_SOCKET, SO_ERROR) != 0);
        }
    }

    // Sockaddr roundtrip, bounded output, raw scope, flowinfo rejection, config/runtime family, small-packet route update.
    let (mut raw, mut n, addr): (_, _, SocketAddr) = ([0xa5u8; 32], 28, "[2001:db8::1234]:54321".parse().unwrap());
    unsafe {
        output_addr(addr, raw.as_mut_ptr().cast(), &mut n).unwrap();
        assert_eq!((address(raw.as_ptr().cast(), n).unwrap(), n, &raw[28..]), (addr, 28, &[0xa5; 4][..]));
        raw.fill(0xa5); n = 7;
        output_addr(addr, raw.as_mut_ptr().cast(), &mut n).unwrap();
        assert!(n == 28 && raw[7..].iter().all(|&b| b == 0xa5));
        let scoped = v6("fe80::1234", 54321, 3); n = 28;
        output_addr(scoped, raw.as_mut_ptr().cast(), &mut n).unwrap();
        assert_eq!(address(raw.as_ptr().cast(), n).unwrap(), scoped);
        output_addr(std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 1, 7, 3).into(), raw.as_mut_ptr().cast(), &mut n).unwrap();
        assert_eq!(address(raw.as_ptr().cast(), n).unwrap_err(), EOPNOTSUPP);
    }
    let cfg = SocketConfig::parse("io.interface=ntcp0\nio.address=2001:db8::1\nio.prefix=64\nroute.2001:db8::2.mtu=1280\nroute.2001:db8::2.advertised_mss=1220\n").unwrap();
    assert_eq!((cfg.io.address, cfg.routes[0].0), ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap()));
    assert!(SocketConfig::new("ntcp0", "2001:db8::1".parse::<IpAddr>().unwrap()).validate().is_ok());
    assert!(SocketConfig::parse("io.interface=ntcp0\nio.address=2001:db8::1\nio.prefix=129\n").is_err());
    let rt = Runtime::spawn(|| Ok(owner(1).0), false).unwrap();
    let id = rt.call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((rt.family, rt.call(id, Op::Get(SOL_SOCKET, SO_DOMAIN)).unwrap().value), (AF_INET6, AF_INET6));
    rt.stop();

    let ((mut a, sa), (mut b, sb)) = (owner(1), owner(2));
    let remote = "2001:db8::2".parse().unwrap();
    let pol = ntcp::RoutePolicy { mtu: Some(660), advertised_mss: Some(600), initial_search_low: Some(572), ..Default::default() };
    a.execute(0, Op::SetDestinationRoute(remote, Some(pol))).unwrap();
    let (l, c) = (listen_at(&mut b, "[::]:8080".parse().unwrap(), None), new(&mut a));
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb);
    let (srv, id) = (b.execute(l, Op::Accept(0)).unwrap().value as u64, cid(&a, c));
    let before = a.endpoint.path_mtu_info(id).unwrap().unwrap();
    assert_eq!((before.first_hop_mtu, before.current_mtu), (1520, 660));
    a.execute(0, Op::SetDestinationRoute(remote, Some(ntcp::RoutePolicy { mtu: Some(1520), ..pol }))).unwrap();
    assert_eq!(a.endpoint.path_mtu_info(id).unwrap().unwrap().current_mtu, 660);
    a.execute(c, Op::Write(vec![7; 20_000])).unwrap();
    exchange(&mut a, &mut b, &sa, &sb);
    let info = a.endpoint.path_mtu_info(id).unwrap().unwrap();
    assert!(b.execute(srv, Op::Read(20_000)).unwrap().bytes == vec![7; 20_000] && info.first_hop_mtu == 1520 && (661..=1520).contains(&info.current_mtu));
}

#[test]
fn native_ipv6_shared_payload_and_freebind_aliases() {
    let (mut a, mut b, c, srv, sa, sb) = pair();
    verify_zc(&mut a, &mut b, c, srv, &sa, &sb, true);

    let (mut a, _) = owner(1);
    let (nonlocal, id): (SocketAddr, _) = ("[2001:db8:1::7]:18000".parse().unwrap(), new(&mut a));
    assert_eq!((get(&mut a, id, IPPROTO_IP, IP_FREEBIND), get(&mut a, id, IPPROTO_IPV6, IPV6_FREEBIND)), (0, 0));
    assert_eq!(a.execute(id, Op::Bind(nonlocal)).unwrap_err(), EADDRNOTAVAIL);
    set(&mut a, id, IPPROTO_IP, IP_FREEBIND, 1);
    assert_eq!(get(&mut a, id, IPPROTO_IPV6, IPV6_FREEBIND), 1);
    set(&mut a, id, IPPROTO_IPV6, IPV6_FREEBIND, 0);
    assert_eq!((get(&mut a, id, IPPROTO_IP, IP_FREEBIND), a.execute(id, Op::Bind(nonlocal)).unwrap_err()), (0, EADDRNOTAVAIL));
    set(&mut a, id, IPPROTO_IPV6, IPV6_FREEBIND, 1);
    assert_eq!(get(&mut a, id, IPPROTO_IP, IP_FREEBIND), 1);
    a.execute(id, Op::Bind(nonlocal)).unwrap();
    assert!(addr_of(&mut a, id, false) == Some(nonlocal) && a.execute(id, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).is_err());
    a.execute(id, Op::Listen(1)).unwrap();
    let fresh = new(&mut a);
    assert_eq!(get(&mut a, fresh, IPPROTO_IP, IP_FREEBIND), 0);
    set(&mut a, fresh, IPPROTO_IP, IP_FREEBIND, 1);
    assert_eq!((a.execute(fresh, Op::Bind("192.0.2.1:80".parse().unwrap())).unwrap_err(), a.execute(fresh, Op::Bind("[::ffff:192.0.2.1]:80".parse().unwrap())).unwrap_err(), get(&mut a, fresh, IPPROTO_IPV6, IPV6_V6ONLY)), (EAFNOSUPPORT, EINVAL, 1));
    for opt in [IP_TOS, IP_MTU_DISCOVER, IP_MTU] {
        assert_eq!((a.execute(fresh, Op::Set(IPPROTO_IP, opt, 1)).unwrap_err(), a.execute(fresh, Op::Get(IPPROTO_IP, opt)).unwrap_err()), (ENOPROTOOPT, ENOPROTOOPT));
    }
    let ((mut a, sa), (mut b, sb)) = (owner(1), owner(2));
    let l = new(&mut b);
    set(&mut b, l, IPPROTO_IP, IP_FREEBIND, 1);
    b.execute(l, Op::Bind("[::]:18001".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(1)).unwrap();
    let c = new(&mut a);
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:18001".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb);
    set(&mut b, l, IPPROTO_IPV6, IPV6_FREEBIND, 0);
    let acc = b.execute(l, Op::Accept(0)).unwrap();
    let child = acc.value as u64;
    assert_eq!(acc.addr.unwrap().ip(), a.local);
    for (lvl, opt) in [(IPPROTO_IP, IP_FREEBIND), (IPPROTO_IPV6, IPV6_FREEBIND)] {
        assert_eq!((get(&mut b, child, lvl, opt), get(&mut b, l, lvl, opt)), (1, 0));
    }
    b.execute(child, Op::Write(vec![7; 100])).unwrap(); exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(a.execute(c, Op::Read(100)).unwrap().bytes, vec![7; 100]);
}

#[cfg(feature = "linux")]
#[test]
fn ipv6_freebind_native_abi_aliases_keep_option_widths_and_fd_aliases() {
    if !run_child("runtime::ipv6_tests::ipv6_freebind_native_abi_aliases_keep_option_widths_and_fd_aliases", "NTCP_IPV6_FREEBIND_ABI_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::spawn(|| Ok(owner(1).0), false).unwrap())).is_ok());
    let (id, (fd, t)) = (call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64, token(SOCK_CLOEXEC).unwrap());
    install(fd, t, id).unwrap();
    unsafe {
        let alias = dup(fd); assert!(alias >= 0);
        let (one, zero) = (1u8, 0i32);
        assert_eq!(setsockopt(fd, IPPROTO_IP, IP_FREEBIND, (&one as *const u8).cast(), 1), 0);
        for (lvl, opt) in [(IPPROTO_IP, IP_FREEBIND), (IPPROTO_IPV6, IPV6_FREEBIND)] {
            let (mut val, mut len) = (-1i32, 4);
            assert_eq!((getsockopt(alias, lvl, opt, (&mut val as *mut i32).cast(), &mut len), val, len), (0, 1, 4));
        }
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_FREEBIND, (&one as *const u8).cast(), 1), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(fd, IPPROTO_IP, IP_FREEBIND, ptr::null(), 4), errno()), (-1, EFAULT));
        assert_eq!(setsockopt(alias, IPPROTO_IPV6, IPV6_FREEBIND, (&zero as *const i32).cast(), 4), 0);
        let (mut val, mut len) = (-1i32, 4);
        assert_eq!((getsockopt(fd, IPPROTO_IP, IP_FREEBIND, (&mut val as *mut i32).cast(), &mut len), val, len, close(alias), close(fd)), (0, 0, 4, 0, 0));
    }
}

fn check_srh<'a>(frame: &'a [u8], peer: Ipv6Addr, segs: &[Ipv6Addr]) -> &'a [u8] {
    assert_eq!(&frame[12..14], &ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
    let ip = &frame[14..14 + ntcp_ip6::ipv6_fragment_bounds(&frame[14..]).unwrap()];
    let (n, hdr_len) = (segs.len(), 40 + 8 + 16 * (segs.len() + 1));
    assert_eq!((ip[6], &ip[24..40], &ip[40..48], &ip[48..64]),
        (43, &segs[0].octets()[..], &[6, (2 * (n + 1)) as u8, 4, n as u8, n as u8, 0, 0, 0][..], &peer.octets()[..]));
    for (k, seg) in segs.iter().rev().enumerate() { assert_eq!(&ip[64 + 16 * k..80 + 16 * k], &seg.octets()); }
    let (meta, header, total, _) = ntcp_ip6::quote_header(ip).unwrap();
    assert_eq!((meta.destination, header, total), (peer.into(), hdr_len, ip.len()));
    ntcp::wire::parse(meta, &ip[header..]).unwrap();
    ip
}

#[test]
fn segment_routes_carry_tcp_stateless_reset_and_shared_payload_after_srh() {
    let (s1, s2, peer): (Ipv6Addr, Ipv6Addr, Ipv6Addr) = ("2001:db8:5::1".parse().unwrap(), "2001:db8:6::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
    let dest: ntcp_host::path::IpPrefix = "2001:db8::2/128".parse().unwrap();
    let (mut a, sa) = owner_at("2001:db8::1".parse().unwrap(), false, 0, vec![crate::SegmentRoute { destination: dest, segments: vec![s1] }], false);
    let host = a.host.as_ref().unwrap();
    let r = host.paths().select_route(dest).unwrap();
    assert!(host.paths().route_segments(r).unwrap() == &[s1] && host.paths().route(r).unwrap().next_hop == host.paths().route(host.paths().select_route("::/0".parse().unwrap()).unwrap()).unwrap().next_hop);
    a.input_ip_metadata(&ipv6_tcp(peer, "2001:db8::1".parse().unwrap(), ntcp::wire::Header {
        source_port: 40000, destination_port: 9, sequence: 1, acknowledgment: 0, flags: ntcp::wire::SYN, window: 1024, urgent_pointer: 0,
    }, &[], &[]), Default::default(), None);
    a.service_egress().unwrap();
    let rst_f = sa.lock().unwrap().sent.pop_front().unwrap();
    let rst_ip = check_srh(&rst_f, peer, &[s1]);
    assert!(sa.lock().unwrap().sent.is_empty() && ntcp::wire::parse(ntcp::IpMetadata { source: "2001:db8::1".parse().unwrap(), destination: peer.into() }, &rst_ip[80..]).unwrap().header.flags & ntcp::wire::RST != 0);

    for (segs, ts) in [(&[s1][..], false), (&[s1, s2][..], true)] {
        let (mut a, sa) = owner_at("2001:db8::1".parse().unwrap(), false, 0, vec![crate::SegmentRoute { destination: dest, segments: segs.to_vec() }], ts);
        let (mut b, sb) = owner_at("2001:db8::2".parse().unwrap(), false, 0, Vec::new(), ts);
        let (l, c) = (listen_at(&mut b, "[::]:8080".parse().unwrap(), None), new(&mut a));
        assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let h_len = 40 + 8 + 16 * (segs.len() + 1);
        assert_eq!(a.endpoint.managed_path(cid(&a, c)).unwrap().ip_header_len as usize, h_len);
        let mut largest = 0;
        let mut xchg = |a: &mut Owner, b: &mut Owner, zc_ptr: Option<*const u8>| -> Vec<usize> {
            let (mut shared, mut off) = (Vec::new(), 0);
            for _ in 0..32 {
                let mut prog = false;
                a.service_egress().unwrap();
                let frames: Vec<Vec<u8>> = {
                    let mut st = sa.lock().unwrap();
                    let mut out: Vec<_> = st.sent.drain(..).collect();
                    for p in st.held_zc.drain(..) {
                        shared.push(p.header.len());
                        let mut f = p.header;
                        for part in &p.payload { assert_eq!(Some(part.as_slice().as_ptr()), zc_ptr.map(|p| p.wrapping_add(off))); off += part.len(); f.extend_from_slice(part.as_slice()); }
                        out.push(f);
                    }
                    out
                };
                for frame in frames {
                    let ip = check_srh(&frame, peer, segs);
                    largest = largest.max(ip.len());
                    let mut arr = ip.to_vec(); arr[43] = 0; arr[24..40].copy_from_slice(&peer.octets());
                    b.input_ip_metadata(&arr, Default::default(), None); prog = true;
                }
                b.service_egress().unwrap();
                while let Some(frame) = sb.lock().unwrap().sent.pop_front() {
                    let ip = ntcp_ethernet::parse_ethernet(&frame).unwrap().payload;
                    assert_eq!(ip[6], 6); a.input_ip_metadata(ip, Default::default(), None); prog = true;
                }
                a.events(); b.events();
                if !prog { return shared; }
            }
            panic!("SRH output did not quiesce");
        };
        assert!(xchg(&mut a, &mut b, None).is_empty());
        let srv = b.execute(l, Op::Accept(0)).unwrap().value as u64;
        if !ts {
            let mtu = a.endpoint.path_mtu_info(cid(&a, c)).unwrap().unwrap().current_mtu as usize;
            assert_eq!(a.endpoint.transport_info(cid(&a, c)).unwrap().mss as usize, mtu - h_len - 20);
            let data: Vec<u8> = (0..6000).map(|i| (i % 241) as u8).collect();
            a.execute(c, Op::Write(data.clone())).unwrap(); xchg(&mut a, &mut b, None);
            assert_eq!((b.execute(srv, Op::Read(8000)).unwrap().bytes, largest), (data, mtu));
        } else {
            set(&mut a, c, SOL_SOCKET, SO_ZEROCOPY, 1); set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1);
            let data: Vec<u8> = (0..1777).map(|i| (i % 239) as u8).collect();
            let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
            send_zc(&mut a, c, reg.as_slice().as_ptr(), data.len());
            let shared = xchg(&mut a, &mut b, Some(reg.as_slice().as_ptr()));
            assert!(!shared.is_empty() && shared.iter().all(|&l| l == 14 + h_len + 32) && b.execute(srv, Op::Read(2000)).unwrap().bytes == data);
        }
    }
}

fn link_local_owner(last: u16) -> (Owner, Wire) { owner_at(format!("fe80::{last}").parse().unwrap(), false, 0, Vec::new(), false) }
fn link_local_peers() -> [(Owner, Wire); 2] { [link_local_owner(2), link_local_owner(2)] }
fn replace_link(a: &mut Owner, port: usize, iface: u64, mtu: u32, addr: &str, prefix: &str, plen: u8) -> ntcp_host::path::LinkId {
    use ntcp_host::path;
    let old = a.ports[port].ingress.unwrap();
    let host = a.host.as_mut().unwrap();
    let rx = host.receive_capabilities(old).unwrap();
    host.remove_link(old).unwrap();
    let fwd = path::ForwarderId(1);
    let ing = host.register_link(path::InterfaceKey(iface), mtu, rx, ntcp_host::Forwarding::Forwarder(fwd)).unwrap();
    assert_ne!(ing.link(), old.link());
    host.register_source(path::ScopedAddress::new(addr.parse().unwrap(), Some(ing.link())).unwrap(), ing.link()).unwrap();
    host.add_route(path::Route {
        destination: path::IpPrefix::new(prefix.parse().unwrap(), plen).unwrap(),
        source: None, dscp: None, link: ing.link(), next_hop: path::NextHop::Forwarder(fwd), metric: 0,
    }).unwrap();
    a.ports[port].ingress = Some(ing);
    ing.link()
}
fn two_port_owner(first: &str, second: &str) -> (Owner, [Wire; 2]) {
    let mut cfg = SocketConfig::new("external", first.parse::<IpAddr>().unwrap());
    cfg.io.prefix = Some(64);
    cfg.ports.push(crate::PortConfig {
        name: "b".into(), interface: "external-b".into(), address: second.parse().unwrap(),
        prefix: Some(64), next_hop_mac: None, gateways: Vec::new(), neighbors: Vec::new(),
    });
    let c = &mut cfg.tcp.connection;
    (c.timestamps, c.delayed_ack_us, c.mss, c.send_ip_payload_limit) = (false, 0, 1460, 65515);
    let pairs = [mock_io(1520, false), mock_io(1520, false)];
    let states = [pairs[0].1.clone(), pairs[1].1.clone()];
    let backends = pairs.into_iter().enumerate().map(|(i, (io, _))| eth_io(io, [2 + i as u8; 6], Some([8 + i as u8; 6]))).collect();
    let mut o = Owner::external_backends(&cfg, backends).unwrap();
    o.test_now = Some(0);
    (o, states)
}
fn exchange_ports(a: &mut Owner, sa: &[Wire; 2], peers: &mut [(Owner, Wire); 2]) {
    for _ in 0..16 {
        let mut prog = false;
        a.service_egress().unwrap();
        for (i, (peer, sp)) in peers.iter_mut().enumerate() {
            while let Some(f) = sa[i].lock().unwrap().sent.pop_front() {
                let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
                assert_eq!((eth.source, eth.destination), ([2 + i as u8; 6], [8 + i as u8; 6]));
                peer.input_ip_metadata(eth.payload, Default::default(), None); prog = true;
            }
            peer.events(); peer.service_egress().unwrap();
            while let Some(f) = sp.lock().unwrap().sent.pop_front() {
                a.input_link(i, ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None, false); prog = true;
            }
            peer.events();
        }
        a.events();
        if !prog { return; }
    }
    panic!("output did not quiesce");
}

#[test]
fn link_local_scopes_coexistence_fast_open_reused_index_wildcard_and_global_ports() {
    // Scope validation, roundtrip, bound-scope inheritance on single port.
    let ((mut a, sa), (mut b, sb)) = (link_local_owner(1), link_local_owner(2));
    let l = new(&mut b);
    assert_eq!((b.execute(l, Op::Bind(v6("fe80::2", 8080, 0))).unwrap_err(), b.execute(l, Op::Bind(v6("fe80::2", 8080, 7))).unwrap_err(), b.execute(l, Op::Bind(v6("fe80::9", 8080, 1))).unwrap_err()), (EINVAL, ENODEV, EADDRNOTAVAIL));
    b.execute(l, Op::Bind(v6("fe80::2", 8080, 1))).unwrap();
    assert_eq!(addr_of(&mut b, l, false), Some(v6("fe80::2", 8080, 1)));
    let again = new(&mut b);
    assert_eq!(b.execute(again, Op::Bind(v6("fe80::2", 8080, 1))).unwrap_err(), EADDRINUSE);
    b.execute(l, Op::Listen(2)).unwrap();
    let c = new(&mut a);
    assert_eq!((a.execute(c, Op::Connect(v6("fe80::2", 8080, 0))).unwrap_err(), a.execute(c, Op::Connect(v6("fe80::2", 8080, 7))).unwrap_err(), a.execute(c, Op::Connect(v6("fe80::2", 8080, 1))).unwrap_err()), (EINVAL, ENODEV, EINPROGRESS));
    exchange(&mut a, &mut b, &sa, &sb);
    let acc = b.execute(l, Op::Accept(0)).unwrap();
    let (srv, port) = (acc.value as u64, addr_of(&mut a, c, false).unwrap().port());
    assert_eq!((addr_of(&mut a, c, false), addr_of(&mut a, c, true), acc.addr, addr_of(&mut b, srv, false), addr_of(&mut b, srv, true)),
        (Some(v6("fe80::1", port, 1)), Some(v6("fe80::2", 8080, 1)), Some(v6("fe80::1", port, 1)), Some(v6("fe80::2", 8080, 1)), Some(v6("fe80::1", port, 1))));
    assert_eq!((zone(&a, c), zone(&b, srv)), (a.ports[0].link(), b.ports[0].link()));
    a.execute(c, Op::Write(vec![5; 1500])).unwrap(); exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(srv, Op::Read(2000)).unwrap().bytes, vec![5; 1500]);
    let other = new(&mut a);
    a.execute(other, Op::Bind(v6("fe80::1", 0, 1))).unwrap();
    assert_eq!((a.execute(other, Op::Connect(v6("fe80::2", 8080, 7))).unwrap_err(), a.execute(other, Op::Connect(v6("fe80::2", 8080, 0))).unwrap_err()), (EINVAL, EINPROGRESS));

    // Two ports: identical link-local coexistence, Fast Open (scope errors + port 2 selection), reused index isolation.
    let (mut a, sa) = two_port_owner("fe80::1", "fe80::1");
    let mut peers = link_local_peers();
    let listeners = peers.each_mut().map(|(p, _)| { let l = listen_at(p, v6("fe80::2", 8080, 1), None); set(p, l, IPPROTO_TCP, TCP_FASTOPEN, 4); l });
    let ss = [1, 2].map(|sc| { let s = new(&mut a); a.execute(s, Op::Bind(v6("fe80::1", 9000, sc))).unwrap(); s });
    let again = new(&mut a);
    assert_eq!((a.execute(again, Op::Bind(v6("fe80::1", 9000, 2))).unwrap_err(), a.execute(ss[0], Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err()), (EADDRINUSE, EINVAL));
    for (i, &s) in ss.iter().enumerate() { assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, i as u32 + 1))).unwrap_err(), EINPROGRESS); }
    exchange_ports(&mut a, &sa, &mut peers);
    for (i, &s) in ss.iter().enumerate() {
        let sc = i as u32 + 1;
        assert_eq!((addr_of(&mut a, s, false), addr_of(&mut a, s, true), zone(&a, s)), (Some(v6("fe80::1", 9000, sc)), Some(v6("fe80::2", 8080, sc)), a.ports[i].link()));
        a.execute(s, Op::Write(vec![0x40 + i as u8; 1000])).unwrap();
    }
    exchange_ports(&mut a, &sa, &mut peers);
    for (i, (p, _)) in peers.iter_mut().enumerate() {
        let acc = p.execute(listeners[i], Op::Accept(0)).unwrap();
        assert_eq!((acc.addr, p.execute(acc.value as u64, Op::Read(2000)).unwrap().bytes, p.execute(listeners[i], Op::Accept(0)).unwrap_err()),
            (Some(v6("fe80::1", 9000, 1)), vec![0x40 + i as u8; 1000], EAGAIN));
    }

    // Fast Open (MSG_FASTOPEN + deferred) scope errors and port 2 routing.
    a.socket_policy.fast_open_client_policy = ntcp::FastOpenClientPolicy::ApplicationProtected;
    let data = [9u8; 10];
    let send = |to| Op::SendTo(vec![(data.as_ptr() as usize, data.len())], MSG_FASTOPEN, Some(to), None);
    let imp = new(&mut a);
    assert_eq!((a.execute(imp, send(v6("fe80::2", 8080, 0))).unwrap_err(), a.execute(imp, send(v6("fe80::2", 8080, 7))).unwrap_err()), (EINVAL, ENODEV));
    a.execute(imp, send(v6("fe80::2", 8080, 2))).unwrap();
    let def = new(&mut a);
    set(&mut a, def, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1);
    a.execute(def, Op::Connect(v6("fe80::2", 8080, 2))).unwrap();
    assert!(a.sockets[&def].deferred_peer.is_some() && addr_of(&mut a, def, true) == Some(v6("fe80::2", 8080, 2)));
    a.execute(def, Op::Send(vec![(data.as_ptr() as usize, data.len())], 0)).unwrap();
    assert!(a.sockets[&def].deferred_peer.is_none());
    a.service_egress().unwrap();
    assert!(sa[0].lock().unwrap().sent.is_empty() && sa[1].lock().unwrap().sent.len() == 2);
    exchange_ports(&mut a, &sa, &mut peers);
    for id in [imp, def] {
        let port = addr_of(&mut a, id, false).unwrap().port();
        assert_eq!((addr_of(&mut a, id, false), addr_of(&mut a, id, true), zone(&a, id)), (Some(v6("fe80::1", port, 2)), Some(v6("fe80::2", 8080, 2)), a.ports[1].link()));
        let acc = peers[1].0.execute(listeners[1], Op::Accept(0)).unwrap();
        assert_eq!(peers[1].0.execute(acc.value as u64, Op::Read(100)).unwrap().bytes, data);
    }
    assert_eq!(peers[0].0.execute(listeners[0], Op::Accept(0)).unwrap_err(), EAGAIN);

    // Reused interface index on port 2 leaves port 1 untouched and rejects stale socket (EINVAL/ENODEV).
    let (mut a, sa) = two_port_owner("fe80::1", "fe80::1");
    let mut peers = link_local_peers();
    let listeners = peers.each_mut().map(|(p, _)| listen_at(p, v6("fe80::2", 8080, 1), None));
    let (first, stale) = (new(&mut a), new(&mut a));
    a.execute(first, Op::Bind(v6("fe80::1", 9000, 1))).unwrap();
    assert_eq!(a.execute(first, Op::Connect(v6("fe80::2", 8080, 1))).unwrap_err(), EINPROGRESS);
    a.execute(stale, Op::Bind(v6("fe80::1", 9000, 2))).unwrap();
    exchange_ports(&mut a, &sa, &mut peers);
    let (child0, zone0) = (peers[0].0.execute(listeners[0], Op::Accept(0)).unwrap().value as u64, a.ports[0].link());
    let new_link = replace_link(&mut a, 1, 2, 1500, "fe80::1", "fe80::", 64);
    assert_eq!((a.execute(stale, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err(), a.execute(stale, Op::Connect(v6("fe80::2", 8080, 1))).unwrap_err(), a.execute(stale, Op::Connect(v6("fe80::2", 8080, 0))).unwrap_err()), (EINVAL, EINVAL, ENODEV));
    assert_eq!(addr_of(&mut a, stale, false), Some(v6("fe80::1", 9000, 2)));
    let fresh = new(&mut a);
    a.execute(fresh, Op::Bind(v6("fe80::1", 9000, 2))).unwrap();
    assert_eq!(a.execute(fresh, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err(), EINPROGRESS);
    a.execute(first, Op::Write(vec![0x61; 100])).unwrap();
    exchange_ports(&mut a, &sa, &mut peers);
    assert_eq!((peers[1].0.execute(listeners[1], Op::Accept(0)).unwrap().addr, zone(&a, fresh), zone(&a, first)), (Some(v6("fe80::1", 9000, 1)), Some(new_link), zone0));
    assert_eq!((peers[0].0.execute(child0, Op::Read(200)).unwrap().bytes, peers[0].0.execute(listeners[0], Op::Accept(0)).unwrap_err()), (vec![0x61; 100], EAGAIN));

    // Wildcard listener accepts on both ports with each arrival scope (v6only 0 and 1).
    for v6only in [0, 1] {
        let (mut a, sa) = two_port_owner("fe80::1", "fe80::1");
        let mut peers = link_local_peers();
        let l = listen_at(&mut a, v6("::", 8080, 0), Some(v6only));
        let cs: Vec<_> = peers.iter_mut().map(|(p, _)| { let c = new(p); assert_eq!(p.execute(c, Op::Connect(v6("fe80::1", 8080, 1))).unwrap_err(), EINPROGRESS); c }).collect();
        exchange_ports(&mut a, &sa, &mut peers);
        let mut scopes = Vec::new();
        for _ in 0..2 {
            let acc = a.execute(l, Op::Accept(0)).unwrap();
            let SocketAddr::V6(paddr) = acc.addr.unwrap() else { panic!() };
            let (child, port) = (acc.value as u64, paddr.scope_id() as usize - 1);
            assert_eq!((*paddr.ip(), addr_of(&mut a, child, false), zone(&a, child)), ("fe80::2".parse::<Ipv6Addr>().unwrap(), Some(v6("fe80::1", 8080, paddr.scope_id())), a.ports[port].link()));
            a.execute(child, Op::Write(vec![0x50 + port as u8; 100])).unwrap();
            scopes.push(paddr.scope_id());
        }
        scopes.sort();
        exchange_ports(&mut a, &sa, &mut peers);
        assert_eq!((scopes, addr_of(&mut a, l, false)), (vec![1, 2], Some(v6("::", 8080, 0))));
        for (i, (p, _)) in peers.iter_mut().enumerate() { assert_eq!(p.execute(cs[i], Op::Read(200)).unwrap().bytes, vec![0x50 + i as u8; 100]); }
    }

    // Global ports route per prefix; outside destinations leave via io.*.
    let (mut a, sa) = two_port_owner("2001:db8::1", "2001:db8:1::1");
    let mut peers = [owner_at("2001:db8::2".parse().unwrap(), false, 0, Vec::new(), false), owner_at("2001:db8:1::2".parse().unwrap(), false, 0, Vec::new(), false)];
    let listeners = [("2001:db8::2", 0), ("2001:db8:1::2", 1)].map(|(ip, i)| listen_at(&mut peers[i].0, SocketAddr::new(ip.parse().unwrap(), 8080), None));
    let cs = ["2001:db8::2", "2001:db8:1::2"].map(|ip| { let c = new(&mut a); assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(ip.parse().unwrap(), 8080))).unwrap_err(), EINPROGRESS); c });
    exchange_ports(&mut a, &sa, &mut peers);
    for (i, &c) in cs.iter().enumerate() {
        assert_eq!(addr_of(&mut a, c, false).unwrap().ip(), a.ports[i].address);
        a.execute(c, Op::Write(vec![0x60 + i as u8; 1200])).unwrap();
    }
    exchange_ports(&mut a, &sa, &mut peers);
    for (i, (p, _)) in peers.iter_mut().enumerate() {
        let child = p.execute(listeners[i], Op::Accept(0)).unwrap().value as u64;
        assert_eq!(p.execute(child, Op::Read(2000)).unwrap().bytes, vec![0x60 + i as u8; 1200]);
    }
    let routed = new(&mut a);
    assert_eq!(a.execute(routed, Op::Connect(SocketAddr::new("2001:db8:5::9".parse().unwrap(), 8080))).unwrap_err(), EINPROGRESS);
    a.service_egress().unwrap();
    assert!(sa[1].lock().unwrap().sent.is_empty());
    let syn = sa[0].lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ethernet::parse_ethernet(&syn).unwrap().payload[24..40], "2001:db8:5::9".parse::<Ipv6Addr>().unwrap().octets());
}

fn nd_owner_gso(mtus: [Option<u32>; 2], gso: Option<ntcp::GsoLimits>) -> (Owner, [Wire; 3]) {
    let mut cfg = SocketConfig::new("external", "fe80::9".parse::<IpAddr>().unwrap());
    (cfg.io.prefix, cfg.io.gso, cfg.tcp.connection.timestamps, cfg.tcp.connection.delayed_ack_us) = (Some(64), gso, false, 0);
    for name in ["b", "c"] {
        cfg.ports.push(crate::PortConfig {
            name: name.into(), interface: format!("external-{name}"), address: "fe80::1".parse().unwrap(),
            prefix: Some(64), next_hop_mac: None, gateways: Vec::new(), neighbors: Vec::new(),
        });
    }
    let pairs = [mock_io(1520, gso.is_some()), mock_io(mtus[0].unwrap_or(1520), gso.is_some()), mock_io(mtus[1].unwrap_or(1520), gso.is_some())];
    let states = [pairs[0].1.clone(), pairs[1].1.clone(), pairs[2].1.clone()];
    let backends = pairs.into_iter().enumerate().map(|(i, (io, _))| eth_io(io, [2, 0, 0, 0, 0, 1 + i as u8], (i == 0).then_some([8; 6]))).collect();
    let mut o = Owner::external_backends(&cfg, backends).unwrap();
    o.test_now = Some(0);
    (o, states)
}
fn nd_ns_pkt(src: &str, dst: Ipv6Addr, target: Ipv6Addr, sllao: Option<[u8; 6]>) -> Vec<u8> {
    let src_ip: Ipv6Addr = src.parse().unwrap();
    let mut msg = [0; 32];
    let n = ntcp_icmp::encode_solicitation(ntcp::IpMetadata { source: src_ip.into(), destination: dst.into() }, ntcp_icmp::NeighborSolicitation { target, source_link_layer: sllao }, &mut msg).unwrap();
    ipv6_packet(src_ip, dst, 58, 0, 255, &msg[..n])
}
fn nd_na_pkt(src: Ipv6Addr, dst: Ipv6Addr, target: Ipv6Addr, mac: [u8; 6], solicited: bool) -> Vec<u8> {
    let mut msg = [0; 32];
    let n = ntcp_icmp::encode_advertisement(ntcp::IpMetadata { source: src.into(), destination: dst.into() }, ntcp_icmp::NeighborAdvertisement {
        router: false, solicited, override_: true, target, target_link_layer: Some(mac),
    }, &mut msg).unwrap();
    ipv6_packet(src, dst, 58, 0, 255, &msg[..n])
}
fn echo_to_own(src: &str) -> Vec<u8> {
    let (src_ip, own): (Ipv6Addr, Ipv6Addr) = (src.parse().unwrap(), "fe80::1".parse().unwrap());
    let mut msg = [0; 16];
    let n = ntcp_icmp::encode_echo(ntcp::IpMetadata { source: src_ip.into(), destination: own.into() }, ntcp_icmp::EchoKind::Request, 5, 1, &mut msg, 8).unwrap();
    ipv6_packet(src_ip, own, 58, 0, 64, &msg[..n])
}
fn solicitation(frame: &[u8]) -> Option<(Ipv6Addr, ntcp_icmp::NeighborSolicitation)> {
    let pkt = ntcp_ip6::parse(ntcp_ethernet::parse_ethernet(frame).ok()?.payload).ok()?;
    if pkt.protocol != 58 { return None; }
    match (ntcp_icmp::decode_neighbor(pkt.ip, 255, pkt.payload).ok()?, pkt.ip.source) {
        (ntcp_icmp::NeighborMessage::Solicitation(ns), IpAddr::V6(src)) => Some((src, ns)),
        _ => None,
    }
}
fn exchange_nd_lengths(a: &mut Owner, sa: &[Wire; 3], peers: &mut [(Owner, Wire); 2], seen: &mut [Vec<(Ipv6Addr, [u8; 6])>; 2], lengths: &mut [Vec<usize>; 2]) {
    for _ in 0..32 {
        let mut prog = false;
        a.test_now = a.test_now.map(|t| t + 1000);
        a.service_discovery(); a.service_egress().unwrap();
        for (i, (peer, sp)) in peers.iter_mut().enumerate() {
            while let Some(f) = sa[i + 1].lock().unwrap().sent.pop_front() {
                prog = true;
                let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
                assert_eq!(eth.source, [2, 0, 0, 0, 0, 2 + i as u8]);
                if let Some((src, ns)) = solicitation(&f) {
                    seen[i].push((src, eth.destination));
                    if !src.is_unspecified() {
                        assert_eq!(ns.source_link_layer, Some([2, 0, 0, 0, 0, 2 + i as u8]));
                        a.input_link(i + 1, &nd_na_pkt("fe80::2".parse().unwrap(), src, ns.target, ND_PEER[i], true), Default::default(), None, false);
                    }
                    continue;
                }
                assert_eq!(eth.destination, ND_PEER[i]);
                let pkt = ntcp_ip6::parse(eth.payload).unwrap();
                if pkt.protocol == 6 { lengths[i].push(40 + pkt.payload.len()); }
                peer.input_ip_metadata(eth.payload, Default::default(), None);
            }
            peer.events(); peer.service_egress().unwrap();
            while let Some(f) = sp.lock().unwrap().sent.pop_front() {
                a.input_link(i + 1, ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None, false); prog = true;
            }
            peer.events();
        }
        a.events();
        if !prog && !a.egress.as_ref().unwrap().has_held() { return; }
    }
}
fn exchange_nd(a: &mut Owner, sa: &[Wire; 3], peers: &mut [(Owner, Wire); 2], seen: &mut [Vec<(Ipv6Addr, [u8; 6])>; 2]) {
    exchange_nd_lengths(a, sa, peers, seen, &mut [Vec::new(), Vec::new()]);
}
fn run_dad(a: &mut Owner, sa: &[Wire; 3], peers: &mut [(Owner, Wire); 2]) -> [Vec<(Ipv6Addr, [u8; 6])>; 2] {
    let mut seen = [Vec::new(), Vec::new()];
    for step in 0..=30 { a.test_now = Some(step * 100_000); exchange_nd(a, sa, peers, &mut seen); }
    seen
}
fn nd_owner_assigned_gso(mtus: [Option<u32>; 2], gso: Option<ntcp::GsoLimits>) -> (Owner, [Wire; 3]) {
    let (mut a, sa) = nd_owner_gso(mtus, gso);
    run_dad(&mut a, &sa, &mut link_local_peers());
    for i in 1..3 { assert_eq!(a.host.as_ref().unwrap().neighbor_address_state(a.ports[i].link().unwrap(), "fe80::1".parse().unwrap()), Some(ntcp_host::AddressState::Assigned)); }
    (a, sa)
}
fn sent_icmp6(st: &Wire) -> Vec<(u8, [u8; 6], IpAddr)> {
    let mut out = Vec::new();
    while let Some(f) = st.lock().unwrap().sent.pop_front() {
        let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
        let pkt = ntcp_ip6::parse(eth.payload).unwrap();
        assert_eq!(pkt.protocol, 58);
        out.push((pkt.payload[0], eth.destination, pkt.ip.destination));
    }
    out
}

#[test]
fn neighbor_discovery_dad_resolution_echo_solicitations_and_dad_failure() {
    let (mut a, sa) = nd_owner_gso([None; 2], None);
    let s0 = new(&mut a);
    assert_eq!(a.execute(s0, Op::Bind(v6("fe80::1", 9000, 2))).unwrap_err(), EADDRNOTAVAIL);
    let mut peers = link_local_peers();
    let listeners = peers.each_mut().map(|(p, _)| listen_at(p, v6("fe80::2", 8080, 1), None));
    let mut seen = run_dad(&mut a, &sa, &mut peers);
    let own: Ipv6Addr = "fe80::1".parse().unwrap();
    let gmac = ntcp_ethernet::ipv6_multicast_mac(ntcp_ethernet::solicited_node(own)).unwrap();
    for (i, probes) in seen.iter().enumerate() {
        assert_eq!(probes, &vec![(Ipv6Addr::UNSPECIFIED, gmac)]);
        assert_eq!(a.host.as_ref().unwrap().neighbor_address_state(a.ports[i + 1].link().unwrap(), own), Some(ntcp_host::AddressState::Assigned));
    }
    let ss = [2, 3].map(|sc| {
        let s = if sc == 2 { s0 } else { new(&mut a) };
        a.execute(s, Op::Bind(v6("fe80::1", 9000, sc))).unwrap();
        assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, sc))).unwrap_err(), EINPROGRESS);
        s
    });
    a.service_egress().unwrap();
    assert!(sa[1..].iter().all(|s| s.lock().unwrap().sent.is_empty()));
    exchange_nd(&mut a, &sa, &mut peers, &mut seen);
    let peer_mac = ntcp_ethernet::ipv6_multicast_mac(ntcp_ethernet::solicited_node("fe80::2".parse().unwrap())).unwrap();
    for (i, &s) in ss.iter().enumerate() {
        assert_eq!(seen[i][1..], [(own, peer_mac)]);
        let (st, mac, _) = a.host.as_ref().unwrap().neighbor(a.ports[i + 1].link().unwrap(), "fe80::2".parse().unwrap()).unwrap();
        assert_eq!((st, mac, addr_of(&mut a, s, true)), (ntcp_host::NeighborState::Reachable, Some(ND_PEER[i]), Some(v6("fe80::2", 8080, i as u32 + 2))));
        a.execute(s, Op::Write(vec![0x50 + i as u8; 3000])).unwrap();
    }
    exchange_nd(&mut a, &sa, &mut peers, &mut seen);
    for (i, (p, _)) in peers.iter_mut().enumerate() {
        let child = p.execute(listeners[i], Op::Accept(0)).unwrap().value as u64;
        assert_eq!(p.execute(child, Op::Read(4000)).unwrap().bytes, vec![0x50 + i as u8; 3000]);
    }
    assert_eq!(seen.map(|s| s.len()), [2, 2]);

    // Echo replies resolve next hops; peer solicitations answered without pending ND timer.
    let (mut a, sa) = nd_owner_assigned_gso([None; 2], None);
    let (group, peer2, peer3): (_, Ipv6Addr, Ipv6Addr) = (ntcp_ethernet::solicited_node(own), "fe80::2".parse().unwrap(), "fe80::3".parse().unwrap());
    a.input_link(1, &nd_ns_pkt("fe80::2", group, own, Some(ND_PEER[0])), Default::default(), None, true);
    a.input_link(1, &echo_to_own("fe80::2"), Default::default(), None, false);
    a.input_link(2, &echo_to_own("fe80::3"), Default::default(), None, false);
    a.service_discovery(); a.service_egress().unwrap(); a.service_discovery();
    let s1 = sent_icmp6(&sa[1]);
    assert!(s1.contains(&(136, ND_PEER[0], peer2.into())) && s1.contains(&(129, ND_PEER[0], peer2.into())));
    assert_eq!(a.host.as_ref().unwrap().neighbor(a.ports[1].link().unwrap(), peer2).map(|n| n.0), Some(ntcp_host::NeighborState::Delay));
    let sol3 = ntcp_ethernet::solicited_node(peer3);
    assert_eq!(sent_icmp6(&sa[2]), [(135, ntcp_ethernet::ipv6_multicast_mac(sol3).unwrap(), sol3.into())]);
    a.service_egress().unwrap(); assert!(sa[2].lock().unwrap().sent.is_empty());
    a.input_link(2, &nd_na_pkt(peer3, own, peer3, ND_PEER[1], true), Default::default(), None, false);
    a.service_egress().unwrap();
    assert_eq!(sent_icmp6(&sa[2]), [(129, ND_PEER[1], peer3.into())]);

    let (mut a, sa) = nd_owner_assigned_gso([None; 2], None);
    let all_nodes: Ipv6Addr = "ff02::1".parse().unwrap();
    let sent_na = |st: &Wire| -> Vec<_> {
        let mut out = Vec::new();
        while let Some(f) = st.lock().unwrap().sent.pop_front() {
            let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
            let pkt = ntcp_ip6::parse(eth.payload).unwrap();
            if let Ok(ntcp_icmp::NeighborMessage::Advertisement(na)) = ntcp_icmp::decode_neighbor(pkt.ip, 255, pkt.payload) { out.push((eth.destination, pkt.ip.destination, na)); }
        }
        out
    };
    let solicit = |a: &mut Owner, port, src, dst: Ipv6Addr, sllao| {
        assert_eq!(a.host.as_ref().unwrap().next_neighbor_deadline(), None);
        a.input_link(port, &nd_ns_pkt(src, dst, own, sllao), Default::default(), None, dst.is_multicast());
        a.test_now = a.test_now.map(|t| t + 1000); a.service_discovery();
        assert_eq!(a.host.as_ref().unwrap().next_neighbor_deadline(), None);
    };
    let ans = |sol, mac| ntcp_icmp::NeighborAdvertisement { router: false, solicited: sol, override_: true, target: own, target_link_layer: Some(mac) };
    solicit(&mut a, 1, "fe80::2", group, Some(ND_PEER[0]));
    assert_eq!((sent_na(&sa[1]), a.host.as_ref().unwrap().neighbor(a.ports[1].link().unwrap(), peer2).map(|n| n.0)),
        (vec![(ND_PEER[0], peer2.into(), ans(true, [2, 0, 0, 0, 0, 2]))], Some(ntcp_host::NeighborState::Stale)));
    solicit(&mut a, 2, "::", group, None);
    assert_eq!(sent_na(&sa[2]), [(ntcp_ethernet::ipv6_multicast_mac(all_nodes).unwrap(), all_nodes.into(), ans(false, [2, 0, 0, 0, 0, 3]))]);
    solicit(&mut a, 1, "fe80::2", own, None);
    assert!(sent_na(&sa[1]) == [(ND_PEER[0], peer2.into(), ans(true, [2, 0, 0, 0, 0, 2]))] && sa[2].lock().unwrap().sent.is_empty());

    // DAD failure on port b leaves port c usable.
    let (mut a, sa) = nd_owner_gso([None; 2], None);
    a.input_link(1, &nd_ns_pkt("::", group, own, None), Default::default(), None, true);
    let seen = run_dad(&mut a, &sa, &mut link_local_peers());
    assert_eq!((a.host.as_ref().unwrap().neighbor_address_state(a.ports[1].link().unwrap(), own), a.host.as_ref().unwrap().neighbor_address_state(a.ports[2].link().unwrap(), own)),
        (Some(ntcp_host::AddressState::Duplicate), Some(ntcp_host::AddressState::Assigned)));
    assert!(seen[0].is_empty() && seen[1].len() == 1);
    let (blk, ok) = (new(&mut a), new(&mut a));
    assert_eq!((a.execute(blk, Op::Bind(v6("fe80::1", 9000, 2))).unwrap_err(), a.execute(blk, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err()), (EADDRNOTAVAIL, EADDRNOTAVAIL));
    a.execute(ok, Op::Bind(v6("fe80::1", 9000, 3))).unwrap();
    assert_eq!(a.execute(ok, Op::Connect(v6("fe80::2", 8080, 3))).unwrap_err(), EINPROGRESS);
    for _ in 0..3 { a.test_now = a.test_now.map(|t| t + 1000); a.service_discovery(); a.service_egress().unwrap(); }
    assert!(sa[1].lock().unwrap().sent.is_empty() && sent_icmp6(&sa[2]).iter().any(|&(k, ..)| k == 135));
}

#[test]
fn ipv4_static_neighbor_gateways_and_redirects() {
    let build = |multi: bool| -> (Owner, Vec<Wire>) {
        let mut cfg = SocketConfig::new("external", if multi { "10.73.0.2" } else { "10.73.1.2" }.parse::<IpAddr>().unwrap());
        cfg.io.prefix = Some(24);
        let gws = vec![("10.80.0.0/16".parse().unwrap(), "10.73.1.1".parse().unwrap())];
        let nbrs = vec![("10.73.1.1".parse().unwrap(), ND_PEER[0]), ("10.73.1.7".parse().unwrap(), ND_PEER[1])];
        if multi {
            cfg.ports.push(crate::PortConfig { name: "b".into(), interface: "external-b".into(), address: "10.73.1.2".parse().unwrap(), prefix: Some(24), next_hop_mac: None, gateways: gws, neighbors: nbrs });
        } else {
            (cfg.io.gateways, cfg.io.neighbors) = (gws, nbrs);
        }
        let mut checked = cfg.clone();
        checked.io.backend = crate::Backend::AfPacket;
        if multi { checked.io.next_hop_mac = Some([8; 6]); }
        checked.validate().unwrap();
        let (mut states, mut backends) = (Vec::new(), Vec::new());
        for i in 0..=usize::from(multi) {
            let (io, st) = mock_io(1520, false);
            states.push(st);
            backends.push(eth_io(io, [2, 0, 0, 0, 0, 1 + i as u8], (multi && i == 0).then_some([8; 6])));
        }
        let mut a = Owner::external_backends(&cfg, backends).unwrap();
        a.test_now = Some(0);
        (a, states)
    };
    let v4 = |addr: &str, p: u16| SocketAddr::new(addr.parse().unwrap(), p);
    for multi in [false, true] {
        let ((mut a, states), pi) = (build(multi), usize::from(multi));
        for (dst, mac) in [("10.80.0.5", ND_PEER[0]), ("10.73.1.7", ND_PEER[1])] {
            let s = new(&mut a);
            assert_eq!(a.execute(s, Op::Connect(v4(dst, 80))).unwrap_err(), EINPROGRESS);
            a.service_egress().unwrap();
            let f = states[pi].lock().unwrap().sent.pop_front().expect("SYN");
            let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
            let ip = ntcp_ip::parse(eth.payload, false).unwrap();
            assert_eq!((eth.destination, eth.source, ip.ip.destination, ip.ip.source), (mac, [2, 0, 0, 0, 0, 1 + pi as u8], dst.parse().unwrap(), "10.73.1.2".parse().unwrap()));
            if multi { assert!(states[0].lock().unwrap().sent.is_empty()); }
        }
        let s = new(&mut a);
        let _ = a.execute(s, Op::Connect(v4(if multi { "10.73.1.9" } else { "10.99.0.1" }, 80)));
        a.service_egress().unwrap();
        assert!(states.iter().all(|st| st.lock().unwrap().sent.is_empty()));
    }
    let (mut a, states) = build(true);
    let s = new(&mut a);
    assert_eq!(a.execute(s, Op::Connect(v4("10.80.0.5", 80))).unwrap_err(), EINPROGRESS);
    a.service_egress().unwrap();
    let syn = ntcp_ethernet::parse_ethernet(&states[1].lock().unwrap().sent.pop_front().unwrap()).unwrap().payload.to_vec();
    let redirect = |gw: [u8; 4]| {
        let mut icmp = vec![5, 1, 0, 0]; icmp.extend_from_slice(&gw); icmp.extend_from_slice(&syn[..28]);
        let sum = ntcp_icmp::checksum(&icmp); icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        ipv4_packet(Ipv4Addr::new(10, 73, 1, 1), Ipv4Addr::new(10, 73, 1, 2), 1, 0, true, 64, &icmp)
    };
    let retx = |a: &mut Owner, at| {
        a.test_now = Some(at); a.endpoint.on_timeout(at, 32).unwrap(); a.service_egress().unwrap();
        let f = states[1].lock().unwrap().sent.pop_front().unwrap();
        let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
        assert_eq!(&eth.payload[16..20], &syn[16..20]);
        eth.destination
    };
    a.input_link(1, &redirect([10, 73, 1, 8]), Default::default(), None, false);
    assert_eq!(retx(&mut a, 1_500_000), ND_PEER[0]);
    a.input_link(1, &redirect([10, 73, 1, 7]), Default::default(), None, false);
    assert_eq!(retx(&mut a, 5_000_000), ND_PEER[1]);
}

#[test]
fn unresolved_syn_and_unrestorable_held_output_survive_resolution_failure() {
    let (mut a, sa) = nd_owner_assigned_gso([None; 2], None);
    let (start, s) = (a.test_now.unwrap(), new(&mut a));
    a.execute(s, Op::Bind(v6("fe80::1", 9000, 2))).unwrap();
    assert_eq!(a.execute(s, Op::Connect(v6("fe80::5", 8080, 2))).unwrap_err(), EINPROGRESS);
    let gmac = ntcp_ethernet::ipv6_multicast_mac(ntcp_ethernet::solicited_node("fe80::5".parse().unwrap())).unwrap();
    let (mut sols, mut soft_err, mut now) = (Vec::new(), false, start);
    let step = |a: &mut Owner, now: u64, sols: &mut Vec<u64>| {
        a.test_now = Some(now); a.endpoint.on_timeout(now, BUDGET).unwrap(); a.service_discovery(); a.service_egress().unwrap(); a.events();
        while let Some(f) = sa[1].lock().unwrap().sent.pop_front() {
            let (src, ns) = solicitation(&f).expect("only solicitations");
            assert_eq!((src, ns.target, ntcp_ethernet::parse_ethernet(&f).unwrap().destination), ("fe80::1".parse().unwrap(), "fe80::5".parse().unwrap(), gmac));
            sols.push(now - start);
        }
        assert!(sa[2].lock().unwrap().sent.is_empty());
    };
    while now < start + 20_000_000 {
        now += 10_000; step(&mut a, now, &mut sols);
        let err = a.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).map_or_else(|e| e, |r| r.value);
        assert!([0, EAGAIN, EHOSTUNREACH].contains(&err));
        soft_err |= err == EHOSTUNREACH;
    }
    let mut attempts: Vec<Vec<u64>> = Vec::new();
    for &at in &sols {
        match attempts.last_mut() {
            Some(att) if at - att.last().unwrap() < 1_500_000 => att.push(at),
            _ => attempts.push(vec![at]),
        }
    }
    assert!(soft_err && attempts.len() >= 4 && attempts.windows(2).all(|w| w[0].len() == 3 && (2_000_000..2_100_000).contains(&(w[1][0] - w[0][2]))));
    assert_eq!(a.endpoint.transport_info(cid(&a, s)).unwrap().retransmitted, 0);
    while a.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).map_or_else(|e| e, |r| r.value) != ETIMEDOUT {
        now += 500_000; assert!(now < start + 400_000_000); step(&mut a, now, &mut sols);
    }
    let dl = SocketConfig::new("external", "fe80::9".parse::<IpAddr>().unwrap()).tcp.connection.user_timeout_us.max(180_000_000);
    assert!((dl..dl + 4_000_000).contains(&(now - start)));

    let (mut a, sa) = nd_owner_assigned_gso([None; 2], None);
    let mut peers = link_local_peers();
    let (l, mut seen, s) = (listen_at(&mut peers[0].0, v6("fe80::2", 8080, 1), None), [Vec::new(), Vec::new()], new(&mut a));
    a.execute(s, Op::Bind(v6("fe80::1", 9000, 2))).unwrap();
    assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err(), EINPROGRESS);
    exchange_nd(&mut a, &sa, &mut peers, &mut seen);
    a.execute(s, Op::Write(vec![0x61; 1000])).unwrap();
    exchange_nd(&mut a, &sa, &mut peers, &mut seen);
    let child = peers[0].0.execute(l, Op::Accept(0)).unwrap().value as u64;
    assert_eq!(peers[0].0.execute(child, Op::Read(4000)).unwrap().bytes, vec![0x61; 1000]);
    a.execute(s, Op::Write(vec![0x62; 1000])).unwrap();
    let (link, peer_ip, id, start) = (a.ports[1].link().unwrap(), "fe80::2".parse().unwrap(), cid(&a, s), a.test_now.unwrap());
    let (mut now, mut removed) = (start, false);
    let step2 = |a: &mut Owner, now| {
        a.test_now = Some(now); a.expire_egress(now).unwrap(); a.endpoint.on_timeout(now, BUDGET).unwrap();
        a.service_discovery(); a.service_egress().unwrap(); a.events(); sa[1].lock().unwrap().sent.clear();
        a.execute(s, Op::Get(SOL_SOCKET, SO_ERROR)).map_or_else(|e| e, |r| r.value)
    };
    loop {
        now += 50_000; assert!(now < start + 250_000_000);
        let err = step2(&mut a, now); assert!([0, EAGAIN, EHOSTUNREACH].contains(&err));
        removed |= a.host.as_ref().unwrap().neighbor(link, peer_ip).is_none();
        if err == EHOSTUNREACH { break; }
    }
    let failed = now;
    while now < failed + 3_000_000 { now += 50_000; step2(&mut a, now); }
    assert!(removed && (a.endpoint.close_reason(id).unwrap(), a.endpoint.state(id).unwrap()) == (None, ntcp::State::Established));
    let mut deliv = Vec::new();
    while deliv.len() < 1000 {
        now += 50_000; assert!(now < start + 290_000_000);
        a.test_now = Some(now); a.endpoint.on_timeout(now, BUDGET).unwrap();
        exchange_nd(&mut a, &sa, &mut peers, &mut seen); now = a.test_now.unwrap();
        if let Ok(r) = peers[0].0.execute(child, Op::Read(4000)) { deliv.extend(r.bytes); }
    }
    assert_eq!((deliv, a.endpoint.close_reason(id).unwrap()), (vec![0x62; 1000], None));
}

//= https://www.rfc-editor.org/rfc/rfc8201#section-5.2
//= type=test
//= reason=Each IPv6 link keeps its own Path MTU information. PathService keys learned estimates by context, source, destination with its zone, routing DSCP, link, next hop and route generation, and a link-local destination carries an authoritative LinkId zone (context, slot, generation) with which Host::prepare selects and acquires the path on exactly that link before TCP construction. T18 carries this scoped tuple through Endpoint and Host factories, listeners (an exact address and zone beats the wildcard; wildcard children carry the arrival link), TIME-WAIT, digests, Fast Open and MSS caches, Host UDP flows and zone-constrained ICMP correlation; the native runtime resolves sin6_scope_id through its interface-index-to-live-link map over a bounded collection of configured ports, each with its own link, addresses and routes, and IPv6 Ethernet ports resolve next hops by bounded host Neighbor Discovery. Host tests (ntcp-host src/tests/scoped.rs) keep identical link-local pairs on two links as separate connections and UDP flows, and a PTB correlated with one link's submission lowers only that link's estimate; the native two-port test neighbor_discovery_ports_keep_path_mtu_per_link probes each connection up to its own link MTU (1500 and 1400), and a checksummed PTB quoting a packet definitely submitted on one port lowers only that port's estimate and packet sizes while the other port's estimate and both first-hop MTUs stay unchanged; the integration/rfc_host scoped two-link case (one native runtime owning two veth links of MTU 1500 and 1400 to one Linux peer namespace, identical link-local pairs, captured DAD and NS/NA, hashed TCP streams on both links) shows a checksummed, harness-injected PTB quoting a captured packet on link A lowering only A's learned PMTU and packet sizes while link B keeps 1400-octet packets and both first-hop MTUs stay unchanged, and later connections start at their own link's value.
//# Ideally, a PMTU value should be associated with a specific path traversed by packets exchanged between the source and destination nodes. However, in most cases a node will not have enough information to completely and accurately identify such a path. Rather, a node must associate a PMTU value with some local representation of a path. It is left to the implementation to select the local representation of a path. For nodes with multiple interfaces, Path MTU information should be maintained for each IPv6 link.
#[test]
fn neighbor_discovery_ports_keep_path_mtu_per_link() {
    let (mut a, sa) = nd_owner_assigned_gso([Some(1500), Some(1400)], None);
    let mut peers = link_local_peers();
    let listeners: Vec<_> = peers.iter_mut().map(|(p, _)| listen_at(p, v6("fe80::2", 8080, 1), None)).collect();
    let (mut seen, ss) = ([Vec::new(), Vec::new()], [2, 3].map(|sc| {
        let s = new(&mut a);
        a.execute(s, Op::Bind(v6("fe80::1", 9000, sc))).unwrap();
        assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, sc))).unwrap_err(), EINPROGRESS);
        s
    }));
    exchange_nd(&mut a, &sa, &mut peers, &mut seen);
    let children: Vec<_> = peers.iter_mut().zip(&listeners).map(|((p, _), &l)| p.execute(l, Op::Accept(0)).unwrap().value as u64).collect();
    let mtu = |a: &Owner, s| a.endpoint.path_mtu_info(cid(a, s)).unwrap().unwrap().current_mtu;
    let fhop = |a: &Owner, s| a.host.as_ref().unwrap().binding(cid(a, s)).unwrap().snapshot.first_hop_mtu();
    assert_eq!([fhop(&a, ss[0]), fhop(&a, ss[1])], [1500, 1400]);
    let mut transfer = |a: &mut Owner, peers: &mut [(Owner, Wire); 2], rounds| {
        let mut lengths = [Vec::new(), Vec::new()];
        for _ in 0..rounds {
            for &s in &ss { a.execute(s, Op::Write(vec![7; 20_000])).unwrap(); }
            for _ in 0..8 {
                a.test_now = a.test_now.map(|t| t + 50_000);
                a.endpoint.on_timeout(a.test_now.unwrap(), BUDGET).unwrap();
                exchange_nd_lengths(a, &sa, peers, &mut seen, &mut lengths);
            }
            for (i, (p, _)) in peers.iter_mut().enumerate() { while p.execute(children[i], Op::Read(65536)).is_ok_and(|r| !r.bytes.is_empty()) {} }
        }
        lengths
    };
    let lengths = transfer(&mut a, &mut peers, 40);
    assert_eq!([mtu(&a, ss[0]), mtu(&a, ss[1])], [1500, 1400]);
    assert!(lengths[0].iter().all(|&n| n <= 1500) && lengths[0].contains(&1500) && lengths[1].iter().all(|&n| n <= 1400) && lengths[1].contains(&1400));
    a.execute(ss[0], Op::Write(vec![9; 1440])).unwrap();
    a.test_now = a.test_now.map(|t| t + 1000); a.service_egress().unwrap();
    let f = sa[1].lock().unwrap().sent.pop_front().expect("port b data");
    let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
    let quoted = &eth.payload[..ntcp_ip6::parse(eth.payload).map(|p| 40 + p.payload.len()).unwrap()];
    assert!(eth.destination == ND_PEER[0] && quoted.len() == 1500);
    a.input_link(1, &feedback(quoted, 2, 0, 1300), Default::default(), None, false);
    assert_eq!([mtu(&a, ss[0]), mtu(&a, ss[1])], [1500, 1400]);
    for _ in 0..4 {
        if mtu(&a, ss[0]) == 1300 { break; }
        let dl = a.endpoint.next_deadline().unwrap();
        a.test_now = Some(dl.max(a.test_now.unwrap()));
        a.endpoint.on_timeout(a.test_now.unwrap(), BUDGET).unwrap();
    }
    let lengths = transfer(&mut a, &mut peers, 4);
    assert_eq!(([mtu(&a, ss[0]), mtu(&a, ss[1])], [fhop(&a, ss[0]), fhop(&a, ss[1])]), ([1300, 1400], [1500, 1400]));
    assert!(lengths[0].iter().all(|&n| n <= 1300) && lengths[0].contains(&1300) && lengths[1].contains(&1400));
}

#[test]
fn blocked_resolution_holds_partial_gso_and_shared_output_until_the_advertisement() {
    const GSO: ntcp::GsoLimits = ntcp::GsoLimits { max_bytes: 65536, max_segments: 4 };
    const MOVED: [u8; 6] = [2, 0, 0, 0, 0, 0x1a];
    let held_seg = |a: &Owner, id| a.endpoint.transmit_segmentation(a.egress.as_ref().unwrap().attempt(id));
    for zc in [false, true] {
        let (mut a, sa) = nd_owner_assigned_gso([None; 2], (!zc).then_some(GSO));
        let mut peers = link_local_peers();
        let (l, mut seen, s) = (listen_at(&mut peers[0].0, v6("fe80::2", 8080, 1), None), [Vec::new(), Vec::new()], new(&mut a));
        a.execute(s, Op::Bind(v6("fe80::1", 9000, 2))).unwrap();
        set(&mut a, s, IPPROTO_TCP, TCP_NODELAY, 1);
        if zc { set(&mut a, s, SOL_SOCKET, SO_ZEROCOPY, 1); }
        assert_eq!(a.execute(s, Op::Connect(v6("fe80::2", 8080, 2))).unwrap_err(), EINPROGRESS);
        exchange_nd(&mut a, &sa, &mut peers, &mut seen);
        let (child, id, link, peer_ip): (_, _, _, Ipv6Addr) = (peers[0].0.execute(l, Op::Accept(0)).unwrap().value as u64, cid(&a, s), a.ports[1].link().unwrap(), "fe80::2".parse().unwrap());
        let nstate = |a: &Owner| a.host.as_ref().unwrap().neighbor(link, peer_ip).map(|n| n.0);
        assert_eq!(nstate(&a), Some(ntcp_host::NeighborState::Reachable));
        let mut now = a.test_now.unwrap();
        let mut tick = |a: &mut Owner, dt: u64| {
            now += dt; a.test_now = Some(now); a.endpoint.on_timeout(now, BUDGET).unwrap();
            a.service_discovery(); a.service_egress().unwrap(); a.events();
        };
        for _ in 0..50 { tick(&mut a, 1_000_000); }
        assert_eq!(nstate(&a), Some(ntcp_host::NeighborState::Stale));
        a.input_link(1, &echo_to_own("fe80::2"), Default::default(), None, false);
        let mut probes = 0;
        for _ in 0..100 {
            tick(&mut a, 100_000);
            while let Some(f) = sa[1].lock().unwrap().sent.pop_front() {
                assert_eq!(ntcp_ethernet::parse_ethernet(&f).unwrap().destination, ND_PEER[0]);
                if let Some((_, ns)) = solicitation(&f) { assert_eq!(ns.target, peer_ip); probes += 1; }
            }
        }
        let mss = a.endpoint.transport_info(id).unwrap().mss as usize;
        assert!((probes, nstate(&a)) == (3, None) && a.endpoint.transport_info(id).unwrap().cwnd as usize == 3 * mss);
        let data: Vec<u8> = (0..3 * mss).map(|i| (i % 251) as u8).collect();
        let reg = crate::RegisteredPayload::register(Payload::from_vec(data.clone())).unwrap();
        let ptr = reg.as_slice().as_ptr();
        if zc { send_zc(&mut a, s, ptr, data.len()); } else { a.execute(s, Op::Write(data.clone())).unwrap(); }
        let progress = a.endpoint.send_progress(id).unwrap();
        let mut solicited = Vec::new();
        for _ in 0..5 {
            tick(&mut a, 1000);
            while let Some(f) = sa[1].lock().unwrap().sent.pop_front() {
                let (_, ns) = solicitation(&f).expect("only solicitation");
                solicited.push((ns.target, ntcp_ethernet::parse_ethernet(&f).unwrap().destination));
            }
        }
        let info = a.endpoint.transport_info(id).unwrap();
        assert_eq!(solicited, [(peer_ip, ntcp_ethernet::ipv6_multicast_mac(ntcp_ethernet::solicited_node(peer_ip)).unwrap())]);
        assert!(sa[1].lock().unwrap().held_zc.is_empty() && (info.unacked, info.retransmitted, info.rto_backoff, a.endpoint.send_progress(id).unwrap()) == (0, 0, 0, progress));
        a.collect_zero_copy();
        assert!(a.sockets[&s].completions.is_empty() && a.endpoint.is_output_reserved(id));
        if !zc { let seg = held_seg(&a, id).unwrap(); assert!(seg.payload_len >= 2 * seg.segment_payload_len); }
        a.input_link(1, &nd_na_pkt(peer_ip, "fe80::1".parse().unwrap(), peer_ip, MOVED, true), Default::default(), None, false);
        sa[1].lock().unwrap().max_tx_budget = Some(1);
        tick(&mut a, 1000);
        let cnt = || { let st = sa[1].lock().unwrap(); st.sent.len() + st.held_zc.len() };
        assert_eq!((cnt(), held_seg(&a, id).is_some()), (1, !zc));
        tick(&mut a, 1000); assert_eq!(cnt(), 1);
        sa[1].lock().unwrap().max_tx_budget = None;
        for _ in 0..4 { tick(&mut a, 1000); }
        let frames: Vec<Vec<u8>> = {
            let mut st = sa[1].lock().unwrap();
            let (mut out, mut off): (Vec<_>, _) = (st.sent.drain(..).collect(), 0);
            for p in &st.held_zc {
                let mut f = p.header.clone();
                for part in &p.payload { assert_eq!(part.as_slice().as_ptr(), ptr.wrapping_add(off)); off += part.len(); f.extend_from_slice(part.as_slice()); }
                out.push(f);
            }
            assert_eq!(off, if zc { data.len() } else { 0 });
            out
        };
        let (mut next, mut carried) = (progress.unacknowledged_sequence, 0);
        for f in &frames {
            let eth = ntcp_ethernet::parse_ethernet(f).unwrap();
            let pkt = ntcp_ip6::parse(eth.payload).unwrap();
            let tcp = ntcp::wire::parse(pkt.ip, pkt.payload).unwrap();
            assert!(eth.destination == MOVED && tcp.header.sequence == next);
            next = next.wrapping_add(tcp.payload.len() as u32); carried += tcp.payload.len();
            peers[0].0.input_ip_metadata(eth.payload, Default::default(), None);
        }
        drop(reg); peers[0].0.events();
        assert!((carried, frames.len()) == (data.len(), 3) && peers[0].0.execute(child, Op::Read(8000)).unwrap().bytes == data);
        peers[0].0.service_egress().unwrap();
        while let Some(f) = peers[0].1.lock().unwrap().sent.pop_front() {
            a.input_link(1, ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default(), None, false);
        }
        a.events(); sa[1].lock().unwrap().held_zc.clear(); a.collect_zero_copy();
        let info = a.endpoint.transport_info(id).unwrap();
        let comps: Vec<_> = a.sockets[&s].completions.iter().cloned().collect();
        assert_eq!((info.unacked, info.retransmitted, comps), (0, 0, if zc { vec![Completion::SharedZeroCopy(0, 0, false)] } else { vec![] }));
    }
}

// --- IPv4-mapped IPv6 socket tests (folded from runtime_mapped_tests.rs) ---

fn owner4(last: u8) -> (Owner, Wire) { owner_at(Ipv4Addr::new(192, 0, 2, last).into(), true, 0, Vec::new(), false) }
fn exchange4(a: &mut Owner, b: &mut Owner, sa: &Wire, sb: &Wire) { exchange_proto(a, b, sa, sb, false); }
fn pair4(srv_domain: i32) -> Pair {
    let ((mut a, sa), (mut b, sb)) = (owner4(1), owner4(2));
    let l = sock(&mut b, srv_domain);
    b.execute(l, Op::Bind(if srv_domain == AF_INET6 { "[::]:8080" } else { "0.0.0.0:8080" }.parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(2)).unwrap();
    let c = sock(&mut a, AF_INET6);
    assert_eq!(a.execute(c, Op::Connect(mapped(b.local, 8080))).unwrap_err(), EINPROGRESS);
    exchange4(&mut a, &mut b, &sa, &sb);
    let acc = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap();
    assert_eq!(acc.addr.unwrap().ip(), if srv_domain == AF_INET6 { mapped(a.local, 0).ip() } else { a.local });
    (a, b, c, acc.value as u64, sa, sb)
}

#[test]
fn mapped_ipv6_stream_v6only_options_child_inheritance_and_zero_copy() {
    let (mut a, mut b, c, srv, sa, sb) = pair4(AF_INET6);
    for (o, id) in [(&mut a, c), (&mut b, srv)] {
        let t = o.endpoint.tuple(cid(o, id)).unwrap();
        assert!((get(o, id, SOL_SOCKET, SO_DOMAIN), get(o, id, IPPROTO_IPV6, IPV6_V6ONLY)) == (AF_INET6, 0) && t.local.is_ipv4() && t.remote.is_ipv4());
        assert_eq!((addr_of(o, id, false), addr_of(o, id, true)), (Some(mapped(t.local.ip(), t.local.port())), Some(mapped(t.remote.ip(), t.remote.port()))));
    }
    a.execute(c, Op::Write(vec![7; 1000])).unwrap(); b.execute(srv, Op::Write(vec![8; 500])).unwrap();
    exchange4(&mut a, &mut b, &sa, &sb);
    assert_eq!((b.execute(srv, Op::Read(1000)).unwrap().bytes, a.execute(c, Op::Read(500)).unwrap().bytes), (vec![7; 1000], vec![8; 500]));
    a.execute(c, Op::Shutdown(SHUT_WR)).unwrap(); exchange4(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(srv, Op::Read(1)).unwrap().value, 0);
    b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap(); exchange4(&mut a, &mut b, &sa, &sb);
    assert_eq!(a.execute(c, Op::Read(1)).unwrap().value, 0);

    // V6ONLY bind overlap & listener family enforcement.
    let ((mut a, sa), (mut b, sb)) = (owner4(1), owner4(2));
    let only = sock(&mut b, AF_INET6);
    set(&mut b, only, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    b.execute(only, Op::Bind("[::]:18000".parse().unwrap())).unwrap(); b.execute(only, Op::Listen(1)).unwrap();
    assert_eq!(addr_of(&mut b, only, false), Some("[::]:18000".parse().unwrap()));
    let v4l = sock(&mut b, AF_INET);
    b.execute(v4l, Op::Bind("0.0.0.0:18000".parse().unwrap())).unwrap(); b.execute(v4l, Op::Listen(1)).unwrap();
    let dual = sock(&mut b, AF_INET6);
    b.execute(dual, Op::Bind("[::]:18001".parse().unwrap())).unwrap(); b.execute(dual, Op::Listen(1)).unwrap();
    let conflict = sock(&mut b, AF_INET);
    assert_eq!((b.execute(conflict, Op::Bind("0.0.0.0:18001".parse().unwrap())).unwrap_err(), b.execute(dual, Op::Set(IPPROTO_IPV6, IPV6_V6ONLY, 1)).unwrap_err()), (EADDRINUSE, EINVAL));
    let only6 = sock(&mut b, AF_INET6);
    set(&mut b, only6, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    b.execute(only6, Op::Bind("[::]:18003".parse().unwrap())).unwrap();
    let (blk_dual, blk6, rest) = (sock(&mut b, AF_INET6), sock(&mut b, AF_INET6), sock(&mut a, AF_INET6));
    set(&mut b, blk6, IPPROTO_IPV6, IPV6_V6ONLY, 1); set(&mut a, rest, IPPROTO_IPV6, IPV6_V6ONLY, 1);
    assert_eq!((b.execute(blk_dual, Op::Bind("[::]:18003".parse().unwrap())).unwrap_err(), b.execute(blk6, Op::Bind("[::]:18001".parse().unwrap())).unwrap_err()), (EADDRINUSE, EADDRINUSE));
    assert_eq!((a.execute(rest, Op::Bind(mapped(a.local, 18002))).unwrap_err(), a.execute(rest, Op::Connect(mapped(b.local, 18000))).unwrap_err()), (EINVAL, ENETUNREACH));
    let c4 = sock(&mut a, AF_INET);
    assert_eq!(a.execute(c4, Op::Connect(SocketAddr::new(b.local, 18000))).unwrap_err(), EINPROGRESS);
    exchange4(&mut a, &mut b, &sa, &sb);
    b.execute(v4l, Op::Accept(SOCK_NONBLOCK)).unwrap();
    assert_eq!(b.execute(only, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN);

    // Independent IPv4/IPv6 class and PMTU settings; DF-clear leases Identification.
    let (mut a, mut b, c, srv, sa, sb) = pair4(AF_INET);
    set(&mut a, c, IPPROTO_IPV6, IPV6_TCLASS, 43); set(&mut a, c, IPPROTO_IP, IP_TOS, 16);
    set(&mut a, c, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT); set(&mut a, c, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IP_PMTUDISC_DO);
    assert_eq!((get(&mut a, c, IPPROTO_IPV6, IPV6_TCLASS), get(&mut a, c, IPPROTO_IP, IP_TOS), get(&mut a, c, IPPROTO_IP, IP_MTU_DISCOVER), get(&mut a, c, IPPROTO_IPV6, IPV6_MTU_DISCOVER)), (43, 16, 0, 2));
    set(&mut a, c, IPPROTO_IPV6, IPV6_TCLASS, -1);
    assert_eq!((get(&mut a, c, IPPROTO_IPV6, IPV6_TCLASS), get(&mut a, c, IPPROTO_IP, IP_TOS)), (0, 16));
    a.execute(c, Op::Write(vec![3; 100])).unwrap(); a.service_egress().unwrap();
    let f = sa.lock().unwrap().sent.pop_front().unwrap();
    let ip = ntcp_ip::parse(&f[14..], false).unwrap();
    assert!((ip.traffic_class >> 2, ip.traffic_class & 3, u16::from_be_bytes([f[20], f[21]]) & 0x4000) == (4, 2, 0) && u16::from_be_bytes([f[18], f[19]]) != 0);
    b.input_ip_metadata(&f[14..], Default::default(), None); exchange4(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(srv, Op::Read(100)).unwrap().bytes, vec![3; 100]);

    // Mapped child inherits both family settings at handshake.
    let ((mut a, sa), (mut b, sb)) = (owner4(1), owner4(2));
    let l = sock(&mut b, AF_INET6);
    set(&mut b, l, IPPROTO_IP, IP_TOS, 16); set(&mut b, l, IPPROTO_IPV6, IPV6_TCLASS, 43);
    b.execute(l, Op::Bind("[::]:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(1)).unwrap();
    let c = sock(&mut a, AF_INET6);
    assert_eq!(a.execute(c, Op::Connect(mapped(b.local, 8080))).unwrap_err(), EINPROGRESS);
    exchange4(&mut a, &mut b, &sa, &sb);
    set(&mut b, l, IPPROTO_IPV6, IPV6_TCLASS, 83); set(&mut b, l, IPPROTO_IP, IP_TOS, 32);
    let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((get(&mut b, child, IPPROTO_IP, IP_TOS), get(&mut b, child, IPPROTO_IPV6, IPV6_TCLASS)), (16, 43));
    set(&mut b, child, IPPROTO_TCP, TCP_NODELAY, 1);
    for (tos, tc) in [(16, 43), (16, 171), (48, 171)] {
        set(&mut b, child, IPPROTO_IPV6, IPV6_TCLASS, tc); set(&mut b, child, IPPROTO_IP, IP_TOS, tos);
        assert_eq!((get(&mut b, child, IPPROTO_IPV6, IPV6_TCLASS), get(&mut b, child, IPPROTO_IP, IP_TOS), get(&mut b, l, IPPROTO_IPV6, IPV6_TCLASS), get(&mut b, l, IPPROTO_IP, IP_TOS)), (tc, tos, 83, 32));
        b.execute(child, Op::Write(vec![9; 100])).unwrap(); b.service_egress().unwrap();
        let f = sb.lock().unwrap().sent.pop_front().unwrap();
        let ip = ntcp_ip::parse(&f[14..], false).unwrap();
        assert_eq!((ip.traffic_class >> 2, ip.traffic_class & 3, ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload), ((tos >> 2) as u8, 2, &[9; 100][..]));
        a.input_ip_metadata(&f[14..], Default::default(), None); exchange4(&mut a, &mut b, &sa, &sb);
        assert_eq!(a.execute(c, Op::Read(100)).unwrap().bytes, vec![9; 100]);
    }

    // Mapped registered zero-copy keeps IPv4 wire & IPV6_RECVERR.
    let (mut a, mut b, c, srv, sa, sb) = pair4(AF_INET);
    verify_zc(&mut a, &mut b, c, srv, &sa, &sb, false);
}

#[cfg(feature = "linux")]
#[test]
fn mapped_native_socket_abi_preserves_domain_bind_names_and_fd_alias() {
    if !run_child("runtime::ipv6_tests::mapped_native_socket_abi_preserves_domain_bind_names_and_fd_alias", "NTCP_MAPPED_ABI_CHILD") { return; }
    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(192, 0, 2, 1));
    cfg.io.prefix = Some(24);
    let (_, state) = mock_io(1520, false);
    crate::configure_with_packet_io(cfg, move || Ok(eth_io(MockIo(state.clone()), [2; 6], Some([4; 6])))).unwrap();
    unsafe {
        let fd = ntcp_managed_socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        let alias = dup(fd); assert!(fd >= 0 && alias >= 0);
        let (mut out, mut len) = (-1i32, 4);
        assert_eq!((getsockopt(alias, SOL_SOCKET, SO_DOMAIN, (&mut out as *mut i32).cast(), &mut len), out), (0, AF_INET6));
        let addr = sockaddr_in6 {
            sin6_family: AF_INET6 as _, sin6_port: 0, sin6_flowinfo: 0, sin6_scope_id: 0,
            sin6_addr: in6_addr { s6_addr: Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().octets() },
        };
        assert_eq!(ntcp_managed_bind(fd, (&addr as *const sockaddr_in6).cast(), 28), 0);
        let (mut raw, mut len) = ([0u8; 32], 32);
        assert_eq!(ntcp_managed_getsockname(alias, raw.as_mut_ptr().cast(), &mut len), 0);
        let actual = address(raw.as_ptr().cast(), len).unwrap();
        let on = 1i32;
        assert!(len == 28 && actual.ip() == mapped(Ipv4Addr::new(192, 0, 2, 1).into(), 0).ip() && actual.port() != 0);
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_V6ONLY, (&on as *const i32).cast(), 4), errno(), close(alias), close(fd)), (-1, EINVAL, 0, 0));
    }
}
