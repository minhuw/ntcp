// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::TestDir;
use crate::test_support::{MockIo, MockIoState, eth_frame, ipv4_packet, ipv6_packet};
#[cfg(feature = "linux")]
use crate::test_support::{run_child, sockaddr_v4};
use ntcp_host::path;

#[path = "runtime_managed_io_tests.rs"]
mod scheduled;

fn native(v6: bool, last: u8, slots: usize) -> (Owner, Arc<Mutex<MockIoState>>) { native_output(v6, last, slots, if v6 { 1280 } else { 1100 }, false, false) }
fn native_output(v6: bool, last: u8, slots: usize, mtu: u32, gso: bool, shared: bool) -> (Owner, Arc<Mutex<MockIoState>>) {
    let local: IpAddr = if v6 { format!("2001:db8::{last}") } else { format!("10.73.0.{last}") }.parse().unwrap();
    let mut cfg = SocketConfig::new("external", local, 128 << 20);
    (cfg.io.prefix, cfg.tcp.max_connections, cfg.tcp.reuse_time_wait, cfg.io.egress_capacity) = (Some(if v6 { 64 } else { 24 }), slots, true, slots.min(2));
    cfg.io.gso = gso.then_some(ntcp::GsoLimits { max_bytes: 8192, max_segments: 8 });
    (cfg.tcp.connection.timestamps, cfg.tcp.connection.delayed_ack_us, cfg.tcp.connection.adaptive_ack) = (false, 0, false);
    let st = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet), mtu: Some(mtu), max_packet_len: Some(2048),
        zero_copy: shared.then_some(ntcp_io::ZeroCopyCapabilities { max_payload_segments: 8, max_packet_len: 2048 }),
        zc_flatten_to_sent: true, tx_ts_caps: TimestampCapabilities { tx_software: true, tx_hardware: true, tx_completion_capacity: 0, ..Default::default() },
        enforce_ts_capacity: true, ..Default::default()
    }));
    let mut o = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(MockIo(st.clone())), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap();
    o.test_now = Some(1000);
    assert!(st.lock().unwrap().mtu_queries >= 2 && o.endpoint.managed_context() == Some(host(&o).paths().context()));
    (o, st)
}
fn connection(o: &Owner, s: u64) -> ConnectionId { let Handle::Connection(c) = o.sockets[&s].handle else { panic!() }; c }
fn flush(from: &mut Owner, to: &mut Owner, w: &Arc<Mutex<MockIoState>>) -> Vec<Vec<u8>> {
    from.service_egress().unwrap();
    let pkts: Vec<_> = w.lock().unwrap().sent.drain(..).collect();
    for p in &pkts { to.input_ip_metadata(ntcp_ethernet::parse_ethernet(p).unwrap().payload, Default::default(), None); }
    from.events(); to.events(); pkts
}
fn exchange(a: &mut Owner, b: &mut Owner, wa: &Arc<Mutex<MockIoState>>, wb: &Arc<Mutex<MockIoState>>) {
    for _ in 0..32 { if flush(a, b, wa).is_empty() && flush(b, a, wb).is_empty() { return; } }
    panic!("native wire did not quiesce")
}
fn class(o: &mut Owner, s: u64, v: i32) -> Result<Reply> { o.execute(s, Op::Set(if o.local.is_ipv4() { IPPROTO_IP } else { IPPROTO_IPV6 }, if o.local.is_ipv4() { IP_TOS } else { IPV6_TCLASS }, v)) }
fn listener(o: &mut Owner) -> u64 {
    let (s, bl) = (new(o, SOCK_NONBLOCK), o.defaults.max_connections.min(4) as i32);
    class(o, s, 48).unwrap(); o.execute(s, Op::Bind(SocketAddr::new(o.local, 8080))).unwrap();
    o.execute(s, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, bl)).unwrap(); o.execute(s, Op::Listen(bl)).unwrap(); s
}
fn with_ipv4_options(packet: &[u8], options: &[u8]) -> Vec<u8> {
    let mut ip = packet.to_vec(); ip.splice(20..20, options.iter().copied());
    let len = ip.len() as u16;
    ip[0] = 0x45 + (options.len() / 4) as u8; ip[2..4].copy_from_slice(&len.to_be_bytes()); ip[10..12].fill(0);
    let csum = ntcp_ip_common::checksum(&ip[..20 + options.len()]); ip[10..12].copy_from_slice(&csum.to_be_bytes()); ip
}
fn utc_read() -> Option<i128> {
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    let (st, s) = (unsafe { libc::adjtimex(&mut tx) }, tx.status);
    let err = s & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0 || (s & (libc::STA_PPSFREQ | libc::STA_PPSTIME) != 0 && s & libc::STA_PPSSIGNAL == 0)
        || s & (libc::STA_PPSTIME | libc::STA_PPSJITTER) == libc::STA_PPSTIME | libc::STA_PPSJITTER || (s & libc::STA_PPSFREQ != 0 && s & (libc::STA_PPSWANDER | libc::STA_PPSERROR) != 0);
    if st == -1 || err || matches!(st, libc::TIME_ERROR | libc::TIME_OOP) || !(0..=16_000_000).contains(&tx.maxerror) { return None; }
    Some(i128::from(tx.time.tv_sec) * 1_000_000_000 + i128::from(tx.time.tv_usec) * if s & libc::STA_NANO != 0 { 1 } else { 1000 })
}
fn standard_time(value: u32, before: Option<i128>, after: Option<i128>) -> bool {
    const DAY: i128 = 86_400_000;
    if value & 0x8000_0000 != 0 { return false; }
    let (Some(b), Some(a)) = (before, after) else { panic!("unmarked time {value} without healthy clock"); };
    let (first, last) = (b.div_euclid(1_000_000), a.div_euclid(1_000_000));
    assert!(i128::from(value) < DAY && (i128::from(value) - first).rem_euclid(DAY) <= last - first); true
}

#[test]
fn managed_native_startup_paths_identity_time_wait_and_freebind() {
    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(10, 73, 0, 2), 128 << 20); cfg.io.prefix = Some(24);
    for (mtu, err, exp) in [(None, None, EOPNOTSUPP), (Some(1500), Some(ENODEV), ENODEV), (Some(67), None, EINVAL)] {
        let st = Arc::new(Mutex::new(MockIoState { mtu, mtu_error: err, ..Default::default() }));
        assert_eq!(Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(MockIo(st)), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).err(), Some(exp));
    }
    let (mut o, _) = native(false, 2, 1);
    let (s, mut buf) = (new(&mut o, SOCK_NONBLOCK), [0; 2048]);
    assert_eq!(o.execute(s, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let cid = connection(&o, s); let (_, att) = o.endpoint.poll_reserved_transmit(o.now(), &mut buf, BUDGET).unwrap();
    assert_eq!(o.endpoint.cancel_unsubmitted_open(cid), Err(EndpointError::OutputReserved));
    o.endpoint.accept_transmit(o.now(), att.unwrap()).unwrap(); assert!(o.endpoint.cancel_unsubmitted_open(cid).is_err());

    // Active, MSG_FASTOPEN, deferred TFO & passive child path selection + DSCP.
    for (v6, mode) in [(false, 0), (false, 1), (true, 2)] {
        let ((mut a, wa), (mut b, wb)) = (native(v6, 2, 4), native(v6, 3, 4));
        let (l, remote, c, data) = (listener(&mut b), SocketAddr::new(b.local, 8080), new(&mut a, SOCK_NONBLOCK), [7u8; 2000]);
        if mode == 2 {
            let warm = new(&mut a, SOCK_NONBLOCK); a.execute(warm, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap();
            assert_eq!(a.execute(warm, Op::Connect(remote)).unwrap_err(), EINPROGRESS); exchange(&mut a, &mut b, &wa, &wb); b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap();
        }
        class(&mut a, c, 96).unwrap();
        match mode {
            0 => assert_eq!(a.execute(c, Op::Connect(remote)).unwrap_err(), EINPROGRESS),
            1 => { b.execute(l, Op::SetListenerFastOpenEarlyDataPolicy(FastOpenEarlyDataPolicy::ApplicationProtected)).unwrap(); a.execute(c, Op::SetFastOpenClientPolicy(Some((remote, FastOpenClientPolicy::ApplicationProtected)))).unwrap(); let r = a.execute(c, Op::SendTo(vec![(data.as_ptr() as usize, 2000)], MSG_FASTOPEN, Some(remote), None)); assert!(r.is_ok() || r.unwrap_err() == EINPROGRESS); }
            _ => { a.execute(c, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap(); a.execute(c, Op::Connect(remote)).unwrap(); a.execute(c, Op::Send(vec![(data.as_ptr() as usize, 2000)], 0)).unwrap(); }
        }
        let (cid, mtu) = (connection(&a, c), if v6 { 1280 } else { 1100 });
        let bnd = host(&a).binding(cid).unwrap();
        assert_eq!((a.endpoint.managed_path(cid).unwrap().binding, bnd.snapshot.key().dscp().value(), bnd.snapshot.first_hop_mtu()), (bnd, 24, mtu));
        let syns = flush(&mut a, &mut b, &wa);
        let ip = crate::ip::parse(&syns[0][14..]).unwrap();
        assert!(ip.traffic_class >> 2 == 24 && ip.payload.len() + crate::ip::header_len(a.local) <= mtu as usize);
        let child = b.endpoint.connection_id(ntcp::Tuple { local: remote, remote: a.endpoint.tuple(cid).unwrap().local }).unwrap();
        assert_eq!((b.endpoint.received_dscp(child).unwrap(), crate::ip::parse(&flush(&mut b, &mut a, &wb)[0][14..]).unwrap().traffic_class >> 2), (Some(24), 12));
        exchange(&mut a, &mut b, &wa, &wb);
        let acc = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; assert_eq!(connection(&b, acc), child);
    }

    // Shared path identity, live class rebind + ENETUNREACH rollback, released final RST pin, freebind EINVAL.
    let (mut o, _) = native(false, 2, 2);
    let (remote, ss): (SocketAddr, _) = ("10.73.0.3:8080".parse().unwrap(), [new(&mut o, SOCK_NONBLOCK), new(&mut o, SOCK_NONBLOCK)]);
    for s in ss { class(&mut o, s, 96).unwrap(); assert_eq!(o.execute(s, Op::Connect(remote)).unwrap_err(), EINPROGRESS); }
    let (c0, c1) = (connection(&o, ss[0]), connection(&o, ss[1]));
    assert_eq!(host(&o).binding(c0).unwrap().snapshot.path(), host(&o).binding(c1).unwrap().snapshot.path());
    class(&mut o, ss[0], 100).unwrap(); let rb = host(&o).binding(c0).unwrap();
    host_mut(&mut o).remove_route(rb.snapshot.key().route()).unwrap();
    assert!(rb.snapshot.path() != host(&o).binding(c1).unwrap().snapshot.path() && class(&mut o, ss[0], 104).unwrap_err() == ENETUNREACH && o.sockets[&ss[0]].wire_tos(o.local) == 100);

    let ((mut a, wa), (mut b, wb)) = (native(false, 2, 1), native(false, 3, 1)); listener(&mut b);
    let c = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(c, Op::Connect(remote)).unwrap_err(), EINPROGRESS); exchange(&mut a, &mut b, &wa, &wb);
    let (cid, mut buf) = (connection(&a, c), [0; 2048]);
    a.endpoint.abort(cid).unwrap(); a.endpoint.release(cid).unwrap(); a.remove_socket(c); a.collect_paths().unwrap();
    let (_, att) = a.endpoint.poll_reserved_transmit(a.now(), &mut buf, BUDGET).unwrap();
    assert_eq!(host(&a).binding_count(), 1);
    a.endpoint.accept_transmit(a.now(), att.unwrap()).unwrap(); a.collect_paths().unwrap();
    assert_eq!((host(&a).binding_count(), host(&a).paths().usage().clients), (0, 0));

    let (mut a, w) = native(false, 2, 4); let id = new(&mut a, SOCK_NONBLOCK);
    a.execute(id, Op::Set(IPPROTO_IP, IP_FREEBIND, 1)).unwrap(); a.execute(id, Op::Bind("198.51.100.17:18000".parse().unwrap())).unwrap();
    assert!(a.execute(id, Op::Connect(remote)).unwrap_err() == EINVAL && host(&a).binding_count() == 0 && w.lock().unwrap().sent.is_empty());
}

#[cfg(feature = "linux")]
#[test]
fn managed_native_public_rust_fast_open_helper_and_fd_alias_use_production_attach() {
    if !run_child("runtime::backend::tests::managed::managed_native_public_rust_fast_open_helper_and_fd_alias_use_production_attach", "NTCP_MANAGED_FACTORY_CHILD") { return; }
    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(10, 73, 0, 2), 128 << 20); cfg.io.prefix = Some(24);
    let (io, state) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1100); state.lock().unwrap().max_packet_len = Some(2048);
    let st = state.clone();
    crate::configure_with_packet_io(cfg, move || Ok(crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })).unwrap();
    unsafe {
        let fd = crate::ntcp_managed_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        let alias = crate::dup(fd); assert!(fd >= 0 && alias >= 0 && crate::close(fd) == 0);
        crate::set_fast_open_client_policy(alias, Some(("10.73.0.3:8080".parse().unwrap(), FastOpenClientPolicy::ApplicationProtected))).unwrap();
        let (tos, addr, data) = (96i32, sockaddr_v4(Ipv4Addr::new(10, 73, 0, 3), 8080), [7u8; 2000]);
        assert_eq!(crate::setsockopt(alias, IPPROTO_IP, IP_TOS, (&tos as *const i32).cast(), 4), 0);
        let sent = crate::ntcp_managed_sendto(alias, data.as_ptr().cast(), 2000, MSG_FASTOPEN | MSG_DONTWAIT, (&addr as *const sockaddr_in).cast(), 16);
        assert!(sent > 0 || (sent == -1 && errno() == EINPROGRESS));
        for _ in 0..200 { if !st.lock().unwrap().sent.is_empty() { break; } std::thread::sleep(std::time::Duration::from_millis(1)); }
        let frame = st.lock().unwrap().sent.pop_front().expect("SYN");
        let eth = ntcp_ethernet::parse_ethernet(&frame).unwrap(); let ip = crate::ip::parse(eth.payload).unwrap();
        assert!(eth.destination == [4; 6] && ip.traffic_class >> 2 == 24 && eth.payload.len() <= 1100 && !ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload.is_empty() && crate::close(alias) == 0);
    }
}

#[test]
fn native_ethernet_ingress_reassembly_echo_options_and_srh() {
    let peer = |v6| if v6 { "2001:db8::9" } else { "10.73.0.9" }.parse::<IpAddr>().unwrap();
    let pad = |dst, v6, pkt: &[u8]| { let mut f = eth_frame(dst, [4; 6], if v6 { 0x86dd } else { 0x0800 }, pkt); f.resize(f.len().max(60), 0); f };
    let echo = |ip: ntcp::IpMetadata, data: &[u8]| {
        let mut msg = vec![0; 8 + data.len()]; msg[8..].copy_from_slice(data);
        let n = ntcp_icmp::encode_echo(ip, ntcp_icmp::EchoKind::Request, 0x7a7a, 3, &mut msg, data.len()).unwrap();
        match (ip.source, ip.destination) { (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 1, 0, true, 64, &msg[..n]), (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 58, 0, 64, &msg[..n]), _ => panic!() }
    };
    let frags = |packet: &[u8], id: u32, chunk: usize| -> Vec<Vec<u8>> {
        let (v6, p) = (packet[0] >> 4 == 6, crate::ip::parse(packet).unwrap());
        (0..p.payload.len()).step_by(chunk).map(|off| {
            let (piece, mut out) = (&p.payload[off..p.payload.len().min(off + chunk)], vec![0; 64 + chunk]);
            let n = if v6 { ntcp_ip6::Fragmenter::new(ntcp_ip6::Header { ip: p.ip, hop_limit: 64, dscp: 0, ecn: 0, flow_label: 0 }, p.protocol, id, p.payload.len()).unwrap().encode(&mut out, off, piece).unwrap() }
            else { ntcp_ip::Fragmenter::new(ntcp_ip::Header { ip: p.ip, hop_limit: 64, dscp: 0, ecn: 0, ipv4_options: Default::default() }, p.protocol, id as u16, p.payload.len(), 0).unwrap().encode(&mut out, off, piece).unwrap() };
            out.truncate(n); out
        }).collect()
    };
    let rx = |o: &mut Owner, w: &Arc<Mutex<MockIoState>>, fs: &[Vec<u8>]| { for f in fs { w.lock().unwrap().push_rx(f.clone()); } o.receive_batch(&mut vec![0; 65549]).unwrap(); o.events(); };

    // Fragmented Echo + fragmented TCP retained behind reserved output (v4 & v6).
    for v6 in [false, true] {
        let (mut a, w) = native(v6, 2, 2);
        let req = echo(ntcp::IpMetadata { source: peer(v6), destination: a.local }, &vec![7; 1000]);
        rx(&mut a, &w, &frags(&req, 41, 504).iter().rev().map(|p| pad([2; 6], v6, p)).collect::<Vec<_>>());
        a.service_egress().unwrap();
        let f = w.lock().unwrap().sent.pop_front().unwrap();
        let p = crate::ip::parse(ntcp_ethernet::parse_ethernet(&f).unwrap().payload).unwrap();
        assert_eq!(ntcp_icmp::decode_echo(p.ip, p.payload).unwrap().data, [7; 1000]);

        // Expiring the first fragment queues Time Exceeded. After it leaves only the rate limiter stays.
        let (idle, queue) = (a.endpoint.buffer_bytes(), a.host().icmp_memory());
        rx(&mut a, &w, &[pad([2; 6], v6, &frags(&req, 42, 504)[0])]);
        a.test_now = Some(a.now() + 61_000_000);
        w.lock().unwrap().block = true;
        a.service_egress().unwrap();
        let held = a.host().icmp_memory() - queue;
        assert_eq!(a.host().icmp_output_pending(), 1);
        assert_eq!(a.endpoint.buffer_bytes(), idle + held);
        w.lock().unwrap().block = false;
        a.service_egress().unwrap();
        let left = a.host().icmp_memory() - queue;
        assert!(left > 0 && left < held);
        assert_eq!(a.endpoint.buffer_bytes(), idle + left);

        let ((mut a, wa), (mut b, wb)) = (native(v6, 2, 2), native(v6, 3, 2));
        let (l, c) = (listener(&mut b), new(&mut a, SOCK_NONBLOCK));
        assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, 8080))).unwrap_err(), EINPROGRESS); exchange(&mut a, &mut b, &wa, &wb);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        wr(&mut b, srv, vec![0x42; 900]); b.service_egress().unwrap();
        let raw = ntcp_ethernet::parse_ethernet(&wb.lock().unwrap().sent.pop_front().unwrap()).unwrap().payload.to_vec();
        let len = if v6 { 40 + usize::from(u16::from_be_bytes([raw[4], raw[5]])) } else { usize::from(u16::from_be_bytes([raw[2], raw[3]])) };
        wr(&mut a, c, vec![1; 100]); wa.lock().unwrap().block = true; a.service_egress().unwrap();
        let (id, fs) = (connection(&a, c), frags(&raw[..len], 61, 256).iter().map(|p| pad([2; 6], v6, p)).collect::<Vec<_>>());
        rx(&mut a, &wa, &fs[..fs.len() - 1]); assert!(!a.egress.as_ref().unwrap().retained_rx(id));
        rx(&mut a, &wa, &fs[fs.len() - 1..]); assert!(a.egress.as_ref().unwrap().retained_rx(id));
        wa.lock().unwrap().block = false; a.test_now = Some(a.now() + 2000); a.service_egress().unwrap();
        rx(&mut a, &wa, &[]); assert_eq!(rd(&mut a, c, 2000), vec![0x42; 900]);
    }

    // IPv4 Echo Reply RR+Timestamp once + source-route refusal; SRH ICMP fragmented Echo & ParamProb.
    let (mut a, w) = native(false, 2, 2);
    let req = echo(ntcp::IpMetadata { source: peer(false), destination: a.local }, &[3; 32]);
    let (opts, before) = ([7, 7, 4, 0, 0, 0, 0, 68, 12, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], utc_read());
    rx(&mut a, &w, &[pad([2; 6], false, &with_ipv4_options(&req, &opts))]); let after = utc_read(); a.service_egress().unwrap();
    let f = w.lock().unwrap().sent.pop_front().unwrap(); let ip = ntcp_ethernet::parse_ethernet(&f).unwrap().payload;
    let time = u32::from_be_bytes(ip[31..35].try_into().unwrap());
    if !standard_time(time, before, after) { assert_eq!(time, 0x8000_0000 | (a.now() / 1000) as u32); }
    let mut routed = vec![131, 7, 8, 192, 0, 2, 9]; routed.resize(28, 0);
    rx(&mut a, &w, &[pad([2; 6], false, &with_ipv4_options(&req, &routed))]); a.service_egress().unwrap();
    assert!(w.lock().unwrap().sent.is_empty() && a.ipv4_clock.acquisitions == 1);

    let local: IpAddr = "2001:db8::2".parse().unwrap();
    let mut cfg = SocketConfig::new("external", local, 128 << 20); (cfg.io.prefix, cfg.tcp.connection.timestamps) = (Some(64), false);
    cfg.segment_routes = vec![crate::SegmentRoute { destination: path::IpPrefix::new(peer(true), 128).unwrap(), segments: vec!["2001:db8:5::1".parse().unwrap(), "2001:db8:6::1".parse().unwrap()] }];
    let (io, w) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500); w.lock().unwrap().max_packet_len = Some(2048);
    let mut a = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap(); a.test_now = Some(1000);
    let (to_us, reply_ip, h) = (ntcp::IpMetadata { source: peer(true), destination: local }, ntcp::IpMetadata { source: local, destination: peer(true) }, 40 + 8 + 48);
    let d2: Vec<u8> = (0..1300).map(|n| (n * 3) as u8).collect();
    rx(&mut a, &w, &[pad([2; 6], true, &echo(to_us, &d2))]); a.test_now = Some(200_000_000); a.service_egress().unwrap();
    let mut pkts: Vec<_> = w.lock().unwrap().sent.drain(..).map(|f| f[14..14 + 40 + usize::from(u16::from_be_bytes([f[18], f[19]]))].to_vec()).collect();
    let probe = pkts.pop().unwrap();
    assert!(probe[6] == 43 && probe[h] == 128 && pkts.len() == 2 && pkts[0][40] == 44 && ntcp_icmp::decode_echo(reply_ip, &pkts.iter().flat_map(|p| &p[h + 8..]).copied().collect::<Vec<_>>()).unwrap().data == &d2[..]);
}

const PATHCTL_CHILD: &str = "NTCP_PATHCTL_CHILD_ARGS";
#[test]
fn pathctl_child() {
    let Some(args) = std::env::var_os(PATHCTL_CHILD) else { return; };
    let args: Vec<String> = args.to_str().unwrap().split('\u{1f}').map(String::from).collect();
    let code = ntcp_path_control::cli::main(&args); let _ = std::io::Write::flush(&mut std::io::stdout()); std::process::exit(i32::from(code));
}

#[test]
fn native_runtime_pathctl_loop_held_output_and_config_parsing() {
    let pathctl = |sock: &std::path::Path, args: &[&str]| {
        let name = format!("{}::pathctl_child", module_path!().split_once("::").unwrap().1);
        let joined = std::iter::once(sock.to_str().unwrap()).chain(args.iter().copied()).collect::<Vec<_>>().join("\u{1f}");
        let out = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", &name, "--nocapture", "--test-threads=1", "-q"]).env(PATHCTL_CHILD, joined).output().unwrap();
        let lines: String = String::from_utf8(out.stdout).unwrap().lines().filter(|l| ["route ", "path ", "applied"].iter().any(|p| l.starts_with(p))).map(|l| format!("{l}\n")).collect();
        (lines, String::from_utf8(out.stderr).unwrap(), out.status.code().unwrap())
    };
    let field = |line: &str, key: &str| line.trim().split(' ').find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('='))).unwrap().to_string();
    let spawn = |v6: bool, ctl: ntcp_path_control::ControlConfig, held: Option<Arc<Mutex<MockIoState>>>| {
        Runtime::spawn(std::panic::AssertUnwindSafe(move || {
            let (local, peer): (IpAddr, IpAddr) = if v6 { ("2001:db8::5".parse().unwrap(), "2001:db8::6".parse().unwrap()) } else { ("10.73.0.5".parse().unwrap(), "10.73.0.6".parse().unwrap()) };
            let mut cfg = SocketConfig::new("external", local, 128 << 20);
            (cfg.io.prefix, cfg.tcp.max_connections, cfg.io.egress_capacity, cfg.control) = (Some(if v6 { 64 } else { 24 }), 2, 2, Some(ctl));
            if held.is_some() { cfg.io.output_reservation_timeout_ms = 120_000; }
            let st = held.clone().unwrap_or_else(|| { let (_, s) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500); s.lock().unwrap().max_packet_len = Some(2048); s });
            let mut o = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(MockIo(st)), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })?;
            o.start_control(cfg.control.as_ref())?;
            let s = new(&mut o, if held.is_some() { 0 } else { SOCK_NONBLOCK });
            let _ = o.execute(s, Op::Connect(SocketAddr::new(peer, 8080))); if held.is_some() { o.service_egress()?; } Ok(o)
        })).unwrap()
    };
    for v6 in [false, true] {
        let dir = TestDir::new(&format!("ntcp-socket-control-{}-{}", std::process::id(), v6 as u8));
        let (sock, (_, st)) = (dir.join("control"), MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500));
        if v6 { let mut s = st.lock().unwrap(); s.max_packet_len = Some(2048); s.block = true; }
        let rt = spawn(v6, ntcp_path_control::ControlConfig { socket: sock.clone(), allow_uids: Vec::new() }, v6.then_some(st.clone()));
        let tok = field(&pathctl(&sock, &["routes"]).0, "token");
        assert!(pathctl(&sock, &["disable", "route", &tok]).2 == 0 && field(&pathctl(&sock, &["paths"]).0, "budget") == if v6 { "1280" } else { "576" } && pathctl(&sock, &["set", "route", &tok, "0"]).1.trim() == "status=stale");
        drop(rt); assert!(std::fs::symlink_metadata(&sock).is_err());
    }
    let dir = TestDir::new(&format!("ntcp-socket-control-{}-deny", std::process::id()));
    let sock = dir.join("control");
    let _rt = spawn(false, ntcp_path_control::ControlConfig { socket: sock.clone(), allow_uids: vec![unsafe { libc::geteuid() }.wrapping_add(1)] }, None);
    assert_eq!(pathctl(&sock, &["disable", "route", "0000000000000001"]).1.trim(), "status=unauthorized");
    let base = "io.interface=ntcp0\nio.address=10.73.0.2\ntcp.mem=67108864 89478485 134217728\n";
    let cfg = SocketConfig::parse(&format!("{base}control.socket=/run/ntcp/control\ncontrol.allow_uids=1000\n")).unwrap();
    assert_eq!(cfg.control, Some(ntcp_path_control::ControlConfig { socket: "/run/ntcp/control".into(), allow_uids: vec![1000] }));
    for bad in ["control.socket=rel\n", "control.allow_uids=1\n", "route.10.0.0.1.control=/x\n"] { assert!(SocketConfig::parse(&format!("{base}{bad}")).is_err()); }
}
