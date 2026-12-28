// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::super::tests::pacing_tests::{paced_pair, pacing_tick};
use super::super::tests::{new, pair, poll_packet, pump};
use super::*;
#[path = "runtime_managed_tests.rs"]
mod managed;
use crate::test_support::{MockIo, MockIoState, eth_frame, icmp4_error, ipv4_tcp};
use crate::timestamping as ts;
use ntcp_io::{TimestampCapabilities, TxTimestampCompletion};
use std::{io, sync::{Arc, Mutex}};

type Wire = Arc<Mutex<MockIoState>>;
const SOFTWARE_GSO: ntcp::GsoLimits = ntcp::GsoLimits { max_bytes: 65536, max_segments: 4 };

fn ts_caps(cap: usize) -> TimestampCapabilities { TimestampCapabilities { tx_software: true, tx_hardware: true, tx_completion_capacity: cap, ..Default::default() } }
fn attach(o: &mut Owner, cap: usize) -> Wire {
    let st = Arc::new(Mutex::new(MockIoState { layer: Some(ntcp_io::PacketLayer::Ethernet), tx_ts_caps: ts_caps(cap), enforce_ts_capacity: true, zc_flatten_to_sent: true, ..Default::default() }));
    o.ports[0].ethernet = Some(EthernetBackend { io: Box::new(MockIo(st.clone())), local: [2; 6], next_hop: Some([4; 6]), next_cookie: 1, pending: Vec::new(), cancelled: Vec::new() });
    st
}
fn flags(o: &mut Owner, id: u64, bits: u32) { o.execute(id, Op::Set(SOL_SOCKET, ts::OLD, (bits | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_TSONLY | ts::OPT_TX_SWHW) as i32)).unwrap(); }
fn stage_count(o: &Owner, id: u64, stage: u32) -> usize {
    o.sockets[&id].completions.iter().filter(|c| matches!(c, Completion::Timestamp { error, .. } if u32::from_ne_bytes(error[8..12].try_into().unwrap()) == stage)).count()
}
fn submit_one(o: &mut Owner, st: &Wire) { let n = st.lock().unwrap().sent.len(); o.service_egress().unwrap(); assert_eq!(st.lock().unwrap().sent.len(), n + 1); }
fn take_offered(st: &Wire) -> Option<Vec<u8>> { let mut s = st.lock().unwrap(); let last = s.offered.pop(); s.offered.clear(); last }
fn deliver(o: &mut Owner, peer: &mut Owner, st: &Wire) {
    while let Some(f) = st.lock().unwrap().sent.pop_front() {
        let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, false).unwrap();
        peer.input(peer.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
    peer.advance_clock(250_000); peer.endpoint.on_timeout(peer.now(), BUDGET).unwrap(); pump(peer, o);
}
fn completion(cookie: u64, source: TimestampSource) -> TxTimestampCompletion {
    TxTimestampCompletion {
        cookie,
        timestamp: PacketTimestamp {
            value: 123, source,
            point: if source == TimestampSource::Software { TimestampPoint::KernelTransmit } else { TimestampPoint::DeviceTransmit },
            clock: ntcp_io::ClockDescriptor { domain: ClockDomain::Realtime, unit: TimestampUnit::Nanoseconds },
        },
    }
}
fn rx_stamp(value: u64) -> PacketTimestamp {
    PacketTimestamp { value, source: TimestampSource::Software, point: TimestampPoint::UserReceive, clock: ntcp_io::ClockDescriptor { domain: ClockDomain::Realtime, unit: TimestampUnit::Nanoseconds } }
}
fn connection(o: &Owner, id: u64) -> ConnectionId { let Handle::Connection(c) = o.sockets[&id].handle else { panic!() }; c }
fn advance(o: &mut Owner, d: u64) { o.test_now = Some(o.now() + d); }
fn req(id: u64, op: Op) -> (Request, mpsc::Receiver<Result<Reply>>) { let (reply, rx) = mpsc::sync_channel(1); (Request { id, op, reply, deadline: None, send: None, closing: None, waiter: None }, rx) }
fn datagram(f: &[u8]) -> &[u8] { &f[14..14 + usize::from(u16::from_be_bytes([f[16], f[17]]))] }
fn mtu(o: &mut Owner, s: u64) -> i32 { o.execute(s, Op::Get(IPPROTO_IP, IP_MTU)).unwrap().value }
fn ingress(o: &mut Owner, st: &Wire, ip: &[u8]) {
    let mut f = eth_frame([4; 6], [2; 6], ntcp_ethernet::ETHERTYPE_IPV4, ip); f.resize(f.len().max(60), 0);
    st.lock().unwrap().push_rx(f); o.receive_batch(&mut vec![0; 65549]).unwrap();
}
fn ptb(p: &[u8], m: u16) -> Vec<u8> { icmp4_error(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(p[12], p[13], p[14], p[15]), 3, 4, m, &p[..28]) }
fn fix_ptb_csum(ip: &mut [u8]) { ip[22..24].fill(0); let sum = ntcp_ip_common::checksum(&ip[20..]); ip[22..24].copy_from_slice(&sum.to_be_bytes()); }
fn pmtud_owner(last: u8, mtu: u32, cap: Option<usize>) -> (Owner, Wire) {
    let st = Arc::new(Mutex::new(MockIoState { layer: Some(ntcp_io::PacketLayer::Ethernet), mtu: Some(mtu), max_packet_len: cap, tx_ts_caps: ts_caps(0), enforce_ts_capacity: true, zc_flatten_to_sent: true, ..Default::default() }));
    let (io, local) = (MockIo(st.clone()), Ipv4Addr::new(10, 73, 0, last));
    let mut cfg = SocketConfig::new("test", local, 128 << 20).tcp; (cfg.connection.mss, cfg.connection.send_ip_payload_limit) = (8960, 8980);
    let mut o = Owner::with_config(local, (local, 24), [last; 32], None, backend_config(cfg, &io).unwrap()).unwrap();
    o.test_now = Some(1000);
    o.ports[0].ethernet = Some(EthernetBackend { io: Box::new(io), local: [2; 6], next_hop: Some([4; 6]), next_cookie: 1, pending: Vec::new(), cancelled: Vec::new() });
    (o, st)
}
fn pmtud_pair(cap: Option<usize>) -> (Owner, Owner, u64, u64, Wire) {
    let ((mut a, st), (mut b, _)) = (pmtud_owner(2, 9000, cap), pmtud_owner(3, 9000, None));
    let l = new(&mut b, SOCK_NONBLOCK);
    assert_eq!(b.execute(l, Op::Get(IPPROTO_IP, IP_MTU)).unwrap_err(), ENOTCONN);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(16)).unwrap();
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    (a, b, c, srv, st)
}
fn egress_with_refresh(o: &mut Owner, cap: usize) -> (Receiver<()>, SyncSender<io::Result<Option<u32>>>) {
    o.enable_egress(cap, None).unwrap();
    let (r, rq, rs) = super::super::output::MtuRefresh::fixture();
    o.ports[0].mtu_refresh = Some(r); (rq, rs)
}
fn scheduled_pair_gso(cap: usize, gso: Option<ntcp::GsoLimits>) -> (Owner, Owner, [u64; 2], [u64; 2], Wire) {
    let (mut a, mut b, first, srv, st) = pmtud_pair(None);
    let l = *b.sockets.iter().find(|(_, s)| matches!(s.handle, Handle::Listener(_))).unwrap().0;
    let (second, acc) = add_conn(&mut a, &mut b, Some(l), 16379);
    for id in [first, second] { nodelay(&mut a, id); }
    a.enable_egress(cap, gso).unwrap(); (a, b, [first, second], [srv, acc], st)
}
fn scheduled_pair(cap: usize) -> (Owner, Owner, [u64; 2], [u64; 2], Wire) { scheduled_pair_gso(cap, None) }
fn deliver_scheduled(a: &mut Owner, b: &mut Owner, st: &Wire) {
    while let Some(f) = st.lock().unwrap().sent.pop_front() { b.input_ip(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, Default::default()); }
    for _ in 0..BUDGET { let Some(bytes) = poll_packet(b) else { break }; ingress(a, st, &bytes); }
    a.events(); b.events();
}
fn input_unbound_ack(a: &mut Owner) {
    let (ip, mut tcp) = (ntcp::IpMetadata { source: "10.73.0.3".parse().unwrap(), destination: "10.73.0.2".parse().unwrap() }, [0; 64]);
    let n = ntcp::wire::encode(ip, ntcp::wire::Header { source_port: 6550, destination_port: 6551, sequence: 1, acknowledgment: 1, flags: ntcp::wire::ACK, ae: false, window: 100, urgent_pointer: 0 }, &[], &[], &mut tcp).unwrap();
    a.input(a.now(), ip, 0, &tcp[..n]).unwrap();
}
fn sent_segments(st: &Wire) -> Vec<(u8, usize)> {
    st.lock().unwrap().sent.iter().map(|f| { let ip = ntcp_ip::parse(datagram(f), false).unwrap(); let t = ntcp::wire::parse(ip.ip, ip.payload).unwrap(); (t.header.flags, t.payload.len()) }).collect()
}
fn wr(o: &mut Owner, id: u64, b: impl Into<Vec<u8>>) -> i32 { o.execute(id, Op::Write(b.into())).unwrap().value }
fn rd(o: &mut Owner, id: u64, n: usize) -> Vec<u8> { o.execute(id, Op::Read(n)).unwrap().bytes }
fn tinfo(o: &Owner, cid: ConnectionId) -> ntcp::TransportInfo { o.endpoint.transport_info(cid).unwrap() }
fn nodelay(o: &mut Owner, id: u64) { o.execute(id, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap(); }
fn host(o: &Owner) -> &ntcp_host::Host { o.host.as_ref().unwrap() }
fn host_mut(o: &mut Owner) -> &mut ntcp_host::Host { o.host.as_mut().unwrap() }
fn rx_batch(o: &mut Owner) { o.receive_batch(&mut vec![0; 65549]).unwrap(); }
fn add_conn(a: &mut Owner, b: &mut Owner, listen: Option<u64>, port: u16) -> (u64, u64) {
    let l = listen.unwrap_or_else(|| { let s = new(b, SOCK_NONBLOCK); b.execute(s, Op::Bind(SocketAddr::new(b.local, port))).unwrap(); b.execute(s, Op::Listen(4)).unwrap(); s });
    let c = new(a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, port))).unwrap_err(), EINPROGRESS);
    pump(a, b); (c, b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64)
}
fn held_seg(a: &Owner, cid: ConnectionId) -> Option<ntcp::TransmitSegmentation> { a.endpoint.transmit_segmentation(a.egress.as_ref().unwrap().attempt(cid)) }

#[test]
fn receive_errors_tx_timestamp_eviction_fallback_and_output_error() {
    let (mut a, mut b, c, srv, _) = pair(); let st = attach(&mut b, 2); wr(&mut a, c, b"healthy");
    let frame = eth_frame([2; 6], [4; 6], ntcp_ethernet::ETHERTYPE_IPV4, &poll_packet(&mut a).unwrap());
    { let mut s = st.lock().unwrap(); for _ in 0..BUDGET { s.push_rx_err(io::ErrorKind::Unsupported.into()); } s.push_rx_err(io::ErrorKind::InvalidData.into()); s.push_rx(frame); }
    b.receive_batch(&mut [0; 65535]).unwrap(); assert_eq!((st.lock().unwrap().receives, b.execute(srv, Op::Read(99)).unwrap_err()), (BUDGET, EAGAIN));
    b.receive_batch(&mut [0; 65535]).unwrap(); assert_eq!(rd(&mut b, srv, 99), b"healthy");
    st.lock().unwrap().push_rx_err(io::ErrorKind::BrokenPipe.into()); assert_eq!(b.receive_batch(&mut [0; 65535]).unwrap_err().kind(), io::ErrorKind::BrokenPipe);

    // Missing HW evicts oldest cookie without disturbing TCP/completions; late HW ignored; backpressure keeps cookie.
    let (mut a, mut b, f1, p1, l) = pair(); let (f2, p2) = add_conn(&mut a, &mut b, Some(l), 16379);
    let st = attach(&mut a, 2); a.enable_egress(4, None).unwrap();
    for id in [f1, f2] { flags(&mut a, id, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK); nodelay(&mut a, id); }
    wr(&mut a, f1, b"first"); submit_one(&mut a, &st);
    st.lock().unwrap().tx_ts_completions.push_back(completion(1, TimestampSource::Software));
    deliver(&mut a, &mut b, &st); a.poll_backend_timestamps().unwrap(); let saved = a.sockets[&f1].completions.clone();
    wr(&mut a, f2, b"second"); st.lock().unwrap().block = true; a.service_egress().unwrap(); let pkt = take_offered(&st);
    advance(&mut a, 1000); a.service_egress().unwrap(); assert!(take_offered(&st) == pkt && st.lock().unwrap().tx_ts_cancelled == [1]);
    st.lock().unwrap().block = false; advance(&mut a, 1000); submit_one(&mut a, &st); deliver(&mut a, &mut b, &st);
    st.lock().unwrap().tx_ts_completions.push_back(completion(1, TimestampSource::Hardware)); a.poll_backend_timestamps().unwrap();
    assert_eq!((a.sockets[&f1].completions.clone(), rd(&mut b, p1, 99), rd(&mut b, p2, 99)), (saved, b"first".to_vec(), b"second".to_vec()));

    // Impossible/unsupported TX ts falls back; fatal I/O fails; output error finalizes parked send once.
    for (cap, err) in [(0, None), (2, Some(io::ErrorKind::Unsupported)), (2, Some(io::ErrorKind::BrokenPipe))] {
        let (mut a, mut b, c, srv, _) = pair(); let st = attach(&mut a, cap); a.enable_egress(4, None).unwrap();
        flags(&mut a, c, ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK | ts::TX_SCHED); wr(&mut a, c, b"data"); st.lock().unwrap().ts_tx_error = err;
        if err == Some(io::ErrorKind::BrokenPipe) { assert_eq!(a.service_egress(), Err(EIO)); continue; }
        submit_one(&mut a, &st); deliver(&mut a, &mut b, &st);
        assert_eq!((rd(&mut b, srv, 99), stage_count(&a, c, 0), stage_count(&a, c, 1), stage_count(&a, c, 2)), (b"data".to_vec(), 0, 1, 1));
    }
    let (mut a, _, c, _, _) = pair(); let st = attach(&mut a, 2); a.enable_egress(4, None).unwrap();
    a.execute(c, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap(); a.execute(c, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap(); a.execute(c, Op::Flags(F_SETFL, 0)).unwrap();
    let bytes = vec![7u8; 150000]; let (mut r, res) = req(c, Op::Wait(Box::new(Op::Send(vec![(bytes.as_ptr() as usize, 150000)], MSG_ZEROCOPY)), None));
    assert!(!a.service(&mut r)); a.pending.push_back(r); st.lock().unwrap().output_error = Some(io::ErrorKind::BrokenPipe);
    let (_tx, rx) = mpsc::sync_channel(1); a.run(rx, &std::sync::atomic::AtomicBool::new(false));
    assert_eq!((res.recv().unwrap().unwrap().value, a.sockets[&c].zc_reserved), (4344, 0));
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc4821#section-3
//= type=test
//= reason=PacketIo reports IP MTU separately from layer-unit buffer capacity. Executable backend fixture distinguishes9000 IP MTU from3514 Ethernet/3500 IP capacity; no physical-link enforcement claim.
//# MTU: Maximum Transmission Unit, the size in bytes of the largest IP packet, including
//# the IP header and payload, that can be transmitted on a link or path. Note that this
//# could more properly be called the IP MTU, to be consistent with how other standards
//# organizations use the acronym MTU.

//= https://www.rfc-editor.org/rfc/rfc4821#section-3
//= type=test
//= reason=PacketIo reports IP MTU separately from layer-unit buffer capacity. Executable backend fixture distinguishes9000 IP MTU from3514 Ethernet/3500 IP capacity; no physical-link enforcement claim.
//# Link MTU: The Maximum Transmission Unit, i.e., maximum IP packet size in bytes, that can
//# be conveyed in one piece over a link. Be aware that this definition is different from
//# the definition used by other standards organizations.

//= https://www.rfc-editor.org/rfc/rfc4821#section-3
//= type=test
//= reason=PacketIo reports IP MTU separately from layer-unit buffer capacity. Executable backend fixture distinguishes9000 IP MTU from3514 Ethernet/3500 IP capacity; no physical-link enforcement claim.
//# For IETF documents, link MTU is uniformly defined as the IP MTU over the link. This
//# includes the IP header, but excludes link layer headers and other framing that is not
//# part of IP or the IP payload.

fn pmtud_startup_uses_real_mtu_and_separate_adapter_capacity() {
    let st = Arc::new(Mutex::new(MockIoState { mtu: Some(9000), max_packet_len: Some(3514), ..Default::default() }));
    let (io, mut cfg) = (MockIo(st.clone()), SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2), 128 << 20));
    (cfg.tcp.connection.mss, cfg.tcp.connection.send_ip_payload_limit) = (8960, 8980);
    let tcp = backend_config(cfg.tcp.clone(), &io).unwrap();
    assert_eq!((tcp.connection.pmtud.unwrap().first_hop_mtu, tcp.connection.send_ip_payload_limit, tcp.connection.mss), (9000, 3480, 8960));
    { let mut s = st.lock().unwrap(); s.layer = Some(ntcp_io::PacketLayer::Ip); s.max_packet_len = Some(3500); }
    assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap().connection.send_ip_payload_limit, 3480);
    { let mut s = st.lock().unwrap(); s.layer = None; s.max_packet_len = Some(3514); }
    (cfg.tcp.connection.send_ip_payload_limit, cfg.tcp.connection.mss) = (1000, 500);
    let tcp = backend_config(cfg.tcp.clone(), &io).unwrap();
    assert_eq!(Owner::with_config(cfg.io.address, (cfg.io.address, 24), [2; 32], None, tcp).unwrap().output_packet_len(), 580);
    for (m, err, cap, exp) in [(None, None, Some(3514), EOPNOTSUPP), (Some(9000), Some(ENODEV), Some(3514), ENODEV), (Some(67), None, Some(3514), EINVAL), (Some(9000), None, Some(81), EINVAL)] {
        { let mut s = st.lock().unwrap(); s.mtu = m; s.mtu_error = err; s.max_packet_len = cap; }
        assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap_err(), exp);
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= type=test
//= reason=Native IPv4 input validates codec output then dispatches quoted tuple/sequence to endpoint policy; tests reject wrong checksum/tuple/window and observe bounded output after valid PTB.
//# Upon receipt of such a message (henceforth called a "Datagram Too Big" message), the
//# source host reduces its assumed PMTU for the path.
//= https://www.rfc-editor.org/rfc/rfc9293#section-3.7.2
//= type=test
//= reason=Enabled core implements validated PTB, real-data ACK-confirmed probes, bounded search and R1 black-hole fallback. Native IPv4 TUN/AF_PACKET ingress and real MTU startup integrate it. This closes the implementation recommendation, not all external RFC clauses: RFC1191/8201/4821 inventories retain exact gaps; native IPv6 sockets remain unsupported.
//# Instead, implementation of Path MTU Discovery (PMTUD) and Packetization Layer Path MTU
//# Discovery (PLPMTUD) is strongly recommended in order for TCP to improve segmentation
//# decisions.
//= https://www.rfc-editor.org/rfc/rfc5927#section-4.3
//= type=test
//= reason=Informational rationale: outer source may be a router, not the peer. Runtime fixture sends PTB from10.73.0.1 for peer10.73.0.3; quoted tuple/live sequence and checksums still gate acceptance.
//# The source address of ICMP error messages does not need to be spoofed to perform the
//# attacks described in this document, as the ICMP error messages might legitimately come
//# from an intermediate system.
//= https://www.rfc-editor.org/rfc/rfc1191#section-2
//= type=test
//= reason=Enabled PMTUD initializes from the supplied first-hop MTU, capped by independent peer/allocation ceilings; native startup/jumbo tests establish those bounds. This does not assert a router implementation.
//# The basic idea is that a source host initially assumes that the PMTU of a path is
//# the (known) MTU of its first hop,

fn pmtud_jumbo_allocation_capacity_and_validated_ingress() {
    for cap in [None, Some(3514)] {
        let (mut a, mut b, c, srv, st) = pmtud_pair(cap); a.enable_egress(1, None).unwrap();
        assert_eq!((mtu(&mut b, srv), mtu(&mut a, c)), (9000, 9000));
        wr(&mut a, c, vec![7; 16000]); a.service_egress().unwrap();
        let pkt = datagram(&st.lock().unwrap().sent.pop_front().unwrap()).to_vec();
        assert!(pkt.len() > 1500 && pkt.len() <= cap.map_or(9000, |n| n - 14));
        let (valid, seq) = (ptb(&pkt, 1400), u32::from_be_bytes(pkt[24..28].try_into().unwrap()));
        for kind in 0..5 {
            let mut bad = valid.clone();
            match kind {
                0 => bad[22] ^= 1,
                1 => { bad[48..50].copy_from_slice(&1u16.to_be_bytes()); fix_ptb_csum(&mut bad); }
                2 => { bad[52..56].copy_from_slice(&seq.wrapping_sub(1).to_be_bytes()); fix_ptb_csum(&mut bad); }
                3 => { bad[19] = 99; bad[10..12].fill(0); let csum = ntcp_ip_common::checksum(&bad[..20]); bad[10..12].copy_from_slice(&csum.to_be_bytes()); }
                _ => { bad[21] = 1; fix_ptb_csum(&mut bad); }
            }
            ingress(&mut a, &st, &bad); assert_eq!(mtu(&mut a, c), 9000);
        }
        ingress(&mut a, &st, &valid); ingress(&mut a, &st, &ptb(&pkt, 2000));
        st.lock().unwrap().sent.clear(); a.service_egress().unwrap();
        assert!(mtu(&mut a, c) == 1400 && st.lock().unwrap().sent.iter().all(|f| datagram(f).len() <= 1400));
    }
}

#[test]
//= https://www.rfc-editor.org/rfc/rfc1191#section-3
//= type=test
//= reason=IPv4 zero Next-Hop MTU selects the next lower plateau using exact sent length and legacy header correction. Connection, direct-state and native socket tests cover zero-MTU processing; the following section5 cross-reference is context, not a missing feature.
//# Hosts MUST be able to deal with Datagram Too Big messages that do not include the
//# next-hop MTU, since it is not feasible to upgrade all the routers in the Internet in
//# any finite time. A Datagram Too Big message from an unmodified router can be
//# recognized by the presence of a zero in the (newly-defined) Next-Hop MTU field.

fn pmtud_zero_mtu_and_ipv4_floor_are_dispatched_without_clamping() {
    for cand in [0, 68] {
        let (mut a, _, c, _, st) = pmtud_pair(None); a.enable_egress(1, None).unwrap();
        wr(&mut a, c, vec![7; 16000]); a.service_egress().unwrap();
        let pkt = datagram(&st.lock().unwrap().sent.pop_front().unwrap()).to_vec();
        ingress(&mut a, &st, &ptb(&pkt, cand));
        assert_eq!(mtu(&mut a, c), if cand == 0 { 8896 } else { 68 });
    }
}

#[test]
fn reserved_mtu_refresh_commands_interrupted_pacing_and_stateless() {
    for expire in [false, true] {
        let (mut a, mut b, c, srv, st) = pmtud_pair(None); wr(&mut a, c, vec![7; 8000]);
        let (reqs, res) = egress_with_refresh(&mut a, 1); let cid = connection(&a, c);
        st.lock().unwrap().interrupted = true; advance(&mut a, 100); a.service_egress().unwrap(); let dl = a.now() + 1_000_000;
        { let mut s = st.lock().unwrap(); s.interrupted = false; s.enforce_mtu = true; s.mtu = Some(1400); }
        advance(&mut a, 1000); a.service_egress().unwrap(); reqs.try_recv().unwrap();
        res.send(Ok(Some(1400))).unwrap(); a.poll_mtu_refresh();
        st.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1)); advance(&mut a, 10_000); a.service_egress().unwrap();
        { let mut s = st.lock().unwrap(); s.block_after = None; s.mtu = Some(600); }
        advance(&mut a, 1000); a.service_egress().unwrap(); reqs.try_recv().unwrap();
        res.send(Ok(Some(600))).unwrap(); a.poll_mtu_refresh();
        if expire { a.test_now = Some(dl); a.expire_egress(dl).unwrap(); assert_eq!(a.endpoint.state(cid), Ok(ntcp::State::Closed)); continue; }
        for _ in 0..64 { a.service_egress().unwrap(); if !a.endpoint.is_output_reserved(cid) { break; } a.test_now = Some(a.endpoint.next_deadline().unwrap()); }
        assert!(!a.egress.as_ref().unwrap().has_held() && st.lock().unwrap().sent.iter().enumerate().all(|(i, f)| datagram(f).len() <= if i == 0 { 1400 } else { 600 }));
        deliver(&mut a, &mut b, &st); assert!(!rd(&mut b, srv, 8000).is_empty());
    }
    let (mut a, mut b, c, _, st) = pmtud_pair(None); let (healthy, _) = add_conn(&mut a, &mut b, None, 16380);
    wr(&mut a, c, vec![5; 8000]); let (reqs, res) = egress_with_refresh(&mut a, 1);
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); }
    a.service_egress().unwrap(); reqs.try_recv().unwrap(); let dl = a.now() + 1_000_000;
    res.send(Err(io::Error::from_raw_os_error(ENODEV))).unwrap(); a.poll_mtu_refresh(); a.test_now = Some(dl); a.expire_egress(dl).unwrap(); a.events();
    assert_eq!((a.endpoint.state(connection(&a, c)).unwrap(), a.endpoint.state(connection(&a, healthy)).unwrap(), a.sockets[&c].error), (ntcp::State::Closed, ntcp::State::Established, ECONNABORTED));

    // Commands, pipe Transfer, and RX defer while other sockets progress; Interrupted quarantines; pacing retains commit; stateless best-effort & TFO abort.
    let (mut a, mut b, c, srv, st) = pmtud_pair(None); let fresh = new(&mut a, SOCK_NONBLOCK);
    wr(&mut a, c, vec![1; 100]); a.enable_egress(1, None).unwrap(); st.lock().unwrap().block = true; a.service_egress().unwrap();
    let (cid, (mut set_r, set_rx), (mut cl_r, cl_rx)) = (connection(&a, c), req(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)), req(fresh, Op::Close));
    assert!(!a.service(&mut set_r) && a.service(&mut cl_r) && cl_rx.recv().unwrap().is_ok());
    let (mut pipe, mut stg) = ([0; 2], [0; 2]);
    assert!(unsafe { libc::pipe2(pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } == 0 && unsafe { libc::write(pipe[1], b"pipe".as_ptr().cast(), 4) } == 4 && unsafe { libc::pipe2(stg.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } == 0);
    let _fds: Vec<_> = pipe.into_iter().chain(stg).map(crate::Retained).collect();
    let (mut pr, prx) = req(c, Op::Transfer { source: pipe[0], staging: stg, offset: None, count: 4, flags: 0 }); assert!(!a.service(&mut pr));
    wr(&mut b, srv, vec![2; 20]); ingress(&mut a, &st, &poll_packet(&mut b).unwrap());
    assert!(a.egress.as_ref().unwrap().retained_rx(cid) && a.endpoint.readable_bytes(cid).unwrap() == 0);
    st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap(); rx_batch(&mut a);
    assert!(rd(&mut a, c, 20) == vec![2; 20] && a.service(&mut pr) && prx.recv().unwrap().unwrap().value == 4 && a.service(&mut set_r) && set_rx.recv().unwrap().is_ok());

    let (mut a, _, c, _, st) = pmtud_pair(None); wr(&mut a, c, vec![1; 100]); a.enable_egress(1, None).unwrap();
    st.lock().unwrap().output_error = Some(io::ErrorKind::Interrupted); assert!(a.service_egress() == Err(EIO) && a.endpoint.is_output_reserved(connection(&a, c)));
    let (mut a, mut b, c, srv, _) = paced_pair(); let st = attach(&mut a, 0); a.enable_egress(1, None).unwrap(); nodelay(&mut a, c); wr(&mut a, c, vec![9; 6000]);
    st.lock().unwrap().block = true; a.service_egress().unwrap(); let pending = take_offered(&st);
    st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap(); assert_eq!(st.lock().unwrap().sent.front(), pending.as_ref());
    deliver(&mut a, &mut b, &st); let mut recvd = rd(&mut b, srv, BYTES);
    for _ in 0..64 { if recvd.len() == 6000 { break; } pacing_tick(&mut a, &mut b); if let Ok(r) = b.execute(srv, Op::Read(BYTES)) { recvd.extend(r.bytes); } }
    assert_eq!(recvd, vec![9; 6000]);

    let (mut a, _, c, _, st) = pmtud_pair(None); a.enable_egress(1, None).unwrap(); input_unbound_ack(&mut a);
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(20); } a.service_egress().unwrap(); assert!(!a.egress.as_ref().unwrap().has_held());
    let (remote, tfo, payload): (SocketAddr, _, _) = ("10.73.0.3:2".parse().unwrap(), new(&mut a, SOCK_NONBLOCK), [7u8; 200]);
    a.execute(tfo, Op::SetFastOpenClientPolicy(Some((remote, ntcp::FastOpenClientPolicy::ApplicationProtected)))).unwrap();
    a.execute(tfo, Op::SendTo(vec![(payload.as_ptr() as usize, 200)], MSG_FASTOPEN, Some(remote), None)).unwrap();
    let tid = connection(&a, tfo); a.service_egress().unwrap();
    let (link, now) = (a.ports[0].link().unwrap(), a.now());
    a.host.as_mut().unwrap().set_link_mtu(link, 68).unwrap(); let _ = a.host.as_mut().unwrap().service_changes(&mut a.endpoint, now);
    a.egress.as_mut().unwrap().mtu_refreshed(); a.service_egress().unwrap();
    assert!(a.endpoint.close_reason(tid) == Ok(Some(CloseReason::Aborted)) && a.endpoint.state(connection(&a, c)) == Ok(ntcp::State::Established));
}

#[test]
fn scheduled_refill_isolation_rx_retention_linger_gso_and_clock() {
    let (mut a, _, cs, _, st) = scheduled_pair(1);
    for id in cs { wr(&mut a, id, vec![7; 17000]); } a.service_egress().unwrap();
    { let s = st.lock().unwrap(); let ps: Vec<_> = s.sent.iter().map(|b| &b[34..36]).collect(); assert!(s.sent.len() == 4 && ps[0] != ps[1] && ps[0] == ps[2]); }

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2); let held = connection(&a, cs[0]);
    a.endpoint.set_rx_timestamp_capacity(held, 8).unwrap();
    { let mut s = st.lock().unwrap(); s.block_port = Some(a.endpoint.tuple(held).unwrap().local.port()); s.rx_stamps.software = Some(rx_stamp(123456)); }
    wr(&mut a, cs[0], vec![1; 100]); a.service_egress().unwrap();
    wr(&mut a, cs[1], vec![3; 100]); a.service_egress().unwrap(); deliver_scheduled(&mut a, &mut b, &st);
    assert!(a.endpoint.is_output_reserved(held) && a.execute(cs[0], Op::Ready).unwrap().value == 0 && rd(&mut b, srvs[1], 100) == vec![3; 100]);
    let (tup, peer) = (a.endpoint.tuple(held).unwrap(), connection(&b, srvs[0]));
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (tup.remote.ip(), tup.local.ip()) else { panic!() };
    let opts: &[u8] = if tinfo(&a, held).timestamps_negotiated { &[1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 0] } else { &[] };
    let gro = ipv4_tcp(src, dst, ntcp::wire::Header { source_port: tup.remote.port(), destination_port: tup.local.port(), sequence: b.endpoint.send_progress(peer).unwrap().next_write_sequence, acknowledgment: a.endpoint.send_progress(held).unwrap().unacknowledged_sequence, flags: ntcp::wire::ACK, ae: false, window: 32000, urgent_pointer: 0 }, opts, &vec![0x51; 10037]);
    st.lock().unwrap().rx_segment_size = core::num::NonZeroU16::new(1000); ingress(&mut a, &st, &gro); assert_eq!(a.endpoint.readable_bytes(held), Ok(0));
    st.lock().unwrap().block_port = None; advance(&mut a, 1000); a.service_egress().unwrap(); rx_batch(&mut a);
    assert_eq!((tinfo(&a, held).received_mss, a.endpoint.peek_rx_timestamps(held, 10037).unwrap().unwrap().timestamps.software.unwrap().value, rd(&mut a, cs[0], 10037)), (1000, 123456, vec![0x51; 10037]));

    // Zero-linger RST vs lingering close + software GSO midrange MTU shrink + backend_config + clock_reads == 25.
    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2); let cids = cs.map(|id| connection(&a, id));
    a.execute(cs[0], Op::SetLinger(1, 0)).unwrap(); wr(&mut a, cs[0], vec![5; 20]);
    let (mut cl0, rx0) = req(cs[0], Op::Close); assert!(!a.service(&mut cl0)); a.service_egress().unwrap();
    assert!(a.service(&mut cl0) && rx0.recv().unwrap().unwrap().value == 0 && sent_segments(&st)[0].0 & ntcp::wire::RST != 0);
    deliver_scheduled(&mut a, &mut b, &st); assert_eq!(b.execute(srvs[0], Op::Read(20)).unwrap_err(), ECONNRESET);
    a.execute(cs[1], Op::SetLinger(1, 30)).unwrap(); wr(&mut a, cs[1], vec![5; 20]);
    let (mut cl1, rx1) = req(cs[1], Op::Close); assert!(!a.service(&mut cl1)); a.service_egress().unwrap(); assert!(!a.service(&mut cl1));
    deliver_scheduled(&mut a, &mut b, &st);
    advance(&mut b, 250_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap(); deliver_scheduled(&mut a, &mut b, &st);
    assert!(a.endpoint.state(cids[1]) == Ok(ntcp::State::FinWait2) && a.service(&mut cl1) && rx1.recv().unwrap().unwrap().value == 0 && rd(&mut b, srvs[1], 20) == vec![5; 20]);

    let (mut a, mut b, cs, srvs, st) = scheduled_pair_gso(2, Some(SOFTWARE_GSO));
    let (cid, port) = (connection(&a, cs[0]), a.endpoint.tuple(connection(&a, cs[0])).unwrap().local.port());
    wr(&mut a, cs[0], vec![7; 26000]); st.lock().unwrap().block = true; a.service_egress().unwrap();
    let desc = held_seg(&a, cid).unwrap(); assert!(desc.payload_len >= 2 * desc.segment_payload_len);
    { let mut s = st.lock().unwrap(); s.block = false; s.block_after = Some((port, 1)); } advance(&mut a, 1000); a.service_egress().unwrap();
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); } advance(&mut a, 1000); a.service_egress().unwrap();
    a.endpoint.set_endpoint_first_hop_mtu(a.now(), 1400).unwrap(); a.egress.as_mut().unwrap().mtu_refreshed();
    st.lock().unwrap().block_after = None; advance(&mut a, 1000); a.service_egress().unwrap();
    assert!(!a.endpoint.is_output_reserved(cid) && st.lock().unwrap().sent.iter().skip(1).all(|f| f.len() <= 1414));
    deliver_scheduled(&mut a, &mut b, &st); assert_eq!(rd(&mut b, srvs[0], 26000), vec![7; desc.payload_len]);

    let (io, st) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500); st.lock().unwrap().max_packet_len = None;
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2), 128 << 20).tcp;
    let mut pol = ntcp::PmtudConfig::new(9000); (pol.route_mtu, pol.initial_mtu, pol.initial_search_low, pol.initial_search_high) = (Some(1400), Some(1300), Some(1280), Some(1400));
    cfg.connection.pmtud = Some(pol); let actual = backend_config(cfg, &io).unwrap(); pol.first_hop_mtu = 1500;
    assert!(actual.connection.pmtud == Some(pol) && device_clock() < device_clock());

    let (mut a, mut b, c, srv, _) = pair(); let st = attach(&mut b, 64); b.enable_egress(64, None).unwrap(); wr(&mut a, c, vec![1; 18]);
    let mut f = eth_frame([4; 6], [2; 6], ntcp_ethernet::ETHERTYPE_IPV4, &poll_packet(&mut a).unwrap()); f.resize(f.len().max(60), 0);
    st.lock().unwrap().push_rx(f);
    let (tx, rx) = mpsc::sync_channel(2);
    let reps: Vec<_> = [Op::Read(100), Op::Write(vec![2; 71])].into_iter().map(|op| { let (r, res) = req(srv, op); tx.send(r).unwrap(); res }).collect();
    drop(tx); let before = b.clock_reads; b.run(rx, &std::sync::atomic::AtomicBool::new(false));
    assert_eq!((reps[0].recv().unwrap().unwrap().bytes, reps[1].recv().unwrap().unwrap().value, b.clock_reads - before), (vec![1; 18], 71, 24));
}

#[test]
fn local_repair_and_resource_rejection_retries_and_deadlines() {
    let ut_pair = |io_to: u64, reject: bool| {
        let (mut a, _, s, _, st) = pmtud_pair(None); a.test_now = Some(200_000);
        a.execute(s, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 3000)).unwrap(); a.enable_egress(2, None).unwrap(); a.reservation_timeout_us = io_to;
        { let mut m = st.lock().unwrap(); m.reject = reject; m.block = !reject; m.sent.clear(); } (a, s, st)
    };
    let (mut a, s, st) = ut_pair(1_000_000, true); let (cid, c0) = (connection(&a, s), st.lock().unwrap().output_calls);
    assert_eq!(wr(&mut a, s, vec![7; 24]), 24); a.service_egress().unwrap();
    let (mut obs, mut closed) = (Vec::new(), false);
    for _ in 0..32 {
        let at = a.endpoint.next_deadline().unwrap(); a.test_now = Some(at); a.endpoint.on_timeout(at, BUDGET).unwrap(); a.expire_egress(at).unwrap(); a.events();
        if a.endpoint.state(cid) == Ok(ntcp::State::Closed) { closed = true; break; }
        let cnt = tinfo(&a, cid).resource_probes; if obs.last().is_none_or(|&(_, p)| p != cnt) && cnt != 0 { obs.push((at, cnt)); }
        a.service_egress().unwrap(); assert_eq!((tinfo(&a, cid).unacked, tinfo(&a, cid).rto_backoff), (0, 0));
    }
    assert!(closed && obs.len() == 6 && a.now() == obs[0].0 + 3_000_000 && a.sockets[&s].error == ETIMEDOUT && st.lock().unwrap().output_calls - c0 == 7);
    for io_to in [1_000_000, 4_000_000] {
        let (mut a, s, _) = ut_pair(io_to, false); let cid = connection(&a, s); wr(&mut a, s, vec![7; 24]); a.service_egress().unwrap();
        let exp = a.now() + io_to.min(3_000_000); a.test_now = Some(exp); a.expire_egress(exp).unwrap(); a.events();
        assert_eq!((a.endpoint.state(cid), a.sockets[&s].error), (Ok(ntcp::State::Closed), if io_to < 3_000_000 { ECONNABORTED } else { ETIMEDOUT }));
    }
    let (mut a, s, st) = ut_pair(1_000_000, true); let cid = connection(&a, s); wr(&mut a, s, vec![7; 24]); a.service_egress().unwrap();
    for _ in 0..8 { let at = a.endpoint.next_deadline().unwrap(); a.test_now = Some(at); a.endpoint.on_timeout(at, BUDGET).unwrap(); a.service_egress().unwrap(); if tinfo(&a, cid).resource_probes == 1 { break; } }
    wr(&mut a, s, vec![9; 24]); st.lock().unwrap().reject = false;
    for _ in 0..8 { let at = a.endpoint.next_deadline().unwrap(); a.test_now = Some(at); a.endpoint.on_timeout(at, BUDGET).unwrap(); a.service_egress().unwrap(); if !st.lock().unwrap().sent.is_empty() { break; } }
    let io = st.lock().unwrap();
    let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(io.sent.front().unwrap()).unwrap().payload, false).unwrap();
    assert_eq!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload, [&[7u8; 24][..], &[9u8; 24][..]].concat());
}

const LIMIT_CHILD: &str = "NTCP_LIMIT_CHILD";

/// An owner with this limit for buffers and a port of its own.
fn with_limit(limit: usize) -> Result<Owner> {
    let mut config = SocketConfig::new("external", IpAddr::from([192, 0, 2, 1]), limit);
    (config.io.prefix, config.io.egress_capacity) = (Some(24), 4);
    let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
    wire.lock().unwrap().max_packet_len = Some(2048);
    Owner::external_backend(&config, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })
}

/// The program sees no more than EINVAL, so its stderr says why. This runs in a process of its own.
#[test]
fn limit_child() {
    use crate::test_support::held::WATCH;
    let Ok(limit) = std::env::var(LIMIT_CHILD) else { return };
    WATCH.set((COPY_BYTES, 0));
    assert_eq!(with_limit(limit.parse().unwrap()).err(), Some(EINVAL));
    assert_eq!(WATCH.get().1, 0, "copy buffer allocated before admission");
}

#[test]
fn a_limit_has_room_for_the_owners_buffers_and_one_connection_or_is_refused() {
    let owner = with_limit(1 << 30).unwrap();
    let slots = owner.egress.as_ref().unwrap().slot_bytes();
    let whole = [&owner.completed, &owner.icmp_packet, &owner.icmp_wire].map(Vec::capacity).iter().sum::<usize>();
    let max_ip_packet = io_geometry(owner.port_io(0).unwrap(), owner.local, false).unwrap().2;
    let stores = owner.fixed_stores(4, &owner.backend_buffers(false).unwrap()).unwrap();
    // The port has no chunks of its own, so 64 of 16 KiB from the heap are kept.
    let copies = owner.copy.len() + file_transfer::STAGING_BYTES;
    // Host keeps two datagrams in addition to the owner's, one to assemble and one to hand over.
    let queue = owner.host().icmp_memory();
    assert_eq!(stores, slots + whole + 2 * 2034 + reassembly(max_ip_packet).buffered_bytes + queue + 64 * 16_384 + copies);

    let tcp = &owner.defaults;
    let connection = tcp.connection_charge(0, 0).unwrap() + tcp.connection_reserve(0) + EndpointConfig::network_reserve();
    let output = tcp.output_reservations_charge(4, 0, None).unwrap();
    let charged = stores + output + owner.endpoint.fast_open_key_registry_usage().1;
    assert_eq!(owner.endpoint.buffer_bytes(), charged);
    let needed = charged + connection;
    for limit in [1, needed - 1] {
        let name = format!("{}::limit_child", module_path!().split_once("::").unwrap().1);
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture", "--test-threads=1", "-q"]).env(LIMIT_CHILD, limit.to_string()).output().unwrap();
        let text = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "{text}");
        assert_eq!(text, format!("ntcp: tcp.mem: the limit is {limit} octets, but ntcp's own buffers and one connection need {needed}\n"));
    }
    let mut least = with_limit(needed).unwrap();
    let s = new(&mut least, SOCK_NONBLOCK);
    assert_eq!(least.execute(s, Op::Connect("192.0.2.9:80".parse().unwrap())).unwrap_err(), EINPROGRESS);
    assert!(least.endpoint.buffer_bytes() + least.endpoint.reserve_bytes() <= needed);
}

/// The port can deliver a whole batch of requests while no reply can leave.
#[test]
fn echo_replies_use_only_the_room_left_and_return_it_on_send_or_drop() {
    use crate::test_support::held::WATCH;
    let (src, dst) = (Ipv4Addr::new(10, 73, 0, 3), Ipv4Addr::new(10, 73, 0, 2));
    let make = |limit| {
        let mut config = SocketConfig::new("external", dst, limit);
        (config.io.prefix, config.io.egress_capacity) = (Some(24), 1);
        let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 9000);
        let backend = crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) };
        (Owner::external_backend(&config, backend).unwrap(), wire)
    };
    let (probe, _) = make(1 << 30);
    let (each, once) = probe.host().icmp_growth();
    let idle = probe.endpoint.buffer_bytes();
    let limit = idle + once + 2 * each;
    drop(probe);
    let (mut owner, wire) = make(limit);
    let queue = owner.host().icmp_memory();
    let ip = ntcp::IpMetadata { source: src.into(), destination: dst.into() };
    let mut msg = vec![0; 9000 - 20];
    ntcp_icmp::encode_echo(ip, ntcp_icmp::EchoKind::Request, 17, 1, &mut msg, 9000 - 28).unwrap();
    let packet = crate::test_support::ipv4_packet(src, dst, 1, 0, true, 64, &msg);
    for fail in [false, true] {
        for _ in 0..BUDGET {
            wire.lock().unwrap().push_rx(eth_frame([2; 6], [4; 6], 0x0800, &packet));
        }
        WATCH.set((msg.len(), 0));
        owner.with_copy(|owner, buf| owner.receive_batch(buf)).unwrap();
        assert_eq!(WATCH.get().1, 2, "refused replies must not allocate");
        let held = owner.host().icmp_memory() - queue;
        assert!(idle + held <= limit, "{idle} + {held} > {limit}");
        assert_eq!(held, 2 * msg.len());
        assert_eq!(owner.endpoint.buffer_bytes(), idle + held);
        wire.lock().unwrap().block = true;
        owner.drain_icmp_output().unwrap();
        // Recounting packets kept for timestamps must leave the ICMP charge alone.
        owner.kept_packets.settle(&mut owner.endpoint, ntcp::Taken::default());
        assert_eq!(owner.endpoint.buffer_bytes(), idle + held);
        { let mut w = wire.lock().unwrap(); w.block = false; w.fail_io = fail; }
        owner.drain_icmp_output().unwrap();
        assert_eq!(wire.lock().unwrap().sent.drain(..).count(), if fail { 0 } else { 2 });
        assert_eq!((owner.host().icmp_memory(), owner.endpoint.buffer_bytes()), (queue, idle));
    }
}

#[test]
fn stateless_srh_slots_charge_only_the_extra_transmit_space() {
    let make = |srh, limit| {
        let mut config = SocketConfig::new("external", "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap(), limit);
        (config.io.prefix, config.io.egress_capacity) = (Some(64), 4);
        if srh {
            config.segment_routes.push(crate::SegmentRoute {
                destination: "2001:db8::2/128".parse().unwrap(),
                segments: vec!["2001:db8:5::1".parse().unwrap(); 80],
            });
        }
        let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
        wire.lock().unwrap().zero_copy = Some(ntcp_io::ZeroCopyCapabilities { max_payload_segments: 4, max_packet_len: 1294 });
        Owner::external_backend(&config, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) })
    };
    let plain = make(false, 1 << 30).unwrap();
    assert_eq!(plain.egress.as_ref().unwrap().slot_bytes(), 4 * (1294 + 1500));
    let charged = plain.endpoint.buffer_bytes() + 4 * (1514 - 1294);
    let tcp = &plain.defaults;
    let needed = charged + tcp.connection_charge(0, 0).unwrap() + tcp.connection_reserve(0) + EndpointConfig::network_reserve();
    assert_eq!(make(true, needed - 1).err(), Some(EINVAL));
    let routed = make(true, needed).unwrap();
    assert_eq!(routed.endpoint.buffer_bytes(), charged);
    assert_eq!(routed.egress.as_ref().unwrap().slot_bytes(), 4 * (1514 + 1500));
    assert_eq!((plain.output_packet_len(), routed.output_packet_len()), (1280, 1280));
}

/// The link MTU can change during startup. The allocation and its charge must use the same value.
#[test]
fn startup_allocates_only_the_sizes_it_charged() {
    struct ChangingMtu(std::cell::Cell<u32>);
    impl PacketIo for ChangingMtu {
        fn layer(&self) -> ntcp_io::PacketLayer { ntcp_io::PacketLayer::Ethernet }
        fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
            Ok(Some(self.0.replace(self.0.get() + 100)))
        }
        fn max_packet_len(&self) -> Option<usize> { Some(2048) }
        fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { unreachable!() }
        fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { unreachable!() }
    }
    let reference = with_limit(1 << 30).unwrap();
    let mut config = SocketConfig::new("external", reference.local, 1 << 30);
    (config.io.prefix, config.io.egress_capacity) = (Some(24), 4);
    let io = Box::new(ChangingMtu(std::cell::Cell::new(1500)));
    let owner = Owner::external_backend(&config, crate::EthernetPacketIo { io, local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap();
    assert_eq!(owner.endpoint.buffer_bytes() - owner.icmp_packet.capacity(),
        reference.endpoint.buffer_bytes() - reference.icmp_packet.capacity());
}

/// The rule in the text for a file without `tcp.mem` leaves 9 MiB for what the owner takes, whatever the port.
#[test]
fn the_rule_for_a_limit_has_room_for_the_owners_buffers_on_any_port() {
    let copies = COPY_BYTES + file_transfer::STAGING_BYTES;
    let mut largest = 0;
    for (local, prefix) in [(IpAddr::from([192, 0, 2, 1]), 24), ("2001:db8::1".parse().unwrap(), 64)] {
        for (mtu, frame) in [(1280, 1294), (1500, 1514), (1500, 65_549), (65_535, 65_549)] {
            let mut config = SocketConfig::new("external", local, 1 << 30);
            config.io.prefix = Some(prefix);
            let (io, wire) = MockIo::new(ntcp_io::PacketLayer::Ethernet, mtu);
            wire.lock().unwrap().max_packet_len = Some(frame);
            let owner = Owner::external_backend(&config, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap();
            let stores = owner.fixed_stores(config.io.egress_capacity, &owner.backend_buffers(false).unwrap()).unwrap();
            assert!(owner.endpoint.buffer_bytes() > stores);
            if frame == 1294 {
                // On IPv4 only the owner's buffer shrinks. Host can assemble either family.
                assert_eq!(owner.completed.capacity(), if local.is_ipv4() { 1280 } else { 1500 });
                let slots = owner.egress.as_ref().unwrap().slot_bytes();
                let icmp = owner.host().icmp_memory() + owner.icmp_packet.capacity() + owner.icmp_wire.capacity();
                assert_eq!(stores, slots + owner.completed.capacity() + 2 * 1500 + icmp
                    + reassembly(1280).buffered_bytes + 64 * 16_384 + copies);
            }
            if frame == 1514 { assert!((90_000..150_000).contains(&(stores - 64 * 16_384 - copies)), "{stores}"); }
            largest = largest.max(stores);
        }
    }
    let reason = SocketConfig::parse("io.interface=ntcp0\nio.address=10.73.0.2\n").unwrap_err().to_string();
    assert!(reason.contains("LOW = 9437184 + "), "{reason}");
    let packets = largest - 64 * 16_384 - copies;
    let host = 2 * 65_535;
    assert!((4_750_000 + host..4_850_000 + host).contains(&packets), "{packets}");
    // Even at the largest frame size, counting the empty queue and DPDK's 64 chunks of 64 KiB.
    let dpdk = packets + copies + 64 * 65_536;
    assert!(dpdk < 9_437_184, "{dpdk}");
}
