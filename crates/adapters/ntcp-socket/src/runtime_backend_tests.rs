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

fn frame_port(bytes: &[u8]) -> Option<[u8; 2]> {
    let f = ntcp_ethernet::parse_ethernet(bytes).ok()?;
    crate::ip::parse(f.payload).ok()?.payload.get(..2)?.try_into().ok()
}
fn ts_caps(capacity: usize) -> TimestampCapabilities {
    TimestampCapabilities { tx_software: true, tx_hardware: true, tx_completion_capacity: capacity, ..Default::default() }
}
fn attach(owner: &mut Owner, capacity: usize) -> Wire {
    let state = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet),
        tx_ts_caps: ts_caps(capacity),
        enforce_ts_capacity: true,
        zc_flatten_to_sent: true,
        ..Default::default()
    }));
    owner.ports[0].ethernet = Some(EthernetBackend {
        io: Box::new(MockIo(state.clone())), local: [2; 6], next_hop: Some([4; 6]),
        next_cookie: 1, pending: Vec::new(), cancelled: Vec::new(),
    });
    state
}
fn flags(owner: &mut Owner, id: u64, bits: u32) {
    owner.execute(id, Op::Set(SOL_SOCKET, ts::OLD, (bits | ts::SOFTWARE | ts::RAW_HARDWARE | ts::OPT_TSONLY | ts::OPT_TX_SWHW) as i32)).unwrap();
}
fn stage_count(o: &Owner, id: u64, stage: u32) -> usize {
    o.sockets[&id].completions.iter().filter(|c| matches!(c, Completion::Timestamp { error, .. } if u32::from_ne_bytes(error[8..12].try_into().unwrap()) == stage)).count()
}
fn submit_one(o: &mut Owner, st: &Wire) {
    let n = st.lock().unwrap().sent.len();
    o.service_egress().unwrap();
    assert_eq!(st.lock().unwrap().sent.len(), n + 1);
}
fn take_offered(st: &Wire) -> Option<Vec<u8>> {
    let mut s = st.lock().unwrap();
    let last = s.offered.pop();
    s.offered.clear();
    last
}
fn deliver(o: &mut Owner, peer: &mut Owner, st: &Wire) {
    while let Some(f) = st.lock().unwrap().sent.pop_front() {
        let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, false).unwrap();
        peer.input(peer.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
    peer.advance_clock(250_000);
    peer.endpoint.on_timeout(peer.now(), BUDGET).unwrap();
    pump(peer, o);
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
    PacketTimestamp {
        value, source: TimestampSource::Software, point: TimestampPoint::UserReceive,
        clock: ntcp_io::ClockDescriptor { domain: ClockDomain::Realtime, unit: TimestampUnit::Nanoseconds },
    }
}
fn connection(o: &Owner, id: u64) -> ConnectionId {
    let Handle::Connection(cid) = o.sockets[&id].handle else { panic!() };
    cid
}
fn advance(o: &mut Owner, delta: u64) { o.test_now = Some(o.now() + delta); }
fn req(id: u64, op: Op) -> (Request, mpsc::Receiver<Result<Reply>>) {
    let (reply, rx) = mpsc::sync_channel(1);
    (Request { id, op, reply, deadline: None, send: None, closing: None }, rx)
}
fn datagram(frame: &[u8]) -> &[u8] {
    &frame[14..14 + usize::from(u16::from_be_bytes([frame[16], frame[17]]))]
}
fn mtu(o: &mut Owner, s: u64) -> i32 { o.execute(s, Op::Get(IPPROTO_IP, IP_MTU)).unwrap().value }
fn ingress(o: &mut Owner, st: &Wire, ip: &[u8]) {
    let mut f = eth_frame([4; 6], [2; 6], ntcp_ethernet::ETHERTYPE_IPV4, ip);
    f.resize(f.len().max(60), 0);
    st.lock().unwrap().push_rx(f);
    o.receive_batch(&mut vec![0; 65549]).unwrap();
}
fn ptb(packet: &[u8], mtu: u16) -> Vec<u8> {
    icmp4_error(Ipv4Addr::new(10, 73, 0, 1), Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]), 3, 4, mtu, &packet[..28])
}
fn fix_ptb_checksum(ip: &mut [u8]) {
    ip[22..24].fill(0);
    let csum = ntcp_ip_common::checksum(&ip[20..]);
    ip[22..24].copy_from_slice(&csum.to_be_bytes());
}
fn pmtud_owner(last: u8, mtu: u32, cap: Option<usize>, pacing: Option<ntcp::PacingConfig>) -> (Owner, Wire) {
    let state = Arc::new(Mutex::new(MockIoState {
        layer: Some(ntcp_io::PacketLayer::Ethernet), mtu: Some(mtu), max_packet_len: cap,
        tx_ts_caps: ts_caps(0), enforce_ts_capacity: true, zc_flatten_to_sent: true, ..Default::default()
    }));
    let io = MockIo(state.clone());
    let local = Ipv4Addr::new(10, 73, 0, last);
    let mut cfg = SocketConfig::new("test", local).tcp;
    (cfg.connection.pacing, cfg.connection.mss, cfg.connection.send_ip_payload_limit) = (pacing, 8960, 8980);
    let cfg = backend_config(cfg, &io).unwrap();
    let mut o = Owner::with_config(local, (local, 24), [last; 32], None, cfg).unwrap();
    o.test_now = Some(1000);
    o.ports[0].ethernet = Some(EthernetBackend { io: Box::new(io), local: [2; 6], next_hop: Some([4; 6]), next_cookie: 1, pending: Vec::new(), cancelled: Vec::new() });
    (o, state)
}
fn pmtud_paced_pair(cap: Option<usize>, pacing: Option<ntcp::PacingConfig>) -> (Owner, Owner, u64, u64, Wire) {
    let ((mut a, st), (mut b, _)) = (pmtud_owner(2, 9000, cap, pacing), pmtud_owner(3, 9000, None, None));
    let l = new(&mut b, SOCK_NONBLOCK);
    assert_eq!(b.execute(l, Op::Get(IPPROTO_IP, IP_MTU)).unwrap_err(), ENOTCONN);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(16)).unwrap();
    assert_eq!(b.execute(l, Op::Get(IPPROTO_IP, IP_MTU)).unwrap_err(), ENOTCONN);
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    (a, b, c, srv, st)
}
fn pmtud_pair(cap: Option<usize>) -> (Owner, Owner, u64, u64, Wire) { pmtud_paced_pair(cap, None) }
fn egress_with_refresh(o: &mut Owner, cap: usize) -> (Receiver<()>, SyncSender<io::Result<Option<u32>>>) {
    o.enable_egress(cap, None).unwrap();
    let (r, rq, rs) = super::super::output::MtuRefresh::fixture();
    o.ports[0].mtu_refresh = Some(r);
    (rq, rs)
}
fn refresh(o: &mut Owner, rs: &SyncSender<io::Result<Option<u32>>>, mtu: u32) {
    rs.send(Ok(Some(mtu))).unwrap();
    o.poll_mtu_refresh();
}
fn drain_scheduled(o: &mut Owner, cid: ConnectionId) {
    for _ in 0..64 {
        o.service_egress().unwrap();
        if !o.endpoint.is_output_reserved(cid) { return; }
        o.test_now = Some(o.endpoint.next_deadline().expect("repair pacing deadline"));
    }
    panic!("reservation did not drain");
}
fn scheduled_pair_gso(cap: usize, gso: Option<ntcp::GsoLimits>) -> (Owner, Owner, [u64; 2], [u64; 2], Wire) {
    let (mut a, mut b, first, srv, st) = pmtud_pair(None);
    let l = *b.sockets.iter().find(|(_, s)| matches!(s.handle, Handle::Listener(_))).unwrap().0;
    let (second, acc) = add_conn(&mut a, &mut b, Some(l), 16379);
    for id in [first, second] { nodelay(&mut a, id); }
    a.enable_egress(cap, gso).unwrap();
    (a, b, [first, second], [srv, acc], st)
}
fn scheduled_pair(cap: usize) -> (Owner, Owner, [u64; 2], [u64; 2], Wire) { scheduled_pair_gso(cap, None) }
fn deliver_scheduled(a: &mut Owner, b: &mut Owner, st: &Wire) {
    while let Some(f) = st.lock().unwrap().sent.pop_front() {
        b.input_ip(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, ntcp::RxPacketTimestamps::default());
    }
    for _ in 0..BUDGET {
        let Some(bytes) = poll_packet(b) else { break; };
        ingress(a, st, &bytes);
    }
    a.events();
    b.events();
}
fn input_unbound_ack(a: &mut Owner) {
    let ip = ntcp::IpMetadata { source: "10.73.0.3".parse().unwrap(), destination: "10.73.0.2".parse().unwrap() };
    let mut tcp = [0; 64];
    let len = ntcp::wire::encode(ip, ntcp::wire::Header {
        source_port: 6550, destination_port: 6551, sequence: 1, acknowledgment: 1, flags: ntcp::wire::ACK, window: 100, urgent_pointer: 0,
    }, &[], &[], &mut tcp).unwrap();
    a.input(a.now(), ip, 0, &tcp[..len]).unwrap();
}
fn sent_segments(st: &Wire) -> Vec<(u8, usize)> {
    st.lock().unwrap().sent.iter().map(|f| {
        let ip = ntcp_ip::parse(datagram(f), false).unwrap();
        let tcp = ntcp::wire::parse(ip.ip, ip.payload).unwrap();
        (tcp.header.flags, tcp.payload.len())
    }).collect()
}
fn linger_bytes(v: [i32; 2]) -> Vec<u8> { v.iter().flat_map(|x| x.to_ne_bytes()).collect() }
fn wr(o: &mut Owner, id: u64, b: impl Into<Vec<u8>>) -> i32 { o.execute(id, Op::Write(b.into())).unwrap().value }
fn rd(o: &mut Owner, id: u64, n: usize) -> Vec<u8> { o.execute(id, Op::Read(n)).unwrap().bytes }
fn tinfo(o: &Owner, cid: ConnectionId) -> ntcp::TransportInfo { o.endpoint.transport_info(cid).unwrap() }
fn nodelay(o: &mut Owner, id: u64) { o.execute(id, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap(); }
fn host(o: &Owner) -> &ntcp_host::Host { o.host.as_ref().unwrap() }
fn host_mut(o: &mut Owner) -> &mut ntcp_host::Host { o.host.as_mut().unwrap() }
fn rx_batch(o: &mut Owner) { o.receive_batch(&mut vec![0; 65549]).unwrap(); }
fn add_conn(a: &mut Owner, b: &mut Owner, listen: Option<u64>, port: u16) -> (u64, u64) {
    let l = listen.unwrap_or_else(|| {
        let s = new(b, SOCK_NONBLOCK);
        b.execute(s, Op::Bind(SocketAddr::new(b.local, port))).unwrap();
        b.execute(s, Op::Listen(4)).unwrap();
        s
    });
    let c = new(a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect(SocketAddr::new(b.local, port))).unwrap_err(), EINPROGRESS);
    pump(a, b);
    (c, b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64)
}
fn held_segmentation(a: &Owner, cid: ConnectionId) -> Option<ntcp::TransmitSegmentation> {
    a.endpoint.transmit_segmentation(a.egress.as_ref().unwrap().attempt(cid))
}

#[test]
fn receive_errors_tx_timestamp_capacity_eviction_fallback_and_output_error() {
    // Unsupported/InvalidData receive errors are packet-local & budgeted; BrokenPipe propagates.
    let (mut a, mut b, client, server, _) = pair();
    let st = attach(&mut b, 2);
    a.execute(client, Op::Write(b"healthy".to_vec())).unwrap();
    let frame = eth_frame([2; 6], [4; 6], ntcp_ethernet::ETHERTYPE_IPV4, &poll_packet(&mut a).unwrap());
    {
        let mut s = st.lock().unwrap();
        for _ in 0..BUDGET { s.push_rx_err(io::ErrorKind::Unsupported.into()); }
        s.push_rx_err(io::ErrorKind::InvalidData.into());
        s.push_rx(frame);
    }
    b.receive_batch(&mut [0; 65535]).unwrap();
    assert_eq!((st.lock().unwrap().receives, b.execute(server, Op::Read(99)).unwrap_err()), (BUDGET, EAGAIN));
    b.receive_batch(&mut [0; 65535]).unwrap();
    assert_eq!(b.execute(server, Op::Read(99)).unwrap().bytes, b"healthy");
    st.lock().unwrap().push_rx_err(io::ErrorKind::BrokenPipe.into());
    assert_eq!(b.receive_batch(&mut [0; 65535]).unwrap_err().kind(), io::ErrorKind::BrokenPipe);

    // Missing HW evicts oldest sources without disturbing TCP, ACK, or queued events.
    let (mut a, mut b, first, first_peer, listen) = pair();
    let ((second, second_peer), (plain, plain_peer)) = (add_conn(&mut a, &mut b, Some(listen), 16379), add_conn(&mut a, &mut b, Some(listen), 16379));
    let st = attach(&mut a, 2);
    a.enable_egress(4, None).unwrap();
    for id in [first, second] { flags(&mut a, id, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK); nodelay(&mut a, id); }
    a.execute(first, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(first, Op::WriteFlags(b"first".to_vec(), MSG_ZEROCOPY)).unwrap();
    submit_one(&mut a, &st);
    st.lock().unwrap().tx_ts_completions.push_back(completion(1, TimestampSource::Software));
    deliver(&mut a, &mut b, &st);
    assert_eq!(stage_count(&a, first, 2), 1);
    a.poll_backend_timestamps().unwrap();
    let saved = a.sockets[&first].completions.clone();
    assert!(stage_count(&a, first, 0) == 1 && matches!(saved.front(), Some(Completion::ZeroCopy(..))));
    wr(&mut a, second, b"second");
    st.lock().unwrap().block = true;
    a.service_egress().unwrap();
    let pkt = take_offered(&st);
    assert!(pkt.is_some());
    for _ in 0..3 {
        advance(&mut a, 1000); a.service_egress().unwrap();
        assert!(take_offered(&st) == pkt && st.lock().unwrap().sent.is_empty() && st.lock().unwrap().tx_ts_cancelled == [1] && a.ports[0].ethernet.as_ref().unwrap().pending.is_empty());
    }
    st.lock().unwrap().block = false;
    advance(&mut a, 1000); submit_one(&mut a, &st);
    assert!(st.lock().unwrap().sent.front() == pkt.as_ref() && st.lock().unwrap().tx_ts_cancelled == [1] && a.sockets[&first].completions == saved && a.sockets[&first].timestamps.reserved() == 0);
    deliver(&mut a, &mut b, &st);
    assert_eq!(stage_count(&a, second, 2), 1);
    st.lock().unwrap().tx_ts_completions.push_back(completion(2, TimestampSource::Software));
    wr(&mut a, first, b"third");
    submit_one(&mut a, &st);
    assert!(st.lock().unwrap().tx_ts_cancelled == [1, 2] && st.lock().unwrap().tx_ts_completions.is_empty() && a.sockets[&second].timestamps.reserved() == 0);
    deliver(&mut a, &mut b, &st);
    let old_ev = a.sockets[&first].completions.clone();
    st.lock().unwrap().tx_ts_completions.push_back(completion(1, TimestampSource::Hardware));
    a.poll_backend_timestamps().unwrap();
    assert_eq!(a.sockets[&first].completions, old_ev);
    wr(&mut a, plain, b"plain");
    submit_one(&mut a, &st); deliver(&mut a, &mut b, &st);
    assert!(rd(&mut b, first_peer, 99) == b"firstthird" && rd(&mut b, second_peer, 99) == b"second" && rd(&mut b, plain_peer, 99) == b"plain");
    assert_eq!(a.ports[0].ethernet.as_ref().unwrap().pending.len(), 1);

    // Real backpressure retries unchanged without duplicating reservation/cookies.
    let (mut a, mut b, client, server, _) = pair();
    let st = attach(&mut a, 2);
    a.enable_egress(4, None).unwrap();
    flags(&mut a, client, ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK);
    wr(&mut a, client, b"once");
    let cid = connection(&a, client);
    st.lock().unwrap().block = true;
    a.service_egress().unwrap();
    let (bytes, att) = (take_offered(&st), a.egress.as_ref().unwrap().attempt(cid));
    assert!(bytes.is_some());
    for _ in 0..3 {
        advance(&mut a, 1000); a.service_egress().unwrap();
        assert!(take_offered(&st) == bytes && a.egress.as_ref().unwrap().attempt(cid) == att && a.sockets[&client].timestamps.reserved() == 3 && a.ports[0].ethernet.as_ref().unwrap().next_cookie == 1);
    }
    st.lock().unwrap().block = false;
    advance(&mut a, 1000); submit_one(&mut a, &st);
    assert!(st.lock().unwrap().sent.len() == 1 && st.lock().unwrap().sent.front() == bytes.as_ref() && st.lock().unwrap().tx_ts_requests.len() == 1);
    deliver(&mut a, &mut b, &st);
    assert_eq!(rd(&mut b, server, 99), b"once");

    // Impossible/unsupported metadata falls back; fatal I/O does not.
    for (cap, exhausted, err) in [(0, false, None), (1, false, None), (2, true, None), (2, false, Some(io::ErrorKind::Unsupported)), (2, false, Some(io::ErrorKind::BrokenPipe))] {
        let (mut a, mut b, client, server, _) = pair();
        let st = attach(&mut a, cap);
        a.enable_egress(4, None).unwrap();
        flags(&mut a, client, ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK | ts::TX_SCHED);
        wr(&mut a, client, b"data");
        if exhausted { a.ports[0].ethernet.as_mut().unwrap().next_cookie = u64::MAX; }
        st.lock().unwrap().ts_tx_error = err;
        if err == Some(io::ErrorKind::BrokenPipe) {
            assert!(a.service_egress() == Err(EIO) && st.lock().unwrap().sent.is_empty() && a.sockets[&client].timestamps.reserved() == 3);
            continue;
        }
        st.lock().unwrap().block = true;
        a.service_egress().unwrap();
        assert!(take_offered(&st).is_some() && st.lock().unwrap().sent.is_empty() && a.sockets[&client].timestamps.reserved() == 1);
        st.lock().unwrap().block = false;
        advance(&mut a, 1000); submit_one(&mut a, &st);
        assert!(st.lock().unwrap().tx_ts_requests.is_empty() && st.lock().unwrap().sent.len() == 1);
        deliver(&mut a, &mut b, &st);
        assert_eq!((rd(&mut b, server, 99), stage_count(&a, client, 0), stage_count(&a, client, 1), stage_count(&a, client, 2), a.sockets[&client].timestamps.reserved()),
            (b"data".to_vec(), 0, 1, 1, 0));
    }

    // Full phase capacity across connections never blocks transport.
    let (mut a, mut b, first, first_peer, listen) = pair();
    let ((second, second_peer), (plain, plain_peer)) = (add_conn(&mut a, &mut b, Some(listen), 16379), add_conn(&mut a, &mut b, Some(listen), 16379));
    let st = attach(&mut a, timestamps::PHASES);
    a.enable_egress(4, None).unwrap();
    for id in [first, second] { flags(&mut a, id, ts::TX_HARDWARE); }
    for i in 0..timestamps::PHASES + 1 {
        let (id, peer) = if i % 2 == 0 { (first, first_peer) } else { (second, second_peer) };
        wr(&mut a, id, vec![i as u8]);
        submit_one(&mut a, &st); deliver(&mut a, &mut b, &st);
        assert!(rd(&mut b, peer, 99) == [i as u8] && tinfo(&a, connection(&a, id)).unacked == 0 && a.ports[0].ethernet.as_ref().unwrap().pending.len() <= timestamps::PHASES);
    }
    assert!(st.lock().unwrap().tx_ts_cancelled == [1] && a.ports[0].ethernet.as_ref().unwrap().pending.len() == timestamps::PHASES);
    wr(&mut a, plain, b"plain");
    submit_one(&mut a, &st); deliver(&mut a, &mut b, &st);
    assert_eq!((rd(&mut b, plain_peer, 99), a.sockets[&first].timestamps.reserved() + a.sockets[&second].timestamps.reserved()), (b"plain".to_vec(), timestamps::PHASES));

    // Poll & capability failures leave unrelated phases intact; output error finalizes parked send once.
    let (mut a, mut b, client, server, _) = pair();
    let st = attach(&mut a, 2);
    a.enable_egress(4, None).unwrap();
    flags(&mut a, client, ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK | ts::TX_SCHED);
    wr(&mut a, client, b"first");
    submit_one(&mut a, &st);
    st.lock().unwrap().poll_error = Some(io::ErrorKind::Unsupported);
    a.poll_backend_timestamps().unwrap();
    assert!(st.lock().unwrap().tx_ts_cancelled == [1] && a.sockets[&client].timestamps.reserved() == 1 && stage_count(&a, client, 1) == 1);
    deliver(&mut a, &mut b, &st);
    assert_eq!(stage_count(&a, client, 2), 1);
    let saved = a.sockets[&client].completions.clone();
    { let mut s = st.lock().unwrap(); s.tx_ts_caps.tx_software = false; s.tx_ts_caps.tx_hardware = false; }
    wr(&mut a, client, b"second");
    submit_one(&mut a, &st);
    assert_eq!(st.lock().unwrap().ts_calls, 1);
    deliver(&mut a, &mut b, &st);
    assert!(rd(&mut b, server, 99) == b"firstsecond" && a.sockets[&client].completions.iter().zip(saved).all(|(x, y)| *x == y));
    st.lock().unwrap().poll_error = Some(io::ErrorKind::BrokenPipe);
    assert_eq!(a.poll_backend_timestamps().unwrap_err().kind(), io::ErrorKind::BrokenPipe);

    let (mut a, _, client, _, _) = pair();
    let st = attach(&mut a, 2);
    a.enable_egress(4, None).unwrap();
    flags(&mut a, client, ts::TX_SOFTWARE | ts::TX_SCHED | ts::TX_ACK);
    a.execute(client, Op::Set(SOL_SOCKET, SO_SNDBUF, 1000)).unwrap();
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    a.execute(client, Op::Flags(F_SETFL, 0)).unwrap();
    let bytes = vec![7u8; 150000];
    let (mut r, res) = req(client, Op::Wait(Box::new(Op::Send(vec![(bytes.as_ptr() as usize, bytes.len())], MSG_ZEROCOPY)), None));
    assert!(!a.service(&mut r) && r.send.as_ref().unwrap().accepted == 4380);
    a.pending.push_back(r);
    st.lock().unwrap().output_error = Some(io::ErrorKind::BrokenPipe);
    let (_tx, rx) = mpsc::sync_channel(1);
    a.run(rx, -1, &std::sync::atomic::AtomicBool::new(false));
    assert_eq!((st.lock().unwrap().output_calls, res.recv().unwrap().unwrap().value), (1, 4380));
    assert!(matches!(res.try_recv(), Err(mpsc::TryRecvError::Disconnected)) && a.pending.is_empty());
    assert_eq!((a.sockets[&client].zc_reserved, a.sockets[&client].zc_next, stage_count(&a, client, 1)), (0, 1, 0));
    assert_eq!(a.sockets[&client].completions.iter().filter_map(Completion::range).collect::<Vec<_>>(), [(0, 0)]);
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
    let io = MockIo(st.clone());
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2));
    (cfg.tcp.connection.mss, cfg.tcp.connection.send_ip_payload_limit) = (8960, 8980);
    assert!(cfg.validate().is_ok());
    let tcp = backend_config(cfg.tcp.clone(), &io).unwrap();
    assert_eq!((tcp.connection.pmtud.unwrap().first_hop_mtu, tcp.connection.send_ip_payload_limit, tcp.connection.mss), (9000, 3480, 8960));
    { let mut s = st.lock().unwrap(); s.layer = Some(ntcp_io::PacketLayer::Ip); s.max_packet_len = Some(3500); }
    assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap().connection.send_ip_payload_limit, 3480);
    { let mut s = st.lock().unwrap(); s.layer = None; s.max_packet_len = Some(3514); }
    (cfg.tcp.connection.send_ip_payload_limit, cfg.tcp.connection.mss) = (1000, 500);
    let tcp = backend_config(cfg.tcp.clone(), &io).unwrap();
    assert_eq!((tcp.connection.send_ip_payload_limit, tcp.connection.mss), (1000, 500));
    let o = Owner::with_config(cfg.io.address, (cfg.io.address, 24), [2; 32], None, tcp).unwrap();
    assert_eq!(o.output_packet_len(), 580);
    st.lock().unwrap().mtu = None;
    assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap_err(), EOPNOTSUPP);
    st.lock().unwrap().mtu_error = Some(ENODEV);
    assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap_err(), ENODEV);
    { let mut s = st.lock().unwrap(); s.mtu_error = None; s.mtu = Some(67); }
    assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap_err(), EINVAL);
    st.lock().unwrap().mtu = Some(9000);
    for cap in [0, 14, 81] {
        st.lock().unwrap().max_packet_len = Some(cap);
        assert_eq!(backend_config(cfg.tcp.clone(), &io).unwrap_err(), EINVAL);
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
        let (mut a, mut b, client, server, st) = pmtud_pair(cap);
        a.enable_egress(1, None).unwrap();
        assert_eq!((mtu(&mut b, server), mtu(&mut a, client)), (9000, 9000));
        a.execute(client, Op::Write(vec![7; 16000])).unwrap();
        a.service_egress().unwrap();
        let sent = st.lock().unwrap().sent.pop_front().unwrap();
        let pkt = datagram(&sent).to_vec();
        assert!(pkt.len() > 1500 && pkt.len() <= cap.map_or(9000, |n| n - 14) && sent.len() == pkt.len() + 14 && cap.is_none_or(|c| sent.len() <= c));
        let valid = ptb(&pkt, 1400);
        let seq = u32::from_be_bytes(pkt[24..28].try_into().unwrap());
        for kind in 0..5 {
            let mut bad = valid.clone();
            match kind {
                0 => bad[22] ^= 1,
                1 => { bad[48..50].copy_from_slice(&1u16.to_be_bytes()); fix_ptb_checksum(&mut bad); }
                2 => { bad[52..56].copy_from_slice(&seq.wrapping_sub(1).to_be_bytes()); fix_ptb_checksum(&mut bad); }
                3 => { bad[19] = 99; bad[10..12].fill(0); let c = ntcp_ip_common::checksum(&bad[..20]); bad[10..12].copy_from_slice(&c.to_be_bytes()); }
                _ => { bad[21] = 1; fix_ptb_checksum(&mut bad); }
            }
            ingress(&mut a, &st, &bad);
            assert_eq!(mtu(&mut a, client), 9000);
        }
        ingress(&mut a, &st, &valid);
        assert_eq!(mtu(&mut a, client), 1400);
        ingress(&mut a, &st, &ptb(&pkt, 2000));
        assert_eq!(mtu(&mut a, client), 1400);
        st.lock().unwrap().sent.clear();
        a.service_egress().unwrap();
        let rep = st.lock().unwrap().sent.clone();
        assert!(!rep.is_empty() && rep.iter().all(|f| datagram(f).len() <= 1400) && st.lock().unwrap().mtu_queries == 1);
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
        let (mut a, _, client, _, st) = pmtud_pair(None);
        a.enable_egress(1, None).unwrap();
        a.execute(client, Op::Write(vec![7; 16000])).unwrap();
        a.service_egress().unwrap();
        let pkt = datagram(&st.lock().unwrap().sent.pop_front().unwrap()).to_vec();
        ingress(&mut a, &st, &ptb(&pkt, cand));
        assert_eq!(mtu(&mut a, client), if cand == 0 { 8896 } else { 68 });
    }
    let (mut a, _, client, _, _) = pair();
    assert_eq!(a.execute(client, Op::Get(IPPROTO_IP, IP_MTU)).unwrap().value, 1500);
}

#[test]
fn reserved_mtu_drop_refresh_failure_late_accept_and_prefix_expiry() {
    // Drop, split, backpressure, late accept, and prefix expiry keep first deadline.
    for expire in [false, true] {
        let (mut a, mut b, client, server, st) = pmtud_pair(None);
        a.execute(client, Op::Write(vec![7; 8000])).unwrap();
        let (reqs, res) = egress_with_refresh(&mut a, 1);
        let cid = connection(&a, client);
        st.lock().unwrap().interrupted = true;
        advance(&mut a, 100); a.service_egress().unwrap();
        let dl = a.now() + 1_000_000;
        let orig = take_offered(&st).unwrap();
        let sel_ip = ntcp_ip::parse(datagram(&orig), false).unwrap();
        let sel = ntcp::wire::parse(sel_ip.ip, sel_ip.payload).unwrap();
        let (sel_len, start, tok) = (sel.payload.len(), sel.header.sequence, a.egress.as_ref().unwrap().attempt(cid));
        assert!(datagram(&orig).len() > 1500);
        for i in 0..3 {
            { let mut s = st.lock().unwrap(); s.interrupted = i % 2 == 0; s.block = i % 2 != 0; }
            advance(&mut a, 1000); a.service_egress().unwrap();
            assert!(a.egress.as_ref().unwrap().attempt(cid) == tok && take_offered(&st).as_ref() == Some(&orig));
        }
        { let mut s = st.lock().unwrap(); s.block = false; s.interrupted = false; s.enforce_mtu = true; s.mtu = Some(1400); }
        advance(&mut a, 1000); a.service_egress().unwrap();
        reqs.try_recv().unwrap();
        assert_eq!(take_offered(&st).as_ref(), Some(&orig));
        advance(&mut a, 1000); a.service_egress().unwrap();
        assert_eq!(take_offered(&st), None);
        refresh(&mut a, &res, 1400);
        assert_eq!((a.endpoint.path_mtu_info(cid).unwrap().unwrap().first_hop_mtu, a.defaults.connection.send_ip_payload_limit), (1400, 8980));
        st.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1));
        advance(&mut a, 10_000); a.service_egress().unwrap();
        assert!(st.lock().unwrap().sent.len() == 1 && a.endpoint.is_output_reserved(cid));
        { let mut s = st.lock().unwrap(); s.block_after = None; s.mtu = Some(600); }
        advance(&mut a, 1000); a.service_egress().unwrap();
        reqs.try_recv().unwrap(); refresh(&mut a, &res, 600);
        a.expire_egress(dl - 1).unwrap();
        assert!(a.endpoint.is_output_reserved(cid));
        if expire {
            a.test_now = Some(dl); a.expire_egress(dl).unwrap();
            assert!(a.endpoint.state(cid) == Ok(ntcp::State::Closed) && st.lock().unwrap().sent.len() == 1);
            continue;
        }
        drain_scheduled(&mut a, cid);
        assert!(!a.egress.as_ref().unwrap().has_held());
        let (mut seq, mut cnt) = (start, 0);
        for (i, f) in st.lock().unwrap().sent.iter().enumerate() {
            let eth = ntcp_ethernet::parse_ethernet(f).unwrap();
            assert!(eth.payload.len() <= if i == 0 { 1400 } else { 600 });
            let ip = ntcp_ip::parse(eth.payload, false).unwrap();
            let tcp = ntcp::wire::parse(ip.ip, ip.payload).unwrap();
            assert!(tcp.header.sequence == seq && tcp.payload.iter().all(|b| *b == 7));
            seq = seq.wrapping_add(tcp.payload.len() as u32);
            cnt += tcp.payload.len();
            b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
        }
        assert!(cnt == sel_len && b.execute(server, Op::Read(8000)).unwrap().bytes == vec![7; sel_len]);
        assert!(a.endpoint.transport_info(cid).unwrap().send_used == 8000 && a.endpoint.on_timeout(a.now(), 0).is_ok() && reqs.try_recv().is_err());
    }

    // Refresh failure/no-change/tiny/stall expires only owner and keeps sibling healthy.
    for resp in [Some(Err(ENODEV)), Some(Ok(9000)), Some(Ok(67)), None] {
        let (mut a, mut b, client, _, st) = pmtud_pair(None);
        let (healthy, _) = add_conn(&mut a, &mut b, None, 16380);
        wr(&mut a, client, vec![5; 8000]);
        let (reqs, res) = egress_with_refresh(&mut a, 1);
        { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); }
        a.service_egress().unwrap();
        reqs.try_recv().unwrap();
        assert!(take_offered(&st).is_some());
        let dl = a.now() + 1_000_000;
        if let Some(r) = resp { res.send(r.map(Some).map_err(io::Error::from_raw_os_error)).unwrap(); }
        for _ in 0..4 {
            a.poll_mtu_refresh(); a.service_egress().unwrap();
            assert!(take_offered(&st).is_none() && a.output_wait() == std::time::Duration::from_millis(1) && reqs.try_recv().is_err());
            advance(&mut a, 100);
        }
        a.expire_egress(dl - 1).unwrap();
        assert!(a.endpoint.is_output_reserved(connection(&a, client)));
        a.test_now = Some(dl); a.expire_egress(dl).unwrap(); a.events();
        assert_eq!((a.endpoint.state(connection(&a, client)).unwrap(), a.endpoint.state(connection(&a, healthy)).unwrap(), a.sockets[&client].error),
            (ntcp::State::Closed, ntcp::State::Established, ECONNABORTED));
        assert!(st.lock().unwrap().sent.is_empty());
        wr(&mut a, healthy, vec![9; 100]);
        a.service_egress().unwrap();
        assert!(st.lock().unwrap().sent.len() == 1 && !a.egress.as_ref().unwrap().has_held());
        if resp.is_none() {
            nodelay(&mut a, healthy);
            wr(&mut a, healthy, vec![3; 8000]);
            a.service_egress().unwrap();
            assert!(reqs.try_recv().is_err());
            let (cid, dl2) = (connection(&a, healthy), a.now() + 1_000_000);
            a.expire_egress(dl2 - 1).unwrap();
            assert!(a.endpoint.is_output_reserved(cid));
            a.expire_egress(dl2).unwrap();
            assert_eq!(a.endpoint.state(cid), Ok(ntcp::State::Closed));
        }
    }

    // Late direct accept & prefix expiry preserve accepted bytes.
    let (mut a, mut b, client, server, st) = pmtud_pair(None);
    a.execute(client, Op::Write(vec![6; 8000])).unwrap();
    let (reqs, res) = egress_with_refresh(&mut a, 1);
    a.reservation_timeout_us = 2_000_000;
    st.lock().unwrap().block = true;
    a.service_egress().unwrap();
    let cid = connection(&a, client);
    let before = a.endpoint.transport_info(cid).unwrap();
    advance(&mut a, before.rto_us + 1); a.expire_egress(a.now()).unwrap();
    st.lock().unwrap().block = false;
    a.service_egress().unwrap();
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    assert!(st.lock().unwrap().sent.len() == 1 && !a.egress.as_ref().unwrap().has_held() && a.endpoint.transport_info(cid).unwrap().cwnd == before.cwnd && reqs.try_recv().is_err());
    deliver(&mut a, &mut b, &st);
    b.test_now = Some(b.now() + 250_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap(); pump(&mut b, &mut a);
    assert_eq!(b.execute(server, Op::Read(8000)).unwrap().bytes, vec![6; 8000]);
    a.execute(client, Op::Write(vec![7; 8000])).unwrap();
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); }
    a.service_egress().unwrap();
    let dl = a.now() + 2_000_000;
    reqs.try_recv().unwrap(); refresh(&mut a, &res, 1400);
    st.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1));
    a.service_egress().unwrap();
    assert!(a.endpoint.is_output_reserved(cid));
    let f = st.lock().unwrap().sent.pop_front().unwrap();
    let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, false).unwrap();
    let acc = ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload.len();
    b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    assert_eq!(b.execute(server, Op::Read(8000)).unwrap().bytes, vec![7; acc]);
    { let mut s = st.lock().unwrap(); s.block_after = None; s.interrupted = true; }
    advance(&mut a, 1000); a.service_egress().unwrap();
    assert!(take_offered(&st).is_some());
    a.test_now = Some(dl); a.expire_egress(a.now()).unwrap();
    assert!(a.endpoint.state(cid).unwrap() == ntcp::State::Closed && st.lock().unwrap().sent.is_empty());
    assert!(b.execute(server, Op::Read(8000)).unwrap_err() == EAGAIN && b.endpoint.state(connection(&b, server)).unwrap() == ntcp::State::Established);
}

#[test]
fn reserved_commands_interrupted_unknown_pacing_timestamps_and_stateless() {
    // Commands, pipe/file Transfer producers, and RX defer before admission while other sockets progress.
    let (mut a, mut b, client, server, st) = pmtud_pair(None);
    let fresh = new(&mut a, SOCK_NONBLOCK);
    a.execute(client, Op::Write(vec![1; 100])).unwrap();
    a.enable_egress(1, None).unwrap();
    st.lock().unwrap().block = true;
    a.service_egress().unwrap();
    let cid = connection(&a, client);
    assert!(a.endpoint.is_output_reserved(cid));
    let mut cmds = Vec::new();
    for (id, op, held) in [(0, Op::New(SOCK_NONBLOCK), false), (client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1), true), (fresh, Op::Close, false)] {
        let (mut r, rx) = req(id, op);
        assert_eq!(a.service(&mut r), !held);
        if held { assert!(rx.try_recv().is_err()); cmds.push((r, rx)); } else { assert!(rx.recv().unwrap().is_ok()); }
    }
    let (mut pipe, mut staging) = ([0; 2], [0; 2]);
    assert_eq!(unsafe { libc::pipe2(pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) }, 0);
    assert_eq!(unsafe { libc::write(pipe[1], b"pipe".as_ptr().cast(), 4) }, 4);
    assert_eq!(unsafe { libc::pipe2(staging.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) }, 0);
    let file = unsafe { libc::memfd_create(c"res-prod".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(file >= 0 && unsafe { libc::write(file, b"file".as_ptr().cast(), 4) } == 4);
    let _fds: Vec<_> = pipe.into_iter().chain(staging).chain([file]).map(crate::Retained).collect();
    let (mut pr, prx) = req(client, Op::Transfer { source: pipe[0], staging, offset: None, count: 4, flags: 0 });
    let mut off: libc::off_t = 0;
    let (mut fr, frx) = req(client, Op::Transfer { source: file, staging, offset: Some((&mut off as *mut libc::off_t) as usize), count: 4, flags: 0 });
    assert!(!a.service(&mut pr) && prx.try_recv().is_err() && !a.service(&mut fr) && frx.try_recv().is_err() && off == 0);
    let mut avail = 0;
    assert!(unsafe { libc::ioctl(pipe[0], FIONREAD, &mut avail) } == 0 && avail == 4);
    b.execute(server, Op::Write(vec![2; 20])).unwrap();
    ingress(&mut a, &st, &poll_packet(&mut b).unwrap());
    assert!(a.egress.as_ref().unwrap().retained_rx(cid) && a.endpoint.readable_bytes(cid).unwrap() == 0 && a.endpoint.on_timeout(a.now(), 0) == Ok(false));
    st.lock().unwrap().block = false;
    advance(&mut a, 1000); a.service_egress().unwrap();
    a.receive_batch(&mut vec![0; 65549]).unwrap();
    assert!(!a.egress.as_ref().unwrap().retained_rx(cid) && a.execute(client, Op::Read(20)).unwrap().bytes == vec![2; 20]);
    assert!(a.service(&mut pr) && prx.recv().unwrap().unwrap().value == 4);
    assert!(unsafe { libc::ioctl(pipe[0], FIONREAD, &mut avail) } == 0 && avail == 0);
    assert!(a.service(&mut fr) && frx.recv().unwrap().unwrap().value == 4 && off == 4);
    for (mut r, rx) in cmds { assert!(a.service(&mut r) && rx.recv().unwrap().is_ok()); }

    // Repeated interrupted expires only owner and releases pending producer & close.
    for timestamped in [false, true] {
        let (mut a, mut b, client, _, st) = pmtud_pair(None);
        let (healthy, peer) = add_conn(&mut a, &mut b, None, 16380);
        if timestamped { st.lock().unwrap().tx_ts_caps.tx_completion_capacity = 2; flags(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_HARDWARE | ts::TX_ACK); }
        wr(&mut a, client, vec![5; 100]);
        a.enable_egress(2, None).unwrap();
        let cid = connection(&a, client);
        st.lock().unwrap().interrupted = true;
        a.service_egress().unwrap();
        let (dl, tok, pkt, before) = (a.now() + 1_000_000, a.egress.as_ref().unwrap().attempt(cid), take_offered(&st), tinfo(&a, cid));
        let file = unsafe { libc::memfd_create(c"intr-prod".as_ptr(), libc::MFD_CLOEXEC) };
        let _f = crate::Retained(file);
        assert_eq!(unsafe { libc::write(file, b"file".as_ptr().cast(), 4) }, 4);
        let mut off: libc::off_t = 0;
        let (mut pr, prx) = req(client, Op::Transfer { source: file, staging: [-1; 2], offset: Some((&mut off as *mut libc::off_t) as usize), count: 4, flags: 0 });
        let (mut cl, clx) = req(client, Op::Close);
        for _ in 0..4 {
            advance(&mut a, 200_000);
            assert!(!a.service(&mut pr) && !a.service(&mut cl) && prx.try_recv().is_err() && clx.try_recv().is_err() && off == 0);
            a.service_egress().unwrap();
            assert!(a.egress.as_ref().unwrap().attempt(cid) == tok && take_offered(&st) == pkt && tinfo(&a, cid).unacked == before.unacked);
            assert!(st.lock().unwrap().sent.is_empty() && st.lock().unwrap().tx_ts_requests.is_empty() && a.ports[0].ethernet.as_ref().unwrap().next_cookie == 1);
        }
        a.expire_egress(dl - 1).unwrap();
        assert!(a.endpoint.is_output_reserved(cid));
        a.test_now = Some(dl); a.expire_egress(a.now()).unwrap(); a.events();
        assert!(!a.endpoint.is_output_reserved(cid) && !a.egress.as_ref().unwrap().has_held() && a.endpoint.state(cid) == Ok(ntcp::State::Closed));
        assert!(a.endpoint.state(connection(&a, healthy)) == Ok(ntcp::State::Established) && st.lock().unwrap().sent.is_empty() && a.sockets[&client].error == ECONNABORTED);
        assert_eq!((stage_count(&a, client, 0), stage_count(&a, client, 2), a.sockets[&client].timestamps.reserved()), (0, 0, 0));
        assert!(a.service(&mut pr) && prx.recv().unwrap().is_err() && off == 0);
        assert!(!a.service(&mut cl)); a.service_egress().unwrap(); assert!(a.service(&mut cl) && clx.recv().unwrap().is_ok());
        st.lock().unwrap().interrupted = false;
        wr(&mut a, healthy, b"healthy");
        submit_one(&mut a, &st); deliver(&mut a, &mut b, &st);
        assert_eq!(rd(&mut b, peer, 99), b"healthy");
    }

    // Unknown Interrupted & wrapped cancellation error do not certify rejection.
    let (mut a, _, client, _, st) = pmtud_pair(None);
    a.execute(client, Op::Write(vec![1; 100])).unwrap();
    let (refs, _) = egress_with_refresh(&mut a, 1);
    st.lock().unwrap().output_error = Some(io::ErrorKind::Interrupted);
    assert_eq!(a.service_egress(), Err(EIO));
    a.expire_egress(u64::MAX).unwrap();
    assert!(a.endpoint.is_output_reserved(connection(&a, client)) && refs.try_recv().is_err());
    for errno in [EINTR, EMSGSIZE] {
        let (mut a, _, client, _, st) = pmtud_pair(None);
        st.lock().unwrap().tx_ts_caps.tx_completion_capacity = 2;
        flags(&mut a, client, ts::TX_SOFTWARE | ts::TX_HARDWARE);
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        a.execute(client, Op::Write(vec![1; 100])).unwrap();
        let (refs, _) = egress_with_refresh(&mut a, 1);
        submit_one(&mut a, &st);
        a.execute(client, Op::Write(vec![2; 100])).unwrap();
        st.lock().unwrap().cancel_error = Some(errno);
        assert_eq!(a.service_egress(), Err(EIO));
        a.expire_egress(u64::MAX).unwrap();
        assert!(a.endpoint.is_output_reserved(connection(&a, client)) && refs.try_recv().is_err() && st.lock().unwrap().sent.len() == 1 && st.lock().unwrap().tx_ts_requests.len() == 1);
    }

    // Pacing wait has no deadline; late accept debits once; blocked backend retains commit & resumes at core deadline.
    let (mut a, mut b, client, _, st) = pmtud_paced_pair(None, Some(ntcp::PacingConfig { max_burst_segments: 1, max_bytes_per_second: Some(1_000_000), ..Default::default() }));
    nodelay(&mut a, client); wr(&mut a, client, vec![1; 24000]); a.enable_egress(1, None).unwrap();
    let cid = connection(&a, client);
    a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.len() == 1 && !a.endpoint.is_output_reserved(cid) && !a.egress.as_ref().unwrap().has_held());
    a.test_now = Some(a.endpoint.next_deadline().unwrap()); a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    st.lock().unwrap().block = true; a.service_egress().unwrap();
    let first_dl = a.now() + 1_000_000;
    advance(&mut a, 50_000); a.expire_egress(first_dl - 1).unwrap();
    assert!(a.endpoint.is_output_reserved(cid));
    st.lock().unwrap().block = false; a.service_egress().unwrap(); a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.len() == 2 && !a.egress.as_ref().unwrap().has_held());
    for f in st.lock().unwrap().sent.drain(..) {
        let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, false).unwrap();
        b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
    b.test_now = Some(b.now() + 250_000); b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    let mut bytes = [0; 2048];
    let ack = b.endpoint.poll_transmit(b.now(), &mut bytes, BUDGET).unwrap().packet.unwrap();
    a.input(a.now(), ack.ip, 0, &bytes[..ack.len]).unwrap();
    a.test_now = Some(a.endpoint.next_deadline().unwrap()); a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    st.lock().unwrap().block = true; a.service_egress().unwrap();
    let second_dl = a.now() + 1_000_000;
    assert!(second_dl > first_dl && a.endpoint.is_output_reserved(cid));
    a.expire_egress(first_dl).unwrap(); a.expire_egress(second_dl - 1).unwrap();
    assert!(a.endpoint.is_output_reserved(cid));
    a.expire_egress(second_dl).unwrap();
    assert_eq!(a.endpoint.state(cid), Ok(ntcp::State::Closed));

    let (mut a, mut b, client, server, _) = paced_pair();
    let st = attach(&mut a, 0);
    a.enable_egress(1, None).unwrap(); nodelay(&mut a, client); wr(&mut a, client, vec![9; 12000]);
    let cid = connection(&a, client);
    st.lock().unwrap().block = true; a.service_egress().unwrap();
    let (pending, unsent) = (take_offered(&st), tinfo(&a, cid).notsent_bytes);
    for _ in 0..2 {
        advance(&mut a, 1000); a.service_egress().unwrap();
        assert!(take_offered(&st) == pending && tinfo(&a, cid).notsent_bytes == unsent);
    }
    assert!(st.lock().unwrap().output_calls == 3 && st.lock().unwrap().sent.is_empty());
    st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap();
    let sent: Vec<_> = st.lock().unwrap().sent.drain(..).collect();
    assert!(sent.first() == pending.as_ref() && sent.iter().filter(|f| Some(*f) == pending.as_ref()).count() == 1);
    for f in &sent {
        let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(f).unwrap().payload, false).unwrap();
        b.input(b.now(), ip.ip, ip.traffic_class, ip.payload).unwrap();
    }
    pump(&mut a, &mut b);
    let (mut recvd, calls) = (rd(&mut b, server, BYTES), st.lock().unwrap().output_calls);
    a.service_egress().unwrap();
    assert!(recvd.len() <= 2 * 1460 && st.lock().unwrap().output_calls == calls);
    for _ in 0..128 {
        if recvd.len() == 12000 { break; }
        pacing_tick(&mut a, &mut b);
        if let Ok(r) = b.execute(server, Op::Read(BYTES)) { recvd.extend(r.bytes); }
    }
    assert_eq!(recvd, vec![9; 12000]);

    // Timestamp rejection preserves TX_SCHED & services completions while blocked; stateless rejection best-effort & indivisible TFO aborts.
    let (mut a, _, client, _, st) = pmtud_pair(None);
    st.lock().unwrap().tx_ts_caps.tx_completion_capacity = 4;
    nodelay(&mut a, client); flags(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_HARDWARE);
    wr(&mut a, client, vec![1; 100]); a.enable_egress(1, None).unwrap(); submit_one(&mut a, &st);
    assert!(st.lock().unwrap().tx_ts_requests.len() == 1 && stage_count(&a, client, 1) == 1);
    wr(&mut a, client, vec![2; 8000]); st.lock().unwrap().block = true; a.service_egress().unwrap();
    let dl = a.now() + 1_000_000;
    st.lock().unwrap().tx_ts_completions.push_back(completion(1, TimestampSource::Software));
    a.poll_backend_timestamps().unwrap();
    assert_eq!((stage_count(&a, client, 0), stage_count(&a, client, 1)), (1, 2));
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); s.block = false; }
    advance(&mut a, 1000); a.service_egress().unwrap();
    assert_eq!((stage_count(&a, client, 1), a.sockets[&client].timestamps.reserved()), (2, 1));
    a.test_now = Some(dl); a.expire_egress(a.now()).unwrap();
    assert_eq!((a.sockets[&client].timestamps.reserved(), stage_count(&a, client, 0)), (0, 1));

    let (mut a, _, client, _, st) = pmtud_pair(None);
    a.enable_egress(1, None).unwrap(); input_unbound_ack(&mut a);
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(20); }
    a.service_egress().unwrap();
    assert!(take_offered(&st).is_some() && !a.egress.as_ref().unwrap().has_held() && a.endpoint.state(connection(&a, client)) == Ok(ntcp::State::Established));
    let (remote, tfo, payload): (SocketAddr, _, _) = ("10.73.0.3:2".parse().unwrap(), new(&mut a, SOCK_NONBLOCK), [7u8; 200]);
    a.execute(tfo, Op::SetFastOpenClientPolicy(Some((remote, ntcp::FastOpenClientPolicy::ApplicationProtected)))).unwrap();
    assert_eq!(a.execute(tfo, Op::SendTo(vec![(payload.as_ptr() as usize, 200)], MSG_FASTOPEN, Some(remote), None)).unwrap().value, 200);
    let tid = connection(&a, tfo);
    a.service_egress().unwrap();
    assert!(take_offered(&st).is_some() && a.endpoint.is_output_reserved(tid));
    let (link, now) = (a.ports[0].link().unwrap(), a.now());
    host_mut(&mut a).set_link_mtu(link, 68).unwrap();
    let _ = a.host.as_mut().unwrap().service_changes(&mut a.endpoint, now);
    a.egress.as_mut().unwrap().mtu_refreshed(); a.service_egress().unwrap();
    assert!(!a.egress.as_ref().unwrap().has_held() && a.endpoint.close_reason(tid) == Ok(Some(CloseReason::Aborted)) && a.endpoint.state(connection(&a, client)) == Ok(ntcp::State::Established));
}

#[test]
fn scheduled_refill_isolation_rx_retention_and_close_guards() {
    // Unpaced refill, held-retry refill, BUDGET awake/blocked, owner rotation, pacing no-spin.
    for cap in [1, 32] {
        let (mut a, _, cs, _, st) = scheduled_pair(cap);
        wr(&mut a, cs[0], vec![7; 17000]); a.service_egress().unwrap();
        let p = a.endpoint.send_progress(connection(&a, cs[0])).unwrap();
        assert!(st.lock().unwrap().sent.len() == 2 && st.lock().unwrap().output_calls <= BUDGET && p.next_write_sequence.wrapping_sub(p.unacknowledged_sequence) == 17000 && a.output_wait() > std::time::Duration::ZERO);
        let (mut a, _, cs, _, st) = scheduled_pair(cap);
        { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(200); }
        wr(&mut a, cs[0], vec![7; 8000]); a.service_egress().unwrap();
        a.endpoint.set_endpoint_first_hop_mtu(a.now(), 200).unwrap();
        a.egress.as_mut().unwrap().mtu_refreshed();
        st.lock().unwrap().output_calls = 0; a.service_egress().unwrap();
        assert!(st.lock().unwrap().sent.len() == BUDGET && st.lock().unwrap().output_calls == BUDGET && a.output_wait() == std::time::Duration::ZERO);
        st.lock().unwrap().block = true; a.service_egress().unwrap();
        assert!(st.lock().unwrap().output_calls == BUDGET + 1 && a.output_wait() > std::time::Duration::ZERO);
        a.service_egress().unwrap();
        assert_eq!(st.lock().unwrap().output_calls, BUDGET + 1);
    }
    let (mut a, _, cs, _, st) = scheduled_pair(1);
    wr(&mut a, cs[0], vec![7; 17000]); st.lock().unwrap().block = true; a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.is_empty());
    st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.len() == 2 && a.output_wait() > std::time::Duration::ZERO);

    let (mut a, _, cs, _, st) = scheduled_pair(1);
    for id in cs { wr(&mut a, id, vec![7; 17000]); }
    a.service_egress().unwrap();
    {
        let s = st.lock().unwrap();
        let ports: Vec<_> = s.sent.iter().map(|b| &b[34..36]).collect();
        assert!(s.sent.len() == 4 && ports[0] != ports[1] && ports[0] == ports[2] && ports[1] == ports[3]);
    }
    let (mut a, _, cs, _, st) = scheduled_pair(2);
    let held = connection(&a, cs[0]);
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(held).unwrap().local.port());
    for id in cs { wr(&mut a, id, vec![7; 17000]); }
    a.service_egress().unwrap();
    assert!(a.endpoint.is_output_reserved(held) && st.lock().unwrap().sent.len() == 2 && st.lock().unwrap().output_calls == 3 && a.output_wait() > std::time::Duration::ZERO);

    let (mut a, _, c, _, st) = pmtud_paced_pair(None, Some(ntcp::PacingConfig { max_burst_segments: 1, max_bytes_per_second: Some(1_000_000), ..Default::default() }));
    a.enable_egress(1, None).unwrap(); wr(&mut a, c, vec![7; 17000]);
    a.service_egress().unwrap(); a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.len() == 1 && st.lock().unwrap().output_calls == 1 && a.output_wait() > std::time::Duration::ZERO);

    // Blocked owner doesn't freeze sibling, timers, or new sockets; capacity-1 backpressures output & expires per owner.
    let (mut a, mut b, cs, srvs, st) = scheduled_pair(32);
    let (held, healthy) = (connection(&a, cs[0]), connection(&a, cs[1]));
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(held).unwrap().local.port());
    wr(&mut a, cs[0], vec![1; 200]); a.service_egress().unwrap();
    assert!(a.endpoint.is_output_reserved(held) && a.execute(cs[0], Op::Write(vec![2; 1])).err() == Some(EAGAIN));
    wr(&mut a, cs[1], vec![3; 200]); a.service_egress().unwrap(); deliver_scheduled(&mut a, &mut b, &st);
    assert_eq!(rd(&mut b, srvs[1], 200), vec![3; 200]);
    wr(&mut b, srvs[1], vec![4; 100]); deliver_scheduled(&mut a, &mut b, &st);
    assert_eq!(rd(&mut a, cs[1], 100), vec![4; 100]);
    advance(&mut a, 100_000); b.test_now = Some(a.now());
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); b.endpoint.on_timeout(b.now(), BUDGET).unwrap();
    a.service_egress().unwrap(); deliver_scheduled(&mut a, &mut b, &st);
    let sp = a.endpoint.send_progress(healthy).unwrap();
    assert!(!a.endpoint.is_output_reserved(healthy) && sp.unacknowledged_sequence == sp.next_write_sequence && a.output_wait() > std::time::Duration::ZERO);
    let sock = new(&mut a, SOCK_NONBLOCK);
    a.execute(sock, Op::Bind("10.73.0.2:16400".parse().unwrap())).unwrap();
    a.execute(sock, Op::Listen(2)).unwrap(); a.execute(sock, Op::Close).unwrap();
    a.test_now = Some(1_001_000); a.expire_egress(a.now()).unwrap();
    assert!(!a.endpoint.is_output_reserved(held) && a.endpoint.state(held) == Ok(ntcp::State::Closed) && a.endpoint.state(healthy) == Ok(ntcp::State::Established) && a.execute(cs[1], Op::Write(vec![5; 20])).is_ok());

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(1);
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(connection(&a, cs[0])).unwrap().local.port());
    wr(&mut a, cs[0], vec![1; 10]); a.service_egress().unwrap();
    wr(&mut a, cs[1], vec![2; 10]); a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.is_empty());
    a.test_now = Some(1_001_000); a.expire_egress(a.now()).unwrap();
    for _ in 0..4 { a.service_egress().unwrap(); }
    deliver_scheduled(&mut a, &mut b, &st);
    assert_eq!(rd(&mut b, srvs[1], 10), vec![2; 10]);

    // RX retention keeps timestamps & stops reading when full; OOO replay keeps range timestamps; GRO mss preserved.
    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2);
    let held = connection(&a, cs[0]);
    a.endpoint.set_rx_timestamp_capacity(held, 8).unwrap();
    { let mut s = st.lock().unwrap(); s.block_port = Some(a.endpoint.tuple(held).unwrap().local.port()); s.rx_stamps.software = Some(rx_stamp(123456789)); }
    wr(&mut a, cs[0], vec![1; 10]); a.service_egress().unwrap();
    nodelay(&mut b, srvs[0]); wr(&mut b, srvs[0], vec![7; 10]);
    let pkt = poll_packet(&mut b).unwrap();
    ingress(&mut a, &st, &pkt); ingress(&mut a, &st, &pkt);
    assert_eq!(a.endpoint.readable_bytes(held), Ok(0));
    ingress(&mut a, &st, &pkt);
    let rxs = st.lock().unwrap().receives;
    assert_eq!(st.lock().unwrap().incoming.len(), 1);
    rx_batch(&mut a);
    assert_eq!(st.lock().unwrap().receives, rxs);
    st.lock().unwrap().block_port = None;
    advance(&mut a, 50_000); a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    a.service_egress().unwrap(); rx_batch(&mut a);
    assert!(st.lock().unwrap().incoming.is_empty() && a.endpoint.peek_rx_timestamps(held, 10).unwrap().unwrap().timestamps.software.unwrap().value == 123456789 && rd(&mut a, cs[0], 10) == vec![7; 10]);

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(4);
    let cid = connection(&a, cs[0]);
    a.endpoint.set_rx_timestamp_capacity(cid, 8).unwrap();
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(cid).unwrap().local.port());
    wr(&mut a, cs[0], vec![1; 10]); a.service_egress().unwrap();
    nodelay(&mut b, srvs[0]); wr(&mut b, srvs[0], vec![9; 16000]);
    let (p1, p2) = (poll_packet(&mut b).unwrap(), poll_packet(&mut b).unwrap());
    for (p, ts_val) in [(&p2, 222), (&p1, 333)] { st.lock().unwrap().rx_stamps.software = Some(rx_stamp(ts_val)); ingress(&mut a, &st, p); }
    assert_eq!(a.endpoint.readable_bytes(cid), Ok(0));
    st.lock().unwrap().block_port = None; advance(&mut a, 100_000); a.service_egress().unwrap(); rx_batch(&mut a);
    assert_eq!((a.endpoint.peek_rx_timestamps(cid, 16000).unwrap().unwrap().timestamps.software.unwrap().value, rd(&mut a, cs[0], 16000)), (222, vec![9; 16000]));

    let (mut a, b, cs, srvs, st) = scheduled_pair(2);
    let (cid, peer) = (connection(&a, cs[0]), connection(&b, srvs[0]));
    wr(&mut a, cs[0], vec![1; 100]); st.lock().unwrap().block = true; a.service_egress().unwrap();
    let (before_mss, tup) = (tinfo(&a, cid).received_mss, a.endpoint.tuple(cid).unwrap());
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (tup.remote.ip(), tup.local.ip()) else { panic!() };
    let opts: &[u8] = if tinfo(&a, cid).timestamps_negotiated { &[1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 0] } else { &[] };
    let gro = ipv4_tcp(src, dst, ntcp::wire::Header {
        source_port: tup.remote.port(), destination_port: tup.local.port(),
        sequence: b.endpoint.send_progress(peer).unwrap().next_write_sequence,
        acknowledgment: a.endpoint.send_progress(cid).unwrap().unacknowledged_sequence,
        flags: ntcp::wire::ACK, window: 32000, urgent_pointer: 0,
    }, opts, &vec![0x51; 10037]);
    st.lock().unwrap().rx_segment_size = core::num::NonZeroU16::new(1000);
    ingress(&mut a, &st, &gro);
    assert_eq!(tinfo(&a, cid).received_mss, before_mss);
    st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap(); rx_batch(&mut a);
    let info = a.execute(cs[0], Op::TransportPrefix(1, 24)).unwrap().bytes;
    assert_eq!((tinfo(&a, cid).received_mss, u32::from_ne_bytes(info[20..24].try_into().unwrap()), rd(&mut a, cs[0], 10037)), (1000, 1000, vec![0x51; 10037]));

    // Guard precedes foreign buffers/options/close; unknown error fatal; stateless lane bounded & rotates; last close waits for FIN; MTU prefix & owner-local timestamps.
    let (mut a, _, cs, _, st) = scheduled_pair(2);
    let cid = connection(&a, cs[0]);
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(cid).unwrap().local.port());
    wr(&mut a, cs[0], vec![7; 50]); a.service_egress().unwrap();
    for op in [Op::Send(vec![(usize::MAX, 4)], 0), Op::Set(IPPROTO_TCP, TCP_CORK, 1), Op::Close] {
        let (mut r, rx) = req(cs[0], op);
        assert!(!a.service(&mut r) && r.send.is_none() && rx.try_recv().is_err());
    }
    assert!(!a.sockets[&cs[0]].cork && a.execute(cs[0], Op::Ready).unwrap().value == 0 && a.execute(cs[1], Op::Ready).unwrap().value & EPOLLOUT != 0);
    a.execute(cs[1], Op::Set(IPPROTO_TCP, TCP_CORK, 1)).unwrap();
    assert!(a.sockets[&cs[1]].cork);

    let (mut a, _, cs, _, st) = scheduled_pair(2);
    let cid = connection(&a, cs[0]);
    wr(&mut a, cs[0], vec![1; 100]); st.lock().unwrap().output_error = Some(io::ErrorKind::Interrupted);
    assert!(a.service_egress() == Err(EIO) && a.endpoint.is_output_reserved(cid) && st.lock().unwrap().output_calls == 1 && a.endpoint.state(cid) == Ok(ntcp::State::Established) && st.lock().unwrap().sent.is_empty() && st.lock().unwrap().tx_ts_cancelled.is_empty());

    let (mut a, _, cs, _, st) = scheduled_pair(2);
    st.lock().unwrap().block_port = Some(6551);
    input_unbound_ack(&mut a); a.service_egress().unwrap();
    for _ in 0..8 { input_unbound_ack(&mut a); }
    wr(&mut a, cs[0], vec![8; 20]); a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.len() == 1 && a.output_wait() > std::time::Duration::ZERO);
    a.test_now = Some(1_001_000); a.expire_egress(a.now()).unwrap();
    assert_eq!(a.endpoint.state(connection(&a, cs[0])), Ok(ntcp::State::Established));
    st.lock().unwrap().block_port = None; a.service_egress().unwrap();
    assert!(st.lock().unwrap().sent.len() > 1);

    let (mut a, _, cs, _, st) = scheduled_pair(1);
    for id in cs { wr(&mut a, id, vec![1; 50000]); }
    input_unbound_ack(&mut a);
    for _ in 0..3 { a.service_egress().unwrap(); }
    assert!(st.lock().unwrap().sent.iter().any(|b| b[34..36] == 6551u16.to_be_bytes()));

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(4);
    let held = connection(&a, cs[0]);
    let (r, rq, rs) = super::super::output::MtuRefresh::fixture();
    a.ports[0].mtu_refresh = Some(r);
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); }
    wr(&mut a, cs[0], vec![7; 8000]); a.service_egress().unwrap();
    rq.try_recv().unwrap(); assert!(a.endpoint.is_output_reserved(held));
    wr(&mut a, cs[1], vec![4; 20]); a.service_egress().unwrap(); deliver_scheduled(&mut a, &mut b, &st);
    assert_eq!(rd(&mut b, srvs[1], 20), vec![4; 20]);
    refresh(&mut a, &rs, 1400);
    { let mut s = st.lock().unwrap(); s.block_after = Some((a.endpoint.tuple(held).unwrap().local.port(), s.sent.len() + 1)); }
    a.service_egress().unwrap();
    assert!(a.endpoint.is_output_reserved(held) && st.lock().unwrap().sent.iter().all(|p| p.len() <= 1414));
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(held).unwrap().local.port());
    advance(&mut a, 500_000); a.service_egress().unwrap();
    a.test_now = Some(1_001_000); a.expire_egress(a.now()).unwrap();
    assert_eq!((a.endpoint.state(held), a.endpoint.state(connection(&a, cs[1]))), (Ok(ntcp::State::Closed), Ok(ntcp::State::Established)));

    let (mut a, _, cs, _, st) = scheduled_pair(4);
    st.lock().unwrap().tx_ts_caps.tx_completion_capacity = 8;
    for id in cs { flags(&mut a, id, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_HARDWARE); }
    wr(&mut a, cs[0], vec![1; 100]); a.service_egress().unwrap();
    let cookie = st.lock().unwrap().tx_ts_requests[0].cookie;
    wr(&mut a, cs[0], vec![2; 8000]);
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(connection(&a, cs[0])).unwrap().local.port());
    a.service_egress().unwrap();
    wr(&mut a, cs[1], vec![3; 100]); a.service_egress().unwrap();
    st.lock().unwrap().tx_ts_completions.push_back(completion(cookie, TimestampSource::Software));
    a.poll_backend_timestamps().unwrap();
    assert_eq!((stage_count(&a, cs[0], 0), stage_count(&a, cs[0], 1)), (1, 2));
    { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); }
    advance(&mut a, 1000); a.service_egress().unwrap();
    assert_eq!((a.sockets[&cs[0]].timestamps.reserved(), a.sockets[&cs[1]].timestamps.reserved()), (1, 2));
    a.test_now = Some(1_001_000); a.expire_egress(a.now()).unwrap();
    assert_eq!((a.sockets[&cs[0]].timestamps.reserved(), a.sockets[&cs[1]].timestamps.reserved()), (0, 2));
    st.lock().unwrap().tx_ts_completions.push_back(completion(cookie, TimestampSource::Hardware));
    a.poll_backend_timestamps().unwrap();
    assert_eq!(stage_count(&a, cs[0], 0), 1);

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2);
    let cid = connection(&a, cs[0]);
    st.lock().unwrap().block_port = Some(a.endpoint.tuple(cid).unwrap().local.port());
    let (mut cl, rx) = req(cs[0], Op::Close);
    assert!(!a.service(&mut cl) && !a.sockets.contains_key(&cs[0]) && cl.closing == Some((cid, LingerWait::Off)));
    a.service_egress().unwrap();
    assert!(a.endpoint.is_output_reserved(cid) && !a.service(&mut cl) && rx.try_recv().is_err());
    wr(&mut a, cs[1], vec![4; 20]); a.service_egress().unwrap(); deliver_scheduled(&mut a, &mut b, &st);
    assert_eq!(rd(&mut b, srvs[1], 20), vec![4; 20]);
    st.lock().unwrap().block_port = None; advance(&mut a, 1000); a.service_egress().unwrap(); a.service_egress().unwrap();
    assert!(a.service(&mut cl) && rx.recv().unwrap().unwrap().value == 0);
    deliver_scheduled(&mut a, &mut b, &st);
    assert_eq!(b.execute(srvs[0], Op::Read(1)).unwrap().value, 0);
}

#[test]
fn linger_close_software_gso_path_policy_and_clock_samples() {
    // Zero-linger RST discards data; zero-linger after shutdown resets FIN-WAIT-2 but keeps TIME-WAIT.
    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2);
    let cid = connection(&a, cs[0]);
    a.execute(cs[0], Op::SetLinger(1, 0)).unwrap();
    a.execute(cs[0], Op::Write(vec![5; 20])).unwrap();
    let (mut cl, rx) = req(cs[0], Op::Close);
    assert!(!a.service(&mut cl) && cl.closing == Some((cid, LingerWait::Off)) && a.endpoint.state(cid) == Ok(ntcp::State::Closed));
    a.service_egress().unwrap();
    assert!(a.service(&mut cl) && rx.recv().unwrap().unwrap().value == 0);
    let segs = sent_segments(&st);
    assert!(segs.len() == 1 && segs[0].0 & ntcp::wire::RST != 0 && segs[0].1 == 0);
    deliver_scheduled(&mut a, &mut b, &st);
    assert!(b.execute(srvs[0], Op::Read(20)).unwrap_err() == ECONNRESET && a.endpoint.time_wait_connections() == 0);

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2);
    let cids = cs.map(|id| connection(&a, id));
    for id in cs { a.execute(id, Op::SetLinger(1, 0)).unwrap(); a.execute(id, Op::Shutdown(SHUT_WR)).unwrap(); }
    b.execute(srvs[1], Op::Shutdown(SHUT_WR)).unwrap();
    for _ in 0..2 { a.service_egress().unwrap(); deliver_scheduled(&mut a, &mut b, &st); }
    assert!(a.endpoint.state(cids[0]) == Ok(ntcp::State::FinWait2) && a.endpoint.state(cids[1]) == Ok(ntcp::State::TimeWait) && st.lock().unwrap().sent.is_empty());
    for id in cs {
        let (mut cl, rx) = req(id, Op::Close);
        assert!(!a.service(&mut cl)); a.service_egress().unwrap();
        assert!(a.service(&mut cl) && rx.recv().unwrap().unwrap().value == 0);
    }
    let segs = sent_segments(&st);
    assert!(segs.len() == 1 && segs[0].0 & ntcp::wire::RST != 0 && a.endpoint.state(cids[0]) == Ok(ntcp::State::Closed) && a.endpoint.state(cids[1]) == Ok(ntcp::State::TimeWait));

    // Lingering close waits for FIN ACK even nonblocking; linger expiry continues gracefully; listener linger inherited at handshake.
    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2);
    let cids = cs.map(|id| connection(&a, id));
    assert_ne!(a.sockets[&cs[0]].flags & SOCK_NONBLOCK, 0);
    a.execute(cs[0], Op::SetLinger(1, 30)).unwrap();
    a.execute(cs[1], Op::SetLinger(1, 30)).unwrap();
    a.execute(cs[1], Op::SetLinger(0, 0)).unwrap();
    assert_eq!(a.execute(cs[1], Op::GetLinger).unwrap().bytes, linger_bytes([0, 30]));
    a.execute(cs[0], Op::Write(vec![5; 20])).unwrap();
    a.execute(cs[1], Op::Write(vec![5; 20])).unwrap();
    let ((mut cl0, rx0), (mut cl1, rx1)) = (req(cs[0], Op::Close), req(cs[1], Op::Close));
    assert!(!a.service(&mut cl0) && matches!(cl0.closing, Some((id, LingerWait::Until(_))) if id == cids[0]));
    assert!(!a.service(&mut cl1));
    a.service_egress().unwrap();
    assert!(cl1.closing == Some((cids[1], LingerWait::Off)) && a.service(&mut cl1) && rx1.recv().unwrap().unwrap().value == 0);
    assert!(a.endpoint.state(cids[0]) == Ok(ntcp::State::FinWait1) && !a.service(&mut cl0) && rx0.try_recv().is_err());
    cl0.closing = Some((cids[0], LingerWait::Until(Instant::now())));
    assert!(a.service(&mut cl0) && rx0.recv().unwrap().unwrap().value == 0 && a.endpoint.state(cids[0]) == Ok(ntcp::State::FinWait1));
    assert!(sent_segments(&st).iter().all(|&(f, _)| f & ntcp::wire::RST == 0));
    deliver_scheduled(&mut a, &mut b, &st);
    for (s, cid) in srvs.into_iter().zip(cids) {
        assert!(a.endpoint.state(cid) == Ok(ntcp::State::FinWait2) && b.execute(s, Op::Read(20)).unwrap().bytes == vec![5; 20] && b.execute(s, Op::Read(20)).unwrap().value == 0);
    }

    let (mut a, mut b, cs, srvs, st) = scheduled_pair(2);
    let cid = connection(&a, cs[0]);
    a.execute(cs[0], Op::SetLinger(1, 30)).unwrap();
    a.execute(cs[0], Op::Write(vec![5; 20])).unwrap();
    let (mut cl, rx) = req(cs[0], Op::Close);
    assert!(!a.service(&mut cl)); a.service_egress().unwrap(); assert!(!a.service(&mut cl));
    deliver_scheduled(&mut a, &mut b, &st);
    assert!(a.endpoint.state(cid) == Ok(ntcp::State::FinWait2) && a.service(&mut cl) && rx.recv().unwrap().unwrap().value == 0 && b.execute(srvs[0], Op::Read(20)).unwrap().bytes == vec![5; 20]);

    let ((mut a, _), (mut b, _)) = (pmtud_owner(2, 9000, None, None), pmtud_owner(3, 9000, None, None));
    let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(16)).unwrap(); b.execute(l, Op::SetLinger(1, 7)).unwrap();
    let c = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    b.execute(l, Op::SetLinger(0, 9)).unwrap();
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((b.execute(srv, Op::GetLinger).unwrap().bytes, b.execute(l, Op::GetLinger).unwrap().bytes, a.execute(c, Op::GetLinger).unwrap().bytes),
        (linger_bytes([1, 7]), linger_bytes([0, 7]), linger_bytes([0, 0])));

    // Software GSO: wire equivalence, midrange block & RX replay, midrange MTU shrink + deadline, pacing & timestamp fallback.
    let mut gso_pkts = Vec::new();
    for gso in [None, Some(SOFTWARE_GSO)] {
        let (mut a, _, cs, _, st) = scheduled_pair_gso(1, gso);
        let cid = connection(&a, cs[0]);
        a.execute(cs[0], Op::Write(vec![7; 26000])).unwrap();
        st.lock().unwrap().block = true; a.service_egress().unwrap();
        let desc = held_segmentation(&a, cid);
        assert!(desc.is_some() == gso.is_some() && desc.is_none_or(|d| d.payload_len >= 2 * d.segment_payload_len));
        a.execute(cs[1], Op::Write(vec![8; 26000])).unwrap();
        st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap();
        let sent = st.lock().unwrap().sent.clone();
        assert!(sent.len() == 4 && st.lock().unwrap().output_calls <= BUDGET + 1);
        let (mut bases, ports) = ([None; 2], cs.map(|id| a.endpoint.tuple(connection(&a, id)).unwrap().local.port()));
        let mut by_port: Vec<_> = sent.into_iter().map(|mut p| {
            let (idx, seq, ack) = {
                let ip = ntcp_ip::parse(&p[14..], false).unwrap();
                let tcp = ntcp::wire::parse(ip.ip, ip.payload).unwrap();
                let idx = ports.iter().position(|&x| x == tcp.header.source_port).unwrap();
                let (s0, a0) = *bases[idx].get_or_insert((tcp.header.sequence, tcp.header.acknowledgment));
                (idx, tcp.header.sequence.wrapping_sub(s0), tcp.header.acknowledgment.wrapping_sub(a0))
            };
            p[34..36].copy_from_slice(&(idx as u16).to_be_bytes());
            p[38..42].copy_from_slice(&seq.to_be_bytes());
            p[42..46].copy_from_slice(&ack.to_be_bytes());
            p[50..52].fill(0);
            p
        }).collect();
        by_port.sort_by_key(|p| u16::from_be_bytes(p[34..36].try_into().unwrap()));
        gso_pkts.push(by_port);
    }
    assert_eq!(gso_pkts[0], gso_pkts[1]);

    let (mut a, mut b, cs, srvs, st) = scheduled_pair_gso(1, Some(SOFTWARE_GSO));
    let cid = connection(&a, cs[0]);
    a.execute(cs[0], Op::Write(vec![7; 26000])).unwrap();
    st.lock().unwrap().block_after = Some((a.endpoint.tuple(cid).unwrap().local.port(), 1));
    a.service_egress().unwrap();
    let (desc, att) = (held_segmentation(&a, cid).unwrap(), a.egress.as_ref().unwrap().attempt(cid));
    assert!(desc.payload_len >= 2 * desc.segment_payload_len && st.lock().unwrap().sent.len() == 1);
    b.execute(srvs[0], Op::Write(vec![9; 10])).unwrap();
    ingress(&mut a, &st, &poll_packet(&mut b).unwrap());
    assert_eq!(a.endpoint.readable_bytes(cid).unwrap(), 0);
    advance(&mut a, 1000); a.service_egress().unwrap();
    assert!(a.egress.as_ref().unwrap().attempt(cid) == att && st.lock().unwrap().sent.len() == 1);
    st.lock().unwrap().block_after = None; advance(&mut a, 1000); a.service_egress().unwrap();
    assert!(!a.endpoint.is_output_reserved(cid) && st.lock().unwrap().sent.len() == 2);
    a.receive_batch(&mut vec![0; 65549]).unwrap();
    assert!(a.execute(cs[0], Op::Read(10)).unwrap().bytes == vec![9; 10] && !a.endpoint.accept_transmit(a.now(), att).unwrap());

    for expire in [false, true] {
        let (mut a, mut b, cs, srvs, st) = scheduled_pair_gso(2, Some(SOFTWARE_GSO));
        let (cid, port) = (connection(&a, cs[0]), a.endpoint.tuple(connection(&a, cs[0])).unwrap().local.port());
        a.execute(cs[0], Op::Write(vec![7; 26000])).unwrap();
        st.lock().unwrap().block = true; a.service_egress().unwrap();
        let desc = held_segmentation(&a, cid).unwrap();
        { let mut s = st.lock().unwrap(); s.block = false; s.block_after = Some((port, 1)); }
        advance(&mut a, 500_000); a.service_egress().unwrap();
        assert!(st.lock().unwrap().sent.len() == 1 && held_segmentation(&a, cid) == Some(desc));
        let rej = a.egress.as_ref().unwrap().attempt(cid);
        { let mut s = st.lock().unwrap(); s.enforce_mtu = true; s.mtu = Some(1400); }
        advance(&mut a, 1000); a.service_egress().unwrap();
        assert!(!a.endpoint.accept_transmit(a.now(), rej).unwrap());
        a.endpoint.set_endpoint_first_hop_mtu(a.now(), 1400).unwrap();
        a.egress.as_mut().unwrap().mtu_refreshed();
        st.lock().unwrap().block_after = Some((port, 2));
        a.service_egress().unwrap();
        let acc: usize = st.lock().unwrap().sent.iter().map(|f| { let ip = ntcp_ip::parse(&f[14..], false).unwrap(); ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload.len() }).sum();
        assert!(st.lock().unwrap().sent.len() == 2 && held_segmentation(&a, cid) == Some(desc) && acc > desc.segment_payload_len && acc < desc.payload_len);
        a.execute(cs[1], Op::Write(vec![8; 10])).unwrap(); a.service_egress().unwrap();
        assert_eq!(st.lock().unwrap().sent.len(), 3);
        if expire {
            a.test_now = Some(1_001_000); a.expire_egress(a.now()).unwrap();
            assert!(a.endpoint.state(cid) == Ok(ntcp::State::Closed) && a.endpoint.state(connection(&a, cs[1])) == Ok(ntcp::State::Established) && st.lock().unwrap().sent.len() == 3);
        } else {
            st.lock().unwrap().block_after = None; advance(&mut a, 1000); a.service_egress().unwrap();
            assert!(!a.endpoint.is_output_reserved(cid) && st.lock().unwrap().sent.iter().skip(1).all(|f| f.len() <= 1414));
            deliver_scheduled(&mut a, &mut b, &st);
            assert_eq!((b.execute(srvs[0], Op::Read(26000)).unwrap().bytes, b.execute(srvs[1], Op::Read(10)).unwrap().bytes), (vec![7; desc.payload_len], vec![8; 10]));
        }
    }

    for timestamp in [false, true] {
        let (mut a, mut b, c, _, st) = pmtud_paced_pair(None, (!timestamp).then_some(ntcp::PacingConfig::default()));
        a.enable_egress(1, Some(SOFTWARE_GSO)).unwrap();
        if timestamp { st.lock().unwrap().tx_ts_caps.tx_completion_capacity = 8; flags(&mut a, c, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_HARDWARE); }
        a.execute(c, Op::Write(vec![7; 26000])).unwrap();
        st.lock().unwrap().block = true; a.service_egress().unwrap();
        let cid = connection(&a, c);
        assert!(a.endpoint.is_output_reserved(cid) && st.lock().unwrap().tx_ts_requests.is_empty());
        if timestamp {
            let h = held_segmentation(&a, cid).unwrap();
            assert!(h.payload_len >= 2 * h.segment_payload_len && h.payload_len <= 25999 / h.segment_payload_len * h.segment_payload_len);
        } else {
            assert_eq!(held_segmentation(&a, cid), None);
        }
        st.lock().unwrap().block = false; advance(&mut a, 1000); a.service_egress().unwrap();
        assert!(!st.lock().unwrap().sent.is_empty());
        if timestamp { deliver_scheduled(&mut a, &mut b, &st); a.service_egress().unwrap(); assert_eq!(st.lock().unwrap().tx_ts_requests.len(), 1); }
    }

    // First-hop refresh preserves configured policy; device clock IDs unique/monotonic; clock samples per request == 22.
    let (io, st) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1500);
    st.lock().unwrap().max_packet_len = None;
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
    let mut pol = ntcp::PmtudConfig::new(9000);
    (pol.route_mtu, pol.initial_mtu, pol.initial_search_low, pol.initial_search_high, pol.policy.search_aging) = (Some(1400), Some(1300), Some(1280), Some(1400), ntcp::SearchAging::Infinity);
    cfg.connection.pmtud = Some(pol);
    let actual = backend_config(cfg.clone(), &io).unwrap();
    pol.first_hop_mtu = 1500;
    assert_eq!(actual.connection.pmtud, Some(pol));
    st.lock().unwrap().mtu = Some(1280);
    assert!(backend_config(cfg, &io).is_err());

    let (c1, c2) = (device_clock(), device_clock());
    assert!(c2 > c1);

    let (mut a, mut b, client, server, _) = pair();
    let st = attach(&mut b, 64);
    b.enable_egress(64, None).unwrap();
    a.execute(client, Op::Write(vec![1; 18])).unwrap();
    let mut frame = eth_frame([4; 6], [2; 6], ntcp_ethernet::ETHERTYPE_IPV4, &poll_packet(&mut a).unwrap());
    frame.resize(frame.len().max(60), 0);
    st.lock().unwrap().push_rx(frame);
    let (tx, rx) = mpsc::sync_channel(2);
    let replies: Vec<_> = [Op::Read(100), Op::Write(vec![2; 71])].into_iter().map(|op| {
        let (r, res) = req(server, op);
        tx.send(r).unwrap();
        res
    }).collect();
    drop(tx);
    let before = b.clock_reads;
    b.run(rx, -1, &std::sync::atomic::AtomicBool::new(false));
    assert_eq!((replies[0].recv().unwrap().unwrap().bytes, replies[1].recv().unwrap().unwrap().value, st.lock().unwrap().sent.len(), b.clock_reads - before), (vec![1; 18], 71, 1, 22));
}

// --- Local repair & resource rejection tests (folded from runtime_local_repair_tests.rs) ---

#[cfg(feature = "packet-test")]
#[test]
fn local_repair_and_resource_rejection_retries_and_deadlines() {
    let lr_pkt = |a: &mut Owner, at: u64, ack: u32, syn: bool, blocks: &[(u32, u32)], payload: &[u8], seq: u32| {
        a.test_now = Some(at);
        let mut opts = if syn { vec![2, 4, 3, 232, 4, 2, 1, 1, 1, 3, 3, 7] } else { vec![] };
        if !blocks.is_empty() {
            opts.extend_from_slice(&[1, 1, 5, (2 + 8 * blocks.len()) as u8]);
            for (lo, hi) in blocks { opts.extend_from_slice(&lo.to_be_bytes()); opts.extend_from_slice(&hi.to_be_bytes()); }
        }
        ipv4_tcp(Ipv4Addr::new(10, 73, 0, 3), Ipv4Addr::new(10, 73, 0, 2), ntcp::wire::Header {
            source_port: 2000, destination_port: 1000, sequence: if syn { 0 } else { seq }, acknowledgment: ack,
            flags: if syn { ntcp::wire::SYN } else { ntcp::wire::ACK }, window: if syn { 32792 } else { 320 }, urgent_pointer: 0,
        }, &opts, payload)
    };
    let local = Ipv4Addr::new(10, 73, 0, 2);
    let cfg = crate::packet_profile::config(crate::packet_profile::Profile::Upstream(Default::default()));
    let mut a = Owner::with_config(local, (local, 24), [2; 32], None, cfg).unwrap();
    a.test_now = Some(0);
    let st = attach(&mut a, 0);
    a.enable_egress(2, None).unwrap();
    let l = new(&mut a, SOCK_NONBLOCK);
    a.execute(l, Op::Bind("10.73.0.2:1000".parse().unwrap())).unwrap();
    a.execute(l, Op::Listen(1)).unwrap();
    let p = lr_pkt(&mut a, 0, 0, true, &[], &[], 1);
    ingress(&mut a, &st, &p); a.service_egress().unwrap();
    let f = st.lock().unwrap().sent.pop_front().unwrap();
    let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(&f).unwrap().payload, false).unwrap();
    let base = ntcp::wire::parse(ip.ip, ip.payload).unwrap().header.sequence.wrapping_add(1);
    let p = lr_pkt(&mut a, 20_000, base, false, &[], &[], 1);
    ingress(&mut a, &st, &p);
    let s = a.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    let id = connection(&a, s);
    a.execute(s, Op::Write(vec![7; 10_000])).unwrap(); a.service_egress().unwrap();
    assert_eq!(st.lock().unwrap().sent.len(), 10);
    st.lock().unwrap().sent.clear();
    for blks in [&[(9000u32, 10000u32)][..], &[(3000, 4000), (9000, 10000)][..]] {
        let blks: Vec<_> = blks.iter().map(|(l, r)| (base.wrapping_add(*l), base.wrapping_add(*r))).collect();
        let p = lr_pkt(&mut a, 40_000, base, false, &blks, &[], 1);
        ingress(&mut a, &st, &p);
    }
    let p = lr_pkt(&mut a, 40_000, base.wrapping_add(10000), false, &[], &[], 1);
    ingress(&mut a, &st, &p);
    assert_eq!(a.endpoint.transport_info(id).unwrap().cwnd, 18_000);
    a.test_now = Some(65_000); a.execute(s, Op::Write(vec![8; 2000])).unwrap(); a.service_egress().unwrap();
    assert_eq!(st.lock().unwrap().sent.len(), 2);
    st.lock().unwrap().sent.clear();
    let p = lr_pkt(&mut a, 85_000, base.wrapping_add(10000), false, &[(base.wrapping_add(11000), base.wrapping_add(12000))], &[], 1);
    ingress(&mut a, &st, &p);
    a.test_now = Some(90_000); a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    let before = a.endpoint.transport_info(id).unwrap();
    assert_eq!((before.cwnd, before.ssthresh), (1000, 2000));
    st.lock().unwrap().reject = true;
    let calls = st.lock().unwrap().output_calls;
    a.service_egress().unwrap();
    let info = a.execute(s, Op::Transport(1)).unwrap().bytes;
    assert!(st.lock().unwrap().output_calls == calls + 1 && st.lock().unwrap().sent.is_empty() && !a.endpoint.is_output_reserved(id));
    assert!((u32::from_ne_bytes(info[36..40].try_into().unwrap()), &info[148..152], &info[220..224]) == (0, &20_000u32.to_ne_bytes()[..], &2u32.to_ne_bytes()[..]));
    assert!(a.endpoint.transport_info(id).unwrap().retransmitted == 0 && a.output_wait() > std::time::Duration::ZERO);
    let p = lr_pkt(&mut a, 95_000, base.wrapping_add(10000), false, &[(base.wrapping_add(11000), base.wrapping_add(12000))], &[9; 1000], 1);
    ingress(&mut a, &st, &p);
    let after = a.endpoint.transport_info(id).unwrap();
    let m = a.execute(s, Op::Transport(1)).unwrap().bytes;
    assert!((after.delivered_segments, after.cwnd, after.unacked, after.sacked, after.lost) == (before.delivered_segments, before.cwnd, 2, 1, 1));
    assert!((&m[148..152], &m[220..224], a.execute(s, Op::Read(1000)).unwrap().bytes) == (&20_000u32.to_ne_bytes()[..], &2u32.to_ne_bytes()[..], vec![9; 1000]));
    let calls = st.lock().unwrap().output_calls;
    a.service_egress().unwrap();
    assert!(st.lock().unwrap().output_calls == calls + 1 && !a.endpoint.is_output_reserved(id) && a.endpoint.transport_info(id).unwrap().retransmitted == 0);
    let p = lr_pkt(&mut a, 95_500, base.wrapping_add(10000), false, &[(base.wrapping_add(11000), base.wrapping_add(12000))], &[6; 1000], 1001);
    ingress(&mut a, &st, &p);
    assert_eq!(a.execute(s, Op::Read(1000)).unwrap().bytes, vec![6; 1000]);
    st.lock().unwrap().reject = false; a.test_now = Some(96_000); a.service_egress().unwrap();
    let fin = a.endpoint.transport_info(id).unwrap();
    assert!(!st.lock().unwrap().sent.is_empty() && fin.retransmitted == 1 && !a.endpoint.is_output_reserved(id) && fin.recovery);

    // Fresh resource rejection retries every 500ms up to USER_TIMEOUT without holding writes or network backoff.
    let ut_pair = |io_to: u64, reject: bool| {
        let (mut a, _, s, _, st) = pmtud_pair(None);
        a.test_now = Some(200_000);
        a.execute(s, Op::Set(IPPROTO_TCP, TCP_USER_TIMEOUT, 3000)).unwrap();
        a.enable_egress(2, None).unwrap();
        a.reservation_timeout_us = io_to;
        { let mut m = st.lock().unwrap(); m.reject = reject; m.block = !reject; m.sent.clear(); }
        (a, s, st)
    };
    for io_to in [1_000_000, 4_000_000] {
        let (mut a, s, st) = ut_pair(io_to, true);
        let (cid, c0) = (connection(&a, s), st.lock().unwrap().output_calls);
        assert_eq!(wr(&mut a, s, vec![7; 24]), 24);
        a.service_egress().unwrap();
        let i0 = tinfo(&a, cid);
        assert!(!a.endpoint.is_output_reserved(cid) && !a.command_held(s, &Op::Write(vec![9; 24])) && (i0.unacked, i0.notsent_bytes, i0.resource_probes) == (0, 24, 0));
        let (mut obs, mut appended, mut closed) = (Vec::new(), false, false);
        for _ in 0..32 {
            let at = a.endpoint.next_deadline().unwrap();
            a.test_now = Some(at); a.endpoint.on_timeout(at, BUDGET).unwrap(); a.expire_egress(at).unwrap(); a.events();
            if a.endpoint.state(cid) == Ok(ntcp::State::Closed) { closed = true; break; }
            let cnt = tinfo(&a, cid).resource_probes;
            if obs.last().is_none_or(|&(_, p)| p != cnt) && cnt != 0 { obs.push((at, cnt)); }
            a.service_egress().unwrap();
            assert!(st.lock().unwrap().output_calls - c0 == cnt as usize + 1 && !a.endpoint.is_output_reserved(cid) && st.lock().unwrap().sent.is_empty());
            if cnt != 0 && !appended { assert_eq!(wr(&mut a, s, vec![9; 24]), 24); appended = true; }
            let i = tinfo(&a, cid);
            assert_eq!((i.unacked, i.rto_backoff, i.retransmitted), (0, 0, 0));
        }
        assert!(closed && obs.len() == 6 && a.now() == obs[0].0 + 3_000_000 && a.sockets[&s].error == ETIMEDOUT);
        for (i, &(at, cnt)) in obs.iter().enumerate() { assert_eq!((cnt, at), (i as u32 + 1, obs[0].0 + i as u64 * 500_000)); }
        let i = tinfo(&a, cid);
        assert!((i.resource_probes, st.lock().unwrap().output_calls - c0, i.rto_backoff) == (6, 7, 0) && a.execute(s, Op::Write(vec![9; 24])).err() == Some(ETIMEDOUT));
    }

    // Held output obeys earliest of USER_TIMEOUT or io_timeout; fresh resource retry resumes once with all queued data.
    for io_to in [1_000_000, 3_000_000, 4_000_000] {
        let (mut a, s, _) = ut_pair(io_to, false);
        let cid = connection(&a, s);
        wr(&mut a, s, vec![7; 24]); a.service_egress().unwrap();
        let exp = a.now() + io_to.min(3_000_000);
        a.test_now = Some(exp - 1); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); a.expire_egress(a.now()).unwrap();
        assert_eq!(a.endpoint.state(cid), Ok(ntcp::State::Established));
        a.test_now = Some(exp); a.expire_egress(exp).unwrap(); a.events();
        assert!(a.endpoint.state(cid) == Ok(ntcp::State::Closed) && !a.endpoint.is_output_reserved(cid));
        assert_eq!((a.sockets[&s].error, tinfo(&a, cid).resource_probes), (if io_to < 3_000_000 { ECONNABORTED } else { ETIMEDOUT }, 0));
    }

    let (mut a, s, st) = ut_pair(1_000_000, true);
    let cid = connection(&a, s);
    wr(&mut a, s, vec![7; 24]); a.service_egress().unwrap();
    for _ in 0..8 {
        let at = a.endpoint.next_deadline().unwrap();
        a.test_now = Some(at); a.endpoint.on_timeout(at, BUDGET).unwrap(); a.service_egress().unwrap();
        if tinfo(&a, cid).resource_probes == 1 { break; }
    }
    assert_eq!(tinfo(&a, cid).resource_probes, 1);
    wr(&mut a, s, vec![9; 24]);
    st.lock().unwrap().reject = false;
    for _ in 0..8 {
        let at = a.endpoint.next_deadline().unwrap();
        a.test_now = Some(at); a.endpoint.on_timeout(at, BUDGET).unwrap(); a.service_egress().unwrap();
        if !st.lock().unwrap().sent.is_empty() { break; }
    }
    {
        let io = st.lock().unwrap();
        let ip = ntcp_ip::parse(ntcp_ethernet::parse_ethernet(io.sent.front().unwrap()).unwrap().payload, false).unwrap();
        assert!(io.sent.len() == 1 && ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload == [&[7u8; 24][..], &[9u8; 24][..]].concat());
    }
    let info = tinfo(&a, cid);
    assert!((info.resource_probes, info.rto_backoff, info.notsent_bytes, info.unacked) == (2, 0, 0, 1) && !a.endpoint.is_output_reserved(cid));
}
