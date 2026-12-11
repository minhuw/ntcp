// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::packet_profile::Profile;
use crate::packet_test::Options;
use crate::runtime::tests::new;
use crate::test_support::ipv4_tcp;

pub(crate) fn owner(last: u8, profile: Profile, capacity: usize) -> Owner {
    let mut owner = Owner::packet_with_options(
        (Ipv4Addr::new(192, 0, 2, last), profile),
        Options { queue_capacity: capacity, egress_capacity: 2 },
    )
    .unwrap();
    owner.test_now = Some(1000);
    assert!(owner.egress.is_some() && !owner.egress.as_ref().unwrap().has_held());
    assert_eq!(owner.packets.as_ref().unwrap().layer(), ntcp_io::PacketLayer::Ip);
    assert!(owner.packets.as_ref().unwrap().tcp_segmentation_capabilities().is_none());
    owner
}

pub(crate) fn receive(owner: &mut Owner) {
    owner.receive_batch(&mut vec![0; 65535]).unwrap();
    owner.events();
}

pub(crate) fn exchange(a: &mut Owner, b: &mut Owner) {
    for _ in 0..16 {
        for reverse in [false, true] {
            let (from, to) = if reverse { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
            receive(from);
            from.service_egress().unwrap();
            while let Ok(p) = from.execute(0, Op::Capture(65535)) {
                to.execute(0, Op::Inject(p.bytes)).unwrap();
                receive(to);
            }
        }
    }
}

pub(crate) fn pair(profile: Profile, capacity: usize) -> (Owner, Owner, [u64; 2], [u64; 2]) {
    pair_with_owner(owner(1, profile, capacity))
}

fn pair_with_owner(mut a: Owner) -> (Owner, Owner, [u64; 2], [u64; 2]) {
    let mut b = owner(2, Profile::Pipeline, 128);
    let listener = new(&mut b, SOCK_NONBLOCK);
    b.execute(listener, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap();
    b.execute(listener, Op::Listen(2)).unwrap();
    let (mut clients, mut servers) = ([0; 2], [0; 2]);
    for i in 0..2 {
        clients[i] = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(clients[i], Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b);
        servers[i] = b.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    }
    (a, b, clients, servers)
}

pub(crate) fn cid(owner: &Owner, fd: u64) -> ConnectionId {
    let Handle::Connection(id) = owner.sockets[&fd].handle else { panic!() };
    id
}

pub(crate) fn segment(bytes: &[u8]) -> ntcp::wire::Segment<'_> {
    let p = ntcp_ip::parse(bytes, false).unwrap();
    ntcp::wire::parse(p.ip, p.payload).unwrap()
}

pub(crate) fn ptb_pair(capacity: usize) -> (Owner, Owner, [u64; 2], [u64; 2]) {
    let mut a = owner(1, Profile::PipelineGso, capacity);
    let mut config = crate::packet_profile::config(Profile::PipelineGso);
    config.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
    a.replace_packet_endpoint(config).unwrap();
    a.enable_egress(2, crate::packet_profile::gso(Profile::PipelineGso)).unwrap();
    pair_with_owner(a)
}

pub(crate) fn ptb_checksums(bytes: &mut [u8]) {
    bytes[10..12].fill(0);
    let ip_sum = ntcp_ip::checksum(&bytes[..20]);
    bytes[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    bytes[22..24].fill(0);
    let icmp_sum = ntcp_icmp::checksum(&bytes[20..]);
    bytes[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
}

pub(crate) fn ptb_frame(packet: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 56];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&56u16.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 1;
    bytes[12..16].copy_from_slice(&[192, 0, 2, 254]);
    bytes[16..20].copy_from_slice(&packet[12..16]);
    bytes[20..22].copy_from_slice(&[3, 4]);
    bytes[26..28].copy_from_slice(&1200u16.to_be_bytes());
    bytes[28..].copy_from_slice(&packet[..28]);
    ptb_checksums(&mut bytes);
    bytes
}

pub(crate) fn path_mtu(a: &Owner, fd: u64) -> u32 {
    a.endpoint.path_mtu_info(cid(a, fd)).unwrap().unwrap().current_mtu
}

fn capture(o: &mut Owner) -> Vec<u8> {
    o.service_egress().unwrap();
    o.execute(0, Op::Capture(65535)).unwrap().bytes
}

#[test]
fn bounded_ip_backend_capacity_gso_and_pacing_deadlines() {
    // Bounded queue + acceptance timestamp.
    let mut a = owner(1, Profile::Pipeline, 1);
    let mut buf = [0; 65535];
    let bk = a.packets.as_mut().unwrap();
    bk.inject(vec![1]).unwrap();
    assert_eq!((bk.inject(vec![2]), bk.receive(&mut []).unwrap_err().raw_os_error()), (Err(EAGAIN), Some(EMSGSIZE)));
    assert_eq!((bk.receive(&mut buf).unwrap(), buf[0]), (Some(1), 1));
    let before = timestamps::realtime() / 1000;
    assert_eq!((bk.transmit(&[1, 2]).unwrap(), bk.transmit(&[3]).unwrap()), (TxOutcome::Submitted, TxOutcome::WouldBlock));
    let after = timestamps::realtime() / 1000;
    assert_eq!(a.execute(0, Op::Capture(1)).unwrap_err(), EMSGSIZE);
    std::thread::sleep(std::time::Duration::from_millis(2));
    let cap = a.execute(0, Op::Capture(2)).unwrap();
    assert!(cap.bytes == [1, 2] && (before..=after).contains(&(cap.stamp as u64)) && cap.stamp < (timestamps::realtime() / 1000) as i64);
    assert_eq!(a.execute(0, Op::Capture(2)).unwrap_err(), EAGAIN);

    // Capacity-1 GSO retains ordered RX and lets unrelated socket commands progress.
    let (mut a, mut b, clients, servers) = pair(Profile::PipelineGso, 1);
    let held = cid(&a, clients[0]);
    a.execute(clients[0], Op::Write(vec![7; 4380])).unwrap();
    a.service_egress().unwrap();
    let desc = a.endpoint.transmit_segmentation(a.egress.as_ref().unwrap().attempt(held)).unwrap();
    assert!(a.endpoint.is_output_reserved(held) && (desc.payload_len, desc.segment_payload_len) == (4380, 1460));
    assert_eq!(a.execute(clients[0], Op::Write(vec![1])).unwrap_err(), EAGAIN);
    a.execute(clients[1], Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    for data in [b"first".as_slice(), b"second".as_slice()] {
        b.execute(servers[0], Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        b.execute(servers[0], Op::Write(data.to_vec())).unwrap();
        a.execute(0, Op::Inject(capture(&mut b))).unwrap();
        receive(&mut a);
    }
    assert_eq!((a.endpoint.readable_bytes(held).unwrap(), a.packets.as_ref().unwrap().input.len()), (0, 0));
    for i in 0..3 {
        let cap = a.execute(0, Op::Capture(65535)).unwrap();
        assert_eq!(segment(&cap.bytes).payload, vec![7; 1460]);
        if i < 2 {
            assert!(a.endpoint.is_output_reserved(held));
            a.test_now = Some(a.now() + 1000);
            a.service_egress().unwrap();
        }
    }
    assert!(!a.endpoint.is_output_reserved(held));
    receive(&mut a);
    assert_eq!(a.execute(clients[0], Op::Read(64)).unwrap().bytes, b"firstsecond");

    // Software GSO segments match scalar and interleave fairly across flows.
    let mut runs = Vec::new();
    for profile in [Profile::Pipeline, Profile::PipelineGso] {
        let (mut a, _, cs, _) = pair(profile, 128);
        for c in cs { a.execute(c, Op::Write(vec![8; 4380])).unwrap(); }
        a.service_egress().unwrap();
        let pkts: Vec<_> = a.packets.as_mut().unwrap().output.drain(..).map(|(r, _)| r.bytes).collect();
        assert!(pkts.len() == 6 && pkts.iter().all(|p| p.len() == 1500 && segment(p).payload == vec![8; 1460]));
        let ports: Vec<_> = pkts.iter().map(|p| segment(p).header.source_port).collect();
        assert!(ports[0] != ports[1] && ports == [ports[0], ports[1], ports[0], ports[1], ports[0], ports[1]]);
        let (mut h, _, hcs, _) = pair(profile, 1);
        h.execute(hcs[0], Op::Write(vec![8; 4380])).unwrap();
        h.service_egress().unwrap();
        let attempt = h.egress.as_ref().unwrap().attempt(cid(&h, hcs[0]));
        assert_eq!(h.packets.as_ref().unwrap().output.len(), 1);
        assert_eq!(h.endpoint.transmit_segmentation(attempt).map(|r| (r.payload_len, r.segment_payload_len)), (profile == Profile::PipelineGso).then_some((4380, 1460)));
        runs.push(pkts);
    }
    assert_eq!(runs[0], runs[1]);

    // Pacing never submits before core deadline.
    let (mut a, mut b, cs, ss) = pair(Profile::PipelinePacedGso, 128);
    a.execute(cs[0], Op::Write(vec![8; 1460])).unwrap();
    exchange(&mut a, &mut b);
    let now = a.now() + 200_000;
    for o in [&mut a, &mut b] { o.test_now = Some(now); o.endpoint.on_timeout(now, BUDGET).unwrap(); }
    exchange(&mut a, &mut b);
    assert_eq!(b.execute(ss[0], Op::Read(1460)).unwrap().bytes.len(), 1460);
    a.execute(cs[0], Op::Write(vec![9; 4380])).unwrap();
    a.service_egress().unwrap();
    let first = a.packets.as_ref().unwrap().output.len();
    let dl = a.endpoint.next_deadline().unwrap();
    assert!(first > 0 && first <= 2 && dl > a.now());
    a.test_now = Some(dl - 1);
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    a.service_egress().unwrap();
    assert_eq!(a.packets.as_ref().unwrap().output.len(), first);
    a.test_now = Some(dl);
    a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
    a.service_egress().unwrap();
    assert!(a.packets.as_ref().unwrap().output.len() > first);
}

#[test]
fn full_deferred_commands_allow_capture_inject_and_close_retries() {
    let (init_tx, init_rx) = mpsc::sync_channel(1);
    let rt = std::sync::Arc::new(Runtime::spawn(move || {
        let mut a = owner(1, Profile::Pipeline, 1);
        for port in [8080, 8081] {
            let fd = new(&mut a, SOCK_NONBLOCK);
            assert_eq!(a.execute(fd, Op::Connect(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 2).into(), port))).unwrap_err(), EINPROGRESS);
        }
        a.service_egress().unwrap();
        let held = a.sockets.iter().find_map(|(&fd, s)| match s.handle { Handle::Connection(c) if a.endpoint.is_output_reserved(c) => Some(fd), _ => None }).unwrap();
        let pkt = a.packets.as_ref().unwrap().output.front().unwrap().0.bytes.clone();
        let mut replies = Vec::new();
        for _ in 0..a.request_limit() {
            let (reply, rx) = mpsc::sync_channel(1);
            replies.push(rx);
            a.pending.push_back(Request { id: held, op: Op::Set(IPPROTO_TCP, TCP_NODELAY, 1), reply, deadline: None, send: None, closing: None });
        }
        init_tx.send((pkt, replies)).unwrap();
        Ok(a)
    }, true).unwrap());
    let (pkt, _replies) = init_rx.recv().unwrap();
    let w = rt.clone();
    let (done_tx, done_rx) = mpsc::sync_channel(1);
    let join = std::thread::spawn(move || {
        assert_eq!(w.call(0, Op::New(0)).unwrap_err(), EAGAIN);
        w.call(0, Op::Inject(pkt)).unwrap();
        done_tx.send(w.call(0, Op::Capture(65535)).unwrap().bytes).unwrap();
    });
    let res = done_rx.recv_timeout(std::time::Duration::from_secs(2));
    rt.stop();
    join.join().unwrap();
    assert!(!res.unwrap().is_empty());

    // Close retries full admission instead of leaking fd.
    let (tx, reqs) = mpsc::sync_channel::<Request>(1);
    let wake = unsafe { syscall(SYS_eventfd2, 0, EFD_NONBLOCK | EFD_CLOEXEC) as i32 };
    let rt = Runtime { tx, wake, family: AF_INET, io_limit: 65535, stop: Default::default(), worker: Mutex::new(None) };
    let worker = std::thread::spawn(move || {
        for r in [Err(EAGAIN), Ok(Reply::default())] {
            let req = reqs.recv().unwrap();
            assert!(req.id == 42 && matches!(req.op, Op::Close));
            req.reply.send(r).unwrap();
        }
    });
    rt.call(42, Op::Close).unwrap();
    worker.join().unwrap();
}

#[test]
fn packet_ptb_validation_rerounding_retained_owner_and_tuple_checks() {
    let (mut a, _, cs, _) = ptb_pair(1);
    a.execute(cs[0], Op::Write(vec![7; 1460])).unwrap();
    let pkt = capture(&mut a);
    let valid = ptb_frame(&pkt);
    assert_eq!(ntcp_icmp::decode_icmp(&valid).unwrap().kind, ntcp_icmp::FeedbackKind::PacketTooBig);
    assert_eq!(crate::packet_profile::parse_frame(&valid).unwrap_err(), ENOSYS);
    for (idx, val, fix, errno) in [
        (10, valid[10] ^ 1, false, EINVAL), (22, valid[22] ^ 1, false, EINVAL),
        (30, 0, true, EINVAL), (48, 0, true, EINVAL), (6, 0x20, true, ENOSYS),
        (6, 0x80, true, ENOSYS), (7, 1, true, ENOSYS), (34, 0x20, true, EINVAL),
        (2, 1, true, EINVAL), (0, 0x65, true, EINVAL), (0, 0x46, true, ENOSYS),
        (9, 17, true, ENOSYS), (20, 8, true, ENOSYS), (16, 203, true, EINVAL),
    ] {
        let mut bad = valid.clone();
        bad[idx] = val;
        if idx == 48 { bad[49] = 0; }
        if idx == 34 {
            bad[38..40].fill(0);
            let sum = ntcp_ip::checksum(&bad[28..48]);
            bad[38..40].copy_from_slice(&sum.to_be_bytes());
        }
        if fix { ptb_checksums(&mut bad); }
        assert_eq!(a.execute(0, Op::Inject(bad)).unwrap_err(), errno, "index {idx}");
        assert!(a.packets.as_ref().unwrap().input.is_empty());
    }
    let mut trunc = valid[..55].to_vec();
    trunc[2..4].copy_from_slice(&55u16.to_be_bytes());
    ptb_checksums(&mut trunc);
    assert_eq!(a.execute(0, Op::Inject(trunc)).unwrap_err(), EINVAL);
    // Tuple/sequence mismatch drops silently on delivery.
    for idx in [16, 44, 50, 52] {
        let mut wrong = valid.clone();
        wrong[idx] ^= 0x40;
        if idx == 16 { wrong[40] = wrong[16]; }
        wrong[38..40].fill(0);
        let sum = ntcp_ip::checksum(&wrong[28..48]);
        wrong[38..40].copy_from_slice(&sum.to_be_bytes());
        ptb_checksums(&mut wrong);
        a.execute(0, Op::Inject(wrong)).unwrap();
        receive(&mut a);
        assert_eq!((path_mtu(&a, cs[0]), path_mtu(&a, cs[1])), (1500, 1500));
    }
    a.execute(0, Op::Inject(valid.clone())).unwrap();
    assert_eq!((a.packets.as_ref().unwrap().input.len(), path_mtu(&a, cs[0]), a.execute(0, Op::Inject(valid)).unwrap_err()), (1, 1500, EAGAIN));
    receive(&mut a);
    assert_eq!((path_mtu(&a, cs[0]), path_mtu(&a, cs[1])), (1200, 1500));

    // PMTU re-rounding of send_space C vs unchanged SO_SNDBUF B.
    let (mut a, _, cs, _) = ptb_pair(1);
    let (fd, id) = (cs[0], cid(&a, cs[0]));
    a.execute(fd, Op::Set(SOL_SOCKET, SO_SNDBUF, 2304)).unwrap();
    assert_eq!(a.execute(fd, Op::Write(vec![7; 10000])).unwrap().value, 3 * 1460);
    let mut pkts = Vec::new();
    for _ in 0..3 { pkts.push(capture(&mut a)); a.test_now = Some(a.now() + 1000); }
    let blocked = a.execute(fd, Op::Ready).unwrap();
    assert_eq!(blocked.value & EPOLLOUT, 0);
    let inject_mtu = |a: &mut Owner, mtu: u16| {
        let mut r = ptb_frame(&pkts[0]);
        r[26..28].copy_from_slice(&mtu.to_be_bytes());
        ptb_checksums(&mut r);
        a.execute(0, Op::Inject(r)).unwrap();
        receive(a);
        assert_eq!(path_mtu(a, fd), u32::from(mtu));
        a.endpoint.transport_info(id).unwrap()
    };
    let info = inject_mtu(&mut a, 1200);
    assert_eq!((info.mss, info.send_space, info.send_used, a.execute(fd, Op::Write(vec![7])).unwrap_err()), (1160, 3480, 4380, EAGAIN));
    let info = inject_mtu(&mut a, 1140);
    assert_eq!((info.mss, info.send_space, info.send_used), (1100, 4400, 4380));
    let reopened = a.execute(fd, Op::Ready).unwrap();
    assert!(reopened.value & EPOLLOUT == 0 && !socket_options::edge_changed(EPOLLOUT as u32, Some(blocked.readiness_generations), reopened.readiness_generations));
    assert_eq!((a.execute(fd, Op::Write(vec![7; 10000])).unwrap().value, a.execute(fd, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value), (20, 4608));

    // Retained owner holds its own PTB without blocking other flow.
    let (mut a, mut b, cs, ss) = ptb_pair(1);
    let held = cid(&a, cs[0]);
    a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap();
    let pkt = capture(&mut a);
    assert!(a.endpoint.is_output_reserved(held));
    a.execute(0, Op::Inject(ptb_frame(&pkt))).unwrap();
    receive(&mut a);
    assert_eq!(path_mtu(&a, cs[0]), 1500);
    b.execute(ss[1], Op::Write(b"other flow".to_vec())).unwrap();
    a.execute(0, Op::Inject(capture(&mut b))).unwrap();
    receive(&mut a);
    assert_eq!((a.execute(cs[1], Op::Read(64)).unwrap().bytes, path_mtu(&a, cs[0])), (b"other flow".to_vec(), 1500));
    for _ in 0..2 { a.test_now = Some(a.now() + 1000); assert_eq!(segment(&capture(&mut a)).payload, vec![7; 1460]); }
    assert!(!a.endpoint.is_output_reserved(held));
    receive(&mut a);
    assert_eq!((path_mtu(&a, cs[0]), path_mtu(&a, cs[1])), (1200, 1500));
}

#[test]
fn icmp_synrecv_baseline_soft_errors_preserve_handshake() {
    let profile = crate::packet_profile::profile("upstream,local=192.0.2.1").unwrap().1;
    let (local, remote): (SocketAddr, SocketAddr) = ("192.0.2.1:8080".parse().unwrap(), "192.0.2.2:50000".parse().unwrap());
    let (src_ip, dst_ip) = (Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1));
    let tuple = ntcp::Tuple { local, remote };
    let syn_opts = [2, 4, 5, 180, 4, 2, 1, 1, 254, 12, 0xf9, 0x89, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34];
    for mode in ["packet-admission", "production-input", "soft-core", "hard-core-control"] {
        let mut a = owner(1, profile, 8);
        let listener = new(&mut a, SOCK_NONBLOCK);
        a.execute(listener, Op::Bind(local)).unwrap();
        a.execute(listener, Op::Listen(1)).unwrap();
        let syn = ipv4_tcp(src_ip, dst_ip, ntcp::wire::Header { source_port: 50000, destination_port: 8080, sequence: 100, acknowledgment: 0, flags: ntcp::wire::SYN, window: 32792, urgent_pointer: 0 }, &syn_opts, &[0x42; 10]);
        a.execute(0, Op::Inject(syn)).unwrap();
        receive(&mut a);
        let synack = capture(&mut a);
        let sent = segment(&synack);
        assert!(sent.header.flags == ntcp::wire::SYN | ntcp::wire::ACK && sent.header.acknowledgment == 101 && sent.payload.is_empty() && sent.options.fast_open.is_none());
        let (seq, child, now) = (sent.header.sequence, a.endpoint.connection_id(tuple).unwrap(), a.now());
        let mut wrong = tuple;
        wrong.remote.set_port(50001);
        assert!(!a.endpoint.network_error(now, wrong, seq, ntcp::NetworkError::SoftUnreachable).unwrap());
        assert!(!a.endpoint.network_error(now, tuple, seq.wrapping_add(1), ntcp::NetworkError::SoftUnreachable).unwrap());
        let mut fb = ptb_frame(&synack);
        fb[21] = 1;
        fb[24..28].fill(0);
        ptb_checksums(&mut fb);
        let hard = mode == "hard-core-control";
        match mode {
            "packet-admission" => { a.execute(0, Op::Inject(fb)).unwrap(); a.receive_batch(&mut vec![0; 65535]).unwrap(); }
            "production-input" => a.input_ip(&fb, ntcp::RxPacketTimestamps::default()),
            _ => assert!(a.endpoint.network_error(now, tuple, seq, if hard { ntcp::NetworkError::HardUnreachable } else { ntcp::NetworkError::SoftUnreachable }).unwrap()),
        }
        let mut reports = 0;
        while let Some(ev) = a.endpoint.next_event() {
            if let ntcp::Event::PassiveError { tuple: t, error, .. } = ev {
                assert_eq!((t, error), (tuple, if hard { ntcp::NetworkError::HardUnreachable } else { ntcp::NetworkError::SoftUnreachable }));
                reports += 1;
            }
        }
        assert_eq!(reports, 1);
        a.service_egress().unwrap();
        assert_eq!(a.execute(0, Op::Capture(65535)).unwrap_err(), EAGAIN);
        let ack = ipv4_tcp(src_ip, dst_ip, ntcp::wire::Header { source_port: 50000, destination_port: 8080, sequence: 101, acknowledgment: seq.wrapping_add(1), flags: ntcp::wire::ACK, window: 32792, urgent_pointer: 0 }, &[], &[]);
        a.execute(0, Op::Inject(ack)).unwrap();
        receive(&mut a);
        if hard {
            let rst = capture(&mut a);
            assert_eq!((segment(&rst).header.flags, segment(&rst).header.sequence), (ntcp::wire::RST, seq.wrapping_add(1)));
            assert_eq!(a.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap_err(), EAGAIN);
        } else {
            assert_eq!(a.endpoint.state(child).unwrap(), State::Established);
            let acc = a.execute(listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            assert_eq!((cid(&a, acc), a.execute(acc, Op::Read(10)).unwrap().bytes), (child, vec![0x42; 10]));
        }
    }
}
