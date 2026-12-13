// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::packet_profile::Profile;
use crate::packet_test::Options;
use crate::runtime::tests::new;
use crate::test_support::{icmp4_error, ipv4_tcp};

pub(crate) fn owner(last: u8, profile: Profile, capacity: usize) -> Owner {
    let mut o = Owner::packet_with_options((Ipv4Addr::new(192, 0, 2, last), profile), Options { queue_capacity: capacity, egress_capacity: 2 }).unwrap();
    o.test_now = Some(1000); assert!(o.egress.is_some() && o.packets.as_ref().unwrap().layer() == ntcp_io::PacketLayer::Ip); o
}
pub(crate) fn receive(owner: &mut Owner) { owner.receive_batch(&mut vec![0; 65535]).unwrap(); owner.events(); }
pub(crate) fn exchange(a: &mut Owner, b: &mut Owner) {
    for _ in 0..16 {
        for rev in [false, true] {
            let (from, to) = if rev { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
            receive(from); from.service_egress().unwrap();
            while let Ok(p) = from.execute(0, Op::Capture(65535)) { to.execute(0, Op::Inject(p.bytes)).unwrap(); receive(to); }
        }
    }
}
pub(crate) fn pair(profile: Profile, capacity: usize) -> (Owner, Owner, [u64; 2], [u64; 2]) { pair_with_owner(owner(1, profile, capacity)) }
fn pair_with_owner(mut a: Owner) -> (Owner, Owner, [u64; 2], [u64; 2]) {
    let mut b = owner(2, Profile::Pipeline, 128); let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(2)).unwrap();
    let (mut cs, mut ss) = ([0; 2], [0; 2]);
    for i in 0..2 {
        cs[i] = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(cs[i], Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b); ss[i] = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    }
    (a, b, cs, ss)
}
pub(crate) fn cid(owner: &Owner, fd: u64) -> ConnectionId { let Handle::Connection(id) = owner.sockets[&fd].handle else { panic!() }; id }
pub(crate) fn segment(bytes: &[u8]) -> ntcp::wire::Segment<'_> { let p = ntcp_ip::parse(bytes, false).unwrap(); ntcp::wire::parse(p.ip, p.payload).unwrap() }
pub(crate) fn ptb_pair(capacity: usize) -> (Owner, Owner, [u64; 2], [u64; 2]) {
    let mut a = owner(1, Profile::PipelineGso, capacity);
    let mut cfg = crate::packet_profile::config(Profile::PipelineGso); cfg.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
    a.replace_packet_endpoint(cfg).unwrap(); a.enable_egress(2, crate::packet_profile::gso(Profile::PipelineGso)).unwrap();
    pair_with_owner(a)
}
pub(crate) fn ptb_checksums(b: &mut [u8]) {
    b[10..12].fill(0); let ip_sum = ntcp_ip::checksum(&b[..20]); b[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    b[22..24].fill(0); let icmp_sum = ntcp_icmp::checksum(&b[20..]); b[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
}
pub(crate) fn ptb_frame(pkt: &[u8]) -> Vec<u8> {
    icmp4_error(Ipv4Addr::new(192, 0, 2, 254), Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), 3, 4, 1200, &pkt[..28])
}
pub(crate) fn path_mtu(a: &Owner, fd: u64) -> u32 { a.endpoint.path_mtu_info(cid(a, fd)).unwrap().unwrap().current_mtu }
fn capture(o: &mut Owner) -> Vec<u8> { o.service_egress().unwrap(); o.execute(0, Op::Capture(65535)).unwrap().bytes }

#[test]
fn bounded_ip_backend_capacity_gso_pacing_and_admission_retries() {
    let (mut a, mut buf) = (owner(1, Profile::Pipeline, 1), [0; 65535]);
    let bk = a.packets.as_mut().unwrap(); bk.inject(vec![1]).unwrap();
    assert_eq!((bk.inject(vec![2]), bk.receive(&mut []).unwrap_err().raw_os_error(), bk.receive(&mut buf).unwrap()), (Err(EAGAIN), Some(EMSGSIZE), Some(1)));
    let before = timestamps::realtime() / 1000;
    assert_eq!((bk.transmit(&[1, 2]).unwrap(), bk.transmit(&[3]).unwrap()), (TxOutcome::Submitted, TxOutcome::WouldBlock));
    let after = timestamps::realtime() / 1000;
    assert_eq!(a.execute(0, Op::Capture(1)).unwrap_err(), EMSGSIZE);
    let cap = a.execute(0, Op::Capture(2)).unwrap();
    assert!(cap.bytes == [1, 2] && (before..=after).contains(&(cap.stamp as u64)) && a.execute(0, Op::Capture(2)).unwrap_err() == EAGAIN);

    // Cap-1 GSO retains ordered RX; GSO matches scalar & interleaves; pacing respects deadline.
    let (mut a, mut b, cs, ss) = pair(Profile::PipelineGso, 1); let held = cid(&a, cs[0]);
    a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap(); a.service_egress().unwrap();
    assert!(a.endpoint.is_output_reserved(held) && a.execute(cs[0], Op::Write(vec![1])).unwrap_err() == EAGAIN);
    a.execute(cs[1], Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap(); b.execute(ss[0], Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    for data in [b"first".as_slice(), b"second".as_slice()] { b.execute(ss[0], Op::Write(data.to_vec())).unwrap(); a.execute(0, Op::Inject(capture(&mut b))).unwrap(); receive(&mut a); }
    for i in 0..3 { assert_eq!(segment(&a.execute(0, Op::Capture(65535)).unwrap().bytes).payload, [7; 1460]); if i < 2 { a.test_now = Some(a.now() + 1000); a.service_egress().unwrap(); } }
    receive(&mut a); assert_eq!(a.execute(cs[0], Op::Read(64)).unwrap().bytes, b"firstsecond");

    let mut runs = Vec::new();
    for profile in [Profile::Pipeline, Profile::PipelineGso] {
        let (mut a, _, cs, _) = pair(profile, 128);
        for c in cs { a.execute(c, Op::Write(vec![8; 4380])).unwrap(); } a.service_egress().unwrap();
        let pkts: Vec<_> = a.packets.as_mut().unwrap().output.drain(..).map(|(r, _)| r.bytes).collect();
        let ps: Vec<_> = pkts.iter().map(|p| segment(p).header.source_port).collect();
        assert!(pkts.len() == 6 && ps[0] != ps[1] && ps == [ps[0], ps[1], ps[0], ps[1], ps[0], ps[1]]);
        runs.push(pkts);
    }
    assert_eq!(runs[0], runs[1]);

    let (mut a, mut b, cs, ss) = pair(Profile::PipelinePacedGso, 128);
    a.execute(cs[0], Op::Write(vec![8; 1460])).unwrap(); exchange(&mut a, &mut b);
    let now = a.now() + 200_000;
    for o in [&mut a, &mut b] { o.test_now = Some(now); o.endpoint.on_timeout(now, BUDGET).unwrap(); }
    exchange(&mut a, &mut b); assert_eq!(b.execute(ss[0], Op::Read(1460)).unwrap().bytes.len(), 1460);
    a.execute(cs[0], Op::Write(vec![9; 4380])).unwrap(); a.service_egress().unwrap();
    let (first, dl) = (a.packets.as_ref().unwrap().output.len(), a.endpoint.next_deadline().unwrap());
    a.test_now = Some(dl - 1); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); a.service_egress().unwrap();
    assert_eq!(a.packets.as_ref().unwrap().output.len(), first);
    a.test_now = Some(dl); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); a.service_egress().unwrap();
    assert!(a.packets.as_ref().unwrap().output.len() > first);

    // Full deferred queue still permits Inject/Capture; Close retries EAGAIN.
    let (init_tx, init_rx) = mpsc::sync_channel(1);
    let rt = std::sync::Arc::new(Runtime::spawn(move || {
        let mut a = owner(1, Profile::Pipeline, 1);
        for port in [8080, 8081] { let fd = new(&mut a, SOCK_NONBLOCK); assert_eq!(a.execute(fd, Op::Connect(SocketAddr::new(Ipv4Addr::new(192, 0, 2, 2).into(), port))).unwrap_err(), EINPROGRESS); }
        a.service_egress().unwrap();
        let held = a.sockets.iter().find_map(|(&fd, s)| match s.handle { Handle::Connection(c) if a.endpoint.is_output_reserved(c) => Some(fd), _ => None }).unwrap();
        let (pkt, mut reps) = (a.packets.as_ref().unwrap().output.front().unwrap().0.bytes.clone(), Vec::new());
        for _ in 0..a.request_limit() { let (reply, rx) = mpsc::sync_channel(1); reps.push(rx); a.pending.push_back(Request { id: held, op: Op::Set(IPPROTO_TCP, TCP_NODELAY, 1), reply, deadline: None, send: None, closing: None }); }
        init_tx.send((pkt, reps)).unwrap(); Ok(a)
    }, true).unwrap());
    let ((pkt, _reps), w, (dtx, drx)) = (init_rx.recv().unwrap(), rt.clone(), mpsc::sync_channel(1));
    let j = std::thread::spawn(move || { assert_eq!(w.call(0, Op::New(0)).unwrap_err(), EAGAIN); w.call(0, Op::Inject(pkt)).unwrap(); dtx.send(w.call(0, Op::Capture(65535)).unwrap().bytes).unwrap(); });
    assert!(!drx.recv_timeout(std::time::Duration::from_secs(2)).unwrap().is_empty()); rt.stop(); j.join().unwrap();

    let (tx, reqs) = mpsc::sync_channel::<Request>(1);
    let wake = unsafe { syscall(SYS_eventfd2, 0, EFD_NONBLOCK | EFD_CLOEXEC) as i32 };
    let rt = Runtime { tx, wake, family: AF_INET, io_limit: 65535, stop: Default::default(), worker: Mutex::new(None), virtual_clocks: None };
    let w = std::thread::spawn(move || { for r in [Err(EAGAIN), Ok(Reply::default())] { let req = reqs.recv().unwrap(); assert!(req.id == 42 && matches!(req.op, Op::Close)); req.reply.send(r).unwrap(); } });
    rt.call(42, Op::Close).unwrap(); w.join().unwrap();
}

#[test]
fn packet_ptb_validation_rerounding_retained_owner_and_synrecv_icmp() {
    let (mut a, _, cs, _) = ptb_pair(1); a.execute(cs[0], Op::Write(vec![7; 1460])).unwrap();
    let valid = ptb_frame(&capture(&mut a));
    for (idx, val, fix, errno) in [(10, valid[10] ^ 1, false, EINVAL), (22, valid[22] ^ 1, false, EINVAL), (30, 0, true, EINVAL), (6, 0x20, true, ENOSYS), (0, 0x46, true, ENOSYS), (9, 17, true, ENOSYS), (16, 203, true, EINVAL)] {
        let mut bad = valid.clone(); bad[idx] = val; if fix { ptb_checksums(&mut bad); }
        assert_eq!(a.execute(0, Op::Inject(bad)).unwrap_err(), errno);
    }
    for idx in [16, 44, 50, 52] {
        let mut wrong = valid.clone(); wrong[idx] ^= 0x40; if idx == 16 { wrong[40] = wrong[16]; }
        wrong[38..40].fill(0); let sum = ntcp_ip::checksum(&wrong[28..48]); wrong[38..40].copy_from_slice(&sum.to_be_bytes()); ptb_checksums(&mut wrong);
        a.execute(0, Op::Inject(wrong)).unwrap(); receive(&mut a); assert_eq!(path_mtu(&a, cs[0]), 1500);
    }
    a.execute(0, Op::Inject(valid)).unwrap(); receive(&mut a); assert_eq!((path_mtu(&a, cs[0]), path_mtu(&a, cs[1])), (1200, 1500));

    // PMTU re-rounding of send_space C vs SO_SNDBUF B + retained owner PTB + SYN-RECV soft/hard ICMP.
    let (mut a, _, cs, _) = ptb_pair(1); let (fd, id) = (cs[0], cid(&a, cs[0]));
    a.execute(fd, Op::Set(SOL_SOCKET, SO_SNDBUF, 2304)).unwrap();
    assert_eq!(a.execute(fd, Op::Write(vec![7; 10000])).unwrap().value, 3 * 1460);
    let p0 = capture(&mut a); for _ in 0..2 { a.test_now = Some(a.now() + 1000); capture(&mut a); }
    for (m, exp_space) in [(1200u16, 3480usize), (1140, 4400)] {
        let mut r = ptb_frame(&p0); r[26..28].copy_from_slice(&m.to_be_bytes()); ptb_checksums(&mut r);
        a.execute(0, Op::Inject(r)).unwrap(); receive(&mut a); assert_eq!(a.endpoint.transport_info(id).unwrap().send_space, exp_space);
    }
    assert_eq!((a.execute(fd, Op::Write(vec![7; 10000])).unwrap().value, a.execute(fd, Op::Get(SOL_SOCKET, SO_SNDBUF)).unwrap().value), (20, 4608));

    let (mut a, mut b, cs, ss) = ptb_pair(1); let held = cid(&a, cs[0]);
    a.execute(cs[0], Op::Write(vec![7; 4380])).unwrap(); let pkt = capture(&mut a); assert!(a.endpoint.is_output_reserved(held));
    a.execute(0, Op::Inject(ptb_frame(&pkt))).unwrap(); receive(&mut a);
    b.execute(ss[1], Op::Write(b"other".to_vec())).unwrap(); a.execute(0, Op::Inject(capture(&mut b))).unwrap(); receive(&mut a);
    assert_eq!((a.execute(cs[1], Op::Read(16)).unwrap().bytes, path_mtu(&a, cs[0])), (b"other".to_vec(), 1500));
    for _ in 0..2 { a.test_now = Some(a.now() + 1000); capture(&mut a); }
    receive(&mut a); assert_eq!((path_mtu(&a, cs[0]), path_mtu(&a, cs[1])), (1200, 1500));

    let (prof, local, src, dst) = (crate::packet_profile::profile("upstream,local=192.0.2.1").unwrap().1, "192.0.2.1:8080".parse().unwrap(), Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1));
    let syn_opts = [2, 4, 5, 180, 4, 2, 1, 1, 254, 12, 0xf9, 0x89, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34, 0x12, 0x34];
    for mode in ["packet", "input", "hard"] {
        let mut a = owner(1, prof, 8); let l = new(&mut a, SOCK_NONBLOCK);
        a.execute(l, Op::Bind(local)).unwrap(); a.execute(l, Op::Listen(1)).unwrap();
        a.execute(0, Op::Inject(ipv4_tcp(src, dst, ntcp::wire::Header { source_port: 50000, destination_port: 8080, sequence: 100, acknowledgment: 0, flags: ntcp::wire::SYN, window: 32792, urgent_pointer: 0 }, &syn_opts, &[0x42; 10]))).unwrap();
        receive(&mut a); let sa = capture(&mut a); let seq = segment(&sa).header.sequence;
        let mut fb = ptb_frame(&sa); fb[21] = if mode == "hard" { 3 } else { 1 }; fb[24..28].fill(0); ptb_checksums(&mut fb);
        if mode == "input" { a.input_ip(&fb, Default::default()); } else { a.execute(0, Op::Inject(fb)).unwrap(); a.receive_batch(&mut vec![0; 65535]).unwrap(); }
        a.execute(0, Op::Inject(ipv4_tcp(src, dst, ntcp::wire::Header { source_port: 50000, destination_port: 8080, sequence: 101, acknowledgment: seq.wrapping_add(1), flags: ntcp::wire::ACK, window: 32792, urgent_pointer: 0 }, &[], &[]))).unwrap();
        receive(&mut a);
        if mode == "hard" { assert_eq!(segment(&capture(&mut a)).header.flags, ntcp::wire::RST); }
        else { let acc = a.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64; assert_eq!(a.execute(acc, Op::Read(10)).unwrap().bytes, vec![0x42; 10]); }
    }
}
