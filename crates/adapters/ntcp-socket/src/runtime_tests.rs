// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::run_child;
use crate::timestamping as ts;
use ntcp_clock::TransportSample;

#[path = "large_write_tests.rs"]
mod large_write_tests;
#[path = "timestamp_tests.rs"]
mod timestamp_tests;

use large_write_tests::{advance, logical_request};
use timestamp_tests::{timestamp_records, timestamp_set};

fn owner(last: u8) -> Owner {
    owner_with_config(last, SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, last)).tcp)
}

fn owner_with_config(last: u8, config: EndpointConfig) -> Owner {
    let local = Ipv4Addr::new(10, 73, 0, last);
    Owner::with_config(local, (Ipv4Addr::new(10, 73, 0, 1), 24), [last; 32], None, config).unwrap()
}

pub(super) fn new(o: &mut Owner, flags: i32) -> u64 {
    o.execute(0, Op::New(flags)).unwrap().value as u64
}

fn cid_of(o: &Owner, id: u64) -> ConnectionId {
    let Handle::Connection(cid) = o.sockets[&id].handle else { panic!("not a connection") };
    cid
}

pub(super) fn ip_packet(owner: &Owner, tx: ntcp::Transmit, tcp: &[u8]) -> Vec<u8> {
    let header = crate::ip::header_len(tx.ip.source);
    let mut packet = vec![0; header + tcp.len()];
    packet[header..].copy_from_slice(tcp);
    let n = crate::ip::encode(&mut packet, tx, &[], (owner.now() / 1000) as u32, tx.len).unwrap();
    packet.truncate(n);
    packet
}

pub(super) fn poll_packet(owner: &mut Owner) -> Option<Vec<u8>> {
    let header = crate::ip::header_len(owner.local);
    let mut tcp = vec![0; owner.output_packet_len() - header];
    let pair = ClockPair::sample(owner).unwrap();
    let tx = owner.endpoint.poll_transmit(owner.now(), &mut tcp, BUDGET).unwrap().packet?;
    let packet = ip_packet(owner, tx, &tcp[..tx.len]);
    owner.timestamp_packet(tx.tx_timestamp, &packet);
    owner.drain_timestamps(pair);
    Some(packet)
}

pub(super) fn pump(a: &mut Owner, b: &mut Owner) {
    for _ in 0..32 {
        let mut progress = false;
        for reverse in [false, true] {
            let (from, to) = if reverse { (&mut *b, &mut *a) } else { (&mut *a, &mut *b) };
            for _ in 0..32 {
                let mut bytes = [0u8; 1480];
                let pair = ClockPair::sample(from).unwrap();
                let Some(p) = from.endpoint.poll_transmit(from.now(), &mut bytes, 32).unwrap().packet else {
                    break;
                };
                let frame = ip_packet(from, p, &bytes[..p.len]);
                from.timestamp_packet(p.tx_timestamp, &frame);
                from.drain_timestamps(pair);
                from.software_transmitted(p.tx_timestamp, timestamps::realtime());
                to.input(to.now(), p.ip, p.dscp << 2 | p.ecn, &bytes[..p.len]).unwrap();
                progress = true;
            }
            from.events();
            to.events();
        }
        if !progress {
            break;
        }
    }
}

pub(super) fn pair() -> (Owner, Owner, u64, u64, u64) {
    let (mut a, mut b) = (owner(2), owner(3));
    let listen = new(&mut b, SOCK_NONBLOCK);
    b.execute(listen, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(listen, Op::Listen(16)).unwrap();
    let client = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(client, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    assert_eq!(a.execute(client, Op::Ready).unwrap().value & EPOLLOUT, 0);
    pump(&mut a, &mut b);
    assert_ne!(b.execute(listen, Op::Ready).unwrap().value & EPOLLIN, 0);
    let server = b.execute(listen, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    (a, b, client, server, listen)
}

fn pipe_pair() -> ([i32; 2], [i32; 2]) {
    let (mut src, mut stg) = ([-1; 2], [-1; 2]);
    unsafe {
        assert_eq!(syscall(SYS_pipe2, src.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(syscall(SYS_pipe2, stg.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
    }
    (src, stg)
}

fn pipe_queued(fd: i32) -> i32 {
    let mut n = 0i32;
    assert_eq!(unsafe { syscall(SYS_ioctl, fd, FIONREAD, &mut n) }, 0);
    n
}

pub(super) mod pacing_tests {
    use super::*;

    fn paced_owner(last: u8) -> Owner {
        let local = Ipv4Addr::new(10, 73, 0, last);
        let mut config = SocketConfig::new("test", local);
        config.tcp.connection.pacing = Some(ntcp::PacingConfig { initial_window_burst: false, ..Default::default() });
        let mut o = Owner::with_config(local, (Ipv4Addr::new(10, 73, 0, 1), 24), [last; 32], None, config.tcp).unwrap();
        o.test_now = Some(1_000);
        o
    }

    pub(crate) fn paced_pair() -> (Owner, Owner, u64, u64, u64) {
        let (mut a, mut b) = (paced_owner(2), paced_owner(3));
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(16)).unwrap();
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        pump(&mut a, &mut b);
        let s = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        (a, b, c, s, l)
    }

    pub(crate) fn pacing_tick(a: &mut Owner, b: &mut Owner) {
        let now = [a.endpoint.next_deadline(), b.endpoint.next_deadline()].into_iter().flatten().min().expect("queued work needs wakeup");
        assert!(now > a.now(), "deadline busy-spin at {}: {now}", a.now());
        for o in [&mut *a, &mut *b] {
            o.test_now = Some(now);
            o.endpoint.on_timeout(now, BUDGET).unwrap();
        }
        pump(a, b);
    }

    #[test]
    fn pacing_production_config_transfers_idles_and_half_closes_without_prr() {
        assert!(!ntcp::ConnectionConfig::default().prr);
        let (mut a, mut b, client, server, listener) = paced_pair();
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        let data: Vec<u8> = (0..44 * 1460).map(|n| n as u8).collect();
        for round in 0..2 {
            if round == 1 {
                let now = a.now() + 10_000_000;
                for o in [&mut a, &mut b] { o.test_now = Some(now); o.endpoint.on_timeout(now, BUDGET).unwrap(); }
                pump(&mut a, &mut b);
            }
            assert_eq!(a.execute(client, Op::Write(data.clone())).unwrap().value as usize, data.len());
            pump(&mut a, &mut b);
            let mut recvd = b.execute(server, Op::Read(BYTES)).unwrap().bytes;
            assert!(!recvd.is_empty() && recvd.len() <= 2 * 1460);
            for _ in 0..512 {
                if recvd.len() == data.len() { break; }
                pacing_tick(&mut a, &mut b);
                if let Ok(r) = b.execute(server, Op::Read(BYTES)) { recvd.extend(r.bytes); }
            }
            assert_eq!(recvd, data);
            let cid = cid_of(&a, client);
            for _ in 0..32 {
                if a.endpoint.transport_info(cid).unwrap().unacked == 0 { break; }
                pacing_tick(&mut a, &mut b);
            }
            assert_eq!(a.endpoint.transport_info(cid).unwrap().unacked, 0);
        }
        a.execute(client, Op::Write(vec![7; 8000])).unwrap();
        a.execute(client, Op::Shutdown(SHUT_WR)).unwrap();
        let (mut tail, mut eof) = (Vec::new(), false);
        for _ in 0..512 {
            pump(&mut a, &mut b);
            match b.execute(server, Op::Read(BYTES)) {
                Ok(r) if r.bytes.is_empty() => { eof = true; break; }
                Ok(r) => tail.extend(r.bytes),
                Err(EAGAIN) => {}
                Err(e) => panic!("read: {e}"),
            }
            pacing_tick(&mut a, &mut b);
        }
        assert!(eof && tail == vec![7; 8000]);
        b.execute(server, Op::Write(b"done".to_vec())).unwrap();
        b.execute(server, Op::Shutdown(SHUT_WR)).unwrap();
        pump(&mut a, &mut b);
        assert_eq!(a.execute(client, Op::Read(BYTES)).unwrap().bytes, b"done");
        assert!(a.execute(client, Op::Read(BYTES)).unwrap().bytes.is_empty());
        a.execute(client, Op::Close).unwrap();
        b.execute(server, Op::Close).unwrap();
        b.execute(listener, Op::Close).unwrap();
    }

    #[test]
    fn typed_core_settings_and_packet_profile_defaults() {
        let local = Ipv4Addr::new(10, 73, 0, 2);
        let mut config = SocketConfig::new("test", local);
        config.tcp.dscp = 11;
        config.tcp.hop_limit = 33;
        let c = &mut config.tcp.connection;
        (c.send_capacity, c.receive_capacity, c.mss, c.nagle, c.user_timeout_us) = (32768, 16384, 1200, false, 8_765_432);
        c.keepalive = Some(ntcp::KeepaliveConfig { idle_us: 5_000_000, interval_us: 2_000_000, probes: 3, send_garbage: false });
        c.pacing = Some(ntcp::PacingConfig { rate_gain_percent: 150, max_bytes_per_second: Some(1200), max_burst_segments: 1, initial_window_burst: true });
        config.validate().unwrap();
        let mut a = Owner::with_config(local, (local, 24), [2; 32], None, config.tcp).unwrap();
        let mut b = owner(3);
        (a.test_now, b.test_now) = (Some(1000), Some(1000));
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();
        let cl = new(&mut a, SOCK_NONBLOCK);
        for (lvl, opt, exp) in [
            (SOL_SOCKET, SO_SNDBUF, 32768), (SOL_SOCKET, SO_RCVBUF, 32768), (SOL_SOCKET, SO_KEEPALIVE, 1),
            (IPPROTO_TCP, TCP_NODELAY, 1), (IPPROTO_TCP, TCP_KEEPIDLE, 5), (IPPROTO_TCP, TCP_KEEPINTVL, 2),
            (IPPROTO_TCP, TCP_KEEPCNT, 3), (IPPROTO_IP, IP_TOS, 44), (IPPROTO_TCP, TCP_USER_TIMEOUT, 0),
        ] {
            assert_eq!(a.execute(cl, Op::Get(lvl, opt)).unwrap().value, exp);
        }
        assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let mut bytes = [0; 1480];
        let syn = a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap().packet.unwrap();
        assert_eq!((syn.dscp, syn.hop_limit), (11, 33));
        b.input(b.now(), syn.ip, syn.dscp << 2 | syn.ecn, &bytes[..syn.len]).unwrap();
        pump(&mut a, &mut b);
        let srv = b.execute(l, Op::Accept(0)).unwrap().value as u64;
        let cid = cid_of(&a, cl);
        let info = a.endpoint.transport_info(cid).unwrap();
        assert_eq!((info.send_capacity, info.receive_capacity, info.mss), (32768, 16384, 1200));
        a.execute(cl, Op::Write(vec![42; 3600])).unwrap();
        pump(&mut a, &mut b);
        assert!(a.endpoint.transport_info(cid).unwrap().notsent_bytes > 0);
        for _ in 0..20 {
            if a.endpoint.transport_info(cid).unwrap().send_used == 0 { break; }
            pacing_tick(&mut a, &mut b);
        }
        assert_eq!((a.endpoint.transport_info(cid).unwrap().send_used, b.execute(srv, Op::Read(3600)).unwrap().bytes), (0, vec![42; 3600]));

        #[cfg(feature = "packet-test")]
        for profile in [
            crate::packet_profile::Profile::Baseline,
            crate::test_support::upstream_profile(""),
            crate::test_support::upstream_profile("ecn"),
        ] {
            let mut o = Owner::packet((local, profile)).unwrap();
            assert!(o.egress.is_some());
            (o.defaults.connection.send_capacity, o.defaults.connection.receive_capacity, o.defaults.connection.nagle, o.defaults.dscp) = (123, 456, false, 31);
            let s = o.fresh_socket(0);
            let exp = crate::packet_profile::config(profile);
            assert_eq!((s.send_capacity, s.receive_capacity, s.nodelay, s.tos), (exp.connection.send_capacity, exp.connection.receive_capacity, false, 0));
        }
    }
}

#[test]
fn clock_boottime_eio_and_suspend_samples() {
    const HALF_RANGE_US: u64 = (1 << 31) * 1_000;
    let mut a = owner(2);
    a.test_origin = 0;
    let boot = || {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) }, 0);
        t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1_000
    };
    let (before, ticks) = (boot(), a.clock().unwrap());
    assert!((before..=boot()).contains(&ticks));

    let fd = new(&mut a, SOCK_NONBLOCK);
    a.test_clock_failure = true;
    assert_eq!((a.clock(), a.execute(fd, Op::Connect("10.73.0.3:8080".parse().unwrap())).err(), a.endpoint.has_pending_output()), (Err(EIO), Some(EIO), false));
    a.test_clock_failure = false;
    a.test_now = Some(5_000);
    assert_eq!(a.clock(), Ok(5_000));

    let rt = Runtime::spawn(|| { let mut a = owner(2); a.test_clock_failure = true; Ok(a) }, false).unwrap();
    for _ in 0..2 { assert_eq!(rt.call(0, Op::New(SOCK_NONBLOCK)).err(), Some(EIO)); }

    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
    cfg.connection.timestamps = true;
    let mut a = owner_with_config(2, cfg);
    let start = a.clock().unwrap();
    a.test_now = Some(start);
    a.endpoint.on_timeout(start, BUDGET).unwrap();
    assert_eq!(a.accept_sample(TransportSample { ticks: start + HALF_RANGE_US, suspended: HALF_RANGE_US }), Ok(start + HALF_RANGE_US));
    a.endpoint.on_timeout(start + HALF_RANGE_US, BUDGET).unwrap();
    assert_eq!(a.accept_sample(TransportSample { ticks: start + 3 * HALF_RANGE_US, suspended: 1 }), Err(EIO));
    a.endpoint.on_timeout(start + HALF_RANGE_US, BUDGET).unwrap();
}

#[test]
fn route_config_management_and_reserved_output_conflict() {
    let mut cfg = SocketConfig::new("test", "10.73.0.2".parse::<IpAddr>().unwrap());
    cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
    let remote = "10.73.0.3".parse().unwrap();
    let policy = ntcp::RoutePolicy { mtu: Some(640), advertised_mss: Some(600), initial_search_low: Some(552), ..Default::default() };
    cfg.routes.push((remote, policy));
    let mut a = owner_with_config(2, cfg.tcp.clone());
    a.test_now = Some(1000);
    a.apply_socket_config(&cfg).unwrap();
    let fd = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(fd, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let id = cid_of(&a, fd);
    let mut bytes = [0; 2048];
    let p = a.endpoint.poll_transmit(1000, &mut bytes, 64).unwrap().packet.unwrap();
    assert_eq!((ntcp::wire::parse(p.ip, &bytes[..p.len]).unwrap().options.mss, a.endpoint.path_mtu_info(id).unwrap().unwrap().current_mtu), (Some(600), 640));
    a.execute(0, Op::SetDestinationRoute(remote, Some(ntcp::RoutePolicy { mtu: Some(1500), advertised_mss: Some(1460), initial_search_low: Some(552), ..Default::default() }))).unwrap();
    assert_eq!((a.endpoint.path_mtu_info(id).unwrap().unwrap().current_mtu, a.endpoint.transport_info(id).unwrap().advertised_mss), (640, 600));
    let fd2 = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(fd2, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let next = cid_of(&a, fd2);
    assert_eq!(a.endpoint.transport_info(next).unwrap().advertised_mss, 1460);
    a.endpoint.enable_output_reservations().unwrap();
    let (_, tok) = a.endpoint.poll_reserved_transmit_for(1000, next, &mut bytes, 64).unwrap();
    let before = (a.endpoint.path_mtu_info(id).unwrap(), a.endpoint.path_mtu_info(next).unwrap(), a.endpoint.destination_route(remote));
    a.test_now = Some(2000);
    assert_eq!(a.execute(0, Op::SetDestinationRoute(remote, Some(policy))).unwrap_err(), EAGAIN);
    assert_eq!((a.endpoint.path_mtu_info(id).unwrap(), a.endpoint.path_mtu_info(next).unwrap(), a.endpoint.destination_route(remote)), before);
    assert!(a.endpoint.accept_transmit(1001, tok.unwrap()).unwrap());
}

#[test]
fn sender_metadata_failure_tfo_control_and_waiter_priority() {
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
    (cfg.preallocate_connections, cfg.connection.send_capacity, cfg.connection.receive_capacity, cfg.connection.mss) = (0, 128, 1, 64);
    let mut probe = Endpoint::new(cfg.clone(), [1; 32], 0, |_| true).unwrap();
    probe.connect(0, "10.73.0.2:40000".parse().unwrap(), "10.73.0.3:8080".parse().unwrap()).unwrap();
    cfg.max_buffer_bytes = probe.buffer_bytes();
    let (mut a, mut b) = (owner_with_config(2, cfg), owner(3));
    let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(1)).unwrap();
    let id = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(id, Op::Connect("10.73.0.3:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    let cid = cid_of(&a, id);
    let (before, mut consumed) = (a.endpoint.send_progress(cid).unwrap(), false);
    assert_eq!(a.timestamp_write_from(id, cid, 128, 0, 0, |r| { consumed = true; Ok(vec![1; r]) }), Err(EAGAIN));
    assert!(!consumed && a.endpoint.send_progress(cid).unwrap() == before && a.endpoint.memory_throttled_writes() == 1);

    #[cfg(feature = "packet-test")]
    {
        let mut o = owner(2);
        for op in [Op::TimestampDefault(false), Op::TimestampDefault(true), Op::ClearFastOpenClientCache, Op::ListenerPresent(8080)] {
            assert_eq!(o.execute(0, op).err(), Some(EOPNOTSUPP));
        }
    }

    let mut o = owner(2);
    let mut sc = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2));
    sc.socket.fast_open_client_enabled = false;
    o.apply_socket_config(&sc).unwrap();
    let id = new(&mut o, SOCK_NONBLOCK);
    assert_eq!(o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap_err(), EOPNOTSUPP);
    o.execute(0, Op::SetFastOpenClientEnabled(true)).unwrap();
    assert_eq!(o.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)).unwrap().value, 0);

    let (mut a, _, client, _, _) = pair();
    a.execute(client, Op::Flags(F_SETFL, 0)).unwrap();
    let (reply, _) = mpsc::sync_channel(1);
    for _ in 0..a.request_limit() {
        let mut req = Request { id: client, op: Op::Wait(Box::new(Op::Read(1)), None), reply: reply.clone(), deadline: None, send: None, closing: None };
        assert!(!a.service(&mut req));
        a.pending.push_back(req);
    }
    let (rtx, rrx) = mpsc::sync_channel(1);
    let mut ctrl = Request { id: 0, op: Op::SetFastOpenClientEnabled(false), reply: rtx, deadline: None, send: None, closing: None };
    assert!(!a.admission_full(&ctrl) && a.service(&mut ctrl) && rrx.try_recv().unwrap().is_ok() && !a.socket_policy.fast_open_client_enabled);
}

#[test]
fn tcp_info_prefix_survives_ambiguous_data_fin_delivery() {
    use ntcp::wire::{self, ACK, FIN, SYN};
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
    (cfg.connection.sack, cfg.connection.tlp, cfg.connection.timestamps) = (true, false, false);
    let mut o = owner_with_config(2, cfg);
    o.test_now = Some(0);
    let id = new(&mut o, SOCK_NONBLOCK);
    assert_eq!(o.execute(id, Op::Connect("10.73.0.3:2000".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let cid = cid_of(&o, id);
    let mut out = [0; 2048];
    let tx = o.endpoint.poll_transmit(0, &mut out, 16).unwrap().packet.unwrap();
    let syn = wire::parse(tx.ip, &out[..tx.len]).unwrap().header;
    let base = syn.sequence.wrapping_add(1);
    let ip = ntcp::IpMetadata { source: tx.ip.destination, destination: tx.ip.source };
    let mut ack = wire::Header { source_port: syn.destination_port, destination_port: syn.source_port, sequence: 100, acknowledgment: base, flags: SYN | ACK, window: 32000, urgent_pointer: 0 };
    let feed = |o: &mut Owner, now, h, opts: &[u8]| {
        let mut b = [0; 64];
        let n = wire::encode(ip, h, opts, &[], &mut b).unwrap();
        o.endpoint.input(now, ip, &b[..n]).unwrap();
    };
    feed(&mut o, 10, ack, &[1, 1, 4, 2]);
    o.endpoint.poll_transmit(20, &mut out, 16).unwrap();
    o.test_now = Some(20);
    let full = o.execute(id, Op::Transport(1)).unwrap().bytes;
    assert_eq!(full.len(), 280);
    for req in [0, 1, 192, 193, 280, 512] {
        assert_eq!(o.execute(id, Op::TransportPrefix(1, req)).unwrap().bytes, full[..req.min(280)]);
    }
    o.endpoint.write(cid, &[0; 100]).unwrap();
    let tx = o.endpoint.poll_transmit(100, &mut out, 16).unwrap().packet.unwrap();
    assert_eq!(wire::parse(tx.ip, &out[..tx.len]).unwrap().payload.len(), 100);
    o.endpoint.shutdown(cid).unwrap();
    let tx = o.endpoint.poll_transmit(100, &mut out, 16).unwrap().packet.unwrap();
    assert!(wire::parse(tx.ip, &out[..tx.len]).unwrap().header.flags & FIN != 0);
    (ack.sequence, ack.flags) = (101, ACK);
    let mut sack = vec![5, 10];
    sack.extend_from_slice(&base.to_be_bytes());
    sack.extend_from_slice(&base.wrapping_add(100).to_be_bytes());
    sack.extend_from_slice(&[1, 1]);
    feed(&mut o, 200, ack, &sack);
    let dl = o.endpoint.next_deadline().unwrap();
    o.endpoint.on_timeout(dl, 16).unwrap();
    let tx = o.endpoint.poll_transmit(dl, &mut out, 16).unwrap().packet.unwrap();
    let retry = wire::parse(tx.ip, &out[..tx.len]).unwrap();
    assert!(retry.payload.len() == 100 && retry.header.flags & FIN != 0);
    o.test_now = Some(dl);
    let info = o.endpoint.transport_info(cid).unwrap();
    assert!(info.ledger_valid && info.delivered_segments_valid);
    let prefix = o.execute(id, Op::TransportPrefix(1, 280)).unwrap().bytes;
    assert_eq!((prefix.len(), prefix[0]), (280, 4));
    for req in [0, 1, 7, 191, 193, 280, 512] {
        assert_eq!(o.execute(id, Op::TransportPrefix(1, req)).unwrap().bytes, prefix[..req.min(280)]);
    }
    assert!(o.execute(id, Op::Transport(1)).unwrap().bytes == prefix && o.execute(id, Op::Transport(2)).unwrap().bytes.is_empty());
}

#[test]
fn errorqueue_inq_reset_readiness_and_stream_option_inheritance() {
    // Errorqueue EFAULT rollback + control truncation.
    let (mut o, _, client, _, _) = pair();
    o.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    for cap in [0usize, 1, 15, 16, 47, 48, 56] {
        let before = o.execute(client, Op::Ready).unwrap().readiness_generations[2];
        o.execute(client, Op::WriteFlags(vec![1], MSG_ZEROCOPY)).unwrap();
        let ready = o.execute(client, Op::Ready).unwrap();
        assert!(ready.value & EPOLLERR != 0 && ready.readiness_generations[2] != before);
        let mut h: msghdr = unsafe { std::mem::zeroed() };
        (h.msg_control, h.msg_controllen) = (ptr::dangling_mut::<c_void>(), 48);
        let addr = (&mut h as *mut msghdr) as usize;
        assert_eq!(o.execute(client, Op::ErrorQueueTo(addr)).unwrap_err(), EFAULT);
        assert_eq!(o.sockets[&client].completions.len(), 1);
        let mut ctrl = [0xa5u8; 64];
        (h.msg_control, h.msg_controllen) = (ctrl.as_mut_ptr().cast(), cap);
        o.execute(client, Op::ErrorQueueTo(addr)).unwrap();
        assert_eq!((h.msg_flags, h.msg_controllen), (MSG_ERRQUEUE | if cap < 48 { MSG_CTRUNC } else { 0 }, if cap < 16 { 0 } else { cap.min(48) }));
        assert!(ctrl[cap..].iter().all(|&b| b == 0xa5) && o.sockets[&client].completions.is_empty());
        assert_eq!(o.execute(client, Op::ErrorQueueTo(addr)).unwrap_err(), EAGAIN);
    }

    // Data generations, INQ, peek, EOF, and listener drain.
    let (mut a, mut b, client, server, listen) = pair();
    assert!(a.execute(client, Op::Ready).unwrap().value & EPOLLOUT != 0);
    assert_eq!((b.execute(listen, Op::Accept(0)).unwrap_err(), b.execute(listen, Op::Ready).unwrap().value & EPOLLIN, b.execute(server, Op::Read(4)).unwrap_err()), (EAGAIN, 0, EAGAIN));
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    b.execute(server, Op::Set(IPPROTO_TCP, TCP_INQ, 1)).unwrap();
    a.execute(client, Op::Write(b"abcdef".to_vec())).unwrap();
    pump(&mut a, &mut b);
    let first = b.execute(server, Op::Ready).unwrap();
    assert!(first.value & EPOLLIN != 0 && b.execute(server, Op::Ready).unwrap().readiness_generations == first.readiness_generations);
    assert_eq!((b.execute(server, Op::Inq(0)).unwrap().value, b.execute(server, Op::Inq(2)).unwrap().value), (6, 4));
    assert_eq!((b.execute(server, Op::Peek(2)).unwrap().bytes, b.execute(server, Op::Inq(0)).unwrap().value), (b"ab".to_vec(), 6));
    b.execute(server, Op::Read(2)).unwrap();
    assert_eq!(b.execute(server, Op::Ready).unwrap().readiness_generations, first.readiness_generations);
    a.execute(client, Op::Write(b"ghi".to_vec())).unwrap();
    pump(&mut a, &mut b);
    assert_ne!(b.execute(server, Op::Ready).unwrap().readiness_generations[0], first.readiness_generations[0]);
    a.execute(client, Op::Shutdown(SHUT_WR)).unwrap();
    pump(&mut a, &mut b);
    assert_eq!((b.execute(server, Op::Inq(0)).unwrap().value, b.execute(server, Op::Inq(7)).unwrap().value), (8, 1));
    assert_eq!(b.execute(server, Op::Read(32)).unwrap().bytes, b"cdefghi");
    assert_eq!((b.execute(server, Op::Read(32)).unwrap().value, b.execute(server, Op::Inq(0)).unwrap().value), (0, 1));
    assert_eq!(a.execute(client, Op::Write(vec![1])).unwrap_err(), EPIPE);
    b.execute(server, Op::Close).unwrap();
    a.execute(client, Op::Close).unwrap();
    assert_eq!(a.execute(client, Op::Ready).unwrap_err(), EBADF);

    // Reset drains payload then reports ECONNRESET once then EOF without fabricating FIN.
    for via_so_error in [false, true] {
        let (mut a, mut b, client, server, _) = pair();
        b.execute(server, Op::Set(IPPROTO_TCP, TCP_INQ, 1)).unwrap();
        a.execute(client, Op::Write(b"abcdef".to_vec())).unwrap();
        pump(&mut a, &mut b);
        a.endpoint.abort(cid_of(&a, client)).unwrap();
        pump(&mut a, &mut b);
        assert_eq!((b.execute(server, Op::Available).unwrap().value, b.execute(server, Op::Read(2)).unwrap().bytes), (6, b"ab".to_vec()));
        assert_eq!((b.execute(server, Op::Available).unwrap().value, b.execute(server, Op::Read(32)).unwrap().bytes), (4, b"cdef".to_vec()));
        assert_eq!(b.execute(server, Op::Inq(0)).unwrap().value, 0);
        if via_so_error {
            assert_eq!(b.execute(server, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, ECONNRESET);
        } else {
            assert_eq!(b.execute(server, Op::Read(1)).unwrap_err(), ECONNRESET);
        }
        assert_eq!((b.execute(server, Op::Read(1)).unwrap().value, b.execute(server, Op::Inq(0)).unwrap().value), (0, 0));
    }
    let (mut a, mut b, client, server, _) = pair();
    b.execute(server, Op::Set(IPPROTO_TCP, TCP_INQ, 1)).unwrap();
    a.execute(client, Op::Shutdown(SHUT_WR)).unwrap();
    pump(&mut a, &mut b);
    b.execute(server, Op::Shutdown(SHUT_WR)).unwrap();
    pump(&mut a, &mut b);
    assert_eq!((b.endpoint.state(cid_of(&b, server)).unwrap(), b.execute(server, Op::Read(1)).unwrap().value, b.execute(server, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, b.execute(server, Op::Inq(0)).unwrap().value), (State::Closed, 0, 0, 1));

    // Stream options inherit at child admission; refusal consumes SO_ERROR once.
    let (mut a, mut b) = (owner(2), owner(3));
    let l = new(&mut b, 0);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    for (opt, val) in [(TCP_INQ, 1), (TCP_CORK, 1), (TCP_NODELAY, 1), (TCP_NOTSENT_LOWAT, -1)] {
        b.execute(l, Op::Set(IPPROTO_TCP, opt, val)).unwrap();
    }
    b.execute(l, Op::Listen(16)).unwrap();
    let cl = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    for opt in [TCP_INQ, TCP_CORK, TCP_NODELAY, TCP_NOTSENT_LOWAT] {
        b.execute(l, Op::Set(IPPROTO_TCP, opt, 0)).unwrap();
    }
    let child = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    for (opt, val) in [(TCP_INQ, 1), (TCP_CORK, 1), (TCP_NODELAY, 1), (TCP_NOTSENT_LOWAT, -1)] {
        assert_eq!(b.execute(child, Op::Get(IPPROTO_TCP, opt)).unwrap().value, val);
    }
    let refused = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(refused, Op::Connect("10.73.0.3:12345".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    let r = a.execute(refused, Op::Ready).unwrap().value;
    assert!(r & EPOLLOUT != 0 && r & EPOLLERR != 0);
    assert_eq!((a.execute(refused, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value, a.execute(refused, Op::Get(SOL_SOCKET, SO_ERROR)).unwrap().value), (ECONNREFUSED, 0));
}

#[test]
fn lowat_global_override_blocking_send_inheritance_and_edges() {
    let lowat_pair = |default: u32| {
        let (mut a, mut b) = (owner(2), owner(3));
        a.socket_policy.notsent_lowat = default;
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(16)).unwrap();
        let c = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(c, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        pump(&mut a, &mut b);
        let s = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        (a, b, c, s)
    };

    // Independent writable edge notifications.
    let (mut a, _, client, _, _) = pair();
    let (mut g1, mut g2) = (a.execute(client, Op::Ready).unwrap().readiness_generations, a.execute(client, Op::Ready).unwrap().readiness_generations);
    for val in [4000, 4000, -1, 0] {
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, val)).unwrap();
        let r = a.execute(client, Op::Ready).unwrap();
        assert!(r.value & EPOLLOUT != 0 && socket_options::edge_changed(EPOLLOUT as u32, Some(g1), r.readiness_generations));
        g1 = r.readiness_generations;
        assert!(!socket_options::edge_changed(EPOLLOUT as u32, Some(g1), r.readiness_generations) && socket_options::edge_changed(EPOLLOUT as u32, Some(g2), r.readiness_generations));
        g2 = r.readiness_generations;
    }

    // Batch bounding before copy, hysteresis, unsent vs unacked tracking.
    let (mut a, _, client, _, _) = pair();
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_CORK, 1)).unwrap();
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4000)).unwrap();
    assert_eq!(a.execute(client, Op::WriteFlags(vec![1; 1999], MSG_MORE)).unwrap().value, 1999);
    assert_ne!(a.execute(client, Op::Ready).unwrap().value & EPOLLOUT, 0);
    assert_eq!(a.execute(client, Op::WriteFlags(vec![2], MSG_MORE)).unwrap().value, 1);
    assert_eq!(a.execute(client, Op::Ready).unwrap().value & EPOLLOUT, 0);
    let cid = cid_of(&a, client);
    let goal = send::batch_goal(&a.endpoint.transport_info(cid).unwrap());
    let tail = vec![3; goal];
    assert_eq!(a.execute(client, Op::Send(vec![(tail.as_ptr() as usize, tail.len()), (0, 1)], MSG_MORE | MSG_EOR)).unwrap().value as usize, goal - 2000);
    assert_eq!((a.execute(client, Op::Write(vec![4])).unwrap_err(), a.endpoint.transport_info(cid).unwrap().notsent_bytes), (EAGAIN, goal));
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, -1)).unwrap();
    assert_eq!(a.execute(client, Op::Write(vec![4; 20000])).unwrap().value, 20000);
    // Unsent vs unacked tracking on a fresh NODELAY connection.
    let (mut a, _, client, _, _) = pair();
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4000)).unwrap();
    assert_eq!(a.execute(client, Op::WriteFlags(vec![1; 4000], MSG_EOR)).unwrap().value, 4000);
    let blk = a.execute(client, Op::Ready).unwrap();
    assert_eq!((blk.value & EPOLLOUT, a.execute(client, Op::Write(vec![2])).unwrap_err()), (0, EAGAIN));
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, -1)).unwrap();
    let rdy = a.execute(client, Op::Ready).unwrap();
    assert!(rdy.value & EPOLLOUT != 0 && rdy.readiness_generations[1] != blk.readiness_generations[1]);
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4000)).unwrap();
    let cid = cid_of(&a, client);
    let mut pkt = [0; 65535];
    while a.endpoint.poll_transmit(a.now(), &mut pkt, 32).unwrap().packet.is_some() {}
    a.events();
    assert!(a.endpoint.transport_info(cid).unwrap().notsent_bytes == 0 && a.endpoint.transport_info(cid).unwrap().send_used == 4000 && a.execute(client, Op::Ready).unwrap().value & EPOLLOUT != 0);

    // Global lowat across all write ops + zero admission + native pipe non-consumption.
    for kind in 0..4 {
        let (mut a, mut b, client, server) = lowat_pair(4000);
        let goal = send::batch_goal(&a.endpoint.transport_info(cid_of(&a, client)).unwrap());
        let bytes = vec![7; goal + 17];
        let srcs = vec![(bytes.as_ptr() as usize, bytes.len()), (0, 1)];
        let op = match kind { 0 => Op::Write(bytes.clone()), 1 => Op::WriteFlags(bytes.clone(), MSG_MORE), 2 => Op::Send(srcs, MSG_MORE), _ => Op::SendTo(srcs, MSG_MORE, None, Some(0)) };
        assert_eq!((a.execute(client, op).unwrap().value as usize, a.execute(client, Op::Write(vec![1])).unwrap_err()), (goal, EAGAIN));
        assert_eq!(b.execute(server, Op::WriteFlags(bytes, MSG_MORE)).unwrap().value, (goal + 17) as i32);
        for (raw, ok) in [(6000, false), (0, false), (-1, true)] {
            a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, raw)).unwrap();
            assert_eq!((a.execute(client, Op::Get(IPPROTO_TCP, TCP_NOTSENT_LOWAT)).unwrap().value, a.execute(client, Op::Ready).unwrap().value & EPOLLOUT != 0), (raw, ok));
            let res = a.execute(client, Op::WriteFlags(vec![2; 9000], MSG_MORE));
            assert!(if ok { res.unwrap().value == 9000 } else { res.unwrap_err() == EAGAIN });
        }
    }
    let (mut a, _, client, _) = lowat_pair(0);
    let cid = cid_of(&a, client);
    assert_eq!((a.execute(client, Op::Ready).unwrap().value & EPOLLOUT, a.execute(client, Op::Send(vec![(0, 1)], 0)).unwrap_err()), (0, EAGAIN));
    assert_eq!(a.timestamp_write_from::<Vec<u8>>(client, cid, 1, 0, 0, |_| panic!("consumed at zero")).unwrap_err(), EAGAIN);
    let (src, stg) = pipe_pair();
    let _fds: Vec<_> = src.into_iter().chain(stg).map(Retained).collect();
    assert_eq!(unsafe { syscall(SYS_write, src[1], b"abc".as_ptr(), 3) }, 3);
    let xfer = Op::Transfer { source: src[0], staging: stg, offset: None, count: 3, flags: MSG_MORE };
    assert_eq!((a.execute(client, xfer.clone()).unwrap_err(), pipe_queued(src[0])), (EAGAIN, 3));
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 2)).unwrap();
    assert_eq!((a.execute(client, xfer.clone()).unwrap().value, a.execute(client, xfer).unwrap().value, pipe_queued(src[0])), (3, -EAGAIN, 0));

    // Blocking logical send under global lowat + single timestamp/ZC completion.
    let (mut a, mut b, client, server) = lowat_pair(4000);
    a.execute(client, Op::Set(SOL_SOCKET, SO_ZEROCOPY, 1)).unwrap();
    timestamp_set(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY | ts::OPT_ID | ts::OPT_ID_TCP);
    let goal = send::batch_goal(&a.endpoint.transport_info(cid_of(&a, client)).unwrap());
    let bytes: Vec<u8> = (0..3 * goal).map(|i| (i % 251) as u8).collect();
    let (mut req, rx) = logical_request(&mut a, client, Op::Send(vec![(bytes.as_ptr() as usize, goal + 3), (bytes[goal + 3..].as_ptr() as usize, bytes.len() - goal - 3)], MSG_ZEROCOPY | MSG_EOR));
    let (mut recvd, mut done) = (Vec::new(), false);
    for _ in 0..BUDGET + 2 {
        done = a.service(&mut req);
        if !done { assert!(a.sockets[&client].zc_next == 1 && a.sockets[&client].zc_reserved == 1 && a.sockets[&client].completions.is_empty()); }
        advance(&mut a, &mut b);
        while let Ok(p) = b.execute(server, Op::Read(BYTES)) { recvd.extend(p.bytes); }
        if done { break; }
    }
    let n = rx.try_recv().unwrap().unwrap().value as usize;
    assert!(done && n == bytes.len());
    a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
    for _ in 0..20 { advance(&mut a, &mut b); while let Ok(p) = b.execute(server, Op::Read(BYTES)) { recvd.extend(p.bytes); } }
    assert_eq!(recvd, bytes);
    let recs = timestamp_records(&a, client);
    assert!(recs.len() == 3 && recs.iter().all(|r| r.1 == n as u32 - 1 && r.2 > 0));
    assert_eq!(a.sockets[&client].completions.iter().filter_map(Completion::range).collect::<Vec<_>>(), [(0, 0)]);

    // Accept inherits raw listener lowat snapshot.
    for raw in [0, 2000, -1] {
        let (mut a, mut b) = (owner(2), owner(3));
        b.socket_policy.notsent_lowat = 4000;
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, raw)).unwrap();
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(16)).unwrap();
        let cl = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        pump(&mut a, &mut b);
        b.execute(l, Op::Set(IPPROTO_TCP, TCP_NOTSENT_LOWAT, 1)).unwrap();
        let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!((b.execute(child, Op::Get(IPPROTO_TCP, TCP_NOTSENT_LOWAT)).unwrap().value, b.execute(child, Op::WriteFlags(vec![1; 9000], MSG_MORE)).unwrap().value), (raw, 9000));
    }
}

#[test]
fn connect_fin_peek_timeouts_bounds_keepalive_rollback_and_detached() {
    // FinishConnect after immediate FIN.
    let (mut a, mut b, _, _, listen) = pair();
    let cl = new(&mut a, 0);
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let (rtx, rrx) = mpsc::sync_channel(1);
    let mut req = Request { id: cl, op: Op::Wait(Box::new(Op::FinishConnect), None), reply: rtx, deadline: None, send: None, closing: None };
    assert!(!a.service(&mut req));
    pump(&mut a, &mut b);
    let srv = b.execute(listen, Op::Accept(0)).unwrap().value as u64;
    b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
    pump(&mut a, &mut b);
    assert_eq!((a.endpoint.state(cid_of(&a, cl)), a.execute(cl, Op::FinishConnect).unwrap().value), (Ok(State::CloseWait), 0));
    assert!(a.service(&mut req) && rrx.try_recv().unwrap().unwrap().value == 0 && a.execute(cl, Op::Read(8)).unwrap().value == 0);

    // Passive timeouts snapshot at SYN, survive dup SYN, and clean up on listener close.
    let (mut a, mut b, _, _, listen) = pair();
    b.execute(listen, Op::SetTimeout(false, 123456)).unwrap();
    b.execute(listen, Op::SetTimeout(true, u64::MAX)).unwrap();
    let next = new(&mut a, 0);
    assert_eq!(a.execute(next, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    let mut bytes = [0; 1480];
    let syn = a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap().packet.unwrap();
    b.input(b.now(), syn.ip, syn.dscp << 2 | syn.ecn, &bytes[..syn.len]).unwrap();
    let cid = *b.child_timeouts.keys().next().unwrap();
    assert_eq!(b.endpoint.state(cid).unwrap(), State::SynReceived);
    b.execute(listen, Op::SetTimeout(false, 654321)).unwrap();
    b.execute(listen, Op::SetTimeout(true, 987654)).unwrap();
    b.input(b.now(), syn.ip, syn.dscp << 2 | syn.ecn, &bytes[..syn.len]).unwrap();
    pump(&mut a, &mut b);
    let child = b.execute(listen, Op::Accept(0)).unwrap().value as u64;
    assert!(b.child_timeouts.is_empty());
    assert_eq!((b.execute(child, Op::GetTimeout(false)).unwrap().timeout_us, b.execute(child, Op::GetTimeout(true)).unwrap().timeout_us, b.execute(child, Op::Flags(F_GETFL, 0)).unwrap().value & O_NONBLOCK), (123456, u64::MAX, 0));
    let next2 = new(&mut a, 0);
    assert_eq!(a.execute(next2, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    b.execute(listen, Op::Close).unwrap();
    assert!(b.child_timeouts.is_empty());

    // Bounds, flags, >512 sockets, and keepalive/option rollback.
    let mut o = owner(2);
    let id = new(&mut o, SOCK_NONBLOCK);
    assert_eq!(o.execute(id, Op::Bind("10.73.0.1:1234".parse().unwrap())).unwrap_err(), EADDRNOTAVAIL);
    o.execute(id, Op::Bind("0.0.0.0:0".parse().unwrap())).unwrap();
    assert_ne!(o.execute(id, Op::Name(false)).unwrap().addr.unwrap().port(), 0);
    o.execute(id, Op::Flags(F_SETFL, 0)).unwrap();
    assert_eq!((o.execute(id, Op::Flags(F_GETFL, 0)).unwrap().value & O_NONBLOCK, o.execute(id, Op::Set(SOL_SOCKET, SO_REUSEPORT, 1)).unwrap_err(), o.execute(id, Op::Set(IPPROTO_TCP, TCP_KEEPIDLE, 0)).unwrap_err()), (0, ENOPROTOOPT, EINVAL));
    for _ in 1..600 { new(&mut o, 0); }
    assert_eq!((o.sockets.len(), o.socket_limit()), (600, None));

    // Keepalive transactional rejection & connect/accept option failure rollback.
    let (mut a, mut b, client, server, listen) = pair();
    let fresh = new(&mut b, 0);
    for id in [fresh, listen, server] {
        b.execute(id, Op::Set(IPPROTO_TCP, TCP_KEEPCNT, 4)).unwrap();
        b.execute(id, Op::Set(SOL_SOCKET, SO_KEEPALIVE, 1)).unwrap();
        assert_eq!(b.execute(id, Op::Set(IPPROTO_TCP, TCP_KEEPCNT, 1)).unwrap_err(), EINVAL);
        assert_eq!((b.execute(id, Op::Get(IPPROTO_TCP, TCP_KEEPCNT)).unwrap().value, b.execute(id, Op::Get(SOL_SOCKET, SO_KEEPALIVE)).unwrap().value), (4, 1));
    }
    let before_buf = b.endpoint.buffer_bytes();
    let bad = new(&mut a, 0);
    (a.sockets.get_mut(&bad).unwrap().keepalive, a.sockets.get_mut(&bad).unwrap().probes) = (true, 1);
    assert_eq!(a.execute(bad, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINVAL);
    assert!(matches!(a.sockets[&bad].handle, Handle::Fresh) && a.sockets[&bad].local.is_none());
    a.execute(bad, Op::Set(IPPROTO_TCP, TCP_KEEPCNT, 2)).unwrap();
    assert_eq!(a.execute(bad, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    (b.sockets.get_mut(&listen).unwrap().keepalive, b.sockets.get_mut(&listen).unwrap().probes) = (true, 1);
    assert_eq!(b.execute(listen, Op::Accept(0)).unwrap_err(), EINVAL);
    assert!(b.child_timeouts.is_empty() && b.endpoint.has_pending_output());
    pump(&mut a, &mut b);
    assert_eq!(b.endpoint.buffer_bytes(), before_buf);

    // Detached connection waits for terminal TIME-WAIT event; idle-pass O(changed) scaling.
    let scid = cid_of(&b, server);
    b.execute(server, Op::Close).unwrap();
    pump(&mut a, &mut b);
    b.release_detached();
    assert!(b.detached.is_empty() && b.detached_waiting.contains(&scid));
    a.execute(client, Op::Close).unwrap();
    pump(&mut a, &mut b);
    assert!(b.detached_waiting.is_empty() && b.detached == [scid]);
    b.release_detached();
    assert!(!b.endpoint.connection_exists(scid));

    let mut idle = owner(2);
    let ids: Vec<u64> = (0..2000).map(|_| new(&mut idle, SOCK_NONBLOCK)).collect();
    idle.events();
    let since = idle.changes;
    assert_eq!(idle.ready_changes(since, Vec::new()), Some(Vec::new()));
    assert_eq!(idle.execute(ids[1234], Op::Connect("10.73.0.9:80".parse().unwrap())).unwrap_err(), EINPROGRESS);
    idle.execute(ids[1234], Op::Shutdown(SHUT_RDWR)).unwrap();
    idle.events();
    let ch = idle.ready_changes(since, Vec::new()).unwrap();
    assert!(ch.len() == 1 && ch[0].0 == ids[1234] && ch[0].1 & EPOLLHUP != 0 && idle.leased.is_empty() && idle.stamping.is_empty());
}

#[test]
fn close_queue_backpressure_and_startup_failure_join() {
    if !run_child("runtime::tests::close_queue_backpressure_and_startup_failure_join", "NTCP_TEST_STARTUP_CLOSE_CHILD") {
        return;
    }
    let (tx, rx) = mpsc::sync_channel(REQUESTS);
    for _ in 0..REQUESTS {
        let (reply, _) = mpsc::sync_channel(1);
        tx.send(Request { id: 1, op: Op::Ready, reply, deadline: None, send: None, closing: None }).unwrap();
    }
    let rt = Runtime { tx, wake: -1, family: AF_INET, io_limit: BYTES, stop: Default::default(), worker: Mutex::new(None) };
    let caller = std::thread::spawn(move || rt.call(1, Op::Close));
    for _ in 0..REQUESTS { assert!(matches!(rx.recv().unwrap().op, Op::Ready)); }
    let req = rx.recv().unwrap();
    assert!(matches!(req.op, Op::Close));
    req.reply.send(Ok(Reply::default())).unwrap();
    assert!(caller.join().unwrap().is_ok());

    let wake = unsafe { syscall(SYS_eventfd2, 0, EFD_NONBLOCK | EFD_CLOEXEC) as i32 };
    let (tx, rx) = mpsc::sync_channel(0);
    let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let obs = open.clone();
    let worker = std::thread::spawn(move || {
        rx.recv().unwrap();
        obs.store(unsafe { syscall(SYS_fcntl, wake, F_GETFD) } >= 0, Ordering::SeqCst);
        signal(wake);
    });
    let closer = std::thread::spawn(move || close_failed_startup(worker, wake));
    tx.send(()).unwrap();
    closer.join().unwrap();
    assert!(open.load(Ordering::SeqCst) && unsafe { syscall(SYS_fcntl, wake, F_GETFD) } == -1);
}

#[test]
fn socket_buffers_window_conversion_live_autotune_and_short_write() {
    for (name, min) in [(SO_SNDBUF, 4608), (SO_RCVBUF, 2304)] {
        for (req, exp) in [(0, min), (1, min), (65536, 131072), (-1, 8 << 20), (i32::MAX, 8 << 20)] {
            assert_eq!(socket_buffer_value(name, req), exp);
            let sz = socket_buffer_size(name, req);
            assert_eq!((sz, buffer_memory_from_size(name, sz)), (if name == SO_SNDBUF { exp } else { exp / 2 }, exp));
        }
    }
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 2)).tcp;
    cfg.max_buffer_bytes = 160 * 1024 * 1024;
    let (mut a, mut b) = (owner_with_config(2, cfg), owner(3));
    let get = |o: &mut Owner, id, n| o.execute(id, Op::Get(SOL_SOCKET, n)).unwrap().value;
    let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Set(SOL_SOCKET, SO_SNDBUF, 8192)).unwrap();
    b.execute(l, Op::Set(SOL_SOCKET, SO_RCVBUF, 131072)).unwrap();
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(4)).unwrap();
    let cl = new(&mut a, SOCK_NONBLOCK);
    a.execute(cl, Op::Set(SOL_SOCKET, SO_SNDBUF, 4096)).unwrap();
    a.execute(cl, Op::Set(SOL_SOCKET, SO_RCVBUF, 262144)).unwrap();
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    b.execute(l, Op::Set(SOL_SOCKET, SO_SNDBUF, 0)).unwrap();
    b.execute(l, Op::Set(SOL_SOCKET, SO_RCVBUF, 0)).unwrap();
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((get(&mut b, srv, SO_SNDBUF), get(&mut b, srv, SO_RCVBUF)), (16384, 262144));
    assert_eq!((a.execute(cl, Op::Write(vec![42; 8192])).unwrap().value, a.execute(cl, Op::Ready).unwrap().value & EPOLLOUT), (5 * 1460, 0));
    a.execute(cl, Op::Set(SOL_SOCKET, SO_SNDBUF, 0)).unwrap();
    assert_eq!(a.execute(cl, Op::Write(vec![0])).unwrap_err(), EAGAIN);
    a.execute(cl, Op::Set(SOL_SOCKET, SO_SNDBUF, 8192)).unwrap();
    assert_ne!(a.execute(cl, Op::Ready).unwrap().value & EPOLLOUT, 0);
    pump(&mut a, &mut b);
    b.execute(srv, Op::Set(SOL_SOCKET, SO_RCVBUF, 0)).unwrap();
    pump(&mut a, &mut b);
    assert_eq!((b.execute(srv, Op::Read(8192)).unwrap().bytes, get(&mut b, srv, SO_RCVBUF)), (vec![42; 5 * 1460], 2304));
    let charged = a.endpoint.buffer_bytes();
    a.execute(cl, Op::Set(SOL_SOCKET, SO_SNDBUF, i32::MAX)).unwrap();
    assert_eq!((get(&mut a, cl, SO_SNDBUF), a.endpoint.buffer_bytes()), (socket_buffer_value(SO_SNDBUF, i32::MAX) as i32, charged));

    // Window conversion at 212992 -> scale 2, unscaled 65535.
    let (mut a, mut b) = (owner(2), owner(3));
    let (l, cl) = (new(&mut b, SOCK_NONBLOCK), new(&mut a, SOCK_NONBLOCK));
    for (o, id) in [(&mut b, l), (&mut a, cl)] {
        for n in [SO_SNDBUF, SO_RCVBUF] { o.execute(id, Op::Set(SOL_SOCKET, n, 212992)).unwrap(); assert_eq!(get(o, id, n), 425984); }
    }
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(4)).unwrap();
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    for rev in [false, true] {
        let (from, to) = if rev { (&mut b, &mut a) } else { (&mut a, &mut b) };
        let mut out = [0; 1480];
        let tx = from.endpoint.poll_transmit(from.now(), &mut out, BUDGET).unwrap().packet.unwrap();
        let seg = ntcp::wire::parse(tx.ip, &out[..tx.len]).unwrap();
        assert_eq!((seg.header.flags & ntcp::wire::SYN != 0, seg.options.window_scale, seg.header.window), (true, Some(2), 65535));
        to.input(to.now(), tx.ip, tx.dscp << 2 | tx.ecn, &out[..tx.len]).unwrap();
        from.events(); to.events();
    }
    pump(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    for (o, id) in [(&mut a, cl), (&mut b, srv)] {
        let info = o.endpoint.transport_info(cid_of(o, id)).unwrap();
        assert_eq!((info.receive_window_scale, info.receive_capacity, info.send_capacity, get(o, id, SO_RCVBUF), get(o, id, SO_SNDBUF)), (2, 212992, 425984, 425984, 425984));
    }

    // Live DRS / send autotune growth reported via getsockopt + short write backpressure.
    let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 3)).tcp;
    cfg.connection.set_receive_buffer(ntcp::BufferSizes { min: 4096, initial: 32768, max: 32 << 20 }).unwrap();
    let (mut a, mut b) = (owner(2), owner_with_config(3, cfg));
    let l = new(&mut b, SOCK_NONBLOCK);
    b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(4)).unwrap();
    let cl = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut a, &mut b);
    let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    let (mut read, data) = (0usize, [7u8; 16384]);
    let srcs = vec![(data.as_ptr() as usize, data.len())];
    for _ in 0..200 {
        while a.execute(cl, Op::Send(srcs.clone(), 0)).is_ok() {}
        pump(&mut a, &mut b);
        while let Ok(r) = b.execute(srv, Op::Read(1 << 16)) { read += r.bytes.len(); }
        for o in [&mut a, &mut b] { o.advance_clock(1000); o.endpoint.on_timeout(o.now(), BUDGET).unwrap(); }
    }
    assert!(read > 1 << 20);
    let (grown, exp_snd) = (get(&mut b, srv, SO_RCVBUF), get(&mut a, cl, SO_SNDBUF));
    assert!(grown > 65536 && grown as usize == 2 * b.endpoint.transport_info(cid_of(&b, srv)).unwrap().receive_capacity);
    assert!(exp_snd > BYTES as i32 && exp_snd as usize == a.endpoint.transport_info(cid_of(&a, cl)).unwrap().send_capacity);

    let (mut a, _, client, _, _) = pair();
    const SPACE: usize = 44 * 1460;
    assert_eq!(a.execute(client, Op::Write(vec![42; SPACE - 10])).unwrap().value as usize, SPACE - 10);
    assert_eq!((a.execute(client, Op::Write(vec![42; 100])).unwrap().value, a.execute(client, Op::Write(vec![42])).unwrap_err(), a.execute(client, Op::Ready).unwrap().value & EPOLLOUT), (10, EAGAIN, 0));
}

#[test]
fn transfer_pipe_reservation_freebind_and_concurrent_reader() {
    let (mut a, mut b, client, server, _) = pair();
    let (src, stg) = pipe_pair();
    assert_eq!(unsafe { syscall(SYS_write, src[1], b"abc".as_ptr(), 3) }, 3);
    let _fds: Vec<_> = src.into_iter().chain(stg).map(Retained).collect();
    let op = Op::Transfer { source: src[0], staging: stg, offset: None, count: 3, flags: MSG_MORE };
    a.execute(client, Op::Write(vec![7; BYTES])).unwrap();
    assert_eq!((a.execute(client, op.clone()).unwrap_err(), pipe_queued(src[0])), (EAGAIN, 3));
    pump(&mut a, &mut b);
    while b.execute(server, Op::Read(BYTES)).is_ok() {}
    advance(&mut a, &mut b);
    a.execute(client, Op::Set(SOL_SOCKET, SO_RCVBUF, 1)).unwrap();
    timestamp_set(&mut a, client, ts::TX_SCHED | ts::TX_SOFTWARE | ts::TX_ACK | ts::SOFTWARE | ts::OPT_TSONLY);
    let mut recs = 0u64;
    loop {
        match a.execute(client, Op::WriteFlags(vec![9], MSG_MORE)) {
            Ok(_) => { recs += 1; assert!(recs < 128); }
            Err(ENOBUFS) => break,
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!((a.execute(client, op.clone()).unwrap_err(), pipe_queued(src[0])), (ENOBUFS, 3));
    a.execute(client, Op::Set(SOL_SOCKET, SO_RCVBUF, 65536)).unwrap();
    assert_eq!((a.execute(client, op.clone()).unwrap().value, pipe_queued(src[0])), (3, 0));
    assert_eq!((a.endpoint.send_progress(cid_of(&a, client)).unwrap().queued_end, a.sockets[&client].timestamps.reserved()), ((44 * 1460) as u64 + recs + 3, (recs as usize + 1) * 3));

    // Freebind local/nonlocal + passive snapshot.
    let mut o = owner(2);
    let nl: SocketAddr = "198.51.100.17:18000".parse().unwrap();
    let id = new(&mut o, 0);
    assert_eq!((o.execute(id, Op::Get(IPPROTO_IP, IP_FREEBIND)).unwrap().value, o.execute(id, Op::Bind(nl)).unwrap_err()), (0, EADDRNOTAVAIL));
    o.execute(id, Op::Set(IPPROTO_IP, IP_FREEBIND, 1)).unwrap();
    o.execute(id, Op::Bind(nl)).unwrap();
    assert_eq!((o.execute(id, Op::Name(false)).unwrap().addr, o.execute(id, Op::Connect("10.73.0.3:18000".parse().unwrap())).unwrap_err()), (Some(nl), EINVAL));
    let mut b = owner(3);
    let l = new(&mut b, 0);
    b.execute(l, Op::Set(IPPROTO_IP, IP_FREEBIND, 1)).unwrap();
    b.execute(l, Op::Bind("10.73.0.3:18001".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(1)).unwrap();
    let cl = new(&mut o, SOCK_NONBLOCK);
    assert_eq!(o.execute(cl, Op::Connect("10.73.0.3:18001".parse().unwrap())).unwrap_err(), EINPROGRESS);
    pump(&mut o, &mut b);
    b.execute(l, Op::Set(IPPROTO_IP, IP_FREEBIND, 0)).unwrap();
    let child = b.execute(l, Op::Accept(0)).unwrap().value as u64;
    assert_eq!((b.execute(child, Op::Get(IPPROTO_IP, IP_FREEBIND)).unwrap().value, b.execute(l, Op::Get(IPPROTO_IP, IP_FREEBIND)).unwrap().value), (1, 0));

    // Concurrent external native reader partitions pipe bytes cleanly.
    let (mut a, mut b, client, server, _) = pair();
    let (src, stg) = pipe_pair();
    unsafe {
        assert_eq!(syscall(SYS_write, src[1], [7u8; 4096].as_ptr(), 4096), 4096);
        assert_eq!(syscall(SYS_close, src[1]), 0);
    }
    let _fds: Vec<_> = [src[0], stg[0], stg[1]].into_iter().map(Retained).collect();
    let bar = Arc::new(std::sync::Barrier::new(2));
    let b2 = bar.clone();
    let reader = std::thread::spawn(move || {
        let (mut count, mut buf) = (0, [0u8; 13]);
        b2.wait();
        loop {
            let n = raw(unsafe { syscall(SYS_read, src[0], buf.as_mut_ptr(), buf.len()) }).unwrap() as usize;
            if n == 0 { break; }
            assert!(buf[..n].iter().all(|&x| x == 7));
            count += n;
            std::thread::yield_now();
        }
        count
    });
    bar.wait();
    let mut sent = 0;
    loop {
        let n = a.transfer_once(client, src[0], stg, None, 19, MSG_MORE).unwrap();
        if n == 0 { break; }
        sent += n as usize;
        std::thread::yield_now();
    }
    assert_eq!(sent + reader.join().unwrap(), 4096);
    if sent != 0 {
        a.endpoint.finish_send(cid_of(&a, client), sent as u64, false, false, true).unwrap();
        pump(&mut a, &mut b);
        assert_eq!(b.execute(server, Op::Read(BYTES)).unwrap().bytes, vec![7; sent]);
    }
}

#[test]
fn syncnt_range_live_budget_and_listener_snapshot() {
    let get = |o: &mut Owner, id| o.execute(id, Op::Get(IPPROTO_TCP, TCP_SYNCNT)).unwrap().value;
    let mut a = owner(2);
    let id = new(&mut a, SOCK_NONBLOCK);
    assert_eq!(get(&mut a, id), 0);
    for v in [1, 127] {
        a.execute(id, Op::Set(IPPROTO_TCP, TCP_SYNCNT, v)).unwrap();
        for bad in [0, -1, 128, i32::MAX] {
            assert_eq!((a.execute(id, Op::Set(IPPROTO_TCP, TCP_SYNCNT, bad)).unwrap_err(), get(&mut a, id)), (EINVAL, v));
        }
    }
    (a.sockets.get_mut(&id).unwrap().keepalive, a.sockets.get_mut(&id).unwrap().idle) = (true, 0);
    assert_eq!(a.execute(id, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINVAL);
    assert!(matches!(a.sockets[&id].handle, Handle::Fresh) && get(&mut a, id) == 127);

    // Live budget lowering and held output reservations.
    for initial in [None, NonZeroU8::new(3)] {
        let mut a = owner(2);
        a.test_now = Some(1_000_000);
        let id = new(&mut a, SOCK_NONBLOCK);
        if let Some(n) = initial { a.execute(id, Op::Set(IPPROTO_TCP, TCP_SYNCNT, i32::from(n.get()))).unwrap(); }
        assert_eq!(a.execute(id, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        let cid = cid_of(&a, id);
        a.endpoint.enable_output_reservations().unwrap();
        let mut bytes = [0; 1480];
        for retry in 0..=1 {
            if retry != 0 { a.test_now = a.endpoint.next_deadline(); a.endpoint.on_timeout(a.now(), BUDGET).unwrap(); }
            let (_, att) = a.endpoint.poll_reserved_transmit(a.now(), &mut bytes, BUDGET).unwrap();
            assert!(a.endpoint.is_output_reserved(cid) && a.sockets[&id].syn_retries == initial);
            assert!(a.endpoint.accept_transmit(a.now(), att.unwrap()).unwrap());
        }
        a.execute(id, Op::Set(IPPROTO_TCP, TCP_SYNCNT, 1)).unwrap();
        assert_eq!((a.execute(id, Op::Set(IPPROTO_TCP, TCP_SYNCNT, 0)).unwrap_err(), get(&mut a, id)), (EINVAL, 1));
        a.test_now = a.endpoint.next_deadline();
        a.endpoint.on_timeout(a.now(), BUDGET).unwrap();
        a.events();
        assert_eq!((a.endpoint.state(cid).unwrap(), a.execute(id, Op::FinishConnect).unwrap_err(), get(&mut a, id)), (State::Closed, ETIMEDOUT, 1));
    }

    // Listener snapshot survives pending updates and duplicate SYN.
    for initial in [0, 2] {
        let (mut a, mut b) = (owner(2), owner(3));
        let l = new(&mut b, SOCK_NONBLOCK);
        if initial != 0 { b.execute(l, Op::Set(IPPROTO_TCP, TCP_SYNCNT, initial)).unwrap(); }
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();
        for exp in [initial, 3] {
            let cl = new(&mut a, SOCK_NONBLOCK);
            assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
            let mut bytes = [0; 1480];
            let syn = a.endpoint.poll_transmit(a.now(), &mut bytes, BUDGET).unwrap().packet.unwrap();
            b.input(b.now(), syn.ip, syn.dscp << 2 | syn.ecn, &bytes[..syn.len]).unwrap();
            let cid = *b.child_timeouts.keys().next().unwrap();
            b.execute(l, Op::Set(IPPROTO_TCP, TCP_SYNCNT, 3)).unwrap();
            b.input(b.now(), syn.ip, syn.dscp << 2 | syn.ecn, &bytes[..syn.len]).unwrap();
            assert_eq!(b.endpoint.handshake_retransmission_limit(cid).unwrap().map_or(0, |n| i32::from(n.get())), exp);
            pump(&mut a, &mut b);
            let ch = b.execute(l, Op::Accept(0)).unwrap().value as u64;
            assert_eq!(get(&mut b, ch), exp);
        }
    }
}

#[test]
fn maxseg_and_packet_marks() {
    let maxseg = |o: &mut Owner, id| o.execute(id, Op::Get(IPPROTO_TCP, TCP_MAXSEG)).unwrap().value;
    for (ts_on, pmtud) in [(false, false), (true, true)] {
        let mk = |last| {
            let mut c = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, last)).tcp;
            c.connection.timestamps = ts_on;
            c.connection.pmtud = pmtud.then(|| ntcp::PmtudConfig::new(1500));
            c
        };
        let (mut a, mut b) = (owner_with_config(2, mk(2)), owner_with_config(3, mk(3)));
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("10.73.0.3:16379".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(16)).unwrap();
        b.execute(l, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 1100)).unwrap();
        let cl = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(maxseg(&mut a, cl), 1460);
        a.execute(cl, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 1200)).unwrap();
        assert_eq!(a.execute(cl, Op::Connect("10.73.0.3:16379".parse().unwrap())).unwrap_err(), EINPROGRESS);
        for (rev, offer) in [(false, 1200), (true, 1100)] {
            let (from, to) = if rev { (&mut b, &mut a) } else { (&mut a, &mut b) };
            let mut out = [0; 1500];
            let tx = from.endpoint.poll_transmit(from.now(), &mut out, BUDGET).unwrap().packet.unwrap();
            assert_eq!(ntcp::wire::parse(tx.ip, &out[..tx.len]).unwrap().options.mss, Some(offer));
            to.input(to.now(), tx.ip, tx.dscp << 2 | tx.ecn, &out[..tx.len]).unwrap();
        }
        b.execute(l, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 900)).unwrap();
        pump(&mut a, &mut b);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        let ovh = if ts_on { 12 } else { 0 };
        assert_eq!((maxseg(&mut a, cl), maxseg(&mut b, srv)), (1100 - ovh, 1100 - ovh));
        for bad in [-1, 87, 32768] { assert_eq!(b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, bad)).unwrap_err(), EINVAL); }
        b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 300)).unwrap();
        assert_eq!(maxseg(&mut b, srv), 300 - ovh);
        if pmtud { assert_eq!(b.endpoint.path_mtu_info(cid_of(&b, srv)).unwrap().unwrap().current_mtu, 1240); }
        b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 0)).unwrap();
        assert_eq!(maxseg(&mut b, srv), 1200 - ovh);
        b.execute(srv, Op::Set(IPPROTO_TCP, TCP_MAXSEG, 300)).unwrap();
        b.execute(srv, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        b.execute(srv, Op::Write(vec![7; 1000])).unwrap();
        let mut total = 0;
        for _ in 0..16 {
            let mut out = [0; 1500];
            let Some(tx) = b.endpoint.poll_transmit(b.now(), &mut out, BUDGET).unwrap().packet else { break };
            let seg = ntcp::wire::parse(tx.ip, &out[..tx.len]).unwrap();
            assert!(seg.payload.len() <= (300 - ovh) as usize);
            total += seg.payload.len();
        }
        assert!(total > 0);
    }

    // Backend without marks rejects nonzero SO_MARK.
    let mut o = owner(2);
    let id = new(&mut o, SOCK_NONBLOCK);
    assert_eq!((o.execute(id, Op::Set(SOL_SOCKET, SO_MARK, 666)).unwrap_err(), o.execute(id, Op::Get(SOL_SOCKET, SO_MARK)).unwrap().value), (EOPNOTSUPP, 0));

    #[cfg(feature = "packet-test")]
    {
        use crate::packet_profile::Profile;
        use ntcp::wire::{ACK, FIN, RST, SYN};
        let xchg = |from: &mut Owner, to: &mut Owner| -> Vec<(ntcp::wire::Header, u32, Vec<u8>)> {
            from.service_egress().unwrap();
            let res: Vec<_> = from.packets.as_mut().unwrap().output.drain(..).map(|(r, m)| {
                let p = crate::ip::parse(&r.bytes).unwrap();
                (ntcp::wire::parse(p.ip, p.payload).unwrap().header, m, r.bytes)
            }).collect();
            for (_, _, b) in &res { to.packets.as_mut().unwrap().inject(b.clone()).unwrap(); }
            to.receive_batch(&mut vec![0; 65535]).unwrap();
            res
        };
        let mut o = Owner::packet((Ipv4Addr::new(192, 0, 2, 1), Profile::Baseline)).unwrap();
        let (m, u) = (new(&mut o, SOCK_NONBLOCK), new(&mut o, SOCK_NONBLOCK));
        o.execute(m, Op::Set(SOL_SOCKET, SO_MARK, -1)).unwrap();
        for id in [m, u] { assert_eq!(o.execute(id, Op::Connect("192.0.2.2:9000".parse().unwrap())).unwrap_err(), EINPROGRESS); }
        o.service_egress().unwrap();
        let mut marks: Vec<_> = o.packets.as_mut().unwrap().output.drain(..).map(|(_, mk)| mk).collect();
        marks.sort();
        assert_eq!(marks, [0, u32::MAX]);
        o.execute(m, Op::Set(SOL_SOCKET, SO_MARK, 0)).unwrap();
        o.test_now = o.endpoint.next_deadline();
        o.endpoint.on_timeout(o.now(), BUDGET).unwrap();
        o.service_egress().unwrap();
        assert!(o.packets.as_ref().unwrap().output.iter().all(|&(_, mk)| mk == 0));

        // TIME-WAIT record ACKs retain connection's mark; stray resets are unmarked.
        let (mut a, mut b) = (Owner::packet((Ipv4Addr::new(192, 0, 2, 1), Profile::Baseline)).unwrap(), Owner::packet((Ipv4Addr::new(192, 0, 2, 2), Profile::Baseline)).unwrap());
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Set(SOL_SOCKET, SO_MARK, 7)).unwrap();
        b.execute(l, Op::Bind("192.0.2.2:8080".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();
        let cl = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(cl, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        xchg(&mut a, &mut b);
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags, p.1)).collect::<Vec<_>>(), [(SYN | ACK, 7)]);
        xchg(&mut a, &mut b);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(b.execute(srv, Op::Get(SOL_SOCKET, SO_MARK)).unwrap().value, 7);
        let scid = cid_of(&b, srv);
        b.execute(srv, Op::Set(SOL_SOCKET, SO_MARK, 9)).unwrap();
        b.execute(srv, Op::Close).unwrap();
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags & FIN, p.1)).collect::<Vec<_>>(), [(FIN, 9)]);
        xchg(&mut a, &mut b);
        a.execute(cl, Op::Close).unwrap();
        let pfin = xchg(&mut a, &mut b);
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags, p.1)).collect::<Vec<_>>(), [(ACK, 9)]);
        b.endpoint.release(scid).unwrap();
        let later = new(&mut b, SOCK_NONBLOCK);
        b.execute(later, Op::Set(SOL_SOCKET, SO_MARK, 11)).unwrap();
        assert_eq!(b.execute(later, Op::Connect("192.0.2.1:9000".parse().unwrap())).unwrap_err(), EINPROGRESS);
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags, p.1)).collect::<Vec<_>>(), [(SYN, 11)]);
        b.packets.as_mut().unwrap().inject(pfin[0].2.clone()).unwrap();
        b.receive_batch(&mut vec![0; 65535]).unwrap();
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags, p.0.destination_port, p.1)).collect::<Vec<_>>(), [(ACK, pfin[0].0.source_port, 9)]);
        let stray = new(&mut a, SOCK_NONBLOCK);
        assert_eq!(a.execute(stray, Op::Connect("192.0.2.2:9001".parse().unwrap())).unwrap_err(), EINPROGRESS);
        xchg(&mut a, &mut b);
        assert_eq!(xchg(&mut b, &mut a).iter().map(|p| (p.0.flags & RST, p.1)).collect::<Vec<_>>(), [(RST, 0)]);
    }
}

#[test]
fn time_wait_data_syn_metadata_capacity_and_reset() {
    const N: usize = 512;
    let enc = |ip: ntcp::IpMetadata, port: u16, seq: u32, ack: u32, flags: u8, data: &[u8]| {
        let mut buf = vec![0; 128];
        let n = ntcp::wire::encode(ip, ntcp::wire::Header { source_port: port, destination_port: 8080, sequence: seq, acknowledgment: ack, flags, window: 1024, urgent_pointer: 0 }, &[], data, &mut buf).unwrap();
        buf.truncate(n);
        buf
    };
    let out = |b: &mut Owner, now: u64| {
        let mut buf = [0; 128];
        let tx = b.endpoint.poll_transmit(now, &mut buf, BUDGET).unwrap().packet.unwrap();
        ntcp::wire::parse(tx.ip, &buf[..tx.len]).unwrap().header
    };
    for reset_candidate in [false, true] {
        let mut cfg = SocketConfig::new("test", Ipv4Addr::new(10, 73, 0, 3)).tcp;
        (cfg.max_connections, cfg.connection.send_capacity, cfg.connection.receive_capacity, cfg.connection.mss, cfg.connection.timestamps, cfg.reuse_time_wait) = (N, 64, 64, 64, false, true);
        let mut b = owner_with_config(3, cfg);
        b.test_now = Some(1_000);
        let l = new(&mut b, SOCK_NONBLOCK);
        b.execute(l, Op::Bind("10.73.0.3:8080".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(N as i32)).unwrap();
        let ip = ntcp::IpMetadata { source: "10.73.0.2".parse().unwrap(), destination: b.local };
        let tuple = ntcp::Tuple { local: "10.73.0.3:8080".parse().unwrap(), remote: "10.73.0.2:40000".parse().unwrap() };
        b.input_stamped(1_000, ip, 0, &enc(ip, 40000, 100, 0, ntcp::wire::SYN, &[]), Default::default()).unwrap();
        let sa = out(&mut b, 1_000);
        b.input_stamped(2_000, ip, 0, &enc(ip, 40000, 101, sa.sequence.wrapping_add(1), ntcp::wire::ACK, &[]), Default::default()).unwrap();
        b.test_now = Some(2_000);
        let srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        let old = b.endpoint.connection_id(tuple).unwrap();
        b.execute(srv, Op::Shutdown(SHUT_WR)).unwrap();
        let fin = out(&mut b, 2_000);
        let close = enc(ip, 40000, 101, fin.sequence.wrapping_add(1), ntcp::wire::FIN | ntcp::wire::ACK, &[]);
        b.input_stamped(3_000, ip, 0, &close, Default::default()).unwrap();
        let fack = out(&mut b, 3_000);
        assert_eq!(b.endpoint.state(old), Ok(State::TimeWait));
        for i in 0..N - 1 { b.input_stamped(3_000, ip, 0, &enc(ip, 41000 + i as u16, 1000, 0, ntcp::wire::SYN, &[]), Default::default()).unwrap(); }
        for _ in 0..N - 1 { out(&mut b, 3_000); }
        let snap = (b.connection_options.clone(), b.child_timeouts.clone(), b.child_timestamps.clone());
        let syn = enc(ip, 40000, 102, 0, ntcp::wire::SYN | ntcp::wire::PSH | ntcp::wire::URG, b"data");
        assert_eq!(b.input_stamped(4_000, ip, 0, &syn, Default::default()), Err(EndpointError::LimitReached.into()));
        assert_eq!((b.endpoint.connection_id(tuple), &b.connection_options), (Some(old), &snap.0));
        let mut corrupt = syn.clone();
        corrupt[16] ^= 1;
        assert_eq!(b.input_stamped(4_000, ip, 0, &corrupt, Default::default()), Ok(ntcp::InputDisposition::Dropped));
        assert_ne!(b.input_stamped(4_000, ip, 0, &enc(ip, 40000, 102, fack.sequence, ntcp::wire::SYN | ntcp::wire::ACK, b"data"), Default::default()), Err(EndpointError::LimitReached.into()));
        // Free one pending child and retry the data SYN.
        b.input_stamped(5_000, ip, 0, &enc(ip, 41000, 1001, 0, ntcp::wire::RST, &[]), Default::default()).unwrap();
        while b.endpoint.poll_transmit(5_000, &mut [0; 128], BUDGET).unwrap().more_work {}
        let Handle::Listener(lid) = b.sockets[&l].handle else { panic!() };
        b.endpoint.set_listener_rx_timestamp_capacity(lid, 3).unwrap();
        let old_snap = (b.connection_options.clone(), b.child_timeouts.clone(), b.child_timestamps.clone());
        b.test_now = Some(6_000);
        b.execute(l, Op::Set(IPPROTO_IP, IP_TOS, 44)).unwrap();
        (b.sockets.get_mut(&l).unwrap().receive_timeout_us, b.sockets.get_mut(&l).unwrap().ipv6_tclass) = (123_000, 171);
        let stamps = ntcp::RxPacketTimestamps { software: Some(ntcp::RxTimestamp { value: 777, clock: ntcp::TimestampClock::RealtimeNanoseconds }), hardware: None };
        assert_eq!(b.input_stamped(6_000, ip, 0, &syn, stamps), Ok(ntcp::InputDisposition::Processed));
        let child = b.endpoint.connection_id(tuple).unwrap();
        assert!(child != old && b.endpoint.state(child) == Ok(State::SynReceived) && b.endpoint.state(old) == Ok(State::Closed));
        assert_eq!((b.connection_options[&child].0, b.child_timeouts[&child].1, b.endpoint.rx_timestamp_status(child).unwrap().capacity), (44, 123_000, 3));
        let sa = out(&mut b, 6_000);
        assert_eq!(sa.acknowledgment, 103);
        if reset_candidate {
            b.execute(l, Op::Set(IPPROTO_IP, IP_TOS, 88)).unwrap();
            let adm = (b.connection_options.clone(), b.child_timeouts.clone(), b.child_timestamps.clone());
            b.input_stamped(7_000, ip, 0, &enc(ip, 40000, 103, 0, ntcp::wire::RST, &[]), Default::default()).unwrap();
            assert_eq!((b.endpoint.connection_id(tuple), b.endpoint.time_wait_connections(), &b.connection_options, b.connection_options.get(&old)), (None, 0, &adm.0, old_snap.0.get(&old)));
            b.input_stamped(8_000, ip, 0, &close, Default::default()).unwrap();
            assert_eq!(out(&mut b, 8_000).flags, ntcp::wire::RST);
        } else {
            (b.sockets.get_mut(&l).unwrap().receive_timeout_us, b.sockets.get_mut(&l).unwrap().ipv6_tclass) = (456_000, 83);
            b.input_stamped(7_000, ip, 0, &enc(ip, 40000, 103, sa.sequence.wrapping_add(1), ntcp::wire::ACK, &[]), Default::default()).unwrap();
            b.test_now = Some(7_000);
            let fd = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            assert_eq!((b.sockets[&fd].receive_timeout_us, b.sockets[&fd].ipv6_tclass, b.endpoint.peek_rx_timestamps(child, 4).unwrap().unwrap().timestamps, b.execute(fd, Op::Read(8)).unwrap().bytes), (123_000, 171, stamps, b"data".to_vec()));
        }
    }
}
