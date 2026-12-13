// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{run_child, run_child_env};
#[cfg(any(feature = "linux", feature = "packet-test"))]
use crate::test_support::{parse_tcp, sockaddr_v4};
#[cfg(feature = "packet-test")]
use crate::test_support::{ipv4_tcp, pkt_capture, pkt_socket, upstream_profile};
#[cfg(any(feature = "linux", feature = "packet-test"))]
use ntcp::wire::{self, ACK, FIN, URG};
#[cfg(feature = "packet-test")]
use ntcp::wire::SYN;

#[cfg(feature = "linux")]
unsafe extern "C" { #[link_name = "ioctl"] fn abi_ioctl(fd: i32, request: c_ulong, ...) -> i32; }

fn new_managed(op: Op) -> (i32, u64) {
    let (id, (fd, tok)) = (call(0, op).unwrap().value as u64, token(SOCK_CLOEXEC).unwrap());
    install(fd, tok, id).unwrap(); (fd, id)
}
#[cfg(feature = "packet-test")]
const TS: &[u8] = &[1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0];
#[cfg(feature = "packet-test")]
fn inject_peer(h: wire::Header, options: &[u8], payload: &[u8]) {
    packet_test::inject(ipv4_tcp(Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1), h, options, payload)).unwrap();
}
#[cfg(feature = "packet-test")]
fn connected_pair() -> (i32, wire::Header) {
    unsafe {
        let (fd, addr) = (pkt_socket(), sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080));
        assert_eq!((connect(fd, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
        #[cfg(feature = "linux")] { let on = 1i32; assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&raw const on).cast(), 4), 0); }
        let syn = parse_tcp(&pkt_capture()).1.header;
        let h = wire::Header { source_port: 8080, destination_port: syn.source_port, sequence: 100, acknowledgment: syn.sequence.wrapping_add(1), flags: SYN | ACK, window: 65535, urgent_pointer: 0 };
        inject_peer(h, TS, &[]); assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 101);
        (fd, wire::Header { sequence: 101, flags: ACK, ..h })
    }
}

#[test]
fn config_cookie_policy_is_explicit_and_redacted() {
    let base = "io.interface=ntcp0\nio.address=192.168.0.1\n";
    let def = SocketConfig::parse(base).unwrap();
    assert!(matches!(def.fast_open_cookie_policy, FastOpenCookiePolicy::HmacSha256) && def.socket == SocketPolicy::default());
    for bad in ["socket.fast_open_cookie=linux-siphash24", "socket.fast_open_cookie=aes", "socket.fast_open_key=00112233445566778899aabbccddeeff", "socket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key=short"] {
        assert_eq!(SocketConfig::parse(&format!("{base}{bad}")).unwrap_err().to_string(), "invalid socket configuration");
    }
    let mut clock = ntcp_clock::TransportClock::new().unwrap(); let now = clock.sample().unwrap().ticks;
    let text = format!("{base}socket.fast_open_key=00112233445566778899AABBCCDDEEFF\nsocket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key_boot_id={}\nsocket.fast_open_key_not_before_us={now}\nsocket.fast_open_key_issue_until_us={u}\nsocket.fast_open_key_accept_until_us={u}\n", clock.characterization().boot_id, u = now + 3_600_000_000);
    let res = SocketConfig::parse(&text);
    #[cfg(not(feature = "tfo-linux-cookie"))] assert!(res.is_err());
    #[cfg(feature = "tfo-linux-cookie")] { let cfg = res.unwrap(); let dbg = format!("{cfg:?}"); assert!(matches!(cfg.fast_open_cookie_policy, FastOpenCookiePolicy::LinuxSipHash24(_)) && dbg.contains("[REDACTED]") && !dbg.contains("00112233")); }
}

#[test]
fn binary_key_public_abi_faults_lengths_aliases_and_unsupported_get() {
    if !run_child("abi_tests::binary_key_public_abi_faults_lengths_aliases_and_unsupported_get", "NTCP_COOKIE_ABI_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let (alias, key) = (dup(fd), [0xabu8; 32]);
        let set = |f, p, len| setsockopt(f, IPPROTO_TCP, TCP_FASTOPEN_KEY, p, len);
        #[cfg(all(feature = "linux", feature = "tfo-linux-cookie"))] {
            assert_eq!(set(fd, key.as_ptr().cast(), 16), 0);
            assert_eq!((set(alias, [0xcdu8; 16].as_ptr().cast(), 16), errno()), (-1, EINVAL));
            for len in [0, 15, 17, 32] { assert_eq!((set(alias, key.as_ptr().cast(), len), errno()), (-1, EINVAL)); }
            for p in [ptr::null(), ptr::dangling::<c_void>()] { assert_eq!((set(alias, p, 16), errno()), (-1, EFAULT)); }
            let page = sysconf(_SC_PAGESIZE) as usize;
            let map = mmap(ptr::null_mut(), page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            assert!(map != MAP_FAILED && mprotect(map.add(page), page, PROT_NONE) == 0);
            assert_eq!((set(alias, map.add(page - 8), 16), errno(), munmap(map, page * 2)), (-1, EFAULT, 0));
            call(id, Op::Listen(4)).unwrap(); assert_eq!(set(alias, key.as_ptr().cast(), 16), 0);
        }
        #[cfg(not(all(feature = "linux", feature = "tfo-linux-cookie")))]
        assert_eq!((set(fd, key.as_ptr().cast(), 16), errno(), set(fd, ptr::null(), 16), errno()), (-1, ENOPROTOOPT, -1, ENOPROTOOPT));
        let (mut bytes, mut len) = ([0xa5u8; 32], 32);
        assert_eq!((getsockopt(alias, IPPROTO_TCP, TCP_FASTOPEN_KEY, bytes.as_mut_ptr().cast(), &mut len), errno(), bytes), (-1, ENOPROTOOPT, [0xa5; 32]));
        assert!(close(fd) == 0 && owned(alias).unwrap() == Some(id) && close(alias) == 0 && call(id, Op::Ready).unwrap_err() == EBADF && set(alias, key.as_ptr().cast(), 16) == -1 && errno() == EBADF);
    }
}

#[cfg(not(feature = "linux"))]
#[test]
fn disabled_linux_options_preserve_native_and_posix_abi() {
    if !run_child("abi_tests::disabled_linux_options_preserve_native_and_posix_abi", "NTCP_DISABLED_LINUX_ABI_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        for (lvl, names) in [(IPPROTO_TCP, &[TCP_CORK, TCP_INFO, TCP_CC_INFO, TCP_USER_TIMEOUT, TCP_NOTSENT_LOWAT, TCP_INQ, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT, TCP_FASTOPEN, TCP_FASTOPEN_CONNECT, TCP_FASTOPEN_KEY, TCP_SYNCNT][..]), (SOL_SOCKET, &[SO_ZEROCOPY, SO_DOMAIN, SO_PROTOCOL, 37, 65][..]), (IPPROTO_IP, &[IP_FREEBIND, IP_MTU_DISCOVER, IP_MTU][..]), (IPPROTO_IPV6, &[IPV6_FREEBIND][..])] {
            for &name in names {
                let (mut b, mut l) = ([0xa5u8; 32], 4u32);
                assert_eq!((setsockopt(fd, lvl, name, b.as_ptr().cast(), 4), errno(), getsockopt(fd, lvl, name, b.as_mut_ptr().cast(), &mut l), errno()), (-1, ENOPROTOOPT, -1, ENOPROTOOPT));
            }
        }
        call(id, Op::Set(IPPROTO_TCP, TCP_CORK, 1)).unwrap(); assert_eq!(call(id, Op::Get(IPPROTO_TCP, TCP_CORK)).unwrap().value, 1);
        for (lvl, name, val) in [(IPPROTO_TCP, TCP_NODELAY, 1i32), (SOL_SOCKET, SO_REUSEADDR, 1), (SOL_SOCKET, SO_KEEPALIVE, 1), (IPPROTO_IP, IP_TOS, 40)] {
            let (mut out, mut len) = (-1i32, 4);
            assert!(setsockopt(fd, lvl, name, (&raw const val).cast(), 4) == 0 && getsockopt(fd, lvl, name, (&raw mut out).cast(), &mut len) == 0 && out == val);
        }
        let (val, mut out, mut len) = ([2i64, 345], [0i64; 2], 16u32);
        assert!(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, val.as_ptr().cast(), 16) == 0 && getsockopt(fd, SOL_SOCKET, 66, out.as_mut_ptr().cast(), &mut len) == 0 && out == val);
        assert_eq!((setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, ptr::null(), 4), errno(), close(fd)), (-1, EFAULT, 0));
        let (nat, one, mut out, mut len) = (syscall(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP) as i32, 1i32, -1i32, 4u32);
        assert!(nat >= 0 && setsockopt(nat, IPPROTO_TCP, TCP_CORK, (&raw const one).cast(), 4) == 0 && getsockopt(nat, IPPROTO_TCP, TCP_CORK, (&raw mut out).cast(), &mut len) == 0 && out == 1 && close(nat) == 0);
    }
}

#[cfg(feature = "linux")]
#[test]
fn unconnected_stream_send_errno_payload_and_sigpipe_match_native() {
    if !run_child("abi_tests::unconnected_stream_send_errno_payload_and_sigpipe_match_native", "NTCP_UNCONNECTED_SEND_CHILD") { return; }
    unsafe {
        assert_ne!(libc::signal(SIGPIPE, SIG_DFL), SIG_ERR);
        let mut mask: sigset_t = std::mem::zeroed(); sigemptyset(&mut mask); sigaddset(&mut mask, SIGPIPE);
        assert!(pthread_sigmask(SIG_BLOCK, &mask, ptr::null_mut()) == 0 && RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        for managed in [false, true] {
            for state in 0..3 {
                let (fd, id) = if managed { new_managed(Op::New(SOCK_NONBLOCK)) } else { (syscall(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) as i32, 0) };
                if state != 0 { if managed { call(id, Op::Bind("10.73.0.2:0".parse().unwrap())).unwrap(); } else { let a = sockaddr_v4(Ipv4Addr::LOCALHOST, 0); assert_eq!(syscall(SYS_bind, fd, &a, 16), 0); } }
                if state == 2 { assert_eq!(listen(fd, 1), 0); }
                for zc in [false, true] {
                    let on = i32::from(zc);
                    assert_eq!(setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, (&raw const on).cast(), 4), 0);
                    for nosig in [false, true] {
                        let flags = if zc { MSG_ZEROCOPY } else { 0 } | if nosig { MSG_NOSIGNAL } else { 0 };
                        for (p, len) in [(ptr::null(), 0), (b"x".as_ptr().cast(), 1), (ptr::null(), 1), (ptr::dangling::<c_void>(), 1)] {
                            for op in 0..3 {
                                if op == 2 && nosig { continue; }
                                let res = match op { 0 => send(fd, p, len, flags), 1 => { let mut iov = iovec { iov_base: p.cast_mut(), iov_len: len }; let mut m: msghdr = std::mem::zeroed(); m.msg_iov = &mut iov; m.msg_iovlen = 1; sendmsg(fd, &m, flags) } _ => write(fd, p, len) };
                                let ts = timespec { tv_sec: 0, tv_nsec: 0 };
                                assert_eq!((res, errno(), sigtimedwait(&mask, ptr::null_mut(), &ts)), (-1, EPIPE, if nosig { -1 } else { SIGPIPE }));
                            }
                        }
                    }
                    let mut m: msghdr = std::mem::zeroed();
                    assert_eq!((recvmsg(fd, &mut m, MSG_ERRQUEUE | MSG_DONTWAIT), errno()), (-1, EAGAIN));
                }
                assert_eq!(close(fd), 0);
            }
        }
        assert_eq!((send(-1, ptr::null(), 0, MSG_NOSIGNAL), errno()), (-1, EBADF));
    }
}

#[cfg(feature = "linux")]
#[test]
fn syncnt_raw_values_faults_and_aliases() {
    if !run_child("abi_tests::syncnt_raw_values_faults_and_aliases", "NTCP_SYNCNT_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let alias = dup(fd);
        for val in [0i32, 1, 127, 2] {
            if val != 0 { assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, (&raw const val).cast(), 4), 0); }
            for size in [0u32, 2, 4, 6] { let (mut len, mut b) = (size, [0xa5u8; 6]); assert!(getsockopt(alias, IPPROTO_TCP, TCP_SYNCNT, b.as_mut_ptr().cast(), &mut len) == 0 && len == size.min(4) && b[..len as usize] == val.to_ne_bytes()[..len as usize]); }
            for bad in [0i32, -1, 128] { assert_eq!((setsockopt(alias, IPPROTO_TCP, TCP_SYNCNT, (&raw const bad).cast(), 4), errno()), (-1, EINVAL)); }
            let mut len = 4;
            assert_eq!((setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, (&raw const val).cast(), 3), errno(), setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, ptr::null(), 4), errno(), getsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, ptr::null_mut(), &mut len), errno(), call(id, Op::Get(IPPROTO_TCP, TCP_SYNCNT)).unwrap().value), (-1, EINVAL, -1, EFAULT, -1, EFAULT, val));
        }
        let (mut val, mut len) = (0i32, 4);
        assert!(close(fd) == 0 && getsockopt(alias, IPPROTO_TCP, TCP_SYNCNT, (&raw mut val).cast(), &mut len) == 0 && val == 2 && close(alias) == 0);
    }
}

#[cfg(feature = "packet-test")]
#[test]
fn shared_abi_large_stream_read_requests() {
    const CHILD: &str = "NTCP_TEST_STREAM_READ_CHILD";
    if std::env::var_os(CHILD).is_none() { for k in ["read", "recv", "readv", "recvmsg", "recvfrom"] { run_child_env("abi_tests::shared_abi_large_stream_read_requests", CHILD, &[(CHILD, k)]); } return; }
    let kind = std::env::var(CHILD).unwrap();
    packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("immediate-ack"))).unwrap();
    unsafe {
        let recv_op = |fd: i32, p: *mut c_void, n: usize, flags: i32| -> ssize_t {
            let mut vecs = [iovec { iov_base: p, iov_len: 3 }, iovec { iov_base: p.wrapping_add(3), iov_len: n - 3 }];
            match kind.as_str() {
                "read" => read(fd, p, n), "recv" => recv(fd, p, n, flags), "readv" => readv(fd, vecs.as_ptr(), 2),
                "recvmsg" => { let mut m: msghdr = std::mem::zeroed(); (m.msg_iov, m.msg_iovlen) = (vecs.as_mut_ptr(), 2); recvmsg(fd, &mut m, flags) }
                _ => { let (mut peer, mut len): (sockaddr_in, socklen_t) = (std::mem::zeroed(), 16); let r = recvfrom(fd, p, n, flags, (&raw mut peer).cast(), &mut len); if r >= 0 { assert_eq!(peer.sin_port, 8080u16.to_be()); } else { assert_eq!(peer.sin_port, 0); } r }
            }
        };
        let ((fd, mut h), mut out) = (connected_pair(), vec![0xa5; 100_000]);
        inject_peer(h, TS, b"abcdef"); h.sequence += 6; assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, h.sequence);
        let fault = mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert_eq!((recv_op(fd, fault, out.len(), 0), errno(), munmap(fault, 4096)), (-1, EFAULT, 0));
        if matches!(kind.as_str(), "recv" | "recvmsg" | "recvfrom") { assert!(recv_op(fd, out.as_mut_ptr().cast(), out.len(), MSG_PEEK) == 6 && &out[..6] == b"abcdef"); }
        assert!(recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0) == 6 && &out[..6] == b"abcdef");
        let payload: Vec<u8> = (0..80_000).map(|n| (n % 251) as u8).collect();
        for ch in payload.chunks(1400) { inject_peer(h, TS, ch); h.sequence += ch.len() as u32; assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, h.sequence); }
        let mut got = Vec::new();
        while got.len() < payload.len() { let n = recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0); assert!(n > 0 && n as usize <= runtime::BYTES); got.extend_from_slice(&out[..n as usize]); }
        assert!(got == payload && recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0) == -1 && errno() == EAGAIN && packet_test::inject(vec![0; 65536]) == Err(EMSGSIZE));
        close(fd);
    }
    packet_test::stop();
}

#[cfg(all(feature = "packet-test", feature = "linux"))]
#[test]
fn shared_abi_inq_splice_and_lowat() {
    const CHILD: &str = "NTCP_TEST_INQ_ALL_CHILD";
    if std::env::var_os(CHILD).is_none() { for c in ["inq", "splice", "lowat", "pipeline-gso", "pipeline-paced-gso"] { run_child_env("abi_tests::shared_abi_inq_splice_and_lowat", CHILD, &[(CHILD, c)]); } return; }
    match std::env::var(CHILD).unwrap().as_str() {
        "inq" => {
            packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("immediate-ack"))).unwrap();
            unsafe {
                let recv_inq = |fd: i32, data: &mut [u8], flags: i32, exp: usize| -> i32 {
                    let (mut peer, mut ctrl): (sockaddr_in, [u8; 32]) = (std::mem::zeroed(), [0xaa; 32]);
                    let (mut iov, mut m): (_, msghdr) = (iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() }, std::mem::zeroed());
                    (m.msg_name, m.msg_namelen, m.msg_iov, m.msg_iovlen, m.msg_control, m.msg_controllen) = ((&raw mut peer).cast(), 16, &mut iov, 1, ctrl.as_mut_ptr().cast(), 24);
                    assert!(recvmsg(fd, &mut m, flags) == exp as isize && m.msg_controllen == 24 && i32::from_ne_bytes(ctrl[12..16].try_into().unwrap()) == TCP_INQ);
                    i32::from_ne_bytes(ctrl[16..20].try_into().unwrap())
                };
                let ((fd, mut h), mut peek, mut rest) = (connected_pair(), [0u8; 2], [0u8; 2]);
                inject_peer(h, TS, b"abcdef"); assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 107);
                assert_eq!(recv_inq(fd, &mut peek, MSG_PEEK, 2), 6); assert_eq!(&peek, b"ab");

                // Concurrent alias read + ancillary copy failure: no replay of ab, no loss of cd.
                let alias = dup(fd);
                assert!(alias >= 0);
                let (entered_tx, entered_rx) = std::sync::mpsc::channel();
                let (resume_tx, resume_rx) = std::sync::mpsc::channel();
                let reader = std::thread::spawn(move || {
                    READ_TO_BEFORE_LOCK.with(|hook| {
                        *hook.borrow_mut() = Some(Box::new(move || {
                            entered_tx.send(()).unwrap();
                            resume_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
                        }));
                    });
                    let mut data = [0u8; 2];
                    assert_eq!(read(alias, data.as_mut_ptr().cast(), 2), 2);
                    assert_eq!(&data, b"ab");
                    assert_eq!(close(alias), 0);
                });
                entered_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
                let fault = mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                assert_ne!(fault, MAP_FAILED);
                let mut iov = iovec { iov_base: peek.as_mut_ptr().cast(), iov_len: 2 };
                let mut m: msghdr = std::mem::zeroed();
                (m.msg_iov, m.msg_iovlen, m.msg_control, m.msg_controllen) = (&mut iov, 1, fault, 24);
                assert_eq!((recvmsg(fd, &mut m, 0), errno()), (-1, EFAULT));
                resume_tx.send(()).unwrap();
                reader.join().unwrap();
                assert_eq!(recv_inq(fd, &mut rest, 0, 2), 2); assert_eq!(&rest, b"cd");
                assert_eq!(recv_inq(fd, &mut rest, 0, 2), 0); assert_eq!(&rest, b"ef");

                // Address and payload faults leave data available for retry, then EOF reports INQ=1.
                (h.sequence, h.flags) = (107, h.flags | FIN); inject_peer(h, TS, b"xyz");
                assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 111);
                m.msg_control = ptr::null_mut(); m.msg_controllen = 0;
                (m.msg_name, m.msg_namelen) = (fault, 16);
                assert_eq!((recvmsg(fd, &mut m, 0), errno()), (-1, EFAULT));
                m.msg_name = ptr::null_mut(); m.msg_namelen = 0;
                (*m.msg_iov).iov_base = fault;
                assert_eq!((recvmsg(fd, &mut m, 0), errno()), (-1, EFAULT));
                let mut last = [0u8; 3];
                assert_eq!(recv_inq(fd, &mut last, 0, 3), 1); assert_eq!(&last, b"xyz");
                assert_eq!(recv_inq(fd, &mut last, 0, 0), 1);
                assert_eq!(read(fd, last.as_mut_ptr().cast(), 3), 0);
                assert_eq!((munmap(fault, 4096), close(fd)), (0, 0));
            }
        }
        "splice" => {
            packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("immediate-ack"))).unwrap();
            unsafe {
                let ((fd, mut h), mut pipe, mut b, mut avail) = (connected_pair(), [-1; 2], [0u8; 100], 0i32);
                (h.flags, h.urgent_pointer) = (h.flags | URG, 100); inject_peer(h, TS, &[7; 100]);
                assert!(syscall(SYS_pipe2, pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) == 0 && crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 100, 0) == 99);
                assert!(read(pipe[0], b.as_mut_ptr().cast(), 100) == 99 && crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 1, 0) == 0 && abi_ioctl(fd, FIONREAD, &mut avail) == 0 && avail == 1 && read(fd, b.as_mut_ptr().cast(), 1) == 1);
                close(pipe[0]); close(pipe[1]); close(fd);
            }
        }
        "lowat" => {
            packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("lowat4000,immediate-ack"))).unwrap();
            unsafe {
                let (fd, mut h) = connected_pair(); h.window = 0; inject_peer(h, TS, b"x"); assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 102);
                h.sequence = 102;
                let (alias, mut raw, mut len) = (dup(fd), u32::MAX, 4u32);
                assert!(alias >= 0 && getsockopt(alias, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (&raw mut raw).cast(), &mut len) == 0 && raw == 0);
                let epfd = readiness::epoll_create1(EPOLL_CLOEXEC);
                assert!(epfd >= 0);
                for registered in [fd, alias] {
                    let mut ev = epoll_event { events: (EPOLLOUT | EPOLLET) as u32, u64: registered as u64 };
                    assert_eq!(readiness::epoll_ctl(epfd, EPOLL_CTL_ADD, registered, &mut ev), 0);
                }
                let poll = |expected: i32| {
                    let mut p = [pollfd { fd, events: POLLOUT, revents: 0 }, pollfd { fd: alias, events: POLLOUT, revents: 0 }];
                    assert_eq!(readiness::poll(p.as_mut_ptr(), 2, 0), expected);
                    for entry in p { assert_eq!(entry.revents, if expected == 0 { 0 } else { POLLOUT }); }
                };
                let edges = |expected: i32| {
                    let mut evs = [epoll_event { events: 0, u64: 0 }; 2];
                    assert_eq!(readiness::epoll_wait(epfd, evs.as_mut_ptr(), 2, 0), expected);
                    if expected == 2 {
                        let mut ids = evs.map(|e| e.u64); ids.sort();
                        let mut want = [fd as u64, alias as u64]; want.sort();
                        assert_eq!(ids, want);
                    }
                };
                poll(2); edges(2); edges(0);
                let bytes = vec![7u8; 9000];
                assert_eq!(write(fd, bytes.as_ptr().cast(), 1999), 1999);
                poll(2);
                let iov = iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: 1 };
                assert_eq!(writev(alias, &iov, 1), 1);
                poll(0); edges(0);
                let fill = vec![7u8; 65535];
                let mut fiov = iovec { iov_base: fill.as_ptr().cast_mut().cast(), iov_len: fill.len() };
                let mut msg: msghdr = std::mem::zeroed(); (msg.msg_iov, msg.msg_iovlen) = (&mut fiov, 1);
                let tail = sendmsg(fd, &msg, MSG_MORE);
                assert!(tail > 2000 && tail < fill.len() as isize);
                let queued = 2000 + tail as usize;
                assert_eq!((send(alias, bytes.as_ptr().cast(), 1, MSG_MORE), errno()), (-1, EAGAIN));
                poll(0);
                for (val, exp) in [(u32::MAX, 2), (0, 0)] {
                    assert_eq!(setsockopt(alias, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (&raw const val).cast(), 4), 0);
                    assert_eq!(getsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (&raw mut raw).cast(), &mut len), 0);
                    assert_eq!(raw, val); poll(exp); edges(exp); edges(0);
                }
                h.window = 65535;
                inject_peer(h, TS, &[]);
                let mut sent = 0;
                while sent < queued {
                    let pkt = pkt_capture();
                    let (_, seg) = parse_tcp(&pkt);
                    sent += seg.payload.len();
                    h.acknowledgment = seg.header.sequence.wrapping_add(seg.payload.len() as u32);
                    inject_peer(h, TS, &[]);
                }
                assert_eq!(sent, queued);
                poll(2); edges(2); edges(0);
                assert_eq!((close(epfd), close(alias), close(fd)), (0, 0, 0));
            }
        }
        profile => {
            packet_test::start_with_options(packet_profile::profile(&format!("local=192.0.2.1,{profile}")).unwrap(), packet_test::Options { queue_capacity: 1, egress_capacity: 1 }).unwrap();
            let ((first, _), (second, _), payload, on) = (connected_pair(), connected_pair(), vec![0x5au8; 1608], 1i32);
            let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as i64;
            assert!(unsafe { write(first, payload.as_ptr().cast(), 1608) == 1608 && setsockopt(second, IPPROTO_TCP, TCP_NODELAY, (&raw const on).cast(), 4) == 0 });
            std::thread::sleep(std::time::Duration::from_millis(5));
            let start = std::time::Instant::now();
            let mut packets = Vec::new();
            while packets.len() != 3 {
                match packet_test::try_capture(65535) {
                    Ok((bytes, stamp)) => packets.push((bytes, stamp)),
                    Err(EAGAIN) if start.elapsed() < std::time::Duration::from_secs(2) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    result => panic!("capture: {result:?}"),
                }
            }
            let (mut next, mut total) = (parse_tcp(&packets[0].0).1.header.sequence, 0);
            for (bytes, stamp) in &packets {
                let (_, seg) = parse_tcp(bytes);
                assert_eq!(seg.header.sequence, next);
                assert!(!seg.payload.is_empty() && seg.payload.len() <= 536 && seg.payload.iter().all(|&b| b == 0x5a));
                next = next.wrapping_add(seg.payload.len() as u32);
                total += seg.payload.len();
                assert!(*stamp >= before);
            }
            assert_eq!(total, payload.len());
            assert!(packets[1].1 > packets[0].1 && packets[2].1 > packets[1].1);
            assert_eq!(packet_test::try_capture(65535), Err(EAGAIN));
            unsafe { close(first); close(second); }
        }
    }
    packet_test::stop();
}

#[cfg(all(feature = "packet-test", feature = "linux"))]
#[test]
fn public_authority_simultaneous_open_early_read_reset_and_fin() {
    if !run_child("abi_tests::public_authority_simultaneous_open_early_read_reset_and_fin", "NTCP_T4_PACKET_ABI_CHILD") { return; }
    packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
    let cfg = ntcp::EndpointConfig { connection: ntcp::ConnectionConfig { nagle: false, delayed_ack_us: 0, ..Default::default() }, ..Default::default() };
    let (opts, mut b) = (ntcp::ActiveOpenOptions::from(&cfg.connection), ntcp::Endpoint::new(cfg, [29; 32], 0, |_| true).unwrap());
    b.enable_fast_open().unwrap(); let lb = b.listen("192.0.2.2:8080".parse().unwrap(), 4).unwrap(); b.set_listener_fast_open(lb, 4).unwrap();
    let emit = |e: &mut ntcp::Endpoint| -> Vec<u8> { let mut tcp = [0; 4096]; let tx = e.poll_transmit(0, &mut tcp, 128).unwrap().packet.unwrap(); let mut pkt = vec![0; 20 + tx.len]; pkt[20..].copy_from_slice(&tcp[..tx.len]); ntcp_ip::encode(&mut pkt, tx, 0).unwrap(); pkt };
    let feed = |e: &mut ntcp::Endpoint, bytes: &[u8]| { let p = ntcp_ip::parse(bytes, false).unwrap(); e.input(0, p.ip, p.payload).unwrap(); };
    unsafe {
        let (warm, target) = (pkt_socket(), sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080));
        assert_eq!((sendto(warm, ptr::null(), 0, MSG_FASTOPEN, (&raw const target).cast(), 16), errno()), (-1, EINPROGRESS));
        feed(&mut b, &pkt_capture()); packet_test::inject(emit(&mut b)).unwrap(); feed(&mut b, &pkt_capture()); b.accept(lb).unwrap();
        let (authority, on, loc) = (pkt_socket(), 4i32, sockaddr_v4(Ipv4Addr::new(192, 0, 2, 1), 9000));
        assert!(setsockopt(authority, IPPROTO_TCP, TCP_FASTOPEN, (&raw const on).cast(), 4) == 0 && bind(authority, (&raw const loc).cast(), 16) == 0 && listen(authority, 4) == 0);
        b.connect_fast_open(0, "192.0.2.2:41001".parse().unwrap(), "192.0.2.1:9000".parse().unwrap(), &[]).unwrap();
        packet_test::inject(emit(&mut b)).unwrap(); feed(&mut b, &pkt_capture()); packet_test::inject(emit(&mut b)).unwrap();
        for (i, mode) in ["msg", "deferred", "reset", "fin-only", "fin-data"].into_iter().enumerate() {
            let (active, la, pa) = (pkt_socket(), sockaddr_v4(Ipv4Addr::new(192, 0, 2, 1), 42000 + i as u16 * 2), sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 42001 + i as u16 * 2));
            let alias = dup(active); assert_eq!(bind(active, (&raw const la).cast(), 16), 0); set_fast_open_receive_authority(alias, Some(authority)).unwrap();
            if mode == "deferred" {
                let one = 1i32;
                assert_eq!(setsockopt(active, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, (&raw const one).cast(), 4), 0);
                assert_eq!(connect(active, (&raw const pa).cast(), 16), 0);
                assert_eq!(set_fast_open_receive_authority(alias, None).unwrap_err().raw_os_error(), Some(EINVAL));
                assert_eq!(write(active, b"from-A".as_ptr().cast(), 6), 6);
            } else {
                assert_eq!(sendto(active, b"from-A".as_ptr().cast(), 6, MSG_FASTOPEN, (&raw const pa).cast(), 16), 6);
            }
            let (id_b, n) = b.connect_fast_open_with_receive_authority(0, format!("192.0.2.2:{}", 42001 + i * 2).parse().unwrap(), format!("192.0.2.1:{}", 42000 + i * 2).parse().unwrap(), if mode == "fin-only" { b"" } else { b"from-B" }, opts, None, ntcp::FastOpenClientPolicy::RequireCookie, Some(lb)).unwrap();
            assert_eq!(n, if mode == "fin-only" { 0 } else { 6 });
            let (sa, mut sb) = (pkt_capture(), emit(&mut b));
            if mode.starts_with("fin-") {
                let (ip, s) = parse_tcp(&sb);
                let hdr = wire::Header { flags: s.header.flags | FIN, ..s.header };
                let (raw_opts, payload) = (s.raw_options.to_vec(), s.payload.to_vec());
                wire::encode(ip, hdr, &raw_opts, &payload, &mut sb[20..]).unwrap();
            }
            feed(&mut b, &sa); packet_test::inject(sb).unwrap();
            let (ra, rb, mut cnt, mut buf) = (pkt_capture(), emit(&mut b), -1i32, [0u8; 16]);
            if mode.starts_with("fin-") {
                let expected = if mode == "fin-only" { 0 } else { 6 };
                assert!(abi_ioctl(alias, FIONREAD as _, &mut cnt) == 0 && cnt == expected);
                let ep = readiness::epoll_create1(EPOLL_CLOEXEC);
                let mut ev = epoll_event { events: (EPOLLIN | EPOLLOUT | EPOLLRDHUP) as u32, u64: 7 };
                assert_eq!(readiness::epoll_ctl(ep, EPOLL_CTL_ADD, alias, &mut ev), 0);
                for drained in [false, true] {
                    let mut p = pollfd { fd: alias, events: POLLIN | POLLOUT, revents: 0 };
                    assert!(readiness::poll(&mut p, 1, 0) == 1 && p.revents & (POLLIN | POLLOUT) == POLLIN);
                    assert!(readiness::epoll_wait(ep, &mut ev, 1, 0) == 1 && ev.events & (EPOLLIN | EPOLLOUT | EPOLLRDHUP) as u32 == (EPOLLIN | EPOLLRDHUP) as u32);
                    let want = if drained { 0 } else { expected as isize };
                    assert_eq!((recv(alias, buf.as_mut_ptr().cast(), 16, MSG_PEEK), read(active, buf.as_mut_ptr().cast(), 16)), (want, want));
                    if want != 0 { assert_eq!(&buf[..want as usize], b"from-B"); }
                    assert_eq!((connect(active, (&raw const pa).cast(), 16), errno()), (-1, EALREADY));
                }
                assert!(abi_ioctl(alias, FIONREAD as _, &mut cnt) == 0 && cnt == 0 && close(ep) == 0);
                continue;
            }
            assert!(abi_ioctl(alias, FIONREAD as _, &mut cnt) == 0 && cnt == 6);
            if mode == "reset" {
                b.abort(id_b).unwrap(); packet_test::inject(emit(&mut b)).unwrap();
                assert_eq!((connect(active, (&raw const pa).cast(), 16), errno(), recv(alias, buf.as_mut_ptr().cast(), 16, MSG_PEEK), read(active, buf.as_mut_ptr().cast(), 6)), (-1, ECONNREFUSED, 6, 6));
                assert!(&buf[..6] == b"from-B" && read(alias, buf.as_mut_ptr().cast(), 16) == -1 && errno() == ENOTCONN);
            } else {
                assert!(read(active, buf.as_mut_ptr().cast(), 2) == 2 && &buf[..2] == b"fr");
                feed(&mut b, &ra); packet_test::inject(rb).unwrap(); feed(&mut b, &pkt_capture()); packet_test::inject(emit(&mut b)).unwrap();
                assert!(read(alias, buf.as_mut_ptr().cast(), 16) == 4 && &buf[..4] == b"om-B");
            }
        }
        let _ = warm;
    }
    packet_test::stop();
}

/// Unconditional `TCP_INQ` concurrent alias read + ancillary/name/iov EFAULT ABI over `MockIo`.
#[cfg(feature = "linux")]
#[test]
fn mock_abi_inq_concurrent_alias_and_faults() {
    if !run_child("abi_tests::mock_abi_inq_concurrent_alias_and_faults", "NTCP_MOCK_ABI_INQ_CHILD") { return; }
    use crate::test_support::mock_abi::Wire;
    let wire = Wire::start_default(u32::MAX, true, false);
    unsafe {
        let recv_inq = |fd: i32, data: &mut [u8], flags: i32, exp: usize| -> i32 {
            let (mut peer, mut ctrl): (sockaddr_in, [u8; 32]) = (std::mem::zeroed(), [0xaa; 32]);
            let (mut iov, mut m): (_, msghdr) = (iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() }, std::mem::zeroed());
            (m.msg_name, m.msg_namelen, m.msg_iov, m.msg_iovlen, m.msg_control, m.msg_controllen) =
                ((&raw mut peer).cast(), 16, &mut iov, 1, ctrl.as_mut_ptr().cast(), 24);
            assert!(recvmsg(fd, &mut m, flags) == exp as isize && m.msg_controllen == 24 && i32::from_ne_bytes(ctrl[12..16].try_into().unwrap()) == TCP_INQ);
            i32::from_ne_bytes(ctrl[16..20].try_into().unwrap())
        };
        let ((fd, mut h), mut peek, mut rest) = (wire.connected_pair(&[]), [0u8; 2], [0u8; 2]);
        wire.inject_peer(h, &[], b"abcdef");
        assert_eq!(parse_tcp(&wire.capture_ip()).1.header.acknowledgment, 107);
        assert_eq!(recv_inq(fd, &mut peek, MSG_PEEK, 2), 6);
        assert_eq!(&peek, b"ab");

        let alias = dup(fd);
        assert!(alias >= 0);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            READ_TO_BEFORE_LOCK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    entered_tx.send(()).unwrap();
                    resume_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
                }));
            });
            let mut data = [0u8; 2];
            assert_eq!(read(alias, data.as_mut_ptr().cast(), 2), 2);
            assert_eq!(&data, b"ab");
            assert_eq!(close(alias), 0);
        });
        entered_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        let fault = mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert_ne!(fault, MAP_FAILED);
        let mut iov = iovec { iov_base: peek.as_mut_ptr().cast(), iov_len: 2 };
        let mut m: msghdr = std::mem::zeroed();
        (m.msg_iov, m.msg_iovlen, m.msg_control, m.msg_controllen) = (&mut iov, 1, fault, 24);
        assert_eq!((recvmsg(fd, &mut m, 0), errno()), (-1, EFAULT));
        resume_tx.send(()).unwrap();
        reader.join().unwrap();
        assert_eq!(recv_inq(fd, &mut rest, 0, 2), 2); assert_eq!(&rest, b"cd");
        assert_eq!(recv_inq(fd, &mut rest, 0, 2), 0); assert_eq!(&rest, b"ef");

        (h.sequence, h.flags) = (107, h.flags | FIN);
        wire.inject_peer(h, &[], b"xyz");
        assert_eq!(parse_tcp(&wire.capture_ip()).1.header.acknowledgment, 111);
        m.msg_control = ptr::null_mut(); m.msg_controllen = 0;
        (m.msg_name, m.msg_namelen) = (fault, 16);
        assert_eq!((recvmsg(fd, &mut m, 0), errno()), (-1, EFAULT));
        m.msg_name = ptr::null_mut(); m.msg_namelen = 0;
        (*m.msg_iov).iov_base = fault;
        assert_eq!((recvmsg(fd, &mut m, 0), errno()), (-1, EFAULT));
        let mut last = [0u8; 3];
        assert_eq!(recv_inq(fd, &mut last, 0, 3), 1); assert_eq!(&last, b"xyz");
        assert_eq!(recv_inq(fd, &mut last, 0, 0), 1);
        assert_eq!(read(fd, last.as_mut_ptr().cast(), 3), 0);
        assert_eq!((munmap(fault, 4096), close(fd)), (0, 0));
    }
}

/// Unconditional Contract #9 (`upstream/splice/tcp_splice_loop_test.pkt`):
/// URG-boundary `splice()` stopping before the urgent octet, `FIONREAD == 1`, `read(1) == 1`,
/// and resuming `splice()` cleanly afterwards (over `MockIo`, NO `packet-test`).
#[cfg(feature = "linux")]
#[test]
fn mock_abi_urg_boundary_splice() {
    if !run_child("abi_tests::mock_abi_urg_boundary_splice", "NTCP_MOCK_ABI_SPLICE_CHILD") { return; }
    use crate::test_support::mock_abi::Wire;
    let wire = Wire::start_default(u32::MAX, true, false);
    unsafe {
        let ((fd, mut h), mut pipe, mut b, mut avail) = (wire.connected_pair(&[]), [-1; 2], [0u8; 100], 0i32);
        (h.flags, h.urgent_pointer) = (h.flags | URG, 100);
        wire.inject_peer_and_flush(h, &[], &[7; 100]);
        assert_eq!(syscall(SYS_pipe2, pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
        assert_eq!(crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 100, 0), 99);
        assert_eq!(read(pipe[0], b.as_mut_ptr().cast(), 100), 99);
        assert_eq!(crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 1, 0), 0);
        assert_eq!(abi_ioctl(fd, FIONREAD, &mut avail), 0);
        assert_eq!(avail, 1);
        assert_eq!(read(fd, b.as_mut_ptr().cast(), 1), 1);
        (h.sequence, h.flags, h.urgent_pointer) = (201, ACK, 0);
        wire.inject_peer_and_flush(h, &[], b"after-urgent");
        assert_eq!(crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 12, 0), 12);
        assert_eq!(read(pipe[0], b.as_mut_ptr().cast(), 12), 12);
        assert_eq!(&b[..12], b"after-urgent");
        close(pipe[0]); close(pipe[1]); close(fd);
    }
}

/// Unconditional real-Runtime multi-alias `EPOLLET` + `TCP_NOTSENT_LOWAT` ABI over `MockIo`:
/// directly checks `epoll_wait` on BOTH aliases after window/ACK drain WITHOUT calling `poll()` first!
/// Catches Defect #9A, #9B, AND #9C through the full C ABI + `Runtime` + `Owner::run` loop.
#[cfg(feature = "linux")]
#[test]
fn mock_abi_multi_alias_epollet_lowat_without_poll() {
    if !run_child("abi_tests::mock_abi_multi_alias_epollet_lowat_without_poll", "NTCP_MOCK_ABI_LOWAT_CHILD") { return; }
    use crate::test_support::mock_abi::Wire;
    let wire = Wire::start_default(4000, true, false);
    unsafe {
        let (fd, mut h) = wire.connected_pair(&[]);
        h.window = 0;
        wire.inject_peer_and_flush(h, &[], b"x");
        assert_eq!(parse_tcp(&wire.capture_ip()).1.header.acknowledgment, 102);
        h.sequence = 102;
        let (alias, mut raw_v, mut len) = (dup(fd), u32::MAX, 4u32);
        assert!(alias >= 0 && getsockopt(alias, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (&raw mut raw_v).cast(), &mut len) == 0 && raw_v == 0);
        let epfd = readiness::epoll_create1(EPOLL_CLOEXEC);
        assert!(epfd >= 0);
        for registered in [fd, alias] {
            let mut ev = epoll_event { events: (EPOLLOUT | EPOLLET) as u32, u64: registered as u64 };
            assert_eq!(readiness::epoll_ctl(epfd, EPOLL_CTL_ADD, registered, &mut ev), 0);
        }
        let edges = |expected: i32| {
            let mut evs = [epoll_event { events: 0, u64: 0 }; 2];
            assert_eq!(readiness::epoll_wait(epfd, evs.as_mut_ptr(), 2, 0), expected);
            if expected == 2 {
                let mut ids = evs.map(|e| e.u64); ids.sort();
                let mut want = [fd as u64, alias as u64]; want.sort();
                assert_eq!(ids, want);
            }
        };
        edges(2); edges(0);
        let bytes = vec![7u8; 9000];
        assert_eq!(write(fd, bytes.as_ptr().cast(), 1999), 1999);
        let iov = iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: 1 };
        assert_eq!(writev(alias, &iov, 1), 1);
        edges(0);
        // Pure window reopen (no bytes ACKed!): service_egress drains unsent -> BOTH aliases wake WITHOUT poll()!
        h.window = 65535;
        wire.inject_peer_and_flush(h, &[], &[]);
        edges(2); edges(0);
        let mut sent = 0;
        while sent < 2000 {
            let pkt = wire.capture_ip();
            let (_, seg) = parse_tcp(&pkt);
            sent += seg.payload.len();
            h.acknowledgment = seg.header.sequence.wrapping_add(seg.payload.len() as u32);
        }
        wire.inject_peer_and_flush(h, &[], &[]);
        edges(0);
        assert_eq!((close(epfd), close(alias), close(fd)), (0, 0, 0));
    }
}

/// Phase 5 risk note: unconditional rehost of `shared_abi_large_stream_read_requests`
/// (`read`, `recv`, `readv`, `recvmsg`, `recvfrom`) onto `MockIo` (NO `packet-test`).
#[cfg(feature = "linux")]
#[test]
fn mock_abi_large_stream_read_requests() {
    const CHILD: &str = "NTCP_MOCK_STREAM_READ_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for k in ["read", "recv", "readv", "recvmsg", "recvfrom"] {
            run_child_env("abi_tests::mock_abi_large_stream_read_requests", CHILD, &[(CHILD, k)]);
        }
        return;
    }
    use crate::test_support::mock_abi::{LOCAL_IP, Wire};
    let kind = std::env::var(CHILD).unwrap();
    let mut cfg = SocketConfig::new("mock-abi-read", LOCAL_IP);
    cfg.io.prefix = Some(24);
    cfg.io.egress_capacity = 8;
    cfg.tcp.connection.receive_capacity = 256 * 1024;
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.nagle = false;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    let wire = Wire::start(cfg);
    unsafe {
        let recv_op = |fd: i32, p: *mut c_void, n: usize, flags: i32| -> ssize_t {
            let mut vecs = [iovec { iov_base: p, iov_len: 3 }, iovec { iov_base: p.wrapping_add(3), iov_len: n - 3 }];
            match kind.as_str() {
                "read" => read(fd, p, n),
                "recv" => recv(fd, p, n, flags),
                "readv" => readv(fd, vecs.as_ptr(), 2),
                "recvmsg" => {
                    let mut m: msghdr = std::mem::zeroed();
                    (m.msg_iov, m.msg_iovlen) = (vecs.as_mut_ptr(), 2);
                    recvmsg(fd, &mut m, flags)
                }
                _ => {
                    let (mut peer, mut len): (sockaddr_in, socklen_t) = (std::mem::zeroed(), 16);
                    let r = recvfrom(fd, p, n, flags, (&raw mut peer).cast(), &mut len);
                    if r >= 0 { assert_eq!(peer.sin_port, 8080u16.to_be()); } else { assert_eq!(peer.sin_port, 0); }
                    r
                }
            }
        };
        let ((fd, mut h), mut out) = (wire.connected_pair(&[]), vec![0xa5; 100_000]);
        wire.inject_peer(h, &[], b"abcdef");
        h.sequence += 6;
        assert_eq!(parse_tcp(&wire.capture_ip()).1.header.acknowledgment, h.sequence);
        let fault = mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert_eq!((recv_op(fd, fault, out.len(), 0), errno(), munmap(fault, 4096)), (-1, EFAULT, 0));
        if matches!(kind.as_str(), "recv" | "recvmsg" | "recvfrom") {
            assert!(recv_op(fd, out.as_mut_ptr().cast(), out.len(), MSG_PEEK) == 6 && &out[..6] == b"abcdef");
        }
        assert!(recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0) == 6 && &out[..6] == b"abcdef");
        let payload: Vec<u8> = (0..80_000).map(|n| (n % 251) as u8).collect();
        for ch in payload.chunks(1400) {
            wire.inject_peer(h, &[], ch);
            h.sequence += ch.len() as u32;
            assert_eq!(parse_tcp(&wire.capture_ip()).1.header.acknowledgment, h.sequence);
        }
        let mut got = Vec::new();
        while got.len() < payload.len() {
            let n = recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0);
            assert!(n > 0 && n as usize <= runtime::BYTES);
            got.extend_from_slice(&out[..n as usize]);
        }
        assert!(got == payload && recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0) == -1 && errno() == EAGAIN);
        close(fd);
    }
}

/// Unconditional Contract #11 (1/15): rehost of `public_authority_simultaneous_open_early_read_reset_and_fin`
/// onto `MockIo` (NO `packet-test`).
#[cfg(feature = "linux")]
#[test]
fn mock_abi_public_authority_simultaneous_open_early_read_reset_and_fin() {
    if !run_child("abi_tests::mock_abi_public_authority_simultaneous_open_early_read_reset_and_fin", "NTCP_MOCK_T4_ABI_CHILD") { return; }
    use crate::test_support::mock_abi::{LOCAL_IP, PEER_IP, Wire};
    let wire = Wire::start_default(u32::MAX, true, false);
    let cfg = ntcp::EndpointConfig { connection: ntcp::ConnectionConfig { nagle: false, delayed_ack_us: 0, timestamps: false, ..Default::default() }, ..Default::default() };
    let (opts, mut b) = (ntcp::ActiveOpenOptions::from(&cfg.connection), ntcp::Endpoint::new(cfg, [29; 32], 0, |_| true).unwrap());
    b.enable_fast_open().unwrap();
    let lb = b.listen("192.0.2.2:8080".parse().unwrap(), 4).unwrap();
    b.set_listener_fast_open(lb, 4).unwrap();
    let emit = |e: &mut ntcp::Endpoint| -> Vec<u8> {
        let mut tcp = [0; 4096];
        let tx = e.poll_transmit(0, &mut tcp, 128).unwrap().packet.unwrap();
        let mut pkt = vec![0; 20 + tx.len];
        pkt[20..].copy_from_slice(&tcp[..tx.len]);
        ntcp_ip::encode(&mut pkt, tx, 0).unwrap();
        pkt
    };
    let feed = |e: &mut ntcp::Endpoint, bytes: &[u8]| {
        let p = ntcp_ip::parse(bytes, false).unwrap();
        e.input(0, p.ip, p.payload).unwrap();
    };
    unsafe {
        let (warm, target) = (wire.socket(), sockaddr_v4(PEER_IP, 8080));
        assert_eq!((sendto(warm, ptr::null(), 0, MSG_FASTOPEN, (&raw const target).cast(), 16), errno()), (-1, EINPROGRESS));
        feed(&mut b, &wire.capture_ip()); wire.inject_ip(&emit(&mut b)); feed(&mut b, &wire.capture_ip()); b.accept(lb).unwrap();
        let (authority, on, loc) = (wire.socket(), 4i32, sockaddr_v4(LOCAL_IP, 9000));
        assert!(setsockopt(authority, IPPROTO_TCP, TCP_FASTOPEN, (&raw const on).cast(), 4) == 0 && bind(authority, (&raw const loc).cast(), 16) == 0 && listen(authority, 4) == 0);
        b.connect_fast_open(0, "192.0.2.2:41001".parse().unwrap(), "192.0.2.1:9000".parse().unwrap(), &[]).unwrap();
        wire.inject_ip(&emit(&mut b)); feed(&mut b, &wire.capture_ip()); wire.inject_ip(&emit(&mut b));
        for (i, mode) in ["msg", "deferred", "reset", "fin-only", "fin-data"].into_iter().enumerate() {
            let (active, la, pa) = (wire.socket(), sockaddr_v4(LOCAL_IP, 42000 + i as u16 * 2), sockaddr_v4(PEER_IP, 42001 + i as u16 * 2));
            let alias = dup(active); assert_eq!(bind(active, (&raw const la).cast(), 16), 0); set_fast_open_receive_authority(alias, Some(authority)).unwrap();
            if mode == "deferred" {
                let one = 1i32;
                assert_eq!(setsockopt(active, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, (&raw const one).cast(), 4), 0);
                assert_eq!(connect(active, (&raw const pa).cast(), 16), 0);
                assert_eq!(set_fast_open_receive_authority(alias, None).unwrap_err().raw_os_error(), Some(EINVAL));
                assert_eq!(write(active, b"from-A".as_ptr().cast(), 6), 6);
            } else {
                assert_eq!(sendto(active, b"from-A".as_ptr().cast(), 6, MSG_FASTOPEN, (&raw const pa).cast(), 16), 6);
            }
            let (id_b, n) = b.connect_fast_open_with_receive_authority(0, format!("192.0.2.2:{}", 42001 + i * 2).parse().unwrap(), format!("192.0.2.1:{}", 42000 + i * 2).parse().unwrap(), if mode == "fin-only" { b"" } else { b"from-B" }, opts, None, ntcp::FastOpenClientPolicy::RequireCookie, Some(lb)).unwrap();
            assert_eq!(n, if mode == "fin-only" { 0 } else { 6 });
            let (sa, mut sb) = (wire.capture_ip(), emit(&mut b));
            if mode.starts_with("fin-") {
                let (ip, s) = parse_tcp(&sb);
                let hdr = wire::Header { flags: s.header.flags | FIN, ..s.header };
                let (raw_opts, payload) = (s.raw_options.to_vec(), s.payload.to_vec());
                wire::encode(ip, hdr, &raw_opts, &payload, &mut sb[20..]).unwrap();
            }
            feed(&mut b, &sa); wire.inject_ip(&sb);
            let (ra, rb, mut cnt, mut buf) = (wire.capture_ip(), emit(&mut b), -1i32, [0u8; 16]);
            if mode.starts_with("fin-") {
                let expected = if mode == "fin-only" { 0 } else { 6 };
                assert!(abi_ioctl(alias, FIONREAD as _, &mut cnt) == 0 && cnt == expected);
                let ep = readiness::epoll_create1(EPOLL_CLOEXEC);
                let mut ev = epoll_event { events: (EPOLLIN | EPOLLOUT | EPOLLRDHUP) as u32, u64: 7 };
                assert_eq!(readiness::epoll_ctl(ep, EPOLL_CTL_ADD, alias, &mut ev), 0);
                for drained in [false, true] {
                    let mut p = pollfd { fd: alias, events: POLLIN | POLLOUT, revents: 0 };
                    assert!(readiness::poll(&mut p, 1, 0) == 1 && p.revents & (POLLIN | POLLOUT) == POLLIN);
                    assert!(readiness::epoll_wait(ep, &mut ev, 1, 0) == 1 && ev.events & (EPOLLIN | EPOLLOUT | EPOLLRDHUP) as u32 == (EPOLLIN | EPOLLRDHUP) as u32);
                    let want = if drained { 0 } else { expected as isize };
                    assert_eq!((recv(alias, buf.as_mut_ptr().cast(), 16, MSG_PEEK), read(active, buf.as_mut_ptr().cast(), 16)), (want, want));
                    if want != 0 { assert_eq!(&buf[..want as usize], b"from-B"); }
                    assert_eq!((connect(active, (&raw const pa).cast(), 16), errno()), (-1, EALREADY));
                }
                assert!(abi_ioctl(alias, FIONREAD as _, &mut cnt) == 0 && cnt == 0 && close(ep) == 0);
                continue;
            }
            assert!(abi_ioctl(alias, FIONREAD as _, &mut cnt) == 0 && cnt == 6);
            if mode == "reset" {
                b.abort(id_b).unwrap(); wire.inject_ip_and_flush(&emit(&mut b));
                assert_eq!((connect(active, (&raw const pa).cast(), 16), errno(), recv(alias, buf.as_mut_ptr().cast(), 16, MSG_PEEK), read(active, buf.as_mut_ptr().cast(), 6)), (-1, ECONNREFUSED, 6, 6));
                assert!(&buf[..6] == b"from-B" && read(alias, buf.as_mut_ptr().cast(), 16) == -1 && errno() == ENOTCONN);
            } else {
                assert!(read(active, buf.as_mut_ptr().cast(), 2) == 2 && &buf[..2] == b"fr");
                feed(&mut b, &ra); wire.inject_ip(&rb); feed(&mut b, &wire.capture_ip()); wire.inject_ip_and_flush(&emit(&mut b));
                assert!(read(alias, buf.as_mut_ptr().cast(), 16) == 4 && &buf[..4] == b"om-B");
            }
        }
        let _ = warm;
    }
}
