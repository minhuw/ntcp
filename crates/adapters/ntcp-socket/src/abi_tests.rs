// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{ipv4_tcp, parse_tcp, run_child, run_child_env, sockaddr_v4};
#[cfg(feature = "packet-test")]
use crate::test_support::{pkt_capture, pkt_socket, upstream_profile};
#[cfg(feature = "packet-test")]
use ntcp::wire::{self, ACK, FIN, SYN, URG};

#[cfg(feature = "packet-test")]
unsafe extern "C" {
    #[link_name = "ioctl"]
    fn abi_ioctl(fd: i32, request: c_ulong, ...) -> i32;
}

fn new_managed(op: Op) -> (i32, u64) {
    let id = call(0, op).unwrap().value as u64;
    let (fd, tok) = token(SOCK_CLOEXEC).unwrap();
    install(fd, tok, id).unwrap();
    (fd, id)
}

#[cfg(feature = "packet-test")]
const TS: &[u8] = &[1, 1, 8, 10, 0, 0, 0, 100, 0, 0, 0, 0];

#[cfg(feature = "packet-test")]
fn inject_peer(h: wire::Header, options: &[u8], payload: &[u8]) {
    packet_test::inject(ipv4_tcp(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        h,
        options,
        payload,
    ))
    .unwrap();
}

#[cfg(feature = "packet-test")]
fn connected_pair() -> (i32, wire::Header) {
    unsafe {
        let fd = pkt_socket();
        let addr = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
        assert_eq!(connect(fd, (&raw const addr).cast(), 16), -1);
        assert_eq!(errno(), EINPROGRESS);
        #[cfg(feature = "linux")]
        {
            let on = 1i32;
            assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&raw const on).cast(), 4), 0);
        }
        let syn = parse_tcp(&pkt_capture()).1.header;
        let h = wire::Header {
            source_port: 8080,
            destination_port: syn.source_port,
            sequence: 100,
            acknowledgment: syn.sequence.wrapping_add(1),
            flags: SYN | ACK,
            window: 65535,
            urgent_pointer: 0,
        };
        inject_peer(h, TS, &[]);
        assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 101);
        (fd, wire::Header { sequence: 101, flags: ACK, ..h })
    }
}

#[test]
fn config_cookie_policy_is_explicit_and_redacted() {
    let base = "io.interface=ntcp0\nio.address=192.168.0.1\n";
    let default = SocketConfig::parse(base).unwrap();
    assert!(matches!(default.fast_open_cookie_policy, FastOpenCookiePolicy::HmacSha256));
    assert_eq!(default.socket, SocketPolicy::default());
    for suffix in [
        "socket.fast_open_cookie=linux-siphash24",
        "socket.fast_open_cookie=aes",
        "socket.fast_open_key=00112233445566778899aabbccddeeff",
        "socket.fast_open_cookie=hmac-sha256\nsocket.fast_open_key=00112233445566778899aabbccddeeff",
        "socket.fast_open_cookie=hmac-sha256\nsocket.fast_open_cookie=hmac-sha256",
        "socket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key=short",
        "socket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key=00112233445566778899aabbccddeefg",
        "socket.fast_open_cookie=linux-siphash24\nsocket.fast_open_key=00112233445566778899aabbccddeeff00",
    ] {
        assert_eq!(
            SocketConfig::parse(&format!("{base}{suffix}")).unwrap_err().to_string(),
            "invalid socket configuration"
        );
    }
    let mut clock = ntcp_clock::TransportClock::new().unwrap();
    let now = clock.sample().unwrap().ticks;
    let text = format!(
        "{base}socket.fast_open_key=00112233445566778899AABBCCDDEEFF\n\
         socket.fast_open_cookie=linux-siphash24\n\
         socket.fast_open_key_boot_id={}\n\
         socket.fast_open_key_not_before_us={now}\n\
         socket.fast_open_key_issue_until_us={until}\n\
         socket.fast_open_key_accept_until_us={until}\n",
        clock.characterization().boot_id,
        until = now + 3_600_000_000,
    );
    let result = SocketConfig::parse(&text);
    #[cfg(not(feature = "tfo-linux-cookie"))]
    assert!(result.is_err());
    #[cfg(feature = "tfo-linux-cookie")]
    {
        let cfg = result.unwrap();
        assert!(matches!(cfg.fast_open_cookie_policy, FastOpenCookiePolicy::LinuxSipHash24(_)));
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]") && !dbg.contains("00112233"));
    }
}

#[test]
fn binary_key_public_abi_faults_lengths_aliases_and_unsupported_get() {
    if !run_child("abi_tests::binary_key_public_abi_faults_lengths_aliases_and_unsupported_get", "NTCP_COOKIE_ABI_CHILD") {
        return;
    }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let alias = dup(fd);
        assert!(alias >= 0);
        let key = [0xabu8; 32];
        let set = |fd, p, len| setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_KEY, p, len);
        #[cfg(all(feature = "linux", feature = "tfo-linux-cookie"))]
        {
            assert_eq!(set(fd, key.as_ptr().cast(), 16), 0);
            let other = [0xcdu8; 16];
            assert_eq!((set(alias, other.as_ptr().cast(), 16), errno()), (-1, EINVAL));
            for len in [0, 4, 15, 17, 32, u32::MAX] {
                assert_eq!((set(alias, key.as_ptr().cast(), len), errno()), (-1, EINVAL));
            }
            for p in [ptr::null(), ptr::dangling::<c_void>()] {
                assert_eq!((set(alias, p, 16), errno()), (-1, EFAULT));
            }
            let page = sysconf(_SC_PAGESIZE) as usize;
            let map = mmap(ptr::null_mut(), page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            assert_ne!(map, MAP_FAILED);
            assert_eq!(mprotect(map.add(page), page, PROT_NONE), 0);
            assert_eq!((set(alias, map.add(page - 8), 16), errno()), (-1, EFAULT));
            assert_eq!(munmap(map, page * 2), 0);
            call(id, Op::Listen(4)).unwrap();
            assert_eq!(set(alias, key.as_ptr().cast(), 16), 0);
        }
        #[cfg(not(all(feature = "linux", feature = "tfo-linux-cookie")))]
        {
            assert_eq!((set(fd, key.as_ptr().cast(), 16), errno()), (-1, ENOPROTOOPT));
            assert_eq!((set(fd, ptr::null(), 16), errno()), (-1, ENOPROTOOPT));
        }
        let (mut bytes, mut len) = ([0xa5u8; 32], 32);
        assert_eq!((getsockopt(alias, IPPROTO_TCP, TCP_FASTOPEN_KEY, bytes.as_mut_ptr().cast(), &mut len), errno()), (-1, ENOPROTOOPT));
        assert_eq!((bytes, len), ([0xa5; 32], 32));
        assert_eq!(close(fd), 0);
        assert_eq!(owned(alias).unwrap(), Some(id));
        assert_eq!(close(alias), 0);
        assert_eq!(call(id, Op::Ready).unwrap_err(), EBADF);
        assert_eq!((set(alias, key.as_ptr().cast(), 16), errno()), (-1, EBADF));
    }
}

#[cfg(not(feature = "linux"))]
#[test]
fn disabled_linux_options_preserve_native_and_posix_abi() {
    if !run_child("abi_tests::disabled_linux_options_preserve_native_and_posix_abi", "NTCP_DISABLED_LINUX_ABI_CHILD") {
        return;
    }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        for (level, names) in [
            (IPPROTO_TCP, &[TCP_CORK, TCP_INFO, TCP_CC_INFO, TCP_USER_TIMEOUT, TCP_NOTSENT_LOWAT, TCP_INQ, TCP_KEEPIDLE, TCP_KEEPINTVL, TCP_KEEPCNT, TCP_FASTOPEN, TCP_FASTOPEN_CONNECT, TCP_FASTOPEN_KEY, TCP_SYNCNT][..]),
            (SOL_SOCKET, &[SO_ZEROCOPY, SO_DOMAIN, SO_PROTOCOL, 37, 65][..]),
            (IPPROTO_IP, &[IP_FREEBIND, IP_MTU_DISCOVER, IP_MTU][..]),
            (IPPROTO_IPV6, &[IPV6_FREEBIND][..]),
        ] {
            for &name in names {
                let mut bytes = [0xa5u8; 32];
                for p in [bytes.as_mut_ptr().cast(), ptr::null_mut(), ptr::dangling_mut::<c_void>()] {
                    for req in [0, 4, 32, u32::MAX] {
                        assert_eq!((setsockopt(fd, level, name, p, req), errno()), (-1, ENOPROTOOPT));
                        let mut len = req;
                        assert_eq!((getsockopt(fd, level, name, p, &mut len), errno()), (-1, ENOPROTOOPT));
                        assert_eq!(len, req);
                    }
                    assert_eq!((getsockopt(fd, level, name, p, ptr::null_mut()), errno()), (-1, ENOPROTOOPT));
                }
                assert_eq!(bytes, [0xa5; 32]);
            }
        }
        call(id, Op::Set(IPPROTO_TCP, TCP_CORK, 1)).unwrap();
        assert_eq!(call(id, Op::Get(IPPROTO_TCP, TCP_CORK)).unwrap().value, 1);
        for (level, name, val) in [(IPPROTO_TCP, TCP_NODELAY, 1i32), (SOL_SOCKET, SO_REUSEADDR, 1), (SOL_SOCKET, SO_KEEPALIVE, 1), (IPPROTO_IP, IP_TOS, 40)] {
            assert_eq!(setsockopt(fd, level, name, (&raw const val).cast(), 4), 0);
            let (mut out, mut len) = (-1i32, 4);
            assert_eq!(getsockopt(fd, level, name, (&raw mut out).cast(), &mut len), 0);
            assert_eq!((out, len), (val, 4));
        }
        for (old, new) in [(SO_RCVTIMEO, 66), (SO_SNDTIMEO, 67)] {
            let val = [2i64, 345];
            assert_eq!(setsockopt(fd, SOL_SOCKET, old, val.as_ptr().cast(), 16), 0);
            let (mut out, mut len) = ([0i64; 2], 16);
            assert_eq!(getsockopt(fd, SOL_SOCKET, new, out.as_mut_ptr().cast(), &mut len), 0);
            assert_eq!((out, len), (val, 16));
        }
        assert_eq!((setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, ptr::null(), 4), errno()), (-1, EFAULT));
        assert_eq!(close(fd), 0);

        // Native raw socket still forwards Linux extensions through the wrapper.
        let native = syscall(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP) as i32;
        assert!(native >= 0 && owned(native).unwrap().is_none());
        let one = 1i32;
        assert_eq!(setsockopt(native, IPPROTO_TCP, TCP_CORK, (&raw const one).cast(), 4), 0);
        let (mut out, mut len) = (-1i32, 4);
        assert_eq!(getsockopt(native, IPPROTO_TCP, TCP_CORK, (&raw mut out).cast(), &mut len), 0);
        assert_eq!(out, 1);
        assert_eq!(close(native), 0);
    }
}

#[cfg(feature = "linux")]
#[test]
fn unconnected_stream_send_errno_payload_and_sigpipe_match_native() {
    if !run_child("abi_tests::unconnected_stream_send_errno_payload_and_sigpipe_match_native", "NTCP_UNCONNECTED_SEND_CHILD") {
        return;
    }
    unsafe {
        assert_ne!(libc::signal(SIGPIPE, SIG_DFL), SIG_ERR);
        let mut mask: sigset_t = std::mem::zeroed();
        sigemptyset(&mut mask);
        sigaddset(&mut mask, SIGPIPE);
        assert_eq!(pthread_sigmask(SIG_BLOCK, &mask, ptr::null_mut()), 0);
        assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
        for managed in [false, true] {
            for state in 0..3 {
                let (fd, id) = if managed {
                    new_managed(Op::New(SOCK_NONBLOCK))
                } else {
                    let fd = syscall(SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) as i32;
                    assert!(fd >= 0);
                    (fd, 0)
                };
                if state != 0 {
                    if managed {
                        call(id, Op::Bind("10.73.0.2:0".parse().unwrap())).unwrap();
                    } else {
                        let addr = sockaddr_v4(Ipv4Addr::LOCALHOST, 0);
                        assert_eq!(syscall(SYS_bind, fd, &addr, 16), 0);
                    }
                }
                if state == 2 {
                    assert_eq!(listen(fd, 1), 0);
                }
                for (zerocopy, no_signal) in [(false, false), (false, true), (true, true)] {
                    let on = i32::from(zerocopy);
                    assert_eq!(setsockopt(fd, SOL_SOCKET, SO_ZEROCOPY, (&raw const on).cast(), 4), 0);
                    let flags = if zerocopy { MSG_ZEROCOPY } else { 0 } | if no_signal { MSG_NOSIGNAL } else { 0 };
                    for (p, len) in [(ptr::null(), 0), (b"x".as_ptr().cast(), 1), (ptr::dangling::<c_void>(), 1)] {
                        for op in 0..3 {
                            if op == 2 && no_signal { continue; }
                            let res = match op {
                                0 => send(fd, p, len, flags),
                                1 => {
                                    let mut iov = iovec { iov_base: p.cast_mut(), iov_len: len };
                                    let mut msg: msghdr = std::mem::zeroed();
                                    msg.msg_iov = &mut iov;
                                    msg.msg_iovlen = 1;
                                    sendmsg(fd, &msg, flags)
                                }
                                _ => write(fd, p, len),
                            };
                            assert_eq!((res, errno()), (-1, EPIPE));
                            let ts = timespec { tv_sec: 0, tv_nsec: 0 };
                            let sig = sigtimedwait(&mask, ptr::null_mut(), &ts);
                            assert_eq!(sig, if no_signal { -1 } else { SIGPIPE });
                        }
                    }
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
    if !run_child("abi_tests::syncnt_raw_values_faults_and_aliases", "NTCP_SYNCNT_CHILD") {
        return;
    }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let alias = dup(fd);
        for val in [0i32, 1, 127, 2] {
            if val != 0 {
                assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, (&raw const val).cast(), 4), 0);
            }
            for size in [0u32, 2, 4, 6] {
                let (mut len, mut bytes) = (size, [0xa5u8; 6]);
                assert_eq!(getsockopt(alias, IPPROTO_TCP, TCP_SYNCNT, bytes.as_mut_ptr().cast(), &mut len), 0);
                assert_eq!(len, size.min(4));
                assert_eq!(&bytes[..len as usize], &val.to_ne_bytes()[..len as usize]);
            }
            for bad in [0i32, -1, 128, i32::MAX] {
                assert_eq!((setsockopt(alias, IPPROTO_TCP, TCP_SYNCNT, (&raw const bad).cast(), 4), errno()), (-1, EINVAL));
            }
            assert_eq!((setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, (&raw const val).cast(), 3), errno()), (-1, EINVAL));
            assert_eq!((setsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, ptr::null(), 4), errno()), (-1, EFAULT));
            let mut len = 4;
            assert_eq!((getsockopt(fd, IPPROTO_TCP, TCP_SYNCNT, ptr::null_mut(), &mut len), errno()), (-1, EFAULT));
            assert_eq!(call(id, Op::Get(IPPROTO_TCP, TCP_SYNCNT)).unwrap().value, val);
        }
        assert_eq!(close(fd), 0);
        let (mut val, mut len) = (0i32, 4);
        assert_eq!(getsockopt(alias, IPPROTO_TCP, TCP_SYNCNT, (&raw mut val).cast(), &mut len), 0);
        assert_eq!(val, 2);
        assert_eq!(close(alias), 0);
    }
}

#[cfg(feature = "packet-test")]
#[test]
fn shared_abi_large_stream_read_requests() {
    const CHILD: &str = "NTCP_TEST_STREAM_READ_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for kind in ["read", "recv", "readv", "recvmsg", "recvfrom"] {
            run_child_env("abi_tests::shared_abi_large_stream_read_requests", CHILD, &[(CHILD, kind)]);
        }
        return;
    }
    let kind = std::env::var(CHILD).unwrap();
    packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("immediate-ack"))).unwrap();
    unsafe {
        let recv_op = |fd: i32, p: *mut c_void, n: usize, flags: i32| -> ssize_t {
            let mut vecs = [iovec { iov_base: p, iov_len: 3 }, iovec { iov_base: p.wrapping_add(3), iov_len: n - 3 }];
            match kind.as_str() {
                "read" => read(fd, p, n),
                "recv" => recv(fd, p, n, flags),
                "readv" => readv(fd, vecs.as_ptr(), 2),
                "recvmsg" => {
                    let mut m: msghdr = std::mem::zeroed();
                    m.msg_iov = vecs.as_mut_ptr();
                    m.msg_iovlen = 2;
                    recvmsg(fd, &mut m, flags)
                }
                "recvfrom" => {
                    let (mut peer, mut len): (sockaddr_in, socklen_t) = (std::mem::zeroed(), 16);
                    let r = recvfrom(fd, p, n, flags, (&raw mut peer).cast(), &mut len);
                    assert_eq!((peer.sin_family, peer.sin_port), (AF_INET as u16, 8080u16.to_be()));
                    r
                }
                _ => unreachable!(),
            }
        };
        let (fd, mut h) = connected_pair();
        let mut out = vec![0xa5; 100_000];
        inject_peer(h, TS, b"abcdef");
        h.sequence += 6;
        assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, h.sequence);
        let fault = mmap(ptr::null_mut(), 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert_eq!((recv_op(fd, fault, out.len(), 0), errno()), (-1, EFAULT));
        munmap(fault, 4096);
        if matches!(kind.as_str(), "recv" | "recvmsg" | "recvfrom") {
            assert_eq!(recv_op(fd, out.as_mut_ptr().cast(), out.len(), MSG_PEEK), 6);
            assert_eq!(&out[..6], b"abcdef");
        }
        assert_eq!(recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0), 6);
        assert_eq!(&out[..6], b"abcdef");
        let payload: Vec<u8> = (0..80_000).map(|n| (n % 251) as u8).collect();
        for chunk in payload.chunks(1400) {
            inject_peer(h, TS, chunk);
            h.sequence += chunk.len() as u32;
            assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, h.sequence);
        }
        let mut got = Vec::new();
        while got.len() < payload.len() {
            let n = recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0);
            assert!(n > 0 && n as usize <= runtime::BYTES);
            got.extend_from_slice(&out[..n as usize]);
        }
        assert_eq!(got, payload);
        assert_eq!((recv_op(fd, out.as_mut_ptr().cast(), out.len(), 0), errno()), (-1, EAGAIN));
        assert_eq!(packet_test::inject(vec![0; 65536]), Err(EMSGSIZE));
        close(fd);
    }
    packet_test::stop();
}

#[cfg(all(feature = "packet-test", feature = "linux"))]
#[test]
fn shared_abi_inq_splice_and_lowat() {
    const CHILD: &str = "NTCP_TEST_INQ_ALL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for case in ["inq", "splice", "lowat", "pipeline"] {
            run_child_env("abi_tests::shared_abi_inq_splice_and_lowat", CHILD, &[(CHILD, case)]);
        }
        return;
    }
    let case = std::env::var(CHILD).unwrap();
    let recv_inq = |fd: i32, data: &mut [u8], flags: i32, expect: usize| -> i32 {
        unsafe {
            let (mut peer, mut ctrl): (sockaddr_in, [u8; 32]) = (std::mem::zeroed(), [0xaa; 32]);
            let mut iov = iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
            let mut m: msghdr = std::mem::zeroed();
            m.msg_name = (&raw mut peer).cast();
            m.msg_namelen = 16;
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            m.msg_control = ctrl.as_mut_ptr().cast();
            m.msg_controllen = 24;
            assert_eq!(recvmsg(fd, &mut m, flags), expect as isize);
            assert_eq!(m.msg_controllen, 24);
            assert_eq!(i32::from_ne_bytes(ctrl[8..12].try_into().unwrap()), IPPROTO_TCP);
            assert_eq!(i32::from_ne_bytes(ctrl[12..16].try_into().unwrap()), TCP_INQ);
            i32::from_ne_bytes(ctrl[16..20].try_into().unwrap())
        }
    };
    match case.as_str() {
        "inq" => {
            packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("immediate-ack"))).unwrap();
            unsafe {
                let (fd, mut h) = connected_pair();
                inject_peer(h, TS, b"abcdef");
                assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 107);
                let mut buf = [0u8; 2];
                assert_eq!(recv_inq(fd, &mut buf, MSG_PEEK, 2), 6);
                assert_eq!(recv_inq(fd, &mut buf, 0, 2), 4);
                assert_eq!(&buf, b"ab");
                h.sequence = 107;
                h.flags |= FIN;
                inject_peer(h, TS, b"xy");
                assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 110);
                let mut rest = [0u8; 6];
                assert_eq!(recv_inq(fd, &mut rest, 0, 6), 1);
                assert_eq!(&rest, b"cdefxy");
                assert_eq!(recv_inq(fd, &mut rest, 0, 0), 1);
                close(fd);
            }
        }
        "splice" => {
            packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("immediate-ack"))).unwrap();
            unsafe {
                let (fd, mut h) = connected_pair();
                h.flags |= URG;
                h.urgent_pointer = 100;
                inject_peer(h, TS, &[7; 100]);
                let mut pipe = [-1; 2];
                assert_eq!(syscall(SYS_pipe2, pipe.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC), 0);
                assert_eq!(crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 100, 0), 99);
                let mut b = [0u8; 100];
                assert_eq!(read(pipe[0], b.as_mut_ptr().cast(), 100), 99);
                assert_eq!(crate::file_transfer::splice(fd, ptr::null_mut(), pipe[1], ptr::null_mut(), 1, 0), 0);
                let mut avail = 0i32;
                assert_eq!(abi_ioctl(fd, FIONREAD, &mut avail), 0);
                assert_eq!(avail, 1);
                assert_eq!(read(fd, b.as_mut_ptr().cast(), 1), 1);
                close(pipe[0]);
                close(pipe[1]);
                close(fd);
            }
        }
        "lowat" => {
            packet_test::start((Ipv4Addr::new(192, 0, 2, 1), upstream_profile("lowat4000,immediate-ack"))).unwrap();
            unsafe {
                let (fd, mut h) = connected_pair();
                h.window = 0;
                inject_peer(h, TS, b"x");
                assert_eq!(parse_tcp(&pkt_capture()).1.header.acknowledgment, 102);
                let alias = dup(fd);
                let mut raw = u32::MAX;
                let mut len = 4;
                assert_eq!(getsockopt(alias, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (&raw mut raw).cast(), &mut len), 0);
                assert_eq!(raw, 0);
                let bytes = vec![7u8; 4096];
                assert_eq!(write(fd, bytes.as_ptr().cast(), 2000), 2000);
                let mut p = pollfd { fd: alias, events: POLLOUT, revents: 0 };
                assert_eq!(readiness::poll(&mut p, 1, 0), 0);
                let unlim = u32::MAX;
                assert_eq!(setsockopt(alias, IPPROTO_TCP, TCP_NOTSENT_LOWAT, (&raw const unlim).cast(), 4), 0);
                assert_eq!(readiness::poll(&mut p, 1, 0), 1);
                close(alias);
                close(fd);
            }
        }
        "pipeline" => {
            packet_test::start_with_options(
                packet_profile::profile("local=192.0.2.1,pipeline-paced-gso").unwrap(),
                packet_test::Options { queue_capacity: 1, egress_capacity: 1 },
            )
            .unwrap();
            let (first, _) = connected_pair();
            let (second, _) = connected_pair();
            let payload = vec![0x5au8; 1608];
            assert_eq!(unsafe { write(first, payload.as_ptr().cast(), payload.len()) }, 1608);
            let on = 1i32;
            assert_eq!(unsafe { setsockopt(second, IPPROTO_TCP, TCP_NODELAY, (&raw const on).cast(), 4) }, 0);
            let mut pkts = Vec::new();
            while pkts.len() < 3 {
                pkts.push(pkt_capture());
            }
            let total: usize = pkts.iter().map(|b| parse_tcp(b).1.payload.len()).sum();
            assert_eq!(total, 1608);
            unsafe { close(first); close(second); }
        }
        _ => unreachable!(),
    }
    packet_test::stop();
}

#[cfg(all(feature = "packet-test", feature = "linux"))]
#[test]
fn public_authority_simultaneous_open_early_read_reset_and_fin() {
    if !run_child("abi_tests::public_authority_simultaneous_open_early_read_reset_and_fin", "NTCP_T4_PACKET_ABI_CHILD") {
        return;
    }
    packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
    let cfg = ntcp::EndpointConfig {
        connection: ntcp::ConnectionConfig { nagle: false, delayed_ack_us: 0, ..Default::default() },
        ..Default::default()
    };
    let opts = ntcp::ActiveOpenOptions::from(&cfg.connection);
    let mut b = ntcp::Endpoint::new(cfg, [29; 32], 0, |_| true).unwrap();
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
        let warm = pkt_socket();
        let target = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
        assert_eq!((sendto(warm, ptr::null(), 0, MSG_FASTOPEN, (&raw const target).cast(), 16), errno()), (-1, EINPROGRESS));
        feed(&mut b, &pkt_capture());
        packet_test::inject(emit(&mut b)).unwrap();
        feed(&mut b, &pkt_capture());
        b.accept(lb).unwrap();

        let authority = pkt_socket();
        let on = 4i32;
        assert_eq!(setsockopt(authority, IPPROTO_TCP, TCP_FASTOPEN, (&raw const on).cast(), 4), 0);
        let loc = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 1), 9000);
        assert_eq!(bind(authority, (&raw const loc).cast(), 16), 0);
        assert_eq!(listen(authority, 4), 0);
        b.connect_fast_open(0, "192.0.2.2:41001".parse().unwrap(), "192.0.2.1:9000".parse().unwrap(), &[]).unwrap();
        packet_test::inject(emit(&mut b)).unwrap();
        feed(&mut b, &pkt_capture());
        packet_test::inject(emit(&mut b)).unwrap();

        for (i, mode) in ["msg", "reset"].into_iter().enumerate() {
            let active = pkt_socket();
            let alias = dup(active);
            let la = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 1), 42000 + i as u16 * 2);
            let pa = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 42001 + i as u16 * 2);
            assert_eq!(bind(active, (&raw const la).cast(), 16), 0);
            set_fast_open_receive_authority(alias, Some(authority)).unwrap();
            assert_eq!(sendto(active, b"from-A".as_ptr().cast(), 6, MSG_FASTOPEN, (&raw const pa).cast(), 16), 6);
            let aa = format!("192.0.2.1:{}", 42000 + i * 2).parse().unwrap();
            let ba = format!("192.0.2.2:{}", 42001 + i * 2).parse().unwrap();
            let (id_b, n) = b.connect_fast_open_with_receive_authority(
                0, ba, aa, b"from-B", opts, None, ntcp::FastOpenClientPolicy::RequireCookie, Some(lb)
            ).unwrap();
            assert_eq!(n, 6);
            let sa = pkt_capture();
            let sb = emit(&mut b);
            feed(&mut b, &sa);
            packet_test::inject(sb).unwrap();
            let ra = pkt_capture();
            let rb = emit(&mut b);
            let mut cnt = 0i32;
            assert_eq!(abi_ioctl(alias, FIONREAD as _, &mut cnt), 0);
            assert_eq!(cnt, 6);
            let mut buf = [0u8; 16];
            if mode == "reset" {
                b.abort(id_b).unwrap();
                packet_test::inject(emit(&mut b)).unwrap();
                assert_eq!((connect(active, (&raw const pa).cast(), 16), errno()), (-1, ECONNREFUSED));
                assert_eq!(recv(alias, buf.as_mut_ptr().cast(), 16, MSG_PEEK), 6);
                assert_eq!(read(active, buf.as_mut_ptr().cast(), 6), 6);
                assert_eq!(&buf[..6], b"from-B");
                assert_eq!((read(alias, buf.as_mut_ptr().cast(), 16), errno()), (-1, ENOTCONN));
            } else {
                assert_eq!(read(active, buf.as_mut_ptr().cast(), 2), 2);
                assert_eq!(&buf[..2], b"fr");
                feed(&mut b, &ra);
                packet_test::inject(rb).unwrap();
                feed(&mut b, &pkt_capture());
                packet_test::inject(emit(&mut b)).unwrap();
                assert_eq!(read(alias, buf.as_mut_ptr().cast(), 16), 4);
                assert_eq!(&buf[..4], b"om-B");
            }
        }
        let _ = warm;
    }
    packet_test::stop();
}
