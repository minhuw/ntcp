// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#[cfg(any(feature = "linux", feature = "packet-test"))]
use super::*;
#[cfg(any(feature = "linux", feature = "packet-test"))]
use crate::test_support::run_child;
#[cfg(all(feature = "packet-test", feature = "linux"))]
use crate::test_support::ipv4_tcp;
#[cfg(feature = "packet-test")]
use crate::test_support::{parse_tcp, pkt_capture, pkt_socket, sockaddr_v4};
#[cfg(feature = "packet-test")]
use ntcp::wire;

#[cfg(feature = "linux")]
pub(super) fn set(fd: i32, option: i32, value: i32) -> i32 {
    unsafe { setsockopt(fd, IPPROTO_TCP, option, (&raw const value).cast(), 4) }
}
#[cfg(feature = "linux")]
fn new_managed(op: Op) -> (i32, u64) {
    let (id, (fd, tok)) = (call(0, op).unwrap().value as u64, token(SOCK_CLOEXEC).unwrap());
    install(fd, tok, id).unwrap(); (fd, id)
}

#[cfg(feature = "linux")]
#[test]
fn fast_open_raw_options_and_aliases() {
    if !run_child("fast_open_abi_tests::fast_open_raw_options_and_aliases", "NTCP_TFO_OPTIONS_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let alias = dup(fd);
        for opt in [TCP_FASTOPEN, TCP_FASTOPEN_CONNECT] {
            for val in [0i32, 1] {
                assert_eq!(set(fd, opt, val), 0);
                for size in [0u32, 2, 4, 6] {
                    let (mut len, mut b) = (size, [0xa5u8; 6]);
                    assert!(getsockopt(alias, IPPROTO_TCP, opt, b.as_mut_ptr().cast(), &mut len) == 0 && len == size.min(4) && b[..len as usize] == val.to_ne_bytes()[..len as usize]);
                }
                assert_eq!((setsockopt(fd, IPPROTO_TCP, opt, (&raw const val).cast(), 3), errno(), setsockopt(fd, IPPROTO_TCP, opt, ptr::null(), 4), errno(), set(fd, opt, -1), errno(), call(id, Op::Get(IPPROTO_TCP, opt)).unwrap().value), (-1, EINVAL, -1, EFAULT, -1, EINVAL, val));
            }
        }
        assert!(close(fd) == 0 && owned(alias).unwrap() == Some(id) && close(alias) == 0 && call(id, Op::Get(IPPROTO_TCP, TCP_FASTOPEN_CONNECT)).unwrap_err() == EBADF);
    }
}

#[cfg(feature = "linux")]
#[test]
fn fast_open_native_helpers_receive_authority_early_policy_and_server_cookie() {
    if !run_child("fast_open_abi_tests::fast_open_native_helpers_receive_authority_early_policy_and_server_cookie", "NTCP_TFO_HELPERS_CHILD") { return; }
    let (prot, req, cred) = (FastOpenEarlyDataPolicy::ApplicationProtected, FastOpenEarlyDataPolicy::RequireCookie, Some(("192.0.2.2:8080".parse().unwrap(), FastOpenCookie::request())));
    assert_eq!((set_listener_fast_open_early_data_policy(-1, prot).unwrap_err().raw_os_error(), set_fast_open_server_cookie(-1, cred).unwrap_err().raw_os_error()), (Some(EOPNOTSUPP), Some(EOPNOTSUPP)));
    assert!(CONFIG.get().is_none() && RUNTIME.get().is_none() && RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let ((listener, lid), (active, aid), (v6, v6id)) = (new_managed(Op::New(SOCK_NONBLOCK)), new_managed(Op::New(SOCK_NONBLOCK)), new_managed(Op::NewDomain(AF_INET6, SOCK_NONBLOCK)));
    assert_eq!(set_listener_fast_open_early_data_policy(listener, prot).unwrap_err().raw_os_error(), Some(EOPNOTSUPP));
    call(lid, Op::Bind("10.73.0.2:9000".parse().unwrap())).unwrap(); call(lid, Op::Listen(4)).unwrap(); call(v6id, Op::Set(IPPROTO_IPV6, IPV6_V6ONLY, 1)).unwrap();
    unsafe {
        let (alias, lalias) = (dup(active), dup(listener));
        set_listener_fast_open_early_data_policy(lalias, prot).unwrap(); set_fast_open_server_cookie(active, cred).unwrap(); set_fast_open_server_cookie(alias, None).unwrap();
        set_fast_open_receive_authority(alias, Some(lalias)).unwrap();
        assert_eq!((set_fast_open_server_cookie(active, Some(("192.0.2.2:0".parse().unwrap(), FastOpenCookie::request()))).unwrap_err().raw_os_error(), set_fast_open_receive_authority(active, Some(alias)).unwrap_err().raw_os_error(), set_fast_open_receive_authority(v6, Some(listener)).unwrap_err().raw_os_error()), (Some(EINVAL), Some(EINVAL), Some(EAFNOSUPPORT)));
        assert_eq!(close(listener), 0); set_listener_fast_open_early_data_policy(lalias, req).unwrap(); assert_eq!(close(lalias), 0);
        assert!(call(aid, Op::Connect("10.73.0.1:42001".parse().unwrap())).is_err());
        set_fast_open_receive_authority(alias, None).unwrap(); assert_eq!(call(aid, Op::Connect("10.73.0.1:42001".parse().unwrap())).unwrap_err(), EINPROGRESS);
        close(v6); close(active); close(alias);
    }
}

#[cfg(all(feature = "packet-test", feature = "linux"))]
#[path = "handshake_error_abi_tests.rs"]
mod handshake_errors;

#[cfg(feature = "packet-test")]
pub(super) mod packets {
    use super::*;

    pub(super) fn reply(syn: &wire::Segment<'_>) -> Vec<u8> {
        let mut peer = ntcp::Endpoint::new(Default::default(), [17; 32], 0, |_| true).unwrap();
        peer.enable_fast_open().unwrap(); let l = peer.listen("192.0.2.2:8080".parse().unwrap(), 4).unwrap(); peer.set_listener_fast_open(l, 4).unwrap();
        let (ip, mut raw) = (ntcp::IpMetadata { source: Ipv4Addr::new(192, 0, 2, 1).into(), destination: Ipv4Addr::new(192, 0, 2, 2).into() }, [0u8; 2048]);
        let n = wire::encode(ip, syn.header, syn.raw_options, syn.payload, &mut raw).unwrap();
        peer.input(0, ip, &raw[..n]).unwrap();
        let tx = peer.poll_transmit(0, &mut raw, 32).unwrap().packet.unwrap();
        let mut pkt = vec![0u8; 20 + tx.len]; pkt[20..].copy_from_slice(&raw[..tx.len]);
        ntcp_ip::encode(&mut pkt, tx, 0).unwrap(); packet_test::inject(pkt).unwrap(); pkt_capture()
    }

    #[cfg(feature = "linux")]
    #[test]
    fn failed_fast_open_tcp_info_aliases_and_pointer_faults() {
        if !run_child("fast_open_abi_tests::packets::failed_fast_open_tcp_info_aliases_and_pointer_faults", "NTCP_TFO_FAILURE_CHILD") { return; }
        packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
        let addr = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
        unsafe {
            let warm = pkt_socket();
            assert_eq!((sendto(warm, ptr::null(), 0, MSG_FASTOPEN, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
            reply(&parse_tcp(&pkt_capture()).1); assert_eq!(close(warm), 0); pkt_capture();
            for deferred in [false, true] {
                let (target, fd) = (sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080 + u16::from(deferred)), pkt_socket());
                let alias = dup(fd);
                if deferred { assert!(set(fd, TCP_FASTOPEN_CONNECT, 1) == 0 && connect(fd, (&raw const target).cast(), 16) == 0); }
                call(owned(fd).unwrap().unwrap(), Op::Flags(F_SETFL, 0)).unwrap();
                let h = std::thread::spawn(move || (if deferred { write(alias, c"hi".as_ptr().cast(), 2) } else { sendto(alias, c"hi".as_ptr().cast(), 2, MSG_FASTOPEN, (&raw const target).cast(), 16) }, errno()));
                let syn = pkt_capture(); let (_, s) = parse_tcp(&syn); assert_eq!(s.payload, b"hi");
                packet_test::inject(ipv4_tcp(Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1), wire::Header { source_port: u16::from_be(target.sin_port), destination_port: s.header.source_port, sequence: 0, acknowledgment: s.header.sequence.wrapping_add(1), flags: wire::RST | wire::ACK, window: 0, urgent_pointer: 0 }, &[], &[])).unwrap();
                assert_eq!(h.join().unwrap(), (-1, ECONNREFUSED));
                let (mut full, mut again, mut len, mut alen) = ([0u8; 280], [0u8; 280], 280u32, 280u32);
                assert!(getsockopt(fd, IPPROTO_TCP, TCP_INFO, full.as_mut_ptr().cast(), &mut len) == 0 && (len, full[0], full[5] & 32) == (280, 7, 0));
                assert_eq!((getsockopt(alias, IPPROTO_TCP, TCP_INFO, ptr::null_mut(), &mut len), errno(), write(alias, ptr::null(), 2), errno(), sendto(alias, ptr::null(), 2, MSG_FASTOPEN, (&raw const target).cast(), 16), errno()), (-1, EFAULT, -1, EPIPE, -1, EFAULT));
                assert!(close(fd) == 0 && getsockopt(alias, IPPROTO_TCP, TCP_INFO, again.as_mut_ptr().cast(), &mut alen) == 0 && again == full && close(alias) == 0);
            }
            reset_reuse_then_rto_keeps_fast_open_blocking_send(&addr);
        }
        packet_test::stop();
    }

    // Reuse the reset service with SYN-data; its RTO leaves Fast Open on for the next send.
    #[cfg(feature = "linux")]
    unsafe fn reset_reuse_then_rto_keeps_fast_open_blocking_send(addr: &sockaddr_in) {
        unsafe {
            for timeout in [true, false] {
                let fd = pkt_socket();
                let alias = dup(fd);
                assert!(alias >= 0 && set(fd, TCP_SYNCNT, 1) == 0 && set(fd, TCP_NODELAY, 1) == 0);
                call(owned(fd).unwrap().unwrap(), Op::Flags(F_SETFL, 0)).unwrap();
                let addr = *addr;
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                let send = std::thread::spawn(move || {
                    let bytes = [42u8; 2000];
                    let res = sendto(alias, bytes.as_ptr().cast(), bytes.len(), MSG_FASTOPEN, (&raw const addr).cast(), 16);
                    tx.send((res, errno())).unwrap();
                });
                let syn = pkt_capture();
                let (_, initial) = parse_tcp(&syn);
                assert!(initial.header.flags & wire::SYN != 0 && initial.options.fast_open.is_some() && !initial.payload.is_empty());
                assert!(rx.try_recv().is_err());
                if timeout {
                    let retry = (0..8)
                        .find_map(|_| {
                            let pkt = pkt_capture();
                            (parse_tcp(&pkt).1.header.source_port == initial.header.source_port).then_some(pkt)
                        })
                        .expect("SYN-data falls back to an ordinary SYN retry");
                    let (_, rseg) = parse_tcp(&retry);
                    assert!(rseg.header.sequence == initial.header.sequence && rseg.payload.is_empty() && rseg.options.fast_open.is_none());
                    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), (-1, ETIMEDOUT));
                    let (mut full, mut len) = ([0u8; 280], 280u32);
                    assert!(getsockopt(fd, IPPROTO_TCP, TCP_INFO, full.as_mut_ptr().cast(), &mut len) == 0 && full[0] == 7 && full[5] & 32 == 0);
                    for size in [0u32, 1, 7, 192, 193, 280, 300] {
                        let (mut bytes, mut l) = ([0xa5u8; 300], size);
                        assert_eq!(getsockopt(alias, IPPROTO_TCP, TCP_INFO, bytes.as_mut_ptr().cast(), &mut l), 0);
                        assert_eq!((l, &bytes[..l as usize]), (size.min(280), &full[..l as usize]));
                        assert!(bytes[l as usize..].iter().all(|&b| b == 0xa5));
                    }
                    let (mut error, mut elen) = (-1i32, 4u32);
                    assert!(getsockopt(alias, SOL_SOCKET, SO_ERROR, (&raw mut error).cast(), &mut elen) == 0 && error == 0);
                    assert_eq!(close(fd), 0);
                    let (mut again, mut alen) = ([0u8; 280], 280u32);
                    assert!(getsockopt(alias, IPPROTO_TCP, TCP_INFO, again.as_mut_ptr().cast(), &mut alen) == 0 && again == full);
                } else {
                    let mut first = Some(reply(&initial));
                    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap().0, 2000);
                    let mut received = initial.payload.to_vec();
                    while received.len() < 2000 {
                        let pkt = first.take().unwrap_or_else(pkt_capture);
                        let (_, data) = parse_tcp(&pkt);
                        assert!(!data.payload.is_empty() && data.header.flags & wire::SYN == 0);
                        assert_eq!(data.header.sequence, initial.header.sequence.wrapping_add(1 + received.len() as u32));
                        received.extend_from_slice(data.payload);
                    }
                    assert_eq!(received, [42; 2000]);
                    assert!(matches!(packet_test::try_capture(65535), Err(EAGAIN)));
                    assert_eq!(close(fd), 0);
                }
                send.join().unwrap();
                assert_eq!(close(alias), 0);
                while packet_test::try_capture(65535).is_ok() {}
            }
        }
    }

    #[test]
    fn fast_open_sendto_sendmsg_deferred_alias_and_fault_abi() {
        if !run_child("fast_open_abi_tests::packets::fast_open_sendto_sendmsg_deferred_alias_and_fault_abi", "NTCP_TFO_PACKET_CHILD") { return; }
        packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
        let addr = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
        unsafe {
            let fd = pkt_socket();
            assert_eq!((sendto(fd, b"abc".as_ptr().cast(), 3, MSG_FASTOPEN, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
            let syn = pkt_capture(); let (_, s) = parse_tcp(&syn);
            assert!(s.payload.is_empty() && s.options.fast_open == Some(FastOpenCookie::request()));
            reply(&s); assert_eq!(close(fd), 0); while packet_test::try_capture(65535).is_ok() {}
            let (warm, mut iov, mut msg): (_, _, msghdr) = (pkt_socket(), iovec { iov_base: b"hello".as_ptr().cast_mut().cast(), iov_len: 5 }, std::mem::zeroed());
            (msg.msg_name, msg.msg_namelen, msg.msg_iov, msg.msg_iovlen) = ((&raw const addr).cast_mut().cast(), 16, &mut iov, 1);
            assert!(sendmsg(warm, &msg, MSG_FASTOPEN) == 5 && parse_tcp(&pkt_capture()).1.payload == b"hello" && close(warm) == 0);
        }
        packet_test::stop();
    }
}
