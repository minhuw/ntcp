// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{run_child, sockaddr_v4};
#[cfg(feature = "packet-test")]
use crate::test_support::{ipv4_tcp, parse_tcp, pkt_capture, pkt_socket};
#[cfg(feature = "packet-test")]
use ntcp::wire::{self, ACK, RST};

#[cfg(feature = "linux")]
pub(super) fn set(fd: i32, option: i32, value: i32) -> i32 {
    unsafe { setsockopt(fd, IPPROTO_TCP, option, (&raw const value).cast(), 4) }
}

fn new_managed(op: Op) -> (i32, u64) {
    let id = call(0, op).unwrap().value as u64;
    let (fd, tok) = token(SOCK_CLOEXEC).unwrap();
    install(fd, tok, id).unwrap();
    (fd, id)
}

#[cfg(feature = "linux")]
#[test]
fn fast_open_raw_options_and_aliases() {
    if !run_child("fast_open_abi_tests::fast_open_raw_options_and_aliases", "NTCP_TFO_OPTIONS_CHILD") {
        return;
    }
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());
    let (fd, id) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let alias = dup(fd);
        for opt in [TCP_FASTOPEN, TCP_FASTOPEN_CONNECT] {
            for val in [0i32, 1] {
                assert_eq!(set(fd, opt, val), 0);
                for size in [0u32, 2, 4, 6] {
                    let (mut len, mut bytes) = (size, [0xa5u8; 6]);
                    assert_eq!(getsockopt(alias, IPPROTO_TCP, opt, bytes.as_mut_ptr().cast(), &mut len), 0);
                    assert_eq!(len, size.min(4));
                    assert_eq!(&bytes[..len as usize], &val.to_ne_bytes()[..len as usize]);
                }
                assert_eq!((setsockopt(fd, IPPROTO_TCP, opt, (&raw const val).cast(), 3), errno()), (-1, EINVAL));
                assert_eq!((setsockopt(fd, IPPROTO_TCP, opt, ptr::null(), 4), errno()), (-1, EFAULT));
                assert_eq!((set(fd, opt, -1), errno()), (-1, EINVAL));
                assert_eq!(call(id, Op::Get(IPPROTO_TCP, opt)).unwrap().value, val);
            }
        }
        assert_eq!(close(fd), 0);
        assert_eq!(owned(alias).unwrap(), Some(id));
        assert_eq!(close(alias), 0);
        assert_eq!(call(id, Op::Get(IPPROTO_TCP, TCP_FASTOPEN_CONNECT)).unwrap_err(), EBADF);
    }
}

#[cfg(feature = "linux")]
#[test]
fn fast_open_native_helpers_receive_authority_early_policy_and_server_cookie() {
    if !run_child("fast_open_abi_tests::fast_open_native_helpers_receive_authority_early_policy_and_server_cookie", "NTCP_TFO_HELPERS_CHILD") {
        return;
    }
    let protected = FastOpenEarlyDataPolicy::ApplicationProtected;
    let required = FastOpenEarlyDataPolicy::RequireCookie;
    let cred = Some(("192.0.2.2:8080".parse().unwrap(), FastOpenCookie::request()));
    assert_eq!(set_listener_fast_open_early_data_policy(-1, protected).unwrap_err().raw_os_error(), Some(EOPNOTSUPP));
    assert_eq!(set_fast_open_server_cookie(-1, cred).unwrap_err().raw_os_error(), Some(EOPNOTSUPP));
    assert!(CONFIG.get().is_none() && RUNTIME.get().is_none());
    assert!(RUNTIME.set(Ok(Runtime::in_memory_test())).is_ok());

    let (listener, lid) = new_managed(Op::New(SOCK_NONBLOCK));
    assert_eq!(set_listener_fast_open_early_data_policy(listener, protected).unwrap_err().raw_os_error(), Some(EOPNOTSUPP));
    call(lid, Op::Bind("10.73.0.2:9000".parse().unwrap())).unwrap();
    call(lid, Op::Listen(4)).unwrap();

    let (active, aid) = new_managed(Op::New(SOCK_NONBLOCK));
    unsafe {
        let alias = dup(active);
        let lalias = dup(listener);
        set_listener_fast_open_early_data_policy(lalias, protected).unwrap();
        set_fast_open_server_cookie(active, cred).unwrap();
        assert_eq!(set_fast_open_server_cookie(active, Some(("192.0.2.2:0".parse().unwrap(), FastOpenCookie::request()))).unwrap_err().raw_os_error(), Some(EINVAL));
        set_fast_open_server_cookie(alias, None).unwrap();
        set_fast_open_receive_authority(alias, Some(lalias)).unwrap();
        assert_eq!(set_fast_open_receive_authority(active, Some(alias)).unwrap_err().raw_os_error(), Some(EINVAL));

        let (v6, v6id) = new_managed(Op::NewDomain(AF_INET6, SOCK_NONBLOCK));
        call(v6id, Op::Set(IPPROTO_IPV6, IPV6_V6ONLY, 1)).unwrap();
        assert_eq!(set_fast_open_receive_authority(v6, Some(listener)).unwrap_err().raw_os_error(), Some(EAFNOSUPPORT));
        close(v6);

        assert_eq!(close(listener), 0);
        set_listener_fast_open_early_data_policy(lalias, required).unwrap();
        assert_eq!(close(lalias), 0);
        assert!(call(aid, Op::Connect("10.73.0.1:42001".parse().unwrap())).is_err());
        set_fast_open_receive_authority(alias, None).unwrap();
        assert_eq!(call(aid, Op::Connect("10.73.0.1:42001".parse().unwrap())).unwrap_err(), EINPROGRESS);
        close(active);
        close(alias);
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
        peer.enable_fast_open().unwrap();
        let l = peer.listen("192.0.2.2:8080".parse().unwrap(), 4).unwrap();
        peer.set_listener_fast_open(l, 4).unwrap();
        let ip = ntcp::IpMetadata { source: Ipv4Addr::new(192, 0, 2, 1).into(), destination: Ipv4Addr::new(192, 0, 2, 2).into() };
        let mut raw = [0u8; 2048];
        let n = wire::encode(ip, syn.header, syn.raw_options, syn.payload, &mut raw).unwrap();
        peer.input(0, ip, &raw[..n]).unwrap();
        let tx = peer.poll_transmit(0, &mut raw, 32).unwrap().packet.unwrap();
        let mut pkt = vec![0u8; 20 + tx.len];
        pkt[20..].copy_from_slice(&raw[..tx.len]);
        ntcp_ip::encode(&mut pkt, tx, 0).unwrap();
        packet_test::inject(pkt).unwrap();
        pkt_capture()
    }

    #[cfg(feature = "linux")]
    #[test]
    fn failed_fast_open_tcp_info_aliases_and_pointer_faults() {
        if !run_child("fast_open_abi_tests::packets::failed_fast_open_tcp_info_aliases_and_pointer_faults", "NTCP_TFO_FAILURE_CHILD") {
            return;
        }
        packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
        let addr = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
        unsafe {
            let warm = pkt_socket();
            assert_eq!((sendto(warm, ptr::null(), 0, MSG_FASTOPEN, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
            reply(&parse_tcp(&pkt_capture()).1);
            assert_eq!(close(warm), 0);
            pkt_capture();

            for deferred in [false, true] {
                let target = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080 + u16::from(deferred));
                let fd = pkt_socket();
                let alias = dup(fd);
                if deferred {
                    assert_eq!(set(fd, TCP_FASTOPEN_CONNECT, 1), 0);
                    assert_eq!(connect(fd, (&raw const target).cast(), 16), 0);
                }
                call(owned(fd).unwrap().unwrap(), Op::Flags(F_SETFL, 0)).unwrap();
                let handle = std::thread::spawn(move || {
                    let r = if deferred {
                        write(alias, c"hi".as_ptr().cast(), 2)
                    } else {
                        sendto(alias, c"hi".as_ptr().cast(), 2, MSG_FASTOPEN, (&raw const target).cast(), 16)
                    };
                    (r, errno())
                });
                let syn = pkt_capture();
                let (_, s) = parse_tcp(&syn);
                assert_eq!(s.payload, b"hi");
                packet_test::inject(ipv4_tcp(
                    Ipv4Addr::new(192, 0, 2, 2),
                    Ipv4Addr::new(192, 0, 2, 1),
                    wire::Header {
                        source_port: u16::from_be(target.sin_port),
                        destination_port: s.header.source_port,
                        sequence: 0,
                        acknowledgment: s.header.sequence.wrapping_add(1),
                        flags: RST | ACK,
                        window: 0,
                        urgent_pointer: 0,
                    },
                    &[],
                    &[],
                ))
                .unwrap();
                assert_eq!(handle.join().unwrap(), (-1, ECONNREFUSED));
                let (mut full, mut len) = ([0u8; 280], 280u32);
                assert_eq!(getsockopt(fd, IPPROTO_TCP, TCP_INFO, full.as_mut_ptr().cast(), &mut len), 0);
                assert_eq!((len, full[0], full[5] & 32), (280, 7, 0));
                assert_eq!((getsockopt(alias, IPPROTO_TCP, TCP_INFO, ptr::null_mut(), &mut len), errno()), (-1, EFAULT));
                assert_eq!((write(alias, ptr::null(), 2), errno()), (-1, EPIPE));
                assert_eq!((sendto(alias, ptr::null(), 2, MSG_FASTOPEN, (&raw const target).cast(), 16), errno()), (-1, EFAULT));
                assert_eq!(close(fd), 0);
                let (mut again, mut alen) = ([0u8; 280], 280u32);
                assert_eq!(getsockopt(alias, IPPROTO_TCP, TCP_INFO, again.as_mut_ptr().cast(), &mut alen), 0);
                assert_eq!(again, full);
                assert_eq!(close(alias), 0);
            }
        }
        packet_test::stop();
    }

    #[test]
    fn fast_open_sendto_sendmsg_deferred_alias_and_fault_abi() {
        if !run_child("fast_open_abi_tests::packets::fast_open_sendto_sendmsg_deferred_alias_and_fault_abi", "NTCP_TFO_PACKET_CHILD") {
            return;
        }
        packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
        let addr = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
        unsafe {
            let fd = pkt_socket();
            assert_eq!((sendto(fd, b"abc".as_ptr().cast(), 3, MSG_FASTOPEN, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
            let syn = pkt_capture();
            let (_, s) = parse_tcp(&syn);
            assert!(s.payload.is_empty() && s.options.fast_open == Some(FastOpenCookie::request()));
            reply(&s);
            assert_eq!(close(fd), 0);
            while packet_test::try_capture(65535).is_ok() {}

            let warm = pkt_socket();
            let mut iov = iovec { iov_base: b"hello".as_ptr().cast_mut().cast(), iov_len: 5 };
            let mut msg: msghdr = std::mem::zeroed();
            msg.msg_name = (&raw const addr).cast_mut().cast();
            msg.msg_namelen = 16;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            assert_eq!(sendmsg(warm, &msg, MSG_FASTOPEN), 5);
            let syn2 = pkt_capture();
            assert_eq!(parse_tcp(&syn2).1.payload, b"hello");
            assert_eq!(close(warm), 0);
        }
        packet_test::stop();
    }
}
