// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::packets::reply;
use super::*;
use crate::test_support::{icmp4_error, ipv4_tcp, parse_tcp, pkt_capture, pkt_socket, run_child, sockaddr_v4};
use ntcp::wire::{self, ACK, RST};

unsafe fn start(fd: i32, mode: &str, addr: &sockaddr_in) -> isize {
    unsafe {
        match mode {
            "connect" | "deferred-cold" => connect(fd, (addr as *const sockaddr_in).cast(), 16) as isize,
            "deferred-warm" => write(fd, b"hello".as_ptr().cast(), 5),
            _ => sendto(fd, b"hello".as_ptr().cast(), 5, MSG_FASTOPEN, (addr as *const sockaddr_in).cast(), 16),
        }
    }
}

unsafe fn so_error(fd: i32) -> i32 {
    let (mut err, mut len) = (-1i32, 4);
    assert_eq!(unsafe { getsockopt(fd, SOL_SOCKET, SO_ERROR, (&raw mut err).cast(), &mut len) }, 0);
    err
}

unsafe fn info(fd: i32) -> [u8; 280] {
    let (mut bytes, mut len) = ([0u8; 280], 280);
    assert_eq!(unsafe { getsockopt(fd, IPPROTO_TCP, TCP_INFO, bytes.as_mut_ptr().cast(), &mut len) }, 0);
    assert_eq!(len, 280);
    bytes
}

#[test]
fn public_paired_handshake_errors_alias_poll_epoll_and_consumption() {
    if !run_child(
        "fast_open_abi_tests::handshake_errors::public_paired_handshake_errors_alias_poll_epoll_and_consumption",
        "NTCP_T5_ERROR_ABI_CHILD",
    ) {
        return;
    }
    packet_test::start((Ipv4Addr::new(192, 0, 2, 1), packet_profile::Profile::Pipeline)).unwrap();
    let addr = sockaddr_v4(Ipv4Addr::new(192, 0, 2, 2), 8080);
    unsafe {
        for hard in [false, true] {
            for (blocking, consumed) in [(false, false), (false, true), (true, false)] {
                let mut baseline = None;
                for mode in ["connect", "msg-cold", "msg-warm", "deferred-cold", "deferred-warm"] {
                    packet_test::clear_fast_open_client_cache().unwrap();
                    let warm = mode.ends_with("warm");
                    if warm {
                        let fd = pkt_socket();
                        assert_eq!((sendto(fd, ptr::null(), 0, MSG_FASTOPEN, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
                        let ack = reply(&parse_tcp(&pkt_capture()).1);
                        let (ip, s) = parse_tcp(&ack);
                        packet_test::inject(ipv4_tcp(
                            Ipv4Addr::new(192, 0, 2, 2),
                            Ipv4Addr::new(192, 0, 2, 1),
                            wire::Header {
                                source_port: s.header.destination_port,
                                destination_port: s.header.source_port,
                                sequence: s.header.acknowledgment,
                                acknowledgment: 0,
                                flags: RST,
                                window: 0,
                                urgent_pointer: 0,
                            },
                            &[],
                            &[],
                        ))
                        .unwrap();
                        let _ = ip;
                        let mut p = pollfd { fd, events: POLLIN, revents: 0 };
                        assert_eq!(poll(&mut p, 1, 2000), 1);
                        assert_eq!(so_error(fd), ECONNRESET);
                        assert_eq!(close(fd), 0);
                    }
                    let fd = pkt_socket();
                    let alias = dup(fd);
                    if mode.starts_with("deferred") {
                        assert_eq!(set(fd, TCP_FASTOPEN_CONNECT, 1), 0);
                        if warm {
                            assert_eq!(connect(alias, (&raw const addr).cast(), 16), 0);
                        }
                    }
                    let ep = epoll_create1(EPOLL_CLOEXEC);
                    let mut reg = epoll_event { events: (EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET) as u32, u64: 71 };
                    assert_eq!(epoll_ctl(ep, EPOLL_CTL_ADD, alias, &mut reg), 0);
                    let mut ev: epoll_event = std::mem::zeroed();
                    epoll_wait(ep, &mut ev, 1, 0);

                    let join = if blocking {
                        call(owned(fd).unwrap().unwrap(), Op::Flags(F_SETFL, 0)).unwrap();
                        Some(std::thread::spawn(move || (start(alias, mode, &addr), errno())))
                    } else {
                        let r = start(alias, mode, &addr);
                        if warm { assert_eq!(r, 5); } else { assert_eq!((r, errno()), (-1, EINPROGRESS)); }
                        None
                    };
                    let syn = pkt_capture();
                    let (_, s) = parse_tcp(&syn);
                    assert_eq!(s.payload, if warm { &b"hello"[..] } else { &[][..] });
                    let expected = if hard { EHOSTUNREACH } else { ECONNREFUSED };
                    let fail_pkt = if hard {
                        icmp4_error(Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 1), 3, 3, 0, &syn)
                    } else {
                        ipv4_tcp(
                            Ipv4Addr::new(192, 0, 2, 2),
                            Ipv4Addr::new(192, 0, 2, 1),
                            wire::Header {
                                source_port: s.header.destination_port,
                                destination_port: s.header.source_port,
                                sequence: 0,
                                acknowledgment: s.header.sequence.wrapping_add(1),
                                flags: RST | ACK,
                                window: 0,
                                urgent_pointer: 0,
                            },
                            &[],
                            &[],
                        )
                    };
                    packet_test::inject(fail_pkt).unwrap();
                    if let Some(j) = join {
                        assert_eq!(j.join().unwrap(), (-1, expected));
                    } else {
                        let mut p = pollfd { fd, events: POLLIN | POLLOUT | POLLRDHUP, revents: 0 };
                        assert_eq!(poll(&mut p, 1, 2000), 1);
                        assert_eq!(p.revents as i32 & (POLLIN | POLLOUT | POLLERR | POLLHUP) as i32, (POLLIN | POLLOUT | POLLERR | POLLHUP) as i32);
                        assert_eq!(epoll_wait(ep, &mut ev, 1, 2000), 1);
                        let bits = ev.events as i32;
                        assert_eq!(bits & (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP), EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP);
                        assert_eq!(epoll_wait(ep, &mut ev, 1, 0), 0);
                        if consumed {
                            assert_eq!(so_error(fd), expected);
                            assert_eq!(so_error(alias), 0);
                        }
                        assert_eq!(connect(alias, (&raw const addr).cast(), 16), -1);
                        let completion = errno();
                        assert_eq!(completion, if consumed { ECONNABORTED } else { expected });
                        if let Some(b) = baseline { assert_eq!((completion, bits), b); } else { baseline = Some((completion, bits)); }
                    }
                    let terminal = info(fd);
                    assert_eq!((terminal[0], terminal[5] & 32, so_error(alias)), (7, 0, 0));
                    for size in [0u32, 24, 192, 280, 300] {
                        let (mut buf, mut n) = ([0xa5u8; 300], size);
                        assert_eq!(getsockopt(alias, IPPROTO_TCP, TCP_INFO, buf.as_mut_ptr().cast(), &mut n), 0);
                        assert_eq!(n, size.min(280));
                        assert_eq!(&buf[..n as usize], &terminal[..n as usize]);
                    }
                    assert_eq!(close(fd), 0);
                    assert_eq!(info(alias), terminal);
                    assert_eq!(close(alias), 0);
                    assert_eq!(close(ep), 0);
                }
            }
        }
    }
    packet_test::stop();
}
