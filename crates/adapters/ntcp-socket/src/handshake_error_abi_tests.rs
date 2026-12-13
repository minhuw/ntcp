// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::packets::reply_to;
use super::*;
use crate::test_support::mock_abi::{LOCAL_IP, Wire};
use crate::test_support::{icmp4_error, ipv4_tcp, parse_tcp, run_child, sockaddr_v4};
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
    assert!(unsafe { getsockopt(fd, IPPROTO_TCP, TCP_INFO, bytes.as_mut_ptr().cast(), &mut len) } == 0 && len == 280);
    bytes
}
fn rst_pkt(peer_ip: Ipv4Addr, sport: u16, dport: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    ipv4_tcp(peer_ip, LOCAL_IP, wire::Header { source_port: sport, destination_port: dport, sequence: seq, acknowledgment: ack, flags, window: 0, urgent_pointer: 0 }, &[], &[])
}

#[test]
fn public_paired_handshake_errors_alias_poll_epoll_and_consumption() {
    if !run_child("fast_open_abi_tests::handshake_errors::public_paired_handshake_errors_alias_poll_epoll_and_consumption", "NTCP_T5_ERROR_ABI_CHILD") { return; }
    let wire = Wire::start_default(u32::MAX, true, true);
    let mut peer_octet = 2u8;
    unsafe {
        for hard in [false, true] {
            for (blocking, consumed) in [(false, false), (false, true), (true, false)] {
                let mut baseline = None;
                for mode in ["connect", "msg-cold", "msg-warm", "deferred-cold", "deferred-warm"] {
                    // Distinct peer IP per iteration guarantees a fresh cold TFO client cache without packet-test hooks.
                    let peer_ip = Ipv4Addr::new(192, 0, 2, peer_octet);
                    peer_octet += 1;
                    let addr = sockaddr_v4(peer_ip, 8080);
                    let warm = mode.ends_with("warm");
                    if warm {
                        let fd = wire.socket();
                        assert_eq!((sendto(fd, ptr::null(), 0, MSG_FASTOPEN, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
                        let ack = reply_to(&wire, peer_ip, &parse_tcp(&wire.capture_ip()).1);
                        let (_, s) = parse_tcp(&ack);
                        wire.inject_ip(&rst_pkt(peer_ip, s.header.destination_port, s.header.source_port, s.header.acknowledgment, 0, RST));
                        let mut p = pollfd { fd, events: POLLIN, revents: 0 };
                        assert!(poll(&mut p, 1, 2000) == 1 && so_error(fd) == ECONNRESET && close(fd) == 0);
                    }
                    let (fd, ep) = (wire.socket(), epoll_create1(EPOLL_CLOEXEC));
                    let alias = dup(fd);
                    if mode.starts_with("deferred") { assert_eq!(set(fd, TCP_FASTOPEN_CONNECT, 1), 0); if warm { assert_eq!(connect(alias, (&raw const addr).cast(), 16), 0); } }
                    let (mut reg, mut ev): (_, epoll_event) = (epoll_event { events: (EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET) as u32, u64: 71 }, std::mem::zeroed());
                    assert_eq!(epoll_ctl(ep, EPOLL_CTL_ADD, alias, &mut reg), 0); epoll_wait(ep, &mut ev, 1, 0);
                    let join = if blocking {
                        call(owned(fd).unwrap().unwrap(), Op::Flags(F_SETFL, 0)).unwrap();
                        Some(std::thread::spawn(move || (start(alias, mode, &addr), errno())))
                    } else {
                        let r = start(alias, mode, &addr);
                        if warm { assert_eq!(r, 5); } else { assert_eq!((r, errno()), (-1, EINPROGRESS)); }
                        None
                    };
                    let syn = wire.capture_ip();
                    let (_, s) = parse_tcp(&syn);
                    assert_eq!(s.payload, if warm { &b"hello"[..] } else { &[][..] });
                    let expected = if hard { EHOSTUNREACH } else { ECONNREFUSED };
                    let fail = if hard { icmp4_error(peer_ip, LOCAL_IP, 3, 3, 0, &syn) }
                        else { rst_pkt(peer_ip, s.header.destination_port, s.header.source_port, 0, s.header.sequence.wrapping_add(1), RST | ACK) };
                    wire.inject_ip(&fail);
                    if let Some(j) = join {
                        assert_eq!(j.join().unwrap(), (-1, expected));
                    } else {
                        let mut p = pollfd { fd, events: POLLIN | POLLOUT | POLLRDHUP, revents: 0 };
                        let all_p = (POLLIN | POLLOUT | POLLERR | POLLHUP) as i32;
                        let all_e = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP;
                        assert!(poll(&mut p, 1, 2000) == 1 && p.revents as i32 & all_p == all_p && epoll_wait(ep, &mut ev, 1, 2000) == 1 && ev.events as i32 & all_e == all_e && epoll_wait(ep, &mut ev, 1, 0) == 0);
                        if consumed { assert_eq!((so_error(fd), so_error(alias)), (expected, 0)); }
                        assert_eq!(connect(alias, (&raw const addr).cast(), 16), -1);
                        let (comp, bits) = (errno(), ev.events as i32);
                        assert_eq!(comp, if consumed { ECONNABORTED } else { expected });
                        if let Some(b) = baseline { assert_eq!((comp, bits), b); } else { baseline = Some((comp, bits)); }
                    }
                    let term = info(fd); assert_eq!((term[0], term[5] & 32, so_error(alias)), (7, 0, 0));
                    for size in [0u32, 24, 192, 280, 300] {
                        let (mut buf, mut n) = ([0xa5u8; 300], size);
                        assert!(getsockopt(alias, IPPROTO_TCP, TCP_INFO, buf.as_mut_ptr().cast(), &mut n) == 0 && n == size.min(280) && buf[..n as usize] == term[..n as usize]);
                    }
                    assert!(close(fd) == 0 && info(alias) == term && close(alias) == 0 && close(ep) == 0);
                }
            }
        }
    }
}
