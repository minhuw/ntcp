// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{MockIo, run_child};

fn get_tc(o: &mut Owner, id: u64) -> i32 { o.execute(id, Op::Get(IPPROTO_IPV6, IPV6_TCLASS)).unwrap().value }
fn set_tc(o: &mut Owner, id: u64, v: i32) -> Result<Reply> { o.execute(id, Op::Set(IPPROTO_IPV6, IPV6_TCLASS, v)) }

//= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
//= type=test
//# In order to clear a sticky IPV6_TCLASS option the application can
//# specify -1 as the value.
//= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
//= type=test
//# There are cases where the kernel needs to control the traffic class
//# value and conflicts with the user-specified value on the outgoing
//# traffic. An example is an implementation of ECN in the kernel,
//# setting 2 bits of the traffic class value. In such cases, the kernel
//# should override the user-specified value.
//= https://www.rfc-editor.org/rfc/rfc3542#section-4.1
//= type=test
//# When the application uses setsockopt to specify the above options it
//# is expected that TCP will start using the new information when
//# sending segments. However, TCP may or may not use the new information
//# when retransmitting segments that were originally sent when the old
//# sticky options were in effect.
#[test]
fn ipv6_tclass_reset_invalid_input_and_live_wire_preserve_ecn() {
    for ecn in [false, true] {
        let (mut a, mut b, c, srv, sa, sb) = pair_with_ecn(ecn);
        a.execute(c, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        for (val, exp) in [(43, 43), (-1, 0), (255, 255), (0, 0), (3, 3)] {
            set_tc(&mut a, c, val).unwrap();
            for inv in [-2, 256, i32::MIN, i32::MAX] { assert!(set_tc(&mut a, c, inv).unwrap_err() == EINVAL && get_tc(&mut a, c) == exp); }
            a.execute(c, Op::Write(vec![7; 64])).unwrap(); a.service_egress().unwrap();
            let f = sa.lock().unwrap().sent.pop_front().unwrap();
            let ip = ntcp_ip6::parse(&f[14..]).unwrap();
            assert_eq!((ip.traffic_class >> 2, ip.traffic_class & 3), ((exp >> 2) as u8, if ecn { 2 } else { 0 }));
            b.input_ip_metadata(&f[14..], Default::default(), None); exchange(&mut a, &mut b, &sa, &sb);
            assert_eq!(b.execute(srv, Op::Read(64)).unwrap().bytes, vec![7; 64]);
        }
    }
}

//= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
//= type=test
//# The outgoing traffic class is normally set to 0.
//= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
//= type=test
//# To specify the outgoing traffic class value, just specify the control
//# information as ancillary data for sendmsg() or using setsockopt().
//# Just like the hop limit value, the interpretation of the integer
//# traffic class value is
//# x < -1: return an error of EINVAL
//# x == -1: use kernel default
//# 0 <= x <= 255: use x
//# x >= 256: return an error of EINVAL
//= https://www.rfc-editor.org/rfc/rfc3542#section-4
//= type=test
//# Issuing getsockopt() for the above options will return the sticky
//# option value i.e., the value set with setsockopt().
//= https://www.rfc-editor.org/rfc/rfc3542#section-4
//= type=test
//# For the IPV6_TCLASS option, it will return the kernel default value.

//= https://www.rfc-editor.org/rfc/rfc9293#section-3.9.1.1
//= type=test
//# The absence of a
//# Diffserv field value or security/compartment specification in the
//# OPEN call indicates the default values must be used.
#[test]
fn ipv6_tclass_default_zero_and_all_sticky_values() {
    let (mut a, _) = owner(1); let id = new(&mut a);
    assert_eq!(get_tc(&mut a, id), 0);
    for v in -1..=255 { set_tc(&mut a, id, v).unwrap(); assert_eq!(get_tc(&mut a, id), v.max(0)); }
    for inv in [-2, 256] { assert!(set_tc(&mut a, id, inv).unwrap_err() == EINVAL && get_tc(&mut a, id) == 255); }
    for value in [None, Some(-1), Some(43), Some(255)] {
        let (mut a, st) = owner(1); let id = new(&mut a);
        if let Some(v) = value { set_tc(&mut a, id, v).unwrap(); }
        assert_eq!(a.execute(id, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        let f = st.lock().unwrap().sent.pop_front().unwrap();
        assert_eq!(ntcp_ip6::parse(&f[14..]).unwrap().traffic_class, (value.unwrap_or(0).max(0) & !3) as u8);
    }
}

#[test]
fn ipv6_tclass_fresh_ipv4_child_failed_tx_and_native_abi() {
    let (mut a, st) = owner_with_policy(1, false, 11); let id = new(&mut a);
    assert_eq!(get_tc(&mut a, id), 44); set_tc(&mut a, id, -1).unwrap();
    assert_eq!(a.execute(id, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    a.service_egress().unwrap();
    let f = st.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!((get_tc(&mut a, id), ntcp_ip6::parse(&f[14..]).unwrap().traffic_class), (0, 0));

    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(192, 0, 2, 1), 128 << 20); cfg.io.prefix = Some(24);
    let (io, _) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1520);
    let mut a4 = Owner::external_backend(&cfg, crate::EthernetPacketIo { io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]) }).unwrap();
    let id4 = new(&mut a4); a4.execute(id4, Op::Set(IPPROTO_IP, IP_TOS, -1)).unwrap();
    assert_eq!((a4.execute(id4, Op::Get(IPPROTO_IP, IP_TOS)).unwrap().value, set_tc(&mut a4, id4, 40).unwrap_err()), (252, ENOPROTOOPT));

    let ((mut a, sa), (mut b, sb)) = (owner_with_policy(1, true, 0), owner_with_policy(2, true, 0));
    let (l, c) = (new(&mut b), new(&mut a)); set_tc(&mut b, l, 43).unwrap();
    b.execute(l, Op::Bind("[::]:8080".parse().unwrap())).unwrap(); b.execute(l, Op::Listen(1)).unwrap();
    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange(&mut a, &mut b, &sa, &sb); set_tc(&mut b, l, 83).unwrap();
    let ch = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    let (conn, mut bytes) = (cid(&b, ch), [0; 2048]);
    assert_eq!((get_tc(&mut b, ch), get_tc(&mut b, l)), (43, 83));
    b.execute(ch, Op::Write(vec![9; 64])).unwrap();
    let (_, att) = b.endpoint.poll_reserved_transmit_for(b.now(), conn, &mut bytes, BUDGET).unwrap();
    assert_eq!((set_tc(&mut b, ch, 171).unwrap_err(), b.sockets[&ch].ipv6_tclass), (EAGAIN, 43));
    assert!(b.endpoint.accept_transmit(b.now(), att.unwrap()).unwrap());
    b.endpoint.abort(conn).unwrap(); b.endpoint.release(conn).unwrap();
    assert_eq!((set_tc(&mut b, ch, -1).unwrap_err(), get_tc(&mut b, ch)), (EBADF, 43));
}

#[test]
fn ipv6_tclass_native_abi_signed_values_and_faults_are_atomic() {
    if !run_child("runtime::ipv6_tests::tclass_tests::ipv6_tclass_native_abi_signed_values_and_faults_are_atomic", "NTCP_IPV6_TCLASS_ABI_CHILD") { return; }
    assert!(RUNTIME.set(Ok(Runtime::spawn(|| Ok(owner(1).0)).unwrap())).is_ok());
    let (id, (fd, t)) = (call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64, token(SOCK_CLOEXEC).unwrap());
    install(fd, t, id).unwrap();
    unsafe {
        let alias = dup(fd);
        let get = |f| { let (mut out, mut len) = (-1i32, 4); assert_eq!(getsockopt(f, IPPROTO_IPV6, IPV6_TCLASS, (&mut out as *mut i32).cast(), &mut len), 0); out };
        for (w, v, exp) in [(fd, 43i32, 43), (alias, -1, 0), (alias, 255, 255)] {
            assert!(setsockopt(w, IPPROTO_IPV6, IPV6_TCLASS, (&v as *const i32).cast(), 4) == 0 && (get(fd), get(alias)) == (exp, exp));
        }
        let (inv, mut out, mut len) = (256i32, -1i32, 4u32);
        let bad_ptr = 4096usize as *const c_void;
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&inv as *const i32).cast(), 4), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&inv as *const i32).cast(), 1), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null(), 3), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, bad_ptr, 4), errno(), get(fd)), (-1, EFAULT, 255));
        // Linux do_ipv6_setsockopt: optval == NULL with optlen >= 4 treats val as 0.
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null(), 4), get(fd), get(alias)), (0, 0, 0));
        assert_eq!((getsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null_mut(), &mut len), errno(), getsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&mut out as *mut i32).cast(), ptr::null_mut()), errno(), close(alias), close(fd)), (-1, EFAULT, -1, EFAULT, 0, 0));
    }
}

//= https://www.rfc-editor.org/rfc/rfc3542#section-6.3
//= type=test
//# The outgoing hop limit is normally specified with either the
//# IPV6_UNICAST_HOPS socket option or the IPV6_MULTICAST_HOPS
//# socket option, both of which are described in [RFC-3493].
//= https://www.rfc-editor.org/rfc/rfc3493#section-5.1
//= type=test
//# When the IPV6_UNICAST_HOPS option is set with setsockopt(), the
//# option value given is used as the hop limit for all subsequent
//# unicast packets sent via that socket. If the option is not set,
//# the system selects a default value.
#[test]
fn ip_ttl_and_ipv6_unicast_hops_wire_inheritance_reset_and_validation() {
    // IPv6: default, custom stack default, invalid values, -1 reset, SYN + SYN-ACK + data wire hop_limit, listener inheritance.
    let mut cfg6 = SocketConfig::new("external", "2001:db8::1".parse::<IpAddr>().unwrap(), 128 << 20);
    cfg6.io.prefix = Some(64);
    cfg6.tcp.hop_limit = 50;
    cfg6.tcp.connection.delayed_ack_us = 0;
    cfg6.tcp.connection.adaptive_ack = false;
    let (io6, sa) = mock_io(1520, false);
    let mut a = Owner::external_backend(&cfg6, eth_io(io6, [2; 6], Some([4; 6]))).unwrap();
    a.test_now = Some(0);
    let (mut b, sb) = owner(2);

    let (l, c) = (new(&mut b), new(&mut a));
    assert_eq!((get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), get(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS)), (50, 64));
    assert_eq!(a.execute(c, Op::Get(IPPROTO_IP, IP_TTL)).unwrap_err(), ENOPROTOOPT);
    assert_eq!(a.execute(c, Op::Set(IPPROTO_IP, IP_TTL, 32)).unwrap_err(), ENOPROTOOPT);
    for inv in [-2, 256, i32::MIN, i32::MAX] {
        assert_eq!(a.execute(c, Op::Set(IPPROTO_IPV6, IPV6_UNICAST_HOPS, inv)).unwrap_err(), EINVAL);
        assert_eq!(get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 50);
    }
    // RFC 3493 §5.1: IPV6_UNICAST_HOPS accepts 0..=255 and -1 (default), unlike IPv4 IP_TTL which rejects 0.
    set(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0);
    assert_eq!(get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 0);
    set(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -1);
    assert_eq!(get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 50);
    set(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 37);
    assert_eq!(get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 37);
    set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 33);
    set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
    set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
    b.execute(l, Op::Bind("[::]:8080".parse().unwrap())).unwrap();
    b.execute(l, Op::Listen(4)).unwrap();

    assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    a.service_egress().unwrap();
    let syn = sa.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&syn[14..]).unwrap().hop_limit, 37);
    b.input_ip_metadata(&syn[14..], Default::default(), None);
    b.service_egress().unwrap();
    let synack = sb.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&synack[14..]).unwrap().hop_limit, 33);
    a.input_ip_metadata(&synack[14..], Default::default(), None);
    exchange(&mut a, &mut b, &sa, &sb);

    // Mutating listener after handshake must not alter queued child's inherited values.
    set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 99);
    set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 0);
    set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 0);
    let ch = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!(
        (
            get(&mut b, ch, IPPROTO_IPV6, IPV6_UNICAST_HOPS),
            get(&mut b, ch, IPPROTO_IPV6, IPV6_RECVTCLASS),
            get(&mut b, ch, IPPROTO_IPV6, IPV6_RECVPKTINFO),
            get(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS),
        ),
        (33, 1, 1, 99),
    );
    set(&mut a, c, IPPROTO_TCP, TCP_NODELAY, 1);
    set(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -1);
    assert_eq!(get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 50);
    a.execute(c, Op::Write(b"ping".to_vec())).unwrap();
    a.service_egress().unwrap();
    let data = sa.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&data[14..]).unwrap().hop_limit, 50);
    b.input_ip_metadata(&data[14..], Default::default(), None);
    set(&mut b, ch, IPPROTO_TCP, TCP_NODELAY, 1);
    b.execute(ch, Op::Write(b"pong".to_vec())).unwrap();
    b.service_egress().unwrap();
    let reply = sb.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&reply[14..]).unwrap().hop_limit, 33);

    // Live wire IPV6_UNICAST_HOPS = 0: active SYN, established data, listener SYN-ACK, and accepted child data
    // all emit IPv6 Hop Limit 0 on wire (RFC 3493 §5.1 / RFC 8200 §3).
    set(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0);
    assert_eq!(get(&mut a, c, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 0);
    a.execute(c, Op::Write(b"hl0!".to_vec())).unwrap();
    a.service_egress().unwrap();
    let data0 = sa.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&data0[14..]).unwrap().hop_limit, 0);
    b.input_ip_metadata(&data0[14..], Default::default(), None);
    exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(ch, Op::Read(16)).unwrap().bytes, b"pinghl0!");

    set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0);
    assert_eq!(get(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 0);
    let c0 = new(&mut a);
    set(&mut a, c0, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0);
    assert_eq!(a.execute(c0, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    a.service_egress().unwrap();
    let syn0 = sa.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&syn0[14..]).unwrap().hop_limit, 0);
    b.input_ip_metadata(&syn0[14..], Default::default(), None);
    b.service_egress().unwrap();
    let synack0 = sb.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&synack0[14..]).unwrap().hop_limit, 0);
    a.input_ip_metadata(&synack0[14..], Default::default(), None);
    exchange(&mut a, &mut b, &sa, &sb);
    let ch0 = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!(get(&mut b, ch0, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 0);
    set(&mut b, ch0, IPPROTO_TCP, TCP_NODELAY, 1);
    b.execute(ch0, Op::Write(b"zero".to_vec())).unwrap();
    b.service_egress().unwrap();
    let reply0 = sb.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip6::parse(&reply0[14..]).unwrap().hop_limit, 0);
    a.input_ip_metadata(&reply0[14..], Default::default(), None);
    assert_eq!(a.execute(c0, Op::Read(16)).unwrap().bytes, b"zero");

    // IPv4 + dual-stack AF_INET6: IP_TTL controls IPv4 wire TTL; IPV6_* rejected on AF_INET.
    let owner4 = |last: u8| owner_at(Ipv4Addr::new(192, 0, 2, last).into(), false, 0, Vec::new(), false);
    let ((mut a4, sa4), (mut b4, sb4)) = (owner4(1), owner4(2));
    let (l4, c4, dual) = (sock(&mut b4, AF_INET), sock(&mut a4, AF_INET), sock(&mut a4, AF_INET6));
    assert_eq!(get(&mut a4, c4, IPPROTO_IP, IP_TTL), 64);
    for opt in [IPV6_UNICAST_HOPS, IPV6_RECVTCLASS, IPV6_RECVPKTINFO] {
        assert_eq!(a4.execute(c4, Op::Set(IPPROTO_IPV6, opt, 1)).unwrap_err(), ENOPROTOOPT);
        assert_eq!(a4.execute(c4, Op::Get(IPPROTO_IPV6, opt)).unwrap_err(), ENOPROTOOPT);
    }
    for inv in [-2, 0, 256] {
        assert_eq!(a4.execute(c4, Op::Set(IPPROTO_IP, IP_TTL, inv)).unwrap_err(), EINVAL);
    }
    set(&mut b4, l4, IPPROTO_IP, IP_TTL, 41);
    b4.execute(l4, Op::Bind("0.0.0.0:8081".parse().unwrap())).unwrap();
    b4.execute(l4, Op::Listen(4)).unwrap();
    set(&mut a4, dual, IPPROTO_IP, IP_TTL, 29);
    assert_eq!(a4.execute(dual, Op::Set(IPPROTO_IP, IP_TTL, 0)).unwrap_err(), EINVAL);
    assert_eq!(b4.execute(l4, Op::Set(IPPROTO_IP, IP_TTL, 0)).unwrap_err(), EINVAL);
    set(&mut a4, dual, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0);
    assert_eq!(get(&mut a4, dual, IPPROTO_IPV6, IPV6_UNICAST_HOPS), 0);
    set(&mut a4, dual, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 77);
    assert_eq!((get(&mut a4, dual, IPPROTO_IP, IP_TTL), get(&mut a4, dual, IPPROTO_IPV6, IPV6_UNICAST_HOPS)), (29, 77));
    assert_eq!(a4.execute(dual, Op::Connect(mapped(b4.local, 8081))).unwrap_err(), EINPROGRESS);
    a4.service_egress().unwrap();
    let syn4 = sa4.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip::parse(&syn4[14..], false).unwrap().hop_limit, 29);
    b4.input_ip_metadata(&syn4[14..], Default::default(), None);
    b4.service_egress().unwrap();
    let synack4 = sb4.lock().unwrap().sent.pop_front().unwrap();
    assert_eq!(ntcp_ip::parse(&synack4[14..], false).unwrap().hop_limit, 41);
    a4.input_ip_metadata(&synack4[14..], Default::default(), None);
    exchange_proto(&mut a4, &mut b4, &sa4, &sb4, false);
    set(&mut b4, l4, IPPROTO_IP, IP_TTL, 88);
    let ch4 = b4.execute(l4, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    assert_eq!((get(&mut b4, ch4, IPPROTO_IP, IP_TTL), get(&mut b4, l4, IPPROTO_IP, IP_TTL)), (41, 88));
    set(&mut a4, dual, IPPROTO_IP, IP_TTL, -1);
    assert_eq!(get(&mut a4, dual, IPPROTO_IP, IP_TTL), 64);
    set(&mut a4, dual, IPPROTO_TCP, TCP_NODELAY, 1);
    a4.execute(dual, Op::Write(b"v4".to_vec())).unwrap();
    a4.service_egress().unwrap();
    let d4 = sa4.lock().unwrap().sent.pop_front().unwrap();
    let d4_len = u16::from_be_bytes([d4[16], d4[17]]) as usize;
    assert_eq!(ntcp_ip::parse(&d4[14..14 + d4_len], false).unwrap().hop_limit, 64);
}

//= https://www.rfc-editor.org/rfc/rfc3542#section-6.5
//= type=test
//# The received traffic class is returned as ancillary data by
//# recvmsg() only if the application has enabled the
//# IPV6_RECVTCLASS socket option:
//#
//#     int on = 1;
//#     setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS,
//#                &on, sizeof(on));
//#
//# In the cmsghdr structure containing this ancillary data, the
//# cmsg_level member will be IPPROTO_IPV6, the cmsg_type member
//# will be IPV6_TCLASS, and the first byte of cmsg_data[] will be
//# the first byte of the integer traffic class.
//= https://www.rfc-editor.org/rfc/rfc3542#section-6.1
//= type=test
//# When the IPV6_RECVPKTINFO socket option is enabled, the
//# received interface index is always returned as the ipi6_ifindex
//# member of the in6_pktinfo structure.
#[test]
fn ipv6_recvtclass_and_recvpktinfo_recvmsg_cmsgs_and_abi() {
    if !run_child(
        "runtime::ipv6_tests::tclass_tests::ipv6_recvtclass_and_recvpktinfo_recvmsg_cmsgs_and_abi",
        "NTCP_IPV6_RXOPT_ABI_CHILD",
    ) {
        return;
    }
    let local_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let mut cfg = SocketConfig::new("external", IpAddr::V6(local_v6), 128 << 20);
    cfg.io.prefix = Some(64);
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    let (_, st) = mock_io(1520, false);
    crate::configure_with_packet_io(cfg, {
        let st = st.clone();
        move || Ok(eth_io(MockIo(st.clone()), [2; 6], Some([4; 6])))
    })
    .unwrap();

    let push_v6 = |tc: u8, hdr: ntcp::wire::Header, payload: &[u8]| {
        let ip = ntcp::IpMetadata { source: peer_v6.into(), destination: local_v6.into() };
        let mut tcp = vec![0u8; 64 + payload.len()];
        let n = ntcp::wire::encode(ip, hdr, &[], payload, &mut tcp).unwrap();
        let pkt = ipv6_packet(peer_v6, local_v6, 6, tc, 64, &tcp[..n]);
        let mut frame = vec![0u8; 14 + pkt.len()];
        frame[..6].copy_from_slice(&[2; 6]);
        frame[6..12].copy_from_slice(&[4; 6]);
        frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
        frame[14..].copy_from_slice(&pkt);
        st.lock().unwrap().incoming.push_back(Ok((frame, Default::default(), None)));
    };

    fn wait_until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        const MAX_ITERS: usize = 2_500;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for iter in 0..MAX_ITERS {
            if let Some(value) = f() {
                return value;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out after 5s ({iter} iterations) waiting for {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        panic!("exceeded {MAX_ITERS} iterations waiting for {what}");
    }

    unsafe {
        let fd = ntcp_managed_socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        assert!(fd >= 0);
        let alias = dup(fd);
        assert!(alias >= 0);

        let set_i32 = |f: i32, opt: i32, v: i32| ntcp_managed_setsockopt(f, IPPROTO_IPV6, opt, (&v as *const i32).cast(), 4);
        let get_i32 = |f: i32, opt: i32| {
            let (mut out, mut len) = (-1i32, 4u32);
            assert_eq!(ntcp_managed_getsockopt(f, IPPROTO_IPV6, opt, (&mut out as *mut i32).cast(), &mut len), 0);
            assert_eq!(len, 4);
            out
        };

        assert_eq!((get_i32(fd, IPV6_UNICAST_HOPS), get_i32(fd, IPV6_RECVTCLASS), get_i32(fd, IPV6_RECVPKTINFO)), (64, 0, 0));
        assert_eq!(set_i32(fd, IPV6_UNICAST_HOPS, 0), 0);
        assert_eq!(get_i32(fd, IPV6_UNICAST_HOPS), 0);
        assert_eq!((set_i32(fd, IPV6_UNICAST_HOPS, -2), errno()), (-1, EINVAL));
        assert_eq!(get_i32(fd, IPV6_UNICAST_HOPS), 0);
        assert_eq!((ntcp_managed_setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (&1i32 as *const i32).cast(), 2), errno()), (-1, EINVAL));
        assert_eq!((ntcp_managed_setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, ptr::null(), 3), errno()), (-1, EINVAL));
        assert_eq!((ntcp_managed_setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, 4096usize as *const c_void, 4), errno()), (-1, EFAULT));
        // Linux do_ipv6_setsockopt: optval == NULL with optlen == 4 sets val = 0 cleanly.
        assert_eq!(set_i32(fd, IPV6_UNICAST_HOPS, 35), 0);
        assert_eq!(set_i32(alias, IPV6_RECVTCLASS, 1), 0);
        assert_eq!(set_i32(fd, IPV6_RECVPKTINFO, 1), 0);
        assert_eq!((get_i32(alias, IPV6_UNICAST_HOPS), get_i32(fd, IPV6_RECVTCLASS), get_i32(alias, IPV6_RECVPKTINFO)), (35, 1, 1));
        for opt in [IPV6_UNICAST_HOPS, IPV6_RECVTCLASS, IPV6_RECVPKTINFO] {
            assert_eq!(ntcp_managed_setsockopt(fd, IPPROTO_IPV6, opt, ptr::null(), 4), 0);
            assert_eq!(get_i32(alias, opt), 0);
        }
        assert_eq!(set_i32(fd, IPV6_UNICAST_HOPS, 35), 0);
        assert_eq!(set_i32(alias, IPV6_RECVTCLASS, 1), 0);
        assert_eq!(set_i32(fd, IPV6_RECVPKTINFO, 1), 0);
        let one = 1i32;
        #[cfg(feature = "linux")]
        assert_eq!(ntcp_managed_setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&one as *const i32).cast(), 4), 0);
        #[cfg(not(feature = "linux"))]
        assert_eq!((ntcp_managed_setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&one as *const i32).cast(), 4), errno()), (-1, ENOPROTOOPT));
        assert_eq!((get_i32(alias, IPV6_UNICAST_HOPS), get_i32(fd, IPV6_RECVTCLASS), get_i32(alias, IPV6_RECVPKTINFO)), (35, 1, 1));

        let peer_addr = sockaddr_in6 {
            sin6_family: AF_INET6 as _,
            sin6_port: 8080u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: in6_addr { s6_addr: peer_v6.octets() },
            sin6_scope_id: 0,
        };
        assert_eq!((ntcp_managed_connect(fd, (&raw const peer_addr).cast(), std::mem::size_of::<sockaddr_in6>() as socklen_t), errno()), (-1, EINPROGRESS));

        // Wait for SYN on mock wire, verify hop_limit == 35.
        let syn_frame = wait_until("outbound SYN frame on mock wire", || st.lock().unwrap().sent.pop_front());
        let syn_ip = ntcp_ip6::parse(&syn_frame[14..]).unwrap();
        assert_eq!(syn_ip.hop_limit, 35);
        let syn_seg = ntcp::wire::parse(syn_ip.ip, syn_ip.payload).unwrap();
        let sport = syn_seg.header.source_port;
        let client_iss = syn_seg.header.sequence;

        // Complete handshake + send two segments with distinct Traffic Classes (including ECN bits).
        let server_iss = 5000u32;
        push_v6(
            0x00,
            ntcp::wire::Header {
                source_port: 8080, destination_port: sport, sequence: server_iss,
                acknowledgment: client_iss.wrapping_add(1), flags: ntcp::wire::SYN | ntcp::wire::ACK,
                ae: false, window: 65535, urgent_pointer: 0,
            },
            &[],
        );
        // Wait for client ACK before sending data.
        let _ = wait_until("outbound handshake ACK frame on mock wire", || st.lock().unwrap().sent.pop_front());
        let tc1 = (0x2au8 << 2) | 0x02; // DSCP 0x2a | ECT(0) = 0xaa
        push_v6(
            tc1,
            ntcp::wire::Header {
                source_port: 8080, destination_port: sport, sequence: server_iss.wrapping_add(1),
                acknowledgment: client_iss.wrapping_add(1), flags: ntcp::wire::ACK | ntcp::wire::PSH,
                ae: false, window: 65535, urgent_pointer: 0,
            },
            b"hello-world",
        );

        let parse_cmsgs = |ctrl: &[u8], len: usize| -> Vec<(i32, i32, Vec<u8>)> {
            let mut out = Vec::new();
            let mut off = 0usize;
            while len.saturating_sub(off) >= 16 {
                let clen = usize::from_ne_bytes(ctrl[off..off + 8].try_into().unwrap());
                assert!(clen >= 16 && off + clen <= len);
                let level = i32::from_ne_bytes(ctrl[off + 8..off + 12].try_into().unwrap());
                let kind = i32::from_ne_bytes(ctrl[off + 12..off + 16].try_into().unwrap());
                out.push((level, kind, ctrl[off + 16..off + clen].to_vec()));
                let step = clen.next_multiple_of(std::mem::align_of::<usize>());
                if step > len - off { break; }
                off += step;
            }
            out
        };

        let mut buf = [0u8; 6];
        let mut ctrl = [0u8; 128];
        let mut iov = iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: 5 };
        let mut msg: msghdr = std::mem::zeroed();
        (msg.msg_iov, msg.msg_iovlen, msg.msg_control, msg.msg_controllen) = (&mut iov, 1, ctrl.as_mut_ptr().cast(), ctrl.len());
        let n = wait_until("first recvmsg payload ('hello')", || {
            msg.msg_controllen = ctrl.len();
            msg.msg_flags = 0;
            let r = ntcp_managed_recvmsg(fd, &mut msg, MSG_DONTWAIT);
            if r >= 0 { return Some(r); }
            assert_eq!(errno(), EAGAIN);
            None
        });
        assert_eq!((n, &buf[..5], msg.msg_flags), (5, &b"hello"[..], 0));
        let cmsgs = parse_cmsgs(&ctrl, msg.msg_controllen);
        #[cfg(feature = "linux")]
        let ipv6_cmsgs = {
            assert_eq!(cmsgs.len(), 3);
            assert_eq!((cmsgs[0].0, cmsgs[0].1, i32::from_ne_bytes(cmsgs[0].2.as_slice().try_into().unwrap())), (IPPROTO_TCP, TCP_INQ, 6));
            &cmsgs[1..]
        };
        #[cfg(not(feature = "linux"))]
        let ipv6_cmsgs = {
            assert_eq!(cmsgs.len(), 2);
            &cmsgs[..]
        };
        assert_eq!((ipv6_cmsgs[0].0, ipv6_cmsgs[0].1, i32::from_ne_bytes(ipv6_cmsgs[0].2.as_slice().try_into().unwrap())), (IPPROTO_IPV6, IPV6_TCLASS, i32::from(tc1)));
        assert_eq!((ipv6_cmsgs[1].0, ipv6_cmsgs[1].1, ipv6_cmsgs[1].2.len()), (IPPROTO_IPV6, IPV6_PKTINFO, 20));
        assert_eq!(&ipv6_cmsgs[1].2[..16], &local_v6.octets());
        assert_eq!(u32::from_ne_bytes(ipv6_cmsgs[1].2[16..20].try_into().unwrap()), 1);

        // Truncated control buffer sets MSG_CTRUNC without failing recvmsg.
        let mut short_ctrl = [0u8; 24];
        let mut iov2 = iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: 1 };
        let mut msg2: msghdr = std::mem::zeroed();
        (msg2.msg_iov, msg2.msg_iovlen, msg2.msg_control, msg2.msg_controllen) = (&mut iov2, 1, short_ctrl.as_mut_ptr().cast(), short_ctrl.len());
        assert_eq!(ntcp_managed_recvmsg(fd, &mut msg2, MSG_PEEK | MSG_DONTWAIT), 1);
        assert_ne!(msg2.msg_flags & MSG_CTRUNC, 0);

        // Second segment updates received Traffic Class; disabling both RX opts yields no IPv6 cmsgs.
        let tc2 = (0x14u8 << 2) | 0x01; // DSCP 0x14 | ECT(1) = 0x51
        push_v6(
            tc2,
            ntcp::wire::Header {
                source_port: 8080, destination_port: sport, sequence: server_iss.wrapping_add(12),
                acknowledgment: client_iss.wrapping_add(1), flags: ntcp::wire::ACK | ntcp::wire::PSH,
                ae: false, window: 65535, urgent_pointer: 0,
            },
            b"!",
        );
        // Drain remaining 6 bytes + "!" until tc2 is reflected.
        let mut tail = [0u8; 16];
        let mut got = Vec::new();
        let mut last_tc = -1;
        wait_until("remaining payload ('-world!') with updated IPV6_TCLASS", || {
            let mut iov3 = iovec { iov_base: tail.as_mut_ptr().cast(), iov_len: tail.len() };
            let mut msg3: msghdr = std::mem::zeroed();
            ctrl.fill(0);
            (msg3.msg_iov, msg3.msg_iovlen, msg3.msg_control, msg3.msg_controllen) = (&mut iov3, 1, ctrl.as_mut_ptr().cast(), ctrl.len());
            let r = ntcp_managed_recvmsg(fd, &mut msg3, MSG_DONTWAIT);
            if r > 0 {
                got.extend_from_slice(&tail[..r as usize]);
                for (l, k, d) in parse_cmsgs(&ctrl, msg3.msg_controllen) {
                    if (l, k) == (IPPROTO_IPV6, IPV6_TCLASS) { last_tc = i32::from_ne_bytes(d.try_into().unwrap()); }
                }
                return (got == b"-world!").then_some(());
            }
            assert!(r == -1 && errno() == EAGAIN, "unexpected recvmsg result {r} errno={} got={got:?}", errno());
            None
        });
        assert_eq!((got.as_slice(), last_tc), (&b"-world!"[..], i32::from(tc2)));

        assert_eq!(set_i32(fd, IPV6_RECVTCLASS, 0), 0);
        assert_eq!(set_i32(fd, IPV6_RECVPKTINFO, 0), 0);
        let zero = 0i32;
        #[cfg(feature = "linux")]
        assert_eq!(ntcp_managed_setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&zero as *const i32).cast(), 4), 0);
        #[cfg(not(feature = "linux"))]
        assert_eq!((ntcp_managed_setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&zero as *const i32).cast(), 4), errno()), (-1, ENOPROTOOPT));
        push_v6(
            tc1,
            ntcp::wire::Header {
                source_port: 8080, destination_port: sport, sequence: server_iss.wrapping_add(13),
                acknowledgment: client_iss.wrapping_add(1), flags: ntcp::wire::ACK | ntcp::wire::PSH,
                ae: false, window: 65535, urgent_pointer: 0,
            },
            b"z",
        );
        let mut z = [0u8; 1];
        let mut iov4 = iovec { iov_base: z.as_mut_ptr().cast(), iov_len: 1 };
        let mut msg4: msghdr = std::mem::zeroed();
        (msg4.msg_iov, msg4.msg_iovlen, msg4.msg_control, msg4.msg_controllen) = (&mut iov4, 1, ctrl.as_mut_ptr().cast(), ctrl.len());
        let r = wait_until("final recvmsg payload ('z') with RX cmsgs disabled", || {
            msg4.msg_controllen = ctrl.len();
            msg4.msg_flags = 0;
            let r = ntcp_managed_recvmsg(fd, &mut msg4, MSG_DONTWAIT);
            if r >= 0 { return Some(r); }
            assert_eq!(errno(), EAGAIN);
            None
        });
        assert_eq!((r, z, msg4.msg_controllen, msg4.msg_flags), (1, *b"z", 0, 0));
        assert_eq!((close(alias), close(fd)), (0, 0));
    }
}

#[test]
fn ipv6_pktinfo_reports_ingress_ifindex_under_asymmetric_multi_interface_routing() {
    let local0: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let peer_ip: Ipv6Addr = "2001:db8:9::2".parse().unwrap();

    // Two-port IPv6 owner sharing a multi-homed global address on both interfaces:
    // port 0 (ifindex 1) holds the default egress route (::/0) to peer_ip, while
    // port 1 (ifindex 2) receives asymmetric ingress traffic.
    let (mut a, sa) = two_port_owner("2001:db8:1::1", "2001:db8:1::1");
    assert_eq!((a.ports[0].index, a.ports[1].index), (1, 2));
    let (mut b, sb) = owner_at(IpAddr::V6(peer_ip), false, 0, Vec::new(), false);

    let pktinfo = |o: &mut Owner, id: u64| -> (Ipv6Addr, u32) {
        let r = o.execute(id, Op::RxIpv6Control).unwrap();
        assert_eq!(r.bytes.len(), 20);
        (
            Ipv6Addr::from(<[u8; 16]>::try_from(&r.bytes[..16]).unwrap()),
            u32::from_ne_bytes(r.bytes[16..20].try_into().unwrap()),
        )
    };
    let exchange_asym = |a: &mut Owner, b: &mut Owner, rx_port: usize| {
        for _ in 0..32 {
            let mut prog = false;
            a.service_egress().unwrap();
            assert!(sa[1].lock().unwrap().sent.is_empty(), "egress must route via port 0");
            while let Some(f) = sa[0].lock().unwrap().sent.pop_front() {
                let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
                b.input_ip_metadata(eth.payload, Default::default(), None);
                prog = true;
            }
            b.events();
            b.service_egress().unwrap();
            while let Some(f) = sb.lock().unwrap().sent.pop_front() {
                let eth = ntcp_ethernet::parse_ethernet(&f).unwrap();
                a.input_link(rx_port, eth.payload, Default::default(), None, false);
                prog = true;
            }
            a.events();
            b.events();
            if !prog { return; }
        }
        panic!("asymmetric exchange did not quiesce");
    };

    // Part A: Active connection — egress routes via port 0 (ifindex 1), RX arrives on port 1 (ifindex 2).
    let l_b = listen_at(&mut b, "[::]:8080".parse().unwrap(), None);
    let c = new(&mut a);
    set(&mut a, c, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
    assert_eq!(a.execute(c, Op::Connect("[2001:db8:9::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
    // Before any peer TCP segment is accepted (SYN_SENT), IPV6_PKTINFO must NOT be emitted.
    let pre_rx = a.execute(c, Op::RxIpv6Control).unwrap();
    assert_eq!((pre_rx.value, pre_rx.bytes.is_empty()), (-1, true));
    assert_eq!(a.endpoint.managed_path(cid(&a, c)).unwrap().binding.snapshot.key().link(), a.ports[0].link().unwrap());

    exchange_asym(&mut a, &mut b, 1);
    let srv_b = b.execute(l_b, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    b.execute(srv_b, Op::Write(b"asym-rx".to_vec())).unwrap();
    exchange_asym(&mut a, &mut b, 1);
    assert_eq!(a.execute(c, Op::Read(32)).unwrap().bytes, b"asym-rx");
    // Egress is still port 0 (ifindex 1), yet IPV6_PKTINFO reports ingress port 1 (ifindex 2).
    assert_eq!(a.endpoint.managed_path(cid(&a, c)).unwrap().binding.snapshot.key().link(), a.ports[0].link().unwrap());
    assert_eq!(pktinfo(&mut a, c), (local0, 2));

    // Corrupt-checksum segment arriving on port 0 must not overwrite ingress ifindex.
    let tuple = a.endpoint.tuple(cid(&a, c)).unwrap();
    let mut bad_pkt = ipv6_tcp(
        peer_ip,
        local0,
        ntcp::wire::Header {
            source_port: tuple.remote.port(),
            destination_port: tuple.local.port(),
            sequence: 1,
            acknowledgment: 1,
            flags: ntcp::wire::ACK,
            ae: false,
            window: 65535,
            urgent_pointer: 0,
        },
        &[],
        b"bad",
    );
    bad_pkt[40 + 16] ^= 0xff; // corrupt TCP checksum
    a.input_link(0, &bad_pkt, Default::default(), None, false);
    assert_eq!(pktinfo(&mut a, c), (local0, 2));

    // Valid-checksum out-of-window segment arriving on port 0 must NOT overwrite ingress ifindex or traffic class.
    set(&mut a, c, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
    let tc_before = a.execute(c, Op::RxIpv6Control).unwrap().value;
    let mut oow_tcp = vec![0u8; 64];
    let oow_len = ntcp::wire::encode(
        ntcp::IpMetadata { source: peer_ip.into(), destination: local0.into() },
        ntcp::wire::Header {
            source_port: tuple.remote.port(),
            destination_port: tuple.local.port(),
            sequence: 0x7fff_0000,
            acknowledgment: 0x7fff_0000,
            flags: ntcp::wire::ACK,
            ae: false,
            window: 65535,
            urgent_pointer: 0,
        },
        &[],
        b"out-of-window",
        &mut oow_tcp,
    )
    .unwrap();
    let oow_pkt = ipv6_packet(peer_ip, local0, 6, 0xb8, 64, &oow_tcp[..oow_len]);
    a.input_link(0, &oow_pkt, Default::default(), None, false);
    let ctrl_after_oow = a.execute(c, Op::RxIpv6Control).unwrap();
    assert_eq!(ctrl_after_oow.value, tc_before);
    assert_eq!(pktinfo(&mut a, c), (local0, 2));
    // Drain any challenge ACK emitted in response to the out-of-window segment.
    a.service_egress().unwrap();
    sa[0].lock().unwrap().sent.clear();
    assert!(sa[1].lock().unwrap().sent.is_empty());

    // When ingress subsequently shifts to port 0 (ifindex 1), IPV6_PKTINFO updates to 1.
    b.execute(srv_b, Op::Write(b"shift-rx".to_vec())).unwrap();
    exchange_asym(&mut a, &mut b, 0);
    assert_eq!(a.execute(c, Op::Read(32)).unwrap().bytes, b"shift-rx");
    assert_eq!(pktinfo(&mut a, c), (local0, 1));

    // Part B: Passive accepted connection — SYN/ACK/data arrive on port 1 (ifindex 2) while egress uses port 0 (ifindex 1).
    let l_a = listen_at(&mut a, "[::]:8081".parse().unwrap(), None);
    set(&mut a, l_a, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
    let c2 = new(&mut b);
    assert_eq!(b.execute(c2, Op::Connect("[2001:db8:1::1]:8081".parse().unwrap())).unwrap_err(), EINPROGRESS);
    exchange_asym(&mut a, &mut b, 1);
    let ch = a.execute(l_a, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
    b.execute(c2, Op::Write(b"passive-asym".to_vec())).unwrap();
    exchange_asym(&mut a, &mut b, 1);
    assert_eq!(a.execute(ch, Op::Read(32)).unwrap().bytes, b"passive-asym");
    assert_eq!(a.endpoint.managed_path(cid(&a, ch)).unwrap().binding.snapshot.key().link(), a.ports[0].link().unwrap());
    assert_eq!(pktinfo(&mut a, ch), (local0, 2));
}

#[test]
fn syn_cookie_stateless_synack_propagates_listener_tclass_tos_and_mark() {
    for ipv6 in [true, false] {
        let srv_ip: IpAddr = if ipv6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap();
        let cli_ip: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap();
        let mut cfg = SocketConfig::new("external", srv_ip, 128 << 20);
        cfg.io.prefix = Some(if ipv6 { 64 } else { 24 });
        cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
        cfg.tcp.connection.timestamps = true;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;
        let (io, st) = mock_io(1520, false);
        st.lock().unwrap().mark_supported = true;
        let mut srv = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap();
        srv.test_now = Some(1000);

        let (lvl, opt, bind_addr): (i32, i32, SocketAddr) = if ipv6 {
            (IPPROTO_IPV6, IPV6_TCLASS, "[::]:8080".parse().unwrap())
        } else {
            (IPPROTO_IP, IP_TOS, "0.0.0.0:8080".parse().unwrap())
        };

        let l = new(&mut srv);
        // Configure DSCP and SO_MARK BEFORE listen().
        set(&mut srv, l, lvl, opt, 0x28); // DSCP 10 (0x0a << 2 = 0x28)
        set(&mut srv, l, SOL_SOCKET, SO_MARK, 0x1234);
        srv.execute(l, Op::Bind(bind_addr)).unwrap();
        srv.execute(l, Op::Listen(4)).unwrap();

        let send_syn = |srv: &mut Owner, sport: u16, seq: u32| -> (u8, u32) {
            let mut tcp = [0u8; 64];
            let n = ntcp::wire::encode(
                ntcp::IpMetadata { source: cli_ip, destination: srv_ip },
                ntcp::wire::Header {
                    source_port: sport, destination_port: 8080, sequence: seq, acknowledgment: 0,
                    flags: ntcp::wire::SYN, ae: false, window: 65535, urgent_pointer: 0,
                },
                &[2, 4, 0x05, 0xa0],
                &[],
                &mut tcp,
            )
            .unwrap();
            let pkt = match (cli_ip, srv_ip) {
                (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 6, 0, 64, &tcp[..n]),
                (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 6, 0, true, 64, &tcp[..n]),
                _ => unreachable!(),
            };
            st.lock().unwrap().marks.clear();
            srv.input_ip_metadata(&pkt, Default::default(), None);
            assert!(
                srv.endpoint
                    .connection_id(ntcp::Tuple {
                        local: SocketAddr::new(srv_ip, 8080),
                        remote: SocketAddr::new(cli_ip, sport),
                    })
                    .is_none(),
                "SYN cookie must stay stateless"
            );
            srv.service_egress().unwrap();
            let frame = st.lock().unwrap().sent.pop_front().expect("stateless SYN-ACK");
            let mark = *st.lock().unwrap().marks.last().expect("recorded tx mark");
            let wire_dscp = if ipv6 {
                ntcp_ip6::parse(&frame[14..]).unwrap().traffic_class >> 2
            } else {
                let len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
                ntcp_ip::parse(&frame[14..14 + len], false).unwrap().traffic_class >> 2
            };
            (wire_dscp, mark)
        };

        assert_eq!(send_syn(&mut srv, 41001, 1000), (0x0a, 0x1234));

        // Update DSCP and SO_MARK AFTER listen() on live listener and verify new stateless SYN-ACK updates.
        set(&mut srv, l, lvl, opt, 0x6c); // DSCP 27 (0x1b << 2 = 0x6c)
        set(&mut srv, l, SOL_SOCKET, SO_MARK, 0x5678);
        assert_eq!(send_syn(&mut srv, 41002, 2000), (0x1b, 0x5678));
    }
}

#[test]
fn ip_ttl_short_optlen_and_ipv6_null_optval_c_abi() {
    if !run_child(
        "runtime::ipv6_tests::tclass_tests::ip_ttl_short_optlen_and_ipv6_null_optval_c_abi",
        "NTCP_IP_TTL_IPV6_NULL_ABI_CHILD",
    ) {
        return;
    }
    let local4 = Ipv4Addr::new(192, 0, 2, 1);
    let mut cfg = SocketConfig::new("external", IpAddr::V4(local4), 128 << 20);
    cfg.io.prefix = Some(24);
    let (_, st) = mock_io(1520, false);
    crate::configure_with_packet_io(cfg, {
        let st = st.clone();
        move || Ok(eth_io(MockIo(st.clone()), [2; 6], Some([4; 6])))
    })
    .unwrap();

    unsafe {
        let fd4 = ntcp_managed_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        let fd6 = ntcp_managed_socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        assert!(fd4 >= 0 && fd6 >= 0);

        // IP_TTL setsockopt with optlen = 0, 1, 2, 3, 4, 8 matching Linux do_ip_setsockopt.
        let zero4 = [0u8; 4];
        let val42 = [42u8, 0x77, 0x88, 0x99];
        let ff4 = [0xffu8; 4];
        let bad_ptr = 4096usize as *const c_void;

        assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, val42.as_ptr().cast(), 0), errno()), (-1, EINVAL));
        assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, ptr::null(), 0), errno()), (-1, EINVAL));

        for optlen in [1u32, 2, 3] {
            // Short optlen 1..=3 reads first byte as unsigned u8 (0 -> EINVAL, 1..=255 -> valid TTL).
            assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, zero4.as_ptr().cast(), optlen), errno()), (-1, EINVAL));
            assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, ptr::null(), optlen), errno()), (-1, EFAULT));
            assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, bad_ptr, optlen), errno()), (-1, EFAULT));

            let ttl_bytes = [40 + optlen as u8, 0xaa, 0xbb, 0xcc];
            assert_eq!(ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, ttl_bytes.as_ptr().cast(), optlen), 0);

            // 0xff with optlen 1..=3 is unsigned 255 (NOT -1 default reset).
            let mut got = -1i32;
            let mut gl = 4u32;
            assert_eq!(ntcp_managed_getsockopt(fd4, IPPROTO_IP, IP_TTL, (&raw mut got).cast(), &mut gl), 0);
            assert_eq!((gl, got), (4, 40 + optlen as i32));

            assert_eq!(ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, ff4.as_ptr().cast(), optlen), 0);
            gl = 4;
            assert_eq!(ntcp_managed_getsockopt(fd4, IPPROTO_IP, IP_TTL, (&raw mut got).cast(), &mut gl), 0);
            assert_eq!((gl, got), (4, 255));
        }

        // optlen >= 4 reads i32: -1 resets to default (64), 0/out-of-range -> EINVAL, NULL -> EFAULT.
        assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, ptr::null(), 4), errno()), (-1, EFAULT));
        for bad in [-2i32, 0, 256] {
            assert_eq!((ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, (&raw const bad).cast(), 4), errno()), (-1, EINVAL));
        }
        let neg1 = -1i32;
        assert_eq!(ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, (&raw const neg1).cast(), 4), 0);
        let (mut got, mut gl) = (-1i32, 4u32);
        assert_eq!(ntcp_managed_getsockopt(fd4, IPPROTO_IP, IP_TTL, (&raw mut got).cast(), &mut gl), 0);
        assert_eq!((gl, got), (4, 64));

        // IP_TTL getsockopt with *optlen = 0, 1, 2, 3, 4, 8 matching Linux do_ip_getsockopt.
        let v77 = 77i32;
        assert_eq!(ntcp_managed_setsockopt(fd4, IPPROTO_IP, IP_TTL, (&raw const v77).cast(), 4), 0);
        for req in [0u32, 1, 2, 3, 4, 8] {
            let mut buf = [0xa5u8; 8];
            let mut olen = req;
            assert_eq!(ntcp_managed_getsockopt(fd4, IPPROTO_IP, IP_TTL, buf.as_mut_ptr().cast(), &mut olen), 0);
            match req {
                0 => assert_eq!((olen, buf), (0, [0xa5; 8])),
                1..=3 => assert_eq!((olen, buf[0], &buf[1..]), (1, 77, &[0xa5; 7][..])),
                _ => assert_eq!((olen, &buf[..4], &buf[4..]), (4, &77i32.to_ne_bytes()[..], &[0xa5; 4][..])),
            }
        }

        // Dual-stack AF_INET6 socket: IP_TTL short optlen + IPv6 NULL optval with optlen = 4.
        let b55 = [55u8, 0, 0];
        assert_eq!(ntcp_managed_setsockopt(fd6, IPPROTO_IP, IP_TTL, b55.as_ptr().cast(), 2), 0);
        let (mut b_out, mut b_len) = ([0x5au8; 4], 3u32);
        assert_eq!(ntcp_managed_getsockopt(fd6, IPPROTO_IP, IP_TTL, b_out.as_mut_ptr().cast(), &mut b_len), 0);
        assert_eq!((b_len, b_out), (1, [55, 0x5a, 0x5a, 0x5a]));

        for (opt, nonzero) in [
            (IPV6_UNICAST_HOPS, 37i32),
            (IPV6_RECVTCLASS, 1),
            (IPV6_RECVPKTINFO, 1),
            (IPV6_TCLASS, 40),
            (IPV6_V6ONLY, 1),
        ] {
            assert_eq!(ntcp_managed_setsockopt(fd6, IPPROTO_IPV6, opt, (&raw const nonzero).cast(), 4), 0);
            let (mut cur, mut cl) = (-1i32, 4u32);
            assert_eq!(ntcp_managed_getsockopt(fd6, IPPROTO_IPV6, opt, (&raw mut cur).cast(), &mut cl), 0);
            assert_eq!((cl, cur), (4, nonzero));

            assert_eq!((ntcp_managed_setsockopt(fd6, IPPROTO_IPV6, opt, ptr::null(), 3), errno()), (-1, EINVAL));
            assert_eq!((ntcp_managed_setsockopt(fd6, IPPROTO_IPV6, opt, bad_ptr, 4), errno()), (-1, EFAULT));
            assert_eq!(ntcp_managed_setsockopt(fd6, IPPROTO_IPV6, opt, ptr::null(), 4), 0);

            cl = 4;
            assert_eq!(ntcp_managed_getsockopt(fd6, IPPROTO_IPV6, opt, (&raw mut cur).cast(), &mut cl), 0);
            assert_eq!((cl, cur), (4, 0));
        }

        assert_eq!((close(fd6), close(fd4)), (0, 0));
    }
}

#[test]
fn ipv6_recvmsg_emits_no_pktinfo_before_first_accepted_packet() {
    if !run_child(
        "runtime::ipv6_tests::tclass_tests::ipv6_recvmsg_emits_no_pktinfo_before_first_accepted_packet",
        "NTCP_IPV6_PRE_RX_PKTINFO_CHILD",
    ) {
        return;
    }
    let local_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let mut cfg = SocketConfig::new("external", IpAddr::V6(local_v6), 128 << 20);
    cfg.io.prefix = Some(64);
    cfg.tcp.connection.timestamps = false;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    let (_, st) = mock_io(1520, false);
    crate::configure_with_packet_io(cfg, {
        let st = st.clone();
        move || Ok(eth_io(MockIo(st.clone()), [2; 6], Some([4; 6])))
    })
    .unwrap();

    let push_v6 = |tc: u8, hdr: ntcp::wire::Header, corrupt_csum: bool| {
        let ip = ntcp::IpMetadata { source: peer_v6.into(), destination: local_v6.into() };
        let mut tcp = [0u8; 64];
        let n = ntcp::wire::encode(ip, hdr, &[], &[], &mut tcp).unwrap();
        if corrupt_csum {
            tcp[16] ^= 0xff;
        }
        let pkt = ipv6_packet(peer_v6, local_v6, 6, tc, 64, &tcp[..n]);
        let mut frame = vec![0u8; 14 + pkt.len()];
        frame[..6].copy_from_slice(&[2; 6]);
        frame[6..12].copy_from_slice(&[4; 6]);
        frame[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV6.to_be_bytes());
        frame[14..].copy_from_slice(&pkt);
        st.lock().unwrap().incoming.push_back(Ok((frame, Default::default(), None)));
    };

    fn wait_until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        for _ in 0..2_500 {
            if let Some(v) = f() {
                return v;
            }
            assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        panic!("exceeded iterations waiting for {what}");
    }

    unsafe {
        let fd = ntcp_managed_socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
        assert!(fd >= 0);
        let one = 1i32;
        assert_eq!(ntcp_managed_setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, (&raw const one).cast(), 4), 0);
        assert_eq!(ntcp_managed_setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, (&raw const one).cast(), 4), 0);

        let peer_addr = sockaddr_in6 {
            sin6_family: AF_INET6 as _,
            sin6_port: 8080u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: in6_addr { s6_addr: peer_v6.octets() },
            sin6_scope_id: 0,
        };
        assert_eq!(
            (ntcp_managed_connect(fd, (&raw const peer_addr).cast(), std::mem::size_of::<sockaddr_in6>() as socklen_t), errno()),
            (-1, EINPROGRESS)
        );

        // Wait until outbound SYN has left the runtime -> socket is in SYN_SENT with 0 received packets.
        let syn_frame = wait_until("outbound SYN", || st.lock().unwrap().sent.pop_front());
        let syn_ip = ntcp_ip6::parse(&syn_frame[14..]).unwrap();
        let syn_seg = ntcp::wire::parse(syn_ip.ip, syn_ip.payload).unwrap();

        // Zero-length recvmsg on SYN_SENT with 0 received packets MUST emit 0 ancillary bytes (no IPV6_PKTINFO).
        let mut ctrl = [0xa5u8; 128];
        let mut iov = iovec { iov_base: ptr::null_mut(), iov_len: 0 };
        let mut msg: msghdr = std::mem::zeroed();
        (msg.msg_iov, msg.msg_iovlen, msg.msg_control, msg.msg_controllen) =
            (&raw mut iov, 1, ctrl.as_mut_ptr().cast(), ctrl.len());
        assert_eq!(ntcp_managed_recvmsg(fd, &raw mut msg, MSG_DONTWAIT), 0);
        assert_eq!((msg.msg_controllen, msg.msg_flags), (0, 0));

        // Corrupt-checksum packet must NOT populate IPV6_PKTINFO either.
        push_v6(
            0x28,
            ntcp::wire::Header {
                source_port: 8080,
                destination_port: syn_seg.header.source_port,
                sequence: 9000,
                acknowledgment: syn_seg.header.sequence.wrapping_add(1),
                flags: ntcp::wire::SYN | ntcp::wire::ACK,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            true,
        );
        wait_until("corrupt packet drained", || st.lock().unwrap().incoming.is_empty().then_some(()));
        msg.msg_controllen = ctrl.len();
        msg.msg_flags = 0;
        assert_eq!(ntcp_managed_recvmsg(fd, &raw mut msg, MSG_DONTWAIT), 0);
        assert_eq!((msg.msg_controllen, msg.msg_flags), (0, 0));

        // Deliver valid SYN-ACK -> zero-length recvmsg MUST now return exact IPV6_TCLASS + IPV6_PKTINFO.
        let tc = (0x12u8 << 2) | 0x01;
        push_v6(
            tc,
            ntcp::wire::Header {
                source_port: 8080,
                destination_port: syn_seg.header.source_port,
                sequence: 9000,
                acknowledgment: syn_seg.header.sequence.wrapping_add(1),
                flags: ntcp::wire::SYN | ntcp::wire::ACK,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            false,
        );
        let _ = wait_until("outbound 3rd-leg ACK", || st.lock().unwrap().sent.pop_front());

        ctrl.fill(0);
        msg.msg_controllen = ctrl.len();
        msg.msg_flags = 0;
        assert_eq!(ntcp_managed_recvmsg(fd, &raw mut msg, MSG_DONTWAIT), 0);
        assert_eq!(msg.msg_flags, 0);
        assert!(msg.msg_controllen > 0);

        let mut off = 0usize;
        let mut saw_tc = None;
        let mut saw_pktinfo = None;
        while msg.msg_controllen.saturating_sub(off) >= 16 {
            let clen = usize::from_ne_bytes(ctrl[off..off + 8].try_into().unwrap());
            let level = i32::from_ne_bytes(ctrl[off + 8..off + 12].try_into().unwrap());
            let kind = i32::from_ne_bytes(ctrl[off + 12..off + 16].try_into().unwrap());
            let data = &ctrl[off + 16..off + clen];
            if (level, kind) == (IPPROTO_IPV6, IPV6_TCLASS) {
                saw_tc = Some(i32::from_ne_bytes(data.try_into().unwrap()));
            } else if (level, kind) == (IPPROTO_IPV6, IPV6_PKTINFO) {
                assert_eq!(data.len(), 20);
                saw_pktinfo = Some((
                    Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).unwrap()),
                    u32::from_ne_bytes(data[16..20].try_into().unwrap()),
                ));
            }
            let step = clen.next_multiple_of(std::mem::align_of::<usize>());
            if step > msg.msg_controllen - off { break; }
            off += step;
        }
        assert_eq!(saw_tc, Some(i32::from(tc)));
        assert_eq!(saw_pktinfo, Some((local_v6, 1)));
        assert_eq!(close(fd), 0);
    }
}

#[test]
fn ipv6_listener_option_inheritance_matches_third_leg_ack_clone_timing() {
    // Verify Astra's 3-row Linux-compatible passive-open clone table for stateful handshakes (cookies off):
    //   Row 1: mutated before SYN               -> (99, 1, 1)
    //   Row 2: mutated between SYN-ACK & ACK    -> (99, 1, 1)
    //   Row 3: mutated after final ACK / accept -> (33, 0, 0)
    #[derive(Clone, Copy)]
    enum MutateAt {
        BeforeSyn,
        BetweenSynAckAndAck,
        AfterFinalAckBeforeAccept,
    }

    for (port, timing, expected_hops, expected_pktinfo, expected_tclass, expected_synack_hops) in [
        (8091u16, MutateAt::BeforeSyn, 99, 1, 1, 99u8),
        (8092u16, MutateAt::BetweenSynAckAndAck, 99, 1, 1, 33u8),
        (8093u16, MutateAt::AfterFinalAckBeforeAccept, 33, 0, 0, 33u8),
    ] {
        let ((mut a, sa), (mut b, sb)) = (owner(1), owner(2));
        let l = new(&mut b);
        set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 33);
        set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 0);
        set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 0);
        b.execute(l, Op::Bind(format!("[::]:{port}").parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();

        if matches!(timing, MutateAt::BeforeSyn) {
            set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 99);
            set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
            set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
        }

        let c = new(&mut a);
        assert_eq!(
            a.execute(c, Op::Connect(format!("[2001:db8::2]:{port}").parse().unwrap())).unwrap_err(),
            EINPROGRESS
        );
        a.service_egress().unwrap();
        let syn = sa.lock().unwrap().sent.pop_front().unwrap();
        b.input_ip_metadata(&syn[14..], Default::default(), None);
        b.service_egress().unwrap();
        let synack = sb.lock().unwrap().sent.pop_front().unwrap();
        assert_eq!(ntcp_ip6::parse(&synack[14..]).unwrap().hop_limit, expected_synack_hops);

        if matches!(timing, MutateAt::BetweenSynAckAndAck) {
            set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 99);
            set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
            set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
        }

        // Client receives SYN-ACK and sends final 3rd-leg ACK to complete the handshake.
        a.input_ip_metadata(&synack[14..], Default::default(), None);
        exchange(&mut a, &mut b, &sa, &sb);

        if matches!(timing, MutateAt::AfterFinalAckBeforeAccept) {
            set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 99);
            set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
            set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
        }

        let ch = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(
            (
                get(&mut b, ch, IPPROTO_IPV6, IPV6_UNICAST_HOPS),
                get(&mut b, ch, IPPROTO_IPV6, IPV6_RECVPKTINFO),
                get(&mut b, ch, IPPROTO_IPV6, IPV6_RECVTCLASS),
            ),
            (expected_hops, expected_pktinfo, expected_tclass),
            "port {port}: unexpected inherited IPv6 listener options"
        );

        // Verify live wire hop_limit on child's outbound segment matches inherited IPV6_UNICAST_HOPS.
        set(&mut b, ch, IPPROTO_TCP, TCP_NODELAY, 1);
        b.execute(ch, Op::Write(b"hop-check".to_vec())).unwrap();
        b.service_egress().unwrap();
        let data = sb.lock().unwrap().sent.pop_front().unwrap();
        assert_eq!(ntcp_ip6::parse(&data[14..]).unwrap().hop_limit, expected_hops as u8);
    }
}

#[test]
fn blocked_stateless_cookie_synack_does_not_block_listener_close_rebind_and_drops_stale_reply() {
    // Fix #20 (both IPv4 and IPv6):
    // Under tcp.syn_cookies=always, when backend returns WouldBlock on a stateless cookie SYN-ACK:
    //   1) close(listener) succeeds immediately (0),
    //   2) bind() + listen() on the exact same address succeed immediately without EADDRINUSE,
    //   3) when backend unblocks, the stale pre-close SYN-ACK is NOT transmitted on the wire,
    //   4) a fresh SYN against the replacement listener succeeds cleanly.
    for ipv6 in [false, true] {
        let srv_ip: IpAddr = if ipv6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap();
        let cli_ip: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap();
        let bind_addr: SocketAddr = if ipv6 { "[::]:8080" } else { "0.0.0.0:8080" }.parse().unwrap();
        let domain = if ipv6 { AF_INET6 } else { AF_INET };

        let mut cfg = SocketConfig::new("external", srv_ip, 128 << 20);
        cfg.io.prefix = Some(if ipv6 { 64 } else { 24 });
        cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
        cfg.tcp.connection.timestamps = true;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;
        let (io, st) = mock_io(1520, false);
        let mut srv = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap();
        srv.test_now = Some(1000);

        let l1 = sock(&mut srv, domain);
        srv.execute(l1, Op::Bind(bind_addr)).unwrap();
        srv.execute(l1, Op::Listen(4)).unwrap();

        let make_syn = |sport: u16, seq: u32| -> Vec<u8> {
            let mut tcp = [0u8; 64];
            let n = ntcp::wire::encode(
                ntcp::IpMetadata { source: cli_ip, destination: srv_ip },
                ntcp::wire::Header {
                    source_port: sport,
                    destination_port: 8080,
                    sequence: seq,
                    acknowledgment: 0,
                    flags: ntcp::wire::SYN,
                    ae: false,
                    window: 65535,
                    urgent_pointer: 0,
                },
                &[2, 4, 0x05, 0xa0],
                &[],
                &mut tcp,
            )
            .unwrap();
            match (cli_ip, srv_ip) {
                (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 6, 0, 64, &tcp[..n]),
                (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 6, 0, true, 64, &tcp[..n]),
                _ => unreachable!(),
            }
        };

        // Backend returns WouldBlock -> stateless SYN-ACK gets stalled in egress reservation.
        st.lock().unwrap().block = true;
        srv.input_ip_metadata(&make_syn(44_100, 10_000), Default::default(), None);
        srv.service_egress().unwrap();
        assert!(st.lock().unwrap().sent.is_empty(), "backend is blocked");
        assert!(
            srv.egress.as_ref().unwrap().has_stateless_tx(),
            "stateless cookie SYN-ACK must be held in blocked egress slot (ipv6={ipv6})"
        );

        // Close old listener while stateless SYN-ACK is blocked -> MUST succeed immediately!
        assert!(!srv.command_held(l1, &Op::Close));
        srv.execute(l1, Op::Close).unwrap();

        // Immediately bind & listen on the exact same address -> MUST succeed with 0 (no EADDRINUSE)!
        let l2 = sock(&mut srv, domain);
        srv.execute(l2, Op::Bind(bind_addr)).unwrap();
        srv.execute(l2, Op::Listen(4)).unwrap();

        // Unblock backend and advance clock -> stale pre-close SYN-ACK MUST NOT be emitted!
        st.lock().unwrap().block = false;
        for step in 1..=5u64 {
            srv.test_now = Some(1000 + step * 50_000);
            srv.service_egress().unwrap();
        }
        assert!(
            st.lock().unwrap().sent.is_empty(),
            "stale pre-close stateless cookie SYN-ACK must never be transmitted after unblock (ipv6={ipv6})"
        );

        // Fresh SYN on replacement listener l2 emits a fresh stateless SYN-ACK cleanly.
        srv.input_ip_metadata(&make_syn(44_101, 20_000), Default::default(), None);
        srv.service_egress().unwrap();
        let frame = st.lock().unwrap().sent.pop_front().expect("fresh SYN-ACK from l2");
        let tcp_payload = if ipv6 {
            ntcp_ip6::parse(&frame[14..]).unwrap().payload
        } else {
            let len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
            ntcp_ip::parse(&frame[14..14 + len], false).unwrap().payload
        };
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: srv_ip, destination: cli_ip },
            tcp_payload,
        )
        .unwrap();
        assert_eq!(seg.header.destination_port, 44_101);
        assert_eq!(seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
    }
}

#[test]
fn ipv6_tfo_child_option_inheritance_independent_of_accept_timing() {
    // Fix #21: TFO child is materialized and readable on SYN (matching Linux tcp_v6_syn_recv_sock),
    // so mutating the listener after TFO SYN must yield identical inherited options (33, 0, 0)
    // across all 3 accept/final-ACK timings!
    #[derive(Clone, Copy, Debug)]
    enum TfoTiming {
        AcceptBeforeMutateAndAck,
        MutateThenAcceptBeforeAck,
        MutateThenAckBeforeAccept,
    }

    for (port, timing) in [
        (8191u16, TfoTiming::AcceptBeforeMutateAndAck),
        (8192u16, TfoTiming::MutateThenAcceptBeforeAck),
        (8193u16, TfoTiming::MutateThenAckBeforeAccept),
    ] {
        let ((mut a, sa), (mut b, sb)) = (owner(1), owner(2));
        a.execute(0, Op::SetFastOpenClientEnabled(true)).unwrap();
        let l = new(&mut b);
        set(&mut b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 33);
        set(&mut b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 0);
        set(&mut b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 0);
        set(&mut b, l, IPPROTO_TCP, TCP_FASTOPEN, 8);
        let bind_addr: SocketAddr = format!("[::]:{port}").parse().unwrap();
        let remote: SocketAddr = format!("[2001:db8::2]:{port}").parse().unwrap();
        b.execute(l, Op::Bind(bind_addr)).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();

        // Warm TFO cookie on client `a`.
        let warm = new(&mut a);
        set(&mut a, warm, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1);
        assert_eq!(a.execute(warm, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
        exchange(&mut a, &mut b, &sa, &sb);
        let warm_srv = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        b.execute(warm_srv, Op::Close).unwrap();
        a.execute(warm, Op::Close).unwrap();
        exchange(&mut a, &mut b, &sa, &sb);
        assert!(a.endpoint.has_fast_open_cookie(a.now(), a.local, b.local).unwrap());

        // Start TFO connection carrying early data on SYN.
        let c = new(&mut a);
        set(&mut a, c, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1);
        assert_eq!(a.execute(c, Op::Connect(remote)).unwrap().value, 0);
        let early = b"tfo-early";
        a.execute(c, Op::Send(vec![(early.as_ptr() as usize, early.len())], 0)).unwrap();
        a.service_egress().unwrap();
        let syn = sa.lock().unwrap().sent.pop_front().expect("TFO SYN+data");
        b.input_ip_metadata(&syn[14..], Default::default(), None);
        b.service_egress().unwrap();
        let synack = sb.lock().unwrap().sent.pop_front().expect("TFO SYN-ACK");
        assert_eq!(ntcp_ip6::parse(&synack[14..]).unwrap().hop_limit, 33);

        let mutate_listener = |b: &mut Owner| {
            set(b, l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 44);
            set(b, l, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
            set(b, l, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
        };

        let ch = match timing {
            TfoTiming::AcceptBeforeMutateAndAck => {
                let ch = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                mutate_listener(&mut b);
                a.input_ip_metadata(&synack[14..], Default::default(), None);
                exchange(&mut a, &mut b, &sa, &sb);
                ch
            }
            TfoTiming::MutateThenAcceptBeforeAck => {
                mutate_listener(&mut b);
                let ch = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                a.input_ip_metadata(&synack[14..], Default::default(), None);
                exchange(&mut a, &mut b, &sa, &sb);
                ch
            }
            TfoTiming::MutateThenAckBeforeAccept => {
                mutate_listener(&mut b);
                a.input_ip_metadata(&synack[14..], Default::default(), None);
                exchange(&mut a, &mut b, &sa, &sb);
                b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64
            }
        };

        assert_eq!(
            (
                get(&mut b, ch, IPPROTO_IPV6, IPV6_UNICAST_HOPS),
                get(&mut b, ch, IPPROTO_IPV6, IPV6_RECVPKTINFO),
                get(&mut b, ch, IPPROTO_IPV6, IPV6_RECVTCLASS),
            ),
            (33, 0, 0),
            "TFO child options must not depend on accept() timing ({timing:?})"
        );
        assert_eq!(b.execute(ch, Op::Read(32)).unwrap().bytes, early);

        // Verify outbound wire hop_limit on the TFO child also remains 33.
        set(&mut b, ch, IPPROTO_TCP, TCP_NODELAY, 1);
        b.execute(ch, Op::Write(b"tfo-reply".to_vec())).unwrap();
        b.service_egress().unwrap();
        let reply = sb.lock().unwrap().sent.pop_front().expect("TFO child reply");
        assert_eq!(ntcp_ip6::parse(&reply[14..]).unwrap().hop_limit, 33);
    }
}

#[test]
fn ipv4_listener_option_inheritance_matches_third_leg_ack_clone_timing() {
    // Fix #22: IPv4 IP_TTL and IP_TOS passive child inheritance matches IPv6/Linux
    // 3rd-leg ACK clone timing on non-TFO handshakes:
    //   Row 1: mutated before SYN               -> (99, 0x40)
    //   Row 2: mutated between SYN-ACK & ACK    -> (99, 0x40)
    //   Row 3: mutated after final ACK / accept -> (33, 0x20)
    #[derive(Clone, Copy)]
    enum MutateAt {
        BeforeSyn,
        BetweenSynAckAndAck,
        AfterFinalAckBeforeAccept,
    }

    let owner4 = |last: u8| owner_at(Ipv4Addr::new(192, 0, 2, last).into(), false, 0, Vec::new(), false);
    for (port, timing, expected_ttl, expected_tos, expected_synack_ttl, expected_synack_dscp) in [
        (8291u16, MutateAt::BeforeSyn, 99, 0x40, 99u8, 0x10u8),
        (8292u16, MutateAt::BetweenSynAckAndAck, 99, 0x40, 33u8, 0x08u8),
        (8293u16, MutateAt::AfterFinalAckBeforeAccept, 33, 0x20, 33u8, 0x08u8),
    ] {
        let ((mut a4, sa4), (mut b4, sb4)) = (owner4(1), owner4(2));
        let l4 = sock(&mut b4, AF_INET);
        set(&mut b4, l4, IPPROTO_IP, IP_TTL, 33);
        set(&mut b4, l4, IPPROTO_IP, IP_TOS, 0x20); // DSCP 8
        b4.execute(l4, Op::Bind(format!("0.0.0.0:{port}").parse().unwrap())).unwrap();
        b4.execute(l4, Op::Listen(4)).unwrap();

        if matches!(timing, MutateAt::BeforeSyn) {
            set(&mut b4, l4, IPPROTO_IP, IP_TTL, 99);
            set(&mut b4, l4, IPPROTO_IP, IP_TOS, 0x40); // DSCP 16
        }

        let c4 = sock(&mut a4, AF_INET);
        assert_eq!(
            a4.execute(c4, Op::Connect(format!("192.0.2.2:{port}").parse().unwrap())).unwrap_err(),
            EINPROGRESS
        );
        a4.service_egress().unwrap();
        let syn4 = sa4.lock().unwrap().sent.pop_front().unwrap();
        let syn4_len = u16::from_be_bytes([syn4[16], syn4[17]]) as usize;
        b4.input_ip_metadata(&syn4[14..14 + syn4_len], Default::default(), None);
        b4.service_egress().unwrap();
        let synack4 = sb4.lock().unwrap().sent.pop_front().unwrap();
        let synack4_len = u16::from_be_bytes([synack4[16], synack4[17]]) as usize;
        let sa_ip = ntcp_ip::parse(&synack4[14..14 + synack4_len], false).unwrap();
        assert_eq!((sa_ip.hop_limit, sa_ip.traffic_class >> 2), (expected_synack_ttl, expected_synack_dscp));

        if matches!(timing, MutateAt::BetweenSynAckAndAck) {
            set(&mut b4, l4, IPPROTO_IP, IP_TTL, 99);
            set(&mut b4, l4, IPPROTO_IP, IP_TOS, 0x40);
        }

        a4.input_ip_metadata(&synack4[14..14 + synack4_len], Default::default(), None);
        exchange_proto(&mut a4, &mut b4, &sa4, &sb4, false);

        if matches!(timing, MutateAt::AfterFinalAckBeforeAccept) {
            set(&mut b4, l4, IPPROTO_IP, IP_TTL, 99);
            set(&mut b4, l4, IPPROTO_IP, IP_TOS, 0x40);
        }

        let ch4 = b4.execute(l4, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        assert_eq!(
            (get(&mut b4, ch4, IPPROTO_IP, IP_TTL), get(&mut b4, ch4, IPPROTO_IP, IP_TOS)),
            (expected_ttl, expected_tos),
            "port {port}: unexpected inherited IPv4 listener options"
        );

        // Verify live wire TTL and DSCP on child's outbound data segment.
        set(&mut b4, ch4, IPPROTO_TCP, TCP_NODELAY, 1);
        b4.execute(ch4, Op::Write(b"v4-ttl-tos".to_vec())).unwrap();
        b4.service_egress().unwrap();
        let d4 = sb4.lock().unwrap().sent.pop_front().unwrap();
        let d4_len = u16::from_be_bytes([d4[16], d4[17]]) as usize;
        let d4_ip = ntcp_ip::parse(&d4[14..14 + d4_len], false).unwrap();
        assert_eq!((d4_ip.hop_limit, d4_ip.traffic_class >> 2), (expected_ttl as u8, (expected_tos >> 2) as u8));
    }
}

#[test]
fn ipv4_syn_cookie_synack_respects_listener_ip_pmtudisc_dont() {
    // Round-8 P2 #26:
    // IPv4 stateless cookie SYN-ACK must honor the originating listener's `IP_PMTUDISC_DONT`
    // setting: clearing DF (`flags & 0x40 == 0`) and leasing a nonzero IPv4 Identification,
    // and restoring DF=1 when toggled back to `IP_PMTUDISC_DO`.
    let srv_ip = Ipv4Addr::new(192, 0, 2, 2);
    let cli_ip = Ipv4Addr::new(192, 0, 2, 1);
    let mut cfg = SocketConfig::new("external", IpAddr::V4(srv_ip), 128 << 20);
    cfg.io.prefix = Some(24);
    cfg.tcp.syn_cookies = ntcp::SynCookies::Always;
    cfg.tcp.connection.timestamps = true;
    cfg.tcp.connection.delayed_ack_us = 0;
    cfg.tcp.connection.adaptive_ack = false;
    let (io, st) = mock_io(1520, false);
    let mut srv = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap();
    srv.test_now = Some(1000);

    let l = sock(&mut srv, AF_INET);
    set(&mut srv, l, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DONT);
    srv.execute(l, Op::Bind("0.0.0.0:8080".parse().unwrap())).unwrap();
    srv.execute(l, Op::Listen(4)).unwrap();

    let send_syn = |srv: &mut Owner, sport: u16, seq: u32| -> (bool, u16) {
        let mut tcp = [0u8; 64];
        let n = ntcp::wire::encode(
            ntcp::IpMetadata { source: IpAddr::V4(cli_ip), destination: IpAddr::V4(srv_ip) },
            ntcp::wire::Header {
                source_port: sport,
                destination_port: 8080,
                sequence: seq,
                acknowledgment: 0,
                flags: ntcp::wire::SYN,
                ae: false,
                window: 65535,
                urgent_pointer: 0,
            },
            &[2, 4, 0x05, 0xb4],
            &[],
            &mut tcp,
        )
        .unwrap();
        let pkt = ipv4_packet(cli_ip, srv_ip, 6, 0, true, 64, &tcp[..n]);
        srv.input_ip_metadata(&pkt, Default::default(), None);
        assert!(
            srv.endpoint
                .connection_id(ntcp::Tuple {
                    local: SocketAddr::new(IpAddr::V4(srv_ip), 8080),
                    remote: SocketAddr::new(IpAddr::V4(cli_ip), sport),
                })
                .is_none(),
            "SYN cookie must stay stateless"
        );
        srv.service_egress().unwrap();
        let frame = st.lock().unwrap().sent.pop_front().expect("stateless IPv4 cookie SYN-ACK");
        let ip_len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
        let ip = &frame[14..14 + ip_len];
        let parsed = ntcp_ip::parse(ip, false).unwrap();
        let seg = ntcp::wire::parse(parsed.ip, parsed.payload).unwrap();
        assert_eq!(seg.header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
        let df = (ip[6] & 0x40) != 0;
        let id = u16::from_be_bytes([ip[4], ip[5]]);
        (df, id)
    };

    let (df_dont, id_dont) = send_syn(&mut srv, 46_001, 10_000);
    assert!(
        !df_dont && id_dont != 0,
        "P2 #26: IPv4 cookie SYN-ACK under IP_PMTUDISC_DONT must clear DF and lease nonzero ID (got df={df_dont}, id={id_dont})"
    );

    // Toggle listener to IP_PMTUDISC_DO -> next stateless cookie SYN-ACK must set DF=1.
    set(&mut srv, l, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO);
    let (df_do, _id_do) = send_syn(&mut srv, 46_002, 20_000);
    assert!(df_do, "IPv4 cookie SYN-ACK under IP_PMTUDISC_DO must set DF=1");
}

#[test]
fn listener_dscp_inheritance_retries_after_four_pinned_managed_paths_capacity() {
    // Round-8 P2 #25:
    // When all 4 managed paths in the Host path cache are pinned at the moment the 3rd-leg ACK
    // arrives (causing `Host::rebind_dscp()` to return `Error::Path(Capacity)`), `runtime.rs`
    // MUST NOT silently discard the listener's updated DSCP via `.is_ok()`!
    // Once a pinned path frees up, the child MUST inherit the updated DSCP on BOTH getsockopt
    // AND outbound wire segments (verified for both pre-accept and post-accept pressure relief,
    // and both IPv4 IP_TOS and IPv6 IPV6_TCLASS).
    for ipv6 in [false, true] {
        for accept_while_full in [false, true] {
            let srv_ip: IpAddr = if ipv6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap();
            let cli_ip: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap();
            let domain = if ipv6 { AF_INET6 } else { AF_INET };
            let (lvl, opt) = if ipv6 { (IPPROTO_IPV6, IPV6_TCLASS) } else { (IPPROTO_IP, IP_TOS) };
            let bind_addr: SocketAddr = if ipv6 { "[::]:8080" } else { "0.0.0.0:8080" }.parse().unwrap();

            let mut cfg = SocketConfig::new("external", srv_ip, 128 << 20);
            cfg.io.prefix = Some(if ipv6 { 64 } else { 24 });
            cfg.io.egress_capacity = 4;
            cfg.tcp.max_connections = 4;
            cfg.tcp.connection.timestamps = false;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
            let (io, st) = mock_io(1520, false);
            let mut tmp = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap();
            let mut port = tmp.ports.pop().unwrap();
            port.ingress = None;
            let mut srv = Owner::with_ports(vec![port], [42; 32], cfg.tcp.clone()).unwrap();
            srv.test_now = Some(0);

            // Attach a Host whose managed path cache has EXACTLY 4 path slots (4 pinned managed paths)!
            let (mut paths, limits) = ntcp_host::managed_limits(&cfg.tcp, 1, 1, 1, 1, 0).unwrap();
            paths.paths = 4;
            paths.clients = 8;
            let mut host = ntcp_host::Host::new(
                ntcp_host::path::ContextId::new(99),
                paths,
                limits,
                srv.endpoint.caller_timebase(),
                [99; 16],
            )
            .unwrap();
            let receive = ntcp_host::ReceiveCapabilities {
                max_ip_packet: 1500,
                ipv4: if ipv6 {
                    ntcp_host::Ipv4Receive::Disabled
                } else {
                    ntcp_host::Ipv4Receive::Enabled { interpretation: true, source_routes: false }
                },
                ipv6: if ipv6 { ntcp_host::Ipv6Receive::Extensions } else { ntcp_host::Ipv6Receive::Disabled },
                gro: true,
            };
            let ingress = host
                .register_link(
                    ntcp_host::path::InterfaceKey(1),
                    1500,
                    receive,
                    ntcp_host::Forwarding::Forwarder(backend::FORWARDER),
                )
                .unwrap();
            srv.ports[0].ingress = Some(ingress);
            host.register_source(
                ntcp_host::path::ScopedAddress::new(srv_ip, None).unwrap(),
                ingress.link(),
            )
            .unwrap();
            host.add_route(ntcp_host::path::Route {
                destination: ntcp_host::path::IpPrefix::new(
                    if ipv6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) },
                    0,
                )
                .unwrap(),
                source: None,
                dscp: None,
                link: ingress.link(),
                next_hop: ntcp_host::path::NextHop::Forwarder(backend::FORWARDER),
                metric: 0,
            })
            .unwrap();
            host.attach(&mut srv.endpoint).unwrap();
            srv.host = Some(host);
            srv.enable_egress(4, None).unwrap();

            // Pin 3 of the 4 managed path slots with 3 distinct active connections.
            let mut pinned_socks = Vec::new();
            for i in 0..3u8 {
                let peer: SocketAddr = if ipv6 {
                    format!("[2001:db8::{:x}]:9000", 10 + i).parse().unwrap()
                } else {
                    format!("192.0.2.{}:9000", 10 + i).parse().unwrap()
                };
                let s = sock(&mut srv, domain);
                assert_eq!(srv.execute(s, Op::Connect(peer)).unwrap_err(), EINPROGRESS);
                srv.service_egress().unwrap();
                st.lock().unwrap().sent.clear();
                pinned_socks.push(s);
            }

            // Open listener with initial DSCP 8 (0x20).
            let l = sock(&mut srv, domain);
            set(&mut srv, l, lvl, opt, 0x20);
            srv.execute(l, Op::Bind(bind_addr)).unwrap();
            srv.execute(l, Op::Listen(4)).unwrap();

            // Deliver passive SYN from cli_ip -> pins the 4th and FINAL managed path slot (DSCP 8)!
            let sport = 47_100u16;
            let make_pkt = |seq: u32, ack: u32, flags: u8| -> Vec<u8> {
                let mut tcp = [0u8; 64];
                let opts = if flags & ntcp::wire::SYN != 0 { &[2, 4, 0x05, 0xa0][..] } else { &[] };
                let n = ntcp::wire::encode(
                    ntcp::IpMetadata { source: cli_ip, destination: srv_ip },
                    ntcp::wire::Header {
                        source_port: sport,
                        destination_port: 8080,
                        sequence: seq,
                        acknowledgment: ack,
                        flags,
                        ae: false,
                        window: 65535,
                        urgent_pointer: 0,
                    },
                    opts,
                    &[],
                    &mut tcp,
                )
                .unwrap();
                match (cli_ip, srv_ip) {
                    (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 6, 0, 64, &tcp[..n]),
                    (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 6, 0, true, 64, &tcp[..n]),
                    _ => unreachable!(),
                }
            };
            srv.input_ip_metadata(&make_pkt(100_000, 0, ntcp::wire::SYN), Default::default(), None);
            srv.service_egress().unwrap();
            let sa_frame = st.lock().unwrap().sent.pop_front().expect("stateful SYN-ACK");
            let sa_seg = if ipv6 {
                let p = ntcp_ip6::parse(&sa_frame[14..]).unwrap();
                assert_eq!(p.traffic_class >> 2, 8);
                ntcp::wire::parse(p.ip, p.payload).unwrap()
            } else {
                let len = u16::from_be_bytes([sa_frame[16], sa_frame[17]]) as usize;
                let p = ntcp_ip::parse(&sa_frame[14..14 + len], false).unwrap();
                assert_eq!(p.traffic_class >> 2, 8);
                ntcp::wire::parse(p.ip, p.payload).unwrap()
            };

            // Mutate listener DSCP to 16 (0x40) BEFORE 3rd-leg ACK while all 4 paths are pinned!
            set(&mut srv, l, lvl, opt, 0x40);
            srv.input_ip_metadata(
                &make_pkt(100_001, sa_seg.header.sequence.wrapping_add(1), ntcp::wire::ACK),
                Default::default(),
                None,
            );
            srv.events();

            let release_one = |srv: &mut Owner, sock_id: u64| {
                // Close with SO_LINGER(on=1, linger=0) to abort immediately and free its pinned path slot.
                srv.execute(sock_id, Op::SetLinger(1, 0)).unwrap();
                srv.execute(sock_id, Op::Close).unwrap();
                srv.service_egress().unwrap();
                // Retain only frames addressed to `ch`'s peer port (`sport`); discard any abort frames for `sock_id`.
                st.lock().unwrap().sent.retain(|f| {
                    let tcp = if ipv6 {
                        ntcp_ip6::parse(&f[14..]).ok().map(|p| p.payload)
                    } else {
                        let len = u16::from_be_bytes([f[16], f[17]]) as usize;
                        ntcp_ip::parse(&f[14..14 + len], false).ok().map(|p| p.payload)
                    };
                    tcp.is_some_and(|t| t.len() >= 4 && u16::from_be_bytes([t[2], t[3]]) == sport)
                });
                srv.events();
                srv.release_detached();
                srv.host.as_mut().unwrap().collect(&srv.endpoint).unwrap();
            };

            let ch = if accept_while_full {
                let ch = srv.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                set(&mut srv, ch, IPPROTO_TCP, TCP_NODELAY, 1);
                srv.execute(ch, Op::Write(b"after-relief".to_vec())).unwrap();
                // While all 4 paths are STILL pinned, must NOT emit data with stale DSCP 8!
                srv.service_egress().unwrap();
                assert!(
                    st.lock().unwrap().sent.is_empty(),
                    "must not transmit with stale DSCP 8 while pending inherited DSCP rebind is blocked on Capacity"
                );
                // Free one pinned managed path -> retry converges child to DSCP 16 and transmits!
                release_one(&mut srv, pinned_socks.pop().unwrap());
                srv.service_egress().unwrap();
                ch
            } else {
                // Free one pinned managed path BEFORE accept -> accept converges child to DSCP 16!
                release_one(&mut srv, pinned_socks.pop().unwrap());
                let ch = srv.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                set(&mut srv, ch, IPPROTO_TCP, TCP_NODELAY, 1);
                srv.execute(ch, Op::Write(b"after-relief".to_vec())).unwrap();
                srv.service_egress().unwrap();
                ch
            };

            assert_eq!(
                get(&mut srv, ch, lvl, opt),
                0x40,
                "P2 #25: child must inherit listener DSCP 0x40 after 4-path Capacity clears (ipv6={ipv6} accept_while_full={accept_while_full})"
            );
            let data_frame = st.lock().unwrap().sent.pop_front().expect("child data with inherited DSCP");
            let wire_dscp = if ipv6 {
                ntcp_ip6::parse(&data_frame[14..]).unwrap().traffic_class >> 2
            } else {
                let len = u16::from_be_bytes([data_frame[16], data_frame[17]]) as usize;
                ntcp_ip::parse(&data_frame[14..14 + len], false).unwrap().traffic_class >> 2
            };
            assert_eq!(
                wire_dscp, 16,
                "P2 #25: child outbound wire DSCP must be 16 (ipv6={ipv6} accept_while_full={accept_while_full})"
            );
        }
    }
}

#[test]
fn listener_hop_limit_update_applies_to_synack_retransmission() {
    // Residual Round-7 #22 in `ntcp-socket` (both IPv6 IPV6_UNICAST_HOPS and IPv4 IP_TTL):
    // When a listener updates hop limit while a non-TFO child is in SynReceived, the
    // retransmitted SYN-ACK carries the listener's updated hop limit on the wire!
    for ipv6 in [true, false] {
        let ((mut a, sa), (mut b, sb)) = if ipv6 {
            (owner(1), owner(2))
        } else {
            let owner4 = |last: u8| owner_at(Ipv4Addr::new(192, 0, 2, last).into(), false, 0, Vec::new(), false);
            (owner4(1), owner4(2))
        };
        let (domain, lvl, opt, bind_addr, remote): (i32, i32, i32, SocketAddr, SocketAddr) = if ipv6 {
            (
                AF_INET6,
                IPPROTO_IPV6,
                IPV6_UNICAST_HOPS,
                "[::]:8299".parse().unwrap(),
                "[2001:db8::2]:8299".parse().unwrap(),
            )
        } else {
            (
                AF_INET,
                IPPROTO_IP,
                IP_TTL,
                "0.0.0.0:8299".parse().unwrap(),
                "192.0.2.2:8299".parse().unwrap(),
            )
        };
        let (l, c) = (sock(&mut b, domain), sock(&mut a, domain));
        set(&mut b, l, lvl, opt, 33);
        b.execute(l, Op::Bind(bind_addr)).unwrap();
        b.execute(l, Op::Listen(4)).unwrap();

        assert_eq!(a.execute(c, Op::Connect(remote)).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        let syn = sa.lock().unwrap().sent.pop_front().unwrap();
        let syn_ip = if ipv6 {
            &syn[14..]
        } else {
            let len = u16::from_be_bytes([syn[16], syn[17]]) as usize;
            &syn[14..14 + len]
        };
        b.input_ip_metadata(syn_ip, Default::default(), None);
        b.service_egress().unwrap();
        let sa1 = sb.lock().unwrap().sent.pop_front().expect("initial SYN-ACK");
        let hl1 = if ipv6 {
            ntcp_ip6::parse(&sa1[14..]).unwrap().hop_limit
        } else {
            let len = u16::from_be_bytes([sa1[16], sa1[17]]) as usize;
            ntcp_ip::parse(&sa1[14..14 + len], false).unwrap().hop_limit
        };
        assert_eq!(hl1, 33);

        // Drop 1st SYN-ACK, mutate listener hop limit to 99, advance to SYN-ACK RTO!
        set(&mut b, l, lvl, opt, 99);
        let due = b.endpoint.next_deadline().expect("SYN-ACK retry deadline");
        b.test_now = Some(due);
        b.endpoint.on_timeout(due, BUDGET).unwrap();
        b.service_egress().unwrap();
        let sa2 = sb.lock().unwrap().sent.pop_front().expect("retransmitted SYN-ACK");
        let hl2 = if ipv6 {
            ntcp_ip6::parse(&sa2[14..]).unwrap().hop_limit
        } else {
            let len = u16::from_be_bytes([sa2[16], sa2[17]]) as usize;
            ntcp_ip::parse(&sa2[14..14 + len], false).unwrap().hop_limit
        };
        assert_eq!(
            hl2, 99,
            "Round-7 #22: SYN-ACK retransmission must use updated listener hop limit (ipv6={ipv6})"
        );
    }
}

struct FourPathPressureEnv {
    srv: Owner,
    st: Wire,
    ipv6: bool,
    srv_ip: IpAddr,
    cli_ip: IpAddr,
    sport: u16,
    listener: u64,
    pinned_socks: Vec<u64>,
}

impl FourPathPressureEnv {
    /// Build an `Owner` whose managed path cache has EXACTLY 4 slots, pin 3 slots with active
    /// sockets, open a listener of `listener_domain` with initial wire DSCP 8 (0x20), deliver
    /// a passive SYN (pinning the 4th and final path slot), mutate the listener's wire DSCP to
    /// 16 (0x40), and complete the 3rd-leg ACK so the passive child has a pending inherited
    /// DSCP rebind blocked by 4-path capacity!
    fn new(ipv6: bool, listener_domain: i32) -> Self {
        let srv_ip: IpAddr = if ipv6 { "2001:db8::2" } else { "192.0.2.2" }.parse().unwrap();
        let cli_ip: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }.parse().unwrap();
        let (lvl, opt) = if ipv6 { (IPPROTO_IPV6, IPV6_TCLASS) } else { (IPPROTO_IP, IP_TOS) };
        let bind_addr: SocketAddr = if listener_domain == AF_INET6 {
            "[::]:8080".parse().unwrap()
        } else {
            "0.0.0.0:8080".parse().unwrap()
        };

        let mut cfg = SocketConfig::new("external", srv_ip, 128 << 20);
        cfg.io.prefix = Some(if ipv6 { 64 } else { 24 });
        cfg.io.egress_capacity = 4;
        cfg.tcp.max_connections = 4;
        cfg.tcp.connection.timestamps = false;
        cfg.tcp.connection.delayed_ack_us = 0;
        cfg.tcp.connection.adaptive_ack = false;
        let (io, st) = mock_io(1520, false);
        let mut tmp = Owner::external_backend(&cfg, eth_io(io, [2; 6], Some([4; 6]))).unwrap();
        let mut port = tmp.ports.pop().unwrap();
        port.ingress = None;
        let mut srv = Owner::with_ports(vec![port], [44; 32], cfg.tcp.clone()).unwrap();
        srv.test_now = Some(0);

        let (mut paths, limits) = ntcp_host::managed_limits(&cfg.tcp, 1, 1, 1, 1, 0).unwrap();
        paths.paths = 4;
        paths.clients = 8;
        let mut host = ntcp_host::Host::new(
            ntcp_host::path::ContextId::new(101),
            paths,
            limits,
            srv.endpoint.caller_timebase(),
            [101; 16],
        )
        .unwrap();
        let receive = ntcp_host::ReceiveCapabilities {
            max_ip_packet: 1500,
            ipv4: if ipv6 {
                ntcp_host::Ipv4Receive::Disabled
            } else {
                ntcp_host::Ipv4Receive::Enabled { interpretation: true, source_routes: false }
            },
            ipv6: if ipv6 { ntcp_host::Ipv6Receive::Extensions } else { ntcp_host::Ipv6Receive::Disabled },
            gro: true,
        };
        let ingress = host
            .register_link(
                ntcp_host::path::InterfaceKey(1),
                1500,
                receive,
                ntcp_host::Forwarding::Forwarder(backend::FORWARDER),
            )
            .unwrap();
        srv.ports[0].ingress = Some(ingress);
        host.register_source(
            ntcp_host::path::ScopedAddress::new(srv_ip, None).unwrap(),
            ingress.link(),
        )
        .unwrap();
        host.add_route(ntcp_host::path::Route {
            destination: ntcp_host::path::IpPrefix::new(
                if ipv6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) },
                0,
            )
            .unwrap(),
            source: None,
            dscp: None,
            link: ingress.link(),
            next_hop: ntcp_host::path::NextHop::Forwarder(backend::FORWARDER),
            metric: 0,
        })
        .unwrap();
        host.attach(&mut srv.endpoint).unwrap();
        srv.host = Some(host);
        srv.enable_egress(4, None).unwrap();

        // Pin 3 of the 4 managed path slots with 3 distinct active connections.
        let mut pinned_socks = Vec::new();
        for i in 0..3u8 {
            let peer: SocketAddr = if ipv6 {
                format!("[2001:db8::{:x}]:9000", 10 + i).parse().unwrap()
            } else {
                format!("192.0.2.{}:9000", 10 + i).parse().unwrap()
            };
            let s = sock(&mut srv, if ipv6 { AF_INET6 } else { AF_INET });
            assert_eq!(srv.execute(s, Op::Connect(peer)).unwrap_err(), EINPROGRESS);
            srv.service_egress().unwrap();
            st.lock().unwrap().sent.clear();
            pinned_socks.push(s);
        }

        // Open listener with initial wire DSCP 8 (0x20).
        let listener = sock(&mut srv, listener_domain);
        set(&mut srv, listener, lvl, opt, 0x20);
        srv.execute(listener, Op::Bind(bind_addr)).unwrap();
        srv.execute(listener, Op::Listen(4)).unwrap();

        let sport = 48_100u16;
        let make_pkt = |seq: u32, ack: u32, flags: u8| -> Vec<u8> {
            let mut tcp = [0u8; 64];
            let opts = if flags & ntcp::wire::SYN != 0 { &[2, 4, 0x05, 0xa0][..] } else { &[] };
            let n = ntcp::wire::encode(
                ntcp::IpMetadata { source: cli_ip, destination: srv_ip },
                ntcp::wire::Header {
                    source_port: sport,
                    destination_port: 8080,
                    sequence: seq,
                    acknowledgment: ack,
                    flags,
                    ae: false,
                    window: 65535,
                    urgent_pointer: 0,
                },
                opts,
                &[],
                &mut tcp,
            )
            .unwrap();
            match (cli_ip, srv_ip) {
                (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_packet(s, d, 6, 0, 64, &tcp[..n]),
                (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_packet(s, d, 6, 0, true, 64, &tcp[..n]),
                _ => unreachable!(),
            }
        };

        // Passive SYN pins the 4th and FINAL managed path slot (DSCP 8).
        srv.input_ip_metadata(&make_pkt(100_000, 0, ntcp::wire::SYN), Default::default(), None);
        srv.service_egress().unwrap();
        let sa_frame = st.lock().unwrap().sent.pop_front().expect("stateful SYN-ACK");
        let sa_seg = if ipv6 {
            let p = ntcp_ip6::parse(&sa_frame[14..]).unwrap();
            assert_eq!(p.traffic_class >> 2, 8);
            ntcp::wire::parse(p.ip, p.payload).unwrap()
        } else {
            let len = u16::from_be_bytes([sa_frame[16], sa_frame[17]]) as usize;
            let p = ntcp_ip::parse(&sa_frame[14..14 + len], false).unwrap();
            assert_eq!(p.traffic_class >> 2, 8);
            ntcp::wire::parse(p.ip, p.payload).unwrap()
        };

        // Mutate listener wire DSCP to 16 (0x40) BEFORE 3rd-leg ACK while all 4 paths are pinned!
        set(&mut srv, listener, lvl, opt, 0x40);
        srv.input_ip_metadata(
            &make_pkt(100_001, sa_seg.header.sequence.wrapping_add(1), ntcp::wire::ACK),
            Default::default(),
            None,
        );
        srv.events();

        Self { srv, st, ipv6, srv_ip, cli_ip, sport, listener, pinned_socks }
    }

    fn release_one_pinned(&mut self) {
        let s = self.pinned_socks.pop().expect("pinned socket");
        self.srv.execute(s, Op::SetLinger(1, 0)).unwrap();
        self.srv.execute(s, Op::Close).unwrap();
        self.srv.service_egress().unwrap();
        let sport = self.sport;
        let ipv6 = self.ipv6;
        self.st.lock().unwrap().sent.retain(|f| {
            let tcp = if ipv6 {
                ntcp_ip6::parse(&f[14..]).ok().map(|p| p.payload)
            } else {
                let len = u16::from_be_bytes([f[16], f[17]]) as usize;
                ntcp_ip::parse(&f[14..14 + len], false).ok().map(|p| p.payload)
            };
            tcp.is_some_and(|t| t.len() >= 4 && u16::from_be_bytes([t[2], t[3]]) == sport)
        });
        self.srv.events();
        self.srv.release_detached();
        self.srv.host.as_mut().unwrap().collect(&self.srv.endpoint).unwrap();
    }

    fn parse_peer_frame(&self, frame: &[u8]) -> Option<(u8, ntcp::wire::Header)> {
        let (tc, tcp) = if self.ipv6 {
            let p = ntcp_ip6::parse(&frame[14..]).ok()?;
            (p.traffic_class, p.payload)
        } else {
            let len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
            let p = ntcp_ip::parse(&frame[14..14 + len], false).ok()?;
            (p.traffic_class, p.payload)
        };
        let seg = ntcp::wire::parse(
            ntcp::IpMetadata { source: self.srv_ip, destination: self.cli_ip },
            tcp,
        )
        .ok()?;
        (seg.header.destination_port == self.sport).then_some((tc >> 2, seg.header))
    }
}

#[test]
fn four_path_pressure_close_and_so_linger_zero_never_stalls_on_pending_dscp_rebind() {
    // Universal stateful property under tight 4-path capacity pressure:
    // Explore `{AF_INET, dual-stack AF_INET6-on-v4, AF_INET6} x {SO_LINGER(1,0), normal Close}
    // x {write_before_close: false, true} x {release_other_path_midway: false, true}`
    // PLUS closing the listener while an unaccepted child has a pending DSCP rebind!
    //
    // Universal invariants:
    //   1) `so_linger_zero_close_completes_even_under_dscp_rebind_pressure`:
    //      Closing an accepted child with `SO_LINGER(1, 0)` MUST complete within bounded
    //      runtime steps (NEVER deadlock waiting on `pending_dscp_rebinds`!), MUST emit
    //      the abort RST to the peer on the wire, and MUST reclaim its pinned managed path!
    //   2) Normal `Close` under 4-path DSCP rebind pressure MUST NOT permanently deadlock
    //      the runtime `Op::Close` request (and MUST transmit FIN cleanly once/if possible).
    let mut violations = Vec::new();

    for &(label, ipv6, domain) in &[
        ("v4", false, AF_INET),
        ("dual_mapped_v4", false, AF_INET6),
        ("v6", true, AF_INET6),
    ] {
        for so_linger_zero in [true, false] {
            for write_before_close in [false, true] {
                for release_other_midway in [false, true] {
                    let mut env = FourPathPressureEnv::new(ipv6, domain);
                    let ch = env.srv.execute(env.listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
                    let child_cid = cid(&env.srv, ch);
                    if write_before_close {
                        set(&mut env.srv, ch, IPPROTO_TCP, TCP_NODELAY, 1);
                        env.srv.execute(ch, Op::Write(b"queued-before-close".to_vec())).unwrap();
                    }
                    if so_linger_zero {
                        env.srv.execute(ch, Op::SetLinger(1, 0)).unwrap();
                    }

                    // Submit `Op::Close` through the real `Owner` request queue (`admit_request` + `step_once`).
                    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                    env.srv.admit_request(Request {
                        id: ch,
                        op: Op::Close,
                        reply: reply_tx,
                        deadline: None,
                        send: None,
                        closing: None,
                        waiter: None,
                    });

                    let mut close_result = None;
                    let mut saw_rst = false;
                    let mut saw_fin = false;
                    for step in 0..24u64 {
                        env.srv.test_now = Some((step + 1) * 1_000);
                        if release_other_midway && step == 6 {
                            env.release_one_pinned();
                        }
                        env.srv.step_once().unwrap();
                        while let Some(f) = env.st.lock().unwrap().sent.pop_front() {
                            if let Some((_dscp, hdr)) = env.parse_peer_frame(&f) {
                                if hdr.flags & ntcp::wire::RST != 0 {
                                    saw_rst = true;
                                }
                                if hdr.flags & ntcp::wire::FIN != 0 {
                                    saw_fin = true;
                                }
                            }
                        }
                        if close_result.is_none()
                            && let Ok(res) = reply_rx.try_recv()
                        {
                            close_result = Some(res);
                            break;
                        }
                    }

                    let exists_after = env.srv.endpoint.connection_exists(child_cid);
                    let pending_rebind_after = env.srv.pending_dscp_rebinds.contains_key(&child_cid);
                    let mode_tag = if so_linger_zero { "SO_LINGER(1,0)" } else { "normal_Close" };

                    if so_linger_zero {
                        if close_result.is_none() {
                            violations.push(format!(
                                "[SO_LINGER(1,0) close deadlocked] {label} write={write_before_close} rel_other={release_other_midway}: \
                                 Op::Close did not complete in 24 steps (saw_rst={saw_rst} exists={exists_after} pending_dscp={pending_rebind_after})"
                            ));
                        } else if !saw_rst {
                            violations.push(format!(
                                "[SO_LINGER(1,0) abort RST dropped] {label} write={write_before_close} rel_other={release_other_midway}: \
                                 Op::Close returned {close_result:?} WITHOUT emitting RST on wire! (exists={exists_after} pending_dscp={pending_rebind_after})"
                            ));
                        } else if exists_after || pending_rebind_after {
                            violations.push(format!(
                                "[SO_LINGER(1,0) leaked slot/pending_dscp] {label} write={write_before_close} rel_other={release_other_midway}: \
                                 exists={exists_after} pending_dscp={pending_rebind_after}"
                            ));
                        }
                    } else if close_result.is_none() {
                        violations.push(format!(
                            "[{mode_tag} deadlocked] {label} write={write_before_close} rel_other={release_other_midway}: \
                             Op::Close did not complete in 24 steps (saw_fin={saw_fin} exists={exists_after} pending_dscp={pending_rebind_after})"
                        ));
                    }
                }
            }
        }

        // Also test closing the listener while an unaccepted child has a pending DSCP rebind!
        {
            let mut env = FourPathPressureEnv::new(ipv6, domain);
            let (reply_tx, reply_rx) = mpsc::sync_channel(1);
            env.srv.admit_request(Request {
                id: env.listener,
                op: Op::Close,
                reply: reply_tx,
                deadline: None,
                send: None,
                closing: None,
                waiter: None,
            });
            let mut listener_closed = false;
            let mut saw_rst = false;
            for step in 0..16u64 {
                env.srv.test_now = Some((step + 1) * 1_000);
                env.srv.step_once().unwrap();
                while let Some(f) = env.st.lock().unwrap().sent.pop_front() {
                    if let Some((_dscp, hdr)) = env.parse_peer_frame(&f)
                        && hdr.flags & ntcp::wire::RST != 0
                    {
                        saw_rst = true;
                    }
                }
                if !listener_closed && reply_rx.try_recv().is_ok() {
                    listener_closed = true;
                }
            }
            if !listener_closed || !saw_rst || !env.srv.pending_dscp_rebinds.is_empty() {
                violations.push(format!(
                    "[listener close with pending-dscp unaccepted child] {label}: \
                     closed={listener_closed} saw_rst={saw_rst} pending_dscp_len={}",
                    env.srv.pending_dscp_rebinds.len()
                ));
            }
        }
    }

    if !violations.is_empty() {
        let count = violations.len();
        let mut by_tag: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
        for v in &violations {
            let tag = v.split(']').next().unwrap_or(v.as_str());
            by_tag.entry(tag).or_default().push(v.as_str());
        }
        let mut summary = String::new();
        for (tag, list) in &by_tag {
            summary.push_str(&format!("\n--- {tag}] ({} cases) ---\n", list.len()));
            for ex in list.iter().take(4) {
                summary.push_str("  ");
                summary.push_str(ex);
                summary.push('\n');
            }
        }
        panic!(
            "Universal invariant `so_linger_zero_close_completes_even_under_dscp_rebind_pressure` FAILED across {count} cases:{summary}"
        );
    }
}

#[test]
fn four_path_pressure_dual_stack_setsockopt_never_cancels_pending_dscp_inheritance() {
    // Universal stateful property under tight 4-path capacity pressure:
    // Explore `{Accept, SetSockOpt(IPV6_TCLASS on mapped-v4 | IP_TOS failing under Capacity),
    //          GetSockOpt, Write, ReleasePinnedPath}`!
    //
    // Universal invariants:
    //   1) `unrelated_family_setsockopt_never_cancels_pending_dscp_inheritance`:
    //      Setting `IPV6_TCLASS` on a dual-stack `AF_INET6` socket carrying an IPv4-mapped
    //      connection MUST update `IPV6_TCLASS` without cancelling a pending inherited IPv4
    //      `IP_TOS` rebind! Once a pinned managed path frees up, BOTH `getsockopt(IP_TOS)`
    //      AND outbound IPv4 wire segments MUST carry the inherited DSCP 16 (0x40), while
    //      `getsockopt(IPV6_TCLASS)` retains the value set by the application!
    //   2) `failed_same_family_setsockopt_never_cancels_pending_dscp_inheritance`:
    //      A failed same-family `setsockopt(IP_TOS / IPV6_TCLASS)` under 4-path capacity
    //      MUST NOT cancel the pending inherited DSCP rebind!
    let mut violations = Vec::new();

    // Part A: Dual-stack AF_INET6 socket carrying IPv4-mapped connection — call IPV6_TCLASS
    // with various valid values (0, 0x60, 0x20, -1) while IP_TOS=0x40 rebind is pending!
    for &(tclass_val, expected_tclass) in &[(0i32, 0i32), (0x60, 0x60), (0x20, 0x20), (-1, 0)] {
        for write_before_relief in [false, true] {
            let mut env = FourPathPressureEnv::new(false, AF_INET6);
            let ch = env.srv.execute(env.listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
            set(&mut env.srv, ch, IPPROTO_TCP, TCP_NODELAY, 1);

            // Unrelated-family setsockopt on mapped-v4 socket while all 4 paths are pinned!
            env.srv
                .execute(ch, Op::Set(IPPROTO_IPV6, IPV6_TCLASS, tclass_val))
                .expect("IPV6_TCLASS on dual-stack AF_INET6 socket must succeed");
            assert_eq!(get(&mut env.srv, ch, IPPROTO_IPV6, IPV6_TCLASS), expected_tclass);

            if write_before_relief {
                env.srv.execute(ch, Op::Write(b"mapped-v4-dscp".to_vec())).unwrap();
                env.srv.service_egress().unwrap();
                // While all 4 paths are still pinned, must NOT leak stale DSCP 8 on wire!
                while let Some(f) = env.st.lock().unwrap().sent.pop_front() {
                    if let Some((wire_dscp, _)) = env.parse_peer_frame(&f)
                        && wire_dscp != 16
                    {
                        violations.push(format!(
                            "[mapped-v4 stale DSCP leaked before relief] tclass={tclass_val} write_before={write_before_relief}: wire_dscp={wire_dscp} expected=16"
                        ));
                    }
                }
            }

            // Free one pinned managed path -> pending IP_TOS=0x40 inheritance MUST converge!
            env.release_one_pinned();
            if !write_before_relief {
                env.srv.execute(ch, Op::Write(b"mapped-v4-dscp".to_vec())).unwrap();
            }
            env.srv.service_egress().unwrap();

            let got_tos = get(&mut env.srv, ch, IPPROTO_IP, IP_TOS);
            let got_tclass = get(&mut env.srv, ch, IPPROTO_IPV6, IPV6_TCLASS);
            let mut wire_dscp = None;
            while let Some(f) = env.st.lock().unwrap().sent.pop_front() {
                if let Some((d, _)) = env.parse_peer_frame(&f) {
                    wire_dscp = Some(d);
                }
            }

            if got_tos != 0x40 || wire_dscp != Some(16) || got_tclass != expected_tclass {
                violations.push(format!(
                    "[unrelated IPV6_TCLASS cancelled pending IP_TOS inheritance] tclass={tclass_val} write_before={write_before_relief}: \
                     got_tos=0x{got_tos:02x} (exp 0x40) wire_dscp={wire_dscp:?} (exp Some(16)) got_tclass={got_tclass} (exp {expected_tclass})"
                ));
            }
        }
    }

    // Part B: Failed same-family setsockopt(IP_TOS / IPV6_TCLASS) under 4-path capacity
    // MUST NOT cancel the pending inherited DSCP 0x40!
    for &(label, ipv6, domain) in &[
        ("v4", false, AF_INET),
        ("dual_mapped_v4", false, AF_INET6),
        ("v6", true, AF_INET6),
    ] {
        let (lvl, opt) = if ipv6 { (IPPROTO_IPV6, IPV6_TCLASS) } else { (IPPROTO_IP, IP_TOS) };
        let mut env = FourPathPressureEnv::new(ipv6, domain);
        let ch = env.srv.execute(env.listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        set(&mut env.srv, ch, IPPROTO_TCP, TCP_NODELAY, 1);

        // Attempt same-family setsockopt to a DIFFERENT DSCP 24 (0x60) while all 4 paths are pinned -> must fail!
        let err = env.srv.execute(ch, Op::Set(lvl, opt, 0x60)).unwrap_err();
        assert_ne!(err, 0);

        // Free one pinned managed path -> pending inherited DSCP 0x40 MUST STILL converge!
        env.release_one_pinned();
        env.srv.execute(ch, Op::Write(b"after-failed-set".to_vec())).unwrap();
        env.srv.service_egress().unwrap();

        let got = get(&mut env.srv, ch, lvl, opt);
        let mut wire_dscp = None;
        while let Some(f) = env.st.lock().unwrap().sent.pop_front() {
            if let Some((d, _)) = env.parse_peer_frame(&f) {
                wire_dscp = Some(d);
            }
        }
        if got != 0x40 || wire_dscp != Some(16) {
            violations.push(format!(
                "[failed same-family setsockopt broke pending inheritance] {label}: \
                 got=0x{got:02x} (exp 0x40) wire_dscp={wire_dscp:?} (exp Some(16))"
            ));
        }
    }

    // Part C: Control check — unrelated IPV6_TCLASS on the dual-stack LISTENER while child
    // is still pending in accept queue must not corrupt child's pending IP_TOS=0x40 inheritance.
    {
        let mut env = FourPathPressureEnv::new(false, AF_INET6);
        env.srv
            .execute(env.listener, Op::Set(IPPROTO_IPV6, IPV6_TCLASS, 0x60))
            .expect("listener IPV6_TCLASS update");
        let ch = env.srv.execute(env.listener, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        set(&mut env.srv, ch, IPPROTO_TCP, TCP_NODELAY, 1);
        env.release_one_pinned();
        env.srv.execute(ch, Op::Write(b"listener-tclass-control".to_vec())).unwrap();
        env.srv.service_egress().unwrap();
        let got_tos = get(&mut env.srv, ch, IPPROTO_IP, IP_TOS);
        let mut wire_dscp = None;
        while let Some(f) = env.st.lock().unwrap().sent.pop_front() {
            if let Some((d, _)) = env.parse_peer_frame(&f) {
                wire_dscp = Some(d);
            }
        }
        if got_tos != 0x40 || wire_dscp != Some(16) {
            violations.push(format!(
                "[listener unrelated IPV6_TCLASS broke pending IP_TOS inheritance]: \
                 got_tos=0x{got_tos:02x} (exp 0x40) wire_dscp={wire_dscp:?} (exp Some(16))"
            ));
        }
    }

    if !violations.is_empty() {
        let count = violations.len();
        let mut by_tag: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
        for v in &violations {
            let tag = v.split(']').next().unwrap_or(v.as_str());
            by_tag.entry(tag).or_default().push(v.as_str());
        }
        let mut summary = String::new();
        for (tag, list) in &by_tag {
            summary.push_str(&format!("\n--- {tag}] ({} cases) ---\n", list.len()));
            for ex in list.iter().take(4) {
                summary.push_str("  ");
                summary.push_str(ex);
                summary.push('\n');
            }
        }
        panic!(
            "Universal invariant `unrelated_family_setsockopt_never_cancels_pending_dscp_inheritance` FAILED across {count} cases:{summary}"
        );
    }
}
