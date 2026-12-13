// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;
use crate::test_support::{MockIo, run_child};

fn get_tc(o: &mut Owner, id: u64) -> i32 {
    o.execute(id, Op::Get(IPPROTO_IPV6, IPV6_TCLASS)).unwrap().value
}
fn set_tc(o: &mut Owner, id: u64, v: i32) -> Result<Reply> {
    o.execute(id, Op::Set(IPPROTO_IPV6, IPV6_TCLASS, v))
}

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
        let (mut a, mut b, client, server, sa, sb) = pair_with_ecn(ecn);
        a.execute(client, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        let conn = cid(&a, client);
        assert_eq!(get_tc(&mut a, client), 0);
        for (value, expected) in [(43, 43), (-1, 0), (255, 255), (0, 0), (3, 3)] {
            set_tc(&mut a, client, value).unwrap();
            assert_eq!(get_tc(&mut a, client), expected);
            let before = a.endpoint.transport_info(conn).unwrap();
            for invalid in [-2, 256, i32::MIN, i32::MAX] {
                assert_eq!(set_tc(&mut a, client, invalid).unwrap_err(), EINVAL);
                assert_eq!(get_tc(&mut a, client), expected);
                assert_eq!(a.endpoint.transport_info(conn).unwrap(), before);
            }
            for _ in 0..2 {
                a.execute(client, Op::Write(vec![7; 100])).unwrap();
                a.service_egress().unwrap();
                let frame = sa.lock().unwrap().sent.pop_front().unwrap();
                let ip = ntcp_ip6::parse(&frame[14..]).unwrap();
                assert_eq!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload, [7; 100]);
                assert_eq!((ip.traffic_class >> 2, ip.traffic_class & 3), ((expected >> 2) as u8, if ecn { 2 } else { 0 }));
                b.input_ip_metadata(&frame[14..], Default::default(), None);
                exchange(&mut a, &mut b, &sa, &sb);
                assert_eq!(b.execute(server, Op::Read(100)).unwrap().bytes, vec![7; 100]);
            }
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
#[test]
fn ipv6_tclass_default_zero_and_all_sticky_values() {
    for value in std::iter::once(None).chain((-1..=255).map(Some)) {
        let (mut a, state) = owner(1);
        let id = new(&mut a);
        assert_eq!(get_tc(&mut a, id), 0);
        if let Some(v) = value { set_tc(&mut a, id, v).unwrap(); }
        let expected = value.unwrap_or(0).max(0);
        assert_eq!(get_tc(&mut a, id), expected);
        for invalid in [-2, 256, i32::MIN, i32::MAX] {
            assert_eq!(set_tc(&mut a, id, invalid).unwrap_err(), EINVAL);
            assert_eq!(get_tc(&mut a, id), expected);
        }
        assert_eq!(a.execute(id, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        let frame = state.lock().unwrap().sent.pop_front().unwrap();
        let ip = ntcp_ip6::parse(&frame[14..]).unwrap();
        assert_eq!(ip.traffic_class, (expected & !3) as u8);
        assert_ne!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().header.flags & ntcp::wire::SYN, 0);
    }
}

#[test]
fn ipv6_tclass_fresh_syn_ipv4_distinct_child_and_failed_transactions() {
    // Explicit reset clears configured initial DSCP on fresh SYN.
    for (value, expected) in [(-1, 0), (0, 0), (43, 43), (255, 255)] {
        let (mut a, state) = owner_with_policy(1, false, 11);
        let id = new(&mut a);
        assert_eq!(get_tc(&mut a, id), 44);
        set_tc(&mut a, id, value).unwrap();
        assert_eq!(get_tc(&mut a, id), expected);
        assert_eq!(a.execute(id, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        let frame = state.lock().unwrap().sent.pop_front().unwrap();
        let ip = ntcp_ip6::parse(&frame[14..]).unwrap();
        assert_eq!(ip.traffic_class, (expected & !3) as u8);
        assert_ne!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().header.flags & ntcp::wire::SYN, 0);
    }
    // IPv4 IP_TOS keeps byte truncation and rejects IPV6_TCLASS.
    for (value, expected) in [(-1, 252), (-2, 252), (256, 0), (259, 0)] {
        let mut cfg = SocketConfig::new("external", Ipv4Addr::new(192, 0, 2, 1));
        cfg.io.prefix = Some(24);
        let (io, state) = MockIo::new(ntcp_io::PacketLayer::Ethernet, 1520);
        let mut a = Owner::external_backend(&cfg, crate::EthernetPacketIo {
            io: Box::new(io), local_mac: [2; 6], next_hop_mac: Some([4; 6]),
        }).unwrap();
        a.test_now = Some(0);
        let id = new(&mut a);
        a.execute(id, Op::Set(IPPROTO_IP, IP_TOS, value)).unwrap();
        assert_eq!(a.execute(id, Op::Get(IPPROTO_IP, IP_TOS)).unwrap().value, expected);
        assert_eq!(set_tc(&mut a, id, 40).unwrap_err(), ENOPROTOOPT);
        assert_eq!(a.execute(id, Op::Get(IPPROTO_IPV6, IPV6_TCLASS)).unwrap_err(), ENOPROTOOPT);
        assert_eq!(a.execute(id, Op::Connect("192.0.2.2:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        let frame = state.lock().unwrap().sent.pop_front().unwrap();
        let ip = ntcp_ip::parse(&frame[14..], false).unwrap();
        assert_eq!(ip.traffic_class, expected as u8);
    }
    // Accepted child keeps creation snapshot and independent live policy.
    for ecn in [false, true] {
        let ((mut a, sa), (mut b, sb)) = (owner_with_policy(1, ecn, 0), owner_with_policy(2, ecn, 0));
        let l = new(&mut b);
        set_tc(&mut b, l, 43).unwrap();
        b.execute(l, Op::Bind("[::]:8080".parse().unwrap())).unwrap();
        b.execute(l, Op::Listen(1)).unwrap();
        let c = new(&mut a);
        assert_eq!(a.execute(c, Op::Connect("[2001:db8::2]:8080".parse().unwrap())).unwrap_err(), EINPROGRESS);
        a.service_egress().unwrap();
        b.input_ip_metadata(&sa.lock().unwrap().sent.pop_front().unwrap()[14..], Default::default(), None);
        b.service_egress().unwrap();
        let syn_ack = sb.lock().unwrap().sent.pop_front().unwrap();
        let ip = ntcp_ip6::parse(&syn_ack[14..]).unwrap();
        assert_eq!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().header.flags & (ntcp::wire::SYN | ntcp::wire::ACK), ntcp::wire::SYN | ntcp::wire::ACK);
        assert_eq!(ip.traffic_class, 40); // SYN-ACK stays Not-ECT
        set_tc(&mut b, l, 83).unwrap();
        a.input_ip_metadata(&syn_ack[14..], Default::default(), None);
        exchange(&mut a, &mut b, &sa, &sb);
        let child = b.execute(l, Op::Accept(SOCK_NONBLOCK)).unwrap().value as u64;
        b.execute(child, Op::Set(IPPROTO_TCP, TCP_NODELAY, 1)).unwrap();
        for (change, expected) in [(None, 43), (Some(171), 171)] {
            if let Some(v) = change { set_tc(&mut b, child, v).unwrap(); }
            assert_eq!((get_tc(&mut b, child), get_tc(&mut b, l)), (expected, 83));
            for _ in 0..2 {
                b.execute(child, Op::Write(vec![9; 100])).unwrap();
                b.service_egress().unwrap();
                let frame = sb.lock().unwrap().sent.pop_front().unwrap();
                let ip = ntcp_ip6::parse(&frame[14..]).unwrap();
                assert_eq!((ip.traffic_class >> 2, ip.traffic_class & 3), ((expected >> 2) as u8, if ecn { 2 } else { 0 }));
                assert_eq!(ntcp::wire::parse(ip.ip, ip.payload).unwrap().payload, [9; 100]);
                a.input_ip_metadata(&frame[14..], Default::default(), None);
                exchange(&mut a, &mut b, &sa, &sb);
                assert_eq!(a.execute(c, Op::Read(100)).unwrap().bytes, vec![9; 100]);
            }
        }
    }
    // Failed transactions (invalid, OutputReserved, stale handle) keep exact sticky & wire state.
    let (mut a, mut b, client, server, sa, sb) = pair_with_ecn(true);
    set_tc(&mut a, client, 43).unwrap();
    let (conn, before, opts) = (cid(&a, client), a.endpoint.transport_info(cid(&a, client)).unwrap(), a.connection_options.clone());
    for v in [-2, 256] {
        assert_eq!(set_tc(&mut a, client, v).unwrap_err(), EINVAL);
        assert_eq!((get_tc(&mut a, client), &a.connection_options, a.endpoint.transport_info(conn).unwrap()), (43, &opts, before));
    }
    a.execute(client, Op::Write(vec![7; 100])).unwrap();
    let mut bytes = [0; 2048];
    let (out, attempt) = a.endpoint.poll_reserved_transmit_for(a.now(), conn, &mut bytes, BUDGET).unwrap();
    let tx = out.packet.unwrap();
    assert_eq!(tx.dscp, 43 >> 2);
    let mut pkt = vec![0; 40 + tx.len];
    pkt[40..].copy_from_slice(&bytes[..tx.len]);
    crate::ip::encode(&mut pkt, tx, &[], 0, tx.len).unwrap();
    assert_eq!(set_tc(&mut a, client, 171).unwrap_err(), EAGAIN);
    assert_eq!(a.dispatch(client, Op::Set(IPPROTO_IPV6, IPV6_TCLASS, 171)).unwrap_err(), EAGAIN);
    assert_eq!((a.sockets[&client].ipv6_tclass, &a.connection_options), (43, &opts));
    assert!(a.endpoint.accept_transmit(a.now(), attempt.unwrap()).unwrap());
    assert_eq!((get_tc(&mut a, client), ntcp_ip6::parse(&pkt).unwrap().traffic_class), (43, 42));
    b.input_ip_metadata(&pkt, Default::default(), None);
    exchange(&mut a, &mut b, &sa, &sb);
    assert_eq!(b.execute(server, Op::Read(100)).unwrap().bytes, vec![7; 100]);
    set_tc(&mut a, client, 171).unwrap();
    assert_eq!(get_tc(&mut a, client), 171);
    a.endpoint.abort(conn).unwrap();
    a.endpoint.release(conn).unwrap();
    a.service_egress().unwrap();
    assert!(!a.endpoint.connection_exists(conn));
    assert_eq!(set_tc(&mut a, client, -1).unwrap_err(), EBADF);
    assert_eq!(get_tc(&mut a, client), 171);
}

#[test]
fn ipv6_tclass_native_abi_signed_values_and_faults_are_atomic() {
    if !run_child("runtime::ipv6_tests::tclass_tests::ipv6_tclass_native_abi_signed_values_and_faults_are_atomic", "NTCP_IPV6_TCLASS_ABI_CHILD") {
        return;
    }
    assert!(RUNTIME.set(Ok(Runtime::spawn(|| Ok(owner(1).0), false).unwrap())).is_ok());
    let id = call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
    let (fd, t) = token(SOCK_CLOEXEC).unwrap();
    install(fd, t, id).unwrap();
    unsafe {
        let alias = dup(fd);
        assert!(alias >= 0);
        let get = |f| { let (mut out, mut len) = (-1i32, 4); assert_eq!(getsockopt(f, IPPROTO_IPV6, IPV6_TCLASS, (&mut out as *mut i32).cast(), &mut len), 0); (out, len) };
        for (w, v, exp) in [(fd, 43i32, 43), (alias, -1, 0), (alias, 255, 255)] {
            assert_eq!(setsockopt(w, IPPROTO_IPV6, IPV6_TCLASS, (&v as *const i32).cast(), 4), 0);
            for r in [fd, alias] { assert_eq!(get(r), (exp, 4)); }
            for inv in [-2i32, 256, i32::MIN, i32::MAX] {
                assert_eq!(setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&inv as *const i32).cast(), 4), -1);
                assert_eq!((errno(), get(fd)), (EINVAL, (exp, 4)));
            }
        }
        let zero = 0i32;
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&zero as *const i32).cast(), 1), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null(), 4), errno()), (-1, EFAULT));
        let (mut out, mut len) = (-1i32, 4);
        assert_eq!((getsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null_mut(), &mut len), errno()), (-1, EFAULT));
        assert_eq!((getsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&mut out as *mut i32).cast(), ptr::null_mut()), errno()), (-1, EFAULT));
        assert_eq!(get(fd), (255, 4));
        assert_eq!((close(alias), close(fd)), (0, 0));
    }
}
