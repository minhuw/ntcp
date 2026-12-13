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

    let mut cfg = SocketConfig::new("external", Ipv4Addr::new(192, 0, 2, 1)); cfg.io.prefix = Some(24);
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
    assert!(RUNTIME.set(Ok(Runtime::spawn(|| Ok(owner(1).0), false).unwrap())).is_ok());
    let (id, (fd, t)) = (call(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64, token(SOCK_CLOEXEC).unwrap());
    install(fd, t, id).unwrap();
    unsafe {
        let alias = dup(fd);
        let get = |f| { let (mut out, mut len) = (-1i32, 4); assert_eq!(getsockopt(f, IPPROTO_IPV6, IPV6_TCLASS, (&mut out as *mut i32).cast(), &mut len), 0); out };
        for (w, v, exp) in [(fd, 43i32, 43), (alias, -1, 0), (alias, 255, 255)] {
            assert!(setsockopt(w, IPPROTO_IPV6, IPV6_TCLASS, (&v as *const i32).cast(), 4) == 0 && (get(fd), get(alias)) == (exp, exp));
        }
        let (inv, mut out, mut len) = (256i32, -1i32, 4u32);
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&inv as *const i32).cast(), 4), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&inv as *const i32).cast(), 1), errno()), (-1, EINVAL));
        assert_eq!((setsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null(), 4), errno(), getsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, ptr::null_mut(), &mut len), errno(), getsockopt(alias, IPPROTO_IPV6, IPV6_TCLASS, (&mut out as *mut i32).cast(), ptr::null_mut()), errno(), close(alias), close(fd)), (-1, EFAULT, -1, EFAULT, -1, EFAULT, 0, 0));
    }
}
