#![cfg(target_os = "linux")]

use ntcp_io::{
    ClockDomain, PacketIo, RxBurstSlot, TimestampPoint, TimestampSource, TimestampUnit,
    TransmitRequest, TxOutcome, TxPacket, TxTimestampRequest,
};
use ntcp_io_af_packet::{AfPacket, TimestampConfig};
use ntcp_io_tun::Tun;
use std::{
    io,
    net::UdpSocket,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    process::Command,
    time::{Duration, Instant},
};

fn ip(args: &[&str]) {
    assert!(Command::new("ip").args(args).status().unwrap().success());
}

fn index(name: &str) -> u32 {
    let name = std::ffi::CString::new(name).unwrap();
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

/// Runs the calling test, `name`, again in user and network namespaces of its own, and is true there.
fn in_namespace(name: &str) -> bool {
    let current = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
    if let Ok(parent) = std::env::var("NTCP_IO_PARENT_NETNS") {
        assert_ne!(current, parent.parse::<u64>().unwrap(), "refusing host interface changes");
        return true;
    }
    let status = Command::new("unshare").args(["--user", "--map-root-user", "--net"])
        .arg(std::env::current_exe().unwrap()).args([name, "--exact", "--nocapture"])
        .env("NTCP_IO_PARENT_NETNS", current.to_string()).status().unwrap();
    assert!(status.success(), "{name}: {status}");
    false
}

fn test_frame() -> [u8; 64] {
    let mut frame = [0x5a; 64];
    frame[..6].fill(0xff);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame
}

#[track_caller]
fn ready(fd: i32) {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    assert_eq!(unsafe { libc::poll(&mut pfd, 1, 2000) }, 1, "packet readiness timed out");
    assert_ne!(pfd.revents & libc::POLLIN, 0);
}

fn incompatible_tun(name: &str, flags: libc::c_short) {
    let file = std::fs::OpenOptions::new().read(true).write(true).open("/dev/net/tun").unwrap();
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) { *dst = src as libc::c_char; }
    req.ifr_ifru.ifru_flags = flags;
    assert_eq!(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) }, 0);
    assert_eq!(unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETPERSIST, 1) }, 0);
    drop(file);
    let details = || {
        let out = Command::new("ip").args(["-details", "link", "show", "dev", name]).output().unwrap();
        assert!(out.status.success());
        out.stdout
    };
    let before = details();
    assert_eq!(Tun::open(name).err().unwrap().kind(), io::ErrorKind::Unsupported);
    assert_eq!(details(), before, "failed attach changed persistent TUN flags");
    ip(&["link", "del", name]);
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes.chunks(2).map(|p| (u32::from(p[0]) << 8) | u32::from(*p.get(1).unwrap_or(&0))).sum();
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

#[test]
fn isolated_roundtrips() {
    if !in_namespace("isolated_roundtrips") { return; }
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "nio-a", "type", "veth", "peer", "name", "nio-b"]);
    ip(&["link", "set", "nio-a", "up"]);
    ip(&["link", "set", "nio-b", "up"]);
    let mut a = AfPacket::bind(index("nio-a"), 0x88b5).unwrap();
    let mut b = AfPacket::bind(index("nio-b"), 0x88b5).unwrap();
    assert_eq!((a.local_ip_mtu().unwrap(), a.max_packet_len()), (Some(1500), None));
    ip(&["link", "set", "nio-a", "mtu", "1400"]);
    assert_eq!(a.local_ip_mtu().unwrap(), Some(1400));
    ip(&["link", "set", "nio-a", "mtu", "1500"]);
    assert_eq!(a.local_ip_mtu().unwrap(), Some(1500));

    let frame = test_frame();
    let mut out = [0; 2048];
    ip(&["link", "set", "nio-a", "mtu", "1400"]);
    let mut large = vec![0; 1415];
    large[..frame.len()].copy_from_slice(&frame);
    assert_eq!(a.transmit(&large).unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
    assert_eq!(b.receive(&mut out).unwrap(), None);
    assert_eq!(a.transmit(&large[..1414]).unwrap(), TxOutcome::Submitted);
    ready(b.as_raw_fd());
    assert_eq!(b.receive(&mut out).unwrap(), Some(1414));
    ip(&["link", "set", "nio-a", "mtu", "1500"]);

    for dir in 0..2 {
        let (tx, rx) = if dir == 0 { (&mut a, &mut b) } else { (&mut b, &mut a) };
        assert_eq!(tx.transmit(&frame).unwrap(), TxOutcome::Submitted);
        ready(rx.as_raw_fd());
        assert_eq!((rx.receive(&mut out).unwrap(), &out[..frame.len()]), (Some(frame.len()), &frame[..]));
    }
    a.transmit(&frame).unwrap();
    ready(b.as_raw_fd());
    assert_eq!(b.receive(&mut [0; 8]).unwrap_err().kind(), io::ErrorKind::InvalidData);

    // Stripped 802.1Q VLAN headers must never be exposed as untagged frames.
    let mut tagged = [&frame[..12], &[0x81, 0x00, 0x00, 0x2a], &frame[12..]].concat();
    for tci in [42u16, 0] {
        tagged[14..16].copy_from_slice(&tci.to_be_bytes());
        a.transmit(&tagged).unwrap();
        ready(b.as_raw_fd());
        assert_eq!(b.receive(&mut out).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(b.receive(&mut out).unwrap(), None);
    }
    let mut all = AfPacket::bind(index("nio-b"), libc::ETH_P_ALL as u16).unwrap();
    a.transmit(&tagged).unwrap();
    ready(all.as_raw_fd());
    assert_eq!(all.receive(&mut out).unwrap_err().kind(), io::ErrorKind::Unsupported);
    ready(b.as_raw_fd());
    assert_eq!(b.receive(&mut out).unwrap_err().kind(), io::ErrorKind::Unsupported);
    drop(all);

    let mut other = AfPacket::bind(index("nio-b"), 0x88b6).unwrap();
    let mut unrelated = frame;
    unrelated[12..14].copy_from_slice(&0x88b6u16.to_be_bytes());
    a.transmit(&unrelated).unwrap();
    ready(other.as_raw_fd());
    assert_eq!((other.receive(&mut out).unwrap(), &out[..unrelated.len()]), (Some(unrelated.len()), &unrelated[..]));
    assert_eq!(b.receive(&mut out).unwrap(), None);
    a.transmit(&frame).unwrap();
    ready(b.as_raw_fd());
    assert_eq!((b.receive(&mut out).unwrap(), &out[..frame.len()]), (Some(frame.len()), &frame[..]));
    drop(other);

    let mut both = AfPacket::bind_protocols(index("nio-b"), &[0x88b5, 0x88b6]).unwrap();
    let mut third = frame;
    third[12..14].copy_from_slice(&0x88b7u16.to_be_bytes());
    for sent in [&frame, &third, &unrelated] { a.transmit(sent).unwrap(); }
    for exp in [&frame, &unrelated] {
        ready(both.as_raw_fd());
        assert_eq!((both.receive(&mut out).unwrap(), &out[..exp.len()]), (Some(exp.len()), &exp[..]));
    }
    assert_eq!(both.receive(&mut out).unwrap(), None);
    both.transmit(&frame).unwrap();
    ready(a.as_raw_fd());
    while a.receive(&mut out).unwrap().is_some() {}
    assert_eq!(both.receive(&mut out).unwrap(), None);
    drop(both);
    while b.receive(&mut out).unwrap().is_some() {}

    for (name, flags) in [
        ("nio-pi", libc::IFF_TUN),
        ("nio-vnet", libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR),
        ("nio-both", libc::IFF_TUN | libc::IFF_VNET_HDR),
        ("nio-mq", libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_MULTI_QUEUE),
        ("nio-tap", libc::IFF_TAP | libc::IFF_NO_PI),
    ] {
        incompatible_tun(name, flags as libc::c_short);
    }

    ip(&["link", "add", "nio-gone", "type", "dummy"]);
    let gone = AfPacket::bind(index("nio-gone"), 0x88b5).unwrap();
    // An interface that is down: before Linux 6.2 only those can get another name.
    ip(&["link", "set", "nio-gone", "mtu", "1400", "name", "nio-renamed"]);
    assert_eq!(gone.local_ip_mtu().unwrap(), Some(1400));
    ip(&["link", "del", "nio-renamed"]);
    assert_eq!(gone.local_ip_mtu().unwrap_err().raw_os_error(), Some(libc::ENODEV));

    assert!(Tun::open("nio-missing").is_err() && index("nio-missing") == 0 && Tun::open("nio-a").is_err());
    let created = Tun::create("nio-new").unwrap();
    assert_eq!(created.max_packet_len(), None);
    ip(&["link", "set", "nio-new", "mtu", "1400"]);
    assert_eq!(created.local_ip_mtu().unwrap(), Some(1400));
    ip(&["link", "set", "nio-new", "name", "nio-renamed"]);
    ip(&["link", "set", "nio-renamed", "mtu", "9000"]);
    assert_eq!(created.local_ip_mtu().unwrap(), Some(9000));
    ip(&["link", "set", "nio-renamed", "name", "nio-new"]);
    assert_eq!(created.name(), "nio-new");
    drop(created);
    assert_eq!(index("nio-new"), 0);

    ip(&["tuntap", "add", "dev", "nio-tun", "mode", "tun"]);
    let mut tun = Tun::open("nio-tun").unwrap();
    assert!(tun.name() == "nio-tun" && Tun::open("nio-tun").is_err() && Tun::create("nio-tun").is_err());
    let ipv6 = "/proc/sys/net/ipv6/conf/nio-tun/disable_ipv6";
    if std::path::Path::new(ipv6).exists() { std::fs::write(ipv6, "1").unwrap(); }
    ip(&["addr", "add", "192.0.2.1/24", "dev", "nio-tun"]);
    ip(&["link", "set", "nio-tun", "up"]);
    let udp = UdpSocket::bind("192.0.2.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    udp.send_to(b"hello", "192.0.2.2:4242").unwrap();
    ready(tun.as_raw_fd());
    let len = tun.receive(&mut out).unwrap().unwrap();
    assert_eq!((out[0], out[9], &out[28..len]), (0x45, 17, &b"hello"[..]));
    for i in 0..4 { out.swap(12 + i, 16 + i); }
    out.swap(20, 22);
    out.swap(21, 23);
    out[26..28].fill(0);
    out[10..12].fill(0);
    let csum = checksum(&out[..20]).to_be_bytes();
    out[10..12].copy_from_slice(&csum);
    assert_eq!(tun.transmit(&out[..len]).unwrap(), TxOutcome::Submitted);
    let mut reply = [0; 16];
    let (rlen, peer) = udp.recv_from(&mut reply).unwrap();
    assert_eq!((&reply[..rlen], peer.to_string().as_str()), (&b"hello"[..], "192.0.2.2:4242"));
    udp.send_to(b"too long", "192.0.2.2:4242").unwrap();
    ready(tun.as_raw_fd());
    assert_eq!(tun.receive(&mut [0; 8]).unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(tun.receive(&mut out).unwrap(), None);
    for fd in [a.as_raw_fd(), b.as_raw_fd(), tun.as_raw_fd()] {
        assert_ne!(unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK, 0);
        assert_ne!(unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
    }
    drop(tun);
    assert_ne!(index("nio-tun"), 0);
    ip(&["tuntap", "del", "dev", "nio-tun", "mode", "tun"]);
    assert_eq!(index("nio-tun"), 0);
}

#[test]
fn isolated_software_timestamps() {
    if !in_namespace("isolated_software_timestamps") { return; }
    ip(&["link", "add", "nio-ts-a", "type", "veth", "peer", "name", "nio-ts-b"]);
    ip(&["link", "set", "nio-ts-a", "up"]);
    ip(&["link", "set", "nio-ts-b", "up"]);
    let mut a = AfPacket::bind(index("nio-ts-a"), 0x88b5).unwrap();
    let mut b = AfPacket::bind(index("nio-ts-b"), 0x88b5).unwrap();
    let frame = test_frame();
    let mut out = [0; 2048];
    let disabled = TxTimestampRequest { cookie: 1, software: true, hardware: false };
    assert_eq!(a.transmit_with_timestamp(&frame, disabled).unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert_eq!(b.receive(&mut out).unwrap(), None);

    a.enable_timestamps(TimestampConfig { tx_software: true, tx_hardware: true, device_clock: Some(77), tx_completion_capacity: 2, ..Default::default() }).unwrap();
    b.enable_timestamps(TimestampConfig { rx_software: true, ..Default::default() }).unwrap();
    assert_eq!((a.timestamp_capabilities().tx_completion_capacity, b.timestamp_capabilities().rx_software), (2, true));
    for (software, hardware, kind) in [
        (false, false, io::ErrorKind::InvalidInput),
        (true, false, io::ErrorKind::Unsupported),
        (true, true, io::ErrorKind::Unsupported),
    ] {
        assert_eq!(b.transmit_with_timestamp(&frame, TxTimestampRequest { cookie: 5, software, hardware }).unwrap_err().kind(), kind);
        assert_eq!(a.receive(&mut out).unwrap(), None);
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    let sw = loop {
        assert_eq!(a.transmit(&frame).unwrap(), TxOutcome::Submitted);
        ready(b.as_raw_fd());
        let rec = b.receive_with_metadata(&mut out).unwrap().unwrap();
        assert_eq!((rec.len, &out[..rec.len], rec.timestamps.hardware), (frame.len(), &frame[..], None));
        if let Some(sw) = rec.timestamps.software { break sw; }
        assert!(Instant::now() < deadline, "missing SOFTWARE RX timestamp");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(sw.value > 0);
    assert_eq!((sw.source, sw.point, sw.clock.domain, sw.clock.unit), (TimestampSource::Software, TimestampPoint::KernelReceive, ClockDomain::Realtime, TimestampUnit::Nanoseconds));
    assert!(a.poll_tx_timestamp().unwrap().is_none() && b.receive_with_metadata(&mut out).unwrap().is_none());

    assert!(a.transmit_with_timestamp(&[], disabled).is_err() && !a.cancel_tx_timestamp(disabled.cookie).unwrap() && b.receive(&mut out).unwrap().is_none());

    for cookie in [u64::MAX, 0, 0x1234_5678_9abc_def0] {
        let req = TxTimestampRequest { cookie, software: true, hardware: true };
        match a.transmit_with_timestamp(&frame, req) {
            Ok(TxOutcome::Submitted) => {}
            Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                assert!(b.receive(&mut out).unwrap().is_none() && !a.cancel_tx_timestamp(cookie).unwrap() && a.poll_tx_timestamp().unwrap().is_none());
                assert!(std::env::var_os("NTCP_AF_PACKET_REQUIRE_TX").is_none(), "explicit-ID TX required: {err}");
                break;
            }
            other => panic!("unexpected timestamp send: {other:?}"),
        }
        assert_eq!(a.transmit_with_timestamp(&frame, req).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(a.transmit_with_timestamp(&frame, TxTimestampRequest { cookie: 13, ..req }).unwrap(), TxOutcome::WouldBlock);
        ready(b.as_raw_fd());
        assert_eq!(b.receive_with_metadata(&mut out).unwrap().unwrap().len, frame.len());
        assert_eq!(&out[..frame.len()], &frame[..]);
        assert_eq!(b.receive(&mut out).unwrap(), None);

        let deadline = Instant::now() + Duration::from_secs(2);
        let done = loop {
            if let Some(c) = a.poll_tx_timestamp().unwrap() { break c; }
            assert!(Instant::now() < deadline, "missing SOFTWARE TX completion");
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!((done.cookie, done.timestamp.source, done.timestamp.point, done.timestamp.clock.domain), (cookie, TimestampSource::Software, TimestampPoint::KernelTransmit, ClockDomain::Realtime));
        assert!(done.timestamp.value > 0 && a.poll_tx_timestamp().unwrap().is_none());
        assert_eq!(a.transmit_with_timestamp(&frame, TxTimestampRequest { cookie: 13, ..req }).unwrap(), TxOutcome::WouldBlock);
        assert!(a.cancel_tx_timestamp(cookie).unwrap() && !a.cancel_tx_timestamp(cookie).unwrap());
        assert_eq!(a.transmit(&frame).unwrap(), TxOutcome::Submitted);
        ready(b.as_raw_fd());
        assert_eq!((b.receive(&mut out).unwrap(), a.poll_tx_timestamp().unwrap()), (Some(frame.len()), None));
    }

    a.transmit(&frame).unwrap();
    ready(b.as_raw_fd());
    assert_eq!(b.receive_with_metadata(&mut [0; 8]).unwrap_err().kind(), io::ErrorKind::InvalidData);
    let tagged = [&frame[..12], &[0x81, 0, 0, 0], &frame[12..]].concat();
    a.transmit(&tagged).unwrap();
    ready(b.as_raw_fd());
    assert_eq!(b.receive_with_metadata(&mut out).unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert!(b.receive_with_metadata(&mut out).unwrap().is_none());
    drop((a, b));
    ip(&["link", "del", "nio-ts-a"]);
}

fn raw_error<T: std::fmt::Debug>(result: io::Result<T>) -> Option<i32> { result.unwrap_err().raw_os_error() }

#[test]
fn isolated_link_down_is_waited_out_and_a_removed_interface_is_not() {
    if !in_namespace("isolated_link_down_is_waited_out_and_a_removed_interface_is_not") { return; }
    let (frame, mut out) = (test_frame(), [0; 2048]);
    let mut slots = [RxBurstSlot::default(); 8];
    let packet = TxPacket { header: &frame, payload: &[] };
    // `a` meets the failures in single calls, `burst` in its staged sends and burst receives.
    let pair = || {
        ip(&["link", "add", "nio-dn-a", "type", "veth", "peer", "name", "nio-dn-b"]);
        for name in ["nio-dn-a", "nio-dn-b"] { ip(&["link", "set", name, "up"]); }
        [(); 2].map(|()| AfPacket::bind(index("nio-dn-a"), 0x88b5).unwrap())
    };
    let [mut a, mut burst] = pair();
    let mut b = AfPacket::bind(index("nio-dn-b"), 0x88b5).unwrap();
    let stage = |io: &mut AfPacket| io.transmit_fast_path_copy_staged(&frame, &[], Default::default()).unwrap();
    while b.receive(&mut out).unwrap().is_some() {}

    // A full queue discipline refuses the frame, and keeps none of it.
    assert!(Command::new("tc").args(["qdisc", "add", "dev", "nio-dn-a", "root", "pfifo", "limit", "0"]).status().unwrap().success());
    assert_eq!(a.transmit(&frame).unwrap(), TxOutcome::WouldBlock);
    assert_eq!(a.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::WouldBlock);
    assert_eq!(stage(&mut burst), TxOutcome::Submitted);
    assert_eq!(burst.flush_fast_path_staged().unwrap(), 1);
    assert!(a.tx_retry_later() && burst.tx_retry_later());
    assert!(Command::new("tc").args(["qdisc", "del", "dev", "nio-dn-a", "root"]).status().unwrap().success());
    assert_eq!(burst.flush_fast_path_staged().unwrap(), 0);
    ready(b.as_raw_fd());
    assert_eq!((b.receive(&mut out).unwrap(), b.receive(&mut out).unwrap()), (Some(frame.len()), None));

    ip(&["link", "set", "nio-dn-a", "down"]);
    assert_eq!(stage(&mut burst), TxOutcome::Submitted);
    for _ in 0..3 {
        assert_eq!(a.receive(&mut out).unwrap(), None);
        assert_eq!(a.transmit(&frame).unwrap(), TxOutcome::WouldBlock);
        assert_eq!(a.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::WouldBlock);
        assert_eq!(burst.receive_rx_burst(&mut slots).unwrap(), 0);
        assert_eq!(burst.flush_fast_path_staged().unwrap(), 1);
    }
    ip(&["link", "set", "nio-dn-a", "up"]);
    assert_eq!(burst.flush_fast_path_staged().unwrap(), 0);
    assert_eq!(a.transmit(&frame).unwrap(), TxOutcome::Submitted);
    for _ in 0..2 { ready(b.as_raw_fd()); assert_eq!(b.receive(&mut out).unwrap(), Some(frame.len())); }
    b.transmit(&frame).unwrap();
    ready(a.as_raw_fd());
    assert_eq!((a.receive(&mut out).unwrap(), burst.receive_rx_burst(&mut slots).unwrap()), (Some(frame.len()), 1));
    burst.release_rx_burst(1);

    // An owner that only receives learns of the removal too, also when it came after the link down.
    ip(&["link", "set", "nio-dn-a", "down"]);
    assert_eq!((a.receive(&mut out).unwrap(), burst.receive_rx_burst(&mut slots).unwrap()), (None, 0));
    ip(&["link", "del", "nio-dn-a"]);
    assert_eq!(raw_error(a.receive(&mut out)), Some(libc::ENXIO));
    assert_eq!(raw_error(burst.receive_rx_burst(&mut slots)), Some(libc::ENXIO));
    assert_eq!(raw_error(a.transmit(&frame)), Some(libc::ENXIO));
    let [mut a, mut burst] = pair();
    ip(&["link", "del", "nio-dn-a"]);
    assert_eq!(raw_error(a.receive(&mut out)), Some(libc::ENXIO));
    assert_eq!(raw_error(burst.receive_rx_burst(&mut slots)), Some(libc::ENXIO));

    ip(&["tuntap", "add", "dev", "nio-dn-t", "mode", "tun"]);
    let mut tun = Tun::open("nio-dn-t").unwrap();
    let mut datagram = [0u8; 20];
    datagram[0] = 0x45;
    let packet = TxPacket { header: &datagram, payload: &[] };
    for up in [false, true, false] {
        ip(&["link", "set", "nio-dn-t", if up { "up" } else { "down" }]);
        let wanted = if up { TxOutcome::Submitted } else { TxOutcome::WouldBlock };
        assert_eq!(tun.transmit(&datagram).unwrap(), wanted);
        assert_eq!(tun.transmit_packet(&packet, TransmitRequest::default()).unwrap(), wanted);
        assert!(up || tun.tx_retry_later());
        while tun.receive(&mut out).unwrap().is_some() {}
    }
    ip(&["link", "del", "nio-dn-t"]);
    assert_eq!((raw_error(tun.transmit(&datagram)), raw_error(tun.receive(&mut out))), (Some(libc::EBADFD), Some(libc::EBADFD)));
}
