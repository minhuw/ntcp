#![cfg(target_os = "linux")]

use ntcp_io::linux::{attribute, received, retry_later, transmitted};
use ntcp_io::{PacketIo, PacketLayer, TransmitError, TransmitRequest, TxOutcome, TxPacket};
use std::{
    fs::OpenOptions,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
        unix::fs::OpenOptionsExt,
    },
};

pub struct Tun { fd: OwnedFd, name: String, ifindex: u32, tx_retry_later: bool }

impl Tun {
    pub fn create(name: &str) -> io::Result<Self> { Self::attach(name, true) }
    pub fn open(name: &str) -> io::Result<Self> { Self::attach(name, false) }
    pub fn name(&self) -> &str { &self.name }

    fn attach(name: &str, exclusive: bool) -> io::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || matches!(name, "." | "..")
            || name.bytes().any(|b| matches!(b, 0 | b'/' | b':' | b'%') || b.is_ascii_whitespace())
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN interface name"));
        }
        let c_name = std::ffi::CString::new(name).unwrap();
        if !exclusive {
            let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            if index == 0 { return Err(io::Error::last_os_error()); }
            ntcp_io::linux::with_link(index, check_format)?;
        }
        let file = OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open("/dev/net/tun")?;
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) { *dst = src as libc::c_char; }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | if exclusive { libc::IFF_TUN_EXCL } else { 0 }) as libc::c_short;
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if ifindex == 0 { return Err(io::Error::last_os_error()); }
        Ok(Self { ifindex, fd: file.into(), name: name.to_owned(), tx_retry_later: false })
    }

    // Where other devices say ENETDOWN, a write to a TUN interface that is down fails with EIO,
    // the packet dropped (tun_get_user in drivers/net/tun.c: `!(tun->dev->flags & IFF_UP)`, its
    // only EIO). One whose interface is gone fails with EBADFD.
    fn written(&mut self, count: isize, length: usize) -> io::Result<TxOutcome> {
        if count < 0 {
            let error = io::Error::last_os_error();
            let down = error.raw_os_error() == Some(libc::EIO);
            self.tx_retry_later = down || retry_later(&error);
            if down { return Ok(TxOutcome::WouldBlock); }
        }
        transmitted(count, length)
    }
}

fn check_format(attrs: &[u8]) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::Unsupported, "existing interface is not single-queue TUN without PI/VNET_HDR");
    let info = attribute(attrs, 18)?.ok_or_else(bad)?;
    if attribute(info, 1)? != Some(b"tun\0".as_slice()) { return Err(bad()); }
    let data = attribute(info, 2)?.ok_or_else(bad)?;
    for (kind, exp) in [(3, 1), (4, 0), (5, 0), (7, 0)] {
        if attribute(data, kind)? != Some([exp].as_slice()) { return Err(bad()); }
    }
    Ok(())
}

impl PacketIo for Tun {
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> { ntcp_io::linux::local_ip_mtu(self.ifindex) }
    fn layer(&self) -> PacketLayer { PacketLayer::Ip }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let mut overflow = 0u8;
        let vectors = [
            libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: out.len() },
            libc::iovec { iov_base: (&mut overflow as *mut u8).cast(), iov_len: 1 },
        ];
        received(unsafe { libc::readv(self.as_raw_fd(), vectors.as_ptr(), 2) }, out.len())
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        let count = unsafe { libc::write(self.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
        self.written(count, packet.len())
    }

    fn tx_retry_later(&self) -> bool { self.tx_retry_later }

    fn transmit_packet(&mut self, packet: &TxPacket<'_>, req: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        const STACK_IOVS: usize = 16;
        const MAX_IOVS: usize = 1024;
        let total = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        if req.ipv4_checksum_offload || req.segmentation.is_some() || req.tcp_checksum_offload || req.when.is_some() {
            return Err(TransmitError::Unsupported);
        }
        if let Some(ts) = req.timestamp {
            return Err(if !ts.software && !ts.hardware { TransmitError::InvalidInput } else { TransmitError::Unsupported });
        }
        if total == 0 { return self.transmit(&[]).map_err(TransmitError::Other); }

        let (mut stack, mut len, mut heap) = ([libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; STACK_IOVS], 0usize, Vec::new());
        for bytes in std::iter::once(packet.header).chain(packet.payload.iter().map(|p| p.bytes())) {
            if bytes.is_empty() { continue; }
            let iov = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
            if !heap.is_empty() { heap.push(iov); }
            else if len < STACK_IOVS { stack[len] = iov; len += 1; }
            else { heap.reserve(STACK_IOVS + 1); heap.extend_from_slice(&stack); heap.push(iov); }
        }
        let iovs: &[libc::iovec] = if heap.is_empty() { &stack[..len] } else { &heap };
        if iovs.len() > MAX_IOVS {
            let mut contiguous = Vec::with_capacity(total);
            contiguous.extend_from_slice(packet.header);
            for p in packet.payload { contiguous.extend_from_slice(p.bytes()); }
            return self.transmit(&contiguous).map_err(TransmitError::Other);
        }
        let count = unsafe { libc::writev(self.as_raw_fd(), iovs.as_ptr(), iovs.len() as libc::c_int) };
        self.written(count, total).map_err(TransmitError::Other)
    }
}

impl AsFd for Tun { fn as_fd(&self) -> BorrowedFd<'_> { self.fd.as_fd() } }
impl AsRawFd for Tun { fn as_raw_fd(&self) -> RawFd { self.fd.as_raw_fd() } }

#[cfg(test)]
mod tests {
    use super::*;
    use ntcp_io::{
        ChunkSlice, ClockDescriptor, ClockDomain, Payload, PayloadSlice, TcpSegmentationRequest,
        TimestampUnit, TransmitTime, TxChunk, TxPart, TxTimestampRequest,
    };
    use std::os::fd::FromRawFd;

    fn pair() -> (Tun, Tun) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
        let sz: libc::c_int = 4096;
        for fd in fds {
            assert_eq!(unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&sz as *const libc::c_int).cast(), std::mem::size_of_val(&sz) as libc::socklen_t) }, 0);
        }
        unsafe { (Tun { fd: OwnedFd::from_raw_fd(fds[0]), name: "test-a".into(), ifindex: 0, tx_retry_later: false }, Tun { fd: OwnedFd::from_raw_fd(fds[1]), name: "test-b".into(), ifindex: 0, tx_retry_later: false }) }
    }

    #[test]
    fn validation_attributes_and_packets() {
        unsafe { *libc::__errno_location() = libc::EINTR };
        assert_eq!((transmitted(-1, 4).unwrap(), transmitted(4, 4).unwrap()), (TxOutcome::WouldBlock, TxOutcome::Submitted));
        assert_eq!(transmitted(1, 4).unwrap_err().kind(), io::ErrorKind::WriteZero);

        for bytes in [&[0u8][..], &[0, 0, 1, 0], &[3, 0, 1, 0], &[8, 0, 1, 0], &[5, 0, 2, 0, 0]] {
            assert_eq!(attribute(bytes, 1).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!((check_format(&[]).unwrap_err().kind(), attribute(&[5, 0, 1, 128, 42, 0, 0, 0], 1).unwrap()), (io::ErrorKind::Unsupported, Some([42].as_slice())));

        for name in ["", ".", "..", "abcdefghijklmnop", "a\0b", "a/b", "a:b", "a b", "a\nb", "tun%d"] {
            assert_eq!((Tun::create(name).err().unwrap().kind(), Tun::open(name).err().unwrap().kind()), (io::ErrorKind::InvalidInput, io::ErrorKind::InvalidInput));
        }

        let (mut a, mut b) = pair();
        assert_eq!((a.name(), a.layer()), ("test-a", PacketLayer::Ip));
        assert_ne!(unsafe { libc::fcntl(a.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK, 0);
        assert_ne!(unsafe { libc::fcntl(a.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        let (mut out, mut pkt) = ([0; 8], *b"12345678");
        assert_eq!((a.receive(&mut out).unwrap(), b.transmit(&pkt).unwrap()), (None, TxOutcome::Submitted));
        pkt.fill(0);
        assert_eq!((a.receive(&mut out).unwrap(), &out), (Some(8), b"12345678"));
        for cap in [0, 7] {
            b.transmit(&[1; 64]).unwrap();
            assert_eq!((a.receive(&mut out[..cap]).unwrap_err().kind(), a.receive(&mut out).unwrap()), (io::ErrorKind::InvalidData, None));
        }
        let (mut big, mut filled) = ([0; 1024], false);
        for submitted in 0..10_000 {
            let p = [submitted as u8; 1024];
            if b.transmit(&p).unwrap() == TxOutcome::WouldBlock {
                filled = true;
                for seq in 0..submitted { assert_eq!((a.receive(&mut big).unwrap(), big), (Some(1024), [seq as u8; 1024])); }
                assert_eq!((a.receive(&mut big).unwrap(), b.transmit(&p).unwrap()), (None, TxOutcome::Submitted));
                assert_eq!((a.receive(&mut big).unwrap(), big, a.receive(&mut big).unwrap()), (Some(1024), p, None));
                break;
            }
        }
        assert!(filled, "queue never filled");
        drop(a);
        assert!(b.transmit(b"x").is_err());
    }

    #[test]
    fn transmit_packet_gathers_parts_handles_backpressure_and_enforces_i8() {
        let (mut a, mut b) = pair();
        let mut chunk = TxChunk::heap(64);
        chunk.append(b"XXchunk-bodyYY");
        let shared = Payload::from_vec(b"ZZshared-tailWW".to_vec());
        let parts = [
            TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 2..12).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 5..5).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 2..13).unwrap()),
        ];
        let packet = TxPacket { header: b"HDR:", payload: &parts };
        let mut out = [0u8; 64];

        assert_eq!(b.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], b"HDR:chunk-bodyshared-tail");

        let payload_only = TxPacket { header: &[], payload: &[TxPart::Shared(PayloadSlice::new(&shared, 2..8).unwrap())] };
        assert_eq!(b.transmit_packet(&payload_only, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], b"shared");

        let empty = TxPacket { header: &[], payload: &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap())] };
        assert_eq!((b.transmit_packet(&empty, TransmitRequest::default()).unwrap(), a.receive(&mut out).unwrap()), (TxOutcome::Submitted, Some(0)));

        for (hdr, count) in [(&b"H"[..], 24usize), (&b"!"[..], 1025usize)] {
            let storage = Payload::from_vec((0..count).map(|i| (i & 0xff) as u8).collect());
            let many: Vec<_> = (0..count).map(|i| TxPart::Shared(PayloadSlice::new(&storage, i..i + 1).unwrap())).collect();
            assert_eq!(b.transmit_packet(&TxPacket { header: hdr, payload: &many }, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
            let mut rx = vec![0u8; count + 1];
            assert_eq!((a.receive(&mut rx).unwrap(), rx[0], &rx[1..]), (Some(count + 1), hdr[0], storage.as_slice()));
        }

        let when = Some(TransmitTime { value: 100, clock: ClockDescriptor { domain: ClockDomain::Monotonic, unit: TimestampUnit::Nanoseconds } });
        let seg = Some(TcpSegmentationRequest { segment_payload_len: 10 });
        let ts = Some(TxTimestampRequest { cookie: 7, software: true, hardware: false });
        let empty_ts = Some(TxTimestampRequest { cookie: 8, software: false, hardware: false });
        for req in [
            TransmitRequest { segmentation: seg, ..Default::default() },
            TransmitRequest { segmentation: seg, when, ..Default::default() },
            TransmitRequest { segmentation: seg, timestamp: ts, ..Default::default() },
            TransmitRequest { segmentation: seg, timestamp: empty_ts, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, when, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, timestamp: ts, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, timestamp: empty_ts, ..Default::default() },
            TransmitRequest { when, ..Default::default() },
            TransmitRequest { when, timestamp: ts, ..Default::default() },
            TransmitRequest { timestamp: ts, ..Default::default() },
        ] { assert!(matches!(b.transmit_packet(&packet, req), Err(TransmitError::Unsupported))); }
        assert!(matches!(b.transmit_packet(&packet, TransmitRequest { timestamp: empty_ts, ..Default::default() }), Err(TransmitError::InvalidInput)));
        assert_eq!(a.receive(&mut out).unwrap(), None);

        let fill = Payload::from_vec(vec![0x5Au8; 768]);
        let fill_parts = [TxPart::Shared(PayloadSlice::new(&fill, 0..768).unwrap())];
        let (mut rx_buf, mut hit) = ([0u8; 1024], false);
        for submitted in 0..10_000usize {
            let hdr = [submitted as u8; 256];
            let pkt = TxPacket { header: &hdr, payload: &fill_parts };
            if b.transmit_packet(&pkt, TransmitRequest::default()).unwrap() == TxOutcome::WouldBlock {
                hit = true;
                for i in 0..submitted {
                    assert_eq!(a.receive(&mut rx_buf).unwrap(), Some(1024));
                    assert_eq!((&rx_buf[..256], &rx_buf[256..]), (&[i as u8; 256][..], &[0x5Au8; 768][..]));
                }
                assert_eq!((a.receive(&mut rx_buf).unwrap(), b.transmit_packet(&pkt, TransmitRequest::default()).unwrap()), (None, TxOutcome::Submitted));
                assert_eq!(a.receive(&mut rx_buf).unwrap(), Some(1024));
                assert_eq!((&rx_buf[..256], &rx_buf[256..]), (&[submitted as u8; 256][..], &[0x5Au8; 768][..]));
                break;
            }
        }
        assert!(hit, "queue never filled");
    }

    #[test]
    fn device_counters_returns_unsupported() {
        let (tun, _b) = pair();
        assert_eq!(
            tun.device_counters().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
