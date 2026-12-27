#![cfg(target_os = "linux")]

#[cfg(feature = "host")]
mod host;
#[cfg(feature = "host")]
pub use host::{Address, HostedQueue, Port, PortConfig, QueueHandle, Rule, XdpMode};
#[cfg(feature = "host")]
mod ethtool;
#[cfg(feature = "host")]
pub use ethtool::{Rss, RssFields, RssFunction};

use ntcp_io::{
    DeviceCounters, Measurement, PacketIo, PacketLayer, ReceivedPacket, RxFrame, RxFrameCount, RxFrameVtable,
    TransmitError, TransmitRequest, TxOutcome, TxPacket,
};
use std::{
    io,
    marker::PhantomData,
    mem::{align_of, size_of},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    ptr::{self, NonNull},
    rc::Rc,
    sync::atomic::{AtomicU32, Ordering},
};

const SOL_XDP: i32 = 283;
const XDP_STATISTICS: i32 = 7;
const KERNEL_HEADROOM: u32 = 256;
const COMPLETION_BUDGET: u32 = 64;
const RX_VALIDATION_BUDGET: u32 = 64;
const NO_FRAME: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub ifindex: u32,
    pub queue_id: u32,
    pub frame_size: u32,
    pub frame_count: u32,
    pub ring_size: u32,
    pub headroom: u32,
    pub mtu: u32,
}

impl Config {
    fn validate(self) -> io::Result<usize> {
        if self.ifindex == 0 || self.ifindex > i32::MAX as u32 || !matches!(self.frame_size, 2048 | 4096)
            || !self.frame_count.is_power_of_two() || self.frame_count < 2
            || !self.ring_size.is_power_of_two() || self.ring_size > self.frame_count / 2
            || self.ring_size > (1 << 29) || self.mtu < 68
        {
            return Err(invalid("invalid AF_XDP configuration"));
        }
        let max_mtu = (self.frame_size - KERNEL_HEADROOM - 14).saturating_sub(self.headroom);
        if self.mtu > max_mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("AF_XDP mtu {} exceeds {max_mtu}: a {}-octet frame holds {} octets of headroom, {KERNEL_HEADROOM} of kernel headroom and a 14-octet Ethernet header besides the IP packet", self.mtu, self.frame_size, self.headroom),
            ));
        }
        (self.frame_size as usize)
            .checked_mul(self.frame_count as usize)
            .filter(|&n| n <= isize::MAX as usize)
            .ok_or_else(|| invalid("UMEM size overflow"))
    }
}

fn invalid(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, msg) }
fn corrupt(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg) }

#[repr(C)] #[derive(Clone, Copy, Default)]
struct RingOffset { producer: u64, consumer: u64, desc: u64, flags: u64 }
#[repr(C)] #[derive(Default)]
struct Offsets { rx: RingOffset, tx: RingOffset, fill: RingOffset, completion: RingOffset }
#[repr(C)]
struct UmemReg { addr: u64, len: u64, chunk_size: u32, headroom: u32, flags: u32, metadata_len: u32 }
#[repr(C)]
struct SockAddr { family: u16, flags: u16, ifindex: u32, queue: u32, shared_fd: u32 }
#[repr(C)] #[derive(Default)]
struct XdpStatistics {
    rx_dropped: u64, rx_invalid_descs: u64, tx_invalid_descs: u64,
    rx_ring_full: u64, rx_fill_ring_empty_descs: u64, tx_ring_empty_descs: u64,
}
#[repr(C)] #[derive(Clone, Copy, Default)]
struct Descriptor { addr: u64, len: u32, options: u32 }

struct Mapping { ptr: *mut u8, len: usize }
impl Mapping {
    fn new(fd: RawFd, offset: libc::off64_t, len: usize) -> io::Result<Self> {
        let flags = if fd == -1 { libc::MAP_PRIVATE | libc::MAP_ANONYMOUS } else { libc::MAP_SHARED };
        let p = unsafe { libc::mmap64(ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, flags, fd, offset) };
        if p == libc::MAP_FAILED { return Err(io::Error::last_os_error()); }
        Ok(Self { ptr: p.cast(), len })
    }
}
impl Drop for Mapping {
    fn drop(&mut self) { unsafe { libc::munmap(self.ptr.cast(), self.len); } }
}

// Lock-free MPSC stack of returned UMEM frame indices + UMEM lifetime guard.
struct Returns { umem: Mapping, count: RxFrameCount, top: AtomicU32, next: Box<[AtomicU32]> }
impl Returns {
    fn new(umem: Mapping, frames: u32) -> NonNull<Self> {
        let next = (0..frames).map(|_| AtomicU32::new(NO_FRAME)).collect();
        NonNull::from(Box::leak(Box::new(Self { umem, count: RxFrameCount::new(), top: AtomicU32::new(NO_FRAME), next })))
    }
    fn push(&self, index: u32) {
        let mut top = self.top.load(Ordering::Relaxed);
        loop {
            self.next[index as usize].store(top, Ordering::Relaxed);
            match self.top.compare_exchange_weak(top, index, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return,
                Err(cur) => top = cur,
            }
        }
    }
    fn take(&self) -> u32 {
        if self.top.load(Ordering::Relaxed) == NO_FRAME { NO_FRAME } else { self.top.swap(NO_FRAME, Ordering::Acquire) }
    }
}

static UMEM_FRAME: RxFrameVtable = RxFrameVtable { release: release_frame };

unsafe fn release_frame(context: *mut (), token: usize) {
    let block = context.cast::<Returns>();
    let returns = unsafe { &*block };
    returns.push(token as u32);
    if returns.count.release() { drop(unsafe { Box::from_raw(block) }); }
}

struct Umem { block: NonNull<Returns>, taken: u64 }
impl Umem {
    fn new(umem: Mapping, frames: u32) -> Self { Self { block: Returns::new(umem, frames), taken: 0 } }
    fn returns(&self) -> &Returns { unsafe { self.block.as_ref() } }
    fn ptr(&self) -> *mut u8 { self.returns().umem.ptr }
}
impl Drop for Umem {
    fn drop(&mut self) {
        if self.returns().count.leave(self.taken) { drop(unsafe { Box::from_raw(self.block.as_ptr()) }); }
    }
}

struct Ring<T: Copy> { map: Mapping, offsets: RingOffset, size: u32, _entry: PhantomData<T> }
impl<T: Copy> Ring<T> {
    fn new(fd: RawFd, page: libc::off64_t, offsets: RingOffset, size: u32) -> io::Result<Self> {
        if !size.is_power_of_two() || size > (1 << 30) { return Err(invalid("invalid ring size")); }
        let desc = usize::try_from(offsets.desc).map_err(|_| invalid("ring offset overflow"))?;
        let entries_len = (size as usize).checked_mul(size_of::<T>()).ok_or_else(|| invalid("ring length overflow"))?;
        let len = desc.checked_add(entries_len).filter(|&n| n <= isize::MAX as usize).ok_or_else(|| invalid("ring length overflow"))?;
        let mut regions = vec![(desc, len)];
        for off in [offsets.producer, offsets.consumer, offsets.flags] {
            let start = usize::try_from(off).map_err(|_| invalid("ring offset overflow"))?;
            let end = start.checked_add(4).ok_or_else(|| invalid("ring offset overflow"))?;
            if start % align_of::<AtomicU32>() != 0 || end > len { return Err(invalid("invalid ring control offset")); }
            regions.push((start, end));
        }
        if desc % align_of::<T>() != 0 { return Err(invalid("unaligned ring descriptors")); }
        regions.sort_unstable();
        if regions.windows(2).any(|r| r[0].1 > r[1].0) { return Err(invalid("overlapping ring offsets")); }
        Ok(Self { map: Mapping::new(fd, page, len)?, offsets, size, _entry: PhantomData })
    }
    fn control(&self, off: u64) -> &AtomicU32 { unsafe { &*self.map.ptr.add(off as usize).cast::<AtomicU32>() } }
    fn indices(&self) -> io::Result<(u32, u32)> {
        let (p, c) = (self.control(self.offsets.producer).load(Ordering::Acquire), self.control(self.offsets.consumer).load(Ordering::Acquire));
        if p.wrapping_sub(c) > self.size { return Err(corrupt("invalid ring indices")); }
        Ok((p, c))
    }
    fn peek(&self) -> io::Result<Option<T>> {
        let (p, c) = self.indices()?;
        Ok((p != c).then(|| unsafe { ptr::read_volatile(self.slot(c)) }))
    }
    fn slot(&self, index: u32) -> *mut T {
        unsafe { self.map.ptr.add(self.offsets.desc as usize).cast::<T>().add((index & (self.size - 1)) as usize) }
    }
    fn consume(&mut self) {
        let c = self.control(self.offsets.consumer).load(Ordering::Relaxed);
        self.control(self.offsets.consumer).store(c.wrapping_add(1), Ordering::Release);
    }
    fn has_space(&self) -> io::Result<bool> { let (p, c) = self.indices()?; Ok(p.wrapping_sub(c) < self.size) }
    fn push(&mut self, value: T) -> io::Result<bool> {
        let (p, c) = self.indices()?;
        if p.wrapping_sub(c) == self.size { return Ok(false); }
        unsafe { ptr::write_volatile(self.slot(p), value); }
        self.control(self.offsets.producer).store(p.wrapping_add(1), Ordering::Release);
        Ok(true)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Frame { Rx, RxValidated, Held, Free, Tx, Completed }

struct Backlog { next: u32, end: u32 }
impl Backlog {
    fn snapshot<T: Copy>(ring: &Ring<T>) -> io::Result<Self> {
        let (end, next) = ring.indices()?;
        Ok(Self { next, end })
    }
}

/// One copy-mode AF_XDP socket on one queue, with UMEM and XSK rings.
pub struct AfXdp {
    // Drop order: close socket before unmapping rings/UMEM.
    fd: OwnedFd,
    rx: Ring<Descriptor>,
    tx: Ring<Descriptor>,
    fill: Ring<u64>,
    completion: Ring<u64>,
    umem: Umem,
    config: Config,
    frames: Vec<Frame>,
    free: Vec<u32>,
    rx_posted: u32,
    poisoned: bool,
    rx_backlog: Option<Backlog>,
    completion_backlog: Option<Backlog>,
    _not_send_sync: PhantomData<Rc<()>>,
}

fn set_option<T>(fd: RawFd, opt: i32, val: &T) -> io::Result<()> {
    if unsafe { libc::setsockopt(fd, SOL_XDP, opt, (val as *const T).cast(), size_of::<T>() as libc::socklen_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl AfXdp {
    pub fn new(config: Config) -> io::Result<Self> {
        let len = config.validate()?;
        let umem = Umem::new(Mapping::new(-1, 0, len)?, config.frame_count);
        let raw = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 { return Err(io::Error::last_os_error()); }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_option(raw, 4, &UmemReg { addr: umem.ptr() as u64, len: len as u64, chunk_size: config.frame_size, headroom: config.headroom, flags: 0, metadata_len: 0 })?;
        let fill_size = config.ring_size * 2;
        for opt in [2, 3, 6] { set_option(raw, opt, &config.ring_size)?; }
        set_option(raw, 5, &fill_size)?;
        let (mut offsets, mut size) = (Offsets::default(), size_of::<Offsets>() as libc::socklen_t);
        if unsafe { libc::getsockopt(raw, SOL_XDP, 1, (&mut offsets as *mut Offsets).cast(), &mut size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if size as usize != size_of::<Offsets>() { return Err(invalid("unsupported AF_XDP offsets ABI")); }
        let (rx, tx, fill, completion) = (
            Ring::new(raw, 0, offsets.rx, config.ring_size)?,
            Ring::new(raw, 0x8000_0000, offsets.tx, config.ring_size)?,
            Ring::new(raw, 0x1_0000_0000, offsets.fill, fill_size)?,
            Ring::new(raw, 0x1_8000_0000, offsets.completion, config.ring_size)?,
        );
        let addr = SockAddr { family: libc::AF_XDP as u16, flags: 2, ifindex: config.ifindex, queue: config.queue_id, shared_fd: 0 };
        if unsafe { libc::bind(raw, (&addr as *const SockAddr).cast(), size_of::<SockAddr>() as libc::socklen_t) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut frames = vec![Frame::Free; config.frame_count as usize];
        frames[..config.ring_size as usize].fill(Frame::Rx);
        let mut adapter = Self {
            fd, rx, tx, fill, completion, umem, config, frames,
            free: (config.ring_size..config.frame_count).collect(),
            rx_posted: config.ring_size,
            poisoned: false, rx_backlog: None, completion_backlog: None, _not_send_sync: PhantomData,
        };
        for index in 0..config.ring_size {
            adapter.fill.push(u64::from(index) * u64::from(config.frame_size))?;
        }
        Ok(adapter)
    }

    fn data_offset(&self) -> u32 { self.config.headroom + KERNEL_HEADROOM }

    fn guard_poison<T>(&mut self, res: io::Result<T>) -> io::Result<T> {
        if res.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::InvalidData) {
            self.poisoned = true;
        }
        res
    }

    fn frame(&self, addr: u64, len: u32) -> io::Result<(usize, usize)> {
        let size = u64::from(self.config.frame_size);
        let index = usize::try_from(addr / size).map_err(|_| corrupt("frame index overflow"))?;
        let offset = addr % size;
        if index >= self.frames.len() || offset < u64::from(self.data_offset()) || len == 0
            || len > self.config.mtu + 14 || offset + u64::from(len) > size
        {
            return Err(corrupt("invalid packet descriptor"));
        }
        Ok((index, addr as usize))
    }

    fn service(&mut self) -> io::Result<()> {
        if self.poisoned { return Err(corrupt("AF_XDP adapter poisoned")); }
        if let Err(e) = self.take_returns().and_then(|()| self.reclaim()).and_then(|()| self.refill_rx()) {
            self.poisoned = true;
            return Err(e);
        }
        self.kick()
    }

    fn refill_rx(&mut self) -> io::Result<()> {
        while self.rx_posted < self.config.ring_size {
            let Some(&index) = self.free.last() else { break; };
            if !self.fill.push(u64::from(index) * u64::from(self.config.frame_size))? {
                break;
            }
            self.free.pop();
            self.frames[index as usize] = Frame::Rx;
            self.rx_posted += 1;
        }
        Ok(())
    }

    fn reclaim(&mut self) -> io::Result<()> {
        if self.completion_backlog.is_none() {
            self.completion_backlog = Some(Backlog::snapshot(&self.completion)?);
        }
        self.completion.indices()?;
        let mut budget = COMPLETION_BUDGET;
        while budget != 0 {
            let bl = self.completion_backlog.as_ref().unwrap();
            if bl.next == bl.end { break; }
            let addr = unsafe { ptr::read_volatile(self.completion.slot(bl.next)) };
            let (index, _) = self.frame(addr, 1)?;
            if self.frames[index] != Frame::Tx || addr % u64::from(self.config.frame_size) != u64::from(self.data_offset()) {
                return Err(corrupt("invalid TX completion ownership"));
            }
            self.frames[index] = Frame::Completed;
            let bl = self.completion_backlog.as_mut().unwrap();
            bl.next = bl.next.wrapping_add(1);
            budget -= 1;
        }
        let end = self.completion_backlog.as_ref().unwrap().end;
        if self.completion_backlog.as_ref().unwrap().next != end { return Ok(()); }
        while budget != 0 {
            if self.completion.indices()?.1 == end { break; }
            let addr = self.completion.peek()?.unwrap();
            let index = (addr / u64::from(self.config.frame_size)) as usize;
            self.completion.consume();
            self.frames[index] = Frame::Free;
            self.free.push(index as u32);
            budget -= 1;
        }
        if self.completion.indices()?.1 == end { self.completion_backlog = None; }
        Ok(())
    }

    fn take_returns(&mut self) -> io::Result<()> {
        let returns = self.umem.returns();
        let mut idx = returns.take();
        while idx != NO_FRAME {
            match self.frames.get_mut(idx as usize) {
                Some(f @ Frame::Held) => *f = Frame::Free,
                _ => return Err(corrupt("invalid returned frame")),
            }
            self.free.push(idx);
            idx = returns.next[idx as usize].load(Ordering::Relaxed);
        }
        Ok(())
    }

    fn kick(&self) -> io::Result<()> {
        if unsafe { libc::sendto(self.fd.as_raw_fd(), ptr::null(), 0, libc::MSG_DONTWAIT, ptr::null(), 0) } < 0 {
            let err = io::Error::last_os_error();
            // ENETDOWN: the interface is down (xsk_check_common); one that is gone gives ENXIO.
            if !matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS | libc::EBUSY | libc::ENETDOWN)) {
                return Err(err);
            }
        }
        Ok(())
    }

    fn next_rx(&mut self) -> io::Result<Option<(Descriptor, usize, usize)>> {
        if self.rx_backlog.is_none() { self.rx_backlog = Some(Backlog::snapshot(&self.rx)?); }
        self.rx.indices()?;
        for _ in 0..RX_VALIDATION_BUDGET {
            let bl = self.rx_backlog.as_ref().unwrap();
            if bl.next == bl.end { break; }
            let desc = unsafe { ptr::read_volatile(self.rx.slot(bl.next)) };
            if desc.options != 0 { return Err(corrupt("unsupported RX descriptor options")); }
            let (index, _) = self.frame(desc.addr, desc.len)?;
            if self.frames[index] != Frame::Rx { return Err(corrupt("invalid or duplicate RX ownership")); }
            self.frames[index] = Frame::RxValidated;
            let bl = self.rx_backlog.as_mut().unwrap();
            bl.next = bl.next.wrapping_add(1);
        }
        let bl = self.rx_backlog.as_ref().unwrap();
        if bl.next != bl.end { return Ok(None); }
        if self.rx.indices()?.1 == bl.end {
            self.rx_backlog = None;
            return Ok(None);
        }
        let desc = self.rx.peek()?.unwrap();
        let (index, offset) = self.frame(desc.addr, desc.len)?;
        if !self.fill.has_space()? { return Err(corrupt("RX refill ring unexpectedly full")); }
        Ok(Some((desc, index, offset)))
    }

    fn consume_rx(&mut self) -> io::Result<()> {
        self.rx.consume();
        if self.rx.indices()?.1 == self.rx_backlog.as_ref().unwrap().end { self.rx_backlog = None; }
        Ok(())
    }

    fn receive_one(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let Some((desc, index, offset)) = self.next_rx()? else { return Ok(None); };
        let len = desc.len as usize;
        let result = if out.len() < len {
            Err(invalid("receive buffer too short"))
        } else {
            unsafe { ptr::copy_nonoverlapping(self.umem.ptr().add(offset), out.as_mut_ptr(), len); }
            Ok(Some(len))
        };
        self.fill.push(index as u64 * u64::from(self.config.frame_size))?;
        self.frames[index] = Frame::Rx;
        self.consume_rx()?;
        result
    }

    fn receive_held(&mut self) -> io::Result<Option<RxFrame>> {
        let Some((desc, index, offset)) = self.next_rx()? else { return Ok(None); };
        self.consume_rx()?;
        self.frames[index] = Frame::Held;
        if let Some(&refill) = self.free.last()
            && self.fill.push(u64::from(refill) * u64::from(self.config.frame_size))?
        {
            self.free.pop();
            self.frames[refill as usize] = Frame::Rx;
        } else {
            debug_assert!(self.rx_posted > 0);
            self.rx_posted -= 1;
        }
        self.umem.taken += 1;
        Ok(Some(unsafe {
            RxFrame::from_raw_parts(
                NonNull::new(self.umem.ptr().add(offset)).unwrap(),
                desc.len, self.config.frame_size, &UMEM_FRAME, self.umem.block.as_ptr().cast(), index,
            )
        }))
    }

    fn transmit_one(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.transmit_parts(&TxPacket { header: packet, payload: &[] }, packet.len())
    }

    fn transmit_parts(&mut self, packet: &TxPacket<'_>, total: usize) -> io::Result<TxOutcome> {
        if total > self.max_packet_len().unwrap() { return Err(io::Error::from_raw_os_error(libc::EMSGSIZE)); }
        if total == 0 { return Err(invalid("invalid transmit length")); }
        if !self.tx.has_space()? { return Ok(TxOutcome::WouldBlock); }
        let Some(&index) = self.free.last() else { return Ok(TxOutcome::WouldBlock); };
        let addr = u64::from(index) * u64::from(self.config.frame_size) + u64::from(self.data_offset());
        unsafe {
            let mut off = 0usize;
            let base = self.umem.ptr().add(addr as usize);
            for bytes in std::iter::once(packet.header).chain(packet.payload.iter().map(|p| p.bytes())) {
                if !bytes.is_empty() {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(off), bytes.len());
                    off += bytes.len();
                }
            }
            debug_assert_eq!(off, total);
        }
        if !self.tx.push(Descriptor { addr, len: total as u32, options: 0 })? {
            return Ok(TxOutcome::WouldBlock);
        }
        self.free.pop();
        self.frames[index as usize] = Frame::Tx;
        let _ = self.kick();
        Ok(TxOutcome::Submitted)
    }
}

impl AsRawFd for AfXdp {
    fn as_raw_fd(&self) -> RawFd { self.fd.as_raw_fd() }
}

impl PacketIo for AfXdp {
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> { ntcp_io::linux::local_ip_mtu(self.config.ifindex) }
    fn max_packet_len(&self) -> Option<usize> { Some((self.config.mtu + 14) as usize) }
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn rx_frame_budget(&self) -> Option<usize> { Some((self.config.frame_count - 2 * self.config.ring_size) as usize) }
    fn rx_frame_truesize(&self) -> Option<u32> { Some(self.config.frame_size) }
    fn rx_frames_outstanding(&self) -> Option<usize> { Some((self.umem.taken - self.umem.returns().count.released()) as usize) }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.service()?;
        let res = self.receive_one(out);
        self.guard_poison(res)
    }

    fn receive_frame(&mut self, _scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        self.service()?;
        let res = self.receive_held();
        match self.guard_poison(res)? {
            None => Ok(None),
            Some(held) => {
                let len = held.len();
                *frame = Some(held);
                Ok(Some(ReceivedPacket { len, ..Default::default() }))
            }
        }
    }
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        let (mut stats, mut size) = (XdpStatistics::default(), size_of::<XdpStatistics>() as libc::socklen_t);
        if unsafe { libc::getsockopt(self.fd.as_raw_fd(), SOL_XDP, XDP_STATISTICS, (&mut stats as *mut XdpStatistics).cast(), &mut size) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(DeviceCounters { rx_nombuf: stats.rx_fill_ring_empty_descs, rx_missed: Measurement::Measured(stats.rx_dropped + stats.rx_ring_full), tx_nombuf: 0 })
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if packet.len() > self.max_packet_len().unwrap() {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        self.service()?;
        let res = self.transmit_one(packet);
        self.guard_poison(res)
    }

    fn transmit_packet(&mut self, packet: &TxPacket<'_>, req: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        let total = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        if req.ipv4_checksum_offload || req.segmentation.is_some() || req.tcp_checksum_offload || req.when.is_some() {
            return Err(TransmitError::Unsupported);
        }
        if let Some(ts) = req.timestamp {
            return Err(if !ts.software && !ts.hardware { TransmitError::InvalidInput } else { TransmitError::Unsupported });
        }
        if total > self.max_packet_len().unwrap() {
            return Err(TransmitError::Other(io::Error::from_raw_os_error(libc::EMSGSIZE)));
        }
        self.service().map_err(TransmitError::Other)?;
        let res = self.transmit_parts(packet, total);
        self.guard_poison(res).map_err(TransmitError::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ntcp_io::{
        ChunkSlice, ClockDescriptor, ClockDomain, Payload, PayloadSlice, TcpSegmentationRequest,
        TimestampUnit, TransmitTime, TxChunk, TxPart, TxTimestampRequest,
    };

    fn config() -> Config { Config { ifindex: 1, queue_id: 0, frame_size: 4096, frame_count: 8, ring_size: 4, headroom: 32, mtu: 1500 } }
    fn ring<T: Copy>(size: u32) -> Ring<T> { Ring::new(-1, 0, RingOffset { producer: 0, consumer: 4, flags: 8, desc: 16 }, size).unwrap() }
    fn adapter() -> AfXdp { adapter_with_config(config()) }
    fn large_adapter() -> AfXdp { adapter_with_config(Config { ring_size: 128, frame_count: 256, ..config() }) }
    fn frame_adapter() -> AfXdp { adapter_with_config(Config { frame_count: 8, ring_size: 2, ..config() }) }

    fn adapter_with_config(config: Config) -> AfXdp {
        let len = config.validate().unwrap();
        let umem = Umem::new(Mapping::new(-1, 0, len).unwrap(), config.frame_count);
        let raw = if cfg!(miri) {
            unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) }
        } else {
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) }
        };
        assert!(raw >= 0);
        AfXdp {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
            rx: ring(config.ring_size), tx: ring(config.ring_size),
            fill: ring(2 * config.ring_size), completion: ring(config.ring_size),
            umem, config,
            frames: (0..config.frame_count).map(|i| if i < config.ring_size { Frame::Rx } else { Frame::Free }).collect(),
            free: (config.ring_size..config.frame_count).collect(),
            rx_posted: config.ring_size,
            poisoned: false, rx_backlog: None, completion_backlog: None, _not_send_sync: PhantomData,
        }
    }

    fn wakeup_peer(a: &mut AfXdp) -> OwnedFd {
        let mut pair = [-1; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, pair.as_mut_ptr()) }, 0);
        a.fd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        unsafe { OwnedFd::from_raw_fd(pair[1]) }
    }
    fn inject(a: &mut AfXdp, index: u32, pkt: &[u8]) {
        let addr = index as usize * a.config.frame_size as usize + a.data_offset() as usize;
        unsafe { ptr::copy_nonoverlapping(pkt.as_ptr(), a.umem.ptr().add(addr), pkt.len()) };
        assert!(a.rx.push(Descriptor { addr: addr as u64, len: pkt.len() as u32, options: 0 }).unwrap());
    }
    fn fill_frames(a: &mut AfXdp) -> Vec<u64> {
        let mut out = Vec::new();
        while let Some(addr) = a.fill.peek().unwrap() {
            out.push(addr / u64::from(a.config.frame_size));
            a.fill.consume();
        }
        out
    }

    #[test]
    fn held_frames_refill_exhaustion_and_survivor_drop() {
        let mut a = frame_adapter();
        assert_eq!((a.rx_frame_budget(), a.rx_frames_outstanding()), (Some(4), Some(0)));
        inject(&mut a, 0, &[42; 100]);
        let frame = a.receive_held().unwrap().unwrap();
        assert_eq!((frame.as_slice(), frame.as_ptr(), frame.truesize(), frame.is_heap()),
            (&[42; 100][..], a.umem.ptr().wrapping_add(a.data_offset() as usize).cast_const(), 4096, false));
        assert_eq!(a.rx_frame_truesize(), Some(4096));
        assert!(a.frames[0] == Frame::Held && fill_frames(&mut a) == [7] && a.frames[7] == Frame::Rx);
        assert_eq!((&a.free[..], a.rx_frames_outstanding()), (&[2, 3, 4, 5, 6][..], Some(1)));
        assert!(a.receive_held().unwrap().is_none());
        drop(frame);
        assert!(a.rx_frames_outstanding() == Some(0) && a.frames[0] == Frame::Held);
        a.take_returns().unwrap();
        assert!(a.frames[0] == Frame::Free && a.free == [2, 3, 4, 5, 6, 0]);
        a.take_returns().unwrap();
        assert_eq!(a.free.len(), 6);

        let (mut a, mut held, mut posted) = (frame_adapter(), Vec::new(), vec![0u32, 1]);
        for round in 0..8u8 {
            let idx = posted.remove(0);
            inject(&mut a, idx, &[round; 64]);
            let f = a.receive_held().unwrap().unwrap();
            assert_eq!(f.as_slice(), &[round; 64]);
            held.push(f);
            posted.extend(fill_frames(&mut a).into_iter().map(|f| f as u32));
        }
        assert!(posted.is_empty() && a.free.is_empty() && a.rx_posted == 0 && a.frames.iter().all(|f| *f == Frame::Held));
        assert_eq!((a.rx_frames_outstanding(), a.transmit_one(&[1; 64]).unwrap()), (Some(8), TxOutcome::WouldBlock));
        let last = held.pop().unwrap();
        std::thread::spawn(move || drop(held)).join().unwrap();
        assert_eq!(a.rx_frames_outstanding(), Some(1));
        let still = (last.as_ptr() as usize - a.umem.ptr() as usize) / 4096;
        let _peer = if !cfg!(miri) {
            let peer = wakeup_peer(&mut a);
            a.service().unwrap();
            Some(peer)
        } else {
            a.take_returns().unwrap();
            a.refill_rx().unwrap();
            None
        };
        let refilled = fill_frames(&mut a);
        assert_eq!((refilled.len(), a.rx_posted, a.free.len()), (2, 2, 5));
        assert!(refilled.iter().all(|&idx| a.frames[idx as usize] == Frame::Rx));
        assert!(!a.free.contains(&(still as u32)) && a.frames[still] == Frame::Held && last.as_slice() == &[7; 64]);
        // Recovered fill ring must be able to receive fresh frames again.
        inject(&mut a, refilled[0] as u32, &[0x55; 64]);
        let recovered = if !cfg!(miri) {
            let mut slot = None;
            assert_eq!(a.receive_frame(&mut [], &mut slot).unwrap().unwrap().len, 64);
            slot.unwrap()
        } else {
            a.receive_held().unwrap().unwrap()
        };
        assert_eq!(recovered.as_slice(), &[0x55; 64]);
        drop(recovered);

        let mut a = frame_adapter();
        inject(&mut a, 1, &[9; 1500]);
        inject(&mut a, 0, &[8; 60]);
        let (first, second) = (a.receive_held().unwrap().unwrap(), a.receive_held().unwrap().unwrap());
        drop(a);
        assert_eq!(first.as_slice(), &[9; 1500]);
        drop(first);
        assert_eq!(second.as_slice(), &[8; 60]);
        std::thread::spawn(move || drop(second)).join().unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn receive_frame_takes_releases_back_first() {
        let mut a = frame_adapter();
        let _peer = wakeup_peer(&mut a);
        let err = a.device_counters().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EOPNOTSUPP), "{err}");
        inject(&mut a, 0, &[5; 70]);
        let mut frame = None;
        let meta = a.receive_frame(&mut [], &mut frame).unwrap().unwrap();
        assert_eq!((meta.len, frame.as_ref().unwrap().as_slice()), (70, &[5; 70][..]));
        drop(frame.take());
        assert!(a.receive_frame(&mut [], &mut frame).unwrap().is_none() && frame.is_none());
        assert!(a.frames[0] == Frame::Free && a.free.contains(&0));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn device_counters_propagates_getsockopt_errors() {
        let mut a = frame_adapter();
        let err = a.device_counters().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EOPNOTSUPP), "{err}");
        let efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        assert!(efd >= 0);
        a.fd = unsafe { OwnedFd::from_raw_fd(efd) };
        let err = a.device_counters().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTSOCK), "{err}");
    }

    #[test]
    fn config_offsets_capacity_and_ring_wrap() {
        let mut a = adapter();
        a.config.ifindex = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        assert_ne!(a.config.ifindex, 0);
        assert_eq!(a.local_ip_mtu().unwrap(), ntcp_io::linux::local_ip_mtu(a.config.ifindex).unwrap());
        assert_eq!(a.max_packet_len(), Some(1514));
        let (before, free) = (a.tx.indices().unwrap(), a.free.clone());
        assert_eq!(a.transmit(&[0; 1515]).unwrap_err().raw_os_error(), Some(libc::EMSGSIZE));
        assert!(a.tx.indices().unwrap() == before && a.free == free && !a.poisoned);
        assert_eq!(adapter_with_config(Config { frame_size: 4096, mtu: 3500, ..config() }).max_packet_len(), Some(3514));

        assert!(config().validate().is_ok());
        for bad in [
            Config { ifindex: 0, ..config() }, Config { frame_count: 3, ..config() },
            Config { ring_size: 8, ..config() }, Config { ring_size: 0, ..config() },
            Config { headroom: u32::MAX, ..config() }, Config { mtu: u32::MAX, ..config() },
            Config { frame_size: 1024, ..config() },
        ] { assert!(bad.validate().is_err()); }
        let fits = Config { headroom: 0, mtu: 3826, ..config() };
        assert!(fits.validate().is_ok());
        let err = Config { mtu: 3827, ..fits }.validate().unwrap_err();
        assert!(err.kind() == io::ErrorKind::InvalidInput && err.to_string().contains("exceeds 3826"));
        assert!(Config { mtu: 3827, ..config() }.validate().unwrap_err().to_string().contains("exceeds 3794"));
        for off in [
            RingOffset { producer: 1, consumer: 4, flags: 8, desc: 16 },
            RingOffset { producer: 0, consumer: 0, flags: 8, desc: 16 },
            RingOffset { producer: 0, consumer: 4, flags: 8, desc: 17 },
            RingOffset { producer: u64::MAX, consumer: 4, flags: 8, desc: 16 },
            RingOffset { producer: 0, consumer: 4, flags: 8, desc: u64::MAX },
        ] { assert!(Ring::<u64>::new(-1, 0, off, 4).is_err()); }

        let mut r = ring::<u64>(4);
        r.control(r.offsets.producer).store(u32::MAX - 1, Ordering::Relaxed);
        r.control(r.offsets.consumer).store(u32::MAX - 1, Ordering::Relaxed);
        for n in 0..4 { assert!(r.push(n).unwrap()); }
        assert!(!r.push(99).unwrap());
        for n in 0..4 { assert_eq!(r.peek().unwrap(), Some(n)); r.consume(); }
        assert!(r.peek().unwrap().is_none() && r.push(10).unwrap());
        r.control(r.offsets.producer).store(100, Ordering::Relaxed);
        assert!(r.peek().is_err() && r.push(10).is_err());
    }

    #[test]
    fn rx_validation_corruption_and_poisoning() {
        let (mut a, pkt) = (adapter(), [42; 100]);
        inject(&mut a, 0, &pkt);
        assert!(a.receive_one(&mut [0; 99]).is_err() && a.rx.peek().unwrap().is_none() && a.fill.peek().unwrap() == Some(0));
        a.fill.consume();
        inject(&mut a, 0, &pkt);
        let mut out = [0; 128];
        assert_eq!((a.receive_one(&mut out).unwrap(), &out[..100]), (Some(100), &pkt[..]));
        assert_eq!(a.receive_one(&mut out).unwrap(), None);

        for short_buf in [false, true] {
            let mut a = adapter();
            let _peer = wakeup_peer(&mut a);
            inject(&mut a, 0, &[42; 64]);
            a.rx.push(Descriptor { addr: u64::from(a.data_offset()) + 1, len: 63, options: 0 }).unwrap();
            let mut out = vec![73; if short_buf { 1 } else { 64 }];
            assert_eq!(a.receive(&mut out).unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(out.iter().all(|&b| b == 73) && a.rx.indices().unwrap() == (2, 0) && a.fill.peek().unwrap().is_none() && a.poisoned);
            assert!(a.receive(&mut out).is_err() && a.transmit(&[1; 64]).is_err());
        }

        for duplicate in [false, true] {
            let mut a = large_adapter();
            let _peer = wakeup_peer(&mut a);
            for i in 0..RX_VALIDATION_BUDGET { inject(&mut a, i, &[42; 64]); }
            inject(&mut a, if duplicate { 0 } else { RX_VALIDATION_BUDGET }, &[42; 64]);
            let mut out = [73; 64];
            assert!(a.receive(&mut out).unwrap().is_none() && out == [73; 64] && a.fill.peek().unwrap().is_none() && a.rx.indices().unwrap() == (65, 0));
            assert!(a.frames[..64].iter().all(|f| *f == Frame::RxValidated) && a.frames[64] == Frame::Rx);
            if duplicate {
                assert_eq!(a.receive(&mut out).unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(a.poisoned && out == [73; 64] && a.fill.peek().unwrap().is_none());
            } else {
                for _ in 0..65 { assert_eq!((a.receive(&mut out).unwrap(), out), (Some(64), [42; 64])); a.fill.consume(); }
                assert!(a.rx_backlog.is_none());
                inject(&mut a, 0, &[17; 64]);
                assert_eq!((a.receive(&mut out).unwrap(), out), (Some(64), [17; 64]));
            }
        }

        for desc in [
            Descriptor { addr: u64::MAX, len: 1, options: 0 }, Descriptor { addr: 0, len: 10, options: 0 },
            Descriptor { addr: 4095, len: 2, options: 0 }, Descriptor { addr: 288, len: u32::MAX, options: 0 },
            Descriptor { addr: 288, len: 0, options: 0 }, Descriptor { addr: 288, len: 1, options: 1 },
            Descriptor { addr: 4 * 4096 + 288, len: 1, options: 0 },
        ] {
            let mut a = adapter();
            a.rx.push(desc).unwrap();
            let mut out = [73; 32];
            assert!(a.receive_one(&mut out).is_err() && out == [73; 32] && a.fill.peek().unwrap().is_none());
        }

        let mut a = adapter();
        inject(&mut a, 0, &[42; 64]);
        for i in 0..8 { a.fill.push(i % 4 * 4096).unwrap(); }
        let mut out = [17; 64];
        assert_eq!(a.receive_one(&mut out).unwrap_err().kind(), io::ErrorKind::InvalidData);
        a.fill.consume();
        a.rx.control(a.rx.offsets.producer).store(10, Ordering::Relaxed);
        assert!(a.receive_one(&mut out).is_err() && out == [17; 64]);
        a.rx.control(a.rx.offsets.producer).store(1, Ordering::Relaxed);
        a.fill.control(a.fill.offsets.consumer).store(100, Ordering::Relaxed);
        assert!(a.receive_one(&mut out).is_err() && out == [17; 64]);

        let mut a = adapter();
        for i in 0..4 { a.fill.push(i * 4096).unwrap(); }
        inject(&mut a, 0, &[42; 64]);
        assert_eq!((a.receive_one(&mut out).unwrap(), out, a.fill.indices().unwrap(), a.poisoned), (Some(64), [42; 64], (5, 0), false));
    }

    #[test]
    fn tx_backpressure_completions_and_drop() {
        let mut a = adapter();
        let (mut pkt, free0) = ([17; 64], a.free.clone());
        assert!(a.transmit_one(&[]).is_err() && a.transmit_one(&[0; 1515]).is_err() && a.free == free0);
        for _ in 0..4 { assert_eq!(a.transmit_one(&pkt).unwrap(), TxOutcome::Submitted); }
        let first = a.tx.peek().unwrap().unwrap();
        pkt.fill(99);
        assert_eq!(unsafe { std::slice::from_raw_parts(a.umem.ptr().add(first.addr as usize), 64) }, &[17; 64]);
        assert_eq!(a.transmit_one(&pkt).unwrap(), TxOutcome::WouldBlock);
        a.tx.consume();
        assert_eq!(a.transmit_one(&pkt).unwrap(), TxOutcome::WouldBlock);
        a.completion.push(first.addr).unwrap();
        a.reclaim().unwrap();
        assert_eq!((a.free.len(), a.transmit_one(&pkt).unwrap(), a.free.is_empty()), (1, TxOutcome::Submitted, true));

        let mut a = adapter();
        for _ in 0..4 { a.tx.push(Descriptor::default()).unwrap(); }
        let before = a.free.clone();
        assert_eq!((a.transmit_one(&[1; 64]).unwrap(), &a.free), (TxOutcome::WouldBlock, &before));

        for addr in [u64::MAX, 288, 4 * 4096 + 289, 4 * 4096] {
            let mut a = adapter();
            a.completion.push(addr).unwrap();
            let free = a.free.clone();
            assert!(a.service().is_err() && a.poisoned && a.free == free && a.service().is_err());
        }
        let mut a = adapter();
        a.transmit_one(&[1; 64]).unwrap();
        let addr = a.tx.peek().unwrap().unwrap().addr;
        a.completion.push(addr).unwrap();
        a.completion.push(addr).unwrap();
        assert!(a.reclaim().is_err() && a.free.len() == 3);

        let (mut a, mut dup) = (large_adapter(), 0);
        for i in 0..128 {
            assert_eq!(a.transmit_one(&[1; 64]).unwrap(), TxOutcome::Submitted);
            let desc = a.tx.peek().unwrap().unwrap();
            a.tx.consume();
            if i < COMPLETION_BUDGET { assert!(a.completion.push(desc.addr).unwrap()); dup = desc.addr; }
        }
        assert!(a.completion.push(dup).unwrap());
        a.reclaim().unwrap();
        assert!(a.free.is_empty() && a.frames[(dup / 4096) as usize] == Frame::Completed && a.completion.indices().unwrap() == (65, 0));
        assert_eq!((a.transmit_one(&[2; 64]).unwrap(), a.tx.peek().unwrap().is_none()), (TxOutcome::WouldBlock, true));
        assert_eq!(a.transmit(&[2; 64]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(a.poisoned && a.free.is_empty() && a.transmit(&[2; 64]).is_err());

        let mut a = adapter();
        let _peer = wakeup_peer(&mut a);
        for byte in 1..=12 {
            let free0 = a.free.len();
            assert_eq!(a.transmit(&[byte; 64]).unwrap(), TxOutcome::Submitted);
            let desc = a.tx.peek().unwrap().unwrap();
            let idx = (desc.addr / 4096) as usize;
            assert!(a.frames[idx] == Frame::Tx && unsafe { std::slice::from_raw_parts(a.umem.ptr().add(desc.addr as usize), 64) } == &[byte; 64]);
            a.tx.consume();
            a.completion.push(desc.addr).unwrap();
            a.service().unwrap();
            assert!(a.frames[idx] == Frame::Free && a.free.len() == free0 && a.completion_backlog.is_none());
        }

        let mut a = adapter();
        (a.config.frame_count, a.frames, a.completion) = (256, vec![Frame::Tx; 256], ring(128));
        a.free.clear();
        for i in 0..100 { a.completion.push(i * 4096 + 288).unwrap(); }
        a.reclaim().unwrap();
        assert!(a.free.is_empty() && a.completion.indices().unwrap() == (100, 0) && a.frames[..64].iter().all(|f| *f == Frame::Completed));
        for exp in [28, 92, 100] { a.reclaim().unwrap(); assert_eq!(a.free.len(), exp); }
        assert!(a.completion_backlog.is_none());

        let mut a = adapter();
        a.transmit_one(&[1; 64]).unwrap();
        inject(&mut a, 0, &[2; 64]);
        let mut pair = [-1; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) }, 0);
        a.fd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let peer = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        drop(a);
        let mut byte = 0u8;
        assert_eq!(unsafe { libc::recv(peer.as_raw_fd(), (&mut byte as *mut u8).cast(), 1, libc::MSG_DONTWAIT) }, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn transmit_packet_copies_parts_directly_into_umem_and_enforces_i8() {
        let mut a = adapter();
        let _peer = wakeup_peer(&mut a);
        let mut chunk = TxChunk::heap(64);
        chunk.append(b"XXchunk-bodyYY");
        let shared = Payload::from_vec(b"ZZshared-tailWW".to_vec());
        let parts = [
            TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 2..12).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 4..4).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 2..13).unwrap()),
        ];
        let packet = TxPacket { header: b"ETH:", payload: &parts };
        let free0 = a.free.len();

        for (pkt, exp) in [
            (packet, &b"ETH:chunk-bodyshared-tail"[..]),
            (TxPacket { header: &[], payload: &[TxPart::Shared(PayloadSlice::new(&shared, 2..8).unwrap())] }, &b"shared"[..]),
        ] {
            assert_eq!(a.transmit_packet(&pkt, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
            let desc = a.tx.peek().unwrap().unwrap();
            let idx = (desc.addr / u64::from(a.config.frame_size)) as usize;
            assert_eq!((desc.len as usize, desc.options, desc.addr % u64::from(a.config.frame_size)), (exp.len(), 0, u64::from(a.data_offset())));
            assert_eq!(unsafe { std::slice::from_raw_parts(a.umem.ptr().add(desc.addr as usize), desc.len as usize) }, exp);
            a.tx.consume();
            a.completion.push(desc.addr).unwrap();
            a.service().unwrap();
            assert!(a.frames[idx] == Frame::Free && a.free.len() == free0);
        }

        let empty = TxPacket { header: &[], payload: &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap())] };
        assert!(matches!(a.transmit_packet(&empty, TransmitRequest::default()), Err(TransmitError::Other(e)) if e.kind() == io::ErrorKind::InvalidInput));
        let big = Payload::from_vec(vec![0xAB; 1500]);
        let oversize = TxPacket { header: &[0u8; 15], payload: &[TxPart::Shared(PayloadSlice::new(&big, 0..1500).unwrap())] };
        let (tx0, free_snap) = (a.tx.indices().unwrap(), a.free.clone());
        assert!(matches!(a.transmit_packet(&oversize, TransmitRequest::default()), Err(TransmitError::Other(e)) if e.raw_os_error() == Some(libc::EMSGSIZE)));
        assert!(a.tx.indices().unwrap() == tx0 && a.free == free_snap && !a.poisoned);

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
        ] { assert!(matches!(a.transmit_packet(&packet, req), Err(TransmitError::Unsupported))); }
        assert!(matches!(a.transmit_packet(&packet, TransmitRequest { timestamp: empty_ts, ..Default::default() }), Err(TransmitError::InvalidInput)));
        assert!(a.tx.peek().unwrap().is_none() && a.free.len() == free0);

        for _ in 0..free0 { assert_eq!(a.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::Submitted); }
        assert_eq!(a.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::WouldBlock);
        a.poisoned = true;
        assert!(matches!(a.transmit_packet(&packet, TransmitRequest::default()), Err(TransmitError::Other(e)) if e.kind() == io::ErrorKind::InvalidData));
    }
}
