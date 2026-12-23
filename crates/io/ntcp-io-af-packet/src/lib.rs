#![cfg(target_os = "linux")]

mod timestamp;
mod vnet;
use ntcp_io::linux::{received, retry_later, transmitted};
use ntcp_io::{
    FastPathTxFlags, PacketIo, PacketLayer, PacketTimestamps, ReceivedPacket, RxBurstSlot, RxFrame,
    TimestampCapabilities, TransmitError, TransmitRequest, TxOutcome, TxPacket,
    TxTimestampCompletion, TxTimestampRequest,
};
use std::{
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
    ptr::NonNull,
};
pub use timestamp::TimestampConfig;
use timestamp::{Control, State};

const BURST_MAX: usize = 32;
const BURST_TX_CAP: usize = 32;
const DEFAULT_BURST_SLOT_CAP: usize = 2048;
const MAX_BURST_MTU: u32 = 9200;
const ETHERNET_VLAN_OVERHEAD: usize = 18;
const MAX_BURST_SKIP_ROUNDS: usize = 4;

fn burst_slot_cap_for_mtu(mtu: Option<u32>) -> usize {
    let Some(mtu) = mtu else { return 0; };
    if mtu == 0 || mtu > MAX_BURST_MTU { return 0; }
    let needed = (mtu as usize).saturating_add(ETHERNET_VLAN_OVERHEAD);
    if needed <= DEFAULT_BURST_SLOT_CAP { DEFAULT_BURST_SLOT_CAP } else { (needed + 63) & !63 }
}

fn set_sockopt<T>(fd: RawFd, level: i32, opt: i32, val: &T) -> io::Result<()> {
    if unsafe { libc::setsockopt(fd, level, opt, (val as *const T).cast(), std::mem::size_of_val(val) as libc::socklen_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn filter_rx_timestamps(cfg: TimestampConfig, mut ts: PacketTimestamps) -> PacketTimestamps {
    if !cfg.rx_software { ts.software = None; }
    if !cfg.rx_hardware { ts.hardware = None; }
    ts
}

// Raw-pointer heap slab so borrowed RxBurstSlot pointers across `&mut AfPacket` never alias `&mut [u8]`.
struct RxSlab { ptr: NonNull<u8>, len: usize }
unsafe impl Send for RxSlab {}
impl RxSlab {
    fn new(len: usize) -> Self {
        assert!(len > 0);
        let raw = Box::into_raw(vec![0u8; len].into_boxed_slice()).cast::<u8>();
        Self { ptr: unsafe { NonNull::new_unchecked(raw) }, len }
    }
}
impl Drop for RxSlab {
    fn drop(&mut self) {
        unsafe { drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len))); }
    }
}

struct AfPacketBurst {
    slot_cap: usize,
    rx_slab: RxSlab,
    rx_controls: Box<[Control]>,
    rx_iovs: Box<[libc::iovec]>,
    rx_mmsgs: Box<[libc::mmsghdr]>,
    rx_slot_buf_idx: [u8; BURST_MAX],
    rx_slot_len: [u16; BURST_MAX],
    rx_slot_ts: [PacketTimestamps; BURST_MAX],
    rx_slot_promoted: [bool; BURST_MAX],
    rx_active_count: usize,
    tx_data: Box<[u8]>,
    tx_len: [u16; BURST_TX_CAP],
    tx_iovs: Box<[libc::iovec]>,
    tx_mmsgs: Box<[libc::mmsghdr]>,
    tx_head: usize,
    tx_tail: usize,
}

impl AfPacketBurst {
    fn new(slot_cap: usize) -> Self {
        assert!(slot_cap >= DEFAULT_BURST_SLOT_CAP && slot_cap <= usize::from(u16::MAX));
        let empty_iov = libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 };
        let empty_mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
        Self {
            slot_cap,
            rx_slab: RxSlab::new(BURST_MAX * slot_cap),
            rx_controls: vec![Control::new(); BURST_MAX].into_boxed_slice(),
            rx_iovs: vec![empty_iov; BURST_MAX].into_boxed_slice(),
            rx_mmsgs: vec![empty_mmsg; BURST_MAX].into_boxed_slice(),
            rx_slot_buf_idx: [0; BURST_MAX],
            rx_slot_len: [0; BURST_MAX],
            rx_slot_ts: [PacketTimestamps::default(); BURST_MAX],
            rx_slot_promoted: [false; BURST_MAX],
            rx_active_count: 0,
            tx_data: vec![0u8; BURST_TX_CAP * slot_cap].into_boxed_slice(),
            tx_len: [0; BURST_TX_CAP],
            tx_iovs: vec![empty_iov; BURST_TX_CAP].into_boxed_slice(),
            tx_mmsgs: vec![empty_mmsg; BURST_TX_CAP].into_boxed_slice(),
            tx_head: 0,
            tx_tail: 0,
        }
    }

    fn reset_tx_if_empty(&mut self) -> usize {
        if self.tx_head == self.tx_tail {
            (self.tx_head, self.tx_tail) = (0, 0);
            0
        } else {
            self.tx_tail - self.tx_head
        }
    }

    fn compact_tx(&mut self) {
        if self.tx_head == 0 { return; }
        let rem = self.reset_tx_if_empty();
        if rem == 0 { return; }
        self.tx_data.copy_within(self.tx_head * self.slot_cap..self.tx_tail * self.slot_cap, 0);
        self.tx_len.copy_within(self.tx_head..self.tx_tail, 0);
        (self.tx_head, self.tx_tail) = (0, rem);
    }

    #[allow(clippy::unnecessary_cast)]
    fn flush_tx(&mut self, fd: RawFd, wait: &mut bool) -> io::Result<usize> {
        let pending = self.tx_tail - self.tx_head;
        if pending == 0 { return Ok(0); }
        let (slot_cap, data_base) = (self.slot_cap, self.tx_data.as_mut_ptr());
        for i in self.tx_head..self.tx_tail {
            self.tx_iovs[i] = libc::iovec { iov_base: unsafe { data_base.add(i * slot_cap) }.cast(), iov_len: usize::from(self.tx_len[i]) };
            let mut mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
            mmsg.msg_hdr.msg_iov = unsafe { self.tx_iovs.as_mut_ptr().add(i) };
            mmsg.msg_hdr.msg_iovlen = 1 as _;
            self.tx_mmsgs[i] = mmsg;
        }
        let sent = unsafe {
            libc::sendmmsg(fd, self.tx_mmsgs.as_mut_ptr().add(self.tx_head), pending as libc::c_uint, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            *wait = retry_later(&err);
            if *wait || matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) { return Ok(pending); }
            if err.raw_os_error() == Some(libc::EMSGSIZE) {
                self.tx_head += 1;
                self.reset_tx_if_empty();
            }
            return Err(err);
        }
        let sent = (sent as usize).min(pending);
        for i in self.tx_head..self.tx_head + sent {
            if self.tx_mmsgs[i].msg_len as usize != usize::from(self.tx_len[i]) {
                self.tx_head = i + 1;
                self.reset_tx_if_empty();
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short packet write"));
            }
        }
        self.tx_head += sent;
        // What stopped a partial send shows in the next one.
        if sent < pending { *wait = false; }
        Ok(self.reset_tx_if_empty())
    }
}

pub struct AfPacket {
    fd: OwnedFd,
    ifindex: u32,
    timestamps: Option<State>,
    packet_mark: u32,
    vnet_header: bool,
    burst_slot_cap: usize,
    burst: Option<Box<AfPacketBurst>>,
    link_down: bool,
    tx_retry_later: bool,
}

impl AfPacket {
    pub fn enable_receive_aggregation(&mut self) -> io::Result<()> {
        if self.vnet_header { return Ok(()); }
        if !self.drain_staged_before_direct()? { return Err(io::Error::from(io::ErrorKind::WouldBlock)); }
        set_sockopt(self.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_VNET_HDR, &1i32)?;
        self.vnet_header = true;
        self.burst = None;
        Ok(())
    }

    pub fn bind(ifindex: u32, protocol: u16) -> io::Result<Self> {
        if protocol == libc::ETH_P_ALL as u16 { Self::bind_filtered(ifindex, None) } else { Self::bind_protocols(ifindex, &[protocol]) }
    }

    pub fn bind_protocols(ifindex: u32, protocols: &[u16]) -> io::Result<Self> {
        if protocols.is_empty() || protocols.len() > 8 || protocols.iter().any(|&p| p == 0 || p == libc::ETH_P_ALL as u16) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index or protocol"));
        }
        Self::bind_filtered(ifindex, Some(protocols))
    }

    fn bind_filtered(ifindex: u32, protocols: Option<&[u16]>) -> io::Result<Self> {
        if ifindex == 0 || ifindex > i32::MAX as u32 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index or protocol"));
        }
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        if unsafe { libc::if_indextoname(ifindex, req.ifr_name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        let probe = socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        if unsafe { libc::ioctl(probe.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { req.ifr_ifru.ifru_hwaddr.sa_family } != libc::ARPHRD_ETHER {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface is not Ethernet"));
        }
        let fd = socket(libc::AF_PACKET, libc::SOCK_RAW, 0)?;
        set_sockopt(fd.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_AUXDATA, &1i32)?;
        if let Some(protocols) = protocols {
            let stmt = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter { code: code as u16, jt, jf, k };
            let count = protocols.len() as u8;
            let mut insns = Vec::with_capacity(protocols.len() + 5);
            insns.push(stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, (libc::SKF_AD_OFF + libc::SKF_AD_PKTTYPE) as u32, 0, 0));
            insns.push(stmt(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, libc::PACKET_OUTGOING as u32, count + 1, 0));
            insns.push(stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, (libc::SKF_AD_OFF + libc::SKF_AD_PROTOCOL) as u32, 0, 0));
            for (i, &p) in protocols.iter().enumerate() {
                insns.push(stmt(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, u32::from(p), count - i as u8, 0));
            }
            insns.push(stmt(libc::BPF_RET | libc::BPF_K, 0, 0, 0));
            insns.push(stmt(libc::BPF_RET | libc::BPF_K, u32::MAX, 0, 0));
            let filter = libc::sock_fprog { len: insns.len() as u16, filter: insns.as_mut_ptr() };
            set_sockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &filter)?;
        }
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        (addr.sll_family, addr.sll_protocol, addr.sll_ifindex) = (libc::AF_PACKET as u16, (libc::ETH_P_ALL as u16).to_be(), ifindex as i32);
        if unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_ll).cast(), std::mem::size_of_val(&addr) as libc::socklen_t) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let burst_slot_cap = burst_slot_cap_for_mtu(ntcp_io::linux::local_ip_mtu(ifindex).ok().flatten());
        Ok(Self { ifindex, fd, timestamps: None, packet_mark: 0, vnet_header: false, burst_slot_cap, burst: None, link_down: false, tx_retry_later: false })
    }

    pub fn enable_timestamps(&mut self, config: TimestampConfig) -> io::Result<()> {
        if self.timestamps.is_some() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "timestamps already configured"));
        }
        let (flags, state) = (config.flags()?, State::new(config)?);
        set_sockopt(self.as_raw_fd(), libc::SOL_SOCKET, libc::SO_TIMESTAMPING, &flags)?;
        self.timestamps = Some(state);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn from_test_fd(fd: OwnedFd, vnet_header: bool) -> Self {
        Self { fd, ifindex: 0, timestamps: None, packet_mark: 0, vnet_header, burst_slot_cap: DEFAULT_BURST_SLOT_CAP, burst: None, link_down: false, tx_retry_later: false }
    }

    // After a receive call that failed: nothing to receive, or the error that ends the device.
    // Linux tells of a link that goes down once, with ENETDOWN, then says only EAGAIN, also when
    // the interface is removed after that (packet_notifier in net/packet/af_packet.c). So until
    // the link is up again each empty receive asks with an empty send, which packet_snd refuses
    // once it has looked at the interface: ENXIO, it is gone; ENETDOWN, still down; EINVAL, up.
    fn received_nothing(&mut self) -> io::Result<()> {
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EAGAIN) if !self.link_down => return Ok(()),
            Some(libc::EAGAIN | libc::ENETDOWN) => {}
            _ => return Err(error),
        }
        unsafe { libc::send(self.as_raw_fd(), std::ptr::null(), 0, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        let error = io::Error::last_os_error();
        self.link_down = error.raw_os_error() == Some(libc::ENETDOWN);
        if error.raw_os_error() == Some(libc::ENXIO) { Err(error) } else { Ok(()) }
    }

    fn sent(&mut self, count: isize, length: usize) -> io::Result<TxOutcome> {
        if count < 0 { self.tx_retry_later = retry_later(&io::Error::last_os_error()); }
        transmitted(count, length)
    }

    #[inline]
    fn drain_staged_before_direct(&mut self) -> io::Result<bool> {
        if !self.burst.as_ref().is_some_and(|b| b.tx_tail > b.tx_head) { return Ok(true); }
        Ok(self.flush_fast_path_staged()? == 0)
    }

    fn send_controlled(&mut self, packet: &[u8], request: Option<TxTimestampRequest>) -> io::Result<TxOutcome> {
        self.send_controlled_packet(&TxPacket { header: packet, payload: &[] }, packet.len(), request)
    }

    #[allow(clippy::unnecessary_cast)]
    fn send_controlled_packet(&mut self, packet: &TxPacket<'_>, total: usize, request: Option<TxTimestampRequest>) -> io::Result<TxOutcome> {
        const STACK_IOVS: usize = 16;
        const MAX_IOVS: usize = 1024;
        let mut prepared = if let Some(req) = request {
            if !req.software && !req.hardware {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty timestamp request"));
            }
            let state = self.timestamps.as_ref().ok_or_else(timestamp::unsupported)?;
            let Some(id) = state.prepare(req)? else {
                self.tx_retry_later = false;
                return Ok(TxOutcome::WouldBlock);
            };
            let (ctrl, len) = Control::tx(req, id);
            Some((ctrl, len, id, req))
        } else {
            None
        };
        let mut vnet_hdr = [0u8; vnet::LEN];
        let prefix = if self.vnet_header { vnet_hdr.len() } else { 0 };
        let expected = total.checked_add(prefix).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "packet length overflow"))?;
        if !self.drain_staged_before_direct()? { return Ok(TxOutcome::WouldBlock); }

        let (mut stack, mut len, mut heap) = ([libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; STACK_IOVS], 0usize, Vec::new());
        let mut push = |ptr: *mut libc::c_void, n: usize| {
            if n == 0 { return; }
            let iov = libc::iovec { iov_base: ptr, iov_len: n };
            if !heap.is_empty() { heap.push(iov); }
            else if len < STACK_IOVS { stack[len] = iov; len += 1; }
            else { heap.reserve(STACK_IOVS + 1); heap.extend_from_slice(&stack); heap.push(iov); }
        };
        if self.vnet_header { push(vnet_hdr.as_mut_ptr().cast(), vnet_hdr.len()); }
        push(packet.header.as_ptr().cast_mut().cast(), packet.header.len());
        for p in packet.payload { let b = p.bytes(); push(b.as_ptr().cast_mut().cast(), b.len()); }

        let mut fallback = Vec::new();
        let iovs: &mut [libc::iovec] = if heap.len() > MAX_IOVS {
            fallback.reserve_exact(expected);
            if self.vnet_header { fallback.extend_from_slice(&vnet_hdr); }
            fallback.extend_from_slice(packet.header);
            for p in packet.payload { fallback.extend_from_slice(p.bytes()); }
            stack[0] = libc::iovec { iov_base: fallback.as_mut_ptr().cast(), iov_len: fallback.len() };
            &mut stack[..1]
        } else if heap.is_empty() {
            &mut stack[..len]
        } else {
            &mut heap
        };

        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        (msg.msg_iov, msg.msg_iovlen) = (iovs.as_mut_ptr(), iovs.len() as _);
        if let Some((ctrl, clen, _, _)) = prepared.as_mut() {
            ctrl.attach(&mut msg);
            msg.msg_controllen = *clen as _;
        }
        let count = unsafe { libc::sendmsg(self.as_raw_fd(), &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if count < 0 && prepared.is_some()
            && matches!(io::Error::last_os_error().raw_os_error(), Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP))
        {
            return Err(timestamp::unsupported());
        }
        let outcome = self.sent(count, expected)?;
        if outcome == TxOutcome::Submitted && let Some((_, _, id, req)) = prepared {
            self.timestamps.as_mut().unwrap().submitted(id, req);
        }
        Ok(outcome)
    }

    #[allow(clippy::unnecessary_cast)]
    fn poll_error_queue(&mut self) -> io::Result<()> {
        let (mut ctrl, mut msg): (Control, libc::msghdr) = (Control::new(), unsafe { std::mem::zeroed() });
        ctrl.attach(&mut msg);
        let count = unsafe { libc::recvmsg(self.as_raw_fd(), &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
        if count < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::WouldBlock { Ok(()) } else { Err(err) };
        }
        let meta = ctrl.parse(msg.msg_controllen as usize, msg.msg_flags, self.timestamps.as_ref().and_then(|s| s.config.device_clock), true)?;
        if let Some(state) = self.timestamps.as_mut() { state.complete(meta); }
        Ok(())
    }

    fn tx_timestamp_state(&mut self) -> io::Result<&mut State> {
        let state = self.timestamps.as_mut().ok_or_else(timestamp::unsupported)?;
        if !state.config.tx_software && !state.config.tx_hardware { return Err(timestamp::unsupported()); }
        Ok(state)
    }
}

fn socket(domain: i32, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(domain, kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) }
}

impl PacketIo for AfPacket {
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> { ntcp_io::linux::local_ip_mtu(self.ifindex) }
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { Ok(self.receive_with_metadata(out)?.map(|p| p.len)) }
    fn packet_mark_supported(&self) -> bool { true }

    fn set_packet_mark(&mut self, mark: u32) -> io::Result<()> {
        if self.packet_mark == mark { return Ok(()); }
        if !self.drain_staged_before_direct()? { return Err(io::Error::from(io::ErrorKind::WouldBlock)); }
        set_sockopt(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, &mark)?;
        self.packet_mark = mark;
        Ok(())
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        self.timestamps.as_ref().map_or_else(TimestampCapabilities::default, |s| s.config.capabilities())
    }

    #[allow(clippy::unnecessary_cast)]
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        if let Some(b) = self.burst.as_mut() { b.rx_active_count = 0; }
        let mut header = [0u8; vnet::LEN];
        let prefix = if self.vnet_header { header.len() } else { 0 };
        let mut vectors = [
            libc::iovec { iov_base: header.as_mut_ptr().cast(), iov_len: prefix },
            libc::iovec { iov_base: out.as_mut_ptr().cast(), iov_len: out.len() },
        ];
        let (mut ctrl, mut msg): (Control, libc::msghdr) = (Control::new(), unsafe { std::mem::zeroed() });
        (msg.msg_iov, msg.msg_iovlen) = (vectors.as_mut_ptr(), vectors.len() as _);
        ctrl.attach(&mut msg);
        let count = unsafe { libc::recvmsg(self.as_raw_fd(), &mut msg, libc::MSG_TRUNC | libc::MSG_DONTWAIT) };
        if count < 0 { return self.received_nothing().map(|()| None); }
        let Some(length) = received(count, out.len() + prefix)? else { return Ok(None); };
        if length < prefix { return Err(timestamp::invalid("short virtio header")); }
        let len = length - prefix;
        let tcp_segment_size = if self.vnet_header { vnet::decode(&header, &mut out[..len])? } else { None };
        if msg.msg_flags & libc::MSG_TRUNC != 0 { return Err(timestamp::invalid("truncated packet")); }
        let cfg = self.timestamps.as_ref().map(|s| s.config).unwrap_or_default();
        let timestamps = filter_rx_timestamps(cfg, ctrl.parse(msg.msg_controllen as usize, msg.msg_flags, cfg.device_clock, false)?.timestamps);
        Ok(Some(ReceivedPacket { len, timestamps, tcp_segment_size, l4_checksum: ntcp_io::RxChecksum::Unknown }))
    }

    fn transmit_with_timestamp(&mut self, packet: &[u8], request: TxTimestampRequest) -> io::Result<TxOutcome> {
        self.send_controlled(packet, Some(request))
    }

    fn cancel_tx_timestamp(&mut self, cookie: u64) -> io::Result<bool> {
        Ok(self.tx_timestamp_state()?.cancel(cookie))
    }

    fn poll_tx_timestamp(&mut self) -> io::Result<Option<TxTimestampCompletion>> {
        if let Some(ev) = self.tx_timestamp_state()?.pop() { return Ok(Some(ev)); }
        self.poll_error_queue()?;
        Ok(self.timestamps.as_mut().unwrap().pop())
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.vnet_header { return self.send_controlled(packet, None); }
        if !self.drain_staged_before_direct()? { return Ok(TxOutcome::WouldBlock); }
        let count = unsafe { libc::send(self.as_raw_fd(), packet.as_ptr().cast(), packet.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        self.sent(count, packet.len())
    }

    fn tx_retry_later(&self) -> bool { self.tx_retry_later }

    fn transmit_packet(&mut self, packet: &TxPacket<'_>, req: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        let total = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        if req.ipv4_checksum_offload || req.segmentation.is_some() || req.tcp_checksum_offload || req.when.is_some() {
            return Err(TransmitError::Unsupported);
        }
        if self.vnet_header && total.checked_add(vnet::LEN).is_none() { return Err(TransmitError::InvalidInput); }
        self.send_controlled_packet(packet, total, req.timestamp).map_err(|e| {
            if req.timestamp.is_some() {
                match e.kind() {
                    io::ErrorKind::Unsupported => TransmitError::Unsupported,
                    io::ErrorKind::InvalidInput => TransmitError::InvalidInput,
                    _ => TransmitError::Other(e),
                }
            } else {
                TransmitError::Other(e)
            }
        })
    }

    #[inline] fn flush_transmit(&mut self) -> io::Result<usize> { self.flush_fast_path_staged() }
    #[inline] fn fast_path_burst_supported(&self) -> bool { !self.vnet_header && self.burst_slot_cap >= DEFAULT_BURST_SLOT_CAP }

    // recvmmsg takes at most BURST_MAX messages a call.
    #[inline] fn rx_burst_len(&self, cap: usize) -> usize { cap.min(BURST_MAX) }

    #[allow(clippy::unnecessary_cast)]
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        if !self.fast_path_burst_supported() || out.is_empty() { return Ok(0); }
        let (fd, slot_cap) = (self.fd.as_raw_fd(), self.burst_slot_cap);
        let ts_cfg = self.timestamps.as_ref().map(|s| s.config).unwrap_or_default();
        let burst = self.burst.get_or_insert_with(|| Box::new(AfPacketBurst::new(slot_cap)));
        burst.rx_active_count = 0;
        let (cap, slab_base) = (out.len().min(BURST_MAX), burst.rx_slab.ptr.as_ptr());
        for _ in 0..MAX_BURST_SKIP_ROUNDS {
            for i in 0..cap {
                burst.rx_iovs[i] = libc::iovec { iov_base: unsafe { slab_base.add(i * slot_cap) }.cast(), iov_len: slot_cap };
                let mut mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
                mmsg.msg_hdr.msg_iov = unsafe { burst.rx_iovs.as_mut_ptr().add(i) };
                mmsg.msg_hdr.msg_iovlen = 1 as _;
                burst.rx_controls[i].attach(&mut mmsg.msg_hdr);
                burst.rx_mmsgs[i] = mmsg;
            }
            let rc = unsafe { libc::recvmmsg(fd, burst.rx_mmsgs.as_mut_ptr(), cap as libc::c_uint, libc::MSG_TRUNC | libc::MSG_DONTWAIT, std::ptr::null_mut()) };
            if rc < 0 {
                return self.received_nothing().map(|()| 0);
            }
            let n = (rc as usize).min(cap);
            if n == 0 { return Ok(0); }
            let mut kept = 0usize;
            for i in 0..n {
                let mmsg = &burst.rx_mmsgs[i];
                let (raw_len, flags) = (mmsg.msg_len as usize, mmsg.msg_hdr.msg_flags);
                if raw_len > slot_cap || (flags & libc::MSG_TRUNC) != 0 { continue; }
                let Ok(meta) = burst.rx_controls[i].parse(mmsg.msg_hdr.msg_controllen as usize, flags, ts_cfg.device_clock, false) else { continue; };
                burst.rx_slot_buf_idx[kept] = i as u8;
                burst.rx_slot_len[kept] = raw_len as u16;
                burst.rx_slot_ts[kept] = filter_rx_timestamps(ts_cfg, meta.timestamps);
                burst.rx_slot_promoted[kept] = false;
                out[kept] = RxBurstSlot {
                    data: unsafe { slab_base.add(i * slot_cap) }.cast_const(),
                    len: raw_len as u16,
                    l3_good: false, l4_good: false, slot_token: kept as u32, rss_hash: 0, fdir_mark: 0,
                };
                kept += 1;
            }
            if kept > 0 { burst.rx_active_count = kept; return Ok(kept); }
            if n < cap { return Ok(0); }
        }
        Ok(0)
    }

    #[inline]
    fn release_rx_burst(&mut self, count: usize) {
        if let Some(b) = self.burst.as_mut() { debug_assert!(count <= b.rx_active_count); b.rx_active_count = 0; }
    }

    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self.promote_rx_slot_with_metadata(slot_token)?.map(|(f, _)| f))
    }

    fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let Some(b) = self.burst.as_mut() else { return Ok(None); };
        let idx = slot_token as usize;
        if idx >= b.rx_active_count || b.rx_slot_promoted[idx] { return Ok(None); }
        b.rx_slot_promoted[idx] = true;
        let (buf_idx, len, timestamps) = (usize::from(b.rx_slot_buf_idx[idx]), usize::from(b.rx_slot_len[idx]), b.rx_slot_ts[idx]);
        let bytes = unsafe { std::slice::from_raw_parts(b.rx_slab.ptr.as_ptr().add(buf_idx * b.slot_cap), len) };
        Ok(Some((RxFrame::copy_from_slice(bytes), ReceivedPacket { len, timestamps, tcp_segment_size: None, l4_checksum: ntcp_io::RxChecksum::Unknown })))
    }

    fn transmit_fast_path_copy_staged(&mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags) -> Result<TxOutcome, TransmitError> {
        if !self.fast_path_burst_supported() || flags.ipv4_checksum_offload || flags.tcp_checksum_offload {
            return Err(TransmitError::Unsupported);
        }
        let total = header.len().checked_add(payload.len()).ok_or(TransmitError::InvalidInput)?;
        if total == 0 { return Err(TransmitError::InvalidInput); }
        let slot_cap = self.burst_slot_cap;
        if total > slot_cap { return Err(TransmitError::Unsupported); }
        let fd = self.fd.as_raw_fd();
        let b = self.burst.get_or_insert_with(|| Box::new(AfPacketBurst::new(slot_cap)));
        if b.tx_tail == BURST_TX_CAP {
            b.flush_tx(fd, &mut self.tx_retry_later).map_err(TransmitError::Other)?;
            if b.tx_tail == BURST_TX_CAP {
                b.compact_tx();
                if b.tx_tail == BURST_TX_CAP { return Ok(TxOutcome::WouldBlock); }
            }
        }
        let (slot, off) = (b.tx_tail, b.tx_tail * slot_cap);
        let dst = &mut b.tx_data[off..off + total];
        dst[..header.len()].copy_from_slice(header);
        if !payload.is_empty() { dst[header.len()..].copy_from_slice(payload); }
        (b.tx_len[slot], b.tx_tail) = (total as u16, slot + 1);
        Ok(TxOutcome::Submitted)
    }

    #[inline]
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        match self.burst.as_mut() { Some(b) => b.flush_tx(self.fd.as_raw_fd(), &mut self.tx_retry_later), None => Ok(0) }
    }
}

impl AsFd for AfPacket { fn as_fd(&self) -> BorrowedFd<'_> { self.fd.as_fd() } }
impl AsRawFd for AfPacket { fn as_raw_fd(&self) -> RawFd { self.fd.as_raw_fd() } }

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ntcp_io::{
        ChunkSlice, ClockDescriptor, ClockDomain, Payload, PayloadSlice, RX_BURST_MAX,
        TcpSegmentationRequest, TimestampUnit, TransmitTime, TxChunk, TxPart,
    };

    fn backpressure(a: &mut impl PacketIo, b: &mut impl PacketIo) {
        let mut out = [0; 1024];
        for submitted in 0..10_000 {
            let pkt = [submitted as u8; 1024];
            if b.transmit(&pkt).unwrap() == TxOutcome::WouldBlock {
                for seq in 0..submitted { assert_eq!((a.receive(&mut out).unwrap(), out), (Some(1024), [seq as u8; 1024])); }
                assert_eq!((a.receive(&mut out).unwrap(), b.transmit(&pkt).unwrap()), (None, TxOutcome::Submitted));
                assert_eq!((a.receive(&mut out).unwrap(), out, a.receive(&mut out).unwrap()), (Some(1024), pkt, None));
                return;
            }
        }
        panic!("queue never filled");
    }

    pub(crate) fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
        for fd in fds { set_sockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, &4096i32).unwrap(); }
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn validation_options_and_packets() {
        unsafe { *libc::__errno_location() = libc::EINTR };
        assert_eq!((transmitted(-1, 4).unwrap(), transmitted(4, 4).unwrap()), (TxOutcome::WouldBlock, TxOutcome::Submitted));
        assert_eq!(transmitted(1, 4).unwrap_err().kind(), io::ErrorKind::WriteZero);

        for (idx, proto) in [(0, 3), (u32::MAX, 3), (1, 0)] {
            assert_eq!(AfPacket::bind(idx, proto).err().unwrap().kind(), io::ErrorKind::InvalidInput);
        }
        assert!(AfPacket::bind(i32::MAX as u32, 3).is_err());
        for protos in [&[][..], &[0x0800, 0], &[3], &[0x0800; 9]] {
            assert_eq!(AfPacket::bind_protocols(1, protos).err().unwrap().kind(), io::ErrorKind::InvalidInput);
        }
        let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        assert!(lo != 0 && AfPacket::bind(lo, 3).err().unwrap().kind() == io::ErrorKind::InvalidInput);

        if let Ok(fd) = socket(libc::AF_PACKET, libc::SOCK_RAW, 0) {
            let mut io = AfPacket::from_test_fd(fd, false);
            io.enable_receive_aggregation().unwrap();
            io.enable_receive_aggregation().unwrap();
            let (mut actual, mut len) = (0, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            assert_eq!(unsafe { libc::getsockopt(io.as_raw_fd(), libc::SOL_PACKET, libc::PACKET_VNET_HDR, (&mut actual as *mut libc::c_int).cast(), &mut len) }, 0);
            assert!(actual == 1 && io.vnet_header && !io.fast_path_burst_supported());
            let mut wrong = AfPacket::from_test_fd(pair().0, false);
            assert!(wrong.enable_receive_aggregation().is_err() && !wrong.vnet_header);
        }

        let mut mark_io = AfPacket::from_test_fd(socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap(), false);
        assert!(mark_io.packet_mark_supported());
        match mark_io.set_packet_mark(u32::MAX) {
            Err(e) => assert_eq!((e.raw_os_error(), mark_io.packet_mark), (Some(libc::EPERM), 0)),
            Ok(()) => for mark in [u32::MAX, 0, 666] {
                mark_io.set_packet_mark(mark).unwrap();
                let (mut actual, mut len) = (0u32, std::mem::size_of::<u32>() as libc::socklen_t);
                assert_eq!(unsafe { libc::getsockopt(mark_io.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK, (&mut actual as *mut u32).cast(), &mut len) }, 0);
                assert_eq!(actual, mark);
            },
        }

        let (a, b) = pair();
        let (mut a, mut b) = (AfPacket::from_test_fd(a, false), AfPacket::from_test_fd(b, false));
        assert_ne!(unsafe { libc::fcntl(a.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK, 0);
        assert_ne!(unsafe { libc::fcntl(a.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        assert_eq!((a.layer(), a.receive(&mut [0; 8]).unwrap()), (PacketLayer::Ethernet, None));
        let (mut pkt, mut out) = (*b"12345678", [0; 8]);
        assert_eq!(b.transmit(&pkt).unwrap(), TxOutcome::Submitted);
        pkt.fill(0);
        assert_eq!((a.receive(&mut out).unwrap(), &out), (Some(8), b"12345678"));
        for cap in [0, 7] {
            b.transmit(b"12345678").unwrap();
            assert_eq!((a.receive(&mut out[..cap]).unwrap_err().kind(), a.receive(&mut out).unwrap()), (io::ErrorKind::InvalidData, None));
        }
        assert_eq!(transmitted(3, 4).unwrap_err().kind(), io::ErrorKind::WriteZero);
        backpressure(&mut a, &mut b);
        drop(a);
        assert!(b.transmit(b"x").is_err());
    }

    #[test]
    fn transmit_packet_gathers_with_and_without_vnet_handles_backpressure_and_i8() {
        let (a, b) = pair();
        let (mut a, mut b) = (AfPacket::from_test_fd(a, false), AfPacket::from_test_fd(b, false));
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
        let mut out = [0u8; 64];

        assert_eq!(b.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], b"ETH:chunk-bodyshared-tail");

        let empty = TxPacket { header: &[], payload: &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap())] };
        assert_eq!((b.transmit_packet(&empty, TransmitRequest::default()).unwrap(), a.receive(&mut out).unwrap()), (TxOutcome::Submitted, Some(0)));

        let many_s = Payload::from_vec((0..20u8).collect());
        let many_p: Vec<_> = (0..20).map(|i| TxPart::Shared(PayloadSlice::new(&many_s, i..i + 1).unwrap())).collect();
        assert_eq!(b.transmit_packet(&TxPacket { header: b"H", payload: &many_p }, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!((out[0], &out[1..n]), (b'H', many_s.as_slice()));

        b.vnet_header = true;
        let huge_s = Payload::from_vec((0..1025).map(|i| (i & 0xff) as u8).collect());
        let huge_p: Vec<_> = (0..1025).map(|i| TxPart::Shared(PayloadSlice::new(&huge_s, i..i + 1).unwrap())).collect();
        assert_eq!(b.transmit_packet(&TxPacket { header: b"!", payload: &huge_p }, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let mut huge_out = vec![0u8; vnet::LEN + 1026];
        assert_eq!(a.receive(&mut huge_out).unwrap(), Some(vnet::LEN + 1026));
        assert_eq!((&huge_out[..vnet::LEN], huge_out[vnet::LEN], &huge_out[vnet::LEN + 1..]), (&[0u8; vnet::LEN][..], b'!', huge_s.as_slice()));

        assert_eq!(b.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!((&out[..vnet::LEN], &out[vnet::LEN..n]), (&[0u8; vnet::LEN][..], &b"ETH:chunk-bodyshared-tail"[..]));
        a.vnet_header = true;
        assert_eq!(b.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], b"ETH:chunk-bodyshared-tail");
        (a.vnet_header, b.vnet_header) = (false, false);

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

        b.timestamps = Some(State::new(TimestampConfig { tx_software: true, tx_completion_capacity: 1, ..Default::default() }).unwrap());
        assert!(matches!(b.transmit_packet(&packet, TransmitRequest { timestamp: Some(TxTimestampRequest { cookie: 1, software: false, hardware: true }), ..Default::default() }), Err(TransmitError::Unsupported)));
        let pending = TxTimestampRequest { cookie: 10, software: true, hardware: false };
        let id = b.timestamps.as_ref().unwrap().prepare(pending).unwrap().unwrap();
        b.timestamps.as_mut().unwrap().submitted(id, pending);
        assert!(matches!(b.transmit_packet(&packet, TransmitRequest { timestamp: Some(pending), ..Default::default() }), Err(TransmitError::InvalidInput)));
        assert_eq!(b.transmit_packet(&packet, TransmitRequest { timestamp: Some(TxTimestampRequest { cookie: 11, software: true, hardware: false }), ..Default::default() }).unwrap(), TxOutcome::WouldBlock);
        assert_eq!(a.receive(&mut out).unwrap(), None);
        b.timestamps = None;

        let fill = Payload::from_vec(vec![0xA5u8; 768]);
        let fill_parts = [TxPart::Shared(PayloadSlice::new(&fill, 0..768).unwrap())];
        let (mut rx_buf, mut hit) = ([0u8; 1024], false);
        for submitted in 0..10_000usize {
            let hdr = [submitted as u8; 256];
            let pkt = TxPacket { header: &hdr, payload: &fill_parts };
            if b.transmit_packet(&pkt, TransmitRequest::default()).unwrap() == TxOutcome::WouldBlock {
                hit = true;
                for i in 0..submitted {
                    assert_eq!(a.receive(&mut rx_buf).unwrap(), Some(1024));
                    assert_eq!((&rx_buf[..256], &rx_buf[256..]), (&[i as u8; 256][..], &[0xA5u8; 768][..]));
                }
                assert_eq!((a.receive(&mut rx_buf).unwrap(), b.transmit_packet(&pkt, TransmitRequest::default()).unwrap()), (None, TxOutcome::Submitted));
                assert_eq!(a.receive(&mut rx_buf).unwrap(), Some(1024));
                assert_eq!((&rx_buf[..256], &rx_buf[256..]), (&[submitted as u8; 256][..], &[0xA5u8; 768][..]));
                break;
            }
        }
        assert!(hit, "queue never filled");
    }

    #[test]
    fn burst_gating_roundtrip_fifo_and_timestamps() {
        for (mtu, exp) in [
            (None, 0), (Some(0), 0), (Some(576), DEFAULT_BURST_SLOT_CAP), (Some(1500), DEFAULT_BURST_SLOT_CAP),
            (Some(2030), DEFAULT_BURST_SLOT_CAP), (Some(2031), 2112), (Some(9000), 9024),
            (Some(9200), 9280), (Some(9201), 0), (Some(16_384), 0),
        ] { assert_eq!(burst_slot_cap_for_mtu(mtu), exp); }
        let (fa, fb) = pair();
        let (mut vnet_io, mut unknown, mut slots4) = (AfPacket::from_test_fd(fa, true), AfPacket::from_test_fd(fb, false), [RxBurstSlot::default(); 4]);
        unknown.burst_slot_cap = 0;
        for io in [&mut vnet_io, &mut unknown] {
            assert!(!io.fast_path_burst_supported() && io.receive_rx_burst(&mut slots4).unwrap() == 0);
            assert!(matches!(io.transmit_fast_path_copy_staged(b"hdr", b"body", FastPathTxFlags::default()), Err(TransmitError::Unsupported)));
        }

        let (rx_fd, tx_fd) = pair();
        for fd in [rx_fd.as_raw_fd(), tx_fd.as_raw_fd()] {
            for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] { set_sockopt(fd, libc::SOL_SOCKET, opt, &131_072i32).unwrap(); }
        }
        let (mut rx, mut tx) = (AfPacket::from_test_fd(rx_fd, false), AfPacket::from_test_fd(tx_fd, false));
        for flags in [FastPathTxFlags { ipv4_checksum_offload: true, tcp_checksum_offload: false }, FastPathTxFlags { ipv4_checksum_offload: false, tcp_checksum_offload: true }] {
            assert!(matches!(tx.transmit_fast_path_copy_staged(b"hdr", b"payload", flags), Err(TransmitError::Unsupported)));
        }
        assert!(matches!(tx.transmit_fast_path_copy_staged(b"", b"", FastPathTxFlags::default()), Err(TransmitError::InvalidInput)));
        assert!(matches!(tx.transmit_fast_path_copy_staged(&vec![0xEE; DEFAULT_BURST_SLOT_CAP + 1], b"", FastPathTxFlags::default()), Err(TransmitError::Unsupported)));
        assert!(tx.burst.is_none());

        for seq in 0..20u8 {
            assert_eq!(tx.transmit_fast_path_copy_staged(&[seq, 0xA0, 0xB0, seq.wrapping_mul(3)], &vec![seq.wrapping_add(1); usize::from(seq) * 5], FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        }
        let mut slots = [RxBurstSlot::default(); RX_BURST_MAX];
        assert_eq!((rx.receive_rx_burst(&mut slots).unwrap(), tx.flush_fast_path_staged().unwrap()), (0, 0));
        let n = rx.receive_rx_burst(&mut slots).unwrap();
        assert_eq!(n, 20);
        for (i, s) in slots[..n].iter().enumerate() {
            let seq = i as u8;
            let bytes = unsafe { std::slice::from_raw_parts(s.data, usize::from(s.len)) };
            assert_eq!((usize::from(s.len), s.l3_good, s.l4_good, s.slot_token, &bytes[..4]), (4 + usize::from(seq) * 5, false, false, i as u32, &[seq, 0xA0, 0xB0, seq.wrapping_mul(3)][..]));
            assert!(bytes[4..].iter().all(|&b| b == seq.wrapping_add(1)));
        }
        let (f3, m3) = rx.promote_rx_slot_with_metadata(3).unwrap().unwrap();
        assert_eq!((m3.len, m3.timestamps, m3.tcp_segment_size), (19, PacketTimestamps::default(), None));
        let f19 = rx.promote_rx_slot(19).unwrap().unwrap();
        assert!(rx.promote_rx_slot_with_metadata(3).unwrap().is_none() && f19.len() == 99 && rx.promote_rx_slot(19).unwrap().is_none() && rx.promote_rx_slot(20).unwrap().is_none());
        rx.release_rx_burst(n);
        assert_eq!((&f3.as_slice()[..4], &f19.as_slice()[..4]), (&[3, 0xA0, 0xB0, 9][..], &[19, 0xA0, 0xB0, 57][..]));
        assert!(rx.promote_rx_slot(0).unwrap().is_none());

        for pkt in [&b"before-trunc"[..], &vec![0x5Au8; DEFAULT_BURST_SLOT_CAP + 64], b"after-trunc"] {
            assert_eq!(tx.transmit(pkt).unwrap(), TxOutcome::Submitted);
        }
        let n = rx.receive_rx_burst(&mut slots).unwrap();
        assert_eq!(n, 2);
        assert_eq!((rx.promote_rx_slot_with_metadata(0).unwrap().unwrap().0.as_slice(), rx.promote_rx_slot_with_metadata(1).unwrap().unwrap().0.as_slice()), (&b"before-trunc"[..], &b"after-trunc"[..]));
        rx.release_rx_burst(n);

        // FIFO ordering, backpressure, mark serialization.
        let (rx_fd, tx_fd) = pair();
        let (mut rx, mut tx) = (AfPacket::from_test_fd(rx_fd, false), AfPacket::from_test_fd(tx_fd, false));
        assert_eq!(tx.transmit_fast_path_copy_staged(b"S0:", b"alpha", FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        assert_eq!(tx.transmit_fast_path_copy_staged(b"S1:", b"beta", FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        assert_eq!(tx.transmit(b"D2:gamma").unwrap(), TxOutcome::Submitted);
        assert_eq!(tx.transmit_fast_path_copy_staged(b"S3:", b"delta", FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted);
        let direct = TxPacket { header: b"P4:epsilon", payload: &[] };
        assert_eq!(tx.transmit_packet(&direct, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        let mut out = [0u8; 64];
        for exp in [&b"S0:alpha"[..], b"S1:beta", b"D2:gamma", b"S3:delta", b"P4:epsilon"] {
            let len = rx.receive(&mut out).unwrap().unwrap();
            assert_eq!(&out[..len], exp);
        }
        let (mut submitted, mut hit, payload) = (0u32, false, [0x33u8; 508]);
        for seq in 0..4000u32 {
            match tx.transmit_fast_path_copy_staged(&seq.to_be_bytes(), &payload, FastPathTxFlags::default()).unwrap() {
                TxOutcome::Submitted => submitted += 1,
                TxOutcome::WouldBlock => { hit = true; break; }
                TxOutcome::Rejected => panic!("unexpected Rejected"),
            }
        }
        assert!(hit);
        assert_eq!((tx.transmit(b"overtake").unwrap(), tx.transmit_packet(&direct, TransmitRequest::default()).unwrap()), (TxOutcome::WouldBlock, TxOutcome::WouldBlock));
        assert_eq!((tx.set_packet_mark(42).unwrap_err().kind(), tx.enable_receive_aggregation().unwrap_err().kind()), (io::ErrorKind::WouldBlock, io::ErrorKind::WouldBlock));
        let mut received = 0u32;
        loop {
            let n = rx.receive_rx_burst(&mut slots).unwrap();
            for s in &slots[..n] {
                let bytes = unsafe { std::slice::from_raw_parts(s.data, 512) };
                assert!(usize::from(s.len) == 512 && u32::from_be_bytes(bytes[..4].try_into().unwrap()) == received && bytes[4..].iter().all(|&b| b == 0x33));
                received += 1;
            }
            rx.release_rx_burst(n);
            let rem = tx.flush_transmit().unwrap();
            if n == 0 && rem == 0 { break; }
        }
        assert_eq!(received, submitted);

        // Software timestamps survive burst promote.
        let (rx_fd, tx_fd) = (socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap(), socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap());
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        (addr.sin_family, addr.sin_addr.s_addr) = (libc::AF_INET as u16, u32::from_ne_bytes([127, 0, 0, 1]));
        let mut addr_len = std::mem::size_of_val(&addr) as libc::socklen_t;
        assert_eq!(unsafe { libc::bind(rx_fd.as_raw_fd(), (&addr as *const libc::sockaddr_in).cast(), addr_len) }, 0);
        assert_eq!(unsafe { libc::getsockname(rx_fd.as_raw_fd(), (&mut addr as *mut libc::sockaddr_in).cast(), &mut addr_len) }, 0);
        assert_eq!(unsafe { libc::connect(tx_fd.as_raw_fd(), (&addr as *const libc::sockaddr_in).cast(), addr_len) }, 0);
        let (mut rx, mut tx) = (AfPacket::from_test_fd(rx_fd, false), AfPacket::from_test_fd(tx_fd, false));
        rx.enable_timestamps(TimestampConfig { rx_software: true, ..Default::default() }).unwrap();
        for i in 0..4u8 { assert_eq!(tx.transmit_fast_path_copy_staged(b"ts-", &[i; 8], FastPathTxFlags::default()).unwrap(), TxOutcome::Submitted); }
        assert_eq!(tx.flush_fast_path_staged().unwrap(), 0);
        let (mut s8, mut got) = ([RxBurstSlot::default(); 8], 0usize);
        for _ in 0..10 {
            let n = rx.receive_rx_burst(&mut s8).unwrap();
            for s in 0..n {
                let (frame, meta) = rx.promote_rx_slot_with_metadata(s as u32).unwrap().unwrap();
                assert_eq!((&frame.as_slice()[..3], &frame.as_slice()[3..]), (&b"ts-"[..], &[got as u8; 8][..]));
                let sw = meta.timestamps.software.expect("RX software timestamp");
                assert!(sw.value > 0 && (sw.source, sw.point, meta.timestamps.hardware) == (ntcp_io::TimestampSource::Software, ntcp_io::TimestampPoint::KernelReceive, None));
                got += 1;
            }
            rx.release_rx_burst(n);
            if got == 4 { break; }
            std::thread::yield_now();
        }
        assert_eq!(got, 4);
    }
}
