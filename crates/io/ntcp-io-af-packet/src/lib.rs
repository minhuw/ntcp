#![cfg(target_os = "linux")]

mod timestamp;
mod vnet;
use ntcp_io::linux::{received, transmitted};
use ntcp_io::{
    PacketIo, PacketLayer, PacketTimestamps, ReceivedPacket, FastPathTxFlags, RxBurstSlot, RxFrame,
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
/// Largest interface IP MTU admitted for fixed-slot `recvmmsg` burst reception
/// (covers 9000 B jumbo frames with 14 B Ethernet + 4 B VLAN headroom while
/// keeping burst staging buffers bounded and well within `u16::MAX`).
const MAX_BURST_MTU: u32 = 9200;
const ETHERNET_VLAN_OVERHEAD: usize = 18;
const MAX_BURST_SKIP_ROUNDS: usize = 4;

fn burst_slot_cap_for_mtu(mtu: Option<u32>) -> usize {
    let Some(mtu) = mtu else {
        return 0;
    };
    if mtu == 0 || mtu > MAX_BURST_MTU {
        return 0;
    }
    let needed = (mtu as usize).saturating_add(ETHERNET_VLAN_OVERHEAD);
    if needed <= DEFAULT_BURST_SLOT_CAP {
        DEFAULT_BURST_SLOT_CAP
    } else {
        (needed + 63) & !63
    }
}

/// Stable heap-allocated RX byte slab accessed solely through raw pointers so
/// handing out borrowed [`RxBurstSlot::data`] pointers across `&mut AfPacket`
/// TX/promote calls never creates a conflicting unique `&mut [u8]` reference.
struct RxSlab {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `RxSlab` owns its heap allocation exclusively; borrowed slot pointers
// live only within one active burst on `&mut AfPacket`.
unsafe impl Send for RxSlab {}

impl RxSlab {
    fn new(len: usize) -> Self {
        assert!(len > 0);
        let raw = Box::into_raw(vec![0u8; len].into_boxed_slice()).cast::<u8>();
        // SAFETY: `Box::into_raw` returns a non-null pointer.
        let ptr = unsafe { NonNull::new_unchecked(raw) };
        Self { ptr, len }
    }
}

impl Drop for RxSlab {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` came directly from `Box::into_raw` on a boxed
        // `[u8]` slice of length `self.len` and are freed exactly once here.
        unsafe {
            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                self.ptr.as_ptr(),
                self.len,
            )));
        }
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
        let empty_iov = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        // SAFETY: all-zero `libc::mmsghdr` is valid.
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

    fn compact_tx(&mut self) {
        if self.tx_head == 0 {
            return;
        }
        let remaining = self.tx_tail - self.tx_head;
        if remaining == 0 {
            self.tx_head = 0;
            self.tx_tail = 0;
            return;
        }
        let slot_cap = self.slot_cap;
        self.tx_data
            .copy_within(self.tx_head * slot_cap..self.tx_tail * slot_cap, 0);
        self.tx_len.copy_within(self.tx_head..self.tx_tail, 0);
        self.tx_head = 0;
        self.tx_tail = remaining;
    }

    #[allow(clippy::unnecessary_cast)] // msghdr lengths differ on musl/glibc
    fn flush_tx(&mut self, fd: RawFd) -> io::Result<usize> {
        let pending = self.tx_tail - self.tx_head;
        if pending == 0 {
            return Ok(0);
        }
        let slot_cap = self.slot_cap;
        let data_base = self.tx_data.as_mut_ptr();
        for i in self.tx_head..self.tx_tail {
            let len = usize::from(self.tx_len[i]);
            // SAFETY: `i < BURST_TX_CAP` and `len <= slot_cap`; `tx_data` stays
            // live and unmoved across the synchronous `sendmmsg` call below.
            self.tx_iovs[i] = libc::iovec {
                iov_base: unsafe { data_base.add(i * slot_cap) }.cast(),
                iov_len: len,
            };
            // SAFETY: zeroed `mmsghdr` is valid.
            let mut mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
            // SAFETY: `i < BURST_TX_CAP` is in bounds of `tx_iovs`.
            mmsg.msg_hdr.msg_iov = unsafe { self.tx_iovs.as_mut_ptr().add(i) };
            mmsg.msg_hdr.msg_iovlen = 1 as _;
            self.tx_mmsgs[i] = mmsg;
        }
        // SAFETY: `tx_mmsgs[tx_head..tx_tail]` and their `iovec` / `tx_data`
        // slices stay live for the duration of `sendmmsg`.
        let sent = unsafe {
            libc::sendmmsg(
                fd,
                self.tx_mmsgs.as_mut_ptr().add(self.tx_head),
                pending as libc::c_uint,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return Ok(pending);
            }
            if err.raw_os_error() == Some(libc::EMSGSIZE) {
                // The head frame was synchronously rejected before submission;
                // drop it so later staged frames are not permanently wedged.
                self.tx_head += 1;
                if self.tx_head == self.tx_tail {
                    self.tx_head = 0;
                    self.tx_tail = 0;
                }
            }
            return Err(err);
        }
        let sent = (sent as usize).min(pending);
        for i in self.tx_head..self.tx_head + sent {
            let expected = usize::from(self.tx_len[i]);
            if self.tx_mmsgs[i].msg_len as usize != expected {
                self.tx_head = i + 1;
                if self.tx_head == self.tx_tail {
                    self.tx_head = 0;
                    self.tx_tail = 0;
                }
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short packet write",
                ));
            }
        }
        self.tx_head += sent;
        if self.tx_head == self.tx_tail {
            self.tx_head = 0;
            self.tx_tail = 0;
            Ok(0)
        } else {
            Ok(self.tx_tail - self.tx_head)
        }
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
}

impl AfPacket {
    // Socket-local opt-in. RX retains original TCP segment size; ordinary TX
    // remains fully checksummed and carries an empty virtio header. No host
    // interface, qdisc or offload setting is changed.
    pub fn enable_receive_aggregation(&mut self) -> io::Result<()> {
        if self.vnet_header {
            return Ok(());
        }
        if !self.drain_staged_before_direct()? {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let enabled: libc::c_int = 1;
        // SAFETY: private live socket, correctly sized option, no retained pointer.
        if unsafe {
            libc::setsockopt(
                self.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_VNET_HDR,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        self.vnet_header = true;
        self.burst = None;
        Ok(())
    }
    // Protocol is a host-order EtherType (e.g. ETH_P_ALL). No interface settings
    // or promiscuous membership are changed. CAP_NET_RAW is required.
    pub fn bind(ifindex: u32, protocol: u16) -> io::Result<Self> {
        if protocol == libc::ETH_P_ALL as u16 {
            Self::bind_filtered(ifindex, None)
        } else {
            Self::bind_protocols(ifindex, &[protocol])
        }
    }
    // Received frames of any of `protocols` (host-order EtherTypes, at most
    // eight), never this socket's own transmissions: a port that resolves
    // its IPv4 next hops by ARP needs ARP beside IP on one socket.
    pub fn bind_protocols(ifindex: u32, protocols: &[u16]) -> io::Result<Self> {
        if protocols.is_empty()
            || protocols.len() > 8
            || protocols
                .iter()
                .any(|&p| p == 0 || p == libc::ETH_P_ALL as u16)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface index or protocol",
            ));
        }
        Self::bind_filtered(ifindex, Some(protocols))
    }
    fn bind_filtered(ifindex: u32, protocols: Option<&[u16]>) -> io::Result<Self> {
        if ifindex == 0 || ifindex > i32::MAX as u32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface index or protocol",
            ));
        }
        // SAFETY: zero is valid for ifreq, including its name buffer.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        // SAFETY: the name buffer holds IF_NAMESIZE bytes.
        if unsafe { libc::if_indextoname(ifindex, request.ifr_name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        let probe = socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        // SAFETY: live socket and writable ifreq with a terminated interface name.
        if unsafe { libc::ioctl(probe.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: SIOCGIFHWADDR initialized this union member.
        if unsafe { request.ifr_ifru.ifru_hwaddr.sa_family } != libc::ARPHRD_ETHER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface is not Ethernet",
            ));
        }
        // Start with reception disabled; bind enables only the requested
        // protocol/interface, avoiding packets queued from other interfaces.
        let fd = socket(libc::AF_PACKET, libc::SOCK_RAW, 0)?;
        let enabled: libc::c_int = 1;
        // SAFETY: enabled is a live, correctly sized socket option integer.
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_AUXDATA,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if let Some(protocols) = protocols {
            // Protocol-specific taps run after Linux may clear VLAN metadata.
            // Use the early ALL tap, filtering skb protocol in-kernel instead.
            // Specific-protocol taps do not receive outgoing packets.
            let statement = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter {
                code: code as u16,
                jt,
                jf,
                k,
            };
            let count = protocols.len() as u8;
            let mut instructions = Vec::with_capacity(protocols.len() + 5);
            instructions.push(statement(
                libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
                (libc::SKF_AD_OFF + libc::SKF_AD_PKTTYPE) as u32,
                0,
                0,
            ));
            // Outgoing: to the drop after the protocol tests.
            instructions.push(statement(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                libc::PACKET_OUTGOING as u32,
                count + 1,
                0,
            ));
            instructions.push(statement(
                libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
                (libc::SKF_AD_OFF + libc::SKF_AD_PROTOCOL) as u32,
                0,
                0,
            ));
            // A matching protocol: to the accept after the drop.
            for (index, &protocol) in protocols.iter().enumerate() {
                instructions.push(statement(
                    libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                    u32::from(protocol),
                    count - index as u8,
                    0,
                ));
            }
            instructions.push(statement(libc::BPF_RET | libc::BPF_K, 0, 0, 0));
            instructions.push(statement(libc::BPF_RET | libc::BPF_K, u32::MAX, 0, 0));
            let filter = libc::sock_fprog {
                len: instructions.len() as u16,
                filter: instructions.as_mut_ptr(),
            };
            // SAFETY: filter and its instructions are live; Linux copies them.
            if unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ATTACH_FILTER,
                    (&filter as *const libc::sock_fprog).cast(),
                    std::mem::size_of_val(&filter) as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        // SAFETY: zero initializes all sockaddr_ll fields and padding.
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        address.sll_ifindex = ifindex as i32;
        // SAFETY: address is a correctly sized sockaddr_ll, and fd is live.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let burst_slot_cap =
            burst_slot_cap_for_mtu(ntcp_io::linux::local_ip_mtu(ifindex).ok().flatten());
        Ok(Self {
            ifindex,
            fd,
            timestamps: None,
            packet_mark: 0,
            vnet_header: false,
            burst_slot_cap,
            burst: None,
        })
    }

    // One-time opt-in; the host owns NIC timestamp configuration. Explicit TX
    // IDs require Linux 6.13+. An older kernel rejects the send's cmsg before
    // accepting a packet (Unsupported), never guessed counter correlation.
    pub fn enable_timestamps(&mut self, config: TimestampConfig) -> io::Result<()> {
        if self.timestamps.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "timestamps already configured",
            ));
        }
        let flags = config.flags()?;
        let state = State::new(config)?;
        // SAFETY: flags is a live socket-option integer; no NIC ioctl is used.
        if unsafe {
            libc::setsockopt(
                self.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TIMESTAMPING,
                (&flags as *const libc::c_int).cast(),
                std::mem::size_of_val(&flags) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        self.timestamps = Some(state);
        Ok(())
    }
}

impl AfPacket {
    #[cfg(test)]
    pub(crate) fn from_test_fd(fd: OwnedFd, vnet_header: bool) -> Self {
        Self {
            fd,
            ifindex: 0,
            timestamps: None,
            packet_mark: 0,
            vnet_header,
            burst_slot_cap: DEFAULT_BURST_SLOT_CAP,
            burst: None,
        }
    }

    #[inline]
    fn has_staged_tx(&self) -> bool {
        self.burst.as_ref().is_some_and(|b| b.tx_tail > b.tx_head)
    }

    /// Flush any staged burst TX frames before a direct send or socket-option
    /// mutation so wire order and `SO_MARK` never interleave.
    #[inline]
    fn drain_staged_before_direct(&mut self) -> io::Result<bool> {
        if !self.has_staged_tx() {
            return Ok(true);
        }
        Ok(self.flush_fast_path_staged()? == 0)
    }

    fn send_controlled(
        &mut self,
        packet: &[u8],
        request: Option<TxTimestampRequest>,
    ) -> io::Result<TxOutcome> {
        self.send_controlled_packet(
            &TxPacket {
                header: packet,
                payload: &[],
            },
            packet.len(),
            request,
        )
    }

    #[allow(clippy::unnecessary_cast)] // msghdr lengths differ on musl/glibc
    fn send_controlled_packet(
        &mut self,
        packet: &TxPacket<'_>,
        total: usize,
        request: Option<TxTimestampRequest>,
    ) -> io::Result<TxOutcome> {
        const STACK_IOVS: usize = 16;
        // Linux UIO_MAXIOV / POSIX IOV_MAX (linux/uio.h).
        const MAX_IOVS: usize = 1024;
        let mut prepared = if let Some(request) = request {
            if !request.software && !request.hardware {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty timestamp request",
                ));
            }
            let state = self
                .timestamps
                .as_ref()
                .ok_or_else(timestamp::unsupported)?;
            let Some(id) = state.prepare(request)? else {
                return Ok(TxOutcome::WouldBlock);
            };
            let (control, length) = Control::tx(request, id);
            Some((control, length, id, request))
        } else {
            None
        };
        let mut vnet_header = [0u8; vnet::LEN];
        let prefix = if self.vnet_header {
            vnet_header.len()
        } else {
            0
        };
        let expected = total
            .checked_add(prefix)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "packet length overflow"))?;

        if !self.drain_staged_before_direct()? {
            return Ok(TxOutcome::WouldBlock);
        }

        let mut stack = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; STACK_IOVS];
        let mut len = 0usize;
        let mut heap: Vec<libc::iovec> = Vec::new();
        let mut push = |ptr: *mut libc::c_void, bytes_len: usize| {
            if bytes_len == 0 {
                return;
            }
            let iov = libc::iovec {
                iov_base: ptr,
                iov_len: bytes_len,
            };
            if !heap.is_empty() {
                heap.push(iov);
            } else if len < STACK_IOVS {
                stack[len] = iov;
                len += 1;
            } else {
                heap.reserve(STACK_IOVS + 1);
                heap.extend_from_slice(&stack);
                heap.push(iov);
            }
        };
        if self.vnet_header {
            push(vnet_header.as_mut_ptr().cast(), vnet_header.len());
        }
        push(
            packet.header.as_ptr().cast_mut().cast(),
            packet.header.len(),
        );
        for part in packet.payload {
            let bytes = part.bytes();
            push(bytes.as_ptr().cast_mut().cast(), bytes.len());
        }

        let mut fallback: Vec<u8> = Vec::new();
        let iovs: &mut [libc::iovec] = if heap.len() > MAX_IOVS {
            fallback.reserve_exact(expected);
            if self.vnet_header {
                fallback.extend_from_slice(&vnet_header);
            }
            fallback.extend_from_slice(packet.header);
            for part in packet.payload {
                fallback.extend_from_slice(part.bytes());
            }
            stack[0] = libc::iovec {
                iov_base: fallback.as_mut_ptr().cast(),
                iov_len: fallback.len(),
            };
            &mut stack[..1]
        } else if heap.is_empty() {
            &mut stack[..len]
        } else {
            &mut heap
        };

        // SAFETY: pointers remain live through sendmsg; send does not mutate iov.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = iovs.as_mut_ptr();
        message.msg_iovlen = iovs.len() as _;
        if let Some((control, length, _, _)) = prepared.as_mut() {
            control.attach(&mut message);
            message.msg_controllen = *length as _;
        }
        // SAFETY: message and its readable packet/control buffers are live.
        let count = unsafe {
            libc::sendmsg(
                self.as_raw_fd(),
                &message,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if count < 0
            && prepared.is_some()
            && matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
            )
        {
            return Err(timestamp::unsupported());
        }
        let outcome = transmitted(count, expected)?;
        if outcome == TxOutcome::Submitted
            && let Some((_, _, id, request)) = prepared
        {
            self.timestamps.as_mut().unwrap().submitted(id, request);
        }
        Ok(outcome)
    }

    #[allow(clippy::unnecessary_cast)]
    fn poll_error_queue(&mut self) -> io::Result<()> {
        let mut control = Control::new();
        // SAFETY: zero msghdr with no payload is valid for MSG_ERRQUEUE.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        control.attach(&mut message);
        // SAFETY: writable control storage remains live through recvmsg.
        let count = unsafe {
            libc::recvmsg(
                self.as_raw_fd(),
                &mut message,
                libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::WouldBlock {
                Ok(())
            } else {
                Err(error)
            };
        }
        let metadata = control.parse(
            message.msg_controllen as usize,
            message.msg_flags,
            self.timestamps.as_ref().and_then(|s| s.config.device_clock),
            true,
        )?;
        if let Some(state) = self.timestamps.as_mut() {
            state.complete(metadata);
        }
        Ok(())
    }
}

fn socket(domain: i32, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    // SAFETY: socket takes only integer arguments; ownership is acquired once.
    let fd = unsafe {
        libc::socket(
            domain,
            kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: socket returned a new owned descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

impl PacketIo for AfPacket {
    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        ntcp_io::linux::local_ip_mtu(self.ifindex)
    }
    // The socket has no independent fixed copy-buffer cap; live MTU is separate.

    fn layer(&self) -> PacketLayer {
        PacketLayer::Ethernet
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        self.receive_with_metadata(out)
            .map(|packet| packet.map(|packet| packet.len))
    }

    fn packet_mark_supported(&self) -> bool {
        true
    }

    fn set_packet_mark(&mut self, mark: u32) -> io::Result<()> {
        if self.packet_mark == mark {
            return Ok(());
        }
        if !self.drain_staged_before_direct()? {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        // SAFETY: a live private socket and a correctly sized u32 socket option.
        if unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of_val(&mark) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        self.packet_mark = mark;
        Ok(())
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        self.timestamps
            .as_ref()
            .map_or_else(TimestampCapabilities::default, |s| s.config.capabilities())
    }

    #[allow(clippy::unnecessary_cast)] // msghdr lengths differ on musl/glibc
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        if let Some(burst) = self.burst.as_mut() {
            burst.rx_active_count = 0;
        }
        // MSG_TRUNC reports full packet length; AUXDATA still rejects VLAN loss.
        let mut header = [0u8; vnet::LEN];
        let prefix = if self.vnet_header { header.len() } else { 0 };
        let mut vectors = [
            libc::iovec {
                iov_base: header.as_mut_ptr().cast(),
                iov_len: prefix,
            },
            libc::iovec {
                iov_base: out.as_mut_ptr().cast(),
                iov_len: out.len(),
            },
        ];
        let mut control = Control::new();
        // SAFETY: zero is valid; all pointers below stay live through recvmsg.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = vectors.as_mut_ptr();
        message.msg_iovlen = vectors.len() as _;
        control.attach(&mut message);
        // SAFETY: message references writable stack buffers, none retained.
        let count = unsafe {
            libc::recvmsg(
                self.as_raw_fd(),
                &mut message,
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            )
        };
        let Some(length) = received(count, out.len() + prefix)? else {
            return Ok(None);
        };
        if length < prefix {
            return Err(timestamp::invalid("short virtio header"));
        }
        let len = length - prefix;
        let tcp_segment_size = if self.vnet_header {
            vnet::decode(&header, &mut out[..len])?
        } else {
            None
        };
        if message.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(timestamp::invalid("truncated packet"));
        }
        let config = self
            .timestamps
            .as_ref()
            .map(|s| s.config)
            .unwrap_or_default();
        let mut timestamps = control
            .parse(
                message.msg_controllen as usize,
                message.msg_flags,
                config.device_clock,
                false,
            )?
            .timestamps;
        if !config.rx_software {
            timestamps.software = None;
        }
        if !config.rx_hardware {
            timestamps.hardware = None;
        }
        // DATA_VALID (TP_STATUS_CSUM_VALID) is not reported: the stack
        // verifies every checksum (vnet::decode).
        Ok(Some(ReceivedPacket {
            len,
            timestamps,
            tcp_segment_size,
            l4_checksum: ntcp_io::RxChecksum::Unknown,
        }))
    }

    fn transmit_with_timestamp(
        &mut self,
        packet: &[u8],
        request: TxTimestampRequest,
    ) -> io::Result<TxOutcome> {
        self.send_controlled(packet, Some(request))
    }

    fn cancel_tx_timestamp(&mut self, cookie: u64) -> io::Result<bool> {
        let state = self
            .timestamps
            .as_mut()
            .ok_or_else(timestamp::unsupported)?;
        if !state.config.tx_software && !state.config.tx_hardware {
            return Err(timestamp::unsupported());
        }
        Ok(state.cancel(cookie))
    }

    #[allow(clippy::unnecessary_cast)] // msghdr lengths differ on musl/glibc
    fn poll_tx_timestamp(&mut self) -> io::Result<Option<TxTimestampCompletion>> {
        let state = self
            .timestamps
            .as_mut()
            .ok_or_else(timestamp::unsupported)?;
        if !state.config.tx_software && !state.config.tx_hardware {
            return Err(timestamp::unsupported());
        }
        if let Some(event) = state.pop() {
            return Ok(Some(event));
        }
        self.poll_error_queue()?;
        Ok(self.timestamps.as_mut().unwrap().pop())
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if self.vnet_header {
            return self.send_controlled(packet, None);
        }
        if !self.drain_staged_before_direct()? {
            return Ok(TxOutcome::WouldBlock);
        }
        // SAFETY: packet remains readable for the duration of the single send.
        let count = unsafe {
            libc::send(
                self.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        transmitted(count, packet.len())
    }

    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> Result<TxOutcome, TransmitError> {
        let total = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let TransmitRequest {
            ipv4_checksum_offload,
            tcp_checksum_offload,
            segmentation,
            timestamp,
            when,
        } = request;
        if ipv4_checksum_offload
            || segmentation.is_some()
            || tcp_checksum_offload
            || when.is_some()
        {
            return Err(TransmitError::Unsupported);
        }
        if self.vnet_header && total.checked_add(vnet::LEN).is_none() {
            return Err(TransmitError::InvalidInput);
        }
        self.send_controlled_packet(packet, total, timestamp)
            .map_err(|error| {
                if timestamp.is_some() {
                    match error.kind() {
                        io::ErrorKind::Unsupported => TransmitError::Unsupported,
                        io::ErrorKind::InvalidInput => TransmitError::InvalidInput,
                        _ => TransmitError::Other(error),
                    }
                } else {
                    TransmitError::Other(error)
                }
            })
    }

    #[inline]
    fn flush_transmit(&mut self) -> io::Result<usize> {
        self.flush_fast_path_staged()
    }

    #[inline]
    fn fast_path_burst_supported(&self) -> bool {
        !self.vnet_header && self.burst_slot_cap >= DEFAULT_BURST_SLOT_CAP
    }

    #[allow(clippy::unnecessary_cast)] // msghdr lengths differ on musl/glibc
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        if !self.fast_path_burst_supported() || out.is_empty() {
            return Ok(0);
        }
        let fd = self.fd.as_raw_fd();
        let ts_config = self
            .timestamps
            .as_ref()
            .map(|s| s.config)
            .unwrap_or_default();
        let slot_cap = self.burst_slot_cap;
        let burst = self
            .burst
            .get_or_insert_with(|| Box::new(AfPacketBurst::new(slot_cap)));
        burst.rx_active_count = 0;

        let cap = out.len().min(BURST_MAX);
        let slab_base = burst.rx_slab.ptr.as_ptr();
        for _ in 0..MAX_BURST_SKIP_ROUNDS {
            for i in 0..cap {
                // SAFETY: `i < BURST_MAX` and `rx_slab` holds `BURST_MAX * slot_cap` bytes.
                burst.rx_iovs[i] = libc::iovec {
                    iov_base: unsafe { slab_base.add(i * slot_cap) }.cast(),
                    iov_len: slot_cap,
                };
                // SAFETY: all-zero `mmsghdr` is valid.
                let mut mmsg: libc::mmsghdr = unsafe { std::mem::zeroed() };
                // SAFETY: `i < BURST_MAX` is in bounds of `rx_iovs`.
                mmsg.msg_hdr.msg_iov = unsafe { burst.rx_iovs.as_mut_ptr().add(i) };
                mmsg.msg_hdr.msg_iovlen = 1 as _;
                burst.rx_controls[i].attach(&mut mmsg.msg_hdr);
                burst.rx_mmsgs[i] = mmsg;
            }
            // SAFETY: `rx_mmsgs[..cap]` and all referenced `rx_iovs`, `rx_slab`,
            // and `rx_controls` buffers are live and writable for `recvmmsg`.
            let rc = unsafe {
                libc::recvmmsg(
                    fd,
                    burst.rx_mmsgs.as_mut_ptr(),
                    cap as libc::c_uint,
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                return if err.kind() == io::ErrorKind::WouldBlock {
                    Ok(0)
                } else {
                    Err(err)
                };
            }
            let n = (rc as usize).min(cap);
            if n == 0 {
                return Ok(0);
            }
            let mut kept = 0usize;
            for i in 0..n {
                let mmsg = &burst.rx_mmsgs[i];
                let raw_len = mmsg.msg_len as usize;
                let flags = mmsg.msg_hdr.msg_flags;
                if raw_len > slot_cap || (flags & libc::MSG_TRUNC) != 0 {
                    continue;
                }
                let Ok(meta) = burst.rx_controls[i].parse(
                    mmsg.msg_hdr.msg_controllen as usize,
                    flags,
                    ts_config.device_clock,
                    false,
                ) else {
                    // Drop VLAN-stripped (`TP_STATUS_VLAN_VALID`) or malformed
                    // ancillary frames without losing valid packets in the batch.
                    continue;
                };
                let mut timestamps = meta.timestamps;
                if !ts_config.rx_software {
                    timestamps.software = None;
                }
                if !ts_config.rx_hardware {
                    timestamps.hardware = None;
                }
                // SAFETY: `i < BURST_MAX`; pointer stays valid until the next
                // `receive_rx_burst` or `Drop`.
                let ptr = unsafe { slab_base.add(i * slot_cap) }.cast_const();
                burst.rx_slot_buf_idx[kept] = i as u8;
                burst.rx_slot_len[kept] = raw_len as u16;
                burst.rx_slot_ts[kept] = timestamps;
                burst.rx_slot_promoted[kept] = false;
                out[kept] = RxBurstSlot {
                    data: ptr,
                    len: raw_len as u16,
                    l3_good: false,
                    l4_good: false,
                    slot_token: kept as u32,
                    rss_hash: 0,
                    fdir_mark: 0,
                };
                kept += 1;
            }
            if kept > 0 {
                burst.rx_active_count = kept;
                return Ok(kept);
            }
            if n < cap {
                return Ok(0);
            }
        }
        Ok(0)
    }

    #[inline]
    fn release_rx_burst(&mut self, count: usize) {
        if let Some(burst) = self.burst.as_mut() {
            debug_assert!(count <= burst.rx_active_count);
            burst.rx_active_count = 0;
        }
    }

    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(self
            .promote_rx_slot_with_metadata(slot_token)?
            .map(|(frame, _)| frame))
    }

    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let Some(burst) = self.burst.as_mut() else {
            return Ok(None);
        };
        let idx = slot_token as usize;
        if idx >= burst.rx_active_count || burst.rx_slot_promoted[idx] {
            return Ok(None);
        }
        burst.rx_slot_promoted[idx] = true;
        let buf_idx = usize::from(burst.rx_slot_buf_idx[idx]);
        let len = usize::from(burst.rx_slot_len[idx]);
        let timestamps = burst.rx_slot_ts[idx];
        // SAFETY: `buf_idx < BURST_MAX` and `len <= burst.slot_cap`; `rx_slab`
        // holds the intact received frame bytes until the next `receive_rx_burst`.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                burst.rx_slab.ptr.as_ptr().add(buf_idx * burst.slot_cap),
                len,
            )
        };
        let frame = RxFrame::copy_from_slice(bytes);
        let meta = ReceivedPacket {
            len,
            timestamps,
            tcp_segment_size: None,
            l4_checksum: ntcp_io::RxChecksum::Unknown,
        };
        Ok(Some((frame, meta)))
    }

    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        if !self.fast_path_burst_supported()
            || flags.ipv4_checksum_offload
            || flags.tcp_checksum_offload
        {
            return Err(TransmitError::Unsupported);
        }
        let total = header
            .len()
            .checked_add(payload.len())
            .ok_or(TransmitError::InvalidInput)?;
        if total == 0 {
            return Err(TransmitError::InvalidInput);
        }
        let slot_cap = self.burst_slot_cap;
        if total > slot_cap {
            return Err(TransmitError::Unsupported);
        }
        let fd = self.fd.as_raw_fd();
        let burst = self
            .burst
            .get_or_insert_with(|| Box::new(AfPacketBurst::new(slot_cap)));
        if burst.tx_tail == BURST_TX_CAP {
            burst.flush_tx(fd).map_err(TransmitError::Other)?;
            if burst.tx_tail == BURST_TX_CAP {
                burst.compact_tx();
                if burst.tx_tail == BURST_TX_CAP {
                    return Ok(TxOutcome::WouldBlock);
                }
            }
        }
        let slot = burst.tx_tail;
        let offset = slot * slot_cap;
        let dst = &mut burst.tx_data[offset..offset + total];
        dst[..header.len()].copy_from_slice(header);
        if !payload.is_empty() {
            dst[header.len()..].copy_from_slice(payload);
        }
        burst.tx_len[slot] = total as u16;
        burst.tx_tail = slot + 1;
        Ok(TxOutcome::Submitted)
    }

    #[inline]
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        let Some(burst) = self.burst.as_mut() else {
            return Ok(0);
        };
        burst.flush_tx(self.fd.as_raw_fd())
    }
}

impl AsFd for AfPacket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl AsRawFd for AfPacket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ntcp_io::RX_BURST_MAX;

    pub(crate) fn backpressure(a: &mut impl PacketIo, b: &mut impl PacketIo) {
        let mut out = [0; 1024];
        for submitted in 0..10000 {
            let packet = [submitted as u8; 1024];
            if b.transmit(&packet).unwrap() == TxOutcome::WouldBlock {
                for sequence in 0..submitted {
                    assert_eq!(a.receive(&mut out).unwrap(), Some(1024));
                    assert_eq!(out, [sequence as u8; 1024]);
                }
                // The rejected send did not enqueue another copy.
                assert_eq!(a.receive(&mut out).unwrap(), None);
                assert_eq!(b.transmit(&packet).unwrap(), TxOutcome::Submitted);
                assert_eq!(a.receive(&mut out).unwrap(), Some(packet.len()));
                assert_eq!(out, packet);
                assert_eq!(a.receive(&mut out).unwrap(), None);
                return;
            }
        }
        panic!("queue never filled");
    }

    #[test]
    fn interrupted_transmit_is_unsubmitted() {
        // SAFETY: errno is thread-local; model the failed syscall result.
        unsafe { *libc::__errno_location() = libc::EINTR };
        assert_eq!(transmitted(-1, 4).unwrap(), TxOutcome::WouldBlock);
        assert_eq!(transmitted(4, 4).unwrap(), TxOutcome::Submitted);
        assert_eq!(
            transmitted(1, 4).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
    }

    #[test]
    fn validation() {
        for (index, protocol) in [(0, 3), (u32::MAX, 3), (1, 0)] {
            assert_eq!(
                AfPacket::bind(index, protocol).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(AfPacket::bind(i32::MAX as u32, 3).is_err());
        for protocols in [&[][..], &[0x0800, 0], &[3], &[0x0800; 9]] {
            assert_eq!(
                AfPacket::bind_protocols(1, protocols).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        // Loopback is not Ethernet, even when CAP_NET_RAW is available.
        let name = c"lo";
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert!(index != 0);
        assert_eq!(
            AfPacket::bind(index, 3).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    pub(crate) fn pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1; 2];
        // SAFETY: socketpair initializes two distinct owned fds on success.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let size: libc::c_int = 4096;
        for fd in fds {
            // SAFETY: size is a correctly sized socket option integer.
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&size as *const libc::c_int).cast(),
                        std::mem::size_of_val(&size) as libc::socklen_t,
                    )
                },
                0
            );
        }
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    pub(crate) fn flags(fd: RawFd) {
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }

    #[test]
    fn receive_aggregation_option_is_socket_local_and_failure_is_atomic() {
        let fd = match socket(libc::AF_PACKET, libc::SOCK_RAW, 0) {
            Ok(fd) => fd,
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(libc::EPERM));
                return;
            }
        };
        let mut io = AfPacket::from_test_fd(fd, false);
        io.enable_receive_aggregation().unwrap();
        io.enable_receive_aggregation().unwrap();
        let mut actual = 0;
        let mut len = std::mem::size_of_val(&actual) as libc::socklen_t;
        // SAFETY: private live socket and correctly sized writable option buffer.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    io.as_raw_fd(),
                    libc::SOL_PACKET,
                    libc::PACKET_VNET_HDR,
                    (&mut actual as *mut libc::c_int).cast(),
                    &mut len,
                )
            },
            0
        );
        assert_eq!(actual, 1);
        assert!(io.vnet_header);
        assert!(!io.fast_path_burst_supported());
        let (fd, _peer) = pair();
        let mut wrong = AfPacket::from_test_fd(fd, false);
        assert!(wrong.enable_receive_aggregation().is_err());
        assert!(!wrong.vnet_header);
    }

    #[test]
    fn output_mark_reaches_private_kernel_socket_and_can_be_cleared() {
        let mut io = AfPacket::from_test_fd(socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap(), false);
        assert!(io.packet_mark_supported());
        if let Err(error) = io.set_packet_mark(u32::MAX) {
            assert_eq!(error.raw_os_error(), Some(libc::EPERM));
            assert_eq!(io.packet_mark, 0);
            return; // Unprivileged test process; packet metadata isolation is tested separately.
        }
        for mark in [u32::MAX, 0, 666] {
            io.set_packet_mark(mark).unwrap();
            let mut actual = 0u32;
            let mut len = std::mem::size_of_val(&actual) as libc::socklen_t;
            // SAFETY: live socket and correctly sized writable option buffers.
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        io.fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_MARK,
                        (&mut actual as *mut u32).cast(),
                        &mut len,
                    )
                },
                0
            );
            assert_eq!(actual, mark);
        }
    }
    #[test]
    fn packets_and_ownership() {
        let (a, b) = pair();
        let mut a = AfPacket::from_test_fd(a, false);
        let mut b = AfPacket::from_test_fd(b, false);
        flags(a.as_raw_fd());
        assert_eq!(a.layer(), PacketLayer::Ethernet);
        assert_eq!(a.receive(&mut [0; 8]).unwrap(), None);
        let mut packet = *b"12345678";
        assert_eq!(b.transmit(&packet).unwrap(), TxOutcome::Submitted);
        packet.fill(0);
        let mut out = [0; 8];
        assert_eq!(a.receive(&mut out).unwrap(), Some(8));
        assert_eq!(&out, b"12345678");
        for capacity in [0, 7] {
            b.transmit(b"12345678").unwrap();
            assert_eq!(
                a.receive(&mut out[..capacity]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(a.receive(&mut out).unwrap(), None);
        }
        assert_eq!(
            transmitted(3, 4).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        backpressure(&mut a, &mut b);
        drop(a);
        assert!(b.transmit(b"x").is_err()); // peer fd was closed
    }

    #[test]
    fn transmit_packet_gathers_with_and_without_vnet_handles_backpressure_and_i8() {
        use ntcp_io::{
            ChunkSlice, ClockDescriptor, ClockDomain, Payload, PayloadSlice,
            TcpSegmentationRequest, TimestampUnit, TransmitTime, TxChunk, TxPart,
        };

        let (a, b) = pair();
        let mut a = AfPacket::from_test_fd(a, false);
        let mut b = AfPacket::from_test_fd(b, false);

        let mut chunk = TxChunk::heap(64);
        chunk.append(b"XXchunk-bodyYY");
        let shared = Payload::from_vec(b"ZZshared-tailWW".to_vec());
        let parts = [
            TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 2..12).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 4..4).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 2..13).unwrap()),
        ];
        let packet = TxPacket {
            header: b"ETH:",
            payload: &parts,
        };

        // Plain multi-part send (no vnet_header).
        assert_eq!(
            b.transmit_packet(&packet, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let mut out = [0u8; 64];
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], b"ETH:chunk-bodyshared-tail");

        // Zero-length packet without vnet_header.
        let empty_packet = TxPacket {
            header: &[],
            payload: &[TxPart::Chunk(ChunkSlice::new(&chunk, 0..0).unwrap())],
        };
        assert_eq!(
            b.transmit_packet(&empty_packet, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        assert_eq!(a.receive(&mut out).unwrap(), Some(0));

        // > 16 iovecs (heap spill path).
        let many_storage = Payload::from_vec((0..20u8).collect());
        let many_parts: Vec<TxPart<'_>> = (0..20)
            .map(|i| TxPart::Shared(PayloadSlice::new(&many_storage, i..i + 1).unwrap()))
            .collect();
        let many_packet = TxPacket {
            header: b"H",
            payload: &many_parts,
        };
        assert_eq!(
            b.transmit_packet(&many_packet, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let n = a.receive(&mut out).unwrap().unwrap();
        let mut expected = vec![b'H'];
        expected.extend(0..20u8);
        assert_eq!(&out[..n], expected.as_slice());

        // > UIO_MAXIOV (1024) iovecs (gather fallback path, with vnet_header).
        b.vnet_header = true;
        let huge_storage = Payload::from_vec((0..1025).map(|i| (i & 0xff) as u8).collect());
        let huge_parts: Vec<TxPart<'_>> = (0..1025)
            .map(|i| TxPart::Shared(PayloadSlice::new(&huge_storage, i..i + 1).unwrap()))
            .collect();
        let huge_packet = TxPacket {
            header: b"!",
            payload: &huge_parts,
        };
        assert_eq!(
            b.transmit_packet(&huge_packet, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let mut huge_out = vec![0u8; vnet::LEN + 1026];
        let n = a.receive(&mut huge_out).unwrap().unwrap();
        assert_eq!(n, vnet::LEN + 1026);
        assert_eq!(&huge_out[..vnet::LEN], &[0u8; vnet::LEN]);
        assert_eq!(huge_out[vnet::LEN], b'!');
        assert_eq!(&huge_out[vnet::LEN + 1..], huge_storage.as_slice());
        b.vnet_header = false;

        // With vnet_header enabled on sender: prepends zeroed vnet header in iov[0].
        b.vnet_header = true;
        assert_eq!(
            b.transmit_packet(&packet, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(n, vnet::LEN + b"ETH:chunk-bodyshared-tail".len());
        assert_eq!(&out[..vnet::LEN], &[0u8; vnet::LEN]);
        assert_eq!(&out[vnet::LEN..n], b"ETH:chunk-bodyshared-tail");

        // With vnet_header enabled on both sender and receiver: stripped cleanly.
        a.vnet_header = true;
        assert_eq!(
            b.transmit_packet(&packet, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let n = a.receive(&mut out).unwrap().unwrap();
        assert_eq!(&out[..n], b"ETH:chunk-bodyshared-tail");
        a.vnet_header = false;
        b.vnet_header = false;

        // I8 unsupported combinations and timestamp validation submit nothing.
        let when = Some(TransmitTime {
            value: 100,
            clock: ClockDescriptor {
                domain: ClockDomain::Monotonic,
                unit: TimestampUnit::Nanoseconds,
            },
        });
        let segmentation = Some(TcpSegmentationRequest {
            segment_payload_len: 10,
        });
        let timestamp = Some(TxTimestampRequest {
            cookie: 7,
            software: true,
            hardware: false,
        });
        let empty_timestamp = Some(TxTimestampRequest {
            cookie: 8,
            software: false,
            hardware: false,
        });
        for unsupported in [
            TransmitRequest {
                segmentation,
                ..Default::default()
            },
            TransmitRequest {
                segmentation,
                when,
                ..Default::default()
            },
            TransmitRequest {
                segmentation,
                timestamp,
                ..Default::default()
            },
            TransmitRequest {
                segmentation,
                timestamp: empty_timestamp,
                ..Default::default()
            },
            TransmitRequest {
                tcp_checksum_offload: true,
                ..Default::default()
            },
            TransmitRequest {
                tcp_checksum_offload: true,
                when,
                ..Default::default()
            },
            TransmitRequest {
                tcp_checksum_offload: true,
                timestamp,
                ..Default::default()
            },
            TransmitRequest {
                tcp_checksum_offload: true,
                timestamp: empty_timestamp,
                ..Default::default()
            },
            TransmitRequest {
                when,
                ..Default::default()
            },
            TransmitRequest {
                when,
                timestamp,
                ..Default::default()
            },
            // Timestamp requested when timestamps not enabled on socket.
            TransmitRequest {
                timestamp,
                ..Default::default()
            },
        ] {
            assert!(matches!(
                b.transmit_packet(&packet, unsupported),
                Err(TransmitError::Unsupported)
            ));
        }
        assert!(matches!(
            b.transmit_packet(
                &packet,
                TransmitRequest {
                    timestamp: empty_timestamp,
                    ..Default::default()
                }
            ),
            Err(TransmitError::InvalidInput)
        ));
        assert_eq!(a.receive(&mut out).unwrap(), None);

        // Timestamp capacity / unsupported source / duplicate cookie checks with State.
        b.timestamps = Some(
            State::new(TimestampConfig {
                tx_software: true,
                tx_completion_capacity: 1,
                ..Default::default()
            })
            .unwrap(),
        );
        // Hardware timestamp requested on software-only config -> Unsupported.
        assert!(matches!(
            b.transmit_packet(
                &packet,
                TransmitRequest {
                    timestamp: Some(TxTimestampRequest {
                        cookie: 1,
                        software: false,
                        hardware: true,
                    }),
                    ..Default::default()
                }
            ),
            Err(TransmitError::Unsupported)
        ));
        // Reserve capacity with a pending entry -> duplicate cookie is InvalidInput,
        // new cookie hits capacity WouldBlock without touching the socket.
        let pending_req = TxTimestampRequest {
            cookie: 10,
            software: true,
            hardware: false,
        };
        let id = b
            .timestamps
            .as_ref()
            .unwrap()
            .prepare(pending_req)
            .unwrap()
            .unwrap();
        b.timestamps.as_mut().unwrap().submitted(id, pending_req);
        assert!(matches!(
            b.transmit_packet(
                &packet,
                TransmitRequest {
                    timestamp: Some(pending_req),
                    ..Default::default()
                }
            ),
            Err(TransmitError::InvalidInput)
        ));
        assert_eq!(
            b.transmit_packet(
                &packet,
                TransmitRequest {
                    timestamp: Some(TxTimestampRequest {
                        cookie: 11,
                        software: true,
                        hardware: false,
                    }),
                    ..Default::default()
                }
            )
            .unwrap(),
            TxOutcome::WouldBlock
        );
        assert_eq!(a.receive(&mut out).unwrap(), None);
        b.timestamps = None;

        // Backpressure (WouldBlock) with multi-part TxPacket.
        let mut rx_buf = [0u8; 1024];
        let mut hit_would_block = false;
        let fill_shared = Payload::from_vec(vec![0xA5u8; 768]);
        let fill_parts = [TxPart::Shared(
            PayloadSlice::new(&fill_shared, 0..768).unwrap(),
        )];
        for submitted in 0..10000usize {
            let hdr = [submitted as u8; 256];
            let pkt = TxPacket {
                header: &hdr,
                payload: &fill_parts,
            };
            if b.transmit_packet(&pkt, TransmitRequest::default()).unwrap() == TxOutcome::WouldBlock
            {
                hit_would_block = true;
                for i in 0..submitted {
                    assert_eq!(a.receive(&mut rx_buf).unwrap(), Some(1024));
                    assert_eq!(&rx_buf[..256], &[i as u8; 256]);
                    assert_eq!(&rx_buf[256..], &[0xA5u8; 768]);
                }
                assert_eq!(a.receive(&mut rx_buf).unwrap(), None);
                assert_eq!(
                    b.transmit_packet(&pkt, TransmitRequest::default()).unwrap(),
                    TxOutcome::Submitted
                );
                assert_eq!(a.receive(&mut rx_buf).unwrap(), Some(1024));
                assert_eq!(&rx_buf[..256], &[submitted as u8; 256]);
                assert_eq!(&rx_buf[256..], &[0xA5u8; 768]);
                break;
            }
        }
        assert!(hit_would_block, "queue never filled");
    }

    #[test]
    fn burst_slot_cap_gating_for_mtu_and_vnet_header() {
        assert_eq!(burst_slot_cap_for_mtu(None), 0);
        assert_eq!(burst_slot_cap_for_mtu(Some(0)), 0);
        assert_eq!(burst_slot_cap_for_mtu(Some(576)), DEFAULT_BURST_SLOT_CAP);
        assert_eq!(burst_slot_cap_for_mtu(Some(1500)), DEFAULT_BURST_SLOT_CAP);
        assert_eq!(burst_slot_cap_for_mtu(Some(2030)), DEFAULT_BURST_SLOT_CAP);
        assert_eq!(burst_slot_cap_for_mtu(Some(2031)), 2112);
        assert_eq!(burst_slot_cap_for_mtu(Some(9000)), 9024);
        assert_eq!(burst_slot_cap_for_mtu(Some(9200)), 9280);
        assert_eq!(burst_slot_cap_for_mtu(Some(9201)), 0);
        assert_eq!(burst_slot_cap_for_mtu(Some(16_384)), 0);

        let (fd_a, fd_b) = pair();
        let mut vnet_io = AfPacket::from_test_fd(fd_a, true);
        assert!(!vnet_io.fast_path_burst_supported());
        let mut slots = [RxBurstSlot::default(); 4];
        assert_eq!(vnet_io.receive_rx_burst(&mut slots).unwrap(), 0);
        assert!(matches!(
            vnet_io.transmit_fast_path_copy_staged(b"hdr", b"body", FastPathTxFlags::default()),
            Err(TransmitError::Unsupported)
        ));

        let mut unknown_mtu = AfPacket::from_test_fd(fd_b, false);
        unknown_mtu.burst_slot_cap = 0;
        assert!(!unknown_mtu.fast_path_burst_supported());
        assert_eq!(unknown_mtu.receive_rx_burst(&mut slots).unwrap(), 0);
        assert!(matches!(
            unknown_mtu.transmit_fast_path_copy_staged(b"hdr", b"body", FastPathTxFlags::default()),
            Err(TransmitError::Unsupported)
        ));
    }

    #[test]
    fn burst_rx_tx_roundtrip_promote_truncation_and_validation() {
        let (rx_fd, tx_fd) = pair();
        let buf_sz: libc::c_int = 131_072;
        for fd in [rx_fd.as_raw_fd(), tx_fd.as_raw_fd()] {
            // SAFETY: live socket and properly sized option integer.
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&buf_sz as *const libc::c_int).cast(),
                        std::mem::size_of_val(&buf_sz) as libc::socklen_t,
                    )
                },
                0
            );
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUF,
                        (&buf_sz as *const libc::c_int).cast(),
                        std::mem::size_of_val(&buf_sz) as libc::socklen_t,
                    )
                },
                0
            );
        }
        let mut rx = AfPacket::from_test_fd(rx_fd, false);
        let mut tx = AfPacket::from_test_fd(tx_fd, false);
        assert!(rx.fast_path_burst_supported());
        assert!(rx.burst.is_none());
        assert!(tx.burst.is_none());

        // Validation rejects offloads, empty packets, and oversized packets without allocating/sending.
        for flags in [
            FastPathTxFlags {
                ipv4_checksum_offload: true,
                tcp_checksum_offload: false,
            },
            FastPathTxFlags {
                ipv4_checksum_offload: false,
                tcp_checksum_offload: true,
            },
        ] {
            assert!(matches!(
                tx.transmit_fast_path_copy_staged(b"hdr", b"payload", flags),
                Err(TransmitError::Unsupported)
            ));
        }
        assert!(matches!(
            tx.transmit_fast_path_copy_staged(b"", b"", FastPathTxFlags::default()),
            Err(TransmitError::InvalidInput)
        ));
        let oversized = vec![0xEEu8; DEFAULT_BURST_SLOT_CAP + 1];
        assert!(matches!(
            tx.transmit_fast_path_copy_staged(&oversized, b"", FastPathTxFlags::default()),
            Err(TransmitError::Unsupported)
        ));
        assert!(tx.burst.is_none());

        // Stage 20 frames; none appear on wire until flush_rpc_staged().
        for seq in 0..20u8 {
            let hdr = [seq, 0xA0, 0xB0, seq.wrapping_mul(3)];
            let body = vec![seq.wrapping_add(1); usize::from(seq) * 5];
            assert_eq!(
                tx.transmit_fast_path_copy_staged(&hdr, &body, FastPathTxFlags::default())
                    .unwrap(),
                TxOutcome::Submitted
            );
        }
        let mut slots = [RxBurstSlot::default(); RX_BURST_MAX];
        assert_eq!(rx.receive_rx_burst(&mut slots).unwrap(), 0);
        assert_eq!(tx.flush_fast_path_staged().unwrap(), 0);

        let n = rx.receive_rx_burst(&mut slots).unwrap();
        assert_eq!(n, 20);
        for (i, slot) in slots[..n].iter().enumerate() {
            let seq = i as u8;
            let expected_len = 4 + usize::from(seq) * 5;
            assert_eq!(usize::from(slot.len), expected_len);
            assert!(!slot.l3_good);
            assert!(!slot.l4_good);
            assert_eq!(slot.slot_token, i as u32);
            // SAFETY: active burst slot remains valid until release_rx_burst.
            let bytes = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
            assert_eq!(&bytes[..4], &[seq, 0xA0, 0xB0, seq.wrapping_mul(3)]);
            assert!(bytes[4..].iter().all(|&b| b == seq.wrapping_add(1)));
        }

        // Promote a couple of slots and verify double-promotion and out-of-range return None.
        let (frame3, meta3) = rx.promote_rx_slot_with_metadata(3).unwrap().unwrap();
        assert_eq!(meta3.len, 4 + 15);
        assert_eq!(meta3.timestamps, PacketTimestamps::default());
        assert_eq!(meta3.tcp_segment_size, None);
        assert!(rx.promote_rx_slot_with_metadata(3).unwrap().is_none());
        let frame19 = rx.promote_rx_slot(19).unwrap().unwrap();
        assert_eq!(frame19.len(), 4 + 95);
        assert!(rx.promote_rx_slot(19).unwrap().is_none());
        assert!(rx.promote_rx_slot(20).unwrap().is_none());
        rx.release_rx_burst(n);
        // Owned frames remain intact after releasing the burst.
        assert_eq!(&frame3.as_slice()[..4], &[3, 0xA0, 0xB0, 9]);
        assert_eq!(&frame19.as_slice()[..4], &[19, 0xA0, 0xB0, 57]);
        assert!(rx.promote_rx_slot(0).unwrap().is_none());

        // Oversized packet exceeding slot_cap is dropped via MSG_TRUNC while neighbors survive.
        assert_eq!(tx.transmit(b"before-trunc").unwrap(), TxOutcome::Submitted);
        let big = vec![0x5Au8; DEFAULT_BURST_SLOT_CAP + 64];
        assert_eq!(tx.transmit(&big).unwrap(), TxOutcome::Submitted);
        assert_eq!(tx.transmit(b"after-trunc").unwrap(), TxOutcome::Submitted);
        let n = rx.receive_rx_burst(&mut slots).unwrap();
        assert_eq!(n, 2);
        let (f0, _) = rx.promote_rx_slot_with_metadata(0).unwrap().unwrap();
        let (f1, _) = rx.promote_rx_slot_with_metadata(1).unwrap().unwrap();
        assert_eq!(f0.as_slice(), b"before-trunc");
        assert_eq!(f1.as_slice(), b"after-trunc");
        rx.release_rx_burst(n);
    }

    #[test]
    fn burst_tx_fifo_ordering_backpressure_and_mark_serialization() {
        let (rx_fd, tx_fd) = pair();
        let mut rx = AfPacket::from_test_fd(rx_fd, false);
        let mut tx = AfPacket::from_test_fd(tx_fd, false);

        // Interleave staged RPC TX with direct transmit and transmit_packet: FIFO order holds.
        assert_eq!(
            tx.transmit_fast_path_copy_staged(b"S0:", b"alpha", FastPathTxFlags::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        assert_eq!(
            tx.transmit_fast_path_copy_staged(b"S1:", b"beta", FastPathTxFlags::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        // Direct transmit flushes S0 and S1 first before sending D2.
        assert_eq!(tx.transmit(b"D2:gamma").unwrap(), TxOutcome::Submitted);
        assert_eq!(
            tx.transmit_fast_path_copy_staged(b"S3:", b"delta", FastPathTxFlags::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        // Direct transmit_packet flushes S3 first before sending P4.
        let direct_pkt = TxPacket {
            header: b"P4:epsilon",
            payload: &[],
        };
        assert_eq!(
            tx.transmit_packet(&direct_pkt, TransmitRequest::default())
                .unwrap(),
            TxOutcome::Submitted
        );
        let mut out = [0u8; 64];
        for expected in [
            &b"S0:alpha"[..],
            &b"S1:beta"[..],
            &b"D2:gamma"[..],
            &b"S3:delta"[..],
            &b"P4:epsilon"[..],
        ] {
            let len = rx.receive(&mut out).unwrap().unwrap();
            assert_eq!(&out[..len], expected);
        }
        assert_eq!(rx.receive(&mut out).unwrap(), None);

        // Fill the small socketpair buffer + 32-slot TX stage until WouldBlock.
        let mut submitted = 0u32;
        let mut hit_would_block = false;
        let payload = [0x33u8; 508];
        for seq in 0..4000u32 {
            let hdr = seq.to_be_bytes();
            match tx
                .transmit_fast_path_copy_staged(&hdr, &payload, FastPathTxFlags::default())
                .unwrap()
            {
                TxOutcome::Submitted => submitted += 1,
                TxOutcome::WouldBlock => {
                    hit_would_block = true;
                    break;
                }
                TxOutcome::Rejected => panic!("unexpected Rejected"),
            }
        }
        assert!(hit_would_block, "staged TX queue never filled");

        // While staged frames remain blocked, direct TX and mark mutation must not overtake them.
        assert_eq!(tx.transmit(b"overtake").unwrap(), TxOutcome::WouldBlock);
        assert_eq!(
            tx.transmit_packet(&direct_pkt, TransmitRequest::default())
                .unwrap(),
            TxOutcome::WouldBlock
        );
        assert_eq!(
            tx.set_packet_mark(42).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            tx.enable_receive_aggregation().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Drain receiver and flush repeatedly: every submitted packet arrives once in strict FIFO order.
        let mut received = 0u32;
        let mut rx_slots = [RxBurstSlot::default(); RX_BURST_MAX];
        loop {
            let n = rx.receive_rx_burst(&mut rx_slots).unwrap();
            for slot in &rx_slots[..n] {
                assert_eq!(usize::from(slot.len), 512);
                // SAFETY: active burst slot valid until release_rx_burst.
                let bytes = unsafe { std::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let seq = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                assert_eq!(seq, received);
                assert!(bytes[4..].iter().all(|&b| b == 0x33));
                received += 1;
            }
            rx.release_rx_burst(n);
            let remaining = tx.flush_transmit().unwrap();
            if n == 0 && remaining == 0 {
                break;
            }
        }
        assert_eq!(received, submitted);
    }

    #[test]
    fn burst_rx_preserves_software_timestamps_on_promote() {
        let rx_fd = socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        let tx_fd = socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        // Bind receiver to 127.0.0.1:0.
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as u16;
        addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        addr.sin_port = 0;
        assert_eq!(
            unsafe {
                libc::bind(
                    rx_fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&addr) as libc::socklen_t,
                )
            },
            0
        );
        let mut addr_len = std::mem::size_of_val(&addr) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockname(
                    rx_fd.as_raw_fd(),
                    (&mut addr as *mut libc::sockaddr_in).cast(),
                    &mut addr_len,
                )
            },
            0
        );
        assert_eq!(
            unsafe {
                libc::connect(
                    tx_fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&addr) as libc::socklen_t,
                )
            },
            0
        );

        let mut rx = AfPacket::from_test_fd(rx_fd, false);
        let mut tx = AfPacket::from_test_fd(tx_fd, false);
        rx.enable_timestamps(TimestampConfig {
            rx_software: true,
            ..Default::default()
        })
        .unwrap();
        assert!(rx.fast_path_burst_supported());

        for i in 0..4u8 {
            assert_eq!(
                tx.transmit_fast_path_copy_staged(b"ts-", &[i; 8], FastPathTxFlags::default())
                    .unwrap(),
                TxOutcome::Submitted
            );
        }
        assert_eq!(tx.flush_fast_path_staged().unwrap(), 0);

        let mut slots = [RxBurstSlot::default(); 8];
        let mut received = 0usize;
        for _ in 0..10 {
            let n = rx.receive_rx_burst(&mut slots).unwrap();
            for s in 0..n {
                let (frame, meta) = rx.promote_rx_slot_with_metadata(s as u32).unwrap().unwrap();
                assert_eq!(&frame.as_slice()[..3], b"ts-");
                assert_eq!(frame.as_slice()[3..], [received as u8; 8]);
                let sw = meta
                    .timestamps
                    .software
                    .expect("promoted burst slot should preserve RX software timestamp");
                assert_eq!(sw.source, ntcp_io::TimestampSource::Software);
                assert_eq!(sw.point, ntcp_io::TimestampPoint::KernelReceive);
                assert!(sw.value > 0);
                assert!(meta.timestamps.hardware.is_none());
                received += 1;
            }
            rx.release_rx_burst(n);
            if received == 4 {
                break;
            }
            std::thread::yield_now();
        }
        assert_eq!(received, 4);
    }
}
