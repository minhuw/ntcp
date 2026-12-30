mod calibration;
#[cfg(all(target_os = "linux", feature = "example-support"))]
pub mod example_support;
mod helpers;
#[cfg(target_os = "linux")]
pub mod mem;
mod ring;
pub mod slab;
#[cfg(feature = "tx-acceptance")]
mod tx_acceptance;
#[cfg(feature = "tx-acceptance")]
pub use tx_acceptance::TxToken;
pub use calibration::{
    CalibrationError, ClockCalibration, ClockFit, MAX_CALIBRATION_WINDOW, bracketed_reading,
};
pub use helpers::{
    Rss, RssAlgorithm, build_default_reta, fnv1a64, frames_same_tcp_flow, ipv4_frame_l3,
    lock_unpoisoned, normalize_pci_addr, parse_mac_address, read_hex_u16, read_numa_node,
    read_trimmed, take_queue_slot, tcp_frame_l3, transmit_error_to_io, transmit_error_to_seg,
    validate_reta, validate_tso_header, validate_tso_tcp_options,
};
#[cfg(target_os = "linux")]
pub use linux::monotonic_ns;
pub use ntcp_buffer::{
    ChunkSlice, HeapChunkSource, Payload, PayloadSlice, RxFrame, RxFrameCount, RxFrameVtable,
    StablePayloadStorage, TxChunk, TxChunkReturns, TxChunkSource, TxChunkVtable, TxPacket, TxPart,
};
pub use ring::FreeIndexRing;
use std::{borrow::Cow, io};

/// Header bytes owned by the sender, followed by immutable shared payload ranges.
/// Only the header may be copied by a zero-copy backend. Payload leases must be
/// retained until the device/driver has finished reading the original storage.
#[derive(Debug, Default)]
pub struct OwnedPacket {
    pub header: Vec<u8>,
    pub payload: Vec<Payload>,
}
impl OwnedPacket {
    pub fn checked_len(&self) -> Option<usize> {
        self.payload
            .iter()
            .try_fold(self.header.len(), |n, p| n.checked_add(p.len()))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZeroCopyCapabilities {
    pub max_payload_segments: usize,
    pub max_packet_len: usize,
}

/// How `transmit_packet` hands a packet to the device: the options the
/// separate transmit methods take, together.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransmitRequest {
    /// The device completes the IPv4 header checksum (scalar IPv4 frames with
    /// header checksum zeroed).
    pub ipv4_checksum_offload: bool,
    /// The device completes the TCP checksum, as for
    /// `transmit_tcp_checksum_offload`.
    pub tcp_checksum_offload: bool,
    /// The packet is an aggregate the device segments, as for
    /// `transmit_segmented`.
    pub segmentation: Option<TcpSegmentationRequest>,
    /// TX timestamps requested, as for `transmit_with_timestamp`.
    pub timestamp: Option<TxTimestampRequest>,
    /// Send at this time, as for `transmit_at`.
    pub when: Option<TransmitTime>,
}

/// Why `transmit_packet` failed. Unsupported and InvalidInput certify that
/// nothing was submitted, so the caller may fall back (to a copy, to
/// software segmentation, to no timestamp); Other is uncertain and must not
/// authorize a fallback or a retransmission on its own, as for
/// `TcpSegmentationError`.
#[derive(Debug)]
pub enum TransmitError {
    Unsupported,
    InvalidInput,
    Other(io::Error),
}

impl std::fmt::Display for TransmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("transmit request unsupported (not submitted)"),
            Self::InvalidInput => f.write_str("invalid transmit request (not submitted)"),
            Self::Other(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for TransmitError {}

impl From<TcpSegmentationError> for TransmitError {
    fn from(error: TcpSegmentationError) -> Self {
        match error {
            TcpSegmentationError::Unsupported => Self::Unsupported,
            TcpSegmentationError::InvalidInput => Self::InvalidInput,
            TcpSegmentationError::Other(error) => Self::Other(error),
        }
    }
}

// An error from a transmit method that validates before it submits:
// Unsupported, and InvalidInput where the method says so, certify that
// nothing was submitted; anything else stays uncertain.
fn certified(error: io::Error, invalid_input_certified: bool) -> TransmitError {
    match error.kind() {
        io::ErrorKind::Unsupported => TransmitError::Unsupported,
        io::ErrorKind::InvalidInput if invalid_input_certified => TransmitError::InvalidInput,
        _ => TransmitError::Other(error),
    }
}

// One contiguous packet through the transmit method `request` names. The
// separate methods take no combination of segmentation with timestamps or
// scheduling, nor of checksum offload with either: those are Unsupported
// here, before anything is submitted.
fn transmit_contiguous<P: PacketIo + ?Sized>(
    io: &mut P,
    packet: &[u8],
    request: TransmitRequest,
) -> Result<TxOutcome, TransmitError> {
    let TransmitRequest {
        ipv4_checksum_offload,
        tcp_checksum_offload,
        segmentation,
        timestamp,
        when,
    } = request;
    if ipv4_checksum_offload {
        return Err(TransmitError::Unsupported);
    }
    if let Some(segmentation) = segmentation {
        if timestamp.is_some() || when.is_some() {
            return Err(TransmitError::Unsupported);
        }
        return Ok(io.transmit_segmented(packet, segmentation)?);
    }
    if tcp_checksum_offload && (timestamp.is_some() || when.is_some()) {
        return Err(TransmitError::Unsupported);
    }
    if let Some(when) = when {
        return io
            .transmit_at(packet, when, timestamp)
            .map_err(|e| certified(e, true));
    }
    if let Some(timestamp) = timestamp {
        return io
            .transmit_with_timestamp(packet, timestamp)
            .map_err(|e| certified(e, true));
    }
    if tcp_checksum_offload {
        return io
            .transmit_tcp_checksum_offload(packet)
            .map_err(|e| certified(e, false));
    }
    io.transmit(packet).map_err(TransmitError::Other)
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod linux;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketLayer {
    Ip,
    Ethernet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxOutcome {
    Submitted,
    WouldBlock,
    // Synchronous local rejection: no packet, timestamp request or scheduled
    // object was submitted. Never report this for unknown/asynchronous errors.
    Rejected,
}

// Explicit aggregate submission; all maxima are in layer() bytes, not IP MTU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpSegmentationCapabilities {
    pub max_aggregate_len: usize,
    pub max_segments: usize,
    // Sum of emitted layer bytes, including repeated headers and L2 padding,
    // excluding FCS/preamble.
    pub max_wire_bytes: usize,
    pub local_ip_mtu: u32,
    // The device keeps PSH and FIN only on the last emitted segment / CWR
    // only on the first, as Linux does (tcp_gso_segment, NETIF_F_TSO_ECN).
    // False: the aggregate must not carry it. Other flags and TCP options
    // are backend-specific.
    pub allow_psh: bool,
    pub allow_cwr: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpSegmentationRequest {
    pub segment_payload_len: usize,
}

#[derive(Debug)]
pub enum TcpSegmentationError {
    // Both typed rejections certify no submission; software fallback is safe.
    Unsupported,
    InvalidInput,
    // Unknown failure: MUST NOT authorize fallback or retransmit on its own.
    Other(io::Error),
}

impl std::fmt::Display for TcpSegmentationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("TCP segmentation unsupported (not submitted)"),
            Self::InvalidInput => f.write_str("invalid TCP aggregate (not submitted)"),
            Self::Other(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for TcpSegmentationError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampSource {
    Software,
    Hardware,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampPoint {
    UserReceive,
    UserTransmit,
    KernelReceive,
    KernelTransmit,
    DeviceReceive,
    DeviceTransmit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockDomain {
    Realtime,
    Monotonic,
    Device(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimestampUnit {
    Nanoseconds,
    // Host-assigned calibration identity. No implicit conversion to nanoseconds.
    RawTicks { identity: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockDescriptor {
    pub domain: ClockDomain,
    pub unit: TimestampUnit,
}

// Absolute value in an explicit clock; no implicit clock conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransmitTime {
    pub value: u64,
    pub clock: ClockDescriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxSchedulingCapabilities {
    pub clock: ClockDescriptor,
    pub hardware: bool,
}

// Best-effort negative observation, not a delivery completion. Requested time
// is identity, not a unique cookie. errno/code are native backend diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxSchedulingError {
    pub when: TransmitTime,
    pub errno: u32,
    pub code: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketTimestamp {
    pub value: u64,
    pub source: TimestampSource,
    pub point: TimestampPoint,
    pub clock: ClockDescriptor,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PacketTimestamps {
    pub software: Option<PacketTimestamp>,
    pub hardware: Option<PacketTimestamp>,
}

/// What the receiving device reported about a packet's transport (TCP or
/// UDP) checksum, as DPDK reports it (RTE_MBUF_F_RX_L4_CKSUM_*). Only Good
/// lets a consumer skip its own verification, as Linux trusts a driver's
/// CHECKSUM_UNNECESSARY (skb_checksum_init in tcp_v4_rcv).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RxChecksum {
    /// Not verified by the device, or not reported: DPDK's UNKNOWN, and its
    /// NONE (the packet's checksum field is not final).
    #[default]
    Unknown,
    /// The device verified it over exactly the bytes delivered.
    Good,
    /// The device found it wrong. A consumer verifies it again, as Linux
    /// drivers hand such a packet up as CHECKSUM_NONE (ixgbe_rx_checksum,
    /// mlx5e_handle_csum): the device's verdict alone drops nothing.
    Bad,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceivedPacket {
    pub len: usize,
    pub timestamps: PacketTimestamps,
    // Original full TCP segment payload size of a checksummed aggregate.
    // None means ordinary raw ingress, never an inferred segmentation hint.
    pub tcp_segment_size: Option<std::num::NonZeroU16>,
    // The device's verdict on this packet's transport checksum; Unknown
    // unless the backend reports one.
    pub l4_checksum: RxChecksum,
}

/// Result of attempting to inspect and synchronously consume the front
/// receive frame via [`PacketIo::consume_unannotated_frame`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BorrowedFrame {
    /// The receive queue was polled and had no packet available.
    Empty,
    /// The front frame was accepted by the closure and released.
    Consumed,
    /// The front frame was not consumed (backend does not support borrowed
    /// views, frame carries unsupported annotations or `RxChecksum::Bad`,
    /// or the closure returned `false`). Call `receive_frame_into` /
    /// `receive_frame` to take it normally.
    Deferred,
}

/// Maximum packets returned in one burst RX call.
pub const RX_BURST_MAX: usize = 64;

/// One packet slot borrowed directly from a backend's active RX burst ring.
///
/// The `data` pointer covers `len` bytes and remains valid until the caller
/// invokes [`PacketIo::release_rx_burst`] or transfers ownership via
/// [`PacketIo::promote_rx_slot`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RxBurstSlot {
    pub data: *const u8,
    pub len: u16,
    pub l3_good: bool,
    pub l4_good: bool,
    pub slot_token: u32,
    pub rss_hash: u32,
    pub fdir_mark: u32,
}

impl Default for RxBurstSlot {
    fn default() -> Self {
        Self {
            data: core::ptr::null(),
            len: 0,
            l3_good: false,
            l4_good: false,
            slot_token: 0,
            rss_hash: 0,
            fdir_mark: 0,
        }
    }
}

/// Hardware offload flags for [`PacketIo::transmit_fast_path_copy_staged`] and
/// [`PacketIo::transmit_fast_path_in_place_staged`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathTxFlags {
    pub ipv4_checksum_offload: bool,
    pub tcp_checksum_offload: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxTimestampRequest {
    pub cookie: u64,
    pub software: bool,
    pub hardware: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxTimestampCompletion {
    pub cookie: u64,
    pub timestamp: PacketTimestamp,
}

// Packet buffers a backend or its device ran short of, cumulative since it
// started, as the device reports them (a host that resets the device's
// counters resets these). Zero where the backend has no such buffers or
// does not know, except rx_missed, which says when it is not measured. None
// of these packets reached the stack, or left it: they are not discards the
// stack made.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceCounters {
    // Receive buffer allocation failures (DPDK rte_eth_stats rx_nombuf): the
    // driver found its receive pool empty while refilling the RX ring.
    // Failures, not packets: the packets the device then had no posted
    // buffer for are rx_missed.
    pub rx_nombuf: u64,
    // Received packets the device dropped for want of a posted receive
    // buffer, its RX ring full (DPDK imissed, mlx5's out_of_buffer; Linux's
    // rx_missed_errors). Unmeasured where the backend cannot count its own
    // queues' drops, never zero or another source's count in their place.
    pub rx_missed: Measurement,
    // Transmit attempts that found the transmit pool empty. Each returned
    // WouldBlock and kept nothing: the packet stays the caller's to retry.
    pub tx_nombuf: u64,
}

/// A device counter's value, or why the backend does not measure it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Measurement {
    Measured(u64),
    /// Not measured, for the reason given: no count stands in for it.
    Unmeasured(Cow<'static, str>),
}

impl Measurement {
    pub const fn value(&self) -> Option<u64> {
        match self { Self::Measured(v) => Some(*v), Self::Unmeasured(_) => None }
    }
    pub fn unmeasured_reason(&self) -> Option<&str> {
        match self { Self::Measured(_) => None, Self::Unmeasured(reason) => Some(reason) }
    }
}

/// Nothing read yet: unmeasured, not zero.
impl Default for Measurement {
    fn default() -> Self { Self::Unmeasured(Cow::Borrowed("not read")) }
}

/// One RX queue's optional hardware-poll diagnostic, sampled by its owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxPollWindow {
    /// Largest start-to-start interval whose two polls fell after the prior
    /// snapshot, including empty polls. None until two polls have started.
    pub max_gap_ns: Option<u64>,
    /// Cumulative calls that returned all of a nonzero request.
    pub full_bursts: u64,
}

/// When a backend's device is done with a frame it submitted, for
/// autocorking: Linux's tcp_push holds a small write while an earlier data
/// skb of the socket is still in the qdisc or device (sk_wmem_alloc, freed
/// at TX completion). Completion only decides whether a push holds; the
/// next drive sends whatever a push held, whatever the completion state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TxCompletion {
    /// Done when `transmit` returns: the frame was copied out (TUN,
    /// AF_PACKET, in-memory wires). Never holds.
    #[default]
    Synchronous,
    /// Learned only when the owner polls the device again: a frame
    /// submitted before a drive counts as completed at that drive (DPDK,
    /// whose PMD frees transmitted mbufs only in later bursts).
    NextPoll,
    /// Completions counted in submission order (`tx_submissions_completed`),
    /// as a completion ring reports them (AF_XDP).
    Counter,
}

// Enabled adapter paths, not a guarantee that every packet has metadata.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimestampCapabilities {
    pub rx_software: bool,
    pub rx_hardware: bool,
    pub tx_software: bool,
    pub tx_hardware: bool,
    pub tx_completion_capacity: usize,
}

// Packet operations do bounded, nonblocking work on one complete packet. The caller
// owns its buffers: receive copies into out, transmit retains no borrow.
// Ordinary transmit transfers a copy; explicit transmit_zero_copy instead
// retains owning immutable leases until reclamation. Submitted implies neither
// wire delivery nor a TCP acknowledgement, nor that the device has the frame
// yet (flush_transmit). DMA buffers are reclaimed internally.
// None/WouldBlock leaves the caller free to retry. Errors never report a
// truncated packet as valid. Drivers, threads and scheduling belong to callers.
//
// A returned error is final: owners stop on it (an EMSGSIZE and the certified
// refusals below aside). So a driver reports what passes, and has taken no
// packet, as "try again": WouldBlock from a transmit, the frames still staged
// from a flush, None from a receive. That is EAGAIN; EINTR and ENOBUFS (a full
// queue discipline or driver, no memory for the packet) on transmit; ENETDOWN
// (the link is down for now) on both; and whatever else its device says in
// their place (TUN: EIO). A device that is gone (ENODEV, ENXIO, EBADF) is an
// error, for an owner that only receives as well.
pub trait PacketIo {
    fn layer(&self) -> PacketLayer;

    fn zero_copy_capabilities(&self) -> Option<ZeroCopyCapabilities> {
        None
    }
    // Request reclamation of at most budget completed transmissions. This is
    // service work, not proof of wire delivery or a TCP acknowledgement. An
    // asynchronous shared backend must also make progress when TX is idle.
    fn reclaim_transmit(&mut self, _budget: usize) -> io::Result<usize> {
        Ok(0)
    }
    // Hand the device what this backend staged. A backend may keep frames
    // its transmit calls reported Submitted, and give them to the device
    // together, ringing its doorbell once (Linux's xmit_more), here or when
    // its stage fills. Every owner calls this at the end of each egress
    // pass: a staged frame waits for nothing else. What the device has no
    // room for stays staged, in order, for the next flush, and transmit
    // calls return WouldBlock while the stage is full. Returns how many
    // frames stay staged: nonzero is backpressure, which the owner's next
    // pass retries as it retries a WouldBlock frame. The default: a backend
    // that hands every frame to the device in its transmit call.
    fn flush_transmit(&mut self) -> io::Result<usize> {
        Ok(0)
    }
    // Whether what last kept a frame back, in a transmit or a flush, ends
    // without the device or its descriptor saying so (ENOBUFS, ENETDOWN): the
    // owner waits a little before it tries again. Asked only after a call that
    // kept one back. False, the default: a full ring or socket buffer.
    fn tx_retry_later(&self) -> bool {
        false
    }
    // Storage registration/mapping is backend-specific. A positive result must
    // remain valid while the borrowed backend configuration is unchanged.
    fn zero_copy_payload_supported(&self, _payload: &Payload) -> bool {
        false
    }
    // Submitted retains shared leases until actual TX reclamation. WouldBlock
    // retains nothing. Unsupported/InvalidInput certify no submission; all other
    // errors must be treated as uncertain, just as ordinary transmit errors.
    fn transmit_zero_copy(&mut self, _packet: &OwnedPacket) -> io::Result<TxOutcome> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shared TX unsupported",
        ))
    }

    // Current interface IP MTU, including IP header, excluding L2/FCS.
    // Read-only control-plane query; unknown is distinct from a failed query.
    // May block: Linux's synchronous rtnetlink send can wait for kernel locks
    // before the response poll. Call outside latency-sensitive packet service.
    // Linux queries use the caller's current network namespace.
    //= https://www.rfc-editor.org/rfc/rfc4821#section-3
    //= reason=PacketIo reports IP MTU separately from layer-unit buffer capacity. Executable backend fixture distinguishes9000 IP MTU from3514 Ethernet/3500 IP capacity; no physical-link enforcement claim.
    //# MTU: Maximum Transmission Unit, the size in bytes of the largest IP packet,
    //# including the IP header and payload, that can be transmitted on a link or path. Note
    //# that this could more properly be called the IP MTU, to be consistent with how other
    //# standards organizations use the acronym MTU.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-3
    //= reason=PacketIo reports IP MTU separately from layer-unit buffer capacity. Executable backend fixture distinguishes9000 IP MTU from3514 Ethernet/3500 IP capacity; no physical-link enforcement claim.
    //# Link MTU: The Maximum Transmission Unit, i.e., maximum IP packet size in bytes, that
    //# can be conveyed in one piece over a link. Be aware that this definition is different
    //# from the definition used by other standards organizations.

    //= https://www.rfc-editor.org/rfc/rfc4821#section-3
    //= reason=PacketIo reports IP MTU separately from layer-unit buffer capacity. Executable backend fixture distinguishes9000 IP MTU from3514 Ethernet/3500 IP capacity; no physical-link enforcement claim.
    //# For IETF documents, link MTU is uniformly defined as the IP MTU over the link. This
    //# includes the IP header, but excludes link layer headers and other framing that is
    //# not part of IP or the IP payload.

    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        Ok(None)
    }

    // Independent adapter buffer limit in layer() bytes, not a path/link MTU.
    // Ethernet includes its 14-byte header, not FCS. None means unknown.
    fn max_packet_len(&self) -> Option<usize> {
        None
    }

    // Host-local output policy metadata, never encoded into packet bytes.
    // Owners serialize this setting with submission and must restore zero for
    // unmarked flows. Unsupported backends reject nonzero marks explicitly.
    fn packet_mark_supported(&self) -> bool {
        false
    }
    fn set_packet_mark(&mut self, mark: u32) -> io::Result<()> {
        if mark == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "packet marks unsupported",
            ))
        }
    }

    /// Read on demand, never on the packet path: a backend may ask its device
    /// (DPDK `rte_eth_stats_get`, which mlx5 serves with a system call).
    /// Returns an error when querying the device fails rather than fabricating
    /// zeros. Backends without device counters inherit
    /// `Err(io::ErrorKind::Unsupported)` rather than silently returning zeros.
    fn device_counters(&self) -> io::Result<DeviceCounters> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "device counters unsupported by backend",
        ))
    }

    /// Finish this queue's RX poll interval and begin the next. Ordinary
    /// device counter reads never reset it. None when unavailable.
    fn take_rx_poll_window(&self) -> Option<RxPollWindow> {
        None
    }

    // How the device completes what this backend submits (`TxCompletion`).
    fn tx_completion(&self) -> TxCompletion {
        TxCompletion::Synchronous
    }
    // A `TxCompletion::Counter` backend: how many of its submissions (each
    // transmit call that returned Submitted, an aggregate one) the device
    // has completed, oldest first. Read on the push path: a load, no device
    // access.
    fn tx_submissions_completed(&self) -> u64 {
        0
    }

    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>>;
    // Synchronous TX EMSGSIZE rejects this packet before submission, including
    // timestamp/scheduled TX. Other errors do NOT imply non-submission; async
    // scheduling errors are observations, not synchronous TX rejections.
    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome>;

    /// The next position in this queue's active TX acceptance recording.
    /// `None` means unsupported or inactive. Require `Some` at setup. The
    /// count starts at zero and advances only by the prefix the device
    /// accepts. Each control or TSO aggregate counts once. Staging alone
    /// never advances it. The count still advances after recording loss
    /// and cannot certify a complete trace.
    ///
    /// An active recorder must handle all four tagged calls as described by
    /// [`TxToken`]. Other backends retain their usual submission semantics.
    #[cfg(feature = "tx-acceptance")]
    fn tx_acceptance_position(&self) -> Option<u64> {
        None
    }

    /// [`Self::transmit`] with a recording token for this call only.
    #[cfg(feature = "tx-acceptance")]
    fn transmit_tagged(&mut self, packet: &[u8], _token: TxToken) -> io::Result<TxOutcome> {
        self.transmit(packet)
    }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        None
    }

    // The device computes the TCP checksum of every frame handed to
    // transmit_tcp_checksum_offload, as a Linux device with NETIF_F_IP_CSUM
    // and NETIF_F_IPV6_CSUM completes a CHECKSUM_PARTIAL skb.
    fn tcp_checksum_offload(&self) -> bool {
        false
    }

    // `transmit` of one TCP segment over IPv4 (any header length) or IPv6
    // (base header, Next Header TCP), its IPv4 header checksum complete and
    // its TCP checksum field holding the pseudo-header sum, which the
    // device completes. Unsupported certifies no submission; other
    // outcomes as for transmit.
    fn transmit_tcp_checksum_offload(&mut self, _packet: &[u8]) -> io::Result<TxOutcome> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP checksum offload unsupported",
        ))
    }

    // Contiguous normal-length aggregate headers plus payload, not a wire packet.
    // Backend-specific header/checksum restrictions apply. No scheduling or TX
    // timestamp combination. Submitted transfers the WHOLE aggregate copy;
    // WouldBlock transfers NONE. Only typed rejections certify safe fallback.
    fn transmit_segmented(
        &mut self,
        _packet: &[u8],
        _request: TcpSegmentationRequest,
    ) -> Result<TxOutcome, TcpSegmentationError> {
        Err(TcpSegmentationError::Unsupported)
    }

    fn tx_scheduling_capabilities(&self) -> Option<TxSchedulingCapabilities> {
        None
    }

    // Validate clock, horizon and optional timestamp sources before submission.
    // WouldBlock consumes neither packet nor request. Never fall back to an
    // immediate send on failure. Submitted is ownership, NOT scheduling success.
    fn transmit_at(
        &mut self,
        _packet: &[u8],
        _when: TransmitTime,
        _timestamp: Option<TxTimestampRequest>,
    ) -> io::Result<TxOutcome> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "scheduled TX unsupported",
        ))
    }

    // Bounded nonblocking polling; absence is NOT evidence of delivery. When
    // timestamps share a queue, callers must budget both polling APIs.
    fn poll_tx_scheduling_error(&mut self) -> io::Result<Option<TxSchedulingError>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "scheduled TX unsupported",
        ))
    }

    fn timestamp_capabilities(&self) -> TimestampCapabilities {
        TimestampCapabilities::default()
    }

    #[inline(always)]
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        self.receive(out).map(|packet| {
            packet.map(|len| ReceivedPacket {
                len,
                timestamps: PacketTimestamps::default(),
                tcp_segment_size: None,
                l4_checksum: RxChecksum::Unknown,
            })
        })
    }

    // Validate every requested source before submission. Unsupported requests
    // must have no TX side effects. WouldBlock consumes neither packet nor
    // request. Implementations bound outstanding requests/completions and
    // preserve the opaque cookie; callers keep cookies unique while pending.
    // Requesting both sources may produce two separate completions. Submission
    // alone is not a device timestamp, and completion is not a TCP ACK.
    fn transmit_with_timestamp(
        &mut self,
        _packet: &[u8],
        request: TxTimestampRequest,
    ) -> io::Result<TxOutcome> {
        if !request.software && !request.hardware {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty timestamp request",
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TX timestamps unsupported",
        ))
    }

    // Release an outstanding request without affecting its submitted packet.
    // True means a request was cancelled; false means none was pending. A
    // backend must discard late completions without binding them to a reused
    // cookie. Cancellation is bounded and nonblocking like completion polling.
    fn cancel_tx_timestamp(&mut self, _cookie: u64) -> io::Result<bool> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TX timestamp cancellation unsupported",
        ))
    }

    // Bounded, nonblocking work returning at most one observation. None means
    // not ready; consumers must budget polls. No clock sampling is implied.
    fn poll_tx_timestamp(&mut self) -> io::Result<Option<TxTimestampCompletion>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TX timestamps unsupported",
        ))
    }

    // One received packet as a frame the caller keeps, as receive_with_metadata
    // receives one: what the device reported about it (`len` is the frame's
    // length), the frame itself put in `frame`, which the caller passes
    // empty and which a call that receives nothing leaves empty. The frame
    // is written where the caller keeps it, not returned, so that it is not
    // moved again through every layer between the backend and the caller.
    // A backend that receives into its own memory (a DPDK mbuf, an AF_XDP
    // UMEM frame) hands that over and ignores scratch. The default, for
    // every backend that copies, receives into scratch, sized as for
    // receive, and copies the packet into a heap frame of its length, so the
    // frame's truesize is what it holds.
    fn receive_frame(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
    ) -> io::Result<Option<ReceivedPacket>> {
        let Some(metadata) = self.receive_with_metadata(scratch)? else {
            return Ok(None);
        };
        let bytes = scratch.get(..metadata.len).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "backend returned an invalid packet length",
            )
        })?;
        *frame = Some(RxFrame::copy_from_slice(bytes));
        Ok(Some(metadata))
    }

    /// Receive into caller-owned frame and metadata slots. A successful
    /// reception replaces all metadata, including any previous timestamps.
    /// Returns false when the queue is empty.
    fn receive_frame_into(
        &mut self,
        scratch: &mut [u8],
        frame: &mut Option<RxFrame>,
        metadata: &mut ReceivedPacket,
    ) -> io::Result<bool> {
        let Some(packet) = self.receive_frame(scratch, frame)? else {
            return Ok(false);
        };
        *metadata = packet;
        Ok(true)
    }

    /// Inspect the front direct receive frame when it carries no annotations
    /// other than an optional hardware L4 checksum verdict (`RxChecksum::Unknown`
    /// or `RxChecksum::Good`). If the consumer handles its bytes synchronously
    /// and returns `true`, the backend releases the frame and returns
    /// [`BorrowedFrame::Consumed`]. Returning `false` leaves the front packet
    /// available to normal receive ([`BorrowedFrame::Deferred`]). Returns
    /// [`BorrowedFrame::Empty`] only when the receive queue was observed empty.
    fn consume_unannotated_frame(
        &mut self,
        _consume: impl FnOnce(&[u8], RxChecksum) -> bool,
    ) -> BorrowedFrame
    where
        Self: Sized,
    {
        BorrowedFrame::Deferred
    }

    /// Like [`Self::consume_unannotated_frame`], also reporting the device's
    /// hardware RSS hash (`Some(hash)`) when the NIC computed one for the front
    /// direct frame (`None` otherwise).
    fn consume_unannotated_frame_with_rss(
        &mut self,
        consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool,
    ) -> BorrowedFrame
    where
        Self: Sized,
    {
        self.consume_unannotated_frame(|bytes, checksum| consume(bytes, checksum, None))
    }

    /// Hardware RSS hash of the packet most recently delivered by
    /// `receive_frame_into` / `receive_frame` / `receive_with_metadata`, if the
    /// NIC supplied one (`None` otherwise).
    fn last_rx_rss_hash(&self) -> Option<u32> {
        None
    }

    /// Active NIC RSS Toeplitz hash key for IPv4 TCP traffic when hardware RSS
    /// is enabled and uses Toeplitz hashing. Callers that configure
    /// `SharedFlows` with the same key may trust `last_rx_rss_hash()` and
    /// `consume_unannotated_frame_with_rss` hashes directly instead of
    /// recomputing Toeplitz in software.
    fn rx_rss_toeplitz_key(&self) -> Option<&[u8]> {
        None
    }

    /// Whether hardware TCP LRO (Large Receive Offload) is active on this
    /// receive queue, meaning received packets may carry a nonzero
    /// [`ReceivedPacket::tcp_segment_size`] and exceed the single-segment MTU.
    fn rx_lro_enabled(&self) -> bool {
        false
    }

    // The frame budget F of a backend that receives into a fixed pool of
    // its own (DPDK mbufs, AF_XDP UMEM frames) and hands those frames over
    // by reference (`receive_frame`): how many of them its consumer may
    // hold at once, the pool less what the device's rings and the backend
    // need to keep receiving and sending. A frame held is one the device
    // cannot post, so a consumer holding past this starves the receive ring
    // (the device then drops, DeviceCounters::rx_missed); it copies an
    // arrival into a heap frame instead, as Linux's page_pool falls back to
    // the page allocator. None, the default: the backend copies on receive
    // (`receive_frame`'s default), and its consumer takes the copying path.
    fn rx_frame_budget(&self) -> Option<usize> {
        None
    }
    // Frames of the pool `rx_frame_budget` bounds that this backend handed
    // out and that are not yet released, wherever their holders are. A
    // load or two, no device access. Only `receive_frame` and slot
    // promotion (`promote_rx_slot`, with or without metadata) raise it, by
    // at most one a call, so a consumer that read it may count those calls
    // in place of reading it again. None where `rx_frame_budget` is None.
    fn rx_frames_outstanding(&self) -> Option<usize> {
        None
    }

    // One packet given as header bytes and payload ranges, sent as the
    // request says. Outcomes as for the transmit method the request names.
    // The default gathers the packet into one buffer and calls that method:
    // transmit_segmented, transmit_at, transmit_with_timestamp,
    // transmit_tcp_checksum_offload or transmit. A combination none of them
    // takes is Unsupported, with nothing submitted.
    fn transmit_packet(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
    ) -> Result<TxOutcome, TransmitError> {
        if packet.payload.is_empty() {
            return transmit_contiguous(self, packet.header, request);
        }
        let len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let mut contiguous = Vec::with_capacity(len);
        contiguous.extend_from_slice(packet.header);
        for part in packet.payload {
            contiguous.extend_from_slice(part.bytes());
        }
        transmit_contiguous(self, &contiguous, request)
    }

    /// [`Self::transmit_packet`] with one token for the entire submission,
    /// including a segmented aggregate. Supply it again on every retry.
    #[cfg(feature = "tx-acceptance")]
    fn transmit_packet_tagged(
        &mut self,
        packet: &TxPacket<'_>,
        request: TransmitRequest,
        _token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        self.transmit_packet(packet, request)
    }

    // Where an owner of this backend gets its transmit chunks: memory the
    // backend can give the device by reference. Called once per owner, and
    // to work out what an owner needs; the source and its chunks outlive any
    // borrow of the backend. While it has none, the owner takes heap chunks
    // instead, which the backend has to copy on transmit. The default allocates
    // heap chunks, for a backend that always copies.
    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        Box::new(HeapChunkSource::default())
    }

    // Whether this backend implements the burst RPC RX/TX hooks below.
    fn fast_path_burst_supported(&self) -> bool {
        false
    }

    // Receive up to `out.len()` direct packet descriptors into `out` without
    // allocating `RxFrame`s. Each returned slot stays valid until
    // `release_rx_burst` or `promote_rx_slot`.
    fn receive_rx_burst(&mut self, _out: &mut [RxBurstSlot]) -> io::Result<usize> {
        Ok(0)
    }

    // How many slots the next `receive_rx_burst` should be offered when the
    // caller has room for `cap` (`1..=RX_BURST_MAX`): the count that call asks
    // its queue for, so a return shorter than the offer means the queue was
    // observed empty. A backend that polls in whole vector groups, caps its
    // batch, or first hands out frames left from an earlier larger poll
    // answers less than `cap`, never 0 for a nonzero `cap`. A wrapper that
    // forwards `receive_rx_burst` forwards this too.
    #[inline]
    fn rx_burst_len(&self, cap: usize) -> usize {
        cap
    }

    // Release all unpromoted slots from the active burst returned by
    // `receive_rx_burst` (e.g., via one bulk mbuf free).
    fn release_rx_burst(&mut self, _count: usize) {}

    /// The low 32 bits of the device's receive stamp of a slot of the active burst that has not
    /// been promoted. `None` if the frame has none or the backend reads none.
    #[inline(always)]
    fn rx_slot_stamp(&self, _slot_token: u32) -> Option<u32> {
        None
    }

    // Promote one slot from the active RX burst into an owned `RxFrame` for
    // slow-path or out-of-order handling.
    fn promote_rx_slot(&mut self, _slot_token: u32) -> io::Result<Option<RxFrame>> {
        Ok(None)
    }

    // Promote one slot from the active RX burst into an owned `RxFrame` along
    // with full `ReceivedPacket` metadata (including hardware LRO
    // `tcp_segment_size` and L4 checksum status for multi-segment frames).
    fn promote_rx_slot_with_metadata(
        &mut self,
        slot_token: u32,
    ) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        Ok(self.promote_rx_slot(slot_token)?.map(|frame| {
            let meta = ReceivedPacket {
                len: frame.len(),
                timestamps: PacketTimestamps::default(),
                tcp_segment_size: None,
                l4_checksum: RxChecksum::Unknown,
            };
            (frame, meta)
        }))
    }

    // Copy one small RPC header + payload into the backend's TX stage without
    // ringing the device doorbell until `flush_fast_path_staged` or stage full.
    fn transmit_fast_path_copy_staged(
        &mut self,
        _header: &[u8],
        _payload: &[u8],
        _flags: FastPathTxFlags,
    ) -> Result<TxOutcome, TransmitError> {
        Err(TransmitError::Unsupported)
    }

    /// [`Self::transmit_fast_path_copy_staged`] with a token for this frame.
    #[cfg(feature = "tx-acceptance")]
    fn transmit_fast_path_copy_staged_tagged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
        _token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        self.transmit_fast_path_copy_staged(header, payload, flags)
    }

    /// Whether this backend implements [`Self::transmit_fast_path_in_place_staged`]
    /// to write fast-path headers and small payloads directly into a backend-owned
    /// transmit slot (such as an mlx5 SQ Inline WQEBB) without an intermediate copy.
    #[inline]
    fn fast_path_in_place_tx_supported(&self) -> bool {
        false
    }

    /// Stage one fast-path frame of exact wire length `len` (excluding FCS and
    /// any minimum-Ethernet padding added by the backend) by exposing a direct
    /// writable `&mut [u8]` slice of exact length `len` to `write`, without
    /// ringing the device doorbell until [`Self::flush_fast_path_staged`] or
    /// stage full.
    ///
    /// When `write` is invoked, the caller initializes all `len` bytes of the
    /// slice (typically Ethernet + IPv4 + TCP headers followed by payload). On
    /// `Ok(TxOutcome::WouldBlock)`, `Ok(TxOutcome::Rejected)`,
    /// `Err(TransmitError::Unsupported)`, or `Err(TransmitError::InvalidInput)`,
    /// the backend must not invoke `write` and nothing is submitted; callers
    /// may fall back to [`Self::transmit_fast_path_copy_staged`] on
    /// `Err(TransmitError::Unsupported)` (e.g., when `len` exceeds the device's
    /// inline WQE limit or straddles an SQ ring wrap boundary).
    fn transmit_fast_path_in_place_staged(
        &mut self,
        _len: usize,
        _flags: FastPathTxFlags,
        _write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError>
    where
        Self: Sized,
    {
        Err(TransmitError::Unsupported)
    }

    /// [`Self::transmit_fast_path_in_place_staged`] with a token for this
    /// frame. The same restrictions on invoking `write` apply.
    #[cfg(feature = "tx-acceptance")]
    fn transmit_fast_path_in_place_staged_tagged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        _token: TxToken,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError>
    where
        Self: Sized,
    {
        self.transmit_fast_path_in_place_staged(len, flags, write)
    }

    // Flush staged RPC transmit frames to the device in one burst.
    fn flush_fast_path_staged(&mut self) -> io::Result<usize> {
        self.flush_transmit()
    }

    // Install an optional hardware ingress flow rule matching IPv4/TCP packets
    // from `(remote_ip, remote_port)` to `(local_ip, local_port)` and tagging
    // them with `fdir_mark == mark` (`1..=0x00FF_FFFF`). Returns an opaque
    // nonzero handle for `remove_fast_path_flow_mark`, or `None` when unsupported or
    // at capacity (caller falls back to software demux transparently).
    fn install_fast_path_flow_mark(
        &mut self,
        _local_ip: std::net::Ipv4Addr,
        _remote_ip: std::net::Ipv4Addr,
        _local_port: u16,
        _remote_port: u16,
        _mark: u32,
    ) -> Option<u64> {
        None
    }

    // Remove a hardware ingress flow mark rule previously installed by
    // `install_fast_path_flow_mark`.
    fn remove_fast_path_flow_mark(&mut self, _handle: u64) {}

    /// Hint how many consecutive queued RX frames (at most `max`) starting at
    /// the front of the queue share a TCP flow and should be drained together
    /// via [`Self::receive_rx_burst`] for SW-GRO / pure-ACK batching:
    /// - `None`: the receive queue was observed empty (caller stops polling).
    /// - `Some(1)`: front packet is single/mixed-flow (or annotated/LRO) —
    ///   caller uses direct `consume_unannotated_frame_with_rss` +
    ///   `receive_frame_into` without burst-slot conversion or promotion cost.
    /// - `Some(k)` (`k >= 2`): `k` consecutive same-flow direct frames are
    ///   ready for `receive_rx_burst` batching.
    #[inline]
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        let _ = max;
        Some(1)
    }

    /// Truesize (bytes) of one direct RX frame handed over by reference on this
    /// backend (e.g., DPDK pktmbuf pool element size), or `None` for copying
    /// backends.
    #[inline]
    fn rx_frame_truesize(&self) -> Option<u32> {
        None
    }
}

// Select the helper in ntcp-io. A wrapper expanding the macro may have
// different features even when Cargo enabled recording for this crate.
#[cfg(not(feature = "tx-acceptance"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __delegate_packet_io_tx_acceptance {
    ($field:ident) => {};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __delegate_packet_io_core {
    ($field:ident) => {
        $crate::__delegate_packet_io_tx_acceptance!($field);
        #[inline] fn layer(&self) -> $crate::PacketLayer { self.$field.layer() }
        fn zero_copy_capabilities(&self) -> ::core::option::Option<$crate::ZeroCopyCapabilities> { self.$field.zero_copy_capabilities() }
        fn reclaim_transmit(&mut self, budget: usize) -> ::std::io::Result<usize> { self.$field.reclaim_transmit(budget) }
        fn flush_transmit(&mut self) -> ::std::io::Result<usize> { self.$field.flush_transmit() }
        fn tx_retry_later(&self) -> bool { self.$field.tx_retry_later() }
        fn zero_copy_payload_supported(&self, payload: &$crate::Payload) -> bool { self.$field.zero_copy_payload_supported(payload) }
        fn transmit_zero_copy(&mut self, packet: &$crate::OwnedPacket) -> ::std::io::Result<$crate::TxOutcome> { self.$field.transmit_zero_copy(packet) }
        fn local_ip_mtu(&self) -> ::std::io::Result<::core::option::Option<u32>> { self.$field.local_ip_mtu() }
        fn max_packet_len(&self) -> ::core::option::Option<usize> { self.$field.max_packet_len() }
        fn packet_mark_supported(&self) -> bool { self.$field.packet_mark_supported() }
        fn set_packet_mark(&mut self, mark: u32) -> ::std::io::Result<()> { self.$field.set_packet_mark(mark) }
        fn take_rx_poll_window(&self) -> ::core::option::Option<$crate::RxPollWindow> { self.$field.take_rx_poll_window() }
        #[inline] fn tx_completion(&self) -> $crate::TxCompletion { self.$field.tx_completion() }
        #[inline] fn tx_submissions_completed(&self) -> u64 { self.$field.tx_submissions_completed() }
        fn receive(&mut self, out: &mut [u8]) -> ::std::io::Result<::core::option::Option<usize>> { self.$field.receive(out) }
        fn transmit(&mut self, packet: &[u8]) -> ::std::io::Result<$crate::TxOutcome> { self.$field.transmit(packet) }
        fn tcp_segmentation_capabilities(&self) -> ::core::option::Option<$crate::TcpSegmentationCapabilities> { self.$field.tcp_segmentation_capabilities() }
        fn tcp_checksum_offload(&self) -> bool { self.$field.tcp_checksum_offload() }
        fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> ::std::io::Result<$crate::TxOutcome> { self.$field.transmit_tcp_checksum_offload(packet) }
        fn transmit_segmented(&mut self, packet: &[u8], request: $crate::TcpSegmentationRequest) -> ::core::result::Result<$crate::TxOutcome, $crate::TcpSegmentationError> { self.$field.transmit_segmented(packet, request) }
        fn tx_scheduling_capabilities(&self) -> ::core::option::Option<$crate::TxSchedulingCapabilities> { self.$field.tx_scheduling_capabilities() }
        fn transmit_at(&mut self, packet: &[u8], when: $crate::TransmitTime, timestamp: ::core::option::Option<$crate::TxTimestampRequest>) -> ::std::io::Result<$crate::TxOutcome> { self.$field.transmit_at(packet, when, timestamp) }
        fn poll_tx_scheduling_error(&mut self) -> ::std::io::Result<::core::option::Option<$crate::TxSchedulingError>> { self.$field.poll_tx_scheduling_error() }
        fn timestamp_capabilities(&self) -> $crate::TimestampCapabilities { self.$field.timestamp_capabilities() }
        fn receive_with_metadata(&mut self, out: &mut [u8]) -> ::std::io::Result<::core::option::Option<$crate::ReceivedPacket>> { self.$field.receive_with_metadata(out) }
        fn transmit_with_timestamp(&mut self, packet: &[u8], request: $crate::TxTimestampRequest) -> ::std::io::Result<$crate::TxOutcome> { self.$field.transmit_with_timestamp(packet, request) }
        fn cancel_tx_timestamp(&mut self, cookie: u64) -> ::std::io::Result<bool> { self.$field.cancel_tx_timestamp(cookie) }
        fn poll_tx_timestamp(&mut self) -> ::std::io::Result<::core::option::Option<$crate::TxTimestampCompletion>> { self.$field.poll_tx_timestamp() }
        fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut ::core::option::Option<$crate::RxFrame>) -> ::std::io::Result<::core::option::Option<$crate::ReceivedPacket>> { self.$field.receive_frame(scratch, frame) }
        fn receive_frame_into(&mut self, scratch: &mut [u8], frame: &mut ::core::option::Option<$crate::RxFrame>, metadata: &mut $crate::ReceivedPacket) -> ::std::io::Result<bool> { self.$field.receive_frame_into(scratch, frame, metadata) }
        fn consume_unannotated_frame(&mut self, consume: impl ::core::ops::FnOnce(&[u8], $crate::RxChecksum) -> bool) -> $crate::BorrowedFrame { self.$field.consume_unannotated_frame(consume) }
        fn consume_unannotated_frame_with_rss(&mut self, consume: impl ::core::ops::FnOnce(&[u8], $crate::RxChecksum, ::core::option::Option<u32>) -> bool) -> $crate::BorrowedFrame { self.$field.consume_unannotated_frame_with_rss(consume) }
        #[inline] fn last_rx_rss_hash(&self) -> ::core::option::Option<u32> { self.$field.last_rx_rss_hash() }
        #[inline(always)] fn rx_slot_stamp(&self, slot_token: u32) -> ::core::option::Option<u32> { self.$field.rx_slot_stamp(slot_token) }
        #[inline] fn rx_rss_toeplitz_key(&self) -> ::core::option::Option<&[u8]> { self.$field.rx_rss_toeplitz_key() }
        #[inline] fn rx_lro_enabled(&self) -> bool { self.$field.rx_lro_enabled() }
        #[inline] fn rx_frame_budget(&self) -> ::core::option::Option<usize> { self.$field.rx_frame_budget() }
        #[inline] fn rx_frames_outstanding(&self) -> ::core::option::Option<usize> { self.$field.rx_frames_outstanding() }
        fn transmit_packet(&mut self, packet: &$crate::TxPacket<'_>, request: $crate::TransmitRequest) -> ::core::result::Result<$crate::TxOutcome, $crate::TransmitError> { self.$field.transmit_packet(packet, request) }
        fn tx_chunk_source(&self) -> ::std::boxed::Box<dyn $crate::TxChunkSource> { self.$field.tx_chunk_source() }
        #[inline(always)] fn fast_path_burst_supported(&self) -> bool { self.$field.fast_path_burst_supported() }
        #[inline(always)] fn receive_rx_burst(&mut self, out: &mut [$crate::RxBurstSlot]) -> ::std::io::Result<usize> { self.$field.receive_rx_burst(out) }
        #[inline(always)] fn rx_burst_len(&self, cap: usize) -> usize { self.$field.rx_burst_len(cap) }
        #[inline(always)] fn release_rx_burst(&mut self, count: usize) { self.$field.release_rx_burst(count) }
        #[inline(always)] fn promote_rx_slot(&mut self, slot_token: u32) -> ::std::io::Result<::core::option::Option<$crate::RxFrame>> { self.$field.promote_rx_slot(slot_token) }
        fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> ::std::io::Result<::core::option::Option<($crate::RxFrame, $crate::ReceivedPacket)>> { self.$field.promote_rx_slot_with_metadata(slot_token) }
        #[inline(always)] fn transmit_fast_path_copy_staged(&mut self, header: &[u8], payload: &[u8], flags: $crate::FastPathTxFlags) -> ::core::result::Result<$crate::TxOutcome, $crate::TransmitError> { self.$field.transmit_fast_path_copy_staged(header, payload, flags) }
        #[inline(always)] fn fast_path_in_place_tx_supported(&self) -> bool { self.$field.fast_path_in_place_tx_supported() }
        #[inline(always)] fn transmit_fast_path_in_place_staged(&mut self, len: usize, flags: $crate::FastPathTxFlags, write: impl ::core::ops::FnOnce(&mut [u8])) -> ::core::result::Result<$crate::TxOutcome, $crate::TransmitError> { self.$field.transmit_fast_path_in_place_staged(len, flags, write) }
        #[inline(always)] fn flush_fast_path_staged(&mut self) -> ::std::io::Result<usize> { self.$field.flush_fast_path_staged() }
        #[inline(always)] fn rx_next_batch_hint(&mut self, max: usize) -> ::core::option::Option<usize> { self.$field.rx_next_batch_hint(max) }
        #[inline(always)] fn rx_frame_truesize(&self) -> ::core::option::Option<u32> { self.$field.rx_frame_truesize() }
    };
}

/// Implement [`PacketIo`] for a wrapper struct by delegating to `self.$field`,
/// with optional overrides for `device_counters` and flow marks.
#[macro_export]
macro_rules! delegate_packet_io {
    ($(#[$meta:meta])* impl $(<$($gen:ident $(: $bound:path)?),* $(,)?>)? PacketIo for $ty:ty => $field:ident) => {
        $(#[$meta])*
        impl $(<$($gen $(: $bound)?),*>)? $crate::PacketIo for $ty {
            $crate::__delegate_packet_io_core!($field);
            fn device_counters(&self) -> ::std::io::Result<$crate::DeviceCounters> { self.$field.device_counters() }
            fn install_fast_path_flow_mark(&mut self, local_ip: ::std::net::Ipv4Addr, remote_ip: ::std::net::Ipv4Addr, local_port: u16, remote_port: u16, mark: u32) -> ::core::option::Option<u64> {
                self.$field.install_fast_path_flow_mark(local_ip, remote_ip, local_port, remote_port, mark)
            }
            fn remove_fast_path_flow_mark(&mut self, handle: u64) { self.$field.remove_fast_path_flow_mark(handle); }
        }
    };
    ($(#[$meta:meta])* impl $(<$($gen:ident $(: $bound:path)?),* $(,)?>)? PacketIo for $ty:ty => $field:ident; flow_marks: { $($flow_items:tt)* }) => {
        $(#[$meta])*
        impl $(<$($gen $(: $bound)?),*>)? $crate::PacketIo for $ty {
            $crate::__delegate_packet_io_core!($field);
            fn device_counters(&self) -> ::std::io::Result<$crate::DeviceCounters> { self.$field.device_counters() }
            $($flow_items)*
        }
    };
    ($(#[$meta:meta])* impl $(<$($gen:ident $(: $bound:path)?),* $(,)?>)? PacketIo for $ty:ty => $field:ident; device_counters: { $($dc_items:tt)* } flow_marks: { $($flow_items:tt)* }) => {
        $(#[$meta])*
        impl $(<$($gen $(: $bound)?),*>)? $crate::PacketIo for $ty {
            $crate::__delegate_packet_io_core!($field);
            $($dc_items)*
            $($flow_items)*
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rss_and_lro_hooks_fail_closed() {
        struct Plain;
        impl PacketIo for Plain {
            fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
            fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
            fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { Ok(TxOutcome::Submitted) }
        }
        let mut io = Plain;
        assert_eq!(io.device_counters().unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(io.last_rx_rss_hash().is_none() && io.rx_rss_toeplitz_key().is_none() && !io.rx_lro_enabled() && !io.fast_path_in_place_tx_supported());
        assert!(matches!(io.transmit_fast_path_in_place_staged(64, FastPathTxFlags::default(), |_| unreachable!()), Err(TransmitError::Unsupported)));
        let dyn_io: &dyn PacketIo = &io;
        assert!(!dyn_io.fast_path_in_place_tx_supported());
        assert_eq!(io.consume_unannotated_frame_with_rss(|_, _, _| unreachable!()), BorrowedFrame::Deferred);
    }

    #[test]
    fn legacy_defaults_never_submit_timestamp_requests() {
        struct Mock { transmitted: usize, received: bool }
        impl PacketIo for Mock {
            fn layer(&self) -> PacketLayer { PacketLayer::Ip }
            fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
                if self.received { return Ok(None); }
                if out.is_empty() { return Err(io::ErrorKind::InvalidInput.into()); }
                out[0] = 7;
                self.received = true;
                Ok(Some(1))
            }
            fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { self.transmitted += 1; Ok(TxOutcome::Submitted) }
        }
        let mut mock = Mock { transmitted: 0, received: false };
        let io: &mut dyn PacketIo = &mut mock;
        assert_eq!((io.reclaim_transmit(0).unwrap(), io.reclaim_transmit(1).unwrap(), io.flush_transmit().unwrap()), (0, 0, 0));
        assert!(io.local_ip_mtu().unwrap().is_none() && io.max_packet_len().is_none() && io.tcp_segmentation_capabilities().is_none() && !io.tcp_checksum_offload());
        assert_eq!(io.transmit_tcp_checksum_offload(&[1]).unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(matches!(io.transmit_segmented(&[], TcpSegmentationRequest { segment_payload_len: 0 }), Err(TcpSegmentationError::Unsupported)));
        assert_eq!(io.timestamp_capabilities(), TimestampCapabilities::default());
        assert!(io.receive_with_metadata(&mut []).is_err());
        let mut out = [0];
        assert_eq!(io.receive_with_metadata(&mut out).unwrap(), Some(ReceivedPacket { len: 1, ..Default::default() }));
        assert_eq!(out, [7]);
        assert_eq!(io.receive_with_metadata(&mut out).unwrap(), None);
        for (software, hardware) in [(true, false), (false, true), (true, true), (false, false)] {
            let err = io.transmit_with_timestamp(&[1], TxTimestampRequest { cookie: u64::MAX, software, hardware }).unwrap_err();
            assert_eq!(err.kind(), if software || hardware { io::ErrorKind::Unsupported } else { io::ErrorKind::InvalidInput });
        }
        assert_eq!((io.poll_tx_timestamp().unwrap_err().kind(), io.cancel_tx_timestamp(u64::MAX).unwrap_err().kind()), (io::ErrorKind::Unsupported, io::ErrorKind::Unsupported));
        assert_eq!(io.tx_scheduling_capabilities(), None);
        let when = TransmitTime { value: 123, clock: ClockDescriptor { domain: ClockDomain::Monotonic, unit: TimestampUnit::Nanoseconds } };
        assert_eq!((io.transmit_at(&[1], when, None).unwrap_err().kind(), io.poll_tx_scheduling_error().unwrap_err().kind()), (io::ErrorKind::Unsupported, io::ErrorKind::Unsupported));
        assert!(!io.packet_mark_supported() && io.set_packet_mark(0).is_ok() && io.set_packet_mark(1).unwrap_err().kind() == io::ErrorKind::Unsupported);
        assert_eq!((mock.transmitted, mock.transmit(&[1]).unwrap(), mock.transmitted), (0, TxOutcome::Submitted, 1));
    }

    #[derive(Default)]
    struct Recorder {
        calls: Vec<(&'static str, Vec<u8>)>,
        inbound: Vec<Vec<u8>>,
        lie: Option<usize>,
        segmented: Option<fn() -> TcpSegmentationError>,
        timestamp: Option<io::ErrorKind>,
    }
    impl PacketIo for Recorder {
        fn layer(&self) -> PacketLayer { PacketLayer::Ip }
        fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
            let Some(packet) = self.inbound.pop() else { return Ok(None); };
            out[..packet.len()].copy_from_slice(&packet);
            Ok(Some(self.lie.unwrap_or(packet.len())))
        }
        fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { self.calls.push(("transmit", packet.to_vec())); Ok(TxOutcome::Submitted) }
        fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { self.calls.push(("offload", packet.to_vec())); Ok(TxOutcome::WouldBlock) }
        fn transmit_segmented(&mut self, packet: &[u8], request: TcpSegmentationRequest) -> Result<TxOutcome, TcpSegmentationError> {
            assert_eq!(request.segment_payload_len, 3);
            self.calls.push(("segmented", packet.to_vec()));
            self.segmented.map_or(Ok(TxOutcome::Submitted), |e| Err(e()))
        }
        fn transmit_with_timestamp(&mut self, packet: &[u8], request: TxTimestampRequest) -> io::Result<TxOutcome> {
            assert_eq!(request.cookie, 9);
            self.calls.push(("timestamp", packet.to_vec()));
            self.timestamp.map_or(Ok(TxOutcome::Submitted), |k| Err(k.into()))
        }
        fn transmit_at(&mut self, packet: &[u8], when: TransmitTime, ts: Option<TxTimestampRequest>) -> io::Result<TxOutcome> {
            assert_eq!(when.value, 77);
            self.calls.push((if ts.is_some() { "at+timestamp" } else { "at" }, packet.to_vec()));
            Ok(TxOutcome::Rejected)
        }
    }

    #[test]
    fn receive_frame_copies_into_a_heap_frame_of_the_packets_length() {
        let mut io = Recorder { inbound: vec![vec![1, 2, 3], vec![]], ..Default::default() };
        let (mut scratch, mut frame) = ([0; 64], None);
        io.receive_frame(&mut scratch, &mut frame).unwrap().unwrap();
        assert!(frame.take().unwrap().is_empty());
        let meta = io.receive_frame(&mut scratch, &mut frame).unwrap().unwrap();
        let rx = frame.take().unwrap();
        assert_eq!((rx.as_slice(), rx.truesize(), meta.len, meta.l4_checksum), (&[1, 2, 3][..], 3, 3, RxChecksum::Unknown));
        assert!(rx.as_ptr() != scratch.as_ptr() && io.receive_frame(&mut scratch, &mut frame).unwrap().is_none() && frame.is_none());
        io.inbound.push(vec![5; 4]);
        io.lie = Some(65);
        assert_eq!(io.receive_frame(&mut scratch, &mut frame).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(frame.is_none());
    }

    #[test]
    fn transmit_packet_gathers_and_routes_each_request_to_its_method() {
        let mut chunk = TxChunk::heap(16);
        chunk.append(&[10, 11, 12, 13]);
        let shared = Payload::from_vec(vec![20, 21, 22]);
        let parts = [
            TxPart::Chunk(ChunkSlice::new(&chunk, 1..3).unwrap()),
            TxPart::Shared(PayloadSlice::new(&shared, 0..2).unwrap()),
            TxPart::Chunk(ChunkSlice::new(&chunk, 3..4).unwrap()),
        ];
        let packet = TxPacket { header: &[1, 2], payload: &parts };
        assert_eq!(packet.checked_len(), Some(7));
        let wire = vec![1, 2, 11, 12, 20, 21, 13];
        let segmentation = Some(TcpSegmentationRequest { segment_payload_len: 3 });
        let timestamp = Some(TxTimestampRequest { cookie: 9, software: true, hardware: false });
        let when = Some(TransmitTime { value: 77, clock: ClockDescriptor { domain: ClockDomain::Monotonic, unit: TimestampUnit::Nanoseconds } });
        let mut io = Recorder::default();
        for (req, method, outcome) in [
            (TransmitRequest::default(), "transmit", TxOutcome::Submitted),
            (TransmitRequest { tcp_checksum_offload: true, ..Default::default() }, "offload", TxOutcome::WouldBlock),
            (TransmitRequest { tcp_checksum_offload: true, segmentation, ..Default::default() }, "segmented", TxOutcome::Submitted),
            (TransmitRequest { timestamp, ..Default::default() }, "timestamp", TxOutcome::Submitted),
            (TransmitRequest { when, ..Default::default() }, "at", TxOutcome::Rejected),
            (TransmitRequest { when, timestamp, ..Default::default() }, "at+timestamp", TxOutcome::Rejected),
        ] {
            assert_eq!(io.transmit_packet(&packet, req).unwrap(), outcome, "{method}");
            assert_eq!(io.calls.pop().unwrap(), (method, wire.clone()));
            assert!(io.calls.is_empty());
        }
        for req in [
            TransmitRequest { segmentation, timestamp, ..Default::default() },
            TransmitRequest { segmentation, when, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, timestamp, ..Default::default() },
            TransmitRequest { tcp_checksum_offload: true, when, ..Default::default() },
        ] {
            assert!(matches!(io.transmit_packet(&packet, req), Err(TransmitError::Unsupported)));
        }
        assert!(io.calls.is_empty());
        let seg_req = TransmitRequest { segmentation, ..Default::default() };
        io.segmented = Some(|| TcpSegmentationError::InvalidInput);
        assert!(matches!(io.transmit_packet(&packet, seg_req), Err(TransmitError::InvalidInput)));
        io.segmented = Some(|| TcpSegmentationError::Other(io::ErrorKind::Unsupported.into()));
        assert!(matches!(io.transmit_packet(&packet, seg_req), Err(TransmitError::Other(_))));
        let ts_req = TransmitRequest { timestamp, ..Default::default() };
        for (kind, certified) in [(io::ErrorKind::Unsupported, true), (io::ErrorKind::InvalidInput, true), (io::ErrorKind::Other, false)] {
            io.timestamp = Some(kind);
            match io.transmit_packet(&packet, ts_req) {
                Err(TransmitError::Other(e)) => assert!(!certified && e.kind() == kind),
                Err(TransmitError::Unsupported | TransmitError::InvalidInput) => assert!(certified),
                Ok(_) => panic!("{kind:?} reported as sent"),
            }
        }
    }

    #[test]
    fn transmit_packet_defaults_reach_the_legacy_defaults_and_chunks_come_from_the_heap() {
        struct Minimal(Vec<Vec<u8>>);
        impl PacketIo for Minimal {
            fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
            fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
            fn transmit(&mut self, p: &[u8]) -> io::Result<TxOutcome> { self.0.push(p.to_vec()); Ok(TxOutcome::Submitted) }
        }
        let mut minimal = Minimal(Vec::new());
        let io: &mut dyn PacketIo = &mut minimal;
        let packet = TxPacket { header: &[1, 2, 3], payload: &[] };
        assert_eq!(io.transmit_packet(&packet, TransmitRequest::default()).unwrap(), TxOutcome::Submitted);
        for req in [
            TransmitRequest { tcp_checksum_offload: true, ..Default::default() },
            TransmitRequest { segmentation: Some(TcpSegmentationRequest { segment_payload_len: 1 }), ..Default::default() },
            TransmitRequest { timestamp: Some(TxTimestampRequest { cookie: 1, software: true, hardware: false }), ..Default::default() },
        ] {
            assert!(matches!(io.transmit_packet(&packet, req), Err(TransmitError::Unsupported)));
        }
        let empty = TransmitRequest { timestamp: Some(TxTimestampRequest { cookie: 1, software: false, hardware: false }), ..Default::default() };
        assert!(matches!(io.transmit_packet(&packet, empty), Err(TransmitError::InvalidInput)));
        assert!(io.receive_frame(&mut [0; 16], &mut None).unwrap().is_none() && io.rx_frame_budget().is_none() && io.rx_frames_outstanding().is_none());
        let mut source = io.tx_chunk_source();
        assert_eq!((source.chunk_size(), source.allocate().unwrap().capacity()), (HeapChunkSource::DEFAULT_CHUNK_SIZE, 16 * 1024));
        assert_eq!(minimal.0, vec![vec![1, 2, 3]]);
    }

    #[test]
    fn receive_frame_into_and_consume_unannotated_frame_defaults() {
        struct Queue(std::collections::VecDeque<(Vec<u8>, RxChecksum)>);
        impl PacketIo for Queue {
            fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
            fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { unreachable!() }
            fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
                let Some((bytes, l4_checksum)) = self.0.pop_front() else { return Ok(None); };
                out[..bytes.len()].copy_from_slice(&bytes);
                Ok(Some(ReceivedPacket { len: bytes.len(), l4_checksum, ..Default::default() }))
            }
            fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { Ok(TxOutcome::Submitted) }
        }
        let mut io = Queue(std::collections::VecDeque::from([(vec![1, 2, 3, 4], RxChecksum::Good)]));
        assert_eq!(io.consume_unannotated_frame(|_, _| unreachable!()), BorrowedFrame::Deferred);
        let (mut scratch, mut frame) = ([0u8; 16], None);
        let mut meta = ReceivedPacket { len: 99, l4_checksum: RxChecksum::Bad, ..Default::default() };
        assert!(io.receive_frame_into(&mut scratch, &mut frame, &mut meta).unwrap());
        assert_eq!((meta.len, meta.l4_checksum, frame.take().unwrap().as_slice()), (4, RxChecksum::Good, &[1, 2, 3, 4][..]));
        assert!(!io.receive_frame_into(&mut scratch, &mut frame, &mut meta).unwrap() && frame.is_none());
    }
}
