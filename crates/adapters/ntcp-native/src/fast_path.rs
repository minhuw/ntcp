//! Transparent always-on fast path for `ntcp-native` IPv4/Ethernet burst backends.

use crate::driver::count_tcp_frame;
use crate::{
    BlockReason, ConnId, DriveReport, Error, HELD, Instant, Link, Network, PUSH_FRAMES, PacketIo,
    PushReport, READABLE, Readiness, Result, RxReadTimestamps, TimedPush, TxStreamRange,
    WriteReceipt, advance_clock,
};
use ntcp::{
    CallerTimebase, FAST_PATH_FLAG_ACK_PENDING, FAST_PATH_MAX_PIPE_FLIGHT, FAST_PATH_NONE_U16,
    FastPathDemuxKey, FastPathExitReason, FastPathExtractedFlight, FastPathGraduateRejectReason,
    FastPathInjectOutcome, FastPathPipeRxOutcome, FastPathPipeTxWithOutcome,
    FastPathRxFallbackReason, FastPathTcpHdr, FastPathTxFallbackReason, TxStoreMut,
};
use ntcp_host::{
    EgressPrefix, FAST_PATH_ETH_IPV4_LEN, FastPathRxL2L3, emit_tx_eth_ipv4_34b,
    emit_tx_eth_ipv4_34b_with_csum, validate_rx_eth_ipv4_tcp, validate_rx_eth_ipv4_tcp_sw_l4,
};
#[cfg(feature = "tx-acceptance")]
use ntcp_io::TxToken;
use ntcp_io::{
    FastPathTxFlags, PacketLayer, RX_BURST_MAX, RxBurstSlot, RxChecksum, RxFrame,
    TcpSegmentationRequest, TransmitError, TransmitRequest, TxOutcome,
};
use crate::fast_path_core::{
    ChunkAllocError, ChunkRetxTable, ChunkUnsentQueue, ConnTxFifo,
    FastPathClockCache, HandoffOutcome, HandoffTracker, LazyFastPathDelayedAckRing,
    LazyFastPathRetxRing, MAX_FAST_PATH_TX_PARTS, PendingFastRx, PendingIcmpPtb,
    complete_tcp_checksum_from_pseudo, complete_tcp_checksum_from_pseudo_parts, copy_small_slice,
    ipv4_header_checksum_20b, prefetch_t0, promoted_tcp_is_pure_ack, raw_eth_ipv4_tcp_demux_key,
    raw_ipv4_icmp_quoted_tcp_demux_key, raw_ipv4_tcp_demux_key, sync_core_slot_to_cold_with_chunks,
    free_scratch, scratch_with_room, take_if_room, ticks_from_us,
};
pub use crate::fast_path_core::{
    FAST_PATH_RETX_MAX_SLOTS as FAST_PATH_RETX_SLOTS, FAST_PATH_RETX_SLOT_BYTES,
};
use std::{collections::VecDeque, io, net::{IpAddr, SocketAddr}, ptr};

/// Number of concurrent per-connection fast-TX coalescing slots in one burst
/// turn (`192 = 3 × 64` bitmask words, fitting `< u8::MAX` in `FastNativeMeta`).
/// Covers all active connections in round-robin event loops (e.g., Masstree's
/// `std::deque<conn*> ready` at 128 connections) with zero eviction thrashing;
/// any connection beyond 192 in the same turn emits directly (pin-and-bypass)
/// so the 192 pinned connections always coalesce to full MSS.
pub const FAST_PATH_PENDING_TX_SLOTS: usize = 192;
const FAST_PATH_PENDING_TX_WORDS: usize = FAST_PATH_PENDING_TX_SLOTS / 64;
/// Per-slot coalescing buffer capacity (`2 × MSS`), allowing buffered
/// `try_write` + `push` autocork streams to cross an MSS boundary without
/// wire TX inside `try_write` or demoting the connection to cold TCP.
const FAST_PATH_PENDING_TX_BUF_BYTES: usize = 2 * FAST_PATH_RETX_SLOT_BYTES;

/// Maximum cold flights extracted per `try_graduate_with_cold_flights` call
/// (bounds persistent scratch buffer size to `256 * 1,460 B = 373 KiB`).
const FAST_PATH_GRADUATE_MAX_FLIGHTS: usize = 256;

/// Default staged fast-TX count that triggers an automatic batch doorbell.
pub const FAST_PATH_TX_AUTO_FLUSH_THRESHOLD: usize = 8;

/// Maximum lingering in-flight RPC connections promoted per burst timeout check.
const MAX_TIMEOUT_PROMOTIONS_PER_BURST: usize = 32;

/// Delayed ACKs that may come due in one drive; the rest keep their deadline, which has passed.
const MAX_DUE_DELACKS_PER_DRIVE: usize = 32;

/// Outcome of attempting to transmit one fast-path pure ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PureAckOutcome {
    Submitted,
    Blocked,
    Fallback,
}

impl PureAckOutcome {
    #[cfg(all(test, feature = "tx-acceptance"))]
    fn is_submitted(self) -> bool {
        matches!(self, Self::Submitted)
    }
}

/// Queues a pure ACK for `core_slot`, once. It is sent with the next transmit budget.
#[cold]
#[inline(never)]
fn queue_fast_ack(acks: &mut VecDeque<u32>, core_slot: u32) {
    if !acks.contains(&core_slot) {
        acks.push_back(core_slot);
    }
}

/// Copybreak threshold for held fast-RX payloads promoted out of a borrowed RX
/// burst (matches Linux's 256 B `RX_COPYBREAK`): copying small payloads into
/// an L2-resident LIFO pool lets `PacketIo::release_rx_burst` bulk-free all
/// 2 KiB NIC mbufs immediately instead of pinning an atomic `RxFrame` per
/// small held request.
const SMALL_RX_SLOTS: usize = 256;
pub(crate) const SMALL_RX_BYTES: usize = 256;
const SMALL_RX_NONE: u16 = u16::MAX;

/// Octets for data that the fast path takes when it is made: the retransmission ring, writes that are
/// being joined, and small requests.
pub(crate) const FAST_PATH_STORE_BYTES: usize = FAST_PATH_RETX_SLOTS * FAST_PATH_RETX_SLOT_BYTES
    + FAST_PATH_PENDING_TX_SLOTS * FAST_PATH_PENDING_TX_BUF_BYTES
    + SMALL_RX_SLOTS * SMALL_RX_BYTES;

/// Mirrors `ntcp::fast_path::PIPE_SLOT_COUNT_MASK` for read-only pre-validation.
pub(crate) const PIPE_SLOT_COUNT_MASK: u16 = 0x0fff;

const _: () = {
    assert!(FAST_PATH_PENDING_TX_SLOTS == FAST_PATH_PENDING_TX_WORDS * 64);
    assert!(FAST_PATH_PENDING_TX_SLOTS < u8::MAX as usize);
};

/// Stage one fast-path Ethernet+IPv4+TCP frame into `io`, using the zero-copy
/// in-place WQE writer ([`PacketIo::transmit_fast_path_in_place_staged`]) when
/// supported by the backend and falling back to
/// [`PacketIo::transmit_fast_path_copy_staged`] otherwise (or when a particular
/// frame cannot be staged in-place, e.g., larger than the NIC's inline WQE
/// limit or straddling an SQ ring wrap boundary).
///
/// `frame_hdr[FAST_PATH_ETH_IPV4_LEN..FAST_PATH_ETH_IPV4_LEN + tcp_len]` must
/// already contain the prepared TCP header (with pseudo-header checksum seed).
#[inline(always)]
fn write_eth_ipv4_hdr(
    dst: &mut [u8],
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    ip_total_len: u16,
    ipv4_csum_offload: bool,
) {
    let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut dst[..FAST_PATH_ETH_IPV4_LEN])
        .try_into()
        .expect("exact 34 B L2+L3 header");
    emit_tx_eth_ipv4_34b_with_csum(prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload, l2l3);
}

#[cold]
#[inline(never)]
fn in_place_tx_bounds_mismatch_cold() -> ! {
    panic!("fast-path in-place TX slice bounds mismatch")
}

/// Copy `payload` directly to `dst_ptr` using the 4-tier overlapping copy for
/// `8..=128` B small RPC payloads and direct `copy_nonoverlapping` for bulk
/// (`> 128` B) or tiny (`< 8` B) payloads (no `#[cold]` trampoline on bulk).
///
/// # Safety
/// `dst_ptr` must be valid for writes of `payload.len()` bytes and must not
/// overlap `payload`.
#[inline(always)]
#[allow(unsafe_code)]
unsafe fn copy_in_place_tx_payload(dst_ptr: *mut u8, payload: &[u8]) {
    let plen = payload.len();
    if plen != 0 {
        let s = payload.as_ptr();
        // SAFETY: Caller guarantees `dst_ptr` is valid for `plen` non-overlapping writes.
        unsafe {
            if plen.wrapping_sub(8) <= 120 {
                if plen >= 64 {
                    core::ptr::copy_nonoverlapping(s, dst_ptr, 64);
                    core::ptr::copy_nonoverlapping(s.add(plen - 64), dst_ptr.add(plen - 64), 64);
                } else if plen >= 32 {
                    core::ptr::copy_nonoverlapping(s, dst_ptr, 32);
                    core::ptr::copy_nonoverlapping(s.add(plen - 32), dst_ptr.add(plen - 32), 32);
                } else if plen >= 16 {
                    core::ptr::copy_nonoverlapping(s, dst_ptr, 16);
                    core::ptr::copy_nonoverlapping(s.add(plen - 16), dst_ptr.add(plen - 16), 16);
                } else {
                    core::ptr::copy_nonoverlapping(s, dst_ptr, 8);
                    core::ptr::copy_nonoverlapping(s.add(plen - 8), dst_ptr.add(plen - 8), 8);
                }
            } else {
                core::ptr::copy_nonoverlapping(s, dst_ptr, plen);
            }
        }
    }
}

/// Write Eth+IPv4 (34B) + TCP (`tcp_len` in `{20, 32}`) + `payload` directly into an
/// in-place TX slot `dst` of exact length `total_len == 34 + tcp_len + payload.len()`.
///
/// # Safety
/// Caller must guarantee `tcp_len == 20 || tcp_len == 32` and
/// `total_len == 34 + tcp_len + payload.len()`.
#[inline(always)]
#[allow(clippy::too_many_arguments, unsafe_code)]
unsafe fn write_fast_path_in_place_frame(
    dst: &mut [u8],
    total_len: usize,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    ip_total_len: u16,
    ipv4_csum_offload: bool,
    tcp_hdr_full: &[u8; 32],
    tcp_len: usize,
    payload: &[u8],
) {
    if dst.len() != total_len {
        core::hint::cold_path();
        in_place_tx_bounds_mismatch_cold();
    }
    let dst_ptr = dst.as_mut_ptr();
    // SAFETY: Caller guarantees `tcp_len` is 20 or 32 and `total_len == 34 + tcp_len + payload.len()`.
    // Checked above that `dst.len() == total_len`. `dst` is uniquely borrowed (`&mut [u8]`),
    // so it cannot overlap `prefix`, `tcp_hdr_full`, or `payload`.
    unsafe {
        let l2l3 = &mut *(dst_ptr.cast::<[u8; FAST_PATH_ETH_IPV4_LEN]>());
        emit_tx_eth_ipv4_34b_with_csum(prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload, l2l3);
        let tdst = dst_ptr.add(FAST_PATH_ETH_IPV4_LEN);
        if tcp_len == 32 {
            core::ptr::copy_nonoverlapping(tcp_hdr_full.as_ptr(), tdst, 32);
        } else {
            core::ptr::copy_nonoverlapping(tcp_hdr_full.as_ptr(), tdst, 20);
        }
        copy_in_place_tx_payload(tdst.add(tcp_len), payload);
    }
}

/// Write Eth+IPv4 (34B) + register-resident `FastPathTcpHdr` (20B or 32B) + `payload`
/// directly into an in-place TX slot `dst` of exact length
/// `total_len == 34 + tcp_hdr.header_len + payload.len()`, with zero `[u8; 66]`
/// stack bounce.
///
/// # Safety
/// Caller must guarantee `tcp_hdr.header_len == 20 || tcp_hdr.header_len == 32` and
/// `total_len == 34 + usize::from(tcp_hdr.header_len) + payload.len()`.
#[inline(always)]
#[allow(clippy::too_many_arguments, unsafe_code)]
unsafe fn write_fast_path_in_place_frame_direct(
    dst: &mut [u8],
    total_len: usize,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    ip_total_len: u16,
    ipv4_csum_offload: bool,
    tcp_hdr: &FastPathTcpHdr,
    payload: &[u8],
) {
    if dst.len() != total_len {
        core::hint::cold_path();
        in_place_tx_bounds_mismatch_cold();
    }
    let tcp_len = usize::from(tcp_hdr.header_len);
    let dst_ptr = dst.as_mut_ptr();
    // SAFETY: Caller guarantees `tcp_len` is 20 or 32 and `total_len == 34 + tcp_len + payload.len()`.
    // Checked above that `dst.len() == total_len`. `dst` is uniquely borrowed (`&mut [u8]`),
    // so it cannot overlap `prefix`, `tcp_hdr`, or `payload`.
    unsafe {
        let l2l3 = &mut *(dst_ptr.cast::<[u8; FAST_PATH_ETH_IPV4_LEN]>());
        emit_tx_eth_ipv4_34b_with_csum(prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload, l2l3);
        let tdst = dst_ptr.add(FAST_PATH_ETH_IPV4_LEN);
        let tcp_dst = core::slice::from_raw_parts_mut(tdst, tcp_len);
        tcp_hdr.write_into(tcp_dst);
        copy_in_place_tx_payload(tdst.add(tcp_len), payload);
    }
}

#[cfg(not(feature = "tx-acceptance"))]
type FastPathTx<'a, P> = P;

/// One submission, including all its inline, copy and checksum retries. A refusal
/// drops the token with the borrow. Nothing is left on the device for a later call.
#[cfg(feature = "tx-acceptance")]
struct FastPathTx<'a, P> {
    io: &'a mut P,
    token: TxToken,
}

#[cfg(feature = "tx-acceptance")]
impl<P: PacketIo> FastPathTx<'_, P> {
    #[inline(always)]
    fn fast_path_in_place_tx_supported(&self) -> bool {
        self.io.fast_path_in_place_tx_supported()
    }

    #[inline(always)]
    fn transmit_fast_path_in_place_staged(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        write: impl FnOnce(&mut [u8]),
    ) -> core::result::Result<TxOutcome, TransmitError> {
        self.io.transmit_fast_path_in_place_staged_tagged(len, flags, self.token, write)
    }

    #[inline(always)]
    fn transmit_fast_path_copy_staged(
        &mut self,
        header: &[u8],
        payload: &[u8],
        flags: FastPathTxFlags,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        self.io.transmit_fast_path_copy_staged_tagged(header, payload, flags, self.token)
    }

    #[inline]
    fn transmit_packet(
        &mut self,
        packet: &ntcp::TxPacket<'_>,
        request: TransmitRequest,
    ) -> core::result::Result<TxOutcome, TransmitError> {
        self.io.transmit_packet_tagged(packet, request, self.token)
    }
}

/// The core frontier advances only at commit. Native send progress also counts
/// pending and unsent bytes, including the very prefix we are about to submit.
#[cfg(feature = "tx-acceptance")]
#[inline]
fn fresh_tx_token(endpoint: &ntcp::Endpoint, slot: u32, len: usize) -> TxToken {
    match (endpoint.fast_path_connection_id(slot), endpoint.fast_path_tx_stream_end(slot)) {
        (Some(core), Some(start)) => TxToken::data(core.index(), core.generation(), start, len),
        _ => TxToken::Invalid,
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn transmit_fast_path_in_place_unsupported_direct_cold<P: PacketIo>(
    io: &mut FastPathTx<'_, P>,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    tcp_hdr: &FastPathTcpHdr,
    payload: &[u8],
) -> core::result::Result<TxOutcome, TransmitError> {
    let tcp_len = usize::from(tcp_hdr.header_len);
    let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
    let ip_total_len = (20 + tcp_len + payload.len()) as u16;
    let ipv4_csum_offload = *tx_ipv4_offload;
    let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
    tcp_hdr.write_into(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len]);
    transmit_fast_path_in_place_unsupported_cold(
        io,
        tx_ipv4_offload,
        prefix,
        ipv4_dst_be,
        ip_total_len,
        &mut frame_hdr,
        hdr_len,
        payload,
        ipv4_csum_offload,
        true,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn transmit_fast_path_direct_sw_csum_cold<P: PacketIo>(
    io: &mut FastPathTx<'_, P>,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    tcp_hdr: &FastPathTcpHdr,
    payload: &[u8],
) -> core::result::Result<TxOutcome, TransmitError> {
    let tcp_len = usize::from(tcp_hdr.header_len);
    let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
    tcp_hdr.write_into(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..FAST_PATH_ETH_IPV4_LEN + tcp_len]);
    transmit_fast_path_frame_staged(
        io,
        tx_ipv4_offload,
        prefix,
        ipv4_dst_be,
        &mut frame_hdr,
        tcp_len,
        payload,
        false,
    )
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn transmit_fast_path_direct_copy_staged<P: PacketIo>(
    io: &mut FastPathTx<'_, P>,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    tcp_hdr: &FastPathTcpHdr,
    payload: &[u8],
) -> core::result::Result<TxOutcome, TransmitError> {
    let tcp_len = usize::from(tcp_hdr.header_len);
    let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
    let ip_total_len = (20 + tcp_len + payload.len()) as u16;
    let ipv4_csum_offload = *tx_ipv4_offload;
    let flags = |ipv4_checksum_offload| FastPathTxFlags {
        ipv4_checksum_offload,
        tcp_checksum_offload: true,
    };
    let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
    write_eth_ipv4_hdr(&mut frame_hdr, prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload);
    tcp_hdr.write_into(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len]);
    let mut result =
        io.transmit_fast_path_copy_staged(&frame_hdr[..hdr_len], payload, flags(ipv4_csum_offload));
    if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
        core::hint::cold_path();
        *tx_ipv4_offload = false;
        let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
        let csum = ipv4_header_checksum_20b(ip_hdr);
        frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
        result = io.transmit_fast_path_copy_staged(&frame_hdr[..hdr_len], payload, flags(false));
    }
    result
}

/// Zero-bounce direct-to-dst fast-path TX staging from a register-resident
/// [`FastPathTcpHdr`]. On in-place backends with `tcp_csum_offload == true`,
/// allocates zero `[u8; 66]` stack header buffer on the hot path while keeping
/// Fallback #1 (`copy_staged` + HW IPv4 csum), Fallback #2 (latch
/// `*tx_ipv4_offload = false` + SW IPv4 csum + retry), and SW TCP checksum in
/// cold out-of-line helpers.
#[inline(always)]
#[allow(clippy::too_many_arguments, unsafe_code)]
fn transmit_fast_path_frame_staged_direct<P: PacketIo>(
    io: &mut FastPathTx<'_, P>,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    tcp_hdr: &FastPathTcpHdr,
    payload: &[u8],
    tcp_csum_offload: bool,
) -> core::result::Result<TxOutcome, TransmitError> {
    if !tcp_csum_offload {
        core::hint::cold_path();
        return transmit_fast_path_direct_sw_csum_cold(
            io,
            tx_ipv4_offload,
            prefix,
            ipv4_dst_be,
            tcp_hdr,
            payload,
        );
    }

    if io.fast_path_in_place_tx_supported() {
        let tcp_len = usize::from(tcp_hdr.header_len);
        if tcp_len != 32 && tcp_len != 20 {
            core::hint::cold_path();
            in_place_tx_bounds_mismatch_cold();
        }
        let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
        let ip_total_len = (20 + tcp_len + payload.len()) as u16;
        let total_len = hdr_len + payload.len();
        let ipv4_csum_offload = *tx_ipv4_offload;
        let result = io.transmit_fast_path_in_place_staged(
            total_len,
            FastPathTxFlags {
                ipv4_checksum_offload: ipv4_csum_offload,
                tcp_checksum_offload: true,
            },
            #[inline(always)]
            move |dst| {
                // SAFETY: `tcp_len` is 20 or 32 (checked above) and
                // `total_len == 34 + tcp_len + payload.len()`.
                unsafe {
                    write_fast_path_in_place_frame_direct(
                        dst,
                        total_len,
                        prefix,
                        ipv4_dst_be,
                        ip_total_len,
                        ipv4_csum_offload,
                        tcp_hdr,
                        payload,
                    );
                }
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) {
            core::hint::cold_path();
            return transmit_fast_path_in_place_unsupported_direct_cold(
                io,
                tx_ipv4_offload,
                prefix,
                ipv4_dst_be,
                tcp_hdr,
                payload,
            );
        }
        return result;
    }

    transmit_fast_path_direct_copy_staged(
        io,
        tx_ipv4_offload,
        prefix,
        ipv4_dst_be,
        tcp_hdr,
        payload,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn transmit_fast_path_in_place_unsupported_cold<P: PacketIo>(
    io: &mut FastPathTx<'_, P>,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    ip_total_len: u16,
    frame_hdr: &mut [u8; FAST_PATH_ETH_IPV4_LEN + 32],
    hdr_len: usize,
    payload: &[u8],
    ipv4_csum_offload: bool,
    tcp_csum_offload: bool,
) -> core::result::Result<TxOutcome, TransmitError> {
    let flags = |ipv4_checksum_offload| FastPathTxFlags {
        ipv4_checksum_offload,
        tcp_checksum_offload: tcp_csum_offload,
    };
    // Fallback #1: preserve hardware IPv4 checksum offload when in-place
    // declined this specific frame (e.g., exceeds inline WQE limit).
    write_eth_ipv4_hdr(frame_hdr, prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload);
    let mut result = io.transmit_fast_path_copy_staged(
        &frame_hdr[..hdr_len],
        payload,
        flags(ipv4_csum_offload),
    );
    // Fallback #2: latch IPv4 offload off, fill SW IPv4 checksum, retry.
    if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
        *tx_ipv4_offload = false;
        write_eth_ipv4_hdr(frame_hdr, prefix, ipv4_dst_be, ip_total_len, false);
        let hdr_slice = &frame_hdr[..hdr_len];
        let total_len = hdr_len + payload.len();
        result = io.transmit_fast_path_in_place_staged(
            total_len,
            flags(false),
            #[inline(always)]
            move |dst| {
                debug_assert_eq!(dst.len(), total_len);
                dst[..hdr_len].copy_from_slice(hdr_slice);
                if !payload.is_empty() {
                    copy_small_slice(&mut dst[hdr_len..total_len], payload);
                }
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) {
            result = io.transmit_fast_path_copy_staged(hdr_slice, payload, flags(false));
        }
    }
    result
}

#[inline(always)]
#[allow(clippy::too_many_arguments, unsafe_code)]
fn transmit_fast_path_frame_staged<P: PacketIo>(
    io: &mut FastPathTx<'_, P>,
    tx_ipv4_offload: &mut bool,
    prefix: &EgressPrefix,
    ipv4_dst_be: u32,
    frame_hdr: &mut [u8; FAST_PATH_ETH_IPV4_LEN + 32],
    tcp_len: usize,
    payload: &[u8],
    tcp_csum_offload: bool,
) -> core::result::Result<TxOutcome, TransmitError> {
    let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
    let ip_total_len = (20 + tcp_len + payload.len()) as u16;
    if !tcp_csum_offload {
        complete_tcp_checksum_from_pseudo(&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len], payload);
    }

    let ipv4_csum_offload = *tx_ipv4_offload;
    let flags = |ipv4_checksum_offload| FastPathTxFlags {
        ipv4_checksum_offload,
        tcp_checksum_offload: tcp_csum_offload,
    };

    if io.fast_path_in_place_tx_supported() {
        if tcp_len != 32 && tcp_len != 20 {
            core::hint::cold_path();
            in_place_tx_bounds_mismatch_cold();
        }
        let total_len = hdr_len + payload.len();
        let tcp_hdr_full: &[u8; 32] = (&frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
            .try_into()
            .expect("exact 32 B TCP header region");
        let result = io.transmit_fast_path_in_place_staged(
            total_len,
            flags(ipv4_csum_offload),
            #[inline(always)]
            move |dst| {
                // SAFETY: `tcp_len` is 20 or 32 (checked above) and `total_len == 34 + tcp_len + payload.len()`.
                unsafe {
                    write_fast_path_in_place_frame(
                        dst,
                        total_len,
                        prefix,
                        ipv4_dst_be,
                        ip_total_len,
                        ipv4_csum_offload,
                        tcp_hdr_full,
                        tcp_len,
                        payload,
                    );
                }
            },
        );
        if matches!(result, Err(TransmitError::Unsupported)) {
            core::hint::cold_path();
            return transmit_fast_path_in_place_unsupported_cold(
                io,
                tx_ipv4_offload,
                prefix,
                ipv4_dst_be,
                ip_total_len,
                frame_hdr,
                hdr_len,
                payload,
                ipv4_csum_offload,
                tcp_csum_offload,
            );
        }
        return result;
    }

    write_eth_ipv4_hdr(frame_hdr, prefix, ipv4_dst_be, ip_total_len, ipv4_csum_offload);
    let mut result =
        io.transmit_fast_path_copy_staged(&frame_hdr[..hdr_len], payload, flags(ipv4_csum_offload));
    if matches!(result, Err(TransmitError::Unsupported)) && ipv4_csum_offload {
        core::hint::cold_path();
        *tx_ipv4_offload = false;
        let ip_hdr: &[u8; 20] = (&frame_hdr[14..34]).try_into().expect("20 B IPv4 header");
        let csum = ipv4_header_checksum_20b(ip_hdr);
        frame_hdr[24..26].copy_from_slice(&csum.to_be_bytes());
        result = io.transmit_fast_path_copy_staged(&frame_hdr[..hdr_len], payload, flags(false));
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FastTxEmit {
    Submitted,
    QueuedUnsent(usize),
    HandedOffToCold { emitted: usize, synced: bool },
    FallbackToCold,
}

/// Compact 16-byte register-pair return (`rax`, `rdx`) for
/// `emit_fast_path_tx_compact`, eliminating the 32-byte `sret` pointer on
/// fast-path TX emission.
#[repr(C)]
#[derive(Clone, Copy)]
struct CompactTxEmit {
    tag: u64,
    value: u64,
}

const _: () = assert!(core::mem::size_of::<CompactTxEmit>() == 16);

impl CompactTxEmit {
    const TAG_SUBMITTED: u64 = 0;
    const TAG_FALLBACK: u64 = 1;
    const TAG_QUEUED_UNSENT: u64 = 2;
    const TAG_HANDED_OFF_UNSYNCED: u64 = 3;
    const TAG_HANDED_OFF_SYNCED: u64 = 4;
    const TAG_ERR_STORED: u64 = 5;

    const SUBMITTED: Self = Self { tag: Self::TAG_SUBMITTED, value: 0 };
    const FALLBACK: Self = Self { tag: Self::TAG_FALLBACK, value: 0 };
    const ERR_STORED: Self = Self { tag: Self::TAG_ERR_STORED, value: 0 };

    #[inline(always)]
    const fn is_submitted(self) -> bool {
        self.tag == Self::TAG_SUBMITTED
    }

    #[inline(always)]
    const fn from_fast_tx_emit(emit: FastTxEmit) -> Self {
        match emit {
            FastTxEmit::Submitted => Self::SUBMITTED,
            FastTxEmit::FallbackToCold => Self::FALLBACK,
            FastTxEmit::QueuedUnsent(n) => Self { tag: Self::TAG_QUEUED_UNSENT, value: n as u64 },
            FastTxEmit::HandedOffToCold { emitted, synced } => Self {
                tag: if synced {
                    Self::TAG_HANDED_OFF_SYNCED
                } else {
                    Self::TAG_HANDED_OFF_UNSYNCED
                },
                value: emitted as u64,
            },
        }
    }
}

/// Cumulative diagnostic counters for the fast path (updated on rare/cold branches).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathStats {
    /// Live unacked replies lazily evicted from `FastPathRetxRing` on ring wrap.
    pub retx_ring_evictions: u64,
    /// Connections whose flight went to the cold path because its PTO was due.
    pub pto_promotions: u64,
    /// Delayed ACKs that came due on a fast connection, which sends them itself and stays fast.
    pub delack_promotions: u64,
    /// Fast-path pure ACKs emitted: immediately on RFC 5681 §4.2 (`need_immediate_ack`), or as due delayed ones.
    pub fast_immediate_acks: u64,
    /// Hardware `rte_flow` MARK rules installed on fast-path graduation.
    pub flow_marks_installed: u64,
    /// Failed/refused `install_fast_path_flow_mark` attempts (fell back to software demux).
    pub flow_mark_failures: u64,
    /// Per-reason `Endpoint::fast_path_rx_accept_queued` fallback counts, indexed by
    /// [`FastPathRxFallbackReason::index`].
    pub rx_fallbacks: [u64; FastPathRxFallbackReason::COUNT],
    /// Per-reason `Endpoint::fast_path_tx_reply_pipelined` / `fast_path_tx_pure_ack_pipelined`
    /// fallback counts, indexed by [`FastPathTxFallbackReason::index`].
    pub tx_fallbacks: [u64; FastPathTxFallbackReason::COUNT],
    /// Native-layer RX packets routed to slow path before `fast_path_rx_accept_queued`
    /// (ARP/IPv6/non-TCP, failed L3/L4 validation, or demux miss such as
    /// handshakes / cold connections).
    pub rx_native_non_fast: u64,
    /// Native-layer RX fallbacks on a matched core slot (inactive native mapping).
    pub rx_slot_fallback: u64,
    /// Native-layer TX fallbacks: reply payload exceeded `FAST_PATH_RETX_SLOT_BYTES` (1,460 B).
    pub tx_payload_too_large: u64,
    /// Native-layer TX fallbacks: `Host::fast_path_egress_table()` not ready/invalid.
    pub tx_egress_not_ready: u64,
    /// Native-layer TX fallbacks: slow TX queue busy (`tx_pending != 0 || tx_held != 0`)
    /// or non-monotonic clock.
    pub tx_slow_queue_busy: u64,
    /// Native-layer TX fallbacks: backend `transmit_fast_path_copy_staged` returned
    /// `WouldBlock` / `Rejected` / `Unsupported` / `InvalidInput`.
    pub tx_ring_would_block: u64,
    /// Native-layer TX fallbacks: `FastPathRetxRing` wrapped onto the same connection's
    /// still-live slot (also tallied under `tx_fallbacks[RetxRingFull]`).
    pub tx_retx_ring_full: u64,
    /// Current active slot capacity of `FastPathRetxRing` (`0` if unallocated).
    pub retx_ring_slots: u32,
    /// High-water peak slot capacity reached by `FastPathRetxRing` on this `Network`.
    pub retx_ring_peak_slots: u32,
    /// Current live unacked flights held in `FastPathRetxRing`.
    pub retx_ring_live: u32,
    /// Current live unacked logical flights held in `ChunkRetxTable` (GSO super-segments
    /// and jumbo / mixed-connection chunk-backed scalar segments).
    pub chunk_retx_live: u32,
    /// Fast-path logical writes / replies accepted (before TX coalescing).
    pub tx_fast_writes: u64,
    /// Wire packets actually emitted by the fast TX path.
    pub tx_fast_wire_packets: u64,
    /// Current live count of connections armed on `FAST_PATH_OK`.
    pub active_flows: u32,
    /// Current live count of connections parked in OOM-blocked `sync_pending`.
    pub sync_pending_flows: u32,
    /// Cumulative number of `FAST_PATH_OK` graduations across this `Network`.
    pub graduations: u64,
    /// Cumulative per-reason exits from `FAST_PATH_OK` (`graduations == active_flows + sum(exits)`),
    /// indexed by [`FastPathExitReason::index`].
    pub exits: [u64; FastPathExitReason::COUNT],
    /// Cumulative per-reason graduation / re-graduation rejections, indexed by
    /// [`FastPathGraduateRejectReason::index`].
    pub graduate_rejects: [u64; FastPathGraduateRejectReason::COUNT],
}

impl FastPathStats {
    #[inline]
    pub const fn rx_fallback_count(&self, reason: FastPathRxFallbackReason) -> u64 {
        self.rx_fallbacks[reason.index()]
    }

    #[inline]
    pub const fn tx_fallback_count(&self, reason: FastPathTxFallbackReason) -> u64 {
        self.tx_fallbacks[reason.index()]
    }

    #[inline]
    pub const fn exit_count(&self, reason: FastPathExitReason) -> u64 {
        self.exits[reason.index()]
    }

    #[inline]
    pub const fn graduate_reject_count(&self, reason: FastPathGraduateRejectReason) -> u64 {
        self.graduate_rejects[reason.index()]
    }

    #[inline]
    pub fn total_rx_core_fallbacks(&self) -> u64 {
        self.rx_fallbacks.iter().sum()
    }

    #[inline]
    pub fn total_tx_core_fallbacks(&self) -> u64 {
        self.tx_fallbacks.iter().sum()
    }

    #[inline]
    pub fn total_exits(&self) -> u64 {
        self.exits.iter().sum()
    }

    #[inline]
    pub fn total_graduate_rejects(&self) -> u64 {
        self.graduate_rejects.iter().sum()
    }
}

/// Transient borrowed fast-RX payload slice during an active RX burst.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastRxSlot {
    pub(crate) payload_ptr: *const u8,
    pub(crate) generation: u64,
    pub(crate) slot_token: u32,
    pub(crate) payload_len: u16,
    pub(crate) frame_payload_off: u16,
}

impl Default for FastRxSlot {
    fn default() -> Self {
        Self {
            payload_ptr: ptr::null(),
            generation: 0,
            slot_token: 0,
            payload_len: 0,
            frame_payload_off: 0,
        }
    }
}

impl FastRxSlot {
    #[inline(always)]
    pub(crate) fn is_active(&self) -> bool {
        !self.payload_ptr.is_null()
    }
    #[inline(always)]
    pub(crate) fn clear(&mut self) {
        self.payload_ptr = ptr::null();
        self.payload_len = 0;
    }
}

/// Hot 16-byte mapping from endpoint `core_slot` to native connection slot.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FastCoreMeta {
    pub(crate) generation: u64,
    pub(crate) conn_slot: u32,
    pub(crate) active: bool,
    /// The slot in `FastPathState::pending_tx_{meta,bufs}` that is held for it (`FastPathState::hold_tx`).
    pub(crate) held_tx_idx: Option<u8>,
}

/// Whether a [`FastNativeMeta`] maps a connection, and what its next read has to do.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FastNativeState {
    Inactive,
    Active,
    /// Active, and the next read that takes something ends a measurement for the receive buffer. One
    /// too many does no harm: the stack looks again whether a measurement is due.
    MeasureRead,
}

/// Hot 32-byte mapping from native `conn_slot` to endpoint `core_slot`,
/// deferred `read_cursor` / `tx_mark` updates, and active-burst index (A1 + A3).
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastNativeMeta {
    pub(crate) generation: u64,
    pub(crate) read_cursor_delta: u64,
    pub(crate) tx_mark: u64,
    pub(crate) core_slot: u32,
    pub(crate) state: FastNativeState,
    pub(crate) fast_tx_dirty: bool,
    pub(crate) burst_idx: u8,
    /// Active slot in `FastPathState::pending_tx_{meta,bufs}` (`0..64`), or `u8::MAX`.
    pub(crate) pending_tx_idx: u8,
}

impl Default for FastNativeMeta {
    fn default() -> Self {
        Self {
            generation: 0,
            read_cursor_delta: 0,
            tx_mark: 0,
            core_slot: 0,
            state: FastNativeState::Inactive,
            fast_tx_dirty: false,
            burst_idx: u8::MAX,
            pending_tx_idx: u8::MAX,
        }
    }
}

impl FastNativeMeta {
    #[inline(always)]
    pub(crate) fn active(&self) -> bool { self.state != FastNativeState::Inactive }
}

/// Per-connection fast-path diagnostic snapshot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FastPathConnState {
    pub conn_id: Option<ConnId>,
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    pub fast_ok: bool,
    pub sync_pending: bool,
    pub handoff_pending: bool,
    pub has_flight: bool,
    pub pipe_mode: bool,
    pub egress_armed: bool,
    pub in_flight_segs: u16,
    pub flight_bytes: u32,
    pub pending_tx_bytes: usize,
    pub pending_rx_bytes: usize,
    pub graduations: u32,
    pub exits: u32,
    pub graduate_rejects: u32,
    pub last_exit_reason: Option<FastPathExitReason>,
    pub last_graduate_reject: Option<FastPathGraduateRejectReason>,
}

/// 32-byte metadata entry for one active per-connection fast-TX coalescing slot.
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PendingTxMeta {
    pub(crate) generation: u64,
    pub(crate) last_now: Instant,
    pub(crate) conn_slot: u32,
    pub(crate) core_slot: u32,
    pub(crate) len: u16,
    pub(crate) max_len: u16,
    /// How many octets are in a slot that is held (`FastPathState::hold_tx`). Its `len` is 0.
    pub(crate) held_len: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<FastCoreMeta>() == 16);
    assert!(core::mem::size_of::<FastNativeMeta>() == 32);
    assert!(core::mem::size_of::<PendingTxMeta>() == 32);
};

/// Per-connection unsent TX FIFO with spans allocated on demand for multi-segment
/// (`> 1 MSS`), jumbo scalar, cwnd/window-limited, paced, or Nagle/SWS-held writes
/// on `FAST_PATH_OK` connections so bulk/streaming flows stay zero-copy on the fast path.
pub(crate) type FastPathUnsentQueue = ChunkUnsentQueue;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnsentTxStatus {
    Empty,
    Runnable,
    /// Can't send before an ACK, more data or a larger send buffer, and time alone changes nothing:
    /// nobody looks again until whoever makes such a change calls `FastPathState::wake_unsent`. It
    /// has data in flight, so an ACK comes, or a handoff pending, which takes along what is unsent.
    Blocked,
    PacedUntil(Instant),
    FallbackToCold,
}

/// The connections that take turns to send what they have unsent, the next one first.
pub(crate) struct UnsentTurns {
    queue: ntcp::ReadyQueue,
    len: usize,
}

impl UnsentTurns {
    fn try_new(max_connections: usize) -> Result<Self> {
        let queue = ntcp::ReadyQueue::new(max_connections).map_err(|()| Error::Capacity)?;
        Ok(Self { queue, len: 0 })
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn first(&self) -> Option<u32> {
        self.queue.first().map(|index| index as u32)
    }

    fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.queue.iter().map(|index| index as u32)
    }

    #[inline]
    fn contains(&self, core_slot: u32) -> bool {
        self.queue.contains(core_slot as usize)
    }

    /// Behind everybody else, unless it is in already.
    #[inline]
    fn push(&mut self, core_slot: u32) {
        if !self.contains(core_slot) {
            self.queue.push(core_slot as usize);
            self.len += 1;
        }
    }

    /// Whether it was in.
    #[inline]
    fn remove(&mut self, core_slot: u32) -> bool {
        let was_in = self.contains(core_slot);
        if was_in {
            self.queue.remove(core_slot as usize);
            self.len -= 1;
        }
        was_in
    }

    /// `core_slot` had its turn: if it is still in, everybody else comes first.
    #[inline]
    fn rotate(&mut self, core_slot: u32) {
        if self.contains(core_slot) {
            self.queue.move_to_back(core_slot as usize);
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DrainFastTxResult {
    transmitted_segs: usize,
    submissions: usize,
    tx_blocked: bool,
    fallback_to_cold: bool,
    more_runnable: bool,
}

#[derive(Clone, Copy, Debug)]
enum DrainStep {
    Submitted(usize),
    /// The device may still take it in another form: an aggregate as single segments, or the copy of
    /// a segment out of its chunk.
    Refused,
    TxBlocked,
    FallbackToCold,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ActiveFastRx {
    pub(crate) conn_slot: u32,
    pub(crate) core_slot: u32,
}

/// Per-connection metadata for one copybreak-held small fast-RX buffer
/// (strictly older than `pending_fast_rx[conn_slot]` and `fast_rx_slots[conn_slot]`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SmallRxEntry {
    pub(crate) pool_slot: u16,
    pub(crate) off: u16,
    pub(crate) end: u16,
    pub(crate) segs: u16,
    pub(crate) truesize: u32,
}

impl Default for SmallRxEntry {
    #[inline(always)]
    fn default() -> Self {
        Self {
            pool_slot: SMALL_RX_NONE,
            off: 0,
            end: 0,
            segs: 0,
            truesize: 0,
        }
    }
}

impl SmallRxEntry {
    #[inline(always)]
    pub(crate) fn is_active(&self) -> bool {
        self.pool_slot != SMALL_RX_NONE
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        usize::from(self.end - self.off)
    }
}

/// Fixed 64 KiB L2-resident LIFO pool (`256 × 256 B`) for small promoted
/// fast-RX payloads (`<= 256 B`), allocated inside `Box<FastPathState>`
/// (`0 B` when the RPC fast path is disabled).
pub(crate) struct SmallRxPool {
    bufs: Box<[[u8; SMALL_RX_BYTES]]>,
    free_stack: [u16; SMALL_RX_SLOTS],
    free_top: u16,
}

impl SmallRxPool {
    fn try_new() -> Result<Self> {
        let mut bufs = Vec::new();
        bufs.try_reserve_exact(SMALL_RX_SLOTS)
            .map_err(|_| Error::Capacity)?;
        bufs.resize(SMALL_RX_SLOTS, [0u8; SMALL_RX_BYTES]);
        let mut free_stack = [0u16; SMALL_RX_SLOTS];
        for (i, slot) in free_stack.iter_mut().enumerate() {
            *slot = (SMALL_RX_SLOTS - 1 - i) as u16;
        }
        Ok(Self {
            bufs: bufs.into_boxed_slice(),
            free_stack,
            free_top: SMALL_RX_SLOTS as u16,
        })
    }

    #[inline(always)]
    pub(crate) fn pop(&mut self) -> Option<u16> {
        if self.free_top == 0 {
            return None;
        }
        self.free_top -= 1;
        Some(self.free_stack[usize::from(self.free_top)])
    }

    #[inline(always)]
    pub(crate) fn push(&mut self, slot: u16) {
        debug_assert!(usize::from(slot) < SMALL_RX_SLOTS);
        debug_assert!(usize::from(self.free_top) < SMALL_RX_SLOTS);
        self.free_stack[usize::from(self.free_top)] = slot;
        self.free_top += 1;
    }

    #[inline(always)]
    pub(crate) fn slice(&self, slot: u16, off: u16, end: u16) -> &[u8] {
        &self.bufs[usize::from(slot)][usize::from(off)..usize::from(end)]
    }

    #[inline(always)]
    pub(crate) fn buf_mut(&mut self, slot: u16) -> &mut [u8; SMALL_RX_BYTES] {
        &mut self.bufs[usize::from(slot)]
    }

    #[cfg(test)]
    pub(crate) fn free_count(&self) -> usize {
        usize::from(self.free_top)
    }
}

/// Compact 16-byte register-pair return (`rax`, `rdx`) for `write_turn_fast_enabled`,
/// eliminating the 56-byte `sret` YMM stack copy + store-forwarding stall on
/// fast-path `write_turn` hits.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct FastWriteOutcome {
    /// Bit 63 == 0: fast-path full-write (`accepted == data.len()`) + `Ok(PushReport)`.
    ///   bits `0..32`: `transmitted as u32`; bit 32: `tx_blocked`; bit 33: `more`;
    ///   bit 34: `more_work`.
    /// Bit 63 == 1: cold/special tag (`TAG_FALLBACK`, `TAG_ACCEPTED_NO_PUSH`, `TAG_COLD_STORED`).
    pub(crate) meta: u64,
    /// `Instant` timestamp for `FastPushOk`, or `accepted as u64` for `AcceptedNoPush`.
    pub(crate) value: u64,
}

const _: () = assert!(core::mem::size_of::<FastWriteOutcome>() == 16);

impl FastWriteOutcome {
    const TAG_FALLBACK: u64 = 1u64 << 63;
    const TAG_ACCEPTED_NO_PUSH: u64 = (1u64 << 63) | 1;
    const TAG_COLD_STORED: u64 = (1u64 << 63) | 2;

    pub(crate) const FALLBACK: Self = Self { meta: Self::TAG_FALLBACK, value: 0 };
    pub(crate) const COLD_STORED: Self = Self { meta: Self::TAG_COLD_STORED, value: 0 };

    #[inline(always)]
    pub(crate) const fn fast_push_ok(t: Instant, report: PushReport) -> Option<Self> {
        if report.transmitted > u32::MAX as usize {
            return None;
        }
        let meta = (report.transmitted as u64)
            | ((report.tx_blocked as u64) << 32)
            | ((report.more as u64) << 33)
            | ((report.more_work as u64) << 34);
        Some(Self { meta, value: t })
    }

    #[inline(always)]
    pub(crate) const fn fast_push_ok_1(t: Instant, more_work: bool) -> Self {
        Self { meta: 1u64 | ((more_work as u64) << 34), value: t }
    }

    #[inline(always)]
    pub(crate) const fn accepted_no_push(accepted: usize) -> Self {
        Self { meta: Self::TAG_ACCEPTED_NO_PUSH, value: accepted as u64 }
    }

    #[inline(always)]
    pub(crate) const fn is_fast_push_ok(self) -> bool {
        (self.meta as i64) >= 0
    }

    #[inline(always)]
    pub(crate) const fn is_fallback(self) -> bool {
        self.meta == Self::TAG_FALLBACK
    }

    #[inline(always)]
    pub(crate) const fn is_accepted_no_push(self) -> bool {
        self.meta == Self::TAG_ACCEPTED_NO_PUSH
    }

    #[inline(always)]
    pub(crate) const fn instant(self) -> Instant {
        self.value
    }

    #[inline(always)]
    pub(crate) const fn push_report(self) -> PushReport {
        PushReport {
            transmitted: (self.meta as u32) as usize,
            tx_blocked: ((self.meta >> 32) & 1) != 0,
            more: ((self.meta >> 33) & 1) != 0,
            more_work: ((self.meta >> 34) & 1) != 0,
        }
    }
}

/// Compact 16-byte register-pair return (`rax`, `rdx`) for `read_target_fast_enabled`,
/// eliminating the 104-byte `sret` YMM stack copy + store-forwarding stall on
/// fast-path `try_read` / `try_read_len` / `try_read_frames`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct FastReadOutcome {
    /// Bit 63 == 0: byte read `Ok((0, meta as usize, cursor, None))`.
    /// Bit 63 == 1, bit 62 == 0: frame read `Ok((frames, bytes, cursor, None))`.
    /// Bit 63 == 1, bit 62 == 1: special tag (`TAG_WOULD_BLOCK_RECV`, `TAG_COLD_STORED`, `TAG_NO_FAST_RX`).
    pub(crate) meta: u64,
    pub(crate) cursor: u64,
}

const _: () = assert!(core::mem::size_of::<FastReadOutcome>() == 16);

impl FastReadOutcome {
    const TAG_FRAMES_BIT: u64 = 1u64 << 63;
    const TAG_SPECIAL_MASK: u64 = 3u64 << 62;
    const TAG_WOULD_BLOCK_RECV: u64 = 3u64 << 62;
    const TAG_COLD_STORED: u64 = (3u64 << 62) | 1;
    const TAG_NO_FAST_RX: u64 = (3u64 << 62) | 2;
    const MAX_PACKED_FRAMES: usize = 0x3fff_ffff;

    pub(crate) const WOULD_BLOCK_RECV: Self = Self { meta: Self::TAG_WOULD_BLOCK_RECV, cursor: 0 };
    pub(crate) const COLD_STORED: Self = Self { meta: Self::TAG_COLD_STORED, cursor: 0 };
    pub(crate) const NO_FAST_RX: Self = Self { meta: Self::TAG_NO_FAST_RX, cursor: 0 };

    #[inline(always)]
    pub(crate) const fn fast_bytes(bytes: usize, cursor: u64) -> Self {
        debug_assert!((bytes as u64) < (1u64 << 63));
        Self { meta: bytes as u64, cursor }
    }

    #[inline(always)]
    pub(crate) const fn fast_frames(frames: usize, bytes: usize, cursor: u64) -> Option<Self> {
        if frames == 0 {
            return Some(Self::fast_bytes(bytes, cursor));
        }
        if frames > Self::MAX_PACKED_FRAMES || bytes > u32::MAX as usize {
            return None;
        }
        let meta = Self::TAG_FRAMES_BIT | ((frames as u64) << 32) | (bytes as u64);
        Some(Self { meta, cursor })
    }

    #[inline(always)]
    pub(crate) const fn is_fast_bytes(self) -> bool {
        (self.meta as i64) >= 0
    }

    #[inline(always)]
    pub(crate) const fn is_fast_frames(self) -> bool {
        (self.meta & Self::TAG_SPECIAL_MASK) == Self::TAG_FRAMES_BIT
    }

    #[inline(always)]
    pub(crate) const fn is_would_block_recv(self) -> bool {
        self.meta == Self::TAG_WOULD_BLOCK_RECV
    }

    #[inline(always)]
    pub(crate) const fn is_no_fast_rx(self) -> bool {
        self.meta == Self::TAG_NO_FAST_RX
    }

    #[inline(always)]
    pub(crate) const fn bytes(self) -> usize {
        self.meta as usize
    }

    #[inline(always)]
    pub(crate) const fn frames(self) -> usize {
        ((self.meta >> 32) & (Self::MAX_PACKED_FRAMES as u64)) as usize
    }

    #[inline(always)]
    pub(crate) const fn frame_bytes(self) -> usize {
        (self.meta as u32) as usize
    }
}

pub(crate) type ReadTargetTuple = (usize, usize, u64, Option<RxReadTimestamps>);

/// Per-network state for the Tier A atomic RPC burst bypass.
/// Summary of the `tx_pool` tail-remaining values seen across copied/raw-TX handoff refusals
/// since the last full retry round. Exact sufficient statistic for `∃ waiter: current_tail != tail_w`:
/// zero waiters (`None`), all waiters saw the same tail (`One(t)` -> wake iff `current != t`),
/// or at least two distinct tails were seen (`Multiple` -> wake unconditionally so all waiters
/// re-evaluate at the current tail and collapse back to `One(current)` without spinning).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum BlockedTail {
    #[default]
    None,
    One(usize),
    Multiple,
}

impl BlockedTail {
    #[inline]
    pub(crate) fn record(&mut self, tail: usize) {
        *self = match *self {
            Self::None => Self::One(tail),
            Self::One(prev) if prev == tail => Self::One(prev),
            Self::One(_) | Self::Multiple => Self::Multiple,
        };
    }

    #[inline]
    pub(crate) fn changed(self, current: usize) -> bool {
        match self {
            Self::None => false,
            Self::One(prev) => current != prev,
            Self::Multiple => true,
        }
    }
}

pub(crate) struct FastPathState {
    pub(crate) retx_ring: LazyFastPathRetxRing,
    /// High-water peak slot capacity reached by `retx_ring` (updated lazily).
    pub(crate) retx_ring_peak_slots: u32,
    /// Per-`core_slot` intrusive FIFO of live `FastPathRetxRing` slots (`1..=FAST_PATH_MAX_PIPE_FLIGHT`).
    pub(crate) conn_tx_fifo: Vec<ConnTxFifo>,
    /// O(1) delayed-ACK tracker for fast-RX requests awaiting a reply.
    pub(crate) delack_ring: LazyFastPathDelayedAckRing,
    /// Current live `FastPathDelayedAckRing` slot per endpoint `core_slot`, or `FAST_PATH_NONE_U16`.
    pub(crate) conn_delack_slot: Vec<u16>,
    /// Flat 32 B `core_slot -> native` hot side table (A1).
    pub(crate) core_to_native: Vec<FastCoreMeta>,
    /// Flat 32 B `native_slot -> core` hot side table (A1).
    pub(crate) native_to_core: Vec<FastNativeMeta>,
    /// Active hardware `rte_flow` MARK handle per endpoint `core_slot` (0 = none, A6).
    pub(crate) conn_flow_mark: Vec<u64>,
    /// Count of nonzero entries currently in `conn_flow_mark`.
    pub(crate) flow_marks_live: usize,
    /// Per-`core_slot` egress epoch for which `host.fast_path_prepare_egress`
    /// already published `neigh_id` to `endpoint` (0 = unprepared / invalidated).
    pub(crate) conn_egress_epoch: Vec<u32>,
    /// Per-`core_slot` graduation, chunk-retx, and Nagle flags (`FAST_PATH_CONN_*`).
    pub(crate) conn_fast_path_flags: Vec<u16>,
    /// Number of connections currently marked `FAST_PATH_CONN_WRITE_WAITING` (0 on
    /// RPC/RX workloads so hot ACK paths skip `self.connections[conn_slot]` loads).
    pub(crate) write_waiting_live: u32,
    /// Maximum connection slot capacity.
    pub(crate) max_connections: usize,
    /// Per-connection FIFOs allocated at setup. Flight nodes are allocated on demand, one per
    /// jumbo scalar or GSO super-segment, with an O(1) global age list for PTO/TLP.
    pub(crate) chunk_retx: ChunkRetxTable,
    /// Per-`core_slot` chunk-backed unsent TX FIFO.
    pub(crate) conn_unsent_tx: Vec<FastPathUnsentQueue>,
    /// Those with a non-empty `conn_unsent_tx` that may be able to send. Whether a connection has
    /// unsent data at all is `FAST_PATH_CONN_HAS_UNSENT`.
    pub(crate) unsent_tx_conns: UnsentTurns,
    /// How many have a non-empty `conn_unsent_tx`, but are `UnsentTxStatus::Blocked` and so not in
    /// `unsent_tx_conns`: writes and drives don't look at them.
    pub(crate) unsent_tx_waiting: usize,
    /// `Network::fast_path_departures` up to which it is known that the stack has parked none of
    /// those.
    pub(crate) unsent_departures_seen: u64,
    /// Total queued bytes across all `conn_unsent_tx` queues (for O(1) `BufferMemory` rule).
    pub(crate) unsent_tx_total_bytes: usize,
    /// Joins the slices of a small `write_turn_vectored`. Its whole capacity is charged.
    pub(crate) handoff_payload_scratch: Vec<u8>,
    /// Connections whose cold handoff (`fast_path_inject_flights` or
    /// `fast_path_inject_unread_rx_batch`) failed due to memory pressure and must be
    /// retried non-destructively before cold ingress/writes proceed.
    pub(crate) handoff: HandoffTracker,
    /// Exact multi-waiter sufficient statistics across handoffs blocked since the last try of all
    /// of them: least `Endpoint::buffer_room`, `tx_pool` open-tail set summary for copied-TX waits,
    /// least short TX-arena free-slot count, whether any refusal saw memory pressure, plus the
    /// deadline of the next try.
    pub(crate) handoff_blocked_room: usize,
    pub(crate) handoff_blocked_tail: BlockedTail,
    pub(crate) handoff_blocked_arena_free: usize,
    pub(crate) handoff_blocked_pressure: bool,
    pub(crate) handoff_retry_at: Option<Instant>,
    #[cfg(test)]
    pub(crate) handoff_tries: u64,
    pub(crate) egress_epoch: u32,
    pub(crate) burst_active: bool,
    pub(crate) in_rx_burst_loop: bool,
    /// Transient borrowed fast-RX slice per native `conn_slot` during an active burst.
    pub(crate) fast_rx_slots: Vec<FastRxSlot>,
    /// Deduplicated unique fast-RX connections populated in the current RX burst.
    pub(crate) active_fast_rx: [ActiveFastRx; RX_BURST_MAX],
    /// Entries recorded in `active_fast_rx` for the current RX burst.
    pub(crate) active_fast_rx_count: usize,
    /// Unconsumed entries remaining in `fast_rx_slots` for the current RX burst.
    pub(crate) active_fast_rx_live: usize,
    /// Every data frame the fast path took, to compare the arrival log with.
    #[cfg(feature = "arrival-log")]
    pub(crate) data_frames: u64,
    /// Number of slots currently held in the backend's active RX burst.
    pub(crate) active_rx_burst_len: usize,
    /// Exact caller-tick timestamp of the currently active RX burst (for deferred A3 delack).
    pub(crate) burst_now_instant: Instant,
    /// Bitmask of `active_fast_rx` indices already replied to (or promoted/closed)
    /// during the current burst so burst completion skips ACK handling (A3).
    pub(crate) burst_replied_mask: u64,
    /// Bitmask of `active_fast_rx` indices requiring an immediate pure ACK if unreplied.
    pub(crate) burst_immediate_ack_mask: u64,
    /// Copybreak-held small fast-RX entries (`<= 256 B`) per native `conn_slot`
    /// (always strictly older than `pending_fast_rx[conn_slot]` and `fast_rx_slots[conn_slot]`).
    pub(crate) small_rx: Vec<SmallRxEntry>,
    /// Fixed 64 KiB L2-resident LIFO backing pool for `small_rx`.
    pub(crate) small_rx_pool: SmallRxPool,
    /// Owned unread fast-RX overflow queues per native `conn_slot` (strictly
    /// older than `fast_rx_slots[conn_slot]` and drained ahead of cold `RxQueue`).
    pub(crate) pending_fast_rx: Vec<PendingFastRx>,
    /// Exact count of native `conn_slot`s with unread bytes in `small_rx` and/or
    /// `pending_fast_rx`.
    pub(crate) pending_fast_rx_count: usize,
    /// What was charged for unread data that is gone with its connection, and not given back yet.
    pub(crate) unread_returned: usize,
    /// Replies staged via `transmit_fast_path_copy_staged` since the last flush.
    pub(crate) tx_staged_since_flush: usize,
    /// GSO / jumbo-scalar packets submitted via `io.transmit_packet` since the last flush.
    pub(crate) tx_packet_staged: usize,
    /// Auto-flush threshold in staged replies (`1..=32`, default 8).
    pub(crate) tx_flush_threshold: usize,
    /// Whether `Host::fast_path_egress_table()` validated clean at burst entry (A4).
    pub(crate) egress_valid: bool,
    /// Whether the backend accepts `FastPathTxFlags::ipv4_checksum_offload = true`.
    /// Starts `true` when TX TCP checksum offload is on; latches `false` on `Unsupported`.
    pub(crate) tx_ipv4_offload: bool,
    /// Per-turn fast-TX coalescing pool (`192 × 2*MSS` boxed) for pipelined/autocorked writes.
    pub(crate) pending_tx_mask: [u64; FAST_PATH_PENDING_TX_WORDS],
    pub(crate) pending_tx_live: u8,
    pub(crate) pending_tx_meta: Box<[PendingTxMeta]>,
    pub(crate) pending_tx_bufs: Box<[[u8; FAST_PATH_PENDING_TX_BUF_BYTES]]>,
    pub(crate) conn_send_cap: Vec<u32>,
    pub(crate) pending_imm_acks: VecDeque<u32>,
    /// Persistent lazily-allocated scratch buffer reused across
    /// `try_graduate_with_cold_flights` calls.
    pub(crate) extract_flights_scratch: Vec<FastPathExtractedFlight>,
    /// Cached backend fixed RX frame truesize (`0` = use payload length).
    pub(crate) rx_frame_truesize: u32,
    /// The most that one received segment can add to the charge of unread data.
    pub(crate) rx_frame_charge: u32,
    /// Cumulative cold-path eviction/promotion/flow-mark/fallback counters.
    pub(crate) stats: FastPathStats,
    /// Cached `[base, next)` windows for `burst_now_us` and `burst_ts_tick`.
    clock_cache: FastPathClockCache,
    /// Cold storage for rare non-compact `write_turn` / `try_read*` outcomes so
    /// fast-path entrypoints return in 16-byte register pairs without `sret`.
    pub(crate) cold_write_result: Option<Result<(usize, Option<TimedPush>)>>,
    pub(crate) cold_read_result: Option<Result<ReadTargetTuple>>,
    pub(crate) cold_tx_error: Option<Error>,
}

fn try_vec_clone<T: Clone>(len: usize, val: T) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
    v.resize(len, val);
    Ok(v)
}

fn try_vec_with<T>(len: usize, f: impl FnMut() -> T) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
    v.resize_with(len, f);
    Ok(v)
}

impl FastPathState {
    /// What has been read of `conn_slot`'s stream and isn't in its `read_cursor` yet.
    #[cfg(feature = "arrival-log")]
    pub(crate) fn read_cursor_delta(&self, conn_slot: usize) -> u64 {
        self.native_to_core[conn_slot].read_cursor_delta
    }

    pub(crate) fn try_new(
        max_connections: usize,
        conn_cfg: &ntcp::ConnectionConfig,
        rx_frame_truesize: u32,
        rx_frame_charge: u32,
    ) -> Result<Self> {
        let tx_ipv4_offload = conn_cfg.tcp_checksum_offload;
        // 12 MB: allocated and written here, because at the first send it stops the thread for milliseconds.
        let mut retx_ring = LazyFastPathRetxRing::default_native();
        retx_ring.get_or_init().map_err(|_| Error::Capacity)?;
        let delack_ring = LazyFastPathDelayedAckRing::new_native();
        let handoff = HandoffTracker::try_new(max_connections).map_err(|_| Error::Capacity)?;
        let default_send_cap = conn_cfg.send_capacity.min(u32::MAX as usize) as u32;

        Ok(Self {
            retx_ring,
            retx_ring_peak_slots: 0,
            conn_tx_fifo: try_vec_clone(max_connections, ConnTxFifo::default())?,
            delack_ring,
            conn_delack_slot: try_vec_clone(max_connections, FAST_PATH_NONE_U16)?,
            core_to_native: try_vec_clone(max_connections, FastCoreMeta::default())?,
            native_to_core: try_vec_clone(max_connections, FastNativeMeta::default())?,
            conn_flow_mark: try_vec_clone(max_connections, 0u64)?,
            flow_marks_live: 0,
            conn_egress_epoch: try_vec_clone(max_connections, 0u32)?,
            conn_fast_path_flags: try_vec_clone(max_connections, 0u16)?,
            write_waiting_live: 0,
            max_connections,
            chunk_retx: ChunkRetxTable::with_connections(max_connections)
                .map_err(|_| Error::Capacity)?,
            conn_unsent_tx: try_vec_with(max_connections, || FastPathUnsentQueue::new(0, 0, 0))?,
            unsent_tx_conns: UnsentTurns::try_new(max_connections)?,
            unsent_tx_waiting: 0,
            unsent_departures_seen: 0,
            unsent_tx_total_bytes: 0,
            handoff_payload_scratch: Vec::new(),
            handoff,
            handoff_blocked_room: usize::MAX,
            handoff_blocked_tail: BlockedTail::None,
            handoff_blocked_arena_free: usize::MAX,
            handoff_blocked_pressure: false,
            handoff_retry_at: None,
            #[cfg(test)]
            handoff_tries: 0,
            egress_epoch: 1,
            burst_active: false,
            in_rx_burst_loop: false,
            fast_rx_slots: try_vec_clone(max_connections, FastRxSlot::default())?,
            active_fast_rx: [ActiveFastRx::default(); RX_BURST_MAX],
            active_fast_rx_count: 0,
            active_fast_rx_live: 0,
            #[cfg(feature = "arrival-log")]
            data_frames: 0,
            active_rx_burst_len: 0,
            burst_now_instant: 0,
            burst_replied_mask: 0,
            burst_immediate_ack_mask: 0,
            small_rx: try_vec_clone(max_connections, SmallRxEntry::default())?,
            small_rx_pool: SmallRxPool::try_new()?,
            pending_fast_rx: try_vec_with(max_connections, PendingFastRx::default)?,
            pending_fast_rx_count: 0,
            unread_returned: 0,
            tx_staged_since_flush: 0,
            tx_packet_staged: 0,
            tx_flush_threshold: FAST_PATH_TX_AUTO_FLUSH_THRESHOLD,
            egress_valid: false,
            tx_ipv4_offload,
            pending_tx_mask: [0u64; FAST_PATH_PENDING_TX_WORDS],
            pending_tx_live: 0,
            pending_tx_meta: try_vec_clone(FAST_PATH_PENDING_TX_SLOTS, PendingTxMeta::default())?
                .into_boxed_slice(),
            pending_tx_bufs: try_vec_clone(
                FAST_PATH_PENDING_TX_SLOTS,
                [0u8; FAST_PATH_PENDING_TX_BUF_BYTES],
            )?
            .into_boxed_slice(),
            conn_send_cap: try_vec_clone(max_connections, default_send_cap)?,
            pending_imm_acks: VecDeque::new(),
            extract_flights_scratch: Vec::new(),
            rx_frame_truesize,
            rx_frame_charge,
            stats: FastPathStats::default(),
            clock_cache: FastPathClockCache::new(),
            cold_write_result: None,
            cold_read_result: None,
            cold_tx_error: None,
        })
    }

    /// Takes `handoff_payload_scratch` with the bytes of `bufs`, at most
    /// `FAST_PATH_RETX_SLOT_BYTES`, in it; the caller puts it back. `None` without memory.
    #[inline]
    pub(crate) fn take_joined_write(&mut self, endpoint: &mut ntcp::Endpoint, bufs: &[io::IoSlice<'_>]) -> Option<Vec<u8>> {
        let mut joined = std::mem::take(&mut self.handoff_payload_scratch);
        joined.clear();
        if joined.capacity() < FAST_PATH_RETX_SLOT_BYTES
            && !scratch_with_room(endpoint, &mut joined, FAST_PATH_RETX_SLOT_BYTES, take_if_room)
        {
            return None;
        }
        for buf in bufs {
            joined.extend_from_slice(buf);
        }
        Some(joined)
    }

    /// Try to copy `bytes` into `small_rx[conn_slot]` (allocating a pool slot, or
    /// appending in-place when `allow_append` is true). Returns `true` if copied.
    #[inline]
    pub(crate) fn try_copybreak_small_rx(
        &mut self,
        conn_slot: usize,
        bytes: &[u8],
        orig_payload_len: u16,
        allow_append: bool,
    ) -> bool {
        if bytes.len() > SMALL_RX_BYTES || !self.pending_fast_rx[conn_slot].is_empty() {
            return false;
        }
        let seg_truesize = if self.rx_frame_truesize != 0 {
            self.rx_frame_truesize
        } else {
            u32::from(orig_payload_len)
        };
        let entry = self.small_rx[conn_slot];
        if !entry.is_active() {
            let Some(pslot) = self.small_rx_pool.pop() else {
                return false;
            };
            copy_small_slice(self.small_rx_pool.buf_mut(pslot), bytes);
            self.small_rx[conn_slot] = SmallRxEntry {
                pool_slot: pslot,
                off: 0,
                end: bytes.len() as u16,
                segs: 1,
                truesize: seg_truesize,
            };
            self.pending_fast_rx_count += 1;
            true
        } else if allow_append {
            let end = usize::from(entry.end);
            if end + bytes.len() > SMALL_RX_BYTES {
                return false;
            }
            copy_small_slice(&mut self.small_rx_pool.buf_mut(entry.pool_slot)[end..], bytes);
            let dst = &mut self.small_rx[conn_slot];
            dst.end = (end + bytes.len()) as u16;
            dst.segs = dst.segs.saturating_add(1);
            dst.truesize = dst.truesize.saturating_add(seg_truesize);
            true
        } else {
            false
        }
    }

    /// Copies a small payload behind what `conn_slot` holds unread, where
    /// [`Self::try_copybreak_small_rx`] has no place for it. Waiting payloads share a heap chunk
    /// no larger than a device frame. The whole chunk is charged, so the window counts no more
    /// for waiting payloads than it would for their frames, and no less than the memory they take.
    /// False if there is no memory.
    #[inline]
    fn append_small_rx(&mut self, conn_slot: usize, bytes: &[u8]) -> bool {
        let was_active = self.conn_has_pending_rx(conn_slot);
        let frame = self.rx_frame_truesize as usize;
        let copied = self.pending_fast_rx[conn_slot].append_copy(bytes, SMALL_RX_BYTES, frame);
        if copied && !was_active {
            self.pending_fast_rx_count += 1;
        }
        copied
    }

    #[inline]
    pub(crate) fn push_pending_fast_rx_frame(&mut self, conn_slot: usize, frame: RxFrame) {
        if frame.is_empty() {
            return;
        }
        let was_active = self.conn_has_pending_rx(conn_slot);
        self.pending_fast_rx[conn_slot].push_back(frame);
        if !was_active {
            self.pending_fast_rx_count += 1;
        }
    }

    /// Clear all active RX burst tracking fields and return the previous
    /// `active_rx_burst_len` so the caller can invoke `io.release_rx_burst`.
    #[inline]
    pub(crate) fn take_and_reset_active_rx_burst(&mut self) -> usize {
        for i in 0..self.active_fast_rx_count {
            let conn_slot = self.active_fast_rx[i].conn_slot as usize;
            self.fast_rx_slots[conn_slot].clear();
            self.native_to_core[conn_slot].burst_idx = u8::MAX;
        }
        let n = self.active_rx_burst_len;
        self.active_fast_rx_count = 0;
        self.active_fast_rx_live = 0;
        self.active_rx_burst_len = 0;
        self.burst_replied_mask = 0;
        self.burst_immediate_ack_mask = 0;
        self.in_rx_burst_loop = false;
        n
    }

    #[inline(always)]
    pub(crate) fn bump_egress_epoch(&mut self) {
        self.egress_epoch = self.egress_epoch.wrapping_add(1);
        if self.egress_epoch == 0 {
            self.egress_epoch = 1;
        }
    }

    #[inline(always)]
    pub(crate) fn is_handoff_pending(&self, core_slot: u32) -> bool {
        self.handoff.is_pending(core_slot)
    }

    #[inline]
    fn first_flushable_tx_slot(&self) -> Option<usize> {
        if self.pending_tx_live == 0 { return None; }
        for (word, mut mask) in self.pending_tx_mask.into_iter().enumerate() {
            while mask != 0 {
                let slot = word * 64 + mask.trailing_zeros() as usize;
                if !self.is_handoff_pending(self.pending_tx_meta[slot].core_slot) { return Some(slot); }
                mask &= mask - 1;
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn alloc_free_pending_tx_slot(&self) -> Option<usize> {
        if usize::from(self.pending_tx_live) >= FAST_PATH_PENDING_TX_SLOTS {
            return None;
        }
        if self.pending_tx_mask[0] != u64::MAX {
            return Some((!self.pending_tx_mask[0]).trailing_zeros() as usize);
        }
        if self.pending_tx_mask[1] != u64::MAX {
            return Some(64 + (!self.pending_tx_mask[1]).trailing_zeros() as usize);
        }
        if self.pending_tx_mask[2] != u64::MAX {
            return Some(128 + (!self.pending_tx_mask[2]).trailing_zeros() as usize);
        }
        None
    }

    #[inline(always)]
    pub(crate) fn store_pending_tx_slot(
        &mut self,
        slot_idx: usize,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        max_len: usize,
        now: Instant,
    ) {
        debug_assert!(slot_idx < FAST_PATH_PENDING_TX_SLOTS);
        copy_small_slice(&mut self.pending_tx_bufs[slot_idx], data);
        self.pending_tx_meta[slot_idx] = PendingTxMeta {
            generation: id.generation,
            last_now: now,
            conn_slot: id.slot as u32,
            core_slot,
            len: data.len() as u16,
            max_len: max_len as u16,
            ..self.pending_tx_meta[slot_idx]
        };
        self.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
        self.pending_tx_live += 1;
        self.native_to_core[id.slot].pending_tx_idx = slot_idx as u8;
    }

    #[inline(always)]
    pub(crate) fn append_pending_tx_slot(
        &mut self,
        slot_idx: usize,
        data: &[u8],
        max_len: usize,
        now: Instant,
    ) {
        let pend_len = usize::from(self.pending_tx_meta[slot_idx].len);
        let new_len = pend_len + data.len();
        copy_small_slice(&mut self.pending_tx_bufs[slot_idx][pend_len..new_len], data);
        let pmeta = &mut self.pending_tx_meta[slot_idx];
        pmeta.len = new_len as u16;
        pmeta.max_len = pmeta.max_len.max(max_len as u16);
        pmeta.last_now = pmeta.last_now.max(now);
    }

    #[inline(always)]
    pub(crate) fn try_alloc_and_store_pending_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        max_len: usize,
        now: Instant,
    ) -> Option<usize> {
        let slot_idx = self.alloc_free_pending_tx_slot()?;
        self.store_pending_tx_slot(slot_idx, id, core_slot, data, max_len, now);
        Some(slot_idx)
    }

    #[inline(always)]
    pub(crate) fn pending_tx_slot_for_core(&self, core_slot: u32) -> Option<usize> {
        if self.pending_tx_live == 0 {
            return None;
        }
        if let Some(cmeta) = self.core_to_native.get(core_slot as usize)
            && cmeta.active
        {
            let idx = self.native_to_core[cmeta.conn_slot as usize].pending_tx_idx;
            if idx != u8::MAX {
                return Some(usize::from(idx));
            }
            return None;
        }
        // Defensive fallback if `core_to_native[core_slot].active` was cleared first.
        for (word_idx, &word) in self.pending_tx_mask.iter().enumerate() {
            let mut mask = word;
            while mask != 0 {
                let slot_idx = (word_idx << 6) + mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if self.pending_tx_meta[slot_idx].core_slot == core_slot {
                    return Some(slot_idx);
                }
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn conn_has_pending_tx(&self, core_slot: u32) -> bool {
        self.pending_tx_slot_for_core(core_slot).is_some()
    }

    /// The slot that is held for `core_slot`, and how many octets are in it.
    #[inline]
    fn held_tx_slot(&self, core_slot: u32) -> Option<(usize, usize)> {
        let slot_idx = usize::from(self.core_to_native[core_slot as usize].held_tx_idx?);
        Some((slot_idx, usize::from(self.pending_tx_meta[slot_idx].held_len)))
    }

    /// Whether octets of `core_slot` are in a slot, held or not.
    #[inline]
    pub(crate) fn has_tx_slot(&self, core_slot: u32) -> bool {
        self.held_tx_slot(core_slot).is_some() || self.conn_has_pending_tx(core_slot)
    }

    /// Frees the slot of `core_slot`, held or not. Gives which one it was and how many octets are in it.
    #[inline]
    fn free_tx_slot(&mut self, core_slot: u32) -> Option<(usize, usize)> {
        if let Some(held) = self.held_tx_slot(core_slot) {
            self.core_to_native[core_slot as usize].held_tx_idx = None;
            self.pending_tx_mask[held.0 >> 6] &= !(1u64 << (held.0 & 63));
            return Some(held);
        }
        let slot_idx = self.pending_tx_slot_for_core(core_slot)?;
        let len = usize::from(self.pending_tx_meta[slot_idx].len);
        self.clear_pending_tx_slot(slot_idx);
        Some((slot_idx, len))
    }

    /// Keeps `bytes` in a slot, behind what is held there already, until the hand-over of `core_slot` is
    /// through: neither the stack nor the heap has memory for them. The slot is taken, but has the `len` 0,
    /// so writes and flushes pass it by, and `pending_tx_live` doesn't count it. False if there is no room.
    #[cold]
    #[inline(never)]
    fn hold_tx(&mut self, id: ConnId, core_slot: u32, bytes: &[u8]) -> bool {
        let free = || Some((self.alloc_free_pending_tx_slot()?, 0));
        let Some((slot_idx, held)) = self.held_tx_slot(core_slot).or_else(free) else {
            return false;
        };
        let Some(room) = self.pending_tx_bufs[slot_idx].get_mut(held..held + bytes.len()) else {
            return false;
        };
        room.copy_from_slice(bytes);
        self.core_to_native[core_slot as usize].held_tx_idx = Some(slot_idx as u8);
        self.pending_tx_mask[slot_idx >> 6] |= 1u64 << (slot_idx & 63);
        self.pending_tx_meta[slot_idx] = PendingTxMeta {
            generation: id.generation,
            conn_slot: id.slot as u32,
            core_slot,
            held_len: (held + bytes.len()) as u16,
            ..Default::default()
        };
        self.mark_handoff_pending(core_slot, false, false);
        true
    }

    #[inline]
    pub(crate) fn clear_pending_tx_slot(&mut self, slot_idx: usize) {
        let word = slot_idx >> 6;
        let bit = 1u64 << (slot_idx & 63);
        let was_set = (self.pending_tx_mask[word] & bit) != 0;
        self.pending_tx_mask[word] &= !bit;
        if was_set {
            self.pending_tx_live = self.pending_tx_live.saturating_sub(1);
        }
        let meta = &mut self.pending_tx_meta[slot_idx];
        let conn_slot = meta.conn_slot as usize;
        meta.len = 0;
        if let Some(nmeta) = self.native_to_core.get_mut(conn_slot)
            && nmeta.pending_tx_idx == slot_idx as u8
        {
            nmeta.pending_tx_idx = u8::MAX;
        }
    }

    #[inline(always)]
    pub(crate) fn set_fast_write_waiting(&mut self, core_slot: u32) {
        let idx = core_slot as usize;
        if let Some(f) = self.conn_fast_path_flags.get_mut(idx)
            && (*f & FAST_PATH_CONN_WRITE_WAITING) == 0
        {
            *f |= FAST_PATH_CONN_WRITE_WAITING;
            self.write_waiting_live += 1;
        }
    }

    #[inline(always)]
    pub(crate) fn clear_fast_write_waiting(&mut self, core_slot: u32) {
        let idx = core_slot as usize;
        if let Some(f) = self.conn_fast_path_flags.get_mut(idx)
            && (*f & FAST_PATH_CONN_WRITE_WAITING) != 0
        {
            *f &= !FAST_PATH_CONN_WRITE_WAITING;
            self.write_waiting_live -= 1;
        }
    }

    #[cfg(debug_assertions)]
    pub(crate) fn count_write_grad_tracked(&self) -> u32 {
        self.conn_fast_path_flags
            .iter()
            .filter(|&&f| (f & FAST_PATH_CONN_WRITE_GRAD_TRACKED) != 0)
            .count() as u32
    }

    /// Total buffered fast-TX coalescing + unsent + spill bytes for one connection.
    #[inline]
    pub(crate) fn conn_pending_tx_bytes(
        &self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
    ) -> usize {
        let total = if self.pending_tx_live != 0
            && let Some(nmeta) = self.native_to_core.get(conn_slot)
            && nmeta.pending_tx_idx != u8::MAX
        {
            let pmeta = self.pending_tx_meta[usize::from(nmeta.pending_tx_idx)];
            if pmeta.conn_slot == conn_slot as u32 && pmeta.generation == generation {
                usize::from(pmeta.len)
            } else {
                0
            }
        } else {
            0
        };
        total.saturating_add(self.conn_unsent_tx_len(core_slot))
    }

    #[inline(always)]
    pub(crate) fn conn_has_chunk_retx(&self, core_slot: u32) -> bool {
        self.chunk_retx.live_count() != 0
            && self
                .conn_fast_path_flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & FAST_PATH_CONN_HAS_CHUNK_RETX) != 0)
    }

    #[inline(always)]
    pub(crate) fn set_conn_has_chunk_retx(&mut self, core_slot: u32) {
        if let Some(f) = self.conn_fast_path_flags.get_mut(core_slot as usize) {
            *f |= FAST_PATH_CONN_HAS_CHUNK_RETX;
        }
    }

    #[inline(always)]
    pub(crate) fn clear_conn_has_chunk_retx(&mut self, core_slot: u32) {
        if let Some(f) = self.conn_fast_path_flags.get_mut(core_slot as usize) {
            *f &= !FAST_PATH_CONN_HAS_CHUNK_RETX;
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn retire_conn_chunk_acked(
        &mut self,
        core_slot: u32,
        acked_to: u32,
        in_flight_segs: u16,
        endpoint: &mut ntcp::Endpoint,
    ) {
        let idx = core_slot as usize;
        if self
            .conn_fast_path_flags
            .get(idx)
            .is_none_or(|&f| (f & FAST_PATH_CONN_HAS_CHUNK_RETX) == 0)
        {
            return;
        }
        let still_has = self.chunk_retx.retire_conn_acked(
            core_slot,
            acked_to,
            in_flight_segs,
            endpoint.tx_store_mut(),
        );
        if !still_has {
            self.conn_fast_path_flags[idx] &= !FAST_PATH_CONN_HAS_CHUNK_RETX;
            self.release_unneeded_tail(endpoint);
        }
        endpoint.fast_path_tx_released();
    }

    /// What a connection had in chunks is sent or acknowledged, and it may have been the last in the open one.
    /// That stays open for the next writer, but not if nobody has anything in chunks, or if a hand-over was
    /// refused: an idle chunk counts as in use, so nothing would tell `Network::handoff_retry_ready` of its room.
    #[inline]
    fn release_unneeded_tail(&self, endpoint: &mut ntcp::Endpoint) -> bool {
        (!self.handoff.is_empty()
            || self.chunk_retx.live_count() == 0 && self.unsent_tx_total_bytes == 0)
            && endpoint.tx_store_mut().release_idle_tail()
    }

    #[inline]
    pub(crate) fn discard_chunk_retx_for_core(&mut self, core_slot: u32, endpoint: &mut ntcp::Endpoint) {
        if !self.conn_has_chunk_retx(core_slot) {
            return;
        }
        self.chunk_retx.commit_detach_conn_fifo(core_slot, endpoint.tx_store_mut());
        self.clear_conn_has_chunk_retx(core_slot);
        self.release_unneeded_tail(endpoint);
        endpoint.fast_path_tx_released();
    }

    /// Release every `ChunkRef` in `conn_unsent_tx` and `chunk_retx`.
    pub(crate) fn release_all_chunks(&mut self, mut store: TxStoreMut<'_>) {
        for q in &mut self.conn_unsent_tx {
            q.clear(store.reborrow());
        }
        self.conn_unsent_tx.clear();
        while let Some(core_slot) = self.unsent_tx_conns.first() {
            self.unsent_tx_conns.remove(core_slot);
        }
        self.unsent_tx_waiting = 0;
        self.unsent_tx_total_bytes = 0;
        self.chunk_retx.clear_all(store.reborrow());
        for f in &mut self.conn_fast_path_flags {
            *f &= !(FAST_PATH_CONN_HAS_UNSENT | FAST_PATH_CONN_HAS_CHUNK_RETX);
        }
        store.release_idle_tail();
    }

    #[inline(always)]
    pub(crate) fn conn_has_unsent_tx(&self, core_slot: u32) -> bool {
        self.unsent_tx_total_bytes != 0
            && self
                .conn_fast_path_flags
                .get(core_slot as usize)
                .is_some_and(|&f| (f & FAST_PATH_CONN_HAS_UNSENT) != 0)
    }

    #[inline(always)]
    pub(crate) fn conn_unsent_tx_len(&self, core_slot: u32) -> usize {
        if !self.conn_has_unsent_tx(core_slot) {
            return 0;
        }
        self.conn_unsent_tx
            .get(core_slot as usize)
            .map_or(0, |q| q.len())
    }

    #[inline]
    pub(crate) fn push_unsent_tx<P: PacketIo>(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
        endpoint: &mut ntcp::Endpoint,
        io: &mut P,
    ) -> core::result::Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        debug_assert!(!self.is_handoff_pending(core_slot));
        let idx = core_slot as usize;
        self.ensure_unsent_slot(id, core_slot, now);
        let q = &mut self.conn_unsent_tx[idx];
        let mut reclaim = || io.reclaim_transmit(usize::MAX);
        q.push_bytes(endpoint, data, now, &mut reclaim)?;
        self.finish_unsent_push(idx, id, core_slot, data.len());
        Ok(())
    }

    /// Copies the next of `bufs` behind what [`Self::push_unsent_tx`] just queued, as long as they fit
    /// whole into the same chunk and up to `max` bytes, and counts them once. Returns how many bytes.
    #[inline]
    fn extend_unsent_tx(
        &mut self,
        core_slot: u32,
        bufs: &mut core::slice::Iter<'_, io::IoSlice<'_>>,
        max: usize,
        mut store: TxStoreMut<'_>,
    ) -> usize {
        let q = &mut self.conn_unsent_tx[core_slot as usize];
        let Some(back) = q.spans.back_mut().filter(|b| store.tail_continues(&b.chunk, b.offset + b.len)) else {
            return 0;
        };
        let (room, mut len) = (store.tail_remaining(), 0);
        store.append_to_tail_no_dup(core::iter::from_fn(|| {
            let buf = bufs.as_slice().first()?;
            let take = buf.len().min(max - len);
            if len == max || take > room - len {
                return None;
            }
            bufs.next();
            len += take;
            Some(&buf[..take])
        }));
        back.len += len as u32;
        q.total_bytes += len;
        self.unsent_tx_total_bytes += len;
        len
    }

    #[inline]
    fn ensure_unsent_slot(&mut self, id: ConnId, core_slot: u32, now: Instant) {
        let q = &mut self.conn_unsent_tx[core_slot as usize];
        if q.is_empty() {
            q.conn_slot = id.slot as u32;
            q.generation = id.generation;
            q.last_now = now;
        }
    }

    #[inline]
    fn finish_unsent_push(&mut self, idx: usize, id: ConnId, core_slot: u32, len: usize) {
        let q = &mut self.conn_unsent_tx[idx];
        q.conn_slot = id.slot as u32;
        q.generation = id.generation;
        self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_add(len);
        if (self.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_UNSENT) == 0 {
            self.conn_fast_path_flags[idx] |= FAST_PATH_CONN_HAS_UNSENT;
            self.unsent_tx_conns.push(core_slot);
        } else {
            // With more of it, Nagle may have a full segment.
            self.wake_unsent(core_slot);
        }
    }

    /// Something changed that may let `core_slot` send, so it takes turns again if it waited. To be
    /// called wherever anything changes that `Network::fast_path_unsent_conn_status` reads, unless
    /// nothing can be unsent there.
    #[inline(always)]
    pub(crate) fn wake_unsent(&mut self, core_slot: u32) {
        if self.unsent_tx_waiting != 0 && self.conn_has_unsent_tx(core_slot) {
            core::hint::cold_path();
            self.wake_unsent_slow(core_slot);
        }
    }

    #[cold]
    #[inline(never)]
    fn wake_unsent_slow(&mut self, core_slot: u32) {
        if !self.unsent_tx_conns.contains(core_slot) {
            self.unsent_tx_conns.push(core_slot);
            self.unsent_tx_waiting -= 1;
        }
    }

    /// `core_slot` has nothing unsent any more.
    #[inline]
    fn clear_unsent(&mut self, core_slot: u32, endpoint: &mut ntcp::Endpoint) {
        self.conn_fast_path_flags[core_slot as usize] &= !FAST_PATH_CONN_HAS_UNSENT;
        if !self.unsent_tx_conns.remove(core_slot) {
            self.unsent_tx_waiting -= 1;
        }
        self.release_unneeded_tail(endpoint);
        // One that was kept for the sake of these octets has no other reason to stay.
        self.handoff.note_news(core_slot);
        endpoint.fast_path_tx_released();
    }

    /// Cold-handoff spill append into `conn_unsent_tx` using heap-backed chunks, which
    /// drain in FIFO order after the flights, or leave from here if the stack has no room
    /// (`stay_with_unsent`). Backends copy what is in none of their own chunks.
    #[cold]
    #[inline(never)]
    pub(crate) fn push_unsent_tx_cold_spill(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        store: &mut ntcp::Endpoint,
    ) -> core::result::Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        self.ensure_unsent_slot(id, core_slot, 0);
        let idx = core_slot as usize;
        self.conn_unsent_tx[idx].push_cold_spill_bytes(store, data)?;
        self.finish_unsent_push(idx, id, core_slot, data.len());
        self.mark_handoff_pending(core_slot, false, false);
        Ok(())
    }

    #[inline]
    pub(crate) fn mark_unsent_empty_if_needed(&mut self, core_slot: u32, endpoint: &mut ntcp::Endpoint) {
        let idx = core_slot as usize;
        let is_empty = self
            .conn_unsent_tx
            .get(idx)
            .is_none_or(|q| q.is_empty());
        if is_empty && (self.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_UNSENT) != 0 {
            self.clear_unsent(core_slot, endpoint);
        }
    }

    #[inline]
    pub(crate) fn discard_unsent_tx_for_core(&mut self, core_slot: u32, endpoint: &mut ntcp::Endpoint) {
        if !self.conn_has_unsent_tx(core_slot) {
            return;
        }
        if let Some(q) = self.conn_unsent_tx.get_mut(core_slot as usize) {
            self.unsent_tx_total_bytes = self.unsent_tx_total_bytes.saturating_sub(q.len());
            q.clear(endpoint.tx_store_mut());
        }
        self.clear_unsent(core_slot, endpoint);
    }

    #[inline]
    pub(crate) fn discard_pending_tx_for_core(&mut self, core_slot: u32, endpoint: &mut ntcp::Endpoint) {
        let _ = self.free_tx_slot(core_slot);
        self.discard_unsent_tx_for_core(core_slot, endpoint);
    }

    #[inline]
    pub(crate) fn clear_all_pending_tx(&mut self) {
        for slot_idx in 0..FAST_PATH_PENDING_TX_SLOTS {
            if self.pending_tx_meta[slot_idx].len != 0 { self.clear_pending_tx_slot(slot_idx); }
        }
        self.pending_tx_mask = [0u64; FAST_PATH_PENDING_TX_WORDS];
        self.pending_tx_live = 0;
    }

    #[inline(always)]
    pub(crate) fn mark_handoff_pending(
        &mut self,
        core_slot: u32,
        promote_timeout: bool,
        is_delack: bool,
    ) {
        self.handoff
            .mark_pending(core_slot, promote_timeout, is_delack);
    }

    #[inline(always)]
    pub(crate) fn clear_handoff_pending(&mut self, core_slot: u32) -> (bool, bool) {
        debug_assert!(!self.conn_has_unsent_tx(core_slot), "handed over or discarded before");
        self.handoff.clear(core_slot)
    }

    #[cold]
    #[inline(never)]
    fn clear_delack_slot_nonzero(&mut self, core_slot: u32) {
        if let Some(entry) = self.conn_delack_slot.get_mut(core_slot as usize) {
            let dslot = *entry;
            if dslot != FAST_PATH_NONE_U16 {
                *entry = FAST_PATH_NONE_U16;
                if let Some(ring) = self.delack_ring.as_mut() {
                    ring.retire(dslot);
                }
            }
        }
    }

    #[inline(always)]
    pub(crate) fn clear_delack_slot(&mut self, core_slot: u32) {
        if self.delack_ring.live_count() != 0 {
            core::hint::cold_path();
            self.clear_delack_slot_nonzero(core_slot);
        }
    }

    /// Sends a connection's ACK at `due_at` unless a reply takes it along. Without a ring, or for
    /// the oldest entry of a full one, that is now.
    #[cold]
    #[inline(never)]
    fn arm_delack(&mut self, core_slot: u32, due_at: Instant) {
        self.clear_delack_slot(core_slot);
        let Self { delack_ring, conn_delack_slot, pending_imm_acks, .. } = self;
        let Ok(ring) = delack_ring.get_or_init() else {
            queue_fast_ack(pending_imm_acks, core_slot);
            return;
        };
        let dslot = ring.arm(core_slot, due_at, |evicted| {
            conn_delack_slot[evicted as usize] = FAST_PATH_NONE_U16;
            queue_fast_ack(pending_imm_acks, evicted);
        });
        conn_delack_slot[core_slot as usize] = dslot;
    }

    #[inline(always)]
    pub(crate) fn mark_burst_conn_done(&mut self, conn_slot: usize) {
        if let Some(meta) = self.native_to_core.get_mut(conn_slot) {
            let bidx = meta.burst_idx;
            if bidx != u8::MAX {
                let bit = 1u64 << bidx;
                self.burst_replied_mask |= bit;
                self.burst_immediate_ack_mask &= !bit;
                meta.burst_idx = u8::MAX;
            }
        }
    }

    #[inline(always)]
    pub(crate) fn conn_has_pending_rx(&self, conn_slot: usize) -> bool {
        self.small_rx[conn_slot].is_active() || !self.pending_fast_rx[conn_slot].is_empty()
    }

    #[inline(always)]
    pub(crate) fn conn_pending_rx_bytes(&self, conn_slot: usize) -> usize {
        self.small_rx[conn_slot].len() + self.pending_fast_rx[conn_slot].bytes
    }

    #[inline(always)]
    pub(crate) fn conn_pending_rx_segs(&self, conn_slot: usize) -> usize {
        usize::from(self.small_rx[conn_slot].segs) + self.pending_fast_rx[conn_slot].frames.len()
    }

    #[inline(always)]
    pub(crate) fn conn_pending_rx_truesize(&self, conn_slot: usize) -> u32 {
        self.small_rx[conn_slot]
            .truesize
            .saturating_add(self.pending_fast_rx[conn_slot].truesize)
    }

    /// Octets held here for `conn_slot`, of `generation`, that its application has not read.
    pub(crate) fn unread_rx_bytes(&self, conn_slot: usize, generation: u64) -> usize {
        let mut total = if self.pending_fast_rx_count != 0 {
            self.conn_pending_rx_bytes(conn_slot)
        } else {
            0
        };
        if self.active_fast_rx_live != 0 {
            let slot = self.fast_rx_slots[conn_slot];
            if slot.is_active() && slot.generation == generation {
                total += usize::from(slot.payload_len);
            }
        }
        total
    }

    /// Sends the next read of `conn_slot` the long way: its window was offered with data unread, so
    /// reading may call for an update, or the stack holds unread data, which comes first. The
    /// connection counts in `pending_fast_rx_count`, whose test the ordinary read does anyway.
    fn mark_long_read(&mut self, conn_slot: usize) {
        let queue = &mut self.pending_fast_rx[conn_slot];
        if !queue.long_read {
            queue.long_read = true;
            self.pending_fast_rx_count += 1;
        }
    }

    fn clear_long_read(&mut self, conn_slot: usize) {
        let queue = &mut self.pending_fast_rx[conn_slot];
        if queue.long_read {
            queue.long_read = false;
            self.pending_fast_rx_count -= 1;
        }
    }

    /// Leaves the end of a measurement for the receive buffer to the next read of `conn_slot`, if the
    /// connection of `generation` is still there.
    fn defer_measurement(&mut self, conn_slot: usize, generation: u64) {
        let meta = &mut self.native_to_core[conn_slot];
        if meta.state == FastNativeState::Active && meta.generation == generation {
            meta.state = FastNativeState::MeasureRead;
        }
    }

    /// What `conn_slot` holds unread, here and in the stack, for the window of the segment about to
    /// leave.
    #[cold]
    #[inline(never)]
    pub(crate) fn unread_rx_accounting_slow(
        &mut self,
        endpoint: &ntcp::Endpoint,
        conn_slot: usize,
        generation: u64,
    ) -> (u32, u16) {
        let mut truesize = 0u32;
        let mut segs = 0u16;
        if self.pending_fast_rx_count != 0 {
            if self.pending_fast_rx[conn_slot].long_read {
                (truesize, segs) = endpoint.fast_path_unread_frames(self.native_to_core[conn_slot].core_slot);
            }
            if self.conn_has_pending_rx(conn_slot) {
                truesize = truesize.saturating_add(self.conn_pending_rx_truesize(conn_slot));
                segs = segs.saturating_add(self.conn_pending_rx_segs(conn_slot).min(usize::from(u16::MAX)) as u16);
            }
        }
        if self.active_fast_rx_live != 0 {
            let slot = self.fast_rx_slots[conn_slot];
            if slot.is_active() && slot.generation == generation {
                let slot_truesize = if self.rx_frame_truesize != 0 {
                    self.rx_frame_truesize
                } else {
                    u32::from(slot.payload_len)
                };
                truesize = truesize.saturating_add(slot_truesize);
                segs = segs.saturating_add(1);
            }
        }
        if segs != 0 {
            self.mark_long_read(conn_slot);
        }
        (truesize, segs)
    }

    /// Clear both copybreak `small_rx[conn_slot]` and `pending_fast_rx[conn_slot]`,
    /// releasing any pool slot back to `small_rx_pool` and maintaining
    /// `pending_fast_rx_count`.
    #[inline]
    pub(crate) fn clear_conn_pending_rx(&mut self, conn_slot: usize) -> bool {
        let was_active = self.conn_has_pending_rx(conn_slot);
        let entry = &mut self.small_rx[conn_slot];
        if entry.is_active() {
            let pslot = entry.pool_slot;
            *entry = SmallRxEntry::default();
            self.small_rx_pool.push(pslot);
        }
        let _ = self.pending_fast_rx[conn_slot].clear();
        self.pending_fast_rx[conn_slot].ack_waits = false;
        self.unread_returned += core::mem::take(&mut self.pending_fast_rx[conn_slot].charged);
        self.clear_long_read(conn_slot);
        if was_active {
            self.pending_fast_rx_count -= 1;
        }
        was_active
    }

    /// Materialize `small_rx[conn_slot]` into a heap `RxFrame` at the FRONT of
    /// `pending_fast_rx[conn_slot]` (preserving strict FIFO order and leaving
    /// `pending_fast_rx_count` invariant). Returns `false` only on system OOM.
    #[cold]
    #[inline(never)]
    pub(crate) fn materialize_small_rx_front(&mut self, conn_slot: usize) -> bool {
        let entry = self.small_rx[conn_slot];
        if !entry.is_active() {
            return true;
        }
        let len = entry.len();
        if len == 0 {
            self.small_rx[conn_slot] = SmallRxEntry::default();
            self.small_rx_pool.push(entry.pool_slot);
            if self.pending_fast_rx[conn_slot].is_empty() {
                self.pending_fast_rx_count -= 1;
            }
            return true;
        }
        if self.pending_fast_rx[conn_slot].frames.try_reserve(1).is_err() {
            return false;
        }
        let mut vec = Vec::new();
        if vec.try_reserve_exact(len).is_err() {
            return false;
        }
        vec.extend_from_slice(self.small_rx_pool.slice(entry.pool_slot, entry.off, entry.end));
        let frame = RxFrame::from_vec(vec);
        let q = &mut self.pending_fast_rx[conn_slot];
        q.bytes += frame.len();
        q.truesize = q
            .truesize
            .saturating_add(frame.truesize().min(u32::MAX as usize) as u32);
        q.frames.push_front(frame);
        self.small_rx[conn_slot] = SmallRxEntry::default();
        self.small_rx_pool.push(entry.pool_slot);
        true
    }

    /// Expand `retx_ring` up to `FAST_PATH_RETX_SLOTS` until at least `needed`
    /// contiguous free tail slots exist. Returns the available free tail run.
    #[inline]
    pub(crate) fn expand_retx_ring_for(&mut self, needed: usize) -> core::result::Result<usize, Error> {
        let ring = self.retx_ring.get_or_init().map_err(|_| Error::Capacity)?;
        let mut free = ring.free_tail_run();
        while free < needed && ring.active_cap() < FAST_PATH_RETX_SLOTS {
            if !ring.expand_active_window() {
                break;
            }
            self.retx_ring_peak_slots = self.retx_ring_peak_slots.max(ring.active_cap() as u32);
            free = ring.free_tail_run();
        }
        self.retx_ring_peak_slots = self.retx_ring_peak_slots.max(ring.active_cap() as u32);
        Ok(free)
    }

    #[inline(always)]
    pub(crate) fn cached_now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        self.clock_cache.now_us(now, timebase)
    }

    #[inline(always)]
    pub(crate) fn cached_ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: ntcp::TimestampGranularity,
    ) -> u32 {
        self.clock_cache.ts_tick(now, timebase, granularity)
    }
}

impl Drop for FastPathState {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            debug_assert!(
                self.unsent_tx_total_bytes == 0 && self.chunk_retx.live_count() == 0,
                "FastPathState dropped with ChunkRefs, see Network::drop_fast_path"
            );
        }
    }
}

/// Bit flags in `FastPathState::conn_fast_path_flags`.
const FAST_PATH_CONN_HAS_UNSENT: u16 = 1 << 0;
const FAST_PATH_CONN_FLOW_MARK_TRIED: u16 = 1 << 1;
const FAST_PATH_CONN_NODELAY: u16 = 1 << 2;
const FAST_PATH_CONN_NODELAY_PUSH: u16 = 1 << 3;
const FAST_PATH_CONN_WRITE_WAITING: u16 = 1 << 4;
/// Connection is currently counted in `Network::fast_path_write_grad_candidates`.
const FAST_PATH_CONN_WRITE_GRAD_TRACKED: u16 = 1 << 6;
/// Already ran `fast_path_diagnose_graduate_reject` during the current cold episode
/// so streaming cold writes don't repeat `.text.unlikely` rejection diagnostics.
const FAST_PATH_CONN_REJECT_LOGGED: u16 = 1 << 7;
/// Connection holds >= 1 live flight in `FastPathState::chunk_retx` (strictly
/// newer than any `conn_tx_fifo` ring flights). Gated behind `chunk_retx.live_count() != 0`
/// so small-RPC workloads incur zero extra loads.
const FAST_PATH_CONN_HAS_CHUNK_RETX: u16 = 1 << 8;

/// Clear A1 side tables, fast-RX slots, pending queues, TX FIFO bits, and A6
/// hardware flow mark when a released connection is reclaimed (`driver.rs`).
#[inline]
pub(crate) fn clear_fast_path_reclaimed_slot<P: PacketIo>(
    fast_path: &mut Option<Box<FastPathState>>,
    write_grad_candidates: &mut u32,
    endpoint: &mut ntcp::Endpoint,
    io: &mut P,
    conn_slot: usize,
    core: ntcp::ConnectionId,
) {
    let Some(fast_path) = fast_path.as_deref_mut() else {
        return;
    };
    let core_slot = core.index() as u32;
    let cidx = core_slot as usize;
    fast_path.mark_burst_conn_done(conn_slot);
    if fast_path.fast_rx_slots[conn_slot].is_active() {
        fast_path.fast_rx_slots[conn_slot].clear();
        fast_path.active_fast_rx_live -= 1;
        if !fast_path.in_rx_burst_loop && fast_path.active_fast_rx_live == 0 && fast_path.active_rx_burst_len != 0 {
            let burst_len = fast_path.active_rx_burst_len;
            fast_path.active_rx_burst_len = 0;
            io.release_rx_burst(burst_len);
        }
    }
    let _ = fast_path.clear_conn_pending_rx(conn_slot);
    fast_path.clear_delack_slot(core_slot);
    fast_path.discard_pending_tx_for_core(core_slot, endpoint);
    fast_path.discard_chunk_retx_for_core(core_slot, endpoint);
    if let Some(fifo) = fast_path.conn_tx_fifo.get_mut(cidx)
        && !fifo.is_empty()
        && let Some(ring) = fast_path.retx_ring.as_mut()
    {
        ring.commit_detach_conn_fifo(fifo);
    }
    let generation = fast_path.native_to_core[conn_slot].generation;
    fast_path.native_to_core[conn_slot].state = FastNativeState::Inactive;
    let cmeta = &mut fast_path.core_to_native[cidx];
    if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
        cmeta.active = false;
    }
    if let Some(entry) = fast_path.conn_egress_epoch.get_mut(cidx) {
        *entry = 0;
    }
    let _ = fast_path.clear_handoff_pending(core_slot);
    fast_path.clear_fast_write_waiting(core_slot);
    if let Some(entry) = fast_path.conn_fast_path_flags.get_mut(cidx) {
        if (*entry & FAST_PATH_CONN_WRITE_GRAD_TRACKED) != 0 {
            *write_grad_candidates -= 1;
        }
        *entry = 0;
    }
    if fast_path.flow_marks_live != 0
        && let Some(entry) = fast_path.conn_flow_mark.get_mut(cidx)
    {
        let handle = std::mem::take(entry);
        if handle != 0 {
            fast_path.flow_marks_live -= 1;
            io.remove_fast_path_flow_mark(handle);
        }
    }
}

/// Split-borrow read-only fast-path send-writability override for
/// `Connection::has_event` (`Event::Writable` / `check_ready`) so callers only
/// touch fast-path state when `c.write_waiting.is_some()`.
#[cold]
#[inline(never)]
pub(crate) fn fast_path_writable_override_parts(
    fast_path: &FastPathState,
    endpoint: &ntcp::Endpoint,
    slot: usize,
    generation: u64,
    core: ntcp::ConnectionId,
) -> Option<bool> {
    let core_slot = core.index() as u32;
    // Writes are refused until the handoff is through, and the cold stream does not know the
    // bytes it still has to take over. The stack parks a connection before there is a handoff.
    if fast_path.is_handoff_pending(core_slot) || endpoint.fast_path_slot_sync_pending(core_slot) {
        return Some(false);
    }
    let hot = endpoint.fast_path_slot_hot(core_slot)?;
    if !hot.fast_ok() {
        return None;
    }
    let space = fast_path.conn_send_cap[core_slot as usize] as usize;
    let usage = (hot.flight_bytes() as usize)
        .saturating_add(fast_path.conn_pending_tx_bytes(slot, generation, core_slot));
    Some(if usage == 0 {
        space != 0
    } else {
        usage < space && space - usage >= usage / 2
    })
}

impl<P: PacketIo> Network<P> {
    /// Whether the fast path is supported on this network (backed by a
    /// burst-capable IPv4 Ethernet backend without RX timestamping).
    #[inline(always)]
    pub fn fast_path_supported(&self) -> bool {
        self.fast_path.is_some()
    }

    /// Whether the fast path is actively engaged on this network.
    #[inline(always)]
    pub fn fast_path_active(&self) -> bool {
        self.fast_path_active_flag
    }

    /// Current live count of connections armed on `FAST_PATH_OK`.
    #[inline(always)]
    pub fn fast_path_active_flows(&self) -> usize {
        self.endpoint.fast_path_active_count()
    }

    /// Cumulative cold-path eviction, promotion, flow-mark, ring-capacity,
    /// exit, graduation-rejection, and coalescing counters for the fast path.
    #[inline]
    pub fn fast_path_stats(&self) -> FastPathStats {
        let mut stats = self.fast_path.as_ref().map_or_else(FastPathStats::default, |fp| {
            let mut s = fp.stats;
            let active_cap = fp.retx_ring.as_ref().map_or(0, |r| r.active_cap() as u32);
            s.retx_ring_slots = active_cap;
            s.retx_ring_peak_slots = fp.retx_ring_peak_slots.max(active_cap);
            s.retx_ring_live = u32::from(fp.retx_ring.live_count());
            s.chunk_retx_live = fp.chunk_retx.live_count().min(u32::MAX as usize) as u32;
            s
        });
        stats.active_flows = self.endpoint.fast_path_active_count().min(u32::MAX as usize) as u32;
        stats.sync_pending_flows = self
            .endpoint
            .fast_path_sync_pending_count()
            .min(u32::MAX as usize) as u32;
        stats.graduations = self.endpoint.fast_path_graduations();
        stats.exits = self.endpoint.fast_path_exits();
        stats.graduate_rejects = self.endpoint.fast_path_graduate_rejects();
        stats
    }

    /// Export per-connection fast-path diagnostic state for one open connection.
    pub fn connection_fast_path_state(&self, id: ConnId) -> Result<FastPathConnState> {
        if id.instance != self.instance {
            return Err(Error::InvalidHandle);
        }
        let Some(entry) = self.connections.get(id.slot) else {
            return Err(Error::InvalidHandle);
        };
        if entry.generation != id.generation {
            return Err(Error::InvalidHandle);
        }
        let Some(c) = entry.value.as_ref().filter(|c| !c.released) else {
            return Err(Error::InvalidHandle);
        };
        let core_slot = c.core.index() as u32;
        let core_state = self
            .endpoint
            .fast_path_conn_state(c.core)
            .unwrap_or_default();
        let (handoff_pending, pending_tx_bytes, pending_rx_bytes) =
            if let Some(fp) = self.fast_path.as_ref() {
                (
                    fp.is_handoff_pending(core_slot),
                    self.fast_path_pending_tx_bytes(id, core_slot),
                    self.fast_path_unread_rx_bytes(id.slot),
                )
            } else {
                (false, 0, 0)
            };
        Ok(FastPathConnState {
            conn_id: Some(id),
            local: Some(c.local),
            peer: Some(c.peer),
            fast_ok: core_state.fast_ok,
            sync_pending: core_state.sync_pending,
            handoff_pending,
            has_flight: core_state.has_flight,
            pipe_mode: core_state.pipe_mode,
            egress_armed: core_state.egress_armed,
            in_flight_segs: core_state.in_flight_segs,
            flight_bytes: core_state.flight_bytes,
            pending_tx_bytes,
            pending_rx_bytes,
            graduations: core_state.graduations,
            exits: core_state.exits,
            graduate_rejects: core_state.graduate_rejects,
            last_exit_reason: core_state.last_exit_reason,
            last_graduate_reject: core_state.last_graduate_reject,
        })
    }

    #[inline(always)]
    pub(crate) fn set_fast_path_active(&mut self, active: bool) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.burst_active = active;
        }
        self.fast_path_active_flag = active;
        if active {
            self.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
        }
    }

    /// Set the staged TX reply count that triggers an automatic flush
    /// (`1..=64`, default [`FAST_PATH_TX_AUTO_FLUSH_THRESHOLD`]).
    pub fn set_fast_path_tx_flush_threshold(&mut self, threshold: usize) {
        if let Some(fast_path) = &mut self.fast_path {
            fast_path.tx_flush_threshold = threshold.clamp(1, RX_BURST_MAX);
        }
    }

    /// Internal: whether `Network::build` should allocate `FastPathState`.
    pub(crate) fn should_enable_fast_path(config: &crate::NetworkConfig, io: &P) -> bool {
        io.fast_path_burst_supported()
            && config.rx_timestamp_ranges == 0
            && config.local_address.is_ipv4()
            && matches!(config.link, Link::Ethernet { .. })
            && io.layer() == PacketLayer::Ethernet
    }

    /// Internal: whether burst fast mode has been entered on this network.
    #[inline(always)]
    pub(crate) fn fast_path_burst_active(&self) -> bool {
        self.fast_path_active_flag
    }

    /// Internal: whether any connection slot has active or promoted fast-RX bytes.
    #[inline(always)]
    pub(crate) fn has_any_fast_path_rx(&self) -> bool {
        self.fast_path_active_flag
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| r.active_fast_rx_live != 0 || r.pending_fast_rx_count != 0)
    }

    /// Internal: whether native `conn_slot` currently has unread fast-RX bytes.
    #[inline]
    pub(crate) fn has_fast_path_rx_slot(&self, conn_slot: usize) -> bool {
        self.fast_path_active_flag && self.has_pending_fast_rx_slot(conn_slot)
    }

    /// Internal: whether standard `Network::drive` should dispatch RX bursts
    /// through the unified fast-RX + SW-GRO loop (live `FAST_PATH_OK` flows or
    /// pending OOM-blocked `sync_pending` handoffs).
    #[inline(always)]
    pub(crate) fn has_active_fast_path_flows(&self) -> bool {
        self.fast_path_active_flag
            && (self.endpoint.fast_path_active_count() != 0
                || self.endpoint.fast_path_sync_pending_count() != 0)
    }

    /// Internal: whether `write_turn` / `push` need fast-path dispatch or cold-to-fast
    /// write-graduation hooks.
    #[inline(always)]
    pub(crate) fn has_fast_path_write_work(&self) -> bool {
        self.fast_path.is_some()
            && (self.has_fast_path_drive_work() || self.fast_path_write_grad_candidates != 0)
    }

    /// Internal: whether `drive()` currently has active fast-path work or any
    /// live/sync-pending fast-path flows (including after autonomous
    /// `Endpoint::fast_path_try_arm_slot_if_armed` re-arming while quiesced).
    /// When `FAST_PATH_DRIVE_INACTIVE`, returns `false` in one byte test without
    /// touching `Endpoint`.
    #[inline(always)]
    pub(crate) fn has_fast_path_drive_work(&self) -> bool {
        self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_INACTIVE
            && (self.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE
                || self.endpoint.fast_path_active_count() != 0
                || self.endpoint.fast_path_sync_pending_count() != 0)
    }

    /// Cold quiesce check run at the end of `drive_fast_enabled` when zero fast
    /// flows remain active: transitions `self.fast_path_drive_mode` to
    /// `FAST_PATH_DRIVE_QUIESCED` (or `INACTIVE`) once all residual fast-path
    /// queues/rings/handoffs have drained so subsequent cold `drive()` calls
    /// execute `drive_ethernet_ordinary` (zero AVX-512 / fast-RX).
    #[cold]
    #[inline(never)]
    pub(crate) fn maybe_quiesce_fast_path_drive(&mut self) {
        if self.endpoint.fast_path_active_count() != 0
            || self.endpoint.fast_path_sync_pending_count() != 0
        {
            return;
        }
        let residual = self.fast_path.as_deref().is_some_and(|fp| {
            fp.active_rx_burst_len != 0
                || fp.active_fast_rx_count != 0
                || fp.active_fast_rx_live != 0
                || fp.pending_fast_rx_count != 0
                || (fp.burst_immediate_ack_mask & !fp.burst_replied_mask) != 0
                || fp.pending_tx_live != 0
                || fp.tx_staged_since_flush != 0
                || fp.tx_packet_staged != 0
                || fp.retx_ring.live_count() != 0
                || fp.chunk_retx.live_count() != 0
                || fp.delack_ring.live_count() != 0
                || fp.unsent_tx_total_bytes != 0
                || !fp.pending_imm_acks.is_empty()
                || !fp.handoff.is_empty()
        });
        if !residual {
            if let Some(fp) = self.fast_path.as_deref_mut() {
                fp.egress_valid = false;
            }
            self.fast_path_drive_mode = if self.fast_path_active_flag {
                crate::FAST_PATH_DRIVE_QUIESCED
            } else {
                crate::FAST_PATH_DRIVE_INACTIVE
            };
        }
    }

    #[inline]
    pub(crate) fn clear_conn_reject_logged(&mut self, core_slot: usize) {
        if let Some(fp) = self.fast_path.as_deref_mut()
            && let Some(flags) = fp.conn_fast_path_flags.get_mut(core_slot)
        {
            *flags &= !FAST_PATH_CONN_REJECT_LOGGED;
        }
    }

    #[inline]
    pub(crate) fn set_conn_write_grad_candidate(&mut self, core_slot: usize, eligible: bool) {
        let Some(fp) = self.fast_path.as_deref_mut() else {
            return;
        };
        if let Some(flags) = fp.conn_fast_path_flags.get_mut(core_slot) {
            let was = (*flags & FAST_PATH_CONN_WRITE_GRAD_TRACKED) != 0;
            if eligible && !was {
                *flags |= FAST_PATH_CONN_WRITE_GRAD_TRACKED;
                self.fast_path_write_grad_candidates += 1;
            } else if !eligible && was {
                *flags &= !FAST_PATH_CONN_WRITE_GRAD_TRACKED;
                self.fast_path_write_grad_candidates -= 1;
            }
        }
    }

    /// Internal: release the backend's active RX burst mbufs immediately once
    /// the last borrowed `FastRxSlot` is consumed, promoted, or closed, while
    /// keeping `active_fast_rx[..count]` / `burst_replied_mask` alive for
    /// piggybacked reply ACK tracking until burst finish.
    #[inline(always)]
    pub(crate) fn maybe_release_empty_fast_path_rx_burst(&mut self) {
        let release_len = match self.fast_path.as_deref_mut() {
            Some(fast_path)
                if !fast_path.in_rx_burst_loop
                    && fast_path.active_fast_rx_live == 0
                    && fast_path.active_rx_burst_len != 0 =>
            {
                let n = fast_path.active_rx_burst_len;
                fast_path.active_rx_burst_len = 0;
                n
            }
            _ => 0,
        };
        if release_len != 0 {
            self.io.release_rx_burst(release_len);
        }
    }

    /// Internal: whether native `conn_slot` has unread fast-RX bytes whose
    /// `Event::Readable` contract must be tracked by `self.ready` (`check_ready`).
    #[inline]
    pub(crate) fn has_pending_fast_rx_slot(&self, conn_slot: usize) -> bool {
        let Some(r) = self.fast_path.as_ref() else {
            return false;
        };
        if r.pending_fast_rx_count != 0
            && (r.conn_has_pending_rx(conn_slot) || self.stack_unread(conn_slot) != 0)
        {
            return true;
        }
        r.active_fast_rx_live != 0
            && r.fast_rx_slots[conn_slot].is_active()
            && r.fast_rx_slots[conn_slot].generation == self.connections[conn_slot].generation
    }

    /// Octets the stack holds unread of `conn_slot` while it is on the fast path or parked.
    #[inline]
    fn stack_unread(&self, conn_slot: usize) -> usize {
        let fast_path = self.fast_path.as_ref().unwrap();
        if !fast_path.pending_fast_rx[conn_slot].long_read {
            return 0;
        }
        self.endpoint.fast_path_unread(fast_path.native_to_core[conn_slot].core_slot)
    }

    /// Internal: total unread fast-RX byte count for `conn_slot` (active burst
    /// slot + overflow queue) for `Network::transport_info`.
    #[inline]
    pub(crate) fn fast_path_unread_rx_bytes(&self, conn_slot: usize) -> usize {
        self.fast_path.as_ref().map_or(0, |fast_path| {
            fast_path.unread_rx_bytes(conn_slot, self.connections[conn_slot].generation)
        })
    }

    /// Internal: exact `(unread_rx_truesize, unread_rx_segs)` for `conn_slot`
    /// passed to `Endpoint::fast_path_tx_reply_pipelined` / `fast_path_tx_pure_ack_pipelined`.
    /// Returns `(0, 0)` inline without calling `.text.unlikely` whenever this
    /// connection's own `fast_rx_slots[conn_slot]` has already been read (common
    /// on multi-connection bursts like `closed-c128`, where other connections in
    /// the same burst still keep `active_fast_rx_live != 0`).
    #[inline(always)]
    fn fast_path_unread_rx_accounting(&mut self, conn_slot: usize, generation: u64) -> (u32, u16) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if fast_path.pending_fast_rx_count == 0
            && (fast_path.active_fast_rx_live == 0 || !fast_path.fast_rx_slots[conn_slot].is_active())
        {
            return (0, 0);
        }
        fast_path.unread_rx_accounting_slow(&self.endpoint, conn_slot, generation)
    }

    /// Internal: whether an RX burst from `receive_rx_burst` still has borrowed
    /// mbufs or unsettled delayed/immediate ACK tracking.
    #[inline(always)]
    pub(crate) fn has_active_fast_path_rx_burst(&self) -> bool {
        self.fast_path_active_flag
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| r.active_rx_burst_len != 0 || r.active_fast_rx_count != 0)
    }

    /// Internal: whether any zero-copy borrowed fast-RX slots are currently
    /// unread and waiting for the application (`#275` P0 Perf #1).
    #[inline(always)]
    pub(crate) fn has_active_fast_rx_live(&self) -> bool {
        self.fast_path_active_flag && self.fast_path.as_ref().is_some_and(|r| r.active_fast_rx_live != 0)
    }

    /// Internal: whether any fast TX replies are staged, buffered for coalescing,
    /// queued and immediately sendable in `conn_unsent_tx`, ready to retry an
    /// OOM-blocked cold handoff after memory freed, or waiting on a deferred
    /// async immediate ACK (`#328` §1.2).
    #[inline(always)]
    pub(crate) fn has_staged_fast_path_tx(&self) -> bool {
        if !self.fast_path_active_flag {
            return false;
        }
        let Some(r) = self.fast_path.as_deref() else {
            return false;
        };
        if r.tx_staged_since_flush != 0
            || r.tx_packet_staged != 0
            || r.pending_tx_live != 0 && r.first_flushable_tx_slot().is_some()
            || !r.pending_imm_acks.is_empty()
            || (r.burst_immediate_ack_mask & !r.burst_replied_mask) != 0
        {
            return true;
        }
        if !r.handoff.is_empty() || r.unsent_tx_total_bytes != 0 {
            core::hint::cold_path();
            return self.has_staged_fast_path_tx_slow(r);
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn has_staged_fast_path_tx_slow(&self, r: &FastPathState) -> bool {
        (!r.handoff.is_empty() && self.handoff_retry_ready(r))
            || self.stack_may_have_parked_unsent(r)
            || (!r.unsent_tx_conns.is_empty() && self.has_runnable_fast_path_unsent_tx(r))
    }

    #[inline]
    fn tx_arena_free_slots(&self) -> usize {
        let arena = self.endpoint.tx_store().arena();
        arena.capacity().saturating_sub(arena.live())
    }

    #[inline]
    fn handoff_copied_bytes(&self, core_slot: u32) -> usize {
        let Some(fp) = self.fast_path.as_ref() else {
            return 0;
        };
        let Some(hot) = self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .filter(|h| h.has_flight())
        else {
            return 0;
        };
        (hot.flight_bytes() as usize).saturating_sub(fp.chunk_retx.conn_bytes(core_slot))
    }

    #[inline]
    fn tx_arena_short(&self, copied: usize, tail: usize, arena_free: usize) -> bool {
        let extra = copied.saturating_sub(tail);
        if extra == 0 {
            return false;
        }
        let chunk_size = self.endpoint.tx_store().chunk_size();
        chunk_size != 0 && extra.div_ceil(chunk_size) > arena_free
    }

    #[inline]
    pub(crate) fn handoff_retry_ready(&self, fp: &FastPathState) -> bool {
        if fp.handoff.is_empty() {
            return false;
        }
        self.endpoint.buffer_room() > fp.handoff_blocked_room
            || fp
                .handoff_blocked_tail
                .changed(self.endpoint.tx_store().tail_remaining())
            || self.tx_arena_free_slots() > fp.handoff_blocked_arena_free
            || (fp.handoff_blocked_pressure && !self.endpoint.memory_pressure())
            || self
                .flows
                .as_ref()
                .is_some_and(|f| f.handoff_memory_woken())
    }

    /// When hand-overs that are refused at `now` are tried again at the latest.
    fn next_handoff_retry(&self, now: Instant) -> Instant {
        let ticks = ticks_from_us(self.config.tcp.connection.timebase, 10_000).max(1);
        self.now.max(now).saturating_add(ticks)
    }

    /// Credit may come back between a refused cold attempt and the first look at room.
    #[inline]
    fn handoff_returns(&self) -> Option<u64> {
        self.flows.as_ref()?.handoff_returns()
    }

    /// A hand-over was refused. What the others wait for stays as it is: neither the memory that came back
    /// since they were refused nor their deadline may get lost. `copied` is the copied-flight/raw-TX byte
    /// count that needed `tx_pool` chunks for this refusal; when `extra.div_ceil(chunk_size) > arena_free`,
    /// `TxPool::growth_bytes` priced an arena-page allocation, so record `arena_free` to retry as slots free.
    #[cold]
    #[inline(never)]
    fn record_handoff_blocked(&mut self, now: Instant, before: Option<u64>, copied: usize) {
        // Nothing of what was claimed for it is of use until the next try.
        let returned = self.endpoint.take_memory_returned();
        if returned && let Some(flows) = &self.flows {
            flows.wake_memory_waiters();
        }
        let room = self.endpoint.buffer_room();
        let tail = self.endpoint.tx_store().tail_remaining();
        let arena_free = self.tx_arena_free_slots();
        let arena_short = self.tx_arena_short(copied, tail, arena_free);
        let pressure = self.endpoint.memory_pressure();
        let retry_at = self.next_handoff_retry(now);
        if let Some(fp) = self.fast_path.as_deref_mut() {
            fp.handoff_blocked_room = fp.handoff_blocked_room.min(room);
            if copied != 0 {
                fp.handoff_blocked_tail.record(tail);
            }
            if arena_short {
                fp.handoff_blocked_arena_free = fp.handoff_blocked_arena_free.min(arena_free);
            }
            fp.handoff_blocked_pressure |= pressure;
            fp.handoff_retry_at.get_or_insert(retry_at);
        }
        if let Some(flows) = &self.flows {
            flows.arm_handoff_memory_wait(&self.endpoint, room, before, returned);
        }
    }

    #[inline]
    pub(crate) fn sync_handoff_wait_state(&mut self) {
        let empty = self
            .fast_path
            .as_ref()
            .is_none_or(|fp| fp.handoff.is_empty());
        if empty {
            if let Some(fp) = self.fast_path.as_deref_mut() {
                fp.handoff_blocked_room = usize::MAX;
                fp.handoff_blocked_tail = BlockedTail::None;
                fp.handoff_blocked_arena_free = usize::MAX;
                fp.handoff_blocked_pressure = false;
                fp.handoff_retry_at = None;
            }
            if let Some(flows) = &self.flows {
                flows.set_handoff_memory_waiting(false);
            }
        }
    }

    /// How many connections have left the fast path so far, whoever took them off it.
    #[inline(always)]
    fn fast_path_departures(&self) -> u64 {
        self.endpoint.fast_path_graduations() - self.endpoint.fast_path_active_count() as u64
    }

    /// Whether the stack may have taken a connection off the fast path that waits outside
    /// `unsent_tx_conns`: for want of memory, or because of a new route or path MTU. The stack
    /// tells nobody, but such a connection has data in flight, so it stays parked until we hand
    /// that over, which takes a turn. One we take off ourselves is handed over at once or has a
    /// handoff pending.
    #[inline(always)]
    pub(crate) fn stack_may_have_parked_unsent(&self, fast_path: &FastPathState) -> bool {
        fast_path.unsent_tx_waiting != 0
            && self.endpoint.fast_path_sync_pending_count() != 0
            && self.fast_path_departures() != fast_path.unsent_departures_seen
    }

    /// `core_slot` turned out to be `UnsentTxStatus::Blocked`: out of `unsent_tx_conns` until
    /// `FastPathState::wake_unsent`.
    #[inline]
    fn suspend_unsent(&mut self, core_slot: u32) {
        let departures = self.fast_path_departures();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if fast_path.unsent_tx_conns.remove(core_slot) {
            if fast_path.unsent_tx_waiting == 0 {
                // Whoever left before this was not waiting.
                fast_path.unsent_departures_seen = departures;
            }
            fast_path.unsent_tx_waiting += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn wake_unsent_parked_by_stack(&mut self) {
        let departures = self.fast_path_departures();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.unsent_departures_seen = departures;
        for core_slot in 0..fast_path.max_connections as u32 {
            if fast_path.conn_has_unsent_tx(core_slot)
                && self.endpoint.fast_path_slot_hot_if_ok(core_slot).is_none()
            {
                fast_path.wake_unsent(core_slot);
            }
        }
    }

    /// Whether `drain_fast_path_unsent_tx` has anybody to give a turn.
    #[inline(always)]
    pub(crate) fn has_unsent_turns(&mut self) -> bool {
        if !self.fast_path_active_flag {
            return false;
        }
        let Some(fast_path) = self.fast_path.as_deref() else {
            return false;
        };
        if self.stack_may_have_parked_unsent(fast_path) {
            core::hint::cold_path();
            self.wake_unsent_parked_by_stack();
        }
        self.fast_path.as_deref().is_some_and(|r| !r.unsent_tx_conns.is_empty())
    }

    /// The full-scan form of who has unsent data, for tests: each such connection either takes
    /// turns or is counted as waiting, and nobody waits who could send, or has to leave the fast
    /// path to send. A slot that is taken belongs to a connection, and one that is held to its
    /// pending hand-over.
    #[cfg(test)]
    pub(crate) fn check_unsent_turns(&self) {
        let Some(fast_path) = self.fast_path.as_deref() else {
            return;
        };
        if self.stopped {
            return;
        }
        let (mut live, mut held) = (0, 0);
        for (slot_idx, meta) in fast_path.pending_tx_meta.iter().enumerate() {
            if (fast_path.pending_tx_mask[slot_idx >> 6] & (1u64 << (slot_idx & 63))) == 0 {
                assert_eq!(meta.len, 0, "slot {slot_idx} is free");
                continue;
            }
            let entry = &self.connections[meta.conn_slot as usize];
            let core = entry.value.as_ref().filter(|_| entry.generation == meta.generation).map(|c| c.core.index());
            assert_eq!(core, Some(meta.core_slot as usize), "slot {slot_idx} outlives its connection");
            let is_held = meta.len == 0;
            assert_eq!(fast_path.held_tx_slot(meta.core_slot), is_held.then_some((slot_idx, usize::from(meta.held_len))));
            assert!(!is_held || fast_path.is_handoff_pending(meta.core_slot), "nobody will look at slot {slot_idx}");
            (live, held) = (live + u8::from(!is_held), held + usize::from(is_held));
        }
        let holders = fast_path.core_to_native.iter().filter(|meta| meta.held_tx_idx.is_some()).count();
        assert_eq!((fast_path.pending_tx_live, holders), (live, held));
        let has_unsent = |flags: u16| (flags & FAST_PATH_CONN_HAS_UNSENT) != 0;
        let (mut taking_turns, mut waiting, mut bytes) = (0usize, 0usize, 0usize);
        if fast_path.conn_fast_path_flags.iter().any(|&f| has_unsent(f)) {
            let parked_unseen = self.stack_may_have_parked_unsent(fast_path);
            for (idx, (&flags, queue)) in
                fast_path.conn_fast_path_flags.iter().zip(&fast_path.conn_unsent_tx).enumerate()
            {
                let core_slot = idx as u32;
                assert_eq!(has_unsent(flags), !queue.is_empty(), "core slot {core_slot}");
                bytes += queue.len();
                if fast_path.unsent_tx_conns.contains(core_slot) {
                    taking_turns += 1;
                } else if has_unsent(flags) {
                    waiting += 1;
                    let status = self.fast_path_unsent_conn_status(fast_path, core_slot, self.now);
                    let noticed_next = parked_unseen
                        && self.endpoint.fast_path_slot_hot_if_ok(core_slot).is_none();
                    assert!(
                        status == UnsentTxStatus::Blocked || noticed_next,
                        "core slot {core_slot} is {status:?} and nobody will look at it"
                    );
                }
            }
        }
        assert_eq!(
            (taking_turns, waiting, bytes),
            (
                fast_path.unsent_tx_conns.len(),
                fast_path.unsent_tx_waiting,
                fast_path.unsent_tx_total_bytes
            )
        );
        assert!(fast_path.unsent_tx_conns.iter().all(|s| fast_path.conn_has_unsent_tx(s)));
    }

    #[inline(never)]
    fn has_runnable_fast_path_unsent_tx(&self, fast_path: &FastPathState) -> bool {
        for core_slot in fast_path.unsent_tx_conns.iter() {
            match self.fast_path_unsent_conn_status(fast_path, core_slot, self.now) {
                UnsentTxStatus::Runnable | UnsentTxStatus::FallbackToCold => return true,
                UnsentTxStatus::Empty
                | UnsentTxStatus::Blocked
                | UnsentTxStatus::PacedUntil(_) => {}
            }
        }
        false
    }

    /// Read-only fast-path send-writability override for `Connection::has_event`
    /// (`Event::Writable` / `check_ready`) so a `FAST_PATH_OK` connection with
    /// `write_waiting.is_some()` evaluates writability against fast flight +
    /// pending/unsent bytes without leaving the fast path.
    #[inline(always)]
    pub(crate) fn fast_path_writable_override(
        &self,
        slot: usize,
        core: ntcp::ConnectionId,
    ) -> Option<bool> {
        if !self.fast_path_active_flag {
            return None;
        }
        self.fast_path_writable_override_active(slot, core)
    }

    #[cold]
    #[inline(never)]
    fn fast_path_writable_override_active(
        &self,
        slot: usize,
        core: ntcp::ConnectionId,
    ) -> Option<bool> {
        let fast_path = self.fast_path.as_deref()?;
        let generation = self.connections.get(slot)?.generation;
        fast_path_writable_override_parts(fast_path, &self.endpoint, slot, generation, core)
    }

    /// Internal: total buffered fast-TX coalescing + unsent + spill bytes for `id`
    /// (`Network::transport_info`, `Network::send_progress`, `Network::readiness`).
    #[inline]
    pub(crate) fn fast_path_pending_tx_bytes(&self, id: ConnId, core_slot: u32) -> usize {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return 0;
        };
        fast_path.conn_pending_tx_bytes(id.slot, id.generation, core_slot)
            + fast_path.held_tx_slot(core_slot).map_or(0, |(_, len)| len)
    }

    /// Internal: update cached `conn_send_cap` for `core` after `set_send_buffer`.
    #[inline]
    pub(crate) fn update_fast_path_send_cap(&mut self, core: ntcp::ConnectionId, bytes: usize) {
        if self.fast_path.is_none() {
            return;
        }
        let effective = self
            .endpoint
            .fast_path_send_space(core)
            .unwrap_or_else(|| bytes.min(u32::MAX as usize) as u32);
        if let Some(fast_path) = self.fast_path.as_deref_mut()
            && let Some(cap) = fast_path.conn_send_cap.get_mut(core.index())
        {
            *cap = effective;
        }
    }

    #[inline]
    fn refresh_fast_path_send_cap(&mut self, core: ntcp::ConnectionId) {
        if self.fast_path.is_none() {
            return;
        }
        let send_cap = self
            .endpoint
            .fast_path_send_space(core)
            .or_else(|| {
                self.endpoint
                    .buffer_capacities(core)
                    .ok()
                    .map(|(s, _)| s.min(u32::MAX as usize) as u32)
            });
        if let Some(send_cap) = send_cap
            && let Some(cap) = self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .conn_send_cap
                .get_mut(core.index())
        {
            *cap = send_cap;
        }
    }

    /// Internal: register a newly installed connection in the flat 32 B A1 side
    /// tables (`install`). Removes any stale hardware flow mark on `core_slot`.
    #[inline]
    pub(crate) fn register_fast_path_conn_meta(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        generation: u64,
    ) {
        if self.fast_path.is_none() {
            return;
        }
        let core_slot = core.index() as u32;
        self.remove_fast_path_flow_mark_for_slot(core_slot);
        let send_cap = self
            .endpoint
            .fast_path_send_space(core)
            .or_else(|| {
                self.endpoint
                    .buffer_capacities(core)
                    .ok()
                    .map(|(s, _)| s.min(u32::MAX as usize) as u32)
            })
            .unwrap_or(self.config.tcp.connection.send_capacity.min(u32::MAX as usize) as u32);
        self.set_conn_write_grad_candidate(core_slot as usize, false);
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.discard_unsent_tx_for_core(core_slot, &mut self.endpoint);
        fast_path.discard_chunk_retx_for_core(core_slot, &mut self.endpoint);
        fast_path.native_to_core[conn_slot] = FastNativeMeta {
            generation,
            read_cursor_delta: 0,
            tx_mark: 0,
            core_slot,
            state: FastNativeState::Active,
            fast_tx_dirty: false,
            burst_idx: u8::MAX,
            pending_tx_idx: u8::MAX,
        };
        fast_path.core_to_native[core_slot as usize] = FastCoreMeta {
            generation,
            conn_slot: conn_slot as u32,
            active: true,
            held_tx_idx: None,
        };
        fast_path.conn_egress_epoch[core_slot as usize] = 0;
        let init_flags = if !self.config.tcp.connection.nagle {
            FAST_PATH_CONN_NODELAY
        } else {
            0
        };
        fast_path.conn_fast_path_flags[core_slot as usize] = init_flags;
        if let Some(cap) = fast_path.conn_send_cap.get_mut(core_slot as usize) {
            *cap = send_cap;
        }
        self.set_conn_write_grad_candidate(core_slot as usize, true);
    }

    /// Internal: update cached Nagle / `nodelay_push` flags after `set_nodelay`.
    #[inline]
    pub(crate) fn set_fast_path_conn_nodelay(&mut self, core: ntcp::ConnectionId, enabled: bool) {
        if let Some(fast_path) = self.fast_path.as_deref_mut()
            && let Some(flags) = fast_path.conn_fast_path_flags.get_mut(core.index())
        {
            debug_assert!((*flags & FAST_PATH_CONN_HAS_UNSENT) == 0, "handed over before");
            if enabled {
                *flags |= FAST_PATH_CONN_NODELAY | FAST_PATH_CONN_NODELAY_PUSH;
            } else {
                *flags &= !(FAST_PATH_CONN_NODELAY | FAST_PATH_CONN_NODELAY_PUSH);
            }
        }
    }

    /// Internal: flush deferred fast-RX `read_cursor_delta` into cold `Connection`
    /// before slow `read_into` inspects `c.read_cursor` (A1). A whole read that took
    /// something from the fast path ends here, however many frames it took.
    #[inline(always)]
    pub(crate) fn flush_fast_read_cursor(&mut self, conn_slot: usize) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let meta = &mut fast_path.native_to_core[conn_slot];
        let delta = std::mem::take(&mut meta.read_cursor_delta);
        let measures = meta.state == FastNativeState::MeasureRead;
        if delta != 0
            && let Some(c) = self.connections[conn_slot].value.as_mut()
        {
            c.read_cursor += delta;
            if measures {
                core::hint::cold_path();
                self.end_deferred_measurement(conn_slot);
            }
        }
    }

    /// Ends the measurement that an arrival left to this read of `conn_slot`.
    #[cold]
    #[inline(never)]
    fn end_deferred_measurement(&mut self, conn_slot: usize) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let meta = &mut fast_path.native_to_core[conn_slot];
        meta.state = FastNativeState::Active;
        let (core_slot, generation) = (meta.core_slot, meta.generation);
        let unread = fast_path.unread_rx_bytes(conn_slot, generation);
        self.endpoint.fast_path_measure_read(core_slot, unread, self.now);
    }

    /// Outlined cold-path wrapper for `flush_fast_read_cursor` so `Network::read_into`
    /// stays minimal in I-cache when fast-OFF.
    #[cold]
    #[inline(never)]
    pub(crate) fn flush_fast_read_cursor_cold(&mut self, conn_slot: usize) {
        self.flush_fast_read_cursor(conn_slot);
    }

    /// Internal: flush deferred fast-RX `read_cursor_delta` and fast-TX `tx_mark`
    /// into cold `Connection` on cold-path transition (A1). A measurement left to the next read is
    /// dropped, also if the hand-over then waits: the stack's own reads measure, and back on the fast
    /// path, an arrival finds it still due.
    #[inline]
    fn flush_fast_conn_meta(&mut self, conn_slot: usize) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let meta = &mut fast_path.native_to_core[conn_slot];
        let delta = std::mem::take(&mut meta.read_cursor_delta);
        let dirty_tx = meta.fast_tx_dirty;
        let tx_mark = meta.tx_mark;
        meta.fast_tx_dirty = false;
        if meta.state == FastNativeState::MeasureRead {
            meta.state = FastNativeState::Active;
        }
        if (delta != 0 || dirty_tx)
            && let Some(c) = self.connections[conn_slot].value.as_mut()
        {
            c.read_cursor += delta;
            if dirty_tx {
                c.tx_mark = tx_mark;
                c.nodelay_push = false;
            }
        }
    }

    #[inline]
    pub(crate) fn remove_fast_path_flow_mark_for_slot(&mut self, core_slot: u32) {
        let handle = match self.fast_path.as_deref_mut() {
            Some(fast_path) if fast_path.flow_marks_live != 0 => {
                match fast_path.conn_flow_mark.get_mut(core_slot as usize) {
                    Some(entry) => {
                        let h = std::mem::take(entry);
                        if h != 0 {
                            fast_path.flow_marks_live -= 1;
                        }
                        h
                    }
                    None => 0,
                }
            }
            _ => 0,
        };
        if handle != 0 {
            self.io.remove_fast_path_flow_mark(handle);
        }
    }

    #[cold]
    #[inline(never)]
    fn maybe_install_fast_path_flow_mark(&mut self, core: ntcp::ConnectionId, core_slot: u32) {
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return;
        };
        let idx = core_slot as usize;
        if idx >= fast_path.conn_flow_mark.len()
            || fast_path.conn_flow_mark[idx] != 0
            || (fast_path.conn_fast_path_flags[idx] & FAST_PATH_CONN_FLOW_MARK_TRIED) != 0
            || !fast_path.core_to_native[idx].active
        {
            return;
        }
        fast_path.conn_fast_path_flags[idx] |= FAST_PATH_CONN_FLOW_MARK_TRIED;
        let Ok(tuple) = self.endpoint.tuple(core) else {
            return;
        };
        let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(remote)) =
            (tuple.local, tuple.remote)
        else {
            return;
        };
        let mark = core_slot + 1;
        if let Some(handle) = self.io.install_fast_path_flow_mark(
            *local.ip(),
            *remote.ip(),
            local.port(),
            remote.port(),
            mark,
        ) && handle != 0
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.conn_flow_mark[idx] = handle;
            fast_path.flow_marks_live += 1;
            fast_path.stats.flow_marks_installed += 1;
        } else {
            self.fast_path.as_deref_mut().unwrap().stats.flow_mark_failures += 1;
        }
    }

    #[inline]
    fn invalidate_fast_path_slot(&mut self, core_slot: u32) {
        if let Some(fast_path) = self.fast_path.as_deref_mut()
            && let Some(entry) = fast_path.conn_egress_epoch.get_mut(core_slot as usize)
        {
            *entry = 0;
        }
        self.endpoint.fast_path_invalidate_slot(core_slot);
    }

    /// Whether any connection currently has a memory-blocked cold handoff
    /// pending retry (1-branch predicted-not-taken fast check).
    #[inline(always)]
    pub(crate) fn fast_path_has_handoff_pending(&self) -> bool {
        self.fast_path_active_flag && self.fast_path.as_ref().is_some_and(|r| !r.handoff.is_empty())
    }

    /// Whether `core_slot` currently has a memory-blocked cold handoff pending.
    #[inline(always)]
    pub(crate) fn is_fast_path_handoff_pending(&self, core_slot: u32) -> bool {
        self.fast_path
            .as_ref()
            .is_some_and(|r| r.is_handoff_pending(core_slot))
    }

    /// Whether `core_slot` still holds unsynced fast-path TCP state (`pending_tx`,
    /// `conn_tx_fifo`, active/queued fast-RX, or `HotFastPathConn::{fast_ok,has_flight}`),
    /// as distinct from bytes in `conn_unsent_tx` or a held slot that wait only for room
    /// in the cold `SendBuffer` (which must not cause incoming ACKs to be dropped).
    #[inline]
    pub(crate) fn fast_path_state_unsynced(&self, core_slot: u32) -> bool {
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok() || h.has_flight())
        {
            return true;
        }
        let Some(fast_path) = self.fast_path.as_ref() else {
            return false;
        };
        let idx = core_slot as usize;
        // Once the flights are in the stack a retained slot waits behind them, like an unsent span.
        if fast_path.conn_has_chunk_retx(core_slot)
            || fast_path.conn_has_pending_tx(core_slot) && !fast_path.is_handoff_pending(core_slot) {
            return true;
        }
        if fast_path.conn_tx_fifo.get(idx).is_some_and(|f| !f.is_empty()) {
            return true;
        }
        if let Some(cmeta) = fast_path.core_to_native.get(idx)
            && cmeta.active
            && self.has_fast_path_rx_slot(cmeta.conn_slot as usize)
        {
            return true;
        }
        false
    }

    /// After a hand-over that didn't go through: whether the stack still has to leave the connection alone,
    /// so that its input can't go there. One that is parked may have nothing in flight, but wait for a window.
    /// Input that does go there may make the room that the rest of the connection waits for.
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_keeps_from_stack(&mut self, core_slot: u32) -> bool {
        let keeps = self.endpoint.fast_path_slot_sync_pending(core_slot) || self.fast_path_state_unsynced(core_slot);
        if !keeps && let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.handoff.note_news(core_slot);
        }
        keeps
    }

    /// Cold guard for slow plain-TCP ingress (`deliver_plain_tcp_with_hash`):
    /// if the incoming packet targets a connection that is still `FAST_PATH_OK`
    /// or has unsynced fast TX/RX state or a pending cold handoff, sync it to
    /// cold `Endpoint` first and return `true` (drop packet cleanly) ONLY while
    /// fast TX/RX/hot state is still unsynced. When only `conn_unsent_tx` spill
    /// remains, return `false` so incoming ACKs reach cold `Endpoint`, free
    /// `SendBuffer`, and unblock spill draining via `retry_pending_fast_path_handoffs`.
    #[cold]
    #[inline(never)]
    fn fast_path_sync_or_drop_cold_key(&mut self, rss_hash: u32, key: FastPathDemuxKey, packet: &[u8]) -> bool {
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, rss_hash, key) else {
            return false;
        };
        if !self.fast_path_state_unsynced(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            return false;
        }
        let _ = self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            self.now,
            FastPathExitReason::RxFallback,
        );
        let blocked = self.fast_path_keeps_from_stack(core_slot);
        if blocked {
            self.drop_ip(ntcp::DropReason::FastPathSyncPending, packet);
            self.take_ack_for_parked(core_slot, packet);
        }
        blocked
    }

    /// `packet` is for a connection whose hand-over finds no memory, and is lost. But what it acknowledges
    /// needs no memory any more. So that is retired where it lies, and the hand-over tried again, which
    /// asks for less now.
    #[cold]
    #[inline(never)]
    fn take_ack_for_parked(&mut self, core_slot: u32, packet: &[u8]) {
        // A short frame is padded, so the IP header says where the packet ends.
        let Some(tcp) = packet
            .get(2..4)
            .and_then(|len| packet.get(..usize::from(u16::from_be_bytes([len[0], len[1]]))))
            .and_then(ntcp_ip::PlainTcp::parse)
        else {
            return;
        };
        let Some((acked_to, left)) = self.endpoint.fast_path_parked_ack(core_slot, tcp.ip(), tcp.payload()) else {
            return;
        };
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if let Some(ring) = fast_path.retx_ring.as_mut() {
            ring.retire_conn_acked(&mut fast_path.conn_tx_fifo[core_slot as usize], acked_to, left);
        }
        fast_path.retire_conn_chunk_acked(core_slot, acked_to, left, &mut self.endpoint);
        // A timeout that waits for the hand-over was for what is acknowledged now. An ACK of ours stays due.
        if fast_path.handoff.take_pto_flags(core_slot) == Some(true) {
            fast_path.mark_handoff_pending(core_slot, true, true);
        }
        if matches!(self.sync_conn_fast_state_to_cold_at(core_slot, self.now), Ok(false))
            && self.endpoint.fast_path_parked_hole(core_slot)
        {
            let _ = self.send_from_parked(core_slot, false);
        }
    }

    /// The stack doesn't have the flights of a connection whose hand-over is refused, so their timer runs
    /// here. The retries of the hand-over are close enough together to look at it.
    #[cold]
    #[inline(never)]
    fn drive_parked_timer(&mut self, core_slot: u32, now: Instant) -> Result<()> {
        let unsent = self.fast_path.as_ref().is_some_and(|r| r.conn_has_unsent_tx(core_slot));
        match self.endpoint.fast_path_parked_timer(core_slot, unsent) {
            ntcp::FastPathParkedTimer::Waits => {}
            ntcp::FastPathParkedTimer::Due => self.send_from_parked(core_slot, true)?,
            // It is closed, so this only lets go of what is still here.
            ntcp::FastPathParkedTimer::Ended => {
                let _ = self.sync_conn_fast_state_to_cold_at(core_slot, now)?;
            }
        }
        Ok(())
    }

    /// Sends the first unacknowledged segment of a parked connection again, from where it lies, or an empty
    /// one that its peer has to answer if nothing is in flight. If it can't leave now, the timer stays due.
    #[cold]
    #[inline(never)]
    fn send_from_parked(&mut self, core_slot: u32, timeout: bool) -> Result<()> {
        let mut frame = Vec::new();
        let sent = self.send_from_parked_in(&mut frame, core_slot, timeout);
        free_scratch(&mut self.endpoint, &mut frame);
        sent
    }

    fn send_from_parked_in(&mut self, frame: &mut Vec<u8>, core_slot: u32, timeout: bool) -> Result<()> {
        let idx = core_slot as usize;
        let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot).copied() else {
            return Ok(());
        };
        let Some(core) = self.endpoint.fast_path_connection_id(core_slot) else {
            return Ok(());
        };
        let neigh_id = if hot.neigh_id != FAST_PATH_NONE_U16 && self.host.fast_path_egress_table().is_some() {
            Some(hot.neigh_id)
        } else {
            self.prepare_fast_path_egress_for_grad(core, idx)
        };
        let Some(neigh_id) = neigh_id else {
            return Ok(());
        };
        let tcp_len = if (hot.hot_flags & ntcp::FAST_PATH_FLAG_TIMESTAMPS) != 0 { 32 } else { 20 };
        let headers = FAST_PATH_ETH_IPV4_LEN + tcp_len;
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let fifo = fast_path.conn_tx_fifo[idx];
        let first = fast_path
            .retx_ring
            .as_ref()
            .filter(|_| hot.has_flight() && !fifo.is_empty())
            .map(|ring| ring.flight_slice(fifo.head))
            .filter(|flight| flight.seq_start == hot.snd_una);
        let bytes = match &first {
            Some(flight) => Some(flight.payload.len()),
            None if hot.has_flight() => fast_path.chunk_retx.first_segment_bytes(core_slot, hot.snd_una),
            None => Some(0),
        };
        let Some(bytes) = bytes else {
            return Ok(());
        };
        // Parked, it has no first segment in the stack, so the reserve for one is free for this copy.
        if !scratch_with_room(&mut self.endpoint, frame, (headers + bytes).max(60), ntcp::Endpoint::take_first) {
            return Ok(());
        }
        frame.resize(headers, 0);
        if let Some(flight) = first {
            frame.extend_from_slice(flight.payload);
        } else if bytes != 0 {
            fast_path.chunk_retx.copy_first_segment(core_slot, hot.snd_una, self.endpoint.tx_store(), frame);
        }
        let len = (frame.len() - headers) as u16;
        // The stack works on a report that the path takes less, once it has the connection.
        if len != 0 && fast_path.handoff.has_pending_ptb(core_slot) {
            return Ok(());
        }
        let mut tcp = [0u8; 32];
        let fits = self.endpoint.fast_path_parked_header(core_slot, len, &mut tcp);
        let Some(prefix) = self.host.fast_path_egress_table().filter(|_| fits).and_then(|table| table.get(neigh_id)) else {
            return Ok(());
        };
        write_eth_ipv4_hdr(frame, prefix, hot.ipv4_dst, (20 + tcp_len) as u16 + len, false);
        frame[FAST_PATH_ETH_IPV4_LEN..headers].copy_from_slice(&tcp[..tcp_len]);
        let (head, payload) = frame.split_at_mut(headers);
        complete_tcp_checksum_from_pseudo(&mut head[FAST_PATH_ETH_IPV4_LEN..], payload);
        // The replay starts at SND.UNA. Neither the empty probe at SND.UNA-1
        // nor the Ethernet padding consumes any stream bytes.
        #[cfg(feature = "tx-acceptance")]
        let token = if payload.is_empty() {
            TxToken::Control
        } else {
            match self.endpoint.acknowledged(core) {
                Ok(start) => TxToken::data(core.index(), core.generation(), start, payload.len()),
                Err(_) => TxToken::Invalid,
            }
        };
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        self.flush_fast_path_staged_only()?;
        #[cfg(not(feature = "tx-acceptance"))]
        let sent = self.io.transmit(frame);
        #[cfg(feature = "tx-acceptance")]
        let sent = self.io.transmit_tagged(frame, token);
        match sent {
            Ok(TxOutcome::Submitted) => {
                self.endpoint.fast_path_parked_sent(core_slot, len, timeout);
                count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                self.counters.transmitted += 1;
                Ok(())
            }
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                self.counters.backend_backpressure += 1;
                Ok(())
            }
            Err(error) => Err(self.stop_with_error(error)),
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_tcp(
        &mut self,
        tcp: ntcp_ip::PlainTcp<'_>,
        rss_hash: u32,
    ) -> bool {
        let tp = tcp.payload();
        if tp.len() < 4 {
            return false;
        }
        let (src_ip, _) = tcp.addresses();
        let key = FastPathDemuxKey {
            peer_ipv4_be: u32::from_ne_bytes(src_ip.octets()),
            wire_ports: u32::from_be_bytes([tp[0], tp[1], tp[2], tp[3]]).rotate_left(16),
        };
        self.fast_path_sync_or_drop_cold_key(rss_hash, key, tcp.bytes())
    }

    /// Cold guard for IP-layer ingress (`input` / `SharedFlows::take_handoff`).
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_drop_cold_ip(&mut self, ip_bytes: &[u8]) -> bool {
        raw_ipv4_tcp_demux_key(ip_bytes)
            .is_some_and(|key| self.fast_path_sync_or_drop_cold_key(0, key, ip_bytes))
    }

    /// Cold guard for ICMPv4 ingress (`dispatch_processed`, `#270` #2, `#297` §2.1,
    /// `#306` P1): parses the quoted outbound IPv4+TCP 4-tuple and validates RFC 5927
    /// §4.1 sequence window (`SND.UNA <= q_seq <= SND.NXT`, skipping RFC 6633 Type 4
    /// Source Quench) before syncing any fast-armed / `sync_pending` target connection
    /// to cold (replaying live flights into `pmtud.sent` and updating cold
    /// `snd_una..snd_nxt`) ahead of `Host::input_icmp_datagram`.
    ///
    /// Out-of-window spoofed ICMPv4 errors for a live fast connection are consumed
    /// (`true`) without demoting `FAST_PATH_OK`, touching stale cold state, or
    /// overwriting a legitimately retained OOM-blocked PTB.
    ///
    /// If memory pressure blocks cold handoff on a valid in-window ICMPv4 Packet Too
    /// Big (`type == 3 && code == 4`), retains the smallest positive `next_hop_mtu`
    /// datagram in `HandoffTracker` (bounded by `MAX_PENDING_PTB_BYTES`, fallible
    /// allocation) and replays it immediately once handoff succeeds.
    #[cold]
    #[inline(never)]
    pub(crate) fn fast_path_sync_or_retain_cold_icmpv4(
        &mut self,
        processed: ntcp_host::Processed<'_>,
    ) -> bool {
        let icmp_payload = processed.packet().payload;
        // RFC 6633: Source Quench (type 4) is deprecated and discarded by `Host`
        // without touching TCP state; never demote a fast connection for it.
        if icmp_payload.len() < 8 + 20 + 8 || icmp_payload[0] == 4 {
            return false;
        }
        let Some(key) = raw_ipv4_icmp_quoted_tcp_demux_key(icmp_payload) else {
            return false;
        };
        let Some(core_slot) = self.endpoint.fast_path_demux_lookup(0, 0, key) else {
            return false;
        };
        if !self.fast_path_state_unsynced(core_slot) && !self.is_fast_path_handoff_pending(core_slot) {
            return false;
        }
        // RFC 5927 §4.1 / `Connection::quote_in_window`: require quoted TCP seq
        // within `[hot.snd_una, hot.snd_nxt]` before demoting or retaining PTB.
        let quoted = &icmp_payload[8..];
        let q_ihl = usize::from(quoted[0] & 0x0f) * 4;
        if quoted.len() < q_ihl + 8 {
            return false;
        }
        let q_seq = u32::from_be_bytes([
            quoted[q_ihl + 4],
            quoted[q_ihl + 5],
            quoted[q_ihl + 6],
            quoted[q_ihl + 7],
        ]);
        let in_window = self.endpoint.fast_path_slot_hot(core_slot).is_none_or(|hot| {
            (!hot.fast_ok() && !hot.has_flight())
                || q_seq.wrapping_sub(hot.snd_una) <= hot.snd_nxt.wrapping_sub(hot.snd_una)
        });
        if !in_window {
            // Silently ignore out-of-window spoofed/stale ICMPv4 error without
            // demoting the live fast flow, exposing stale cold `snd_una..snd_nxt`,
            // or overwriting a legitimately retained in-window PTB.
            return true;
        }
        let _ = self.sync_conn_fast_state_to_cold_with_reason(
            core_slot,
            self.now,
            FastPathExitReason::IcmpPtb,
        );
        if self.fast_path_state_unsynced(core_slot) {
            if icmp_payload[0] == 3 && icmp_payload[1] == 4 {
                let next_hop_mtu = u16::from_be_bytes([icmp_payload[6], icmp_payload[7]]);
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    let _ = fast_path.handoff.record_pending_ptb_with_envelope(
                        core_slot,
                        next_hop_mtu,
                        Some(processed.envelope()),
                        processed.bytes(),
                    );
                }
            }
            return true;
        }
        false
    }

    /// Replay a retained ICMPv4 Packet Too Big datagram once the stack owns
    /// the state needed to validate the quote.
    #[cold]
    #[inline(never)]
    fn replay_pending_icmp_ptb(&mut self, ptb: PendingIcmpPtb, now: Instant) {
        let effective_now = self.now.max(now);
        if let Some(replayed) = ptb
            .envelope
            .and_then(|env| env.datagram(&ptb.datagram))
        {
            match self
                .host
                .input_icmp_datagram(&mut self.endpoint, effective_now, replayed)
            {
                Ok(ntcp_host::IcmpDispatch::Deferred(icmp)) => {
                    self.retain_deferred_icmp(icmp, &ptb.datagram);
                }
                Ok(ntcp_host::IcmpDispatch::Completed(_)) => {}
                Err(error) => self.input_failed(&Error::Host(error), &ptb.datagram),
            }
        }
    }

    /// Tries refused hand-overs again, if there is a reason. That the network is driven is none, nor is a frame
    /// for somebody else: each try gathers all flights of its connection. More room than there was is a reason
    /// for all of them, and so are 10 ms, because a heap that refused, a way out that is missing and the timers
    /// of parked connections have no news. Otherwise `own` tries those with news of their own. That is for after
    /// the receive, as the ACK that ends their wait may be in it.
    /// Returns the number of connections whose handoff completed.
    #[cold]
    #[inline(never)]
    pub(crate) fn retry_pending_fast_path_handoffs(&mut self, now: Instant, own: bool) -> Result<usize> {
        if !self.fast_path_has_handoff_pending() {
            return Ok(0);
        }
        let effective_now = self.now.max(now);
        let mut completed = 0usize;
        let mut own = own;
        loop {
            let fast_path = self.fast_path.as_ref().unwrap();
            let all = self.handoff_retry_ready(fast_path)
                || fast_path.handoff_retry_at.is_none_or(|at| effective_now >= at);
            if !all && !(own && fast_path.handoff.has_news()) {
                return Ok(completed);
            }
            own = false;
            if all {
                // From here on, what this round is refused at counts. Memory may come back while it is under way.
                // The next deadline is set at once, because an error ends the round before all have been tried.
                let retry_at = self.next_handoff_retry(now);
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                fast_path.handoff_blocked_room = usize::MAX;
                fast_path.handoff_blocked_tail = BlockedTail::None;
                fast_path.handoff_blocked_arena_free = usize::MAX;
                fast_path.handoff_blocked_pressure = false;
                fast_path.handoff_retry_at = Some(retry_at);
                if let Some(flows) = &self.flows {
                    let _ = flows.take_handoff_memory_woken();
                }
            }
            let round_start = completed;
            let mut idx = 0usize;
            let mut steps = self.fast_path.as_ref().unwrap().handoff.pending_slots().len();
            while steps != 0 {
                let Some(&core_slot) = self
                    .fast_path
                    .as_ref()
                    .unwrap()
                    .handoff
                    .pending_slots()
                    .get(idx)
                else {
                    break;
                };
                steps -= 1;
                if !self.fast_path.as_deref_mut().unwrap().handoff.take_news(core_slot) && !all {
                    idx += 1;
                    continue;
                }
                if self.sync_conn_fast_state_to_cold_at(core_slot, effective_now)? {
                    completed += 1;
                } else {
                    self.drive_parked_timer(core_slot, effective_now)?;
                }
                if self
                    .fast_path
                    .as_ref()
                    .unwrap()
                    .handoff
                    .pending_slots()
                    .get(idx)
                    == Some(&core_slot)
                {
                    idx += 1;
                }
            }
            if !self.fast_path_has_handoff_pending() {
                self.sync_handoff_wait_state();
                return Ok(completed);
            }
            if all {
                self.record_handoff_blocked(effective_now, None, 0);
            }
            if completed == round_start {
                return Ok(completed);
            }
        }
    }

    /// Try to atomically hand off `core_slot` to cold and promote cold timers
    /// (`fast_path_promote_timeout`) at `now`. If handoff is blocked (`Ok(false)`),
    /// retains all unacked flights + exact `tx_instant`s and latches PTO so the
    /// next successful retry promotes timers automatically.
    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_and_promote_timeout(
        &mut self,
        core_slot: u32,
        now: Instant,
    ) -> Result<bool> {
        self.endpoint
            .fast_path_note_next_exit_reason(core_slot, FastPathExitReason::PtoPromotion);
        let (synced, promoted_in_sync) =
            self.sync_conn_fast_state_to_cold_inner(core_slot, now)?;
        if synced {
            if !promoted_in_sync {
                self.endpoint.fast_path_promote_timeout(core_slot, now);
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    fast_path.stats.pto_promotions += 1;
                }
            }
            return Ok(true);
        }
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.mark_handoff_pending(core_slot, true, false);
        }
        self.endpoint.fast_path_drop_pto(core_slot);
        self.record_handoff_blocked(now, None, 0);
        Ok(false)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn sync_conn_fast_state_to_cold_with_reason(
        &mut self,
        core_slot: u32,
        now: Instant,
        reason: FastPathExitReason,
    ) -> Result<bool> {
        self.endpoint.fast_path_note_next_exit_reason(core_slot, reason);
        Ok(self.sync_conn_fast_state_to_cold_inner(core_slot, now)?.0)
    }

    /// Atomically synchronize one connection's fast-path state (active burst
    /// fast-RX slot, queued `pending_fast_rx` frames, live `conn_tx_fifo`
    /// flights, `delack_ring`, and deferred `read_cursor`/`tx_mark`) into cold
    /// `Endpoint` + `Connection` state, clearing `FAST_PATH_OK` while preserving
    /// `meta.neigh_id` for immediate automatic re-graduation once idle.
    ///
    /// Returns `Ok(true)` only when all live fast TX flights and unread fast-RX
    /// frames have been accepted by cold `Endpoint`. Returns `Ok(false)` when
    /// cold handoff is blocked (e.g., `BufferMemory` / `SendBuffer` growth
    /// refused): all unacked TX flights and original `tx_instant`s stay 100%
    /// intact in `ConnTxFifo` / `FastPathRetxRing` and the connection is marked
    /// `handoff_pending` for non-destructive retry.
    #[cfg(test)]
    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold(&mut self, core_slot: u32) -> Result<bool> {
        self.sync_conn_fast_state_to_cold_at(core_slot, self.now)
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn sync_conn_fast_state_to_cold_at(
        &mut self,
        core_slot: u32,
        now: Instant,
    ) -> Result<bool> {
        Ok(self.sync_conn_fast_state_to_cold_inner(core_slot, now)?.0)
    }

    #[cold]
    #[inline(never)]
    fn sync_conn_fast_state_to_cold_inner(
        &mut self,
        core_slot: u32,
        now: Instant,
    ) -> Result<(bool, bool)> {
        let idx = core_slot as usize;
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.handoff.set_kept(core_slot, false);
            #[cfg(test)]
            {
                fast_path.handoff_tries += 1;
            }
        }
        let Some(core_meta) = self
            .fast_path
            .as_ref()
            .and_then(|r| r.core_to_native.get(idx).copied())
        else {
            return Ok((true, false));
        };
        let conn_slot_opt = core_meta.active.then_some(core_meta.conn_slot as usize);

        // 1. Move any active borrowed burst fast-RX slot onto the back of
        //    `pending_fast_rx[conn_slot]` so all unread fast-RX frames form one
        //    contiguous owned FIFO batch, mark burst slot done, and flush deferred meta.
        if let Some(conn_slot) = conn_slot_opt {
            let slot_active = self.fast_path.as_ref().unwrap().active_fast_rx_live != 0
                && self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot].is_active()
                && self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot].generation
                    == core_meta.generation;
            if slot_active && let Err(error) = self.move_active_fast_rx_to_pending(conn_slot) {
                // During receive the caller still holds the backend's burst slots.
                // A standalone handoff has no receive loop to clean up after it.
                if !self.fast_path.as_ref().unwrap().in_rx_burst_loop {
                    self.abort_unsettled_fast_path_rx_burst();
                }
                return Err(error);
            }
            self.flush_fast_conn_meta(conn_slot);
        }

        // Discard unread fast-RX frames of a closed/aborted/stale connection
        // before invoking the shared atomic handoff state machine. For live
        // connections, materialize any copybreak `small_rx` bytes onto the
        // front of `pending_fast_rx` so `sync_core_slot_to_cold_with_chunks`
        // injects all unread bytes atomically in strict FIFO order.
        let before = self.handoff_returns();
        let (rx_conn_slot, had_live_pending_rx) = if let Some(conn_slot) = conn_slot_opt {
            let has_pending = self.fast_path.as_ref().unwrap().pending_fast_rx_count != 0
                && self.fast_path.as_ref().unwrap().conn_has_pending_rx(conn_slot);
            if has_pending {
                let live = self.connections[conn_slot].generation == core_meta.generation
                    && self.connections[conn_slot]
                        .value
                        .as_ref()
                        .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
                if live {
                    if !self.small_rx_to_frame(conn_slot) {
                        self.fast_path
                            .as_deref_mut()
                            .unwrap()
                            .mark_handoff_pending(core_slot, false, false);
                        self.requeue_reader(conn_slot);
                        self.spill_and_record_handoff_blocked(core_slot, now, before, 0);
                        // Leave chunk-backed `conn_unsent_tx[core_slot]` intact in place!
                        return Ok((false, false));
                    }
                    // A small request is a frame of its own by now. Counted here, what is unread needs
                    // no more room in the stack.
                    self.settle_unread(conn_slot);
                    let has_frames = !self.fast_path.as_ref().unwrap().pending_fast_rx[conn_slot].is_empty();
                    (has_frames.then_some(conn_slot), has_frames)
                } else {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let _ = fast_path.clear_conn_pending_rx(conn_slot);
                    self.return_unread();
                    (None, false)
                }
            } else {
                (None, false)
            }
        } else {
            (None, false)
        };

        let in_slot = self.fast_path.as_ref().is_some_and(|r| r.has_tx_slot(core_slot));
        if !in_slot && self.stay_with_unsent(core_slot, now) {
            let copied = self.handoff_copied_bytes(core_slot);
            self.record_handoff_blocked(now, before, copied);
            return Ok((false, false));
        }

        // 2-5. Shared audited atomic handoff (`sync_core_slot_to_cold_with_chunks`):
        //      appends unread fast-RX frames to the stack's, injects live TX flights in sequence
        //      order, whichever store holds them, clears delack, syncs `HotFastPathConn` to cold,
        //      and fires any latched PTO/delack promotion. On `Blocked`, BOTH
        //      `conn_chunk_retx` and chunk-backed `conn_unsent_tx` stay 100% intact.
        let was_parked = self.endpoint.fast_path_slot_sync_pending(core_slot);
        let queue = &self.fast_path.as_ref().unwrap().conn_unsent_tx[idx];
        let unsent = (queue.len(), queue.spans.len());
        let outcome = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let retx_ring = fast_path.retx_ring.as_mut();
            let fifo = fast_path.conn_tx_fifo.get_mut(idx);
            let pending_rx = rx_conn_slot.map(|cs| &mut fast_path.pending_fast_rx[cs]);
            let delack_ring = fast_path.delack_ring.as_mut();
            let conn_delack_slot = fast_path.conn_delack_slot.get_mut(idx);
            sync_core_slot_to_cold_with_chunks(
                &mut self.endpoint,
                retx_ring,
                fifo,
                &mut fast_path.chunk_retx,
                unsent,
                pending_rx,
                delack_ring,
                conn_delack_slot,
                &mut fast_path.handoff,
                core_slot,
                now,
            )
        };

        if let Some(conn_slot) = rx_conn_slot {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if !fast_path.conn_has_pending_rx(conn_slot) {
                fast_path.pending_fast_rx_count -= 1;
            }
        }

        let (promoted_in_sync, closed) = match outcome {
            HandoffOutcome::Blocked => {
                if let Some(conn_slot) = conn_slot_opt
                    && self.endpoint.fast_path_unread(core_slot) != 0
                {
                    self.fast_path.as_deref_mut().unwrap().mark_long_read(conn_slot);
                }
                if had_live_pending_rx && let Some(conn_slot) = rx_conn_slot {
                    self.requeue_reader(conn_slot);
                }
                let copied = self.handoff_copied_bytes(core_slot);
                self.spill_and_record_handoff_blocked(core_slot, now, before, copied);
                // Edge case 4: keep chunk-backed `conn_unsent_tx[core_slot]` completely
                // intact (and untouched in FIFO order) while cold handoff is blocked.
                return Ok((false, false));
            }
            HandoffOutcome::Synced {
                rx_injected,
                pto_promoted,
                delack_promoted,
                ..
            } => {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let closed = self.endpoint.fast_path_slot_is_closed(core_slot);
                if closed {
                    fast_path.discard_pending_tx_for_core(core_slot, &mut self.endpoint);
                }
                if fast_path.conn_fast_path_flags[idx] & FAST_PATH_CONN_HAS_CHUNK_RETX != 0 && !fast_path.chunk_retx.conn_has_flights(core_slot) {
                    fast_path.clear_conn_has_chunk_retx(core_slot);
                    if fast_path.release_unneeded_tail(&mut self.endpoint) {
                        self.endpoint.fast_path_tx_released();
                    }
                }
                if let Some(conn_slot) = conn_slot_opt {
                    // Until the hand-over succeeds, the burst still owns any ACK it has yet to arm.
                    fast_path.mark_burst_conn_done(conn_slot);
                    fast_path.clear_long_read(conn_slot);
                }
                if was_parked {
                    self.endpoint.fast_path_update_window_after_exit(core_slot);
                }
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                if pto_promoted {
                    fast_path.stats.pto_promotions += 1;
                }
                if delack_promoted {
                    fast_path.stats.delack_promotions += 1;
                }
                if rx_injected && let Some(conn_slot) = rx_conn_slot {
                    self.collect_core_events();
                    self.requeue_reader(conn_slot);
                } else if let Some(conn_slot) = conn_slot_opt {
                    self.collect_core_events();
                    let wake = self.connections[conn_slot].value.as_ref().is_some_and(|conn| {
                        self.endpoint
                            .stream_state(conn.core)
                            .is_ok_and(|s| s.readable_bytes() != 0 || crate::read_closed(s.state()))
                    });
                    if wake {
                        self.requeue_reader(conn_slot);
                    }
                }
                (pto_promoted || delack_promoted, closed)
            }
        };

        if let Some(ptb) = self.fast_path.as_deref_mut().unwrap().handoff.take_pending_ptb(core_slot) {
            if closed {
                // The quote belonged to the closed connection. Never look its tuple up again.
                self.drop_ip(ntcp::DropReason::IcmpNoSocket, &ptb.datagram);
            } else {
                // Validate against the current window even if the last ACK arrived on an
                // earlier retry, before a short write can leave a repair using the old MTU.
                self.replay_pending_icmp_ptb(ptb, now);
            }
        }

        // 6. Drain remaining buffered TX (`conn_unsent_tx`, then what is in a slot) in exact FIFO order.
        let has_unsent = self
            .fast_path
            .as_ref()
            .is_some_and(|r| r.conn_has_unsent_tx(core_slot));
        if has_unsent && !self.drain_unsent_tx_to_cold(core_slot) {
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .mark_handoff_pending(core_slot, false, false);
            self.spill_and_record_handoff_blocked(core_slot, now, before, 0);
            return Ok((false, promoted_in_sync));
        }
        if let Some((id, octets, len)) = self.take_tx_slot(core_slot)
            && !self.write_pending_tx_to_cold_or_spill(id, core_slot, &octets[..len])
        {
            return Ok((false, promoted_in_sync));
        }
        // A call such as shutdown_write can return without another drive.
        self.wake_members_for_memory();
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.clear_fast_write_waiting(core_slot);
        }

        let _ = self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .clear_handoff_pending(core_slot);
        self.sync_handoff_wait_state();
        // A writer waits for the handoff as well, so ask once it is through.
        if let Some(conn_slot) = conn_slot_opt
            && self.connections[conn_slot]
                .value
                .as_ref()
                .is_some_and(|c| c.write_waiting.is_some())
            && self.slot_write_waiting_ready(conn_slot)
        {
            self.ready.push(conn_slot);
        }

        Ok((true, promoted_in_sync))
    }

    /// A connection whose flights are all acknowledged may still have octets here that were never sent. If
    /// the stack has no room for them, it stays on the fast path, which sends them from here, or goes back
    /// there if it was parked, or waits parked until it can send. The hand-over stays pending: no write is
    /// taken, and nobody hears of room, before the stack has the connection.
    fn stay_with_unsent(&mut self, core_slot: u32, now: Instant) -> bool {
        // Only the stack can work on a report that the path takes less.
        if self.fast_path.as_ref().is_none_or(|r| !r.conn_has_unsent_tx(core_slot) || r.handoff.has_pending_ptb(core_slot)) {
            return false;
        }
        let _ = self.endpoint.advance_clock(now);
        if self.endpoint.fast_path_slot_hot(core_slot).is_some_and(|hot| hot.neigh_id == FAST_PATH_NONE_U16)
            && self.endpoint.fast_path_slot_sync_pending(core_slot)
            && let Some(core) = self.endpoint.fast_path_connection_id(core_slot)
        {
            let _ = self.prepare_fast_path_egress_for_grad(core, core_slot as usize);
        }
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let idx = core_slot as usize;
        let q = &fast_path.conn_unsent_tx[idx];
        let first = q.spans.front().expect("unsent queue has data").len as usize;
        match self.endpoint.fast_path_stay_with_ranges(core_slot, first, |hot| {
            fast_path.chunk_retx.handoff_storage(core_slot, hot)
        }) {
            ntcp::FastPathUnsent::Leaves => return false,
            ntcp::FastPathUnsent::Stays => {
                fast_path.mark_handoff_pending(core_slot, false, false);
                fast_path.handoff.set_kept(core_slot, true);
                fast_path.wake_unsent(core_slot);
            }
            ntcp::FastPathUnsent::Waits => fast_path.mark_handoff_pending(core_slot, false, false),
        }
        true
    }

    /// `Readable` for data that a hand-over has moved, or can't for now. The caller was told of it
    /// when it came, or by the read that left it. To count it again would keep one awake that writes
    /// and leaves the data: the hand-over is tried again with every write.
    #[cold]
    fn requeue_reader(&mut self, conn_slot: usize) {
        if let Some(conn) = self.connections[conn_slot].value.as_mut() {
            conn.pending_events |= READABLE;
            self.ready.push_as(conn_slot, false);
        }
        self.clear_empty_reader_slot(conn_slot);
    }

    /// The stack can service the flights while an unaccepted suffix waits here.
    /// Each successful PUSH takes a reference to just the accepted prefix.
    #[cold]
    #[inline(never)]
    fn drain_unsent_tx_to_cold(&mut self, core_slot: u32) -> bool {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let idx = core_slot as usize;
        let q = &mut fast_path.conn_unsent_tx[idx];
        let Some(conn) = self.connections.get_mut(q.conn_slot as usize)
            .filter(|s| s.generation == q.generation)
            .and_then(|s| s.value.as_mut())
            .filter(|c| c.core.index() == idx && !c.abort_requested && !c.released)
        else {
            fast_path.discard_unsent_tx_for_core(core_slot, &mut self.endpoint);
            return true;
        };
        while let Some(span) = q.spans.front() {
            let accepted = match self.endpoint.fast_path_inject_unsent_range(
                conn.core, &span.chunk, span.offset, span.len, crate::check_write_state,
            ) {
                Ok(n) => n,
                Err(Error::Tcp(
                    ntcp::EndpointError::Connection(ntcp::Error::WouldBlock | ntcp::Error::NoMemory)
                    | ntcp::EndpointError::FastPathPending,
                )) => 0,
                Err(_) => {
                    fast_path.discard_unsent_tx_for_core(core_slot, &mut self.endpoint);
                    return true;
                }
            };
            if accepted == 0 {
                conn.write_waiting = Some(crate::TxTimestampRequest::default());
                return false;
            }
            q.consume_prefix(self.endpoint.tx_store_mut(), accepted);
            fast_path.unsent_tx_total_bytes -= accepted;
            self.endpoint.fast_path_tx_released();
        }
        fast_path.mark_unsent_empty_if_needed(core_slot, &mut self.endpoint);
        true
    }

    /// Internal: retire any live `FastPathRetxRing` flights and unread fast-RX
    /// frames for `core` into cold `Endpoint` before a slow-path connection
    /// mutation (`try_write`, `close`, `abort`, `shutdown_write`, `set_nodelay`,
    /// `set_send_buffer`, `set_receive_buffer`, `push_turn`).
    ///
    /// Returns `true` when cold `Endpoint` owns all state cleanly, or `false`
    /// when cold handoff is still blocked by memory pressure (caller MUST NOT
    /// append cold bytes or mutate cold state ahead of un-injected fast flights!).
    #[inline]
    pub(crate) fn sync_fast_path_conn_to_cold(&mut self, core: ntcp::ConnectionId) -> bool {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return true;
        };
        if !fast_path.burst_active {
            return true;
        }
        let core_slot = core.index();
        let core_meta = fast_path.core_to_native[core_slot];
        let needs_native_sync = if core_meta.active {
            let conn_slot = core_meta.conn_slot as usize;
            let nmeta = fast_path.native_to_core[conn_slot];
            nmeta.read_cursor_delta != 0
                || nmeta.fast_tx_dirty
                || nmeta.burst_idx != u8::MAX
                || (fast_path.active_fast_rx_live != 0 && fast_path.fast_rx_slots[conn_slot].is_active())
                || (fast_path.pending_fast_rx_count != 0 && fast_path.conn_has_pending_rx(conn_slot))
        } else {
            false
        };
        let needs_tx_or_hot = !fast_path.conn_tx_fifo[core_slot].is_empty()
            || fast_path.conn_has_chunk_retx(core_slot as u32)
            || fast_path.conn_has_pending_tx(core_slot as u32)
            || fast_path.conn_has_unsent_tx(core_slot as u32)
            || fast_path.conn_delack_slot[core_slot] != FAST_PATH_NONE_U16
            || fast_path.is_handoff_pending(core_slot as u32)
            || self
                .endpoint
                .fast_path_slot_hot(core_slot as u32)
                .is_some_and(|hot| hot.fast_ok())
            || self.endpoint.fast_path_slot_sync_pending(core_slot as u32);
        if needs_native_sync || needs_tx_or_hot {
            core::hint::cold_path();
            return self
                .sync_conn_fast_state_to_cold_with_reason(
                    core_slot as u32,
                    self.now,
                    FastPathExitReason::ApiControl,
                )
                .unwrap_or(false);
        }
        true
    }

    /// Internal: drop any active/queued fast-RX state for `conn_slot` (called
    /// on `close` or `abort`), inject any live unacked TX flights so graceful
    /// `close()` preserves in-flight replies, optionally tear down any A6 flow
    /// mark, and invalidate `core`.
    ///
    /// On `abort` (`is_abort == true`), discards unacked fast TX flights cleanly
    /// (RST supersedes stream data). On graceful `close` (`is_abort == false`),
    /// if TX cold handoff is blocked by memory, retains the unacked flights and
    /// `handoff_pending` so `maintain_pass` defers `endpoint.close(core)` until
    /// handoff succeeds.
    #[inline]
    pub(crate) fn clear_fast_path_conn_state(
        &mut self,
        conn_slot: usize,
        core: ntcp::ConnectionId,
        is_abort: bool,
    ) -> bool {
        if self.fast_path.is_none() {
            return true;
        }
        let core_slot = core.index() as u32;
        self.flush_fast_conn_meta(conn_slot);
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            if fast_path.fast_rx_slots[conn_slot].is_active() {
                fast_path.fast_rx_slots[conn_slot].clear();
                fast_path.active_fast_rx_live -= 1;
            }
            let _ = fast_path.clear_conn_pending_rx(conn_slot);
        }
        self.return_unread();
        // `#263` §3.3: release active RX burst mbufs immediately if the last
        // borrowed slot just cleared.
        self.maybe_release_empty_fast_path_rx_burst();

        // `#263` §3.2: graceful close syncs unpushed/in-flight TX to cold BEFORE
        // clearing side-table mappings; abort discards them cleanly.
        let synced = is_abort || self.sync_fast_path_conn_to_cold(core);
        self.set_conn_write_grad_candidate(core_slot as usize, false);
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            if synced {
                fast_path.mark_burst_conn_done(conn_slot);
                let generation = fast_path.native_to_core[conn_slot].generation;
                fast_path.native_to_core[conn_slot].state = FastNativeState::Inactive;
                let cmeta = &mut fast_path.core_to_native[core_slot as usize];
                if cmeta.conn_slot == conn_slot as u32 && cmeta.generation == generation {
                    cmeta.active = false;
                }
                if let Some(entry) = fast_path.conn_egress_epoch.get_mut(core_slot as usize) {
                    *entry = 0;
                }
            }
            if is_abort {
                fast_path.clear_delack_slot(core_slot);
                fast_path.discard_pending_tx_for_core(core_slot, &mut self.endpoint);
                fast_path.discard_chunk_retx_for_core(core_slot, &mut self.endpoint);
                let _ = fast_path.clear_handoff_pending(core_slot);
                if let Some(fifo) = fast_path.conn_tx_fifo.get_mut(core_slot as usize)
                    && !fifo.is_empty()
                    && let Some(ring) = fast_path.retx_ring.as_mut()
                {
                    ring.commit_detach_conn_fifo(fifo);
                }
            }
            fast_path.clear_fast_write_waiting(core_slot);
            if synced
                && let Some(entry) = fast_path.conn_fast_path_flags.get_mut(core_slot as usize)
            {
                *entry = 0;
            }
        }
        if is_abort {
            self.remove_fast_path_flow_mark_for_slot(core_slot);
            self.sync_handoff_wait_state();
        }
        if synced {
            self.invalidate_fast_path_slot(core_slot);
        }
        synced
    }

    /// Outlined fast-to-cold sync guard for cold `try_write` / `push_turn` so
    /// fast-OFF `Engine::write_turn` never inlines `open_core` or `sync_fast_path_conn_to_cold`.
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_fast_path_conn_for_write(&mut self, id: ConnId) -> Result<()> {
        if let Ok(core) = self.open_core(id)
            && !self.sync_fast_path_conn_to_cold(core)
        {
            let c = self.conn_mut(id)?;
            if c.shutdown_requested {
                return Err(crate::write_closed());
            }
            c.write_waiting = Some(crate::TxTimestampRequest::default());
            return Err(Error::WouldBlock(crate::BlockReason::SendBuffer));
        }
        Ok(())
    }

    /// Outlined fast-to-cold sync guard for `Network::push`: honors `Network::push`'s
    /// error contract (`Stopped` / `InvalidHandle` / `TimeWentBackwards` only without
    /// stopping the network) by returning `Ok(Some(PushReport { tx_blocked: true,
    /// more_work: true, .. }))` when transient memory/SendBuffer backpressure blocks
    /// handoff instead of returning `Err(Error::NoMemory)` on a running network (`#312` P0).
    #[cold]
    #[inline(never)]
    pub(crate) fn sync_fast_path_conn_for_push(
        &mut self,
        id: ConnId,
        now: Instant,
    ) -> Result<Option<PushReport>> {
        self.running()?;
        let core = self.open_core(id)?;
        if now < self.now {
            return Err(Error::TimeWentBackwards);
        }
        if !self.sync_fast_path_conn_to_cold(core) {
            return Ok(Some(PushReport {
                transmitted: 0,
                tx_blocked: true,
                more: false,
                more_work: true,
            }));
        }
        Ok(None)
    }

    /// Outlined post-cold-`read_into` / `try_read_frames` fast-path graduation hook.
    #[cold]
    #[inline(never)]
    pub(crate) fn note_read_fast_path_graduation(
        &mut self,
        core: ntcp::ConnectionId,
        unread: bool,
    ) {
        if !unread {
            self.clear_conn_reject_logged(core.index());
        }
        self.maybe_graduate_fast_path(core);
    }

    #[inline(always)]
    fn conn_is_write_open(&self, id: ConnId) -> bool {
        self.connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released)
    }

    /// Counts a refused return: once per episode off the fast path, and again when the reason
    /// changes, so that one reason does not hide the next.
    #[cold]
    #[inline(never)]
    fn record_graduate_reject(
        &mut self,
        core: ntcp::ConnectionId,
        idx: usize,
        reason: FastPathGraduateRejectReason,
    ) {
        let flags = &mut self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[idx];
        let logged = (*flags & FAST_PATH_CONN_REJECT_LOGGED) != 0;
        if logged && self.endpoint.fast_path_last_graduate_reject(core) == Some(reason) {
            return;
        }
        *flags |= FAST_PATH_CONN_REJECT_LOGGED;
        self.endpoint.fast_path_record_graduate_reject(core, reason);
    }

    #[cold]
    #[inline(never)]
    fn prepare_fast_path_egress_for_grad(
        &mut self,
        core: ntcp::ConnectionId,
        idx: usize,
    ) -> Option<u16> {
        if self.host.fast_path_egress_table().is_none() {
            self.fast_path.as_deref_mut().unwrap().bump_egress_epoch();
        }
        self.fast_path.as_deref_mut().unwrap().egress_valid = false;
        let Some(neigh_id) = self
            .host
            .fast_path_prepare_egress(&mut self.endpoint, core, self.now)
        else {
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::EgressPrepareFailed,
            );
            return None;
        };
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.conn_egress_epoch[idx] = fast_path.egress_epoch;
        self.refresh_fast_path_send_cap(core);
        self.take_over_owed_ack(core.index() as u32);
        Some(neigh_id)
    }

    /// If `core_slot` has come to the fast path and owes the ACK that it owed before, that is ours from
    /// here on, like every one of a fast connection, and still due when it was: with the first segment
    /// it is for.
    fn take_over_owed_ack(&mut self, core_slot: u32) {
        if let Some(due_at) = self.endpoint.fast_path_owed_ack_deadline(core_slot) {
            self.fast_path.as_deref_mut().unwrap().arm_delack(core_slot, due_at);
        }
    }

    /// Prepare/graduate an established TCP-eligible connection onto `FAST_PATH_OK`.
    #[cold]
    #[inline(never)]
    pub(crate) fn maybe_graduate_fast_path(&mut self, core: ntcp::ConnectionId) {
        self.maybe_graduate_fast_path_for_write(core, false);
    }

    /// Whether the fast path has a chunk for the next write. No source can tell without giving one, so
    /// this may open it.
    fn fast_path_has_chunk(&mut self, core: ntcp::ConnectionId, idx: usize) -> bool {
        let io = &mut self.io;
        match ChunkUnsentQueue::ensure(&mut self.endpoint, &mut || io.reclaim_transmit(usize::MAX)) {
            Ok(()) => return true,
            Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                self.record_graduate_reject(core, idx, FastPathGraduateRejectReason::MemoryPressureOrResource);
            }
            Err(ChunkAllocError::Io(error)) => self.stop_without_report(error),
        }
        false
    }

    /// `maybe_graduate_fast_path` for a write that `needs_chunk`: only if there is one. That is asked last,
    /// because it may take the chunk from the device.
    #[cold]
    #[inline(never)]
    fn maybe_graduate_fast_path_for_write(&mut self, core: ntcp::ConnectionId, needs_chunk: bool) {
        let Some(fast_path) = self.fast_path.as_ref() else {
            return;
        };
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        let Some(cmeta) = fast_path.core_to_native.get(idx).copied() else {
            return;
        };
        if !cmeta.active {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::InactiveSlot);
            return;
        }
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_ACTIVE {
                self.set_fast_path_active(true);
            }
            // The stack may have brought it back itself, at the end of a read.
            self.take_over_owed_ack(core_slot);
            if self.fast_path.as_ref().unwrap().conn_flow_mark[idx] == 0
                && (self.fast_path.as_ref().unwrap().conn_fast_path_flags[idx] & FAST_PATH_CONN_FLOW_MARK_TRIED) == 0
            {
                self.maybe_install_fast_path_flow_mark(core, core_slot);
            }
            return;
        }
        let connection = self
            .connections
            .get(cmeta.conn_slot as usize)
            .and_then(|s| s.value.as_ref());
        // The fast path would take more writes.
        if connection.is_some_and(|c| c.shutdown_requested) {
            return;
        }
        if connection.is_some_and(|c| c.write_waiting.is_some()) {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::WriteWaiting);
            return;
        }
        if !fast_path.conn_tx_fifo[idx].is_empty()
            || fast_path.conn_has_chunk_retx(core_slot)
            || fast_path.conn_has_unsent_tx(core_slot)
            || fast_path.is_handoff_pending(core_slot)
        {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::PendingFastState);
            return;
        }
        let max_flight_payload = self.endpoint.fast_path_max_flight_payload();
        if self
            .endpoint
            .fast_path_candidate_bounded_quick(core, max_flight_payload)
        {
            if needs_chunk && !self.fast_path_has_chunk(core, idx) {
                return;
            }
            if self.prepare_fast_path_egress_for_grad(core, idx).is_some() {
                if self
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|hot| hot.fast_ok())
                {
                    self.clear_conn_reject_logged(idx);
                    self.set_fast_path_active(true);
                    self.maybe_install_fast_path_flow_mark(core, core_slot);
                } else {
                    self.disarm_unused_egress_if_inactive(core, idx);
                    let reason = self.endpoint.fast_path_diagnose_graduate_reject(core, 0, max_flight_payload, 0, false);
                    self.record_graduate_reject(core, idx, reason);
                }
            }
            return;
        }
        let max_flights = if max_flight_payload <= FAST_PATH_RETX_SLOT_BYTES as u16 {
            let avail = FAST_PATH_RETX_SLOTS
                .saturating_sub(usize::from(fast_path.retx_ring.live_count()))
                .min(FAST_PATH_GRADUATE_MAX_FLIGHTS) as u16;
            if avail == 0 {
                self.endpoint
                    .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::RetxRingFull);
                return;
            }
            avail
        } else {
            FAST_PATH_GRADUATE_MAX_FLIGHTS as u16
        };
        let max_payload_bytes = u32::from(max_flights).saturating_mul(u32::from(max_flight_payload));
        match self.endpoint.fast_path_check_graduation(core, max_flights, max_flight_payload, max_payload_bytes) {
            // Reads take the stack's data first on the fast path. What is unread here is older, as
            // the connection is off it, so a return would swap the two.
            Ok(()) if self.has_pending_fast_rx_slot(cmeta.conn_slot as usize) => {
                self.record_graduate_reject(core, idx, FastPathGraduateRejectReason::PendingFastState);
            }
            Ok(()) => {
                if needs_chunk && !self.fast_path_has_chunk(core, idx) {
                    return;
                }
                self.clear_conn_reject_logged(idx);
                self.try_graduate_with_cold_flights(core);
            }
            Err(reason) => self.record_graduate_reject(core, idx, reason),
        }
    }

    /// Disarm `Endpoint` egress if graduation failed while fast mode has never
    /// been activated (`!self.fast_path_active_flag`), preventing autonomous
    /// `fast_path_try_arm_slot_if_armed` from arming `FAST_PATH_OK` while
    /// `fast_path_active_flag == false`.
    #[cold]
    #[inline(never)]
    fn disarm_unused_egress_if_inactive(&mut self, core: ntcp::ConnectionId, idx: usize) {
        if !self.fast_path_active_flag {
            self.endpoint
                .fast_path_set_egress(core, FAST_PATH_NONE_U16, 0);
            if let Some(fp) = self.fast_path.as_deref_mut()
                && let Some(epoch) = fp.conn_egress_epoch.get_mut(idx)
            {
                *epoch = 0;
            }
        }
    }

    /// Cold-path pipelined graduation: prepares egress, atomically extracts clean
    /// original cold flights via `Endpoint::fast_path_graduate_with_cold_flights`
    /// using persistent scratch buffers (zero per-call `malloc`/`memset`/`free`),
    /// populates `conn_tx_fifo[core_slot]` (leading small scalars `<= 1460 B`)
    /// and/or `chunk_retx` (jumbo scalars and GSO flights with `seg_mss` in strict
    /// `[ring prefix, chunk suffix]` order), and installs any flow mark.
    #[cold]
    #[inline(never)]
    fn try_graduate_with_cold_flights(&mut self, core: ntcp::ConnectionId) {
        let core_slot = core.index() as u32;
        let idx = core_slot as usize;
        let max_flight_payload = self.endpoint.fast_path_max_flight_payload();
        let allow_chunks = max_flight_payload > FAST_PATH_RETX_SLOT_BYTES as u16;

        let flight_cap = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let Ok(run) = fast_path.expand_retx_ring_for(FAST_PATH_GRADUATE_MAX_FLIGHTS) else {
                self.endpoint.fast_path_record_graduate_reject(
                    core,
                    FastPathGraduateRejectReason::MemoryPressureOrResource,
                );
                return;
            };
            if allow_chunks {
                if fast_path
                    .chunk_retx
                    .try_reserve_for_push(fast_path.max_connections, FAST_PATH_GRADUATE_MAX_FLIGHTS)
                    .is_err()
                {
                    self.endpoint.fast_path_record_graduate_reject(
                        core,
                        FastPathGraduateRejectReason::MemoryPressureOrResource,
                    );
                    return;
                }
                FAST_PATH_GRADUATE_MAX_FLIGHTS
            } else {
                run.min(FAST_PATH_GRADUATE_MAX_FLIGHTS)
            }
        };
        if flight_cap == 0 {
            self.endpoint
                .fast_path_record_graduate_reject(core, FastPathGraduateRejectReason::RetxRingFull);
            return;
        }
        let Some(neigh_id) = self.prepare_fast_path_egress_for_grad(core, idx) else {
            return;
        };
        if self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|hot| hot.fast_ok())
        {
            self.set_fast_path_active(true);
            self.maybe_install_fast_path_flow_mark(core, core_slot);
            return;
        }
        let Some(path_mtu_payload) = self
            .host
            .fast_path_egress_table()
            .and_then(|t| t.get(neigh_id))
            .map(|p| p.mtu_payload)
        else {
            self.disarm_unused_egress_if_inactive(core, idx);
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::EgressPrepareFailed,
            );
            return;
        };

        let unacked_bytes = self
            .endpoint
            .send_progress(core)
            .map_or(0, |p| p.queued_end.saturating_sub(p.acknowledged) as usize);
        let max_payload_cap = flight_cap.saturating_mul(usize::from(max_flight_payload));
        let payload_cap = unacked_bytes.min(max_payload_cap);
        let mut out_flights = std::mem::take(&mut self.fast_path.as_deref_mut().unwrap().extract_flights_scratch);
        let mut payload_buf = Vec::new();
        let grow_scratch = |v_len: usize, cap: usize| cap.saturating_sub(v_len);
        let flights_ok = out_flights
            .try_reserve_exact(grow_scratch(out_flights.len(), flight_cap))
            .is_ok();
        let payload_ok = flights_ok
            && scratch_with_room(&mut self.endpoint, &mut payload_buf, payload_cap, ntcp::Endpoint::take_spare);
        // The buffer is charged by now, so the claim asks for the room beside it.
        if !payload_ok || allow_chunks && !self.endpoint.fast_path_claim_return(core) {
            free_scratch(&mut self.endpoint, &mut payload_buf);
            self.fast_path.as_deref_mut().unwrap().extract_flights_scratch = out_flights;
            self.disarm_unused_egress_if_inactive(core, idx);
            self.endpoint.fast_path_record_graduate_reject(
                core,
                FastPathGraduateRejectReason::MemoryPressureOrResource,
            );
            return;
        }
        if out_flights.len() < flight_cap {
            out_flights.resize(flight_cap, FastPathExtractedFlight::default());
        }
        payload_buf.resize(payload_cap, 0u8);

        let count_opt = self.endpoint.fast_path_graduate_with_cold_flights(
            core,
            neigh_id,
            path_mtu_payload,
            max_flight_payload,
            &mut out_flights[..flight_cap],
            &mut payload_buf[..payload_cap],
        );

        let mut graduated = count_opt.is_some();
        let mut device_error = None;
        if let Some(count) = count_opt
            && count != 0
        {
            let slice_seg_mss = |f: &FastPathExtractedFlight| {
                if f.seg_mss != 0 && f.seg_mss < f.payload_len {
                    f.seg_mss
                } else {
                    0
                }
            };
            let mut push_chunk_flight = |io: &mut P,
                                         endpoint: &mut ntcp::Endpoint,
                                         fast_path: &mut FastPathState,
                                         f: &FastPathExtractedFlight,
                                         payload: &[u8],
                                         allow_heap_fallback: bool|
             -> bool {
                let mut reclaim = || io.reclaim_transmit(usize::MAX);
                let spans = match ChunkUnsentQueue::alloc_flight_spans_from_slice(
                    endpoint,
                    payload,
                    allow_heap_fallback,
                    &mut reclaim,
                ) {
                    Ok(spans) => spans,
                    Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => return false,
                    Err(ChunkAllocError::Io(error)) => {
                        device_error = Some(error);
                        return false;
                    }
                };
                let _ = fast_path.chunk_retx.push_flight(
                    core_slot,
                    f.tx_instant,
                    f.seq_start,
                    f.seq_end,
                    u32::from(f.payload_len),
                    slice_seg_mss(f),
                    spans,
                );
                fast_path.set_conn_has_chunk_retx(core_slot);
                true
            };
            let mut used_chunks = false;
            let mut ring_added = false;
            let mut chunk_added = false;
            let mut chunk_exhausted = false;

            for f in &out_flights[..count] {
                let off = f.payload_offset as usize;
                let len = usize::from(f.payload_len);
                let payload = &payload_buf[off..off + len];
                if !used_chunks && slice_seg_mss(f) == 0 && len <= FAST_PATH_RETX_SLOT_BYTES {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                    if ring.next_slot_occupied().is_none() {
                        let _ = ring.alloc_slot_for_conn(
                            &mut fast_path.conn_tx_fifo[idx],
                            core_slot,
                            f.tx_instant,
                            f.seq_start,
                            f.seq_end,
                            payload,
                        );
                        ring_added = true;
                        continue;
                    }
                }
                used_chunks = true;
                if push_chunk_flight(
                    &mut self.io,
                    &mut self.endpoint,
                    self.fast_path.as_deref_mut().unwrap(),
                    f,
                    payload,
                    false,
                ) {
                    chunk_added = true;
                } else {
                    chunk_exhausted = true;
                    break;
                }
            }

            if chunk_exhausted {
                // Roll back partial extraction and attempt clean reinjection into
                // cold TCP so `TxChunkSource` exhaustion never corrupts flights.
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    if ring_added {
                        let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                        ring.commit_detach_conn_fifo(&mut fast_path.conn_tx_fifo[idx]);
                    }
                    if chunk_added {
                        fast_path.discard_chunk_retx_for_core(core_slot, &mut self.endpoint);
                    }
                }
                let mut reinject_buf =
                    [const { core::mem::MaybeUninit::<ntcp::FastPathFlightSlice<'_>>::uninit() };
                        FAST_PATH_GRADUATE_MAX_FLIGHTS];
                for (dst, f) in reinject_buf[..count].iter_mut().zip(&out_flights[..count]) {
                    let off = f.payload_offset as usize;
                    dst.write(ntcp::FastPathFlightSlice {
                        seq_start: f.seq_start,
                        seq_end: f.seq_end,
                        payload: &payload_buf[off..off + usize::from(f.payload_len)],
                        tx_instant: f.tx_instant,
                        seg_mss: slice_seg_mss(f),
                    });
                }
                #[allow(unsafe_code)]
                // SAFETY: `reinject_buf[..count]` was initialized above.
                let reinject: &[ntcp::FastPathFlightSlice<'_>] = unsafe {
                    core::slice::from_raw_parts(
                        reinject_buf.as_ptr().cast::<ntcp::FastPathFlightSlice<'_>>(),
                        count,
                    )
                };
                let before = self.handoff_returns();
                if self.endpoint.fast_path_inject_flights(core_slot, reinject)
                    != ntcp::FastPathInjectOutcome::NoMemory
                {
                    graduated = false;
                } else {
                    // Simultaneous DMA-slab + BufferMemory exhaustion: store retx-only
                    // flights via heap fallback (never submitted to NIC DMA).
                    let mut heap_ok = true;
                    {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        for f in &out_flights[..count] {
                            let off = f.payload_offset as usize;
                            if !push_chunk_flight(
                                &mut self.io,
                                &mut self.endpoint,
                                fast_path,
                                f,
                                &payload_buf[off..off + usize::from(f.payload_len)],
                                true,
                            ) {
                                heap_ok = false;
                                break;
                            }
                        }
                        if heap_ok {
                            fast_path.mark_handoff_pending(core_slot, false, false);
                        } else {
                            fast_path.discard_chunk_retx_for_core(core_slot, &mut self.endpoint);
                        }
                    }
                    if heap_ok {
                        let copied = self.handoff_copied_bytes(core_slot);
                        self.record_handoff_blocked(self.now, before, copied);
                    } else {
                        // True host-heap OOM alongside DMA-slab + BufferMemory exhaustion:
                        // abort this connection cleanly instead of panicking or leaving
                        // unbacked `has_flight` metadata.
                        graduated = false;
                        self.endpoint.fast_path_record_graduate_reject(
                            core,
                            FastPathGraduateRejectReason::MemoryPressureOrResource,
                        );
                        if let Some(conn_slot) = self.connection_slot(core) {
                            let _ = self.clear_fast_path_conn_state(conn_slot, core, true);
                        } else {
                            self.invalidate_fast_path_slot(core_slot);
                        }
                        let _ = self.endpoint.abort(core);
                    }
                }
            }
        }
        free_scratch(&mut self.endpoint, &mut payload_buf);
        self.fast_path.as_deref_mut().unwrap().extract_flights_scratch = out_flights;
        if graduated {
            self.set_fast_path_active(true);
            self.maybe_install_fast_path_flow_mark(core, core_slot);
            self.take_over_owed_ack(core_slot);
            if self.endpoint.fast_path_unread(core_slot) != 0 {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let conn_slot = fast_path.core_to_native[idx].conn_slot as usize;
                debug_assert!(!fast_path.conn_has_pending_rx(conn_slot), "maybe_graduate_fast_path refuses this");
                fast_path.mark_long_read(conn_slot);
                fast_path.pending_fast_rx[conn_slot].ack_waits = self.endpoint.fast_path_read_calls_for_ack(core_slot);
            }
        } else {
            self.disarm_unused_egress_if_inactive(core, idx);
        }
        // What was claimed for the flights and isn't used.
        self.wake_members_for_memory();
        if let Some(error) = device_error {
            self.stop_without_report(error);
        }
    }

    /// Internal: settle any previous RPC RX burst or coalesced/staged fast-TX
    /// at the beginning of `Network::drive(now, budget)` (after `advance_time`
    /// and `tx_epoch += 1`).
    ///
    /// When `fast_path.enabled == true`, keeps all healthy `FAST_PATH_OK` connections
    /// hot on the fast path (transparently served by `drive_rx_burst_fast_path`).
    /// Only when `fast_path.enabled == false` with lingering state (`burst_active`)
    /// does `receive_budget != 0` retire remaining fast connections to cold.
    ///
    /// Returns `(wire_segments, backend_submissions)` transmitted during this
    /// settle pass (`wire_segments` were already counted in `self.counters.transmitted`;
    /// caller adds `wire_segments` to `DriveReport.transmitted` without
    /// double-counting `self.counters` and charges `backend_submissions` against
    /// `WorkBudget::transmit`).
    #[inline(always)]
    pub(crate) fn prepare_drive_fast_path(
        &mut self,
        receive_budget: usize,
        transmit_budget: usize,
        tx_blocked: &mut bool,
    ) -> Result<(usize, usize)> {
        let needs_settle = self.fast_path.as_ref().is_some_and(|r| {
            r.active_rx_burst_len != 0
                || r.active_fast_rx_count != 0
                || r.pending_tx_live != 0
                || !r.pending_imm_acks.is_empty()
                || r.tx_staged_since_flush != 0
                || r.tx_packet_staged != 0
                || r.egress_valid
        });
        if !needs_settle {
            return Ok((0, 0));
        }
        self.prepare_drive_fast_path_active(receive_budget, transmit_budget, tx_blocked)
    }

    #[inline(never)]
    fn prepare_drive_fast_path_active(
        &mut self,
        _receive_budget: usize,
        transmit_budget: usize,
        tx_blocked: &mut bool,
    ) -> Result<(usize, usize)> {
        let tx_before = self.counters.transmitted;
        let mut subs = 0usize;
        if self.has_active_fast_path_rx_burst() {
            subs += self.finish_fast_path_rx_burst_budgeted(transmit_budget, tx_blocked)?;
        } else if transmit_budget != 0 {
            subs += self.flush_pending_fast_path_tx_budgeted(transmit_budget)?;
            let rem = transmit_budget.saturating_sub(subs);
            if rem != 0
                && self
                    .fast_path
                    .as_ref()
                    .is_some_and(|r| !r.pending_imm_acks.is_empty())
            {
                subs += self.drain_pending_imm_acks_budgeted(rem, tx_blocked)?;
            }
            let _ = self.flush_fast_path_staged_only()?;
        }
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.egress_valid = false;
        let segs = (self.counters.transmitted - tx_before) as usize;
        Ok((segs, subs))
    }

    /// Internal: earliest fast-path timer deadline (delayed ACK, active-burst
    /// unreplied delayed ACK, TX PTO, or general pacing) for `Network::timer_deadline()`.
    /// Returns `None` immediately when `!burst_active`.
    #[inline]
    pub(crate) fn fast_path_timer_deadline(&self) -> Option<Instant> {
        if !self.fast_path_active_flag {
            return None;
        }
        let fast_path = self.fast_path.as_ref()?;
        if !fast_path.pending_imm_acks.is_empty() {
            return Some(self.now);
        }
        let mut best = fast_path.delack_ring.earliest_deadline();
        if let Some(burst_delack) = self.fast_path_active_burst_delack_deadline(fast_path) {
            best = Some(best.map_or(burst_delack, |b| b.min(burst_delack)));
        }
        if let Some(pto) = self.endpoint.fast_path_next_pto_deadline() {
            best = Some(best.map_or(pto, |b| b.min(pto)));
        }
        if !fast_path.unsent_tx_conns.is_empty() && self.endpoint.fast_path_has_pacing() {
            for core_slot in fast_path.unsent_tx_conns.iter() {
                if let UnsentTxStatus::PacedUntil(dl) =
                    self.fast_path_unsent_conn_status(fast_path, core_slot, self.now)
                {
                    best = Some(best.map_or(dl, |b| b.min(dl)));
                }
            }
        }
        if !fast_path.handoff.is_empty()
            && let Some(retry_at) = fast_path.handoff_retry_at
        {
            best = Some(best.map_or(retry_at, |b| b.min(retry_at)));
        }
        best
    }

    #[inline]
    fn fast_path_active_burst_delack_deadline(&self, fast_path: &FastPathState) -> Option<Instant> {
        let count = fast_path.active_fast_rx_count;
        if count == 0 {
            return None;
        }
        if (fast_path.burst_immediate_ack_mask & !fast_path.burst_replied_mask) != 0 {
            return Some(self.now);
        }
        let full_mask = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        let mut unreplied = full_mask & !fast_path.burst_replied_mask;
        if unreplied == 0 {
            return None;
        }
        let rx_instant = fast_path.burst_now_instant;
        let mut best: Option<Instant> = None;
        while unreplied != 0 {
            let idx = unreplied.trailing_zeros() as usize;
            unreplied &= unreplied - 1;
            let core_slot = fast_path.active_fast_rx[idx].core_slot;
            if !fast_path.core_to_native[core_slot as usize].active {
                continue;
            }
            let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else {
                continue;
            };
            if !hot.fast_ok() && !self.endpoint.fast_path_slot_sync_pending(core_slot) {
                continue;
            }
            let delay_ticks = self
                .endpoint
                .fast_path_delayed_ack_ticks_for_hot(core_slot, hot.hot_flags);
            let due_at = rx_instant.saturating_add(delay_ticks);
            best = Some(best.map_or(due_at, |b| b.min(due_at)));
        }
        best
    }

    /// Queues the ACKs whose delay has run out in `pending_imm_acks`; their connections stay fast.
    /// The drain also handles connections the stack has parked.
    #[cold]
    #[inline(never)]
    fn queue_due_fast_path_delacks(&mut self, now: Instant) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let Some(ring) = fast_path.delack_ring.as_mut() else {
            return;
        };
        for _ in 0..MAX_DUE_DELACKS_PER_DRIVE {
            let Some((core_slot, dslot)) = ring.pop_due(now) else {
                break;
            };
            if let Some(entry) = fast_path.conn_delack_slot.get_mut(core_slot as usize)
                && *entry == dslot
            {
                *entry = FAST_PATH_NONE_U16;
            }
            let expired = self.endpoint.fast_path_expire_delayed_ack(core_slot);
            fast_path.stats.delack_promotions += u64::from(expired);
            if expired || self.endpoint.fast_path_slot_sync_pending(core_slot) {
                queue_fast_ack(&mut fast_path.pending_imm_acks, core_slot);
            }
        }
    }

    /// Inline 1-byte guard for `Network::drive_inner`: whether `drive_due_fast_path_delacks` has
    /// anything to do.
    #[inline(always)]
    pub(crate) fn has_due_fast_path_delacks(&self, now: Instant) -> bool {
        self.fast_path_active_flag && self.has_due_fast_path_delacks_active(now)
    }

    #[inline(never)]
    fn has_due_fast_path_delacks_active(&self, now: Instant) -> bool {
        self.fast_path
            .as_ref()
            .is_some_and(|r| !r.handoff.is_empty() || r.delack_ring.has_due(now))
    }

    /// Retries memory-blocked handoffs and sends due delayed ACKs within `max_tx`. Returns
    /// `(segments, submissions)`.
    #[cold]
    #[inline(never)]
    pub(crate) fn drive_due_fast_path_delacks(
        &mut self,
        now: Instant,
        max_tx: usize,
        tx_blocked: &mut bool,
    ) -> Result<(usize, usize)> {
        if self.fast_path_has_handoff_pending() {
            let _ = self.retry_pending_fast_path_handoffs(now, false);
        }
        if !self.fast_path.as_ref().is_some_and(|r| r.delack_ring.has_due(now)) {
            return Ok((0, 0));
        }
        self.queue_due_fast_path_delacks(now);
        let before = self.counters.transmitted;
        let subs = self.drain_pending_imm_acks_budgeted(max_tx, tx_blocked)?;
        self.fast_path.as_deref_mut().unwrap().egress_valid = false;
        Ok(((self.counters.transmitted - before) as usize, subs))
    }

    /// Inline guard for `Network::drive_inner`: hands the connections whose PTO (RFC 8985
    /// section 7.2) or RTO (RFC 6298 section 5.3) is due to the cold path, which sends the probe or
    /// the retransmission, and returns whether any went. Runs AFTER `drive_receive`, so that
    /// incoming ACKs retire their flights first.
    #[inline(always)]
    pub(crate) fn drive_promote_due_fast_path_pto(&mut self, now: Instant) -> bool {
        self.fast_path_active_flag
            && self.endpoint.fast_path_pto_timer_is_up(now)
            && self.promote_due_fast_path_ptos(now)
    }

    /// What is due beyond `MAX_TIMEOUT_PROMOTIONS_PER_BURST` stays due for the next drive.
    #[cold]
    #[inline(never)]
    fn promote_due_fast_path_ptos(&mut self, now: Instant) -> bool {
        let mut promoted = false;
        for _ in 0..MAX_TIMEOUT_PROMOTIONS_PER_BURST {
            let Some(core_slot) = self.endpoint.fast_path_due_pto(now) else {
                break;
            };
            match self.sync_conn_fast_state_and_promote_timeout(core_slot, now) {
                Ok(went) => promoted |= went,
                Err(_) => return false,
            }
        }
        promoted
    }

    /// Internal: release any active RX burst and remove installed hardware
    /// `rte_flow` MARK rules on `Network::drop`.
    pub(crate) fn drop_fast_path(&mut self) {
        if let Some(flows) = &self.flows {
            flows.set_handoff_memory_waiting(false);
        }
        let mut had_burst = false;
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            if fast_path.flow_marks_live != 0 {
                for entry in &mut fast_path.conn_flow_mark {
                    let handle = std::mem::take(entry);
                    if handle != 0 {
                        self.io.remove_fast_path_flow_mark(handle);
                    }
                }
                fast_path.flow_marks_live = 0;
            }
            fast_path.clear_all_pending_tx();
            fast_path.release_all_chunks(self.endpoint.tx_store_mut());
            if fast_path.pending_fast_rx_count != 0 {
                for conn_slot in 0..fast_path.pending_fast_rx.len() {
                    if fast_path.conn_has_pending_rx(conn_slot)
                        || fast_path.pending_fast_rx[conn_slot].long_read
                        || fast_path.pending_fast_rx[conn_slot].charged != 0
                    {
                        let _ = fast_path.clear_conn_pending_rx(conn_slot);
                    }
                    if fast_path.pending_fast_rx_count == 0 {
                        break;
                    }
                }
            }
            had_burst = fast_path.active_rx_burst_len != 0 || fast_path.active_fast_rx_count != 0;
            let burst_len = fast_path.take_and_reset_active_rx_burst();
            if burst_len != 0 {
                self.io.release_rx_burst(burst_len);
            }
        }
        if had_burst {
            self.endpoint.fast_path_set_promise(0);
        }
        self.return_unread();
    }

    /// Promote a full active `FastRxSlot` out of the active RX burst into an
    /// owned payload-trimmed [`RxFrame`]. The caller owns burst cleanup on error:
    /// it may still have charges to settle before the device gets the slots back.
    #[inline]
    fn promote_fast_rx_slot_frame(&mut self, slot: FastRxSlot) -> Result<RxFrame> {
        let payload_len = usize::from(slot.payload_len);
        let payload_off = usize::from(slot.frame_payload_off);
        let promoted = if self.reserve_burst_frame() { self.io.promote_rx_slot(slot.slot_token) } else { Ok(None) };
        match promoted {
            Ok(Some(mut promoted)) => {
                if payload_off + payload_len <= promoted.len() {
                    promoted.advance(payload_off);
                    promoted.truncate(payload_len);
                    Ok(promoted)
                } else {
                    // Ownership already transferred out of the burst slot:
                    // never dereference `slot.payload_ptr` (it would UAF the
                    // freed mbuf once `promoted` drops).
                    Err(self.stop_with_error(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "promoted fast RX frame shorter than recorded payload range",
                    )))
                }
            }
            Ok(None) => {
                #[allow(unsafe_code)]
                // SAFETY: `slot.payload_ptr` is valid inside the active burst
                // because the backend still owns the slot.
                // What was promised for the segment pays for the copy.
                let bytes = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                Ok(RxFrame::copy_from_slice(bytes))
            }
            Err(error) => Err(self.stop_with_error(error)),
        }
    }

    /// `materialize_small_rx_front`, with the room for the frame taken first. A small request takes none until
    /// then. It is the oldest unread segment of its connection, and so the one that has a reserve.
    #[cold]
    #[inline(never)]
    fn small_rx_to_frame(&mut self, conn_slot: usize) -> bool {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let entry = fast_path.small_rx[conn_slot];
        if !entry.is_active() || entry.len() == 0 {
            return fast_path.materialize_small_rx_front(conn_slot);
        }
        let charge = entry.len() + ntcp::FAST_PATH_RX_ENTRY_TRUESIZE;
        let Some(taken) = self.endpoint.take_first(charge) else { return false };
        let done = fast_path.materialize_small_rx_front(conn_slot);
        let new = if done { charge } else { 0 };
        fast_path.pending_fast_rx[conn_slot].charged += new;
        self.endpoint.settle(taken, 0, new);
        done
    }

    /// Tells the budget what `conn_slot` holds unread here by now. What a burst brings is told at its
    /// end, once for all of its connections; this is for what is read, and for the rest of a frame.
    #[inline]
    fn settle_unread(&mut self, conn_slot: usize) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let queue = &mut fast_path.pending_fast_rx[conn_slot];
        let memory = queue.memory();
        if memory != queue.charged {
            self.endpoint.fast_path_charge_unread(core::mem::replace(&mut queue.charged, memory), memory);
        }
    }

    /// Gives back what was charged for the unread data of connections that are gone.
    pub(crate) fn return_unread(&mut self) {
        if let Some(fast_path) = self.fast_path.as_deref_mut() && fast_path.unread_returned != 0 {
            self.endpoint.fast_path_charge_unread(core::mem::take(&mut fast_path.unread_returned), 0);
        }
    }

    /// Internal: drain any active/queued fast-RX bytes for `(conn_slot, generation)`
    /// into `out`, returning the number of bytes copied (0 if none). Called by `read_into`
    /// so `try_read` / `try_read_len` stay 100% consistent with fast RX.
    #[inline(always)]
    pub(crate) fn read_fast_path_rx_prefix(
        &mut self,
        conn_slot: usize,
        generation: u64,
        out: &mut [u8],
    ) -> usize {
        if !self.has_any_fast_path_rx() || out.is_empty() {
            return 0;
        }
        self.try_read_fast_rx_slot(conn_slot, generation, out).unwrap_or(0)
    }

    /// Internal: pop one owned payload-trimmed [`RxFrame`] from `pending_fast_rx`
    /// or promote the active `fast_rx_slots[conn_slot]` without copying its payload
    /// into a user buffer (used by [`Network::try_read_frames`]).
    #[inline(always)]
    pub(crate) fn take_fast_path_rx_frame(
        &mut self,
        conn_slot: usize,
        generation: u64,
    ) -> Result<Option<RxFrame>> {
        if !self.has_any_fast_path_rx() {
            return Ok(None);
        }
        let Some(fast_path) = self.fast_path.as_deref_mut() else {
            return Ok(None);
        };
        let Some(meta) = fast_path.native_to_core.get_mut(conn_slot) else {
            return Ok(None);
        };
        if !meta.active() || meta.generation != generation {
            return Ok(None);
        }
        if fast_path.pending_fast_rx_count != 0 {
            if fast_path.pending_fast_rx[conn_slot].long_read {
                core::hint::cold_path();
                return self.take_fast_path_rx_frame_long(conn_slot, generation);
            }
            let small = fast_path.small_rx[conn_slot];
            if small.is_active() {
                let bytes = fast_path.small_rx_pool.slice(small.pool_slot, small.off, small.end);
                let frame = self.endpoint.fast_path_copy_rx_frame(bytes);
                fast_path.small_rx[conn_slot] = SmallRxEntry::default();
                fast_path.small_rx_pool.push(small.pool_slot);
                let queue = &fast_path.pending_fast_rx[conn_slot];
                let (last, ack_waits) = (queue.is_empty(), queue.ack_waits);
                fast_path.pending_fast_rx_count -= usize::from(last);
                meta.read_cursor_delta += frame.len() as u64;
                if last && ack_waits {
                    self.ack_after_read(conn_slot);
                }
                self.clear_empty_reader_slot(conn_slot);
                return Ok(Some(frame));
            }
            if let Some(frame) = fast_path.pending_fast_rx[conn_slot].pop_front() {
                let queue = &fast_path.pending_fast_rx[conn_slot];
                let (last, ack_waits) = (queue.is_empty(), queue.ack_waits);
                fast_path.pending_fast_rx_count -= usize::from(last);
                meta.read_cursor_delta += frame.len() as u64;
                if last && ack_waits {
                    self.ack_after_read(conn_slot);
                }
                self.settle_unread(conn_slot);
                self.clear_empty_reader_slot(conn_slot);
                return Ok(Some(frame));
            }
        }
        let slot = fast_path.fast_rx_slots[conn_slot];
        if !slot.is_active() || slot.generation != generation {
            return Ok(None);
        }
        fast_path.fast_rx_slots[conn_slot].clear();
        fast_path.active_fast_rx_live -= 1;
        let frame = self.promote_fast_rx_slot_frame(slot)
            .inspect_err(|_| self.abort_unsettled_fast_path_rx_burst())?;
        // `#263` §3.3: release active RX burst mbufs immediately once the last
        // borrowed slot is promoted/copied out of the burst.
        self.maybe_release_empty_fast_path_rx_burst();
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.native_to_core[conn_slot].read_cursor_delta += frame.len() as u64;
        }
        self.clear_empty_reader_slot(conn_slot);
        Ok(Some(frame))
    }

    #[cold]
    #[inline(never)]
    fn take_fast_path_rx_frame_long(
        &mut self,
        conn_slot: usize,
        generation: u64,
    ) -> Result<Option<RxFrame>> {
        let mut frame = [None];
        self.read_stack_unread(conn_slot, |endpoint, core_slot| {
            endpoint.fast_path_read_unread_frames(core_slot, &mut frame).1
        });
        let [mut frame] = frame;
        if frame.is_none() {
            self.fast_path.as_deref_mut().unwrap().clear_long_read(conn_slot);
            frame = self.take_fast_path_rx_frame(conn_slot, generation)?;
        }
        self.finish_long_read(conn_slot, generation);
        if frame.is_some() {
            self.ack_after_marked_read(conn_slot);
        }
        Ok(frame)
    }

    /// The ordinary read of a marked connection whose unread data, if any, is still in the burst.
    #[cold]
    #[inline(never)]
    fn try_read_fast_rx_marked(
        &mut self,
        conn_slot: usize,
        generation: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        self.fast_path.as_deref_mut().unwrap().clear_long_read(conn_slot);
        let read = self.try_read_fast_rx_slot(conn_slot, generation, out);
        if self.has_pending_fast_rx_slot(conn_slot) {
            self.fast_path.as_deref_mut().unwrap().mark_long_read(conn_slot);
        }
        if read.is_some() {
            self.ack_after_marked_read(conn_slot);
        }
        read
    }

    /// `ack_after_read` for a read that took something, if that was the last octet here and in the stack.
    fn ack_after_marked_read(&mut self, conn_slot: usize) {
        if self.fast_path.as_deref().unwrap().pending_fast_rx[conn_slot].ack_waits && !self.has_pending_fast_rx_slot(conn_slot) {
            self.ack_after_read(conn_slot);
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn try_read_fast_rx_long(
        &mut self,
        conn_slot: usize,
        generation: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        let mut copied = self.read_stack_unread(conn_slot, |endpoint, core_slot| {
            endpoint.fast_path_read_unread(core_slot, out)
        });
        if copied < out.len() {
            self.fast_path.as_deref_mut().unwrap().clear_long_read(conn_slot);
            copied += self.try_read_fast_rx_slot(conn_slot, generation, &mut out[copied..]).unwrap_or(0);
        }
        self.finish_long_read(conn_slot, generation);
        if copied != 0 {
            self.ack_after_marked_read(conn_slot);
        }
        (copied != 0).then_some(copied)
    }

    /// Takes what `read` reads of the stack's unread data; gives its octets.
    fn read_stack_unread(
        &mut self,
        conn_slot: usize,
        read: impl FnOnce(&mut ntcp::Endpoint, u32) -> usize,
    ) -> usize {
        let meta = &mut self.fast_path.as_deref_mut().unwrap().native_to_core[conn_slot];
        let copied = read(&mut self.endpoint, meta.core_slot);
        meta.read_cursor_delta += copied as u64;
        self.clear_empty_reader_slot(conn_slot);
        copied
    }

    /// Queues the window update this read calls for. What is still unread marks the connection again.
    fn finish_long_read(&mut self, conn_slot: usize, generation: u64) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let core_slot = fast_path.native_to_core[conn_slot].core_slot;
        fast_path.clear_long_read(conn_slot);
        if self.endpoint.fast_path_unread(core_slot) != 0 {
            fast_path.mark_long_read(conn_slot);
        }
        // Off the fast path the stack decides, once the drain has handed over what is still unread.
        if self.endpoint.fast_path_slot_hot_if_ok(core_slot).is_none()
            || self.fast_path_window_update_due(conn_slot, core_slot, generation)
        {
            queue_fast_ack(&mut self.fast_path.as_deref_mut().unwrap().pending_imm_acks, core_slot);
        }
    }

    fn fast_path_window_update_due(&mut self, conn_slot: usize, core_slot: u32, generation: u64) -> bool {
        let (truesize, segs) = self.fast_path_unread_rx_accounting(conn_slot, generation);
        self.endpoint.fast_path_window_update_due(core_slot, truesize, segs)
    }

    #[cold]
    #[inline(never)]
    fn validate_rx_eth_ipv4_tcp_sw_l4_cold<'a>(
        frame: &'a [u8],
        local_mac: [u8; 6],
        local_ipv4_be: u32,
        l3_good: bool,
    ) -> Option<FastPathRxL2L3<'a>> {
        validate_rx_eth_ipv4_tcp_sw_l4(frame, local_mac, local_ipv4_be, l3_good, false)
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn write_active_fast_rx_slot(
        fp: &mut FastPathState,
        conn_slot: usize,
        core_slot: u32,
        generation: u64,
        slot: RxBurstSlot,
        payload_offset: u16,
        payload_len: u16,
        need_immediate_ack: bool,
    ) {
        let frame_payload_off = FAST_PATH_ETH_IPV4_LEN + usize::from(payload_offset);
        debug_assert!(frame_payload_off + usize::from(payload_len) <= usize::from(slot.len));
        fp.fast_rx_slots[conn_slot] = FastRxSlot {
            payload_ptr: slot.data.wrapping_add(frame_payload_off),
            generation,
            slot_token: slot.slot_token,
            payload_len,
            frame_payload_off: frame_payload_off as u16,
        };
        fp.active_fast_rx_live += 1;
        #[cfg(feature = "arrival-log")]
        {
            fp.data_frames += 1;
        }
        let existing_bidx = fp.native_to_core[conn_slot].burst_idx;
        let bidx = if existing_bidx == u8::MAX {
            let b = fp.active_fast_rx_count;
            fp.active_fast_rx[b] = ActiveFastRx {
                conn_slot: conn_slot as u32,
                core_slot,
            };
            fp.native_to_core[conn_slot].burst_idx = b as u8;
            fp.active_fast_rx_count = b + 1;
            b
        } else {
            usize::from(existing_bidx)
        };
        if need_immediate_ack {
            fp.burst_immediate_ack_mask |= 1u64 << bidx;
        }
    }

    /// Out-of-line RX fast-path fallback handler (`queue_full` and
    /// `FastPathPipeRxOutcome::SlowPath`), preserving `T0-1` (`625be82d`)
    /// `SlotNotFast` noise suppression. Returns `Ok(true)` when the packet
    /// must be skipped because fast state remains unsynced (aborted sync),
    /// or `Ok(false)` to fall through to slow ingress.
    #[cold]
    #[inline(never)]
    fn handle_rx_fast_fallback_cold(
        &mut self,
        core_slot: u32,
        reason: FastPathRxFallbackReason,
        now: Instant,
        slot: &RxBurstSlot,
    ) -> Result<bool> {
        let needs_sync = reason != FastPathRxFallbackReason::SlotNotFast
            || self.fast_path_state_unsynced(core_slot)
            || self.fast_path.as_ref().is_some_and(|r| {
                r.is_handoff_pending(core_slot) || r.conn_has_unsent_tx(core_slot)
            });
        if needs_sync {
            self.fast_path.as_deref_mut().unwrap().stats.rx_fallbacks[reason.index()] += 1;
            let synced = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::RxFallback,
            )?;
            if !synced && self.fast_path_keeps_from_stack(core_slot) {
                // Made here, not in the loop, which would have to keep it for every packet.
                #[allow(unsafe_code)]
                // SAFETY: the caller has just read the frame from this slot of the active burst.
                let frame = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                #[cfg(feature = "arrival-log")]
                self.arrival_refused(frame, self.arrival_slot_stamp(slot));
                self.drop_received(ntcp::DropReason::FastPathSyncPending, frame);
                self.take_ack_for_parked(core_slot, frame.get(14..).unwrap_or_default());
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Appends what waits here for `conn_slot`'s application to the stack's queue, and says whether
    /// the connection stays on the fast path, with room for more.
    #[cold]
    #[inline(never)]
    fn append_unread_to_stack(&mut self, core_slot: u32, conn_slot: usize, now: Instant) -> Result<bool> {
        if !self.endpoint.fast_path_slot_hot(core_slot).is_some_and(|hot| hot.fast_ok()) {
            return Ok(false);
        }
        self.move_active_fast_rx_to_pending(conn_slot)?;
        if !self.small_rx_to_frame(conn_slot) {
            return Ok(false);
        }
        self.settle_unread(conn_slot);
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let mut frames = fast_path.pending_fast_rx[conn_slot].drain_to_options();
        let charged = core::mem::take(&mut fast_path.pending_fast_rx[conn_slot].charged);
        let outcome = self.endpoint.fast_path_inject_unread_rx_batch(core_slot, &mut frames, charged, now);
        if outcome == FastPathInjectOutcome::NoMemory {
            fast_path.pending_fast_rx[conn_slot].restore_from_options(frames);
            fast_path.pending_fast_rx[conn_slot].charged = charged;
            return Ok(false);
        }
        fast_path.mark_long_read(conn_slot);
        fast_path.pending_fast_rx_count -= 1;
        Ok(self.endpoint.fast_path_keeps_unread(core_slot))
    }

    #[inline(always)]
    fn begin_fast_path_rx_burst(&mut self, now: Instant, received: usize) -> u32 {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let egress_ok = self.host.fast_path_egress_table().is_some();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if !egress_ok && fast_path.egress_valid {
            fast_path.bump_egress_epoch();
        }
        fast_path.egress_valid = egress_ok;
        if received != 0 {
            fast_path.active_rx_burst_len = received;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.burst_now_instant = now;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            fast_path.in_rx_burst_loop = true;
        }
        let us = fast_path.cached_now_us(now, timebase);
        let _ = fast_path.cached_ts_tick(now, timebase, granularity);
        us
    }

    #[inline(always)]
    fn drive_rx_burst_core(
        &mut self,
        slots: &[RxBurstSlot],
        now: Instant,
        now_us: u32,
    ) -> (usize, Result<()>) {
        let received = slots.len();
        let Link::Ethernet { local_mac, .. } = self.config.link else {
            unreachable!("fast path requires Ethernet link")
        };
        let IpAddr::V4(local_ipv4) = self.config.local_address else {
            unreachable!("fast path requires IPv4 address")
        };
        let local_ipv4_be = u32::from_ne_bytes(local_ipv4.octets());

        // Prefetch CL1 (data+64) and CL2 (data+128) for the leading slots so
        // 1..2-packet bursts also have payload lines resident before `try_read`,
        // plus `HotFastPathConn` + `core_to_native` for FDIR-tagged `slots[0]`.
        if let Some(s0) = slots.first()
            && !s0.data.is_null()
        {
            if s0.fdir_mark != 0 {
                let s0_slot = s0.fdir_mark - 1;
                self.endpoint.fast_path_prefetch_hot(s0_slot);
                if let Some(meta) = self
                    .fast_path
                    .as_ref()
                    .unwrap()
                    .core_to_native
                    .get(s0_slot as usize)
                {
                    prefetch_t0(meta);
                }
            }
            let len = usize::from(s0.len);
            if len > 64 {
                prefetch_t0(s0.data.wrapping_add(64));
                if len > 128 {
                    prefetch_t0(s0.data.wrapping_add(128));
                }
            }
        }
        if let Some(s1) = slots.get(1)
            && !s1.data.is_null()
        {
            let len = usize::from(s1.len);
            if len > 64 {
                prefetch_t0(s1.data.wrapping_add(64));
                if len > 128 {
                    prefetch_t0(s1.data.wrapping_add(128));
                }
            }
        }

        // One look for the whole burst. Only if it doesn't fit, each segment with data asks, before it
        // is accepted: what is acknowledged is never dropped.
        let each = self.fast_path.as_ref().unwrap().rx_frame_charge as usize;
        let mut taken_bytes = 0usize;
        let mut fits = self.endpoint.fast_path_promise(received * each);
        let mut staged_idx: usize = usize::MAX;
        let mut staged_key = FastPathDemuxKey::default();
        let mut staged_core_slot: Option<u32> = None;
        let mut empty_reader_slot = self.empty_reader.map_or(usize::MAX, |id| id.slot);

        let mut i = 0usize;
        while i < received {
            // Stage 2 (`i + 2`): non-blocking prefetch of packet header + payload lines.
            if i + 2 < received {
                let ahead = slots[i + 2];
                if !ahead.data.is_null() {
                    prefetch_t0(ahead.data);
                    let ahead_len = usize::from(ahead.len);
                    if ahead_len > 64 {
                        prefetch_t0(ahead.data.wrapping_add(64));
                        if ahead_len > 128 {
                            prefetch_t0(ahead.data.wrapping_add(128));
                        }
                    }
                }
            }

            // Stage 0 (`i`): validate L2/L3/L4 first, then reuse staged SW demux
            // result when `staged_idx == i` (eliminates duplicate `mix128` hash).
            let slot = slots[i];
            let mut rx_classified = false;
            if !slot.data.is_null() && slot.len >= (FAST_PATH_ETH_IPV4_LEN + 20) as u16 {
                #[allow(unsafe_code)]
                // SAFETY: `receive_rx_burst` guarantees `slot.data` has `slot.len` initialized bytes until release/promote.
                let frame = unsafe { core::slice::from_raw_parts(slot.data, usize::from(slot.len)) };
                let l2l3_opt = if slot.l4_good {
                    validate_rx_eth_ipv4_tcp(frame, local_mac, local_ipv4_be, slot.l3_good, true)
                } else {
                    Self::validate_rx_eth_ipv4_tcp_sw_l4_cold(
                        frame,
                        local_mac,
                        local_ipv4_be,
                        slot.l3_good,
                    )
                };
                if let Some(l2l3) = l2l3_opt {
                    debug_assert!(l2l3.tcp_bytes.len() >= 20);
                    let (key, core_slot_opt) = if staged_idx == i {
                        #[cfg(debug_assertions)]
                        {
                            debug_assert_eq!(slot.fdir_mark, 0);
                            let expected_key = FastPathDemuxKey {
                                peer_ipv4_be: l2l3.peer_ipv4_be,
                                wire_ports: u32::from_be_bytes(
                                    l2l3.tcp_bytes[0..4].try_into().unwrap(),
                                )
                                .rotate_left(16),
                            };
                            debug_assert_eq!(staged_key, expected_key);
                            let expected_cs = self.endpoint.fast_path_demux_lookup(
                                slot.fdir_mark,
                                slot.rss_hash,
                                expected_key,
                            );
                            debug_assert_eq!(staged_core_slot, expected_cs);
                        }
                        (staged_key, staged_core_slot)
                    } else {
                        let wire_ports =
                            u32::from_be_bytes(l2l3.tcp_bytes[0..4].try_into().unwrap())
                                .rotate_left(16);
                        let key = FastPathDemuxKey { peer_ipv4_be: l2l3.peer_ipv4_be, wire_ports };
                        let cs = self
                            .endpoint
                            .fast_path_demux_lookup(slot.fdir_mark, slot.rss_hash, key);
                        (key, cs)
                    };
                    if let Some(core_slot) = core_slot_opt {
                        // Stage 1 (`i + 1`): 1-ahead FDIR or single-hash SW demux +
                        // `HotFastPathConn` / `core_to_native` prefetch.
                        if i + 1 < received {
                            let next = slots[i + 1];
                            if next.fdir_mark != 0 {
                                let next_slot = next.fdir_mark - 1;
                                self.endpoint.fast_path_prefetch_hot(next_slot);
                                if let Some(meta) = self
                                    .fast_path
                                    .as_ref()
                                    .unwrap()
                                    .core_to_native
                                    .get(next_slot as usize)
                                {
                                    prefetch_t0(meta);
                                }
                            } else if !next.data.is_null()
                                && next.len >= (FAST_PATH_ETH_IPV4_LEN + 20) as u16
                            {
                                #[allow(unsafe_code)]
                                // SAFETY: `receive_rx_burst` guarantees `next.data` has `next.len >= 54` initialized bytes.
                                let nh = unsafe {
                                    core::slice::from_raw_parts(
                                        next.data,
                                        FAST_PATH_ETH_IPV4_LEN + 4,
                                    )
                                };
                                let next_key = FastPathDemuxKey {
                                    peer_ipv4_be: u32::from_ne_bytes(
                                        nh[26..30].try_into().unwrap(),
                                    ),
                                    wire_ports: u32::from_be_bytes(
                                        nh[34..38].try_into().unwrap(),
                                    )
                                    .rotate_left(16),
                                };
                                let next_cs = self.endpoint.fast_path_demux_lookup_sw(next_key);
                                staged_idx = i + 1;
                                staged_key = next_key;
                                staged_core_slot = next_cs;
                                if let Some(cs) = next_cs {
                                    self.endpoint.fast_path_prefetch_hot(cs);
                                    if let Some(meta) = self
                                        .fast_path
                                        .as_ref()
                                        .unwrap()
                                        .core_to_native
                                        .get(cs as usize)
                                    {
                                        prefetch_t0(meta);
                                    }
                                }
                            }
                        }

                        rx_classified = true;
                        let core_meta =
                            self.fast_path.as_ref().unwrap().core_to_native[core_slot as usize];
                        if !core_meta.active {
                            core::hint::cold_path();
                            self.fast_path.as_deref_mut().unwrap().stats.rx_slot_fallback += 1;
                        } else {
                            let conn_slot = core_meta.conn_slot as usize;
                            let queue_full = {
                                let fp = self.fast_path.as_ref().unwrap();
                                fp.pending_fast_rx_count != 0
                                    && fp.conn_pending_rx_segs(conn_slot)
                                        >= usize::from(FAST_PATH_MAX_PIPE_FLIGHT)
                            };
                            let queue_full = if queue_full {
                                self.endpoint.fast_path_set_promise(taken_bytes);
                                let stays = match self.append_unread_to_stack(core_slot, conn_slot, now) {
                                    Ok(stays) => stays,
                                    Err(err) => return (i, Err(err)),
                                };
                                taken_bytes = self.endpoint.fast_path_promised();
                                fits = self.endpoint.fast_path_promise(taken_bytes + (received - i) * each);
                                !stays
                            } else {
                                false
                            };
                            if queue_full
                                || !fits && self.no_room_for_data(conn_slot, l2l3.tcp_bytes, taken_bytes)
                            {
                                core::hint::cold_path();
                                self.endpoint.fast_path_set_promise(taken_bytes);
                                let reason = if queue_full {
                                    FastPathRxFallbackReason::RxQueueDepthLimit
                                } else {
                                    FastPathRxFallbackReason::NoMemory
                                };
                                let skip = match self
                                    .handle_rx_fast_fallback_cold(core_slot, reason, now, &slots[i])
                                {
                                    Ok(skip) => skip,
                                    Err(err) => return (i, Err(err)),
                                };
                                taken_bytes = self.endpoint.fast_path_promised();
                                if skip {
                                    staged_idx = usize::MAX;
                                    empty_reader_slot =
                                        self.empty_reader.map_or(usize::MAX, |id| id.slot);
                                    i += 1;
                                    fits = self
                                        .endpoint
                                        .fast_path_promise(taken_bytes + (received - i) * each);
                                    continue;
                                }
                            } else {
                                let (fast_path, generation) = (&mut self.fast_path, core_meta.generation);
                                let defer = move || {
                                    fast_path.as_deref_mut().unwrap().defer_measurement(conn_slot, generation);
                                    true
                                };
                                let fast_accepted = match self
                                    .endpoint
                                    .fast_path_rx_accept_queued(
                                        core_slot,
                                        now_us,
                                        key,
                                        l2l3.tcp_bytes,
                                        defer,
                                    ) {
                                    FastPathPipeRxOutcome::FastData {
                                        slot: accepted_slot,
                                        payload_offset,
                                        payload_len,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                        need_immediate_ack,
                                        ..
                                    } => {
                                        debug_assert_eq!(accepted_slot, core_slot);
                                        Some((
                                            acked_to,
                                            acked_bytes,
                                            in_flight_segs,
                                            Some((payload_offset, payload_len, need_immediate_ack)),
                                        ))
                                    }
                                    FastPathPipeRxOutcome::FastPureAck {
                                        slot: accepted_slot,
                                        acked_to,
                                        acked_bytes,
                                        in_flight_segs,
                                        ..
                                    } => {
                                        debug_assert_eq!(accepted_slot, core_slot);
                                        Some((acked_to, acked_bytes, in_flight_segs, None))
                                    }
                                    FastPathPipeRxOutcome::SlowPath(reason) => {
                                        core::hint::cold_path();
                                        self.endpoint.fast_path_set_promise(taken_bytes);
                                        let skip = match self
                                            .handle_rx_fast_fallback_cold(core_slot, reason, now, &slots[i])
                                        {
                                            Ok(skip) => skip,
                                            Err(err) => return (i, Err(err)),
                                        };
                                        taken_bytes = self.endpoint.fast_path_promised();
                                        if skip {
                                            staged_idx = usize::MAX;
                                            empty_reader_slot =
                                                self.empty_reader.map_or(usize::MAX, |id| id.slot);
                                            i += 1;
                                            fits = self
                                                .endpoint
                                                .fast_path_promise(taken_bytes + (received - i) * each);
                                            continue;
                                        }
                                        None
                                    }
                                };
                                if let Some((acked_to, acked_bytes, in_flight_segs, data_fields)) =
                                    fast_accepted
                                {
                                    // It may open the window without acknowledging anything.
                                    self.fast_path.as_deref_mut().unwrap().wake_unsent(core_slot);
                                    let wake_writer = if acked_bytes != 0 {
                                        let fp = self.fast_path.as_deref_mut().unwrap();
                                        let fifo = &mut fp.conn_tx_fifo[core_slot as usize];
                                        if let Some(ring) = fp.retx_ring.as_mut() {
                                            ring.retire_conn_acked(
                                                fifo,
                                                acked_to,
                                                in_flight_segs,
                                            );
                                        }
                                        if fp.chunk_retx.live_count() != 0 {
                                            core::hint::cold_path();
                                            fp.retire_conn_chunk_acked(
                                                core_slot,
                                                acked_to,
                                                in_flight_segs,
                                                &mut self.endpoint,
                                            );
                                        }
                                        fp.write_waiting_live != 0
                                    } else {
                                        false
                                    };
                                    if wake_writer {
                                        core::hint::cold_path();
                                        self.on_fast_path_ack_write_waiting(conn_slot, core_slot);
                                    }
                                    if let Some((payload_offset, payload_len, need_immediate_ack)) =
                                        data_fields
                                    {
                                        if self
                                            .fast_path
                                            .as_ref()
                                            .unwrap()
                                            .fast_rx_slots[conn_slot]
                                            .is_active()
                                            && let Err(err) =
                                                self.move_active_fast_rx_to_pending(conn_slot)
                                        {
                                            return (i, Err(err));
                                        }
                                        // Taken before the log, which would make it be checked again.
                                        let fp = self.fast_path.as_deref_mut().unwrap();
                                        #[cfg(feature = "arrival-log")]
                                        if let Some(log) = &mut self.arrival.log {
                                            let tcp = l2l3.tcp_bytes;
                                            let start = u16::from_be_bytes([tcp[6], tcp[7]]);
                                            log.short(
                                                self.arrival.poll_stamp.or_else(|| self.io.rx_slot_stamp(slot.slot_token)),
                                                conn_slot as u16,
                                                start.wrapping_add(payload_len),
                                            );
                                        }
                                        Self::write_active_fast_rx_slot(
                                            fp,
                                            conn_slot,
                                            core_slot,
                                            core_meta.generation,
                                            slot,
                                            payload_offset,
                                            payload_len,
                                            need_immediate_ack,
                                        );
                                        taken_bytes += each;
                                        if let Some(conn) = self.connections[conn_slot].value.as_mut()
                                        {
                                            conn.pending_events |= READABLE;
                                            // The drive's report tells of it, so a packet costs no count.
                                            self.ready.push_as(conn_slot, false);
                                        }
                                        if empty_reader_slot == conn_slot {
                                            empty_reader_slot = usize::MAX;
                                            self.empty_reader = None;
                                        }
                                    }
                                    i += 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            core::hint::cold_path();
            staged_idx = usize::MAX;
            if !rx_classified {
                self.fast_path.as_deref_mut().unwrap().stats.rx_native_non_fast += 1;
            }
            // The stack asks for its own segments, and may take the room the rest of the burst had.
            self.endpoint.fast_path_set_promise(taken_bytes);
            let consumed = match self.drive_fast_path_slow_from_burst_inner(slots, i, now) {
                Ok(consumed) => consumed,
                Err(err) => return (i, Err(err)),
            };
            taken_bytes = self.endpoint.fast_path_promised();
            empty_reader_slot = self.empty_reader.map_or(usize::MAX, |id| id.slot);
            i += consumed;
            fits = self
                .endpoint
                .fast_path_promise(taken_bytes + (received - i) * each);
        }
        self.endpoint.fast_path_set_promise(taken_bytes);
        (i, Ok(()))
    }

    /// Whether the budget is too full for the data in `tcp`, beside the `taken_bytes` the burst has
    /// promised so far. A connection with nothing unread gets one segment from its reserve, as on the
    /// general path and in Linux (`tcp_data_queue`): without it, its application would have nothing to
    /// read, and nothing would ever free the memory it waits for.
    #[cold]
    #[inline(never)]
    fn no_room_for_data(&mut self, conn_slot: usize, tcp: &[u8], taken_bytes: usize) -> bool {
        if tcp.len() <= usize::from(tcp[12] >> 4) * 4 {
            return false;
        }
        let each = self.fast_path.as_ref().unwrap().rx_frame_charge as usize;
        if self.endpoint.fast_path_promise(taken_bytes + each) {
            return false;
        }
        if !self.has_pending_fast_rx_slot(conn_slot)
            && self.endpoint.fast_path_promise_first(taken_bytes + each)
        {
            return false;
        }
        true
    }

    /// Out-of-line slow/bulk RX fallback: tries consecutive same-flow batching
    /// (`deliver_burst_slow_run`) when the next slot shares the 4-tuple, else promotes one slot.
    #[cold]
    #[inline(never)]
    fn drive_fast_path_slow_from_burst_inner(
        &mut self,
        slots: &[RxBurstSlot],
        index: usize,
        now: Instant,
    ) -> Result<usize> {
        if index + 1 < slots.len()
            && crate::driver::burst_pair_may_batch(slots[index], slots[index + 1])
        {
            // Capture pure-ACK graduation metadata from `slots[index]` BEFORE
            // `deliver_burst_slow_run` promotes or frees any burst slot mbuf.
            let first_slot = slots[index];
            let pure_ack_grad = if !first_slot.data.is_null() {
                #[allow(unsafe_code)]
                // SAFETY: `slots[index]` is live and unpromoted prior to
                // `deliver_burst_slow_run`.
                let raw0 = unsafe {
                    core::slice::from_raw_parts(first_slot.data, usize::from(first_slot.len))
                };
                if promoted_tcp_is_pure_ack(raw0) {
                    raw_eth_ipv4_tcp_demux_key(raw0)
                        .map(|key| (key, first_slot.fdir_mark, first_slot.rss_hash))
                } else {
                    None
                }
            } else {
                None
            };
            let consumed = self.deliver_burst_slow_run(slots, index, now, true)?;
            if consumed != 0 {
                if let Some(fast_path) = self.fast_path.as_deref_mut() {
                    fast_path.egress_valid = false;
                }
                if let Some((key, fdir_mark, rss_hash)) = pure_ack_grad {
                    let target_core_slot =
                        self.endpoint.fast_path_demux_lookup(fdir_mark, rss_hash, key);
                    self.maybe_graduate_pure_ack_flow(target_core_slot, Some(key));
                }
                return Ok(consumed);
            }
        }
        self.drive_fast_path_slow_slot(slots[index], now)?;
        Ok(1)
    }

    /// Promote a single non-fast packet from the active RX burst and deliver it
    /// through the general slow TCP/IP/ARP ingress pipeline.
    #[cold]
    #[inline(never)]
    fn drive_fast_path_slow_slot(&mut self, slot: RxBurstSlot, now: Instant) -> Result<()> {
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.egress_valid = false;
        }
        #[cfg(feature = "arrival-log")]
        self.arrival.set_stamp(self.arrival_slot_stamp(&slot));
        let (promoted, mut packet) =
            match self.io.promote_rx_slot_with_metadata(slot.slot_token) {
                Ok(Some(pair)) => pair,
                Ok(None) => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                    ) =>
                {
                    self.drop_received(ntcp::DropReason::DevHdr, &[]);
                    return Ok(());
                }
                Err(e) => return Err(self.stop_with_error(e)),
            };
        // If this slow packet targets a hot connection or one with live TX
        // flights or queued fast-RX frames (e.g., OOO/FIN/RST/options/bad-csum),
        // flush its fast state into cold Endpoint before slow TCP runs.
        let raw_key = raw_eth_ipv4_tcp_demux_key(&promoted);
        let target_core_slot = raw_key.and_then(|key| {
            self.endpoint
                .fast_path_demux_lookup(slot.fdir_mark, slot.rss_hash, key)
        });
        if let Some(core_slot) = target_core_slot {
            let needs_sync = self.fast_path_state_unsynced(core_slot)
                || self.fast_path.as_ref().is_some_and(|r| {
                    r.is_handoff_pending(core_slot) || r.conn_has_unsent_tx(core_slot)
                });
            if needs_sync
                && !self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    now,
                    FastPathExitReason::RxFallback,
                )?
                && self.fast_path_keeps_from_stack(core_slot)
            {
                // Cold handoff blocked: drop the incoming frame rather than
                // delivering it to an unsynced cold `Connection`.
                #[cfg(feature = "arrival-log")]
                self.arrival_refused(&promoted, self.arrival.stamp());
                self.drop_received(ntcp::DropReason::FastPathSyncPending, &promoted);
                self.take_ack_for_parked(core_slot, promoted.get(14..).unwrap_or_default());
                return Ok(());
            }
        }

        if packet.l4_checksum == RxChecksum::Unknown && slot.l4_good {
            packet.l4_checksum = RxChecksum::Good;
        }
        // Data retries on successful driver delivery, including when fast RX is idle.
        // Only a non-LRO pure ACK retries here.
        let is_pure_ack = packet.tcp_segment_size.is_none() && promoted_tcp_is_pure_ack(&promoted);
        self.deliver_promoted_frame(now, &packet, promoted, slot.rss_hash)?;

        if is_pure_ack {
            self.maybe_graduate_pure_ack_flow(target_core_slot, raw_key);
        }
        Ok(())
    }

    fn live_rx_core(&self, idx: usize) -> Option<ntcp::ConnectionId> {
        let cmeta = self.fast_path.as_ref()?.core_to_native.get(idx)?;
        if !cmeta.active {
            return None;
        }
        let slot = self.connections.get(cmeta.conn_slot as usize)?;
        if slot.generation != cmeta.generation {
            return None;
        }
        let conn = slot.value.as_ref()?;
        (!conn.close_requested && !conn.abort_requested && !conn.released).then_some(conn.core)
    }

    fn retry_rx_graduation(&mut self, core: ntcp::ConnectionId) {
        self.clear_conn_reject_logged(core.index());
        self.maybe_graduate_fast_path(core);
    }

    #[cold]
    pub(crate) fn retry_after_data(&mut self, core: ntcp::ConnectionId) {
        if let Some(state) = self.endpoint.fast_path_conn_state(core)
            && !state.fast_ok
            && state.last_exit_reason == Some(FastPathExitReason::RxFallback)
            && self.endpoint.fast_path_rx_reports_clear(core)
            && self.live_rx_core(core.index()) == Some(core)
        {
            self.retry_rx_graduation(core);
        }
    }

    #[cold]
    #[inline(never)]
    fn maybe_graduate_pure_ack_flow(
        &mut self,
        target_core_slot: Option<u32>,
        raw_key: Option<FastPathDemuxKey>,
    ) {
        let grad_core = target_core_slot
            .and_then(|core_slot| self.live_rx_core(core_slot as usize))
            .or_else(|| {
                let key = raw_key?;
                let IpAddr::V4(local_ip) = self.config.local_address else {
                    return None;
                };
                let tuple = ntcp::Tuple {
                    local: std::net::SocketAddr::new(
                        IpAddr::V4(local_ip),
                        (key.wire_ports >> 16) as u16,
                    ),
                    remote: std::net::SocketAddr::new(
                        IpAddr::V4(std::net::Ipv4Addr::from(key.peer_ipv4_be.to_ne_bytes())),
                        (key.wire_ports & 0xffff) as u16,
                    ),
                };
                let core = self.endpoint.connection_id(tuple)?;
                self.live_rx_core(core.index())
            });
        if let Some(core) = grad_core {
            self.retry_rx_graduation(core);
        }
    }

    /// Read fast-path RX bytes straight from `fast_rx_slots[id.slot]` and/or `pending_fast_rx`.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn try_read_fast_rx(&mut self, id: ConnId, out: &mut [u8]) -> Option<usize> {
        if id.instance != self.instance {
            return None;
        }
        self.try_read_fast_rx_slot(id.slot, id.generation, out)
    }

    /// Read fast-path RX bytes straight from `fast_rx_slots[conn_slot]` and/or `pending_fast_rx`.
    #[inline(always)]
    pub(crate) fn try_read_fast_rx_slot(
        &mut self,
        conn_slot: usize,
        generation: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        if self.stopped || out.is_empty() {
            return None;
        }
        let fast_path = self.fast_path.as_deref_mut()?;
        if fast_path.active_fast_rx_live == 0 && fast_path.pending_fast_rx_count == 0 {
            return None;
        }
        let meta = fast_path.native_to_core.get_mut(conn_slot)?;
        if !meta.active() || meta.generation != generation {
            return None;
        }

        if fast_path.pending_fast_rx_count != 0 {
            let queue = &mut fast_path.pending_fast_rx[conn_slot];
            let small = fast_path.small_rx[conn_slot];
            if queue.long_read {
                // Nothing of the long way would do anything if the stack says so. Then it is the
                // ordinary read, and what is still unread keeps the mark.
                if self.endpoint.fast_path_long_read_needed(meta.core_slot) {
                    core::hint::cold_path();
                    return self.try_read_fast_rx_long(conn_slot, generation, out);
                }
                if !small.is_active() && queue.is_empty() {
                    core::hint::cold_path();
                    return self.try_read_fast_rx_marked(conn_slot, generation, out);
                }
            }
            if small.is_active() {
                let avail = small.len();
                if avail > out.len() {
                    let end = small.off + out.len() as u16;
                    copy_small_slice(out, fast_path.small_rx_pool.slice(small.pool_slot, small.off, end));
                    fast_path.small_rx[conn_slot].off = end;
                    meta.read_cursor_delta += out.len() as u64;
                    self.clear_empty_reader_slot(conn_slot);
                    return Some(out.len());
                }
                if queue.is_empty()
                    && (fast_path.active_fast_rx_live == 0
                        || !fast_path.fast_rx_slots[conn_slot].is_active())
                {
                    let src = fast_path.small_rx_pool.slice(small.pool_slot, small.off, small.end);
                    copy_small_slice(&mut out[..avail], src);
                    fast_path.small_rx[conn_slot] = SmallRxEntry::default();
                    fast_path.small_rx_pool.push(small.pool_slot);
                    fast_path.pending_fast_rx_count -= 1 + usize::from(core::mem::take(&mut queue.long_read));
                    let ack_waits = queue.ack_waits;
                    meta.read_cursor_delta += avail as u64;
                    if ack_waits {
                        self.ack_after_read(conn_slot);
                    }
                    if let Some(conn) = self.connections[conn_slot].value.as_mut() {
                        conn.pending_events &= !READABLE;
                    }
                    self.clear_empty_reader_slot(conn_slot);
                    return Some(avail);
                }
                return self.try_read_fast_rx_queued(conn_slot, generation, out);
            }
            if !queue.is_empty() {
                if queue.read_part(out) {
                    meta.read_cursor_delta += out.len() as u64;
                    self.clear_empty_reader_slot(conn_slot);
                    return Some(out.len());
                }
                return self.try_read_fast_rx_queued(conn_slot, generation, out);
            }
        }

        // Hot closed-loop path: copy straight out of the active burst's borrowed
        // mbuf without touching cold `self.connections[conn_slot]` (A1).
        let slot = &mut fast_path.fast_rx_slots[conn_slot];
        if !slot.is_active() || slot.generation != generation {
            return None;
        }
        let payload_len = usize::from(slot.payload_len);
        #[allow(unsafe_code)]
        // SAFETY: `slot` is active inside the current RX burst (prior to
        // `release_rx_burst`) and points to `payload_len` initialized payload bytes.
        let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };

        if out.len() >= payload_len {
            copy_small_slice(out, src);
            meta.read_cursor_delta += payload_len as u64;
            slot.clear();
            fast_path.active_fast_rx_live -= 1;
            // `#263` §3.3: release active RX burst mbufs immediately once the
            // last borrowed slot is copied out.
            self.maybe_release_empty_fast_path_rx_burst();
            self.clear_empty_reader_slot(conn_slot);
            return Some(payload_len);
        }

        // Partial read of active burst slot: outline to keep hot path tiny.
        core::hint::cold_path();
        Some(self.try_read_fast_rx_partial_slot(conn_slot, out))
    }

    /// Spill the unread tail `[consumed..]` of an active burst `FastRxSlot` into
    /// copybreak `small_rx` (or promoted `pending_fast_rx`) and release empty burst.
    /// Returns `true` if unread bytes remain queued.
    #[cold]
    #[inline(never)]
    fn spill_active_fast_rx_tail(
        &mut self,
        conn_slot: usize,
        slot: FastRxSlot,
        consumed: usize,
    ) -> bool {
        let payload_len = usize::from(slot.payload_len);
        #[allow(unsafe_code)]
        // SAFETY: `slot` is active inside the current RX burst and `consumed < payload_len`.
        let tail_bytes =
            unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
        let copied_tail = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let tail = &tail_bytes[consumed..payload_len];
            let ok = fast_path.try_copybreak_small_rx(conn_slot, tail, slot.payload_len, false)
                || (tail.len() <= SMALL_RX_BYTES && fast_path.append_small_rx(conn_slot, tail));
            fast_path.fast_rx_slots[conn_slot].clear();
            fast_path.active_fast_rx_live -= 1;
            ok
        };
        if copied_tail {
            self.maybe_release_empty_fast_path_rx_burst();
            self.settle_unread(conn_slot);
            return true;
        }
        let tail = self.promote_partial_fast_rx_frame(slot, consumed);
        // `#263` §3.3: release active RX burst mbufs AFTER `promote_partial_fast_rx_frame`
        // finishes reading/promoting `slot`.
        self.maybe_release_empty_fast_path_rx_burst();
        if let Some(frame) = tail
            && !frame.is_empty()
        {
            let fp = self.fast_path.as_deref_mut().unwrap();
            fp.push_pending_fast_rx_frame(conn_slot, frame);
            self.settle_unread(conn_slot);
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn try_read_fast_rx_partial_slot(&mut self, conn_slot: usize, out: &mut [u8]) -> usize {
        let take = out.len();
        let slot = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let s = fast_path.fast_rx_slots[conn_slot];
            #[allow(unsafe_code)]
            // SAFETY: `s` is active inside the current RX burst and `take < s.payload_len`.
            let src = unsafe { core::slice::from_raw_parts(s.payload_ptr, usize::from(s.payload_len)) };
            out.copy_from_slice(&src[..take]);
            fast_path.native_to_core[conn_slot].read_cursor_delta += take as u64;
            s
        };
        if self.spill_active_fast_rx_tail(conn_slot, slot, take)
            && let Some(conn) = self.connections[conn_slot].value.as_mut()
        {
            conn.pending_events |= READABLE;
            self.ready.push(conn_slot);
        }
        self.clear_empty_reader_slot(conn_slot);
        take
    }

    /// Greedy full-fill read across copybreak `small_rx[conn_slot]`,
    /// `pending_fast_rx[conn_slot]`, and `fast_rx_slots[conn_slot]` in strict TCP
    /// stream order.
    #[inline(never)]
    fn try_read_fast_rx_queued(
        &mut self,
        conn_slot: usize,
        generation: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        let mut copied = 0usize;
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let had_pending = fast_path.conn_has_pending_rx(conn_slot);
            let small = &mut fast_path.small_rx[conn_slot];
            if small.is_active() {
                let avail = small.len();
                let take = avail.min(out.len());
                let pslot = small.pool_slot;
                let off = small.off;
                copy_small_slice(
                    &mut out[..take],
                    fast_path.small_rx_pool.slice(pslot, off, off + take as u16),
                );
                copied += take;
                if take == avail {
                    *small = SmallRxEntry::default();
                    fast_path.small_rx_pool.push(pslot);
                } else {
                    small.off = off + take as u16;
                }
            }
            if copied < out.len() {
                copied += fast_path.pending_fast_rx[conn_slot].read_into(&mut out[copied..]);
            }
            if had_pending && !fast_path.conn_has_pending_rx(conn_slot) {
                fast_path.pending_fast_rx_count -= 1;
            }
        }

        // If `out` still has room and the active burst slot belongs to `conn_slot`,
        // continue filling seamlessly so `copied == out.len()` whenever any
        // unread fast-RX bytes remain.
        if copied < out.len() {
            let slot_opt = {
                let fast_path = self.fast_path.as_ref().unwrap();
                let s = fast_path.fast_rx_slots[conn_slot];
                (s.is_active() && s.generation == generation).then_some(s)
            };
            if let Some(slot) = slot_opt {
                let rem = out.len() - copied;
                let payload_len = usize::from(slot.payload_len);
                #[allow(unsafe_code)]
                // SAFETY: `slot` is active inside the current RX burst.
                let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
                if payload_len <= rem {
                    out[copied..copied + payload_len].copy_from_slice(src);
                    copied += payload_len;
                    {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        fast_path.fast_rx_slots[conn_slot].clear();
                        fast_path.active_fast_rx_live -= 1;
                    }
                    self.maybe_release_empty_fast_path_rx_burst();
                } else {
                    out[copied..copied + rem].copy_from_slice(&src[..rem]);
                    copied += rem;
                    let _ = self.spill_active_fast_rx_tail(conn_slot, slot, rem);
                }
            }
        }

        if copied == 0 {
            return None;
        }
        self.settle_unread(conn_slot);
        let still_unread = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.native_to_core[conn_slot].read_cursor_delta += copied as u64;
            let still_unread = fast_path.conn_has_pending_rx(conn_slot)
                || (fast_path.fast_rx_slots[conn_slot].is_active()
                    && fast_path.fast_rx_slots[conn_slot].generation == generation);
            if !still_unread {
                fast_path.clear_long_read(conn_slot);
                if fast_path.pending_fast_rx[conn_slot].ack_waits {
                    self.ack_after_read(conn_slot);
                }
            }
            still_unread
        };
        if let Some(conn) = self.connections[conn_slot].value.as_mut() {
            if still_unread {
                conn.pending_events |= READABLE;
                self.ready.push(conn_slot);
            } else {
                conn.pending_events &= !READABLE;
            }
        }
        self.clear_empty_reader_slot(conn_slot);
        Some(copied)
    }

    /// Promote the unread tail `[consumed..]` of a partially-read active burst
    /// `FastRxSlot` into an owned `RxFrame`. Keep a device frame when there is room,
    /// otherwise use the payload copy covered by the burst's promise.
    #[cold]
    #[inline(never)]
    fn promote_partial_fast_rx_frame(&mut self, slot: FastRxSlot, consumed: usize) -> Option<RxFrame> {
        let payload_len = usize::from(slot.payload_len);
        let payload_off = usize::from(slot.frame_payload_off);
        debug_assert!(consumed < payload_len);
        if self.io.rx_frame_truesize().is_some() && self.reserve_burst_frame() {
            match self.io.promote_rx_slot(slot.slot_token) {
                Ok(Some(mut frame)) => {
                    if payload_off + payload_len <= frame.len() {
                        frame.advance(payload_off + consumed);
                        frame.truncate(payload_len - consumed);
                        return Some(frame);
                    }
                    // Ownership already transferred out of the burst slot:
                    // never fall through to dereference `slot.payload_ptr`.
                    // Give the frame back before abort returns its share of the promise.
                    drop(frame);
                    self.stop_without_report(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "promoted fast RX frame shorter than recorded payload range",
                    ));
                    self.abort_unsettled_fast_path_rx_burst();
                    return None;
                }
                Ok(None) => {}
                Err(error) => {
                    self.stop_without_report(error);
                    self.abort_unsettled_fast_path_rx_burst();
                    return None;
                }
            }
        }
        #[allow(unsafe_code)]
        // SAFETY: `slot.payload_ptr` is valid inside the active burst and was
        // not freed above. What was promised for the segment pays for the copy.
        let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
        Some(RxFrame::copy_from_slice(&src[consumed..]))
    }

    #[inline(always)]
    fn advance_fast_path_clock_raw(&mut self, now: Instant) -> Result<()> {
        match advance_clock(
            &mut self.endpoint,
            &mut self.empty_reader,
            &mut self.now,
            now,
        ) {
            Ok(()) => Ok(()),
            Err(
                error @ Error::Tcp(ntcp::EndpointError::Connection(
                    ntcp::Error::AmbiguousTimeJump,
                )),
            ) => {
                core::hint::cold_path();
                Err(self.stop_with_cause(error))
            }
            Err(error) => {
                core::hint::cold_path();
                Err(error)
            }
        }
    }

    #[inline(always)]
    fn advance_fast_path_clock_if_needed(&mut self, now: Instant) -> Result<()> {
        if now != self.now {
            return self.advance_fast_path_clock_raw(now);
        }
        Ok(())
    }

    #[inline(always)]
    fn ensure_fast_path_drive_active(&mut self) {
        if self.fast_path_drive_mode != crate::FAST_PATH_DRIVE_ACTIVE || !self.fast_path_active_flag
        {
            core::hint::cold_path();
            self.set_fast_path_active(true);
        }
    }

    #[inline(always)]
    fn ensure_fast_path_egress_valid<const RECORD_STAT: bool>(&mut self) -> bool {
        if self.fast_path.as_ref().unwrap().egress_valid {
            return true;
        }
        self.refresh_fast_path_egress_valid_cold::<RECORD_STAT>()
    }

    #[cold]
    #[inline(never)]
    fn refresh_fast_path_egress_valid_cold<const RECORD_STAT: bool>(&mut self) -> bool {
        let valid = self.host.fast_path_egress_table().is_some();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.egress_valid = valid;
        if !valid && RECORD_STAT {
            fast_path.stats.tx_egress_not_ready += 1;
        }
        valid
    }

    #[inline(always)]
    fn flush_opposite_staged_tx<const CHECK_PACKET: bool>(&mut self) -> Result<bool> {
        let has_opposite = {
            let fp = self.fast_path.as_ref().unwrap();
            if CHECK_PACKET {
                fp.tx_packet_staged != 0
            } else {
                fp.tx_staged_since_flush != 0
            }
        };
        if !has_opposite {
            return Ok(true);
        }
        self.flush_opposite_staged_tx_cold()
    }

    #[cold]
    #[inline(never)]
    fn flush_opposite_staged_tx_cold(&mut self) -> Result<bool> {
        if self.flush_fast_path_staged_only()? != 0 {
            self.counters.backend_backpressure += 1;
            self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
            return Ok(false);
        }
        Ok(true)
    }

    #[inline(always)]
    fn fast_path_tx_mark(&self) -> u64 {
        match self.tx_completion {
            ntcp_io::TxCompletion::Counter => self.tx_submitted,
            _ => self.tx_epoch,
        }
    }

    #[inline(always)]
    fn fast_path_conn_in_device_mark(&self, tx_mark: u64) -> bool {
        match self.tx_completion {
            ntcp_io::TxCompletion::Synchronous => false,
            ntcp_io::TxCompletion::Counter => (tx_mark & !HELD) > self.io.tx_submissions_completed(),
            ntcp_io::TxCompletion::NextPoll => (tx_mark & !HELD) == self.tx_epoch,
        }
    }

    #[inline(always)]
    fn fast_path_conn_in_device(&self, conn_slot: usize) -> bool {
        if self.tx_completion == ntcp_io::TxCompletion::Synchronous {
            return false;
        }
        let tx_mark = self.fast_path.as_ref().unwrap().native_to_core[conn_slot].tx_mark;
        self.fast_path_conn_in_device_mark(tx_mark)
    }

    #[inline(always)]
    fn mark_fast_path_autocork_held(&mut self, conn_slot: usize) {
        let nmeta = &mut self.fast_path.as_deref_mut().unwrap().native_to_core[conn_slot];
        if (nmeta.tx_mark & HELD) == 0 {
            nmeta.tx_mark |= HELD;
            nmeta.fast_tx_dirty = true;
            self.counters.autocorked += 1;
        }
        #[cfg(feature = "arrival-log")]
        self.fast_output_held(conn_slot);
    }

    #[inline(always)]
    fn take_fast_path_nodelay_push(&mut self, core_slot: u32) -> bool {
        let f =
            &mut self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize];
        let had = (*f & FAST_PATH_CONN_NODELAY_PUSH) != 0;
        *f &= !FAST_PATH_CONN_NODELAY_PUSH;
        had
    }

    #[inline(always)]
    fn resolve_or_graduate_fast_path_hot_raw(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        needs_chunk: bool,
    ) -> Option<&ntcp::HotFastPathConn> {
        if self.endpoint.fast_path_slot_hot_if_ok(core_slot).is_none() {
            self.graduate_fast_path_hot_cold(conn_slot, generation, needs_chunk);
        }
        self.endpoint.fast_path_slot_hot_if_ok(core_slot)
    }

    /// A write brings its connection back. If it `needs_chunk` and there is none, it would take the
    /// connection off again at once, and what is in flight would be copied twice for nothing. That would
    /// also free chunks and so wake all who wait for one, for the same. So the connection stays where it
    /// is, and the general path takes what it has room for.
    #[cold]
    #[inline(never)]
    fn graduate_fast_path_hot_cold(&mut self, conn_slot: usize, generation: u64, needs_chunk: bool) {
        let id = ConnId {
            instance: self.instance,
            slot: conn_slot,
            generation,
        };
        if let Ok(core) = self.open_core(id) {
            // Behind data in flight a short one may need a chunk, too: if Nagle holds it back, if it is
            // more than a segment holds, or if what is in flight goes to chunks itself.
            let needs_chunk = needs_chunk || self.endpoint.send_progress(core).is_ok_and(|p| p.queued_end != p.acknowledged);
            let opening = needs_chunk && self.endpoint.tx_store().tail_remaining() == 0;
            self.maybe_graduate_fast_path_for_write(core, needs_chunk);
            // Only give up a speculative opening. The general writer can use its existing tail.
            if opening && self.endpoint.fast_path_slot_hot_if_ok(core.index() as u32).is_none()
                && self.endpoint.tx_store_mut().release_idle_tail() { self.endpoint.fast_path_tx_released(); }
        }
    }

    #[inline(always)]
    fn resolve_or_graduate_fast_path_hot(
        &mut self,
        id: ConnId,
        core_slot: u32,
        needs_chunk: bool,
    ) -> Option<&ntcp::HotFastPathConn> {
        self.resolve_or_graduate_fast_path_hot_raw(id.slot, id.generation, core_slot, needs_chunk)
    }

    #[inline(always)]
    fn check_fast_path_pipe_flight_room(
        &mut self,
        has_flight: bool,
        tx_slot: u16,
    ) -> bool {
        if !has_flight {
            return true;
        }
        let in_flight = if tx_slot == FAST_PATH_NONE_U16 {
            1
        } else {
            tx_slot & PIPE_SLOT_COUNT_MASK
        };
        if in_flight >= FAST_PATH_MAX_PIPE_FLIGHT {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
            return false;
        }
        true
    }

    #[inline(always)]
    fn record_fast_path_tx_submitted_inner<const PACKET_STAGED: bool>(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        wire_segs: u64,
        is_gso: bool,
        unsent_consumed: usize,
    ) -> bool {
        count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, wire_segs);
        if is_gso {
            self.counters.segmented += 1;
        }
        self.counters.transmitted += wire_segs;
        let tx_mark = self.fast_path_tx_mark();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        if fast_path.delack_ring.live_count() != 0 {
            core::hint::cold_path();
            fast_path.clear_delack_slot_nonzero(core_slot);
        }
        if unsent_consumed != 0 {
            fast_path.unsent_tx_total_bytes =
                fast_path.unsent_tx_total_bytes.saturating_sub(unsent_consumed);
            fast_path.mark_unsent_empty_if_needed(core_slot, &mut self.endpoint);
        }
        let meta = &mut fast_path.native_to_core[conn_slot];
        let bidx = meta.burst_idx;
        if bidx != u8::MAX {
            meta.burst_idx = u8::MAX;
            let bit = 1u64 << bidx;
            fast_path.burst_replied_mask |= bit;
            fast_path.burst_immediate_ack_mask &= !bit;
        }
        meta.tx_mark = tx_mark;
        meta.fast_tx_dirty = true;
        fast_path.stats.tx_fast_wire_packets += wire_segs;
        let staged = if PACKET_STAGED {
            &mut fast_path.tx_packet_staged
        } else {
            &mut fast_path.tx_staged_since_flush
        };
        *staged += 1;
        *staged >= fast_path.tx_flush_threshold
    }

    #[inline(always)]
    fn record_fast_path_tx_submitted<const PACKET_STAGED: bool>(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        wire_segs: u64,
        is_gso: bool,
        unsent_consumed: usize,
    ) -> Result<()> {
        if self.record_fast_path_tx_submitted_inner::<PACKET_STAGED>(
            conn_slot,
            core_slot,
            wire_segs,
            is_gso,
            unsent_consumed,
        ) {
            let _ = self.flush_fast_path_staged_only()?;
        }
        Ok(())
    }

    #[inline(always)]
    fn finish_fast_path_push_report(
        &mut self,
        transmitted: usize,
        tx_blocked: bool,
        more: bool,
        defer: bool,
    ) -> Result<PushReport> {
        if defer {
            return Ok(PushReport {
                transmitted,
                tx_blocked,
                more,
                more_work: true,
            });
        }
        let rem = self.flush_fast_path_staged_only()?;
        Ok(PushReport {
            transmitted,
            tx_blocked,
            more,
            more_work: more
                || tx_blocked
                || rem != 0
                || self.tx_staged != 0
                || self.has_staged_fast_path_tx(),
        })
    }

    #[cold]
    #[inline(never)]
    fn finish_cold_handoff_push(
        &mut self,
        id: ConnId,
        now: Instant,
        emitted: usize,
        synced: bool,
        had_nodelay_push: bool,
        flush_staged: bool,
    ) -> Result<PushReport> {
        if flush_staged {
            let _ = self.flush_fast_path_staged_only()?;
        }
        if had_nodelay_push
            && let Some(c) = self.connections[id.slot].value.as_mut()
        {
            c.nodelay_push = true;
        }
        if !synced {
            return Ok(PushReport {
                transmitted: emitted,
                tx_blocked: true,
                more: false,
                more_work: true,
            });
        }
        self.push(id, now).map(|mut rep| {
            rep.transmitted = rep.transmitted.saturating_add(emitted);
            rep
        })
    }

    #[cold]
    #[inline(never)]
    fn store_cold_tx_error(&mut self, err: Error) -> CompactTxEmit {
        self.fast_path.as_deref_mut().unwrap().cold_tx_error = Some(err);
        CompactTxEmit::ERR_STORED
    }

    #[cold]
    #[inline(never)]
    fn unpack_compact_tx_emit_cold(&mut self, compact: CompactTxEmit) -> Result<FastTxEmit> {
        match compact.tag {
            CompactTxEmit::TAG_FALLBACK => Ok(FastTxEmit::FallbackToCold),
            CompactTxEmit::TAG_QUEUED_UNSENT => {
                Ok(FastTxEmit::QueuedUnsent(compact.value as usize))
            }
            CompactTxEmit::TAG_HANDED_OFF_UNSYNCED => Ok(FastTxEmit::HandedOffToCold {
                emitted: compact.value as usize,
                synced: false,
            }),
            CompactTxEmit::TAG_HANDED_OFF_SYNCED => Ok(FastTxEmit::HandedOffToCold {
                emitted: compact.value as usize,
                synced: true,
            }),
            CompactTxEmit::TAG_ERR_STORED => Err(self
                .fast_path
                .as_deref_mut()
                .unwrap()
                .cold_tx_error
                .take()
                .expect("cold_tx_error populated for TAG_ERR_STORED")),
            _ => Ok(FastTxEmit::Submitted),
        }
    }

    #[cold]
    #[inline(never)]
    fn queue_cwnd_limited_fast_tx_compact(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> CompactTxEmit {
        let id = ConnId { instance: self.instance, slot: conn_slot, generation };
        match self.queue_cwnd_limited_fast_tx(id, core_slot, data, now) {
            Ok(emit) => CompactTxEmit::from_fast_tx_emit(emit),
            Err(err) => self.store_cold_tx_error(err),
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_fast_path_tx_io_err_cold(&mut self, io_err: io::Error) -> CompactTxEmit {
        let err = self.stop_with_error(io_err);
        self.store_cold_tx_error(err)
    }

    #[cold]
    #[inline(never)]
    fn prepare_emit_fast_path_tx_unready(&mut self, core_slot: u32) -> Result<bool> {
        if !self.flush_opposite_staged_tx::<true>()? {
            return Ok(false);
        }
        if !self.ensure_fast_path_egress_valid::<true>() {
            return Ok(false);
        }
        // Ensure `FastPathRetxRing` is allocated BEFORE mutating `HotFastPathConn`.
        if self.fast_path.as_ref().unwrap().retx_ring.as_ref().is_none()
            && self.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().is_err()
        {
            return Ok(false);
        }
        // Pre-check `FastPathRetxRing` wrap collision BEFORE mutating `HotFastPathConn`.
        if let Some(ring) = self.fast_path.as_ref().unwrap().retx_ring.as_ref()
            && let Some(evicted_core_slot) = ring.next_slot_occupied()
            && !self.handle_retx_ring_wrap_eviction(evicted_core_slot, core_slot)
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Core fused fast-TX emitter: validates `HotFastPathConn` read-only via
    /// `fast_path_tx_reply_with`, looks up the egress prefix, and stages the
    /// frame directly via `transmit_fast_path_frame_staged_direct` BEFORE
    /// mutating `HotFastPathConn` or `FastPathRetxRing`.
    ///
    /// When `RING_READY` is `true`, the caller (`write_turn_fast_path`) already
    /// verified `egress_valid`, initialized `retx_ring`, and confirmed
    /// `next_slot_occupied().is_none()`.
    #[inline(always)]
    fn emit_fast_path_tx_compact<const RING_READY: bool>(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> CompactTxEmit {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let (unready, unread_rx_truesize, unread_rx_segs, now_us, ts_tick) = {
            let fp = self.fast_path.as_deref_mut().unwrap();
            debug_assert!(!fp.conn_has_chunk_retx(core_slot));
            let unready = if RING_READY {
                debug_assert!(fp.egress_valid);
                debug_assert!(fp.retx_ring.as_ref().is_some());
                debug_assert!(fp.retx_ring.as_ref().unwrap().next_slot_occupied().is_none());
                fp.tx_packet_staged != 0
            } else {
                fp.tx_packet_staged != 0
                    || !fp.egress_valid
                    || match fp.retx_ring.as_ref() {
                        Some(ring) => ring.next_slot_occupied().is_some(),
                        None => true,
                    }
            };
            let (unread_rx_truesize, unread_rx_segs) = if fp.pending_fast_rx_count == 0
                && (fp.active_fast_rx_live == 0 || !fp.fast_rx_slots[conn_slot].is_active())
            {
                (0, 0)
            } else {
                core::hint::cold_path();
                fp.unread_rx_accounting_slow(&self.endpoint, conn_slot, generation)
            };
            let now_us = fp.cached_now_us(now, timebase);
            let ts_tick = fp.cached_ts_tick(now, timebase, granularity);
            (unready, unread_rx_truesize, unread_rx_segs, now_us, ts_tick)
        };
        if unready {
            core::hint::cold_path();
            let ready_res = if RING_READY {
                self.flush_opposite_staged_tx_cold()
            } else {
                self.prepare_emit_fast_path_tx_unready(core_slot)
            };
            match ready_res {
                Ok(true) => {}
                Ok(false) => return CompactTxEmit::FALLBACK,
                Err(err) => return self.store_cold_tx_error(err),
            }
        }

        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let outcome = {
            let host = &self.host;
            let io = &mut self.io;
            #[cfg(feature = "tx-acceptance")]
            let io = &mut FastPathTx { io, token: fresh_tx_token(&self.endpoint, core_slot, data.len()) };
            let fp = self.fast_path.as_deref_mut().unwrap();
            match self.endpoint.fast_path_tx_reply_with(
                core_slot,
                now_us,
                ts_tick,
                data.len() as u16,
                unread_rx_truesize,
                unread_rx_segs,
                #[inline(always)]
                |neigh_id, ipv4_dst_be, tcp_hdr| -> core::result::Result<bool, io::Error> {
                    // Burst-hoisted unchecked egress prefix lookup BEFORE any commit.
                    let Some(prefix) = host.fast_path_egress_table_unchecked().get(neigh_id) else {
                        core::hint::cold_path();
                        fp.stats.tx_egress_not_ready += 1;
                        return Ok(false);
                    };
                    match transmit_fast_path_frame_staged_direct(
                        io,
                        &mut fp.tx_ipv4_offload,
                        prefix,
                        ipv4_dst_be,
                        tcp_hdr,
                        data,
                        tcp_csum_offload,
                    ) {
                        Ok(TxOutcome::Submitted) => Ok(true),
                        Ok(TxOutcome::WouldBlock | TxOutcome::Rejected)
                        | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                            // Emit aborted before commit: `HotFastPathConn` was never
                            // mutated, `snd_nxt` never advanced, and no spurious RTO
                            // was armed. Cold path handles `tx_pending` / `reject_local_output`.
                            core::hint::cold_path();
                            fp.stats.tx_ring_would_block += 1;
                            Ok(false)
                        }
                        Err(TransmitError::Other(io_err)) => {
                            core::hint::cold_path();
                            Err(io_err)
                        }
                    }
                },
            ) {
                FastPathPipeTxWithOutcome::Committed { seq_start, seq_end } => {
                    let fifo = &mut fp.conn_tx_fifo[core_slot as usize];
                    let ring = fp.retx_ring.as_mut().expect("initialized above");
                    let _slot = ring.alloc_slot_for_conn(
                        fifo,
                        core_slot,
                        now,
                        seq_start,
                        seq_end,
                        data,
                    );
                    Ok(true)
                }
                FastPathPipeTxWithOutcome::EmitAborted => {
                    core::hint::cold_path();
                    return CompactTxEmit::FALLBACK;
                }
                FastPathPipeTxWithOutcome::Fallback(
                    FastPathTxFallbackReason::CwndOrWindowLimited,
                ) => {
                    core::hint::cold_path();
                    Ok(false)
                }
                FastPathPipeTxWithOutcome::Fallback(reason) => {
                    core::hint::cold_path();
                    fp.stats.tx_fallbacks[reason.index()] += 1;
                    return CompactTxEmit::FALLBACK;
                }
                FastPathPipeTxWithOutcome::EmitErr(io_err) => {
                    core::hint::cold_path();
                    Err(io_err)
                }
            }
        };

        match outcome {
            Ok(true) => {
                if RING_READY {
                    // Caller (`write_turn_fast_path`) owns the single combined
                    // threshold + burst-deferral flush decision so every 8th
                    // reply calls `flush_fast_path_staged_only()` at most once.
                    let _ = self.record_fast_path_tx_submitted_inner::<false>(
                        conn_slot, core_slot, 1, false, 0,
                    );
                } else if let Err(err) =
                    self.record_fast_path_tx_submitted::<false>(conn_slot, core_slot, 1, false, 0)
                {
                    core::hint::cold_path();
                    return self.store_cold_tx_error(err);
                }
                CompactTxEmit::SUBMITTED
            }
            Ok(false) => {
                core::hint::cold_path();
                self.queue_cwnd_limited_fast_tx_compact(conn_slot, generation, core_slot, data, now)
            }
            Err(io_err) => {
                core::hint::cold_path();
                self.handle_fast_path_tx_io_err_cold(io_err)
            }
        }
    }

    fn emit_fast_path_tx_outcome(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Result<FastTxEmit> {
        let compact = self.emit_fast_path_tx_compact::<false>(
            id.slot,
            id.generation,
            core_slot,
            data,
            now,
        );
        if compact.is_submitted() {
            return Ok(FastTxEmit::Submitted);
        }
        self.unpack_compact_tx_emit_cold(compact)
    }

    /// Cold handler for `CwndOrWindowLimited` in single-segment fast-path TX:
    /// when peer window is non-zero and `SO_SNDBUF` / memory allows, queues
    /// `data` into `conn_unsent_tx` and drains up to 1 partial `cwnd`-fitting
    /// segment on the fast path instead of evicting the connection to cold TCP.
    #[cold]
    #[inline(never)]
    fn queue_cwnd_limited_fast_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        now: Instant,
    ) -> Result<FastTxEmit> {
        let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot).copied() else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        };
        if !self.conn_is_write_open(id)
            || !hot.fast_ok()
            || hot.peer_wnd_wire == 0
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        }
        let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
        let used = (hot.flight_bytes() as usize).saturating_add(unsent_len);
        let used_after = used.saturating_add(data.len());
        let mut send_cap =
            self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
        if used_after > send_cap
            && let Some(new_cap) =
                self.grow_fast_send_cap(id.slot, core_slot, unsent_len.saturating_add(data.len()))
        {
            send_cap = new_cap as usize;
        }
        if used_after > send_cap || !self.endpoint.fast_path_write_has_room(data.len())
            && !self.endpoint.fast_path_write_fits(core_slot, used, data.len(), self.fast_path.as_ref().unwrap().pending_fast_rx[id.slot].charged)
        {
            self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
            return Ok(FastTxEmit::FallbackToCold);
        }
        let push_res = {
            let io = &mut self.io;
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.push_unsent_tx(id, core_slot, data, now, &mut self.endpoint, io)
        };
        match push_res {
            Ok(()) => {}
            Err(ChunkAllocError::Io(io_err)) => return Err(self.stop_with_error(io_err)),
            Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                return Ok(FastTxEmit::FallbackToCold);
            }
        }
        // Emit at most 1 partial segment immediately if `cwnd` has partial room,
        // respecting 1-frame caller transmit budgets.
        let drain = self.drain_fast_path_tx_conn(id, core_slot, now, 1)?;
        if drain.fallback_to_cold {
            let _ = self.flush_fast_path_staged_only()?;
            let synced = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(FastTxEmit::HandedOffToCold {
                emitted: drain.submissions,
                synced,
            });
        }
        Ok(FastTxEmit::QueuedUnsent(drain.submissions))
    }

    /// Drain up to `max_tx` wire transmissions from the per-turn coalescing pool.
    #[inline(never)]
    fn flush_pending_fast_path_tx_budgeted(&mut self, max_tx: usize) -> Result<usize> {
        let mut emitted = 0usize;
        while emitted < max_tx
            && let Some(slot_idx) = self
                .fast_path
                .as_deref()
                .and_then(FastPathState::first_flushable_tx_slot)
        {
            match self.flush_pending_fast_path_tx_slot_outcome(slot_idx)? {
                FastTxEmit::Submitted => emitted += 1,
                FastTxEmit::QueuedUnsent(n) | FastTxEmit::HandedOffToCold { emitted: n, .. } => {
                    emitted += n;
                }
                FastTxEmit::FallbackToCold => break,
            }
        }
        Ok(emitted)
    }

    #[inline(never)]
    fn flush_pending_fast_path_tx_slot_outcome(&mut self, slot_idx: usize) -> Result<FastTxEmit> {
        let mut local = core::mem::MaybeUninit::<[u8; FAST_PATH_PENDING_TX_BUF_BYTES]>::uninit();
        let (id, core_slot, len, pending_now) = {
            let Some(fast_path) = self.fast_path.as_deref_mut() else {
                return Ok(FastTxEmit::FallbackToCold);
            };
            let pmeta = fast_path.pending_tx_meta[slot_idx];
            let len = usize::from(pmeta.len);
            // It is free, or held.
            if len == 0 {
                return Ok(FastTxEmit::FallbackToCold);
            }
            let id = ConnId {
                instance: self.instance,
                slot: pmeta.conn_slot as usize,
                generation: pmeta.generation,
            };
            let core_slot = pmeta.core_slot;
            let pending_now = pmeta.last_now;
            #[allow(unsafe_code)]
            // SAFETY: `len <= FAST_PATH_PENDING_TX_BUF_BYTES`; `pending_tx_bufs[slot_idx][..len]`
            // is initialized and disjoint from stack-local `local`.
            unsafe {
                ptr::copy_nonoverlapping(
                    fast_path.pending_tx_bufs[slot_idx].as_ptr(),
                    local.as_mut_ptr().cast::<u8>(),
                    len,
                );
            }
            // Clear pending state BEFORE emitting so re-entrant cold sync or
            // backend auto-flush can never double-emit or reverse byte order.
            fast_path.clear_pending_tx_slot(slot_idx);
            (id, core_slot, len, pending_now)
        };
        if self.stopped {
            return Ok(FastTxEmit::FallbackToCold);
        }
        #[allow(unsafe_code)]
        // SAFETY: `local[..len]` was just initialized above.
        let payload = unsafe { core::slice::from_raw_parts(local.as_ptr().cast::<u8>(), len) };
        let tx_now = self.now.max(pending_now);
        if let Err(error) = self.advance_fast_path_clock_if_needed(tx_now) {
            if self.stopped {
                return Err(error);
            }
            let synced =
                self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, self.now)?;
            return Ok(FastTxEmit::HandedOffToCold { emitted: 0, synced });
        }
        let chunk_cap = self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .map_or(FAST_PATH_RETX_SLOT_BYTES, |h| {
                usize::from(h.mss).min(FAST_PATH_RETX_SLOT_BYTES)
            })
            .max(1);
        let chunk = len.min(chunk_cap);
        // `#263` §3.1 P0 defensive Nagle guard (RFC 896): never emit a sub-MSS
        // segment while unacked data is in flight when Nagle is enabled; hand
        // off cleanly to cold `SendBuffer` so cold Nagle holds until ACK/MSS.
        let nagle_blocks = {
            let fast_path = self.fast_path.as_ref().unwrap();
            (fast_path.conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY) == 0
                && self
                    .endpoint
                    .fast_path_slot_hot(core_slot)
                    .is_some_and(|h| h.has_flight() && chunk < usize::from(h.mss))
        };
        if nagle_blocks {
            core::hint::cold_path();
            let synced =
                self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, tx_now)?;
            return Ok(FastTxEmit::HandedOffToCold { emitted: 0, synced });
        }
        match self.emit_fast_path_tx_outcome(id, core_slot, &payload[..chunk], tx_now)? {
            FastTxEmit::Submitted => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    if self
                        .fast_path
                        .as_deref_mut()
                        .unwrap()
                        .try_alloc_and_store_pending_tx(id, core_slot, tail, chunk_cap, tx_now)
                        .is_none()
                    {
                        let synced = self.flush_pending_fast_path_tx_cold_fallback(
                            id, core_slot, tail, tx_now,
                        )?;
                        return Ok(FastTxEmit::HandedOffToCold { emitted: 1, synced });
                    }
                }
                Ok(FastTxEmit::Submitted)
            }
            FastTxEmit::QueuedUnsent(n) => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    match self.queue_cwnd_limited_fast_tx(id, core_slot, tail, tx_now)? {
                        FastTxEmit::QueuedUnsent(n2) => return Ok(FastTxEmit::QueuedUnsent(n + n2)),
                        FastTxEmit::HandedOffToCold {
                            emitted: n2,
                            synced,
                        } => {
                            return Ok(FastTxEmit::HandedOffToCold {
                                emitted: n + n2,
                                synced,
                            });
                        }
                        FastTxEmit::Submitted => return Ok(FastTxEmit::QueuedUnsent(n + 1)),
                        FastTxEmit::FallbackToCold => {
                            let synced = self.flush_pending_fast_path_tx_cold_fallback(
                                id, core_slot, tail, tx_now,
                            )?;
                            return Ok(FastTxEmit::HandedOffToCold { emitted: n, synced });
                        }
                    }
                }
                Ok(FastTxEmit::QueuedUnsent(n))
            }
            FastTxEmit::HandedOffToCold {
                emitted,
                mut synced,
            } => {
                if len > chunk {
                    let tail = &payload[chunk..len];
                    if synced {
                        synced = self.write_pending_tx_to_cold_or_spill(id, core_slot, tail);
                    } else {
                        self.spill_pending_fast_path_tx(id, core_slot, tail, None);
                    }
                }
                Ok(FastTxEmit::HandedOffToCold { emitted, synced })
            }
            FastTxEmit::FallbackToCold => {
                core::hint::cold_path();
                let synced =
                    self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, payload, tx_now)?;
                Ok(FastTxEmit::HandedOffToCold { emitted: 0, synced })
            }
        }
    }

    /// Append committed coalesced bytes into cold `SendBuffer`, or spill any
    /// refused tail into `conn_unsent_tx` + `handoff_pending` (returning `false` if spilled).
    #[cold]
    #[inline(never)]
    fn write_pending_tx_to_cold_or_spill(
        &mut self,
        id: ConnId,
        core_slot: u32,
        payload: &[u8],
    ) -> bool {
        let Some(core) = self
            .connections
            .get(id.slot)
            .filter(|s| s.generation == id.generation)
            .and_then(|s| s.value.as_ref())
            .filter(|c| !c.abort_requested && !c.released)
            .map(|c| c.core)
        else {
            return true;
        };
        if let Some(fp) = self.fast_path.as_ref() {
            debug_assert!(!fp.conn_has_unsent_tx(core_slot));
            debug_assert!(fp.conn_tx_fifo[core_slot as usize].is_empty());
            debug_assert!(!fp.conn_has_chunk_retx(core_slot));
        }
        debug_assert!(
            self.endpoint
                .fast_path_slot_hot(core_slot)
                .is_none_or(|hot| !hot.fast_ok())
        );
        debug_assert!(
            self.endpoint
                .fast_path_conn_state(core)
                .is_none_or(|core_state| !core_state.sync_pending)
        );
        let before = self.handoff_returns();
        let rest = match self
            .endpoint
            .fast_path_inject_unsent(core, payload, crate::check_write_state)
        {
            Ok(accepted) if accepted == payload.len() => return true,
            Ok(accepted) => &payload[accepted..],
            Err(Error::Tcp(
                ntcp::EndpointError::Connection(ntcp::Error::WouldBlock | ntcp::Error::NoMemory)
                | ntcp::EndpointError::FastPathPending,
            )) => payload,
            Err(_) => return true,
        };
        // `fast_path_inject_unsent` (`SendWriteKind::Copy`) may refuse or take only a prefix when
        // `tx_pool` has no open tail and `buffer_room()` is smaller than a full chunk or under
        // memory pressure, whereas `push_unsent_tx_cold_spill` can charge an exact-sized heap
        // `TxChunk` for `rest`. Once `rest` lives in `conn_unsent_tx` as a paid `ChunkRef`,
        // `drain_unsent_tx_to_cold` (`SendWriteKind::Shared { new_entries: 1 }`) may accept it
        // immediately without needing any further `BufferMemory` room, so try it before parking
        // the connection in `handoff_pending`.
        let spilled_to_chunk = {
            let fp = self.fast_path.as_deref_mut().unwrap();
            fp.held_tx_slot(core_slot).is_none()
                && fp.push_unsent_tx_cold_spill(id, core_slot, rest, &mut self.endpoint).is_ok()
        };
        if spilled_to_chunk {
            if self.drain_unsent_tx_to_cold(core_slot) {
                let _ = self
                    .fast_path
                    .as_deref_mut()
                    .unwrap()
                    .clear_handoff_pending(core_slot);
                self.sync_handoff_wait_state();
                self.wake_members_for_memory();
                return true;
            }
            self.record_handoff_blocked(self.now, before, 0);
            return false;
        }
        if let Some(c) = self.connections[id.slot].value.as_mut() {
            c.write_waiting = Some(crate::TxTimestampRequest::default());
        }
        let held = self.fast_path.as_deref_mut().unwrap().hold_tx(id, core_slot, rest);
        assert!(held, "the slot they come from is free");
        self.record_handoff_blocked(self.now, before, rest.len());
        false
    }

    /// Cold fallback when coalesced bytes cannot emit on the fast path: syncs flights and appends `payload`
    /// in FIFO order to cold `SendBuffer` (or `conn_unsent_tx`). It gets a place first, as the stack may take
    /// only a part. `WouldBlock` if there is none: then others have every slot, and the heap refuses. The
    /// writer hears of room.
    #[cold]
    #[inline(never)]
    fn flush_pending_fast_path_tx_cold_fallback(
        &mut self,
        id: ConnId,
        core_slot: u32,
        payload: &[u8],
        now: Instant,
    ) -> Result<bool> {
        let fp = self.fast_path.as_deref_mut().unwrap();
        let has_place = fp.hold_tx(id, core_slot, payload) || fp.push_unsent_tx_cold_spill(id, core_slot, payload, &mut self.endpoint).is_ok();
        if !has_place && let Some(c) = self.connections[id.slot].value.as_mut() {
            c.write_waiting = Some(crate::TxTimestampRequest::default());
        }
        let synced = self.sync_conn_fast_state_to_cold_with_reason(core_slot, now, FastPathExitReason::TxFallback)?;
        if has_place { Ok(synced) } else { Err(Error::WouldBlock(crate::BlockReason::SendBuffer)) }
    }

    /// Takes the octets of `core_slot` out of their slot, held or not.
    #[cold]
    #[inline(never)]
    fn take_tx_slot(&mut self, core_slot: u32) -> Option<(ConnId, [u8; FAST_PATH_PENDING_TX_BUF_BYTES], usize)> {
        let fp = self.fast_path.as_deref_mut()?;
        let (slot_idx, len) = fp.free_tx_slot(core_slot)?;
        let meta = fp.pending_tx_meta[slot_idx];
        let id = ConnId { instance: self.instance, slot: meta.conn_slot as usize, generation: meta.generation };
        Some((id, fp.pending_tx_bufs[slot_idx], len))
    }

    /// The hand-over of `core_slot` is refused: what it has in a slot leaves that to others, if the heap has a block.
    #[inline]
    fn spill_and_record_handoff_blocked(
        &mut self,
        core_slot: u32,
        now: Instant,
        before: Option<u64>,
        copied: usize,
    ) {
        if self.fast_path.as_ref().is_some_and(|r| r.has_tx_slot(core_slot))
            && let Some((id, octets, len)) = self.take_tx_slot(core_slot)
        {
            self.spill_pending_fast_path_tx_with_copied(id, core_slot, &octets[..len], before, copied);
        } else {
            self.record_handoff_blocked(now, before, copied);
        }
    }

    /// Keeps `bytes`, the youngest of their connection, behind its unsent ones, or in a slot if the heap refuses. They
    /// come from a slot, or go behind such that do, so one is free.
    #[cold]
    #[inline(never)]
    fn spill_pending_fast_path_tx(&mut self, id: ConnId, core_slot: u32, bytes: &[u8], before: Option<u64>) {
        self.spill_pending_fast_path_tx_with_copied(id, core_slot, bytes, before, 0);
    }

    #[cold]
    #[inline(never)]
    fn spill_pending_fast_path_tx_with_copied(
        &mut self,
        id: ConnId,
        core_slot: u32,
        bytes: &[u8],
        before: Option<u64>,
        copied: usize,
    ) {
        let now = self.now;
        let fp = self.fast_path.as_deref_mut().unwrap();
        // Nothing goes past what is held already.
        let held_bytes = if fp.held_tx_slot(core_slot).is_some()
            || fp.push_unsent_tx_cold_spill(id, core_slot, bytes, &mut self.endpoint).is_err()
        {
            let held = fp.hold_tx(id, core_slot, bytes);
            assert!(held, "the slot they come from is free");
            bytes.len()
        } else {
            0
        };
        self.record_handoff_blocked(now, before, copied.saturating_add(held_bytes));
    }

    /// Expand `FastPathRetxRing`'s active window or evict an occupied target slot
    /// before `fast_path_tx_reply_pipelined` runs.
    /// Returns `true` when the caller (`current_core_slot`) can proceed on the
    /// fast path, or `false` if eviction failed (preserving the occupied slot
    /// 100% intact!) or the ring wrapped onto `current_core_slot` itself at max
    /// capacity (`FAST_PATH_RETX_SLOTS`).
    #[cold]
    #[inline(never)]
    fn handle_retx_ring_wrap_eviction(
        &mut self,
        evicted_core_slot: u32,
        current_core_slot: u32,
    ) -> bool {
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if let Some(ring) = fast_path.retx_ring.as_mut()
                && ring.active_cap() < FAST_PATH_RETX_SLOTS
                && ring.expand_active_window()
            {
                fast_path.retx_ring_peak_slots = fast_path.retx_ring_peak_slots.max(ring.active_cap() as u32);
                debug_assert!(ring.next_slot_occupied().is_none());
                return true;
            }
        }
        if !self
            .sync_conn_fast_state_to_cold_with_reason(
                evicted_core_slot,
                self.now,
                FastPathExitReason::RetxRingEviction,
            )
            .unwrap_or(false)
        {
            // Cold handoff refused (e.g., memory budget full): DO NOT retire
            // or overwrite the occupied slot — reject the new fast TX cleanly.
            let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
            return false;
        }
        self.fast_path.as_deref_mut().unwrap().stats.retx_ring_evictions += 1;
        if evicted_core_slot == current_core_slot
            || self
                .fast_path
                .as_ref()
                .unwrap()
                .retx_ring
                .as_ref()
                .and_then(|r| r.next_slot_occupied())
                .is_some()
        {
            let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
            return false;
        }
        true
    }

    /// Defer flushing staged fast-path TX frames on async backends while more
    /// connections from the current RX burst remain unread, or while this
    /// connection is replying to the current RX burst and other connections in
    /// the burst remain unreplied (covering both interleaved read-write callers
    /// such as `ntcp-mux` and read-all-then-write-all callers such as `xylem`).
    /// Unrelated sends with `active_fast_rx_live == 0` flush immediately, as
    /// does the last replied connection in the burst (`B = 1` adds zero
    /// latency), every `tx_flush_threshold` frames, or the next `drive`.
    #[inline(always)]
    fn should_defer_fast_path_tx_flush_fp(
        tx_completion: ntcp_io::TxCompletion,
        r: &FastPathState,
        was_in_rx_burst: bool,
    ) -> bool {
        if tx_completion == ntcp_io::TxCompletion::Synchronous {
            return false;
        }
        if r.tx_staged_since_flush == 0 && r.tx_packet_staged == 0 {
            return false;
        }
        if r.active_fast_rx_live != 0 {
            return true;
        }
        if !was_in_rx_burst {
            return false;
        }
        let count = r.active_fast_rx_count;
        if count == 0 {
            return false;
        }
        let full_mask = if count >= 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        (full_mask & !r.burst_replied_mask) != 0
    }

    #[inline(always)]
    fn should_defer_fast_path_tx_flush(&self, was_in_rx_burst: bool) -> bool {
        let Some(r) = self.fast_path.as_ref() else {
            return false;
        };
        Self::should_defer_fast_path_tx_flush_fp(self.tx_completion, r, was_in_rx_burst)
    }

    /// Internal: push already-staged backend RPC TX frames without re-checking
    /// `pending_tx_mask`.
    #[inline(never)]
    pub(crate) fn flush_fast_path_staged_only(&mut self) -> Result<usize> {
        let (has_fast_staged, has_pkt_staged) = self
            .fast_path
            .as_ref()
            .map_or((false, false), |r| {
                (r.tx_staged_since_flush != 0, r.tx_packet_staged != 0)
            });
        if !has_fast_staged && !has_pkt_staged && self.tx_staged == 0 {
            return Ok(0);
        }
        let mut rem_fast = 0usize;
        if has_fast_staged {
            rem_fast = match self.io.flush_fast_path_staged() {
                Ok(rem) => rem,
                Err(error) => return Err(self.stop_with_error(error)),
            };
        }
        let mut rem_pkt = 0usize;
        if has_pkt_staged || self.tx_staged != 0 {
            rem_pkt = match self.io.flush_transmit() {
                Ok(rem) => rem,
                Err(error) => return Err(self.stop_with_error(error)),
            };
        }
        let remaining = rem_fast.saturating_add(rem_pkt);
        self.tx_staged = remaining;
        if let Some(fast_path) = self.fast_path.as_deref_mut() {
            fast_path.tx_staged_since_flush = rem_fast;
            fast_path.tx_packet_staged = rem_pkt;
        }
        Ok(remaining)
    }

    fn finish_fast_path_rx_burst_budgeted(
        &mut self,
        max_tx: usize,
        tx_blocked: &mut bool,
    ) -> Result<usize> {
        let Some((burst_len, fast_count)) = self
            .fast_path
            .as_ref()
            .map(|r| (r.active_rx_burst_len, r.active_fast_rx_count))
        else {
            return Ok(0);
        };
        let mut subs = 0usize;
        let mut rem_tx = max_tx;
        if rem_tx != 0 && self.fast_path.as_ref().is_some_and(|r| r.pending_tx_live != 0) {
            let emitted = self.flush_pending_fast_path_tx_budgeted(rem_tx)
                .inspect_err(|_| self.abort_unsettled_fast_path_rx_burst())?;
            subs += emitted;
            rem_tx = rem_tx.saturating_sub(emitted);
        }
        if rem_tx != 0
            && self
                .fast_path
                .as_ref()
                .is_some_and(|r| !r.pending_imm_acks.is_empty())
        {
            let emitted = self.drain_pending_imm_acks_budgeted(rem_tx, tx_blocked)
                .inspect_err(|_| self.abort_unsettled_fast_path_rx_burst())?;
            subs += emitted;
            rem_tx = rem_tx.saturating_sub(emitted);
        }
        if burst_len == 0 && fast_count == 0 {
            if max_tx != 0 {
                let _ = self.flush_fast_path_staged_only()?;
            }
            return Ok(subs);
        }
        let (mut charged, mut memory) = (0, 0);
        if self.fast_path.as_ref().unwrap().active_fast_rx_live != 0
            || self.fast_path.as_ref().unwrap().pending_fast_rx_count != 0
        {
            core::hint::cold_path();
            (charged, memory) = self.promote_unconsumed_fast_rx_slots()?;
        }
        self.endpoint.fast_path_end_burst(charged, memory);
        // The promise is spent. A later ACK or flush failure only has to release the burst.
        let count = self.fast_path.as_ref().unwrap().active_fast_rx_count;
        if count != 0 {
            let full_mask = if count >= 64 {
                u64::MAX
            } else {
                (1u64 << count) - 1
            };
            let (unreplied, burst_imm_mask) = {
                let fp_ref = self.fast_path.as_ref().unwrap();
                (
                    full_mask & !fp_ref.burst_replied_mask,
                    fp_ref.burst_immediate_ack_mask,
                )
            };
            // A buffered reply may still be blocked on the next drive. With no transmit budget
            // left, the usual paths queue immediate ACKs and arm delayed ones. A reply that
            // actually leaves clears the debt before either can send a second ACK.
            if unreplied != 0 {
                let mut imm_mask = unreplied & burst_imm_mask;
                if imm_mask != 0 {
                    core::hint::cold_path();
                    imm_mask &= !self.burst_acks_that_wait_for_readers(imm_mask);
                }
                let delack_mask = unreplied & !imm_mask;
                if imm_mask != 0 {
                    core::hint::cold_path();
                    subs += self.emit_immediate_burst_acks_budgeted(imm_mask, rem_tx, tx_blocked)
                        .inspect_err(|_| self.release_failed_fast_path_rx_burst())?;
                }
                if delack_mask != 0 {
                    self.arm_unreplied_burst_delacks(delack_mask);
                }
            }
        }
        if max_tx != 0 {
            let _ = self.flush_fast_path_staged_only()
                .inspect_err(|_| self.release_failed_fast_path_rx_burst())?;
        }
        let rem_burst_len = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let rem = fast_path.active_rx_burst_len;
            fast_path.active_fast_rx_count = 0;
            fast_path.active_fast_rx_live = 0;
            fast_path.active_rx_burst_len = 0;
            fast_path.burst_replied_mask = 0;
            fast_path.burst_immediate_ack_mask = 0;
            rem
        };
        if rem_burst_len != 0 {
            self.io.release_rx_burst(rem_burst_len);
        }
        Ok(subs)
    }

    /// Those connections of the burst, among `mask`, whose ACK waits for the application to read what
    /// it has unread here, and marks them for that read.
    #[cold]
    #[inline(never)]
    fn burst_acks_that_wait_for_readers(&mut self, mask: u64) -> u64 {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let (mut left, mut waiting) = (mask, 0u64);
        while left != 0 {
            let idx = left.trailing_zeros() as usize;
            left &= left - 1;
            let ActiveFastRx { conn_slot, core_slot } = fast_path.active_fast_rx[idx];
            if fast_path.conn_has_pending_rx(conn_slot as usize)
                && self.endpoint.fast_path_ack_waits_for_reader(core_slot)
            {
                fast_path.pending_fast_rx[conn_slot as usize].ack_waits = true;
                waiting |= 1u64 << idx;
            }
        }
        waiting
    }

    /// Those of `mask` whose ACK would not wait even if the application left the burst unread.
    #[cold]
    #[inline(never)]
    fn burst_acks_that_do_not_wait(&self, mask: u64) -> u64 {
        let active = &self.fast_path.as_deref().unwrap().active_fast_rx;
        let waits = |idx: &u32| self.endpoint.fast_path_ack_waits_for_reader(active[*idx as usize].core_slot);
        (0..u64::BITS).filter(|idx| mask >> idx & 1 != 0 && !waits(idx)).fold(0, |m, idx| m | 1 << idx)
    }

    /// The application has read all that `conn_slot` held, for which an ACK waited. It goes out with
    /// the next drive unless an answer carries it before.
    #[cold]
    #[inline(never)]
    fn ack_after_read(&mut self, conn_slot: usize) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.pending_fast_rx[conn_slot].ack_waits = false;
        let core_slot = fast_path.native_to_core[conn_slot].core_slot;
        if self.endpoint.fast_path_read_calls_for_ack(core_slot) {
            queue_fast_ack(&mut fast_path.pending_imm_acks, core_slot);
        }
    }

    /// Emit up to `max_tx` immediate fast-path pure ACKs (RFC 5681 §4.2) for
    /// unreplied burst connections flagged by `need_immediate_ack: true`, using
    /// 2-step `prepare`/`commit` (`#270` #1). When `max_tx` is exhausted, defers
    /// remaining slots into `pending_imm_acks` so the connection stays on the
    /// fast path and drains on the next drive (or piggybacks on a reply).
    #[cold]
    #[inline(never)]
    fn prepare_fast_path_ack_batch_ctx(&mut self) -> (u32, u32, bool) {
        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let egress_ok = self.host.fast_path_egress_table().is_some();
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.egress_valid = egress_ok;
        let now = self.now;
        (
            fast_path.cached_now_us(now, timebase),
            fast_path.cached_ts_tick(now, timebase, granularity),
            tcp_csum_offload,
        )
    }

    #[cold]
    #[inline(never)]
    fn emit_immediate_burst_acks_budgeted(
        &mut self,
        mut imm_mask: u64,
        max_tx: usize,
        tx_blocked: &mut bool,
    ) -> Result<usize> {
        let (now_us, ts_tick, tcp_csum_offload) = self.prepare_fast_path_ack_batch_ctx();
        let mut emitted = 0usize;
        let mut blocked = false;
        while imm_mask != 0 {
            let idx = imm_mask.trailing_zeros() as usize;
            imm_mask &= imm_mask - 1;
            let (conn_slot, core_slot, generation, active) = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let active = fast_path.active_fast_rx[idx];
                let conn_slot = active.conn_slot as usize;
                let core_slot = active.core_slot;
                if fast_path.native_to_core[conn_slot].burst_idx == idx as u8 {
                    fast_path.native_to_core[conn_slot].burst_idx = u8::MAX;
                }
                let cmeta = fast_path.core_to_native[core_slot as usize];
                (conn_slot, core_slot, cmeta.generation, cmeta.active)
            };
            if !active {
                continue;
            }
            let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else {
                continue;
            };
            // The drain also handles connections the stack has parked meanwhile.
            let parked = self.endpoint.fast_path_slot_sync_pending(core_slot);
            if !(hot.fast_ok() || parked) || (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) == 0 {
                continue;
            }
            if parked || blocked || emitted >= max_tx {
                queue_fast_ack(&mut self.fast_path.as_deref_mut().unwrap().pending_imm_acks, core_slot);
                continue;
            }
            match self.emit_one_fast_pure_ack(
                conn_slot,
                core_slot,
                generation,
                now_us,
                ts_tick,
                tcp_csum_offload,
            )? {
                PureAckOutcome::Submitted => emitted += 1,
                PureAckOutcome::Blocked => {
                    blocked = true;
                    *tx_blocked = true;
                }
                PureAckOutcome::Fallback => {}
            }
        }
        Ok(emitted)
    }

    /// Drain up to `max_tx` deferred fast-path immediate pure ACKs from
    /// `pending_imm_acks`. Entries whose ACK and window a reply has carried since are dropped without
    /// consuming budget. If the stack cannot take the flights, we still own the ACK and can send it
    /// without buffer memory. The usual commit clears the debt before the eventual hand-over.
    #[cold]
    #[inline(never)]
    fn drain_pending_imm_acks_budgeted(
        &mut self,
        max_tx: usize,
        tx_blocked: &mut bool,
    ) -> Result<usize> {
        let (now_us, ts_tick, tcp_csum_offload) = self.prepare_fast_path_ack_batch_ctx();
        let mut emitted = 0usize;
        let mut remaining = self.fast_path.as_ref().map_or(0, |fp| fp.pending_imm_acks.len());
        while emitted < max_tx && remaining != 0 {
            remaining -= 1;
            let Some(core_slot) = self
                .fast_path
                .as_deref_mut()
                .and_then(|fp| fp.pending_imm_acks.pop_front())
            else {
                break;
            };
            let Some(cmeta) = self
                .fast_path
                .as_ref()
                .and_then(|fp| fp.core_to_native.get(core_slot as usize).copied())
            else {
                continue;
            };
            if !cmeta.active {
                continue;
            }
            if let Some(hot) = self.endpoint.fast_path_slot_hot_if_ok(core_slot) {
                if (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) == 0
                    && !self.fast_path_window_update_due(cmeta.conn_slot as usize, core_slot, cmeta.generation)
                {
                    continue;
                }
            } else {
                let _ = self.sync_conn_fast_state_to_cold_at(core_slot, self.now)?;
                self.endpoint.fast_path_update_window_after_exit(core_slot);
                let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot) else { continue };
                // A read can also queue a parked connection just to update its window.
                if !(hot.fast_ok() || self.endpoint.fast_path_slot_sync_pending(core_slot))
                    || hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING == 0
                    || self.fast_path.as_ref().unwrap().conn_delack_slot[core_slot as usize] != FAST_PATH_NONE_U16
                {
                    continue;
                }
                if (hot.neigh_id == FAST_PATH_NONE_U16 || self.host.fast_path_egress_table().is_none())
                    && let Some(core) = self.endpoint.fast_path_connection_id(core_slot)
                {
                    let _ = self.prepare_fast_path_egress_for_grad(core, core_slot as usize);
                }
                self.fast_path.as_deref_mut().unwrap().egress_valid = self.host.fast_path_egress_table().is_some();
            }
            match self.emit_one_fast_pure_ack(
                cmeta.conn_slot as usize,
                core_slot,
                cmeta.generation,
                now_us,
                ts_tick,
                tcp_csum_offload,
            )? {
                PureAckOutcome::Submitted => emitted += 1,
                PureAckOutcome::Blocked => {
                    *tx_blocked = true;
                    // It may have left; if handoff was also blocked, `emit_one_fast_pure_ack`
                    // already re-queued `core_slot` into `pending_imm_acks`. Stop draining this
                    // turn while the TX ring is full.
                    self.endpoint.fast_path_update_window_after_exit(core_slot);
                    break;
                }
                PureAckOutcome::Fallback => {
                    // It has left: the exit takes an owed ACK along, but not a window update.
                    self.endpoint.fast_path_update_window_after_exit(core_slot);
                }
            }
        }
        Ok(emitted)
    }

    #[cold]
    #[inline(never)]
    fn requeue_parked_pure_ack(&mut self, core_slot: u32) {
        if self.endpoint.fast_path_slot_sync_pending(core_slot)
            && self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|hot| (hot.hot_flags & FAST_PATH_FLAG_ACK_PENDING) != 0)
            && let Some(fp) = self.fast_path.as_deref_mut()
            && fp.conn_delack_slot.get(core_slot as usize).copied() == Some(FAST_PATH_NONE_U16)
        {
            queue_fast_ack(&mut fp.pending_imm_acks, core_slot);
        }
    }

    #[cold]
    #[inline(never)]
    fn emit_one_fast_pure_ack(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        generation: u64,
        now_us: u32,
        ts_tick: u32,
        tcp_csum_offload: bool,
    ) -> Result<PureAckOutcome> {
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let prepared = if !self.fast_path.as_ref().unwrap().egress_valid {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            None
        } else {
            let (unread_rx_truesize, unread_rx_segs) =
                self.fast_path_unread_rx_accounting(conn_slot, generation);
            let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
                .try_into()
                .expect("exact 32 B TCP header region");
            match self.endpoint.fast_path_tx_pure_ack_prepare_pipelined(
                core_slot,
                now_us,
                ts_tick,
                unread_rx_truesize,
                unread_rx_segs,
                tcp_hdr,
            ) {
                Ok(p) => Some(p),
                Err(reason) => {
                    self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                    None
                }
            }
        };
        let Some(prepared) = prepared else {
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                self.now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(PureAckOutcome::Fallback);
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        let Some(prefix) = self.host.fast_path_egress_table_unchecked().get(prepared.neigh_id) else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            let _ = self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                self.now,
                FastPathExitReason::TxFallback,
            )?;
            return Ok(PureAckOutcome::Fallback);
        };
        let result = transmit_fast_path_frame_staged(
            #[cfg(not(feature = "tx-acceptance"))]
            &mut self.io,
            #[cfg(feature = "tx-acceptance")]
            &mut FastPathTx { io: &mut self.io, token: TxToken::Control },
            &mut self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload,
            prefix,
            prepared.ipv4_dst_be,
            &mut frame_hdr,
            tcp_len,
            &[],
            tcp_csum_offload,
        );

        match result {
            Ok(TxOutcome::Submitted) => {
                // Backend accepted pure ACK: commit (clears `FAST_PATH_FLAG_ACK_PENDING`).
                let _ = self.endpoint.fast_path_tx_pure_ack_commit_pipelined(prepared);
                count_tcp_frame(&mut self.tx_submitted, &mut self.tcp_delta, 1);
                self.counters.transmitted += 1;
                let should_flush = {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    fast_path.clear_delack_slot(core_slot);
                    fast_path.stats.fast_immediate_acks += 1;
                    fast_path.tx_staged_since_flush += 1;
                    fast_path.tx_staged_since_flush >= fast_path.tx_flush_threshold
                };
                if should_flush {
                    let _ = self.flush_fast_path_staged_only()?;
                }
                Ok(PureAckOutcome::Submitted)
            }
            Ok(TxOutcome::WouldBlock | TxOutcome::Rejected) => {
                // Drop uncommitted `prepared`: `FAST_PATH_FLAG_ACK_PENDING` stays set,
                // so `sync_conn_fast_state_to_cold_at` preserves `immediate_ack()`
                // in cold `Endpoint` without downgrading it to a delayed ACK!
                // If handoff to cold is also blocked by buffer memory, the connection
                // stays parked and still owns this pure ACK (which needs no buffer
                // memory), so re-queue it for retry once the TX ring unblocks.
                self.counters.backend_backpressure += 1;
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                let synced = self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    self.now,
                    FastPathExitReason::TxFallback,
                )?;
                if !synced {
                    self.requeue_parked_pure_ack(core_slot);
                }
                Ok(PureAckOutcome::Blocked)
            }
            Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                self.counters.backend_backpressure += 1;
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                let _ = self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    self.now,
                    FastPathExitReason::TxFallback,
                )?;
                Ok(PureAckOutcome::Fallback)
            }
            Err(TransmitError::Other(io_err)) => {
                let _ = self.sync_conn_fast_state_to_cold_with_reason(
                    core_slot,
                    self.now,
                    FastPathExitReason::TxFallback,
                );
                Err(self.stop_with_error(io_err))
            }
        }
    }

    #[inline(never)]
    fn arm_unreplied_burst_delacks(&mut self, mut unreplied: u64) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        let rx_instant = fast_path.burst_now_instant;
        let active_fast_rx = &fast_path.active_fast_rx;
        let native_to_core = &mut fast_path.native_to_core;
        let core_to_native = &fast_path.core_to_native;
        let conn_delack_slot = &mut fast_path.conn_delack_slot;
        let pending_imm_acks = &mut fast_path.pending_imm_acks;
        match fast_path.delack_ring.get_or_init() {
            Ok(ring) => {
                while unreplied != 0 {
                    let idx = unreplied.trailing_zeros() as usize;
                    unreplied &= unreplied - 1;
                    let active = active_fast_rx[idx];
                    let conn_slot = active.conn_slot as usize;
                    let core_slot = active.core_slot;
                    if native_to_core[conn_slot].burst_idx == idx as u8 {
                        native_to_core[conn_slot].burst_idx = u8::MAX;
                    }
                    if core_to_native[core_slot as usize].active
                        && let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot)
                        && (hot.fast_ok() || self.endpoint.fast_path_slot_sync_pending(core_slot))
                    {
                        // An ACK that is owed for an earlier burst, too, is due when it was.
                        if conn_delack_slot[core_slot as usize] != FAST_PATH_NONE_U16 {
                            continue;
                        }
                        let delay_ticks = self
                            .endpoint
                            .fast_path_delayed_ack_ticks_for_hot(core_slot, hot.hot_flags);
                        let due_at = rx_instant.saturating_add(delay_ticks);
                        let dslot = ring.arm(core_slot, due_at, |evicted_slot| {
                            if let Some(e) = conn_delack_slot.get_mut(evicted_slot as usize) {
                                *e = FAST_PATH_NONE_U16;
                            }
                            queue_fast_ack(pending_imm_acks, evicted_slot);
                        });
                        conn_delack_slot[core_slot as usize] = dslot;
                    }
                }
            }
            Err(_) => {
                core::hint::cold_path();
                while unreplied != 0 {
                    let idx = unreplied.trailing_zeros() as usize;
                    unreplied &= unreplied - 1;
                    let active = active_fast_rx[idx];
                    let conn_slot = active.conn_slot as usize;
                    let core_slot = active.core_slot;
                    if native_to_core[conn_slot].burst_idx == idx as u8 {
                        native_to_core[conn_slot].burst_idx = u8::MAX;
                    }
                    if core_to_native[core_slot as usize].active
                        && let Some(hot) = self.endpoint.fast_path_slot_hot(core_slot)
                        && (hot.fast_ok() || self.endpoint.fast_path_slot_sync_pending(core_slot))
                    {
                        queue_fast_ack(pending_imm_acks, core_slot);
                    }
                }
            }
        }
    }

    /// Promote an active borrowed `FastRxSlot` for `conn_slot` out of the
    /// active RX burst while preserving strict TCP stream order and keeping
    /// `FAST_PATH_OK` armed:
    /// - Payloads `<= 256 B` copybreak into the L2-resident LIFO `SmallRxPool`
    ///   (or append in-place when `pending_fast_rx[conn_slot]` is empty and the
    ///   coalesced length fits in `256 B`), leaving the backend mbuf untouched
    ///   for bulk `release_rx_burst` with zero `promote_rx_slot` / `RxFrame` /
    ///   atomic refcount churn (`#341`).
    /// - Payloads `<= 256 B` that find no place there are copied into the heap
    ///   chunk at the tail of `pending_fast_rx[conn_slot]`.
    /// - Larger payloads (or a refused allocation) go into `pending_fast_rx[conn_slot]`
    ///   by promotion while the frame budget permits, otherwise by copy.
    #[inline(never)]
    fn move_active_fast_rx_to_pending(&mut self, conn_slot: usize) -> Result<()> {
        let slot = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let s = fast_path.fast_rx_slots[conn_slot];
            if !s.is_active() {
                return Ok(());
            }
            fast_path.fast_rx_slots[conn_slot].clear();
            fast_path.active_fast_rx_live -= 1;
            s
        };

        let live = self.connections[conn_slot].generation == slot.generation
            && self.connections[conn_slot]
                .value
                .as_ref()
                .is_some_and(|c| !c.close_requested && !c.abort_requested && !c.released);
        if !live || slot.payload_len == 0 {
            self.maybe_release_empty_fast_path_rx_burst();
            return Ok(());
        }

        let payload_len = usize::from(slot.payload_len);
        if payload_len <= SMALL_RX_BYTES {
            #[allow(unsafe_code)]
            // SAFETY: `slot.payload_ptr` is valid inside the active
            // burst prior to `maybe_release_empty_fast_path_rx_burst`.
            let src = unsafe { core::slice::from_raw_parts(slot.payload_ptr, payload_len) };
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if fast_path.try_copybreak_small_rx(conn_slot, src, slot.payload_len, true)
                || fast_path.append_small_rx(conn_slot, src)
            {
                self.maybe_release_empty_fast_path_rx_burst();
                return Ok(());
            }
        }

        self.promote_active_fast_rx_frame_slow(conn_slot, slot)
    }

    #[cold]
    #[inline(never)]
    fn promote_active_fast_rx_frame_slow(
        &mut self,
        conn_slot: usize,
        slot: FastRxSlot,
    ) -> Result<()> {
        let frame = self.promote_fast_rx_slot_frame(slot)?;
        // `#263` §3.3: release active RX burst mbufs AFTER `promote_rx_slot` and
        // any `slot.payload_ptr` copy finish.
        self.maybe_release_empty_fast_path_rx_burst();
        let fp = self.fast_path.as_deref_mut().unwrap();
        fp.push_pending_fast_rx_frame(conn_slot, frame);
        Ok(())
    }

    /// A standalone handoff may already have cleaned up before propagating its error.
    #[cold]
    fn abort_unsettled_fast_path_rx_burst(&mut self) {
        if self.has_active_fast_path_rx_burst() {
            self.abort_active_fast_path_rx_burst(0, 0, 0);
        }
    }

    /// Slots before `start` have already replaced their queue charges. Include their
    /// totals when settling the rest, while the burst still owns its promise.
    #[cold]
    #[inline(never)]
    fn abort_active_fast_path_rx_burst(
        &mut self,
        start: usize,
        mut charged: usize,
        mut memory: usize,
    ) {
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        for i in start..fast_path.active_fast_rx_count {
            let conn_slot = fast_path.active_fast_rx[i].conn_slot as usize;
            let queue = &mut fast_path.pending_fast_rx[conn_slot];
            let new = queue.memory();
            if new != queue.charged {
                charged += core::mem::replace(&mut queue.charged, new);
                memory += new;
            }
        }
        self.endpoint.fast_path_end_burst(charged, memory);
        self.release_failed_fast_path_rx_burst();
    }

    #[cold]
    fn release_failed_fast_path_rx_burst(&mut self) {
        let release_len = self.fast_path.as_deref_mut().unwrap().take_and_reset_active_rx_burst();
        // An error preparing a drive skips its usual return of unused shared room.
        self.wake_members_for_memory();
        if release_len != 0 {
            self.io.release_rx_burst(release_len);
        }
    }

    /// Promote unconsumed active `FastRxSlot`s at burst finish into owned
    /// `small_rx` / `pending_fast_rx` queues, keeping `FAST_PATH_OK` armed. Gives what was charged for
    /// these queues, and what they take now.
    #[inline(never)]
    fn promote_unconsumed_fast_rx_slots(&mut self) -> Result<(usize, usize)> {
        let count = self.fast_path.as_ref().unwrap().active_fast_rx_count;
        let (mut charged, mut memory) = (0, 0);
        for i in 0..count {
            let conn_slot = self.fast_path.as_ref().unwrap().active_fast_rx[i].conn_slot as usize;
            if self.fast_path.as_ref().unwrap().fast_rx_slots[conn_slot].is_active()
                && let Err(err) = self.move_active_fast_rx_to_pending(conn_slot)
            {
                self.abort_active_fast_path_rx_burst(i, charged, memory);
                return Err(err);
            }
            if self.fast_path.as_ref().unwrap().conn_has_pending_rx(conn_slot) {
                let queue = &mut self.fast_path.as_deref_mut().unwrap().pending_fast_rx[conn_slot];
                let new = queue.memory();
                (charged, memory) = (charged + core::mem::replace(&mut queue.charged, new), memory + new);
                if let Some(conn) = self.connections[conn_slot].value.as_mut()
                    && conn.read_waiting
                {
                    conn.pending_events |= READABLE;
                    self.ready.push(conn_slot);
                }
                self.clear_empty_reader_slot(conn_slot);
            }
        }
        Ok((charged, memory))
    }

    // =========================================================================
    // Transparent always-on RPC fast path for standard Network APIs
    // (`drive`, `try_read*`, `try_write`, `push`, `write_turn`, `readiness`)
    // =========================================================================

    /// Unified RX burst loop for standard [`Network::drive`] when at least one
    /// small-RPC flow is active (`has_active_fast_path_flows()`).
    ///
    /// - Fast-path packets (`FastData` / `FastPureAck`) bypass `RxFrame`,
    ///   `RxQueue`, `SlotQueue`, and cold `Connection` completely, leaving
    ///   borrowed `FastRxSlot`s ready for zero-copy `try_read` / `try_read_len`
    ///   and signaling `Event::Readable` directly onto `self.ready`.
    /// - Slow / Bulk / non-fast / IPv6 / ARP / SYN / FIN / LRO / foreign-flow
    ///   packets fall through seamlessly to `deliver_burst_slow_run` (SW GRO +
    ///   pure-ACK batching) or `drive_fast_path_slow_slot`.
    /// - Immediate pure ACKs (`need_immediate_ack`) are emitted and flushed
    ///   before returning so wire timing matches cold `drive_receive` ->
    ///   `drive_egress` 1:1.
    ///
    /// Returns `(received_packets, offered, fast_tx_segs, fast_tx_submissions)`.
    /// `offered` is the burst the backend was asked for
    /// ([`ntcp_io::PacketIo::rx_burst_len`] of `cap`), so `received_packets <
    /// offered` means the device came up short.
    /// `report.received` and `receive_work` are incremented here (NOT
    /// `self.counters.received`, which `Network::drive` updates once at the
    /// end); `fast_tx_segs` were already counted in `self.counters.transmitted`
    /// so `Network::drive` adds them to `report.transmitted` without
    /// double-counting counters, while charging `fast_tx_submissions` against
    /// `WorkBudget::transmit`.
    #[inline(never)]
    pub(crate) fn drive_rx_burst_fast_path(
        &mut self,
        now: Instant,
        cap: usize,
        tx_budget: usize,
        receive_work: &mut usize,
        report: &mut DriveReport,
    ) -> Result<(usize, usize, usize, usize)> {
        let mut fast_tx_segs = 0usize;
        let mut fast_tx_subs = 0usize;
        if self.has_active_fast_path_rx_burst() {
            let tx_before = self.counters.transmitted;
            fast_tx_subs += self.finish_fast_path_rx_burst_budgeted(tx_budget, &mut report.tx_blocked)?;
            fast_tx_segs += (self.counters.transmitted - tx_before) as usize;
        }
        let rem_tx_budget = tx_budget.saturating_sub(fast_tx_subs);
        let room = cap.min(RX_BURST_MAX);
        if room == 0 {
            return Ok((0, 0, fast_tx_segs, fast_tx_subs));
        }
        let burst_cap = self.io.rx_burst_len(room);
        debug_assert!((1..=room).contains(&burst_cap), "rx_burst_len {burst_cap} for {room}");
        if self.rx_burst_slots.is_none() {
            self.alloc_rx_burst_slots_cold()?;
        }
        let received = {
            let slots = self.rx_burst_slots.as_deref_mut().unwrap();
            match self.io.receive_rx_burst(&mut slots[..burst_cap]) {
                Ok(0) => return Ok((0, burst_cap, fast_tx_segs, fast_tx_subs)),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok((0, burst_cap, fast_tx_segs, fast_tx_subs));
                }
                Err(e) => return Err(Error::Backend(e)),
            }
        };
        #[cfg(feature = "arrival-log")]
        self.arrival.sample_poll();

        let now_us = self.begin_fast_path_rx_burst(now, received);
        let slots = self.rx_burst_slots.take().unwrap();

        let result: Result<()> = (|| {
            let (processed, core_res) = self.drive_rx_burst_core(&slots[..received], now, now_us);
            self.rx_burst_slots = Some(slots);
            *receive_work += processed;
            report.received += processed;
            core_res?;

            // All slots[..received] have been processed: clear `in_rx_burst_loop`
            // BEFORE emitting immediate ACKs or returning so early mbuf release
            // may run once the loop is complete.
            self.fast_path.as_deref_mut().unwrap().in_rx_burst_loop = false;

            // Emit immediate pure ACKs (RFC 5681 §4.2 / delayed_ack_us == 0)
            // inline on Synchronous backends, and defer on async backends
            // (`NextPoll` / `Counter`) so replies written in the same poll turn
            // piggyback the ACK for free (`#327` §1(a) / `#328` §1.2). One that waits for the
            // application, which has read nothing of the burst yet, stays for the next drive, too.
            if self.tx_completion == ntcp_io::TxCompletion::Synchronous {
                let mut imm_mask = self.fast_path.as_ref().unwrap().burst_immediate_ack_mask;
                if imm_mask != 0 {
                    core::hint::cold_path();
                    imm_mask = self.burst_acks_that_do_not_wait(imm_mask);
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    fast_path.burst_immediate_ack_mask &= !imm_mask;
                    fast_path.burst_replied_mask |= imm_mask;
                }
                if imm_mask != 0 {
                    let tx_before = self.counters.transmitted;
                    let emitted = self.emit_immediate_burst_acks_budgeted(imm_mask, rem_tx_budget, &mut report.tx_blocked)?;
                    if emitted != 0 {
                        let _ = self.flush_fast_path_staged_only()?;
                    }
                    fast_tx_segs += (self.counters.transmitted - tx_before) as usize;
                    fast_tx_subs += emitted;
                }
            }
            if self
                .fast_path
                .as_ref()
                .is_some_and(|r| (r.burst_immediate_ack_mask & !r.burst_replied_mask) != 0)
            {
                report.more_work = true;
            }
            Ok(())
        })();

        if let Err(err) = result {
            self.abort_unsettled_fast_path_rx_burst();
            return Err(err);
        }

        // Release burst mbufs immediately if the burst held no live borrowed
        // `FastRxSlot`s (pure ACKs / slow packets only).
        if self.fast_path.as_ref().is_some_and(|r| r.active_fast_rx_live == 0) {
            let release_len = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let n = fast_path.active_rx_burst_len;
                fast_path.active_rx_burst_len = 0;
                if fast_path.active_fast_rx_count == 0 {
                    fast_path.burst_replied_mask = 0;
                    fast_path.burst_immediate_ack_mask = 0;
                }
                n
            };
            if release_len != 0 {
                self.io.release_rx_burst(release_len);
            }
        }
        Ok((received, burst_cap, fast_tx_segs, fast_tx_subs))
    }

    /// Transparent fast-path buffering for [`Network::try_write`] (unmodified
    /// `try_write` + `push` callers such as `xylem` and bulk/streaming senders).
    ///
    /// - Small unpaced writes (`<= eff_mss`) with no queued unsent bytes use the
    ///   192-slot `pending_tx` coalescing pool (zero heap touch on RPC).
    /// - Multi-segment (`> 1 MSS`), paced, Nagle-held, or already-queued writes
    ///   buffer in `conn_unsent_tx` WITHOUT transmitting on the wire and stay on
    ///   the fast path (returning `WouldBlock(SendBuffer)` when `SO_SNDBUF` is full)
    ///   so bulk streams never oscillate between fast and slow paths.
    #[inline(never)]
    pub(crate) fn try_write_fast_path_buffered(
        &mut self,
        id: ConnId,
        data: &[u8],
    ) -> Option<Result<WriteReceipt>> {
        if self.stopped || data.is_empty() || id.instance != self.instance {
            return None;
        }
        let (core_slot, pending_idx, has_unsent) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active() || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
            )
        };
        // A shorter one gets a slot of its own as long as nothing is in flight.
        let needs_chunk = data.len() > FAST_PATH_RETX_SLOT_BYTES || self.endpoint.fast_path_has_pacing();
        let (hot_mss, hot_has_flight, hot_flight_bytes) = {
            let Some(hot) = self.resolve_or_graduate_fast_path_hot(id, core_slot, needs_chunk) else {
                // The device may have told of an error when it was asked for a chunk.
                return self.stopped.then(|| Err(self.report_stop()));
            };
            (hot.mss, hot.has_flight(), hot.flight_bytes())
        };
        self.ensure_fast_path_drive_active();
        let fast_path = self.fast_path.as_ref()?;
        if fast_path.is_handoff_pending(core_slot) {
            return None;
        }
        // Asked only now: a graduation above may have brought chunk flights along.
        if !has_unsent
            && !fast_path.conn_has_chunk_retx(core_slot)
            && data.len() <= FAST_PATH_RETX_SLOT_BYTES
            && !self.endpoint.fast_path_has_pacing()
        {
            let max_coalesce = usize::from(hot_mss).min(FAST_PATH_RETX_SLOT_BYTES);
            let max_pending_buf = max_coalesce
                .saturating_mul(2)
                .min(FAST_PATH_PENDING_TX_BUF_BYTES);
            let pend_len = if pending_idx != u8::MAX {
                usize::from(fast_path.pending_tx_meta[usize::from(pending_idx)].len)
            } else {
                0
            };
            let new_len = pend_len + data.len();
            let nodelay =
                (fast_path.conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY) != 0;
            let send_cap = fast_path.conn_send_cap[core_slot as usize] as usize;
            if data.len() <= max_coalesce
                && new_len <= max_pending_buf
                && (nodelay || !hot_has_flight || new_len >= usize::from(hot_mss))
                && (hot_flight_bytes as usize).saturating_add(new_len) <= send_cap
                && let Some(stream_end) = self.endpoint.fast_path_tx_stream_end(core_slot)
            {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let stored = if pending_idx != u8::MAX {
                    fast_path.append_pending_tx_slot(
                        usize::from(pending_idx),
                        data,
                        max_coalesce,
                        self.now,
                    );
                    true
                } else {
                    fast_path
                        .try_alloc_and_store_pending_tx(
                            id,
                            core_slot,
                            data,
                            max_coalesce,
                            self.now,
                        )
                        .is_some()
                };
                if stored {
                    let start = stream_end.wrapping_add(pend_len as u64);
                    fast_path.stats.tx_fast_writes += 1;
                    return Some(Ok(WriteReceipt {
                        accepted: data.len(),
                        range: TxStreamRange {
                            start,
                            end: start + data.len() as u64,
                        },
                    }));
                }
            }
        }
        self.try_write_fast_path_unsent(id, core_slot, data)
    }

    /// Transparent fast-path buffering for [`Network::try_write_vectored`].
    #[inline(never)]
    pub(crate) fn try_write_vectored_fast_path(
        &mut self,
        id: ConnId,
        bufs: &[io::IoSlice<'_>],
    ) -> Option<Result<WriteReceipt>> {
        if self.stopped || id.instance != self.instance {
            return None;
        }
        let total_offered: usize = bufs.iter().map(|b| b.len()).sum();
        if total_offered == 0 {
            return None;
        }
        let core_slot = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active() || meta.generation != id.generation {
                return None;
            }
            meta.core_slot
        };
        let (hot_has_flight, hot_tx_slot) = {
            let Some(hot) = self.resolve_or_graduate_fast_path_hot(id, core_slot, true) else {
                return self.stopped.then(|| Err(self.report_stop()));
            };
            (hot.has_flight(), hot.tx_slot)
        };
        self.ensure_fast_path_drive_active();
        if !self.check_fast_path_pipe_flight_room(hot_has_flight, hot_tx_slot)
            || self
                .fast_path
                .as_ref()
                .is_none_or(|r| r.is_handoff_pending(core_slot))
        {
            return None;
        }
        self.try_write_slices_fast_path_unsent(id, core_slot, bufs, total_offered)
    }

    /// Queue arbitrary-length write bytes onto `conn_unsent_tx[core_slot]` on a
    /// `FAST_PATH_OK` connection without leaving the fast path.
    #[inline(always)]
    fn try_write_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
    ) -> Option<Result<WriteReceipt>> {
        self.try_write_slices_fast_path_unsent(id, core_slot, &[io::IoSlice::new(data)], data.len())
    }

    #[inline(never)]
    fn try_write_slices_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        bufs: &[io::IoSlice<'_>],
        total_offered: usize,
    ) -> Option<Result<WriteReceipt>> {
        if !self.conn_is_write_open(id) {
            return None;
        }
        match self.migrate_pending_tx_to_unsent(id, core_slot) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(err) => return Some(Err(err)),
        }
        let hot = *self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() {
            return None;
        }
        let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
        let used = (hot.flight_bytes() as usize).saturating_add(unsent_len);
        let mut send_cap =
            self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
        if total_offered > send_cap.saturating_sub(used) {
            // The buffer may have grown on the general path: the stack tells nobody when it puts a
            // connection back on the fast path by itself.
            core::hint::cold_path();
            self.refresh_fast_path_send_cap(self.connections[id.slot].value.as_ref()?.core);
            send_cap = self.fast_path.as_ref().unwrap().conn_send_cap[core_slot as usize] as usize;
        }
        if used >= send_cap
            && let Some(new_cap) = self.grow_fast_send_cap(id.slot, core_slot, unsent_len)
        {
            send_cap = new_cap as usize;
        }
        let room = send_cap.saturating_sub(used);
        if room == 0 {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                c.write_waiting = Some(crate::TxTimestampRequest::default());
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            return Some(Err(Error::WouldBlock(BlockReason::SendBuffer)));
        }
        let to_accept = total_offered.min(room);
        if !self.endpoint.fast_path_write_has_room(to_accept)
            && !self.endpoint.fast_path_write_fits(core_slot, used, to_accept, self.fast_path.as_ref().unwrap().pending_fast_rx[id.slot].charged)
        {
            return None;
        }
        let stream_end = self.endpoint.fast_path_tx_stream_end(core_slot)?;
        let start = stream_end.wrapping_add(unsent_len as u64);
        let mut accepted = 0usize;
        let mut bufs = bufs.iter();
        while let Some(slice) = bufs.next() {
            if slice.is_empty() {
                continue;
            }
            let take = slice.len().min(to_accept - accepted);
            if take == 0 {
                break;
            }
            let push_res = {
                let io = &mut self.io;
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                fast_path.push_unsent_tx(id, core_slot, &slice[..take], self.now, &mut self.endpoint, io)
            };
            match push_res {
                Ok(()) => {}
                Err(ChunkAllocError::Io(io_err)) => {
                    return Some(Err(self.stop_with_error(io_err)));
                }
                Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                    if accepted == 0 {
                        return None;
                    }
                    break;
                }
            }
            accepted += take;
            if accepted == to_accept {
                break;
            }
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            accepted += fast_path.extend_unsent_tx(core_slot, &mut bufs, to_accept - accepted, self.endpoint.tx_store_mut());
        }
        self.ensure_fast_path_drive_active();
        self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
        if accepted < total_offered {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                c.write_waiting = Some(crate::TxTimestampRequest::default());
            }
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .set_fast_write_waiting(core_slot);
            let core = self.connections[id.slot].value.as_ref().unwrap().core;
            if self.fast_path_writable_override(id.slot, core) == Some(true) {
                self.ready.push(id.slot);
            }
        }
        Some(Ok(WriteReceipt {
            accepted,
            range: TxStreamRange {
                start,
                end: start + accepted as u64,
            },
        }))
    }

    /// Move any existing `pending_tx` bytes for `core_slot` into `conn_unsent_tx`
    /// so `pending_tx` and `conn_unsent_tx` stay strictly mutually exclusive in FIFO order.
    #[inline]
    fn migrate_pending_tx_to_unsent(&mut self, id: ConnId, core_slot: u32) -> Result<bool> {
        let pending_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
        if pending_idx == u8::MAX {
            return Ok(true);
        }
        let slot_idx = usize::from(pending_idx);
        let mut local = core::mem::MaybeUninit::<[u8; FAST_PATH_PENDING_TX_BUF_BYTES]>::uninit();
        let (len, last_now) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let pmeta = fast_path.pending_tx_meta[slot_idx];
            let len = usize::from(pmeta.len);
            if len == 0 {
                fast_path.clear_pending_tx_slot(slot_idx);
                return Ok(true);
            }
            #[allow(unsafe_code)]
            // SAFETY: `len <= FAST_PATH_PENDING_TX_BUF_BYTES` and buffers are disjoint.
            unsafe {
                ptr::copy_nonoverlapping(
                    fast_path.pending_tx_bufs[slot_idx].as_ptr(),
                    local.as_mut_ptr().cast::<u8>(),
                    len,
                );
            }
            (len, pmeta.last_now)
        };
        #[allow(unsafe_code)]
        // SAFETY: `local[..len]` was initialized above.
        let slice = unsafe { core::slice::from_raw_parts(local.as_ptr().cast::<u8>(), len) };
        let push_res = {
            let io = &mut self.io;
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.push_unsent_tx(id, core_slot, slice, last_now, &mut self.endpoint, io)
        };
        match push_res {
            Ok(()) => {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .clear_pending_tx_slot(slot_idx);
                Ok(true)
            }
            Err(ChunkAllocError::Io(io_err)) => Err(self.stop_with_error(io_err)),
            Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => Ok(false),
        }
    }

    /// Transparent fast-path [`Network::push`] for `FAST_PATH_OK` connections.
    ///
    /// - Enforces RFC 896 Nagle (`#263` §3.1).
    /// - Enforces locked autocorking policy (`#267` §1): holds pipelined
    ///   sub-MSS writes while a prior frame is still in the device on
    ///   `NextPoll`/`Counter` backends (`transmitted: 0, more_work: true`,
    ///   `counters.autocorked += 1` once per hold), and flushes immediately on
    ///   idle-direct, `Synchronous`, `!autocorking`, `nodelay_push`, or full MSS.
    #[inline(never)]
    pub(crate) fn push_fast_path(&mut self, id: ConnId, now: Instant) -> Option<Result<PushReport>> {
        if self.stopped
            || id.instance != self.instance
            || self.tx_pending != 0
            || self.host.output_changes_pending()
        {
            return None;
        }
        let (core_slot, pending_idx, has_unsent, is_handoff) = {
            let fast_path = self.fast_path.as_ref()?;
            let meta = fast_path.native_to_core.get(id.slot)?;
            if !meta.active() || meta.generation != id.generation {
                return None;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
                fast_path.is_handoff_pending(meta.core_slot),
            )
        };
        let hot = *self.endpoint.fast_path_slot_hot(core_slot)?;
        if !hot.fast_ok() || is_handoff {
            return None;
        }
        if now < self.now {
            return Some(Err(Error::TimeWentBackwards));
        }
        self.ensure_fast_path_drive_active();

        if has_unsent {
            return self.push_fast_path_unsent(id, core_slot, now);
        }

        if pending_idx == u8::MAX {
            if let Err(err) = self.advance_fast_path_clock_if_needed(now) {
                return Some(Err(err));
            }
            self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize] &=
                !FAST_PATH_CONN_NODELAY_PUSH;
            if self.has_staged_fast_path_tx()
                && let Err(err) = self.flush_fast_path_staged_only()
            {
                return Some(Err(err));
            }
            return Some(Ok(PushReport {
                transmitted: 0,
                tx_blocked: false,
                more: false,
                more_work: self.tx_staged != 0 || self.has_staged_fast_path_tx(),
            }));
        }

        let fast_path = self.fast_path.as_ref().unwrap();
        let slot_idx = usize::from(pending_idx);
        let pend_len = usize::from(fast_path.pending_tx_meta[slot_idx].len);
        let flags = fast_path.conn_fast_path_flags[core_slot as usize];
        let nodelay = (flags & FAST_PATH_CONN_NODELAY) != 0;
        let has_flight = hot.has_flight();
        let hot_mss = usize::from(hot.mss);
        let max_coalesce = hot_mss.min(FAST_PATH_RETX_SLOT_BYTES);
        // `#263` §3.1 P0 Nagle guard: fall back to cold Nagle.
        if !nodelay && has_flight && pend_len < hot_mss {
            return None;
        }
        if let Err(err) = self.advance_fast_path_clock_if_needed(now) {
            return Some(Err(err));
        }

        let had_nodelay_push = self.take_fast_path_nodelay_push(core_slot);
        let should_autocork = self.config.tcp.autocorking
            && !had_nodelay_push
            && self.fast_path_conn_in_device(id.slot)
            && has_flight
            && pend_len < max_coalesce;
        if should_autocork {
            let pmeta = &mut self.fast_path.as_deref_mut().unwrap().pending_tx_meta[slot_idx];
            pmeta.last_now = pmeta.last_now.max(now);
            self.mark_fast_path_autocork_held(id.slot);
            return Some(Ok(PushReport {
                transmitted: 0,
                tx_blocked: false,
                more: false,
                more_work: true,
            }));
        }

        let was_in_rx_burst = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            fast_path.pending_tx_meta[slot_idx].last_now = now;
            fast_path.native_to_core[id.slot].burst_idx != u8::MAX
        };
        match self.flush_pending_fast_path_tx_slot_outcome(slot_idx) {
            Ok(FastTxEmit::Submitted) => {
                let mut emitted = 1usize;
                let tail_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
                if tail_idx != u8::MAX {
                    let tslot = usize::from(tail_idx);
                    let rem_len =
                        usize::from(self.fast_path.as_ref().unwrap().pending_tx_meta[tslot].len);
                    let autocork_tail = self.config.tcp.autocorking
                        && !had_nodelay_push
                        && self.fast_path_conn_in_device(id.slot)
                        && rem_len < max_coalesce;
                    if autocork_tail {
                        self.mark_fast_path_autocork_held(id.slot);
                    } else {
                        match self.flush_pending_fast_path_tx_slot_outcome(tslot) {
                            Ok(FastTxEmit::Submitted) => emitted += 1,
                            Ok(FastTxEmit::QueuedUnsent(n)) => emitted += n,
                            Ok(FastTxEmit::HandedOffToCold { emitted: n, synced }) => {
                                return Some(self.finish_cold_handoff_push(
                                    id,
                                    now,
                                    emitted + n,
                                    synced,
                                    had_nodelay_push,
                                    true,
                                ));
                            }
                            Ok(FastTxEmit::FallbackToCold) => {
                                let synced = match self.sync_conn_fast_state_to_cold_with_reason(
                                    core_slot,
                                    now,
                                    FastPathExitReason::TxFallback,
                                ) {
                                    Ok(s) => s,
                                    Err(err) => return Some(Err(err)),
                                };
                                return Some(self.finish_cold_handoff_push(
                                    id,
                                    now,
                                    emitted,
                                    synced,
                                    had_nodelay_push,
                                    true,
                                ));
                            }
                            Err(err) => return Some(Err(err)),
                        }
                    }
                }
                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                Some(self.finish_fast_path_push_report(emitted, false, false, defer))
            }
            Ok(FastTxEmit::QueuedUnsent(emitted)) => {
                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                Some(self.finish_fast_path_push_report(emitted, false, false, defer))
            }
            Ok(FastTxEmit::HandedOffToCold { emitted, synced }) => Some(
                self.finish_cold_handoff_push(
                    id,
                    now,
                    emitted,
                    synced,
                    had_nodelay_push,
                    emitted != 0,
                ),
            ),
            Ok(FastTxEmit::FallbackToCold) => {
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                None
            }
            Err(err) => Some(Err(err)),
        }
    }

    #[cold]
    #[inline(never)]
    fn store_cold_write_result(
        &mut self,
        res: Result<(usize, Option<TimedPush>)>,
    ) -> FastWriteOutcome {
        self.fast_path.as_deref_mut().unwrap().cold_write_result = Some(res);
        FastWriteOutcome::COLD_STORED
    }

    #[inline(always)]
    fn pack_fast_write_push_res(
        &mut self,
        data_len: usize,
        t: Instant,
        push_res: Result<PushReport>,
    ) -> FastWriteOutcome {
        match push_res {
            Ok(report) => match FastWriteOutcome::fast_push_ok(t, report) {
                Some(outcome) => outcome,
                None => self.store_cold_write_result(Ok((data_len, Some((t, Ok(report)))))),
            },
            // Nothing was taken, see `flush_pending_fast_path_tx_cold_fallback`.
            Err(err @ Error::WouldBlock(_)) => self.store_cold_write_result(Err(err)),
            Err(err) => self.store_cold_write_result(Ok((data_len, Some((t, Err(err)))))),
        }
    }

    #[cold]
    #[inline(never)]
    fn store_cold_write_push_err(
        &mut self,
        data_len: usize,
        t: Instant,
        err: Error,
    ) -> FastWriteOutcome {
        self.store_cold_write_result(Ok((data_len, Some((t, Err(err))))))
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn write_turn_fast_clock_err_cold(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        data: &[u8],
        max_coalesce: usize,
        t: Instant,
        error: Error,
    ) -> FastWriteOutcome {
        let id = ConnId {
            instance: self.instance,
            slot: conn_slot,
            generation,
        };
        match self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce) {
            Err(err @ Error::WouldBlock(_)) => self.store_cold_write_result(Err(err)),
            _ => self.store_cold_write_result(Ok((data.len(), Some((t, Err(error)))))),
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn write_turn_fast_autocork(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        pending_idx: u8,
        data: &[u8],
        max_coalesce: usize,
        t: Instant,
    ) -> FastWriteOutcome {
        let id = ConnId {
            instance: self.instance,
            slot: conn_slot,
            generation,
        };
        {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            if pending_idx != u8::MAX {
                fast_path.append_pending_tx_slot(usize::from(pending_idx), data, max_coalesce, t);
            } else if fast_path.try_alloc_and_store_pending_tx(id, core_slot, data, max_coalesce, t).is_none() {
                // Slots that are held leave none free, so this doesn't wait for more.
                core::hint::cold_path();
                let emit = self.emit_fast_path_tx_outcome(id, core_slot, data, t);
                let push_res = emit.and_then(|emit| {
                    self.finish_write_turn_emit(id, core_slot, Some(data), 0, emit, false, false, false, t)
                });
                return self.pack_fast_write_push_res(data.len(), t, push_res);
            }
            fast_path.stats.tx_fast_writes += 1;
        }
        self.mark_fast_path_autocork_held(conn_slot);
        FastWriteOutcome::fast_push_ok(
            t,
            PushReport {
                transmitted: 0,
                tx_blocked: false,
                more: false,
                more_work: true,
            },
        )
        .expect("transmitted == 0 fits u32")
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn write_turn_fast_pending_tx(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        pending_idx: u8,
        data: &[u8],
        max_coalesce: usize,
        hot_mss: usize,
        nodelay: bool,
        had_nodelay_push: bool,
        was_in_rx_burst: bool,
        wrap_pending: bool,
        t: Instant,
    ) -> FastWriteOutcome {
        let id = ConnId {
            instance: self.instance,
            slot: conn_slot,
            generation,
        };
        let slot_idx = usize::from(pending_idx);
        let push_res = if wrap_pending {
            self.write_turn_wrap_pending(
                id,
                core_slot,
                slot_idx,
                data,
                max_coalesce,
                hot_mss,
                nodelay,
                had_nodelay_push,
                was_in_rx_burst,
                t,
            )
        } else {
            self.fast_path
                .as_deref_mut()
                .unwrap()
                .append_pending_tx_slot(slot_idx, data, max_coalesce, t);
            match self.flush_pending_fast_path_tx_slot_outcome(slot_idx) {
                Ok(emit_res) => self.finish_write_turn_emit(
                    id,
                    core_slot,
                    None,
                    0,
                    emit_res,
                    had_nodelay_push,
                    was_in_rx_burst,
                    false,
                    t,
                ),
                Err(err) => Err(err),
            }
        };
        self.pack_fast_write_push_res(data.len(), t, push_res)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn write_turn_fast_emit_non_submitted_cold(
        &mut self,
        conn_slot: usize,
        generation: u64,
        core_slot: u32,
        data: &[u8],
        emit_res: CompactTxEmit,
        had_nodelay_push: bool,
        was_in_rx_burst: bool,
        t: Instant,
    ) -> FastWriteOutcome {
        let id = ConnId {
            instance: self.instance,
            slot: conn_slot,
            generation,
        };
        let push_res = match self.unpack_compact_tx_emit_cold(emit_res) {
            Ok(emit) => self.finish_write_turn_emit(
                id,
                core_slot,
                Some(data),
                0,
                emit,
                had_nodelay_push,
                was_in_rx_burst,
                false,
                t,
            ),
            Err(err) => Err(err),
        };
        self.pack_fast_write_push_res(data.len(), t, push_res)
    }

    /// Pending-TX (`pending_idx != u8::MAX`) path for [`Self::write_turn_fast_path`].
    ///
    /// Outlined so the common single-packet RPC hot path (`pending_idx == u8::MAX`)
    /// carries zero `pending_tx_meta` / `wrap_pending` / `write_turn_fast_pending_tx`
    /// code or register pressure inside `write_turn_fast_enabled`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn write_turn_fast_with_pending_tx<F: FnOnce() -> Instant>(
        &mut self,
        slot_and_push: usize,
        generation: u64,
        core_slot: u32,
        pending_idx: u8,
        burst_idx: u8,
        hot_flags: u32,
        hot_mss: u16,
        hot_tx_slot: u16,
        hot_peer_wnd_wire: u16,
        hot_flight_bytes: u32,
        max_coalesce: usize,
        data: &[u8],
        now: &mut Option<F>,
    ) -> FastWriteOutcome {
        const PUSH_SHORT_BIT: usize = 1usize << (usize::BITS - 1);
        let conn_slot = slot_and_push & !PUSH_SHORT_BIT;
        let hot_has_flight = (hot_flags & ntcp::FAST_PATH_FLAG_HAS_FLIGHT) != 0;
        let in_flight_pre = if hot_has_flight {
            if hot_tx_slot == FAST_PATH_NONE_U16 {
                1
            } else {
                hot_tx_slot & PIPE_SLOT_COUNT_MASK
            }
        } else {
            0
        };
        if in_flight_pre >= FAST_PATH_MAX_PIPE_FLIGHT {
            return FastWriteOutcome::FALLBACK;
        }
        let (flags, wrap_pending, need_general, ring_init_needed, evicted_core_slot, should_autocork) = {
            let fp = self.fast_path.as_ref().unwrap();
            let pend_len = usize::from(fp.pending_tx_meta[usize::from(pending_idx)].len);
            if pend_len > max_coalesce {
                return FastWriteOutcome::FALLBACK;
            }
            let new_len = pend_len + data.len();
            // `#286` P0 Perf: when autocorked `pending_tx` wraps past `max_coalesce`
            // (`pend_len + data.len() > max_coalesce` with `data.len() <= max_coalesce`),
            // flush `pending_tx` on the fast path and keep `data` on the fast path
            // (re-autocorking or emitting) instead of demoting the connection to cold!
            let wrap_pending = new_len > max_coalesce;
            let flags = fp.conn_fast_path_flags[core_slot as usize];
            let nodelay = (flags & FAST_PATH_CONN_NODELAY) != 0;
            let need_general = (hot_has_flight || wrap_pending) && {
                let send_cap = fp.conn_send_cap[core_slot as usize] as usize;
                let flight_bytes = hot_flight_bytes as usize;
                let peer_shift = (hot_flags >> ntcp::FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
                let snd_wnd = (u32::from(hot_peer_wnd_wire) << peer_shift) as usize;
                (!nodelay
                    && hot_has_flight
                    && ((!wrap_pending && new_len < usize::from(hot_mss))
                        || (wrap_pending && pend_len < usize::from(hot_mss))))
                    || flight_bytes.saturating_add(new_len) > send_cap
                    || (hot_has_flight && flight_bytes.saturating_add(new_len) > snd_wnd)
            };
            if need_general {
                (flags, wrap_pending, true, false, None, false)
            } else {
                let (ring_init_needed, evicted_core_slot) = match fp.retx_ring.as_ref() {
                    Some(ring) => (false, ring.next_slot_occupied()),
                    None => (true, None),
                };
                let had_nodelay_push = (flags & FAST_PATH_CONN_NODELAY_PUSH) != 0;
                let should_autocork = !wrap_pending
                    && hot_has_flight
                    && self.config.tcp.autocorking
                    && !had_nodelay_push
                    && new_len < max_coalesce
                    && self.fast_path_conn_in_device_mark(fp.native_to_core[conn_slot].tx_mark);
                (flags, wrap_pending, false, ring_init_needed, evicted_core_slot, should_autocork)
            }
        };
        if need_general {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(
                slot_and_push,
                generation,
                core_slot,
                data,
                now,
            );
        }
        if ring_init_needed {
            core::hint::cold_path();
            if self.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().is_err() {
                return FastWriteOutcome::FALLBACK;
            }
        } else if let Some(evicted) = evicted_core_slot {
            core::hint::cold_path();
            if !self.handle_retx_ring_wrap_eviction(evicted, core_slot) {
                return FastWriteOutcome::FALLBACK;
            }
        }

        let nodelay = (flags & FAST_PATH_CONN_NODELAY) != 0;
        let had_nodelay_push = (flags & FAST_PATH_CONN_NODELAY_PUSH) != 0;
        let t = (now.take().expect("clock closure available"))();
        if let Err(error) = self.advance_fast_path_clock_if_needed(t) {
            core::hint::cold_path();
            return self.write_turn_fast_clock_err_cold(
                conn_slot,
                generation,
                core_slot,
                data,
                max_coalesce,
                t,
                error,
            );
        }
        if should_autocork {
            return self.write_turn_fast_autocork(
                conn_slot,
                generation,
                core_slot,
                pending_idx,
                data,
                max_coalesce,
                t,
            );
        }
        if had_nodelay_push {
            self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize] &=
                !FAST_PATH_CONN_NODELAY_PUSH;
        }
        let was_in_rx_burst = burst_idx != u8::MAX;
        self.write_turn_fast_pending_tx(
            conn_slot,
            generation,
            core_slot,
            pending_idx,
            data,
            max_coalesce,
            usize::from(hot_mss),
            nodelay,
            had_nodelay_push,
            was_in_rx_burst,
            wrap_pending,
            t,
        )
    }

    /// Transparent fast-path [`Network::write_turn`] for unmodified callers
    /// (e.g. `stackbench main` mux).
    ///
    /// Validates every pre-write gate BEFORE calling `now()` so returning
    /// `FastWriteOutcome::FALLBACK` never consumes the `FnOnce() -> Instant`
    /// closure. Once `now()` is sampled, always finishes on the fast path or
    /// hands off cleanly to cold `push` using the already-sampled timestamp.
    #[inline(always)]
    pub(crate) fn write_turn_fast_path<F: FnOnce() -> Instant>(
        &mut self,
        slot_and_push: usize,
        generation: u64,
        data: &[u8],
        now: &mut Option<F>,
    ) -> FastWriteOutcome {
        const PUSH_SHORT_BIT: usize = 1usize << (usize::BITS - 1);
        let conn_slot = slot_and_push & !PUSH_SHORT_BIT;
        debug_assert!(!data.is_empty());
        if self.stopped
            || self.tx_pending != 0
            || self.host.output_changes_pending()
        {
            return FastWriteOutcome::FALLBACK;
        }
        let (core_slot, pending_idx, burst_idx, has_unsent) = {
            let Some(fast_path) = self.fast_path.as_ref() else {
                return FastWriteOutcome::FALLBACK;
            };
            let Some(meta) = fast_path.native_to_core.get(conn_slot) else {
                return FastWriteOutcome::FALLBACK;
            };
            if !meta.active() || meta.generation != generation {
                return FastWriteOutcome::FALLBACK;
            }
            (
                meta.core_slot,
                meta.pending_tx_idx,
                meta.burst_idx,
                fast_path.conn_has_unsent_tx(meta.core_slot),
            )
        };
        if data.len() > FAST_PATH_RETX_SLOT_BYTES
            || has_unsent
            || self.endpoint.fast_path_has_pacing()
        {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(
                slot_and_push,
                generation,
                core_slot,
                data,
                now,
            );
        }
        let (hot_flags, hot_neigh_id, hot_mss, hot_tx_slot, hot_peer_wnd_wire, hot_flight_bytes) = {
            let Some(hot) =
                self.resolve_or_graduate_fast_path_hot_raw(conn_slot, generation, core_slot, false)
            else {
                return FastWriteOutcome::FALLBACK;
            };
            (
                hot.hot_flags,
                hot.neigh_id,
                hot.mss,
                hot.tx_slot,
                hot.peer_wnd_wire,
                hot.flight_bytes(),
            )
        };
        debug_assert!(
            self.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE
                && self.fast_path_active_flag
        );
        debug_assert!((hot_flags & ntcp::FAST_PATH_OK) != 0);
        // Asked only now: a graduation above may have brought chunk flights along, and while there
        // are any, small ones join them, as `emit_fast_path_tx_compact` asserts.
        if self.fast_path.as_ref().unwrap().conn_has_chunk_retx(core_slot) {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(
                slot_and_push,
                generation,
                core_slot,
                data,
                now,
            );
        }
        if hot_neigh_id == FAST_PATH_NONE_U16 {
            return FastWriteOutcome::FALLBACK;
        }
        let egress_ok = {
            let fp = self.fast_path.as_ref().unwrap();
            if fp.is_handoff_pending(core_slot) {
                return FastWriteOutcome::FALLBACK;
            }
            fp.egress_valid
        };
        if !egress_ok {
            core::hint::cold_path();
            if !self.refresh_fast_path_egress_valid_cold::<false>() {
                return FastWriteOutcome::FALLBACK;
            }
        }
        let max_coalesce = usize::from(hot_mss).min(FAST_PATH_RETX_SLOT_BYTES);
        if data.len() > max_coalesce {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(
                slot_and_push,
                generation,
                core_slot,
                data,
                now,
            );
        }
        if pending_idx != u8::MAX {
            core::hint::cold_path();
            return self.write_turn_fast_with_pending_tx(
                slot_and_push,
                generation,
                core_slot,
                pending_idx,
                burst_idx,
                hot_flags,
                hot_mss,
                hot_tx_slot,
                hot_peer_wnd_wire,
                hot_flight_bytes,
                max_coalesce,
                data,
                now,
            );
        }
        let hot_has_flight = (hot_flags & ntcp::FAST_PATH_FLAG_HAS_FLIGHT) != 0;
        if hot_has_flight {
            let in_flight_pre = if hot_tx_slot == FAST_PATH_NONE_U16 {
                1
            } else {
                hot_tx_slot & PIPE_SLOT_COUNT_MASK
            };
            if in_flight_pre >= FAST_PATH_MAX_PIPE_FLIGHT {
                return FastWriteOutcome::FALLBACK;
            }
        }
        let (flags, need_general, ring_init_needed, evicted_core_slot, should_autocork) = {
            let fp = self.fast_path.as_ref().unwrap();
            let flags = fp.conn_fast_path_flags[core_slot as usize];
            let need_general = hot_has_flight && {
                let nodelay = (flags & FAST_PATH_CONN_NODELAY) != 0;
                let send_cap = fp.conn_send_cap[core_slot as usize] as usize;
                let flight_bytes = hot_flight_bytes as usize;
                let peer_shift = (hot_flags >> ntcp::FAST_PATH_PEER_SCALE_SHIFT) & 0xF;
                let snd_wnd = (u32::from(hot_peer_wnd_wire) << peer_shift) as usize;
                (!nodelay && data.len() < usize::from(hot_mss))
                    || flight_bytes.saturating_add(data.len()) > send_cap
                    || flight_bytes.saturating_add(data.len()) > snd_wnd
            };
            if need_general {
                (flags, true, false, None, false)
            } else {
                let (ring_init_needed, evicted_core_slot) = match fp.retx_ring.as_ref() {
                    Some(ring) => (false, ring.next_slot_occupied()),
                    None => (true, None),
                };
                let had_nodelay_push = (flags & FAST_PATH_CONN_NODELAY_PUSH) != 0;
                let should_autocork = hot_has_flight
                    && self.config.tcp.autocorking
                    && !had_nodelay_push
                    && data.len() < max_coalesce
                    && self.fast_path_conn_in_device_mark(fp.native_to_core[conn_slot].tx_mark);
                if should_autocork
                    && usize::from(fp.pending_tx_live) >= FAST_PATH_PENDING_TX_SLOTS
                {
                    return FastWriteOutcome::FALLBACK;
                }
                (flags, false, ring_init_needed, evicted_core_slot, should_autocork)
            }
        };
        if need_general {
            core::hint::cold_path();
            return self.write_turn_fast_path_general(
                slot_and_push,
                generation,
                core_slot,
                data,
                now,
            );
        }
        if ring_init_needed {
            core::hint::cold_path();
            if self.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().is_err() {
                return FastWriteOutcome::FALLBACK;
            }
        } else if let Some(evicted) = evicted_core_slot {
            core::hint::cold_path();
            if !self.handle_retx_ring_wrap_eviction(evicted, core_slot) {
                return FastWriteOutcome::FALLBACK;
            }
        }

        let had_nodelay_push = (flags & FAST_PATH_CONN_NODELAY_PUSH) != 0;

        // All pre-write gates passed: sample `now()` once and never return `FALLBACK`.
        let t = (now.take().expect("clock closure available"))();
        if let Err(error) = self.advance_fast_path_clock_if_needed(t) {
            core::hint::cold_path();
            return self.write_turn_fast_clock_err_cold(
                conn_slot,
                generation,
                core_slot,
                data,
                max_coalesce,
                t,
                error,
            );
        }

        if should_autocork {
            core::hint::cold_path();
            return self.write_turn_fast_autocork(
                conn_slot,
                generation,
                core_slot,
                u8::MAX,
                data,
                max_coalesce,
                t,
            );
        }

        if had_nodelay_push {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().conn_fast_path_flags[core_slot as usize] &=
                !FAST_PATH_CONN_NODELAY_PUSH;
        }

        let was_in_rx_burst = burst_idx != u8::MAX;
        let emit_res =
            self.emit_fast_path_tx_compact::<true>(conn_slot, generation, core_slot, data, t);
        if emit_res.is_submitted() {
            let needs_flush = {
                let fp = self.fast_path.as_deref_mut().unwrap();
                fp.stats.tx_fast_writes += 1;
                fp.tx_staged_since_flush >= fp.tx_flush_threshold
                    || !Self::should_defer_fast_path_tx_flush_fp(
                        self.tx_completion,
                        fp,
                        was_in_rx_burst,
                    )
            };
            if !needs_flush {
                return FastWriteOutcome::fast_push_ok_1(t, true);
            }
            let rem = match self.flush_fast_path_staged_only() {
                Ok(rem) => rem,
                Err(err) => {
                    core::hint::cold_path();
                    return self.store_cold_write_push_err(data.len(), t, err);
                }
            };
            let more_work = rem != 0 || self.tx_staged != 0 || self.has_staged_fast_path_tx();
            return FastWriteOutcome::fast_push_ok_1(t, more_work);
        }
        self.write_turn_fast_emit_non_submitted_cold(
            conn_slot,
            generation,
            core_slot,
            data,
            emit_res,
            had_nodelay_push,
            was_in_rx_burst,
            t,
        )
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn finish_write_turn_emit(
        &mut self,
        id: ConnId,
        core_slot: u32,
        fallback_data: Option<&[u8]>,
        prior_emitted: usize,
        emit_res: FastTxEmit,
        had_nodelay_push: bool,
        was_in_rx_burst: bool,
        flush_staged_on_handoff: bool,
        t: Instant,
    ) -> Result<PushReport> {
        match emit_res {
            FastTxEmit::Submitted => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                self.finish_fast_path_push_report(prior_emitted + 1, false, false, defer)
            }
            FastTxEmit::QueuedUnsent(n) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fast_writes += 1;
                let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                self.finish_fast_path_push_report(prior_emitted + n, false, false, defer)
            }
            FastTxEmit::HandedOffToCold { emitted, synced } => {
                core::hint::cold_path();
                self.finish_cold_handoff_push(
                    id,
                    t,
                    prior_emitted + emitted,
                    synced,
                    had_nodelay_push,
                    flush_staged_on_handoff || emitted != 0,
                )
            }
            FastTxEmit::FallbackToCold => {
                core::hint::cold_path();
                if flush_staged_on_handoff {
                    let _ = self.flush_fast_path_staged_only()?;
                }
                let synced = if let Some(bytes) = fallback_data {
                    self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, bytes, t)?
                } else {
                    self.sync_conn_fast_state_to_cold_with_reason(
                        core_slot,
                        t,
                        FastPathExitReason::TxFallback,
                    )?
                };
                self.finish_cold_handoff_push(id, t, prior_emitted, synced, had_nodelay_push, false)
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn write_turn_wrap_pending(
        &mut self,
        id: ConnId,
        core_slot: u32,
        slot_idx: usize,
        data: &[u8],
        max_coalesce: usize,
        hot_mss: usize,
        nodelay: bool,
        had_nodelay_push: bool,
        was_in_rx_burst: bool,
        t: Instant,
    ) -> Result<PushReport> {
        self.fast_path.as_deref_mut().unwrap().pending_tx_meta[slot_idx].last_now = t;
        match self.flush_pending_fast_path_tx_slot_outcome(slot_idx) {
            Ok(FastTxEmit::Submitted) => {
                let autocork_tail = self.config.tcp.autocorking
                    && !had_nodelay_push
                    && self.fast_path_conn_in_device(id.slot)
                    && data.len() < max_coalesce;
                if autocork_tail {
                    {
                        let fast_path = self.fast_path.as_deref_mut().unwrap();
                        fast_path
                            .try_alloc_and_store_pending_tx(id, core_slot, data, max_coalesce, t)
                            .expect("pending_tx slot_idx was just freed");
                        fast_path.stats.tx_fast_writes += 1;
                    }
                    self.mark_fast_path_autocork_held(id.slot);
                    let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
                    return self.finish_fast_path_push_report(1, false, false, defer);
                }
                let tail_res = if !nodelay && data.len() < hot_mss {
                    FastTxEmit::FallbackToCold
                } else {
                    self.emit_fast_path_tx_outcome(id, core_slot, data, t)?
                };
                self.finish_write_turn_emit(
                    id,
                    core_slot,
                    Some(data),
                    1,
                    tail_res,
                    had_nodelay_push,
                    was_in_rx_burst,
                    true,
                    t,
                )
            }
            Ok(FastTxEmit::QueuedUnsent(emitted)) => {
                let tail_res = self.queue_cwnd_limited_fast_tx(id, core_slot, data, t)?;
                let defer_burst = matches!(tail_res, FastTxEmit::QueuedUnsent(_)) && was_in_rx_burst;
                self.finish_write_turn_emit(
                    id,
                    core_slot,
                    Some(data),
                    emitted,
                    tail_res,
                    had_nodelay_push,
                    defer_burst,
                    false,
                    t,
                )
            }
            Ok(FastTxEmit::HandedOffToCold { emitted, synced }) => {
                core::hint::cold_path();
                let fully_synced = if synced {
                    self.write_pending_tx_to_cold_or_spill(id, core_slot, data)
                } else {
                    self.spill_pending_fast_path_tx(id, core_slot, data, None);
                    false
                };
                self.finish_cold_handoff_push(
                    id,
                    t,
                    emitted,
                    fully_synced,
                    had_nodelay_push,
                    emitted != 0,
                )
            }
            Ok(FastTxEmit::FallbackToCold) => {
                core::hint::cold_path();
                let synced = self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, t)?;
                self.finish_cold_handoff_push(id, t, 0, synced, had_nodelay_push, false)
            }
            Err(err) => {
                let _ = self.buffer_fast_or_cold_after_clock_err(id, core_slot, data, max_coalesce);
                Err(err)
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn buffer_fast_or_cold_after_clock_err(
        &mut self,
        id: ConnId,
        core_slot: u32,
        data: &[u8],
        max_coalesce: usize,
    ) -> Result<bool> {
        let pending_idx = self.fast_path.as_ref().unwrap().native_to_core[id.slot].pending_tx_idx;
        if pending_idx != u8::MAX {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let slot_idx = usize::from(pending_idx);
            let new_len = usize::from(fast_path.pending_tx_meta[slot_idx].len) + data.len();
            if new_len <= FAST_PATH_PENDING_TX_BUF_BYTES {
                fast_path.append_pending_tx_slot(slot_idx, data, max_coalesce, self.now);
                return Ok(true);
            }
        } else if self
            .fast_path
            .as_deref_mut()
            .unwrap()
            .try_alloc_and_store_pending_tx(id, core_slot, data, max_coalesce, self.now)
            .is_some()
        {
            return Ok(true);
        }
        self.flush_pending_fast_path_tx_cold_fallback(id, core_slot, data, self.now)
    }

    /// Transparent fast-path [`Network::readiness`] for `FAST_PATH_OK`
    /// connections: zero wire TX (`#263` §3.2) and zero cold `stream_state`
    /// touch on the common writable case. Falls back to cold `readiness`
    /// (syncing fast state without wire TX) on the rare tight-send-buffer
    /// `!writable` case so `write_waiting` / `Event::Writable` / `check_ready`
    /// remain 100% exact.
    #[inline(never)]
    pub(crate) fn readiness_fast_path(&mut self, id: ConnId) -> Option<Readiness> {
        let fast_path = self.fast_path.as_ref()?;
        if !fast_path.burst_active {
            return None;
        }
        let meta = fast_path.native_to_core.get(id.slot)?;
        if !meta.active() || meta.generation != id.generation {
            return None;
        }
        let core_slot = meta.core_slot;
        let hot = self.endpoint.fast_path_slot_hot(core_slot)?;
        // The stack may put a connection back by itself while its handoff is still blocked.
        if !hot.fast_ok() || fast_path.is_handoff_pending(core_slot) {
            return None;
        }
        let space = fast_path.conn_send_cap[core_slot as usize] as usize;
        let usage = (hot.flight_bytes() as usize)
            .saturating_add(self.fast_path_pending_tx_bytes(id, core_slot));
        let writable = if usage == 0 {
            space != 0
        } else {
            usage < space && space - usage >= usage / 2
        };
        let readable = self.has_fast_path_rx_slot(id.slot);
        if !readable || !writable {
            if let Some(c) = self.connections[id.slot].value.as_mut() {
                if !readable {
                    c.read_waiting = true;
                }
                if !writable && c.write_waiting.is_none() {
                    c.write_waiting = Some(crate::TxTimestampRequest::default());
                }
            }
            if !writable {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .set_fast_write_waiting(core_slot);
            }
        }
        Some(Readiness {
            readable,
            writable,
            read_closed: false,
            closed: false,
        })
    }

    // =========================================================================
    // General multi-segment, GSO/TSO, pacing, Minshall Nagle, and SWS TX engine
    // =========================================================================

    /// Grow the send buffer of `core_slot` when it, not cwnd or the peer's window, limits the
    /// flight; gives the new `conn_send_cap`. Like an ACK, and as in Linux's `tcp_new_space`,
    /// growth gives a waiting writer room, so it queues `conn_slot`: a write that grows the buffer
    /// may be taken whole and leave nobody else to do it. The drain asks for the room again.
    #[cold]
    #[inline(never)]
    pub(crate) fn grow_fast_send_cap(
        &mut self,
        conn_slot: usize,
        core_slot: u32,
        unsent_len: usize,
    ) -> Option<u32> {
        let new_cap = self.endpoint.fast_path_maybe_expand_send(core_slot, unsent_len)?;
        let fast_path = self.fast_path.as_deref_mut().unwrap();
        fast_path.conn_send_cap[core_slot as usize] = new_cap;
        fast_path.wake_unsent(core_slot);
        if self.slot_write_waiting_ready(conn_slot) {
            self.ready.push(conn_slot);
        }
        Some(new_cap)
    }

    #[cold]
    #[inline(never)]
    fn on_fast_path_ack_write_waiting(&mut self, conn_slot: usize, core_slot: u32) {
        if !self.connections[conn_slot]
            .value
            .as_ref()
            .is_some_and(|c| c.write_waiting.is_some())
        {
            if let Some(fast_path) = self.fast_path.as_deref_mut() {
                fast_path.clear_fast_write_waiting(core_slot);
            }
            return;
        }
        let unsent_len = self
            .fast_path
            .as_ref()
            .map_or(0, |r| r.conn_unsent_tx_len(core_slot));
        self.grow_fast_send_cap(conn_slot, core_slot, unsent_len);
        let core = self.connections[conn_slot].value.as_ref().unwrap().core;
        if self.fast_path_writable_override(conn_slot, core) != Some(false) {
            self.ready.push(conn_slot);
        }
    }

    #[inline]
    fn fast_path_size_goal(&self, eff_mss: usize, max_snd_wnd: u32) -> usize {
        let Some(caps) = self.segmentation else {
            return eff_mss;
        };
        let headers = FAST_PATH_ETH_IPV4_LEN + 60;
        let gso_bytes = self.aggregate_max_len.saturating_sub(headers);
        let window = max_snd_wnd as usize;
        let cutoff = if window > 536 { window / 2 } else { window };
        let goal = if cutoff != 0 {
            gso_bytes.min(cutoff)
        } else {
            gso_bytes
        };
        ((goal / eff_mss).min(caps.max_segments) * eff_mss).max(eff_mss)
    }

    /// Classify whether `core_slot`'s `conn_unsent_tx` can transmit right now,
    /// must wait for ACKs, must wait for a pacing deadline, or needs cold handoff.
    #[inline]
    fn fast_path_unsent_conn_status(
        &self,
        fast_path: &FastPathState,
        core_slot: u32,
        now: Instant,
    ) -> UnsentTxStatus {
        let unsent_len = fast_path.conn_unsent_tx_len(core_slot);
        if unsent_len == 0 {
            return UnsentTxStatus::Empty;
        }
        if fast_path.is_handoff_pending(core_slot) && !self.endpoint.fast_path_stays_with_unsent(core_slot) {
            // Once one that was kept has sent something, a request to the stack parks it. What is in flight then may fit
            // where the rest didn't.
            return if fast_path.handoff.was_kept(core_slot) {
                UnsentTxStatus::FallbackToCold
            } else {
                UnsentTxStatus::Blocked
            };
        }
        let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now) else {
            return UnsentTxStatus::FallbackToCold;
        };
        if limits.snd_wnd == 0 {
            return UnsentTxStatus::FallbackToCold;
        }
        let eff_mss = usize::from(limits.mss).max(1);
        let max_wnd = limits.cwnd.min(limits.snd_wnd).min(limits.send_capacity) as usize;
        let avail_wnd = max_wnd.saturating_sub(limits.flight_bytes as usize);
        let sendable = unsent_len.min(avail_wnd);
        if sendable == 0 {
            return UnsentTxStatus::Blocked;
        }
        if sendable < eff_mss {
            let nodelay =
                (fast_path.conn_fast_path_flags[core_slot as usize] & FAST_PATH_CONN_NODELAY) != 0;
            let nagle = !nodelay && limits.minshall_blocked;
            let sws = sendable < unsent_len
                && sendable < limits.send_capacity as usize
                && sendable < (limits.max_snd_wnd / 2) as usize;
            if nagle {
                return UnsentTxStatus::Blocked;
            }
            if sws {
                return if limits.flight_bytes == 0 {
                    UnsentTxStatus::FallbackToCold
                } else {
                    UnsentTxStatus::Blocked
                };
            }
        }
        // Only now, as it comes with time: whoever can't send anyway needs no restart window yet.
        if limits.idle_restart_due {
            return UnsentTxStatus::FallbackToCold;
        }
        if let Some(dl) = limits.pacing_deadline {
            return UnsentTxStatus::PacedUntil(dl);
        }
        if limits.in_flight_segs >= FAST_PATH_MAX_PIPE_FLIGHT {
            return UnsentTxStatus::FallbackToCold;
        }
        UnsentTxStatus::Runnable
    }

    #[inline]
    fn ensure_fast_path_retx_room(&mut self, core_slot: u32, needed: usize) -> usize {
        if needed == 0 {
            return 0;
        }
        let Ok(avail) = self.fast_path.as_deref_mut().unwrap().expand_retx_ring_for(needed) else {
            return 0;
        };
        if avail >= needed {
            return needed;
        }
        self.ensure_fast_path_retx_room_evict(core_slot, needed)
    }

    #[cold]
    #[inline(never)]
    fn ensure_fast_path_retx_room_evict(&mut self, core_slot: u32, needed: usize) -> usize {
        loop {
            let (free, oldest_owner) = {
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                let Some(ring) = fast_path.retx_ring.as_mut() else {
                    return 0;
                };
                let free = ring.free_tail_run();
                if free >= needed {
                    return needed;
                }
                (free, ring.oldest_for_eviction().map(|(_, cs)| cs))
            };
            let Some(evicted_cs) = oldest_owner else {
                return free;
            };
            if evicted_cs == core_slot {
                return free;
            }
            if !self
                .sync_conn_fast_state_to_cold_with_reason(
                    evicted_cs,
                    self.now,
                    FastPathExitReason::RetxRingEviction,
                )
                .unwrap_or(false)
            {
                return free;
            }
            self.fast_path.as_deref_mut().unwrap().stats.retx_ring_evictions += 1;
            if !self
                .endpoint
                .fast_path_slot_hot(core_slot)
                .is_some_and(|h| h.fast_ok())
            {
                return 0;
            }
        }
    }

    /// General multi-segment / unsent / paced path for [`Network::write_turn`].
    #[cold]
    #[inline(never)]
    fn write_turn_fast_path_general<F: FnOnce() -> Instant>(
        &mut self,
        slot_and_push: usize,
        generation: u64,
        core_slot: u32,
        data: &[u8],
        now: &mut Option<F>,
    ) -> FastWriteOutcome {
        const PUSH_SHORT_BIT: usize = 1usize << (usize::BITS - 1);
        let id = ConnId {
            instance: self.instance,
            slot: slot_and_push & !PUSH_SHORT_BIT,
            generation,
        };
        let push_short = (slot_and_push & PUSH_SHORT_BIT) != 0;
        let (hot_has_flight, hot_tx_slot) = {
            let Some(hot) = self.resolve_or_graduate_fast_path_hot(id, core_slot, true) else {
                return FastWriteOutcome::FALLBACK;
            };
            (hot.has_flight(), hot.tx_slot)
        };
        if !self.check_fast_path_pipe_flight_room(hot_has_flight, hot_tx_slot)
            || self.fast_path.as_ref().unwrap().is_handoff_pending(core_slot)
        {
            return FastWriteOutcome::FALLBACK;
        }
        let receipt = match self.try_write_fast_path_unsent(id, core_slot, data) {
            Some(Ok(r)) => r,
            Some(Err(err)) => return self.store_cold_write_result(Err(err)),
            None => return FastWriteOutcome::FALLBACK,
        };
        let accepted = receipt.accepted;
        if accepted == 0 || (accepted != data.len() && !push_short) {
            return FastWriteOutcome::accepted_no_push(accepted);
        }
        let t = (now.take().expect("clock closure available"))();
        let push_res = self.push(id, t);
        if accepted == data.len()
            && let Ok(report) = push_res
            && let Some(outcome) = FastWriteOutcome::fast_push_ok(t, report)
        {
            return outcome;
        }
        self.store_cold_write_result(Ok((accepted, Some((t, push_res)))))
    }

    /// Push path for a `FAST_PATH_OK` connection with queued `conn_unsent_tx`.
    #[inline(never)]
    fn push_fast_path_unsent(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
    ) -> Option<Result<PushReport>> {
        self.ensure_fast_path_drive_active();
        if let Err(err) = self.advance_fast_path_clock_if_needed(now) {
            return Some(Err(err));
        }
        let had_nodelay_push = self.take_fast_path_nodelay_push(core_slot);
        if self.config.tcp.autocorking
            && !had_nodelay_push
            && self.fast_path_conn_in_device(id.slot)
        {
            let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
            if let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now)
                && limits.flight_bytes != 0
                && !limits.idle_restart_due
            {
                let eff_mss = usize::from(limits.mss).max(1);
                let size_goal = self.fast_path_size_goal(eff_mss, limits.max_snd_wnd);
                if unsent_len < size_goal {
                    if let Some(q) = self
                        .fast_path
                        .as_deref_mut()
                        .unwrap()
                        .conn_unsent_tx
                        .get_mut(core_slot as usize)
                    {
                        q.last_now = q.last_now.max(now);
                    }
                    self.mark_fast_path_autocork_held(id.slot);
                    return Some(Ok(PushReport {
                        transmitted: 0,
                        tx_blocked: false,
                        more: false,
                        more_work: true,
                    }));
                }
            }
        }

        let was_in_rx_burst =
            self.fast_path.as_ref().unwrap().native_to_core[id.slot].burst_idx != u8::MAX;
        let res = match self.drain_fast_path_tx_conn(id, core_slot, now, PUSH_FRAMES) {
            Ok(r) => r,
            Err(err) => return Some(Err(err)),
        };
        if res.fallback_to_cold {
            if let Err(err) = self.flush_fast_path_staged_only() {
                return Some(Err(err));
            }
            let synced = match self.sync_conn_fast_state_to_cold_with_reason(
                core_slot,
                now,
                FastPathExitReason::TxFallback,
            ) {
                Ok(s) => s,
                Err(err) => return Some(Err(err)),
            };
            if synced && res.transmitted_segs == 0 {
                if had_nodelay_push
                    && let Some(c) = self.connections[id.slot].value.as_mut()
                {
                    c.nodelay_push = true;
                }
                return None;
            }
            return Some(self.finish_cold_handoff_push(
                id,
                now,
                res.transmitted_segs,
                synced,
                synced && had_nodelay_push,
                false,
            ));
        }
        let more = res.more_runnable && res.submissions == PUSH_FRAMES && !res.tx_blocked;
        let defer = self.should_defer_fast_path_tx_flush(was_in_rx_burst);
        Some(self.finish_fast_path_push_report(res.transmitted_segs, res.tx_blocked, more, defer))
    }

    /// Drain runnable `unsent_tx_conns` across the network during `Network::drive`
    /// (called AFTER `drive_receive` so incoming ACKs open windows and free retx slots
    /// before building GSO aggregates, and BEFORE `drive_egress`), rotating across
    /// connections with a 1-submission quantum when multiple flows are queued so
    /// one bulk GSO sender cannot starve sibling fast-path flows. Whoever turns out to
    /// be `UnsentTxStatus::Blocked` leaves.
    ///
    /// Returns `(total_wire_segs, total_backend_submissions)`.
    #[inline(never)]
    pub(crate) fn drain_fast_path_unsent_tx(
        &mut self,
        now: Instant,
        max_submissions: usize,
        report: &mut DriveReport,
    ) -> Result<(usize, usize)> {
        if max_submissions == 0
            || !self.fast_path_active_flag
            || self
                .fast_path
                .as_ref()
                .is_none_or(|r| r.unsent_tx_conns.is_empty())
        {
            return Ok((0, 0));
        }
        const FAST_PATH_UNSENT_QUANTUM: usize = 1;
        let mut total_segs = 0usize;
        let mut total_subs = 0usize;
        let mut rem_budget = max_submissions;
        while rem_budget != 0 {
            let pass_len = self.fast_path.as_ref().unwrap().unsent_tx_conns.len();
            let mut progressed = false;
            let mut visited = 0usize;
            while rem_budget != 0 && visited < pass_len {
                let fast_path = self.fast_path.as_ref().unwrap();
                let Some(core_slot) = fast_path.unsent_tx_conns.first() else {
                    break;
                };
                let alone = fast_path.unsent_tx_conns.len() == 1;
                visited += 1;
                let status = self.fast_path_unsent_conn_status(fast_path, core_slot, now);
                let fast_path = self.fast_path.as_deref_mut().unwrap();
                match status {
                    UnsentTxStatus::Empty => {
                        fast_path.mark_unsent_empty_if_needed(core_slot, &mut self.endpoint);
                        continue;
                    }
                    UnsentTxStatus::Blocked => {
                        self.suspend_unsent(core_slot);
                        continue;
                    }
                    UnsentTxStatus::PacedUntil(_) => {
                        fast_path.unsent_tx_conns.rotate(core_slot);
                        continue;
                    }
                    UnsentTxStatus::FallbackToCold => {
                        let _ = self.flush_fast_path_staged_only()?;
                        let _ = self.sync_conn_fast_state_to_cold_with_reason(
                            core_slot,
                            now,
                            FastPathExitReason::TxFallback,
                        )?;
                        self.fast_path.as_deref_mut().unwrap().unsent_tx_conns.rotate(core_slot);
                        continue;
                    }
                    UnsentTxStatus::Runnable => {}
                }
                let cmeta = fast_path.core_to_native[core_slot as usize];
                if !cmeta.active {
                    fast_path.discard_unsent_tx_for_core(core_slot, &mut self.endpoint);
                    continue;
                }
                let id = ConnId {
                    instance: self.instance,
                    slot: cmeta.conn_slot as usize,
                    generation: cmeta.generation,
                };
                let conn_budget = if alone {
                    rem_budget
                } else {
                    rem_budget.min(FAST_PATH_UNSENT_QUANTUM)
                };
                let res = self.drain_fast_path_tx_conn(id, core_slot, now, conn_budget)?;
                self.fast_path.as_deref_mut().unwrap().unsent_tx_conns.rotate(core_slot);
                total_segs += res.transmitted_segs;
                total_subs += res.submissions;
                rem_budget = rem_budget.saturating_sub(res.submissions);
                if res.submissions != 0 {
                    progressed = true;
                }
                if res.tx_blocked {
                    report.tx_blocked = true;
                    report.more_work = true;
                    return Ok((total_segs, total_subs));
                }
                if res.fallback_to_cold {
                    let _ = self.flush_fast_path_staged_only()?;
                    let _ = self.sync_conn_fast_state_to_cold_with_reason(
                        core_slot,
                        now,
                        FastPathExitReason::TxFallback,
                    )?;
                }
            }
            if !progressed {
                break;
            }
        }
        Ok((total_segs, total_subs))
    }

    /// Core ordered multi-segment + hardware GSO/TSO TX emitter for one
    /// `FAST_PATH_OK` connection's `conn_unsent_tx` FIFO.
    ///
    /// - Enforces exact `cwnd`, `snd_wnd`, `send_space`, general pacing,
    ///   Minshall Nagle, and sender SWS.
    /// - Emits zero-copy hardware GSO/TSO aggregates via `io.transmit_packet`
    ///   when `self.segmentation` is available (matching `allow_psh`,
    ///   `max_segments`, `max_aggregate_len`, `max_wire_bytes`, `local_ip_mtu`,
    ///   and `paced_gso_cap`), recording every constituent segment's exact
    ///   payload, sequence range, and send instant in `FastPathRetxRing` and
    ///   `FastPathSlotMeta::pipe_flights`.
    /// - Falls back to ordered scalar segments on the fast path if the backend
    ///   refuses a GSO aggregate (`Unsupported`/`InvalidInput`).
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn prepare_fast_path_multi_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        now_us: u32,
        ts_tick: u32,
        payload_len: usize,
        eff_mss: usize,
        push_end: bool,
        is_gso: bool,
        unsent_len: usize,
        frame_hdr: &mut [u8; FAST_PATH_ETH_IPV4_LEN + 32],
    ) -> Option<ntcp::FastPathMultiTxPrepared> {
        let (unread_rx_truesize, unread_rx_segs) =
            self.fast_path_unread_rx_accounting(id.slot, id.generation);
        let tcp_hdr: &mut [u8; 32] = (&mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..])
            .try_into()
            .expect("exact 32 B TCP header region");
        match self.endpoint.fast_path_tx_multi_prepare_pipelined(
            core_slot,
            now,
            now_us,
            ts_tick,
            payload_len as u32,
            eff_mss as u16,
            push_end,
            is_gso,
            unsent_len.saturating_sub(payload_len).min(u32::MAX as usize) as u32,
            unread_rx_truesize,
            unread_rx_segs,
            tcp_hdr,
        ) {
            Ok(p) => Some(p),
            Err(reason) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks[reason.index()] += 1;
                None
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn map_drain_tx_non_submit(
        &mut self,
        res: core::result::Result<TxOutcome, TransmitError>,
        is_gso: bool,
    ) -> Result<DrainStep> {
        match res {
            Ok(TxOutcome::WouldBlock) => {
                self.counters.backend_backpressure += 1;
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                Ok(DrainStep::TxBlocked)
            }
            Err(TransmitError::Unsupported | TransmitError::InvalidInput) if is_gso => {
                self.counters.segmentation_refused += 1;
                Ok(DrainStep::Refused)
            }
            Ok(TxOutcome::Rejected)
            | Err(TransmitError::Unsupported | TransmitError::InvalidInput) => {
                self.fast_path.as_deref_mut().unwrap().stats.tx_ring_would_block += 1;
                Ok(DrainStep::FallbackToCold)
            }
            Err(TransmitError::Other(io_err)) => Err(self.stop_with_error(io_err)),
            Ok(TxOutcome::Submitted) => unreachable!("handled by caller"),
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn emit_fast_path_chunk_tx<const IS_GSO: bool>(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        now_us: u32,
        ts_tick: u32,
        tcp_csum_offload: bool,
        segs: usize,
        payload_len: usize,
        eff_mss: usize,
        push_end: bool,
        unsent_len: usize,
    ) -> Result<DrainStep> {
        // Pre-reserve 1 `chunk_retx` node BEFORE submitting to NIC so commit is infallible.
        if {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            let max_conns = fast_path.max_connections;
            fast_path.chunk_retx.try_reserve_for_push(max_conns, 1)
        }
        .is_err()
        {
            return Ok(DrainStep::FallbackToCold);
        }
        if !IS_GSO {
            let sge_fit = {
                let fast_path = self.fast_path.as_ref().unwrap();
                let q = &fast_path.conn_unsent_tx[core_slot as usize];
                q.max_bytes_within_parts(
                    self.endpoint.tx_store(),
                    payload_len,
                    MAX_FAST_PATH_TX_PARTS,
                )
            };
            if sge_fit < payload_len {
                let compact_res = {
                    let io = &mut self.io;
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let q = &mut fast_path.conn_unsent_tx[core_slot as usize];
                    let mut reclaim = || io.reclaim_transmit(usize::MAX);
                    q.compact_prefix(&mut self.endpoint, payload_len, &mut reclaim)
                };
                match compact_res {
                    Ok(()) => {}
                    Err(ChunkAllocError::Io(io_err)) => return Err(self.stop_with_error(io_err)),
                    Err(ChunkAllocError::Exhausted | ChunkAllocError::OutOfMemory) => {
                        return Ok(DrainStep::FallbackToCold);
                    }
                }
            }
        }
        // Flush any previously staged scalar frames FIRST for strict wire FIFO order.
        if !self.flush_opposite_staged_tx::<false>()? {
            return Ok(DrainStep::TxBlocked);
        }
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let Some(prepared) = self.prepare_fast_path_multi_tx(
            id,
            core_slot,
            now,
            now_us,
            ts_tick,
            payload_len,
            eff_mss,
            push_end,
            IS_GSO,
            unsent_len,
            &mut frame_hdr,
        ) else {
            return Ok(DrainStep::FallbackToCold);
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        let Some(prefix) = self
            .host
            .fast_path_egress_table_unchecked()
            .get(prepared.neigh_id)
        else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            return Ok(DrainStep::FallbackToCold);
        };
        let ip_total_len = (20 + tcp_len + payload_len) as u16;
        if IS_GSO {
            let l2l3: &mut [u8; FAST_PATH_ETH_IPV4_LEN] = (&mut frame_hdr
                [..FAST_PATH_ETH_IPV4_LEN])
                .try_into()
                .expect("exact 34 B L2+L3 header");
            emit_tx_eth_ipv4_34b(prefix, prepared.ipv4_dst_be, ip_total_len, l2l3);
        } else {
            write_eth_ipv4_hdr(
                &mut frame_hdr,
                prefix,
                prepared.ipv4_dst_be,
                ip_total_len,
                false,
            );
        }
        let hdr_len = FAST_PATH_ETH_IPV4_LEN + tcp_len;
        let tx_res = {
            let io = &mut self.io;
            #[cfg(feature = "tx-acceptance")]
            let io = &mut FastPathTx { io, token: fresh_tx_token(&self.endpoint, core_slot, payload_len) };
            let fast_path = self.fast_path.as_ref().unwrap();
            let q = &fast_path.conn_unsent_tx[core_slot as usize];
            q.with_prefix_tx_parts(self.endpoint.tx_store(), payload_len, |parts| {
                if IS_GSO {
                    // CRITICAL backend contract (DPDK & mlx5): BOTH `ipv4_checksum_offload`
                    // and `tcp_checksum_offload` MUST be `false` when `segmentation.is_some()`.
                    io.transmit_packet(
                        &ntcp::TxPacket {
                            header: &frame_hdr[..hdr_len],
                            payload: parts,
                        },
                        TransmitRequest {
                            segmentation: Some(TcpSegmentationRequest {
                                segment_payload_len: eff_mss,
                            }),
                            ipv4_checksum_offload: false,
                            tcp_checksum_offload: false,
                            ..Default::default()
                        },
                    )
                } else {
                    if !tcp_csum_offload {
                        complete_tcp_checksum_from_pseudo_parts(
                            &mut frame_hdr[FAST_PATH_ETH_IPV4_LEN..hdr_len],
                            parts,
                        );
                    }
                    let req = TransmitRequest {
                        tcp_checksum_offload: tcp_csum_offload,
                        ..Default::default()
                    };
                    if hdr_len + payload_len < 60 {
                        let mut padded = [0u8; 60];
                        padded[..hdr_len].copy_from_slice(&frame_hdr[..hdr_len]);
                        let mut dst = hdr_len;
                        for part in parts {
                            let b = part.bytes();
                            padded[dst..dst + b.len()].copy_from_slice(b);
                            dst += b.len();
                        }
                        io.transmit_packet(
                            &ntcp::TxPacket {
                                header: &padded[..60],
                                payload: &[],
                            },
                            req,
                        )
                    } else {
                        io.transmit_packet(
                            &ntcp::TxPacket {
                                header: &frame_hdr[..hdr_len],
                                payload: parts,
                            },
                            req,
                        )
                    }
                }
            })
        };
        match tx_res {
            Ok(TxOutcome::Submitted) => {
                let seq_start = prepared.seq_start;
                let seq_end = prepared.seq_end;
                let _ = self.endpoint.fast_path_tx_multi_commit_pipelined(prepared);
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let spans = fast_path.conn_unsent_tx[core_slot as usize]
                        .take_prefix_flight_spans(self.endpoint.tx_store_mut(), payload_len);
                    let _ = fast_path.chunk_retx.push_flight(
                        core_slot,
                        now,
                        seq_start,
                        seq_end,
                        payload_len as u32,
                        if IS_GSO { eff_mss as u16 } else { 0 },
                        spans,
                    );
                    fast_path.set_conn_has_chunk_retx(core_slot);
                }
                self.record_fast_path_tx_submitted::<true>(
                    id.slot,
                    core_slot,
                    segs as u64,
                    IS_GSO,
                    payload_len,
                )?;
                Ok(DrainStep::Submitted(segs))
            }
            other => self.map_drain_tx_non_submit(other, IS_GSO),
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn emit_fast_path_small_tx(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        now_us: u32,
        ts_tick: u32,
        tcp_csum_offload: bool,
        seg_len: usize,
        eff_mss: usize,
        push_end: bool,
        unsent_len: usize,
    ) -> Result<DrainStep> {
        if !self.flush_opposite_staged_tx::<true>()? {
            return Ok(DrainStep::TxBlocked);
        }
        if self.ensure_fast_path_retx_room(core_slot, 1) == 0 {
            let stats = &mut self.fast_path.as_deref_mut().unwrap().stats;
            stats.tx_retx_ring_full += 1;
            stats.tx_fallbacks[FastPathTxFallbackReason::RetxRingFull.index()] += 1;
            return Ok(DrainStep::FallbackToCold);
        }
        if !self
            .endpoint
            .fast_path_slot_hot(core_slot)
            .is_some_and(|h| h.fast_ok())
        {
            return Ok(DrainStep::FallbackToCold);
        }
        let mut frame_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
        let Some(prepared) = self.prepare_fast_path_multi_tx(
            id,
            core_slot,
            now,
            now_us,
            ts_tick,
            seg_len,
            eff_mss,
            push_end,
            false,
            unsent_len,
            &mut frame_hdr,
        ) else {
            return Ok(DrainStep::FallbackToCold);
        };
        let tcp_len = usize::from(prepared.tcp_header_len);
        let Some(prefix) = self
            .host
            .fast_path_egress_table_unchecked()
            .get(prepared.neigh_id)
        else {
            self.fast_path.as_deref_mut().unwrap().stats.tx_egress_not_ready += 1;
            return Ok(DrainStep::FallbackToCold);
        };
        let mut seg_scratch =
            [core::mem::MaybeUninit::<u8>::uninit(); FAST_PATH_RETX_SLOT_BYTES];
        let scratch_len = {
            let fast_path = self.fast_path.as_ref().unwrap();
            let q = &fast_path.conn_unsent_tx[core_slot as usize];
            if q.front_contiguous_slice(self.endpoint.tx_store(), seg_len).is_some() {
                None
            } else {
                let copied = q
                    .copy_prefix_into_uninit(self.endpoint.tx_store(), &mut seg_scratch[..seg_len])
                    .len();
                debug_assert_eq!(copied, seg_len);
                Some(copied)
            }
        };
        let was_ipv4_offload = self.fast_path.as_ref().unwrap().tx_ipv4_offload;
        let mut ipv4_csum_offload = was_ipv4_offload;
        let tx_res = {
            let fast_path = self.fast_path.as_ref().unwrap();
            let payload_slice: &[u8] = if let Some(copied) = scratch_len {
                #[allow(unsafe_code)]
                // SAFETY: `copy_prefix_into_uninit` initialized `seg_scratch[..copied]`.
                unsafe {
                    core::slice::from_raw_parts(seg_scratch.as_ptr().cast::<u8>(), copied)
                }
            } else {
                fast_path.conn_unsent_tx[core_slot as usize]
                    .front_contiguous_slice(self.endpoint.tx_store(), seg_len)
                    .expect("contiguous front span")
            };
            transmit_fast_path_frame_staged(
                #[cfg(not(feature = "tx-acceptance"))]
                &mut self.io,
                #[cfg(feature = "tx-acceptance")]
                &mut FastPathTx {
                    io: &mut self.io,
                    token: fresh_tx_token(&self.endpoint, core_slot, payload_slice.len()),
                },
                &mut ipv4_csum_offload,
                prefix,
                prepared.ipv4_dst_be,
                &mut frame_hdr,
                tcp_len,
                payload_slice,
                tcp_csum_offload,
            )
        };
        if was_ipv4_offload && !ipv4_csum_offload {
            core::hint::cold_path();
            self.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = false;
        }
        match tx_res {
            Ok(TxOutcome::Submitted) => {
                let seq_start = prepared.seq_start;
                let seq_end = prepared.seq_end;
                let _ = self.endpoint.fast_path_tx_multi_commit_pipelined(prepared);
                {
                    let fast_path = self.fast_path.as_deref_mut().unwrap();
                    let ring = fast_path.retx_ring.as_mut().expect("initialized above");
                    let fifo = &mut fast_path.conn_tx_fifo[core_slot as usize];
                    let q = &mut fast_path.conn_unsent_tx[core_slot as usize];
                    let payload_slice: &[u8] = if let Some(copied) = scratch_len {
                        #[allow(unsafe_code)]
                        // SAFETY: `copy_prefix_into_uninit` initialized `seg_scratch[..copied]`.
                        unsafe {
                            core::slice::from_raw_parts(seg_scratch.as_ptr().cast::<u8>(), copied)
                        }
                    } else {
                        q.front_contiguous_slice(self.endpoint.tx_store(), seg_len)
                            .expect("contiguous front span")
                    };
                    let _ = ring.alloc_slot_for_conn(
                        fifo,
                        core_slot,
                        now,
                        seq_start,
                        seq_end,
                        payload_slice,
                    );
                    q.consume_prefix(self.endpoint.tx_store_mut(), seg_len);
                    self.endpoint.fast_path_tx_released();
                }
                self.record_fast_path_tx_submitted::<false>(id.slot, core_slot, 1, false, seg_len)?;
                Ok(DrainStep::Submitted(1))
            }
            other => Ok(match self.map_drain_tx_non_submit(other, false)? {
                DrainStep::FallbackToCold => DrainStep::Refused,
                step => step,
            }),
        }
    }

    #[inline(never)]
    fn drain_fast_path_tx_conn(
        &mut self,
        id: ConnId,
        core_slot: u32,
        now: Instant,
        max_submissions: usize,
    ) -> Result<DrainFastTxResult> {
        let mut out = DrainFastTxResult::default();
        if max_submissions == 0 {
            let status = {
                let fast_path = self.fast_path.as_ref().unwrap();
                self.fast_path_unsent_conn_status(fast_path, core_slot, now)
            };
            out.more_runnable = matches!(
                status,
                UnsentTxStatus::Runnable | UnsentTxStatus::FallbackToCold
            );
            return Ok(out);
        }
        if !self.ensure_fast_path_egress_valid::<true>() {
            out.fallback_to_cold = true;
            return Ok(out);
        }

        let timebase = self.config.tcp.connection.timebase;
        let granularity = self.config.tcp.connection.timestamp_granularity;
        let tcp_csum_offload = self.config.tcp.connection.tcp_checksum_offload;
        let (now_us, ts_tick) = {
            let fast_path = self.fast_path.as_deref_mut().unwrap();
            (
                fast_path.cached_now_us(now, timebase),
                fast_path.cached_ts_tick(now, timebase, granularity),
            )
        };
        let mut gso_refused_this_call = false;

        while out.submissions < max_submissions {
            let unsent_len = self.fast_path.as_ref().unwrap().conn_unsent_tx_len(core_slot);
            if unsent_len == 0 {
                self.fast_path
                    .as_deref_mut()
                    .unwrap()
                    .mark_unsent_empty_if_needed(core_slot, &mut self.endpoint);
                break;
            }
            let Some(limits) = self.endpoint.fast_path_tx_limits(core_slot, now) else {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::SlotNotFast.index()] += 1;
                out.fallback_to_cold = true;
                break;
            };
            if limits.idle_restart_due {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::IdleRestart.index()] += 1;
                out.fallback_to_cold = true;
                break;
            }
            if limits.snd_wnd == 0 {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::CwndOrWindowLimited.index()] += 1;
                out.fallback_to_cold = true;
                break;
            }
            let eff_mss = usize::from(limits.mss).max(1);
            let win_limit = limits.cwnd.min(limits.snd_wnd) as usize;
            let max_wnd = win_limit.min(limits.send_capacity as usize);
            let avail_wnd = max_wnd.saturating_sub(limits.flight_bytes as usize);
            let sendable = unsent_len.min(avail_wnd);
            if sendable == 0 {
                break;
            }
            let nodelay = (self.fast_path.as_ref().unwrap().conn_fast_path_flags
                [core_slot as usize]
                & FAST_PATH_CONN_NODELAY)
                != 0;
            if sendable < eff_mss {
                let nagle = !nodelay && limits.minshall_blocked;
                let sws = sendable < unsent_len
                    && sendable < limits.send_capacity as usize
                    && sendable < (limits.max_snd_wnd / 2) as usize;
                if nagle {
                    break;
                }
                if sws {
                    if limits.flight_bytes == 0 {
                        out.fallback_to_cold = true;
                    }
                    break;
                }
            }
            if limits.pacing_deadline.is_some() {
                break;
            }
            let pipe_room = usize::from(FAST_PATH_MAX_PIPE_FLIGHT.saturating_sub(limits.in_flight_segs));
            if pipe_room == 0 {
                self.fast_path.as_deref_mut().unwrap().stats.tx_fallbacks
                    [FastPathTxFallbackReason::FlightQueueFull.index()] += 1;
                out.fallback_to_cold = true;
                break;
            }

            // Try zero-copy hardware GSO/TSO aggregate when >= 2 segments fit.
            let allow_burst_push = !limits.output_group_flush
                || self.segmentation.is_none()
                || limits.startup_flush;
            let mut gso_plan: Option<(usize, usize, bool)> = None;
            if !gso_refused_this_call
                && sendable > eff_mss
                && pipe_room >= 1
                && let Some(caps) = self.segmentation
            {
                let tcp_len = usize::from(limits.tcp_header_len);
                let ip_pkt_mss = 20 + tcp_len + eff_mss;
                if ip_pkt_mss <= caps.local_ip_mtu as usize {
                    let frame_wire = (14 + ip_pkt_mss).max(60);
                    let max_gso_bytes = self
                        .aggregate_max_len
                        .saturating_sub(FAST_PATH_ETH_IPV4_LEN + tcp_len)
                        .min(usize::from(u16::MAX) - 20 - tcp_len);
                    let flush_seg_cap = if limits.output_group_flush
                        && limits.output_group_flush_segs != 0
                    {
                        usize::from(limits.output_group_flush_segs)
                    } else {
                        usize::MAX
                    };
                    let max_gso_segs = caps
                        .max_segments
                        .min(caps.max_wire_bytes / frame_wire)
                        .min(limits.paced_gso_cap)
                        .min(flush_seg_cap);
                    let sge_cap_bytes = {
                        let fast_path = self.fast_path.as_ref().unwrap();
                        let q = &fast_path.conn_unsent_tx[core_slot as usize];
                        q.max_bytes_within_parts(
                            self.endpoint.tx_store(),
                            sendable.min(max_gso_bytes),
                            MAX_FAST_PATH_TX_PARTS,
                        )
                    };
                    let bounded = sendable.min(max_gso_bytes).min(sge_cap_bytes);
                    let full = (bounded / eff_mss).min(max_gso_segs);
                    if full >= 1 {
                        let rem_tail = bounded - full * eff_mss;
                        let tail = if full < max_gso_segs
                            && rem_tail > 0
                            && full * eff_mss + rem_tail == unsent_len
                            && !(!nodelay && limits.minshall_blocked)
                        {
                            rem_tail
                        } else {
                            0
                        };
                        let mut segs = full + usize::from(tail > 0);
                        let mut total = full * eff_mss + tail;
                        let mut push_end = total == unsent_len
                            || (allow_burst_push
                                && (limits.flight_bytes as usize).saturating_add(total)
                                    == win_limit)
                            || (limits.output_group_flush && segs >= 2);
                        if push_end && !caps.allow_psh {
                            if segs <= 2 {
                                segs = 0;
                            } else {
                                segs -= 1;
                                total = segs * eff_mss;
                                push_end = false;
                            }
                        }
                        if segs >= 2 {
                            gso_plan = Some((segs, total, push_end));
                        }
                    }
                }
            }

            if let Some((gso_segs, gso_total, push_end)) = gso_plan {
                match self.emit_fast_path_chunk_tx::<true>(
                    id,
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    tcp_csum_offload,
                    gso_segs,
                    gso_total,
                    eff_mss,
                    push_end,
                    unsent_len,
                )? {
                    DrainStep::Submitted(n) => {
                        out.transmitted_segs += n;
                        out.submissions += 1;
                        continue;
                    }
                    DrainStep::Refused => gso_refused_this_call = true,
                    DrainStep::TxBlocked => {
                        out.tx_blocked = true;
                        out.more_runnable = true;
                        break;
                    }
                    DrainStep::FallbackToCold => {
                        out.fallback_to_cold = true;
                        break;
                    }
                }
            }

            // Scalar single segment (up to full `eff_mss`, supporting 9000 MTU
            // jumbo frames), preserving exact `PSH` on queue-emptying and
            // window-filling (`burst_push`) segments.
            let seg_len = sendable.min(eff_mss);
            let push_end = seg_len == unsent_len
                || (allow_burst_push
                    && (limits.flight_bytes as usize).saturating_add(seg_len) == win_limit);
            let use_chunk_retx = seg_len > FAST_PATH_RETX_SLOT_BYTES
                || self.fast_path.as_ref().unwrap().conn_has_chunk_retx(core_slot);
            let mut step = DrainStep::Refused;
            if !use_chunk_retx {
                step = self.emit_fast_path_small_tx(
                    id,
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    tcp_csum_offload,
                    seg_len,
                    eff_mss,
                    push_end,
                    unsent_len,
                )?;
            }
            // Leaving the fast path because the device refuses the copy would need room for another
            // copy of all that waits here.
            if matches!(step, DrainStep::Refused) {
                step = self.emit_fast_path_chunk_tx::<false>(
                    id,
                    core_slot,
                    now,
                    now_us,
                    ts_tick,
                    tcp_csum_offload,
                    1,
                    seg_len,
                    eff_mss,
                    push_end,
                    unsent_len,
                )?;
            }
            match step {
                DrainStep::Submitted(n) => {
                    out.transmitted_segs += n;
                    out.submissions += 1;
                }
                DrainStep::TxBlocked => {
                    out.tx_blocked = true;
                    out.more_runnable = true;
                    break;
                }
                DrainStep::FallbackToCold | DrainStep::Refused => {
                    out.fallback_to_cold = true;
                    break;
                }
            }
        }

        if !out.tx_blocked && !out.fallback_to_cold {
            let status = {
                let fast_path = self.fast_path.as_ref().unwrap();
                self.fast_path_unsent_conn_status(fast_path, core_slot, now)
            };
            out.more_runnable = matches!(
                status,
                UnsentTxStatus::Runnable | UnsentTxStatus::FallbackToCold
            );
            if status == UnsentTxStatus::Blocked {
                self.suspend_unsent(core_slot);
            }
        }
        Ok(out)
    }
}

#[cfg(all(test, feature = "tx-acceptance"))]
#[path = "fast_path_tx_acceptance_tests.rs"]
mod tx_acceptance_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_path_core::{burst_now_us, burst_ts_tick};
    use crate::{
        BlockReason, CloseReason, EthernetNextHop, Event, NetworkConfig, ReadOutcome, RecordKey,
        State, WorkBudget, WriteOptions, test_support::*,
    };
    use ntcp_io::{RxBurstSlot, TxCompletion};
    use std::{
        collections::VecDeque,
        net::{IpAddr, Ipv6Addr, SocketAddr},
    };

    const PIPE_SLOT_CC_ACTIVE: u16 = 1 << 15;
    const PIPE_SLOT_SINGLE_RX_LEN: u16 = 1 << 12;

    // =========================================================================
    // 1. Core lifecycle, RX/TX basics, ARP, flow marks, bursts & GRO
    // =========================================================================

    #[test]
    fn ordinary_events_deliver_two_pipelined_read_write_streams() {
        const OPS: usize = 16;
        const BLOCK: usize = 4096;
        fn record(flow: usize, op: usize, reply: bool) -> Vec<u8> {
            let write = (op % 4 != 0) == (flow == 0);
            let id = (flow * OPS + op) as u8 + if reply { 32 } else { 0 };
            vec![id; if write != reply { BLOCK } else { 1 }]
        }

        let mut h = FastPathHarness::builder().connect(false).build_with(
            |cfg| cfg.tcp.max_connections = 2,
            |cfg| cfg.tcp.max_connections = 2,
        );
        let pv = h.connect_n(2, false);
        let pairs = [pv[0], pv[1]];

        for reply in [false, true] {
            let (tx, rx) = if reply { (&mut h.server, &mut h.client) } else { (&mut h.client, &mut h.server) };
            let writers = pairs.map(|(c, s)| if reply { s } else { c });
            let readers = pairs.map(|(c, s)| if reply { c } else { s });
            let mut buf = [0u8; BLOCK];
            for r in readers {
                assert!(matches!(rx.try_read_len(r, &mut buf), Err(Error::WouldBlock(BlockReason::Receive))));
            }
            for op in 0..OPS {
                for (flow, w) in writers.into_iter().enumerate() {
                    let bytes = record(flow, op, reply);
                    assert_eq!(tx.try_write(w, &bytes, WriteOptions::default()).unwrap().accepted, bytes.len());
                }
            }
            let busy = usize::from(reply);
            for (flow, w) in writers.into_iter().enumerate() {
                assert_eq!(tx.readiness(w).unwrap().writable, flow != busy);
                tx.push_step(w, h.now);
            }
            let (mut writable, mut consumed, mut offset) = ([0; 2], [0; 2], [0; 2]);
            let tick = us_to_ticks(tx, 5_000);
            for _ in 0..128 {
                h.now += tick;
                tx.drive_step(h.now, BUDGET);
                for ev in drain_all_events(tx) {
                    if let Event::Writable(w) = ev {
                        writable[writers.iter().position(|&id| id == w).unwrap()] += 1;
                    }
                }
                rx.drive_step(h.now, BUDGET);
                for ev in drain_all_events(rx) {
                    let Event::Readable(r) = ev else { continue };
                    let flow = readers.iter().position(|&id| id == r).unwrap();
                    while consumed[flow] < OPS {
                        let expected = record(flow, consumed[flow], reply);
                        let rest = &expected[offset[flow]..];
                        match rx.try_read_len(r, &mut buf[..rest.len()]) {
                            Ok(n) => {
                                assert!(n > 0 && buf[..n] == rest[..n]);
                                offset[flow] += n;
                                if offset[flow] == expected.len() {
                                    consumed[flow] += 1;
                                    offset[flow] = 0;
                                }
                            }
                            Err(Error::WouldBlock(BlockReason::Receive)) => break,
                            other => panic!("unexpected read on {r:?}: {other:?}"),
                        }
                    }
                }
                if consumed == [OPS; 2] && writable[busy] != 0 {
                    break;
                }
            }
            assert_eq!((consumed, writable[busy], writable[1 - busy]), ([OPS; 2], 1, 0));
            for r in readers {
                assert!(matches!(rx.try_read_len(r, &mut buf), Err(Error::WouldBlock(BlockReason::Receive))));
            }
        }
    }

    #[test]
    fn fast_path_lifecycle_flow_marks_arp_and_unsupported() {
        // Part A: Transparent E2E fast RX/TX + flow mark lifecycle + deferred read_cursor + FIN promotion.
        {
            let mut h = FastPathHarness::new();
            assert!(h.server.fast_path_supported() && h.server.fast_path_active() && h.server_fast_ok());
            h.graduate_adaptive_ack();
            h.server.set_nodelay(h.s, true).unwrap();
            let now = h.tick(1_000);
            h.server.push_step(h.s, now);
            assert!(h.server_fast_ok());
            assert_eq!(h.server_stats.flow_mark_installs.get(), 1);
            assert_eq!(h.server.fast_path.as_ref().unwrap().flow_marks_live, 1);
            assert_eq!((h.server.fast_path_stats().flow_marks_installed, h.server.fast_path_stats().flow_mark_failures), (1, 0));

            let cursor0 = h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor;
            let (prom0, mark0, stg0) = (
                h.server_stats.rx_promote_calls.get(),
                h.server_stats.marked_rx_hits.get(),
                h.server_stats.tx_staged_calls.get(),
            );
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"GET key001", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.server_stats.marked_rx_hits.get()), (prom0, mark0 + 1));
            assert_eq!(h.read_server_str(), b"GET key001");
            assert!(h.server_fast_ok());
            assert_eq!(h.server.try_read(h.s, &mut []).unwrap(), ReadOutcome::EmptyBuffer);
            assert_eq!(h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor, cursor0 + 10);

            let now = h.tick(500);
            h.server.write_turn(h.s, b"VAL 001", true, || now).unwrap();
            assert_eq!(h.server_stats.tx_staged_calls.get(), stg0 + 1);
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"VAL 001");

            // Delayed pure ACK retires retx ring on fast path.
            h.step(250_000);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom0);

            // FIN promotes via `promote_rx_slot`; graceful close defers flow mark removal until Closed.
            h.client.close(h.c).unwrap();
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            let prom_fin = h.server_stats.rx_promote_calls.get();
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom_fin + 1);
            let mut buf = [0u8; 8];
            assert_eq!(h.server.try_read_len(h.s, &mut buf).unwrap(), 0);

            h.server.close(h.s).unwrap();
            assert_eq!(h.server_stats.flow_mark_removals.get(), 0);
            for _ in 0..10 {
                h.step(1_000);
                drain_all_events(&mut h.server);
                drain_all_events(&mut h.client);
                if h.server_stats.flow_mark_removals.get() == 1 {
                    break;
                }
            }
            assert_eq!((h.server_stats.flow_mark_removals.get(), h.server.fast_path.as_ref().unwrap().flow_marks_live), (1, 0));
        }

        // Part B: SharedNeighbors ARP graduates and runs transparent fast-path RPC.
        {
            let (to_client, to_server) = (Queue::default(), Queue::default());
            let make_arp_cfg = |ip: [u8; 4], local_mac: [u8; 6]| {
                let mut cfg = NetworkConfig::new(IpAddr::from(ip), 1500, 256 << 20);
                cfg.tcp.max_connections = 8;
                cfg.tcp.max_listeners = 2;
                cfg.tcp.connection.receive_capacity = 66_048;
                cfg.link = Link::Ethernet {
                    local_mac,
                    next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway: None },
                };
                cfg
            };
            let ups = make_arp_cfg([10, 99, 0, 2], SERVER_MAC).tcp.connection.timebase.units_per_second;
            let limits = crate::SharedNeighborLimits { members: 1, entries: 16, held: 16, replies: 8 };
            let c_nb = crate::SharedNeighbors::new(CLIENT_MAC, ups, limits).unwrap();
            let s_nb = crate::SharedNeighbors::new(SERVER_MAC, ups, limits).unwrap();
            let mut client = Network::with_shared_neighbors(
                make_arp_cfg([10, 99, 0, 1], CLIENT_MAC),
                TestIo::new(&to_client, &to_server, TestIoStats::new()),
                [5; 32],
                0,
                &c_nb,
            ).unwrap();
            let s_stats = TestIoStats::new();
            let mut server = Network::with_shared_neighbors(
                make_arp_cfg([10, 99, 0, 2], SERVER_MAC),
                TestIo::new(&to_server, &to_client, s_stats.clone()),
                [6; 32],
                0,
                &s_nb,
            ).unwrap();
            let listener = server.listen(7001, 8).unwrap();
            let c = client.connect(SocketAddr::from(([10, 99, 0, 2], 7001))).unwrap();
            let mut now = 0u64;
            let s = loop {
                now += 10_000;
                client.drive_step(now, BUDGET);
                server.drive_step(now, BUDGET);
                if let Ok(s) = server.accept(listener) {
                    break s;
                }
                assert!(now < 10_000_000, "ARP + TCP handshake stalled");
            };
            now += 10_000;
            client.drive_step(now, BUDGET);
            server.drive_step(now, BUDGET);
            server.set_nodelay(s, true).unwrap();
            let cs = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
            for _ in 0..8 {
                if server.endpoint.fast_path_slot_hot(cs).is_some_and(|hot| hot.fast_ok()) {
                    break;
                }
                client.write_turn(c, b"w", true, || now).unwrap();
                now += us_to_ticks(&server, 1_000);
                server.drive_step(now, BUDGET);
                assert_eq!(read_all_len(&mut server, s), b"w");
                server.write_turn(s, b"k", true, || now).unwrap();
                now += us_to_ticks(&server, 1_000);
                client.drive_step(now, BUDGET);
                assert_eq!(read_all_len(&mut client, c), b"k");
                now += us_to_ticks(&server, 250_000);
                client.drive_step(now, BUDGET);
                server.drive_step(now, BUDGET);
            }
            let prom0 = s_stats.rx_promote_calls.get();
            client.write_turn(c, b"GET arp-fast", true, || now).unwrap();
            now += us_to_ticks(&server, 1_000);
            server.drive_step(now, BUDGET);
            assert_eq!(s_stats.rx_promote_calls.get(), prom0);
            assert_eq!(read_all_len(&mut server, s), b"GET arp-fast");
            now += us_to_ticks(&server, 500);
            server.write_turn(s, b"VAL arp-fast", true, || now).unwrap();
            now += us_to_ticks(&server, 1_000);
            client.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut client, c), b"VAL arp-fast");
        }

        // Part C: Unsupported backend never allocates fast-path state or installs flow marks.
        {
            let mut h = FastPathHarness::builder().server_burst(false).build();
            assert!(!h.server.fast_path_supported() && !h.server.fast_path_active());
            for i in 0..6u8 {
                let (req, rep) = ([b'a' + i; 16], [b'A' + i; 16]);
                let now = h.tick(1_000);
                h.client.write_turn(h.c, &req, true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.read_server_str(), req);
                h.server.write_turn(h.s, &rep, true, || now).unwrap();
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
                assert_eq!(h.read_client_str(), rep);
                h.step(250_000);
            }
            assert!(h.server.fast_path.is_none() && h.server_stats.flow_mark_installs.get() == 0 && !h.server_fast_ok());
        }
    }

    #[test]
    fn fast_rx_read_modes_greedy_partial_unconsumed_frames_and_cold_handoff() {
        // Part A: Active burst full read, partial read, and unconsumed copybreak promotion.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7010);
            let mut buf = [0u8; 32];
            let (prom0, rel0) = (h.server_stats.rx_promote_calls.get(), h.server_stats.rx_released_slots.get());
            let now = h.now;
            h.client.write_turn(h.c, b"GET key123", true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert!(h.server.readiness(h.s).unwrap().readable);
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), Some(10));
            assert_eq!(&buf[..10], b"GET key123");
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut buf), None);
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.server_stats.rx_released_slots.get()), (prom0, rel0 + 1));

            let now = h.tick(500);
            h.client.write_turn(h.c, b"GET key456", true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            let mut small = [0u8; 4];
            assert_eq!(h.server.try_read_fast_rx(h.s, &mut small), Some(4));
            assert_eq!(&small, b"GET ");
            assert!(h.server.readiness(h.s).unwrap().readable);
            assert_eq!(h.read_server_str(), b"key456");
            assert!(matches!(h.server.try_read(h.s, &mut buf), Err(Error::WouldBlock(BlockReason::Receive))));

            // Unconsumed active slot promotes via copybreak on `drive(receive=0)` with 0 `promote_rx_slot`.
            let prom1 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(500);
            h.client.write_turn(h.c, b"GET key789", true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            drain_all_events(&mut h.server);
            let now = h.tick(100);
            let drep = h.server.drive(now, WorkBudget::new(0, 64, 64, 64)).unwrap();
            assert!(!drep.events_pending && drain_all_events(&mut h.server).is_empty());
            assert_eq!(h.server_stats.rx_promote_calls.get(), prom1);
            match h.server.try_read(h.s, &mut buf).unwrap() {
                ReadOutcome::Data { len, .. } => assert_eq!(&buf[..len], b"GET key789"),
                other => panic!("expected Data, got {other:?}"),
            }
        }

        // Part B: `try_read_frames` (EmptyBuffer, fast-RX zero-copy, cold data, EOF).
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7012);
            assert_eq!(h.server.try_read_frames(h.s, &mut []).unwrap(), crate::ReadFramesOutcome::EmptyBuffer);
            let now = h.tick(500);
            h.client.write_turn(h.c, b"frame-fast-rx", true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            let mut out: [Option<RxFrame>; 4] = [None, None, None, None];
            match h.server.try_read_frames(h.s, &mut out).unwrap() {
                crate::ReadFramesOutcome::Data { frames, bytes, range } => {
                    assert_eq!((frames, bytes, range.end - range.start), (1, 13, 13));
                }
                other => panic!("expected Data, got {other:?}"),
            }
            assert_eq!(out[0].take().unwrap().as_slice(), b"frame-fast-rx");
            assert!(matches!(h.server.try_read_frames(h.s, &mut out), Err(Error::WouldBlock(BlockReason::Receive))));

            h.server.endpoint.fast_path_invalidate_slot(h.server_core_slot());
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"cold-frame-data", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(read_all_frames(&mut h.server, h.s), b"cold-frame-data");
            h.client.shutdown_write(h.c).unwrap();
            h.step(1_000);
            assert_eq!(h.server.try_read_frames(h.s, &mut out).unwrap(), crate::ReadFramesOutcome::Eof);
        }

        // Part C: Greedy full-fill across 3 segs + immediate ACK + Boundary 3.2a partial fast-RX cold handoff.
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| cfg.tcp.connection.delayed_ack_us = 200_000,
                false,
                7011,
            );
            let mut expected = Vec::with_capacity(300);
            for seg in 0u8..3 {
                let chunk: Vec<u8> = (0u8..100).map(|j| seg.wrapping_mul(100).wrapping_add(j)).collect();
                expected.extend_from_slice(&chunk);
                let now = h.tick(50);
                h.client.write_turn(h.c, &chunk, true, || now).unwrap();
            }
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            h.server.drive_step(h.now, BUDGET);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_pending_rx_segs(h.s.slot()), 2);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_pending_rx_bytes(h.s.slot()), 200);
            assert_eq!(h.server.fast_path_stats().fast_immediate_acks, imm0, "the ACK waits for the reads");
            let (mut b150, mut b120, mut b64) = ([0u8; 150], [0u8; 120], [0u8; 64]);
            assert_eq!(h.server.try_read_len(h.s, &mut b150).unwrap(), 150);
            assert_eq!(h.server.try_read_len(h.s, &mut b120).unwrap(), 120);
            assert_eq!(h.server.try_read_len(h.s, &mut b64).unwrap(), 30);
            assert!(matches!(h.server.try_read_len(h.s, &mut b64), Err(Error::WouldBlock(BlockReason::Receive))));
            assert_eq!([&b150[..], &b120[..], &b64[..30]].concat(), expected);
            assert!(h.server_fast_ok());
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path_stats().fast_immediate_acks, imm0 + 1);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);

            // Boundary 3.2a: partial fast-RX (30/100B) -> cold handoff -> remaining 70B intact.
            let req: Vec<u8> = (0..100u8).collect();
            let now = h.tick(500);
            h.client.write_turn(h.c, &req, true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            let cur0 = h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor;
            let mut p1 = [0u8; 30];
            assert_eq!(h.server.try_read_len(h.s, &mut p1).unwrap(), 30);
            assert_eq!((&p1[..], h.server.transport_info(h.s).unwrap().receive_used), (&req[..30], 70));
            assert!(h.server.sync_fast_path_conn_to_cold(h.server_core()));
            assert!(!h.server_fast_ok() && h.server.fast_path.as_ref().unwrap().pending_fast_rx_count == 0);
            assert_eq!(h.read_server_str(), req[30..]);
            assert!(!h.server.readiness(h.s).unwrap().readable);
            assert_eq!(h.server.connections[h.s.slot()].value.as_ref().unwrap().read_cursor, cur0 + 100);
        }
    }

    #[test]
    fn burst_clock_checksum_and_batch_helpers() {
        let ns_tb = CallerTimebase { units_per_second: 1_000_000_000, ..CallerTimebase::default() };
        assert_eq!(burst_now_us(12_345_678, ns_tb), 12_345);
        assert_eq!(burst_ts_tick(12_345_678, ns_tb, ntcp::TimestampGranularity::Milliseconds), 12);
        assert_eq!(burst_ts_tick(12_345_678, ns_tb, ntcp::TimestampGranularity::Microseconds), 12_345);
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00,
            0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let csum = ipv4_header_checksum_20b(&hdr);
        assert_eq!(csum, 0xb861);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(ipv4_header_checksum_20b(&hdr), 0xb861);

        let slot_of = |frame: &[u8]| RxBurstSlot {
            data: frame.as_ptr(), len: frame.len() as u16, l3_good: true, l4_good: true,
            slot_token: 0, rss_hash: 0, fdir_mark: 0,
        };
        let (sm, dm) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let v4_a = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 40_000, 8080, 1_000, 1, &[0xaa; 64]);
        let v4_same = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 40_000, 8080, 1_064, 1, &[0xbb; 64]);
        let v4_dp = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 40_001, 8080, 1_000, 1, &[0xaa; 64]);
        let v4_di = build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 9], [10, 0, 0, 2], 40_000, 8080, 1_000, 1, &[0xaa; 64]);
        assert!(crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v4_same)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v4_dp)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v4_di)));
        assert!(!crate::driver::burst_pair_may_batch(RxBurstSlot::default(), slot_of(&v4_a)));

        let (src6, dst6): (Ipv6Addr, Ipv6Addr) = ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
        let v6_a = build_eth_ipv6_tcp_data_frame(sm, dm, src6, dst6, 40_000, 8080, 1_000, 1, &[0xcc; 64]);
        let v6_same = build_eth_ipv6_tcp_data_frame(sm, dm, src6, dst6, 40_000, 8080, 1_064, 1, &[0xdd; 64]);
        let v6_dp = build_eth_ipv6_tcp_data_frame(sm, dm, src6, dst6, 40_001, 8080, 1_000, 1, &[0xdd; 64]);
        assert!(crate::driver::burst_pair_may_batch(slot_of(&v6_a), slot_of(&v6_same)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v6_a), slot_of(&v6_dp)));
        assert!(!crate::driver::burst_pair_may_batch(slot_of(&v4_a), slot_of(&v6_a)));
    }

    #[test]
    fn burst_gro_ipv4_ipv6_foreign_dst_promote_error_and_mixed_flow_bypass() {
        let keepalive = Some(ntcp::KeepaliveConfig {
            idle_us: 7_200_000_000, interval_us: 75_000_000, probes: 9, send_garbage: false,
        });

        // Part A: Cold SW GRO batching (keepalive exclusion) + mid-run & slot-0 promote errors.
        {
            let mut h = FastPathHarness::builder().build_with(|_| {}, |cfg| cfg.tcp.connection.keepalive = keepalive);
            let bulk = make_pattern(11_584, 17, 5);
            let (mut sent, mut got) = (0usize, Vec::new());
            for _ in 0..40 {
                if sent < bulk.len() && let Ok(w) = h.client.try_write(h.c, &bulk[sent..], WriteOptions::default()) {
                    sent += w.accepted;
                    let _ = h.client.push(h.c, h.now);
                }
                h.step(5_000);
                got.extend_from_slice(&read_all_frames(&mut h.server, h.s));
                if got.len() == bulk.len() {
                    break;
                }
            }
            assert_eq!(got, bulk);
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_egress_epoch[h.server_core_slot() as usize], 0);
            assert_eq!(h.server_stats.flow_mark_installs.get(), 0);

            let p3 = make_pattern(1448 * 3, 31, 7);
            h.client.write_whole(h.c, &p3, WriteOptions::default());
            let now = h.tick(1_000);
            h.client.push_step(h.c, now);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.to_server.borrow().len(), 3);
            let (p0, d0) = (h.server_stats.rx_promote_calls.get(), h.server.stack_counters().discarded);
            h.server_stats.fail_promote_slot.set(Some(1));
            assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 3);
            assert_eq!((h.server_stats.rx_promote_calls.get() - p0, h.server_stats.duplicate_promote_calls.get(), h.server.stack_counters().discarded - d0), (3, 0, 1));
            assert_eq!(h.read_server_str(), p3[..1448]);

            let (sm, dm) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
            h.to_server.borrow_mut().push_back(build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 55_555, 8080, 9_000, 1, &[0x11; 64]));
            h.to_server.borrow_mut().push_back(build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 2], 55_555, 8080, 9_064, 1, &[0x22; 64]));
            let (p0, d0) = (h.server_stats.rx_promote_calls.get(), h.server.stack_counters().discarded);
            h.server_stats.fail_promote_slot.set(Some(0));
            let now = h.tick(1_000);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 2);
            assert_eq!((h.server_stats.rx_promote_calls.get() - p0, h.server_stats.duplicate_promote_calls.get()), (2, 0));
            assert!(h.server.stack_counters().discarded > d0);
        }

        // Part B: Foreign dst IP (IPv4 & IPv6) never double-promotes + IPv6 plain TCP6 + EOF.
        {
            let mut h = FastPathHarness::new();
            let (sm, dm) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
            h.to_server.borrow_mut().push_back(build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 99], 40_000, 8080, 1_000, 1, &[0xaa; 64]));
            h.to_server.borrow_mut().push_back(build_eth_ipv4_tcp_data_frame(sm, dm, [10, 0, 0, 1], [10, 0, 0, 99], 40_000, 8080, 1_064, 1, &[0xbb; 64]));
            let (p0, d0, r0) = (h.server_stats.rx_promote_calls.get(), h.server.stack_counters().discarded, h.server.stack_counters().received);
            let now = h.tick(1_000);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 2);
            assert_eq!((h.server.stack_counters().received - r0, h.server_stats.rx_promote_calls.get() - p0, h.server_stats.duplicate_promote_calls.get(), h.server.stack_counters().discarded - d0), (2, 2, 0, 2));

            let mut h6 = FastPathHarness::builder().ipv6().port(8080).build();
            let payload = make_pattern(8_192, 13, 9);
            let (mut sent, mut got) = (0usize, Vec::new());
            for _ in 0..30 {
                if sent < payload.len() && let Ok(w) = h6.client.try_write(h6.c, &payload[sent..], WriteOptions::default()) {
                    sent += w.accepted;
                    let _ = h6.client.push(h6.c, h6.now);
                }
                h6.step(5_000);
                got.extend_from_slice(&read_all_frames(&mut h6.server, h6.s));
                if got.len() == payload.len() {
                    break;
                }
            }
            assert_eq!(got, payload);
            h6.client.shutdown_write(h6.c).unwrap();
            for _ in 0..4 {
                h6.step(1_000);
            }
            let mut out: [Option<RxFrame>; 4] = [None, None, None, None];
            assert_eq!(h6.server.try_read_frames(h6.s, &mut out).unwrap(), crate::ReadFramesOutcome::Eof);

            let (p0, d0) = (h6.server_stats.rx_promote_calls.get(), h6.server.stack_counters().discarded);
            let (src6, foreign6): (Ipv6Addr, Ipv6Addr) = ("fd00::1".parse().unwrap(), "fd00::99".parse().unwrap());
            h6.to_server.borrow_mut().push_back(build_eth_ipv6_tcp_data_frame(CLIENT_MAC, SERVER_MAC, src6, foreign6, 40_001, 8080, 2_000, 1, &[0xcc; 64]));
            h6.to_server.borrow_mut().push_back(build_eth_ipv6_tcp_data_frame(CLIENT_MAC, SERVER_MAC, src6, foreign6, 40_001, 8080, 2_064, 1, &[0xdd; 64]));
            let now = h6.tick(1_000);
            assert_eq!(h6.server.drive(now, BUDGET).unwrap().received, 2);
            assert_eq!((h6.server_stats.rx_promote_calls.get() - p0, h6.server_stats.duplicate_promote_calls.get(), h6.server.stack_counters().discarded - d0), (2, 0, 2));
        }

        // Part C: Mixed-flow cold `drive` bypasses `receive_rx_burst`; same-flow enters it.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7010).build_with(|_| {}, |cfg| cfg.tcp.connection.keepalive = keepalive);
            let pairs = h.connect_n(2, false);
            let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
            let (b0, p0) = (h.server_stats.rx_burst_calls.get(), h.server_stats.rx_promote_calls.get());
            for r in 0..4u8 {
                let now = h.tick(1_000);
                h.client.write_turn(c1, &[b'A' + r; 32], true, || now).unwrap();
                let now = h.tick(1_000);
                h.client.write_turn(c2, &[b'a' + r; 32], true, || now).unwrap();
            }
            assert_eq!(h.to_server.borrow().len(), 8);
            h.server.drive_step(h.now, BUDGET);
            assert_eq!((h.server_stats.rx_burst_calls.get(), h.server_stats.rx_promote_calls.get()), (b0, p0));
            assert_eq!(read_all_len(&mut h.server, s1).len() + read_all_len(&mut h.server, s2).len(), 256);

            let b1 = h.server_stats.rx_burst_calls.get();
            let bulk = vec![0x5Au8; 4 * 1448];
            let now = h.tick(1_000);
            h.client.write_turn(c1, &bulk, true, || now).unwrap();
            assert!(h.to_server.borrow().len() >= 2);
            h.server.drive_step(now, BUDGET);
            assert!(h.server_stats.rx_burst_calls.get() > b1);
            assert_eq!(read_all_len(&mut h.server, s1), bulk);
        }
    }

    #[test]
    fn fast_rx_write_before_read_window_accounting() {
        let tcp_window = |frame: &[u8]| -> u16 {
            let tcp = 14 + usize::from(frame[14] & 0x0f) * 4;
            u16::from_be_bytes([frame[tcp + 14], frame[tcp + 15]])
        };
        // Charging only the 448-byte tail leaves room to round the old window up to
        // ceil((262144 - 1448) / 128) = 2037. Charging the whole frame gave 2036.
        for (req_len, pre_read, expected_wnd) in [(64usize, 0usize, 2047u16), (1448, 0, 2036), (1448, 1000, 2037)] {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 262_144;
                    cfg.tcp.connection.receive_capacity_max = 65_535 << 7;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                },
            );
            h.server.set_receive_buffer(h.s, 262_144).unwrap();
            h.graduate_adaptive_ack();
            assert!(h.server_fast_ok() && h.to_client.borrow().is_empty());

            let req = make_pattern(req_len, 31, 7);
            let now = h.tick(1_000);
            h.client.write_turn(h.c, &req, true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            if pre_read != 0 {
                let mut part = vec![0u8; pre_read];
                assert_eq!(h.server.try_read_len(h.s, &mut part).unwrap(), pre_read);
                assert_eq!(part, req[..pre_read]);
            }
            let (w, push) = h.server.write_turn(h.s, b"reply", true, || now).unwrap();
            assert_eq!(w, 5);
            assert_eq!(push.unwrap().1.unwrap().transmitted, 1);
            assert!(h.server_fast_ok());

            assert_eq!((h.to_client.borrow().len(), tcp_window(&h.to_client.borrow()[0])), (1, expected_wnd));
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, req_len - pre_read);
            assert_eq!(h.read_server_str(), req[pre_read..]);
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 0);
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"reply");
        }
    }

    #[test]
    fn asymmetric_mss_fast_path_rx_accepts_jumbo_and_rejects_oversize() {
        for timestamps in [true, false] {
            let (expected_send_mss, expected_rx_seg) = if timestamps { (1448u16, 8948usize) } else { (1460, 8960) };
            let cfg_both = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.timestamps = timestamps;
                cfg.tcp.connection.nagle = false;
                cfg.tcp.connection.send_capacity = 262_144;
                cfg.tcp.connection.receive_capacity = 262_144;
                cfg.tcp.connection.receive_capacity_max = 262_144;
            };
            let mut h = FastPathHarness::builder().mtu(9000).max_packet_len(9216).port(7100).build_with(
                cfg_both,
                |cfg| { cfg_both(cfg); cfg.tcp.connection.mss = 1460; },
            );
            h.graduate_adaptive_ack();
            let core_s = h.server_core_slot();
            assert_eq!(h.server.endpoint.fast_path_slot_hot(core_s).unwrap().mss, expected_send_mss);
            let exits0 = h.server.fast_path_stats().exit_count(FastPathExitReason::RxFallback);

            let payload = make_pattern(4 * expected_rx_seg + 512, 17, 5);
            let (mut sent, mut got, mut saw_jumbo) = (0, Vec::new(), false);
            for _ in 0..200 {
                if sent < payload.len() && let Ok(r) = h.client.try_write(h.c, &payload[sent..], WriteOptions::default()) {
                    sent += r.accepted;
                }
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
                if h.to_server.borrow().iter().any(|f| parse_eth_ipv4_tcp(f).is_some_and(|(_, _, p)| p.len() == expected_rx_seg)) {
                    saw_jumbo = true;
                }
                h.server.drive_step(now, BUDGET);
                got.extend_from_slice(&h.read_server_str());
                if got.len() == payload.len() {
                    break;
                }
            }
            assert!(got == payload && saw_jumbo);
            let st = h.server.fast_path_stats();
            assert_eq!((st.active_flows, st.rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge), st.exit_count(FastPathExitReason::RxFallback) - exits0), (1, 0, 0));

            // Inject oversize 8961B segment (> 8960 rcv_mss) -> `PayloadTooLarge == 1`.
            let hot = *h.server.endpoint.fast_path_slot_hot(core_s).unwrap();
            let tcp_hdr_len = if timestamps { 32 } else { 20 };
            let mut f = vec![0u8; 34 + tcp_hdr_len + 8961];
            f[0..6].copy_from_slice(&SERVER_MAC);
            f[6..12].copy_from_slice(&CLIENT_MAC);
            f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
            f[14] = 0x45;
            f[16..18].copy_from_slice(&((20 + tcp_hdr_len + 8961) as u16).to_be_bytes());
            f[20] = 0x40;
            f[22] = 64;
            f[23] = 6;
            f[26..30].copy_from_slice(&[10, 99, 0, 1]);
            f[30..34].copy_from_slice(&[10, 99, 0, 2]);
            let ip_csum = ipv4_header_checksum_20b(f[14..34].try_into().unwrap());
            f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
            f[34..36].copy_from_slice(&((hot.wire_ports & 0xffff) as u16).to_be_bytes());
            f[36..38].copy_from_slice(&((hot.wire_ports >> 16) as u16).to_be_bytes());
            f[38..42].copy_from_slice(&hot.rcv_nxt.to_be_bytes());
            f[42..46].copy_from_slice(&hot.snd_nxt.to_be_bytes());
            f[46] = ((tcp_hdr_len / 4) as u8) << 4;
            f[47] = 0x18;
            f[48..50].copy_from_slice(&hot.peer_wnd_wire.to_be_bytes());
            if timestamps {
                f[54..58].copy_from_slice(&[1, 1, 8, 10]);
                f[58..62].copy_from_slice(&hot.ts_recent.wrapping_add(1).to_be_bytes());
            }
            f[34 + tcp_hdr_len..].fill(0xEE);
            let addrs = ntcp::IpMetadata { source: IpAddr::from([10, 99, 0, 1]), destination: IpAddr::from([10, 99, 0, 2]) };
            let tcp_csum = ntcp::wire::checksum(addrs, &f[34..]).unwrap();
            f[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
            h.to_server.borrow_mut().push_back(f);
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::PayloadTooLarge), 1);
        }
    }

    #[test]
    fn per_reason_fallback_counters_and_quick_admission() {
        let mut h = FastPathHarness::graduated(
            |_| {},
            |cfg| cfg.tcp.connection.delayed_ack_us = 200_000,
            false,
            7015,
        );
        // 1. Multi-segment (`> FAST_PATH_RETX_SLOT_BYTES`) stays fast.
        let big = [0x5Au8; FAST_PATH_RETX_SLOT_BYTES + 1];
        let now = h.now;
        assert_eq!(h.server.write_turn(h.s, &big, true, || now).unwrap().0, big.len());
        assert_eq!(h.server.fast_path_stats().tx_payload_too_large, 0);
        assert!(h.server_fast_ok());
        h.pump_server_to_client(&big, 20, 15_000);

        // 2. TX `IdleRestart` (idle >= RTO).
        let idle_now = h.tick(5_000_000);
        assert_eq!(h.server.write_turn(h.s, b"after-idle", true, || idle_now).unwrap().0, 10);
        assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::IdleRestart), 1);
        h.pump_server_to_client(b"after-idle", 20, 15_000);

        // 3. Invalidation + cold unsent -> `EgressInvalidated`, `SendOrFlightIneligible`, `egress_valid` canary.
        let core = h.server_core();
        h.server.endpoint.fast_path_invalidate_all();
        assert!(!h.server_fast_ok());
        assert!(h.server.fast_path_stats().exit_count(FastPathExitReason::EgressInvalidated) >= 1);
        let big_cold = [0x42u8; FAST_PATH_RETX_SLOT_BYTES + 64];
        assert_eq!(h.server.endpoint.write(core, &big_cold).unwrap(), big_cold.len());
        assert!(!h.server.endpoint.fast_path_candidate_quick(core));
        h.server.fast_path.as_deref_mut().unwrap().egress_valid = true;
        h.server.maybe_graduate_fast_path(core);
        assert!(h.server.fast_path.as_ref().unwrap().egress_valid);
        let fp_st = h.server.fast_path_stats();
        assert_eq!(fp_st.graduations, u64::from(fp_st.active_flows) + fp_st.total_exits());
        assert!(fp_st.graduate_reject_count(FastPathGraduateRejectReason::SendOrFlightIneligible) >= 1);

        // Drain cold data + ACK -> re-graduates -> RX `SeqOutOfOrder == 1`.
        h.server.push_step(h.s, h.now);
        h.pump_server_to_client(&big_cold, 20, 15_000);
        assert!(h.server_fast_ok());

        let now = h.tick(1_000);
        h.client.write_turn(h.c, b"aaaa", true, || now).unwrap();
        let now = h.tick(1_000);
        h.client.write_turn(h.c, b"bbbb", true, || now).unwrap();
        let seg0 = h.to_server.borrow_mut().pop_front().unwrap();
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SeqOutOfOrder), 1);
        h.to_server.borrow_mut().push_back(seg0);
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_server_str(), b"aaaabbbb");
    }

    #[test]
    fn data_after_a_receive_gap_brings_the_connection_back() {
        let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7016);
        for data in [b"one", b"two", b"end"] {
            let now = h.tick(1_000);
            h.client.write_turn(h.c, data, true, || now).unwrap();
        }
        let first = h.to_server.borrow_mut().pop_front().unwrap();
        let next = h.to_server.borrow_mut().pop_back().unwrap();
        h.server.drive_step(h.now, BUDGET);
        let state = h.server.connection_fast_path_state(h.s).unwrap();
        assert!(!state.fast_ok && state.last_exit_reason == Some(FastPathExitReason::RxFallback));

        // Filling the gap still owes a report. Only the next data segment can bring it back.
        h.to_server.borrow_mut().push_back(first);
        h.server.drive_step(h.now, BUDGET);
        assert!(!h.server_fast_ok());
        assert_eq!(h.server.endpoint.readable_bytes(h.server_core()).unwrap(), 6);
        h.to_server.borrow_mut().push_back(next);
        h.server.drive_step(h.now, BUDGET);
        assert!(h.server_fast_ok());
        assert_eq!(h.read_server_str(), b"onetwoend");
    }

    #[test]
    fn a_lent_ack_after_receive_gap_recovery_retires_the_flight() {
        let mut h = FastPathHarness::graduated(|cfg| cfg.tcp.connection.delayed_ack_us = 0, |_| {}, false, 7017);
        h.server_stats.lend_frames.set(true);
        for data in [b"one", b"two", b"end"] {
            let now = h.tick(1_000);
            h.client.write_turn(h.c, data, true, || now).unwrap();
        }
        // A SYN on another connection keeps the last data and the ACK in separate runs.
        h.client.connect(h.peer_addr).unwrap();
        h.client.drive_step(h.now, BUDGET);
        let now = h.tick(1_000);
        h.server.write_turn(h.s, b"reply", true, || now).unwrap();
        let sent = h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap().snd_nxt;
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"reply");
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);

        let first = h.to_server.borrow_mut().pop_front().unwrap();
        let rest = h.to_server.borrow_mut().split_off(1);
        assert_eq!(rest.len(), 3);
        let data = ntcp_ip::PlainTcp::parse(&rest[0][14..]).unwrap();
        let data = ntcp::wire::parse(data.ip(), data.payload()).unwrap();
        assert_eq!(data.payload, b"end");
        let syn = ntcp_ip::PlainTcp::parse_header_only(&rest[1][14..]).unwrap();
        let syn = ntcp::wire::parse(syn.ip(), syn.payload()).unwrap();
        assert_ne!(syn.header.source_port, data.header.source_port);
        assert_ne!(syn.header.flags & ntcp::wire::SYN, 0);
        let ack = ntcp_ip::PlainTcp::parse_header_only(&rest[2][14..]).unwrap();
        let ack = ntcp::wire::parse(ack.ip(), ack.payload()).unwrap();
        assert_eq!(ack.header.source_port, data.header.source_port);
        assert!(ack.options.timestamps.is_some());
        assert_eq!((ack.header.flags, ack.header.acknowledgment), (ntcp::wire::ACK, sent));

        h.server.drive_step(now, BUDGET);
        h.to_server.borrow_mut().push_back(first);
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.server.endpoint.readable_bytes(h.server_core()).unwrap(), 6);
        let before = h.server.connection_fast_path_state(h.s).unwrap();
        assert_eq!(before.last_exit_reason, Some(FastPathExitReason::RxFallback));
        assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_QUIESCED);
        assert!(!h.server.has_fast_path_drive_work());
        assert_eq!(h.server.transport_info(h.s).unwrap().unacked, 1);

        h.server.set_drop_feed(rest.len()).unwrap();
        h.to_server.borrow_mut().extend(rest);
        assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 3);
        assert!(h.server.connection_fast_path_state(h.s).unwrap().graduations > before.graduations);
        let mut drops = Vec::new();
        h.server.drain_drop_events(|event| drops.push(event.reason));
        let unacked = h.server.transport_info(h.s).unwrap().unacked;
        assert_eq!((drops, unacked), (vec![], 0), "drops and unacknowledged flights");
        assert_eq!(h.read_server_str(), b"onetwoend");
    }

    fn peer_eth_tcp_frame(hot: &ntcp::HotFastPathConn, seq: u32, ack: u32, flags: u8, tsval: u32, payload: &[u8]) -> Vec<u8> {
        let ip_len = 20 + 32 + payload.len();
        let mut f = vec![0u8; (14 + ip_len).max(60)];
        f[0..6].copy_from_slice(&SERVER_MAC);
        f[6..12].copy_from_slice(&CLIENT_MAC);
        f[12..14].copy_from_slice(&ntcp_ethernet::ETHERTYPE_IPV4.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
        f[20] = 0x40;
        f[22] = 64;
        f[23] = 6;
        f[26..30].copy_from_slice(&hot.ipv4_dst.to_ne_bytes());
        f[30..34].copy_from_slice(&[10, 99, 0, 2]);
        let ip_csum = ipv4_header_checksum_20b(f[14..34].try_into().unwrap());
        f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
        f[34..36].copy_from_slice(&(hot.wire_ports as u16).to_be_bytes());
        f[36..38].copy_from_slice(&((hot.wire_ports >> 16) as u16).to_be_bytes());
        f[38..42].copy_from_slice(&seq.to_be_bytes());
        f[42..46].copy_from_slice(&ack.to_be_bytes());
        f[46] = 8 << 4;
        f[47] = flags;
        f[48..50].copy_from_slice(&hot.peer_wnd_wire.to_be_bytes());
        f[54..58].copy_from_slice(&[1, 1, 8, 10]);
        f[58..62].copy_from_slice(&tsval.to_be_bytes());
        f[66..66 + payload.len()].copy_from_slice(payload);
        let addrs = ntcp::IpMetadata {
            source: IpAddr::from(hot.ipv4_dst.to_ne_bytes()),
            destination: IpAddr::from([10, 99, 0, 2]),
        };
        let csum = ntcp::wire::checksum(addrs, &f[34..14 + ip_len]).unwrap();
        f[50..52].copy_from_slice(&csum.to_be_bytes());
        f
    }

    #[test]
    fn receive_hole_stays_cold_through_partial_fills_and_app_calls() {
        let mut h = FastPathHarness::builder().connect(false).port(7018).build_with(
            |cfg| cfg.tcp.max_connections = 8,
            |cfg| {
                cfg.tcp.max_connections = 8;
                cfg.tcp.connection.delayed_ack_us = 10_000;
                cfg.tcp.connection.adaptive_ack = false;
            },
        );
        let pairs = h.connect_n(2, true);
        let ((c0, s0), (c1, s1)) = (pairs[0], pairs[1]);

        let now = h.tick(1_000);
        h.client.write_turn(c0, b"pre", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        for k in 0..10u8 {
            let now = h.tick(1_000);
            h.server.write_turn(s0, &[0x40 + k; 32], true, || now).unwrap();
        }
        let s0_slot = h.server.connections[s0.slot()].value.as_ref().unwrap().core.index() as u32;
        let hot = *h.server.endpoint.fast_path_slot_hot(s0_slot).unwrap();
        let before = h.server.connection_fast_path_state(s0).unwrap();
        assert!(before.fast_ok);

        let (base, past) = (hot.rcv_nxt, hot.rcv_nxt.wrapping_add(15));
        let mut ack = hot.snd_una;
        let mut ts = hot.ts_recent;
        let mut next_ack = || {
            ack = ack.wrapping_add(32);
            ts = ts.wrapping_add(1);
            (ack, ts)
        };
        let check = |h: &FastPathHarness, fast, grads| {
            let st = h.server.connection_fast_path_state(s0).unwrap();
            assert_eq!((st.fast_ok, st.exits, st.graduations), (fast, before.exits + 1, before.graduations + grads));
        };

        // Two interleaved ACKs past the 3-segment hole, then read, write and push while open.
        let (a1, t1) = next_ack();
        let (a2, t2) = next_ack();
        let now = h.tick(1_000);
        h.client.write_turn(c1, b"sib", true, || now).unwrap();
        let sib = h.to_server.borrow_mut().pop_front().unwrap();
        h.to_server.borrow_mut().extend([
            peer_eth_tcp_frame(&hot, past, a1, 0x10, t1, &[]),
            sib,
            peer_eth_tcp_frame(&hot, past, a2, 0x10, t2, &[]),
        ]);
        h.server.drive_step(now, BUDGET);
        check(&h, false, 0);

        assert_eq!(read_all_len(&mut h.server, s0), b"pre");
        assert_eq!(h.server.try_write(s0, b"cold", WriteOptions::default()).unwrap().accepted, 4);
        let now = h.tick(1_000);
        h.server.push_step(s0, now);
        check(&h, false, 0);

        // Fill segments 1 and 2 one by one with newer ACKs (lowering SND.WL1) and ACKs past the hole.
        for (i, part) in [b"part1", b"part2"].iter().enumerate() {
            let (a, t) = next_ack();
            h.to_server.borrow_mut().push_back(peer_eth_tcp_frame(&hot, base.wrapping_add(i as u32 * 5), a, 0x18, t, *part));
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            check(&h, false, 0);

            let (a, t) = next_ack();
            h.to_server.borrow_mut().push_back(peer_eth_tcp_frame(&hot, past, a, 0x10, t, &[]));
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            check(&h, false, 0);
        }

        // Segment 3 closes the hole; retry_after_data returns s0 and an in-order ACK stays fast.
        let (a, t) = next_ack();
        h.to_server.borrow_mut().push_back(peer_eth_tcp_frame(&hot, base.wrapping_add(10), a, 0x18, t, b"part3"));
        let now = h.tick(1_000);
        h.server.drive_step(now, BUDGET);
        check(&h, true, 1);

        let (a, t) = next_ack();
        h.to_server.borrow_mut().push_back(peer_eth_tcp_frame(&hot, past, a, 0x10, t, &[]));
        let now = h.tick(1_000);
        h.server.drive_step(now, BUDGET);
        check(&h, true, 1);
        assert_eq!(read_all_len(&mut h.server, s0), b"part1part2part3");
        assert_eq!(read_all_len(&mut h.server, s1), b"sib");
    }

    /// After a timeout the third duplicate ACK at SND.UNA == `recover` starts no fast recovery. The first two let
    /// the connection return, from the third on it stays cold. In a row they would count as one exit, so data of a
    /// sibling connection lies between them.
    #[test]
    fn duplicate_acks_after_a_timeout_keep_the_connection_cold() {
        let configure = |cfg: &mut NetworkConfig| {
            let tcp = &mut cfg.tcp.connection;
            (tcp.sack, tcp.rack, tcp.tlp) = (false, false, false);
            (tcp.adaptive_ack, tcp.delayed_ack_us) = (false, 10_000);
        };
        let mut h = FastPathHarness::builder().connect(false).port(7020).build_with(configure, configure);
        let pairs = h.connect_n(2, true);
        let (c1, s1) = pairs[1];
        (h.c, h.s) = pairs[0];
        assert!(h.server_fast_ok() && !h.server.transport_info(h.s).unwrap().sack_negotiated);

        // The whole flight is lost, up to the timeout. It is of full segments, so that its recovery brings cwnd
        // above the one MSS of the timeout, which a connection with nothing in flight needs to return.
        let lost = make_pattern(8 * 1_448, 7, 3);
        for part in lost.chunks(1_448) {
            let now = h.tick(100);
            h.server.write_turn(h.s, part, true, || now).unwrap();
        }
        while h.server.stack_counters().timeouts == 0 {
            h.to_client.borrow_mut().clear();
            let now = h.tick(10_000);
            h.server.drive_step(now, BUDGET);
            assert!(h.now < 20_000_000, "no timeout");
        }
        h.pump_server_to_client(&lost, 50, 20_000);

        // SND.UNA == `recover`, and only new data is in flight.
        let new: Vec<u8> = (0..4u8).flat_map(|k| [0x40 + k; 100]).collect();
        let now = h.tick(1_000);
        for part in new.chunks(100) {
            h.server.write_turn(h.s, part, true, || now).unwrap();
        }
        assert_eq!(h.to_client.borrow().len(), 4);
        let hot = *h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap();
        let before = h.server.connection_fast_path_state(h.s).unwrap();
        assert!(before.fast_ok);
        let since = |h: &FastPathHarness| {
            let st = h.server.connection_fast_path_state(h.s).unwrap();
            (st.fast_ok, st.exits - before.exits, st.graduations - before.graduations)
        };

        for _ in 0..32 {
            h.to_server.borrow_mut().push_back(peer_eth_tcp_frame(&hot, hot.rcv_nxt, hot.snd_una, 0x10, hot.ts_recent, &[]));
            h.client.write_turn(c1, b"s", true, || now).unwrap();
        }
        assert_eq!(h.to_server.borrow().len(), 64);
        let now = h.tick(1_000);
        assert_eq!(h.server.drive(now, BUDGET).unwrap().received, 64);
        assert_eq!(since(&h), (false, 3, 2), "fast, exits, graduations after the duplicates");
        assert_eq!(h.server.endpoint.loss_counters().reno_recoveries, 0);
        assert_eq!(read_all_len(&mut h.server, s1), [b's'; 32]);

        h.pump_server_to_client(&new, 10, 20_000);
        assert_eq!(since(&h), (true, 3, 3), "fast, exits, graduations after the ACK of the new data");
    }

    #[test]
    fn merged_fill_closes_receive_hole_and_restores_fast_path() {
        let mut h = FastPathHarness::builder().connect(false).port(7019).build_with(
            |cfg| cfg.tcp.max_connections = 8,
            |cfg| {
                cfg.tcp.max_connections = 8;
                cfg.tcp.connection.delayed_ack_us = 10_000;
                cfg.tcp.connection.adaptive_ack = false;
            },
        );
        let pairs = h.connect_n(2, true);
        let ((_, s0), (c1, s1)) = (pairs[0], pairs[1]);

        for k in 0..4u8 {
            let now = h.tick(1_000);
            h.server.write_turn(s0, &[0x50 + k; 32], true, || now).unwrap();
        }
        let s0_slot = h.server.connections[s0.slot()].value.as_ref().unwrap().core.index() as u32;
        let hot = *h.server.endpoint.fast_path_slot_hot(s0_slot).unwrap();
        let before = h.server.connection_fast_path_state(s0).unwrap();
        assert!(before.fast_ok);

        let (base, past) = (hot.rcv_nxt, hot.rcv_nxt.wrapping_add(300));
        let (a1, a2, a3) = (hot.snd_una.wrapping_add(32), hot.snd_una.wrapping_add(64), hot.snd_una.wrapping_add(96));
        let ts = hot.ts_recent;
        let now = h.tick(1_000);
        h.client.write_turn(c1, b"sib", true, || now).unwrap();
        let sib = h.to_server.borrow_mut().pop_front().unwrap();

        // Two interleaved ACKs past the hole, then three back-to-back missing segments sharing one
        // ACK number so software GRO merges them through input_gro_run_in in the same drive.
        h.to_server.borrow_mut().extend([
            peer_eth_tcp_frame(&hot, past, a1, 0x10, ts.wrapping_add(1), &[]),
            sib,
            peer_eth_tcp_frame(&hot, past, a2, 0x10, ts.wrapping_add(2), &[]),
            peer_eth_tcp_frame(&hot, base, a3, 0x10, ts.wrapping_add(3), &[1u8; 100]),
            peer_eth_tcp_frame(&hot, base.wrapping_add(100), a3, 0x10, ts.wrapping_add(3), &[2u8; 100]),
            peer_eth_tcp_frame(&hot, base.wrapping_add(200), a3, 0x18, ts.wrapping_add(3), &[3u8; 100]),
        ]);
        h.server.drive_step(now, BUDGET);
        assert_eq!(read_all_len(&mut h.server, s0).len(), 300);
        let st = h.server.connection_fast_path_state(s0).unwrap();
        assert_eq!((st.fast_ok, st.exits, st.graduations), (true, before.exits + 1, before.graduations + 1));

        // A follow-up in-order pure ACK stays on the fast path.
        let now = h.tick(1_000);
        h.to_server.borrow_mut().push_back(peer_eth_tcp_frame(
            &hot,
            past,
            hot.snd_una.wrapping_add(128),
            0x10,
            ts.wrapping_add(4),
            &[],
        ));
        h.server.drive_step(now, BUDGET);
        let st = h.server.connection_fast_path_state(s0).unwrap();
        assert_eq!((st.fast_ok, st.exits, st.graduations), (true, before.exits + 1, before.graduations + 1));
        assert_eq!(read_all_len(&mut h.server, s1), b"sib");
    }

    #[test]
    fn half_close_and_close_with_pending_tx_fin_ordering() {
        // Part A: Half-close EOF / Writable / Closed / InvalidHandle event sequence.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 0; },
            );
            let now = h.now;
            let expect_event = |net: &mut Network<TestIo>, expected, more| {
                let mut out = [Event::NetworkStopped; 2];
                let d = net.drain_events(&mut out);
                assert_eq!((&out[..d.written], d.more), (&[expected][..], more));
            };
            let closed = |connection| Event::Closed { connection, reason: Some(CloseReason::Normal) };
            h.server.set_send_buffer(h.s, 1).unwrap();
            assert_eq!(h.server.try_write(h.s, b"x", WriteOptions::default()).unwrap().accepted, 1);
            assert!(matches!(h.server.try_write(h.s, b"y", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            h.server.drive_step(now, BUDGET);
            h.client.drive_step(now, BUDGET);
            expect_event(&mut h.client, Event::Readable(h.c), false);
            let mut byte = [0u8; 1];
            assert_eq!(h.client.try_read_len(h.c, &mut byte).unwrap(), 1);
            assert_eq!(&byte, b"x");

            h.client.shutdown_write(h.c).unwrap();
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.connection_info(h.c).unwrap().state, State::FinWait1);
            h.server.drive_step(now, BUDGET);
            h.client.drive_step(now, BUDGET);
            assert_eq!((h.client.connection_info(h.c).unwrap().state, h.server.connection_info(h.s).unwrap().state), (State::FinWait2, State::CloseWait));
            expect_event(&mut h.server, Event::Readable(h.s), true);
            expect_event(&mut h.server, Event::Writable(h.s), false);
            assert_eq!(h.server.try_read(h.s, &mut byte).unwrap(), ReadOutcome::Eof);

            h.server.close(h.s).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.connection_info(h.s).unwrap().state, State::LastAck);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.connection_info(h.c).unwrap().state, State::TimeWait);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.connection_info(h.s).unwrap().state, State::Closed);
            expect_event(&mut h.server, closed(h.s), false);
            expect_event(&mut h.client, closed(h.c), true);
            expect_event(&mut h.client, Event::Readable(h.c), false);
            assert_eq!(h.client.try_read(h.c, &mut byte).unwrap(), ReadOutcome::Eof);
            expect_event(&mut h.client, Event::Readable(h.c), false);
            h.server.drive_step(now, BUDGET);
            assert!(matches!(h.server.connection_info(h.s), Err(Error::InvalidHandle)));
        }

        // Part B (Boundary 3.2c): `close(s)` with live fast flight + autocorked `pending_tx` orders FIN after payload.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.autocorking = true, true, 7203);
            let cs = h.server_core_slot();
            let (flight1, pending2) = (b"FLIGHT-1-LIVE-FAST", b"PENDING-TX-AUTOCORKED-TAIL");
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, flight1, true, || now).unwrap().0, flight1.len());
            assert_eq!(h.server.fast_path_stats().retx_ring_live, 1);
            assert_eq!(h.server.write_turn(h.s, pending2, true, || now).unwrap().0, pending2.len());
            assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), pending2.len());
            h.server.close(h.s).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);

            let (mut base_seq, mut max_off, mut fin_off) = (None, 0u32, None);
            for f in h.to_client.borrow().iter() {
                if let Some((seq, flags, p)) = parse_eth_ipv4_tcp(f) {
                    let base = *base_seq.get_or_insert(seq);
                    let end = seq.wrapping_sub(base).wrapping_add(p.len() as u32);
                    if !p.is_empty() { max_off = max_off.max(end); }
                    if (flags & 0x01) != 0 { fin_off = Some(end); }
                }
            }
            let total = (flight1.len() + pending2.len()) as u32;
            assert_eq!((max_off, fin_off), (total, Some(total)));

            let expected = [flight1.as_slice(), pending2.as_slice()].concat();
            let (mut got, mut saw_eof, mut buf) = (Vec::new(), false, [0u8; 256]);
            for _ in 0..16 {
                h.client.drive_step(h.now, BUDGET);
                loop {
                    match h.client.try_read(h.c, &mut buf) {
                        Ok(ReadOutcome::Data { len, .. }) => got.extend_from_slice(&buf[..len]),
                        Ok(ReadOutcome::Eof) => { saw_eof = true; break; }
                        Ok(ReadOutcome::EmptyBuffer) | Err(Error::WouldBlock(_)) => break,
                        Err(e) => panic!("client read err: {e:?}"),
                    }
                }
                if saw_eof { break; }
                let now = h.tick(5_000);
                h.server.drive_step(now, BUDGET);
            }
            assert!(got == expected && saw_eof);
        }
    }

    #[test]
    fn cross_connection_output_reservation_isolates_fast_conn() {
        let mut h = FastPathHarness::builder().connect(false).port(9123).build();
        let pairs = h.connect_n(2, true);
        let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
        let core1 = h.server.connections[s1.slot()].value.as_ref().unwrap().core;
        let core2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(h.server.endpoint.fast_path_slot_hot(core2).is_some_and(|hot| hot.fast_ok()));

        assert!(h.server.sync_fast_path_conn_to_cold(core1));
        assert_eq!(h.server.endpoint.write(core1, b"blocked-slow-s1").unwrap(), 15);
        h.server_stats.tx_block_remaining.set(1);
        let now = h.tick(500);
        h.server.drive_step(now, WorkBudget::new(0, 1, 0, 1));
        assert!(h.server.endpoint.has_output_reservations() && (h.server.tx_pending, h.server.tx_held) == (1, 0));

        // Deliver a packet to reserved `s1` AND a fast RPC to `s2` in one burst.
        let nf0 = h.server.fast_path_stats().rx_native_non_fast;
        let now = h.tick(100);
        h.client.write_turn(c1, b"for-reserved-s1", true, || now).unwrap();
        h.client.write_turn(c2, b"isolated-fast-req", true, || now).unwrap();
        // `tx_block_remaining = 1` keeps `s1`'s reservation active while `drive` ingests the burst.
        h.server_stats.tx_block_remaining.set(1);
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.server.fast_path_stats().rx_native_non_fast, nf0);
        assert!(!h.server.retained.is_empty());
        assert_eq!(read_all_len(&mut h.server, s2), b"isolated-fast-req");
        assert_eq!(h.server.write_turn(s2, b"isolated-fast-rep", true, || now).unwrap().0, 17);
        assert!(h.server.endpoint.fast_path_slot_hot(core2).is_some_and(|hot| hot.fast_ok()));
        assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Egress-only `drive(receive=0)` flushes `s1`'s reservation without demoting `s2`.
        let now = h.tick(100);
        h.server.drive_step(now, WorkBudget::new(0, 16, 16, 16));
        assert!(!h.server.endpoint.has_output_reservations());
        assert!(h.server.endpoint.fast_path_slot_hot(core2).is_some_and(|hot| hot.fast_ok()));
        assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

        // Next `drive` replays `s1`'s retained frame cleanly.
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        assert!(h.server.retained.is_empty());
        assert_eq!(read_all_len(&mut h.server, s1), b"for-reserved-s1");
        let now = h.tick(5_000);
        h.client.drive_step(now, BUDGET);
        assert_eq!((read_all_len(&mut h.client, c2), read_all_len(&mut h.client, c1)), (b"isolated-fast-rep".to_vec(), b"blocked-slow-s1".to_vec()));
    }

    /// Packets are retained, their connections send on the fast path again, and memory is too short to
    /// take that back. The link can't help these packets. So they stop reception neither by the places
    /// they take nor by the tries, even while the link takes frames of another connection all the time.
    /// With no place free one gives its own up; otherwise they wait for memory.
    #[test]
    fn retained_packets_whose_handoff_is_refused_do_not_stop_reception() {
        for (refused, places, receive, dropped) in [(1, 1, 32, 1), (3, 4, 3, 0)] {
            let mut h = FastPathHarness::builder().connect(false).port(9124).build_with(
                |_| {},
                |cfg| {
                    cfg.retained_receive_packets = Some(places);
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            let mut pairs = h.connect_n(refused + 1, true);
            let (c2, s2) = pairs.pop().unwrap();
            let core = |h: &FastPathHarness, s: ConnId| h.server.connections[s.slot()].value.as_ref().unwrap().core;

            // The link refuses the ACK of "1", so "2" is retained.
            for &(_, s) in &pairs {
                let core = core(&h, s);
                assert!(h.server.sync_fast_path_conn_to_cold(core));
            }
            h.server_stats.tx_blocked.set(true);
            for data in [b"1", b"2"] {
                let now = h.tick(100);
                for &(c, _) in &pairs { h.client.write_turn(c, data, true, || now).unwrap(); }
                for _ in 0..2 { h.server.drive_step(now, BUDGET); }
            }
            assert_eq!(h.server.retained.len(), refused);
            h.server_stats.tx_blocked.set(false);
            let now = h.tick(100);
            h.server.drive_step(now, WorkBudget::new(0, 16, 16, 16));
            assert!(!h.server.endpoint.has_output_reservations());
            for &(_, s) in &pairs {
                assert_eq!(read_all_len(&mut h.server, s), b"1");
                assert_eq!(h.server.write_turn(s, b"reply", true, || now).unwrap().0, 5);
                assert!(h.server.fast_path_state_unsynced(core(&h, s).index() as u32), "not on the fast path again");
            }

            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 1, base + 2, base + 3);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            for i in 0..20u8 {
                let now = h.tick(1_000);
                h.client.write_turn(c2, &[i], true, || now).unwrap();
                h.server.drive_step(now, WorkBudget::new(receive, 32, 32, 32));
                assert_eq!(read_all_len(&mut h.server, s2), [i], "input waits after {i} ms");
                let _ = h.server.write_turn(s2, &[i], true, || now).unwrap();
            }
            let drops = |h: &FastPathHarness| h.server.stack_counters().drops[ntcp::DropReason::SocketBacklog];
            assert_eq!((h.server.retained.len(), drops(&h)), (refused - dropped, dropped as u64));

            h.server.endpoint.leave_buffer_memory();
            for _ in 0..2 {
                let now = h.tick(1_000);
                h.server.drive_step(now, BUDGET);
            }
            let read: usize = pairs.iter().map(|&(_, s)| read_all_len(&mut h.server, s).len()).sum();
            assert_eq!((h.server.retained.len(), read, drops(&h)), (0, refused - dropped, dropped as u64));
        }
    }

    /// The message a handoff replays may find its connection's output reserved again and no place free.
    /// Its drop is counted, with the message it was.
    #[test]
    fn a_replayed_icmp_message_without_a_place_is_recorded() {
        let mut h = FastPathHarness::builder().port(9125).build_with(
            |_| {},
            |cfg| {
                cfg.retained_receive_packets = Some(1);
                cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
            },
        );
        let core = h.server_core();
        h.server.set_nodelay(h.s, true).unwrap();
        assert!(h.server.sync_fast_path_conn_to_cold(core));
        h.server.endpoint.write(core, &make_pattern(1_400, 19, 0)).unwrap();
        let now = h.tick(100);
        h.server.drive_step(now, WorkBudget::new(0, 16, 16, 16));
        let sent = h.to_client.borrow_mut().pop_back().unwrap();
        assert!(sent.len() > 1_400);
        h.server_stats.tx_blocked.set(true);
        h.server.endpoint.write(core, b"held").unwrap();
        h.server.drive_step(now, WorkBudget::new(0, 16, 16, 16));
        assert!(h.server.endpoint.is_output_reserved(core));

        let message = build_eth_icmpv4_ptb_frame(SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1280, &sent);
        let datagram = message[14..].to_vec();
        let envelope = h.server.host.receive_processed(h.server.ingress, now, &datagram, false, &mut [], None).unwrap().unwrap().envelope();
        let ptb = PendingIcmpPtb { next_hop_mtu: 1280, envelope: Some(envelope), datagram: datagram.clone() };
        h.server.set_drop_feed(4).unwrap();
        for dropped in [0, 1] {
            h.server.replay_pending_icmp_ptb(ptb.clone(), now);
            assert_eq!((h.server.retained.len(), h.server.stack_counters().drops[ntcp::DropReason::SocketBacklog]), (1, dropped));
        }
        let mut events = Vec::new();
        h.server.drain_drop_events(|event| events.push((event.reason, event.len, event.subject)));
        assert_eq!(events, [(ntcp::DropReason::SocketBacklog, datagram.len(), ntcp::DropSubject::of_ip_packet(&datagram))]);
    }

    #[test]
    fn fast_path_in_place_tx_staging_fallback_and_would_block() {
        for (timestamps, ipv4_csum, tcp_csum, max_inline) in [
            (true, true, true, 188usize),
            (false, false, false, usize::MAX),
        ] {
            let mut h = FastPathHarness::builder()
                .server_tx_csum(ipv4_csum, tcp_csum)
                .server_in_place(max_inline)
                .build_with(
                    |cfg| cfg.tcp.connection.timestamps = timestamps,
                    |cfg| cfg.tcp.connection.timestamps = timestamps,
                );
            h.client.set_nodelay(h.c, true).unwrap();
            h.graduate_adaptive_ack();
            h.server_stats.in_place_records.borrow_mut().clear();
            h.server_stats.copy_records.borrow_mut().clear();
            h.server_stats.write_invocations.set(0);

            let replies = [b"pong".to_vec(), make_pattern(300, 13, 5)];
            let mut received = Vec::new();
            for reply in &replies {
                let now = h.tick(200);
                h.client.write_turn(h.c, b"req!", true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.read_server_str(), b"req!");
                assert_eq!(h.server.write_turn(h.s, reply, true, || now).unwrap().0, reply.len());
                let now = h.tick(200);
                h.client.drive_step(now, BUDGET);
                received.extend_from_slice(&h.read_client_str());
                h.step(50_000);
            }
            for seg in [b"seg1".as_slice(), b"seg2".as_slice()] {
                let now = h.tick(200);
                h.client.write_turn(h.c, seg, true, || now).unwrap();
            }
            h.server.drive_step(h.now, BUDGET);
            assert!(h.server.fast_path_stats().fast_immediate_acks >= 1);
            assert_eq!(received, replies.concat());

            let (ip_rec, fb_rec) = (h.server_stats.in_place_records.borrow(), h.server_stats.copy_records.borrow());
            let expected_flags = FastPathTxFlags { ipv4_checksum_offload: ipv4_csum, tcp_checksum_offload: tcp_csum };
            assert!(!ip_rec.is_empty() && h.server_stats.write_invocations.get() == ip_rec.len());
            assert!(ip_rec.iter().all(|(b, f)| b.len() <= max_inline && *f == expected_flags));
            if max_inline == 188 {
                assert!(!fb_rec.is_empty() && fb_rec.iter().all(|(b, f)| b.len() > 188 && *f == expected_flags));
            } else {
                assert!(fb_rec.is_empty());
            }
        }

        // WouldBlock on `transmit_fast_path_in_place_staged` must NOT invoke write closure or commit.
        let mut h = FastPathHarness::builder().server_tx_csum(true, true).server_in_place(usize::MAX).build();
        h.client.set_nodelay(h.c, true).unwrap();
        h.graduate_adaptive_ack();
        let now = h.tick(200);
        h.client.write_turn(h.c, b"ping", true, || now).unwrap();
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_server_str(), b"ping");
        let (w0, r0) = (h.server_stats.write_invocations.get(), h.server_stats.in_place_records.borrow().len());
        h.server_stats.fast_path_tx_block_remaining.set(1);
        h.server.write_whole(h.s, b"pong", WriteOptions::default());
        h.server.push_step(h.s, now);
        assert_eq!((h.server_stats.write_invocations.get(), h.server_stats.in_place_records.borrow().len()), (w0, r0));
        assert!(h.server_stats.copy_records.borrow().is_empty() && h.server.fast_path_stats().tx_ring_would_block == 1);
        let now = h.tick(200);
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"pong");
    }

    #[test]
    fn pipe_cc_active_clears_after_idle_restart_and_reenters_cleanly() {
        let mut h = FastPathHarness::builder().port(7092).warmup_rpc(true).build();
        let cs = h.client.open_core(h.c).unwrap().index() as u32;
        h.step(50_000);
        let hot0 = h.client.endpoint.fast_path_slot_hot(cs).unwrap();
        assert!(hot0.fast_ok() && hot0.tx_slot == 0);

        let now = h.tick(300_000);
        h.client.write_whole(h.c, b"rq00", WriteOptions::default());
        h.client.push_step(h.c, now);
        assert_eq!(h.client.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::IdleRestart), 1);
        let hot_re = h.client.endpoint.fast_path_slot_hot(cs).unwrap();
        assert!(hot_re.fast_ok() && hot_re.tx_slot == (PIPE_SLOT_CC_ACTIVE | 1));
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_server_str(), b"rq00");
        h.server.write_turn(h.s, b"rp00", true, || now).unwrap();
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        assert_eq!((h.read_client_str(), h.client.endpoint.fast_path_slot_hot(cs).unwrap().tx_slot), (b"rp00".to_vec(), 0));

        let exits0 = h.client.fast_path_stats().total_exits();
        for round in 1..=20u32 {
            let now = h.tick(100);
            h.client.write_whole(h.c, b"req1", WriteOptions::default());
            h.client.push_step(h.c, now);
            assert_eq!(h.client.endpoint.fast_path_slot_hot(cs).unwrap().tx_slot, 1);
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.read_server_str(), b"req1");
            h.server.write_turn(h.s, b"rep1", true, || now).unwrap();
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"rep1");
            let hot_rx = h.client.endpoint.fast_path_slot_hot(cs).unwrap();
            assert_eq!(hot_rx.tx_slot, PIPE_SLOT_SINGLE_RX_LEN | 4);
            if round >= 18 {
                assert_eq!(hot_rx.hot_flags & (1 << 30), 0);
            }
        }
        assert_eq!(h.client.fast_path_stats().total_exits(), exits0);

        let now = h.tick(100);
        h.client.write_whole(h.c, b"pip1", WriteOptions::default());
        h.client.push_step(h.c, now);
        let now = h.tick(20);
        h.client.write_whole(h.c, b"pip2", WriteOptions::default());
        h.client.push_step(h.c, now);
        assert_eq!(h.client.endpoint.fast_path_slot_hot(cs).unwrap().tx_slot, PIPE_SLOT_CC_ACTIVE | 2);
        let now = h.tick(100);
        h.server.drive_step(now, BUDGET);
        assert_eq!(h.read_server_str(), b"pip1pip2");
        // The read asked for the ACK of both, which leaves before the reply.
        h.server.drive_step(now, BUDGET);
        h.server.write_turn(h.s, b"done", true, || now).unwrap();
        let now = h.tick(100);
        h.client.drive_step(now, BUDGET);
        assert_eq!(h.read_client_str(), b"done");
        let hot_end = h.client.endpoint.fast_path_slot_hot(cs).unwrap();
        assert!(hot_end.fast_ok() && hot_end.tx_slot == (PIPE_SLOT_SINGLE_RX_LEN | 4));
    }

    // =========================================================================
    // 2. Delayed ACK, PTO/TLP/RTO, Loss, SACK, OOO, PMTUD/PTB
    // =========================================================================

    #[test]
    fn delayed_ack_threshold_modes_and_heterogeneous_ato() {
        // Part A: Adaptive ACK (`delayed_ack_us = 200_000`) converges to 40 ms floor.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = true; cfg.tcp.connection.delayed_ack_us = 200_000; },
            );
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            for _ in 0..8 {
                let now = h.tick(1_000);
                h.client.write_turn(h.c, b"ping", true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.read_server_str(), b"ping");
                h.server.write_turn(h.s, b"pong", true, || now).unwrap();
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
                assert_eq!(h.read_client_str(), b"pong");
            }
            h.step(5_000);
            assert_eq!((h.server.endpoint.fast_path_default_delayed_ack_us(), h.server.endpoint.fast_path_delayed_ack_us(cs)), (40_000, 40_000));

            let rx_at = h.tick(1_000);
            h.client.write_turn(h.c, b"no-reply-40ms", true, || rx_at).unwrap();
            h.server.drive_step(rx_at, BUDGET);
            assert_eq!(h.read_server_str(), b"no-reply-40ms");
            let due = rx_at + us_to_ticks(&h.server, 40_000);
            assert_eq!(h.server.next_deadline(), Some(due));

            h.server.drive_step(rx_at + us_to_ticks(&h.server, 39_000), BUDGET);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 0);
            assert!(h.client.transport_info(h.c).unwrap().unacked > 0);

            h.server.drive_step(due, BUDGET);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 1);
            h.client.drive_step(due, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }

        // Part B: Fixed non-adaptive delayed ACK (60 ms, 200 ms) + disabled (0 ms immediate ACK).
        for (fixed_us, mid_us) in [(60_000u64, 59_000u64), (200_000, 100_000)] {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = fixed_us; },
            );
            h.graduate_adaptive_ack();
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_us(h.server_core_slot()), fixed_us as u32);
            let rx_at = h.tick(1_000);
            h.client.write_turn(h.c, b"fixed-delack", true, || rx_at).unwrap();
            h.server.drive_step(rx_at, BUDGET);
            assert_eq!(h.read_server_str(), b"fixed-delack");
            let due = rx_at + us_to_ticks(&h.server, fixed_us);
            assert_eq!(h.server.next_deadline(), Some(due));

            h.server.drive_step(rx_at + us_to_ticks(&h.server, mid_us), BUDGET);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().delack_promotions == 0);
            h.server.drive_step(due, BUDGET);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 1);
            h.client.drive_step(due, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 0; },
            );
            h.graduate_adaptive_ack();
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"imm-delack", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.read_server_str(), b"imm-delack");
            assert_eq!((h.server.fast_path_stats().fast_immediate_acks - imm0, h.server.fast_path_stats().delack_promotions), (1, 0));
            assert!(h.server_fast_ok());
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }

        // Part C: Per-conn heterogeneous adaptive ATO avoids HOL blocking & reports exact deadline.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7020).build_with(
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 0; },
                |cfg| { cfg.tcp.connection.adaptive_ack = true; cfg.tcp.connection.delayed_ack_us = 200_000; },
            );
            let pairs = h.connect_n(2, false);
            let ((c_slow, s_slow), (c_fast, s_fast)) = (pairs[0], pairs[1]);
            for (c_id, s_id) in [(c_fast, s_fast), (c_slow, s_slow)] {
                h.c = c_id;
                h.s = s_id;
                h.graduate_adaptive_ack();
            }
            for gap_us in [1_000u64, 35_000, 50_000, 70_000, 100_000] {
                let now = h.tick(gap_us);
                h.client.write_turn(c_slow, b"slow", true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(read_all_len(&mut h.server, s_slow), b"slow");
                h.server.write_turn(s_slow, b"ok!!", true, || now).unwrap();
                h.client.drive_step(now, BUDGET);
                assert_eq!(read_all_len(&mut h.client, c_slow), b"ok!!");
                h.server.drive_step(now, BUDGET);
            }
            for _ in 0..16 {
                let now = h.tick(1_000);
                h.client.write_turn(c_fast, b"fast", true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(read_all_len(&mut h.server, s_fast), b"fast");
                h.server.write_turn(s_fast, b"ok!!", true, || now).unwrap();
                h.client.drive_step(now, BUDGET);
                assert_eq!(read_all_len(&mut h.client, c_fast), b"ok!!");
            }
            h.step(1_000);
            let slot_slow = h.server.connections[s_slow.slot()].value.as_ref().unwrap().core.index() as u32;
            let slot_fast = h.server.connections[s_fast.slot()].value.as_ref().unwrap().core.index() as u32;

            let t_slow = h.tick(1_000);
            h.client.write_turn(c_slow, b"slow-req", true, || t_slow).unwrap();
            h.server.drive_step(t_slow, BUDGET);
            assert_eq!(read_all_len(&mut h.server, s_slow), b"slow-req");
            let ato_slow = h.server.endpoint.fast_path_delayed_ack_us(slot_slow) as u64;
            let due_slow = t_slow + us_to_ticks(&h.server, ato_slow);
            assert_eq!(h.server.next_deadline(), Some(due_slow));

            let t_fast = h.tick(1_000);
            h.client.write_turn(c_fast, b"fast-req", true, || t_fast).unwrap();
            h.server.drive_step(t_fast, BUDGET);
            assert_eq!(read_all_len(&mut h.server, s_fast), b"fast-req");
            let ato_fast = h.server.endpoint.fast_path_delayed_ack_us(slot_fast) as u64;
            let due_fast = t_fast + us_to_ticks(&h.server, ato_fast);
            assert!(ato_fast == 40_000 && ato_slow > ato_fast + 20_000 && due_fast < due_slow);
            assert_eq!(h.server.next_deadline(), Some(due_fast));

            h.server.drive_step(due_fast - us_to_ticks(&h.server, 1_000), BUDGET);
            assert_eq!(h.server.fast_path_stats().delack_promotions, 0);
            h.server.drive_step(due_fast, BUDGET);
            assert_eq!((h.server.fast_path_stats().delack_promotions, h.server.fast_path.as_ref().unwrap().delack_ring.live_count()), (1, 1));
            assert!(h.server.endpoint.fast_path_slot_hot(slot_slow).is_some_and(|hot| hot.fast_ok()));
            h.client.drive_step(due_fast, BUDGET);
            assert_eq!(h.client.transport_info(c_fast).unwrap().unacked, 0);
            assert!(h.client.transport_info(c_slow).unwrap().unacked > 0 && h.server.next_deadline() == Some(due_slow));

            h.server.drive_step(due_slow, WorkBudget::new(0, 16, 16, 16));
            assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
            h.client.drive_step(due_slow, BUDGET);
            assert_eq!(h.client.transport_info(c_slow).unwrap().unacked, 0);
        }
    }

    #[test]
    fn pto_tlp_and_rto_timeouts_staggered_progressing_and_recovery() {
        // Part A: Staggered 2-conn PTO + `next_deadline` + `drive(receive=0)`.
        {
            let cfg_rto = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.rto_min_us = 900_000;
            };
            let mut h = FastPathHarness::builder().connect(false).port(7030).build_with(cfg_rto, cfg_rto);
            let pairs = h.connect_n(2, true);
            let ((_, s1), (_, s2)) = (pairs[0], pairs[1]);
            let cs1 = h.server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

            let t0 = h.tick(1_000);
            h.server.write_turn(s1, b"reply0", true, || t0).unwrap();
            let t1 = t0 + us_to_ticks(&h.server, 10_000);
            h.server.write_turn(s2, b"reply1", true, || t1).unwrap();
            h.to_client.borrow_mut().clear();

            let pto1 = h.server.endpoint.fast_path_flight_pto_deadline(cs1).unwrap();
            let pto2 = h.server.endpoint.fast_path_flight_pto_deadline(cs2).unwrap();
            assert!(pto1 < pto2 && h.server.next_deadline() == Some(pto1));

            h.server.drive_step(pto1, BUDGET);
            assert_eq!((h.server.fast_path_stats().pto_promotions, h.server.fast_path.as_ref().unwrap().retx_ring.live_count()), (1, 1));
            assert!(h.server.fast_path.as_ref().unwrap().conn_tx_fifo[cs1 as usize].is_empty());
            assert_eq!(h.server.transport_info(s1).unwrap().unacked, 1);

            h.server.drive_step(pto1 + 1_000, BUDGET);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);
            h.server.drive_step(pto2, WorkBudget::new(0, 16, 16, 16));
            assert_eq!((h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), h.server.transport_info(s2).unwrap().unacked), (0, 1));
            assert!(h.server.next_deadline().is_some());
        }

        // Part B: Progressing pipelined flow past 40 ms never spuriously promotes; stopping ACKs promotes at exact PTO.
        {
            let mut h = FastPathHarness::graduated(
                |cfg| cfg.tcp.connection.tlp = false,
                |cfg| cfg.tcp.connection.delayed_ack_us = 200_000,
                false,
                7031,
            );
            let cs = h.server_core_slot();
            let base = h.tick(500);
            let mut held: VecDeque<Vec<u8>> = VecDeque::new();
            for i in 0u8..20 {
                h.server.write_turn(h.s, &[0x30 + i; 64], true, || base).unwrap();
                held.extend(h.to_client.borrow_mut().drain(..));
            }
            let mut t = base;
            for step in 0..7u8 {
                t += us_to_ticks(&h.server, 8_000);
                h.to_client.borrow_mut().push_back(held.pop_front().unwrap());
                h.client.drive_step(t, BUDGET);
                let _ = h.read_client_str();
                h.client.write_turn(h.c, &[0xA0 + step; 8], true, || t).unwrap();
                h.server.drive_step(t, BUDGET);
                assert_eq!(h.read_server_str().len(), 8);
                h.server.write_turn(h.s, &[0xB0 + step; 64], true, || t).unwrap();
                held.extend(h.to_client.borrow_mut().drain(..));
                assert!(h.server_fast_ok() && h.server.next_deadline().unwrap() > t);
            }
            assert_eq!(h.server.fast_path_stats().pto_promotions, 0);
            let due = h.server.endpoint.fast_path_flight_pto_deadline(cs).unwrap();
            assert!(due > t);
            h.server.drive_step(due, BUDGET);
            assert_eq!((h.server.fast_path_stats().pto_promotions, h.server.fast_path.as_ref().unwrap().retx_ring.live_count()), (1, 0));
        }

        // Part C: Dropped fast reply + dropped TLP -> full RTO backoff & regraduation.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.connection.rto_min_us = 200_000, false, 7104);
            let cs = h.server_core_slot();
            let payload = [0x99u8; 64];
            let now = h.now;
            assert_eq!(h.server.write_turn(h.s, &payload, true, || now).unwrap().0, 64);
            assert_eq!(h.to_client.borrow_mut().drain(..).count(), 1);
            let pto = h.server.endpoint.fast_path_flight_pto_deadline(cs).unwrap();
            h.now = pto + us_to_ticks(&h.server, 5_000);
            h.server.drive_step(h.now, BUDGET);
            assert!(h.server.fast_path_stats().retx_ring_live == 0 && h.server.fast_path_stats().pto_promotions >= 1);
            h.to_client.borrow_mut().clear();

            let rto_us = h.server.transport_info(h.s).unwrap().rto_us;
            let now = h.tick(rto_us + 50_000);
            h.server.drive_step(now, BUDGET);
            assert!(h.server.transport_info(h.s).unwrap().rto_backoff >= 1 && !h.to_client.borrow().is_empty());
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), payload);
            h.step(20_000);
            assert_eq!(h.server.transport_info(h.s).unwrap().unacked, 0);
            let before = h.server.fast_path_stats().tx_fast_writes;
            h.regraduate_rpc(2);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().tx_fast_writes > before);
        }

        // Part D: Tail loss fires TLP within ~2*SRTT (<< 200 ms RTO margin) across `(margin_us, force_handoff)` matrix.
        for (idx, (margin_us, force_handoff)) in [(0u64, false), (2_000, false), (0, true), (2_000, true)].into_iter().enumerate() {
            let mut h = FastPathHarness::bulk(
                |cfg| {
                    cfg.tcp.connection.sack = true;
                    cfg.tcp.connection.rack = true;
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.connection.rto_min_us = 200_000;
                    cfg.tcp.connection.peer_max_ack_delay_us = 499_999;
                    cfg.tcp.connection.tlp_timer_margin_us = margin_us;
                    cfg.tcp.connection.sack = true;
                    cfg.tcp.connection.rack = true;
                    cfg.tcp.connection.tlp = true;
                    cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
                },
                None,
                7430 + idx as u16,
            );
            for _ in 0..2 {
                h.client.write_turn(h.c, b"ping", true, || h.now).unwrap();
                let now = h.tick(500);
                h.server.drive_step(now, BUDGET);
                let _ = h.read_server_str();
                h.server.write_turn(h.s, &[0x11u8; 1448], true, || now).unwrap();
                let now = h.tick(500);
                h.client.drive_step(now, BUDGET);
                let _ = h.read_client_str();
                let now = h.tick(500);
                h.server.drive_step(now, BUDGET);
            }
            let srtt_us = h.server.transport_info(h.s).unwrap().rtt_us.unwrap();
            let now = h.tick(500);
            let bulk = vec![0x5Au8; 6 * 1448];
            assert_eq!(h.server.write_turn(h.s, &bulk, true, || now).unwrap().0, bulk.len());
            assert!(h.to_client.borrow().len() >= 6);
            for _ in 0..3 {
                h.to_client.borrow_mut().pop_back();
            }
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            let _ = h.read_client_str();
            let t_ack = h.tick(500);
            if force_handoff {
                let cs = h.server_core_slot();
                assert!(h.server.sync_conn_fast_state_to_cold_with_reason(cs, t_ack, FastPathExitReason::ApiControl).unwrap());
            }
            h.server.drive_step(t_ack, BUDGET);
            assert_eq!((h.server.stack_counters().loss_probes, h.server.stack_counters().timeouts), (0, 0));

            let pto_wait = srtt_us * 2 + margin_us + 200;
            assert!(pto_wait < 20_000);
            h.server.drive_step(t_ack + us_to_ticks(&h.server, pto_wait), BUDGET);
            if !force_handoff {
                assert!(h.server.fast_path_stats().pto_promotions >= 1);
            }
            assert!(h.server.stack_counters().loss_probes >= 1 && h.server.stack_counters().timeouts == 0 && !h.to_client.borrow().is_empty());
        }
    }

    #[test]
    fn loss_recovery_sack_ooo_and_zero_flows() {
        // Part A: Transparent single drop -> same-drive PTO retx + regraduation.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.connection.delayed_ack_us = 40_000, false, 7101);
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"req-loss", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.read_server_str(), b"req-loss");
            h.to_client.borrow_mut().clear();
            let (_, tp) = h.server.write_turn(h.s, b"rep-lost-1", true, || now).unwrap();
            assert_eq!(tp.unwrap().1.unwrap().transmitted, 1);
            h.to_client.borrow_mut().clear();

            let pto = h.server.endpoint.fast_path_flight_pto_deadline(h.server_core_slot()).unwrap();
            h.now = pto.max(h.now + us_to_ticks(&h.server, 25_000));
            let drep = h.server.drive(h.now, BUDGET).unwrap();
            assert!(drep.transmitted >= 1 && !h.to_client.borrow().is_empty() && h.server.fast_path_stats().pto_promotions == 1);

            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"rep-lost-1");
            h.step(45_000);
            h.regraduate_rpc(1);
            assert!(h.server_fast_ok());

            let prom0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"after-recov", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!((h.read_server_str(), h.server_stats.rx_promote_calls.get()), (b"after-recov".to_vec(), prom0));
        }

        // Part B: 6-flight SACK selective recovery (2 interior drops -> <= 3 retx + regrad).
        {
            let mut h = FastPathHarness::graduated(
                |cfg| cfg.tcp.connection.sack = true,
                |cfg| cfg.tcp.connection.sack = true,
                false,
                7103,
            );
            assert!(h.server.transport_info(h.s).unwrap().sack_negotiated);
            let mut expected = Vec::new();
            let now = h.now;
            for i in 0u8..6 {
                let msg = [0x60u8 + i; 100];
                expected.extend_from_slice(&msg);
                assert_eq!(h.server.write_turn(h.s, &msg, true, || now).unwrap().0, 100);
            }
            let frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            assert_eq!(frames.len(), 6);
            for idx in [0usize, 2, 4, 5] {
                h.to_client.borrow_mut().push_back(frames[idx].clone());
            }
            let (mut got, mut saw_sacked, mut retx_frames) = (Vec::new(), false, 0usize);
            for _ in 0..24 {
                let now = h.tick(5_000);
                h.client.drive_step(now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                h.server.drive_step(now, BUDGET);
                saw_sacked |= h.server.transport_info(h.s).unwrap().sacked > 0;
                retx_frames += h.to_client.borrow().iter().filter(|f| parse_eth_ipv4_tcp(f).is_some_and(|(_, _, p)| !p.is_empty())).count();
                if got.len() == expected.len() && h.server.transport_info(h.s).unwrap().unacked == 0 {
                    break;
                }
            }
            assert!(saw_sacked && got == expected && retx_frames <= 3);
            let before = h.server.fast_path_stats().tx_fast_writes;
            h.regraduate_rpc(2);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().tx_fast_writes > before);
        }

        // Part C: OOO + duplicate DSACK arrival (`#1, #1, #2, #0`) -> fallback + exact reassembly + regrad.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7102);
            let mut expected = Vec::new();
            let now = h.now;
            for i in 0u8..3 {
                let msg = [0x40 + i; 64];
                expected.extend_from_slice(&msg);
                h.client.write_turn(h.c, &msg, true, || now).unwrap();
            }
            let frames: Vec<_> = h.to_server.borrow_mut().drain(..).collect();
            for idx in [1usize, 1, 2, 0] {
                h.to_server.borrow_mut().push_back(frames[idx].clone());
            }
            let fb0 = h.server.fast_path_stats().rx_fallbacks;
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert!(h.server.fast_path_stats().rx_fallbacks > fb0 && h.read_server_str() == expected);
            h.step(20_000);
            let tx0 = h.server.fast_path_stats().tx_fast_writes;
            h.regraduate_rpc(2);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().tx_fast_writes > tx0);
        }

        // Part D: 0 active fast flows bypasses fast RX on pure ACKs; `write_turn` & `try_write` re-graduate cleanly.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| { cfg.tcp.connection.delayed_ack_us = 0; cfg.tcp.connection.adaptive_ack = false; },
                |_| {},
                None,
                7421,
            );
            assert_eq!(h.server.fast_path_active_flows(), 1);
            h.server.endpoint.fast_path_invalidate_all();
            assert!(!h.server.has_active_fast_path_flows());
            let snf0 = h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast);
            h.server.write_whole(h.s, &[0x77u8; 4096], WriteOptions::default());
            h.server.push_step(h.s, h.now);
            let now = h.tick(200);
            h.client.drive_step(now, BUDGET);
            let _ = h.read_client_str();
            let now = h.tick(200);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast), snf0);
            h.server.write_turn(h.s, b"regrad", true, || now).unwrap();
            let now = h.tick(200);
            h.client.drive_step(now, BUDGET);
            let _ = h.read_client_str();
            let now = h.tick(200);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path_active_flows(), 1);

            let c_core = h.client.open_core(h.c).unwrap().index() as u32;
            assert!(h.client.sync_conn_fast_state_to_cold_with_reason(c_core, now, FastPathExitReason::ApiControl).unwrap());
            assert_eq!(h.client.fast_path_active_flows(), 0);
            let fp0 = h.client.fast_path_stats().tx_fast_writes;
            assert_eq!(h.client.try_write(h.c, b"regrad-via-try-write", WriteOptions::default()).unwrap().accepted, 20);
            assert!(h.client.fast_path_active_flows() == 1 && h.client.fast_path_stats().tx_fast_writes > fp0);
            let now = h.tick(100);
            assert!(h.client.push(h.c, now).unwrap().transmitted >= 1);
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.read_server_str(), b"regrad-via-try-write");
        }
    }

    // At 8 KiB the MTU change could stall. At 14 KiB it could leave the other stream unable to send.
    #[test]
    fn mtu_decrease_keeps_both_streams_moving_with_8_kib() {
        mtu_decrease_with_interleaved_writes(8 * 1024);
    }

    #[test]
    fn mtu_decrease_keeps_both_streams_moving_with_14_kib() {
        mtu_decrease_with_interleaved_writes(14 * 1024);
    }

    fn mtu_decrease_with_interleaved_writes(room: usize) {
        const N: usize = 128;
        let mut h = FastPathHarness::graduated(|_| {}, |cfg| {
            let mut pmtud = ntcp::PmtudConfig::new(1500);
            pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
            cfg.tcp.connection.pmtud = Some(pmtud);
        }, false, 7105);
        let (c2, s2) = h.connect_extra();
        h.graduate_zero_cold_tx(&[(c2, s2)]);
        let core = h.server_core();
        assert_eq!(h.server.endpoint.path_mtu_info(core).unwrap().unwrap().current_mtu, 1500);
        let mut primary = make_pattern(1_400, 19, 0);
        assert_eq!(h.server.write_turn(h.s, &primary, true, || h.now).unwrap().0, primary.len());
        let dropped = h.to_client.borrow_mut().pop_front().unwrap();
        assert!(dropped.len() > 1280 + 14);

        // Alternate writes on the shared tail, using a distinct byte for each write.
        let companion = make_pattern(N, 1, 128);
        for &byte in &companion {
            let part = [!byte; 4];
            for (id, bytes) in [(h.s, &part[..]), (s2, &[byte][..])] {
                let write = h.server.try_write_vectored(id, &[io::IoSlice::new(bytes)]).unwrap();
                assert_eq!(write.accepted, bytes.len());
            }
            primary.extend(part);
        }
        let fp = h.server.fast_path.as_ref().unwrap();
        assert_eq!(fp.retx_ring.live_count(), 1);
        assert!(h.to_client.borrow().is_empty() && h.to_server.borrow().is_empty());
        let streams = [(h.s, primary.len(), 4), (s2, companion.len(), 1)].map(|(id, len, width)| {
            let slot = h.server.open_core(id).unwrap().index();
            let queue = &fp.conn_unsent_tx[slot];
            assert_eq!((queue.spans.len(), queue.len()), (N, N * width));
            let start = h.server.send_progress(id).unwrap();
            assert_eq!(start.queued_end - start.acknowledged, len as u64);
            (id, slot as u32, start.queued_end)
        });

        // Keep the pressure in place for the PTB and the next 300 ms of simulated time.
        let pressure = h.server.endpoint.buffer_room() - room;
        h.server.endpoint.set_embedding_charge(h.server.icmp_charge + pressure);
        assert_eq!(h.server.endpoint.buffer_room(), room);
        h.to_server.borrow_mut().push_back(build_eth_icmpv4_ptb_frame(
            SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1280, &dropped,
        ));
        let (mut got, mut other) = (Vec::new(), Vec::new());
        for step in 0..=20 {
            let now = h.tick(if step == 0 { 1_000 } else { 15_000 });
            h.server.drive_step(now, BUDGET);
            assert!(h.to_client.borrow().iter().all(|frame| frame.len() <= 1280 + 14));
            h.client.drive_step(now, BUDGET);
            got.extend(h.read_client_str());
            other.extend(read_all_len(&mut h.client, c2));
        }
        assert_eq!(h.server.endpoint.path_mtu_info(core).unwrap().unwrap().current_mtu, 1280);
        assert_eq!(got, primary);
        assert_eq!(other, companion);
        for (id, slot, end) in streams {
            let sent = h.server.send_progress(id).unwrap();
            assert_eq!((sent.acknowledged, sent.queued_end), (end, end));
            assert!(!h.server.is_fast_path_handoff_pending(slot));
        }
        let charged = h.server.endpoint.buffer_bytes();
        h.server.endpoint.set_embedding_charge(h.server.icmp_charge);
        assert_eq!(h.server.endpoint.buffer_bytes() + pressure, charged);
        h.server.assert_charge_balanced();
        h.client.assert_charge_balanced();
    }

    #[test]
    fn a_parked_timeout_discards_the_retained_ptb_without_host_lookup() {
        let mut h = FastPathHarness::builder().port(7204).build_with(|_| {}, |cfg| {
            cfg.tcp.connection.adaptive_ack = false;
            cfg.tcp.connection.user_timeout_us = 5_000_000;
            cfg.tcp.connection.pmtud = Some(ntcp::PmtudConfig::new(1500));
        });
        h.graduate_zero_cold_tx(&[(h.c, h.s)]);
        let slot = h.server_core_slot();
        assert_eq!(h.server.write_turn(h.s, &[7; 1_400], true, || h.now).unwrap().0, 1_400);
        let sent = h.to_client.borrow_mut().pop_front().unwrap();
        let report = build_eth_icmpv4_ptb_frame(SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1280, &sent);
        let base = h.server.endpoint.buffer_bytes();
        let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
        h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
        h.to_server.borrow_mut().push_back(report);
        let now = h.tick(1_000);
        h.server.drive_step(now, BUDGET);
        let pending = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().handoff.has_pending_ptb(slot);
        assert!(pending(&h) && h.server.endpoint.fast_path_slot_sync_pending(slot));

        // A replay would count the discard in Host. The adapter already knows the owner is gone.
        let host = h.server.host.drop_counts();
        let drops = h.server.stack_counters().drops[ntcp::DropReason::IcmpNoSocket];
        let now = h.tick(5_100_000);
        h.server.drive_step(now, BUDGET);
        assert!(h.server.endpoint.fast_path_slot_is_closed(slot));
        assert!(!pending(&h) && !h.server.is_fast_path_handoff_pending(slot));
        assert_eq!(h.server.host.drop_counts(), host);
        assert_eq!(h.server.stack_counters().drops[ntcp::DropReason::IcmpNoSocket], drops + 1);
        h.server.endpoint.leave_buffer_memory();
    }

    #[test]
    fn icmpv4_ptb_pmtud_oom_retention_and_spoof_rejection() {
        let with_pmtud = |cfg: &mut NetworkConfig| {
            let mut pmtud = ntcp::PmtudConfig::new(1500);
            pmtud.policy.search_aging = ntcp::SearchAging::Infinity;
            cfg.tcp.connection.pmtud = Some(pmtud);
        };

        // Part A: Live-flight ICMPv4 PTB lowers MTU to 1280, active PMTUD search holds off graduation.
        {
            let mut h = FastPathHarness::graduated(|_| {}, with_pmtud, false, 7105);
            let core_id = h.server_core();
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1500);
            let p1 = make_pattern(1_400, 19, 0);
            assert_eq!(h.server.write_turn(h.s, &p1, true, || h.now).unwrap().0, 1_400);
            let dropped = h.to_client.borrow_mut().pop_front().unwrap();
            assert!(dropped.len() > 1280 + 14);
            h.to_server.borrow_mut().push_back(build_eth_icmpv4_ptb_frame(
                SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 1280, &dropped,
            ));
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert_eq!((h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, h.server.fast_path.as_ref().unwrap().retx_ring.live_count()), (1280, 0));

            let mut got1 = Vec::new();
            for _ in 0..20 {
                assert!(h.to_client.borrow().iter().all(|f| f.len() <= 1280 + 14));
                h.client.drive_step(h.now, BUDGET);
                got1.extend_from_slice(&h.read_client_str());
                if got1.len() == p1.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
                let now = h.tick(15_000);
                h.server.drive_step(now, BUDGET);
            }
            assert_eq!(got1, p1);
            h.regraduate_rpc(2);
            assert!(!h.server_fast_ok());

            let p2 = [0x77u8; 1_300];
            h.to_client.borrow_mut().clear();
            assert_eq!(h.server.write_turn(h.s, &p2, true, || h.now).unwrap().0, 1_300);
            let mut got2 = Vec::new();
            for _ in 0..10 {
                assert!(h.to_client.borrow().iter().all(|f| f.len() <= 1280 + 14));
                h.client.drive_step(h.now, BUDGET);
                got2.extend_from_slice(&h.read_client_str());
                if got2.len() == p2.len() { break; }
                let now = h.tick(10_000);
                h.server.drive_step(now, BUDGET);
            }
            assert_eq!(got2, p2);
        }

        // Part B: Spoofed out-of-window PTB(68) + RFC 6633 Source Quench ignored; OOM retains smallest valid PTB.
        {
            let mut h = FastPathHarness::builder().port(7204).build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; with_pmtud(cfg); },
            );
            let pair = [(h.c, h.s)];
            h.graduate_zero_cold_tx(&pair);
            let (core_id, cs) = (h.server_core(), h.server_core_slot());
            let payload = make_pattern(1_400, 31, 7);
            assert_eq!(h.server.write_turn(h.s, &payload, true, || h.now).unwrap().0, 1_400);
            let dropped = h.to_client.borrow_mut().pop_front().unwrap();

            let mut spoofed = dropped.clone();
            let seq_off = 14 + usize::from(spoofed[14] & 0x0f) * 4 + 4;
            let orig_seq = u32::from_be_bytes(spoofed[seq_off..seq_off + 4].try_into().unwrap());
            spoofed[seq_off..seq_off + 4].copy_from_slice(&orig_seq.wrapping_add(100_000).to_be_bytes());
            let spoofed_ptb_68 = build_eth_icmpv4_ptb_frame(SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 68, &spoofed);
            let mut sq = build_eth_icmpv4_ptb_frame(SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], 0, &dropped);
            sq[34] = 4;
            sq[35..38].fill(0);
            let sq_sum = ones_complement_checksum(&sq[34..]);
            sq[36..38].copy_from_slice(&sq_sum.to_be_bytes());

            h.to_server.borrow_mut().push_back(spoofed_ptb_68.clone());
            h.to_server.borrow_mut().push_back(sq);
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(h.server.endpoint.fast_path_slot_hot(cs).is_some_and(|hot| hot.fast_ok() && hot.has_flight()));
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1500);

            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            for mtu in [1400u16, 1280, 1350] {
                h.to_server.borrow_mut().push_back(build_eth_icmpv4_ptb_frame(SERVER_MAC, CLIENT_MAC, [10, 99, 0, 254], [10, 99, 0, 2], mtu, &dropped));
            }
            h.to_server.borrow_mut().push_back(spoofed_ptb_68);
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1500);

            h.server.endpoint.leave_buffer_memory();
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.endpoint.path_mtu_info(core_id).unwrap().unwrap().current_mtu, 1280);
            let mut got = Vec::new();
            for _ in 0..20 {
                assert!(h.to_client.borrow().iter().all(|f| f.len() <= 1280 + 14));
                h.client.drive_step(h.now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if got.len() == payload.len() { break; }
                let now = h.tick(20_000);
                h.server.drive_step(now, BUDGET);
            }
            assert_eq!(got, payload);
        }
    }

    // =========================================================================
    // 3. Pipelined 1024-flight, OOM handoff, Bug-A spill, Bug-C, Rxlife
    // =========================================================================

    #[test]
    fn pipelined_1024_inflight_open_loop_boundary_wrap_and_mid_flight_loss() {
        // Part A: Self-wrap `RetxRingFull` eviction falls back cleanly without losing bytes.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7035);
            let cs = h.server_core_slot();
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"req1", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.read_server_str(), b"req1");
            assert_eq!(h.server.write_turn(h.s, b"rep1", true, || now).unwrap().0, 4);

            let mut dummy = ConnTxFifo::default();
            {
                let ring = h.server.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().unwrap();
                while ring.active_cap() < FAST_PATH_RETX_SLOTS {
                    assert!(ring.expand_active_window());
                }
                let mut i = 1usize;
                while ring.next_slot_occupied().is_none() && i < FAST_PATH_RETX_SLOTS {
                    let _ = ring.alloc_slot_for_conn(&mut dummy, 9999, now + 1, i as u32, i as u32 + 1, b"x");
                    i += 1;
                }
                assert_eq!(ring.next_slot_occupied(), Some(cs));
            }
            let (w, push) = h.server.write_turn(h.s, b"rep2", true, || now).unwrap();
            assert_eq!(w, 4);
            assert_eq!(push.unwrap().1.unwrap().transmitted, 1);
            h.server.fast_path.as_deref_mut().unwrap().retx_ring.as_mut().unwrap().commit_detach_conn_fifo(&mut dummy);
            let st = h.server.fast_path_stats();
            assert_eq!((st.retx_ring_evictions, st.tx_retx_ring_full, st.tx_fallback_count(FastPathTxFallbackReason::RetxRingFull)), (1, 1, 1));
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"rep1rep2");
        }

        // Part B: 256 & 1,024 open-loop pipelined 64 B waves + 32-flight mid-pipeline drop/SACK.
        {
            const REQ_BYTES: usize = 64;
            const PIPE_DEPTH: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
            let pipe_cfg = |cfg: &mut NetworkConfig| {
                cfg.tcp.autocorking = true;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
                cfg.tcp.connection.rto_min_us = 500_000;
                cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
                cfg.tcp.connection.receive_capacity = 512 * 1024;
                cfg.tcp.connection.receive_capacity_max = 512 * 1024;
                cfg.tcp.connection.send_capacity = 512 * 1024;
                cfg.tcp.connection.send_capacity_max = 512 * 1024;
            };
            let mut h = FastPathHarness::builder()
                .server_completion(TxCompletion::NextPoll)
                .build_with(pipe_cfg, pipe_cfg);
            h.server.set_fast_path_tx_flush_threshold(8);
            h.warm_cwnd(150 * 1024, true);
            h.graduate_adaptive_ack();
            h.server.set_nodelay(h.s, true).unwrap();
            h.client.set_nodelay(h.c, true).unwrap();
            let cs = h.server_core_slot();
            assert!(h.server_fast_ok());

            let make_msg = |tag: u8, id: usize| -> [u8; REQ_BYTES] {
                let mut m = [0u8; REQ_BYTES];
                m[0] = tag;
                m[1..5].copy_from_slice(&(id as u32).to_le_bytes());
                for (k, b) in m[5..].iter_mut().enumerate() {
                    *b = ((id.wrapping_mul(17) ^ k.wrapping_mul(31)) & 0xff) as u8;
                }
                m
            };

            let (mut max_live, mut next_id) = (0u16, 0usize);
            for count in [256usize, PIPE_DEPTH] {
                let st0 = h.server.fast_path_stats();
                let mut req_blob = Vec::with_capacity(count * REQ_BYTES);
                for k in 0..count {
                    req_blob.extend_from_slice(&make_msg(b'Q', next_id + k));
                }
                let mut written = 0;
                while written < req_blob.len() {
                    written += h.client.try_write(h.c, &req_blob[written..], WriteOptions::default()).unwrap().accepted;
                    let now = h.tick(50);
                    let _ = h.client.push(h.c, now);
                    h.client.drive_step(now, BUDGET);
                }
                while h.client.work_pending() {
                    let now = h.tick(50);
                    h.client.drive_step(now, BUDGET);
                }
                let (mut srv_rx, mut reps) = (Vec::with_capacity(req_blob.len()), 0usize);
                for _ in 0..2000 {
                    if reps >= count { break; }
                    let now = h.tick(50);
                    if h.to_server.borrow().is_empty() && srv_rx.len() < req_blob.len() {
                        h.client.drive_step(now, BUDGET);
                    }
                    h.server.drive_step(now, BUDGET);
                    srv_rx.extend_from_slice(&h.read_server_str());
                    while reps < srv_rx.len() / REQ_BYTES {
                        let rep = make_msg(b'A', next_id + reps);
                        assert_eq!(h.server.write_turn(h.s, &rep, true, || now).unwrap().0, REQ_BYTES);
                        reps += 1;
                        max_live = max_live.max(h.server.fast_path.as_ref().unwrap().retx_ring.live_count());
                    }
                    max_live = max_live.max(h.server.fast_path.as_ref().unwrap().retx_ring.live_count());
                }
                assert_eq!(srv_rx, req_blob);

                let mut cli_rx = Vec::with_capacity(count * REQ_BYTES);
                for _ in 0..2000 {
                    if cli_rx.len() >= count * REQ_BYTES
                        && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 0
                        && h.server.transport_info(h.s).unwrap().unacked == 0
                    {
                        break;
                    }
                    let now = h.tick(500);
                    h.server.drive_step(now, BUDGET);
                    h.client.drive_step(now, BUDGET);
                    cli_rx.extend_from_slice(&h.read_client_str());
                    max_live = max_live.max(h.server.fast_path.as_ref().unwrap().retx_ring.live_count());
                }
                let mut exp_rep = Vec::with_capacity(count * REQ_BYTES);
                for k in 0..count {
                    exp_rep.extend_from_slice(&make_msg(b'A', next_id + k));
                }
                assert_eq!(cli_rx, exp_rep);
                let st1 = h.server.fast_path_stats();
                assert_eq!((st1.total_rx_core_fallbacks(), st1.total_tx_core_fallbacks()), (st0.total_rx_core_fallbacks(), st0.total_tx_core_fallbacks()));
                next_id += count;
            }
            let mss = usize::from(h.server.endpoint.fast_path_slot_hot(cs).unwrap().mss).min(FAST_PATH_RETX_SLOT_BYTES);
            let min_coal = 1 + (PIPE_DEPTH - 1).div_ceil(mss / REQ_BYTES);
            assert!(usize::from(max_live) >= min_coal && h.server.fast_path_stats().retx_ring_evictions == 0);

            // Mid-pipeline 32-flight loss with 8 requests left unread in fast-RX.
            const LOSS_WAVE: usize = 32;
            let mut req_32 = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
            for k in 0..LOSS_WAVE {
                req_32.extend_from_slice(&make_msg(b'Q', next_id + k));
            }
            let now = h.tick(1_000);
            h.client.write_turn(h.c, &req_32, true, || now).unwrap();
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
            let mut part = vec![0u8; 24 * REQ_BYTES];
            assert_eq!(h.server.try_read_len(h.s, &mut part).unwrap(), 24 * REQ_BYTES);
            assert_eq!(part, req_32[..24 * REQ_BYTES]);
            for k in 0..LOSS_WAVE {
                assert_eq!(h.server.write_turn(h.s, &make_msg(b'A', next_id + k), true, || now).unwrap().0, REQ_BYTES);
            }
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            assert!(h.to_client.borrow().len() >= 2 && h.to_client.borrow_mut().remove(1).is_some());

            let (mut cli_loss, mut srv_rem) = (Vec::new(), Vec::new());
            for _ in 0..400 {
                if cli_loss.len() >= LOSS_WAVE * REQ_BYTES && srv_rem.len() >= 8 * REQ_BYTES && h.server_fast_ok() {
                    break;
                }
                h.step(5_000);
                cli_loss.extend_from_slice(&h.read_client_str());
                srv_rem.extend_from_slice(&h.read_server_str());
            }
            assert_eq!(srv_rem, req_32[24 * REQ_BYTES..]);
            let mut exp_loss = Vec::with_capacity(LOSS_WAVE * REQ_BYTES);
            for k in 0..LOSS_WAVE {
                exp_loss.extend_from_slice(&make_msg(b'A', next_id + k));
            }
            assert_eq!(cli_loss, exp_loss);
            assert!(h.server.fast_path_stats().total_rx_core_fallbacks() > 0 && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 0);
        }

        // Part C (Boundary 3.2b): 1,024 flights (`autocorking = false`) stay fast; 1,025th falls back cleanly.
        {
            const MAX_FLIGHT: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
            let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.autocorking = false, false, 7202);
            let mut expected = Vec::with_capacity((MAX_FLIGHT + 1) * 12);
            let make_12 = |idx: usize| -> [u8; 12] {
                let mut m = [0u8; 12];
                m[..4].copy_from_slice(&(idx as u32).to_be_bytes());
                for (j, b) in m[4..].iter_mut().enumerate() {
                    *b = ((idx * 17 + j * 13 + 5) & 0xff) as u8;
                }
                m
            };
            let now = h.now;
            for idx in 0..MAX_FLIGHT {
                let msg = make_12(idx);
                expected.extend_from_slice(&msg);
                assert_eq!(h.server.write_turn(h.s, &msg, true, || now).unwrap().0, 12);
            }
            assert!(h.server.fast_path_stats().retx_ring_live as usize == MAX_FLIGHT && h.server_fast_ok());

            let m1025 = make_12(MAX_FLIGHT);
            expected.extend_from_slice(&m1025);
            assert_eq!(h.server.write_turn(h.s, &m1025, true, || now).unwrap().0, 12);
            assert!(h.server.fast_path_stats().retx_ring_live == 0 && !h.server_fast_ok());
            h.pump_server_to_client(&expected, 128, 5_000);
        }
    }

    #[test]
    fn pipelined_in_flight_regraduation_and_in_place_drs_adaptive_ack() {
        // Part A: Cold->fast re-graduation while 16 clean flights remain unacked (never drained idle).
        {
            let mut h = FastPathHarness::graduated(
                |_| {},
                |cfg| { cfg.tcp.connection.delayed_ack_us = 200_000; cfg.tcp.autocorking = false; },
                false,
                7041,
            );
            let make_64 = |tag: u8, id: u32| -> [u8; 64] {
                let mut m = [tag; 64];
                m[..4].copy_from_slice(&id.to_le_bytes());
                m
            };
            let (mut exp_cli, mut cli_rx, mut req_id) = (Vec::new(), Vec::new(), 0u32);
            for _ in 0..8 {
                let (req, rep) = (make_64(b'Q', req_id), make_64(b'R', req_id));
                req_id += 1;
                let now = h.tick(100);
                h.client.write_turn(h.c, &req, true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.read_server_str().len(), 64);
                assert_eq!(h.server.write_turn(h.s, &rep, true, || now).unwrap().0, 64);
                exp_cli.extend_from_slice(&rep);
            }
            assert!(h.to_client.borrow_mut().pop_front().is_some());
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server_fast_ok());
            let now = h.tick(500);
            h.server.drive_step(now, WorkBudget::new(0, 16, 16, 16));
            h.client.drive_step(now, BUDGET);
            cli_rx.extend_from_slice(&h.read_client_str());
            assert_eq!(cli_rx.len(), 8 * 64);
            h.to_server.borrow_mut().clear();

            // Unread data alone would not keep it off while it writes the flights.
            let core = h.server_core();
            h.server.endpoint.set_keepalive(core, Some(ntcp::KeepaliveConfig::default())).unwrap();
            let now = h.tick(200);
            h.client.write_turn(h.c, &make_64(b'Q', req_id), true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert!(!h.server_fast_ok());

            let mut held = Vec::new();
            for _ in 0..16 {
                let rep = make_64(b'R', req_id);
                req_id += 1;
                let now = h.tick(100);
                assert_eq!(h.server.write_turn(h.s, &rep, true, || now).unwrap().0, 64);
                exp_cli.extend_from_slice(&rep);
                held.extend(h.to_client.borrow_mut().drain(..));
            }
            assert!(h.server.transport_info(h.s).unwrap().unacked == 16 && !h.server_fast_ok());
            h.server.endpoint.set_keepalive(core, None).unwrap();
            // The read re-graduates it with 16 live flights.
            assert_eq!(h.read_server_str().len(), 64);
            assert!(h.server_fast_ok() && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 16);

            let snf0 = h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::SlotNotFast);
            let rep_fast = make_64(b'R', req_id);
            assert_eq!(h.server.write_turn(h.s, &rep_fast, true, || h.now).unwrap().0, 64);
            exp_cli.extend_from_slice(&rep_fast);
            assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::SlotNotFast), snf0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 17);

            {
                let mut q = h.to_client.borrow_mut();
                let tail: Vec<_> = q.drain(..).collect();
                q.extend(held);
                q.extend(tail);
            }
            let now = h.tick(1_000);
            for _ in 0..4 {
                let r = h.client.drive(now, BUDGET).unwrap();
                cli_rx.extend_from_slice(&h.read_client_str());
                if !r.more_work { break; }
            }
            assert_eq!(cli_rx, exp_cli);
            h.step(250_000);
            assert!(h.server_fast_ok() && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 0);
        }

        // Part B: In-place DRS (2,048 B truesize) + adaptive ACK `gap > rto` stays fast + DRS growth.
        {
            let mut h = FastPathHarness::builder().server_rx_truesize(2048).build_with(
                |cfg| cfg.tcp.connection.adaptive_ack = true,
                |cfg| {
                    cfg.tcp.connection.adaptive_ack = true;
                    cfg.tcp.connection.receive_capacity = 65_536;
                    cfg.tcp.connection.receive_capacity_max = 262_144;
                },
            );
            assert_eq!(h.server.fast_path.as_ref().unwrap().rx_frame_truesize, 2048);
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            for i in 0u8..32 {
                let now = h.tick(500);
                h.client.write_turn(h.c, &[0x10 + i; 64], true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.read_server_str().len(), 64);
                h.server.write_turn(h.s, &[0x80 + i; 64], true, || now).unwrap();
                let now = h.tick(200);
                h.client.drive_step(now, BUDGET);
                assert_eq!(h.read_client_str().len(), 64);
            }
            h.step(250_000);

            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            let now = h.tick(600_000);
            h.client.write_turn(h.c, b"after-idle-gap-req", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.read_server_str().len(), 18);
            let st = h.server.fast_path_stats();
            assert_eq!((st.rx_fallback_count(FastPathRxFallbackReason::DrsGrowNeeded), st.rx_fallback_count(FastPathRxFallbackReason::AdaptiveAckImmediate)), (0, 0));
            assert!(st.fast_immediate_acks > imm0 && h.server_fast_ok());

            let cap0 = h.server.transport_info(h.s).unwrap().receive_capacity;
            let exits0 = st.total_exits();
            let burst = vec![0x55u8; 65_536];
            let mut got = 0usize;
            for _ in 0..16 {
                let mut off = 0;
                while off < burst.len() {
                    let now = h.now;
                    match h.client.write_turn(h.c, &burst[off..], true, || now) {
                        Ok((w, _)) => off += w,
                        Err(Error::WouldBlock(_)) => {}
                        Err(e) => panic!("write err: {e:?}"),
                    }
                    let now = h.tick(2_000);
                    h.server.drive_step(now, BUDGET);
                    got += h.read_server_str().len();
                    let now = h.tick(2_000);
                    h.client.drive_step(now, BUDGET);
                }
            }
            for _ in 0..64 {
                if got == 16 * burst.len() { break; }
                h.step(2_000);
                got += h.read_server_str().len();
            }
            // The window grows while the connection stays fast.
            assert!(got == 16 * burst.len() && h.server.transport_info(h.s).unwrap().receive_capacity > cap0);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().total_exits() == exits0);
        }
    }

    #[test]
    fn atomic_oom_handoff_retry_and_blocked_api_contracts() {
        // Part A: 1-flight OOM handoff + blocked API contracts + wrap-eviction protection + exact TLP/RTO.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7040).build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.rto_min_us = 900_000; },
            );
            let pairs = h.connect_n(2, false);
            let ((c1, s1), (_c2, s2)) = (pairs[0], pairs[1]);
            h.graduate_zero_cold_tx(&pairs);
            let core1 = h.server.connections[s1.slot()].value.as_ref().unwrap().core;
            let cs1 = core1.index() as u32;
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

            let reply0 = make_pattern(64, 1, 0xa0);
            let t_tx = h.tick(5_000);
            assert_eq!(h.server.write_turn(s1, &reply0, true, || t_tx).unwrap().0, 64);
            h.to_client.borrow_mut().clear();
            let orig_slot = h.server.fast_path.as_ref().unwrap().conn_tx_fifo[cs1 as usize].head;

            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();

            let pto1 = h.server.endpoint.fast_path_flight_pto_deadline(cs1).unwrap();
            h.now = pto1.max(t_tx + us_to_ticks(&h.server, 25_000));
            h.server.drive_step(h.now, BUDGET);
            assert!(h.server.is_fast_path_handoff_pending(cs1) && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 1);
            // The timer that fired is gone: only the retry is left to wait for.
            let retry_at = h.server.fast_path.as_ref().unwrap().handoff_retry_at.unwrap();
            assert_eq!(h.server.next_deadline(), Some(retry_at));

            let now = h.now;
            assert!(matches!(h.server.try_write(s1, b"after", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(matches!(h.server.write_turn(s1, b"after", true, || now), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(matches!(h.server.try_write_vectored(s1, &[std::io::IoSlice::new(b"after")]), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            assert!(matches!(h.server.set_nodelay(s1, true), Err(Error::NoMemory)));
            let pr = h.server.push(s1, now).unwrap();
            assert!(pr.transmitted == 0 && pr.tx_blocked && !pr.more && pr.more_work && !h.server.is_stopped());
            assert!(matches!(h.server.push(s1, now.saturating_sub(1)), Err(Error::TimeWentBackwards)));
            assert!(!h.server.is_stopped());

            // Full-ring eviction refuses overwrite of `orig_slot`.
            let mut dummy = ConnTxFifo::default();
            {
                let ring = h.server.fast_path.as_deref_mut().unwrap().retx_ring.get_or_init().unwrap();
                while ring.active_cap() < FAST_PATH_RETX_SLOTS {
                    assert!(ring.expand_active_window());
                }
                let mut k = 0usize;
                while ring.next_slot_occupied().is_none() && k < FAST_PATH_RETX_SLOTS {
                    let _ = ring.alloc_slot_for_conn(&mut dummy, 9999, now + 1, k as u32, k as u32 + 1, b"x");
                    k += 1;
                }
                assert_eq!(ring.next_slot_occupied(), Some(cs1));
            }
            assert_eq!(h.server.emit_fast_path_tx_outcome(s2, cs2, b"wrap-probe", now).unwrap(), FastTxEmit::FallbackToCold);
            h.server.fast_path.as_deref_mut().unwrap().retx_ring.as_mut().unwrap().commit_detach_conn_fifo(&mut dummy);
            assert_eq!((h.server.fast_path_stats().tx_retx_ring_full, h.server.fast_path_stats().retx_ring_evictions), (1, 0));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.as_ref().unwrap().flight_slice(orig_slot).tx_instant, t_tx);

            let now = h.tick(5_000);
            h.server.drive_step(now, BUDGET);
            assert!(h.server.is_fast_path_handoff_pending(cs1) && h.server.endpoint.transport_info(core1).unwrap().unacked == 0);
            assert_eq!((h.server.transport_info(s1).unwrap().unacked, h.server.transport_info(s1).unwrap().send_used), (1, 64));

            // Release memory -> atomic retry fires TLP immediately (anchored to `t_tx`) + post-TLP RTO.
            h.server.endpoint.leave_buffer_memory();
            let retry_now = h.tick(5_000);
            h.server.drive_step(retry_now, BUDGET);
            assert!(!h.server.is_fast_path_handoff_pending(cs1) && h.server.fast_path_stats().pto_promotions == 1 && h.to_client.borrow().len() == 1);
            h.to_client.borrow_mut().clear();

            let rto_at = retry_now + us_to_ticks(&h.server, h.server.transport_info(s1).unwrap().rto_us);
            assert_eq!(h.server.next_deadline(), Some(rto_at));
            h.server.drive_step(rto_at - 1, BUDGET);
            assert!(h.to_client.borrow().is_empty());
            h.server.drive_step(rto_at, BUDGET);
            assert_eq!(h.to_client.borrow().len(), 1);

            h.now = rto_at;
            let mut got = Vec::new();
            for _ in 0..16 {
                h.step(1_000);
                got.extend_from_slice(&read_all_len(&mut h.client, c1));
                if got.len() == reply0.len() && h.server.transport_info(s1).unwrap().unacked == 0 { break; }
            }
            assert!(got == reply0 && h.server.transport_info(s1).unwrap().total_retrans >= 1);
        }

        // Part B: 1,024-flight OOM handoff + exact `base_tx`-anchored RTO + full recovery & regrad.
        {
            const PIPE_DEPTH: usize = FAST_PATH_MAX_PIPE_FLIGHT as usize;
            let cfg_1024 = |cfg: &mut NetworkConfig| {
                cfg.tcp.autocorking = false;
                cfg.tcp.connection.sack = true;
                cfg.tcp.connection.timestamps = true;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 200_000;
                cfg.tcp.connection.rto_min_us = 500_000;
                cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10;
                cfg.tcp.connection.send_capacity = 512 * 1024;
                cfg.tcp.connection.send_capacity_max = 512 * 1024;
                cfg.tcp.connection.receive_capacity = 512 * 1024;
                cfg.tcp.connection.receive_capacity_max = 512 * 1024;
                cfg.tcp.max_buffer_bytes = 8 * 1024 * 1024;
            };
            let mut h = FastPathHarness::builder().port(7050).build_with(cfg_1024, cfg_1024);
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            h.warm_cwnd(150 * 1024, false);
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            let make_rep = |k: usize| -> [u8; 64] {
                let mut m = [0u8; 64];
                m[0] = b'P';
                m[1..9].copy_from_slice(&(k as u64).to_le_bytes());
                for (j, b) in m[9..].iter_mut().enumerate() {
                    *b = ((k.wrapping_mul(37).wrapping_add(j)) & 0xff) as u8;
                }
                m
            };
            let base_tx = h.tick(1_000);
            let step_10us = us_to_ticks(&h.server, 10);
            let mut expected = Vec::with_capacity(PIPE_DEPTH * 64);
            for k in 0..PIPE_DEPTH {
                let m = make_rep(k);
                expected.extend_from_slice(&m);
                let tk = base_tx + (k as u64) * step_10us;
                assert_eq!(h.server.write_turn(h.s, &m, true, || tk).unwrap().0, 64);
            }
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), PIPE_DEPTH as u16);
            let _ = h.to_client.borrow_mut().pop_front().unwrap();
            h.now = base_tx + (PIPE_DEPTH as u64) * step_10us + us_to_ticks(&h.server, 1_000);
            h.client.drive_step(h.now, BUDGET);
            assert!(!h.to_server.borrow().is_empty());

            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            h.server.drive_step(h.now, BUDGET);
            assert!(h.server.is_fast_path_handoff_pending(cs) && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == PIPE_DEPTH as u16);
            {
                let fp = h.server.fast_path.as_ref().unwrap();
                let ring = fp.retx_ring.as_ref().unwrap();
                let flights: Vec<_> = ring.flights(&fp.conn_tx_fifo[cs as usize]).collect();
                assert_eq!(flights.len(), PIPE_DEPTH);
                for (k, s) in flights.iter().enumerate() {
                    assert_eq!((s.payload, s.tx_instant), (make_rep(k).as_slice(), base_tx + (k as u64) * step_10us));
                }
            }
            h.server.endpoint.leave_buffer_memory();
            h.to_server.borrow_mut().clear();
            let now = h.tick(2_000);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            let info = h.server.transport_info(h.s).unwrap();
            assert_eq!(info.unacked, PIPE_DEPTH as u32);
            let expected_rto = base_tx + us_to_ticks(&h.server, info.rto_us);
            let last_tx = base_tx + ((PIPE_DEPTH - 1) as u64) * step_10us;
            let srtt_ticks = us_to_ticks(&h.server, info.rtt_us.expect("sampled SRTT"));
            let pto_ticks = srtt_ticks
                .saturating_mul(2)
                .saturating_add(us_to_ticks(&h.server, h.server.config.tcp.connection.tlp_timer_margin_us));
            let expected_tlp = last_tx.saturating_add(pto_ticks).min(expected_rto);
            assert_eq!(h.server.next_deadline(), Some(expected_tlp));
            assert!(expected_tlp < expected_rto);
            h.now = expected_rto;
            let mut got = Vec::with_capacity(expected.len());
            for _ in 0..600 {
                h.server.drive_step(h.now, BUDGET);
                h.client.drive_step(h.now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if got.len() == expected.len() && h.server.transport_info(h.s).unwrap().unacked == 0 && h.server_fast_ok() {
                    break;
                }
                h.tick(5_000);
            }
            assert!(got == expected && h.server_fast_ok() && h.server.transport_info(h.s).unwrap().total_retrans >= 1);
        }

        // Part C: `sync_pending` drains fast-RX prefix then blocks cold `try_read_len` & `try_read_frames`.
        {
            let mut h = FastPathHarness::builder()
                .port(2118)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .build_with(|cfg| cfg.tcp.max_buffer_bytes = 256 * 1024, |cfg| cfg.tcp.max_buffer_bytes = 256 * 1024);
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let core_c = h.client.fast_path.as_ref().unwrap().native_to_core[h.c.slot].core_slot;
            for i in 0..32u8 {
                if h.client.endpoint.fast_path_slot_hot(core_c).is_some_and(|hot| hot.fast_ok()) { break; }
                let now = h.tick(100);
                let _ = h.client.write_turn(h.c, &[b'a', i], true, || now);
                h.client.drive_step(now, BUDGET);
                h.server.drive_step(now, BUDGET);
                let _ = h.read_server_str();
                let _ = h.server.write_turn(h.s, b"ok-reply", true, || now);
                h.server.drive_step(now, BUDGET);
                h.client.drive_step(now, BUDGET);
                let _ = h.read_client_str();
            }
            let now = h.tick(100);
            let _ = h.client.write_turn(h.c, b"in-flight-client-req", true, || now);
            h.client.drive_step(now, BUDGET);
            h.to_server.borrow_mut().clear();

            let prefix = b"fast-rx-prefix-before-park";
            let _ = h.server.write_turn(h.s, prefix, true, || now);
            h.server.drive_step(now, BUDGET);
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            assert!(h.client.has_fast_path_rx_slot(h.c.slot));

            h.client.endpoint.set_embedding_charge(256 * 1024);
            assert!(!h.client.sync_conn_fast_state_to_cold_at(core_c, now).unwrap());
            assert!(h.client.endpoint.fast_path_slot_sync_pending(core_c));

            let mut rbuf = [0u8; 64];
            assert_eq!(h.client.try_read_len(h.c, &mut rbuf[..10]).unwrap(), 10);
            assert_eq!(&rbuf[..10], &prefix[..10]);
            let mut fbuf: [Option<RxFrame>; 4] = [None, None, None, None];
            let crate::ReadFramesOutcome::Data { frames, bytes, .. } = h.client.try_read_frames(h.c, &mut fbuf).unwrap() else {
                panic!("expected fast-RX frame");
            };
            assert_eq!((frames, bytes, fbuf[0].take().unwrap().as_slice()), (1, prefix.len() - 10, &prefix[10..]));
            assert!(matches!(h.client.try_read_len(h.c, &mut rbuf), Err(Error::WouldBlock(BlockReason::Receive))));
            assert!(h.client.connections[h.c.slot].value.as_ref().unwrap().read_waiting);
            assert_eq!(h.client.connections[h.c.slot].value.as_ref().unwrap().pending_events & READABLE, 0);
            assert!(matches!(h.client.try_read_frames(h.c, &mut fbuf), Err(Error::WouldBlock(BlockReason::Receive))));

            h.client.endpoint.set_embedding_charge(0);
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            assert!(!h.client.endpoint.fast_path_slot_sync_pending(core_c));
            let _ = h.server.write_turn(h.s, b"post-handoff-tail-data", true, || now);
            h.server.drive_step(now, BUDGET);
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"post-handoff-tail-data");
        }
    }

    #[test]
    fn bug_a_unsent_tx_cold_spill_fifo_and_gate_tg() {
        // Part A: With no room to spill, the slot holds the tail until the peer ACKs.
        {
            let mut h = FastPathHarness::builder().connect(false).build_with(
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 0; },
                |cfg| {
                    cfg.tcp.autocorking = false;
                    cfg.tcp.connection.send_capacity = 16_384;
                    cfg.tcp.connection.send_capacity_min = 4_096;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.server.endpoint.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(4_096))).unwrap();
            let (c, s) = h.connect_extra();
            (h.c, h.s) = (c, s);
            let (core, cs) = (h.server_core(), h.server_core_slot());
            assert_eq!(h.server.endpoint.write(core, b"p").unwrap(), 1);
            h.server.push_step(h.s, h.now);
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"p");
            h.step(250_000);
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            h.to_client.borrow_mut().clear();

            const FLIGHT_BYTES: usize = 4_095;
            let (mut expected, mut rem, mut ci) = (Vec::new(), FLIGHT_BYTES, 0usize);
            while rem > 0 {
                let len = rem.min(256);
                let pkt = make_pattern(len, 1, 0x10 + ci);
                expected.extend_from_slice(&pkt);
                assert_eq!(h.server.write_turn(h.s, &pkt, true, || h.now).unwrap().0, len);
                rem -= len;
                ci += 1;
            }
            for i in 0u8..5 {
                let msg = [0x90 + i; 17];
                expected.extend_from_slice(&msg);
                assert_eq!(h.server.try_write(h.s, &msg, WriteOptions::default()).unwrap().accepted, 17);
            }
            assert!(h.server.endpoint.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
            let mut store = h.server.endpoint.tx_store_mut();
            let (pad, _) = store.append_to_tail_and_dup(b"p");
            store.release_drop(pad);
            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base / 2, base, base);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            let now = h.tick(5_000_000);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.fast_path_state_unsynced(cs) && h.server.is_fast_path_handoff_pending(cs));
            assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 85);
            let fp = h.server.fast_path.as_ref().unwrap();
            let (slot, len) = fp.held_tx_slot(cs).unwrap();
            assert_eq!(&fp.pending_tx_bufs[slot][..len], &expected[FLIGHT_BYTES..]);
            assert_eq!(fp.conn_unsent_tx_len(cs), 0);
            assert!(matches!(h.server.try_write(h.s, b"after-spill", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));

            let now = h.tick(1_000);
            while !h.to_client.borrow().is_empty() {
                h.client.drive_step(now, BUDGET);
            }
            let mut got = h.read_client_str();
            assert_eq!(got, expected[..FLIGHT_BYTES]);
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            expected.extend_from_slice(b"after-spill");
            assert_eq!(h.server.try_write(h.s, b"after-spill", WriteOptions::default()).unwrap().accepted, 11);
            for _ in 0..24 {
                h.step(1_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() >= expected.len() { break; }
            }
            assert_eq!(got, expected);
        }

        // Part B & C (Bug-A Case B & Case C + Gate T-G): `[flight || chunk || tail]` FIFO & Gate T-G.
        for refuse_flight_sync in [true, false] {
            let chunk_sz = if refuse_flight_sync { 4_096 } else { 8_192 };
            let mut h = FastPathHarness::builder().connect(false).burst(false).server_burst(true).port(if refuse_flight_sync { 7100 } else { 7101 }).build_with(
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 2_400;
                    cfg.tcp.connection.receive_capacity_min = 2_400;
                    cfg.tcp.connection.receive_capacity_max = 2_400;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.autocorking = false;
                    cfg.tcp.connection.send_capacity = 16_384;
                    cfg.tcp.connection.send_capacity_min = 4_096;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
            );
            h.server.endpoint.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(chunk_sz))).unwrap();
            let pairs = h.connect_n(if refuse_flight_sync { 2 } else { 1 }, false);
            (h.c, h.s) = pairs[0];
            let (core1, cs1) = (h.server_core(), h.server_core_slot());
            if refuse_flight_sync {
                let core2 = h.server.connections[pairs[1].1.slot()].value.as_ref().unwrap().core;
                assert!(h.server.sync_fast_path_conn_to_cold(core2));
                assert!(h.server.sync_fast_path_conn_to_cold(core1));
                assert_eq!(h.server.endpoint.write(core2, &[0xEEu8; 4_096]).unwrap(), 4_096);
                assert_eq!(h.server.endpoint.write(core1, b"p").unwrap(), 1);
                h.server.push_step(h.s, h.now);
                h.pump_server_to_client(b"p", 10, 1_000);
                h.step(250_000);
            } else {
                for plen in [1_448usize, 1_448, 1_448, 1_448, 1_377] {
                    assert!(h.server.sync_fast_path_conn_to_cold(core1));
                    assert_eq!(h.server.endpoint.write(core1, &vec![0x55u8; plen]).unwrap(), plen);
                    h.pump_server_to_client(&vec![0x55u8; plen], 12, 1_000);
                    h.step(10_000);
                }
            }
            h.graduate_adaptive_ack();
            h.to_client.borrow_mut().clear();

            let mss = usize::from(h.server.endpoint.fast_path_slot_hot(cs1).unwrap().mss);
            let mut expected = Vec::new();
            // For a refusal *after* sync, fit the flights in the existing ledger and
            // use the last 1,023 octets of the chunk, leaving none for the unsent data.
            let flights = if refuse_flight_sync { 32u8 } else { 16 };
            for seg in 0..flights {
                let len = 1024 / usize::from(flights) - usize::from(seg + 1 == flights);
                let pkt = make_pattern(len, 3, usize::from(0x10u8 + seg));
                expected.extend_from_slice(&pkt);
                assert_eq!(h.server.write_turn(h.s, &pkt, true, || h.now).unwrap().0, len);
            }
            assert_eq!(h.server.endpoint.fast_path_slot_hot(cs1).unwrap().flight_bytes(), 1_023);
            let (chunk, tail) = (make_pattern(mss, 1, 0x40), make_pattern(200, 1, 0xA0));
            expected.extend_from_slice(&chunk);
            expected.extend_from_slice(&tail);
            assert_eq!(h.server.try_write(h.s, &chunk, WriteOptions::default()).unwrap().accepted, chunk.len());
            assert_eq!(h.server.try_write(h.s, &tail, WriteOptions::default()).unwrap().accepted, tail.len());
            let buffered = h.server.send_progress(h.s).unwrap();
            assert_eq!(buffered.queued_end - buffered.acknowledged, expected.len() as u64);
            let fp = h.server.fast_path.as_ref().unwrap();
            let slot = fp.pending_tx_slot_for_core(cs1).unwrap();
            let len = usize::from(fp.pending_tx_meta[slot].len);
            assert_eq!(&fp.pending_tx_bufs[slot][..len], &expected[1_023..]);
            assert_eq!(fp.conn_unsent_tx_len(cs1), 0);

            if !refuse_flight_sync {
                assert!(h.server.endpoint.fast_path_open_tx_tail::<()>(|| unreachable!()).is_ok());
                let mut store = h.server.endpoint.tx_store_mut();
                let (pad, _) = store.append_to_tail_and_dup(&vec![0; chunk_sz - 1_023]);
                store.release_drop(pad);
            }
            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base / 2, base, base + chunk.len() + tail.len());
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            // B stops at the flights. C gets as far as copying the slot, is refused one segment,
            // spills the slot into one heap chunk, and immediately drains the prefix that fits in
            // the remaining send space before parking the suffix.
            let refused = refuse::during(|n| n == 1_448, || {
                assert!(!h.server.sync_conn_fast_state_to_cold_with_reason(cs1, h.now, FastPathExitReason::TxFallback).unwrap());
            });
            assert_eq!(refused, usize::from(!refuse_flight_sync));
            assert_eq!(h.server.endpoint.fast_path_slot_sync_pending(cs1), refuse_flight_sync);
            let check_spill = |h: &FastPathHarness, prefix: usize| {
                let fp = h.server.fast_path.as_ref().unwrap();
                let stack = h.server.endpoint.send_progress(core1).unwrap();
                let suffix = &expected[1_023 + prefix..];
                assert_eq!(stack.queued_end - stack.acknowledged, (1_023 + prefix) as u64);
                assert_eq!(h.server.endpoint.transport_info(core1).unwrap().notsent_bytes, prefix);
                assert!(h.server.is_fast_path_handoff_pending(cs1));
                assert!(!fp.has_tx_slot(cs1));
                assert_eq!(fp.conn_unsent_tx_len(cs1), suffix.len());
                let spans = &fp.conn_unsent_tx[cs1 as usize].spans;
                assert_eq!(spans.len(), 1);
                assert_eq!(spans[0].offset as usize, prefix);
                assert_eq!(spans[0].bytes(h.server.endpoint.tx_store()), suffix);
                assert_eq!(h.server.send_progress(h.s).unwrap(), buffered);
            };
            // With the flights in the stack, a reference to the spill immediately fills the remaining send space.
            let prefix = if refuse_flight_sync { 0 } else {
                let info = h.server.endpoint.transport_info(core1).unwrap();
                assert_eq!(info.send_used, info.send_space);
                assert!((1..chunk.len()).contains(&info.notsent_bytes));
                info.notsent_bytes
            };
            check_spill(&h, prefix);
            let refused = refuse::during(|n| n == 1_448, || {
                let pr = h.server.push(h.s, h.now).unwrap();
                assert!(pr.tx_blocked && pr.more_work && h.server.is_fast_path_handoff_pending(cs1));
            });
            assert_eq!(refused, 0);
            check_spill(&h, prefix);
            if refuse_flight_sync {
                assert!(h.server.endpoint.fast_path_conn_state(core1).unwrap().sync_pending);
            } else {
                assert_eq!((h.server.endpoint.fast_path_active_count(), h.server.endpoint.fast_path_sync_pending_count()), (0, 0));
                assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            }
            assert!(matches!(h.server.try_write(h.s, b"NEW", WriteOptions::default()), Err(Error::WouldBlock(BlockReason::SendBuffer))));
            check_spill(&h, prefix);

            let mut got = Vec::new();
            if refuse_flight_sync {
                h.server.abort(pairs[1].1).unwrap();
                let now = h.tick(1_000);
                h.server.drive_step(now, BUDGET);
                assert!(!h.server.endpoint.fast_path_conn_state(core1).unwrap().sync_pending);
                assert!(!h.server.is_fast_path_handoff_pending(cs1));
                assert_eq!(h.server.endpoint.send_progress(core1).unwrap(), buffered);
            } else {
                for _ in 0..8 {
                    let now = h.tick(1_000);
                    h.client.drive_step(now, BUDGET);
                    got.extend_from_slice(&h.read_client_str());
                    if got.len() == 1_023 { break; }
                }
                assert_eq!(got, expected[..1_023]);
                for _ in 0..4 {
                    let now = h.tick(1_000);
                    h.server.drive_step(now, BUDGET);
                    if !h.server.is_fast_path_handoff_pending(cs1) { break; }
                }
                assert!(!h.server.is_fast_path_handoff_pending(cs1));
                assert_eq!(h.server.endpoint.send_progress(core1).unwrap().queued_end, buffered.queued_end);
                expected.extend_from_slice(b"NEW");
                assert_eq!(h.server.try_write(h.s, b"NEW", WriteOptions::default()).unwrap().accepted, 3);
            }
            for _ in 0..80 {
                h.step(2_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() >= expected.len() { break; }
            }
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn bug_c_quiesce_autonomous_rearm_and_residual_guards() {
        // Part A: SACK demote -> quiesce -> cumulative ACK autonomously re-arms -> autocorked write_turn flushes.
        {
            let cfg_c = |cfg: &mut NetworkConfig| {
                cfg.tcp.autocorking = true;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 0;
            };
            let mut h = FastPathHarness::builder()
                .port(7102)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .build_with(cfg_c, cfg_c);
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            h.to_client.borrow_mut().clear();

            let (seg1, seg2) = (vec![0x31u8; 400], vec![0x32u8; 400]);
            let mut expected = [seg1.as_slice(), seg2.as_slice()].concat();
            assert_eq!(h.server.write_turn(h.s, &seg1, true, || h.now).unwrap().0, 400);
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.write_turn(h.s, &seg2, true, || now).unwrap().0, 400);
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.to_client.borrow().len(), 2);

            let _ = h.to_client.borrow_mut().pop_front().unwrap();
            h.step(1_000);
            assert_eq!((h.server.endpoint.fast_path_active_count(), h.server.fast_path_drive_mode), (0, crate::FAST_PATH_DRIVE_QUIESCED));

            let mut got = Vec::new();
            for _ in 0..40 {
                let now = h.tick(20_000);
                h.server.drive_step(now, BUDGET);
                h.client.drive_step(now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if got.len() == 800 && !h.to_server.borrow().is_empty() { break; }
            }
            assert!(got == expected && h.server.fast_path_drive_mode == crate::FAST_PATH_DRIVE_QUIESCED);

            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(h.server_fast_ok() && h.server.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE);

            let (w1, w2) = (b"post-rearm-msg-one-payload-bytes", b"post-rearm-msg-two-autocorked-bytes");
            expected.extend_from_slice(w1);
            expected.extend_from_slice(w2);
            assert_eq!(h.server.write_turn(h.s, w1, true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
            let rep2 = h.server.write_turn(h.s, w2, true, || now).unwrap().1.unwrap().1.unwrap();
            assert!(rep2.transmitted == 0 && rep2.more_work && h.server.fast_path.as_ref().unwrap().pending_tx_live == 1);

            let now = h.tick(1_000);
            let drep = h.server.drive(now, BUDGET).unwrap();
            assert!(h.server.fast_path.as_ref().unwrap().pending_tx_live == 0 && drep.transmitted >= 1);
            if !drep.more_work {
                assert!(!h.server.work_pending() && h.server.next_deadline() == h.server.timer_deadline());
            }
            for _ in 0..20 {
                h.step(1_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() >= expected.len() { break; }
            }
            assert_eq!(got, expected);
        }

        // Part B: Cold-read re-arm, buffered `try_write` re-arm, `conn_unsent_tx` drain, residual guards.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 0; },
            );
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let (core, cs) = (h.server_core(), h.server_core_slot());
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            h.client.write_turn(h.c, b"q", true, || h.now).unwrap();
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_QUIESCED);
            assert_eq!(h.read_server_str(), b"q");
            assert!(h.server_fast_ok() && h.server.fast_path_drive_mode == crate::FAST_PATH_DRIVE_ACTIVE);

            h.server.fast_path.as_deref_mut().unwrap().egress_valid = false;
            h.server.fast_path_drive_mode = crate::FAST_PATH_DRIVE_QUIESCED;
            let msg_a = b"buffered-try-write-after-autonomous-rearm";
            assert_eq!(h.server.try_write(h.s, msg_a, WriteOptions::default()).unwrap().accepted, msg_a.len());
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            h.pump_server_to_client(msg_a, 20, 1_000);

            let msg_b = make_pattern(3_000, 7, 1);
            assert_eq!(h.server.try_write(h.s, &msg_b, WriteOptions::default()).unwrap().accepted, msg_b.len());
            assert!(h.server.fast_path.as_ref().unwrap().conn_has_unsent_tx(cs));
            h.server.endpoint.fast_path_invalidate_all();
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.fast_path.as_ref().unwrap().conn_has_unsent_tx(cs));
            h.pump_server_to_client(&msg_b, 40, 1_000);

            // Residual guards in `maybe_quiesce_fast_path_drive()`.
            h.server.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.egress_valid = true;
                fp.active_fast_rx_count = 1;
            }
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.active_fast_rx_count = 0;
                fp.burst_immediate_ack_mask = 1;
                fp.burst_replied_mask = 0;
            }
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.burst_immediate_ack_mask = 0;
                fp.mark_handoff_pending(cs, false, false);
            }
            h.server.maybe_quiesce_fast_path_drive();
            assert_eq!(h.server.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
            let _ = h.server.fast_path.as_deref_mut().unwrap().clear_handoff_pending(cs);
            h.server.maybe_quiesce_fast_path_drive();
            assert!(h.server.fast_path_drive_mode == crate::FAST_PATH_DRIVE_QUIESCED && !h.server.fast_path.as_ref().unwrap().egress_valid);
        }
    }

    #[test]
    fn rxlife_drive_modes_and_forced_inactive_parked_slot_byte_exact() {
        #[derive(Clone, Copy)]
        struct RxTcp { t: usize, doff: usize, payload: usize, len: usize, seq: u32, ack: u32, dst_port: u16, flags: u8 }
        fn parse(f: &[u8]) -> Option<RxTcp> {
            if f.len() < 54 || f[12..14] != [0x08, 0x00] || f[14] != 0x45 || f[23] != 6 { return None; }
            let end = 14 + usize::from(u16::from_be_bytes([f[16], f[17]]));
            let doff = usize::from(f[46] >> 4) * 4;
            let payload = 34 + doff;
            (end <= f.len() && payload <= end).then(|| RxTcp {
                t: 34, doff, payload, len: end - payload,
                seq: u32::from_be_bytes(f[38..42].try_into().unwrap()),
                ack: u32::from_be_bytes(f[42..46].try_into().unwrap()),
                dst_port: u16::from_be_bytes([f[36], f[37]]), flags: f[47],
            })
        }
        fn build(tpl: &[u8], seq: u32, payload: &[u8], extra: &[u8]) -> Vec<u8> {
            let v = parse(tpl).unwrap();
            let mut f = tpl[..v.payload].to_vec();
            f.extend_from_slice(extra);
            f[v.t + 12] = (((v.doff + extra.len()) / 4) as u8) << 4 | (f[v.t + 12] & 0x0f);
            f[v.t + 4..v.t + 8].copy_from_slice(&seq.to_be_bytes());
            f[v.t + 13] &= !0x07;
            f.extend_from_slice(payload);
            let ip_len = (f.len() - 14) as u16;
            f[16..18].copy_from_slice(&ip_len.to_be_bytes());
            f[24..26].fill(0);
            let ip_csum = ipv4_header_checksum_20b(f[14..34].try_into().unwrap());
            f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
            let addrs = ntcp::IpMetadata {
                source: IpAddr::from(<[u8; 4]>::try_from(&f[26..30]).unwrap()),
                destination: IpAddr::from(<[u8; 4]>::try_from(&f[30..34]).unwrap()),
            };
            f[v.t + 16..v.t + 18].fill(0);
            let csum = ntcp::wire::checksum(addrs, &f[v.t..]).unwrap();
            f[v.t + 16..v.t + 18].copy_from_slice(&csum.to_be_bytes());
            if f.len() < 60 { f.resize(60, 0); }
            f
        }
        fn dsack(ack: u32) -> Vec<u8> {
            let mut o = vec![1, 1, 5, 10];
            o.extend_from_slice(&ack.wrapping_sub(16).to_be_bytes());
            o.extend_from_slice(&ack.to_be_bytes());
            o
        }
        fn client_hot(h: &FastPathHarness) -> Option<ntcp::HotFastPathConn> {
            let cs = h.client.fast_path.as_ref()?.native_to_core[h.c.slot].core_slot;
            h.client.endpoint.fast_path_slot_hot(cs).copied().filter(|hot| hot.fast_ok())
        }
        struct Fx { h: FastPathHarness, core: u32, base: u32, g_off: usize, hot0: ntcp::HotFastPathConn, tpl: Vec<u8>, s_sent: Vec<u8>, c_recv: Vec<u8>, run_frames: usize }
        fn setup(extra: u32) -> Fx {
            let mut h = FastPathHarness::builder()
                .port(2117)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .client_rx_truesize(2048)
                .server_rx_truesize(2048)
                .build();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let port = h.client.connection_info(h.c).unwrap().local.port();
            let core = h.client.fast_path.as_ref().unwrap().native_to_core[h.c.slot].core_slot;
            let (mut s_sent, mut c_recv, mut base, mut tpl) = (Vec::new(), Vec::new(), None, None);
            let write_srv = |h: &mut FastPathHarness, s_sent: &mut Vec<u8>, data: &[u8]| {
                let mut off = 0;
                while off < data.len() {
                    let n = h.server.write_turn(h.s, &data[off..], true, || h.now).unwrap().0;
                    s_sent.extend_from_slice(&data[off..off + n]);
                    off += n;
                }
            };
            let scan = |q: &Queue, base: &mut Option<u32>, tpl: &mut Option<Vec<u8>>, s_sent: &[u8]| {
                for f in q.borrow().iter() {
                    let Some(v) = parse(f) else { continue };
                    if v.dst_port != port || v.flags & 0x02 != 0 { continue; }
                    *tpl = Some(f.clone());
                    if v.len != 0 {
                        let b = *base.get_or_insert(v.seq);
                        let off = v.seq.wrapping_sub(b) as usize;
                        assert_eq!(&f[v.payload..v.payload + v.len], &s_sent[off..off + v.len]);
                    }
                }
            };
            for i in 0..200u32 {
                if client_hot(&h).is_some() && i > 2 { break; }
                let now = h.tick(50);
                let _ = h.client.write_turn(h.c, &[b'R', i as u8], true, || now);
                h.client.drive_step(now, BUDGET);
                h.server.drive_step(now, BUDGET);
                let _ = h.read_server_str();
                write_srv(&mut h, &mut s_sent, &make_pattern(1448, 7, (i * 131) as usize));
                h.server.drive_step(now, BUDGET);
                scan(&h.to_client, &mut base, &mut tpl, &s_sent);
                h.client.drive_step(now, BUDGET);
                c_recv.extend_from_slice(&h.read_client_str());
                h.server.drive_step(now, BUDGET);
            }
            let base = base.unwrap();
            write_srv(&mut h, &mut s_sent, &make_pattern(1400, 3, 1));
            h.server.drive_step(h.now, BUDGET);
            for f in h.to_client.borrow_mut().iter_mut() {
                if let Some(v) = parse(f) && v.dst_port == port && v.len != 0 && v.doff == 32 {
                    let p = f[v.payload..v.payload + v.len].to_vec();
                    *f = build(f, v.seq, &p, &dsack(v.ack));
                }
            }
            scan(&h.to_client, &mut Some(base), &mut tpl, &s_sent);
            let now = h.tick(50);
            h.client.drive_step(now, BUDGET);
            c_recv.extend_from_slice(&h.read_client_str());
            h.server.drive_step(now, BUDGET);
            h.client.drive_step(now, BUDGET);
            assert!(client_hot(&h).is_some());
            let g_off = c_recv.len();

            for i in 0..extra {
                let now = h.tick(50);
                let _ = h.client.write_turn(h.c, &[b'S', i as u8], true, || now);
                h.client.drive_step(now, BUDGET);
                h.to_server.borrow_mut().clear();
                write_srv(&mut h, &mut s_sent, &make_pattern(1448, 5, (i * 77 + 9) as usize));
                h.server.drive_step(now, BUDGET);
                scan(&h.to_client, &mut Some(base), &mut tpl, &s_sent);
                h.client.drive_step(now, BUDGET);
                c_recv.extend_from_slice(&h.read_client_str());
                h.to_server.borrow_mut().clear();
            }
            let hot0 = client_hot(&h).unwrap();
            assert_eq!(hot0.rcv_nxt, base.wrapping_add(c_recv.len() as u32));
            let now = h.tick(50);
            let _ = h.client.write_turn(h.c, b"Q-lost-request!!", true, || now);
            h.client.drive_step(now, BUDGET);
            h.to_server.borrow_mut().clear();
            assert!(h.client.endpoint.fast_path_slot_hot(core).is_some_and(|hot| hot.fast_ok() && hot.has_flight()));
            write_srv(&mut h, &mut s_sent, &make_pattern(3 * 1448, 13, 5));
            h.server.drive_step(now, BUDGET);
            scan(&h.to_client, &mut Some(base), &mut tpl, &s_sent);
            let run_frames = h.to_client.borrow().len();
            assert!(run_frames >= 3);
            Fx { h, core, base, g_off, hot0, tpl: tpl.unwrap(), s_sent, c_recv, run_frames }
        }
        fn verify_retx(fx: &mut Fx) {
            let h0_off = fx.hot0.rcv_nxt.wrapping_sub(fx.base) as usize;
            let mut retx = vec![(fx.g_off, 1448), (fx.g_off + 1448, 1448)];
            for back in [2usize, 1] {
                if h0_off >= back * 1448 { retx.push((h0_off - back * 1448, 1448)); }
            }
            retx.push((h0_off.saturating_sub(700), 1448));
            for k in 0..3 { retx.push((h0_off + k * 1448, 1448)); }
            for (o, l) in retx {
                if o >= fx.s_sent.len() { continue; }
                let l = l.min(fx.s_sent.len() - o);
                fx.h.to_client.borrow_mut().push_back(build(&fx.tpl, fx.base.wrapping_add(o as u32), &fx.s_sent[o..o + l], &[]));
                let now = fx.h.tick(50);
                fx.h.client.drive_step(now, BUDGET);
                fx.c_recv.extend_from_slice(&fx.h.read_client_str());
                assert_eq!(fx.c_recv.as_slice(), &fx.s_sent[..fx.c_recv.len()]);
            }
            assert!(fx.c_recv == fx.s_sent && fx.h.client.endpoint.drop_counts()[ntcp::DropReason::FastPathRxRewind] == 0);
        }

        for extra in [0u32, 1, 3, 5] {
            for mode in [crate::FAST_PATH_DRIVE_ACTIVE, crate::FAST_PATH_DRIVE_QUIESCED] {
                let mut fx = setup(extra);
                let now = fx.h.tick(50);
                fx.h.client.fast_path_drive_mode = mode;
                fx.h.client.drive_step(now, BUDGET);
                assert_eq!(fx.h.client.fast_path_drive_mode, crate::FAST_PATH_DRIVE_ACTIVE);
                fx.c_recv.extend_from_slice(&fx.h.read_client_str());
                verify_retx(&mut fx);
            }
            {
                let mut fx = setup(extra);
                let now = fx.h.tick(50);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_QUIESCED;
                let (mut rw, mut rep) = (0, crate::DriveReport::default());
                fx.h.client.drive_rx_burst(now, 64, &mut rw, &mut rep).unwrap();
                assert!(!fx.h.client.endpoint.fast_path_slot_sync_pending(fx.core));
                assert_eq!(fx.h.client.endpoint.drop_counts()[ntcp::DropReason::FastPathSyncPending], 0);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
                fx.c_recv.extend_from_slice(&fx.h.read_client_str());
                verify_retx(&mut fx);
            }
            {
                let mut fx = setup(extra);
                let pre = fx.c_recv.len();
                let now = fx.h.tick(50);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_INACTIVE;
                let (mut rw, mut rep) = (0, crate::DriveReport::default());
                fx.h.client.drive_rx_burst(now, 64, &mut rw, &mut rep).unwrap();
                assert!(fx.h.client.endpoint.fast_path_slot_sync_pending(fx.core));
                assert_eq!(fx.h.client.endpoint.drop_counts()[ntcp::DropReason::FastPathSyncPending], fx.run_frames as u64);
                let mut tmp = [0u8; 64];
                assert!(matches!(fx.h.client.try_read_len(fx.h.c, &mut tmp), Err(Error::WouldBlock(BlockReason::Receive))));
                assert_eq!(fx.c_recv.len(), pre);
                fx.h.client.fast_path_drive_mode = crate::FAST_PATH_DRIVE_ACTIVE;
                verify_retx(&mut fx);
            }
        }
    }

    // =========================================================================
    // 4. TX Coalescing, Autocorking, Flush Batching, Audit #270, Copybreak #341
    // =========================================================================

    #[test]
    fn fast_tx_coalescing_fallbacks_cold_rx_isolation_and_pool_saturation() {
        // Part A: `WouldBlock` & `IdleRestart` cold fallbacks at flush time lose zero bytes.
        for idle_fallback in [false, true] {
            let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.autocorking = true, true, 7205);
            let mut exp = Vec::new();
            for i in 0u8..8 {
                let m = [0x30 + i; 17];
                exp.extend_from_slice(&m);
                assert_eq!(h.server.write_turn(h.s, &m, true, || h.now).unwrap().0, 17);
            }
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 1);
            if idle_fallback {
                let now = h.tick(5_000_000);
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::IdleRestart), 1);
            } else {
                h.server_stats.fast_path_tx_block_remaining.set(1);
                let now = h.tick(500);
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.server.fast_path_stats().tx_ring_would_block, 1);
            }
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
            h.pump_server_to_client(&exp, 80, 10_000);
        }

        // Part B: Cold RX readable (2,501 B) with unsynced fast-TX & `pending_tx` (both read APIs).
        for use_frames in [false, true] {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 0; },
            );
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let (core, cs) = (h.server_core(), h.server_core_slot());
            let req = make_pattern(2_501, 31, 7);
            let now = h.tick(500);
            h.client.write_turn(h.c, &req, true, || now).unwrap();
            h.client.drive_step(now, BUDGET);
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.transport_info(h.s).unwrap().receive_used, 2_501);

            h.server.set_fast_path_active(true);
            {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                let hot_nxt = h.server.endpoint.fast_path_slot_hot(cs).unwrap().snd_nxt;
                let _ = fp.retx_ring.get_or_init().unwrap().alloc_slot_for_conn(
                    &mut fp.conn_tx_fifo[cs as usize], cs, now, hot_nxt, hot_nxt.wrapping_add(4), b"flgt",
                );
                let br = b"buffered-reply-before-cold-read";
                fp.store_pending_tx_slot(0, h.s, cs, br, FAST_PATH_RETX_SLOT_BYTES, now);
            }
            assert!(h.server.fast_path_state_unsynced(cs));
            let got = if use_frames { read_all_frames(&mut h.server, h.s) } else { h.read_server_str() };
            assert!(got == req && h.server.fast_path.as_ref().unwrap().pending_tx_live == 1);
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path.as_ref().unwrap().pending_tx_live, 0);
        }

        // Part C: Multi-conn pool saturation across `FAST_PATH_PENDING_TX_SLOTS + 4` conns + `close()`.
        {
            const N: usize = FAST_PATH_PENDING_TX_SLOTS + 4;
            const ROUNDS: usize = 6;
            let cfg_n = |cfg: &mut NetworkConfig| {
                cfg.tcp.max_connections = 256;
                cfg.tcp.autocorking = true;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 0;
            };
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7001)
                .server_completion(TxCompletion::NextPoll)
                .build_with(cfg_n, cfg_n);
            let pairs = h.connect_n(N, true);
            h.to_client.borrow_mut().clear();

            let mut expected: Vec<Vec<u8>> = (0..N).map(|_| Vec::with_capacity(ROUNDS * 68)).collect();
            for round in 0..ROUNDS {
                for (idx, &(_, s)) in pairs.iter().enumerate() {
                    let now = h.tick(1);
                    let mut msg = make_pattern(68, 1, idx * 17 + round * 31);
                    msg[0] = idx as u8;
                    msg[1] = round as u8;
                    expected[idx].extend_from_slice(&msg);
                    assert_eq!(h.server.write_turn(s, &msg, true, || now).unwrap().0, 68);
                }
            }
            assert_eq!(usize::from(h.server.fast_path.as_ref().unwrap().pending_tx_live), FAST_PATH_PENDING_TX_SLOTS);
            let mut got: Vec<Vec<u8>> = (0..N).map(|_| Vec::new()).collect();
            for _ in 0..40 {
                h.step(200);
                for (idx, &(c, _)) in pairs.iter().enumerate() {
                    got[idx].extend_from_slice(&read_all_len(&mut h.client, c));
                }
                if got == expected { break; }
            }
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn transparent_mux_xylem_nagle_sw_csum_and_nextpoll_autocorking() {
        // Part A: Unmodified mux pattern (`drive` + `drain_record_events` + `readiness` + `write_turn`).
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 40_000; },
            );
            let key = RecordKey { index: 7, generation: 3 };
            h.server.bind_record(h.s, key).unwrap();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let (mut exp_rx, mut exp_tx) = (h.server.stack_counters().received, h.server.stack_counters().transmitted);

            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"GET warmup", true, || now).unwrap();
            let r0 = h.server.drive(now, BUDGET).unwrap();
            exp_rx += r0.received as u64;
            exp_tx += r0.transmitted as u64;
            assert_eq!(h.read_server_str(), b"GET warmup");
            exp_tx += h.server.write_turn(h.s, b"VAL warmup", true, || now).unwrap().1.unwrap().1.unwrap().transmitted as u64;
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"VAL warmup");
            assert!(h.server.fast_path_active() && h.server_fast_ok());

            let (prom0, stg0) = (h.server_stats.rx_promote_calls.get(), h.server_stats.tx_staged_calls.get());
            let mut ev = [Event::<crate::RecordTarget>::NetworkStopped; 8];
            for round in 0u8..10 {
                let (req, rep) = (format!("GET key-{round:02}"), format!("VAL val-{round:02}"));
                assert_eq!(h.client.write_turn(h.c, req.as_bytes(), true, || h.now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
                let now = h.tick(1_000);
                let rel0 = h.server_stats.rx_release_calls.get();
                let drep = h.server.drive(now, BUDGET).unwrap();
                exp_rx += drep.received as u64;
                exp_tx += drep.transmitted as u64;
                let drained = h.server.drain_record_events(&mut ev);
                assert!(ev[..drained.written].iter().any(|e| matches!(e, Event::Readable(crate::RecordTarget::Bound(k)) if *k == key)));
                let w0 = h.to_client.borrow().len();
                assert_eq!(h.server.readiness(h.s).unwrap(), Readiness { readable: true, writable: true, read_closed: false, closed: false });
                assert_eq!(h.to_client.borrow().len(), w0);
                assert_eq!(h.read_server_str(), req.as_bytes());
                assert_eq!((h.server_stats.rx_release_calls.get(), h.server.fast_path.as_ref().unwrap().active_rx_burst_len), (rel0 + 1, 0));
                let pr = h.server.write_turn(h.s, rep.as_bytes(), true, || now).unwrap().1.unwrap().1.unwrap();
                assert_eq!((pr.transmitted, pr.tx_blocked, pr.more, pr.more_work), (1, false, false, false));
                exp_tx += pr.transmitted as u64;
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
                assert_eq!(h.read_client_str(), rep.as_bytes());
            }
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.server_stats.tx_staged_calls.get()), (prom0, stg0 + 10));
            assert_eq!((h.server.stack_counters().received, h.server.stack_counters().transmitted), (exp_rx, exp_tx));
        }

        // Part B: Unmodified xylem pattern on `NextPoll` (autocorking + zero TX on try_write/readiness/close).
        {
            let mut h = FastPathHarness::graduated(|_| {}, |cfg| cfg.tcp.connection.delayed_ack_us = 40_000, true, 8080);
            let base = h.server.send_progress(h.s).unwrap().queued_end;
            let w1 = h.server.try_write(h.s, &[0x11u8; 32], WriteOptions::default()).unwrap();
            assert!(w1.range == TxStreamRange { start: base, end: base + 32 } && h.to_client.borrow().is_empty());
            let _ = h.server.readiness(h.s).unwrap();
            let mut tmp = [0u8; 16];
            assert!(matches!(h.server.try_read(h.s, &mut tmp), Err(Error::WouldBlock(BlockReason::Receive))));
            assert!(h.to_client.borrow().is_empty());

            let p1 = h.server.push(h.s, h.now).unwrap();
            assert_eq!((p1.transmitted, p1.more_work, h.to_client.borrow().len()), (1, false, 1));
            for b in [0x22u8, 0x33] {
                h.server.write_whole(h.s, &[b; 32], WriteOptions::default());
                let p = h.server.push(h.s, h.now).unwrap();
                assert_eq!((p.transmitted, p.more_work, h.server.stack_counters().autocorked, h.server.next_deadline()), (0, true, 1, Some(h.now)));
            }
            let now = h.tick(100);
            assert_eq!((h.server.drive(now, BUDGET).unwrap().transmitted, h.to_client.borrow().len()), (1, 2));
            let now = h.tick(100);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), [&[0x11u8; 32][..], &[0x22; 32], &[0x33; 32]].concat());

            h.server.write_whole(h.s, b"goodbye-fast", WriteOptions::default());
            let w0 = h.to_client.borrow().len();
            h.server.close(h.s).unwrap();
            assert_eq!(h.to_client.borrow().len(), w0);
            h.step(500);
            h.step(500);
            let (mut tail, mut buf) = (Vec::new(), [0u8; 64]);
            loop {
                match h.client.try_read(h.c, &mut buf).unwrap() {
                    ReadOutcome::Data { len, .. } => tail.extend_from_slice(&buf[..len]),
                    ReadOutcome::Eof => break,
                    ReadOutcome::EmptyBuffer => unreachable!(),
                }
            }
            assert_eq!(tail, b"goodbye-fast");
        }

        // Part C: RFC 896 Nagle guard holds sub-MSS writes while in flight.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.nagle = true; cfg.tcp.connection.adaptive_ack = false; cfg.tcp.connection.delayed_ack_us = 40_000; },
            );
            h.exchange_transparent_rpc(b"req0", b"rep0");
            h.server.set_nodelay(h.s, false).unwrap();
            h.step(45_000);
            assert!(h.server_fast_ok() && (h.server.fast_path.as_ref().unwrap().conn_fast_path_flags[h.server_core_slot() as usize] & FAST_PATH_CONN_NODELAY) == 0);
            h.to_client.borrow_mut().clear();

            assert_eq!(h.server.write_turn(h.s, &[0xA1u8; 32], true, || h.now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
            h.server.write_whole(h.s, &[0xB2u8; 32], WriteOptions::default());
            let now = h.tick(200);
            assert_eq!((h.server.push(h.s, now).unwrap().transmitted, h.server.drive(now, BUDGET).unwrap().transmitted), (0, 0));
            let now = h.tick(200);
            assert_eq!(h.server.write_turn(h.s, &[0xC3u8; 32], true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 0);
            assert_eq!(h.to_client.borrow().len(), 1);

            let now = h.tick(45_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), [0xA1u8; 32]);
            let now = h.tick(45_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.server.drive(now, BUDGET).unwrap().transmitted, 1);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), [&[0xB2u8; 32][..], &[0xC3; 32]].concat());
        }

        // Part D: AF_PACKET SW checksums + 60 B padded pure ACK + bad checksum drop.
        {
            let sw_cfg = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.tcp_checksum_offload = false;
                cfg.tcp.connection.adaptive_ack = false;
                cfg.tcp.connection.delayed_ack_us = 40_000;
            };
            let mut h = FastPathHarness::builder()
                .client_af_packet_sw()
                .server_af_packet_sw()
                .warmup_rpc(true)
                .assert_graduated(true)
                .build_with(sw_cfg, sw_cfg);
            let prom0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"sw-fast-req", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.read_server_str()), (prom0, b"sw-fast-req".to_vec()));
            h.server.write_turn(h.s, b"sw-fast-rep", true, || now).unwrap();
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"sw-fast-rep");
            let now = h.tick(45_000);
            h.client.drive_step(now, BUDGET);
            {
                let mut q = h.to_server.borrow_mut();
                assert_eq!(q.len(), 1);
                let ack = q.front_mut().unwrap();
                if ack.len() < 60 { ack.resize(60, 0); }
            }
            h.server.drive_step(now, BUDGET);
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.server.fast_path.as_ref().unwrap().retx_ring.live_count()), (prom0, 0));

            let now = h.tick(1_000);
            h.client.write_turn(h.c, b"corrupt-me!", true, || now).unwrap();
            {
                let mut q = h.to_server.borrow_mut();
                let pkt = q.back_mut().unwrap();
                let last = pkt.len() - 1;
                pkt[last] ^= 0xff;
            }
            assert!(h.server.drive(now, BUDGET).unwrap().discarded >= 1 && h.read_server_str().is_empty());
        }
    }

    #[test]
    fn perf_batching_single_rx_burst_next_poll_flush_xylem_order_and_mss_wrap() {
        // Part A: `drive(128)` breaks after 1 `RX_BURST_MAX` burst with `more_work`.
        {
            const CONNS: usize = RX_BURST_MAX + 4;
            let mut h = FastPathHarness::builder().connect(false).port(7061).server_completion(TxCompletion::NextPoll).build_with(
                |cfg| cfg.tcp.max_connections = 128,
                |cfg| { cfg.tcp.max_connections = 128; cfg.tcp.connection.adaptive_ack = false; },
            );
            let pairs = h.connect_n(CONNS, true);
            for (i, &(cid, _)) in pairs.iter().enumerate() {
                h.client.write_turn(cid, format!("r{i:03}").as_bytes(), true, || h.now).unwrap();
            }
            let b0 = h.server_stats.rx_burst_calls.get();
            let rep = h.server.drive(h.now, WorkBudget::new(128, 128, 128, 128)).unwrap();
            assert_eq!((h.server_stats.rx_burst_calls.get(), h.server.fast_path.as_ref().unwrap().active_fast_rx_live, h.server.fast_path.as_ref().unwrap().pending_fast_rx_count), (b0 + 1, RX_BURST_MAX, 0));
            assert!(rep.more_work && h.to_server.borrow().len() == CONNS - RX_BURST_MAX);
            let (mut read_cnt, mut buf) = (0, [0u8; 16]);
            for &(_, sid) in &pairs {
                if h.server.try_read_len(sid, &mut buf).is_ok_and(|n| n == 4) { read_cnt += 1; }
            }
            assert_eq!(read_cnt, RX_BURST_MAX);
            assert!(!h.server.drive(h.now, WorkBudget::new(128, 128, 128, 128)).unwrap().more_work);
            for &(_, sid) in &pairs {
                if h.server.try_read_len(sid, &mut buf).is_ok_and(|n| n == 4) { read_cnt += 1; }
            }
            assert_eq!(read_cnt, CONNS);
        }

        // Part B: NextPoll `B=1`/`B=4`/early-stop flush batching + xylem read-all-then-push order.
        {
            const CONNS: usize = 4;
            let cfg4 = |cfg: &mut NetworkConfig| {
                cfg.tcp.max_connections = 16;
                cfg.tcp.connection.delayed_ack_us = 10_000;
                cfg.tcp.connection.adaptive_ack = false;
            };
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7062)
                .client_completion(TxCompletion::NextPoll)
                .server_completion(TxCompletion::NextPoll)
                .build_with(cfg4, cfg4);
            let pairs = h.connect_n(CONNS, true);
            let mut buf = [0u8; 64];

            let now = h.tick(500);
            h.client.write_turn(pairs[0].0, b"b1rq", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            h.to_client.borrow_mut().clear();
            let f0 = h.server_stats.tx_flush_calls.get();
            assert_eq!(h.server.try_read_len(pairs[0].1, &mut buf).unwrap(), 4);
            let rep_b1 = h.server.write_turn(pairs[0].1, b"b1rp", true, || now).unwrap().1.unwrap().1.unwrap();
            assert!(!rep_b1.more_work && h.server_stats.tx_flush_calls.get() == f0 + 1 && h.to_client.borrow().len() == 1);
            h.step(500);
            assert_eq!(read_all_len(&mut h.client, pairs[0].0), b"b1rp");
            h.step(15_000);
            h.to_client.borrow_mut().clear();

            for &(cid, _) in &pairs {
                h.client.write_turn(cid, b"b4rq", true, || h.now).unwrap();
            }
            h.server.drive_step(h.now, BUDGET);
            h.to_client.borrow_mut().clear();
            let f4 = h.server_stats.tx_flush_calls.get();
            for idx in 0..2 {
                assert_eq!(h.server.try_read_len(pairs[idx].1, &mut buf).unwrap(), 4);
                let r = h.server.write_turn(pairs[idx].1, b"b4rp", true, || h.now).unwrap().1.unwrap().1.unwrap();
                assert!(r.more_work && h.server_stats.tx_flush_calls.get() == f4 && h.to_client.borrow().is_empty());
            }
            assert_eq!(h.server.try_read_len(pairs[2].1, &mut buf).unwrap(), 4);
            h.server.write_whole(pairs[2].1, b"b4rp", WriteOptions::default());
            assert!(h.server.push(pairs[2].1, h.now).unwrap().more_work && h.server_stats.tx_flush_calls.get() == f4);
            assert_eq!(h.server.try_read_len(pairs[3].1, &mut buf).unwrap(), 4);
            let r3 = h.server.write_turn(pairs[3].1, b"b4rp", true, || h.now).unwrap().1.unwrap().1.unwrap();
            assert!(!r3.more_work && h.server_stats.tx_flush_calls.get() == f4 + 1 && h.to_client.borrow().len() == 4);

            // Client xylem order: read all 4 first, then 4 `try_write+push` share 1 flush.
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            h.to_server.borrow_mut().clear();
            assert_eq!(h.client.fast_path.as_ref().unwrap().active_fast_rx_live, CONNS);
            for &(cid, _) in &pairs {
                assert_eq!(read_all_len(&mut h.client, cid), b"b4rp");
            }
            let cf0 = h.client_stats.tx_flush_calls.get();
            for &(cid, _) in &pairs[..CONNS - 1] {
                h.client.write_whole(cid, b"rq04", WriteOptions::default());
                assert!(h.client.push(cid, now).unwrap().more_work && h.client_stats.tx_flush_calls.get() == cf0 && h.to_server.borrow().is_empty());
            }
            h.client.write_whole(pairs[CONNS - 1].0, b"rq04", WriteOptions::default());
            let clast = h.client.push(pairs[CONNS - 1].0, now).unwrap();
            assert!(!clast.more_work && h.client_stats.tx_flush_calls.get() == cf0 + 1 && h.to_server.borrow().len() == CONNS);

            // Early-stop mid-burst -> `next_deadline() == Some(now)` -> next `drive()` flushes.
            let now = h.tick(200);
            h.server.drive_step(now, BUDGET);
            for &(_, sid) in &pairs {
                assert_eq!(read_all_len(&mut h.server, sid), b"rq04");
                h.server.write_turn(sid, b"es04", true, || now).unwrap();
            }
            let now = h.tick(200);
            h.client.drive_step(now, BUDGET);
            h.to_server.borrow_mut().clear();
            for &(cid, _) in &pairs {
                assert_eq!(read_all_len(&mut h.client, cid), b"es04");
            }
            let fes = h.client_stats.tx_flush_calls.get();
            for &(cid, _) in &pairs[..2] {
                h.client.write_whole(cid, b"er02", WriteOptions::default());
                assert!(h.client.push(cid, now).unwrap().more_work && h.client_stats.tx_flush_calls.get() == fes);
            }
            assert!(h.to_server.borrow().is_empty() && h.client.next_deadline() == Some(h.client.now()));
            h.client.drive_step(now, BUDGET);
            assert_eq!((h.to_server.borrow().len(), h.client_stats.tx_flush_calls.get()), (2, fes + 1));
        }

        // Part C: 60x68B autocork MSS wrap (`write_turn` + `try_write/push`), stats ratio & cold fallback on reject.
        for use_try_write_push in [false, true] {
            let mut h = FastPathHarness::graduated(
                |cfg| cfg.tcp.autocorking = true,
                |cfg| cfg.tcp.autocorking = true,
                true,
                if use_try_write_push { 7072 } else { 7071 },
            );
            h.server.set_send_buffer(h.s, 131_072).unwrap();
            let cs = h.server_core_slot();
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_send_cap[cs as usize], h.server.endpoint.fast_path_send_space(h.server_core()).unwrap());
            let st0 = h.server.fast_path_stats();
            let (mut expected, mut wire_emits) = (Vec::with_capacity(66 * 68), 0usize);
            for i in 0u8..60 {
                let mut msg = make_pattern(68, 1, usize::from(i.wrapping_mul(13)));
                msg[0] = i;
                expected.extend_from_slice(&msg);
                if use_try_write_push {
                    let f0 = h.to_client.borrow().len();
                    assert_eq!(h.server.try_write(h.s, &msg, WriteOptions::default()).unwrap().accepted, 68);
                    assert_eq!(h.to_client.borrow().len(), f0);
                    wire_emits += h.server.push(h.s, h.now).unwrap().transmitted;
                } else {
                    wire_emits += h.server.write_turn(h.s, &msg, true, || h.now).unwrap().1.unwrap().1.unwrap().transmitted;
                }
                assert!(h.server_fast_ok());
            }
            assert!(h.server.fast_path_stats().tx_fallbacks == st0.tx_fallbacks && (wire_emits, h.to_client.borrow().len()) == (3, 3));

            if use_try_write_push {
                assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 1_116);
                for i in 60u8..66 {
                    let msg = make_pattern(68, 1, usize::from(i.wrapping_mul(17)));
                    expected.extend_from_slice(&msg);
                    h.server.write_whole(h.s, &msg, WriteOptions::default());
                }
                assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 1_524);
                h.server_stats.fast_path_tx_reject_remaining.set(1);
                h.server.push_step(h.s, h.now);
                h.pump_server_to_client(&expected, 16, 500);
            } else {
                assert_eq!(h.server.fast_path_pending_tx_bytes(h.s, cs), 17 * 68);
                let now = h.tick(200);
                h.server.drive_step(now, BUDGET);
                let mid = h.server.fast_path_stats();
                assert_eq!((mid.tx_fast_writes - st0.tx_fast_writes, mid.tx_fast_wire_packets - st0.tx_fast_wire_packets, mid.retx_ring_live), (60, 4, 4));
                let peak = mid.retx_ring_peak_slots;
                h.pump_server_to_client(&expected, 16, 2_000);
                let after = h.server.fast_path_stats();
                assert_eq!((after.retx_ring_live, after.retx_ring_peak_slots), (0, peak));
            }
        }

        // Part D: Async (`NextPoll`) deferred immediate ACK piggybacks on reply or emits standalone on next `drive`.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, true, 7228);
            let imm0 = h.server.fast_path_stats().fast_immediate_acks;
            h.client.write_turn(h.c, b"pipe-1", true, || h.now).unwrap();
            h.client.write_turn(h.c, b"pipe-2", true, || h.now).unwrap();
            let now = h.tick(500);
            let rep = h.server.drive(now, BUDGET).unwrap();
            assert_eq!((rep.received, rep.transmitted, rep.more_work), (2, 0, true));
            assert!(h.to_client.borrow().is_empty() && h.server.next_deadline() == Some(h.server.now()));
            assert_eq!(h.read_server_str(), b"pipe-1pipe-2");
            assert_eq!(h.server.write_turn(h.s, b"piggy-ok", true, || now).unwrap().1.unwrap().1.unwrap().transmitted, 1);
            assert_eq!((h.server.drive(now, BUDGET).unwrap().transmitted, h.server.fast_path_stats().fast_immediate_acks), (0, imm0));
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            assert!(h.read_client_str() == b"piggy-ok" && h.client.transport_info(h.c).unwrap().unacked == 0);
            h.step(20_000);
            h.to_client.borrow_mut().clear();

            h.client.write_turn(h.c, b"uni-01", true, || h.now).unwrap();
            h.client.write_turn(h.c, b"uni-02", true, || h.now).unwrap();
            let now = h.tick(500);
            let r1 = h.server.drive(now, BUDGET).unwrap();
            assert_eq!((r1.received, r1.transmitted, r1.more_work), (2, 0, true));
            assert!(h.read_server_str() == b"uni-01uni-02" && h.server.next_deadline() == Some(h.server.now()));
            let r2 = h.server.drive(now, BUDGET).unwrap();
            assert_eq!((r2.transmitted, h.server.fast_path_stats().fast_immediate_acks), (1, imm0 + 1));
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }
    }

    #[test]
    fn audit_270_tx_prepare_commit_isolation_progress_write_waiting_and_budgets() {
        // Part A: Prepare/commit `Rejected` & `WouldBlock` leave 0 phantom flights; immediate pure ACK survives both.
        {
            let mut h = FastPathHarness::graduated(|_| {}, |_| {}, false, 7050);
            let cs = h.server_core_slot();
            h.to_client.borrow_mut().clear();
            let (snd0, tx0) = (h.server.endpoint.fast_path_slot_hot(cs).unwrap().snd_nxt, h.server.counters.transmitted);
            h.server_stats.fast_path_tx_reject_remaining.set(1);
            assert_eq!(h.server.emit_fast_path_tx_outcome(h.s, cs, b"reject-fast", h.now).unwrap(), FastTxEmit::FallbackToCold);
            let hot = h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert!(hot.snd_nxt == snd0 && !hot.has_flight() && h.server.counters.transmitted == tx0);

            let wb0 = h.server.fast_path_stats().tx_ring_would_block;
            h.server_stats.fast_path_tx_reject_remaining.set(1);
            assert_eq!(h.server.write_turn(h.s, b"reject-turn", true, || h.now).unwrap().0, 11);
            assert_eq!(h.server.fast_path_stats().tx_ring_would_block, wb0 + 1);
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), b"reject-turn");
            h.step(250_000);
            h.regraduate_rpc(1);
            assert!(h.server_fast_ok());
            h.to_client.borrow_mut().clear();

            h.server_stats.fast_path_tx_block_remaining.set(1);
            h.server_stats.tx_block_remaining.set(1);
            let t2 = h.server.write_turn(h.s, b"block-turn", true, || h.now).unwrap();
            assert!(t2.1.unwrap().1.unwrap().tx_blocked && h.server.fast_path.as_ref().unwrap().retx_ring.live_count() == 0);
            h.step(100);
            h.step(100);
            assert_eq!(h.read_client_str(), b"block-turn");

            for use_reject in [false, true] {
                let mut h2 = FastPathHarness::graduated(|_| {}, |_| {}, false, 7052 + u16::from(use_reject));
                h2.to_client.borrow_mut().clear();
                // Too much for an ACK that waits for the application.
                for _ in 0..2 { h2.client.write_turn(h2.c, &[0x5e; 300], true, || h2.now).unwrap(); }
                if use_reject {
                    h2.server_stats.fast_path_tx_reject_remaining.set(1);
                } else {
                    h2.server_stats.fast_path_tx_block_remaining.set(1);
                }
                h2.server.drive_step(h2.now, BUDGET);
                assert!(h2.server.counters.transmitted > 0 && !h2.to_client.borrow().is_empty());
                let now = h2.tick(100);
                h2.client.drive_step(now, BUDGET);
                assert_eq!(h2.client.transport_info(h2.c).unwrap().unacked, 0);
            }
        }

        // Part B: `send_progress`/`transport_info`, `push(s1)` isolation of `s2`, `WorkBudget.transmit == 0`.
        {
            let cfg0 = |cfg: &mut NetworkConfig| { cfg.tcp.connection.delayed_ack_us = 0; cfg.tcp.connection.adaptive_ack = false; };
            let mut h = FastPathHarness::builder().connect(false).port(7051).build_with(cfg0, cfg0);
            let pairs = h.connect_n(2, true);
            let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

            let p0 = h.server.send_progress(s2).unwrap();
            let now = h.now;
            h.server.write_turn(s2, &[0x11u8; 68], true, || now).unwrap();
            let p1 = h.server.send_progress(s2).unwrap();
            assert_eq!((p1.queued_end, p1.next_write_sequence), (p0.queued_end + 68, p0.next_write_sequence.wrapping_add(68)));
            h.server.write_whole(s2, b"hold-s2", WriteOptions::default());
            let (i2, p2) = (h.server.transport_info(s2).unwrap(), h.server.send_progress(s2).unwrap());
            assert_eq!((i2.notsent_bytes, i2.send_used, i2.unacked, p2.queued_end), (7, 75, 1, p1.queued_end + 7));

            h.server.write_whole(s1, &[0x77u8; 3_000], WriteOptions::default());
            h.server.push_step(s1, now);
            assert_eq!(h.server.fast_path_pending_tx_bytes(s2, cs2), 7);
            let rep0 = h.server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
            assert!(rep0.transmitted == 0 && rep0.more_work && h.server.fast_path_pending_tx_bytes(s2, cs2) == 7);
            assert_eq!(h.server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap().transmitted, 1);
            assert_eq!(h.server.fast_path_pending_tx_bytes(s2, cs2), 0);
            let now = h.tick(200);
            h.client.drive_step(now, BUDGET);
            assert_eq!((read_all_len(&mut h.client, c1).len(), read_all_len(&mut h.client, c2).len()), (3_000, 75));
            h.step(200);
            h.to_client.borrow_mut().clear();

            // `WorkBudget.transmit == 0` defers immediate burst ACKs without cold exit.
            let (exits0, imm0) = (h.server.fast_path_stats().total_exits(), h.server.fast_path_stats().fast_immediate_acks);
            let now = h.now;
            h.client.write_turn(c2, b"req-a", true, || now).unwrap();
            h.client.write_turn(c2, b"req-b", true, || now).unwrap();
            let r_imm0 = h.server.drive(now, WorkBudget::new(16, 0, 16, 16)).unwrap();
            assert!(r_imm0.transmitted == 0 && r_imm0.more_work && h.to_client.borrow().is_empty() && h.server.fast_path_stats().total_exits() == exits0);
            let r_imm1 = h.server.drive(now, WorkBudget::new(16, 16, 16, 16)).unwrap();
            assert!(r_imm1.transmitted == 1 && h.server.fast_path_stats().fast_immediate_acks > imm0 && h.server.fast_path_stats().total_exits() == exits0);
            assert_eq!(read_all_len(&mut h.server, s2), b"req-areq-b");
        }

        // Part C: `write_waiting` blocks graduation until drained and `Event::Writable` fires.
        {
            let mut h = FastPathHarness::builder().build_with(
                |_| {},
                |cfg| { cfg.tcp.connection.send_capacity = 4_096; cfg.tcp.connection.send_capacity_min = 4_096; cfg.tcp.connection.send_capacity_max = 4_096; },
            );
            let core = h.server_core();
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            let mut total = 0usize;
            for _ in 0..32 {
                match h.server.endpoint.write(core, &[0x44u8; 1_024]) {
                    Ok(n) => total += n,
                    Err(ntcp::EndpointError::Connection(ntcp::Error::WouldBlock)) => {
                        h.server.connections[h.s.slot()].value.as_mut().unwrap().write_waiting = Some(crate::TxTimestampRequest::default());
                        break;
                    }
                    Err(e) => panic!("write err: {e:?}"),
                }
            }
            h.server.push_step(h.s, h.now);
            h.server.maybe_graduate_fast_path(core);
            assert!(!h.server_fast_ok());
            let (mut got, mut saw_w) = (0usize, false);
            for _ in 0..40 {
                h.step(5_000);
                got += h.read_client_str().len();
                saw_w |= drain_all_events(&mut h.server).iter().any(|e| matches!(e, Event::Writable(id) if *id == h.s));
                if got == total && saw_w { break; }
            }
            assert!(got == total && saw_w && h.server.connections[h.s.slot()].value.as_ref().unwrap().write_waiting.is_none());
        }
    }

    #[test]
    fn small_rx_copybreak_zero_promote_coalesce_spillover_oom_and_large_zero_copy() {
        // Part A: 128-conn back-to-back `drive(64)` copybreaks all <=256B with 0 `promote_rx_slot`.
        {
            const CONNS: usize = 2 * RX_BURST_MAX;
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7241)
                .server_completion(TxCompletion::NextPoll)
                .server_rx_truesize(2048)
                .build_with(
                    |cfg| cfg.tcp.max_connections = 256,
                    |cfg| { cfg.tcp.max_connections = 256; cfg.tcp.connection.adaptive_ack = false; },
                );
            let pairs = h.connect_n(CONNS, true);
            let mut expected = Vec::with_capacity(CONNS);
            for (i, &(cid, _)) in pairs.iter().enumerate() {
                let mut msg = make_pattern(64, 1, i);
                msg[0] = (i & 0xff) as u8;
                msg[1] = ((i >> 8) & 0xff) as u8;
                h.client.write_turn(cid, &msg, true, || h.now).unwrap();
                expected.push(msg);
            }
            let (p0, rel0) = (h.server_stats.rx_promote_calls.get(), h.server_stats.rx_released_slots.get());
            let r1 = h.server.drive(h.now, WorkBudget::new(RX_BURST_MAX, 64, 64, 64)).unwrap();
            let r2 = h.server.drive(h.now, WorkBudget::new(RX_BURST_MAX, 64, 64, 64)).unwrap();
            assert!(r1.received == RX_BURST_MAX && r1.more_work && r2.received == RX_BURST_MAX && r2.more_work);
            {
                let fp = h.server.fast_path.as_ref().unwrap();
                assert_eq!((fp.active_fast_rx_live, fp.pending_fast_rx_count, fp.small_rx_pool.free_count()), (RX_BURST_MAX, RX_BURST_MAX, SMALL_RX_SLOTS - RX_BURST_MAX));
                assert!(pairs.iter().all(|&(_, sid)| fp.pending_fast_rx[sid.slot()].is_empty()));
            }
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.server_stats.rx_released_slots.get() - rel0), (p0, RX_BURST_MAX));
            for (i, &(_, sid)) in pairs.iter().enumerate() {
                assert_eq!(read_all_len(&mut h.server, sid), expected[i]);
            }
            assert_eq!((h.server_stats.rx_promote_calls.get(), h.server_stats.rx_released_slots.get() - rel0, h.server.fast_path.as_ref().unwrap().small_rx_pool.free_count()), (p0, CONNS, SMALL_RX_SLOTS));
        }

        // Part B: Coalesce + spillover + active, `try_read_frames` FIFO, >256B zero-copy, OOM handoff flatten.
        {
            let mut h = FastPathHarness::builder().server_rx_truesize(2048).build();
            h.graduate_adaptive_ack();
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, true).unwrap();
            let cs = h.server_core_slot();

            let segs = [[0x11u8; 100], [0x22; 100], [0x33; 100], [0x44; 100]];
            let mut exp_a = Vec::new();
            for s in &segs {
                exp_a.extend_from_slice(s);
                h.client.write_turn(h.c, s, true, || h.now).unwrap();
            }
            let p0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            {
                let fp = h.server.fast_path.as_ref().unwrap();
                assert_eq!((fp.small_rx[h.s.slot()].len(), fp.small_rx[h.s.slot()].segs, fp.pending_fast_rx[h.s.slot()].bytes, fp.active_fast_rx_live), (200, 2, 100, 1));
            }
            // The third found no room in the pool's buffer and is copied to the heap.
            assert_eq!(h.server_stats.rx_promote_calls.get() - p0, 0);
            let mut got_a = Vec::new();
            for sz in [50usize, 170, 110, 70] {
                let mut tmp = vec![0u8; sz];
                assert_eq!(h.server.try_read_len(h.s, &mut tmp).unwrap(), sz);
                got_a.extend_from_slice(&tmp);
            }
            assert!(got_a == exp_a && h.server.fast_path.as_ref().unwrap().small_rx_pool.free_count() == SMALL_RX_SLOTS);
            h.server.write_turn(h.s, b"ok", true, || h.now).unwrap();
            h.step(500);
            assert_eq!(h.read_client_str(), b"ok");
            h.step(20_000);

            let f_segs: [&[u8]; 4] = [&[0xA1u8; 80], &[0xB2; 80], &[0xC3; 120], &[0xD4; 120]];
            let mut exp_b = Vec::new();
            for s in f_segs {
                exp_b.extend_from_slice(s);
                h.client.write_turn(h.c, s, true, || h.now).unwrap();
            }
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            let mut frames: [Option<RxFrame>; 4] = [None, None, None, None];
            let crate::ReadFramesOutcome::Data { frames: cnt, bytes, .. } = h.server.try_read_frames(h.s, &mut frames).unwrap() else {
                panic!("expected Data");
            };
            let got_b: Vec<u8> = frames[..cnt].iter().flatten().flat_map(|f| f.as_slice().iter().copied()).collect();
            assert_eq!((cnt, bytes, got_b), (3, 400, exp_b));
            h.server.write_turn(h.s, b"ok", true, || h.now).unwrap();
            h.step(500);
            assert_eq!(h.read_client_str(), b"ok");
            h.step(20_000);

            let large = make_pattern(300, 7, 3);
            h.client.write_turn(h.c, &large, true, || h.now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            let pl0 = h.server_stats.rx_promote_calls.get();
            let now = h.tick(500);
            h.server.drive_step(now, WorkBudget::new(0, 64, 64, 64));
            assert!(h.server_stats.rx_promote_calls.get() == pl0 + 1 && !h.server.fast_path.as_ref().unwrap().small_rx[h.s.slot()].is_active());
            assert_eq!(h.read_server_str(), large);
            h.server.write_turn(h.s, b"ok", true, || h.now).unwrap();
            h.step(500);
            assert_eq!(h.read_client_str(), b"ok");
            h.step(20_000);

            let h_segs: [&[u8]; 4] = [&[0x51u8; 64], &[0x52; 64], &[0x53; 200], &[0x54; 50]];
            let mut exp_c = Vec::new();
            for s in h_segs {
                exp_c.extend_from_slice(s);
                h.client.write_turn(h.c, s, true, || h.now).unwrap();
            }
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            for _ in 0..5 {
                assert_eq!(h.server.write_turn(h.s, &[0x99u8; 1_000], true, || now).unwrap().0, 1_000);
            }
            h.server.drive_step(now, WorkBudget::new(0, 64, 64, 64));
            let base = h.server.endpoint.buffer_bytes();
            let shared = tight_buffer_memory(h.server.endpoint.reserve_bytes(), base + 512, base + 1_024, base + 2_048);
            h.server.endpoint.share_buffer_memory(&shared, 0).unwrap();
            assert!(!h.server.sync_conn_fast_state_to_cold(cs).unwrap() && h.server.is_fast_path_handoff_pending(cs));
            // The unread data is with the stack already; only the flights wait.
            assert!(!h.server.fast_path.as_ref().unwrap().conn_has_pending_rx(h.s.slot()) && h.server.endpoint.fast_path_unread(cs) == 378);
            let mut h70 = [0u8; 70];
            assert_eq!((h.server.try_read_len(h.s, &mut h70).unwrap(), &h70[..]), (70, &exp_c[..70]));
            h.server.endpoint.leave_buffer_memory();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.is_fast_path_handoff_pending(cs) && h.read_server_str() == exp_c[70..]);
        }
    }

    // =========================================================================
    // 5. Bulk / TSO / GSO / Stage 2 Zero-Copy Chunks
    // =========================================================================

    #[test]
    fn bulk_tso_gso_coexistence_allow_psh_pacing_minshall_and_cwnd_tight() {
        // Part A: `allow_psh = {true, false}` 64 KiB bulk TSO + 6 KiB `write_turn` TSO + bulk RX 8 KiB.
        for allow_psh in [true, false] {
            let mut h = FastPathHarness::bulk(|_| {}, |_| {}, Some(default_bulk_tso_caps(allow_psh)), if allow_psh { 7401 } else { 7402 });
            h.drive_bulk_transfer(&make_pattern(65_536, 37, 13), 1_000);
            assert!(h.server_fast_ok() && h.server_stats.flow_mark_installs.get() == 1);
            let st = h.server.fast_path_stats();
            assert!(st.tx_fast_writes > 0 && st.tx_fast_wire_packets >= 40 && (st.total_tx_core_fallbacks(), st.total_rx_core_fallbacks()) == (0, 0));
            assert!(h.server.stack_counters().segmented >= 1 && h.server_stats.tso_segments.get() >= 30);

            if allow_psh {
                let big = make_pattern(6_144, 31, 7);
                assert_eq!(h.server.write_turn(h.s, &big, true, || h.now).unwrap().0, big.len());
                h.pump_server_to_client(&big, 40, 5_000);
                assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);

                let bulk_in = make_pattern(8_192, 1, 0);
                let (mut sent, mut got) = (0usize, Vec::new());
                for _ in 0..40 {
                    if sent < bulk_in.len() && let Ok(w) = h.client.try_write(h.c, &bulk_in[sent..], WriteOptions::default()) {
                        sent += w.accepted;
                        let _ = h.client.push(h.c, h.now);
                    }
                    h.step(5_000);
                    got.extend_from_slice(&h.read_server_str());
                    if got.len() == bulk_in.len() { break; }
                }
                assert!(got == bulk_in && h.server_stats.flow_mark_installs.get() == 1 && h.server_fast_ok());
            }
        }

        // Part B: Concurrent Bulk TSO (24 KiB + `try_read_frames`) + small RPC (4 rounds) on one Network.
        {
            let mut h = FastPathHarness::bulk(|_| {}, |_| {}, Some(dpdk_tso_caps()), 7403);
            let ((c_bulk, s_bulk), (c_rpc, s_rpc)) = ((h.c, h.s), h.connect_extra());
            let bulk_blob = make_pattern(24_576, 17, 3);
            let tso0 = h.server_stats.tso_calls.get();
            let (mut sent, mut got_bulk, mut rpc_done) = (0, Vec::new(), 0usize);
            for step in 0..50usize {
                if sent < bulk_blob.len() && let Ok(w) = h.server.try_write(s_bulk, &bulk_blob[sent..], WriteOptions::default()) {
                    sent += w.accepted;
                    let _ = h.server.push(s_bulk, h.now);
                }
                if rpc_done < 4 && step % 2 == 0 {
                    h.client.write_turn(c_rpc, format!("rpc-mix-{rpc_done}").as_bytes(), true, || h.now).unwrap();
                }
                let now = h.tick(1_000);
                h.server.drive_step(now, BUDGET);
                let req = read_all_len(&mut h.server, s_rpc);
                if !req.is_empty() {
                    assert_eq!(req, format!("rpc-mix-{rpc_done}").as_bytes());
                    h.server.write_turn(s_rpc, format!("rep-mix-{rpc_done}").as_bytes(), true, || now).unwrap();
                }
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
                got_bulk.extend_from_slice(&read_all_frames(&mut h.client, c_bulk));
                let rep = read_all_len(&mut h.client, c_rpc);
                if !rep.is_empty() {
                    assert_eq!(rep, format!("rep-mix-{rpc_done}").as_bytes());
                    rpc_done += 1;
                }
                if sent == bulk_blob.len() && got_bulk.len() == bulk_blob.len() && rpc_done == 4 { break; }
            }
            assert!(got_bulk == bulk_blob && rpc_done == 4 && h.server_stats.tso_calls.get() > tso0 && h.server_fast_ok());
            let rpc_cs = h.server.connections[s_rpc.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(h.server.endpoint.fast_path_slot_hot(rpc_cs).is_some_and(|hot| hot.fast_ok()));
        }

        // Part C: RFC 9937 pacing (10 MB/s) & Minshall Nagle parity on `FAST_PATH_OK`.
        {
            let mut h = FastPathHarness::bulk(
                |_| {},
                |cfg| {
                    cfg.tcp.connection.pacing = Some(ntcp::PacingConfig {
                        rate_gain_percent: 100, max_bytes_per_second: Some(10_000_000), max_burst_segments: 4, initial_window_burst: false,
                    });
                },
                Some(default_bulk_tso_caps(true)),
                7407,
            );
            let payload = make_pattern(32_768, 13, 7);
            let (start, mut saw_dl, mut got) = (h.now, false, Vec::new());
            assert_eq!(h.server.try_write(h.s, &payload, WriteOptions::default()).unwrap().accepted, payload.len());
            for _ in 0..200 {
                let _ = h.server.push(h.s, h.now);
                h.server.drive_step(h.now, BUDGET);
                if let Some(dl) = h.server.next_deadline() && dl > h.now && dl <= h.now + us_to_ticks(&h.server, 5_000) {
                    saw_dl = true;
                }
                h.client.drive_step(h.now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if got.len() == payload.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
                h.tick(200);
            }
            let elapsed_us = (h.now - start) / us_to_ticks(&h.server, 1).max(1);
            assert!(got == payload && saw_dl && elapsed_us >= 2_500 && h.server_fast_ok() && h.server.fast_path_stats().total_tx_core_fallbacks() == 0);
        }
        {
            let mut h = FastPathHarness::bulk(|_| {}, |_| {}, None, 7408);
            h.server.set_nodelay(h.s, false).unwrap();
            let (m1, m2) = ([0x11u8; 100], [0x22u8; 100]);
            h.server.write_turn(h.s, &m1, true, || h.now).unwrap();
            let p1 = h.server.fast_path_stats().tx_fast_wire_packets;
            h.server.write_turn(h.s, &m2, true, || h.now).unwrap();
            assert!(h.server.fast_path_stats().tx_fast_wire_packets == p1 && h.server_fast_ok());
            h.pump_server_to_client(&[&m1[..], &m2[..]].concat(), 20, 10_000);
            assert_eq!(h.server.fast_path_stats().total_tx_core_fallbacks(), 0);
        }

        // Part D: `cwnd`-tight pipelined writes (`300 x 70B > IW10`) stay fast via `conn_unsent_tx`.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| { cfg.tcp.connection.delayed_ack_us = 0; cfg.tcp.connection.adaptive_ack = false; },
                |cfg| cfg.tcp.autocorking = true,
                None,
                7440,
            );
            h.server.set_nodelay(h.s, true).unwrap();
            let (exits0, cwnd0) = (h.server.fast_path_stats().total_exits(), h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::CwndOrWindowLimited));
            let mut expected = Vec::with_capacity(300 * 70);
            for i in 0..300u32 {
                let mut msg = [0u8; 70];
                msg[..4].copy_from_slice(&i.to_be_bytes());
                msg[4..].fill((i & 0xff) as u8);
                expected.extend_from_slice(&msg);
                let now = h.tick(1);
                assert_eq!(h.server.write_turn(h.s, &msg, true, || now).unwrap().0, 70);
            }
            assert!(h.server.fast_path_stats().total_exits() == exits0 && h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::CwndOrWindowLimited) == cwnd0 && h.server_fast_ok());
            h.pump_server_to_client(&expected, 64, 100);
            assert!(h.server_fast_ok() && h.server.fast_path_stats().total_exits() == exits0);
        }
    }

    #[test]
    fn bulk_fast_path_loss_sack_ooo_rto_zwp_and_high_bdp_cap() {
        // Part A: Bulk TSO Loss/SACK + OOO + RTO recovery & regraduation.
        {
            let mut h = FastPathHarness::bulk(|cfg| cfg.tcp.connection.sack = true, |cfg| cfg.tcp.connection.sack = true, Some(default_bulk_tso_caps(true)), 7403);
            let p_sack = make_pattern(32_768, 19, 5);
            let mut sent = h.server.try_write(h.s, &p_sack, WriteOptions::default()).unwrap().accepted;
            h.server.push_step(h.s, h.now);
            assert!(h.server.fast_path_stats().chunk_retx_live >= 1 && h.to_client.borrow().len() >= 8);
            let frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            for (i, f) in frames.into_iter().enumerate() {
                if i != 2 && i != 5 { h.to_client.borrow_mut().push_back(f); }
            }
            let (mut got, mut saw_sacked) = (Vec::new(), false);
            for _ in 0..200 {
                let now = h.tick(2_000);
                h.client.drive_step(now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if sent < p_sack.len() && let Ok(w) = h.server.try_write(h.s, &p_sack[sent..], WriteOptions::default()) { sent += w.accepted; }
                let _ = h.server.push(h.s, now);
                h.server.drive_step(now, BUDGET);
                saw_sacked |= h.server.transport_info(h.s).unwrap().sacked > 0;
                if sent == p_sack.len() && got.len() == p_sack.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            }
            assert!(saw_sacked && got == p_sack && h.server.transport_info(h.s).unwrap().total_retrans >= 2);
            let seg0 = h.server.stack_counters().segmented;
            h.drive_bulk_transfer(&make_pattern(16_384, 23, 1), 1_000);
            assert!(h.server_fast_ok() && h.server.stack_counters().segmented > seg0);

            let p_ooo = make_pattern(16_384, 41, 9);
            let mut c_sent = h.client.try_write(h.c, &p_ooo, WriteOptions::default()).unwrap().accepted;
            h.client.push_step(h.c, h.now);
            h.client.drive_step(h.now, BUDGET);
            let fs: Vec<_> = h.to_server.borrow_mut().drain(..).collect();
            assert!(fs.len() >= 5);
            for &idx in &[2usize, 3, 4, 0, 1] { h.to_server.borrow_mut().push_back(fs[idx].clone()); }
            h.to_server.borrow_mut().extend(fs.into_iter().skip(5));
            let (rxfb0, mut got_rx) = (h.server.fast_path_stats().total_rx_core_fallbacks(), Vec::new());
            for _ in 0..100 {
                let now = h.tick(2_000);
                h.server.drive_step(now, BUDGET);
                got_rx.extend_from_slice(&h.read_server_str());
                if c_sent < p_ooo.len() && let Ok(w) = h.client.try_write(h.c, &p_ooo[c_sent..], WriteOptions::default()) { c_sent += w.accepted; }
                let _ = h.client.push(h.c, now);
                h.client.drive_step(now, BUDGET);
                if c_sent == p_ooo.len() && got_rx.len() == p_ooo.len() && h.client.transport_info(h.c).unwrap().unacked == 0 { break; }
            }
            assert!(got_rx == p_ooo && h.server.fast_path_stats().total_rx_core_fallbacks() > rxfb0);
            h.step(50_000);
            h.drive_bulk_transfer(&make_pattern(16_384, 53, 7), 1_000);
            assert!(h.server_fast_ok());

            let p_rto = make_pattern(16_384, 29, 3);
            let mut s_rto = h.server.try_write(h.s, &p_rto, WriteOptions::default()).unwrap().accepted;
            h.server.push_step(h.s, h.now);
            h.to_client.borrow_mut().clear();
            let to0 = h.server.endpoint.loss_counters().timeouts;
            for _ in 0..16 {
                let now = h.tick(50_000);
                h.server.drive_step(now, BUDGET);
                if h.server.endpoint.loss_counters().timeouts > to0 { break; }
                h.to_client.borrow_mut().clear();
            }
            assert!(h.server.fast_path_stats().pto_promotions >= 1 && h.server.endpoint.loss_counters().timeouts > to0);
            let mut got_rto = Vec::new();
            for _ in 0..200 {
                let now = h.tick(20_000);
                h.server.drive_step(now, BUDGET);
                h.client.drive_step(now, BUDGET);
                got_rto.extend_from_slice(&h.read_client_str());
                if s_rto < p_rto.len() && let Ok(w) = h.server.try_write(h.s, &p_rto[s_rto..], WriteOptions::default()) { s_rto += w.accepted; }
                let _ = h.server.push(h.s, now);
                if s_rto == p_rto.len() && got_rto.len() == p_rto.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            }
            assert_eq!(got_rto, p_rto);
            h.drive_bulk_transfer(&make_pattern(16_384, 11, 4), 1_000);
            assert!(h.server_fast_ok());
        }

        // Part B: Zero-window persist + tiny 64B SWS read + reopen & regrad.
        {
            let mut h = FastPathHarness::bulk(
                |cfg| { cfg.tcp.connection.receive_capacity = 8_192; cfg.tcp.connection.receive_capacity_max = 8_192; },
                |_| {},
                Some(default_bulk_tso_caps(true)),
                7406,
            );
            h.client.set_receive_buffer(h.c, 8_192).unwrap();
            let payload = make_pattern(24_576, 17, 6);
            assert_eq!(h.server.try_write(h.s, &payload, WriteOptions::default()).unwrap().accepted, payload.len());
            for _ in 0..8 {
                let _ = h.server.push(h.s, h.now);
                h.server.drive_step(h.now, BUDGET);
                let now = h.tick(1_000);
                h.client.drive_step(now, BUDGET);
            }
            assert!(h.server.transport_info(h.s).unwrap().notsent_bytes > 0);
            h.to_client.borrow_mut().clear();
            for _ in 0..8 {
                let now = h.tick(250_000);
                h.server.drive_step(now, BUDGET);
                h.client.drive_step(now, BUDGET);
            }
            assert!(h.server.transport_info(h.s).unwrap().rwnd_limited_us > 0);
            let mut tiny = [0u8; 64];
            assert_eq!(h.client.try_read_len(h.c, &mut tiny).unwrap(), 64);
            let mut got = tiny.to_vec();
            for _ in 0..64 {
                h.step(50_000);
                got.extend_from_slice(&h.read_client_str());
                if got.len() == payload.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            }
            assert_eq!(got, payload);
            h.drive_bulk_transfer(&make_pattern(16_384, 31, 2), 1_000);
            assert!(h.server_fast_ok());
        }

        // Part C: a sender without TSO that fills all 1,024 flights leaves once (`FlightQueueFull`). It is back when its window
        // shrinks, or once as much again is acknowledged, even if it always has some in the air, and then stays while it doesn't
        // fill them.
        for (shrinks, streams) in [(true, false), (false, false), (false, true)] {
            let mut h = FastPathHarness::bulk(
                |cfg| { cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024; cfg.tcp.connection.receive_capacity = 4 * 1024 * 1024; cfg.tcp.connection.receive_capacity_max = 8 * 1024 * 1024; },
                |cfg| { cfg.tcp.max_buffer_bytes = 64 * 1024 * 1024; cfg.tcp.connection.send_capacity = 4 * 1024 * 1024; cfg.tcp.connection.send_capacity_max = 4 * 1024 * 1024; cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10; },
                None,
                7409,
            );
            let (core, chunk, big) = (h.server_core(), vec![0x5Au8; 65_536], WorkBudget::new(512, 512, 512, 512));
            let (mut total_sent, mut total_recv) = (0usize, 0usize);
            for _ in 0..200 {
                // Enough to run out of flights, but less than as much again after that.
                let acknowledged = h.server.endpoint.acknowledged(core).unwrap() as usize;
                while total_sent < acknowledged + (2 << 20) { total_sent += h.server.write_turn(h.s, &chunk, true, || h.now).unwrap().0; }
                h.server.drive_step(h.now, big);
                h.client.drive_step(h.now, big);
                total_recv += h.read_client_str().len();
                h.tick(50);
                if !h.server_fast_ok() { break; }
            }
            for _ in 0..500 {
                h.server.drive_step(h.now, big);
                drain_all_events(&mut h.server);
                h.client.drive_step(h.now, big);
                total_recv += h.read_client_str().len();
                if total_recv == total_sent && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
                h.tick(200);
            }
            let fqf = h.server.fast_path_stats().tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()];
            assert_eq!((total_recv, fqf, h.server_fast_ok()), (total_sent, 1, false));
            assert_eq!(h.server.endpoint.fast_path_diagnose_graduate_reject(core, 256, 1460, 256 * 1460, true), FastPathGraduateRejectReason::WindowExceedsFastCap);

            if streams {
                let mut late = std::collections::VecDeque::new();
                let fast: Vec<bool> = (0..60).map(|_| {
                    total_sent += h.server.write_turn(h.s, &chunk, true, || h.now).unwrap().0;
                    late.push_back(h.to_client.borrow_mut().drain(..).collect::<Vec<_>>());
                    if late.len() > 2 { h.to_client.borrow_mut().extend(late.pop_front().unwrap()); }
                    h.tick(100);
                    while !h.to_client.borrow().is_empty() {
                        h.client.drive_step(h.now, big);
                        total_recv += h.read_client_str().len();
                    }
                    while !h.to_server.borrow().is_empty() { h.server.drive_step(h.now, big); }
                    assert!(total_recv < total_sent && h.server.transport_info(h.s).unwrap().unacked != 0);
                    h.server_fast_ok()
                }).collect();
                assert!(!fast[0] && fast.is_sorted() && fast[59], "{fast:?}");
                assert_eq!(h.server.fast_path_stats().tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()], fqf);
                continue;
            }
            let mut send_chunk = |h: &mut FastPathHarness| {
                total_sent += h.server.write_turn(h.s, &chunk, true, || h.now).unwrap().0;
                for _ in 0..64 {
                    h.server.drive_step(h.now, big);
                    drain_all_events(&mut h.server);
                    h.client.drive_step(h.now, big);
                    total_recv += h.read_client_str().len();
                    if total_recv == total_sent && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
                    h.tick(1_000);
                }
                assert_eq!(h.server.fast_path_stats().tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()], fqf);
                h.server_fast_ok()
            };
            if !shrinks {
                let fast: Vec<bool> = (0..40).map(|_| send_chunk(&mut h)).collect();
                assert!(!fast[0] && fast.is_sorted() && fast[39], "{fast:?}");
                continue;
            }
            assert!(!send_chunk(&mut h));
            assert!(!h.server.has_fast_path_drive_work());

            h.server.set_send_buffer(h.s, 512 * 1024).unwrap();
            assert!(h.server_fast_ok());
            let wp0 = h.server.fast_path_stats().tx_fast_wire_packets;
            assert_eq!(h.server.write_turn(h.s, &chunk, true, || h.now).unwrap().0, chunk.len());
            assert!(h.server.fast_path_stats().tx_fast_wire_packets >= wp0 + 40);
        }
    }

    #[test]
    fn stage2_zero_copy_gso_and_9000_mtu_jumbo_scalar_and_recovery() {
        // Part A: 1500 MTU 256 KiB zero-copy GSO `TxPart::Chunk`, 1 flight, 0 `retx_ring`.
        {
            let mut h = FastPathHarness::stage2(1500, 65_536, 256, Some(dpdk_tso_caps()), true, |_| {}, |_| {}, 7501);
            let (pool, cs, payload) = (h.server_pool.clone().unwrap(), h.server_core_slot(), make_pattern(262_144, 41, 7));
            let mut sent = h.server.try_write(h.s, &payload[..65_536], WriteOptions::default()).unwrap().accepted;
            h.server.push_step(h.s, h.now);
            let st_mid = h.server.fast_path_stats();
            assert!(h.server_stats.tx_packet_tso_calls.get() >= 1 && h.server_stats.tx_packet_chunk_calls.get() >= 1 && st_mid.retx_ring_live == 0 && st_mid.chunk_retx_live >= 1);
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            let in_flight = if hot.tx_slot == FAST_PATH_NONE_U16 { 1 } else { hot.tx_slot & PIPE_SLOT_COUNT_MASK };
            assert!(u32::from(in_flight) == st_mid.chunk_retx_live && st_mid.tx_fast_wire_packets > u64::from(in_flight));

            let mut got = Vec::with_capacity(payload.len());
            for _ in 0..400 {
                while sent < payload.len() {
                    match h.server.try_write(h.s, &payload[sent..], WriteOptions::default()) {
                        Ok(w) if w.accepted > 0 => sent += w.accepted,
                        Ok(_) | Err(Error::WouldBlock(BlockReason::SendBuffer)) => break,
                        Err(e) => panic!("write err: {e:?}"),
                    }
                }
                let _ = h.server.push(h.s, h.now);
                h.server.drive_step(h.now, BUDGET);
                h.client.drive_step(h.now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if sent == payload.len() && got.len() == payload.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
                h.tick(500);
            }
            assert!(got == payload && h.server_fast_ok() && h.server.fast_path_stats().total_tx_core_fallbacks() == 0);
            drop(h);
            assert_eq!(pool.live(), 0);
        }

        // Part B: 9000 MTU jumbo scalar (`tx_tcp_csum = false/true`) + GSO + refusal + SACK + RTO + ZWP.
        for tx_tcp_csum in [false, true] {
            let mut h = FastPathHarness::stage2(9000, 65_536, 256, None, tx_tcp_csum, |_| {}, |_| {}, if tx_tcp_csum { 7502 } else { 7503 });
            let pool = h.server_pool.clone().unwrap();
            assert_eq!(h.server.endpoint.fast_path_slot_hot(h.server_core_slot()).unwrap().mss, 8948);
            h.drive_bulk_transfer(&make_pattern(72_000, 23, 11), 1_000);
            assert!(h.server_fast_ok() && h.server_stats.tx_packet_jumbo_scalar_calls.get() >= 7 && h.server_stats.tx_packet_max_scalar_payload.get() == 8948 && h.server.fast_path_stats().total_tx_core_fallbacks() == 0);
            drop(h);
            assert_eq!(pool.live(), 0);
        }
        {
            let cap_256k = |cfg: &mut NetworkConfig| {
                cfg.tcp.connection.send_capacity = 256 * 1024;
                cfg.tcp.connection.send_capacity_max = 256 * 1024;
                cfg.tcp.connection.receive_capacity = 256 * 1024;
                cfg.tcp.connection.receive_capacity_max = 256 * 1024;
            };
            let mut h = FastPathHarness::stage2(9000, 65_536, 512, Some(jumbo_tso_caps(true)), true, cap_256k, cap_256k, 7504);
            let pool = h.server_pool.clone().unwrap();
            h.drive_bulk_transfer(&make_pattern(180_000, 17, 0), 1_000);
            assert!(h.server_stats.tx_packet_tso_calls.get() >= 2 && h.server_stats.tx_packet_max_tso_payload.get() >= 6 * 8948);

            let (j0, fb0) = (h.server_stats.tx_packet_jumbo_scalar_calls.get(), h.server.fast_path_stats().total_tx_core_fallbacks());
            h.server_stats.gso_refuse_remaining.set(1);
            h.drive_bulk_transfer(&make_pattern(26_844, 31, 5), 1_000);
            assert!(h.server.stack_counters().segmentation_refused >= 1 && h.server_stats.tx_packet_jumbo_scalar_calls.get() > j0 && h.server.fast_path_stats().total_tx_core_fallbacks() == fb0);

            let p_loss = make_pattern(53_688, 19, 2);
            let mut sent = h.server.try_write(h.s, &p_loss, WriteOptions::default()).unwrap().accepted;
            h.server.push_step(h.s, h.now);
            let frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            for (i, f) in frames.into_iter().enumerate() {
                if i != 2 { h.to_client.borrow_mut().push_back(f); }
            }
            let (mut got, mut saw_sacked) = (Vec::new(), false);
            for _ in 0..300 {
                let now = h.tick(2_000);
                h.client.drive_step(now, BUDGET);
                got.extend_from_slice(&h.read_client_str());
                if sent < p_loss.len() && let Ok(w) = h.server.try_write(h.s, &p_loss[sent..], WriteOptions::default()) { sent += w.accepted; }
                let _ = h.server.push(h.s, now);
                h.server.drive_step(now, BUDGET);
                saw_sacked |= h.server.transport_info(h.s).unwrap().sacked > 0;
                if sent == p_loss.len() && got.len() == p_loss.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            }
            assert!(saw_sacked && got == p_loss && h.server_fast_ok());

            let p_rto = make_pattern(26_844, 7, 9);
            assert_eq!(h.server.try_write(h.s, &p_rto, WriteOptions::default()).unwrap().accepted, p_rto.len());
            h.server.push_step(h.s, h.now);
            let to0 = h.server.endpoint.loss_counters().timeouts;
            h.to_client.borrow_mut().clear();
            for _ in 0..16 {
                let now = h.tick(50_000);
                h.server.drive_step(now, BUDGET);
                if h.server.endpoint.loss_counters().timeouts > to0 { break; }
                h.to_client.borrow_mut().clear();
            }
            assert!(h.server.endpoint.loss_counters().timeouts > to0);
            h.pump_server_to_client(&p_rto, 200, 10_000);
            assert!(h.server_fast_ok());

            h.client.set_receive_buffer(h.c, 32 * 1024).unwrap();
            let p_z = make_pattern(120_000, 53, 1);
            let (mut sz, mut saw_z) = (0, false);
            for _ in 0..60 {
                if sz < p_z.len() && let Ok(w) = h.server.try_write(h.s, &p_z[sz..], WriteOptions::default()) { sz += w.accepted; }
                let _ = h.server.push(h.s, h.now);
                h.server.drive_step(h.now, BUDGET);
                h.client.drive_step(h.now, BUDGET);
                if h.server.transport_info(h.s).unwrap().notsent_bytes > 0 && !h.server_fast_ok() { saw_z = true; break; }
                h.tick(5_000);
            }
            assert!(saw_z);
            let mut got_z = Vec::new();
            for _ in 0..300 {
                got_z.extend_from_slice(&h.read_client_str());
                if sz < p_z.len() && let Ok(w) = h.server.try_write(h.s, &p_z[sz..], WriteOptions::default()) { sz += w.accepted; }
                let _ = h.server.push(h.s, h.now);
                h.server.drive_step(h.now, BUDGET);
                h.client.drive_step(h.now, BUDGET);
                if sz == p_z.len() && got_z.len() == p_z.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
                h.tick(10_000);
            }
            // Deliver the window update from the last read before checking fast-path eligibility.
            h.server.drive_step(h.now, BUDGET);
            assert!(got_z == p_z && h.server_fast_ok());
            drop(h);
            assert_eq!(pool.live(), 0);
        }
    }

    /// Without TSO a window may allow more than the 1,024 flights the fast path can have in the air. A
    /// segment that its peer repeats takes a sender off; if it never needs that many flights, it is
    /// back with its next answer.
    #[test]
    fn a_repeated_segment_does_not_keep_a_sender_off_whose_window_allows_more_than_1024_flights() {
        let wide = |cfg: &mut NetworkConfig| {
            cfg.tcp.max_buffer_bytes = 64 << 20;
            let c = &mut cfg.tcp.connection;
            (c.send_capacity, c.send_capacity_max, c.receive_capacity, c.receive_capacity_max) = (4 << 20, 4 << 20, 4 << 20, 4 << 20);
            c.cubic_hystart = false;
        };
        let mut h = FastPathHarness::bulk(wide, wide, None, 7411);
        let big = WorkBudget::new(1024, 1024, 1024, 1024);
        // Without HyStart each ACK opens the window by one segment, so it takes many of them.
        let few = WorkBudget::new(9, 1024, 1024, 1024);
        let answer = |h: &mut FastPathHarness, len: usize| {
            let data = make_pattern(len, 31, 7);
            assert_eq!(h.server.try_write(h.s, &data, WriteOptions::default()).unwrap().accepted, len);
            h.server.push_step(h.s, h.now);
            let mut got = Vec::new();
            for _ in 0..2_000 {
                let now = h.tick(50);
                h.server.drive_step(now, big);
                h.client.drive_step(now, few);
                got.extend(h.read_client_str());
                if got.len() == len && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            }
            assert!(got == data);
        };
        // Answers of 1,020 segments open the window that far and never need the 1,024th flight.
        for _ in 0..12 { answer(&mut h, 1_020 * 1_448); }
        assert!(h.server.transport_info(h.s).unwrap().cwnd > 1_024 * 1_448 && h.server_fast_ok());
        for _ in 0..3 {
            let exits = h.server.fast_path_stats().total_exits();
            h.client.write_turn(h.c, b"request", true, || h.now).unwrap();
            let request = h.to_server.borrow().back().unwrap().clone();
            h.to_server.borrow_mut().push_back(request);
            let now = h.tick(50);
            h.server.drive_step(now, big);
            assert_eq!(h.read_server_str(), b"request");
            assert_eq!(h.server.fast_path_stats().total_exits(), exits + 1);
            answer(&mut h, 100_000);
            assert!(h.server.transport_info(h.s).unwrap().cwnd > 1_024 * 1_448 && h.server_fast_ok());
        }
        assert_eq!(h.server.fast_path_stats().tx_fallback_count(FastPathTxFallbackReason::FlightQueueFull), 0);
    }

    #[test]
    fn stage2_large_bdp_8mib_sustained_zero_flight_queue_full() {
        let mut h = FastPathHarness::stage2(
            1500, 65_536, 2048, Some(dpdk_tso_caps()), true,
            |cfg| { cfg.tcp.connection.receive_capacity = 8 * 1024 * 1024; cfg.tcp.connection.receive_capacity_max = 12 * 1024 * 1024; },
            |cfg| { cfg.tcp.connection.send_capacity = 8 * 1024 * 1024; cfg.tcp.connection.send_capacity_max = 8 * 1024 * 1024; cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10; },
            7505,
        );
        let (pool, cs, big, chunk) = (h.server_pool.clone().unwrap(), h.server_core_slot(), WorkBudget::new(2048, 2048, 2048, 2048), vec![0x6Cu8; 65_536]);
        let (mut total_sent, mut total_recv) = (0usize, 0usize);
        for _ in 0..600 {
            for _ in 0..8 {
                match h.server.try_write(h.s, &chunk, WriteOptions::default()) {
                    Ok(w) if w.accepted > 0 => total_sent += w.accepted,
                    _ => break,
                }
            }
            let _ = h.server.push(h.s, h.now);
            h.server.drive_step(h.now, big);
            h.client.drive_step(h.now, big);
            total_recv += h.read_client_str().len();
            h.tick(50);
            if h.server.transport_info(h.s).unwrap().cwnd >= 8 * 1024 * 1024 { break; }
        }
        assert!(h.server.transport_info(h.s).unwrap().cwnd >= 8 * 1024 * 1024);

        let (mut in_transit, mut peak_bytes, mut peak_flights) = (Vec::new(), 0u32, 0u16);
        for _ in 0..160 {
            if let Ok(w) = h.server.try_write(h.s, &chunk, WriteOptions::default()) { total_sent += w.accepted; }
            let _ = h.server.push(h.s, h.now);
            h.server.drive_step(h.now, big);
            in_transit.extend(h.to_client.borrow_mut().drain(..));
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert!(hot.fast_ok());
            peak_bytes = peak_bytes.max(hot.flight_bytes());
            let fl = if hot.tx_slot == FAST_PATH_NONE_U16 { u16::from(hot.has_flight()) } else { hot.tx_slot & PIPE_SLOT_COUNT_MASK };
            peak_flights = peak_flights.max(fl);
            if peak_bytes >= 6 * 1024 * 1024 { break; }
            h.tick(10);
        }
        assert!(peak_bytes >= 6 * 1024 * 1024 && peak_flights < 512);
        h.to_client.borrow_mut().extend(in_transit);
        for _ in 0..400 {
            h.client.drive_step(h.now, big);
            total_recv += h.read_client_str().len();
            h.server.drive_step(h.now, big);
            if total_recv == total_sent && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            h.tick(50);
        }
        let st = h.server.fast_path_stats();
        assert!(total_recv == total_sent && st.tx_fallbacks[FastPathTxFallbackReason::FlightQueueFull.index()] == 0);
        assert!((st.retx_ring_live, st.chunk_retx_live) == (0, 0) && h.server_stats.tx_packet_tso_calls.get() >= 100);
        drop(h);
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn stage2_partial_ack_multi_chunk_mixed_ring_chunk_and_chunk_only_pto_tlp() {
        let mut h = FastPathHarness::stage2(
            1500, 4096, 256, Some(dpdk_tso_caps()), true,
            |cfg| { cfg.tcp.connection.delayed_ack_us = 0; cfg.tcp.connection.adaptive_ack = false; },
            |cfg| cfg.tcp.connection.initial_window = ntcp::InitialWindow::Iw10,
            7506,
        );
        let pool = h.server_pool.clone().unwrap();
        let warm = vec![0x11u8; 32_768];
        let (mut ws, mut wg) = (0, 0);
        for _ in 0..80 {
            if ws < warm.len() && let Ok(w) = h.server.try_write(h.s, &warm[ws..], WriteOptions::default()) { ws += w.accepted; }
            let _ = h.server.push(h.s, h.now);
            h.server.drive_step(h.now, BUDGET);
            let now = h.tick(2_000);
            h.client.drive_step(now, BUDGET);
            wg += h.read_client_str().len();
            let now = h.tick(2_000);
            h.server.drive_step(now, BUDGET);
            if wg == warm.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
        }
        assert_eq!(wg, warm.len());

        let (p_ring, p_gso, p_tail) = (vec![0xAAu8; 512], make_pattern(14_480, 13, 7), vec![0xCCu8; 200]);
        for p in [&p_ring, &p_gso, &p_tail] {
            assert_eq!(h.server.try_write(h.s, p, WriteOptions::default()).unwrap().accepted, p.len());
            h.server.push_step(h.s, h.now);
        }
        assert!(h.server.fast_path_stats().retx_ring_live == 1 && h.server.fast_path_stats().chunk_retx_live >= 2);
        let live_before = pool.live();

        let mut all: VecDeque<Vec<u8>> = h.to_client.borrow_mut().drain(..).collect();
        for _ in 0..6 { h.to_client.borrow_mut().push_back(all.pop_front().unwrap()); }
        let now = h.tick(2_000);
        h.client.drive_step(now, BUDGET);
        let mut got = h.read_client_str();
        let now = h.tick(2_000);
        h.server.drive_step(now, BUDGET);
        assert!(h.server_fast_ok() && h.server.fast_path_stats().retx_ring_live == 0 && pool.live() < live_before);

        h.to_client.borrow_mut().extend(all);
        for _ in 0..20 {
            h.step(1_000);
            got.extend_from_slice(&h.read_client_str());
            if h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
        }
        assert!(got == [p_ring.as_slice(), p_gso.as_slice(), p_tail.as_slice()].concat() && h.server.fast_path_stats().chunk_retx_live == 0);

        // Chunk-only tail loss -> PTO/TLP fires within ~2*SRTT (<< 200 ms RTO margin).
        let p_tlp = make_pattern(14_480, 29, 1);
        assert_eq!(h.server.try_write(h.s, &p_tlp, WriteOptions::default()).unwrap().accepted, p_tlp.len());
        h.server.push_step(h.s, h.now);
        let mut tlp_f: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
        for _ in 0..3 { let _ = tlp_f.pop(); }
        h.to_client.borrow_mut().extend(tlp_f);
        let now = h.tick(2_000);
        h.client.drive_step(now, BUDGET);
        let mut got_tlp = h.read_client_str();
        let now = h.tick(2_000);
        h.server.drive_step(now, BUDGET);
        assert!(h.server.fast_path_stats().retx_ring_live == 0 && h.server.fast_path_stats().chunk_retx_live >= 1);

        let max_wait = now + us_to_ticks(&h.server, 50_000);
        assert!(h.server.next_deadline().unwrap() <= max_wait);
        let (pto0, to0, pr0) = (h.server.fast_path_stats().pto_promotions, h.server.endpoint.loss_counters().timeouts, h.server.stack_counters().loss_probes);
        while h.now < max_wait {
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            got_tlp.extend_from_slice(&h.read_client_str());
            if got_tlp.len() == p_tlp.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
        }
        assert!(h.server.fast_path_stats().pto_promotions > pto0 && h.server.stack_counters().loss_probes > pr0 && h.server.endpoint.loss_counters().timeouts == to0);
        for _ in 0..80 {
            if got_tlp.len() == p_tlp.len() && h.server.transport_info(h.s).unwrap().unacked == 0 { break; }
            h.step(10_000);
            got_tlp.extend_from_slice(&h.read_client_str());
        }
        assert_eq!(got_tlp, p_tlp);
        drop(h);
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn stage2_chunk_exhaustion_reclaim_blocked_handoff_drop_and_partial_flush() {
        // Part A: reclaim before the heap, blocked handoff rollback & retry, drop zero leaks.
        {
            let mut h = FastPathHarness::stage2(
                1500, 4096, 4, Some(dpdk_tso_caps()), true, |_| {},
                |cfg| { cfg.tcp.max_buffer_bytes = 256 * 1024; cfg.tcp.connection.send_capacity = 64 * 1024; cfg.tcp.connection.send_capacity_max = 64 * 1024; },
                7507,
            );
            let (pool, cs) = (h.server_pool.clone().unwrap(), h.server_core_slot());
            for _ in 0..4 { h.server.io.reclaimable_chunks.push(pool.try_alloc_chunk().unwrap()); }
            let (rec0, p_rec) = (h.server_stats.reclaim_calls.get(), make_pattern(8_688, 11, 3));
            assert_eq!(h.server.try_write(h.s, &p_rec, WriteOptions::default()).unwrap().accepted, p_rec.len());
            assert!(h.server_stats.reclaim_calls.get() > rec0 && h.server_stats.reclaimed_chunks.get() == 4);
            h.server.push_step(h.s, h.now);
            h.pump_server_to_client(&p_rec, 40, 1_000);

            h.server.endpoint.tx_store_mut().release_idle_tail();
            let pinned: Vec<_> = (0..4).map(|_| pool.try_alloc_chunk().unwrap()).collect();
            let p_fb = make_pattern(6_000, 5, 9);
            assert_eq!(h.server.try_write(h.s, &p_fb, WriteOptions::default()).unwrap().accepted, p_fb.len());
            assert!(h.server_fast_ok());
            assert_eq!(h.server.fast_path.as_ref().unwrap().conn_unsent_tx_len(cs), p_fb.len());
            h.server.push_step(h.s, h.now);
            h.pump_server_to_client(&p_fb, 60, 1_000);
            drop(pinned);

            pool.limit.store(32, std::sync::atomic::Ordering::Release);
            let (p_fl, p_un) = (vec![0x33u8; 5_792], vec![0x44u8; 4_096]);
            assert_eq!(h.server.try_write(h.s, &p_fl, WriteOptions::default()).unwrap().accepted, p_fl.len());
            h.server.push_step(h.s, h.now);
            assert_eq!(h.server.try_write(h.s, &p_un, WriteOptions::default()).unwrap().accepted, p_un.len());
            h.to_client.borrow_mut().clear();

            h.server.endpoint.set_embedding_charge(256 * 1024);
            assert!(!h.server.sync_conn_fast_state_to_cold_with_reason(cs, h.now, FastPathExitReason::TxFallback).unwrap());
            assert!(h.server.fast_path_stats().chunk_retx_live >= 1 && h.server.fast_path.as_ref().unwrap().conn_unsent_tx_len(cs) == p_un.len());

            h.server.endpoint.set_embedding_charge(0);
            assert!(h.server.sync_conn_fast_state_to_cold_with_reason(cs, h.now, FastPathExitReason::TxFallback).unwrap());
            h.pump_server_to_client(&[p_fl.as_slice(), p_un.as_slice()].concat(), 80, 20_000);

            assert!(h.server_fast_ok());
            let _ = h.server.try_write(h.s, &p_fl, WriteOptions::default()).unwrap();
            h.server.push_step(h.s, h.now);
            let _ = h.server.try_write(h.s, &p_un, WriteOptions::default()).unwrap();
            assert!(pool.live() > 0);
            drop(h);
            assert_eq!(pool.live(), 0);
        }

        // Part B: Partial flush preserves staged counts & enforces cross-queue ordering barriers.
        {
            let mut h = FastPathHarness::stage2(1500, 65_536, 256, Some(dpdk_tso_caps()), true, |_| {}, |_| {}, 7508);
            let pool = h.server_pool.clone().unwrap();
            let (_c2, s2) = h.connect_extra();
            let cs = h.server_core_slot();
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

            // Case A: partial `flush_fast_path_staged` blocks GSO cross-queue submit.
            h.server_stats.fast_flush_cap.set(0);
            let p1 = vec![0xA5u8; 512];
            assert_eq!(h.server.emit_fast_path_tx_outcome(h.s, cs, &p1, h.now).unwrap(), FastTxEmit::Submitted);
            let p2 = make_pattern(11_584, 19, 3);
            assert_eq!(h.server.try_write(h.s, &p2, WriteOptions::default()).unwrap().accepted, p2.len());
            let pr = h.server.push(h.s, h.now).unwrap();
            assert!(pr.tx_blocked && pr.more_work && h.server_stats.tx_packet_tso_calls.get() == 0);
            assert_eq!((h.server.fast_path.as_ref().unwrap().tx_staged_since_flush, h.server.tx_staged), (1, 1));
            assert!(h.server.drive(h.now, BUDGET).unwrap().more_work && h.server_stats.tx_packet_tso_calls.get() == 0);

            h.server_stats.fast_flush_cap.set(usize::MAX);
            h.server.drive_step(h.now, BUDGET);
            assert_eq!((h.server.fast_path.as_ref().unwrap().tx_staged_since_flush, h.server.tx_staged), (0, 0));
            assert!(h.server_stats.tx_packet_tso_calls.get() >= 1 && parse_eth_ipv4_tcp(&h.to_client.borrow()[0]).unwrap().2.len() == p1.len());
            h.pump_server_to_client(&[p1.as_slice(), p2.as_slice()].concat(), 40, 1_000);

            // Case B: partial `flush_transmit` preserves `tx_packet_staged` & blocks `emit_fast_path_tx_outcome`.
            h.server_stats.pkt_flush_cap.set(0);
            let p3 = make_pattern(8_688, 7, 1);
            assert_eq!(h.server.try_write(h.s, &p3, WriteOptions::default()).unwrap().accepted, p3.len());
            let _ = h.server.push(h.s, h.now).unwrap();
            assert!(h.server.drive(h.now, BUDGET).unwrap().more_work);
            let pkt_rem = h.server.fast_path.as_ref().unwrap().tx_packet_staged;
            assert!(pkt_rem >= 1 && h.server.tx_staged == pkt_rem);
            let stg0 = h.server_stats.tx_staged_calls.get();
            assert_eq!(h.server.emit_fast_path_tx_outcome(s2, cs2, b"ordered-after-pkt-queue", h.now).unwrap(), FastTxEmit::FallbackToCold);
            assert_eq!(h.server_stats.tx_staged_calls.get(), stg0);

            // Case C: cold `self.tx_staged > 0` (`tx_packet_staged == 0`) flushes via `io.flush_transmit`.
            h.server.fast_path.as_deref_mut().unwrap().tx_packet_staged = 0;
            assert_eq!(h.server.flush_fast_path_staged_only().unwrap(), pkt_rem);
            h.server_stats.pkt_flush_cap.set(usize::MAX);
            assert_eq!((h.server.flush_fast_path_staged_only().unwrap(), h.server.tx_staged), (0, 0));
            h.pump_server_to_client(&p3, 40, 1_000);
            drop(h);
            assert_eq!(pool.live(), 0);
        }
    }

    #[test]
    fn work_budget_gso_submissions_unsent_fairness_and_cold_egress() {
        // Part A: `WorkBudget::transmit` charges backend submissions (not GSO wire segments),
        // and rotating `unsent_tx_conns` prevents one bulk GSO sender from starving a sibling.
        {
            let mut h = FastPathHarness::stage2(
                1500, 65_536, 256, Some(dpdk_tso_caps()), true,
                |cfg| {
                    cfg.tcp.connection.receive_capacity = 512 * 1024;
                    cfg.tcp.connection.receive_capacity_max = 512 * 1024;
                },
                |cfg| {
                    cfg.tcp.connection.send_capacity = 512 * 1024;
                    cfg.tcp.connection.send_capacity_max = 512 * 1024;
                },
                7592,
            );
            let (c2, s2) = h.connect_extra();
            let c1 = h.c;
            let s1 = h.s;
            // Warm both flows concurrently with short ticks so both have large cwnd,
            // neither triggers idle-restart, and both are graduated on the fast path.
            let warm = vec![0x55u8; 64 * 1024];
            let (mut sent1, mut sent2, mut got1, mut got2) = (0usize, 0usize, 0usize, 0usize);
            for _ in 0..80 {
                if sent1 < warm.len() {
                    if let Ok(r) = h.server.try_write(s1, &warm[sent1..], WriteOptions::default()) {
                        sent1 += r.accepted;
                    }
                }
                if sent2 < warm.len() {
                    if let Ok(r) = h.server.try_write(s2, &warm[sent2..], WriteOptions::default()) {
                        sent2 += r.accepted;
                    }
                }
                h.step(1_000);
                got1 += read_all_len(&mut h.client, c1).len();
                got2 += read_all_len(&mut h.client, c2).len();
                if got1 >= warm.len()
                    && got2 >= warm.len()
                    && h.server.transport_info(s1).unwrap().unacked == 0
                    && h.server.transport_info(s2).unwrap().unacked == 0
                {
                    break;
                }
            }
            assert_eq!((got1, got2), (warm.len(), warm.len()));
            let cs1 = h.server_core_slot();
            let cs2 = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;
            h.server.maybe_graduate_fast_path(h.server_core());
            h.server.maybe_graduate_fast_path(h.server.connections[s2.slot()].value.as_ref().unwrap().core);
            assert!(h.server.endpoint.fast_path_slot_hot(cs1).is_some_and(|hot| hot.fast_ok()));
            assert!(h.server.endpoint.fast_path_slot_hot(cs2).is_some_and(|hot| hot.fast_ok()));
            h.to_client.borrow_mut().clear();

            // Queue 64 KiB on BOTH fast-path connections without calling push().
            let bulk1 = make_pattern(64 * 1024, 3, 1);
            let bulk2 = make_pattern(64 * 1024, 5, 2);
            assert_eq!(h.server.try_write(s1, &bulk1, WriteOptions::default()).unwrap().accepted, bulk1.len());
            assert_eq!(h.server.try_write(s2, &bulk2, WriteOptions::default()).unwrap().accepted, bulk2.len());
            assert_eq!(h.server.fast_path.as_ref().unwrap().unsent_tx_conns.len(), 2);

            // Drive with `budget.transmit = 2` submissions: each flow should get 1 GSO submission
            // (> 2 wire segments total), proving GSO segments don't exhaust submission budget and
            // flow 1 does not starve flow 2.
            let tso0 = h.server_stats.tx_packet_tso_calls.get();
            let now = h.tick(1_000);
            let rep = h.server.drive(now, WorkBudget::new(64, 2, 64, 64)).unwrap();
            let tso_delta = h.server_stats.tx_packet_tso_calls.get() - tso0;
            assert_eq!(tso_delta, 2, "budget.transmit=2 must allow 2 GSO submissions");
            assert!(rep.transmitted > 2, "report.transmitted must still count wire segments");
            // Deliver all wire frames emitted by that single server drive(tx=2) to client
            // and verify BOTH c1 and c2 received multi-segment GSO data!
            let (mut r1, mut r2) = (Vec::new(), Vec::new());
            while !h.to_client.borrow().is_empty() {
                let now = h.tick(100);
                h.client.drive_step(now, BUDGET);
                r1.extend_from_slice(&read_all_len(&mut h.client, c1));
                r2.extend_from_slice(&read_all_len(&mut h.client, c2));
            }
            assert!(r1.len() >= 2 * 1448 && r2.len() >= 2 * 1448, "both flows must make progress in one drive(tx=2): r1={} r2={}", r1.len(), r2.len());

            // Also verify `budget.transmit = 1` rotates between s1 and s2 across consecutive drives.
            h.to_client.borrow_mut().clear();
            let now = h.tick(1_000);
            let d1 = h.server.drive(now, WorkBudget::new(64, 1, 64, 64)).unwrap();
            assert!(d1.transmitted >= 2);
            let p1 = {
                let f = &h.to_client.borrow()[0];
                u16::from_be_bytes([f[36], f[37]])
            };
            h.to_client.borrow_mut().clear();
            let now = h.tick(1_000);
            let d2 = h.server.drive(now, WorkBudget::new(64, 1, 64, 64)).unwrap();
            assert!(d2.transmitted >= 2);
            let p2 = {
                let f = &h.to_client.borrow()[0];
                u16::from_be_bytes([f[36], f[37]])
            };
            assert_ne!(p1, p2, "rotating cursor must alternate sibling flows at budget.transmit=1");

            // Part B: Bulk fast-path GSO sender cannot starve cold `drive_egress` (e.g. outbound SYN).
            h.to_client.borrow_mut().clear();
            let peer_ip = h.server.connection_info(s1).unwrap().peer.ip();
            let _syn_conn = h.server.connect(SocketAddr::new(peer_ip, 9999)).unwrap();
            let now = h.tick(1_000);
            let rep_mix = h.server.drive(now, WorkBudget::new(64, 2, 64, 64)).unwrap();
            assert!(rep_mix.transmitted >= 2);
            let saw_syn = h.to_client.borrow().iter().any(|frame| {
                frame.len() >= 54
                    && frame[12..14] == [0x08, 0x00]
                    && frame[23] == 6
                    && (frame[14 + usize::from(frame[14] & 0x0f) * 4 + 13] & 0x02) != 0
            });
            assert!(saw_syn, "cold drive_egress SYN must not be starved by bulk fast-path GSO sender");
        }
    }

    #[test]
    fn oom_handoff_no_stall_blocked_close_retire_and_short_promote_safe() {
        // Part A (#133): OOM handoff failure keeps finite next_deadline (no busy-poll),
        // and freeing memory schedules immediate retry delivering 5,792B unacked + 4,096B unsent.
        {
            let mut h = FastPathHarness::stage2(
                1500, 4096, 32, Some(dpdk_tso_caps()), true, |_| {},
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 256 * 1024;
                    cfg.tcp.connection.send_capacity = 64 * 1024;
                    cfg.tcp.connection.send_capacity_max = 64 * 1024;
                },
                7593,
            );
            let cs = h.server_core_slot();
            let (p_fl, p_un) = (make_pattern(5_792, 7, 1), make_pattern(4_096, 11, 2));
            assert_eq!(h.server.try_write(h.s, &p_fl, WriteOptions::default()).unwrap().accepted, p_fl.len());
            h.server.push_step(h.s, h.now);
            assert_eq!(h.server.try_write(h.s, &p_un, WriteOptions::default()).unwrap().accepted, p_un.len());
            h.to_client.borrow_mut().clear();

            h.server.endpoint.set_embedding_charge(256 * 1024);
            assert!(!h.server.sync_conn_fast_state_to_cold_with_reason(cs, h.now, FastPathExitReason::TxFallback).unwrap());
            let now = h.tick(1_000);
            let rep = h.server.drive(now, BUDGET).unwrap();
            assert!(!rep.more_work, "OOM-blocked handoff must not busy-poll");
            assert!(h.server.next_deadline().is_some(), "OOM-blocked handoff must keep finite next_deadline");

            // Free memory: next_deadline becomes Some(now) immediately and drive() retries & delivers!
            h.server.endpoint.set_embedding_charge(0);
            assert_eq!(h.server.next_deadline(), Some(h.server.now()));
            let now = h.tick(1_000);
            let d = h.server.drive(now, BUDGET).unwrap();
            assert!(!h.server.is_fast_path_handoff_pending(cs) && d.transmitted >= 1);
            h.pump_server_to_client(&[p_fl.as_slice(), p_un.as_slice()].concat(), 80, 20_000);
        }

        // Part B (Bug 6): Blocked graceful `close()` keeps `active = true` so incoming peer ACKs
        // still retire fast-path flights while handoff is blocked, then completes close cleanly.
        {
            let mut h = FastPathHarness::stage2(
                1500, 4096, 32, Some(dpdk_tso_caps()), true, |_| {},
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 256 * 1024;
                    cfg.tcp.connection.send_capacity = 64 * 1024;
                    cfg.tcp.connection.send_capacity_max = 64 * 1024;
                },
                7594,
            );
            let cs = h.server_core_slot();
            let payload = make_pattern(1_000, 3, 9);
            assert_eq!(h.server.write_turn(h.s, &payload, true, || h.now).unwrap().0, payload.len());
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 1);

            h.server.endpoint.set_embedding_charge(256 * 1024);
            h.server.close(h.s).unwrap();
            assert!(h.server.is_fast_path_handoff_pending(cs));
            assert!(h.server.fast_path.as_ref().unwrap().native_to_core[h.s.slot()].active());
            assert!(h.server.fast_path.as_ref().unwrap().core_to_native[cs as usize].active);

            // Client receives the flight and sends an ACK back while OOM still holds;
            // server must still have active mapping, retire/unblock, and complete close cleanly.
            let now = h.tick(1_000);
            h.client.drive_step(now, BUDGET);
            assert_eq!(h.read_client_str(), payload);
            h.server.endpoint.set_embedding_charge(0);
            let now = h.tick(1_000);
            h.server.drive_step(now, BUDGET);
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            assert!(!h.server.fast_path.as_ref().unwrap().native_to_core[h.s.slot()].active());
            assert!(!h.server.fast_path.as_ref().unwrap().core_to_native[cs as usize].active);
        }

        // Part C (Bug 2): Short promoted frame in `promote_fast_rx_slot_frame` never touches `payload_ptr`.
        {
            let mut h = FastPathHarness::builder().port(7595).build();
            // Inject a short 4-byte frame at slot_token 0 in active burst, then pass a
            // `FastRxSlot` with null `payload_ptr` and `frame_payload_off + payload_len > 4`:
            // before Bug 2 fix, the match guard fell through to `Ok(_)` and dereferenced `payload_ptr` (UB/SIGSEGV).
            h.to_server.borrow_mut().push_back(vec![0u8; 4]);
            let mut raw = [RxBurstSlot::default(); 1];
            assert_eq!(h.server.io.receive_rx_burst(&mut raw).unwrap(), 1);
            let bad_slot = FastRxSlot {
                payload_ptr: core::ptr::null(),
                generation: 0,
                slot_token: raw[0].slot_token,
                payload_len: 100,
                frame_payload_off: 54,
            };
            let res = h.server.promote_fast_rx_slot_frame(bad_slot);
            assert!(res.is_err() && h.server.is_stopped());
            h.server.io.release_rx_burst(1);
        }
    }

    #[test]
    fn pipelined_pto_tlp_partial_ack_regraduates_live_flights_without_cold_noise() {
        let mut h = FastPathHarness::builder().connect(false).port(7596).build_with(
            |cfg| {
                cfg.tcp.connection.delayed_ack_us = 0;
                cfg.tcp.connection.adaptive_ack = false;
            },
            |cfg| {
                cfg.tcp.connection.delayed_ack_us = 0;
                cfg.tcp.connection.adaptive_ack = false;
            },
        );
        let pairs = h.connect_n(2, true);
        let ((c1, s1), (c2, s2)) = (pairs[0], pairs[1]);
        let s1_core = h.server.connections[s1.slot()].value.as_ref().unwrap().core;
        let s1_slot = s1_core.index() as u32;
        let s2_slot = h.server.connections[s2.slot()].value.as_ref().unwrap().core.index() as u32;

        // Warm both flows with short ~500us RTT rounds so `s1` and `s2` are graduated with
        // small SRTT (~500us -> `pto_us ≈ 3ms`) and `s2` stays `FAST_PATH_OK` as an active sibling.
        for _ in 0..4 {
            let now = h.tick(500);
            h.client.write_turn(c1, b"warm-req-1", true, || now).unwrap();
            h.client.write_turn(c2, b"warm-req-2", true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut h.server, s1), b"warm-req-1");
            assert_eq!(read_all_len(&mut h.server, s2), b"warm-req-2");
            h.server.write_turn(s1, b"warm-rep-1", true, || now).unwrap();
            h.server.write_turn(s2, b"warm-rep-2", true, || now).unwrap();
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut h.client, c1), b"warm-rep-1");
            assert_eq!(read_all_len(&mut h.client, c2), b"warm-rep-2");
            h.server.drive_step(now, BUDGET);
        }
        assert!(h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok()));
        assert!(h.server.endpoint.fast_path_slot_hot(s2_slot).is_some_and(|hot| hot.fast_ok()));
        assert_eq!(h.server.fast_path_active_flows(), 2);

        // Pipeline depth=4 replies on `s1` while on fast path, holding wire frames so PTO fires.
        let mut expected_c1 = Vec::new();
        for i in 0..4u8 {
            let now = h.tick(20);
            let msg = [0x30u8 + i; 64];
            expected_c1.extend_from_slice(&msg);
            assert_eq!(h.server.write_turn(s1, &msg, true, || now).unwrap().0, msg.len());
        }
        assert!(h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok() && hot.has_flight()));
        let held_d4: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
        assert_eq!(held_d4.len(), 4);

        let pto_us = h.server.endpoint.fast_path_effective_pto_us(s1_slot);
        assert!(pto_us < 20_000, "expected short d4 PTO, got {pto_us}us");
        let st0 = h.server.fast_path_stats();
        let probes0 = h.server.stack_counters().loss_probes;
        let timeouts0 = h.server.endpoint.loss_counters().timeouts;

        // Advance past PTO (far below the 200 ms RTO margin): triggers `PtoPromotion` -> cold TLP probe (`mark_retransmitted`).
        let now = h.tick(u64::from(pto_us) + 500);
        h.server.drive_step(now, BUDGET);
        let st1 = h.server.fast_path_stats();
        assert!(!h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok()));
        assert!(h.server.endpoint.fast_path_slot_hot(s2_slot).is_some_and(|hot| hot.fast_ok()));
        assert_eq!(st1.pto_promotions, st0.pto_promotions + 1);
        assert_eq!(st1.exit_count(FastPathExitReason::PtoPromotion), st0.exit_count(FastPathExitReason::PtoPromotion) + 1);
        assert_eq!(h.server.stack_counters().loss_probes, probes0 + 1);
        assert_eq!(h.server.endpoint.loss_counters().timeouts, timeouts0);
        assert_eq!(h.server.transport_info(s1).unwrap().unacked, 4);

        // Capture the cold TLP probe, and keep `s1` continuously pipelined (`send.len() > 0` at ALL times)
        // by holding the newest flight one step behind on the wire so `SendBuffer` NEVER drains to empty.
        let tlp_frames: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
        assert!(!tlp_frames.is_empty());
        let tail_flight = [0x99u8; 64];
        expected_c1.extend_from_slice(&tail_flight);
        assert_eq!(h.server.write_turn(s1, &tail_flight, true, || now).unwrap().0, tail_flight.len());
        let mut held_next: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
        assert!(!held_next.is_empty());
        assert_eq!(h.server.transport_info(s1).unwrap().unacked, 5);

        let snf0 = h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast);
        let rx_exit0 = h.server.fast_path_stats().exit_count(FastPathExitReason::RxFallback);
        let rec_rej0 = h.server.fast_path_stats().graduate_reject_count(FastPathGraduateRejectReason::RecoveryOrEcn);

        // Deliver the original 4 frames + TLP probe to client (NOT `held_next` yet!) so client's
        // cumulative ACK retires the TLP-marked prefix while `s1` STILL has `held_next` unacked in flight!
        h.to_client.borrow_mut().extend(held_d4);
        h.to_client.borrow_mut().extend(tlp_frames);
        let now = h.tick(500);
        h.client.drive_step(now, BUDGET);
        let mut got_c1 = read_all_len(&mut h.client, c1);
        assert_eq!(got_c1.len(), 256);

        // Send a request from `c1` -> `s1` so `s1` processes cold RX + read while `s2` stays fast.
        h.client.write_turn(c1, b"pipe-req-after-tlp", true, || now).unwrap();
        let now = h.tick(500);
        h.server.drive_step(now, BUDGET);
        assert_eq!(read_all_len(&mut h.server, s1), b"pipe-req-after-tlp");
        // Verify `SendBuffer` NEVER emptied (`held_next` is still unacked in flight!).
        assert_eq!(h.server.transport_info(s1).unwrap().unacked, 1);

        // Keep pipelining one flight ahead (`unacked >= 1` at every step, NEVER emptying `SendBuffer`)
        // until `s1` re-graduates back onto `FAST_PATH_OK` with live flights.
        for k in 0..4u8 {
            if h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok()) {
                break;
            }
            let next_msg = [0xA0u8 + k; 64];
            expected_c1.extend_from_slice(&next_msg);
            let now = h.tick(200);
            assert_eq!(h.server.write_turn(s1, &next_msg, true, || now).unwrap().0, next_msg.len());
            let new_held: Vec<_> = h.to_client.borrow_mut().drain(..).collect();
            assert!(!new_held.is_empty());
            // Deliver ONLY the previous `held_next`, keeping `new_held` unacked on the wire.
            h.to_client.borrow_mut().extend(core::mem::replace(&mut held_next, new_held));
            let now = h.tick(500);
            h.client.drive_step(now, BUDGET);
            got_c1.extend_from_slice(&read_all_len(&mut h.client, c1));
            assert!(h.server.transport_info(s1).unwrap().unacked >= 1, "send buffer must remain non-empty");
            h.client.write_turn(c1, b"pipe-req", true, || now).unwrap();
            let now = h.tick(500);
            h.server.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut h.server, s1), b"pipe-req");
            assert!(
                h.server.transport_info(s1).unwrap().unacked >= 1
                    || h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.has_flight()),
                "send/fast flight must remain non-empty across re-graduation",
            );
        }

        // Core P0 assertion: `s1` MUST cleanly re-graduate back onto `FAST_PATH_OK` with live flights!
        assert!(
            h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok() && hot.has_flight()),
            "d4 flow must re-graduate onto FAST_PATH_OK with live flights after partial ACK retires TLP prefix; state={:?}",
            h.server.endpoint.fast_path_conn_state(s1_core),
        );
        // Core P1 assertions: cold RX on `s1` while `s2` was fast did NOT inflate `SlotNotFast`,
        // did NOT overwrite `pending_exit_reason` / log spurious `RxFallback` exits, and did NOT spam `RecoveryOrEcn`.
        let st2 = h.server.fast_path_stats();
        assert_eq!(st2.rx_fallback_count(FastPathRxFallbackReason::SlotNotFast), snf0);
        assert_eq!(st2.exit_count(FastPathExitReason::RxFallback), rx_exit0);
        assert_eq!(st2.graduate_reject_count(FastPathGraduateRejectReason::RecoveryOrEcn), rec_rej0);

        // Release final held flight and drain remaining replies, confirming byte-exact delivery.
        h.to_client.borrow_mut().extend(held_next);
        for _ in 0..16 {
            h.step(500);
            got_c1.extend_from_slice(&read_all_len(&mut h.client, c1));
            if got_c1.len() == expected_c1.len() && h.server.transport_info(s1).unwrap().unacked == 0 {
                break;
            }
        }
        assert_eq!(got_c1, expected_c1);
        assert!(h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok()));

        // Verify `fast_path_note_next_exit_reason` preserves first reason on `fast_ok` and ignores cold slots.
        h.server.endpoint.fast_path_note_next_exit_reason(s1_slot, FastPathExitReason::TxFallback);
        h.server.endpoint.fast_path_note_next_exit_reason(s1_slot, FastPathExitReason::RxFallback);
        assert!(h.server.sync_conn_fast_state_to_cold_with_reason(s1_slot, h.now, FastPathExitReason::ApiControl).unwrap());
        assert_eq!(h.server.endpoint.fast_path_conn_state(s1_core).unwrap().last_exit_reason, Some(FastPathExitReason::TxFallback));
        h.server.endpoint.fast_path_note_next_exit_reason(s1_slot, FastPathExitReason::ApiControl);
        h.server.maybe_graduate_fast_path(s1_core);
        assert!(h.server.endpoint.fast_path_slot_hot(s1_slot).is_some_and(|hot| hot.fast_ok()));
        assert!(h.server.sync_conn_fast_state_to_cold_with_reason(s1_slot, h.now, FastPathExitReason::EgressInvalidated).unwrap());
        assert_eq!(h.server.endpoint.fast_path_conn_state(s1_core).unwrap().last_exit_reason, Some(FastPathExitReason::EgressInvalidated));
    }

    #[test]
    fn delack_burst_deadline_and_arm_ring_match_across_fast_and_ns_sub_us_adaptive_regimes() {
        let ns_tb = CallerTimebase { units_per_second: 1_000_000_000, ..CallerTimebase::default() };

        // 1. Fixed non-adaptive regime on nanosecond timebase.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7081).build_with(
                |cfg| {
                    cfg.tcp.connection.timebase = ns_tb;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.connection.timebase = ns_tb;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 60_000;
                },
            );
            (h.c, h.s) = h.connect_extra();
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_ticks_for_hot(cs, hot.hot_flags), 60_000_000);

            let rx_at = h.tick(1_000);
            h.client.write_turn(h.c, b"fixed-ns", true, || rx_at).unwrap();
            h.server.drive_step(rx_at, BUDGET);
            assert_eq!(h.read_server_str(), b"fixed-ns");
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.active_fast_rx_count, fp.delack_ring.live_count()), (1, 0));
            let active_due = h.server.next_deadline();
            assert_eq!(active_due, Some(rx_at + 60_000_000));

            // Next drive finishes the unreplied burst and arms `delack_ring` via `arm_unreplied_burst_delacks`.
            let arm_at = h.tick(100);
            h.server.drive_step(arm_at, BUDGET);
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.active_fast_rx_count, fp.delack_ring.live_count()), (0, 1));
            assert_eq!(fp.delack_ring.earliest_deadline(), active_due);
            assert_eq!(h.server.next_deadline(), active_due);
        }

        // 2. Adaptive regime on nanosecond timebase: both fast `ATO_AT_FLOOR` (40 ms) and slow
        //    above-floor sub-µs ns-tail (`40ms -> 30,001us -> 1,000us -> 45,000,500ns` -> `45,000,000ns`).
        {
            let mut h = FastPathHarness::builder().connect(false).port(7082).build_with(
                |cfg| {
                    cfg.tcp.connection.timebase = ns_tb;
                    cfg.tcp.connection.adaptive_ack = false;
                    cfg.tcp.connection.delayed_ack_us = 0;
                },
                |cfg| {
                    cfg.tcp.connection.timebase = ns_tb;
                    cfg.tcp.connection.adaptive_ack = true;
                    cfg.tcp.connection.delayed_ack_us = 200_000;
                },
            );
            (h.c, h.s) = h.connect_extra();
            h.graduate_adaptive_ack();
            let cs = h.server_core_slot();
            for _ in 0..16 {
                let now = h.tick(1_000);
                h.client.write_turn(h.c, b"ping", true, || now).unwrap();
                h.server.drive_step(now, BUDGET);
                assert_eq!(h.read_server_str(), b"ping");
                h.server.write_turn(h.s, b"pong", true, || now).unwrap();
                h.client.drive_step(now, BUDGET);
                assert_eq!(h.read_client_str(), b"pong");
                h.server.drive_step(now, BUDGET);
            }
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_ticks_for_hot(cs, hot.hot_flags), 40_000_000);

            // Fast `ATO_AT_FLOOR` unreplied burst: `fast_path_active_burst_delack_deadline` == `arm_unreplied_burst_delacks`.
            let rx_floor = h.tick(1_000);
            h.client.write_turn(h.c, b"at-floor", true, || rx_floor).unwrap();
            h.server.drive_step(rx_floor, BUDGET);
            assert_eq!(h.read_server_str(), b"at-floor");
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.active_fast_rx_count, fp.delack_ring.live_count()), (1, 0));
            let floor_due = h.server.next_deadline();
            assert_eq!(floor_due, Some(rx_floor + 40_000_000));

            let arm_floor = h.tick(100);
            h.server.drive_step(arm_floor, BUDGET);
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.active_fast_rx_count, fp.delack_ring.live_count()), (0, 1));
            assert_eq!(fp.delack_ring.earliest_deadline(), floor_due);
            assert_eq!(h.server.next_deadline(), floor_due);

            // Reply clears delack ring and keeps server on fast path at floor before sub-us tail sequence.
            h.server.write_turn(h.s, b"ok!!", true, || arm_floor).unwrap();
            h.client.drive_step(arm_floor, BUDGET);
            assert_eq!(h.read_client_str(), b"ok!!");
            h.server.drive_step(arm_floor, BUDGET);
            assert_eq!(h.server.fast_path.as_ref().unwrap().delack_ring.live_count(), 0);
            assert!(h.server_fast_ok());

            // Slow above-floor sub-µs ns-tail sequence (`40ms -> 30,001us -> 1,000us -> 45,000,500ns` -> `45,000,000ns`).
            let t_gap30 = h.tick(30_001);
            assert_eq!(t_gap30 - arm_floor, 30_001_000);
            h.client.write_turn(h.c, b"gap30", true, || t_gap30).unwrap();
            h.server.drive_step(t_gap30, BUDGET);
            assert_eq!(h.read_server_str(), b"gap30");
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_us(cs), 50_001);
            h.server.write_turn(h.s, b"ack30", true, || t_gap30).unwrap();
            h.client.drive_step(t_gap30, BUDGET);
            assert_eq!(h.read_client_str(), b"ack30");
            h.server.drive_step(t_gap30, BUDGET);

            let rx_subus = h.tick(1_000);
            assert_eq!(rx_subus - t_gap30, 1_000_000);
            h.client.write_turn(h.c, b"subus", true, || rx_subus).unwrap();
            h.server.drive_step(rx_subus, BUDGET);
            assert_eq!(h.read_server_str(), b"subus");
            let hot = *h.server.endpoint.fast_path_slot_hot(cs).unwrap();
            assert!(hot.fast_ok());
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_us(cs), 45_000);
            assert_eq!(h.server.endpoint.fast_path_delayed_ack_ticks_for_hot(cs, hot.hot_flags), 45_000_000);

            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.active_fast_rx_count, fp.delack_ring.live_count()), (1, 0));
            let active_subus_due = h.server.next_deadline();
            assert_eq!(active_subus_due, Some(rx_subus + 45_000_000));

            let arm_subus = h.tick(100);
            h.server.drive_step(arm_subus, BUDGET);
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.active_fast_rx_count, fp.delack_ring.live_count()), (0, 1));
            assert_eq!(fp.delack_ring.earliest_deadline(), active_subus_due);
            assert_eq!(h.server.next_deadline(), active_subus_due);

            // The ACK leaves at the truncated `rx_subus + 45,000,000 ns`, from the fast path, and no
            // timer of the stack is left for the exact `45,000,500 ns`.
            let prom0 = h.server.fast_path_stats().delack_promotions;
            h.server.drive_step(rx_subus + 45_000_000 - 1, BUDGET);
            assert_eq!(h.server.fast_path_stats().delack_promotions, prom0);
            h.server.drive_step(rx_subus + 45_000_000, BUDGET);
            assert_eq!(h.server.fast_path_stats().delack_promotions, prom0 + 1);
            assert_eq!(h.server.next_deadline(), None);
            assert!(h.server_fast_ok());
            h.client.drive_step(rx_subus + 45_000_000, BUDGET);
            assert_eq!(h.client.transport_info(h.c).unwrap().unacked, 0);
        }
    }

    #[test]
    fn rx_burst_single_hash_stale_stage_invalidation_and_mixed_burst_parity() {
        // Part A: Full `RX_BURST_MAX = 64` non-FDIR (`fdir_mark == 0`) mixed burst combining
        // FastData, mid-burst RST closing a graduated flow followed immediately by a packet with
        // the closed flow's exact 4-tuple (proves `staged_idx = usize::MAX` invalidation), ARP,
        // `SlotNotFast` cold flow (`T0-1` noise suppression), `FastPureAck`, and back-to-back
        // same-flow `FastData` (`slot_busy` -> `move_active_fast_rx_to_pending`).
        {
            let mut h = FastPathHarness::builder().connect(false).port(7085).build_with(
                |cfg| {
                    cfg.tcp.max_connections = 128;
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.max_connections = 128;
                    cfg.tcp.connection.delayed_ack_us = 10_000;
                    cfg.tcp.connection.adaptive_ack = false;
                },
            );
            let pairs = h.connect_n(5, true);
            let ((c0, s0), (c1, s1), (c2, s2), (c3, s3), (c4, s4)) =
                (pairs[0], pairs[1], pairs[2], pairs[3], pairs[4]);
            let s1_core = h.server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
            let s3_core = h.server.connections[s3.slot()].value.as_ref().unwrap().core.index() as u32;
            let s4_core = h.server.connections[s4.slot()].value.as_ref().unwrap().core.index() as u32;

            // Demote `s4` to cold so it arrives as `SlotNotFast` inside the mixed burst.
            assert!(
                h.server
                    .sync_conn_fast_state_to_cold_with_reason(
                        s4_core,
                        h.now,
                        FastPathExitReason::ApiControl,
                    )
                    .unwrap()
            );
            assert!(!h.server.endpoint.fast_path_slot_hot(s4_core).unwrap().fast_ok());

            // Arm a single in-flight reply on `s3` and capture `c3`'s pure-ACK frame for the burst.
            let now = h.tick(500);
            h.server.write_turn(s3, b"s3-reply", true, || now).unwrap();
            assert!(h.server.endpoint.fast_path_slot_hot(s3_core).unwrap().has_flight());
            h.client.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut h.client, c3), b"s3-reply");
            let s3_pure_ack: Vec<u8> = h.to_server.borrow_mut().pop_front().unwrap();
            assert!(h.to_server.borrow().is_empty());

            // Capture a valid data packet on `c1` BEFORE aborting `c1`, then abort `c1` to get RST.
            let now = h.tick(100);
            h.client.write_turn(c1, b"stale-after-rst", true, || now).unwrap();
            let c1_post_rst_pkt = h.to_server.borrow_mut().pop_front().unwrap();
            h.client.abort(c1).unwrap();
            h.client.drive_step(now, BUDGET);
            let c1_rst_pkt = h.to_server.borrow_mut().pop_front().unwrap();
            assert!(h.to_server.borrow().is_empty());

            // Build exact `RX_BURST_MAX = 64` mixed burst frames in order.
            let mut burst_frames: Vec<Vec<u8>> = Vec::with_capacity(RX_BURST_MAX);
            let mut exp_s0 = Vec::new();
            let mut exp_s2 = Vec::new();
            let mut exp_s3 = Vec::new();
            let mut exp_s4 = Vec::new();

            // Slot 0: fast data on `s0` (Stage 1 pre-hashes slot 1 `c1_rst_pkt` -> `Some(s1_core)`).
            h.client.write_turn(c0, b"lead0", true, || now).unwrap();
            exp_s0.extend_from_slice(b"lead0");
            burst_frames.push(h.to_server.borrow_mut().pop_front().unwrap());

            // Slot 1: `RST` on `s1` (Stage 1 pre-hashes slot 2 `c1_post_rst_pkt` -> `Some(s1_core)`,
            // then `SlowPath` resets `staged_idx = usize::MAX` and closes `s1`).
            burst_frames.push(c1_rst_pkt);

            // Slot 2: packet with `s1`'s exact 4-tuple immediately after `RST` in the SAME burst.
            burst_frames.push(c1_post_rst_pkt);

            // Slot 3: non-IPv4 ARP frame (hits `!rx_classified` slow path).
            let mut arp = vec![0u8; 60];
            arp[0..6].copy_from_slice(&[0xff; 6]);
            arp[6..12].copy_from_slice(&CLIENT_MAC);
            arp[12..14].copy_from_slice(&[0x08, 0x06]);
            burst_frames.push(arp);

            // Slot 4: cold flow `s4` data (`SlotNotFast`, T0-1 suppresses noise).
            h.client.write_turn(c4, b"cold4", true, || now).unwrap();
            exp_s4.extend_from_slice(b"cold4");
            burst_frames.push(h.to_server.borrow_mut().pop_front().unwrap());

            // Slot 5: `FastPureAck` on `s3` retiring `s3-reply`.
            burst_frames.push(s3_pure_ack);

            // Slots 6..64: 58 fast data packets interleaved across `s0`, `s2`, `s3`
            // (including back-to-back frames on `s2`/`s3` hitting `slot_busy`).
            let targets = [(c0, 0usize), (c2, 2), (c2, 2), (c3, 3), (c3, 3)];
            for k in 0..(RX_BURST_MAX - burst_frames.len()) {
                let (cid, which) = targets[k % targets.len()];
                let msg = format!("m{k:02}");
                h.client.write_turn(cid, msg.as_bytes(), true, || now).unwrap();
                match which {
                    0 => exp_s0.extend_from_slice(msg.as_bytes()),
                    2 => exp_s2.extend_from_slice(msg.as_bytes()),
                    3 => exp_s3.extend_from_slice(msg.as_bytes()),
                    _ => unreachable!(),
                }
                burst_frames.push(h.to_server.borrow_mut().pop_front().unwrap());
            }
            assert_eq!(burst_frames.len(), RX_BURST_MAX);
            h.to_server.borrow_mut().extend(burst_frames);

            let snf0 = h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast);
            let b0 = h.server_stats.rx_burst_calls.get();
            let now = h.tick(200);
            let rep = h.server.drive(now, WorkBudget::new(RX_BURST_MAX, 128, 128, 128)).unwrap();
            assert_eq!(h.server_stats.rx_burst_calls.get(), b0 + 1);
            assert_eq!(rep.received, RX_BURST_MAX);
            assert!(!h.server.endpoint.fast_path_slot_hot(s1_core).unwrap().fast_ok());
            assert!(!h.server.endpoint.fast_path_slot_hot(s3_core).unwrap().has_flight());
            assert_eq!(
                h.server.fast_path_stats().rx_fallback_count(FastPathRxFallbackReason::SlotNotFast),
                snf0,
                "T0-1 must suppress SlotNotFast noise on already-cold s4",
            );
            assert_eq!(read_all_len(&mut h.server, s0), exp_s0);
            assert_eq!(read_all_len(&mut h.server, s2), exp_s2);
            assert_eq!(read_all_len(&mut h.server, s3), exp_s3);
            assert_eq!(read_all_len(&mut h.server, s4), exp_s4);
        }

        // Part B: Mid-burst pure-ACK graduation immediately followed by data for the newly
        // graduated flow in the SAME burst (also exercises SW L4 checksum path `l4_good = false`).
        for sw_l4 in [false, true] {
            let mut builder = FastPathHarness::builder().connect(false).port(7086 + u16::from(sw_l4));
            if sw_l4 {
                builder = builder.server_af_packet_sw();
            }
            let mut h = builder.build_with(
                |cfg| {
                    cfg.tcp.max_connections = 8;
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.max_connections = 8;
                    cfg.tcp.connection.delayed_ack_us = 10_000;
                    cfg.tcp.connection.adaptive_ack = false;
                },
            );
            let pairs = h.connect_n(2, true);
            let ((c0, s0), (c1, s1)) = (pairs[0], pairs[1]);
            let s0_core = h.server.connections[s0.slot()].value.as_ref().unwrap().core.index() as u32;
            let s1_core = h.server.connections[s1.slot()].value.as_ref().unwrap().core.index() as u32;
            assert!(h.server.endpoint.fast_path_slot_hot(s0_core).unwrap().fast_ok());

            // Send a reply on `s1`, then demote `s1` to cold (`!fast_ok()`) so `c1`'s pure ACK
            // hits `SlotNotFast` and re-graduates `s1` back onto `FAST_PATH_OK` mid-burst.
            let now = h.tick(500);
            h.server.write_turn(s1, b"cold-rep", true, || now).unwrap();
            assert!(
                h.server
                    .sync_conn_fast_state_to_cold_with_reason(
                        s1_core,
                        now,
                        FastPathExitReason::ApiControl,
                    )
                    .unwrap()
            );
            assert!(!h.server.endpoint.fast_path_slot_hot(s1_core).unwrap().fast_ok());
            h.client.drive_step(now, BUDGET);
            assert_eq!(read_all_len(&mut h.client, c1), b"cold-rep");
            let c1_pure_ack = h.to_server.borrow_mut().pop_front().unwrap();
            // Client sends a follow-up data frame for `s1` and two fast frames for `s0`.
            h.client.write_turn(c1, b"post-grad-fast", true, || now).unwrap();
            let c1_data = h.to_server.borrow_mut().pop_front().unwrap();
            h.client.write_turn(c0, b"lead0", true, || now).unwrap();
            let c0_data_0 = h.to_server.borrow_mut().pop_front().unwrap();
            h.client.write_turn(c0, b"lead1", true, || now).unwrap();
            let c0_data_1 = h.to_server.borrow_mut().pop_front().unwrap();
            assert!(h.to_server.borrow().is_empty());

            // Queue `[c0_data_0 (fast), c1_pure_ack (SlotNotFast -> re-graduates s1 mid-burst),
            // c0_data_1 (fast -> fresh lookup after staged_idx invalidation), c1_data (hits fast path!)]`.
            h.to_server.borrow_mut().extend([c0_data_0, c1_pure_ack, c0_data_1, c1_data]);
            let now = h.tick(200);
            let rep = h.server.drive(now, BUDGET).unwrap();
            assert_eq!(rep.received, 4);
            assert!(
                h.server.endpoint.fast_path_slot_hot(s1_core).unwrap().fast_ok(),
                "s1 must graduate mid-burst on pure ACK (sw_l4={sw_l4})",
            );
            assert_eq!(
                h.server.fast_path.as_ref().unwrap().active_fast_rx_live,
                2,
                "both c0 and newly graduated s1 must land on active fast RX slots (sw_l4={sw_l4})",
            );
            assert_eq!(read_all_len(&mut h.server, s0), b"lead0lead1");
            assert_eq!(read_all_len(&mut h.server, s1), b"post-grad-fast");
        }

        // Part C: Hoisted `empty_reader` invalidation + exact `receive_work` / `report.received`
        // parity on mid-burst backend error inside `drive_rx_burst_core`.
        {
            let mut h = FastPathHarness::builder().connect(false).port(7088).build_with(
                |cfg| {
                    cfg.tcp.max_connections = 8;
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.max_connections = 8;
                    cfg.tcp.connection.delayed_ack_us = 10_000;
                    cfg.tcp.connection.adaptive_ack = false;
                },
            );
            let pairs = h.connect_n(2, true);
            let ((c0, s0), (c1, s1)) = (pairs[0], pairs[1]);

            // Prime `empty_reader` on `s0` via the cold `try_read` path, then re-graduate `s0`
            // on the exact same clock so `empty_reader == Some(s0)` enters `drive_rx_burst_core`.
            let s0_core = h.server.connections[s0.slot()].value.as_ref().unwrap().core;
            let s0_slot = s0_core.index() as u32;
            let same_now = h.now;
            assert!(
                h.server
                    .sync_conn_fast_state_to_cold_with_reason(
                        s0_slot,
                        same_now,
                        FastPathExitReason::ApiControl,
                    )
                    .unwrap()
            );
            let mut scratch = [0u8; 16];
            for _ in 0..2 {
                assert!(matches!(
                    h.server.try_read(s0, &mut scratch),
                    Err(Error::WouldBlock(BlockReason::Receive))
                ));
                if h.server.empty_reader == Some(s0) {
                    break;
                }
            }
            assert_eq!(h.server.empty_reader, Some(s0));
            h.server.maybe_graduate_fast_path(s0_core);
            assert!(h.server.endpoint.fast_path_slot_hot(s0_slot).unwrap().fast_ok());
            assert_eq!(h.server.empty_reader, Some(s0));

            // FastData only on `s1` inside `drive_rx_burst_fast_path` must NOT clear `empty_reader` for `s0`.
            h.client.write_turn(c1, b"only-s1", true, || same_now).unwrap();
            let (mut rw1, mut rep1) = (0usize, DriveReport::default());
            h.server.drive_rx_burst_fast_path(same_now, 64, 64, &mut rw1, &mut rep1).unwrap();
            assert_eq!((rw1, rep1.received), (1, 1));
            assert_eq!(h.server.empty_reader, Some(s0));
            assert_eq!(read_all_len(&mut h.server, s1), b"only-s1");

            // Multi-packet burst hitting `s1` then `s0` inside `drive_rx_burst_fast_path` MUST clear `empty_reader` for `s0`.
            h.client.write_turn(c1, b"m-s1", true, || same_now).unwrap();
            h.client.write_turn(c0, b"m-s0", true, || same_now).unwrap();
            let (mut rw2, mut rep2) = (0usize, DriveReport::default());
            h.server.drive_rx_burst_fast_path(same_now, 64, 64, &mut rw2, &mut rep2).unwrap();
            assert_eq!((rw2, rep2.received), (2, 2));
            assert_eq!(h.server.empty_reader, None);
            assert_eq!(read_all_len(&mut h.server, s0), b"m-s0");
            assert_eq!(read_all_len(&mut h.server, s1), b"m-s1");

            // Mid-burst backend error at slot index 2 (back-to-back >256B frames on `s1` force
            // `promote_rx_slot(1)` inside `move_active_fast_rx_to_pending` -> injected failure):
            // `receive_work` and `report.received` must both advance by exactly 2.
            let big = [0x5Au8; 300];
            let now = h.tick(100);
            h.client.write_turn(c0, b"slot0-ok", true, || now).unwrap();
            h.client.write_turn(c1, &big, true, || now).unwrap();
            h.client.write_turn(c1, &big, true, || now).unwrap();
            h.client.write_turn(c0, b"slot3-unreached", true, || now).unwrap();
            assert_eq!(h.to_server.borrow().len(), 4);
            h.server_stats.fail_promote_slot.set(Some(1));
            let mut receive_work = 0usize;
            let mut report = DriveReport::default();
            let res = h.server.drive_rx_burst_fast_path(now, 64, 64, &mut receive_work, &mut report);
            assert!(matches!(res, Err(Error::Backend(_))), "expected backend error, got {res:?}");
            assert_eq!((receive_work, report.received), (2, 2));
        }
    }

    #[test]
    fn transmit_fast_path_frame_staged_direct_fallbacks_and_sw_csum_parity() {
        #[derive(Clone, Copy, Eq, PartialEq, Debug)]
        enum Mode {
            InPlaceAcceptAll,
            Fallback1CopyHwIpv4,
            Fallback2RetryInPlaceSwIpv4,
            Fallback2RetryCopySwIpv4,
            CopyOnlyAcceptHwIpv4,
            CopyOnlyFallbackSwIpv4,
        }

        struct DirectTxMockIo {
            mode: Mode,
            in_place_calls: Vec<FastPathTxFlags>,
            copy_calls: Vec<FastPathTxFlags>,
            frames: Vec<(Vec<u8>, FastPathTxFlags, bool)>,
        }

        impl DirectTxMockIo {
            fn new(mode: Mode) -> Self {
                Self {
                    mode,
                    in_place_calls: Vec::new(),
                    copy_calls: Vec::new(),
                    frames: Vec::new(),
                }
            }
        }

        impl PacketIo for DirectTxMockIo {
            fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
            fn receive(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
            fn transmit(&mut self, _: &[u8]) -> io::Result<TxOutcome> { Ok(TxOutcome::Submitted) }
            fn fast_path_in_place_tx_supported(&self) -> bool {
                !matches!(self.mode, Mode::CopyOnlyAcceptHwIpv4 | Mode::CopyOnlyFallbackSwIpv4)
            }
            fn transmit_fast_path_in_place_staged(
                &mut self,
                len: usize,
                flags: FastPathTxFlags,
                write: impl FnOnce(&mut [u8]),
            ) -> core::result::Result<TxOutcome, TransmitError> {
                self.in_place_calls.push(flags);
                let accept = match self.mode {
                    Mode::InPlaceAcceptAll => true,
                    Mode::Fallback1CopyHwIpv4 => false,
                    Mode::Fallback2RetryInPlaceSwIpv4 => !flags.ipv4_checksum_offload,
                    Mode::Fallback2RetryCopySwIpv4 => false,
                    Mode::CopyOnlyAcceptHwIpv4 | Mode::CopyOnlyFallbackSwIpv4 => false,
                };
                if !accept {
                    return Err(TransmitError::Unsupported);
                }
                let mut buf = vec![0xAAu8; len];
                write(&mut buf);
                self.frames.push((buf, flags, true));
                Ok(TxOutcome::Submitted)
            }
            fn transmit_fast_path_copy_staged(
                &mut self,
                header: &[u8],
                payload: &[u8],
                flags: FastPathTxFlags,
            ) -> core::result::Result<TxOutcome, TransmitError> {
                self.copy_calls.push(flags);
                let accept = match self.mode {
                    Mode::InPlaceAcceptAll | Mode::Fallback1CopyHwIpv4 | Mode::CopyOnlyAcceptHwIpv4 => true,
                    Mode::Fallback2RetryInPlaceSwIpv4
                    | Mode::Fallback2RetryCopySwIpv4
                    | Mode::CopyOnlyFallbackSwIpv4 => !flags.ipv4_checksum_offload,
                };
                if !accept {
                    return Err(TransmitError::Unsupported);
                }
                let mut buf = Vec::with_capacity(header.len() + payload.len());
                buf.extend_from_slice(header);
                buf.extend_from_slice(payload);
                self.frames.push((buf, flags, false));
                Ok(TxOutcome::Submitted)
            }
        }

        let prefix = EgressPrefix::new(CLIENT_MAC, SERVER_MAC, [10, 0, 0, 1], 0, 64, 1480);
        let peer_ip = [10, 0, 0, 2];
        let ipv4_dst_be = u32::from_be_bytes(peer_ip);

        for has_ts in [false, true] {
            let mut hot = ntcp::HotFastPathConn::default();
            hot.wire_ports = (8080u32 << 16) | 40001u32;
            hot.ipv4_dst = ipv4_dst_be;
            hot.rcv_nxt = 0x1122_3344;
            hot.ts_offset = 0x0001_0000;
            hot.ts_recent = 0x0000_4321;
            hot.hot_flags = ntcp::FAST_PATH_OK | if has_ts { ntcp::FAST_PATH_FLAG_TIMESTAMPS } else { 0 };
            let pseudo_seed = {
                let mut sum = 0u64;
                let src_ip = [10u8, 0, 0, 1];
                for chunk in src_ip.chunks_exact(2).chain(peer_ip.chunks_exact(2)) {
                    sum += u64::from(u16::from_be_bytes([chunk[0], chunk[1]]));
                }
                sum += 6u64; // TCP protocol
                while (sum >> 16) != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                sum as u16
            };

            let tcp_len: usize = if has_ts { 32 } else { 20 };
            for payload_len in [0usize, 1, 7, 8, 15, 16, 31, 32, 63, 64, 128, 129, 1448] {
                let payload = make_pattern(payload_len, 29, 7);
                let tcp_total = (tcp_len + payload_len) as u16;
                let csum = {
                    let s = u32::from(pseudo_seed) + u32::from(tcp_total);
                    let s = (s & 0xffff) + (s >> 16);
                    ((s & 0xffff) + (s >> 16)) as u16
                };
                let tcp_hdr = FastPathTcpHdr::from_hot(
                    &hot,
                    0x5566_7788,
                    ntcp::wire::ACK | ntcp::wire::PSH,
                    0x4321,
                    csum,
                    0x0000_0999,
                );

                // Reference frame via existing `transmit_fast_path_frame_staged`.
                for tcp_csum_offload in [true, false] {
                    for mode in [
                        Mode::InPlaceAcceptAll,
                        Mode::Fallback1CopyHwIpv4,
                        Mode::Fallback2RetryInPlaceSwIpv4,
                        Mode::Fallback2RetryCopySwIpv4,
                        Mode::CopyOnlyAcceptHwIpv4,
                        Mode::CopyOnlyFallbackSwIpv4,
                    ] {
                        let mut ref_io = DirectTxMockIo::new(mode);
                        let mut ref_ipv4_offload = true;
                        let mut ref_hdr = [0u8; FAST_PATH_ETH_IPV4_LEN + 32];
                        tcp_hdr.write_into(
                            &mut ref_hdr[FAST_PATH_ETH_IPV4_LEN..FAST_PATH_ETH_IPV4_LEN + tcp_len],
                        );
                        #[cfg(feature = "tx-acceptance")]
                        let token = if payload.is_empty() { TxToken::Control } else { TxToken::Invalid };
                        let ref_res = transmit_fast_path_frame_staged(
                            #[cfg(not(feature = "tx-acceptance"))]
                            &mut ref_io,
                            #[cfg(feature = "tx-acceptance")]
                            &mut FastPathTx { io: &mut ref_io, token },
                            &mut ref_ipv4_offload,
                            &prefix,
                            ipv4_dst_be,
                            &mut ref_hdr,
                            tcp_len,
                            &payload,
                            tcp_csum_offload,
                        );

                        let mut dir_io = DirectTxMockIo::new(mode);
                        let mut dir_ipv4_offload = true;
                        let dir_res = transmit_fast_path_frame_staged_direct(
                            #[cfg(not(feature = "tx-acceptance"))]
                            &mut dir_io,
                            #[cfg(feature = "tx-acceptance")]
                            &mut FastPathTx { io: &mut dir_io, token },
                            &mut dir_ipv4_offload,
                            &prefix,
                            ipv4_dst_be,
                            &tcp_hdr,
                            &payload,
                            tcp_csum_offload,
                        );

                        assert_eq!(dir_res.unwrap(), TxOutcome::Submitted);
                        assert_eq!(ref_res.unwrap(), TxOutcome::Submitted);
                        assert_eq!(
                            dir_ipv4_offload, ref_ipv4_offload,
                            "tx_ipv4_offload latch mismatch mode={mode:?} ts={has_ts} tcp_off={tcp_csum_offload} plen={payload_len}"
                        );
                        assert_eq!(dir_io.in_place_calls, ref_io.in_place_calls);
                        assert_eq!(dir_io.copy_calls, ref_io.copy_calls);
                        assert_eq!(
                            dir_io.frames, ref_io.frames,
                            "wire frame mismatch mode={mode:?} ts={has_ts} tcp_off={tcp_csum_offload} plen={payload_len}"
                        );

                        let (frame, flags, used_in_place) = &dir_io.frames[0];
                        assert_eq!(frame.len(), FAST_PATH_ETH_IPV4_LEN + tcp_len + payload_len);
                        assert_eq!(flags.tcp_checksum_offload, tcp_csum_offload);
                        match mode {
                            Mode::InPlaceAcceptAll => {
                                assert!(*used_in_place && dir_ipv4_offload && flags.ipv4_checksum_offload);
                            }
                            Mode::Fallback1CopyHwIpv4 => {
                                assert!(!*used_in_place && dir_ipv4_offload && flags.ipv4_checksum_offload);
                            }
                            Mode::Fallback2RetryInPlaceSwIpv4 => {
                                assert!(*used_in_place && !dir_ipv4_offload && !flags.ipv4_checksum_offload);
                            }
                            Mode::Fallback2RetryCopySwIpv4 => {
                                assert!(!*used_in_place && !dir_ipv4_offload && !flags.ipv4_checksum_offload);
                            }
                            Mode::CopyOnlyAcceptHwIpv4 => {
                                assert!(!*used_in_place && dir_ipv4_offload && flags.ipv4_checksum_offload);
                            }
                            Mode::CopyOnlyFallbackSwIpv4 => {
                                assert!(!*used_in_place && !dir_ipv4_offload && !flags.ipv4_checksum_offload);
                            }
                        }
                        if !flags.ipv4_checksum_offload {
                            let ip_hdr: &[u8; 20] = (&frame[14..34]).try_into().unwrap();
                            let got_ip_csum = u16::from_be_bytes([frame[24], frame[25]]);
                            assert_eq!(got_ip_csum, ipv4_header_checksum_20b(ip_hdr));
                        } else {
                            assert_eq!(&frame[24..26], &[0, 0]);
                        }
                        if !tcp_csum_offload {
                            let tcp_seg = &frame[34..];
                            let mut sum = u64::from(pseudo_seed) + u64::from(tcp_total);
                            let wire_fold = u64::from(!ntcp_ip_common::checksum(tcp_seg));
                            sum += wire_fold;
                            while (sum >> 16) != 0 {
                                sum = (sum & 0xffff) + (sum >> 16);
                            }
                            assert_eq!(sum as u16, 0xffff, "SW TCP checksum invalid for ts={has_ts} plen={payload_len}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn write_turn_fast_path_direct_tx_rollback_and_8th_reply_single_flush() {
        // Part A: End-to-end rollback safety on WouldBlock, Rejected, Unsupported, InvalidInput, Other.
        #[derive(Clone, Copy)]
        enum InjectOutcome {
            WouldBlock,
            Rejected,
            Unsupported,
            InvalidInput,
            Other,
        }

        struct InjectTxIo {
            inner: TestIo,
            next_outcome: std::rc::Rc<std::cell::Cell<Option<InjectOutcome>>>,
        }

        impl PacketIo for InjectTxIo {
            fn layer(&self) -> PacketLayer { self.inner.layer() }
            fn max_packet_len(&self) -> Option<usize> { self.inner.max_packet_len() }
            fn tcp_checksum_offload(&self) -> bool { self.inner.tcp_checksum_offload() }
            fn tx_completion(&self) -> ntcp_io::TxCompletion { self.inner.tx_completion() }
            fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { self.inner.receive(out) }
            fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> { self.inner.transmit(packet) }
            fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
                self.inner.transmit_tcp_checksum_offload(packet)
            }
            fn fast_path_burst_supported(&self) -> bool { self.inner.fast_path_burst_supported() }
            fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
                self.inner.receive_rx_burst(out)
            }
            fn release_rx_burst(&mut self, count: usize) { self.inner.release_rx_burst(count) }
            fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
                self.inner.promote_rx_slot(slot_token)
            }
            fn fast_path_in_place_tx_supported(&self) -> bool { true }
            fn transmit_fast_path_in_place_staged(
                &mut self,
                len: usize,
                flags: FastPathTxFlags,
                write: impl FnOnce(&mut [u8]),
            ) -> core::result::Result<TxOutcome, TransmitError> {
                match self.next_outcome.get() {
                    Some(InjectOutcome::WouldBlock) => Ok(TxOutcome::WouldBlock),
                    Some(InjectOutcome::Rejected) => Ok(TxOutcome::Rejected),
                    Some(InjectOutcome::Unsupported) => Err(TransmitError::Unsupported),
                    Some(InjectOutcome::InvalidInput) => Err(TransmitError::InvalidInput),
                    Some(InjectOutcome::Other) => Err(TransmitError::Other(io::Error::other("injected tx io err"))),
                    None => self.inner.transmit_fast_path_in_place_staged(len, flags, write),
                }
            }
            fn transmit_fast_path_copy_staged(
                &mut self,
                header: &[u8],
                payload: &[u8],
                flags: FastPathTxFlags,
            ) -> core::result::Result<TxOutcome, TransmitError> {
                match self.next_outcome.get() {
                    Some(InjectOutcome::Unsupported) => Err(TransmitError::Unsupported),
                    Some(InjectOutcome::InvalidInput) => Err(TransmitError::InvalidInput),
                    Some(InjectOutcome::Other) => Err(TransmitError::Other(io::Error::other("injected copy err"))),
                    _ => self.inner.transmit_fast_path_copy_staged(header, payload, flags),
                }
            }
            fn flush_fast_path_staged(&mut self) -> io::Result<usize> { self.inner.flush_fast_path_staged() }
        }

        let (to_client, to_server) = (Queue::default(), Queue::default());
        let (client_stats, server_stats) = (TestIoStats::new(), TestIoStats::new());
        let inject = std::rc::Rc::new(std::cell::Cell::new(None::<InjectOutcome>));

        let client_ip = [10u8, 0, 0, 2];
        let server_ip = [10u8, 0, 0, 1];
        let make_eth_cfg = |local_ip: [u8; 4], local_mac: [u8; 6], peer_ip: [u8; 4], peer_mac: [u8; 6]| {
            let mut cfg = NetworkConfig::new(IpAddr::from(local_ip), 1500, 256 << 20);
            cfg.tcp.max_connections = 8;
            cfg.tcp.max_listeners = 2;
            cfg.tcp.connection.receive_capacity = 66_048;
            cfg.tcp.connection.adaptive_ack = false;
            cfg.link = Link::Ethernet {
                local_mac,
                next_hop: EthernetNextHop::Arp { prefix_len: 24, gateway: None },
            };
            cfg.static_neighbors = vec![(std::net::Ipv4Addr::from(peer_ip), peer_mac)];
            cfg
        };
        let mut c_cfg = make_eth_cfg(client_ip, CLIENT_MAC, server_ip, SERVER_MAC);
        let mut s_cfg = make_eth_cfg(server_ip, SERVER_MAC, client_ip, CLIENT_MAC);
        c_cfg.tcp.connection.delayed_ack_us = 0;
        s_cfg.tcp.connection.delayed_ack_us = 10_000;

        let c_io = TestIo::new(&to_client, &to_server, client_stats.clone());
        let mut s_inner = TestIo::new(&to_server, &to_client, server_stats.clone());
        s_inner.in_place_max_inline = Some(usize::MAX);
        let s_io = InjectTxIo { inner: s_inner, next_outcome: inject.clone() };

        let mut now: Instant = 1_000;
        let mut client = Network::new(c_cfg, c_io, [1u8; 32], now).unwrap();
        let mut server = Network::new(s_cfg, s_io, [2u8; 32], now).unwrap();
        let listener = server.listen(7095, 8).unwrap();
        let c = client.connect(SocketAddr::from((server_ip, 7095))).unwrap();
        let mut s_opt = None;
        for _ in 0..8 {
            now += 100;
            client.drive_step(now, BUDGET);
            server.drive_step(now, BUDGET);
            if s_opt.is_none() && server.acceptable(listener).unwrap() {
                s_opt = Some(server.accept(listener).unwrap());
            }
        }
        let s = s_opt.expect("accepted");
        client.set_nodelay(c, true).unwrap();
        server.set_nodelay(s, true).unwrap();

        // Warmup RPC to graduate `s`.
        now += 200;
        client.write_turn(c, b"init", true, || now).unwrap();
        server.drive_step(now, BUDGET);
        assert_eq!(read_all_len(&mut server, s), b"init");
        server.write_turn(s, b"ok", true, || now).unwrap();
        now += 200;
        client.drive_step(now, BUDGET);
        assert_eq!(read_all_len(&mut client, c), b"ok");
        now += 200;
        server.drive_step(now, BUDGET);

        let cs = server.connections[s.slot()].value.as_ref().unwrap().core.index() as u32;
        assert!(server.endpoint.fast_path_slot_hot_if_ok(cs).is_some());

        let snapshot_hot = |srv: &Network<InjectTxIo>| {
            let h = *srv.endpoint.fast_path_slot_hot(cs).unwrap();
            (h.snd_nxt, h.hot_flags, h.last_tx_us, h.tx_slot, h.rcv_wnd_deficit)
        };

        for (outcome, clear_ipv4_first) in [
            (InjectOutcome::WouldBlock, false),
            (InjectOutcome::Rejected, false),
            (InjectOutcome::Unsupported, false),
            (InjectOutcome::Unsupported, true),
            (InjectOutcome::InvalidInput, false),
        ] {
            if clear_ipv4_first {
                server.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = false;
            }
            let hot0 = snapshot_hot(&server);
            let retx0 = server.fast_path.as_ref().unwrap().retx_ring.live_count();
            let wb0 = server.fast_path_stats().tx_ring_would_block;
            inject.set(Some(outcome));
            let res = server.emit_fast_path_tx_outcome(s, cs, b"probe", now).unwrap();
            inject.set(None);
            assert_eq!(res, FastTxEmit::FallbackToCold);
            assert_eq!(snapshot_hot(&server), hot0, "HotFastPathConn mutated on rollback");
            assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), retx0);
            assert_eq!(server.fast_path_stats().tx_ring_would_block, wb0 + 1);
            if matches!(outcome, InjectOutcome::Unsupported) && !clear_ipv4_first {
                assert!(!server.fast_path.as_ref().unwrap().tx_ipv4_offload);
                server.fast_path.as_deref_mut().unwrap().tx_ipv4_offload = true;
            }
        }

        // Fatal `TransmitError::Other`: must stop network with `Error::Backend` without committing
        // any TX bytes (`snd_nxt`, `last_tx_us`, `rcv_wnd_deficit`, `has_flight`, `stream_end`, `retx_ring`).
        let hot0 = snapshot_hot(&server);
        let stream_end0 = server.endpoint.fast_path_tx_stream_end(cs);
        let retx0 = server.fast_path.as_ref().unwrap().retx_ring.live_count();
        inject.set(Some(InjectOutcome::Other));
        let err = server.emit_fast_path_tx_outcome(s, cs, b"fatal", now).unwrap_err();
        inject.set(None);
        assert!(matches!(err, Error::Backend(_)));
        assert!(server.stopped);
        let h_after = *server.endpoint.fast_path_slot_hot(cs).unwrap();
        assert_eq!((h_after.snd_nxt, h_after.last_tx_us, h_after.rcv_wnd_deficit), (hot0.0, hot0.2, hot0.4));
        assert!(!h_after.has_flight());
        assert_eq!(server.endpoint.fast_path_tx_stream_end(cs), stream_end0);
        assert_eq!(server.fast_path.as_ref().unwrap().retx_ring.live_count(), retx0);

        // Part B: Every 8th burst reply (`FAST_PATH_TX_AUTO_FLUSH_THRESHOLD = 8`) flushes ONCE, not twice.
        let mut h = FastPathHarness::builder()
            .connect(false)
            .port(7096)
            .server_completion(ntcp_io::TxCompletion::NextPoll)
            .server_in_place(usize::MAX)
            .build_with(
                |cfg| {
                    cfg.tcp.max_connections = 16;
                    cfg.tcp.connection.delayed_ack_us = 0;
                    cfg.tcp.connection.adaptive_ack = false;
                },
                |cfg| {
                    cfg.tcp.max_connections = 16;
                    cfg.tcp.connection.delayed_ack_us = 10_000;
                    cfg.tcp.connection.adaptive_ack = false;
                },
            );
        let pairs = h.connect_n(10, true);
        let now = h.tick(500);
        for &(ci, _) in &pairs {
            h.client.write_turn(ci, b"req8", true, || now).unwrap();
        }
        h.server.drive_step(now, BUDGET);
        let flushes0 = h.server_stats.tx_flush_calls.get();
        let writes0 = h.server.fast_path_stats().tx_fast_writes;
        for (idx, &(_, si)) in pairs.iter().enumerate() {
            assert_eq!(read_all_len(&mut h.server, si), b"req8");
            let (_, push_opt) = h.server.write_turn(si, b"rep8", true, || now).unwrap();
            let rep = push_opt.unwrap().1.unwrap();
            assert_eq!(rep.transmitted, 1);
            let flushes = h.server_stats.tx_flush_calls.get() - flushes0;
            if idx < 7 {
                // Replies 1..=7 defer while remaining burst connections are unreplied.
                assert_eq!(flushes, 0, "reply {} should defer flush", idx + 1);
                assert!(rep.more_work);
            } else if idx == 7 {
                // Reply 8 hits `tx_flush_threshold == 8` and calls `flush_fast_path_staged` ONCE!
                assert_eq!(flushes, 1, "8th reply must flush exactly once, not twice");
            } else if idx == 8 {
                // Reply 9 defers again (10th still unreplied).
                assert_eq!(flushes, 1, "9th reply should defer flush");
                assert!(rep.more_work);
            } else {
                // Reply 10 is the last in the burst -> flushes immediately (total 2 flushes).
                assert_eq!(flushes, 2, "final burst reply should flush once");
            }
        }
        assert_eq!(h.server.fast_path_stats().tx_fast_writes, writes0 + 10);
        let now = h.tick(200);
        h.client.drive_step(now, BUDGET);
        for &(ci, _) in &pairs {
            assert_eq!(read_all_len(&mut h.client, ci), b"rep8");
        }
    }

    /// Slices are one write: in every state of a connection `write_turn_vectored` gives the result,
    /// clock readings, frames and connection of `write_turn` with the joined bytes. Only where the
    /// buffer runs full off the fast path may it end at a slice, as `try_write_vectored` does.
    #[test]
    fn write_turn_vectored_is_write_turn_of_the_joined_bytes() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Setup { NoDelay, Nagle, InDevice, PipeFull, Demoted, NearlyFull, PeerClosed, WriteShut, Closed, Foreign }
        #[derive(Clone, Copy, PartialEq)]
        enum Call { Joined, Sliced, Queued }

        // What two writes of `lens` and the drives after them did and left on the wire, and the
        // bytes accepted a write.
        let run = |setup: Setup, fast: bool, timestamps: bool, lens: &[usize], push_short: bool, call: Call| {
            let mut h = FastPathHarness::builder()
                .server_burst(fast)
                .server_tx_csum(true, true)
                .server_in_place(usize::MAX)
                .server_completion(if setup == Setup::InDevice { TxCompletion::NextPoll } else { TxCompletion::Synchronous })
                .build_with(
                    |cfg| cfg.tcp.connection.timestamps = timestamps,
                    |cfg| {
                        let c = &mut cfg.tcp.connection;
                        c.timestamps = timestamps;
                        if setup == Setup::NearlyFull {
                            (c.send_capacity, c.send_capacity_min, c.send_capacity_max) = (4_096, 4_096, 4_096);
                        }
                    },
                );
            h.client.set_nodelay(h.c, true).unwrap();
            h.server.set_nodelay(h.s, setup != Setup::Nagle).unwrap();
            if fast {
                h.graduate_adaptive_ack();
            }
            match setup {
                Setup::NearlyFull => {
                    // Two segments are this buffer's room for payload.
                    let mss = h.server.transport_info(h.s).unwrap().mss as usize;
                    for fill in [mss, mss - 50] {
                        let now = h.tick(10);
                        assert_eq!(h.server.write_turn(h.s, &make_pattern(fill, 3, 1), true, || now).unwrap().0, fill);
                    }
                }
                Setup::PipeFull if fast => for _ in 0..FAST_PATH_MAX_PIPE_FLIGHT {
                    let now = h.tick(10);
                    assert_eq!(h.server.write_turn(h.s, b"x", true, || now).unwrap().0, 1);
                },
                Setup::Demoted => assert!(h.server.sync_fast_path_conn_to_cold(h.server_core()) && !h.server_fast_ok()),
                Setup::PeerClosed => h.client.shutdown_write(h.c).unwrap(),
                Setup::WriteShut => h.server.shutdown_write(h.s).unwrap(),
                Setup::Closed => h.server.close(h.s).unwrap(),
                _ => {}
            }
            if setup == Setup::PeerClosed {
                h.step(1_000);
                h.step(1_000);
            }
            let bytes = make_pattern(lens.iter().sum(), 7, 3);
            let mut rest = &bytes[..];
            let slices: Vec<io::IoSlice<'_>> = lens.iter().map(|&len| {
                let (slice, after) = rest.split_at(len);
                rest = after;
                io::IoSlice::new(slice)
            }).collect();
            let id = if setup == Setup::Foreign { h.c } else { h.s };
            let (mut seen, mut accepted, mut read) = (Vec::new(), Vec::new(), Vec::new());
            for _ in 0..2 {
                let (now, reads) = (h.tick(10), std::cell::Cell::new(0));
                let clock = || { reads.set(reads.get() + 1); now };
                let wrote = match call {
                    Call::Joined => h.server.write_turn(id, &bytes, push_short, clock),
                    Call::Sliced => h.server.write_turn_vectored(id, &slices, push_short, clock),
                    Call::Queued => h.server.try_write_vectored(id, &slices).map(|r| {
                        let push = r.accepted != 0 && (r.accepted == bytes.len() || push_short);
                        (r.accepted, push.then(|| (clock(), h.server.push(id, now))))
                    }),
                };
                accepted.push(wrote.as_ref().map_or(0, |w| w.0));
                seen.push((format!("{wrote:?}, clock read {}", reads.get()), h.to_client.borrow().clone()));
                seen.push((format!("{:?} {:?}", h.server.transport_info(h.s), h.server.send_progress(h.s)), VecDeque::new()));
            }
            for _ in 0..8 {
                let now = h.tick(1_000);
                h.server.drive_step(now, BUDGET);
                seen.push((format!("{:?} {:?}", h.server.transport_info(h.s), h.server.send_progress(h.s)), h.to_client.borrow().clone()));
                h.client.drive_step(now, BUDGET);
                read.extend(read_all_len(&mut h.client, h.c));
            }
            let sent: Vec<u8> = accepted.iter().flat_map(|&n| &bytes[..n]).copied().collect();
            assert!(read.ends_with(&sent), "{setup:?} fast {fast} {lens:?}: the client read other bytes");
            (seen, accepted)
        };

        const LIMIT: usize = FAST_PATH_RETX_SLOT_BYTES;
        let shapes: [&[usize]; 14] = [
            &[], &[0, 0],
            &[80], &[24, 34, 22], &[1, 1, 1, 1], &[0, 24, 0, 34], &[255, 64],
            // One MSS with and without timestamps, and one byte past either.
            &[700, 748], &[700, 749], &[LIMIT - 1, 1], &[LIMIT, 1],
            &[24, 4096], &[LIMIT, 0, LIMIT, 5],
            // Many in one chunk. The room that `NearlyFull` leaves ends within one of them.
            &[7; 300],
        ];
        let (mut partial, mut refused, mut held) = (0, 0, 0);
        for setup in [
            Setup::NoDelay, Setup::Nagle, Setup::InDevice, Setup::PipeFull, Setup::Demoted,
            Setup::NearlyFull, Setup::PeerClosed, Setup::WriteShut, Setup::Closed, Setup::Foreign,
        ] {
            for (fast, timestamps) in [(true, true), (true, false), (false, true)] {
                let like = if setup == Setup::NearlyFull && !fast { Call::Queued } else { Call::Joined };
                for lens in shapes {
                    // Only a partial write asks.
                    for push_short in [true, false].into_iter().take(1 + usize::from(setup == Setup::NearlyFull)) {
                        let case = format!("{setup:?} fast {fast} timestamps {timestamps} {lens:?} push_short {push_short}");
                        let (expected, accepted) = run(setup, fast, timestamps, lens, push_short, like);
                        let (sliced, _) = run(setup, fast, timestamps, lens, push_short, Call::Sliced);
                        for (at, (expected, sliced)) in expected.iter().zip(&sliced).enumerate() {
                            assert_eq!(expected.0, sliced.0, "{case}: observation {at}");
                            assert!(expected.1 == sliced.1, "{case}: frames {at}");
                        }
                        let offered: usize = lens.iter().sum();
                        let reported = |what: &str| expected.iter().any(|(s, _)| s.contains(what));
                        partial += usize::from(fast && offered <= LIMIT && accepted.iter().any(|&n| n != 0 && n != offered));
                        refused += usize::from(reported("WouldBlock(SendBuffer)"));
                        held += usize::from(offered != 0 && reported("transmitted: 0"));
                    }
                }
            }
        }
        assert!(partial != 0 && refused != 0 && held != 0, "{partial} {refused} {held}");
    }

    /// A small reply in slices goes straight into one frame: it never enters the queue of unsent
    /// bytes, as one in more than a segment does.
    #[test]
    fn a_small_write_turn_vectored_bypasses_the_unsent_queue() {
        let mut h = FastPathHarness::builder().server_tx_csum(true, true).server_in_place(usize::MAX).build();
        h.client.set_nodelay(h.c, true).unwrap();
        h.graduate_adaptive_ack();
        let reply = make_pattern(h.server.transport_info(h.s).unwrap().mss as usize, 5, 9);
        let queued = |h: &FastPathHarness| h.server.fast_path.as_ref().unwrap().conn_unsent_tx[h.server_core().index()].spans.capacity() != 0;
        for len in [80, 319, reply.len()] {
            h.server_stats.in_place_records.borrow_mut().clear();
            let slices = [&reply[..24], &[], &reply[24..len]].map(io::IoSlice::new);
            let now = h.tick(1_000);
            let (accepted, push) = h.server.write_turn_vectored(h.s, &slices, true, || now).unwrap();
            assert_eq!((accepted, push.unwrap().1.unwrap().transmitted), (len, 1));
            let sent = h.server_stats.in_place_records.borrow();
            assert_eq!(sent.len(), 1);
            let (_, flags, payload) = parse_eth_ipv4_tcp(&sent[0].0).unwrap();
            assert_eq!((flags, payload), (0x18, &reply[..len]));
            drop(sent);
            assert!(!queued(&h), "{len} bytes were queued");
            h.pump_server_to_client(&reply[..len], 20, 1_000);
        }
        let slices = [&reply[..], &reply[..]].map(io::IoSlice::new);
        let now = h.tick(1_000);
        assert_eq!(h.server.write_turn_vectored(h.s, &slices, true, || now).unwrap().0, 2 * reply.len());
        assert!(queued(&h));
    }

    #[test]
    fn rx_burst_error_during_read_handoff_or_late_flush_releases_once() {
        use Failure::*;
        use std::cell::Cell;
        #[derive(Clone, Copy, Debug)]
        enum Failure { ReadFrame, ShortFrame, PartialRead, ShortTail, Handoff, LateFlush }

        const FRAME: u32 = 2_368;
        thread_local! {
            static GROUP: Cell<Option<ntcp::SharedBufferMemory>> = const { Cell::new(None) };
            static AT_FREE: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
            static AT_RELEASE: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
        }
        for failure in [ReadFrame, ShortFrame, PartialRead, ShortTail, Handoff, LateFlush] {
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(7913)
                .server_rx_truesize(FRAME)
                .server_completion(TxCompletion::NextPoll)
                .build();
            let pairs = h.connect_n(2, true);
            let group = matches!(failure, ShortFrame | ShortTail).then(|| {
                let group = ntcp::SharedBufferMemory::new(2, h.server.config.tcp.buffer_memory(), 0).unwrap();
                h.server.endpoint.share_buffer_memory(&group, 0).unwrap();
                group
            });
            let ((c0, s0), (c1, s1)) = (pairs[0], pairs[1]);
            let now = h.tick(100);
            for (c, byte) in [(c0, 1), (c0, 2), (c1, 3)] {
                h.client.write_turn(c, &[byte; 300], true, || now).unwrap();
            }
            h.server.drive_step(now, BUDGET);
            let stats = h.server_stats.clone();
            let releases = stats.rx_release_calls.get();
            let fp = h.server.fast_path.as_deref_mut().unwrap();
            assert_eq!(fp.active_fast_rx_live, 2);
            assert_eq!(fp.pending_fast_rx[s0.slot()].frames.len(), 1);
            let slot = &mut fp.fast_rx_slots[s1.slot()];
            match failure {
                ShortFrame | ShortTail => slot.frame_payload_off = u16::MAX,
                LateFlush => {}
                _ => stats.fail_promote_slot.set(Some(slot.slot_token)),
            }
            let mut run = || match failure {
                ReadFrame | ShortFrame => {
                    let err = h.server.try_read_frames(s1, &mut [None]).unwrap_err();
                    assert!(matches!(err, Error::Backend(_)));
                }
                PartialRead | ShortTail => {
                    let mut prefix = [0; 10];
                    assert_eq!(h.server.try_read_len(s1, &mut prefix).unwrap(), prefix.len());
                    assert_eq!(prefix, [3; 10]);
                }
                Handoff => {
                    let core = h.server.connections[s1.slot()].value.as_ref().unwrap().core;
                    assert!(!h.server.sync_fast_path_conn_to_cold(core));
                }
                LateFlush => {
                    // The unread slot on s0 defers this reply until after burst settlement.
                    assert_eq!(read_all_len(&mut h.server, s1), [3; 300]);
                    h.server.write_turn(s1, b"reply", true, || now).unwrap();
                    assert!(h.server.fast_path.as_ref().unwrap().tx_staged_since_flush > 0);
                    stats.fail_fast_flush.set(true);
                    assert!(matches!(h.server.drive(now, BUDGET), Err(Error::Backend(_))));
                    assert_eq!(h.server.failure().unwrap().raw_os_error(), Some(NO_DEVICE));
                }
            };
            if let Some(group) = group {
                // TestIo allocates exactly FRAME bytes for a promotion. Only s1 is
                // promoted during this read. The frame on s0 stays in its queue.
                let before = group.buffer_bytes();
                GROUP.set(Some(group.clone()));
                AT_FREE.set((0, 0));
                AT_RELEASE.set((0, 0));
                stats.on_rx_release.set(Some(Box::new(move || {
                    AT_RELEASE.set((AT_FREE.get().0, group.buffer_bytes()));
                })));
                refuse::watch_frees(|size| {
                    if size == FRAME as usize && let Some(group) = GROUP.take() {
                        AT_FREE.set((AT_FREE.get().0 + 1, group.buffer_bytes()));
                        GROUP.set(Some(group));
                    }
                }, run);
                GROUP.take();
                let (frees, at_free) = AT_FREE.get();
                let (freed_by_release, at_release) = AT_RELEASE.get();
                println!("{failure:?} before={before} at_free={at_free} at_release={at_release} freed_by_release={freed_by_release} frees={frees}");
                assert_eq!((freed_by_release, frees), (1, 1), "{failure:?}");
                assert_eq!(at_free, before);
                assert_eq!(at_release, before - 2 * (FRAME as usize + ntcp::FAST_PATH_RX_ENTRY_TRUESIZE));
            } else {
                run();
            }
            assert!(h.server.is_stopped(), "{failure:?}");
            assert!(!h.server.has_active_fast_path_rx_burst());
            assert_eq!(h.server.endpoint.fast_path_promised(), 0);
            let queue = &h.server.fast_path.as_ref().unwrap().pending_fast_rx[s0.slot()];
            let retained = if matches!(failure, LateFlush) { 2 } else { 1 };
            assert_eq!(queue.charged, retained * (FRAME as usize + ntcp::FAST_PATH_RX_ENTRY_TRUESIZE));
            assert_eq!(queue.frames.len(), retained);
            for (i, frame) in queue.frames.iter().enumerate() {
                assert_eq!(frame.as_slice(), [i as u8 + 1; 300]);
            }
            h.server.assert_charge_balanced();
            assert_eq!(stats.rx_release_calls.get(), releases + 1);
            assert_eq!(stats.duplicate_promote_calls.get(), 0);
            drop(h);
            assert_eq!(stats.rx_release_calls.get(), releases + 1);
        }
    }

    #[test]
    fn rx_burst_error_retains_pending_rx_charge_through_teardown() {
        use crate::{BufferMemory, FlowOwnership, SharedFlowLimits, SharedFlows};

        const FRAME: u32 = 2_368;
        const EACH: usize = FRAME as usize + ntcp::FAST_PATH_RX_ENTRY_TRUESIZE;
        const INBOXES: usize = 2 * 65 * 2_048;
        const HIGH: usize = 64 << 20;

        fn cfg_client(cfg: &mut NetworkConfig) {
            cfg.tcp.max_connections = 8;
            cfg.tcp.connection.delayed_ack_us = 0;
            cfg.tcp.connection.adaptive_ack = false;
        }
        fn cfg_server(cfg: &mut NetworkConfig) {
            cfg.tcp.max_connections = 8;
            cfg.tcp.connection.delayed_ack_us = 10_000;
            cfg.tcp.connection.adaptive_ack = false;
        }
        fn assert_injected_err(err: &Error, failure: Option<&io::Error>) {
            match err {
                Error::Backend(io_err) => {
                    assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
                    assert!(io_err.to_string().contains("injected promotion failure"), "{io_err}");
                }
                other => panic!("expected Error::Backend, got {other:?}"),
            }
            let orig = failure.expect("original io::Error preserved");
            assert_eq!(orig.kind(), io::ErrorKind::InvalidData);
            assert!(orig.to_string().contains("injected promotion failure"), "{orig}");
        }

        let setup_pair = |port: u16| {
            let flows = SharedFlows::new(
                FlowOwnership::ByAddress,
                SharedFlowLimits {
                    memory_batch_bytes: 0,
                    ..SharedFlowLimits::new(
                        2,
                        64,
                        2_048,
                        64,
                        BufferMemory { low: HIGH - 2, pressure: HIGH - 1, high: HIGH },
                    )
                },
            )
            .unwrap();
            let mut h = FastPathHarness::builder()
                .connect(false)
                .port(port)
                .server_rx_truesize(FRAME)
                .server_flows(Some(flows.clone()))
                .build_with(cfg_client, cfg_server);
            let (to_peer, from_peer) = (Queue::default(), Queue::default());
            let mut peer_io = TestIo::new(&to_peer, &from_peer, TestIoStats::new());
            peer_io.rx_frame_truesize = Some(FRAME);
            let peer_cfg = NetworkConfig {
                local_address: IpAddr::from([10, 99, 0, 3]),
                ..h.server.config.clone()
            };
            let mut peer = Network::with_shared_flows(peer_cfg, peer_io, [5; 32], 0, None, &flows, 1).unwrap();
            peer.endpoint.take_memory_returned();
            let pairs = h.connect_n(2, true);
            let ((c0, s0), (c1, s1)) = (pairs[0], pairs[1]);

            let idle_server = h.server.endpoint.buffer_bytes();
            let idle_group = flows.buffer_memory().buffer_bytes();
            h.server.assert_charge_balanced();

            // Pre-charge one already-retained >256 B frame on s0 before the burst under test.
            let existing = make_pattern(300, 3, 1);
            let now = h.tick(100);
            h.client.write_turn(c0, &existing, true, || now).unwrap();
            h.server.drive_step(now, BUDGET);
            let now = h.tick(20_000);
            h.server.drive_step(now, BUDGET);
            h.client.drive_step(now, BUDGET);
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            assert!(h.to_server.borrow().is_empty() && h.to_client.borrow().is_empty());
            assert_eq!(h.client.transport_info(c0).unwrap().unacked, 0);
            assert_eq!(h.server.endpoint.fast_path_promised(), 0);
            let fp = h.server.fast_path.as_ref().unwrap();
            assert_eq!((fp.pending_fast_rx[s0.slot()].frames.len(), fp.pending_fast_rx[s0.slot()].charged, fp.pending_fast_rx[s0.slot()].memory()), (1, EACH, EACH));
            assert_eq!((h.server.endpoint.buffer_bytes(), flows.buffer_memory().buffer_bytes()), (idle_server + EACH, idle_group + EACH));
            h.server.assert_charge_balanced();

            (h, peer, flows, (c0, s0), (c1, s1), existing, idle_server, idle_group)
        };

        // Case 1: Mid-burst failure in drive_rx_burst_fast_path after slot 0 is retained into
        // pending_fast_rx[s0] behind an already-charged entry.
        {
            let (mut h, mut peer, flows, (c0, s0), (c1, s1), existing, idle_server, _idle_group) =
                setup_pair(7910);
            let s0_core = h.server.connections[s0.slot()].value.as_ref().unwrap().core;

            // Leave exactly 4 * EACH free in the shared group so the 4-slot burst fills to HIGH.
            let peer_room = peer.endpoint.buffer_room();
            peer.endpoint.set_embedding_charge(peer.icmp_charge + peer_room - 4 * EACH);
            assert_eq!(HIGH - flows.buffer_memory().buffer_bytes(), 4 * EACH);

            let before_server = h.server.endpoint.buffer_bytes();
            let before_group = flows.buffer_memory().buffer_bytes();
            let before_s0_charged = h.server.fast_path.as_ref().unwrap().pending_fast_rx[s0.slot()].charged;

            let now = h.tick(100);
            for (c, mul, add) in [(c0, 5, 11), (c0, 7, 13), (c1, 11, 17), (c1, 13, 19)] {
                let payload = make_pattern(300, mul, add);
                h.client.write_turn(c, &payload, true, || now).unwrap();
            }
            assert_eq!(h.to_server.borrow().len(), 4);

            // Slot 1 promotes slot 0 into pending_fast_rx[s0]; slot 3 fails promoting slot 2.
            let stats = h.server_stats.clone();
            let releases = stats.rx_release_calls.get();
            let slots = stats.rx_released_slots.get();
            h.server_stats.fail_promote_slot.set(Some(2));
            let err = h.server.drive(now, BUDGET).unwrap_err();
            assert_injected_err(&err, h.server.failure());
            assert!(h.server.is_stopped());
            assert!(matches!(h.server.drive(now, BUDGET), Err(Error::Stopped)));
            assert_eq!(stats.rx_release_calls.get(), releases + 1);
            assert_eq!(stats.rx_released_slots.get(), slots + 2);
            assert!(!h.server.has_active_fast_path_rx_burst());

            let after_err_server = h.server.endpoint.buffer_bytes();
            let after_err_promised = h.server.endpoint.fast_path_promised();
            let after_err_group = flows.buffer_memory().buffer_bytes();
            let fp = h.server.fast_path.as_ref().unwrap();
            let (s0_frames, s0_charged, s0_mem, s1_charged) = (
                fp.pending_fast_rx[s0.slot()].frames.len(),
                fp.pending_fast_rx[s0.slot()].charged,
                fp.pending_fast_rx[s0.slot()].memory(),
                fp.pending_fast_rx[s1.slot()].charged,
            );
            assert_eq!(after_err_promised, 0);
            assert_eq!((s0_frames, s0_charged, s0_mem, s1_charged), (2, 2 * EACH, 2 * EACH, 0));
            assert_eq!(fp.pending_fast_rx[s0.slot()].frames[0].as_slice(), existing);
            assert_eq!(fp.pending_fast_rx[s0.slot()].frames[1].as_slice(), make_pattern(300, 5, 11));
            assert_eq!((after_err_server, after_err_group), (before_server + EACH, before_group + EACH));
            h.server.assert_charge_balanced();

            // Retained bytes settled before burst credit release / peer wake: peer sees 3 * EACH, not 4 * EACH.
            peer.endpoint.poll_shared_memory();
            assert!(peer.endpoint.take(3 * EACH + 1).is_none());
            let taken = peer.endpoint.take(3 * EACH).expect("unused burst credit released");
            peer.endpoint.settle(taken, 0, 0);
            peer.endpoint.take_memory_returned();
            assert_eq!(flows.buffer_memory().buffer_bytes(), after_err_group);

            // Teardown: drop_fast_path releases existing + retained charge once; repeat calls are no-ops.
            h.server.drop_fast_path();
            let after_teardown_server = h.server.endpoint.buffer_bytes();
            assert_eq!(after_teardown_server, idle_server);
            h.server.assert_charge_balanced();

            h.server.drop_fast_path();
            let _ = h.server.clear_fast_path_conn_state(s0.slot(), s0_core, true);
            let after_repeat_teardown_server = h.server.endpoint.buffer_bytes();
            assert_eq!(after_repeat_teardown_server, idle_server);
            h.server.assert_charge_balanced();

            let peer_share = peer.buffer_share();
            drop(h);
            let after_drop_group = flows.buffer_memory().buffer_bytes();
            assert_eq!(after_drop_group, INBOXES + peer_share);
            peer.assert_charge_balanced();
            assert_eq!(stats.rx_release_calls.get(), releases + 1);

            println!(
                "case1_mid_burst_error: each={EACH} idle_server={idle_server} before_burst_server={before_server} \
                 before_s0_charged={before_s0_charged} after_error_server={after_err_server} after_error_s0_charged={s0_charged} \
                 after_error_promised={after_err_promised} before_group={before_group} after_error_group={after_err_group} \
                 after_teardown_server={after_teardown_server} after_repeat_teardown_server={after_repeat_teardown_server} \
                 after_drop_group={after_drop_group}"
            );
        }

        // Case 2: Burst-finish failure in promote_unconsumed_fast_rx_slots after s0 promoted slot 0
        // behind an already-charged entry and s1 fails promoting slot 1.
        for wake in [false, true] {
            let (mut h, peer, flows, (c0, s0), (c1, _s1), existing, idle_server, _idle_group) =
                setup_pair(7911);
            let peer = std::rc::Rc::new(peer);
            let before_room = peer.endpoint.buffer_room();
            let s0_core = h.server.connections[s0.slot()].value.as_ref().unwrap().core;
            let before_server = h.server.endpoint.buffer_bytes();
            let before_group = flows.buffer_memory().buffer_bytes();

            let now = h.tick(100);
            h.client.write_turn(c0, &make_pattern(300, 17, 23), true, || now).unwrap();
            h.client.write_turn(c1, &make_pattern(300, 19, 29), true, || now).unwrap();
            assert_eq!(h.to_server.borrow().len(), 2);

            h.server.drive_step(now, BUDGET);
            assert_eq!(h.server.fast_path.as_ref().unwrap().active_fast_rx_live, 2);
            let mid_burst_promised = h.server.endpoint.fast_path_promised();
            assert_eq!(mid_burst_promised, 2 * EACH);

            // Returning unused promise alone need not wake a writer. Also exercise a real
            // return of charged memory and check the waiting member at the first release.
            if wake {
                peer.flows.as_ref().unwrap().set_handoff_memory_waiting(true);
                h.server.endpoint.set_embedding_charge(h.server.icmp_charge + 1);
                h.server.endpoint.set_embedding_charge(h.server.icmp_charge);
                assert!(!peer.flows.as_ref().unwrap().handoff_memory_woken());
            }
            let stats = h.server_stats.clone();
            let releases = stats.rx_release_calls.get();
            let slots = stats.rx_released_slots.get();
            let observer = peer.clone();
            let group = flows.clone();
            stats.on_rx_release.set(Some(Box::new(move || {
                let charged = group.buffer_memory().buffer_bytes();
                let room = observer.endpoint.buffer_room();
                let woken = observer.flows.as_ref().unwrap().handoff_memory_woken();
                println!("case2_first_release: group={charged} peer_room={room} woken={woken}");
                assert_eq!((charged, room), (before_group + EACH, before_room - EACH));
                assert_eq!(woken, wake);
            })));
            h.server_stats.fail_promote_slot.set(Some(1));
            let now = h.tick(100);
            let err = h.server.drive(now, BUDGET).unwrap_err();
            assert_injected_err(&err, h.server.failure());
            assert!(h.server.is_stopped());
            assert_eq!(stats.rx_release_calls.get(), releases + 1);
            assert_eq!(stats.rx_released_slots.get(), slots);
            assert!(!h.server.has_active_fast_path_rx_burst());

            let after_err_server = h.server.endpoint.buffer_bytes();
            let after_err_promised = h.server.endpoint.fast_path_promised();
            let after_err_group = flows.buffer_memory().buffer_bytes();
            let fp = h.server.fast_path.as_ref().unwrap();
            let (s0_frames, s0_charged, s0_mem) = (
                fp.pending_fast_rx[s0.slot()].frames.len(),
                fp.pending_fast_rx[s0.slot()].charged,
                fp.pending_fast_rx[s0.slot()].memory(),
            );
            assert_eq!(after_err_promised, 0);
            assert_eq!((s0_frames, s0_charged, s0_mem), (2, 2 * EACH, 2 * EACH));
            assert_eq!(fp.pending_fast_rx[s0.slot()].frames[0].as_slice(), existing);
            assert_eq!(fp.pending_fast_rx[s0.slot()].frames[1].as_slice(), make_pattern(300, 17, 23));
            assert_eq!((after_err_server, after_err_group), (before_server + EACH, before_group + EACH));
            h.server.assert_charge_balanced();

            let _ = h.server.clear_fast_path_conn_state(s0.slot(), s0_core, true);
            let after_conn_teardown_server = h.server.endpoint.buffer_bytes();
            assert_eq!(after_conn_teardown_server, idle_server);
            h.server.assert_charge_balanced();

            h.server.drop_fast_path();
            let after_drop_fp_server = h.server.endpoint.buffer_bytes();
            assert_eq!(after_drop_fp_server, idle_server);
            h.server.assert_charge_balanced();

            let peer_share = peer.buffer_share();
            drop(h);
            let after_drop_group = flows.buffer_memory().buffer_bytes();
            assert_eq!(after_drop_group, INBOXES + peer_share);
            assert_eq!(stats.rx_release_calls.get(), releases + 1);

            println!(
                "case2_burst_finish_error: each={EACH} idle_server={idle_server} before_burst_server={before_server} \
                 mid_burst_promised={mid_burst_promised} after_error_server={after_err_server} \
                 after_error_s0_charged={s0_charged} after_error_promised={after_err_promised} \
                 before_group={before_group} after_error_group={after_err_group} \
                 after_conn_teardown_server={after_conn_teardown_server} after_drop_fp_server={after_drop_fp_server} \
                 after_drop_group={after_drop_group}"
            );
        }

        // Case 3: Normal completion without failure leaves the normal path intact and drains back to idle.
        {
            let (mut h, peer, flows, (c0, s0), (c1, s1), existing, idle_server, idle_group) =
                setup_pair(7912);
            let before_server = h.server.endpoint.buffer_bytes();
            let before_group = flows.buffer_memory().buffer_bytes();

            let p0 = make_pattern(300, 23, 31);
            let p1 = make_pattern(300, 29, 37);
            let p2 = make_pattern(300, 31, 41);
            let p3 = make_pattern(300, 37, 43);
            let now = h.tick(100);
            for (c, p) in [(c0, &p0), (c0, &p1), (c1, &p2), (c1, &p3)] {
                h.client.write_turn(c, p, true, || now).unwrap();
            }
            assert_eq!(h.to_server.borrow().len(), 4);

            h.server.drive_step(now, BUDGET);
            assert!(!h.server.is_stopped() && h.server.failure().is_none());
            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);

            let after_normal_server = h.server.endpoint.buffer_bytes();
            let after_normal_promised = h.server.endpoint.fast_path_promised();
            let after_normal_group = flows.buffer_memory().buffer_bytes();
            assert_eq!(after_normal_promised, 0);
            assert_eq!((after_normal_server, after_normal_group), (before_server + 4 * EACH, before_group + 4 * EACH));
            h.server.assert_charge_balanced();

            assert_eq!(read_all_len(&mut h.server, s0), [&existing[..], &p0[..], &p1[..]].concat());
            assert_eq!(read_all_len(&mut h.server, s1), [&p2[..], &p3[..]].concat());

            let now = h.tick(100);
            h.server.drive_step(now, BUDGET);
            let after_read_server = h.server.endpoint.buffer_bytes();
            let after_read_group = flows.buffer_memory().buffer_bytes();
            assert_eq!((after_read_server, after_read_group), (idle_server, idle_group));
            h.server.assert_charge_balanced();

            let peer_share = peer.buffer_share();
            drop(h);
            let after_drop_group = flows.buffer_memory().buffer_bytes();
            assert_eq!(after_drop_group, INBOXES + peer_share);

            println!(
                "case3_normal_completion: each={EACH} idle_server={idle_server} before_burst_server={before_server} \
                 after_normal_server={after_normal_server} after_normal_promised={after_normal_promised} \
                 after_read_server={after_read_server} before_group={before_group} \
                 after_normal_group={after_normal_group} after_read_group={after_read_group} \
                 after_drop_group={after_drop_group}"
            );
        }
    }
}
