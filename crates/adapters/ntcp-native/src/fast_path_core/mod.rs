// SPDX-License-Identifier: MIT
//! Internal fast-path primitives for `ntcp-native`: rings, chunk TX, checksums,
//! clock cache, owned unread RX queue, and atomic cold handoff.

pub(crate) mod chunk_tx;
pub(crate) mod rings;

pub(crate) use chunk_tx::{
    ChunkAllocError, ChunkRetxTable, ChunkUnsentQueue, HandoffOutcome,
    HandoffTracker, MAX_FAST_PATH_TX_PARTS, PendingIcmpPtb, sync_core_slot_to_cold_with_chunks,
};
pub(crate) use rings::{ConnTxFifo, LazyFastPathDelayedAckRing, LazyFastPathRetxRing};
pub use rings::{FAST_PATH_RETX_MAX_SLOTS, FAST_PATH_RETX_SLOT_BYTES};

use ntcp::{CallerTimebase, FastPathDemuxKey, Instant, TimestampGranularity};
use ntcp_io::RxFrame;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AllocError {
    InvalidCapacity,
    OutOfMemory,
}

/// Prefetch a cache line into L1D (`T0`). Non-faulting architectural hint.
#[inline(always)]
pub(crate) fn prefetch_t0<T>(ptr: *const T) {
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(unsafe_code)]
        // SAFETY: x86 `_mm_prefetch` is a non-faulting cache hint; null or
        // unmapped addresses are architecturally ignored.
        unsafe {
            core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(
                ptr.cast::<i8>(),
            );
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}

/// Copy `src` into `dst[..src.len()]`, keeping small RPC replies (`<= 128 B`)
/// inline without a `memcpy@PLT` call or per-tier slice bounds checks.
#[inline(always)]
pub(crate) fn copy_small_slice(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    assert!(dst.len() >= len);
    let d = dst.as_mut_ptr();
    let s = src.as_ptr();
    #[allow(unsafe_code)]
    // SAFETY: `dst: &mut [u8]` and `src: &[u8]` are non-overlapping valid
    // slices, and `dst.len() >= len == src.len()` was verified above. Every
    // branch below accesses only byte offsets in `0..len`.
    unsafe {
        if len <= 128 {
            if len >= 64 {
                core::ptr::copy_nonoverlapping(s, d, 64);
                core::ptr::copy_nonoverlapping(s.add(len - 64), d.add(len - 64), 64);
            } else if len >= 32 {
                core::ptr::copy_nonoverlapping(s, d, 32);
                core::ptr::copy_nonoverlapping(s.add(len - 32), d.add(len - 32), 32);
            } else if len >= 16 {
                core::ptr::copy_nonoverlapping(s, d, 16);
                core::ptr::copy_nonoverlapping(s.add(len - 16), d.add(len - 16), 16);
            } else if len >= 8 {
                core::ptr::copy_nonoverlapping(s, d, 8);
                core::ptr::copy_nonoverlapping(s.add(len - 8), d.add(len - 8), 8);
            } else if len >= 4 {
                core::ptr::copy_nonoverlapping(s, d, 4);
                core::ptr::copy_nonoverlapping(s.add(len - 4), d.add(len - 4), 4);
            } else if len >= 2 {
                core::ptr::copy_nonoverlapping(s, d, 2);
                core::ptr::copy_nonoverlapping(s.add(len - 2), d.add(len - 2), 2);
            } else if len != 0 {
                *d = *s;
            }
        } else {
            core::ptr::copy_nonoverlapping(s, d, len);
        }
    }
}

#[inline(always)]
pub(crate) fn ticks_from_us(timebase: CallerTimebase, us: u64) -> u64 {
    match timebase.units_per_second {
        1_000_000 => us,
        1_000_000_000 => us.saturating_mul(1_000),
        units => us.saturating_mul(units / 1_000_000),
    }
}

#[inline(always)]
pub(crate) fn burst_now_us(now: Instant, timebase: CallerTimebase) -> u32 {
    let us = match timebase.units_per_second {
        1_000_000 => now,
        1_000_000_000 => now / 1_000,
        units => now / (units / 1_000_000),
    };
    us as u32
}

#[inline(always)]
pub(crate) fn burst_ts_tick(
    now: Instant,
    timebase: CallerTimebase,
    granularity: TimestampGranularity,
) -> u32 {
    let tick = match (timebase.units_per_second, granularity) {
        (1_000_000, TimestampGranularity::Microseconds) => now,
        (1_000_000_000, TimestampGranularity::Milliseconds) => now / 1_000_000,
        (1_000_000, TimestampGranularity::Milliseconds)
        | (1_000_000_000, TimestampGranularity::Microseconds) => now / 1_000,
        (units, TimestampGranularity::Milliseconds) => (now / (units / 1_000_000)) / 1_000,
        (units, TimestampGranularity::Microseconds) => now / (units / 1_000_000),
    };
    tick as u32
}

/// Cached `[base, base + step)` windows for `burst_now_us` and `burst_ts_tick`
/// using a single unsigned subtraction check (`now.wrapping_sub(base) < step`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FastPathClockCache {
    cached_ts_base: Instant,
    cached_ts_step: u64,
    cached_ts_tick: u32,
    cached_us_base: Instant,
    cached_us_step: u64,
    cached_now_us: u32,
}

impl FastPathClockCache {
    #[inline(always)]
    pub(crate) const fn new() -> Self {
        Self {
            cached_ts_base: 0,
            cached_ts_step: 0,
            cached_ts_tick: 0,
            cached_us_base: 0,
            cached_us_step: 0,
            cached_now_us: 0,
        }
    }

    #[inline(always)]
    pub(crate) fn now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        if now.wrapping_sub(self.cached_us_base) < self.cached_us_step {
            return self.cached_now_us;
        }
        self.refresh_now_us(now, timebase)
    }

    #[cold]
    #[inline(never)]
    fn refresh_now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        let step = match timebase.units_per_second {
            1_000_000 => 1u64,
            1_000_000_000 => 1_000u64,
            units => (units / 1_000_000).max(1),
        };
        let us = burst_now_us(now, timebase);
        let base = (now / step).saturating_mul(step);
        self.cached_us_base = base;
        self.cached_us_step = base.saturating_add(step).wrapping_sub(base);
        self.cached_now_us = us;
        us
    }

    #[inline(always)]
    pub(crate) fn ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: TimestampGranularity,
    ) -> u32 {
        if now.wrapping_sub(self.cached_ts_base) < self.cached_ts_step {
            return self.cached_ts_tick;
        }
        self.refresh_ts_tick(now, timebase, granularity)
    }

    #[cold]
    #[inline(never)]
    fn refresh_ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: TimestampGranularity,
    ) -> u32 {
        let step = match (timebase.units_per_second, granularity) {
            (1_000_000, TimestampGranularity::Microseconds) => 1u64,
            (1_000_000_000, TimestampGranularity::Milliseconds) => 1_000_000u64,
            (1_000_000, TimestampGranularity::Milliseconds)
            | (1_000_000_000, TimestampGranularity::Microseconds) => 1_000u64,
            (units, TimestampGranularity::Milliseconds) => (units / 1_000).max(1),
            (units, TimestampGranularity::Microseconds) => (units / 1_000_000).max(1),
        };
        let tick = burst_ts_tick(now, timebase, granularity);
        let base = (now / step).saturating_mul(step);
        self.cached_ts_base = base;
        self.cached_ts_step = base.saturating_add(step).wrapping_sub(base);
        self.cached_ts_tick = tick;
        tick
    }
}

/// Compute the 20-byte optionless IPv4 header checksum (ignoring bytes `10..12`).
#[inline]
pub(crate) fn ipv4_header_checksum_20b(ip_hdr: &[u8; 20]) -> u16 {
    let prefix = u64::from(!ntcp_ip_common::checksum(&ip_hdr[..10]));
    ntcp_ip_common::checksum_with_sum(&ip_hdr[12..20], prefix)
}

/// Complete wire TCP checksum in-place from the non-inverted pseudo seed in `tcp_hdr[16..18]`.
#[inline]
pub(crate) fn complete_tcp_checksum_from_pseudo(tcp_hdr: &mut [u8], payload: &[u8]) {
    debug_assert_eq!(tcp_hdr.len() & 1, 0);
    let prefix = u64::from(!ntcp_ip_common::checksum(tcp_hdr));
    let csum = ntcp_ip_common::checksum_with_sum(payload, prefix);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Complete wire TCP checksum in-place across scatter-gather `TxPart` slices.
#[inline]
pub(crate) fn complete_tcp_checksum_from_pseudo_parts(tcp_hdr: &mut [u8], parts: &[ntcp::TxPart<'_>]) {
    debug_assert_eq!(tcp_hdr.len() & 1, 0);
    let mut sum = u64::from(!ntcp_ip_common::checksum(tcp_hdr));
    let mut odd_carry: Option<u8> = None;
    for part in parts {
        let mut bytes = part.bytes();
        if bytes.is_empty() {
            continue;
        }
        if let Some(prev) = odd_carry.take() {
            sum += u64::from(u16::from_be_bytes([prev, bytes[0]]));
            bytes = &bytes[1..];
        }
        if (bytes.len() & 1) != 0 {
            let split = bytes.len() - 1;
            odd_carry = Some(bytes[split]);
            bytes = &bytes[..split];
        }
        if !bytes.is_empty() {
            sum += u64::from(!ntcp_ip_common::checksum(bytes));
        }
    }
    if let Some(last) = odd_carry {
        sum += u64::from(last) << 8;
    }
    let csum = ntcp_ip_common::checksum_with_sum(&[], sum);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

#[inline(always)]
fn strip_eth_ipv4(frame: &[u8]) -> Option<&[u8]> {
    let (eth, ip) = frame.split_first_chunk::<14>()?;
    (eth[12..14] == [0x08, 0x00]).then_some(ip)
}

#[inline]
pub(crate) fn promoted_tcp_is_pure_ack(frame: &[u8]) -> bool {
    let Some(ip) = strip_eth_ipv4(frame) else {
        return false;
    };
    if ip.len() < 40 || (ip[0] >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ip[9] != 6 {
        return false;
    }
    let ip_total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ip_total < ihl + 20 || ip_total > ip.len() {
        return false;
    }
    let tcp = &ip[ihl..ip_total];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    tcp_hdr_len >= 20 && tcp.len() == tcp_hdr_len && (tcp[13] & 0x17) == 0x10
}

#[inline]
pub(crate) fn raw_eth_ipv4_tcp_demux_key(frame: &[u8]) -> Option<FastPathDemuxKey> {
    raw_ipv4_tcp_demux_key(strip_eth_ipv4(frame)?)
}

#[inline]
pub(crate) fn raw_ipv4_tcp_demux_key(datagram: &[u8]) -> Option<FastPathDemuxKey> {
    if datagram.len() < 40 || (datagram[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(datagram[0] & 0x0f) * 4;
    if ihl < 20 || datagram[9] != 6 || datagram.len() < ihl + 4 {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([datagram[12], datagram[13], datagram[14], datagram[15]]);
    let tcp = &datagram[ihl..];
    let wire_ports = u32::from_be_bytes([tcp[0], tcp[1], tcp[2], tcp[3]]).rotate_left(16);
    Some(FastPathDemuxKey { peer_ipv4_be, wire_ports })
}

#[cold]
#[inline]
pub(crate) fn raw_ipv4_icmp_quoted_tcp_demux_key(icmp_payload: &[u8]) -> Option<FastPathDemuxKey> {
    if icmp_payload.len() < 32 || !matches!(icmp_payload[0], 3 | 4 | 11 | 12) {
        return None;
    }
    let quoted = &icmp_payload[8..];
    if (quoted[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(quoted[0] & 0x0f) * 4;
    let frag_off = u16::from_be_bytes([quoted[6], quoted[7]]) & 0x1fff;
    if ihl < 20 || frag_off != 0 || quoted[9] != 6 || quoted.len() < ihl + 4 {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([quoted[16], quoted[17], quoted[18], quoted[19]]);
    let tcp = &quoted[ihl..];
    let wire_ports = u32::from_be_bytes([tcp[0], tcp[1], tcp[2], tcp[3]]);
    if (wire_ports >> 16) == 0 || (wire_ports & 0xffff) == 0 {
        return None;
    }
    Some(FastPathDemuxKey { peer_ipv4_be, wire_ports })
}

/// Owned unread fast-RX `RxFrame` FIFO queue tracking exact unread byte count and pinned truesize.
#[derive(Default)]
pub(crate) struct PendingFastRx {
    pub(crate) frames: VecDeque<RxFrame>,
    pub(crate) bytes: usize,
    pub(crate) truesize: u32,
    /// How much of `memory` the budget has been told of. What a burst brings is told at its end.
    pub(crate) charged: usize,
    /// The connection's next read goes the long way, for what only a few reads have to look at (see
    /// `FastPathState::mark_long_read`).
    pub(crate) long_read: bool,
    /// An ACK for several small segments waits for the application to read them. The read that takes
    /// the last octet asks for it.
    pub(crate) ack_waits: bool,
    /// Active-burst segments promoted into this queue whose room is still held in the burst promise.
    pub(crate) burst_promised: u16,
}

impl PendingFastRx {
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
    /// What it counts against the budget. The stack's queue counts no more for the same frames, so
    /// handing them over doesn't raise the charge.
    #[inline(always)]
    pub(crate) fn memory(&self) -> usize {
        self.truesize as usize + self.frames.len() * ntcp::FAST_PATH_RX_ENTRY_TRUESIZE
    }
    #[inline(always)]
    pub(crate) fn push_back(&mut self, frame: RxFrame) {
        if frame.is_empty() {
            return;
        }
        self.bytes += frame.len();
        self.truesize = self.truesize.saturating_add(frame.truesize().min(u32::MAX as usize) as u32);
        self.frames.push_back(frame);
    }
    /// Copies `bytes` behind what is queued: into the last frame if that has room, else into a new
    /// heap chunk of at least `least` octets, which `bytes` fit in. A chunk that follows a full one
    /// is twice as large, up to `most`, so the room without data stays in proportion to the data.
    /// False, with nothing changed, if there is no memory.
    #[inline]
    pub(crate) fn append_copy(&mut self, bytes: &[u8], least: usize, most: usize) -> bool {
        debug_assert!(bytes.len() <= least);
        let last = self.frames.back_mut();
        if !last.is_some_and(|last| last.try_append(bytes)) && !self.push_chunk(bytes, least, most) {
            return false;
        }
        self.bytes += bytes.len();
        true
    }
    #[cold]
    #[inline(never)]
    fn push_chunk(&mut self, bytes: &[u8], least: usize, most: usize) -> bool {
        let full = self.frames.back().filter(|last| last.is_heap()).map_or(0, RxFrame::truesize);
        let mut chunk = Vec::new();
        if self.frames.try_reserve(1).is_err() || chunk.try_reserve_exact((2 * full).min(most).max(least)).is_err() {
            return false;
        }
        chunk.extend_from_slice(bytes);
        let chunk = RxFrame::from_vec(chunk);
        self.truesize = self.truesize.saturating_add(chunk.truesize().min(u32::MAX as usize) as u32);
        self.frames.push_back(chunk);
        true
    }
    #[inline(always)]
    pub(crate) fn pop_front(&mut self) -> Option<RxFrame> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        self.truesize = self.truesize.saturating_sub(frame.truesize().min(u32::MAX as usize) as u32);
        Some(frame)
    }
    /// Fills `dst` from the oldest frame if that has more than `dst` asks for.
    #[inline(always)]
    pub(crate) fn read_part(&mut self, dst: &mut [u8]) -> bool {
        let Some(front) = self.frames.front_mut().filter(|front| front.len() > dst.len()) else {
            return false;
        };
        copy_small_slice(dst, &front[..dst.len()]);
        front.advance(dst.len());
        self.bytes -= dst.len();
        true
    }
    #[inline]
    pub(crate) fn read_into(&mut self, dst: &mut [u8]) -> usize {
        let mut copied = 0usize;
        while copied < dst.len() {
            let Some(front) = self.frames.front_mut() else {
                break;
            };
            let slice = front.as_slice();
            let take = slice.len().min(dst.len() - copied);
            copy_small_slice(&mut dst[copied..], &slice[..take]);
            copied += take;
            if take == slice.len() {
                let popped = self.frames.pop_front().expect("front exists");
                self.bytes -= take;
                self.truesize = self.truesize.saturating_sub(popped.truesize().min(u32::MAX as usize) as u32);
            } else {
                front.advance(take);
                self.bytes -= take;
            }
        }
        copied
    }
    /// Copy device-backed frames to the heap, oldest first, until `goal` are
    /// released or the allocator refuses; returns how many were released.
    #[cold]
    pub(crate) fn collapse_device(&mut self, goal: usize) -> usize {
        let mut freed = 0;
        for frame in self.frames.iter_mut().filter(|f| !f.is_heap()) {
            if freed == goal {
                break;
            }
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(frame.len()).is_err() {
                break;
            }
            bytes.extend_from_slice(frame.as_slice());
            let copy = RxFrame::from_vec(bytes);
            self.truesize = self.truesize.saturating_sub(frame.truesize().min(u32::MAX as usize) as u32)
                .saturating_add(copy.truesize().min(u32::MAX as usize) as u32);
            *frame = copy;
            freed += 1;
        }
        freed
    }
    #[inline]
    pub(crate) fn clear(&mut self) -> bool {
        let had = !self.frames.is_empty();
        self.frames.clear();
        self.bytes = 0;
        self.truesize = 0;
        had
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn drain_to_options(&mut self) -> Vec<Option<RxFrame>> {
        let mut out = Vec::with_capacity(self.frames.len());
        while let Some(frame) = self.frames.pop_front() {
            out.push(Some(frame));
        }
        self.bytes = 0;
        self.truesize = 0;
        out
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn restore_from_options(&mut self, frames: Vec<Option<RxFrame>>) {
        for frame in frames.into_iter().flatten() {
            self.push_back(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PendingFastRx, copy_small_slice};
    use ntcp_io::{RxFrame, RxFrameVtable};

    static LEAKED: RxFrameVtable = RxFrameVtable { release: |_, _| {} };

    /// A frame of a device, whose memory nobody takes back.
    fn device_frame(bytes: Vec<u8>, truesize: u32) -> RxFrame {
        let bytes: &'static mut [u8] = bytes.leak();
        #[allow(unsafe_code)]
        // SAFETY: the bytes are leaked, and nobody else knows of them.
        unsafe {
            RxFrame::from_raw_parts(core::ptr::NonNull::from(&mut *bytes).cast(), bytes.len() as u32, truesize, &LEAKED, core::ptr::null_mut(), 0)
        }
    }

    #[test]
    fn small_payloads_share_chunks_that_grow_only_behind_a_full_one() {
        let mut queue = PendingFastRx::default();
        let mut expected = Vec::new();
        let sizes = |queue: &PendingFastRx| queue.frames.iter().map(RxFrame::truesize).collect::<Vec<_>>();
        // Behind each device frame a chunk of the least size, however many there were before.
        for i in 0..3 {
            queue.push_back(device_frame(vec![i; 300], 2_048));
            assert!(queue.append_copy(&[i + 10], 256, 2_048) && queue.append_copy(&[i + 20; 255], 256, 2_048));
            expected.extend([vec![i; 300], vec![i + 10], vec![i + 20; 255]].concat());
        }
        assert_eq!(sizes(&queue), [2_048, 256].repeat(3));
        // Full ones are followed by larger ones, up to the largest.
        for i in 0..40 {
            assert!(queue.append_copy(&[i; 200], 256, 1_000));
            expected.extend([i; 200]);
        }
        assert_eq!(sizes(&queue)[6..], [512, 1_000, 1_000, 1_000, 1_000, 1_000, 1_000, 1_000, 1_000]);
        assert_eq!((queue.bytes, queue.truesize as usize), (expected.len(), sizes(&queue).iter().sum()));
        // A backend without frames of its own has chunks of the least size only.
        assert!(queue.append_copy(&[7; 256], 256, 0) && queue.append_copy(&[8; 256], 256, 0));
        assert_eq!(sizes(&queue)[15..], [256]);
        expected.extend([[7; 256], [8; 256]].concat());

        let mut got = vec![0; expected.len()];
        assert!(!queue.read_part(&mut got[..300]), "all of a frame is not a part of it");
        let (first, rest) = got.split_at_mut(299);
        assert!(queue.read_part(first) && queue.bytes == expected.len() - 299);
        assert_eq!(queue.read_into(rest), rest.len());
        assert!(got == expected && queue.is_empty() && (queue.bytes, queue.truesize) == (0, 0));
    }

    #[test]
    fn copy_small_slice_matches_memcpy_all_lengths_and_alignments() {
        const MAX_LEN: usize = 260;
        const GUARD: usize = 32;
        const BUF_LEN: usize = MAX_LEN + 2 * GUARD + 32;
        let mut src_backing = [0u8; BUF_LEN];
        for (i, b) in src_backing.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(73)).wrapping_add(19) & 0xff) as u8;
        }
        let mut dst_backing = [0u8; BUF_LEN];

        for len in 0..=MAX_LEN {
            for src_align in 0..32 {
                let src = &src_backing[GUARD + src_align..GUARD + src_align + len];
                // Cover all dst alignments 0..31; rotate dst_align with len+src_align
                // for full coverage of every (len, dst_align) and (src_align, dst_align) pair,
                // and exhaustively test all 32x32 alignment pairs at every tier boundary.
                let exhaustive = matches!(
                    len,
                    0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 15 | 16 | 17 | 31 | 32 | 33 | 63 | 64 | 65 | 71 | 89 | 127 | 128 | 129 | 192 | 256 | 260
                );
                let dst_range = if exhaustive {
                    0..32
                } else {
                    let a = (len + src_align) & 31;
                    a..a + 1
                };
                for dst_align in dst_range {
                    dst_backing.fill(0xA5);
                    let dst_start = GUARD + dst_align;
                    // Also leave trailing capacity past `len` to verify no overwrite beyond `len`.
                    let extra = (len ^ src_align ^ dst_align) & 15;
                    copy_small_slice(
                        &mut dst_backing[dst_start..dst_start + len + extra],
                        src,
                    );
                    assert!(
                        dst_backing[..dst_start].iter().all(|&b| b == 0xA5),
                        "prefix clobbered for len={len} src_align={src_align} dst_align={dst_align}"
                    );
                    assert_eq!(
                        &dst_backing[dst_start..dst_start + len],
                        src,
                        "payload mismatch for len={len} src_align={src_align} dst_align={dst_align}"
                    );
                    assert!(
                        dst_backing[dst_start + len..].iter().all(|&b| b == 0xA5),
                        "suffix clobbered for len={len} src_align={src_align} dst_align={dst_align}"
                    );
                }
            }
        }
    }

    #[test]
    fn fast_path_clock_cache_single_branch_boundaries_wrap_and_backwards_parity() {
        use super::{FastPathClockCache, burst_now_us, burst_ts_tick};
        use ntcp::{CallerTimebase, TimestampGranularity};

        let timebases = [
            CallerTimebase { units_per_second: 1_000_000, ..CallerTimebase::default() },
            CallerTimebase { units_per_second: 1_000_000_000, ..CallerTimebase::default() },
            CallerTimebase { units_per_second: 500_000_000, ..CallerTimebase::default() },
        ];
        let grans = [TimestampGranularity::Microseconds, TimestampGranularity::Milliseconds];

        for tb in timebases {
            for gran in grans {
                let mut cache = FastPathClockCache::new();
                let us_step = match tb.units_per_second {
                    1_000_000 => 1u64,
                    1_000_000_000 => 1_000u64,
                    units => (units / 1_000_000).max(1),
                };
                let ts_step = match (tb.units_per_second, gran) {
                    (1_000_000, TimestampGranularity::Microseconds) => 1u64,
                    (1_000_000_000, TimestampGranularity::Milliseconds) => 1_000_000u64,
                    (1_000_000, TimestampGranularity::Milliseconds)
                    | (1_000_000_000, TimestampGranularity::Microseconds) => 1_000u64,
                    (units, TimestampGranularity::Milliseconds) => (units / 1_000).max(1),
                    (units, TimestampGranularity::Microseconds) => (units / 1_000_000).max(1),
                };
                let max_us_base = (u64::MAX / us_step).saturating_mul(us_step);
                let max_ts_base = (u64::MAX / ts_step).saturating_mul(ts_step);

                // Exercise zero init, forward boundaries, backwards jumps, and u64::MAX saturation.
                let probes = [
                    0u64,
                    0,
                    1,
                    us_step.saturating_sub(1),
                    us_step,
                    us_step + 1,
                    ts_step.saturating_sub(1),
                    ts_step,
                    ts_step + 1,
                    // Backwards jumps below cached base:
                    0,
                    ts_step.saturating_sub(1),
                    us_step.saturating_mul(500) + us_step / 2,
                    us_step.saturating_mul(500),
                    us_step.saturating_mul(500).saturating_sub(1),
                    // Near u64::MAX saturation (where base + step overflows u64::MAX):
                    max_us_base.saturating_sub(1),
                    max_us_base,
                    u64::MAX - 1,
                    u64::MAX,
                    u64::MAX - 1,
                    max_ts_base.saturating_sub(1),
                    max_ts_base,
                    u64::MAX,
                    // Jump back to 0 from u64::MAX window:
                    0,
                    1,
                ];
                for &now in &probes {
                    assert_eq!(
                        cache.now_us(now, tb),
                        burst_now_us(now, tb),
                        "now_us mismatch for units={} now={now}",
                        tb.units_per_second
                    );
                    assert_eq!(
                        cache.ts_tick(now, tb, gran),
                        burst_ts_tick(now, tb, gran),
                        "ts_tick mismatch for units={} gran={gran:?} now={now}",
                        tb.units_per_second
                    );
                }
            }
        }
    }
}
