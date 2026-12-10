// SPDX-License-Identifier: MIT
//! Zero-copy `TxChunk`-backed fast-path TX pool, unsent queue, and retransmit
//! flight table with O(1) global age tracking for PTO/TLP.
//!
//! Designed for Stage 2 zero-copy GSO/TSO, 9000 MTU jumbo scalar TX, and large
//! BDP (`1024 × 64 KiB` logical flights) while keeping small `<= 1460 B` RPC
//! workloads at zero allocation and zero hot-path overhead.

use crate::AllocError;
use ntcp::{FastPathFlightSlice, Instant};
use ntcp_buffer::{ChunkArena, ChunkRef, ChunkSlice, TxChunk, TxChunkSource, TxPart};
use std::{collections::VecDeque, io};

/// Maximum `TxPart::Chunk` scatter-gather descriptors submitted per single
/// `PacketIo::transmit_packet` call (bounded well within DPDK `nb_seg_max` /
/// `max_descriptors` and mlx5 SQ WQE `MAX_STACK_SGES`).
pub const MAX_FAST_PATH_TX_PARTS: usize = 8;

/// Sentinel index for absent nodes in [`ChunkRetxTable`].
const CHUNK_NODE_NONE: u32 = u32::MAX;

/// Error returned when allocating or appending into [`FastPathChunkPool`].
#[derive(Debug)]
pub enum ChunkAllocError {
    /// Backend [`TxChunkSource::allocate`] returned `None` even after reclaim.
    Exhausted,
    /// Host heap allocation failed (`try_reserve`).
    OutOfMemory,
    /// Backend `reclaim_transmit` reported an I/O error.
    Io(io::Error),
}

/// One contiguous byte range inside a `ChunkArena`-owned [`TxChunk`].
///
/// Ownership: holds 1 reference count ([`ChunkRef`]) in its owning
/// [`FastPathChunkPool`]'s [`ChunkArena`]. Must always be released via
/// [`FastPathChunkPool::release_ref`] before being discarded.
#[derive(Debug)]
pub struct ChunkSpan {
    pub chunk: ChunkRef,
    pub offset: u32,
    pub len: u32,
}

/// Lazily initialized transmit chunk pool owned by `FastPathState`, strictly
/// isolated from `Endpoint::tx_pool`'s `ChunkArena`.
///
/// Safety invariant (two-level refcount on [`TxChunk`]):
/// The filled prefix `0..chunk.len()` of a `TxChunk` is frozen forever once
/// written and is never overwritten even when `arena.references(&tail) == 1`
/// (a backend/device may still hold DMA references to the prefix). Writes only
/// append past `filled`, and `tail` is released when full, idle, or dropped.
pub struct FastPathChunkPool {
    arena: ChunkArena,
    source: Option<Box<dyn TxChunkSource>>,
    tail: Option<ChunkRef>,
    tail_remaining: u32,
    chunk_bytes: usize,
}

impl Default for FastPathChunkPool {
    fn default() -> Self {
        Self::new()
    }
}

impl FastPathChunkPool {
    /// Construct an empty, uninitialized pool with zero heap allocations.
    #[inline]
    pub fn new() -> Self {
        Self {
            arena: ChunkArena::new(),
            source: None,
            tail: None,
            tail_remaining: 0,
            chunk_bytes: 0,
        }
    }

    /// Lazily install the backend's [`TxChunkSource`] on first multi-seg/jumbo use.
    #[inline]
    pub fn ensure_source(&mut self, make_source: impl FnOnce() -> Box<dyn TxChunkSource>) {
        if self.source.is_none() {
            self.source = Some(make_source());
        }
    }

    #[inline(always)]
    pub fn is_initialized(&self) -> bool {
        self.source.is_some()
    }

    #[inline(always)]
    pub fn arena(&self) -> &ChunkArena {
        &self.arena
    }

    /// Number of live chunks currently held in this pool's [`ChunkArena`].
    #[inline(always)]
    pub fn live(&self) -> usize {
        self.arena.live()
    }

    /// Total capacity bytes of live chunks currently in this pool's arena.
    #[inline(always)]
    pub fn chunk_bytes(&self) -> usize {
        self.chunk_bytes
    }

    #[inline(always)]
    pub fn dup(&mut self, handle: &ChunkRef) -> ChunkRef {
        self.arena.dup(handle)
    }

    #[inline(always)]
    pub fn same_chunk(&self, a: &ChunkRef, b: &ChunkRef) -> bool {
        self.arena.same_chunk(a, b)
    }

    #[inline(always)]
    pub fn span_bytes<'a>(&'a self, span: &ChunkSpan) -> &'a [u8] {
        let start = span.offset as usize;
        let end = start + span.len as usize;
        self.arena.get(&span.chunk).bytes(start..end)
    }

    #[inline(always)]
    pub fn span_chunk_slice<'a>(&'a self, span: &ChunkSpan) -> ChunkSlice<'a> {
        let start = span.offset as usize;
        let end = start + span.len as usize;
        ChunkSlice::new(self.arena.get(&span.chunk), start..end).expect("valid chunk span range")
    }

    /// Release one [`ChunkRef`]. When the last arena reference drops, returns
    /// the [`TxChunk`] to its backend source (dropping it invokes `vtable.release`).
    #[inline]
    pub fn release_ref(&mut self, handle: ChunkRef) {
        if let Some(chunk) = self.arena.release(handle) {
            self.chunk_bytes = self.chunk_bytes.saturating_sub(chunk.capacity());
            drop(chunk);
        }
    }

    /// Release the current shared tail chunk (used at teardown).
    #[inline]
    pub fn release_tail(&mut self) {
        if let Some(tail) = self.tail.take() {
            self.tail_remaining = 0;
            self.release_ref(tail);
        }
    }

    /// Release the shared tail chunk if only the pool itself references it
    /// (prevents pinning a DMA chunk when all chunk queues are empty).
    #[inline]
    pub fn release_idle_tail(&mut self) {
        if let Some(tail) = self.tail.as_ref()
            && self.arena.references(tail) == 1
        {
            self.release_tail();
        }
    }

    #[inline]
    fn tail_continues(&self, handle: &ChunkRef, end: u32) -> bool {
        self.tail.as_ref().is_some_and(|tail| {
            self.tail_remaining != 0
                && self.arena.same_chunk(handle, tail)
                && self.arena.get(tail).len() as u32 == end
        })
    }

    fn allocate_tail(
        &mut self,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        debug_assert!(self.tail.is_none());
        let source = self
            .source
            .as_mut()
            .expect("FastPathChunkPool::ensure_source must be called first");
        let chunk = match source.allocate() {
            Some(c) => c,
            None => {
                // Bounded DMA pools (e.g. mlx5 256×64 KiB) may have completed TX
                // CQEs waiting on reclaim before chunks return to the free slab.
                let _ = reclaim().map_err(ChunkAllocError::Io)?;
                let source = self.source.as_mut().expect("source installed");
                match source.allocate() {
                    Some(c) => c,
                    None => return Err(ChunkAllocError::Exhausted),
                }
            }
        };
        let cap = chunk.capacity();
        if cap == 0 || cap > u32::MAX as usize {
            drop(chunk);
            return Err(ChunkAllocError::Exhausted);
        }
        let handle = match self.arena.try_insert(chunk) {
            Ok(h) => h,
            Err(chunk) => {
                drop(chunk);
                return Err(ChunkAllocError::OutOfMemory);
            }
        };
        self.chunk_bytes = self.chunk_bytes.saturating_add(cap);
        self.tail_remaining = cap as u32;
        self.tail = Some(handle);
        Ok(())
    }

    /// Copy `data` ONCE into DMA chunk memory, appending coalesced [`ChunkSpan`]s
    /// to `spans`. On any allocation error (exhausted source or host OOM), rolls
    /// back every span added or extended during this call so `spans` stays exact.
    pub fn append_into_vec_deque(
        &mut self,
        spans: &mut VecDeque<ChunkSpan>,
        mut data: &[u8],
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        let orig_len = spans.len();
        let orig_back_len = spans.back().map(|s| s.len);

        while !data.is_empty() {
            if self.tail_remaining == 0 {
                self.release_tail();
                if let Err(err) = self.allocate_tail(reclaim) {
                    self.rollback_vec_deque(spans, orig_len, orig_back_len);
                    return Err(err);
                }
            }

            // Fast path: extend the last span in-place when it already ends at
            // the current shared tail's write cursor (zero extra ChunkRef / span!).
            let can_extend_back = spans
                .back()
                .is_some_and(|back| self.tail_continues(&back.chunk, back.offset + back.len));
            if can_extend_back {
                let tail_handle = self.tail.as_ref().expect("tail present");
                let chunk = self.arena.get_mut(tail_handle);
                let taken = chunk.append(data);
                debug_assert!(taken > 0);
                let full = chunk.is_full();
                self.tail_remaining = chunk.remaining() as u32;
                let back = spans.back_mut().expect("checked non-empty");
                back.len += taken as u32;
                data = &data[taken..];
                if full {
                    self.release_tail();
                }
                continue;
            }

            if spans.try_reserve(1).is_err() {
                self.rollback_vec_deque(spans, orig_len, orig_back_len);
                return Err(ChunkAllocError::OutOfMemory);
            }
            let tail_handle = self.tail.as_ref().expect("tail present");
            let (offset, taken, full, dup) = self.arena.append_and_dup(tail_handle, data);
            self.tail_remaining = self.tail_remaining.saturating_sub(taken as u32);
            spans.push_back(ChunkSpan {
                chunk: dup,
                offset,
                len: taken as u32,
            });
            data = &data[taken..];
            if full {
                self.release_tail();
            }
        }
        Ok(())
    }

    fn rollback_vec_deque(
        &mut self,
        spans: &mut VecDeque<ChunkSpan>,
        orig_len: usize,
        orig_back_len: Option<u32>,
    ) {
        while spans.len() > orig_len {
            if let Some(span) = spans.pop_back() {
                self.release_ref(span.chunk);
            }
        }
        if let Some(len) = orig_back_len
            && let Some(back) = spans.back_mut()
        {
            back.len = len;
        }
    }

    /// Copy `data` into a fresh [`FlightSpans`] for cold->fast graduation.
    ///
    /// When `allow_heap_fallback` is `true` (used strictly for retx-only flights
    /// that are NEVER submitted to NIC DMA), falls back to [`TxChunk::try_heap`]
    /// if the backend's [`TxChunkSource`] is exhausted after reclaim.
    pub fn alloc_flight_spans_from_slice(
        &mut self,
        data: &[u8],
        allow_heap_fallback: bool,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<FlightSpans, ChunkAllocError> {
        if data.is_empty() {
            return Ok(FlightSpans::Empty);
        }
        let mut dq = VecDeque::new();
        match self.append_into_vec_deque(&mut dq, data, reclaim) {
            Ok(()) => Ok(FlightSpans::from_vec_deque(dq)),
            Err(ChunkAllocError::Exhausted) if allow_heap_fallback => {
                let mut chunk = TxChunk::try_heap(data.len()).ok_or(ChunkAllocError::OutOfMemory)?;
                let taken = chunk.append(data);
                debug_assert_eq!(taken, data.len());
                let cap = chunk.capacity();
                let handle = match self.arena.try_insert(chunk) {
                    Ok(h) => h,
                    Err(c) => {
                        drop(c);
                        return Err(ChunkAllocError::OutOfMemory);
                    }
                };
                self.chunk_bytes = self.chunk_bytes.saturating_add(cap);
                Ok(FlightSpans::One(ChunkSpan {
                    chunk: handle,
                    offset: 0,
                    len: data.len() as u32,
                }))
            }
            Err(err) => Err(err),
        }
    }
}

/// Lazily allocated chunk-backed per-connection unsent TX FIFO.
pub struct ChunkUnsentQueue {
    pub conn_slot: u32,
    pub generation: u64,
    pub spans: VecDeque<ChunkSpan>,
    pub total_bytes: usize,
    pub last_now: Instant,
}

impl ChunkUnsentQueue {
    #[inline]
    pub fn new(conn_slot: u32, generation: u64, last_now: Instant) -> Self {
        Self {
            conn_slot,
            generation,
            spans: VecDeque::new(),
            total_bytes: 0,
            last_now,
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.total_bytes == 0
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.total_bytes
    }

    /// Copy `data` once into DMA chunks and append to the tail of this queue.
    #[inline]
    pub fn push_bytes(
        &mut self,
        pool: &mut FastPathChunkPool,
        data: &[u8],
        now: Instant,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        pool.append_into_vec_deque(&mut self.spans, data, reclaim)?;
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        self.last_now = self.last_now.max(now);
        Ok(())
    }

    /// Release every queued [`ChunkRef`] and empty the queue.
    #[inline]
    pub fn clear(&mut self, pool: &mut FastPathChunkPool) {
        while let Some(span) = self.spans.pop_front() {
            pool.release_ref(span.chunk);
        }
        self.total_bytes = 0;
    }

    /// Compute the maximum leading bytes (`<= max_bytes`) that fit inside
    /// `max_parts` coalesced `TxPart::Chunk` SGE descriptors.
    #[inline]
    pub fn max_bytes_within_parts(
        &self,
        pool: &FastPathChunkPool,
        max_bytes: usize,
        max_parts: usize,
    ) -> usize {
        if max_bytes == 0 || max_parts == 0 || self.spans.is_empty() {
            return 0;
        }
        let mut acc = 0usize;
        let mut parts = 0usize;
        let mut prev_chunk: Option<&ChunkRef> = None;
        let mut prev_end: u32 = 0;

        for span in &self.spans {
            let take = (span.len as usize).min(max_bytes - acc);
            if take == 0 {
                break;
            }
            let contiguous = prev_chunk.is_some_and(|pc| {
                pool.same_chunk(pc, &span.chunk) && prev_end == span.offset
            });
            if contiguous {
                prev_end += take as u32;
                acc += take;
            } else {
                if parts == max_parts {
                    break;
                }
                parts += 1;
                prev_chunk = Some(&span.chunk);
                prev_end = span.offset + take as u32;
                acc += take;
            }
            if acc == max_bytes {
                break;
            }
        }
        acc
    }

    /// Build coalesced `TxPart::Chunk` descriptors covering the exact leading
    /// `len` bytes (`<= MAX_FAST_PATH_TX_PARTS` parts) with zero heap allocation
    /// and pass them to `f`.
    ///
    /// Caller must ensure `len > 0` and `max_bytes_within_parts(..., len, MAX_FAST_PATH_TX_PARTS) == len`.
    #[inline]
    pub fn with_prefix_tx_parts<R>(
        &self,
        pool: &FastPathChunkPool,
        len: usize,
        f: impl FnOnce(&[TxPart<'_>]) -> R,
    ) -> R {
        debug_assert!(len > 0 && len <= self.total_bytes);
        let front = self.spans.front().expect("non-empty unsent queue");
        if front.len as usize >= len {
            let start = front.offset as usize;
            let slice = ChunkSlice::new(pool.arena().get(&front.chunk), start..start + len)
                .expect("valid front span");
            return f(&[TxPart::Chunk(slice)]);
        }

        // Coalesce contiguous same-chunk ranges into up to `MAX_FAST_PATH_TX_PARTS`
        // `(span_idx, start, end)` descriptors first, then materialize `[TxPart; 8]`
        // on the stack with zero unsafe code.
        let mut coalesced = [(0usize, 0usize, 0usize); MAX_FAST_PATH_TX_PARTS];
        let mut part_count = 0usize;
        let mut remaining = len;

        for (idx, span) in self.spans.iter().enumerate() {
            let take = (span.len as usize).min(remaining);
            if take == 0 {
                break;
            }
            let start = span.offset as usize;
            let end = start + take;
            if part_count > 0 {
                let (prev_idx, _, ref mut prev_end) = coalesced[part_count - 1];
                if pool.same_chunk(&self.spans[prev_idx].chunk, &span.chunk) && *prev_end == start {
                    *prev_end = end;
                    remaining -= take;
                    if remaining == 0 {
                        break;
                    }
                    continue;
                }
            }
            debug_assert!(part_count < MAX_FAST_PATH_TX_PARTS);
            coalesced[part_count] = (idx, start, end);
            part_count += 1;
            remaining -= take;
            if remaining == 0 {
                break;
            }
        }
        debug_assert_eq!(remaining, 0);
        debug_assert!(part_count >= 1);

        let (i0, s0, e0) = coalesced[0];
        let first_part = TxPart::Chunk(
            ChunkSlice::new(pool.arena().get(&self.spans[i0].chunk), s0..e0)
                .expect("valid coalesced span 0"),
        );
        let mut parts = [first_part; MAX_FAST_PATH_TX_PARTS];
        for k in 1..part_count {
            let (ik, sk, ek) = coalesced[k];
            parts[k] = TxPart::Chunk(
                ChunkSlice::new(pool.arena().get(&self.spans[ik].chunk), sk..ek)
                    .expect("valid coalesced span"),
            );
        }
        f(&parts[..part_count])
    }

    /// Borrow the front `len` bytes as one contiguous slice when the leading span
    /// covers all `len` bytes (zero copy for small scalar `<= 1460 B` frames).
    #[inline]
    pub fn front_contiguous_slice<'a>(
        &'a self,
        pool: &'a FastPathChunkPool,
        len: usize,
    ) -> Option<&'a [u8]> {
        let front = self.spans.front()?;
        if (front.len as usize) < len {
            return None;
        }
        let start = front.offset as usize;
        Some(pool.arena().get(&front.chunk).bytes(start..start + len))
    }

    /// Copy the exact front `dst.len()` bytes out into `dst` (without consuming).
    #[inline]
    pub fn copy_prefix_into(&self, pool: &FastPathChunkPool, dst: &mut [u8]) {
        let mut off = 0usize;
        let need = dst.len();
        for span in &self.spans {
            if off >= need {
                break;
            }
            let take = (span.len as usize).min(need - off);
            let src = &pool.span_bytes(span)[..take];
            dst[off..off + take].copy_from_slice(src);
            off += take;
        }
        debug_assert_eq!(off, need);
    }

    /// Borrow the leading span's bytes directly (for streaming cold-handoff writes).
    #[inline]
    pub fn front_span_bytes<'a>(&'a self, pool: &'a FastPathChunkPool) -> Option<&'a [u8]> {
        self.spans.front().map(|s| pool.span_bytes(s))
    }

    /// Rare slow path: compact a fragmented prefix (`> MAX_FAST_PATH_TX_PARTS`
    /// tiny disjoint spans straddling a single jumbo scalar segment) into at most
    /// 2 contiguous chunk spans at the front of `self.spans`. Atomic on error.
    #[cold]
    #[inline(never)]
    pub fn compact_prefix(
        &mut self,
        pool: &mut FastPathChunkPool,
        len: usize,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        debug_assert!(len > 0 && len <= self.total_bytes);
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(len)
            .map_err(|_| ChunkAllocError::OutOfMemory)?;
        tmp.resize(len, 0u8);
        self.copy_prefix_into(pool, &mut tmp);

        let mut compacted = VecDeque::new();
        pool.append_into_vec_deque(&mut compacted, &tmp, reclaim)?;
        if compacted.len() > MAX_FAST_PATH_TX_PARTS || self.spans.try_reserve(compacted.len()).is_err() {
            let err = if compacted.len() > MAX_FAST_PATH_TX_PARTS {
                ChunkAllocError::Exhausted
            } else {
                ChunkAllocError::OutOfMemory
            };
            while let Some(span) = compacted.pop_front() {
                pool.release_ref(span.chunk);
            }
            return Err(err);
        }
        self.consume_prefix(pool, len);
        while let Some(span) = compacted.pop_back() {
            self.spans.push_front(span);
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        Ok(())
    }

    /// Move the exact leading `len` bytes out of this queue into a coalesced
    /// [`FlightSpans`] (zero byte copies, transferring `ChunkRef` ownership
    /// directly and `dup`ing only when a span straddles the `len` boundary).
    pub fn take_prefix_flight_spans(
        &mut self,
        pool: &mut FastPathChunkPool,
        len: usize,
    ) -> FlightSpans {
        debug_assert!(len > 0 && len <= self.total_bytes);
        let mut remaining = len;
        let mut out_first: Option<ChunkSpan> = None;
        let mut out_second: Option<ChunkSpan> = None;
        let mut out_many: Option<Vec<ChunkSpan>> = None;

        let push_coalesced = |pool: &mut FastPathChunkPool,
                              out_first: &mut Option<ChunkSpan>,
                              out_second: &mut Option<ChunkSpan>,
                              out_many: &mut Option<Vec<ChunkSpan>>,
                              span: ChunkSpan| {
            if let Some(vec) = out_many.as_mut() {
                if let Some(last) = vec.last_mut()
                    && pool.same_chunk(&last.chunk, &span.chunk)
                    && last.offset + last.len == span.offset
                {
                    last.len += span.len;
                    pool.release_ref(span.chunk);
                } else {
                    vec.push(span);
                }
            } else if let Some(second) = out_second.as_mut() {
                if pool.same_chunk(&second.chunk, &span.chunk)
                    && second.offset + second.len == span.offset
                {
                    second.len += span.len;
                    pool.release_ref(span.chunk);
                } else {
                    let s0 = out_first.take().expect("first present");
                    let s1 = out_second.take().expect("second present");
                    let mut v = Vec::with_capacity(4);
                    v.push(s0);
                    v.push(s1);
                    v.push(span);
                    *out_many = Some(v);
                }
            } else if let Some(first) = out_first.as_mut() {
                if pool.same_chunk(&first.chunk, &span.chunk)
                    && first.offset + first.len == span.offset
                {
                    first.len += span.len;
                    pool.release_ref(span.chunk);
                } else {
                    *out_second = Some(span);
                }
            } else {
                *out_first = Some(span);
            }
        };

        while remaining > 0 {
            let front_len = self.spans.front().expect("non-empty spans").len as usize;
            if front_len <= remaining {
                let span = self.spans.pop_front().unwrap();
                remaining -= front_len;
                push_coalesced(pool, &mut out_first, &mut out_second, &mut out_many, span);
            } else {
                let front = self.spans.front_mut().unwrap();
                let offset = front.offset;
                let dup = pool.dup(&front.chunk);
                front.offset += remaining as u32;
                front.len -= remaining as u32;
                let span = ChunkSpan {
                    chunk: dup,
                    offset,
                    len: remaining as u32,
                };
                remaining = 0;
                push_coalesced(pool, &mut out_first, &mut out_second, &mut out_many, span);
            }
        }
        self.total_bytes -= len;

        match (out_first, out_second, out_many) {
            (_, _, Some(vec)) => FlightSpans::Many(vec),
            (Some(s0), Some(s1), None) => FlightSpans::Two([s0, s1]),
            (Some(s0), None, None) => FlightSpans::One(s0),
            _ => FlightSpans::Empty,
        }
    }

    /// Consume and release the exact leading `len` bytes from this queue.
    #[inline]
    pub fn consume_prefix(&mut self, pool: &mut FastPathChunkPool, len: usize) {
        debug_assert!(len <= self.total_bytes);
        let mut remaining = len;
        while remaining > 0 {
            let front_len = self.spans.front().expect("non-empty spans").len as usize;
            if front_len <= remaining {
                let span = self.spans.pop_front().unwrap();
                pool.release_ref(span.chunk);
                remaining -= front_len;
            } else {
                let front = self.spans.front_mut().unwrap();
                front.offset += remaining as u32;
                front.len -= remaining as u32;
                remaining = 0;
            }
        }
        self.total_bytes -= len;
    }
}

/// Inline-1/2 + rare-spill chunk span list for one live [`ChunkRetxTable`] flight.
/// Zero per-flight heap allocations for all normal 1-chunk and 2-chunk flights
/// (covering jumbo scalar AND 64 KiB GSO super-segments across 64 KiB chunks).
#[derive(Debug)]
pub enum FlightSpans {
    Empty,
    One(ChunkSpan),
    Two([ChunkSpan; 2]),
    Many(Vec<ChunkSpan>),
}

impl FlightSpans {
    pub fn from_vec_deque(mut dq: VecDeque<ChunkSpan>) -> Self {
        match dq.len() {
            0 => Self::Empty,
            1 => Self::One(dq.pop_front().unwrap()),
            2 => {
                let s0 = dq.pop_front().unwrap();
                let s1 = dq.pop_front().unwrap();
                Self::Two([s0, s1])
            }
            _ => Self::Many(dq.into_iter().collect()),
        }
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[ChunkSpan] {
        match self {
            Self::Empty => &[],
            Self::One(s) => core::slice::from_ref(s),
            Self::Two(pair) => pair.as_slice(),
            Self::Many(v) => v.as_slice(),
        }
    }

    #[inline(always)]
    pub fn span_count(&self) -> usize {
        self.as_slice().len()
    }

    /// Release every [`ChunkRef`] owned by this flight.
    #[inline]
    pub fn release_all(&mut self, pool: &mut FastPathChunkPool) {
        match core::mem::replace(self, Self::Empty) {
            Self::Empty => {}
            Self::One(s) => pool.release_ref(s.chunk),
            Self::Two([s0, s1]) => {
                pool.release_ref(s0.chunk);
                pool.release_ref(s1.chunk);
            }
            Self::Many(v) => {
                for s in v {
                    pool.release_ref(s.chunk);
                }
            }
        }
    }

    /// Trim `bytes` from the front of this flight (on a partial ACK), immediately
    /// releasing any fully-acknowledged leading [`ChunkRef`]s.
    pub fn trim_front(&mut self, pool: &mut FastPathChunkPool, mut bytes: usize) {
        if bytes == 0 {
            return;
        }
        match core::mem::replace(self, Self::Empty) {
            Self::Empty => {
                debug_assert_eq!(bytes, 0);
            }
            Self::One(mut s) => {
                debug_assert!(bytes < s.len as usize);
                s.offset += bytes as u32;
                s.len -= bytes as u32;
                *self = Self::One(s);
            }
            Self::Two([mut s0, mut s1]) => {
                let len0 = s0.len as usize;
                if bytes < len0 {
                    s0.offset += bytes as u32;
                    s0.len -= bytes as u32;
                    *self = Self::Two([s0, s1]);
                } else {
                    pool.release_ref(s0.chunk);
                    bytes -= len0;
                    debug_assert!(bytes < s1.len as usize);
                    s1.offset += bytes as u32;
                    s1.len -= bytes as u32;
                    *self = Self::One(s1);
                }
            }
            Self::Many(v) => {
                let mut iter = v.into_iter();
                let mut kept = Vec::new();
                for mut span in &mut iter {
                    let slen = span.len as usize;
                    if bytes >= slen {
                        pool.release_ref(span.chunk);
                        bytes -= slen;
                    } else {
                        span.offset += bytes as u32;
                        span.len -= bytes as u32;
                        bytes = 0;
                        kept.push(span);
                        break;
                    }
                }
                kept.extend(iter);
                debug_assert_eq!(bytes, 0);
                *self = match kept.len() {
                    0 => Self::Empty,
                    1 => Self::One(kept.pop().unwrap()),
                    2 => {
                        let s1 = kept.pop().unwrap();
                        let s0 = kept.pop().unwrap();
                        Self::Two([s0, s1])
                    }
                    _ => Self::Many(kept),
                };
            }
        }
    }

    /// Append all bytes of this flight contiguously into `dst`.
    #[inline]
    pub fn copy_to_vec(&self, pool: &FastPathChunkPool, dst: &mut Vec<u8>) {
        for span in self.as_slice() {
            dst.extend_from_slice(pool.span_bytes(span));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChunkConnFifo {
    head: u32,
    tail: u32,
    bytes: usize,
}

impl Default for ChunkConnFifo {
    #[inline(always)]
    fn default() -> Self {
        Self {
            head: CHUNK_NODE_NONE,
            tail: CHUNK_NODE_NONE,
            bytes: 0,
        }
    }
}

#[derive(Debug)]
struct ChunkFlightNode {
    tx_instant: Instant,
    core_slot: u32,
    seq_start: u32,
    seq_end: u32,
    payload_len: u32,
    seg_mss: u16,
    live: bool,
    next_in_conn: u32,
    age_prev: u32,
    age_next: u32,
    alloc_seq: u32,
    spans: FlightSpans,
}

impl Default for ChunkFlightNode {
    fn default() -> Self {
        Self {
            tx_instant: 0,
            core_slot: 0,
            seq_start: 0,
            seq_end: 0,
            payload_len: 0,
            seg_mss: 0,
            live: false,
            next_in_conn: CHUNK_NODE_NONE,
            age_prev: CHUNK_NODE_NONE,
            age_next: CHUNK_NODE_NONE,
            alloc_seq: 0,
            spans: FlightSpans::Empty,
        }
    }
}

/// Lazily allocated zero-copy chunk flight retransmit table with:
/// - LIFO freelist (`free_head`) for slab node reuse;
/// - Per-`core_slot` intrusive FIFO (`conn_fifos`);
/// - O(1) global intrusive doubly-linked age list (`age_head..age_tail`) for
///   accurate PTO/TLP expiration across chunk-only and mixed connections.
pub struct ChunkRetxTable {
    nodes: Vec<ChunkFlightNode>,
    conn_fifos: Vec<ChunkConnFifo>,
    free_head: u32,
    age_head: u32,
    age_tail: u32,
    live_count: usize,
    total_bytes: usize,
    has_out_of_order_tx: bool,
    alloc_seq: u32,
    out_of_order_until_seq: u32,
}

impl Default for ChunkRetxTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkRetxTable {
    /// Construct an empty table with zero heap allocations.
    #[inline]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            conn_fifos: Vec::new(),
            free_head: CHUNK_NODE_NONE,
            age_head: CHUNK_NODE_NONE,
            age_tail: CHUNK_NODE_NONE,
            live_count: 0,
            total_bytes: 0,
            has_out_of_order_tx: false,
            alloc_seq: 0,
            out_of_order_until_seq: 0,
        }
    }

    #[inline(always)]
    pub fn live_count(&self) -> usize {
        self.live_count
    }

    #[inline(always)]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[inline(always)]
    pub fn conn_has_flights(&self, core_slot: u32) -> bool {
        self.live_count != 0
            && self
                .conn_fifos
                .get(core_slot as usize)
                .is_some_and(|f| f.head != CHUNK_NODE_NONE)
    }

    #[inline(always)]
    pub fn conn_bytes(&self, core_slot: u32) -> usize {
        if self.live_count == 0 {
            return 0;
        }
        self.conn_fifos
            .get(core_slot as usize)
            .map_or(0, |f| f.bytes)
    }

    /// Pre-reserve connection table and slab capacity before submitting to the
    /// NIC or committing cold->fast graduation so subsequent `push_flight` calls
    /// are infallible.
    #[inline]
    pub fn try_reserve_for_push(
        &mut self,
        max_connections: usize,
        extra_nodes: usize,
    ) -> Result<(), AllocError> {
        if self.conn_fifos.len() < max_connections {
            let need = max_connections - self.conn_fifos.len();
            self.conn_fifos
                .try_reserve_exact(need)
                .map_err(|_| AllocError::OutOfMemory)?;
            self.conn_fifos
                .resize(max_connections, ChunkConnFifo::default());
        }
        if extra_nodes > 0 {
            let need_growth = if extra_nodes == 1 && self.free_head != CHUNK_NODE_NONE {
                0
            } else {
                extra_nodes
            };
            if need_growth != 0 {
                if self.nodes.len().saturating_add(need_growth) >= CHUNK_NODE_NONE as usize {
                    return Err(AllocError::OutOfMemory);
                }
                self.nodes
                    .try_reserve(need_growth)
                    .map_err(|_| AllocError::OutOfMemory)?;
            }
        }
        Ok(())
    }

    /// Append one logical chunk flight (scalar or GSO super-segment) onto
    /// `core_slot`'s FIFO and the tail of the global age list.
    ///
    /// Caller must call [`Self::try_reserve_for_push`] beforehand.
    #[allow(clippy::too_many_arguments)]
    pub fn push_flight(
        &mut self,
        core_slot: u32,
        tx_instant: Instant,
        seq_start: u32,
        seq_end: u32,
        payload_len: u32,
        seg_mss: u16,
        spans: FlightSpans,
    ) -> u32 {
        debug_assert!((core_slot as usize) < self.conn_fifos.len());
        debug_assert!(payload_len > 0);
        let seq = self.alloc_seq;
        self.alloc_seq = seq.wrapping_add(1);
        let old_tail = self.age_tail;
        let node_val = ChunkFlightNode {
            tx_instant,
            core_slot,
            seq_start,
            seq_end,
            payload_len,
            seg_mss,
            live: true,
            next_in_conn: CHUNK_NODE_NONE,
            age_prev: old_tail,
            age_next: CHUNK_NODE_NONE,
            alloc_seq: seq,
            spans,
        };
        let idx = if self.free_head != CHUNK_NODE_NONE {
            let s = self.free_head;
            self.free_head = self.nodes[s as usize].age_next;
            self.nodes[s as usize] = node_val;
            s
        } else {
            let s = self.nodes.len() as u32;
            self.nodes.push(node_val);
            s
        };
        if old_tail != CHUNK_NODE_NONE {
            self.nodes[old_tail as usize].age_next = idx;
        } else {
            self.age_head = idx;
        }
        self.age_tail = idx;
        self.live_count += 1;
        self.total_bytes = self.total_bytes.saturating_add(payload_len as usize);

        let fifo = &mut self.conn_fifos[core_slot as usize];
        fifo.bytes = fifo.bytes.saturating_add(payload_len as usize);
        if fifo.head == CHUNK_NODE_NONE {
            fifo.head = idx;
            fifo.tail = idx;
        } else {
            let prev_tail = fifo.tail;
            self.nodes[prev_tail as usize].next_in_conn = idx;
            fifo.tail = idx;
        }
        idx
    }

    #[inline]
    pub fn note_out_of_order_tx(&mut self) {
        if self.live_count != 0 {
            self.has_out_of_order_tx = true;
            self.out_of_order_until_seq = self.alloc_seq;
        }
    }

    #[inline]
    fn retire_node(&mut self, idx: u32, pool: &mut FastPathChunkPool) -> usize {
        let node = &mut self.nodes[idx as usize];
        if !node.live {
            return 0;
        }
        let prev = node.age_prev;
        let next = node.age_next;
        let payload_len = node.payload_len as usize;
        node.spans.release_all(pool);
        node.live = false;
        node.payload_len = 0;
        node.seg_mss = 0;
        node.next_in_conn = CHUNK_NODE_NONE;
        node.age_prev = CHUNK_NODE_NONE;
        node.age_next = self.free_head;
        self.free_head = idx;

        if prev != CHUNK_NODE_NONE {
            self.nodes[prev as usize].age_next = next;
        } else {
            self.age_head = next;
        }
        if next != CHUNK_NODE_NONE {
            self.nodes[next as usize].age_prev = prev;
        } else {
            self.age_tail = prev;
        }

        self.live_count -= 1;
        self.total_bytes = self.total_bytes.saturating_sub(payload_len);
        if self.live_count == 0 {
            self.has_out_of_order_tx = false;
        } else if self.has_out_of_order_tx {
            let head_seq = self.nodes[self.age_head as usize].alloc_seq;
            if (head_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0 {
                self.has_out_of_order_tx = false;
            }
        }
        payload_len
    }

    /// Retire all fully-acknowledged chunk flights of `core_slot` and trim any
    /// partial-ACKed leading flight in place, immediately releasing any
    /// fully-acked [`ChunkRef`]s.
    ///
    /// Returns `true` if `core_slot` still has remaining live chunk flights.
    pub fn retire_conn_acked(
        &mut self,
        core_slot: u32,
        acked_to: u32,
        in_flight_segs: u16,
        pool: &mut FastPathChunkPool,
    ) -> bool {
        let cidx = core_slot as usize;
        let Some(fifo_copy) = self.conn_fifos.get(cidx).copied() else {
            return false;
        };
        if fifo_copy.head == CHUNK_NODE_NONE {
            return false;
        }
        if in_flight_segs == 0 {
            self.commit_detach_conn_fifo(core_slot, pool);
            return false;
        }
        let mut cur = fifo_copy.head;
        let mut bytes_rem = fifo_copy.bytes;
        while cur != CHUNK_NODE_NONE {
            let (seq_start, seq_end, next) = {
                let n = &self.nodes[cur as usize];
                (n.seq_start, n.seq_end, n.next_in_conn)
            };
            if (acked_to.wrapping_sub(seq_end) as i32) >= 0 {
                let freed = self.retire_node(cur, pool);
                bytes_rem = bytes_rem.saturating_sub(freed);
                cur = next;
            } else {
                let partial = acked_to.wrapping_sub(seq_start) as i32;
                if partial > 0 {
                    let delta = partial as usize;
                    let n = &mut self.nodes[cur as usize];
                    let plen = n.payload_len as usize;
                    debug_assert!(delta < plen);
                    if delta < plen {
                        n.spans.trim_front(pool, delta);
                        n.seq_start = acked_to;
                        n.payload_len = (plen - delta) as u32;
                        if n.seg_mss != 0 && n.payload_len <= u32::from(n.seg_mss) {
                            n.seg_mss = 0;
                        }
                        self.total_bytes = self.total_bytes.saturating_sub(delta);
                        bytes_rem = bytes_rem.saturating_sub(delta);
                    }
                }
                break;
            }
        }
        let fifo = &mut self.conn_fifos[cidx];
        fifo.head = cur;
        if cur == CHUNK_NODE_NONE {
            fifo.tail = CHUNK_NODE_NONE;
            fifo.bytes = 0;
            false
        } else {
            fifo.bytes = bytes_rem;
            true
        }
    }

    /// Detach and retire every live chunk flight of `core_slot` (after
    /// `fast_path_inject_flights` confirmed `true`, or on `abort()` / reclaim).
    pub fn commit_detach_conn_fifo(&mut self, core_slot: u32, pool: &mut FastPathChunkPool) {
        let cidx = core_slot as usize;
        let Some(fifo) = self.conn_fifos.get_mut(cidx) else {
            return;
        };
        let mut cur = fifo.head;
        fifo.head = CHUNK_NODE_NONE;
        fifo.tail = CHUNK_NODE_NONE;
        fifo.bytes = 0;
        while cur != CHUNK_NODE_NONE {
            let next = self.nodes[cur as usize].next_in_conn;
            let _ = self.retire_node(cur, pool);
            cur = next;
        }
    }

    /// Release every live flight across all connections (teardown / drop).
    pub fn clear_all(&mut self, pool: &mut FastPathChunkPool) {
        let mut cur = self.age_head;
        while cur != CHUNK_NODE_NONE {
            let next = self.nodes[cur as usize].age_next;
            let _ = self.retire_node(cur, pool);
            cur = next;
        }
        for fifo in &mut self.conn_fifos {
            *fifo = ChunkConnFifo::default();
        }
        debug_assert_eq!(self.live_count, 0);
        debug_assert_eq!(self.total_bytes, 0);
    }

    /// Exact O(1) lookup of the globally oldest live flight `(node_idx, core_slot, tx_instant)`.
    #[inline(always)]
    pub fn oldest_live(&self) -> Option<(u32, u32, Instant)> {
        let head = self.age_head;
        if head == CHUNK_NODE_NONE {
            return None;
        }
        let n = &self.nodes[head as usize];
        Some((head, n.core_slot, n.tx_instant))
    }

    /// Exact O(1) pre-check for whether the oldest live chunk flight reached
    /// `pto_ticks` (or an out-of-order re-graduated flight may be present).
    #[inline(always)]
    pub fn oldest_reached_floor(&self, now: Instant, pto_ticks: u64) -> bool {
        let head = self.age_head;
        if head == CHUNK_NODE_NONE {
            return false;
        }
        if self.has_out_of_order_tx {
            return true;
        }
        now.saturating_sub(self.nodes[head as usize].tx_instant) >= pto_ticks
    }

    /// Cold scan over live chunk flights in exact oldest-to-newest order whose
    /// age meets `pto_ticks`. Mirrors [`crate::FastPathRetxRing::scan_floor_expired`].
    #[cold]
    #[inline(never)]
    pub fn scan_floor_expired(
        &self,
        now: Instant,
        pto_ticks: u64,
        mut skip: impl FnMut(u32) -> bool,
        mut visit: impl FnMut(u32) -> bool,
    ) -> Option<Instant> {
        let mut cur = self.age_head;
        let mut last_visited = u32::MAX;
        let mut earliest_future: Option<Instant> = None;
        while cur != CHUNK_NODE_NONE {
            let node = &self.nodes[cur as usize];
            cur = node.age_next;
            if now.saturating_sub(node.tx_instant) < pto_ticks {
                let due = node.tx_instant.saturating_add(pto_ticks);
                earliest_future = Some(match earliest_future {
                    Some(prev) => prev.min(due),
                    None => due,
                });
                if !self.has_out_of_order_tx
                    || (node.alloc_seq.wrapping_sub(self.out_of_order_until_seq) as i32) >= 0
                {
                    return earliest_future;
                }
                continue;
            }
            if node.core_slot == last_visited {
                continue;
            }
            last_visited = node.core_slot;
            if skip(node.core_slot) {
                continue;
            }
            if !visit(node.core_slot) {
                return None;
            }
        }
        earliest_future
    }

    /// Cold scan over all live chunk flights computing the earliest exact PTO
    /// promotion deadline via `deadline_for(core_slot, tx_instant)`.
    #[cold]
    #[inline(never)]
    pub fn earliest_exact_deadline(
        &self,
        mut deadline_for: impl FnMut(u32, Instant) -> Option<Instant>,
    ) -> Option<Instant> {
        let mut cur = self.age_head;
        let mut last_cs = u32::MAX;
        let mut best: Option<Instant> = None;
        while cur != CHUNK_NODE_NONE {
            let node = &self.nodes[cur as usize];
            cur = node.age_next;
            if node.core_slot == last_cs {
                continue;
            }
            last_cs = node.core_slot;
            if let Some(d) = deadline_for(node.core_slot, node.tx_instant) {
                best = Some(match best {
                    Some(prev) => prev.min(d),
                    None => d,
                });
            }
        }
        best
    }

    /// Non-destructively collect all live chunk node indices of `core_slot` in
    /// exact FIFO order for atomic cold handoff.
    pub fn collect_conn_nodes(&self, core_slot: u32, out_nodes: &mut Vec<u32>) {
        out_nodes.clear();
        let Some(fifo) = self.conn_fifos.get(core_slot as usize) else {
            return;
        };
        let mut cur = fifo.head;
        while cur != CHUNK_NODE_NONE {
            out_nodes.push(cur);
            cur = self.nodes[cur as usize].next_in_conn;
        }
    }

    /// Materialize any multi-span (`span_count > 1`) flights in `nodes` into
    /// reusable `scratch` so `fast_path_inject_flights` receives contiguous slices.
    /// Single-span flights borrow directly from `pool.arena()` with zero copy
    /// (marked `(usize::MAX, 0)`).
    pub fn prepare_handoff_scratch(
        &self,
        nodes: &[u32],
        pool: &FastPathChunkPool,
        scratch: &mut Vec<u8>,
    ) -> Result<Vec<(usize, usize)>, AllocError> {
        scratch.clear();
        let mut total_multi_bytes = 0usize;
        for &idx in nodes {
            let n = &self.nodes[idx as usize];
            if n.spans.span_count() > 1 {
                total_multi_bytes = total_multi_bytes.saturating_add(n.payload_len as usize);
            }
        }
        if total_multi_bytes > scratch.capacity() {
            scratch
                .try_reserve(total_multi_bytes - scratch.len())
                .map_err(|_| AllocError::OutOfMemory)?;
        }
        let mut ranges = Vec::new();
        ranges
            .try_reserve_exact(nodes.len())
            .map_err(|_| AllocError::OutOfMemory)?;
        for &idx in nodes {
            let n = &self.nodes[idx as usize];
            if n.spans.span_count() > 1 {
                let start = scratch.len();
                n.spans.copy_to_vec(pool, scratch);
                ranges.push((start, scratch.len()));
            } else {
                ranges.push((usize::MAX, 0));
            }
        }
        Ok(ranges)
    }

    /// Borrow one chunk flight node as a [`FastPathFlightSlice`] for
    /// `Endpoint::fast_path_inject_flights`.
    #[inline]
    pub fn flight_slice<'a>(
        &'a self,
        node_idx: u32,
        pool: &'a FastPathChunkPool,
        scratch: &'a [u8],
        scratch_range: (usize, usize),
    ) -> FastPathFlightSlice<'a> {
        let n = &self.nodes[node_idx as usize];
        debug_assert!(n.live);
        let payload: &'a [u8] = if scratch_range.0 != usize::MAX {
            &scratch[scratch_range.0..scratch_range.1]
        } else {
            let span = &n.spans.as_slice()[0];
            pool.span_bytes(span)
        };
        debug_assert_eq!(payload.len(), n.payload_len as usize);
        FastPathFlightSlice {
            seq_start: n.seq_start,
            seq_end: n.seq_end,
            payload,
            tx_instant: n.tx_instant,
            seg_mss: n.seg_mss,
        }
    }
}
