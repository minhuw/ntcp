// SPDX-License-Identifier: MIT
//! Zero-copy `TxChunk`-backed fast-path open chunk, unsent queue, chunk retransmit
//! flight table, and atomic fast-to-cold handoff state machine.

use super::rings::{
    AgeList, AgeNode, ConnTxFifo, FastPathDelayedAckRing, FastPathRetxRing,
};
use super::{AllocError, PendingFastRx};
use ntcp::{
    Endpoint, FAST_PATH_NONE_U16, FastPathFlightSlice, FastPathInjectOutcome, HotFastPathConn, Instant, TxStore, TxStoreMut,
};
use ntcp_buffer::{ChunkRef, ChunkSlice, TxChunk, TxPart};
use std::{collections::VecDeque, io};

pub(crate) const MAX_FAST_PATH_TX_PARTS: usize = 8;
const CHUNK_NODE_NONE: u32 = u32::MAX;
pub(crate) const MAX_PENDING_PTB_BYTES: usize = 2048;

#[derive(Debug)]
pub(crate) enum ChunkAllocError {
    Exhausted,
    OutOfMemory,
    Io(io::Error),
}

#[derive(Debug)]
pub(crate) struct ChunkSpan {
    pub(crate) chunk: ChunkRef,
    pub(crate) offset: u32,
    pub(crate) len: u32,
}

impl ChunkSpan {
    #[inline(always)]
    pub(crate) fn bytes<'a>(&self, store: &'a TxStore) -> &'a [u8] {
        let start = self.offset as usize;
        store.arena().get(&self.chunk).bytes(start..start + self.len as usize)
    }

    /// Lend the stack a span to copy. Even in the same chunk, `TxChunk::append` uses a raw copy
    /// to write only past the filled prefix that contains this span.
    ///
    /// # Safety
    /// `store` must be there for as long as the slice is used.
    #[allow(unsafe_code)]
    unsafe fn lent_bytes<'a>(&'a self, store: &TxStore) -> &'a [u8] {
        let bytes = self.bytes(store);
        // SAFETY: this span's reference, which can't be given back while the span is borrowed, keeps the chunk. Its
        // memory stays where it is when the store grows. Even if the stack appends to this same chunk,
        // `TxChunk::append` copies through a raw pointer past the filled prefix, so the destination
        // cannot overlap this slice and no mutable reference covers it.
        unsafe { core::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) }
    }
}

impl ChunkUnsentQueue {
    pub(crate) fn ensure(
        endpoint: &mut Endpoint,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        let store = endpoint.tx_store();
        if store.tail_remaining() != 0 { return Ok(()); }
        let cap = store.chunk_size();
        if cap == 0 || cap > u32::MAX as usize {
            return Err(ChunkAllocError::Exhausted);
        }
        let prev = endpoint.fast_path_tx_charged();
        let mut store = endpoint.fast_path_tx_chunk(cap).ok_or(ChunkAllocError::OutOfMemory)?;
        let chunk = match store.allocate() {
            Some(c) => c,
            None => {
                let _ = reclaim().map_err(|err| {
                    endpoint.fast_path_tx_revert(prev);
                    ChunkAllocError::Io(err)
                })?;
                let mut store = endpoint.tx_store_mut();
                match store.allocate() {
                    Some(c) => c,
                    None => {
                        store.record_refusal();
                        endpoint.fast_path_tx_revert(prev);
                        return Err(ChunkAllocError::Exhausted);
                    }
                }
            }
        };
        let actual = chunk.capacity();
        if actual == 0 || actual > cap {
            drop(chunk);
            endpoint.fast_path_tx_revert(prev);
            return Err(ChunkAllocError::Exhausted);
        }
        if !endpoint.tx_store_mut().open_tail(chunk) {
            endpoint.fast_path_tx_revert(prev);
            return Err(ChunkAllocError::OutOfMemory);
        }
        Ok(())
    }

    pub(crate) fn append_into_vec_deque(
        endpoint: &mut Endpoint,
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
            if let Err(err) = Self::ensure(endpoint, reclaim) {
                rollback_vec_deque(endpoint.tx_store_mut(), spans, orig_len, orig_back_len);
                endpoint.fast_path_tx_released();
                return Err(err);
            }
            let mut store = endpoint.tx_store_mut();
            let taken = data.len().min(store.tail_remaining());
            if let Some(back) = spans.back_mut() && store.tail_continues(&back.chunk, back.offset + back.len) {
                store.append_to_tail_no_dup(&data[..taken]);
                back.len += taken as u32;
            } else {
                if spans.try_reserve(1).is_err() {
                    rollback_vec_deque(store, spans, orig_len, orig_back_len);
                    endpoint.fast_path_tx_released();
                    return Err(ChunkAllocError::OutOfMemory);
                }
                let (chunk, offset) = store.append_to_tail_and_dup(&data[..taken]);
                spans.push_back(ChunkSpan { chunk, offset, len: taken as u32 });
            }
            data = &data[taken..];
        }
        Ok(())
    }

    /// Append `data` into a heap-backed `TxChunk` (strictly for cold-spill or retx-only
    /// flights that are NEVER submitted to NIC DMA).
    #[cold]
    #[inline(never)]
    fn append_heap_span(
        endpoint: &mut Endpoint,
        spans: &mut VecDeque<ChunkSpan>,
        data: &[u8],
    ) -> Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        spans.try_reserve(1).map_err(|_| ChunkAllocError::OutOfMemory)?;
        let prev = endpoint.fast_path_tx_charged();
        let _ = endpoint.fast_path_tx_chunk(data.len()).ok_or(ChunkAllocError::OutOfMemory)?;
        let Some(mut chunk) = TxChunk::try_heap(data.len()) else {
            endpoint.fast_path_tx_revert(prev);
            return Err(ChunkAllocError::OutOfMemory);
        };
        let taken = chunk.append(data);
        debug_assert_eq!(taken, data.len());
        let handle = match endpoint.tx_store_mut().try_insert(chunk) {
            Ok(h) => h,
            Err(c) => {
                drop(c);
                endpoint.fast_path_tx_revert(prev);
                return Err(ChunkAllocError::OutOfMemory);
            }
        };
        spans.push_back(ChunkSpan { chunk: handle, offset: 0, len: data.len() as u32 });
        Ok(())
    }

    pub(crate) fn alloc_flight_spans_from_slice(
        endpoint: &mut Endpoint,
        data: &[u8],
        allow_heap_fallback: bool,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<FlightSpans, ChunkAllocError> {
        if data.is_empty() {
            return Ok(FlightSpans::Empty);
        }
        let mut dq = VecDeque::new();
        match Self::append_into_vec_deque(endpoint, &mut dq, data, reclaim) {
            Ok(()) => FlightSpans::try_from_vec_deque(endpoint.tx_store_mut(), dq),
            Err(ChunkAllocError::Exhausted) if allow_heap_fallback => {
                Self::append_heap_span(endpoint, &mut dq, data)?;
                FlightSpans::try_from_vec_deque(endpoint.tx_store_mut(), dq)
            }
            Err(err) => Err(err),
        }
    }
}

fn rollback_vec_deque(
    mut store: TxStoreMut<'_>,
    spans: &mut VecDeque<ChunkSpan>,
    orig_len: usize,
    orig_back_len: Option<u32>,
) {
    while spans.len() > orig_len {
        if let Some(span) = spans.pop_back() {
            store.release_drop(span.chunk);
        }
    }
    if let Some(len) = orig_back_len && let Some(back) = spans.back_mut() {
        back.len = len;
    }
}

/// Per-connection chunk-backed unsent TX FIFO (also used for OOM cold-handoff spill).
pub(crate) struct ChunkUnsentQueue {
    pub(crate) conn_slot: u32,
    pub(crate) generation: u64,
    pub(crate) spans: VecDeque<ChunkSpan>,
    pub(crate) total_bytes: usize,
    pub(crate) last_now: Instant,
}

impl ChunkUnsentQueue {
    #[inline]
    pub(crate) fn new(conn_slot: u32, generation: u64, last_now: Instant) -> Self {
        Self { conn_slot, generation, spans: VecDeque::new(), total_bytes: 0, last_now }
    }
    #[inline(always)] pub(crate) fn is_empty(&self) -> bool { self.total_bytes == 0 }
    #[inline(always)] pub(crate) fn len(&self) -> usize { self.total_bytes }

    #[inline]
    pub(crate) fn push_bytes(
        &mut self,
        endpoint: &mut Endpoint,
        data: &[u8],
        now: Instant,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        Self::append_into_vec_deque(endpoint, &mut self.spans, data, reclaim)?;
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        self.last_now = self.last_now.max(now);
        Ok(())
    }

    /// Cold-handoff spill append (backends copy it, should it be sent from here): uses a heap chunk
    /// directly so DMA chunk exhaustion never loses committed fast-TX bytes.
    #[cold]
    #[inline(never)]
    pub(crate) fn push_cold_spill_bytes(
        &mut self,
        endpoint: &mut Endpoint,
        data: &[u8],
    ) -> Result<(), ChunkAllocError> {
        if data.is_empty() {
            return Ok(());
        }
        Self::append_heap_span(endpoint, &mut self.spans, data)?;
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        Ok(())
    }

    #[inline]
    pub(crate) fn clear(&mut self, mut store: TxStoreMut<'_>) {
        while let Some(span) = self.spans.pop_front() {
            store.release_drop(span.chunk);
        }
        self.total_bytes = 0;
    }

    #[inline]
    pub(crate) fn max_bytes_within_parts(
        &self,
        store: &TxStore,
        max_bytes: usize,
        max_parts: usize,
    ) -> usize {
        if max_bytes == 0 || max_parts == 0 || self.spans.is_empty() {
            return 0;
        }
        let (mut acc, mut parts) = (0usize, 0usize);
        let (mut prev_chunk, mut prev_end): (Option<&ChunkRef>, u32) = (None, 0);
        for span in &self.spans {
            let take = (span.len as usize).min(max_bytes - acc);
            if take == 0 {
                break;
            }
            if prev_chunk.is_some_and(|pc| store.arena().same_chunk(pc, &span.chunk) && prev_end == span.offset) {
                prev_end += take as u32;
            } else {
                if parts == max_parts {
                    break;
                }
                parts += 1;
                prev_chunk = Some(&span.chunk);
                prev_end = span.offset + take as u32;
            }
            acc += take;
            if acc == max_bytes {
                break;
            }
        }
        acc
    }

    #[inline]
    pub(crate) fn with_prefix_tx_parts<R>(
        &self,
        store: &TxStore,
        len: usize,
        f: impl FnOnce(&[TxPart<'_>]) -> R,
    ) -> R {
        debug_assert!(len > 0 && len <= self.total_bytes);
        let front = self.spans.front().expect("non-empty unsent queue");
        if front.len as usize >= len {
            let start = front.offset as usize;
            let slice = ChunkSlice::new(store.arena().get(&front.chunk), start..start + len).expect("valid span");
            return f(&[TxPart::Chunk(slice)]);
        }
        let mut coalesced = [(0usize, 0usize, 0usize); MAX_FAST_PATH_TX_PARTS];
        let (mut part_count, mut remaining) = (0usize, len);
        for (idx, span) in self.spans.iter().enumerate() {
            let take = (span.len as usize).min(remaining);
            if take == 0 {
                break;
            }
            let (start, end) = (span.offset as usize, span.offset as usize + take);
            if part_count > 0 {
                let (pi, _, ref mut pe) = coalesced[part_count - 1];
                if store.arena().same_chunk(&self.spans[pi].chunk, &span.chunk) && *pe == start {
                    *pe = end;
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
        let (i0, s0, e0) = coalesced[0];
        let first = TxPart::Chunk(ChunkSlice::new(store.arena().get(&self.spans[i0].chunk), s0..e0).unwrap());
        let mut parts = [first; MAX_FAST_PATH_TX_PARTS];
        for k in 1..part_count {
            let (ik, sk, ek) = coalesced[k];
            parts[k] = TxPart::Chunk(ChunkSlice::new(store.arena().get(&self.spans[ik].chunk), sk..ek).unwrap());
        }
        f(&parts[..part_count])
    }

    #[inline]
    pub(crate) fn front_contiguous_slice<'a>(&'a self, store: &'a TxStore, len: usize) -> Option<&'a [u8]> {
        let front = self.spans.front()?;
        if (front.len as usize) < len {
            return None;
        }
        let start = front.offset as usize;
        Some(store.arena().get(&front.chunk).bytes(start..start + len))
    }

    #[inline]
    pub(crate) fn copy_prefix_into(&self, store: &TxStore, dst: &mut [u8]) {
        let (mut off, need) = (0usize, dst.len());
        for span in &self.spans {
            if off >= need {
                break;
            }
            let take = (span.len as usize).min(need - off);
            dst[off..off + take].copy_from_slice(&span.bytes(store)[..take]);
            off += take;
        }
        debug_assert_eq!(off, need);
    }

    #[inline]
    pub(crate) fn copy_prefix_into_uninit<'a>(
        &self,
        store: &TxStore,
        dst: &'a mut [core::mem::MaybeUninit<u8>],
    ) -> &'a [u8] {
        let (mut off, need) = (0usize, dst.len());
        for span in &self.spans {
            if off >= need {
                break;
            }
            let take = (span.len as usize).min(need - off);
            let src = &span.bytes(store)[..take];
            #[allow(unsafe_code)]
            // SAFETY: `src` and `dst[off..off + take]` are non-overlapping valid
            // ranges of `take` bytes (`off + take <= dst.len()`).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr(),
                    dst[off..off + take].as_mut_ptr().cast::<u8>(),
                    take,
                );
            }
            off += take;
        }
        debug_assert_eq!(off, need);
        #[allow(unsafe_code)]
        // SAFETY: `dst[..off]` was initialized by `copy_nonoverlapping` above.
        unsafe {
            core::slice::from_raw_parts(dst.as_ptr().cast::<u8>(), off)
        }
    }

    /// What the first span holds, for the stack to copy.
    ///
    /// # Safety
    /// As `ChunkSpan::lent_bytes`.
    #[inline]
    #[allow(unsafe_code)]
    pub(crate) unsafe fn lent_front_span<'a>(&'a self, store: &TxStore) -> Option<&'a [u8]> {
        // SAFETY: the caller's promise.
        self.spans.front().map(|s| unsafe { s.lent_bytes(store) })
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn compact_prefix(
        &mut self,
        endpoint: &mut Endpoint,
        len: usize,
        reclaim: &mut impl FnMut() -> io::Result<usize>,
    ) -> Result<(), ChunkAllocError> {
        let mut tmp = Vec::new();
        tmp.try_reserve_exact(len).map_err(|_| ChunkAllocError::OutOfMemory)?;
        tmp.resize(len, 0u8);
        self.copy_prefix_into(endpoint.tx_store(), &mut tmp);
        let mut compacted = VecDeque::new();
        Self::append_into_vec_deque(endpoint, &mut compacted, &tmp, reclaim)?;
        let mut store = endpoint.tx_store_mut();
        if compacted.len() > MAX_FAST_PATH_TX_PARTS || self.spans.try_reserve(compacted.len()).is_err() {
            let err = if compacted.len() > MAX_FAST_PATH_TX_PARTS {
                ChunkAllocError::Exhausted
            } else {
                ChunkAllocError::OutOfMemory
            };
            while let Some(span) = compacted.pop_front() {
                store.release_drop(span.chunk);
            }
            return Err(err);
        }
        self.consume_prefix(store, len);
        endpoint.fast_path_tx_released();
        while let Some(span) = compacted.pop_back() {
            self.spans.push_front(span);
        }
        self.total_bytes = self.total_bytes.saturating_add(len);
        Ok(())
    }

    pub(crate) fn take_prefix_flight_spans(&mut self, mut store: TxStoreMut<'_>, len: usize) -> FlightSpans {
        debug_assert!(len > 0 && len <= self.total_bytes);
        let mut remaining = len;
        let mut out = FlightSpans::Empty;
        while remaining > 0 {
            let front_len = self.spans.front().expect("non-empty spans").len as usize;
            let span = if front_len <= remaining {
                remaining -= front_len;
                self.spans.pop_front().unwrap()
            } else {
                let front = self.spans.front_mut().unwrap();
                let offset = front.offset;
                let dup = store.dup(&front.chunk);
                front.offset += remaining as u32;
                front.len -= remaining as u32;
                let take = remaining as u32;
                remaining = 0;
                ChunkSpan { chunk: dup, offset, len: take }
            };
            out.push_coalesced(store.reborrow(), span);
        }
        self.total_bytes -= len;
        out
    }

    #[inline]
    pub(crate) fn consume_prefix(&mut self, mut store: TxStoreMut<'_>, len: usize) {
        debug_assert!(len <= self.total_bytes);
        let mut remaining = len;
        while remaining > 0 {
            let front_len = self.spans.front().expect("non-empty spans").len as usize;
            if front_len <= remaining {
                let span = self.spans.pop_front().unwrap();
                store.release_drop(span.chunk);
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

#[derive(Debug)]
pub(crate) enum FlightSpans {
    Empty,
    One(ChunkSpan),
    Two([ChunkSpan; 2]),
    Many(Vec<ChunkSpan>),
}

impl FlightSpans {
    pub(crate) fn try_from_vec_deque(
        mut store: TxStoreMut<'_>,
        mut dq: VecDeque<ChunkSpan>,
    ) -> Result<Self, ChunkAllocError> {
        match dq.len() {
            0 => Ok(Self::Empty),
            1 => Ok(Self::One(dq.pop_front().unwrap())),
            2 => Ok(Self::Two([dq.pop_front().unwrap(), dq.pop_front().unwrap()])),
            len => {
                let mut v = Vec::new();
                if v.try_reserve_exact(len).is_err() {
                    while let Some(span) = dq.pop_front() {
                        store.release_drop(span.chunk);
                    }
                    return Err(ChunkAllocError::OutOfMemory);
                }
                v.extend(dq);
                Ok(Self::Many(v))
            }
        }
    }
    #[inline(always)]
    pub(crate) fn as_slice(&self) -> &[ChunkSpan] {
        match self {
            Self::Empty => &[],
            Self::One(s) => core::slice::from_ref(s),
            Self::Two(pair) => pair.as_slice(),
            Self::Many(v) => v.as_slice(),
        }
    }
    #[inline(always)] pub(crate) fn span_count(&self) -> usize { self.as_slice().len() }

    fn push_coalesced(&mut self, mut store: TxStoreMut<'_>, span: ChunkSpan) {
        let can_merge = |last: &ChunkSpan, s: &ChunkSpan| {
            store.arena().same_chunk(&last.chunk, &s.chunk) && last.offset + last.len == s.offset
        };
        match self {
            Self::Empty => *self = Self::One(span),
            Self::One(s0) if can_merge(s0, &span) => {
                s0.len += span.len;
                store.release_drop(span.chunk);
            }
            Self::One(_) => {
                let Self::One(s0) = core::mem::replace(self, Self::Empty) else { unreachable!() };
                *self = Self::Two([s0, span]);
            }
            Self::Two([_, s1]) if can_merge(s1, &span) => {
                s1.len += span.len;
                store.release_drop(span.chunk);
            }
            Self::Two(_) => {
                let Self::Two([s0, s1]) = core::mem::replace(self, Self::Empty) else { unreachable!() };
                *self = Self::Many(vec![s0, s1, span]);
            }
            Self::Many(v) => {
                if let Some(last) = v.last_mut() && can_merge(last, &span) {
                    last.len += span.len;
                    store.release_drop(span.chunk);
                } else {
                    v.push(span);
                }
            }
        }
    }

    #[inline]
    pub(crate) fn release_all(&mut self, mut store: TxStoreMut<'_>) {
        match core::mem::replace(self, Self::Empty) {
            Self::Empty => {}
            Self::One(s) => { store.release_drop(s.chunk); }
            Self::Two([s0, s1]) => {
                store.release_drop(s0.chunk);
                store.release_drop(s1.chunk);
            }
            Self::Many(v) => v.into_iter().for_each(|s| { store.release_drop(s.chunk); }),
        }
    }

    pub(crate) fn trim_front(&mut self, mut store: TxStoreMut<'_>, mut bytes: usize) {
        if bytes == 0 {
            return;
        }
        match core::mem::replace(self, Self::Empty) {
            Self::Empty => debug_assert_eq!(bytes, 0),
            Self::One(mut s) => {
                debug_assert!(bytes < s.len as usize);
                s.offset += bytes as u32;
                s.len -= bytes as u32;
                *self = Self::One(s);
            }
            Self::Two([mut s0, mut s1]) => {
                if bytes < s0.len as usize {
                    s0.offset += bytes as u32;
                    s0.len -= bytes as u32;
                    *self = Self::Two([s0, s1]);
                } else {
                    bytes -= s0.len as usize;
                    store.release_drop(s0.chunk);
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
                        store.release_drop(span.chunk);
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
                        Self::Two([kept.pop().unwrap(), s1])
                    }
                    _ => Self::Many(kept),
                };
            }
        }
    }

    #[inline]
    pub(crate) fn copy_to_vec(&self, store: &TxStore, dst: &mut Vec<u8>) {
        for span in self.as_slice() {
            dst.extend_from_slice(span.bytes(store));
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
    fn default() -> Self {
        Self { head: CHUNK_NODE_NONE, tail: CHUNK_NODE_NONE, bytes: 0 }
    }
}

#[derive(Debug)]
struct ChunkFlightNode {
    tx_instant: Instant,
    seq_start: u32,
    seq_end: u32,
    payload_len: u32,
    seg_mss: u16,
    live: bool,
    next_in_conn: u32,
    age_prev: u32,
    age_next: u32,
    spans: FlightSpans,
}
impl AgeNode<u32> for ChunkFlightNode {
    #[inline(always)] fn age_prev(&self) -> u32 { self.age_prev }
    #[inline(always)] fn age_next(&self) -> u32 { self.age_next }
    #[inline(always)] fn set_age_prev(&mut self, idx: u32) { self.age_prev = idx; }
    #[inline(always)] fn set_age_next(&mut self, idx: u32) { self.age_next = idx; }
}

/// Per-connection FIFOs with lazily allocated flight nodes and an O(1) age list.
pub(crate) struct ChunkRetxTable {
    nodes: Vec<ChunkFlightNode>,
    conn_fifos: Vec<ChunkConnFifo>,
    age: AgeList<u32>,
    total_bytes: usize,
}
impl Default for ChunkRetxTable {
    fn default() -> Self { Self::new() }
}
impl ChunkRetxTable {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            conn_fifos: Vec::new(),
            age: AgeList::new(CHUNK_NODE_NONE),
            total_bytes: 0,
        }
    }
    pub(crate) fn with_connections(max_connections: usize) -> Result<Self, AllocError> {
        let mut table = Self::new();
        table.conn_fifos.try_reserve_exact(max_connections).map_err(|_| AllocError::OutOfMemory)?;
        table.conn_fifos.resize(max_connections, ChunkConnFifo::default());
        Ok(table)
    }
    #[inline(always)] pub(crate) fn live_count(&self) -> usize { self.age.live_count }
    #[inline(always)]
    pub(crate) fn conn_has_flights(&self, core_slot: u32) -> bool {
        self.age.live_count != 0
            && self.conn_fifos.get(core_slot as usize).is_some_and(|f| f.head != CHUNK_NODE_NONE)
    }
    #[cfg(test)]
    pub(crate) fn conn_bytes(&self, core_slot: u32) -> usize {
        if self.age.live_count == 0 {
            return 0;
        }
        self.conn_fifos.get(core_slot as usize).map_or(0, |f| f.bytes)
    }
    #[inline]
    pub(crate) fn try_reserve_for_push(&mut self, max_connections: usize, extra_nodes: usize) -> Result<(), AllocError> {
        debug_assert_eq!(self.conn_fifos.len(), max_connections);
        let need_growth = if extra_nodes == 1 && self.age.free_head != CHUNK_NODE_NONE {
            0
        } else {
            extra_nodes
        };
        if need_growth != 0 {
            if self.nodes.len().saturating_add(need_growth) >= CHUNK_NODE_NONE as usize {
                return Err(AllocError::OutOfMemory);
            }
            self.nodes.try_reserve(need_growth).map_err(|_| AllocError::OutOfMemory)?;
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_flight(
        &mut self,
        core_slot: u32,
        tx_instant: Instant,
        seq_start: u32,
        seq_end: u32,
        payload_len: u32,
        seg_mss: u16,
        spans: FlightSpans,
    ) -> u32 {
        debug_assert!((core_slot as usize) < self.conn_fifos.len() && payload_len > 0);
        let node_val = ChunkFlightNode {
            tx_instant,
            seq_start,
            seq_end,
            payload_len,
            seg_mss,
            live: true,
            next_in_conn: CHUNK_NODE_NONE,
            age_prev: self.age.age_tail,
            age_next: CHUNK_NODE_NONE,
            spans,
        };
        let idx = if let Some(s) = self.age.pop_free(&self.nodes) {
            self.nodes[s as usize] = node_val;
            s
        } else {
            let s = self.nodes.len() as u32;
            self.nodes.push(node_val);
            s
        };
        self.age.link_tail(&mut self.nodes, idx);
        self.total_bytes = self.total_bytes.saturating_add(payload_len as usize);
        let fifo = &mut self.conn_fifos[core_slot as usize];
        fifo.bytes = fifo.bytes.saturating_add(payload_len as usize);
        if fifo.head == CHUNK_NODE_NONE {
            fifo.head = idx;
            fifo.tail = idx;
        } else {
            self.nodes[fifo.tail as usize].next_in_conn = idx;
            fifo.tail = idx;
        }
        idx
    }

    #[inline]
    fn retire_node(&mut self, idx: u32, store: TxStoreMut<'_>) -> usize {
        let node = &mut self.nodes[idx as usize];
        if !node.live {
            return 0;
        }
        let payload_len = node.payload_len as usize;
        node.spans.release_all(store);
        node.live = false;
        node.payload_len = 0;
        node.seg_mss = 0;
        node.next_in_conn = CHUNK_NODE_NONE;
        self.age.unlink_and_free(&mut self.nodes, idx);
        self.total_bytes = self.total_bytes.saturating_sub(payload_len);
        payload_len
    }

    pub(crate) fn retire_conn_acked(
        &mut self,
        core_slot: u32,
        acked_to: u32,
        in_flight_segs: u16,
        mut store: TxStoreMut<'_>,
    ) -> bool {
        let cidx = core_slot as usize;
        let Some(fifo_copy) = self.conn_fifos.get(cidx).copied() else {
            return false;
        };
        if fifo_copy.head == CHUNK_NODE_NONE {
            return false;
        }
        if in_flight_segs == 0 {
            self.commit_detach_conn_fifo(core_slot, store);
            return false;
        }
        let (mut cur, mut bytes_rem) = (fifo_copy.head, fifo_copy.bytes);
        while cur != CHUNK_NODE_NONE {
            let (seq_start, seq_end, next) = {
                let n = &self.nodes[cur as usize];
                (n.seq_start, n.seq_end, n.next_in_conn)
            };
            if (acked_to.wrapping_sub(seq_end) as i32) >= 0 {
                bytes_rem = bytes_rem.saturating_sub(self.retire_node(cur, store.reborrow()));
                cur = next;
            } else {
                let partial = acked_to.wrapping_sub(seq_start) as i32;
                if partial > 0 {
                    let delta = partial as usize;
                    let n = &mut self.nodes[cur as usize];
                    let plen = n.payload_len as usize;
                    debug_assert!(delta < plen);
                    if delta < plen {
                        n.spans.trim_front(store, delta);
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

    pub(crate) fn commit_detach_conn_fifo(&mut self, core_slot: u32, mut store: TxStoreMut<'_>) {
        let Some(fifo) = self.conn_fifos.get_mut(core_slot as usize) else {
            return;
        };
        let mut cur = fifo.head;
        *fifo = ChunkConnFifo::default();
        while cur != CHUNK_NODE_NONE {
            let next = self.nodes[cur as usize].next_in_conn;
            let _ = self.retire_node(cur, store.reborrow());
            cur = next;
        }
    }

    pub(crate) fn clear_all(&mut self, mut store: TxStoreMut<'_>) {
        let mut cur = self.age.age_head;
        while cur != CHUNK_NODE_NONE {
            let next = self.nodes[cur as usize].age_next;
            let _ = self.retire_node(cur, store.reborrow());
            cur = next;
        }
        self.conn_fifos.fill(ChunkConnFifo::default());
        debug_assert_eq!((self.age.live_count, self.total_bytes), (0, 0));
    }

    pub(crate) fn collect_conn_nodes(&self, core_slot: u32, out_nodes: &mut Vec<u32>) {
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

    /// The octets of the first segment that `core_slot` has in flight here, if it starts at `seq`.
    pub(crate) fn first_segment_bytes(&self, core_slot: u32, seq: u32) -> Option<usize> {
        let node = self
            .conn_fifos
            .get(core_slot as usize)
            .and_then(|fifo| self.nodes.get(fifo.head as usize))
            .filter(|node| node.seq_start == seq)?;
        Some(if node.seg_mss == 0 { node.payload_len as usize } else { usize::from(node.seg_mss).min(node.payload_len as usize) })
    }

    /// Appends the segment of `first_segment_bytes` to `out`, which has room for it.
    pub(crate) fn copy_first_segment(&self, core_slot: u32, seq: u32, store: &TxStore, out: &mut Vec<u8>) -> bool {
        let Some(mut left) = self.first_segment_bytes(core_slot, seq) else {
            return false;
        };
        let node = &self.nodes[self.conn_fifos[core_slot as usize].head as usize];
        for span in node.spans.as_slice() {
            let bytes = span.bytes(store);
            let take = left.min(bytes.len());
            out.extend_from_slice(&bytes[..take]);
            left -= take;
        }
        left == 0
    }

    /// Octets of those of `nodes` that lie in more than one chunk, which `prepare_handoff_scratch` joins.
    pub(crate) fn joined_bytes(&self, nodes: &[u32]) -> usize {
        let nodes = nodes.iter().map(|&idx| &self.nodes[idx as usize]);
        nodes.filter(|n| n.spans.span_count() > 1).map(|n| n.payload_len as usize).sum()
    }

    pub(crate) fn prepare_handoff_scratch(
        &self,
        nodes: &[u32],
        store: &TxStore,
        scratch: &mut Vec<u8>,
    ) -> Result<Vec<(usize, usize)>, AllocError> {
        scratch.clear();
        let total_multi = self.joined_bytes(nodes);
        if total_multi > scratch.capacity() {
            scratch.try_reserve(total_multi - scratch.len()).map_err(|_| AllocError::OutOfMemory)?;
        }
        let mut ranges = Vec::new();
        ranges.try_reserve_exact(nodes.len()).map_err(|_| AllocError::OutOfMemory)?;
        for &idx in nodes {
            let n = &self.nodes[idx as usize];
            if n.spans.span_count() > 1 {
                let start = scratch.len();
                n.spans.copy_to_vec(store, scratch);
                ranges.push((start, scratch.len()));
            } else {
                ranges.push((usize::MAX, 0));
            }
        }
        Ok(ranges)
    }

    /// A flight, for the stack to copy: from `scratch` if `prepare_handoff_scratch` gathered it there.
    ///
    /// # Safety
    /// As `ChunkSpan::lent_bytes`.
    #[inline]
    #[allow(unsafe_code)]
    pub(crate) unsafe fn flight_slice<'a>(
        &'a self,
        node_idx: u32,
        store: &TxStore,
        scratch: &'a [u8],
        scratch_range: (usize, usize),
    ) -> FastPathFlightSlice<'a> {
        let n = &self.nodes[node_idx as usize];
        let payload = if scratch_range.0 != usize::MAX {
            &scratch[scratch_range.0..scratch_range.1]
        } else {
            // SAFETY: the caller's promise.
            unsafe { n.spans.as_slice()[0].lent_bytes(store) }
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

// =========================================================================
// Atomic fast-to-cold handoff tracker & state machine
// =========================================================================

const FLAG_PENDING: u8 = 1 << 0;
const FLAG_PTO: u8 = 1 << 1;
const FLAG_DELACK: u8 = 1 << 2;
/// Something that is about this connection alone may let it be handed over now.
const FLAG_NEWS: u8 = 1 << 3;
/// The last try left it on the fast path, to send what the stack has no room for.
const FLAG_KEPT: u8 = 1 << 4;

#[derive(Clone, Debug)]
pub(crate) struct PendingIcmpPtb {
    pub(crate) next_hop_mtu: u16,
    pub(crate) envelope: Option<ntcp_host::ProcessedEnvelope>,
    pub(crate) datagram: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct HandoffTracker {
    flags: Vec<u8>,
    pending: Vec<u32>,
    pending_ptb: Vec<(u32, PendingIcmpPtb)>,
    /// How many have `FLAG_NEWS`.
    news: usize,
}

impl HandoffTracker {
    pub(crate) fn try_new(max_connections: usize) -> Result<Self, AllocError> {
        let mut flags = Vec::new();
        flags.try_reserve_exact(max_connections).map_err(|_| AllocError::OutOfMemory)?;
        flags.resize(max_connections, 0);
        let mut pending = Vec::new();
        pending.try_reserve_exact(max_connections).map_err(|_| AllocError::OutOfMemory)?;
        Ok(Self { flags, pending, pending_ptb: Vec::new(), news: 0 })
    }
    #[inline(always)] pub(crate) fn is_empty(&self) -> bool { self.pending.is_empty() }
    #[inline(always)] pub(crate) fn pending_slots(&self) -> &[u32] { &self.pending }
    #[inline(always)]
    pub(crate) fn is_pending(&self, core_slot: u32) -> bool {
        !self.pending.is_empty()
            && self.flags.get(core_slot as usize).is_some_and(|&f| (f & FLAG_PENDING) != 0)
    }
    #[cfg(test)]
    pub(crate) fn is_pto_latched(&self, core_slot: u32) -> bool {
        !self.pending.is_empty()
            && self.flags.get(core_slot as usize).is_some_and(|&f| (f & FLAG_PTO) != 0)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn mark_pending(&mut self, core_slot: u32, promote_timeout: bool, is_delack: bool) {
        let Some(f) = self.flags.get_mut(core_slot as usize) else {
            return;
        };
        if (*f & FLAG_PENDING) == 0 {
            *f |= FLAG_PENDING;
            self.pending.push(core_slot);
        }
        if promote_timeout {
            *f |= FLAG_PTO | if is_delack { FLAG_DELACK } else { 0 };
        }
    }
    #[inline(always)] pub(crate) fn has_news(&self) -> bool { self.news != 0 }
    /// What `core_slot` waits for may be there now, so it is tried again soon.
    #[inline(always)]
    pub(crate) fn note_news(&mut self, core_slot: u32) {
        if self.is_pending(core_slot) {
            core::hint::cold_path();
            self.news += usize::from((self.flags[core_slot as usize] & FLAG_NEWS) == 0);
            self.flags[core_slot as usize] |= FLAG_NEWS;
        }
    }
    #[inline]
    pub(crate) fn take_news(&mut self, core_slot: u32) -> bool {
        let Some(f) = self.flags.get_mut(core_slot as usize) else {
            return false;
        };
        let news = (*f & FLAG_NEWS) != 0;
        *f &= !FLAG_NEWS;
        self.news -= usize::from(news);
        news
    }
    #[inline]
    pub(crate) fn was_kept(&self, core_slot: u32) -> bool {
        self.flags.get(core_slot as usize).is_some_and(|&f| (f & FLAG_KEPT) != 0)
    }
    #[inline]
    pub(crate) fn set_kept(&mut self, core_slot: u32, kept: bool) {
        if let Some(f) = self.flags.get_mut(core_slot as usize) {
            *f = (*f & !FLAG_KEPT) | if kept { FLAG_KEPT } else { 0 };
        }
    }
    #[inline]
    pub(crate) fn take_pto_flags(&mut self, core_slot: u32) -> Option<bool> {
        let f = self.flags.get_mut(core_slot as usize)?;
        if (*f & FLAG_PTO) == 0 {
            return None;
        }
        let is_delack = (*f & FLAG_DELACK) != 0;
        *f &= !(FLAG_PTO | FLAG_DELACK);
        Some(is_delack)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn record_pending_ptb_with_envelope(
        &mut self,
        core_slot: u32,
        next_hop_mtu: u16,
        envelope: Option<ntcp_host::ProcessedEnvelope>,
        datagram: &[u8],
    ) -> bool {
        if (core_slot as usize) >= self.flags.len() || datagram.is_empty() || datagram.len() > MAX_PENDING_PTB_BYTES {
            return false;
        }
        if let Some((_, existing)) = self.pending_ptb.iter_mut().find(|(cs, _)| *cs == core_slot) {
            let replaces = (existing.next_hop_mtu == 0 && next_hop_mtu != 0)
                || (next_hop_mtu != 0 && next_hop_mtu < existing.next_hop_mtu);
            if !replaces {
                return true;
            }
            let mut copy = Vec::new();
            if copy.try_reserve_exact(datagram.len()).is_err() {
                return false;
            }
            copy.extend_from_slice(datagram);
            *existing = PendingIcmpPtb { next_hop_mtu, envelope, datagram: copy };
            return true;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(datagram.len()).is_err() || self.pending_ptb.try_reserve(1).is_err() {
            return false;
        }
        copy.extend_from_slice(datagram);
        self.pending_ptb.push((core_slot, PendingIcmpPtb { next_hop_mtu, envelope, datagram: copy }));
        true
    }
    pub(crate) fn has_pending_ptb(&self, core_slot: u32) -> bool {
        self.pending_ptb.iter().any(|(cs, _)| *cs == core_slot)
    }
    #[inline]
    pub(crate) fn take_pending_ptb(&mut self, core_slot: u32) -> Option<PendingIcmpPtb> {
        let pos = self.pending_ptb.iter().position(|(cs, _)| *cs == core_slot)?;
        Some(self.pending_ptb.swap_remove(pos).1)
    }
    #[cold]
    #[inline(never)]
    pub(crate) fn clear(&mut self, core_slot: u32) -> (bool, bool) {
        if let Some(pos) = self.pending_ptb.iter().position(|(cs, _)| *cs == core_slot) {
            self.pending_ptb.swap_remove(pos);
        }
        self.take_news(core_slot);
        let Some(f) = self.flags.get_mut(core_slot as usize) else {
            return (false, false);
        };
        let (was_pending, had_pto, is_delack) = ((*f & FLAG_PENDING) != 0, (*f & FLAG_PTO) != 0, (*f & FLAG_DELACK) != 0);
        *f &= !(FLAG_PENDING | FLAG_PTO | FLAG_DELACK | FLAG_KEPT);
        if was_pending && let Some(pos) = self.pending.iter().position(|&cs| cs == core_slot) {
            self.pending.swap_remove(pos);
        }
        (had_pto, is_delack)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HandoffOutcome {
    Synced { rx_injected: bool, pto_promoted: bool, delack_promoted: bool },
    Blocked,
}

/// Oldest first, from `snd_una` on and across the wrap. The two stores each keep their flights in
/// order, but which of them holds the older ones is open.
fn sort_flights(flights: &mut [FastPathFlightSlice<'_>], snd_una: u32) {
    flights.sort_unstable_by_key(|f| f.seq_start.wrapping_sub(snd_una));
}

/// Empties `scratch` and makes room in it for `bytes`, which `take` takes from the limit first. It counts with its
/// whole capacity. False without memory, and then it holds none.
#[cold]
#[inline(never)]
pub(crate) fn scratch_with_room(
    endpoint: &mut Endpoint,
    scratch: &mut Vec<u8>,
    bytes: usize,
    take: impl FnOnce(&mut Endpoint, usize) -> Option<ntcp::Taken>,
) -> bool {
    scratch.clear();
    if bytes <= scratch.capacity() {
        return true;
    }
    free_scratch(endpoint, scratch);
    let Some(taken) = take(endpoint, bytes) else { return false };
    let done = scratch.try_reserve_exact(bytes).is_ok();
    endpoint.settle(taken, 0, scratch.capacity());
    done
}

/// Gives the memory of `scratch` back, and its room.
pub(crate) fn free_scratch(endpoint: &mut Endpoint, scratch: &mut Vec<u8>) {
    let old = std::mem::take(scratch).capacity();
    if old != 0 {
        endpoint.settle(ntcp::Taken::default(), old, 0);
    }
}

/// For what is tried again later: a refusal that isn't asked for is no pressure on the others.
pub(crate) fn take_if_room(endpoint: &mut Endpoint, bytes: usize) -> Option<ntcp::Taken> {
    if bytes <= endpoint.buffer_room() { endpoint.take(bytes) } else { None }
}

/// Hands the flights of `core_slot` to the general path. Unless it had no memory for them, or this
/// function had none, the adapter's records are gone afterwards.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn inject_conn_tx_to_cold(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut FastPathRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    chunk_retx: &mut ChunkRetxTable,
    handoff_scratch: &mut Vec<u8>,
    core_slot: u32,
) -> FastPathInjectOutcome {
    use FastPathInjectOutcome::NoMemory;
    // Every ACK of its peer brings a parked connection here, and to gather its flights may take a copy of all.
    if endpoint.fast_path_parked_without_room(core_slot) {
        return NoMemory;
    }
    let has_chunks = chunk_retx.conn_has_flights(core_slot);
    if !has_chunks {
        let (Some(ring), Some(fifo)) = (retx_ring, fifo) else {
            return endpoint.fast_path_inject_flights(core_slot, &[]);
        };
        if let Some(single) = ring.peek_single_slot(fifo) {
            let outcome = endpoint.fast_path_inject_flights(core_slot, &[ring.flight_slice(single)]);
            if outcome != NoMemory {
                ring.commit_detach_single_slot(fifo, single);
            }
            return outcome;
        }
        let mut slots = Vec::new();
        ring.collect_conn_fifo(fifo, &mut slots);
        let flights: Vec<_> = slots.iter().map(|&s| ring.flight_slice(s)).collect();
        let outcome = endpoint.fast_path_inject_flights(core_slot, &flights);
        if outcome != NoMemory {
            ring.commit_detach_conn_fifo(fifo);
        }
        return outcome;
    }

    let mut ring_slots = Vec::new();
    let has_ring = match (&retx_ring, &fifo) {
        (Some(ring), Some(fifo)) if !fifo.is_empty() => {
            ring.collect_conn_fifo(fifo, &mut ring_slots);
            !ring_slots.is_empty()
        }
        _ => false,
    };
    let mut chunk_nodes = Vec::new();
    chunk_retx.collect_conn_nodes(core_slot, &mut chunk_nodes);
    let joined = chunk_retx.joined_bytes(&chunk_nodes);
    if !scratch_with_room(endpoint, handoff_scratch, joined, take_if_room) {
        endpoint.fast_path_park_without_memory(core_slot);
        return NoMemory;
    }
    let Ok(scratch_ranges) = chunk_retx.prepare_handoff_scratch(&chunk_nodes, endpoint.tx_store(), handoff_scratch) else {
        return NoMemory;
    };
    let mut flights = Vec::new();
    if flights.try_reserve_exact(ring_slots.len() + chunk_nodes.len()).is_err() {
        return NoMemory;
    }
    if has_ring {
        let ring = retx_ring.as_deref().unwrap();
        for &slot in &ring_slots {
            flights.push(ring.flight_slice(slot));
        }
    }
    for (&node_idx, &range) in chunk_nodes.iter().zip(scratch_ranges.iter()) {
        #[allow(unsafe_code)]
        // SAFETY: `endpoint` has the store, and outlives `flights`.
        flights.push(unsafe { chunk_retx.flight_slice(node_idx, endpoint.tx_store(), handoff_scratch, range) });
    }
    if has_ring && let Some(hot) = endpoint.fast_path_slot_hot(core_slot) {
        sort_flights(&mut flights, hot.snd_una);
    }
    let outcome = endpoint.fast_path_inject_flights(core_slot, &flights);
    drop(flights);
    if outcome == NoMemory {
        return outcome;
    }
    if has_ring && let (Some(ring), Some(fifo)) = (retx_ring, fifo) {
        ring.commit_detach_conn_fifo(fifo);
    }
    chunk_retx.commit_detach_conn_fifo(core_slot, endpoint.tx_store_mut());
    endpoint.fast_path_tx_released();
    outcome
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_core_slot_to_cold_with_chunks(
    endpoint: &mut Endpoint,
    retx_ring: Option<&mut FastPathRetxRing>,
    fifo: Option<&mut ConnTxFifo>,
    chunk_retx: &mut ChunkRetxTable,
    handoff_scratch: &mut Vec<u8>,
    pending_rx: Option<&mut PendingFastRx>,
    mut delack_ring: Option<&mut FastPathDelayedAckRing>,
    mut conn_delack_slot: Option<&mut u16>,
    handoff: &mut HandoffTracker,
    core_slot: u32,
    now: Instant,
) -> HandoffOutcome {
    let mut clear_delack = || {
        if let (Some(ring), Some(slot_ref)) = (delack_ring.as_deref_mut(), conn_delack_slot.as_deref_mut()) {
            let dslot = *slot_ref;
            if dslot != FAST_PATH_NONE_U16 {
                *slot_ref = FAST_PATH_NONE_U16;
                ring.retire(dslot);
            }
        }
    };
    let (mut rx_injected, mut pto_promoted, mut delack_promoted) = (false, false, false);
    let _ = endpoint.advance_clock(now);

    // The unread data goes first: the sync, which the flights bring along, needs all of it.
    if let Some(pending) = pending_rx && !pending.is_empty() {
        let mut frames = pending.drain_to_options();
        let charged = core::mem::take(&mut pending.charged);
        match endpoint.fast_path_inject_unread_rx_batch(core_slot, &mut frames, charged, now) {
            FastPathInjectOutcome::NoMemory => {
                pending.restore_from_options(frames);
                pending.charged = charged;
                handoff.mark_pending(core_slot, false, false);
                return HandoffOutcome::Blocked;
            }
            // Of a connection that is over, nobody reads the frames.
            FastPathInjectOutcome::Done | FastPathInjectOutcome::Contradiction => {
                rx_injected = !endpoint.fast_path_slot_is_closed(core_slot);
            }
        }
    }

    // The stack's word counts as well: a flight without its record has to come out here.
    let has_tx = (retx_ring.is_some() && fifo.as_deref().is_some_and(|f| !f.is_empty()))
        || chunk_retx.conn_has_flights(core_slot)
        || endpoint.fast_path_slot_hot(core_slot).is_some_and(HotFastPathConn::has_flight);
    if has_tx {
        let outcome = inject_conn_tx_to_cold(endpoint, retx_ring, fifo, chunk_retx, handoff_scratch, core_slot);
        free_scratch(endpoint, handoff_scratch);
        match outcome {
            FastPathInjectOutcome::NoMemory => {
                handoff.mark_pending(core_slot, false, false);
                return HandoffOutcome::Blocked;
            }
            // After a contradiction the connection is closed, which is dealt with next.
            FastPathInjectOutcome::Done | FastPathInjectOutcome::Contradiction => {}
        }
        clear_delack();
        if endpoint.fast_path_slot_is_closed(core_slot) {
            let _ = handoff.take_pto_flags(core_slot);
            return HandoffOutcome::Synced { rx_injected: false, pto_promoted: false, delack_promoted: false };
        }
        if let Some(is_delack) = handoff.take_pto_flags(core_slot) {
            if is_delack { delack_promoted = true; } else { pto_promoted = true; }
            endpoint.fast_path_promote_timeout(core_slot, now);
        }
    }

    clear_delack();

    if endpoint.fast_path_slot_hot(core_slot).is_some_and(HotFastPathConn::fast_ok)
        || endpoint.fast_path_slot_sync_pending(core_slot)
    {
        match endpoint.fast_path_inject_flights(core_slot, &[]) {
            FastPathInjectOutcome::NoMemory => {
                handoff.mark_pending(core_slot, false, false);
                return HandoffOutcome::Blocked;
            }
            FastPathInjectOutcome::Done | FastPathInjectOutcome::Contradiction => {}
        }
    }

    if let Some(is_delack) = handoff.take_pto_flags(core_slot) && !endpoint.fast_path_slot_is_closed(core_slot) {
        if is_delack { delack_promoted = true; } else { pto_promoted = true; }
        endpoint.fast_path_promote_timeout(core_slot, now);
    }

    HandoffOutcome::Synced { rx_injected, pto_promoted, delack_promoted }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::complete_tcp_checksum_from_pseudo_parts;
    use ntcp_buffer::TxChunkSource;

    /// Connections share the open chunk. One whose last octets end in an older chunk just where the open one is filled to
    /// writes on in the open one: what follows its octets in the older chunk is another connection's.
    #[test]
    fn a_span_does_not_grow_into_the_chunk_of_another() {
        let mut store = Endpoint::new(Default::default(), [7; 32], 0, |_| true).unwrap();
        store.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(32))).unwrap();
        let mut queues = [0, 1, 2].map(|slot| ChunkUnsentQueue::new(slot, 1, 0));
        for (queue, octets) in [(0, [b'a'; 10].as_slice()), (1, &[b'b'; 22]), (2, &[b'c'; 10]), (0, &[b'd'; 10])] {
            queues[queue].push_bytes(&mut store, octets, 0, &mut || Ok(0)).unwrap();
        }
        let mut sent = [0; 20];
        queues[0].copy_prefix_into(store.tx_store(), &mut sent);
        assert_eq!(sent, *b"aaaaaaaaaadddddddddd");
        queues.iter_mut().for_each(|queue| queue.clear(store.tx_store_mut()));
        store.tx_store_mut().release_idle_tail();
        assert_eq!(store.tx_store().arena().live(), 0);
    }

    #[test]
    fn the_first_queued_write_and_flight_need_no_connection_tables() {
        use crate::test_support::{FastPathHarness, Stepped, dpdk_tso_caps};
        let mut h = FastPathHarness::stage2(1500, 4096, 32, Some(dpdk_tso_caps()), true, |_| {}, |_| {}, 7591);
        let tables = |h: &FastPathHarness| {
            let fp = h.server.fast_path.as_ref().unwrap();
            (fp.conn_unsent_tx.capacity(), fp.chunk_retx.conn_fifos.capacity())
        };
        let before = tables(&h);
        let bytes = [7; 5792];
        assert_eq!(h.server.try_write(h.s, &bytes, crate::WriteOptions::default()).unwrap().accepted, bytes.len());
        h.server.push_step(h.s, h.now);
        assert!(h.server.fast_path.as_ref().unwrap().chunk_retx.live_count() > 0);
        assert_eq!(tables(&h), before);
    }

    #[test]
    fn chunk_unsent_coalesce_sge_compact_retx_trim_and_parts_checksum() {
        // Odd-boundary multi-part TCP checksum parity with contiguous checksum.
        let mut hdr_parts = [0u8; 20];
        let mut hdr_flat = [0u8; 20];
        hdr_parts[16..18].copy_from_slice(&0x1234u16.to_be_bytes());
        hdr_flat[16..18].copy_from_slice(&0x1234u16.to_be_bytes());
        let mut c = TxChunk::try_heap(16).unwrap();
        c.append(b"abcdefghij");
        complete_tcp_checksum_from_pseudo_parts(
            &mut hdr_parts,
            &[
                TxPart::Chunk(ChunkSlice::new(&c, 0..3).unwrap()),
                TxPart::Chunk(ChunkSlice::new(&c, 3..5).unwrap()),
                TxPart::Chunk(ChunkSlice::new(&c, 5..10).unwrap()),
            ],
        );
        super::super::complete_tcp_checksum_from_pseudo(&mut hdr_flat, b"abcdefghij");
        assert_eq!(hdr_parts[16..18], hdr_flat[16..18]);

        // ChunkUnsentQueue coalescing, SGE cap, compact_prefix, and ChunkRetxTable partial-ACK trim.
        let mut pool = Endpoint::new(Default::default(), [7; 32], 0, |_| true).unwrap();
        pool.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(64))).unwrap();
        let mut q = ChunkUnsentQueue::new(0, 1, 0);
        let mut reclaim = || Ok(0usize);
        for i in 0u8..12 {
            q.push_bytes(&mut pool, &[i; 16], 10, &mut reclaim).unwrap();
        }
        assert_eq!(q.len(), 192);
        let spans = q.take_prefix_flight_spans(pool.tx_store_mut(), 140);
        assert!(spans.span_count() >= 2 && q.len() == 52);

        let mut retx = ChunkRetxTable::with_connections(4).unwrap();
        retx.try_reserve_for_push(4, 2).unwrap();
        retx.push_flight(0, 100, 1000, 1140, 140, 64, spans);
        assert!(retx.retire_conn_acked(0, 1080, 1, pool.tx_store_mut()));
        assert_eq!(retx.conn_bytes(0), 60);
        assert!(!retx.retire_conn_acked(0, 1140, 0, pool.tx_store_mut()));
        q.clear(pool.tx_store_mut());
        pool.tx_store_mut().release_idle_tail();
        assert_eq!((retx.live_count(), pool.tx_store().arena().live()), (0, 0));
    }

    struct LimitedChunkSource {
        chunk_size: usize,
        remaining: usize,
    }
    impl TxChunkSource for LimitedChunkSource {
        fn chunk_size(&self) -> usize { self.chunk_size }
        fn take_returned(&mut self) -> usize { 0 }
        fn detach_returns(&mut self) -> Option<ntcp_buffer::TxChunkReturns> { None }
        fn kept_bytes(&self) -> usize { 0 }
        fn allocate(&mut self) -> Option<TxChunk> {
            if self.remaining == 0 {
                return None;
            }
            self.remaining -= 1;
            TxChunk::try_heap(self.chunk_size)
        }
    }

    #[test]
    fn chunk_unsent_max_bytes_within_parts_compact_prefix_and_exhaustion_rollback() {
        // 1. `max_bytes_within_parts` respects part limit and coalesces contiguous same-chunk spans.
        let mut pool = Endpoint::new(Default::default(), [7; 32], 0, |_| true).unwrap();
        pool.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(16))).unwrap();
        let mut q = ChunkUnsentQueue::new(0, 1, 0);
        let mut reclaim = || Ok(0usize);
        let mut expected = Vec::new();
        for i in 0u8..12 {
            // 12 * 16B = 192B across 12 distinct chunks (> MAX_FAST_PATH_TX_PARTS = 8).
            let blk = [i.wrapping_add(1); 16];
            expected.extend_from_slice(&blk);
            q.push_bytes(&mut pool, &blk, 1, &mut reclaim).unwrap();
        }
        assert_eq!(q.max_bytes_within_parts(pool.tx_store(), 0, MAX_FAST_PATH_TX_PARTS), 0);
        assert_eq!(q.max_bytes_within_parts(pool.tx_store(), 192, 0), 0);
        assert_eq!(q.max_bytes_within_parts(pool.tx_store(), 192, 3), 48);
        assert_eq!(q.max_bytes_within_parts(pool.tx_store(), 192, MAX_FAST_PATH_TX_PARTS), 128);
        assert_eq!(q.max_bytes_within_parts(pool.tx_store(), 50, MAX_FAST_PATH_TX_PARTS), 50);

        // 2. `compact_prefix` collapses 10 fragmented chunks (160B) into <= MAX_FAST_PATH_TX_PARTS
        //    on a larger chunk source while keeping exact byte order & trailing suffix intact.
        let mut big_pool = Endpoint::new(Default::default(), [7; 32], 0, |_| true).unwrap();
        big_pool.enable_tx_chunk_source(Box::new(ntcp_io::HeapChunkSource::new(256))).unwrap();
        let mut q2 = ChunkUnsentQueue::new(0, 1, 0);
        // Push 10 separate heap spans so `q2.spans.len() == 10 > MAX_FAST_PATH_TX_PARTS`.
        for i in 0u8..10 {
            q2.push_cold_spill_bytes(&mut big_pool, &[0x20 + i; 16]).unwrap();
        }
        q2.push_cold_spill_bytes(&mut big_pool, b"TAIL").unwrap();
        assert_eq!(q2.max_bytes_within_parts(big_pool.tx_store(), 160, MAX_FAST_PATH_TX_PARTS), 128);
        let left = big_pool.buffer_room();
        big_pool.set_embedding_charge(left);
        let charged = big_pool.buffer_bytes();
        let mut original = [0; 164];
        q2.copy_prefix_into(big_pool.tx_store(), &mut original);
        let refused = q2.compact_prefix(&mut big_pool, 160, &mut reclaim);
        assert!(matches!(refused, Err(ChunkAllocError::OutOfMemory)));
        assert_eq!((q2.len(), q2.spans.len(), big_pool.buffer_bytes()), (164, 11, charged));
        let mut retained = [0; 164];
        q2.copy_prefix_into(big_pool.tx_store(), &mut retained);
        assert_eq!(retained, original);
        big_pool.set_embedding_charge(0);
        q2.compact_prefix(&mut big_pool, 160, &mut reclaim).unwrap();
        assert_eq!(q2.len(), 164);
        assert_eq!(q2.max_bytes_within_parts(big_pool.tx_store(), 160, MAX_FAST_PATH_TX_PARTS), 160);
        let mut out = vec![0u8; 164];
        q2.copy_prefix_into(big_pool.tx_store(), &mut out);
        for i in 0..10 {
            assert_eq!(&out[i * 16..(i + 1) * 16], &[0x20 + i as u8; 16]);
        }
        assert_eq!(&out[160..], b"TAIL");
        q2.clear(big_pool.tx_store_mut());
        big_pool.tx_store_mut().release_idle_tail();
        assert_eq!(big_pool.tx_store().arena().live(), 0);
        q.clear(pool.tx_store_mut());
        pool.tx_store_mut().release_idle_tail();
        assert_eq!(pool.tx_store().arena().live(), 0);

        // 3. Exhaustion `rollback_vec_deque` restores exact span count, back len, and pool.tx_store().arena().live().
        let mut lim_pool = Endpoint::new(Default::default(), [7; 32], 0, |_| true).unwrap();
        lim_pool.enable_tx_chunk_source(Box::new(LimitedChunkSource { chunk_size: 32, remaining: 2 })).unwrap();
        let mut spans = VecDeque::new();
        ChunkUnsentQueue::append_into_vec_deque(&mut lim_pool, &mut spans, &[0xAA; 20], &mut reclaim).unwrap();
        let live_before = lim_pool.tx_store().arena().live();
        assert_eq!((spans.len(), spans[0].len), (1, 20));
        // Asking for 60B extends the 20B back span by 12B, fills a 2nd 32B chunk, then exhausts
        // on the 3rd chunk: rollback must undo both the new chunk and the back span extension.
        let err = ChunkUnsentQueue::append_into_vec_deque(&mut lim_pool, &mut spans, &[0xBB; 60], &mut reclaim);
        assert!(matches!(err, Err(ChunkAllocError::Exhausted)));
        assert_eq!((spans.len(), spans[0].len, lim_pool.tx_store().arena().live()), (1, 20, live_before));
        assert_eq!(spans[0].bytes(lim_pool.tx_store()), &[0xAA; 20]);
        while let Some(s) = spans.pop_front() {
            lim_pool.tx_store_mut().release_drop(s.chunk);
        }
        lim_pool.tx_store_mut().release_idle_tail();
        assert_eq!(lim_pool.tx_store().arena().live(), 0);
    }

    #[test]
    fn mixed_ring_chunk_oom_rollback_and_closed_slot_terminal_handoff() {
        use crate::test_support::{BUDGET, FastPathHarness, Stepped, make_pattern};
        use crate::WriteOptions;

        // 1. Mixed `[retx_ring prefix, chunk_retx suffix]` OOM-blocked handoff rollback & retry.
        {
            let mut h = FastPathHarness::stage2(
                1500, 4096, 32, Some(crate::test_support::dpdk_tso_caps()), true, |_| {},
                |cfg| {
                    cfg.tcp.max_buffer_bytes = 256 * 1024;
                    cfg.tcp.connection.send_capacity = 64 * 1024;
                    cfg.tcp.connection.send_capacity_max = 64 * 1024;
                },
                7590,
            );
            let (pool, core, cs) = (h.server_pool.clone().unwrap(), h.server_core(), h.server_core_slot());
            let p_ring = make_pattern(300, 7, 1);
            let p_chunk = make_pattern(5_792, 13, 2);
            assert_eq!(h.server.write_turn(h.s, &p_ring, true, || h.now).unwrap().0, p_ring.len());
            assert_eq!(h.server.try_write(h.s, &p_chunk, WriteOptions::default()).unwrap().accepted, p_chunk.len());
            h.server.push_step(h.s, h.now);
            let ring_before = h.server.fast_path.as_ref().unwrap().retx_ring.live_count();
            let chunk_before = h.server.fast_path.as_ref().unwrap().chunk_retx.live_count();
            assert!(ring_before >= 1 && chunk_before >= 1);
            h.to_client.borrow_mut().clear();

            // Block handoff via OOM: both retx_ring prefix and chunk_retx suffix stay intact.
            h.server.endpoint.set_embedding_charge(256 * 1024);
            assert!(!h.server.sync_fast_path_conn_to_cold(core));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), ring_before);
            assert_eq!(h.server.fast_path.as_ref().unwrap().chunk_retx.live_count(), chunk_before);
            assert!(h.server.is_fast_path_handoff_pending(cs));

            // Free memory: retry succeeds and injects `[ring prefix, chunk suffix]` in order.
            h.server.endpoint.set_embedding_charge(0);
            assert!(h.server.sync_fast_path_conn_to_cold(core));
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().chunk_retx.live_count(), 0);
            assert!(!h.server.is_fast_path_handoff_pending(cs));
            h.pump_server_to_client(&[p_ring.as_slice(), p_chunk.as_slice()].concat(), 80, 20_000);
            drop(h);
            assert_eq!(pool.live(), 0);
        }

        // 2. Closed-slot terminal handoff discards ring flights, chunk flights, pending RX, and delack cleanly.
        {
            let mut h = FastPathHarness::stage2(
                1500, 4096, 32, Some(crate::test_support::dpdk_tso_caps()), true, |_| {}, |_| {}, 7591,
            );
            let (pool, core, cs) = (h.server_pool.clone().unwrap(), h.server_core(), h.server_core_slot());
            let p_ring = make_pattern(256, 3, 4);
            let p_chunk = make_pattern(4_344, 5, 6);
            assert_eq!(h.server.write_turn(h.s, &p_ring, true, || h.now).unwrap().0, p_ring.len());
            assert_eq!(h.server.try_write(h.s, &p_chunk, WriteOptions::default()).unwrap().accepted, p_chunk.len());
            h.server.push_step(h.s, h.now);
            assert!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count() >= 1);
            assert!(h.server.fast_path.as_ref().unwrap().chunk_retx.live_count() >= 1);

            // Abort core directly so `fast_path_slot_is_closed(cs)` is true while fast-path
            // side tables still hold live ring flights, chunk flights, pending RX, and PTO flags.
            h.server.endpoint.abort(core).unwrap();
            assert!(h.server.endpoint.fast_path_slot_is_closed(cs));
            let mut pending_rx = PendingFastRx::default();
            pending_rx.push_back(ntcp_io::RxFrame::copy_from_slice(b"unread-on-closed"));
            let outcome = {
                let fp = h.server.fast_path.as_deref_mut().unwrap();
                fp.handoff.mark_pending(cs, true, false);
                sync_core_slot_to_cold_with_chunks(
                    &mut h.server.endpoint,
                    fp.retx_ring.as_mut(),
                    fp.conn_tx_fifo.get_mut(cs as usize),
                    &mut fp.chunk_retx,
                    &mut fp.handoff_payload_scratch,
                    Some(&mut pending_rx),
                    fp.delack_ring.as_mut(),
                    fp.conn_delack_slot.get_mut(cs as usize),
                    &mut fp.handoff,
                    cs,
                    h.now,
                )
            };
            assert!(matches!(outcome, HandoffOutcome::Synced { rx_injected: false, pto_promoted: false, delack_promoted: false }));
            assert!(pending_rx.is_empty());
            assert_eq!(h.server.fast_path.as_ref().unwrap().retx_ring.live_count(), 0);
            assert_eq!(h.server.fast_path.as_ref().unwrap().chunk_retx.live_count(), 0);
            let _ = h.server.fast_path.as_deref_mut().unwrap().clear_handoff_pending(cs);
            let now = h.tick(1_000);
            let _ = h.server.drive(now, BUDGET);
            drop(h);
            assert_eq!(pool.live(), 0);
        }
    }

    #[test]
    fn flights_sort_by_sequence_across_the_wrap() {
        let snd_una = u32::MAX - 99;
        let payload = [0u8; 100];
        let starts = |offsets: &[u32]| -> Vec<u32> {
            let mut flights: Vec<_> = offsets
                .iter()
                .map(|&o| FastPathFlightSlice {
                    seq_start: snd_una.wrapping_add(o),
                    seq_end: snd_una.wrapping_add(o + 100),
                    payload: &payload,
                    tx_instant: 0,
                    seg_mss: 0,
                })
                .collect();
            sort_flights(&mut flights, snd_una);
            flights.iter().map(|f| f.seq_start.wrapping_sub(snd_una)).collect()
        };
        // Ring first, as they come: the older flights in the ring, in the chunks, and in both.
        assert_eq!(starts(&[0, 100, 200, 300]), [0, 100, 200, 300]);
        assert_eq!(starts(&[200, 300, 0, 100]), [0, 100, 200, 300]);
        assert_eq!(starts(&[0, 200, 100, 300]), [0, 100, 200, 300]);
    }

    /// A server that has a burst in flight in chunks and a small reply behind it in the ring, all of it lost. Which
    /// store holds a flight is the writer's choice and says nothing about its age. No writer puts a small flight
    /// into the ring behind chunk flights any more, so this moves it there. Gives what was sent.
    fn a_young_flight_in_the_ring(port: u16) -> (crate::test_support::FastPathHarness, Vec<u8>) {
        use crate::test_support::{FastPathHarness, Stepped, dpdk_tso_caps, make_pattern};
        use crate::WriteOptions;

        let mut h = FastPathHarness::stage2(1500, 4096, 32, Some(dpdk_tso_caps()), true, |_| {}, |_| {}, port);
        let cs = h.server_core_slot();
        let (burst, reply) = (make_pattern(5_792, 13, 2), make_pattern(300, 7, 1));
        for data in [&burst, &reply] {
            assert_eq!(h.server.try_write(h.s, data, WriteOptions::default()).unwrap().accepted, data.len());
            h.server.push_step(h.s, h.now);
        }
        h.to_client.borrow_mut().clear();
        {
            let fp = h.server.fast_path.as_deref_mut().unwrap();
            let mut nodes = Vec::new();
            fp.chunk_retx.collect_conn_nodes(cs, &mut nodes);
            assert!(nodes.len() >= 2 && fp.retx_ring.live_count() == 0);
            let last = *nodes.last().unwrap();
            let mut scratch = Vec::new();
            let ranges = fp.chunk_retx.prepare_handoff_scratch(&nodes, h.server.endpoint.tx_store(), &mut scratch).unwrap();
            #[allow(unsafe_code)]
            // SAFETY: the endpoint has the store, and outlives `f`.
            let f = unsafe { fp.chunk_retx.flight_slice(last, h.server.endpoint.tx_store(), &scratch, *ranges.last().unwrap()) };
            assert_eq!(f.payload, reply);
            let ring = fp.retx_ring.get_or_init().unwrap();
            ring.alloc_slot_for_conn(&mut fp.conn_tx_fifo[cs as usize], cs, f.tx_instant, f.seq_start, f.seq_end, f.payload);
            let before = nodes[nodes.len() - 2];
            fp.chunk_retx.nodes[before as usize].next_in_conn = CHUNK_NODE_NONE;
            fp.chunk_retx.conn_fifos[cs as usize].tail = before;
            fp.chunk_retx.conn_fifos[cs as usize].bytes -= reply.len();
            fp.chunk_retx.retire_node(last, h.server.endpoint.tx_store_mut());
        }
        (h, [burst, reply].concat())
    }

    #[test]
    fn handoff_takes_flights_by_sequence_whichever_store_holds_them() {
        let (mut h, data) = a_young_flight_in_the_ring(7592);
        let (pool, core) = (h.server_pool.clone().unwrap(), h.server_core());
        assert!(h.server.sync_fast_path_conn_to_cold(core), "handoff refused");
        let fp = h.server.fast_path.as_ref().unwrap();
        assert_eq!((fp.retx_ring.live_count(), fp.chunk_retx.live_count()), (0, 0));
        h.pump_server_to_client(&data, 80, 20_000);
        drop(h);
        assert_eq!(pool.live(), 0);
    }

    /// Without memory in the stack the first segment is sent again from here, and the holes behind it. A younger
    /// flight in the ring must not take its place: its octets would arrive under the wrong number.
    #[test]
    fn a_resend_takes_the_oldest_flight_whichever_store_holds_it() {
        let (mut h, data) = a_young_flight_in_the_ring(7593);
        let (pool, core) = (h.server_pool.clone().unwrap(), h.server_core());
        let _other = h.fill_for_good();
        assert!(!h.server.sync_fast_path_conn_to_cold(core), "there was memory");
        // The first ACKs make room for the stack to take the rest, which it sends at its next timeout.
        h.pump_server_to_client(&data, 800, 1_000);
        drop(h);
        assert_eq!(pool.live(), 0);
    }

    #[test]
    fn write_needing_new_chunk_with_no_room_allocates_nothing() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
        struct CountingSource { size: usize, allocs: Arc<AtomicUsize> }
        impl ntcp_buffer::TxChunkSource for CountingSource {
            fn chunk_size(&self) -> usize { self.size }
            fn take_returned(&mut self) -> usize { 0 }
            fn detach_returns(&mut self) -> Option<ntcp_buffer::TxChunkReturns> { None }
            fn kept_bytes(&self) -> usize { 0 }
            fn allocate(&mut self) -> Option<TxChunk> {
                self.allocs.fetch_add(1, Ordering::Relaxed);
                TxChunk::try_heap(self.size)
            }
        }
        let allocs = Arc::new(AtomicUsize::new(0));
        let mut cfg = ntcp::EndpointConfig::default();
        cfg.max_buffer_bytes = 4096;
        let mut ep = ntcp::Endpoint::new(cfg, [9; 32], 0, |_| true).unwrap();
        ep.enable_tx_chunk_source(Box::new(CountingSource { size: 65_536, allocs: allocs.clone() })).unwrap();
        ep.set_embedding_charge(ep.buffer_room());
        assert_eq!(ep.buffer_room(), 0);

        let err = ChunkUnsentQueue::ensure(&mut ep, &mut || Ok(0));
        assert!(matches!(err, Err(ChunkAllocError::OutOfMemory)), "expected OutOfMemory, got {err:?}");
        assert_eq!(
            allocs.load(Ordering::Relaxed),
            0,
            "ensure allocated a 64 KiB chunk before asking the budget"
        );

        let mut q = ChunkUnsentQueue::new(0, 1, 0);
        let payload = vec![0x5a; 4_097];
        let hit = crate::test_support::refuse::during(|sz| sz == 4_097, || {
            let err = q.push_cold_spill_bytes(&mut ep, &payload);
            assert!(matches!(err, Err(ChunkAllocError::OutOfMemory)));
        });
        assert_eq!(hit, 0, "append_heap_span allocated heap chunk before asking the budget");
    }

    /// The budget is asked before the heap. What it gave goes back if the heap has no block.
    #[test]
    fn a_block_that_the_heap_refuses_leaves_nothing_charged() {
        struct Heap;
        impl ntcp_buffer::TxChunkSource for Heap {
            fn take_returned(&mut self) -> usize { 0 }
            fn detach_returns(&mut self) -> Option<ntcp_buffer::TxChunkReturns> { None }
            fn kept_bytes(&self) -> usize { 0 }
            fn chunk_size(&self) -> usize { 65_536 }
            fn allocate(&mut self) -> Option<TxChunk> { TxChunk::try_heap(65_536) }
        }
        let mut ep = ntcp::Endpoint::new(ntcp::EndpointConfig::default(), [9; 32], 0, |_| true).unwrap();
        ep.enable_tx_chunk_source(Box::new(Heap)).unwrap();
        let (mut q, payload) = (ChunkUnsentQueue::new(0, 1, 0), vec![0x5a; 4_097]);
        // `buffer_bytes` leaves out what the pool has charged and doesn't use, but pressure counts it.
        let before = ep.fast_path_tx_charged();
        let hits = crate::test_support::refuse::during(|size| matches!(size, 4_097 | 65_536), || {
            assert!(matches!(ChunkUnsentQueue::ensure(&mut ep, &mut || Ok(0)), Err(ChunkAllocError::Exhausted)));
            assert_eq!(ep.fast_path_tx_charged(), before);
            assert!(matches!(q.push_cold_spill_bytes(&mut ep, &payload), Err(ChunkAllocError::OutOfMemory)));
            assert_eq!(ep.fast_path_tx_charged(), before);
        });
        // The device's chunk is asked for twice, before and after the reclaim.
        assert_eq!(hits, 3);
        ChunkUnsentQueue::ensure(&mut ep, &mut || Ok(0)).unwrap();
        assert!(ep.fast_path_tx_charged() >= before + 65_536);
    }
}
