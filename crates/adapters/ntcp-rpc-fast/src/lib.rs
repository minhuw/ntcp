// SPDX-License-Identifier: MIT
//! Shared adapter-agnostic RPC fast-path primitives for `ntcp-native` and `ntcp-socket`.
//!
//! Provides:
//! - [`RpcRetxRing`] / [`LazyRpcRetxRing`] and [`ConnTxFifo`]: configurable
//!   power-of-two sequential retransmit payload ring with L1D live bitmap,
//!   infallible on-demand active-window doubling, O(1) amortized oldest-bit
//!   PTO checks, and intrusive per-connection FIFO links (`1..=1,024` flights).
//! - [`RpcDelayedAckRing`] / [`LazyRpcDelayedAckRing`]: O(1) earliest-deadline
//!   delayed-ACK tracker for unreplied fast-RX connections.
//! - [`PendingFastRx`]: owned unread fast-RX `RxFrame` FIFO queue tracking
//!   exact byte count and pinned truesize for SWS/DRS receive-window parity.
//! - [`HandoffTracker`] and [`sync_core_slot_to_cold`]: single audited atomic
//!   fast-to-cold handoff state machine for live TX flights, unread RX frames,
//!   delayed ACKs, and latched PTO promotions under memory pressure.
//! - Software IPv4/TCP checksum helpers and [`RpcClockCache`].

pub mod checksum;
pub mod delack;
pub mod handoff;
pub mod retx;
pub mod rx;

pub use checksum::{
    complete_tcp_checksum_from_pseudo, fold_checksum_add, fold_checksum_finish,
    ipv4_header_checksum_20b, promoted_ipv4_tcp_is_pure_ack, promoted_tcp_is_pure_ack,
    raw_eth_ipv4_tcp_demux_key, raw_ipv4_icmp_quoted_tcp_demux_key, raw_ipv4_tcp_demux_key,
    verify_tcp_checksum_from_pseudo,
};
pub use delack::{
    LazyRpcDelayedAckRing, RPC_DELACK_MAX_SLOTS, RPC_DELACK_MIN_SLOTS, RpcDelayedAckRing,
};
pub use handoff::{
    HandoffOutcome, HandoffTracker, MAX_PENDING_PTB_BYTES, PendingIcmpPtb,
    inject_conn_tx_fifo_to_cold, inject_pending_fast_rx_to_cold, sync_core_slot_to_cold,
};
pub use retx::{
    ConnTxFifo, LazyRpcRetxRing, RPC_RETX_INIT_SLOTS, RPC_RETX_MAX_SLOTS, RPC_RETX_MIN_SLOTS,
    RPC_RETX_SLOT_BYTES, RpcRetxRing,
};
pub use rx::PendingFastRx;

use ntcp::{CallerTimebase, Instant, TimestampGranularity};

/// Parse a diagnostic `NTCP_RPC_FAST` environment variable value.
/// Returns `true` when explicitly disabled (`"0"`, `"false"`, or `"off"`,
/// ASCII case-insensitive after trimming whitespace); all other values keep
/// the RPC fast path enabled (`false`).
#[inline]
pub fn parse_rpc_fast_env_disabled(value: &str) -> bool {
    let v = value.trim();
    v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("off")
}

/// Returns `true` when the diagnostic runtime switch `NTCP_RPC_FAST`
/// explicitly disables the RPC fast path (`"0"`, `"false"`, or `"off"`,
/// case-insensitive). Unset or any other value keeps the fast path ON.
#[inline]
pub fn rpc_fast_env_disabled() -> bool {
    std::env::var_os("NTCP_RPC_FAST")
        .and_then(|v| v.to_str().map(parse_rpc_fast_env_disabled))
        .unwrap_or(false)
}

/// Fallible allocation or invalid-capacity error returned by ring constructors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AllocError {
    /// Requested slot capacity was not a supported power of two.
    InvalidCapacity,
    /// Heap allocation failed (`try_reserve_exact`).
    OutOfMemory,
}

impl core::fmt::Display for AllocError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidCapacity => f.write_str("invalid RPC fast ring capacity"),
            Self::OutOfMemory => f.write_str("out of memory allocating RPC fast ring"),
        }
    }
}

impl std::error::Error for AllocError {}

/// Prefetch a cache line into L1D (`T0`). Non-faulting architectural hint.
#[inline(always)]
pub fn prefetch_t0<T>(ptr: *const T) {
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
/// inline without a `memcpy@PLT` call.
#[inline(always)]
pub fn copy_small_slice(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    debug_assert!(dst.len() >= len);
    if len <= 128 {
        if len >= 64 {
            dst[..64].copy_from_slice(&src[..64]);
            dst[len - 64..len].copy_from_slice(&src[len - 64..len]);
        } else if len >= 32 {
            dst[..32].copy_from_slice(&src[..32]);
            dst[len - 32..len].copy_from_slice(&src[len - 32..len]);
        } else if len >= 16 {
            dst[..16].copy_from_slice(&src[..16]);
            dst[len - 16..len].copy_from_slice(&src[len - 16..len]);
        } else if len >= 8 {
            dst[..8].copy_from_slice(&src[..8]);
            dst[len - 8..len].copy_from_slice(&src[len - 8..len]);
        } else {
            dst[..len].copy_from_slice(src);
        }
    } else {
        dst[..len].copy_from_slice(src);
    }
}

/// Copy `src` (`<= RPC_RETX_SLOT_BYTES`) into `dst[..src.len()]`, keeping small
/// RPC replies (`<= 128 B`) inline without a `memcpy@PLT` call.
#[inline(always)]
pub fn copy_small_payload(dst: &mut [u8; RPC_RETX_SLOT_BYTES], src: &[u8]) {
    copy_small_slice(dst, src);
}

#[inline(always)]
pub fn ticks_from_us(timebase: CallerTimebase, us: u64) -> u64 {
    match timebase.units_per_second {
        1_000_000 => us,
        1_000_000_000 => us.saturating_mul(1_000),
        units => us.saturating_mul(units / 1_000_000),
    }
}

#[inline(always)]
pub fn burst_now_us(now: Instant, timebase: CallerTimebase) -> u32 {
    let us = match timebase.units_per_second {
        1_000_000 => now,
        1_000_000_000 => now / 1_000,
        units => now / (units / 1_000_000),
    };
    us as u32
}

#[inline(always)]
pub fn burst_ts_tick(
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

/// Cached `[base, next)` windows for `burst_now_us` and `burst_ts_tick` to
/// avoid per-packet `u64` division on nanosecond caller clocks.
#[derive(Clone, Copy, Debug, Default)]
pub struct RpcClockCache {
    cached_ts_base: Instant,
    cached_ts_next: Instant,
    cached_ts_tick: u32,
    cached_us_base: Instant,
    cached_us_next: Instant,
    cached_now_us: u32,
}

impl RpcClockCache {
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            cached_ts_base: 0,
            cached_ts_next: 0,
            cached_ts_tick: 0,
            cached_us_base: 0,
            cached_us_next: 0,
            cached_now_us: 0,
        }
    }

    #[inline(always)]
    pub fn now_us(&mut self, now: Instant, timebase: CallerTimebase) -> u32 {
        if now >= self.cached_us_base && now < self.cached_us_next {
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
        self.cached_us_next = base.saturating_add(step);
        self.cached_now_us = us;
        us
    }

    #[inline(always)]
    pub fn ts_tick(
        &mut self,
        now: Instant,
        timebase: CallerTimebase,
        granularity: TimestampGranularity,
    ) -> u32 {
        if now >= self.cached_ts_base && now < self.cached_ts_next {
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
        self.cached_ts_next = base.saturating_add(step);
        self.cached_ts_tick = tick;
        tick
    }
}

#[cfg(test)]
mod tests;
