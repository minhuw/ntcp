use ntcp_io::{
    BorrowedFrame, ClockDescriptor, ClockDomain, DeviceCounters, FastPathTxFlags, HeapChunkSource,
    Measurement, PacketIo, PacketLayer, PacketTimestamp, PacketTimestamps, PayloadSlice, RX_BURST_MAX,
    ReceivedPacket, RxBurstSlot, RxChecksum, RxFrame, RxFrameCount, RxFrameVtable,
    TcpSegmentationCapabilities, TcpSegmentationError, TcpSegmentationRequest,
    TimestampCapabilities, TimestampPoint, TimestampSource, TimestampUnit, TransmitError,
    TransmitRequest, TransmitTime, TxChunk, TxChunkSource, TxOutcome, TxPacket, TxPart,
    TxSchedulingCapabilities, TxTimestampRequest, frames_same_tcp_flow, ipv4_frame_l3,
    tcp_frame_l3, transmit_error_to_io, transmit_error_to_seg,
};
use std::{
    borrow::Cow,
    collections::HashMap,
    ffi::{CStr, c_char, c_void},
    io,
    marker::PhantomData,
    mem::MaybeUninit,
    net::Ipv4Addr,
    ptr::{self, NonNull},
    rc::Rc,
    sync::atomic::{AtomicU64, Ordering},
};

pub const MAX_PACKET_LEN: usize = 65_535;
pub const DEFAULT_TX_COPYBREAK: usize = 512;
const INLINE_PARTS: usize = 32;
pub(crate) const RX_BURST_LEN: usize = 32;
const NOMBUF: i32 = 2;
const TX_STAGE_LEN: usize = 32;
const TX_ALLOC_CACHE_LEN: usize = 32;
const COPY: i32 = 2;
const FAST_PATH_FLOW_MARK_LIMIT: usize = 4096;

// A direct fast-path burst polls whole groups of 8 descriptors, as vector RX
// takes them; a smaller one is served from the RX_BURST_LEN prefetch.
#[inline(always)]
const fn direct_burst_len(cap: usize) -> usize { if cap >= 8 { cap & !7 } else { cap } }

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<RxBurstSlot>() == 24 && offset_of!(RxBurstSlot, data) == 0);
    assert!(offset_of!(RxBurstSlot, len) == 8 && offset_of!(RxBurstSlot, l3_good) == 10);
    assert!(offset_of!(RxBurstSlot, l4_good) == 11 && offset_of!(RxBurstSlot, slot_token) == 12);
    assert!(offset_of!(RxBurstSlot, rss_hash) == 16 && offset_of!(RxBurstSlot, fdir_mark) == 20);
    #[cfg(feature = "arrival-log")]
    assert!(RX_BURST_MAX <= u64::BITS as usize); // One missing-stamp bit per slot, also in the shim.
};

#[path = "chunk.rs"]
mod chunk;
#[path = "segmentation.rs"]
mod segmentation;
#[path = "shared.rs"]
mod shared;
#[cfg(feature = "tx-acceptance")]
#[path = "tx_acceptance.rs"]
pub(crate) mod tx_acceptance;
#[cfg(feature = "tx-acceptance")]
use {ntcp_io::TxToken, tx_acceptance::StagedToken};
pub use shared::DpdkBuffer;
use shared::TxRelease;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct TsoConfig { mtu: u16, room: u16, max_descriptors: u16 }

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MbufTxLayout {
    pkt_len_off: u16,
    data_len_off: u16,
    ol_flags_off: u16,
    tx_offload_off: u16,
    tx_ipv4_flag: u64,
    tx_ip_cksum_flag: u64,
    tx_tcp_cksum_flag: u64,
    l2_l3_offload_14_20: u64,
}

impl MbufTxLayout {
    fn query() -> Self {
        let mut layout = Self::default();
        unsafe { ntcp_dpdk_mbuf_tx_layout(&mut layout) };
        layout
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AllocSlot {
    mbuf: *mut c_void,
    data: *mut u8,
}

#[repr(C)]
struct TxStage {
    count: u16,
    alloc_count: u16,
    prepared: u16,
    port: u16,
    queue: u16,
    default_data_off: u16,
    pkt_len_off: u16,
    data_len_off: u16,
    pool: *mut c_void,
    pool_base_ol_flags: u64,
    default_fast_ol_flags: u64,
    default_tx_offload: u64,
    default_tx_flags: u8,
    pad0_: u8,
    ol_flags_off: u16,
    tx_offload_off: u16,
    pad1_: u16,
    pad2_: u64,
    mbufs: [*mut c_void; TX_STAGE_LEN],
    alloc_slots: [AllocSlot; TX_ALLOC_CACHE_LEN],
    stats: TxQueueStats,
    #[cfg(feature = "tx-acceptance")]
    tokens: [StagedToken; TX_STAGE_LEN],
    #[cfg(feature = "tx-acceptance")]
    appended: u64,
    #[cfg(feature = "tx-acceptance")]
    recorder: *mut c_void,
}

const FAST_TX_IPV4_CSUM: u32 = 1 << 0;
const FAST_TX_TCP_CSUM: u32 = 1 << 1;
const FAST_TX_FAST_FREE: u32 = 1 << 2;

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(u16::MAX as usize == MAX_PACKET_LEN);
    assert!(size_of::<MbufTxLayout>() == 40);
    assert!(offset_of!(MbufTxLayout, pkt_len_off) == 0 && offset_of!(MbufTxLayout, data_len_off) == 2);
    assert!(offset_of!(MbufTxLayout, ol_flags_off) == 4 && offset_of!(MbufTxLayout, tx_offload_off) == 6);
    assert!(offset_of!(MbufTxLayout, tx_ipv4_flag) == 8 && offset_of!(MbufTxLayout, tx_ip_cksum_flag) == 16);
    assert!(offset_of!(MbufTxLayout, tx_tcp_cksum_flag) == 24 && offset_of!(MbufTxLayout, l2_l3_offload_14_20) == 32);
    assert!(size_of::<AllocSlot>() == 16);
    assert!(offset_of!(AllocSlot, mbuf) == 0 && offset_of!(AllocSlot, data) == 8);
    assert!(offset_of!(TxStage, count) == 0 && offset_of!(TxStage, alloc_count) == 2);
    assert!(offset_of!(TxStage, prepared) == 4 && offset_of!(TxStage, port) == 6);
    assert!(offset_of!(TxStage, queue) == 8 && offset_of!(TxStage, default_data_off) == 10);
    assert!(offset_of!(TxStage, pkt_len_off) == 12 && offset_of!(TxStage, data_len_off) == 14);
    assert!(offset_of!(TxStage, pool) == 16 && offset_of!(TxStage, pool_base_ol_flags) == 24);
    assert!(offset_of!(TxStage, default_fast_ol_flags) == 32 && offset_of!(TxStage, default_tx_offload) == 40);
    assert!(offset_of!(TxStage, default_tx_flags) == 48 && offset_of!(TxStage, ol_flags_off) == 50);
    assert!(offset_of!(TxStage, tx_offload_off) == 52);
    assert!(offset_of!(TxStage, mbufs) == 64);
    assert!(offset_of!(TxStage, alloc_slots) == 64 + 8 * TX_STAGE_LEN);
    assert!(offset_of!(TxStage, stats) == 64 + 8 * TX_STAGE_LEN + 16 * TX_ALLOC_CACHE_LEN);
};

impl TxStage {
    fn new(port: u16, queue: u16, pool: *mut c_void) -> Self {
        let mut stage = MaybeUninit::<Self>::uninit();
        unsafe {
            ntcp_dpdk_tx_stage_init(stage.as_mut_ptr(), port, queue, pool);
            stage.assume_init()
        }
    }
}

#[inline(always)]
fn prefetch_write_t0(ptr: *const u8) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_ET0 }>(ptr.cast::<i8>());
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = ptr;
}

#[cold]
#[inline(never)]
unsafe fn zero_eth_pad(dst: *mut u8, pad_len: usize) {
    debug_assert!((1..60).contains(&pad_len));
    // SAFETY: caller verified `dst..dst.add(pad_len)` is writable mbuf tailroom.
    unsafe {
        if pad_len >= 16 {
            ptr::write_unaligned(dst.cast::<u128>(), 0);
            if pad_len > 32 {
                ptr::write_unaligned(dst.add(16).cast::<u128>(), 0);
                ptr::write_unaligned(dst.add(pad_len - 32).cast::<u128>(), 0);
            }
            ptr::write_unaligned(dst.add(pad_len - 16).cast::<u128>(), 0);
        } else if pad_len >= 8 {
            ptr::write_unaligned(dst.cast::<u64>(), 0);
            ptr::write_unaligned(dst.add(pad_len - 8).cast::<u64>(), 0);
        } else if pad_len >= 4 {
            ptr::write_unaligned(dst.cast::<u32>(), 0);
            ptr::write_unaligned(dst.add(pad_len - 4).cast::<u32>(), 0);
        } else if pad_len >= 2 {
            ptr::write_unaligned(dst.cast::<u16>(), 0);
            *dst.add(pad_len - 1) = 0;
        } else {
            *dst = 0;
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxQueueStats {
    pub bursts: u64,
    pub packets: u64,
    pub nonempty_flushes: u64,
    pub empty_flushes: u64,
    pub partial_bursts: u64,
    pub unaccepted_packets: u64,
    pub cleanup_polls: u64,
    pub descriptor_status_polls: u64,
    pub accepted_per_burst: [u64; TX_STAGE_LEN + 1],
}

impl Default for TxQueueStats {
    fn default() -> Self {
        Self {
            bursts: 0, packets: 0, nonempty_flushes: 0, empty_flushes: 0, partial_bursts: 0,
            unaccepted_packets: 0, cleanup_polls: 0, descriptor_status_polls: 0,
            accepted_per_burst: [0; TX_STAGE_LEN + 1],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RxView {
    data: *mut u8,
    length: u16,
    tcp_segment_size: u16,
    l3_status: u8,
    l4_status: u8,
    rss_valid: u8,
    pad_: u8,
    rss_hash: u32,
    fdir_mark: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RxDirect {
    data: *mut u8,
    rss_hash: u32,
    length: u16,
    rss_valid: u8,
    pad_: u8,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<RxDirect>() == 16);
    assert!(offset_of!(RxDirect, data) == 0 && offset_of!(RxDirect, rss_hash) == 8);
    assert!(offset_of!(RxDirect, length) == 12 && offset_of!(RxDirect, rss_valid) == 14);
};

#[repr(C)]
#[derive(Default)]
struct RxMeta {
    data: *mut u8,
    timestamp: u64,
    timestamp_valid: i32,
    l4_status: i32,
    rss_hash: u32,
    length: u16,
    tcp_segment_size: u16,
    rss_valid: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TxOffload {
    timestamp_offset: i32,
    timestamp_flag: u64,
    timestamp: u64,
    l3: u16,
    l4: u16,
    mss: u16,
    ipv4_csum: u8,
    tcp_csum: u8,
    pad_min_eth: u8,
}

impl Default for TxOffload {
    fn default() -> Self {
        Self { timestamp_offset: -1, timestamp_flag: 0, timestamp: 0, l3: 0, l4: 0, mss: 0, ipv4_csum: 0, tcp_csum: 0, pad_min_eth: 0 }
    }
}

const EXT_CHUNK: u8 = 0;
const EXT_SHARED: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct ExtPart { kind: u8, length: u16, offset: u32, handle: *mut c_void, address: *const c_void, iova: u64 }

#[repr(C)]
#[derive(Clone, Copy)]
struct CopyPart { ptr: *const u8, length: usize }

#[derive(Clone, Copy)]
enum MergedPart<'a> {
    Chunk { chunk: &'a TxChunk, offset: usize, len: usize },
    Shared(PayloadSlice<'a>),
}

impl From<&TxPart<'_>> for CopyPart {
    fn from(part: &TxPart<'_>) -> Self {
        let bytes = part.bytes();
        Self { ptr: bytes.as_ptr(), length: bytes.len() }
    }
}

fn with_copy_parts<R>(payload: &[TxPart<'_>], copy: impl FnOnce(&[CopyPart]) -> R) -> R {
    match payload {
        [] => copy(&[]),
        [p] if p.is_empty() => copy(&[]),
        [p] => copy(&[CopyPart::from(p)]),
        many => {
            let mut parts = SmallBuf::<CopyPart, INLINE_PARTS>::new();
            for p in many { if !p.is_empty() { parts.push(CopyPart::from(p)); } }
            copy(parts.as_slice())
        }
    }
}

enum SmallBuf<T: Copy, const N: usize> {
    Inline { buf: [MaybeUninit<T>; N], len: usize },
    Heap(Vec<T>),
}

impl<T: Copy, const N: usize> SmallBuf<T, N> {
    fn new() -> Self { Self::Inline { buf: [MaybeUninit::uninit(); N], len: 0 } }
    fn push(&mut self, value: T) {
        match self {
            Self::Inline { buf, len } if *len < N => { buf[*len].write(value); *len += 1; }
            Self::Inline { buf, len } => {
                let mut v = Vec::with_capacity((*len).saturating_mul(2).max(N + 1));
                v.extend_from_slice(unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<T>(), *len) });
                v.push(value);
                *self = Self::Heap(v);
            }
            Self::Heap(v) => v.push(value),
        }
    }
    fn as_slice(&self) -> &[T] {
        match self {
            Self::Inline { buf, len } => unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<T>(), *len) },
            Self::Heap(v) => v.as_slice(),
        }
    }
    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Inline { buf, len } => unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<T>(), *len) },
            Self::Heap(v) => v.as_mut_slice(),
        }
    }
    fn last_mut(&mut self) -> Option<&mut T> { self.as_mut_slice().last_mut() }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxCopyRefusals {
    pub head_room: TxCopied,
    pub segment_limit: TxCopied,
    pub not_dma_backed: TxCopied,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TxCopied {
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Clone, Copy)]
struct Refused {
    header_fits_head: bool,
    seg_limit_ok: bool,
}

unsafe extern "C" {
    fn ntcp_dpdk_shim_build_info() -> *const c_char;
    fn ntcp_dpdk_tso_check(port: u16, queue: u16, pool: *mut c_void, config: *mut TsoConfig) -> i32;
    fn ntcp_dpdk_get_mtu(port: u16, mtu: *mut u16) -> i32;
    fn ntcp_dpdk_port_driver(port: u16, name: *mut c_char, capacity: usize) -> i32;
    fn ntcp_dpdk_offload_check(port: u16, queue: u16, kind: u32) -> i32;
    fn ntcp_dpdk_tx_timestamp_lookup(offset: *mut i32, flag: *mut u64) -> i32;
    fn ntcp_dpdk_valid_port(port: u16) -> i32;
    fn ntcp_dpdk_rx_timestamp_lookup(offset: *mut i32, flag: *mut u64) -> i32;
    fn ntcp_dpdk_rx_timestamp_status(port: u16, queue: u16, supported: *mut i32, enabled: *mut i32) -> i32;
    fn ntcp_dpdk_receive_burst(
        port: u16, queue: u16, packets: *mut *mut c_void, count: u16, pool: *const c_void,
        l4_checksum: i32, rx_lro: i32,
        #[cfg(feature = "rx-poll-window")] poll_start_ns: *mut u64,
        views: *mut RxView,
    ) -> u16;
    fn ntcp_dpdk_fill_fast_path_slots(
        packets: *const *mut c_void, count: u16, pool: *const c_void,
        l3_checksum: i32, l4_checksum: i32, slots: *mut RxBurstSlot,
    );
    fn ntcp_dpdk_receive_fast_path_burst(
        port: u16, queue: u16, packets: *mut *mut c_void, count: u16, pool: *const c_void,
        l3_checksum: i32, l4_checksum: i32,
        #[cfg(feature = "rx-poll-window")] poll_start_ns: *mut u64,
        slots: *mut RxBurstSlot,
    ) -> u16;
    #[cfg(feature = "arrival-log")]
    fn ntcp_dpdk_receive_stamped_burst(
        port: u16, queue: u16, packets: *mut *mut c_void, count: u16, pool: *const c_void,
        l3_checksum: i32, l4_checksum: i32,
        #[cfg(feature = "rx-poll-window")] poll_start_ns: *mut u64,
        slots: *mut RxBurstSlot, stamps: *mut u32, offset: i32, flag: u64, missing: *mut u64,
    ) -> u16;
    fn ntcp_dpdk_release_fast_path_burst(packets: *mut *mut c_void, count: u16);
    fn ntcp_dpdk_transmit_fast_path_copy_staged(
        stage: *mut TxStage, header: *const u8, header_length: usize,
        payload: *const u8, payload_length: usize, flags: u32,
        #[cfg(feature = "tx-acceptance")] token: *const StagedToken,
    ) -> i32;
    fn ntcp_dpdk_flow_fast_path_mark(
        port: u16, src_ip_be: u32, dst_ip_be: u32, src_port_be: u16, dst_port_be: u16, mark: u32, queue: u16,
    ) -> *mut c_void;
    fn ntcp_dpdk_flow_destroy(port: u16, flow: *mut c_void) -> i32;
    fn ntcp_dpdk_packet_free(packet: *mut c_void);
    fn ntcp_dpdk_frame_free(packet: *mut c_void);
    fn ntcp_dpdk_receive_direct(packet: *mut c_void, pool: *const c_void, rx_lro: i32) -> RxDirect;
    fn ntcp_dpdk_receive_meta(
        packet: *mut c_void, pool: *const c_void, timestamp_offset: i32, timestamp_flag: u64,
        l4_checksum: i32, rx_lro: i32, out: *mut RxMeta,
    ) -> i32;
    fn ntcp_dpdk_pool_geometry(pool: *const c_void, element: *mut u32, cache: *mut u32, size: *mut u32);
    fn ntcp_dpdk_pool_room(pool: *const c_void) -> u16;
    fn ntcp_dpdk_packet_transmit_ext(
        port: u16, queue: u16, stage: *mut TxStage, pool: *mut c_void,
        header: *const u8, header_length: u16, parts: *const ExtPart, count: u16,
        shared_release: unsafe extern "C" fn(*mut c_void), offload: *const TxOffload, out: *mut c_void,
        #[cfg(feature = "tx-acceptance")] token: *const StagedToken,
    ) -> i32;
    fn ntcp_dpdk_tx_out_new() -> *mut c_void;
    fn ntcp_dpdk_tx_out_leave(out: *mut c_void);
    fn ntcp_dpdk_packet_transmit_copy(
        port: u16, queue: u16, stage: *mut TxStage, pool: *mut c_void,
        header: *const u8, header_length: usize, parts: *const CopyPart, count: usize,
        offload: *const TxOffload, max_descriptors: u16,
        #[cfg(feature = "tx-acceptance")] token: *const StagedToken,
    ) -> i32;
    fn ntcp_dpdk_receive(
        packet: *mut c_void, out: *mut u8, capacity: usize, len: *mut usize,
        timestamp_offset: i32, timestamp_flag: u64, timestamp: *mut u64, timestamp_valid: *mut i32,
        l4_checksum: i32, rx_lro: i32, l4_status: *mut i32, tcp_segment_size: *mut u16,
        rss_hash: *mut u32, rss_valid: *mut u8,
    ) -> i32;
    fn ntcp_dpdk_mbuf_tx_layout(out: *mut MbufTxLayout);
    fn ntcp_dpdk_tx_stage_init(stage: *mut TxStage, port: u16, queue: u16, pool: *mut c_void);
    fn ntcp_dpdk_refill_fast_path_tx_alloc(stage: *mut TxStage, csum_flags: u8) -> i32;
    fn ntcp_dpdk_tx_flush(port: u16, queue: u16, stage: *mut TxStage) -> u16;
    fn ntcp_dpdk_tx_stage_free(stage: *mut TxStage);
    #[cfg(feature = "tx-acceptance")]
    fn ntcp_dpdk_tx_append_token(stage: *mut TxStage, index: u16, token: *const StagedToken);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxTimestampStatus { pub supported: bool, pub queue_enabled: Option<bool> }

#[derive(Clone, Copy)]
struct TimestampConfig { clock: ClockDescriptor, offset: i32, flag: u64 }

static MBUF_FRAME: RxFrameVtable = RxFrameVtable { release: release_mbuf };

unsafe fn release_mbuf(context: *mut (), token: usize) {
    unsafe { ntcp_dpdk_frame_free(ptr::with_exposed_provenance_mut(token)) };
    let count = context.cast::<RxFrameCount>();
    if unsafe { &*count }.release() { drop(unsafe { Box::from_raw(count) }); }
}

pub struct Dpdk {
    port: u16,
    rx_queue: u16,
    tx_queue: u16,
    pool: NonNull<c_void>,
    rx_packets: [*mut c_void; RX_BURST_LEN],
    rx_views: Option<[RxView; RX_BURST_LEN]>,
    #[cfg(feature = "rx-poll-window")]
    poll_window: std::cell::Cell<ntcp_io::RxPollWindow>,
    #[cfg(feature = "rx-poll-window")]
    previous_poll_ns: std::cell::Cell<Option<u64>>,
    rx_next: usize,
    rx_count: usize,
    fast_path_rx_packets: [*mut c_void; RX_BURST_MAX],
    fast_path_rx_views: [RxView; RX_BURST_MAX],
    fast_path_rx_views_valid: bool,
    fast_path_rx_count: usize,
    tx_stage: TxStage,
    mbuf_tx_layout: MbufTxLayout,
    tso: Option<TsoConfig>,
    tso_psh: bool,
    shared_limit: Option<u16>,
    tx_release: TxRelease,
    lease_zero_copy: Option<io::Error>,
    rx_timestamp: Option<TimestampConfig>,
    tx_scheduling: Option<TimestampConfig>,
    rx_checksum: bool,
    rx_ipv4_checksum: bool,
    rx_lro: bool,
    last_rx_rss_hash: Option<u32>,
    rx_rss_toeplitz_key: Option<Box<[u8]>>,
    tx_checksum: bool,
    tx_ipv4_checksum: bool,
    fast_free_tx: bool,
    fast_path_flow_marks: HashMap<u64, NonNull<c_void>>,
    next_fast_path_flow_mark_handle: u64,
    fast_path_flow_marks_disabled: bool,
    #[cfg(feature = "arrival-log")]
    arrival_stamps_only: bool,
    #[cfg(feature = "arrival-log")]
    slot_stamps: [u32; RX_BURST_MAX],
    #[cfg(feature = "arrival-log")]
    missing_stamps: u64,
    tx_nombuf: u64,
    tx_external: u64,
    tx_copy_refusals: TxCopyRefusals,
    tx_out: NonNull<AtomicU64>,
    frames_taken: u64,
    frames: NonNull<RxFrameCount>,
    frame_truesize: u32,
    pool_room: u16,
    tx_copybreak: usize,
    rx_frame_budget: Option<usize>,
    _local: PhantomData<Rc<()>>,
}

pub(crate) unsafe fn tso_check(port: u16, queue: u16, pool: *mut c_void) -> io::Result<TsoConfig> {
    let mut config = TsoConfig::default();
    let res = unsafe { ntcp_dpdk_tso_check(port, queue, pool, &mut config) };
    if res < 0 { Err(io::Error::from_raw_os_error(-res)) } else { Ok(config) }
}

#[repr(u32)]
#[derive(Clone, Copy)]
pub(crate) enum OffloadKind {
    RxTcpChecksum = 0, RxIpv4Checksum = 1, RxTcpLro = 2,
    TxTcpChecksum = 3, TxIpv4Checksum = 4, TxFastFree = 5, TxSendOnTimestamp = 6,
}

pub(crate) unsafe fn offload_check(port: u16, queue: u16, kind: OffloadKind) -> io::Result<()> {
    let res = unsafe { ntcp_dpdk_offload_check(port, queue, kind as u32) };
    if res < 0 { Err(io::Error::from_raw_os_error(-res)) } else { Ok(()) }
}

fn map_transmit_shim_error(error: i32) -> TransmitError {
    let error = io::Error::from_raw_os_error(-error);
    match error.kind() {
        io::ErrorKind::InvalidInput => TransmitError::InvalidInput,
        io::ErrorKind::Unsupported => TransmitError::Unsupported,
        _ => TransmitError::Other(error),
    }
}

pub(crate) unsafe fn driver_name(port: u16) -> Result<String, i32> {
    let mut name = [0; 64];
    let res = unsafe { ntcp_dpdk_port_driver(port, name.as_mut_ptr(), name.len()) };
    if res < 0 { Err(res) } else { Ok(unsafe { CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned()) }
}

pub(crate) unsafe fn pool_geometry(pool: *const c_void) -> (u32, u32, u32) {
    let (mut element, mut cache, mut size) = (0, 0, 0);
    unsafe { ntcp_dpdk_pool_geometry(pool, &mut element, &mut cache, &mut size) };
    (element, cache, size)
}

impl Dpdk {
    pub unsafe fn from_borrowed(port: u16, rx_queue: u16, tx_queue: u16, pool: *mut c_void) -> io::Result<Self> {
        let pool = NonNull::new(pool).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "null DPDK mempool"))?;
        if unsafe { ntcp_dpdk_valid_port(port) } == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DPDK port"));
        }
        let (frame_truesize, _, _) = unsafe { pool_geometry(pool.as_ptr()) };
        let pool_room = unsafe { ntcp_dpdk_pool_room(pool.as_ptr()) };
        let tx_out = NonNull::new(unsafe { ntcp_dpdk_tx_out_new() }.cast::<AtomicU64>()).ok_or(io::ErrorKind::OutOfMemory)?;
        Ok(Self {
            port, rx_queue, tx_queue, pool,
            rx_packets: [ptr::null_mut(); RX_BURST_LEN], rx_views: None,
            #[cfg(feature = "rx-poll-window")] poll_window: Default::default(),
            #[cfg(feature = "rx-poll-window")] previous_poll_ns: Default::default(),
            rx_next: 0, rx_count: 0,
            fast_path_rx_packets: [ptr::null_mut(); RX_BURST_MAX],
            fast_path_rx_views: [RxView::default(); RX_BURST_MAX],
            fast_path_rx_views_valid: false, fast_path_rx_count: 0,
            tx_stage: TxStage::new(port, tx_queue, pool.as_ptr()),
            mbuf_tx_layout: MbufTxLayout::query(),
            tso: None, tso_psh: false,
            shared_limit: None, tx_release: TxRelease::Cleanup, lease_zero_copy: None,
            #[cfg(feature = "arrival-log")] arrival_stamps_only: false,
            #[cfg(feature = "arrival-log")] slot_stamps: [0; RX_BURST_MAX],
            #[cfg(feature = "arrival-log")] missing_stamps: u64::MAX,
            rx_timestamp: None, tx_scheduling: None, rx_checksum: false, rx_ipv4_checksum: false,
            rx_lro: false, last_rx_rss_hash: None, rx_rss_toeplitz_key: None,
            tx_checksum: false, tx_ipv4_checksum: false, fast_free_tx: false,
            fast_path_flow_marks: HashMap::new(), next_fast_path_flow_mark_handle: 1,
            fast_path_flow_marks_disabled: false, tx_nombuf: 0, tx_external: 0,
            tx_copy_refusals: TxCopyRefusals::default(), tx_out,
            frames_taken: 0, frames: NonNull::from(Box::leak(Box::new(RxFrameCount::new()))),
            frame_truesize, pool_room, tx_copybreak: DEFAULT_TX_COPYBREAK, rx_frame_budget: None,
            _local: PhantomData,
        })
    }

    pub fn tx_external(&self) -> u64 { self.tx_external }
    pub fn tx_copy_refusals(&self) -> TxCopyRefusals { self.tx_copy_refusals }
    pub fn tx_nombuf(&self) -> u64 { self.tx_nombuf }
    fn tx_out(&self) -> u64 { unsafe { self.tx_out.as_ref() }.load(Ordering::Relaxed).saturating_sub(1) }
    pub fn tx_bursts(&self) -> u64 { self.tx_stage.stats.bursts }
    pub fn tx_burst_packets(&self) -> u64 { self.tx_stage.stats.packets }
    pub fn tx_queue_stats(&self) -> &TxQueueStats { &self.tx_stage.stats }
    pub fn tx_staged(&self) -> usize { usize::from(self.tx_stage.count) }
    pub fn tx_copybreak(&self) -> usize { self.tx_copybreak }
    pub fn set_tx_copybreak(&mut self, bytes: usize) { self.tx_copybreak = bytes; }
    pub fn rx_lro(&self) -> bool { self.rx_lro }
    pub fn set_rx_rss_toeplitz_key(&mut self, key: Option<Box<[u8]>>) { self.rx_rss_toeplitz_key = key; }
    pub fn fast_free_tx(&self) -> bool { self.fast_free_tx }
    pub fn fast_path_flow_marks_len(&self) -> usize { self.fast_path_flow_marks.len() }

    pub fn set_rx_frame_budget(&mut self, budget: Option<usize>) {
        self.rx_frame_budget = budget;
        self.rx_views = (budget.is_some() && !self.rx_timestamps_enabled()).then(|| [RxView::default(); RX_BURST_LEN]);
    }

    fn invalidate_rx_views(&mut self) {
        if let Some(views) = &mut self.rx_views {
            for v in &mut views[self.rx_next..self.rx_count] { v.data = ptr::null_mut(); }
        }
        self.fast_path_rx_views_valid = false;
    }

    fn mark_rx_checksum_enabled(&mut self) { self.rx_checksum = true; self.invalidate_rx_views(); }

    #[cfg(feature = "rx-poll-window")]
    fn record_poll_window(&mut self, poll_start_ns: u64, full: bool) {
        let w = self.poll_window.get_mut();
        if let Some(prev) = self.previous_poll_ns.replace(Some(poll_start_ns)) {
            w.max_gap_ns = w.max_gap_ns.max(Some(poll_start_ns - prev));
        }
        w.full_bursts += u64::from(full);
    }

    fn refill_rx_burst(&mut self) -> bool {
        self.rx_next = 0;
        #[cfg(feature = "rx-poll-window")]
        let mut poll_start_ns = 0;
        self.rx_count = unsafe {
            ntcp_dpdk_receive_burst(
                self.port, self.rx_queue, self.rx_packets.as_mut_ptr(), RX_BURST_LEN as u16,
                self.pool.as_ptr(), i32::from(self.rx_checksum), i32::from(self.rx_lro),
                #[cfg(feature = "rx-poll-window")] &mut poll_start_ns,
                self.rx_views.as_mut().map_or(ptr::null_mut(), |v| v.as_mut_ptr()),
            )
        } as usize;
        #[cfg(feature = "rx-poll-window")]
        self.record_poll_window(poll_start_ns, self.rx_count == RX_BURST_LEN);
        self.rx_count > 0
    }

    fn next_packet(&mut self) -> Option<usize> {
        if self.rx_next == self.rx_count && !self.refill_rx_burst() { return None; }
        let idx = self.rx_next;
        self.rx_next += 1;
        Some(idx)
    }

    #[inline]
    fn take_prefetched_fast_path_burst(&mut self, take: usize, out: &mut [RxBurstSlot]) -> usize {
        let start = self.rx_next;
        self.fast_path_rx_packets[..take].copy_from_slice(&self.rx_packets[start..start + take]);
        self.rx_next = start + take;
        #[cfg(feature = "arrival-log")]
        if self.arrival_stamps_only { self.cache_slot_stamps(take); }
        if let Some(views) = self.rx_views.as_ref() {
            let (l3_en, l4_en) = (self.rx_ipv4_checksum, self.rx_checksum);
            for i in 0..take {
                let v = views[start + i];
                self.fast_path_rx_views[i] = v;
                out[i] = if !v.data.is_null() && v.tcp_segment_size == 0 {
                    RxBurstSlot {
                        data: v.data.cast::<u8>(), len: v.length,
                        l3_good: l3_en && v.l3_status == 1, l4_good: l4_en && v.l4_status == 1,
                        rss_hash: v.rss_hash, fdir_mark: v.fdir_mark, slot_token: i as u32,
                    }
                } else {
                    RxBurstSlot { slot_token: i as u32, ..RxBurstSlot::default() }
                };
            }
            (self.fast_path_rx_views_valid, self.fast_path_rx_count) = (true, take);
            return take;
        }
        self.fast_path_rx_views_valid = false;
        unsafe {
            ntcp_dpdk_fill_fast_path_slots(
                self.fast_path_rx_packets.as_ptr(), take as u16, self.pool.as_ptr(),
                i32::from(self.rx_ipv4_checksum), i32::from(self.rx_checksum), out.as_mut_ptr(),
            );
        }
        self.fast_path_rx_count = take;
        take
    }

    unsafe fn receive_into_ptr(&mut self, packet: *mut c_void, ptr: *mut u8, cap: usize) -> io::Result<ReceivedPacket> {
        let (mut len, mut ts, mut valid, mut l4, mut segsz, mut hash, mut hash_ok) = (0, 0, 0, 0, 0u16, 0u32, 0u8);
        let cfg = self.rx_stamps();
        self.last_rx_rss_hash = None;
        match unsafe {
            ntcp_dpdk_receive(
                packet, ptr, cap, &mut len, cfg.map_or(-1, |c| c.offset), cfg.map_or(0, |c| c.flag),
                &mut ts, &mut valid, i32::from(self.rx_checksum), i32::from(self.rx_lro),
                &mut l4, &mut segsz, &mut hash, &mut hash_ok,
            )
        } {
            1 => {
                self.last_rx_rss_hash = (hash_ok != 0).then_some(hash);
                Ok(self.metadata(len, ts, valid, l4, segsz))
            }
            error => Err(io::Error::from_raw_os_error(-error)),
        }
    }

    fn copy_packet(&mut self, packet: *mut c_void, out: &mut [u8]) -> io::Result<ReceivedPacket> {
        unsafe { self.receive_into_ptr(packet, out.as_mut_ptr(), out.len()) }
    }

    fn copy_packet_into_frame(&mut self, packet: *mut c_void, max_len: usize, expected_len: usize) -> io::Result<(RxFrame, ReceivedPacket)> {
        if expected_len > max_len {
            let _ = self.copy_packet(packet, &mut [])?;
            unreachable!("expected_len > max_len must fail copy_packet");
        }
        let mut buf = Vec::with_capacity(expected_len);
        let meta = unsafe { self.receive_into_ptr(packet, buf.as_mut_ptr(), expected_len) }?;
        debug_assert!(meta.len <= expected_len);
        unsafe { buf.set_len(meta.len) };
        Ok((RxFrame::from_vec(buf), meta))
    }

    #[inline]
    unsafe fn wrap_direct_frame(&mut self, packet: *mut c_void, data: NonNull<u8>, length: u16) -> RxFrame {
        self.frames_taken += 1;
        unsafe {
            RxFrame::from_raw_parts(data, u32::from(length), self.frame_truesize, &MBUF_FRAME, self.frames.as_ptr().cast(), packet.expose_provenance())
        }
    }

    fn metadata(&self, len: usize, timestamp: u64, valid: i32, l4: i32, tcp_segment_size: u16) -> ReceivedPacket {
        ReceivedPacket {
            len,
            tcp_segment_size: std::num::NonZeroU16::new(tcp_segment_size),
            l4_checksum: match l4 { 1 => RxChecksum::Good, 2 => RxChecksum::Bad, _ => RxChecksum::Unknown },
            timestamps: PacketTimestamps {
                software: None,
                hardware: self.rx_stamps().filter(|_| valid != 0).map(|c| PacketTimestamp {
                    value: timestamp, source: TimestampSource::Hardware, point: TimestampPoint::DeviceReceive, clock: c.clock,
                }),
            },
        }
    }

    fn take_meta_frame(&mut self, packet: *mut c_void, max_copy_len: usize, use_ts: bool) -> io::Result<(RxFrame, ReceivedPacket)> {
        #[cfg(feature = "arrival-log")]
        let use_ts = use_ts || self.arrival_stamps_only;
        let cfg = use_ts.then_some(self.rx_timestamp).flatten();
        let mut rec = RxMeta::default();
        match unsafe {
            ntcp_dpdk_receive_meta(
                packet, self.pool.as_ptr(), cfg.map_or(-1, |c| c.offset), cfg.map_or(0, |c| c.flag),
                i32::from(self.rx_checksum), i32::from(self.rx_lro), &mut rec,
            )
        } {
            1 => {
                self.last_rx_rss_hash = (rec.rss_valid != 0).then_some(rec.rss_hash);
                let data = NonNull::new(rec.data).expect("an mbuf's data is not null");
                let meta = self.metadata(usize::from(rec.length), rec.timestamp, rec.timestamp_valid, rec.l4_status, rec.tcp_segment_size);
                Ok((unsafe { self.wrap_direct_frame(packet, data, rec.length) }, meta))
            }
            COPY => self.copy_packet_into_frame(packet, max_copy_len, usize::from(rec.length)),
            error => Err(io::Error::from_raw_os_error(-error)),
        }
    }

    #[cold]
    #[inline(never)]
    fn promote_rx_slot_slow(&mut self, packet: *mut c_void) -> io::Result<Option<RxFrame>> {
        self.take_meta_frame(packet, MAX_PACKET_LEN, false).map(|(frame, _)| Some(frame))
    }

    pub fn enable_tx_scheduling(&mut self, clock: ClockDescriptor) -> io::Result<()> {
        if !matches!(clock.domain, ClockDomain::Device(_)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DPDK requires a device clock"));
        }
        unsafe { offload_check(self.port, self.tx_queue, OffloadKind::TxSendOnTimestamp) }?;
        let (mut offset, mut flag) = (-1, 0);
        let res = unsafe { ntcp_dpdk_tx_timestamp_lookup(&mut offset, &mut flag) };
        if res < 0 { return Err(io::Error::from_raw_os_error(-res)); }
        self.tx_scheduling = Some(TimestampConfig { clock, offset, flag });
        Ok(())
    }

    pub fn enable_rx_checksum(&mut self) -> io::Result<()> {
        unsafe { offload_check(self.port, self.rx_queue, OffloadKind::RxTcpChecksum) }?;
        self.mark_rx_checksum_enabled();
        Ok(())
    }
    pub fn enable_tx_checksum(&mut self) -> io::Result<()> {
        unsafe { offload_check(self.port, self.tx_queue, OffloadKind::TxTcpChecksum) }?;
        self.tx_checksum = true;
        Ok(())
    }
    pub fn enable_rx_ipv4_checksum(&mut self) -> io::Result<()> {
        unsafe { offload_check(self.port, self.rx_queue, OffloadKind::RxIpv4Checksum) }?;
        self.rx_ipv4_checksum = true;
        Ok(())
    }
    pub fn enable_tx_ipv4_checksum(&mut self) -> io::Result<()> {
        unsafe { offload_check(self.port, self.tx_queue, OffloadKind::TxIpv4Checksum) }?;
        self.tx_ipv4_checksum = true;
        Ok(())
    }

    /// Whether scalar/RPC TX IPv4 header checksum offload is enabled on this queue.
    pub fn tx_ipv4_checksum_offload(&self) -> bool {
        self.tx_ipv4_checksum
    }
    pub fn enable_rx_lro(&mut self) -> io::Result<()> {
        unsafe { offload_check(self.port, self.rx_queue, OffloadKind::RxTcpLro) }?;
        self.rx_lro = true;
        self.invalidate_rx_views();
        Ok(())
    }
    pub fn enable_fast_free_tx(&mut self) -> io::Result<()> {
        unsafe { offload_check(self.port, self.tx_queue, OffloadKind::TxFastFree) }?;
        self.fast_free_tx = true;
        Ok(())
    }

    pub(crate) fn clear_fast_path_flow_marks(&mut self) {
        for (_, flow) in self.fast_path_flow_marks.drain() {
            unsafe { ntcp_dpdk_flow_destroy(self.port, flow.as_ptr()); }
        }
    }

    pub fn enable_tcp_segmentation(&mut self) -> io::Result<()> {
        let config = unsafe { tso_check(self.port, self.tx_queue, self.pool.as_ptr()) }?;
        let driver = unsafe { driver_name(self.port) }.map_err(|r| io::Error::from_raw_os_error(-r))?;
        (self.tso_psh, self.tso) = (segmentation::psh_on_last_segment(&driver), Some(config));
        Ok(())
    }

    #[cold]
    fn pool_empty(&mut self) -> TxOutcome { self.tx_nombuf += 1; TxOutcome::WouldBlock }

    #[cold]
    #[inline(never)]
    fn ensure_tx_stage_room_cold(&mut self) -> bool {
        usize::from(unsafe { ntcp_dpdk_tx_flush(self.port, self.tx_queue, &mut self.tx_stage) })
            < TX_STAGE_LEN
    }

    #[cold]
    #[inline(never)]
    fn refill_fast_path_tx_alloc_cold(&mut self, csum_flags: u8) -> bool {
        unsafe { ntcp_dpdk_refill_fast_path_tx_alloc(&mut self.tx_stage, csum_flags) != 0 }
    }

    #[cold]
    #[inline(never)]
    fn flush_tx_stage_cold(&mut self) {
        unsafe {
            ntcp_dpdk_tx_flush(self.port, self.tx_queue, &mut self.tx_stage);
        }
    }

    #[cold]
    #[inline(never)]
    fn apply_mbuf_offload_mismatch_cold(&self, mbuf_bytes: *mut u8, csum_flags: u8) {
        let (ol_flags, tx_offload) = if csum_flags == 0 {
            (self.tx_stage.pool_base_ol_flags, 0u64)
        } else {
            let mut ol = self.tx_stage.pool_base_ol_flags | self.mbuf_tx_layout.tx_ipv4_flag;
            if (csum_flags & FAST_TX_IPV4_CSUM as u8) != 0 {
                ol |= self.mbuf_tx_layout.tx_ip_cksum_flag;
            }
            if (csum_flags & FAST_TX_TCP_CSUM as u8) != 0 {
                ol |= self.mbuf_tx_layout.tx_tcp_cksum_flag;
            }
            (ol, self.mbuf_tx_layout.l2_l3_offload_14_20)
        };
        // SAFETY: `ol_flags_off` and `tx_offload_off` come from `offsetof(struct rte_mbuf, ...)`
        // and are statically asserted 8-byte aligned on 64-byte-aligned `mbuf_bytes`.
        unsafe {
            mbuf_bytes.add(usize::from(self.tx_stage.ol_flags_off)).cast::<u64>().write(ol_flags);
            mbuf_bytes.add(usize::from(self.tx_stage.tx_offload_off)).cast::<u64>().write(tx_offload);
        }
    }

    #[inline]
    fn map_tx_outcome(&mut self, result: i32) -> Result<TxOutcome, TransmitError> {
        match result {
            0 => Ok(TxOutcome::WouldBlock),
            1 => Ok(TxOutcome::Submitted),
            NOMBUF => Ok(self.pool_empty()),
            error => Err(map_transmit_shim_error(error)),
        }
    }

    fn submit(&mut self, packet: &[u8], when: Option<TransmitTime>, l3: u16,
        #[cfg(feature = "tx-acceptance")] token: TxToken,
    ) -> io::Result<TxOutcome> {
        let cfg = when.and(self.tx_scheduling);
        let offload = TxOffload {
            timestamp_offset: cfg.map_or(-1, |c| c.offset), timestamp_flag: cfg.map_or(0, |c| c.flag),
            timestamp: when.map_or(0, |w| w.value), l3, tcp_csum: u8::from(l3 != 0), ..TxOffload::default()
        };
        let res = unsafe {
            ntcp_dpdk_packet_transmit_copy(
                self.port, self.tx_queue, &mut self.tx_stage, self.pool.as_ptr(),
                packet.as_ptr(), packet.len(), ptr::null(), 0, &offload, 0,
                #[cfg(feature = "tx-acceptance")] &StagedToken::from(token),
            )
        };
        self.map_tx_outcome(res).map_err(|e| match e {
            TransmitError::Other(ioe) => ioe,
            _ => io::Error::from_raw_os_error(-res),
        })
    }

    fn transmit_copied_packet(&mut self, packet: &TxPacket<'_>, offload: &TxOffload, max_descriptors: u16,
        #[cfg(feature = "tx-acceptance")] token: TxToken,
    ) -> i32 {
        with_copy_parts(packet.payload, |parts| unsafe {
            ntcp_dpdk_packet_transmit_copy(
                self.port, self.tx_queue, &mut self.tx_stage, self.pool.as_ptr(),
                packet.header.as_ptr(), packet.header.len(), parts.as_ptr(), parts.len(), offload, max_descriptors,
                #[cfg(feature = "tx-acceptance")] &StagedToken::from(token),
            )
        })
    }

    #[cold]
    #[inline(never)]
    fn copied_refused(&mut self, refused: Refused, payload_len: usize) {
        let r = &mut self.tx_copy_refusals;
        let slot = if !refused.header_fits_head {
            &mut r.head_room
        } else if !refused.seg_limit_ok {
            &mut r.segment_limit
        } else {
            &mut r.not_dma_backed
        };
        slot.packets += 1;
        slot.bytes += payload_len as u64;
    }

    fn transmit_external_packet(&mut self, packet: &TxPacket<'_>, total_len: usize, offload: &TxOffload, max_descriptors: u16, limit: u16,
        #[cfg(feature = "tx-acceptance")] token: TxToken,
    ) -> Result<i32, Refused> {
        let mut merged = SmallBuf::<MergedPart<'_>, INLINE_PARTS>::new();
        for &part in packet.payload {
            if part.is_empty() { continue; }
            match part {
                TxPart::Chunk(slice) => {
                    if let Some(MergedPart::Chunk { chunk, offset, len }) = merged.last_mut()
                        && core::ptr::eq(*chunk, slice.chunk()) && *offset + *len == slice.offset()
                    {
                        *len += slice.len();
                        continue;
                    }
                    merged.push(MergedPart::Chunk { chunk: slice.chunk(), offset: slice.offset(), len: slice.len() });
                }
                TxPart::Shared(slice) => merged.push(MergedPart::Shared(slice)),
            }
        }
        let merged_slice = merged.as_slice();
        let payload_segs = merged_slice.len();
        let total_segs = 1 + payload_segs + usize::from(total_len < 60 && offload.mss == 0);
        let min_hdr = if offload.mss != 0 { 14 + usize::from(offload.l3) + usize::from(offload.l4) }
            else if offload.tcp_csum != 0 { 14 + usize::from(offload.l3) + 20 }
            else if offload.ipv4_csum != 0 { 14 + usize::from(offload.l3) } else { 1 };
        let header_fits_head = !packet.header.is_empty()
            && packet.header.len() <= usize::from(self.pool_room)
            && packet.header.len() >= min_hdr;
        let seg_limit_ok = total_segs <= usize::from(limit)
            && (max_descriptors == 0 || total_segs <= usize::from(max_descriptors));
        let all_dma_backed = payload_segs > 0
            && merged_slice.iter().all(|p| match p {
                MergedPart::Chunk { chunk, .. } => core::ptr::eq(chunk.vtable(), &chunk::DPDK_CHUNK_VTABLE),
                MergedPart::Shared(s) => s.payload().storage::<DpdkBuffer>().is_some(),
            });
        if !(header_fits_head && seg_limit_ok && all_dma_backed) {
            return Err(Refused { header_fits_head, seg_limit_ok });
        }
        let mut ext_parts = SmallBuf::<ExtPart, INLINE_PARTS>::new();
        for &part in merged_slice {
            match part {
                MergedPart::Chunk { chunk, offset, len } => ext_parts.push(ExtPart {
                    kind: EXT_CHUNK, length: len as u16, offset: offset as u32,
                    handle: chunk.context().cast(), address: ptr::null(), iova: 0,
                }),
                MergedPart::Shared(slice) => {
                    let storage = slice.payload().storage::<DpdkBuffer>().unwrap();
                    let base_offset = slice.payload().offset() + slice.range().start;
                    debug_assert_eq!(slice.bytes().as_ptr(), storage.as_ref().as_ptr().wrapping_add(base_offset));
                    ext_parts.push(ExtPart {
                        kind: EXT_SHARED, length: slice.len() as u16, offset: 0, handle: ptr::null_mut(),
                        address: slice.bytes().as_ptr().cast(), iova: storage.iova + base_offset as u64,
                    });
                }
            }
        }
        for (ext, part) in ext_parts.as_mut_slice().iter_mut().zip(merged_slice) {
            if let MergedPart::Shared(slice) = part {
                ext.handle = Box::into_raw(Box::new(slice.to_payload())).cast();
            }
        }
        let ext_slice = ext_parts.as_slice();
        Ok(unsafe {
            ntcp_dpdk_packet_transmit_ext(
                self.port, self.tx_queue, &mut self.tx_stage, self.pool.as_ptr(),
                packet.header.as_ptr(), packet.header.len() as u16,
                ext_slice.as_ptr(), ext_slice.len() as u16, shared::release, offload, self.tx_out.as_ptr().cast(),
                #[cfg(feature = "tx-acceptance")] &StagedToken::from(token),
            )
        })
    }

    pub fn rx_timestamp_status(&self) -> io::Result<RxTimestampStatus> {
        let (mut supported, mut enabled) = (0, -1);
        let res = unsafe { ntcp_dpdk_rx_timestamp_status(self.port, self.rx_queue, &mut supported, &mut enabled) };
        if res < 0 { return Err(io::Error::from_raw_os_error(-res)); }
        Ok(RxTimestampStatus { supported: supported != 0, queue_enabled: (enabled >= 0).then_some(enabled != 0) })
    }

    pub fn enable_rx_timestamps(&mut self, clock: ClockDescriptor) -> io::Result<()> {
        if !matches!(clock.domain, ClockDomain::Device(_)) || !matches!(clock.unit, TimestampUnit::RawTicks { .. }) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DPDK requires a raw device clock"));
        }
        if self.rx_timestamps_enabled() { self.rx_timestamp.as_mut().unwrap().clock = clock; return Ok(()); }
        let (mut offset, mut flag) = (-1, 0);
        let res = unsafe { ntcp_dpdk_rx_timestamp_lookup(&mut offset, &mut flag) };
        if res < 0 { return Err(io::Error::from_raw_os_error(-res)); }
        self.clear_fast_path_flow_marks();
        self.release_rx_burst(self.fast_path_rx_count);
        #[cfg(feature = "arrival-log")] { self.arrival_stamps_only = false; }
        (self.rx_views, self.fast_path_rx_views_valid, self.rx_timestamp) =
            (None, false, Some(TimestampConfig { clock, offset, flag }));
        Ok(())
    }
}

impl Dpdk {
    #[inline]
    fn rx_timestamps_enabled(&self) -> bool {
        #[cfg(feature = "arrival-log")]
        if self.arrival_stamps_only { return false; }
        self.rx_timestamp.is_some()
    }

    /// What a received packet's metadata take their hardware timestamp from.
    #[inline(always)]
    fn rx_stamps(&self) -> Option<TimestampConfig> {
        self.rx_timestamp
    }

    /// The timestamp, and whether there is one, of a packet that came with a view, which has none.
    #[inline(always)]
    fn viewed_stamp(&self, _packet: *mut c_void) -> (u64, i32) {
        #[cfg(feature = "arrival-log")]
        return self.arrival_stamp(_packet).map_or((0, 0), |stamp| (stamp, 1));
        #[cfg(not(feature = "arrival-log"))]
        (0, 0)
    }
}

#[cfg(feature = "arrival-log")]
impl Dpdk {
    /// Reads the port's receive timestamps for ntcp-native's arrival log. Unlike
    /// [`Self::enable_rx_timestamps`] it leaves fast bursts, packet views and flow marks on.
    pub fn enable_arrival_stamps(&mut self, clock: ClockDescriptor) -> io::Result<()> {
        let (mut offset, mut flag) = (-1, 0);
        let res = unsafe { ntcp_dpdk_rx_timestamp_lookup(&mut offset, &mut flag) };
        if res < 0 { return Err(io::Error::from_raw_os_error(-res)); }
        if self.rx_timestamps_enabled() { return Ok(()); }
        self.rx_timestamp = Some(TimestampConfig { clock, offset, flag });
        self.arrival_stamps_only = true;
        self.cache_slot_stamps(self.fast_path_rx_count);
        Ok(())
    }

    // Prefetched packets and slots already live when stamps were enabled missed the direct fill.
    fn cache_slot_stamps(&mut self, count: usize) {
        self.missing_stamps = 0;
        for i in 0..count {
            match self.arrival_stamp(self.fast_path_rx_packets[i]) {
                Some(value) => self.slot_stamps[i] = value as u32,
                None => self.missing_stamps |= 1 << i,
            }
        }
    }

    /// How often at least one staged frame went to the driver, whoever flushed: all ways out end in
    /// the one `rte_eth_tx_burst` that these counts are of. If the ring takes only a part of the
    /// stage, that counts, and so does the rest when it goes; a burst that it refuses whole doesn't.
    #[inline]
    pub fn tx_flushes(&self) -> u64 {
        self.tx_stage.stats.bursts - self.tx_stage.stats.accepted_per_burst[0]
    }

    #[inline(always)]
    fn arrival_stamp(&self, packet: *mut c_void) -> Option<u64> {
        if packet.is_null() { return None; }
        let config = self.rx_timestamp?;
        // SAFETY: a packet of this queue that has not been given away is a live mbuf. `ol_flags`
        // lies where the shim's compiler put it, and DPDK registered the timestamp's field, whose
        // size and alignment `ntcp_dpdk_rx_timestamp_lookup` has checked, within every mbuf.
        unsafe {
            let flags = packet.byte_add(usize::from(self.mbuf_tx_layout.ol_flags_off)).cast::<u64>().read();
            (flags & config.flag != 0).then(|| packet.byte_add(config.offset as usize).cast::<u64>().read())
        }
    }
}

impl Drop for Dpdk {
    fn drop(&mut self) {
        if self.tx_stage.count != 0 || self.tx_stage.alloc_count != 0 {
            unsafe {
                if self.tx_stage.count != 0 { ntcp_dpdk_tx_flush(self.port, self.tx_queue, &mut self.tx_stage); }
                ntcp_dpdk_tx_stage_free(&mut self.tx_stage);
            }
        }
        self.clear_fast_path_flow_marks();
        self.release_rx_burst(self.fast_path_rx_count);
        for &packet in &self.rx_packets[self.rx_next..self.rx_count] { unsafe { ntcp_dpdk_packet_free(packet) }; }
        if unsafe { self.frames.as_ref() }.leave(self.frames_taken) {
            drop(unsafe { Box::from_raw(self.frames.as_ptr()) });
        }
        unsafe { ntcp_dpdk_tx_out_leave(self.tx_out.as_ptr().cast()) };
    }
}

#[inline(always)]
fn rx_views_pair_same_tcp_flow(a: RxView, b: RxView) -> bool {
    if a.data.is_null() || b.data.is_null() || a.tcp_segment_size != 0 || b.tcp_segment_size != 0 { return false; }
    if a.rss_valid != 0 && b.rss_valid != 0 && a.rss_hash != b.rss_hash { return false; }
    let (fa, fb) = unsafe {
        (std::slice::from_raw_parts(a.data.cast::<u8>(), usize::from(a.length)),
         std::slice::from_raw_parts(b.data.cast::<u8>(), usize::from(b.length)))
    };
    frames_same_tcp_flow(fa, fb, true)
}

impl PacketIo for Dpdk {
    fn reclaim_transmit(&mut self, budget: usize) -> io::Result<usize> { self.reclaim_shared(budget) }
    fn flush_transmit(&mut self) -> io::Result<usize> {
        if self.tx_stage.count == 0 {
            self.tx_stage.stats.empty_flushes = self.tx_stage.stats.empty_flushes.wrapping_add(1);
            return Ok(0);
        }
        self.tx_stage.stats.nonempty_flushes = self.tx_stage.stats.nonempty_flushes.wrapping_add(1);
        Ok(usize::from(unsafe { ntcp_dpdk_tx_flush(self.port, self.tx_queue, &mut self.tx_stage) }))
    }
    fn zero_copy_capabilities(&self) -> Option<ntcp_io::ZeroCopyCapabilities> { self.shared_capabilities() }
    fn zero_copy_payload_supported(&self, payload: &ntcp_io::Payload) -> bool { self.supports_shared(payload) }
    fn transmit_zero_copy(&mut self, packet: &ntcp_io::OwnedPacket) -> io::Result<TxOutcome> { self.submit_shared(packet) }

    fn tcp_segmentation_capabilities(&self) -> Option<TcpSegmentationCapabilities> {
        self.tso.map(|c| TcpSegmentationCapabilities {
            max_aggregate_len: MAX_PACKET_LEN.min(usize::from(c.room) * usize::from(c.max_descriptors)),
            max_segments: 64, max_wire_bytes: MAX_PACKET_LEN + 63 * 114, local_ip_mtu: u32::from(c.mtu),
            allow_psh: self.tso_psh, allow_cwr: false,
        })
    }

    fn transmit_segmented(&mut self, packet: &[u8], request: TcpSegmentationRequest) -> Result<TxOutcome, TcpSegmentationError> {
        let config = self.tso.ok_or(TcpSegmentationError::Unsupported)?;
        let caps = self.tcp_segmentation_capabilities().unwrap();
        let (l3, l4) = segmentation::validate(packet, request.segment_payload_len, caps)?;
        if config.room < 14 + l3 + l4 { return Err(TcpSegmentationError::Unsupported); }
        let offload = TxOffload { l3, l4, mss: request.segment_payload_len as u16, ..TxOffload::default() };
        let res = unsafe {
            ntcp_dpdk_packet_transmit_copy(
                self.port, self.tx_queue, &mut self.tx_stage, self.pool.as_ptr(),
                packet.as_ptr(), packet.len(), ptr::null(), 0, &offload, config.max_descriptors,
                #[cfg(feature = "tx-acceptance")] &StagedToken::from(TxToken::Missing),
            )
        };
        self.map_tx_outcome(res).map_err(transmit_error_to_seg)
    }

    fn tx_completion(&self) -> ntcp_io::TxCompletion { ntcp_io::TxCompletion::NextPoll }

    #[cfg(feature = "rx-poll-window")]
    fn take_rx_poll_window(&self) -> Option<ntcp_io::RxPollWindow> {
        self.previous_poll_ns.set(None);
        let w = self.poll_window.get();
        self.poll_window.set(ntcp_io::RxPollWindow { max_gap_ns: None, ..w });
        Some(w)
    }

    fn device_counters(&self) -> io::Result<DeviceCounters> {
        Ok(DeviceCounters {
            rx_nombuf: 0,
            rx_missed: Measurement::Unmeasured(Cow::Borrowed("a DPDK queue alone does not read its port's imissed")),
            tx_nombuf: self.tx_nombuf,
        })
    }

    fn local_ip_mtu(&self) -> io::Result<Option<u32>> {
        let mut mtu = 0;
        let res = unsafe { ntcp_dpdk_get_mtu(self.port, &mut mtu) };
        if res < 0 { Err(io::Error::from_raw_os_error(-res)) }
        else if mtu == 0 { Err(io::ErrorKind::InvalidData.into()) }
        else { Ok(Some(u32::from(mtu))) }
    }
    fn max_packet_len(&self) -> Option<usize> { Some(MAX_PACKET_LEN) }
    fn layer(&self) -> PacketLayer { PacketLayer::Ethernet }
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> { self.receive_with_metadata(out).map(|p| p.map(|p| p.len)) }
    fn timestamp_capabilities(&self) -> TimestampCapabilities { TimestampCapabilities { rx_hardware: self.rx_timestamps_enabled(), ..Default::default() } }

    fn receive_with_metadata(&mut self, out: &mut [u8]) -> io::Result<Option<ReceivedPacket>> {
        let Some(index) = self.next_packet() else { return Ok(None); };
        self.copy_packet(self.rx_packets[index], out).map(Some)
    }

    fn receive_frame(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>) -> io::Result<Option<ReceivedPacket>> {
        let mut metadata = ReceivedPacket::default();
        self.receive_frame_into(scratch, frame, &mut metadata).map(|ok| ok.then_some(metadata))
    }

    fn receive_frame_into(&mut self, scratch: &mut [u8], frame: &mut Option<RxFrame>, metadata: &mut ReceivedPacket) -> io::Result<bool> {
        let Some(index) = self.next_packet() else { return Ok(false); };
        let packet = self.rx_packets[index];
        let view = self.rx_views.as_ref().map(|v| v[index]).unwrap_or_default();
        let (rx_frame, rx_meta) = if let Some(data) = NonNull::new(view.data) {
            debug_assert!(!self.rx_timestamps_enabled());
            self.last_rx_rss_hash = (view.rss_valid != 0).then_some(view.rss_hash);
            let (stamp, valid) = self.viewed_stamp(packet);
            let meta = self.metadata(usize::from(view.length), stamp, valid, i32::from(view.l4_status), view.tcp_segment_size);
            (unsafe { self.wrap_direct_frame(packet, data, view.length) }, meta)
        } else {
            self.take_meta_frame(packet, scratch.len(), true)?
        };
        (*frame, *metadata) = (Some(rx_frame), rx_meta);
        Ok(true)
    }

    fn consume_unannotated_frame(&mut self, consume: impl FnOnce(&[u8], RxChecksum) -> bool) -> BorrowedFrame {
        self.consume_unannotated_frame_with_rss(|b, c, _| consume(b, c))
    }

    fn consume_unannotated_frame_with_rss(&mut self, consume: impl FnOnce(&[u8], RxChecksum, Option<u32>) -> bool) -> BorrowedFrame {
        if self.rx_views.is_none() { return BorrowedFrame::Deferred; }
        if self.rx_next == self.rx_count && !self.refill_rx_burst() { return BorrowedFrame::Empty; }
        let index = self.rx_next;
        let view = self.rx_views.as_ref().expect("rx_views checked")[index];
        if view.data.is_null() || view.tcp_segment_size != 0 { return BorrowedFrame::Deferred; }
        let checksum = match view.l4_status { 0 => RxChecksum::Unknown, 1 => RxChecksum::Good, _ => return BorrowedFrame::Deferred };
        let bytes = unsafe { std::slice::from_raw_parts(view.data, usize::from(view.length)) };
        if !consume(bytes, checksum, (view.rss_valid != 0).then_some(view.rss_hash)) { return BorrowedFrame::Deferred; }
        self.rx_next += 1;
        unsafe { ntcp_dpdk_frame_free(self.rx_packets[index]) };
        BorrowedFrame::Consumed
    }

    #[inline] fn last_rx_rss_hash(&self) -> Option<u32> { self.last_rx_rss_hash }
    #[inline] fn rx_rss_toeplitz_key(&self) -> Option<&[u8]> { self.rx_rss_toeplitz_key.as_deref() }
    #[inline] fn rx_lro_enabled(&self) -> bool { self.rx_lro }
    fn rx_frame_budget(&self) -> Option<usize> { self.rx_frame_budget }
    fn rx_frames_outstanding(&self) -> Option<usize> {
        let released = unsafe { self.frames.as_ref() }.released();
        self.rx_frame_budget.map(|_| (self.frames_taken - released) as usize)
    }
    fn tx_scheduling_capabilities(&self) -> Option<TxSchedulingCapabilities> {
        self.tx_scheduling.map(|c| TxSchedulingCapabilities { clock: c.clock, hardware: true })
    }

    fn transmit_at(&mut self, packet: &[u8], when: TransmitTime, timestamp: Option<TxTimestampRequest>) -> io::Result<TxOutcome> {
        if let Some(req) = timestamp {
            return Err(io::Error::new(
                if req.software || req.hardware { io::ErrorKind::Unsupported } else { io::ErrorKind::InvalidInput },
                "DPDK TX timestamp observations unsupported",
            ));
        }
        let cfg = self.tx_scheduling.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "DPDK TX scheduling disabled"))?;
        if when.clock != cfg.clock { return Err(io::Error::new(io::ErrorKind::InvalidInput, "DPDK TX clock mismatch")); }
        self.submit(packet, Some(when), 0, #[cfg(feature = "tx-acceptance")] TxToken::Missing)
    }

    fn transmit(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        self.submit(packet, None, 0, #[cfg(feature = "tx-acceptance")] TxToken::Missing)
    }
    #[cfg(feature = "tx-acceptance")]
    fn tx_acceptance_position(&self) -> Option<u64> { self.tx_stage.position() }
    #[cfg(feature = "tx-acceptance")]
    fn transmit_tagged(&mut self, packet: &[u8], token: TxToken) -> io::Result<TxOutcome> {
        self.submit(packet, None, 0, token)
    }
    fn tcp_checksum_offload(&self) -> bool { self.tx_checksum }

    fn transmit_tcp_checksum_offload(&mut self, packet: &[u8]) -> io::Result<TxOutcome> {
        if !self.tx_checksum { return Err(transmit_error_to_io(TransmitError::Unsupported)); }
        let l3 = tcp_frame_l3(packet, packet.len()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an Ethernet TCP frame"))?;
        self.submit(packet, None, l3, #[cfg(feature = "tx-acceptance")] TxToken::Missing)
    }

    fn tx_chunk_source(&self) -> Box<dyn TxChunkSource> {
        if self.shared_limit.is_some() { Box::new(chunk::DpdkChunkSource::new(chunk::DEFAULT_DPDK_CHUNK_SIZE)) }
        else { Box::new(HeapChunkSource::default()) }
    }

    #[inline]
    fn transmit_packet(&mut self, packet: &TxPacket<'_>, request: TransmitRequest) -> Result<TxOutcome, TransmitError> {
        self.submit_packet(packet, request, #[cfg(feature = "tx-acceptance")] TxToken::Missing)
    }

    #[cfg(feature = "tx-acceptance")]
    #[inline]
    fn transmit_packet_tagged(&mut self, packet: &TxPacket<'_>, request: TransmitRequest, token: TxToken) -> Result<TxOutcome, TransmitError> {
        self.submit_packet(packet, request, token)
    }

    #[inline] fn fast_path_burst_supported(&self) -> bool { !self.rx_timestamps_enabled() }
    #[inline] fn rx_frame_truesize(&self) -> Option<u32> { Some(self.frame_truesize) }

    #[inline]
    fn rx_next_batch_hint(&mut self, max: usize) -> Option<usize> {
        if max < 2 || self.rx_views.is_none() { return Some(1); }
        if self.rx_next == self.rx_count && !self.refill_rx_burst() { return None; }
        let avail = (self.rx_count - self.rx_next).min(max);
        if avail < 2 { return Some(1); }
        let views = self.rx_views.as_ref().expect("rx_views checked");
        let first = views[self.rx_next];
        if !rx_views_pair_same_tcp_flow(first, views[self.rx_next + 1]) { return Some(1); }
        let mut run = 2usize;
        while run < avail && rx_views_pair_same_tcp_flow(first, views[self.rx_next + run]) { run += 1; }
        Some(run)
    }

    // What receive_rx_burst asks for: the prefetch's leftovers first, then a
    // direct burst. Offered more, a full poll would come back short and read
    // as an empty queue.
    #[inline]
    fn rx_burst_len(&self, cap: usize) -> usize {
        if self.rx_next < self.rx_count { (self.rx_count - self.rx_next).min(cap) } else { direct_burst_len(cap) }
    }

    #[inline]
    fn receive_rx_burst(&mut self, out: &mut [RxBurstSlot]) -> io::Result<usize> {
        if self.rx_timestamps_enabled() { return Ok(0); }
        if self.fast_path_rx_count != 0 { self.release_rx_burst(self.fast_path_rx_count); }
        let cap = out.len().min(RX_BURST_MAX);
        if cap == 0 { return Ok(0); }
        if self.rx_next < self.rx_count {
            return Ok(self.take_prefetched_fast_path_burst((self.rx_count - self.rx_next).min(cap), out));
        }
        if cap >= 8 {
            let poll_cap = direct_burst_len(cap);
            #[cfg(feature = "rx-poll-window")]
            let mut poll_start_ns = 0;
            let received = unsafe {
                match self.rx_timestamp {
                    #[cfg(feature = "arrival-log")]
                    Some(cfg) => ntcp_dpdk_receive_stamped_burst(
                        self.port, self.rx_queue, self.fast_path_rx_packets.as_mut_ptr(), poll_cap as u16,
                        self.pool.as_ptr(), i32::from(self.rx_ipv4_checksum), i32::from(self.rx_checksum),
                        #[cfg(feature = "rx-poll-window")] &mut poll_start_ns,
                        out.as_mut_ptr(), self.slot_stamps.as_mut_ptr(), cfg.offset, cfg.flag, &mut self.missing_stamps,
                    ),
                    _ => ntcp_dpdk_receive_fast_path_burst(
                        self.port, self.rx_queue, self.fast_path_rx_packets.as_mut_ptr(), poll_cap as u16,
                        self.pool.as_ptr(), i32::from(self.rx_ipv4_checksum), i32::from(self.rx_checksum),
                        #[cfg(feature = "rx-poll-window")] &mut poll_start_ns,
                        out.as_mut_ptr(),
                    ),
                }
            } as usize;
            #[cfg(feature = "rx-poll-window")]
            self.record_poll_window(poll_start_ns, received == poll_cap);
            (self.fast_path_rx_views_valid, self.fast_path_rx_count) = (false, received);
            return Ok(received);
        }
        if !self.refill_rx_burst() { return Ok(0); }
        Ok(self.take_prefetched_fast_path_burst(self.rx_count.min(cap), out))
    }

    #[cfg(feature = "arrival-log")]
    #[inline(always)]
    fn rx_slot_stamp(&self, slot_token: u32) -> Option<u32> {
        let i = slot_token as usize;
        if self.fast_path_rx_packets.get(i)?.is_null() || self.missing_stamps & (1 << i) != 0 {
            return None;
        }
        Some(self.slot_stamps[i])
    }

    #[inline]
    fn release_rx_burst(&mut self, count: usize) {
        debug_assert!(count <= self.fast_path_rx_count);
        if self.fast_path_rx_count == 0 { return; }
        unsafe { ntcp_dpdk_release_fast_path_burst(self.fast_path_rx_packets.as_mut_ptr(), self.fast_path_rx_count as u16); }
        (self.fast_path_rx_views_valid, self.fast_path_rx_count) = (false, 0);
    }

    #[inline]
    fn promote_rx_slot(&mut self, slot_token: u32) -> io::Result<Option<RxFrame>> {
        let idx = slot_token as usize;
        if idx >= self.fast_path_rx_count || self.fast_path_rx_packets[idx].is_null() {
            return Ok(None);
        }
        let packet = std::mem::replace(&mut self.fast_path_rx_packets[idx], ptr::null_mut());
        if self.fast_path_rx_views_valid {
            let v = self.fast_path_rx_views[idx];
            if let Some(data) = NonNull::new(v.data) {
                self.last_rx_rss_hash = (v.rss_valid != 0).then_some(v.rss_hash);
                return Ok(Some(unsafe { self.wrap_direct_frame(packet, data, v.length) }));
            }
        } else {
            let d = unsafe { ntcp_dpdk_receive_direct(packet, self.pool.as_ptr(), i32::from(self.rx_lro)) };
            if let Some(data) = NonNull::new(d.data) {
                self.last_rx_rss_hash = (d.rss_valid != 0).then_some(d.rss_hash);
                return Ok(Some(unsafe { self.wrap_direct_frame(packet, data, d.length) }));
            }
        }
        self.promote_rx_slot_slow(packet)
    }

    fn promote_rx_slot_with_metadata(&mut self, slot_token: u32) -> io::Result<Option<(RxFrame, ReceivedPacket)>> {
        let idx = slot_token as usize;
        if idx >= self.fast_path_rx_count || self.fast_path_rx_packets[idx].is_null() { return Ok(None); }
        let packet = std::mem::replace(&mut self.fast_path_rx_packets[idx], ptr::null_mut());
        if self.fast_path_rx_views_valid {
            let v = self.fast_path_rx_views[idx];
            if let Some(data) = NonNull::new(v.data) {
                self.last_rx_rss_hash = (v.rss_valid != 0).then_some(v.rss_hash);
                let (stamp, valid) = self.viewed_stamp(packet);
                let meta = self.metadata(usize::from(v.length), stamp, valid, i32::from(v.l4_status), v.tcp_segment_size);
                return Ok(Some((unsafe { self.wrap_direct_frame(packet, data, v.length) }, meta)));
            }
        }
        self.take_meta_frame(packet, MAX_PACKET_LEN, false).map(Some)
    }

    #[inline(always)]
    fn fast_path_in_place_tx_supported(&self) -> bool {
        true
    }

    #[inline(always)]
    fn transmit_fast_path_in_place_staged(
        &mut self, len: usize, flags: FastPathTxFlags, write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        self.submit_in_place(len, flags, #[cfg(feature = "tx-acceptance")] TxToken::Missing, write)
    }

    #[cfg(feature = "tx-acceptance")]
    #[inline(always)]
    fn transmit_fast_path_in_place_staged_tagged(
        &mut self, len: usize, flags: FastPathTxFlags, token: TxToken, write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        self.submit_in_place(len, flags, token, write)
    }

    #[inline(always)]
    fn transmit_fast_path_copy_staged(&mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags) -> Result<TxOutcome, TransmitError> {
        self.submit_fast_copy(header, payload, flags, #[cfg(feature = "tx-acceptance")] TxToken::Missing)
    }

    #[cfg(feature = "tx-acceptance")]
    #[inline(always)]
    fn transmit_fast_path_copy_staged_tagged(
        &mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags, token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        self.submit_fast_copy(header, payload, flags, token)
    }

    #[inline] fn flush_fast_path_staged(&mut self) -> io::Result<usize> { self.flush_transmit() }

    fn install_fast_path_flow_mark(&mut self, local_ip: Ipv4Addr, remote_ip: Ipv4Addr, local_port: u16, remote_port: u16, mark: u32) -> Option<u64> {
        if self.rx_timestamps_enabled() || self.fast_path_flow_marks_disabled
            || mark == 0 || mark > 0x00ff_ffff || self.fast_path_flow_marks.len() >= FAST_PATH_FLOW_MARK_LIMIT
        {
            return None;
        }
        let flow = unsafe {
            ntcp_dpdk_flow_fast_path_mark(
                self.port, u32::from(remote_ip).to_be(), u32::from(local_ip).to_be(),
                remote_port.to_be(), local_port.to_be(), mark, self.rx_queue,
            )
        };
        let Some(flow) = NonNull::new(flow) else {
            if self.fast_path_flow_marks.is_empty() { self.fast_path_flow_marks_disabled = true; }
            return None;
        };
        let handle = self.next_fast_path_flow_mark_handle;
        self.next_fast_path_flow_mark_handle = handle.wrapping_add(1).max(1);
        self.fast_path_flow_marks.insert(handle, flow);
        Some(handle)
    }

    fn remove_fast_path_flow_mark(&mut self, handle: u64) {
        if let Some(flow) = self.fast_path_flow_marks.remove(&handle) {
            unsafe { ntcp_dpdk_flow_destroy(self.port, flow.as_ptr()); }
        }
    }
}

impl Dpdk {
    fn submit_packet(&mut self, packet: &TxPacket<'_>, request: TransmitRequest,
        #[cfg(feature = "tx-acceptance")] token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        let total_len = packet.checked_len().ok_or(TransmitError::InvalidInput)?;
        let TransmitRequest { ipv4_checksum_offload, tcp_checksum_offload, segmentation, timestamp, when } = request;
        if timestamp.is_some()
            || (segmentation.is_some() && (when.is_some() || ipv4_checksum_offload))
            || ((tcp_checksum_offload || ipv4_checksum_offload) && when.is_some())
        {
            return Err(TransmitError::Unsupported);
        }
        let mut offload = TxOffload { pad_min_eth: 1, ..TxOffload::default() };
        let mut max_descriptors = 0u16;
        if let Some(seg) = segmentation {
            let config = self.tso.ok_or(TransmitError::Unsupported)?;
            if total_len == 0 || total_len > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
            let (l3, l4) = segmentation::validate_header(packet.header, total_len, seg.segment_payload_len, self.tcp_segmentation_capabilities().unwrap())?;
            if config.room < 14 + l3 + l4 { return Err(TransmitError::Unsupported); }
            (offload.l3, offload.l4, offload.mss, max_descriptors) = (l3, l4, seg.segment_payload_len as u16, config.max_descriptors);
        } else if let Some(when) = when {
            let cfg = self.tx_scheduling.ok_or(TransmitError::Unsupported)?;
            if when.clock != cfg.clock || total_len == 0 || total_len > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
            (offload.timestamp_offset, offload.timestamp_flag, offload.timestamp) = (cfg.offset, cfg.flag, when.value);
        } else if tcp_checksum_offload || ipv4_checksum_offload {
            if (ipv4_checksum_offload && !self.tx_ipv4_checksum) || (tcp_checksum_offload && !self.tx_checksum) {
                return Err(TransmitError::Unsupported);
            }
            if total_len == 0 || total_len > MAX_PACKET_LEN { return Err(TransmitError::InvalidInput); }
            offload.l3 = if tcp_checksum_offload {
                let l3 = tcp_frame_l3(packet.header, total_len).ok_or(TransmitError::InvalidInput)?;
                if ipv4_checksum_offload && (u16::from_be_bytes([packet.header[12], packet.header[13]]) != 0x0800 || (packet.header[14] >> 4) != 4) {
                    return Err(TransmitError::InvalidInput);
                }
                l3
            } else {
                ipv4_frame_l3(packet.header, total_len).ok_or(TransmitError::InvalidInput)?
            };
            (offload.ipv4_csum, offload.tcp_csum) = (u8::from(ipv4_checksum_offload), u8::from(tcp_checksum_offload));
        } else if total_len == 0 || total_len > MAX_PACKET_LEN {
            return Err(TransmitError::InvalidInput);
        }

        let external = self.shared_limit
            .filter(|_| total_len - packet.header.len() > self.tx_copybreak)
            .map(|limit| self.transmit_external_packet(packet, total_len, &offload, max_descriptors, limit, #[cfg(feature = "tx-acceptance")] token));
        let res = match external {
            Some(Ok(r)) => { if r == 1 { self.tx_external += 1; } r }
            Some(Err(refused)) => {
                let r = self.transmit_copied_packet(packet, &offload, max_descriptors, #[cfg(feature = "tx-acceptance")] token);
                if r == 1 { self.copied_refused(refused, total_len - packet.header.len()); }
                r
            }
            None => self.transmit_copied_packet(packet, &offload, max_descriptors, #[cfg(feature = "tx-acceptance")] token),
        };
        self.map_tx_outcome(res)
    }

    #[inline(always)]
    fn submit_in_place(
        &mut self,
        len: usize,
        flags: FastPathTxFlags,
        #[cfg(feature = "tx-acceptance")] token: TxToken,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<TxOutcome, TransmitError> {
        if (flags.ipv4_checksum_offload && !self.tx_ipv4_checksum)
            || (flags.tcp_checksum_offload && !self.tx_checksum)
        {
            return Err(TransmitError::Unsupported);
        }
        let csum_flags =
            u8::from(flags.ipv4_checksum_offload) | (u8::from(flags.tcp_checksum_offload) << 1);
        if len == 0 || (csum_flags != 0 && len < 54) {
            return Err(TransmitError::InvalidInput);
        }
        let wire_len = len.max(60);
        if wire_len > usize::from(self.pool_room) {
            return Err(TransmitError::Unsupported);
        }
        let mut stage_n = usize::from(self.tx_stage.count);
        if stage_n >= TX_STAGE_LEN {
            core::hint::cold_path();
            if !self.ensure_tx_stage_room_cold() {
                return Ok(TxOutcome::WouldBlock);
            }
            stage_n = usize::from(self.tx_stage.count);
        }
        let mut n = usize::from(self.tx_stage.alloc_count);
        if n == 0 {
            core::hint::cold_path();
            if !self.refill_fast_path_tx_alloc_cold(csum_flags) {
                return Ok(self.pool_empty());
            }
            n = usize::from(self.tx_stage.alloc_count);
        }
        debug_assert!((1..=TX_ALLOC_CACHE_LEN).contains(&n));
        let idx = n - 1;
        // SAFETY: `idx < TX_ALLOC_CACHE_LEN` and `alloc_slots[..n]` hold
        // exclusively owned pre-initialized direct mbufs paired with their data pointers.
        let slot = unsafe { *self.tx_stage.alloc_slots.get_unchecked(idx) };
        let (m, dst) = (slot.mbuf, slot.data);
        if idx > 0 {
            prefetch_write_t0(unsafe { self.tx_stage.alloc_slots.get_unchecked(idx - 1).data });
            if idx > 1 {
                prefetch_write_t0(
                    unsafe { self.tx_stage.alloc_slots.get_unchecked(idx - 2).mbuf }.cast(),
                );
            }
        }
        // SAFETY: `wire_len <= pool_room` guarantees `dst` has at least `wire_len >= len`
        // writable bytes. `alloc_count` is updated only after `write` returns, so an unwind
        // leaves `m` owned by `alloc_slots` and frees it cleanly on Drop.
        write(unsafe { std::slice::from_raw_parts_mut(dst, len) });
        self.tx_stage.alloc_count = idx as u16;
        if len < 60 {
            core::hint::cold_path();
            // SAFETY: `wire_len == 60 <= pool_room`, so `dst[len..60]` is writable tailroom.
            unsafe { zero_eth_pad(dst.add(len), 60 - len) };
        }
        let mbuf_bytes = m.cast::<u8>();
        // SAFETY: `pkt_len_off` and `data_len_off` come from `offsetof(struct rte_mbuf, ...)`
        // and are statically asserted aligned for `u32`/`u16` on 64-byte-aligned `m`.
        unsafe {
            mbuf_bytes.add(usize::from(self.tx_stage.pkt_len_off)).cast::<u32>().write(wire_len as u32);
            mbuf_bytes.add(usize::from(self.tx_stage.data_len_off)).cast::<u16>().write(wire_len as u16);
        }
        if csum_flags != self.tx_stage.default_tx_flags {
            core::hint::cold_path();
            self.apply_mbuf_offload_mismatch_cold(mbuf_bytes, csum_flags);
        }
        debug_assert!(stage_n < TX_STAGE_LEN);
        if (csum_flags == 0 || self.fast_free_tx) && usize::from(self.tx_stage.prepared) == stage_n {
            self.tx_stage.prepared = (stage_n + 1) as u16;
        }
        // SAFETY: `stage_n < TX_STAGE_LEN` ensured above.
        unsafe { *self.tx_stage.mbufs.get_unchecked_mut(stage_n) = m };
        #[cfg(feature = "tx-acceptance")]
        unsafe { ntcp_dpdk_tx_append_token(&mut self.tx_stage, stage_n as u16, &StagedToken::from(token)) };
        let next_count = stage_n + 1;
        self.tx_stage.count = next_count as u16;
        if next_count == TX_STAGE_LEN {
            core::hint::cold_path();
            self.flush_tx_stage_cold();
        }
        Ok(TxOutcome::Submitted)
    }

    #[inline(always)]
    fn submit_fast_copy(&mut self, header: &[u8], payload: &[u8], flags: FastPathTxFlags,
        #[cfg(feature = "tx-acceptance")] token: TxToken,
    ) -> Result<TxOutcome, TransmitError> {
        if (flags.ipv4_checksum_offload && !self.tx_ipv4_checksum) || (flags.tcp_checksum_offload && !self.tx_checksum) {
            return Err(TransmitError::Unsupported);
        }
        let total = header.len().checked_add(payload.len()).ok_or(TransmitError::InvalidInput)?;
        if total == 0 { return Err(TransmitError::InvalidInput); }
        if total > MAX_PACKET_LEN || total.max(60) > usize::from(self.pool_room) {
            return Err(TransmitError::Unsupported);
        }
        if (flags.ipv4_checksum_offload || flags.tcp_checksum_offload)
            && (header.len() < 54 || header[12] != 0x08 || header[13] != 0x00 || header[14] != 0x45 || header[23] != 6)
        {
            return Err(TransmitError::InvalidInput);
        }
        let tx_flags = (u32::from(flags.ipv4_checksum_offload) * FAST_TX_IPV4_CSUM)
            | (u32::from(flags.tcp_checksum_offload) * FAST_TX_TCP_CSUM)
            | (u32::from(self.fast_free_tx) * FAST_TX_FAST_FREE);
        let res = unsafe {
            ntcp_dpdk_transmit_fast_path_copy_staged(
                &mut self.tx_stage, header.as_ptr(), header.len(),
                payload.as_ptr(), payload.len(), tx_flags,
                #[cfg(feature = "tx-acceptance")] &StagedToken::from(token),
            )
        };
        self.map_tx_outcome(res)
    }
}

pub(crate) fn shim_build_info() -> &'static str {
    let ptr = unsafe { ntcp_dpdk_shim_build_info() };
    assert!(!ptr.is_null(), "ntcp_dpdk_shim_build_info returned null");
    unsafe { CStr::from_ptr(ptr) }.to_str().expect("ntcp_dpdk_shim_build_info must be valid UTF-8")
}

#[cfg(all(test, feature = "test-pmd"))]
#[path = "scheduling_tests.rs"]
mod scheduling_tests;
