//! Safe RAII control-plane wrappers around `mlx5_ctrl.c` (`libibverbs` +
//! `libmlx5` DevX).
//!
//! Every hardware resource holds an [`Arc`] reference to its parent
//! ([`DevxContext`] or [`ProtectionDomain`]), so destruction order is
//! structurally enforced: MRs deregister before their PD, and PDs, UMEMs, UARs,
//! DevX objects, and steering domains destroy before closing the device
//! context.
//!
//! Pure-Rust metadata types ([`HcaClockInfo`], [`KernelClockInfo`],
//! [`DeviceCaps`], [`MrAccessFlags`], [`UarPreference`], [`UarKind`]) are
//! always compiled so offline unit tests and non-native builds work without
//! `libmlx5`.

use std::{
    ops::{BitOr, BitOrAssign},
    ptr::NonNull,
};

#[cfg(any(feature = "native", test))]
use std::io;

#[cfg(feature = "native")]
use std::{
    ffi::{CStr, CString, c_void},
    sync::Arc,
};

/// Portable memory registration access flags translated inside `mlx5_ctrl.c`
/// to `IBV_ACCESS_*`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MrAccessFlags(u32);

impl MrAccessFlags {
    pub const EMPTY: Self = Self(0);
    pub const LOCAL_WRITE: Self = Self(1 << 0);
    pub const REMOTE_WRITE: Self = Self(1 << 1);
    pub const REMOTE_READ: Self = Self(1 << 2);
    pub const RELAXED_ORDERING: Self = Self(1 << 3);
    pub const HUGETLB: Self = Self(1 << 4);

    /// Standard DMA access flags for RX/TX packet buffers and rings.
    pub const DEFAULT_DMA: Self = Self(Self::LOCAL_WRITE.0 | Self::RELAXED_ORDERING.0);

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for MrAccessFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MrAccessFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Requested DevX UAR allocation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum UarPreference {
    /// Try Write-Combining BlueFlame first, falling back to Non-Cacheable.
    PreferBf = 0,
    /// Try Non-Cacheable first, falling back to Write-Combining BlueFlame.
    PreferNc = 1,
    /// Try dedicated Non-Cacheable first, then shared NC, then WC BlueFlame.
    PreferNcDedicated = 2,
    /// Require Write-Combining BlueFlame; fail if unavailable.
    OnlyBf = 3,
    /// Require Non-Cacheable; fail if unavailable.
    OnlyNc = 4,
}

/// Actual DevX UAR mapping mode granted by `libmlx5`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UarKind {
    /// Write-Combining BlueFlame page (`MLX5DV_UAR_ALLOC_TYPE_BF`).
    BlueFlameWc,
    /// Non-Cacheable doorbell page (`MLX5DV_UAR_ALLOC_TYPE_NC`).
    NonCacheable,
    /// Dedicated Non-Cacheable doorbell page (`MLX5DV_UAR_ALLOC_TYPE_NC_DEDICATED`).
    NonCacheableDedicated,
}

impl UarKind {
    #[cfg(feature = "native")]
    fn from_raw(raw: u32) -> io::Result<Self> {
        match raw {
            0 => Ok(Self::BlueFlameWc),
            1 => Ok(Self::NonCacheable),
            2 => Ok(Self::NonCacheableDedicated),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown mlx5 UAR type {other}"),
            )),
        }
    }

    #[inline]
    pub const fn is_write_combining(self) -> bool {
        matches!(self, Self::BlueFlameWc)
    }
}

/// `mlx5dv_context_flags` bits returned in [`DeviceCaps::dv_flags`].
pub mod dv_flags {
    pub const CQE_V1: u64 = 1 << 0;
    pub const MPW_ALLOWED: u64 = 1 << 2;
    pub const ENHANCED_MPW: u64 = 1 << 3;
    pub const CQE_128B_COMP: u64 = 1 << 4;
    pub const CQE_128B_PAD: u64 = 1 << 5;
    pub const PACKET_BASED_CREDIT_MODE: u64 = 1 << 6;
    pub const REAL_TIME_TS: u64 = 1 << 7;
    pub const BLUEFLAME: u64 = 1 << 8;
}

/// `mlx5dv_context_comp_mask` bits returned in [`DeviceCaps::dv_comp_mask`].
pub mod dv_comp_mask {
    pub const CQE_COMPRESSION: u64 = 1 << 0;
    pub const SWP: u64 = 1 << 1;
    pub const STRIDING_RQ: u64 = 1 << 2;
    pub const DYN_BFREGS: u64 = 1 << 4;
    pub const CLOCK_INFO_UPDATE: u64 = 1 << 5;
    pub const HCA_CORE_CLOCK: u64 = 1 << 8;
}

/// Hardware free-running HCA core clock metadata queried from `libibverbs` /
/// `libmlx5`.
#[derive(Clone, Copy, Debug)]
pub struct HcaClockInfo {
    /// HCA core clock frequency in kHz (`ibv_device_attr_ex::hca_core_clock`).
    pub freq_khz: u64,
    /// Bitmask of valid bits in hardware completion timestamps.
    pub timestamp_mask: u64,
    /// Optional direct MMIO pointer to the NIC's 64-bit internal timer
    /// (`[be32 hi, be32 lo]`), valid only while the owning [`DevxContext`] is alive.
    pub hca_core_clock_ptr: Option<NonNull<u32>>,
    /// Maximum interval in nanoseconds before kernel `mlx5dv_clock_info` wraps.
    pub max_clock_info_update_nsec: u64,
    /// True when hardware reports real-time nanosecond timestamps
    /// (`MLX5DV_CONTEXT_FLAGS_REAL_TIME_TS`).
    pub real_time_ts: bool,
}

// SAFETY: `hca_core_clock_ptr` points to a read-only device BAR MMIO mapping
// owned by `DevxContext`; reads are volatile and side-effect-free across
// threads, and callers must keep the owning `DevxContext` alive when calling
// `unsafe fn read_mmio_clock`.
unsafe impl Send for HcaClockInfo {}
// SAFETY: as above; all fields are immutable values or a read-only MMIO pointer.
unsafe impl Sync for HcaClockInfo {}

impl HcaClockInfo {
    /// HCA core clock frequency in Hz.
    #[inline]
    pub const fn freq_hz(&self) -> u64 {
        self.freq_khz.saturating_mul(1_000)
    }

    /// Read the 64-bit HCA core clock counter directly from the mapped MMIO
    /// internal timer register (`[be32 hi, be32 lo]`) using a torn-read retry
    /// loop identical to `libmlx5`'s `mlx5_query_rt_values`.
    ///
    /// # Safety
    /// The [`DevxContext`] from which this `HcaClockInfo` was queried must
    /// still be alive so the MMIO mapping remains valid.
    #[inline]
    pub unsafe fn read_mmio_clock(&self) -> Option<u64> {
        let ptr = self.hca_core_clock_ptr?;
        // SAFETY: caller guarantees the owning `DevxContext` is still alive.
        Some(unsafe { read_hca_timer_mmio(ptr) })
    }
}

/// Pure-Rust implementation of the 64-bit `[be32 hi, be32 lo]` torn-read retry
/// loop over a mapped ConnectX internal timer register pair.
///
/// # Safety
/// `base` must point to at least two readable `u32` words (`base` and `base.add(1)`).
#[inline]
pub(crate) unsafe fn read_hca_timer_mmio(base: NonNull<u32>) -> u64 {
    let hi_ptr = base.as_ptr();
    // SAFETY: caller guarantees two contiguous readable `u32` registers.
    let lo_ptr = unsafe { hi_ptr.add(1) };
    // Bounded retry in case `lo` wraps between reads (libmlx5 uses 2 tries;
    // 4 tries handles any transient preemption cleanly).
    let mut hi_raw = 0u32;
    let mut lo_raw = 0u32;
    for _ in 0..4 {
        // SAFETY: MMIO volatile reads of the NIC's read-only internal timer.
        hi_raw = unsafe { hi_ptr.read_volatile() };
        lo_raw = unsafe { lo_ptr.read_volatile() };
        let hi_again = unsafe { hi_ptr.read_volatile() };
        if hi_raw == hi_again {
            break;
        }
    }
    let hi = u32::from_be(hi_raw) as u64;
    let lo = u32::from_be(lo_raw) as u64;
    (hi << 32) | lo
}

/// Snapshot of kernel-maintained `mlx5dv_clock_info` parameters for converting
/// device cycle timestamps to nanoseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelClockInfo {
    pub nsec: u64,
    pub last_cycles: u64,
    pub frac: u64,
    pub mask: u64,
    pub mult: u32,
    pub shift: u32,
}

impl KernelClockInfo {
    /// Translate a raw device timestamp to nanoseconds using the exact signed
    /// delta formula from `mlx5dv_ts_to_ns` in `<infiniband/mlx5dv.h>`.
    #[inline]
    pub fn ts_to_ns(&self, device_timestamp: u64) -> u64 {
        let delta = device_timestamp.wrapping_sub(self.last_cycles) & self.mask;
        let mult = u128::from(self.mult);
        let frac = u128::from(self.frac);
        if delta > self.mask / 2 {
            let back = self.last_cycles.wrapping_sub(device_timestamp) & self.mask;
            let adj = ((u128::from(back) * mult).saturating_sub(frac) >> self.shift) as u64;
            self.nsec.wrapping_sub(adj)
        } else {
            let adj = ((u128::from(delta) * mult).saturating_add(frac) >> self.shift) as u64;
            self.nsec.wrapping_add(adj)
        }
    }
}

/// Device capabilities combined from `ibv_query_device_ex` and
/// `mlx5dv_query_device`.
#[derive(Clone, Debug)]
pub struct DeviceCaps {
    pub fw_ver: String,
    pub vendor_id: u32,
    pub vendor_part_id: u32,
    pub hw_ver: u32,
    pub max_mr_size: u64,
    pub page_size_cap: u64,
    pub max_tso: u32,
    pub rss_max_ind_tbl_size: u32,
    pub raw_packet_caps: u32,
    pub num_comp_vectors: u32,
    pub phys_port_cnt: u8,
    pub dv_flags: u64,
    pub dv_comp_mask: u64,
    pub cqe_comp_max_num: u32,
    pub cqe_comp_format: u32,
    pub sw_parsing_offloads: u32,
    pub striding_rq_min_stride_log: u32,
    pub striding_rq_max_stride_log: u32,
    pub striding_rq_min_wqe_strides_log: u32,
    pub striding_rq_max_wqe_strides_log: u32,
    pub max_dynamic_bfregs: u32,
    pub clock: HcaClockInfo,
}

impl DeviceCaps {
    #[inline]
    pub const fn supports_cqe_v1(&self) -> bool {
        (self.dv_flags & dv_flags::CQE_V1) != 0
    }

    #[inline]
    pub const fn supports_enhanced_mpw(&self) -> bool {
        (self.dv_flags & dv_flags::ENHANCED_MPW) != 0
    }

    #[inline]
    pub const fn supports_cqe_128b_comp(&self) -> bool {
        (self.dv_flags & dv_flags::CQE_128B_COMP) != 0
    }

    #[inline]
    pub const fn supports_cqe_128b_pad(&self) -> bool {
        (self.dv_flags & dv_flags::CQE_128B_PAD) != 0
    }

    #[inline]
    pub const fn supports_blueflame(&self) -> bool {
        (self.dv_flags & dv_flags::BLUEFLAME) != 0
    }

    #[inline]
    pub const fn supports_striding_rq(&self) -> bool {
        (self.dv_comp_mask & dv_comp_mask::STRIDING_RQ) != 0
            && self.striding_rq_max_stride_log >= self.striding_rq_min_stride_log
            && self.striding_rq_max_stride_log > 0
    }

    #[inline]
    pub const fn supports_cqe_compression(&self) -> bool {
        (self.dv_comp_mask & dv_comp_mask::CQE_COMPRESSION) != 0 && self.cqe_comp_max_num > 0
    }

    #[inline]
    pub const fn supports_sw_parsing(&self) -> bool {
        (self.dv_comp_mask & dv_comp_mask::SWP) != 0 && self.sw_parsing_offloads != 0
    }
}

/// Convert a negative `-errno` returned by `mlx5_ctrl.c` into an [`io::Error`],
/// mapping `ENOSYS` and `EOPNOTSUPP` to [`io::ErrorKind::Unsupported`].
#[cfg(any(feature = "native", test))]
pub(crate) fn errno_to_io_error(context: &str, rc: i32) -> io::Error {
    let errno = rc.checked_neg().unwrap_or(libc::EIO);
    let source = io::Error::from_raw_os_error(errno);
    let kind = match errno {
        libc::ENOSYS | libc::EOPNOTSUPP => io::ErrorKind::Unsupported,
        _ => source.kind(),
    };
    io::Error::new(kind, format!("{context}: {source}"))
}

#[cfg(feature = "native")]
fn devx_cmd_error(context: &str, rc: i32, cmd_out: &[u8]) -> io::Error {
    let base = errno_to_io_error(context, rc);
    if cmd_out.len() >= 8 && cmd_out[0] != 0 {
        let status = cmd_out[0];
        let syndrome = u32::from_be_bytes([cmd_out[4], cmd_out[5], cmd_out[6], cmd_out[7]]);
        return io::Error::new(
            base.kind(),
            format!("{base} (fw status=0x{status:02x}, syndrome=0x{syndrome:08x})"),
        );
    }
    base
}

#[cfg(feature = "native")]
pub(crate) mod raw {
    use std::ffi::{c_char, c_void};

    #[repr(C)]
    pub(crate) struct RawDeviceCaps {
        pub fw_ver: [c_char; 64],
        pub hca_core_clock_khz: u64,
        pub completion_timestamp_mask: u64,
        pub max_mr_size: u64,
        pub page_size_cap: u64,
        pub dv_flags: u64,
        pub dv_comp_mask: u64,
        pub max_clock_info_update_nsec: u64,
        pub hca_core_clock_ptr: *mut c_void,
        pub vendor_id: u32,
        pub vendor_part_id: u32,
        pub hw_ver: u32,
        pub max_tso: u32,
        pub rss_max_ind_tbl_size: u32,
        pub raw_packet_caps: u32,
        pub num_comp_vectors: u32,
        pub cqe_comp_max_num: u32,
        pub cqe_comp_format: u32,
        pub sw_parsing_offloads: u32,
        pub striding_rq_min_stride_log: u32,
        pub striding_rq_max_stride_log: u32,
        pub striding_rq_min_wqe_strides_log: u32,
        pub striding_rq_max_wqe_strides_log: u32,
        pub max_dynamic_bfregs: u32,
        pub phys_port_cnt: u8,
        pub _pad: [u8; 3],
    }

    #[repr(C)]
    pub(crate) struct RawClockInfo {
        pub nsec: u64,
        pub last_cycles: u64,
        pub frac: u64,
        pub mask: u64,
        pub mult: u32,
        pub shift: u32,
    }

    #[repr(C)]
    pub(crate) struct RawUarInfo {
        pub handle: *mut c_void,
        pub reg_addr: *mut c_void,
        pub base_addr: *mut c_void,
        pub page_id: u32,
        pub actual_type: u32,
    }

    unsafe extern "C" {
        pub(crate) fn ntcp_mlx5_open(ibdev_name: *const c_char, ctx_out: *mut *mut c_void) -> i32;
        pub(crate) fn ntcp_mlx5_close(ctx: *mut c_void) -> i32;
        pub(crate) fn ntcp_mlx5_query_device_caps(
            ctx: *mut c_void,
            caps_out: *mut RawDeviceCaps,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_query_rt_clock(ctx: *mut c_void, raw_clock_out: *mut u64) -> i32;
        pub(crate) fn ntcp_mlx5_get_clock_info(
            ctx: *mut c_void,
            info_out: *mut RawClockInfo,
        ) -> i32;

        pub(crate) fn ntcp_mlx5_alloc_pd(
            ctx: *mut c_void,
            pd_out: *mut *mut c_void,
            pdn_out: *mut u32,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dealloc_pd(pd: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_reg_mr(
            pd: *mut c_void,
            addr: *mut c_void,
            length: usize,
            access_flags: u32,
            mr_out: *mut *mut c_void,
            lkey_out: *mut u32,
            rkey_out: *mut u32,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dereg_mr(mr: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_umem_reg(
            ctx: *mut c_void,
            addr: *mut c_void,
            size: usize,
            access_flags: u32,
            umem_out: *mut *mut c_void,
            umem_id_out: *mut u32,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_umem_dereg(umem: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_alloc_uar(
            ctx: *mut c_void,
            pref: u32,
            uar_out: *mut RawUarInfo,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_free_uar(uar: *mut c_void);

        pub(crate) fn ntcp_mlx5_query_eqn(
            ctx: *mut c_void,
            vector: u32,
            eqn_out: *mut u32,
        ) -> i32;

        pub(crate) fn ntcp_mlx5_devx_general_cmd(
            ctx: *mut c_void,
            input: *const c_void,
            inlen: usize,
            output: *mut c_void,
            outlen: usize,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_devx_obj_create(
            ctx: *mut c_void,
            input: *const c_void,
            inlen: usize,
            output: *mut c_void,
            outlen: usize,
            obj_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_devx_obj_modify(
            obj: *mut c_void,
            input: *const c_void,
            inlen: usize,
            output: *mut c_void,
            outlen: usize,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_devx_obj_query(
            obj: *mut c_void,
            input: *const c_void,
            inlen: usize,
            output: *mut c_void,
            outlen: usize,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_devx_obj_destroy(obj: *mut c_void) -> i32;
        pub(crate) fn ntcp_mlx5_devx_obj_handle(obj: *mut c_void, handle_out: *mut u32) -> i32;

        pub(crate) fn ntcp_mlx5_dr_domain_create_nic_rx(
            ctx: *mut c_void,
            domain_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_domain_sync(domain: *mut c_void, flags: u32) -> i32;
        pub(crate) fn ntcp_mlx5_dr_domain_destroy(domain: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_dr_table_create(
            domain: *mut c_void,
            level: u32,
            table_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_table_destroy(table: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_dr_matcher_create(
            table: *mut c_void,
            priority: u16,
            match_criteria_enable: u8,
            mask_buf: *const u8,
            mask_sz: usize,
            matcher_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_matcher_set_layout(
            matcher: *mut c_void,
            flags: u32,
            log_num_of_rules_hint: u32,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_matcher_destroy(matcher: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_dr_action_create_dest_devx_tir(
            devx_tir_obj: *mut c_void,
            action_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_action_create_dest_table(
            table: *mut c_void,
            action_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_action_create_tag(
            tag_value: u32,
            action_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_action_create_default_miss(
            action_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_action_destroy(action: *mut c_void) -> i32;

        pub(crate) fn ntcp_mlx5_dr_rule_create(
            matcher: *mut c_void,
            value_buf: *const u8,
            value_sz: usize,
            actions: *const *mut c_void,
            num_actions: usize,
            rule_out: *mut *mut c_void,
        ) -> i32;
        pub(crate) fn ntcp_mlx5_dr_rule_destroy(rule: *mut c_void) -> i32;
    }
}

/// Owned `ibv_context` opened with `MLX5DV_CONTEXT_FLAGS_DEVX`.
#[cfg(feature = "native")]
pub struct DevxContext {
    ibdev_name: String,
    raw: NonNull<c_void>,
    clock_ptr: Option<NonNull<u32>>,
}

#[cfg(feature = "native")]
// SAFETY: `ibv_context` control-plane operations (uverbs ioctls, DevX commands,
// resource alloc/free) are thread-safe in libibverbs/libmlx5 (serialized by
// internal provider mutexes or kernel uverbs fd locks). Closing runs once when
// the final `Arc<DevxContext>` drops after all dependent objects drop.
unsafe impl Send for DevxContext {}

#[cfg(feature = "native")]
// SAFETY: as above; shared `&DevxContext` only dispatches thread-safe
// libibverbs/libmlx5 control verbs and volatile reads of the read-only MMIO
// internal timer.
unsafe impl Sync for DevxContext {}

#[cfg(feature = "native")]
impl std::fmt::Debug for DevxContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevxContext")
            .field("ibdev_name", &self.ibdev_name)
            .field("raw", &self.raw)
            .field("has_mmio_clock", &self.clock_ptr.is_some())
            .finish()
    }
}

#[cfg(feature = "native")]
impl DevxContext {
    /// Open an mlx5 RDMA device by its kernel `ibdev` name (e.g. `"mlx5_0"`)
    /// with DevX enabled (`MLX5DV_CONTEXT_FLAGS_DEVX`).
    pub fn open(ibdev_name: &str) -> io::Result<Arc<Self>> {
        if ibdev_name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ibdev name must not be empty",
            ));
        }
        let cname = CString::new(ibdev_name).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "ibdev name contains NUL")
        })?;
        let mut ctx_ptr = std::ptr::null_mut();
        // SAFETY: `cname` is NUL-terminated; `ctx_ptr` is writable.
        let rc = unsafe { raw::ntcp_mlx5_open(cname.as_ptr(), &mut ctx_ptr) };
        if rc < 0 {
            return Err(errno_to_io_error(
                &format!("mlx5dv_open_device({ibdev_name})"),
                rc,
            ));
        }
        let raw = NonNull::new(ctx_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_open_device returned NULL"))?;

        // Probe the read-only MMIO clock pointer up front so `read_clock_mmio`
        // needs no control verb. Failure to query is non-fatal at open time.
        let mut caps_raw = std::mem::MaybeUninit::<raw::RawDeviceCaps>::zeroed();
        // SAFETY: `raw` is a newly opened `ibv_context`; `caps_raw` is writable.
        let clock_ptr = if unsafe {
            raw::ntcp_mlx5_query_device_caps(raw.as_ptr(), caps_raw.as_mut_ptr())
        } == 0
        {
            // SAFETY: initialized by `ntcp_mlx5_query_device_caps` on 0 return.
            let caps = unsafe { caps_raw.assume_init() };
            NonNull::new(caps.hca_core_clock_ptr.cast::<u32>())
        } else {
            None
        };

        Ok(Arc::new(Self {
            ibdev_name: ibdev_name.to_owned(),
            raw,
            clock_ptr,
        }))
    }

    #[inline]
    pub fn ibdev_name(&self) -> &str {
        &self.ibdev_name
    }

    #[inline]
    pub(crate) fn as_raw(&self) -> *mut c_void {
        self.raw.as_ptr()
    }

    /// Query combined `ibv_query_device_ex` + `mlx5dv_query_device`
    /// capabilities and HCA core clock metadata.
    pub fn query_device_caps(&self) -> io::Result<DeviceCaps> {
        let mut out = std::mem::MaybeUninit::<raw::RawDeviceCaps>::zeroed();
        // SAFETY: `self.raw` is a live `ibv_context`; `out` is writable.
        let rc = unsafe { raw::ntcp_mlx5_query_device_caps(self.raw.as_ptr(), out.as_mut_ptr()) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5 query_device_caps", rc));
        }
        // SAFETY: initialized by `ntcp_mlx5_query_device_caps` on 0 return.
        let out = unsafe { out.assume_init() };
        // SAFETY: `ntcp_mlx5_query_device_caps` always NUL-terminates `fw_ver`.
        let fw_ver = unsafe { CStr::from_ptr(out.fw_ver.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let clock = HcaClockInfo {
            freq_khz: out.hca_core_clock_khz,
            timestamp_mask: out.completion_timestamp_mask,
            hca_core_clock_ptr: NonNull::new(out.hca_core_clock_ptr.cast::<u32>()),
            max_clock_info_update_nsec: out.max_clock_info_update_nsec,
            real_time_ts: (out.dv_flags & dv_flags::REAL_TIME_TS) != 0,
        };
        Ok(DeviceCaps {
            fw_ver,
            vendor_id: out.vendor_id,
            vendor_part_id: out.vendor_part_id,
            hw_ver: out.hw_ver,
            max_mr_size: out.max_mr_size,
            page_size_cap: out.page_size_cap,
            max_tso: out.max_tso,
            rss_max_ind_tbl_size: out.rss_max_ind_tbl_size,
            raw_packet_caps: out.raw_packet_caps,
            num_comp_vectors: out.num_comp_vectors,
            phys_port_cnt: out.phys_port_cnt,
            dv_flags: out.dv_flags,
            dv_comp_mask: out.dv_comp_mask,
            cqe_comp_max_num: out.cqe_comp_max_num,
            cqe_comp_format: out.cqe_comp_format,
            sw_parsing_offloads: out.sw_parsing_offloads,
            striding_rq_min_stride_log: out.striding_rq_min_stride_log,
            striding_rq_max_stride_log: out.striding_rq_max_stride_log,
            striding_rq_min_wqe_strides_log: out.striding_rq_min_wqe_strides_log,
            striding_rq_max_wqe_strides_log: out.striding_rq_max_wqe_strides_log,
            max_dynamic_bfregs: out.max_dynamic_bfregs,
            clock,
        })
    }

    /// Read the current raw 64-bit HCA clock via `ibv_query_rt_values_ex`.
    pub fn read_clock(&self) -> io::Result<u64> {
        let mut raw_clock = 0u64;
        // SAFETY: `self.raw` is a live `ibv_context`; `raw_clock` is writable.
        let rc = unsafe { raw::ntcp_mlx5_query_rt_clock(self.raw.as_ptr(), &mut raw_clock) };
        if rc < 0 {
            return Err(errno_to_io_error("ibv_query_rt_values_ex", rc));
        }
        Ok(raw_clock)
    }

    /// Read the current raw 64-bit HCA clock directly from the mapped MMIO
    /// register (`hca_core_clock`), if mapped by `libmlx5`.
    #[inline]
    pub fn read_clock_mmio(&self) -> Option<u64> {
        let ptr = self.clock_ptr?;
        // SAFETY: `self` owns the live `ibv_context` that mapped `hca_core_clock`.
        Some(unsafe { read_hca_timer_mmio(ptr) })
    }

    /// Query kernel-maintained `mlx5dv_clock_info` conversion parameters.
    pub fn query_kernel_clock_info(&self) -> io::Result<KernelClockInfo> {
        let mut out = std::mem::MaybeUninit::<raw::RawClockInfo>::zeroed();
        // SAFETY: `self.raw` is live; `out` is writable.
        let rc = unsafe { raw::ntcp_mlx5_get_clock_info(self.raw.as_ptr(), out.as_mut_ptr()) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_get_clock_info", rc));
        }
        // SAFETY: initialized on 0 return.
        let out = unsafe { out.assume_init() };
        Ok(KernelClockInfo {
            nsec: out.nsec,
            last_cycles: out.last_cycles,
            frac: out.frac,
            mask: out.mask,
            mult: out.mult,
            shift: out.shift,
        })
    }

    /// Allocate a Protection Domain and resolve its hardware `pdn`.
    pub fn alloc_pd(self: &Arc<Self>) -> io::Result<Arc<ProtectionDomain>> {
        let mut pd_ptr = std::ptr::null_mut();
        let mut pdn = 0u32;
        // SAFETY: `self.raw` is live; outputs are writable.
        let rc = unsafe { raw::ntcp_mlx5_alloc_pd(self.raw.as_ptr(), &mut pd_ptr, &mut pdn) };
        if rc < 0 {
            return Err(errno_to_io_error("ibv_alloc_pd", rc));
        }
        let raw = NonNull::new(pd_ptr)
            .ok_or_else(|| io::Error::other("ibv_alloc_pd returned NULL"))?;
        Ok(Arc::new(ProtectionDomain {
            ctx: Arc::clone(self),
            raw,
            pdn,
        }))
    }

    /// Register a DevX UMEM region (`mlx5dv_devx_umem_reg`) for hardware ring
    /// buffers, doorbell records, or queues.
    ///
    /// # Safety
    /// The caller must ensure `[addr, addr + size)` is a valid, mapped memory
    /// allocation that remains mapped until the returned [`DevxUmem`] is
    /// dropped.
    pub unsafe fn reg_umem(
        self: &Arc<Self>,
        addr: *mut u8,
        size: usize,
        access: MrAccessFlags,
    ) -> io::Result<DevxUmem> {
        if addr.is_null() || size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DevX UMEM address must be non-null and size nonzero",
            ));
        }
        let mut umem_ptr = std::ptr::null_mut();
        let mut umem_id = 0u32;
        // SAFETY: `self.raw` is live; caller guarantees `[addr, addr + size)`
        // stays mapped until the returned `DevxUmem` drops.
        let rc = unsafe {
            raw::ntcp_mlx5_umem_reg(
                self.raw.as_ptr(),
                addr.cast::<c_void>(),
                size,
                access.bits(),
                &mut umem_ptr,
                &mut umem_id,
            )
        };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_devx_umem_reg", rc));
        }
        let raw = NonNull::new(umem_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_devx_umem_reg returned NULL"))?;
        Ok(DevxUmem {
            _ctx: Arc::clone(self),
            raw,
            umem_id,
            addr: addr as usize,
            size,
        })
    }

    /// Allocate a DevX UAR page according to `pref`, exposing its mapped
    /// BlueFlame / doorbell address, base page address, `page_id`, and granted
    /// mapping mode.
    pub fn alloc_uar(self: &Arc<Self>, pref: UarPreference) -> io::Result<DevxUar> {
        let mut out = std::mem::MaybeUninit::<raw::RawUarInfo>::zeroed();
        // SAFETY: `self.raw` is live; `out` is writable.
        let rc =
            unsafe { raw::ntcp_mlx5_alloc_uar(self.raw.as_ptr(), pref as u32, out.as_mut_ptr()) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_devx_alloc_uar", rc));
        }
        // SAFETY: initialized by `ntcp_mlx5_alloc_uar` on 0 return.
        let out = unsafe { out.assume_init() };
        let Some(raw) = NonNull::new(out.handle) else {
            return Err(io::Error::other("mlx5dv_devx_alloc_uar returned NULL"));
        };
        let (Some(reg_addr), Some(base_addr), Ok(kind)) = (
            NonNull::new(out.reg_addr),
            NonNull::new(out.base_addr),
            UarKind::from_raw(out.actual_type),
        ) else {
            // SAFETY: `raw` was allocated above and is being freed once.
            unsafe { raw::ntcp_mlx5_free_uar(raw.as_ptr()) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mlx5dv_devx_alloc_uar returned incomplete UAR descriptor",
            ));
        };
        Ok(DevxUar {
            _ctx: Arc::clone(self),
            raw,
            reg_addr,
            base_addr,
            page_id: out.page_id,
            kind,
        })
    }

    /// Query the Event Queue Number (`eqn`) associated with completion vector
    /// `vector`.
    pub fn query_eqn(&self, vector: u32) -> io::Result<u32> {
        let mut eqn = 0u32;
        // SAFETY: `self.raw` is live; `eqn` is writable.
        let rc = unsafe { raw::ntcp_mlx5_query_eqn(self.raw.as_ptr(), vector, &mut eqn) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_devx_query_eqn", rc));
        }
        Ok(eqn)
    }

    /// Issue a DevX general PRM command (`mlx5dv_devx_general_cmd`).
    pub fn general_cmd(&self, cmd_in: &[u8], cmd_out: &mut [u8]) -> io::Result<()> {
        if cmd_in.is_empty() || cmd_out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DevX general command buffers must be non-empty",
            ));
        }
        // SAFETY: `self.raw` is live; `cmd_in` and `cmd_out` are valid slices
        // for the duration of the synchronous ioctl.
        let rc = unsafe {
            raw::ntcp_mlx5_devx_general_cmd(
                self.raw.as_ptr(),
                cmd_in.as_ptr().cast::<c_void>(),
                cmd_in.len(),
                cmd_out.as_mut_ptr().cast::<c_void>(),
                cmd_out.len(),
            )
        };
        if rc < 0 {
            return Err(devx_cmd_error("mlx5dv_devx_general_cmd", rc, cmd_out));
        }
        Ok(())
    }

    /// Create a DevX hardware object (`mlx5dv_devx_obj_create`), such as a CQ,
    /// RQ, SQ, RQT, TIR, TIS, or transport domain.
    pub fn create_obj(
        self: &Arc<Self>,
        cmd_in: &[u8],
        cmd_out: &mut [u8],
    ) -> io::Result<DevxObject> {
        if cmd_in.is_empty() || cmd_out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DevX object create buffers must be non-empty",
            ));
        }
        let mut obj_ptr = std::ptr::null_mut();
        // SAFETY: `self.raw` is live; buffers and `obj_ptr` are valid for the call.
        let rc = unsafe {
            raw::ntcp_mlx5_devx_obj_create(
                self.raw.as_ptr(),
                cmd_in.as_ptr().cast::<c_void>(),
                cmd_in.len(),
                cmd_out.as_mut_ptr().cast::<c_void>(),
                cmd_out.len(),
                &mut obj_ptr,
            )
        };
        if rc < 0 {
            return Err(devx_cmd_error("mlx5dv_devx_obj_create", rc, cmd_out));
        }
        let raw = NonNull::new(obj_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_devx_obj_create returned NULL"))?;
        Ok(DevxObject {
            _ctx: Arc::clone(self),
            raw,
        })
    }
}

#[cfg(feature = "native")]
impl Drop for DevxContext {
    fn drop(&mut self) {
        // SAFETY: all child resources hold `Arc<DevxContext>`, so none remain
        // when this runs; closed once.
        let _ = unsafe { raw::ntcp_mlx5_close(self.raw.as_ptr()) };
    }
}

/// Owned `ibv_pd` with its resolved hardware Protection Domain Number (`pdn`).
#[cfg(feature = "native")]
pub struct ProtectionDomain {
    raw: NonNull<c_void>,
    pdn: u32,
    ctx: Arc<DevxContext>,
}

#[cfg(feature = "native")]
// SAFETY: `ibv_pd` is thread-safe for concurrent MR registration/deregistration
// in libibverbs/libmlx5, and deallocation runs only after all `MemoryRegion`s
// holding `Arc<ProtectionDomain>` drop.
unsafe impl Send for ProtectionDomain {}
#[cfg(feature = "native")]
// SAFETY: as above.
unsafe impl Sync for ProtectionDomain {}

#[cfg(feature = "native")]
impl std::fmt::Debug for ProtectionDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectionDomain")
            .field("pdn", &self.pdn)
            .field("raw", &self.raw)
            .finish()
    }
}

#[cfg(feature = "native")]
impl ProtectionDomain {
    /// Hardware protection domain number (`pdn`) for PRM SQ/RQ/TIR/TIS creation.
    #[inline]
    pub const fn pdn(&self) -> u32 {
        self.pdn
    }

    #[inline]
    pub fn context(&self) -> &Arc<DevxContext> {
        &self.ctx
    }

    /// Register a memory region (`ibv_reg_mr`) for DMA packet buffers.
    ///
    /// # Safety
    /// The caller must guarantee `[addr, addr + length)` is a valid mapped
    /// allocation that remains mapped until the returned [`MemoryRegion`] drops.
    pub unsafe fn reg_mr(
        self: &Arc<Self>,
        addr: *mut u8,
        length: usize,
        access: MrAccessFlags,
    ) -> io::Result<MemoryRegion> {
        if addr.is_null() || length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MR address must be non-null and length nonzero",
            ));
        }
        let mut mr_ptr = std::ptr::null_mut();
        let mut lkey = 0u32;
        let mut rkey = 0u32;
        // SAFETY: `self.raw` is live; caller guarantees `[addr, addr + length)`
        // stays mapped until the returned `MemoryRegion` drops.
        let rc = unsafe {
            raw::ntcp_mlx5_reg_mr(
                self.raw.as_ptr(),
                addr.cast::<c_void>(),
                length,
                access.bits(),
                &mut mr_ptr,
                &mut lkey,
                &mut rkey,
            )
        };
        if rc < 0 {
            return Err(errno_to_io_error("ibv_reg_mr", rc));
        }
        let raw = NonNull::new(mr_ptr)
            .ok_or_else(|| io::Error::other("ibv_reg_mr returned NULL"))?;
        Ok(MemoryRegion {
            raw,
            addr: addr as usize,
            length,
            lkey,
            rkey,
            _pd: Arc::clone(self),
        })
    }
}

#[cfg(feature = "native")]
impl Drop for ProtectionDomain {
    fn drop(&mut self) {
        // SAFETY: all `MemoryRegion`s hold `Arc<ProtectionDomain>` and have
        // dropped before this runs; `self.ctx` drops after this method returns.
        let _ = unsafe { raw::ntcp_mlx5_dealloc_pd(self.raw.as_ptr()) };
    }
}

/// Owned `ibv_mr` exposing DMA `lkey` / `rkey`.
#[cfg(feature = "native")]
pub struct MemoryRegion {
    raw: NonNull<c_void>,
    addr: usize,
    length: usize,
    lkey: u32,
    rkey: u32,
    _pd: Arc<ProtectionDomain>,
}

#[cfg(feature = "native")]
// SAFETY: `ibv_mr` exposes immutable metadata (`lkey`/`rkey`/`addr`/`length`)
// and `ibv_dereg_mr` may be called from any thread while the parent PD is alive.
unsafe impl Send for MemoryRegion {}
#[cfg(feature = "native")]
// SAFETY: as above; shared references only read immutable metadata.
unsafe impl Sync for MemoryRegion {}

#[cfg(feature = "native")]
impl std::fmt::Debug for MemoryRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryRegion")
            .field("addr", &format_args!("{:#x}", self.addr))
            .field("length", &self.length)
            .field("lkey", &format_args!("{:#x}", self.lkey))
            .field("rkey", &format_args!("{:#x}", self.rkey))
            .finish()
    }
}

#[cfg(feature = "native")]
impl MemoryRegion {
    #[inline]
    pub const fn lkey(&self) -> u32 {
        self.lkey
    }

    #[inline]
    pub const fn rkey(&self) -> u32 {
        self.rkey
    }

    #[inline]
    pub const fn addr(&self) -> usize {
        self.addr
    }

    #[inline]
    pub const fn length(&self) -> usize {
        self.length
    }
}

#[cfg(feature = "native")]
impl Drop for MemoryRegion {
    fn drop(&mut self) {
        // SAFETY: registered MR destroyed once while `_pd` (and its `DevxContext`)
        // is still alive; `_pd` drops after `Drop::drop` finishes.
        let _ = unsafe { raw::ntcp_mlx5_dereg_mr(self.raw.as_ptr()) };
    }
}

/// Owned `mlx5dv_devx_umem` exposing its hardware `umem_id`.
#[cfg(feature = "native")]
pub struct DevxUmem {
    raw: NonNull<c_void>,
    umem_id: u32,
    addr: usize,
    size: usize,
    _ctx: Arc<DevxContext>,
}

#[cfg(feature = "native")]
// SAFETY: `mlx5dv_devx_umem` exposes only immutable metadata (`umem_id`,
// `addr`, `size`) and `mlx5dv_devx_umem_dereg` is thread-safe on the parent
// context.
unsafe impl Send for DevxUmem {}
#[cfg(feature = "native")]
// SAFETY: as above; shared references only read immutable fields.
unsafe impl Sync for DevxUmem {}

#[cfg(feature = "native")]
impl std::fmt::Debug for DevxUmem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevxUmem")
            .field("umem_id", &self.umem_id)
            .field("addr", &format_args!("{:#x}", self.addr))
            .field("size", &self.size)
            .finish()
    }
}

#[cfg(feature = "native")]
impl DevxUmem {
    #[inline]
    pub const fn umem_id(&self) -> u32 {
        self.umem_id
    }

    #[inline]
    pub const fn addr(&self) -> usize {
        self.addr
    }

    #[inline]
    pub const fn size(&self) -> usize {
        self.size
    }
}

#[cfg(feature = "native")]
impl Drop for DevxUmem {
    fn drop(&mut self) {
        // SAFETY: UMEM deregistered once before `_ctx` drops.
        let _ = unsafe { raw::ntcp_mlx5_umem_dereg(self.raw.as_ptr()) };
    }
}

/// Owned `mlx5dv_devx_uar` exposing its BlueFlame / doorbell MMIO addresses,
/// `page_id`, and mapping mode.
#[cfg(feature = "native")]
pub struct DevxUar {
    raw: NonNull<c_void>,
    reg_addr: NonNull<c_void>,
    base_addr: NonNull<c_void>,
    page_id: u32,
    kind: UarKind,
    _ctx: Arc<DevxContext>,
}

#[cfg(feature = "native")]
// SAFETY: A `DevxUar` may be allocated on a control thread and moved to a
// worker queue thread; `mlx5dv_devx_free_uar` may run on any thread while
// `_ctx` is alive.
unsafe impl Send for DevxUar {}
#[cfg(feature = "native")]
// SAFETY: Shared references only read immutable address/page metadata. Actual
// MMIO writes to `reg_addr`/`base_addr` are `unsafe` operations whose
// thread-exclusivity (one worker per UAR, or external synchronization) is the
// caller's responsibility.
unsafe impl Sync for DevxUar {}

#[cfg(feature = "native")]
impl std::fmt::Debug for DevxUar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevxUar")
            .field("page_id", &self.page_id)
            .field("kind", &self.kind)
            .field("reg_addr", &self.reg_addr)
            .field("base_addr", &self.base_addr)
            .finish()
    }
}

#[cfg(feature = "native")]
impl DevxUar {
    /// Mapped BlueFlame / SQ doorbell register pointer (`uar->reg_addr`).
    #[inline]
    pub fn reg_addr(&self) -> *mut u8 {
        self.reg_addr.as_ptr().cast::<u8>()
    }

    /// Base virtual address of the mapped UAR MMIO page (`uar->base_addr`).
    /// CQ doorbells sit at `base_addr + 0x20` (`MLX5_CQ_DOORBELL`).
    #[inline]
    pub fn base_addr(&self) -> *mut u8 {
        self.base_addr.as_ptr().cast::<u8>()
    }

    /// Hardware UAR page index (`uar->page_id`) passed to PRM CQ/SQ creation.
    #[inline]
    pub const fn page_id(&self) -> u32 {
        self.page_id
    }

    /// Actual mapping mode granted by `libmlx5`.
    #[inline]
    pub const fn kind(&self) -> UarKind {
        self.kind
    }

    /// True if this UAR uses Write-Combining BlueFlame mapping.
    #[inline]
    pub const fn is_write_combining(&self) -> bool {
        self.kind.is_write_combining()
    }
}

#[cfg(feature = "native")]
impl Drop for DevxUar {
    fn drop(&mut self) {
        // SAFETY: UAR freed once before `_ctx` drops.
        unsafe { raw::ntcp_mlx5_free_uar(self.raw.as_ptr()) };
    }
}

/// Owned `mlx5dv_devx_obj` (CQ, RQ, SQ, RQT, TIR, TIS, transport domain, etc.).
#[cfg(feature = "native")]
pub struct DevxObject {
    raw: NonNull<c_void>,
    _ctx: Arc<DevxContext>,
}

#[cfg(feature = "native")]
// SAFETY: `mlx5dv_devx_obj` wraps an immutable kernel uverbs handle whose
// query/modify/destroy ioctls are serialized in the kernel `mlx5_ib` driver;
// destruction runs once before `_ctx` drops.
unsafe impl Send for DevxObject {}
#[cfg(feature = "native")]
// SAFETY: as above; all operations on `&DevxObject` invoke thread-safe kernel
// DevX ioctls or read-only `mlx5dv_init_obj`.
unsafe impl Sync for DevxObject {}

#[cfg(feature = "native")]
impl std::fmt::Debug for DevxObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevxObject").field("raw", &self.raw).finish()
    }
}

#[cfg(feature = "native")]
impl DevxObject {
    #[inline]
    pub(crate) fn as_raw(&self) -> *mut c_void {
        self.raw.as_ptr()
    }

    /// Modify this DevX hardware object (`mlx5dv_devx_obj_modify`).
    pub fn modify(&self, cmd_in: &[u8], cmd_out: &mut [u8]) -> io::Result<()> {
        if cmd_in.is_empty() || cmd_out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DevX object modify buffers must be non-empty",
            ));
        }
        // SAFETY: `self.raw` is live; slices are valid for the synchronous ioctl.
        let rc = unsafe {
            raw::ntcp_mlx5_devx_obj_modify(
                self.raw.as_ptr(),
                cmd_in.as_ptr().cast::<c_void>(),
                cmd_in.len(),
                cmd_out.as_mut_ptr().cast::<c_void>(),
                cmd_out.len(),
            )
        };
        if rc < 0 {
            return Err(devx_cmd_error("mlx5dv_devx_obj_modify", rc, cmd_out));
        }
        Ok(())
    }

    /// Query this DevX hardware object (`mlx5dv_devx_obj_query`).
    pub fn query(&self, cmd_in: &[u8], cmd_out: &mut [u8]) -> io::Result<()> {
        if cmd_in.is_empty() || cmd_out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DevX object query buffers must be non-empty",
            ));
        }
        // SAFETY: `self.raw` is live; slices are valid for the synchronous ioctl.
        let rc = unsafe {
            raw::ntcp_mlx5_devx_obj_query(
                self.raw.as_ptr(),
                cmd_in.as_ptr().cast::<c_void>(),
                cmd_in.len(),
                cmd_out.as_mut_ptr().cast::<c_void>(),
                cmd_out.len(),
            )
        };
        if rc < 0 {
            return Err(devx_cmd_error("mlx5dv_devx_obj_query", rc, cmd_out));
        }
        Ok(())
    }

    /// Query the underlying kernel uverbs object handle via `mlx5dv_init_obj`.
    pub fn uverbs_handle(&self) -> io::Result<u32> {
        let mut handle = 0u32;
        // SAFETY: `self.raw` is live; `handle` is writable.
        let rc = unsafe { raw::ntcp_mlx5_devx_obj_handle(self.raw.as_ptr(), &mut handle) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_init_obj(DEVX)", rc));
        }
        Ok(handle)
    }
}

#[cfg(feature = "native")]
impl Drop for DevxObject {
    fn drop(&mut self) {
        // SAFETY: DevX object destroyed once before `_ctx` drops.
        let _ = unsafe { raw::ntcp_mlx5_devx_obj_destroy(self.raw.as_ptr()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mr_access_flags_combine() {
        let mut flags = MrAccessFlags::LOCAL_WRITE;
        flags |= MrAccessFlags::RELAXED_ORDERING;
        assert_eq!(flags, MrAccessFlags::DEFAULT_DMA);
        assert!(flags.contains(MrAccessFlags::LOCAL_WRITE));
        assert!(flags.contains(MrAccessFlags::RELAXED_ORDERING));
        assert!(!flags.contains(MrAccessFlags::HUGETLB));
    }

    #[test]
    fn hca_timer_mmio_decodes_big_endian_pair() {
        let regs = [0x0123_4567u32.to_be(), 0x89ab_cdefu32.to_be()];
        let ptr = NonNull::new(regs.as_ptr().cast_mut()).unwrap();
        let clock = HcaClockInfo {
            freq_khz: 1_000_000,
            timestamp_mask: (1u64 << 48) - 1,
            hca_core_clock_ptr: Some(ptr),
            max_clock_info_update_nsec: 1_000_000_000,
            real_time_ts: false,
        };
        assert_eq!(clock.freq_hz(), 1_000_000_000);
        // SAFETY: `regs` lives on the stack for the duration of this call.
        assert_eq!(unsafe { clock.read_mmio_clock() }, Some(0x0123_4567_89ab_cdef));
    }

    #[test]
    fn kernel_clock_info_converts_forward_and_backward_deltas() {
        // 1 GHz clock: mult = 1 << 20, shift = 20 => 1 ns per cycle.
        let ci = KernelClockInfo {
            nsec: 10_000,
            last_cycles: 1_000,
            frac: 0,
            mask: (1u64 << 48) - 1,
            mult: 1 << 20,
            shift: 20,
        };
        assert_eq!(ci.ts_to_ns(1_250), 10_250);
        assert_eq!(ci.ts_to_ns(750), 9_750);
        // Wrap-around across the 48-bit boundary:
        let wrap = KernelClockInfo {
            last_cycles: (1u64 << 48) - 10,
            ..ci
        };
        assert_eq!(wrap.ts_to_ns(5), 10_015);
    }

    #[test]
    fn errno_maps_unsupported_cleanly() {
        assert_eq!(
            errno_to_io_error("op", -libc::EOPNOTSUPP).kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            errno_to_io_error("op", -libc::ENOSYS).kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            errno_to_io_error("op", -libc::EINVAL).kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn wrappers_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<HcaClockInfo>();
        assert_send_sync::<KernelClockInfo>();
        assert_send_sync::<DeviceCaps>();
        #[cfg(feature = "native")]
        {
            assert_send_sync::<DevxContext>();
            assert_send_sync::<ProtectionDomain>();
            assert_send_sync::<MemoryRegion>();
            assert_send_sync::<DevxUmem>();
            assert_send_sync::<DevxUar>();
            assert_send_sync::<DevxObject>();
        }
    }
}
