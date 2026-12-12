//! Safe Rust `mlx5dv_dr` NIC_RX flow steering manager and pure-Rust ConnectX
//! `fte_match_param` (`outer_headers`) match-parameter builders.
//!
//! Safety and isolation model:
//! - [`DrSteeringConfig::default()`] sets `isolate: true`. In isolated mode,
//!   ONLY traffic explicitly matched by a caller-installed rule hits our DevX
//!   TIR queues; all other packets (SSH, management, multicast, IPv6, other
//!   local IPs, unmatched ports) pass untouched to the Linux kernel `mlx5e`
//!   driver.
//! - When software steering (`level = 1` DR table) is supported, isolated mode
//!   installs a lowest-priority `DEFAULT_MISS` rule in the SW table and lazy,
//!   refcounted per-destination IPv4 (and ARP) jump rules in the root table
//!   (`level = 0`). Unmatched packets for unrelated IPs never even leave the
//!   root table, and unmatched ports for a steered IP fall through `DEFAULT_MISS`
//!   back to the kernel.
//! - When software steering is unavailable (e.g., restricted VF), the manager
//!   falls back transparently to kernel-managed root-table (`level = 0`) rules
//!   with identical priority ordering and isolation semantics.
//! - Priority order (strict, lower numeric priority wins):
//!   1. [`PRIO_FLOW_MARK`] (`0`): 4-tuple IPv4/TCP exact `FLOW_TAG` mark rules
//!   2. [`PRIO_TCP_PORT`] (`1`): `steer_tcp_port` (IPv4 dst + masked TCP dport)
//!   3. [`PRIO_IPV4`] (`2`): `steer_ipv4` / `steer_ipv4_rss` / `steer_arp`
//!   4. [`PRIO_CATCH_ALL`] (`3`): catch-all default TIR (`isolate: false` only)
//!   5. [`PRIO_DEFAULT_MISS`] (`4`): SW-table fallback to kernel (`isolate: true` only)

use std::{
    io,
    net::Ipv4Addr,
    ops::{BitOr, BitOrAssign},
};

#[cfg(feature = "native")]
use std::{
    collections::HashMap,
    ffi::c_void,
    ptr::NonNull,
    sync::{Arc, Mutex},
};

#[cfg(feature = "native")]
use crate::ffi::{DevxContext, DevxObject, errno_to_io_error, raw};

/// Size in bytes of `struct mlx5_ifc_fte_match_set_lyr_2_4_bits` (`outer_headers`).
pub const OUTER_HEADERS_LEN: usize = 64;

/// Maximum `match_sz` accepted by rdma-core `mlx5dv_dr` (`sizeof(struct dr_match_param)`).
pub const DR_MAX_MATCH_SZ: usize = 448;

/// Match no criteria (empty catch-all matcher).
pub const MATCH_CRITERIA_NONE: u8 = 0;

/// Match `outer_headers` (`MLX5_MATCH_OUTER_HEADERS`, bit 0).
pub const MATCH_CRITERIA_OUTER_HEADERS: u8 = 1 << 0;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Maximum valid 24-bit ConnectX hardware `FLOW_TAG` mark (`1..=0x00FF_FFFE`).
/// `0x00FF_FFFF` is ConnectX's hardware unmarked-packet sentinel (`MLX5_FLOW_MARK_DEFAULT`,
/// normalized to `0` by the CQE decoder) and is therefore rejected.
pub const MAX_FLOW_TAG: u32 = 0x00FF_FFFE;

/// Priority 0 (highest): dynamic 4-tuple IPv4/TCP `FLOW_TAG` mark rules.
pub const PRIO_FLOW_MARK: u16 = 0;
/// Priority 1: `steer_tcp_port` destination-IP + masked TCP destination-port rules.
pub const PRIO_TCP_PORT: u16 = 1;
/// Priority 2: `steer_ipv4` / `steer_ipv4_rss` / `steer_arp` rules.
pub const PRIO_IPV4: u16 = 2;
/// Priority 3: catch-all default TIR rule (`isolate: false` only).
pub const PRIO_CATCH_ALL: u16 = 3;
/// Priority 4: SW-table catch-all `DEFAULT_MISS` back to kernel (`isolate: true` only).
pub const PRIO_DEFAULT_MISS: u16 = 4;

// Byte offsets inside `struct mlx5_ifc_fte_match_set_lyr_2_4_bits` (ConnectX PRM).
const OFF_SMAC: usize = 0; // bytes 0..6 (smac_47_16 + smac_15_0)
const OFF_ETHERTYPE: usize = 6; // bytes 6..8
const OFF_DMAC: usize = 8; // bytes 8..14 (dmac_47_16 + dmac_15_0)
const OFF_IP_PROTOCOL: usize = 16; // byte 16
const OFF_IP_VERSION_BYTE: usize = 18; // byte 18, bits 4..1 (mask 0x1e)
const OFF_TCP_SPORT: usize = 20; // bytes 20..22
const OFF_TCP_DPORT: usize = 22; // bytes 22..24
const OFF_UDP_SPORT: usize = 28; // bytes 28..30
const OFF_UDP_DPORT: usize = 30; // bytes 30..32
const OFF_SRC_IPV4: usize = 44; // bytes 32..48 union, ipv4 at +12 => 44..48
const OFF_DST_IPV4: usize = 60; // bytes 48..64 union, ipv4 at +12 => 60..64

/// Flags for [`DrSteering::sync`] (`mlx5dv_dr_domain_sync`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrSyncFlags(u32);

impl DrSyncFlags {
    pub const SW: Self = Self(1 << 0);
    pub const HW: Self = Self(1 << 1);
    pub const MEM: Self = Self(1 << 2);
    pub const SW_HW: Self = Self(Self::SW.0 | Self::HW.0);

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl BitOr for DrSyncFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for DrSyncFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Validate a 24-bit ConnectX `FLOW_TAG` mark (`1..=0x00FF_FFFE`).
#[inline]
pub const fn validate_flow_mark(mark: u32) -> Option<u32> {
    if mark >= 1 && mark <= MAX_FLOW_TAG {
        Some(mark)
    } else {
        None
    }
}

/// Pure-Rust builder for ConnectX `fte_match_param` (`outer_headers`) mask and
/// value buffers passed to `mlx5dv_dr_matcher_create` and `mlx5dv_dr_rule_create`.
///
/// Layout follows `struct mlx5_ifc_fte_match_set_lyr_2_4_bits` (64 bytes,
/// big-endian network field order).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrMatchSpec {
    pub criteria_enable: u8,
    pub mask: [u8; OUTER_HEADERS_LEN],
    pub value: [u8; OUTER_HEADERS_LEN],
}

impl DrMatchSpec {
    /// Empty catch-all match specification (`match_criteria_enable = 0`).
    #[inline]
    pub const fn catch_all() -> Self {
        Self {
            criteria_enable: MATCH_CRITERIA_NONE,
            mask: [0u8; OUTER_HEADERS_LEN],
            value: [0u8; OUTER_HEADERS_LEN],
        }
    }

    /// Match all IPv4 packets addressed to `dst`.
    pub fn ipv4_dst(dst: Ipv4Addr) -> Self {
        let mut spec = Self::catch_all();
        spec.set_ethertype(ETHERTYPE_IPV4, u16::MAX);
        spec.set_ip_version(4, 4);
        spec.set_dst_ipv4(dst, Ipv4Addr::BROADCAST);
        spec
    }

    /// Match all Ethernet ARP frames (`ethertype == 0x0806`).
    pub fn arp() -> Self {
        let mut spec = Self::catch_all();
        spec.set_ethertype(ETHERTYPE_ARP, u16::MAX);
        spec
    }

    /// Match IPv4 TCP packets addressed to `dst` whose destination port masked
    /// with `mask` equals `port`.
    ///
    /// Rejects `port` with bits set outside `mask` (`InvalidInput`), matching
    /// `ntcp-io-dpdk`'s `Port::steer_tcp_port` contract.
    pub fn tcp_dst_port(dst: Ipv4Addr, port: u16, mask: u16) -> io::Result<Self> {
        if (port & !mask) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tcp port has bits outside its mask",
            ));
        }
        let mut spec = Self::ipv4_dst(dst);
        spec.set_ip_protocol(IPPROTO_TCP, u8::MAX);
        if mask != 0 {
            spec.set_tcp_dport(port, mask);
        }
        Ok(spec)
    }

    /// Match an exact IPv4 TCP 4-tuple `(src_ip, src_port) -> (dst_ip, dst_port)`.
    pub fn tcp_4tuple(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Self {
        let mut spec = Self::ipv4_dst(dst_ip);
        spec.set_ip_protocol(IPPROTO_TCP, u8::MAX);
        spec.set_src_ipv4(src_ip, Ipv4Addr::BROADCAST);
        spec.set_tcp_sport(src_port, u16::MAX);
        spec.set_tcp_dport(dst_port, u16::MAX);
        spec
    }

    /// Match ingress IPv4 TCP packets from `(remote_ip, remote_port)` to
    /// `(local_ip, local_port)` for `PacketIo::install_fast_path_flow_mark`.
    #[inline]
    pub fn fast_path_flow_mark(
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
    ) -> Self {
        Self::tcp_4tuple(remote_ip, local_ip, remote_port, local_port)
    }

    /// Set outer source MAC match (`smac_47_16` + `smac_15_0`, bytes 0..6).
    pub fn set_smac(&mut self, mac: [u8; 6], mask: [u8; 6]) {
        self.write_masked_bytes(OFF_SMAC, &mac, &mask);
    }

    /// Set outer destination MAC match (`dmac_47_16` + `dmac_15_0`, bytes 8..14).
    pub fn set_dmac(&mut self, mac: [u8; 6], mask: [u8; 6]) {
        self.write_masked_bytes(OFF_DMAC, &mac, &mask);
    }

    /// Set outer innermost EtherType match (bytes 6..8, big-endian).
    pub fn set_ethertype(&mut self, ethertype: u16, mask: u16) {
        self.write_masked_u16(OFF_ETHERTYPE, ethertype, mask);
    }

    /// Set outer IP protocol match (byte 16).
    pub fn set_ip_protocol(&mut self, proto: u8, mask: u8) {
        self.write_masked_bytes(OFF_IP_PROTOCOL, &[proto], &[mask]);
    }

    /// Set outer IP version nibble (4 for IPv4, 6 for IPv6) at byte 18 bits 4..1.
    pub fn set_ip_version(&mut self, version: u8, mask: u8) {
        let m = (mask & 0x0f) << 1;
        let v = ((version & 0x0f) << 1) & m;
        self.mask[OFF_IP_VERSION_BYTE] = (self.mask[OFF_IP_VERSION_BYTE] & !0x1e) | m;
        self.value[OFF_IP_VERSION_BYTE] = (self.value[OFF_IP_VERSION_BYTE] & !0x1e) | v;
        if m != 0 {
            self.criteria_enable |= MATCH_CRITERIA_OUTER_HEADERS;
        }
    }

    /// Set outer TCP source port match (bytes 20..22, big-endian).
    pub fn set_tcp_sport(&mut self, port: u16, mask: u16) {
        self.write_masked_u16(OFF_TCP_SPORT, port, mask);
    }

    /// Set outer TCP destination port match (bytes 22..24, big-endian).
    pub fn set_tcp_dport(&mut self, port: u16, mask: u16) {
        self.write_masked_u16(OFF_TCP_DPORT, port, mask);
    }

    /// Set outer UDP source port match (bytes 28..30, big-endian).
    pub fn set_udp_sport(&mut self, port: u16, mask: u16) {
        self.write_masked_u16(OFF_UDP_SPORT, port, mask);
    }

    /// Set outer UDP destination port match (bytes 30..32, big-endian).
    pub fn set_udp_dport(&mut self, port: u16, mask: u16) {
        self.write_masked_u16(OFF_UDP_DPORT, port, mask);
    }

    /// Set outer IPv4 source address match (bytes 44..48, network order).
    pub fn set_src_ipv4(&mut self, ip: Ipv4Addr, mask: Ipv4Addr) {
        self.write_masked_bytes(OFF_SRC_IPV4, &ip.octets(), &mask.octets());
    }

    /// Set outer IPv4 destination address match (bytes 60..64, network order).
    pub fn set_dst_ipv4(&mut self, ip: Ipv4Addr, mask: Ipv4Addr) {
        self.write_masked_bytes(OFF_DST_IPV4, &ip.octets(), &mask.octets());
    }

    /// Verify ConnectX DR invariants:
    /// - Every bit set in `value` must also be set in `mask`.
    /// - If `criteria_enable == 0`, both `mask` and `value` must be all zeros.
    pub fn validate(&self) -> io::Result<()> {
        if self.criteria_enable == MATCH_CRITERIA_NONE {
            if self.mask.iter().any(|&b| b != 0) || self.value.iter().any(|&b| b != 0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "non-zero match mask or value with criteria_enable == 0",
                ));
            }
            return Ok(());
        }
        for i in 0..OUTER_HEADERS_LEN {
            if (self.value[i] & !self.mask[i]) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("match value has unmasked bits at outer_headers byte {i}"),
                ));
            }
        }
        Ok(())
    }

    fn write_masked_u16(&mut self, offset: usize, val: u16, mask: u16) {
        let v = (val & mask).to_be_bytes();
        let m = mask.to_be_bytes();
        self.write_masked_bytes(offset, &v, &m);
    }

    fn write_masked_bytes(&mut self, offset: usize, val: &[u8], mask: &[u8]) {
        debug_assert_eq!(val.len(), mask.len());
        let mut any_mask = false;
        for i in 0..val.len() {
            let m = mask[i];
            self.mask[offset + i] = m;
            self.value[offset + i] = val[i] & m;
            if m != 0 {
                any_mask = true;
            }
        }
        if any_mask {
            self.criteria_enable |= MATCH_CRITERIA_OUTER_HEADERS;
        }
    }
}

/// Configuration for [`DrSteering`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrSteeringConfig {
    /// When `true` (the safe default), ONLY traffic matched by explicit rules
    /// hits our queues; everything else passes untouched to Linux kernel `mlx5e`.
    /// Set `false` ONLY on dedicated non-management ports where a catch-all
    /// destination TIR should receive all unmatched traffic.
    pub isolate: bool,
    /// Optional `log2(rules)` capacity hint passed to `mlx5dv_dr_matcher_set_layout`
    /// for the resizable 4-tuple `FLOW_TAG` matcher.
    pub flow_mark_log_hint: Option<u32>,
}

impl Default for DrSteeringConfig {
    fn default() -> Self {
        Self {
            isolate: true,
            flow_mark_log_hint: None,
        }
    }
}

// ============================================================================
// Live `mlx5dv_dr` hardware steering (`feature = "native"`)
// ============================================================================

#[cfg(feature = "native")]
const DR_LAYOUT_RESIZABLE: u32 = 1 << 0;
#[cfg(feature = "native")]
const DR_LAYOUT_NUM_RULE: u32 = 1 << 1;

#[cfg(feature = "native")]
struct DrDomain {
    raw: NonNull<c_void>,
    _ctx: Arc<DevxContext>,
}

#[cfg(feature = "native")]
// SAFETY: `mlx5dv_dr_domain` operations are serialized by `DrSteering`'s mutex;
// teardown runs only after all tables/matchers/rules drop.
unsafe impl Send for DrDomain {}
#[cfg(feature = "native")]
// SAFETY: as above.
unsafe impl Sync for DrDomain {}

#[cfg(feature = "native")]
impl DrDomain {
    fn new_nic_rx(ctx: &Arc<DevxContext>) -> io::Result<Arc<Self>> {
        let mut domain_ptr = std::ptr::null_mut();
        // SAFETY: `ctx.as_raw()` is a live DevX `ibv_context`.
        let rc = unsafe { raw::ntcp_mlx5_dr_domain_create_nic_rx(ctx.as_raw(), &mut domain_ptr) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_dr_domain_create(NIC_RX)", rc));
        }
        let raw = NonNull::new(domain_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_dr_domain_create returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _ctx: Arc::clone(ctx),
        }))
    }

    fn sync(&self, flags: DrSyncFlags) -> io::Result<()> {
        // SAFETY: `self.raw` is a live `mlx5dv_dr_domain`.
        let rc = unsafe { raw::ntcp_mlx5_dr_domain_sync(self.raw.as_ptr(), flags.bits()) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_dr_domain_sync", rc));
        }
        Ok(())
    }
}

#[cfg(feature = "native")]
impl Drop for DrDomain {
    fn drop(&mut self) {
        // SAFETY: all tables hold `Arc<DrDomain>` and have dropped before this.
        let _ = unsafe { raw::ntcp_mlx5_dr_domain_destroy(self.raw.as_ptr()) };
    }
}

#[cfg(feature = "native")]
struct DrTable {
    raw: NonNull<c_void>,
    _domain: Arc<DrDomain>,
}

#[cfg(feature = "native")]
// SAFETY: all access to DR tables is serialized by `DrSteering`'s mutex.
unsafe impl Send for DrTable {}
#[cfg(feature = "native")]
// SAFETY: as above.
unsafe impl Sync for DrTable {}

#[cfg(feature = "native")]
impl DrTable {
    fn new(domain: &Arc<DrDomain>, level: u32) -> io::Result<Arc<Self>> {
        let mut table_ptr = std::ptr::null_mut();
        // SAFETY: `domain.raw` is a live `mlx5dv_dr_domain`.
        let rc =
            unsafe { raw::ntcp_mlx5_dr_table_create(domain.raw.as_ptr(), level, &mut table_ptr) };
        if rc < 0 {
            return Err(errno_to_io_error(
                &format!("mlx5dv_dr_table_create(level={level})"),
                rc,
            ));
        }
        let raw = NonNull::new(table_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_dr_table_create returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _domain: Arc::clone(domain),
        }))
    }
}

#[cfg(feature = "native")]
impl Drop for DrTable {
    fn drop(&mut self) {
        // SAFETY: all matchers and dest-table actions hold `Arc<DrTable>` and
        // drop before this runs.
        let _ = unsafe { raw::ntcp_mlx5_dr_table_destroy(self.raw.as_ptr()) };
    }
}

#[cfg(feature = "native")]
struct DrMatcher {
    raw: NonNull<c_void>,
    _table: Arc<DrTable>,
}

#[cfg(feature = "native")]
// SAFETY: all access to DR matchers is serialized by `DrSteering`'s mutex.
unsafe impl Send for DrMatcher {}
#[cfg(feature = "native")]
// SAFETY: as above.
unsafe impl Sync for DrMatcher {}

#[cfg(feature = "native")]
impl DrMatcher {
    fn new(
        table: &Arc<DrTable>,
        priority: u16,
        criteria_enable: u8,
        mask: &[u8; OUTER_HEADERS_LEN],
    ) -> io::Result<Arc<Self>> {
        let mut matcher_ptr = std::ptr::null_mut();
        // SAFETY: `table.raw` is live; `mask` is 64 bytes (4-byte aligned length <= 448).
        let rc = unsafe {
            raw::ntcp_mlx5_dr_matcher_create(
                table.raw.as_ptr(),
                priority,
                criteria_enable,
                mask.as_ptr(),
                mask.len(),
                &mut matcher_ptr,
            )
        };
        if rc < 0 {
            return Err(errno_to_io_error(
                &format!("mlx5dv_dr_matcher_create(prio={priority})"),
                rc,
            ));
        }
        let raw = NonNull::new(matcher_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_dr_matcher_create returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _table: Arc::clone(table),
        }))
    }

    fn set_resizable_layout(&self, log_hint: Option<u32>) {
        let (flags, hint) = match log_hint {
            Some(h) => (DR_LAYOUT_RESIZABLE | DR_LAYOUT_NUM_RULE, h),
            None => (DR_LAYOUT_RESIZABLE, 0),
        };
        // Best-effort hint: ignore EOPNOTSUPP on root tables or older firmware.
        // SAFETY: `self.raw` is a live `mlx5dv_dr_matcher`.
        let _ = unsafe { raw::ntcp_mlx5_dr_matcher_set_layout(self.raw.as_ptr(), flags, hint) };
    }
}

#[cfg(feature = "native")]
impl Drop for DrMatcher {
    fn drop(&mut self) {
        // SAFETY: all rules referencing this matcher hold `Arc<DrMatcher>` and
        // drop before this runs.
        let _ = unsafe { raw::ntcp_mlx5_dr_matcher_destroy(self.raw.as_ptr()) };
    }
}

#[cfg(feature = "native")]
enum DrActionOwner {
    Tir { _obj: Arc<DevxObject> },
    Table { _table: Arc<DrTable> },
    None,
}

#[cfg(feature = "native")]
struct DrAction {
    raw: NonNull<c_void>,
    // Dropped AFTER `Drop::drop` destroys `raw`, guaranteeing the target TIR
    // or DR table outlives the action.
    _owner: DrActionOwner,
}

#[cfg(feature = "native")]
// SAFETY: `mlx5dv_dr_action` creation/destruction is serialized by `DrSteering`'s mutex.
unsafe impl Send for DrAction {}
#[cfg(feature = "native")]
// SAFETY: as above.
unsafe impl Sync for DrAction {}

#[cfg(feature = "native")]
impl DrAction {
    fn dest_devx_tir(tir: &Arc<DevxObject>) -> io::Result<Arc<Self>> {
        let mut action_ptr = std::ptr::null_mut();
        // SAFETY: `tir.as_raw()` is a live `mlx5dv_devx_obj` kept alive by `_owner`.
        let rc = unsafe {
            raw::ntcp_mlx5_dr_action_create_dest_devx_tir(tir.as_raw(), &mut action_ptr)
        };
        if rc < 0 {
            return Err(errno_to_io_error(
                "mlx5dv_dr_action_create_dest_devx_tir",
                rc,
            ));
        }
        let raw = NonNull::new(action_ptr)
            .ok_or_else(|| io::Error::other("dest_devx_tir action returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _owner: DrActionOwner::Tir {
                _obj: Arc::clone(tir),
            },
        }))
    }

    fn dest_table(table: &Arc<DrTable>) -> io::Result<Arc<Self>> {
        let mut action_ptr = std::ptr::null_mut();
        // SAFETY: `table.raw` is a live `mlx5dv_dr_table` kept alive by `_owner`.
        let rc = unsafe {
            raw::ntcp_mlx5_dr_action_create_dest_table(table.raw.as_ptr(), &mut action_ptr)
        };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_dr_action_create_dest_table", rc));
        }
        let raw = NonNull::new(action_ptr)
            .ok_or_else(|| io::Error::other("dest_table action returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _owner: DrActionOwner::Table {
                _table: Arc::clone(table),
            },
        }))
    }

    fn tag(tag_value: u32) -> io::Result<Arc<Self>> {
        let mut action_ptr = std::ptr::null_mut();
        // SAFETY: pure value parameter; `action_ptr` is writable.
        let rc = unsafe { raw::ntcp_mlx5_dr_action_create_tag(tag_value, &mut action_ptr) };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_dr_action_create_tag", rc));
        }
        let raw = NonNull::new(action_ptr)
            .ok_or_else(|| io::Error::other("tag action returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _owner: DrActionOwner::None,
        }))
    }

    fn default_miss() -> io::Result<Arc<Self>> {
        let mut action_ptr = std::ptr::null_mut();
        // SAFETY: `action_ptr` is writable.
        let rc = unsafe { raw::ntcp_mlx5_dr_action_create_default_miss(&mut action_ptr) };
        if rc < 0 {
            return Err(errno_to_io_error(
                "mlx5dv_dr_action_create_default_miss",
                rc,
            ));
        }
        let raw = NonNull::new(action_ptr)
            .ok_or_else(|| io::Error::other("default_miss action returned NULL"))?;
        Ok(Arc::new(Self {
            raw,
            _owner: DrActionOwner::None,
        }))
    }
}

#[cfg(feature = "native")]
impl Drop for DrAction {
    fn drop(&mut self) {
        // SAFETY: all rules using this action hold `Arc<DrAction>` and drop
        // first; `_owner` drops after this function returns.
        let _ = unsafe { raw::ntcp_mlx5_dr_action_destroy(self.raw.as_ptr()) };
    }
}

#[cfg(feature = "native")]
struct DrRule {
    raw: NonNull<c_void>,
    _actions: Vec<Arc<DrAction>>,
    _matcher: Arc<DrMatcher>,
}

#[cfg(feature = "native")]
// SAFETY: DR rule creation/destruction is serialized by `DrSteering`'s mutex.
unsafe impl Send for DrRule {}
#[cfg(feature = "native")]
// SAFETY: as above.
unsafe impl Sync for DrRule {}

#[cfg(feature = "native")]
impl DrRule {
    fn new(
        matcher: &Arc<DrMatcher>,
        value: &[u8; OUTER_HEADERS_LEN],
        actions: Vec<Arc<DrAction>>,
    ) -> io::Result<Self> {
        let raw_actions: Vec<*mut c_void> = actions.iter().map(|a| a.raw.as_ptr()).collect();
        let mut rule_ptr = std::ptr::null_mut();
        // SAFETY: `matcher.raw` and all `raw_actions` are live and kept alive
        // by `_matcher` and `_actions`; `value` is 64 bytes.
        let rc = unsafe {
            raw::ntcp_mlx5_dr_rule_create(
                matcher.raw.as_ptr(),
                value.as_ptr(),
                value.len(),
                raw_actions.as_ptr(),
                raw_actions.len(),
                &mut rule_ptr,
            )
        };
        if rc < 0 {
            return Err(errno_to_io_error("mlx5dv_dr_rule_create", rc));
        }
        let raw = NonNull::new(rule_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_dr_rule_create returned NULL"))?;
        Ok(Self {
            raw,
            _actions: actions,
            _matcher: Arc::clone(matcher),
        })
    }
}

#[cfg(feature = "native")]
impl Drop for DrRule {
    fn drop(&mut self) {
        // SAFETY: rule destroyed once before `_actions` and `_matcher` drop.
        let _ = unsafe { raw::ntcp_mlx5_dr_rule_destroy(self.raw.as_ptr()) };
    }
}

#[cfg(feature = "native")]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct MatcherKey {
    is_root: bool,
    priority: u16,
    criteria_enable: u8,
    mask: [u8; OUTER_HEADERS_LEN],
}

#[cfg(feature = "native")]
struct RefCountedRule {
    _rule: DrRule,
    refs: usize,
}

#[cfg(feature = "native")]
struct SharedArpRule {
    tir_key: usize,
    _rule: DrRule,
    refs: usize,
}

#[cfg(feature = "native")]
struct TirActionSlot {
    action: Arc<DrAction>,
    refs: usize,
}

#[cfg(feature = "native")]
struct FastPathMarkEntry {
    _rule: DrRule,
    local_ip: Ipv4Addr,
    tir_key: usize,
}

#[cfg(feature = "native")]
struct DrState {
    // Rules dropped first before matchers, actions, tables, and domain.
    fast_path_marks: HashMap<u64, FastPathMarkEntry>,
    arp_rule: Option<SharedArpRule>,
    root_ipv4_jumps: HashMap<Ipv4Addr, RefCountedRule>,
    root_arp_jump: Option<RefCountedRule>,
    // Ordered so `pop()` / reverse drop removes root-table catch-all jump
    // before SW-table catch-all / default-miss rules.
    base_rules: Vec<DrRule>,

    matchers: HashMap<MatcherKey, Arc<DrMatcher>>,
    tir_actions: HashMap<usize, TirActionSlot>,
    dest_sw_table_action: Option<Arc<DrAction>>,

    sw_table: Option<Arc<DrTable>>,
    root_table: Arc<DrTable>,
    domain: Arc<DrDomain>,

    isolate: bool,
    flow_mark_log_hint: Option<u32>,
    next_mark_handle: u64,
}

#[cfg(feature = "native")]
impl Drop for DrState {
    fn drop(&mut self) {
        // Destroy all rules in strict reverse dependency order before matchers,
        // actions, tables, and the domain.
        self.fast_path_marks.clear();
        self.arp_rule = None;
        self.root_ipv4_jumps.clear();
        self.root_arp_jump = None;
        while self.base_rules.pop().is_some() {}
        self.matchers.clear();
        self.tir_actions.clear();
        self.dest_sw_table_action = None;
        self.sw_table = None;
    }
}

#[cfg(feature = "native")]
impl DrState {
    fn is_sw_steering(&self) -> bool {
        self.sw_table.is_some()
    }

    fn active_table(&self) -> (bool, Arc<DrTable>) {
        match &self.sw_table {
            Some(sw) => (false, Arc::clone(sw)),
            None => (true, Arc::clone(&self.root_table)),
        }
    }

    fn get_or_create_matcher(
        &mut self,
        is_root: bool,
        table: &Arc<DrTable>,
        priority: u16,
        spec: &DrMatchSpec,
        resizable_hint: Option<Option<u32>>,
    ) -> io::Result<Arc<DrMatcher>> {
        let key = MatcherKey {
            is_root,
            priority,
            criteria_enable: spec.criteria_enable,
            mask: spec.mask,
        };
        if let Some(existing) = self.matchers.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let matcher = DrMatcher::new(table, priority, spec.criteria_enable, &spec.mask)?;
        if !is_root && let Some(hint) = resizable_hint {
            matcher.set_resizable_layout(hint);
        }
        self.matchers.insert(key, Arc::clone(&matcher));
        Ok(matcher)
    }

    fn acquire_tir_action(&mut self, tir: &Arc<DevxObject>) -> io::Result<(usize, Arc<DrAction>)> {
        let key = Arc::as_ptr(tir) as usize;
        if let Some(slot) = self.tir_actions.get_mut(&key) {
            slot.refs += 1;
            return Ok((key, Arc::clone(&slot.action)));
        }
        let action = DrAction::dest_devx_tir(tir)?;
        self.tir_actions.insert(
            key,
            TirActionSlot {
                action: Arc::clone(&action),
                refs: 1,
            },
        );
        Ok((key, action))
    }

    fn release_tir_action(&mut self, key: usize) {
        let remove = if let Some(slot) = self.tir_actions.get_mut(&key) {
            slot.refs = slot.refs.saturating_sub(1);
            slot.refs == 0
        } else {
            false
        };
        if remove {
            self.tir_actions.remove(&key);
        }
    }

    fn acquire_root_ipv4_jump(&mut self, dst: Ipv4Addr) -> io::Result<()> {
        if !self.isolate || self.sw_table.is_none() {
            return Ok(());
        }
        if let Some(entry) = self.root_ipv4_jumps.get_mut(&dst) {
            entry.refs += 1;
            return Ok(());
        }
        let dest_action = Arc::clone(
            self.dest_sw_table_action
                .as_ref()
                .expect("SW table has dest_table action"),
        );
        let root_table = Arc::clone(&self.root_table);
        let spec = DrMatchSpec::ipv4_dst(dst);
        let matcher = self.get_or_create_matcher(true, &root_table, 0, &spec, None)?;
        let rule = DrRule::new(&matcher, &spec.value, vec![dest_action])?;
        self.root_ipv4_jumps
            .insert(dst, RefCountedRule { _rule: rule, refs: 1 });
        Ok(())
    }

    fn release_root_ipv4_jump(&mut self, dst: Ipv4Addr) {
        if !self.isolate || self.sw_table.is_none() {
            return;
        }
        let remove = if let Some(entry) = self.root_ipv4_jumps.get_mut(&dst) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if remove {
            self.root_ipv4_jumps.remove(&dst);
        }
    }

    fn acquire_root_arp_jump(&mut self) -> io::Result<()> {
        if !self.isolate || self.sw_table.is_none() {
            return Ok(());
        }
        if let Some(entry) = self.root_arp_jump.as_mut() {
            entry.refs += 1;
            return Ok(());
        }
        let dest_action = Arc::clone(
            self.dest_sw_table_action
                .as_ref()
                .expect("SW table has dest_table action"),
        );
        let root_table = Arc::clone(&self.root_table);
        let spec = DrMatchSpec::arp();
        let matcher = self.get_or_create_matcher(true, &root_table, 0, &spec, None)?;
        let rule = DrRule::new(&matcher, &spec.value, vec![dest_action])?;
        self.root_arp_jump = Some(RefCountedRule { _rule: rule, refs: 1 });
        Ok(())
    }

    fn release_root_arp_jump(&mut self) {
        if !self.isolate || self.sw_table.is_none() {
            return;
        }
        let remove = if let Some(entry) = self.root_arp_jump.as_mut() {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if remove {
            self.root_arp_jump = None;
        }
    }

    fn acquire_shared_arp_rule(&mut self, dest_tir: &Arc<DevxObject>) -> io::Result<()> {
        let tir_key = Arc::as_ptr(dest_tir) as usize;
        if let Some(existing) = self.arp_rule.as_mut() {
            if existing.tir_key != tir_key {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "ARP steering rule already installed for a different TIR",
                ));
            }
            existing.refs += 1;
            return Ok(());
        }
        let spec = DrMatchSpec::arp();
        let (is_root, table) = self.active_table();
        let matcher = self.get_or_create_matcher(is_root, &table, PRIO_IPV4, &spec, None)?;
        let (key, action) = self.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![action]) {
            Ok(rule) => rule,
            Err(e) => {
                self.release_tir_action(key);
                return Err(e);
            }
        };
        if let Err(e) = self.acquire_root_arp_jump() {
            drop(rule);
            self.release_tir_action(key);
            return Err(e);
        }
        self.arp_rule = Some(SharedArpRule {
            tir_key: key,
            _rule: rule,
            refs: 1,
        });
        Ok(())
    }

    fn release_shared_arp_rule(&mut self) {
        let remove = if let Some(existing) = self.arp_rule.as_mut() {
            existing.refs = existing.refs.saturating_sub(1);
            existing.refs == 0
        } else {
            false
        };
        if remove && let Some(removed) = self.arp_rule.take() {
            self.release_root_arp_jump();
            drop(removed._rule);
            self.release_tir_action(removed.tir_key);
        }
    }

    fn sync_if_sw(&self, flags: DrSyncFlags) -> io::Result<()> {
        if self.sw_table.is_some() {
            self.domain.sync(flags)
        } else {
            Ok(())
        }
    }

    fn alloc_mark_handle(&mut self) -> u64 {
        loop {
            let h = self.next_mark_handle;
            self.next_mark_handle = self.next_mark_handle.wrapping_add(1);
            if self.next_mark_handle == 0 {
                self.next_mark_handle = 1;
            }
            if h != 0 && !self.fast_path_marks.contains_key(&h) {
                return h;
            }
        }
    }
}

#[cfg(feature = "native")]
struct DrSteeringInner {
    state: Mutex<DrState>,
    isolate: bool,
    sw_steering: bool,
}

/// Thread-safe `mlx5dv_dr` NIC_RX steering manager.
///
/// Cloning is cheap (shared `Arc`) and all steering mutations are safely
/// serialized across control and worker threads.
#[cfg(feature = "native")]
#[derive(Clone)]
pub struct DrSteering {
    inner: Arc<DrSteeringInner>,
}

#[cfg(feature = "native")]
impl std::fmt::Debug for DrSteering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrSteering")
            .field("isolate", &self.inner.isolate)
            .field("sw_steering", &self.inner.sw_steering)
            .finish()
    }
}

#[cfg(feature = "native")]
impl DrSteering {
    /// Create a steering manager in the safe default isolated mode
    /// (`isolate: true`). Only explicitly installed rules receive traffic.
    pub fn new_isolated(ctx: &Arc<DevxContext>) -> io::Result<Self> {
        Self::new(ctx, DrSteeringConfig::default(), None)
    }

    /// Create a `mlx5dv_dr` `NIC_RX` steering manager.
    ///
    /// - When `config.isolate == true`, `default_tir` must be `None`.
    /// - When `config.isolate == false`, `default_tir` must be `Some(tir)` to
    ///   receive unmatched traffic at [`PRIO_CATCH_ALL`].
    pub fn new(
        ctx: &Arc<DevxContext>,
        config: DrSteeringConfig,
        default_tir: Option<Arc<DevxObject>>,
    ) -> io::Result<Self> {
        match (config.isolate, &default_tir) {
            (true, Some(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "isolate: true must not install a catch-all default TIR",
                ));
            }
            (false, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "isolate: false requires a default catch-all TIR",
                ));
            }
            _ => {}
        }

        let domain = DrDomain::new_nic_rx(ctx)?;
        let root_table = DrTable::new(&domain, 0)?;

        // Attempt to initialize a level-1 userspace software steering table.
        // In isolated mode, we ONLY enable SW steering if `default_miss` can be
        // installed in `sw_table` so unmatched packets are guaranteed to return
        // to the kernel `mlx5e` driver rather than being dropped.
        let mut sw_table = None;
        let mut dest_sw_table_action = None;
        let mut base_rules = Vec::new();
        let mut matchers = HashMap::new();
        let mut tir_actions = HashMap::new();

        let catch_all = DrMatchSpec::catch_all();
        if let Ok(sw) = DrTable::new(&domain, 1)
            && let Ok(jump_act) = DrAction::dest_table(&sw)
        {
            if config.isolate {
                if let Ok(miss_act) = DrAction::default_miss()
                    && let Ok(miss_matcher) = DrMatcher::new(
                        &sw,
                        PRIO_DEFAULT_MISS,
                        catch_all.criteria_enable,
                        &catch_all.mask,
                    )
                    && let Ok(miss_rule) =
                        DrRule::new(&miss_matcher, &catch_all.value, vec![miss_act])
                {
                    matchers.insert(
                        MatcherKey {
                            is_root: false,
                            priority: PRIO_DEFAULT_MISS,
                            criteria_enable: catch_all.criteria_enable,
                            mask: catch_all.mask,
                        },
                        miss_matcher,
                    );
                    base_rules.push(miss_rule);
                    sw_table = Some(sw);
                    dest_sw_table_action = Some(jump_act);
                }
            } else {
                let default_tir_obj = default_tir.as_ref().expect("checked Some above");
                let tir_key = Arc::as_ptr(default_tir_obj) as usize;
                let tir_act = DrAction::dest_devx_tir(default_tir_obj)?;
                if let Ok(sw_matcher) = DrMatcher::new(
                    &sw,
                    PRIO_CATCH_ALL,
                    catch_all.criteria_enable,
                    &catch_all.mask,
                ) && let Ok(sw_rule) =
                    DrRule::new(&sw_matcher, &catch_all.value, vec![Arc::clone(&tir_act)])
                    && let Ok(root_matcher) = DrMatcher::new(
                        &root_table,
                        0,
                        catch_all.criteria_enable,
                        &catch_all.mask,
                    )
                    && let Ok(root_jump) = DrRule::new(
                        &root_matcher,
                        &catch_all.value,
                        vec![Arc::clone(&jump_act)],
                    )
                {
                    matchers.insert(
                        MatcherKey {
                            is_root: false,
                            priority: PRIO_CATCH_ALL,
                            criteria_enable: catch_all.criteria_enable,
                            mask: catch_all.mask,
                        },
                        sw_matcher,
                    );
                    matchers.insert(
                        MatcherKey {
                            is_root: true,
                            priority: 0,
                            criteria_enable: catch_all.criteria_enable,
                            mask: catch_all.mask,
                        },
                        root_matcher,
                    );
                    tir_actions.insert(
                        tir_key,
                        TirActionSlot {
                            action: tir_act,
                            refs: 1,
                        },
                    );
                    // Push SW rule first, then root jump so reverse teardown
                    // removes the root jump before the SW catch-all.
                    base_rules.push(sw_rule);
                    base_rules.push(root_jump);
                    sw_table = Some(sw);
                    dest_sw_table_action = Some(jump_act);
                }
            }
        }

        // Non-isolated fallback when level-1 SW steering is unavailable: install
        // the catch-all rule directly in the root table at `PRIO_CATCH_ALL`.
        if !config.isolate && sw_table.is_none() {
            let default_tir_obj = default_tir.as_ref().expect("checked Some above");
            let tir_key = Arc::as_ptr(default_tir_obj) as usize;
            let tir_act = DrAction::dest_devx_tir(default_tir_obj)?;
            let root_matcher = DrMatcher::new(
                &root_table,
                PRIO_CATCH_ALL,
                catch_all.criteria_enable,
                &catch_all.mask,
            )?;
            let root_rule =
                DrRule::new(&root_matcher, &catch_all.value, vec![Arc::clone(&tir_act)])?;
            matchers.insert(
                MatcherKey {
                    is_root: true,
                    priority: PRIO_CATCH_ALL,
                    criteria_enable: catch_all.criteria_enable,
                    mask: catch_all.mask,
                },
                root_matcher,
            );
            tir_actions.insert(
                tir_key,
                TirActionSlot {
                    action: tir_act,
                    refs: 1,
                },
            );
            base_rules.push(root_rule);
        }

        let sw_steering = sw_table.is_some();
        let state = DrState {
            fast_path_marks: HashMap::new(),
            arp_rule: None,
            root_ipv4_jumps: HashMap::new(),
            root_arp_jump: None,
            base_rules,
            matchers,
            tir_actions,
            dest_sw_table_action,
            sw_table,
            root_table,
            domain,
            isolate: config.isolate,
            flow_mark_log_hint: config.flow_mark_log_hint,
            next_mark_handle: 1,
        };
        if sw_steering {
            let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        }

        Ok(Self {
            inner: Arc::new(DrSteeringInner {
                state: Mutex::new(state),
                isolate: config.isolate,
                sw_steering,
            }),
        })
    }

    #[inline]
    pub fn is_isolated(&self) -> bool {
        self.inner.isolate
    }

    #[inline]
    pub fn is_sw_steering(&self) -> bool {
        self.inner.sw_steering
    }

    /// Synchronize SW steering updates / HW steering cache (`mlx5dv_dr_domain_sync`).
    /// No-op when running in root-table-only fallback mode.
    pub fn sync(&self, flags: DrSyncFlags) -> io::Result<()> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.sync_if_sw(flags)
    }

    /// Steer all IPv4 packets addressed to `dst` to `dest_tir` at [`PRIO_IPV4`].
    pub fn steer_ipv4(&self, dst: Ipv4Addr, dest_tir: &Arc<DevxObject>) -> io::Result<DrFlow> {
        let spec = DrMatchSpec::ipv4_dst(dst);
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (is_root, table) = state.active_table();
        let matcher = state.get_or_create_matcher(is_root, &table, PRIO_IPV4, &spec, None)?;
        let (tir_key, tir_act) = state.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => {
                state.release_tir_action(tir_key);
                return Err(e);
            }
        };
        if let Err(e) = state.acquire_root_ipv4_jump(dst) {
            drop(rule);
            state.release_tir_action(tir_key);
            return Err(e);
        }
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Ok(DrFlow {
            inner: Arc::clone(&self.inner),
            rules: vec![(rule, Some(dst), tir_key)],
            has_arp_ref: false,
        })
    }

    /// Steer all IPv4 packets addressed to `dst` to `rss_tir` (e.g., an RSS
    /// indirect TIR over an RQT) at [`PRIO_IPV4`], and optionally steer Ethernet
    /// ARP (`ethertype = 0x0806`) to `q0_tir_for_arp`.
    ///
    /// Multiple `steer_ipv4_rss` calls sharing the same `q0_tir_for_arp`
    /// refcount a single ARP rule so duplicate registrations do not collide
    /// with `EEXIST`.
    pub fn steer_ipv4_rss(
        &self,
        dst: Ipv4Addr,
        rss_tir: &Arc<DevxObject>,
        q0_tir_for_arp: Option<&Arc<DevxObject>>,
    ) -> io::Result<DrFlow> {
        let spec = DrMatchSpec::ipv4_dst(dst);
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (is_root, table) = state.active_table();
        let matcher = state.get_or_create_matcher(is_root, &table, PRIO_IPV4, &spec, None)?;
        let (tir_key, tir_act) = state.acquire_tir_action(rss_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => {
                state.release_tir_action(tir_key);
                return Err(e);
            }
        };
        if let Err(e) = state.acquire_root_ipv4_jump(dst) {
            drop(rule);
            state.release_tir_action(tir_key);
            return Err(e);
        }
        let mut has_arp_ref = false;
        if let Some(arp_tir) = q0_tir_for_arp {
            if let Err(e) = state.acquire_shared_arp_rule(arp_tir) {
                state.release_root_ipv4_jump(dst);
                drop(rule);
                state.release_tir_action(tir_key);
                return Err(e);
            }
            has_arp_ref = true;
        }
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Ok(DrFlow {
            inner: Arc::clone(&self.inner),
            rules: vec![(rule, Some(dst), tir_key)],
            has_arp_ref,
        })
    }

    /// Steer Ethernet ARP frames (`ethertype = 0x0806`) to `dest_tir` at
    /// [`PRIO_IPV4`].
    pub fn steer_arp(&self, dest_tir: &Arc<DevxObject>) -> io::Result<DrFlow> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.acquire_shared_arp_rule(dest_tir)?;
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Ok(DrFlow {
            inner: Arc::clone(&self.inner),
            rules: Vec::new(),
            has_arp_ref: true,
        })
    }

    /// Steer IPv4 TCP packets addressed to `dst` whose destination port masked
    /// with `mask` equals `port` to `dest_tir` at [`PRIO_TCP_PORT`] (ahead of
    /// `steer_ipv4` / `steer_ipv4_rss`, behind 4-tuple `FLOW_TAG` marks).
    pub fn steer_tcp_port(
        &self,
        dst: Ipv4Addr,
        port: u16,
        mask: u16,
        dest_tir: &Arc<DevxObject>,
    ) -> io::Result<DrFlow> {
        let spec = DrMatchSpec::tcp_dst_port(dst, port, mask)?;
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (is_root, table) = state.active_table();
        let matcher = state.get_or_create_matcher(is_root, &table, PRIO_TCP_PORT, &spec, None)?;
        let (tir_key, tir_act) = state.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => {
                state.release_tir_action(tir_key);
                return Err(e);
            }
        };
        if let Err(e) = state.acquire_root_ipv4_jump(dst) {
            drop(rule);
            state.release_tir_action(tir_key);
            return Err(e);
        }
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Ok(DrFlow {
            inner: Arc::clone(&self.inner),
            rules: vec![(rule, Some(dst), tir_key)],
            has_arp_ref: false,
        })
    }

    /// Install a high-priority ([`PRIO_FLOW_MARK`]) 4-tuple IPv4/TCP rule
    /// matching ingress packets from `(remote_ip, remote_port)` to
    /// `(local_ip, local_port)`, stamping hardware `FLOW_TAG == mark`
    /// (`1..=0x00FF_FFFE`; `0` and `0x00FF_FFFF` reserved) and steering directly
    /// to `dest_tir`.
    ///
    /// Returns an opaque nonzero handle for [`Self::remove_fast_path_flow_mark`],
    /// or `None` if `mark` is out of range or hardware steering cannot install
    /// the rule (callers fall back transparently to software demux).
    pub fn install_fast_path_flow_mark(
        &self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        mark: u32,
        dest_tir: &Arc<DevxObject>,
    ) -> Option<u64> {
        let mark = validate_flow_mark(mark)?;
        let spec = DrMatchSpec::fast_path_flow_mark(local_ip, remote_ip, local_port, remote_port);
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (is_root, table) = state.active_table();
        let hint = state.flow_mark_log_hint;
        let matcher = state
            .get_or_create_matcher(is_root, &table, PRIO_FLOW_MARK, &spec, Some(hint))
            .ok()?;
        let tag_act = DrAction::tag(mark).ok()?;
        let (tir_key, tir_act) = state.acquire_tir_action(dest_tir).ok()?;
        // Action order matters in mlx5dv_dr: non-terminating TAG precedes DEST.
        let rule = match DrRule::new(&matcher, &spec.value, vec![tag_act, tir_act]) {
            Ok(r) => r,
            Err(_) => {
                state.release_tir_action(tir_key);
                return None;
            }
        };
        if state.acquire_root_ipv4_jump(local_ip).is_err() {
            drop(rule);
            state.release_tir_action(tir_key);
            return None;
        }
        let handle = state.alloc_mark_handle();
        state.fast_path_marks.insert(
            handle,
            FastPathMarkEntry {
                _rule: rule,
                local_ip,
                tir_key,
            },
        );
        // Flush SW steering queue and invalidate the NIC steering cache so
        // flows that matched lower-priority PRIO_IPV4/PRIO_TCP_PORT entries
        // during handshake immediately see the new PRIO_FLOW_MARK rule.
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Some(handle)
    }

    /// Remove a 4-tuple `FLOW_TAG` mark rule previously installed by
    /// [`Self::install_fast_path_flow_mark`]. Returns `true` if the handle was
    /// active and removed.
    pub fn remove_fast_path_flow_mark(&self, handle: u64) -> bool {
        if handle == 0 {
            return false;
        }
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.fast_path_marks.remove(&handle) else {
            return false;
        };
        state.release_root_ipv4_jump(entry.local_ip);
        drop(entry._rule);
        state.release_tir_action(entry.tir_key);
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        true
    }

    /// Remove all active fast-path 4-tuple `FLOW_TAG` mark rules.
    pub fn clear_fast_path_flow_marks(&self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entries: Vec<FastPathMarkEntry> =
            state.fast_path_marks.drain().map(|(_, e)| e).collect();
        let had_entries = !entries.is_empty();
        for entry in entries {
            state.release_root_ipv4_jump(entry.local_ip);
            drop(entry._rule);
            state.release_tir_action(entry.tir_key);
        }
        if had_entries {
            let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        }
    }

    /// Number of currently installed fast-path 4-tuple `FLOW_TAG` mark rules.
    pub fn fast_path_flow_marks_len(&self) -> usize {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.fast_path_marks.len()
    }
}

/// RAII handle for steering rule(s) installed by [`DrSteering::steer_ipv4`],
/// [`DrSteering::steer_ipv4_rss`], [`DrSteering::steer_tcp_port`], or
/// [`DrSteering::steer_arp`]. Destroys its rules on drop before the port or
/// steering domain tears down.
#[cfg(feature = "native")]
pub struct DrFlow {
    inner: Arc<DrSteeringInner>,
    rules: Vec<(DrRule, Option<Ipv4Addr>, usize)>,
    has_arp_ref: bool,
}

#[cfg(feature = "native")]
impl std::fmt::Debug for DrFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrFlow")
            .field("rule_count", &self.rules.len())
            .field("has_arp_ref", &self.has_arp_ref)
            .finish()
    }
}

#[cfg(feature = "native")]
impl Drop for DrFlow {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.has_arp_ref {
            state.release_shared_arp_rule();
            self.has_arp_ref = false;
        }
        for (rule, jump_ip, tir_key) in self.rules.drain(..).rev() {
            if let Some(ip) = jump_ip {
                state.release_root_ipv4_jump(ip);
            }
            drop(rule);
            state.release_tir_action(tir_key);
        }
        if state.is_sw_steering() {
            let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_isolated_and_priorities_are_strictly_ordered() {
        let cfg = DrSteeringConfig::default();
        assert!(cfg.isolate);
        const {
            assert!(PRIO_FLOW_MARK < PRIO_TCP_PORT);
            assert!(PRIO_TCP_PORT < PRIO_IPV4);
            assert!(PRIO_IPV4 < PRIO_CATCH_ALL);
            assert!(PRIO_CATCH_ALL < PRIO_DEFAULT_MISS);
        }
    }

    #[test]
    fn catch_all_spec_is_empty_and_valid() {
        let spec = DrMatchSpec::catch_all();
        assert_eq!(spec.criteria_enable, MATCH_CRITERIA_NONE);
        assert_eq!(spec.mask, [0u8; OUTER_HEADERS_LEN]);
        assert_eq!(spec.value, [0u8; OUTER_HEADERS_LEN]);
        spec.validate().unwrap();
    }

    #[test]
    fn ipv4_dst_spec_matches_connectx_prm_bit_offsets() {
        let dst = Ipv4Addr::new(10, 20, 30, 40);
        let spec = DrMatchSpec::ipv4_dst(dst);
        spec.validate().unwrap();
        assert_eq!(spec.criteria_enable, MATCH_CRITERIA_OUTER_HEADERS);
        // ethertype at bytes 6..8 = 0x0800
        assert_eq!(&spec.mask[6..8], &[0xff, 0xff]);
        assert_eq!(&spec.value[6..8], &[0x08, 0x00]);
        // ip_version at byte 18, bits 4..1 => mask (4 << 1) = 0x08, value (4 << 1) = 0x08
        assert_eq!(spec.mask[18], 0x08);
        assert_eq!(spec.value[18], 0x08);
        // dst_ipv4 at bytes 60..64 (outer_headers bytes 48..60 reserved zero)
        assert_eq!(&spec.mask[48..60], &[0u8; 12]);
        assert_eq!(&spec.mask[60..64], &[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(&spec.value[60..64], &[10, 20, 30, 40]);
        // src_ipv4 and L4 fields remain unmasked
        assert_eq!(&spec.mask[16..18], &[0, 0]);
        assert_eq!(&spec.mask[20..24], &[0, 0, 0, 0]);
        assert_eq!(&spec.mask[44..48], &[0, 0, 0, 0]);
    }

    #[test]
    fn arp_spec_matches_ethertype_0806_only() {
        let spec = DrMatchSpec::arp();
        spec.validate().unwrap();
        assert_eq!(spec.criteria_enable, MATCH_CRITERIA_OUTER_HEADERS);
        assert_eq!(&spec.mask[6..8], &[0xff, 0xff]);
        assert_eq!(&spec.value[6..8], &[0x08, 0x06]);
        assert!(spec.mask[..6].iter().all(|&b| b == 0));
        assert!(spec.mask[8..].iter().all(|&b| b == 0));
    }

    #[test]
    fn tcp_dst_port_handles_full_and_partial_masks_and_rejects_unmasked_bits() {
        let dst = Ipv4Addr::new(192, 168, 1, 9);
        // Partial mask: match ports 8000..=8003 (0x1f40 & 0xfffc)
        let spec = DrMatchSpec::tcp_dst_port(dst, 0x1f40, 0xfffc).unwrap();
        spec.validate().unwrap();
        assert_eq!(spec.mask[16], 0xff);
        assert_eq!(spec.value[16], IPPROTO_TCP);
        assert_eq!(&spec.mask[22..24], &0xfffcu16.to_be_bytes());
        assert_eq!(&spec.value[22..24], &0x1f40u16.to_be_bytes());
        assert_eq!(&spec.mask[20..22], &[0, 0]);

        // Mask 0 matches all TCP to dst without setting tcp_dport mask
        let all_tcp = DrMatchSpec::tcp_dst_port(dst, 0, 0).unwrap();
        all_tcp.validate().unwrap();
        assert_eq!(&all_tcp.mask[22..24], &[0, 0]);

        // Unmasked bits in `port` are rejected with InvalidInput
        let err = DrMatchSpec::tcp_dst_port(dst, 0x1f41, 0xfffc).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn fast_path_flow_mark_encodes_ingress_4tuple_direction_and_validates_tag() {
        let local_ip = Ipv4Addr::new(10, 0, 0, 2);
        let remote_ip = Ipv4Addr::new(10, 0, 0, 1);
        let spec = DrMatchSpec::fast_path_flow_mark(local_ip, remote_ip, 8080, 54321);
        spec.validate().unwrap();
        assert_eq!(spec.criteria_enable, MATCH_CRITERIA_OUTER_HEADERS);
        assert_eq!(spec.value[16], IPPROTO_TCP);
        assert_eq!(spec.mask[16], 0xff);
        // Incoming packet: src == remote, dst == local
        assert_eq!(&spec.value[44..48], &[10, 0, 0, 1]);
        assert_eq!(&spec.mask[44..48], &[0xff; 4]);
        assert_eq!(&spec.value[60..64], &[10, 0, 0, 2]);
        assert_eq!(&spec.mask[60..64], &[0xff; 4]);
        assert_eq!(&spec.value[20..22], &54321u16.to_be_bytes());
        assert_eq!(&spec.mask[20..22], &[0xff, 0xff]);
        assert_eq!(&spec.value[22..24], &8080u16.to_be_bytes());
        assert_eq!(&spec.mask[22..24], &[0xff, 0xff]);

        // 24-bit FLOW_TAG validation
        assert_eq!(validate_flow_mark(0), None);
        assert_eq!(validate_flow_mark(1), Some(1));
        assert_eq!(validate_flow_mark(MAX_FLOW_TAG), Some(MAX_FLOW_TAG));
        assert_eq!(validate_flow_mark(MAX_FLOW_TAG + 1), None);
    }

    #[test]
    fn l2_mac_and_udp_setters_place_fields_at_exact_prm_offsets() {
        let mut spec = DrMatchSpec::catch_all();
        spec.set_smac([0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4], [0xff; 6]);
        spec.set_dmac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff], [0xff; 6]);
        spec.set_udp_sport(1234, 0xffff);
        spec.set_udp_dport(5678, 0xffff);
        spec.validate().unwrap();
        assert_eq!(&spec.value[0..6], &[0x04, 0x3f, 0x72, 0xdc, 0x20, 0xb4]);
        assert_eq!(&spec.value[8..14], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&spec.value[28..30], &1234u16.to_be_bytes());
        assert_eq!(&spec.value[30..32], &5678u16.to_be_bytes());
    }

    #[test]
    fn validate_catches_unmasked_value_bits() {
        let mut bad = DrMatchSpec::ipv4_dst(Ipv4Addr::new(10, 0, 0, 1));
        bad.value[22] = 0x12; // bit set while mask[22] == 0
        assert_eq!(bad.validate().unwrap_err().kind(), io::ErrorKind::InvalidInput);

        let mut bad_empty = DrMatchSpec::catch_all();
        bad_empty.mask[6] = 0xff;
        assert_eq!(
            bad_empty.validate().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn steering_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<DrMatchSpec>();
        assert_send_sync::<DrSteeringConfig>();
        #[cfg(feature = "native")]
        {
            assert_send_sync::<DrSteering>();
            assert_send_sync::<DrFlow>();
        }
    }
}
