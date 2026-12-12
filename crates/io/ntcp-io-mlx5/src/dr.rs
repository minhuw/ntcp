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
//! - When the domain has no software steering (rdma-core fails the `level = 1`
//!   table with `EOPNOTSUPP`, e.g. a restricted VF), the manager installs
//!   kernel-managed root-table (`level = 0`) rules instead, with identical
//!   priority ordering and isolation semantics, and reports
//!   [`DrTableKind::Root`]. Any other failure while setting up the software
//!   table fails [`DrSteering::new`].
//! - IPv4 rules match the outer `ip_version` nibble alone (EtherType
//!   unmatched), in the form the table they land in accepts: mask `0xf` in the
//!   root table, mask == value == `4` in the software table
//!   ([`DrMatchSpec::set_ipv4_version`]).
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

/// The `mlx5dv_dr` NIC_RX table a rule is installed in, which decides which
/// layer validates its match mask.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DrTableKind {
    /// Level-1 software-steering table: rdma-core builds the STEs itself and
    /// checks the mask (`dr_matcher_set_ste_builders`).
    Software,
    /// Level-0 root table: rdma-core hands the rule to the kernel
    /// (`mlx5dv_create_flow`) and firmware (DMFS) checks it.
    Root,
}

impl std::fmt::Display for DrTableKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Software => "software table (level 1)",
            Self::Root => "root table (level 0)",
        })
    }
}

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

    /// Match all IPv4 packets addressed to `dst`, for a rule installed in `table`.
    pub fn ipv4_dst(dst: Ipv4Addr, table: DrTableKind) -> Self {
        let mut spec = Self::catch_all();
        spec.set_ipv4_version(table);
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
    /// with `mask` equals `port`, for a rule installed in `table`.
    ///
    /// Rejects `port` with bits set outside `mask` (`InvalidInput`), matching
    /// `ntcp-io-dpdk`'s `Port::steer_tcp_port` contract.
    pub fn tcp_dst_port(
        dst: Ipv4Addr,
        port: u16,
        mask: u16,
        table: DrTableKind,
    ) -> io::Result<Self> {
        if (port & !mask) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tcp port has bits outside its mask",
            ));
        }
        let mut spec = Self::ipv4_dst(dst, table);
        spec.set_ip_protocol(IPPROTO_TCP, u8::MAX);
        if mask != 0 {
            spec.set_tcp_dport(port, mask);
        }
        Ok(spec)
    }

    /// Match an exact IPv4 TCP 4-tuple `(src_ip, src_port) -> (dst_ip, dst_port)`,
    /// for a rule installed in `table`.
    pub fn tcp_4tuple(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        table: DrTableKind,
    ) -> Self {
        let mut spec = Self::ipv4_dst(dst_ip, table);
        spec.set_ip_protocol(IPPROTO_TCP, u8::MAX);
        spec.set_src_ipv4(src_ip, Ipv4Addr::BROADCAST);
        spec.set_tcp_sport(src_port, u16::MAX);
        spec.set_tcp_dport(dst_port, u16::MAX);
        spec
    }

    /// Match ingress IPv4 TCP packets from `(remote_ip, remote_port)` to
    /// `(local_ip, local_port)` for `PacketIo::install_fast_path_flow_mark`,
    /// for a rule installed in `table`.
    #[inline]
    pub fn fast_path_flow_mark(
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        local_port: u16,
        remote_port: u16,
        table: DrTableKind,
    ) -> Self {
        Self::tcp_4tuple(remote_ip, local_ip, remote_port, local_port, table)
    }

    /// Match IPv4 by the outer `ip_version` nibble alone, EtherType unmatched,
    /// in the form the layer that validates `table` accepts. The two layers
    /// want opposite masks, so every IPv4 builder takes the table and chooses
    /// here, as DPDK's mlx5 PMD does (`flow_dv_set_match_ip_version`,
    /// drivers/net/mlx5/mlx5_flow_dv.c:9296-9307 in 26.03: mask `0xf` in group 0,
    /// mask == value elsewhere, EtherType always 0):
    /// - [`DrTableKind::Root`]: mask `0xf`. Firmware (DMFS) rejects a partial
    ///   ip_version mask combined with an IP address match with `BAD_PARAM`
    ///   (`EINVAL`); Linux mirrors that rule for its own software steering in
    ///   commit ffb0753b9547 (v6.6 mlx5/core/steering/dr_ste.c:694-711).
    /// - [`DrTableKind::Software`]: mask == value == `4`. rdma-core 65.0
    ///   `dr_ste_build_pre_check_spec` (providers/mlx5/dr_ste.c:771-788) fails
    ///   any other nonzero mask, or a value different from the mask, with
    ///   `EOPNOTSUPP`; it cannot be left out either, as only an ip_version mask
    ///   of 4 selects the IPv4 address/L4 STE builders (dr_matcher.c:804, 838).
    pub fn set_ipv4_version(&mut self, table: DrTableKind) {
        let mask = match table {
            DrTableKind::Root => 0x0f,
            DrTableKind::Software => 4,
        };
        self.set_ethertype(0, 0);
        self.set_ip_version(4, mask);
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
        Self::new_or_errno(domain, level)?
            .map_err(|rc| errno_to_io_error(&format!("mlx5dv_dr_table_create(level={level})"), rc))
    }

    /// [`Self::new`], returning the negative errno of a failed
    /// `mlx5dv_dr_table_create` unformatted (inner `Err`) so the caller can
    /// tell one errno from another.
    fn new_or_errno(domain: &Arc<DrDomain>, level: u32) -> io::Result<Result<Arc<Self>, i32>> {
        let mut table_ptr = std::ptr::null_mut();
        // SAFETY: `domain.raw` is a live `mlx5dv_dr_domain`.
        let rc =
            unsafe { raw::ntcp_mlx5_dr_table_create(domain.raw.as_ptr(), level, &mut table_ptr) };
        if rc < 0 {
            return Ok(Err(rc));
        }
        let raw = NonNull::new(table_ptr)
            .ok_or_else(|| io::Error::other("mlx5dv_dr_table_create returned NULL"))?;
        Ok(Ok(Arc::new(Self {
            raw,
            _domain: Arc::clone(domain),
        })))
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

/// Prefix `err` with the rule (or setup step) it failed, keeping its kind, so
/// a root-table jump and the software-table rule behind it never fail with the
/// same text.
#[cfg(feature = "native")]
fn with_context(op: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{op}: {err}"))
}

// Every spec builds both its matcher's key and its rule's value, and the
// IPv4 builders pick the ip_version mask from `table`, so a value is never
// paired with a matcher built from another table's mask.
#[cfg(feature = "native")]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct MatcherKey {
    table: DrTableKind,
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

    fn active_table(&self) -> (DrTableKind, Arc<DrTable>) {
        match &self.sw_table {
            Some(sw) => (DrTableKind::Software, Arc::clone(sw)),
            None => (DrTableKind::Root, Arc::clone(&self.root_table)),
        }
    }

    fn get_or_create_matcher(
        &mut self,
        kind: DrTableKind,
        table: &Arc<DrTable>,
        priority: u16,
        spec: &DrMatchSpec,
        resizable_hint: Option<Option<u32>>,
    ) -> io::Result<Arc<DrMatcher>> {
        let key = MatcherKey {
            table: kind,
            priority,
            criteria_enable: spec.criteria_enable,
            mask: spec.mask,
        };
        if let Some(existing) = self.matchers.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let matcher = DrMatcher::new(table, priority, spec.criteria_enable, &spec.mask)?;
        if kind == DrTableKind::Software
            && let Some(hint) = resizable_hint
        {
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
        let spec = DrMatchSpec::ipv4_dst(dst, DrTableKind::Root);
        let rule = self
            .get_or_create_matcher(DrTableKind::Root, &root_table, 0, &spec, None)
            .and_then(|matcher| DrRule::new(&matcher, &spec.value, vec![dest_action]))
            .map_err(|e| {
                with_context(
                    &format!("{} jump for {dst} to the software table", DrTableKind::Root),
                    e,
                )
            })?;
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
        let rule = self
            .get_or_create_matcher(DrTableKind::Root, &root_table, 0, &spec, None)
            .and_then(|matcher| DrRule::new(&matcher, &spec.value, vec![dest_action]))
            .map_err(|e| {
                with_context(
                    &format!("{} ARP jump to the software table", DrTableKind::Root),
                    e,
                )
            })?;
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
        let (kind, table) = self.active_table();
        let what = format!("ARP rule in the {kind}");
        let matcher = self
            .get_or_create_matcher(kind, &table, PRIO_IPV4, &spec, None)
            .map_err(|e| with_context(&what, e))?;
        let (key, action) = self.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![action]) {
            Ok(rule) => rule,
            Err(e) => {
                self.release_tir_action(key);
                return Err(with_context(&what, e));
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
    active_table: DrTableKind,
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
            .field("active_table", &self.inner.active_table)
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

        // Initialize the level-1 userspace software steering table. rdma-core
        // 65.0 `mlx5dv_dr_table_create` fails a `level != 0` table with
        // `EOPNOTSUPP` exactly when `dr_domain_caps_init` left the domain without
        // software steering (providers/mlx5/dr_table.c:176-178; dr_domain.c:314-410
        // sets `supp_sw_steering` only for a DevX-capable device whose NIC RX
        // reports `sw_owner`/`sw_owner_v2`). Nothing else on that path sets
        // `EOPNOTSUPP` (the rest is ICM allocation, the send ring and the DevX
        // CREATE_FLOW_TABLE command), so only that errno selects the root table;
        // every other failure here fails port start rather than silently
        // leaving rules in the root table.
        let mut sw_table = None;
        let mut dest_sw_table_action = None;
        let mut base_rules = Vec::new();
        let mut matchers = HashMap::new();
        let mut tir_actions = HashMap::new();

        let catch_all = DrMatchSpec::catch_all();
        let sw = match DrTable::new_or_errno(&domain, 1)? {
            Ok(sw) => Some(sw),
            Err(rc) if rc == -libc::EOPNOTSUPP => None,
            Err(rc) => return Err(errno_to_io_error("mlx5dv_dr_table_create(level=1)", rc)),
        };
        if let Some(sw) = sw {
            let jump_act = DrAction::dest_table(&sw)?;
            if config.isolate {
                // Isolated mode: a lowest-priority `DEFAULT_MISS` rule in the SW
                // table returns packets that hit a root jump but no SW rule to
                // the kernel `mlx5e` driver rather than dropping them.
                let what = format!("DEFAULT_MISS rule in the {}", DrTableKind::Software);
                let miss_act = DrAction::default_miss()?;
                let miss_matcher = DrMatcher::new(
                    &sw,
                    PRIO_DEFAULT_MISS,
                    catch_all.criteria_enable,
                    &catch_all.mask,
                )
                .map_err(|e| with_context(&what, e))?;
                let miss_rule = DrRule::new(&miss_matcher, &catch_all.value, vec![miss_act])
                    .map_err(|e| with_context(&what, e))?;
                matchers.insert(
                    MatcherKey {
                        table: DrTableKind::Software,
                        priority: PRIO_DEFAULT_MISS,
                        criteria_enable: catch_all.criteria_enable,
                        mask: catch_all.mask,
                    },
                    miss_matcher,
                );
                base_rules.push(miss_rule);
            } else {
                let default_tir_obj = default_tir.as_ref().expect("checked Some above");
                let tir_key = Arc::as_ptr(default_tir_obj) as usize;
                let tir_act = DrAction::dest_devx_tir(default_tir_obj)?;
                let sw_what = format!("catch-all TIR rule in the {}", DrTableKind::Software);
                let sw_matcher = DrMatcher::new(
                    &sw,
                    PRIO_CATCH_ALL,
                    catch_all.criteria_enable,
                    &catch_all.mask,
                )
                .map_err(|e| with_context(&sw_what, e))?;
                let sw_rule =
                    DrRule::new(&sw_matcher, &catch_all.value, vec![Arc::clone(&tir_act)])
                        .map_err(|e| with_context(&sw_what, e))?;
                let root_what =
                    format!("{} catch-all jump to the software table", DrTableKind::Root);
                let root_matcher =
                    DrMatcher::new(&root_table, 0, catch_all.criteria_enable, &catch_all.mask)
                        .map_err(|e| with_context(&root_what, e))?;
                let root_jump =
                    DrRule::new(&root_matcher, &catch_all.value, vec![Arc::clone(&jump_act)])
                        .map_err(|e| with_context(&root_what, e))?;
                matchers.insert(
                    MatcherKey {
                        table: DrTableKind::Software,
                        priority: PRIO_CATCH_ALL,
                        criteria_enable: catch_all.criteria_enable,
                        mask: catch_all.mask,
                    },
                    sw_matcher,
                );
                matchers.insert(
                    MatcherKey {
                        table: DrTableKind::Root,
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
            }
            sw_table = Some(sw);
            dest_sw_table_action = Some(jump_act);
        }

        // Non-isolated mode without level-1 SW steering: install the catch-all
        // rule directly in the root table at `PRIO_CATCH_ALL`.
        if !config.isolate && sw_table.is_none() {
            let default_tir_obj = default_tir.as_ref().expect("checked Some above");
            let tir_key = Arc::as_ptr(default_tir_obj) as usize;
            let tir_act = DrAction::dest_devx_tir(default_tir_obj)?;
            let what = format!("catch-all TIR rule in the {}", DrTableKind::Root);
            let root_matcher = DrMatcher::new(
                &root_table,
                PRIO_CATCH_ALL,
                catch_all.criteria_enable,
                &catch_all.mask,
            )
            .map_err(|e| with_context(&what, e))?;
            let root_rule =
                DrRule::new(&root_matcher, &catch_all.value, vec![Arc::clone(&tir_act)])
                    .map_err(|e| with_context(&what, e))?;
            matchers.insert(
                MatcherKey {
                    table: DrTableKind::Root,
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

        let active_table = if sw_table.is_some() {
            DrTableKind::Software
        } else {
            DrTableKind::Root
        };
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
        if active_table == DrTableKind::Software {
            let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        }

        Ok(Self {
            inner: Arc::new(DrSteeringInner {
                state: Mutex::new(state),
                isolate: config.isolate,
                active_table,
            }),
        })
    }

    #[inline]
    pub fn is_isolated(&self) -> bool {
        self.inner.isolate
    }

    #[inline]
    pub fn is_sw_steering(&self) -> bool {
        self.inner.active_table == DrTableKind::Software
    }

    /// The table `steer_*` and fast-path mark rules are installed in:
    /// [`DrTableKind::Software`] behind per-destination root-table jumps, or
    /// [`DrTableKind::Root`] directly when the domain has no software steering.
    #[inline]
    pub fn active_table(&self) -> DrTableKind {
        self.inner.active_table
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
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (kind, table) = state.active_table();
        let spec = DrMatchSpec::ipv4_dst(dst, kind);
        let what = format!("steer_ipv4({dst}) rule in the {kind}");
        let matcher = state
            .get_or_create_matcher(kind, &table, PRIO_IPV4, &spec, None)
            .map_err(|e| with_context(&what, e))?;
        let (tir_key, tir_act) = state.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => {
                state.release_tir_action(tir_key);
                return Err(with_context(&what, e));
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
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (kind, table) = state.active_table();
        let spec = DrMatchSpec::ipv4_dst(dst, kind);
        let what = format!("steer_ipv4_rss({dst}) rule in the {kind}");
        let matcher = state
            .get_or_create_matcher(kind, &table, PRIO_IPV4, &spec, None)
            .map_err(|e| with_context(&what, e))?;
        let (tir_key, tir_act) = state.acquire_tir_action(rss_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => {
                state.release_tir_action(tir_key);
                return Err(with_context(&what, e));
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
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (kind, table) = state.active_table();
        let spec = DrMatchSpec::tcp_dst_port(dst, port, mask, kind)?;
        let what = format!("steer_tcp_port({dst}, {port:#06x}/{mask:#06x}) rule in the {kind}");
        let matcher = state
            .get_or_create_matcher(kind, &table, PRIO_TCP_PORT, &spec, None)
            .map_err(|e| with_context(&what, e))?;
        let (tir_key, tir_act) = state.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => {
                state.release_tir_action(tir_key);
                return Err(with_context(&what, e));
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
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (kind, table) = state.active_table();
        let spec =
            DrMatchSpec::fast_path_flow_mark(local_ip, remote_ip, local_port, remote_port, kind);
        let hint = state.flow_mark_log_hint;
        let matcher = state
            .get_or_create_matcher(kind, &table, PRIO_FLOW_MARK, &spec, Some(hint))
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
        // ip_version at byte 18, bits 4..1: root mask 0xf => 0x1e, software
        // mask 4 => (4 << 1) = 0x08; the value is (4 << 1) = 0x08 in both.
        for (table, ip_version_mask_byte) in
            [(DrTableKind::Root, 0x1e), (DrTableKind::Software, 0x08)]
        {
            let spec = DrMatchSpec::ipv4_dst(dst, table);
            spec.validate().unwrap();
            assert_eq!(spec.criteria_enable, MATCH_CRITERIA_OUTER_HEADERS);
            // ethertype at bytes 6..8 stays unmatched
            assert_eq!(&spec.mask[6..8], &[0, 0], "{table}");
            assert_eq!(&spec.value[6..8], &[0, 0], "{table}");
            assert_eq!(spec.mask[18], ip_version_mask_byte, "{table}");
            assert_eq!(spec.value[18], 0x08, "{table}");
            // dst_ipv4 at bytes 60..64 (outer_headers bytes 48..60 reserved zero)
            assert_eq!(&spec.mask[48..60], &[0u8; 12]);
            assert_eq!(&spec.mask[60..64], &[0xff, 0xff, 0xff, 0xff]);
            assert_eq!(&spec.value[60..64], &[10, 20, 30, 40]);
            // src_ipv4 and L4 fields remain unmasked
            assert_eq!(&spec.mask[16..18], &[0, 0]);
            assert_eq!(&spec.mask[20..24], &[0, 0, 0, 0]);
            assert_eq!(&spec.mask[44..48], &[0, 0, 0, 0]);
        }
    }

    /// The outer `ip_version` nibble (byte 18, bits 4..1) of a mask or value.
    fn ip_version_nibble(bytes: &[u8; OUTER_HEADERS_LEN]) -> u8 {
        (bytes[OFF_IP_VERSION_BYTE] >> 1) & 0x0f
    }

    /// rdma-core 65.0 software (level >= 1) table rule:
    /// `dr_ste_build_pre_check_spec` (providers/mlx5/dr_ste.c:771-788), run on
    /// the matcher mask (dr_matcher.c:773) and again with each rule's value
    /// (dr_ste.c:837), fails with `EOPNOTSUPP` unless a nonzero ip_version mask
    /// is 4 or 6 and the value equals it.
    fn sw_table_accepts(spec: &DrMatchSpec) -> bool {
        let (m, v) = (
            ip_version_nibble(&spec.mask),
            ip_version_nibble(&spec.value),
        );
        m == 0 || ((m == 4 || m == 6) && v == m)
    }

    /// Firmware (DMFS) root-table rule, as Linux mirrors it for its own
    /// software steering (commit ffb0753b9547, "Don't allow match on IP w/o
    /// matching on full ethertype/ip_version", v6.6
    /// drivers/net/ethernet/mellanox/mlx5/core/steering/dr_ste.c:694-711): a
    /// nonzero ip_version mask must be `0xf`; without one, a src/dst IP match
    /// needs the full EtherType mask. Firmware fails anything else `BAD_PARAM`,
    /// which reaches `mlx5dv_dr_rule_create` as `EINVAL`.
    fn root_table_accepts(spec: &DrMatchSpec) -> bool {
        let m = ip_version_nibble(&spec.mask);
        let ip_match = spec.mask[32..64].iter().any(|&b| b != 0);
        if m != 0 {
            m == 0x0f
        } else {
            !ip_match || spec.mask[6..8] == [0xff, 0xff]
        }
    }

    /// Every spec the builders produce for a rule in `table`, with a label.
    fn builder_specs(table: DrTableKind) -> Vec<(&'static str, DrMatchSpec)> {
        let local = Ipv4Addr::new(10, 10, 1, 10);
        let remote = Ipv4Addr::new(10, 10, 1, 1);
        vec![
            ("catch_all", DrMatchSpec::catch_all()),
            ("arp", DrMatchSpec::arp()),
            ("ipv4_dst", DrMatchSpec::ipv4_dst(local, table)),
            (
                "tcp_dst_port(full)",
                DrMatchSpec::tcp_dst_port(local, 8080, 0xffff, table).unwrap(),
            ),
            (
                "tcp_dst_port(partial)",
                DrMatchSpec::tcp_dst_port(local, 0x1f40, 0xfffc, table).unwrap(),
            ),
            (
                "tcp_dst_port(any)",
                DrMatchSpec::tcp_dst_port(local, 0, 0, table).unwrap(),
            ),
            (
                "tcp_4tuple",
                DrMatchSpec::tcp_4tuple(remote, local, 40000, 8080, table),
            ),
            (
                "fast_path_flow_mark",
                DrMatchSpec::fast_path_flow_mark(local, remote, 8080, 40000, table),
            ),
        ]
    }

    #[test]
    fn every_builder_spec_satisfies_the_rule_of_the_table_it_is_built_for() {
        for (name, spec) in builder_specs(DrTableKind::Software) {
            spec.validate().unwrap();
            assert!(
                sw_table_accepts(&spec),
                "{name} for the software table fails rdma-core dr_ste_build_pre_check_spec: \
                 mask[18]={:#04x} value[18]={:#04x}",
                spec.mask[18],
                spec.value[18],
            );
        }
        for (name, spec) in builder_specs(DrTableKind::Root) {
            spec.validate().unwrap();
            assert!(
                root_table_accepts(&spec),
                "{name} for the root table fails the firmware ip_version rule: \
                 mask[6..8]={:02x?} mask[18]={:#04x}",
                &spec.mask[6..8],
                spec.mask[18],
            );
        }
    }

    #[test]
    fn ipv4_specs_differ_per_table_and_neither_form_suits_the_other_table() {
        // The two layers want opposite ip_version masks, so the table really
        // has to be chosen per rule: a software-table IPv4 spec is rejected by
        // firmware in the root table and a root-table spec by rdma-core in the
        // software table. This also keeps both predicates from passing vacuously.
        let sw = builder_specs(DrTableKind::Software);
        let root = builder_specs(DrTableKind::Root);
        for ((name, sw_spec), (_, root_spec)) in sw.iter().zip(&root) {
            let is_ipv4 = ip_version_nibble(&sw_spec.mask) != 0;
            assert_eq!(is_ipv4, ip_version_nibble(&root_spec.mask) != 0, "{name}");
            if is_ipv4 {
                assert_ne!(sw_spec, root_spec, "{name}");
                assert!(!root_table_accepts(sw_spec), "{name}");
                assert!(!sw_table_accepts(root_spec), "{name}");
            } else {
                assert_eq!(sw_spec, root_spec, "{name}");
            }
        }
    }

    #[test]
    fn ipv4_builders_match_ip_version_only_with_ethertype_unmatched() {
        for (table, mask_nibble) in [(DrTableKind::Software, 4), (DrTableKind::Root, 0x0f)] {
            for (name, spec) in builder_specs(table) {
                if matches!(name, "catch_all" | "arp") {
                    continue;
                }
                assert_eq!(&spec.mask[6..8], &[0, 0], "{name} {table} ethertype mask");
                assert_eq!(&spec.value[6..8], &[0, 0], "{name} {table} ethertype value");
                assert_eq!(ip_version_nibble(&spec.mask), mask_nibble, "{name} {table}");
                assert_eq!(ip_version_nibble(&spec.value), 4, "{name} {table}");
                // Bits of byte 18 outside the ip_version nibble stay unmatched.
                assert_eq!(spec.mask[18] & !0x1e, 0, "{name} {table}");
                assert_eq!(&spec.mask[60..64], &[0xff; 4], "{name} {table} dst_ipv4");
            }
        }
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
        let spec = DrMatchSpec::tcp_dst_port(dst, 0x1f40, 0xfffc, DrTableKind::Software).unwrap();
        spec.validate().unwrap();
        assert_eq!(spec.mask[16], 0xff);
        assert_eq!(spec.value[16], IPPROTO_TCP);
        assert_eq!(&spec.mask[22..24], &0xfffcu16.to_be_bytes());
        assert_eq!(&spec.value[22..24], &0x1f40u16.to_be_bytes());
        assert_eq!(&spec.mask[20..22], &[0, 0]);

        // Mask 0 matches all TCP to dst without setting tcp_dport mask
        let all_tcp = DrMatchSpec::tcp_dst_port(dst, 0, 0, DrTableKind::Software).unwrap();
        all_tcp.validate().unwrap();
        assert_eq!(&all_tcp.mask[22..24], &[0, 0]);

        // Unmasked bits in `port` are rejected with InvalidInput
        let err =
            DrMatchSpec::tcp_dst_port(dst, 0x1f41, 0xfffc, DrTableKind::Software).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn fast_path_flow_mark_encodes_ingress_4tuple_direction_and_validates_tag() {
        let local_ip = Ipv4Addr::new(10, 0, 0, 2);
        let remote_ip = Ipv4Addr::new(10, 0, 0, 1);
        let spec = DrMatchSpec::fast_path_flow_mark(
            local_ip,
            remote_ip,
            8080,
            54321,
            DrTableKind::Software,
        );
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
        let mut bad = DrMatchSpec::ipv4_dst(Ipv4Addr::new(10, 0, 0, 1), DrTableKind::Root);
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
