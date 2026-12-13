//! Safe Rust `mlx5dv_dr` NIC_RX flow steering manager and ConnectX `outer_headers` match builders.
//! Priority order (lower wins): `PRIO_FLOW_MARK` (0) < `PRIO_TCP_PORT` (1) < `PRIO_IPV4` (2)
//! < `PRIO_CATCH_ALL` (3, non-isolated) < `PRIO_DEFAULT_MISS` (4, isolated SW table).

use std::{io, net::Ipv4Addr};

#[cfg(feature = "native")]
use crate::ffi::{DevxContext, DevxObject, errno_to_io_error, raw};
#[cfg(feature = "native")]
use ntcp_io::lock_unpoisoned;
#[cfg(feature = "native")]
use std::{
    collections::HashMap,
    ffi::c_void,
    ptr::NonNull,
    sync::{Arc, Mutex},
};

pub const OUTER_HEADERS_LEN: usize = 64;
pub const MATCH_CRITERIA_NONE: u8 = 0;
pub const MATCH_CRITERIA_OUTER_HEADERS: u8 = 1 << 0;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const IPPROTO_TCP: u8 = 6;
/// Max valid 24-bit `FLOW_TAG` (`0x00FF_FFFF` is the unmarked hardware sentinel).
pub const MAX_FLOW_TAG: u32 = 0x00FF_FFFE;

pub const PRIO_FLOW_MARK: u16 = 0;
pub const PRIO_TCP_PORT: u16 = 1;
pub const PRIO_IPV4: u16 = 2;
pub const PRIO_CATCH_ALL: u16 = 3;
pub const PRIO_DEFAULT_MISS: u16 = 4;

// Offsets inside `struct mlx5_ifc_fte_match_set_lyr_2_4_bits` (64 B, big-endian).
const OFF_ETHERTYPE: usize = 6;
const OFF_IP_PROTOCOL: usize = 16;
const OFF_IP_VERSION_BYTE: usize = 18; // bits 4..1 (mask 0x1e)
const OFF_TCP_SPORT: usize = 20;
const OFF_TCP_DPORT: usize = 22;
const OFF_SRC_IPV4: usize = 44;
const OFF_DST_IPV4: usize = 60;

/// The `mlx5dv_dr` NIC_RX table a rule is installed in, which decides which
/// layer validates its match mask.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DrTableKind {
    /// Level-1 software-steering table: rdma-core checks the mask (`dr_ste.c`).
    Software,
    /// Level-0 root table: kernel/firmware (DMFS) checks the mask.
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

#[cfg(feature = "native")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DrSyncFlags(u32);

#[cfg(feature = "native")]
impl DrSyncFlags {
    pub const SW: Self = Self(1 << 0);
    pub const HW: Self = Self(1 << 1);
    pub const SW_HW: Self = Self(Self::SW.0 | Self::HW.0);
    #[inline]
    pub const fn bits(self) -> u32 { self.0 }
}

#[inline]
pub const fn validate_flow_mark(mark: u32) -> Option<u32> {
    if mark >= 1 && mark <= MAX_FLOW_TAG { Some(mark) } else { None }
}

/// Pure-Rust builder for ConnectX `fte_match_param` (`outer_headers`) mask/value buffers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrMatchSpec {
    pub criteria_enable: u8,
    pub mask: [u8; OUTER_HEADERS_LEN],
    pub value: [u8; OUTER_HEADERS_LEN],
}

impl DrMatchSpec {
    #[inline]
    pub const fn catch_all() -> Self {
        Self { criteria_enable: MATCH_CRITERIA_NONE, mask: [0; OUTER_HEADERS_LEN], value: [0; OUTER_HEADERS_LEN] }
    }

    pub fn ipv4_dst(dst: Ipv4Addr, table: DrTableKind) -> Self {
        let mut s = Self::catch_all();
        s.set_ipv4_version(table);
        s.set_dst_ipv4(dst, Ipv4Addr::BROADCAST);
        s
    }

    pub fn arp() -> Self {
        let mut s = Self::catch_all();
        s.set_ethertype(ETHERTYPE_ARP, u16::MAX);
        s
    }

    pub fn tcp_dst_port(dst: Ipv4Addr, port: u16, mask: u16, table: DrTableKind) -> io::Result<Self> {
        if (port & !mask) != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tcp port has bits outside its mask"));
        }
        let mut s = Self::ipv4_dst(dst, table);
        s.set_ip_protocol(IPPROTO_TCP, u8::MAX);
        if mask != 0 {
            s.set_tcp_dport(port, mask);
        }
        Ok(s)
    }

    pub fn tcp_4tuple(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16, table: DrTableKind) -> Self {
        let mut s = Self::ipv4_dst(dst_ip, table);
        s.set_ip_protocol(IPPROTO_TCP, u8::MAX);
        s.set_src_ipv4(src_ip, Ipv4Addr::BROADCAST);
        s.set_tcp_sport(src_port, u16::MAX);
        s.set_tcp_dport(dst_port, u16::MAX);
        s
    }

    #[inline]
    pub fn fast_path_flow_mark(local_ip: Ipv4Addr, remote_ip: Ipv4Addr, local_port: u16, remote_port: u16, table: DrTableKind) -> Self {
        Self::tcp_4tuple(remote_ip, local_ip, remote_port, local_port, table)
    }

    pub fn set_ipv4_version(&mut self, table: DrTableKind) {
        let mask = match table {
            DrTableKind::Root => 0x0f,
            DrTableKind::Software => 4,
        };
        self.set_ethertype(0, 0);
        self.set_ip_version(4, mask);
    }

    pub fn set_ethertype(&mut self, v: u16, m: u16) { self.write_u16(OFF_ETHERTYPE, v, m); }
    pub fn set_ip_protocol(&mut self, v: u8, m: u8) { self.write_bytes(OFF_IP_PROTOCOL, &[v], &[m]); }
    pub fn set_tcp_sport(&mut self, v: u16, m: u16) { self.write_u16(OFF_TCP_SPORT, v, m); }
    pub fn set_tcp_dport(&mut self, v: u16, m: u16) { self.write_u16(OFF_TCP_DPORT, v, m); }
    pub fn set_src_ipv4(&mut self, ip: Ipv4Addr, m: Ipv4Addr) { self.write_bytes(OFF_SRC_IPV4, &ip.octets(), &m.octets()); }
    pub fn set_dst_ipv4(&mut self, ip: Ipv4Addr, m: Ipv4Addr) { self.write_bytes(OFF_DST_IPV4, &ip.octets(), &m.octets()); }

    pub fn set_ip_version(&mut self, version: u8, mask: u8) {
        let m = (mask & 0x0f) << 1;
        let v = ((version & 0x0f) << 1) & m;
        self.mask[OFF_IP_VERSION_BYTE] = (self.mask[OFF_IP_VERSION_BYTE] & !0x1e) | m;
        self.value[OFF_IP_VERSION_BYTE] = (self.value[OFF_IP_VERSION_BYTE] & !0x1e) | v;
        if m != 0 { self.criteria_enable |= MATCH_CRITERIA_OUTER_HEADERS; }
    }

    #[cfg(test)]
    pub fn validate(&self) -> io::Result<()> {
        if self.criteria_enable == MATCH_CRITERIA_NONE {
            if self.mask.iter().chain(&self.value).any(|&b| b != 0) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "non-zero match with criteria_enable == 0"));
            }
            return Ok(());
        }
        for i in 0..OUTER_HEADERS_LEN {
            if (self.value[i] & !self.mask[i]) != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unmasked value bits at byte {i}")));
            }
        }
        Ok(())
    }

    fn write_u16(&mut self, offset: usize, val: u16, mask: u16) {
        self.write_bytes(offset, &(val & mask).to_be_bytes(), &mask.to_be_bytes());
    }

    fn write_bytes(&mut self, offset: usize, val: &[u8], mask: &[u8]) {
        let mut any = false;
        for i in 0..val.len() {
            let m = mask[i];
            self.mask[offset + i] = m;
            self.value[offset + i] = val[i] & m;
            any |= m != 0;
        }
        if any { self.criteria_enable |= MATCH_CRITERIA_OUTER_HEADERS; }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrSteeringConfig {
    pub isolate: bool,
    pub flow_mark_log_hint: Option<u32>,
}

impl Default for DrSteeringConfig {
    fn default() -> Self { Self { isolate: true, flow_mark_log_hint: None } }
}

// ============================================================================
// Live `mlx5dv_dr` hardware steering (`feature = "native"`)
// ============================================================================

#[cfg(feature = "native")]
const DR_LAYOUT_RESIZABLE: u32 = 1 << 0;
#[cfg(feature = "native")]
const DR_LAYOUT_NUM_RULE: u32 = 1 << 1;

#[cfg(feature = "native")]
fn dr_check_ptr(op: &str, rc: i32, ptr: *mut c_void) -> io::Result<NonNull<c_void>> {
    if rc < 0 {
        return Err(errno_to_io_error(op, rc));
    }
    NonNull::new(ptr).ok_or_else(|| io::Error::other(format!("{op} returned NULL")))
}

#[cfg(feature = "native")]
macro_rules! dr_handle {
    ($name:ident, $destroy:path { $( $field:ident : $ty:ty ),* $(,)? }) => {
        struct $name { raw: NonNull<c_void>, $( $field: $ty, )* }
        // SAFETY: all `mlx5dv_dr` operations are serialized by `DrSteering`'s mutex
        // and parent `Arc` fields drop strictly after `Drop::drop` destroys `raw`.
        unsafe impl Send for $name {}
        unsafe impl Sync for $name {}
        impl Drop for $name {
            fn drop(&mut self) { let _ = unsafe { $destroy(self.raw.as_ptr()) }; }
        }
    };
}

#[cfg(feature = "native")]
#[allow(dead_code)] // Variants hold strong refs purely for drop-order preservation.
enum DrActionOwner { Tir(Arc<DevxObject>), Table(Arc<DrTable>), None }

#[cfg(feature = "native")]
dr_handle!(DrDomain, raw::ntcp_mlx5_dr_domain_destroy { _ctx: Arc<DevxContext> });
#[cfg(feature = "native")]
dr_handle!(DrTable, raw::ntcp_mlx5_dr_table_destroy { _domain: Arc<DrDomain> });
#[cfg(feature = "native")]
dr_handle!(DrMatcher, raw::ntcp_mlx5_dr_matcher_destroy { _table: Arc<DrTable> });
#[cfg(feature = "native")]
dr_handle!(DrAction, raw::ntcp_mlx5_dr_action_destroy { _owner: DrActionOwner });
#[cfg(feature = "native")]
dr_handle!(DrRule, raw::ntcp_mlx5_dr_rule_destroy { _actions: Vec<Arc<DrAction>>, _matcher: Arc<DrMatcher> });

#[cfg(feature = "native")]
impl DrDomain {
    fn new_nic_rx(ctx: &Arc<DevxContext>) -> io::Result<Arc<Self>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe { raw::ntcp_mlx5_dr_domain_create_nic_rx(ctx.as_raw(), &mut ptr) };
        Ok(Arc::new(Self { raw: dr_check_ptr("mlx5dv_dr_domain_create(NIC_RX)", rc, ptr)?, _ctx: Arc::clone(ctx) }))
    }

    fn sync(&self, flags: DrSyncFlags) -> io::Result<()> {
        let rc = unsafe { raw::ntcp_mlx5_dr_domain_sync(self.raw.as_ptr(), flags.bits()) };
        if rc < 0 { Err(errno_to_io_error("mlx5dv_dr_domain_sync", rc)) } else { Ok(()) }
    }
}

#[cfg(feature = "native")]
impl DrTable {
    fn new(domain: &Arc<DrDomain>, level: u32) -> io::Result<Arc<Self>> {
        Self::new_or_errno(domain, level)?
            .map_err(|rc| errno_to_io_error(&format!("mlx5dv_dr_table_create(level={level})"), rc))
    }

    fn new_or_errno(domain: &Arc<DrDomain>, level: u32) -> io::Result<Result<Arc<Self>, i32>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe { raw::ntcp_mlx5_dr_table_create(domain.raw.as_ptr(), level, &mut ptr) };
        if rc < 0 {
            return Ok(Err(rc));
        }
        let raw = NonNull::new(ptr).ok_or_else(|| io::Error::other("mlx5dv_dr_table_create returned NULL"))?;
        Ok(Ok(Arc::new(Self { raw, _domain: Arc::clone(domain) })))
    }
}

#[cfg(feature = "native")]
impl DrMatcher {
    fn new(table: &Arc<DrTable>, priority: u16, criteria: u8, mask: &[u8; OUTER_HEADERS_LEN]) -> io::Result<Arc<Self>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe {
            raw::ntcp_mlx5_dr_matcher_create(table.raw.as_ptr(), priority, criteria, mask.as_ptr(), mask.len(), &mut ptr)
        };
        let raw = dr_check_ptr(&format!("mlx5dv_dr_matcher_create(prio={priority})"), rc, ptr)?;
        Ok(Arc::new(Self { raw, _table: Arc::clone(table) }))
    }

    fn set_resizable_layout(&self, log_hint: Option<u32>) {
        let (flags, hint) = match log_hint {
            Some(h) => (DR_LAYOUT_RESIZABLE | DR_LAYOUT_NUM_RULE, h),
            None => (DR_LAYOUT_RESIZABLE, 0),
        };
        let _ = unsafe { raw::ntcp_mlx5_dr_matcher_set_layout(self.raw.as_ptr(), flags, hint) };
    }
}

#[cfg(feature = "native")]
impl DrAction {
    fn create(op: &str, rc: i32, ptr: *mut c_void, owner: DrActionOwner) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self { raw: dr_check_ptr(op, rc, ptr)?, _owner: owner }))
    }

    fn dest_devx_tir(tir: &Arc<DevxObject>) -> io::Result<Arc<Self>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe { raw::ntcp_mlx5_dr_action_create_dest_devx_tir(tir.as_raw(), &mut ptr) };
        Self::create("mlx5dv_dr_action_create_dest_devx_tir", rc, ptr, DrActionOwner::Tir(Arc::clone(tir)))
    }

    fn dest_table(table: &Arc<DrTable>) -> io::Result<Arc<Self>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe { raw::ntcp_mlx5_dr_action_create_dest_table(table.raw.as_ptr(), &mut ptr) };
        Self::create("mlx5dv_dr_action_create_dest_table", rc, ptr, DrActionOwner::Table(Arc::clone(table)))
    }

    fn tag(tag_value: u32) -> io::Result<Arc<Self>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe { raw::ntcp_mlx5_dr_action_create_tag(tag_value, &mut ptr) };
        Self::create("mlx5dv_dr_action_create_tag", rc, ptr, DrActionOwner::None)
    }

    fn default_miss() -> io::Result<Arc<Self>> {
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe { raw::ntcp_mlx5_dr_action_create_default_miss(&mut ptr) };
        Self::create("mlx5dv_dr_action_create_default_miss", rc, ptr, DrActionOwner::None)
    }
}

#[cfg(feature = "native")]
impl DrRule {
    fn new(matcher: &Arc<DrMatcher>, value: &[u8; OUTER_HEADERS_LEN], actions: Vec<Arc<DrAction>>) -> io::Result<Self> {
        let raw_actions: Vec<*mut c_void> = actions.iter().map(|a| a.raw.as_ptr()).collect();
        let mut ptr = std::ptr::null_mut();
        let rc = unsafe {
            raw::ntcp_mlx5_dr_rule_create(
                matcher.raw.as_ptr(), value.as_ptr(), value.len(), raw_actions.as_ptr(), raw_actions.len(), &mut ptr,
            )
        };
        Ok(Self { raw: dr_check_ptr("mlx5dv_dr_rule_create", rc, ptr)?, _actions: actions, _matcher: Arc::clone(matcher) })
    }
}

#[cfg(feature = "native")]
fn with_context(op: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("{op}: {err}"))
}

#[cfg(feature = "native")]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct MatcherKey { table: DrTableKind, priority: u16, criteria_enable: u8, mask: [u8; OUTER_HEADERS_LEN] }

#[cfg(feature = "native")]
struct RefEntry<T> { val: T, refs: usize }

#[cfg(feature = "native")]
struct SharedArpRule { tir_key: usize, _rule: DrRule, refs: usize }

#[cfg(feature = "native")]
struct FastPathMarkEntry { _rule: DrRule, local_ip: Ipv4Addr, tir_key: usize }

#[cfg(feature = "native")]
struct DrState {
    // Rules drop before matchers, actions, tables, and domain.
    fast_path_marks: HashMap<u64, FastPathMarkEntry>,
    arp_rule: Option<SharedArpRule>,
    root_ipv4_jumps: HashMap<Ipv4Addr, RefEntry<DrRule>>,
    root_arp_jump: Option<RefEntry<DrRule>>,
    base_rules: Vec<DrRule>,
    matchers: HashMap<MatcherKey, Arc<DrMatcher>>,
    tir_actions: HashMap<usize, RefEntry<Arc<DrAction>>>,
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
        let key = MatcherKey { table: kind, priority, criteria_enable: spec.criteria_enable, mask: spec.mask };
        if let Some(existing) = self.matchers.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let matcher = DrMatcher::new(table, priority, spec.criteria_enable, &spec.mask)?;
        if kind == DrTableKind::Software && let Some(hint) = resizable_hint {
            matcher.set_resizable_layout(hint);
        }
        self.matchers.insert(key, Arc::clone(&matcher));
        Ok(matcher)
    }

    fn acquire_tir_action(&mut self, tir: &Arc<DevxObject>) -> io::Result<(usize, Arc<DrAction>)> {
        let key = Arc::as_ptr(tir) as usize;
        if let Some(slot) = self.tir_actions.get_mut(&key) {
            slot.refs += 1;
            return Ok((key, Arc::clone(&slot.val)));
        }
        let action = DrAction::dest_devx_tir(tir)?;
        self.tir_actions.insert(key, RefEntry { val: Arc::clone(&action), refs: 1 });
        Ok((key, action))
    }

    fn release_tir_action(&mut self, key: usize) {
        if let Some(s) = self.tir_actions.get_mut(&key) {
            s.refs = s.refs.saturating_sub(1);
            if s.refs == 0 { self.tir_actions.remove(&key); }
        }
    }

    fn make_root_jump(&mut self, spec: &DrMatchSpec, what: &str) -> io::Result<DrRule> {
        let dest = Arc::clone(self.dest_sw_table_action.as_ref().expect("SW table has dest_table action"));
        let root = Arc::clone(&self.root_table);
        self.get_or_create_matcher(DrTableKind::Root, &root, 0, spec, None)
            .and_then(|matcher| DrRule::new(&matcher, &spec.value, vec![dest]))
            .map_err(|e| with_context(what, e))
    }

    fn acquire_root_ipv4_jump(&mut self, dst: Ipv4Addr) -> io::Result<()> {
        if !self.isolate || self.sw_table.is_none() { return Ok(()); }
        if let Some(e) = self.root_ipv4_jumps.get_mut(&dst) { e.refs += 1; return Ok(()); }
        let what = format!("{} jump for {dst} to the software table", DrTableKind::Root);
        let rule = self.make_root_jump(&DrMatchSpec::ipv4_dst(dst, DrTableKind::Root), &what)?;
        self.root_ipv4_jumps.insert(dst, RefEntry { val: rule, refs: 1 });
        Ok(())
    }

    fn release_root_ipv4_jump(&mut self, dst: Ipv4Addr) {
        if !self.isolate || self.sw_table.is_none() { return; }
        if let Some(e) = self.root_ipv4_jumps.get_mut(&dst) {
            e.refs = e.refs.saturating_sub(1);
            if e.refs == 0 { self.root_ipv4_jumps.remove(&dst); }
        }
    }

    fn acquire_root_arp_jump(&mut self) -> io::Result<()> {
        if !self.isolate || self.sw_table.is_none() { return Ok(()); }
        if let Some(e) = self.root_arp_jump.as_mut() { e.refs += 1; return Ok(()); }
        let what = format!("{} ARP jump to the software table", DrTableKind::Root);
        let rule = self.make_root_jump(&DrMatchSpec::arp(), &what)?;
        self.root_arp_jump = Some(RefEntry { val: rule, refs: 1 });
        Ok(())
    }

    fn release_root_arp_jump(&mut self) {
        if !self.isolate || self.sw_table.is_none() { return; }
        if let Some(e) = self.root_arp_jump.as_mut() {
            e.refs = e.refs.saturating_sub(1);
            if e.refs == 0 { self.root_arp_jump = None; }
        }
    }

    fn acquire_shared_arp_rule(&mut self, dest_tir: &Arc<DevxObject>) -> io::Result<()> {
        let tir_key = Arc::as_ptr(dest_tir) as usize;
        if let Some(existing) = self.arp_rule.as_mut() {
            if existing.tir_key != tir_key {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "ARP steering rule already installed for a different TIR"));
            }
            existing.refs += 1;
            return Ok(());
        }
        let spec = DrMatchSpec::arp();
        let (kind, table) = self.active_table();
        let what = format!("ARP rule in the {kind}");
        let matcher = self.get_or_create_matcher(kind, &table, PRIO_IPV4, &spec, None)
            .map_err(|e| with_context(&what, e))?;
        let (key, action) = self.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![action]) {
            Ok(r) => r,
            Err(e) => { self.release_tir_action(key); return Err(with_context(&what, e)); }
        };
        if let Err(e) = self.acquire_root_arp_jump() {
            drop(rule);
            self.release_tir_action(key);
            return Err(e);
        }
        self.arp_rule = Some(SharedArpRule { tir_key: key, _rule: rule, refs: 1 });
        Ok(())
    }

    fn release_shared_arp_rule(&mut self) {
        let remove = self.arp_rule.as_mut().is_some_and(|e| { e.refs = e.refs.saturating_sub(1); e.refs == 0 });
        if remove && let Some(removed) = self.arp_rule.take() {
            self.release_root_arp_jump();
            drop(removed._rule);
            self.release_tir_action(removed.tir_key);
        }
    }

    fn install_ipv4_rule(
        &mut self,
        prio: u16,
        build_spec: impl FnOnce(DrTableKind) -> io::Result<(DrMatchSpec, String)>,
        dst: Ipv4Addr,
        dest_tir: &Arc<DevxObject>,
        arp_tir: Option<&Arc<DevxObject>>,
    ) -> io::Result<(DrRule, usize, bool)> {
        let (kind, table) = self.active_table();
        let (spec, what) = build_spec(kind)?;
        let matcher = self.get_or_create_matcher(kind, &table, prio, &spec, None)
            .map_err(|e| with_context(&what, e))?;
        let (tir_key, tir_act) = self.acquire_tir_action(dest_tir)?;
        let rule = match DrRule::new(&matcher, &spec.value, vec![tir_act]) {
            Ok(r) => r,
            Err(e) => { self.release_tir_action(tir_key); return Err(with_context(&what, e)); }
        };
        if let Err(e) = self.acquire_root_ipv4_jump(dst) {
            drop(rule);
            self.release_tir_action(tir_key);
            return Err(e);
        }
        let mut has_arp = false;
        if let Some(arp) = arp_tir {
            if let Err(e) = self.acquire_shared_arp_rule(arp) {
                self.release_root_ipv4_jump(dst);
                drop(rule);
                self.release_tir_action(tir_key);
                return Err(e);
            }
            has_arp = true;
        }
        let _ = self.sync_if_sw(DrSyncFlags::SW_HW);
        Ok((rule, tir_key, has_arp))
    }

    fn sync_if_sw(&self, flags: DrSyncFlags) -> io::Result<()> {
        if self.sw_table.is_some() { self.domain.sync(flags) } else { Ok(()) }
    }

    fn alloc_mark_handle(&mut self) -> u64 {
        loop {
            let h = self.next_mark_handle;
            self.next_mark_handle = self.next_mark_handle.wrapping_add(1).max(1);
            if h != 0 && !self.fast_path_marks.contains_key(&h) { return h; }
        }
    }
}

#[cfg(feature = "native")]
struct DrSteeringInner { state: Mutex<DrState>, isolate: bool, active_table: DrTableKind }

/// Thread-safe `mlx5dv_dr` NIC_RX steering manager.
#[cfg(feature = "native")]
#[derive(Clone)]
pub struct DrSteering { inner: Arc<DrSteeringInner> }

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
    pub fn new(ctx: &Arc<DevxContext>, config: DrSteeringConfig, default_tir: Option<Arc<DevxObject>>) -> io::Result<Self> {
        match (config.isolate, &default_tir) {
            (true, Some(_)) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "isolate: true must not install a catch-all default TIR")),
            (false, None) => return Err(io::Error::new(io::ErrorKind::InvalidInput, "isolate: false requires a default catch-all TIR")),
            _ => {}
        }

        let domain = DrDomain::new_nic_rx(ctx)?;
        let root_table = DrTable::new(&domain, 0)?;
        let mut state = DrState {
            fast_path_marks: HashMap::new(), arp_rule: None, root_ipv4_jumps: HashMap::new(),
            root_arp_jump: None, base_rules: Vec::new(), matchers: HashMap::new(),
            tir_actions: HashMap::new(), dest_sw_table_action: None, sw_table: None,
            root_table: Arc::clone(&root_table), domain: Arc::clone(&domain),
            isolate: config.isolate, flow_mark_log_hint: config.flow_mark_log_hint, next_mark_handle: 1,
        };

        let catch_all = DrMatchSpec::catch_all();
        let sw = match DrTable::new_or_errno(&domain, 1)? {
            Ok(sw) => Some(sw),
            Err(rc) if rc == -libc::EOPNOTSUPP => None,
            Err(rc) => return Err(errno_to_io_error("mlx5dv_dr_table_create(level=1)", rc)),
        };
        if let Some(sw) = sw {
            let jump_act = DrAction::dest_table(&sw)?;
            if config.isolate {
                let what = format!("DEFAULT_MISS rule in the {}", DrTableKind::Software);
                let miss_act = DrAction::default_miss()?;
                let m = state.get_or_create_matcher(DrTableKind::Software, &sw, PRIO_DEFAULT_MISS, &catch_all, None)
                    .map_err(|e| with_context(&what, e))?;
                let r = DrRule::new(&m, &catch_all.value, vec![miss_act])
                    .map_err(|e| with_context(&what, e))?;
                state.base_rules.push(r);
            } else {
                let tir = default_tir.as_ref().expect("checked Some");
                let (tir_key, tir_act) = state.acquire_tir_action(tir)?;
                let sw_what = format!("catch-all TIR rule in the {}", DrTableKind::Software);
                let sw_m = state.get_or_create_matcher(DrTableKind::Software, &sw, PRIO_CATCH_ALL, &catch_all, None)
                    .map_err(|e| { state.release_tir_action(tir_key); with_context(&sw_what, e) })?;
                let sw_r = DrRule::new(&sw_m, &catch_all.value, vec![tir_act])
                    .map_err(|e| { state.release_tir_action(tir_key); with_context(&sw_what, e) })?;
                let rt_what = format!("{} catch-all jump to the software table", DrTableKind::Root);
                let rt_m = state.get_or_create_matcher(DrTableKind::Root, &root_table, 0, &catch_all, None)
                    .map_err(|e| with_context(&rt_what, e))?;
                let rt_r = DrRule::new(&rt_m, &catch_all.value, vec![Arc::clone(&jump_act)])
                    .map_err(|e| with_context(&rt_what, e))?;
                // Push SW rule first, then root jump so reverse teardown removes root jump first.
                state.base_rules.extend([sw_r, rt_r]);
            }
            state.sw_table = Some(sw);
            state.dest_sw_table_action = Some(jump_act);
        } else if !config.isolate {
            let tir = default_tir.as_ref().expect("checked Some");
            let (tir_key, tir_act) = state.acquire_tir_action(tir)?;
            let what = format!("catch-all TIR rule in the {}", DrTableKind::Root);
            let m = state.get_or_create_matcher(DrTableKind::Root, &root_table, PRIO_CATCH_ALL, &catch_all, None)
                .map_err(|e| { state.release_tir_action(tir_key); with_context(&what, e) })?;
            match DrRule::new(&m, &catch_all.value, vec![tir_act]) {
                Ok(r) => state.base_rules.push(r),
                Err(e) => { state.release_tir_action(tir_key); return Err(with_context(&what, e)); }
            }
        }

        let active_table = if state.sw_table.is_some() { DrTableKind::Software } else { DrTableKind::Root };
        if active_table == DrTableKind::Software {
            let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        }
        Ok(Self { inner: Arc::new(DrSteeringInner { state: Mutex::new(state), isolate: config.isolate, active_table }) })
    }

    #[inline]
    pub fn active_table(&self) -> DrTableKind {
        self.inner.active_table
    }

    fn steer_ipv4_spec(
        &self,
        prio: u16,
        build_spec: impl FnOnce(DrTableKind) -> io::Result<(DrMatchSpec, String)>,
        dst: Ipv4Addr,
        dest_tir: &Arc<DevxObject>,
        arp_tir: Option<&Arc<DevxObject>>,
    ) -> io::Result<DrFlow> {
        let (rule, tir_key, has_arp_ref) = lock_unpoisoned(&self.inner.state).install_ipv4_rule(prio, build_spec, dst, dest_tir, arp_tir)?;
        Ok(DrFlow { inner: Arc::clone(&self.inner), rules: vec![(rule, Some(dst), tir_key)], has_arp_ref })
    }

    pub fn steer_ipv4(&self, dst: Ipv4Addr, dest_tir: &Arc<DevxObject>) -> io::Result<DrFlow> {
        self.steer_ipv4_spec(PRIO_IPV4, |k| Ok((DrMatchSpec::ipv4_dst(dst, k), format!("steer_ipv4({dst}) rule in the {k}"))), dst, dest_tir, None)
    }

    pub fn steer_ipv4_rss(&self, dst: Ipv4Addr, rss_tir: &Arc<DevxObject>, q0_tir_for_arp: Option<&Arc<DevxObject>>) -> io::Result<DrFlow> {
        self.steer_ipv4_spec(PRIO_IPV4, |k| Ok((DrMatchSpec::ipv4_dst(dst, k), format!("steer_ipv4_rss({dst}) rule in the {k}"))), dst, rss_tir, q0_tir_for_arp)
    }

    pub fn steer_arp(&self, dest_tir: &Arc<DevxObject>) -> io::Result<DrFlow> {
        let mut state = lock_unpoisoned(&self.inner.state);
        state.acquire_shared_arp_rule(dest_tir)?;
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Ok(DrFlow { inner: Arc::clone(&self.inner), rules: Vec::new(), has_arp_ref: true })
    }

    pub fn steer_tcp_port(&self, dst: Ipv4Addr, port: u16, mask: u16, dest_tir: &Arc<DevxObject>) -> io::Result<DrFlow> {
        self.steer_ipv4_spec(
            PRIO_TCP_PORT,
            |k| Ok((DrMatchSpec::tcp_dst_port(dst, port, mask, k)?, format!("steer_tcp_port({dst}, {port:#06x}/{mask:#06x}) rule in the {k}"))),
            dst,
            dest_tir,
            None,
        )
    }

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
        let mut state = lock_unpoisoned(&self.inner.state);
        let (kind, table) = state.active_table();
        let spec = DrMatchSpec::fast_path_flow_mark(local_ip, remote_ip, local_port, remote_port, kind);
        let hint = state.flow_mark_log_hint;
        let matcher = state.get_or_create_matcher(kind, &table, PRIO_FLOW_MARK, &spec, Some(hint)).ok()?;
        let tag_act = DrAction::tag(mark).ok()?;
        let (tir_key, tir_act) = state.acquire_tir_action(dest_tir).ok()?;
        // Non-terminating TAG precedes DEST.
        let rule = match DrRule::new(&matcher, &spec.value, vec![tag_act, tir_act]) {
            Ok(r) => r,
            Err(_) => { state.release_tir_action(tir_key); return None; }
        };
        if state.acquire_root_ipv4_jump(local_ip).is_err() {
            drop(rule);
            state.release_tir_action(tir_key);
            return None;
        }
        let handle = state.alloc_mark_handle();
        state.fast_path_marks.insert(handle, FastPathMarkEntry { _rule: rule, local_ip, tir_key });
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        Some(handle)
    }

    pub fn remove_fast_path_flow_mark(&self, handle: u64) -> bool {
        if handle == 0 { return false; }
        let mut state = lock_unpoisoned(&self.inner.state);
        let Some(entry) = state.fast_path_marks.remove(&handle) else { return false; };
        state.release_root_ipv4_jump(entry.local_ip);
        drop(entry._rule);
        state.release_tir_action(entry.tir_key);
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
        true
    }
}

/// RAII steering rule handle destroying rules before the port/domain tears down.
#[cfg(feature = "native")]
pub struct DrFlow {
    inner: Arc<DrSteeringInner>,
    rules: Vec<(DrRule, Option<Ipv4Addr>, usize)>,
    has_arp_ref: bool,
}

#[cfg(feature = "native")]
impl std::fmt::Debug for DrFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DrFlow").field("rule_count", &self.rules.len()).field("has_arp_ref", &self.has_arp_ref).finish()
    }
}

#[cfg(feature = "native")]
impl Drop for DrFlow {
    fn drop(&mut self) {
        let mut state = lock_unpoisoned(&self.inner.state);
        if self.has_arp_ref {
            state.release_shared_arp_rule();
            self.has_arp_ref = false;
        }
        for (rule, jump_ip, tir_key) in self.rules.drain(..).rev() {
            if let Some(ip) = jump_ip { state.release_root_ipv4_jump(ip); }
            drop(rule);
            state.release_tir_action(tir_key);
        }
        let _ = state.sync_if_sw(DrSyncFlags::SW_HW);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_isolated_and_priorities_are_strictly_ordered() {
        assert!(DrSteeringConfig::default().isolate);
        const {
            assert!(PRIO_FLOW_MARK < PRIO_TCP_PORT && PRIO_TCP_PORT < PRIO_IPV4 && PRIO_IPV4 < PRIO_CATCH_ALL && PRIO_CATCH_ALL < PRIO_DEFAULT_MISS);
        }
    }

    #[test]
    fn match_specs_encode_connectx_prm_offsets_and_validate() {
        let ca = DrMatchSpec::catch_all();
        assert_eq!((ca.criteria_enable, ca.mask, ca.value), (MATCH_CRITERIA_NONE, [0; OUTER_HEADERS_LEN], [0; OUTER_HEADERS_LEN]));
        ca.validate().unwrap();

        for (table, ip_ver_mask) in [(DrTableKind::Root, 0x1eu8), (DrTableKind::Software, 0x08u8)] {
            let v4 = DrMatchSpec::ipv4_dst(Ipv4Addr::new(10, 20, 30, 40), table);
            v4.validate().unwrap();
            assert_eq!((v4.criteria_enable, &v4.mask[6..8], &v4.value[6..8], v4.mask[18], v4.value[18]), (MATCH_CRITERIA_OUTER_HEADERS, &[0, 0][..], &[0, 0][..], ip_ver_mask, 0x08), "{table}");
            assert_eq!((&v4.mask[48..60], &v4.mask[60..64], &v4.value[60..64]), (&[0u8; 12][..], &[0xff; 4][..], &[10, 20, 30, 40][..]));
            assert_eq!((&v4.mask[16..18], &v4.mask[20..24], &v4.mask[44..48]), (&[0; 2][..], &[0; 4][..], &[0; 4][..]));
        }

        let arp = DrMatchSpec::arp();
        arp.validate().unwrap();
        assert_eq!((arp.criteria_enable, &arp.mask[6..8], &arp.value[6..8]), (MATCH_CRITERIA_OUTER_HEADERS, &[0xff, 0xff][..], &[0x08, 0x06][..]));
        assert!(arp.mask[..6].iter().chain(&arp.mask[8..]).all(|&b| b == 0));

        let dst = Ipv4Addr::new(192, 168, 1, 9);
        let tp = DrMatchSpec::tcp_dst_port(dst, 0x1f40, 0xfffc, DrTableKind::Software).unwrap();
        tp.validate().unwrap();
        assert_eq!((tp.mask[16], tp.value[16], &tp.mask[22..24], &tp.value[22..24], &tp.mask[20..22]), (0xff, IPPROTO_TCP, &0xfffcu16.to_be_bytes()[..], &0x1f40u16.to_be_bytes()[..], &[0, 0][..]));
        let all_tcp = DrMatchSpec::tcp_dst_port(dst, 0, 0, DrTableKind::Software).unwrap();
        all_tcp.validate().unwrap();
        assert_eq!(&all_tcp.mask[22..24], &[0, 0]);
        assert_eq!(DrMatchSpec::tcp_dst_port(dst, 0x1f41, 0xfffc, DrTableKind::Software).unwrap_err().kind(), io::ErrorKind::InvalidInput);

        let fm = DrMatchSpec::fast_path_flow_mark(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), 8080, 54321, DrTableKind::Software);
        fm.validate().unwrap();
        assert_eq!((fm.value[16], fm.mask[16], &fm.value[44..48], &fm.mask[44..48], &fm.value[60..64], &fm.mask[60..64]), (IPPROTO_TCP, 0xff, &[10, 0, 0, 1][..], &[0xff; 4][..], &[10, 0, 0, 2][..], &[0xff; 4][..]));
        assert_eq!((&fm.value[20..22], &fm.mask[20..22], &fm.value[22..24], &fm.mask[22..24]), (&54321u16.to_be_bytes()[..], &[0xff, 0xff][..], &8080u16.to_be_bytes()[..], &[0xff, 0xff][..]));
        for (raw, exp) in [(0, None), (1, Some(1)), (MAX_FLOW_TAG, Some(MAX_FLOW_TAG)), (MAX_FLOW_TAG + 1, None)] {
            assert_eq!(validate_flow_mark(raw), exp);
        }

        let mut bad = DrMatchSpec::ipv4_dst(Ipv4Addr::new(10, 0, 0, 1), DrTableKind::Root);
        bad.value[22] = 0x12;
        assert_eq!(bad.validate().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        let mut bad_empty = DrMatchSpec::catch_all();
        bad_empty.mask[6] = 0xff;
        assert_eq!(bad_empty.validate().unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn ipv4_specs_satisfy_target_table_and_fail_other_table() {
        let ip_ver = |b: &[u8; OUTER_HEADERS_LEN]| (b[OFF_IP_VERSION_BYTE] >> 1) & 0x0f;
        let sw_ok = |s: &DrMatchSpec| { let (m, v) = (ip_ver(&s.mask), ip_ver(&s.value)); m == 0 || ((m == 4 || m == 6) && v == m) };
        let root_ok = |s: &DrMatchSpec| {
            let m = ip_ver(&s.mask);
            if m != 0 { m == 0x0f } else { !s.mask[32..64].iter().any(|&b| b != 0) || s.mask[6..8] == [0xff, 0xff] }
        };
        let specs = |t: DrTableKind| {
            let (l, r) = (Ipv4Addr::new(10, 10, 1, 10), Ipv4Addr::new(10, 10, 1, 1));
            vec![
                ("catch_all", DrMatchSpec::catch_all()),
                ("arp", DrMatchSpec::arp()),
                ("ipv4_dst", DrMatchSpec::ipv4_dst(l, t)),
                ("tcp_dst_port(full)", DrMatchSpec::tcp_dst_port(l, 8080, 0xffff, t).unwrap()),
                ("tcp_dst_port(partial)", DrMatchSpec::tcp_dst_port(l, 0x1f40, 0xfffc, t).unwrap()),
                ("tcp_dst_port(any)", DrMatchSpec::tcp_dst_port(l, 0, 0, t).unwrap()),
                ("tcp_4tuple", DrMatchSpec::tcp_4tuple(r, l, 40000, 8080, t)),
                ("fast_path_flow_mark", DrMatchSpec::fast_path_flow_mark(l, r, 8080, 40000, t)),
            ]
        };
        for ((name, sw), (_, rt)) in specs(DrTableKind::Software).iter().zip(&specs(DrTableKind::Root)) {
            sw.validate().unwrap();
            rt.validate().unwrap();
            assert!(sw_ok(sw) && root_ok(rt), "{name}");
            if ip_ver(&sw.mask) != 0 {
                assert_ne!(sw, rt, "{name}");
                assert!(!root_ok(sw) && !sw_ok(rt), "{name}");
                assert_eq!((&sw.mask[6..8], &sw.value[6..8], ip_ver(&sw.mask), ip_ver(&sw.value), sw.mask[18] & !0x1e), (&[0, 0][..], &[0, 0][..], 4, 4, 0), "{name}");
                assert_eq!((&rt.mask[6..8], &rt.value[6..8], ip_ver(&rt.mask), ip_ver(&rt.value), rt.mask[18] & !0x1e), (&[0, 0][..], &[0, 0][..], 0x0f, 4, 0), "{name}");
            } else {
                assert_eq!(sw, rt, "{name}");
            }
        }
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
