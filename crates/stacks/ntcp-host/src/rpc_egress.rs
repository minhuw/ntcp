//! Frozen contract for the L1D-resident 32-byte L2+L3 `EgressPrefix` table
//! and vertical AVX2/SIMD RX validate + 34-byte TX emit helpers.
//!
//! `EgressPrefix` stores the 30-byte static Ethernet + IPv4 prefix (`dst_mac`,
//! `src_mac`, `0x0800`, `ver/ihl/dscp`, `tot_len=0`, `ip_id=0`, `DF=1`,
//! `ttl/proto=6`, `csum=0`, `local_ip`) plus `mtu_payload: u16` at bytes
//! `30..32`. TX emission writes the full 34-byte Eth+IPv4 header (`bytes[0..30]`
//! + `peer_ipv4_be[30..34]`) as one 32-byte store `[0..32]` plus one 2-byte
//! non-overlapping store `[32..34]` (zero store-forwarding hazard).

use ntcp::{ConnectionId, Endpoint, Instant};

use crate::Host;

/// Maximum entries in the L1D-resident neighbor/prefix table (`64 × 32 B = 2 KiB`).
pub const RPC_EGRESS_MAX_ENTRIES: usize = 64;

/// Sentinel index for an absent [`EgressPrefix`] entry (matches `ntcp::RPC_NONE_U16`).
pub const RPC_EGRESS_NONE: u16 = ntcp::RPC_NONE_U16;

/// Complete Ethernet + IPv4 header length emitted on the RPC fast path.
pub const RPC_ETH_IPV4_LEN: usize = 34;

/// 32-byte L1D-resident Ethernet + IPv4 egress prefix.
///
/// Layout:
/// - `bytes[0..6]`: destination MAC
/// - `bytes[6..12]`: source MAC
/// - `bytes[12..14]`: EtherType `0x0800`
/// - `bytes[14..16]`: IPv4 `ver=4, ihl=5` (`0x45`), DSCP/ECN
/// - `bytes[16..18]`: `0x0000` placeholder for big-endian `ip_total_len`
/// - `bytes[18..22]`: `[0, 0, 0x40, 0]` (`ip_id = 0`, `DF = 1`, RFC 6864 §4.1)
/// - `bytes[22..24]`: `[ttl, 6]` (TCP)
/// - `bytes[24..26]`: `0x0000` header checksum (for HW TX IPv4 checksum offload)
/// - `bytes[26..30]`: local source IPv4 address (network byte order)
/// - `mtu_payload`: maximum TCP segment length (IP MTU minus 20 B IPv4 header)
#[repr(C, align(32))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressPrefix {
    pub bytes: [u8; 30],
    pub mtu_payload: u16,
}

impl Default for EgressPrefix {
    fn default() -> Self {
        Self {
            bytes: [0; 30],
            mtu_payload: 0,
        }
    }
}

impl EgressPrefix {
    #[inline]
    pub const fn local_ipv4_be(&self) -> u32 {
        u32::from_ne_bytes([
            self.bytes[26],
            self.bytes[27],
            self.bytes[28],
            self.bytes[29],
        ])
    }
}

const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(size_of::<EgressPrefix>() == 32);
    assert!(align_of::<EgressPrefix>() == 32);
    assert!(offset_of!(EgressPrefix, bytes) == 0);
    assert!(offset_of!(EgressPrefix, mtu_payload) == 30);
};

/// Result of fast-path L2+L3 Ethernet + optionless IPv4/TCP RX validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcRxL2L3<'a> {
    /// Peer source IPv4 address in network byte order.
    pub peer_ipv4_be: u32,
    /// Local destination IPv4 address in network byte order.
    pub local_ipv4_be: u32,
    /// Complete IPv4 datagram length (`>= 40`).
    pub ip_total_len: u16,
    /// Validated TCP header + payload slice (`&frame[34..14 + ip_total_len]`).
    pub tcp_bytes: &'a [u8],
}

/// L1D-resident table of up to [`RPC_EGRESS_MAX_ENTRIES`] neighbor/interface
/// egress prefixes.
///
/// Contract shell only; `impl-host` implements lookup/update/invalidation and
/// wires it into `Host` route/ARP/PMTU transitions.
#[derive(Clone, Debug)]
pub struct RpcEgressTable {
    entries: [EgressPrefix; RPC_EGRESS_MAX_ENTRIES],
    len: u16,
    generation: u64,
    local_mac: [u8; 6],
    local_ipv4_be: u32,
}

impl Default for RpcEgressTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RpcEgressTable {
    pub const fn new() -> Self {
        Self {
            entries: [EgressPrefix {
                bytes: [0; 30],
                mtu_payload: 0,
            }; RPC_EGRESS_MAX_ENTRIES],
            len: 0,
            generation: 0,
            local_mac: [0; 6],
            local_ipv4_be: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub const fn local_mac(&self) -> [u8; 6] {
        self.local_mac
    }

    #[inline]
    pub const fn local_ipv4_be(&self) -> u32 {
        self.local_ipv4_be
    }

    #[inline]
    pub fn get(&self, neigh_id: u16) -> Option<&EgressPrefix> {
        let index = usize::from(neigh_id);
        (index < usize::from(self.len)).then(|| &self.entries[index])
    }

    #[inline]
    pub fn set_local_identity(&mut self, local_mac: [u8; 6], local_ipv4_be: u32) {
        self.local_mac = local_mac;
        self.local_ipv4_be = local_ipv4_be;
    }

    #[inline]
    pub fn upsert(&mut self, _prefix: EgressPrefix) -> Option<u16> {
        None
    }

    #[inline]
    pub fn update_mac(&mut self, _neigh_id: u16, _dst_mac: [u8; 6]) {}

    #[inline]
    pub fn invalidate_all(&mut self) {
        self.len = 0;
        self.generation = self.generation.wrapping_add(1);
    }
}

/// Validate an incoming Ethernet + optionless IPv4/TCP frame in one pass.
///
/// Contract stub returning `None`; `impl-host` implements the vertical AVX2/SSE
/// validator with hardware L3/L4 checksum trust (`l3_good && l4_good`).
#[inline]
pub fn validate_rx_eth_ipv4_tcp<'a>(
    _frame: &'a [u8],
    _local_mac: [u8; 6],
    _local_ipv4_be: u32,
    _l3_good: bool,
    _l4_good: bool,
) -> Option<RpcRxL2L3<'a>> {
    None
}

/// Emit a complete 34-byte Ethernet + IPv4 header from a 32-byte `EgressPrefix`,
/// patching big-endian `ip_total_len` (`16..18`) and `peer_ipv4_be` (`30..34`).
///
/// Contract stub; `impl-host` replaces with register-blended AVX2 `1×32B [0..32]`
/// + `1×2B [32..34]` non-overlapping stores.
#[inline]
pub fn emit_tx_eth_ipv4_34b(
    prefix: &EgressPrefix,
    peer_ipv4_be: u32,
    ip_total_len: u16,
    out_34b: &mut [u8; RPC_ETH_IPV4_LEN],
) {
    out_34b[..30].copy_from_slice(&prefix.bytes);
    out_34b[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
    out_34b[30..34].copy_from_slice(&peer_ipv4_be.to_ne_bytes());
}

/// Frozen cross-crate `Host` hooks for the Tier A/B RPC fast path.
///
/// Default contract stubs return `None` so existing behavior is untouched until
/// `impl-host` wires `RpcEgressTable` into `Host`.
impl Host {
    /// Access the L1D-resident egress prefix table when RPC fast egress is active.
    #[inline]
    pub fn rpc_egress_table(&self) -> Option<&RpcEgressTable> {
        None
    }

    /// Resolve or refresh a live connection's `EgressPrefix` entry and publish
    /// `(neigh_id, mtu_payload)` to `endpoint.rpc_set_fast_egress`.
    #[inline]
    pub fn rpc_prepare_fast_egress(
        &mut self,
        _endpoint: &mut Endpoint,
        _id: ConnectionId,
        _now: Instant,
    ) -> Option<u16> {
        None
    }
}
