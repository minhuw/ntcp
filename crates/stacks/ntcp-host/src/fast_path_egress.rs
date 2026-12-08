//! L1D-resident 32-byte L2+L3 `EgressPrefix` table and vertical 256-bit AVX2
//! (with portable scalar fallback) RX validate + 34-byte TX emit helpers.
//!
//! `EgressPrefix` stores the 30-byte static Ethernet + IPv4 prefix (`dst_mac`,
//! `src_mac`, `0x0800`, `ver/ihl/dscp`, `tot_len=0`, `ip_id=0`, `DF=1`,
//! `ttl/proto=6`, `csum=0`, `local_ip`) plus `mtu_payload: u16` at bytes
//! `30..32`. TX emission writes the full 34-byte Eth+IPv4 header (`bytes[0..30]`
//! + `peer_ipv4_be[30..34]`) as one 32-byte store `[0..32]` plus one 2-byte
//! non-overlapping store `[32..34]` (zero store-forwarding hazard, 256-bit
//! `ymm` only — never 512-bit `zmm`).

use core::net::IpAddr;

use ntcp::{ConnectionId, Endpoint, Instant, State};
use ntcp_path::{LinkId, PathStatus, ResolvedNextHop};

use crate::{Forwarding, Host, Ipv4Receive, FastPathLinkEncap};

/// Maximum entries in the L1D-resident neighbor/prefix table (`64 × 32 B = 2 KiB`).
pub const FAST_PATH_EGRESS_MAX_ENTRIES: usize = 64;

/// Sentinel index for an absent [`EgressPrefix`] entry (matches `ntcp::FAST_PATH_NONE_U16`).
pub const FAST_PATH_EGRESS_NONE: u16 = ntcp::FAST_PATH_NONE_U16;

/// Complete Ethernet + IPv4 header length emitted on the RPC fast path.
pub const FAST_PATH_ETH_IPV4_LEN: usize = 34;

/// Complete optionless IPv4 header length emitted on a Layer-3 (`PacketLayer::Ip`)
/// RPC fast path.
pub const FAST_PATH_IPV4_LEN: usize = 20;

/// Minimum Ethernet + optionless IPv4 + optionless TCP frame length (14 + 20 + 20).
const MIN_ETH_IPV4_TCP_FRAME_LEN: usize = 54;

/// Minimum optionless IPv4 + optionless TCP datagram length (20 + 20).
const MIN_IPV4_TCP_LEN: usize = 40;

const ETH_HEADER_LEN: usize = 14;
const IPV4_HEADER_LEN: usize = 20;
const PROTOCOL_TCP: u8 = 6;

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
    /// Construct an optionless IPv4/TCP Ethernet egress prefix (`ip_id = 0`,
    /// `DF = 1` per RFC 6864 §4.1, `csum = 0` for HW offload).
    #[inline]
    pub const fn new(
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        local_ip: [u8; 4],
        dscp_ecn: u8,
        ttl: u8,
        mtu_payload: u16,
    ) -> Self {
        Self {
            bytes: [
                dst_mac[0],
                dst_mac[1],
                dst_mac[2],
                dst_mac[3],
                dst_mac[4],
                dst_mac[5],
                src_mac[0],
                src_mac[1],
                src_mac[2],
                src_mac[3],
                src_mac[4],
                src_mac[5],
                0x08,
                0x00,
                0x45,
                dscp_ecn,
                0x00,
                0x00,
                0x00,
                0x00,
                0x40,
                0x00,
                ttl,
                PROTOCOL_TCP,
                0x00,
                0x00,
                local_ip[0],
                local_ip[1],
                local_ip[2],
                local_ip[3],
            ],
            mtu_payload,
        }
    }

    /// Construct an optionless IPv4/TCP Layer-3 egress prefix (`bytes[0..14]`
    /// zeroed, IPv4 template in `bytes[14..30]`, `ip_id = 0`, `DF = 1` per
    /// RFC 6864 §4.1, `csum = 0` for offload or SW fill).
    #[inline]
    pub const fn new_ip(
        local_ip: [u8; 4],
        dscp_ecn: u8,
        ttl: u8,
        mtu_payload: u16,
    ) -> Self {
        Self {
            bytes: [
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0x45,
                dscp_ecn,
                0x00,
                0x00,
                0x00,
                0x00,
                0x40,
                0x00,
                ttl,
                PROTOCOL_TCP,
                0x00,
                0x00,
                local_ip[0],
                local_ip[1],
                local_ip[2],
                local_ip[3],
            ],
            mtu_payload,
        }
    }

    #[inline]
    pub const fn local_ipv4_be(&self) -> u32 {
        u32::from_ne_bytes([
            self.bytes[26],
            self.bytes[27],
            self.bytes[28],
            self.bytes[29],
        ])
    }

    #[inline]
    pub const fn dst_mac(&self) -> [u8; 6] {
        [
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
            self.bytes[4],
            self.bytes[5],
        ]
    }

    #[inline]
    pub const fn src_mac(&self) -> [u8; 6] {
        [
            self.bytes[6],
            self.bytes[7],
            self.bytes[8],
            self.bytes[9],
            self.bytes[10],
            self.bytes[11],
        ]
    }

    #[inline]
    pub const fn local_ip(&self) -> [u8; 4] {
        [
            self.bytes[26],
            self.bytes[27],
            self.bytes[28],
            self.bytes[29],
        ]
    }

    #[inline]
    pub const fn dscp_ecn(&self) -> u8 {
        self.bytes[15]
    }

    #[inline]
    pub const fn ttl(&self) -> u8 {
        self.bytes[22]
    }

    /// Compute the exact RFC 791/1071 IPv4 header checksum (host-order `u16`,
    /// written big-endian on the wire) for this prefix with `peer_ipv4_be` and
    /// `ip_total_len`. Matches `ntcp-ip::write_connected_header`.
    #[inline]
    pub const fn ipv4_header_checksum(&self, peer_ipv4_be: u32, ip_total_len: u16) -> u16 {
        let w0 = u16::from_be_bytes([self.bytes[14], self.bytes[15]]) as u32;
        let w1 = ip_total_len as u32;
        // w2 = ip_id (0x0000), w3 = DF (0x4000)
        let w2 = u16::from_be_bytes([self.bytes[18], self.bytes[19]]) as u32;
        let w3 = u16::from_be_bytes([self.bytes[20], self.bytes[21]]) as u32;
        let w4 = u16::from_be_bytes([self.bytes[22], self.bytes[23]]) as u32;
        let w6 = u16::from_be_bytes([self.bytes[26], self.bytes[27]]) as u32;
        let w7 = u16::from_be_bytes([self.bytes[28], self.bytes[29]]) as u32;
        let peer = peer_ipv4_be.to_ne_bytes();
        let w8 = u16::from_be_bytes([peer[0], peer[1]]) as u32;
        let w9 = u16::from_be_bytes([peer[2], peer[3]]) as u32;
        let sum = w0 + w1 + w2 + w3 + w4 + w6 + w7 + w8 + w9;
        let sum = (sum & 0xffff) + (sum >> 16);
        !((sum as u16).wrapping_add((sum >> 16) as u16))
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
pub struct FastPathRxL2L3<'a> {
    /// Peer source IPv4 address in network byte order.
    pub peer_ipv4_be: u32,
    /// Local destination IPv4 address in network byte order.
    pub local_ipv4_be: u32,
    /// Complete IPv4 datagram length (`>= 40`).
    pub ip_total_len: u16,
    /// Validated TCP header + payload slice (`&frame[34..14 + ip_total_len]`).
    pub tcp_bytes: &'a [u8],
}

/// Cold control-plane metadata for one `FastPathEgressTable` entry, stored after
/// `entries` so hot TX never pulls it into L1D.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EntryMeta {
    link: Option<LinkId>,
    next_hop_ipv4_be: u32,
    has_arp_next_hop: bool,
}

impl EntryMeta {
    const EMPTY: Self = Self {
        link: None,
        next_hop_ipv4_be: 0,
        has_arp_next_hop: false,
    };
}

/// L1D-resident table of up to [`FAST_PATH_EGRESS_MAX_ENTRIES`] neighbor/interface
/// egress prefixes.
#[derive(Clone, Debug)]
pub struct FastPathEgressTable {
    entries: [EgressPrefix; FAST_PATH_EGRESS_MAX_ENTRIES],
    len: u16,
    arp_count: u16,
    generation: u64,
    local_mac: [u8; 6],
    layer_ip: bool,
    local_ipv4_be: u32,
    meta: [EntryMeta; FAST_PATH_EGRESS_MAX_ENTRIES],
}

impl Default for FastPathEgressTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FastPathEgressTable {
    pub const fn new() -> Self {
        Self {
            entries: [EgressPrefix {
                bytes: [0; 30],
                mtu_payload: 0,
            }; FAST_PATH_EGRESS_MAX_ENTRIES],
            len: 0,
            arp_count: 0,
            generation: 0,
            local_mac: [0; 6],
            layer_ip: false,
            local_ipv4_be: 0,
            meta: [EntryMeta::EMPTY; FAST_PATH_EGRESS_MAX_ENTRIES],
        }
    }

    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[inline(always)]
    pub const fn local_mac(&self) -> [u8; 6] {
        self.local_mac
    }

    #[inline(always)]
    pub const fn local_ipv4_be(&self) -> u32 {
        self.local_ipv4_be
    }

    #[inline(always)]
    pub const fn is_ip_layer(&self) -> bool {
        self.layer_ip
    }

    #[inline(always)]
    pub const fn has_arp_entries(&self) -> bool {
        self.arp_count != 0
    }

    #[inline(always)]
    pub fn get(&self, neigh_id: u16) -> Option<&EgressPrefix> {
        let index = usize::from(neigh_id);
        if index < usize::from(self.len) {
            self.entries.get(index)
        } else {
            None
        }
    }

    #[inline]
    pub fn set_local_identity(&mut self, local_mac: [u8; 6], local_ipv4_be: u32) {
        self.local_mac = local_mac;
        self.layer_ip = false;
        self.local_ipv4_be = local_ipv4_be;
    }

    #[inline]
    pub fn set_local_ip_identity(&mut self, local_ipv4_be: u32) {
        self.local_mac = [0; 6];
        self.layer_ip = true;
        self.local_ipv4_be = local_ipv4_be;
    }

    /// Intern or retrieve a non-ARP egress prefix entry by exact equality.
    #[inline]
    pub fn upsert(&mut self, prefix: EgressPrefix) -> Option<u16> {
        let len = usize::from(self.len);
        for i in 0..len {
            if !self.meta[i].has_arp_next_hop && self.entries[i] == prefix {
                return Some(i as u16);
            }
        }
        if len >= FAST_PATH_EGRESS_MAX_ENTRIES {
            return None;
        }
        self.entries[len] = prefix;
        self.meta[len] = EntryMeta::EMPTY;
        self.len = (len + 1) as u16;
        Some(len as u16)
    }

    /// Intern or retrieve an egress prefix keyed by `(dst_mac, src_mac,
    /// local_ip, dscp_ecn, ttl, mtu_payload)`.
    #[inline]
    pub fn intern(
        &mut self,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        local_ip: [u8; 4],
        dscp_ecn: u8,
        ttl: u8,
        mtu_payload: u16,
    ) -> Option<u16> {
        self.upsert(EgressPrefix::new(
            dst_mac,
            src_mac,
            local_ip,
            dscp_ecn,
            ttl,
            mtu_payload,
        ))
    }

    /// Look up an existing prefix entry matching `(dst_mac, src_mac, local_ip,
    /// dscp_ecn, ttl, mtu_payload)`.
    #[inline]
    pub fn lookup(
        &self,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        local_ip: [u8; 4],
        dscp_ecn: u8,
        ttl: u8,
        mtu_payload: u16,
    ) -> Option<u16> {
        let needle = EgressPrefix::new(dst_mac, src_mac, local_ip, dscp_ecn, ttl, mtu_payload);
        let len = usize::from(self.len);
        for i in 0..len {
            if self.entries[i] == needle {
                return Some(i as u16);
            }
        }
        None
    }

    /// Update the destination MAC of one prefix entry in place.
    #[inline]
    pub fn update_mac(&mut self, neigh_id: u16, dst_mac: [u8; 6]) {
        let index = usize::from(neigh_id);
        if index < usize::from(self.len) {
            self.entries[index].bytes[0..6].copy_from_slice(&dst_mac);
        }
    }

    /// Update the destination MAC in place for every ARP-backed entry targeting
    /// `next_hop_ipv4_be`, without invalidating `neigh_id`s or per-connection
    /// state. Returns the number of entries updated.
    #[inline]
    pub fn update_peer_mac(&mut self, next_hop_ipv4_be: u32, dst_mac: [u8; 6]) -> usize {
        let mut updated = 0;
        let len = usize::from(self.len);
        for i in 0..len {
            let meta = self.meta[i];
            if meta.has_arp_next_hop && meta.next_hop_ipv4_be == next_hop_ipv4_be {
                self.entries[i].bytes[0..6].copy_from_slice(&dst_mac);
                updated += 1;
            }
        }
        updated
    }

    /// Intern or retrieve an ARP-backed prefix entry keyed by `(link,
    /// next_hop_ipv4_be, src_mac, local_ip, dscp_ecn, ttl, mtu_payload)`.
    ///
    /// Keeping distinct `(link, next_hop_ipv4_be)` keys ensures a future ARP
    /// update for one next hop updates only its own prefix entries in place.
    #[inline]
    pub(crate) fn intern_arp(
        &mut self,
        link: LinkId,
        next_hop_ipv4_be: u32,
        prefix: EgressPrefix,
    ) -> Option<u16> {
        let len = usize::from(self.len);
        for i in 0..len {
            let meta = self.meta[i];
            if meta.has_arp_next_hop
                && meta.link == Some(link)
                && meta.next_hop_ipv4_be == next_hop_ipv4_be
                && self.entries[i].bytes[6..30] == prefix.bytes[6..30]
                && self.entries[i].mtu_payload == prefix.mtu_payload
            {
                self.entries[i].bytes[0..6].copy_from_slice(&prefix.bytes[0..6]);
                return Some(i as u16);
            }
        }
        if len >= FAST_PATH_EGRESS_MAX_ENTRIES {
            return None;
        }
        self.entries[len] = prefix;
        self.meta[len] = EntryMeta {
            link: Some(link),
            next_hop_ipv4_be,
            has_arp_next_hop: true,
        };
        self.len = (len + 1) as u16;
        self.arp_count += 1;
        Some(len as u16)
    }

    #[inline]
    pub(crate) fn arp_entry_meta(&self, index: usize) -> Option<(LinkId, u32)> {
        if index >= usize::from(self.len) {
            return None;
        }
        let meta = self.meta[index];
        meta.has_arp_next_hop
            .then_some(meta.link.map(|link| (link, meta.next_hop_ipv4_be)))
            .flatten()
    }

    #[inline]
    pub fn invalidate_all(&mut self) {
        self.len = 0;
        self.arp_count = 0;
        self.generation = self.generation.wrapping_add(1);
    }
}

/// Verify a 20-byte IPv4 base header checksum in software when NIC L3 checksum
/// offload did not validate it (`!l3_good`).
#[cold]
#[inline]
fn ipv4_header_checksum_ok(hdr: &[u8; IPV4_HEADER_LEN]) -> bool {
    let mut sum = 0u32;
    let mut i = 0;
    while i < IPV4_HEADER_LEN {
        sum += u32::from(u16::from_be_bytes([hdr[i], hdr[i + 1]]));
        i += 2;
    }
    let sum = (sum & 0xffff) + (sum >> 16);
    (sum as u16).wrapping_add((sum >> 16) as u16) == 0xffff
}

/// Verify an IPv4/TCP transport checksum in software using the IPv4 TCP
/// pseudo-header (`peer_ipv4_be`, `local_ipv4_be`, proto=6, `tcp_bytes.len()`).
///
/// `tcp_bytes` MUST be sliced to the exact IP payload length (`ip_total_len - 20`),
/// excluding any Ethernet minimum-frame trailer padding.
#[inline]
pub fn verify_rx_tcp_ipv4_checksum(
    peer_ipv4_be: u32,
    local_ipv4_be: u32,
    tcp_bytes: &[u8],
) -> bool {
    if tcp_bytes.len() < 20 || tcp_bytes.len() > u16::MAX as usize {
        return false;
    }
    let peer = peer_ipv4_be.to_ne_bytes();
    let local = local_ipv4_be.to_ne_bytes();
    let pseudo = u64::from(u16::from_be_bytes([peer[0], peer[1]]))
        + u64::from(u16::from_be_bytes([peer[2], peer[3]]))
        + u64::from(u16::from_be_bytes([local[0], local[1]]))
        + u64::from(u16::from_be_bytes([local[2], local[3]]))
        + u64::from(PROTOCOL_TCP)
        + tcp_bytes.len() as u64;
    ntcp_ip_common::checksum_with_sum(tcp_bytes, pseudo) == 0
}

/// 32-byte vertical bitmask over `frame[0..32]` for single-`vptest` L2+L3
/// validation:
/// - `[0..6]`: Ethernet destination MAC (`0xFF`)
/// - `[12..14]`: EtherType `0x0800` (`0xFF`)
/// - `[14]`: IPv4 `ver=4, ihl=5` (`0xFF`)
/// - `[20..22]`: flags/frag_off: reserved (`0x80`), MF (`0x20`), offset
///   (`0x1FFF`) must be zero; DF (`0x40`) is ignored (`0xBF, 0xFF`)
/// - `[23]`: IPv4 protocol `6` (TCP) (`0xFF`)
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "avx2"),
    all(test, target_arch = "x86_64")
))]
#[repr(align(32))]
struct AlignedMask([u8; 32]);

#[cfg(any(
    all(target_arch = "x86_64", target_feature = "avx2"),
    all(test, target_arch = "x86_64")
))]
static RX_L2L3_MASK: AlignedMask = AlignedMask([
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // 0..6: dst MAC
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 6..12: src MAC
    0xFF, 0xFF, // 12..14: EtherType
    0xFF, // 14: ver_ihl
    0x00, // 15: DSCP/ECN
    0x00, 0x00, // 16..18: ip_total_len
    0x00, 0x00, // 18..20: ip_id
    0xBF, 0xFF, // 20..22: flags/frag (ignore DF 0x40)
    0x00, // 22: TTL
    0xFF, // 23: protocol
    0x00, 0x00, // 24..26: checksum
    0x00, 0x00, 0x00, 0x00, // 26..30: src IPv4
    0x00, 0x00, // 30..32: dst IPv4 (checked as full u32 at 30..34)
]);

#[cfg(any(
    all(target_arch = "x86_64", target_feature = "avx2"),
    all(test, target_arch = "x86_64")
))]
#[cfg_attr(target_feature = "avx2", inline(always))]
#[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"), inline)]
unsafe fn validate_rx_eth_ipv4_tcp_avx2<'a, const ALLOW_SW_L4: bool>(
    frame: &'a [u8],
    local_mac: [u8; 6],
    local_ipv4_be: u32,
    l3_good: bool,
    l4_good: bool,
) -> Option<FastPathRxL2L3<'a>> {
    use core::arch::x86_64::{
        __m256i, _mm256_load_si256, _mm256_loadu_si256, _mm256_set_epi64x, _mm256_testz_si256,
        _mm256_xor_si256,
    };

    if (!ALLOW_SW_L4 && !l4_good)
        || frame.len() < MIN_ETH_IPV4_TCP_FRAME_LEN
        || local_ipv4_be == 0
    {
        return None;
    }

    let e0 = u64::from_le_bytes([
        local_mac[0],
        local_mac[1],
        local_mac[2],
        local_mac[3],
        local_mac[4],
        local_mac[5],
        0,
        0,
    ]) as i64;
    const E1: i64 = u64::from_le_bytes([0, 0, 0, 0, 0x08, 0x00, 0x45, 0x00]) as i64;
    const E2: i64 = u64::from_le_bytes([0, 0, 0, 0, 0, 0, 0, PROTOCOL_TCP]) as i64;

    // SAFETY: `frame.len() >= 54 >= 34`, `RX_L2L3_MASK` is 32-byte aligned,
    // and AVX2 is guaranteed by `#[target_feature(enable = "avx2")]`.
    let hdr_ok = unsafe {
        let hdr = _mm256_loadu_si256(frame.as_ptr().cast::<__m256i>());
        let expected = _mm256_set_epi64x(0, E2, E1, e0);
        let mask = _mm256_load_si256(RX_L2L3_MASK.0.as_ptr().cast::<__m256i>());
        let diff = _mm256_xor_si256(hdr, expected);
        _mm256_testz_si256(diff, mask) != 0
    };

    let dst_ip_be = u32::from_ne_bytes([frame[30], frame[31], frame[32], frame[33]]);
    if !hdr_ok || dst_ip_be != local_ipv4_be {
        return None;
    }

    let ip_total_len = u16::from_be_bytes([frame[16], frame[17]]);
    let ip_len = usize::from(ip_total_len);
    if ip_len < MIN_IPV4_TCP_LEN || ip_len > frame.len() - ETH_HEADER_LEN {
        return None;
    }

    if !l3_good {
        let ipv4_hdr: &[u8; IPV4_HEADER_LEN] = frame[ETH_HEADER_LEN..FAST_PATH_ETH_IPV4_LEN]
            .try_into()
            .unwrap();
        if !ipv4_header_checksum_ok(ipv4_hdr) {
            return None;
        }
    }

    let peer_ipv4_be = u32::from_ne_bytes([frame[26], frame[27], frame[28], frame[29]]);
    // Slice to exact IP payload end (`14 + ip_len`) so short Ethernet frames
    // (`< 60 B`) drop trailer padding before any SW TCP checksum verification.
    let tcp_bytes = &frame[FAST_PATH_ETH_IPV4_LEN..ETH_HEADER_LEN + ip_len];
    if ALLOW_SW_L4 && !l4_good && !verify_rx_tcp_ipv4_checksum(peer_ipv4_be, dst_ip_be, tcp_bytes) {
        return None;
    }

    Some(FastPathRxL2L3 {
        peer_ipv4_be,
        local_ipv4_be: dst_ip_be,
        ip_total_len,
        tcp_bytes,
    })
}

#[cfg(any(not(all(target_arch = "x86_64", target_feature = "avx2")), test))]
#[inline(always)]
fn validate_rx_eth_ipv4_tcp_scalar<'a, const ALLOW_SW_L4: bool>(
    frame: &'a [u8],
    local_mac: [u8; 6],
    local_ipv4_be: u32,
    l3_good: bool,
    l4_good: bool,
) -> Option<FastPathRxL2L3<'a>> {
    if (!ALLOW_SW_L4 && !l4_good)
        || frame.len() < MIN_ETH_IPV4_TCP_FRAME_LEN
        || local_ipv4_be == 0
    {
        return None;
    }

    // Branchless word-wise header check over dst MAC, EtherType 0x0800,
    // IPv4 ver_ihl 0x45, non-fragment + reserved=0 (`flags_frag & !0x4000 == 0`),
    // proto == 6, and dst_ip == local_ipv4_be.
    let w0 = u64::from_le_bytes(frame[0..8].try_into().unwrap());
    let e0 = u64::from_le_bytes([
        local_mac[0],
        local_mac[1],
        local_mac[2],
        local_mac[3],
        local_mac[4],
        local_mac[5],
        0,
        0,
    ]);
    let w1 = u64::from_le_bytes(frame[8..16].try_into().unwrap());
    const E1: u64 = u64::from_le_bytes([0, 0, 0, 0, 0x08, 0x00, 0x45, 0x00]);
    const M1: u64 = u64::from_le_bytes([0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x00]);
    let w2 = u32::from_le_bytes(frame[20..24].try_into().unwrap());
    const E2: u32 = u32::from_le_bytes([0x00, 0x00, 0x00, PROTOCOL_TCP]);
    const M2: u32 = u32::from_le_bytes([0xBF, 0xFF, 0x00, 0xFF]);
    let dst_ip_be = u32::from_ne_bytes([frame[30], frame[31], frame[32], frame[33]]);

    let mismatch = ((w0 ^ e0) & 0x0000_FFFF_FFFF_FFFF)
        | ((w1 ^ E1) & M1)
        | u64::from((w2 ^ E2) & M2)
        | u64::from(dst_ip_be ^ local_ipv4_be);
    if mismatch != 0 {
        return None;
    }

    let ip_total_len = u16::from_be_bytes([frame[16], frame[17]]);
    let ip_len = usize::from(ip_total_len);
    if ip_len < MIN_IPV4_TCP_LEN || ip_len > frame.len() - ETH_HEADER_LEN {
        return None;
    }

    if !l3_good {
        let ipv4_hdr: &[u8; IPV4_HEADER_LEN] = frame[ETH_HEADER_LEN..FAST_PATH_ETH_IPV4_LEN]
            .try_into()
            .unwrap();
        if !ipv4_header_checksum_ok(ipv4_hdr) {
            return None;
        }
    }

    let peer_ipv4_be = u32::from_ne_bytes([frame[26], frame[27], frame[28], frame[29]]);
    let tcp_bytes = &frame[FAST_PATH_ETH_IPV4_LEN..ETH_HEADER_LEN + ip_len];
    if ALLOW_SW_L4 && !l4_good && !verify_rx_tcp_ipv4_checksum(peer_ipv4_be, dst_ip_be, tcp_bytes) {
        return None;
    }

    Some(FastPathRxL2L3 {
        peer_ipv4_be,
        local_ipv4_be: dst_ip_be,
        ip_total_len,
        tcp_bytes,
    })
}

/// Validate an incoming Ethernet + optionless IPv4/TCP frame in one pass.
///
/// Uses a vertical 256-bit AVX2 `vpxor` + `vptest` check when compiled with
/// `target_feature = "avx2"` (no 512-bit `zmm`), and a branchless scalar
/// fallback otherwise. Returns `None` to defer to the slow path on any L2/L3
/// mismatch, IPv4 options, fragmentation, reserved IPv4 flag bit, non-TCP
/// protocol, truncated length, missing L4 HW checksum (`!l4_good`), or bad
/// software IPv4 checksum when `!l3_good`.
#[inline(always)]
pub fn validate_rx_eth_ipv4_tcp<'a>(
    frame: &'a [u8],
    local_mac: [u8; 6],
    local_ipv4_be: u32,
    l3_good: bool,
    l4_good: bool,
) -> Option<FastPathRxL2L3<'a>> {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: statically guarded by `target_feature = "avx2"`.
        unsafe {
            validate_rx_eth_ipv4_tcp_avx2::<false>(
                frame,
                local_mac,
                local_ipv4_be,
                l3_good,
                l4_good,
            )
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        validate_rx_eth_ipv4_tcp_scalar::<false>(frame, local_mac, local_ipv4_be, l3_good, l4_good)
    }
}

/// Like [`validate_rx_eth_ipv4_tcp`], but when `!l4_good` (e.g., `AF_PACKET`
/// without HW RX checksum offload), verifies the TCP checksum in software over
/// the exact IP payload (`frame[34 .. 14 + ip_total_len]`, stripping any
/// `< 60 B` Ethernet trailer padding). Returns `None` on bad checksum so the
/// slow path records `DropReason::TcpCsum`.
#[inline(always)]
pub fn validate_rx_eth_ipv4_tcp_sw_l4<'a>(
    frame: &'a [u8],
    local_mac: [u8; 6],
    local_ipv4_be: u32,
    l3_good: bool,
    l4_good: bool,
) -> Option<FastPathRxL2L3<'a>> {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: statically guarded by `target_feature = "avx2"`.
        unsafe {
            validate_rx_eth_ipv4_tcp_avx2::<true>(
                frame,
                local_mac,
                local_ipv4_be,
                l3_good,
                l4_good,
            )
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        validate_rx_eth_ipv4_tcp_scalar::<true>(frame, local_mac, local_ipv4_be, l3_good, l4_good)
    }
}

/// Validate an incoming Layer-3 (`PacketLayer::Ip`, e.g., TUN or packetdrill)
/// optionless IPv4/TCP datagram in one pass.
///
/// Enforces **exact** `ip_total_len == datagram.len()` (no Ethernet 60 B
/// minimum-frame padding exists at Layer 3; trailing garbage defers to the
/// slow path for length validation), verifies the IPv4 header checksum when
/// `!l3_good`, and verifies the TCP checksum in software when `!l4_good`.
#[inline]
pub fn validate_rx_ipv4_tcp<'a>(
    datagram: &'a [u8],
    local_ipv4_be: u32,
    l3_good: bool,
    l4_good: bool,
) -> Option<FastPathRxL2L3<'a>> {
    if datagram.len() < MIN_IPV4_TCP_LEN || local_ipv4_be == 0 {
        return None;
    }
    let hdr: &[u8; IPV4_HEADER_LEN] = datagram[..IPV4_HEADER_LEN].try_into().unwrap();
    let dst_ip_be = u32::from_ne_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let flags_frag = u16::from_be_bytes([hdr[6], hdr[7]]);
    if hdr[0] != 0x45
        || (flags_frag & !0x4000) != 0
        || hdr[9] != PROTOCOL_TCP
        || dst_ip_be != local_ipv4_be
    {
        return None;
    }
    let ip_total_len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if usize::from(ip_total_len) != datagram.len() {
        return None;
    }
    if !l3_good && !ipv4_header_checksum_ok(hdr) {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let tcp_bytes = &datagram[IPV4_HEADER_LEN..];
    if !l4_good && !verify_rx_tcp_ipv4_checksum(peer_ipv4_be, dst_ip_be, tcp_bytes) {
        return None;
    }
    Some(FastPathRxL2L3 {
        peer_ipv4_be,
        local_ipv4_be: dst_ip_be,
        ip_total_len,
        tcp_bytes,
    })
}

/// Register-blended 256-bit AVX2 34-byte Eth+IPv4 emitter:
/// one non-overlapping 32-byte `vmovdqu` store `[0..32]` + one 2-byte scalar
/// store `[32..34]` (zero store-forwarding hazard, `ymm` only).
#[cfg(any(
    all(target_arch = "x86_64", target_feature = "avx2"),
    all(test, target_arch = "x86_64")
))]
#[cfg_attr(target_feature = "avx2", inline(always))]
#[cfg_attr(not(target_feature = "avx2"), target_feature(enable = "avx2"), inline)]
unsafe fn emit_tx_eth_ipv4_34b_avx2(
    prefix: &EgressPrefix,
    peer_ipv4_be: u32,
    ip_total_len: u16,
    csum_wire: u16,
    out_34b: &mut [u8; FAST_PATH_ETH_IPV4_LEN],
) {
    use core::arch::x86_64::{
        __m128i, __m256i, _mm_blend_epi16, _mm_load_si128, _mm_set_epi64x,
        _mm256_castsi128_si256, _mm256_inserti128_si256, _mm256_storeu_si256,
    };

    let tot_wire = u16::from_ne_bytes(ip_total_len.to_be_bytes());
    let peer = peer_ipv4_be.to_ne_bytes();
    let peer_lo = u16::from_ne_bytes([peer[0], peer[1]]);
    let peer_hi = u16::from_ne_bytes([peer[2], peer[3]]);

    // Upper 128-bit lane covers bytes 16..32 (8 × u16 words):
    // word 0 (16..18) = tot_wire, word 4 (24..26) = csum_wire, word 7 (30..32) = peer_lo.
    let patch_lo = u64::from(tot_wire) as i64;
    let patch_hi = (u64::from(csum_wire) | (u64::from(peer_lo) << 48)) as i64;

    // SAFETY: `EgressPrefix` is `#[repr(C, align(32))]` and 32 bytes wide, so
    // `ptr` and `ptr.add(1)` are valid 16-byte-aligned reads. `out_34b` is 34
    // bytes wide, so `[0..32]` and `[32..34]` are disjoint in-bounds writes.
    unsafe {
        let ptr = (prefix as *const EgressPrefix).cast::<__m128i>();
        let lo = _mm_load_si128(ptr);
        let hi = _mm_load_si128(ptr.add(1));
        let patch = _mm_set_epi64x(patch_hi, patch_lo);
        // Mask 0b1001_0001 (0x91): replace words 0 (16..18), 4 (24..26), 7 (30..32).
        let hi_patched = _mm_blend_epi16::<0x91>(hi, patch);
        let full = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi_patched);
        _mm256_storeu_si256(out_34b.as_mut_ptr().cast::<__m256i>(), full);
        core::ptr::write_unaligned(out_34b.as_mut_ptr().add(32).cast::<u16>(), peer_hi);
    }
}

#[cfg(any(not(all(target_arch = "x86_64", target_feature = "avx2")), test))]
#[inline(always)]
fn emit_tx_eth_ipv4_34b_scalar(
    prefix: &EgressPrefix,
    peer_ipv4_be: u32,
    ip_total_len: u16,
    csum_be_bytes: [u8; 2],
    out_34b: &mut [u8; FAST_PATH_ETH_IPV4_LEN],
) {
    let peer = peer_ipv4_be.to_ne_bytes();
    let mut head32 = [0u8; 32];
    head32[..30].copy_from_slice(&prefix.bytes);
    head32[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
    head32[24..26].copy_from_slice(&csum_be_bytes);
    head32[30..32].copy_from_slice(&peer[..2]);
    // Two non-overlapping stores: [0..32] + [32..34].
    out_34b[..32].copy_from_slice(&head32);
    out_34b[32..34].copy_from_slice(&peer[2..4]);
}

/// Emit a complete 34-byte Ethernet + IPv4 header from a 32-byte `EgressPrefix`,
/// patching big-endian `ip_total_len` (`16..18`) and `peer_ipv4_be` (`30..34`),
/// leaving the IPv4 header checksum (`24..26`) zero for NIC HW L3 offload.
///
/// Writes one 32-byte store `[0..32]` + one 2-byte store `[32..34]` (zero
/// store-forwarding hazard; 256-bit AVX2 when enabled, portable scalar fallback).
#[inline(always)]
pub fn emit_tx_eth_ipv4_34b(
    prefix: &EgressPrefix,
    peer_ipv4_be: u32,
    ip_total_len: u16,
    out_34b: &mut [u8; FAST_PATH_ETH_IPV4_LEN],
) {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        // SAFETY: statically guarded by `target_feature = "avx2"`.
        unsafe { emit_tx_eth_ipv4_34b_avx2(prefix, peer_ipv4_be, ip_total_len, 0, out_34b) };
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        emit_tx_eth_ipv4_34b_scalar(prefix, peer_ipv4_be, ip_total_len, [0, 0], out_34b);
    }
}

/// Emit a complete 34-byte Ethernet + IPv4 header, computing the RFC 791/1071
/// IPv4 header checksum in software when `!tx_l3_csum_offload` or leaving it
/// `0` for hardware TX IPv4 checksum offload when `tx_l3_csum_offload == true`.
#[inline(always)]
pub fn emit_tx_eth_ipv4_34b_with_csum(
    prefix: &EgressPrefix,
    peer_ipv4_be: u32,
    ip_total_len: u16,
    tx_l3_csum_offload: bool,
    out_34b: &mut [u8; FAST_PATH_ETH_IPV4_LEN],
) {
    if tx_l3_csum_offload {
        emit_tx_eth_ipv4_34b(prefix, peer_ipv4_be, ip_total_len, out_34b);
        return;
    }
    let csum_be = prefix
        .ipv4_header_checksum(peer_ipv4_be, ip_total_len)
        .to_be_bytes();
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        let csum_wire = u16::from_ne_bytes(csum_be);
        // SAFETY: statically guarded by `target_feature = "avx2"`.
        unsafe {
            emit_tx_eth_ipv4_34b_avx2(prefix, peer_ipv4_be, ip_total_len, csum_wire, out_34b);
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        emit_tx_eth_ipv4_34b_scalar(prefix, peer_ipv4_be, ip_total_len, csum_be, out_34b);
    }
}

/// Emit a complete 20-byte optionless IPv4 header for a Layer-3 (`PacketLayer::Ip`)
/// egress prefix (`bytes[14..30]` + `peer_ipv4_be`), computing the RFC 791/1071
/// IPv4 header checksum in software when `!tx_l3_csum_offload` or leaving it `0`
/// when `tx_l3_csum_offload == true`.
///
/// Writes one 16-byte store `[0..16]` + one 4-byte store `[16..20]`
/// (non-overlapping, zero store-forwarding hazard).
#[inline(always)]
pub fn emit_tx_ipv4_20b_with_csum(
    prefix: &EgressPrefix,
    peer_ipv4_be: u32,
    ip_total_len: u16,
    tx_l3_csum_offload: bool,
    out_20b: &mut [u8; FAST_PATH_IPV4_LEN],
) {
    let mut head16 = [0u8; 16];
    head16.copy_from_slice(&prefix.bytes[14..30]);
    head16[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    if !tx_l3_csum_offload {
        let csum = prefix.ipv4_header_checksum(peer_ipv4_be, ip_total_len);
        head16[10..12].copy_from_slice(&csum.to_be_bytes());
    }
    out_20b[..16].copy_from_slice(&head16);
    out_20b[16..20].copy_from_slice(&peer_ipv4_be.to_ne_bytes());
}

/// Cross-crate `Host` hooks for the Tier A/B RPC fast path.
impl Host {
    /// Access the L1D-resident egress prefix table when RPC fast egress is
    /// configured and current with the Host's path revision and ARP state.
    #[inline(always)]
    pub fn fast_path_egress_table(&self) -> Option<&FastPathEgressTable> {
        if self.fast_path_egress_endpoint_dirty
            || self.fast_path_egress.local_ipv4_be() == 0
            || (!self.fast_path_egress.is_ip_layer() && self.fast_path_egress.local_mac() == [0; 6])
        {
            return None;
        }
        if self.fast_path_egress.has_arp_entries()
            && self.ipv4_neighbors.table().generation() != self.fast_path_egress_arp_gen
        {
            return None;
        }
        Some(&self.fast_path_egress)
    }

    /// Direct access to the L1D-resident egress prefix table without
    /// re-checking `Ipv4NeighborTable::generation()`.
    ///
    /// Callers that already validated [`Host::fast_path_egress_table`] once at burst
    /// entry (or checked [`Host::fast_path_egress_arp_generation`] against a direct
    /// atomic generation counter) use this on per-reply TX to avoid repeated
    /// `dyn Ipv4NeighborTable` vtable dispatch. Local invalidation clears
    /// `FastPathEgressTable::len` to 0 so `get(neigh_id)` still returns `None`.
    #[inline(always)]
    pub fn fast_path_egress_table_unchecked(&self) -> &FastPathEgressTable {
        &self.fast_path_egress
    }

    /// Expected ARP neighbor generation that `fast_path_egress` was last synchronized
    /// against (`None` when no ARP-backed entries are active or after
    /// invalidation).
    #[inline(always)]
    pub fn fast_path_egress_arp_generation(&self) -> Option<u64> {
        self.fast_path_egress_arp_gen
    }

    /// Resolved IPv4 next-hop address for `id`'s current binding when its route
    /// resolves via [`ResolvedNextHop::Address`], for embeddings with external
    /// static neighbor tables (`Resolution::Static`) calling
    /// [`Host::fast_path_prepare_egress_with_peer_mac`].
    #[inline]
    pub fn binding_next_hop_ipv4(&self, id: ConnectionId) -> Option<core::net::Ipv4Addr> {
        let index = self.binding_index(id)?;
        let binding = self.bindings[index].as_ref()?;
        match binding.prepared.snapshot.key().next_hop() {
            ResolvedNextHop::Address(next_hop) => match next_hop.address() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            },
            ResolvedNextHop::Forwarder(_) => None,
        }
    }

    /// Resolve or refresh a live connection's `EgressPrefix` entry and publish
    /// `(neigh_id, mtu_payload)` to `endpoint.fast_path_set_egress`.
    ///
    /// Admits only established, optionless IPv4 connections with `DF = 1`
    /// permitted, `ECN = 0`, nonzero `hop_limit`, and either a Layer-3 IP link
    /// ([`Host::set_link_ip_layer`]), a configured fixed Ethernet peer MAC, or
    /// a reachable/permanent ARP neighbor MAC.
    pub fn fast_path_prepare_egress(
        &mut self,
        endpoint: &mut Endpoint,
        id: ConnectionId,
        now: Instant,
    ) -> Option<u16> {
        self.fast_path_prepare_egress_with_peer_mac(endpoint, id, now, None)
    }

    /// Like [`Host::fast_path_prepare_egress`], also accepting an optional
    /// caller-resolved unicast `static_peer_mac` for `Forwarding::IpNextHop`
    /// Ethernet ports that resolve IPv4 neighbors from an immutable static
    /// neighbor table instead of a Host ARP table.
    pub fn fast_path_prepare_egress_with_peer_mac(
        &mut self,
        endpoint: &mut Endpoint,
        id: ConnectionId,
        _now: Instant,
        static_peer_mac: Option<[u8; 6]>,
    ) -> Option<u16> {
        self.check_endpoint(endpoint).ok()?;
        self.sync_fast_path_egress(endpoint);

        let index = self.binding_index(id)?;
        self.refresh_route(endpoint, id, index).ok()?;

        if endpoint.state(id).ok()? != State::Established {
            return None;
        }
        let route = endpoint.managed_route(id).ok()?;
        // Optionless IPv4 only (20 B base header; rejects IPv6 and IPv4 options).
        if route.ip_header_len != IPV4_HEADER_LEN as u16 || route.dscp > 63 {
            return None;
        }

        let binding = self.bindings[index].as_ref()?;
        if binding.registration.is_some() || binding.hop_limit == 0 || binding.ecn != 0 {
            return None;
        }
        let snapshot = binding.prepared.snapshot;
        if snapshot.status() != PathStatus::Valid || snapshot.clears_dont_fragment() {
            return None;
        }
        let key = snapshot.key();
        let IpAddr::V4(src_ip) = key.source_address().address() else {
            return None;
        };
        let IpAddr::V4(dst_ip) = key.destination().address() else {
            return None;
        };
        if route.forwarding_destination != IpAddr::V4(dst_ip) {
            return None;
        }

        let ip_budget = snapshot
            .ip_packet_budget()
            .ok()?
            .min(snapshot.first_hop_mtu())
            .min(route.ordinary_ip_budget);
        // Must carry at least 20 B IPv4 + 20 B TCP + 1 B payload.
        if ip_budget <= MIN_IPV4_TCP_LEN as u32 {
            return None;
        }
        let mtu_payload = u16::try_from(ip_budget - IPV4_HEADER_LEN as u32).unwrap_or(u16::MAX);

        let link = key.link();
        let port = self.port(link).ok()?;
        if port.receive.ipv4 == Ipv4Receive::Disabled {
            return None;
        }
        let local_ipv4_be = u32::from_ne_bytes(src_ip.octets());
        let dscp_ecn = route.dscp << 2;
        let ttl = binding.hop_limit;

        let neigh_id = match (port.fast_path_encap, port.forwarding, key.next_hop()) {
            (FastPathLinkEncap::Ip, Forwarding::Forwarder(_), ResolvedNextHop::Forwarder(_)) => {
                if !self.fast_path_egress.is_ip_layer()
                    || self.fast_path_egress.local_ipv4_be() != local_ipv4_be
                {
                    return None;
                }
                let prefix = EgressPrefix::new_ip(src_ip.octets(), dscp_ecn, ttl, mtu_payload);
                self.fast_path_egress.upsert(prefix)?
            }
            (
                FastPathLinkEncap::Ethernet {
                    local_mac: src_mac,
                    fixed_peer_mac,
                },
                Forwarding::Forwarder(_),
                ResolvedNextHop::Forwarder(_),
            ) => {
                if src_mac == [0; 6]
                    || self.fast_path_egress.is_ip_layer()
                    || self.fast_path_egress.local_mac() != src_mac
                    || self.fast_path_egress.local_ipv4_be() != local_ipv4_be
                {
                    return None;
                }
                let dst_mac = fixed_peer_mac?;
                if dst_mac == [0; 6] {
                    return None;
                }
                let prefix = EgressPrefix::new(
                    dst_mac,
                    src_mac,
                    src_ip.octets(),
                    dscp_ecn,
                    ttl,
                    mtu_payload,
                );
                self.fast_path_egress.upsert(prefix)?
            }
            (
                FastPathLinkEncap::Ethernet {
                    local_mac: src_mac, ..
                },
                Forwarding::IpNextHop,
                ResolvedNextHop::Address(next_hop),
            ) => {
                if src_mac == [0; 6]
                    || self.fast_path_egress.is_ip_layer()
                    || self.fast_path_egress.local_mac() != src_mac
                    || self.fast_path_egress.local_ipv4_be() != local_ipv4_be
                {
                    return None;
                }
                let IpAddr::V4(next_hop_v4) = next_hop.address() else {
                    return None;
                };
                let table = self.ipv4_neighbors.table();
                if table.has_link(link) {
                    // Only admit connected (REACHABLE or PERMANENT) neighbors on a
                    // table whose generation lets us detect external changes in O(1).
                    let dst_mac = table.connected(link, next_hop_v4)?;
                    let arp_gen = table.generation()?;
                    let prefix = EgressPrefix::new(
                        dst_mac,
                        src_mac,
                        src_ip.octets(),
                        dscp_ecn,
                        ttl,
                        mtu_payload,
                    );
                    let next_hop_be = u32::from_ne_bytes(next_hop_v4.octets());
                    let neigh_id = self.fast_path_egress.intern_arp(link, next_hop_be, prefix)?;
                    self.fast_path_egress_arp_gen = Some(arp_gen);
                    neigh_id
                } else {
                    let dst_mac = static_peer_mac?;
                    if dst_mac == [0; 6] || dst_mac[0] & 1 != 0 {
                        return None;
                    }
                    let prefix = EgressPrefix::new(
                        dst_mac,
                        src_mac,
                        src_ip.octets(),
                        dscp_ecn,
                        ttl,
                        mtu_payload,
                    );
                    self.fast_path_egress.upsert(prefix)?
                }
            }
            _ => return None,
        };

        endpoint.fast_path_set_egress(id, neigh_id, mtu_payload);
        Some(neigh_id)
    }

    /// Clear `fast_path_egress` and record that `endpoint.fast_path_invalidate_all()`
    /// must run before fast egress can resume.
    #[inline]
    pub(crate) fn invalidate_fast_path_egress(&mut self) {
        self.fast_path_egress.invalidate_all();
        self.fast_path_egress_arp_gen = None;
        if self.attached {
            self.fast_path_egress_endpoint_dirty = true;
        }
    }

    /// Clear `fast_path_egress` and immediately notify `endpoint.fast_path_invalidate_all()`.
    #[inline]
    pub(crate) fn invalidate_fast_path_egress_with_endpoint(&mut self, endpoint: &mut Endpoint) {
        self.fast_path_egress.invalidate_all();
        self.fast_path_egress_arp_gen = None;
        self.fast_path_egress_endpoint_dirty = false;
        endpoint.fast_path_invalidate_all();
    }

    /// Whether `sync_fast_path_egress` has pending invalidation or ARP sync work.
    #[inline(always)]
    pub(crate) fn fast_path_egress_needs_sync(&self) -> bool {
        self.fast_path_egress_endpoint_dirty
            || (self.fast_path_egress.has_arp_entries()
                && self.ipv4_neighbors.table().generation() != self.fast_path_egress_arp_gen)
    }

    /// Synchronize pending path/ARP invalidations with `endpoint`.
    #[inline]
    pub(crate) fn sync_fast_path_egress(&mut self, endpoint: &mut Endpoint) {
        if self.fast_path_egress_endpoint_dirty {
            self.invalidate_fast_path_egress_with_endpoint(endpoint);
            return;
        }
        if self.fast_path_egress.has_arp_entries()
            && self.ipv4_neighbors.table().generation() != self.fast_path_egress_arp_gen
        {
            self.sync_fast_path_egress_arp_in_place();
            if self.fast_path_egress_endpoint_dirty {
                self.invalidate_fast_path_egress_with_endpoint(endpoint);
            }
        }
    }

    /// Reconcile ARP-backed prefix entries in place when the ARP table changes:
    /// updates MACs in place while the neighbor remains resolved, and
    /// invalidates `fast_path_egress` if any tracked neighbor disappeared or became
    /// `Incomplete`.
    pub(crate) fn sync_fast_path_egress_arp_in_place(&mut self) {
        if !self.fast_path_egress.has_arp_entries() {
            self.fast_path_egress_arp_gen = self.ipv4_neighbors.table().generation();
            return;
        }
        let current_gen = self.ipv4_neighbors.table().generation();
        if current_gen == self.fast_path_egress_arp_gen {
            return;
        }
        let len = self.fast_path_egress.len();
        for idx in 0..len {
            let Some((link, next_hop_be)) = self.fast_path_egress.arp_entry_meta(idx) else {
                continue;
            };
            let next_hop = core::net::Ipv4Addr::from(next_hop_be.to_ne_bytes());
            let table = self.ipv4_neighbors.table();
            let resolved_mac = match table.entry(link, next_hop) {
                Some((state, Some(mac))) if state != ntcp_arp::ArpState::Incomplete => Some(mac),
                Some(_) => None,
                None => table.connected(link, next_hop),
            };
            match resolved_mac {
                Some(mac) => self.fast_path_egress.update_mac(idx as u16, mac),
                None => {
                    self.invalidate_fast_path_egress();
                    return;
                }
            }
        }
        self.fast_path_egress_arp_gen = current_gen;
    }

    /// Recompute the Host's primary Ethernet `(local_mac, local_ipv4_be)` or
    /// Layer-3 IP `local_ipv4_be` identity for fast-path RX/TX validation.
    ///
    /// Disables the fast-path identity if both Ethernet and Layer-3 IPv4 RPC
    /// ports coexist on the same Host to prevent cross-layer ambiguity.
    pub(crate) fn refresh_fast_path_local_identity(&mut self) {
        let prev_mac = self.fast_path_egress.local_mac();
        let prev_ip = self.fast_path_egress.local_ipv4_be();
        let prev_layer_ip = self.fast_path_egress.is_ip_layer();
        let mut saw_eth = false;
        let mut saw_ip = false;
        let mut matched_prev = false;
        let mut first_eth: Option<([u8; 6], u32)> = None;
        let mut first_ip: Option<u32> = None;

        for port in self.ports.iter().flatten() {
            if port.receive.ipv4 == Ipv4Receive::Disabled {
                continue;
            }
            match port.fast_path_encap {
                FastPathLinkEncap::None => continue,
                FastPathLinkEncap::Ethernet { local_mac: mac, .. } => {
                    if mac == [0; 6] {
                        continue;
                    }
                    for (source_id, addr) in self.paths.sources() {
                        let IpAddr::V4(v4) = addr.address() else {
                            continue;
                        };
                        if !self.paths.owns_source(source_id, port.link).unwrap_or(false) {
                            continue;
                        }
                        saw_eth = true;
                        let ip_be = u32::from_ne_bytes(v4.octets());
                        if !prev_layer_ip && mac == prev_mac && ip_be == prev_ip {
                            matched_prev = true;
                        }
                        if first_eth.is_none() {
                            first_eth = Some((mac, ip_be));
                        }
                    }
                }
                FastPathLinkEncap::Ip => {
                    for (source_id, addr) in self.paths.sources() {
                        let IpAddr::V4(v4) = addr.address() else {
                            continue;
                        };
                        if !self.paths.owns_source(source_id, port.link).unwrap_or(false) {
                            continue;
                        }
                        saw_ip = true;
                        let ip_be = u32::from_ne_bytes(v4.octets());
                        if prev_layer_ip && ip_be == prev_ip {
                            matched_prev = true;
                        }
                        if first_ip.is_none() {
                            first_ip = Some(ip_be);
                        }
                    }
                }
            }
        }
        if saw_eth && saw_ip {
            self.fast_path_egress.set_local_identity([0; 6], 0);
            return;
        }
        if matched_prev {
            return;
        }
        if let Some((mac, ip_be)) = first_eth {
            self.fast_path_egress.set_local_identity(mac, ip_be);
        } else if let Some(ip_be) = first_ip {
            self.fast_path_egress.set_local_ip_identity(ip_be);
        } else {
            self.fast_path_egress.set_local_identity([0; 6], 0);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::{
        Entropy, Ipv4Receive, Ipv6Receive, NdPort, NeighborLimits, ReceiveCapabilities,
        managed_limits,
    };
    use core::net::{Ipv4Addr, SocketAddr};
    use ntcp::{
        ActiveOpenOptions, ConnectionConfig, EndpointConfig, IpMetadata, ManagedOpenOptions,
        OutgoingIpv4Options, Transmit,
    };
    use ntcp_path::{
        AdminChange, AdminPolicy, AdminTarget, ContextId, ForwarderId, InterfaceKey, IpPrefix,
        NextHop, Route, ScopedAddress,
    };

    const LOCAL_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    const PEER_MAC_1: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
    const PEER_MAC_2: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
    const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 1);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);

    fn ipv4_be(ip: Ipv4Addr) -> u32 {
        u32::from_ne_bytes(ip.octets())
    }

    fn build_valid_rx_frame(
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        tcp_payload: &[u8],
        df: bool,
        pad_to_60: bool,
    ) -> std::vec::Vec<u8> {
        let tcp_len = 20 + tcp_payload.len();
        let ip_total_len = (20 + tcp_len) as u16;
        let frame_len = (14 + usize::from(ip_total_len)).max(if pad_to_60 { 60 } else { 0 });
        let mut frame = std::vec![0u8; frame_len];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&src_mac);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[15] = 0x28; // non-zero DSCP should be accepted
        frame[16..18].copy_from_slice(&ip_total_len.to_be_bytes());
        frame[18..20].copy_from_slice(&[0x12, 0x34]); // arbitrary ip_id
        frame[20..22].copy_from_slice(&if df { [0x40, 0x00] } else { [0x00, 0x00] });
        frame[22] = 64;
        frame[23] = PROTOCOL_TCP;
        frame[24..26].copy_from_slice(&[0, 0]);
        frame[26..30].copy_from_slice(&src_ip.octets());
        frame[30..34].copy_from_slice(&dst_ip.octets());
        let csum = ntcp_ip_common::checksum(&frame[14..34]);
        frame[24..26].copy_from_slice(&csum.to_be_bytes());
        // Dummy 20 B TCP header + payload
        frame[34..36].copy_from_slice(&12345u16.to_be_bytes());
        frame[36..38].copy_from_slice(&8080u16.to_be_bytes());
        frame[46] = 0x50;
        frame[54..54 + tcp_payload.len()].copy_from_slice(tcp_payload);
        frame
    }

    #[test]
    fn emit_tx_34b_matches_ntcp_ip_both_offload_and_sw_csum() {
        for &(dscp, ttl, tcp_len, peer_ip) in &[
            (0u8, 64u8, 32usize, PEER_IP),
            (46, 128, 18 + 32, Ipv4Addr::new(192, 168, 255, 254)),
            (10, 1, 1460, Ipv4Addr::new(172, 16, 0, 99)),
            (63, 255, 20, Ipv4Addr::new(10, 0, 0, 255)),
        ] {
            let prefix = EgressPrefix::new(
                PEER_MAC_1,
                LOCAL_MAC,
                LOCAL_IP.octets(),
                dscp << 2,
                ttl,
                1480,
            );
            let ip_total_len = (20 + tcp_len) as u16;
            let peer_be = ipv4_be(peer_ip);

            // Reference IPv4 header from ntcp-ip::encode (which sets ip_id=0, DF=1).
            let mut ref_ip = std::vec![0u8; usize::from(ip_total_len)];
            let ip_meta = IpMetadata {
                source: IpAddr::V4(LOCAL_IP),
                destination: IpAddr::V4(peer_ip),
            };
            let tx = Transmit {
                tx_timestamp: None,
                connection: None,
                ip: ip_meta,
                dscp,
                ecn: 0,
                hop_limit: ttl,
                ipv4_options: OutgoingIpv4Options::default(),
                mark: 0,
                len: tcp_len,
            };
            let stored = ntcp_ip::encode(&mut ref_ip, tx, 0).unwrap();
            assert_eq!(stored, usize::from(ip_total_len));

            // 1. HW L3 checksum offload (`tx_l3_csum_offload = true`): csum bytes [24..26] == 0.
            let mut out_hw = [0xAAu8; FAST_PATH_ETH_IPV4_LEN];
            emit_tx_eth_ipv4_34b(&prefix, peer_be, ip_total_len, &mut out_hw);
            let mut out_hw_via_flag = [0x55u8; FAST_PATH_ETH_IPV4_LEN];
            emit_tx_eth_ipv4_34b_with_csum(
                &prefix,
                peer_be,
                ip_total_len,
                true,
                &mut out_hw_via_flag,
            );
            assert_eq!(out_hw, out_hw_via_flag);
            assert_eq!(&out_hw[0..6], &PEER_MAC_1);
            assert_eq!(&out_hw[6..12], &LOCAL_MAC);
            assert_eq!(&out_hw[12..14], &[0x08, 0x00]);
            assert_eq!(&out_hw[24..26], &[0, 0]);
            // Every IPv4 header byte except the zeroed checksum matches ntcp-ip byte-for-byte.
            assert_eq!(&out_hw[14..24], &ref_ip[0..10]);
            assert_eq!(&out_hw[26..34], &ref_ip[12..20]);

            // 2. SW L3 checksum (`tx_l3_csum_offload = false`): exact 20 B match with ntcp-ip!
            let mut out_sw = [0xAAu8; FAST_PATH_ETH_IPV4_LEN];
            emit_tx_eth_ipv4_34b_with_csum(&prefix, peer_be, ip_total_len, false, &mut out_sw);
            assert_eq!(&out_sw[0..6], &PEER_MAC_1);
            assert_eq!(&out_sw[6..12], &LOCAL_MAC);
            assert_eq!(&out_sw[12..14], &[0x08, 0x00]);
            assert_eq!(&out_sw[14..34], &ref_ip[0..20]);
            assert_eq!(ntcp_ip_common::checksum(&out_sw[14..34]), 0);

            // 3. Verify AVX2 and scalar emit produce bit-identical bytes when AVX2 is present.
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("avx2") {
                let mut avx_hw = [0xCCu8; FAST_PATH_ETH_IPV4_LEN];
                let mut scl_hw = [0xDDu8; FAST_PATH_ETH_IPV4_LEN];
                unsafe {
                    emit_tx_eth_ipv4_34b_avx2(&prefix, peer_be, ip_total_len, 0, &mut avx_hw);
                }
                emit_tx_eth_ipv4_34b_scalar(&prefix, peer_be, ip_total_len, [0, 0], &mut scl_hw);
                assert_eq!(avx_hw, scl_hw);
                assert_eq!(avx_hw, out_hw);

                let csum_be = prefix
                    .ipv4_header_checksum(peer_be, ip_total_len)
                    .to_be_bytes();
                let mut avx_sw = [0xCCu8; FAST_PATH_ETH_IPV4_LEN];
                let mut scl_sw = [0xDDu8; FAST_PATH_ETH_IPV4_LEN];
                unsafe {
                    emit_tx_eth_ipv4_34b_avx2(
                        &prefix,
                        peer_be,
                        ip_total_len,
                        u16::from_ne_bytes(csum_be),
                        &mut avx_sw,
                    );
                }
                emit_tx_eth_ipv4_34b_scalar(&prefix, peer_be, ip_total_len, csum_be, &mut scl_sw);
                assert_eq!(avx_sw, scl_sw);
                assert_eq!(avx_sw, out_sw);
            }
        }
    }

    fn check_rx_both<'a>(
        frame: &'a [u8],
        local_mac: [u8; 6],
        local_be: u32,
        l3_good: bool,
        l4_good: bool,
    ) -> Option<FastPathRxL2L3<'a>> {
        let public_res = validate_rx_eth_ipv4_tcp(frame, local_mac, local_be, l3_good, l4_good);
        let scalar_res =
            validate_rx_eth_ipv4_tcp_scalar::<false>(frame, local_mac, local_be, l3_good, l4_good);
        assert_eq!(public_res, scalar_res);
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            let avx_res = unsafe {
                validate_rx_eth_ipv4_tcp_avx2::<false>(frame, local_mac, local_be, l3_good, l4_good)
            };
            assert_eq!(avx_res, scalar_res);
        }
        public_res
    }

    fn check_rx_sw_l4_both<'a>(
        frame: &'a [u8],
        local_mac: [u8; 6],
        local_be: u32,
        l3_good: bool,
        l4_good: bool,
    ) -> Option<FastPathRxL2L3<'a>> {
        let public_res =
            validate_rx_eth_ipv4_tcp_sw_l4(frame, local_mac, local_be, l3_good, l4_good);
        let scalar_res =
            validate_rx_eth_ipv4_tcp_scalar::<true>(frame, local_mac, local_be, l3_good, l4_good);
        assert_eq!(public_res, scalar_res);
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            let avx_res = unsafe {
                validate_rx_eth_ipv4_tcp_avx2::<true>(frame, local_mac, local_be, l3_good, l4_good)
            };
            assert_eq!(avx_res, scalar_res);
        }
        public_res
    }

    #[test]
    fn validate_rx_accepts_valid_and_rejects_malformed() {
        let local_be = ipv4_be(LOCAL_IP);
        let peer_be = ipv4_be(PEER_IP);

        // Valid DF=1 and DF=0 frames, with and without Ethernet 60 B padding.
        for &(df, pad) in &[(true, false), (false, false), (true, true)] {
            let payload = if pad { &b""[..] } else { &b"GET k1\r\n"[..] };
            let frame = build_valid_rx_frame(
                LOCAL_MAC, PEER_MAC_1, PEER_IP, LOCAL_IP, payload, df, pad,
            );
            let rx = check_rx_both(&frame, LOCAL_MAC, local_be, true, true)
                .expect("valid frame accepted");
            assert_eq!(rx.peer_ipv4_be, peer_be);
            assert_eq!(rx.local_ipv4_be, local_be);
            assert_eq!(rx.ip_total_len as usize, 40 + payload.len());
            assert_eq!(rx.tcp_bytes.len(), 20 + payload.len());
            assert_eq!(&rx.tcp_bytes[20..], payload);

            // `!l3_good` falls back to SW IPv4 checksum and still accepts valid checksum.
            assert_eq!(
                check_rx_both(&frame, LOCAL_MAC, local_be, false, true),
                Some(rx)
            );
            // `!l4_good` always defers to slow path.
            assert_eq!(check_rx_both(&frame, LOCAL_MAC, local_be, true, false), None);
        }

        let base = build_valid_rx_frame(
            LOCAL_MAC, PEER_MAC_1, PEER_IP, LOCAL_IP, b"ping", true, false,
        );

        // 1. Bad destination MAC (each of the 6 bytes).
        for byte_idx in 0..6 {
            let mut f = base.clone();
            f[byte_idx] ^= 0x01;
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }

        // 2. Non-IPv4 EtherType (ARP 0x0806, IPv6 0x86DD, VLAN 0x8100).
        for ethertype in [[0x08, 0x06], [0x86, 0xDD], [0x81, 0x00]] {
            let mut f = base.clone();
            f[12..14].copy_from_slice(&ethertype);
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }

        // 3. IPv4 options (IHL=6 -> 0x46) or wrong version (0x65).
        for ver_ihl in [0x46u8, 0x4F, 0x65, 0x44] {
            let mut f = base.clone();
            f[14] = ver_ihl;
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }

        // 4. Fragmentation (MF set, nonzero frag offset) and reserved flag bit (0x8000).
        for flags_frag in [
            [0x20, 0x00], // MF
            [0x60, 0x00], // DF + MF
            [0x00, 0x01], // offset = 8
            [0x40, 0x08], // DF + offset = 64
            [0x01, 0x00], // high offset bit
            [0x80, 0x00], // reserved evil bit (RFC 791 §3.1)
        ] {
            let mut f = base.clone();
            f[20..22].copy_from_slice(&flags_frag);
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }

        // 5. Non-TCP protocol (UDP 17, ICMP 1).
        for proto in [1u8, 17, 0, 255] {
            let mut f = base.clone();
            f[23] = proto;
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }

        // 6. Wrong destination IP (each of the 4 bytes) and unconfigured local_ipv4_be == 0.
        for byte_idx in 30..34 {
            let mut f = base.clone();
            f[byte_idx] ^= 0x01;
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }
        assert_eq!(
            validate_rx_eth_ipv4_tcp(&base, LOCAL_MAC, 0, true, true),
            None
        );

        // 7. Truncated frame or invalid ip_total_len (< 40 or > frame.len() - 14).
        assert_eq!(
            check_rx_both(&base[..53], LOCAL_MAC, local_be, true, true),
            None
        );
        {
            let mut f = base.clone();
            f[16..18].copy_from_slice(&39u16.to_be_bytes());
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }
        {
            let mut f = base.clone();
            let too_big = (f.len() - 14 + 1) as u16;
            f[16..18].copy_from_slice(&too_big.to_be_bytes());
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, true, true), None);
        }

        // 8. Bad IPv4 header checksum rejected when `!l3_good`.
        {
            let mut f = base.clone();
            f[24] ^= 0xFF;
            assert_eq!(check_rx_both(&f, LOCAL_MAC, local_be, false, true), None);
        }
    }

    #[test]
    fn egress_table_intern_capacity_update_and_invalidate() {
        let mut table = FastPathEgressTable::new();
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
        assert_eq!(table.generation(), 0);

        table.set_local_identity(LOCAL_MAC, ipv4_be(LOCAL_IP));
        assert_eq!(table.local_mac(), LOCAL_MAC);
        assert_eq!(table.local_ipv4_be(), ipv4_be(LOCAL_IP));

        let id0 = table
            .intern(PEER_MAC_1, LOCAL_MAC, LOCAL_IP.octets(), 0, 64, 1480)
            .unwrap();
        assert_eq!(id0, 0);
        // Duplicate intern returns identical index.
        let dup = table
            .intern(PEER_MAC_1, LOCAL_MAC, LOCAL_IP.octets(), 0, 64, 1480)
            .unwrap();
        assert_eq!(dup, 0);
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.lookup(PEER_MAC_1, LOCAL_MAC, LOCAL_IP.octets(), 0, 64, 1480),
            Some(0)
        );

        // In-place MAC update via neigh_id preserves index.
        table.update_mac(id0, PEER_MAC_2);
        assert_eq!(table.get(id0).unwrap().dst_mac(), PEER_MAC_2);

        // Fill remaining 63 slots, then verify capacity rejection.
        for i in 1..FAST_PATH_EGRESS_MAX_ENTRIES {
            let mac = [0x02, 0, 0, 0, (i >> 8) as u8, i as u8];
            let id = table
                .intern(mac, LOCAL_MAC, LOCAL_IP.octets(), 0, 64, 1480)
                .unwrap();
            assert_eq!(id as usize, i);
        }
        assert_eq!(table.len(), FAST_PATH_EGRESS_MAX_ENTRIES);
        assert_eq!(
            table.intern(
                [0x02, 9, 9, 9, 9, 9],
                LOCAL_MAC,
                LOCAL_IP.octets(),
                0,
                64,
                1480
            ),
            None
        );

        table.invalidate_all();
        assert!(table.is_empty());
        assert_eq!(table.generation(), 1);
        assert_eq!(table.get(0), None);
        // Local identity survives invalidation.
        assert_eq!(table.local_mac(), LOCAL_MAC);
        assert_eq!(table.local_ipv4_be(), ipv4_be(LOCAL_IP));
    }

    fn test_entropy() -> Entropy {
        let mut seed = 0x1234_5678_9abc_def0u64;
        alloc::boxed::Box::new(move |out: &mut [u8]| {
            for b in out.iter_mut() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (seed >> 56) as u8;
            }
            Ok(())
        })
    }

    fn make_arp_host_pair() -> (Host, Endpoint, crate::IngressContext, LinkId) {
        let ep_cfg = EndpointConfig {
            max_connections: 8,
            max_listeners: 2,
            max_control_packets: 4,
            connection: ConnectionConfig {
                mss: 1460,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let (path_limits, mut host_limits) = managed_limits(&ep_cfg, 2, 4, 4, 8, 2).unwrap();
        host_limits.ipv4_neighbors = NeighborLimits {
            entries: 16,
            pending_packets: 16,
            addresses: 4,
            answers: 16,
        };
        let mut host = Host::new(
            ContextId::new(1),
            path_limits,
            host_limits,
            ep_cfg.connection.timebase,
            [7u8; 16],
        )
        .unwrap();
        host.set_entropy(test_entropy());
        let recv = ReceiveCapabilities {
            max_ip_packet: 1500,
            ipv4: Ipv4Receive::Enabled {
                interpretation: false,
                source_routes: false,
            },
            ipv6: Ipv6Receive::Disabled,
            gro: false,
        };
        let ingress = host
            .register_neighbor_port(InterfaceKey(1), 1500, recv, NdPort::new(LOCAL_MAC))
            .unwrap();
        let link = ingress.link();
        host.add_neighbor_address(link, LOCAL_IP).unwrap();
        host.add_route(Route {
            destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 0)), 24).unwrap(),
            source: None,
            dscp: None,
            link,
            next_hop: NextHop::OnLink,
            metric: 0,
        })
        .unwrap();
        let mut ep =
            Endpoint::for_local_address(ep_cfg, [3u8; 32], 1_000, IpAddr::V4(LOCAL_IP)).unwrap();
        host.attach(&mut ep).unwrap();
        (host, ep, ingress, link)
    }

    /// Perform a real local handshake between `host`/`ep` (server on `LOCAL_IP:8080`)
    /// and a peer `Endpoint` (`PEER_IP:40000`) so `ep` holds a genuine `Established`
    /// managed connection.
    fn establish_connection(
        host: &mut Host,
        server: &mut Endpoint,
        ingress: crate::IngressContext,
        now: Instant,
    ) -> ConnectionId {
        let listen_addr = SocketAddr::new(IpAddr::V4(LOCAL_IP), 8080);
        let peer_addr = SocketAddr::new(IpAddr::V4(PEER_IP), 40000);
        server.listen(listen_addr, 4).unwrap();

        let peer_cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 1,
            max_control_packets: 4,
            connection: ConnectionConfig {
                mss: 1460,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let open_opts = ActiveOpenOptions::from(&peer_cfg.connection);
        let mut client =
            Endpoint::for_local_address(peer_cfg, [9u8; 32], now, IpAddr::V4(PEER_IP)).unwrap();
        let _cid = client
            .connect_with_options(now, peer_addr, listen_addr, open_opts)
            .unwrap();

        let mut buf = std::vec![0u8; 2048];
        let mut ip_buf = std::vec![0u8; 2048];
        let mut t = now;
        for _ in 0..10 {
            // Client -> Server
            while let Some(tx) = client.poll_transmit(t, &mut buf, 16).unwrap().packet {
                ip_buf[20..20 + tx.len].copy_from_slice(&buf[..tx.len]);
                let ip_len = ntcp_ip::encode(&mut ip_buf, tx, 0).unwrap();
                let tcp = ntcp_ip::PlainTcp::parse(&ip_buf[..ip_len]).unwrap();
                let _ = host
                    .receive_plain_tcp(
                        server,
                        ingress,
                        t,
                        tcp,
                        &mut None,
                        ntcp::RxPacketMetadata::default(),
                        0,
                    )
                    .unwrap();
            }
            // Server -> Client
            while let Some(tx) = server.poll_transmit(t, &mut buf, 16).unwrap().packet {
                let tcp_slice = &buf[..tx.len];
                client.input(t, tx.ip, tcp_slice).unwrap();
            }
            t += 1000;
            if let Some(id) = server.connection_id(ntcp::Tuple {
                local: listen_addr,
                remote: peer_addr,
            }) && server.state(id).unwrap() == State::Established
            {
                return id;
            }
        }
        panic!("failed to establish test connection");
    }

    #[test]
    fn host_arp_in_place_update_and_route_pmtu_invalidation() {
        let (mut host, mut ep, ingress, link) = make_arp_host_pair();
        let now = 10_000;

        // Before ARP resolves PEER_IP, rpc_prepare_fast_egress returns None.
        let conn = establish_connection(&mut host, &mut ep, ingress, now);
        assert_eq!(host.fast_path_prepare_egress(&mut ep, conn, now), None);

        // Learn PEER_IP -> PEER_MAC_1 via ARP request + reply cycle so entry is Reachable.
        let _ = host.ipv4_neighbors.table_mut().resolve(
            link,
            PEER_IP,
            now,
            crate::NeighborHold(crate::discovery::HeldOutput::Icmp(1)),
        );
        let mut arp_out = [0u8; 64];
        let tx = host.neighbor_output(link, now, &mut arp_out).unwrap().unwrap();
        host.complete_neighbor_output(tx.ticket, crate::BackendOutcome::Submitted, now)
            .unwrap();
        let mut arp_reply = [0u8; 28];
        ntcp_arp::encode(
            &mut arp_reply,
            &ntcp_arp::Arp {
                operation: ntcp_arp::Operation::Reply,
                sender_mac: PEER_MAC_1,
                sender_ip: PEER_IP,
                target_mac: LOCAL_MAC,
                target_ip: LOCAL_IP,
            },
        )
        .unwrap();
        host.receive_arp(ingress, now + 100, &arp_reply).unwrap();

        // Prepare fast egress: succeeds and interns PEER_MAC_1 with mtu_payload = 1480.
        let neigh_id = host
            .fast_path_prepare_egress(&mut ep, conn, now + 200)
            .expect("reachable ARP neighbor admitted");
        {
            let table = host.fast_path_egress_table().expect("table active");
            assert_eq!(table.local_mac(), LOCAL_MAC);
            assert_eq!(table.local_ipv4_be(), ipv4_be(LOCAL_IP));
            let prefix = table.get(neigh_id).expect("prefix present");
            assert_eq!(prefix.dst_mac(), PEER_MAC_1);
            assert_eq!(prefix.src_mac(), LOCAL_MAC);
            assert_eq!(prefix.local_ip(), LOCAL_IP.octets());
            assert_eq!(prefix.ttl(), 64);
            assert_eq!(prefix.mtu_payload, 1480);
        }

        // ARP MAC update: peer moves from PEER_MAC_1 to PEER_MAC_2 -> updated IN PLACE!
        let mut arp_update = [0u8; 28];
        ntcp_arp::encode(
            &mut arp_update,
            &ntcp_arp::Arp {
                operation: ntcp_arp::Operation::Request,
                sender_mac: PEER_MAC_2,
                sender_ip: PEER_IP,
                target_mac: [0; 6],
                target_ip: LOCAL_IP,
            },
        )
        .unwrap();
        host.receive_arp(ingress, now + 300, &arp_update).unwrap();
        {
            let table = host
                .fast_path_egress_table()
                .expect("in-place ARP update keeps table active");
            let prefix = table.get(neigh_id).expect("same neigh_id preserved");
            assert_eq!(prefix.dst_mac(), PEER_MAC_2);
        }

        // Static neighbor update also updates MAC in place.
        let peer_mac_3 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x03];
        host.add_static_neighbor(link, IpAddr::V4(PEER_IP), peer_mac_3, now + 400)
            .unwrap();
        {
            let table = host.fast_path_egress_table().expect("static update keeps table active");
            assert_eq!(table.get(neigh_id).unwrap().dst_mac(), peer_mac_3);
        }

        // 1. Link MTU change invalidates rpc_egress immediately!
        host.set_link_mtu(link, 1400).unwrap();
        assert!(
            host.fast_path_egress_table().is_none(),
            "stale MTU must never be served"
        );
        host.service_changes(&mut ep, now + 500).unwrap();
        let neigh_id2 = host
            .fast_path_prepare_egress(&mut ep, conn, now + 600)
            .expect("re-prepared after MTU change");
        assert_eq!(
            host.fast_path_egress_table().unwrap().get(neigh_id2).unwrap().mtu_payload,
            1380
        );

        // 2. Trusted PMTU decrease invalidates rpc_egress immediately!
        let path_id = host.binding(conn).unwrap().snapshot.path();
        host.trusted_decrease(now + 700, path_id, 1280).unwrap();
        assert!(
            host.fast_path_egress_table().is_none(),
            "stale PMTU must never be served"
        );
        host.service_changes(&mut ep, now + 800).unwrap();
        let neigh_id3 = host
            .fast_path_prepare_egress(&mut ep, conn, now + 900)
            .expect("re-prepared after PMTU decrease");
        assert_eq!(
            host.fast_path_egress_table().unwrap().get(neigh_id3).unwrap().mtu_payload,
            1260
        );

        // 3. Route change invalidates rpc_egress immediately!
        let extra_route = host
            .add_route(Route {
                destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)), 24).unwrap(),
                source: None,
                dscp: None,
                link,
                next_hop: NextHop::OnLink,
                metric: 0,
            })
            .unwrap();
        assert!(host.fast_path_egress_table().is_none());
        host.service_changes(&mut ep, now + 1000).unwrap();
        assert!(host.fast_path_prepare_egress(&mut ep, conn, now + 1100).is_some());
        host.remove_route(extra_route).unwrap();
        assert!(host.fast_path_egress_table().is_none());
        host.service_changes(&mut ep, now + 1200).unwrap();
        assert!(host.fast_path_prepare_egress(&mut ep, conn, now + 1300).is_some());

        // 4. Admin policy change invalidates rpc_egress immediately!
        let cap = host.administration();
        let path_id = host.binding(conn).unwrap().snapshot.path();
        let candidate = host
            .admin_validate(
                &cap,
                now + 1400,
                AdminChange {
                    target: AdminTarget::Path(path_id),
                    expected: 0,
                    policy: AdminPolicy {
                        estimate: Some(1200),
                        ..AdminPolicy::default()
                    },
                },
            )
            .unwrap();
        host.admin_apply(&cap, &mut ep, candidate).unwrap();
        assert!(
            host.fast_path_egress_table().unwrap().is_empty(),
            "admin_apply clears prefixes and notifies endpoint"
        );
        let neigh_id4 = host
            .fast_path_prepare_egress(&mut ep, conn, now + 1500)
            .unwrap();
        assert_eq!(
            host.fast_path_egress_table().unwrap().get(neigh_id4).unwrap().mtu_payload,
            1180
        );
    }

    #[test]
    fn host_fixed_ethernet_forwarder_and_neighbor_unreachable_invalidation() {
        // Part A: Fixed Ethernet forwarder via `set_link_ethernet_macs`.
        let ep_cfg = EndpointConfig {
            max_connections: 4,
            max_listeners: 2,
            max_control_packets: 4,
            connection: ConnectionConfig {
                mss: 1460,
                ..ConnectionConfig::default()
            },
            ..EndpointConfig::default()
        };
        let (path_limits, host_limits) = managed_limits(&ep_cfg, 2, 4, 4, 4, 2).unwrap();
        let mut host = Host::new(
            ContextId::new(2),
            path_limits,
            host_limits,
            ep_cfg.connection.timebase,
            [5u8; 16],
        )
        .unwrap();
        let recv = ReceiveCapabilities {
            max_ip_packet: 1500,
            ipv4: Ipv4Receive::Enabled {
                interpretation: false,
                source_routes: false,
            },
            ipv6: Ipv6Receive::Disabled,
            gro: false,
        };
        let ingress = host
            .register_link(
                InterfaceKey(1),
                1500,
                recv,
                Forwarding::Forwarder(ForwarderId(1)),
            )
            .unwrap();
        let link = ingress.link();
        host.register_source(ScopedAddress::new(IpAddr::V4(LOCAL_IP), None).unwrap(), link)
            .unwrap();
        host.add_route(Route {
            destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
            source: None,
            dscp: None,
            link,
            next_hop: NextHop::Forwarder(ForwarderId(1)),
            metric: 0,
        })
        .unwrap();
        let mut ep =
            Endpoint::for_local_address(ep_cfg, [4u8; 32], 1_000, IpAddr::V4(LOCAL_IP)).unwrap();
        host.attach(&mut ep).unwrap();

        let conn = establish_connection(&mut host, &mut ep, ingress, 1_000);
        // Without Ethernet MACs configured, fixed forwarder does not expose fast L2 egress.
        assert!(host.fast_path_egress_table().is_none());
        assert_eq!(host.fast_path_prepare_egress(&mut ep, conn, 2_000), None);

        // Configure fixed local/peer Ethernet MACs -> fast egress activates!
        host.set_link_ethernet_macs(link, LOCAL_MAC, Some(PEER_MAC_1))
            .unwrap();
        let neigh_id = host
            .fast_path_prepare_egress(&mut ep, conn, 2_000)
            .expect("fixed ethernet forwarder admitted");
        let prefix = host.fast_path_egress_table().unwrap().get(neigh_id).unwrap();
        assert_eq!(prefix.dst_mac(), PEER_MAC_1);
        assert_eq!(prefix.src_mac(), LOCAL_MAC);
        assert_eq!(prefix.mtu_payload, 1480);

        // Part B: ARP neighbor expiry/unreachable invalidates rpc_egress.
        let (mut arp_host, mut arp_ep, arp_ingress, arp_link) = make_arp_host_pair();
        let t0 = 10_000;
        let arp_conn = establish_connection(&mut arp_host, &mut arp_ep, arp_ingress, t0);
        let _ = arp_host.ipv4_neighbors.table_mut().resolve(
            arp_link,
            PEER_IP,
            t0,
            crate::NeighborHold(crate::discovery::HeldOutput::Icmp(1)),
        );
        let mut arp_out = [0u8; 64];
        let tx = arp_host
            .neighbor_output(arp_link, t0, &mut arp_out)
            .unwrap()
            .unwrap();
        arp_host
            .complete_neighbor_output(tx.ticket, crate::BackendOutcome::Submitted, t0)
            .unwrap();
        let mut arp_reply = [0u8; 28];
        ntcp_arp::encode(
            &mut arp_reply,
            &ntcp_arp::Arp {
                operation: ntcp_arp::Operation::Reply,
                sender_mac: PEER_MAC_1,
                sender_ip: PEER_IP,
                target_mac: LOCAL_MAC,
                target_ip: LOCAL_IP,
            },
        )
        .unwrap();
        arp_host.receive_arp(arp_ingress, t0 + 100, &arp_reply).unwrap();
        assert!(
            arp_host
                .fast_path_prepare_egress(&mut arp_ep, arp_conn, t0 + 200)
                .is_some()
        );
        assert!(arp_host.fast_path_egress_table().is_some());

        // Advance time past ReachableTime so entry becomes Stale, then trigger probe + timeout -> Unreachable.
        let mut t = t0 + 120_000_000; // +120s
        arp_host.service_neighbors(t);
        // Trigger DELAY -> PROBE by resolving once while Stale.
        let _ = arp_host.ipv4_neighbors.table_mut().resolve(
            arp_link,
            PEER_IP,
            t,
            crate::NeighborHold(crate::discovery::HeldOutput::Icmp(2)),
        );
        // Drive DELAY -> PROBE -> Unreachable without replying to ARP probes.
        for _ in 0..10 {
            t += 10_000_000;
            arp_host.service_neighbors(t);
            while let Some(probe) = arp_host.neighbor_output(arp_link, t, &mut arp_out).unwrap() {
                arp_host
                    .complete_neighbor_output(probe.ticket, crate::BackendOutcome::Submitted, t)
                    .unwrap();
            }
        }
        assert!(
            arp_host.fast_path_egress_table().is_none(),
            "unreachable/deleted ARP neighbor must invalidate rpc_egress"
        );
        arp_host.service_changes(&mut arp_ep, t).unwrap();
        assert_eq!(arp_host.fast_path_prepare_egress(&mut arp_ep, arp_conn, t), None);
    }

    #[test]
    fn rebind_dscp_and_managed_open_constraints() {
        let (mut host, mut ep, ingress, link) = make_arp_host_pair();
        let now = 5_000;
        host.add_static_neighbor(link, IpAddr::V4(PEER_IP), PEER_MAC_1, now)
            .unwrap();
        let conn = establish_connection(&mut host, &mut ep, ingress, now);

        let id_dscp0 = host
            .fast_path_prepare_egress(&mut ep, conn, now + 100)
            .unwrap();
        assert_eq!(
            host.fast_path_egress_table().unwrap().get(id_dscp0).unwrap().dscp_ecn(),
            0
        );

        // Rebind DSCP -> new prefix carries updated DSCP byte.
        host.rebind_dscp(&mut ep, conn, 46).unwrap();
        let id_dscp46 = host
            .fast_path_prepare_egress(&mut ep, conn, now + 200)
            .unwrap();
        assert_ne!(id_dscp0, id_dscp46);
        assert_eq!(
            host.fast_path_egress_table().unwrap().get(id_dscp46).unwrap().dscp_ecn(),
            46 << 2
        );

        // Verify non-established (SYN_SENT) connection to a brand-new peer IP
        // is rejected AND does not spuriously invalidate existing `fast_path_egress` entries.
        let t_open = now + 20_000;
        let pending = ep
            .connect_with_path_provider(
                t_open,
                SocketAddr::new(IpAddr::V4(LOCAL_IP), 55000),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 99)), 9090),
                ManagedOpenOptions {
                    transport: ActiveOpenOptions::from(&ConnectionConfig::default()),
                    dscp: 0,
                    ipv4_options: OutgoingIpv4Options::default(),
                    registration: None,
                    receive_authority: None,
                },
                &mut host,
            )
            .unwrap();
        assert_eq!(host.fast_path_prepare_egress(&mut ep, pending, t_open), None);
        assert_eq!(
            host.fast_path_egress_table()
                .expect("new peer path acquisition must not invalidate existing prefixes")
                .get(id_dscp46)
                .unwrap()
                .dscp_ecn(),
            46 << 2
        );
        assert_eq!(
            host.fast_path_egress_table_unchecked()
                .get(id_dscp46)
                .unwrap()
                .dscp_ecn(),
            46 << 2
        );
        assert!(host.fast_path_egress_arp_generation().is_some());
    }

    fn build_checksummed_rx_frame(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        tcp_payload: &[u8],
        pad_to_60: bool,
        nonzero_pad: bool,
    ) -> std::vec::Vec<u8> {
        let mut frame =
            build_valid_rx_frame(LOCAL_MAC, PEER_MAC_1, src_ip, dst_ip, tcp_payload, true, pad_to_60);
        let ip_len = 40 + tcp_payload.len();
        if pad_to_60 && nonzero_pad && frame.len() > 14 + ip_len {
            // Non-zero Ethernet trailer padding: must NOT enter the SW TCP checksum!
            frame[14 + ip_len..].fill(0xA5);
        }
        // Compute exact RFC 793/1071 TCP checksum over exact TCP slice.
        frame[34 + 16..34 + 18].fill(0);
        let csum = ntcp_ip_common::pseudo_header_checksum(
            IpAddr::V4(src_ip),
            IpAddr::V4(dst_ip),
            PROTOCOL_TCP,
            &frame[34..14 + ip_len],
        )
        .unwrap();
        frame[34 + 16..34 + 18].copy_from_slice(&csum.to_be_bytes());
        frame
    }

    #[test]
    fn validate_rx_sw_l4_strips_short_ethernet_padding_and_checks_exact_l3_length() {
        let local_be = ipv4_be(LOCAL_IP);
        let peer_be = ipv4_be(PEER_IP);

        // 1. Short Ethernet frames (< 60 B, incl. 54 B pure ACK and 55 B odd-len payload)
        // padded to 60 B with NON-ZERO trailer bytes must pass SW L4 checksum.
        for payload in [&b""[..], &b"X"[..], &b"12345"[..], &b"odd-payload-bytes-123"[..]] {
            let padded = build_checksummed_rx_frame(PEER_IP, LOCAL_IP, payload, true, true);
            let rx = check_rx_sw_l4_both(&padded, LOCAL_MAC, local_be, false, false)
                .expect("valid padded frame must pass SW L3+L4 checksum");
            assert_eq!(rx.peer_ipv4_be, peer_be);
            assert_eq!(rx.local_ipv4_be, local_be);
            assert_eq!(rx.ip_total_len as usize, 40 + payload.len());
            assert_eq!(rx.tcp_bytes.len(), 20 + payload.len());
            assert_eq!(&rx.tcp_bytes[20..], payload);

            // Original DPDK helper still rejects !l4_good unconditionally.
            assert!(check_rx_both(&padded, LOCAL_MAC, local_be, true, false).is_none());

            // Flip 1 bit in TCP header/payload -> SW L4 checksum rejects (slow path DropReason::TcpCsum).
            let mut bad_tcp = padded.clone();
            bad_tcp[34] ^= 0x01;
            assert!(check_rx_sw_l4_both(&bad_tcp, LOCAL_MAC, local_be, false, false).is_none());
            // Flip 1 bit in IPv4 header -> SW L3 checksum rejects.
            let mut bad_ip = padded.clone();
            bad_ip[14 + 8] ^= 0x01;
            assert!(check_rx_sw_l4_both(&bad_ip, LOCAL_MAC, local_be, false, false).is_none());
        }

        // 2. Layer-3 IPv4 validator (`validate_rx_ipv4_tcp`): exact `ip_len == datagram.len()`.
        for payload in [&b""[..], &b"A"[..], &b"hello-l3-world!"[..]] {
            let eth_frame = build_checksummed_rx_frame(PEER_IP, LOCAL_IP, payload, false, false);
            let datagram = &eth_frame[14..];
            let rx = validate_rx_ipv4_tcp(datagram, local_be, false, false)
                .expect("exact Layer-3 IPv4/TCP datagram must pass");
            assert_eq!(rx.peer_ipv4_be, peer_be);
            assert_eq!(rx.local_ipv4_be, local_be);
            assert_eq!(rx.ip_total_len as usize, datagram.len());
            assert_eq!(rx.tcp_bytes, &datagram[20..]);

            // Trailing byte beyond `ip_total_len` MUST be rejected at Layer 3 (no Eth padding).
            let mut trailing = datagram.to_vec();
            trailing.push(0x00);
            assert!(validate_rx_ipv4_tcp(&trailing, local_be, true, true).is_none());

            // Truncated datagram MUST be rejected.
            let truncated = &datagram[..datagram.len() - 1];
            assert!(validate_rx_ipv4_tcp(truncated, local_be, true, true).is_none());

            // Bad TCP checksum rejected when !l4_good.
            let mut bad_tcp = datagram.to_vec();
            bad_tcp[20] ^= 0x80;
            assert!(validate_rx_ipv4_tcp(&bad_tcp, local_be, false, false).is_none());

            // IPv4 options (IHL=6), fragment offset, reserved flag, non-TCP, wrong dst IP rejected.
            let mut opt = datagram.to_vec();
            opt[0] = 0x46;
            assert!(validate_rx_ipv4_tcp(&opt, local_be, true, true).is_none());
            let mut frag = datagram.to_vec();
            frag[6] = 0x20; // MF
            assert!(validate_rx_ipv4_tcp(&frag, local_be, true, true).is_none());
            let mut res = datagram.to_vec();
            res[6] = 0x80; // reserved bit
            assert!(validate_rx_ipv4_tcp(&res, local_be, true, true).is_none());
            let mut udp = datagram.to_vec();
            udp[9] = 17;
            assert!(validate_rx_ipv4_tcp(&udp, local_be, true, true).is_none());
            assert!(validate_rx_ipv4_tcp(datagram, ipv4_be(PEER_IP), true, true).is_none());
        }
    }

    #[test]
    fn emit_tx_ipv4_20b_matches_ntcp_ip_both_offload_and_sw_csum() {
        for &(dscp, ttl, tcp_len, peer_ip) in &[
            (0u8, 64u8, 20usize, PEER_IP),
            (46, 128, 32 + 19, Ipv4Addr::new(192, 168, 255, 254)),
            (10, 1, 1460, Ipv4Addr::new(172, 16, 0, 99)),
            (63, 255, 512, Ipv4Addr::new(10, 0, 0, 255)),
        ] {
            let prefix = EgressPrefix::new_ip(LOCAL_IP.octets(), dscp << 2, ttl, 1480);
            assert_eq!(&prefix.bytes[..14], &[0u8; 14]);
            let ip_total_len = (20 + tcp_len) as u16;
            let peer_be = ipv4_be(peer_ip);

            let mut ref_ip = std::vec![0u8; usize::from(ip_total_len)];
            let tx = Transmit {
                tx_timestamp: None,
                connection: None,
                ip: IpMetadata {
                    source: IpAddr::V4(LOCAL_IP),
                    destination: IpAddr::V4(peer_ip),
                },
                dscp,
                ecn: 0,
                hop_limit: ttl,
                ipv4_options: OutgoingIpv4Options::default(),
                mark: 0,
                len: tcp_len,
            };
            assert_eq!(ntcp_ip::encode(&mut ref_ip, tx, 0).unwrap(), usize::from(ip_total_len));

            let mut out_sw = [0xAAu8; FAST_PATH_IPV4_LEN];
            emit_tx_ipv4_20b_with_csum(&prefix, peer_be, ip_total_len, false, &mut out_sw);
            assert_eq!(&out_sw[..], &ref_ip[..20]);
            assert_eq!(ntcp_ip_common::checksum(&out_sw), 0);

            let mut out_hw = [0x55u8; FAST_PATH_IPV4_LEN];
            emit_tx_ipv4_20b_with_csum(&prefix, peer_be, ip_total_len, true, &mut out_hw);
            assert_eq!(&out_hw[..10], &ref_ip[..10]);
            assert_eq!(&out_hw[10..12], &[0, 0]);
            assert_eq!(&out_hw[12..20], &ref_ip[12..20]);
        }
    }

    #[test]
    fn host_layer3_ip_and_static_peer_mac_fast_path_egress() {
        let ep_cfg = EndpointConfig::default();
        let (path_limits, host_limits) = managed_limits(&ep_cfg, 2, 2, 2, 2, 0).unwrap();
        let mut host = Host::new(
            ContextId::new(91),
            path_limits,
            host_limits,
            ep_cfg.connection.timebase,
            [7u8; 16],
        )
        .unwrap();
        let mut ep = Endpoint::new(ep_cfg, [91; 32], 0, |_| true).unwrap();
        let recv_caps = ReceiveCapabilities {
            max_ip_packet: 1500,
            ipv4: Ipv4Receive::Enabled {
                interpretation: false,
                source_routes: false,
            },
            ipv6: Ipv6Receive::Disabled,
            gro: false,
        };
        let ingress = host
            .register_link(
                InterfaceKey(1),
                1500,
                recv_caps,
                Forwarding::Forwarder(ForwarderId(1)),
            )
            .unwrap();
        let link = ingress.link();
        host.set_link_ip_layer(link).unwrap();
        host.register_source(ScopedAddress::new(IpAddr::V4(LOCAL_IP), None).unwrap(), link)
            .unwrap();
        host.add_route(Route {
            destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).unwrap(),
            source: None,
            dscp: None,
            link,
            next_hop: NextHop::Forwarder(ForwarderId(1)),
            metric: 0,
        })
        .unwrap();
        host.attach(&mut ep).unwrap();

        let table = host
            .fast_path_egress_table()
            .expect("Layer-3 IP link must expose rpc_egress_table");
        assert!(table.is_ip_layer());
        assert_eq!(table.local_ipv4_be(), ipv4_be(LOCAL_IP));
        assert_eq!(table.local_mac(), [0; 6]);

        let conn = establish_connection(&mut host, &mut ep, ingress, 1_000);
        assert_eq!(host.binding_next_hop_ipv4(conn), None);
        let id = host
            .fast_path_prepare_egress(&mut ep, conn, 2_000)
            .expect("Layer-3 IP connection must graduate");
        let prefix = host.fast_path_egress_table().unwrap().get(id).unwrap();
        assert_eq!(&prefix.bytes[..14], &[0; 14]);
        assert_eq!(prefix.local_ip(), LOCAL_IP.octets());
        assert_eq!(prefix.mtu_payload, 1480);

        // Adding a conflicting Ethernet IPv4 port on the same Host disables the
        // single-layer fast identity cleanly (no L2/L3 confusion).
        let eth_link = host
            .register_link(
                InterfaceKey(2),
                1500,
                recv_caps,
                Forwarding::Forwarder(ForwarderId(2)),
            )
            .unwrap()
            .link();
        host.set_link_ethernet_macs(eth_link, LOCAL_MAC, Some(PEER_MAC_1))
            .unwrap();
        host.register_source(
            ScopedAddress::new(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)), None).unwrap(),
            eth_link,
        )
        .unwrap();
        assert!(host.fast_path_egress_table().is_none());

        // Static-neighbor IpNextHop port (no ARP table installed) works via
        // `fast_path_prepare_egress_with_peer_mac` and rejects `set_link_ip_layer`.
        let ep_cfg2 = EndpointConfig::default();
        let (pl2, hl2) = managed_limits(&ep_cfg2, 1, 1, 1, 1, 0).unwrap();
        let mut shost = Host::new(
            ContextId::new(92),
            pl2,
            hl2,
            ep_cfg2.connection.timebase,
            [8u8; 16],
        )
        .unwrap();
        let mut sep = Endpoint::new(ep_cfg2, [92; 32], 0, |_| true).unwrap();
        let singress = shost
            .register_link(InterfaceKey(3), 1500, recv_caps, Forwarding::IpNextHop)
            .unwrap();
        let slink = singress.link();
        assert_eq!(shost.set_link_ip_layer(slink), Err(crate::Error::Unsupported));
        shost.set_link_ethernet_macs(slink, LOCAL_MAC, None).unwrap();
        shost
            .register_source(ScopedAddress::new(IpAddr::V4(LOCAL_IP), None).unwrap(), slink)
            .unwrap();
        shost
            .add_route(Route {
                destination: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 0)), 24).unwrap(),
                source: None,
                dscp: None,
                link: slink,
                next_hop: NextHop::OnLink,
                metric: 0,
            })
            .unwrap();
        shost.attach(&mut sep).unwrap();
        let sconn = establish_connection(&mut shost, &mut sep, singress, 3_000);
        assert_eq!(shost.binding_next_hop_ipv4(sconn), Some(PEER_IP));
        // Without static MAC or with multicast/zero MAC -> rejected.
        assert_eq!(shost.fast_path_prepare_egress(&mut sep, sconn, 4_000), None);
        assert_eq!(
            shost.fast_path_prepare_egress_with_peer_mac(&mut sep, sconn, 4_000, Some([0; 6])),
            None
        );
        assert_eq!(
            shost.fast_path_prepare_egress_with_peer_mac(
                &mut sep,
                sconn,
                4_000,
                Some([0x01, 0x00, 0x5e, 0, 0, 1])
            ),
            None
        );
        let sid = shost
            .fast_path_prepare_egress_with_peer_mac(&mut sep, sconn, 4_000, Some(PEER_MAC_2))
            .expect("static-neighbor Ethernet port must graduate with unicast peer MAC");
        assert_eq!(
            shost.fast_path_egress_table().unwrap().get(sid).unwrap().dst_mac(),
            PEER_MAC_2
        );
    }
}
