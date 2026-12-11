// SPDX-License-Identifier: MIT
//! Software IPv4/TCP checksum and raw-frame header inspection helpers shared
//! across `ntcp-native` and `ntcp-socket`.

use ntcp::FastPathDemuxKey;

/// Compute the 20-byte optionless IPv4 header checksum (ignoring bytes `10..12`).
#[inline]
pub fn ipv4_header_checksum_20b(ip_hdr: &[u8; 20]) -> u16 {
    let prefix = u64::from(!ntcp_ip_common::checksum(&ip_hdr[..10]));
    ntcp_ip_common::checksum_with_sum(&ip_hdr[12..20], prefix)
}

/// Complete the wire TCP checksum in-place when `tcp_hdr[16..18]` holds the
/// non-inverted IPv4 pseudo-header seed emitted by `Endpoint::fast_path_tx_*`.
#[inline]
pub fn complete_tcp_checksum_from_pseudo(tcp_hdr: &mut [u8], payload: &[u8]) {
    debug_assert_eq!(tcp_hdr.len() & 1, 0);
    let prefix = u64::from(!ntcp_ip_common::checksum(tcp_hdr));
    let csum = ntcp_ip_common::checksum_with_sum(payload, prefix);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Complete the wire TCP checksum in-place across a multi-part payload (such as
/// scatter-gather [`ntcp::TxPart`] slices), handling odd-length part boundaries
/// accurately. `tcp_hdr` must have an even length (20..=60 B) with the
/// non-inverted IPv4 pseudo-header seed in `tcp_hdr[16..18]`.
#[inline]
pub fn complete_tcp_checksum_from_pseudo_parts(tcp_hdr: &mut [u8], parts: &[ntcp::TxPart<'_>]) {
    debug_assert_eq!(tcp_hdr.len() & 1, 0);
    let mut sum = u64::from(!ntcp_ip_common::checksum(tcp_hdr));
    let mut odd_carry: Option<u8> = None;
    for part in parts {
        let mut bytes = part.bytes();
        if bytes.is_empty() {
            continue;
        }
        if let Some(prev) = odd_carry.take() {
            sum += u64::from(u16::from_be_bytes([prev, bytes[0]]));
            bytes = &bytes[1..];
        }
        if (bytes.len() & 1) != 0 {
            let split = bytes.len() - 1;
            odd_carry = Some(bytes[split]);
            bytes = &bytes[..split];
        }
        if !bytes.is_empty() {
            sum += u64::from(!ntcp_ip_common::checksum(bytes));
        }
    }
    if let Some(last) = odd_carry {
        sum += u64::from(last) << 8;
    }
    let csum = ntcp_ip_common::checksum_with_sum(&[], sum);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Strip a 14-byte Ethernet IPv4 (`0x0800`) header, returning the IPv4 slice.
#[inline(always)]
fn strip_eth_ipv4(frame: &[u8]) -> Option<&[u8]> {
    let (eth, ip) = frame.split_first_chunk::<14>()?;
    (eth[12..14] == [0x08, 0x00]).then_some(ip)
}

/// Returns `true` when `frame` is an Ethernet + IPv4 + TCP pure ACK carrying
/// zero payload bytes and no SYN/FIN/RST flags.
#[inline]
pub fn promoted_tcp_is_pure_ack(frame: &[u8]) -> bool {
    let Some(ip) = strip_eth_ipv4(frame) else {
        return false;
    };
    if ip.len() < 40 {
        return false;
    }
    let ver_ihl = ip[0];
    if (ver_ihl >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || ip[9] != 6 {
        return false;
    }
    let ip_total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ip_total < ihl + 20 || ip_total > ip.len() {
        return false;
    }
    let tcp = &ip[ihl..ip_total];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() != tcp_hdr_len {
        return false;
    }
    (tcp[13] & 0x17) == 0x10
}

/// Extract `(peer_ipv4_be, wire_ports)` from a raw Ethernet + IPv4/TCP frame.
#[inline]
pub fn raw_eth_ipv4_tcp_demux_key(frame: &[u8]) -> Option<FastPathDemuxKey> {
    raw_ipv4_tcp_demux_key(strip_eth_ipv4(frame)?)
}

/// Extract `(peer_ipv4_be, wire_ports)` from a raw IPv4/TCP datagram (`PacketLayer::Ip`).
#[inline]
pub fn raw_ipv4_tcp_demux_key(datagram: &[u8]) -> Option<FastPathDemuxKey> {
    if datagram.len() < 40 {
        return None;
    }
    let ver_ihl = datagram[0];
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || datagram[9] != 6 || datagram.len() < ihl + 4 {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([datagram[12], datagram[13], datagram[14], datagram[15]]);
    let tcp = &datagram[ihl..];
    let wire_ports = u32::from_be_bytes([tcp[0], tcp[1], tcp[2], tcp[3]]).rotate_left(16);
    Some(FastPathDemuxKey {
        peer_ipv4_be,
        wire_ports,
    })
}

/// Extract the outbound [`FastPathDemuxKey`] (`peer_ipv4_be`, `wire_ports`) from an
/// IPv4 ICMP error payload (`type` 3/4/11/12) quoting a TCP segment.
///
/// Because the quoted IPv4 packet was transmitted *outbound* from local to
/// peer, `peer_ipv4_be` is the quoted IPv4 destination (`quoted[16..20]`) and
/// `wire_ports` is `(quoted_src_port << 16) | quoted_dst_port` (already in
/// `HotFastPathConn::wire_ports` order, directly matching
/// `Endpoint::fast_path_demux_lookup`).
#[cold]
#[inline]
pub fn raw_ipv4_icmp_quoted_tcp_demux_key(icmp_payload: &[u8]) -> Option<FastPathDemuxKey> {
    if icmp_payload.len() < 8 + 20 + 4 {
        return None;
    }
    if !matches!(icmp_payload[0], 3 | 4 | 11 | 12) {
        return None;
    }
    let quoted = &icmp_payload[8..];
    let ver_ihl = quoted[0];
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    let frag_off = u16::from_be_bytes([quoted[6], quoted[7]]) & 0x1fff;
    if ihl < 20 || frag_off != 0 || quoted[9] != 6 || quoted.len() < ihl + 4 {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([quoted[16], quoted[17], quoted[18], quoted[19]]);
    let tcp = &quoted[ihl..];
    let wire_ports = u32::from_be_bytes([tcp[0], tcp[1], tcp[2], tcp[3]]);
    if (wire_ports >> 16) == 0 || (wire_ports & 0xffff) == 0 {
        return None;
    }
    Some(FastPathDemuxKey {
        peer_ipv4_be,
        wire_ports,
    })
}
