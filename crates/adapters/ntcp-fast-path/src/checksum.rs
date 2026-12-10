// SPDX-License-Identifier: MIT
//! Software IPv4/TCP checksum and raw-frame header inspection helpers shared
//! across `ntcp-native` and `ntcp-socket`.

use ntcp::FastPathDemuxKey;

/// Accumulate big-endian 16-bit words of `bytes` into one's-complement `sum`,
/// zero-padding a trailing odd byte in the high octet.
#[inline]
pub fn fold_checksum_add(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

/// Fold carries of `sum` into 16 bits and return the one's-complement checksum.
#[inline]
pub fn fold_checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Compute the 20-byte optionless IPv4 header checksum (ignoring bytes `10..12`).
#[inline]
pub fn ipv4_header_checksum_20b(ip_hdr: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    for chunk in ip_hdr.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    sum = sum.wrapping_sub(u32::from(u16::from_be_bytes([ip_hdr[10], ip_hdr[11]])));
    fold_checksum_finish(sum)
}

/// Complete the wire TCP checksum in-place when `tcp_hdr[16..18]` holds the
/// non-inverted IPv4 pseudo-header seed emitted by `Endpoint::fast_path_tx_*`.
#[inline]
pub fn complete_tcp_checksum_from_pseudo(tcp_hdr: &mut [u8], payload: &[u8]) {
    let sum = fold_checksum_add(0, tcp_hdr);
    let sum = fold_checksum_add(sum, payload);
    let csum = fold_checksum_finish(sum);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Complete the wire TCP checksum in-place across a multi-part payload (such as
/// scatter-gather [`ntcp::TxPart`] slices), handling odd-length part boundaries
/// accurately. `tcp_hdr` must have an even length (20..=60 B) with the
/// non-inverted IPv4 pseudo-header seed in `tcp_hdr[16..18]`.
#[inline]
pub fn complete_tcp_checksum_from_pseudo_parts(tcp_hdr: &mut [u8], parts: &[ntcp::TxPart<'_>]) {
    debug_assert_eq!(tcp_hdr.len() & 1, 0);
    let mut sum = fold_checksum_add(0, tcp_hdr);
    let mut odd_carry: Option<u8> = None;
    for part in parts {
        let mut bytes = part.bytes();
        if bytes.is_empty() {
            continue;
        }
        if let Some(prev) = odd_carry.take() {
            sum += u32::from(u16::from_be_bytes([prev, bytes[0]]));
            bytes = &bytes[1..];
        }
        let (chunks, rem) = bytes.as_chunks::<2>();
        for chunk in chunks {
            sum += u32::from(u16::from_be_bytes(*chunk));
        }
        if let Some(&last) = rem.first() {
            odd_carry = Some(last);
        }
    }
    if let Some(last) = odd_carry {
        sum += u32::from(last) << 8;
    }
    let csum = fold_checksum_finish(sum);
    tcp_hdr[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Verify an incoming IPv4 TCP segment checksum using the cached IPv4
/// pseudo-header base sum (`HotFastPathConn::pseudo_sum`, covering addresses +
/// protocol 6) and the exact TCP slice (`ip_total_len - ip_hdr_len` bytes —
/// callers MUST strip any Ethernet trailer padding first!).
#[inline]
pub fn verify_tcp_checksum_from_pseudo(pseudo_sum: u16, tcp_bytes: &[u8]) -> bool {
    let Ok(tcp_len) = u16::try_from(tcp_bytes.len()) else {
        return false;
    };
    if tcp_len < 20 {
        return false;
    }
    let sum = u32::from(pseudo_sum) + u32::from(tcp_len);
    let sum = fold_checksum_add(sum, tcp_bytes);
    fold_checksum_finish(sum) == 0
}

/// Returns `true` when `frame` is an Ethernet + IPv4 + TCP pure ACK carrying
/// zero payload bytes and no SYN/FIN/RST flags.
#[inline]
pub fn promoted_tcp_is_pure_ack(frame: &[u8]) -> bool {
    if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 {
        return false;
    }
    let ver_ihl = frame[14];
    if (ver_ihl >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || frame[23] != 6 {
        return false;
    }
    let ip_total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    if ip_total < ihl + 20 || 14 + ip_total > frame.len() {
        return false;
    }
    let tcp = &frame[14 + ihl..14 + ip_total];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() != tcp_hdr_len {
        return false;
    }
    (tcp[13] & 0x17) == 0x10
}

/// Returns `true` when `datagram` is an IPv4 + TCP pure ACK (`PacketLayer::Ip`)
/// carrying zero payload bytes and no SYN/FIN/RST flags.
#[inline]
pub fn promoted_ipv4_tcp_is_pure_ack(datagram: &[u8]) -> bool {
    if datagram.len() < 40 {
        return false;
    }
    let ver_ihl = datagram[0];
    if (ver_ihl >> 4) != 4 {
        return false;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || datagram[9] != 6 {
        return false;
    }
    let ip_total = usize::from(u16::from_be_bytes([datagram[2], datagram[3]]));
    if ip_total < ihl + 20 || ip_total != datagram.len() {
        return false;
    }
    let tcp = &datagram[ihl..ip_total];
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 20 || tcp.len() != tcp_hdr_len {
        return false;
    }
    (tcp[13] & 0x17) == 0x10
}

/// Extract `(peer_ipv4_be, wire_ports)` from a raw Ethernet + IPv4/TCP frame.
#[inline]
pub fn raw_eth_ipv4_tcp_demux_key(frame: &[u8]) -> Option<FastPathDemuxKey> {
    if frame.len() < 54 || frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    let ver_ihl = frame[14];
    if (ver_ihl >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || frame[23] != 6 || frame.len() < 14 + ihl + 4 {
        return None;
    }
    let peer_ipv4_be = u32::from_ne_bytes([frame[26], frame[27], frame[28], frame[29]]);
    let tcp = &frame[14 + ihl..];
    let wire_ports = u32::from_be_bytes([tcp[0], tcp[1], tcp[2], tcp[3]]).rotate_left(16);
    Some(FastPathDemuxKey {
        peer_ipv4_be,
        wire_ports,
    })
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
