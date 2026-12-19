//! Software TCP-layer GRO burst classifier for `ntcp-native`.
//!
//! Classifies optionless IPv4/TCP pure-`ACK` or `ACK|PSH` data segments
//! (20 B or 32 B aligned NOP+NOP+TS header) for zero-copy coalescing.

use std::net::Ipv4Addr;

/// Default maximum combined payload bytes per coalesced GRO run.
pub const GRO_MAX_RUN_BYTES: usize = 65_535;

const ALIGNED_TSOPT_PREFIX: [u8; 4] = [0x01, 0x01, 0x08, 0x0a];
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

/// Canonical flow identity shared by every segment in a coalesced GRO run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroFlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub traffic_class: u8,
    pub tcp_header_len: u8,
}

/// Validated metadata of one coalescable Ethernet/IPv4/TCP data segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroSegmentDesc {
    pub flow: GroFlowKey,
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
    pub psh: bool,
    pub ts_val: u32,
    pub ts_ecr: u32,
}

/// Parse a raw Ethernet frame into a coalescable [`GroSegmentDesc`], or `None`
/// if it must be processed individually.
#[inline]
pub fn parse_gro_candidate(frame: &[u8], local_mac: [u8; 6]) -> Option<GroSegmentDesc> {
    let (eth, ip) = frame.split_first_chunk::<14>()?;
    if eth[..6] != local_mac || eth[12..14] != [0x08, 0x00] {
        return None;
    }
    let tcp_ip = ntcp_ip::PlainTcp::parse(ip)?;
    let tcp = tcp_ip.payload();
    if tcp.len() < 20 {
        return None;
    }
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    let payload_len = tcp.len().checked_sub(tcp_hdr_len)?;
    let flags = tcp[13];
    // RFC 9768 §3.3.4: reject segments with AE (byte 12 bit 0) or reserved bits set,
    // CWR/ECE flags, or IP-ECN CE codepoint so AccECN counters and flags are never merged.
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.3.4
    //# Current offload hardware ejects a segment from the coalescing process whenever the TCP-ECN flags change.
    if tcp_hdr_len < 20
        || payload_len == 0
        || (tcp[12] & 0x0f) != 0
        || (flags & !TCP_FLAG_PSH) != TCP_FLAG_ACK
        || (tcp_ip.traffic_class() & 3) == 3
    {
        return None;
    }
    let (ts_val, ts_ecr) = match tcp_hdr_len {
        20 => (0, 0),
        32 if tcp[20..24] == ALIGNED_TSOPT_PREFIX => (
            u32::from_be_bytes([tcp[24], tcp[25], tcp[26], tcp[27]]),
            u32::from_be_bytes([tcp[28], tcp[29], tcp[30], tcp[31]]),
        ),
        _ => return None,
    };
    let (src_ip, dst_ip) = tcp_ip.addresses();
    Some(GroSegmentDesc {
        flow: GroFlowKey {
            src_ip,
            dst_ip,
            src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
            traffic_class: tcp_ip.traffic_class(),
            tcp_header_len: tcp_hdr_len as u8,
        },
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        payload_offset: (14 + 20 + tcp_hdr_len) as u16,
        payload_len: payload_len as u16,
        psh: (flags & TCP_FLAG_PSH) != 0,
        ts_val,
        ts_ecr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    fn make_ipv4_tcp_frame(traffic_class: u8, byte12: u8, flags: u8, with_ts: bool, payload_len: usize) -> Vec<u8> {
        let tcp_hdr_len = if with_ts { 32 } else { 20 };
        let ip_len = 20 + tcp_hdr_len + payload_len;
        let mut frame = vec![0u8; 14 + ip_len];
        frame[..6].copy_from_slice(&LOCAL_MAC);
        frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        // IPv4 header
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[1] = traffic_class;
        ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 1]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let csum = ntcp_ip_common::checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        // TCP header
        let tcp = &mut frame[34..34 + tcp_hdr_len];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&8080u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&2000u32.to_be_bytes());
        tcp[12] = byte12;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        if with_ts {
            tcp[20..24].copy_from_slice(&ALIGNED_TSOPT_PREFIX);
            tcp[24..28].copy_from_slice(&123u32.to_be_bytes());
            tcp[28..32].copy_from_slice(&456u32.to_be_bytes());
        }
        frame
    }

    #[test]
    //= https://www.rfc-editor.org/rfc/rfc9768#section-3.3.4
    //= type=test
    //# Current offload hardware ejects a segment from the coalescing process whenever the TCP-ECN flags change.
    fn gro_rejects_ae_reserved_ecn_flags_and_ce() {
        // Normal ACK / ACK|PSH with Not-ECT, ECT(1), ECT(0) are accepted (20B and 32B TS).
        for with_ts in [false, true] {
            let hdr_nibble = if with_ts { 0x80 } else { 0x50 };
            for tc in [0x00u8, 0x01, 0x02, 0x28 | 0x02] {
                for flags in [TCP_FLAG_ACK, TCP_FLAG_ACK | TCP_FLAG_PSH] {
                    let f = make_ipv4_tcp_frame(tc, hdr_nibble, flags, with_ts, 100);
                    let desc = parse_gro_candidate(&f, LOCAL_MAC).expect("expected coalescable");
                    assert_eq!(desc.flow.traffic_class, tc);
                    assert_eq!(desc.psh, (flags & TCP_FLAG_PSH) != 0);
                }
            }
            // Reject AE bit (0x01) and reserved bits (0x02, 0x04, 0x08) in TCP byte 12.
            for low in [0x01u8, 0x02, 0x04, 0x08, 0x0f] {
                let f = make_ipv4_tcp_frame(0x02, hdr_nibble | low, TCP_FLAG_ACK, with_ts, 100);
                assert_eq!(parse_gro_candidate(&f, LOCAL_MAC), None, "low={low:#x} must not coalesce");
            }
            // Reject ECE (0x40) and CWR (0x80) flags.
            for extra in [0x40u8, 0x80, 0xc0] {
                let f = make_ipv4_tcp_frame(0x02, hdr_nibble, TCP_FLAG_ACK | extra, with_ts, 100);
                assert_eq!(parse_gro_candidate(&f, LOCAL_MAC), None, "flags extra={extra:#x} must not coalesce");
            }
            // Reject IP-ECN CE (0b11).
            let ce = make_ipv4_tcp_frame(0x03, hdr_nibble, TCP_FLAG_ACK, with_ts, 100);
            assert_eq!(parse_gro_candidate(&ce, LOCAL_MAC), None, "CE must not coalesce");
        }
    }
}
