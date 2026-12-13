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
    if tcp_hdr_len < 20 || payload_len == 0 || (flags & !TCP_FLAG_PSH) != TCP_FLAG_ACK {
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
