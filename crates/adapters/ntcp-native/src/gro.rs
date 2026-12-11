//! Software TCP-layer GRO burst classifier for `ntcp-native`.
//!
//! Groups consecutive same-flow, coalescable Ethernet/IPv4/TCP segments within
//! one RX burst (`<= RX_BURST_MAX`) while respecting RFC / Linux `tcp_gro_receive`
//! flush boundaries:
//! - Optionless IPv4 (`ihl == 5`, unfragmented) matching `local_mac`,
//! - Pure `ACK` (`0x10`) or `ACK | PSH` (`0x18`) carrying nonzero TCP payload
//!   (`SYN`/`FIN`/`RST`/`URG`/`ECE`/`CWR` always flush / stay singleton),
//! - Identical 4-tuple, `traffic_class` (DSCP + ECN), `ack`, `window`, and
//!   TCP header layout (either 20 B optionless or 32 B aligned NOP+NOP+TS with
//!   identical `ts_val` / `ts_ecr`),
//! - Strictly contiguous `seq == expected_next_seq`,
//! - `PSH` flushes the run *after* appending that segment so message boundaries
//!   are never delayed.
//!
//! Zero heap allocation; feeds `Host::admit_plain_tcp` +
//! `Endpoint::input_batch` (`BatchSegment`) directly over zero-copy `RxFrame`s.

use std::net::Ipv4Addr;

/// Default maximum combined payload bytes per coalesced GRO run (fits in one
/// IPv4 datagram / Linux `GRO_LEGACY_MAX_SIZE`).
pub const GRO_MAX_RUN_BYTES: usize = 65_535;

/// Aligned 12-byte NOP+NOP+Timestamp TCP option prefix (`0x01, 0x01, 0x08, 0x0a`).
const ALIGNED_TSOPT_PREFIX: [u8; 4] = [0x01, 0x01, 0x08, 0x0a];

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;
const TCP_FLAG_URG: u8 = 0x20;
const TCP_FLAG_ECE: u8 = 0x40;
const TCP_FLAG_CWR: u8 = 0x80;

const TCP_DISALLOWED_FLAGS: u8 =
    TCP_FLAG_FIN | TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_URG | TCP_FLAG_ECE | TCP_FLAG_CWR;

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

/// Parse one raw Ethernet frame into a coalescable [`GroSegmentDesc`], or
/// return `None` if it must be processed individually.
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
    if tcp_hdr_len < 20 || tcp_hdr_len > tcp.len() {
        return None;
    }
    let payload_len = tcp.len() - tcp_hdr_len;
    if payload_len == 0 {
        return None;
    }
    let flags = tcp[13];
    if (flags & TCP_FLAG_ACK) == 0 || (flags & TCP_DISALLOWED_FLAGS) != 0 {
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
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);
    Some(GroSegmentDesc {
        flow: GroFlowKey {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            traffic_class: tcp_ip.traffic_class(),
            tcp_header_len: tcp_hdr_len as u8,
        },
        seq,
        ack,
        window,
        payload_offset: (14 + 20 + tcp_hdr_len) as u16,
        payload_len: payload_len as u16,
        psh: (flags & TCP_FLAG_PSH) != 0,
        ts_val,
        ts_ecr,
    })
}
