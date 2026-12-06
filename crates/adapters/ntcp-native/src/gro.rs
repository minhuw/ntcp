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
//! Zero heap allocation; ready to feed Phase 2 `Host::admit_plain_tcp` +
//! `Endpoint::input_batch` (`BatchSegment`) directly over zero-copy `RxFrame`s.

use ntcp_io::RX_BURST_MAX;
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

/// Canonical flow identity shared by every segment in a [`GroItem::Run`].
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

/// One classified unit within a burst of `0..N` packets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroItem {
    /// Two or more consecutive, contiguous, same-flow segments (`slots[start..start+count]`).
    Run {
        start: u8,
        count: u8,
        flow: GroFlowKey,
        first_seq: u32,
        total_payload_bytes: u32,
        flushed_by_psh: bool,
    },
    /// A single non-coalescable packet (non-TCP, control flag, pure ACK, OOO,
    /// unusual TCP options, or isolated data segment).
    Single { index: u8 },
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

/// Classify a burst of raw Ethernet frames (`Option<&[u8]>`, where `None`
/// marks a deferred/scatter/LRO slot) into contiguous [`GroItem`] runs and
/// singletons without allocating.
///
/// Writes classified items into `out` (which must have length `>= frames.len()`)
/// and returns the number of items emitted. Preserves strict arrival order.
pub fn classify_gro_burst(
    frames: &[Option<&[u8]>],
    local_mac: [u8; 6],
    max_run_bytes: usize,
    out: &mut [GroItem],
) -> usize {
    let count = frames.len().min(RX_BURST_MAX).min(out.len());
    let cap_bytes = max_run_bytes.min(GRO_MAX_RUN_BYTES) as u32;
    let mut emitted = 0usize;

    // Active run state (if any).
    let mut run_active = false;
    let mut run_start: u8 = 0;
    let mut run_len: u8 = 0;
    let mut run_flow = GroFlowKey {
        src_ip: Ipv4Addr::UNSPECIFIED,
        dst_ip: Ipv4Addr::UNSPECIFIED,
        src_port: 0,
        dst_port: 0,
        traffic_class: 0,
        tcp_header_len: 0,
    };
    let mut run_first_seq: u32 = 0;
    let mut run_next_seq: u32 = 0;
    let mut run_ack: u32 = 0;
    let mut run_window: u16 = 0;
    let mut run_ts_val: u32 = 0;
    let mut run_ts_ecr: u32 = 0;
    let mut run_bytes: u32 = 0;

    let flush = |active: &mut bool,
                 start: u8,
                 len: u8,
                 flow: GroFlowKey,
                 first_seq: u32,
                 bytes: u32,
                 by_psh: bool,
                 emitted: &mut usize,
                 out: &mut [GroItem]| {
        if !*active {
            return;
        }
        *active = false;
        if len >= 2 {
            out[*emitted] = GroItem::Run {
                start,
                count: len,
                flow,
                first_seq,
                total_payload_bytes: bytes,
                flushed_by_psh: by_psh,
            };
        } else {
            out[*emitted] = GroItem::Single { index: start };
        }
        *emitted += 1;
    };

    for (idx, maybe_frame) in frames[..count].iter().enumerate() {
        let Some(seg) = maybe_frame.and_then(|f| parse_gro_candidate(f, local_mac)) else {
            flush(
                &mut run_active,
                run_start,
                run_len,
                run_flow,
                run_first_seq,
                run_bytes,
                false,
                &mut emitted,
                out,
            );
            out[emitted] = GroItem::Single { index: idx as u8 };
            emitted += 1;
            continue;
        };

        let seg_bytes = u32::from(seg.payload_len);
        let extends = run_active
            && seg.flow == run_flow
            && seg.seq == run_next_seq
            && seg.ack == run_ack
            && seg.window == run_window
            && seg.ts_val == run_ts_val
            && seg.ts_ecr == run_ts_ecr
            && run_bytes.saturating_add(seg_bytes) <= cap_bytes;

        if extends {
            run_len += 1;
            run_next_seq = run_next_seq.wrapping_add(seg_bytes);
            run_bytes += seg_bytes;
            if seg.psh {
                flush(
                    &mut run_active,
                    run_start,
                    run_len,
                    run_flow,
                    run_first_seq,
                    run_bytes,
                    true,
                    &mut emitted,
                    out,
                );
            }
            continue;
        }

        flush(
            &mut run_active,
            run_start,
            run_len,
            run_flow,
            run_first_seq,
            run_bytes,
            false,
            &mut emitted,
            out,
        );

        if seg.psh {
            // A standalone PSH-terminated segment flushes immediately as Single.
            out[emitted] = GroItem::Single { index: idx as u8 };
            emitted += 1;
        } else {
            run_active = true;
            run_start = idx as u8;
            run_len = 1;
            run_flow = seg.flow;
            run_first_seq = seg.seq;
            run_next_seq = seg.seq.wrapping_add(seg_bytes);
            run_ack = seg.ack;
            run_window = seg.window;
            run_ts_val = seg.ts_val;
            run_ts_ecr = seg.ts_ecr;
            run_bytes = seg_bytes;
        }
    }

    flush(
        &mut run_active,
        run_start,
        run_len,
        run_flow,
        run_first_seq,
        run_bytes,
        false,
        &mut emitted,
        out,
    );
    emitted
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

    fn build_tcp_frame(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        ts: Option<(u32, u32)>,
        traffic_class: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        let tcp_hdr_len = if ts.is_some() { 32 } else { 20 };
        let ip_total = 20 + tcp_hdr_len + payload_len;
        let mut buf = vec![0u8; 14 + ip_total];
        buf[0..6].copy_from_slice(&LOCAL_MAC);
        buf[6..12].copy_from_slice(&PEER_MAC);
        buf[12..14].copy_from_slice(&[0x08, 0x00]);
        // IPv4 header
        buf[14] = 0x45;
        buf[15] = traffic_class;
        buf[16..18].copy_from_slice(&(ip_total as u16).to_be_bytes());
        buf[20..22].copy_from_slice(&[0x40, 0x00]); // DF
        buf[22] = 64;
        buf[23] = 6;
        buf[26..30].copy_from_slice(&src_ip.octets());
        buf[30..34].copy_from_slice(&dst_ip.octets());
        // IPv4 header checksum
        let mut sum = 0u32;
        for chunk in buf[14..34].chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        buf[24..26].copy_from_slice(&csum.to_be_bytes());
        // TCP header
        let t = &mut buf[34..];
        t[0..2].copy_from_slice(&src_port.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = ((tcp_hdr_len / 4) as u8) << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&window.to_be_bytes());
        if let Some((ts_val, ts_ecr)) = ts {
            t[20..24].copy_from_slice(&ALIGNED_TSOPT_PREFIX);
            t[24..28].copy_from_slice(&ts_val.to_be_bytes());
            t[28..32].copy_from_slice(&ts_ecr.to_be_bytes());
        }
        buf
    }

    #[test]
    fn coalesces_contiguous_run_and_flushes_on_psh_ooo_ecn_and_flow_change() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(10, 0, 0, 1);
        let ts = Some((1000, 900));

        // 0..3: 3 contiguous segments, #2 carries PSH -> Run(0, 3, flushed_by_psh=true)
        let f0 = build_tcp_frame(src, dst, 40000, 8080, 1000, 500, TCP_FLAG_ACK, 4096, ts, 0, 1448);
        let f1 = build_tcp_frame(src, dst, 40000, 8080, 2448, 500, TCP_FLAG_ACK, 4096, ts, 0, 1448);
        let f2 = build_tcp_frame(
            src,
            dst,
            40000,
            8080,
            3896,
            500,
            TCP_FLAG_ACK | TCP_FLAG_PSH,
            4096,
            ts,
            0,
            500,
        );
        // 3: pure ACK -> Single(3)
        let f3 = build_tcp_frame(src, dst, 40000, 8080, 4396, 500, TCP_FLAG_ACK, 4096, ts, 0, 0);
        // 4..6: 2 contiguous segments, then #6 has a sequence gap (OOO) -> Run(4, 2) + Single(6)
        let f4 = build_tcp_frame(src, dst, 40001, 8080, 100, 10, TCP_FLAG_ACK, 2048, None, 0, 1000);
        let f5 = build_tcp_frame(src, dst, 40001, 8080, 1100, 10, TCP_FLAG_ACK, 2048, None, 0, 1000);
        let f6 = build_tcp_frame(src, dst, 40001, 8080, 3000, 10, TCP_FLAG_ACK, 2048, None, 0, 1000);
        // 7: ECN CE change on same flow -> Single(7)
        let f7 = build_tcp_frame(src, dst, 40001, 8080, 4000, 10, TCP_FLAG_ACK, 2048, None, 0x03, 1000);
        // 8: FIN flag -> Single(8)
        let f8 = build_tcp_frame(
            src,
            dst,
            40001,
            8080,
            5000,
            10,
            TCP_FLAG_ACK | TCP_FLAG_FIN,
            2048,
            None,
            0x03,
            100,
        );

        let frames: [Option<&[u8]>; 9] = [
            Some(&f0),
            Some(&f1),
            Some(&f2),
            Some(&f3),
            Some(&f4),
            Some(&f5),
            Some(&f6),
            Some(&f7),
            Some(&f8),
        ];
        let mut items = [GroItem::Single { index: 0 }; 9];
        let n = classify_gro_burst(&frames, LOCAL_MAC, GRO_MAX_RUN_BYTES, &mut items);
        assert_eq!(n, 6);
        assert_eq!(
            items[0],
            GroItem::Run {
                start: 0,
                count: 3,
                flow: GroFlowKey {
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 40000,
                    dst_port: 8080,
                    traffic_class: 0,
                    tcp_header_len: 32,
                },
                first_seq: 1000,
                total_payload_bytes: 1448 + 1448 + 500,
                flushed_by_psh: true,
            }
        );
        assert_eq!(items[1], GroItem::Single { index: 3 });
        assert_eq!(
            items[2],
            GroItem::Run {
                start: 4,
                count: 2,
                flow: GroFlowKey {
                    src_ip: src,
                    dst_ip: dst,
                    src_port: 40001,
                    dst_port: 8080,
                    traffic_class: 0,
                    tcp_header_len: 20,
                },
                first_seq: 100,
                total_payload_bytes: 2000,
                flushed_by_psh: false,
            }
        );
        assert_eq!(items[3], GroItem::Single { index: 6 });
        assert_eq!(items[4], GroItem::Single { index: 7 });
        assert_eq!(items[5], GroItem::Single { index: 8 });
    }

    #[test]
    fn respects_max_run_bytes_and_deferred_none_slots() {
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(10, 0, 0, 1);
        let f0 = build_tcp_frame(src, dst, 50000, 80, 10, 1, TCP_FLAG_ACK, 8192, None, 0, 1000);
        let f1 = build_tcp_frame(src, dst, 50000, 80, 1010, 1, TCP_FLAG_ACK, 8192, None, 0, 1000);
        let f2 = build_tcp_frame(src, dst, 50000, 80, 2010, 1, TCP_FLAG_ACK, 8192, None, 0, 1000);
        let frames: [Option<&[u8]>; 4] = [Some(&f0), Some(&f1), Some(&f2), None];
        let mut items = [GroItem::Single { index: 0 }; 4];
        // Cap at 2000 B -> splits into Run(0, 2) + Single(2) + Single(3).
        let n = classify_gro_burst(&frames, LOCAL_MAC, 2000, &mut items);
        assert_eq!(n, 3);
        assert!(matches!(
            items[0],
            GroItem::Run {
                start: 0,
                count: 2,
                total_payload_bytes: 2000,
                flushed_by_psh: false,
                ..
            }
        ));
        assert_eq!(items[1], GroItem::Single { index: 2 });
        assert_eq!(items[2], GroItem::Single { index: 3 });
    }
}
