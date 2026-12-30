use crate::common::{checksum, ethertype};
use ntcp_io::PacketLayer;
use ntcp_native::{CloseReason, FastPathStats, Network};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

// TCP 32-bit modular sequence comparisons (RFC 793 / RFC 7323).
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}
#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}
#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

pub fn pseudo_checksum_check(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> u16 {
    let buf = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => [
            &s.octets()[..],
            &d.octets(),
            &[0, proto],
            &(payload.len() as u16).to_be_bytes(),
            payload,
        ]
        .concat(),
        (IpAddr::V6(s), IpAddr::V6(d)) => [
            &s.octets()[..],
            &d.octets(),
            &(payload.len() as u32).to_be_bytes(),
            &[0, 0, 0, proto],
            payload,
        ]
        .concat(),
        _ => panic!("mismatched IP families in pseudo-header"),
    };
    checksum(&buf)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParsedTcpOptions {
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_permitted: bool,
    pub sack_blocks: Vec<(u32, u32)>,
    pub timestamps: Option<(u32, u32)>,
    pub fast_open: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct ParsedTcp {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ip_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: ParsedTcpOptions,
    pub payload: Vec<u8>,
}

impl ParsedTcp {
    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }

    pub fn seq_end(&self) -> u32 {
        self.seq.wrapping_add(self.payload.len() as u32)
    }

    pub fn has_flag(&self, f: u8) -> bool {
        (self.flags & f) != 0
    }
}

/// Validates and parses an L2+L3 or L3 post-segmentation wire frame.
/// Returns `Ok(Some(ParsedTcp))` for TCP, `Ok(None)` for valid ARP/ICMP/non-TCP,
/// or `Err(reason)` on any L2/IP/ICMP/TCP framing, checksum, or option violation.
pub fn parse_and_validate_wire_frame(
    frame: &[u8],
    layer: PacketLayer,
) -> Result<Option<ParsedTcp>, String> {
    let ip = match layer {
        PacketLayer::Ethernet => {
            if frame.len() < 14 {
                return Err(format!("truncated Ethernet frame: len={}", frame.len()));
            }
            let et = ethertype(frame);
            match et {
                0x0806 => {
                    if frame.len() < 42 {
                        return Err(format!("truncated ARP frame: len={}", frame.len()));
                    }
                    return Ok(None);
                }
                0x0800 | 0x86dd => &frame[14..],
                other => {
                    return Err(format!("unexpected EtherType 0x{other:04x}"));
                }
            }
        }
        PacketLayer::Ip => frame,
    };

    if ip.is_empty() {
        return Err("empty IP packet".into());
    }
    let version = ip[0] >> 4;
    let (src_ip, dst_ip, ip_hdr_len, ip_total_len, proto, is_fragment) = match version {
        4 => {
            if ip.len() < 20 {
                return Err(format!("truncated IPv4 header: len={}", ip.len()));
            }
            let ihl = usize::from(ip[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip.len() {
                return Err(format!("invalid IPv4 IHL={ihl} (len={})", ip.len()));
            }
            let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            if total_len < ihl || total_len > ip.len() {
                return Err(format!(
                    "invalid IPv4 total_len={total_len} (ihl={ihl}, buf_len={})",
                    ip.len()
                ));
            }
            if checksum(&ip[..ihl]) != 0 {
                return Err(format!(
                    "bad IPv4 header checksum (computed residual=0x{:04x})",
                    checksum(&ip[..ihl])
                ));
            }
            let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0;
            let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
            (src, dst, ihl, total_len, ip[9], frag)
        }
        6 => {
            if ip.len() < 40 {
                return Err(format!("truncated IPv6 header: len={}", ip.len()));
            }
            let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            let total_len = 40 + payload_len;
            if total_len > ip.len() {
                return Err(format!(
                    "truncated IPv6 packet: total_len={total_len} > buf_len={}",
                    ip.len()
                ));
            }
            let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap()));
            let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap()));
            (src, dst, 40, total_len, ip[6], ip[6] == 44)
        }
        other => return Err(format!("invalid IP version {other}")),
    };

    let l4 = &ip[ip_hdr_len..ip_total_len];
    if is_fragment {
        return Ok(None);
    }

    match proto {
        1 => {
            if l4.len() < 8 {
                return Err(format!("truncated ICMPv4 packet: len={}", l4.len()));
            }
            if checksum(l4) != 0 {
                return Err("bad ICMPv4 checksum".into());
            }
            Ok(None)
        }
        58 => {
            if l4.len() < 8 {
                return Err(format!("truncated ICMPv6 packet: len={}", l4.len()));
            }
            if pseudo_checksum_check(src_ip, dst_ip, 58, l4) != 0 {
                return Err("bad ICMPv6 checksum".into());
            }
            Ok(None)
        }
        6 => {
            if l4.len() < 20 {
                return Err(format!("truncated TCP header: len={}", l4.len()));
            }
            let data_off = usize::from(l4[12] >> 4) * 4;
            if data_off < 20 || data_off > l4.len() {
                return Err(format!(
                    "invalid TCP data offset {data_off} (tcp_len={})",
                    l4.len()
                ));
            }
            let tcp_csum = pseudo_checksum_check(src_ip, dst_ip, 6, l4);
            if tcp_csum != 0 {
                return Err(format!("bad TCP checksum (residual=0x{tcp_csum:04x})"));
            }
            let options = parse_tcp_options(&l4[20..data_off])?;
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq = u32::from_be_bytes(l4[4..8].try_into().unwrap());
            let ack = u32::from_be_bytes(l4[8..12].try_into().unwrap());
            let flags = l4[13];
            let window = u16::from_be_bytes([l4[14], l4[15]]);
            let payload = l4[data_off..].to_vec();
            Ok(Some(ParsedTcp {
                src_ip,
                dst_ip,
                ip_len: ip_total_len,
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                window,
                options,
                payload,
            }))
        }
        _ => Ok(None),
    }
}

fn parse_tcp_options(opts: &[u8]) -> Result<ParsedTcpOptions, String> {
    let mut parsed = ParsedTcpOptions::default();
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= opts.len() {
                    return Err(format!("truncated TCP option kind={kind} at offset {i}"));
                }
                let len = usize::from(opts[i + 1]);
                if len < 2 || i + len > opts.len() {
                    return Err(format!(
                        "invalid TCP option kind={kind} len={len} at offset {i} (opts_len={})",
                        opts.len()
                    ));
                }
                let body = &opts[i + 2..i + len];
                match kind {
                    2 => {
                        if len != 4 {
                            return Err(format!("invalid MSS option len={len}"));
                        }
                        parsed.mss = Some(u16::from_be_bytes([body[0], body[1]]));
                    }
                    3 => {
                        if len != 3 {
                            return Err(format!("invalid WScale option len={len}"));
                        }
                        if body[0] > 14 {
                            return Err(format!("WScale shift {} > 14", body[0]));
                        }
                        parsed.wscale = Some(body[0]);
                    }
                    4 => {
                        if len != 2 {
                            return Err(format!("invalid SACK-Permitted option len={len}"));
                        }
                        parsed.sack_permitted = true;
                    }
                    5 => {
                        if body.is_empty() || !body.len().is_multiple_of(8) || body.len() > 32 {
                            return Err(format!("invalid SACK option len={len}"));
                        }
                        for chunk in body.as_chunks::<8>().0 {
                            let l = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                            let r = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                            parsed.sack_blocks.push((l, r));
                        }
                    }
                    8 => {
                        if len != 10 {
                            return Err(format!("invalid Timestamps option len={len}"));
                        }
                        let tsval = u32::from_be_bytes(body[0..4].try_into().unwrap());
                        let tsecr = u32::from_be_bytes(body[4..8].try_into().unwrap());
                        parsed.timestamps = Some((tsval, tsecr));
                    }
                    34 => {
                        if !(2..=18).contains(&len) || (len - 2) % 2 != 0 {
                            return Err(format!("invalid TFO option len={len}"));
                        }
                        parsed.fast_open = Some(body.to_vec());
                    }
                    _ => {}
                }
                i += len;
            }
        }
    }
    Ok(parsed)
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowDirKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

impl FlowDirKey {
    fn from_tcp(t: &ParsedTcp) -> Self {
        Self {
            src_ip: t.src_ip,
            src_port: t.src_port,
            dst_ip: t.dst_ip,
            dst_port: t.dst_port,
        }
    }

    fn reverse(self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct DirState {
    seen_syn: bool,
    syn_wscale: Option<u8>,
    peer_wscale: Option<u8>,
    wscale_active: bool,
    sack_permitted_sent: bool,
    sack_permitted_peer: bool,
    peer_mss: Option<u16>,
    /// Highest sequence number emitted so far in this direction (tracks new vs retransmitted/in-flight).
    max_snd_nxt: u32,
    has_snd_nxt: bool,
    /// Peer's advertised window as actually delivered to this sender (RFC 9293 wl1/wl2 tracking).
    peer_ack: u32,
    peer_wnd: u32,
    peer_right_edge: u32,
    peer_wnd_known: bool,
    wl1: u32,
    wl2: u32,
    wl_init: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WireStats {
    pub frames_checked: u64,
    pub tcp_segments_checked: u64,
    pub data_segments: u64,
    pub retransmissions: u64,
    pub sack_segments: u64,
    pub dsack_segments: u64,
    pub zero_window_ads: u64,
    pub zwp_probes: u64,
    pub pmtud_probes: u64,
    pub window_reopens: u64,
}

/// Exact RFC-compliant wire checker inspecting post-segmentation frames.
pub struct WireChecker {
    layer: PacketLayer,
    effective_pmtu: usize,
    authorized_pmtud_ceiling: Option<usize>,
    dirs: HashMap<FlowDirKey, DirState>,
    pub stats: WireStats,
}

impl WireChecker {
    pub fn new(layer: PacketLayer, effective_pmtu: usize) -> Self {
        Self {
            layer,
            effective_pmtu,
            authorized_pmtud_ceiling: None,
            dirs: HashMap::new(),
            stats: WireStats::default(),
        }
    }

    pub fn set_authorized_pmtud_ceiling(&mut self, ceiling: Option<usize>) {
        self.authorized_pmtud_ceiling = ceiling;
    }

    /// Validate a post-segmentation wire frame at transmission time.
    pub fn on_transmit(&mut self, frame: &[u8]) -> Result<Option<ParsedTcp>, String> {
        self.stats.frames_checked += 1;
        let Some(tcp) = parse_and_validate_wire_frame(frame, self.layer)? else {
            return Ok(None);
        };
        self.stats.tcp_segments_checked += 1;
        let key = FlowDirKey::from_tcp(&tcp);
        let rev = key.reverse();

        if tcp.has_flag(RST) {
            // Validated L2/L3/L4 header & checksum; RST clears direction state.
            self.dirs.remove(&key);
            return Ok(Some(tcp));
        }

        // 1. Validate PMTU & MSS on post-segmentation wire frame.
        if tcp.ip_len > self.effective_pmtu {
            if let Some(ceiling) = self.authorized_pmtud_ceiling {
                if tcp.ip_len > ceiling {
                    return Err(format!(
                        "PMTUD probe ip_len={} exceeds authorized ceiling={ceiling}",
                        tcp.ip_len
                    ));
                }
                self.stats.pmtud_probes += 1;
            } else {
                return Err(format!(
                    "post-segmentation ip_len={} exceeds effective_pmtu={}",
                    tcp.ip_len, self.effective_pmtu
                ));
            }
        }

        // Record SYN/SYN-ACK capabilities before checking payload/window.
        let peer_sack_ok = self.dirs.get(&rev).is_some_and(|d| d.sack_permitted_sent);
        let peer_mss = self.dirs.get(&key).and_then(|d| d.peer_mss);
        if tcp.payload_len() > 0
            && !tcp.has_flag(SYN)
            && let Some(pmss) = peer_mss
        {
            let effective_max = usize::from(pmss);
            if tcp.payload_len() > effective_max {
                return Err(format!(
                    "TCP payload_len={} exceeds peer advertised MSS={effective_max}",
                    tcp.payload_len()
                ));
            }
        }

        // 2. Validate SACK / D-SACK blocks (RFC 2018 §4 priority-ordered + RFC 2883 D-SACK).
        if !tcp.options.sack_blocks.is_empty() {
            if !tcp.has_flag(ACK) {
                return Err("SACK option present without ACK flag".into());
            }
            let dir_sack = self
                .dirs
                .get(&key)
                .is_some_and(|d| d.sack_permitted_sent || d.sack_permitted_peer)
                || peer_sack_ok;
            if !dir_sack {
                return Err("SACK option emitted without SACK-Permitted negotiation".into());
            }
            let is_dsack = validate_sack_and_dsack(tcp.ack, &tcp.options.sack_blocks)?;
            self.stats.sack_segments += 1;
            if is_dsack {
                self.stats.dsack_segments += 1;
            }
        }

        // 3. Validate send-window boundary: distinguish new data from already-in-flight / retransmitted data
        //    and permit legal 1-byte ZWP / keepalive probes.
        let dir = self.dirs.entry(key).or_default();
        if tcp.has_flag(SYN) {
            dir.seen_syn = true;
            dir.syn_wscale = tcp.options.wscale;
            dir.sack_permitted_sent |= tcp.options.sack_permitted;
            let syn_end = tcp
                .seq
                .wrapping_add(1)
                .wrapping_add(tcp.payload_len() as u32);
            if !dir.has_snd_nxt || seq_gt(syn_end, dir.max_snd_nxt) {
                dir.max_snd_nxt = syn_end;
                dir.has_snd_nxt = true;
            }
        } else if tcp.payload_len() == 0
            && !tcp.has_flag(FIN)
            && tcp.has_flag(ACK)
            && dir.peer_wnd_known
            && (dir.peer_wnd == 0 || seq_le(dir.peer_right_edge, dir.peer_ack))
            && tcp.seq == dir.peer_ack.wrapping_sub(1)
        {
            // Linux / RFC 9293 §3.8.6.1 0-byte zero-window probe (`seq = SND.UNA - 1`).
            self.stats.zwp_probes += 1;
        } else if tcp.payload_len() > 0 {
            self.stats.data_segments += 1;
            let seg_end = tcp.seq_end();
            let sends_new_data = !dir.has_snd_nxt || seq_gt(seg_end, dir.max_snd_nxt);
            let is_legal_zwp = dir.peer_wnd_known
                && tcp.payload_len() == 1
                && (dir.peer_wnd == 0 || seq_le(dir.peer_right_edge, dir.peer_ack))
                && (tcp.seq == dir.peer_ack || tcp.seq == dir.peer_right_edge);
            if !sends_new_data {
                // Retransmission, already-in-flight range (e.g. after peer rwnd shrink),
                // post-shrink 1-byte ZWP, or keepalive.
                if is_legal_zwp {
                    self.stats.zwp_probes += 1;
                } else {
                    self.stats.retransmissions += 1;
                }
            } else {
                if dir.peer_wnd_known && seq_gt(seg_end, dir.peer_right_edge) {
                    if is_legal_zwp {
                        self.stats.zwp_probes += 1;
                    } else {
                        return Err(format!(
                            "new data [{}, {}) (len={}) exceeds peer rwnd right edge {} (peer_ack={}, peer_wnd={}, max_snd_nxt={})",
                            tcp.seq,
                            seg_end,
                            tcp.payload_len(),
                            dir.peer_right_edge,
                            dir.peer_ack,
                            dir.peer_wnd,
                            dir.max_snd_nxt
                        ));
                    }
                }
                dir.max_snd_nxt = seg_end;
                dir.has_snd_nxt = true;
            }
        }

        if tcp.has_flag(FIN) {
            let fin_end = tcp.seq_end().wrapping_add(1);
            if !dir.has_snd_nxt || seq_gt(fin_end, dir.max_snd_nxt) {
                dir.max_snd_nxt = fin_end;
                dir.has_snd_nxt = true;
            }
        }

        // Track peer zero-window advertisements and reopens emitted by this side.
        if !tcp.has_flag(SYN) && tcp.has_flag(ACK) && tcp.window == 0 {
            self.stats.zero_window_ads += 1;
        }

        Ok(Some(tcp))
    }

    /// Notify checker that a wire frame was delivered to its receiver so the receiver's
    /// known peer window / MSS / WScale / SACK state reflects exact delivered observations.
    pub fn on_delivered(&mut self, frame: &[u8]) {
        let Ok(Some(tcp)) = parse_and_validate_wire_frame(frame, self.layer) else {
            return;
        };
        if tcp.has_flag(RST) {
            return;
        }
        // `tcp` arrived AT `dst` FROM `src`: update `dst -> src`'s view of its peer (`src`).
        let recv_tx_key = FlowDirKey::from_tcp(&tcp).reverse();
        let dir = self.dirs.entry(recv_tx_key).or_default();

        if tcp.has_flag(SYN) {
            dir.peer_mss = tcp.options.mss;
            dir.peer_wscale = tcp.options.wscale;
            dir.sack_permitted_peer |= tcp.options.sack_permitted;
            if dir.syn_wscale.is_some() && dir.peer_wscale.is_some() {
                dir.wscale_active = true;
            }
            // RFC 7323 §2.2: SYN / SYN-ACK window field is NEVER scaled.
            let raw_wnd = u32::from(tcp.window);
            if tcp.has_flag(ACK) {
                dir.peer_ack = tcp.ack;
                dir.peer_wnd = raw_wnd;
                dir.peer_right_edge = tcp.ack.wrapping_add(raw_wnd);
                dir.peer_wnd_known = true;
                dir.wl1 = tcp.seq;
                dir.wl2 = tcp.ack;
                dir.wl_init = true;
            } else {
                // Passive side learned client's initial window on SYN (e.g. TFO early response).
                dir.peer_wnd = raw_wnd;
                dir.wl1 = tcp.seq;
            }
            return;
        }

        // Complete WScale negotiation check on reverse side as well.
        if !dir.wscale_active && dir.syn_wscale.is_some() && dir.peer_wscale.is_some() {
            dir.wscale_active = true;
        }

        if tcp.has_flag(ACK) {
            let shift = if dir.wscale_active {
                dir.peer_wscale.unwrap_or(0)
            } else {
                0
            };
            let scaled_wnd = u32::from(tcp.window) << shift;
            // A new ACK brings its window even on a segment that is sent again.
            let should_update = !dir.wl_init
                || seq_gt(tcp.ack, dir.peer_ack)
                || seq_gt(tcp.seq, dir.wl1)
                || (tcp.seq == dir.wl1
                    && (seq_gt(tcp.ack, dir.wl2)
                        || (tcp.ack == dir.wl2 && scaled_wnd >= dir.peer_wnd)));
            if should_update {
                let was_zero = dir.peer_wnd_known && dir.peer_wnd == 0;
                dir.peer_ack = tcp.ack;
                dir.peer_wnd = scaled_wnd;
                dir.peer_right_edge = tcp.ack.wrapping_add(scaled_wnd);
                dir.peer_wnd_known = true;
                dir.wl1 = tcp.seq;
                dir.wl2 = tcp.ack;
                dir.wl_init = true;
                if was_zero && scaled_wnd > 0 {
                    self.stats.window_reopens += 1;
                }
            }
        }
    }
}

/// Validates RFC 2018 §3/§4 SACK blocks (priority-ordered, NOT required to be seq-sorted,
/// 32-bit wrap-safe) and RFC 2883 D-SACK blocks. Returns `Ok(is_dsack)`.
pub fn validate_sack_and_dsack(cum_ack: u32, blocks: &[(u32, u32)]) -> Result<bool, String> {
    if blocks.is_empty() || blocks.len() > 4 {
        return Err(format!("invalid SACK block count: {}", blocks.len()));
    }
    for (idx, &(l, r)) in blocks.iter().enumerate() {
        if !seq_lt(l, r) {
            return Err(format!(
                "SACK block[{idx}] has invalid empty/inverted range [{l}, {r}) (cum_ack={cum_ack})"
            ));
        }
    }

    // Detect legal RFC 2883 D-SACK in block[0]:
    //  (a) below cum_ack: l0 < cum_ack && r0 <= cum_ack
    //  (b) contained in block[1] above cum_ack: l1 > cum_ack && l1 <= l0 && r0 <= r1
    let (is_dsack, ordinary) = {
        let (l0, r0) = blocks[0];
        if seq_lt(l0, cum_ack) {
            if !seq_le(r0, cum_ack) {
                return Err(format!(
                    "D-SACK block[0] [{l0}, {r0}) straddles cum_ack={cum_ack}"
                ));
            }
            (true, &blocks[1..])
        } else if blocks.len() >= 2
            && seq_ge(l0, cum_ack)
            && seq_gt(blocks[1].0, cum_ack)
            && seq_le(blocks[1].0, l0)
            && seq_le(r0, blocks[1].1)
        {
            (true, &blocks[1..])
        } else {
            (false, blocks)
        }
    };

    // Ordinary RFC 2018 §3/§4 blocks: strictly above cum_ack, pairwise isolated (non-overlapping
    // and non-adjacent), order-independent (priority order permitted!).
    for (i, &(li, ri)) in ordinary.iter().enumerate() {
        if !seq_gt(li, cum_ack) {
            return Err(format!(
                "ordinary SACK block[{i}] [{li}, {ri}) is not strictly above cum_ack={cum_ack} (all={blocks:?})"
            ));
        }
        if li.wrapping_sub(cum_ack) >= (1 << 30) || ri.wrapping_sub(cum_ack) >= (1 << 30) {
            return Err(format!(
                "ordinary SACK block[{i}] [{li}, {ri}) out of 32-bit half-window from cum_ack={cum_ack}"
            ));
        }
        for &(lj, rj) in ordinary.iter().skip(i + 1) {
            let isolated = seq_lt(ri, lj) || seq_lt(rj, li);
            if !isolated {
                return Err(format!(
                    "ordinary SACK blocks [{li}, {ri}) and [{lj}, {rj}) overlap or are adjacent (cum_ack={cum_ack}, all={blocks:?})"
                ));
            }
        }
    }

    Ok(is_dsack)
}

/// Exact byte-stream oracle supporting graceful close equality and abort/RST prefix + error attribution.
#[derive(Clone, Debug, Default)]
pub struct StreamOracle {
    pub accepted: Vec<u8>,
    pub delivered: Vec<u8>,
    pub saw_eof: bool,
    pub close_reason: Option<CloseReason>,
}

impl StreamOracle {
    pub fn on_accepted(&mut self, bytes: &[u8]) {
        self.accepted.extend_from_slice(bytes);
    }

    pub fn on_delivered(&mut self, bytes: &[u8]) -> Result<(), String> {
        let start = self.delivered.len();
        let end = start + bytes.len();
        if end > self.accepted.len() {
            return Err(format!(
                "StreamOracle overflow: delivered {end} bytes > accepted {} bytes",
                self.accepted.len()
            ));
        }
        if &self.accepted[start..end] != bytes {
            let mismatch = bytes
                .iter()
                .zip(&self.accepted[start..end])
                .position(|(a, b)| a != b)
                .unwrap_or(0);
            return Err(format!(
                "StreamOracle corruption at stream offset {}: got 0x{:02x}, expected 0x{:02x}",
                start + mismatch,
                bytes[mismatch],
                self.accepted[start + mismatch]
            ));
        }
        self.delivered.extend_from_slice(bytes);
        Ok(())
    }

    pub fn on_eof(&mut self) {
        self.saw_eof = true;
    }

    pub fn on_closed(&mut self, reason: Option<CloseReason>) {
        if self.close_reason.is_none() {
            self.close_reason = reason;
        }
    }

    pub fn assert_graceful_complete(&self) -> Result<(), String> {
        if self.delivered != self.accepted {
            return Err(format!(
                "StreamOracle graceful mismatch: delivered {} of {} bytes",
                self.delivered.len(),
                self.accepted.len()
            ));
        }
        if !self.saw_eof {
            return Err("StreamOracle graceful close did not observe EOF".into());
        }
        Ok(())
    }

    pub fn assert_aborted_prefix(&self, expected_reason: CloseReason) -> Result<(), String> {
        if self.delivered.len() > self.accepted.len()
            || self.delivered[..] != self.accepted[..self.delivered.len()]
        {
            return Err("StreamOracle abort did not preserve legal byte prefix".into());
        }
        if self.close_reason != Some(expected_reason) {
            return Err(format!(
                "StreamOracle abort close reason {:?} != expected {:?}",
                self.close_reason, expected_reason
            ));
        }
        Ok(())
    }
}

/// Resource validity + post-drain baseline oracle (no rigid universal pool-count formula).
pub struct ResourceOracle;

impl ResourceOracle {
    pub fn check_running<P: ntcp_io::PacketIo>(
        label: &str,
        net: &Network<P>,
        pool_check: Option<Result<(), String>>,
    ) -> Result<(), String> {
        if let Some(res) = pool_check {
            res.map_err(|e| format!("{label} frame pool validity: {e}"))?;
        }
        let c = net.stack_counters();
        if c.drops.total() != c.discarded {
            return Err(format!(
                "{label}: drops.total()={} != discarded={}",
                c.drops.total(),
                c.discarded
            ));
        }
        if c.tcp_checksum_errors != 0 || c.ip_header_errors != 0 {
            return Err(format!(
                "{label}: unexpected wire errors tcp_csum={} ip_hdr={}",
                c.tcp_checksum_errors, c.ip_header_errors
            ));
        }
        let fp: FastPathStats = net.fast_path_stats();
        let expected_grad = u64::from(fp.active_flows) + fp.total_exits();
        if fp.graduations != expected_grad {
            return Err(format!(
                "{label}: fast_path graduations={} != active_flows({}) + total_exits({})",
                fp.graduations,
                fp.active_flows,
                fp.total_exits()
            ));
        }
        Ok(())
    }

    pub fn check_post_drain<P: ntcp_io::PacketIo>(
        label: &str,
        net: &Network<P>,
        pool_baseline: Option<Result<(), String>>,
    ) -> Result<(), String> {
        Self::check_running(label, net, None)?;
        if let Some(res) = pool_baseline {
            res.map_err(|e| format!("{label} post-drain frame pool baseline: {e}"))?;
        }
        let c = net.stack_counters();
        if c.rx_frames_held != 0 {
            return Err(format!(
                "{label}: post-drain rx_frames_held={} (expected 0)",
                c.rx_frames_held
            ));
        }
        if c.retained_input != 0 {
            return Err(format!(
                "{label}: post-drain retained_input={} (expected 0)",
                c.retained_input
            ));
        }
        let fp = net.fast_path_stats();
        if fp.retx_ring_live != 0 || fp.chunk_retx_live != 0 || fp.sync_pending_flows != 0 {
            return Err(format!(
                "{label}: post-drain fast_path live retx={} chunk_retx={} sync_pending={}",
                fp.retx_ring_live, fp.chunk_retx_live, fp.sync_pending_flows
            ));
        }
        Ok(())
    }
}
