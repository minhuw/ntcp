use crate::common::{checksum, ipv4};
use crate::{
    scheduler::DiagnosticContext,
    sim_io::{SimIo, SimIoHandle},
    wire_oracle::{ParsedTcp, WireChecker, parse_and_validate_wire_frame, pseudo_checksum_check},
};
use ntcp::{Endpoint, IpMetadata};
use ntcp_io::PacketLayer;
use ntcp_native::{Network, WorkBudget};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr},
};

/// TCP option set for a scripted peer packet.
#[derive(Clone, Debug, Default)]
pub struct PeerTcpOptions {
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub sack_permitted: bool,
    pub sack_blocks: Vec<(u32, u32)>,
    pub timestamps: Option<(u32, u32)>,
    pub fast_open: Option<Vec<u8>>,
}

/// Wire TCP segment specification sent by `ScriptedPeer`.
#[derive(Clone, Debug)]
pub struct PeerSegment {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: PeerTcpOptions,
    pub payload: Vec<u8>,
}

impl PeerSegment {
    pub fn new(seq: u32, ack: u32, flags: u8, window: u16) -> Self {
        Self {
            seq,
            ack,
            flags,
            window,
            options: PeerTcpOptions::default(),
            payload: Vec::new(),
        }
    }

    pub fn with_options(mut self, options: PeerTcpOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_payload(mut self, payload: Vec<u8>) -> Self {
        self.payload = payload;
        self
    }
}

/// Encodes an IPv4 + TCP packet with valid IPv4 & TCP checksums and padded TCP options.
pub fn encode_ipv4_tcp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seg: &PeerSegment,
) -> Vec<u8> {
    let mut opts = Vec::new();
    if let Some(mss) = seg.options.mss {
        opts.extend_from_slice(&[2, 4]);
        opts.extend_from_slice(&mss.to_be_bytes());
    }
    if seg.options.sack_permitted {
        opts.extend_from_slice(&[4, 2]);
    }
    if let Some((tsval, tsecr)) = seg.options.timestamps {
        opts.extend_from_slice(&[8, 10]);
        opts.extend_from_slice(&tsval.to_be_bytes());
        opts.extend_from_slice(&tsecr.to_be_bytes());
    }
    if let Some(ws) = seg.options.wscale {
        opts.extend_from_slice(&[3, 3, ws]);
    }
    if !seg.options.sack_blocks.is_empty() {
        // Align SACK blocks nicely with NOPs if space allows.
        while opts.len() % 4 != 2 {
            opts.push(1);
        }
        opts.push(5);
        opts.push((2 + seg.options.sack_blocks.len() * 8) as u8);
        for &(l, r) in &seg.options.sack_blocks {
            opts.extend_from_slice(&l.to_be_bytes());
            opts.extend_from_slice(&r.to_be_bytes());
        }
    }
    if let Some(cookie) = &seg.options.fast_open {
        opts.push(34);
        opts.push((2 + cookie.len()) as u8);
        opts.extend_from_slice(cookie);
    }
    while opts.len() % 4 != 0 {
        opts.push(1); // NOP pad to 32-bit boundary
    }
    assert!(opts.len() <= 40, "TCP options overflow 40-byte limit: {}", opts.len());
    let data_offset = ((20 + opts.len()) / 4) as u8;
    let mut tcp = Vec::with_capacity(20 + opts.len() + seg.payload.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seg.seq.to_be_bytes());
    tcp.extend_from_slice(&seg.ack.to_be_bytes());
    tcp.push(data_offset << 4);
    tcp.push(seg.flags);
    tcp.extend_from_slice(&seg.window.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0]); // checksum + urgent ptr
    tcp.extend_from_slice(&opts);
    tcp.extend_from_slice(&seg.payload);
    let csum = pseudo_checksum_check(IpAddr::V4(src_ip), IpAddr::V4(dst_ip), 6, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    ipv4(src_ip, dst_ip, 6, &tcp)
}

/// Target abstraction so `ScriptedPeer` (3 minimal primitives: `send`, `recv_and_check`, `advance`)
/// drives BOTH `ntcp_native::Network<SimIo>` AND `ntcp::Endpoint` (public APIs only!).
pub trait ScriptedTarget {
    fn inject_ipv4_packet(&mut self, now_us: u64, pkt: Vec<u8>);
    fn drive_at(&mut self, now_us: u64) -> Vec<Vec<u8>>;
    fn next_deadline(&self) -> Option<u64>;
}

/// Adapter driving a full `ntcp_native::Network<SimIo>` (IP layer).
pub struct NativeTarget {
    pub net: Network<SimIo>,
    pub io: SimIoHandle,
    pub budget: WorkBudget,
}

impl NativeTarget {
    pub fn new(net: Network<SimIo>, io: SimIoHandle) -> Self {
        Self {
            net,
            io,
            budget: WorkBudget::new(64, 64, 64, 64),
        }
    }
}

impl ScriptedTarget for NativeTarget {
    fn inject_ipv4_packet(&mut self, _now_us: u64, pkt: Vec<u8>) {
        self.io.push_incoming(pkt);
    }

    fn drive_at(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for _ in 0..64 {
            let rep = self.net.drive(now_us, self.budget).unwrap();
            out.extend(self.io.drain_outgoing());
            if !rep.more_work {
                break;
            }
        }
        out
    }

    fn next_deadline(&self) -> Option<u64> {
        self.net.next_deadline()
    }
}

/// Adapter driving a public `ntcp::Endpoint` directly (used for TFO server early-response
/// Contract #4, since `ntcp-native::Network` does not expose `enable_fast_open`).
/// Wraps emitted TCP segments in valid IPv4 headers so `WireChecker` validates full wire frames.
pub struct EndpointTarget {
    pub endpoint: Endpoint,
}

impl EndpointTarget {
    pub fn new(endpoint: Endpoint) -> Self {
        Self { endpoint }
    }

    fn poll_all(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 65_535];
        for _ in 0..128 {
            let polled = self.endpoint.poll_transmit(now_us, &mut buf, 64).unwrap();
            let Some(pkt) = polled.packet else {
                break;
            };
            let tcp = &buf[..pkt.len];
            let (IpAddr::V4(src), IpAddr::V4(dst)) = (pkt.ip.source, pkt.ip.destination) else {
                panic!("EndpointTarget expects IPv4");
            };
            let mut ip_pkt = ipv4(src, dst, 6, tcp);
            // Sanity: IPv4 header checksum valid.
            debug_assert_eq!(checksum(&ip_pkt[..20]), 0);
            out.push(std::mem::take(&mut ip_pkt));
        }
        out
    }
}

impl ScriptedTarget for EndpointTarget {
    fn inject_ipv4_packet(&mut self, now_us: u64, pkt: Vec<u8>) {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let meta = IpMetadata {
            source: IpAddr::V4(src),
            destination: IpAddr::V4(dst),
        };
        self.endpoint
            .input(now_us, meta, &pkt[ihl..total_len])
            .unwrap();
    }

    fn drive_at(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        self.endpoint.advance_clock(now_us).unwrap();
        let _ = self.endpoint.on_timeout(now_us, 64).unwrap();
        self.poll_all(now_us)
    }

    fn next_deadline(&self) -> Option<u64> {
        self.endpoint.next_deadline()
    }
}

/// Minimal 3-primitive scripted peer (`send`, `recv_and_check`, `advance`) — NO DSL!
/// Every SUT-emitted segment is validated through `WireChecker` and logged into `DiagnosticContext`.
pub struct ScriptedPeer<T: ScriptedTarget> {
    pub target: T,
    pub peer_ip: Ipv4Addr,
    pub sut_ip: Ipv4Addr,
    pub peer_port: u16,
    pub sut_port: u16,
    pub now_us: u64,
    pub wire: WireChecker,
    pub rx_queue: VecDeque<ParsedTcp>,
    pub diag: DiagnosticContext,
}

impl<T: ScriptedTarget> ScriptedPeer<T> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scenario: &str,
        config: &str,
        target: T,
        peer_ip: Ipv4Addr,
        sut_ip: Ipv4Addr,
        peer_port: u16,
        sut_port: u16,
        mtu: usize,
    ) -> Self {
        Self {
            target,
            peer_ip,
            sut_ip,
            peer_port,
            sut_port,
            now_us: 0,
            wire: WireChecker::new(PacketLayer::Ip, mtu),
            rx_queue: VecDeque::new(),
            diag: DiagnosticContext::new(scenario, 0, config),
        }
    }

    fn collect_sut_tx(&mut self, frames: Vec<Vec<u8>>) {
        for frame in frames {
            let parsed = match self.wire.on_transmit(&frame) {
                Ok(Some(t)) => t,
                Ok(None) => continue,
                Err(e) => self.diag.panic_with(format!(
                    "WireChecker violation on SUT TX at {}us: {e}",
                    self.now_us
                )),
            };
            self.diag.record(
                self.now_us,
                format!(
                    "SUT->PEER flags=0x{:02x} seq={} len={} ack={} win={} ts={:?} sack={:?}",
                    parsed.flags,
                    parsed.seq,
                    parsed.payload_len(),
                    parsed.ack,
                    parsed.window,
                    parsed.options.timestamps,
                    parsed.options.sack_blocks,
                ),
            );
            self.rx_queue.push_back(parsed);
        }
    }

    /// Flush any immediate output generated by local SUT app calls (`write`, `close`, etc.).
    pub fn flush_sut(&mut self) {
        let frames = self.target.drive_at(self.now_us);
        self.collect_sut_tx(frames);
    }

    /// Primitive 1: `send` — build and deliver a wire TCP segment from peer to SUT at `now_us`.
    pub fn send(&mut self, seg: PeerSegment) {
        let pkt = encode_ipv4_tcp(self.peer_ip, self.sut_ip, self.peer_port, self.sut_port, &seg);
        // Validate our own constructed packet & update WireChecker's delivered peer state!
        if let Err(e) = parse_and_validate_wire_frame(&pkt, PacketLayer::Ip) {
            self.diag
                .panic_with(format!("ScriptedPeer encoded invalid packet: {e}"));
        }
        self.wire.on_delivered(&pkt);
        self.diag.record(
            self.now_us,
            format!(
                "PEER->SUT flags=0x{:02x} seq={} len={} ack={} win={} ts={:?} sack={:?}",
                seg.flags,
                seg.seq,
                seg.payload.len(),
                seg.ack,
                seg.window,
                seg.options.timestamps,
                seg.options.sack_blocks,
            ),
        );
        self.target.inject_ipv4_packet(self.now_us, pkt);
        let frames = self.target.drive_at(self.now_us);
        self.collect_sut_tx(frames);
    }

    /// Primitive 2: `recv_and_check` — pop the next SUT wire segment (already validated by
    /// `WireChecker`) and assert `predicate(&seg)`.
    pub fn recv_and_check(
        &mut self,
        predicate: impl FnOnce(&ParsedTcp) -> bool,
        desc: &str,
    ) -> ParsedTcp {
        let Some(seg) = self.rx_queue.pop_front() else {
            self.diag.panic_with(format!(
                "recv_and_check({desc}): expected SUT segment at {}us, but queue is empty (next_deadline={:?})",
                self.now_us,
                self.target.next_deadline()
            ));
        };
        if !predicate(&seg) {
            self.diag.panic_with(format!(
                "recv_and_check({desc}) failed at {}us on segment: flags=0x{:02x} seq={} len={} ack={} win={} opts={:?}",
                self.now_us, seg.flags, seg.seq, seg.payload_len(), seg.ack, seg.window, seg.options
            ));
        }
        seg
    }

    /// Primitive 3: `advance` — advance simulated clock by `dt_us`, firing only armed
    /// `next_deadline()` timers along the way up to `target_us = now_us + dt_us` (no blind polling).
    pub fn advance(&mut self, dt_us: u64) {
        let target_us = self.now_us.saturating_add(dt_us);
        let mut steps = 0u32;
        while let Some(dl) = self.target.next_deadline() {
            if dl > target_us {
                break;
            }
            steps += 1;
            if steps > 10_000 {
                self.diag.panic_with(format!(
                    "ScriptedPeer::advance livelock advancing to {target_us}us (stuck at {}us, dl={dl})",
                    self.now_us
                ));
            }
            self.now_us = dl.max(self.now_us);
            self.diag
                .record(self.now_us, format!("advance_timer_fire @{dl}us"));
            let frames = self.target.drive_at(self.now_us);
            self.collect_sut_tx(frames);
            if dl == target_us && self.target.next_deadline() == Some(target_us) {
                break;
            }
        }
        self.now_us = target_us;
        let frames = self.target.drive_at(self.now_us);
        self.collect_sut_tx(frames);
    }

    /// Helper: advance directly to the next armed `next_deadline()` (failing if `None`).
    pub fn advance_to_next_deadline(&mut self, max_wait_us: u64) -> u64 {
        let Some(dl) = self.target.next_deadline() else {
            self.diag.panic_with(format!(
                "DEADLOCK: expected armed deadline at {}us, got None",
                self.now_us
            ));
        };
        let dt = dl.saturating_sub(self.now_us);
        if dt > max_wait_us {
            self.diag.panic_with(format!(
                "deadline {dl}us exceeds max_wait_us={max_wait_us} from {}us",
                self.now_us
            ));
        }
        self.advance(dt);
        self.now_us
    }
}
