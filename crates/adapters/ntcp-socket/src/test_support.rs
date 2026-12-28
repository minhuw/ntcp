// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
#![allow(dead_code)]
use crate::*;
use ntcp::wire;
use ntcp_io::{
    PacketIo, PacketLayer, PacketTimestamps, ReceivedPacket, TimestampCapabilities,
    TxOutcome, TxTimestampCompletion, TxTimestampRequest, ZeroCopyCapabilities,
};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

pub(crate) fn run_child(test: &str, var: &str) -> bool { run_child_env(test, var, &[]) }
pub(crate) fn run_child_env(test: &str, var: &str, envs: &[(&str, &str)]) -> bool {
    if std::env::var_os(var).is_some() { return true; }
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", test, "--test-threads=1"]).env(var, "1");
    for &(k, v) in envs { cmd.env(k, v); }
    assert!(cmd.child_passed());
    false
}
pub(crate) fn sockaddr_v4(ip: Ipv4Addr, port: u16) -> sockaddr_in {
    sockaddr_in {
        sin_family: AF_INET as sa_family_t,
        sin_port: port.to_be(),
        sin_addr: in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
        sin_zero: [0; 8],
    }
}
pub(crate) fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, tos: u8, df: bool, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; total as usize];
    (pkt[0], pkt[1], pkt[6], pkt[8], pkt[9]) = (0x45, tos, if df { 0x40 } else { 0 }, ttl, proto);
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let sum = ntcp_ip::checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    pkt[20..].copy_from_slice(payload);
    pkt
}
pub(crate) fn ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, header: wire::Header, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let ip = ntcp::IpMetadata { source: src.into(), destination: dst.into() };
    let mut tcp = vec![0u8; 64 + payload.len()];
    let n = wire::encode(ip, header, options, payload, &mut tcp).unwrap();
    ipv4_packet(src, dst, 6, 0, true, 64, &tcp[..n])
}
pub(crate) fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next: u8, tc: u8, hop: u8, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + payload.len()];
    (pkt[0], pkt[1], pkt[6], pkt[7]) = (0x60 | (tc >> 4), tc << 4, next, hop);
    pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(payload);
    pkt
}
pub(crate) fn ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, header: wire::Header, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let ip = ntcp::IpMetadata { source: src.into(), destination: dst.into() };
    let mut tcp = vec![0u8; 64 + payload.len()];
    let n = wire::encode(ip, header, options, payload, &mut tcp).unwrap();
    ipv6_packet(src, dst, 6, 0, 64, &tcp[..n])
}
pub(crate) fn ip_tcp(src: IpAddr, dst: IpAddr, header: wire::Header, options: &[u8], payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_tcp(s, d, header, options, payload),
        (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_tcp(s, d, header, options, payload),
        _ => panic!("mismatched IP families"),
    }
}
pub(crate) fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}
pub(crate) fn icmp4_error(src: Ipv4Addr, dst: Ipv4Addr, kind: u8, code: u8, mtu: u16, quote: &[u8]) -> Vec<u8> {
    let qlen = quote.len().min(576 - 28);
    let mut body = vec![0u8; 8 + qlen];
    (body[0], body[1]) = (kind, code);
    body[6..8].copy_from_slice(&mtu.to_be_bytes());
    body[8..].copy_from_slice(&quote[..qlen]);
    let sum = ntcp_ip::checksum(&body);
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    ipv4_packet(src, dst, 1, 0, true, 64, &body)
}
pub(crate) fn icmp6_error(src: Ipv6Addr, dst: Ipv6Addr, kind: u8, code: u8, mtu: u32, quote: &[u8]) -> Vec<u8> {
    let qlen = quote.len().min(1280 - 48);
    let mut body = vec![0u8; 8 + qlen];
    (body[0], body[1]) = (kind, code);
    body[4..8].copy_from_slice(&mtu.to_be_bytes());
    body[8..].copy_from_slice(&quote[..qlen]);
    let mut sum = 0u32;
    let mut add = |b: &[u8]| {
        for c in b.chunks(2) { sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])); }
    };
    add(&src.octets()); add(&dst.octets()); add(&(body.len() as u32).to_be_bytes()); add(&[0, 0, 0, 58]); add(&body);
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    body[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    ipv6_packet(src, dst, 58, 0, 64, &body)
}
pub(crate) fn parse_tcp(ip_bytes: &[u8]) -> (ntcp::IpMetadata, wire::Segment<'_>) {
    let pkt = crate::ip::parse(ip_bytes).unwrap();
    (pkt.ip, wire::parse(pkt.ip, pkt.payload).unwrap())
}

/// What the process has allocated in blocks that can hold a segment, and the most it ever had. The allocator
/// in `timestamp_tests` tells.
pub(crate) mod held {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    static NOW: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    std::thread_local! {
        pub(crate) static WATCH: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }
    pub(crate) fn change(old: usize, new: usize) {
        if new != 0 {
            let _ = WATCH.try_with(|watch| {
                let (size, count) = watch.get();
                if new == size { watch.set((size, count + 1)); }
            });
        }
        let counted = |size: usize| if size >= 1000 { size } else { 0 };
        let (old, new) = (counted(old), counted(new));
        if new > old { PEAK.fetch_max(NOW.fetch_add(new - old, Relaxed) + new - old, Relaxed); } else { NOW.fetch_sub(old - new, Relaxed); }
    }
    pub(crate) fn now() -> usize { NOW.load(Relaxed) }
    pub(crate) fn take_peak() -> usize { PEAK.swap(now(), Relaxed) }
}

#[derive(Default)]
pub(crate) struct MockIoState {
    pub layer: Option<PacketLayer>,
    pub mtu: Option<u32>,
    pub mtu_error: Option<i32>,
    pub mtu_queries: usize,
    pub max_packet_len: Option<usize>,
    pub enforce_mtu: bool,
    pub block: bool,
    pub interrupted: bool,
    pub reject: bool,
    pub fail_io: bool,
    pub output_error: Option<std::io::ErrorKind>,
    pub ts_tx_error: Option<std::io::ErrorKind>,
    pub poll_error: Option<std::io::ErrorKind>,
    pub cancel_error: Option<i32>,
    pub block_port: Option<u16>,
    pub block_after: Option<(u16, usize)>,
    pub max_tx_budget: Option<usize>,
    pub queue_capacity: Option<usize>,
    pub mark_supported: bool,
    pub mark: u32,
    pub marks: Vec<u32>,
    pub incoming: VecDeque<std::io::Result<(Vec<u8>, PacketTimestamps, Option<NonZeroU16>)>>,
    pub rx_stamps: PacketTimestamps,
    pub rx_segment_size: Option<NonZeroU16>,
    pub receives: usize,
    pub sent: VecDeque<Vec<u8>>,
    pub offered: Vec<Vec<u8>>,
    pub output_calls: usize,
    pub ts_calls: usize,
    pub tx_ts_caps: TimestampCapabilities,
    pub tx_ts_requests: Vec<TxTimestampRequest>,
    pub tx_ts_completions: VecDeque<TxTimestampCompletion>,
    pub tx_ts_cancelled: Vec<u64>,
    pub auto_sw_tx_ts: bool,
    pub enforce_ts_capacity: bool,
    pub zero_copy: Option<ZeroCopyCapabilities>,
    pub zc_flatten_to_sent: bool,
    pub shared_offered: Vec<(usize, usize)>,
    pub held_zc: Vec<ntcp_io::OwnedPacket>,
    pub flush_epoch: u64,
    pub rx_popped: u64,
    pub last_rx_flush_epoch: u64,
    pub notify: Option<Arc<std::sync::Condvar>>,
}
impl MockIoState {
    pub(crate) fn push_rx(&mut self, bytes: Vec<u8>) {
        let (stamps, seg) = (self.rx_stamps, self.rx_segment_size);
        self.incoming.push_back(Ok((bytes, stamps, seg)));
    }
    pub(crate) fn push_rx_err(&mut self, err: std::io::Error) { self.incoming.push_back(Err(err)); }
    fn frame_port(bytes: &[u8]) -> Option<[u8; 2]> {
        let frame = ntcp_ethernet::parse_ethernet(bytes).ok()?;
        crate::ip::parse(frame.payload).ok()?.payload.get(..2)?.try_into().ok()
    }
    fn blocked(&mut self, bytes: &[u8]) -> bool {
        if self.interrupted || self.block
            || self.queue_capacity.is_some_and(|cap| self.sent.len() >= cap)
            || self.block_after.is_some_and(|(p, l)| self.sent.len() >= l && Self::frame_port(bytes) == Some(p.to_be_bytes()))
            || self.block_port.is_some_and(|p| Self::frame_port(bytes) == Some(p.to_be_bytes()))
        {
            return true;
        }
        if let Some(budget) = self.max_tx_budget.as_mut() {
            if *budget == 0 { return true; }
            *budget -= 1;
        }
        false
    }
    fn check_tx(&mut self, bytes: &[u8], err: Option<std::io::ErrorKind>, mtu_first: bool) -> Option<std::io::Result<TxOutcome>> {
        let overhead = if self.layer.unwrap_or(PacketLayer::Ethernet) == PacketLayer::Ethernet { 14 } else { 0 };
        let mtu_bad = self.enforce_mtu && self.mtu.is_some_and(|m| bytes.len() > m as usize + overhead);
        if !mtu_first && self.fail_io { return Some(Err(std::io::Error::from_raw_os_error(EIO))); }
        if mtu_bad { return Some(Err(std::io::Error::from_raw_os_error(EMSGSIZE))); }
        if let Some(err) = err { return Some(Err(err.into())); }
        if mtu_first && self.fail_io { return Some(Err(std::io::Error::from_raw_os_error(EIO))); }
        if self.reject { return Some(Ok(TxOutcome::Rejected)); }
        if self.blocked(bytes) { return Some(Ok(TxOutcome::WouldBlock)); }
        None
    }
}

pub(crate) struct MockIo(pub Arc<Mutex<MockIoState>>);
impl MockIo {
    pub(crate) fn new(layer: PacketLayer, mtu: u32) -> (Self, Arc<Mutex<MockIoState>>) {
        let state = Arc::new(Mutex::new(MockIoState {
            layer: Some(layer),
            mtu: Some(mtu),
            max_packet_len: Some(mtu as usize + if layer == PacketLayer::Ethernet { 14 } else { 0 }),
            zc_flatten_to_sent: true,
            ..Default::default()
        }));
        (Self(Arc::clone(&state)), state)
    }
}
impl PacketIo for MockIo {
    fn layer(&self) -> PacketLayer { self.0.lock().unwrap().layer.unwrap_or(PacketLayer::Ethernet) }
    fn local_ip_mtu(&self) -> std::io::Result<Option<u32>> {
        let mut s = self.0.lock().unwrap();
        s.mtu_queries += 1;
        if let Some(errno) = s.mtu_error { return Err(std::io::Error::from_raw_os_error(errno)); }
        Ok(s.mtu)
    }
    fn max_packet_len(&self) -> Option<usize> { self.0.lock().unwrap().max_packet_len }
    fn packet_mark_supported(&self) -> bool { self.0.lock().unwrap().mark_supported }
    fn set_packet_mark(&mut self, mark: u32) -> std::io::Result<()> {
        let mut s = self.0.lock().unwrap();
        if mark != 0 && !s.mark_supported { return Err(std::io::Error::from(std::io::ErrorKind::Unsupported)); }
        s.mark = mark;
        Ok(())
    }
    fn timestamp_capabilities(&self) -> TimestampCapabilities { self.0.lock().unwrap().tx_ts_caps }
    fn zero_copy_capabilities(&self) -> Option<ZeroCopyCapabilities> { self.0.lock().unwrap().zero_copy }
    fn zero_copy_payload_supported(&self, payload: &ntcp_io::Payload) -> bool { payload.storage::<Vec<u8>>().is_some() }
    fn transmit(&mut self, bytes: &[u8]) -> std::io::Result<TxOutcome> {
        let mut s = self.0.lock().unwrap();
        s.output_calls += 1;
        s.offered.push(bytes.to_vec());
        let err = s.output_error;
        if let Some(res) = s.check_tx(bytes, err, false) { return res; }
        let mark = s.mark;
        s.marks.push(mark);
        s.sent.push_back(bytes.to_vec());
        if let Some(cv) = &s.notify { cv.notify_all(); }
        Ok(TxOutcome::Submitted)
    }
    fn transmit_with_timestamp(&mut self, bytes: &[u8], request: TxTimestampRequest) -> std::io::Result<TxOutcome> {
        let mut s = self.0.lock().unwrap();
        s.ts_calls += 1;
        s.offered.push(bytes.to_vec());
        let err = s.ts_tx_error;
        if let Some(res) = s.check_tx(bytes, err, true) { return res; }
        if s.enforce_ts_capacity {
            let reserved: usize = s.tx_ts_requests.iter().map(|r| usize::from(r.software) + usize::from(r.hardware)).sum();
            assert!(reserved + usize::from(request.software) + usize::from(request.hardware) <= s.tx_ts_caps.tx_completion_capacity);
            assert!(!s.tx_ts_requests.iter().any(|r| r.cookie == request.cookie));
        }
        s.tx_ts_requests.push(request);
        if request.software && s.auto_sw_tx_ts {
            s.tx_ts_completions.push_back(TxTimestampCompletion {
                cookie: request.cookie,
                timestamp: ntcp_io::PacketTimestamp {
                    value: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(1_000_000, |d| d.as_nanos() as u64),
                    source: ntcp_io::TimestampSource::Software,
                    point: ntcp_io::TimestampPoint::KernelTransmit,
                    clock: ntcp_io::ClockDescriptor {
                        domain: ntcp_io::ClockDomain::Realtime,
                        unit: ntcp_io::TimestampUnit::Nanoseconds,
                    },
                },
            });
        }
        s.sent.push_back(bytes.to_vec());
        if let Some(cv) = &s.notify { cv.notify_all(); }
        Ok(TxOutcome::Submitted)
    }
    fn transmit_zero_copy(&mut self, packet: &ntcp_io::OwnedPacket) -> std::io::Result<TxOutcome> {
        let payload_len = packet.payload.iter().map(ntcp_io::Payload::len).sum();
        let flatten = {
            let mut s = self.0.lock().unwrap();
            s.shared_offered.push((packet.header.len(), payload_len));
            s.zc_flatten_to_sent
        };
        if flatten {
            let mut flat = packet.header.clone();
            for p in &packet.payload { flat.extend_from_slice(p.as_slice()); }
            let outcome = self.transmit(&flat)?;
            if outcome == TxOutcome::Submitted {
                self.0.lock().unwrap().held_zc.push(ntcp_io::OwnedPacket { header: packet.header.clone(), payload: packet.payload.clone() });
            }
            return Ok(outcome);
        }
        let mut s = self.0.lock().unwrap();
        if s.blocked(&packet.header) { return Ok(TxOutcome::WouldBlock); }
        s.held_zc.push(ntcp_io::OwnedPacket { header: packet.header.clone(), payload: packet.payload.clone() });
        Ok(TxOutcome::Submitted)
    }
    fn poll_tx_timestamp(&mut self) -> std::io::Result<Option<TxTimestampCompletion>> {
        let mut s = self.0.lock().unwrap();
        if let Some(err) = s.poll_error { return Err(err.into()); }
        let completion = s.tx_ts_completions.pop_front();
        if let Some(c) = completion {
            for r in &mut s.tx_ts_requests {
                if r.cookie == c.cookie {
                    match c.timestamp.source {
                        ntcp_io::TimestampSource::Software => r.software = false,
                        ntcp_io::TimestampSource::Hardware => r.hardware = false,
                    }
                }
            }
            s.tx_ts_requests.retain(|r| r.software || r.hardware);
        }
        Ok(completion)
    }
    fn cancel_tx_timestamp(&mut self, cookie: u64) -> std::io::Result<bool> {
        let mut s = self.0.lock().unwrap();
        if let Some(errno) = s.cancel_error { return Err(std::io::Error::from_raw_os_error(errno)); }
        s.tx_ts_cancelled.push(cookie);
        let old = s.tx_ts_requests.len();
        s.tx_ts_requests.retain(|r| r.cookie != cookie);
        s.tx_ts_completions.retain(|c| c.cookie != cookie);
        Ok(old != s.tx_ts_requests.len())
    }
    fn flush_transmit(&mut self) -> std::io::Result<usize> {
        let mut s = self.0.lock().unwrap();
        s.flush_epoch = s.flush_epoch.wrapping_add(1);
        if let Some(cv) = &s.notify { cv.notify_all(); }
        Ok(0)
    }
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> {
        Ok(self.receive_with_metadata(out)?.map(|r| r.len))
    }
    fn receive_with_metadata(&mut self, out: &mut [u8]) -> std::io::Result<Option<ReceivedPacket>> {
        let mut s = self.0.lock().unwrap();
        s.receives += 1;
        let Some(entry) = s.incoming.pop_front() else { return Ok(None) };
        s.rx_popped = s.rx_popped.wrapping_add(1);
        s.last_rx_flush_epoch = s.flush_epoch;
        let (bytes, timestamps, tcp_segment_size) = entry?;
        if bytes.len() > out.len() { return Err(std::io::Error::from(std::io::ErrorKind::InvalidData)); }
        out[..bytes.len()].copy_from_slice(&bytes);
        Ok(Some(ReceivedPacket { len: bytes.len(), timestamps, tcp_segment_size, l4_checksum: Default::default() }))
    }
}

#[cfg(feature = "linux")]
pub(crate) mod mock_abi {
    use super::*;
    use std::sync::Condvar;
    use std::time::{Duration, Instant};

    pub(crate) const LOCAL_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    pub(crate) const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    pub(crate) const LOCAL_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
    pub(crate) const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

    pub(crate) struct Wire {
        pub state: Arc<Mutex<MockIoState>>,
        pub cv: Arc<Condvar>,
    }

    impl Wire {
        pub(crate) fn start(mut cfg: SocketConfig) -> Self {
            if cfg.io.prefix.is_none() { cfg.io.prefix = Some(24); }
            let cv = Arc::new(Condvar::new());
            let state = Arc::new(Mutex::new(MockIoState {
                layer: Some(PacketLayer::Ethernet),
                mtu: Some(1500),
                max_packet_len: Some(2048),
                zc_flatten_to_sent: true,
                notify: Some(cv.clone()),
                ..Default::default()
            }));
            let st = state.clone();
            crate::configure_with_packet_io(cfg, move || {
                Ok(crate::EthernetPacketIo {
                    io: Box::new(MockIo(st)),
                    local_mac: LOCAL_MAC,
                    next_hop_mac: Some(PEER_MAC),
                })
            })
            .expect("configure_with_packet_io");
            Self { state, cv }
        }

        pub(crate) fn start_default(notsent_lowat: u32, immediate_ack: bool, timestamps: bool) -> Self {
            let mut cfg = SocketConfig::new("mock-abi", LOCAL_IP, 128 << 20);
            cfg.io.prefix = Some(24);
            cfg.io.egress_capacity = 8;
            cfg.socket.notsent_lowat = notsent_lowat;
            cfg.tcp.connection.timestamps = timestamps;
            cfg.tcp.connection.nagle = false;
            cfg.tcp.connection.delayed_ack_us = if immediate_ack { 0 } else { 200_000 };
            cfg.tcp.connection.adaptive_ack = !immediate_ack;
            Self::start(cfg)
        }

        pub(crate) fn socket(&self) -> i32 {
            let fd = unsafe { crate::ntcp_managed_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP) };
            assert!(fd >= 0, "ntcp_managed_socket failed: {}", errno());
            fd
        }

        pub(crate) fn capture_ip(&self) -> Vec<u8> {
            self.capture_ip_timeout(Duration::from_secs(3))
                .expect("timed out waiting for MockIo TX frame")
        }

        pub(crate) fn capture_ip_timeout(&self, timeout: Duration) -> Option<Vec<u8>> {
            let deadline = Instant::now() + timeout;
            let mut g = self.state.lock().unwrap();
            loop {
                if let Some(frame) = g.sent.pop_front() {
                    let payload = ntcp_ethernet::parse_ethernet(&frame).unwrap().payload;
                    let total = if payload.len() >= 20 && payload[0] >> 4 == 4 {
                        usize::from(u16::from_be_bytes([payload[2], payload[3]])).min(payload.len())
                    } else {
                        payload.len()
                    };
                    return Some(payload[..total].to_vec());
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() { return None; }
                let (ng, _) = self.cv.wait_timeout(g, left).unwrap();
                g = ng;
            }
        }

        pub(crate) fn drain_sent(&self) {
            self.state.lock().unwrap().sent.clear();
        }

        pub(crate) fn inject_ip(&self, ip_bytes: &[u8]) {
            let mut frame = eth_frame(LOCAL_MAC, PEER_MAC, ntcp_ethernet::ETHERTYPE_IPV4, ip_bytes);
            if frame.len() < 60 { frame.resize(60, 0); }
            let mut g = self.state.lock().unwrap();
            g.push_rx(frame);
            self.cv.notify_all();
        }

        /// Injects an IP packet and waits until `Owner::run` completes a full loop iteration
        /// (`receive_batch -> events -> service_egress -> events -> flush_transmit`) without calling `poll()`.
        pub(crate) fn inject_ip_and_flush(&self, ip_bytes: &[u8]) {
            let mut frame = eth_frame(LOCAL_MAC, PEER_MAC, ntcp_ethernet::ETHERTYPE_IPV4, ip_bytes);
            if frame.len() < 60 { frame.resize(60, 0); }
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut g = self.state.lock().unwrap();
            let target_rx = g.rx_popped.wrapping_add(g.incoming.len() as u64 + 1);
            g.push_rx(frame);
            loop {
                let drained = g.rx_popped.wrapping_sub(target_rx) < (1u64 << 63);
                let flushed = g.flush_epoch != g.last_rx_flush_epoch;
                if drained && flushed {
                    return;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                assert!(!left.is_zero(), "timed out waiting for Owner::run flush after inject");
                let (ng, _) = self.cv.wait_timeout(g, left).unwrap();
                g = ng;
            }
        }

        pub(crate) fn inject_peer(&self, h: wire::Header, options: &[u8], payload: &[u8]) {
            self.inject_ip(&ipv4_tcp(PEER_IP, LOCAL_IP, h, options, payload));
        }

        pub(crate) fn inject_peer_and_flush(&self, h: wire::Header, options: &[u8], payload: &[u8]) {
            self.inject_ip_and_flush(&ipv4_tcp(PEER_IP, LOCAL_IP, h, options, payload));
        }

        pub(crate) fn connected_pair(&self, ts_opt: &[u8]) -> (i32, wire::Header) {
            unsafe {
                let (fd, addr) = (self.socket(), sockaddr_v4(PEER_IP, 8080));
                assert_eq!((connect(fd, (&raw const addr).cast(), 16), errno()), (-1, EINPROGRESS));
                let on = 1i32;
                assert_eq!(setsockopt(fd, IPPROTO_TCP, TCP_INQ, (&raw const on).cast(), 4), 0);
                let syn = parse_tcp(&self.capture_ip()).1.header;
                let h = wire::Header {
                    source_port: 8080,
                    destination_port: syn.source_port,
                    sequence: 100,
                    acknowledgment: syn.sequence.wrapping_add(1),
                    flags: wire::SYN | wire::ACK,
                    ae: false, window: 65535,
                    urgent_pointer: 0,
                };
                self.inject_peer(h, ts_opt, &[]);
                assert_eq!(parse_tcp(&self.capture_ip()).1.header.acknowledgment, 101);
                (fd, wire::Header { sequence: 101, flags: wire::ACK, ..h })
            }
        }
    }
}
